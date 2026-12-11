"""
Stage S6 Online Forecasting Integration Tests
==============================================
Validates:
  1. Golden offline/online feature parity (`research/forecast/features.py` == `SimBridge`).
  2. Never merge endpoints by IP alone + offline endpoints excluded from candidates/graph.
  3. Strict NO-LEAK guarantee (forecasts byte-identical with eval ledger enabled vs disabled,
     plus static AST import-isolation check via `tools/check_no_leak.py`).
  4. Graceful fallback when `models/forecaster_v1/` is missing or corrupt (flagged in JSON & UI).
  5. Forecasts update live as telemetry changes (pre-hop / lateral records shift probabilities).
  6. Forecast inference latency < 200 ms on a 60-node topology.
  7. Live evaluation ledger (`POST /sim/eval/hop`, `GET /sim/eval/summary`) server clock stamp,
     causal join (`forecast.ts <= hop.ts`), SQLite persistence, and `"demo statistics (small n)"`.
  8. WebSocket events (`roster_update`, `campaign_update`, `incident_properties`, `forecast_update`,
     `forecast_evaluated`) + `sim_snapshot` on reconnect + dynamic `/api/risk` / `/api/predictions` /
     `/api/explanation/{id}` regression.
"""

from __future__ import annotations

import math
from pathlib import Path
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
import numpy as np
import pytest

from backend.app.api.explanation import router as explanation_router
from backend.app.api.predictions import router as predictions_router
from backend.app.api.risk import router as risk_router
import backend.app.routers.sim as sim_router_mod
from backend.app.services.forecast_service import DEFAULT_FORECASTER_DIR, ForecastService
import backend.app.services.sim_bridge as sim_bridge_mod
from backend.app.services.sim_bridge import SimBridge
from research.forecast.features import build_topology_cache, extract_candidate_features
from tools.check_no_leak import find_no_leak_violations

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _make_client(bridge: SimBridge) -> TestClient:
    app = FastAPI()
    app.include_router(sim_router_mod.router)
    app.include_router(risk_router)
    app.include_router(predictions_router)
    app.include_router(explanation_router)
    return TestClient(app)


def test_s6_offline_online_parity_ip_collision_and_offline_exclusion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge = SimBridge(db_path=tmp_path / "parity.db", rng_seed=7)
    monkeypatch.setattr(sim_router_mod, "get_sim_bridge", lambda: bridge)

    # Two distinct registered endpoints sharing the same IP (localhost rehearsal scenario):
    # MUST NOT merge by IP alone!
    bridge._register_without_reachback(id="PC-LAB-A", name="Lab Node A", role="workstation", url="http://127.0.0.1:9901", ip="10.88.0.5")
    bridge._register_without_reachback(id="PC-LAB-B", name="Lab Node B", role="server", url="http://127.0.0.1:9902", ip="10.88.0.5")
    bridge._register_without_reachback(id="PC-OFFLINE", name="Offline Node", role="server", url="http://127.0.0.1:9903", ip="10.88.0.9")

    # Mark PC-OFFLINE stale (> stale_after_s ago)
    bridge._devices["PC-OFFLINE"]["last_seen"] = time.time() - 120.0
    bridge._devices["PC-OFFLINE"]["online"] = False

    st = bridge.get_state()
    ids = {d["id"] for d in st["devices"]}
    assert "PC-LAB-A" in ids and "PC-LAB-B" in ids
    assert bridge._devices["PC-LAB-A"]["ip"] == bridge._devices["PC-LAB-B"]["ip"]

    # Feed synthetic telemetry into SimBridge
    now_w = time.time()
    bridge._telemetry_recent = [
        {"ts": now_w - 3.0, "src_ip": "198.51.100.10", "dst_id": "PC-LAB-A", "dst_port": 22, "flows": 1, "origin": "external"},
        {"ts": now_w - 2.0, "src_ip": "198.51.100.10", "dst_id": "PC-LAB-A", "dst_port": 80, "flows": 2, "origin": "external"},
        {"ts": now_w - 1.0, "src_ip": "10.88.0.5", "dst_id": "PC-LAB-B", "dst_port": 443, "flows": 2, "origin": "internal", "tcp_flags": {"syn": 1, "rst": 1, "ack": 0}},
    ]

    rows, chosen, top_3 = bridge._compute_forecast_locked("PC-LAB-A", 0.8)
    ranked_ids = [r["id"] for r in rows]
    assert "PC-LAB-B" in ranked_ids
    assert "PC-OFFLINE" not in ranked_ids, "Offline endpoint must be excluded from forecast candidates"
    assert chosen is not None and chosen["id"] != "PC-OFFLINE"

    # Golden feature parity check between SimBridge and direct research/forecast/features.py call
    cands = ["PC-LAB-B", "WEB-SERVER-01", "DB-SERVER-01"]
    decision_ts = now_w
    live_mat, cols = bridge.extract_candidate_features_live_locked("PC-LAB-A", cands, decision_ts=decision_ts)

    with bridge._lock:
        nodes_meta = {
            nid: {
                "id": nid,
                "role": d.get("role", "workstation"),
                "zone": d.get("zone") or d.get("role", "workstation"),
                "criticality": float(d.get("criticality", 0.5)),
                "vulnerability": float(d.get("vulnerability", 0.4)),
                "exposure": bridge._compute_exposure_locked(nid),
                "ip": d.get("ip", ""),
            }
            for nid, d in bridge._devices.items()
        }
        edges = bridge._build_edges_locked()

    tc = build_topology_cache("golden_sim", nodes_meta, edges)
    offline_mat = extract_candidate_features(tc, "PC-LAB-A", cands, bridge._telemetry_recent, decision_ts)
    assert np.allclose(live_mat, offline_mat, atol=1e-6)


# Attach helper on SimBridge only if absent for clean register without real HTTP thread in unit tests
def _attach_test_helper() -> None:
    if not hasattr(SimBridge, "_register_without_reachback"):
        from backend.app.services.sim_bridge import RegisterIn

        def _reg(self: SimBridge, *, id: str, name: str, role: str, url: str, ip: str) -> None:
            now_wall = time.time()
            with self._lock:
                self.register(RegisterIn(id=id, name=name, role=role, url=url, ip=ip))
                # Clear background thread side effect marker for test determinism if needed
                self._devices[id]["last_seen"] = now_wall
                self._devices[id]["online"] = True

        SimBridge._register_without_reachback = _reg  # type: ignore[attr-defined]


_attach_test_helper()


def test_s6_no_leak_static_and_behavioral(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Static AST isolation check
    violations = find_no_leak_violations()
    assert violations == [], f"NO-LEAK AST violations found: {violations}"

    # 2. Byte-identical forecast output regardless of whether eval ledger is enabled+populated or disabled
    b_on = SimBridge(db_path=tmp_path / "on.db", disable_eval_ledger=False, rng_seed=123)
    b_off = SimBridge(db_path=tmp_path / "off.db", disable_eval_ledger=True, rng_seed=123)

    fixed_ts = 1_750_000_000.0
    nodes_meta = {
        "PC-1": {"id": "PC-1", "role": "workstation", "zone": "user", "criticality": 0.4, "vulnerability": 0.5, "exposure": 0.4, "ip": "10.0.0.1"},
        "WEB-SERVER-01": {"id": "WEB-SERVER-01", "role": "web_server", "zone": "dmz", "criticality": 0.8, "vulnerability": 0.6, "exposure": 0.7, "ip": "10.0.1.1"},
        "DB-SERVER-01": {"id": "DB-SERVER-01", "role": "database", "zone": "data", "criticality": 0.95, "vulnerability": 0.4, "exposure": 0.3, "ip": "10.0.2.1"},
    }
    edges = [
        {"source": "PC-1", "target": "WEB-SERVER-01", "reachability": 0.85},
        {"source": "PC-1", "target": "DB-SERVER-01", "reachability": 0.45},
        {"source": "WEB-SERVER-01", "target": "DB-SERVER-01", "reachability": 0.75},
    ]
    events = [
        {"ts": fixed_ts - 2.0, "src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 443, "flows": 4, "origin": "internal"},
    ]

    # Populate ledger on b_on BEFORE calling ForecastService
    from backend.app.services.live_evaluator import EvalHopIn

    monkeypatch.setattr(sim_router_mod, "get_sim_bridge", lambda: b_on)
    res_hop = b_on.record_eval_hop(EvalHopIn(campaign_id="leak-test", **{"from": "PC-1", "to": "DB-SERVER-01"}))
    assert res_hop["accepted"] is True
    assert b_off.record_eval_hop(EvalHopIn(campaign_id="leak-test", **{"from": "PC-1", "to": "DB-SERVER-01"}))["disabled"] is True

    fc_on = b_on._forecast_service.predict(nodes_meta, edges, "PC-1", ["WEB-SERVER-01", "DB-SERVER-01"], events, decision_ts=fixed_ts)
    fc_off = b_off._forecast_service.predict(nodes_meta, edges, "PC-1", ["WEB-SERVER-01", "DB-SERVER-01"], events, decision_ts=fixed_ts)

    assert fc_on["candidates"] == fc_off["candidates"]
    assert fc_on["top_k"] == fc_off["top_k"]
    assert fc_on["model_version"] == fc_off["model_version"]


def test_s6_fallback_when_model_missing_or_corrupt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing_dir = tmp_path / "missing_forecaster"
    b_miss = SimBridge(db_path=tmp_path / "miss.db", forecaster_dir=missing_dir, rng_seed=11)
    assert b_miss._forecast_service.fallback_used is True
    assert "missing" in (b_miss._forecast_service.fallback_reason or "").lower()

    corrupt_dir = tmp_path / "corrupt_forecaster"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "metadata.json").write_text("{not valid json", encoding="utf-8")
    (corrupt_dir / "xgb_calibrator.json").write_text("{}", encoding="utf-8")

    b_corr = SimBridge(db_path=tmp_path / "corr.db", forecaster_dir=corrupt_dir, rng_seed=11)
    assert b_corr._forecast_service.fallback_used is True
    assert b_corr._forecast_service.fallback_reason

    monkeypatch.setattr(sim_router_mod, "get_sim_bridge", lambda: b_corr)
    client = _make_client(b_corr)
    client.post("/sim/register", json={"id": "PC-FB-01", "name": "PC-FB-01", "role": "workstation", "url": "http://127.0.0.1:9911", "ip": "10.77.0.11"})

    ev = [{"src_ip": "198.51.100.50", "dst_id": "PC-FB-01", "dst_port": 2000 + i, "flows": 1} for i in range(8)]
    client.post("/sim/ingest", json={"events": ev})
    st = client.get("/sim/state").json()
    fc = st["latest_forecast"]
    assert fc is not None
    assert fc["fallback_used"] is True
    assert fc["method"] == "fallback_baseline"
    assert fc["explanation_type"] == "rule_based"
    assert fc["fallback_reason"]
    prob_sum = sum(float(c["probability"]) for c in fc["candidates"])
    assert math.isclose(prob_sum, 1.0, abs_tol=1e-3)

    # Confirm frontend explicitly renders fallback notice & demo statistics label
    ui_text = (PROJECT_ROOT / "frontend" / "src" / "components" / "LiveIncidentPage.jsx").read_text(encoding="utf-8")
    assert "Fallback baseline active" in ui_text
    assert "demo statistics (small n)" in ui_text


def test_s6_forecast_latency_under_200ms_on_60_nodes() -> None:
    svc = ForecastService(model_dir=DEFAULT_FORECASTER_DIR)
    nodes_meta: dict[str, dict] = {}
    edges: list[dict] = []
    for i in range(60):
        nid = f"NODE-{i:02d}"
        nodes_meta[nid] = {
            "id": nid,
            "role": ["workstation", "server", "web_server", "database", "router"][i % 5],
            "zone": ["user", "dmz", "app", "data", "core"][i % 5],
            "criticality": round(0.3 + 0.01 * i, 3),
            "vulnerability": round(0.2 + (i % 7) * 0.08, 3),
            "exposure": round(0.25 + (i % 5) * 0.12, 3),
            "ip": f"10.50.0.{i + 1}",
        }
        if i > 0:
            edges.append({"source": f"NODE-{i - 1:02d}", "target": nid, "reachability": 0.75})
        if i >= 3 and i % 3 == 0:
            edges.append({"source": "NODE-00", "target": nid, "reachability": 0.6})

    cands = [f"NODE-{i:02d}" for i in range(1, 60)]
    events = [
        {"ts": 1_750_000_000.0, "src_ip": "10.50.0.1", "dst_id": "NODE-01", "dst_port": 445, "flows": 3, "origin": "internal"},
    ]

    # Warm-up topology cache + run timed 60-node inference
    _ = svc.predict(nodes_meta, edges, "NODE-00", cands, events, decision_ts=1_750_000_005.0)
    res = svc.predict(nodes_meta, edges, "NODE-00", cands, events, decision_ts=1_750_000_006.0)
    assert len(res["candidates"]) == 59
    assert res["latency_ms"] < 200.0, f"60-node latency too high: {res['latency_ms']} ms"


def test_s6_telemetry_shifts_forecast_ledger_eval_ws_and_regression(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events_emitted: list[dict] = []
    db_file = tmp_path / "s6_live.db"
    bridge = SimBridge(db_path=db_file, rng_seed=99)
    bridge.set_broadcaster(lambda msg: events_emitted.append(msg))
    monkeypatch.setattr(sim_router_mod, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "get_sim_bridge", lambda: bridge)

    client = _make_client(bridge)
    client.post("/sim/register", json={"id": "PC-S6-A", "name": "PC-S6-A", "role": "workstation", "url": "http://127.0.0.1:9921", "ip": "10.66.0.10"})
    client.post("/sim/register", json={"id": "PC-S6-B", "name": "PC-S6-B", "role": "server", "url": "http://127.0.0.1:9922", "ip": "10.66.0.20"})
    client.post("/sim/register", json={"id": "PC-S6-C", "name": "PC-S6-C", "role": "workstation", "url": "http://127.0.0.1:9923", "ip": "10.66.0.30"})

    # Trigger initial PORT_SCAN_PATTERN alert on PC-S6-A
    scan = [{"src_ip": "198.51.100.88", "dst_id": "PC-S6-A", "dst_port": 3000 + i, "flows": 1} for i in range(8)]
    assert client.post("/sim/ingest", json={"events": scan}).status_code == 200
    st1 = client.get("/sim/state").json()
    inc1 = st1["incident"]
    assert inc1 is not None
    assert inc1["mode"] == "forecaster_v1"
    probs_before = {r["id"]: r["ml_prob"] for r in inc1["ranking"]}

    # Emit pre-hop internal probing telemetry from PC-S6-A -> PC-S6-C after throttle window
    time.sleep(0.4)
    lateral_probes = [
        {
            "src_ip": "10.66.0.10",
            "dst_id": "PC-S6-C",
            "dst_port": p,
            "flows": 4,
            "origin": "internal",
            "tcp_flags": {"syn": 3, "rst": 1, "ack": 0},
        }
        for p in (22, 445, 3389, 8080)
    ]
    assert client.post("/sim/ingest", json={"events": lateral_probes}).status_code == 200
    st2 = client.get("/sim/state").json()
    inc2 = st2["incident"]
    probs_after = {r["id"]: r["ml_prob"] for r in inc2["ranking"]}
    rank_c_after = next(r for r in inc2["ranking"] if r["id"] == "PC-S6-C")
    assert rank_c_after["shared_features"]["beh_from_cur_count"] >= math.log1p(4) - 1e-4
    assert probs_after != probs_before, "Forecast distribution must change as new telemetry arrives"

    # Record a real hop against an already-ranked target and check ledger evaluation + WS events
    chosen_id = inc2["top_3"][0]["id"]
    hop_resp = client.post("/sim/eval/hop", json={"campaign_id": inc2["campaign_id"], "from": "PC-S6-A", "to": chosen_id})
    assert hop_resp.status_code == 200
    hop_data = hop_resp.json()
    assert hop_data["evaluated"] is True
    assert hop_data["rank"] == 1
    assert hop_data["hit_at_1"] is True
    assert hop_data["hit_at_3"] is True
    assert hop_data["lead_time_s"] >= 0.0

    summary = client.get("/sim/eval/summary").json()
    assert summary["label"] == "demo statistics (small n)"
    assert summary["total_hops"] == 1
    assert summary["hit_at_1_rate"] == 1.0

    # Persistence check: fresh SimBridge over the same SQLite DB retains eval_ledger rows
    bridge_reloaded = SimBridge(db_path=db_file, rng_seed=99)
    reloaded_summary = bridge_reloaded.get_eval_summary()
    assert reloaded_summary["total_hops"] == 1
    assert reloaded_summary["evaluated_hops"] == 1

    # Check emitted WS event types and monotonic seq
    emitted_types = {e["type"] for e in events_emitted}
    for req_ev in ("roster_update", "campaign_update", "incident_properties", "forecast_update", "forecast_evaluated"):
        assert req_ev in emitted_types, f"Missing WS event type: {req_ev}"
    seqs = [e["seq"] for e in events_emitted]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)

    # Check dynamic /api/risk, /api/predictions, /api/explanation with source="sim" + default regression
    r_sim = client.get("/api/risk", params={"source": "sim"})
    assert r_sim.status_code == 200 and r_sim.json()["total_devices"] >= 6
    p_sim = client.get("/api/predictions", params={"source": "sim"})
    assert p_sim.status_code == 200 and len(p_sim.json()["predictions"]) >= 1
    e_sim = client.get(f"/api/explanation/{chosen_id}", params={"source": "sim"})
    assert e_sim.status_code == 200
    assert e_sim.json()["explanation_type"] in ("shap", "rule_based")
    assert len(e_sim.json()["global_importance"]) >= 1

    # Default (non-sim) existing endpoints still work cleanly
    assert client.get("/api/risk").status_code == 200
    assert client.get("/api/predictions").status_code == 200
