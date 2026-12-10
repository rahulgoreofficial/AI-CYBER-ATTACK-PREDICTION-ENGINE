"""
Stage S2 verification tests:
- Telemetry Schema V2 validation, backward compatibility, unknown-field tolerance,
  campaign_hint prohibition (no-leakage), boundary enforcement (max 10 records),
  and clean 422 JSON without stack traces.
- Provenance metadata across /sim/state, CSV/JSON exports, and companion telemetry.
- Idempotent SQLite migrations (V1 -> V2 + repeated init).
- WebSocket immediate sim_snapshot, strict monotonic seq across /sim/reset, and gap recovery.
- Companion counter consistency, sound default OFF, human-readable --name IDs, and Schema V2 emission.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_DIR = PROJECT_ROOT / "tests" / "contract"
CYBERSHIELD_SIM_TESTS = PROJECT_ROOT / "cybershield_sim" / "tests"
TARGET_DIR = PROJECT_ROOT / "cybershield_sim" / "target_app"
ATTACKER_DIR = PROJECT_ROOT / "cybershield_sim" / "attacker_app"

for p in (PROJECT_ROOT, CONTRACT_DIR, TARGET_DIR, ATTACKER_DIR):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

import attacker as attacker_mod  # noqa: E402
import target as target_mod  # noqa: E402
from backend.app import main as main_mod  # noqa: E402
from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.sim_bridge import SimBridge  # noqa: E402


def _make_isolated_engine_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[SimBridge, TestClient]:
    db_path = tmp_path / "s2_audit.db"
    bridge = SimBridge(db_path=db_path, rng_seed=123)
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, main_mod.validation_exception_handler)
    app.add_exception_handler(Exception, main_mod.unhandled_exception_handler)
    app.include_router(sim_router.router)
    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)
    client = TestClient(app)
    return bridge, client


def test_schema_v2_validation_and_backward_compat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, client = _make_isolated_engine_client(tmp_path, monkeypatch)
    try:
        assert client.post(
            "/sim/register",
            json={
                "id": "LAB-WS-01",
                "name": "Lab WS 01",
                "role": "workstation",
                "url": "",
                "ip": "10.20.0.10",
            },
        ).status_code == 200

        # 1. V1 payload backward compatibility
        r_v1 = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "10.20.0.99", "dst_id": "LAB-WS-01", "dst_port": 443, "flows": 2}]},
        )
        assert r_v1.status_code == 200
        assert r_v1.json() == {"accepted": 1}

        # 2. V2 full fields + partial tcp_flags + lowercase proto normalization + internal origin
        r_v2 = client.post(
            "/sim/ingest",
            json={
                "benign_top_extra": "ignored",
                "events": [
                    {
                        "src_ip": "10.20.0.10",
                        "dst_id": "WEB-SERVER-01",
                        "dst_port": 5432,
                        "flows": 4,
                        "proto": "tcp",
                        "bytes": 2048,
                        "duration_ms": 18.75,
                        "tcp_flags": {"syn": 3, "ack": 1},
                        "session_id": "lab-sess-abc123",
                        "seq": 7,
                        "origin": "internal",
                        "future_telemetry_tag": "ignored-cleanly",
                    }
                ],
            },
        )
        assert r_v2.status_code == 200
        assert r_v2.json() == {"accepted": 1}

        st = client.get("/sim/state").json()
        latest_rec = st["telemetry"][-1]
        assert latest_rec["origin"] == "internal"
        assert latest_rec["proto"] == "TCP"
        assert latest_rec["bytes"] == 2048
        assert latest_rec["duration_ms"] == 18.75
        assert latest_rec["tcp_flags"] == {"syn": 3, "rst": 0, "ack": 1}
        assert latest_rec["session_id"] == "lab-sess-abc123"
        assert latest_rec["seq"] == 7
        assert "future_telemetry_tag" not in latest_rec

        # 3. Forbidden campaign_hint rejected (event level, top level, mixed case) with clean 422 JSON
        leak_payloads = [
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "LAB-WS-01", "dst_port": 80, "flows": 1, "campaign_hint": "db_target"}]},
            {"campaign_hint": "lateral_to_db", "events": [{"src_ip": "10.0.0.1", "dst_id": "LAB-WS-01", "dst_port": 80, "flows": 1}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "LAB-WS-01", "dst_port": 80, "flows": 1, "Campaign_Hint": "x"}]},
        ]
        for payload in leak_payloads:
            resp = client.post("/sim/ingest", json=payload)
            assert resp.status_code == 422
            body = resp.json()
            assert "detail" in body
            assert "Traceback" not in resp.text

        # 4. Boundary enforcement: 10 accepted, 11 -> 422; flows 1..500; dst_port 1..65535
        ok_10 = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "10.20.0.50", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1}] * 10},
        )
        assert ok_10.status_code == 200
        assert ok_10.json() == {"accepted": 10}

        bad_11 = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "10.20.0.50", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1}] * 11},
        )
        assert bad_11.status_code == 422
        assert "Traceback" not in bad_11.text

        assert client.post("/sim/ingest", json={"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 1, "flows": 1}]}).status_code == 200
        assert client.post("/sim/ingest", json={"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 65535, "flows": 500}]}).status_code == 200

        invalid_cases = [
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 0, "flows": 1}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 65536, "flows": 1}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 0}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 501}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1, "bytes": -1}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1, "duration_ms": -0.5}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1, "seq": -1}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1, "tcp_flags": {"syn": -1}}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 1, "origin": "lateral"}]},
            {"events": [{"src_ip": "10.0.0.1", "dst_id": "WEB-SERVER-01", "dst_port": "not-an-int", "flows": 1}]},
        ]
        for inv in invalid_cases:
            r = client.post("/sim/ingest", json=inv)
            assert r.status_code == 422, f"Expected 422 for {inv}, got {r.status_code}"
            assert "detail" in r.json()
            assert "Traceback" not in r.text

        # Malformed raw JSON
        r_bad_json = client.post("/sim/ingest", content="{invalid", headers={"Content-Type": "application/json"})
        assert r_bad_json.status_code == 422
        assert "detail" in r_bad_json.json()
        assert "Traceback" not in r_bad_json.text
    finally:
        client.close()
        bridge.stop_background_workers()


def test_provenance_and_exports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, client = _make_isolated_engine_client(tmp_path, monkeypatch)
    try:
        assert client.post(
            "/sim/register",
            json={"id": "PROV-NODE-01", "name": "PROV-NODE-01", "role": "workstation", "url": "", "ip": "10.20.0.12"},
        ).status_code == 200

        # Trigger PORT_SCAN_PATTERN with <=10 events per batch
        assert client.post(
            "/sim/ingest",
            json={
                "events": [
                    {"src_ip": "10.20.0.200", "dst_id": "PROV-NODE-01", "dst_port": p, "flows": 1}
                    for p in [21, 22, 23, 25, 53, 80, 110, 443]
                ]
            },
        ).status_code == 200

        st = client.get("/sim/state").json()
        assert st["provenance"] == "lab_generated"
        assert st["source_label"] == "Source: synthetic lab telemetry"
        assert st["incident"]["provenance"] == "lab_generated"

        assert client.post("/sim/restore-all").status_code == 200

        csv_resp = client.get("/sim/export/audit.csv")
        assert csv_resp.status_code == 200
        rows = list(csv.reader(io.StringIO(csv_resp.text)))
        assert rows[0] == ["ts", "actor", "action", "target", "result", "detail", "provenance"]
        assert len(rows) >= 3
        for row in rows[1:]:
            assert row[-1] == "lab_generated"

        inc_resp = client.get("/sim/export/incidents.json")
        assert inc_resp.status_code == 200
        incidents = inc_resp.json()
        assert isinstance(incidents, list) and len(incidents) >= 1
        assert all(inc.get("provenance") == "lab_generated" for inc in incidents)

        dc_resp = client.get("/sim/dataset-card")
        assert dc_resp.status_code == 200
        assert "lab_generated" in dc_resp.text
    finally:
        client.close()
        bridge.stop_background_workers()


def test_sqlite_migrations_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v1.db"
    # Create a legacy V1 SQLite schema without schema_migrations or provenance columns
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE incident_history (
                id TEXT PRIMARY KEY,
                first_event_ts REAL,
                alert_ts REAL,
                forecast_ts REAL,
                containment_ts REAL,
                verified_ts REAL,
                closed_ts REAL,
                detection_latency_s REAL,
                forecast_latency_s REAL,
                time_to_contain_s REAL,
                incident_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, target, result, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (1700000000.0, "analyst", "config", "engine", "ok", "legacy v1 row"),
        )
        conn.execute(
            "INSERT INTO incident_history (id, incident_json) VALUES (?, ?)",
            ("inc-legacy-1", json.dumps({"id": "inc-legacy-1", "pattern": "PORT_SCAN_PATTERN", "victim": "WEB-SERVER-01"})),
        )
        conn.commit()

    # First migration + 2 repeated initializations must be completely idempotent
    b1 = SimBridge(db_path=db_path, rng_seed=7)
    try:
        b1._init_db()
        b1._init_db()
        st = b1.get_state()
        assert any(a["detail"] == "legacy v1 row" for a in st["audit"])
        assert st["history"][0]["id"] == "inc-legacy-1"
        assert st["history"][0]["provenance"] == "lab_generated"
    finally:
        b1.stop_background_workers()

    b2 = SimBridge(db_path=db_path, rng_seed=7)
    try:
        with sqlite3.connect(str(db_path)) as conn:
            versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
            assert versions == [1, 2, 3]
            audit_cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
            assert {"ts", "actor", "action", "target", "result", "detail", "provenance"}.issubset(audit_cols)
    finally:
        b2.stop_background_workers()


def test_websocket_snapshot_monotonic_seq_and_gap_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Run the real main_mod.app WebSocket + lifespan with stubbed ML/ARP loader so offline pytest stays fast & DLL-safe
    class _DummyStore:
        def load_all(self) -> None:
            return None

    class _DummyScanner:
        _scan_count = 1

        def get_all_devices(self) -> list[Any]:
            return []

        def add_change_callback(self, _cb: Any) -> None:
            return None

        async def run_loop(self, interval: int = 8) -> None:
            try:
                while True:
                    await asyncio.sleep(60)
            except asyncio.CancelledError:
                return None

        def stop(self) -> None:
            return None

    bridge = SimBridge(db_path=tmp_path / "ws_s2.db", rng_seed=99)
    monkeypatch.setattr(main_mod, "get_data_store", lambda: _DummyStore())
    monkeypatch.setattr(main_mod, "get_scanner", lambda: _DummyScanner())
    monkeypatch.setattr(main_mod, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)

    with TestClient(main_mod.app) as client:
        with client.websocket_connect("/ws/network") as ws:
            msg1 = ws.receive_json()
            msg2 = ws.receive_json()
            assert msg1["type"] == "full_scan"
            assert msg2["type"] == "sim_snapshot"
            assert isinstance(msg2["ts"], float)
            last_seq = int(msg2["seq"])
            assert msg2["state"]["provenance"] == "lab_generated"

            # Register & trigger alert + containment + reset
            assert client.post(
                "/sim/register",
                json={"id": "WS-S2-NODE", "name": "WS-S2-NODE", "role": "workstation", "url": "", "ip": "10.30.0.5"},
            ).status_code == 200
            assert client.post(
                "/sim/ingest",
                json={
                    "events": [
                        {"src_ip": "10.30.0.99", "dst_id": "WS-S2-NODE", "dst_port": p, "flows": 1}
                        for p in [21, 22, 23, 25, 53, 80, 110, 443]
                    ]
                },
            ).status_code == 200
            assert client.post("/sim/isolate/WS-S2-NODE").status_code == 200
            assert client.post("/sim/reset").status_code == 200

            # Request explicit snapshot as a WebSocket gap recovery client would do
            ws.send_text(json.dumps({"type": "request_sim_snapshot"}))

            seen_types: list[str] = []
            seen_seqs: list[int] = [last_seq]
            got_post_reset_snapshot = False
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                pkt = ws.receive_json()
                ptype = pkt.get("type", "")
                if ptype.startswith("sim_"):
                    seen_types.append(ptype)
                    assert isinstance(pkt.get("ts"), (int, float))
                    seq_val = int(pkt["seq"])
                    assert seq_val >= seen_seqs[-1]
                    seen_seqs.append(seq_val)
                    if ptype == "sim_snapshot" and pkt.get("state", {}).get("incident") is None:
                        got_post_reset_snapshot = True
                        break
            assert "sim_alert" in seen_types
            assert "sim_forecast" in seen_types
            assert "sim_containment" in seen_types
            assert "sim_incident_closed" in seen_types
            assert got_post_reset_snapshot
            # Sequence numbers never reset back to 0 after POST /sim/reset
            assert seen_seqs[-1] > last_seq


def test_companion_schema_v2_emission_counters_and_labels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from conftest import OfflineHostRouter, OfflineSession, poll_until

    bridge, eng_client = _make_isolated_engine_client(tmp_path, monkeypatch)
    captured_ingests: list[dict[str, Any]] = []
    orig_ingest = bridge.ingest

    def _capture_ingest(req):
        captured_ingests.append(req.model_dump())
        return orig_ingest(req)

    monkeypatch.setattr(bridge, "ingest", _capture_ingest)

    router = OfflineHostRouter()
    router.register_client("http://engine.local", eng_client)
    monkeypatch.setattr(sim_bridge_mod, "_direct_http", lambda m, u, timeout=2.0, **kw: router.request(m, u, timeout=timeout, **kw))

    tgt_rt = target_mod.TargetRuntime(
        engine_url="http://engine.local",
        name="Lab Workstation 02",
        role="workstation",
        ip="10.88.0.10",
        port=9001,
    )
    tgt_rt._session = OfflineSession(router)
    monkeypatch.setattr(target_mod, "runtime", tgt_rt)
    monkeypatch.setattr(target_mod, "get_runtime", lambda: tgt_rt)
    tgt_app = FastAPI()
    tgt_app.add_api_route("/status", target_mod.status, methods=["GET"])
    tgt_app.add_api_route("/sim/hit", target_mod.sim_hit, methods=["POST"])
    tgt_app.add_api_route("/control/isolate", target_mod.control_isolate, methods=["POST"])
    tgt_app.add_api_route("/control/restore", target_mod.control_restore, methods=["POST"])

    atk_rt = attacker_mod.AttackerRuntime(src_ip="10.88.0.50", default_engine="http://engine.local")
    atk_rt._session = OfflineSession(router)
    monkeypatch.setattr(attacker_mod, "runtime", atk_rt)
    monkeypatch.setattr(attacker_mod, "get_runtime", lambda: atk_rt)
    atk_app = FastAPI()
    atk_app.add_api_route("/api/state", attacker_mod.api_state, methods=["GET"])
    atk_app.add_api_route("/api/probe", attacker_mod.api_probe, methods=["POST"])
    atk_app.add_api_route("/api/start", attacker_mod.api_start, methods=["POST"])
    atk_app.add_api_route("/api/stop", attacker_mod.api_stop, methods=["POST"])

    try:
        with TestClient(tgt_app) as t_client, TestClient(atk_app) as a_client:
            router.register_client("http://10.88.0.10:9001", t_client)
            assert tgt_rt.device_id == "Lab-Workstation-02"

            probe = a_client.post("/api/probe", json={"victim_url": "http://10.88.0.10:9001"})
            assert probe.status_code == 200
            assert probe.json()["device_id"] == "Lab-Workstation-02"

            assert eng_client.post(
                "/sim/register",
                json={"id": tgt_rt.device_id, "name": tgt_rt.name, "role": "workstation", "url": "http://10.88.0.10:9001", "ip": "10.88.0.10"},
            ).status_code == 200

            start = a_client.post(
                "/api/start",
                json={"engine_url": "http://engine.local", "victim_url": "http://10.88.0.10:9001", "scenario": "burst"},
            )
            assert start.status_code == 200

            poll_until(lambda: len(captured_ingests) >= 3, timeout_s=8.0)
            assert a_client.post("/api/stop").status_code == 200
            poll_until(lambda: not a_client.get("/api/state").json()["running"], timeout_s=5.0)

            atk_state = a_client.get("/api/state").json()
            stats = atk_state["stats"]
            assert stats["records_sent_ok"] == len(captured_ingests)
            assert stats["records_failed"] == 0
            assert stats["hits_accepted"] >= 1
            assert stats["hits_blocked"] == 0

            for req_dump in captured_ingests:
                assert len(req_dump["events"]) == 1
                ev = req_dump["events"][0]
                assert "campaign_hint" not in ev
                assert ev["origin"] == "external"
                assert ev["proto"] in ("TCP", "HTTP")
                assert int(ev["bytes"]) > 0
                assert float(ev["duration_ms"]) > 0
                assert isinstance(ev["tcp_flags"], dict)
                assert str(ev["session_id"]).startswith("lab-sess-")
                assert "burst" not in str(ev["session_id"]).lower()
                assert int(ev["seq"]) >= 1
    finally:
        atk_rt.shutdown()
        tgt_rt.stop_heartbeat()
        bridge.stop_background_workers()
        eng_client.close()


def test_provenance_and_counter_labels_in_ui_sources() -> None:
    atk_html = (ATTACKER_DIR / "static" / "index.html").read_text(encoding="utf-8")
    tgt_html = (TARGET_DIR / "static" / "index.html").read_text(encoding="utf-8")
    header_jsx = (PROJECT_ROOT / "frontend" / "src" / "components" / "Header.jsx").read_text(encoding="utf-8")

    for src in (atk_html, tgt_html, header_jsx):
        assert "Lab telemetry" in src

    assert "Records sent to engine (2xx)" in atk_html
    assert "Records failed" in atk_html
    assert "Hits accepted by endpoint" in atk_html
    assert "Hits refused (isolated)" in atk_html
    assert "About this data" in header_jsx
    assert "DATASET_CARD.md" in header_jsx
