"""API contract, regression, and WebSocket ordering tests for CyberShield AI main engine."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import tempfile
import threading
import pytest
import websockets

from _sim_test_harness import (  # noqa: E402
    LOGS_DIR,
    free_port,
    http_req,
    spawn_backend,
)


@pytest.fixture(scope="module")
def live_backend():
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_contract_"))
    port = free_port()
    db_path = tmpdir / "sim_audit.db"
    log_path = LOGS_DIR / "contract_backend.log"
    proc = spawn_backend(port=port, db_path=db_path, log_path=log_path)
    base_url = f"http://127.0.0.1:{port}"
    try:
        yield base_url, port
    finally:
        proc.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_preexisting_api_regressions(live_backend) -> None:
    base_url, _ = live_backend

    health = http_req("GET", f"{base_url}/health")
    assert health.status_code == 200
    h_json = health.json()
    assert h_json["status"] == "healthy"
    assert h_json["models_loaded"] is True
    assert h_json["data_loaded"] is True
    assert h_json["window_count"] > 0

    net = http_req("GET", f"{base_url}/api/network", params={"source": "campus"})
    assert net.status_code == 200
    assert len(net.json()["nodes"]) == 21
    assert len(net.json()["edges"]) > 0

    risk = http_req("GET", f"{base_url}/api/risk", params={"source": "campus"})
    assert risk.status_code == 200
    assert risk.json()["total_devices"] == 21

    pred = http_req("GET", f"{base_url}/api/predictions", params={"source": "campus", "top_k": 5})
    assert pred.status_code == 200
    assert len(pred.json()["predictions"]) == 5

    tl = http_req("GET", f"{base_url}/api/timeline")
    assert tl.status_code == 200
    assert tl.json()["total_windows"] > 0

    ev = http_req("GET", f"{base_url}/api/evaluation")
    assert ev.status_code == 200
    assert len(ev.json()["models"]) >= 3

    expl = http_req("GET", f"{base_url}/api/explanation/WEB-SERVER-01")
    assert expl.status_code == 200
    assert expl.json()["device_id"] == "WEB-SERVER-01"

    rec = http_req("GET", f"{base_url}/api/recommendations/WEB-SERVER-01")
    assert rec.status_code == 200
    assert rec.json()["device_id"] == "WEB-SERVER-01"
    assert rec.json()["total"] >= 1

    ap = http_req("GET", f"{base_url}/api/attack-path/WEB-SERVER-01")
    assert ap.status_code == 200
    assert ap.json()["device_id"] == "WEB-SERVER-01"

    analyze = http_req("POST", f"{base_url}/api/analyze", json={"model": "xgboost", "top_k": 5})
    assert analyze.status_code == 200
    a_json = analyze.json()
    assert a_json["status"] == "completed"
    assert len(a_json["predictions"]) == 5
    assert len(a_json["risk_scores"]) > 0

    lan_status = http_req("GET", f"{base_url}/api/network/lan-devices/stream-status")
    assert lan_status.status_code == 200
    assert "online_devices" in lan_status.json()

    lan = http_req("GET", f"{base_url}/api/network/lan-devices", timeout=25.0)
    assert lan.status_code == 200
    assert "devices" in lan.json()


def test_sim_api_contract_and_error_handling(live_backend) -> None:
    base_url, _ = live_backend

    # Reset cleanly before contract checks
    assert http_req("POST", f"{base_url}/sim/reset").status_code == 200

    # Local stub endpoint supporting /status and /control/*
    stub_state = {"mode": "normal", "blocked": 0}
    stub_port = free_port()

    class _StubHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/status":
                body = json.dumps({"sim_demo_victim": True, **stub_state}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/control/isolate":
                stub_state["mode"] = "isolated"
                stub_state["blocked"] = 4
            elif self.path == "/control/restore":
                stub_state["mode"] = "normal"
                stub_state["blocked"] = 0
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", stub_port), _StubHandler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # POST /sim/register valid & invalid
        reg = http_req(
            "POST",
            f"{base_url}/sim/register",
            json={
                "id": "CONTRACT-VICTIM-01",
                "name": "Contract Victim",
                "role": "workstation",
                "url": f"http://127.0.0.1:{stub_port}",
                "ip": "127.0.0.1",
            },
        )
        assert reg.status_code == 200
        assert reg.json() == {"state": "normal"}

        bad_url = http_req(
            "POST",
            f"{base_url}/sim/register",
            json={"id": "BAD-URL", "role": "workstation", "url": "http://user:pass@127.0.0.1:9999"},
        )
        assert bad_url.status_code == 400
        assert "detail" in bad_url.json()

        bad_schema = http_req("POST", f"{base_url}/sim/register", json={"role": "workstation"})
        assert bad_schema.status_code == 422
        assert "detail" in bad_schema.json()
        assert "Traceback" not in bad_schema.text

        # GET /sim/ping preflight health & identity check
        ping_pre = http_req("GET", f"{base_url}/sim/ping")
        assert ping_pre.status_code == 200
        pj = ping_pre.json()
        assert pj["ok"] is True
        assert pj["service"] == "cybershield-engine"
        assert "lan_ip" in pj and "port" in pj
        assert isinstance(pj["server_time"], (int, float))

        # Malformed JSON -> clean 422 JSON without traceback
        malformed = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            data="{bad json",
            headers={"Content-Type": "application/json"},
        )
        assert malformed.status_code == 422
        assert "detail" in malformed.json()
        assert "Traceback" not in malformed.text

        # Bounds checks on /sim/ingest (Schema V2 max 10 records per request)
        too_many = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={"events": [{"src_ip": "10.0.0.1", "dst_id": "CONTRACT-VICTIM-01", "dst_port": 80, "flows": 1}] * 11},
        )
        assert too_many.status_code == 422
        assert "detail" in too_many.json()

        bad_port = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={"events": [{"src_ip": "10.0.0.1", "dst_id": "CONTRACT-VICTIM-01", "dst_port": 70000, "flows": 1}]},
        )
        assert bad_port.status_code == 422

        bad_flows = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={"events": [{"src_ip": "10.0.0.1", "dst_id": "CONTRACT-VICTIM-01", "dst_port": 80, "flows": 501}]},
        )
        assert bad_flows.status_code == 422

        # Unknown destination accepted & ignored without false incident (<= 10 per request)
        unknown_ing_1 = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={"events": [{"src_ip": "10.0.0.99", "dst_id": "NON-EXISTENT-HOST", "dst_port": p, "flows": 1} for p in range(1, 11)]},
        )
        assert unknown_ing_1.status_code == 200
        assert unknown_ing_1.json() == {"accepted": 10}
        unknown_ing_2 = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={"events": [{"src_ip": "10.0.0.99", "dst_id": "NON-EXISTENT-HOST", "dst_port": p, "flows": 1} for p in range(11, 20)]},
        )
        assert unknown_ing_2.status_code == 200
        assert unknown_ing_2.json() == {"accepted": 9}
        assert http_req("GET", f"{base_url}/sim/state").json()["incident"] is None

        # Valid boundary values trigger PORT_SCAN_PATTERN
        ing = http_req(
            "POST",
            f"{base_url}/sim/ingest",
            json={
                "events": [
                    {"src_ip": "10.5.5.5", "dst_id": "CONTRACT-VICTIM-01", "dst_port": p, "flows": 1}
                    for p in [1, 22, 80, 443, 445, 3389, 8080, 65535]
                ]
            },
        )
        assert ing.status_code == 200
        assert ing.json() == {"accepted": 8}

        state_resp = http_req("GET", f"{base_url}/sim/state")
        assert state_resp.status_code == 200
        st = state_resp.json()
        for key in [
            "now", "seq", "config", "devices", "edges", "incident", "alerts",
            "audit", "metrics", "history", "telemetry", "risk_path", "source_node",
            "generator_rate_rps", "source_label", "last_telemetry_ts", "engine_lan_ip", "engine_port",
        ]:
            assert key in st, f"Missing key {key} in /sim/state"
        assert st["last_telemetry_ts"] is not None
        assert st["source_label"] == "Source: synthetic lab telemetry"
        assert st["incident"]["pattern"] == "PORT_SCAN_PATTERN"
        assert st["incident"]["predicted"] is not None
        assert len(st["incident"]["top_3"]) >= 1
        assert "suggested mapping" in st["incident"]["mapping_status"]

        # Compatibility routes with source=sim must separate virtual vs registered endpoint cleanly
        sim_net = http_req("GET", f"{base_url}/api/network", params={"source": "sim"}).json()
        ids = {n["id"]: n for n in sim_net["nodes"]}
        assert "CONTRACT-VICTIM-01" in ids
        assert ids["CONTRACT-VICTIM-01"]["virtual"] is False
        assert ids["WEB-SERVER-01"]["virtual"] is True

        sim_expl = http_req("GET", f"{base_url}/api/explanation/CONTRACT-VICTIM-01", params={"source": "sim"}).json()
        assert sim_expl["explanation_type"] in ("shap", "rule_based")

        sim_ap = http_req("GET", f"{base_url}/api/attack-path/CONTRACT-VICTIM-01", params={"source": "sim"}).json()
        assert any(step.get("path_kind") in ("observed", "forecast") for step in sim_ap["path"])

        # /sim/config valid & invalid
        cfg = http_req("POST", f"{base_url}/sim/config", json={"mode": "top_ranked", "auto_isolate": False})
        assert cfg.status_code == 200
        assert cfg.json()["mode"] == "top_ranked"

        bad_cfg = http_req("POST", f"{base_url}/sim/config", json={"mode": "magic_oracle"})
        assert bad_cfg.status_code == 400
        assert "detail" in bad_cfg.json()

        # Unknown device -> 404
        assert http_req("POST", f"{base_url}/sim/isolate/NO-SUCH-NODE").status_code == 404
        assert http_req("POST", f"{base_url}/sim/restore/NO-SUCH-NODE").status_code == 404
        assert http_req("POST", f"{base_url}/sim/verify/NO-SUCH-NODE").status_code == 404

        # Isolate + stub reconciliation + verify match
        iso = http_req("POST", f"{base_url}/sim/isolate/CONTRACT-VICTIM-01")
        assert iso.status_code == 200
        assert iso.json()["state"] == "isolated"

        # Wait briefly for background _push_endpoint or set explicitly if fast
        from _sim_test_harness import wait_until
        wait_until(lambda: stub_state["mode"] == "isolated", timeout_s=4.0, description="stub isolated")

        ver = http_req("POST", f"{base_url}/sim/verify/CONTRACT-VICTIM-01")
        assert ver.status_code == 200
        vj = ver.json()
        assert vj["verified"] is True
        assert vj["engine_state"] == "isolated"
        assert vj["endpoint_mode"] == "isolated"
        assert vj["blocked_attempts"] == 4

        # Stub drift -> verify detects mismatch honestly
        stub_state["mode"] = "normal"
        ver_mismatch = http_req("POST", f"{base_url}/sim/verify/CONTRACT-VICTIM-01")
        assert ver_mismatch.status_code == 200
        assert ver_mismatch.json()["verified"] is False

        # Restore-all & exports
        assert http_req("POST", f"{base_url}/sim/restore-all").status_code == 200
        csv_resp = http_req("GET", f"{base_url}/sim/export/audit.csv")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers.get("content-type", "")
        assert "ts,actor,action,target,result,detail" in csv_resp.text.splitlines()[0]

        inc_json_resp = http_req("GET", f"{base_url}/sim/export/incidents.json")
        assert inc_json_resp.status_code == 200
        assert isinstance(inc_json_resp.json(), list)
        assert len(inc_json_resp.json()) >= 1
    finally:
        server.shutdown()
        server.server_close()


def test_websocket_monotonic_seq_and_events(live_backend) -> None:
    base_url, port = live_backend
    assert http_req("POST", f"{base_url}/sim/reset").status_code == 200
    http_req(
        "POST",
        f"{base_url}/sim/register",
        json={"id": "WS-VICTIM-01", "name": "WS Victim", "role": "workstation", "ip": "127.0.0.2"},
    )

    async def _run_ws() -> tuple[list[dict], list[int]]:
        uri = f"ws://127.0.0.1:{port}/ws/network"
        msgs: list[dict] = []
        seqs: list[int] = []
        async with websockets.connect(uri, proxy=None) as ws:
            # Read initial full_scan + sim_snapshot
            for _ in range(2):
                raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
                parsed = json.loads(raw)
                msgs.append(parsed)
                if "seq" in parsed:
                    seqs.append(int(parsed["seq"]))

            # Trigger alert + forecast + isolate + restore_all
            await asyncio.to_thread(
                http_req,
                "POST",
                f"{base_url}/sim/ingest",
                json={
                    "events": [
                        {"src_ip": "10.9.9.9", "dst_id": "WS-VICTIM-01", "dst_port": p, "flows": 1}
                        for p in range(20, 30)
                    ]
                },
            )
            await asyncio.to_thread(http_req, "POST", f"{base_url}/sim/isolate/WS-VICTIM-01")
            await asyncio.to_thread(http_req, "POST", f"{base_url}/sim/restore-all")

            # Also test snapshot request handshake
            await ws.send(json.dumps({"type": "request_sim_snapshot"}))

            deadline = asyncio.get_running_loop().time() + 6.0
            seen_types = {m.get("type") for m in msgs}
            while asyncio.get_running_loop().time() < deadline:
                if {"sim_alert", "sim_forecast", "sim_containment", "sim_incident_closed"}.issubset(seen_types) and seen_types.intersection({"sim_snapshot"}):
                    break
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=0.6)
                except asyncio.TimeoutError:
                    continue
                parsed = json.loads(raw)
                msgs.append(parsed)
                seen_types.add(parsed.get("type"))
                if parsed.get("type", "").startswith("sim_") and "seq" in parsed:
                    seqs.append(int(parsed["seq"]))
            return msgs, seqs

    msgs, seqs = asyncio.run(_run_ws())
    msg_types = {m.get("type") for m in msgs}
    assert "full_scan" in msg_types
    assert "sim_snapshot" in msg_types
    assert "sim_alert" in msg_types
    assert "sim_forecast" in msg_types
    assert "sim_containment" in msg_types
    assert "sim_incident_closed" in msg_types
    # Strict monotonic increase for broadcast sim_* sequence numbers except repeated snapshot on equal state
    assert len(seqs) >= 5
    for prev_s, next_s in zip(seqs, seqs[1:]):
        assert next_s >= prev_s
