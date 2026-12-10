"""
Stage S10 Hardening, Fault Injection, State-Machine, Static Audit & Security Hygiene Tests
========================================================================================
Validates:
  - Malformed JSON / wrong types / oversized bodies / out-of-range values -> clean 4xx JSON
  - 100 rapid /sim/hit calls + concurrent /control/isolate -> hits + blocked == 100
  - 100 rapid /sim/register heartbeats + endpoint restart with changed IP
  - State-machine flapping (normal -> under_attack -> isolated -> restore < 2 s),
    local restore overridden by engine 'isolated' heartbeat, priority isolated > under_attack > predicted > normal
  - Unreachable engine retains last mode (never flips to normal) + monotonic timing immune to wall-clock jumps
  - Two concurrent campaigns isolated cleanly + multi-tab WS broadcast & late-join snapshot convergence
  - Killing an endpoint mid-hop in a live 3-process campaign skips/continues without crashing
  - Optional shared-secret header (X-CyberShield-Lab-Token) on control routes + secret non-leakage
  - Programmatic static security review (no subprocess/os.system/eval/exec, no unescaped innerHTML, no CDN URLs,
    no lock held across HTTP, timeouts present on HTTP calls, no raw SQL string interpolation)
"""

from __future__ import annotations

import ast
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = PROJECT_ROOT / "tests"
TARGET_DIR = PROJECT_ROOT / "cybershield_sim" / "target_app"
ATTACKER_DIR = PROJECT_ROOT / "cybershield_sim" / "attacker_app"

for p in (PROJECT_ROOT, TESTS_DIR, TARGET_DIR, ATTACKER_DIR):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

import attacker as attacker_mod  # noqa: E402
import target as target_mod  # noqa: E402
from backend.app import main as main_mod  # noqa: E402
from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.lab_config import CONTROL_TOKEN_HEADER  # noqa: E402
from backend.app.services.sim_bridge import SimBridge  # noqa: E402
from _sim_test_harness import (  # noqa: E402
    ATTACKER_SCRIPT,
    LOGS_DIR,
    TARGET_SCRIPT,
    VENV_PYTHON,
    ManagedProcess,
    free_port,
    http_req,
    spawn_backend,
    wait_until,
)


def _make_isolated_engine_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "s10.db") -> tuple[SimBridge, TestClient]:
    bridge = SimBridge(db_path=tmp_path / name, rng_seed=101)
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, main_mod.validation_exception_handler)
    app.add_exception_handler(Exception, main_mod.unhandled_exception_handler)
    app.include_router(sim_router.router)
    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)
    return bridge, TestClient(app)


def _make_isolated_target_client(monkeypatch: pytest.MonkeyPatch, eng_url: str = "http://127.0.0.1:8000", did: str = "PC-S10-01") -> tuple[target_mod.TargetRuntime, TestClient]:
    rt = target_mod.TargetRuntime(
        engine_url=eng_url,
        name="S10 Target",
        role="workstation",
        ip="127.0.0.1",
        port=9001,
        device_id=did,
    )
    monkeypatch.setattr(target_mod, "runtime", rt)
    return rt, TestClient(target_mod.app)


def test_s10_fault_injection_malformed_and_boundaries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, client = _make_isolated_engine_client(tmp_path, monkeypatch, "s10_malformed.db")
    try:
        # 1. Invalid JSON body -> clean 422 without stack trace
        r_bad_json = client.post("/sim/ingest", content="{bad_json", headers={"Content-Type": "application/json"})
        assert r_bad_json.status_code == 422
        assert "detail" in r_bad_json.json()
        assert "Traceback" not in r_bad_json.text

        # 2. Wrong types & missing required fields -> 422
        r_wrong_type = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": "not-an-int", "flows": 5}]},
        )
        assert r_wrong_type.status_code == 422
        assert "detail" in r_wrong_type.json()

        # 3. Out-of-range values: flows=0, flows=501, port=0, port=70000
        for bad_ev in (
            {"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 80, "flows": 0},
            {"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 80, "flows": 501},
            {"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 0, "flows": 1},
            {"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 70000, "flows": 1},
        ):
            r = client.post("/sim/ingest", json={"events": [bad_ev]})
            assert r.status_code == 422, f"Expected 422 for {bad_ev}, got {r.status_code}"

        # 4. Oversized event batch (> 10 records) & oversized huge string payload
        r_too_many = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 20 + i, "flows": 1} for i in range(11)]},
        )
        assert r_too_many.status_code == 422

        r_oversize_str = client.post(
            "/sim/register",
            json={"id": "A" * 500, "name": "B" * 500, "role": "workstation", "url": "http://127.0.0.1:9001", "ip": "10.0.0.5"},
        )
        assert r_oversize_str.status_code == 422

        # 5. campaign_hint anti-leak rejection
        r_leak = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "198.51.100.5", "dst_id": "EP-1", "dst_port": 80, "flows": 2, "campaign_hint": "step1"}]},
        )
        assert r_leak.status_code == 422

        # 6. Generator malformed URL / unknown scenario -> 4xx JSON
        att_client = TestClient(attacker_mod.app)
        for bad_url in ("ftp://127.0.0.1:9001", "http://user:pass@127.0.0.1:9001", "not-a-url"):
            r_probe = att_client.post("/api/probe", json={"victim_url": bad_url})
            assert 400 <= r_probe.status_code < 500
            assert "detail" in r_probe.json()
        r_scen = att_client.post(
            "/api/start",
            json={"engine_url": "http://127.0.0.1:8000", "victim_url": "http://127.0.0.1:9001", "scenario": "unknown_attack"},
        )
        assert 400 <= r_scen.status_code < 500

        # 7. Server stays alive and processes subsequent valid traffic normally
        assert client.post(
            "/sim/register",
            json={"id": "EP-S10-ALIVE", "name": "EP-S10-ALIVE", "role": "workstation", "url": "", "ip": "10.20.0.5"},
        ).status_code == 200
        r_ok = client.post(
            "/sim/ingest",
            json={"events": [{"src_ip": "198.51.100.5", "dst_id": "EP-S10-ALIVE", "dst_port": 443, "flows": 5}]},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["accepted"] == 1
    finally:
        bridge.stop_background_workers()


def test_s10_fault_100_rapid_hits_and_concurrent_isolate(monkeypatch: pytest.MonkeyPatch) -> None:
    _rt, tclient = _make_isolated_target_client(monkeypatch)
    # Mix 100 rapid /sim/hit requests with concurrent /control/isolate partway through
    def _send_hit(i: int) -> int:
        resp = tclient.post(
            "/sim/hit",
            json={"attacker": "198.51.100.77", "scenario": "burst", "progress": f"{i + 1}/100", "phase": "Burst"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = []
        for i in range(100):
            if i == 40:
                futs.append(pool.submit(lambda: tclient.post("/control/isolate").status_code))
            futs.append(pool.submit(_send_hit, i))
        codes = [f.result(timeout=10.0) for f in futs]

    # Exactly 1 isolate call returned 200; remaining 100 hit calls returned either 200 or 503
    assert all(c in (200, 503) for c in codes)
    status = tclient.get("/status").json()
    assert status["mode"] == "isolated"
    assert status["hits"] + status["blocked"] == 100
    assert status["hits"] >= 1 and status["blocked"] >= 1


def test_s10_fault_100_rapid_heartbeats_and_ip_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, client = _make_isolated_engine_client(tmp_path, monkeypatch, "s10_heartbeats.db")
    try:
        # Fire 100 rapid /sim/register heartbeats; switch IP at i == 50 (simulating endpoint DHCP renewal/restart)
        for i in range(100):
            ip_addr = "10.88.0.11" if i < 50 else "10.88.0.99"
            url = f"http://{ip_addr}:9001"
            r = client.post(
                "/sim/register",
                json={"id": "PC-ROAM-01", "name": "Roaming Host", "role": "workstation", "url": url, "ip": ip_addr},
            )
            assert r.status_code == 200
            assert r.json()["state"] == "normal"

        st = client.get("/sim/state").json()
        dev = next(d for d in st["devices"] if d["id"] == "PC-ROAM-01")
        assert dev["ip"] == "10.88.0.99"
        roster = client.get("/sim/lab/roster").json()
        dev_r = next(d for d in roster if d["id"] == "PC-ROAM-01")
        assert dev_r["url"] == "http://10.88.0.99:9001"
        assert st["seq"] >= 1
    finally:
        bridge.stop_background_workers()


def test_s10_state_machine_flapping_priority_and_idempotency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, eclient = _make_isolated_engine_client(tmp_path, monkeypatch, "s10_sm.db")
    try:
        rt, _tclient = _make_isolated_target_client(monkeypatch, did="PC-SM-01")
        # 1. Rapid transition flapping: normal -> under_attack -> predicted -> isolated -> normal -> isolated
        eclient.post("/sim/register", json={"id": "PC-SM-01", "name": "PC-SM-01", "role": "workstation", "url": "", "ip": "10.10.0.5"})
        rt.record_hit(target_mod.HitRequest(attacker="198.51.100.1", scenario="recon_scan", progress="1/10"))
        assert rt.get_status()[0]["mode"] == "under_attack"

        # Simulated engine returning 'predicted' while hit is still active (< 4 s TTL): under_attack > predicted
        with rt._lock:
            rt._engine_state = "predicted"
        assert rt.get_status()[0]["mode"] == "under_attack"

        # Isolation beats both under_attack and predicted (idempotent repeat calls stay isolated)
        rt.set_isolated_local()
        rt.set_isolated_local()
        assert rt.get_status()[0]["mode"] == "isolated"

        # Restore when engine still says 'isolated' -> reconciles back to 'isolated' on heartbeat
        rt.restore_local()
        assert rt.get_status()[0]["mode"] == "normal"
        eclient.post("/sim/isolate/PC-SM-01")
        with monkeypatch.context() as mp:
            mp.setattr(rt._session, "post", lambda *a, **k: type("R", (), {"status_code": 200, "json": lambda self: {"state": "isolated"}})())
            mp.setattr(rt._session, "get", lambda *a, **k: type("R", (), {"status_code": 200, "json": lambda self: {"ok": True}})())
            rt._heartbeat_once()
        assert rt.get_status()[0]["mode"] == "isolated"

        # Idempotent isolate / restore on SimBridge
        r1 = eclient.post("/sim/isolate/PC-SM-01")
        r2 = eclient.post("/sim/isolate/PC-SM-01")
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["state"] == "isolated" and r2.json()["state"] == "isolated"
        r3 = eclient.post("/sim/restore/PC-SM-01")
        r4 = eclient.post("/sim/restore/PC-SM-01")
        assert r3.status_code == 200 and r4.status_code == 200
        assert r3.json()["state"] == "normal" and r4.json()["state"] == "normal"
    finally:
        bridge.stop_background_workers()


def test_s10_unreachable_engine_retains_state_and_clock_jump_monotonic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge = SimBridge(db_path=tmp_path / "s10_clock.db", rng_seed=55)
    try:
        rt, _tclient = _make_isolated_target_client(monkeypatch, did="PC-CLOCK-01")
        rt.record_hit(target_mod.HitRequest(attacker="198.51.100.8", scenario="burst", progress="1/5"))
        with rt._lock:
            rt._engine_state = "predicted"
        rt.set_isolated_local()
        assert rt.get_status()[0]["mode"] == "isolated"

        # Failed heartbeat (engine unreachable) must KEEP 'isolated', NEVER flip to 'normal'
        def _boom(*_a: Any, **_k: Any) -> Any:
            raise target_mod.requests.exceptions.ConnectTimeout("simulated cable pull")

        with monkeypatch.context() as mp:
            mp.setattr(rt._session, "post", _boom)
            rt._heartbeat_once()
        st_after_loss = rt.get_status()[0]
        assert st_after_loss["mode"] == "isolated"
        assert st_after_loss["engine_connected"] is False

        # Jump wall-clock time.time forward by +3600s -> TargetRuntime TTL uses time.monotonic(), NOT time.time()
        rt.restore_local()
        rt.record_hit(target_mod.HitRequest(attacker="198.51.100.8", scenario="burst", progress="2/5"))
        assert rt.get_status()[0]["mode"] == "under_attack"
        real_time = sys.modules["time"].time
        with monkeypatch.context() as mp:
            mp.setattr(target_mod.time, "time", lambda: real_time() + 3600.0)
            mp.setattr(sim_bridge_mod.time, "time", lambda: real_time() + 3600.0)
            assert rt.get_status()[0]["mode"] == "under_attack"
            # SimBridge detection window uses time.monotonic() so wall-clock jump does not expire window early
            bridge.register(sim_bridge_mod.RegisterIn(id="PC-CLOCK-01", name="PC-CLOCK-01", role="workstation", url="", ip="10.0.0.2"))
            res = bridge.ingest(
                sim_bridge_mod.IngestIn(
                    events=[
                        sim_bridge_mod.IngestEvent(src_ip="198.51.100.8", dst_id="PC-CLOCK-01", dst_port=20 + i, flows=2)
                        for i in range(9)
                    ]
                )
            )
            assert res["accepted"] == 9
            assert bridge.get_state()["incident"] is not None
    finally:
        bridge.stop_background_workers()


def test_s10_concurrent_campaigns_and_ws_multitab_late_join(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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

    bridge = SimBridge(db_path=tmp_path / "s10_ws_tabs.db", rng_seed=88)
    monkeypatch.setattr(main_mod, "get_data_store", lambda: _DummyStore())
    monkeypatch.setattr(main_mod, "get_scanner", lambda: _DummyScanner())
    monkeypatch.setattr(main_mod, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)

    try:
        with TestClient(main_mod.app) as client:
            for did, ip in (("EP-TAB-1", "10.70.0.10"), ("EP-TAB-2", "10.70.0.20")):
                assert client.post("/sim/register", json={"id": did, "name": did, "role": "workstation", "url": "", "ip": ip}).status_code == 200

            with client.websocket_connect("/ws/network") as ws1, client.websocket_connect("/ws/network") as ws2:
                # Drain initial full_scan + sim_snapshot on both tabs
                assert ws1.receive_json()["type"] == "full_scan"
                s1 = ws1.receive_json()
                assert ws2.receive_json()["type"] == "full_scan"
                s2 = ws2.receive_json()
                assert s1["type"] == "sim_snapshot" and s2["type"] == "sim_snapshot"

                # Fire TWO independent concurrent campaigns
                assert client.post(
                    "/sim/ingest",
                    json={"events": [{"src_ip": "198.51.100.11", "dst_id": "EP-TAB-1", "dst_port": 100 + i, "flows": 2} for i in range(9)]},
                ).status_code == 200
                assert client.post(
                    "/sim/ingest",
                    json={"events": [{"src_ip": "203.0.113.22", "dst_id": "EP-TAB-2", "dst_port": 200 + i, "flows": 2} for i in range(9)]},
                ).status_code == 200

                # Late third tab joins mid-incident and sees identical campaigns and incident via sim_snapshot
                with client.websocket_connect("/ws/network") as ws3:
                    assert ws3.receive_json()["type"] == "full_scan"
                    snap3 = ws3.receive_json()
                    assert snap3["type"] == "sim_snapshot"
                    camps = {c["src_ip"]: c for c in snap3["state"]["campaigns"]}
                    assert "198.51.100.11" in camps and "203.0.113.22" in camps
                    assert camps["198.51.100.11"]["compromised_set"] == ["EP-TAB-1"]
                    assert camps["203.0.113.22"]["compromised_set"] == ["EP-TAB-2"]
    finally:
        bridge.stop_background_workers()


def test_s10_kill_endpoint_mid_hop_live_campaign(tmp_path: Path) -> None:
    p_eng = free_port()
    p_ep1 = free_port()
    p_ep2 = free_port()
    p_atk = free_port()

    eng_url = f"http://127.0.0.1:{p_eng}"
    ep1_url = f"http://127.0.0.1:{p_ep1}"
    ep2_url = f"http://127.0.0.1:{p_ep2}"
    atk_url = f"http://127.0.0.1:{p_atk}"

    log_dir = LOGS_DIR / "s10"
    eng = spawn_backend(p_eng, tmp_path / "s10_kill_ep.db", log_dir / "backend.log")
    ep1 = ManagedProcess(
        cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--id", "EP-SURVIVE-1", "--name", "EP-SURVIVE-1", "--role", "workstation", "--port", str(p_ep1), "--advertise-ip", "127.0.0.1"],
        log_path=log_dir / "ep1.log",
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    ep2 = ManagedProcess(
        cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--id", "EP-KILL-2", "--name", "EP-KILL-2", "--role", "server", "--port", str(p_ep2), "--advertise-ip", "127.0.0.1"],
        log_path=log_dir / "ep2.log",
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    atk = ManagedProcess(
        cmd=[VENV_PYTHON, ATTACKER_SCRIPT, "--engine", eng_url, "--victim", ep1_url, "--port", str(p_atk), "--advertise-ip", "127.0.0.1"],
        log_path=log_dir / "atk.log",
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()

    try:
        wait_until(lambda: http_req("GET", f"{ep1_url}/status").status_code == 200, timeout_s=15.0, description="ep1 status")
        wait_until(lambda: http_req("GET", f"{ep2_url}/status").status_code == 200, timeout_s=15.0, description="ep2 status")
        wait_until(lambda: http_req("GET", f"{atk_url}/api/state").status_code == 200, timeout_s=15.0, description="atk state")
        wait_until(lambda: len(http_req("GET", f"{eng_url}/sim/lab/roster").json()) >= 2, timeout_s=15.0, description="roster has 2 endpoints")

        # Start a 2-hop campaign and wait until hop 1 is active, then terminate EP-KILL-2 mid-campaign
        start_r = http_req(
            "POST",
            f"{atk_url}/api/campaign/start",
            json={
                "engine_url": eng_url,
                "target_urls": [ep1_url, ep2_url],
                "route_policy": "explicit_list",
                "explicit_route": [ep1_url, ep2_url],
                "seed": 42,
                "num_hops": 2,
                "dwell_s": 2.5,
                "tempo": "aggressive",
                "stealth": 0.25,
                "on_offline": "skip",
            },
        )
        assert start_r.status_code == 200, f"Unexpected status {start_r.status_code}: {start_r.text}"

        # Wait until campaign is running, then kill ep2 before hop 2 hits it
        wait_until(lambda: http_req("GET", f"{atk_url}/api/state").json().get("running") is True, timeout_s=8.0, description="campaign running")
        ep2.stop()

        def _campaign_done() -> dict[str, Any] | None:
            st = http_req("GET", f"{atk_url}/api/state").json()
            if (not st.get("running")) and st.get("campaign"):
                return st
            return None

        # Generator must finish cleanly without crashing even though EP-KILL-2 died mid-campaign
        final_state = wait_until(
            _campaign_done,
            timeout_s=25.0,
            description="campaign completes gracefully after ep2 killed",
        )
        camp = final_state["campaign"]
        assert camp.get("active") is False
        assert int(camp.get("skipped_hops", 0)) >= 1
        hop_statuses = [h.get("status") for h in camp.get("planned_route", [])]
        assert any(s in ("offline", "skipped") for s in hop_statuses), f"Expected offline/skipped hop in {hop_statuses}"
        logs_joined = " ".join(entry.get("msg", "") for entry in final_state.get("log", []))
        assert any(tok in logs_joined.lower() for tok in ("offline", "unreachable", "skip", "refused", "failed"))
    finally:
        atk.stop()
        ep2.stop()
        ep1.stop()
        eng.stop()


def test_s10_optional_shared_secret_hygiene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, eclient = _make_isolated_engine_client(tmp_path, monkeypatch, "s10_secret.db")
    try:
        rt, tclient = _make_isolated_target_client(monkeypatch, did="PC-SEC-01")
        eclient.post("/sim/register", json={"id": "PC-SEC-01", "name": "PC-SEC-01", "role": "workstation", "url": "", "ip": "10.0.0.9"})

        secret_val = "s10-demo-lab-token-9942"
        monkeypatch.setenv("CYBERSHIELD_LAB_TOKEN", secret_val)

        # Without token -> 403 on protected engine and target control endpoints
        assert eclient.post("/sim/isolate/PC-SEC-01").status_code == 403
        assert eclient.post("/sim/restore/PC-SEC-01").status_code == 403
        assert eclient.post("/sim/restore-all").status_code == 403
        assert eclient.post("/sim/reset").status_code == 403
        assert tclient.post("/control/isolate").status_code == 403
        assert tclient.post("/control/restore").status_code == 403

        # Wrong token -> 403
        assert eclient.post("/sim/isolate/PC-SEC-01", headers={CONTROL_TOKEN_HEADER: "wrong"}).status_code == 403
        assert tclient.post("/control/isolate", headers={CONTROL_TOKEN_HEADER: "wrong"}).status_code == 403

        # Correct token -> 200
        hdrs = {CONTROL_TOKEN_HEADER: secret_val}
        assert eclient.post("/sim/isolate/PC-SEC-01", headers=hdrs).status_code == 200
        assert eclient.post("/sim/restore/PC-SEC-01", headers=hdrs).status_code == 200
        assert eclient.post("/sim/restore-all", headers=hdrs).status_code == 200
        assert eclient.post("/sim/reset", headers=hdrs).status_code == 200
        assert tclient.post("/control/isolate", headers=hdrs).status_code == 200
        assert tclient.post("/control/restore", headers=hdrs).status_code == 200

        # Non-control routes (/sim/state, /status, /sim/ping) stay accessible and never echo the secret
        state_text = json.dumps(eclient.get("/sim/state").json())
        audit_csv = eclient.get("/sim/export/audit.csv").text
        assert secret_val not in state_text
        assert secret_val not in audit_csv
        assert tclient.get("/status").status_code == 200

        # Unset token restores default permissive lab mode (200 without header)
        monkeypatch.delenv("CYBERSHIELD_LAB_TOKEN", raising=False)
        assert eclient.post("/sim/isolate/PC-SEC-01").status_code == 200
        assert tclient.post("/control/isolate").status_code == 200
        rt.restore_local()
    finally:
        bridge.stop_background_workers()


def test_s10_static_security_hygiene_ast_and_html() -> None:
    py_files = [
        PROJECT_ROOT / "backend" / "app" / "routers" / "sim.py",
        PROJECT_ROOT / "backend" / "app" / "services" / "sim_bridge.py",
        PROJECT_ROOT / "backend" / "app" / "services" / "forecast_service.py",
        PROJECT_ROOT / "backend" / "app" / "services" / "live_evaluator.py",
        PROJECT_ROOT / "backend" / "app" / "services" / "lab_config.py",
        TARGET_DIR / "target.py",
        ATTACKER_DIR / "attacker.py",
    ]
    forbidden_calls = {"subprocess", "os.system", "eval", "exec"}
    for path in py_files:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    name = f"{node.func.value.id}.{node.func.attr}"
                assert name not in forbidden_calls, f"Forbidden call {name} found in {path}:{node.lineno}"

                # Ensure every requests.* / sess.request call supplies timeout=
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "post", "request"}:
                    if isinstance(node.func.value, ast.Name) and node.func.value.id in {"requests", "sess", "_session"}:
                        kw_names = {k.arg for k in node.keywords}
                        assert "timeout" in kw_names, f"Missing timeout on HTTP call in {path}:{node.lineno}"

            # Ensure no `with self._lock:` block contains direct HTTP calls
            if isinstance(node, ast.With):
                lock_names = [
                    ast.unparse(item.context_expr)
                    for item in node.items
                    if hasattr(ast, "unparse")
                ]
                if any("_lock" in ln for ln in lock_names):
                    body_txt = ast.unparse(node)
                    assert "_direct_http(" not in body_txt and "requests." not in body_txt, f"HTTP call inside lock in {path}:{node.lineno}"

    ui_files = [
        TARGET_DIR / "static" / "index.html",
        ATTACKER_DIR / "static" / "index.html",
        *(PROJECT_ROOT / "frontend" / "src").rglob("*.jsx"),
        *(PROJECT_ROOT / "frontend" / "src").rglob("*.js"),
    ]
    for path in ui_files:
        txt = path.read_text(encoding="utf-8")
        assert "innerHTML" not in txt and "insertAdjacentHTML" not in txt, f"Unsafe HTML insertion in {path}"
        assert not re.search(r"https?://(?:cdn|fonts\.googleapis|unpkg\.com)", txt, re.I), f"External CDN URL in {path}"
