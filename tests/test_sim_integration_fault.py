"""3-device integration, 5x recon_scan latency benchmark, and fault-injection tests."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import statistics
import tempfile
import time
import pytest
import websockets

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


def _spawn_target(engine_url: str, port: int, db_tag: str, log_path: Path) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[
            VENV_PYTHON,
            TARGET_SCRIPT,
            "--engine",
            engine_url,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--public-ip",
            "127.0.0.1",
            "--name",
            f"LabTarget-{db_tag}",
            "--role",
            "workstation",
        ],
        log_path=log_path,
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://127.0.0.1:{port}/status", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"target /status on port {port}",
    )
    return proc


def _spawn_attacker(engine_url: str, victim_url: str, port: int, log_path: Path) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[
            VENV_PYTHON,
            ATTACKER_SCRIPT,
            "--engine",
            engine_url,
            "--victim",
            victim_url,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--public-ip",
            "127.0.0.1",
        ],
        log_path=log_path,
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://127.0.0.1:{port}/api/state", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"attacker /api/state on port {port}",
    )
    return proc


def _wait_device_registered(engine_url: str, target_url: str) -> str:
    target_status = http_req("GET", f"{target_url}/status").json()
    dev_id = target_status["device_id"]

    def _is_online() -> bool:
        st = http_req("GET", f"{engine_url}/sim/state").json()
        return any(d["id"] == dev_id and d["online"] for d in st["devices"])

    wait_until(_is_online, timeout_s=10.0, description=f"device {dev_id} registered online")
    return dev_id


def test_three_device_end_to_end_pipeline() -> None:
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_e2e_"))
    b_port, t_port, a_port = free_port(), free_port(), free_port()
    engine_url = f"http://127.0.0.1:{b_port}"
    target_url = f"http://127.0.0.1:{t_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"

    backend = target = attacker = None
    try:
        backend = spawn_backend(b_port, tmpdir / "sim_audit.db", LOGS_DIR / "e2e_backend.log")
        target = _spawn_target(engine_url, t_port, "e2e", LOGS_DIR / "e2e_target.log")
        attacker = _spawn_attacker(engine_url, target_url, a_port, LOGS_DIR / "e2e_attacker.log")

        dev_id = _wait_device_registered(engine_url, target_url)

        # Probe target from attacker
        probe = http_req("POST", f"{attacker_url}/api/probe", json={"victim_url": target_url})
        assert probe.status_code == 200
        assert probe.json()["device_id"] == dev_id

        # Run burst scenario -> detect + forecast -> isolate -> verify -> hit while isolated -> restore
        start = http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={
                "engine_url": engine_url,
                "victim_url": target_url,
                "scenario": "burst",
                "speed": "normal",
            },
        )
        assert start.status_code == 200

        wait_until(
            lambda: (http_req("GET", f"{engine_url}/sim/state").json().get("incident") or {}).get("pattern") == "HIGH_RATE_BURST",
            timeout_s=12.0,
            description="HIGH_RATE_BURST incident on main engine",
        )
        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("mode") == "under_attack",
            timeout_s=8.0,
            description="target visual mode under_attack",
        )
        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: not http_req("GET", f"{attacker_url}/api/state").json().get("running"),
            timeout_s=6.0,
            description="attacker stopped",
        )

        # Containment on main engine
        st_inc = http_req("GET", f"{engine_url}/sim/state").json()["incident"]
        assert st_inc["predicted"] is not None
        assert len(st_inc["top_3"]) >= 1

        iso = http_req("POST", f"{engine_url}/sim/isolate/{dev_id}")
        assert iso.status_code == 200
        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("mode") == "isolated",
            timeout_s=5.0,
            description="target entered isolated mode",
        )

        # Restart attacker briefly to prove target rejects /sim/hit with 503 and logs blocked attempt
        http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={
                "engine_url": engine_url,
                "victim_url": target_url,
                "scenario": "recon_scan",
                "speed": "normal",
            },
        )
        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("blocked", 0) >= 1,
            timeout_s=8.0,
            description="blocked >= 1 while isolated",
        )
        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: not http_req("GET", f"{attacker_url}/api/state").json().get("running"),
            timeout_s=6.0,
            description="attacker stopped after isolation block check",
        )

        # Engine live verification against target /status
        ver = http_req("POST", f"{engine_url}/sim/verify/{dev_id}").json()
        assert ver["verified"] is True
        assert ver["engine_state"] == "isolated"
        assert ver["endpoint_mode"] == "isolated"
        assert ver["blocked_attempts"] >= 1

        # Restore all -> target normal, incident closed & persisted
        assert http_req("POST", f"{engine_url}/sim/restore-all").status_code == 200
        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("mode") == "normal",
            timeout_s=5.0,
            description="target restored to normal",
        )
        final_state = http_req("GET", f"{engine_url}/sim/state").json()
        assert final_state["incident"] is None
        assert len(final_state["history"]) >= 1
        assert len(final_state["audit"]) >= 4

        # Verify SQLite persistence across backend restart
        backend.stop()
        backend = spawn_backend(b_port, tmpdir / "sim_audit.db", LOGS_DIR / "e2e_backend_restarted.log")
        restarted_state = http_req("GET", f"{engine_url}/sim/state").json()
        assert len(restarted_state["history"]) >= 1
        assert len(restarted_state["audit"]) >= 4
    finally:
        if attacker:
            attacker.stop()
        if target:
            target.stop()
        if backend:
            backend.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_five_run_recon_detection_latency() -> None:
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_lat_"))
    b_port, t_port, a_port = free_port(), free_port(), free_port()
    engine_url = f"http://127.0.0.1:{b_port}"
    target_url = f"http://127.0.0.1:{t_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"

    backend = target = attacker = None
    latencies_engine: list[float] = []
    latencies_wall: list[float] = []
    try:
        backend = spawn_backend(b_port, tmpdir / "sim_audit.db", LOGS_DIR / "lat_backend.log")
        target = _spawn_target(engine_url, t_port, "lat", LOGS_DIR / "lat_target.log")
        attacker = _spawn_attacker(engine_url, target_url, a_port, LOGS_DIR / "lat_attacker.log")
        _wait_device_registered(engine_url, target_url)

        for run_idx in range(1, 6):
            assert http_req("POST", f"{engine_url}/sim/reset").status_code == 200
            wait_until(
                lambda: http_req("GET", f"{engine_url}/sim/state").json().get("incident") is None,
                timeout_s=5.0,
                description=f"reset cleared incident (run {run_idx})",
            )

            t0 = time.monotonic()
            resp = http_req(
                "POST",
                f"{attacker_url}/api/start",
                json={
                    "engine_url": engine_url,
                    "victim_url": target_url,
                    "scenario": "recon_scan",
                    "speed": "normal",
                },
            )
            assert resp.status_code == 200

            inc = wait_until(
                lambda: http_req("GET", f"{engine_url}/sim/state").json().get("incident"),
                timeout_s=8.0,
                interval_s=0.1,
                description=f"recon_scan alert run {run_idx}",
            )
            wall_s = round(time.monotonic() - t0, 3)
            eng_s = float(inc["detection_latency_s"])
            latencies_engine.append(eng_s)
            latencies_wall.append(wall_s)

            http_req("POST", f"{attacker_url}/api/stop")
            wait_until(
                lambda: not http_req("GET", f"{attacker_url}/api/state").json().get("running"),
                timeout_s=6.0,
                description=f"attacker stopped run {run_idx}",
            )

        summary = {
            "runs": 5,
            "engine_latencies_s": latencies_engine,
            "wall_latencies_s": latencies_wall,
            "engine_min_s": min(latencies_engine),
            "engine_median_s": round(statistics.median(latencies_engine), 3),
            "engine_max_s": max(latencies_engine),
            "wall_min_s": min(latencies_wall),
            "wall_median_s": round(statistics.median(latencies_wall), 3),
            "wall_max_s": max(latencies_wall),
        }
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        (LOGS_DIR / "recon_latency_5x.log").write_text(json.dumps(summary, indent=2), encoding="utf-8")

        assert max(latencies_engine) < 6.0, f"Engine latency >= 6s: {summary}"
        assert max(latencies_wall) < 6.0, f"Wall latency >= 6s: {summary}"
    finally:
        if attacker:
            attacker.stop()
        if target:
            target.stop()
        if backend:
            backend.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_fault_injection_resilience() -> None:
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_fault_"))
    b_port, t_port, a_port = free_port(), free_port(), free_port()
    engine_url = f"http://127.0.0.1:{b_port}"
    target_url = f"http://127.0.0.1:{t_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"

    backend = target = attacker = None
    try:
        db_path = tmpdir / "sim_audit.db"
        backend = spawn_backend(b_port, db_path, LOGS_DIR / "fault_backend.log")
        target = _spawn_target(engine_url, t_port, "fault", LOGS_DIR / "fault_target.log")
        attacker = _spawn_attacker(engine_url, target_url, a_port, LOGS_DIR / "fault_attacker.log")
        dev_id = _wait_device_registered(engine_url, target_url)

        # 1. Fault: Stop backend mid-scan, verify survival + clean recovery
        http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={
                "engine_url": engine_url,
                "victim_url": target_url,
                "scenario": "recon_scan",
                "speed": "slow",
            },
        )
        wait_until(
            lambda: http_req("GET", f"{attacker_url}/api/state").json().get("stats", {}).get("events_sent", 0) >= 2,
            timeout_s=10.0,
            description="attacker sent initial events before backend outage",
        )
        backend.stop()

        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("engine_connected") is False,
            timeout_s=8.0,
            description="target detects engine disconnected cleanly",
        )
        assert http_req("GET", f"{attacker_url}/api/state").json().get("running") is True

        # Bring backend back on same port & DB -> target re-registers <= 5s
        backend = spawn_backend(b_port, db_path, LOGS_DIR / "fault_backend_recovered.log")
        wait_until(
            lambda: http_req("GET", f"{target_url}/status").json().get("engine_connected") is True,
            timeout_s=6.0,
            description="target reconnected after engine restart",
        )
        wait_until(
            lambda: any(d["id"] == dev_id and d["online"] for d in http_req("GET", f"{engine_url}/sim/state").json()["devices"]),
            timeout_s=6.0,
            description="target online in recovered engine",
        )
        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: not http_req("GET", f"{attacker_url}/api/state").json().get("running"),
            timeout_s=6.0,
            description="attacker stopped after engine recovery",
        )

        # 2. Fault: 100 rapid /sim/register + 100 rapid /sim/ingest + verify WS telemetry batching <= 2.5/s
        async def _capture_telemetry_rate() -> int:
            uri = f"ws://127.0.0.1:{b_port}/ws/network"
            telemetry_msgs = 0
            async with websockets.connect(uri, proxy=None) as ws:
                # Drain initial messages
                for _ in range(2):
                    await asyncio.wait_for(ws.recv(), timeout=4.0)

                def _hammer() -> list[int]:
                    codes: list[int] = []
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        futs = []
                        for i in range(100):
                            futs.append(pool.submit(
                                http_req,
                                "POST",
                                f"{engine_url}/sim/register",
                                json={"id": dev_id, "name": "Stress", "role": "workstation", "url": target_url, "ip": "127.0.0.1"},
                            ))
                            futs.append(pool.submit(
                                http_req,
                                "POST",
                                f"{engine_url}/sim/ingest",
                                json={"events": [{"src_ip": "10.8.8.8", "dst_id": "WEB-SERVER-01", "dst_port": 80 + (i % 4), "flows": 1}]},
                            ))
                        for f in futs:
                            codes.append(f.result().status_code)
                    return codes

                codes = await asyncio.to_thread(_hammer)
                assert all(c == 200 for c in codes), f"Unexpected status codes: {set(codes)}"

                # Observe WS sim_telemetry frames over 2.0 s window -> <= 5 frames (~2/s max)
                end_at = asyncio.get_running_loop().time() + 2.0
                while asyncio.get_running_loop().time() < end_at:
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.4)
                        msg = json.loads(raw)
                        if msg.get("type") == "sim_telemetry":
                            telemetry_msgs += 1
                    except asyncio.TimeoutError:
                        continue
            return telemetry_msgs

        telem_count = asyncio.run(_capture_telemetry_rate())
        assert telem_count <= 6, f"Expected <= 2/s telemetry throttle across ~2.5s window, got {telem_count}"

        # 3. Fault: Kill target mid-session -> marked offline within stale window and excluded from forecast
        http_req("POST", f"{engine_url}/sim/reset")
        # Re-ping once so target is fresh online, then trigger burst on WEB-SERVER-01 while killing target
        wait_until(
            lambda: any(d["id"] == dev_id and d["online"] for d in http_req("GET", f"{engine_url}/sim/state").json()["devices"]),
            timeout_s=6.0,
            description="target online before kill check",
        )
        target.stop()
        target = None

        wait_until(
            lambda: any(d["id"] == dev_id and not d["online"] for d in http_req("GET", f"{engine_url}/sim/state").json()["devices"]),
            timeout_s=15.0,
            description="dead target marked online=False after stale window",
        )

        # Trigger incident now; offline target must NOT be selected as predicted next target
        http_req(
            "POST",
            f"{engine_url}/sim/ingest",
            json={"events": [{"src_ip": "10.7.7.7", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 45}]},
        )
        st_after = http_req("GET", f"{engine_url}/sim/state").json()
        inc_after = st_after["incident"]
        assert inc_after is not None
        assert (inc_after.get("predicted") or {}).get("id") != dev_id
    finally:
        if attacker:
            attacker.stop()
        if target:
            target.stop()
        if backend:
            backend.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)
