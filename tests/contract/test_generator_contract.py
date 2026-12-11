"""Stage S0 baseline contract tests for Telemetry Generator (attacker_app) P0 routes."""

from __future__ import annotations

import json
import time


def _poll_until(predicate, timeout_s: float = 5.0, interval_s: float = 0.05):
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            res = predicate()
            if res:
                return res
        except Exception as exc:
            last_exc = exc
        time.sleep(interval_s)
    raise AssertionError(f"Condition timed out after {timeout_s:.1f}s (last_exc={last_exc!r})")


EXPECTED_STATE_KEYS = {
    "running",
    "stop",
    "progress",
    "total",
    "scenario",
    "phase",
    "log",
    "src_ip",
    "doctor",
    "stats",
}


def test_generator_probe_contract(attacker_env) -> None:
    _rt, client = attacker_env

    ok = client.post("/api/probe", json={"victim_url": "http://target.local"})
    assert ok.status_code == 200
    body = ok.json()
    assert set(body.keys()) >= {"device_id", "role", "ip", "mode", "name"}
    assert body["device_id"] == "PC-CONTRACT-01"

    # Refuses non-victim target lacking sim_demo_victim: true
    refused = client.post("/api/probe", json={"victim_url": "http://nonvictim.local"})
    assert refused.status_code == 400
    assert refused.json()["detail"] == "Target is not a Demo Victim App - refusing."

    # Rejects credential-bearing URL or missing scheme
    assert client.post("/api/probe", json={"victim_url": "http://u:p@target.local"}).status_code == 400
    assert client.post("/api/probe", json={"victim_url": "ftp://target.local"}).status_code == 400


def test_generator_start_conflict_stop_and_state_contract(attacker_env) -> None:
    _rt, client = attacker_env

    # Invalid scenario -> 400
    bad_scen = client.post(
        "/api/start",
        json={
            "engine_url": "http://engine.local",
            "victim_url": "http://target.local",
            "scenario": "unknown_scenario",
        },
    )
    assert bad_scen.status_code == 400

    # Non-victim -> 400
    bad_victim = client.post(
        "/api/start",
        json={
            "engine_url": "http://engine.local",
            "victim_url": "http://nonvictim.local",
            "scenario": "recon_scan",
        },
    )
    assert bad_victim.status_code == 400

    # Start valid recon_scan offline
    started = client.post(
        "/api/start",
        json={
            "engine_url": "http://engine.local",
            "victim_url": "http://target.local",
            "scenario": "recon_scan",
            "speed": "normal",
        },
    )
    assert started.status_code == 200
    assert started.json() == {"started": True, "target": "PC-CONTRACT-01"}

    # Second concurrent start -> 409 Conflict
    conflict = client.post(
        "/api/start",
        json={
            "engine_url": "http://engine.local",
            "victim_url": "http://target.local",
            "scenario": "burst",
        },
    )
    assert conflict.status_code == 409

    # Poll /api/state shape while running, wait for >=1 step, then stop cleanly
    st_running = _poll_until(
        lambda: (d := client.get("/api/state").json()) if client.get("/api/state").json()["progress"] >= 1 else None,
        timeout_s=5.0,
    )
    assert EXPECTED_STATE_KEYS.issubset(st_running.keys())
    assert st_running["scenario"] == "recon_scan"
    assert isinstance(st_running["log"], list)
    assert isinstance(st_running["stats"], dict)
    assert set(st_running["stats"].keys()) >= {
        "events_sent",
        "records_sent_ok",
        "records_failed",
        "ports_probed",
        "hits_accepted",
        "hits_blocked",
    }

    stopped = client.post("/api/stop")
    assert stopped.status_code == 200
    assert stopped.json() == {"ok": True}

    _poll_until(lambda: not client.get("/api/state").json()["running"], timeout_s=5.0)


def test_generator_sse_events_contract(attacker_env) -> None:
    import threading

    rt, client = attacker_env
    stopper = threading.Timer(0.15, rt._shutdown_event.set)
    stopper.start()
    try:
        resp = client.get("/events")
    finally:
        stopper.cancel()

    assert resp.status_code == 200
    assert resp.headers.get("content-type", "").startswith("text/event-stream")
    data_lines = [line for line in resp.text.splitlines() if line.startswith("data: ")]
    assert len(data_lines) >= 1
    event_payload = json.loads(data_lines[0][len("data: "):])
    assert isinstance(event_payload, dict)
    assert EXPECTED_STATE_KEYS.issubset(event_payload.keys())
    assert isinstance(event_payload["stats"], dict)
