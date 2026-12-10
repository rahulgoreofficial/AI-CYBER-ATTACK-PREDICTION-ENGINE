"""Stage S0 baseline contract tests for Monitored Endpoint (target_app) P0 routes."""

from __future__ import annotations

import json


EXPECTED_STATUS_KEYS = {
    "sim_demo_victim",
    "device_id",
    "name",
    "role",
    "ip",
    "mode",
    "attacker",
    "scenario",
    "progress",
    "engine_connected",
    "hits",
    "blocked",
    "phase",
    "detail",
    "isolated_seconds",
    "uptime_seconds",
    "engine_url",
    "server_time",
    "doctor",
}


def test_endpoint_status_handshake_contract(target_env) -> None:
    _rt, client = target_env
    resp = client.get("/status")
    assert resp.status_code == 200
    body = resp.json()
    assert EXPECTED_STATUS_KEYS.issubset(body.keys())
    assert body["sim_demo_victim"] is True
    assert body["device_id"] == "PC-CONTRACT-01"
    assert body["mode"] in {"normal", "under_attack", "predicted", "isolated"}
    assert isinstance(body["hits"], int)
    assert isinstance(body["blocked"], int)
    assert isinstance(body["doctor"], dict)


def test_endpoint_hit_isolate_restore_contract(target_env) -> None:
    _rt, client = target_env

    # Normal hit -> 200 accepted and flips mode to under_attack
    hit1 = client.post(
        "/sim/hit",
        json={
            "attacker": "10.99.0.99",
            "scenario": "recon_scan",
            "progress": "1/30",
            "phase": "Reconnaissance",
            "detail": "port 22",
        },
    )
    assert hit1.status_code == 200
    assert hit1.json() == {"accepted": True}
    st1 = client.get("/status").json()
    assert st1["mode"] == "under_attack"
    assert st1["hits"] == 1
    assert st1["blocked"] == 0

    # Invalid hit body -> 422 with {"detail": ...}
    bad_hit = client.post("/sim/hit", json={"attacker": "", "scenario": "recon_scan", "progress": "1/1"})
    assert bad_hit.status_code == 422
    assert "detail" in bad_hit.json()

    # Isolate -> 200 {"ok": True}, mode == "isolated", next hit returns 503 + blocked increments
    iso = client.post("/control/isolate")
    assert iso.status_code == 200
    assert iso.json() == {"ok": True}
    assert client.get("/status").json()["mode"] == "isolated"

    hit2 = client.post(
        "/sim/hit",
        json={"attacker": "10.99.0.99", "scenario": "recon_scan", "progress": "2/30"},
    )
    assert hit2.status_code == 503
    assert hit2.json() == {"accepted": False, "reason": "isolated"}
    assert client.get("/status").json()["blocked"] == 1

    # Restore -> 200 {"ok": True}, counters and mode cleared back to normal
    res = client.post("/control/restore")
    assert res.status_code == 200
    assert res.json() == {"ok": True}
    st2 = client.get("/status").json()
    assert st2["mode"] == "normal"
    assert st2["hits"] == 0
    assert st2["blocked"] == 0


def test_endpoint_heartbeat_reconciles_with_offline_engine(engine_env, target_env) -> None:
    _bridge, engine_client, _router = engine_env
    rt, client = target_env

    # Single heartbeat registers endpoint against offline engine_client
    assert rt._heartbeat_once() is True
    st = client.get("/status").json()
    assert st["engine_connected"] is True
    assert st["mode"] == "normal"

    # Isolating on engine propagates via heartbeat response
    assert engine_client.post("/sim/isolate/PC-CONTRACT-01").status_code == 200
    assert rt._heartbeat_once() is True
    assert client.get("/status").json()["mode"] == "isolated"


def test_endpoint_sse_events_contract(target_env) -> None:
    import threading

    rt, client = target_env
    stopper = threading.Timer(0.15, rt._stop_event.set)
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
    assert event_payload["sim_demo_victim"] is True
    assert event_payload["device_id"] == "PC-CONTRACT-01"
