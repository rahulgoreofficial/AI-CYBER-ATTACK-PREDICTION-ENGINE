"""Stage S0 baseline contract tests for Engine /sim/* routes and Mock Engine parity."""

from __future__ import annotations

from typing import Any


EXPECTED_STATE_KEYS = {
    "now",
    "seq",
    "config",
    "devices",
    "edges",
    "incident",
    "alerts",
    "audit",
    "metrics",
    "history",
    "telemetry",
    "risk_path",
    "source_node",
    "generator_rate_rps",
    "last_telemetry_ts",
    "engine_lan_ip",
    "engine_port",
    "source_label",
}


def test_engine_ping_contract(engine_env) -> None:
    _bridge, client, _router = engine_env
    resp = client.get("/sim/ping")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["service"] == "cybershield-engine"
    assert isinstance(body["version"], str)
    assert isinstance(body["server_time"], (int, float))
    assert isinstance(body["port"], int)
    assert isinstance(body["lan_ip"], str)


def test_engine_register_and_validation_contract(engine_env) -> None:
    _bridge, client, _router = engine_env

    ok_resp = client.post(
        "/sim/register",
        json={
            "id": "PC-DEMO-01",
            "name": "PC-DEMO-01",
            "role": "workstation",
            "url": "http://target.local",
            "ip": "10.99.0.10",
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json() == {"state": "normal"}

    # Credential-bearing URL rejected with 400
    bad_url = client.post(
        "/sim/register",
        json={
            "id": "PC-DEMO-BAD",
            "name": "Bad",
            "role": "workstation",
            "url": "http://user:pass@10.99.0.10:9001",
            "ip": "10.99.0.10",
        },
    )
    assert bad_url.status_code == 400
    assert "detail" in bad_url.json()

    # Empty id rejected with 422
    bad_id = client.post(
        "/sim/register",
        json={"id": "", "name": "Empty", "role": "workstation", "url": "", "ip": "10.99.0.10"},
    )
    assert bad_id.status_code == 422


def test_engine_ingest_validation_and_state_contract(engine_env) -> None:
    _bridge, client, _router = engine_env

    client.post(
        "/sim/register",
        json={
            "id": "PC-DEMO-01",
            "name": "PC-DEMO-01",
            "role": "workstation",
            "url": "http://target.local",
            "ip": "10.99.0.10",
        },
    )

    # Valid ingest batch of 8 distinct ports triggers PORT_SCAN_PATTERN in baseline detector
    events = [
        {"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": port, "flows": 1}
        for port in (21, 22, 23, 25, 53, 80, 110, 443)
    ]
    ing = client.post("/sim/ingest", json={"events": events})
    assert ing.status_code == 200
    assert ing.json() == {"accepted": 8}

    # Unknown dst_id accepted without crashing
    unk = client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "UNKNOWN-NODE", "dst_port": 80, "flows": 1}]},
    )
    assert unk.status_code == 200
    assert unk.json() == {"accepted": 1}

    # Range validation boundaries: flows out of 1..500, dst_port out of 1..65535, >50 events
    assert client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": 80, "flows": 0}]},
    ).status_code == 422
    assert client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": 80, "flows": 501}]},
    ).status_code == 422
    assert client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": 0, "flows": 1}]},
    ).status_code == 422
    assert client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": 80, "flows": 1}] * 10},
    ).status_code == 200
    assert client.post(
        "/sim/ingest",
        json={"events": [{"src_ip": "10.99.0.99", "dst_id": "PC-DEMO-01", "dst_port": 80, "flows": 1}] * 11},
    ).status_code == 422

    # Full /sim/state shape
    st_resp = client.get("/sim/state")
    assert st_resp.status_code == 200
    state: dict[str, Any] = st_resp.json()
    assert EXPECTED_STATE_KEYS.issubset(state.keys())
    assert isinstance(state["devices"], list)
    assert any(d["id"] == "PC-DEMO-01" and d["virtual"] is False for d in state["devices"])
    assert sum(1 for d in state["devices"] if d.get("virtual")) == 5
    assert state["incident"] is not None
    assert state["incident"]["pattern"] == "PORT_SCAN_PATTERN"
    assert state["risk_path"] in {"rule_based", "trained_model"}


def test_engine_config_containment_verify_and_reset_contract(engine_env, target_env) -> None:
    _bridge, client, _router = engine_env
    _rt, _tclient = target_env

    # Register offline target.local endpoint
    assert client.post(
        "/sim/register",
        json={
            "id": "PC-CONTRACT-01",
            "name": "PC-CONTRACT-01",
            "role": "workstation",
            "url": "http://target.local",
            "ip": "10.99.0.10",
        },
    ).status_code == 200

    # Config update + invalid mode rejection
    cfg = client.post("/sim/config", json={"mode": "top_ranked", "auto_isolate": False})
    assert cfg.status_code == 200
    assert cfg.json()["mode"] == "top_ranked"
    assert client.post("/sim/config", json={"mode": "nonexistent_mode"}).status_code == 400

    # Isolate -> simulate endpoint reflecting isolation via local control -> Verify
    iso = client.post("/sim/isolate/PC-CONTRACT-01")
    assert iso.status_code == 200
    assert iso.json() == {"ok": True, "device_id": "PC-CONTRACT-01", "state": "isolated"}

    # Verify calls GET http://target.local/status offline via OfflineHostRouter
    ver = client.post("/sim/verify/PC-CONTRACT-01")
    assert ver.status_code == 200
    vbody = ver.json()
    assert set(vbody.keys()) >= {"verified", "engine_state", "endpoint_mode", "blocked_attempts", "checked_at"}
    assert vbody["engine_state"] == "isolated"
    assert isinstance(vbody["verified"], bool)

    # Restore single device, restore-all, reset
    res = client.post("/sim/restore/PC-CONTRACT-01")
    assert res.status_code == 200
    assert res.json() == {"ok": True, "device_id": "PC-CONTRACT-01", "state": "normal"}
    assert client.post("/sim/restore-all").json() == {"ok": True}
    assert client.post("/sim/reset").json() == {"ok": True}

    # Unknown ID returns 404
    assert client.post("/sim/isolate/NO-SUCH-ID").status_code == 404
    assert client.post("/sim/restore/NO-SUCH-ID").status_code == 404
    assert client.post("/sim/verify/NO-SUCH-ID").status_code == 404


def test_engine_lab_roster_and_planned_eval_hop(engine_env) -> None:
    """Validate S1 /sim/lab/roster (no leakage of criticality/risk) and S6 /sim/eval/hop ledger endpoint."""
    _bridge, client, _router = engine_env
    assert client.post(
        "/sim/register",
        json={
            "id": "PC-ROSTER-01",
            "name": "Roster-Node",
            "role": "workstation",
            "url": "http://target.local",
            "ip": "10.99.0.10",
        },
    ).status_code == 200
    roster_resp = client.get("/sim/lab/roster")
    assert roster_resp.status_code == 200
    roster = roster_resp.json()
    assert isinstance(roster, list) and len(roster) == 1
    item = roster[0]
    assert {"id", "name", "role", "url", "ip", "last_seen", "online", "reachable_from_engine"}.issubset(item.keys())
    for forbidden in ("criticality", "vulnerability", "dynamic_risk_score", "attack_probability"):
        assert forbidden not in item

    assert client.post("/sim/eval/hop", json={}).status_code == 422
    hop_resp = client.post(
        "/sim/eval/hop",
        json={"campaign_id": "contract-c1", "from": "PC-ROSTER-01", "to": "WEB-SERVER-01"},
    )
    assert hop_resp.status_code == 200
    hop_body = hop_resp.json()
    assert hop_body["accepted"] is True
    assert isinstance(hop_body["ts"], float)
    assert hop_body["provenance"] == "lab_generated"


def test_mock_engine_offline_fixture_contract(mock_engine_env) -> None:
    """Verify standalone mock_engine.py implements its offline contract cleanly."""
    _state, client, _router = mock_engine_env

    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["is_mock"] is True

    reg = client.post(
        "/sim/register",
        json={
            "id": "PC-MOCK-01",
            "name": "PC-MOCK-01",
            "role": "workstation",
            "url": "http://127.0.0.1:9001",
            "ip": "127.0.0.1",
        },
    )
    assert reg.status_code == 200
    assert reg.json() == {"state": "normal"}

    events = [
        {"src_ip": "10.0.0.5", "dst_id": "PC-MOCK-01", "dst_port": p, "flows": 1}
        for p in (21, 22, 23, 25, 53, 80, 110, 443)
    ]
    assert client.post("/sim/ingest", json={"events": events}).json() == {"accepted": 8}

    st = client.get("/sim/state").json()
    assert st["is_mock"] is True
    assert st["incident"]["pattern"] == "PORT_SCAN_PATTERN"

    assert client.post("/sim/isolate/PC-MOCK-01").json()["state"] == "isolated"
    assert client.post("/sim/restore-all").json() == {"ok": True}
    assert client.post("/sim/reset").json() == {"ok": True}
