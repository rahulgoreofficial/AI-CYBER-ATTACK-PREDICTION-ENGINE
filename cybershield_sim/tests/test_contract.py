"""Contract tests validating exact endpoints, schemas, status codes, and safety rules."""

from __future__ import annotations

import json
import sys
import time
import pytest

from conftest import (
    ATTACKER_PY,
    MOCK_ENGINE_PY,
    TARGET_PY,
    get_free_port,
    http as requests,
    spawn_service,
    terminate_process,
    wait_http_ready,
)


@pytest.fixture(scope="module")
def stack():
    eng_port = get_free_port()
    tgt_port = get_free_port()
    atk_port = get_free_port()

    eng_url = f"http://127.0.0.1:{eng_port}"
    tgt_url = f"http://127.0.0.1:{tgt_port}"
    atk_url = f"http://127.0.0.1:{atk_port}"

    p_eng = spawn_service([sys.executable, str(MOCK_ENGINE_PY), "--host", "127.0.0.1", "--port", str(eng_port)], MOCK_ENGINE_PY.parent)
    p_tgt = spawn_service(
        [
            sys.executable,
            str(TARGET_PY),
            "--host", "127.0.0.1",
            "--port", str(tgt_port),
            "--engine", eng_url,
            "--name", "Contract-Target",
            "--role", "server",
            "--public-ip", "127.0.0.1",
        ],
        TARGET_PY.parent,
    )
    p_atk = spawn_service(
        [
            sys.executable,
            str(ATTACKER_PY),
            "--host", "127.0.0.1",
            "--port", str(atk_port),
            "--engine", eng_url,
            "--victim", tgt_url,
            "--public-ip", "127.0.0.1",
        ],
        ATTACKER_PY.parent,
    )
    try:
        wait_http_ready(f"{eng_url}/sim/state")
        wait_http_ready(f"{tgt_url}/status")
        wait_http_ready(f"{atk_url}/api/state")
        yield {"eng": eng_url, "tgt": tgt_url, "atk": atk_url}
    finally:
        terminate_process(p_atk)
        terminate_process(p_tgt)
        terminate_process(p_eng)


def test_engine_contract(stack):
    eng = stack["eng"]
    r_reg = requests.post(
        f"{eng}/sim/register",
        json={"id": "contract-dev-1", "name": "Dev1", "role": "workstation", "url": "http://127.0.0.1:9999", "ip": "127.0.0.1"},
        timeout=2,
    )
    assert r_reg.status_code == 200
    reg_json = r_reg.json()
    assert reg_json["state"] in {"normal", "under_attack", "predicted", "isolated"}

    r_ing = requests.post(
        f"{eng}/sim/ingest",
        json={"events": [{"src_ip": "10.0.0.9", "dst_id": "contract-dev-1", "dst_port": 22, "flows": 1}]},
        timeout=2,
    )
    assert r_ing.status_code == 200
    assert isinstance(r_ing.json()["accepted"], int)
    assert r_ing.json()["accepted"] == 1

    r_state = requests.get(f"{eng}/sim/state", timeout=2)
    assert r_state.status_code == 200
    st = r_state.json()
    for key in ("devices", "incident", "alerts", "audit", "config"):
        assert key in st
    assert isinstance(st["devices"], list)
    assert isinstance(st["alerts"], list)
    assert isinstance(st["audit"], list)
    assert isinstance(st["config"], dict)

    assert requests.post(f"{eng}/sim/reset", timeout=2).status_code == 200


def test_target_contract_and_isolation_lifecycle(stack):
    tgt = stack["tgt"]

    r = requests.get(f"{tgt}/status", timeout=2)
    assert r.status_code == 200
    data = r.json()
    assert data["sim_demo_victim"] is True
    for key, typ in [
        ("device_id", str),
        ("name", str),
        ("role", str),
        ("ip", str),
        ("mode", str),
        ("progress", str),
        ("engine_connected", bool),
        ("hits", int),
        ("blocked", int),
    ]:
        assert key in data
        assert isinstance(data[key], typ)
    assert data["attacker"] is None or isinstance(data["attacker"], str)
    assert data["scenario"] is None or isinstance(data["scenario"], str)

    # Normal hit -> 200
    hit1 = requests.post(
        f"{tgt}/sim/hit",
        json={"attacker": "10.0.0.5", "scenario": "recon_scan", "progress": "1/30", "phase": "Recon", "detail": "port 22"},
        timeout=2,
    )
    assert hit1.status_code == 200
    assert hit1.json() == {"accepted": True}
    assert requests.get(f"{tgt}/status", timeout=2).json()["mode"] == "under_attack"

    # Isolate -> 503 on hit & blocked += 1
    iso = requests.post(f"{tgt}/control/isolate", timeout=2)
    assert iso.status_code == 200
    assert iso.json() == {"ok": True}

    hit2 = requests.post(
        f"{tgt}/sim/hit",
        json={"attacker": "10.0.0.5", "scenario": "recon_scan", "progress": "2/30"},
        timeout=2,
    )
    assert hit2.status_code == 503
    assert hit2.json() == {"accepted": False, "reason": "isolated"}
    st_iso = requests.get(f"{tgt}/status", timeout=2).json()
    assert st_iso["mode"] == "isolated"
    assert st_iso["blocked"] >= 1

    # Restore -> clears isolation & counters, hit returns 200
    rest = requests.post(f"{tgt}/control/restore", timeout=2)
    assert rest.status_code == 200
    assert rest.json() == {"ok": True}
    st_rest = requests.get(f"{tgt}/status", timeout=2).json()
    assert st_rest["mode"] == "normal"
    assert st_rest["hits"] == 0
    assert st_rest["blocked"] == 0

    hit3 = requests.post(
        f"{tgt}/sim/hit",
        json={"attacker": "10.0.0.5", "scenario": "recon_scan", "progress": "3/30"},
        timeout=2,
    )
    assert hit3.status_code == 200
    assert hit3.json() == {"accepted": True}
    requests.post(f"{tgt}/control/restore", timeout=2)


def test_target_sse_stream(stack):
    tgt = stack["tgt"]
    with requests.get(f"{tgt}/events", stream=True, timeout=4) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        for raw_line in resp.iter_lines(decode_unicode=True):
            if raw_line and raw_line.startswith("data: "):
                payload = json.loads(raw_line[6:])
                assert payload["sim_demo_victim"] is True
                break
        else:
            pytest.fail("Did not receive SSE event from target /events")


def test_attacker_contract_probe_start_409_stop(stack):
    eng = stack["eng"]
    tgt = stack["tgt"]
    atk = stack["atk"]

    # GET /api/state
    r_st = requests.get(f"{atk}/api/state", timeout=2)
    assert r_st.status_code == 200
    st = r_st.json()
    for key, typ in [
        ("running", bool),
        ("stop", bool),
        ("progress", int),
        ("total", int),
        ("log", list),
        ("src_ip", str),
        ("stats", dict),
    ]:
        assert key in st
        assert isinstance(st[key], typ)

    # Probe refuses non-victim URL (mock engine URL)
    r_bad_probe = requests.post(f"{atk}/api/probe", json={"victim_url": eng}, timeout=3)
    assert r_bad_probe.status_code == 400
    assert "detail" in r_bad_probe.json()

    # Probe rejects URL with credentials or invalid scheme
    r_cred = requests.post(f"{atk}/api/probe", json={"victim_url": "http://admin:secret@127.0.0.1:9001"}, timeout=3)
    assert r_cred.status_code == 400
    r_ftp = requests.post(f"{atk}/api/probe", json={"victim_url": "ftp://127.0.0.1:9001"}, timeout=3)
    assert r_ftp.status_code == 400

    # Probe accepts valid demo victim
    r_ok_probe = requests.post(f"{atk}/api/probe", json={"victim_url": tgt}, timeout=3)
    assert r_ok_probe.status_code == 200
    pj = r_ok_probe.json()
    for k in ("device_id", "role", "ip", "mode"):
        assert k in pj and isinstance(pj[k], str)

    # Start rejects unknown scenario with 400
    r_bad_sc = requests.post(
        f"{atk}/api/start",
        json={"engine_url": eng, "victim_url": tgt, "scenario": "unknown_exploit"},
        timeout=3,
    )
    assert r_bad_sc.status_code == 400

    # Start rejects non-victim target with 400
    r_bad_tgt = requests.post(
        f"{atk}/api/start",
        json={"engine_url": eng, "victim_url": eng, "scenario": "recon_scan"},
        timeout=3,
    )
    assert r_bad_tgt.status_code == 400

    # Start valid scenario -> 200, second start -> 409, stop -> 200
    r_start = requests.post(
        f"{atk}/api/start",
        json={"engine_url": eng, "victim_url": tgt, "scenario": "burst"},
        timeout=3,
    )
    assert r_start.status_code == 200
    sj = r_start.json()
    assert sj["started"] is True
    assert isinstance(sj["target"], str)

    r_double = requests.post(
        f"{atk}/api/start",
        json={"engine_url": eng, "victim_url": tgt, "scenario": "burst"},
        timeout=3,
    )
    assert r_double.status_code == 409

    r_stop = requests.post(f"{atk}/api/stop", timeout=3)
    assert r_stop.status_code == 200
    assert r_stop.json() == {"ok": True}

    # Wait until stopped
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not requests.get(f"{atk}/api/state", timeout=2).json()["running"]:
            break
        time.sleep(0.1)
    assert requests.get(f"{atk}/api/state", timeout=2).json()["running"] is False

    # SSE stream on attacker /events
    with requests.get(f"{atk}/events", stream=True, timeout=4) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        for raw_line in resp.iter_lines(decode_unicode=True):
            if raw_line and raw_line.startswith("data: "):
                payload = json.loads(raw_line[6:])
                assert "running" in payload and "stats" in payload
                break
        else:
            pytest.fail("Did not receive SSE event from attacker /events")
