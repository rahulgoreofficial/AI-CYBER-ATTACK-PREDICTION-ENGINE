"""
Regression tests for:
1. Monitored Endpoint (`target.py`) mobile LAN viewer auto-identification & `POST /api/identity`
   without breaking callback URL reachability or explicit CLI identity.
2. `SimBridge` propagation of `victim_name`, `victim_ip`, `victim_role` onto alerts/incidents
   and lab network topology nodes.
3. Physical LAN service (`lan_service.py`) overlaying active `/sim/*` alerts onto matching LAN devices
   (e.g. mobile device at 192.168.7.5) and clearing when restored.
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_DIR = PROJECT_ROOT / "tests" / "contract"
TARGET_DIR = PROJECT_ROOT / "cybershield_sim" / "target_app"

for p in (PROJECT_ROOT, CONTRACT_DIR, TARGET_DIR):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

import target as target_mod  # noqa: E402
from backend.app import main as main_mod  # noqa: E402
from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import lan_service as lan_service_mod  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.sim_bridge import SimBridge  # noqa: E402


def _make_isolated_engine_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[SimBridge, TestClient]:
    db_path = tmp_path / "mobile_overlay_test.db"
    bridge = SimBridge(db_path=db_path, rng_seed=42)
    app = FastAPI()
    app.add_exception_handler(RequestValidationError, main_mod.validation_exception_handler)
    app.add_exception_handler(Exception, main_mod.unhandled_exception_handler)
    app.include_router(sim_router.router)
    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)
    client = TestClient(app)
    return bridge, client


def test_target_mobile_viewer_auto_identity_and_api_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    rt = target_mod.TargetRuntime(
        engine_url="http://192.168.7.4:8000",
        name="Mind-Flayer",
        role="workstation",
        ip="192.168.7.4",
        port=9001,
    )
    # Default auto-detected PC name (non-explicit CLI flag) should adapt to a mobile LAN viewer
    monkeypatch.setattr(rt, "_explicit_identity", False, raising=False)
    monkeypatch.setattr(target_mod, "runtime", rt)
    monkeypatch.setattr(target_mod, "get_runtime", lambda: rt)

    # Observing a mobile browser on LAN switches displayed device identity + IP
    # while keeping `_bind_ip` intact for engine->target callback URLs.
    rt.observe_viewer(
        "192.168.7.5",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile Safari/537.36",
    )
    assert rt.name == "Mobile Device (192.168.7.5)"
    assert rt.role == "mobile"
    assert rt.ip == "192.168.7.5"
    assert getattr(rt, "_bind_ip", "192.168.7.4") == "192.168.7.4"

    # Manual identity edit via POST /api/identity updates status cleanly
    with TestClient(target_mod.app) as client:
        r_upd = client.post(
            "/api/identity",
            json={"name": "Rahul Pixel 8", "role": "mobile", "ip": "192.168.7.5"},
        )
        assert r_upd.status_code == 200, r_upd.text
        st = client.get("/status").json()
        assert st["sim_demo_victim"] is True
        assert st["name"] == "Rahul Pixel 8"
        assert st["role"] == "mobile"
        assert st["ip"] == "192.168.7.5"

        # Once explicitly customized via API/CLI, another LAN viewer must not overwrite it
        rt.observe_viewer("192.168.7.99", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148")
        assert rt.name == "Rahul Pixel 8"

        # Invalid blank name / invalid role must be rejected cleanly with 4xx
        r_bad_role = client.post("/api/identity", json={"name": "Valid", "role": "toaster"})
        assert 400 <= r_bad_role.status_code < 500


def test_sim_bridge_victim_metadata_and_lan_overlay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bridge, client = _make_isolated_engine_client(tmp_path, monkeypatch)
    monkeypatch.setattr(sim_bridge_mod, "_direct_http", lambda *a, **kw: None)

    reg = client.post(
        "/sim/register",
        json={
            "id": "PC-DEMO-MOB",
            "name": "Mobile Device (192.168.7.5)",
            "role": "mobile",
            "url": "http://192.168.7.4:9001",
            "ip": "192.168.7.5",
        },
    )
    assert reg.status_code == 200

    # Trigger PORT_SCAN_PATTERN (>= 8 distinct ports)
    events = [
        {"src_ip": "192.168.7.4", "dst_id": "PC-DEMO-MOB", "dst_port": 2000 + p, "flows": 2}
        for p in range(9)
    ]
    ing = client.post("/sim/ingest", json={"events": events})
    assert ing.status_code == 200

    st = client.get("/sim/state").json()
    inc = st["incident"]
    assert inc is not None
    assert inc["victim"] == "PC-DEMO-MOB"
    assert inc["victim_name"] == "Mobile Device (192.168.7.5)"
    assert inc["victim_ip"] == "192.168.7.5"
    assert inc["victim_role"] == "mobile"

    topo = bridge.get_lab_network_topology()
    mob_node = next(n for n in topo["nodes"] if n["id"] == "PC-DEMO-MOB")
    assert mob_node["ip_address"] == "192.168.7.5"
    assert "Mobile Device (192.168.7.5)" in mob_node["label"]

    # Verify LAN service overlays the active attack onto the physical 192.168.7.5 LAN node
    # and elevates its risk without falsely marking Mind-Flayer host or router under_attack.
    monkeypatch.setattr(lan_service_mod, "get_sim_bridge", lambda: bridge, raising=False)
    sample_lan: list[dict[str, Any]] = [
        {
            "device_id": "LAN-ROUTER-192-168-7-1",
            "ip_address": "192.168.7.1",
            "device_type": "router",
            "role": "Default Gateway",
            "label": "ROUTER\n192.168.7.1",
            "risk_level": "critical",
            "dynamic_risk_score": 0.95,
            "attack_probability": 0.95,
            "is_host": False,
        },
        {
            "device_id": "LAN-PC-192-168-7-4",
            "ip_address": "192.168.7.4",
            "device_type": "server",
            "role": "Host Machine",
            "label": "SERVER\nMind-Flayer",
            "risk_level": "high",
            "dynamic_risk_score": 0.735,
            "attack_probability": 0.735,
            "is_host": True,
        },
        {
            "device_id": "LAN-MOBILE-192-168-7-5",
            "ip_address": "192.168.7.5",
            "device_type": "mobile",
            "role": "Mobile Device",
            "label": "MOBILE\n192.168.7.5",
            "risk_level": "medium",
            "dynamic_risk_score": 0.325,
            "attack_probability": 0.325,
            "is_host": False,
        },
    ]

    overlaid = lan_service_mod._overlay_sim_state_on_lan_devices([dict(d) for d in sample_lan])
    by_ip = {d["ip_address"]: d for d in overlaid}
    assert by_ip["192.168.7.5"].get("sim_state") == "under_attack"
    assert by_ip["192.168.7.5"]["risk_level"] == "critical"
    assert by_ip["192.168.7.5"]["dynamic_risk_score"] >= 0.92
    assert by_ip["192.168.7.5"]["attack_probability"] >= 0.92
    assert by_ip["192.168.7.4"].get("sim_state") in (None, "normal")
    assert by_ip["192.168.7.1"].get("sim_state") in (None, "normal")

    # Restoring clears the incident and overlay
    client.post("/sim/restore-all")
    restored = lan_service_mod._overlay_sim_state_on_lan_devices([dict(d) for d in sample_lan])
    by_ip_restored = {d["ip_address"]: d for d in restored}
    assert by_ip_restored["192.168.7.5"].get("sim_state") is None
