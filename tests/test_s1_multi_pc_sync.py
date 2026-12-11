"""Stage S1 tests: unit, 3-endpoint discovery & campaign sync, negative cases, recovery, and UI checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
import pytest
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TARGET_DIR = PROJECT_ROOT / "cybershield_sim" / "target_app"
ATTACKER_DIR = PROJECT_ROOT / "cybershield_sim" / "attacker_app"

for _p in (PROJECT_ROOT, TARGET_DIR, ATTACKER_DIR, PROJECT_ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import lab_config as lab_cfg_mod  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.sim_bridge import RegisterIn, SimBridge  # noqa: E402
import attacker as attacker_mod  # noqa: E402
import target as target_mod  # noqa: E402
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


def _free_port_on(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# 1. UNIT TESTS (mocked routes, IP warnings, roster expiry, reach-back, handshake)
# ---------------------------------------------------------------------------


def test_advertised_ip_selection_with_mocked_routes_and_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    """detect_ip_toward must select local IP based on route toward configured engine host."""
    class _FakeRouteSock:
        def __init__(self, *_a, **_kw) -> None:
            self._peer: tuple[str, int] | None = None

        def settimeout(self, _t: float) -> None:
            return None

        def connect(self, addr: tuple[str, int]) -> None:
            self._peer = addr

        def getsockname(self) -> tuple[str, int]:
            assert self._peer is not None
            host = self._peer[0]
            if host.startswith("192.168.50."):
                return ("192.168.50.23", 55555)
            if host.startswith("172.20.10."):
                return ("172.20.10.4", 55555)
            return ("192.168.56.1", 55555)  # simulate VirtualBox default route

        def close(self) -> None:
            return None

    ip_hotspot = lab_cfg_mod.detect_ip_toward("172.20.10.1", 8000, socket_factory=_FakeRouteSock)
    ip_lan = lab_cfg_mod.detect_ip_toward("192.168.50.10", 8000, socket_factory=_FakeRouteSock)
    ip_dummy = lab_cfg_mod.detect_ip_toward("8.8.8.8", 80, socket_factory=_FakeRouteSock)

    assert ip_hotspot == "172.20.10.4"
    assert ip_lan == "192.168.50.23"
    assert ip_dummy == "192.168.56.1"

    # Warnings on loopback, link-local 169.254.x.x, VirtualBox/Docker 192.168.56.x, and 172.16-31.x
    cat, warn = lab_cfg_mod.classify_ip_warning("127.0.0.1", "http://192.168.50.10:8000")
    assert cat == "loopback" and warn and "--advertise-ip" in warn

    cat, warn = lab_cfg_mod.classify_ip_warning("169.254.12.34", "http://192.168.50.10:8000")
    assert cat == "link_local" and warn and "--advertise-ip" in warn

    cat, warn = lab_cfg_mod.classify_ip_warning("192.168.56.1", "http://192.168.50.10:8000")
    assert cat == "virtual_adapter" and warn and "--advertise-ip" in warn

    cat, warn = lab_cfg_mod.classify_ip_warning("172.20.10.4", "http://192.168.50.10:8000")
    assert cat == "rfc1918_172" and warn and "--advertise-ip" in warn

    cat, warn = lab_cfg_mod.classify_ip_warning("192.168.50.23", "http://192.168.50.10:8000")
    assert cat == "private_lan" and warn is None


def test_engine_roster_no_leakage_expiry_and_reachback_unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify reach-back true/false, roster omits risk/criticality, and stale expiry removes target."""
    bridge = SimBridge(db_path=tmp_path / "unit_s1.db", rng_seed=7)
    bridge.config["stale_after_s"] = 0.25

    def _mock_http(_method: str, url: str, timeout: float = 2.0):
        class _R:
            def __init__(self, code: int, payload: dict) -> None:
                self.status_code = code
                self._payload = payload
                self.text = json.dumps(payload)

            def json(self):
                return self._payload

        if "10.0.0.10" in url:
            return _R(200, {"sim_demo_victim": True, "mode": "normal", "device_id": "PC-GOOD"})
        if "10.0.0.11" in url:
            raise requests.exceptions.ConnectTimeout("timed out connecting to firewall")
        return _R(200, {"ok": True})  # non-victim lacking sim_demo_victim

    monkeypatch.setattr(sim_bridge_mod, "_direct_http", _mock_http)

    assert bridge.register(RegisterIn(id="PC-GOOD", name="Good", role="workstation", url="http://10.0.0.10:9001", ip="10.0.0.10")) == {"state": "normal"}
    assert bridge.register(RegisterIn(id="PC-FW", name="Firewalled", role="server", url="http://10.0.0.11:9001", ip="10.0.0.11")) == {"state": "normal"}

    # Wait briefly for async reach-back threads or invoke directly to avoid nondeterminism
    bridge._probe_endpoint_reachability("PC-GOOD", "http://10.0.0.10:9001")
    bridge._probe_endpoint_reachability("PC-FW", "http://10.0.0.11:9001")

    roster = bridge.get_lab_roster()
    by_id = {r["id"]: r for r in roster}
    assert set(by_id.keys()) == {"PC-GOOD", "PC-FW"}
    assert by_id["PC-GOOD"]["reachable_from_engine"] is True
    assert by_id["PC-GOOD"]["reach_error"] is None
    assert by_id["PC-FW"]["reachable_from_engine"] is False
    assert "timeout" in (by_id["PC-FW"]["reach_error"] or "").lower()
    assert "PC-FW registered but the engine cannot reach" in (by_id["PC-FW"]["reach_warning"] or "")

    for entry in roster:
        for forbidden in ("criticality", "vulnerability", "dynamic_risk_score", "attack_probability", "exposure"):
            assert forbidden not in entry

    st = bridge.get_state()
    assert any("PC-FW registered but the engine cannot reach" in w for w in st["reachability_warnings"])

    # Poll until stale_after_s (0.25s) expires -> removed from roster AND from predictions
    bridge._devices["PC-FW"]["last_seen"] = time.time() - 1.0
    wait_until(
        lambda: (bridge._maintenance_tick() or True) and "PC-FW" not in {r["id"] for r in bridge.get_lab_roster()},
        timeout_s=3.0,
        interval_s=0.05,
        description="PC-FW expired from roster",
    )
    pred_ids = {p["device_id"] for p in bridge.get_lab_predictions(top_k=10)["predictions"]}
    assert "PC-FW" not in pred_ids
    bridge.stop_background_workers()


def test_generator_handshake_refusal_and_optional_udp_announce(tmp_path: Path) -> None:
    """Generator refuses non-demo URLs on both /api/probe and roster self-verify; supports UDP beacon format."""
    eng_app = FastAPI()
    bridge = SimBridge(db_path=tmp_path / "udp.db")

    @eng_app.get("/sim/lab/roster")
    def _roster():
        return [
            {
                "id": "FAKE-WEB",
                "name": "Fake",
                "role": "web_server",
                "url": "http://fake.local",
                "ip": "10.0.0.9",
                "last_seen": time.time(),
                "online": True,
                "reachable_from_engine": True,
                "reach_error": None,
            }
        ]

    fake_app = FastAPI()

    @fake_app.get("/status")
    def _fake_status():
        return JSONResponse(status_code=200, content={"ok": True, "service": "apache"})

    eng_c = TestClient(eng_app)
    fake_c = TestClient(fake_app)

    class _Sess:
        trust_env = False

        def get(self, url: str, timeout=None, **_kw):
            c = eng_c if "engine.local" in url else fake_c
            p = "/" + url.split("://", 1)[1].split("/", 1)[1] if "/" in url.split("://", 1)[1] else "/"
            return c.get(p)

        def close(self):
            return None

    rt = attacker_mod.AttackerRuntime(src_ip="10.0.0.5", default_engine="http://engine.local", default_victim="")
    rt._session = _Sess()  # type: ignore[assignment]
    try:
        with pytest.raises(Exception) as exc_info:
            rt.probe_victim("http://fake.local")
        assert "not a Demo Victim App" in str(exc_info.value)

        roster = rt.refresh_roster_once()
        assert len(roster) == 1
        assert roster[0]["reachable_from_generator"] is False
        assert "handshake" in (roster[0]["generator_reach_error"] or "").lower()

        # Verify optional UDP beacon merge formatting
        rt._udp_endpoints["http://10.0.0.15:9001"] = {
            "id": "PC-UDP",
            "name": "PC-UDP",
            "role": "workstation",
            "ip": "10.0.0.15",
            "url": "http://10.0.0.15:9001",
            "ts": time.time(),
        }
        merged = rt.refresh_roster_once()
        assert any(r["id"] == "PC-UDP" and r["source"] == "udp_announce" for r in merged)
    finally:
        rt.shutdown()
        bridge.stop_background_workers()


# ---------------------------------------------------------------------------
# 2. MULTI-ENDPOINT INTEGRATION, CAMPAIGN SYNC, AND RECOVERY (1+1+3 ON DISTINCT IPS)
# ---------------------------------------------------------------------------


def _spawn_endpoint(
    bind_host: str,
    port: int,
    engine_url: str,
    dev_id: str,
    role: str,
    log_path: Path,
    adv_ip: str | None = None,
    announce_port: int | None = None,
) -> ManagedProcess:
    cmd = [
        VENV_PYTHON,
        TARGET_SCRIPT,
        "--host",
        bind_host,
        "--port",
        str(port),
        "--engine",
        engine_url,
        "--id",
        dev_id,
        "--name",
        f"Lab-{dev_id}",
        "--role",
        role,
        "--advertise-ip",
        adv_ip or bind_host,
    ]
    if announce_port is not None:
        cmd.extend(["--announce", "--announce-port", str(announce_port)])
    proc = ManagedProcess(cmd=cmd, log_path=log_path, extra_env={"PYTHONUNBUFFERED": "1"}).start()
    wait_until(
        lambda: http_req("GET", f"http://{adv_ip or bind_host}:{port}/status", timeout=2.0).status_code == 200
        if bind_host != "127.0.0.1" or not adv_ip or adv_ip == "127.0.0.1"
        else http_req("GET", f"http://{bind_host}:{port}/status", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        interval_s=0.1,
        description=f"endpoint {dev_id} :{port} ready",
    )
    return proc


def test_multi_endpoint_discovery_campaign_sync_and_recovery(tmp_path: Path) -> None:
    """
    1 Engine + 1 Generator + 3 Endpoints on distinct addresses/ports (127.0.0.1, 127.0.0.2, 127.0.0.3):
    - All 3 appear in roster + generator within 4 s with reachability matrix true
    - Sequential campaign on PC-03 then PC-04 isolates alerts per target
    - Engine restart mid-run -> all surviving endpoints re-register within 4 s
    - Killing PC-05 -> marked offline and removed from roster & forecast within ~10 s
    - UI check on Generator roster cards & single-screen fit
    """
    b_port = _free_port_on("127.0.0.1")
    a_port = _free_port_on("127.0.0.1")
    ep_specs = [
        ("PC-03", "127.0.0.1", _free_port_on("127.0.0.1"), "workstation"),
        ("PC-04", "127.0.0.2", _free_port_on("127.0.0.2"), "server"),
        ("PC-05", "127.0.0.3", _free_port_on("127.0.0.3"), "database"),
    ]
    engine_url = f"http://127.0.0.1:{b_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"
    db_path = tmp_path / "s1_multi.db"

    backend = None
    attacker = None
    endpoints: dict[str, ManagedProcess] = {}
    t_start = time.monotonic()
    try:
        backend = spawn_backend(b_port, db_path, LOGS_DIR / "s1_backend.log")
        for eid, eip, eport, erole in ep_specs:
            endpoints[eid] = _spawn_endpoint(
                eip, eport, engine_url, eid, erole, LOGS_DIR / f"s1_{eid}.log", adv_ip=eip
            )

        atk_cmd = [
            VENV_PYTHON,
            ATTACKER_SCRIPT,
            "--host",
            "127.0.0.1",
            "--port",
            str(a_port),
            "--engine",
            engine_url,
            "--advertise-ip",
            "127.0.0.1",
        ]
        attacker = ManagedProcess(cmd=atk_cmd, log_path=LOGS_DIR / "s1_attacker.log", extra_env={"PYTHONUNBUFFERED": "1"}).start()
        wait_until(
            lambda: http_req("GET", f"{attacker_url}/api/state", timeout=2.0).status_code == 200,
            timeout_s=15.0,
            interval_s=0.1,
            description="generator ready",
        )

        # All 3 endpoints appear in Engine roster & Generator discovery list within 4 s
        roster = wait_until(
            lambda: (
                lambda r: r if (len(r) == 3 and all(x.get("reachable_from_engine") is True for x in r)) else None
            )(http_req("GET", f"{engine_url}/sim/lab/roster", timeout=2.0).json()),
            timeout_s=5.0,
            interval_s=0.1,
            description="all 3 endpoints reachable in engine roster",
        )
        assert {r["id"] for r in roster} == {"PC-03", "PC-04", "PC-05"}

        atk_state = wait_until(
            lambda: (
                lambda s: s
                if (
                    len(s.get("roster", [])) == 3
                    and all(x.get("reachable_from_generator") and x.get("reachable_from_engine") for x in s["roster"])
                )
                else None
            )(http_req("GET", f"{attacker_url}/api/state", timeout=2.0).json()),
            timeout_s=5.0,
            interval_s=0.1,
            description="generator discovers and verifies all 3 endpoints",
        )
        assert len(atk_state["roster"]) == 3

        # Per-endpoint alert isolation: burst PC-03, verify PC-04 & PC-05 stay normal, check last_contact
        pc03_url = f"http://127.0.0.1:{ep_specs[0][2]}"
        pc04_url = f"http://127.0.0.2:{ep_specs[1][2]}"
        pc05_url = f"http://127.0.0.3:{ep_specs[2][2]}"

        assert http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={"engine_url": engine_url, "victim_url": pc03_url, "scenario": "burst", "speed": "normal"},
        ).status_code == 200

        wait_until(
            lambda: http_req("GET", f"{pc03_url}/status", timeout=2.0).json().get("mode") == "under_attack",
            timeout_s=4.0,
            interval_s=0.1,
            description="PC-03 enters under_attack",
        )
        st4 = http_req("GET", f"{pc04_url}/status", timeout=2.0).json()
        st5 = http_req("GET", f"{pc05_url}/status", timeout=2.0).json()
        assert st4["mode"] == "normal"
        assert st5["mode"] == "normal"

        # Check who last contacted PC-03
        st3 = http_req("GET", f"{pc03_url}/status", headers={"X-Target-UI": "1"}, timeout=2.0).json()
        assert st3["last_attacker_contact"] is not None
        assert st3["last_attacker_contact"]["ip"] in ("127.0.0.1", "127.0.0.2")

        # Playwright UI check on Generator & Target Connection Doctor pages
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-proxy-server"])
            ctx = browser.new_context(viewport={"width": 1366, "height": 768})
            page = ctx.new_page()
            page.goto(attacker_url, wait_until="domcontentloaded")
            page.wait_for_selector(".roster-card", timeout=5000)
            assert page.locator(".roster-card").count() == 3
            fits = page.evaluate(
                "document.documentElement.scrollHeight <= window.innerHeight && "
                "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
            )
            assert fits, "Generator UI with 3 roster cards overflowed 1366x768"

            page_t = ctx.new_page()
            page_t.goto(pc03_url, wait_until="domcontentloaded")
            page_t.wait_for_selector("#docAdvertisedIp", timeout=5000)
            assert "Advertised: 127.0.0.1" in page_t.inner_text("#docAdvertisedIp")
            assert "Contacted by:" in page_t.inner_text("#docLastContactBy")
            assert "awaiting peer" not in page_t.inner_text("#docLastContactBy")
            ctx.close()
            browser.close()

        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: not http_req("GET", f"{attacker_url}/api/state", timeout=2.0).json()["running"],
            timeout_s=5.0,
            interval_s=0.1,
            description="generator stopped",
        )
        http_req("POST", f"{engine_url}/sim/restore-all")
        http_req("POST", f"{pc03_url}/control/restore")

        # Switch target to PC-04 and verify only PC-04 shows under_attack while PC-03 stays normal
        assert http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={"engine_url": engine_url, "victim_url": pc04_url, "scenario": "burst", "speed": "normal"},
        ).status_code == 200
        wait_until(
            lambda: http_req("GET", f"{pc04_url}/status", timeout=2.0).json().get("mode") == "under_attack",
            timeout_s=4.0,
            interval_s=0.1,
            description="PC-04 enters under_attack",
        )
        assert http_req("GET", f"{pc03_url}/status", timeout=2.0).json()["mode"] == "normal"
        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: not http_req("GET", f"{attacker_url}/api/state", timeout=2.0).json()["running"],
            timeout_s=5.0,
            interval_s=0.1,
            description="generator stopped after second hop",
        )
        http_req("POST", f"{engine_url}/sim/restore-all")

        # Recovery 1: Engine restart -> endpoints re-register within 4 s
        backend.stop()
        wait_until(
            lambda: http_req("GET", f"{pc03_url}/status", timeout=2.0).json().get("engine_connected") is False,
            timeout_s=8.0,
            interval_s=0.1,
            description="endpoint sees engine down",
        )
        backend = spawn_backend(b_port, db_path, LOGS_DIR / "s1_backend_restarted.log")
        restart_t0 = time.monotonic()
        wait_until(
            lambda: len(http_req("GET", f"{engine_url}/sim/lab/roster", timeout=2.0).json()) == 3,
            timeout_s=6.0,
            interval_s=0.1,
            description="all 3 endpoints re-register after engine restart",
        )
        rereg_s = time.monotonic() - restart_t0
        assert rereg_s <= 4.0, f"Re-registration took too long: {rereg_s:.2f}s"

        # Recovery 2: Kill PC-05 -> marked offline and removed from roster & forecast within ~10 s
        endpoints["PC-05"].stop()
        del endpoints["PC-05"]
        kill_t0 = time.monotonic()
        wait_until(
            lambda: "PC-05" not in {r["id"] for r in http_req("GET", f"{engine_url}/sim/lab/roster", timeout=2.0).json()},
            timeout_s=13.0,
            interval_s=0.2,
            description="killed PC-05 removed from roster after ~10s timeout",
        )
        offline_elapsed = time.monotonic() - kill_t0
        assert offline_elapsed <= 11.5
        preds = http_req("GET", f"{engine_url}/api/predictions", params={"source": "sim", "top_k": 10}, timeout=2.0).json()
        assert "PC-05" not in {p["device_id"] for p in preds["predictions"]}
    finally:
        if attacker:
            attacker.stop()
        for p in endpoints.values():
            p.stop()
        if backend:
            backend.stop()
    assert t_start > 0


# ---------------------------------------------------------------------------
# 3. NEGATIVE DIAGNOSTIC TESTS (missing --engine, wrong --engine, wrong IP, 127.0.0.1 bind)
# ---------------------------------------------------------------------------


def test_negative_missing_engine_and_loopback_mismatch_refused(tmp_path: Path) -> None:
    """Target & generator refuse to start silently without --engine or with loopback+LAN mismatch."""
    env = os.environ.copy()
    env.pop("CYBERSHIELD_ENGINE_URL", None)
    env["CYBERSHIELD_TARGET_SETTINGS_PATH"] = str(tmp_path / "missing_tgt.json")
    env["CYBERSHIELD_ATTACKER_SETTINGS_PATH"] = str(tmp_path / "missing_atk.json")

    res_t = subprocess.run(
        [VENV_PYTHON, TARGET_SCRIPT],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert res_t.returncode != 0
    assert "--engine" in (res_t.stderr + res_t.stdout)

    res_a = subprocess.run(
        [VENV_PYTHON, ATTACKER_SCRIPT],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert res_a.returncode != 0
    assert "--engine" in (res_a.stderr + res_a.stdout)

    # Loopback --engine combined with non-loopback --advertise-ip refused clearly
    res_mis = subprocess.run(
        [VENV_PYTHON, TARGET_SCRIPT, "--engine", "http://127.0.0.1:8000", "--advertise-ip", "192.168.1.50"],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert res_mis.returncode != 0
    assert "loopback" in (res_mis.stderr + res_mis.stdout).lower()


def test_negative_wrong_advertise_ip_and_loopback_only_bind(tmp_path: Path) -> None:
    """
    Reproduce real multi-PC misconfigurations on localhost/LAN:
    1. Wrong advertised IP / port unreachable from Engine & Generator
    2. Endpoint bound ONLY to 127.0.0.1 while registered with non-loopback 127.0.0.2 URL
    Both produce explicit on-screen failure reasons & reachability warnings.
    """
    b_port = _free_port_on("127.0.0.1")
    a_port = _free_port_on("127.0.0.1")
    t_port = _free_port_on("127.0.0.1")
    closed_port = _free_port_on("127.0.0.2")

    engine_url = f"http://127.0.0.1:{b_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"

    backend = attacker = target_lo = None
    try:
        backend = spawn_backend(b_port, tmp_path / "neg.db", LOGS_DIR / "s1_neg_backend.log")

        # Bind target strictly to 127.0.0.1, but tell it to advertise unreachable 127.0.0.2:t_port!
        target_lo = _spawn_endpoint(
            "127.0.0.1",
            t_port,
            engine_url,
            "PC-LO-ONLY",
            "workstation",
            LOGS_DIR / "s1_neg_target.log",
            adv_ip="127.0.0.2",
        )
        attacker = ManagedProcess(
            cmd=[VENV_PYTHON, ATTACKER_SCRIPT, "--host", "127.0.0.1", "--port", str(a_port), "--engine", engine_url, "--advertise-ip", "127.0.0.1"],
            log_path=LOGS_DIR / "s1_neg_attacker.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()
        wait_until(
            lambda: http_req("GET", f"{attacker_url}/api/state", timeout=2.0).status_code == 200,
            timeout_s=15.0,
            interval_s=0.1,
            description="neg attacker ready",
        )

        # Register a second endpoint whose URL points to a closed/firewalled port, kept alive via heartbeat
        bad_hb_stop = threading.Event()

        def _bad_ep_hb() -> None:
            while not bad_hb_stop.is_set():
                try:
                    http_req(
                        "POST",
                        f"{engine_url}/sim/register",
                        json={"id": "PC-BAD-PORT", "name": "PC-BAD-PORT", "role": "server", "url": f"http://127.0.0.2:{closed_port}", "ip": "127.0.0.2"},
                    )
                except Exception:
                    pass
                if bad_hb_stop.wait(2.0):
                    break

        bad_hb_thread = threading.Thread(target=_bad_ep_hb, daemon=True)
        bad_hb_thread.start()

        # Engine reach-back must detect unreachable URLs cleanly with explicit warning text
        eng_state = wait_until(
            lambda: (
                lambda s: s
                if (
                    len(s.get("reachability_warnings", [])) >= 2
                    and any(d["id"] == "PC-LO-ONLY" and d.get("reachable_from_engine") is False for d in s["devices"])
                )
                else None
            )(http_req("GET", f"{engine_url}/sim/state", timeout=2.0).json()),
            timeout_s=8.0,
            interval_s=0.15,
            description="engine detects reach-back failures for loopback-bound and closed-port targets",
        )
        assert any("PC-LO-ONLY registered but the engine cannot reach" in w for w in eng_state["reachability_warnings"])
        assert any("Check firewall or advertised IP" in w for w in eng_state["reachability_warnings"])

        # Generator reachability matrix must converge cleanly to FAIL + real reason for both
        atk_st = wait_until(
            lambda: (
                lambda s: s
                if (
                    len(s.get("roster", [])) >= 2
                    and all(
                        r.get("reachable_from_engine") is False and r.get("reachable_from_generator") is False
                        for r in s["roster"]
                    )
                )
                else None
            )(http_req("GET", f"{attacker_url}/api/state", timeout=2.0).json()),
            timeout_s=10.0,
            interval_s=0.15,
            description="generator reports Eng->Ep FAIL and Gen->Ep FAIL with explicit reasons",
        )
        for row in atk_st["roster"]:
            assert row["reachable_from_engine"] is False
            assert row["reachable_from_generator"] is False
            assert row["engine_reach_error"]
            assert row["generator_reach_error"]

        # Verify Playwright renders FAIL pills on Generator AND explicit reach-back warning + Doctor on Dashboard
        vite_port = _free_port_on("127.0.0.1")
        vite_js = str(PROJECT_ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js")
        vite = ManagedProcess(
            cmd=["node", vite_js, "preview", "--host", "127.0.0.1", "--port", str(vite_port), "--strictPort"],
            cwd=PROJECT_ROOT / "frontend",
            log_path=LOGS_DIR / "s1_neg_vite.log",
        ).start()
        wait_until(
            lambda: http_req("GET", f"http://127.0.0.1:{vite_port}", timeout=2.0).status_code == 200,
            timeout_s=15.0,
            description="neg vite preview ready",
        )
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-proxy-server"])
            page = browser.new_page(viewport={"width": 1366, "height": 768})
            page.goto(attacker_url, wait_until="domcontentloaded")
            page.wait_for_selector(".reach-pill.fail", timeout=5000)
            txt = page.inner_text("#rosterList")
            assert "Eng->Ep: FAIL" in txt
            assert "Gen->Ep: FAIL" in txt

            dash_ctx = browser.new_context(viewport={"width": 1366, "height": 768})
            dash_ctx.add_init_script(f"window.__CYBERSHIELD_API_BASE__ = '{engine_url}';")
            dash = dash_ctx.new_page()
            dash.goto(f"http://127.0.0.1:{vite_port}", wait_until="domcontentloaded")
            dash.get_by_text("PC-LO-ONLY registered but the engine cannot reach").first.wait_for(timeout=8000)
            dash.get_by_role("button", name="Live Incident").click()
            dash.get_by_text("Connection Doctor (Multi-PC Sync & Reach-Back)").wait_for(timeout=5000)
            dash.get_by_role("button", name="Test connection").click()
            dash.get_by_text("ms", exact=False).first.wait_for(timeout=5000)
            dash_ctx.close()
            browser.close()
    finally:
        if 'bad_hb_stop' in locals():
            bad_hb_stop.set()
        if 'bad_hb_thread' in locals():
            bad_hb_thread.join(timeout=2.0)
        if 'vite' in locals() and vite:
            vite.stop()
        if attacker:
            attacker.stop()
        if target_lo:
            target_lo.stop()
        if backend:
            backend.stop()
