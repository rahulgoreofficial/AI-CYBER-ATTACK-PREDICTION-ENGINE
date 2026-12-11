"""Automated diagnostics, wrong-URL Connection Doctor, counter consistency, and companion UI tests."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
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


def _spawn_target(port: int, engine_url: str, log_name: str, extra_args: list[str] | None = None) -> ManagedProcess:
    cmd = [
        VENV_PYTHON,
        TARGET_SCRIPT,
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--engine",
        engine_url,
    ]
    if extra_args:
        cmd.extend(extra_args)
    proc = ManagedProcess(cmd=cmd, log_path=LOGS_DIR / log_name, extra_env={"PYTHONUNBUFFERED": "1"}).start()
    wait_until(
        lambda: http_req("GET", f"http://127.0.0.1:{port}/status", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        interval_s=0.1,
        description=f"target :{port} ready",
    )
    return proc


def _spawn_attacker(port: int, engine_url: str, victim_url: str, log_name: str) -> ManagedProcess:
    cmd = [
        VENV_PYTHON,
        ATTACKER_SCRIPT,
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--engine",
        engine_url,
        "--victim",
        victim_url,
    ]
    proc = ManagedProcess(cmd=cmd, log_path=LOGS_DIR / log_name, extra_env={"PYTHONUNBUFFERED": "1"}).start()
    wait_until(
        lambda: http_req("GET", f"http://127.0.0.1:{port}/api/state", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        interval_s=0.1,
        description=f"attacker :{port} ready",
    )
    return proc


def test_three_app_preflight_doctor_and_counter_sync(tmp_path: Path) -> None:
    backend_port = free_port()
    target_port = free_port()
    attacker_port = free_port()
    engine_url = f"http://127.0.0.1:{backend_port}"
    target_url = f"http://127.0.0.1:{target_port}"
    attacker_url = f"http://127.0.0.1:{attacker_port}"

    backend = spawn_backend(backend_port, tmp_path / "sync_diag.db", LOGS_DIR / "diag_ok_backend.log")
    target = None
    attacker = None
    try:
        target = _spawn_target(
            target_port,
            engine_url,
            "diag_ok_target.log",
            extra_args=["--id", "PC-DEMO-01", "--name", "Demo-Workstation"],
        )

        # Wait for endpoint heartbeat & doctor online
        st = wait_until(
            lambda: (
                lambda d: d if d["doctor"]["connected"] is True else None
            )(http_req("GET", f"{target_url}/status").json()),
            timeout_s=6.0,
            interval_s=0.1,
            description="endpoint doctor connected",
        )
        assert st["device_id"] == "PC-DEMO-01"
        assert st["doctor"]["service"] == "cybershield-engine"
        assert st["doctor"]["last_error"] is None
        assert st["doctor"]["last_ok_ts"] is not None
        assert st["doctor"]["rtt_ms"] is not None

        # On-demand Test Connection button endpoint
        test_t = http_req("POST", f"{target_url}/api/test-engine")
        assert test_t.status_code == 200
        assert test_t.json()["ok"] is True

        ping = http_req("GET", f"{engine_url}/sim/ping").json()
        assert ping["ok"] is True
        assert ping["service"] == "cybershield-engine"
        assert isinstance(ping["server_time"], (int, float))
        st_pre = http_req("GET", f"{engine_url}/sim/state").json()
        assert st_pre["last_telemetry_ts"] is None
        assert any(d["id"] == "PC-DEMO-01" and d["online"] for d in st_pre["devices"])

        attacker = _spawn_attacker(attacker_port, engine_url, target_url, "diag_ok_attacker.log")
        atk_doc = wait_until(
            lambda: (
                lambda d: d["doctor"] if d.get("doctor", {}).get("connected") is True else None
            )(http_req("GET", f"{attacker_url}/api/state").json()),
            timeout_s=6.0,
            interval_s=0.1,
            description="attacker startup preflight connected",
        )
        assert atk_doc["service"] == "cybershield-engine"
        assert atk_doc["last_error"] is None

        # Launch recon_scan -> reaches incident + records_sent_ok with zero failures
        start_resp = http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={"engine_url": engine_url, "victim_url": target_url, "scenario": "recon_scan", "speed": "normal"},
        )
        assert start_resp.status_code == 200
        assert start_resp.json() == {"started": True, "target": "PC-DEMO-01"}

        inc = wait_until(
            lambda: http_req("GET", f"{engine_url}/sim/state").json().get("incident"),
            timeout_s=8.0,
            interval_s=0.1,
            description="incident generated under 6s",
        )
        assert inc["pattern"] == "PORT_SCAN_PATTERN"
        assert inc["detection_latency_s"] < 6.0

        eng_state = http_req("GET", f"{engine_url}/sim/state").json()
        assert eng_state["last_telemetry_ts"] is not None
        assert eng_state["generator_rate_rps"] > 0.0

        # Contain endpoint and observe hits_blocked increment separately from records_sent_ok
        iso_resp = http_req("POST", f"{engine_url}/sim/isolate/PC-DEMO-01")
        assert iso_resp.status_code == 200

        atk_blocked = wait_until(
            lambda: (
                lambda s: s if s["stats"]["hits_blocked"] >= 1 else None
            )(http_req("GET", f"{attacker_url}/api/state").json()),
            timeout_s=8.0,
            interval_s=0.1,
            description="generator observes isolated 503 block",
        )
        assert atk_blocked["stats"]["records_sent_ok"] == atk_blocked["stats"]["events_sent"] >= 8
        assert atk_blocked["stats"]["records_failed"] == 0
        assert all(row["status"] == 200 for row in atk_blocked["stats"]["telemetry"])
        assert all(row["reason"] == "200 OK" for row in atk_blocked["stats"]["telemetry"])
    finally:
        if attacker:
            attacker.stop()
        if target:
            target.stop()
        backend.stop()


def test_wrong_engine_url_connection_doctor_and_counter_separation() -> None:
    dead_port = free_port()  # Closed port simulating wrong/unreachable :8100 URL
    target_port = free_port()
    attacker_port = free_port()
    dead_engine_url = f"http://127.0.0.1:{dead_port}"
    target_url = f"http://127.0.0.1:{target_port}"
    attacker_url = f"http://127.0.0.1:{attacker_port}"

    target = _spawn_target(
        target_port,
        dead_engine_url,
        "diag_wrong_target.log",
        extra_args=["--id", "PC-WRONG-01", "--name", "WrongURL-Target"],
    )
    attacker = _spawn_attacker(attacker_port, dead_engine_url, target_url, "diag_wrong_attacker.log")
    try:
        # Target Connection Doctor must report real reason + actionable hint (:8000)
        t_st = wait_until(
            lambda: (
                lambda d: d if d["doctor"]["last_error"] is not None else None
            )(http_req("GET", f"{target_url}/status").json()),
            timeout_s=6.0,
            interval_s=0.1,
            description="target doctor populates error on dead engine port",
        )
        assert t_st["engine_connected"] is False
        assert t_st["doctor"]["connected"] is False
        assert t_st["doctor"]["last_error"] in ("ConnectTimeout", "ConnectionRefused")
        assert "8000" in (t_st["doctor"]["last_hint"] or "")
        assert t_st["doctor"]["last_ok_ts"] is None

        # On-demand target /api/test-engine returns ok: False cleanly
        t_probe = http_req("POST", f"{target_url}/api/test-engine")
        assert t_probe.status_code == 200
        assert t_probe.json()["ok"] is False
        assert t_probe.json()["doctor"]["last_error"] in ("ConnectTimeout", "ConnectionRefused")

        # Attacker startup preflight must ALSO detect unreachable engine + hint
        a_doc = wait_until(
            lambda: (
                lambda s: s["doctor"] if s.get("doctor", {}).get("last_error") is not None else None
            )(http_req("GET", f"{attacker_url}/api/state").json()),
            timeout_s=6.0,
            interval_s=0.1,
            description="attacker preflight populates doctor error",
        )
        assert a_doc["connected"] is False
        assert a_doc["last_error"] in ("ConnectTimeout", "ConnectionRefused")
        assert "8000" in (a_doc["last_hint"] or "")

        # Launch recon_scan while engine is down: must NOT count records_sent_ok, MUST show real failure tokens
        assert http_req(
            "POST",
            f"{attacker_url}/api/start",
            json={"engine_url": dead_engine_url, "victim_url": target_url, "scenario": "recon_scan"},
        ).status_code == 200

        a_fail = wait_until(
            lambda: (
                lambda s: s
                if (
                    s["stats"]["records_failed"] >= 2
                    and len([r for r in s["stats"]["telemetry"] if r.get("status") != "pending"]) >= 2
                )
                else None
            )(http_req("GET", f"{attacker_url}/api/state").json()),
            timeout_s=12.0,
            interval_s=0.1,
            description="attacker records failed engine deliveries consistently",
        )
        assert a_fail["stats"]["records_sent_ok"] == 0
        assert a_fail["stats"]["events_sent"] == 0
        assert a_fail["stats"]["hits_accepted"] >= 2
        telem = a_fail["stats"]["telemetry"]
        resolved = [row for row in telem if row["status"] != "pending"]
        assert len(resolved) >= 2
        assert all(row["status"] in ("timeout", "refused", "conn_err") for row in resolved)
        assert all(row["status"] != "err" for row in telem)
        assert all(bool(row.get("reason")) for row in resolved)

        http_req("POST", f"{attacker_url}/api/stop")
        wait_until(
            lambda: http_req("GET", f"{attacker_url}/api/state").json()["running"] is False,
            timeout_s=6.0,
            interval_s=0.1,
            description="attacker stopped cleanly after wrong-url run",
        )
    finally:
        attacker.stop()
        target.stop()


def test_companion_ui_doctor_sound_and_localstorage_migration() -> None:
    from playwright.sync_api import sync_playwright

    dead_port = free_port()
    target_port = free_port()
    attacker_port = free_port()
    dead_engine_url = f"http://127.0.0.1:{dead_port}"
    target_url = f"http://127.0.0.1:{target_port}"
    attacker_url = f"http://127.0.0.1:{attacker_port}"

    target = _spawn_target(
        target_port,
        dead_engine_url,
        "diag_ui_target.log",
        extra_args=["--id", "PC-UI-01"],
    )
    attacker = _spawn_attacker(
        attacker_port,
        "http://127.0.0.1:8000",
        target_url,
        "diag_ui_attacker.log",
    )
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-proxy-server"])
            ctx = browser.new_context(viewport={"width": 1366, "height": 768})
            page_t = ctx.new_page()
            page_a = ctx.new_page()
            errors: list[str] = []
            page_t.on("pageerror", lambda e: errors.append(f"T:{e}"))
            page_a.on("pageerror", lambda e: errors.append(f"A:{e}"))

            # Verify Target UI: Connection Doctor failure + Test Connection + Sound OFF default & persistence + Ribbon
            page_t.goto(target_url, wait_until="domcontentloaded")
            page_t.locator("#docErrorBox.visible").wait_for(timeout=8000)
            assert "8000" in page_t.inner_text("#docErrorHint")
            assert "SYNTHETIC DATA - SIMULATION ONLY" in page_t.inner_text(".sim-ribbon")
            assert "SIMULATION — no real attack is taking place" in page_t.inner_text(".sim-ribbon")
            assert page_t.inner_text("#soundQuickBtn").strip() == "Sound: OFF"
            page_t.click("#soundQuickBtn")
            assert page_t.inner_text("#soundQuickBtn").strip() == "Sound: ON"
            page_t.reload(wait_until="domcontentloaded")
            assert page_t.inner_text("#soundQuickBtn").strip() == "Sound: ON"
            page_t.click("#testConnBtn")
            page_t.locator("#docErrorReason").wait_for(timeout=6000)

            # Verify Attacker UI: legacy 8100 localStorage migration, Sound OFF default & persistence, single-screen fit
            page_a.goto(attacker_url, wait_until="domcontentloaded")
            page_a.evaluate("() => localStorage.setItem('cybershield_engine_url', 'http://127.0.0.1:8100')")
            page_a.reload(wait_until="domcontentloaded")
            wait_until(
                lambda: page_a.input_value("#engineUrlInput") == "http://127.0.0.1:8000",
                timeout_s=5.0,
                interval_s=0.1,
                description="legacy 8100 localStorage migrated to 8000",
            )
            assert page_a.inner_text("#soundToggleBtn").strip() == "Sound: OFF"
            page_a.click("#soundToggleBtn")
            assert page_a.inner_text("#soundToggleBtn").strip() == "Sound: ON"
            page_a.reload(wait_until="domcontentloaded")
            assert page_a.inner_text("#soundToggleBtn").strip() == "Sound: ON"
            assert "SYNTHETIC DATA - SIMULATION ONLY" in page_a.inner_text(".sim-ribbon")
            assert "SIMULATION — no real attack is taking place" in page_a.inner_text(".sim-ribbon")
            assert page_a.evaluate("document.documentElement.scrollHeight <= window.innerHeight")

            ctx.close()
            browser.close()
            assert errors == [], f"Unexpected JS errors: {errors}"
    finally:
        attacker.stop()
        target.stop()
