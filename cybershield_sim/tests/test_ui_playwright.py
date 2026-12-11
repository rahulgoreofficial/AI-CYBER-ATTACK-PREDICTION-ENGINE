"""Playwright browser smoke, offline audit, responsiveness, and screenshot verification."""

from __future__ import annotations

from pathlib import Path
import sys
import time
import pytest

from playwright.sync_api import sync_playwright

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


SHOT_DIR = Path(__file__).resolve().parent / "screenshots"


def _check_local_only(urls: list[str], label: str) -> None:
    for u in urls:
        ok = (
            u.startswith("http://127.0.0.1:")
            or u.startswith("http://localhost:")
            or u.startswith("data:")
            or u.startswith("blob:")
        )
        assert ok, f"{label} made external request: {u}"


def test_frontend_playwright_smoke_and_screenshots():
    SHOT_DIR.mkdir(parents=True, exist_ok=True)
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
            "--name", "SOC-Target-01",
            "--role", "workstation",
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

        # Wait for target registration on mock engine
        target_id = requests.get(f"{tgt_url}/status", timeout=2).json()["device_id"]
        for _ in range(30):
            devs = requests.get(f"{eng_url}/sim/state", timeout=2).json()["devices"]
            if any(d["id"] == target_id for d in devs):
                break
            time.sleep(0.15)

        console_errors: list[str] = []
        page_errors: list[str] = []
        target_requests: list[str] = []
        attacker_requests: list[str] = []

        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--no-proxy-server"])

            # ── TARGET APP CHECKS ─────────────────────────────────────────────
            ctx_t = browser.new_context(viewport={"width": 1366, "height": 768})
            page_t = ctx_t.new_page()
            page_t.on("console", lambda msg: console_errors.append(f"[target] {msg.text}") if msg.type == "error" else None)
            page_t.on("pageerror", lambda err: page_errors.append(f"[target] {err}"))
            page_t.on("request", lambda req: target_requests.append(req.url))

            page_t.goto(tgt_url, wait_until="domcontentloaded")
            page_t.wait_for_selector("#connectingMask.hidden", timeout=5000)
            assert "SIMULATION — no real attack is taking place" in page_t.inner_text(".sim-ribbon")
            assert page_t.inner_text("#secTitle") == "Protected by CyberShield AI"
            page_t.wait_for_timeout(800)

            # Check no horizontal overflow at 1366x768 & 1920x1080
            assert page_t.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            page_t.screenshot(path=str(SHOT_DIR / "target_normal_1366.png"))

            page_t.set_viewport_size({"width": 1920, "height": 1080})
            page_t.wait_for_timeout(200)
            assert page_t.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")

            page_t.set_viewport_size({"width": 390, "height": 844})
            page_t.wait_for_timeout(250)
            assert page_t.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            assert page_t.is_visible(".sim-ribbon")
            page_t.screenshot(path=str(SHOT_DIR / "target_normal_390.png"))

            page_t.set_viewport_size({"width": 1366, "height": 768})

            # Trigger UNDER_ATTACK via /sim/hit
            r_hit = requests.post(
                f"{tgt_url}/sim/hit",
                json={
                    "attacker": "192.168.7.6",
                    "scenario": "killchain",
                    "progress": "Exfiltration 2/4",
                    "phase": "Exfiltration",
                    "detail": "Simulated outbound staging on port 443",
                },
                timeout=2,
            )
            assert r_hit.status_code == 200
            page_t.wait_for_selector("#overlayAttack.active", timeout=3000)
            assert "THIS DEVICE IS UNDER ATTACK" in page_t.inner_text("#overlayAttack")
            page_t.wait_for_timeout(600)
            page_t.screenshot(path=str(SHOT_DIR / "target_under_attack_1366.png"))

            # Esc collapses overlay cleanly, Expand restores it
            page_t.keyboard.press("Escape")
            page_t.wait_for_selector("#minimisedBanner.visible", timeout=2000)
            assert page_t.is_visible(".sim-ribbon")
            page_t.click("#expandOverlayBtn")
            page_t.wait_for_selector("#overlayAttack.active", timeout=2000)

            page_t.set_viewport_size({"width": 390, "height": 844})
            page_t.wait_for_timeout(200)
            page_t.screenshot(path=str(SHOT_DIR / "target_under_attack_390.png"))
            page_t.set_viewport_size({"width": 1366, "height": 768})

            # Clear attack and trigger PREDICTED via mock engine debug prediction + heartbeat
            requests.post(f"{tgt_url}/control/restore", timeout=2)
            requests.post(f"{eng_url}/sim/debug/predict/{target_id}", timeout=2)
            page_t.wait_for_selector("#overlayPredicted.active", timeout=4000)
            assert "Early warning: predicted next target" in page_t.inner_text("#overlayPredicted")
            page_t.wait_for_timeout(300)
            page_t.screenshot(path=str(SHOT_DIR / "target_predicted_1366.png"))

            # Trigger ISOLATED via mock engine
            requests.post(f"{eng_url}/sim/isolate/{target_id}", timeout=2)
            page_t.wait_for_selector("#overlayIsolated.active", timeout=4000)
            assert "DEVICE ISOLATED" in page_t.inner_text("#overlayIsolated")
            # Hit gets rejected and counter increments
            requests.post(
                f"{tgt_url}/sim/hit",
                json={"attacker": "192.168.7.6", "scenario": "burst", "progress": "1/12"},
                timeout=2,
            )
            page_t.wait_for_timeout(500)
            assert int(page_t.inner_text("#isoBlockedVal")) >= 1
            page_t.screenshot(path=str(SHOT_DIR / "target_isolated_1366.png"))

            page_t.set_viewport_size({"width": 390, "height": 844})
            page_t.wait_for_timeout(200)
            page_t.screenshot(path=str(SHOT_DIR / "target_isolated_390.png"))
            page_t.set_viewport_size({"width": 1366, "height": 768})

            # Restore -> verify toast + return to normal
            requests.post(f"{eng_url}/sim/restore-all", timeout=2)
            page_t.wait_for_selector("#restoredToast.show", timeout=4000)
            page_t.wait_for_timeout(400)
            page_t.screenshot(path=str(SHOT_DIR / "target_restored_1366.png"))
            ctx_t.close()

            # ── ATTACKER APP CHECKS ───────────────────────────────────────────
            requests.post(f"{eng_url}/sim/reset", timeout=2)
            requests.post(f"{tgt_url}/control/restore", timeout=2)

            ctx_a = browser.new_context(viewport={"width": 1366, "height": 768})
            page_a = ctx_a.new_page()
            page_a.on("console", lambda msg: console_errors.append(f"[attacker] {msg.text}") if msg.type == "error" else None)
            page_a.on("pageerror", lambda err: page_errors.append(f"[attacker] {err}"))
            page_a.on("request", lambda req: attacker_requests.append(req.url))

            page_a.goto(atk_url, wait_until="domcontentloaded")
            page_a.wait_for_selector("#probeBtn", timeout=5000)
            assert "SIMULATION — no real attack is taking place" in page_a.inner_text(".sim-ribbon")
            assert "SIMULATION ONLY" in page_a.inner_text(".sim-pulse-badge")

            # Verify single screen (zero page scrolling at 1366x768)
            fits_single_screen = page_a.evaluate(
                "document.documentElement.scrollHeight <= window.innerHeight && "
                "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
            )
            assert fits_single_screen, "Attacker page overflowed 1366x768 viewport"

            # Check target button
            page_a.fill("#engineUrlInput", eng_url)
            page_a.fill("#victimUrlInput", tgt_url)
            page_a.click("#probeBtn")
            page_a.wait_for_selector("#probeResult.ok", timeout=4000)
            page_a.screenshot(path=str(SHOT_DIR / "attacker_idle_1366.png"))

            # Launch recon_scan and observe live theatre + defender alert + isolation reaction
            page_a.click("#launchBtn")
            page_a.wait_for_selector("#defenderBanner.visible", timeout=10000)
            assert "Defender has detected this activity" in page_a.inner_text("#defenderBanner")
            page_a.screenshot(path=str(SHOT_DIR / "attacker_running_1366.png"))

            # Isolate target mid-run and confirm attacker UI reflects shield quarantine
            requests.post(f"{eng_url}/sim/isolate/{target_id}", timeout=2)
            page_a.wait_for_function(
                "document.getElementById('theatreStatus').textContent.includes('ISOLATED')",
                timeout=5000,
            )
            page_a.wait_for_timeout(400)
            page_a.screenshot(path=str(SHOT_DIR / "attacker_isolated_1366.png"))

            # Stop run and verify responsive 1920x1080 & 390x844
            page_a.click("#abortBtn")
            page_a.wait_for_function(
                "document.getElementById('runBadge').textContent.trim() === 'IDLE'",
                timeout=5000,
            )

            page_a.set_viewport_size({"width": 1920, "height": 1080})
            page_a.wait_for_timeout(200)
            assert page_a.evaluate("document.documentElement.scrollHeight <= window.innerHeight")

            page_a.set_viewport_size({"width": 390, "height": 844})
            page_a.wait_for_timeout(250)
            assert page_a.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")
            page_a.screenshot(path=str(SHOT_DIR / "attacker_mobile_390.png"))
            ctx_a.close()

            browser.close()

        assert not console_errors, f"Console errors observed: {console_errors}"
        assert not page_errors, f"Unhandled page errors observed: {page_errors}"
        _check_local_only(target_requests, "Target UI")
        _check_local_only(attacker_requests, "Attacker UI")
        print(f"Verified offline Target requests ({len(target_requests)} local/data calls)")
        print(f"Verified offline Attacker requests ({len(attacker_requests)} local/data calls)")
    finally:
        terminate_process(p_atk)
        terminate_process(p_tgt)
        terminate_process(p_eng)
