"""Playwright end-to-end UI, WebSocket convergence, responsive, contrast, and zero-external-request tests."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import time

from _sim_test_harness import (  # noqa: E402
    ATTACKER_SCRIPT,
    LOGS_DIR,
    PROJECT_ROOT,
    SCREENSHOTS_DIR,
    TARGET_SCRIPT,
    VENV_PYTHON,
    ManagedProcess,
    free_port,
    http_req,
    spawn_backend,
    wait_until,
)


VITE_JS = str(PROJECT_ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js")


def _spawn_vite_preview(port: int, log_path: Path) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[
            "node",
            VITE_JS,
            "preview",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--strictPort",
        ],
        cwd=PROJECT_ROOT / "frontend",
        log_path=log_path,
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://127.0.0.1:{port}", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"vite preview on port {port}",
    )
    return proc


def _spawn_target(engine_url: str, port: int, log_path: Path) -> ManagedProcess:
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
            "Playwright-Endpoint",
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


def test_frontend_full_live_lab_flow_and_responsiveness() -> None:
    from playwright.sync_api import sync_playwright

    tmpdir = Path(tempfile.mkdtemp(prefix="cs_pw_"))
    b_port, v_port, t_port, a_port = free_port(), free_port(), free_port(), free_port()
    engine_url = f"http://127.0.0.1:{b_port}"
    vite_url = f"http://127.0.0.1:{v_port}"
    target_url = f"http://127.0.0.1:{t_port}"
    attacker_url = f"http://127.0.0.1:{a_port}"

    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    backend = vite = target = attacker = None
    external_urls: list[str] = []
    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        backend = spawn_backend(b_port, tmpdir / "sim_audit.db", LOGS_DIR / "pw_backend.log")
        vite = _spawn_vite_preview(v_port, LOGS_DIR / "pw_vite.log")
        target = _spawn_target(engine_url, t_port, LOGS_DIR / "pw_target.log")
        attacker = _spawn_attacker(engine_url, target_url, a_port, LOGS_DIR / "pw_attacker.log")

        target_id = http_req("GET", f"{target_url}/status").json()["device_id"]
        wait_until(
            lambda: any(d["id"] == target_id and d["online"] for d in http_req("GET", f"{engine_url}/sim/state").json()["devices"]),
            timeout_s=10.0,
            description="target registered online before browser open",
        )

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-proxy-server"])
            ctx1 = browser.new_context(viewport={"width": 1366, "height": 768})
            ctx2 = browser.new_context(viewport={"width": 1366, "height": 768})

            for ctx in (ctx1, ctx2):
                ctx.add_init_script(f"window.__CYBERSHIELD_API_BASE__ = '{engine_url}';")

            page1 = ctx1.new_page()
            page2 = ctx2.new_page()

            def _attach_listeners(pg, name: str) -> None:
                def _on_req(req) -> None:
                    u = req.url
                    if not (
                        u.startswith("http://127.0.0.1:")
                        or u.startswith("ws://127.0.0.1:")
                        or u.startswith("data:")
                        or u.startswith("blob:")
                    ):
                        external_urls.append(f"[{name}] {u}")

                pg.on("request", _on_req)
                pg.on("console", lambda msg: console_errors.append(f"[{name}] {msg.text}") if msg.type == "error" else None)
                pg.on("pageerror", lambda err: page_errors.append(f"[{name}] {err}"))

            _attach_listeners(page1, "tab1")
            _attach_listeners(page2, "tab2")

            page1.goto(vite_url, wait_until="domcontentloaded")
            page2.goto(vite_url, wait_until="domcontentloaded")

            # Wait for WebSocket sim socket: live + registered endpoint online
            page1.get_by_text("sim socket: live").wait_for(timeout=15000)
            page1.get_by_text("Endpoints online (1)").wait_for(timeout=15000)
            page2.get_by_text("sim socket: live").wait_for(timeout=15000)

            # Switch to Live Simulation (3-device lab) mode on both tabs
            page1.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()
            page2.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()

            page1.get_by_text("Live Telemetry Strip").wait_for(timeout=10000)
            page1.screenshot(path=str(SCREENSHOTS_DIR / "01_dashboard_sim_idle.png"))

            # Launch recon_scan from Device C attacker app
            assert http_req(
                "POST",
                f"{attacker_url}/api/start",
                json={
                    "engine_url": engine_url,
                    "victim_url": target_url,
                    "scenario": "recon_scan",
                    "speed": "normal",
                },
            ).status_code == 200

            # Global open-incident banner must appear on BOTH tabs automatically (< 8s)
            banner1 = page1.locator('[role="alert"]')
            banner2 = page2.locator('[role="alert"]')
            banner1.wait_for(state="visible", timeout=10000)
            banner2.wait_for(state="visible", timeout=10000)
            assert "Source: synthetic lab telemetry" in banner1.inner_text()
            page1.screenshot(path=str(SCREENSHOTS_DIR / "02_global_banner_and_graph.png"))

            # Stop attacker once alert is live so isolation/restore states stay clean
            http_req("POST", f"{attacker_url}/api/stop")
            wait_until(
                lambda: not http_req("GET", f"{attacker_url}/api/state").json().get("running"),
                timeout_s=6.0,
                description="attacker stopped for UI containment test",
            )

            # Navigate to Live Incident workbench via global banner CTA
            page1.get_by_role("button", name="Open incident").click()
            page2.get_by_role("button", name="Live Incident").click()

            page1.get_by_text("Live Incident Workbench").wait_for(timeout=8000)
            page1.get_by_text("Forecast, not a guarantee").wait_for(timeout=8000)
            page1.get_by_text("Source: synthetic lab telemetry").first.wait_for(timeout=8000)
            page1.screenshot(path=str(SCREENSHOTS_DIR / "03_live_incident_forecast.png"))

            # Isolate alerted node via in-page confirmation modal (no window.confirm)
            page1.get_by_role("button", name=f"🔒 Contain alerted node ({target_id})").click()
            page1.get_by_role("dialog").wait_for(state="visible", timeout=5000)
            t_iso = time.monotonic()
            page1.get_by_role("button", name="Confirm Isolation").click()

            # Check convergence on Tab 2 <= 1.5s (device card shows isolated badge)
            page2.get_by_text("isolated", exact=True).first.wait_for(timeout=3000)
            conv_s = time.monotonic() - t_iso
            print(f"TWO_TAB_CONVERGENCE_S={conv_s:.3f}")
            assert conv_s <= 1.5, f"Two-tab convergence took {conv_s:.2f}s (> 1.5s)"

            # Verify containment via GET /status on Target
            page1.get_by_role("button", name=f"✓ Verify containment ({target_id})").click()
            page1.get_by_text("MATCH VERIFIED").wait_for(timeout=8000)
            page1.screenshot(path=str(SCREENSHOTS_DIR / "04_isolated_verified.png"))

            # Verify Inspect Explanations (honest rule-based label) + Attack Path legend (Observed vs Forecast)
            page1.get_by_role("button", name="Inspect Explanations").click()
            page1.get_by_text("Rule-Based Factor Breakdown").wait_for(timeout=8000)

            page1.get_by_role("button", name="Attack Path").click()
            page1.get_by_text("─── Observed").wait_for(timeout=8000)
            page1.get_by_text("- - - Forecast").wait_for(timeout=8000)

            # Return to Live Incident & Restore All via confirmation modal
            page1.get_by_role("button", name="Live Incident").click()
            page1.get_by_role("button", name="Restore all").click()
            page1.get_by_role("dialog").get_by_role("button", name="Restore All", exact=True).click()

            banner1.wait_for(state="hidden", timeout=8000)
            banner2.wait_for(state="hidden", timeout=8000)
            page1.screenshot(path=str(SCREENSHOTS_DIR / "05_restored_clean.png"))

            # Contrast check (>= 4.5:1) on primary body text vs main dark canvas
            contrast_ratio = page1.evaluate(
                """() => {
                    function parseRgb(str) {
                        const m = str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
                        return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
                    }
                    function lum([r, g, b]) {
                        const c = [r, g, b].map((v) => {
                            const s = v / 255;
                            return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                        });
                        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
                    }
                    const title = document.querySelector('.cyber-card__title');
                    const fg = title ? getComputedStyle(title).color : getComputedStyle(document.body).color;
                    const bg = getComputedStyle(document.body).backgroundColor;
                    const l1 = lum(parseRgb(fg));
                    const l2 = lum(parseRgb(bg));
                    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                }"""
            )
            assert contrast_ratio >= 4.5, f"Body contrast too low: {contrast_ratio:.2f}"

            # Responsive layout check: 1920x1080 and 390x844 (mobile) without horizontal overflow
            page1.set_viewport_size({"width": 1920, "height": 1080})
            overflow_1920 = page1.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 4")
            assert overflow_1920, "Horizontal overflow at 1920x1080"

            page1.set_viewport_size({"width": 390, "height": 844})
            page1.wait_for_function(
                "() => document.documentElement.scrollWidth <= window.innerWidth + 4",
                timeout=5000,
            )
            page1.screenshot(path=str(SCREENSHOTS_DIR / "06_mobile_390px.png"))

            # prefers-reduced-motion check
            page1.emulate_media(reduced_motion="reduce")
            anim_dur = page1.evaluate(
                """() => {
                    const el = document.querySelector('.cyber-card');
                    return el ? parseFloat(getComputedStyle(el).animationDuration) || 0 : 0;
                }"""
            )
            assert anim_dur <= 0.02, f"Expected reduced-motion animation <= 0.02s, got {anim_dur}s"

            ctx1.close()
            ctx2.close()
            browser.close()

        assert external_urls == [], f"External non-local requests detected: {external_urls}"
        assert console_errors == [], f"Browser console errors detected: {console_errors}"
        assert page_errors == [], f"Uncaught page errors detected: {page_errors}"
    finally:
        if attacker:
            attacker.stop()
        if target:
            target.stop()
        if vite:
            vite.stop()
        if backend:
            backend.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)
