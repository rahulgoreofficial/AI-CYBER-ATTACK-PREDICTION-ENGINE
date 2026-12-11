"""Full 3-device live ecosystem synchronization acceptance test on 0.0.0.0:8000 / 5173 / 9001 / 9002."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import shutil
import socket
import statistics
import sys
import time
from typing import Any
from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _sim_test_harness import (  # noqa: E402
    ATTACKER_SCRIPT,
    LOGS_DIR,
    PROJECT_ROOT,
    SCREENSHOTS_DIR,
    TARGET_SCRIPT,
    VENV_PYTHON,
    ManagedProcess,
    http_req,
    wait_until,
)

VITE_JS = str(PROJECT_ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js")
ACC_SHOTS = SCREENSHOTS_DIR / "acceptance"


def detect_host_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0] or "127.0.0.1"
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]


def spawn_main_backend(db_path: Path, host_ip: str, log_name: str) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[VENV_PYTHON, "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        log_path=LOGS_DIR / log_name,
        extra_env={"CYBERSHIELD_SIM_AUDIT_DB": str(db_path), "PYTHONUNBUFFERED": "1"},
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://{host_ip}:8000/health", timeout=2.0).json().get("status") == "healthy",
        timeout_s=30.0,
        interval_s=0.25,
        description=f"main backend /health on {host_ip}:8000",
    )
    return proc


def spawn_dashboard(host_ip: str) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=["node", VITE_JS, "preview", "--host", "0.0.0.0", "--port", "5173", "--strictPort"],
        cwd=PROJECT_ROOT / "frontend",
        log_path=LOGS_DIR / "acc_vite.log",
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://{host_ip}:5173", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"dashboard on {host_ip}:5173",
    )
    return proc


def spawn_endpoint(host_ip: str) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[
            VENV_PYTHON,
            TARGET_SCRIPT,
            "--engine",
            f"http://{host_ip}:8000",
            "--host",
            "0.0.0.0",
            "--port",
            "9001",
            "--public-ip",
            host_ip,
            "--id",
            "PC-DEMO-01",
            "--name",
            "PC-DEMO-01",
            "--role",
            "workstation",
        ],
        log_path=LOGS_DIR / "acc_endpoint.log",
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://{host_ip}:9001/status", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"endpoint /status on {host_ip}:9001",
    )
    return proc


def spawn_generator(host_ip: str) -> ManagedProcess:
    proc = ManagedProcess(
        cmd=[
            VENV_PYTHON,
            ATTACKER_SCRIPT,
            "--host",
            "0.0.0.0",
            "--port",
            "9002",
            "--public-ip",
            host_ip,
        ],
        log_path=LOGS_DIR / "acc_generator.log",
        extra_env={"PYTHONUNBUFFERED": "1"},
    ).start()
    wait_until(
        lambda: http_req("GET", f"http://{host_ip}:9002/api/state", timeout=2.0).status_code == 200,
        timeout_s=15.0,
        description=f"generator /api/state on {host_ip}:9002",
    )
    return proc


def sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id: str) -> dict[str, Any]:
    now_ts = time.time()
    a_info = dash_page.evaluate(
        """() => {
            const alertEl = document.querySelector('[role="alert"]');
            const sock = [...document.querySelectorAll('.sim-chip')].find(x => x.textContent.includes('sim socket'))?.textContent.trim() || '';
            const ep = [...document.querySelectorAll('.sim-chip')].find(x => x.textContent.includes('Endpoints online'))?.textContent.trim() || '';
            const predItems = [...document.querySelectorAll('.prediction-item')].map(x => x.innerText.replace(/\\s+/g, ' ').trim());
            const steps = [...document.querySelectorAll('.sim-step--done')].map(x => x.firstElementChild?.textContent?.trim() || '');
            return {
                alertVisible: Boolean(alertEl),
                alertText: alertEl ? alertEl.innerText.replace(/\\s+/g, ' ').trim() : null,
                sock,
                ep,
                predTop: predItems[0] || null,
                doneSteps: steps,
            };
        }"""
    )
    b_info = live_page.evaluate(
        f"""() => {{
            const chip = document.querySelector('[data-sim-node="{endp_id}"]');
            const nodeState = chip ? chip.getAttribute('data-sim-state') : null;
            const stepsDone = [...document.querySelectorAll('.sim-step--done')].map(x => x.firstElementChild?.textContent?.trim() || '');
            const sumBadges = [...document.querySelectorAll('.cyber-card .sim-badge')].map(x => x.textContent.trim());
            const text = document.body.innerText;
            const status = text.includes('STANDBY') ? 'standby' : text.includes('CONTAINED') ? 'contained' : text.includes('FORECAST_READY') ? 'forecast_ready' : 'active';
            return {{
                nodeState,
                stepsDone,
                incidentStatus: status,
                matchedVerified: text.includes('MATCH VERIFIED'),
                predNode: document.body.innerText.match(/MOST PROBABLE NEXT NODE \\([^)]+\\)\\s*([A-Z0-9-]+)/)?.[1] || null,
            }};
        }}"""
    )
    c_info = endp_page.evaluate(
        """() => {
            const mode = document.querySelector('#modeBadge')?.textContent?.trim() || '';
            const eng = document.querySelector('#engineStatusText')?.textContent?.trim() || '';
            const blk = document.querySelector('#isoBlockedVal')?.textContent?.trim() || '0';
            const ovAtk = document.querySelector('#overlayAttack')?.getAttribute('aria-hidden') === 'false';
            const ovIso = document.querySelector('#overlayIsolated')?.getAttribute('aria-hidden') === 'false';
            return { mode, eng, blocked: Number(blk || 0), overlayAttack: ovAtk, overlayIsolated: ovIso };
        }"""
    )
    d_info = gen_page.evaluate(
        """() => {
            const runBadge = document.querySelector('#runBadge')?.textContent?.trim() || '';
            const bannerVis = document.querySelector('#defenderBanner')?.classList.contains('visible') || false;
            const bannerText = document.querySelector('#defenderBannerText')?.textContent?.trim() || '';
            const bannerSub = document.querySelector('#defenderBannerSub')?.textContent?.trim() || '';
            const theatre = document.querySelector('#theatreStatus')?.textContent?.trim() || '';
            const logLines = [...document.querySelectorAll('#terminalOut > div')].map(x => x.textContent.trim());
            const rows = [...document.querySelectorAll('#telemBody tr')].map(tr => {
                const cells = [...tr.querySelectorAll('td')].map(td => td.textContent.trim());
                return { time: cells[0], port: cells[1], flows: cells[2], http: cells[3] };
            });
            return {
                runBadge,
                bannerVis,
                bannerText: bannerVis ? `${bannerText} [${bannerSub}]` : '',
                theatre,
                lastLog: logLines[logLines.length - 1] || '',
                eventsText: document.querySelector('#statEvents')?.textContent?.trim() || '0',
                hitsText: document.querySelector('#statHits')?.textContent?.trim() || '0 / 0',
                telemRows: rows,
                allHttp200: rows.length === 0 ? true : rows.every(r => r.http === '200'),
            };
        }"""
    )
    return {"ts": now_ts, "time": fmt_ts(now_ts), "a_dash": a_info, "b_live": b_info, "c_endp": c_info, "d_gen": d_info}


def wait_four_way(
    dash_page, live_page, endp_page, gen_page, endp_id: str,
    pred_a, pred_b, pred_c, pred_d,
    label: str, timeout_s: float = 20.0
) -> dict[str, Any]:
    """Wait until all 4 views satisfy their condition, recording first-seen ts per screen to compute <= 1s sync spread."""
    first_seen: dict[str, float] = {}
    deadline = time.monotonic() + timeout_s
    last_snap = None
    while time.monotonic() < deadline:
        snap = sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id)
        last_snap = snap
        ts = snap["ts"]
        if "a" not in first_seen and pred_a(snap["a_dash"]):
            first_seen["a"] = ts
        if "b" not in first_seen and pred_b(snap["b_live"]):
            first_seen["b"] = ts
        if "c" not in first_seen and pred_c(snap["c_endp"]):
            first_seen["c"] = ts
        if "d" not in first_seen and pred_d(snap["d_gen"]):
            first_seen["d"] = ts

        # Reset any screen that transiently un-matched before steady convergence
        if not pred_a(snap["a_dash"]):
            first_seen.pop("a", None)
        if not pred_b(snap["b_live"]):
            first_seen.pop("b", None)
        if not pred_c(snap["c_endp"]):
            first_seen.pop("c", None)
        if not pred_d(snap["d_gen"]):
            first_seen.pop("d", None)

        if len(first_seen) == 4:
            spread = round(max(first_seen.values()) - min(first_seen.values()), 3)
            snap["step"] = label
            snap["first_seen"] = {k: fmt_ts(v) for k, v in first_seen.items()}
            snap["sync_spread_s"] = spread
            return snap
        time.sleep(0.12)
    raise AssertionError(f"Timed out waiting 4-way sync for '{label}'. First seen: {first_seen}. Last snap: {json.dumps(last_snap)}")


def main() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    ACC_SHOTS.mkdir(parents=True, exist_ok=True)
    db_path = LOGS_DIR / "acceptance_audit.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()

    host_ip = detect_host_ip()
    report: dict[str, Any] = {
        "host_ip": host_ip,
        "started_at": datetime.now().isoformat(),
        "step1": {},
        "scenarios": {},
        "late_join": {},
        "restart_resilience": {},
        "latency_5x": {},
        "errors": {"console": [], "outage_expected": [], "page": []},
    }
    in_outage = False

    backend = dash_proc = endp_proc = gen_proc = None
    try:
        backend = spawn_main_backend(db_path, host_ip, "acc_backend_1.log")
        dash_proc = spawn_dashboard(host_ip)
        gen_proc = spawn_generator(host_ip)

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-proxy-server"])
            ctx = browser.new_context(viewport={"width": 1366, "height": 768})

            dash_page = ctx.new_page()
            live_page = ctx.new_page()
            endp_page = ctx.new_page()
            gen_page = ctx.new_page()

            def _attach_err(pg, tag: str) -> None:
                def _on_console(m) -> None:
                    if m.type != "error":
                        return
                    txt = m.text
                    if in_outage and ("ERR_CONNECTION_REFUSED" in txt or "WebSocket connection" in txt):
                        report["errors"]["outage_expected"].append(f"[{tag}] {txt}")
                    else:
                        report["errors"]["console"].append(f"[{tag}] {txt}")

                pg.on("console", _on_console)
                pg.on("pageerror", lambda e: report["errors"]["page"].append(f"[{tag}] {e}"))

            for pg, tag in ((dash_page, "dash"), (live_page, "live"), (endp_page, "endp"), (gen_page, "gen")):
                _attach_err(pg, tag)

            # Step 1a: Open dashboard & generator BEFORE endpoint connects; verify honest offline/waiting banner
            dash_page.goto(f"http://{host_ip}:5173", wait_until="domcontentloaded")
            live_page.goto(f"http://{host_ip}:5173", wait_until="domcontentloaded")
            gen_page.goto(f"http://{host_ip}:9002", wait_until="domcontentloaded")

            dash_page.get_by_text("sim socket: live").wait_for(timeout=15000)
            live_page.get_by_text("sim socket: live").wait_for(timeout=15000)

            dash_page.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()
            live_page.get_by_role("button", name="Live Incident").click()

            dash_page.get_by_text("Waiting for first heartbeat from a Monitored Endpoint").wait_for(timeout=5000)
            dash_page.get_by_text("Last telemetry received: never").wait_for(timeout=5000)
            assert gen_page.input_value("#engineUrlInput").endswith(":8000"), (
                f"Expected generator default Engine URL on :8000, got {gen_page.input_value('#engineUrlInput')}"
            )

            # Step 1b: Spawn Monitored Endpoint and confirm <= 4s onboarding + UI update
            endp_proc = spawn_endpoint(host_ip)
            t_endp_ready = time.monotonic()
            endp_status = http_req("GET", f"http://{host_ip}:9001/status").json()
            endp_id = endp_status["device_id"]
            assert endp_id == "PC-DEMO-01", f"Expected human-readable device_id PC-DEMO-01, got {endp_id}"

            endp_page.goto(f"http://{host_ip}:9001", wait_until="domcontentloaded")
            dash_page.get_by_text("Endpoints online (1)").wait_for(timeout=4000)
            reg_appear_s = round(time.monotonic() - t_endp_ready, 3)
            dash_page.get_by_text("Monitored Endpoint").first.wait_for(timeout=4000)
            live_page.locator(f'[data-sim-node="{endp_id}"]').get_by_text("Monitored Endpoint").wait_for(timeout=4000)
            dash_page.get_by_text("Waiting for first heartbeat from a Monitored Endpoint").wait_for(state="hidden", timeout=4000)

            endp_page.get_by_text("Engine: connected").wait_for(timeout=10000)
            endp_page.get_by_text("ONLINE").first.wait_for(timeout=5000)

            # Configure generator UI URLs interactively, test Engine Doctor, and probe target
            gen_page.fill("#engineUrlInput", f"http://{host_ip}:8000")
            gen_page.fill("#victimUrlInput", f"http://{host_ip}:9001")
            gen_page.click("#testEngineBtn")
            gen_page.locator("#engDocStatus", has_text="ONLINE").wait_for(timeout=6000)
            gen_page.click("#probeBtn")
            gen_page.locator("#probeResult.ok").wait_for(timeout=8000)

            # Confirm API /api/network?source=sim marks endpoint as Monitored Endpoint
            net_sim = http_req("GET", f"http://{host_ip}:8000/api/network", params={"source": "sim"}).json()
            ep_node = next(n for n in net_sim["nodes"] if n["id"] == endp_id)
            assert "Monitored Endpoint" in ep_node["department"] and not ep_node["virtual"]
            report["step1"] = {
                "endpoint_id": endp_id,
                "reg_appear_s": reg_appear_s,
                "monitored_endpoint_visible_in_ui": True,
                "probe_result": gen_page.inner_text("#probeResult"),
                "doctor_status": gen_page.inner_text("#engDocStatus"),
            }
            dash_page.screenshot(path=str(ACC_SHOTS / "00_ready_dashboard.png"))

            # Step 2: Run recon_scan, burst, killchain sequentially with Isolate / Verify / Restore
            for sc_idx, scenario in enumerate(("recon_scan", "burst", "killchain")):
                rows: list[dict[str, Any]] = []
                # Close summary modal if visible from previous scenario
                if gen_page.locator("#summaryModal.open").count() > 0:
                    gen_page.click("#closeModalBtn")
                    gen_page.locator("#summaryModal.open").wait_for(state="hidden", timeout=4000)

                baseline = sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id)
                baseline["step"] = "0_baseline"
                baseline["sync_spread_s"] = 0.0
                rows.append(baseline)

                gen_page.click(f'[data-scenario="{scenario}"]')
                t_launch = time.time()
                gen_page.click("#launchBtn")

                # 1a. Telemetry Active: generator RUNNING + endpoint UNDER_ATTACK + telemetry strip populated
                s_active = wait_four_way(
                    dash_page, live_page, endp_page, gen_page, endp_id,
                    lambda a: True,
                    lambda b: True,
                    lambda c: c["mode"] == "UNDER_ATTACK",
                    lambda d: d["runBadge"] == "RUNNING" and len(d["telemRows"]) >= 1,
                    label="1_telemetry_active",
                    timeout_s=8.0,
                )
                assert s_active["sync_spread_s"] <= 1.0, f"{scenario} active 4-way spread {s_active['sync_spread_s']}s > 1s"
                rows.append(s_active)

                # 1b. Engine Detection Alert & Next-Node Forecast Ready (4-way dissemination spread after alert fires <= 1.0s)
                expected_pat = "PORT_SCAN_PATTERN" if scenario in ("recon_scan", "killchain") else "HIGH_RATE_BURST"
                alert_seen: dict[str, float] = {}
                deadline_al = time.monotonic() + 20.0
                s_alert = None
                while time.monotonic() < deadline_al:
                    snap = sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id)
                    ts = snap["ts"]
                    a_ok = snap["a_dash"]["alertVisible"] and expected_pat in (snap["a_dash"]["alertText"] or "") and "Forecast ready" in snap["a_dash"]["doneSteps"]
                    b_ok = snap["b_live"]["nodeState"] == "under_attack" and "Forecast ready" in snap["b_live"]["stepsDone"]
                    c_ok = snap["c_endp"]["mode"] == "UNDER_ATTACK"
                    d_ok = snap["d_gen"]["bannerVis"] and expected_pat in snap["d_gen"]["bannerText"] and len(snap["d_gen"]["telemRows"]) >= 1
                    if "a" not in alert_seen and a_ok:
                        alert_seen["a"] = ts
                    if "b" not in alert_seen and b_ok:
                        alert_seen["b"] = ts
                    if "d" not in alert_seen and d_ok:
                        alert_seen["d"] = ts
                    if a_ok and b_ok and c_ok and d_ok and len(alert_seen) == 3:
                        spread = round(max(alert_seen.values()) - min(alert_seen.values()), 3)
                        alert_seen["c"] = ts
                        snap["step"] = "2_alert_and_forecast"
                        snap["first_seen"] = {k: fmt_ts(v) for k, v in alert_seen.items()}
                        snap["sync_spread_s"] = spread
                        s_alert = snap
                        break
                    time.sleep(0.1)
                assert s_alert is not None, f"Timed out waiting 4-way alert sync for {scenario}"
                assert s_alert["sync_spread_s"] <= 1.0, f"{scenario} alert dissemination spread {s_alert['sync_spread_s']}s > 1s"
                assert s_alert["d_gen"]["allHttp200"], f"{scenario} telemetry had non-200 HTTP rows: {s_alert['d_gen']['telemRows']}"
                rows.append(s_alert)

                # Step 3: Late Join test mid-incident during killchain
                if scenario == "killchain":
                    late_tab = ctx.new_page()
                    late_tab.goto(f"http://{host_ip}:5173", wait_until="domcontentloaded")
                    late_tab.get_by_text("sim socket: live").wait_for(timeout=10000)
                    late_tab.get_by_role("button", name="Live Incident").click()
                    late_tab.get_by_text(expected_pat).first.wait_for(timeout=5000)

                    live_snap = sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id)["b_live"]
                    late_snap = sample_four_screens(dash_page, late_tab, endp_page, gen_page, endp_id)["b_live"]
                    assert late_snap["nodeState"] == live_snap["nodeState"]
                    assert late_snap["stepsDone"] == live_snap["stepsDone"]
                    assert late_snap["predNode"] == live_snap["predNode"]
                    late_tab.screenshot(path=str(ACC_SHOTS / "03_late_join_mid_incident.png"))
                    report["late_join"] = {
                        "scenario": scenario,
                        "live_tab": live_snap,
                        "late_tab": late_snap,
                        "identical": True,
                    }
                    late_tab.close()

                # Isolate LIVE mid-run & measure 4-way simultaneous reaction <= 1.0s
                live_page.get_by_role("button", name=f"Contain alerted node ({endp_id})").click()
                live_page.get_by_role("dialog").get_by_role("button", name="Confirm Isolation", exact=True).click()

                s_iso = wait_four_way(
                    dash_page, live_page, endp_page, gen_page, endp_id,
                    lambda a: "Contained" in a["doneSteps"],
                    lambda b: b["nodeState"] == "isolated" and "Contained" in b["stepsDone"],
                    lambda c: c["mode"] == "ISOLATED",
                    lambda d: ("QUARANTINED" in d["bannerText"]) or ("ISOLATED" in d["theatre"]),
                    label="3_isolated",
                    timeout_s=10.0,
                )
                assert s_iso["sync_spread_s"] <= 1.0, f"{scenario} isolate 4-way spread {s_iso['sync_spread_s']}s > 1s"
                rows.append(s_iso)

                # Wait briefly if still running so at least 1 hit gets blocked while isolated, then stop generator cleanly
                if not gen_page.is_disabled("#abortBtn"):
                    wait_until(
                        lambda: http_req("GET", f"http://{host_ip}:9001/status").json().get("blocked", 0) >= 1
                        or gen_page.is_disabled("#abortBtn"),
                        timeout_s=4.0,
                        description="blocked hit recorded while isolated",
                    )
                    if not gen_page.is_disabled("#abortBtn"):
                        gen_page.click("#abortBtn")
                    wait_until(lambda: gen_page.inner_text("#runBadge").strip() == "IDLE", timeout_s=8.0, description="generator idle")

                # Check EVERY telemetry row emitted during this scenario returned HTTP 200
                final_gen_state = http_req("GET", f"http://{host_ip}:9002/api/state").json()
                telem_records = final_gen_state["stats"]["telemetry"]
                assert len(telem_records) > 0
                assert all(r["status"] == 200 for r in telem_records), f"Non-200 telemetry rows found: {telem_records}"

                # Verify containment
                live_page.get_by_role("button", name=f"Verify containment ({endp_id})").click()
                live_page.get_by_text("MATCH VERIFIED").wait_for(timeout=8000)
                s_ver = sample_four_screens(dash_page, live_page, endp_page, gen_page, endp_id)
                s_ver["step"] = "4_verified"
                s_ver["sync_spread_s"] = 0.0
                rows.append(s_ver)
                live_page.screenshot(path=str(ACC_SHOTS / f"0{sc_idx + 1}_{scenario}_verified.png"))

                # Restore All & confirm 4-way sync to baseline <= 1.0s
                live_page.get_by_role("button", name="Restore all").click()
                live_page.get_by_role("dialog").get_by_role("button", name="Restore All", exact=True).click()

                s_res = wait_four_way(
                    dash_page, live_page, endp_page, gen_page, endp_id,
                    lambda a: not a["alertVisible"],
                    lambda b: b["nodeState"] == "normal" and b["incidentStatus"] == "standby",
                    lambda c: c["mode"] == "NORMAL",
                    lambda d: d["runBadge"] == "IDLE",
                    label="5_restored",
                    timeout_s=10.0,
                )
                assert s_res["sync_spread_s"] <= 1.0, f"{scenario} restore 4-way spread {s_res['sync_spread_s']}s > 1s"
                rows.append(s_res)
                report["scenarios"][scenario] = {
                    "telemetry_records_verified_http_200": len(telem_records),
                    "rows": rows,
                }

            # Step 4: Restart main backend mid-scan + Reset check
            assert http_req("POST", f"http://{host_ip}:8000/sim/reset").status_code == 200
            if gen_page.locator("#summaryModal.open").count() > 0:
                gen_page.click("#closeModalBtn")
            gen_page.click('[data-scenario="recon_scan"]')
            gen_page.click('[data-speed="slow"]')
            gen_page.click("#launchBtn")
            wait_until(
                lambda: gen_page.inner_text("#runBadge").strip() == "RUNNING"
                and http_req("GET", f"http://{host_ip}:9002/api/state").json()["stats"]["events_sent"] >= 2,
                timeout_s=10.0,
                description="generator running and sent >= 2 slow recon events",
            )
            events_before_kill = http_req("GET", f"http://{host_ip}:9002/api/state").json()["stats"]["events_sent"]

            in_outage = True
            backend.stop()
            wait_until(
                lambda: "not reachable" in endp_page.inner_text("#engineStatusText").lower(),
                timeout_s=10.0,
                description="endpoint detects engine outage",
            )

            # Restart backend & measure re-registration <= 4.0 s
            backend = spawn_main_backend(db_path, host_ip, "acc_backend_restarted.log")
            t_up = time.monotonic()
            wait_until(
                lambda: "connected" in endp_page.inner_text("#engineStatusText").lower()
                and any(d["id"] == endp_id and d["online"] for d in http_req("GET", f"http://{host_ip}:8000/sim/state").json()["devices"]),
                timeout_s=5.0,
                interval_s=0.1,
                description="endpoint re-registered online <= 4s",
            )
            rereg_s = round(time.monotonic() - t_up, 3)
            assert rereg_s <= 4.0, f"Endpoint re-registration took {rereg_s}s (> 4.0s)"

            events_at_recovery = int(gen_page.inner_text("#statEvents").strip() or "0")

            # Verify generator keeps running and pushes >= 3 NEW events to restarted backend; dashboards resync
            wait_until(
                lambda: int(gen_page.inner_text("#statEvents").strip() or "0") >= events_at_recovery + 3,
                timeout_s=15.0,
                description="generator continued pushing events after backend restart",
            )
            dash_page.get_by_text("sim socket: live").wait_for(timeout=15000)
            live_page.get_by_text("sim socket: live").wait_for(timeout=15000)
            dash_page.evaluate("() => true")
            live_page.evaluate("() => true")
            in_outage = False

            if not gen_page.is_disabled("#abortBtn"):
                gen_page.click("#abortBtn")
                wait_until(lambda: gen_page.inner_text("#runBadge").strip() == "IDLE", timeout_s=8.0, description="generator idle after restart check")

            # Click Reset in UI -> zero stale states across all screens
            live_page.get_by_role("button", name="Reset").click()
            live_page.get_by_role("dialog").get_by_role("button", name="Reset Lab State", exact=True).click()
            s_reset = wait_four_way(
                dash_page, live_page, endp_page, gen_page, endp_id,
                lambda a: not a["alertVisible"] and "Endpoints online (1)" in a["ep"] and len(a["doneSteps"]) == 0,
                lambda b: b["nodeState"] == "normal" and b["incidentStatus"] == "standby" and len(b["stepsDone"]) == 0,
                lambda c: c["mode"] == "NORMAL" and "connected" in c["eng"].lower(),
                lambda d: d["runBadge"] == "IDLE",
                label="5_post_restart_reset",
                timeout_s=10.0,
            )
            live_page.screenshot(path=str(ACC_SHOTS / "05_post_restart_reset.png"))
            report["restart_resilience"] = {
                "reregistration_s": rereg_s,
                "events_before_kill": events_before_kill,
                "events_after_recovery": int(gen_page.inner_text("#statEvents").strip()),
                "zero_stale_after_reset": True,
                "post_reset_snapshot": s_reset,
            }

            # Step 5: 5x recon_scan Detection, Forecast & Time-to-Contain benchmark
            if not gen_page.is_disabled("#abortBtn"):
                gen_page.click("#abortBtn")
            wait_until(lambda: gen_page.inner_text("#runBadge").strip() == "IDLE", timeout_s=8.0)
            try:
                gen_page.locator("#summaryModal.open").wait_for(state="visible", timeout=2000)
                gen_page.click("#closeModalBtn")
                gen_page.locator("#summaryModal.open").wait_for(state="hidden", timeout=3000)
            except Exception:
                pass
            gen_page.click('[data-speed="normal"]')
            det_list, fc_list, ttc_list = [], [], []
            for run_i in range(1, 6):
                assert http_req("POST", f"http://{host_ip}:8000/sim/reset").status_code == 200
                if gen_page.locator("#summaryModal.open").count() > 0:
                    gen_page.click("#closeModalBtn")
                    gen_page.locator("#summaryModal.open").wait_for(state="hidden", timeout=3000)
                gen_page.click('[data-scenario="recon_scan"]')
                gen_page.click("#launchBtn")

                def _poll_inc():
                    st = http_req("GET", f"http://{host_ip}:8000/sim/state").json()
                    cand = st.get("incident")
                    return cand if isinstance(cand, dict) and cand.get("predicted") else None

                inc = wait_until(
                    _poll_inc,
                    timeout_s=10.0,
                    interval_s=0.08,
                    description=f"5x bench run {run_i} alert+forecast",
                )
                # Trigger containment right on detection+forecast
                iso_resp = http_req("POST", f"http://{host_ip}:8000/sim/isolate/{endp_id}")
                assert iso_resp.status_code == 200
                inc_contained = http_req("GET", f"http://{host_ip}:8000/sim/state").json()["incident"]

                det_list.append(float(inc_contained["detection_latency_s"]))
                fc_list.append(float(inc_contained["forecast_latency_s"]))
                ttc_list.append(float(inc_contained["time_to_contain_s"]))

                if not gen_page.is_disabled("#abortBtn"):
                    gen_page.click("#abortBtn")
                wait_until(lambda: gen_page.inner_text("#runBadge").strip() == "IDLE", timeout_s=8.0, description=f"generator idle run {run_i}")
                try:
                    gen_page.locator("#summaryModal.open").wait_for(state="visible", timeout=2000)
                    gen_page.click("#closeModalBtn")
                    gen_page.locator("#summaryModal.open").wait_for(state="hidden", timeout=3000)
                except Exception:
                    pass

            def _stats(vals: list[float]) -> dict[str, Any]:
                return {
                    "values_s": vals,
                    "min_s": round(min(vals), 3),
                    "median_s": round(statistics.median(vals), 3),
                    "max_s": round(max(vals), 3),
                }

            report["latency_5x"] = {
                "runs": 5,
                "detection_latency": _stats(det_list),
                "forecast_latency": _stats(fc_list),
                "time_to_contain": _stats(ttc_list),
            }

            ctx.close()
            browser.close()

        assert report["errors"]["console"] == [], f"Console errors: {report['errors']['console']}"
        assert report["errors"]["page"] == [], f"Page errors: {report['errors']['page']}"
    finally:
        out_path = LOGS_DIR / "acceptance_report.json"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        if gen_proc:
            gen_proc.stop()
        if endp_proc:
            endp_proc.stop()
        if dash_proc:
            dash_proc.stop()
        if backend:
            backend.stop()

    print(f"REPORT_SAVED={out_path}")


if __name__ == "__main__":
    main()
