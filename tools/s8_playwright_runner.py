"""
Clean standalone Playwright runner for Stage S8 (invoked by `tests/test_s8_ui_and_sync.py`
outside pytest assertion-rewriter hooks so greenlet/Chromium initializes reliably).
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
from pathlib import Path
import socketserver
import sys
import tempfile
import threading
import time
from typing import Any

from playwright.sync_api import sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = PROJECT_ROOT / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from _sim_test_harness import (  # noqa: E402
    ATTACKER_SCRIPT,
    TARGET_SCRIPT,
    VENV_PYTHON,
    ManagedProcess,
    free_port,
    http_req,
    spawn_backend,
    wait_until,
)

DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
SCREENSHOTS_DIR = PROJECT_ROOT / "tests" / "screenshots"
LOGS_DIR = PROJECT_ROOT / "tests" / "logs" / "s8"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return


def _start_static_server(directory: Path) -> tuple[socketserver.ThreadingTCPServer, str]:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, name="s8-dist-http", daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}"


def run_mocked_socket_ui_test() -> None:
    srv, base_ui = _start_static_server(DIST_DIR)
    try:
        now = time.time()
        mock_sim_state: dict[str, Any] = {
            "now": now,
            "seq": 15,
            "provenance": "lab_generated",
            "source_label": "Source: synthetic lab telemetry",
            "engine_lan_ip": "127.0.0.1",
            "engine_port": 8000,
            "engine_lan_ips": ["127.0.0.1"],
            "config": {"mode": "forecaster_v1", "auto_isolate": False},
            "risk_path": "trained_model",
            "generator_rate_rps": 1.6,
            "last_telemetry_ts": now - 1.0,
            "reachability_warnings": [],
            "devices": [
                {"id": "PC-MOCK-01", "name": "PC-MOCK-01", "role": "workstation", "ip": "10.1.0.10", "status": "under_attack", "state": "under_attack", "online": True, "virtual": False, "criticality": 0.4, "vulnerability": 0.5, "dynamic_risk_score": 0.88, "risk_level": "critical", "attack_probability": 0.91, "reachable_from_engine": True},
                {"id": "WEB-SERVER-01", "name": "WEB-SERVER-01", "role": "web_server", "ip": "10.1.0.20", "status": "predicted", "state": "predicted", "online": True, "virtual": True, "criticality": 0.85, "vulnerability": 0.6, "dynamic_risk_score": 0.79, "risk_level": "high", "attack_probability": 0.72, "reachable_from_engine": True},
            ],
            "edges": [{"source": "PC-MOCK-01", "target": "WEB-SERVER-01", "connection_type": "trunk", "weight": 0.85}],
            "source_node": {"id": "SYNTH-SRC-198.51.100.77", "ip": "198.51.100.77", "target": "PC-MOCK-01"},
            "incident": {
                "id": "inc-s8-mock",
                "campaign_id": "camp-s8-mock",
                "pattern": "PORT_SCAN_PATTERN",
                "effective_pattern": "MULTI_STAGE_SEQUENCE",
                "src_ip": "198.51.100.77",
                "victim": "PC-MOCK-01",
                "dst_id": "PC-MOCK-01",
                "technique_id": "T1046",
                "tactic_id": "TA0007",
                "mapping_status": "suggested mapping (offline unverified)",
                "distinct_ports": 12,
                "flows": 24,
                "detection_latency_s": 1.2,
                "first_event_ts": now - 10,
                "alert_ts": now - 8,
                "forecast_ts": now - 7,
                "lifecycle": "forecast_ready",
                "predicted": {
                    "id": "WEB-SERVER-01",
                    "name": "WEB-SERVER-01",
                    "role": "web_server",
                    "virtual": True,
                    "risk": 0.79,
                    "markov_prob": 0.68,
                    "ml_prob": 0.72,
                    "explanation_type": "shap",
                    "factors": [
                        {"name": "edge_weight", "value": 0.24, "shap_value": 0.24, "direction": "increases_risk", "contribution_pct": 52.0},
                        {"name": "hop_distance", "value": 0.14, "shap_value": 0.14, "direction": "increases_risk", "contribution_pct": 30.0},
                    ],
                },
                "top_3": [
                    {"id": "WEB-SERVER-01", "name": "WEB-SERVER-01", "virtual": True, "probability": 0.72, "risk": 0.79, "method": "xgboost_ranker", "model_version": "forecaster_v1", "explanation_type": "shap"},
                ],
            },
            "latest_forecast": {"model_version": "forecaster_v1", "method": "xgboost_ranker", "explanation_type": "shap", "fallback_used": False},
            "incident_properties": {
                "distinct_ports": 12, "port_entropy": 3.41, "sequentiality": 0.88,
                "burstiness": 1.15, "rate_rps": 1.8, "tempo_class": "normal", "stealth_score": 0.35,
                "stage": "Discovery (TA0007)", "severity_score": 0.81,
                "attack_mapping": {"technique_id": "T1046", "tactic_id": "TA0007"},
            },
            "campaigns": {
                "198.51.100.77": {
                    "campaign_id": "camp-s8-mock", "src_ip": "198.51.100.77", "status": "active",
                    "compromised_set": ["PC-MOCK-01", "WEB-SERVER-01"], "current_focus_node": "WEB-SERVER-01",
                    "per_node_stage_history": {"PC-MOCK-01": [{"stage": "Reconnaissance"}], "WEB-SERVER-01": [{"stage": "Discovery"}]},
                    "timeline": [{"ts": now - 5, "event": "PORT_SCAN_PATTERN", "detail": "Port scan on PC-MOCK-01"}],
                }
            },
            "telemetry": [
                {"ts": now - 4 + i * 0.55, "src_ip": "198.51.100.77", "dst_id": "PC-MOCK-01", "dst_port": 22 + i * 20, "flows": 2, "origin": "external"}
                for i in range(6)
            ],
            "alerts": [],
            "audit": [{"ts": now - 5, "action": "detect", "target": "PC-MOCK-01", "result": "PORT_SCAN_PATTERN", "detail": "Mock alert"}],
            "history": [],
            "metrics": {"count": 1, "detection_latency_s": {"min": 1.2, "median": 1.2, "max": 1.2}},
            "eval_summary": {
                "label": "demo statistics (small n)", "total_hops": 1, "evaluated_hops": 1,
                "hit_at_1_rate": 1.0, "hit_at_3_rate": 1.0, "mean_lead_time_s": 2.4,
                "entries": [{"ts": now - 2, "from": "PC-MOCK-01", "to": "WEB-SERVER-01", "evaluated": True, "rank": 1, "hit_at_1": True, "hit_at_3": True, "lead_time_s": 2.4}],
            },
        }
        net_payload = {"nodes": mock_sim_state["devices"], "edges": mock_sim_state["edges"], "total_nodes": 2, "total_edges": 1}
        risk_payload = {
            "window_id": None, "total_devices": 2,
            "entries": [
                {"device_id": "PC-MOCK-01", "window_id": None, "attack_probability": 0.91, "anomaly_score": 0.9, "vulnerability_score": 0.5, "topology_exposure": 0.6, "asset_criticality": 0.4, "recency_score": 1.0, "dynamic_risk_score": 0.88, "risk_rank": 1, "risk_level": "critical"},
                {"device_id": "WEB-SERVER-01", "window_id": None, "attack_probability": 0.72, "anomaly_score": 0.5, "vulnerability_score": 0.6, "topology_exposure": 0.7, "asset_criticality": 0.85, "recency_score": 0.8, "dynamic_risk_score": 0.79, "risk_rank": 2, "risk_level": "high"},
            ],
        }
        pred_payload = {
            "window_id": None, "model": "forecaster_v1", "top_k": 2,
            "predictions": [
                {"device_id": "WEB-SERVER-01", "attack_probability": 0.72, "rank": 1, "risk_score": 0.79, "risk_level": "high", "device_type": "web_server", "department": "virtual (synthetic)", "criticality": 0.85},
                {"device_id": "PC-MOCK-01", "attack_probability": 0.42, "rank": 2, "risk_score": 0.88, "risk_level": "critical", "device_type": "workstation", "department": "Monitored Endpoint", "criticality": 0.4},
            ],
        }
        expl_payload = {
            "device_id": "WEB-SERVER-01",
            "explanation_type": "shap",
            "explanations": [{"device_id": "WEB-SERVER-01", "window_id": None, "attack_probability": 0.72, "base_value": 0.05, "top_features": [{"name": "edge_weight", "value": 0.24, "shap_value": 0.24, "direction": "increases_risk", "contribution_pct": 52.0}]}],
            "global_importance": [{"rank": 1, "feature": "edge_weight", "mean_abs_shap": 0.24, "importance": 0.24}],
        }

        mock_init_js = f"""
            window.__CYBERSHIELD_API_BASE__ = 'http://127.0.0.1:8000';
            window.__MOCK_SIM__ = {json.dumps(mock_sim_state)};
            class MockWebSocket {{
                constructor(url) {{
                    this.url = url;
                    this.readyState = 1;
                    setTimeout(() => {{
                        if (this.onopen) this.onopen({{}});
                        if (this.onmessage) {{
                            this.onmessage({{ data: JSON.stringify({{ type: 'sim_snapshot', seq: 15, ts: Date.now()/1000, state: window.__MOCK_SIM__ }}) }});
                        }}
                    }}, 30);
                }}
                send() {{}}
                close() {{ this.readyState = 3; }}
            }}
            window.WebSocket = MockWebSocket;
        """

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1366, "height": 768})
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda err: errors.append(f"pageerror:{err}"))
            page.on("console", lambda msg: errors.append(f"console:{msg.text}") if msg.type == "error" else None)

            def _route(route):
                url = route.request.url
                if ":8000/health" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"status": "healthy", "models_loaded": True, "data_loaded": True, "window_count": 10}))
                elif ":8000/sim/state" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(mock_sim_state))
                elif ":8000/sim/ping" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "service": "cybershield-engine", "port": 8000, "lan_ip": "127.0.0.1"}))
                elif ":8000/sim/lab/roster" in url:
                    route.fulfill(status=200, content_type="application/json", body="[]")
                elif ":8000/api/network" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(net_payload))
                elif ":8000/api/risk" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(risk_payload))
                elif ":8000/api/predictions" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(pred_payload))
                elif ":8000/api/evaluation" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"dataset": "Mock", "models": [], "best_model": "xgboost", "best_f1": 0.85}))
                elif ":8000/api/explanation/" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(expl_payload))
                elif ":8000/api/recommendations/" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"device_id": "WEB-SERVER-01", "recommendations": [], "total": 0}))
                elif ":8000/api/attack-path/" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"device_id": "WEB-SERVER-01", "path": [], "total_steps": 0, "description": ""}))
                else:
                    route.continue_()

            page.route("**/*", _route)
            page.add_init_script(mock_init_js)
            page.goto(base_ui, wait_until="domcontentloaded")

            page.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()
            page.locator("[data-testid='campaign-panel']").wait_for(timeout=5000)
            page.locator("[data-testid='attack-properties-panel']").wait_for(timeout=5000)
            page.locator(".prediction-item").first.wait_for(timeout=5000)
            page.locator(".prediction-item").first.click()
            wait_until(lambda: "SHAP (TreeExplainer)" in (page.locator("body").text_content() or ""), timeout_s=5.0, interval_s=0.1, description="SHAP panel visible")
            body_text = page.locator("body").text_content() or ""
            assert "camp-s8-mock" in body_text
            assert "Estimate, not a guarantee" in body_text

            page.get_by_role("button", name="Open incident").click()
            page.locator("[data-testid='evaluation-panel']").wait_for(timeout=5000)
            inc_text = page.locator("body").text_content() or ""
            assert "demo statistics (small n)" in inc_text
            assert "HIT@1" in inc_text
            assert "PC-MOCK-01 → WEB-SERVER-01" in inc_text

            for vp in ({"width": 1366, "height": 768}, {"width": 1920, "height": 1080}):
                page.set_viewport_size(vp)
                page.emulate_media(reduced_motion="reduce")
                overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth + 2")
                assert not overflow, f"Horizontal overflow at {vp}"

            assert errors == [], f"Console/page errors: {errors}"
            browser.close()
    finally:
        srv.shutdown()
    print("MOCKED_SOCKET_UI_OK")


def run_live_3screen_sync_test() -> None:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_s8_live_"))

    srv, base_ui = _start_static_server(DIST_DIR)
    eng_port = free_port()
    ep1_port = free_port()
    ep2_port = free_port()
    atk_port = free_port()
    eng_url = f"http://127.0.0.1:{eng_port}"
    ep1_url = f"http://127.0.0.1:{ep1_port}"
    atk_url = f"http://127.0.0.1:{atk_port}"

    procs: list[ManagedProcess] = []
    try:
        procs.append(spawn_backend(eng_port, tmpdir / "s8_audit.db", LOGS_DIR / "s8_engine.log"))
        for name, role, port in (("EP-S8-A", "workstation", ep1_port), ("EP-S8-B", "web_server", ep2_port)):
            procs.append(ManagedProcess(
                cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--name", name, "--id", name, "--role", role, "--port", str(port), "--host", "127.0.0.1", "--public-ip", "127.0.0.1"],
                log_path=LOGS_DIR / f"s8_{name}.log",
                extra_env={"PYTHONUNBUFFERED": "1"},
            ).start())
        procs.append(ManagedProcess(
            cmd=[VENV_PYTHON, ATTACKER_SCRIPT, "--engine", eng_url, "--port", str(atk_port), "--host", "127.0.0.1", "--public-ip", "127.0.0.1"],
            log_path=LOGS_DIR / "s8_attacker.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start())

        wait_until(lambda: len([r for r in http_req("GET", f"{eng_url}/sim/lab/roster").json() if r.get("online")]) == 2, timeout_s=15.0, interval_s=0.25, description="2 endpoints on roster")
        wait_until(lambda: len([r for r in http_req("GET", f"{atk_url}/api/state").json().get("roster", []) if r.get("selectable")]) == 2, timeout_s=10.0, interval_s=0.25, description="generator roster selectable")

        console_errors: list[str] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            ctx_main = browser.new_context(viewport={"width": 1920, "height": 1080})
            pg_main = ctx_main.new_page()
            pg_main.on("pageerror", lambda e: console_errors.append(f"main:pageerror:{e}"))
            pg_main.on("console", lambda m: console_errors.append(f"main:console:{m.text}") if m.type == "error" else None)
            pg_main.add_init_script(f"window.__CYBERSHIELD_API_BASE__ = {json.dumps(eng_url)};")
            pg_main.goto(base_ui, wait_until="domcontentloaded")
            pg_main.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()
            pg_main.locator("[data-testid='campaign-panel']").wait_for(timeout=5000)

            ctx_ep = browser.new_context(viewport={"width": 390, "height": 844})
            pg_ep = ctx_ep.new_page()
            pg_ep.on("pageerror", lambda e: console_errors.append(f"ep:pageerror:{e}"))
            pg_ep.on("console", lambda m: console_errors.append(f"ep:console:{m.text}") if m.type == "error" else None)
            pg_ep.goto(ep1_url, wait_until="domcontentloaded")
            pg_ep.locator("#modeBadge").wait_for(timeout=5000)
            ep_overflow = pg_ep.evaluate("document.documentElement.scrollWidth > window.innerWidth + 2")
            assert not ep_overflow, "Mobile endpoint (390px) horizontal overflow"

            ctx_gen = browser.new_context(viewport={"width": 1366, "height": 768})
            pg_gen = ctx_gen.new_page()
            pg_gen.on("pageerror", lambda e: console_errors.append(f"gen:pageerror:{e}"))
            pg_gen.on("console", lambda m: console_errors.append(f"gen:console:{m.text}") if m.type == "error" else None)
            pg_gen.goto(atk_url, wait_until="domcontentloaded")
            pg_gen.locator(".roster-card").first.wait_for(timeout=8000)
            wait_until(
                lambda: pg_gen.locator(".roster-card").count() >= 2 and "Engine: ONLINE" in (pg_gen.locator("#engDocStatus").text_content() or "") and bool((pg_gen.locator("#engineUrlInput").input_value() or "").strip()),
                timeout_s=8.0,
                interval_s=0.1,
                description="Generator Engine URL & 2 roster cards hydrated",
            )
            pg_gen.locator("#tabCampaignBtn").click()
            pg_gen.locator("#campPolicyInput").select_option("explicit_list")
            pg_gen.locator("#campExplicitInput").fill("EP-S8-A, EP-S8-B")
            pg_gen.locator("#campHopsInput").fill("2")
            pg_gen.locator("#campDwellInput").fill("4.5")
            pg_gen.locator("#campTempoInput").select_option("aggressive")
            pg_gen.locator("#campLaunchBtn").click()

            wait_until(lambda: "RUNNING" in (pg_gen.locator("#runBadge").text_content() or "").upper(), timeout_s=3.0, interval_s=0.08, description="Generator UI enters RUNNING")
            wait_until(lambda: "UNDER_ATTACK" in (pg_ep.locator("#modeBadge").text_content() or "").upper(), timeout_s=2.0, interval_s=0.08, description="Endpoint UI agrees within 1s of hop start")
            wait_until(
                lambda: "PORT_SCAN_PATTERN" in (pg_main.locator("body").text_content() or "") or "MULTI_STAGE_SEQUENCE" in (pg_main.locator("body").text_content() or ""),
                timeout_s=10.0,
                interval_s=0.15,
                description="Main UI shows alert banner",
            )
            pg_main.screenshot(path=str(SCREENSHOTS_DIR / "s8_dashboard_1920x1080.png"), full_page=False)
            pg_ep.screenshot(path=str(SCREENSHOTS_DIR / "s8_endpoint_mobile_390x844.png"), full_page=False)
            pg_gen.screenshot(path=str(SCREENSHOTS_DIR / "s8_generator_1366x768.png"), full_page=False)

            wait_until(
                lambda: http_req("GET", f"{atk_url}/api/state").json()["running"] is False,
                timeout_s=25.0,
                interval_s=0.25,
                description="2-hop live campaign finished",
            )
            pg_main.set_viewport_size({"width": 1366, "height": 768})
            pg_main.get_by_role("button", name="Open incident").click()
            pg_main.locator("[data-testid='evaluation-panel']").wait_for(timeout=5000)
            wait_until(lambda: "demo statistics (small n)" in (pg_main.locator("[data-testid='evaluation-panel']").text_content() or ""), timeout_s=4.0, description="Evaluation summary visible")
            pg_main.screenshot(path=str(SCREENSHOTS_DIR / "s8_live_incident_1366x768.png"), full_page=False)

            assert console_errors == [], f"Unexpected browser console errors: {console_errors}"
            browser.close()
    finally:
        for p in reversed(procs):
            p.stop()
        srv.shutdown()
    print("LIVE_3SCREEN_SYNC_OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("mocked", "live"), required=True)
    args = parser.parse_args()
    if args.mode == "mocked":
        run_mocked_socket_ui_test()
    else:
        run_live_3screen_sync_test()
