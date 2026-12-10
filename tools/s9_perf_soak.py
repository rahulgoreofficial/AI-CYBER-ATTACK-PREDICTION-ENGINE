"""
Stage S9 Performance & Memory Stability Runner
==============================================
1. Playwright 60-node Chromium FPS + WS batch pacing verification against built `frontend/dist`.
2. Accelerated SimBridge 60-node soak measuring tracemalloc heap delta, socket/thread counts,
   SQLite DB growth, and bounded deque/list caps over repeated campaigns.

Note: Runs an accelerated ~30 s high-density soak (not a 10-minute wall-clock soak) and
records exact measured wall-clock seconds, frame counts, and memory readings to
`tests/logs/s9/perf_soak.json`.
"""

from __future__ import annotations

import functools
import gc
import http.server
import json
from pathlib import Path
import socketserver
import sys
import tempfile
import threading
import time
import tracemalloc
from typing import Any

from playwright.sync_api import sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.sim_bridge import IngestEvent, IngestIn, RegisterIn, SimBridge  # noqa: E402
from backend.app.services.live_evaluator import EvalHopIn  # noqa: E402

DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
OUTPUT_JSON = PROJECT_ROOT / "tests" / "logs" / "s9" / "perf_soak.json"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return


def _start_static_server(directory: Path) -> tuple[socketserver.ThreadingTCPServer, str]:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, name="s9-dist-http", daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}"


def _build_60_node_mock() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    now = time.time()
    roles = ["workstation", "server", "web_server", "database", "router"]
    devices: list[dict[str, Any]] = []
    for idx in range(60):
        did = f"NODE-PERF-{idx + 1:02d}"
        role = roles[idx % len(roles)]
        state = "under_attack" if idx == 0 else ("predicted" if idx in (1, 2, 3) else "normal")
        crit = round(0.35 + (idx % 6) * 0.1, 2)
        risk = round(0.92 if idx == 0 else (0.76 if idx < 4 else 0.15 + (idx % 5) * 0.08), 2)
        devices.append({
            "id": did,
            "name": did,
            "role": role,
            "ip": f"10.88.{idx // 25}.{10 + (idx % 25)}",
            "status": state,
            "state": state,
            "online": True,
            "virtual": idx >= 45,
            "criticality": crit,
            "vulnerability": 0.5,
            "dynamic_risk_score": risk,
            "risk_level": "critical" if risk >= 0.8 else ("high" if risk >= 0.6 else "low"),
            "attack_probability": risk,
            "reachable_from_engine": True,
        })

    edges: list[dict[str, Any]] = []
    for idx in range(59):
        edges.append({
            "source": devices[idx]["id"],
            "target": devices[idx + 1]["id"],
            "connection_type": "ethernet" if idx % 2 else "fiber",
            "weight": 0.65,
        })
        if idx + 7 < 60:
            edges.append({
                "source": devices[idx]["id"],
                "target": devices[idx + 7]["id"],
                "connection_type": "trunk",
                "weight": 0.50,
            })

    sim_state = {
        "now": now,
        "seq": 100,
        "provenance": "lab_generated",
        "source_label": "Source: synthetic lab telemetry",
        "engine_lan_ip": "127.0.0.1",
        "engine_port": 8000,
        "engine_lan_ips": ["127.0.0.1"],
        "config": {"mode": "forecaster_v1", "auto_isolate": False},
        "risk_path": "trained_model",
        "generator_rate_rps": 2.0,
        "last_telemetry_ts": now - 0.5,
        "reachability_warnings": [],
        "devices": devices,
        "edges": edges,
        "source_node": {"id": "SYNTH-SRC-198.51.100.44", "ip": "198.51.100.44", "target": "NODE-PERF-01"},
        "incident": {
            "id": "inc-s9-60node",
            "campaign_id": "camp-s9-60node",
            "pattern": "PORT_SCAN_PATTERN",
            "effective_pattern": "MULTI_STAGE_SEQUENCE",
            "src_ip": "198.51.100.44",
            "victim": "NODE-PERF-01",
            "dst_id": "NODE-PERF-01",
            "technique_id": "T1046",
            "tactic_id": "TA0007",
            "distinct_ports": 10,
            "flows": 25,
            "lifecycle": "forecast_ready",
            "predicted": {
                "id": "NODE-PERF-02",
                "name": "NODE-PERF-02",
                "role": "server",
                "virtual": False,
                "risk": 0.76,
                "ml_prob": 0.76,
                "explanation_type": "shap",
                "factors": [{"name": "edge_weight", "value": 0.22, "shap_value": 0.22, "direction": "increases_risk", "contribution_pct": 55.0}],
            },
            "top_3": [
                {"id": "NODE-PERF-02", "name": "NODE-PERF-02", "probability": 0.76, "risk": 0.76, "method": "xgboost_ranker", "model_version": "forecaster_v1", "explanation_type": "shap"},
                {"id": "NODE-PERF-03", "name": "NODE-PERF-03", "probability": 0.14, "risk": 0.61, "method": "xgboost_ranker", "model_version": "forecaster_v1", "explanation_type": "shap"},
                {"id": "NODE-PERF-04", "name": "NODE-PERF-04", "probability": 0.10, "risk": 0.49, "method": "xgboost_ranker", "model_version": "forecaster_v1", "explanation_type": "shap"},
            ],
        },
        "latest_forecast": {"model_version": "forecaster_v1", "method": "xgboost_ranker", "explanation_type": "shap", "fallback_used": False},
        "incident_properties": {
            "distinct_ports": 10, "port_entropy": 3.2, "sequentiality": 0.84, "burstiness": 1.1,
            "rate_rps": 1.9, "tempo_class": "normal", "stealth_score": 0.30, "stage": "Discovery (TA0007)",
            "severity_score": 0.78, "attack_mapping": {"technique_id": "T1046", "tactic_id": "TA0007"},
        },
        "campaigns": {
            "198.51.100.44": {
                "campaign_id": "camp-s9-60node",
                "src_ip": "198.51.100.44",
                "status": "active",
                "compromised_set": ["NODE-PERF-01", "NODE-PERF-02"],
                "current_focus_node": "NODE-PERF-02",
                "per_node_stage_history": {"NODE-PERF-01": [{"stage": "Discovery"}]},
                "timeline": [{"ts": now - 3, "event": "PORT_SCAN_PATTERN", "detail": "Port scan on NODE-PERF-01"}],
            }
        },
        "telemetry": [{"ts": now - 1, "src_ip": "198.51.100.44", "dst_id": "NODE-PERF-01", "dst_port": 22 + i, "flows": 2} for i in range(6)],
        "alerts": [],
        "audit": [],
        "history": [],
        "metrics": {"count": 1},
        "eval_summary": {"label": "demo statistics (small n)", "total_hops": 1, "evaluated_hops": 1, "hit_at_1_rate": 1.0, "hit_at_3_rate": 1.0, "entries": []},
    }
    net_payload = {"nodes": devices, "edges": edges, "total_nodes": len(devices), "total_edges": len(edges)}
    risk_payload = {
        "window_id": None,
        "total_devices": len(devices),
        "entries": [
            {
                "device_id": d["id"], "window_id": None, "attack_probability": d["attack_probability"],
                "anomaly_score": 0.5, "vulnerability_score": 0.5, "topology_exposure": 0.5,
                "asset_criticality": d["criticality"], "recency_score": 0.7,
                "dynamic_risk_score": d["dynamic_risk_score"], "risk_rank": i + 1, "risk_level": d["risk_level"],
            }
            for i, d in enumerate(devices)
        ],
    }
    pred_payload = {
        "window_id": None,
        "model": "forecaster_v1",
        "top_k": 3,
        "predictions": [
            {"device_id": d["id"], "attack_probability": d["attack_probability"], "rank": i + 1, "risk_score": d["dynamic_risk_score"], "risk_level": d["risk_level"], "device_type": d["role"], "department": "Monitored Endpoint", "criticality": d["criticality"]}
            for i, d in enumerate(devices[:5])
        ],
    }
    return sim_state, net_payload, risk_payload, pred_payload


def run_frontend_60node_fps() -> dict[str, Any]:
    if not DIST_DIR.exists():
        raise RuntimeError(f"Built frontend dist missing at {DIST_DIR}")
    srv, base_ui = _start_static_server(DIST_DIR)
    try:
        sim_state, net_payload, risk_payload, pred_payload = _build_60_node_mock()
        mock_init_js = f"""
            window.__CYBERSHIELD_API_BASE__ = 'http://127.0.0.1:8000';
            window.__MOCK_SIM__ = {json.dumps(sim_state)};
            class MockWebSocket {{
                constructor(url) {{
                    this.url = url;
                    this.readyState = 1;
                    setTimeout(() => {{
                        if (this.onopen) this.onopen({{}});
                        if (this.onmessage) {{
                            this.onmessage({{ data: JSON.stringify({{ type: 'sim_snapshot', seq: 100, ts: Date.now()/1000, state: window.__MOCK_SIM__ }}) }});
                        }}
                    }}, 30);
                    let tick = 0;
                    this._timer = setInterval(() => {{
                        tick += 1;
                        if (this.readyState !== 1 || !this.onmessage) return;
                        this.onmessage({{
                            data: JSON.stringify({{
                                type: 'sim_telemetry',
                                seq: 100 + tick,
                                ts: Date.now() / 1000,
                                rate_rps: 2.0,
                                events: [{{ ts: Date.now() / 1000, src_ip: '198.51.100.44', dst_id: 'NODE-PERF-01', dst_port: 80 + tick, flows: 2, origin: 'external' }}],
                            }})
                        }});
                    }}, 500);
                }}
                send() {{}}
                close() {{
                    this.readyState = 3;
                    if (this._timer) clearInterval(this._timer);
                }}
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
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(sim_state))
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
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"device_id": "NODE-PERF-02", "explanation_type": "shap", "explanations": [], "global_importance": []}))
                elif ":8000/api/recommendations/" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"device_id": "NODE-PERF-02", "recommendations": [], "total": 0}))
                elif ":8000/api/attack-path/" in url:
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"device_id": "NODE-PERF-02", "path": [], "total_steps": 0, "description": ""}))
                else:
                    route.continue_()

            page.route("**/*", _route)
            page.add_init_script(mock_init_js)
            page.goto(base_ui, wait_until="domcontentloaded")
            page.get_by_role("button", name="🧪 Live Simulation (3-device lab)").click()
            page.locator("[data-testid='campaign-panel']").wait_for(timeout=8000)

            fps_stats = page.evaluate(
                """
                () => new Promise((resolve) => {
                    const deltas = [];
                    let last = performance.now();
                    const start = last;
                    function step(now) {
                        deltas.push(now - last);
                        last = now;
                        if (now - start >= 3000 && deltas.length >= 60) {
                            const sorted = [...deltas].sort((a, b) => a - b);
                            const totalMs = deltas.reduce((s, d) => s + d, 0);
                            const fps = (deltas.length * 1000) / Math.max(1, totalMs);
                            const meanMs = totalMs / deltas.length;
                            const p95Ms = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
                            const jank = deltas.filter((d) => d > 33.4).length;
                            resolve({
                                frames: deltas.length,
                                elapsed_ms: Number(totalMs.toFixed(1)),
                                fps: Number(fps.toFixed(2)),
                                mean_frame_ms: Number(meanMs.toFixed(2)),
                                p95_frame_ms: Number(p95Ms.toFixed(2)),
                                jank_frames_over_33ms: jank,
                            });
                            return;
                        }
                        requestAnimationFrame(step);
                    }
                    requestAnimationFrame(step);
                })
                """
            )
            browser.close()
        return {
            "node_count": 60,
            "edge_count": len(net_payload["edges"]),
            "console_errors": errors,
            **fps_stats,
        }
    finally:
        srv.shutdown()
        srv.server_close()


def run_backend_memory_soak(duration_s: float = 25.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "s9_soak.db"
        bridge = SimBridge(db_path=db_path, rng_seed=42)
        try:
            for idx in range(55):
                did = f"PC-SOAK-{idx + 1:02d}"
                bridge.register(
                    RegisterIn(
                        id=did,
                        name=did,
                        role="workstation" if idx % 3 else "server",
                        url=f"http://127.0.0.1:{9100 + idx}",
                        ip=f"10.55.0.{idx + 10}",
                    )
                )

            gc.collect()
            tracemalloc.start()
            heap_start_cur, _ = tracemalloc.get_traced_memory()
            wall_start = time.monotonic()
            waves = 0
            campaigns_run = 0
            resets = 0
            heap_samples_mb: list[float] = []

            while (time.monotonic() - wall_start) < duration_s:
                camp_idx = waves // 12
                src_ip = f"198.51.{camp_idx % 50}.{(camp_idx * 7) % 250 + 1}"
                dst = f"PC-SOAK-{(camp_idx % 55) + 1:02d}"
                if waves % 12 == 0:
                    campaigns_run += 1
                    bridge.record_eval_hop(EvalHopIn.model_validate({"campaign_id": f"soak-camp-{camp_idx}", "from": dst, "to": "WEB-SERVER-01"}))
                ports = [20 + ((waves * 3 + j) % 200) for j in range(10)] if (waves % 12 < 8) else [80]
                flows = 2 if (waves % 12 < 8) else 35
                events = [
                    IngestEvent(src_ip=src_ip, dst_id=dst, dst_port=p, flows=flows, origin="external" if waves % 12 < 6 else "internal")
                    for p in ports[:8]
                ]
                bridge.ingest(IngestIn(events=events))
                if waves % 12 == 10:
                    bridge.isolate_device(dst, actor="s9-soak")
                    bridge.restore_device(dst, actor="s9-soak")
                if waves % 12 == 11 and (camp_idx % 5 == 4):
                    bridge.reset(actor="s9-soak")
                    resets += 1
                bridge.get_state()
                waves += 1
                if waves % 20 == 0:
                    cur, _ = tracemalloc.get_traced_memory()
                    heap_samples_mb.append(round(cur / (1024 * 1024), 3))
                time.sleep(0.05)

            elapsed_s = round(time.monotonic() - wall_start, 2)
            gc.collect()
            heap_end_cur, heap_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            db_size_kb = round(db_path.stat().st_size / 1024.0, 2) if db_path.exists() else 0.0
            state = bridge.get_state()
            bounds = {
                "alerts_len": len(bridge._alerts),
                "audit_len": len(bridge._audit),
                "telemetry_recent_len": len(bridge._telemetry_recent),
                "history_len": len(bridge._history),
                "forecast_timeline_len": len(bridge._forecast_timeline),
                "campaigns_len": len(bridge._campaigns),
                "devices_total": len(state.get("devices", [])),
            }
            return {
                "elapsed_wall_s": elapsed_s,
                "accelerated_note": f"High-density accelerated soak (~{elapsed_s}s compressing {waves} ingest waves / {campaigns_run} campaigns across 60 nodes)",
                "waves_executed": waves,
                "campaigns_simulated": campaigns_run,
                "resets_executed": resets,
                "heap_start_mb": round(heap_start_cur / (1024 * 1024), 3),
                "heap_end_mb": round(heap_end_cur / (1024 * 1024), 3),
                "heap_peak_mb": round(heap_peak / (1024 * 1024), 3),
                "heap_growth_mb": round((heap_end_cur - heap_start_cur) / (1024 * 1024), 3),
                "heap_samples_mb": heap_samples_mb,
                "sqlite_db_size_kb": db_size_kb,
                "bounded_collections": bounds,
            }
        finally:
            bridge.stop_background_workers()


def main() -> None:
    OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    fps_report = run_frontend_60node_fps()
    soak_report = run_backend_memory_soak(duration_s=25.0)
    combined = {
        "generated_at": time.time(),
        "frontend_60node_fps": fps_report,
        "backend_60node_soak": soak_report,
    }
    OUTPUT_JSON.write_text(json.dumps(combined, indent=2), encoding="utf-8")
    print(json.dumps(combined, indent=2))

    assert len(fps_report["console_errors"]) == 0, f"Console errors: {fps_report['console_errors']}"
    assert fps_report["fps"] >= 50.0, f"FPS below threshold: {fps_report['fps']}"
    assert soak_report["bounded_collections"]["alerts_len"] <= 100
    assert soak_report["bounded_collections"]["audit_len"] <= 300
    assert soak_report["bounded_collections"]["telemetry_recent_len"] <= 100
    assert soak_report["bounded_collections"]["history_len"] <= 20
    assert soak_report["bounded_collections"]["campaigns_len"] <= 20
    print("S9_PERF_SOAK_OK")


if __name__ == "__main__":
    main()
