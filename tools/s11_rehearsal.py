"""
Stage S11 Automated 10-Run Live 3-Hop Demo Rehearsal Harness
===========================================================
Spawns the full live ecosystem on 127.0.0.1 loopback:
  - Main CyberShield AI Backend (FastAPI/Uvicorn, SQLite isolated)
  - 3 Monitored Endpoints (workstation, server, database)
  - 1 Synthetic Telemetry Generator (multi-victim campaign runner)

Executes 10 consecutive full 3-hop campaigns with:
  detect -> next-target forecast -> virtual containment -> live /sim/verify -> restore-all -> reset
Records real observed timings & any errors (never suppressed or fabricated) into:
  - `tests/logs/s11/rehearsal_10runs.csv`
  - `tests/logs/s11/rehearsal_summary.json`
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = PROJECT_ROOT / "tests"
for p in (PROJECT_ROOT, TESTS_DIR):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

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

LOGS_S11 = PROJECT_ROOT / "tests" / "logs" / "s11"


def run_rehearsals(num_runs: int = 10) -> dict[str, Any]:
    LOGS_S11.mkdir(parents=True, exist_ok=True)
    p_eng = free_port()
    p_ep1 = free_port()
    p_ep2 = free_port()
    p_ep3 = free_port()
    p_atk = free_port()

    eng_url = f"http://127.0.0.1:{p_eng}"
    ep_urls = [
        f"http://127.0.0.1:{p_ep1}",
        f"http://127.0.0.1:{p_ep2}",
        f"http://127.0.0.1:{p_ep3}",
    ]
    atk_url = f"http://127.0.0.1:{p_atk}"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        eng = spawn_backend(p_eng, Path(td) / "s11_rehearsal.db", LOGS_S11 / "backend.log")
        ep1 = ManagedProcess(
            cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--id", "REH-WS-01", "--name", "REH-WS-01", "--role", "workstation", "--port", str(p_ep1), "--advertise-ip", "127.0.0.1"],
            log_path=LOGS_S11 / "ep1.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()
        ep2 = ManagedProcess(
            cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--id", "REH-APP-02", "--name", "REH-APP-02", "--role", "server", "--port", str(p_ep2), "--advertise-ip", "127.0.0.1"],
            log_path=LOGS_S11 / "ep2.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()
        ep3 = ManagedProcess(
            cmd=[VENV_PYTHON, TARGET_SCRIPT, "--engine", eng_url, "--id", "REH-DB-03", "--name", "REH-DB-03", "--role", "database", "--port", str(p_ep3), "--advertise-ip", "127.0.0.1"],
            log_path=LOGS_S11 / "ep3.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()
        atk = ManagedProcess(
            cmd=[VENV_PYTHON, ATTACKER_SCRIPT, "--engine", eng_url, "--victim", ep_urls[0], "--port", str(p_atk), "--advertise-ip", "127.0.0.1"],
            log_path=LOGS_S11 / "attacker.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()

        rows: list[dict[str, Any]] = []
        try:
            for idx, u in enumerate(ep_urls, 1):
                wait_until(lambda u=u: http_req("GET", f"{u}/status").status_code == 200, timeout_s=20.0, description=f"ep{idx} /status")
            wait_until(lambda: http_req("GET", f"{atk_url}/api/state").status_code == 200, timeout_s=20.0, description="attacker /api/state")
            wait_until(lambda: len(http_req("GET", f"{eng_url}/sim/lab/roster").json()) >= 3, timeout_s=20.0, description="roster has 3 endpoints")

            # Ensure generator roster hydrated before first run
            wait_until(
                lambda: len(http_req("GET", f"{atk_url}/api/state").json().get("roster", [])) >= 3,
                timeout_s=15.0,
                description="generator roster hydrated",
            )

            for run_idx in range(1, num_runs + 1):
                row: dict[str, Any] = {
                    "run": run_idx,
                    "seed": 1000 + run_idx,
                    "ok": False,
                    "detection_latency_s": None,
                    "forecast_lead_time_s": None,
                    "containment_time_s": None,
                    "verify_ok": False,
                    "evaluated_hops": 0,
                    "hit_at_3": None,
                    "error": "",
                }
                try:
                    # Clean slate before starting run
                    http_req("POST", f"{eng_url}/sim/restore-all", timeout=5.0)
                    http_req("POST", f"{eng_url}/sim/reset", timeout=5.0)
                    for u in ep_urls:
                        wait_until(lambda u=u: http_req("GET", f"{u}/status").json().get("mode") == "normal", timeout_s=8.0, description="endpoint reset to normal")

                    t_launch = time.monotonic()
                    start_r = http_req(
                        "POST",
                        f"{atk_url}/api/campaign/start",
                        json={
                            "engine_url": eng_url,
                            "target_urls": ep_urls,
                            "route_policy": "explicit_list",
                            "explicit_route": ep_urls,
                            "seed": 1000 + run_idx,
                            "num_hops": 3,
                            "dwell_s": 6.0,
                            "tempo": "aggressive",
                            "stealth": 0.2,
                            "on_offline": "skip",
                        },
                        timeout=5.0,
                    )
                    if start_r.status_code != 200:
                        raise RuntimeError(f"campaign/start HTTP {start_r.status_code}: {start_r.text}")

                    # Wait for independent detection + initial forecast
                    def _detected() -> dict[str, Any] | None:
                        st = http_req("GET", f"{eng_url}/sim/state", timeout=3.0).json()
                        inc = st.get("incident")
                        if inc and inc.get("predicted"):
                            return st
                        return None

                    det_state = wait_until(_detected, timeout_s=15.0, interval_s=0.1, description=f"run {run_idx} detection & forecast")
                    inc = det_state["incident"]
                    first_ts = inc.get("first_event_ts")
                    alert_ts = inc.get("alert_ts")
                    det_lat = round(max(0.0, float(alert_ts) - float(first_ts)), 4) if (first_ts and alert_ts) else round(time.monotonic() - t_launch, 4)

                    victim_id = str(inc.get("victim") or "REH-WS-01")
                    t_c0 = time.monotonic()
                    iso_r = http_req("POST", f"{eng_url}/sim/isolate/{victim_id}", timeout=5.0)
                    if iso_r.status_code != 200:
                        raise RuntimeError(f"isolate HTTP {iso_r.status_code}: {iso_r.text}")
                    wait_until(
                        lambda: http_req("GET", f"{ep_urls[0]}/status", timeout=2.0).json().get("mode") == "isolated",
                        timeout_s=5.0,
                        interval_s=0.1,
                        description=f"run {run_idx} endpoint isolated",
                    )
                    containment_time = round(time.monotonic() - t_c0, 4)

                    ver_r = http_req("POST", f"{eng_url}/sim/verify/{victim_id}", timeout=5.0)
                    ver_json = ver_r.json() if ver_r.status_code == 200 else {}
                    verify_ok = bool(ver_json.get("verified"))

                    # Wait for remaining 2 hops & generator completion
                    def _done() -> dict[str, Any] | None:
                        st = http_req("GET", f"{atk_url}/api/state", timeout=3.0).json()
                        if not st.get("running") and st.get("campaign"):
                            return st
                        return None

                    wait_until(_done, timeout_s=40.0, interval_s=0.15, description=f"run {run_idx} campaign completion")

                    # Read small-n live evaluator summary for real forecast lead time
                    ev_sum = http_req("GET", f"{eng_url}/sim/eval/summary", timeout=3.0).json()
                    lead_mean = ev_sum.get("mean_lead_time_s")
                    evaluated_hops = int(ev_sum.get("evaluated_hops", 0) or 0)
                    hit3 = ev_sum.get("hit_at_3_rate")

                    row.update({
                        "ok": verify_ok and evaluated_hops >= 1,
                        "detection_latency_s": det_lat,
                        "forecast_lead_time_s": round(float(lead_mean), 4) if lead_mean is not None else None,
                        "containment_time_s": containment_time,
                        "verify_ok": verify_ok,
                        "evaluated_hops": evaluated_hops,
                        "hit_at_3": hit3,
                        "error": "" if (verify_ok and evaluated_hops >= 1) else f"verify_ok={verify_ok}, evaluated_hops={evaluated_hops}",
                    })
                except Exception as exc:  # noqa: BLE001
                    row["ok"] = False
                    row["error"] = f"{exc.__class__.__name__}: {exc}"
                    try:
                        http_req("POST", f"{atk_url}/api/stop", timeout=3.0)
                    except Exception:
                        pass
                rows.append(row)
                print(json.dumps(row), flush=True)
        finally:
            atk.stop()
            ep3.stop()
            ep2.stop()
            ep1.stop()
            eng.stop()

    csv_path = LOGS_S11 / "rehearsal_10runs.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=["run", "seed", "ok", "detection_latency_s", "forecast_lead_time_s", "containment_time_s", "verify_ok", "evaluated_hops", "hit_at_3", "error"],
        )
        w.writeheader()
        for r in rows:
            w.writerow(r)

    passed_runs = [r for r in rows if r["ok"]]
    failed_runs = [r for r in rows if not r["ok"]]
    det_vals = [float(r["detection_latency_s"]) for r in rows if r["detection_latency_s"] is not None]
    lead_vals = [float(r["forecast_lead_time_s"]) for r in rows if r["forecast_lead_time_s"] is not None]
    con_vals = [float(r["containment_time_s"]) for r in rows if r["containment_time_s"] is not None]

    def _stats(vals: list[float]) -> dict[str, Any]:
        if not vals:
            return {"n": 0, "min": None, "median": None, "max": None}
        return {
            "n": len(vals),
            "min": round(min(vals), 4),
            "median": round(statistics.median(vals), 4),
            "max": round(max(vals), 4),
        }

    summary = {
        "total_runs": num_runs,
        "passed": len(passed_runs),
        "failed": len(failed_runs),
        "csv_path": str(csv_path),
        "detection_latency_s": _stats(det_vals),
        "forecast_lead_time_s": _stats(lead_vals),
        "containment_time_s": _stats(con_vals),
        "failures": [{"run": r["run"], "error": r["error"]} for r in failed_runs],
    }
    (LOGS_S11 / "rehearsal_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    return summary


if __name__ == "__main__":
    summary = run_rehearsals(10)
    if summary["failed"] > 0:
        sys.exit(1)
    print("S11_REHEARSAL_10_OK")
