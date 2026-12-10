"""
CyberShield AI — Single-Command Research Reproducibility Orchestrator (`make reproduce`)
======================================================================================
Rebuilds dataset -> trains/evaluates forecasters -> evaluates streaming detectors ->
exports PNG+PDF figures & CSV+LaTeX tables cleanly.

Full run (5,000 campaigns, ~9-10 min):
    venv/Scripts/python.exe research/reproduce.py

Quick verification run (writes into an isolated `--work-dir` or smoke test):
    venv/Scripts/python.exe research/reproduce.py --quick --work-dir research/outputs/_quick_smoke
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _run_step(cmd: list[str], label: str) -> float:
    t0 = time.monotonic()
    print(f"[reproduce] Running {label}: {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(PROJECT_ROOT), stdin=subprocess.DEVNULL, check=True)
    dt = round(time.monotonic() - t0, 2)
    print(f"[reproduce] Completed {label} in {dt}s (rc={res.returncode})", flush=True)
    return dt


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberShield AI — Reproducible Research Pipeline")
    parser.add_argument("--seed", type=int, default=20260410)
    parser.add_argument("--num-campaigns", type=int, default=5000)
    parser.add_argument("--quick", action="store_true", help="Fast end-to-end smoke check (120 campaigns in isolated output folder)")
    parser.add_argument("--work-dir", type=str, default=None, help="Optional isolated root directory for smoke artifacts")
    parser.add_argument("--skip-heavy", action="store_true", help="Regenerate figures & LaTeX tables from existing results_summary.json only")
    args = parser.parse_args()

    py = sys.executable
    timings: dict[str, float] = {}

    if args.skip_heavy:
        timings["figures"] = _run_step(
            [py, "-m", "research.make_figures", "--in", "research/outputs/results_summary.json", "--out", "research/outputs/figures"],
            "figures (PNG + PDF)",
        )
        timings["latex"] = _run_step([py, "-m", "research.export_latex_tables"], "LaTeX tables")
        print(json.dumps({"status": "ok", "mode": "skip_heavy", "timings_s": timings}, indent=2))
        return

    if args.quick:
        base_out = Path(args.work_dir or "research/outputs/_quick_smoke")
        if not base_out.is_absolute():
            base_out = PROJECT_ROOT / base_out
        ds_dir = base_out / "dataset"
        res_dir = base_out / "outputs"
        model_dir = base_out / "model"
        n_camp = min(args.num_campaigns, 120)
    else:
        ds_dir = PROJECT_ROOT / "data" / "campaigns_v1"
        res_dir = PROJECT_ROOT / "research" / "outputs"
        model_dir = PROJECT_ROOT / "models" / "forecaster_v1"
        n_camp = args.num_campaigns

    det_dir = (base_out / "detector_model") if args.quick else (PROJECT_ROOT / "models" / "detector_v1")

    timings["generate_dataset"] = _run_step(
        [py, "-m", "research.campaign_sim.generate", "--seed", str(args.seed), "--num-campaigns", str(n_camp), "--out", str(ds_dir)],
        f"generate dataset ({n_camp} campaigns)",
    )
    timings["forecast_experiments"] = _run_step(
        [py, "-m", "research.run_experiments", "--dataset", str(ds_dir), "--out", str(res_dir), "--export-dir", str(model_dir)],
        "forecast training & multi-seed evaluation",
    )
    if not args.quick:
        timings["detector_eval"] = _run_step(
            [py, "-m", "research.eval_detector"],
            "streaming detector evaluation",
        )
    timings["figures"] = _run_step(
        [py, "-m", "research.make_figures", "--in", str(res_dir / "results_summary.json"), "--out", str(res_dir / "figures")],
        "figures (PNG + PDF)",
    )
    if not args.quick:
        timings["latex"] = _run_step([py, "-m", "research.export_latex_tables"], "LaTeX tables")

    manifest_path = res_dir / "reproduce_manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "seed": args.seed,
        "num_campaigns": n_camp,
        "quick_mode": bool(args.quick),
        "timings_s": timings,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"status": "ok", **manifest}, indent=2))


if __name__ == "__main__":
    main()
