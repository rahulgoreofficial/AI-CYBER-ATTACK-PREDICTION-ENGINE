"""
Master experiment runner for Stage S4:
  - Runs 5-seed multi-model evaluation across chronological, unseen_topologies, and unseen_policies splits
  - Computes ablations (topology_only, behaviour_only, both, without_lateral)
  - Computes telemetry dropout/noise robustness curves & topology-size / temperature sensitivity
  - Logs environment, config, seeds, paired significance comparisons & honest baseline flags
  - Saves CSV tables + JSON summary under research/outputs/ and exports best model to models/forecaster_v1/

Usage:
    venv/Scripts/python.exe -m research.run_experiments --dataset data/campaigns_v1 --out research/outputs --export-dir models/forecaster_v1
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from research.forecast.dataset import build_dataset_from_raw, load_raw_campaign_bundle, split_steps  # noqa: E402
from research.forecast.evaluation import (  # noqa: E402
    evaluate_model_predictions,
    run_feature_and_lateral_ablations,
    run_robustness_sweep,
    run_single_split_multiseed,
    run_temperature_sensitivity,
)
from research.forecast.features import CANONICAL_FEATURES, FEATURE_SCHEMA_VERSION, load_feature_schema  # noqa: E402
from research.forecast.models import export_forecaster_v1  # noqa: E402

DEFAULT_SEEDS: list[int] = [101, 202, 303, 404, 505]


def _collect_environment() -> dict[str, Any]:
    versions: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    for mod_name in ("numpy", "pandas", "scipy", "sklearn", "xgboost", "torch", "matplotlib"):
        try:
            mod = __import__(mod_name)
            versions[mod_name] = getattr(mod, "__version__", "unknown")
        except Exception:
            versions[mod_name] = None
    try:
        import torch

        versions["cuda_available"] = bool(torch.cuda.is_available())
    except Exception:
        versions["cuda_available"] = False
    try:
        git_rev = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(PROJECT_ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        versions["git_commit"] = git_rev
    except Exception:
        versions["git_commit"] = "unknown"
    return versions


def _strip_internal_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_internal_fields(v) for k, v in obj.items() if not str(k).startswith("_") and k != "best_xgb_artifact"}
    if isinstance(obj, list):
        return [_strip_internal_fields(x) for x in obj]
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return obj


def _write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for r in rows:
            w.writerow(r)


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberShield AI — Stage S4 Experiments & Export")
    parser.add_argument("--dataset", type=str, default="data/campaigns_v1", help="Campaign dataset directory")
    parser.add_argument("--out", type=str, default="research/outputs", help="Outputs directory")
    parser.add_argument("--export-dir", type=str, default="models/forecaster_v1", help="Best model export dir")
    parser.add_argument("--max-campaigns", type=int, default=None, help="Optional cap for smoke testing")
    args = parser.parse_args()

    t0 = time.monotonic()
    ds_dir = Path(args.dataset)
    if not ds_dir.is_absolute():
        ds_dir = PROJECT_ROOT / ds_dir
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = PROJECT_ROOT / out_dir
    export_dir = Path(args.export_dir)
    if not export_dir.is_absolute():
        export_dir = PROJECT_ROOT / export_dir

    tables_dir = out_dir / "tables"
    tables_dir.mkdir(parents=True, exist_ok=True)

    schema_info = load_feature_schema()
    print("[S4] Loading raw campaign bundle...", flush=True)
    raw_bundle = load_raw_campaign_bundle(ds_dir, max_campaigns=args.max_campaigns)
    dataset = build_dataset_from_raw(raw_bundle, feature_mode="both")
    print(f"[S4] Extracted {len(dataset['steps'])} causal steps in {time.monotonic() - t0:.1f}s", flush=True)
    ceilings = dataset["ceilings"]
    meta = dataset["metadata"]

    seeds = list(DEFAULT_SEEDS)

    # 1. Primary multi-seed evaluation on chronological split
    tr_ch, va_ch, te_ch = split_steps(dataset, "chronological")
    print(f"[S4] Running chronological 5-seed evaluation (tr={len(tr_ch)}, va={len(va_ch)}, te={len(te_ch)})...", flush=True)
    res_chrono = run_single_split_multiseed(tr_ch, va_ch, te_ch, ceilings, seeds)

    # 2. Generalization splits: unseen_topologies & unseen_policies
    tr_ut, va_ut, te_ut = split_steps(dataset, "unseen_topologies")
    print(f"[S4] Running unseen_topologies (tr={len(tr_ut)}, va={len(va_ut)}, te={len(te_ut)})...", flush=True)
    res_unseen_topo = run_single_split_multiseed(tr_ut, va_ut, te_ut, ceilings, seeds[:3] if args.max_campaigns else seeds)

    tr_up, va_up, te_up = split_steps(dataset, "unseen_policies")
    print(f"[S4] Running unseen_policies (tr={len(tr_up)}, va={len(va_up)}, te={len(te_up)})...", flush=True)
    res_unseen_pol = run_single_split_multiseed(tr_up, va_up, te_up, ceilings, seeds[:3] if args.max_campaigns else seeds)

    # 3. Feature & lateral-record ablations (XGBoost ranker)
    print("[S4] Running ablations (topology_only / behaviour_only / without_lateral / both)...", flush=True)
    ablations = run_feature_and_lateral_ablations(raw_bundle, seed=seeds[0])

    # 4. Telemetry dropout & noise robustness curve (evaluated using best XGBoost model)
    print("[S4] Running robustness and temperature sensitivity sweeps...", flush=True)
    best_xgb = res_chrono["best_xgb_artifact"]
    robustness = run_robustness_sweep(raw_bundle, best_xgb, seed=seeds[0])

    # 5. Temperature sensitivity sweep
    temp_sens = run_temperature_sensitivity(best_xgb, seed=4242, num_campaigns_per_temp=160 if args.max_campaigns else 240)

    # Identify overall winning learned model on chronological validation-tuned test comparison
    learned = res_chrono["learned_models"]
    best_model_name = max(learned.keys(), key=lambda m: learned[m]["mrr"]["mean"])
    # Export XGBoost ranker bundle cleanly to models/forecaster_v1/
    # (XGBoostRankerForecaster preserves exact shared 22-dim Schema parity for SimBridge!)
    export_forecaster_v1(
        export_dir,
        best_xgb,
        training_data_hash=str(meta.get("config_hash", "unknown")),
        model_label="xgboost_ranker" if best_model_name == "xgboost_ranker" else f"xgboost_ranker (ensemble leader: {best_model_name})",
        seed=int(res_chrono["best_xgb_seed"]),
        val_metrics=_strip_internal_fields(res_chrono["best_xgb_val_metrics"]),
        test_metrics=_strip_internal_fields(res_chrono["best_xgb_test_metrics"]),
    )

    # Save main comparison table CSV
    comp_rows: list[list[Any]] = []
    for kind, src_dict in (("baseline", res_chrono["baselines"]), ("learned", res_chrono["learned_models"])):
        for name, d in src_dict.items():
            comp_rows.append([
                kind,
                name,
                d["n_steps"],
                d["top1"]["mean"],
                d["top1"]["ci95_low"],
                d["top1"]["ci95_high"],
                d["top3"]["mean"],
                d["top3"]["ci95_low"],
                d["top3"]["ci95_high"],
                d["mrr"]["mean"],
                d["ndcg3"]["mean"],
                d["horizon_top1"]["mean"],
                d["horizon_top3"]["mean"],
                d["brier_multiclass"]["mean"],
                d["brier_top1"]["mean"],
                d["ece"],
                d["lead_time_s"]["mean"],
            ])
    _write_csv(
        tables_dir / "main_comparison.csv",
        [
            "kind", "model", "n_steps",
            "top1_mean", "top1_ci_lo", "top1_ci_hi",
            "top3_mean", "top3_ci_lo", "top3_ci_hi",
            "mrr", "ndcg3", "horizon_top1", "horizon_top3",
            "brier_multiclass", "brier_top1", "ece", "lead_time_s",
        ],
        comp_rows,
    )

    # Save policy-stratified table CSV for best learned model & XGBoost
    pol_rows: list[list[Any]] = []
    for m_label in ("xgboost_ranker", "gnn_scorer", "gru_scorer", "ensemble"):
        for pol, pd_info in res_chrono["learned_models"][m_label]["by_policy"].items():
            pol_rows.append([
                m_label,
                pol,
                pd_info["n_steps"],
                pd_info["top1"]["mean"],
                pd_info["top1"]["ci95_low"],
                pd_info["top1"]["ci95_high"],
                pd_info["top3"]["mean"],
                pd_info["mrr"]["mean"],
                pd_info["bayes_ceiling_1hop_top1"],
                pd_info["analytical_1hop_chance_top1"],
                pd_info["pool_uniform_chance_top1"],
            ])
    _write_csv(
        tables_dir / "policy_stratified.csv",
        [
            "model", "policy", "n_steps", "top1_mean", "top1_ci_lo", "top1_ci_hi",
            "top3_mean", "mrr", "bayes_1hop_ceiling_top1", "chance_1hop_top1", "pool_chance_top1",
        ],
        pol_rows,
    )

    # Save split generalization & ablations tables
    split_rows: list[list[Any]] = []
    for sp_name, sp_res in (
        ("chronological", res_chrono),
        ("unseen_topologies", res_unseen_topo),
        ("unseen_policies", res_unseen_pol),
    ):
        bb = sp_res["best_baseline_name"]
        split_rows.append([sp_name, "best_baseline:" + bb, sp_res["baselines"][bb]["top1"]["mean"], sp_res["baselines"][bb]["top3"]["mean"], sp_res["baselines"][bb]["mrr"]["mean"]])
        for m_name, d in sp_res["learned_models"].items():
            split_rows.append([sp_name, m_name, d["top1"]["mean"], d["top3"]["mean"], d["mrr"]["mean"]])
    _write_csv(tables_dir / "split_generalization.csv", ["split", "model", "top1_mean", "top3_mean", "mrr"], split_rows)

    ab_rows = [
        [k, v["feature_mode"], v["include_internal_lateral"], v["top1"]["mean"], v["top3"]["mean"], v["mrr"]["mean"], v["ndcg3"]["mean"], v["ece"]]
        for k, v in ablations.items()
    ]
    _write_csv(tables_dir / "ablations.csv", ["ablation", "feature_mode", "with_lateral", "top1", "top3", "mrr", "ndcg3", "ece"], ab_rows)

    rob_rows = [
        [k, v["drop_event_prob"], v["noise_events_ratio"], v["top1"]["mean"], v["top3"]["mean"], v["mrr"]["mean"]]
        for k, v in robustness.items()
    ]
    _write_csv(tables_dir / "robustness.csv", ["condition", "drop_prob", "noise_ratio", "top1", "top3", "mrr"], rob_rows)

    elapsed_s = round(time.monotonic() - t0, 2)
    full_summary = _strip_internal_fields({
        "provenance": "lab_generated",
        "elapsed_s": elapsed_s,
        "environment": _collect_environment(),
        "schema_version": FEATURE_SCHEMA_VERSION,
        "schema_hash": schema_info.get("schema_hash"),
        "features": list(CANONICAL_FEATURES),
        "dataset_metadata": meta,
        "seeds": seeds,
        "ceilings_summary": ceilings.get("overall"),
        "predictable_ceilings": ceilings.get("predictable_policies_combined"),
        "best_overall_learned_model": best_model_name,
        "splits": {
            "chronological": res_chrono,
            "unseen_topologies": res_unseen_topo,
            "unseen_policies": res_unseen_pol,
        },
        "ablations": ablations,
        "robustness": robustness,
        "temperature_sensitivity": temp_sens,
    })

    (out_dir / "results_summary.json").write_text(json.dumps(full_summary, indent=2), encoding="utf-8")
    print(json.dumps({
        "status": "ok",
        "elapsed_s": elapsed_s,
        "best_overall_learned_model": best_model_name,
        "best_baseline": res_chrono["best_baseline_name"],
        "honesty_flags": res_chrono["honesty_flags"],
        "results_path": str(out_dir / "results_summary.json"),
        "export_dir": str(export_dir),
    }, indent=2))


if __name__ == "__main__":
    main()
