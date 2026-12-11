"""
Regenerate all publication-quality Stage S4 figures from research/outputs/results_summary.json.

Usage:
    venv/Scripts/python.exe -m research.make_figures --in research/outputs/results_summary.json --out research/outputs/figures
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _style_ax(ax: Any) -> None:
    ax.set_facecolor("#121222")
    ax.grid(True, linestyle="--", alpha=0.25, color="#8a8aa8")
    ax.tick_params(colors="#d8d8ec", labelsize=9)
    for spine in ax.spines.values():
        spine.set_color("#2e2e4a")


def make_all_figures(summary_path: Path, fig_dir: Path) -> list[str]:
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    fig_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        "figure.facecolor": "#0b0b14",
        "text.color": "#ededfa",
        "axes.labelcolor": "#d8d8ec",
        "axes.titlecolor": "#ffffff",
        "font.size": 10,
    })

    chrono = summary["splits"]["chronological"]
    baselines = chrono["baselines"]
    learned = chrono["learned_models"]
    bayes_top1 = float(summary["ceilings_summary"]["bayes_optimal_top1"]["mean"])
    generated: list[str] = []

    # ── Figure 1: Model vs Baselines Comparison with 95% CIs ─────────────────
    fig, ax = plt.subplots(figsize=(11, 5.4), dpi=150)
    _style_ax(ax)
    order_names = [
        ("uniform_random", baselines["uniform_random"], "#6a6a8a"),
        ("degree", baselines["degree"], "#6a6a8a"),
        ("criticality_only", baselines["criticality_only"], "#6a6a8a"),
        ("vulnerability_only", baselines["vulnerability_only"], "#6a6a8a"),
        ("existing_risk_engine", baselines["existing_risk_engine"], "#6c8cff"),
        ("shortest_path_proximity", baselines["shortest_path_proximity"], "#6c8cff"),
        ("empirical_markov", baselines["empirical_markov"], "#ffb020"),
        ("gru_scorer", learned["gru_scorer"], "#9b5cff"),
        ("gnn_scorer", learned["gnn_scorer"], "#9b5cff"),
        ("xgboost_ranker", learned["xgboost_ranker"], "#2ecc71"),
        ("ensemble", learned["ensemble"], "#ff6b9d"),
    ]
    labels = [x[0].replace("_", "\n") for x in order_names]
    x = np.arange(len(labels))
    top1_m = np.array([x[1]["top1"]["mean"] for x in order_names])
    top1_err_lo = top1_m - np.array([x[1]["top1"]["ci95_low"] for x in order_names])
    top1_err_hi = np.array([x[1]["top1"]["ci95_high"] for x in order_names]) - top1_m
    top3_m = np.array([x[1]["top3"]["mean"] for x in order_names])
    colors = [x[2] for x in order_names]

    w = 0.38
    ax.bar(x - w / 2, top1_m, width=w, color=colors, label="Top-1 Accuracy (95% CI)", yerr=[top1_err_lo, top1_err_hi], capsize=3, error_kw={"ecolor": "#ffffff", "lw": 1})
    ax.bar(x + w / 2, top3_m, width=w, color=colors, alpha=0.42, edgecolor=colors, linewidth=1.1, label="Top-3 Accuracy")
    ax.axhline(bayes_top1, color="#2ecc71", linestyle=":", linewidth=1.6, label=f"Overall Bayes-Optimal 1-Hop Ceiling ({bayes_top1:.3f})")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("Accuracy")
    ax.set_title("CyberShield AI — Next-Target Forecast Comparison (Chronological Test Split, 5 Seeds)")
    ax.legend(loc="upper left", facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)
    fig.tight_layout()
    p1 = fig_dir / "fig1_model_comparison_ci.png"
    fig.savefig(p1)
    fig.savefig(fig_dir / "fig1_model_comparison_ci.pdf")
    plt.close(fig)
    generated.append(str(p1))

    # ── Figure 2: Policy-Stratified Top-1 vs Bayes Ceiling & Chance ──────────
    best_m = summary["best_overall_learned_model"]
    pol_data = learned[best_m]["by_policy"]
    pols = ["crit_seeking", "proximity_first", "vuln_greedy", "mixture", "uniform_random"]
    pols = [p for p in pols if p in pol_data]

    fig, ax = plt.subplots(figsize=(9.5, 4.8), dpi=150)
    _style_ax(ax)
    xp = np.arange(len(pols))
    m_t1 = np.array([pol_data[p]["top1"]["mean"] for p in pols])
    c_bayes = np.array([pol_data[p]["bayes_ceiling_1hop_top1"] or 0.0 for p in pols])
    c_chance = np.array([pol_data[p]["analytical_1hop_chance_top1"] or 0.0 for p in pols])

    ax.bar(xp - 0.24, c_chance, width=0.22, color="#6a6a8a", label="1-Hop Random Chance")
    ax.bar(xp, m_t1, width=0.24, color="#9b5cff", label=f"Learned ({best_m}) Top-1")
    ax.bar(xp + 0.24, c_bayes, width=0.22, color="#2ecc71", label="Bayes-Optimal Theoretical Ceiling")
    ax.set_xticks(xp)
    ax.set_xticklabels([p.replace("_", "\n") for p in pols], fontsize=9)
    ax.set_ylim(0, 0.85)
    ax.set_ylabel("Top-1 Accuracy")
    ax.set_title("Predictability by Policy Family vs. Theoretical Bayes Ceiling & Random Control")
    ax.legend(facecolor="#141428", edgecolor="#2e2e4a", fontsize=8.5)
    fig.tight_layout()
    p2 = fig_dir / "fig2_policy_stratified_vs_ceiling.png"
    fig.savefig(p2)
    fig.savefig(fig_dir / "fig2_policy_stratified_vs_ceiling.pdf")
    plt.close(fig)
    generated.append(str(p2))

    # ── Figure 3: Reliability Diagram & Calibration Comparison ───────────────
    fig, ax = plt.subplots(figsize=(6.8, 5.2), dpi=150)
    _style_ax(ax)
    ax.plot([0, 1], [0, 1], "--", color="#8a8aa8", linewidth=1.2, label="Perfect calibration")
    for m_name, col in (("xgboost_ranker", "#2ecc71"), ("gnn_scorer", "#9b5cff"), ("gru_scorer", "#ffb020"), ("ensemble", "#ff6b9d")):
        bins = [b for b in learned[m_name]["calibration_bins"] if b["count"] > 0]
        if bins:
            confs = [b["mean_conf"] for b in bins]
            accs = [b["mean_acc"] for b in bins]
            ax.plot(confs, accs, marker="o", linewidth=1.8, color=col, label=f"{m_name} (ECE={learned[m_name]['ece']:.3f}, Brier={learned[m_name]['brier_top1']['mean']:.3f})")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.set_xlabel("Mean Predicted Top-1 Confidence")
    ax.set_ylabel("Empirical Top-1 Accuracy")
    ax.set_title("Reliability Diagram (Temperature-Scaled Validation Calibration)")
    ax.legend(loc="upper left", facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)
    fig.tight_layout()
    p3 = fig_dir / "fig3_calibration_reliability.png"
    fig.savefig(p3)
    fig.savefig(fig_dir / "fig3_calibration_reliability.pdf")
    plt.close(fig)
    generated.append(str(p3))

    # ── Figure 4: Ablations & Telemetry Robustness ───────────────────────────
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=150)
    _style_ax(ax1)
    _style_ax(ax2)

    abl = summary["ablations"]
    ab_keys = [k for k in ("behaviour_only", "topology_only", "without_lateral", "both") if k in abl]
    xa = np.arange(len(ab_keys))
    ax1.bar(xa - 0.18, [abl[k]["top1"]["mean"] for k in ab_keys], width=0.35, color="#9b5cff", label="Top-1")
    ax1.bar(xa + 0.18, [abl[k]["mrr"]["mean"] for k in ab_keys], width=0.35, color="#2ecc71", label="MRR")
    ax1.set_xticks(xa)
    ax1.set_xticklabels([k.replace("_", "\n") for k in ab_keys], fontsize=8.5)
    ax1.set_ylim(0, 0.85)
    ax1.set_title("Feature & Lateral-Telemetry Ablations")
    ax1.set_ylabel("Score")
    ax1.legend(facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)

    rob = summary["robustness"]
    r_keys = list(rob.keys())
    xr = np.arange(len(r_keys))
    ax2.plot(xr, [rob[k]["top1"]["mean"] for k in r_keys], marker="o", color="#ff4d5a", linewidth=2, label="Top-1 Accuracy")
    ax2.plot(xr, [rob[k]["top3"]["mean"] for k in r_keys], marker="s", color="#6c8cff", linewidth=2, label="Top-3 Accuracy")
    ax2.set_xticks(xr)
    ax2.set_xticklabels([k.replace("_", "\n") for k in r_keys], fontsize=7.5)
    ax2.set_ylim(0, 1.0)
    ax2.set_title("Robustness Under Telemetry Dropouts & Noise")
    ax2.set_ylabel("Accuracy")
    ax2.legend(facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)
    fig.tight_layout()
    p4 = fig_dir / "fig4_ablations_and_robustness.png"
    fig.savefig(p4)
    fig.savefig(fig_dir / "fig4_ablations_and_robustness.pdf")
    plt.close(fig)
    generated.append(str(p4))

    # ── Figure 5: Sensitivity to Topology Size & Policy Temperature ──────────
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=150)
    _style_ax(ax1)
    _style_ax(ax2)

    size_map = learned["xgboost_ranker"]["by_topo_size"]
    sz_keys = [k for k in ("small_8_20", "medium_21_40", "large_41_60") if k in size_map]
    xs = np.arange(len(sz_keys))
    ax1.bar(xs - 0.18, [size_map[k]["top1"]["mean"] for k in sz_keys], width=0.35, color="#2ecc71", label="XGBoost Top-1")
    ax1.bar(xs + 0.18, [learned["gnn_scorer"]["by_topo_size"][k]["top1"]["mean"] for k in sz_keys], width=0.35, color="#9b5cff", label="GraphSAGE Top-1")
    ax1.set_xticks(xs)
    ax1.set_xticklabels([k.replace("_", "\n") for k in sz_keys], fontsize=8.5)
    ax1.set_ylim(0, 0.75)
    ax1.set_title("Sensitivity to Graph Size (8–60 Nodes)")
    ax1.set_ylabel("Top-1 Accuracy")
    ax1.legend(facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)

    tsens = summary["temperature_sensitivity"]
    taus = sorted(tsens.keys(), key=float)
    t_vals = [float(t) for t in taus]
    ax2.plot(t_vals, [tsens[t]["bayes_ceiling_top1"]["mean"] for t in taus], "--", marker="^", color="#2ecc71", label="Bayes Ceiling Top-1")
    ax2.plot(t_vals, [tsens[t]["xgboost_top1"]["mean"] for t in taus], marker="o", color="#9b5cff", label="XGBoost Ranker Top-1")
    ax2.plot(t_vals, [tsens[t]["shortest_path_top1"]["mean"] for t in taus], marker="x", color="#ffb020", label="Shortest-Path Baseline Top-1")
    ax2.set_title("Sensitivity to Policy Softmax Temperature (tau)")
    ax2.set_xlabel("Temperature tau (higher = closer to random walk)")
    ax2.set_ylabel("Top-1 Accuracy")
    ax2.set_ylim(0.15, 0.90)
    ax2.legend(facecolor="#141428", edgecolor="#2e2e4a", fontsize=8)
    fig.tight_layout()
    p5 = fig_dir / "fig5_sensitivity_size_and_temp.png"
    fig.savefig(p5)
    fig.savefig(fig_dir / "fig5_sensitivity_size_and_temp.pdf")
    plt.close(fig)
    generated.append(str(p5))

    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberShield AI — Generate Stage S4 Figures")
    parser.add_argument("--in", dest="in_path", type=str, default="research/outputs/results_summary.json")
    parser.add_argument("--out", dest="out_dir", type=str, default="research/outputs/figures")
    args = parser.parse_args()
    in_p = Path(args.in_path)
    if not in_p.is_absolute():
        in_p = PROJECT_ROOT / in_p
    out_p = Path(args.out_dir)
    if not out_p.is_absolute():
        out_p = PROJECT_ROOT / out_p
    paths = make_all_figures(in_p, out_p)
    print(json.dumps({"figures": paths}, indent=2))


if __name__ == "__main__":
    main()
