"""
Evaluation metrics, calibration curves (Brier / ECE), and bootstrap confidence intervals
for Stage S4 next-target probability distributions over candidate nodes.
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np


def normalize_probs(logits_or_scores: np.ndarray, *, temperature: float = 1.0) -> np.ndarray:
    """Numerically stable softmax turning arbitrary candidate scores into probabilities summing to 1."""
    arr = np.asarray(logits_or_scores, dtype=np.float64)
    if arr.size == 0:
        return arr
    t = max(1e-4, float(temperature))
    scaled = (arr - float(np.max(arr))) / t
    ex = np.exp(np.clip(scaled, -50.0, 50.0))
    denom = float(np.sum(ex))
    if denom <= 0.0 or not math.isfinite(denom):
        return np.full(arr.shape, 1.0 / arr.size, dtype=np.float64)
    return ex / denom


def ranked_indices(probs: np.ndarray) -> list[int]:
    """Return candidate indices sorted strictly descending by probability, tie-breaking deterministically by index."""
    vals = np.asarray(probs, dtype=np.float64)
    return sorted(range(vals.size), key=lambda i: (-round(float(vals[i]), 12), i))


def rank_of_target(probs: np.ndarray, true_idx: int) -> int:
    """1-based rank of true_idx in ranked_indices(probs)."""
    order = ranked_indices(probs)
    return order.index(int(true_idx)) + 1


def score_single_prediction(
    probs: np.ndarray,
    true_idx: int,
    *,
    horizon_indices: set[int] | None = None,
    lead_time_s: float = 0.0,
) -> dict[str, float]:
    """Compute exact per-step ranking, horizon, and calibration metrics."""
    p = np.asarray(probs, dtype=np.float64)
    p = np.clip(p, 0.0, 1.0)
    s = float(np.sum(p))
    if s > 0.0:
        p = p / s
    else:
        p = np.full(p.shape, 1.0 / max(1, p.size), dtype=np.float64)

    order = ranked_indices(p)
    r = order.index(int(true_idx)) + 1
    top1_idx = order[0]
    top1_conf = float(p[top1_idx])
    top1_hit = 1.0 if r == 1 else 0.0
    top3_hit = 1.0 if r <= 3 else 0.0
    mrr = 1.0 / float(r)
    ndcg3 = (1.0 / math.log2(r + 1.0)) if r <= 3 else 0.0

    # Horizon hit: did Top-1 / Top-3 hit ANY node inside future campaign hops?
    h_set = horizon_indices if horizon_indices is not None else {int(true_idx)}
    horizon_top1 = 1.0 if top1_idx in h_set else 0.0
    horizon_top3 = 1.0 if any(idx in h_set for idx in order[:3]) else 0.0

    # Multiclass Brier score sum_c (p_c - y_c)^2 in [0, 2], plus top-1 confidence binary Brier
    brier_mc = float(np.sum(p * p) - 2.0 * p[int(true_idx)] + 1.0)
    brier_top1 = float((top1_conf - top1_hit) ** 2)
    nll = float(-math.log(max(1e-12, float(p[int(true_idx)]))))

    return {
        "top1": top1_hit,
        "top3": top3_hit,
        "mrr": mrr,
        "ndcg3": ndcg3,
        "horizon_top1": horizon_top1,
        "horizon_top3": horizon_top3,
        "brier_multiclass": brier_mc,
        "brier_top1": brier_top1,
        "nll": nll,
        "top1_conf": top1_conf,
        "lead_time_s": float(lead_time_s),
    }


def expected_calibration_error(
    confidences: np.ndarray,
    correctness: np.ndarray,
    num_bins: int = 10,
) -> dict[str, Any]:
    """Compute Top-1 confidence ECE and reliability bin statistics."""
    confs = np.asarray(confidences, dtype=np.float64)
    corr = np.asarray(correctness, dtype=np.float64)
    n = confs.size
    if n == 0:
        return {"ece": 0.0, "bins": []}

    edges = np.linspace(0.0, 1.0, num_bins + 1)
    ece = 0.0
    bins_out: list[dict[str, Any]] = []
    for b in range(num_bins):
        lo, hi = float(edges[b]), float(edges[b + 1])
        if b == num_bins - 1:
            mask = (confs >= lo) & (confs <= hi)
        else:
            mask = (confs >= lo) & (confs < hi)
        cnt = int(np.sum(mask))
        if cnt == 0:
            bins_out.append({
                "bin_low": round(lo, 2),
                "bin_high": round(hi, 2),
                "count": 0,
                "mean_conf": None,
                "mean_acc": None,
            })
            continue
        mean_c = float(np.mean(confs[mask]))
        mean_a = float(np.mean(corr[mask]))
        ece += (cnt / float(n)) * abs(mean_a - mean_c)
        bins_out.append({
            "bin_low": round(lo, 2),
            "bin_high": round(hi, 2),
            "count": cnt,
            "mean_conf": round(mean_c, 5),
            "mean_acc": round(mean_a, 5),
        })
    return {"ece": round(ece, 5), "bins": bins_out}


def bootstrap_ci(
    values: np.ndarray,
    *,
    num_resamples: int = 1000,
    seed: int = 20260410,
) -> dict[str, float]:
    """Deterministic percentile 95% bootstrap confidence interval."""
    arr = np.asarray(values, dtype=np.float64)
    n = arr.size
    if n == 0:
        return {"mean": 0.0, "ci95_low": 0.0, "ci95_high": 0.0}
    mean = float(np.mean(arr))
    if n == 1:
        return {"mean": round(mean, 5), "ci95_low": round(mean, 5), "ci95_high": round(mean, 5)}

    rng = np.random.default_rng(seed)
    # Chunked vectorized bootstrap to keep memory tiny even on large arrays
    chunk = 250
    boots = np.empty(num_resamples, dtype=np.float64)
    for start in range(0, num_resamples, chunk):
        sz = min(chunk, num_resamples - start)
        idx = rng.integers(0, n, size=(sz, n))
        boots[start : start + sz] = np.mean(arr[idx], axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return {
        "mean": round(mean, 5),
        "ci95_low": round(float(lo), 5),
        "ci95_high": round(float(hi), 5),
    }


def paired_bootstrap_comparison(
    model_vals: np.ndarray,
    baseline_vals: np.ndarray,
    *,
    num_resamples: int = 1000,
    seed: int = 20260410,
) -> dict[str, float]:
    """Paired bootstrap delta (model - baseline), 95% CI, and two-sided empirical p-value."""
    a = np.asarray(model_vals, dtype=np.float64)
    b = np.asarray(baseline_vals, dtype=np.float64)
    diff = a - b
    n = diff.size
    if n == 0:
        return {"mean_diff": 0.0, "ci95_low": 0.0, "ci95_high": 0.0, "p_value": 1.0}
    mean_diff = float(np.mean(diff))
    rng = np.random.default_rng(seed)
    chunk = 250
    boots = np.empty(num_resamples, dtype=np.float64)
    for start in range(0, num_resamples, chunk):
        sz = min(chunk, num_resamples - start)
        idx = rng.integers(0, n, size=(sz, n))
        boots[start : start + sz] = np.mean(diff[idx], axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    # Empirical two-sided test around 0
    frac_pos = float(np.mean(boots >= 0.0))
    frac_neg = float(np.mean(boots <= 0.0))
    p_val = min(1.0, 2.0 * min(frac_pos, frac_neg))
    return {
        "mean_diff": round(mean_diff, 5),
        "ci95_low": round(float(lo), 5),
        "ci95_high": round(float(hi), 5),
        "p_value": round(p_val, 5),
    }


def aggregate_predictions(
    probs_list: list[np.ndarray],
    true_indices: list[int],
    *,
    horizon_sets: list[set[int]] | None = None,
    lead_times: list[float] | None = None,
    seed: int = 20260410,
    num_resamples: int = 600,
) -> tuple[dict[str, Any], dict[str, np.ndarray]]:
    """Aggregate per-step predictions into full metrics with 95% bootstrap CIs + ECE."""
    m_rows: list[dict[str, float]] = []
    for i, probs in enumerate(probs_list):
        h_set = horizon_sets[i] if horizon_sets is not None else None
        lt = lead_times[i] if lead_times is not None else 0.0
        m_rows.append(score_single_prediction(probs, true_indices[i], horizon_indices=h_set, lead_time_s=lt))

    arrays: dict[str, np.ndarray] = {}
    keys = [
        "top1",
        "top3",
        "mrr",
        "ndcg3",
        "horizon_top1",
        "horizon_top3",
        "brier_multiclass",
        "brier_top1",
        "nll",
        "top1_conf",
        "lead_time_s",
    ]
    for k in keys:
        arrays[k] = np.array([r[k] for r in m_rows], dtype=np.float64)

    summary: dict[str, Any] = {"n_steps": len(m_rows)}
    for k in ("top1", "top3", "mrr", "ndcg3", "horizon_top1", "horizon_top3", "brier_multiclass", "brier_top1", "nll", "lead_time_s"):
        summary[k] = bootstrap_ci(arrays[k], num_resamples=num_resamples, seed=seed)

    ece_doc = expected_calibration_error(arrays["top1_conf"], arrays["top1"])
    summary["ece"] = ece_doc["ece"]
    summary["calibration_bins"] = ece_doc["bins"]
    return summary, arrays
