"""
Bayes-optimal Top-k predictability ceilings and random-chance baselines with 95% CIs.
"""

from __future__ import annotations

from collections import defaultdict
import math
from typing import Any


def _wilson_or_normal_summary(hits: list[int]) -> dict[str, Any]:
    n = len(hits)
    if n == 0:
        return {"n": 0, "mean": None, "ci95_low": None, "ci95_high": None}
    mean = sum(hits) / n
    se = math.sqrt(max(0.0, mean * (1.0 - mean)) / n)
    lo = max(0.0, mean - 1.96 * se)
    hi = min(1.0, mean + 1.96 * se)
    return {
        "n": n,
        "mean": round(mean, 5),
        "ci95_low": round(lo, 5),
        "ci95_high": round(hi, 5),
    }


def _mean_scalar(vals: list[float]) -> float | None:
    if not vals:
        return None
    return round(sum(vals) / len(vals), 5)


def compute_ceilings_summary(
    ground_truth_records: list[dict[str, Any]],
    splits: dict[str, dict[str, list[str]]],
) -> dict[str, Any]:
    """Compute overall, per-policy, and per-split Bayes ceilings vs. random chance."""
    by_campaign: dict[str, dict[str, Any]] = {gt["campaign_id"]: gt for gt in ground_truth_records}

    def _agg_subset(records: list[dict[str, Any]]) -> dict[str, Any]:
        top1_hits: list[int] = []
        top3_hits: list[int] = []
        chance1_vals: list[float] = []
        chance3_vals: list[float] = []
        for rec in records:
            for tr in rec.get("transitions", []):
                top1_hits.append(int(tr["bayes_top1_hit"]))
                top3_hits.append(int(tr["bayes_top3_hit"]))
                chance1_vals.append(float(tr["chance_top1"]))
                chance3_vals.append(float(tr["chance_top3"]))
        return {
            "num_campaigns": len(records),
            "num_transitions": len(top1_hits),
            "bayes_optimal_top1": _wilson_or_normal_summary(top1_hits),
            "bayes_optimal_top3": _wilson_or_normal_summary(top3_hits),
            "analytical_chance_top1": _mean_scalar(chance1_vals),
            "analytical_chance_top3": _mean_scalar(chance3_vals),
        }

    by_policy_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for gt in ground_truth_records:
        by_policy_groups[gt["policy_family"]].append(gt)

    by_policy = {pol: _agg_subset(recs) for pol, recs in sorted(by_policy_groups.items())}
    predictable_only = [gt for gt in ground_truth_records if gt["policy_family"] != "uniform_random"]

    by_split: dict[str, dict[str, Any]] = {}
    for split_scheme, mapping in splits.items():
        scheme_out: dict[str, Any] = {}
        for part, cids in mapping.items():
            recs = [by_campaign[cid] for cid in cids if cid in by_campaign]
            scheme_out[part] = _agg_subset(recs)
        by_split[split_scheme] = scheme_out

    return {
        "provenance": "lab_generated",
        "overall": _agg_subset(ground_truth_records),
        "predictable_policies_combined": _agg_subset(predictable_only),
        "by_policy": by_policy,
        "by_split": by_split,
    }
