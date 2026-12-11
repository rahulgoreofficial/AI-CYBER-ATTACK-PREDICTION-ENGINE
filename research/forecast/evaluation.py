"""
Multi-seed evaluation, ablations, robustness perturbations, sensitivity sweeps,
paired bootstrap significance tests, and honesty checks for Stage S4.
"""

from __future__ import annotations

import copy
import random
from typing import Any

import numpy as np

from research.campaign_sim.config import CampaignSimConfig
from research.campaign_sim.dynamics import simulate_campaign
from research.campaign_sim.policies import POLICY_PARAMS
from research.campaign_sim.topologies import generate_topology_suite
from research.forecast.baselines import (
    BASELINE_NAMES,
    EmpiricalMarkovBaseline,
    predict_baseline_step,
)
from research.forecast.dataset import (
    DecisionStep,
    _encode_event_stream,
    build_dataset_from_raw,
    split_steps,
)
from research.forecast.features import build_topology_cache, extract_candidate_features
from research.forecast.metrics import (
    aggregate_predictions,
    bootstrap_ci,
    paired_bootstrap_comparison,
    score_single_prediction,
)
from research.forecast.models import (
    EnsembleForecaster,
    GRUStreamForecaster,
    GraphSAGEForecaster,
    XGBoostRankerForecaster,
)


def evaluate_model_predictions(
    probs_list: list[np.ndarray],
    steps: list[DecisionStep],
    *,
    seed: int = 20260410,
) -> tuple[dict[str, Any], dict[str, np.ndarray]]:
    true_idx = [s.y_idx for s in steps]
    horizons = [s.horizon_indices for s in steps]
    leads = [s.lead_time_s for s in steps]
    return aggregate_predictions(probs_list, true_idx, horizon_sets=horizons, lead_times=leads, seed=seed)


def stratify_by_policy(
    probs_list: list[np.ndarray],
    steps: list[DecisionStep],
    ceilings_by_policy: dict[str, Any],
    *,
    seed: int = 20260410,
) -> dict[str, Any]:
    """Break down model accuracy per policy family side-by-side with Stage S3 Bayes ceiling & chance."""
    out: dict[str, Any] = {}
    policies = sorted({s.policy_family for s in steps})
    for pol in policies:
        sub_idx = [i for i, s in enumerate(steps) if s.policy_family == pol]
        sub_probs = [probs_list[i] for i in sub_idx]
        sub_steps = [steps[i] for i in sub_idx]
        summ, _ = evaluate_model_predictions(sub_probs, sub_steps, seed=seed)
        c_pol = ceilings_by_policy.get(pol, {})
        # Note: ceilings.json Top-k was computed over 1-hop unvisited neighbors whereas here candidates=V\visited.
        # Compute exact conditional chance across step candidate pool size too:
        pool_chance1 = float(np.mean([1.0 / max(1, len(s.candidates)) for s in sub_steps]))
        pool_chance3 = float(np.mean([min(3, len(s.candidates)) / max(1, len(s.candidates)) for s in sub_steps]))
        out[pol] = {
            "n_steps": len(sub_steps),
            "top1": summ["top1"],
            "top3": summ["top3"],
            "mrr": summ["mrr"],
            "ndcg3": summ["ndcg3"],
            "pool_uniform_chance_top1": round(pool_chance1, 5),
            "pool_uniform_chance_top3": round(pool_chance3, 5),
            "bayes_ceiling_1hop_top1": (c_pol.get("bayes_optimal_top1") or {}).get("mean"),
            "bayes_ceiling_1hop_top3": (c_pol.get("bayes_optimal_top3") or {}).get("mean"),
            "analytical_1hop_chance_top1": c_pol.get("analytical_chance_top1"),
        }
    return out


def stratify_by_topology_size(
    probs_list: list[np.ndarray],
    steps: list[DecisionStep],
    *,
    seed: int = 20260410,
) -> dict[str, Any]:
    buckets = [
        ("small_8_20", 8, 20),
        ("medium_21_40", 21, 40),
        ("large_41_60", 41, 60),
    ]
    out: dict[str, Any] = {}
    for label, lo, hi in buckets:
        idx = [i for i, s in enumerate(steps) if lo <= s.num_nodes <= hi]
        if not idx:
            continue
        sub_probs = [probs_list[i] for i in idx]
        sub_steps = [steps[i] for i in idx]
        summ, _ = evaluate_model_predictions(sub_probs, sub_steps, seed=seed)
        out[label] = {
            "n_steps": len(sub_steps),
            "top1": summ["top1"],
            "top3": summ["top3"],
            "mrr": summ["mrr"],
            "ndcg3": summ["ndcg3"],
        }
    return out


def run_single_split_multiseed(
    train_steps: list[DecisionStep],
    val_steps: list[DecisionStep],
    test_steps: list[DecisionStep],
    ceilings: dict[str, Any],
    seeds: list[int],
) -> dict[str, Any]:
    """
    Evaluate all 7 baselines once (deterministic fit on train/test) and all 4 learned models
    across >=5 seeds with validation-only tuning, bootstrap CIs, and paired comparisons.
    """
    # 1. Fit & evaluate baselines
    emp_markov = EmpiricalMarkovBaseline().fit(train_steps)
    baseline_results: dict[str, Any] = {}
    baseline_arrays: dict[str, dict[str, np.ndarray]] = {}
    baseline_probs_test: dict[str, list[np.ndarray]] = {}

    for b_name in BASELINE_NAMES:
        probs_te = [predict_baseline_step(b_name, s, empirical_markov=emp_markov) for s in test_steps]
        summ, arrs = evaluate_model_predictions(probs_te, test_steps, seed=seeds[0])
        baseline_results[b_name] = summ
        baseline_arrays[b_name] = arrs
        baseline_probs_test[b_name] = probs_te

    # Pick strongest baseline on validation split (strictly without peeking at test!)
    val_b_mrr: dict[str, float] = {}
    for b_name in BASELINE_NAMES:
        p_va = [predict_baseline_step(b_name, s, empirical_markov=emp_markov) for s in val_steps]
        v_s, _ = evaluate_model_predictions(p_va, val_steps, seed=seeds[0])
        val_b_mrr[b_name] = v_s["mrr"]["mean"]
    best_baseline_name = max(val_b_mrr.keys(), key=lambda k: val_b_mrr[k])

    # 2. Train & evaluate learned models across 5 seeds (test evaluated once per seed)
    model_names = ("xgboost_ranker", "gnn_scorer", "gru_scorer", "ensemble")
    per_seed_summaries: dict[str, list[dict[str, Any]]] = {m: [] for m in model_names}
    per_seed_probs_test: dict[str, list[list[np.ndarray]]] = {m: [] for m in model_names}
    best_xgb_obj: XGBoostRankerForecaster | None = None
    best_xgb_val_mrr = -1.0
    best_seed_chosen = seeds[0]
    best_xgb_val_summ: dict[str, Any] = {}
    best_xgb_test_summ: dict[str, Any] = {}

    for seed in seeds:
        xgb_m = XGBoostRankerForecaster(seed=seed).fit(train_steps, val_steps)
        gnn_m = GraphSAGEForecaster(seed=seed).fit(train_steps, val_steps)
        gru_m = GRUStreamForecaster(seed=seed).fit(train_steps, val_steps)

        va_xgb = xgb_m.predict_probs(val_steps)
        va_gnn = gnn_m.predict_probs(val_steps)
        va_gru = gru_m.predict_probs(val_steps)
        ens_m = EnsembleForecaster().fit((va_xgb, va_gnn, va_gru), [s.y_idx for s in val_steps])

        te_xgb = xgb_m.predict_probs(test_steps)
        te_gnn = gnn_m.predict_probs(test_steps)
        te_gru = gru_m.predict_probs(test_steps)
        te_ens = ens_m.predict_probs((te_xgb, te_gnn, te_gru))

        va_xgb_s, _ = evaluate_model_predictions(va_xgb, val_steps, seed=seed)
        seed_map = {
            "xgboost_ranker": (te_xgb, xgb_m.best_params, xgb_m.temperature),
            "gnn_scorer": (te_gnn, gnn_m.best_params, gnn_m.temperature),
            "gru_scorer": (te_gru, gru_m.best_params, gru_m.temperature),
            "ensemble": (te_ens, {"weights": list(ens_m.weights)}, ens_m.temperature),
        }

        for m_name, (p_te, hparams, temp) in seed_map.items():
            s_test, _ = evaluate_model_predictions(p_te, test_steps, seed=seed)
            s_test["seed"] = seed
            s_test["best_params"] = hparams
            s_test["temperature"] = temp
            per_seed_summaries[m_name].append(s_test)
            per_seed_probs_test[m_name].append(p_te)

        if va_xgb_s["mrr"]["mean"] > best_xgb_val_mrr:
            best_xgb_val_mrr = va_xgb_s["mrr"]["mean"]
            best_xgb_obj = xgb_m
            best_seed_chosen = seed
            best_xgb_val_summ = va_xgb_s
            best_xgb_test_summ = per_seed_summaries["xgboost_ranker"][-1]

    # 3. Aggregate across 5 seeds + paired bootstrap vs best_baseline_name
    learned_results: dict[str, Any] = {}
    honesty_flags: list[str] = []
    best_b_arr = baseline_arrays[best_baseline_name]

    for m_name in model_names:
        seed_runs = per_seed_summaries[m_name]
        # Mean probability across seeds per step for ensemble-of-seeds calibration/CI evaluation,
        # AND explicit across-seed mean/std + step-pooled 95% CIs across seed predictions
        n_te = len(test_steps)
        mean_probs_step = [
            np.mean([per_seed_probs_test[m_name][si][ti] for si in range(len(seeds))], axis=0)
            for ti in range(n_te)
        ]
        agg_summ, m_arr = evaluate_model_predictions(mean_probs_step, test_steps, seed=seeds[0])

        # Seed-level mean & std across the 5 independent seeds
        seed_top1s = [r["top1"]["mean"] for r in seed_runs]
        seed_top3s = [r["top3"]["mean"] for r in seed_runs]
        seed_mrrs = [r["mrr"]["mean"] for r in seed_runs]
        seed_ndcgs = [r["ndcg3"]["mean"] for r in seed_runs]

        # Paired comparison against best baseline
        paired_top1 = paired_bootstrap_comparison(m_arr["top1"], best_b_arr["top1"], seed=seeds[0])
        paired_mrr = paired_bootstrap_comparison(m_arr["mrr"], best_b_arr["mrr"], seed=seeds[0])

        if paired_top1["mean_diff"] <= 0.0:
            honesty_flags.append(
                f"FLAG: {m_name} Top-1 ({agg_summ['top1']['mean']:.4f}) did NOT beat baseline "
                f"{best_baseline_name} ({baseline_results[best_baseline_name]['top1']['mean']:.4f}); delta={paired_top1['mean_diff']:.4f}"
            )
        if paired_mrr["mean_diff"] <= 0.0:
            honesty_flags.append(
                f"FLAG: {m_name} MRR ({agg_summ['mrr']['mean']:.4f}) did NOT beat baseline "
                f"{best_baseline_name} ({baseline_results[best_baseline_name]['mrr']['mean']:.4f}); delta={paired_mrr['mean_diff']:.4f}"
            )

        learned_results[m_name] = {
            **agg_summ,
            "seed_stats": {
                "num_seeds": len(seeds),
                "top1_per_seed": seed_top1s,
                "top1_mean": round(float(np.mean(seed_top1s)), 5),
                "top1_std": round(float(np.std(seed_top1s, ddof=1)), 5),
                "top3_mean": round(float(np.mean(seed_top3s)), 5),
                "top3_std": round(float(np.std(seed_top3s, ddof=1)), 5),
                "mrr_mean": round(float(np.mean(seed_mrrs)), 5),
                "mrr_std": round(float(np.std(seed_mrrs, ddof=1)), 5),
                "ndcg3_mean": round(float(np.mean(seed_ndcgs)), 5),
                "ndcg3_std": round(float(np.std(seed_ndcgs, ddof=1)), 5),
            },
            "paired_vs_best_baseline": {
                "baseline_name": best_baseline_name,
                "delta_top1": paired_top1,
                "delta_mrr": paired_mrr,
            },
            "by_policy": stratify_by_policy(mean_probs_step, test_steps, ceilings.get("by_policy", {}), seed=seeds[0]),
            "by_topo_size": stratify_by_topology_size(mean_probs_step, test_steps, seed=seeds[0]),
            "_mean_probs_step": mean_probs_step,
        }

    # Verify uniform_random negative control sits at chance honestly
    for m_name in model_names:
        ur = learned_results[m_name]["by_policy"].get("uniform_random")
        if ur:
            diff_ur = abs(ur["top1"]["mean"] - ur["analytical_1hop_chance_top1"])
            if diff_ur > 0.06:
                honesty_flags.append(
                    f"NOTE: {m_name} on uniform_random Top-1={ur['top1']['mean']:.4f} vs 1-hop chance={ur['analytical_1hop_chance_top1']:.4f}"
                )

    return {
        "best_baseline_name": best_baseline_name,
        "baselines": baseline_results,
        "learned_models": learned_results,
        "honesty_flags": honesty_flags,
        "best_xgb_artifact": best_xgb_obj,
        "best_xgb_seed": best_seed_chosen,
        "best_xgb_val_metrics": best_xgb_val_summ,
        "best_xgb_test_metrics": best_xgb_test_summ,
    }


def run_feature_and_lateral_ablations(
    raw_bundle: dict[str, Any],
    *,
    seed: int = 101,
    split_scheme: str = "chronological",
) -> dict[str, Any]:
    """
    Compare topology_only, behaviour_only, both, with_lateral, and without_lateral ablations
    using XGBoostRankerForecaster (seeded identically on val-tuned chronological split).
    """
    modes = [
        ("topology_only", "topology_only", True),
        ("behaviour_only", "behaviour_only", True),
        ("both", "both", True),
        ("without_lateral", "both", False),
    ]
    out: dict[str, Any] = {}
    for label, feat_mode, inc_lat in modes:
        ds = build_dataset_from_raw(
            raw_bundle,
            feature_mode=feat_mode,
            include_internal_lateral=inc_lat,
        )
        tr, va, te = split_steps(ds, split_scheme)
        xgb_m = XGBoostRankerForecaster(seed=seed).fit(tr, va)
        p_te = xgb_m.predict_probs(te)
        summ, _ = evaluate_model_predictions(p_te, te, seed=seed)
        out[label] = {
            "feature_mode": feat_mode,
            "include_internal_lateral": inc_lat,
            "top1": summ["top1"],
            "top3": summ["top3"],
            "mrr": summ["mrr"],
            "ndcg3": summ["ndcg3"],
            "ece": summ["ece"],
        }
    return out


def run_robustness_sweep(
    raw_bundle: dict[str, Any],
    xgb_model: XGBoostRankerForecaster,
    *,
    seed: int = 101,
) -> dict[str, Any]:
    """Evaluate trained forecaster under dropped telemetry events and injected noise bursts."""
    conditions = [
        ("clean_0pct", 0.0, 0.0),
        ("drop_25pct", 0.25, 0.0),
        ("drop_50pct", 0.50, 0.0),
        ("drop_75pct", 0.75, 0.0),
        ("noise_25pct", 0.0, 0.25),
        ("noise_50pct", 0.0, 0.50),
        ("drop_25_noise_25", 0.25, 0.25),
    ]
    out: dict[str, Any] = {}
    for label, drop_p, noise_r in conditions:
        ds = build_dataset_from_raw(
            raw_bundle,
            drop_event_prob=drop_p,
            noise_events_ratio=noise_r,
            perturbation_seed=seed,
        )
        _, _, te = split_steps(ds, "chronological")
        probs = xgb_model.predict_probs(te)
        summ, _ = evaluate_model_predictions(probs, te, seed=seed)
        out[label] = {
            "drop_event_prob": drop_p,
            "noise_events_ratio": noise_r,
            "top1": summ["top1"],
            "top3": summ["top3"],
            "mrr": summ["mrr"],
            "ndcg3": summ["ndcg3"],
        }
    return out


def run_temperature_sensitivity(
    xgb_model: XGBoostRankerForecaster,
    *,
    seed: int = 4242,
    temps: tuple[float, ...] = (0.05, 0.14, 0.30, 0.60, 1.00),
    num_campaigns_per_temp: int = 240,
) -> dict[str, Any]:
    """
    Sweep attacker softmax temperature tau over fresh unseen topologies and compare
    Bayes ceiling, trained XGBoost ranker, and shortest-path baseline.
    """
    orig_params = copy.deepcopy(POLICY_PARAMS)
    out: dict[str, Any] = {}
    try:
        for tau in temps:
            rng = random.Random(seed + int(round(tau * 1000)))
            cfg = CampaignSimConfig(seed=seed, num_campaigns=num_campaigns_per_temp)
            topos = generate_topology_suite(12, cfg.families, cfg.min_nodes, cfg.max_nodes, rng)
            topo_caches = {
                t.topo_id: build_topology_cache(t.topo_id, {k: dict(v) for k, v in t.nodes.items()}, t.edges)
                for t in topos
            }
            for pol in ("vuln_greedy", "proximity_first", "crit_seeking", "mixture"):
                POLICY_PARAMS[pol]["tau"] = float(tau)
                POLICY_PARAMS[pol]["eps"] = 0.03 if tau < 0.2 else 0.05

            steps: list[DecisionStep] = []
            bayes_top1_hits: list[int] = []
            for i in range(num_campaigns_per_temp):
                topo = topos[i % len(topos)]
                pol = rng.choice(["vuln_greedy", "proximity_first", "crit_seeking"])
                events, gt = simulate_campaign(i + 1, topo, pol, 1767225600.0 + i * 10.0, cfg, rng)
                tc = topo_caches[topo.topo_id]
                hops = gt["hop_sequence"]
                hop_times = gt["hop_start_times"]
                for tr in gt["transitions"]:
                    bayes_top1_hits.append(int(tr["bayes_top1_hit"]))
                for h in range(len(hops) - 1):
                    cur_id = hops[h]
                    nxt_id = hops[h + 1]
                    t_cur = hop_times[h]
                    t_next = hop_times[h + 1]
                    vis = set(hops[: h + 1])
                    cands = [nid for nid in tc.node_ids if nid not in vis]
                    if nxt_id not in cands:
                        continue
                    d_ts = min(t_next - 0.15, t_cur + 0.65 * (t_next - t_cur))
                    causal = [ev for ev in events if ev["ts_offset_s"] <= d_ts + 1e-9]
                    X = extract_candidate_features(tc, cur_id, cands, causal, d_ts)
                    ev_seq, seq_len, c_hit = _encode_event_stream(tc, cur_id, cands, causal, d_ts)
                    steps.append(DecisionStep(
                        step_id=f"tau-{tau}-{i}-{h}",
                        campaign_id=gt["campaign_id"],
                        topo_id=topo.topo_id,
                        topo_family=topo.family,
                        num_nodes=tc.num_nodes,
                        policy_family=pol,
                        tempo=gt["tempo"],
                        stealth=float(gt["stealth"]),
                        step_idx=h,
                        current_id=cur_id,
                        visited_ids=tuple(hops[: h + 1]),
                        candidates=cands,
                        y_idx=cands.index(nxt_id),
                        true_next_id=nxt_id,
                        horizon_indices={cands.index(nxt_id)},
                        decision_ts=d_ts,
                        lead_time_s=max(0.05, t_next - d_ts),
                        X=X,
                        event_seq=ev_seq,
                        event_seq_len=seq_len,
                        cand_hit_in_seq=c_hit,
                        topo_nodes=tc.nodes,
                        topo_cache=tc,
                    ))

            xgb_probs = xgb_model.predict_probs(steps)
            sp_probs = [predict_baseline_step("shortest_path_proximity", s) for s in steps]
            xgb_s, _ = evaluate_model_predictions(xgb_probs, steps, seed=seed)
            sp_s, _ = evaluate_model_predictions(sp_probs, steps, seed=seed)
            bayes_ci = bootstrap_ci(np.array(bayes_top1_hits, dtype=np.float64), seed=seed)
            out[str(tau)] = {
                "temperature": float(tau),
                "n_steps": len(steps),
                "bayes_ceiling_top1": bayes_ci,
                "xgboost_top1": xgb_s["top1"],
                "shortest_path_top1": sp_s["top1"],
            }
    finally:
        for k, v in orig_params.items():
            POLICY_PARAMS[k] = v
    return out
