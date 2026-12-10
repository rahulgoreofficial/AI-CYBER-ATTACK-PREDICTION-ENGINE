"""
Stage S4 unit, parity, and artifact verification tests:
- Feature extraction determinism and strict causal zero-leakage (future events ignored)
- Mandatory One-Feature-Codepath parity between offline `features.py` and live `SimBridge`
- Exact hand-computed metrics & ECE verification
- Split integrity (chronological monotonicity, disjoint unseen topologies, held-out unseen policy)
- Reproducible baselines & Stage S4 outputs/model export verification
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.sim_bridge import IngestEvent, IngestIn, RegisterIn, SimBridge  # noqa: E402
from research.forecast.baselines import EmpiricalMarkovBaseline, predict_baseline_step  # noqa: E402
from research.forecast.dataset import load_campaign_dataset, split_steps  # noqa: E402
from research.forecast.features import (  # noqa: E402
    BEHAVIOUR_FEATURE_INDICES,
    CANONICAL_FEATURES,
    FEATURE_SCHEMA_VERSION,
    TOPOLOGY_FEATURE_INDICES,
    build_topology_cache,
    extract_candidate_features,
    load_feature_schema,
)
from research.forecast.metrics import (  # noqa: E402
    expected_calibration_error,
    rank_of_target,
    score_single_prediction,
)
from research.forecast.models import XGBoostRankerForecaster  # noqa: E402


def test_s4_feature_determinism_and_strict_zero_leakage() -> None:
    schema = load_feature_schema()
    assert schema["version"] == FEATURE_SCHEMA_VERSION
    assert len(CANONICAL_FEATURES) == 22

    nodes = {
        "N-CUR": {"id": "N-CUR", "role": "workstation", "zone": "workstation", "criticality": 0.4, "vulnerability": 0.5, "exposure": 0.6, "ip": "10.0.1.10"},
        "N-A": {"id": "N-A", "role": "server", "zone": "app_tier", "criticality": 0.8, "vulnerability": 0.7, "exposure": 0.5, "ip": "10.0.2.10"},
        "N-B": {"id": "N-B", "role": "database", "zone": "data_vault", "criticality": 0.95, "vulnerability": 0.4, "exposure": 0.3, "ip": "10.0.3.10"},
        "N-C": {"id": "N-C", "role": "workstation", "zone": "workstation", "criticality": 0.3, "vulnerability": 0.6, "exposure": 0.7, "ip": "10.0.1.11"},
    }
    edges = [
        {"source": "N-CUR", "target": "N-A", "reachability": 0.80},
        {"source": "N-A", "target": "N-B", "reachability": 0.90},
        {"source": "N-CUR", "target": "N-C", "reachability": 0.75},
    ]
    tc = build_topology_cache("topo-unit", nodes, edges)
    decision_ts = 10.0
    causal_events = [
        {"ts_offset_s": 1.0, "src_ip": "198.51.100.5", "dst_id": "N-CUR", "dst_port": 443, "flows": 3, "origin": "external"},
        {"ts_offset_s": 5.0, "src_ip": "10.0.1.10", "dst_id": "N-A", "dst_port": 22, "flows": 2, "tcp_flags": {"syn": 2, "rst": 0, "ack": 0}, "origin": "internal"},
        {"ts_offset_s": 7.0, "src_ip": "10.0.1.10", "dst_id": "N-A", "dst_port": 8080, "flows": 1, "tcp_flags": {"syn": 1, "rst": 1, "ack": 0}, "origin": "internal"},
    ]
    cands = ["N-A", "N-B", "N-C"]

    X1 = extract_candidate_features(tc, "N-CUR", cands, causal_events, decision_ts)
    X2 = extract_candidate_features(tc, "N-CUR", cands, causal_events, decision_ts)
    assert X1.shape == (3, 22)
    assert np.array_equal(X1, X2)

    # Zero-leakage proof: future compromise events and campaign_hint metadata MUST NOT affect output at decision_ts
    polluted_events = list(causal_events) + [
        {"ts_offset_s": 10.01, "src_ip": "10.0.1.10", "dst_id": "N-B", "dst_port": 5432, "flows": 400, "origin": "internal", "campaign_hint": "N-B"},
        {"ts_offset_s": 15.0, "src_ip": "10.0.1.10", "dst_id": "N-C", "dst_port": 3389, "flows": 200, "origin": "internal", "true_next_id": "N-C"},
    ]
    X_future = extract_candidate_features(tc, "N-CUR", cands, polluted_events, decision_ts)
    assert np.array_equal(X1, X_future)

    # Ablation mask guarantees
    X_topo = extract_candidate_features(tc, "N-CUR", cands, causal_events, decision_ts, feature_mode="topology_only")
    assert np.array_equal(X_topo[:, list(TOPOLOGY_FEATURE_INDICES)], X1[:, list(TOPOLOGY_FEATURE_INDICES)])
    assert np.all(X_topo[:, list(BEHAVIOUR_FEATURE_INDICES)] == 0.0)

    X_beh = extract_candidate_features(tc, "N-CUR", cands, causal_events, decision_ts, feature_mode="behaviour_only")
    assert np.all(X_beh[:, list(TOPOLOGY_FEATURE_INDICES)] == 0.0)
    assert np.array_equal(X_beh[:, list(BEHAVIOUR_FEATURE_INDICES)], X1[:, list(BEHAVIOUR_FEATURE_INDICES)])

    X_nolat = extract_candidate_features(tc, "N-CUR", cands, causal_events, decision_ts, include_internal_lateral=False)
    assert X_nolat[0, CANONICAL_FEATURES.index("beh_was_probed")] == 0.0


def test_s4_live_engine_feature_parity(tmp_path: Path) -> None:
    """Mandatory rule: live SimBridge feature extraction matches offline features.py bit-for-bit."""
    bridge = SimBridge(db_path=tmp_path / "parity.db", rng_seed=42)
    try:
        bridge.register(RegisterIn(id="PC-PARITY-01", name="PC-PARITY-01", role="workstation", ip="10.44.0.10"))
        bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="10.44.0.10", dst_id="WEB-SERVER-01", dst_port=80, flows=2, origin="internal", tcp_flags={"syn": 2, "rst": 0, "ack": 0}),
            IngestEvent(src_ip="10.44.0.10", dst_id="FILE-SERVER-01", dst_port=445, flows=3, origin="internal", tcp_flags={"syn": 1, "rst": 1, "ack": 0}),
        ]))
        ref_ts = time.time() + 0.5
        cands = ["DB-SERVER-01", "FILE-SERVER-01", "ROUTER-01", "WEB-SERVER-01", "WORKSTATION-07"]

        live_out = bridge.extract_candidate_features_live("PC-PARITY-01", cands, decision_ts=ref_ts)
        live_mat = np.array(live_out["matrix"], dtype=np.float32)

        with bridge._lock:
            nodes_meta = {
                nid: {
                    "id": nid,
                    "role": d.get("role", "workstation"),
                    "zone": d.get("zone") or d.get("role", "workstation"),
                    "criticality": float(d.get("criticality", 0.5)),
                    "vulnerability": float(d.get("vulnerability", 0.4)),
                    "exposure": bridge._compute_exposure_locked(nid),
                    "ip": d.get("ip", ""),
                }
                for nid, d in bridge._devices.items()
            }
            edges = bridge._build_edges_locked()
            telemetry_copy = list(bridge._telemetry_recent)

        tc = build_topology_cache("sim_live_graph", nodes_meta, edges)
        offline_mat = extract_candidate_features(tc, "PC-PARITY-01", cands, telemetry_copy, ref_ts)

        assert live_out["schema_version"] == FEATURE_SCHEMA_VERSION
        assert tuple(live_out["features"]) == CANONICAL_FEATURES
        assert np.allclose(live_mat, offline_mat, atol=1e-6)
    finally:
        bridge.stop_background_workers()


def test_s4_metrics_against_hand_computed_examples() -> None:
    probs = np.array([0.10, 0.60, 0.25, 0.05], dtype=np.float64)
    # Ranks: idx 1 (rank 1), idx 2 (rank 2), idx 0 (rank 3), idx 3 (rank 4)
    assert rank_of_target(probs, 2) == 2

    m = score_single_prediction(probs, true_idx=2, horizon_indices={1, 2}, lead_time_s=4.5)
    assert m["top1"] == 0.0
    assert m["top3"] == 1.0
    assert m["mrr"] == pytest.approx(0.5)
    assert m["ndcg3"] == pytest.approx(1.0 / math.log2(3.0))
    assert m["horizon_top1"] == 1.0  # Predicted idx 1 is in remaining campaign horizon {1, 2}
    assert m["brier_multiclass"] == pytest.approx(0.935)
    assert m["brier_top1"] == pytest.approx(0.36)
    assert m["lead_time_s"] == pytest.approx(4.5)

    # Hand-computed ECE: two points in bin [0.8, 0.9) with conf=0.80, avg acc=0.50 -> ECE = 0.30
    ece_doc = expected_calibration_error(np.array([0.80, 0.80]), np.array([1.0, 0.0]), num_bins=10)
    assert ece_doc["ece"] == pytest.approx(0.30)


def test_s4_split_integrity_and_empirical_markov_reproducibility() -> None:
    ds_dir = PROJECT_ROOT / "data" / "campaigns_v1"
    splits = json.loads((ds_dir / "splits.json").read_text(encoding="utf-8"))

    gt_by_id: dict[str, dict[str, Any]] = {}
    with (ds_dir / "ground_truth.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            g = json.loads(line)
            gt_by_id[g["campaign_id"]] = g

    for scheme, parts in splits.items():
        tr, va, te = set(parts["train"]), set(parts["val"]), set(parts["test"])
        assert tr.isdisjoint(va) and tr.isdisjoint(te) and va.isdisjoint(te), f"Overlap in {scheme}"

    # Chronological monotonicity
    tr_max_t = max(gt_by_id[cid]["start_wall_ts"] for cid in splits["chronological"]["train"])
    va_min_t = min(gt_by_id[cid]["start_wall_ts"] for cid in splits["chronological"]["val"])
    va_max_t = max(gt_by_id[cid]["start_wall_ts"] for cid in splits["chronological"]["val"])
    te_min_t = min(gt_by_id[cid]["start_wall_ts"] for cid in splits["chronological"]["test"])
    assert tr_max_t <= va_min_t and va_max_t <= te_min_t

    # Unseen topologies strictly disjoint across splits
    t_tr = {gt_by_id[cid]["topo_id"] for cid in splits["unseen_topologies"]["train"]}
    t_va = {gt_by_id[cid]["topo_id"] for cid in splits["unseen_topologies"]["val"]}
    t_te = {gt_by_id[cid]["topo_id"] for cid in splits["unseen_topologies"]["test"]}
    assert t_tr.isdisjoint(t_va) and t_tr.isdisjoint(t_te) and t_va.isdisjoint(t_te)

    # Unseen policies strictly isolates mixture to test
    p_tr = {gt_by_id[cid]["policy_family"] for cid in splits["unseen_policies"]["train"]}
    p_te = {gt_by_id[cid]["policy_family"] for cid in splits["unseen_policies"]["test"]}
    assert "mixture" not in p_tr and p_te == {"mixture"}

    # Reproducible baseline fitting on a 120-campaign deterministic subset
    sub_ds = load_campaign_dataset(ds_dir, max_campaigns=120)
    tr_steps, _, te_steps = split_steps(sub_ds, "chronological")
    m1 = EmpiricalMarkovBaseline().fit(tr_steps)
    m2 = EmpiricalMarkovBaseline().fit(tr_steps)
    p1 = predict_baseline_step("empirical_markov", te_steps[0], empirical_markov=m1)
    p2 = predict_baseline_step("empirical_markov", te_steps[0], empirical_markov=m2)
    assert np.allclose(p1, p2, atol=1e-12)
    assert float(np.sum(p1)) == pytest.approx(1.0)


def test_s4_outputs_and_exported_forecaster_v1() -> None:
    export_dir = PROJECT_ROOT / "models" / "forecaster_v1"
    summary_path = PROJECT_ROOT / "research" / "outputs" / "results_summary.json"
    fig_dir = PROJECT_ROOT / "research" / "outputs" / "figures"

    assert (export_dir / "metadata.json").exists(), "Run research/run_experiments.py to generate models/forecaster_v1/"
    assert summary_path.exists(), "Run research/run_experiments.py to generate research/outputs/results_summary.json"

    meta = json.loads((export_dir / "metadata.json").read_text(encoding="utf-8"))
    assert meta["schema_version"] == FEATURE_SCHEMA_VERSION
    assert meta["provenance"] == "lab_generated"
    assert len(meta["features"]) == 22

    # Load exported calibrator/surrogate and verify valid prediction shape
    bundle = XGBoostRankerForecaster.load(export_dir)
    sub_ds = load_campaign_dataset(PROJECT_ROOT / "data" / "campaigns_v1", max_campaigns=30)
    probs = bundle.predict_probs(sub_ds["steps"][:5])
    assert len(probs) == 5
    for p in probs:
        assert abs(float(np.sum(p)) - 1.0) < 1e-5

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert len(summary["seeds"]) >= 5
    assert "chronological" in summary["splits"]
    for fig_name in (
        "fig1_model_comparison_ci.png",
        "fig2_policy_stratified_vs_ceiling.png",
        "fig3_calibration_reliability.png",
        "fig4_ablations_and_robustness.png",
        "fig5_sensitivity_size_and_temp.png",
    ):
        assert (fig_dir / fig_name).exists()
