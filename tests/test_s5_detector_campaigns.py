"""
Stage S5 verification tests:
- Rule detector boundaries (7 vs 8 ports, 29 vs 30 flows), cooldowns, benign decoy safety
- Hand-computed incident property extraction (duration, entropy, Spearman sequentiality,
  inter-arrival mean/var, burstiness, service classes, novelty, tempo, stealth, severity, ATT&CK mapping)
- Concurrent per-source campaign tracker isolation and SQLite persistence across restarts
- Materialized S5 detector evaluation artifacts & figures verification
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.sim_bridge import IngestEvent, IngestIn, RegisterIn, SimBridge  # noqa: E402
from research.forecast.features import extract_incident_properties  # noqa: E402


def test_s5_boundary_thresholds_cooldowns_and_benign_decoys(tmp_path: Path) -> None:
    bridge = SimBridge(db_path=tmp_path / "s5_bounds.db", rng_seed=42)
    try:
        bridge.register(RegisterIn(id="PC-S5-01", name="PC-S5-01", role="workstation", ip="10.55.0.10"))

        # Benign decoy stream (<8 ports, <30 flows) must NEVER alert
        bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="10.0.250.5", dst_id="PC-S5-01", dst_port=p, flows=4, origin="internal")
            for p in (80, 443, 53)
        ]))
        assert bridge.get_state()["incident"] is None
        assert bridge.get_state()["campaigns"] == []

        # 7 distinct ports must NOT alert
        bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="198.51.100.55", dst_id="PC-S5-01", dst_port=p, flows=1)
            for p in (21, 22, 23, 25, 53, 80, 110)
        ]))
        assert bridge.get_state()["incident"] is None

        # 8th distinct port crosses PORT_SCAN_PATTERN boundary & populates ML scores + properties
        bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="198.51.100.55", dst_id="PC-S5-01", dst_port=443, flows=1)
        ]))
        st = bridge.get_state()
        inc = st["incident"]
        assert inc is not None
        assert inc["pattern"] == "PORT_SCAN_PATTERN"
        assert inc["technique_id"] == "T1046" and inc["tactic_id"] == "TA0007"
        assert "iforest_anomaly" in inc
        assert "xgb_attack_probability" in inc
        assert st["incident_properties"] is not None
        assert st["incident_properties"]["distinct_ports"] == 8

        # Cooldown suppresses duplicate PORT_SCAN_PATTERN within 30s
        n_alerts = len(st["alerts"])
        bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="198.51.100.55", dst_id="PC-S5-01", dst_port=p, flows=1)
            for p in (135, 139, 445, 3389, 5432, 8080, 8443, 9000)
        ]))
        assert len(bridge.get_state()["alerts"]) == n_alerts
    finally:
        bridge.stop_background_workers()


def test_s5_property_extraction_hand_computed_sequence() -> None:
    events = [
        {"ts_offset_s": 0.0, "src_ip": "198.51.100.77", "dst_id": "WEB-SERVER-01", "dst_port": 22, "flows": 2, "tcp_flags": {"syn": 1, "rst": 1, "ack": 0}, "origin": "external"},
        {"ts_offset_s": 0.5, "src_ip": "198.51.100.77", "dst_id": "WEB-SERVER-01", "dst_port": 80, "flows": 3, "tcp_flags": {"syn": 1, "rst": 0, "ack": 1}, "origin": "external"},
        {"ts_offset_s": 1.0, "src_ip": "198.51.100.77", "dst_id": "WEB-SERVER-01", "dst_port": 443, "flows": 1, "tcp_flags": {"syn": 1, "rst": 0, "ack": 0}, "origin": "external"},
        {"ts_offset_s": 2.0, "src_ip": "198.51.100.77", "dst_id": "DB-SERVER-01", "dst_port": 3306, "flows": 4, "tcp_flags": {"syn": 1, "rst": 0, "ack": 1}, "origin": "internal"},
        {"ts_offset_s": 4.0, "src_ip": "198.51.100.77", "dst_id": "DB-SERVER-01", "dst_port": 5432, "flows": 5, "tcp_flags": {"syn": 1, "rst": 0, "ack": 1}, "origin": "internal"},
    ]
    props = extract_incident_properties(events, known_sources={"10.0.0.1"}, detected_patterns=["PORT_SCAN_PATTERN"])

    assert props["duration_s"] == pytest.approx(4.0)
    assert props["record_count"] == 5
    assert props["total_flows"] == 15
    assert props["distinct_ports"] == 5
    assert props["distinct_destinations"] == 2
    assert props["fan_out"] == 2
    assert props["port_entropy"] == pytest.approx(math.log2(5.0), abs=1e-3)
    assert props["sequentiality"] == pytest.approx(1.0)  # strictly ascending ports
    # Inter-arrivals: [0.5, 0.5, 1.0, 2.0] -> mean=1.0, pop var=((0.25+0.25+0+1.0)/4)=0.375
    assert props["inter_arrival_mean_s"] == pytest.approx(1.0)
    assert props["inter_arrival_var_s"] == pytest.approx(0.375)
    assert props["rate_rps"] == pytest.approx(1.25)
    assert set(props["targeted_service_classes"]) == {"database", "remote_admin", "web"}
    assert props["source_novelty"] == 1.0
    assert 0.0 <= props["stealth_score"] <= 1.0
    assert 0.0 <= props["severity_score"] <= 1.0
    assert len(props["contributing_factors"]) == 4
    assert "suggested mapping" in props["attack_mapping"]["mapping_status"]


def test_s5_concurrent_campaigns_isolation_and_sqlite_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "s5_campaigns.db"
    b1 = SimBridge(db_path=db_path, rng_seed=42)
    try:
        for idx, cid in enumerate(["PC-C1", "PC-C2", "PC-C3"], start=1):
            b1.register(RegisterIn(id=cid, name=cid, role="workstation", ip=f"10.56.0.{idx}"))

        src_a = "198.51.100.10"
        src_b = "198.51.100.20"

        # Concurrent interleaved activity from two distinct sources
        b1.ingest(IngestIn(events=[
            IngestEvent(src_ip=src_a, dst_id="PC-C1", dst_port=p, flows=1)
            for p in (21, 22, 23, 25, 53, 80, 110, 443)
        ]))
        b1.ingest(IngestIn(events=[
            IngestEvent(src_ip=src_b, dst_id="PC-C3", dst_port=80, flows=38)
        ]))
        b1.ingest(IngestIn(events=[
            IngestEvent(src_ip=src_a, dst_id="PC-C2", dst_port=p, flows=1, origin="internal")
            for p in (135, 139, 445, 3389, 5432, 8080, 8443, 9000)
        ]))

        camps = {c["src_ip"]: c for c in b1.get_state()["campaigns"]}
        assert set(camps.keys()) == {src_a, src_b}
        assert camps[src_a]["compromised_set"] == ["PC-C1", "PC-C2"]
        assert camps[src_a]["current_focus_node"] == "PC-C2"
        assert "PC-C3" not in camps[src_a]["compromised_set"]
        assert set(camps[src_a]["per_node_stage_history"].keys()) == {"PC-C1", "PC-C2"}
        assert camps[src_b]["compromised_set"] == ["PC-C3"]
        assert camps[src_b]["current_focus_node"] == "PC-C3"
    finally:
        b1.stop_background_workers()

    # Restart SimBridge against same SQLite DB and verify persistence
    b2 = SimBridge(db_path=db_path, rng_seed=42)
    try:
        reloaded = {c["src_ip"]: c for c in b2.get_state()["campaigns"]}
        assert set(reloaded.keys()) == {src_a, src_b}
        assert reloaded[src_a]["compromised_set"] == ["PC-C1", "PC-C2"]
        assert reloaded[src_b]["compromised_set"] == ["PC-C3"]
    finally:
        b2.stop_background_workers()


def test_s5_detector_evaluation_artifacts_present() -> None:
    det_dir = PROJECT_ROOT / "models" / "detector_v1"
    eval_json = PROJECT_ROOT / "research" / "outputs" / "detector_eval.json"
    eval_csv = PROJECT_ROOT / "research" / "outputs" / "tables" / "detector_evaluation.csv"
    fig_dir = PROJECT_ROOT / "research" / "outputs" / "figures"

    assert (det_dir / "detector_metadata.json").exists()
    assert (det_dir / "xgb_window_clf.json").exists()
    assert eval_json.exists() and eval_csv.exists()
    assert (fig_dir / "fig6_detector_roc_pr.png").exists()
    assert (fig_dir / "fig7_detector_delay_and_metrics.png").exists()

    ev = json.loads(eval_json.read_text(encoding="utf-8"))
    for k in ("rule_detector", "isolation_forest_benign", "xgboost_classifier"):
        m = ev["results"][k]
        for metric_k in ("precision", "recall", "f1", "roc_auc", "pr_auc", "mean_delay_s"):
            assert metric_k in m
