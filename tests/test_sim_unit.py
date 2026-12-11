"""Unit tests for SimBridge detector thresholds, Markov matrix, risk seam, and SQLite persistence."""

from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app.services.sim_bridge import (  # noqa: E402
    ATTACK_METADATA,
    IngestEvent,
    IngestIn,
    RegisterIn,
    SimBridge,
    compute_markov_transitions,
)


class SimBridgeUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="sim_unit_"))
        self.db_path = self.tmpdir / "sim_audit.db"
        self.bridge = SimBridge(db_path=self.db_path, rng_seed=42)

    def tearDown(self) -> None:
        self.bridge.stop_background_workers()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_detector_port_scan_7_vs_8_and_cooldown(self) -> None:
        self.bridge.register(RegisterIn(id="PC-UNIT-1", name="PC-UNIT-1", role="workstation", ip="127.0.0.1"))
        # 7 distinct ports should NOT raise alert
        events_7 = [IngestEvent(src_ip="10.1.1.5", dst_id="PC-UNIT-1", dst_port=p, flows=1) for p in range(21, 28)]
        self.bridge.ingest(IngestIn(events=events_7))
        self.assertIsNone(self.bridge.get_state()["incident"])

        # 8th distinct port crosses threshold -> PORT_SCAN_PATTERN
        self.bridge.ingest(IngestIn(events=[IngestEvent(src_ip="10.1.1.5", dst_id="PC-UNIT-1", dst_port=443, flows=1)]))
        st = self.bridge.get_state()
        self.assertIsNotNone(st["incident"])
        self.assertEqual(st["incident"]["pattern"], "PORT_SCAN_PATTERN")
        self.assertEqual(st["incident"]["technique_id"], ATTACK_METADATA["PORT_SCAN_PATTERN"]["technique_id"])

        # Cooldown blocks re-alerting for the same (src, dst) pair
        alerts_before = len(st["alerts"])
        self.bridge.ingest(IngestIn(events=[IngestEvent(src_ip="10.1.1.5", dst_id="PC-UNIT-1", dst_port=8080, flows=45)]))
        self.assertEqual(len(self.bridge.get_state()["alerts"]), alerts_before)

    def test_detector_burst_boundary(self) -> None:
        self.bridge.register(RegisterIn(id="PC-UNIT-2", name="PC-UNIT-2", role="server", ip="127.0.0.2"))
        # 29 flows to 1 port -> below 30 threshold
        self.bridge.ingest(IngestIn(events=[IngestEvent(src_ip="10.1.1.9", dst_id="PC-UNIT-2", dst_port=80, flows=29)]))
        self.assertIsNone(self.bridge.get_state()["incident"])
        # +1 flow -> total 30 flows on 1 port -> HIGH_RATE_BURST
        self.bridge.ingest(IngestIn(events=[IngestEvent(src_ip="10.1.1.9", dst_id="PC-UNIT-2", dst_port=80, flows=1)]))
        st = self.bridge.get_state()
        self.assertEqual(st["incident"]["pattern"], "HIGH_RATE_BURST")

    def test_multi_stage_sequence(self) -> None:
        self.bridge.register(RegisterIn(id="PC-UNIT-3", name="PC-UNIT-3", role="server", ip="127.0.0.3"))
        # Source A triggers PORT_SCAN_PATTERN
        self.bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="10.2.0.1", dst_id="PC-UNIT-3", dst_port=p, flows=1) for p in range(100, 108)
        ]))
        # Source B triggers HIGH_RATE_BURST within 60 s -> MULTI_STAGE_SEQUENCE
        self.bridge.ingest(IngestIn(events=[IngestEvent(src_ip="10.2.0.2", dst_id="PC-UNIT-3", dst_port=443, flows=35)]))
        st = self.bridge.get_state()
        self.assertEqual(st["incident"]["effective_pattern"], "MULTI_STAGE_SEQUENCE")
        self.assertIn("PORT_SCAN_PATTERN", st["incident"]["stages"])
        self.assertIn("HIGH_RATE_BURST", st["incident"]["stages"])

    def test_markov_rows_sum_to_one_and_weighted_random_deterministic(self) -> None:
        devs = self.bridge.get_state()["devices"]
        ids = [d["id"] for d in devs]
        meta = {d["id"]: d for d in devs}
        matrix, start_dist = compute_markov_transitions(ids, meta, self.bridge.proximity, start_id=ids[0])
        for row_id, row in matrix.items():
            self.assertAlmostEqual(sum(row.values()), 1.0, places=9, msg=f"Row {row_id} sum != 1")
            self.assertEqual(row[row_id], 0.0)
        self.assertAlmostEqual(sum(start_dist.values()), 1.0, places=9)

        # Fixed-seed weighted_random determinism
        b1 = SimBridge(db_path=self.tmpdir / "b1.db", rng_seed=12345)
        b2 = SimBridge(db_path=self.tmpdir / "b2.db", rng_seed=12345)
        for b in (b1, b2):
            b.set_config(type("Cfg", (), {"mode": "weighted_random", "auto_isolate": None})())
            b.register(RegisterIn(id="T1", name="T1", role="workstation", ip="127.0.0.1"))
            b.ingest(IngestIn(events=[IngestEvent(src_ip="10.0.0.1", dst_id="T1", dst_port=p, flows=1) for p in range(20, 29)]))
        self.assertEqual(b1.get_state()["incident"]["predicted"]["id"], b2.get_state()["incident"]["predicted"]["id"])

    def test_risk_integration_boost_and_seam_and_seq_and_sqlite_persistence(self) -> None:
        self.bridge.register(RegisterIn(id="PC-RISK-1", name="PC-RISK-1", role="workstation", ip="127.0.0.10"))
        # Capture seq monotonicity from broadcaster
        seqs: list[int] = []
        self.bridge.set_broadcaster(lambda env: seqs.append(env["seq"]))

        self.assertEqual(self.bridge.get_node_anomaly_boost("WEB-SERVER-01"), 0.0)
        self.bridge.ingest(IngestIn(events=[
            IngestEvent(src_ip="10.9.9.1", dst_id="PC-RISK-1", dst_port=p, flows=1) for p in range(50, 59)
        ]))
        self.assertGreater(self.bridge.get_node_anomaly_boost("PC-RISK-1"), 0.5)
        # 1-hop neighbor WEB-SERVER-01 receives propagated anomaly bump
        self.assertGreater(self.bridge.get_node_anomaly_boost("WEB-SERVER-01"), 0.0)
        self.assertTrue(len(seqs) >= 2 and seqs == sorted(seqs) and len(set(seqs)) == len(seqs))

        # Verify trained_model seam
        def fake_trained(cand, _atk, _int):
            return {
                "id": cand["id"],
                "name": cand["name"],
                "role": cand["role"],
                "virtual": cand["virtual"],
                "proximity": 0.9,
                "likelihood": 0.9,
                "markov_prob": 0.5,
                "anomaly_score": 0.9,
                "criticality": cand["criticality"],
                "vulnerability": cand["vulnerability"],
                "topology_exposure": 0.6,
                "risk": 0.91,
                "risk_level": "critical",
                "risk_path": "trained_model",
                "explanation_type": "shap",
                "factors": [{"name": "trained_feat", "value": 0.4, "direction": "increases_risk", "contribution_pct": 100.0}],
            }

        self.bridge.set_trained_risk_scorer(fake_trained)
        self.assertEqual(self.bridge.get_state()["risk_path"], "trained_model")

        # Verify SQLite persistence across SimBridge restart
        self.bridge.isolate_device("WEB-SERVER-01", actor="unit_test")
        self.bridge.restore_all(actor="unit_test")
        restarted = SimBridge(db_path=self.db_path, rng_seed=42)
        st2 = restarted.get_state()
        self.assertGreaterEqual(len(st2["audit"]), 3)
        self.assertGreaterEqual(len(st2["history"]), 1)
        self.assertGreaterEqual(st2["metrics"]["count"], 1)


if __name__ == "__main__":
    unittest.main()
