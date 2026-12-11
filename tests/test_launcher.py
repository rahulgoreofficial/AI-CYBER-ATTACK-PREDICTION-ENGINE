"""Automated smoke & lifecycle verification for CyberShield AI Unified Stack Launcher."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from launcher import LauncherController, is_port_in_use, probe_http  # noqa: E402
from _sim_test_harness import free_port, wait_until  # noqa: E402


class LauncherLifecycleTests(unittest.TestCase):
    def test_start_stack_readiness_attach_and_clean_stop(self) -> None:
        be_port = free_port()
        fe_port = free_port()
        ctrl = LauncherController(
            backend_port=be_port,
            frontend_port=fe_port,
            frontend_mode="dev",
        )
        try:
            ctrl.start_stack()

            wait_until(
                lambda: ctrl.get_statuses()["backend"] == "online"
                and ctrl.get_statuses()["frontend"] == "online",
                timeout_s=35.0,
                interval_s=0.3,
                description="both backend and frontend reach online state",
            )

            ok_be, health = probe_http(f"http://127.0.0.1:{be_port}/health", timeout=2.0)
            self.assertTrue(ok_be)
            self.assertEqual(health.get("status"), "healthy")

            ok_fe, _ = probe_http(f"http://127.0.0.1:{fe_port}", timeout=2.0)
            self.assertTrue(ok_fe)

            logs = ctrl.drain_logs()
            self.assertTrue(len(logs) > 0, "Expected launcher logs to be captured")

            # Verify port-attach safety on second controller pointing at already-live ports
            ctrl2 = LauncherController(backend_port=be_port, frontend_port=fe_port)
            try:
                ctrl2.start_stack()
                st2 = ctrl2.get_statuses()
                self.assertEqual(st2["backend"], "online")
                self.assertEqual(st2["frontend"], "online")
            finally:
                ctrl2.shutdown()
        finally:
            ctrl.shutdown()

        # Verify clean shutdown freed both ports completely
        wait_until(
            lambda: (not is_port_in_use(be_port)) and (not is_port_in_use(fe_port)),
            timeout_s=8.0,
            interval_s=0.2,
            description="both backend and frontend ports released after shutdown",
        )

    def test_start_full_lab_preserves_dynamic_target_identity(self) -> None:
        be_port = free_port()
        fe_port = free_port()
        tgt_port = free_port()
        atk_port = free_port()
        ctrl = LauncherController(
            backend_port=be_port,
            frontend_port=fe_port,
            target_port=tgt_port,
            attacker_port=atk_port,
            frontend_mode="dev",
        )
        try:
            ctrl.start_full_lab()
            wait_until(
                lambda: all(
                    ctrl.get_statuses()[k] == "online"
                    for k in ("backend", "frontend", "target", "attacker")
                ),
                timeout_s=40.0,
                interval_s=0.3,
                description="all 4 full-lab processes reach online state",
            )
            ok_tgt, tgt_status = probe_http(f"http://127.0.0.1:{tgt_port}/status", timeout=2.0)
            self.assertTrue(ok_tgt)
            self.assertIsInstance(tgt_status, dict)
            self.assertTrue(tgt_status.get("sim_demo_victim"))
            # Must not hardcode PC-DEMO-01 from launcher so mobile LAN auto-identity stays active
            self.assertNotEqual(tgt_status.get("device_id"), "PC-DEMO-01")
        finally:
            ctrl.shutdown()

        wait_until(
            lambda: all(not is_port_in_use(p) for p in (be_port, fe_port, tgt_port, atk_port)),
            timeout_s=8.0,
            interval_s=0.2,
            description="all 4 full-lab ports released cleanly after shutdown",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
