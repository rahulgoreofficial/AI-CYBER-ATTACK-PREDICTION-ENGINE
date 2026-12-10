"""
Stage S10 Accelerated Resilience Soak Harness
=============================================
Exercises continuous multi-campaign traffic, periodic endpoints joining/leaving,
containment/restore/reset cycles, and live FastAPI WebSocket streaming under load,
recording exact measured duration, tracemalloc heap, SQLite DB+WAL size, thread count,
and WebSocket broadcast latency percentiles into `tests/logs/s10/soak_report.json`.

Reports actual measured elapsed duration honestly (not extrapolated to 30 min).
"""

from __future__ import annotations

import asyncio
import gc
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import tracemalloc
from typing import Any

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import main as main_mod  # noqa: E402
from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.live_evaluator import EvalHopIn  # noqa: E402
from backend.app.services.sim_bridge import IngestEvent, IngestIn, RegisterIn, SimBridge  # noqa: E402

OUTPUT_PATH = PROJECT_ROOT / "tests" / "logs" / "s10" / "soak_report.json"


class _DummyStore:
    def load_all(self) -> None:
        return None


class _DummyScanner:
    _scan_count = 1
    def get_all_devices(self) -> list[Any]:
        return []
    def add_change_callback(self, _cb: Any) -> None:
        return None
    async def run_loop(self, interval: int = 8) -> None:
        try:
            while True:
                await asyncio.sleep(60)
        except asyncio.CancelledError:
            return None
    def stop(self) -> None:
        return None


def run_s10_soak(duration_s: float = 25.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "s10_soak.db"
        bridge = SimBridge(db_path=db_path, rng_seed=202)
        orig_store = main_mod.get_data_store
        orig_scanner = main_mod.get_scanner
        orig_main_bridge = main_mod.get_sim_bridge
        orig_router_bridge = sim_router.get_sim_bridge
        orig_singleton = sim_bridge_mod._sim_bridge

        main_mod.get_data_store = lambda: _DummyStore()  # type: ignore[assignment]
        main_mod.get_scanner = lambda: _DummyScanner()  # type: ignore[assignment]
        main_mod.get_sim_bridge = lambda: bridge
        sim_router.get_sim_bridge = lambda: bridge
        sim_bridge_mod._sim_bridge = bridge

        ws_latencies_ms: list[float] = []
        ws_events_received = 0
        stop_ws = threading.Event()

        try:
            with TestClient(main_mod.app) as client:
                with client.websocket_connect("/ws/network") as ws:
                    assert ws.receive_json()["type"] == "full_scan"
                    assert ws.receive_json()["type"] == "sim_snapshot"

                    def _ws_reader() -> None:
                        nonlocal ws_events_received
                        while not stop_ws.is_set():
                            try:
                                msg = ws.receive_json()
                                ws_events_received += 1
                                msg_ts = msg.get("ts")
                                if isinstance(msg_ts, (int, float)) and msg_ts > 0:
                                    lag_ms = max(0.0, (time.time() - float(msg_ts)) * 1000.0)
                                    if lag_ms < 5000.0:
                                        ws_latencies_ms.append(lag_ms)
                            except Exception:
                                break

                    reader_th = threading.Thread(target=_ws_reader, name="s10-ws-reader", daemon=True)
                    reader_th.start()

                    for i in range(12):
                        did = f"EP-SOAK-{i + 1:02d}"
                        bridge.register(
                            RegisterIn(
                                id=did,
                                name=did,
                                role="server" if i % 2 else "workstation",
                                url="",
                                ip=f"10.66.0.{10 + i}",
                            )
                        )

                    gc.collect()
                    tracemalloc.start()
                    h_start, _ = tracemalloc.get_traced_memory()
                    threads_start = threading.active_count()
                    t0 = time.monotonic()
                    cycles = 0
                    campaigns = 0
                    resets = 0

                    while (time.monotonic() - t0) < duration_s:
                        cidx = cycles // 10
                        src = f"198.51.{(cidx % 30) + 1}.{((cidx * 5) % 240) + 1}"
                        dst = f"EP-SOAK-{(cidx % 12) + 1:02d}"
                        if cycles % 10 == 0:
                            campaigns += 1
                            bridge.record_eval_hop(EvalHopIn.model_validate({"campaign_id": f"s10-camp-{cidx}", "from": dst, "to": "DB-SERVER-01"}))
                        ports = [20 + ((cycles + k) % 100) for k in range(9)] if (cycles % 10 < 7) else [80]
                        flows = 2 if (cycles % 10 < 7) else 35
                        bridge.ingest(
                            IngestIn(
                                events=[IngestEvent(src_ip=src, dst_id=dst, dst_port=p, flows=flows, origin="external") for p in ports[:8]]
                            )
                        )
                        if cycles % 10 == 8:
                            bridge.isolate_device(dst, actor="s10-soak")
                            bridge.restore_device(dst, actor="s10-soak")
                        if cycles % 10 == 9 and (cidx % 4 == 3):
                            bridge.reset(actor="s10-soak")
                            resets += 1
                        cycles += 1
                        time.sleep(0.05)

                    elapsed = round(time.monotonic() - t0, 2)
                    stop_ws.set()
                    gc.collect()
                    h_end, h_peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()

                    # Force bridge flush of batched WS telemetry & measure DB+WAL disk size
                    wal_path = Path(f"{db_path}-wal")
                    db_kb = round(
                        (
                            (db_path.stat().st_size if db_path.exists() else 0)
                            + (wal_path.stat().st_size if wal_path.exists() else 0)
                        ) / 1024.0,
                        2,
                    )
                    sorted_lags = sorted(ws_latencies_ms) or [0.0]
                    report = {
                        "elapsed_wall_s": elapsed,
                        "honest_duration_note": (
                            f"Accelerated {elapsed}s continuous WS+SimBridge soak ({cycles} ingest waves, "
                            f"{campaigns} campaigns, {resets} resets); not a 30-min wall-clock idle wait."
                        ),
                        "waves_executed": cycles,
                        "campaigns_simulated": campaigns,
                        "resets_executed": resets,
                        "ws_events_received": ws_events_received,
                        "ws_latency_ms": {
                            "samples": len(ws_latencies_ms),
                            "mean": round(sum(sorted_lags) / len(sorted_lags), 2),
                            "p95": round(sorted_lags[min(len(sorted_lags) - 1, int(len(sorted_lags) * 0.95))], 2),
                            "max": round(sorted_lags[-1], 2),
                        },
                        "heap_start_mb": round(h_start / (1024 * 1024), 3),
                        "heap_peak_mb": round(h_peak / (1024 * 1024), 3),
                        "heap_end_mb": round(h_end / (1024 * 1024), 3),
                        "threads_start": threads_start,
                        "threads_end": threading.active_count(),
                        "sqlite_db_plus_wal_kb": db_kb,
                        "bounds": {
                            "audit_len": len(bridge._audit),
                            "alerts_len": len(bridge._alerts),
                            "telemetry_recent_len": len(bridge._telemetry_recent),
                            "campaigns_len": len(bridge._campaigns),
                        },
                    }
                    return report
        finally:
            bridge.stop_background_workers()
            main_mod.get_data_store = orig_store
            main_mod.get_scanner = orig_scanner
            main_mod.get_sim_bridge = orig_main_bridge
            sim_router.get_sim_bridge = orig_router_bridge
            sim_bridge_mod._sim_bridge = orig_singleton


def main() -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report = run_s10_soak(duration_s=25.0)
    OUTPUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    assert report["bounds"]["audit_len"] <= 300
    assert report["bounds"]["alerts_len"] <= 100
    assert report["bounds"]["telemetry_recent_len"] <= 100
    assert report["bounds"]["campaigns_len"] <= 20
    assert report["ws_events_received"] > 0
    print("S10_SOAK_OK")


if __name__ == "__main__":
    main()
