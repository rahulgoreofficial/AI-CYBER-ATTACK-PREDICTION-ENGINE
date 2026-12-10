"""End-to-end, rate-limit, and engine-restart resilience tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
import time
import pytest

from conftest import (
    ATTACKER_PY,
    MOCK_ENGINE_PY,
    TARGET_PY,
    get_free_port,
    http as requests,
    spawn_service,
    terminate_process,
    wait_http_ready,
)


def _poll_until(fn, timeout: float, interval: float = 0.2):
    deadline = time.monotonic() + timeout
    last_val = None
    while time.monotonic() < deadline:
        last_val = fn()
        if last_val:
            return last_val
        time.sleep(interval)
    return last_val


def test_e2e_recon_burst_killchain_and_ratelimit():
    eng_port = get_free_port()
    tgt_port = get_free_port()
    atk_port = get_free_port()
    proxy_port = get_free_port()

    eng_url = f"http://127.0.0.1:{eng_port}"
    tgt_url = f"http://127.0.0.1:{tgt_port}"
    atk_url = f"http://127.0.0.1:{atk_port}"
    proxy_url = f"http://127.0.0.1:{proxy_port}"

    ingest_timestamps: list[float] = []
    ts_lock = threading.Lock()

    class RecordingEngineProxy(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def _forward(self, method: str):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            if method == "POST" and self.path == "/sim/ingest":
                with ts_lock:
                    ingest_timestamps.append(time.monotonic())
            resp = requests.request(
                method,
                f"{eng_url}{self.path}",
                data=body if body else None,
                headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
                timeout=3,
            )
            self.send_response(resp.status_code)
            self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
            self.end_headers()
            self.wfile.write(resp.content)

        def do_GET(self):
            self._forward("GET")

        def do_POST(self):
            self._forward("POST")

    proxy_srv = ThreadingHTTPServer(("127.0.0.1", proxy_port), RecordingEngineProxy)
    proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    proxy_thread.start()

    p_eng = spawn_service([sys.executable, str(MOCK_ENGINE_PY), "--host", "127.0.0.1", "--port", str(eng_port)], MOCK_ENGINE_PY.parent)
    p_tgt = spawn_service(
        [
            sys.executable,
            str(TARGET_PY),
            "--host", "127.0.0.1",
            "--port", str(tgt_port),
            "--engine", eng_url,
            "--name", "E2E-Target",
            "--role", "workstation",
            "--public-ip", "127.0.0.1",
        ],
        TARGET_PY.parent,
    )
    p_atk = spawn_service(
        [
            sys.executable,
            str(ATTACKER_PY),
            "--host", "127.0.0.1",
            "--port", str(atk_port),
            "--engine", proxy_url,
            "--victim", tgt_url,
            "--public-ip", "127.0.0.1",
        ],
        ATTACKER_PY.parent,
    )

    try:
        wait_http_ready(f"{eng_url}/sim/state")
        wait_http_ready(f"{tgt_url}/status")
        wait_http_ready(f"{atk_url}/api/state")

        # Wait for target initial heartbeat registration on engine
        target_id = requests.get(f"{tgt_url}/status", timeout=2).json()["device_id"]
        assert _poll_until(
            lambda: any(d["id"] == target_id for d in requests.get(f"{eng_url}/sim/state", timeout=2).json()["devices"]),
            timeout=5.0,
        )

        # ── 1. RECON_SCAN + Rate Limit + Isolate + Restore ────────────────────
        r_start = requests.post(
            f"{atk_url}/api/start",
            json={"engine_url": proxy_url, "victim_url": tgt_url, "scenario": "recon_scan"},
            timeout=3,
        )
        assert r_start.status_code == 200

        # Within 8 s assert PORT_SCAN_PATTERN incident & target under_attack
        inc = _poll_until(
            lambda: (
                lambda s: s["incident"] if s.get("incident") and s["incident"].get("pattern") == "PORT_SCAN_PATTERN" else None
            )(requests.get(f"{eng_url}/sim/state", timeout=2).json()),
            timeout=8.0,
        )
        assert inc is not None, "Expected PORT_SCAN_PATTERN within 8 s"

        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "under_attack",
            timeout=3.0,
        )

        # Let a few more ingest timestamps accumulate while running, then isolate target
        time.sleep(1.5)
        r_iso = requests.post(f"{eng_url}/sim/isolate/{target_id}", timeout=3)
        assert r_iso.status_code == 200

        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "isolated",
            timeout=3.0,
        ), "Target did not become isolated within 3 s"

        # Attacker log should record refused/isolated/quarantined within 3 s
        has_refused = _poll_until(
            lambda: any(
                any(w in entry["msg"].lower() for w in ("refused", "isolated", "quarantined"))
                for entry in requests.get(f"{atk_url}/api/state", timeout=2).json()["log"]
            ),
            timeout=3.5,
        )
        assert has_refused, "Attacker log did not contain refused/isolated message"

        # Verify recon_scan rate limit: NEVER more than 2 /sim/ingest calls per 1.0s window
        # Let recon_scan run to completion so we check the full trace!
        assert _poll_until(
            lambda: not requests.get(f"{atk_url}/api/state", timeout=2).json()["running"],
            timeout=25.0,
            interval=0.25,
        )
        with ts_lock:
            stamps = list(ingest_timestamps)
        assert len(stamps) == 30, f"Expected 30 ingest events in recon_scan, got {len(stamps)}"
        for i, t0 in enumerate(stamps):
            in_1s = sum(1 for t in stamps if t0 <= t < t0 + 1.0)
            assert in_1s <= 2, f"Rate limit violated: {in_1s} /sim/ingest calls in 1s starting at idx {i}"

        # Restore via engine -> assert target returns to normal within 3 s
        assert requests.post(f"{eng_url}/sim/restore-all", timeout=2).status_code == 200
        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "normal",
            timeout=3.0,
        ), "Target did not return to normal within 3 s after restore-all"

        # ── 2. BURST (expect HIGH_RATE_BURST) ─────────────────────────────────
        assert requests.post(f"{eng_url}/sim/reset", timeout=2).status_code == 200
        assert requests.post(f"{tgt_url}/control/restore", timeout=2).status_code == 200

        assert requests.post(
            f"{atk_url}/api/start",
            json={"engine_url": eng_url, "victim_url": tgt_url, "scenario": "burst"},
            timeout=3,
        ).status_code == 200

        burst_inc = _poll_until(
            lambda: (
                lambda s: s["incident"] if s.get("incident") and s["incident"].get("pattern") == "HIGH_RATE_BURST" else None
            )(requests.get(f"{eng_url}/sim/state", timeout=2).json()),
            timeout=5.0,
        )
        assert burst_inc is not None, "Expected HIGH_RATE_BURST on engine"
        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "under_attack",
            timeout=3.0,
        )

        requests.post(f"{atk_url}/api/stop", timeout=2)
        assert _poll_until(
            lambda: not requests.get(f"{atk_url}/api/state", timeout=2).json()["running"],
            timeout=4.0,
        )

        # ── 3. KILLCHAIN (expect detection + phase names observed in /status) ─
        assert requests.post(f"{eng_url}/sim/reset", timeout=2).status_code == 200
        assert requests.post(f"{tgt_url}/control/restore", timeout=2).status_code == 200

        assert requests.post(
            f"{atk_url}/api/start",
            json={"engine_url": eng_url, "victim_url": tgt_url, "scenario": "killchain"},
            timeout=3,
        ).status_code == 200

        observed_phases: set[str] = set()
        kc_detected = False
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            t_st = requests.get(f"{tgt_url}/status", timeout=2).json()
            if t_st.get("phase"):
                observed_phases.add(str(t_st["phase"]))
            if not kc_detected:
                e_st = requests.get(f"{eng_url}/sim/state", timeout=2).json()
                if e_st.get("incident") and e_st["incident"].get("pattern") == "PORT_SCAN_PATTERN":
                    kc_detected = True
            a_st = requests.get(f"{atk_url}/api/state", timeout=2).json()
            if not a_st["running"] and len(observed_phases) >= 4:
                break
            time.sleep(0.35)

        assert kc_detected, "Killchain did not trigger engine detection"
        assert observed_phases >= {"Recon", "Enumeration", "Exploitation", "Persistence", "Exfiltration"}, (
            f"Missing killchain phases on target /status: {observed_phases}"
        )

        # ── 4. Engine restart resilience while Target is isolated ─────────────
        requests.post(f"{tgt_url}/control/restore", timeout=2)
        requests.post(f"{eng_url}/sim/isolate/{target_id}", timeout=2)
        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "isolated",
            timeout=3.0,
        )
        terminate_process(p_eng)
        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["engine_connected"] is False,
            timeout=4.0,
        )
        # Must KEEP isolated state while engine is unreachable (never flip to normal!)
        assert requests.get(f"{tgt_url}/status", timeout=2).json()["mode"] == "isolated"

        # Restart engine -> target must recover connection automatically
        p_eng = spawn_service([sys.executable, str(MOCK_ENGINE_PY), "--host", "127.0.0.1", "--port", str(eng_port)], MOCK_ENGINE_PY.parent)
        wait_http_ready(f"{eng_url}/sim/state")
        assert _poll_until(
            lambda: requests.get(f"{tgt_url}/status", timeout=2).json()["engine_connected"] is True,
            timeout=5.0,
        )
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        terminate_process(p_atk)
        terminate_process(p_tgt)
        terminate_process(p_eng)
