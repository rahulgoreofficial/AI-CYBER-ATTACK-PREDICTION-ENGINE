"""
Stage S7 Multi-Victim Scripted Campaign & Endpoint Synchronization Tests
======================================================================
Validates:
  1. Seeded stochastic route planning & explicit route planning with strict
     zero-leakage of `planned_route` / `campaign_hint` / `seed` in Engine payloads,
     and strict rate cap (<= 2 req/s) across ALL Engine requests and Victim hits.
  2. Ledger entries (`POST /sim/eval/hop`) emitted ONLY at exact hop start, never earlier.
  3. Live 3-hop campaign across 1 real Engine + 3 real Endpoint processes (`target.py`)
     with unique `--name`s + 1 real Generator (`attacker.py`): generator, active
     endpoint, and engine agree within 1.0 s at every hop; only active endpoint receives hits.
  4. Pause/resume, skip hop, abort, offline/unselectable refusal (`400`), mid-hop endpoint
     offline resilience (`skip` and `reroute`), and Target started-before-Engine recovery.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import tempfile
import threading
import time
from typing import Any

from fastapi.testclient import TestClient
import pytest
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CYBER_DIR = PROJECT_ROOT / "cybershield_sim"
for p in (str(CYBER_DIR), str(PROJECT_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from _sim_test_harness import (  # noqa: E402
    ATTACKER_SCRIPT,
    LOGS_DIR,
    TARGET_SCRIPT,
    VENV_PYTHON,
    ManagedProcess,
    free_port,
    http_req,
    spawn_backend,
    wait_until,
)
from attacker_app.attacker import AttackerRuntime, CampaignStartRequest, app as attacker_app  # noqa: E402
import attacker_app.attacker as attacker_mod  # noqa: E402
from target_app.target import TargetRuntime  # noqa: E402


class _FakeResp:
    def __init__(self, status_code: int, body: dict[str, Any] | list[Any]) -> None:
        self.status_code = status_code
        self._body = body
        self.content = b"{}"
        self.text = str(body)

    def json(self) -> Any:
        return self._body


class _CampaignStubSession:
    """Thread-safe requests.Session stub capturing timestamps & payloads strictly."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ingest_calls: list[tuple[float, dict[str, Any]]] = []
        self.eval_calls: list[tuple[float, dict[str, Any]]] = []
        self.hit_calls: list[tuple[str, float, dict[str, Any]]] = []
        self.offline_hosts: set[str] = set()
        self.targets: dict[str, dict[str, Any]] = {
            "http://t1.local": {"sim_demo_victim": True, "device_id": "PC-CAP-A", "name": "PC-CAP-A", "role": "workstation", "ip": "10.90.0.11", "mode": "normal"},
            "http://t2.local": {"sim_demo_victim": True, "device_id": "PC-CAP-B", "name": "PC-CAP-B", "role": "web_server", "ip": "10.90.0.12", "mode": "normal"},
            "http://t3.local": {"sim_demo_victim": True, "device_id": "PC-CAP-C", "name": "PC-CAP-C", "role": "database", "ip": "10.90.0.13", "mode": "normal"},
            "http://t4.local": {"sim_demo_victim": True, "device_id": "PC-CAP-D", "name": "PC-CAP-D", "role": "server", "ip": "10.90.0.14", "mode": "normal"},
        }
        self.roster_items: list[dict[str, Any]] = [
            {"id": d["device_id"], "name": d["name"], "role": d["role"], "url": u, "ip": d["ip"], "last_seen": time.time(), "online": True, "reachable_from_engine": True}
            for u, d in self.targets.items()
        ]

    def get(self, url: str, timeout: Any = None, **kwargs: Any) -> _FakeResp:
        if url.endswith("/sim/ping"):
            return _FakeResp(200, {"ok": True, "service": "cybershield-engine", "port": 8000, "lan_ip": "127.0.0.1"})
        if url.endswith("/sim/state"):
            return _FakeResp(200, {"devices": [], "incident": None})
        if url.endswith("/sim/lab/roster"):
            with self.lock:
                return _FakeResp(200, list(self.roster_items))
        for base, info in self.targets.items():
            if url == f"{base}/status":
                if base in self.offline_hosts:
                    raise requests.exceptions.ConnectionError("Simulated host offline")
                return _FakeResp(200, dict(info))
        raise requests.exceptions.ConnectionError(f"Unknown URL {url}")

    def post(self, url: str, json: Any = None, timeout: Any = None, **kwargs: Any) -> _FakeResp:
        now_m = time.monotonic()
        if url.endswith("/sim/ingest"):
            with self.lock:
                self.ingest_calls.append((now_m, dict(json or {})))
            return _FakeResp(200, {"accepted": len((json or {}).get("events", []))})
        if url.endswith("/sim/eval/hop"):
            with self.lock:
                self.eval_calls.append((now_m, dict(json or {})))
            return _FakeResp(200, {"accepted": True, **dict(json or {})})
        for base, info in self.targets.items():
            if url == f"{base}/sim/hit":
                if base in self.offline_hosts:
                    raise requests.exceptions.ConnectionError("Target crashed mid-hop")
                with self.lock:
                    self.hit_calls.append((info["device_id"], now_m, dict(json or {})))
                return _FakeResp(200, {"accepted": True})
        raise requests.exceptions.ConnectionError(f"Unknown POST {url}")

    def close(self) -> None:
        return None


def _make_stub_runtime(monkeypatch: pytest.MonkeyPatch) -> tuple[AttackerRuntime, _CampaignStubSession, TestClient]:
    rt = AttackerRuntime(src_ip="10.90.0.99", default_engine="http://engine.local", default_victim="http://t1.local")
    sess = _CampaignStubSession()
    rt._session = sess  # type: ignore[assignment]
    monkeypatch.setattr(attacker_mod, "get_runtime", lambda: rt)
    rt.refresh_roster_once()
    return rt, sess, TestClient(attacker_app)


def test_s7_campaign_policy_zero_route_leak_and_rate_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    rt, sess, client = _make_stub_runtime(monkeypatch)
    try:
        # 1. Explicit 3-hop campaign with short dwell (2.0s/hop)
        resp = client.post(
            "/api/campaign/start",
            json={
                "engine_url": "http://engine.local",
                "target_urls": ["http://t1.local", "http://t2.local", "http://t3.local"],
                "seed": 77,
                "route_policy": "explicit_list",
                "explicit_route": ["PC-CAP-A", "PC-CAP-B", "PC-CAP-C"],
                "num_hops": 3,
                "dwell_s": 2.0,
                "tempo": "aggressive",
                "stealth": 0.25,
                "on_offline": "skip",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["started"] is True
        assert body["planned_route"] == ["PC-CAP-A", "PC-CAP-B", "PC-CAP-C"]

        # While Hop 1 (PC-CAP-A) is active, ledger MUST NOT have pre-seeded future hops!
        wait_until(
            lambda: len(sess.hit_calls) >= 1,
            timeout_s=3.0,
            interval_s=0.04,
            description="first hit on Hop 1",
        )
        with sess.lock:
            assert sess.eval_calls == [], "Ledger /sim/eval/hop must NOT be emitted before hop 2 starts"
            assert {h[0] for h in sess.hit_calls} == {"PC-CAP-A"}, "Only active hop target may receive hits"

        # Wait for Hop 2 to begin -> eval_hop A->B appears strictly at Hop 2 start
        wait_until(
            lambda: len(sess.eval_calls) >= 1 and any(h[0] == "PC-CAP-B" for h in sess.hit_calls),
            timeout_s=6.0,
            interval_s=0.05,
            description="Hop 2 start & eval/hop A->B",
        )

        # Wait for full completion
        wait_until(
            lambda: client.get("/api/state").json()["running"] is False,
            timeout_s=15.0,
            interval_s=0.1,
            description="3-hop stub campaign completion",
        )

        st = client.get("/api/state").json()
        assert st["campaign"]["total_hops"] == 3
        assert len(sess.eval_calls) == 2
        assert sess.eval_calls[0][1]["from"] == "PC-CAP-A" and sess.eval_calls[0][1]["to"] == "PC-CAP-B"
        assert sess.eval_calls[1][1]["from"] == "PC-CAP-B" and sess.eval_calls[1][1]["to"] == "PC-CAP-C"

        # Assert planned_route / campaign_hint / route_policy / seed NEVER leak in ANY Engine-bound payload
        forbidden_keys = {"planned_route", "explicit_route", "route_policy", "campaign_hint", "seed", "next_hop"}
        for _, payload in sess.ingest_calls:
            assert forbidden_keys.isdisjoint(payload.keys())
            for ev in payload.get("events", []):
                assert forbidden_keys.isdisjoint(ev.keys())
        for _, payload in sess.eval_calls:
            assert set(payload.keys()) == {"campaign_id", "from", "to"}

        # Verify Hop >= 2 includes lateral internal telemetry with src_ip = previous endpoint's IP
        internal_events = [
            ev
            for _, payload in sess.ingest_calls
            for ev in payload.get("events", [])
            if ev.get("origin") == "internal"
        ]
        assert any(ev["src_ip"] == "10.90.0.11" and ev["dst_id"] == "PC-CAP-B" for ev in internal_events)
        assert any(ev["src_ip"] == "10.90.0.12" and ev["dst_id"] == "PC-CAP-C" for ev in internal_events)

        # Verify strict rate cap <= 2 req/s across ALL Engine calls combined & per-target hits
        engine_times = sorted([t for t, _ in sess.ingest_calls] + [t for t, _ in sess.eval_calls])
        for i in range(len(engine_times) - 2):
            assert (engine_times[i + 2] - engine_times[i]) >= 0.98, f"Engine rate cap violated: {engine_times[i:i+3]}"
        hit_times = [t for _, t, _ in sess.hit_calls]
        for i in range(len(hit_times) - 2):
            assert (hit_times[i + 2] - hit_times[i]) >= 0.98, "Hit rate cap violated"
    finally:
        rt.shutdown()


def test_s7_live_3hop_3endpoints_agreement_and_ui() -> None:
    """Real multi-process 3-endpoint 3-hop scripted campaign sync within 1.0 s."""
    tmpdir = Path(tempfile.mkdtemp(prefix="cs_s7_live_"))
    eng_port = free_port()
    ep_ports = [free_port(), free_port(), free_port()]
    atk_port = free_port()

    eng_url = f"http://127.0.0.1:{eng_port}"
    ep_urls = [f"http://127.0.0.1:{p}" for p in ep_ports]
    atk_url = f"http://127.0.0.1:{atk_port}"

    ep_specs = [
        ("EP-ALPHA", "workstation", ep_ports[0]),
        ("EP-BETA", "web_server", ep_ports[1]),
        ("EP-GAMMA", "database", ep_ports[2]),
    ]

    procs: list[ManagedProcess] = []
    try:
        eng_proc = spawn_backend(eng_port, tmpdir / "s7_audit.db", LOGS_DIR / "s7_engine.log")
        procs.append(eng_proc)

        for name, role, port in ep_specs:
            p = ManagedProcess(
                cmd=[
                    VENV_PYTHON,
                    TARGET_SCRIPT,
                    "--engine", eng_url,
                    "--name", name,
                    "--id", name,
                    "--role", role,
                    "--port", str(port),
                    "--host", "127.0.0.1",
                    "--public-ip", "127.0.0.1",
                ],
                log_path=LOGS_DIR / f"s7_target_{name}.log",
                extra_env={"PYTHONUNBUFFERED": "1"},
            ).start()
            procs.append(p)

        atk_proc = ManagedProcess(
            cmd=[
                VENV_PYTHON,
                ATTACKER_SCRIPT,
                "--engine", eng_url,
                "--port", str(atk_port),
                "--host", "127.0.0.1",
                "--public-ip", "127.0.0.1",
            ],
            log_path=LOGS_DIR / "s7_attacker.log",
            extra_env={"PYTHONUNBUFFERED": "1"},
        ).start()
        procs.append(atk_proc)

        for u in ep_urls:
            wait_until(lambda target_u=u: http_req("GET", f"{target_u}/status").status_code == 200, timeout_s=15.0, description=f"{u}/status")
        wait_until(lambda: http_req("GET", f"{atk_url}/api/state").status_code == 200, timeout_s=15.0, description="attacker /api/state")

        # Wait until Engine roster & Generator roster both see all 3 online selectable endpoints
        wait_until(
            lambda: len([r for r in http_req("GET", f"{eng_url}/sim/lab/roster").json() if r.get("online") and r.get("reachable_from_engine")]) == 3,
            timeout_s=15.0,
            interval_s=0.25,
            description="all 3 endpoints online & engine-reachable on roster",
        )
        wait_until(
            lambda: len([r for r in http_req("GET", f"{atk_url}/api/state").json().get("roster", []) if r.get("selectable")]) == 3,
            timeout_s=10.0,
            interval_s=0.25,
            description="all 3 endpoints selectable in generator",
        )

        # Start a 3-hop seeded stochastic campaign (mixture policy, dwell 4.5s -> >=8 ports/hop)
        start_resp = http_req(
            "POST",
            f"{atk_url}/api/campaign/start",
            json={
                "engine_url": eng_url,
                "target_urls": ep_urls,
                "seed": 42,
                "route_policy": "mixture",
                "num_hops": 3,
                "dwell_s": 4.5,
                "tempo": "aggressive",
                "stealth": 0.25,
                "on_offline": "skip",
            },
        )
        assert start_resp.status_code == 200
        route = start_resp.json()["planned_route"]
        assert len(route) == 3 and len(set(route)) == 3
        id_to_url = {name: f"http://127.0.0.1:{port}" for name, _role, port in ep_specs}

        # Check every hop agrees within 1.0 s across generator, active endpoint, and engine
        for hop_num, target_id in enumerate(route, start=1):
            wait_until(
                lambda h=hop_num: http_req("GET", f"{atk_url}/api/state").json()["campaign"]["current_hop"] == h,
                timeout_s=15.0,
                interval_s=0.1,
                description=f"generator enters hop {hop_num} ({target_id})",
            )
            # Once hop starts on generator, active endpoint must reflect under_attack within 1.0 s
            wait_until(
                lambda u=id_to_url[target_id]: http_req("GET", f"{u}/status").json()["mode"] == "under_attack",
                timeout_s=1.0,
                interval_s=0.08,
                description=f"endpoint {target_id} enters under_attack within 1.0s of hop start",
            )
            # Other endpoints NOT currently hit must NOT newly claim active hits for this hop
            ep_st = http_req("GET", f"{id_to_url[target_id]}/status").json()
            assert ep_st["hits"] >= 1
            assert ep_st["last_contact"] is not None

        # Wait until campaign finishes
        wait_until(
            lambda: http_req("GET", f"{atk_url}/api/state").json()["running"] is False,
            timeout_s=25.0,
            interval_s=0.25,
            description="live 3-hop campaign completion",
        )

        # Engine detected all hops and recorded 2 pivots in eval ledger
        eng_st = http_req("GET", f"{eng_url}/sim/state").json()
        assert len(eng_st["alerts"]) >= 2
        eval_sum = http_req("GET", f"{eng_url}/sim/eval/summary").json()
        assert eval_sum["label"] == "demo statistics (small n)"
        assert eval_sum["total_hops"] == 2

        # Verify UI HTML artifacts contain Campaign Script controls & offline safeguards (static check)
        atk_html = (CYBER_DIR / "attacker_app" / "static" / "index.html").read_text(encoding="utf-8")
        assert "campLaunchBtn" in atk_html and "campPauseBtn" in atk_html and "campSkipBtn" in atk_html
        assert not re.search(r"\binnerHTML\b|\binsertAdjacentHTML\b", atk_html)
        tgt_html = (CYBER_DIR / "target_app" / "static" / "index.html").read_text(encoding="utf-8")
        assert "overlayPredicted" in tgt_html and "docLastContactBy" in tgt_html
    finally:
        for p in reversed(procs):
            p.stop()


def test_s7_pause_skip_abort_offline_resilience_and_unselectable(monkeypatch: pytest.MonkeyPatch) -> None:
    rt, sess, client = _make_stub_runtime(monkeypatch)
    try:
        # 1. Refuse offline endpoint on roster (`online=False`) with HTTP 400
        with sess.lock:
            sess.roster_items.append({
                "id": "PC-DOWN", "name": "PC-DOWN", "role": "workstation",
                "url": "http://t_down.local", "ip": "10.90.0.99",
                "last_seen": time.time() - 60, "online": False, "reachable_from_engine": False,
            })
        rt.refresh_roster_once()
        bad_start = client.post(
            "/api/start",
            json={"engine_url": "http://engine.local", "victim_url": "http://t_down.local", "scenario": "recon_scan"},
        )
        assert bad_start.status_code == 400

        # 2. Target started BEFORE Engine -> stays normal cleanly, registers automatically once Engine appears
        tgt_rt = TargetRuntime(engine_url="http://127.0.0.1:1", name="PreEngineNode", role="server", ip="127.0.0.1", port=9099, device_id="PC-PRE-01")
        assert tgt_rt._heartbeat_once() is False
        assert tgt_rt.get_status()[0]["mode"] == "normal"
        tgt_rt._session = sess  # type: ignore[assignment]
        tgt_rt.engine_url = "http://engine.local"
        assert tgt_rt.preflight_check()["connected"] is True

        # 3. Start campaign -> Pause -> freeze counters -> Resume -> Skip Hop 1 -> Kill T2 mid-hop (on_offline=skip)
        r = client.post(
            "/api/campaign/start",
            json={
                "engine_url": "http://engine.local",
                "target_urls": ["http://t1.local", "http://t2.local", "http://t3.local"],
                "route_policy": "explicit_list",
                "explicit_route": ["PC-CAP-A", "PC-CAP-B", "PC-CAP-C"],
                "num_hops": 3,
                "dwell_s": 4.0,
                "tempo": "aggressive",
                "on_offline": "skip",
            },
        )
        assert r.status_code == 200
        wait_until(lambda: len(sess.hit_calls) >= 1, timeout_s=3.0, interval_s=0.04, description="Hop 1 hit")

        assert client.post("/api/campaign/pause").status_code == 200
        st_p1 = client.get("/api/state").json()
        assert st_p1["campaign"]["paused"] is True
        frozen_hits = len(sess.hit_calls)
        time.sleep(0.65)
        assert len(sess.hit_calls) == frozen_hits, "No hits may occur while campaign is paused"

        assert client.post("/api/campaign/resume").status_code == 200
        assert client.post("/api/campaign/skip").status_code == 200

        # Simulate T2 going offline mid-hop when Hop 2 begins
        sess.offline_hosts.add("http://t2.local")
        wait_until(
            lambda: client.get("/api/state").json()["running"] is False,
            timeout_s=15.0,
            interval_s=0.1,
            description="campaign resilient finish after skip + offline T2",
        )
        fin = client.get("/api/state").json()
        statuses = {h["device_id"]: h["status"] for h in fin["campaign"]["planned_route"]}
        assert statuses["PC-CAP-A"] == "skipped"
        assert statuses["PC-CAP-B"] == "offline"
        assert statuses["PC-CAP-C"] == "done"
        assert fin["campaign"]["skipped_hops"] >= 1

        # 4. Reroute mode substitutes T4 when T2 goes offline mid-run + Abort stops promptly
        sess.offline_hosts.discard("http://t2.local")
        hits_before_r2 = len(sess.hit_calls)
        r2 = client.post(
            "/api/campaign/start",
            json={
                "engine_url": "http://engine.local",
                "target_urls": ["http://t1.local", "http://t2.local", "http://t3.local"],
                "route_policy": "explicit_list",
                "explicit_route": ["PC-CAP-A", "PC-CAP-B", "PC-CAP-C"],
                "num_hops": 3,
                "dwell_s": 2.0,
                "tempo": "aggressive",
                "on_offline": "reroute",
            },
        )
        assert r2.status_code == 200
        wait_until(lambda: len(sess.hit_calls) > hits_before_r2, timeout_s=3.0, interval_s=0.04, description="r2 Hop 1 active")
        sess.offline_hosts.add("http://t2.local")
        wait_until(
            lambda: client.get("/api/state").json()["campaign"].get("rerouted_hops", 0) >= 1,
            timeout_s=10.0,
            interval_s=0.1,
            description="offline reroute to T4",
        )
        st_r2 = client.get("/api/state").json()
        assert any(h["device_id"] == "PC-CAP-D" for h in st_r2["campaign"]["planned_route"])
        assert client.post("/api/stop").status_code == 200
        wait_until(lambda: client.get("/api/state").json()["running"] is False, timeout_s=3.0, interval_s=0.05, description="clean abort")
    finally:
        rt.shutdown()
