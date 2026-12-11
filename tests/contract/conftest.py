"""Shared offline fixtures and mock-backed HTTP bridge for Stage S0 contract tests."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
import pytest
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
TARGET_DIR = PROJECT_ROOT / "cybershield_sim" / "target_app"
ATTACKER_DIR = PROJECT_ROOT / "cybershield_sim" / "attacker_app"
MOCK_ENGINE_DIR = PROJECT_ROOT / "cybershield_sim" / "mock_engine"

for _p in (PROJECT_ROOT, TARGET_DIR, ATTACKER_DIR, MOCK_ENGINE_DIR):
    _sp = str(_p)
    if _sp not in sys.path:
        sys.path.insert(0, _sp)

from backend.app.routers import sim as sim_router  # noqa: E402
from backend.app.services import sim_bridge as sim_bridge_mod  # noqa: E402
from backend.app.services.sim_bridge import SimBridge  # noqa: E402
import attacker as attacker_mod  # noqa: E402
import mock_engine as mock_engine_mod  # noqa: E402
import target as target_mod  # noqa: E402


class _MockHTTPResponse:
    """Minimal requests.Response-compatible wrapper around a FastAPI TestClient call."""

    def __init__(self, status_code: int, body_bytes: bytes, headers: dict[str, str]) -> None:
        self.status_code = status_code
        self.content = body_bytes
        self.text = body_bytes.decode("utf-8", errors="replace")
        self.headers = headers

    def json(self) -> Any:
        return json.loads(self.text) if self.text else None


class OfflineHostRouter:
    """In-process HTTP router dispatching configured hostnames to TestClients."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._routes: dict[str, Callable[[str, str, Any], _MockHTTPResponse]] = {}

    def register_client(self, base_url: str, client: TestClient) -> None:
        host = urlsplit(base_url).netloc.lower()

        def _dispatch(method: str, path_qs: str, json_body: Any) -> _MockHTTPResponse:
            kwargs: dict[str, Any] = {}
            if json_body is not None:
                kwargs["json"] = json_body
            resp = client.request(method, path_qs, **kwargs)
            return _MockHTTPResponse(resp.status_code, resp.content, dict(resp.headers))

        with self._lock:
            self._routes[host] = _dispatch

    def register_handler(
        self,
        base_url: str,
        fn: Callable[[str, str, Any], _MockHTTPResponse],
    ) -> None:
        host = urlsplit(base_url).netloc.lower()
        with self._lock:
            self._routes[host] = fn

    def request(self, method: str, url: str, timeout: Any = None, **kwargs: Any) -> _MockHTTPResponse:
        parsed = urlsplit(url)
        host = parsed.netloc.lower()
        path_qs = parsed.path or "/"
        if parsed.query:
            path_qs = f"{path_qs}?{parsed.query}"
        with self._lock:
            handler = self._routes.get(host)
        if handler is None:
            raise requests.exceptions.ConnectionError(f"Offline router: refused connection to {host}")
        return handler(method.upper(), path_qs, kwargs.get("json"))


class OfflineSession:
    """Offline drop-in replacement for requests.Session routed through OfflineHostRouter."""

    def __init__(self, router: OfflineHostRouter) -> None:
        self._router = router
        self.trust_env = False
        self.proxies: dict[str, str] = {}

    def get(self, url: str, timeout: Any = None, **kwargs: Any) -> _MockHTTPResponse:
        return self._router.request("GET", url, timeout=timeout, **kwargs)

    def post(self, url: str, timeout: Any = None, **kwargs: Any) -> _MockHTTPResponse:
        return self._router.request("POST", url, timeout=timeout, **kwargs)

    def request(self, method: str, url: str, timeout: Any = None, **kwargs: Any) -> _MockHTTPResponse:
        return self._router.request(method, url, timeout=timeout, **kwargs)

    def close(self) -> None:
        return None


def poll_until(predicate: Callable[[], Any], timeout_s: float = 5.0, interval_s: float = 0.05) -> Any:
    """Poll predicate until truthy or raise AssertionError without fixed-duration guesswork."""
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            res = predicate()
            if res:
                return res
        except Exception as exc:
            last_exc = exc
        time.sleep(interval_s)
    raise AssertionError(f"Condition timed out after {timeout_s:.1f}s (last_exc={last_exc!r})")


@pytest.fixture()
def offline_router() -> OfflineHostRouter:
    router = OfflineHostRouter()
    non_victim = FastAPI()

    @non_victim.get("/status")
    def _plain_status() -> JSONResponse:
        return JSONResponse(status_code=200, content={"ok": True, "service": "generic-web"})

    router.register_client("http://nonvictim.local", TestClient(non_victim))
    return router


@pytest.fixture()
def engine_env(tmp_path: Path, offline_router: OfflineHostRouter, monkeypatch: pytest.MonkeyPatch):
    """Isolated SimBridge + /sim router mounted on FastAPI TestClient (no disk pollution)."""
    db_path = tmp_path / "contract_audit.db"
    bridge = SimBridge(db_path=db_path, rng_seed=42)

    app = FastAPI()
    app.include_router(sim_router.router)

    monkeypatch.setattr(sim_router, "get_sim_bridge", lambda: bridge)
    monkeypatch.setattr(sim_bridge_mod, "_sim_bridge", bridge)
    monkeypatch.setattr(
        sim_bridge_mod,
        "_direct_http",
        lambda method, url, timeout=2.0, **kw: offline_router.request(method, url, timeout=timeout, **kw),
    )

    with TestClient(app) as client:
        offline_router.register_client("http://engine.local", client)
        yield bridge, client, offline_router

    bridge.stop_background_workers()


@pytest.fixture()
def mock_engine_env(offline_router: OfflineHostRouter, monkeypatch: pytest.MonkeyPatch):
    """Standalone mock_engine.py FastAPI app mounted in-process."""
    state = mock_engine_mod.MockEngineState()
    monkeypatch.setattr(mock_engine_mod, "engine_state", state)
    with TestClient(mock_engine_mod.app) as client:
        offline_router.register_client("http://mock-engine.local", client)
        yield state, client, offline_router


@pytest.fixture()
def target_env(engine_env, offline_router: OfflineHostRouter, monkeypatch: pytest.MonkeyPatch):
    """Isolated TargetRuntime wired to in-process engine_env (without starting background loops unnecessarily)."""
    _bridge, _eng_client, _ = engine_env
    rt = target_mod.TargetRuntime(
        engine_url="http://engine.local",
        name="PC-CONTRACT-01",
        role="workstation",
        ip="10.99.0.10",
        port=9001,
        device_id="PC-CONTRACT-01",
    )
    rt._session = OfflineSession(offline_router)
    monkeypatch.setattr(target_mod, "runtime", rt)
    monkeypatch.setattr(target_mod, "get_runtime", lambda: rt)

    # Mount routes directly on an isolated FastAPI app to keep lifespan completely deterministic
    test_app = FastAPI()
    test_app.add_exception_handler(target_mod.RequestValidationError, target_mod.validation_exception_handler)
    test_app.add_api_route("/status", target_mod.status, methods=["GET"])
    test_app.add_api_route("/sim/hit", target_mod.sim_hit, methods=["POST"])
    test_app.add_api_route("/control/isolate", target_mod.control_isolate, methods=["POST"])
    test_app.add_api_route("/control/restore", target_mod.control_restore, methods=["POST"])
    test_app.add_api_route("/api/test-engine", target_mod.api_test_engine, methods=["POST"])
    test_app.add_api_route("/events", target_mod.events, methods=["GET"])

    with TestClient(test_app) as client:
        offline_router.register_client("http://target.local", client)
        yield rt, client

    rt.stop_heartbeat()


@pytest.fixture()
def attacker_env(engine_env, target_env, offline_router: OfflineHostRouter, monkeypatch: pytest.MonkeyPatch):
    """Isolated AttackerRuntime wired to in-process engine_env and target_env."""
    rt = attacker_mod.AttackerRuntime(
        src_ip="10.99.0.99",
        default_engine="http://engine.local",
        default_victim="http://target.local",
    )
    rt._session = OfflineSession(offline_router)
    monkeypatch.setattr(attacker_mod, "runtime", rt)
    monkeypatch.setattr(attacker_mod, "get_runtime", lambda: rt)

    test_app = FastAPI()
    test_app.add_exception_handler(attacker_mod.RequestValidationError, attacker_mod.validation_exception_handler)
    test_app.add_api_route("/api/config", attacker_mod.api_config, methods=["GET"])
    test_app.add_api_route("/api/state", attacker_mod.api_state, methods=["GET"])
    test_app.add_api_route("/api/probe", attacker_mod.api_probe, methods=["POST"])
    test_app.add_api_route("/api/test-engine", attacker_mod.api_test_engine, methods=["POST"])
    test_app.add_api_route("/api/start", attacker_mod.api_start, methods=["POST"])
    test_app.add_api_route("/api/stop", attacker_mod.api_stop, methods=["POST"])
    test_app.add_api_route("/events", attacker_mod.events, methods=["GET"])

    with TestClient(test_app) as client:
        yield rt, client

    rt.shutdown()
