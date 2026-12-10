"""
CyberShield AI — Target Device Simulator (Device B)
====================================================
Pure visual & HTTP telemetry simulation app representing a monitored target
device on an authorized LAN demo. Performs NO real scanning, file access,
firewall changes, or shell execution.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
import requests
import uvicorn


VALID_ROLES = {"workstation", "server", "web_server", "database", "iot", "mobile"}
VALID_STATES = {"normal", "under_attack", "predicted", "isolated"}
UNDER_ATTACK_TTL_SECONDS = 4.0
HEARTBEAT_INTERVAL_SECONDS = 1.5
BACKOFF_SCHEDULE_SECONDS = (1.0, 2.0, 3.0)
HTTP_TIMEOUT = (2.0, 3.0)

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
STATIC_INDEX_PATH = BASE_DIR / "static" / "index.html"


def default_engine_url() -> str:
    raw = os.environ.get("CYBERSHIELD_ENGINE_URL", "http://127.0.0.1:8000").strip()
    try:
        return validate_http_url(raw)
    except Exception:
        return "http://127.0.0.1:8000"


def build_human_device_id(explicit_id: str | None, name: str, port: int) -> str:
    """Build a readable, stable device ID (preferring explicit --id, then --name)."""
    if explicit_id and explicit_id.strip():
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", explicit_id.strip()).strip("-")
        if cleaned:
            return cleaned[:64]
    cleaned_name = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-")
    base = cleaned_name or f"PC-{socket.gethostname()}"
    base = base[:48]
    if port != 9001:
        return f"{base}-{port}"
    return base


def _classify_http_failure(
    *,
    exc: Exception | None = None,
    status_code: int | None = None,
    body_text: str = "",
) -> tuple[str, str]:
    """Return (short_reason, actionable_hint) for connection or HTTP errors."""
    if exc is not None:
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return (
                "ConnectTimeout",
                "TCP connect timed out. Ensure the main backend runs with --host 0.0.0.0 --port 8000 and Windows Firewall allows TCP 8000 (port 8100 is only mock_engine).",
            )
        if isinstance(exc, (requests.exceptions.ReadTimeout, requests.exceptions.Timeout)):
            return (
                "ReadTimeout",
                "Engine accepted connection but timed out replying. Check backend console and proxy settings.",
            )
        if isinstance(exc, requests.exceptions.ConnectionError):
            msg = str(exc)
            if "10061" in msg or "refused" in msg.lower():
                return (
                    "ConnectionRefused",
                    f"Nothing is listening at {body_text or 'Engine URL'} (connection refused). Your main backend is usually on port 8000 (8100 is mock_engine). Change Engine URL.",
                )
            return (
                "ConnectionError",
                "Network error reaching Engine URL. Check LAN IP, Wi-Fi/hotspot subnet, and http://<engine-ip>:8000.",
            )
        return (
            type(exc).__name__,
            "Unexpected error calling Engine URL. Verify http://<engine-ip>:8000 and restart if needed.",
        )

    code = status_code or 0
    lower_body = body_text.lower()
    if code == 400 and ("direct ip" in lower_body or "proxy" in lower_body):
        return (
            "HTTP 400 (ProxyRejected)",
            "System HTTP proxy rejected direct LAN/loopback IP. Do not pass --proxy for local/LAN traffic.",
        )
    if code == 404:
        return (
            "HTTP 404 (WrongService)",
            "Route /sim/* returned 404. Engine URL likely points to the wrong port/app; use the main backend on port 8000.",
        )
    if code == 422:
        return (
            "HTTP 422 (ValidationError)",
            "Engine rejected telemetry/registration schema (HTTP 422). Check backend version.",
        )
    if code >= 500:
        return (
            f"HTTP {code} (ServerError)",
            "Main backend returned an internal error. Inspect backend terminal logs.",
        )
    return (
        f"HTTP {code}",
        "Engine returned a non-200 status. Verify Engine URL points to main backend on port 8000.",
    )


def detect_local_ip() -> str:
    """Detect primary LAN IP via UDP connect trick (no packets sent), fallback 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        return ip or "127.0.0.1"
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def validate_http_url(raw: str) -> str:
    """Validate URL starts with http:// or https://, strip trailing slash, reject credentials."""
    cleaned = raw.strip().rstrip("/")
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        raise ValueError("URL must start with http:// or https://")
    parsed = urlsplit(cleaned)
    if not parsed.netloc or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must be valid and must not contain credentials")
    return cleaned


class HitRequest(BaseModel):
    attacker: str = Field(..., min_length=1, max_length=128)
    scenario: str = Field(..., min_length=1, max_length=64)
    progress: str = Field(..., max_length=256)
    phase: str | None = Field(default=None, max_length=128)
    detail: str | None = Field(default=None, max_length=512)


class TargetRuntime:
    """Thread-safe runtime state and heartbeat manager for Target Device app."""

    def __init__(
        self,
        engine_url: str,
        name: str,
        role: str,
        ip: str,
        port: int,
        device_id: str | None = None,
        proxy: str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.engine_url = validate_http_url(engine_url)
        self.name = name
        self.role = role if role in VALID_ROLES else "workstation"
        self.ip = ip
        self.port = port
        self.device_id = build_human_device_id(device_id, name, port)
        self.proxy = validate_http_url(proxy) if proxy else None

        self._session = requests.Session()
        if self.proxy:
            self._session.trust_env = True
            self._session.proxies = {"http": self.proxy, "https": self.proxy}
        else:
            self._session.trust_env = False
            self._session.proxies = {}

        engine_host = (urlsplit(self.engine_url).hostname or "").lower()
        self._loopback_warning: str | None = None
        if engine_host not in ("127.0.0.1", "localhost", "::1") and self.ip in ("127.0.0.1", "localhost", "::1"):
            self._loopback_warning = (
                f"Engine URL is remote ({self.engine_url}) but advertised target IP is loopback ({self.ip}); pass --public-ip <LAN_IP> so the engine can reach /status."
            )

        self._started_mono = time.monotonic()
        self._version = 0
        self._isolated_flag = False
        self._engine_state: Literal["normal", "under_attack", "predicted", "isolated"] = "normal"
        self._engine_connected = False
        self._last_hit_mono = 0.0
        self._isolated_since_mono: float | None = None

        self._engine_service: str | None = None
        self._engine_lan_ip: str | None = None
        self._engine_port: int | None = None
        self._last_rtt_ms: float | None = None
        self._last_ok_ts: float | None = None
        self._last_error: str | None = None
        self._last_hint: str | None = None
        self._last_status_code: int | None = None
        self._failure_streak = 0

        self._attacker: str | None = None
        self._scenario: str | None = None
        self._phase: str | None = None
        self._progress: str = ""
        self._detail: str | None = None
        self._hits = 0
        self._blocked = 0

        self._stop_event = threading.Event()
        self._hb_thread: threading.Thread | None = None

    def _compute_mode_locked(self, now_mono: float) -> str:
        # Mode priority: isolated > under_attack (within 4 s) > predicted > normal
        if self._isolated_flag or self._engine_state == "isolated":
            return "isolated"
        if self._last_hit_mono > 0.0 and (now_mono - self._last_hit_mono) < UNDER_ATTACK_TTL_SECONDS:
            return "under_attack"
        if self._engine_state == "predicted":
            return "predicted"
        return "normal"

    def get_status(self) -> tuple[dict[str, Any], int]:
        now_mono = time.monotonic()
        with self._lock:
            mode = self._compute_mode_locked(now_mono)
            isolated_secs = 0.0
            if mode == "isolated" and self._isolated_since_mono is not None:
                isolated_secs = round(max(0.0, now_mono - self._isolated_since_mono), 1)
            payload = {
                "sim_demo_victim": True,
                "device_id": self.device_id,
                "name": self.name,
                "role": self.role,
                "ip": self.ip,
                "mode": mode,
                "attacker": self._attacker if mode == "under_attack" else (self._attacker if mode == "isolated" else None),
                "scenario": self._scenario if mode in ("under_attack", "isolated") else None,
                "progress": self._progress if mode == "under_attack" else "",
                "engine_connected": self._engine_connected,
                "hits": self._hits,
                "blocked": self._blocked,
                "phase": self._phase if mode == "under_attack" else None,
                "detail": self._detail if mode == "under_attack" else None,
                "isolated_seconds": isolated_secs,
                "uptime_seconds": round(max(0.0, now_mono - self._started_mono), 1),
                "engine_url": self.engine_url,
                "server_time": time.time(),
                "doctor": {
                    "engine_url": self.engine_url,
                    "connected": self._engine_connected,
                    "service": self._engine_service,
                    "engine_lan_ip": self._engine_lan_ip,
                    "engine_port": self._engine_port,
                    "rtt_ms": self._last_rtt_ms,
                    "last_ok_ts": self._last_ok_ts,
                    "last_error": self._last_error,
                    "last_hint": self._last_hint,
                    "status_code": self._last_status_code,
                    "loopback_warning": self._loopback_warning,
                },
            }
            return payload, self._version

    def record_hit(self, req: HitRequest) -> tuple[bool, dict[str, Any]]:
        now_mono = time.monotonic()
        with self._lock:
            is_isolated = self._isolated_flag or self._engine_state == "isolated"
            if is_isolated:
                self._blocked += 1
                self._attacker = req.attacker
                self._scenario = req.scenario
                self._version += 1
                return False, {"accepted": False, "reason": "isolated"}

            self._hits += 1
            self._last_hit_mono = now_mono
            self._attacker = req.attacker
            self._scenario = req.scenario
            self._progress = req.progress
            self._phase = req.phase
            self._detail = req.detail
            self._version += 1
            return True, {"accepted": True}

    def set_isolated_local(self) -> dict[str, Any]:
        now_mono = time.monotonic()
        with self._lock:
            self._isolated_flag = True
            if self._isolated_since_mono is None:
                self._isolated_since_mono = now_mono
            self._last_hit_mono = 0.0
            self._version += 1
            return {"ok": True}

    def restore_local(self) -> dict[str, Any]:
        with self._lock:
            self._isolated_flag = False
            self._isolated_since_mono = None
            if self._engine_state in ("isolated", "under_attack"):
                self._engine_state = "normal"
            self._hits = 0
            self._blocked = 0
            self._last_hit_mono = 0.0
            self._attacker = None
            self._scenario = None
            self._phase = None
            self._progress = ""
            self._detail = None
            self._version += 1
            return {"ok": True}

    def preflight_check(self) -> dict[str, Any]:
        """Run startup/on-demand preflight against GET /sim/ping then GET /sim/state."""
        with self._lock:
            engine_url = self.engine_url

        t0 = time.monotonic()
        reason: str | None = None
        hint: str | None = None
        status_code: int | None = None
        service_name: str | None = None
        lan_ip: str | None = None
        engine_port: int | None = None
        ok = False

        try:
            resp = self._session.get(f"{engine_url}/sim/ping", timeout=HTTP_TIMEOUT)
            status_code = resp.status_code
            if resp.status_code == 200:
                data = resp.json() if resp.content else {}
                service_name = str(data.get("service") or "cybershield-engine")
                lan_ip = data.get("lan_ip")
                engine_port = data.get("port")
                st_resp = self._session.get(f"{engine_url}/sim/state", timeout=HTTP_TIMEOUT)
                status_code = st_resp.status_code
                if st_resp.status_code == 200 and isinstance(st_resp.json(), dict):
                    ok = True
                else:
                    reason, hint = _classify_http_failure(status_code=st_resp.status_code, body_text=st_resp.text[:256])
            elif resp.status_code == 404:
                # Backward-compatible check against mock engines that only implement /sim/state
                fallback = self._session.get(f"{engine_url}/sim/state", timeout=HTTP_TIMEOUT)
                status_code = fallback.status_code
                if fallback.status_code == 200:
                    service_name = "mock-or-legacy-engine"
                    ok = True
                else:
                    reason, hint = _classify_http_failure(status_code=fallback.status_code, body_text=fallback.text[:256])
            else:
                reason, hint = _classify_http_failure(status_code=resp.status_code, body_text=resp.text[:256])
        except Exception as exc:
            reason, hint = _classify_http_failure(exc=exc, body_text=engine_url)
            if reason in ("ConnectTimeout", "ConnectionRefused"):
                hint = f"Nothing is listening at {engine_url} ({reason}). Your main backend is usually on port 8000. Change Engine URL."

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        with self._lock:
            self._last_rtt_ms = rtt_ms
            self._last_status_code = status_code
            if ok:
                self._engine_connected = True
                self._engine_service = service_name
                self._engine_lan_ip = lan_ip
                self._engine_port = engine_port
                self._last_ok_ts = time.time()
                self._last_error = None
                self._last_hint = None
                self._failure_streak = 0
            else:
                self._engine_connected = False
                self._last_error = reason
                self._last_hint = hint
            self._version += 1
            doctor = {
                "engine_url": self.engine_url,
                "connected": self._engine_connected,
                "service": self._engine_service,
                "engine_lan_ip": self._engine_lan_ip,
                "engine_port": self._engine_port,
                "rtt_ms": self._last_rtt_ms,
                "last_ok_ts": self._last_ok_ts,
                "last_error": self._last_error,
                "last_hint": self._last_hint,
                "status_code": self._last_status_code,
                "loopback_warning": self._loopback_warning,
            }
        return doctor

    def _heartbeat_once(self) -> bool:
        with self._lock:
            payload = {
                "id": self.device_id,
                "name": self.name,
                "role": self.role,
                "url": f"http://{self.ip}:{self.port}",
                "ip": self.ip,
            }
            engine_url = self.engine_url

        # Never hold lock while making outbound HTTP requests
        t0 = time.monotonic()
        reason: str | None = None
        hint: str | None = None
        status_code: int | None = None
        try:
            resp = self._session.post(f"{engine_url}/sim/register", json=payload, timeout=HTTP_TIMEOUT)
            status_code = resp.status_code
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            if resp.status_code == 200:
                data = resp.json()
                raw_state = str(data.get("state", "normal"))
                state = raw_state if raw_state in VALID_STATES else "normal"
                now_mono = time.monotonic()
                with self._lock:
                    was_isolated = self._isolated_flag or (self._engine_state == "isolated")
                    self._engine_connected = True
                    self._last_rtt_ms = rtt_ms
                    self._last_ok_ts = time.time()
                    self._last_error = None
                    self._last_hint = None
                    self._last_status_code = 200
                    self._failure_streak = 0
                    # Reconcile authoritative state from engine
                    self._isolated_flag = state == "isolated"
                    self._engine_state = state  # type: ignore[assignment]
                    if self._isolated_flag:
                        if self._isolated_since_mono is None:
                            self._isolated_since_mono = now_mono
                        self._last_hit_mono = 0.0
                    else:
                        self._isolated_since_mono = None
                        if was_isolated:
                            # Isolation lifted: clear stale pre-isolation attack banner
                            self._last_hit_mono = 0.0
                            self._attacker = None
                            self._scenario = None
                            self._phase = None
                            self._progress = ""
                            self._detail = None
                    self._version += 1
                return True
            reason, hint = _classify_http_failure(status_code=resp.status_code, body_text=resp.text[:256])
        except Exception as exc:
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            reason, hint = _classify_http_failure(exc=exc)

        # Engine unreachable or non-200: KEEP last known state, never flip to normal
        with self._lock:
            changed = (
                self._engine_connected
                or self._last_error != reason
                or self._last_status_code != status_code
            )
            self._engine_connected = False
            self._last_rtt_ms = rtt_ms
            self._last_error = reason
            self._last_hint = hint
            self._last_status_code = status_code
            self._failure_streak += 1
            if changed:
                self._version += 1
        return False

    def _heartbeat_loop(self) -> None:
        # Initial preflight diagnostics once without delaying FastAPI port binding
        try:
            doc = self.preflight_check()
            if doc.get("connected"):
                print(
                    f"[PREFLIGHT] Engine OK: {self.engine_url} ({doc.get('service')}, {doc.get('rtt_ms')} ms)"
                )
            else:
                print(
                    f"[PREFLIGHT] Engine UNREACHABLE: {self.engine_url} -> {doc.get('last_error')} | Hint: {doc.get('last_hint')}"
                )
        except Exception:
            pass

        while not self._stop_event.is_set():
            ok = False
            try:
                ok = self._heartbeat_once()
            except Exception:
                ok = False
            if ok:
                delay = HEARTBEAT_INTERVAL_SECONDS
            else:
                idx = min(max(self._failure_streak - 1, 0), len(BACKOFF_SCHEDULE_SECONDS) - 1)
                delay = BACKOFF_SCHEDULE_SECONDS[idx]
            if self._stop_event.wait(delay):
                break

    def start_heartbeat(self) -> None:
        if self._hb_thread and self._hb_thread.is_alive():
            return
        self._stop_event.clear()
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="target-heartbeat",
            daemon=True,
        )
        self._hb_thread.start()

    def stop_heartbeat(self) -> None:
        self._stop_event.set()
        if self._hb_thread and self._hb_thread.is_alive():
            self._hb_thread.join(timeout=2.0)
        try:
            self._session.close()
        except Exception:
            pass

    def is_shutting_down(self) -> bool:
        return self._stop_event.is_set()


runtime: TargetRuntime | None = None


def get_runtime() -> TargetRuntime:
    global runtime
    if runtime is None:
        ip = detect_local_ip()
        default_name = f"PC-{socket.gethostname()}"
        runtime = TargetRuntime(
            engine_url=default_engine_url(),
            name=default_name,
            role="workstation",
            ip=ip,
            port=9001,
        )
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    rt = get_runtime()
    rt.start_heartbeat()
    yield
    rt.stop_heartbeat()


app = FastAPI(
    title="CyberShield AI — Target Device App",
    description="Controlled demo victim simulator (SIMULATION ONLY).",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(status_code=422, content={"detail": str(exc.errors())})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": "Internal target error"})


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not STATIC_INDEX_PATH.exists():
        return HTMLResponse("<h1>Target UI missing</h1>", status_code=500)
    html = STATIC_INDEX_PATH.read_text(encoding="utf-8")
    return HTMLResponse(
        content=html,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/status")
def status() -> dict[str, Any]:
    payload, _ = get_runtime().get_status()
    return payload


@app.post("/sim/hit")
def sim_hit(req: HitRequest) -> JSONResponse:
    accepted, body = get_runtime().record_hit(req)
    if not accepted:
        return JSONResponse(status_code=503, content=body)
    return JSONResponse(status_code=200, content=body)


@app.post("/control/isolate")
def control_isolate() -> dict[str, Any]:
    return get_runtime().set_isolated_local()


@app.post("/control/restore")
def control_restore() -> dict[str, Any]:
    return get_runtime().restore_local()


@app.post("/api/test-engine")
def api_test_engine() -> dict[str, Any]:
    rt = get_runtime()
    doc = rt.preflight_check()
    if doc.get("connected"):
        rt._heartbeat_once()
        status_payload, _ = rt.get_status()
        doc = status_payload["doctor"]
    return {"ok": bool(doc.get("connected")), "doctor": doc}


@app.get("/events")
async def events(request: Request) -> StreamingResponse:
    rt = get_runtime()

    async def event_stream():
        last_version = -1
        last_mode = ""
        last_push_mono = 0.0
        try:
            while not rt.is_shutting_down():
                if await request.is_disconnected():
                    break
                payload, ver = rt.get_status()
                now_mono = time.monotonic()
                mode = payload["mode"]
                if ver != last_version or mode != last_mode or (now_mono - last_push_mono) >= 1.0:
                    last_version = ver
                    last_mode = mode
                    last_push_mono = now_mono
                    yield f"data: {json.dumps(payload)}\n\n"
                await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            return

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CyberShield AI — Target Device App (Simulation Only)")
    parser.add_argument(
        "--engine",
        default=default_engine_url(),
        help="Engine base URL (default CYBERSHIELD_ENGINE_URL or http://127.0.0.1:8000)",
    )
    parser.add_argument("--id", default=None, help="Stable device ID (e.g., PC-DEMO-01)")
    parser.add_argument("--name", default=f"PC-{socket.gethostname()}", help="Target display name")
    parser.add_argument(
        "--role",
        default="workstation",
        choices=sorted(VALID_ROLES),
        help="Target device role",
    )
    parser.add_argument("--port", type=int, default=9001, help="HTTP port (default 9001)")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0)")
    parser.add_argument("--public-ip", default=None, help="Override advertised LAN IP")
    parser.add_argument("--proxy", default=None, help="Optional HTTP proxy URL (off by default)")
    return parser.parse_args()


def main() -> None:
    global runtime
    args = parse_args()
    engine_url = validate_http_url(args.engine)
    lan_ip = args.public_ip.strip() if args.public_ip else detect_local_ip()
    runtime = TargetRuntime(
        engine_url=engine_url,
        name=args.name,
        role=args.role,
        ip=lan_ip,
        port=args.port,
        device_id=args.id,
        proxy=args.proxy,
    )

    print("=" * 68)
    print("CyberShield AI — MONITORED ENDPOINT SIMULATOR (SYNTHETIC DATA - SIMULATION ONLY)")
    print(f"Device ID : {runtime.device_id}")
    print(f"Role      : {runtime.role} | Name: {runtime.name}")
    print(f"Engine URL: {runtime.engine_url}")
    print(f"Listening : http://{args.host}:{args.port}")
    print(f"Local URL : http://127.0.0.1:{args.port}")
    print(f"LAN URL   : http://{lan_ip}:{args.port}")
    if runtime._loopback_warning:
        print(f"[!] WARNING: {runtime._loopback_warning}")
    print("=" * 68)

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
