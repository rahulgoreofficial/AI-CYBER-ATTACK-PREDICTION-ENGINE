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
import hmac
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
import webbrowser

from fastapi import FastAPI, HTTPException, Request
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
BACKOFF_SCHEDULE_SECONDS = (1.0, 1.0, 2.0, 2.0, 5.0)
HTTP_TIMEOUT = (2.0, 3.0)
DEFAULT_ANNOUNCE_PORT = 9099
DEFAULT_ANNOUNCE_INTERVAL = 3.0

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
STATIC_INDEX_PATH = BASE_DIR / "static" / "index.html"
SETTINGS_PATH = BASE_DIR / ".target_settings.json"


def _settings_path() -> Path:
    env_p = os.environ.get("CYBERSHIELD_TARGET_SETTINGS_PATH", "").strip()
    return Path(env_p) if env_p else SETTINGS_PATH


def _load_saved_engine_url() -> str | None:
    p = _settings_path()
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        raw = str(data.get("engine_url") or "").strip()
        return validate_http_url(raw) if raw else None
    except Exception:
        return None


def _save_engine_url(url: str) -> None:
    try:
        p = _settings_path()
        p.write_text(json.dumps({"engine_url": url}, indent=2), encoding="utf-8")
    except Exception:
        pass


def default_engine_url() -> str | None:
    raw = os.environ.get("CYBERSHIELD_ENGINE_URL", "").strip()
    if raw:
        try:
            return validate_http_url(raw)
        except Exception:
            return None
    return _load_saved_engine_url()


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


def is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "localhost", "::1") or h.startswith("127.")


def detect_ip_toward(toward_host: str | None = None, toward_port: int = 8000) -> str:
    """Detect local outbound IPv4 address toward `toward_host:toward_port` (no packets sent)."""
    if toward_host and is_loopback_host(toward_host):
        return "127.0.0.1"
    probe_host = "10.254.254.254"
    if toward_host and toward_host.strip():
        try:
            probe_host = socket.gethostbyname(toward_host.strip())
        except Exception:
            probe_host = toward_host.strip()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect((probe_host, int(toward_port or 8000)))
        ip = sock.getsockname()[0]
        if ip:
            return str(ip)
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    for ip in enumerate_lan_ips():
        if not is_loopback_host(ip):
            return ip
    return "127.0.0.1"


def enumerate_lan_ips(toward_host: str | None = None, toward_port: int = 8000) -> list[str]:
    """Return unique non-loopback local IPv4 addresses, putting the engine-routed IP first."""
    ips: list[str] = []
    seen: set[str] = set()
    if toward_host and not is_loopback_host(toward_host):
        pref = detect_ip_toward(toward_host, toward_port)
        if pref and not is_loopback_host(pref):
            seen.add(pref)
            ips.append(pref)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = str(info[4][0])
            if addr and not is_loopback_host(addr) and addr not in seen:
                seen.add(addr)
                ips.append(addr)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


def classify_ip_warning(ip: str, engine_url: str | None = None) -> tuple[str, str | None]:
    """Classify an advertised IP and return (category, warning_or_none)."""
    addr = (ip or "").strip()
    engine_host = (urlsplit(engine_url).hostname or "").lower() if engine_url else ""
    if is_loopback_host(addr):
        if engine_url and not is_loopback_host(engine_host):
            return (
                "loopback",
                f"Engine URL is remote ({engine_url}) but advertised target IP is loopback ({addr}); pass --advertise-ip <LAN_IP> so the engine can reach /status.",
            )
        return ("loopback_local", None)
    if addr.startswith("169.254."):
        return (
            "link_local",
            f"Advertised IP {addr} is link-local (169.254.x.x, no DHCP lease — wrong adapter). Pass --advertise-ip <LAN_IP>.",
        )
    if addr.startswith(("192.168.56.", "192.168.99.")):
        return (
            "virtual_adapter",
            f"Advertised IP {addr} looks like a VirtualBox/Docker host-only adapter. Pass --advertise-ip <WiFi_LAN_IP> if unreachable.",
        )
    if addr.startswith("172."):
        parts = addr.split(".")
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return (
                "rfc1918_172",
                f"Advertised IP {addr} is 172.16-31.x.x (could be WSL/Hyper-V/Docker or a phone hotspot). Pass --advertise-ip <LAN_IP> if wrong.",
            )
    if addr.startswith(("10.", "192.168.")):
        return ("private_lan", None)
    return (
        "unusual",
        f"Advertised IP {addr} is unusual; verify adapter with ipconfig or pass --advertise-ip <LAN_IP>.",
    )


def detect_local_ip(engine_url: str | None = None) -> str:
    """Detect local IP routed toward engine host (no outbound packets), fallback 127.0.0.1."""
    if engine_url:
        parsed = urlsplit(engine_url)
        return detect_ip_toward(parsed.hostname, parsed.port or 8000)
    return detect_ip_toward()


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


class IdentityUpdateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    role: str | None = Field(default=None, max_length=64)
    ip: str | None = Field(default=None, max_length=64)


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
        announce: bool = False,
        announce_port: int = DEFAULT_ANNOUNCE_PORT,
        announce_interval: float = DEFAULT_ANNOUNCE_INTERVAL,
        explicit_identity: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self.engine_url = validate_http_url(engine_url)
        self.name = name
        self.role = role if role in VALID_ROLES else "workstation"
        self.ip = ip
        self._bind_ip = ip
        self.port = port
        self.device_id = build_human_device_id(device_id, name, port)
        self._explicit_identity = bool(device_id or explicit_identity)
        self._manual_identity = False
        self._hb_wakeup = threading.Event()
        self.proxy = validate_http_url(proxy) if proxy else None
        self.announce = bool(announce)
        self.announce_port = int(announce_port)
        self.announce_interval = max(1.0, float(announce_interval))

        self._session = requests.Session()
        if self.proxy:
            self._session.trust_env = True
            self._session.proxies = {"http": self.proxy, "https": self.proxy}
        else:
            self._session.trust_env = False
            self._session.proxies = {}

        self._ip_category, self._ip_warning = classify_ip_warning(self.ip, self.engine_url)
        self._loopback_warning: str | None = self._ip_warning if self._ip_category == "loopback" else None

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
        self._last_contact: dict[str, Any] | None = None
        self._last_attacker_contact: dict[str, Any] | None = None

        self._attacker: str | None = None
        self._scenario: str | None = None
        self._phase: str | None = None
        self._progress: str = ""
        self._detail: str | None = None
        self._hits = 0
        self._blocked = 0

        self._stop_event = threading.Event()
        self._hb_thread: threading.Thread | None = None
        self._announce_thread: threading.Thread | None = None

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
                "advertised_ip": self.ip,
                "port": self.port,
                "announce_enabled": self.announce,
                "announce_port": self.announce_port,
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
                "last_contact": dict(self._last_contact) if self._last_contact else None,
                "last_attacker_contact": dict(self._last_attacker_contact) if self._last_attacker_contact else None,
                "doctor": {
                    "engine_url": self.engine_url,
                    "advertised_ip": self.ip,
                    "ip_category": self._ip_category,
                    "ip_warning": self._ip_warning,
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
                    "last_contact": dict(self._last_contact) if self._last_contact else None,
                },
            }
            return payload, self._version

    def observe_viewer(self, client_ip: str | None, user_agent: str | None) -> None:
        """Auto-identify a LAN mobile/remote browser client viewing the default host endpoint."""
        cip = (client_ip or "").strip()
        if not cip or is_loopback_host(cip) or cip == self._bind_ip:
            return
        ua = (user_agent or "").lower()
        is_mobile = any(tok in ua for tok in ("android", "iphone", "ipad", "ipod", "mobile", "silk", "blackberry"))
        if not is_mobile:
            return
        changed = False
        with self._lock:
            if self._explicit_identity or self._manual_identity:
                return
            desired_name = f"Mobile Device ({cip})"
            if self.name != desired_name or self.role != "mobile" or self.ip != cip:
                self.name = desired_name
                self.role = "mobile"
                self.ip = cip
                self._version += 1
                changed = True
        if changed:
            self._hb_wakeup.set()

    def set_identity(self, name: str, role: str | None = None, ip: str | None = None) -> dict[str, Any]:
        cleaned_name = (name or "").strip()[:128]
        if not cleaned_name:
            raise HTTPException(status_code=400, detail="Device name cannot be empty")
        with self._lock:
            self.name = cleaned_name
            if role:
                r = role.strip()
                if r not in VALID_ROLES:
                    raise HTTPException(status_code=400, detail=f"Invalid role: {r}")
                self.role = r
            if ip and ip.strip():
                self.ip = ip.strip()[:64]
            self._manual_identity = True
            self._version += 1
            out = {"device_id": self.device_id, "name": self.name, "role": self.role, "ip": self.ip}
        self._hb_wakeup.set()
        return out

    def record_inbound_contact(self, ip: str, path: str, kind: str, scenario: str | None = None) -> None:
        now_ts = time.time()
        with self._lock:
            self._last_contact = {"ip": ip, "path": path, "kind": kind, "ts": now_ts}
            if kind == "telemetry_hit":
                self._last_attacker_contact = {"ip": ip, "ts": now_ts, "scenario": scenario}

    def record_hit(self, req: HitRequest, client_ip: str | None = None) -> tuple[bool, dict[str, Any]]:
        now_mono = time.monotonic()
        with self._lock:
            self._last_contact = {
                "ip": client_ip or req.attacker,
                "path": "/sim/hit",
                "kind": "telemetry_hit",
                "ts": time.time(),
            }
            self._last_attacker_contact = {
                "ip": client_ip or req.attacker,
                "ts": time.time(),
                "scenario": req.scenario,
            }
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
                "advertised_ip": self.ip,
                "ip_category": self._ip_category,
                "ip_warning": self._ip_warning,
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
                "last_contact": dict(self._last_contact) if self._last_contact else None,
            }
        return doctor

    def _heartbeat_once(self) -> bool:
        with self._lock:
            payload = {
                "id": self.device_id,
                "name": self.name,
                "role": self.role,
                "url": f"http://{self._bind_ip}:{self.port}",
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
                    f"[PREFLIGHT] Engine: {self.engine_url} reachable ({doc.get('service')}, {doc.get('rtt_ms')} ms)"
                )
            else:
                print(
                    f"[PREFLIGHT] Engine: {self.engine_url} NOT reachable: {doc.get('last_error')} | Hint: {doc.get('last_hint')}"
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
            self._hb_wakeup.wait(delay)
            self._hb_wakeup.clear()
            if self._stop_event.is_set():
                break

    def _announce_loop(self) -> None:
        """Optional UDP broadcast announcement (off by default; blocked by Wi-Fi client isolation)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(0.5)
            while not self._stop_event.is_set():
                msg = json.dumps({
                    "id": self.device_id,
                    "name": self.name,
                    "role": self.role,
                    "url": f"http://{self._bind_ip}:{self.port}",
                    "ip": self.ip,
                }).encode("utf-8")
                try:
                    sock.sendto(msg, ("255.255.255.255", self.announce_port))
                except OSError:
                    pass
                if self._stop_event.wait(self.announce_interval):
                    break
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start_heartbeat(self) -> None:
        if not (self._hb_thread and self._hb_thread.is_alive()):
            self._stop_event.clear()
            self._hb_thread = threading.Thread(
                target=self._heartbeat_loop,
                name="target-heartbeat",
                daemon=True,
            )
            self._hb_thread.start()
        if self.announce and not (self._announce_thread and self._announce_thread.is_alive()):
            self._announce_thread = threading.Thread(
                target=self._announce_loop,
                name="target-udp-announce",
                daemon=True,
            )
            self._announce_thread.start()

    def stop_heartbeat(self) -> None:
        self._stop_event.set()
        self._hb_wakeup.set()
        if self._hb_thread and self._hb_thread.is_alive():
            self._hb_thread.join(timeout=2.0)
        if self._announce_thread and self._announce_thread.is_alive():
            self._announce_thread.join(timeout=1.5)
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
        eng_url = default_engine_url() or "http://127.0.0.1:8000"
        ip = detect_local_ip(eng_url)
        default_name = f"PC-{socket.gethostname()}"
        runtime = TargetRuntime(
            engine_url=eng_url,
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
def index(request: Request) -> HTMLResponse:
    rt = get_runtime()
    client_ip = request.client.host if request.client else ""
    rt.observe_viewer(client_ip, request.headers.get("user-agent", ""))
    if not STATIC_INDEX_PATH.exists():
        return HTMLResponse("<h1>Target UI missing</h1>", status_code=500)
    html = STATIC_INDEX_PATH.read_text(encoding="utf-8")
    return HTMLResponse(
        content=html,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/status")
def status(request: Request) -> dict[str, Any]:
    rt = get_runtime()
    if request.headers.get("x-target-ui") != "1":
        client_ip = request.client.host if request.client else "unknown"
        rt.record_inbound_contact(client_ip, "/status", "status_probe")
    payload, _ = rt.get_status()
    return payload


@app.post("/sim/hit")
def sim_hit(req: HitRequest, request: Request) -> JSONResponse:
    client_ip = request.client.host if request.client else req.attacker
    accepted, body = get_runtime().record_hit(req, client_ip=client_ip)
    if not accepted:
        return JSONResponse(status_code=503, content=body)
    return JSONResponse(status_code=200, content=body)


def _get_target_control_secret() -> str | None:
    env_tok = os.environ.get("CYBERSHIELD_LAB_TOKEN")
    if env_tok is not None:
        cleaned = env_tok.strip()
        return cleaned or None
    cfg_raw = os.environ.get("CYBERSHIELD_LAB_CONFIG", "").strip()
    candidates = [Path(cfg_raw)] if cfg_raw else [BASE_DIR.parent.parent / "config" / "lab.yaml"]
    for p in candidates:
        if p.exists():
            try:
                for line in p.read_text(encoding="utf-8").splitlines():
                    stripped = line.split("#", 1)[0].strip()
                    if stripped.startswith("control_secret:"):
                        val = stripped.split(":", 1)[1].strip().strip('"').strip("'")
                        if val in ("", "null", "~"):
                            return None
                        return val
            except Exception:
                pass
    return None


def _require_control_token(request: Request) -> None:
    expected = _get_target_control_secret()
    if not expected:
        return
    supplied = (request.headers.get("x-cybershield-lab-token") or "").strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="Invalid or missing X-CyberShield-Lab-Token")


@app.post("/control/isolate")
def control_isolate(request: Request) -> dict[str, Any]:
    _require_control_token(request)
    rt = get_runtime()
    client_ip = request.client.host if request.client else "engine"
    rt.record_inbound_contact(client_ip, "/control/isolate", "containment_control")
    return rt.set_isolated_local()


@app.post("/control/restore")
def control_restore(request: Request) -> dict[str, Any]:
    _require_control_token(request)
    rt = get_runtime()
    client_ip = request.client.host if request.client else "engine"
    rt.record_inbound_contact(client_ip, "/control/restore", "containment_control")
    return rt.restore_local()


@app.post("/api/test-engine")
def api_test_engine() -> dict[str, Any]:
    rt = get_runtime()
    doc = rt.preflight_check()
    if doc.get("connected"):
        rt._heartbeat_once()
        status_payload, _ = rt.get_status()
        doc = status_payload["doctor"]
    return {"ok": bool(doc.get("connected")), "doctor": doc}


@app.post("/api/identity")
def api_set_identity(req: IdentityUpdateRequest) -> dict[str, Any]:
    rt = get_runtime()
    res = rt.set_identity(req.name, req.role, req.ip)
    return {"ok": True, **res}


@app.get("/events")
async def events(request: Request) -> StreamingResponse:
    rt = get_runtime()
    client_ip = request.client.host if request.client else ""
    rt.observe_viewer(client_ip, request.headers.get("user-agent", ""))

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
        default=None,
        help="Engine base URL (required unless CYBERSHIELD_ENGINE_URL or saved setting exists, e.g. http://192.168.1.10:8000)",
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
    parser.add_argument("--advertise-ip", dest="advertise_ip", default=None, help="Explicit LAN IP to advertise to engine/generator")
    parser.add_argument("--public-ip", dest="public_ip", default=None, help="Alias for --advertise-ip")
    parser.add_argument("--proxy", default=None, help="Optional HTTP proxy URL (off by default)")
    parser.add_argument("--save-engine", action="store_true", help="Save --engine URL inside local .target_settings.json")
    parser.add_argument("--announce", action="store_true", help="Optional: broadcast UDP discovery beacon every 3s (default off)")
    parser.add_argument("--announce-port", type=int, default=DEFAULT_ANNOUNCE_PORT, help="UDP broadcast port (default 9099)")
    parser.add_argument("--open", action="store_true", help="Auto-open the Target UI in the default browser on startup")
    return parser.parse_args()


def main() -> None:
    global runtime
    args = parse_args()
    raw_engine = args.engine if args.engine else default_engine_url()
    if not raw_engine:
        print(
            "[target] ERROR: --engine http://<MAIN_PC_IP>:8000 is required "
            "(no CYBERSHIELD_ENGINE_URL env var or saved setting found). Refusing silent loopback default.",
            file=sys.stderr,
        )
        sys.exit(2)

    engine_url = validate_http_url(raw_engine)
    explicit_adv = (
        (args.advertise_ip or "").strip()
        or (args.public_ip or "").strip()
        or os.environ.get("CYBERSHIELD_ADVERTISE_IP", "").strip()
        or os.environ.get("CYBERSHIELD_PUBLIC_IP", "").strip()
    )
    parsed_eng = urlsplit(engine_url)
    eng_host = (parsed_eng.hostname or "").lower()
    if explicit_adv and is_loopback_host(eng_host) and not is_loopback_host(explicit_adv):
        print(
            f"[target] ERROR: --engine is loopback ({engine_url}) while advertised IP is non-loopback ({explicit_adv}). "
            "Pass --engine http://<MAIN_PC_IP>:8000 instead of loopback.",
            file=sys.stderr,
        )
        sys.exit(2)

    lan_ip = explicit_adv if explicit_adv else detect_local_ip(engine_url)
    if args.save_engine:
        _save_engine_url(engine_url)

    all_lan_ips = enumerate_lan_ips(parsed_eng.hostname, parsed_eng.port or 8000)
    if lan_ip and not is_loopback_host(lan_ip) and lan_ip not in all_lan_ips:
        all_lan_ips.insert(0, lan_ip)

    explicit_name = args.name != f"PC-{socket.gethostname()}"
    runtime = TargetRuntime(
        engine_url=engine_url,
        name=args.name,
        role=args.role,
        ip=lan_ip,
        port=args.port,
        device_id=args.id,
        proxy=args.proxy,
        announce=args.announce,
        announce_port=args.announce_port,
        explicit_identity=bool(args.id or explicit_name),
    )

    doc = runtime.preflight_check()

    print("=" * 68)
    print("CyberShield AI — MONITORED ENDPOINT SIMULATOR (SYNTHETIC DATA - SIMULATION ONLY)")
    print(f"Device ID     : {runtime.device_id}")
    print(f"Role          : {runtime.role} | Name: {runtime.name}")
    print(f"Engine URL    : {runtime.engine_url}")
    if doc.get("connected"):
        print(f"Engine: {runtime.engine_url} reachable ({doc.get('rtt_ms')} ms)")
    else:
        print(f"Engine: {runtime.engine_url} NOT reachable: {doc.get('last_error')} ({doc.get('last_hint')})")
    print(f"Listening     : http://{args.host}:{args.port}")
    print(f"Local URL     : http://127.0.0.1:{args.port}")
    for lip in all_lan_ips:
        print(f"LAN URL       : http://{lip}:{args.port}")
    print(f"Advertised IP : {lan_ip} (callback http://{lan_ip}:{args.port})")
    if args.announce:
        print(f"UDP Announce  : ON (broadcast :{args.announce_port} every {DEFAULT_ANNOUNCE_INTERVAL:.0f}s)")
    if runtime._ip_warning:
        print(f"[!] WARNING: {runtime._ip_warning}")
    print(f">>> Open Target UI in browser: http://127.0.0.1:{args.port}")
    print("=" * 68)

    if args.open:
        _open_url = f"http://127.0.0.1:{args.port}"
        _t = threading.Timer(0.9, lambda: webbrowser.open(_open_url))
        _t.daemon = True
        _t.start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
