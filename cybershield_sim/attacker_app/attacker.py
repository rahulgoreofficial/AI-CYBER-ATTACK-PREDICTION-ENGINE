"""
CyberShield AI — Attacker Simulator (Device C)
================================================
Pure controlled simulation companion app for the CyberShield AI LAN demo.
Performs ZERO real network scanning, port probing, file manipulation, or shell
execution. Strictly sends rate-limited HTTP JSON telemetry and hit banners
ONLY to the user-configured Engine URL and verified Demo Target URL.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import queue
import random
import socket
import sys
import threading
import time
from typing import Any, Literal
from urllib.parse import urlsplit
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
import requests
import uvicorn


VALID_SCENARIOS = {"recon_scan", "burst", "killchain"}
VALID_SPEEDS = {"normal", "slow"}

RECON_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888,
    9000, 9090, 9200, 27017,
]

MIN_EVENT_GAP_SECONDS = 0.508
SLIDING_WINDOW_SECONDS = 1.02
HTTP_TIMEOUT = (2.0, 3.0)
ROSTER_POLL_INTERVAL_SECONDS = 2.0
BACKOFF_SCHEDULE_SECONDS = (1.0, 1.0, 2.0, 2.0, 5.0)
DEFAULT_ANNOUNCE_PORT = 9099
BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
STATIC_INDEX_PATH = BASE_DIR / "static" / "index.html"
SETTINGS_PATH = BASE_DIR / ".attacker_settings.json"


def _settings_path() -> Path:
    env_p = os.environ.get("CYBERSHIELD_ATTACKER_SETTINGS_PATH", "").strip()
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
        _settings_path().write_text(json.dumps({"engine_url": url}, indent=2), encoding="utf-8")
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
    """Classify advertised IP and return (category, warning_or_none)."""
    addr = (ip or "").strip()
    engine_host = (urlsplit(engine_url).hostname or "").lower() if engine_url else ""
    if is_loopback_host(addr):
        if engine_url and not is_loopback_host(engine_host):
            return (
                "loopback",
                f"Engine URL is remote ({engine_url}) but generator advertised IP is loopback ({addr}); pass --advertise-ip <LAN_IP>.",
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
                f"Advertised IP {addr} is 172.16-31.x.x (WSL/Hyper-V/Docker or phone hotspot). Verify adapter or pass --advertise-ip <LAN_IP>.",
            )
    if addr.startswith(("10.", "192.168.")):
        return ("private_lan", None)
    return (
        "unusual",
        f"Advertised IP {addr} is unusual; verify adapter or pass --advertise-ip <LAN_IP>.",
    )


def _classify_http_failure(
    *,
    exc: Exception | None = None,
    status_code: int | None = None,
    body_text: str = "",
) -> tuple[str, str, str]:
    """Return (table_code, reason_label, actionable_hint) for connection or HTTP errors."""
    if exc is not None:
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return (
                "timeout",
                "ConnectTimeout",
                "Engine TCP connect timed out. Verify main backend runs with --host 0.0.0.0 --port 8000 and firewall allows TCP 8000 (port 8100 is mock_engine).",
            )
        if isinstance(exc, (requests.exceptions.ReadTimeout, requests.exceptions.Timeout)):
            return (
                "timeout",
                "ReadTimeout",
                "Engine accepted connection but timed out responding. Check backend logs or proxy settings.",
            )
        if isinstance(exc, requests.exceptions.ConnectionError):
            msg = str(exc)
            if "10061" in msg or "refused" in msg.lower():
                return (
                    "refused",
                    "ConnectionRefused",
                    "Port refused the connection. Start main backend on port 8000 (not 8100) and check Engine URL.",
                )
            return (
                "conn_err",
                "ConnectionError",
                "Network error reaching Engine URL. Check LAN IP, subnet, and http://<engine-ip>:8000.",
            )
        return (
            "conn_err",
            type(exc).__name__,
            "Unexpected HTTP error reaching Engine URL. Verify http://<engine-ip>:8000.",
        )

    code = status_code or 0
    lower_body = body_text.lower()
    if code == 400 and ("direct ip" in lower_body or "proxy" in lower_body):
        return (
            "400-proxy",
            "HTTP 400 (ProxyRejected)",
            "HTTP proxy blocked direct IP access. Remove proxy or run without --proxy.",
        )
    if code == 404:
        return (
            "404",
            "HTTP 404 (WrongService)",
            "Route /sim/* returned 404. Engine URL likely points to the wrong service/port; use main backend port 8000.",
        )
    if code == 422:
        return (
            "422",
            "HTTP 422 (ValidationError)",
            "Engine rejected payload schema (HTTP 422). Verify payload fields and backend version.",
        )
    if code >= 500:
        return (
            str(code),
            f"HTTP {code} (ServerError)",
            "Main backend returned an internal error. Inspect backend console output.",
        )
    return (
        str(code),
        f"HTTP {code}",
        "Engine returned non-200 status. Check that Engine URL points to main backend (:8000).",
    )


def detect_local_ip(engine_url: str | None = None) -> str:
    """Detect local IP routed toward engine host (no packets sent), fallback 127.0.0.1."""
    if engine_url:
        parsed = urlsplit(engine_url)
        return detect_ip_toward(parsed.hostname, parsed.port or 8000)
    return detect_ip_toward()


def validate_http_url(raw: str) -> str:
    """Validate http:// or https:// URL, strip trailing slash, reject embedded credentials."""
    cleaned = raw.strip().rstrip("/")
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        raise ValueError("URL must start with http:// or https://")
    parsed = urlsplit(cleaned)
    if not parsed.netloc or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must be valid and must not contain credentials")
    return cleaned


class ProbeRequest(BaseModel):
    victim_url: str = Field(..., min_length=1, max_length=512)


class EngineTestRequest(BaseModel):
    engine_url: str | None = Field(default=None, max_length=512)


class StartRequest(BaseModel):
    engine_url: str = Field(..., min_length=1, max_length=512)
    victim_url: str = Field(..., min_length=1, max_length=512)
    scenario: str = Field(..., min_length=1, max_length=64)
    speed: str = "normal"


def _banner_for_port(port: int) -> str:
    banners = {
        21: "vsftpd 3.0.5 (simulated)",
        22: "OpenSSH 8.9p1 (simulated)",
        25: "Postfix ESMTP (simulated)",
        53: "ISC BIND 9.18 (simulated)",
        80: "nginx/1.24.0 (simulated)",
        443: "TLS 1.3 gateway (simulated)",
        445: "SMBv3 file share (simulated)",
        3306: "MySQL 8.0.35 (simulated)",
        3389: "xrdp / MS-RDP (simulated)",
        5432: "PostgreSQL 16 (simulated)",
        6379: "Redis 7.2 (simulated)",
        8080: "HTTP proxy service (simulated)",
        8443: "HTTPS management (simulated)",
        9200: "OpenSearch API (simulated)",
        27017: "MongoDB 7.0 (simulated)",
    }
    return banners.get(port, f"service-{port} (simulated)")


def _build_recon_line(target_ip: str, port: int) -> str:
    outcome = random.choice(["open", "filtered", "closed", "banner", "retry"])
    if outcome == "banner":
        return f"[probe] {target_ip}:{port} -> banner grabbed: {_banner_for_port(port)}"
    if outcome == "retry":
        return f"[probe] {target_ip}:{port} -> timeout, retry succeeded (simulated)"
    if outcome == "open":
        return f"[probe] {target_ip}:{port} -> open [{_banner_for_port(port)}]"
    return f"[probe] {target_ip}:{port} -> {outcome} (simulated)"


def _build_scenario_plan(scenario: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build deterministic step sequence + initial phase descriptors for each scenario."""
    steps: list[dict[str, Any]] = []
    phases: list[dict[str, Any]] = []

    if scenario == "recon_scan":
        phases = [{"name": "Reconnaissance", "status": "pending", "progress": 0.0, "total": 30, "done": 0}]
        for idx, port in enumerate(RECON_PORTS):
            steps.append({
                "phase": "Reconnaissance",
                "phase_idx": 0,
                "send_ingest": True,
                "port": port,
                "flows": 1,
                "base_wait": 0.54,
                "progress_text": f"Probe {idx + 1}/30 (:{port})",
                "detail": f"Simulated SYN probe port {port}",
            })
        return steps, phases

    if scenario == "burst":
        phases = [{"name": "High-Rate Burst", "status": "pending", "progress": 0.0, "total": 12, "done": 0}]
        for idx in range(12):
            steps.append({
                "phase": "High-Rate Burst",
                "phase_idx": 0,
                "send_ingest": True,
                "port": 80,
                "flows": 40,
                "base_wait": 1.0,
                "progress_text": f"Burst wave {idx + 1}/12 (40 flows -> :80)",
                "detail": f"Simulated HTTP request burst wave {idx + 1} port 80",
            })
        return steps, phases

    # Full Kill-Chain (cinematic) ~30 s
    phases = [
        {"name": "Recon", "status": "pending", "progress": 0.0, "total": 12, "done": 0},
        {"name": "Enumeration", "status": "pending", "progress": 0.0, "total": 6, "done": 0},
        {"name": "Exploitation", "status": "pending", "progress": 0.0, "total": 6, "done": 0},
        {"name": "Persistence", "status": "pending", "progress": 0.0, "total": 4, "done": 0},
        {"name": "Exfiltration", "status": "pending", "progress": 0.0, "total": 4, "done": 0},
    ]
    for idx, port in enumerate(RECON_PORTS[:12]):
        steps.append({
            "phase": "Recon",
            "phase_idx": 0,
            "send_ingest": True,
            "port": port,
            "flows": 1,
            "base_wait": 0.83,
            "progress_text": f"Recon {idx + 1}/12 (:{port})",
            "detail": f"Simulated recon sweep port {port}",
        })
    enum_ports = [80, 443, 8080, 80, 443, 8080]
    for idx, port in enumerate(enum_ports):
        flows = random.randint(3, 6)
        steps.append({
            "phase": "Enumeration",
            "phase_idx": 1,
            "send_ingest": True,
            "port": port,
            "flows": flows,
            "base_wait": 1.0,
            "progress_text": f"Enumeration {idx + 1}/6 (:{port})",
            "detail": f"Simulated service fingerprint port {port}",
        })
    exploit_ports = [445, 3389, 445, 3389, 445, 3389]
    for idx, port in enumerate(exploit_ports):
        flows = random.randint(15, 25)
        steps.append({
            "phase": "Exploitation",
            "phase_idx": 2,
            "send_ingest": True,
            "port": port,
            "flows": flows,
            "base_wait": 1.0,
            "progress_text": f"Exploitation {idx + 1}/6 (:{port})",
            "detail": f"Simulated payload handshake probe port {port} (fictional)",
        })
    for idx in range(4):
        steps.append({
            "phase": "Persistence",
            "phase_idx": 3,
            "send_ingest": False,
            "port": 445,
            "flows": 0,
            "base_wait": 1.0,
            "progress_text": f"Persistence {idx + 1}/4 (narrative)",
            "detail": "Simulated startup persistence check (fictional visual only)",
        })
    for idx in range(4):
        steps.append({
            "phase": "Exfiltration",
            "phase_idx": 4,
            "send_ingest": False,
            "port": 443,
            "flows": 0,
            "base_wait": 1.0,
            "progress_text": f"Exfiltration {idx + 1}/4 (narrative)",
            "detail": "Simulated outbound staging transfer (fictional visual only)",
        })
    return steps, phases


class AttackerRuntime:
    """Thread-safe controller for simulated attack execution and SSE broadcasting."""

    def __init__(
        self,
        src_ip: str,
        default_engine: str,
        default_victim: str = "",
        proxy: str | None = None,
        listen_announce: bool = False,
        announce_port: int = DEFAULT_ANNOUNCE_PORT,
    ) -> None:
        self._lock = threading.RLock()
        self.src_ip = src_ip
        self.default_engine = validate_http_url(default_engine)
        self.default_victim = validate_http_url(default_victim) if (default_victim and default_victim.strip()) else ""
        self.proxy = validate_http_url(proxy) if proxy else None
        self.listen_announce = bool(listen_announce)
        self.announce_port = int(announce_port)

        self._session = requests.Session()
        if self.proxy:
            self._session.trust_env = True
            self._session.proxies = {"http": self.proxy, "https": self.proxy}
        else:
            self._session.trust_env = False
            self._session.proxies = {}

        self._ip_category, self._ip_warning = classify_ip_warning(self.src_ip, self.default_engine)

        self._version = 0
        self._running = False
        self._stop = False
        self._progress = 0
        self._total = 0
        self._scenario: str | None = None
        self._phase: str | None = None
        self._speed: str = "normal"
        self._log: list[dict[str, Any]] = []

        self._started_mono = 0.0
        self._finished_elapsed = 0.0
        self._events_sent = 0
        self._records_failed = 0
        self._ports_probed_set: set[int] = set()
        self._hits_accepted = 0
        self._hits_blocked = 0
        self._target_isolated = False
        self._defender_detected = False
        self._defender_pattern: str | None = None
        self._phases: list[dict[str, Any]] = []
        self._telemetry: list[dict[str, Any]] = []
        self._target_info: dict[str, Any] | None = None
        self._last_summary: dict[str, Any] | None = None

        self._active_engine_url = self.default_engine
        self._doctor_url = self.default_engine
        self._doctor_connected = False
        self._doctor_service: str | None = None
        self._doctor_lan_ip: str | None = None
        self._doctor_port: int | None = None
        self._doctor_rtt_ms: float | None = None
        self._doctor_last_ok_ts: float | None = None
        self._doctor_last_error: str | None = None
        self._doctor_last_hint: str | None = None
        self._doctor_status_code: int | None = None

        self._manual_endpoints: dict[str, dict[str, Any]] = {}
        self._udp_endpoints: dict[str, dict[str, Any]] = {}
        self._roster: list[dict[str, Any]] = []
        self._roster_error: str | None = None
        self._roster_sig: str = ""

        self._ingest_times: deque[float] = deque(maxlen=16)
        self._hit_times: deque[float] = deque(maxlen=16)

        self._stop_event = threading.Event()
        self._shutdown_event = threading.Event()
        self._roster_wakeup = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._poller_thread: threading.Thread | None = None
        self._preflight_thread: threading.Thread | None = None
        self._roster_thread: threading.Thread | None = None
        self._announce_rx_thread: threading.Thread | None = None

    def _build_doctor_locked(self) -> dict[str, Any]:
        return {
            "engine_url": self._doctor_url,
            "advertised_ip": self.src_ip,
            "ip_category": self._ip_category,
            "ip_warning": self._ip_warning,
            "connected": self._doctor_connected,
            "service": self._doctor_service,
            "engine_lan_ip": self._doctor_lan_ip,
            "engine_port": self._doctor_port,
            "rtt_ms": self._doctor_rtt_ms,
            "last_ok_ts": self._doctor_last_ok_ts,
            "last_error": self._doctor_last_error,
            "last_hint": self._doctor_last_hint,
            "status_code": self._doctor_status_code,
        }

    def _append_log_locked(self, level: str, msg: str) -> None:
        self._log.append({
            "ts": time.time(),
            "level": level,
            "msg": msg,
        })
        if len(self._log) > 300:
            self._log = self._log[-300:]
        self._version += 1

    def get_state(self) -> tuple[dict[str, Any], int]:
        now_mono = time.monotonic()
        with self._lock:
            if self._running and self._started_mono > 0:
                elapsed = max(0.0, now_mono - self._started_mono)
            else:
                elapsed = self._finished_elapsed
            rate_eps = round(self._events_sent / elapsed, 2) if elapsed > 0.25 else 0.0
            payload = {
                "running": self._running,
                "stop": self._stop,
                "progress": self._progress,
                "total": self._total,
                "scenario": self._scenario,
                "phase": self._phase,
                "log": list(self._log),
                "src_ip": self.src_ip,
                "advertised_ip": self.src_ip,
                "ip_warning": self._ip_warning,
                "announce_listening": self.listen_announce,
                "announce_port": self.announce_port,
                "doctor": self._build_doctor_locked(),
                "roster": [dict(r) for r in self._roster],
                "roster_error": self._roster_error,
                "stats": {
                    "events_sent": self._events_sent,
                    "records_sent_ok": self._events_sent,
                    "records_failed": self._records_failed,
                    "ports_probed": len(self._ports_probed_set),
                    "hits_accepted": self._hits_accepted,
                    "hits_blocked": self._hits_blocked,
                    "elapsed_sec": round(elapsed, 2),
                    "rate_eps": rate_eps,
                    "speed": self._speed,
                    "target_isolated": self._target_isolated,
                    "defender_detected": self._defender_detected,
                    "defender_pattern": self._defender_pattern,
                    "phases": [dict(p) for p in self._phases],
                    "telemetry": list(self._telemetry[-8:]),
                    "target": dict(self._target_info) if self._target_info else None,
                    "last_summary": dict(self._last_summary) if self._last_summary else None,
                    "doctor": self._build_doctor_locked(),
                },
            }
            return payload, self._version

    def preflight_engine(self, engine_url: str | None = None) -> dict[str, Any]:
        """Check GET /sim/ping then GET /sim/state and update Connection Doctor."""
        target_url = validate_http_url(engine_url) if engine_url else self.default_engine
        t0 = time.monotonic()
        ok = False
        reason: str | None = None
        hint: str | None = None
        status_code: int | None = None
        service_name: str | None = None
        lan_ip: str | None = None
        engine_port: int | None = None

        try:
            resp = self._session.get(f"{target_url}/sim/ping", timeout=HTTP_TIMEOUT)
            status_code = resp.status_code
            if resp.status_code == 200:
                data = resp.json() if resp.content else {}
                service_name = str(data.get("service") or "cybershield-engine")
                lan_ip = data.get("lan_ip")
                engine_port = data.get("port")
                st_resp = self._session.get(f"{target_url}/sim/state", timeout=HTTP_TIMEOUT)
                status_code = st_resp.status_code
                if st_resp.status_code == 200 and isinstance(st_resp.json(), dict):
                    ok = True
                else:
                    _, reason, hint = _classify_http_failure(
                        status_code=st_resp.status_code,
                        body_text=st_resp.text[:256],
                    )
            elif resp.status_code == 404:
                fallback = self._session.get(f"{target_url}/sim/state", timeout=HTTP_TIMEOUT)
                status_code = fallback.status_code
                if fallback.status_code == 200:
                    service_name = "mock-or-legacy-engine"
                    ok = True
                else:
                    _, reason, hint = _classify_http_failure(
                        status_code=fallback.status_code,
                        body_text=fallback.text[:256],
                    )
            else:
                _, reason, hint = _classify_http_failure(
                    status_code=resp.status_code,
                    body_text=resp.text[:256],
                )
        except Exception as exc:
            _, reason, hint = _classify_http_failure(exc=exc)
            if reason in ("ConnectTimeout", "ConnectionRefused"):
                hint = f"Nothing is listening at {target_url} ({reason}). Your main backend is usually on port 8000. Change Engine URL."

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        with self._lock:
            self._active_engine_url = target_url
            self._doctor_url = target_url
            self._doctor_rtt_ms = rtt_ms
            self._doctor_status_code = status_code
            if ok:
                self._doctor_connected = True
                self._doctor_service = service_name
                self._doctor_lan_ip = lan_ip
                self._doctor_port = engine_port
                self._doctor_last_ok_ts = time.time()
                self._doctor_last_error = None
                self._doctor_last_hint = None
            else:
                self._doctor_connected = False
                self._doctor_last_error = reason
                self._doctor_last_hint = hint
            self._version += 1
            doc_out = self._build_doctor_locked()
        self._roster_wakeup.set()
        return doc_out

    def _verify_endpoint_direct(self, url: str) -> dict[str, Any]:
        """Verify GET {url}/status directly outside lock, checking sim_demo_victim handshake."""
        t0 = time.monotonic()
        try:
            resp = self._session.get(f"{url.rstrip('/')}/status", timeout=HTTP_TIMEOUT)
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            if resp.status_code != 200:
                return {"reachable": False, "error": f"HTTP {resp.status_code}", "rtt_ms": rtt_ms, "mode": None, "data": None}
            body = resp.json()
            if not isinstance(body, dict) or body.get("sim_demo_victim") is not True:
                return {"reachable": False, "error": "Missing sim_demo_victim handshake", "rtt_ms": rtt_ms, "mode": None, "data": None}
            return {
                "reachable": True,
                "error": None,
                "rtt_ms": rtt_ms,
                "mode": str(body.get("mode", "normal")),
                "data": body,
            }
        except requests.RequestException as exc:
            _, reason, _hint = _classify_http_failure(exc=exc)
            return {"reachable": False, "error": reason, "rtt_ms": None, "mode": None, "data": None}
        except Exception:
            return {"reachable": False, "error": "Invalid JSON on /status", "rtt_ms": None, "mode": None, "data": None}

    def refresh_roster_once(self) -> list[dict[str, Any]]:
        """Poll engine /sim/lab/roster, merge UDP/manual endpoints, verify each via GET /status."""
        with self._lock:
            engine_url = self._active_engine_url
            manual_snap = dict(self._manual_endpoints)
            now_wall = time.time()
            udp_snap = {
                k: dict(v)
                for k, v in self._udp_endpoints.items()
                if (now_wall - float(v.get("ts", 0.0))) < 10.0
            }
            if len(udp_snap) != len(self._udp_endpoints):
                self._udp_endpoints = dict(udp_snap)

        eng_rows: list[dict[str, Any]] = []
        roster_err: str | None = None
        roster_ok = False
        eng_rtt: float | None = None
        eng_code: int | None = None
        t0 = time.monotonic()
        try:
            resp = self._session.get(f"{engine_url}/sim/lab/roster", timeout=HTTP_TIMEOUT)
            eng_rtt = round((time.monotonic() - t0) * 1000.0, 1)
            eng_code = resp.status_code
            if resp.status_code == 200:
                parsed = resp.json()
                if isinstance(parsed, list):
                    eng_rows = [r for r in parsed if isinstance(r, dict) and r.get("url")]
                    roster_ok = True
                else:
                    roster_err = "Invalid roster JSON"
            elif resp.status_code == 404:
                roster_err = "Engine lacks /sim/lab/roster (mock or legacy engine)"
            else:
                _, roster_err, _ = _classify_http_failure(status_code=resp.status_code, body_text=resp.text[:256])
        except Exception as exc:
            eng_rtt = round((time.monotonic() - t0) * 1000.0, 1)
            _, roster_err, _ = _classify_http_failure(exc=exc)

        merged_by_url: dict[str, dict[str, Any]] = {}
        for row in eng_rows:
            try:
                u = validate_http_url(str(row["url"]))
            except ValueError:
                continue
            merged_by_url[u] = {
                "id": str(row.get("id") or u),
                "name": str(row.get("name") or row.get("id") or u),
                "role": str(row.get("role") or "workstation"),
                "url": u,
                "ip": str(row.get("ip") or ""),
                "last_seen": row.get("last_seen"),
                "online": bool(row.get("online", True)),
                "source": "engine_roster",
                "reachable_from_engine": row.get("reachable_from_engine"),
                "engine_reach_error": row.get("reach_error"),
            }

        for u, row in udp_snap.items():
            if u not in merged_by_url:
                merged_by_url[u] = {
                    "id": str(row.get("id") or u),
                    "name": str(row.get("name") or row.get("id") or u),
                    "role": str(row.get("role") or "workstation"),
                    "url": u,
                    "ip": str(row.get("ip") or ""),
                    "last_seen": row.get("ts"),
                    "online": True,
                    "source": "udp_announce",
                    "reachable_from_engine": None,
                    "engine_reach_error": "not yet in engine roster",
                }

        for u, row in manual_snap.items():
            if u not in merged_by_url:
                merged_by_url[u] = {
                    "id": str(row.get("device_id") or u),
                    "name": str(row.get("name") or row.get("device_id") or u),
                    "role": str(row.get("role") or "workstation"),
                    "url": u,
                    "ip": str(row.get("ip") or ""),
                    "last_seen": now_wall,
                    "online": True,
                    "source": "manual",
                    "reachable_from_engine": None,
                    "engine_reach_error": "added manually",
                }

        urls = list(merged_by_url.keys())[:32]
        checks: dict[str, dict[str, Any]] = {}
        if len(urls) == 1:
            checks[urls[0]] = self._verify_endpoint_direct(urls[0])
        elif len(urls) > 1:
            with ThreadPoolExecutor(max_workers=min(8, len(urls))) as pool:
                futs = {pool.submit(self._verify_endpoint_direct, u): u for u in urls}
                for fut, u in futs.items():
                    checks[u] = fut.result()

        items_out: list[dict[str, Any]] = []
        for u in urls:
            entry = merged_by_url[u]
            chk = checks[u]
            body = chk.get("data") or {}
            items_out.append({
                "id": str(body.get("device_id") or entry["id"]),
                "name": str(body.get("name") or entry["name"]),
                "role": str(body.get("role") or entry["role"]),
                "url": u,
                "ip": str(body.get("ip") or entry["ip"]),
                "last_seen": entry["last_seen"],
                "online": entry["online"],
                "source": entry["source"],
                "mode": chk["mode"] or "unreachable",
                "reachable_from_engine": entry["reachable_from_engine"],
                "engine_reach_error": entry["engine_reach_error"],
                "reachable_from_generator": bool(chk["reachable"]),
                "generator_reach_error": chk["error"],
                "generator_rtt_ms": chk["rtt_ms"],
            })

        items_out.sort(key=lambda x: (str(x["id"]), str(x["url"])))
        sig = json.dumps(
            [
                (
                    i["id"], i["url"], i["source"], i["mode"],
                    i["reachable_from_engine"], i["engine_reach_error"],
                    i["reachable_from_generator"], i["generator_reach_error"],
                )
                for i in items_out
            ],
            sort_keys=True,
        )

        with self._lock:
            changed = (sig != self._roster_sig) or (roster_err != self._roster_error)
            self._roster = items_out
            self._roster_error = roster_err
            self._roster_sig = sig
            if not self._running and roster_ok:
                self._doctor_connected = True
                self._doctor_last_ok_ts = time.time()
                self._doctor_last_error = None
                self._doctor_last_hint = None
                self._doctor_status_code = eng_code
                self._doctor_rtt_ms = eng_rtt
            elif not self._running and not roster_ok and eng_code != 404 and roster_err:
                self._doctor_connected = False
                self._doctor_last_error = roster_err
                self._doctor_rtt_ms = eng_rtt
            if changed:
                self._version += 1
        return items_out

    def _roster_loop(self) -> None:
        fail_streak = 0
        while not self._shutdown_event.is_set():
            try:
                self.refresh_roster_once()
                if self._roster_error and self._roster_error != "Engine lacks /sim/lab/roster (mock or legacy engine)":
                    fail_streak += 1
                    idx = min(fail_streak - 1, len(BACKOFF_SCHEDULE_SECONDS) - 1)
                    wait_s = BACKOFF_SCHEDULE_SECONDS[idx]
                else:
                    fail_streak = 0
                    wait_s = ROSTER_POLL_INTERVAL_SECONDS
            except Exception:
                fail_streak += 1
                wait_s = BACKOFF_SCHEDULE_SECONDS[min(fail_streak - 1, len(BACKOFF_SCHEDULE_SECONDS) - 1)]
            self._roster_wakeup.wait(wait_s)
            self._roster_wakeup.clear()

    def _announce_rx_loop(self) -> None:
        """Optional listener for UDP JSON beacons from endpoints (off by default)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", self.announce_port))
            sock.settimeout(0.5)
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return

        try:
            while not self._shutdown_event.is_set():
                try:
                    raw, _addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    msg = json.loads(raw.decode("utf-8", errors="replace"))
                    if not isinstance(msg, dict) or not msg.get("url"):
                        continue
                    cleaned = validate_http_url(str(msg["url"]))
                    with self._lock:
                        self._udp_endpoints[cleaned] = {
                            "id": str(msg.get("id") or cleaned),
                            "name": str(msg.get("name") or msg.get("id") or cleaned),
                            "role": str(msg.get("role") or "workstation"),
                            "ip": str(msg.get("ip") or ""),
                            "url": cleaned,
                            "ts": time.time(),
                        }
                    self._roster_wakeup.set()
                except Exception:
                    continue
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start_startup_preflight(self) -> None:
        if not (self._preflight_thread and self._preflight_thread.is_alive()):
            def _run() -> None:
                try:
                    doc = self.preflight_engine(self.default_engine)
                    if doc.get("connected"):
                        print(
                            f"[PREFLIGHT] Engine: {doc['engine_url']} reachable ({doc.get('service')}, {doc.get('rtt_ms')} ms)"
                        )
                    else:
                        print(
                            f"[PREFLIGHT] Engine: {doc['engine_url']} NOT reachable: {doc.get('last_error')} | Hint: {doc.get('last_hint')}"
                        )
                except Exception:
                    pass

            self._preflight_thread = threading.Thread(target=_run, name="attacker-preflight", daemon=True)
            self._preflight_thread.start()

        if not (self._roster_thread and self._roster_thread.is_alive()):
            self._roster_thread = threading.Thread(target=self._roster_loop, name="attacker-roster-poller", daemon=True)
            self._roster_thread.start()

        if self.listen_announce and not (self._announce_rx_thread and self._announce_rx_thread.is_alive()):
            self._announce_rx_thread = threading.Thread(target=self._announce_rx_loop, name="attacker-udp-rx", daemon=True)
            self._announce_rx_thread.start()

    def probe_victim(self, victim_url: str) -> dict[str, Any]:
        cleaned = validate_http_url(victim_url)
        try:
            resp = self._session.get(f"{cleaned}/status", timeout=HTTP_TIMEOUT)
        except requests.RequestException as exc:
            raise HTTPException(status_code=400, detail=f"Target unreachable ({exc.__class__.__name__}): {exc}")
        if resp.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Target returned HTTP {resp.status_code}")
        try:
            data = resp.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Target returned invalid JSON")
        if not isinstance(data, dict) or data.get("sim_demo_victim") is not True:
            raise HTTPException(status_code=400, detail="Target is not a Demo Victim App - refusing.")
        info = {
            "device_id": str(data.get("device_id", "")),
            "role": str(data.get("role", "workstation")),
            "ip": str(data.get("ip", "")),
            "mode": str(data.get("mode", "normal")),
            "name": str(data.get("name", data.get("device_id", "Target"))),
        }
        with self._lock:
            self._manual_endpoints[cleaned] = dict(info)
            self._version += 1
        self._roster_wakeup.set()
        return info

    def start(self, req: StartRequest) -> dict[str, Any]:
        if req.scenario not in VALID_SCENARIOS:
            raise HTTPException(status_code=400, detail=f"Unknown scenario: {req.scenario}")
        if req.speed not in VALID_SPEEDS:
            raise HTTPException(status_code=400, detail=f"Invalid speed: {req.speed}")

        try:
            engine_url = validate_http_url(req.engine_url)
            victim_url = validate_http_url(req.victim_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        with self._lock:
            if self._running:
                raise HTTPException(status_code=409, detail="Simulation scenario is already running")

        # Mandatory handshake outside lock
        target_info = self.probe_victim(victim_url)
        steps, phases = _build_scenario_plan(req.scenario)

        with self._lock:
            if self._running:
                raise HTTPException(status_code=409, detail="Simulation scenario is already running")
            self._running = True
            self._stop = False
            self._stop_event.clear()
            self._progress = 0
            self._total = len(steps)
            self._scenario = req.scenario
            self._phase = phases[0]["name"] if phases else None
            self._speed = req.speed
            self._log = []
            self._started_mono = time.monotonic()
            self._finished_elapsed = 0.0
            self._events_sent = 0
            self._records_failed = 0
            self._ports_probed_set = set()
            self._hits_accepted = 0
            self._hits_blocked = 0
            self._active_engine_url = engine_url
            self._doctor_url = engine_url
            self._target_isolated = target_info.get("mode") == "isolated"
            self._defender_detected = False
            self._defender_pattern = None
            self._phases = phases
            self._telemetry = []
            self._target_info = target_info
            self._ingest_times.clear()
            self._hit_times.clear()

            self._append_log_locked(
                "info",
                f"[init] Handshake verified: {target_info['device_id']} ({target_info['ip']}, role={target_info['role']})",
            )
            self._append_log_locked(
                "info",
                f"[init] Launching simulated scenario '{req.scenario}' ({req.speed} rate, capped <= 2 req/s)",
            )

            self._worker_thread = threading.Thread(
                target=self._run_scenario_loop,
                args=(engine_url, victim_url, req.scenario, req.speed, target_info, steps),
                name="attacker-scenario",
                daemon=True,
            )
            self._poller_thread = threading.Thread(
                target=self._poll_defender_loop,
                args=(engine_url, target_info["device_id"]),
                name="attacker-defender-poller",
                daemon=True,
            )
            self._worker_thread.start()
            self._poller_thread.start()

        return {"started": True, "target": target_info["device_id"]}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._running and not self._stop:
                self._stop = True
                self._append_log_locked("warn", "[!] Abort signal received — halting after current tick")
            else:
                self._stop = True
                self._version += 1
        self._stop_event.set()
        return {"ok": True}

    def shutdown(self) -> None:
        self._shutdown_event.set()
        self._stop_event.set()
        self._roster_wakeup.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
        if self._poller_thread and self._poller_thread.is_alive():
            self._poller_thread.join(timeout=2.0)
        if self._preflight_thread and self._preflight_thread.is_alive():
            self._preflight_thread.join(timeout=1.5)
        if self._roster_thread and self._roster_thread.is_alive():
            self._roster_thread.join(timeout=2.0)
        if self._announce_rx_thread and self._announce_rx_thread.is_alive():
            self._announce_rx_thread.join(timeout=1.5)
        try:
            self._session.close()
        except Exception:
            pass

    def is_shutting_down(self) -> bool:
        return self._shutdown_event.is_set()

    def _respect_rate_cap(self, stamps: deque[float]) -> bool:
        """Sleep if needed so stamps NEVER exceed 2 calls in any 1.0 s window."""
        while not self._stop_event.is_set() and not self._shutdown_event.is_set():
            now = time.monotonic()
            wait_for = 0.0
            if stamps:
                gap = now - stamps[-1]
                if gap < MIN_EVENT_GAP_SECONDS:
                    wait_for = max(wait_for, MIN_EVENT_GAP_SECONDS - gap)
            if len(stamps) >= 2:
                span = now - stamps[-2]
                if span < SLIDING_WINDOW_SECONDS:
                    wait_for = max(wait_for, SLIDING_WINDOW_SECONDS - span)
            if wait_for <= 0.001:
                stamps.append(time.monotonic())
                return True
            if self._stop_event.wait(wait_for):
                return False
        return False

    def _poll_defender_loop(self, engine_url: str, target_id: str) -> None:
        detected_logged = False
        isolated_logged = False
        while not self._stop_event.is_set() and not self._shutdown_event.is_set():
            with self._lock:
                if not self._running:
                    break
            try:
                resp = self._session.get(f"{engine_url}/sim/state", timeout=HTTP_TIMEOUT)
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        inc = data.get("incident")
                        if isinstance(inc, dict) and (
                            inc.get("src_ip") == self.src_ip or inc.get("dst_id") == target_id
                        ):
                            pattern = str(inc.get("pattern") or "ANOMALY_DETECTED")
                            with self._lock:
                                self._defender_detected = True
                                self._defender_pattern = pattern
                                if not detected_logged:
                                    detected_logged = True
                                    self._append_log_locked(
                                        "warn",
                                        f"[!] IDS alert observed — target may be hardened ({pattern})",
                                    )
                                else:
                                    self._version += 1

                        devices = data.get("devices")
                        if isinstance(devices, list):
                            for dev in devices:
                                if isinstance(dev, dict) and dev.get("id") == target_id:
                                    is_iso = dev.get("state") == "isolated" or dev.get("isolated") is True
                                    if is_iso:
                                        with self._lock:
                                            was = self._target_isolated
                                            self._target_isolated = True
                                            if not isolated_logged and not was:
                                                isolated_logged = True
                                                self._append_log_locked(
                                                    "bad",
                                                    "[x] Connection refused — target quarantined by CyberShield AI",
                                                )
                                            else:
                                                self._version += 1
                                    break
            except Exception:
                pass
            if self._stop_event.wait(0.55):
                break

    def _run_scenario_loop(
        self,
        engine_url: str,
        victim_url: str,
        scenario: str,
        speed: str,
        target_info: dict[str, Any],
        steps: list[dict[str, Any]],
    ) -> None:
        target_id = target_info["device_id"]
        target_ip = target_info.get("ip") or "127.0.0.1"
        speed_mult = 2.0 if speed == "slow" else 1.0
        isolated_logged = False
        engine_hint_logged = False
        run_session_id = f"lab-sess-{uuid.uuid4().hex[:12]}"

        ingest_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=64)
        ingest_stop = threading.Event()

        def _ingest_worker() -> None:
            nonlocal engine_hint_logged
            while not ingest_stop.is_set() and not self._shutdown_event.is_set():
                try:
                    job = ingest_queue.get(timeout=0.2)
                except queue.Empty:
                    continue
                if job is None:
                    ingest_queue.task_done()
                    break
                done_evt: threading.Event = job["done"]
                row_ref: dict[str, Any] | None = job.get("row")
                port_val = int(job["port"])
                ev_payload = job["payload"]
                if not self._respect_rate_cap(self._ingest_times):
                    done_evt.set()
                    ingest_queue.task_done()
                    continue

                t_ing = time.monotonic()
                try:
                    r_ing = self._session.post(f"{engine_url}/sim/ingest", json=ev_payload, timeout=HTTP_TIMEOUT)
                    rtt_ms = round((time.monotonic() - t_ing) * 1000.0, 1)
                    if r_ing.status_code == 200:
                        with self._lock:
                            self._events_sent += 1
                            self._ports_probed_set.add(port_val)
                            self._doctor_url = engine_url
                            self._doctor_connected = True
                            self._doctor_last_ok_ts = time.time()
                            self._doctor_last_error = None
                            self._doctor_last_hint = None
                            self._doctor_status_code = 200
                            self._doctor_rtt_ms = rtt_ms
                            engine_hint_logged = False
                            if row_ref is not None:
                                row_ref["status"] = 200
                                row_ref["reason"] = "200 OK"
                            self._version += 1
                    else:
                        code_tok, reason_lbl, hint_txt = _classify_http_failure(
                            status_code=r_ing.status_code,
                            body_text=r_ing.text[:256],
                        )
                        with self._lock:
                            self._records_failed += 1
                            self._doctor_url = engine_url
                            self._doctor_connected = False
                            self._doctor_last_error = reason_lbl
                            self._doctor_last_hint = hint_txt
                            self._doctor_status_code = r_ing.status_code
                            self._doctor_rtt_ms = rtt_ms
                            if row_ref is not None:
                                row_ref["status"] = code_tok
                                row_ref["reason"] = reason_lbl
                            if not engine_hint_logged:
                                engine_hint_logged = True
                                self._append_log_locked("warn", f"[!] Engine ingest {reason_lbl} — Hint: {hint_txt}")
                            else:
                                self._append_log_locked("warn", f"[!] Engine ingest {reason_lbl}, continuing")
                except requests.RequestException as exc:
                    rtt_ms = round((time.monotonic() - t_ing) * 1000.0, 1)
                    code_tok, reason_lbl, hint_txt = _classify_http_failure(exc=exc)
                    if reason_lbl in ("ConnectTimeout", "ConnectionRefused"):
                        hint_txt = f"Nothing is listening at {engine_url} ({reason_lbl}). Your main backend is usually on port 8000. Change Engine URL."
                    with self._lock:
                        self._records_failed += 1
                        self._doctor_url = engine_url
                        self._doctor_connected = False
                        self._doctor_last_error = reason_lbl
                        self._doctor_last_hint = hint_txt
                        self._doctor_status_code = None
                        self._doctor_rtt_ms = rtt_ms
                        if row_ref is not None:
                            row_ref["status"] = code_tok
                            row_ref["reason"] = reason_lbl
                        if not engine_hint_logged:
                            engine_hint_logged = True
                            self._append_log_locked("warn", f"[!] Engine unreachable ({reason_lbl}) — Hint: {hint_txt}")
                        else:
                            self._append_log_locked("warn", f"[!] Engine unreachable ({reason_lbl}), continuing")
                finally:
                    done_evt.set()
                    ingest_queue.task_done()

        ingest_worker = threading.Thread(target=_ingest_worker, name="attacker-ingest", daemon=True)
        ingest_worker.start()

        try:
            for idx, step in enumerate(steps):
                if self._stop_event.is_set() or self._shutdown_event.is_set():
                    break

                phase_idx = int(step["phase_idx"])
                phase_name = str(step["phase"])
                with self._lock:
                    self._phase = phase_name
                    for p_i, p_obj in enumerate(self._phases):
                        if p_i < phase_idx:
                            p_obj["status"] = "done"
                            p_obj["progress"] = 100.0
                        elif p_i == phase_idx:
                            p_obj["status"] = "running"
                    self._version += 1

                tick_http_start = time.monotonic()
                telem_row: dict[str, Any] | None = None
                if step["send_ingest"]:
                    port_val = int(step["port"])
                    flows_val = int(step["flows"])
                    is_burst_like = flows_val > 2 or phase_name in ("Enumeration", "Exploitation")
                    ev_payload = {
                        "events": [{
                            "src_ip": self.src_ip,
                            "dst_id": target_id,
                            "dst_port": port_val,
                            "flows": flows_val,
                            "proto": "HTTP" if (is_burst_like and port_val in (80, 443, 8000, 8080, 8443)) else "TCP",
                            "bytes": flows_val * (512 if is_burst_like else 64),
                            "duration_ms": 42.0 if is_burst_like else 11.5,
                            "tcp_flags": {"syn": flows_val, "rst": 0, "ack": flows_val if is_burst_like else 0},
                            "session_id": run_session_id,
                            "seq": idx + 1,
                            "origin": "external",
                        }]
                    }
                    telem_row = {
                        "ts": time.time(),
                        "port": int(step["port"]),
                        "flows": int(step["flows"]),
                        "status": "pending",
                        "reason": "Dispatching to engine...",
                        "hit_status": "pending",
                    }
                    with self._lock:
                        self._telemetry.append(telem_row)
                        if len(self._telemetry) > 32:
                            self._telemetry = self._telemetry[-32:]
                        self._version += 1

                    done_evt = threading.Event()
                    try:
                        ingest_queue.put_nowait({
                            "port": int(step["port"]),
                            "payload": ev_payload,
                            "row": telem_row,
                            "done": done_evt,
                        })
                        # Healthy LAN/loopback engine responds in ~2-30 ms; cap wait so slow/down engine never blocks ticks
                        done_evt.wait(0.25)
                    except queue.Full:
                        with self._lock:
                            self._records_failed += 1
                            telem_row["status"] = "dropped"
                            telem_row["reason"] = "Ingest queue saturated (engine unresponsive)"
                            self._version += 1

                if self._stop_event.is_set() or self._shutdown_event.is_set():
                    break

                # Send simulated hit banner to Target (respecting 2 req/s cap as well)
                if not self._respect_rate_cap(self._hit_times):
                    break

                hit_payload = {
                    "attacker": self.src_ip,
                    "scenario": scenario,
                    "progress": step["progress_text"],
                    "phase": phase_name,
                    "detail": step["detail"],
                }
                hit_status: int | str = "conn_err"
                try:
                    r_hit = self._session.post(f"{victim_url}/sim/hit", json=hit_payload, timeout=HTTP_TIMEOUT)
                    hit_status = r_hit.status_code
                    with self._lock:
                        if r_hit.status_code == 200:
                            self._hits_accepted += 1
                        elif r_hit.status_code == 503:
                            self._hits_blocked += 1
                            self._target_isolated = True
                            if not isolated_logged:
                                isolated_logged = True
                                self._append_log_locked("bad", "[x] Connection refused — target quarantined (HTTP 503)")
                        else:
                            self._append_log_locked("warn", f"[!] Target returned HTTP {r_hit.status_code}")
                except requests.RequestException as exc:
                    code_tok, reason_lbl, _hint = _classify_http_failure(exc=exc)
                    hit_status = code_tok
                    with self._lock:
                        self._append_log_locked("warn", f"[!] Target unreachable ({reason_lbl}) — retrying next tick")

                # Generate realistic fictional terminal output line
                with self._lock:
                    if not step["send_ingest"]:
                        if phase_name == "Persistence":
                            msg = "[persist] Simulated registry startup marker staged (fictional)"
                        else:
                            msg = "[exfil] Simulated encrypted staging chunk 1.2 MB -> sink (fictional)"
                        level = "warn"
                    elif hit_status == 503:
                        msg = f"[blocked] {target_ip}:{step['port']} -> refused (target isolated)"
                        level = "bad"
                    elif scenario == "recon_scan" or phase_name == "Recon":
                        msg = _build_recon_line(target_ip, int(step["port"]))
                        level = "ok" if "open" in msg or "banner" in msg else "info"
                    elif scenario == "burst":
                        msg = f"[burst] {target_ip}:80 -> dispatched {step['flows']} simulated flows (wave {idx + 1}/12)"
                        level = "warn"
                    elif phase_name == "Enumeration":
                        msg = f"[enum] {target_ip}:{step['port']} -> HTTP options & header probe ({step['flows']} flows)"
                        level = "info"
                    else:
                        msg = f"[exploit] {target_ip}:{step['port']} -> simulated handshake test ({step['flows']} flows, fictional)"
                        level = "warn"

                    self._append_log_locked(level, msg)
                    self._progress = idx + 1
                    p_obj = self._phases[phase_idx]
                    p_obj["done"] = int(p_obj["done"]) + 1
                    p_obj["progress"] = round(min(100.0, (p_obj["done"] / max(1, p_obj["total"])) * 100.0), 1)
                    if p_obj["done"] >= p_obj["total"]:
                        p_obj["status"] = "done"

                    if telem_row is not None:
                        telem_row["hit_status"] = hit_status
                    self._version += 1

                # Wait until next tick with +/-15% jitter while keeping schedule accurate
                if idx + 1 < len(steps):
                    raw_wait = float(step["base_wait"]) * random.uniform(0.85, 1.15) * speed_mult
                    min_gap = MIN_EVENT_GAP_SECONDS if step["send_ingest"] else 0.45
                    target_wait = max(min_gap, raw_wait)
                    http_elapsed = max(0.0, time.monotonic() - tick_http_start)
                    remaining = max(0.0, target_wait - http_elapsed)
                    if remaining > 0.005 and self._stop_event.wait(remaining):
                        break
        finally:
            if self._stop or self._shutdown_event.is_set():
                # Discard unstarted queued engine posts on user abort so stop returns promptly
                while True:
                    try:
                        pending = ingest_queue.get_nowait()
                        if pending is not None:
                            pending["done"].set()
                        ingest_queue.task_done()
                    except queue.Empty:
                        break
                ingest_stop.set()
            else:
                try:
                    ingest_queue.put_nowait(None)
                except queue.Full:
                    ingest_stop.set()
                ingest_worker.join(timeout=3.5)

            end_mono = time.monotonic()
            with self._lock:
                self._finished_elapsed = round(max(0.0, end_mono - self._started_mono), 2)
                aborted = self._stop
                self._running = False
                for p_obj in self._phases:
                    if p_obj["status"] == "running":
                        p_obj["status"] = "done" if not aborted else "pending"
                if aborted:
                    self._append_log_locked("warn", f"[stop] Simulation aborted at {self._progress}/{self._total}")
                else:
                    self._append_log_locked(
                        "ok",
                        f"[done] Scenario '{scenario}' finished in {self._finished_elapsed:.1f}s "
                        f"(records_ok={self._events_sent}, failed={self._records_failed}, accepted={self._hits_accepted}, blocked={self._hits_blocked})",
                    )
                self._last_summary = {
                    "scenario": scenario,
                    "duration_sec": self._finished_elapsed,
                    "events_sent": self._events_sent,
                    "records_sent_ok": self._events_sent,
                    "records_failed": self._records_failed,
                    "ports_probed": len(self._ports_probed_set),
                    "hits_accepted": self._hits_accepted,
                    "hits_blocked": self._hits_blocked,
                    "defender_detected": self._defender_detected,
                    "defender_pattern": self._defender_pattern,
                    "target_isolated": self._target_isolated,
                    "aborted": aborted,
                    "finished_at": time.time(),
                }
                self._version += 1
            self._stop_event.set()


runtime: AttackerRuntime | None = None


def get_runtime() -> AttackerRuntime:
    global runtime
    if runtime is None:
        eng_url = default_engine_url() or "http://127.0.0.1:8000"
        ip = detect_local_ip(eng_url)
        runtime = AttackerRuntime(
            src_ip=ip,
            default_engine=eng_url,
            default_victim=os.environ.get("CYBERSHIELD_VICTIM_URL", "").strip(),
        )
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    rt = get_runtime()
    rt.start_startup_preflight()
    yield
    rt.shutdown()


app = FastAPI(
    title="CyberShield AI — Attacker Simulator App",
    description="Controlled attack telemetry simulator (SIMULATION ONLY).",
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
    return JSONResponse(status_code=500, content={"detail": "Internal attacker simulator error"})


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not STATIC_INDEX_PATH.exists():
        return HTMLResponse("<h1>Attacker UI missing</h1>", status_code=500)
    html = STATIC_INDEX_PATH.read_text(encoding="utf-8")
    return HTMLResponse(
        content=html,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


@app.get("/api/config")
def api_config() -> dict[str, Any]:
    rt = get_runtime()
    return {
        "src_ip": rt.src_ip,
        "advertised_ip": rt.src_ip,
        "ip_warning": rt._ip_warning,
        "default_engine": rt.default_engine,
        "default_victim": rt.default_victim,
    }


@app.get("/api/state")
def api_state() -> dict[str, Any]:
    payload, _ = get_runtime().get_state()
    return payload


@app.post("/api/probe")
def api_probe(req: ProbeRequest) -> dict[str, Any]:
    try:
        cleaned = validate_http_url(req.victim_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return get_runtime().probe_victim(cleaned)


@app.post("/api/test-engine")
def api_test_engine(req: EngineTestRequest | None = None) -> dict[str, Any]:
    rt = get_runtime()
    url_arg = req.engine_url.strip() if req and req.engine_url and req.engine_url.strip() else None
    try:
        doc = rt.preflight_engine(url_arg)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": bool(doc.get("connected")), "doctor": doc}


@app.post("/api/start")
def api_start(req: StartRequest) -> dict[str, Any]:
    return get_runtime().start(req)


@app.post("/api/stop")
def api_stop() -> dict[str, Any]:
    return get_runtime().stop()


@app.get("/events")
async def events(request: Request) -> StreamingResponse:
    rt = get_runtime()

    async def event_stream():
        last_version = -1
        last_push = 0.0
        try:
            while not rt.is_shutting_down():
                if await request.is_disconnected():
                    break
                payload, ver = rt.get_state()
                now_mono = time.monotonic()
                if ver != last_version or (now_mono - last_push) >= 1.0:
                    last_version = ver
                    last_push = now_mono
                    yield f"data: {json.dumps(payload)}\n\n"
                await asyncio.sleep(0.08)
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
    parser = argparse.ArgumentParser(description="CyberShield AI — Attacker Simulator (Simulation Only)")
    parser.add_argument("--port", type=int, default=9002, help="HTTP port (default 9002)")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0)")
    parser.add_argument("--advertise-ip", dest="advertise_ip", default=None, help="Override advertised source LAN IP")
    parser.add_argument("--public-ip", dest="public_ip", default=None, help="Alias for --advertise-ip")
    parser.add_argument(
        "--engine",
        default=None,
        help="Engine base URL (required unless CYBERSHIELD_ENGINE_URL or saved setting exists, e.g. http://192.168.1.10:8000)",
    )
    parser.add_argument("--victim", default="", help="Optional initial target URL (or discover endpoints via /sim/lab/roster)")
    parser.add_argument("--proxy", default=None, help="Optional HTTP proxy URL (off by default)")
    parser.add_argument("--save-engine", action="store_true", help="Save --engine URL inside local .attacker_settings.json")
    parser.add_argument("--listen-announce", action="store_true", help="Listen for optional UDP JSON broadcasts on --announce-port")
    parser.add_argument("--announce-port", type=int, default=DEFAULT_ANNOUNCE_PORT, help="UDP discovery port (default 9099)")
    return parser.parse_args()


def main() -> None:
    global runtime
    args = parse_args()
    raw_engine = args.engine if args.engine else default_engine_url()
    if not raw_engine:
        print(
            "[attacker] ERROR: --engine http://<MAIN_PC_IP>:8000 is required "
            "(no CYBERSHIELD_ENGINE_URL env var or saved setting found). Refusing silent loopback default.",
            file=sys.stderr,
        )
        sys.exit(2)

    default_engine = validate_http_url(raw_engine)
    raw_victim = (args.victim or "").strip() or os.environ.get("CYBERSHIELD_VICTIM_URL", "").strip()
    default_victim = validate_http_url(raw_victim) if raw_victim else ""

    explicit_adv = (
        (args.advertise_ip or "").strip()
        or (args.public_ip or "").strip()
        or os.environ.get("CYBERSHIELD_ADVERTISE_IP", "").strip()
        or os.environ.get("CYBERSHIELD_PUBLIC_IP", "").strip()
    )
    parsed_eng = urlsplit(default_engine)
    eng_host = (parsed_eng.hostname or "").lower()
    if is_loopback_host(eng_host):
        victim_host = (urlsplit(default_victim).hostname or "").lower() if default_victim else ""
        if (explicit_adv and not is_loopback_host(explicit_adv)) or (victim_host and not is_loopback_host(victim_host)):
            print(
                f"[attacker] ERROR: --engine is loopback ({default_engine}) while LAN target/IP was supplied "
                f"(victim={default_victim or 'none'}, advertise_ip={explicit_adv or 'none'}). "
                "Pass --engine http://<MAIN_PC_IP>:8000.",
                file=sys.stderr,
            )
            sys.exit(2)

    lan_ip = explicit_adv if explicit_adv else detect_local_ip(default_engine)
    if args.save_engine:
        _save_engine_url(default_engine)

    all_lan_ips = enumerate_lan_ips(parsed_eng.hostname, parsed_eng.port or 8000)
    if lan_ip and not is_loopback_host(lan_ip) and lan_ip not in all_lan_ips:
        all_lan_ips.insert(0, lan_ip)

    runtime = AttackerRuntime(
        src_ip=lan_ip,
        default_engine=default_engine,
        default_victim=default_victim,
        proxy=args.proxy,
        listen_announce=args.listen_announce,
        announce_port=args.announce_port,
    )

    doc = runtime.preflight_engine(default_engine)

    print("=" * 68)
    print("CyberShield AI — SYNTHETIC TELEMETRY GENERATOR (SIMULATION ONLY)")
    print(f"Source IP     : {runtime.src_ip}")
    print(f"Engine URL    : {runtime.default_engine}")
    if doc.get("connected"):
        print(f"Engine: {runtime.default_engine} reachable ({doc.get('rtt_ms')} ms)")
    else:
        print(f"Engine: {runtime.default_engine} NOT reachable: {doc.get('last_error')} ({doc.get('last_hint')})")
    print(f"Target URL    : {runtime.default_victim or '(auto-discover via Engine /sim/lab/roster)'}")
    print(f"Listening     : http://{args.host}:{args.port}")
    print(f"Local URL     : http://127.0.0.1:{args.port}")
    for lip in all_lan_ips:
        print(f"LAN URL       : http://{lip}:{args.port}")
    if runtime._ip_warning:
        print(f"[!] WARNING: {runtime._ip_warning}")
    if args.listen_announce:
        print(f"UDP Announce  : listening on :{args.announce_port}")
    print("=" * 68)

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
