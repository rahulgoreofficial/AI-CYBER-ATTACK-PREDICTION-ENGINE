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
import math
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
import webbrowser

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
import requests
import uvicorn


VALID_SCENARIOS = {"recon_scan", "burst", "killchain"}
VALID_SPEEDS = {"normal", "slow"}
CAMPAIGN_POLICIES = (
    "vuln_greedy",
    "proximity_first",
    "crit_seeking",
    "mixture",
    "uniform_random",
    "explicit_list",
)
VALID_TEMPOS = {"slow", "normal", "aggressive"}
TEMPO_GAP_SECONDS = {"slow": 1.05, "normal": 0.56, "aggressive": 0.52}

ROLE_PORTS: dict[str, list[int]] = {
    "workstation": [135, 139, 445, 3389, 5985, 80, 443, 22, 5353, 8080, 9001, 5040],
    "web_server": [80, 443, 8000, 8080, 8443, 3000, 5000, 9090, 22, 111, 25, 9200],
    "database": [3306, 5432, 1433, 6379, 27017, 9200, 1521, 5000, 22, 443, 8080, 11211],
    "server": [22, 80, 443, 445, 3389, 8080, 8443, 9000, 9090, 139, 135, 5900],
    "router": [22, 23, 53, 80, 443, 161, 179, 8080, 8443, 1723, 8291, 2000],
    "iot": [23, 80, 554, 1883, 8883, 8080, 22, 53, 502, 443, 1900, 5683],
    "mobile": [443, 80, 5228, 5353, 8080, 62078, 5555, 22, 8443, 9000, 3478, 5060],
}

# Purely public role heuristics local to the generator (never queries engine risk/predictions)
ROLE_PRIORS: dict[str, tuple[float, float, float]] = {
    "workstation": (0.35, 0.50, 0.45),
    "server": (0.75, 0.55, 0.65),
    "web_server": (0.80, 0.65, 0.85),
    "database": (0.95, 0.45, 0.40),
    "router": (0.90, 0.40, 0.70),
    "iot": (0.50, 0.75, 0.65),
    "mobile": (0.40, 0.35, 0.50),
}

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


class CampaignStartRequest(BaseModel):
    engine_url: str = Field(..., min_length=1, max_length=512)
    target_urls: list[str] = Field(default_factory=list, max_length=16)
    seed: int = Field(default=42)
    route_policy: str = Field(default="mixture", min_length=1, max_length=64)
    explicit_route: list[str] = Field(default_factory=list, max_length=16)
    num_hops: int = Field(default=3, ge=1, le=12)
    dwell_s: float = Field(default=5.0, ge=2.0, le=30.0)
    tempo: Literal["slow", "normal", "aggressive"] = "normal"
    stealth: float = Field(default=0.35, ge=0.0, le=1.0)
    on_offline: Literal["skip", "reroute"] = "skip"
    speed: str = "normal"


def _pair_subnet_reach(ip_a: str, ip_b: str, role_a: str, role_b: str) -> float:
    pa = (ip_a or "").split(".")
    pb = (ip_b or "").split(".")
    if len(pa) == 4 and len(pb) == 4 and pa[:3] == pb[:3]:
        return 0.85
    if role_a == role_b:
        return 0.72
    return 0.55


def _softmax_policy_route(
    verified_targets: list[dict[str, Any]],
    *,
    seed: int,
    route_policy: str,
    explicit_route: list[str],
    num_hops: int,
) -> list[dict[str, Any]]:
    """
    Build a deterministic seeded planned route over verified online targets using
    the same stochastic softmax policy families as `research/campaign_sim/policies.py`.
    Uses ONLY public target metadata (role, IP, URL); never reads engine risk/ledger.
    """
    if not verified_targets:
        raise ValueError("At least one online, reachable verified target endpoint is required")

    if route_policy == "explicit_list":
        if not explicit_route:
            raise ValueError("explicit_route is required when route_policy is 'explicit_list'")
        by_url = {t["url"].rstrip("/"): t for t in verified_targets}
        by_id = {t["device_id"]: t for t in verified_targets}
        by_name = {t["name"]: t for t in verified_targets}
        resolved: list[dict[str, Any]] = []
        for token in explicit_route:
            cleaned = str(token).strip().rstrip("/")
            match = by_url.get(cleaned) or by_id.get(cleaned) or by_name.get(cleaned)
            if not match:
                raise ValueError(f"Explicit route target '{token}' is not online/reachable/verified")
            resolved.append(dict(match))
        out: list[dict[str, Any]] = []
        for i in range(num_hops):
            out.append(dict(resolved[i % len(resolved)]))
        return out

    rng = random.Random(seed)
    pool = sorted(verified_targets, key=lambda x: (str(x["device_id"]), str(x["url"])))
    if route_policy == "uniform_random":
        entry = rng.choice(pool)
    else:
        ew = []
        for cand in pool:
            _crit, vuln, exp = ROLE_PRIORS.get(cand["role"], (0.5, 0.5, 0.5))
            ew.append(math.exp((0.65 * exp + 0.35 * vuln) / 0.25))
        entry = rng.choices(pool, weights=ew, k=1)[0]

    route: list[dict[str, Any]] = [dict(entry)]
    visited: set[str] = {entry["device_id"]}

    raw_mix = [-math.log(max(1e-9, 1.0 - rng.random())) for _ in range(3)]
    mix_tot = sum(raw_mix) or 1.0
    wv, wp, wc = (raw_mix[0] / mix_tot, raw_mix[1] / mix_tot, raw_mix[2] / mix_tot)
    params = {
        "vuln_greedy": (0.14, 0.05),
        "proximity_first": (0.14, 0.05),
        "crit_seeking": (0.15, 0.06),
        "mixture": (0.17, 0.07),
        "uniform_random": (1.00, 1.00),
    }
    tau, eps = params.get(route_policy, (0.15, 0.05))

    while len(route) < num_hops:
        cur = route[-1]
        cands = [t for t in pool if t["device_id"] not in visited]
        if not cands:
            cands = [t for t in pool if t["device_id"] != cur["device_id"]] or list(pool)
        k = len(cands)
        if route_policy == "uniform_random" or k == 1:
            nxt = rng.choice(cands)
        else:
            utils: list[float] = []
            for cand in cands:
                crit, vuln, exp = ROLE_PRIORS.get(cand["role"], (0.5, 0.5, 0.5))
                reach = _pair_subnet_reach(cur["ip"], cand["ip"], cur["role"], cand["role"])
                dist_gain = 1.0 if cand["role"] in ("database", "router", "server") else 0.5
                u_vuln = 0.70 * vuln + 0.15 * exp + 0.15 * reach
                u_prox = 0.85 * reach + 0.15 * exp
                u_crit = 0.55 * dist_gain + 0.35 * crit + 0.10 * reach
                if route_policy == "vuln_greedy":
                    utils.append(u_vuln)
                elif route_policy == "proximity_first":
                    utils.append(u_prox)
                elif route_policy == "crit_seeking":
                    utils.append(u_crit)
                else:
                    utils.append(wv * u_vuln + wp * u_prox + wc * u_crit)
            max_u = max(utils)
            exps = [math.exp((u - max_u) / max(1e-4, tau)) for u in utils]
            sum_e = sum(exps) or 1.0
            probs = [(1.0 - eps) * (ev / sum_e) + eps * (1.0 / k) for ev in exps]
            tot_p = sum(probs) or 1.0
            norm_probs = [p / tot_p for p in probs]
            r = rng.random()
            cum = 0.0
            nxt = cands[-1]
            for cand, p_val in zip(cands, norm_probs):
                cum += p_val
                if r <= cum:
                    nxt = cand
                    break
        route.append(dict(nxt))
        visited.add(nxt["device_id"])
    return route


def _build_hop_steps(
    hop_idx: int,
    total_hops: int,
    target: dict[str, Any],
    *,
    dwell_s: float,
    tempo: str,
    stealth: float,
    speed: str,
    rng: random.Random,
) -> list[dict[str, Any]]:
    speed_mult = 2.0 if speed == "slow" else 1.0
    base_gap = max(MIN_EVENT_GAP_SECONDS, TEMPO_GAP_SECONDS.get(tempo, 0.56) * speed_mult)
    n_steps = max(3, min(14, int(round(dwell_s / base_gap))))

    base_ports = list(ROLE_PORTS.get(target["role"], RECON_PORTS[:12]))
    while len(base_ports) < n_steps:
        for p in RECON_PORTS:
            if p not in base_ports:
                base_ports.append(p)
            if len(base_ports) >= n_steps:
                break
    selected_ports = base_ports[:n_steps]
    if stealth > 0.70:
        rng.shuffle(selected_ports)
    elif stealth >= 0.30 and len(selected_ports) >= 4:
        split = len(selected_ports) // 2
        tail = selected_ports[split:]
        rng.shuffle(tail)
        selected_ports = selected_ports[:split] + tail

    steps: list[dict[str, Any]] = []
    for idx, port in enumerate(selected_ports):
        frac = (idx + 1) / float(n_steps)
        if frac <= 0.35:
            stage = "Reconnaissance (TA0043)"
        elif frac <= 0.75:
            stage = "Discovery (TA0007)"
        elif frac <= 0.90:
            stage = "Lateral Movement (T1021)" if hop_idx > 0 else "Initial Access (T1190)"
        else:
            stage = "Collection Prep (TA0009)"
        steps.append({
            "step_idx": idx,
            "port": int(port),
            "flows": 1 if stealth >= 0.5 else rng.randint(1, 3),
            "stage": stage,
            "base_wait": base_gap,
            "pre_hop_probe": (hop_idx + 1 < total_hops and idx == n_steps - 1 and stealth < 0.85),
            "progress_text": f"Hop {hop_idx + 1}/{total_hops} · {idx + 1}/{n_steps} (:{port})",
            "detail": f"{stage} synthetic probe port {port} -> {target['device_id']}",
        })
    return steps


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
            "progress_text": f"Validation {idx + 1}/6 (:{port})",
            "detail": f"Synthetic stage-3 service probe port {port} (lab telemetry)",
        })
    for idx in range(4):
        steps.append({
            "phase": "Persistence",
            "phase_idx": 3,
            "send_ingest": False,
            "port": 445,
            "flows": 0,
            "base_wait": 1.0,
            "progress_text": f"Persistence {idx + 1}/4 (stage indicator)",
            "detail": "Synthetic TA0003 persistence visual state (lab telemetry)",
        })
    for idx in range(4):
        steps.append({
            "phase": "Exfiltration",
            "phase_idx": 4,
            "send_ingest": False,
            "port": 443,
            "flows": 0,
            "base_wait": 1.0,
            "progress_text": f"Exfiltration {idx + 1}/4 (stage indicator)",
            "detail": "Synthetic TA0010 staging visual state (lab telemetry)",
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
        self._skip_event = threading.Event()
        self._paused: bool = False
        self._campaign: dict[str, Any] = self._empty_campaign_state()
        self._worker_thread: threading.Thread | None = None
        self._poller_thread: threading.Thread | None = None
        self._preflight_thread: threading.Thread | None = None
        self._roster_thread: threading.Thread | None = None
        self._announce_rx_thread: threading.Thread | None = None

    @staticmethod
    def _empty_campaign_state() -> dict[str, Any]:
        return {
            "active": False,
            "mode": "single",
            "campaign_id": None,
            "paused": False,
            "policy": None,
            "seed": None,
            "tempo": "normal",
            "stealth": 0.35,
            "on_offline": "skip",
            "current_hop": 0,
            "total_hops": 0,
            "current_target_id": None,
            "skipped_hops": 0,
            "rerouted_hops": 0,
            "last_ledger_ts": None,
            "planned_route": [],
        }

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
                "campaign": {
                    **self._campaign,
                    "planned_route": [dict(h) for h in self._campaign.get("planned_route", [])],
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
                "online": bool(entry["online"]),
                "selectable": bool(entry["online"] and chk["reachable"]),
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
                    i["id"], i["url"], i["source"], i["mode"], i["online"], i["selectable"],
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
            offline_entry = next((r for r in self._roster if r.get("url") == victim_url and r.get("online") is False), None)
            if offline_entry is not None:
                raise HTTPException(status_code=400, detail=f"Target {offline_entry.get('id', victim_url)} is offline on Engine roster")

        # Mandatory handshake outside lock
        target_info = self.probe_victim(victim_url)
        steps, phases = _build_scenario_plan(req.scenario)

        with self._lock:
            if self._running:
                raise HTTPException(status_code=409, detail="Simulation scenario is already running")
            self._running = True
            self._stop = False
            self._paused = False
            self._stop_event.clear()
            self._skip_event.clear()
            self._campaign = self._empty_campaign_state()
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

            tgt_label = target_info.get("name") or target_info["device_id"]
            self._append_log_locked(
                "info",
                f"[init] Handshake verified: {tgt_label} ({target_info['ip']}, role={target_info['role']})",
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

    def start_campaign(self, req: CampaignStartRequest) -> dict[str, Any]:
        if req.route_policy not in CAMPAIGN_POLICIES:
            raise HTTPException(status_code=400, detail=f"Invalid route_policy: {req.route_policy}")
        if req.speed not in VALID_SPEEDS:
            raise HTTPException(status_code=400, detail=f"Invalid speed: {req.speed}")
        try:
            engine_url = validate_http_url(req.engine_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        with self._lock:
            if self._running:
                raise HTTPException(status_code=409, detail="Simulation scenario is already running")
            roster_snap = list(self._roster)

        raw_urls: list[str] = []
        if req.target_urls:
            seen_u: set[str] = set()
            for raw_u in req.target_urls:
                try:
                    cu = validate_http_url(raw_u)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=f"Invalid target URL '{raw_u}': {exc}")
                roster_match = next((r for r in roster_snap if r.get("url") == cu), None)
                if roster_match is not None and not roster_match.get("selectable", True):
                    raise HTTPException(status_code=400, detail=f"Target {cu} is offline or unreachable")
                if cu not in seen_u:
                    seen_u.add(cu)
                    raw_urls.append(cu)
        else:
            raw_urls = [r["url"] for r in roster_snap if r.get("selectable")]

        if not raw_urls:
            raise HTTPException(status_code=400, detail="No online, reachable verified endpoints available for campaign")

        verified_targets: list[dict[str, Any]] = []
        for u in raw_urls:
            info = self.probe_victim(u)
            verified_targets.append({**info, "url": u})

        try:
            planned_route = _softmax_policy_route(
                verified_targets,
                seed=req.seed,
                route_policy=req.route_policy,
                explicit_route=req.explicit_route,
                num_hops=req.num_hops,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        campaign_id = f"camp-s7-{uuid.uuid4().hex[:10]}"
        route_cards = [
            {
                "hop_index": idx,
                "device_id": t["device_id"],
                "name": t["name"],
                "role": t["role"],
                "ip": t["ip"],
                "url": t["url"],
                "status": "pending",
                "steps_done": 0,
                "steps_total": 0,
            }
            for idx, t in enumerate(planned_route)
        ]
        phases = [
            {
                "name": f"Hop {idx + 1}: {t['device_id']}",
                "status": "pending",
                "progress": 0.0,
                "total": 1,
                "done": 0,
            }
            for idx, t in enumerate(planned_route)
        ]

        with self._lock:
            if self._running:
                raise HTTPException(status_code=409, detail="Simulation scenario is already running")
            self._running = True
            self._stop = False
            self._paused = False
            self._stop_event.clear()
            self._skip_event.clear()
            self._progress = 0
            self._total = len(planned_route)
            self._scenario = f"campaign:{req.route_policy}"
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
            self._target_isolated = False
            self._defender_detected = False
            self._defender_pattern = None
            self._phases = phases
            self._telemetry = []
            self._target_info = dict(planned_route[0])
            self._ingest_times.clear()
            self._hit_times.clear()
            self._campaign = {
                "active": True,
                "mode": "campaign",
                "campaign_id": campaign_id,
                "paused": False,
                "policy": req.route_policy,
                "seed": req.seed,
                "tempo": req.tempo,
                "stealth": round(float(req.stealth), 3),
                "on_offline": req.on_offline,
                "current_hop": 0,
                "total_hops": len(planned_route),
                "current_target_id": planned_route[0]["device_id"],
                "skipped_hops": 0,
                "rerouted_hops": 0,
                "last_ledger_ts": None,
                "planned_route": route_cards,
            }
            self._append_log_locked(
                "info",
                f"[campaign] Planned {len(planned_route)}-hop route (policy={req.route_policy}, seed={req.seed}, operator-only): "
                + " -> ".join(t["device_id"] for t in planned_route),
            )

            self._worker_thread = threading.Thread(
                target=self._run_campaign_loop,
                args=(engine_url, campaign_id, planned_route, req),
                name="attacker-campaign",
                daemon=True,
            )
            self._poller_thread = threading.Thread(
                target=self._poll_defender_loop,
                args=(engine_url, planned_route[0]["device_id"]),
                name="attacker-defender-poller",
                daemon=True,
            )
            self._worker_thread.start()
            self._poller_thread.start()

        return {
            "started": True,
            "campaign_id": campaign_id,
            "planned_route": [t["device_id"] for t in planned_route],
        }

    def pause_campaign(self) -> dict[str, Any]:
        with self._lock:
            if not self._running or not self._campaign.get("active"):
                raise HTTPException(status_code=400, detail="No active campaign to pause")
            self._paused = True
            self._campaign["paused"] = True
            self._append_log_locked("warn", "[pause] Campaign paused by operator")
            return {"ok": True, "paused": True}

    def resume_campaign(self) -> dict[str, Any]:
        with self._lock:
            if not self._running or not self._campaign.get("active"):
                raise HTTPException(status_code=400, detail="No active campaign to resume")
            self._paused = False
            self._campaign["paused"] = False
            self._append_log_locked("ok", "[resume] Campaign resumed by operator")
            return {"ok": True, "paused": False}

    def skip_campaign_hop(self) -> dict[str, Any]:
        with self._lock:
            if not self._running or not self._campaign.get("active"):
                raise HTTPException(status_code=400, detail="No active campaign to skip hop")
            cur_id = self._campaign.get("current_target_id")
            self._paused = False
            self._campaign["paused"] = False
            self._skip_event.set()
            self._append_log_locked("warn", f"[skip] Operator skipped remaining steps on {cur_id}")
            return {"ok": True, "skipped": cur_id}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._running and not self._stop:
                self._stop = True
                self._paused = False
                if self._campaign.get("active"):
                    self._campaign["paused"] = False
                self._append_log_locked("warn", "[!] Abort signal received — halting after current tick")
            else:
                self._stop = True
                self._paused = False
                self._version += 1
        self._stop_event.set()
        self._skip_event.set()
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
                active_tid = str(self._campaign.get("current_target_id") or target_id)
            try:
                resp = self._session.get(f"{engine_url}/sim/state", timeout=HTTP_TIMEOUT)
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        inc = data.get("incident")
                        if isinstance(inc, dict) and (
                            inc.get("src_ip") == self.src_ip or inc.get("dst_id") == active_tid
                        ):
                            pattern = str(inc.get("pattern") or "ANOMALY_DETECTED")
                            with self._lock:
                                self._defender_detected = True
                                self._defender_pattern = pattern
                                if not detected_logged:
                                    detected_logged = True
                                    self._append_log_locked(
                                        "warn",
                                        f"[!] IDS alert observed — {active_tid} ({pattern})",
                                    )
                                else:
                                    self._version += 1

                        devices = data.get("devices")
                        if isinstance(devices, list):
                            for dev in devices:
                                if isinstance(dev, dict) and dev.get("id") == active_tid:
                                    is_iso = dev.get("state") == "isolated" or dev.get("isolated") is True
                                    with self._lock:
                                        was = self._target_isolated
                                        self._target_isolated = is_iso
                                        if is_iso and not isolated_logged and not was:
                                            isolated_logged = True
                                            self._append_log_locked(
                                                "bad",
                                                f"[x] Connection refused — {active_tid} quarantined by CyberShield AI",
                                            )
                                        elif was != is_iso:
                                            self._version += 1
                                    break
            except Exception:
                pass
            if self._stop_event.wait(0.55):
                break

    def _wait_if_paused(self) -> bool:
        """Sleep cleanly while campaign is paused; returns False if aborted or skipped."""
        while not self._stop_event.is_set() and not self._shutdown_event.is_set():
            with self._lock:
                if not self._paused:
                    return True
            if self._skip_event.is_set():
                return True
            time.sleep(0.05)
        return False

    def _run_campaign_loop(
        self,
        engine_url: str,
        campaign_id: str,
        planned_route: list[dict[str, Any]],
        req: CampaignStartRequest,
    ) -> None:
        rng = random.Random(req.seed + 1009)
        prev_compromised: dict[str, Any] | None = None
        visited_ids: set[str] = set()
        seq_counter = 0

        try:
            hop_idx = 0
            while hop_idx < len(planned_route):
                if self._stop_event.is_set() or self._shutdown_event.is_set():
                    break
                if not self._wait_if_paused():
                    break

                cur_target = planned_route[hop_idx]
                cur_id = cur_target["device_id"]
                cur_url = cur_target["url"]
                visited_ids.add(cur_id)

                # Verify target live immediately before starting hop
                try:
                    live_probe = self.probe_victim(cur_url)
                    cur_target["ip"] = live_probe.get("ip") or cur_target["ip"]
                except HTTPException:
                    with self._lock:
                        self._campaign["planned_route"][hop_idx]["status"] = "offline"
                        self._phases[hop_idx]["status"] = "done"
                        self._campaign["skipped_hops"] = int(self._campaign["skipped_hops"]) + 1
                        self._append_log_locked("warn", f"[offline] Endpoint {cur_id} unreachable before hop start ({req.on_offline})")
                        roster_snap = list(self._roster)
                    if req.on_offline == "reroute":
                        future_ids = {t["device_id"] for t in planned_route[hop_idx:]}
                        alt = next(
                            (r for r in roster_snap if r.get("selectable") and r.get("id") not in (visited_ids | future_ids)),
                            None,
                        ) or next(
                            (r for r in roster_snap if r.get("selectable") and r.get("id") not in visited_ids),
                            None,
                        )
                        if alt:
                            try:
                                alt_info = self.probe_victim(alt["url"])
                                alt_target = {**alt_info, "url": alt["url"]}
                                planned_route[hop_idx] = alt_target
                                with self._lock:
                                    self._campaign["rerouted_hops"] = int(self._campaign["rerouted_hops"]) + 1
                                    self._campaign["planned_route"][hop_idx] = {
                                        "hop_index": hop_idx,
                                        "device_id": alt_target["device_id"],
                                        "name": alt_target["name"],
                                        "role": alt_target["role"],
                                        "ip": alt_target["ip"],
                                        "url": alt_target["url"],
                                        "status": "pending",
                                        "steps_done": 0,
                                        "steps_total": 0,
                                    }
                                    self._append_log_locked("info", f"[reroute] Pivoting instead to {alt_target['device_id']}")
                                continue
                            except HTTPException:
                                pass
                    hop_idx += 1
                    continue

                hop_steps = _build_hop_steps(
                    hop_idx,
                    len(planned_route),
                    cur_target,
                    dwell_s=req.dwell_s,
                    tempo=req.tempo,
                    stealth=req.stealth,
                    speed=req.speed,
                    rng=rng,
                )
                with self._lock:
                    self._skip_event.clear()

                # Write ONE evaluation ledger entry strictly at the moment this pivot hop starts
                if prev_compromised is not None:
                    if not self._respect_rate_cap(self._ingest_times):
                        break
                    eval_body = {
                        "campaign_id": campaign_id,
                        "from": prev_compromised["device_id"],
                        "to": cur_id,
                    }
                    try:
                        r_eval = self._session.post(f"{engine_url}/sim/eval/hop", json=eval_body, timeout=HTTP_TIMEOUT)
                        with self._lock:
                            self._campaign["last_ledger_ts"] = time.time()
                            self._append_log_locked(
                                "ok" if r_eval.status_code == 200 else "warn",
                                f"[ledger] Recorded hop {prev_compromised['device_id']} -> {cur_id} (HTTP {r_eval.status_code})",
                            )
                    except requests.RequestException as exc:
                        with self._lock:
                            self._append_log_locked("warn", f"[ledger] /sim/eval/hop failed ({exc.__class__.__name__})")

                hop_session_id = f"{campaign_id}-h{hop_idx}"
                hop_src_ip = prev_compromised["ip"] if prev_compromised is not None else self.src_ip
                hop_origin = "internal" if prev_compromised is not None else "external"
                consec_hit_errs = 0
                hop_aborted_offline = False
                hop_skipped = False

                for step in hop_steps:
                    if self._stop_event.is_set() or self._shutdown_event.is_set():
                        break
                    if not self._wait_if_paused():
                        break
                    if self._skip_event.is_set():
                        self._skip_event.clear()
                        hop_skipped = True
                        break

                    if not self._respect_rate_cap(self._ingest_times):
                        break
                    if step["step_idx"] == 0:
                        with self._lock:
                            self._target_info = dict(cur_target)
                            self._target_isolated = (live_probe.get("mode") == "isolated")
                            self._phase = f"Hop {hop_idx + 1}: {cur_id}"
                            self._campaign["current_hop"] = hop_idx + 1
                            self._campaign["current_target_id"] = cur_id
                            self._campaign["planned_route"][hop_idx]["status"] = "running"
                            self._campaign["planned_route"][hop_idx]["steps_total"] = len(hop_steps)
                            self._phases[hop_idx]["status"] = "running"
                            self._phases[hop_idx]["total"] = len(hop_steps)
                            self._phases[hop_idx]["done"] = 0
                            self._phases[hop_idx]["progress"] = 0.0
                            hop_label = cur_target.get("name") or cur_id
                            self._append_log_locked(
                                "info",
                                f"[hop {hop_idx + 1}/{len(planned_route)}] Active target -> {hop_label} ({cur_target['ip']}, {cur_target['role']})",
                            )

                    seq_counter += 1
                    tick_start = time.monotonic()
                    port_val = int(step["port"])
                    flows_val = int(step["flows"])
                    is_late = "Lateral" in step["stage"] or "Initial" in step["stage"] or "Collection" in step["stage"]

                    events_batch: list[dict[str, Any]] = [
                        {
                            "src_ip": hop_src_ip,
                            "dst_id": cur_id,
                            "dst_port": port_val,
                            "flows": flows_val,
                            "proto": "HTTP" if port_val in (80, 443, 8000, 8080, 8443) else "TCP",
                            "bytes": flows_val * (384 if is_late else 64),
                            "duration_ms": 28.0 if is_late else 11.0,
                            "tcp_flags": {"syn": flows_val, "rst": 1 if hop_origin == "internal" else 0, "ack": flows_val if is_late else 0},
                            "session_id": hop_session_id,
                            "seq": seq_counter,
                            "origin": hop_origin,
                        }
                    ]

                    # Optional early pre-hop internal probe telemetry emitted in the final step of hop
                    nxt_target = planned_route[hop_idx + 1] if (step["pre_hop_probe"] and hop_idx + 1 < len(planned_route)) else None
                    if nxt_target is not None:
                        nxt_ports = ROLE_PORTS.get(nxt_target["role"], RECON_PORTS)
                        events_batch.append({
                            "src_ip": cur_target["ip"],
                            "dst_id": nxt_target["device_id"],
                            "dst_port": int(nxt_ports[0]),
                            "flows": 1,
                            "proto": "TCP",
                            "bytes": 64,
                            "duration_ms": 9.5,
                            "tcp_flags": {"syn": 1, "rst": 1, "ack": 0},
                            "session_id": f"{hop_session_id}-prehop",
                            "seq": seq_counter + 1,
                            "origin": "internal",
                        })

                    telem_row = {
                        "ts": time.time(),
                        "port": port_val,
                        "flows": flows_val,
                        "status": "pending",
                        "reason": "Dispatching",
                        "hit_status": "pending",
                    }
                    with self._lock:
                        self._telemetry.append(telem_row)
                        if len(self._telemetry) > 32:
                            self._telemetry = self._telemetry[-32:]
                        self._version += 1

                    # Send hit ONLY to currently active hop endpoint first so Endpoint UI syncs in <50ms
                    if not self._respect_rate_cap(self._hit_times):
                        break
                    hit_payload = {
                        "attacker": hop_src_ip,
                        "scenario": f"campaign:{req.route_policy}",
                        "progress": step["progress_text"],
                        "phase": step["stage"],
                        "detail": step["detail"],
                    }
                    try:
                        r_hit = self._session.post(f"{cur_url}/sim/hit", json=hit_payload, timeout=HTTP_TIMEOUT)
                        consec_hit_errs = 0
                        telem_row["hit_status"] = r_hit.status_code
                        with self._lock:
                            if r_hit.status_code == 200:
                                self._hits_accepted += 1
                                self._append_log_locked("ok" if step["step_idx"] == 0 else "info", f"[{step['stage']}] {cur_id}:{port_val} (origin={hop_origin})")
                            elif r_hit.status_code == 503:
                                self._hits_blocked += 1
                                self._target_isolated = True
                                self._append_log_locked("bad", f"[blocked] {cur_id}:{port_val} -> refused (isolated)")
                            else:
                                self._append_log_locked("warn", f"[!] {cur_id} returned HTTP {r_hit.status_code}")
                    except requests.RequestException as exc:
                        consec_hit_errs += 1
                        telem_row["hit_status"] = "conn_err"
                        still_up = False
                        try:
                            self.probe_victim(cur_url)
                            still_up = True
                        except HTTPException:
                            still_up = False
                        if not still_up or consec_hit_errs >= 2:
                            hop_aborted_offline = True
                            with self._lock:
                                self._campaign["planned_route"][hop_idx]["status"] = "offline"
                                self._campaign["skipped_hops"] = int(self._campaign["skipped_hops"]) + 1
                                self._append_log_locked("bad", f"[offline] Endpoint {cur_id} went offline mid-hop ({exc.__class__.__name__})")
                            break

                    if self._stop_event.is_set() or self._shutdown_event.is_set():
                        break

                    # Never send planned_route / campaign_hint / route_policy to Engine!
                    t_ing = time.monotonic()
                    try:
                        r_ing = self._session.post(f"{engine_url}/sim/ingest", json={"events": events_batch}, timeout=HTTP_TIMEOUT)
                        rtt_ms = round((time.monotonic() - t_ing) * 1000.0, 1)
                        with self._lock:
                            if r_ing.status_code == 200:
                                self._events_sent += len(events_batch)
                                self._ports_probed_set.add(port_val)
                                self._doctor_connected = True
                                self._doctor_last_ok_ts = time.time()
                                self._doctor_last_error = None
                                self._doctor_last_hint = None
                                self._doctor_status_code = 200
                                self._doctor_rtt_ms = rtt_ms
                                telem_row["status"] = 200
                                telem_row["reason"] = "200 OK"
                            else:
                                code_tok, reason_lbl, hint_txt = _classify_http_failure(status_code=r_ing.status_code, body_text=r_ing.text[:256])
                                self._records_failed += 1
                                self._doctor_connected = False
                                self._doctor_last_error = reason_lbl
                                self._doctor_last_hint = hint_txt
                                self._doctor_status_code = r_ing.status_code
                                telem_row["status"] = code_tok
                                telem_row["reason"] = reason_lbl
                                self._append_log_locked("warn", f"[!] Engine ingest {reason_lbl}")
                    except requests.RequestException as exc:
                        code_tok, reason_lbl, hint_txt = _classify_http_failure(exc=exc)
                        with self._lock:
                            self._records_failed += 1
                            self._doctor_connected = False
                            self._doctor_last_error = reason_lbl
                            self._doctor_last_hint = hint_txt
                            telem_row["status"] = code_tok
                            telem_row["reason"] = reason_lbl
                            self._append_log_locked("warn", f"[!] Engine unreachable ({reason_lbl}), continuing")

                    with self._lock:
                        sdone = int(step["step_idx"]) + 1
                        self._campaign["planned_route"][hop_idx]["steps_done"] = sdone
                        p_obj = self._phases[hop_idx]
                        p_obj["done"] = sdone
                        p_obj["progress"] = round(min(100.0, (sdone / max(1, len(hop_steps))) * 100.0), 1)
                        self._version += 1

                    # Sleep remaining jittered wait while remaining responsive to abort/skip
                    target_wait = max(MIN_EVENT_GAP_SECONDS, float(step["base_wait"]) * rng.uniform(0.88, 1.12))
                    rem = max(0.0, target_wait - (time.monotonic() - tick_start))
                    if rem > 0.005:
                        deadline = time.monotonic() + rem
                        while time.monotonic() < deadline:
                            if self._stop_event.is_set() or self._skip_event.is_set() or self._shutdown_event.is_set():
                                break
                            time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))

                # Finalize hop state & optional reroute
                with self._lock:
                    if hop_skipped:
                        self._campaign["planned_route"][hop_idx]["status"] = "skipped"
                        self._campaign["skipped_hops"] = int(self._campaign["skipped_hops"]) + 1
                    elif not hop_aborted_offline and not self._stop_event.is_set():
                        self._campaign["planned_route"][hop_idx]["status"] = "done"
                    self._phases[hop_idx]["status"] = "done"
                    self._phases[hop_idx]["progress"] = 100.0
                    self._progress = hop_idx + 1
                    self._version += 1

                if not hop_aborted_offline:
                    prev_compromised = cur_target
                elif req.on_offline == "reroute":
                    with self._lock:
                        roster_snap = list(self._roster)
                    future_ids = {t["device_id"] for t in planned_route[hop_idx:]}
                    alt = next(
                        (r for r in roster_snap if r.get("selectable") and r.get("id") not in (visited_ids | future_ids)),
                        None,
                    ) or next(
                        (r for r in roster_snap if r.get("selectable") and r.get("id") not in visited_ids),
                        None,
                    )
                    if alt:
                        try:
                            alt_info = self.probe_victim(alt["url"])
                            planned_route.insert(hop_idx + 1, {**alt_info, "url": alt["url"]})
                            with self._lock:
                                self._campaign["rerouted_hops"] = int(self._campaign["rerouted_hops"]) + 1
                                self._campaign["total_hops"] = len(planned_route)
                                self._campaign["planned_route"].insert(hop_idx + 1, {
                                    "hop_index": hop_idx + 1,
                                    "device_id": alt_info["device_id"],
                                    "name": alt_info["name"],
                                    "role": alt_info["role"],
                                    "ip": alt_info["ip"],
                                    "url": alt["url"],
                                    "status": "pending",
                                    "steps_done": 0,
                                    "steps_total": 0,
                                })
                                self._phases.insert(hop_idx + 1, {
                                    "name": f"Hop {hop_idx + 2}: {alt_info['device_id']} (reroute)",
                                    "status": "pending",
                                    "progress": 0.0,
                                    "total": 1,
                                    "done": 0,
                                })
                                self._total = len(planned_route)
                                self._append_log_locked("info", f"[reroute] Scheduled fallback target {alt_info['device_id']}")
                        except HTTPException:
                            pass

                hop_idx += 1
        finally:
            end_mono = time.monotonic()
            with self._lock:
                self._finished_elapsed = round(max(0.0, end_mono - self._started_mono), 2)
                aborted = self._stop
                self._running = False
                self._paused = False
                self._campaign["active"] = False
                self._campaign["paused"] = False
                self._append_log_locked(
                    "warn" if aborted else "ok",
                    f"[campaign] {'Aborted' if aborted else 'Completed'} {self._progress}/{self._total} hops in {self._finished_elapsed:.1f}s "
                    f"(records={self._events_sent}, skipped={self._campaign.get('skipped_hops', 0)})",
                )
                self._last_summary = {
                    "scenario": self._scenario or "campaign",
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
                            msg = "[persist] Synthetic TA0003 startup indicator staged (lab telemetry)"
                        else:
                            msg = "[exfil] Synthetic TA0010 staging chunk 1.2 MB -> sink (lab telemetry)"
                        level = "warn"
                    elif hit_status == 503:
                        msg = f"[blocked] {target_ip}:{step['port']} -> refused (endpoint contained)"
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
                        msg = f"[stage-3] {target_ip}:{step['port']} -> synthetic service validation ({step['flows']} flows)"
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


@app.post("/api/campaign/start")
def api_campaign_start(req: CampaignStartRequest) -> dict[str, Any]:
    return get_runtime().start_campaign(req)


@app.post("/api/campaign/pause")
def api_campaign_pause() -> dict[str, Any]:
    return get_runtime().pause_campaign()


@app.post("/api/campaign/resume")
def api_campaign_resume() -> dict[str, Any]:
    return get_runtime().resume_campaign()


@app.post("/api/campaign/skip")
def api_campaign_skip() -> dict[str, Any]:
    return get_runtime().skip_campaign_hop()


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
    parser.add_argument("--open", action="store_true", help="Auto-open the Generator UI in the default browser on startup")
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
    print(f">>> Open Attacker UI in browser: http://127.0.0.1:{args.port}")
    print("=" * 68)

    if args.open:
        _open_url = f"http://127.0.0.1:{args.port}"
        _t = threading.Timer(0.9, lambda: webbrowser.open(_open_url))
        _t.daemon = True
        _t.start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
