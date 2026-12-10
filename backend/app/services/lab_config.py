"""Shared lab configuration loader and LAN IP routing/classification helpers."""

from __future__ import annotations

import hmac
import os
from pathlib import Path
import socket
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_LAB_CONFIG_PATH = PROJECT_ROOT / "config" / "lab.yaml"

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_loopback_ip_or_host(host: str) -> bool:
    """Return True if host is localhost, ::1, or in 127.0.0.0/8."""
    cleaned = (host or "").strip().lower()
    return cleaned in LOOPBACK_HOSTS or cleaned.startswith("127.")


def detect_ip_toward(
    toward_host: Optional[str] = None,
    toward_port: int = 8000,
    socket_factory: Callable[..., Any] = socket.socket,
) -> str:
    """
    Determine the local IPv4 interface address the OS routes toward `toward_host:toward_port`
    using a non-transmitting UDP connect(). Falls back cleanly to non-loopback LAN IPs or 127.0.0.1.
    """
    candidates: list[tuple[str, int]] = []
    if toward_host:
        cleaned = toward_host.strip()
        if cleaned and not is_loopback_ip_or_host(cleaned):
            try:
                resolved = socket.gethostbyname(cleaned)
                candidates.append((resolved, int(toward_port or 8000)))
            except Exception:
                candidates.append((cleaned, int(toward_port or 8000)))

    # If target is loopback or unspecified, probe an arbitrary non-transmitting LAN/default target
    if not candidates:
        candidates.append(("10.254.254.254", int(toward_port or 8000)))
    elif is_loopback_ip_or_host(toward_host or ""):
        return "127.0.0.1"

    for host, port in candidates:
        sock = socket_factory(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.4)
            sock.connect((host, port))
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

    # Offline fallback: inspect local hostname IPv4 bindings
    for ip in enumerate_lan_ips():
        if not is_loopback_ip_or_host(ip):
            return ip
    return "127.0.0.1"


def enumerate_lan_ips(
    prefer_toward_host: Optional[str] = None,
    prefer_toward_port: int = 8000,
) -> list[str]:
    """Enumerate unique local non-loopback IPv4 addresses sorted with route-preferred IP first."""
    ips: list[str] = []
    seen: set[str] = set()

    if prefer_toward_host and not is_loopback_ip_or_host(prefer_toward_host):
        preferred = detect_ip_toward(prefer_toward_host, prefer_toward_port)
        if preferred and not is_loopback_ip_or_host(preferred):
            ips.append(preferred)
            seen.add(preferred)
    else:
        preferred = detect_ip_toward("10.254.254.254", prefer_toward_port)
        if preferred and not is_loopback_ip_or_host(preferred):
            ips.append(preferred)
            seen.add(preferred)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = str(info[4][0])
            if addr and not is_loopback_ip_or_host(addr) and addr not in seen:
                seen.add(addr)
                ips.append(addr)
    except Exception:
        pass

    return ips or ["127.0.0.1"]


def classify_ip_warning(ip: str, engine_url: Optional[str] = None) -> tuple[str, Optional[str]]:
    """
    Classify an advertised IP and return (category, warning_or_none).
    Warns clearly on loopback (when engine is non-loopback), 169.254.x.x link-local,
    and common VirtualBox/Docker/WSL/Hyper-V adapter ranges, advising --advertise-ip.
    """
    addr = (ip or "").strip()
    engine_host = (urlsplit(engine_url).hostname or "").lower() if engine_url else ""
    engine_is_loopback = bool(engine_url) and is_loopback_ip_or_host(engine_host)

    if is_loopback_ip_or_host(addr):
        if engine_url and not engine_is_loopback:
            return (
                "loopback",
                f"Advertised IP is loopback ({addr}) while engine URL is {engine_url}; remote peers cannot reach it. Pass --advertise-ip <LAN_IP>.",
            )
        if not engine_url:
            return (
                "loopback",
                f"Advertised IP is loopback ({addr}); other PCs cannot reach it. Pass --advertise-ip <LAN_IP> for multi-PC runs.",
            )
        return ("loopback_local", None)

    if addr.startswith("169.254."):
        return (
            "link_local",
            f"Advertised IP {addr} is link-local (169.254.x.x, no DHCP lease — wrong adapter). Connect to LAN/Wi-Fi and pass --advertise-ip <LAN_IP>.",
        )

    if addr.startswith(("192.168.56.", "192.168.99.")):
        return (
            "virtual_adapter",
            f"Advertised IP {addr} looks like a VirtualBox/Docker host-only adapter. Pass --advertise-ip <WiFi_LAN_IP> if unreachable from other PCs.",
        )

    if addr.startswith("172."):
        parts = addr.split(".")
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return (
                "rfc1918_172",
                f"Advertised IP {addr} is in 172.16-31.x.x (could be WSL/Hyper-V/Docker or a phone hotspot/LAN). Pass --advertise-ip <WiFi_LAN_IP> if unreachable.",
            )

    if addr.startswith(("10.", "192.168.")):
        return ("private_lan", None)

    return (
        "unusual",
        f"Advertised IP {addr} is outside standard private LAN ranges — verify adapter with ipconfig or pass --advertise-ip <LAN_IP>.",
    )


def _fallback_parse_scalar(raw: str) -> Any:
    val = raw.split("#", 1)[0].strip()
    if val in ("null", "~", ""):
        return None
    if val == "true":
        return True
    if val == "false":
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _fallback_load_yaml(text: str) -> dict[str, Any]:
    """Zero-dependency minimal YAML reader supporting config/lab.yaml mappings."""
    root: dict[str, Any] = {}
    section: Optional[dict[str, Any]] = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if stripped.startswith("- "):
            continue
        if ":" not in stripped:
            continue
        key, rest = stripped.split(":", 1)
        key = key.strip()
        rest = rest.strip()
        if indent == 0:
            if rest == "":
                section = {}
                root[key] = section
            else:
                root[key] = _fallback_parse_scalar(rest)
                section = None
        elif section is not None and indent == 2 and rest != "":
            section[key] = _fallback_parse_scalar(rest)
    return root


def load_lab_config(config_path: Optional[Path] = None) -> dict[str, Any]:
    """Load `config/lab.yaml` with environment overrides; works with or without PyYAML."""
    path = Path(os.environ.get("CYBERSHIELD_LAB_CONFIG") or (config_path or DEFAULT_LAB_CONFIG_PATH))
    cfg: dict[str, Any] = {}
    if path.exists():
        text = path.read_text(encoding="utf-8")
        try:
            import yaml  # type: ignore[import-untyped]
            loaded = yaml.safe_load(text)
            if isinstance(loaded, dict):
                cfg = loaded
        except ImportError:
            cfg = _fallback_load_yaml(text)

    eng = dict(cfg.get("engine") or {})
    if os.environ.get("CYBERSHIELD_PORT"):
        eng["port"] = int(os.environ["CYBERSHIELD_PORT"])
    if os.environ.get("CYBERSHIELD_ENGINE_URL"):
        eng["default_url"] = os.environ["CYBERSHIELD_ENGINE_URL"].strip().rstrip("/")
    if os.environ.get("CYBERSHIELD_PUBLIC_IP") or os.environ.get("CYBERSHIELD_ADVERTISE_IP"):
        eng["advertise_ip"] = (os.environ.get("CYBERSHIELD_ADVERTISE_IP") or os.environ.get("CYBERSHIELD_PUBLIC_IP") or "").strip()
    cfg["engine"] = eng
    sec = dict(cfg.get("security") or {})
    if os.environ.get("CYBERSHIELD_LAB_TOKEN") is not None:
        raw_tok = str(os.environ.get("CYBERSHIELD_LAB_TOKEN") or "").strip()
        sec["control_secret"] = raw_tok or None
    cfg["security"] = sec
    return cfg


CONTROL_TOKEN_HEADER = "X-CyberShield-Lab-Token"


def get_control_secret(config_path: Optional[Path] = None) -> Optional[str]:
    """Return optional shared secret for control endpoints (None when unconfigured)."""
    env_tok = os.environ.get("CYBERSHIELD_LAB_TOKEN")
    if env_tok is not None:
        cleaned = env_tok.strip()
        return cleaned or None
    cfg = load_lab_config(config_path=config_path)
    sec = cfg.get("security") or {}
    val = sec.get("control_secret")
    if val is None:
        return None
    cleaned = str(val).strip()
    return cleaned or None


def verify_control_secret(provided: Optional[str], config_path: Optional[Path] = None) -> bool:
    """Constant-time validation against optional shared lab control secret."""
    expected = get_control_secret(config_path=config_path)
    if not expected:
        return True
    if not provided:
        return False
    return hmac.compare_digest(str(provided).strip(), expected)
