"""
CyberShield AI — MOCK Engine (Standalone Testing Only)
=======================================================
WARNING: This is a lightweight MOCK ENGINE implementing the CyberShield AI
Engine HTTP contract strictly for standalone testing and offline verification
when the full CyberShield AI Engine backend is not running.
"""

from __future__ import annotations

import argparse
from collections import deque
import socket
import threading
import time
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
import uvicorn


DeviceRole = Literal["workstation", "server", "web_server", "database", "iot", "mobile"]
DeviceState = Literal["normal", "under_attack", "predicted", "isolated"]

ROLE_CRITICALITY: dict[str, float] = {
    "database": 0.95,
    "server": 0.88,
    "web_server": 0.80,
    "workstation": 0.65,
    "iot": 0.48,
    "mobile": 0.40,
}

WINDOW_SECONDS = 10.0
COOLDOWN_SECONDS = 30.0
ATTACK_TTL_SECONDS = 12.0


def detect_local_ip() -> str:
    """Detect the host's primary LAN IP using the non-transmitting UDP connect trick."""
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


class RegisterRequest(BaseModel):
    id: str = Field(..., min_length=1, max_length=128)
    name: str = Field(..., min_length=1, max_length=128)
    role: str = Field(..., min_length=1, max_length=64)
    url: str = Field(..., max_length=512)
    ip: str = Field(..., min_length=1, max_length=64)


def _reject_campaign_hint(data: Any) -> Any:
    if isinstance(data, dict):
        for k in data.keys():
            if str(k).strip().lower() == "campaign_hint":
                raise ValueError("campaign_hint is forbidden in telemetry payloads")
    return data


class TcpFlagsIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    syn: int = Field(default=0, ge=0)
    rst: int = Field(default=0, ge=0)
    ack: int = Field(default=0, ge=0)


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")
    src_ip: str = Field(..., min_length=1, max_length=64)
    dst_id: str = Field(..., min_length=1, max_length=128)
    dst_port: int = Field(..., ge=1, le=65535)
    flows: int = Field(..., ge=1, le=500)
    proto: str | None = Field(default=None, min_length=1, max_length=16)
    bytes: int | None = Field(default=None, ge=0, le=100_000_000)
    duration_ms: float | None = Field(default=None, ge=0.0, le=3_600_000.0)
    tcp_flags: TcpFlagsIn | None = None
    session_id: str | None = Field(default=None, max_length=128)
    seq: int | None = Field(default=None, ge=0)
    origin: Literal["external", "internal"] = "external"

    @model_validator(mode="before")
    @classmethod
    def _reject_leakage(cls, data: Any) -> Any:
        return _reject_campaign_hint(data)


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    events: list[IngestEvent] = Field(..., max_length=10)

    @model_validator(mode="before")
    @classmethod
    def _reject_leakage(cls, data: Any) -> Any:
        return _reject_campaign_hint(data)


class MockEngineState:
    """Thread-safe mock engine state implementing the exact detection & isolation rules."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._devices: dict[str, dict[str, Any]] = {}
        self._isolated_ids: set[str] = set()
        self._predicted_override_id: str | None = None
        self._windows: dict[tuple[str, str], deque[tuple[float, int, int]]] = {}
        self._cooldowns: dict[tuple[str, str], float] = {}
        self._incident: dict[str, Any] | None = None
        self._incident_mono: float = 0.0
        self._alerts: list[dict[str, Any]] = []
        self._audit: list[dict[str, Any]] = []
        self._seed_virtual_assets()

    def _seed_virtual_assets(self) -> None:
        now_wall = time.time()
        assets = [
            ("srv-core-01", "Core Auth Server", "server", "10.10.1.10", 0.90),
            ("db-ledger-01", "Finance Ledger DB", "database", "10.10.1.25", 0.95),
            ("web-portal-01", "Campus Web Portal", "web_server", "10.10.1.32", 0.80),
            ("ws-admin-04", "Admin Workstation", "workstation", "10.10.1.44", 0.68),
            ("iot-badge-07", "Lab Badge Reader", "iot", "10.10.1.87", 0.45),
        ]
        for dev_id, name, role, ip, crit in assets:
            self._devices[dev_id] = {
                "id": dev_id,
                "name": name,
                "role": role,
                "ip": ip,
                "url": "",
                "criticality": crit,
                "virtual": True,
                "last_seen": now_wall,
            }

    def _append_audit(self, action: str, detail: str) -> None:
        self._audit.append({
            "ts": time.time(),
            "action": action,
            "detail": detail,
        })
        if len(self._audit) > 200:
            self._audit = self._audit[-200:]

    def _active_victim_id(self, now_mono: float) -> str | None:
        if self._incident and (now_mono - self._incident_mono) <= ATTACK_TTL_SECONDS:
            return self._incident["dst_id"]
        return None

    def _compute_predicted_id(self, now_mono: float) -> str | None:
        if self._predicted_override_id and self._predicted_override_id not in self._isolated_ids:
            return self._predicted_override_id
        victim_id = self._active_victim_id(now_mono)
        if not victim_id:
            return None
        candidates = [
            d for d in self._devices.values()
            if d["id"] != victim_id and d["id"] not in self._isolated_ids
        ]
        if not candidates:
            return None
        best = max(candidates, key=lambda d: (float(d.get("criticality", 0.0)), d["id"]))
        return best["id"]

    def _device_state(self, dev_id: str, now_mono: float) -> DeviceState:
        if dev_id in self._isolated_ids:
            return "isolated"
        victim_id = self._active_victim_id(now_mono)
        if victim_id == dev_id:
            return "under_attack"
        predicted_id = self._compute_predicted_id(now_mono)
        if predicted_id == dev_id:
            return "predicted"
        return "normal"

    def register(self, req: RegisterRequest) -> DeviceState:
        now_wall = time.time()
        now_mono = time.monotonic()
        with self._lock:
            existing = self._devices.get(req.id)
            crit = existing["criticality"] if existing else ROLE_CRITICALITY.get(req.role, 0.60)
            is_new = existing is None
            self._devices[req.id] = {
                "id": req.id,
                "name": req.name,
                "role": req.role,
                "ip": req.ip,
                "url": req.url,
                "criticality": crit,
                "virtual": False,
                "last_seen": now_wall,
            }
            if is_new:
                self._append_audit("register", f"Registered device {req.id} ({req.ip}, {req.role})")
            return self._device_state(req.id, now_mono)

    def ingest(self, events: list[IngestEvent]) -> int:
        now_mono = time.monotonic()
        now_wall = time.time()
        accepted = 0
        with self._lock:
            for ev in events:
                accepted += 1
                key = (ev.src_ip, ev.dst_id)
                dq = self._windows.setdefault(key, deque())
                dq.append((now_mono, ev.dst_port, ev.flows))
                cutoff = now_mono - WINDOW_SECONDS
                while dq and dq[0][0] < cutoff:
                    dq.popleft()

                # Refresh active incident window if matching ongoing target
                if self._incident and self._incident["dst_id"] == ev.dst_id and self._incident["src_ip"] == ev.src_ip:
                    self._incident_mono = now_mono

                last_cd = self._cooldowns.get(key)
                if last_cd is not None and (now_mono - last_cd) < COOLDOWN_SECONDS:
                    continue

                distinct_ports = {port for _, port, _ in dq}
                total_flows = sum(flows for _, _, flows in dq)

                pattern: str | None = None
                if len(distinct_ports) >= 8:
                    pattern = "PORT_SCAN_PATTERN"
                elif len(distinct_ports) <= 2 and total_flows >= 30:
                    pattern = "HIGH_RATE_BURST"

                if pattern is not None:
                    self._cooldowns[key] = now_mono
                    self._incident_mono = now_mono
                    victim_candidates = [
                        d for d in self._devices.values()
                        if d["id"] != ev.dst_id and d["id"] not in self._isolated_ids
                    ]
                    predicted_next = None
                    if victim_candidates:
                        predicted_next = max(
                            victim_candidates,
                            key=lambda d: (float(d.get("criticality", 0.0)), d["id"]),
                        )["id"]
                    incident = {
                        "id": f"inc-{int(now_wall * 1000)}",
                        "src_ip": ev.src_ip,
                        "dst_id": ev.dst_id,
                        "pattern": pattern,
                        "severity": "critical" if pattern == "HIGH_RATE_BURST" else "high",
                        "detected_at": now_wall,
                        "distinct_ports": len(distinct_ports),
                        "total_flows": total_flows,
                        "predicted_next_id": predicted_next,
                        "summary": f"{pattern} detected from {ev.src_ip} toward {ev.dst_id}",
                    }
                    self._incident = incident
                    self._alerts.append({
                        "ts": now_wall,
                        "src_ip": ev.src_ip,
                        "dst_id": ev.dst_id,
                        "pattern": pattern,
                        "distinct_ports": len(distinct_ports),
                        "total_flows": total_flows,
                        "message": incident["summary"],
                    })
                    if len(self._alerts) > 100:
                        self._alerts = self._alerts[-100:]
                    self._append_audit("alert", incident["summary"])
        return accepted

    def isolate(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            if device_id not in self._devices:
                raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
            self._isolated_ids.add(device_id)
            if self._predicted_override_id == device_id:
                self._predicted_override_id = None
            self._append_audit("isolate", f"Virtually isolated device {device_id}")
            return {"ok": True, "device_id": device_id, "state": "isolated"}

    def restore_all(self) -> dict[str, Any]:
        with self._lock:
            self._isolated_ids.clear()
            self._predicted_override_id = None
            self._incident = None
            self._incident_mono = 0.0
            self._append_audit("restore_all", "Cleared all isolations and active incident state")
            return {"ok": True}

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._isolated_ids.clear()
            self._predicted_override_id = None
            self._windows.clear()
            self._cooldowns.clear()
            self._incident = None
            self._incident_mono = 0.0
            self._alerts.clear()
            # Keep registered real targets, reset virtual assets cleanly
            registered = {k: v for k, v in self._devices.items() if not v.get("virtual", False)}
            self._devices.clear()
            self._seed_virtual_assets()
            self._devices.update(registered)
            self._audit.clear()
            self._append_audit("reset", "Mock engine state reset")
            return {"ok": True}

    def set_predicted_debug(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            if device_id not in self._devices:
                raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
            self._predicted_override_id = device_id
            self._append_audit("debug_predict", f"Mock prediction override set to {device_id}")
            return {"ok": True, "device_id": device_id, "state": "predicted"}

    def get_state(self) -> dict[str, Any]:
        now_mono = time.monotonic()
        with self._lock:
            devices_out = []
            for dev in self._devices.values():
                item = dict(dev)
                item["state"] = self._device_state(dev["id"], now_mono)
                item["isolated"] = dev["id"] in self._isolated_ids
                devices_out.append(item)
            return {
                "is_mock": True,
                "provenance": "lab_generated",
                "label": "MOCK ENGINE — FOR STANDALONE TESTING ONLY",
                "devices": devices_out,
                "incident": dict(self._incident) if self._incident else None,
                "alerts": list(self._alerts[-50:]),
                "audit": list(self._audit[-50:]),
                "config": {
                    "is_mock": True,
                    "window_seconds": WINDOW_SECONDS,
                    "cooldown_seconds": COOLDOWN_SECONDS,
                    "port_scan_threshold": 8,
                    "burst_flow_threshold": 30,
                    "burst_max_ports": 2,
                },
            }


engine_state = MockEngineState()

app = FastAPI(
    title="CyberShield AI — MOCK Engine (Standalone Testing Only)",
    description="MOCK ENGINE implementing /sim/* endpoints for standalone testing.",
    version="1.0.0-mock",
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
    safe_errors = [
        {"loc": list(e.get("loc", ())), "msg": str(e.get("msg", "")), "type": str(e.get("type", "value_error"))}
        for e in exc.errors()
    ]
    detail = "; ".join(
        f"{'.'.join(str(x) for x in e.get('loc', ()))}: {e.get('msg', '')}" if e.get("loc") else str(e.get("msg", ""))
        for e in exc.errors()
    )
    return JSONResponse(status_code=422, content={"detail": detail or "Validation error", "errors": safe_errors})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": "Internal mock engine error"})


@app.get("/")
def root() -> dict[str, Any]:
    return {
        "service": "CyberShield AI Mock Engine",
        "is_mock": True,
        "notice": "MOCK ENGINE — FOR STANDALONE TESTING ONLY",
    }


@app.post("/sim/register")
def sim_register(req: RegisterRequest) -> dict[str, str]:
    state = engine_state.register(req)
    return {"state": state}


@app.post("/sim/ingest")
def sim_ingest(req: IngestRequest) -> dict[str, int]:
    accepted = engine_state.ingest(req.events)
    return {"accepted": accepted}


@app.get("/sim/state")
def sim_state() -> dict[str, Any]:
    return engine_state.get_state()


@app.post("/sim/isolate/{device_id}")
def sim_isolate(device_id: str) -> dict[str, Any]:
    return engine_state.isolate(device_id)


@app.post("/sim/restore-all")
def sim_restore_all() -> dict[str, Any]:
    return engine_state.restore_all()


@app.post("/sim/reset")
def sim_reset() -> dict[str, Any]:
    return engine_state.reset()


@app.post("/sim/debug/predict/{device_id}")
def sim_debug_predict(device_id: str) -> dict[str, Any]:
    return engine_state.set_predicted_debug(device_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberShield AI Mock Engine (Testing Only)")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8100, help="Bind port (default 8100)")
    args = parser.parse_args()

    lan_ip = detect_local_ip()
    print("=" * 64)
    print("CyberShield AI — MOCK ENGINE (FOR STANDALONE TESTING ONLY)")
    print(f"Listening on: http://{args.host}:{args.port}")
    print(f"Open this on the device: http://{lan_ip}:{args.port}")
    print("=" * 64)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
