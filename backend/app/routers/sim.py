"""
Simulation Lab Router — /sim/* Endpoints
=========================================
Mounts the live 3-device simulation engine contract on the main FastAPI backend.
"""

from __future__ import annotations

from fastapi import APIRouter, Path
from fastapi.responses import JSONResponse, Response

from backend.app.services.sim_bridge import (
    ConfigIn,
    IngestIn,
    RegisterIn,
    get_sim_bridge,
)

router = APIRouter(prefix="/sim", tags=["Live Simulation"])


@router.get("/ping")
def sim_ping() -> dict:
    """Lightweight preflight check used by companion apps on startup and Connection Doctor."""
    return get_sim_bridge().get_ping_info()


@router.get("/lab/roster")
def sim_lab_roster() -> list[dict]:
    """Return online Monitored Endpoints for generator discovery (no risk/criticality fields)."""
    return get_sim_bridge().get_lab_roster()


@router.post("/register")
def sim_register(req: RegisterIn) -> dict[str, str]:
    """Heartbeat + registration from a Monitored Endpoint. Returns authoritative state."""
    return get_sim_bridge().register(req)


@router.post("/ingest")
def sim_ingest(req: IngestIn) -> dict[str, int]:
    """Ingest synthetic telemetry events using server clock and run independent detection."""
    return get_sim_bridge().ingest(req)


@router.get("/state")
def sim_state() -> dict:
    """Return full simulation lab state (devices, edges, incident, alerts, audit, metrics, history)."""
    return get_sim_bridge().get_state()


@router.post("/config")
def sim_config(req: ConfigIn) -> dict:
    """Update forecast mode (markov | top_ranked | weighted_random) and auto_isolate flag."""
    return get_sim_bridge().set_config(req)


@router.post("/isolate/{dev_id}")
def sim_isolate(dev_id: str = Path(..., min_length=1, max_length=128)) -> dict:
    """Virtually isolate a lab device and notify the endpoint."""
    return get_sim_bridge().isolate_device(dev_id)


@router.post("/restore/{dev_id}")
def sim_restore(dev_id: str = Path(..., min_length=1, max_length=128)) -> dict:
    """Restore a single isolated lab device back to normal state."""
    return get_sim_bridge().restore_device(dev_id)


@router.post("/restore-all")
def sim_restore_all() -> dict:
    """Restore all lab devices and close the active incident."""
    return get_sim_bridge().restore_all()


@router.post("/reset")
def sim_reset() -> dict:
    """Reset simulation windows, incidents, and device states cleanly."""
    return get_sim_bridge().reset()


@router.post("/verify/{dev_id}")
def sim_verify(dev_id: str = Path(..., min_length=1, max_length=128)) -> dict:
    """Verify via read-only GET /status that endpoint mode matches engine state."""
    return get_sim_bridge().verify_device(dev_id)


@router.get("/export/audit.csv")
def sim_export_audit_csv() -> Response:
    """Export persisted SQLite audit trail as CSV."""
    csv_text = get_sim_bridge().export_audit_csv()
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sim_audit.csv"},
    )


@router.get("/export/incidents.json")
def sim_export_incidents_json() -> JSONResponse:
    """Export persisted incident history with latency metrics as JSON."""
    return JSONResponse(
        content=get_sim_bridge().export_incidents_json(),
        headers={"Content-Disposition": "attachment; filename=sim_incidents.json"},
    )
