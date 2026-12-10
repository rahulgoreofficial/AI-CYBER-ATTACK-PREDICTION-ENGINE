"""
Simulation Lab Router — /sim/* Endpoints
=========================================
Mounts the live 3-device simulation engine contract on the main FastAPI backend.
"""

from __future__ import annotations

from pathlib import Path as FsPath
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Path
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from backend.app.services.lab_config import CONTROL_TOKEN_HEADER, verify_control_secret
from backend.app.services.live_evaluator import EvalHopIn
from backend.app.services.sim_bridge import (
    ConfigIn,
    IngestIn,
    RegisterIn,
    get_sim_bridge,
)

router = APIRouter(prefix="/sim", tags=["Live Simulation"])


def _require_control_token(
    lab_token: Optional[str] = Header(default=None, alias=CONTROL_TOKEN_HEADER),
) -> None:
    """Enforce optional shared secret configured in config/lab.yaml or CYBERSHIELD_LAB_TOKEN."""
    if not verify_control_secret(lab_token):
        raise HTTPException(status_code=403, detail=f"Invalid or missing {CONTROL_TOKEN_HEADER}")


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
    """Update forecast mode (forecaster_v1 | markov | top_ranked | weighted_random) and auto_isolate flag."""
    return get_sim_bridge().set_config(req)


@router.post("/isolate/{dev_id}", dependencies=[Depends(_require_control_token)])
def sim_isolate(dev_id: str = Path(..., min_length=1, max_length=128)) -> dict:
    """Virtually isolate a lab device and notify the endpoint."""
    return get_sim_bridge().isolate_device(dev_id)


@router.post("/restore/{dev_id}", dependencies=[Depends(_require_control_token)])
def sim_restore(dev_id: str = Path(..., min_length=1, max_length=128)) -> dict:
    """Restore a single isolated lab device back to normal state."""
    return get_sim_bridge().restore_device(dev_id)


@router.post("/restore-all", dependencies=[Depends(_require_control_token)])
def sim_restore_all() -> dict:
    """Restore all lab devices and close the active incident."""
    return get_sim_bridge().restore_all()


@router.post("/reset", dependencies=[Depends(_require_control_token)])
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


@router.get("/dataset-card")
def sim_dataset_card() -> PlainTextResponse:
    """Serve the repository dataset card (docs/DATASET_CARD.md) for offline About-this-data links."""
    card_path = FsPath(__file__).resolve().parent.parent.parent.parent / "docs" / "DATASET_CARD.md"
    if card_path.exists():
        return PlainTextResponse(content=card_path.read_text(encoding="utf-8"), media_type="text/markdown")
    return PlainTextResponse(
        content=(
            "# CyberShield AI — Synthetic Lab Telemetry Provenance\n\n"
            "Provenance: lab_generated\n"
            "Documentation: docs/TELEMETRY_SCHEMA_V2.md (full dataset card generated in docs/DATASET_CARD.md).\n"
        ),
        media_type="text/markdown",
    )


@router.post("/eval/hop")
def sim_eval_hop(req: EvalHopIn) -> dict:
    """Write-only evaluation ledger entry emitted by generator at hop start (server-clock stamped)."""
    return get_sim_bridge().record_eval_hop(req)


@router.get("/eval/summary")
def sim_eval_summary() -> dict:
    """Return live small-n session evaluation summary joining prior forecasts to recorded hops."""
    return get_sim_bridge().get_eval_summary()
