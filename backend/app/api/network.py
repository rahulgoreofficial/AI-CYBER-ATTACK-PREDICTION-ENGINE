"""
Network API — GET /api/network
================================

Returns the campus network topology with risk overlays.
"""

from fastapi import APIRouter, Query
from typing import Optional

from backend.app.models.schemas import NetworkResponse
from backend.app.services.graph_service import get_network_topology

router = APIRouter(prefix="/api", tags=["Network"])


@router.get("/network", response_model=NetworkResponse)
async def get_network(
    window_id: Optional[int] = Query(None, description="Time window ID for risk overlay"),
    source: Optional[str] = Query("lan", description="'lan', 'campus', or 'sim' for live simulation lab"),
):
    """
    Get network topology with risk overlays.
    Defaults to 'lan' (real connected devices on local Wi-Fi/LAN), 'campus', or 'sim'.
    """
    if source == "sim":
        from backend.app.services.sim_bridge import get_sim_bridge
        return get_sim_bridge().get_lab_network_topology()

    if source == "lan":
        from backend.app.services.lan_service import get_lan_network_topology
        return get_lan_network_topology()

    result = get_network_topology(window_id=window_id)
    return result
