"""
FastAPI Application Entry Point — AI Cyber Attack Prediction Engine
====================================================================

Main application that:
- Initializes the FastAPI app with metadata
- Configures CORS for the React frontend
- Loads all data/models at startup
- Registers all API routers
- Provides a health check endpoint

Run:
    cd c:\\EDI\\Sem 3\\antitry1
    python -m uvicorn backend.app.main:app --reload --port 8000

Swagger UI:
    http://localhost:8000/docs

ReDoc:
    http://localhost:8000/redoc
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.models.schemas import HealthResponse
from backend.app.services.data_loader import get_data_store
from backend.app.services.scanner import get_scanner
from backend.app.services.sim_bridge import get_sim_bridge

# ──────────────────────────────────────────────────────────────────────────
# LOGGING
# ──────────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)-30s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("backend.main")


# ──────────────────────────────────────────────────────────────────────────
# LIFESPAN (startup/shutdown)
# ──────────────────────────────────────────────────────────────────────────

# ──────────────────────────────────────────────────────────────────────────
# WEBSOCKET MANAGER — Real-time device event broadcasting
# ──────────────────────────────────────────────────────────────────────────

class ConnectionManager:
    """Manages WebSocket connections for real-time network event broadcasting."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket connected ({len(self.active_connections)} clients)")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info(f"WebSocket disconnected ({len(self.active_connections)} clients)")

    async def broadcast(self, message: dict[str, Any]):
        """Broadcast a JSON message to all connected WebSocket clients."""
        if not self.active_connections:
            return
        text = json.dumps(message)
        disconnected = []
        for ws in self.active_connections:
            try:
                await ws.send_text(text)
            except Exception:
                disconnected.append(ws)
        for ws in disconnected:
            self.disconnect(ws)


ws_manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load data at startup, start network scanner, cleanup at shutdown."""
    logger.info("=" * 60)
    logger.info("AI Cyber Attack Prediction Engine — Backend Starting")
    logger.info("=" * 60)

    # Load all data and models into memory
    store = get_data_store()
    store.load_all()

    # Start background network scanner
    scanner = get_scanner()
    sim_bridge = get_sim_bridge()
    main_loop = asyncio.get_running_loop()
    sim_ws_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def _sim_ws_dispatcher():
        while True:
            msg = await sim_ws_queue.get()
            try:
                await ws_manager.broadcast(msg)
            except Exception as exc:
                logger.debug(f"Sim WS broadcast skipped: {exc}")

    def on_sim_event(envelope: dict[str, Any]):
        sim_ws_queue.put_nowait(envelope)

    sim_dispatcher_task = asyncio.create_task(_sim_ws_dispatcher())
    sim_bridge.set_broadcaster(on_sim_event, main_loop)
    sim_bridge.start_background_workers()

    def on_network_change(event: dict):
        """Called by the scanner when a network change is detected."""
        try:
            if main_loop.is_running():
                asyncio.run_coroutine_threadsafe(ws_manager.broadcast(event), main_loop)
        except Exception as e:
            logger.debug(f"Broadcast skipped: {e}")

    scanner.add_change_callback(on_network_change)
    scanner_task = asyncio.create_task(scanner.run_loop(interval=8))

    ping_info = sim_bridge.get_ping_info()
    lan_ip = ping_info.get("lan_ip", "127.0.0.1")
    lan_ips = ping_info.get("lan_ips", [lan_ip])
    port = ping_info.get("port", 8000)

    logger.info("=" * 60)
    logger.info("Backend ready — all data loaded, network scanner active")
    logger.info(f"Local API   : http://127.0.0.1:{port} (/sim/* mounted)")
    for lip in lan_ips:
        logger.info(f"LAN API     : http://{lip}:{port} (pass --engine http://{lip}:{port} to companions)")
    logger.info("=" * 60)

    yield  # Application runs here

    # Shutdown
    sim_bridge.stop_background_workers()
    sim_bridge.set_broadcaster(None, None)
    sim_dispatcher_task.cancel()
    scanner.stop()
    scanner_task.cancel()
    logger.info("Backend shutting down...")


# ──────────────────────────────────────────────────────────────────────────
# APP INITIALIZATION
# ──────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="AI Cyber Attack Prediction Engine",
    description=(
        "Proactive cybersecurity decision-support API combining temporal attack "
        "propagation analysis, network graph topology, anomaly detection, and "
        "explainable AI to predict future attack targets and prioritize defensive responses."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)


# ──────────────────────────────────────────────────────────────────────────
# CORS
# ──────────────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow localhost and any device on the same LAN/Wi-Fi subnet
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    safe_errors = []
    parts = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = str(err.get("msg", "validation error"))
        parts.append(f"{loc}: {msg}" if loc else msg)
        safe_errors.append({
            "loc": list(err.get("loc", ())),
            "msg": msg,
            "type": str(err.get("type", "value_error")),
        })
    detail = "; ".join(parts) if parts else "Validation error"
    return JSONResponse(status_code=422, content={"detail": detail, "errors": safe_errors})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ──────────────────────────────────────────────────────────────────────────
# REGISTER ROUTERS
# ──────────────────────────────────────────────────────────────────

from backend.app.api.network import router as network_router
from backend.app.api.risk import router as risk_router
from backend.app.api.predictions import router as predictions_router
from backend.app.api.timeline import router as timeline_router
from backend.app.api.evaluation import router as evaluation_router
from backend.app.api.analyze import router as analyze_router
from backend.app.api.explanation import router as explanation_router
from backend.app.api.recommendations import router as recommendations_router
from backend.app.api.attack_path import router as attack_path_router
from backend.app.api.lan import router as lan_router
from backend.app.routers.sim import router as sim_router

app.include_router(network_router)
app.include_router(risk_router)
app.include_router(predictions_router)
app.include_router(timeline_router)
app.include_router(evaluation_router)
app.include_router(analyze_router)
app.include_router(explanation_router)
app.include_router(recommendations_router)
app.include_router(attack_path_router)
app.include_router(lan_router)
app.include_router(sim_router)


# ──────────────────────────────────────────────────────────────────────────
# WEBSOCKET ENDPOINT — Real-time network events
# ──────────────────────────────────────────────────────────────────────────

@app.websocket("/ws/network")
async def websocket_network(websocket: WebSocket):
    """
    WebSocket endpoint for real-time network device events.
    Clients receive JSON messages with types: connect, disconnect, update, full_scan.
    """
    await ws_manager.connect(websocket)

    # Send initial state immediately (existing full_scan + live simulation snapshot)
    scanner = get_scanner()
    initial_devices = scanner.get_all_devices()
    sim_state = get_sim_bridge().get_state()
    try:
        await websocket.send_text(json.dumps({
            "type": "full_scan",
            "device": {},
            "total_devices": len(initial_devices),
            "all_devices": initial_devices,
            "timestamp": None,
            "scan_cycle": scanner._scan_count,
        }))
        await websocket.send_text(json.dumps({
            "type": "sim_snapshot",
            "seq": sim_state["seq"],
            "ts": sim_state["now"],
            "state": sim_state,
        }))
    except Exception:
        pass

    try:
        while True:
            # Keep the connection alive by waiting for client messages
            data = await websocket.receive_text()
            if "request_sim_snapshot" in data:
                snap = get_sim_bridge().get_state()
                await websocket.send_text(json.dumps({
                    "type": "sim_snapshot",
                    "seq": snap["seq"],
                    "ts": snap["now"],
                    "state": snap,
                }))
            else:
                await websocket.send_text(json.dumps({"type": "ack", "message": data}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


# ──────────────────────────────────────────────────────────────────────────
# HEALTH CHECK
# ──────────────────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    """
    Health check endpoint.

    Returns the server status, whether data and models are loaded,
    and summary counts.
    """
    store = get_data_store()
    scanner = get_scanner()
    scanner_status = scanner.get_status()
    return {
        "status": "healthy",
        "version": "1.0.0",
        "models_loaded": store.models_loaded,
        "data_loaded": store.is_loaded,
        "device_count": scanner_status["online_devices"] or len(store.devices),
        "window_count": len(store.window_ids),
    }


# ──────────────────────────────────────────────────────────────────────────
# ROOT
# ──────────────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
async def root():
    """Root endpoint — redirects to docs."""
    return {
        "message": "AI Cyber Attack Prediction Engine API",
        "docs": "/docs",
        "health": "/health",
    }
