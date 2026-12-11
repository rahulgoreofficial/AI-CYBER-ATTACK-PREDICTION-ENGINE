"""
CyberShield AI — Live Simulation Bridge Service (`sim_bridge`)
===============================================================
Central engine module integrating the 3-device live simulation lab
(/sim/*) into the existing Dynamic Risk Engine, recommendation rules,
Cytoscape alert graph, /ws/network broadcaster, and SQLite audit store.

Safety & Honesty:
  - Ingests ONLY synthetic lab telemetry JSON via POST /sim/ingest.
  - Performs ZERO raw network scanning, shell execution, or host firewall edits.
  - Outbound HTTP goes strictly to registered Monitored Endpoint URLs
    (/control/isolate, /control/restore, /status) with a 2 s timeout.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
import csv
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import random
import socket
import sqlite3
import statistics
import threading
import time
from typing import Any, Callable, Literal, Optional
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
import requests

from backend.app.services.data_loader import get_data_store
from backend.app.services.forecast_service import DEFAULT_FORECASTER_DIR, ForecastService
from backend.app.services.lab_config import (
    CONTROL_TOKEN_HEADER,
    classify_ip_warning,
    detect_ip_toward,
    enumerate_lan_ips,
    get_control_secret,
    load_lab_config,
)
from backend.app.services.live_evaluator import EvalHopIn, LiveEvaluator
from backend.app.services.prediction_service import (
    DEFAULT_WEIGHTS,
    calculate_device_dynamic_risk,
    get_live_device_explanation,
)
from research.forecast.features import (
    CANONICAL_FEATURES,
    FEATURE_SCHEMA_VERSION,
    build_topology_cache,
    extract_candidate_features,
    extract_incident_properties,
    load_feature_schema,
)
from research.forecast.window_detector import WindowDetectorModel

logger = logging.getLogger("backend.sim_bridge")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
TOPOLOGY_CONFIG_PATH = PROJECT_ROOT / "config" / "sim_topology.json"
AUDIT_DB_PATH = PROJECT_ROOT / "data" / "sim_audit.db"
DETECTOR_MODEL_DIR = PROJECT_ROOT / "models" / "detector_v1"

VALID_MODES = {"forecaster_v1", "top_ranked", "weighted_random", "markov"}
VALID_STATES = {"normal", "under_attack", "predicted", "isolated"}

ROLE_DEFAULTS: dict[str, tuple[float, float]] = {
    "workstation": (0.35, 0.45),
    "server": (0.80, 0.50),
    "web_server": (0.80, 0.55),
    "database": (0.95, 0.40),
    "router": (0.90, 0.35),
    "iot": (0.50, 0.60),
    "mobile": (0.40, 0.25),
}

# MITRE ATT&CK metadata — explicitly marked as suggested mapping when offline
ATTACK_METADATA: dict[str, dict[str, str]] = {
    "PORT_SCAN_PATTERN": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "HIGH_RATE_BURST": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "MULTI_STAGE_SEQUENCE": {
        "technique_id": "T1046 -> T1499",
        "technique_name": "Multi-Stage Discovery to Rate Impact",
        "tactic_id": "TA0007 -> TA0040",
        "tactic_name": "Discovery -> Impact",
        "mapping_status": "suggested mapping (offline unverified)",
    },
}


def validate_endpoint_url(raw: Optional[str]) -> Optional[str]:
    """Validate optional endpoint callback URL without credentials."""
    if raw is None:
        return None
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return None
    if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
        raise ValueError("Endpoint URL must start with http:// or https://")
    parsed = urlsplit(cleaned)
    if not parsed.netloc or parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Endpoint URL must not contain credentials")
    return cleaned


def detect_lan_ip() -> str:
    """Detect primary LAN IPv4 address (no outbound packets), fallback 127.0.0.1."""
    return detect_ip_toward()


def _direct_http(
    method: str,
    url: str,
    timeout: float = 2.0,
    headers: Optional[dict[str, str]] = None,
) -> requests.Response:
    """Execute direct LAN/local HTTP call without env proxy interference."""
    with requests.Session() as sess:
        sess.trust_env = False
        return sess.request(method, url, timeout=timeout, headers=headers)


def _classify_reachback_failure(
    *,
    exc: Optional[Exception] = None,
    status_code: Optional[int] = None,
    detail: Optional[str] = None,
) -> str:
    if detail:
        return detail
    if exc is not None:
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return "timeout (ConnectTimeout)"
        if isinstance(exc, (requests.exceptions.ReadTimeout, requests.exceptions.Timeout)):
            return "timeout (ReadTimeout)"
        if isinstance(exc, requests.exceptions.ConnectionError):
            msg = str(exc)
            if "10061" in msg or "refused" in msg.lower():
                return "connection refused"
            return f"connection error ({exc.__class__.__name__})"
        return exc.__class__.__name__
    if status_code is not None:
        return f"HTTP {status_code}"
    return "unreachable"


# ──────────────────────────────────────────────────────────────────────────────
# PYDANTIC SCHEMAS (/sim/* exact contract)
# ──────────────────────────────────────────────────────────────────────────────

class RegisterIn(BaseModel):
    id: str = Field(..., min_length=1, max_length=128)
    name: Optional[str] = Field(default=None, max_length=128)
    role: str = Field(default="workstation", min_length=1, max_length=64)
    url: Optional[str] = Field(default=None, max_length=512)
    ip: Optional[str] = Field(default=None, max_length=64)


def _assert_no_campaign_hint(data: Any) -> Any:
    """Reject any ground-truth / scenario leakage keys before extra fields are ignored."""
    if isinstance(data, dict):
        for key in data.keys():
            if str(key).strip().lower() == "campaign_hint":
                raise ValueError("campaign_hint is forbidden in telemetry payloads (prevents ground-truth leakage)")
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
    flows: int = Field(default=1, ge=1, le=500)
    proto: Optional[str] = Field(default=None, min_length=1, max_length=16)
    bytes: Optional[int] = Field(default=None, ge=0, le=100_000_000)
    duration_ms: Optional[float] = Field(default=None, ge=0.0, le=3_600_000.0)
    tcp_flags: Optional[TcpFlagsIn] = None
    session_id: Optional[str] = Field(default=None, max_length=128)
    seq: Optional[int] = Field(default=None, ge=0)
    origin: Literal["external", "internal"] = "external"

    @model_validator(mode="before")
    @classmethod
    def _reject_leakage(cls, data: Any) -> Any:
        return _assert_no_campaign_hint(data)


class IngestIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    events: list[IngestEvent] = Field(..., max_length=10)

    @model_validator(mode="before")
    @classmethod
    def _reject_leakage(cls, data: Any) -> Any:
        return _assert_no_campaign_hint(data)


class ConfigIn(BaseModel):
    mode: Optional[str] = None
    auto_isolate: Optional[bool] = None


# ──────────────────────────────────────────────────────────────────────────────
# PURE MARKOV TRANSITION HELPER
# ──────────────────────────────────────────────────────────────────────────────

def compute_markov_transitions(
    node_ids: list[str],
    nodes_meta: dict[str, dict[str, Any]],
    proximity_fn: Callable[[str, str], float],
    start_id: Optional[str] = None,
) -> tuple[dict[str, dict[str, float]], dict[str, float]]:
    """
    Build a first-order row-normalized Markov transition matrix over active graph nodes.
    Transition weight w(u -> v) = proximity(u, v) * criticality(v) for u != v.
    Every row strictly sums to 1.0.
    """
    ordered = sorted(node_ids)
    matrix: dict[str, dict[str, float]] = {}
    for u in ordered:
        raw_row: dict[str, float] = {}
        total = 0.0
        for v in ordered:
            if u == v:
                raw_row[v] = 0.0
                continue
            crit = float(nodes_meta.get(v, {}).get("criticality", 0.5))
            w = max(0.0, float(proximity_fn(u, v)) * crit)
            raw_row[v] = w
            total += w

        if total > 0.0:
            matrix[u] = {v: raw_row[v] / total for v in ordered}
        elif len(ordered) > 1:
            uniform = 1.0 / (len(ordered) - 1)
            matrix[u] = {v: (0.0 if v == u else uniform) for v in ordered}
        elif ordered:
            matrix[u] = {u: 1.0}

    start_dist = dict(matrix.get(start_id, {})) if start_id else {}
    return matrix, start_dist


# ──────────────────────────────────────────────────────────────────────────────
# SIM BRIDGE SINGLETON
# ──────────────────────────────────────────────────────────────────────────────

class SimBridge:
    """Thread-safe central simulation engine state, detector, risk forecast, and audit store."""

    def __init__(
        self,
        db_path: Path = AUDIT_DB_PATH,
        topology_path: Path = TOPOLOGY_CONFIG_PATH,
        rng_seed: Optional[int] = None,
        forecaster_dir: Optional[Path | str] = DEFAULT_FORECASTER_DIR,
        disable_eval_ledger: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._db_path = db_path
        self._topology_path = topology_path
        self._rng = random.Random(rng_seed)

        lab_cfg = load_lab_config()
        det_cfg = lab_cfg.get("detector") or {}
        life_cfg = lab_cfg.get("lifecycle") or {}
        fc_cfg = lab_cfg.get("forecast") or {}
        eng_cfg = lab_cfg.get("engine") or {}
        rate_cfg = lab_cfg.get("rate_caps") or {}

        self.config: dict[str, Any] = {
            "window_s": float(det_cfg.get("window_s", 10.0)),
            "port_scan_min_ports": int(det_cfg.get("port_scan_min_ports", 8)),
            "burst_min_flows": int(det_cfg.get("burst_min_flows", 30)),
            "burst_max_ports": int(det_cfg.get("burst_max_ports", 2)),
            "alert_cooldown_s": float(det_cfg.get("alert_cooldown_s", 30.0)),
            "multi_stage_window_s": float(det_cfg.get("multi_stage_window_s", 60.0)),
            "stale_after_s": float(life_cfg.get("stale_after_s", 10.0)),
            "quiet_close_s": float(life_cfg.get("quiet_close_s", 60.0)),
            "max_records_per_request": int(rate_cfg.get("max_records_per_request", 10)),
            "reachback_interval_s": 10.0,
            "mode": str(fc_cfg.get("default_mode", "markov")),
            "auto_isolate": bool(fc_cfg.get("auto_isolate", False)),
        }

        self._seq: int = 0
        self._broadcaster: Optional[Callable[[dict[str, Any]], None]] = None
        self._event_loop: Optional[asyncio.AbstractEventLoop] = None
        self._trained_risk_scorer: Optional[Callable[[dict[str, Any], str, float], dict[str, Any]]] = None

        self._devices: dict[str, dict[str, Any]] = {}
        self._virtual_assets: list[dict[str, Any]] = []
        self._static_edges: list[dict[str, Any]] = []
        self._edge_weights: dict[frozenset[str], float] = {}
        self._role_attachments: dict[str, list[dict[str, Any]]] = {}
        self._default_edge_weight: float = 0.50

        # Detection & runtime state (wall + monotonic clocks)
        self._events_window: dict[tuple[str, str], deque[tuple[float, float, int, int]]] = defaultdict(deque)
        self._first_seen: dict[tuple[str, str], tuple[float, float]] = {}  # (wall_ts, mono_ts)
        self._cooldowns: dict[tuple[str, str], float] = {}  # mono_ts
        self._last_pattern_by_key: dict[tuple[str, str], str] = {}
        self._dst_signatures: dict[str, list[tuple[float, str, str]]] = defaultdict(list)  # (mono, pattern, tactic)

        self._node_anomaly_boost: dict[str, float] = {}
        self._node_recency: dict[str, float] = {}
        self._boost_updated_mono: dict[str, float] = {}

        self._incident: Optional[dict[str, Any]] = None
        self._latest_incident_properties: Optional[dict[str, Any]] = None
        self._alerts: list[dict[str, Any]] = []
        self._audit: list[dict[str, Any]] = []
        self._history: list[dict[str, Any]] = []
        self._campaigns: dict[str, dict[str, Any]] = {}
        self._source_events: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=150))
        self._known_sources: set[str] = set()
        self._ml_window_scores: dict[tuple[str, str], dict[str, Any]] = {}
        self._window_detector: Optional[WindowDetectorModel] = None
        if (DETECTOR_MODEL_DIR / "detector_metadata.json").exists():
            try:
                use_xgb = importlib.util.find_spec("xgboost") is not None
                self._window_detector = WindowDetectorModel.load(DETECTOR_MODEL_DIR, allow_pickle_iforest=use_xgb)
            except Exception as exc:
                logger.warning("Failed loading ML window detector from %s: %s", DETECTOR_MODEL_DIR, exc)

        self._forecast_service = ForecastService(model_dir=forecaster_dir)
        self._evaluator = LiveEvaluator(db_path=self._db_path, disabled=disable_eval_ledger)
        self._forecast_timeline: list[dict[str, Any]] = []
        self._latest_forecast: Optional[dict[str, Any]] = None
        self._active_forecast_factors: dict[str, dict[str, Any]] = {}
        self._telemetry_recent: list[dict[str, Any]] = []
        self._telemetry_batch: list[dict[str, Any]] = []
        self._telemetry_rate_stamps: deque[float] = deque(maxlen=120)
        self._last_telemetry_flush_mono: float = 0.0
        self._last_forecast_refresh_mono: float = 0.0
        self._last_telemetry_wall: Optional[float] = None
        self._lan_ips: list[str] = enumerate_lan_ips()
        adv_ip = eng_cfg.get("advertise_ip")
        if adv_ip:
            if adv_ip not in self._lan_ips:
                self._lan_ips.insert(0, str(adv_ip))
            self._lan_ip = str(adv_ip)
        else:
            self._lan_ip = self._lan_ips[0] if self._lan_ips else detect_lan_ip()
        self._engine_port: int = int(os.environ.get("CYBERSHIELD_PORT") or eng_cfg.get("port") or 8000)
        self._ip_category, self._ip_warning = classify_ip_warning(self._lan_ip)
        self._reachback_in_flight: set[str] = set()

        self._stop_event = threading.Event()
        self._bg_thread: Optional[threading.Thread] = None

        self._load_topology_config()
        self._init_db()
        self._load_persisted_state()
        self._reset_devices_locked()

    # ── Configuration & Persistence ──────────────────────────────────────────

    def _load_topology_config(self) -> None:
        fallback_assets = [
            {"id": "WEB-SERVER-01", "name": "WEB-SERVER-01", "role": "web_server", "criticality": 0.80, "vulnerability": 0.55, "open_ports": [80, 443]},
            {"id": "DB-SERVER-01", "name": "DB-SERVER-01", "role": "database", "criticality": 0.95, "vulnerability": 0.40, "open_ports": [5432]},
            {"id": "FILE-SERVER-01", "name": "FILE-SERVER-01", "role": "server", "criticality": 0.70, "vulnerability": 0.50, "open_ports": [445, 22]},
            {"id": "ROUTER-01", "name": "ROUTER-01", "role": "router", "criticality": 0.90, "vulnerability": 0.35, "open_ports": [22, 161]},
            {"id": "WORKSTATION-07", "name": "WORKSTATION-07", "role": "workstation", "criticality": 0.30, "vulnerability": 0.45, "open_ports": [135, 3389]},
        ]
        fallback_edges = [
            {"source": "ROUTER-01", "target": "WEB-SERVER-01", "weight": 0.70, "connection_type": "trunk"},
            {"source": "WEB-SERVER-01", "target": "DB-SERVER-01", "weight": 0.90, "connection_type": "fiber"},
            {"source": "WEB-SERVER-01", "target": "FILE-SERVER-01", "weight": 0.60, "connection_type": "ethernet"},
            {"source": "ROUTER-01", "target": "DB-SERVER-01", "weight": 0.55, "connection_type": "fiber"},
            {"source": "WORKSTATION-07", "target": "FILE-SERVER-01", "weight": 0.75, "connection_type": "ethernet"},
        ]

        data: dict[str, Any] = {}
        if self._topology_path.exists():
            try:
                data = json.loads(self._topology_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Failed reading %s: %s", self._topology_path, exc)

        self._virtual_assets = data.get("virtual_assets") or fallback_assets
        self._static_edges = data.get("edges") or fallback_edges
        self._role_attachments = data.get("role_attachments") or {}
        self._default_edge_weight = float(data.get("default_edge_weight", 0.50))

        self._edge_weights.clear()
        for e in self._static_edges:
            self._edge_weights[frozenset([e["source"], e["target"]])] = float(e.get("weight", self._default_edge_weight))

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(r[1]) for r in rows}

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at REAL NOT NULL,
                    name TEXT NOT NULL
                )
                """
            )
            applied = {
                int(r[0])
                for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    result TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_history (
                    id TEXT PRIMARY KEY,
                    first_event_ts REAL,
                    alert_ts REAL,
                    forecast_ts REAL,
                    containment_ts REAL,
                    verified_ts REAL,
                    closed_ts REAL,
                    detection_latency_s REAL,
                    forecast_latency_s REAL,
                    time_to_contain_s REAL,
                    incident_json TEXT NOT NULL
                )
                """
            )
            if 1 not in applied:
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at, name) VALUES (?, ?, ?)",
                    (1, time.time(), "v1_core_audit_and_incidents"),
                )

            if "provenance" not in self._table_columns(conn, "audit_log"):
                conn.execute("ALTER TABLE audit_log ADD COLUMN provenance TEXT NOT NULL DEFAULT 'lab_generated'")
            if "provenance" not in self._table_columns(conn, "incident_history"):
                conn.execute("ALTER TABLE incident_history ADD COLUMN provenance TEXT NOT NULL DEFAULT 'lab_generated'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_history_closed_ts ON incident_history(closed_ts)")
            if 2 not in applied:
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at, name) VALUES (?, ?, ?)",
                    (2, time.time(), "v2_provenance_and_indexes"),
                )

            # Migration v3: persisted per-source campaigns table (Stage S5)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS campaigns (
                    id TEXT PRIMARY KEY,
                    src_ip TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_ts REAL NOT NULL,
                    campaign_json TEXT NOT NULL,
                    provenance TEXT NOT NULL DEFAULT 'lab_generated'
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_campaigns_src_ip ON campaigns(src_ip)")
            if 3 not in applied:
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at, name) VALUES (?, ?, ?)",
                    (3, time.time(), "v3_campaigns_table"),
                )
            conn.commit()

    def _load_persisted_state(self) -> None:
        try:
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.row_factory = sqlite3.Row
                audit_rows = conn.execute(
                    "SELECT ts, actor, action, target, result, detail FROM audit_log ORDER BY id DESC LIMIT 300"
                ).fetchall()
                self._audit = [
                    {
                        "ts": r["ts"],
                        "actor": r["actor"],
                        "action": r["action"],
                        "target": r["target"],
                        "result": r["result"],
                        "detail": r["detail"],
                        "kind": r["action"],
                        "msg": r["detail"],
                    }
                    for r in reversed(audit_rows)
                ]

                hist_rows = conn.execute(
                    "SELECT incident_json FROM incident_history ORDER BY rowid DESC LIMIT 20"
                ).fetchall()
                self._history = []
                for r in reversed(hist_rows):
                    try:
                        item = json.loads(r["incident_json"])
                        if isinstance(item, dict):
                            item.setdefault("provenance", "lab_generated")
                            self._history.append(item)
                    except Exception:
                        pass

                camp_rows = conn.execute(
                    "SELECT src_ip, campaign_json FROM campaigns ORDER BY updated_ts DESC LIMIT 50"
                ).fetchall()
                self._campaigns = {}
                for r in reversed(camp_rows):
                    try:
                        c_obj = json.loads(r["campaign_json"])
                        if isinstance(c_obj, dict) and c_obj.get("src_ip"):
                            self._campaigns[str(c_obj["src_ip"])] = c_obj
                            self._known_sources.add(str(c_obj["src_ip"]))
                    except Exception:
                        pass
        except Exception as exc:
            logger.warning("Failed loading sim_audit.db: %s", exc)

    def _persist_audit_row(self, ts: float, actor: str, action: str, target: str, result: str, detail: str) -> None:
        try:
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.execute(
                    "INSERT INTO audit_log (ts, actor, action, target, result, detail, provenance) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (ts, actor, action, target, result, detail, "lab_generated"),
                )
                conn.commit()
        except Exception as exc:
            logger.debug("SQLite audit insert failed: %s", exc)

    def _persist_incident(self, inc: dict[str, Any]) -> None:
        try:
            inc_copy = dict(inc)
            inc_copy.setdefault("provenance", "lab_generated")
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO incident_history (
                        id, first_event_ts, alert_ts, forecast_ts, containment_ts,
                        verified_ts, closed_ts, detection_latency_s,
                        forecast_latency_s, time_to_contain_s, incident_json, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc_copy["id"],
                        inc_copy.get("first_event_ts"),
                        inc_copy.get("alert_ts"),
                        inc_copy.get("forecast_ts"),
                        inc_copy.get("containment_ts"),
                        inc_copy.get("verified_ts"),
                        inc_copy.get("closed_ts"),
                        inc_copy.get("detection_latency_s"),
                        inc_copy.get("forecast_latency_s"),
                        inc_copy.get("time_to_contain_s"),
                        json.dumps(inc_copy),
                        str(inc_copy.get("provenance") or "lab_generated"),
                    ),
                )
                conn.commit()
        except Exception as exc:
            logger.debug("SQLite incident upsert failed: %s", exc)

    def _persist_campaign(self, camp: dict[str, Any]) -> None:
        try:
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO campaigns (
                        id, src_ip, status, updated_ts, campaign_json, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        camp["campaign_id"],
                        camp["src_ip"],
                        camp["status"],
                        float(camp.get("updated_ts", time.time())),
                        json.dumps(camp),
                        "lab_generated",
                    ),
                )
                conn.commit()
        except Exception as exc:
            logger.debug("SQLite campaign upsert failed: %s", exc)

    def _reset_devices_locked(self) -> None:
        now = time.time()
        self._devices.clear()
        for asset in self._virtual_assets:
            aid = asset["id"]
            self._devices[aid] = {
                "id": aid,
                "name": asset.get("name", aid),
                "role": asset.get("role", "server"),
                "criticality": float(asset.get("criticality", 0.7)),
                "vulnerability": float(asset.get("vulnerability", 0.45)),
                "open_ports": list(asset.get("open_ports", [])),
                "os": asset.get("os", "Virtual Lab Asset"),
                "virtual": True,
                "url": None,
                "ip": "virtual",
                "status": "normal",
                "online": True,
                "last_seen": now,
                "blocked_attempts": 0,
            }

    # ── WebSocket Broadcaster Integration ────────────────────────────────────

    def set_broadcaster(
        self,
        broadcaster: Optional[Callable[[dict[str, Any]], None]],
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> None:
        with self._lock:
            self._broadcaster = broadcaster
            self._event_loop = loop

    def set_trained_risk_scorer(
        self,
        scorer: Optional[Callable[[dict[str, Any], str, float], dict[str, Any]]],
    ) -> None:
        """Seam to inject a trained-model risk scorer (XGBoost/GNN/LSTM) in place of rule_based."""
        with self._lock:
            self._trained_risk_scorer = scorer

    def set_seed(self, seed: int) -> None:
        with self._lock:
            self._rng = random.Random(seed)

    def _emit_locked(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Assign monotonic seq under lock and dispatch safely without blocking."""
        self._seq += 1
        envelope = {
            "type": event_type,
            "seq": self._seq,
            "ts": time.time(),
            **data,
        }
        cb = self._broadcaster
        loop = self._event_loop
        if cb is not None:
            if loop is not None and loop.is_running():
                try:
                    loop.call_soon_threadsafe(cb, envelope)
                except Exception:
                    pass
            else:
                try:
                    cb(envelope)
                except Exception:
                    pass
        return envelope

    def _append_audit_locked(
        self,
        actor: str,
        action: str,
        target: str,
        result: str,
        detail: str,
        persist: bool = True,
    ) -> dict[str, Any]:
        ts = time.time()
        row = {
            "ts": ts,
            "actor": actor,
            "action": action,
            "target": target,
            "result": result,
            "detail": detail,
            "kind": action,
            "msg": detail,
        }
        self._audit.append(row)
        if len(self._audit) > 300:
            self._audit = self._audit[-300:]
        if persist:
            self._persist_audit_row(ts, actor, action, target, result, detail)
        return row

    # ── Topology, Risk & Markov Forecast ─────────────────────────────────────

    def _is_online_locked(self, dev: dict[str, Any], now_wall: Optional[float] = None) -> bool:
        if dev.get("virtual"):
            return True
        ref = now_wall if now_wall is not None else time.time()
        return (ref - float(dev.get("last_seen", 0.0))) < float(self.config["stale_after_s"])

    def proximity(self, a: str, b: str) -> float:
        if a == b:
            return 1.0
        w = self._edge_weights.get(frozenset([a, b]))
        if w is not None:
            return w
        dev_a = self._devices.get(a)
        dev_b = self._devices.get(b)
        for phys, virt in ((dev_a, dev_b), (dev_b, dev_a)):
            if phys and not phys.get("virtual") and virt:
                attachments = self._role_attachments.get(phys.get("role", "workstation"), [])
                for att in attachments:
                    if att.get("target") == virt["id"]:
                        return float(att.get("weight", self._default_edge_weight))
        return self._default_edge_weight

    def _one_hop_neighbors_locked(self, node_id: str) -> list[tuple[str, float]]:
        nbrs: list[tuple[str, float]] = []
        for other_id in self._devices:
            if other_id == node_id:
                continue
            w = self._edge_weights.get(frozenset([node_id, other_id]))
            if w is None:
                dev = self._devices[node_id]
                other = self._devices[other_id]
                if not dev.get("virtual"):
                    for att in self._role_attachments.get(dev.get("role", "workstation"), []):
                        if att.get("target") == other_id:
                            w = float(att.get("weight", self._default_edge_weight))
                            break
                elif not other.get("virtual"):
                    for att in self._role_attachments.get(other.get("role", "workstation"), []):
                        if att.get("target") == node_id:
                            w = float(att.get("weight", self._default_edge_weight))
                            break
            if w is not None:
                nbrs.append((other_id, float(w)))
        if not nbrs:
            for other_id in self._devices:
                if other_id != node_id:
                    nbrs.append((other_id, self._default_edge_weight))
        return nbrs

    def _compute_exposure_locked(self, node_id: str) -> float:
        nbrs = self._one_hop_neighbors_locked(node_id)
        if not nbrs:
            return 0.4
        return round(min(1.0, sum(w for _, w in nbrs) / max(3.0, len(nbrs))), 3)

    def _decayed_boost_locked(self, dev_id: str, now_mono: float) -> float:
        base = self._node_anomaly_boost.get(dev_id, 0.0)
        if base <= 0.0:
            return 0.0
        age = max(0.0, now_mono - self._boost_updated_mono.get(dev_id, now_mono))
        # Decay over 90 s half-life when idle
        decayed = base * max(0.0, 1.0 - (age / 120.0))
        return round(decayed, 4)

    def compute_risk(
        self,
        candidate: dict[str, Any],
        attacked_id: str,
        intensity: float,
        markov_prob: float = 0.0,
        ml_entry: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """
        Compute multi-factor risk for a candidate node using the EXISTING Dynamic Risk Engine
        (prediction_service.calculate_device_dynamic_risk) or injected trained_model seam.
        """
        cid = candidate["id"]
        prox = self.proximity(attacked_id, cid)

        if self._trained_risk_scorer is not None:
            scored = self._trained_risk_scorer(candidate, attacked_id, intensity)
            return scored

        now_mono = time.monotonic()
        anom_boost = self._decayed_boost_locked(cid, now_mono)
        likelihood = round(min(1.0, float(ml_entry["probability"]) if ml_entry else (prox * intensity)), 4)
        anomaly_input = round(min(1.0, max(anom_boost, prox * intensity * 0.65)), 4)
        exposure = self._compute_exposure_locked(cid)
        recency = self._node_recency.get(cid, 0.5)

        dyn = calculate_device_dynamic_risk(
            device_id=cid,
            attack_probability=likelihood,
            anomaly_score=anomaly_input,
            device_meta={
                "criticality": candidate.get("criticality", 0.5),
                "vulnerability": candidate.get("vulnerability", 0.3),
            },
            exposure_override=exposure,
            recency_score=recency,
        )

        # Use Tree SHAP factors ONLY when ForecastService actually executed TreeExplainer; otherwise rule_based
        if ml_entry and ml_entry.get("explanation_type") == "shap" and ml_entry.get("factors"):
            factors = list(ml_entry["factors"])
            expl_type = "shap"
            r_path = "trained_model"
        else:
            w = DEFAULT_WEIGHTS
            v_prob = round(w["w_prob"] * likelihood, 4)
            v_anom = round(w["w_anom"] * anomaly_input, 4)
            v_crit = round(w["w_crit"] * dyn["asset_criticality"], 4)
            v_expo = round(w["w_expo"] * exposure, 4)
            v_vuln = round(w["w_vuln"] * dyn["vulnerability_score"], 4)
            denom = max(dyn["dynamic_risk_score"], 1e-4)
            factors = [
                {
                    "name": "Proximity x intensity (likelihood)",
                    "value": v_prob,
                    "shap_value": v_prob,
                    "importance": abs(v_prob),
                    "direction": "increases_risk",
                    "contribution_pct": round((v_prob / denom) * 100, 1),
                },
                {
                    "name": "Dynamic anomaly bump (neighbour propagation)",
                    "value": v_anom,
                    "shap_value": v_anom,
                    "importance": abs(v_anom),
                    "direction": "increases_risk",
                    "contribution_pct": round((v_anom / denom) * 100, 1),
                },
                {
                    "name": "Asset criticality",
                    "value": v_crit,
                    "shap_value": v_crit,
                    "importance": abs(v_crit),
                    "direction": "increases_risk",
                    "contribution_pct": round((v_crit / denom) * 100, 1),
                },
                {
                    "name": "Graph topology exposure",
                    "value": v_expo,
                    "shap_value": v_expo,
                    "importance": abs(v_expo),
                    "direction": "increases_risk",
                    "contribution_pct": round((v_expo / denom) * 100, 1),
                },
                {
                    "name": "Vulnerability baseline",
                    "value": v_vuln,
                    "shap_value": v_vuln,
                    "importance": abs(v_vuln),
                    "direction": "increases_risk",
                    "contribution_pct": round((v_vuln / denom) * 100, 1),
                },
            ]
            expl_type = "rule_based"
            r_path = "trained_model" if (ml_entry and not self._forecast_service.fallback_used) else "rule_based"

        return {
            "id": cid,
            "name": candidate.get("name", cid),
            "role": candidate.get("role", "server"),
            "virtual": bool(candidate.get("virtual", False)),
            "proximity": round(prox, 3),
            "likelihood": likelihood,
            "markov_prob": round(markov_prob, 4),
            "ml_prob": round(float(ml_entry["probability"]), 4) if ml_entry else None,
            "anomaly_score": anomaly_input,
            "criticality": dyn["asset_criticality"],
            "vulnerability": dyn["vulnerability_score"],
            "topology_exposure": exposure,
            "risk": dyn["dynamic_risk_score"],
            "risk_level": dyn["risk_level"],
            "risk_path": r_path,
            "explanation_type": expl_type,
            "factors": factors,
        }

    def _active_risk_path_locked(self) -> str:
        if self._trained_risk_scorer is not None:
            return "trained_model"
        if not self._forecast_service.fallback_used and self._forecast_service.loaded:
            return "trained_model"
        return "rule_based"

    def extract_candidate_features_live_locked(
        self,
        attacked_id: str,
        candidate_ids: list[str],
        decision_ts: Optional[float] = None,
    ) -> tuple[Any, tuple[str, ...]]:
        """Extract shared Schema V1 candidate features on the live SimBridge graph."""
        ref_ts = float(decision_ts if decision_ts is not None else time.time())
        nodes_meta: dict[str, dict[str, Any]] = {}
        for nid, dev in self._devices.items():
            nodes_meta[nid] = {
                "id": nid,
                "role": dev.get("role", "workstation"),
                "zone": dev.get("zone") or dev.get("role", "workstation"),
                "criticality": float(dev.get("criticality", 0.5)),
                "vulnerability": float(dev.get("vulnerability", 0.4)),
                "exposure": self._compute_exposure_locked(nid),
                "ip": dev.get("ip", ""),
            }
        edges = self._build_edges_locked()
        topo_cache = build_topology_cache("sim_live_graph", nodes_meta, edges)
        mat = extract_candidate_features(
            topo_cache,
            attacked_id,
            candidate_ids,
            list(self._telemetry_recent),
            ref_ts,
        )
        return mat, CANONICAL_FEATURES

    def extract_candidate_features_live(
        self,
        attacked_id: str,
        candidate_ids: list[str],
        decision_ts: Optional[float] = None,
    ) -> dict[str, Any]:
        with self._lock:
            schema = load_feature_schema()
            mat, cols = self.extract_candidate_features_live_locked(
                attacked_id, candidate_ids, decision_ts=decision_ts
            )
            return {
                "schema_version": FEATURE_SCHEMA_VERSION,
                "schema_hash": schema.get("schema_hash"),
                "features": list(cols),
                "matrix": mat.tolist(),
            }

    def _compute_forecast_locked(self, attacked_id: str, intensity: float) -> tuple[list[dict[str, Any]], Optional[dict[str, Any]], list[dict[str, Any]]]:
        now_wall = time.time()
        candidates = [
            d for d in self._devices.values()
            if d["id"] != attacked_id and d["status"] != "isolated" and self._is_online_locked(d, now_wall)
        ]
        if not candidates:
            return [], None, []

        cand_ids = [c["id"] for c in candidates]
        # Build online-only topology graph (offline endpoints strictly excluded)
        online_ids = {d["id"] for d in self._devices.values() if self._is_online_locked(d, now_wall)}
        online_ids.add(attacked_id)
        nodes_meta = {
            nid: {
                "id": nid,
                "role": self._devices[nid].get("role", "workstation"),
                "zone": self._devices[nid].get("zone") or self._devices[nid].get("role", "workstation"),
                "criticality": float(self._devices[nid].get("criticality", 0.5)),
                "vulnerability": float(self._devices[nid].get("vulnerability", 0.4)),
                "exposure": self._compute_exposure_locked(nid),
                "ip": self._devices[nid].get("ip", ""),
            }
            for nid in online_ids
            if nid in self._devices
        }
        active_edges = [
            e for e in self._build_edges_locked()
            if e.get("source") in nodes_meta and e.get("target") in nodes_meta
        ]
        fc = self._forecast_service.predict(
            nodes_meta,
            active_edges,
            attacked_id,
            cand_ids,
            list(self._telemetry_recent),
            decision_ts=now_wall,
            top_k=5,
        )
        fc_map = {c["id"]: c for c in fc["candidates"]}

        feat_mat, feat_cols = self.extract_candidate_features_live_locked(attacked_id, cand_ids, decision_ts=now_wall)
        feat_by_id = {cid: feat_mat[i] for i, cid in enumerate(cand_ids)}

        # Build Markov matrix over [attacked_id] + candidate ids
        active_ids = [attacked_id] + cand_ids
        _, start_dist = compute_markov_transitions(
            active_ids,
            self._devices,
            self.proximity,
            start_id=attacked_id,
        )

        rows: list[dict[str, Any]] = []
        self._active_forecast_factors.clear()
        for cand in candidates:
            cid = cand["id"]
            m_prob = float(start_dist.get(cid, 0.0))
            ml_entry = fc_map.get(cid)
            row = self.compute_risk(cand, attacked_id, intensity, markov_prob=m_prob, ml_entry=ml_entry)
            row["feature_schema_version"] = FEATURE_SCHEMA_VERSION
            row["model_version"] = fc["model_version"]
            row["fallback_used"] = fc["fallback_used"]
            row["fallback_reason"] = fc["fallback_reason"]
            row["shared_features"] = {
                feat_cols[j]: round(float(feat_by_id[cid][j]), 5) for j in range(len(feat_cols))
            }
            self._active_forecast_factors[cid] = {
                "explanation_type": row["explanation_type"],
                "factors": row["factors"],
                "attack_probability": row["likelihood"],
                "model_version": fc["model_version"],
            }
            rows.append(row)

        mode = str(self.config.get("mode", "markov"))
        if mode == "markov":
            rows.sort(key=lambda r: (r["markov_prob"], r["risk"], r["criticality"], r["id"]), reverse=True)
            chosen = rows[0] if rows else None
        elif mode == "weighted_random":
            rows.sort(key=lambda r: (r["risk"], r["markov_prob"], r["id"]), reverse=True)
            top = rows[:3]
            weights = [max(0.01, float(r["risk"])) for r in top]
            chosen = self._rng.choices(top, weights=weights, k=1)[0] if top else None
        else:  # top_ranked or forecaster_v1
            rows.sort(key=lambda r: ((r.get("ml_prob") if r.get("ml_prob") is not None else r["risk"]), r["risk"], r["markov_prob"], r["id"]), reverse=True)
            chosen = rows[0] if rows else None

        top_3 = [
            {
                "id": r["id"],
                "name": r["name"],
                "role": r["role"],
                "virtual": r["virtual"],
                "probability": (
                    r["ml_prob"]
                    if (r.get("ml_prob") is not None and mode in ("forecaster_v1", "top_ranked"))
                    else (r["markov_prob"] if mode == "markov" else r["risk"])
                ),
                "markov_prob": r["markov_prob"],
                "ml_prob": r.get("ml_prob"),
                "risk": r["risk"],
                "method": fc["method"] if mode in ("forecaster_v1", "top_ranked") else mode,
                "model_version": fc["model_version"],
                "fallback_used": fc["fallback_used"],
                "explanation_type": r["explanation_type"],
            }
            for r in rows[:3]
        ]

        inc_id_ref = self._incident["id"] if self._incident else None
        camp_id_ref = self._incident.get("campaign_id") if self._incident else None
        timeline_entry = {
            "ts": now_wall,
            "incident_id": inc_id_ref,
            "campaign_id": camp_id_ref,
            "attacked_id": attacked_id,
            "model_version": fc["model_version"],
            "schema_version": fc["schema_version"],
            "method": fc["method"],
            "explanation_type": fc["explanation_type"],
            "fallback_used": fc["fallback_used"],
            "fallback_reason": fc["fallback_reason"],
            "latency_ms": fc["latency_ms"],
            "candidates": [
                {"id": r["id"], "rank": i + 1, "probability": r.get("ml_prob") if r.get("ml_prob") is not None else r["risk"], "risk": r["risk"]}
                for i, r in enumerate(rows)
            ],
            "top_k": top_3,
        }
        self._latest_forecast = timeline_entry
        self._forecast_timeline.append(timeline_entry)
        if len(self._forecast_timeline) > 100:
            self._forecast_timeline = self._forecast_timeline[-100:]

        return rows, chosen, top_3

    def _refresh_forecast_on_topology_change_locked(self) -> None:
        inc = self._incident
        if not inc or inc.get("lifecycle") == "closed":
            return
        attacked_id = inc.get("victim")
        if not attacked_id or attacked_id not in self._devices:
            return
        # Clear previous 'predicted' status before re-selecting
        for d in self._devices.values():
            if d["status"] == "predicted":
                d["status"] = "normal"

        rows, chosen, top_3 = self._compute_forecast_locked(attacked_id, float(inc.get("intensity", 0.7)))
        if chosen and self._devices.get(chosen["id"], {}).get("status") == "normal":
            self._devices[chosen["id"]]["status"] = "predicted"
        inc["ranking"] = rows
        inc["predicted"] = chosen
        inc["top_3"] = top_3
        inc["forecast_ts"] = time.time()
        self._emit_locked("sim_forecast", {
            "incident_id": inc["id"],
            "mode": self.config["mode"],
            "predicted": chosen,
            "top_3": top_3,
            "ranking": rows[:5],
            "risk_path": self._active_risk_path_locked(),
        })
        if self._latest_forecast:
            self._emit_locked("forecast_update", {
                "incident_id": inc["id"],
                "attacked_id": attacked_id,
                "forecast": dict(self._latest_forecast),
            })

    # ── Outbound Endpoint Control & Verification ─────────────────────────────

    def _push_endpoint(self, device: dict[str, Any], path: str) -> None:
        url = device.get("url")
        dev_id = device.get("id")
        if not url:
            return

        def _worker() -> None:
            try:
                secret = get_control_secret()
                hdrs = {CONTROL_TOKEN_HEADER: secret} if secret else None
                _direct_http("POST", f"{url.rstrip('/')}{path}", timeout=2.0, headers=hdrs)
                with self._lock:
                    self._append_audit_locked("engine", "control_push", str(dev_id), "ok", f"Delivered {path} to {dev_id}")
            except Exception as exc:
                with self._lock:
                    self._append_audit_locked(
                        "engine",
                        "control_push",
                        str(dev_id),
                        "warn",
                        f"Push {path} to {dev_id} failed ({exc.__class__.__name__}); heartbeat will reconcile",
                    )

        threading.Thread(target=_worker, name=f"sim-push-{dev_id}", daemon=True).start()

    def isolate_device(self, dev_id: str, actor: str = "analyst") -> dict[str, Any]:
        with self._lock:
            d = self._devices.get(dev_id)
            if not d:
                raise HTTPException(status_code=404, detail=f"Unknown device: {dev_id}")
            d["status"] = "isolated"
            now_wall = time.time()
            self._append_audit_locked(actor, "isolate", dev_id, "isolated", f"Virtual containment activated for {dev_id}")
            if self._incident and self._incident.get("lifecycle") != "closed":
                inc = self._incident
                if inc.get("predicted", {}).get("id") == dev_id:
                    inc["predicted_isolated"] = True
                if inc.get("containment_ts") is None:
                    inc["containment_ts"] = now_wall
                    inc["isolated_ts"] = now_wall
                    alert_ts = inc.get("alert_ts") or now_wall
                    inc["time_to_contain_s"] = round(max(0.0, now_wall - alert_ts), 3)
                inc["lifecycle"] = "contained"
                inc["last_activity_mono"] = time.monotonic()
                self._persist_incident(inc)

            self._emit_locked("sim_node_state", {"device_id": dev_id, "state": "isolated", "online": self._is_online_locked(d, now_wall)})
            self._emit_locked("sim_containment", {"action": "isolate", "device_id": dev_id, "actor": actor, "state": "isolated"})
            snapshot = dict(d)

        self._push_endpoint(snapshot, "/control/isolate")
        return {"ok": True, "device_id": dev_id, "state": "isolated"}

    def restore_device(self, dev_id: str, actor: str = "analyst") -> dict[str, Any]:
        with self._lock:
            d = self._devices.get(dev_id)
            if not d:
                raise HTTPException(status_code=404, detail=f"Unknown device: {dev_id}")
            d["status"] = "normal"
            d["blocked_attempts"] = 0
            now_wall = time.time()
            self._append_audit_locked(actor, "restore", dev_id, "normal", f"Restored {dev_id} to normal monitoring")
            self._emit_locked("sim_node_state", {"device_id": dev_id, "state": "normal", "online": self._is_online_locked(d, now_wall)})
            self._emit_locked("sim_containment", {"action": "restore", "device_id": dev_id, "actor": actor, "state": "normal"})
            snapshot = dict(d)

        self._push_endpoint(snapshot, "/control/restore")
        return {"ok": True, "device_id": dev_id, "state": "normal"}

    def _close_incident_locked(self, reason: str) -> None:
        inc = self._incident
        if not inc:
            return
        now_wall = time.time()
        inc["lifecycle"] = "closed"
        inc["closed_ts"] = now_wall
        inc["close_reason"] = reason
        # Replace if already in history by id
        self._history = [h for h in self._history if h.get("id") != inc["id"]]
        self._history.append(dict(inc))
        if len(self._history) > 20:
            self._history = self._history[-20:]
        self._persist_incident(inc)
        src_ip = inc.get("src_ip")
        if src_ip and src_ip in self._campaigns:
            camp = self._campaigns[src_ip]
            if camp.get("status") != "closed":
                camp["status"] = "closed"
                camp["updated_ts"] = now_wall
                camp["timeline"].append({
                    "ts": now_wall,
                    "event": "campaign_closed",
                    "node_id": inc.get("victim"),
                    "detail": f"Campaign closed ({reason})",
                })
                if len(camp["timeline"]) > 100:
                    camp["timeline"] = camp["timeline"][-100:]
                self._persist_campaign(camp)
                self._emit_locked("campaign_update", {"campaign": dict(camp)})
        self._emit_locked("sim_incident_closed", {"incident_id": inc["id"], "reason": reason, "incident": inc})
        self._incident = None
        self._latest_forecast = None
        self._active_forecast_factors.clear()

    def restore_all(self, actor: str = "analyst") -> dict[str, Any]:
        push_targets: list[dict[str, Any]] = []
        with self._lock:
            now_wall = time.time()
            for d in self._devices.values():
                if d["status"] != "normal" or d.get("blocked_attempts", 0) > 0:
                    d["status"] = "normal"
                    d["blocked_attempts"] = 0
                    self._emit_locked("sim_node_state", {"device_id": d["id"], "state": "normal", "online": self._is_online_locked(d, now_wall)})
                    if d.get("url"):
                        push_targets.append(dict(d))
            self._events_window.clear()
            self._first_seen.clear()
            self._cooldowns.clear()
            self._last_pattern_by_key.clear()
            self._dst_signatures.clear()
            self._node_anomaly_boost.clear()
            self._node_recency.clear()
            self._boost_updated_mono.clear()
            self._close_incident_locked("restore_all")
            self._append_audit_locked(actor, "restore_all", "all", "normal", "Restored all lab devices and closed active incident")
            self._emit_locked("sim_containment", {"action": "restore_all", "device_id": "all", "actor": actor, "state": "normal"})

        for target in push_targets:
            self._push_endpoint(target, "/control/restore")
        return {"ok": True}

    def reset(self, actor: str = "analyst") -> dict[str, Any]:
        push_targets: list[dict[str, Any]] = []
        with self._lock:
            now_wall = time.time()
            for d in self._devices.values():
                d["status"] = "normal"
                d["blocked_attempts"] = 0
                if d.get("url"):
                    push_targets.append(dict(d))
                self._emit_locked("sim_node_state", {"device_id": d["id"], "state": "normal", "online": self._is_online_locked(d, now_wall)})

            self._events_window.clear()
            self._first_seen.clear()
            self._cooldowns.clear()
            self._last_pattern_by_key.clear()
            self._dst_signatures.clear()
            self._node_anomaly_boost.clear()
            self._node_recency.clear()
            self._boost_updated_mono.clear()
            self._alerts.clear()
            self._telemetry_recent.clear()
            self._telemetry_batch.clear()
            self._source_events.clear()
            self._ml_window_scores.clear()
            self._campaigns.clear()
            self._latest_incident_properties = None
            self._forecast_timeline.clear()
            self._latest_forecast = None
            self._active_forecast_factors.clear()
            self._evaluator.reset_session()
            self._telemetry_rate_stamps.clear()
            self._last_forecast_refresh_mono = 0.0
            self._last_telemetry_wall = None
            if self._incident:
                self._close_incident_locked("reset")
            self._append_audit_locked(actor, "reset", "system", "ok", "Simulation lab state reset (audit history preserved)")
            self._emit_locked("sim_snapshot", {"state": self.get_state_locked()})

        for target in push_targets:
            self._push_endpoint(target, "/control/restore")
        return {"ok": True}

    def verify_device(self, dev_id: str, actor: str = "analyst") -> dict[str, Any]:
        with self._lock:
            d = self._devices.get(dev_id)
            if not d:
                raise HTTPException(status_code=404, detail=f"Unknown device: {dev_id}")
            engine_state = str(d["status"])
            url = d.get("url")
            is_virtual = bool(d.get("virtual", False))

        checked_at = time.time()
        endpoint_mode: Optional[str] = None
        blocked_attempts = 0
        verified = False
        detail_msg = ""

        if is_virtual or not url:
            detail_msg = f"No remote URL for {dev_id} (virtual asset); engine_state={engine_state}"
        else:
            try:
                resp = _direct_http("GET", f"{url.rstrip('/')}/status", timeout=2.0)
                if resp.status_code == 200:
                    body = resp.json()
                    endpoint_mode = str(body.get("mode"))
                    blocked_attempts = int(body.get("blocked", 0) or 0)
                    verified = endpoint_mode == engine_state
                    detail_msg = f"engine={engine_state}, endpoint={endpoint_mode}, blocked={blocked_attempts}"
                else:
                    detail_msg = f"Endpoint /status returned HTTP {resp.status_code}"
            except Exception as exc:
                detail_msg = f"Endpoint /status unreachable ({exc.__class__.__name__})"

        with self._lock:
            d = self._devices.get(dev_id)
            if d and blocked_attempts > 0:
                d["blocked_attempts"] = blocked_attempts
            self._append_audit_locked(actor, "verify", dev_id, "verified" if verified else "mismatch", detail_msg)
            if self._incident and self._incident.get("lifecycle") != "closed":
                if verified and self._incident.get("verified_ts") is None:
                    self._incident["verified_ts"] = checked_at
                self._incident["last_verification"] = {
                    "device_id": dev_id,
                    "verified": verified,
                    "engine_state": engine_state,
                    "endpoint_mode": endpoint_mode,
                    "blocked_attempts": blocked_attempts,
                    "checked_at": checked_at,
                }
                self._persist_incident(self._incident)

            result = {
                "verified": verified,
                "engine_state": engine_state,
                "endpoint_mode": endpoint_mode,
                "blocked_attempts": blocked_attempts,
                "checked_at": checked_at,
                "detail": detail_msg,
            }
            self._emit_locked("sim_verification", {"device_id": dev_id, **result})
            return result

    # ── Ingestion & Independent Detection ────────────────────────────────────

    def _probe_endpoint_reachability(self, dev_id: str, url: str) -> None:
        """Probe GET {url}/status outside self._lock (2 s timeout) and record reach-back state."""
        t0 = time.monotonic()
        reachable = False
        reason: Optional[str] = None
        try:
            resp = _direct_http("GET", f"{url.rstrip('/')}/status", timeout=2.0)
            if resp.status_code == 200:
                try:
                    body = resp.json()
                    if isinstance(body, dict) and body.get("sim_demo_victim") is True:
                        reachable = True
                    else:
                        reason = _classify_reachback_failure(detail="missing sim_demo_victim handshake")
                except Exception:
                    reason = _classify_reachback_failure(detail="invalid JSON on /status")
            else:
                reason = _classify_reachback_failure(status_code=resp.status_code)
        except Exception as exc:
            reason = _classify_reachback_failure(exc=exc)

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 1)
        now_wall = time.time()
        now_mono = time.monotonic()
        warning_msg: Optional[str] = None
        if not reachable:
            warning_msg = (
                f"{dev_id} registered but the engine cannot reach {url} ({reason}). "
                f"Check firewall or advertised IP."
            )

        with self._lock:
            self._reachback_in_flight.discard(dev_id)
            dev = self._devices.get(dev_id)
            if not dev:
                return
            prev_reach = dev.get("reachable_from_engine")
            prev_err = dev.get("reach_error")
            dev["reachable_from_engine"] = reachable
            dev["reach_error"] = None if reachable else reason
            dev["reach_warning"] = warning_msg
            dev["reach_rtt_ms"] = rtt_ms
            dev["reach_checked_at"] = now_wall
            dev["reach_checked_mono"] = now_mono

            changed = (prev_reach != reachable) or (not reachable and prev_err != reason)
            if changed:
                if reachable:
                    self._append_audit_locked(
                        "reachability",
                        "reach_ok",
                        dev_id,
                        "reachable",
                        f"Engine verified reach-back to {dev_id} at {url} ({rtt_ms} ms)",
                    )
                else:
                    self._append_audit_locked(
                        "reachability",
                        "reach_fail",
                        dev_id,
                        reason or "unreachable",
                        warning_msg or f"Cannot reach {url}",
                    )
                self._emit_locked(
                    "sim_node_state",
                    {
                        "device_id": dev_id,
                        "state": dev["status"],
                        "online": self._is_online_locked(dev, now_wall),
                        "reachable_from_engine": reachable,
                        "reach_error": dev.get("reach_error"),
                        "reach_warning": warning_msg,
                    },
                )

    def _trigger_reachback(self, dev_id: str, url: Optional[str]) -> None:
        if not url or self._stop_event.is_set():
            return
        with self._lock:
            if dev_id in self._reachback_in_flight:
                return
            self._reachback_in_flight.add(dev_id)
            if dev_id in self._devices:
                self._devices[dev_id]["reach_checked_mono"] = time.monotonic()

        def _runner() -> None:
            try:
                self._probe_endpoint_reachability(dev_id, url)
            except Exception:
                with self._lock:
                    self._reachback_in_flight.discard(dev_id)

        threading.Thread(target=_runner, name=f"sim-reach-{dev_id}", daemon=True).start()

    def register(self, req: RegisterIn) -> dict[str, str]:
        try:
            cleaned_url = validate_endpoint_url(req.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        now_wall = time.time()
        should_probe = False
        with self._lock:
            crit, vuln = ROLE_DEFAULTS.get(req.role, (0.40, 0.45))
            d = self._devices.get(req.id)
            is_new = d is None
            was_offline = False
            prev_url = None if is_new else d.get("url")
            if is_new:
                d = {
                    "id": req.id,
                    "name": req.name or req.id,
                    "role": req.role,
                    "criticality": crit,
                    "vulnerability": vuln,
                    "open_ports": [],
                    "os": f"Monitored Endpoint ({req.role})",
                    "virtual": False,
                    "status": "normal",
                    "blocked_attempts": 0,
                    "reachable_from_engine": None if cleaned_url else False,
                    "reach_error": None if cleaned_url else "No endpoint callback URL provided",
                    "reach_warning": None if cleaned_url else f"{req.id} registered without a callback URL.",
                    "reach_rtt_ms": None,
                    "reach_checked_at": None,
                    "reach_checked_mono": 0.0,
                }
                self._devices[req.id] = d
                should_probe = bool(cleaned_url)
            else:
                was_offline = not bool(d.get("online", True))
                if req.name:
                    d["name"] = req.name
                if req.role:
                    d["role"] = req.role
                    d["criticality"], d["vulnerability"] = ROLE_DEFAULTS.get(req.role, (crit, vuln))
                if cleaned_url != prev_url or was_offline:
                    d["reach_checked_mono"] = 0.0
                    should_probe = bool(cleaned_url)

            d["url"] = cleaned_url
            d["ip"] = req.ip or d.get("ip") or "127.0.0.1"
            d["last_seen"] = now_wall
            d["online"] = True
            if cleaned_url is None:
                d["reachable_from_engine"] = False
                d["reach_error"] = "No endpoint callback URL provided"
                d["reach_warning"] = f"{req.id} registered without a callback URL."

            if is_new:
                self._append_audit_locked("endpoint", "register", req.id, "online", f"Monitored Endpoint joined: {req.id} ({req.role}) at {d['ip']}")
                self._emit_locked("sim_node_state", {"device_id": req.id, "state": d["status"], "online": True, "joined": True})
                self._emit_locked("roster_update", {"roster": self._build_roster_locked(now_wall)})
            elif was_offline:
                self._append_audit_locked("endpoint", "reconnect", req.id, "online", f"Monitored Endpoint reconnected: {req.id}")
                self._emit_locked("sim_node_state", {"device_id": req.id, "state": d["status"], "online": True})
                self._emit_locked("roster_update", {"roster": self._build_roster_locked(now_wall)})

            state_out = str(d["status"])

        if should_probe and cleaned_url:
            self._trigger_reachback(req.id, cleaned_url)
        return {"state": state_out}

    def ingest(self, req: IngestIn) -> dict[str, int]:
        now_wall = time.time()
        now_mono = time.monotonic()
        with self._lock:
            self._last_telemetry_wall = now_wall
            touched: set[tuple[str, str]] = set()
            for ev in req.events:
                rec: dict[str, Any] = {
                    "ts": now_wall,
                    "src_ip": ev.src_ip,
                    "dst_id": ev.dst_id,
                    "dst_port": ev.dst_port,
                    "flows": ev.flows,
                    "origin": ev.origin,
                }
                if ev.proto is not None:
                    rec["proto"] = ev.proto.upper()
                if ev.bytes is not None:
                    rec["bytes"] = ev.bytes
                if ev.duration_ms is not None:
                    rec["duration_ms"] = round(float(ev.duration_ms), 3)
                if ev.tcp_flags is not None:
                    rec["tcp_flags"] = ev.tcp_flags.model_dump()
                if ev.session_id is not None:
                    rec["session_id"] = ev.session_id
                if ev.seq is not None:
                    rec["seq"] = ev.seq
                self._telemetry_recent.append(rec)
                if len(self._telemetry_recent) > 100:
                    self._telemetry_recent = self._telemetry_recent[-100:]
                self._telemetry_batch.append(rec)
                if len(self._telemetry_batch) > 50:
                    self._telemetry_batch = self._telemetry_batch[-50:]
                self._telemetry_rate_stamps.append(now_mono)

                if ev.dst_id not in self._devices:
                    self._append_audit_locked(
                        "ingest",
                        "unknown_dst",
                        ev.dst_id,
                        "ignored",
                        f"Accepted synthetic record for unknown destination '{ev.dst_id}' (ignored by detector)",
                        persist=False,
                    )
                    continue

                key = (ev.src_ip, ev.dst_id)
                dq = self._events_window[key]
                if not dq or (now_mono - dq[-1][1]) > float(self.config["window_s"]):
                    self._first_seen[key] = (now_wall, now_mono)
                dq.append((now_wall, now_mono, ev.dst_port, ev.flows))
                self._source_events[ev.src_ip].append(rec)
                touched.add(key)

                if self._incident and self._incident.get("victim") == ev.dst_id:
                    self._incident["last_activity_mono"] = now_mono

            prev_fc_ts = self._latest_forecast.get("ts") if self._latest_forecast else None
            for key in touched:
                self._evaluate_window_locked(key, now_wall, now_mono)

            cur_fc_ts = self._latest_forecast.get("ts") if self._latest_forecast else None
            if (
                touched
                and self._incident
                and self._incident.get("lifecycle") != "closed"
                and cur_fc_ts == prev_fc_ts
                and (now_mono - self._last_forecast_refresh_mono) >= 0.35
            ):
                self._refresh_forecast_on_topology_change_locked()
                self._last_forecast_refresh_mono = now_mono

            return {"accepted": len(req.events)}

    def _evaluate_window_locked(self, key: tuple[str, str], now_wall: float, now_mono: float) -> None:
        src, dst = key
        dq = self._events_window[key]
        win_s = float(self.config["window_s"])
        while dq and (now_mono - dq[0][1]) > win_s:
            dq.popleft()
        if not dq:
            return
        if dst not in self._devices or not self._is_online_locked(self._devices[dst], now_wall):
            return

        ports = {p for _, _, p, _ in dq}
        flows = sum(f for _, _, _, f in dq)

        # Compute ML anomaly score & XGBoost window classifier probabilities purely from observable records
        ml_info: dict[str, Any] = {
            "iforest_anomaly": 0.0,
            "xgb_predicted_class": "benign",
            "xgb_attack_probability": 0.0,
            "xgb_class_probs": {"benign": 1.0, "PORT_SCAN_PATTERN": 0.0, "HIGH_RATE_BURST": 0.0, "LATERAL_PROBE": 0.0},
            "scorer_mode": "unavailable",
        }
        src_evs_list = list(self._source_events.get(src, ()))
        win_evs = [r for r in src_evs_list if r.get("dst_id") == dst and (now_wall - float(r.get("ts", 0.0))) <= win_s]
        if self._window_detector is not None and win_evs:
            try:
                ml_info = self._window_detector.score_window(win_evs)
            except Exception as exc:
                logger.debug("ML window score error: %s", exc)
        self._ml_window_scores[key] = ml_info

        pattern: Optional[str] = None
        if len(ports) >= int(self.config["port_scan_min_ports"]):
            pattern = "PORT_SCAN_PATTERN"
        elif flows >= int(self.config["burst_min_flows"]) and len(ports) <= int(self.config["burst_max_ports"]):
            pattern = "HIGH_RATE_BURST"

        if not pattern:
            return
        last_pat = self._last_pattern_by_key.get(key)
        if last_pat == pattern and (now_mono - self._cooldowns.get(key, -1e9)) < float(self.config["alert_cooldown_s"]):
            return

        self._cooldowns[key] = now_mono
        self._last_pattern_by_key[key] = pattern
        first_wall, first_mono = self._first_seen.get(key, (dq[0][0], dq[0][1]))
        detect_latency_s = round(max(0.0, now_mono - first_mono), 3)

        # Multi-stage correlation across 60 s window
        meta = ATTACK_METADATA[pattern]
        sig_hist = self._dst_signatures[dst]
        sig_hist[:] = [(t, p, tac) for (t, p, tac) in sig_hist if (now_mono - t) <= float(self.config["multi_stage_window_s"])]
        sig_hist.append((now_mono, pattern, meta["tactic_id"]))
        distinct_sigs = []
        for _, p_name, tac_id in sorted(sig_hist, key=lambda x: (x[2], x[0])):
            if p_name not in distinct_sigs:
                distinct_sigs.append(p_name)

        effective_pattern = "MULTI_STAGE_SEQUENCE" if len(distinct_sigs) >= 2 else pattern
        eff_meta = ATTACK_METADATA[effective_pattern]

        intensity = (
            min(1.0, 0.55 + 0.45 * min(len(ports) / 30.0, 1.0))
            if pattern == "PORT_SCAN_PATTERN"
            else min(1.0, 0.55 + flows / 200.0)
        )

        # Update attacked destination & propagate decaying boost to 1-hop neighbors
        if self._devices[dst]["status"] != "isolated":
            self._devices[dst]["status"] = "under_attack"
        self._node_anomaly_boost[dst] = round(intensity, 4)
        self._node_recency[dst] = 1.0
        self._boost_updated_mono[dst] = now_mono

        for nbr_id, prox in self._one_hop_neighbors_locked(dst):
            nbr_crit = float(self._devices[nbr_id].get("criticality", 0.5))
            bump = round(min(1.0, prox * nbr_crit * 0.65 * intensity), 4)
            if bump > self._node_anomaly_boost.get(nbr_id, 0.0):
                self._node_anomaly_boost[nbr_id] = bump
                self._node_recency[nbr_id] = round(max(0.5, prox), 3)
                self._boost_updated_mono[nbr_id] = now_mono

        # Clear any old 'predicted' tag before picking updated forecast
        for dev in self._devices.values():
            if dev["status"] == "predicted":
                dev["status"] = "normal"

        forecast_start_mono = time.monotonic()
        rows, chosen, top_3 = self._compute_forecast_locked(dst, intensity)
        forecast_wall = time.time()
        forecast_latency_s = round(max(0.0, time.monotonic() - forecast_start_mono), 4)

        if chosen and self._devices.get(chosen["id"], {}).get("status") == "normal":
            self._devices[chosen["id"]]["status"] = "predicted"

        # Per-incident statistical & ATT&CK properties (shared features.py codepath)
        props = extract_incident_properties(
            src_evs_list or win_evs,
            known_sources=self._known_sources,
            detected_patterns=distinct_sigs,
        )
        props["iforest_anomaly"] = ml_info["iforest_anomaly"]
        props["xgb_predicted_class"] = ml_info["xgb_predicted_class"]
        props["xgb_attack_probability"] = ml_info["xgb_attack_probability"]
        props["xgb_class_probs"] = ml_info["xgb_class_probs"]
        self._latest_incident_properties = dict(props)
        self._known_sources.add(src)

        dst_meta = self._devices.get(dst, {})
        alert = {
            "ts": now_wall,
            "pattern": pattern,
            "effective_pattern": effective_pattern,
            "src_ip": src,
            "victim": dst,
            "victim_name": str(dst_meta.get("name") or dst),
            "victim_ip": str(dst_meta.get("ip") or ""),
            "victim_role": str(dst_meta.get("role") or "workstation"),
            "dst_id": dst,
            "distinct_ports": len(ports),
            "ports": sorted(ports),
            "flows": flows,
            "detect_latency_s": detect_latency_s,
            "technique_id": eff_meta["technique_id"],
            "tactic_id": eff_meta["tactic_id"],
            "mapping_status": eff_meta["mapping_status"],
            "stages": distinct_sigs,
            "iforest_anomaly": ml_info["iforest_anomaly"],
            "xgb_predicted_class": ml_info["xgb_predicted_class"],
            "xgb_attack_probability": ml_info["xgb_attack_probability"],
            "severity_score": props["severity_score"],
            "severity_level": props["severity_level"],
        }
        self._alerts.append(alert)
        if len(self._alerts) > 100:
            self._alerts = self._alerts[-100:]

        # Update or initialize per-source Campaign Tracker object (supports concurrent campaigns)
        existing_camp = self._campaigns.get(src)
        if existing_camp is None or existing_camp.get("status") == "closed":
            camp: dict[str, Any] = {
                "campaign_id": f"camp-{int(now_wall * 1000)}-{src.replace('.', '-')}",
                "src_ip": src,
                "status": "active",
                "created_ts": now_wall,
                "updated_ts": now_wall,
                "compromised_set": [dst],
                "current_focus_node": dst,
                "per_node_stage_history": {},
                "timeline": [],
                "attacker_profile": dict(props),
                "provenance": "lab_generated",
            }
        else:
            camp = existing_camp
            camp["status"] = "active"
            camp["updated_ts"] = now_wall
            if dst not in camp["compromised_set"]:
                camp["compromised_set"].append(dst)
            camp["current_focus_node"] = dst
            camp["attacker_profile"] = dict(props)

        node_hist = camp["per_node_stage_history"].setdefault(dst, [])
        node_hist.append({
            "ts": now_wall,
            "stage": props["stage"],
            "pattern": pattern,
            "effective_pattern": effective_pattern,
            "technique_id": eff_meta["technique_id"],
            "tactic_id": eff_meta["tactic_id"],
            "distinct_ports": len(ports),
            "flows": flows,
        })
        if len(node_hist) > 25:
            camp["per_node_stage_history"][dst] = node_hist[-25:]
        camp["timeline"].append({
            "ts": now_wall,
            "event": effective_pattern,
            "node_id": dst,
            "detail": f"{effective_pattern} on {dst} ({len(ports)} ports, {flows} flows)",
        })
        if len(camp["timeline"]) > 100:
            camp["timeline"] = camp["timeline"][-100:]
        self._campaigns[src] = camp
        if len(self._campaigns) > 20:
            oldest_key = min(self._campaigns, key=lambda k: float(self._campaigns[k].get("updated_ts", 0.0)))
            if oldest_key != src:
                self._campaigns.pop(oldest_key, None)
        self._persist_campaign(camp)

        inc_id = f"inc-{int(now_wall * 1000)}"
        incident = {
            "id": inc_id,
            **alert,
            "campaign_id": camp["campaign_id"],
            "properties": props,
            "lifecycle": "forecast_ready" if chosen else "open",
            "first_event_ts": first_wall,
            "alert_ts": now_wall,
            "forecast_ts": forecast_wall if chosen else None,
            "containment_ts": None,
            "verified_ts": None,
            "closed_ts": None,
            "detection_latency_s": detect_latency_s,
            "forecast_latency_s": forecast_latency_s,
            "time_to_contain_s": None,
            "last_activity_mono": now_mono,
            "intensity": round(intensity, 3),
            "ranking": rows,
            "predicted": chosen,
            "top_3": top_3,
            "mode": self.config["mode"],
            "risk_path": self._active_risk_path_locked(),
            "predicted_isolated": False,
        }
        self._incident = incident
        self._persist_incident(incident)

        self._append_audit_locked(
            "detector",
            "detect",
            dst,
            effective_pattern,
            f"{effective_pattern} ({eff_meta['technique_id']}/{eff_meta['tactic_id']}) from {src} -> {dst}: "
            f"{len(ports)} ports / {flows} flows in {win_s:.0f}s (latency {detect_latency_s:.3f}s)",
        )
        self._emit_locked("sim_node_state", {"device_id": dst, "state": self._devices[dst]["status"], "online": True})
        self._emit_locked("sim_alert", {"incident": self._public_incident_locked(incident), "alert": alert})
        self._emit_locked("incident_properties", {"incident_id": inc_id, "src_ip": src, "dst_id": dst, "properties": props})
        self._emit_locked("campaign_update", {"campaign": dict(camp)})

        if chosen:
            self._last_forecast_refresh_mono = now_mono
            self._append_audit_locked(
                "forecast",
                "predict",
                chosen["id"],
                f"risk={chosen['risk']:.3f}",
                f"Next-node forecast: {chosen['id']} (risk={chosen['risk'] * 100:.1f}%, method={self.config['mode']})",
            )
            self._emit_locked("sim_node_state", {"device_id": chosen["id"], "state": self._devices[chosen["id"]]["status"], "online": True})
            self._emit_locked("sim_forecast", {
                "incident_id": inc_id,
                "mode": self.config["mode"],
                "predicted": chosen,
                "top_3": top_3,
                "ranking": rows[:5],
                "risk_path": self._active_risk_path_locked(),
            })
            if self._latest_forecast:
                self._latest_forecast["incident_id"] = inc_id
                self._latest_forecast["campaign_id"] = camp["campaign_id"]
                self._emit_locked("forecast_update", {
                    "incident_id": inc_id,
                    "attacked_id": dst,
                    "forecast": dict(self._latest_forecast),
                })

            if self.config.get("auto_isolate"):
                self.isolate_device(chosen["id"], actor="auto_contain")

    # ── Background Maintenance (Telemetry Batch <= 2/s, Stale Check, Quiet Close) ─

    def _maintenance_tick(self) -> None:
        now_wall = time.time()
        now_mono = time.monotonic()
        due_reachbacks: list[tuple[str, str]] = []
        with self._lock:
            # 1. Flush batched sim_telemetry at <= 2 broadcasts/sec (0.5 s interval)
            if self._telemetry_batch and (now_mono - self._last_telemetry_flush_mono) >= 0.5:
                batch = list(self._telemetry_batch)
                self._telemetry_batch.clear()
                self._last_telemetry_flush_mono = now_mono
                cutoff = now_mono - 5.0
                recent_count = sum(1 for t in self._telemetry_rate_stamps if t >= cutoff)
                self._emit_locked("sim_telemetry", {
                    "records": batch[-20:],
                    "generator_rate_rps": round(recent_count / 5.0, 2),
                })

            # 2. Check stale physical endpoints (offline after 10 s without heartbeat)
            forecast_needs_refresh = False
            predicted_id = (self._incident or {}).get("predicted", {}).get("id") if self._incident else None
            reach_interval = float(self.config.get("reachback_interval_s", 10.0))
            for dev in self._devices.values():
                if dev.get("virtual"):
                    continue
                is_on = self._is_online_locked(dev, now_wall)
                if dev.get("online", True) and not is_on:
                    dev["online"] = False
                    if dev["status"] == "predicted":
                        dev["status"] = "normal"
                    self._append_audit_locked("heartbeat", "offline", dev["id"], "offline", f"Endpoint {dev['id']} heartbeat timed out (> {self.config['stale_after_s']}s)")
                    self._emit_locked("sim_node_state", {"device_id": dev["id"], "state": dev["status"], "online": False})
                    self._emit_locked("roster_update", {"roster": self._build_roster_locked(now_wall)})
                    if predicted_id == dev["id"]:
                        forecast_needs_refresh = True
                elif is_on and dev.get("url") and dev["id"] not in self._reachback_in_flight:
                    last_rc = float(dev.get("reach_checked_mono", 0.0))
                    if (now_mono - last_rc) >= reach_interval:
                        due_reachbacks.append((dev["id"], str(dev["url"])))

            if forecast_needs_refresh:
                self._refresh_forecast_on_topology_change_locked()

            # 3. Auto-close contained incident after 60 s of quiet
            if self._incident and self._incident.get("lifecycle") == "contained":
                last_act = float(self._incident.get("last_activity_mono", now_mono))
                if (now_mono - last_act) >= float(self.config["quiet_close_s"]):
                    self._close_incident_locked("quiet_timeout")

        for dev_id, url in due_reachbacks:
            self._trigger_reachback(dev_id, url)

    def _bg_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._maintenance_tick()
            except Exception as exc:
                logger.debug("SimBridge background tick error: %s", exc)
            if self._stop_event.wait(0.25):
                break

    def start_background_workers(self) -> None:
        if self._bg_thread and self._bg_thread.is_alive():
            return
        self._stop_event.clear()
        self._bg_thread = threading.Thread(target=self._bg_loop, name="sim-bridge-bg", daemon=True)
        self._bg_thread.start()

    def stop_background_workers(self) -> None:
        self._stop_event.set()
        if self._bg_thread and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=2.0)

    # ── State & Read Helpers ─────────────────────────────────────────────────

    def _public_incident_locked(self, inc: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
        if not inc:
            return None
        out = {k: v for k, v in inc.items() if k != "last_activity_mono"}
        out.setdefault("provenance", "lab_generated")
        return out

    def _build_edges_locked(self) -> list[dict[str, Any]]:
        edges: list[dict[str, Any]] = [dict(e) for e in self._static_edges]
        seen = {frozenset([e["source"], e["target"]]) for e in edges}
        for d in self._devices.values():
            if d.get("virtual"):
                continue
            attachments = self._role_attachments.get(d.get("role", "workstation"), [{"target": "ROUTER-01", "weight": 0.72}])
            for att in attachments:
                tgt = att.get("target")
                if tgt in self._devices and frozenset([d["id"], tgt]) not in seen:
                    seen.add(frozenset([d["id"], tgt]))
                    edges.append({
                        "source": d["id"],
                        "target": tgt,
                        "weight": float(att.get("weight", 0.65)),
                        "connection_type": "wifi" if d.get("role") in ("mobile", "iot", "workstation") else "ethernet",
                    })
        return edges

    def compute_metrics_locked(self) -> dict[str, Any]:
        all_incs = list(self._history)
        if self._incident:
            all_incs.append(self._incident)
        det_vals = [float(i["detection_latency_s"]) for i in all_incs if i.get("detection_latency_s") is not None]
        fc_vals = [float(i["forecast_latency_s"]) for i in all_incs if i.get("forecast_latency_s") is not None]
        con_vals = [float(i["time_to_contain_s"]) for i in all_incs if i.get("time_to_contain_s") is not None]

        def _agg(vals: list[float]) -> dict[str, Optional[float]]:
            if not vals:
                return {"min": None, "median": None, "max": None}
            return {
                "min": round(min(vals), 3),
                "median": round(statistics.median(vals), 3),
                "max": round(max(vals), 3),
            }

        return {
            "count": len(all_incs),
            "detection_latency_s": _agg(det_vals),
            "forecast_latency_s": _agg(fc_vals),
            "time_to_contain_s": _agg(con_vals),
        }

    def get_state_locked(self) -> dict[str, Any]:
        now_wall = time.time()
        now_mono = time.monotonic()
        cutoff = now_mono - 5.0
        gen_rate = round(sum(1 for t in self._telemetry_rate_stamps if t >= cutoff) / 5.0, 2)

        devs_out: list[dict[str, Any]] = []
        inc_victim = (self._incident or {}).get("victim")
        rank_map = {r["id"]: r for r in (self._incident or {}).get("ranking", [])}

        for d in self._devices.values():
            online = self._is_online_locked(d, now_wall)
            d["online"] = online
            boost = self._decayed_boost_locked(d["id"], now_mono)
            if d["id"] in rank_map:
                dyn_risk = rank_map[d["id"]]["risk"]
                atk_prob = rank_map[d["id"]]["likelihood"]
                risk_lvl = rank_map[d["id"]]["risk_level"]
            else:
                base_prob = 0.92 if d["id"] == inc_victim else min(0.95, round(boost * 0.8 + float(d.get("vulnerability", 0.3)) * 0.25, 4))
                dyn = calculate_device_dynamic_risk(
                    device_id=d["id"],
                    attack_probability=base_prob,
                    anomaly_score=max(boost, 0.05),
                    device_meta=d,
                    exposure_override=self._compute_exposure_locked(d["id"]),
                    recency_score=self._node_recency.get(d["id"], 0.5),
                )
                dyn_risk = dyn["dynamic_risk_score"]
                atk_prob = base_prob
                risk_lvl = dyn["risk_level"]

            item = {k: v for k, v in d.items() if k not in ("url", "reach_checked_mono")}
            item["online"] = online
            item["state"] = d["status"]
            item["anomaly_boost"] = boost
            item["attack_probability"] = atk_prob
            item["dynamic_risk_score"] = dyn_risk
            item["risk_level"] = risk_lvl
            devs_out.append(item)

        source_node = None
        if self._incident and self._incident.get("lifecycle") != "closed":
            source_node = {
                "id": f"SYNTH-SRC-{self._incident['src_ip']}",
                "label": f"Synthetic source\n({self._incident['src_ip']})",
                "ip": self._incident["src_ip"],
                "target": self._incident["victim"],
                "virtual": True,
                "temporary": True,
            }

        reach_warnings = [
            str(d["reach_warning"])
            for d in devs_out
            if not d.get("virtual") and d.get("online") and d.get("reach_warning")
        ]

        return {
            "now": now_wall,
            "seq": self._seq,
            "config": dict(self.config),
            "devices": devs_out,
            "edges": self._build_edges_locked(),
            "incident": self._public_incident_locked(self._incident),
            "alerts": list(self._alerts[-20:]),
            "audit": list(self._audit[-120:]),
            "metrics": self.compute_metrics_locked(),
            "history": [self._public_incident_locked(h) for h in self._history[-20:]],
            "telemetry": list(self._telemetry_recent[-20:]),
            "risk_path": self._active_risk_path_locked(),
            "source_node": source_node,
            "generator_rate_rps": gen_rate,
            "last_telemetry_ts": self._last_telemetry_wall,
            "engine_lan_ip": self._lan_ip,
            "engine_lan_ips": list(self._lan_ips),
            "engine_port": self._engine_port,
            "reachability_warnings": reach_warnings,
            "provenance": "lab_generated",
            "source_label": "Source: synthetic lab telemetry",
            "campaigns": [dict(c) for c in self._campaigns.values()],
            "incident_properties": dict(self._latest_incident_properties) if self._latest_incident_properties else None,
            "ml_detector": {
                "loaded": self._window_detector is not None,
                "scorer_mode": "xgboost+iforest" if (self._window_detector and self._window_detector.xgb_clf is not None) else "portable_surrogate",
                "latest_scores": {f"{k[0]}->{k[1]}": v for k, v in list(self._ml_window_scores.items())[-10:]},
            },
            "roster": self._build_roster_locked(now_wall),
            "latest_forecast": dict(self._latest_forecast) if self._latest_forecast else None,
            "forecast_timeline": list(self._forecast_timeline[-30:]),
            "eval_summary": self._evaluator.get_summary(),
        }

    def _build_roster_locked(self, now_wall: Optional[float] = None) -> list[dict[str, Any]]:
        ref = now_wall if now_wall is not None else time.time()
        roster: list[dict[str, Any]] = []
        for d in self._devices.values():
            if d.get("virtual") or not d.get("url"):
                continue
            if not self._is_online_locked(d, ref):
                continue
            roster.append({
                "id": d["id"],
                "name": d["name"],
                "role": d["role"],
                "url": d["url"],
                "ip": d.get("ip") or "127.0.0.1",
                "last_seen": d.get("last_seen"),
                "online": True,
                "reachable_from_engine": d.get("reachable_from_engine"),
                "reach_error": d.get("reach_error"),
                "reach_warning": d.get("reach_warning"),
                "reach_rtt_ms": d.get("reach_rtt_ms"),
                "reach_checked_at": d.get("reach_checked_at"),
            })
        roster.sort(key=lambda r: str(r["id"]))
        return roster

    def get_lab_roster(self) -> list[dict[str, Any]]:
        """
        Return online registered Monitored Endpoints for generator discovery.
        Deliberately excludes criticality, vulnerability, and risk scores (No-Leakage rule).
        """
        now_wall = time.time()
        with self._lock:
            return self._build_roster_locked(now_wall)

    def record_eval_hop(self, req: EvalHopIn) -> dict[str, Any]:
        """Stamp incoming hop start with server clock and evaluate against past forecasts."""
        with self._lock:
            res = self._evaluator.record_hop(
                req.campaign_id,
                req.from_id,
                req.to_id,
                list(self._forecast_timeline),
            )
            summary = self._evaluator.get_summary()
            if not self._evaluator.disabled:
                self._append_audit_locked(
                    "eval_ledger",
                    "eval_hop",
                    req.to_id,
                    f"rank={res.get('rank')}",
                    f"Hop {req.from_id} -> {req.to_id} ({req.campaign_id}): hit@1={res.get('hit_at_1')} hit@3={res.get('hit_at_3')}",
                )
            self._emit_locked("forecast_evaluated", {"entry": res, "summary": summary})
            return res

    def get_eval_summary(self) -> dict[str, Any]:
        with self._lock:
            return self._evaluator.get_summary()

    def get_ping_info(self) -> dict[str, Any]:
        """Return lightweight /sim/ping preflight response."""
        return {
            "ok": True,
            "service": "cybershield-engine",
            "version": "1.0.0",
            "server_time": time.time(),
            "port": self._engine_port,
            "lan_ip": self._lan_ip,
            "lan_ips": list(self._lan_ips),
        }

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return self.get_state_locked()

    def set_config(self, req: ConfigIn) -> dict[str, Any]:
        with self._lock:
            if req.mode is not None:
                if req.mode not in VALID_MODES:
                    raise HTTPException(status_code=400, detail=f"Invalid forecast mode '{req.mode}'. Valid: {sorted(VALID_MODES)}")
                self.config["mode"] = req.mode
            if req.auto_isolate is not None:
                self.config["auto_isolate"] = bool(req.auto_isolate)
            self._append_audit_locked("analyst", "config", "engine", "ok", f"mode={self.config['mode']} auto_isolate={self.config['auto_isolate']}")
            if self._incident and self._incident.get("lifecycle") != "closed":
                self._refresh_forecast_on_topology_change_locked()
            return dict(self.config)

    # ── Existing /api/* Compatibility Views (source="sim" & lab devices) ──────

    def get_lab_network_topology(self) -> dict[str, Any]:
        with self._lock:
            st = self.get_state_locked()
            nodes = []
            for d in st["devices"]:
                ep_title = d["name"] or d["id"]
                nodes.append({
                    "id": d["id"],
                    "name": d["name"],
                    "ip_address": d.get("ip", ""),
                    "type": d["role"] if d["role"] != "web_server" else "server",
                    "department": "Virtual Lab Asset (synthetic)" if d["virtual"] else f"Monitored Endpoint ({d['ip']})",
                    "vlan": "VLAN-SIM-LAB",
                    "os": d.get("os", "Simulated"),
                    "criticality": d["criticality"],
                    "vulnerability": d["vulnerability"],
                    "open_ports": d.get("open_ports", []),
                    "description": f"{'Virtual (synthetic) node' if d['virtual'] else 'Monitored Endpoint'} — Source: synthetic lab telemetry",
                    "label": f"{d['name']}\n[virtual]" if d["virtual"] else f"{ep_title}\n({d['ip']})",
                    "risk_score": d["dynamic_risk_score"],
                    "risk_level": d["risk_level"],
                    "attack_probability": d["attack_probability"],
                    "virtual": d["virtual"],
                    "sim_state": d["status"],
                    "online": d["online"],
                })
            return {
                "nodes": nodes,
                "edges": st["edges"],
                "total_nodes": len(nodes),
                "total_edges": len(st["edges"]),
            }

    def get_lab_risk_scores(self) -> dict[str, Any]:
        with self._lock:
            st = self.get_state_locked()
            ordered = sorted(st["devices"], key=lambda d: d["dynamic_risk_score"], reverse=True)
            entries = []
            for rank, d in enumerate(ordered, 1):
                entries.append({
                    "device_id": d["id"],
                    "window_id": None,
                    "attack_probability": d["attack_probability"],
                    "anomaly_score": d["anomaly_boost"],
                    "vulnerability_score": d["vulnerability"],
                    "topology_exposure": self._compute_exposure_locked(d["id"]),
                    "asset_criticality": d["criticality"],
                    "recency_score": self._node_recency.get(d["id"], 0.5),
                    "dynamic_risk_score": d["dynamic_risk_score"],
                    "risk_rank": rank,
                    "risk_level": d["risk_level"],
                })
            return {
                "window_id": None,
                "entries": entries,
                "total_devices": len(entries),
            }

    def get_lab_predictions(self, top_k: int = 5, model: str = "markov") -> dict[str, Any]:
        with self._lock:
            st = self.get_state_locked()
            inc = st.get("incident")
            preds: list[dict[str, Any]] = []
            if inc and inc.get("ranking"):
                for rank, r in enumerate(inc["ranking"][:top_k], 1):
                    preds.append({
                        "device_id": r["id"],
                        "attack_probability": r["markov_prob"] if self.config["mode"] == "markov" else r["risk"],
                        "rank": rank,
                        "risk_score": r["risk"],
                        "risk_level": r["risk_level"],
                        "device_type": r["role"],
                        "department": "virtual (synthetic)" if r.get("virtual") else "Monitored Endpoint",
                        "criticality": r["criticality"],
                    })
            else:
                online_devs = [d for d in st["devices"] if d.get("online", True)]
                ordered = sorted(online_devs, key=lambda d: d["dynamic_risk_score"], reverse=True)[:top_k]
                for rank, d in enumerate(ordered, 1):
                    preds.append({
                        "device_id": d["id"],
                        "attack_probability": d["attack_probability"],
                        "rank": rank,
                        "risk_score": d["dynamic_risk_score"],
                        "risk_level": d["risk_level"],
                        "device_type": d["role"],
                        "department": "virtual (synthetic)" if d.get("virtual") else "Monitored Endpoint",
                        "criticality": d["criticality"],
                    })
            return {
                "window_id": None,
                "model": self.config["mode"] if model == "xgboost" else model,
                "top_k": top_k,
                "predictions": preds,
            }

    def has_device(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self._devices

    def get_node_anomaly_boost(self, device_id: str) -> float:
        with self._lock:
            return self._decayed_boost_locked(device_id, time.monotonic())

    def get_lab_explanation(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            dev = self._devices.get(device_id)
            if not dev:
                return {"device_id": device_id, "explanations": [], "global_importance": []}

            if self._trained_risk_scorer is not None:
                store = get_data_store()
                if device_id in store.device_map:
                    expl = get_live_device_explanation(device_id)
                    expl["explanation_type"] = "shap"
                    return expl

            active_cached = self._active_forecast_factors.get(device_id)
            if active_cached is not None:
                top_features = [
                    {
                        "name": f["name"],
                        "value": float(f.get("value", 0.0)),
                        "shap_value": float(f.get("shap_value", f.get("value", 0.0))),
                        "direction": f.get("direction", "increases_risk"),
                        "contribution_pct": float(f.get("contribution_pct", 0.0)),
                        "importance": float(f.get("importance", abs(float(f.get("value", 0.0))))),
                    }
                    for f in active_cached["factors"]
                ]
                expl_type = str(active_cached["explanation_type"])
                atk_prob = float(active_cached["attack_probability"])
            else:
                inc = self._incident
                attacked_id = inc["victim"] if inc else device_id
                intensity = float(inc.get("intensity", 0.5)) if inc else 0.3
                scored = self.compute_risk(dev, attacked_id, intensity)
                expl_type = str(scored["explanation_type"])
                atk_prob = float(scored["likelihood"])
                top_features = [
                    {
                        "name": f["name"],
                        "value": f["value"],
                        "shap_value": f["value"],
                        "direction": f["direction"],
                        "contribution_pct": f["contribution_pct"],
                        "importance": abs(f["value"]),
                    }
                    for f in scored["factors"]
                ]

            sorted_imp = sorted(
                top_features,
                key=lambda item: abs(float(item.get("shap_value", item.get("value", 0.0)))),
                reverse=True,
            )
            global_importance = [
                {
                    "rank": r_idx,
                    "feature": item["name"],
                    "mean_abs_shap": round(abs(float(item.get("shap_value", item.get("value", 0.0)))), 4),
                    "importance": round(abs(float(item.get("shap_value", item.get("value", 0.0)))), 4),
                }
                for r_idx, item in enumerate(sorted_imp, start=1)
            ]
            return {
                "device_id": device_id,
                "explanation_type": expl_type,
                "explanations": [
                    {
                        "device_id": device_id,
                        "window_id": None,
                        "attack_probability": atk_prob,
                        "base_value": 0.05,
                        "top_features": top_features,
                    }
                ],
                "global_importance": global_importance,
            }

    def get_lab_attack_path(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            inc = self._incident
            path: list[dict[str, Any]] = []
            if inc:
                src_node = f"SYNTH-SRC-{inc['src_ip']}"
                victim = inc["victim"]
                predicted = (inc.get("predicted") or {}).get("id")
                path.append({
                    "device_id": src_node,
                    "device_type": "synthetic_source",
                    "attack_probability": 1.0,
                    "risk_score": 1.0,
                    "step": 0,
                    "path_kind": "observed",
                })
                v_dev = self._devices.get(victim, {})
                path.append({
                    "device_id": victim,
                    "device_type": v_dev.get("role", "workstation"),
                    "attack_probability": float(inc.get("intensity", 0.8)),
                    "risk_score": 0.9,
                    "step": 1,
                    "path_kind": "observed",
                })
                if predicted and predicted != victim:
                    p_obj = inc.get("predicted") or {}
                    path.append({
                        "device_id": predicted,
                        "device_type": p_obj.get("role", "server"),
                        "attack_probability": float(p_obj.get("markov_prob") or p_obj.get("likelihood") or 0.5),
                        "risk_score": float(p_obj.get("risk", 0.5)),
                        "step": 2,
                        "path_kind": "forecast",
                    })
                desc = f"Observed synthetic telemetry ({inc['src_ip']} -> {victim}) and {self.config['mode']} next-node forecast."
            else:
                dev = self._devices.get(device_id, {})
                path.append({
                    "device_id": device_id,
                    "device_type": dev.get("role", "workstation"),
                    "attack_probability": 0.1,
                    "risk_score": 0.2,
                    "step": 0,
                    "path_kind": "baseline",
                })
                desc = f"No active synthetic incident targeting {device_id}."

            return {
                "device_id": device_id,
                "path": path,
                "total_steps": max(0, len(path) - 1),
                "description": desc,
            }

    def get_lab_recommendations(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            inc = self._incident
            pattern = inc.get("effective_pattern") if inc else "PORT_SCAN_PATTERN"
            recs: list[dict[str, Any]] = []
            if pattern in ("PORT_SCAN_PATTERN", "MULTI_STAGE_SEQUENCE"):
                recs.extend([
                    {
                        "action": f"Enforce micro-segmentation & VLAN ACLs isolating {device_id} lateral ports",
                        "title": "Network Segmentation & Lateral Port Restriction (T1046 — suggested mapping)",
                        "description": "Segment critical assets from endpoint subnets and restrict administrative services (22, 445, 3389).",
                        "mitre_id": "M1030 (suggested mapping)",
                        "mitre_tactic": "TA0007 Discovery (suggested mapping)",
                        "priority": "critical",
                        "urgency": "critical",
                        "reason": "Triggered by PORT_SCAN_PATTERN (≥8 distinct destination ports in 10s window).",
                        "category": "micro_segmentation",
                        "rule_name": "lab_t1046_segmentation",
                    },
                    {
                        "action": f"Enable IDS/IPS signature blocking for rapid port discovery toward {device_id}",
                        "title": "Network Intrusion Prevention (T1046 — suggested mapping)",
                        "description": "Alert and auto-quarantine sources exceeding 8 distinct destination ports within 10 seconds.",
                        "mitre_id": "M1031 (suggested mapping)",
                        "mitre_tactic": "TA0007 Discovery (suggested mapping)",
                        "priority": "high",
                        "urgency": "high",
                        "reason": "Independent detection on /sim/ingest telemetry stream.",
                        "category": "monitoring",
                        "rule_name": "lab_t1046_nips",
                    },
                ])
            if pattern in ("HIGH_RATE_BURST", "MULTI_STAGE_SEQUENCE"):
                recs.extend([
                    {
                        "action": f"Apply per-source HTTP/TCP rate limiting & burst throttling on {device_id}",
                        "title": "Traffic Rate Limiting & Service Hardening (T1499 — suggested mapping)",
                        "description": "Cap incoming request burst rates and isolate high-rate synthetic sources before service saturation.",
                        "mitre_id": "M1037 (suggested mapping)",
                        "mitre_tactic": "TA0040 Impact (suggested mapping)",
                        "priority": "critical",
                        "urgency": "critical",
                        "reason": "Triggered by HIGH_RATE_BURST (≥30 flows to ≤2 ports in 10s).",
                        "category": "access_control",
                        "rule_name": "lab_t1499_ratelimit",
                    },
                ])
            return {
                "device_id": device_id,
                "recommendations": recs,
                "total": len(recs),
            }

    def export_audit_csv(self) -> str:
        with self._lock:
            rows = list(self._audit)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ts", "actor", "action", "target", "result", "detail", "provenance"])
        for r in rows:
            writer.writerow([
                r.get("ts", ""),
                r.get("actor", ""),
                r.get("action", ""),
                r.get("target", ""),
                r.get("result", ""),
                r.get("detail", ""),
                r.get("provenance", "lab_generated"),
            ])
        return buf.getvalue()

    def export_incidents_json(self) -> list[dict[str, Any]]:
        with self._lock:
            out = [self._public_incident_locked(h) for h in self._history]
            if self._incident:
                out.append(self._public_incident_locked(self._incident))
            result = [x for x in out if x is not None]
            for item in result:
                item.setdefault("provenance", "lab_generated")
            return result


_sim_bridge: Optional[SimBridge] = None


def get_sim_bridge() -> SimBridge:
    global _sim_bridge
    if _sim_bridge is None:
        env_db = os.environ.get("CYBERSHIELD_SIM_AUDIT_DB")
        _sim_bridge = SimBridge(db_path=Path(env_db) if env_db else AUDIT_DB_PATH)
    return _sim_bridge
