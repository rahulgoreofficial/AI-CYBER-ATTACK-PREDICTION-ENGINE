# CyberShield AI — Baseline System Inventory (Stage S0)

> **Stage S0 Snapshot**: Documents the verified codebase state in `c:\EDI\Sem 3\antitry1` prior to any roadmap-v2 runtime modifications.

---

## 1. Workspace Folder Confirmation & Toolchains

All three applications + standalone mock engine are present inside the open workspace:

1. **Main App (Device A — Central Engine & SOC Dashboard)**:
   - Backend: `backend/app/` (FastAPI + Uvicorn, default port `8000`)
   - Frontend: `frontend/` (React `^19.2.8` + Vite `^8.2.2` + Cytoscape `^3.34.2` + `cytoscape-dagre` + Recharts `^3.10.1` + Axios `^1.20.0`, default port `5173`)
   - ML & Research Pipeline: `ml/`, `graph/`, `models/`, `experiments/`, `data/`
   - Single-click Launcher: `launcher.py`, `Launch CyberShield AI.bat`
2. **Synthetic Telemetry Generator (Device C — "Attacker Simulator")**:
   - `cybershield_sim/attacker_app/` (`attacker.py`, `static/index.html`, `run_attacker.bat`, `run_attacker.sh`, `requirements.txt`, `build_exe.md`, default port `9002`)
3. **Monitored Endpoint (Device B — "Target Device")**:
   - `cybershield_sim/target_app/` (`target.py`, `static/index.html`, `run_target.bat`, `run_target.sh`, `requirements.txt`, `build_exe.md`, default port `9001`)
4. **Standalone Mock Engine (Testing Only)**:
   - `cybershield_sim/mock_engine/mock_engine.py` (default port `8100`)

### Toolchain & Environment Notes
- **Project virtualenv Python**: `.\venv\Scripts\python.exe` — Python `3.14.3` (contains `fastapi`, `uvicorn`, `pydantic`, `requests`, `torch`, `xgboost`, `pandas`, `pyyaml 6.0.3`; **missing `pytest`**).
- **System / Global Python**: `C:\Users\Rahul Gore\AppData\Local\Python\bin\python.exe` — contains `pytest 9.1.1`, `fastapi`, `uvicorn`, `pydantic`, `requests`, `playwright` (does **not** have `pyyaml`; Playwright requires `pytest -s` on Windows due to `_greenlet` capture).
- **Frontend Node/npm**: `node v24.12.0`, `npm.cmd 11.6.2`.
- **Single-source baseline settings**: `config/lab.yaml` (created in S0; runtime loading not wired until S1).

---

## 2. Key File Tree

```text
c:\EDI\Sem 3\antitry1\
├── config\
│   ├── lab.yaml                          # Single source of lab settings (S0 baseline doc/config)
│   └── sim_topology.json                 # Virtual lab assets + edge weights + role_attachments
├── backend\app\
│   ├── main.py                           # FastAPI entry point, lifespan, CORS, /health, /ws/network
│   ├── api\
│   │   ├── analyze.py                    # POST /api/analyze
│   │   ├── attack_path.py                # GET /api/attack-path/{device_id}
│   │   ├── evaluation.py                 # GET /api/evaluation
│   │   ├── explanation.py                # GET /api/explanation/{device_id}
│   │   ├── lan.py                        # GET /api/network/lan-devices, /stream-status
│   │   ├── network.py                    # GET /api/network
│   │   ├── predictions.py                # GET /api/predictions
│   │   ├── recommendations.py            # GET /api/recommendations/{device_id}
│   │   ├── risk.py                       # GET /api/risk
│   │   └── timeline.py                   # GET /api/timeline
│   ├── models\schemas.py                 # Pydantic v2 request/response schemas
│   ├── recommendations\engine.py         # RecommendationEngine (campus/LAN rule + MITRE mapping)
│   ├── routers\sim.py                    # /sim/* router mounted in main.py
│   └── services\
│       ├── data_loader.py                # DataStore singleton (topology, CSV matrix, XGB/IF/GNN/LSTM)
│       ├── graph_service.py              # Campus topology builder with risk overlay
│       ├── lan_service.py                # Real Wi-Fi LAN topology/risk/predictions
│       ├── prediction_service.py         # Dynamic risk engine, live XGB/GNN/LSTM inference, Tree SHAP
│       ├── risk_service.py               # /api/risk wrapper
│       ├── scanner.py                    # NetworkScanner (Win32 SendARP 8s polling + OUI DB)
│       └── sim_bridge.py                 # SimBridge central engine, SQLite audit/history, Markov forecast
├── frontend\
│   ├── package.json                      # React 19, Vite 8, Cytoscape, Recharts, Axios, oxlint
│   ├── vite.config.js                    # Binds 0.0.0.0:5173; proxies /api and /health -> localhost:8000
│   └── src\
│       ├── App.jsx                       # Global open-incident banner, toast queue, navigation
│       ├── pages\Dashboard.jsx           # 3-mode dashboard (lan | campus | sim)
│       ├── hooks\useSimSocket.js         # /ws/network monotonic seq consumer + 2s REST fallback
│       ├── services\api.js               # Axios client + WebSocket manager
│       └── components\
│           ├── Header.jsx                # Engine online, Endpoints online, Generator rate, sim socket chips
│           ├── LiveIncidentPage.jsx      # Dedicated Live Incident workbench (forecast, containment, audit)
│           ├── NetworkGraph.jsx          # Cytoscape graph + incremental sim_state updates
│           ├── PredictionPanel.jsx       # Top-K Predicted Targets panel
│           ├── Sidebar.jsx               # Navigation + live incident indicator
│           ├── SimIncidentTimeline.jsx   # Incident lifecycle stepper
│           ├── RiskTable.jsx, MetricsPanel.jsx, ExplanationPanel.jsx,
│           │   AttackPath.jsx, RecommendationPanel.jsx
├── cybershield_sim\
│   ├── attacker_app\
│   │   ├── attacker.py                   # Device C FastAPI + rate-capped (<=2 rps) scenario runner
│   │   └── static\index.html             # Self-contained offline SOC UI
│   ├── target_app\
│   │   ├── target.py                     # Device B FastAPI + 1.5s heartbeat + virtual quarantine
│   │   └── static\index.html             # Self-contained offline Endpoint UI (390px+)
│   ├── mock_engine\mock_engine.py        # Standalone testing mock (port 8100)
│   └── tests\                            # Standalone companion test suite (contract/e2e/playwright)
├── ml\ & graph\                          # Training, feature pipeline, ablation, early_warning, generalization
├── data\
│   ├── sim_audit.db                      # SQLite persistence for /sim audit_log & incident_history
│   ├── processed\                        # Feature matrix CSV + column list + attack chains
│   └── synthetic\campus_topology.json    # 21-node Enterprise Simulation topology
├── docs\                                 # INVENTORY.md, KNOWN_ISSUES.md, INTEGRATION_PLAN.md, SYNC_DIAGNOSIS.md
├── launcher.py & Launch CyberShield AI.bat # Desktop Tkinter launcher for backend + frontend (+ lab)
└── tests\                                # Integration, contract, unit, Playwright, and baseline logs
```

---

## 3. Startup Commands, Default Ports & URLs

| Component | Startup Command | Bind | Default URL | Health / Handshake |
|---|---|---|---|---|
| Main Backend (Engine) | `.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000` | `0.0.0.0:8000` | `http://127.0.0.1:8000` | `GET /health`, `GET /sim/ping` |
| Main Frontend (Vite) | `cd frontend && npm.cmd run dev` | `0.0.0.0:5173` | `http://127.0.0.1:5173` | HTTP 200 HTML |
| One-Click Desktop Launcher | `Launch CyberShield AI.bat` (`python launcher.py`) | GUI | Launches `:8000` & `:5173` | Probes `/health` & `/` |
| Monitored Endpoint (Device B) | `cd cybershield_sim\target_app && python target.py --engine http://<engine-ip>:8000 --port 9001` | `0.0.0.0:9001` | `http://127.0.0.1:9001` | `GET /status` (`sim_demo_victim: true`) |
| Telemetry Generator (Device C) | `cd cybershield_sim\attacker_app && python attacker.py --engine http://<engine-ip>:8000 --victim http://<target-ip>:9001 --port 9002` | `0.0.0.0:9002` | `http://127.0.0.1:9002` | `GET /api/state` |
| Mock Engine (Standalone Test) | `cd cybershield_sim\mock_engine && python mock_engine.py --host 0.0.0.0 --port 8100` | `0.0.0.0:8100` | `http://127.0.0.1:8100` | `GET /` (`is_mock: true`) |

---

## 4. Complete REST & WebSocket Contract Map

### 4.1 Main App Pre-existing REST & WebSocket Routes (`backend/app/main.py` & `api/*`)

| Method & Path | Query / Request Shape | Response Schema & Keys | Source |
|---|---|---|---|
| `GET /` | — | `{"message", "version", "docs"}` | `main.py` |
| `GET /health` | — | `HealthResponse`: `status, version, models_loaded, data_loaded, device_count, window_count` | `main.py`, `schemas.py:272` |
| `GET /api/network` | `?window_id: int?&source=lan\|campus\|sim` | `NetworkResponse`: `nodes: DeviceNode[], edges: NetworkEdge[], total_nodes, total_edges` | `api/network.py`, `schemas.py:51` |
| `GET /api/network/lan-devices` | — | Scanner snapshot (`gateway, total_devices, devices[]`) | `api/lan.py` |
| `GET /api/network/lan-devices/stream-status` | — | Scanner status dict | `api/lan.py` |
| `GET /api/risk` | `?window_id: int?&source=lan\|campus\|sim` | `RiskResponse`: `window_id, entries: RiskEntry[], total_devices` | `api/risk.py`, `schemas.py:78` |
| `GET /api/predictions` | `?window_id: int?&top_k: int=5&model=xgboost&source=...` | `PredictionResponse`: `window_id, model, top_k, predictions: PredictionEntry[]` | `api/predictions.py`, `schemas.py:101` |
| `GET /api/explanation/{device_id}` | `?window_id: int?&source=` | `ExplanationResponse`: `device_id, explanations: DeviceExplanation[], global_importance[], explanation_type` | `api/explanation.py`, `schemas.py:213` |
| `GET /api/recommendations/{device_id}` | `?window_id: int?&source=` | `RecommendationResponse`: `device_id, recommendations: RecommendationEntry[], total` | `api/recommendations.py`, `schemas.py:239` |
| `GET /api/attack-path/{device_id}` | `?window_id: int?&source=` | `AttackPathResponse`: `device_id, path: AttackPathNode[], total_steps, description` | `api/attack_path.py`, `schemas.py:260` |
| `GET /api/timeline` | — | `TimelineResponse`: `total_windows, windows: TimelineEntry[]` | `api/timeline.py`, `schemas.py:121` |
| `GET /api/evaluation` | — | `EvaluationResponse`: `dataset, models: ModelMetrics[], best_model, best_f1` | `api/evaluation.py`, `schemas.py:145` |
| `POST /api/analyze` | `AnalyzeRequest`: `window_id, model, top_k, w_prob, w_anom, w_crit, w_expo, w_vuln` | `AnalyzeResponse`: `window_id, model, predictions, risk_scores, total_devices, status, inference_ms, is_live_inference` | `api/analyze.py`, `schemas.py:157-180` |
| `WS /ws/network` | Sends/receives JSON | Sends `full_scan`, `connect`, `disconnect`, `update`, `network_switch` (LAN scanner) and `sim_*` envelopes with monotonic `seq` and server `ts`. Accepts `{type: "request_sim_snapshot"}` | `main.py`, `hooks/useSimSocket.js` |

### 4.2 Engine Simulation Routes (`backend/app/routers/sim.py` & `services/sim_bridge.py`)

| Method & Path | Request / Validation | Response & Status Codes |
|---|---|---|
| `GET /sim/ping` | — | `200`: `{"ok": true, "service": "cybershield-engine", "version": "1.0.0", "server_time": float, "port": int, "lan_ip": str}` |
| `POST /sim/register` | `{id, name, role, url, ip}` (`url` validated http/https, no creds) | `200`: `{"state": "normal"\|"under_attack"\|"predicted"\|"isolated"}`; `400` bad url; `422` missing field |
| `POST /sim/ingest` | `{events: [{src_ip, dst_id, dst_port (1..65535), flows (1..500)}], max 50}` | `200`: `{"accepted": int}`; `422` out-of-range / empty / >50 events |
| `GET /sim/state` | — | `200`: `now, seq, config, devices, edges, incident, alerts, audit, metrics, history, telemetry, risk_path, source_node, generator_rate_rps, last_telemetry_ts, engine_lan_ip, engine_port, source_label` |
| `POST /sim/config` | `{mode?: "top_ranked"\|"weighted_random"\|"markov", auto_isolate?: bool}` | `200`: updated `config` dict; `400` invalid `mode` |
| `POST /sim/isolate/{id}` | Path `id` | `200`: `{"ok": true, "device_id": id, "state": "isolated"}`; `404` unknown id |
| `POST /sim/restore/{id}` | Path `id` | `200`: `{"ok": true, "device_id": id, "state": "normal"}`; `404` unknown id |
| `POST /sim/restore-all` | — | `200`: `{"ok": true}` |
| `POST /sim/reset` | — | `200`: `{"ok": true}` |
| `POST /sim/verify/{id}` | Path `id` | `200`: `{"verified": bool, "engine_state": str, "endpoint_mode": str\|null, "blocked_attempts": int, "checked_at": float, "detail": str}`; `404` unknown id |
| `GET /sim/export/audit.csv` | — | `200 text/csv` (`ts,actor,action,target,result,detail`) |
| `GET /sim/export/incidents.json` | — | `200 application/json` (list of incidents) |
| **`GET /sim/lab/roster`** | Planned in P0 (S1) | **`404 Not Found` in S0 baseline** |
| **`POST /sim/eval/hop`** | Planned in P0 (S6) | **`404 Not Found` in S0 baseline** |

#### Current `/sim/*` Behaviour Summary
- **Detection** (`sim_bridge.py:1055-1155`): Sliding window `window_s=10.0` per `(src_ip, dst_id)`: raises `PORT_SCAN_PATTERN` (T1046/TA0007) at `>= 8` distinct `dst_port` values; `HIGH_RATE_BURST` (T1499/TA0040) at summed `flows >= 30` across `<= 2` distinct ports; `MULTI_STAGE_SEQUENCE` when `>= 2` distinct signatures hit `dst_id` within `60s`. Cooldown `30s` per `(src_ip, dst_id)`.
- **Forecasting** (`sim_bridge.py:160-195, 670-721`): First-order Markov matrix `w(u -> v) = proximity(u, v) * criticality(v)` over online, non-isolated candidates; fallback modes `top_ranked` and `weighted_random`. Currently ignores behavioral features from ingested telemetry (see `KNOWN_ISSUES.md` G2/G3).
- **Real-time WebSocket Envelopes**: `sim_snapshot`, `sim_telemetry` (batched max 2/s), `sim_node_state`, `sim_alert`, `sim_forecast`, `sim_containment`, `sim_verification`, `sim_incident_closed` — each stamped with monotonically increasing `seq` and server `ts`. Locks (`threading.RLock`) are never held during outbound HTTP (`_push_endpoint` / `verify_device`).
- **Persistence**: `data/sim_audit.db` SQLite tables `audit_log` and `incident_history`.

### 4.3 Monitored Endpoint Routes (`cybershield_sim/target_app/target.py`, port `9001`)

| Method & Path | Request / Validation | Response & Status Codes |
|---|---|---|
| `GET /` | — | `200 text/html` (`static/index.html`, `Cache-Control: no-store`) |
| `GET /status` | — | `200`: `sim_demo_victim (True), device_id, name, role, ip, mode ("normal"\|"under_attack"\|"predicted"\|"isolated"), attacker, scenario, progress, engine_connected, hits, blocked, phase, detail, isolated_seconds, uptime_seconds, engine_url, server_time, doctor` |
| `POST /sim/hit` | `{attacker, scenario, progress, phase?, detail?}` | `200`: `{"accepted": true}`; or `503`: `{"accepted": false, "reason": "isolated"}`; `422` validation error |
| `POST /control/isolate` | — | `200`: `{"ok": true}` |
| `POST /control/restore` | — | `200`: `{"ok": true}` |
| `POST /api/test-engine` | — | `200`: `{"ok": bool, "doctor": {...}}` |
| `GET /events` | — | `200 text/event-stream` pushing JSON `/status` payload at least every `1.0s` |

### 4.4 Telemetry Generator Routes (`cybershield_sim/attacker_app/attacker.py`, port `9002`)

| Method & Path | Request / Validation | Response & Status Codes |
|---|---|---|
| `GET /` | — | `200 text/html` (`static/index.html`, `Cache-Control: no-store`) |
| `GET /api/config` | — | `200`: `{"src_ip", "default_engine", "default_victim"}` |
| `GET /api/state` | — | `200`: `running, stop, progress, total, scenario, phase, log, src_ip, doctor, stats` |
| `POST /api/probe` | `{victim_url}` (http/https, no creds) | `200`: `{device_id, role, ip, mode, name}`; `400` unreachable / missing `sim_demo_victim: true` / bad URL; `422` missing field |
| `POST /api/test-engine` | `{engine_url?}` | `200`: `{"ok": bool, "doctor": {...}}`; `400` bad URL |
| `POST /api/start` | `{engine_url, victim_url, scenario, speed?}` | `200`: `{"started": true, "target": device_id}`; `400` invalid scenario/speed/url or failed probe; `409` scenario already running |
| `POST /api/stop` | — | `200`: `{"ok": true}` |
| `GET /events` | — | `200 text/event-stream` pushing JSON `/api/state` payload at least every `1.0s` |

---

## 5. Device Registry Models, Engine Entry Points & Frontend Mode Switch

### 5.1 Device Registries
1. **LAN Scanner (`backend/app/services/scanner.py`)**: `NetworkScanner.registry: dict[str, DeviceEntry]`, keyed by IP/host identity, populated via 128-thread Windows `SendARP` loop every `8s`. `DeviceEntry` (`scanner.py:368`) stores `ip, mac, manufacturer, hostname, device_type, role, open_ports, first_seen, last_seen, status, scan_count, is_host, offline_cycles`.
2. **Simulation Registry (`backend/app/services/sim_bridge.py`)**: `SimBridge._devices: dict[str, dict[str, Any]]`, initialized with 5 virtual assets (`WEB-SERVER-01`, `DB-SERVER-01`, `FILE-SERVER-01`, `ROUTER-01`, `WORKSTATION-07`) with `virtual: True`, merged with real `Monitored Endpoint` registrations (`virtual: False`, offline threshold `10.0s`).
3. **Campus Topology (`backend/app/services/data_loader.py`)**: `DataStore.device_map` (21 enterprise assets from `data/synthetic/campus_topology.json`).

### 5.2 Risk Engine & Recommendation Entry Points
- `calculate_device_dynamic_risk(...)` (`backend/app/services/prediction_service.py:205`) — multi-factor score using `DEFAULT_WEIGHTS` (`w_prob, w_anom, w_crit, w_expo, w_vuln`).
- `predict_window_probabilities(window_id, model_name)` & `get_predictions(...)` & `run_analysis(...)` & `get_live_device_explanation(...)` (`backend/app/services/prediction_service.py`).
- `get_risk_scores(window_id)` (`backend/app/services/risk_service.py`) and LAN wrappers (`backend/app/services/lan_service.py`).
- `SimBridge.compute_risk(...)` & `compute_markov_transitions(...)` (`backend/app/services/sim_bridge.py:576, 160`).
- `RecommendationEngine` (`backend/app/recommendations/engine.py`) and `SimBridge.get_lab_recommendations(device_id)` (`sim_bridge.py:1634`).

### 5.3 Frontend State Sync & Mode Switching
- **Real-time Socket & Fallback Hook**: `useSimSocket()` (`frontend/src/hooks/useSimSocket.js:9-230`) wraps `createNetworkWebSocket()` (`frontend/src/services/api.js:185`), ignores out-of-order `seq <= lastSeqRef.current`, sends `{type: 'request_sim_snapshot'}` on `seq` gaps, buffers telemetry to capped arrays, and falls back to polling `fetchSimState()` every `2000 ms` whenever `wsStatus !== 'connected'`.
- **Mode Switching**: `App.jsx:15` initializes `networkSource` (`'lan'` by default). `Dashboard.jsx:520-560` renders three source selector buttons:
  1. `lan`: Real Wi-Fi / LAN Devices
  2. `campus`: Enterprise Simulation (21 Nodes)
  3. `sim`: Live Simulation (3-device lab)
  Sidebar navigation (`Sidebar.jsx`, `App.jsx:14, 130-150`) switches between `LiveIncidentPage` (`'live-incident'`) and `Dashboard` sections (`dashboard`, `network`, `risk`, `metrics`, `explanation`, `attack-path`, `recommendations`).
