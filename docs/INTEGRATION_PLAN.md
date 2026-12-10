# Phase 0 — Integration Plan & System Inventory

**Project**: CyberShield AI — AI Cyber Attack Prediction Engine (`c:\EDI\Sem 3\antitry1`)  
**Scope**: Additive central engine integration for the 3-device live simulation lab (`/sim/*` ingestion, independent signature detection, Markov next-node state forecasting, virtual containment, WebSocket synchronization, SQLite persistence, and Live Incident UI).

---

## 1. Key File Tree (Backend & Frontend)

### Backend (`backend/app/`)
- `backend/app/main.py` — FastAPI app, CORS, lifespan (`DataStore.load_all()`, `NetworkScanner.run_loop`), `ws_manager` (`ConnectionManager`), `/ws/network`, `/health`, `/`
- `backend/app/models/schemas.py` — Pydantic v2 schemas (`NetworkResponse`, `RiskResponse`, `PredictionResponse`, `ExplanationResponse`, `RecommendationResponse`, `AttackPathResponse`, `EvaluationResponse`, `HealthResponse`)
- `backend/app/services/data_loader.py` — `DataStore` singleton (`get_data_store()`), loads `data/synthetic/campus_topology.json`, risk CSV, SHAP JSON, feature matrix, and trained ML models
- `backend/app/services/graph_service.py` — `get_network_topology(window_id)` (campus topology)
- `backend/app/services/prediction_service.py` — `predict_window_probabilities(...)`, `calculate_device_dynamic_risk(...)`, `get_predictions(...)`, `run_analysis(...)`, `get_live_device_explanation(...)`
- `backend/app/services/risk_service.py` — `get_risk_scores(window_id, weights, model)`, `get_device_risk(device_id, window_id)`, `get_available_windows()`
- `backend/app/services/scanner.py` — `NetworkScanner` singleton (`get_scanner()`), `DeviceEntry`, `scan_once()`, Win32 `SendARP`, 8 s loop
- `backend/app/services/lan_service.py` — `get_lan_network_topology()`, `get_lan_predictions()`, `get_lan_risk_scores()`, `get_lan_explanation()`, `get_lan_attack_path()`, `get_lan_recommendations()`
- `backend/app/recommendations/engine.py` — `RecommendationEngine.generate_recommendations(context)`
- `backend/app/api/{network,risk,predictions,explanation,recommendations,attack_path,timeline,evaluation,analyze,lan}.py` — REST routers under `/api`

### Frontend (`frontend/`)
- `frontend/index.html` — Root HTML document
- `frontend/vite.config.js` — Vite dev server (`0.0.0.0:5173`, proxy `/api`, `/health`)
- `frontend/src/App.jsx` — Root layout (`Sidebar`, `Header`, `Dashboard`), manages `selectedDevice`, `activeSection`, `stats`
- `frontend/src/services/api.js` — Axios HTTP client (`API_BASE = http://${host}:8000`) & `createNetworkWebSocket(onMessage, onStatusChange)` (`ws://${host}:8000/ws/network`)
- `frontend/src/pages/Dashboard.jsx` — Mode switcher (`networkSource`: `'lan' | 'campus'`), WebSocket + 6 s poll, sub-section router, toasts, LAN modal
- `frontend/src/components/{Sidebar,Header,NetworkGraph,PredictionPanel,RiskTable,MetricsPanel,ExplanationPanel,RecommendationPanel,AttackPath}.jsx`
- `frontend/src/index.css` — Dark SOC glassmorphism CSS design system

---

## 2. Existing Contracts & Entry Points

### REST Routes
- `GET /health`, `GET /`
- `GET /api/network?source=lan|campus&window_id=...`
- `GET /api/network/lan-devices`, `GET /api/network/lan-devices/stream-status`
- `GET /api/risk?source=lan|campus&window_id=...`
- `GET /api/predictions?source=lan|campus&model=xgboost|gnn|temporal&top_k=5&window_id=...`
- `GET /api/explanation/{device_id}?window_id=...`
- `GET /api/recommendations/{device_id}?window_id=...`
- `GET /api/attack-path/{device_id}?window_id=...`
- `GET /api/timeline`, `GET /api/evaluation`, `POST /api/analyze`

### WebSocket `/ws/network`
- Server pushes `{"type": "full_scan"|"connect"|"disconnect"|"update"|"network_switch", "device": dict, "total_devices": int, "all_devices": list[dict], "timestamp": str|None, "scan_cycle": int, ...}`.
- Client can send text; server currently replies `{"type": "ack", "message": data}`.
- Frontend consumption: `createNetworkWebSocket(onMessage, onStatusChange)` in `frontend/src/services/api.js`, currently mounted inside `Dashboard.jsx` only when `networkSource === 'lan'`.

### Device Registry & Core Service Signatures
- **LAN Device Registry (`NetworkScanner.registry`)**: `dict[ip, DeviceEntry]` with `to_dict()` keys `device_id`, `ip_address`, `mac_address`, `manufacturer`, `hostname`, `device_type`, `department`, `criticality`, `vulnerability`, `open_ports`, `is_host`, `status`, `label`, `role`, `attack_probability`, `dynamic_risk_score`, `risk_level`, `first_seen`, `last_seen`, `scan_count`.
- **Dynamic Risk Engine (`prediction_service.py`)**:
  `calculate_device_dynamic_risk(device_id: str, attack_probability: float, anomaly_score: float, weights: Optional[dict[str, float]] = None) -> dict[str, Any]`
  Uses `DEFAULT_WEIGHTS = {w_prob: 0.35, w_anom: 0.15, w_crit: 0.25, w_expo: 0.15, w_vuln: 0.10}`.
- **SHAP Explanations (`prediction_service.py`)**: `get_live_device_explanation(device_id: str, window_id: Optional[int] = None) -> dict[str, Any]`.
- **Recommendation Engine (`recommendations/engine.py`)**: `RecommendationEngine.generate_recommendations(context: dict) -> list[dict]`.
- **Frontend Mode Switch (`Dashboard.jsx`)**: `const [networkSource, setNetworkSource] = useState('lan')`, toggled by header buttons (`'lan'` vs `'campus'`).

---

## 3. Feature Plug-In Mapping Table

| Feature | Backend / Frontend Plug-In Location | Function / Component |
| :--- | :--- | :--- |
| Simulation Bridge & Detector | `backend/app/services/sim_bridge.py` | `SimBridge` singleton (`get_sim_bridge()`), `_evaluate_window()`, `ingest()`, `register()` |
| `/sim/*` REST Router | `backend/app/routers/sim.py`, mounted in `backend/app/main.py` | `sim_register`, `sim_ingest`, `sim_state`, `sim_config`, `sim_isolate`, `sim_restore`, `sim_restore_all`, `sim_reset`, `sim_verify`, `export_audit_csv`, `export_incidents_json` |
| Lab Topology & Weights | `config/sim_topology.json` | Loaded by `SimBridge._load_topology_config()` |
| Dynamic Risk + Neighbor Decay | `backend/app/services/sim_bridge.py` -> `prediction_service.py` | `SimBridge.compute_risk()` wrapping `calculate_device_dynamic_risk()` + `risk_service.py` / `lan_service.py` (`source='sim'` & live anomaly boost) |
| Markov Forecast & Seam | `backend/app/services/sim_bridge.py` | `compute_markov_transitions()`, `_rank_candidates()`, `risk_scorer` seam (`risk_path`) |
| SQLite Audit & Metrics | `data/sim_audit.db` inside `SimBridge` | `_init_db()`, `_persist_audit()`, `_persist_incident()` |
| Real-time `/ws/network` Events | `backend/app/main.py` (`ws_manager`, `/ws/network`) | `sim_snapshot` on connect/gap request + throttled `sim_telemetry` (≤2/s), `sim_alert`, `sim_forecast`, `sim_node_state`, `sim_containment`, `sim_verification`, `sim_incident_closed` |
| Live Sim React Hook | `frontend/src/hooks/useSimSocket.js` | Shared WS listener (`seq` gap check + `request_sim_snapshot`) + 2 s `/sim/state` REST fallback |
| Live Simulation Mode & Header | `frontend/src/App.jsx`, `Header.jsx`, `Dashboard.jsx` | Global open-incident banner, header chips, `'sim'` (`Live Simulation (3-device lab)`) mode |
| Dashboard Graph & Widgets | `NetworkGraph.jsx`, `PredictionPanel.jsx`, `Dashboard.jsx` | State classes (`normal`/`under_attack`/`predicted`/`isolated`/`offline`), `virtual` badge, temporary `Synthetic source` node + barrier edge, Telemetry Strip, Incident Timeline |
| New `Live Incident` Page | `frontend/src/components/LiveIncidentPage.jsx`, `Sidebar.jsx` | Mounted under Analysis (`activeSection === 'live-incident'`), confirmation modal, forecast chart, verification card, audit & history tables |
| Existing Pages Sync | `RiskTable.jsx`, `ExplanationPanel.jsx`, `AttackPath.jsx`, `RecommendationPanel.jsx`, `MetricsPanel.jsx`, `api/*.py` | Live lab sync, `rule-based` vs `SHAP` label, `observed vs forecast` attack path, `suggested mapping` ATT&CK mitigations, lab run metrics card |

---

## 4. Assumptions & Contract Conflicts Identified

### Assumptions (Max 10)
1. **Companion apps remain unchanged**: All `/sim/*` routes conform strictly to `engine_demo/sim_engine.py` and `cybershield_sim/` schemas without modifying either companion app.
2. **Same-machine rehearsals share IP**: Registered endpoints match strictly by `id` (never by IP alone) so local `127.0.0.1` targets remain distinct from the host LAN node.
3. **Offline MITRE ATT&CK safety**: Because the environment has no internet lookup to MITRE STIX, technique/mitigation mappings (`T1046`/`TA0007`, `T1499`) are explicitly tagged `"suggested mapping"` where appropriate.
4. **Telemetry rate & batching**: `sim_telemetry` WebSocket broadcasts batch up to ≤2/s regardless of ingest burst cadence.
5. **Trained-model seam vs synthetic telemetry**: Because `/sim/ingest` only carries 4 fields (`src_ip`, `dst_id`, `dst_port`, `flows`), default lab scoring uses `risk_path = "rule_based"` (wrapping `calculate_device_dynamic_risk`) unless a trained model scorer hook is supplied.
6. **Persistent DB path**: `data/sim_audit.db` resides inside the project folder and auto-initializes on startup.
7. **Zero external assets**: Removing remote Google Fonts `<link>` tags in `frontend/index.html` guarantees 0 external network requests during offline demos while relying on existing CSS system font stacks.
8. **Virtual isolation semantics**: Isolation modifies only in-memory/SQLite state and calls `{endpoint_url}/control/isolate` with a 2 s timeout; OS firewall rules are never touched.
9. **Test runners**: Backend ML/FastAPI tests execute via `.\venv\Scripts\python.exe` (or `TestClient`/Uvicorn) while Playwright browser checks execute via global Python 3.14 `playwright` against the live Uvicorn/Vite servers.
10. **Pre-existing API bug guard**: Both `backend/app/api/recommendations.py:37` and `backend/app/api/attack_path.py:33` check `device_info is None` before defining `device_info`; we will fix this guard cleanly while adding lab-device support.

### Contract Conflicts / Edge Cases Found
1. **`dst_port` validation bounds**: `cybershield_sim/mock_engine` allowed `0..65535`, whereas Phase 1.1 requires `1 <= dst_port <= 65535`, `1 <= flows <= 500`, and `<= 50` events per request. (`recon_scan`, `burst`, and `killchain` only use ports ≥ 21, so `1..65535` is 100% compatible with both companion suites.)
2. **`POST /sim/register` ID format**: `c:\EDI\Sem 3\New\victim_app\victim.py` sends `id="PC-DEMO-01"`, while `cybershield_sim\target_app\target.py` sends `id="target-workstation-<ip>-<port>"`. Registering dynamically by `req.id` handles both transparently.
3. **`ExplanationPanel.jsx:176` null-dereference**: Existing `ExplanationPanel.jsx` calls `g.mean_abs_shap.toFixed(4)`, which crashes if `lan_service` omits `mean_abs_shap`. We will guard this safely (`(g.mean_abs_shap ?? g.importance ?? 0).toFixed(4)`).
4. **Google Fonts in `frontend/index.html`**: Existing lines 10–12 request `fonts.googleapis.com`, which fails the strict zero-external-requests offline DoD check; replacing/removing remote `<link>` tags resolves this cleanly.
