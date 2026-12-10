# Stage S6 Report — Online Forecasting Integration

**Branch**: `roadmap-v2`  
**Stage Tag**: `stage-s6-done`

## Summary of Changes

1. **Online Forecast Service ([backend/app/services/forecast_service.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/forecast_service.py))**:
   - Loads `models/forecaster_v1/` (`metadata.json`, `xgb_calibrator.json`, `xgb_ranker.json`) with schema compatibility check against `FEATURE_SCHEMA_VERSION`.
   - Builds candidate features through the single shared `research/forecast/features.py` pipeline (`build_topology_cache`, `extract_candidate_features`) over online endpoints + virtual assets (excluding offline endpoints; never merging endpoints by IP alone).
   - Computes calibrated next-target probabilities, Tree SHAP feature attributions via `shap.TreeExplainer` when XGBoost + SHAP execute (strictly labeling `"explanation_type": "shap"` only when SHAP actually produced those factor values, otherwise `"rule_based"`), and clean fallback to `fallback_baseline` when model artifacts are missing or corrupted (`fallback_used`, `fallback_reason`).

2. **Isolated Live Evaluation Ledger ([backend/app/services/live_evaluator.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/live_evaluator.py))**:
   - Handles `POST /sim/eval/hop` (`{campaign_id, from, to}`) stamped strictly with the engine's server clock (`time.time()`), persisted in SQLite (`eval_ledger` table).
   - Performs causal join only against prior entries in `forecast_timeline` (`forecast.ts <= hop.ts`), computing `rank`, `hit_at_1`, `hit_at_3`, and `lead_time_s`, and exposing `GET /sim/eval/summary` explicitly labeled `"demo statistics (small n)"`.
   - Zero import path exists from forecasting modules (`forecast_service.py`, `research/forecast/*`) to `live_evaluator` or `eval_ledger`.

3. **Static & CI NO-LEAK Guard ([tools/check_no_leak.py](file:///c:/EDI/Sem%203/antitry1/tools/check_no_leak.py), [frontend/package.json](file:///c:/EDI/Sem%203/antitry1/frontend/package.json))**:
   - Added AST import & source token checker `tools/check_no_leak.py` and `"lint:no-leak"` npm script.

4. **SimBridge, Router & Dynamic Risk Integration ([backend/app/services/sim_bridge.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/sim_bridge.py), [backend/app/routers/sim.py](file:///c:/EDI/Sem%203/antitry1/backend/app/routers/sim.py), [config/lab.yaml](file:///c:/EDI/Sem%203/antitry1/config/lab.yaml))**:
   - Enabled default `forecaster_v1` mode alongside `markov`, `top_ranked`, and `weighted_random`, with live forecast refresh when new telemetry changes active behavioral features.
   - Excluded offline endpoints (`_is_online_locked`) from live forecast graphs, maintained `forecast_timeline`, removed static `global_importance` fallback constants in `get_lab_explanation()` while ensuring valid `ExplanationFeature.shap_value` serialization, and wired `POST /sim/eval/hop` and `GET /sim/eval/summary`.
   - Emits `roster_update`, `campaign_update`, `incident_properties`, `forecast_update`, and `forecast_evaluated` WS events with monotonic `seq` + reconnect `sim_snapshot`.

5. **Dashboard UI ([frontend/src/hooks/useSimSocket.js](file:///c:/EDI/Sem%203/antitry1/frontend/src/hooks/useSimSocket.js), [frontend/src/components/LiveIncidentPage.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/LiveIncidentPage.jsx))**:
   - Handles all S6 WS events + snapshot fields, exposes `ML Forecaster v1` selector, model version pill, fallback warning indicator, SHAP vs `rule-based` attribution badge, and Live Evaluation Ledger (`"demo statistics (small n)"`) metrics card.

6. **Tests ([tests/test_s6_online_forecast.py](file:///c:/EDI/Sem%203/antitry1/tests/test_s6_online_forecast.py), [tests/contract/test_engine_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_engine_contract.py))**:
   - Added golden offline/online parity test, IP-collision isolation & offline exclusion check, AST + behavioral NO-LEAK test, missing/corrupt fallback test, 60-node `< 200 ms` latency benchmark, live telemetry forecast shift check, WS/ledger evaluation persistence, and `/api/risk`/`/api/predictions`/`/api/explanation` regression tests.

## Verification Output Summary

- `.\venv\Scripts\python.exe tools\check_no_leak.py`:
  `OK: 9 forecast modules checked cleanly (zero ledger import paths).`
- `"C:\Users\Rahul Gore\AppData\Local\Python\bin\python.exe" -m pytest tests\test_s6_online_forecast.py tests\test_s5_detector_campaigns.py tests\test_s4_forecast.py tests\test_s3_campaign_sim.py tests\test_s2_schema_provenance.py tests\test_sim_unit.py tests\test_sim_contract_regression.py tests\contract\ -v` -> **`46 passed` in 35.10s** (saved in `tests/logs/s6/pytest_s6.log`).
- `.\venv\Scripts\python.exe` real XGBoost + `shap.TreeExplainer` 60-node latency check -> `explanation_type == "shap"` (`5.45 ms`; saved in `tests/logs/s6/venv_shap.log`).
- `npm run lint`, `npm run lint:no-leak`, `npm run build` in `frontend/`: `0 warnings, 0 errors`, clean production bundle.

## Evidence Paths
- `tests/logs/s6/pytest_s6.log`
- `tests/logs/s6/no_leak.log`
- `tests/logs/s6/venv_shap.log`

## Single-Machine Verification Note & Limitations
- All `/api/*` and `/sim/*` route tests and companion handshakes were verified on a single Windows workstation (`127.0.0.1` loopback); physical multi-PC LAN routing across separate hosts requires running the companion apps with real LAN `--engine` URLs.
- In global Python 3.14 pytest (`without xgboost/shap`), `ForecastService` exercises the `portable_surrogate` (`rule_based` attribution) path and the missing/corrupt `fallback_baseline` path, while `.\venv\Scripts\python.exe` separately verifies live `XGBRanker` + `TreeExplainer` SHAP inference.
