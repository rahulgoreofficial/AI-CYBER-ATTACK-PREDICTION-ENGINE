# CyberShield AI — Stage S0 Completion Report

> **Stage**: S0 — Baseline, workspace check, and regression net  
> **Branch**: `roadmap-v2`  
> **Tag**: `stage-s0-done`  
> **Runtime Behavior Changes**: None (S0 baseline documentation, config definition, and regression/contract test net only)

---

## 1. Summary of Changes & Added Artifacts

1. **[config/lab.yaml](file:///c:/EDI/Sem%203/antitry1/config/lab.yaml)**  
   Created the single-source lab configuration schema covering `engine`, `dashboard`, `endpoint`, `generator`, `mock_engine`, `detector`, `lifecycle`, `forecast`, and `env_overrides` (`CYBERSHIELD_*` + CLI precedence). Parsed cleanly via PyYAML (`.\venv\Scripts\python.exe`), without altering app runtime loading in S0.
2. **[docs/INVENTORY.md](file:///c:/EDI/Sem%203/antitry1/docs/INVENTORY.md)**  
   Documented verified workspace layout across Main App (`backend/`, `frontend/`, `ml/`, `graph/`, `launcher.py`), Telemetry Generator (`cybershield_sim/attacker_app`), Monitored Endpoint (`cybershield_sim/target_app`), and Mock Engine (`cybershield_sim/mock_engine`), plus all REST routes, `/ws/network` envelopes, device registry models, risk/recommendation entry points, `useSimSocket` hook, mode switching (`lan` | `campus` | `sim`), startup commands, and default ports/URLs.
3. **[docs/KNOWN_ISSUES.md](file:///c:/EDI/Sem%203/antitry1/docs/KNOWN_ISSUES.md)**  
   Verified seeded issues with `file:line` evidence:
   - `G1` Multi-PC connectivity & roster discovery — **Confirmed** (`S1`)
   - `G2` Forecast deterministically picks `ROUTER-01` — **Confirmed** (`S3/S4`)
   - `G3` Forecaster ignores attacker & telemetry behavior — **Confirmed** (`S3/S4`)
   - `G5` Predicted Targets panel static in `campus` & idle `lan` modes — **Confirmed (Partial)** (`S7`)
   - `G9` Companion sound default & counter separation — **Not Reproduced / Resolved in Baseline**
4. **`tests/contract/` (Offline P0 Contract & Mock-Backed Suite)**  
   Added in-process FastAPI `TestClient` + `OfflineHostRouter`/`OfflineSession` tests capturing today's exact request/response shapes for every P0 endpoint without binding sockets or modifying app code:
   - [tests/contract/conftest.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/conftest.py)
   - [tests/contract/test_engine_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_engine_contract.py)
   - [tests/contract/test_endpoint_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_endpoint_contract.py)
   - [tests/contract/test_generator_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_generator_contract.py)
   - Explicitly snapshots S0 baseline behavior where planned routes `GET /sim/lab/roster` (`S1`) and `POST /sim/eval/hop` (`S6`) return `404 Not Found`.
5. **[docs/STAGE_S0_REPORT.md](file:///c:/EDI/Sem%203/antitry1/docs/STAGE_S0_REPORT.md)**  
   This Stage S0 completion report.

---

## 2. Baseline Verification Outputs & Evidence Paths

| Check | Command | Exit | Summary Result | Saved Log |
|---|---|---|---|---|
| Offline P0 contract tests | `"...\Python\bin\python.exe" -m pytest -s -v tests/contract/` | `0` | **13 passed in 1.25s** | [pytest_contract.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/pytest_contract.log) |
| Frontend lint | `cd frontend && npm.cmd run lint` | `0` | `oxlint`: **0 warnings, 0 errors** (17 files) | [frontend_lint.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/frontend_lint.log) |
| Frontend build | `cd frontend && npm.cmd run build` | `0` | `vite build`: built cleanly in `588ms` (660 modules) | [frontend_build.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/frontend_build.log) |
| Artifact verification | `.\venv\Scripts\python.exe verify_all.py` | `0` | All 6 models, SHAP JSON, and `1649x126` matrix (`0` NaNs) verified | [verify_all.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/verify_all.log) |
| Comprehensive audit script | `.\venv\Scripts\python.exe verify_all_comprehensive.py` | `1` | **65 PASS, 1 WARN, 11 FAIL** (Sections 1–5 & 8 pass; Sections 6–7 HTTP 400 — see failure classification) | [verify_all_comprehensive.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/verify_all_comprehensive.log) |
| Companion suite (`cybershield_sim`) | `"...\Python\bin\python.exe" -m pytest -s -v cybershield_sim/tests` | `0` | **6 passed in 74.79s** (contract, E2E, Playwright UI) | [pytest_cybershield_sim.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/pytest_cybershield_sim.log) |
| Main pytest suites (`tests/test_*.py`) | `"...\Python\bin\python.exe" -m pytest -s -v tests/test_sim_unit.py ...` | `0` | **16 passed in 161.58s** (`TWO_TAB_CONVERGENCE_S=0.084`) | [pytest_main_tests.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/baseline/pytest_main_tests.log) |

### Key Excerpts from Real Test & Verification Output

#### Offline Contract Suite (`tests/logs/baseline/pytest_contract.log`)
```text
tests/contract/test_endpoint_contract.py::test_endpoint_status_handshake_contract PASSED
tests/contract/test_endpoint_contract.py::test_endpoint_hit_isolate_restore_contract PASSED
tests/contract/test_endpoint_contract.py::test_endpoint_heartbeat_reconciles_with_offline_engine PASSED
tests/contract/test_endpoint_contract.py::test_endpoint_sse_events_contract PASSED
tests/contract/test_engine_contract.py::test_engine_ping_contract PASSED
tests/contract/test_engine_contract.py::test_engine_register_and_validation_contract PASSED
tests/contract/test_engine_contract.py::test_engine_ingest_validation_and_state_contract PASSED
tests/contract/test_engine_contract.py::test_engine_config_containment_verify_and_reset_contract PASSED
tests/contract/test_engine_contract.py::test_planned_p0_routes_baseline_404_snapshot PASSED
tests/contract/test_engine_contract.py::test_mock_engine_offline_fixture_contract PASSED
tests/contract/test_generator_contract.py::test_generator_probe_contract PASSED
tests/contract/test_generator_contract.py::test_generator_start_conflict_stop_and_state_contract PASSED
tests/contract/test_generator_contract.py::test_generator_sse_events_contract PASSED
======================== 13 passed, 1 warning in 1.25s ========================
```

#### Main Repository Pytest Suites (`tests/logs/baseline/pytest_main_tests.log`)
```text
tests/test_sim_unit.py::SimBridgeUnitTests::test_detector_burst_boundary PASSED
tests/test_sim_unit.py::SimBridgeUnitTests::test_detector_port_scan_7_vs_8_and_cooldown PASSED
tests/test_sim_unit.py::SimBridgeUnitTests::test_markov_rows_sum_to_one_and_weighted_random_deterministic PASSED
tests/test_sim_unit.py::SimBridgeUnitTests::test_multi_stage_sequence PASSED
tests/test_sim_unit.py::SimBridgeUnitTests::test_risk_integration_boost_and_seam_and_seq_and_sqlite_persistence PASSED
tests/test_sim_contract_regression.py::test_preexisting_api_regressions PASSED
tests/test_sim_contract_regression.py::test_sim_api_contract_and_error_handling PASSED
tests/test_sim_contract_regression.py::test_websocket_monotonic_seq_and_events PASSED
tests/test_sim_integration_fault.py::test_three_device_end_to_end_pipeline PASSED
tests/test_sim_integration_fault.py::test_five_run_recon_detection_latency PASSED
tests/test_sim_integration_fault.py::test_fault_injection_resilience PASSED
tests/test_lab_sync_diagnostics.py::test_three_app_preflight_doctor_and_counter_sync PASSED
tests/test_lab_sync_diagnostics.py::test_wrong_engine_url_connection_doctor_and_counter_separation PASSED
tests/test_lab_sync_diagnostics.py::test_companion_ui_doctor_sound_and_localstorage_migration PASSED
tests/test_launcher.py::LauncherLifecycleTests::test_start_stack_readiness_attach_and_clean_stop PASSED
tests/test_sim_frontend_playwright.py::test_frontend_full_live_lab_flow_and_responsiveness TWO_TAB_CONVERGENCE_S=0.084
PASSED
======================= 16 passed in 161.58s (0:02:41) ========================
```

### Failure Classification (`verify_all_comprehensive.py`)
- **Failed Checks (11 in Section 6 + 1 warning in Section 7)**: `[FAIL] GET /health ... HTTP 400 Bad Request` across all 11 API health checks targeting `http://127.0.0.1:8000` via `urllib.request.urlopen`.
- **Classification**: **Environment / Standalone-Invocation Condition** (NOT a code bug). First, `verify_all_comprehensive.py` assumes an already-running backend on port `8000`; second, `urllib.request` honors the sandbox/system HTTP proxy environment which rejects direct loopback `127.0.0.1:8000` with HTTP 400 (`ProxyRejected`). Live FastAPI contract & integration tests using `requests.Session(trust_env=False)` passed cleanly (`16 passed` in `pytest_main_tests.log`).

---

## 3. Deviations & Honest Limitations

1. **Split Python Environment**: The repository virtual environment (`.\venv\Scripts\python.exe`, Python 3.14.3) includes all ML/FastAPI packages and `pyyaml 6.0.3`, but does **not** have `pytest` installed; all `pytest` suites ran under system Python (`C:\Users\Rahul Gore\AppData\Local\Python\bin\python.exe`, `pytest 9.1.1`) which lacks `pyyaml` and requires `-s` on Windows due to Playwright `_greenlet` stream capture. `config/lab.yaml` parsing was verified directly via `.\venv\Scripts\python.exe`.
2. **Vite Chunk Size Advisory**: `npm.cmd run build` succeeded (`0` exit) with a standard Vite advisory that bundle `index-bC6gweTh.js` (`1,216.52 kB`) exceeds the default `500 kB` chunk threshold.
3. **Single-Machine Verification Only (S0 Constraint)**: All baseline end-to-end and companion tests in S0 executed on a single Windows host over loopback (`127.0.0.1`) or in-process `TestClient` mock transport. Multi-PC Wi-Fi/hotspot subnet routing, inter-host Windows Firewall rules, and physical LAN latency could not be verified on this single machine and remain deferred to S1/S7.
