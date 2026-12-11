# Stage S2 Report — Telemetry Schema V2, Provenance, and Engine Hardening

**Branch:** `roadmap-v2`  
**Stage Tag:** `stage-s2-done`  
**Date:** 2026-04-10

---

## 1. Summary of Changes

1. **Telemetry Schema V2 Specification & Enforcement**
   - [docs/TELEMETRY_SCHEMA_V2.md](docs/TELEMETRY_SCHEMA_V2.md): Documented required V1 fields (`src_ip`, `dst_id`, `dst_port`, `flows`), optional V2 fields (`proto`, `bytes`, `duration_ms`, `tcp_flags` `{syn, rst, ack}`, `session_id`, `seq`, `origin` `"external" | "internal"`), explicit prohibition of `campaign_hint` (`422`), tolerance of benign unknown fields (`extra="ignore"`), boundary constraints (`flows 1..500`, `dst_port 1..65535`, max `10` events per request), provenance fields, and WebSocket/SQLite guarantees.
   - [backend/app/services/sim_bridge.py](backend/app/services/sim_bridge.py): Updated `TcpFlagsIn`, `IngestEvent`, `IngestIn`, `SimBridge.ingest()`, `get_state_locked()`, `_public_incident_locked()`, `export_audit_csv()`, and `export_incidents_json()` with V2 validation, `_assert_no_campaign_hint()` before field stripping, V2 attribute storage, and `"provenance": "lab_generated"`.
   - [cybershield_sim/mock_engine/mock_engine.py](cybershield_sim/mock_engine/mock_engine.py): Aligned standalone mock engine `/sim/ingest`, `/sim/state`, and `RequestValidationError` JSON handler to Schema V2.
   - [backend/app/main.py](backend/app/main.py): Enhanced `validation_exception_handler` to emit clean JSON `{"detail": ..., "errors": ...}` with zero Python tracebacks; verified immediate `sim_snapshot` push and `request_sim_snapshot` resynchronization on `/ws/network`.
   - [cybershield_sim/attacker_app/attacker.py](cybershield_sim/attacker_app/attacker.py): Updated `/sim/ingest` telemetry builder to emit full Schema V2 metadata (`proto`, `bytes`, `duration_ms`, `tcp_flags`, opaque `session_id` without scenario names, monotonic `seq`, `origin="external"`).

2. **Provenance UI & Stale Label Cleanup**
   - [backend/app/routers/sim.py](backend/app/routers/sim.py) & [frontend/src/services/api.js](frontend/src/services/api.js): Added `GET /sim/dataset-card` endpoint and `getSimDatasetCardUrl()` helper.
   - [frontend/src/components/Header.jsx](frontend/src/components/Header.jsx): Added compact `"Lab telemetry"` header chip and accessible Escape-closable `"About this data"` disclosure modal referencing `provenance: lab_generated` and linking to [docs/DATASET_CARD.md](docs/DATASET_CARD.md).
   - [cybershield_sim/attacker_app/static/index.html](cybershield_sim/attacker_app/static/index.html) & [cybershield_sim/target_app/static/index.html](cybershield_sim/target_app/static/index.html): Added compact `"Lab telemetry"` chips in both companion headers; standardized generator stats labels to `"Records sent to engine (2xx)"`, `"Records failed"`, `"Hits accepted by endpoint / Hits refused (isolated)"` while preserving sound OFF default persistence and readable `--name` device IDs.

3. **SQLite Migration Idempotency**
   - [backend/app/services/sim_bridge.py](backend/app/services/sim_bridge.py): Added `schema_migrations` version table (`v1_core_audit_and_incidents`, `v2_provenance_and_indexes`), idempotent `_table_columns` `PRAGMA table_info` column upgrades adding `provenance TEXT NOT NULL DEFAULT 'lab_generated'` to `audit_log` and `incident_history`, and non-destructive timestamp indexes.

4. **Tests Added / Updated**
   - [tests/test_s2_schema_provenance.py](tests/test_s2_schema_provenance.py): 6 tests covering V1 backward compatibility, V2 fields & normalization, `campaign_hint` rejection (`422`), `10` vs `11` batch limits, port/flow/negative bounds, malformed JSON (`422` without traceback), provenance across `/sim/state` & exports, V1->V2 SQLite migration idempotency, WebSocket `sim_snapshot` + monotonic `seq` across `POST /sim/reset` + gap recovery, companion V2 emission & counters, and UI source label assertions.
   - [tests/contract/test_engine_contract.py](tests/contract/test_engine_contract.py) & [tests/test_sim_contract_regression.py](tests/test_sim_contract_regression.py): Updated batch boundary tests from `51` -> `10`/`11` and split `19`-event unknown-dst test into two valid `<= 10` batches to reflect the Schema V2 request cap.

---

## 2. Contract & Behaviour Notes (Schema V2 Tightening)

- `/sim/ingest` batch limit tightened from `50` to `10` events per request (`config/lab.yaml: max_records_per_request: 10`); requests with `> 10` events or any `campaign_hint` field now return HTTP `422`.
- `/sim/export/audit.csv` appends column `provenance` (`ts,actor,action,target,result,detail,provenance`). `/sim/export/incidents.json` preserves its top-level JSON array shape while adding `"provenance": "lab_generated"` to every incident object.

---

## 3. Verification Output & Evidence Paths

- **Frontend Lint (`frontend`):** `oxlint` — `Found 0 warnings and 0 errors.` -> [tests/logs/s2/frontend_lint.log](tests/logs/s2/frontend_lint.log)
- **Frontend Build (`frontend`):** `vite build` — `built in 356ms` -> [tests/logs/s2/frontend_build.log](tests/logs/s2/frontend_build.log)
- **Stage S2 + Contract Suite (`pytest tests\test_s2_schema_provenance.py tests\contract\ -v`):** `19 passed in 4.18s` -> [tests/logs/s2/pytest_s2_and_contract.log](tests/logs/s2/pytest_s2_and_contract.log)
- **Companion Suite (`pytest cybershield_sim\tests -s -v`):** `6 passed in 70.56s` -> [tests/logs/s2/pytest_cybershield_sim.log](tests/logs/s2/pytest_cybershield_sim.log)
- **Full Main + Playwright + Contract Suite (`pytest tests\test_sim_unit.py ... tests\contract\ -s -v`):** `41 passed in 221.87s` -> [tests/logs/s2/pytest_main_suite.log](tests/logs/s2/pytest_main_suite.log)

---

## 4. Known Limitations & Single-Machine Verification Note

- Multi-PC execution continues to be simulated via loopback / dual local addresses on one Windows host (physical LAN verification steps remain documented in [README.md](README.md)).
- Global Python (`3.14`) encounters a Windows DLL load issue unpickling `sklearn` models directly in-process when `data_loader.load_all()` runs under Global Python; unit WebSocket tests stub `get_data_store` / `get_scanner` while full `live_backend` regression tests launch Uvicorn via `.\venv\Scripts\python.exe`.
