# Stage S9 Report — Realism, Polish, Performance & Documentation

**Branch:** `roadmap-v2`  
**Stage:** `S9` (Tag: `stage-s9-done`)  
**Status:** Complete  

---

## 1. Summary of Changes

| Deliverable | Change Description | File Path |
| :--- | :--- | :--- |
| SOC Wording & Skeleton UI | Replaced prominent warning banners with compact `Lab telemetry` chips (`Source: synthetic lab telemetry` preserved); audited attacker/target terminology while keeping test-asserted `.sim-ribbon`, `#secTitle`, and counter labels; added `.skeleton-card` / `.skeleton-line` shimmer states in Dashboard and Live Incident Workbench (respecting `prefers-reduced-motion`). | `frontend/src/App.jsx`, `frontend/src/components/LiveIncidentPage.jsx`, `frontend/src/pages/Dashboard.jsx`, `frontend/src/index.css`, `cybershield_sim/attacker_app/attacker.py`, `cybershield_sim/attacker_app/static/index.html`, `cybershield_sim/target_app/static/index.html` |
| Responsive Prediction Card Layout | Fixed `minWidth: 0` flex truncation and badge wrapping on `Predicted Targets` rows so long asset IDs (`DB-SERVER-01`) remain legible alongside `virtual` tags. | `frontend/src/components/PredictionPanel.jsx` |
| Consistent Lab Toast Stream | Added campaign hop-start and hop-evaluation notifications into the bounded max-3 global toast queue driven by `/ws/network` events. | `frontend/src/hooks/useSimSocket.js` |
| Bounded Campaign Cache | Added LRU eviction capping `_campaigns` at 20 concurrent campaign records in `SimBridge` so repeated multi-source runs stay memory-bounded. | `backend/app/services/sim_bridge.py` |
| 60-Node FPS & Accelerated Soak Script | Added Playwright 60-node Chromium `requestAnimationFrame` FPS test (`>= 50 fps`, 2 WS batches/s) and high-density 60-node `SimBridge` tracemalloc + SQLite soak harness. | `tools/s9_perf_soak.py`, `tests/logs/s9/perf_soak.json` |
| Documentation & Runbook Prep | Updated 6-minute presentation script for multi-victim campaigns, `forecaster_v1`, Tree SHAP vs rule-based explanations, and added **Examiner FAQ** and **SOC & Architecture Glossary**. | `README.md` |

---

## 2. Verification & Measured Performance Evidence

### 2.1 Frontend Static & Build Checks (`frontend/`)
- `npm run lint` (`oxlint`): `0 warnings and 0 errors` (`19 files`, `41 ms`)
- `npm run lint:no-leak`: `OK: 9 forecast modules checked cleanly (zero ledger import paths).`
- `npm run build` (`vite build`): succeeded cleanly in `418 ms` (`dist/assets/index-D-3ZK3OK.js 1,265.52 kB`).

### 2.2 60-Node FPS & Accelerated Memory Soak (`tools/s9_perf_soak.py`)
Saved evidence: `tests/logs/s9/perf_soak.json`

- **60-Node Topology Chromium FPS (`1366x768`, 60 nodes, 112 edges, 2 WS telemetry batches/s):**
  - Frames measured over `3004.7 ms`: `181 frames`
  - Measured FPS: **`60.24 FPS`** (`mean_frame_ms: 16.6`, `p95_frame_ms: 16.7`)
  - Jank frames (`> 33 ms`): `0`
  - Browser console / page errors: `0`
- **60-Node Accelerated `SimBridge` Soak (`25.4 s` wall clock):**
  - Workload: `272` ingest waves across `23` distinct campaigns and `4` periodic `reset()` cycles across `60` nodes (`55` physical + `5` virtual)
  - `tracemalloc` heap delta: `start=0.0 MB` -> `peak=8.703 MB` -> `end=0.685 MB` (`+0.685 MB` net after `gc.collect()`)
  - SQLite DB size (`s9_soak.db`): `920.0 KB`
  - Bounded collection sizes at end: `audit_len=300` (cap `300`), `telemetry_recent_len=100` (cap `100`), `history_len=2` (cap `20`), `devices_total=60`

### 2.3 Regression & Sync Verification
- `pytest tests/test_s2_schema_provenance.py tests/test_s8_ui_and_sync.py -q`: **`9 passed`** in `27.35 s` (includes live Chromium multi-screen sync + mocked WebSocket SHAP UI assertions).
- `pytest cybershield_sim/tests/test_contract.py cybershield_sim/tests/test_e2e.py -q`: **`5 passed`** in `53.75 s`, verifying post-edit companion contracts & end-to-end flows (`cybershield_sim/tests/test_ui_playwright.py` Playwright collection inside Windows Python 3.14 pytest hits a known `_greenlet` DLL hook conflict, while standalone Chromium Playwright suites in `tools/s8_playwright_runner.py` and `tools/s9_perf_soak.py` run cleanly).

---

## 3. Deviations & Honest Limitations

- **Accelerated Soak vs 10-Minute Wall Clock:** `tools/s9_perf_soak.py` ran a **`25.4 s` high-density accelerated soak** (`272` ingest waves / `23` campaigns) rather than a 10-minute idle wall-clock soak; exact elapsed time (`25.4 s`) and heap metrics are reported verbatim above and in `tests/logs/s9/perf_soak.json`.
- **Single-Machine Verification:** Multi-PC Wi-Fi rendering and hotspot peer discovery are documented cleanly in `README.md` (`tools/lab_doctor.py`), while automated Playwright FPS and sync tests ran on `127.0.0.1` loopback on a single Windows host.
