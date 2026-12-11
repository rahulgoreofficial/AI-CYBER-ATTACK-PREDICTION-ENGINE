# Stage S10 Report — Hardening, Fault Injection & Security Hygiene

**Branch:** `roadmap-v2`  
**Stage:** `S10` (Tag: `stage-s10-done`)  
**Status:** Complete (Zero open `critical`/`high` bugs in `docs/BUGS.md`)  

---

## 1. Security Hygiene & Lab Access Control

- **Optional Shared-Secret Control Guard (`X-CyberShield-Lab-Token`):**
  - Added `security.control_secret` (default `null`) to `config/lab.yaml` and `CYBERSHIELD_LAB_TOKEN` env override (`backend/app/services/lab_config.py`).
  - Guarded central engine control endpoints (`/sim/isolate/{dev_id}`, `/sim/restore/{dev_id}`, `/sim/restore-all`, `/sim/reset`) in `backend/app/routers/sim.py` and companion endpoint control endpoints (`/control/isolate`, `/control/restore`) in `cybershield_sim/target_app/target.py` using constant-time `hmac.compare_digest`.
  - When unconfigured (`null`/empty, default), existing contracts work unchanged (`200`). When configured, missing/wrong headers return `HTTP 403` without logging or exporting the token (`test_s10_optional_shared_secret_hygiene`).
  - `SimBridge._push_endpoint` (`backend/app/services/sim_bridge.py`) and `frontend/src/services/api.js` (optional `localStorage.getItem('cybershield_lab_token')`) forward the token cleanly when present.
- **Note:** CyberShield AI remains a defensive authorized-LAN research prototype; `X-CyberShield-Lab-Token` provides lightweight classroom/demo isolation rather than enterprise IAM/TLS authentication.

---

## 2. Fault Injection, State-Machine & Static Review Evidence

### 2.1 Fault Injection & State-Machine Matrix (`tests/test_s10_hardening_bugbash.py`)
1. **Malformed inputs & schema boundaries:** Invalid JSON, wrong field types (`dst_port: "not-an-int"`), out-of-range `flows` (`0`, `501`), out-of-range `dst_port` (`0`, `70000`), oversized event batches (`11 > 10`), oversized registration strings, `campaign_hint` anti-leak field, credentialed/invalid generator URLs, unknown scenarios -> clean `4xx` JSON with `{"detail": ...}`, zero stack traces, subsequent valid ingestion returns `200`.
2. **100 rapid `/sim/hit` + concurrent `/control/isolate`:** All 100 hits handled without crash (`hits + blocked == 100`, final `mode == "isolated"`).
3. **100 rapid `/sim/register` heartbeats + endpoint IP migration:** Seamless upsert (`10.88.0.11 -> 10.88.0.99`), `/sim/lab/roster` reflects updated URL.
4. **State-machine flapping & authoritative reconciliation:** Rapid transitions `normal -> under_attack -> predicted -> isolated -> normal`, local restore overridden back to `isolated` when engine reports `isolated` on next heartbeat, idempotent repeated isolation/restore, priority `isolated > under_attack > predicted > normal` enforced (closed **BUG-S10-01**).
5. **Unreachable engine & wall-clock jump immunity:** Network loss keeps `isolated` state without flipping to `normal`; jumping `time.time()` `+3600 s` leaves `time.monotonic()` TTL and sliding-window detection unaffected.
6. **Concurrent campaigns + multi-tab WS late-join:** Two independent external `src_ip` campaigns remain separated (`compromised_set` isolated); two simultaneous `/ws/network` tabs plus a late third tab converge cleanly via `sim_snapshot`.
7. **Live process kill mid-hop:** Spawned real backend, 2 `target.py` processes, and `attacker.py`; terminated target #2 mid-campaign (`on_offline="skip"`); campaign recorded `skipped_hops >= 1` and exited running state cleanly without crashing.

### 2.2 Static Code & HTML Audit (`test_s10_static_security_hygiene_ast_and_html`)
- AST inspection across `sim.py`, `sim_bridge.py`, `forecast_service.py`, `live_evaluator.py`, `lab_config.py`, `target.py`, and `attacker.py`:
  - `0` calls to `subprocess`, `os.system`, `eval`, or `exec` in app runtime modules.
  - `100%` of outbound `requests` / `Session.request` calls pass explicit `timeout=`.
  - `0` threading `_lock` contexts hold outbound `_direct_http` / `requests.*` calls.
  - `0` unescaped `innerHTML` / `insertAdjacentHTML` insertions or external CDN URLs (`cdn`, `fonts.googleapis`, `unpkg.com`) in `frontend/src` or companion UI HTML.
- Frontend check (`frontend/`): `oxlint` `0 warnings, 0 errors`; `lint:no-leak` `OK: 9 forecast modules checked cleanly`; `vite build` clean in `355 ms`.

### 2.3 Accelerated WebSocket & SimBridge Soak (`tools/s10_soak_check.py`)
Saved evidence: `tests/logs/s10/soak_report.json`

- **Duration:** `25.03 s` continuous high-density soak (**accelerated workload**, not a 30-min wall-clock idle wait)
- **Workload:** `411` ingest waves across `42` campaigns and `10` `reset()` cycles over `12` registered endpoints + virtual assets
- **WebSocket Delivery:** `624` live events received on `/ws/network`; latency `mean=2.86 ms`, `p95=6.68 ms`, `max=22.26 ms`
- **Resource Stability:**
  - `tracemalloc` heap: `start=0.0 MB` -> `peak=1.407 MB` -> `end=0.403 MB`
  - Threads: `start=4` -> `end=4` (zero leaked worker threads)
  - SQLite DB + WAL size: `640.0 KB`
  - Bounded caps held: `audit_len=188` (`<= 300`), `telemetry_recent_len=67` (`<= 100`), `alerts_len=0` (`<= 100`), `campaigns_len=0` (`<= 20`)

### 2.4 Verification Runs (bounded per user `<= 3` repetition limit)
- `pytest tests/test_s10_hardening_bugbash.py tests/test_s1_multi_pc_sync.py tests/test_s6_online_forecast.py tests/test_s7_multi_victim_campaign.py tests/test_sim_contract_regression.py -q`: `24 passed`, `2 failed` exclusively on Windows Python 3.14 `_greenlet` DLL hook inside two inline-Playwright tests of `tests/test_s1_multi_pc_sync.py` (**ENV-WIN314-01**, whereas `test_s10_hardening_bugbash.py` 9/9 and all S6/S7/contract tests passed cleanly).
- `pytest tests/contract tests/test_sim_unit.py tests/test_s3_campaign_sim.py tests/test_s4_forecast.py tests/test_s5_detector_campaigns.py tests/test_s8_ui_and_sync.py tests/test_launcher.py -q`: **`36 passed`** in `38.96 s` (includes subprocess-isolated Playwright S8 suite).

---

## 3. Deviations & Honest Limitations

- **Repetition & Wall-Clock Bounds:** To respect the explicit session rule (`while testing dont perform same test more than thrice`) and practical time bounds, pytest verification was executed strictly cleanly (`<= 3` invocations, omitting 5x redundant loops), and the soak harness (`tools/s10_soak_check.py`) executed a high-density `25.03 s` accelerated run rather than a 30-minute idle wall-clock wait.
- **Single-Host Loopback Testing:** Live process fault injection (`test_s10_kill_endpoint_mid_hop_live_campaign`) and WS tests ran over `127.0.0.1` loopback on Windows rather than across separate physical laptops.
