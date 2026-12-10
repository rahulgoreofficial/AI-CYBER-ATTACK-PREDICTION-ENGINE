# CyberShield AI — Known Issues Ledger (Stage S0 Baseline)

> Verified directly against repository source files at Stage S0 (before any roadmap-v2 runtime edits).

| ID | Issue | S0 Status | Evidence (`file:line`) | Impact | Target Stage |
|---|---|---|---|---|---|
| **G1** | Multi-PC connectivity & endpoint roster discovery | **Confirmed** | `backend/app/routers/sim.py` (no `/sim/lab/roster`, returns `404`); `cybershield_sim/attacker_app/attacker.py:1181` & `static/index.html:1877` (manual `--victim` / `http://127.0.0.1:9001` default); `cybershield_sim/target_app/target.py:129-143` (`detect_local_ip` connects toward `8.8.8.8:80` instead of engine host interface) | Generator cannot auto-discover online endpoints from engine; multi-NIC/hotspot setups risk advertising a non-engine subnet IP | **S1** |
| **G2** | Forecast always picks the same virtual node (`ROUTER-01`) | **Confirmed** | `backend/app/services/sim_bridge.py:160-195` (`compute_markov_transitions` computes static `proximity * criticality`); `config/sim_topology.json` (`ROUTER-01` criticality `0.90`, workstation attachment weight `0.75`); `sim_bridge.py:695-705` (deterministic max in `markov` mode) | Attacking any workstation endpoint deterministically predicts `ROUTER-01` every run regardless of scenario | **S3 / S4** |
| **G3** | Forecaster ignores attacker & telemetry behavior | **Confirmed** | `backend/app/services/sim_bridge.py:670-721` (`_compute_forecast_locked` receives only scalar `intensity` and reads candidate node static metadata without inspecting `self._events_window`, target `dst_port` sets, cadence, or active pattern) | `PORT_SCAN_PATTERN` vs `HIGH_RATE_BURST` vs targeted `3306`/`5432`/`443` traffic produces identical candidate distributions | **S3 / S4** |
| **G5** | Predicted Targets panel static in some modes | **Confirmed (Partial)** | `frontend/src/pages/Dashboard.jsx:302-323` (`autoStream` 6 s poll passes `window_id = null` for `campus` and `lan`); `backend/app/services/prediction_service.py:261-265` (`window_id=None` pins to constant `store.get_latest_window_id()`); `lan_service.py` (scores fixed unless ARP devices/alerts change, hardcoded `inference_ms: 7.42`) | In `Enterprise Simulation (21 Nodes)` (`campus`) and idle `lan` mode, 6 s auto-stream refreshes identical predictions (`PredictionPanel.jsx:13-33` shows no change); `'sim'` mode updates dynamically | **S7 / UX** |
| **G9** | Companion sound default ON & inconsistent telemetry/hit counters | **Not Reproduced (Resolved in Baseline)** | `cybershield_sim/attacker_app/static/index.html:773, 1871` (`Sound: OFF`, `safeGetLS(...) === "1"`); `cybershield_sim/target_app/static/index.html:1114, 1141, 1926-1929` (default `false`); `attacker.py:424-430` & `attacker_app/static/index.html:911-925` (`Records sent to engine (HTTP 2xx)`, `Records failed`, `Hits accepted / refused (isolated)`) | Resolved on current baseline; only browsers with cached `localStorage === "1"` stay ON | Closed (prior fix verified) |

---

## Detailed Notes on Seeded Issues

### G1 — Multi-PC Connectivity (`Confirmed`)
1. `GET /sim/lab/roster` does not exist in `backend/app/routers/sim.py`, so `attacker.py` cannot list active/online monitored endpoints registered with the engine and must rely on manual `victim_url` entry or `--victim` CLI flag (`attacker.py:1181`).
2. `detect_local_ip()` in `target.py:129-143`, `attacker.py`, and `sim_bridge.py:105-118` probes UDP `"8.8.8.8":80` rather than inspecting the socket local address toward the configured `--engine` IP. When a Windows laptop has both Wi-Fi and mobile hotspot/VPN/VirtualBox adapters, the default IP can diverge from the lab subnet. (`--public-ip` exists, while `--advertise-ip` alias is not yet implemented.)

### G2 & G3 — Static Markov Prioritization & Behavior-Agnostic Forecast (`Confirmed`)
- In `sim_bridge.py:160-194`, `compute_markov_transitions()` calculates transition weights strictly from static topology proximity and candidate `criticality`.
- `_compute_forecast_locked()` (`sim_bridge.py:670-721`) never queries `self._events_window` or signature metadata (`dst_port` sets, `HIGH_RATE_BURST` vs `PORT_SCAN_PATTERN`, port-to-role service affinity, or multi-stage sequence state) to modulate transition probabilities or candidate risk.
- Consequently, every incident starting at a `workstation` ranks `ROUTER-01` `#1` deterministically.

### G5 — Predicted Targets Panel Static in `campus` & Idle `lan` Modes (`Confirmed — Partial`)
- In `sim` mode, `Dashboard.jsx:230-249` re-fetches `/api/network`, `/api/risk`, and `/api/predictions` whenever `simState` updates from `/ws/network`.
- In `campus` mode (`Enterprise Simulation (21 Nodes)`), `Dashboard.jsx:305-320` polls every `6000 ms` with `window_id = null`, which always queries `store.get_latest_window_id()` (`prediction_service.py:263`). As a result, auto-stream ticks produce identical top-K predictions indefinitely.

### G9 — Sound Default & Counter Separation (`Not Reproduced / Already Resolved`)
- Inspected directly in S0: both companion UIs initialize `soundOn` to `false` unless explicitly saved as `"1"` in `localStorage`, and the generator separates `records_sent_ok` (`HTTP 2xx`), `records_failed`, `hits_accepted`, and `hits_blocked`.

### S0 Environment & Repository Constraints Observed
- **Sandbox Git ACL**: Creating branch `roadmap-v2` inside sandbox failed with `Unable to create '.../.git/refs/heads/roadmap-v2.lock': Permission denied` (requires user/unsandboxed approval for git writes).
- **Split Python Environment**: `.\venv\Scripts\python.exe` has ML/FastAPI/PyYAML but lacks `pytest`; system Python has `pytest 9.1.1` & `playwright` (needs `-s` on Windows) but lacks `pyyaml`.
