# Stage S7 Report — Multi-Victim Scripted Campaign & Endpoint Synchronization

**Branch**: `roadmap-v2`  
**Stage Tag**: `stage-s7-done`

## Summary of Changes

1. **Multi-Victim Campaign Engine ([cybershield_sim/attacker_app/attacker.py](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/attacker.py))**:
   - Enforced target selectability to verified online & reachable endpoints (`selectable = online and reachable_from_generator`); refused offline roster targets cleanly with HTTP `400`.
   - Added `CampaignStartRequest` & endpoints `POST /api/campaign/start`, `POST /api/campaign/pause`, `POST /api/campaign/resume`, and `POST /api/campaign/skip` alongside existing `/api/start` and `/api/stop`.
   - Implemented `_softmax_policy_route(...)` supporting seeded stochastic route planning across `vuln_greedy`, `proximity_first`, `crit_seeking`, `mixture`, and `uniform_random` (matching `research/campaign_sim/policies.py` over generator-local role/subnet priors without reading engine risk or ledger state) plus `explicit_list`.
   - Implemented `_run_campaign_loop(...)`:
     - Keeps `planned_route` strictly operator-only in `/api/state` and never sends `planned_route`, `explicit_route`, `route_policy`, `campaign_hint`, or `seed` to the Engine.
     - Emits exactly one `POST /sim/eval/hop` (`{campaign_id, from, to}`) strictly at the moment a pivot hop starts (never pre-seeded earlier), and enforces the combined `<= 2 req/s` cap across all Engine requests (`_ingest_times`) and active Victim hits (`_hit_times`).
     - Emits role-appropriate synthetic ports, mixed sequential/random ordering controlled by `stealth`, jittered `tempo`, pre-hop internal probing records, and lateral-style telemetry (`origin="internal"`, `src_ip=<previous_endpoint_ip>`), directing `/sim/hit` strictly to the single active hop endpoint.
     - Supports live `pause`/`resume`, hop `skip`, rapid `stop` abort, and resilient mid-hop offline handling (`on_offline="skip" | "reroute"`).

2. **Generator Campaign Script UI ([cybershield_sim/attacker_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/static/index.html))**:
   - Added `Single Scenario` / `Campaign Script` mode tabs preserving all existing Single-Scenario controls and responsive glassmorphism layout.
   - Added `Policy`, `Seed`, `Hops`, `Dwell (s)`, `Tempo`, `Stealth`, `On Offline`, `Explicit Order`, `Launch Campaign`, `Pause`/`Resume`, `Skip`, selectable roster pool indicators (offline/unreachable endpoints disabled), and operator-only hop route badges using safe `textContent` DOM nodes (zero `innerHTML`).

3. **Endpoint Stage Synchronization ([cybershield_sim/target_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/static/index.html))**:
   - Updated [cybershield_sim/target_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/static/index.html) stage-aware activity panel visibility so `Lateral`, `Collection`, `Persistence`, and `Exfiltration` stages update live alongside early-warning `predicted` overlays, `isolated` containment shields, `hits`/`blocked` counters, and `last_contact` diagnostics.

4. **End-to-End Multi-Endpoint Tests ([tests/test_s7_multi_victim_campaign.py](file:///c:/EDI/Sem%203/antitry1/tests/test_s7_multi_victim_campaign.py))**:
   - Verified zero planned-route leakage, <= 2 req/s sliding-window rate cap across all Engine and Victim calls, strict hop-start `/sim/eval/hop` emission, internal lateral telemetry lineage, live 5-process synchronization (`1 Engine + 3 Endpoints + 1 Attacker`) within `1.0 s` across 3 hops, pause/resume, skip, abort, offline/unselectable refusal (`400`), mid-hop `skip`/`reroute` resilience, and Target pre-Engine startup recovery.

## Verification Output Summary

- `"C:\Users\Rahul Gore\AppData\Local\Python\bin\python.exe" -m pytest tests\test_s7_multi_victim_campaign.py tests\contract\ cybershield_sim\tests\test_contract.py -v` -> **`20 passed` in 45.38s** (saved in `tests/logs/s7/pytest_s7.log`).
- Static DOM/CDN/safety verification across companion apps (`cybershield_sim/attacker_app/` and `cybershield_sim/target_app/`) -> passed (`STATIC_CHECKS_OK`, saved in `tests/logs/s7/static_checks.log`).
- Frontend `npm run lint` (`oxlint`), `npm run lint:no-leak` (`tools/check_no_leak.py`), and `npm run build` (`vite build`) -> passed (`0 warnings, 0 errors`).

## Evidence Paths
- `tests/logs/s7/pytest_s7.log`
- `tests/logs/s7/static_checks.log`
- `tests/logs/s7_engine.log`
- `tests/logs/s7_attacker.log`
- `tests/logs/s7_target_EP-ALPHA.log`
- `tests/logs/s7_target_EP-BETA.log`
- `tests/logs/s7_target_EP-GAMMA.log`

## Single-Machine Verification Note & Limitations
- Multi-process 3-endpoint tests executed across distinct ephemeral loopback TCP ports on one Windows machine (`127.0.0.1`); real multi-PC Wi-Fi/hotspot firewall traversal, LAN ARP separation, and physical 4-PC operator viewing remain to be confirmed in the live physical lab topology.
- No wire contract routes were modified or removed.
