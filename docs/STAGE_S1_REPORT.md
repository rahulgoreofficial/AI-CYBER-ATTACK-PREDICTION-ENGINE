# CyberShield AI — Stage S1 Completion Report

> **Stage**: S1 — Fix multi-PC connectivity and discovery  
> **Branch**: `roadmap-v2`  
> **Tag**: `stage-s1-done`

---

## 1. Root Causes Confirmed & Fixes Implemented

Full diagnosis with baseline reproduction output was recorded prior to edits in [docs/MULTI_PC_DIAGNOSIS.md](file:///c:/EDI/Sem%203/antitry1/docs/MULTI_PC_DIAGNOSIS.md). Summary of code changes:

1. **Shared Route IP Selection, IP Classification & Lab Config Loader**
   - [backend/app/services/lab_config.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/lab_config.py): Added `detect_ip_toward()` (UDP `connect` toward the configured engine host:port without transmitting packets), `enumerate_lan_ips()`, `classify_ip_warning()` (warning on loopback with remote engine, link-local `169.254.x.x`, VirtualBox/Docker `192.168.56.x`/`192.168.99.x`, and `172.16-31.x.x`), and zero-dependency `load_lab_config()`.
2. **Engine Roster, Reach-Back Verification & LAN Startup Printing**
   - [backend/app/services/sim_bridge.py](file:///c:/EDI/Sem%203/antitry1/backend/app/services/sim_bridge.py) & [backend/app/routers/sim.py](file:///c:/EDI/Sem%203/antitry1/backend/app/routers/sim.py): Added `GET /sim/lab/roster` returning only active online endpoints (`{id, name, role, url, ip, last_seen, online, reachable_from_engine, reach_error, reach_warning, reach_rtt_ms, reach_checked_at}`) with zero risk or criticality fields.
   - Added immediate asynchronous `GET {url}/status` reach-back probe on `/sim/register` plus periodic 10 s re-verification outside `self._lock`. Unreachable targets trigger explicit `reachability_warnings` (e.g., `"PC-03 registered but the engine cannot reach ... Check firewall or advertised IP."`) and audit events.
   - Stale expiry (> 10 s without heartbeat) removes offline endpoints from `/sim/lab/roster`, active Markov candidates, and `/api/predictions?source=sim`.
   - [backend/app/main.py](file:///c:/EDI/Sem%203/antitry1/backend/app/main.py): Prints every detected non-loopback LAN URL at startup alongside `/sim/*`.
3. **Monitored Endpoint (`target_app`) Hardening & Connection Doctor**
   - [cybershield_sim/target_app/target.py](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/target.py) & [cybershield_sim/target_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/static/index.html):
     - Removed silent loopback `--engine` default; requires `--engine`, `CYBERSHIELD_ENGINE_URL`, or saved `.target_settings.json`, refusing silent loopback mismatches.
     - Added `--advertise-ip` (alias `--public-ip`) routed toward engine host, `2 s` connect / `3 s` read timeouts on shared `requests.Session(trust_env=False)`, `1.5 s` heartbeat cadence with `(1.0, 1.0, 2.0, 2.0, 5.0)` backoff, and optional `--announce` (off by default) UDP JSON broadcast every `3 s` on `--announce-port 9099`.
     - Prints `Engine: <url> reachable|NOT reachable: <reason>` and all LAN URLs at startup. Tracks `last_contact` and `last_attacker_contact` (`ip`, `kind`, `ts`) rendered in the Connection Doctor UI (`X-Target-UI: 1` skips UI self-poll overwrite).
4. **Telemetry Generator (`attacker_app`) Roster Discovery & Reachability Matrix**
   - [cybershield_sim/attacker_app/attacker.py](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/attacker.py) & [cybershield_sim/attacker_app/static/index.html](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/static/index.html):
     - Removed silent loopback `--engine` and `--victim` defaults; added `--advertise-ip`, optional `--listen-announce` (off by default), and concurrent 2 s `/sim/lab/roster` polling + `ThreadPoolExecutor` direct `GET {url}/status` handshake verification.
     - Renders selectable endpoint cards with two-way Reachability Matrix (`Eng->Ep` & `Gen->Ep` OK/FAIL with exact failure reasons), retains **"Add endpoint by URL"** manual fallback with `sim_demo_victim` handshake enforcement, and surfaces Generator Advertised IP + warnings inside Connection Doctor.
5. **Main Dashboard UI Connection Doctor & Warnings**
   - [frontend/src/services/api.js](file:///c:/EDI/Sem%203/antitry1/frontend/src/services/api.js), [frontend/src/components/Header.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/Header.jsx), [frontend/src/App.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/App.jsx), [frontend/src/components/LiveIncidentPage.jsx](file:///c:/EDI/Sem%203/antitry1/frontend/src/components/LiveIncidentPage.jsx): Added `pingSimEngine()`, `fetchSimRoster()`, global/page reach-back warnings, and an interactive **Connection Doctor** panel with per-endpoint reachability summary and live **Test connection** probe.
6. **Diagnostic Tooling, Documentation & Proof Suite**
   - Added [tools/lab_doctor.py](file:///c:/EDI/Sem%203/antitry1/tools/lab_doctor.py) (`ProxyHandler({})` direct opener).
   - Updated [README.md](file:///c:/EDI/Sem%203/antitry1/README.md) with **"Running on 4-5 PCs"**, Private-profile Windows Firewall PowerShell commands, hotspot/client-isolation tips, and troubleshooting table; updated launcher banner hints in [run_attacker.bat](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/run_attacker.bat), [run_attacker.sh](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/attacker_app/run_attacker.sh), [run_target.bat](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/run_target.bat), and [run_target.sh](file:///c:/EDI/Sem%203/antitry1/cybershield_sim/target_app/run_target.sh).
   - Updated [tests/contract/test_engine_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_engine_contract.py) and [tests/contract/test_generator_contract.py](file:///c:/EDI/Sem%203/antitry1/tests/contract/test_generator_contract.py); added [tests/test_s1_multi_pc_sync.py](file:///c:/EDI/Sem%203/antitry1/tests/test_s1_multi_pc_sync.py).

---

## 2. Verification Outputs (5 Consecutive Full-Suite Runs)

Full 5-iteration verification log saved to [tests/logs/s1/five_run_suite.log](file:///c:/EDI/Sem%203/antitry1/tests/logs/s1/five_run_suite.log) (`Duration: 24m14s`, exit code `0`):

| Iteration | `cybershield_sim/tests` (6 tests) | `main_tests` (`tests/contract/` + `tests/test_*.py`, 35 tests) | Total Iteration Time | Two-Tab WS Convergence |
|---|---|---|---|---|
| **1/5** | 6 passed (`72.14s`) | 35 passed | `290.8s` | `0.064s` |
| **2/5** | 6 passed (`72.75s`) | 35 passed | `292.3s` | `0.095s` |
| **3/5** | 6 passed (`72.58s`) | 35 passed | `287.0s` | `0.116s` |
| **4/5** | 6 passed (`71.77s`) | 35 passed | `288.3s` | `0.087s` |
| **5/5** | 6 passed (`73.33s`) | 35 passed | `291.4s` | `0.084s` |

```text
=== FIVE-RUN GATE: ITERATION 5/5 GREEN (291.4s) ===
ALL 5 CONSECUTIVE FULL-SUITE RUNS PASSED!
```

Additional Stage S1 checks run in this session:
- `cd frontend && npm.cmd run lint && npm.cmd run build`: `oxlint` (`0 warnings, 0 errors`, `33ms`); `vite build` (`345ms`, exit `0`).
- `.\venv\Scripts\python.exe tools/lab_doctor.py ips`: Exit `0`, reported `192.168.7.4 private LAN address (good candidate)`.
- Static DOM/CDN review across S1 modified files: `Static DOM/CDN findings: []` (zero `innerHTML`, zero external CDNs).

---

## 3. Deviations & Honest Limitations (Single-Machine Constraints)

1. **Multi-Address Simulation vs Physical Multi-PC LAN**: All integration, recovery, and negative tests in Stage S1 ran on one Windows host (`192.168.7.4` plus distinct loopback addresses `127.0.0.1`, `127.0.0.2`, `127.0.0.3` and distinct ports). Cross-PC physical Wi-Fi transmission, multi-NIC OS adapters on separate laptops, Windows Defender Firewall **Private** rule enforcement, and physical router AP/client isolation behavior could **not** be executed directly on this single machine.
2. **Heartbeat Interval Tuning**: Target heartbeat cadence is set to `1.5 s` (backoff `(1.0, 1.0, 2.0, 2.0, 5.0)` s) to satisfy both WinSock `~2 s` closed-port detection inside pre-existing `cybershield_sim/tests/test_e2e.py`'s `4 s` disconnect deadline and `<= 4 s` restart re-registration.

### Manual Multi-PC Verification Checklist (Run on 4–5 Real Laptops)
1. On **all laptops**: set Wi-Fi profile to **Private** (or use a phone hotspot with client isolation disabled) and run as Administrator:
   `New-NetFirewallRule -DisplayName "CyberShield Lab TCP" -Direction Inbound -Protocol TCP -LocalPort 8000,5173,9001,9002 -Profile Private -Action Allow`
2. On **PC1 (Engine)**: run `python tools/lab_doctor.py ips`, then start backend (`.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000`) and Vite (`cd frontend && npm run dev -- --host`).
3. On **PC3–PC5 (Endpoints)**: run `python tools/lab_doctor.py ips --toward <PC1_IP>` and start `target.py --engine http://<PC1_IP>:8000 --id PC-03 --name Finance-PC --role workstation --port 9001` (pass `--advertise-ip <WIFI_IP>` if a VPN/VirtualBox IP appears). Verify `Eng->Ep: reachable` on PC1's **Live Incident -> Connection Doctor**.
4. On **PC2 (Generator)**: run `attacker.py --engine http://<PC1_IP>:8000 --port 9002`, open `http://localhost:9002`, confirm all endpoint cards show `Eng->Ep: OK` and `Gen->Ep: OK`, and run `python tools/lab_doctor.py diagnose --engine http://<PC1_IP>:8000` to verify cross-host HTTP reachability.
