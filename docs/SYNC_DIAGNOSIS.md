# CyberShield AI — 3-Device Lab Synchronisation Diagnosis (`H1`–`H6`)

**Date:** 2026-12-06  
**Workspace:** `c:\EDI\Sem 3\antitry1` (Main FastAPI Backend + React/Vite Dashboard + `cybershield_sim` Monitored Endpoint `:9001` & Synthetic Telemetry Generator `:9002`)

---

## Summary of Observed Symptoms vs Confirmed Root Causes

| Observed Symptom | Confirmed Cause (`file:line`) | Hypothesis |
| :--- | :--- | :---: |
| Generator `Engine URL` opens as `http://127.0.0.1:8100`; logs `Engine unreachable (ConnectTimeout)` after `~2.002 s`; telemetry rows show `HTTP err` | Stale port `8100` hardcoded in `attacker.py:692,814`, `target.py:288,403`, `attacker_app/static/index.html:1762` (matching `mock_engine.py:396`), while real backend runs on `:8000` (`start guide.txt:4`, `launcher.py`). Windows closed-port TCP SYN wait matches 2.0 s `ConnectTimeout`. | **H1 / H4** |
| Generator shows `Events Sent: 0` while `Accepted / Blocked: 17 / 0` | `#statEvents` counts only HTTP 2xx `/sim/ingest` engine records (`attacker.py:556`), whereas `#statHits` counts `/sim/hit` endpoint deliveries (`attacker.py:586`); failed engine sends (`events_failed`) were neither counted nor separated visually. | **H1 / H5** |
| Main dashboard shows `Endpoints online (0)`, `Generator: 0.0 records/s`; Endpoint shows `Engine: engine not reachable` | Endpoint defaults to `--engine http://127.0.0.1:8100` (`target.py:288,403`), so `/sim/register` heartbeats timed out against closed `:8100` while main backend was on `:8000`. Additionally, `GET /sim/ping` returned `404 Not Found` (no startup preflight/diagnostics). | **H1 / H3** |
| Cross-machine / proxy failure risk | `start guide.txt:4` invokes `uvicorn ... --port 8000` without `--host 0.0.0.0`; environment `http_proxy`/`https_proxy=http://127.0.0.1:63061` intercepts localhost traffic with `HTTP 400 Direct IP access is not allowed` unless `Session.trust_env = False` is enforced. | **H2 / H4** |
| Hard-to-match Endpoint Device ID (`target-workstation-192-168-7-6-9001`) | `target.py:93` auto-generates `target-{role}-{ip}-{port}` with no `--id` override option for clean human-readable IDs (`PC-DEMO-01`). | **H5** |
| Sound toggle showing `ON` across reloads | Both `static/index.html` files initialize `soundOn = false` when storage is clear (`attacker:1761`, `target:1816`), though persisted `"1"` in `localStorage` from an earlier click keeps `ON` across sessions (`cybershield_atk_sound` / `cybershield_target_sound`). | **UI State** |

---

## Hypothesis-by-Hypothesis Reproduction Evidence

All commands below were run **prior to any code modifications** using `diag_h1_h6.py` against live processes spawned with default startup arguments:
- Main backend: `.\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000`
- Target endpoint (default `--engine`): `.\venv\Scripts\python.exe cybershield_sim\target_app\target.py --port 9001`
- Attacker generator (default `--engine`): `.\venv\Scripts\python.exe cybershield_sim\attacker_app\attacker.py --port 9002`

### H1 — Wrong / Inconsistent Engine URL & Port (`CONFIRMED PRIMARY ROOT CAUSE`)
Source grep results before edits:
```text
cybershield_sim\attacker_app\attacker.py:692:            default_engine="http://127.0.0.1:8100",
cybershield_sim\attacker_app\attacker.py:814:    parser.add_argument("--engine", default="http://127.0.0.1:8100", help="Default engine URL in UI")
cybershield_sim\attacker_app\static\index.html:1762:      dom.engineUrlInput.value = safeGetLS("cybershield_engine_url") || "http://127.0.0.1:8100";
cybershield_sim\target_app\target.py:288:            engine_url="http://127.0.0.1:8100",
cybershield_sim\target_app\target.py:403:    parser.add_argument("--engine", default="http://127.0.0.1:8100", help="Engine base URL (default http://127.0.0.1:8100)")
cybershield_sim\mock_engine\mock_engine.py:396:    parser.add_argument("--port", type=int, default=8100, help="Bind port (default 8100)")
start guide.txt:4: .\venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --port 8000
```

Live reproduction output under default companion startup while main backend ran on `:8000`:
```text
target UP: {"sim_demo_victim":true,"device_id":"target-workstation-192-168-7-6-9001","name":"Demo-Target-Mind-Flayer","role":"workstation","ip":"192.168.7.6","mode":"normal","engine_connected":false,"hits":0,"blocked":0,"engine_url":"http://127.0.0.1:8100",...}
attacker UP: {"src_ip":"192.168.7.6","default_engine":"http://127.0.0.1:8100","default_victim":"http://127.0.0.1:9001"}

H1 Target default engine_url=http://127.0.0.1:8100 connected=False device_id=target-workstation-192-168-7-6-9001
H1 Backend registered non-virtual devices under default launch: []
H1 Reproduced Attacker state: {
  "events_sent": 0,
  "hits_accepted": 1,
  "hits_blocked": 0,
  "telemetry": [
    {
      "ts": 1796567192.6909027,
      "port": 21,
      "flows": 1,
      "status": "err",
      "hit_status": 200
    }
  ],
  "log_tail": [
    {"level": "info", "msg": "[init] Handshake verified: target-workstation-192-168-7-6-9001 (192.168.7.6, role=workstation)"},
    {"level": "info", "msg": "[init] Launching simulated scenario 'recon_scan' (normal rate, capped <= 2 req/s)"},
    {"level": "warn", "msg": "[!] Engine unreachable (ConnectTimeout), continuing"},
    {"level": "info", "msg": "[probe] 192.168.7.6:21 -> filtered (simulated)"}
  ]
}
H1 Target /status after run: {"mode": "under_attack", "hits": 1, "blocked": 0, "scenario": "recon_scan", "engine_connected": false}
```

### H2 — Main Backend Reachability / Bind Host (`PARTIALLY CONTRIBUTING`)
When started with `--host 0.0.0.0 --port 8000`:
```text
H2 backend reachability via loopback (127.0.0.1:8000): HTTP 200
H2 backend reachability via LAN IP (192.168.7.6:8000): HTTP 200
```
No local firewall block prevented `127.0.0.1:8000` or `192.168.7.6:8000`, **but** `start guide.txt:4` omitted `--host 0.0.0.0` (so manual CLI runs bind only to `127.0.0.1`, blocking remote LAN laptops).

### H3 — `/sim` Router Mounting & `/sim/ping` (`ROUTE OK, /sim/ping MISSING`)
```text
H3 /sim paths in /openapi.json (11): ['/sim/config', '/sim/export/audit.csv', '/sim/export/incidents.json', '/sim/ingest', '/sim/isolate/{dev_id}', '/sim/register', '/sim/reset', '/sim/restore-all', '/sim/restore/{dev_id}', '/sim/state', '/sim/verify/{dev_id}']
H3 GET /sim/state -> HTTP 200, keys=['alerts', 'audit', 'config', 'devices', 'edges', 'generator_rate_rps', 'history', 'incident', 'metrics', 'now', 'risk_path', 'seq', 'source_label', 'source_node', 'telemetry']
H3 GET /sim/ping -> HTTP 404 {"detail":"Not Found"}
```

### H4 — Windows Closed-Port `ConnectTimeout` & System Proxy Behavior (`CONFIRMED CONTRIBUTING`)
Active env proxy variables inspected:
```text
http_proxy  = http://127.0.0.1:63061
https_proxy = http://127.0.0.1:63061
```
Measured timings against closed `127.0.0.1:8100` vs live `127.0.0.1:8000`:
```text
--- H4a: Windows closed port 127.0.0.1:8100 (connect/timeout timing) ---
trust_env=True:  HTTP 400 in 0.008s
trust_env=False: ConnectTimeout in 2.002s -> Connection to 127.0.0.1 timed out. (connect timeout=2.0)

H4b trust_env=True (sandbox proxy active) GET http://127.0.0.1:8000/sim/state -> HTTP 400 Direct IP access is not allowed
```
- **Windows closed port behavior:** Connecting with `timeout=2.0` (`trust_env=False`) to an unbound port (`:8100`) reliably waits Windows TCP SYN retry (~2 s) and raises `ConnectTimeout` — producing exact log line `[!] Engine unreachable (ConnectTimeout), continuing`.
- **Proxy hijack risk:** Any client using default `requests` (`trust_env=True`) in a proxied environment fails immediately with `HTTP 400 Direct IP access is not allowed` unless `trust_env=False` (or `NO_PROXY=127.0.0.1,localhost`) is applied.

### H5 — Wire Contract Compatibility (`CONTRACT VALID`) & Observability Defects (`CONFIRMED`)
Direct contract check against `:8000`:
```text
H5 register({'id': 'target-workstation-192-168-7-6-9001', 'name': 'Demo-Target-Mind-Flayer', 'role': 'workstation', 'url': 'http://192.168.7.6:9001', 'ip': '192.168.7.6'}) -> 200 {"state":"normal"}
H5 ingest -> 200 {"accepted":1}
```
The wire contract itself is sound (`200 OK`, zero `422` schema mismatches). Confirmed observability/UX gaps:
1. Generator stats mix failed engine records (`events_sent: 0`, no failed counter) with endpoint hits (`hits_accepted: 1`).
2. `target.py:93` generates verbose IP/port IDs (`target-workstation-192-168-7-6-9001`) instead of accepting clean `--id` names (`PC-DEMO-01`).
3. Neither companion app implements `/sim/ping` startup preflight or a Connection Doctor UI displaying exact HTTP/exception diagnostics + remediation hints.
4. `target` and `attacker` ribbons read `"SIMULATION — no real attack is taking place"` without explicit `"SYNTHETIC DATA - SIMULATION ONLY"` labeling requested in the prompt.

### H6 — Endpoint Reachability from Main Backend (`CONFIRMED REACHABLE WHEN LAN IP USED`)
```text
H6 verify (outbound engine -> endpoint /status at http://192.168.7.6:9001) -> 200 {"verified":false,"engine_state":"normal","endpoint_mode":"under_attack","blocked_attempts":0,"checked_at":1796567195.1133556,"detail":"engine=normal, endpoint=under_attack, blocked=0"}
```
Engine reachability to the endpoint's advertised `url` succeeds when `url` advertises a reachable LAN IP (`192.168.7.6:9001`). However, if `--public-ip 127.0.0.1` is advertised to a remote engine host, containment pushes & verification fail; `target.py` needs an explicit startup warning if advertising loopback while `--engine` points to a non-loopback host.
