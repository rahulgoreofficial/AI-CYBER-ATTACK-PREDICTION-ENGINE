# CyberShield AI — Multi-PC Connectivity & Discovery Diagnosis (Stage S1 Step 1)

> **Scope**: Root-cause reproduction and code audit on baseline tag `stage-s0-done` (`aa9eafb`) **prior to any Stage S1 code edits**.  
> **Symptom**: Same-machine runs (`127.0.0.1`) succeed, whereas when the Telemetry Generator runs on one PC and Monitored Endpoint(s) run on separate PCs on the same LAN, endpoints appear disconnected and the generator does not discover them.

---

## 1. Two-Address Local Reproduction & Host Route Output

Executed on Windows host `Mind-Flayer` (LAN IPv4 `192.168.7.4`) using two distinct local listeners (`192.168.7.4` vs `127.0.0.1`) and `lab_doctor.py ips`:

```text
> .\venv\Scripts\python.exe "c:\Users\Rahul Gore\Downloads\lab_doctor.py" ips
Host name: Mind-Flayer
  candidate  192.168.7.4      private LAN address (good candidate)

IP this PC uses to reach 8.8.8.8: 192.168.7.4   (private LAN address (good candidate))
```

```text
> python -c "... # H1-H6 diagnostic check"
H1 target default_engine_url(): http://127.0.0.1:8000
H1 attacker default_engine_url(): http://127.0.0.1:8000
H1 target defaults: {'engine': 'http://127.0.0.1:8000', 'id': None, 'name': 'PC-Mind-Flayer', 'role': 'workstation', 'port': 9001, 'host': '0.0.0.0', 'public_ip': None, 'proxy': None}
H1/H2 attacker defaults: {'port': 9002, 'host': '0.0.0.0', 'public_ip': None, 'engine': 'http://127.0.0.1:8000', 'victim': 'http://127.0.0.1:9001', 'proxy': None}
H3 detect_local_ip (8.8.8.8): 192.168.7.4 | toward 127.0.0.2: 127.0.0.1
H4 bind 127.0.0.1:54174 -> connect 192.168.7.4 err=10035, connect 127.0.0.1 err=0
H2 GET /sim/lab/roster -> 404
H5 POST /sim/register unreachable URL -> 200 {'state': 'normal'}
H5 device keys in /sim/state: ['anomaly_boost', 'attack_probability', 'blocked_attempts', 'criticality', 'dynamic_risk_score', 'id', 'ip', 'last_seen', 'name', 'online', 'open_ports', 'os', 'risk_level', 'role', 'state', 'status', 'virtual', 'vulnerability']
H5 reachable_from_engine in /sim/state?: False
H6 target backoff schedule: (1.0, 2.0, 3.0) hb interval: 1.5
```

Live two-listener HTTP reproduction (Engine bound on `192.168.7.4:<eng_port>`, Endpoint launched with `--host 127.0.0.1` and default `--engine`):

```text
Target status (default --engine): connected= False error= None engine_url= http://127.0.0.1:8000
Engine state (on LAN): non-virtual devices= []
Probe LAN->127.0.0.1 bound target: ConnectTimeout
```

---

## 2. Hypothesis Audit Table (H1–H6)

| Hypothesis | Verdict | Code Evidence (`file:line`) | Impact Observed |
|---|---|---|---|
| **H1**: Target default `--engine` is loopback (`127.0.0.1:8000`) | **Confirmed** | `cybershield_sim/target_app/target.py:45-50` (`default_engine_url()` returns `"http://127.0.0.1:8000"`), `target.py:671-674`; `cybershield_sim/attacker_app/attacker.py:53-58, 1176-1180`; `run_target.bat:14`, `run_attacker.bat:14` | Remote targets started without explicit `--engine http://<MAIN_IP>:8000` silently register to their own loopback (`engine_connected: false`), so the central engine shows zero registered endpoints. |
| **H2**: Generator has no discovery, only a manual URL defaulting to loopback | **Confirmed** | `cybershield_sim/attacker_app/attacker.py:1181` (`--victim` defaults to `"http://127.0.0.1:9001"`); `attacker_app/static/index.html:792-794, 1877`; `backend/app/routers/sim.py` (`GET /sim/lab/roster` returns `404`); `backend/app/services/sim_bridge.py:1357` (`GET /sim/state` explicitly strips `"url"` from `devices[]`) | Generator has no endpoint cards or roster poll; even if `/sim/state` is read, `"url"` is stripped so the generator cannot discover endpoints on other PCs without manual entry. |
| **H3**: Advertised IP chosen by connecting to a dummy address (`8.8.8.8:80`) picks a wrong adapter / lacks `--advertise-ip` & warnings | **Confirmed** | `cybershield_sim/target_app/target.py:129-143` (`sock.connect(("8.8.8.8", 80))`); `cybershield_sim/attacker_app/attacker.py:133-147`; `backend/app/services/sim_bridge.py:105-118`; `target.py:686` (`--public-ip` only, no `--advertise-ip` alias; `target.py:197` checks only loopback, not `169.254.x.x` link-local or `192.168.56.x`/`192.168.99.x`/`172.16-31.x` virtual ranges) | Offline LANs with no default internet route fall back to `127.0.0.1`, and multi-homed hosts (Wi-Fi + VPN/VirtualBox/WSL/Docker + hotspot) can advertise an adapter IP that does not match the engine route (`route_toward(engine_host)` vs `8.8.8.8`). |
| **H4**: An app binds `127.0.0.1` | **Not Reproduced in Defaults (Partial Risk in Ad-hoc Runs & Docs)** | Defaults in `target.py:685`, `attacker.py:1174`, `launcher.py:352`, `frontend/vite.config.js:7` all bind `0.0.0.0`. However, standalone mock/uvicorn invocations omitting `--host 0.0.0.0` bind `127.0.0.1` by uvicorn default, and reproduced probe of a `127.0.0.1`-bound target from `192.168.7.4` raised `ConnectTimeout` / WinSock `10035` | If any app omits `--host 0.0.0.0` (e.g. `uvicorn backend.app.main:app`), LAN clients fail to connect cleanly even when on the same subnet. Startup also omits printing every non-loopback LAN candidate IP. |
| **H5**: Engine never verifies it can reach the advertised URL | **Confirmed** | `backend/app/services/sim_bridge.py:959-1006` (`SimBridge.register` validates string format only, never performs `GET {url}/status` reach-back or 10 s periodic re-check, and exposes no `reachable_from_engine` / failure reason in `/sim/state` or roster) | Registering `http://192.168.7.4:59999` returned `200 {"state": "normal"}` with zero error or dashboard warning; firewall blocks or wrong advertised IPs remain silent until manual `/sim/verify/{id}`. |
| **H6**: Heartbeat/roster has no retry or expiry | **Partially Confirmed (Endpoint retry exists; Roster & Forecast/Target Exclusion incomplete)** | `target.py:37-38, 483-510` already retries with `(1.0, 2.0, 3.0)` s backoff at `1.5s` interval (`2s` heartbeat + `(1, 2, 5)s` requested in S1), and `sim_bridge.py:1234-1246` marks `online = False` after `stale_after_s = 10.0s` (`674` excludes offline nodes from Markov candidates). **Gaps**: no `/sim/lab/roster`, no 2 s generator roster polling, `/api/predictions?source=sim` (`1503`) still ranks offline nodes when idle (`inc is None`), and neither Connection Doctor panel exposes target "last contacted by" info | Without a live roster + 2 s polling + `2s` / `(1,2,5)s` heartbeat + idle offline filtering, the generator never sees endpoints join or expire across machines. |

---

## 3. Conditions Only Verifiable on a Physical Multi-PC LAN

On this single Windows machine (`192.168.7.4`), the following real-LAN failure modes cannot be reproduced automatically without a second physical host:
1. **Windows Defender Firewall Inbound Blocking** on TCP ports `8000`, `5173`, `9001`, `9002` (when Windows sets the Wi-Fi network profile to **Public** instead of **Private**).
2. **Campus / Enterprise Wi-Fi AP Client Isolation** dropping peer-to-peer Wi-Fi frames or UDP broadcast (`--announce` port `9099`) between two laptops.
3. **True Multi-NIC Routing Divergence** (e.g. PC running simultaneous VPN/VirtualBox Host-Only `192.168.56.1` + Mobile Hotspot `172.20.10.x` where `8.8.8.8` picks one adapter while the engine sits on the other).
