# CyberShield AI — Attack Simulator & Target Device Companion Suite

> **SIMULATION NOTICE — NO REAL ATTACK IS TAKING PLACE**  
> Both companion applications (`attacker_app` and `target_app`) perform **pure HTTP JSON telemetry and browser-side visual simulations only**. Neither app scans ports, opens raw network sockets, reads/modifies local files outside its own directory, or executes shell commands. Outbound traffic goes strictly to the configured CyberShield AI Engine and verified Target Demo URL at a hard-capped maximum of **2 requests/second**.

Built at **Vishwakarma Institute of Technology (VIT Pune)** as part of the **CyberShield AI — AI Cyber Attack Prediction Engine** Engineering Design project.

---

## Plain-Language Statement of What Is Simulated

1. **What is real:**
   - HTTP API calls on your authorized LAN between the **Attacker Simulator (Device C)**, the **Target Device (Device B)**, and the **CyberShield AI Engine (Device A)**.
   - Real-time **Server-Sent Events (SSE)** updates (with `700 ms` automatic polling fallback) driving both web UIs.
   - Real detection threshold evaluation on the Engine (`PORT_SCAN_PATTERN` when ≥ 8 distinct `dst_port` integers arrive in 10 s; `HIGH_RATE_BURST` when summed `flows` ≥ 30 across ≤ 2 ports in 10 s) and authoritative **virtual quarantine (`isolated`)** state enforcement (`HTTP 503`).
2. **What is simulated (visual animation / JSON metadata only):**
   - "Port numbers" (`21, 22, 80, 443, 445, 3389...`) are simply integers sent inside JSON payloads — **no TCP/UDP packets or socket probes ever touch any port**.
   - Hacker terminal lines, service banners, incoming connection rows, CPU/RAM/Network sparkline spikes, startup persistence entries, and outbound data meters are **fictional UI animations** rendered locally in the browser.
   - Target isolation sets an in-memory software state flag inside the Target demo app; **no OS firewall rules or network interfaces are touched**, and pressing `Esc` or clicking **Minimise** always collapses any overlay.

---

## Directory Structure

```text
cybershield_sim/
├── attacker_app/
│   ├── attacker.py          # Device C FastAPI backend + rate-capped scenario engine (port 9002)
│   ├── static/index.html    # Self-contained offline SOC Attack Simulator UI
│   ├── requirements.txt
│   ├── run_attacker.bat
│   ├── run_attacker.sh
│   └── build_exe.md
├── target_app/
│   ├── target.py            # Device B FastAPI backend + heartbeat client (port 9001)
│   ├── static/index.html    # Self-contained offline Monitored Target UI (desktop & mobile)
│   ├── requirements.txt
│   ├── run_target.bat
│   ├── run_target.sh
│   └── build_exe.md
├── mock_engine/
│   └── mock_engine.py       # Standalone MOCK Engine for testing without the main backend (port 8100)
├── tests/
│   ├── conftest.py
│   ├── test_contract.py
│   ├── test_e2e.py
│   └── test_ui_playwright.py
└── README.md
```

---

## Prerequisites & Setup

- **Python 3.10+** on each device (or package via `build_exe.md` using PyInstaller).
- Zero internet/CDN required at demo time once dependencies are installed.

Install dependencies inside `attacker_app/` or `target_app/`:

```bash
pip install -r requirements.txt
```

*(Note: `mock_engine/mock_engine.py` uses the same dependencies: `fastapi`, `uvicorn`, `pydantic`, `requests`.)*

---

## Running on 3 Devices (Authorized Demo LAN)

Assume your laptops/phone share a single hotspot or lab router:
- **Device A (Main CyberShield AI Engine)**: IP `192.168.1.10`, Port `8000` (standalone `mock_engine.py` uses port `8100` only when running without the main backend)
- **Device B (Target Victim)**: IP `192.168.1.20`, Port `9001`
- **Device C (Attacker Simulator)**: IP `192.168.1.30`, Port `9002`

### Step 1 — Device A (Engine or Mock Engine)
If using the standalone Mock Engine for dry runs:
```bash
cd cybershield_sim/mock_engine
python mock_engine.py --host 0.0.0.0 --port 8100
```
Wait until you see `Local API: http://127.0.0.1:8000` and `LAN API: http://<ENGINE_IP>:8000`. (For standalone testing without the main backend, run `python mock_engine.py --host 0.0.0.0 --port 8100`.)

### Step 2 — Device B (Target Device)
```bash
cd cybershield_sim/target_app
python target.py --engine http://192.168.1.10:8000 --id "PC-DEMO-01" --name "Finance-Server" --role server --port 9001
```
*(Or use `run_target.bat --engine http://192.168.1.10:8000` on Windows / `./run_target.sh` on Linux/macOS.)*  
Open the printed LAN URL on Device B (or a phone browser at `390px` width!):
```text
Open this on the device: http://192.168.1.20:9001
```

### Step 3 — Device C (Attacker Simulator)
```bash
cd cybershield_sim/attacker_app
python attacker.py --engine http://192.168.1.10:8000 --victim http://192.168.1.20:9001 --port 9002
```
*(Or use `run_attacker.bat` / `./run_attacker.sh`.)*  
Open the printed LAN URL on Device C:
```text
Open this on the device: http://192.168.1.30:9002
```

---

## Firewall & Hotspot Tips (Campus Wi-Fi Client Isolation)

- **Avoid Campus / Public Wi-Fi AP Client Isolation**: Most university and corporate Wi-Fi networks block peer-to-peer HTTP traffic (`AP/Client Isolation`). Always create a **dedicated Android/iPhone 5 GHz mobile hotspot** or use an isolated **team portable router** for the 3 demo devices.
- **Windows Defender Firewall**: When Python launches on `0.0.0.0:9001`, `9002`, or `8000` for the first time, Windows may prompt to allow access. Select **Private networks** (and **Public networks** if Windows classifies your hotspot as Public), or run in an elevated PowerShell before the presentation:
  ```powershell
  New-NetFirewallRule -DisplayName "CyberShield Demo Ports" -Direction Inbound -Protocol TCP -LocalPort 8000,9001,9002 -Action Allow
  ```
- **Institutional Proxy (`HTTP_PROXY`)**: Both apps set `trust_env = False` on internal HTTP sessions so campus proxy variables never intercept LAN IP traffic.
- **Browser Offline Mode**: Both web UIs have **zero external fonts, scripts, images, or CDNs**, so they work cleanly on a hotspot with mobile data turned OFF.

---

## 6-Minute Live Presentation Demo Script

| Time | Presenter Action | What Audience Sees |
|:---|:---|:---|
| **0:00 – 1:00** | Show all 3 screens side-by-side: Engine on projector, Target (Device B) calm green `Protected by CyberShield AI` screen, Attacker (Device C) `Attack Simulator`. | Point out the persistent **`SIMULATION — no real attack is taking place`** banner on every screen and verify live heartbeat (`Engine: connected`). |
| **1:00 – 1:45** | On Device C, enter Engine & Target URLs and click **Check target**. Show what happens if you enter the Engine URL (non-victim) instead: refused (`400`). Then probe Device B (`✓ Finance-Server`). | Explains explicit **consent handshake (`sim_demo_victim: true`)** preventing accidental probes of non-demo devices. |
| **1:45 – 3:00** | Select **Reconnaissance Scan (~15 s)** and click **Launch simulated attack**. | Packets stream across the Operation Theatre canvas; hacker terminal types realistic fictional port banners; Device B flashes red **`THIS DEVICE IS UNDER ATTACK`** with spiking CPU/Net charts and live connection feed. After the 8th port (~4 s), Engine raises `PORT_SCAN_PATTERN` and Device C displays **`⚠ Defender has detected this activity`**. |
| **3:00 – 4:15** | Trigger **Isolate Device** on the Engine (or `POST /sim/isolate/{id}` during a **Full Kill-Chain** run). | Within 2 s Device B locks down into blue **`DEVICE ISOLATED`** virtual quarantine (`Network I/O = 0.0 Mbps`), **Blocked attempts** climbs as `/sim/hit` returns `503`, and packets visibly bounce off a blue shield barrier on Device C. |
| **4:15 – 5:15** | Click **Restore** on the Engine (`POST /sim/restore-all`) and press `Esc` on Device B if desired to demonstrate non-trapping overlay controls. | Device B flashes **`✓ Restored — Virtual quarantine lifted`** toast and returns cleanly to calm green monitoring. |
| **5:15 – 6:00** | Open Summary Modal on Device C -> click **Export log (.txt)** and highlight **Request Burst** (`HIGH_RATE_BURST`) + **Predicted Next Target** early warning mode. | Clean wrap-up showing forensic audit export, predictive early warning (`amber radar`), and defensive cyber research ethics. |

---

## API Contract Reference

### Engine Endpoints (consumed by Attacker & Target)
- `POST {engine}/sim/register`  
  Body: `{"id": str, "name": str, "role": str, "url": str, "ip": str}`  
  Response (`200`): `{"state": "normal" | "under_attack" | "predicted" | "isolated"}`
- `POST {engine}/sim/ingest`  
  Body: `{"events": [{"src_ip": str, "dst_id": str, "dst_port": int, "flows": int}]}` (`1 <= flows <= 500`, no timestamps)  
  Response (`200`): `{"accepted": int}`
- `GET {engine}/sim/state`  
  Response (`200`): `{"devices": [...], "incident": {...}|null, "alerts": [...], "audit": [...], "config": {...}}`

### Target Device Endpoints (`target.py`, port `9001`)
- `GET /status` → `200 {"sim_demo_victim": true, "device_id": str, "name": str, "role": str, "ip": str, "mode": "normal|under_attack|predicted|isolated", "attacker": str|null, "scenario": str|null, "progress": str, "engine_connected": bool, "hits": int, "blocked": int}`
- `POST /sim/hit` → Body: `{"attacker": str, "scenario": str, "progress": str, "phase"?: str, "detail"?: str}` → `200 {"accepted": true}` or `503 {"accepted": false, "reason": "isolated"}`
- `POST /control/isolate` → `200 {"ok": true}`
- `POST /control/restore` → `200 {"ok": true}`
- `GET /events` → `text/event-stream` SSE stream pushing `/status` JSON on every change and at least once per second.

### Attacker Simulator Endpoints (`attacker.py`, port `9002`)
- `GET /api/state` → `200 {"running": bool, "stop": bool, "progress": int, "total": int, "scenario": str|null, "phase": str|null, "log": [...], "src_ip": str, "stats": {...}}`
- `POST /api/probe` → Body: `{"victim_url": str}` → `200 {"device_id", "role", "ip", "mode"}` or `400 {"detail": "Target is not a Demo Victim App - refusing."}`
- `POST /api/start` → Body: `{"engine_url": str, "victim_url": str, "scenario": "recon_scan|burst|killchain"}` → `200 {"started": true, "target": str}`, `409` if already running, `400` on invalid input/handshake.
- `POST /api/stop` → `200 {"ok": true}`
- `GET /events` → `text/event-stream` SSE stream pushing `/api/state` JSON on change and every second.

---

## Troubleshooting Table

| Symptom | Likely Cause | Fix |
|:---|:---|:---|
| `Target is not a Demo Victim App - refusing.` | Pointed Target URL at Engine (`8000`) or another app without `sim_demo_victim: true`. | Verify Target URL points to `http://<TARGET_IP>:9001` (`target.py`). |
| `Engine: engine not reachable` on Target | Engine isn't started yet, wrong `--engine` IP/port (`8100` instead of `8000`), or Windows Firewall blocked port `8000`. | Start Engine with `--host 0.0.0.0 --port 8000` and allow TCP port `8000` in Firewall; Target auto-recovers within 3 s once reachable. |
| Devices cannot reach each other over Campus Wi-Fi | Router **AP/Client Isolation** blocks LAN peer communication. | Connect all 3 demo devices to a mobile phone hotspot or private router. |
| Attacker reports `0` events or slow SSE updates behind proxy | Browser/proxy buffering SSE. | Apps automatically fall back to `700 ms` polling if SSE drops. |
| Target stuck in `DEVICE ISOLATED` after Engine restarts | Target intentionally preserves last known state when Engine goes offline (`never flip to normal on error`). | Wait 2 s after Engine restarts for heartbeat reconciliation, or click/call `POST /control/restore`. |
| Windows `python` opens Microsoft Store stub | `WindowsApps\python.exe` precedes Python in `PATH`. | Use `run_target.bat` / `run_attacker.bat` or run `py -3 target.py`. |

---

## Running the Automated Test Suite

```bash
pytest -v tests/test_contract.py
pytest -v tests/test_e2e.py
pytest -v tests/test_ui_playwright.py
```
