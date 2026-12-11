# CyberShield AI — Live Lab Demo Runbook (3–5 PCs & Single-Machine Rehearsal)

> **Scope:** Authorized defensive LAN / local testbed demonstration using purely synthetic JSON telemetry (`provenance: lab_generated`). Never run against unapproved networks.

---

## 1. Pre-Flight Checklist

### 1.1 Network & Hardware
- [ ] All demo laptops (PC1 Central Engine, PC2 Telemetry Generator, PC3–PC5 Monitored Endpoints) are connected to the **same subnet** (phone hotspot recommended; see AP Client Isolation note below).
- [ ] Windows Wi-Fi network profile on each PC is set to **Private** (`Settings -> Network & internet -> Wi-Fi -> Private network`).
- [ ] Verify active LAN interface IP toward PC1 before launching companions:
  ```powershell
  .\venv\Scripts\python.exe tools\lab_doctor.py ips
  ```
- [ ] Confirm required TCP ports are open in Windows Firewall (**Private profile only**):
  ```powershell
  New-NetFirewallRule -DisplayName "CyberShield Lab TCP" -Direction Inbound -Protocol TCP -LocalPort 8000,5173,9001,9002 -Profile Private -Action Allow
  # Optional only if using --announce UDP broadcast discovery:
  New-NetFirewallRule -DisplayName "CyberShield Lab UDP Announce" -Direction Inbound -Protocol UDP -LocalPort 9099 -Profile Private -Action Allow
  ```
- [ ] **Virtual Adapter Guard:** If VirtualBox/Docker/WSL creates secondary `192.168.56.x` or `172.x` interfaces, pass `--advertise-ip <WIFI_IP>` to `target.py` and `attacker.py`.
- [ ] **AP Client Isolation Fallback:** College Wi-Fi often blocks direct peer-to-peer traffic across `:9001`. Switch all demo PCs to a single smartphone Wi-Fi hotspot (`AP Isolation: Off`) if `tools\lab_doctor.py check http://<PC3_IP>:9001` fails from PC2.

### 1.2 Shared Control Secret (Optional)
For classroom setups where multiple teams share one SSID, configure a shared secret across PC1 + endpoints before booting:
```powershell
$env:CYBERSHIELD_LAB_TOKEN = "team-demo-secret-01"
```
(Store the same value in browser `localStorage.setItem("cybershield_lab_token", "team-demo-secret-01")` on the dashboard tab before clicking Isolate/Restore.)

---

## 2. Exact Startup Order

1. **Step 1 — PC1 Central Engine Backend (`:8000`):**
   ```powershell
   .\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
   ```
   Confirm console prints `Local API : http://127.0.0.1:8000 (/sim/* mounted)` and `LAN API : http://<PC1_IP>:8000`.
2. **Step 2 — PC1 SOC Dashboard (`:5173`):**
   ```powershell
   cd frontend
   npm run dev -- --host
   ```
   Open `http://localhost:5173`, switch mode pill to **`Live Simulation (3-device lab)`**, verify `sim socket: live`.
3. **Step 3 — PC3, PC4, PC5 Monitored Endpoints (`:9001`, unique `--id` / `--name` per device):**
   ```powershell
   # PC3 (Workstation)
   .\venv\Scripts\python.exe cybershield_sim\target_app\target.py --engine http://<PC1_IP>:8000 --id PC-FINANCE-01 --name Finance-WS --role workstation --port 9001

   # PC4 (App Server)
   .\venv\Scripts\python.exe cybershield_sim\target_app\target.py --engine http://<PC1_IP>:8000 --id PC-APP-02 --name App-Server --role server --port 9001

   # PC5 (Database Server)
   .\venv\Scripts\python.exe cybershield_sim\target_app\target.py --engine http://<PC1_IP>:8000 --id PC-DB-03 --name Core-DB --role database --port 9001
   ```
   Confirm each prints `Engine: http://<PC1_IP>:8000 reachable` and PC1 header updates to `Endpoints online (3)`.
4. **Step 4 — PC2 Synthetic Telemetry Generator (`:9002`):**
   ```powershell
   .\venv\Scripts\python.exe cybershield_sim\attacker_app\attacker.py --engine http://<PC1_IP>:8000 --port 9002
   ```
   Open `http://localhost:9002`, confirm all 3 endpoints appear green (`Eng->Ep: OK`, `Gen->Ep: OK`) in the Discovered Endpoints roster.

*(Note: For a single-PC presentation, double-click `Launch CyberShield AI.bat` or run `.\venv\Scripts\python.exe launcher.py` for one-click startup of backend + frontend + optional companion simulators.)*

---

## 3. Six-Minute Presentation Script

| Time | Action / Step | Expected Screen State & Timings | Presenter Narration |
| :--- | :--- | :--- | :--- |
| **0:00–1:00** | **Lab Topology & Readiness** | Dashboard (`:5173`) shows `Endpoints online (3)`, `sim socket: live`, compact `Lab telemetry` badge; physical endpoints separated cleanly from `virtual (synthetic)` nodes. | *"Here we see our live three-tier LAN testbed: monitored endpoints heartbeat into the central engine alongside virtual enterprise assets cleanly tagged synthetic."* |
| **1:00–2:15** | **Launch Multi-Hop Synthetic Campaign** | On PC2 (`:9002`), select discovered targets, set `seed=42`, `route_policy=vuln_greedy`, click **Start Campaign**. Within **< 6 s**, telemetry HTTP shows `200`, Endpoint #1 flashes `UNDER ATTACK`, Dashboard raises global alert banner, Attack Properties charts populate (`TA0007 / T1046`). | *"Notice the generator sends rate-capped JSON flow summaries and never shares its future route with the engine. Within 6 seconds our independent sliding-window & ML detectors classify the scan."* |
| **2:15–3:30** | **Next-Target Forecast & SHAP** | Switch to **`Live Incident`**; show **`Predicted Targets`** (`forecaster_v1`, `Top-3` ranked probabilities, *"Estimate, not a guarantee"*) and **`ExplanationPanel`** (`SHAP (TreeExplainer)` positive/negative weights). | *"Rather than stopping at an isolated alert, `forecaster_v1` evaluates 22 structural and probing features to rank the most probable next target and shows SHAP evidence."* |
| **3:30–4:45** | **Virtual Containment, Verification & Live Eval** | Click **`Contain forecasted/alerted node`** -> confirm inside modal. Endpoint UI switches to blue **`ISOLATED`** banner; generator console prints `[blocked] ... (endpoint contained)` (`HTTP 503`); **`Verify containment`** shows **`MATCH VERIFIED`**. As hop 2 starts, **Live Evaluation** scores `HIT@1`/`HIT@3` & lead time (`demo statistics (small n)`). | *"Analysts trigger virtual containment, pushing state control to the endpoint and verifying live `GET /status` conformance while the isolated evaluation ledger checks whether the forecast anticipated the next hop."* |
| **4:45–6:00** | **Restore, Provenance & Offline Research Recap** | Click **`Restore all`** -> all screens return to green `normal`; export CSV/JSON (`provenance: lab_generated`); briefly show offline benchmark figures (`research/outputs/figures/fig1..fig3.png`) noting 5,000-campaign CI bounds and `uniform_random` negative control. | *"Finally we restore cleanly with full SQLite auditability, and emphasize that live hits are small-n demonstrations while formal statistical claims come from our 5,000-campaign offline evaluation."* |

---

## 4. Recovery Playbook (If Something Fails Live)

| Failure Scenario | Immediate Diagnostic | Live Recovery Action |
| :--- | :--- | :--- |
| **`Endpoints online (0)` on PC1** | Engine not bound `0.0.0.0` or firewall blocking `:8000` | Run `.\venv\Scripts\python.exe tools\lab_doctor.py diagnose --engine http://<PC1_IP>:8000` on endpoint PC; fix Private firewall rule or restart backend with `--host 0.0.0.0`. |
| **Endpoint shows `Eng->Ep: FAIL` on PC2** | Virtual adapter IP picked (e.g., `192.168.56.1`) | Stop `target.py` (`Ctrl+C`), re-launch adding `--advertise-ip <REAL_WIFI_IP>`. Auto re-registers in `<= 2 s`. |
| **Generator shows `Gen->Ep: FAIL` while `Eng->Ep: OK`** | AP Client Isolation on venue Wi-Fi | Connect PC1–PC5 to your backup smartphone hotspot (client isolation off); endpoints recover automatically within 5 s. |
| **Engine crashes / restarts mid-demo** | Terminal stopped unexpectedly | Re-run `uvicorn ... --host 0.0.0.0 --port 8000`; endpoints auto-re-register within `<= 4 s`, dashboard auto-resyncs via `sim_snapshot`, SQLite restores audit history. |
| **`Fallback active` pill appears on forecast** | `models/forecaster_v1` missing/corrupted | Continue demo calmly — system gracefully uses empirical Markov fallback and transparently labels `rule-based` attributions! |

---

## 5. Inter-Run Reset & Backup Video Plan

### Reset Between Demo Runs
1. On **Live Incident Workbench**, click **`Restore all`** (confirms endpoint returns to `normal`).
2. Click **`Reset lab session`** (clears active incident, sliding windows, cooldowns, live evaluation counters while keeping persisted SQLite audit log).
3. On Generator (`:9002`), click **`Reset`** / verify `IDLE` before launching the next scenario or seed.

### Backup Video Plan (Pre-Demo Safeguard)
Before entering the viva/exam room, record one clean **3–5 minute 1080p MP4 screen capture** (via OBS or Windows Game Bar `Win+G`) demonstrating the complete 6-minute flow end-to-end on local loopback (or multi-PC lab), verify audio/legibility of timestamps, and store it on the presentation laptop alongside this repo (`backup_demo.mp4` outside git). Only switch to the backup video if venue networking blocks all hotspots simultaneously.
