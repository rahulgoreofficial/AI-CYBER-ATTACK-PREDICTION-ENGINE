# 🛡️ AI Cyber Attack Prediction Engine

### *Proactive Threat Anticipation, Graph Intelligence & Dynamic Risk Prioritization*

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.1%2B-EE4C2C?logo=pytorch&logoColor=white)](https://pytorch.org/)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5.0-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![XGBoost](https://img.shields.io/badge/XGBoost-2.0%2B-eb4224)](https://xgboost.readthedocs.io/)
[![Cytoscape.js](https://img.shields.io/badge/Cytoscape.js-3.28-ea580c)](https://js.cytoscape.org/)
[![License](https://img.shields.io/badge/License-Academic%20%2F%20MIT-green)](#license)

> **"Predict where an attack is likely to propagate next and help defenders decide what to protect first."**

The **AI Cyber Attack Prediction Engine** is a proactive cybersecurity decision-support platform designed to shift incident response from reactive alert fatigue to anticipatory defense. By combining **temporal attack propagation analysis**, **network graph topology**, **unsupervised anomaly detection**, **graph neural networks (GNN)**, and **explainable AI (Tree SHAP)**, the system forecasts future lateral movement targets, computes multi-factor dynamic risk scores, and prescribes prioritized MITRE ATT&CK mitigation playbooks in real time.

---

## 🌟 Key Highlights & Innovations

- **Dual-Domain Execution**:
  - **Live Physical Wi-Fi / LAN Network**: Zero-hardcoded Layer-2 active discovery of real connected devices (smartphones, IoT devices, smart TVs, routers, and workstations).
  - **21-Node Campus Benchmark Network**: Evaluated across 15 temporal attack windows using CICIDS2017 and CSE-CIC-IDS2018 datasets.
- **Hardware Layer-2 Discovery Engine**: High-speed parallel Win32 `SendARP` sweeper (128 concurrent workers) bypassing ICMP firewall blocks to identify stealthy endpoints in under 4 seconds.
- **100% Dynamic Network Detection**: Dynamically discovers host machine BIOS, default gateway IP from OS routing tables, and active `/24` subnets, with automatic network-switch handling when transitioning between Wi-Fi, Ethernet, or mobile hotspots.
- **Full-Duplex WebSocket Push**: Real-time event stream (`/ws/network`) streaming `connect`, `disconnect`, `update`, `network_switch`, and `full_scan` events with instant UI synchronization.
- **Multi-Model AI Zoo**: Side-by-side inference with XGBoost, Isolation Forest, Hybrid XGBoost+IF, GraphSAGE GNN, and 2-layer Temporal LSTM.
- **Explainable AI (XAI)**: Live Tree SHAP waterfall feature attributions revealing *why* specific endpoints are prioritized for defense.
- **MITRE ATT&CK Defensive Playbooks**: Context-aware mitigation strategies tailored to discovered vulnerabilities, open ports, and topology centrality.

---

## 🏛️ System Architecture

```
                    [ Live Subnet / Campus Benchmark Traffic ]
                                      │
          ┌───────────────────────────┴───────────────────────────┐
          ▼                                                       ▼
  [ Active LAN Scanner ]                                [ Preprocessed Dataset ]
  • Win32 SendARP Layer-2                               • CICIDS2017 & 2018 Data
  • Dynamic Route / BIOS Lookup                         • 15 Temporal Windows
  • OUI + Reverse DNS Brand Rec                         • Graph Topology & Assets
          │                                                       │
          └───────────────────────────┬───────────────────────────┘
                                      ▼
                        [ Feature Engineering Pipeline ]
                        • Network Traffic Flow Vectors
                        • Isolation Forest Anomaly Scores
                        • Graph Centrality (Degree, Betweenness)
                        • Temporal Attack Propagation History
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │    Multi-Model AI Zoo     │
                        │  • XGBoost Supervised     │
                        │  • Isolation Forest       │
                        │  • Hybrid XGBoost + IF    │
                        │  • GraphSAGE (PyG GNN)    │
                        │  • Temporal LSTM          │
                        └─────────────┬─────────────┘
                                      │
                                      ▼
                        [ Dynamic Risk Scoring Engine ]
              Risk = 0.40(Prob) + 0.35(Crit) + 0.15(Vuln) + 0.05
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
        [ Explainable AI (SHAP) ]            [ MITRE ATT&CK Mitigation ]
        • Feature Importance                 • Prioritized Action Plans
        • Waterfall Attributions             • Lateral Path Traversal
                   │                                     │
                   └──────────────────┬──────────────────┘
                                      ▼
                            [ FastAPI Backend ]
                            • REST API Endpoints
                            • WebSocket /ws/network
                                      │
                                      ▼
                      [ React SOC Dark Glassmorphism UI ]
                      • Interactive Cytoscape Topology
                      • Real-Time Target Ranking & SHAP
                      • Live Connect/Disconnect Toasts
```

---

## 🤖 AI & Machine Learning Model Zoo

The engine evaluates and runs multiple complementary machine learning architectures:

| Model Architecture | Implementation | Purpose & Strength |
| :--- | :--- | :--- |
| **XGBoost Classifier** | `ml/models/xgboost_model.py` | High-accuracy tabular target classification using gradient-boosted decision trees. |
| **Isolation Forest** | `ml/models/isolation_forest_model.py` | Unsupervised anomaly scoring detecting out-of-distribution traffic patterns. |
| **Hybrid XGBoost + IF** | `ml/models/hybrid_model.py` | Combines supervised loss with unsupervised anomaly boost features. |
| **GraphSAGE GNN** | `ml/models/gnn_model.py` | PyTorch Geometric 2-layer Graph Convolution capturing neighborhood topology and edge centrality. |
| **Temporal LSTM** | `ml/models/temporal_model.py` | 2-layer PyTorch sequence model forecasting multi-step lateral movement trajectories over time. |

### Empirical Model Performance Comparison

Evaluated on the benchmark dataset across 15 attack progression windows:

| Model | Top-1 Hit Rate | Top-3 Hit Rate | Top-5 Hit Rate | MRR | PR-AUC | ROC-AUC | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dynamic Risk Engine** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** |
| **XGBoost Supervised** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | 0.933 | **1.000** | **0.966** |
| **XGBoost + IF Hybrid** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | 0.933 | **1.000** | **0.966** |
| **GraphSAGE GNN** | 0.857 | 0.929 | 0.929 | 0.903 | 0.432 | 0.938 | **1.000** | 0.143 | 0.250 |
| **Temporal LSTM** | 0.571 | 0.857 | 0.857 | 0.713 | 0.593 | 0.921 | 0.400 | 0.571 | 0.471 |
| **Heuristic Baseline** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.250 | 1.000 | 0.400 |

*Note: The Dynamic Risk Engine aggregates model probability with asset criticality, topology exposure, and vulnerability penalty, yielding perfect rank ordering of the primary threat vector.*

---

## ⚡ Real-Time Network Discovery & WebSocket Streaming

### 1. Hardware-Aware Layer-2 Scanning

Traditional tools rely on passive OS ARP caches or sequential ICMP pings. Because mobile devices (Android/iOS) and Windows firewalls frequently drop ICMP echo requests, active endpoints often remain invisible.

- **Win32 `SendARP` Execution**: The engine uses `ctypes.windll.iphlpapi.SendARP` in parallel worker pools to query all 254 subnet addresses at Layer 2 in ~4 seconds.
- **ICMP Firewall Bypass**: Devices connected to Wi-Fi/Ethernet *must* respond to Layer-2 ARP in order to maintain an IP link, guaranteeing discovery of silent smartphones, smart TVs, and IoT hardware.

### 2. Zero Hardcoding Architecture

- **Dynamic Gateway Discovery**: Detects the true default gateway router IP via OS routing table introspection (`route print 0.0.0.0`), whether on home Wi-Fi (`192.168.31.1`), corporate subnets (`10.x.x.x`), or mobile hotspots (`172.20.10.1`).
- **Dynamic BIOS Manufacturer Query**: Queries the true hardware motherboard manufacturer (`HARDWARE\DESCRIPTION\System\BIOS\SystemManufacturer`), automatically reflecting Asus, Dell, Lenovo, HP, or Apple hardware.
- **Network Switch Detection**: Automatically senses subnet transitions when moving between networks, clears stale registries, and broadcasts instant alerts.

### 3. Full-Duplex WebSocket Protocol (`/ws/network`)

Clients connect via WebSocket to receive real-time JSON payloads:

```json
{
  "type": "connect",
  "device": {
    "device_id": "OnePlus Smartphone (192.168.31.172)",
    "ip_address": "192.168.31.172",
    "mac_address": "26-B1-DE-57-E5-D6",
    "manufacturer": "OnePlus",
    "device_type": "mobile",
    "dynamic_risk_score": 0.357,
    "risk_level": "medium",
    "attack_probability": 0.325
  },
  "total_devices": 5,
  "scan_cycle": 28,
  "subnet": "192.168.31.0/24"
}
```

---

## ⚖️ Dynamic Multi-Factor Risk Engine

The engine calculates risk dynamically rather than relying on static CVSS scores:

$$\text{Risk Score} = \left( w_{\text{prob}} \cdot P_{\text{attack}} \right) + \left( w_{\text{crit}} \cdot C_{\text{asset}} \right) + \left( w_{\text{vuln}} \cdot V_{\text{vuln}} \right) + \left( w_{\text{expo}} \cdot E_{\text{topo}} \right) + \left( w_{\text{anom}} \cdot A_{\text{anom}} \right)$$

Default Calibration:

- **Predicted Attack Probability ($w_{\text{prob}} = 0.40$)**: Multi-model inference likelihood.
- **Asset Criticality ($w_{\text{crit}} = 0.35$)**: Host machines (0.95), Gateway Routers (0.90), Servers (0.80), IoT (0.50), Mobile (0.40).
- **Vulnerability Exposure ($w_{\text{vuln}} = 0.15$)**: Base vulnerability boosted by dangerous open ports (445, 3389, 22, 23).
- **Base Offset ($+0.05$)**: Prevents zero-risk false confidence.

| Risk Score Range | Severity Band | UI Visual Indicator |
| :---: | :---: | :---: |
| **0.80 – 1.00** | **Critical** | Pulsing Red Glow (`#ef4444`) |
| **0.60 – 0.79** | **High** | Vivid Orange Glow (`#f97316`) |
| **0.35 – 0.59** | **Medium** | Warning Amber (`#eab308`) |
| **0.00 – 0.34** | **Low** | Secure Emerald Green (`#22c55e`) |

---

## 🔍 Explainable AI (Tree SHAP) & Decision Support

Defenders cannot act on opaque probability numbers. The engine integrates **Tree SHAP (SHapley Additive exPlanations)** to compute exact feature attributions for every prediction:

```
Attack Probability: 32.5% (Base value: 15.0%)
  ┌────────────────────────────────────────────────────────┐
  │ +0.1900 (+30.0%) Wi-Fi Lateral Propagation Exposure   ▲│
  │ +0.1500 (+25.0%) Mobile Device Classification          ▲│
  │ +0.1200 (+18.0%) Dynamic DHCP Lease Allocation         ▲│
  │ -0.1800 (-27.0%) Mobile OS Security Patch Baseline     ▼│
  └────────────────────────────────────────────────────────┘
```

### MITRE ATT&CK Defensive Playbooks

Automatically prescribes prioritized remediation actions:

- **M1038 (Execution Prevention)**: Disable HTTP/SSH admin interfaces on wireless client stations.
- **M1030 (Network Segmentation)**: Enforce Access Point Client Isolation to prevent lateral peer-to-peer scanning.
- **M1041 (Encryption Enforcement)**: Enforce WPA3-Personal with 802.11w Protected Management Frames.
- **M1042 (Account Protection)**: Change default manufacturer credentials and isolate IoT endpoints on dedicated guest VLANs.

---

## 🖥️ Modern Dark SOC Glassmorphism Dashboard

Built with React 18 and Cytoscape.js, featuring a curated dark glassmorphism aesthetic:

- **Interactive Topology Graph**:
  - Distinct SVG geometric shapes for device categories: **Servers** (`round-rectangle`), **Routers** (`diamond`), **Switches** (`hexagon`), **Mobile Devices** (`round-pentagon`), and **IoT** (`round-octagon`).
  - Animated pulsing glow on critical and newly connected nodes.
- **Dual Network Source Switcher**: Toggle instantly between **Live Real LAN** and **21-Node Campus Benchmark**.
- **Predicted Targets List**: Top-K rankings with real-time probability progress bars.
- **Risk Prioritization Matrix**: Sortable data table with anomaly scores, exposure ratings, and vulnerability indices.
- **Subnet Details Modal**: Full peer inspection displaying MAC addresses, hardware vendors, open ports, and live latency.
- **Live Event Toast Notifications**: Automatic toast banners for `🟢 Connected` and `🔴 Disconnected` devices.

---

## 📡 API Reference & Endpoints

Interactive Swagger UI documentation is available at `http://localhost:8000/docs`.

| Endpoint | Method | Params | Description |
| :--- | :---: | :--- | :--- |
| `/health` | `GET` | — | Health check, model initialization status, and active device counts |
| `/ws/network` | `WS` | — | Full-duplex WebSocket stream for real-time device change events |
| `/api/network` | `GET` | `source=lan\|campus\|sim` | Network topology nodes, edges, and exposure metrics |
| `/api/network/lan-devices` | `GET` | — | List of all discovered physical LAN devices and host telemetry |
| `/api/network/lan-devices/stream-status` | `GET` | — | Status of background scanner (cycle count, latency, subnet) |
| `/api/risk` | `GET` | `source=lan\|campus\|sim` | Ranked multi-factor dynamic risk scores across all devices |
| `/api/predictions` | `GET` | `model`, `top_k`, `source` | Top-K predicted attack targets or next-node forecasts |
| `/api/explanation/{device_id}` | `GET` | `source` (`sim` optional) | Tree SHAP waterfall values (or rule-based breakdown in lab mode) |
| `/api/recommendations/{device_id}` | `GET` | `source` (`sim` optional) | Prioritized MITRE ATT&CK mitigation recommendations |
| `/api/attack-path/{device_id}` | `GET` | `source` (`sim` optional) | Lateral movement trajectory (observed vs forecast segments in lab mode) |
| `/api/timeline` | `GET` | — | Multi-window temporal evolution across attack phases |
| `/api/evaluation` | `GET` | — | Comparative benchmark metrics (AUC, F1, Hit Rate, MRR) |
| `/api/analyze` | `POST` | JSON payload | Ad-hoc traffic vector inference across all models |

### Live Simulation Lab Endpoints (`/sim/*`)

| Endpoint | Method | Body / Params | Description |
| :--- | :---: | :--- | :--- |
| `/sim/register` | `POST` | `{id, name, role, url, ip}` | Endpoint registration & ~1.5 s heartbeat; returns `{state}` (`normal\|under_attack\|predicted\|isolated`) |
| `/sim/ingest` | `POST` | `{events:[{src_ip,dst_id,dst_port,flows}]}` | Rate-capped synthetic telemetry ingestion (`max 50` events/batch, ports `1..65535`, flows `1..500`); runs sliding-window detector |
| `/sim/state` | `GET` | — | Full authoritative lab snapshot (`devices`, `edges`, `incident`, `alerts`, `audit`, `metrics`, `history`, `telemetry`, `seq`) |
| `/sim/config` | `POST` | `{mode, auto_isolate}` | Switch forecast mode (`markov` \| `top_ranked` \| `weighted_random`) and toggle automatic isolation |
| `/sim/isolate/{dev_id}` | `POST` | — | Virtually isolate a lab node and push `/control/isolate` to the registered endpoint |
| `/sim/restore/{dev_id}` | `POST` | — | Lift virtual isolation on one lab device and push `/control/restore` |
| `/sim/restore-all` | `POST` | — | Restore all lab devices and close the active incident cleanly |
| `/sim/reset` | `POST` | — | Reset sliding windows, cooldowns, active incident, and states (preserves SQLite audit log) |
| `/sim/verify/{dev_id}` | `POST` | — | Query endpoint `GET /status` to verify endpoint mode matches engine state |
| `/sim/export/audit.csv` | `GET` | — | Download persisted SQLite audit trail as CSV |
| `/sim/export/incidents.json` | `GET` | — | Download persisted incident & latency history as JSON |

---

## 🚀 Quick Start & Installation

### Prerequisites

- **Python 3.10+**
- **Node.js 18+** and **npm**
- Windows OS recommended for native Win32 `SendARP` Layer-2 scanning (Linux/macOS fallback included)

### 0. Single-Click Unified Launcher (Recommended on Windows)

Double-click **[Launch CyberShield AI.bat](Launch%20CyberShield%20AI.bat)** (or run `.\venv\Scripts\python.exe launcher.py`) to open the dark-mode **CyberShield AI — Stack Launcher**:

- Automatically launches **FastAPI Backend (`0.0.0.0:8000`)** and **React/Vite Frontend (`0.0.0.0:5173`)** together in one click.
- Polls readiness and auto-opens `http://localhost:5173` once both services are healthy.
- Shows live status indicators, copyable LAN Engine URL (`http://<your-ip>:8000`) for connecting Device B & Device C in 3-device lab demos, optional local Demo Endpoint/Generator toggles, tabbed logs, Desktop shortcut creation, and clean full-tree **Stop All** teardown.

### 1. Clone the Repository

```bash
git clone https://github.com/rahulgoreofficial/AI-CYBER-ATTACK-PREDICTION-ENGINE.git
cd AI-CYBER-ATTACK-PREDICTION-ENGINE
```

### 2. Backend Setup

```bash
# Create and activate Python virtual environment
python -m venv venv
venv\Scripts\activate          # Windows PowerShell / CMD
# source venv/bin/activate     # Linux / macOS

# Install dependencies
pip install -r requirements.txt

# Start the FastAPI backend server
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

The API is now live at [http://localhost:8000](http://localhost:8000).  
Swagger Documentation: [http://localhost:8000/docs](http://localhost:8000/docs).

### 3. Frontend Setup

```bash
# In a new terminal, navigate to frontend
cd frontend

# Install Node modules
npm install

# Start the Vite development server
npm run dev
```

Open [http://localhost:5173](http://localhost:5173) in your browser.  
*(To access from any mobile phone on the same Wi-Fi, open `http://<your-host-ip>:5173`)*.

---

## 🧪 Live Simulation Mode (3-Device LAN Lab)

Switch the dashboard control strip to **`Live Simulation (3-device lab)`** (or open **`Live Incident`** in the left sidebar) to run the three-device interactive demonstration across your own authorized LAN/hotspot:

> **Synthetic-Data & Safety Disclosure:** All telemetry ingested via `POST /sim/ingest` is synthetic JSON (`Source: synthetic lab telemetry`). The main engine performs **zero** raw port scanning, **zero** host firewall modification, and **zero** shell execution on remote hosts. Virtual nodes (`WEB-SERVER-01`, `DB-SERVER-01`, `FILE-SERVER-01`, `ROUTER-01`, `WORKSTATION-07`) are kept isolated from physical LAN discovery (`virtual (synthetic)`), Markov transition forecasts are statistical decision aids (*"Forecast, not a guarantee"*), and offline MITRE ATT&CK references are labeled **`suggested mapping (offline unverified)`**.

### Running on 3 Devices on the Same Wi-Fi / Hotspot

1. **Device A (Central Engine — Main PC)** — Replace `<MAIN_PC_IP>` with Device A's LAN IP:
   ```powershell
   # Terminal 1: FastAPI central engine
   .\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000

   # Terminal 2: React SOC UI accessible on LAN
   cd frontend
   npm run dev -- --host
   ```
   Open `http://localhost:5173` (or `http://<MAIN_PC_IP>:5173`) and select **`Live Simulation (3-device lab)`**.

2. **Device B (Monitored Endpoint — Second Laptop)**:
   ```powershell
   python cybershield_sim/target_app/target.py --engine http://<MAIN_PC_IP>:8000 --port 9001 --id PC-DEMO-01 --name Endpoint-Laptop --role workstation
   ```
   Open `http://localhost:9001` on Device B and watch `Endpoints online (1)` + `Endpoint-Laptop` appear in Device A's topology graph.

3. **Device C (Synthetic Telemetry Generator — Third Laptop)**:
   ```powershell
   python cybershield_sim/attacker_app/attacker.py --engine http://<MAIN_PC_IP>:8000 --victim http://<DEVICE_B_IP>:9001 --port 9002
   ```
   Open `http://localhost:9002` on Device C, verify Engine URL (`http://<MAIN_PC_IP>:8000`) and Target URL (`http://<DEVICE_B_IP>:9001`), and click **Probe Target**.

### Hotspot & Firewall Preparation
- **Disable AP / Client Isolation** if using a phone/college Wi-Fi router that blocks peer-to-peer HTTP between stations (a personal mobile hotspot with client isolation off works best).
- Allow inbound TCP ports **`8000`**, **`5173`** (Device A), **`9001`** (Device B), and **`9002`** (Device C) through Windows Defender Firewall on the local private network profile.

### 6-Minute College Presentation Demo Script
1. **Min 0–1 (Topology & Readiness):** Show **`Live Simulation (3-device lab)`** on Device A; point out `sim socket: live`, `Endpoints online (1)`, and the separation between physical LAN endpoints and `virtual (synthetic)` nodes.
2. **Min 1–2 (Independent Port-Scan Detection):** Trigger **`recon_scan`** from Device C. Within **< 6 seconds**, `PORT_SCAN_PATTERN` (`≥ 8` distinct destination ports in 10 s) fires across `/ws/network`, raising the global `SIMULATION ALERT` banner on all open dashboards.
3. **Min 2–3 (Next-Node State Forecast & Factor Breakdown):** Click **`Open incident`** to open **`Live Incident Workbench`**. Show the Markov top-3 forecast distribution (*"Forecast, not a guarantee"*) and the honest **`rule-based`** factor breakdown (`Source: synthetic lab telemetry`).
4. **Min 3–4 (Virtual Containment & Live Verification):** Click **`Contain alerted node`** -> confirm inside the in-page modal (no browser `alert`/`confirm`). Show Device B automatically entering `isolated` state (`HTTP 503` on new simulated hits), then click **`Verify containment`** to inspect `GET /status` live proof (`MATCH VERIFIED`, `blocked_attempts`).
5. **Min 4–5 (Restore & SQLite Audit Export):** Click **`Restore all`** -> confirm Device B returns to `normal`, global banner closes, and download **`Export CSV`** / **`Export JSON`** from the persisted `data/sim_audit.db` log.

### Quick Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `Endpoints online (0)` despite running `target.py` | Wrong `--engine` IP or Windows Firewall blocking TCP `8000` | Verify `http://<MAIN_PC_IP>:8000/health` from Device B; allow port `8000` inbound |
| `Probe Target` fails from Device C | Router AP/Client Isolation enabled or port `9001` blocked | Use phone hotspot without client isolation; allow port `9001` on Device B |
| `sim socket: reconnecting` in header | Backend restarted or transient Wi-Fi drop | UI falls back automatically to 2 s REST polling on `/sim/state` and resyncs via `sim_snapshot` once reconnected |
| Node shows `offline` on graph | Endpoint heartbeat absent > 10 s | Confirm `target.py` process is still running; heartbeat reconnects automatically |

### 4. Cloud / Hugging Face Space Deployment

The project includes a standalone deployment configuration under `hf_space/`:

```bash
cd hf_space
pip install -r requirements.txt
python app.py
```

---

## 📂 Project Directory Structure

```
ai-cyber-attack-prediction-engine/
├── backend/
│   └── app/
│       ├── api/               # API Routers (predictions, risk, network, lan, etc.)
│       ├── routers/sim.py     # /sim/* live 3-device simulation lab endpoints
│       ├── models/            # Pydantic v2 validation schemas
│       ├── recommendations/   # MITRE ATT&CK mitigation rule engine
│       ├── services/          # Core services (scanner, lan_service, sim_bridge, prediction_service)
│       └── main.py            # FastAPI entry point, lifespan, & WebSocket manager
├── config/
│   └── sim_topology.json      # 5 virtual lab assets, edge proximity weights & roles
├── cybershield_sim/           # Standalone Device B (target_app) & Device C (attacker_app)
├── frontend/
│   ├── src/
│   │   ├── components/        # NetworkGraph, LiveIncidentPage, RiskTable, PredictionPanel, SHAP, etc.
│   │   ├── hooks/             # useSimSocket.js (monotonic WebSocket + REST fallback sync)
│   │   ├── pages/             # Dashboard.jsx (Real-time live SOC dashboard)
│   │   ├── services/          # api.js (Axios HTTP client + WebSocket manager)
│   │   └── index.css          # Dark glassmorphism design system
│   ├── package.json
│   └── vite.config.js
├── tests/                     # Unit, contract/regression, 3-device integration/fault & Playwright tests
├── ml/
│   ├── dataset/               # Data ingestion, cleaning, time windowing
│   ├── features/              # Flow, anomaly, graph, and temporal feature extraction
│   └── models/                # XGBoost, Isolation Forest, GraphSAGE, LSTM implementations
├── models/                    # Serialized trained model weights (.pkl, .pt)
├── experiments/               # Empirical evaluation logs, ablation studies, SHAP CSVs
├── data/                      # Raw, processed, and synthetic network data
├── hf_space/                  # Hugging Face Space standalone deployment bundle
├── run_pipeline.py            # End-to-end training and feature generation pipeline
├── verify_all.py              # System validation & sanity test suite
├── requirements.txt           # Python dependency specifications
└── README.md                  # Project documentation
```

---

## 🔬 Academic & Research Context

This project was developed at the **Vishwakarma Institute of Technology (VIT Pune)** as an engineering design and innovation research project.

- **Primary Benchmark Datasets**:
  - [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (Canadian Institute for Cybersecurity)
  - [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) (AWS Attack Simulation)
- **Problem Statement**: Traditional Intrusion Detection Systems (IDS) trigger thousands of disconnected alerts daily without contextualizing topological progression. This research models cybersecurity defense as a **dynamic graph prediction challenge**, identifying the most probable subsequent attack hops before lateral exploitation occurs.

---

## 📜 License & Ethical Use

Distributed under the **MIT License**. See `LICENSE` for more information.

> **Defensive Cybersecurity Notice**: This project is exclusively developed as a defensive cybersecurity research tool and decision-support system. All experimental validation was conducted on public academic benchmark datasets and authorized local testbed networks. It contains no offensive exploitation capabilities or payload delivery systems.
