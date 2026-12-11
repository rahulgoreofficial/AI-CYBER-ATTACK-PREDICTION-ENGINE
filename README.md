# 🛡️ AI Cyber Attack Prediction Engine

### *Proactive Threat Anticipation, Graph Intelligence & Dynamic Risk Prioritization*

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.1%2B-EE4C2C?logo=pytorch&logoColor=white)](https://pytorch.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-8.2-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![XGBoost](https://img.shields.io/badge/XGBoost-2.0%2B-eb4224)](https://xgboost.readthedocs.io/)
[![Cytoscape.js](https://img.shields.io/badge/Cytoscape.js-3.34-ea580c)](https://js.cytoscape.org/)
[![Detailed Report](https://img.shields.io/badge/Report-Detailed%20PDF-8b5cf6)](AI_Cyber_Attack_Prediction_Engine_Detailed_Report.pdf)
[![License](https://img.shields.io/badge/License-Academic%20%2F%20MIT-green)](#license)

> **"Predict where an attack is likely to propagate next and help defenders decide what to protect first."**

The **AI Cyber Attack Prediction Engine** is a proactive cybersecurity decision-support platform designed to shift incident response from reactive alert fatigue to anticipatory defense. By combining **temporal attack propagation analysis**, **network graph topology**, **unsupervised anomaly detection**, **graph neural networks (GNN)**, and **explainable AI (Tree SHAP)**, the system forecasts future lateral movement targets, computes multi-factor dynamic risk scores, and prescribes prioritized MITRE ATT&CK mitigation playbooks in real time.

---

## 🌟 Key Highlights & Innovations

- **Triple-Domain Execution**:
  - **Live Physical Wi-Fi / LAN Network**: Zero-hardcoded Layer-2 active discovery of real connected devices (smartphones, IoT devices, smart TVs, routers, and workstations) with live `/sim/*` alert & mobile endpoint overlay.
  - **21-Node Campus Benchmark Network**: Evaluated across 15 temporal attack windows using CICIDS2017 and CSE-CIC-IDS2018 datasets.
  - **Live Simulation Lab (3–5 Devices)**: Real-time multi-device SOC demonstrator (`target.py :9001` & `attacker.py :9002`) featuring automatic mobile browser identification, calibrated `forecaster_v1` next-target prediction, virtual isolation, and evaluation tracking.
- **Hardware Layer-2 Discovery Engine**: High-speed parallel Win32 `SendARP` sweeper (128 concurrent workers) bypassing ICMP firewall blocks to identify stealthy endpoints in under 4 seconds.
- **100% Dynamic Network Detection & Mobile Target Auto-ID**: Dynamically discovers host machine BIOS, default gateway IP from OS routing tables, and active `/24` subnets; companion Target app (`:9001`) automatically identifies LAN mobile viewers (`Mobile Device (<ip>)`) while keeping callback URLs intact.
- **Full-Duplex WebSocket Push**: Monotonic `seq`-numbered `/ws/network` stream syncing physical LAN events (`connect`, `disconnect`, `update`, `network_switch`, `full_scan`) and live simulation lab snapshots (`sim_snapshot`, `campaign_update`, `forecast_update`, `forecast_evaluated`) with zero relayout flicker.
- **Multi-Model AI Zoo & Research Forecaster**: Side-by-side inference with XGBoost, Isolation Forest, Hybrid XGBoost+IF, GraphSAGE GNN, Temporal LSTM, and exported calibrated pairwise ranker **`forecaster_v1`** evaluated across 5,000 synthetic campaigns (`campaigns_v1`).
- **Explainable AI (XAI)**: Live `TreeExplainer` SHAP attributions when XGBoost runs (with honest `rule-based` fallback attribution labeling when running portable baselines) revealing *why* specific endpoints are prioritized for defense.
- **MITRE ATT&CK Defensive Playbooks**: Context-aware mitigation strategies tailored to discovered vulnerabilities, open ports, Schema V2 detections (`PORT_SCAN_PATTERN`, `HIGH_RATE_BURST`, `MULTI_STAGE_SEQUENCE`), and topology centrality.
- **Single-Click Desktop Launcher (`Launch CyberShield AI.bat`)**: One-click Tkinter stack orchestrator (`launcher.py`) managing Backend, Frontend, Endpoint (`:9001`), Generator (`:9002`), tabbed logs, Mobile URL copy, and Windows Firewall helpers.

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

### Next-Target Forecasting Research Benchmark (`campaigns_v1` & `forecaster_v1`)

For multi-step lateral movement research, `research/campaign_sim/` generates `data/campaigns_v1` (`5,000` seeded campaigns, `17,458` transitions, seed `20260410`) evaluated with strict zero-leakage (`tools/check_no_leak.py`), validation-only tuning, and 5 evaluation seeds (`[101, 202, 303, 404, 505]`) over a unified **22-feature schema** (`research/forecast/features.py` + `models/forecaster_v1/feature_schema.yaml`):

| Model / Baseline | Top-1 (Mean) | 95% CI | Top-3 (Mean) | MRR | ECE |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Bayes-Optimal 1-Hop Ceiling** *(overall)* | **0.52853** | `[0.52112, 0.53593]` | **0.86442** | — | — |
| **Ensemble (`forecaster_v1` tier)** | **0.41718** | `[0.39753, 0.43490]` | 0.81317 | **0.62608** | **0.03668** |
| **GNN Scorer** | 0.41487 | `[0.39522, 0.43297]` | 0.81240 | 0.62518 | 0.03731 |
| **GRU Sequence Scorer** | 0.41448 | `[0.39442, 0.43336]` | 0.81549 | 0.62432 | 0.04098 |
| **XGBoost Pairwise Ranker (`forecaster_v1`)** | 0.41063 | `[0.38983, 0.42990]` | **0.81741** | 0.62233 | 0.08602 |
| **Empirical Markov Chain** *(trained baseline)* | 0.39099 | `[0.37403, 0.40909]` | 0.80778 | 0.61182 | 0.20893 |
| **Shortest-Path Proximity** | 0.38444 | `[0.36863, 0.40217]` | 0.79083 | 0.60309 | 0.07571 |
| **Existing Risk Engine Baseline** | 0.37635 | `[0.35863, 0.39407]` | 0.72843 | 0.57581 | 0.25106 |
| **Degree Baseline** | 0.11633 | `[0.10439, 0.12751]` | 0.25385 | 0.24896 | 0.02340 |
| **Uniform Random** *(pool chance)* | 0.06780 | `[0.05893, 0.07820]` | 0.16217 | 0.17431 | 0.03169 |

- **Negative Leakage Control:** Under the unpredictable `uniform_random` policy (`n_steps = 393`), `xgboost_ranker` scores `0.32061` Top-1 (`[0.27475, 0.36641]`) vs `0.33233` 1-hop chance, confirming zero future-route leakage.
- **Ablation (`ablations.csv`):** `topology_only` achieves `0.41140` Top-1 vs `behaviour_only` at `0.29237`; internal lateral records add `+0.0042` (`0.41294 -> 0.41718`).
- **Streaming ML Detector (`research/outputs/detector_eval.json`, `7,054` unseen noisy/decoy windows):** `xgboost_classifier` reaches Precision `0.91227`, Recall `0.66291`, F1 **`0.76785`**, ROC-AUC `0.88957`, PR-AUC **`0.90378`**, mean delay **`0.5577 s`** (vs `rule_detector` Precision `1.000`, F1 `0.13666`, mean delay `1.6931 s`).
- **One-Command Reproduction:** Run `make reproduce` (or `.\venv\Scripts\python.exe research/reproduce.py`, or `--quick` for a ~25 s 120-campaign smoke build) to regenerate datasets, train models, run evaluations, and build PNG/PDF figures (`research/outputs/figures/fig1..fig7`) + LaTeX tables (`research/outputs/latex/*.tex`). See [`research/README.md`](research/README.md) and [`models/forecaster_v1/MODEL_CARD.md`](models/forecaster_v1/MODEL_CARD.md).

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

Built with **React 19**, **Vite 8**, and **Cytoscape.js 3.34**, featuring a dark glassmorphism SOC aesthetic (`#0b0b14` canvas, `#9b5cff` purple, `#ff1f3d`/`#ff4d5a` alert crimson, `#2ecc71` normal, `#ffb020` forecast, `#6c8cff` isolated):

- **Interactive Topology Graph & Pulsing Attack Highlighting**:
  - Distinct SVG geometric shapes for device categories: **Servers** (`round-rectangle`), **Routers** (`diamond`), **Switches** (`hexagon`), **Mobile Devices** (`round-pentagon`), and **IoT** (`round-octagon`), with `[virtual]` / `[Monitored Endpoint]` badges.
  - Active attacks highlight the targeted node in **bright crimson (`#ff1f3d`)** with a white ring, `[UNDER ATTACK]` label, animated pulsing red halo (respecting `prefers-reduced-motion`), and an in-card **`UNDER ATTACK:`** status strip + dashboard **`Network Under Attack`** banner across **both** **`Real Wi-Fi / LAN Devices`** and **`Live Simulation`** modes.
- **Triple Network Source Switcher**: Toggle seamlessly between **Real Wi-Fi / LAN Devices** (`SendARP` + overlaid live lab alerts), **Enterprise Simulation (21 Nodes)**, and **Live Simulation (3-device lab)** — plus dedicated **`Live Incident`** workbench.
- **Campaign, Attack Properties & Live Evaluation Panels**: Shows multi-hop attacker progress, streaming ML properties (port-order scatter, inter-arrival histogram, rate chart, ATT&CK stage ladder), top-3 calibrated forecasts (`"Estimate, not a guarantee"`), SHAP vs rule-based breakdown, and `LiveEvaluator` metrics (`demo statistics (small n)`).
- **Subnet Details Modal & Live Notifications**: Full peer inspection displaying MAC addresses, OUI vendors, open ports, latency, and bounded max-3 toast alerts for connect/disconnect, alerts, forecasts, isolation, and verification.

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

### Live Simulation Lab Endpoints (`/sim/*` + Companion Apps)

Optional shared-secret guard: configure `security.control_secret` in [`config/lab.yaml`](config/lab.yaml) (or `CYBERSHIELD_LAB_TOKEN` env var) to protect `/sim/isolate/{id}`, `/sim/restore/{id}`, `/sim/restore-all`, `/sim/reset`, `/control/isolate`, and `/control/restore` with constant-time `X-CyberShield-Lab-Token` verification.

| Endpoint | Method | Body / Params | Description |
| :--- | :---: | :--- | :--- |
| `/sim/ping` | `GET` | — | Lightweight preflight returning `{ok, service, version, server_time, port, lan_ip, lan_ips}` |
| `/sim/lab/roster` | `GET` | — | Online monitored endpoints with `reachable_from_engine` status (no risk/criticality leakage) |
| `/sim/register` | `POST` | `{id, name, role, url, ip}` | Endpoint registration & ~1.5 s heartbeat; returns authoritative `{state}` (`normal\|under_attack\|predicted\|isolated`) and triggers engine reach-back verification |
| `/sim/ingest` | `POST` | `{events:[{src_ip,dst_id,dst_port,flows,...}]}` | Schema V2 synthetic telemetry ingestion (`max 10` events/batch, ports `1..65535`, flows `1..500`); rejects leakage keys like `campaign_hint`; runs rule + IF + XGBoost detector |
| `/sim/state` | `GET` | — | Full authoritative lab snapshot (`devices`, `edges`, `incident`, `alerts`, `campaigns`, `audit`, `metrics`, `latest_forecast`, `telemetry`, `provenance`, `seq`) |
| `/sim/config` | `POST` | `{mode, auto_isolate}` | Switch forecast mode (`forecaster_v1` \| `markov` \| `top_ranked` \| `weighted_random`) and toggle automatic isolation |
| `/sim/isolate/{dev_id}` | `POST` | — | Virtually isolate a lab node and push `/control/isolate` to the registered endpoint |
| `/sim/restore/{dev_id}` | `POST` | — | Lift virtual isolation on one lab device and push `/control/restore` |
| `/sim/restore-all` | `POST` | — | Restore all lab devices and close the active incident cleanly |
| `/sim/reset` | `POST` | — | Reset sliding windows, cooldowns, active incident, and states (preserves SQLite audit log) |
| `/sim/verify/{dev_id}` | `POST` | — | Query endpoint `GET /status` to verify endpoint mode matches engine state |
| `/sim/eval/hop` | `POST` | `{campaign_id, from, to}` | Write-only ground-truth hop start timestamped with server clock for `LiveEvaluator` |
| `/sim/eval/summary` | `GET` | — | Live session hit@1 / hit@3 / rank / lead time summary (`demo statistics (small n)`) |
| `/sim/export/audit.csv` | `GET` | — | Download persisted SQLite audit trail as CSV (`provenance: lab_generated`) |
| `/sim/export/incidents.json` | `GET` | — | Download persisted incident & latency history as JSON (`provenance: lab_generated`) |
| `/sim/dataset-card` | `GET` | — | Offline Markdown rendering of `docs/DATASET_CARD.md` |

- **Monitored Endpoint App (`cybershield_sim/target_app/target.py`, default `:9001`):** Exposes `GET /status` (`sim_demo_victim: true` handshake), `POST /sim/hit` (`200` / `503` when isolated), `POST /control/isolate`, `POST /control/restore`, `POST /api/identity` (customizable display `name`, `role`, `ip`), and `GET /events` (SSE stream + automatic mobile browser detection on `GET /`).
- **Telemetry Generator App (`cybershield_sim/attacker_app/attacker.py`, default `:9002`):** Exposes `GET /api/state`, `POST /api/probe`, `POST /api/start`, `POST /api/stop`, and `GET /events` (SSE), enforcing the `<= 2 req/s` rate cap and keeping planned multi-hop routes private from the engine.

---

## 🚀 Quick Start & Installation

### Prerequisites

- **Python 3.10+**
- **Node.js 18+** and **npm**
- Windows OS recommended for native Win32 `SendARP` Layer-2 scanning (Linux/macOS fallback included)

### 0. Single-Click Unified Launcher (Recommended on Windows)

Double-click **[Launch CyberShield AI.bat](Launch%20CyberShield%20AI.bat)** (or run `.\venv\Scripts\python.exe launcher.py`; pass `--with-lab` to boot all 4 apps immediately) to open the dark-mode **CyberShield AI — Stack Launcher**:

- **One-Click Controls:** **▶ Start Backend + Frontend** starts Uvicorn (`0.0.0.0:8000`) and Vite (`0.0.0.0:5173`), or click **⚡ Start All 4 (Demo Lab)** to also start the local Endpoint (`:9001`) and Generator (`:9002`) with dynamic LAN/mobile auto-identification preserved.
- **Mobile & Multi-Device Ready:** Displays live status badges, copyable LAN Engine URL (`http://<your-ip>:8000`) & **Copy Mobile URL** (`http://<your-ip>:9001`) for opening the Target app from a smartphone on the same Wi-Fi, plus a **Copy Firewall Rule** button if Windows Defender blocks incoming LAN connections to `venv`.
- **Full Diagnostics & Clean Teardown:** Tabbed console logs (`Backend Logs`, `Frontend Logs`, `Endpoint (:9001)`, `Generator (:9002)`, `Launcher Events`), Desktop shortcut creation, Win32 Job Object process supervision, and full-tree **Stop All** teardown.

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

### Running on 4-5 PCs

Use this setup when running the central engine + dashboard on PC1, the telemetry generator on PC2, and 2–4 monitored endpoints on PC3–PC5 on the same Wi-Fi router or personal hotspot. All apps bind `0.0.0.0` by default and print their LAN URLs at startup. Non-main apps (`target.py` and `attacker.py`) require `--engine` (or `CYBERSHIELD_ENGINE_URL` / saved settings).

1. **PC1 — Main Backend (:8000) & React Dashboard (:5173)**:
   ```powershell
   # Find PC1's Wi-Fi/LAN IPv4 (check adapter with default gateway)
   python tools/lab_doctor.py ips

   # Terminal 1: FastAPI central engine
   .\venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000

   # Terminal 2: React SOC Dashboard accessible over LAN
   cd frontend
   npm run dev -- --host
   ```
   Open `http://localhost:5173` (or `http://<PC1_IP>:5173`) and switch to **`Live Simulation (3-device lab)`** or **`Live Incident`**.

2. **PC3, PC4, PC5 — Monitored Endpoints (:9001, one per PC with unique `--id`/`--name`)**:
   ```powershell
   # Verify outbound adapter toward PC1 first
   python tools/lab_doctor.py ips --toward <PC1_IP>

   # PC3 (Workstation)
   python cybershield_sim/target_app/target.py --engine http://<PC1_IP>:8000 --id PC-03 --name Finance-Laptop --role workstation --port 9001

   # PC4 (Server)
   python cybershield_sim/target_app/target.py --engine http://<PC1_IP>:8000 --id PC-04 --name App-Server --role server --port 9001

   # Optional: pass --advertise-ip <THIS_PC_WIFI_IP> if VirtualBox/Docker/VPN is active
   # Optional: pass --announce to broadcast UDP discovery JSON every 3 s on port 9099 (blocked if client isolation is on)
   ```
   > **Mobile Phone Target Shortcut:** Start `target.py` without `--id`/`--name` on PC1 (or via **Start Endpoint** in `launcher.py`) and open `http://<PC1_IP>:9001` from a smartphone on the same Wi-Fi. The app automatically identifies as `Mobile Device (<phone_ip>)` (role `mobile`) while preserving PC1's callback URL, or lets you set any custom name/role via **✎ Identity** (`POST /api/identity`). Both `Real Wi-Fi / LAN Devices` and `Live Simulation` views highlight the targeted device in pulsing red (`#ff1f3d`).

3. **PC2 — Synthetic Telemetry Generator (:9002)**:
   ```powershell
   python cybershield_sim/attacker_app/attacker.py --engine http://<PC1_IP>:8000 --port 9002
   ```
   Open `http://localhost:9002`. The generator polls `GET http://<PC1_IP>:8000/sim/lab/roster` every `2 s`, displays selectable endpoint cards, and runs its own `GET {url}/status` reachability check (`Eng->Ep` and `Gen->Ep` matrix). A manual **"Add endpoint by URL"** input remains available as a fallback.

#### Windows Firewall Setup (Private Profile Only)
Run **PowerShell as Administrator** on your authorized lab PCs after setting the Wi-Fi connection network profile to **Private** (Settings -> Network & Internet -> Wi-Fi -> Network profile -> Private):
```powershell
New-NetFirewallRule -DisplayName "CyberShield Lab TCP" -Direction Inbound -Protocol TCP -LocalPort 8000,5173,9001,9002 -Profile Private -Action Allow
# Only if using optional --announce UDP discovery:
New-NetFirewallRule -DisplayName "CyberShield Lab UDP Announce" -Direction Inbound -Protocol UDP -LocalPort 9099 -Profile Private -Action Allow
```

#### Wi-Fi Hotspot & Client Isolation Tips
- **College / Enterprise Wi-Fi AP Client Isolation**: Campus networks commonly block peer-to-peer Wi-Fi traffic and UDP broadcasts (`--announce`). If peers time out despite open Private firewall rules, switch all 4–5 laptops onto a **personal phone hotspot** or dedicated travel router (with **AP/Client Isolation disabled**).
- **HTTP Roster vs UDP Broadcast**: Even when UDP broadcast (`--announce`, off by default) is blocked, `/sim/lab/roster` works over standard HTTP as long as endpoints and the generator can reach PC1 `:8000`, and direct generator-to-endpoint calls succeed as long as PC2 can reach PC3–PC5 `:9001`.

#### Multi-PC Troubleshooting (`tools/lab_doctor.py`)

| Symptom | Root Cause | Verification & Fix |
| :--- | :--- | :--- |
| Target refuses to start (`--engine ... is required`) | Omitted `--engine` across PCs | Pass `--engine http://<PC1_IP>:8000` (or set `CYBERSHIELD_ENGINE_URL`) |
| Dashboard shows warning: `PC-03 registered but engine cannot reach ...` | Wrong advertised IP (VirtualBox/WSL `192.168.56.x`/`172.x`/loopback) or firewall blocking `:9001` | Run `python tools/lab_doctor.py ips --toward <PC1_IP>`; allow TCP `9001` on PC3 Private profile or pass `--advertise-ip <WIFI_IP>` |
| Generator roster shows `Gen->Ep: FAIL (ConnectTimeout)` while `Eng->Ep: OK` | Firewall on target PC allows PC1 or subnet issue between PC2 & PC3 | Run `python tools/lab_doctor.py listen 9001` on PC3 and `python tools/lab_doctor.py check http://<PC3_IP>:9001` from PC2 |
| `Endpoints online (0)` on dashboard and target shows `Engine: engine not reachable` | Main backend not bound to `0.0.0.0`, wrong `--engine` IP, or PC1 firewall blocks `:8000` | Ensure `--host 0.0.0.0` on PC1; run `python tools/lab_doctor.py diagnose --engine http://<PC1_IP>:8000` from PC2/PC3 |
| Campus Wi-Fi drops packets / `--announce` fails | AP Client Isolation enabled on Wi-Fi | Move all lab PCs onto a phone hotspot or local travel router with client isolation off |

### 6-Minute College Presentation Demo Script (Multi-PC Lab)
1. **Min 0–1 (5-PC Discovery & Readiness):** Show **`Live Simulation (3-device lab)`** on PC1; verify `sim socket: live`, `Endpoints online (2-4)`, `Lab telemetry` provenance chip, and clear separation between physical monitored endpoints (`Monitored Endpoint`) and `virtual (synthetic)` assets.
2. **Min 1–2 (Multi-Victim Campaign & Independent Detection):** On PC2 (`attacker.py` `:9002`), select the discovered endpoints from `/sim/lab/roster`, choose a deterministic seed + policy (`vulnerability_greedy` / `criticality_seeking`), and click **Start Campaign**. Within **< 6 seconds**, `PORT_SCAN_PATTERN` / ML anomaly detection fires independently from raw telemetry over `/ws/network`.
3. **Min 2–4 (Next-Target Forecast, Attack Properties & SHAP):** Open **`Dashboard`** and **`Live Incident`** side-by-side: inspect the animated lateral edges, **`Attack Properties`** (port-order scatter, inter-arrival histogram, rate chart, 4-stage ladder), and **`Predicted Targets`** (`forecaster_v1` top-3 ranked candidates with *"Estimate, not a guarantee"* and **`SHAP (TreeExplainer)`** or **`rule-based`** feature attributions).
4. **Min 4–5 (Virtual Containment, Live Verification & Evaluation Ledger):** Click **`Contain alerted node`** (or forecasted target) -> confirm in-page modal. Observe the target screen enter `ISOLATED` (`HTTP 503` on new synthetic hits), click **`Verify containment`** (`GET /status` live proof), and inspect the **`Live Evaluation`** panel as hops complete (`HIT@1` / `HIT@3`, lead time, explicitly labelled `demo statistics (small n)`).
5. **Min 5–6 (Restore, Provenance & Offline Science Recap):** Click **`Restore all`**, verify all endpoints return to `normal`, export CSV/JSON (`"provenance": "lab_generated"`), and optionally show **`Model Metrics`** + offline benchmark figures (`research/outputs/figures/`) contrasting the Bayes-optimal ceiling vs `forecaster_v1`.

### Quick Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `Endpoints online (0)` despite running `target.py` | Wrong `--engine` IP or Windows Firewall blocking TCP `8000` | Verify `http://<MAIN_PC_IP>:8000/sim/ping` from Device B; allow port `8000` inbound |
| `Probe Target` fails from Device C | Router AP/Client Isolation enabled or port `9001` blocked | Use phone hotspot without client isolation; allow port `9001` on Device B |
| `sim socket: reconnecting` in header | Backend restarted or transient Wi-Fi drop | UI falls back automatically to 2 s REST polling on `/sim/state` and resyncs via `sim_snapshot` once reconnected |
| Node shows `offline` on graph | Endpoint heartbeat absent > 10 s | Confirm `target.py` process is still running; heartbeat reconnects automatically |
| Forecaster shows `Fallback active` pill | `models/forecaster_v1` missing or schema mismatch | Re-run `python research/reproduce.py` or inspect `/sim/state -> latest_forecast.fallback_reason` |

### Examiner FAQ

1. **Is this performing any real cyberattack, port scan, or host firewall modification?**  
   No. Telemetry events sent to `POST /sim/ingest` are synthetic JSON records with integer port labels. Neither the engine nor the generator opens raw sockets toward reported ports, modifies OS firewalls, or executes commands from remote inputs. Containment (`isolated`) is purely virtual state synchronization across HTTP.
2. **Why is this a Next-Target Forecaster rather than a generic IDS?**  
   A traditional IDS emits isolated per-host alerts (`PORT_SCAN_PATTERN`, `HIGH_RATE_BURST`). CyberShield AI uses those alerts plus graph topology, vulnerability/criticality attributes, and behavioral stream features (`research/forecast/features.py`) to forecast a ranked distribution over the *most probable next node* before lateral progression continues.
3. **Does the forecaster cheat by reading the attacker's planned path or the evaluation ledger?**  
   No. Both static AST checks (`tools/check_no_leak.py`) and runtime byte-identity tests (`tests/test_s6_online_forecast.py`) enforce that forecasting modules have zero import or data path to `LiveEvaluator` (`sim_audit.db`) or the generator's route list (`attacker.py` never transmits future hops to the engine).
4. **Why show offline synthetic campaign metrics alongside live demo statistics?**  
   In a live 3–5 PC presentation, `n` (number of hops) is tiny (2–4), so live hit rates are explicitly labelled **`demo statistics (small n)`**. Rigorous model accuracy, calibration (Brier/ECE), ablations, and multi-seed 95% confidence intervals are measured offline across 5,000+ seeded campaigns (`research/outputs/`) alongside the random-control chance baseline and Bayes-optimal predictability ceiling.
5. **Can offline offline/online feature extraction drift apart?**  
   No. Both offline training/evaluation (`research/forecast/`) and live online inference (`backend/app/services/forecast_service.py`) import `extract_candidate_features` and `feature_schema.yaml` from the same `research/forecast/features.py` module, verified by deterministic golden parity tests.

### SOC & Architecture Glossary

| Term | Definition in CyberShield AI |
| :--- | :--- |
| **Synthetic Telemetry** | Rate-capped (`<= 2 req/s`, `<= 10 events/req`) JSON flow summaries sent to `POST /sim/ingest` for lab validation (`provenance: lab_generated`). |
| **Alert Signature** | Rule or ML pattern detector over a 10 s sliding window per `(src_ip, dst_id)` (`PORT_SCAN_PATTERN` T1046, `HIGH_RATE_BURST` T1499, `MULTI_STAGE_SEQUENCE`). |
| **Next-Node State Forecast** | Ranked distribution over uncompromised reachable assets produced by `forecaster_v1` (XGBoost ranker) or fallback Markov/heuristic baselines (*"Estimate, not a guarantee"*). |
| **Containment (Virtual Isolation)** | Software state transition (`POST /sim/isolate/{id}` + `POST /control/isolate`) causing monitored endpoints to reject subsequent synthetic hits with `HTTP 503`. |
| **Evaluation Ledger** | Write-only record of ground-truth hop starts (`POST /sim/eval/hop`) isolated from all forecasting modules and used solely by `LiveEvaluator`. |
| **Monitored Endpoint** | Live companion FastAPI node (`target_app/target.py`) advertising `GET /status` (`sim_demo_victim: true`) and heartbeating every ~2 s to the central engine. |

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
│       ├── api/               # API Routers (/api/network, risk, predictions, explanation, attack_path, evaluation)
│       ├── routers/sim.py     # /sim/* live multi-device simulation lab & evaluation endpoints
│       ├── models/            # Pydantic v2 validation schemas
│       ├── recommendations/   # MITRE ATT&CK mitigation rule engine
│       ├── services/          # scanner, lan_service (+ sim overlay), sim_bridge, forecast_service, live_evaluator
│       └── main.py            # FastAPI entry point, lifespan, WebSocket /ws/network manager
├── config/
│   ├── lab.yaml               # Central lab URLs, ports, thresholds, rate caps, optional control token
│   └── sim_topology.json      # 5 virtual lab assets, edge proximity weights & roles
├── cybershield_sim/
│   ├── target_app/            # Monitored Endpoint (:9001) + mobile auto-ID + /api/identity + SSE UI
│   ├── attacker_app/          # Synthetic Telemetry Generator (:9002) + multi-hop scripted campaigns
│   └── mock_engine/           # Standalone mock engine for contract testing
├── docs/                      # Architecture, Stage S0-S11 reports, runbook, viva Q&A, BUGS.md, screenshots
├── frontend/
│   ├── src/
│   │   ├── components/        # NetworkGraph (pulsing attack highlights), LiveIncidentPage, CampaignPanel, SHAP, etc.
│   │   ├── hooks/             # useSimSocket.js (monotonic seq WebSocket + REST snapshot sync)
│   │   ├── pages/             # Dashboard.jsx (Real LAN, 21-Node Campus, & Live Sim modes + attack banners)
│   │   ├── services/          # api.js (Axios HTTP client + optional X-CyberShield-Lab-Token forwarding)
│   │   └── index.css          # Dark glassmorphism design system
│   ├── package.json
│   └── vite.config.js
├── ml/                        # Data ingestion, flow/graph/temporal features, XGBoost/IF/GraphSAGE/LSTM trainers
├── models/
│   └── forecaster_v1/         # Exported calibrated XGBRanker, feature_schema.yaml, MODEL_CARD.md
├── research/
│   ├── campaign_sim/          # Seeded synthetic multi-hop campaign simulator (5,000 campaigns)
│   ├── forecast/              # Shared 22-feature extractor (features.py), rankers, calibration & metrics
│   ├── outputs/               # Benchmark CSVs, LaTeX tables (.tex), PNG/PDF figures (fig1..fig7), detector_eval.json
│   └── reproduce.py           # Single-command dataset -> train -> eval -> figure reproduction script
├── paper/outline.md           # Research manuscript outline & claims verification checklist
├── tests/                     # Unit, contract, S1-S10 stage suites, mobile/LAN overlay tests & Playwright sync
├── tools/                     # lab_doctor.py, check_no_leak.py, s8_playwright_runner.py, soak & rehearsal harnesses
├── Launch CyberShield AI.bat  # Windows 1-click GUI launcher entrypoint
├── launcher.py                # Cross-stack desktop orchestrator (Backend, Frontend, Endpoint, Generator)
├── generate_detailed_report.py# ReportLab PDF technical report generator
├── AI_Cyber_Attack_Prediction_Engine_Detailed_Report.pdf  # Compiled comprehensive technical report
├── Makefile                   # make reproduce / reproduce-quick / test-no-leak targets
├── requirements.txt           # Pinned Python dependencies
└── README.md                  # Project documentation
```

---

## 📄 Detailed Technical Report

A comprehensive PDF technical report covering architecture, hardware ARP discovery, ML/GNN/LSTM benchmarks, `forecaster_v1` research metrics & figures, live 3-device simulation lab, API contracts, security hardening, and operational runbooks is generated via [`generate_detailed_report.py`](generate_detailed_report.py):

```powershell
.\venv\Scripts\python.exe generate_detailed_report.py
# Output: AI_Cyber_Attack_Prediction_Engine_Detailed_Report.pdf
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
