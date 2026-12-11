# Paper Outline — Proactive Next-Target Cyber Attack Forecasting & Closed-Loop Containment Verification

**Working Title:** *Forecasting Next-Hop Lateral Movement Over Graph Topology and Synthetic Stream Telemetry: Empirical Ceilings, Calibrated Rankers, and an Authorized LAN Testbed*

---

## 1. Introduction
- **Motivation:** Conventional IDS tools (`Suricata`, rule thresholds) emit reactive per-host alerts without ranking which connected asset is most likely to be targeted next before lateral movement succeeds.
- **Core Thesis:** Modeling multi-stage progression as conditional ranking over reachable graph nodes combining structural topology attributes (`criticality`, `vulnerability`, `zone`, centralities) with short-horizon pre-hop behavioral telemetry improves Top-1/Top-3 prediction and calibration over static heuristics while respecting theoretical predictability bounds.
- **Contributions:**
  1. A seeded synthetic lateral-movement campaign simulator (`campaigns_v1`: 5,000 campaigns, 48 graphs, 8–60 nodes, 5 stochastic attacker policies with Bayes-optimal ceilings and an unpredictable `uniform_random` negative control).
  2. A zero-leakage single-codepath feature pipeline (`features.py` + `feature_schema.yaml`) benchmarked across heuristic baselines, empirical Markov models, `XGBRanker`, `GraphSAGE`, `GRU`, and a calibrated `ensemble`.
  3. Honest empirical characterization of feature dominance (topology vs behavior vs lateral records), calibration (`ECE`, `Brier`), dropout/noise robustness, and streaming detection latency (`Rule` vs `Isolation Forest` vs `XGBoost`).
  4. A live 3–5 PC authorized LAN demonstrator linking real-time telemetry ingestion, Tree SHAP explanations, virtual endpoint containment, and write-only evaluation ledgers.

## 2. Related Work `[Placeholders — Literature Review Fill]`
- `[RW-1]` Attack graphs and Markovian lateral movement modeling `[cite attack graph traversal / Bayesian attack graph papers]`.
- `[RW-2]` ML-based Intrusion Detection & Graph Neural Networks for security telemetry `[cite CICIDS / GraphSAGE / temporal IDS papers]`.
- `[RW-3]` Calibration, uncertainty quantification, and explainable SOC decision support `[cite Tree SHAP / ECE / security alert triage papers]`.
- `[RW-4]` Leakage pitfalls in cybersecurity ML benchmarks `[cite Arp et al. "Dos and Don'ts" / temporal split studies]`.

## 3. Problem Formulation
- Given a connected attributed graph $G = (V, E)$ with node attributes (role, criticality, vulnerability, exposure, zone), compromised set $C_t \subset V$, current focus node $u_t \in C_t$, and Schema V2 telemetry stream $X_{\le t}$, learn a scoring function $f_\theta(v \mid G, C_t, u_t, X_{\le t})$ inducing a calibrated probability distribution over candidate targets $v \in V \setminus C_t$.
- Contrast with binary IDS classification: detection estimates $P(\text{malicious} \mid w)$ on a window $w$, whereas forecasting ranks next hops $P(v_{t+1} \mid u_t, X_{\le t})$ and measures lead time before hop execution.

## 4. Seeded Campaign Generator (`research/campaign_sim/`)
- 4 topology families (`tiered_enterprise`, `barabasi_albert`, `small_world`, `erdos_renyi`), 8–60 nodes.
- 5 softmax policy families ($\tau, \varepsilon$): `vuln_greedy`, `proximity_first`, `crit_seeking`, `mixture`, and negative-control `uniform_random`.
- Schema V2 flow records (`external` + `internal` lateral style), dwell times across MITRE stages (`TA0043 -> TA0007 -> TA0001 -> TA0003 -> TA0010`), stochastic pre-hop probing, and non-triggering decoy bursts.
- Strict separation between observable `events.jsonl` and ground-truth `ground_truth.jsonl` (zero `campaign_hint` or future hop leakage).

## 5. Method
- **Shared Feature Schema (`feature_schema.yaml` v1.0.0, 22 features):** 13 structural/topology features + 9 behavioral/probing features (`features.py`), shared identically by offline training and live online `ForecastService`.
- **Forecasting Baselines & Learned Models:** `uniform_random`, `degree`, `criticality_only`, `vulnerability_only`, `shortest_path_proximity`, `empirical_markov`, `existing_risk_engine`, `xgboost_ranker` (`rank:pairwise` + temperature scaling $T=1.25$), `gnn_scorer` (`GraphSAGE`), `gru_scorer`, and `ensemble`.
- **Streaming Detection (`WindowDetectorModel`):** Sliding 10 s rule signatures (`T1046`, `T1499`, multi-stage composition) paired with benign-fitted `Isolation Forest` and supervised `XGBoost` window classifiers.

## 6. Experimental Protocol
- **Three Splits:** `chronological` (`2,596` test steps), `unseen_topologies` (disjoint graphs), `unseen_policies` (holding out `mixture` solely for test).
- **Statistical Rigor:** 5 random seeds `[101, 202, 303, 404, 505]`, 95% bootstrap confidence intervals, validation-only hyperparameter tuning, one-shot held-out test evaluation, analytical random-chance reference, and Bayes-optimal ceiling computed from true generator policy logits.

## 7. Results (`research/outputs/tables/` & `figures/`)
- **Main Comparison (`tab:main_comparison`, `fig1`):** `ensemble` achieves `0.41718` Top-1 (`95% CI [0.39753, 0.43490]`), `0.81317` Top-3, `0.62608` MRR, and lowest `ECE = 0.03668`, outperforming `empirical_markov` (`0.39099` Top-1, `ECE = 0.20893`) and `existing_risk_engine` (`0.37635` Top-1, `ECE = 0.25106`) while remaining honestly below the dataset Bayes ceiling (`0.52853` Top-1).
- **Policy Stratification & Negative Control (`tab:policy_stratified`, `fig2`):** Highest predictability on `crit_seeking` (`xgboost_ranker 0.47087` vs ceiling `0.63718`); `uniform_random` policy yields `0.32061` (`[0.27475, 0.36641]`) matching 1-hop random chance (`0.33233`) and ceiling (`0.32019`).
- **Generalization (`tab:split_generalization`):** On `unseen_topologies`, `xgboost_ranker` reaches `0.41407` Top-1 vs `empirical_markov` `0.36586`. On `unseen_policies`, `gnn_scorer` reaches `0.40424` vs `0.38264`.
- **Calibration (`fig3`):** Temperature scaling reduces `ECE` from `0.20893` (Markov) / `0.25106` (heuristic engine) to `0.03668` (`ensemble`) and `0.03731` (`gnn_scorer`).
- **Streaming Detection (`tab:detector_eval`, `fig6`, `fig7`):** Across `7,054` noisy unseen-topology windows, `rule_detector` achieves `1.000` Precision but `0.07334` Recall (`1.693 s` delay); `xgboost_classifier` lifts Recall to `0.66291` (`Precision 0.91227`, `F1 0.76785`, `ROC-AUC 0.88957`, `mean delay 0.5577 s`).

## 8. Ablations & Robustness (`tab:ablations`, `tab:robustness`, `fig4`, `fig5`)
- **Feature Ablation:** `topology_only` attains `0.41140` Top-1 (`0.81895` Top-3) vs `behaviour_only` (`0.29237` Top-1), demonstrating that structural proximity/exposure dominates next-hop choice in this benchmark while pre-hop behavior adds targeted incremental lift (`both = 0.41718`).
- **Lateral Telemetry Ablation:** Including `internal` lateral events moves Top-1 from `0.41294` (`without_lateral`) to `0.41718` (`+0.00424`) — a real but modest effect reported without exaggeration.
- **Robustness & Sensitivity:** Under 50% telemetry event drop + noise, `ensemble` degrades gracefully from `0.41718` to `0.40909` (`drop_25_noise_25`), while increasing softmax temperature $\tau$ narrows learned advantage toward uniform random walk as expected (`fig5`).

## 9. Demonstrator Architecture
- Central FastAPI/Uvicorn engine (`:8000`) + React/Cytoscape dashboard (`:5173`) + companion Monitored Endpoint (`:9001`) and Synthetic Telemetry Generator (`:9002`) over LAN/hotspot.
- Write-only evaluation ledger (`POST /sim/eval/hop`) architecturally isolated from `forecast_service` (`tools/check_no_leak.py`) computing small-$n$ live session `HIT@1`, `HIT@3`, and lead times alongside Tree SHAP explanations and verified virtual containment (`POST /sim/verify/{id}`).

## 10. Limitations & Threats to Validity
- **Synthetic Data Gap:** Offline metrics reflect a parameterized synthetic campaign model (`campaigns_v1`) rather than proprietary enterprise lateral-movement logs.
- **Topology Stationarity:** Edges remain fixed during a trajectory offline; dynamic segmentation mid-campaign is only modeled in the live testbed.
- **Ablation Balance:** Pre-hop probing frequency is modest by design (stealth constraints), limiting standalone `behaviour_only` predictive signal (`0.29237` Top-1).
- **Lab Small-n Constraint:** Live demo statistics summarize 1–10 multi-hop test runs and cannot be interpreted as generalization benchmarks.

## 11. Ethics & Safety
- Zero raw port scanning, zero OS firewall changes, zero payload execution, zero non-lab network targeting.
- Rate-capped synthetic JSON (`<= 2 req/s`, `<= 10 events/req`), explicit `sim_demo_victim` endpoint handshake, optional shared-secret lab token (`X-CyberShield-Lab-Token`), and continuous provenance disclosure (`lab_generated`, `"Estimate, not a guarantee"`).

---

## 12. Claims Checklist (What Results Support vs Do NOT Support)

| Claim | Supported? | Exact Empirical Basis / Boundary |
| :--- | :---: | :--- |
| Learned rankers outperform heuristic & Markov baselines on Chronological and Unseen-Topology splits | **YES** | `ensemble` Top-1 `0.41718` (`95% CI [0.3975, 0.4349]`) vs `empirical_markov` `0.39099`; Unseen Topo `xgb 0.41407` vs `0.36586` (`tab:main_comparison`, `tab:split_generalization`). |
| Temperature-scaled learned scorers produce better-calibrated Top-1 probabilities than uncalibrated Markov/risk baselines | **YES** | `ensemble ECE = 0.03668` and `gnn ECE = 0.03731` vs `markov 0.20893` and `risk_engine 0.25106` (`fig3`). |
| Forecaster uses zero ground-truth leakage and falls back to chance under unpredictable attackers | **YES** | AST check `check_no_leak.py` (`0` paths); byte-identical forecast test; `uniform_random` policy Top-1 `0.32061` vs `0.33233` chance (`tab:policy_stratified`). |
| Combining ML (`xgboost_classifier`) with rules raises recall over rigid signature rules on noisy traffic | **YES** | Recall `0.66291` (`F1 0.76785`, `PR-AUC 0.90378`) vs rule `0.07334` (`F1 0.13666`) on `n=7,054` unseen windows (`tab:detector_eval`). |
| Offline Top-1 accuracy implies 41–42% exact accuracy on unseen real corporate enterprise networks | **NO** | Evaluated exclusively on synthetic `campaigns_v1`; external enterprise validity requires real SOC telemetry evaluation. |
| Behavioral features alone or internal lateral records drive most forecasting performance | **NO** | Ablations show `topology_only` (`0.41140`) far exceeds `behaviour_only` (`0.29237`), and `with_lateral` adds only `+0.00424` Top-1 (`tab:ablations`). |
| Live 3-device demo hit rates prove model statistical superiority | **NO** | Live demo runs have tiny `n` (`2–3` hops) and are labeled `demo statistics (small n)`. |
