# CyberShield AI — Technical Examiner Viva Q&A (32 Questions)

> Honest, technically accurate answers grounded strictly in implemented architecture (`backend/`, `research/`, `cybershield_sim/`) and measured offline/online evaluations.

---

### A. Problem Definition & Positioning

**1. What exactly does CyberShield AI predict?**  
At decision time $t$ following an active security alert on node $u$, it outputs a calibrated ranked probability distribution $P(v \mid G, C_t, u, X_{\le t})$ over uncompromised candidate assets $v \in V \setminus C_t$ predicting which node is most likely to experience the next lateral-movement step.

**2. Why is this NOT just an Intrusion Detection System (IDS)?**  
An IDS answers *"is traffic window $w$ malicious right now?"* and stops at per-host alerts (`T1046` scan, `T1499` burst). CyberShield AI runs detection *upstream* as an input trigger, then performs graph-conditioned **next-target forecasting**, explainable attribution, and closed-loop virtual containment verification downstream.

**3. Is a forecast presented as a deterministic certainty or guarantee?**  
Never. The UI and model card explicitly display `"Estimate, not a guarantee"`, report calibrated Top-1 and Top-3 scores, and show full uncertainty across candidate ranks rather than claiming a 100% deterministic path.

**4. Why separate "Physical Discovered / Monitored Endpoints" from `virtual (synthetic)` nodes?**  
Rehearsal and small LAN labs may have only 1–4 physical laptops. We attach 5 configurable virtual assets (`config/sim_topology.json`) to form realistic multi-hop graphs while explicitly tagging them `virtual (synthetic)` and never matching physical hosts by IP alone so real hardware nodes are never confused with synthetic graph nodes.

---

### B. Zero-Leakage & Feature Engineering

**5. How do you guarantee offline training and online inference extract identical features?**  
Both pipelines share a single module (`research/forecast/features.py`) and versioned schema (`models/forecaster_v1/feature_schema.yaml`, v`1.0.0`, 22 canonical features). An automated parity test (`tests/test_s6_online_forecast.py`) asserts floating-point identity between offline dataset rows and live `ForecastService` feature vectors.

**6. How do you ensure the forecaster cannot cheat by peeking at the generator's planned route or evaluation ledger?**  
Three independent safeguards enforce zero leakage:
1. Generator `attacker.py` keeps `planned_route` strictly internal and transmits only synthetic JSON flow events (`src_ip, dst_id, dst_port, flows`) to `/sim/ingest` and single current-hop timestamps (`POST /sim/eval/hop`) to the isolated evaluation ledger only *after* a hop starts.
2. `IngestIn` and `IngestEvent` reject any `campaign_hint` key with HTTP `422`.
3. Static AST verification (`tools/check_no_leak.py`) runs in `npm run lint:no-leak` and proves forecast modules have `0` import paths to `LiveEvaluator` or `eval_ledger`; runtime tests prove forecasts are byte-identical when the ledger is disabled.

**7. What happens if pre-hop probing events are considered "future information"?**  
They are NOT future oracle labels. Pre-hop probes are observable telemetry records sent *before* the hop occurs toward plausible policy-sampled neighbors (often 1–2 false-lead probes as well as the chosen target), reflecting real reconnaissance noise rather than future hop ground truth.

---

### C. Synthetic Dataset (`campaigns_v1`) & Theoretical Bounds

**8. Why build the `campaigns_v1` synthetic generator instead of training directly on CICIDS2017/CICIDS2018?**  
Public flow datasets like CICIDS contain isolated single-stage traffic bursts lacking multi-hop lateral transition trajectories across known enterprise vulnerability graphs, policy ground truth, and controllable Bayes ceilings. `campaigns_v1` explicitly supplies 5,000 connected multi-hop campaigns (`17,458` transitions) with full graph attributes while clearly marking provenance as `lab_generated`.

**9. What is the Bayes-optimal predictability ceiling, and why isn't it 100%?**  
In `campaigns_v1`, next-hop selection uses a softmax choice rule $P(v) \propto \exp(\text{score}(v)/\tau)$ mixed with exploration noise $\varepsilon$, plus an uninformative `uniform_random` policy (15% of campaigns). Even an oracle knowing the exact generator policy parameters is bounded by inherent stochasticity at **`0.52853` Top-1** (`95% CI [0.52112, 0.53593]`) and `0.86442` Top-3 across all transitions. Any model scoring above this ceiling on held-out data would indicate leakage.

**10. What happens when evaluated on the `uniform_random` negative-control policy?**  
On `uniform_random` (`n=393` test steps), `xgboost_ranker` scores `0.32061` Top-1 (`95% CI [0.27475, 0.36641]`), which sits squarely inside the analytical 1-hop random-walk chance rate (`0.33233`) and Bayes ceiling (`0.32019`). This confirms the model does not memorize spurious ID artifacts when true attacker choices carry zero signal.

**11. What are the main limitations of `campaigns_v1`?**  
Static topologies per campaign offline (only live demos model dynamic isolation), aggregate flow statistics without encrypted payload bytes or host kernel syscalls, and Gaussian/jittered timings rather than real enterprise noisy background seasonality.

---

### D. Models, Evaluation Splits & Calibration

**12. Why benchmark multiple model families alongside baselines?**  
To prevent "strawman" ML claims. Comparing against strong structural baselines (`shortest_path_proximity`, `empirical_markov`, `existing_risk_engine`) across 5 seeds verifies whether learned models genuinely improve ranking (`ensemble 0.41718` Top-1 vs `empirical_markov 0.39099` and `existing_risk_engine 0.37635`) and calibration.

**13. Why evaluate across three different data splits (`chronological`, `unseen_topologies`, `unseen_policies`)?**  
Random K-fold splitting leaks graph structure and campaign autocorrelation. Our three splits test: (a) future campaigns on seen topologies (`chronological`), (b) completely held-out graphs (`unseen_topologies`, where `xgboost_ranker` scores `0.41407` vs `empirical_markov 0.36586`), and (c) an unseen objective mixture (`mixture` policy held strictly out of train/val in `unseen_policies`, where `gnn_scorer` scores `0.40424` vs `0.38264`).

**14. How do you calibrate probabilities, and why does `ECE` matter in a SOC?**  
SOC analysts prioritize scarce response time using probability ratios. Uncalibrated baselines show high Expected Calibration Error (`empirical_markov ECE = 0.20893`, `existing_risk_engine ECE = 0.25106`). Applying validation-split temperature scaling ($T=1.25$) reduces `xgboost_ranker` `ECE` to `0.05433` on the exported seed and `ensemble` to **`0.03668`** (`Brier Top-1 = 0.20003`), aligning displayed confidence closely with empirical frequency (`fig3`).

**15. Why did `topology_only` (`0.41140`) beat `behaviour_only` (`0.29237`) so strongly in the ablation study?**  
We report this result honestly rather than hiding it: in a connected graph where attacker policies sample over structural vulnerability, criticality, and path reachability, graph topology drastically narrows feasible next hops (mean candidate degree constraints), whereas pre-hop probes are sparse/noisy to reflect realistic stealth. Combined features (`both = 0.41718`) achieve the highest Top-1, and internal lateral telemetry contributes a modest `+0.00424` lift (`without_lateral = 0.41294`).

**16. How robust is forecasting to missing or noisy telemetry?**  
Measured in `robustness.csv`, dropping 25% of events and injecting 25% decoy noise reduces `ensemble` Top-1 gently from `0.41718` to `0.40909` (`Top-3 0.80894`), largely sustained by underlying structural topology features when stream packets drop.

**17. How are hyperparameters selected without overfitting test accuracy?**  
All grid tuning (`max_depth`, `learning_rate`, `n_estimators`, `reg_lambda`) and temperature-scaling calibration $T$ run strictly on the validation split (`n=2,593`), and held-out test metrics (`n=2,596`) are evaluated once per seed.

---

### E. Streaming Detection & Explainability

**18. Why pair signature rules with `Isolation Forest` and `XGBoost` in the streaming detector?**  
Rigid rules (`>= 8` distinct ports or `>= 30` flows in 10 s) achieve `1.000` precision (zero false alarms on benign decoys) but only `0.07334` recall on slower/stealthier windows (`tab:detector_eval`). `XGBoost` trained over sequentiality, port entropy, failed-ratio, and burstiness raises Recall to **`0.66291`** (`Precision 0.91227`, `F1 0.76785`, `ROC-AUC 0.88957`, mean detection delay `0.5577 s`).

**19. Why does `rule_detector` have longer mean detection delay (`1.693 s`) than ML (`0.558 s`)?**  
Rules must accumulate 8 distinct ports or 30 flows before triggering, whereas window ML features detect anomalous sequential port order, elevated rate, and failed connection ratios earlier inside the sliding 10 s window (`fig7`).

**20. How does `ExplanationPanel` avoid misleading analysts with fake SHAP labels?**  
The backend emits `"explanation_type": "shap"` **only** when `shap.TreeExplainer` ran against `xgb_ranker`. When fallback Markov/heuristic risk rules run (`fallback_used=true`), the payload explicitly carries `"explanation_type": "rule_based"` and the UI displays a warning chip so heuristic factor bars are never disguised as Shapley values.

**21. Why are MITRE ATT&CK tags marked `suggested mapping (offline unverified)`?**  
Because taxonomy IDs (`T1046` Network Service Discovery, `T1499` Endpoint DoS, tactics `TA0007` / `TA0040`) are mapped locally offline in `sim_bridge.py` without live CTI/TAXII server queries, so epistemic provenance is disclosed explicitly.

---

### F. Distributed Lab Architecture, Reliability & Security

**22. Why did early multi-PC runs fail while single-PC localhost worked, and how was it fixed?**  
Endpoints defaulted to loopback or probed external DNS (`8.8.8.8`) which picked wrong VirtualBox/WSL adapters; there was no dynamic roster endpoint (`/sim/lab/roster`); and the engine never verified reach-back HTTP connectivity to advertised URLs. We fixed all of these by probing UDP sockets *toward* the `--engine` IP (`detect_ip_toward`, sending zero packets), adding `--advertise-ip`, mounting `/sim/lab/roster`, and running a 10 s reach-back check showing explicit dashboard/Connection Doctor error reasons.

**23. Why not rely purely on ARP scanning (`SendARP`) or UDP broadcast (`--announce`) for device discovery?**  
Two reasons: (a) running everything on one PC shares one IP across processes, so IP-only merging would collide; endpoints therefore register with explicit IDs (`--id`/`--name`). (b) Enterprise/campus Wi-Fi APs enable **Client Isolation**, blocking peer UDP broadcasts (`:9099`); HTTP heartbeats to `:8000/sim/lab/roster` remain the primary discovery path with `--announce` optional.

**24. How does the system survive an engine crash, backend restart, or network drop mid-campaign?**  
- Endpoints retain their last authoritative state (`isolated`, `under_attack`, `predicted`) when engine heartbeats fail — they **never** flip to `normal` on network timeout — and auto-re-register within `<= 4 s` once the engine returns (with backoff `1s -> 2s -> 5s`).
- `AttackerRuntime` logs transport warnings without blocking its scenario schedule and resumes HTTP `200` delivery cleanly when targets/engine recover.
- Dashboard WebSockets detect sequence gaps (`seq`), request `sim_snapshot` recovery, and seamlessly fall back to 2 s REST polling on `/sim/state`.
- Active campaigns and audit rows persist across restarts in SQLite (`data/sim_audit.db`).

**25. Why use `time.monotonic()` instead of `time.time()` for TTLs, sliding windows, and cooldowns?**  
System NTP clock syncs or manual time shifts can jump `time.time()` backward or forward. Using `time.monotonic()` guarantees 4 s `under_attack` TTLs, 10 s sliding detection windows, and 30 s cooldowns never misfire or hang on wall-clock changes (`test_s10_unreachable_engine_retains_state_and_clock_jump_monotonic`), while `time.time()` is used solely for human-readable display timestamps.

**26. What does "virtual isolation" actually do, and why don't you mutate host Windows Firewall rules?**  
Mutating `netsh advfirewall` risks locking students out of their machines or classroom Wi-Fi during a live demo. Instead, `POST /sim/isolate/{id}` updates authoritative state on the engine AND pushes `POST /control/isolate` to the endpoint (`target.py`), which subsequently rejects simulated `/sim/hit` requests with `HTTP 503` and increments `blocked` — verified live via `POST /sim/verify/{id}` (`GET /status`).

**27. Could another student on shared classroom Wi-Fi toggle isolation on our endpoints?**  
By default on an isolated hotspot it is open for frictionless demoing, AND Stage S10 added optional constant-time shared-secret verification (`X-CyberShield-Lab-Token`, configurable in `config/lab.yaml` or `CYBERSHIELD_LAB_TOKEN` env var) across `/sim/isolate/*`, `/sim/restore*`, `/sim/reset`, and `/control/*` (`HTTP 403` when mis-authenticated, zero secret logging).

---

### G. Engineering Rigor, Performance & Live Evaluation

**28. Why label live dashboard hit-rate cards as `demo statistics (small n)`?**  
A live 3–5 device classroom campaign typically runs 2–4 hops (`n = 2..4`), which has huge binomial variance (`75%` could be 3/4 by chance). Calling live session stats `demo statistics (small n)` keeps scientific discipline clear: model accuracy claims come strictly from the 5,000-campaign offline testbed.

**29. Why not execute OS subprocesses, raw TCP sockets, or unlimited packet bursts in `attacker.py`?**  
Strict P0 safety constraints prohibit any weaponizable behavior: `attacker.py` only sends HTTP JSON to user-configured URLs that pass the explicit `sim_demo_victim: true` handshake, caps traffic strictly at `<= 2 req/s` (`<= 10` events/request), and contains zero `subprocess`, `os.system`, `eval`, or `exec` calls (`test_s10_static_security_hygiene_ast_and_html`).

**30. How did you verify UI performance and memory stability?**  
Measured in real headless Chromium with 60 rendered nodes and 2 WS batches/sec (`tools/s9_perf_soak.py`: `60.24 FPS`, `16.6 ms` mean frame time, `0` jank frames, `0` console errors) alongside high-density backend/WebSocket accelerated soaks (`tools/s10_soak_check.py`: `411` waves / `42` campaigns / `624` WS events, `2.86 ms` mean WS lag, `p95=6.68 ms`, `+0.403 MB` net `tracemalloc` delta, zero thread leaks, capped buffers).

**31. Can `CyberShield AI` run completely offline during a college viva without internet access?**  
Yes. All frontend React/Cytoscape/Recharts bundles are compiled locally (`frontend/dist` or Vite dev), companion HTML apps use zero external CDNs or web fonts (only system font stacks and inline SVGs), SQLite runs locally, and trained models load directly from `models/`.

**32. If you had 6 more months, what would you improve next?**  
1. Collect anonymized real-world enterprise lateral-movement honeypot logs to test domain shift beyond synthetic `campaigns_v1`.
2. Add non-stationary topology dynamics offline (mid-campaign host isolation & subnet quarantine effects during training).
3. Support authenticated TLS (`mTLS`) and signed telemetry envelopes if adapted from a lab prototype into a pre-production SOC pilot.
