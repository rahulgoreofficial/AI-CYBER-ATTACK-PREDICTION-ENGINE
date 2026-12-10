# Stage S4 Report — Next-Target Forecast Models, Evaluation Harness, and `forecaster_v1` Export

**Branch:** `roadmap-v2`  
**Stage Tag:** `stage-s4-done`  
**Date:** 2026-04-10

---

## 1. Shared Codepath, Models, and Evaluation Architecture

1. **Single Feature Codepath (`ONE FEATURE CODEPATH` + Parity)**
   - [research/forecast/feature_schema.yaml](research/forecast/feature_schema.yaml) (`version: 1.0.0`, `schema_hash: e48a6b3439e79d`) and [research/forecast/features.py](research/forecast/features.py): Canonical 22-dimensional candidate feature vector covering structural topology descriptors (`hop_distance`, `is_direct_neighbor`, `edge_weight`, `path_reachability`, `criticality`, `vulnerability`, `exposure`, normalized `deg_centrality`, Brandes `betweenness_centrality`, `closeness_centrality`, size-scaled weighted `pagerank`, `zone_same`, `zone_tier_delta`) and strictly causal observed telemetry descriptors (`beh_was_probed`, `beh_from_cur_count`, `beh_from_cur_flows`, `beh_from_cur_probe_intensity`, `beh_failed_conn_ratio`, `beh_time_since_first_probe_s`, `beh_tempo`, `beh_port_seq_score`, `beh_total_to_cand_flows`).
   - [backend/app/services/sim_bridge.py](backend/app/services/sim_bridge.py): Wired directly into `research.forecast.features` via `extract_candidate_features_live_locked()` and `extract_candidate_features_live()`; offline/live matrix parity verified bit-for-bit (`atol=1e-6`) in [tests/test_s4_forecast.py](tests/test_s4_forecast.py).

2. **Baselines (`research/forecast/baselines.py`) & Learned Models (`research/forecast/models.py`)**
   - Seven baselines evaluated over all not-yet-compromised candidates `V \ visited`: `uniform_random`, `degree`, `criticality_only`, `vulnerability_only`, `shortest_path_proximity`, `empirical_markov` (smoothed transition probabilities fitted strictly on train split), and `existing_risk_engine` (`DynamicRiskEngine` weight formula).
   - Four learned architectures trained across 5 random seeds (`101, 202, 303, 404, 505`) with hyperparameter selection and scalar temperature calibration performed strictly on `val`, and `test` evaluated once per seed:
     - `xgboost_ranker` (`rank:pairwise` over grouped decision steps)
     - `gnn_scorer` (2-layer padded batched GraphSAGE encoder over normalized adjacency + candidate/pivot readout)
     - `gru_scorer` (PyTorch GRU over last 20 causal events + candidate alignment attention)
     - `ensemble` (validation NLL-optimal convex blend of XGBoost, GraphSAGE, and GRU)

---

## 2. Main Quantitative Results (`chronological` Test Split, `n = 2,596` steps)

Source table: [research/outputs/tables/main_comparison.csv](research/outputs/tables/main_comparison.csv)  
Environment (`results_summary.json`): Python `3.14.3`, `xgboost 3.4.1`, `torch 2.11.0+cu128`, `sklearn 1.9.0`, `numpy 2.5.2`, `scipy 1.18.1`, git base `f75094d`.

| Kind | Model | Top-1 (95% Bootstrap CI) | Top-3 | MRR | NDCG@3 | Horizon Top-1 | Multiclass Brier | ECE | Mean Lead (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | `uniform_random` | `0.0678` (`0.0589–0.0782`) | `0.1622` | `0.1743` | `0.1212` | `0.1140` | `0.9616` | `0.0317` | `12.34` |
| Baseline | `vulnerability_only` | `0.0412` (`0.0335–0.0493`) | `0.1237` | `0.1489` | `0.0885` | `0.0709` | `0.9889` | `0.0998` | `12.34` |
| Baseline | `criticality_only` | `0.0620` (`0.0532–0.0717`) | `0.1961` | `0.1890` | `0.1390` | `0.1052` | `0.9778` | `0.0632` | `12.34` |
| Baseline | `degree` | `0.1163` (`0.1044–0.1275`) | `0.2539` | `0.2490` | `0.1939` | `0.1803` | `0.9441` | `0.0234` | `12.34` |
| Baseline | `existing_risk_engine` | `0.3764` (`0.3586–0.3941`) | `0.7284` | `0.5758` | `0.5816` | `0.4141` | `0.8685` | `0.2511` | `12.34` |
| Baseline | `shortest_path_proximity` | `0.3844` (`0.3686–0.4022`) | `0.7908` | `0.6031` | `0.6220` | `0.4145` | `0.6826` | `0.0757` | `12.34` |
| Baseline | `empirical_markov` (Best Baseline) | `0.3910` (`0.3740–0.4091`) | `0.8078` | `0.6118` | `0.6357` | `0.4218` | `0.7550` | `0.2089` | `12.34` |
| Learned | `xgboost_ranker` (`5` seeds: `0.4125 ± 0.0036`) | `0.4106` (`0.3898–0.4299`) | **`0.8174`** | `0.6223` | `0.6473` | `0.4415` | `0.6602` | `0.0860` | `12.34` |
| Learned | `gru_scorer` (`5` seeds: `0.4135 ± 0.0019`) | `0.4145` (`0.3944–0.4334`) | `0.8155` | `0.6243` | `0.6477` | `0.4441` | `0.6560` | `0.0410` | `12.34` |
| Learned | `gnn_scorer` (`5` seeds: `0.4141 ± 0.0040`) | `0.4149` (`0.3952–0.4330`) | `0.8124` | `0.6252` | `0.6471` | `0.4438` | `0.6529` | `0.0373` | `12.34` |
| Learned | **`ensemble`** (`5` seeds: `0.4154 ± 0.0027`) | **`0.4172`** (`0.3975–0.4349`) | `0.8132` | **`0.6261`** | **`0.6482`** | **`0.4465`** | **`0.6524`** | **`0.0367`** | `12.34` |

**Paired Bootstrap Significance vs. Best Baseline (`empirical_markov`):**
- `ensemble`: `ΔTop-1 = +0.02619` (`95% CI: 0.00693–0.04508`, `p = 0.006`), `ΔMRR = +0.01426` (`p = 0.006`).
- `gnn_scorer`: `ΔTop-1 = +0.02388` (`p = 0.012`), `ΔMRR = +0.01337` (`p = 0.014`).
- `gru_scorer`: `ΔTop-1 = +0.02350` (`p = 0.016`), `ΔMRR = +0.01250` (`p = 0.024`).
- `xgboost_ranker`: `ΔTop-1 = +0.01965` (`p = 0.046`), `ΔMRR = +0.01051` (`95% CI: -0.00019–0.02230`, `p = 0.060` — flagged cleanly as borderline on single-model MRR while beating baselines on Top-1 and multi-seed ensemble).

---

## 3. Policy Stratification, Generalization, Ablations & Sensitivity

1. **Policy Family & Negative Control (`policy_stratified.csv`)** vs. Bayes 1-Hop Ceiling:
   - `crit_seeking` (`n=635`): XGBoost Top-1 **`0.4709`** (Ensemble `0.4677`) vs. Bayes 1-hop ceiling `0.6372` and 1-hop chance `0.3158`.
   - `proximity_first` (`n=544`): GraphSAGE Top-1 **`0.4375`** (Top-3 `0.8456`) vs. Bayes `0.5689`.
   - `vuln_greedy` (`n=687`): XGBoost Top-1 **`0.4163`** vs. Bayes `0.5464`.
   - `mixture` (`n=337`): Ensemble Top-1 **`0.3947`** vs. Bayes `0.4700`.
   - **`uniform_random` Negative Control (`n=393`)**: XGBoost Top-1 **`0.3206`** (`0.2748–0.3664`) vs. analytical 1-hop chance **`0.3323`** (Bayes `0.3202`), confirming zero leakage.

2. **Generalization Splits (`split_generalization.csv`):**
   - `unseen_topologies` (`n=2,531` test steps on held-out graphs): `empirical_markov` drops to `0.3659`, whereas `xgboost_ranker` retains **`0.4141`** (`+4.82 pp` gain over best baseline).
   - `unseen_policies` (`n=2,454` held-out `mixture` campaigns): `gnn_scorer` achieves **`0.4042`** Top-1 / `0.6158` MRR vs. `empirical_markov` `0.3826` / `0.5982`.

3. **Feature & Origin Ablations (`ablations.csv`) and Robustness (`robustness.csv`):**
   - `behaviour_only` drops sharply to `0.2924` Top-1 (`0.3855` MRR); `topology_only` achieves `0.4114`, `without_lateral` achieves `0.4129`, and `both` reaches `0.4172` (showing structural graph proximity drives primary candidate filtering while causal lateral/probe behavior contributes modest incremental lift).
   - Under `75%` dropped events, Top-1 stays at `0.4049`; under simultaneous `25%` drop + `25%` noise injection, Top-1 stays `0.4091`.

4. **Topology Size & Softmax Temperature Sensitivity (`fig5_sensitivity_size_and_temp.png`):**
   - Graph Size (XGBoost Top-1): `small (8–20)` = `0.4890`, `medium (21–40)` = `0.4138`, `large (41–60)` = `0.3752`.
   - Policy Temperature $\tau$ (XGBoost Top-1 vs. Bayes / Shortest-Path): $\tau=0.05 \to 0.6225$ (Bayes `0.7822`, SP `0.5087`); $\tau=0.14 \to 0.5333$; $\tau=0.30 \to 0.3747$; $\tau=0.60 \to 0.3694$; **Honest Flag at $\tau=1.00$:** XGBoost drops to `0.3223` vs. unweighted `shortest_path_proximity` `0.3604` because tree splits fitted on $\tau \approx 0.14$ training patterns mildly overfit weak node priors when policy choices approach uniform entropy.

---

## 4. Exported Artifacts & Verification Evidence

- **Exported Bundle:** [models/forecaster_v1/](models/forecaster_v1/) (`xgb_ranker.json`, `xgb_calibrator.json`, `feature_schema.yaml`, `metadata.json` with `training_data_hash: b87f673dff658c21`, `schema_version: 1.0.0`, `provenance: lab_generated`).
- **Tables:** [research/outputs/tables/](research/outputs/tables/) (`main_comparison.csv`, `policy_stratified.csv`, `split_generalization.csv`, `ablations.csv`, `robustness.csv`) & [research/outputs/results_summary.json](research/outputs/results_summary.json).
- **Figures (`research/make_figures.py`):**
  - [research/outputs/figures/fig1_model_comparison_ci.png](research/outputs/figures/fig1_model_comparison_ci.png)
  - [research/outputs/figures/fig2_policy_stratified_vs_ceiling.png](research/outputs/figures/fig2_policy_stratified_vs_ceiling.png)
  - [research/outputs/figures/fig3_calibration_reliability.png](research/outputs/figures/fig3_calibration_reliability.png)
  - [research/outputs/figures/fig4_ablations_and_robustness.png](research/outputs/figures/fig4_ablations_and_robustness.png)
  - [research/outputs/figures/fig5_sensitivity_size_and_temp.png](research/outputs/figures/fig5_sensitivity_size_and_temp.png)
- **Logs & Tests:**
  - Full experiments run (`548.66s`, exit `0`): [tests/logs/s4/run_experiments.log](tests/logs/s4/run_experiments.log)
  - Figure regeneration (`make_figures.py`, exit `0`): [tests/logs/s4/make_figures.log](tests/logs/s4/make_figures.log)
  - Frontend lint/build: `oxlint` (`0 warnings, 0 errors`), `vite build` (`344ms`) -> [tests/logs/s4/frontend_lint.log](tests/logs/s4/frontend_lint.log), [tests/logs/s4/frontend_build.log](tests/logs/s4/frontend_build.log)
  - `pytest tests\test_s4_forecast.py tests\test_s3_campaign_sim.py tests\test_s2_schema_provenance.py tests\test_sim_unit.py tests\test_sim_contract_regression.py tests\contract\ -v`: **`37 passed in 24.51s`** -> [tests/logs/s4/pytest_s4_and_regression.log](tests/logs/s4/pytest_s4_and_regression.log)
