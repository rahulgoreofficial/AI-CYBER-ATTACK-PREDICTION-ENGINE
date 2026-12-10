# Model Card — `forecaster_v1` (XGBoost Pairwise Next-Target Ranker)

- **Model ID:** `forecaster_v1` (`xgboost_ranker` exported with validation-tuned temperature scaling)
- **Version / Schema:** `1.0.0` (`models/forecaster_v1/feature_schema.yaml`)
- **Training Data Hash:** `b87f673dff658c21` (`data/campaigns_v1`, `5,000` seeded synthetic campaigns, `17,458` transitions)
- **Provenance:** `lab_generated` (100% synthetic telemetry & simulated graphs)
- **Artifact Files:** `xgb_ranker.json`, `xgb_calibrator.json`, `feature_schema.yaml`, `metadata.json`

---

## 1. Intended Use & Scope

- **Primary Task:** Given an active defensive incident centered on a currently alerted node $u$ at decision time $t$, output a ranked, calibrated probability distribution $P(v \mid \text{topology}, \text{telemetry}_{\le t})$ over uncompromised candidate assets $v \in V$.
- **Role in System:** Advisory next-node state forecasting on the CyberShield AI SOC dashboard (`ForecastService`) paired with exact `TreeExplainer` SHAP attributions when active.
- **Explicit Out-of-Scope:**
  - Not a deterministic oracle or guarantee of future attacker actions (UI carries `"Estimate, not a guarantee"`).
  - Not trained on real enterprise packet captures or OS telemetry; real-world deployment requires domain adaptation and field calibration.
  - Under purely uninformative attacker selection (`uniform_random` policy), the model correctly operates near theoretical chance.

---

## 2. Architecture & Shared Features

- **Model Family:** `XGBRanker` (`rank:pairwise`) with hyperparameters tuned strictly on the validation split (`max_depth=6`, `learning_rate=0.08`, `n_estimators=160`, `reg_lambda=2.0`) and post-hoc validation temperature scaling (`temperature = 1.25`).
- **22 Shared Features (`research/forecast/features.py`):**
  - *Structural / Topology (13):* `hop_distance`, `is_direct_neighbor`, `edge_weight`, `path_reachability`, `criticality`, `vulnerability`, `exposure`, `deg_centrality`, `betweenness_centrality`, `closeness_centrality`, `pagerank`, `zone_same`, `zone_tier_delta`.
  - *Behavioral / Stream Telemetry (9):* `beh_was_probed`, `beh_from_cur_count`, `beh_from_cur_flows`, `beh_from_cur_probe_intensity`, `beh_failed_conn_ratio`, `beh_time_since_first_probe_s`, `beh_tempo`, `beh_port_seq_score`, `beh_total_to_cand_flows`.
- **Single Codepath Guarantee:** Live inference (`backend/app/services/forecast_service.py`) invokes the exact same `extract_candidate_features` function and `feature_schema.yaml` validated by offline parity tests (`tests/test_s6_online_forecast.py`).

---

## 3. Empirical Evaluation Metrics

### 3.1 Exported Artifact (`seed=101`, `models/forecaster_v1/metadata.json`)
- **Validation (`n_steps = 2,593`):**
  - `Top-1`: `0.44080` (95% CI `[0.42191, 0.45818]`) | `Top-3`: `0.83995` (`[0.82645, 0.85271]`)
  - `MRR`: `0.64775` | `NDCG@3`: `0.67401` | `ECE`: `0.03689` | `Brier (Top-1)`: `0.21189`
- **Chronological Held-Out Test (`n_steps = 2,596`):**
  - `Top-1`: `0.41718` (95% CI `[0.39676, 0.43529]`) | `Top-3`: `0.81317` (`[0.79777, 0.82935]`)
  - `MRR`: `0.62554` | `NDCG@3`: `0.64766` | `ECE`: `0.05433` | `Brier (Top-1)`: `0.19788`
  - `Horizon Top-1 / Top-3`: `0.44954 / 0.83475` | `Mean Lead Time`: `12.335 s`

### 3.2 Multi-Seed Benchmark Context (`research/outputs/tables/main_comparison.csv`, 5 Seeds)
- `uniform_random` (pool baseline): `0.06780` Top-1, `0.16217` Top-3
- `existing_risk_engine`: `0.37635` Top-1, `0.72843` Top-3, `ECE = 0.25106`
- `empirical_markov`: `0.39099` Top-1, `0.80778` Top-3, `ECE = 0.20893`
- `xgboost_ranker` (5-seed mean): `0.41063` Top-1 (`[0.38983, 0.42990]`), `0.81741` Top-3, `MRR = 0.62233`, `ECE = 0.08602`
- `gnn_scorer` (5-seed mean): `0.41487` Top-1, `0.81240` Top-3, `ECE = 0.03731`
- `gru_scorer` (5-seed mean): `0.41448` Top-1, `0.81549` Top-3, `ECE = 0.04098`
- `ensemble` (5-seed mean): `0.41718` Top-1 (`[0.39753, 0.43490]`), `0.81317` Top-3, `ECE = 0.03668`
- **Bayes-Optimal 1-Hop Ceiling (dataset overall):** `0.52853` Top-1 (`[0.52112, 0.53593]`), `0.86442` Top-3.

### 3.3 Negative Control & Ablations
- On the unpredictable `uniform_random` policy (`n_steps = 393`), `xgboost_ranker` scores `0.32061` Top-1 (`95% CI [0.27475, 0.36641]`) versus `0.33233` 1-hop random chance and `0.32019` Bayes ceiling — confirming absence of target leakage.
- In feature ablations (`ablations.csv`), `topology_only` reaches `0.41140` Top-1 vs `behaviour_only` at `0.29237` Top-1, while removing `internal` lateral records shifts Top-1 from `0.41718` to `0.41294` (`+0.0042` modest gain).

---

## 4. Fallback, Explainability & Ethical Considerations

- If `models/forecaster_v1` artifacts fail schema/hash checks or cannot load at runtime, `ForecastService` automatically degrades to empirical/Markov baselines, sets `fallback_used=true` and `risk_path="rule_based"`, exposes `fallback_reason`, and displays rule-based factors rather than claiming `SHAP (TreeExplainer)`.
- Explanations represent mathematical feature attributions over synthetic features and must assist — not replace — human SOC judgment.
