# Stage S5 Report — Streaming ML Detector, Incident Property Extraction, and Campaign Tracker

**Branch:** `roadmap-v2`  
**Stage Tag:** `stage-s5-done`  
**Date:** 2026-04-10

---

## 1. Summary of Changes

1. **Per-Incident Statistical & ATT&CK Property Extraction (`research/forecast/features.py`)**
   - Added `extract_incident_properties(events, known_sources, detected_patterns)` reusing observable Schema V2 telemetry exclusively (never reading scenario labels or `campaign_hint`).
   - Computes: `duration_s`, `record_count`, `total_flows`, `distinct_ports`, `distinct_destinations` / `fan_out`, Shannon `port_entropy`, Spearman rank `sequentiality`, `inter_arrival_mean_s` & `inter_arrival_var_s`, normalized `burstiness` $(\sigma-\mu)/(\sigma+\mu)$, `rate_rps`, `failed_conn_ratio`, `targeted_service_classes` (`web`, `database`, `remote_admin`, `file_sharing`), `source_novelty`, `tempo_class`, `stealth_score`, MITRE ATT&CK `stage` / `attack_mapping` (marked `"suggested mapping (offline unverified)"`), and additive `severity_score` with `contributing_factors`.

2. **Streaming Hybrid Detector & Benign-Only Anomaly Scoring (`research/forecast/window_detector.py`)**
   - Preserved deterministic rule boundaries in [sim_bridge.py](backend/app/services/sim_bridge.py): `PORT_SCAN_PATTERN` (`>= 8` distinct ports in `10 s`, `T1046` / `TA0007`), `HIGH_RATE_BURST` (`>= 30` flows to `<= 2` ports in `10 s`, `T1499` / `TA0040`), and `MULTI_STAGE_SEQUENCE` (distinct signatures within `60 s`).
   - Added `WindowDetectorModel` combining an **Isolation Forest** fitted strictly on benign background/decoy traffic, a 4-class **XGBoost window classifier** (`benign`, `PORT_SCAN_PATTERN`, `HIGH_RATE_BURST`, `LATERAL_PROBE`), and a portable Z-score/multinomial fallback exported under [models/detector_v1/](models/detector_v1/).

3. **Multi-Source Concurrent Campaign Tracker (`backend/app/services/sim_bridge.py`)**
   - Tracked one independent campaign object per active `src_ip` (`compromised_set`, `current_focus_node`, `per_node_stage_history`, chronological `timeline`, and `attacker_profile`), isolated across concurrent attackers.
   - Persisted campaigns in SQLite (`data/sim_audit.db`) via idempotent migration `v3_campaigns_table`, restored across `SimBridge` restarts, exposed in `GET /sim/state` (`campaigns`, `incident_properties`, `ml_detector`), and broadcast via `incident_properties` and `campaign_update` WebSocket events.

---

## 2. Held-Out Noisy Evaluation (`unseen_topologies.test`, `n = 7,054` windows)

Source: [research/outputs/tables/detector_evaluation.csv](research/outputs/tables/detector_evaluation.csv) & [research/outputs/detector_eval.json](research/outputs/detector_eval.json)

| Detector | Precision | Recall | F1 | ROC-AUC | PR-AUC | Mean Delay (s) | P95 Delay (s) | TP / FP / FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rule_detector` | **`1.0000`** | `0.0733` | `0.1367` | `0.6838` | `0.6882` | `1.6931` | `3.3166` | `260 / 0 / 3285` |
| `isolation_forest_benign` | `0.7202` | `0.6034` | `0.6566` | `0.7204` | `0.7443` | `0.5577` | `3.1786` | `2139 / 831 / 1406` |
| `xgboost_classifier` | `0.9123` | **`0.6629`** | **`0.7679`** | **`0.8896`** | **`0.9038`** | `0.5577` | `3.1786` | `2350 / 226 / 1195` |
| `hybrid_rule_plus_ml` | `0.9123` | `0.6629` | `0.7679` | `0.8812` | `0.8991` | `0.5577` | `3.1786` | `2350 / 226 / 1195` |

Figures generated under `research/outputs/figures/`:
- [fig6_detector_roc_pr.png](research/outputs/figures/fig6_detector_roc_pr.png)
- [fig7_detector_delay_and_metrics.png](research/outputs/figures/fig7_detector_delay_and_metrics.png)

---

## 3. Verification Output & Evidence Paths

- **Evaluation Run (`eval_detector.py`):** exited `0` -> [tests/logs/s5/eval_detector.log](tests/logs/s5/eval_detector.log)
- **Live `venv` ML Detector Check:** `SimBridge` loaded `xgboost+iforest` cleanly (`iforest_anomaly=0.9096` on live 9-port probe batch).
- **Stage S5 + S4 + S3 + S2 + Unit + Contract Suite (`pytest tests\test_s5_detector_campaigns.py ... tests\contract\ -v`):** **`41 passed in 33.28s`** -> [tests/logs/s5/pytest_s5_and_regression.log](tests/logs/s5/pytest_s5_and_regression.log)
  - Verified boundary thresholds (7 vs 8 ports), 30 s cooldowns, zero false alerts on benign decoys, hand-computed `extract_incident_properties` values, concurrent multi-source campaign isolation, and SQLite reload persistence.

---

## 4. Honest Notes

- Fixed-signature rules yield 1.000 precision (`0` false positives) on decoys but miss sub-8-port lateral probes (`recall = 0.0733`), whereas the benign-trained Isolation Forest (`recall = 0.6034`) and XGBoost classifier (`recall = 0.6629`, `PR-AUC = 0.9038`) substantially expand detection sensitivity with trade-off false positives (`226 / 3509` negative windows).
