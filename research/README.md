# CyberShield AI — Research Reproducibility Package

This directory contains the synthetic campaign simulator (`campaign_sim/`), shared feature extractor (`features.py`, `feature_schema.yaml`), forecasting/baseline/calibration/evaluation suite (`forecast/`), streaming anomaly detector evaluator (`eval_detector.py`), figure generator (`make_figures.py`), LaTeX table exporter (`export_latex_tables.py`), and frozen Python environment (`environment_freeze.txt`).

---

## 1. Environment & Versions

- Captured environment dependencies: [`research/environment_freeze.txt`](environment_freeze.txt)
- Verified runtime from `research/outputs/results_summary.json`:
  - **Python:** `3.14.3` on `Windows-11-10.0.26300-SP0`
  - **Key Libraries:** `numpy 2.5.2`, `pandas 3.0.5`, `scipy 1.18.1`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `torch 2.11.0+cu128`, `matplotlib 3.11.1`, `shap 0.52.0`
  - **Seeds:** `20260410` (dataset generation); `[101, 202, 303, 404, 505]` (5-seed multi-model evaluation)

To refresh `environment_freeze.txt`:
```powershell
.\venv\Scripts\python.exe -m pip freeze > research/environment_freeze.txt
```

---

## 2. Single-Command Reproduction (`make reproduce`)

### Full Pipeline (~9–10 minutes on CPU/GPU)
Regenerates `data/campaigns_v1` (5,000 campaigns), trains & evaluates all baselines/learned rankers across 3 splits + 5 seeds + ablations + robustness sweeps, exports `models/forecaster_v1`, evaluates streaming detectors (`eval_detector`), renders PNG+PDF figures (`research/outputs/figures/`), and writes booktabs LaTeX tables (`research/outputs/latex/`):
```powershell
make reproduce
# Or directly on Windows without GNU make:
.\venv\Scripts\python.exe research/reproduce.py
```

### Quick Isolated Smoke Verification (~15–25 seconds)
Runs the full pipeline on 120 campaigns inside an isolated scratch directory without overwriting committed models/tables:
```powershell
make reproduce-quick
# Or:
.\venv\Scripts\python.exe research/reproduce.py --quick --work-dir research/outputs/_quick_smoke
```

### Figures & LaTeX Tables Only (< 5 seconds)
```powershell
.\venv\Scripts\python.exe research/reproduce.py --skip-heavy
```

---

## 3. Verification & Leakage Checks

| Check | Purpose | Command |
| :--- | :--- | :--- |
| Static No-Leak Guard | Verifies `0` import/call paths from forecasting to `LiveEvaluator` / ledger | `.\venv\Scripts\python.exe tools/check_no_leak.py` |
| Campaign Generator Tests | Seed determinism, graph connectivity, zero `campaign_hint` / future-hop leakage | `pytest tests/test_s3_campaign_sim.py -q` |
| Forecast & Metric Tests | Feature determinism, split integrity, hand-computed MRR/NDCG/ECE, baseline comparisons | `pytest tests/test_s4_forecast.py -q` |
| Detector Tests | Boundary thresholds (7 vs 8 ports), benign decoys, concurrent campaign isolation | `pytest tests/test_s5_detector_campaigns.py -q` |
| Offline/Online Feature Parity | Exact float parity between offline training vectors and online `ForecastService` | `pytest tests/test_s6_online_forecast.py -q` |

---

## 4. Artifacts & Key Links

- **Model Card:** [`models/forecaster_v1/MODEL_CARD.md`](../models/forecaster_v1/MODEL_CARD.md)
- **Dataset Card:** [`docs/DATASET_CARD.md`](../docs/DATASET_CARD.md)
- **Campaign Model Spec:** [`docs/CAMPAIGN_MODEL.md`](../docs/CAMPAIGN_MODEL.md)
- **Paper Outline & Claims Checklist:** [`paper/outline.md`](../paper/outline.md)
- **Outputs:** `research/outputs/tables/*.csv`, `research/outputs/latex/*.tex`, `research/outputs/figures/fig1..fig7.{png,pdf}`, `research/outputs/results_summary.json`, `research/outputs/detector_eval.json`
