# Stage S11 Report — Research Reproducibility Package, Paper Support & Demo Runbook

**Branch:** `roadmap-v2`  
**Stage:** `S11` (Tag: `stage-s11-done`)  
**Status:** Complete  

---

## 1. Research Package & Reproducibility Deliverables

| Deliverable | Purpose | File Path |
| :--- | :--- | :--- |
| Research Overview | Setup, seeds (`20260410`, `[101, 202, 303, 404, 505]`), reproduction commands & leakage checks | `research/README.md` |
| Single-Command Runner | Rebuilds dataset -> trains/evaluates forecasters -> runs detector eval -> builds PNG/PDF figures & LaTeX tables (`--quick` and `--skip-heavy` modes supported) | `research/reproduce.py`, `Makefile` |
| Frozen Python Environment | Exact `pip freeze` from `venv/Scripts/python.exe` (Python `3.14.3`) | `research/environment_freeze.txt` |
| Model Card | Complete specification & held-out benchmark/CI disclosure for exported `forecaster_v1` (`schema_hash` / `training_data_hash: b87f673dff658c21`) | `models/forecaster_v1/MODEL_CARD.md` |
| Dataset Card | Provenance, generator policies, splits, Bayes ceiling, and limitations of `campaigns_v1` | `docs/DATASET_CARD.md` |
| LaTeX Tables Exporter & `.tex` | Auto-generates `booktabs` `.tex` tables directly from `research/outputs/tables/*.csv` (`6` tables) | `research/export_latex_tables.py`, `research/outputs/latex/*.tex` |
| Publication Figures (PNG + PDF) | Regenerates vector PDF and high-DPI PNG versions of `fig1`..`fig7` (`make_figures.py` + `eval_detector.py`) | `research/outputs/figures/*.{png,pdf}` |

---

## 2. Paper Support, Demo Runbook & Viva Q&A

- **`paper/outline.md`:** Complete 11-section manuscript outline (Introduction, Related Work placeholders, Problem Formulation, Campaign Simulator, Method, Experimental Protocol, Results, Ablations & Robustness, Demonstrator, Limitations & Threats to Validity, Ethics & Safety) plus an explicit **Claims Checklist** distinguishing supported findings from unsupported claims.
- **`docs/DEMO_RUNBOOK.md`:** Pre-flight checks (`tools/lab_doctor.py ips`), Windows Private firewall commands (`TCP 8000,5173,9001,9002`, `UDP 9099`), hotspot fallback against AP client isolation, startup order, 6-minute presentation script with timings/narration, live failure recovery table, backup video contingency plan, and clean inter-run reset steps.
- **`docs/VIVA_QA.md`:** `32` technically precise viva Q&As covering IDS vs next-target forecasting, shared `features.py`, zero-leakage controls, Bayes ceiling (`0.52853` Top-1), `uniform_random` chance baseline (`0.32061` vs `0.33233`), temperature calibration (`ensemble ECE = 0.03668`), honest topology-vs-behavior ablation behavior (`0.41140` vs `0.29237`, lateral lift `+0.00424`), virtual containment, and ethical boundaries.

---

## 3. Automated Verification & 10-Run Live Rehearsal Evidence

### 3.1 Quick End-to-End Pipeline Check (`research/reproduce.py --quick`)
- Ran 120-campaign smoke regeneration, 5-seed multi-model evaluation (`xgboost_ranker`, `gnn_scorer`, `gru_scorer`, `ensemble` + 7 baselines), and PNG+PDF figure regeneration in isolated `research/outputs/_quick_smoke` (removed after verification):
  - `generate_dataset`: `0.41 s` (`2,668` events)
  - `forecast_experiments`: `30.01 s` (`elap=28.74s`)
  - `figures (PNG + PDF)`: `1.96 s` (`fig1`..`fig5`)
  - Total exit status: **`0`** (`36 s` wall clock)
- Verified `eval_detector` (`python -m research.eval_detector`) regenerated **`fig6_detector_roc_pr.{png,pdf}`** and **`fig7_detector_delay_and_metrics.{png,pdf}`** across `7,054` unseen noisy windows in `11 s` (`XGBoost F1 = 0.76785`, `PR-AUC = 0.90378`, `mean delay = 0.5577 s`).
- `tools/check_no_leak.py`: verified **`0`** ledger import paths across all 9 forecast modules.

### 3.2 Ten-Run Live 3-Hop Rehearsal (`tools/s11_rehearsal.py`)
Saved evidence: `tests/logs/s11/rehearsal_10runs.csv`, `tests/logs/s11/rehearsal_summary.json`

- **Topology:** 1 live `backend.app.main` + 3 live `target.py` endpoints (`REH-WS-01`, `REH-APP-02`, `REH-DB-03`) + 1 live `attacker.py` running `10` consecutive explicit-list 3-hop campaigns (`dwell_s=6.0`, `tempo="aggressive"`, seeds `1001..1010`) with live containment + `/sim/verify` + `restore-all` + `reset` between runs.
- **Pass Rate:** **`10 / 10`** (`failed: 0`, total duration `3m 38s`, exit status `0`, printed `S11_REHEARSAL_10_OK`).
- **Measured Timings (`n = 10` runs):**
  - **Detection Latency (`first_event_ts -> alert_ts`):** `min = 3.6581 s`, **`median = 3.7185 s`**, `max = 3.7999 s` (all 10 under 6 s)
  - **Forecast Lead Time (`forecast_ts -> hop eval_ts`):** `min = 0.4912 s`, **`median = 0.5089 s`**, `max = 0.5384 s`
  - **Containment Time (`POST /sim/isolate -> endpoint mode == "isolated"`):** `min = 0.0329 s`, **`median = 0.1402 s`**, `max = 0.1572 s`
  - **Endpoint Verification (`/sim/verify/{id}`):** `verified = True` on `10 / 10` runs (`evaluated_hops = 2` per run).
- **Honest Observation on Live `hit_at_3`:** Across these un-edged explicit 3-endpoint runs (`REH-WS-01 -> REH-APP-02 -> REH-DB-03`), `hit_at_3` was `0.0` (`"demo statistics (small n)"`) because the default synthetic asset topology (`config/sim_topology.json`) attaches endpoints primarily to high-criticality `virtual` nodes (`DB-SERVER-01`, `WEB-SERVER-01`, `ROUTER-01`) rather than peer endpoint-to-endpoint edges, illustrating why explicit topology linkage matters when moving beyond virtual pivots.

---

## 4. Single-Machine Verification Note

All automated S11 rehearsal runs executed across real local HTTP processes on `127.0.0.1` (`5` simultaneous Python/Uvicorn servers). Physical multi-PC Wi-Fi / smartphone-hotspot firewall checks remain manual per `docs/DEMO_RUNBOOK.md`.
