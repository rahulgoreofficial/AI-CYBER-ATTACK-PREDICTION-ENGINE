# Stage S3 Report — Offline Campaign Simulator and `campaigns_v1` Dataset

**Branch:** `roadmap-v2`  
**Stage Tag:** `stage-s3-done`  
**Date:** 2026-04-10

---

## 1. Summary of Deliverables

1. **Seeded Offline Campaign Simulator (`research/campaign_sim/`)**
   - [config/campaign_sim.yaml](config/campaign_sim.yaml) & [research/campaign_sim/config.py](research/campaign_sim/config.py): YAML configuration loader (with pure-Python stdlib fallback) and portable `config_hash()` (`b87f673dff658c21`).
   - [research/campaign_sim/topologies.py](research/campaign_sim/topologies.py): Pure-Python + NumPy deterministic graph builder producing connected networks across 8–60 nodes and 4 families (`tiered_enterprise`, `barabasi_albert`, `small_world`, `erdos_renyi`), computing role/zone attributes, open-port/patch-derived vulnerability, exposure, criticality, edge reachability weights, and pairwise shortest-hop distances.
   - [research/campaign_sim/policies.py](research/campaign_sim/policies.py): Five stochastic attacker policy families (`vuln_greedy`, `proximity_first`, `crit_seeking`, `mixture`, `uniform_random`) parametrized with softmax temperature and mixing noise, sharing `compute_transition_distribution()` with Bayes-optimal ceiling calculation.
   - [research/campaign_sim/dynamics.py](research/campaign_sim/dynamics.py): Simulates 3–6 hop connected campaigns with dwell times (`slow`, `normal`, `aggressive`), stealth modulation, MITRE stage sequences (`TA0043 -> TA0007 -> TA0001 -> TA0003 -> TA0010`), optional 1–2 pre-hop candidate probes, Schema V2 emission (`origin="external"|"internal"`, strict zero ground-truth leakage), and non-triggering benign background/decoy bursts.
   - [research/campaign_sim/ceilings.py](research/campaign_sim/ceilings.py) & [research/campaign_sim/generate.py](research/campaign_sim/generate.py): Single-command CLI regenerating `data/campaigns_v1/` (`events.jsonl`, `ground_truth.jsonl`, `topologies.json`, `splits.json`, `ceilings.json`, `metadata.json`), building `chronological`, `unseen_topologies`, and `unseen_policies` splits, and computing exact Bayes Top-1 / Top-3 ceilings with 95% confidence intervals vs. chance baselines.

2. **Documentation**
   - [docs/CAMPAIGN_MODEL.md](docs/CAMPAIGN_MODEL.md): Topology families, utility equations, policy parameters, multi-stage emission dynamics, splits, and Bayes-optimal ceiling definitions.
   - [docs/DATASET_CARD.md](docs/DATASET_CARD.md): Complete provenance (`lab_generated`), intended/out-of-scope uses, leakage prevention guarantees, and explicit theoretical and structural limitations.

---

## 2. Dataset Regeneration & Measured Ceilings (`data/campaigns_v1/`)

**One-Command Regeneration:**
```powershell
.\venv\Scripts\python.exe -m research.campaign_sim.generate --seed 20260410 --config config\campaign_sim.yaml --out data\campaigns_v1
```

| Metric / Artifact | Value Observed |
| --- | --- |
| Provenance / Schema / Version | `lab_generated` / Schema `2.0` / generator `1.0.0` |
| Seed / Config Hash | `20260410` / `b87f673dff658c21` |
| Total Campaigns / Events | `5,000` campaigns / `111,136` Schema V2 events (`17,458` hop transitions) |
| Topologies | `48` connected graphs spanning `8` to `60` nodes across all 4 families |
| `chronological` Split (train/val/test) | `3,500` / `750` / `750` |
| `unseen_topologies` Split (train/val/test) | `3,570` / `699` / `731` |
| `unseen_policies` Split (held-out `mixture`) | `3,525` / `755` / `720` |
| Overall Bayes Top-1 / Top-3 | `0.52853` (`[0.52112, 0.53593]`) / `0.86442` (`[0.85934, 0.8695]`) |
| Predictable Policies Bayes Top-1 / Top-3 | `0.56393` (`[0.55598, 0.57189]`) / `0.88279` (`[0.87763, 0.88795]`) |
| `crit_seeking` Bayes Top-1 / Chance | `0.63718` (`[0.62227, 0.6521]`) / `0.31577` |
| `proximity_first` Bayes Top-1 / Chance | `0.56887` (`[0.55347, 0.58428]`) / `0.34036` |
| `vuln_greedy` Bayes Top-1 / Chance | `0.54637` (`[0.53178, 0.56096]`) / `0.34274` (Top-3: `0.87844`) |
| `mixture` Bayes Top-1 / Chance | `0.47002` (`[0.4504, 0.48964]`) / `0.31517` |
| `uniform_random` Bayes Top-1 vs. Chance | `0.32019` (`[0.30203, 0.33835]`) vs. `0.33233` (Top-3: `0.75631` vs. `0.75664`) |

---

## 3. Verification Output & Evidence Paths

- **Dataset Generation Log:** [tests/logs/s3/generate_campaigns_v1.log](tests/logs/s3/generate_campaigns_v1.log) (`exit 0`, zero warnings)
- **Stage S3 + S2 + Unit + Contract Regression (`pytest tests\test_s3_campaign_sim.py tests\test_s2_schema_provenance.py tests\test_sim_unit.py tests\test_sim_contract_regression.py tests\contract\ -v`):** `32 passed in 22.59s` -> [tests/logs/s3/pytest_s3_and_regression.log](tests/logs/s3/pytest_s3_and_regression.log)
- **Frontend Lint & Build:** `oxlint` (`0 warnings, 0 errors`) -> [tests/logs/s3/frontend_lint.log](tests/logs/s3/frontend_lint.log); `vite build` (`341ms`) -> [tests/logs/s3/frontend_build.log](tests/logs/s3/frontend_build.log)
- Verified properties in [tests/test_s3_campaign_sim.py](tests/test_s3_campaign_sim.py):
  - Identical `--seed` reproduces byte-identical `events.jsonl`, `ground_truth.jsonl`, `topologies.json`, `splits.json`, `ceilings.json`, and `metadata.json`.
  - All 48 topologies span 8–60 nodes and pass BFS connectivity checks.
  - All hop trajectories traverse existing undirected graph edges with strictly increasing hop start timestamps.
  - Emitted `events.jsonl` records validate strictly under Schema V2 `IngestEvent`, contain zero ground-truth/policy leakage keys, and benign decoy streams produce zero false alerts in `SimBridge`.
  - `uniform_random` negative control matches analytical chance accuracy within statistical tolerance on both standalone trials and the full 5,000-campaign `campaigns_v1` dataset.

---

## 4. Storage & Honest Limitations

- Raw `data/campaigns_v1/events.jsonl` (~34.4 MB) and `data/campaigns_v1/ground_truth.jsonl` (~9.0 MB) are kept untracked via `.gitignore` (`data/campaigns_v1/*.jsonl`) while metadata, splits, topologies, and ceilings are tracked and the full dataset regenerates deterministically in ~7 s via one command.
- Limitations mirror [docs/DATASET_CARD.md](docs/DATASET_CARD.md): static per-campaign topologies, synthetic aggregate flows without OS packet payloads, and single-machine determinism tested directly offline.
