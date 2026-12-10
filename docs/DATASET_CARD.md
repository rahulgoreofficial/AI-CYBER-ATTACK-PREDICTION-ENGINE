# CyberShield AI — Synthetic Campaign & Lab Telemetry Dataset Card (`campaigns_v1`)

**Version:** 1.0.0  
**Provenance:** `lab_generated` (100% synthetic — contains NO real enterprise traffic, NO real credentials, NO real exploits, NO PII)  
**Maintainer:** CyberShield AI Engineering Design Team  
**Schema:** Telemetry Schema V2 ([docs/TELEMETRY_SCHEMA_V2.md](TELEMETRY_SCHEMA_V2.md))  
**Generative Model:** [docs/CAMPAIGN_MODEL.md](CAMPAIGN_MODEL.md)

---

## 1. Dataset Summary & Intended Use

`campaigns_v1` is a seeded synthetic benchmark dataset of multi-stage lateral-movement trajectories and Schema V2 flow telemetry over diverse simulated networks (8–60 nodes). It is designed exclusively for **offline scientific evaluation** of next-target cyber attack forecasting models (Markov baselines, tabular sequence regressors, graph/sequence neural models) and **defensive SOC lab demonstrations**.

### Supported Tasks
- Next-node state prediction ($P(v_{t+1} \mid \text{topology}, \text{observed\_telemetry}_{\le t})$) under realistic multi-hop ambiguity.
- Evaluating calibration, Top-1 / Top-3 hit rates, and out-of-distribution generalization across unseen graph topologies and unseen attacker objective mixtures.
- Comparing predictive models honestly against Bayes-optimal conditional ceilings and uniform-random chance baselines.

### Out-of-Scope Uses
- Not a real-world enterprise IDS corpus; zero claims should be extrapolated directly to production packet streams without field validation.
- Live lab UI counters represent small-$n$ demonstration runs only and must never be conflated with offline test-split benchmark accuracy.

---

## 2. Dataset Composition

Generated via one deterministic command (`python -m research.campaign_sim.generate --seed 20260410`):
- **Total Campaigns:** `>= 5,000` simulated multi-stage campaigns
- **Topology Bank:** 48 connected graphs spanning 8 to 60 nodes across 4 structural families (`tiered_enterprise`, `barabasi_albert`, `small_world`, `erdos_renyi`)
- **Attacker Policy Families:** `vuln_greedy` (25%), `proximity_first` (22%), `crit_seeking` (23%), `mixture` (15%), and unpredictable negative control `uniform_random` (15%)
- **Files under `data/campaigns_v1/`:**
  - `events.jsonl` — Observable Schema V2 flow telemetry (`origin` in `{"external", "internal"}`), ordered chronologically per campaign with strictly **zero ground-truth labels or `campaign_hint` fields**.
  - `ground_truth.jsonl` — Separate evaluation file recording true hop sequences, hop start times, MITRE ATT&CK stage labels (`TA0043 -> TA0007 -> TA0001 -> TA0003 -> TA0010`), and step-wise Bayes transition probabilities.
  - `topologies.json` — Graph node attributes (`role`, `zone`, `open_ports`, `patch_level`, `vulnerability`, `exposure`, `criticality`) and reachability edges.
  - `splits.json` — Disjoint campaign ID sets for `chronological` (70/15/15%), `unseen_topologies` (disjoint graphs), and `unseen_policies` (holding out `mixture` strictly for test).
  - `ceilings.json` & `metadata.json` — Exact Bayes-optimal Top-1/Top-3 ceilings with 95% normal confidence intervals, uniform-random chance baselines, `seed`, `config_hash`, and `generator_version`.

---

## 3. Fairness, Leakage Prevention, and Honest Limitations

1. **Zero Feature Leakage:** Emitted `events.jsonl` records omit `policy_family`, `hop_sequence`, future targets, and `campaign_hint`. Pre-hop candidate probes sample stochastically from the policy distribution before movement occurs, matching realistic early-warning scanning ambiguity without oracle peeking.
2. **Non-Triggering Decoy Bursts:** Benign background flows and moderate decoy bursts stay strictly below rule thresholds (`< 8` distinct ports and `< 30` flows in any 10 s window per `(src_ip, dst_id)`) so rule-based detectors avoid false positives while downstream ML classifiers remain challenged by non-attack noise.
3. **Theoretical Ceiling:** Even a Bayes-optimal oracle has Top-1 accuracy strictly bounded below 1.0 due to softmax temperature $\tau$, mixing noise $\varepsilon$, and uninformative `uniform_random` campaigns. Models cannot scientifically exceed the Bayes-optimal ceiling without target leakage.
4. **Known Limitations:**
   - Static topology edges within each campaign (no live firewall edits mid-trajectory outside active containment experiments).
   - Flow-level aggregate telemetry without raw packet payloads or OS kernel syscalls.
   - Multi-PC LAN timing variability is reproduced in live tests but simplified to clean simulated offsets offline.
