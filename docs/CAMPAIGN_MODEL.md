# CyberShield AI — Offline Campaign Simulation Model (Stage S3)

**Module:** `research/campaign_sim/`  
**Generator Version:** `1.0.0`  
**Config:** `config/campaign_sim.yaml`  
**Output Directory:** `data/campaigns_v1/`  
**Schema Compliance:** Telemetry Schema V2 (`docs/TELEMETRY_SCHEMA_V2.md`)

---

## 1. Purpose & Scientific Guarantees

The offline campaign generator synthesizes reproducible, non-leaking multi-stage network intrusion telemetry across diverse simulated graphs so downstream models (Markov baseline, GNN/LSTM/tabular sequence models in later stages) can be trained and evaluated rigorously with **zero label leakage** and explicit **predictability ceilings**.

Key invariants:
1. **Strict Seed Determinism:** Given identical `--seed` and config hash, topologies, campaigns, timestamps, events, splits, and ceiling metrics are bit-for-bit deterministic.
2. **Zero Ground-Truth Leakage:** Emitted Telemetry Schema V2 event records contain ONLY observable flow attributes (`ts_offset_s`, `src_ip`, `dst_id`, `dst_port`, `flows`, `proto`, `bytes`, `duration_ms`, `tcp_flags`, `session_id`, `seq`, `origin`) plus `campaign_id` / `split` index metadata separated from ground-truth hop targets, `policy_family`, or `campaign_hint`.
3. **Bayes-Optimal Ceiling vs. Chance Control:** The generator evaluates exact closed-form conditional transition probabilities under the true softmax parameters to compute the Bayes-optimal Top-$k$ ($k=1, 3$) ceiling alongside an unbiased `uniform_random` control policy whose oracle accuracy converges to the analytical uniform-neighbour baseline ($1 / d_{\text{out}}$).

---

## 2. Topology Families (8–60 Nodes)

Every generated graph is verified **connected** (via deterministic spanning-tree bridging when stochastic edge sampling would leave components isolated). Each node carries:
- `role`: `workstation | web_server | server | database | router | iot | mobile`
- `zone`: `dmz | workstation | app_tier | data_vault | management`
- `open_ports`: simulated exposed TCP service ports
- `patch_level`: float in $[0.2, 0.95]$
- `vulnerability`: derived deterministically from exposed service count, risk weight of open ports, and $(1 - \text{patch\_level})$ clamped to $[0.05, 0.98]$
- `exposure`: zone-weighted external/internal reachability in $[0.1, 1.0]$
- `criticality`: role-calibrated asset value in $[0.2, 0.99]$
- `ip`: deterministic RFC1918 synthetic IP (`10.<topo>.<subnet>.<host>`)

Undirected/directed edge weights $w(u, v) \in [0.15, 1.0]$ encode **network reachability** across ACL zone boundaries:

| Family | Key `family` | Node Range | Structural Mechanism |
| --- | --- | --- | --- |
| Tiered Enterprise | `tiered_enterprise` | 12–60 | Router backbone -> DMZ / Workstations -> App Tier -> Data Vault crown jewels |
| Barabási–Albert | `barabasi_albert` | 10–55 | Pure-Python/NumPy preferential attachment scale-free hubs ($m \in \{2, 3\}$) |
| Watts–Strogatz Small-World | `small_world` | 10–55 | Ring lattice ($k=4$) with seeded shortcut rewiring ($p \in [0.15, 0.35]$) |
| Erdős–Rényi | `erdos_renyi` | 8–45 | Seeded $G(n, p)$ with connectivity-preserving spanning bridge |

---

## 3. Attacker Policy Families (Stochastic Softmax)

At step $t$ from current foothold node $u$, feasible candidate neighbours $v \in \mathcal{N}(u) \setminus \text{visited}$ (or fallback revisit-excluding-$u$ if dead-end) are scored via policy utility $U_\pi(u, v)$ and sampled with softmax temperature $\tau > 0$ and mixing noise $\varepsilon \in [0, 1]$:

$$P_\pi(v \mid u) = (1 - \varepsilon)\,\frac{\exp(U_\pi(u, v)/\tau)}{\sum_{v'} \exp(U_\pi(u, v')/\tau)} + \frac{\varepsilon}{|\mathcal{C}(u)|}$$

| Policy | Key | Utility $U_\pi(u, v)$ | Temperature $\tau$ | Noise $\varepsilon$ | Role |
| --- | --- | --- | --- | --- | --- |
| Vulnerability-Greedy | `vuln_greedy` | $0.75\,\text{vuln}(v) + 0.15\,\text{exposure}(v) + 0.10\,w(u, v)$ | $0.14$ | $0.05$ | High predictability; exploits weak exposed hosts |
| Proximity-First | `proximity_first` | $0.85\,w(u, v) + 0.15\,\text{exposure}(v)$ | $0.14$ | $0.05$ | Follows high-reachability ACL links |
| Criticality-Seeking | `crit_seeking` | $0.60\,\text{dist\_gain}_{\text{crown}}(u, v) + 0.40\,\text{crit}(v)$ | $0.16$ | $0.06$ | Shortest-path weighted progression toward high-criticality crown jewels |
| Mixture | `mixture` | Random Dirichlet blend of vuln + reach + crit utility | $0.18$ | $0.08$ | Multi-objective attacker balancing path cost and impact |
| Uniform-Random Control | `uniform_random` | Constant $0$ ($\varepsilon = 1.0$) | $1.00$ | $1.00$ | Unpredictable negative control verifying chance-level ceiling |

---

## 4. Campaign Dynamics & Telemetry Schema V2 Emission

Each campaign runs $H \in [3, 6]$ connected lateral hops across the graph (never repeating an isolated step unless forced):

1. **Initial Foothold (`origin="external"`):** An external synthetic source IP contacts a perimeter/high-exposure entry node ($v_0$) through `TA0043` Reconnaissance / `TA0007` Discovery (port scan or burst), establishing the foothold at $t = \text{hop\_start\_time}[0]$.
2. **Pre-Hop Probing Signal (Early Forecaster Signal):** For predictable policy families (`vuln_greedy`, `proximity_first`, `crit_seeking`, `mixture`), prior to transitioning $u \to v_{h+1}$, the campaign emits 1–2 short internal probe bursts (`origin="internal"`, `src_ip = ip(u)`) to 1–2 candidate neighbours $v' \in \mathcal{C}(u)$ drawn preferentially from the policy distribution (with `v_{h+1}` slightly elevated only stochastically, never deterministically leaking exact single target!). For `uniform_random`, pre-hop probes (when emitted) are uniform across neighbours so no bias exists.
3. **Hop Transitions (`TA0001` -> `TA0003` -> `TA0010`):** Each transition logs `dwell_s` drawn according to `tempo` (`slow`, `normal`, `aggressive`) and emits Schema V2 lateral `origin="internal"` flow records matching the node's `open_ports` and `stealth` parameter.
4. **Benign Background & Decoy Bursts:** Every campaign stream injects synthetic benign traffic and moderate decoy bursts (strictly $< 8$ distinct ports and $< 30$ summed flows per 10 s window per `(src_ip, dst_id)`) so rule detectors produce zero false-positive alerts while downstream ML models see realistic background traffic.

---

## 5. Dataset Splits & Predictability Ceilings

All generated campaigns are assigned three complementary evaluation views in `data/campaigns_v1/splits.json`:
- **`chronological`**: First 70% train / middle 15% val / last 15% test ordered strictly by simulated campaign start timestamp.
- **`unseen_topologies`**: Disjoint graph IDs across train / val / test (no topology leaks between train and test).
- **`unseen_policies`**: Holds out `mixture` (and/or balanced policy family folds) exclusively for out-of-distribution policy generalization tests.

For every multi-hop transition `(u -> v_{next})`, the Bayes-optimal predictor evaluates exact `P_pi(v | u)` over active candidates and records:
- Exact Top-1 and Top-3 Bayes-optimal ceiling accuracy per split and per policy family.
- Exact analytical uniform chance baseline $\mathbb{E}[1 / |\mathcal{C}(u)|]$ and `uniform_random` realized oracle accuracy.
