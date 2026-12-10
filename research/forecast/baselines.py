"""
Baseline forecasters (Stage S4):
- uniform_random
- degree
- criticality_only
- vulnerability_only
- shortest_path_proximity
- empirical_markov (fitted strictly on the train split with Laplace smoothing)
- existing_risk_engine (matches SimBridge DynamicRiskEngine weights)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import math
from typing import Any

import numpy as np

from research.forecast.features import CANONICAL_FEATURES
from research.forecast.metrics import normalize_probs

IDX = {name: i for i, name in enumerate(CANONICAL_FEATURES)}


def _zone_key(meta: dict[str, Any]) -> str:
    return f"{meta.get('zone', 'workstation')}:{meta.get('role', 'workstation')}"


def _weight_bin(w: float) -> str:
    if w <= 0.0:
        return "non_nbr"
    if w < 0.45:
        return "low"
    if w < 0.72:
        return "med"
    return "high"


@dataclass
class EmpiricalMarkovBaseline:
    """
    First-order smoothed empirical transition forecaster trained ONLY on the train split.
    Learns empirical transition ratios P(cand_type, weight_bin | src_type) and 1-hop propensity.
    """

    alpha: float = 1.0
    pair_probs: dict[tuple[str, str, str], float] = field(default_factory=dict)
    one_hop_prior: float = 0.995
    vuln_weight: float = 0.0
    crit_weight: float = 0.0
    reach_weight: float = 0.0

    def fit(self, train_steps: list[Any]) -> "EmpiricalMarkovBaseline":
        pair_counts: dict[tuple[str, str], dict[str, float]] = defaultdict(lambda: defaultdict(float))
        cand_counts: dict[tuple[str, str], dict[str, float]] = defaultdict(lambda: defaultdict(float))
        bins = ("non_nbr", "low", "med", "high")

        one_hop_hits = 0.0
        vuln_pos: list[float] = []
        crit_pos: list[float] = []
        reach_pos: list[float] = []
        vuln_all: list[float] = []
        crit_all: list[float] = []
        reach_all: list[float] = []

        for step in train_steps:
            src_meta = step.topo_nodes[step.current_id]
            src_k = _zone_key(src_meta)
            y_idx = int(step.y_idx)
            X = step.X
            if float(X[y_idx, IDX["is_direct_neighbor"]]) > 0.5:
                one_hop_hits += 1.0

            vuln_pos.append(float(X[y_idx, IDX["vulnerability"]]))
            crit_pos.append(float(X[y_idx, IDX["criticality"]]))
            reach_pos.append(float(X[y_idx, IDX["edge_weight"]]))
            vuln_all.append(float(np.mean(X[:, IDX["vulnerability"]])))
            crit_all.append(float(np.mean(X[:, IDX["criticality"]])))
            reach_all.append(float(np.mean(X[:, IDX["edge_weight"]])))

            for ci, cid in enumerate(step.candidates):
                c_meta = step.topo_nodes[cid]
                c_k = _zone_key(c_meta)
                wb = _weight_bin(float(X[ci, IDX["edge_weight"]]))
                cand_counts[(src_k, c_k)][wb] += 1.0
                if ci == y_idx:
                    pair_counts[(src_k, c_k)][wb] += 1.0

        self.pair_probs.clear()
        for pair_key, denom_map in cand_counts.items():
            num_map = pair_counts[pair_key]
            for wb in bins:
                self.pair_probs[(pair_key[0], pair_key[1], wb)] = (
                    (num_map[wb] + self.alpha) / (denom_map[wb] + 4.0 * self.alpha)
                )

        n_tr = max(1.0, float(len(train_steps)))
        self.one_hop_prior = min(0.999, max(0.5, (one_hop_hits + 1.0) / (n_tr + 2.0)))
        # Empirical advantage lift over pool average discovered purely from train labels
        self.vuln_weight = max(0.0, float(np.mean(vuln_pos) - np.mean(vuln_all)) * 12.0)
        self.crit_weight = max(0.0, float(np.mean(crit_pos) - np.mean(crit_all)) * 12.0)
        self.reach_weight = max(0.0, float(np.mean(reach_pos) - np.mean(reach_all)) * 12.0)
        return self

    def predict_step(self, step: Any) -> np.ndarray:
        src_k = _zone_key(step.topo_nodes[step.current_id])
        X = step.X
        scores = np.zeros(len(step.candidates), dtype=np.float64)
        for ci, cid in enumerate(step.candidates):
            c_k = _zone_key(step.topo_nodes[cid])
            ew = float(X[ci, IDX["edge_weight"]])
            wb = _weight_bin(ew)
            is_nbr = float(X[ci, IDX["is_direct_neighbor"]]) > 0.5
            trans_p = self.pair_probs.get((src_k, c_k, wb), 0.15 if is_nbr else 1e-4)
            hop_boost = math.log(self.one_hop_prior) if is_nbr else math.log(max(1e-4, 1.0 - self.one_hop_prior)) - 3.0 * float(X[ci, IDX["hop_distance"]])
            attr_lift = (
                self.vuln_weight * float(X[ci, IDX["vulnerability"]])
                + self.crit_weight * float(X[ci, IDX["criticality"]])
                + self.reach_weight * ew
            )
            scores[ci] = math.log(max(1e-6, trans_p)) + hop_boost + attr_lift
        return normalize_probs(scores, temperature=1.0)


BASELINE_NAMES: tuple[str, ...] = (
    "uniform_random",
    "degree",
    "criticality_only",
    "vulnerability_only",
    "shortest_path_proximity",
    "empirical_markov",
    "existing_risk_engine",
)


def predict_baseline_step(
    name: str,
    step: Any,
    *,
    empirical_markov: EmpiricalMarkovBaseline | None = None,
) -> np.ndarray:
    """Predict normalized probability distribution over step.candidates using named baseline."""
    X = step.X
    num_c = X.shape[0]
    if num_c == 0:
        return np.array([], dtype=np.float64)

    if name == "uniform_random":
        return np.full(num_c, 1.0 / num_c, dtype=np.float64)

    if name == "degree":
        return normalize_probs(X[:, IDX["deg_centrality"]], temperature=0.25)

    if name == "criticality_only":
        return normalize_probs(X[:, IDX["criticality"]], temperature=0.20)

    if name == "vulnerability_only":
        return normalize_probs(X[:, IDX["vulnerability"]], temperature=0.20)

    if name == "shortest_path_proximity":
        # Strongly prioritize minimum hop distance, break ties by edge reachability
        scores = -4.5 * X[:, IDX["hop_distance"]] + 3.5 * X[:, IDX["edge_weight"]]
        return normalize_probs(scores, temperature=1.0)

    if name == "empirical_markov":
        if empirical_markov is None:
            raise ValueError("empirical_markov baseline requires fitted EmpiricalMarkovBaseline instance")
        return empirical_markov.predict_step(step)

    if name == "existing_risk_engine":
        # Mirrors SimBridge.compute_risk + calculate_device_dynamic_risk weights on candidate attributes
        prox = np.where(X[:, IDX["edge_weight"]] > 0.0, X[:, IDX["edge_weight"]], 0.50 * np.power(0.5, np.maximum(0.0, X[:, IDX["hop_distance"]] - 1.0)))
        intensity = 0.78
        likelihood = np.minimum(1.0, prox * intensity)
        anom = np.minimum(1.0, prox * intensity * 0.65)
        raw_risk = (
            0.35 * likelihood
            + 0.15 * anom
            + 0.25 * X[:, IDX["criticality"]]
            + 0.15 * X[:, IDX["exposure"]]
            + 0.10 * X[:, IDX["vulnerability"]]
        )
        return normalize_probs(raw_risk, temperature=0.14)

    raise ValueError(f"Unknown baseline name: {name!r}")
