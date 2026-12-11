"""
Stochastic softmax attacker policy families + exact Bayes-optimal conditional probabilities.
"""

from __future__ import annotations

import math
import random
from typing import Any

import numpy as np

from research.campaign_sim.topologies import SimTopology

POLICY_FAMILIES: tuple[str, ...] = (
    "vuln_greedy",
    "proximity_first",
    "crit_seeking",
    "mixture",
    "uniform_random",
)

POLICY_PARAMS: dict[str, dict[str, float]] = {
    "vuln_greedy": {"tau": 0.14, "eps": 0.05},
    "proximity_first": {"tau": 0.14, "eps": 0.05},
    "crit_seeking": {"tau": 0.15, "eps": 0.06},
    "mixture": {"tau": 0.17, "eps": 0.07},
    "uniform_random": {"tau": 1.00, "eps": 1.00},
}


def sample_mixture_weights(rng: random.Random) -> tuple[float, float, float]:
    """Sample positive simplex weights (w_vuln, w_prox, w_crit) for a mixture campaign."""
    raw = [-math.log(max(1e-9, 1.0 - rng.random())) for _ in range(3)]
    tot = sum(raw) or 1.0
    return (round(raw[0] / tot, 4), round(raw[1] / tot, 4), round(raw[2] / tot, 4))


def _crown_jewel_min_hop(topo: SimTopology, node_id: str) -> int:
    dists = topo.shortest_hops.get(node_id, {})
    vals = [dists[cj] for cj in topo.crown_jewels if cj in dists]
    return min(vals) if vals else 3


def compute_transition_distribution(
    topo: SimTopology,
    current_id: str,
    visited_ids: set[str],
    policy_name: str,
    mixture_weights: tuple[float, float, float] | None = None,
) -> tuple[list[str], np.ndarray]:
    """
    Compute exact ordered candidate IDs and conditional probabilities P(v | u, visited, policy).
    Unvisited neighbours are preferred; if all neighbours were visited, exclude self as fallback.
    """
    all_nbrs = [v for v in sorted(topo.adj[current_id].keys()) if v != current_id]
    candidates = [v for v in all_nbrs if v not in visited_ids]
    if not candidates:
        candidates = all_nbrs

    k = len(candidates)
    if k == 0:
        return [], np.array([], dtype=np.float64)
    if policy_name == "uniform_random" or k == 1:
        return candidates, np.full(k, 1.0 / k, dtype=np.float64)

    d_cur = _crown_jewel_min_hop(topo, current_id)
    wv, wp, wc = mixture_weights or (0.34, 0.33, 0.33)
    utils = np.zeros(k, dtype=np.float64)

    for idx, vid in enumerate(candidates):
        meta = topo.nodes[vid]
        vuln = float(meta["vulnerability"])
        exp = float(meta["exposure"])
        crit = float(meta["criticality"])
        reach = float(topo.adj[current_id][vid])

        d_nxt = _crown_jewel_min_hop(topo, vid)
        if vid in topo.crown_jewels or d_nxt < d_cur:
            dist_gain = 1.0
        elif d_nxt == d_cur:
            dist_gain = 0.5
        else:
            dist_gain = 0.0

        u_vuln = 0.70 * vuln + 0.15 * exp + 0.15 * reach
        u_prox = 0.85 * reach + 0.15 * exp
        u_crit = 0.55 * dist_gain + 0.35 * crit + 0.10 * reach

        if policy_name == "vuln_greedy":
            utils[idx] = u_vuln
        elif policy_name == "proximity_first":
            utils[idx] = u_prox
        elif policy_name == "crit_seeking":
            utils[idx] = u_crit
        else:  # mixture
            utils[idx] = wv * u_vuln + wp * u_prox + wc * u_crit

    params = POLICY_PARAMS.get(policy_name, {"tau": 0.15, "eps": 0.05})
    tau = max(1e-4, float(params["tau"]))
    eps = min(1.0, max(0.0, float(params["eps"])))

    scaled = (utils - float(np.max(utils))) / tau
    exp_u = np.exp(scaled)
    sm = exp_u / float(np.sum(exp_u))
    probs = (1.0 - eps) * sm + eps * (1.0 / k)
    probs = probs / float(np.sum(probs))
    return candidates, probs


def sample_entry_node(topo: SimTopology, policy_name: str, rng: random.Random) -> str:
    """Select an initial foothold host on the topology."""
    node_ids = sorted(topo.nodes.keys())
    if policy_name == "uniform_random":
        return rng.choice(node_ids)
    weights = []
    for nid in node_ids:
        exp = float(topo.nodes[nid]["exposure"])
        vuln = float(topo.nodes[nid]["vulnerability"])
        weights.append(math.exp((0.65 * exp + 0.35 * vuln) / 0.25))
    return rng.choices(node_ids, weights=weights, k=1)[0]


def sample_categorical(candidates: list[str], probs: np.ndarray, rng: random.Random) -> str:
    """Deterministically sample a candidate using standard library rng against exact numpy probs."""
    r = rng.random()
    cum = 0.0
    for idx, p in enumerate(probs):
        cum += float(p)
        if r <= cum:
            return candidates[idx]
    return candidates[-1]
