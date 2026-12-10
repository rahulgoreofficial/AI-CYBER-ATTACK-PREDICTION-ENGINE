"""
Single shared candidate-node feature extraction pipeline (Stage S4 + live SimBridge).

Invariant (Zero Leakage):
  Only events with timestamp <= decision_ts and node/edge attributes known at decision time
  are read. No future hop sequences, policy families, or oracle targets are ever accepted.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import heapq
import math
from pathlib import Path
from typing import Any

import numpy as np

SCHEMA_PATH = Path(__file__).resolve().parent / "feature_schema.yaml"
FEATURE_SCHEMA_VERSION = "1.0.0"

ZONE_TIER: dict[str, int] = {
    "workstation": 0,
    "iot": 0,
    "mobile": 0,
    "dmz": 1,
    "web_server": 1,
    "management": 1,
    "router": 1,
    "app_tier": 2,
    "server": 2,
    "data_vault": 3,
    "database": 3,
}

# Canonical order MUST stay synced with feature_schema.yaml
CANONICAL_FEATURES: tuple[str, ...] = (
    "hop_distance",
    "is_direct_neighbor",
    "edge_weight",
    "path_reachability",
    "criticality",
    "vulnerability",
    "exposure",
    "deg_centrality",
    "betweenness_centrality",
    "closeness_centrality",
    "pagerank",
    "zone_same",
    "zone_tier_delta",
    "beh_was_probed",
    "beh_from_cur_count",
    "beh_from_cur_flows",
    "beh_from_cur_probe_intensity",
    "beh_failed_conn_ratio",
    "beh_time_since_first_probe_s",
    "beh_tempo",
    "beh_port_seq_score",
    "beh_total_to_cand_flows",
)

TOPOLOGY_FEATURE_INDICES: tuple[int, ...] = tuple(range(0, 13))
BEHAVIOUR_FEATURE_INDICES: tuple[int, ...] = tuple(range(13, 22))


def load_feature_schema(path: Path | None = None) -> dict[str, Any]:
    """Load and validate feature_schema.yaml with pure-Python YAML fallback."""
    target = path or SCHEMA_PATH
    text = target.read_text(encoding="utf-8")
    parsed: dict[str, Any] = {}
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            parsed = loaded
    except ImportError:
        feats: list[dict[str, str]] = []
        cur: dict[str, str] | None = None
        for raw in text.splitlines():
            clean = raw.split("#", 1)[0].rstrip()
            if not clean.strip():
                continue
            s = clean.strip()
            if s.startswith("- name:"):
                cur = {"name": s.split(":", 1)[1].strip().strip('"').strip("'")}
                feats.append(cur)
            elif cur is not None and ":" in s and raw.startswith("    "):
                k, v = s.split(":", 1)
                cur[k.strip()] = v.strip().strip('"').strip("'")
            elif not raw.startswith(" ") and ":" in s:
                k, v = s.split(":", 1)
                if k.strip() != "features":
                    parsed[k.strip()] = v.strip().strip('"').strip("'")
        parsed["features"] = feats

    schema_names = tuple(f["name"] for f in parsed.get("features", []))
    if schema_names and schema_names != CANONICAL_FEATURES:
        raise ValueError(f"feature_schema.yaml mismatch: {schema_names} != {CANONICAL_FEATURES}")
    parsed["schema_hash"] = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return parsed


@dataclass
class TopologyCache:
    """Precomputed unweighted & reachability graph descriptors for fast extraction."""

    topo_id: str
    node_ids: list[str]
    node_index: dict[str, int]
    nodes: dict[str, dict[str, Any]]
    adj: dict[str, dict[str, float]]
    hop_dists: dict[str, dict[str, int]]
    path_reach: dict[str, dict[str, float]]
    deg_cent: dict[str, float]
    betw_cent: dict[str, float]
    close_cent: dict[str, float]
    pagerank: dict[str, float]

    @property
    def num_nodes(self) -> int:
        return len(self.node_ids)


def _compute_brandes_betweenness(node_ids: list[str], adj: dict[str, dict[str, float]]) -> dict[str, float]:
    n = len(node_ids)
    cb: dict[str, float] = {v: 0.0 for v in node_ids}
    if n <= 2:
        return cb
    for s in node_ids:
        stack: list[str] = []
        pred: dict[str, list[str]] = {w: [] for w in node_ids}
        sigma: dict[str, float] = {w: 0.0 for w in node_ids}
        sigma[s] = 1.0
        dist: dict[str, int] = {w: -1 for w in node_ids}
        dist[s] = 0
        q: deque[str] = deque([s])
        while q:
            v = q.popleft()
            stack.append(v)
            for w in sorted(adj.get(v, {}).keys()):
                if dist[w] < 0:
                    q.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)
        delta: dict[str, float] = {w: 0.0 for w in node_ids}
        while stack:
            w = stack.pop()
            if sigma[w] <= 0.0:
                continue
            for v in pred[w]:
                delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                cb[w] += delta[w]
    scale = 1.0 / ((n - 1) * (n - 2))
    return {v: round(cb[v] * scale, 6) for v in node_ids}


def _compute_weighted_pagerank(
    node_ids: list[str],
    adj: dict[str, dict[str, float]],
    alpha: float = 0.85,
    iters: int = 35,
) -> dict[str, float]:
    n = len(node_ids)
    if n == 0:
        return {}
    pr = {v: 1.0 / n for v in node_ids}
    out_sum = {u: float(sum(adj.get(u, {}).values())) for u in node_ids}
    for _ in range(iters):
        new_pr = {v: (1.0 - alpha) / n for v in node_ids}
        dangling = sum(pr[u] for u in node_ids if out_sum[u] <= 0.0)
        if dangling > 0.0:
            add_d = alpha * dangling / n
            for v in node_ids:
                new_pr[v] += add_d
        for u in node_ids:
            tot = out_sum[u]
            if tot <= 0.0:
                continue
            share = alpha * pr[u] / tot
            for v, w in adj[u].items():
                new_pr[v] += share * float(w)
        pr = new_pr
    return {v: round(pr[v] * n, 6) for v in node_ids}


def build_topology_cache(
    topo_id: str,
    nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
) -> TopologyCache:
    """
    Build deterministic TopologyCache from graph nodes + edges.
    Accepts either `reachability` or `weight` on edge dicts and undirected links.
    """
    node_ids = sorted(nodes.keys())
    node_index = {nid: idx for idx, nid in enumerate(node_ids)}
    adj: dict[str, dict[str, float]] = {nid: {} for nid in node_ids}

    for e in edges:
        u = str(e.get("source"))
        v = str(e.get("target"))
        if u not in nodes or v not in nodes or u == v:
            continue
        w = float(e.get("reachability", e.get("weight", 0.5)))
        w = max(0.01, min(1.0, w))
        if v not in adj[u] or w > adj[u][v]:
            adj[u][v] = w
            adj[v][u] = w

    hop_dists: dict[str, dict[str, int]] = {}
    path_reach: dict[str, dict[str, float]] = {}
    close_cent: dict[str, float] = {}
    n = len(node_ids)

    for src in node_ids:
        # Unweighted BFS hop distances
        hdist: dict[str, int] = {src: 0}
        q = deque([src])
        while q:
            u = q.popleft()
            for v in sorted(adj[u].keys()):
                if v not in hdist:
                    hdist[v] = hdist[u] + 1
                    q.append(v)
        hop_dists[src] = hdist

        # Best multiplicative path reachability via -log(w) Dijkstra
        neglog: dict[str, float] = {src: 0.0}
        pq: list[tuple[float, str]] = [(0.0, src)]
        while pq:
            cost, u = heapq.heappop(pq)
            if cost > neglog[u] + 1e-12:
                continue
            for v, w in adj[u].items():
                step_cost = -math.log(max(1e-4, w))
                nc = cost + step_cost
                if v not in neglog or nc < neglog[v]:
                    neglog[v] = nc
                    heapq.heappush(pq, (nc, v))
        path_reach[src] = {v: round(math.exp(-neglog[v]), 6) for v in neglog}

        if n > 1:
            sum_d = sum(hdist.get(v, n) for v in node_ids if v != src)
            close_cent[src] = round((n - 1) / max(1.0, float(sum_d)), 6)
        else:
            close_cent[src] = 0.0

    deg_cent = {
        nid: round(len(adj[nid]) / max(1, n - 1), 6) for nid in node_ids
    }
    betw_cent = _compute_brandes_betweenness(node_ids, adj)
    pagerank = _compute_weighted_pagerank(node_ids, adj)

    return TopologyCache(
        topo_id=topo_id,
        node_ids=node_ids,
        node_index=node_index,
        nodes=nodes,
        adj=adj,
        hop_dists=hop_dists,
        path_reach=path_reach,
        deg_cent=deg_cent,
        betw_cent=betw_cent,
        close_cent=close_cent,
        pagerank=pagerank,
    )


def _node_zone_tier(node_meta: dict[str, Any]) -> tuple[str, int]:
    zone = str(node_meta.get("zone") or "").strip().lower()
    role = str(node_meta.get("role") or "workstation").strip().lower()
    if zone in ZONE_TIER:
        return zone, ZONE_TIER[zone]
    return role, ZONE_TIER.get(role, 0)


def _event_ts(ev: dict[str, Any]) -> float:
    if "ts_offset_s" in ev and ev["ts_offset_s"] is not None:
        return float(ev["ts_offset_s"])
    return float(ev.get("ts", 0.0))


def _tcp_failed_fraction(ev: dict[str, Any]) -> float:
    flags = ev.get("tcp_flags")
    if not isinstance(flags, dict):
        return 0.0
    syn = max(0, int(flags.get("syn", 0) or 0))
    rst = max(0, int(flags.get("rst", 0) or 0))
    ack = max(0, int(flags.get("ack", 0) or 0))
    if rst > 0:
        return min(1.0, rst / max(1, syn + rst + ack))
    # Pure unacknowledged SYN probe indicates closed/unanswered scan probing
    if syn > 0 and ack == 0:
        return 0.5
    return 0.0


def _port_sequentiality(ports: list[int]) -> float:
    if len(ports) < 2:
        return 0.0
    inc = sum(1 for a, b in zip(ports, ports[1:]) if b > a)
    return float(inc) / float(len(ports) - 1)


def extract_candidate_features(
    topo_cache: TopologyCache,
    current_id: str,
    candidate_ids: list[str],
    observed_events: list[dict[str, Any]],
    decision_ts: float,
    *,
    feature_mode: str = "both",
    include_internal_lateral: bool = True,
) -> np.ndarray:
    """
    Extract deterministic float32 feature matrix X of shape (len(candidate_ids), 22).

    `feature_mode`:
      - "both": full topology + behaviour features
      - "topology_only": behaviour columns zeroed cleanly (fixed 22-dim contract)
      - "behaviour_only": topology columns zeroed cleanly (fixed 22-dim contract)
    `include_internal_lateral`: when False, filters out `origin == "internal"` events
      for lateral ablation studies.
    """
    if current_id not in topo_cache.nodes:
        raise ValueError(f"Unknown current node {current_id!r} in topology {topo_cache.topo_id}")

    cur_meta = topo_cache.nodes[current_id]
    cur_ip = str(cur_meta.get("ip") or "")
    cur_zone, cur_tier = _node_zone_tier(cur_meta)

    # Filter strictly causal events <= decision_ts
    filtered_events: list[tuple[float, dict[str, Any]]] = []
    earliest_cur_ts: float | None = None
    cur_outbound_events = 0

    for ev in observed_events:
        t_ev = _event_ts(ev)
        if t_ev > decision_ts + 1e-9:
            continue
        origin = str(ev.get("origin") or "external").lower()
        if not include_internal_lateral and origin == "internal":
            continue
        filtered_events.append((t_ev, ev))
        if cur_ip and str(ev.get("src_ip") or "") == cur_ip:
            cur_outbound_events += 1
            if earliest_cur_ts is None or t_ev < earliest_cur_ts:
                earliest_cur_ts = t_ev
        elif str(ev.get("dst_id") or "") == current_id:
            if earliest_cur_ts is None or t_ev < earliest_cur_ts:
                earliest_cur_ts = t_ev

    filtered_events.sort(key=lambda item: item[0])

    # Aggregate behavioral telemetry per candidate up to decision_ts
    from_cur_count: dict[str, int] = {}
    from_cur_flows: dict[str, int] = {}
    from_cur_ports: dict[str, set[int]] = {}
    from_cur_first_ts: dict[str, float] = {}
    cand_total_flows: dict[str, int] = {}
    cand_fail_ratios: dict[str, list[float]] = {}
    cand_ports_seq: dict[str, list[int]] = {}

    for t_ev, ev in filtered_events:
        dst = str(ev.get("dst_id") or "")
        if not dst:
            continue
        flows = max(1, int(ev.get("flows", 1) or 1))
        port = int(ev.get("dst_port", 0) or 0)
        cand_total_flows[dst] = cand_total_flows.get(dst, 0) + flows
        cand_fail_ratios.setdefault(dst, []).append(_tcp_failed_fraction(ev))
        cand_ports_seq.setdefault(dst, []).append(port)

        if cur_ip and str(ev.get("src_ip") or "") == cur_ip:
            from_cur_count[dst] = from_cur_count.get(dst, 0) + 1
            from_cur_flows[dst] = from_cur_flows.get(dst, 0) + flows
            from_cur_ports.setdefault(dst, set()).add(port)
            if dst not in from_cur_first_ts or t_ev < from_cur_first_ts[dst]:
                from_cur_first_ts[dst] = t_ev

    cur_window_s = max(1.0, decision_ts - (earliest_cur_ts if earliest_cur_ts is not None else decision_ts))
    cur_tempo = float(cur_outbound_events) / cur_window_s

    h_from_cur = topo_cache.hop_dists.get(current_id, {})
    r_from_cur = topo_cache.path_reach.get(current_id, {})
    adj_cur = topo_cache.adj.get(current_id, {})

    num_c = len(candidate_ids)
    mat = np.zeros((num_c, len(CANONICAL_FEATURES)), dtype=np.float32)

    for row_i, cid in enumerate(candidate_ids):
        c_meta = topo_cache.nodes[cid]
        hop_d = float(h_from_cur.get(cid, 99))
        is_nbr = 1.0 if hop_d == 1.0 else 0.0
        ew = float(adj_cur.get(cid, 0.0))
        pr_reach = float(r_from_cur.get(cid, 0.0))
        crit = float(c_meta.get("criticality", 0.5))
        vuln = float(c_meta.get("vulnerability", 0.4))
        expo = float(c_meta.get("exposure", 0.5))
        deg_c = float(topo_cache.deg_cent.get(cid, 0.0))
        betw_c = float(topo_cache.betw_cent.get(cid, 0.0))
        close_c = float(topo_cache.close_cent.get(cid, 0.0))
        pr_val = float(topo_cache.pagerank.get(cid, 1.0))

        c_zone, c_tier = _node_zone_tier(c_meta)
        z_same = 1.0 if cur_zone == c_zone else 0.0
        z_delta = float(c_tier - cur_tier) / 3.0

        cnt_cur = from_cur_count.get(cid, 0)
        was_probed = 1.0 if cnt_cur > 0 else 0.0
        log_cnt = math.log1p(cnt_cur)
        log_flows_cur = math.log1p(from_cur_flows.get(cid, 0))
        n_ports_cur = len(from_cur_ports.get(cid, set()))
        probe_int = float(cnt_cur + n_ports_cur) / cur_window_s if cnt_cur > 0 else 0.0

        f_list = cand_fail_ratios.get(cid, [])
        fail_ratio = float(sum(f_list) / len(f_list)) if f_list else 0.0
        first_p = from_cur_first_ts.get(cid)
        time_since_first = math.log1p(max(0.0, decision_ts - first_p)) if first_p is not None else 0.0
        port_seq = _port_sequentiality(cand_ports_seq.get(cid, []))
        log_total_flows = math.log1p(cand_total_flows.get(cid, 0))

        mat[row_i] = (
            hop_d,
            is_nbr,
            ew,
            pr_reach,
            crit,
            vuln,
            expo,
            deg_c,
            betw_c,
            close_c,
            pr_val,
            z_same,
            z_delta,
            was_probed,
            log_cnt,
            log_flows_cur,
            probe_int,
            fail_ratio,
            time_since_first,
            cur_tempo,
            port_seq,
            log_total_flows,
        )

    if feature_mode == "topology_only":
        mat[:, list(BEHAVIOUR_FEATURE_INDICES)] = 0.0
    elif feature_mode == "behaviour_only":
        mat[:, list(TOPOLOGY_FEATURE_INDICES)] = 0.0
    elif feature_mode != "both":
        raise ValueError(f"Unknown feature_mode: {feature_mode!r}")

    return mat
