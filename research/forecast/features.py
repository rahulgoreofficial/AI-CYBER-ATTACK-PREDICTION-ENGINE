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


# ── Stage S5: Per-Incident / Window Property Extraction ─────────────────────

SERVICE_CLASS_PORTS: dict[str, set[int]] = {
    "web": {80, 443, 8000, 8008, 8080, 8443, 8888},
    "database": {1433, 1521, 3306, 5432, 6379, 9200, 27017},
    "remote_admin": {22, 23, 3389, 5900, 5985, 5986},
    "file_sharing": {20, 21, 135, 139, 445, 2049},
}

SERVICE_SUGGESTED_MAPPING: dict[str, dict[str, str]] = {
    "port_scan": {
        "stage": "Discovery",
        "tactic_id": "TA0007",
        "technique_id": "T1046",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "high_rate_burst": {
        "stage": "Impact",
        "tactic_id": "TA0040",
        "technique_id": "T1499",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "lateral_probe": {
        "stage": "Lateral Movement",
        "tactic_id": "TA0008",
        "technique_id": "T1021",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "multi_stage": {
        "stage": "Multi-Stage (Discovery -> Lateral / Impact)",
        "tactic_id": "TA0007 -> TA0008 / TA0040",
        "technique_id": "T1046 -> T1021 / T1499",
        "mapping_status": "suggested mapping (offline unverified)",
    },
    "normal_or_low": {
        "stage": "Reconnaissance / Baseline",
        "tactic_id": "TA0043",
        "technique_id": "T1595",
        "mapping_status": "suggested mapping (offline unverified)",
    },
}


def _average_ranks(values: list[float]) -> np.ndarray:
    """Compute 1-based average ranks for Spearman correlation without scipy dependency."""
    n = len(values)
    indexed = sorted(enumerate(values), key=lambda x: x[1])
    ranks = np.zeros(n, dtype=np.float64)
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_r = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_r
        i = j + 1
    return ranks


def _spearman_port_sequentiality(ports: list[int]) -> float:
    """Spearman rank correlation rho between packet index and dst_port in [-1.0, 1.0]."""
    n = len(ports)
    if n < 2:
        return 0.0
    if len(set(ports)) <= 1:
        return 0.0
    x = np.arange(1, n + 1, dtype=np.float64)
    y = _average_ranks([float(p) for p in ports])
    xm = x - np.mean(x)
    ym = y - np.mean(y)
    denom = float(math.sqrt(float(np.sum(xm * xm) * np.sum(ym * ym))))
    if denom <= 1e-12:
        return 0.0
    rho = float(np.sum(xm * ym)) / denom
    return round(max(-1.0, min(1.0, rho)), 4)


def extract_incident_properties(
    events: list[dict[str, Any]],
    *,
    known_sources: set[str] | None = None,
    detected_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """
    Extract rich statistical, structural, and ATT&CK-mapped incident properties from
    observable event records ONLY (never reads scenario names or campaign hints).
    """
    if not events:
        return {
            "duration_s": 0.0,
            "record_count": 0,
            "total_flows": 0,
            "distinct_ports": 0,
            "distinct_destinations": 0,
            "fan_out": 0,
            "port_entropy": 0.0,
            "sequentiality": 0.0,
            "inter_arrival_mean_s": 0.0,
            "inter_arrival_var_s": 0.0,
            "burstiness": 0.0,
            "rate_rps": 0.0,
            "failed_conn_ratio": 0.0,
            "targeted_service_classes": [],
            "targeted_service_counts": {k: 0 for k in SERVICE_CLASS_PORTS},
            "source_novelty": 1.0,
            "tempo_class": "slow",
            "stealth_score": 1.0,
            "stage": SERVICE_SUGGESTED_MAPPING["normal_or_low"]["stage"],
            "attack_mapping": dict(SERVICE_SUGGESTED_MAPPING["normal_or_low"]),
            "severity_score": 0.0,
            "severity_level": "low",
            "contributing_factors": [],
        }

    ordered = sorted(events, key=lambda e: _event_ts(e))
    timestamps = [_event_ts(e) for e in ordered]
    duration_s = round(max(0.0, timestamps[-1] - timestamps[0]), 4)
    record_count = len(ordered)

    ports: list[int] = []
    dests: set[str] = set()
    sources: set[str] = set()
    flows_total = 0
    fail_sum = 0.0
    internal_cnt = 0
    service_counts: dict[str, int] = {k: 0 for k in SERVICE_CLASS_PORTS}
    port_hist: dict[int, int] = {}

    for ev in ordered:
        p = int(ev.get("dst_port", 0) or 0)
        ports.append(p)
        port_hist[p] = port_hist.get(p, 0) + 1
        dst = str(ev.get("dst_id") or "")
        if dst:
            dests.add(dst)
        src = str(ev.get("src_ip") or "")
        if src:
            sources.add(src)
        flows_total += max(1, int(ev.get("flows", 1) or 1))
        fail_sum += _tcp_failed_fraction(ev)
        if str(ev.get("origin") or "external").lower() == "internal":
            internal_cnt += 1
        for cls_name, port_set in SERVICE_CLASS_PORTS.items():
            if p in port_set:
                service_counts[cls_name] += 1

    distinct_ports = len(port_hist)
    distinct_destinations = len(dests)

    # Shannon entropy over targeted port frequency distribution
    entropy = 0.0
    if record_count > 0:
        for cnt in port_hist.values():
            prob = cnt / float(record_count)
            if prob > 0.0:
                entropy -= prob * math.log2(prob)
    port_entropy = round(entropy, 4)
    sequentiality = _spearman_port_sequentiality(ports)

    # Inter-arrival statistics & burstiness index (sigma - mu) / (sigma + mu)
    if len(timestamps) >= 2:
        gaps = np.diff(np.array(timestamps, dtype=np.float64))
        ia_mean = float(np.mean(gaps))
        ia_var = float(np.var(gaps))
        ia_std = math.sqrt(max(0.0, ia_var))
        burstiness = (ia_std - ia_mean) / (ia_std + ia_mean) if (ia_std + ia_mean) > 1e-12 else 0.0
    else:
        ia_mean = 0.0
        ia_var = 0.0
        burstiness = 0.0

    effective_span = max(1.0, duration_s)
    rate_rps = round(float(record_count) / effective_span, 4)
    failed_ratio = round(fail_sum / float(record_count), 4)
    targeted_classes = sorted([k for k, v in service_counts.items() if v > 0])

    if known_sources is None:
        source_novelty = 1.0
    else:
        unseen = sum(1 for s in sources if s not in known_sources)
        source_novelty = round(unseen / float(max(1, len(sources))), 4)

    if rate_rps >= 1.5 or (ia_mean > 0.0 and ia_mean <= 0.65) or flows_total >= 40:
        tempo_class = "aggressive"
    elif rate_rps >= 0.4 or (0.0 < ia_mean <= 2.5):
        tempo_class = "normal"
    else:
        tempo_class = "slow"

    # Stealth score: inverse of noise/volume indicators (higher = lower footprint per time)
    volume_noise = min(1.0, (flows_total / 80.0) * 0.4 + (distinct_ports / 20.0) * 0.35 + (rate_rps / 3.0) * 0.25)
    stealth_score = round(max(0.05, min(0.99, 1.0 - volume_noise)), 4)

    pats = set(detected_patterns or [])
    if len(pats) >= 2 or "MULTI_STAGE_SEQUENCE" in pats:
        map_key = "multi_stage"
    elif "HIGH_RATE_BURST" in pats or (flows_total >= 30 and distinct_ports <= 2):
        map_key = "high_rate_burst"
    elif "PORT_SCAN_PATTERN" in pats or distinct_ports >= 8:
        map_key = "port_scan"
    elif internal_cnt > 0 or distinct_destinations >= 2:
        map_key = "lateral_probe"
    else:
        map_key = "normal_or_low"
    mapping = dict(SERVICE_SUGGESTED_MAPPING[map_key])

    # Severity breakdown with transparent contributing weights
    c_ports = min(0.30, 0.30 * (distinct_ports / 16.0))
    c_flows = min(0.30, 0.30 * (flows_total / 80.0))
    c_fan = min(0.20, 0.20 * (max(0, distinct_destinations - 1) / 3.0 + (0.08 if internal_cnt > 0 else 0.0)))
    c_fail = min(0.20, 0.20 * failed_ratio)
    severity = round(min(1.0, c_ports + c_flows + c_fan + c_fail), 4)
    if severity >= 0.75:
        sev_lbl = "critical"
    elif severity >= 0.50:
        sev_lbl = "high"
    elif severity >= 0.25:
        sev_lbl = "medium"
    else:
        sev_lbl = "low"

    factors = [
        {"factor": "Port breadth & discovery spread", "contribution": round(c_ports, 4)},
        {"factor": "Flow volume & burst intensity", "contribution": round(c_flows, 4)},
        {"factor": "Destination fan-out & internal pivot", "contribution": round(c_fan, 4)},
        {"factor": "Failed / RST probe ratio", "contribution": round(c_fail, 4)},
    ]

    return {
        "duration_s": duration_s,
        "record_count": record_count,
        "total_flows": flows_total,
        "distinct_ports": distinct_ports,
        "distinct_destinations": distinct_destinations,
        "fan_out": distinct_destinations,
        "port_entropy": port_entropy,
        "sequentiality": sequentiality,
        "inter_arrival_mean_s": round(ia_mean, 4),
        "inter_arrival_var_s": round(ia_var, 4),
        "burstiness": round(burstiness, 4),
        "rate_rps": rate_rps,
        "failed_conn_ratio": failed_ratio,
        "targeted_service_classes": targeted_classes,
        "targeted_service_counts": service_counts,
        "source_novelty": source_novelty,
        "tempo_class": tempo_class,
        "stealth_score": stealth_score,
        "stage": mapping["stage"],
        "attack_mapping": mapping,
        "severity_score": severity,
        "severity_level": sev_lbl,
        "contributing_factors": factors,
    }
