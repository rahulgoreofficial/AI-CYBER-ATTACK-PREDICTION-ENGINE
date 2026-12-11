"""
Deterministic graph & host-attribute generator across 4 network topology families (8-60 nodes).
Pure Python + NumPy (no NetworkX dependency) with guaranteed graph connectivity.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import heapq
import random
from typing import Any

ROLE_PORTS: dict[str, list[int]] = {
    "web_server": [80, 443, 8080, 8443, 22],
    "server": [22, 445, 139, 389, 8000, 9090],
    "database": [5432, 3306, 1433, 6379, 27017, 22],
    "router": [22, 161, 179, 443],
    "workstation": [135, 139, 445, 3389, 5900],
    "iot": [23, 80, 502, 1883, 8888],
    "mobile": [443, 5228, 8443],
}

HIGH_RISK_PORTS = {21, 22, 23, 135, 139, 445, 502, 1433, 3306, 3389, 5900, 6379, 27017}

ZONE_EXPOSURE: dict[str, float] = {
    "dmz": 0.90,
    "workstation": 0.65,
    "app_tier": 0.55,
    "management": 0.45,
    "data_vault": 0.30,
}

ROLE_CRIT_RANGE: dict[str, tuple[float, float]] = {
    "database": (0.86, 0.99),
    "router": (0.82, 0.95),
    "server": (0.68, 0.88),
    "web_server": (0.66, 0.85),
    "workstation": (0.28, 0.55),
    "iot": (0.25, 0.52),
    "mobile": (0.22, 0.44),
}


@dataclass
class SimTopology:
    topo_id: str
    family: str
    num_nodes: int
    nodes: dict[str, dict[str, Any]]
    adj: dict[str, dict[str, float]]  # undirected weighted adjacency u -> {v: reachability}
    edges: list[dict[str, Any]]
    shortest_hops: dict[str, dict[str, int]] = field(default_factory=dict)
    crown_jewels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "topo_id": self.topo_id,
            "family": self.family,
            "num_nodes": self.num_nodes,
            "crown_jewels": list(self.crown_jewels),
            "nodes": [dict(self.nodes[k]) for k in sorted(self.nodes.keys())],
            "edges": [dict(e) for e in self.edges],
        }


def _zone_for_role(role: str, rng: random.Random) -> str:
    if role == "web_server":
        return "dmz" if rng.random() < 0.7 else "app_tier"
    if role == "database":
        return "data_vault" if rng.random() < 0.8 else "app_tier"
    if role == "server":
        return rng.choice(["app_tier", "management", "data_vault"])
    if role == "router":
        return "management"
    if role in ("iot", "mobile"):
        return "workstation"
    return "workstation"


def _make_node(topo_idx: int, node_idx: int, role: str, zone: str, rng: random.Random) -> dict[str, Any]:
    nid = f"N{topo_idx:02d}-{role.upper()[:4]}-{node_idx:02d}"
    pool = ROLE_PORTS.get(role, [22, 80, 443])
    k = rng.randint(2, min(len(pool), 5))
    open_ports = sorted(rng.sample(pool, k))
    patch_level = round(rng.uniform(0.20, 0.95), 3)
    risky_frac = sum(1 for p in open_ports if p in HIGH_RISK_PORTS) / max(1, len(pool))
    port_count_frac = len(open_ports) / 5.0
    vuln = 0.50 * (1.0 - patch_level) + 0.35 * risky_frac + 0.15 * port_count_frac
    vuln = round(min(0.98, max(0.05, vuln)), 4)

    base_exp = ZONE_EXPOSURE.get(zone, 0.55)
    exposure = round(min(0.99, max(0.10, base_exp + rng.uniform(-0.12, 0.10))), 4)

    c_lo, c_hi = ROLE_CRIT_RANGE.get(role, (0.35, 0.70))
    criticality = round(rng.uniform(c_lo, c_hi), 4)

    subnet = 10 + (topo_idx % 200)
    host_oct = 10 + node_idx
    return {
        "id": nid,
        "role": role,
        "zone": zone,
        "open_ports": open_ports,
        "patch_level": patch_level,
        "vulnerability": vuln,
        "exposure": exposure,
        "criticality": criticality,
        "ip": f"10.{subnet}.{(node_idx // 20) + 1}.{host_oct}",
    }


def _edge_weight(n_u: dict[str, Any], n_v: dict[str, Any], rng: random.Random) -> float:
    same_zone = n_u["zone"] == n_v["zone"]
    is_router = n_u["role"] == "router" or n_v["role"] == "router"
    base = 0.82 if same_zone else (0.70 if is_router else 0.48)
    w = base + rng.uniform(-0.16, 0.14)
    return round(min(0.98, max(0.20, w)), 4)


def _add_undirected_edge(
    u: str,
    v: str,
    nodes: dict[str, dict[str, Any]],
    adj: dict[str, dict[str, float]],
    rng: random.Random,
) -> None:
    if u == v or v in adj[u]:
        return
    w = _edge_weight(nodes[u], nodes[v], rng)
    adj[u][v] = w
    adj[v][u] = w


def _ensure_connected(
    node_ids: list[str],
    nodes: dict[str, dict[str, Any]],
    adj: dict[str, dict[str, float]],
    rng: random.Random,
) -> None:
    """Connect disconnected components deterministically until a single connected graph."""
    if not node_ids:
        return
    visited: set[str] = set()
    components: list[list[str]] = []
    for start in node_ids:
        if start in visited:
            continue
        comp: list[str] = []
        q = deque([start])
        visited.add(start)
        while q:
            cur = q.popleft()
            comp.append(cur)
            for nxt in sorted(adj[cur].keys()):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        components.append(comp)

    while len(components) > 1:
        c0 = components[0]
        c1 = components.pop(1)
        u = rng.choice(c0)
        v = rng.choice(c1)
        _add_undirected_edge(u, v, nodes, adj, rng)
        c0.extend(c1)


def _all_pairs_shortest_hops(node_ids: list[str], adj: dict[str, dict[str, float]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for src in node_ids:
        dist: dict[str, int] = {src: 0}
        pq: list[tuple[int, str]] = [(0, src)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist[u]:
                continue
            for v in adj[u]:
                if v not in dist or d + 1 < dist[v]:
                    dist[v] = d + 1
                    heapq.heappush(pq, (d + 1, v))
        out[src] = dist
    return out


def generate_topology(
    topo_idx: int,
    family: str,
    num_nodes: int,
    rng: random.Random,
) -> SimTopology:
    """Generate a connected network topology of `num_nodes` in [8, 60]."""
    n = max(8, min(60, int(num_nodes)))
    nodes: dict[str, dict[str, Any]] = {}
    node_ids: list[str] = []

    if family == "tiered_enterprise":
        # Guarantee tier diversity: routers, dmz web servers, workstations, internal servers, crown-jewel DBs
        n_routers = max(1, min(3, n // 12 or 1))
        n_db = max(1, min(4, n // 8 or 1))
        n_web = max(2, min(6, n // 6))
        n_srv = max(2, min(8, n // 5))
        roles: list[str] = (
            ["router"] * n_routers
            + ["web_server"] * n_web
            + ["server"] * n_srv
            + ["database"] * n_db
        )
        while len(roles) < n:
            roles.append(rng.choice(["workstation", "workstation", "workstation", "iot", "mobile"]))
        roles = roles[:n]
        for i, role in enumerate(roles):
            zone = (
                "management" if role == "router"
                else "dmz" if role == "web_server"
                else "data_vault" if role == "database"
                else "app_tier" if role == "server"
                else "workstation"
            )
            node = _make_node(topo_idx, i, role, zone, rng)
            nodes[node["id"]] = node
            node_ids.append(node["id"])
    else:
        base_roles = ["router", "web_server", "database", "server", "workstation", "workstation", "iot", "mobile"]
        for i in range(n):
            role = base_roles[i] if i < len(base_roles) else rng.choices(
                ["workstation", "server", "web_server", "database", "iot", "mobile", "router"],
                weights=[0.38, 0.22, 0.14, 0.10, 0.08, 0.05, 0.03],
                k=1,
            )[0]
            zone = _zone_for_role(role, rng)
            node = _make_node(topo_idx, i, role, zone, rng)
            nodes[node["id"]] = node
            node_ids.append(node["id"])

    adj: dict[str, dict[str, float]] = {nid: {} for nid in node_ids}

    if family == "tiered_enterprise":
        by_zone: dict[str, list[str]] = {"management": [], "dmz": [], "workstation": [], "app_tier": [], "data_vault": []}
        for nid in node_ids:
            by_zone.setdefault(nodes[nid]["zone"], []).append(nid)
        routers = by_zone["management"] or [node_ids[0]]
        for i in range(len(routers) - 1):
            _add_undirected_edge(routers[i], routers[i + 1], nodes, adj, rng)
        for dmz_id in by_zone["dmz"]:
            _add_undirected_edge(dmz_id, rng.choice(routers), nodes, adj, rng)
            if by_zone["app_tier"]:
                _add_undirected_edge(dmz_id, rng.choice(by_zone["app_tier"]), nodes, adj, rng)
        for ws_id in by_zone["workstation"]:
            _add_undirected_edge(ws_id, rng.choice(routers), nodes, adj, rng)
            if by_zone["app_tier"] and rng.random() < 0.45:
                _add_undirected_edge(ws_id, rng.choice(by_zone["app_tier"]), nodes, adj, rng)
        for app_id in by_zone["app_tier"]:
            _add_undirected_edge(app_id, rng.choice(routers), nodes, adj, rng)
            for db_id in by_zone["data_vault"]:
                if rng.random() < 0.65:
                    _add_undirected_edge(app_id, db_id, nodes, adj, rng)
        # Intra-tier peer links for lateral realism
        for z_list in by_zone.values():
            for i in range(len(z_list)):
                if i + 1 < len(z_list) and rng.random() < 0.55:
                    _add_undirected_edge(z_list[i], z_list[i + 1], nodes, adj, rng)

    elif family == "barabasi_albert":
        m = 2 if n < 24 else 3
        m0 = m + 1
        for i in range(m0):
            for j in range(i + 1, m0):
                _add_undirected_edge(node_ids[i], node_ids[j], nodes, adj, rng)
        degree_bag: list[str] = []
        for u in node_ids[:m0]:
            degree_bag.extend([u] * len(adj[u]))
        for new_idx in range(m0, n):
            u = node_ids[new_idx]
            chosen: set[str] = set()
            tries = 0
            while len(chosen) < m and tries < m * 12 and degree_bag:
                tries += 1
                cand = rng.choice(degree_bag)
                if cand != u:
                    chosen.add(cand)
            if not chosen:
                chosen.add(node_ids[0])
            for v in sorted(chosen):
                _add_undirected_edge(u, v, nodes, adj, rng)
                degree_bag.extend([u, v])

    elif family == "small_world":
        k_half = 2  # degree 4 ring lattice before rewiring
        rewire_p = rng.uniform(0.18, 0.35)
        for i in range(n):
            for offset in range(1, k_half + 1):
                j = (i + offset) % n
                if rng.random() < rewire_p:
                    alt_idx = rng.randrange(n)
                    if alt_idx != i and node_ids[alt_idx] not in adj[node_ids[i]]:
                        _add_undirected_edge(node_ids[i], node_ids[alt_idx], nodes, adj, rng)
                        continue
                _add_undirected_edge(node_ids[i], node_ids[j], nodes, adj, rng)

    else:  # erdos_renyi
        edge_p = min(0.45, max(0.14, 3.2 / max(2, n)))
        for i in range(n):
            for j in range(i + 1, n):
                if rng.random() < edge_p:
                    _add_undirected_edge(node_ids[i], node_ids[j], nodes, adj, rng)

    _ensure_connected(node_ids, nodes, adj, rng)

    edges: list[dict[str, Any]] = []
    for u in node_ids:
        for v in sorted(adj[u].keys()):
            if u < v:
                edges.append({"source": u, "target": v, "reachability": adj[u][v]})

    shortest = _all_pairs_shortest_hops(node_ids, adj)
    ranked_crit = sorted(node_ids, key=lambda nid: (-float(nodes[nid]["criticality"]), nid))
    crown_jewels = ranked_crit[: max(1, min(3, n // 6 or 1))]

    return SimTopology(
        topo_id=f"topo-{topo_idx:03d}-{family[:4]}",
        family=family,
        num_nodes=n,
        nodes=nodes,
        adj=adj,
        edges=edges,
        shortest_hops=shortest,
        crown_jewels=crown_jewels,
    )


def generate_topology_suite(
    num_topologies: int,
    families: list[str],
    min_nodes: int,
    max_nodes: int,
    rng: random.Random,
) -> list[SimTopology]:
    """Generate a balanced deterministic bank of topologies spanning [min_nodes, max_nodes]."""
    out: list[SimTopology] = []
    for i in range(num_topologies):
        fam = families[i % len(families)]
        # Guarantee full range coverage from small (8-12) through large (45-60)
        if i == 0:
            nn = max(8, min_nodes)
        elif i == 1:
            nn = min(60, max_nodes)
        else:
            nn = rng.randint(min_nodes, max_nodes)
        out.append(generate_topology(i + 1, fam, nn, rng))
    return out
