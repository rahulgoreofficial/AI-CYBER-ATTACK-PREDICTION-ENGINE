"""
Multi-stage campaign trajectory synthesis and Telemetry Schema V2 emission.
Strictly separates ground truth (hop sequence, stages, policy) from observable events.
"""

from __future__ import annotations

import random
from typing import Any

import numpy as np

from research.campaign_sim.config import CampaignSimConfig
from research.campaign_sim.policies import (
    compute_transition_distribution,
    sample_categorical,
    sample_entry_node,
    sample_mixture_weights,
)
from research.campaign_sim.topologies import SimTopology

TEMPO_DWELL_BOUNDS: dict[str, tuple[float, float]] = {
    "aggressive": (3.0, 9.0),
    "normal": (10.0, 26.0),
    "slow": (25.0, 62.0),
}

BENIGN_PORTS: tuple[int, ...] = (80, 443, 53, 123, 8080)


def _select_ports_subset(pool: list[int], count: int, rng: random.Random) -> list[int]:
    avail = list(dict.fromkeys(pool or [22, 80, 443]))
    if count <= len(avail):
        return sorted(rng.sample(avail, count))
    extras = [p for p in (21, 22, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8000, 8080, 8443) if p not in avail]
    rng.shuffle(extras)
    return sorted((avail + extras)[:count])


def simulate_campaign(
    campaign_idx: int,
    topo: SimTopology,
    policy_name: str,
    base_wall_ts: float,
    cfg: CampaignSimConfig,
    rng: random.Random,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Simulate one complete multi-stage campaign and benign background noise.
    Returns (observable_events, ground_truth_record).
    """
    campaign_id = f"camp-{campaign_idx:05d}"
    session_id = f"sess-{campaign_idx:05d}"
    tempo = rng.choice(cfg.tempos)
    stealth = round(rng.uniform(cfg.stealth_range[0], cfg.stealth_range[1]), 4)
    num_hops = rng.randint(cfg.min_hops, cfg.max_hops)
    mix_weights = sample_mixture_weights(rng) if policy_name == "mixture" else None

    entry_id = sample_entry_node(topo, policy_name, rng)
    visited: set[str] = {entry_id}
    hops: list[str] = [entry_id]
    hop_start_times: list[float] = [0.0]
    hop_stages: list[dict[str, str]] = [
        {"hop_index": "0", "tactic_id": "TA0043->TA0007->TA0001", "stage": "initial_foothold"}
    ]
    transitions_eval: list[dict[str, Any]] = []

    dwell_lo, dwell_hi = TEMPO_DWELL_BOUNDS.get(tempo, (10.0, 26.0))
    t_cur = 0.0

    # Generate hop trajectory along valid connected graph edges
    pre_probes_by_hop: list[list[str]] = []
    for h in range(num_hops - 1):
        u = hops[-1]
        cands, probs = compute_transition_distribution(topo, u, visited, policy_name, mix_weights)
        if not cands:
            break
        v_next = sample_categorical(cands, probs, rng)

        # Rank candidates by true conditional probabilities (tie-break deterministically by ID for reproducibility)
        order = sorted(range(len(cands)), key=lambda idx: (-round(float(probs[idx]), 12), cands[idx]))
        top1_id = cands[order[0]]
        top3_ids = [cands[idx] for idx in order[: min(3, len(order))]]
        k_cands = len(cands)

        transitions_eval.append({
            "step": h,
            "src_id": u,
            "true_next_id": v_next,
            "num_candidates": k_cands,
            "bayes_top1_id": top1_id,
            "bayes_top3_ids": top3_ids,
            "bayes_prob_next": round(float(probs[cands.index(v_next)]), 6),
            "bayes_top1_hit": int(v_next == top1_id),
            "bayes_top3_hit": int(v_next in top3_ids),
            "chance_top1": round(1.0 / k_cands, 6),
            "chance_top3": round(min(3, k_cands) / k_cands, 6),
        })

        # Sample optional pre-hop probes from conditional candidate distribution (no ground-truth oracle use)
        probe_targets: list[str] = []
        probe_p = cfg.pre_hop_probe_prob if policy_name != "uniform_random" else 0.35
        if rng.random() < probe_p:
            probe_k = 1 if (k_cands == 1 or rng.random() < 0.55) else 2
            remaining_cands = list(cands)
            remaining_probs = probs.copy()
            for _ in range(probe_k):
                if not remaining_cands:
                    break
                p_sum = float(np.sum(remaining_probs))
                norm_p = remaining_probs / p_sum if p_sum > 0 else np.full(len(remaining_cands), 1.0 / len(remaining_cands))
                chosen_probe = sample_categorical(remaining_cands, norm_p, rng)
                probe_targets.append(chosen_probe)
                rm_idx = remaining_cands.index(chosen_probe)
                remaining_cands.pop(rm_idx)
                remaining_probs = np.delete(remaining_probs, rm_idx)
        pre_probes_by_hop.append(probe_targets)

        dwell = rng.uniform(dwell_lo, dwell_hi) * (0.85 + 0.35 * stealth)
        t_cur = round(t_cur + dwell, 3)
        hops.append(v_next)
        visited.add(v_next)
        hop_start_times.append(t_cur)
        hop_stages.append({
            "hop_index": str(h + 1),
            "tactic_id": "TA0007->TA0001" if h < num_hops - 2 else "TA0003->TA0010",
            "stage": "lateral_movement" if h < num_hops - 2 else "persistence_and_exfiltration",
        })

    # Construct strictly non-leaking Telemetry Schema V2 events
    ext_ip = f"198.51.100.{rng.randint(10, 240)}"
    events_raw: list[dict[str, Any]] = []

    def _push_event(
        ts_off: float,
        src_ip: str,
        dst_id: str,
        dst_port: int,
        flows: int,
        proto: str,
        bytes_val: int,
        dur_ms: float,
        syn: int,
        rst: int,
        ack: int,
        origin: str,
    ) -> None:
        events_raw.append({
            "campaign_id": campaign_id,
            "topo_id": topo.topo_id,
            "ts_offset_s": round(ts_off, 3),
            "abs_ts": round(base_wall_ts + ts_off, 3),
            "src_ip": src_ip,
            "dst_id": dst_id,
            "dst_port": int(dst_port),
            "flows": int(flows),
            "proto": proto,
            "bytes": int(bytes_val),
            "duration_ms": round(float(dur_ms), 2),
            "tcp_flags": {"syn": int(syn), "rst": int(rst), "ack": int(ack)},
            "session_id": session_id,
            "origin": origin,
        })

    # 1) Initial external reconnaissance + initial access on hops[0] (origin="external")
    entry_ports = _select_ports_subset(topo.nodes[entry_id]["open_ports"], 3 if stealth > 0.65 else 5, rng)
    for j, port in enumerate(entry_ports):
        _push_event(
            ts_off=0.05 + j * (0.35 if tempo == "aggressive" else 0.75),
            src_ip=ext_ip,
            dst_id=entry_id,
            dst_port=port,
            flows=1 if stealth > 0.5 else rng.randint(1, 3),
            proto="TCP",
            bytes_val=64 * (1 if stealth > 0.5 else 2),
            dur_ms=rng.uniform(6.0, 24.0),
            syn=1,
            rst=0 if port in topo.nodes[entry_id]["open_ports"] else 1,
            ack=0,
            origin="external",
        )
    # Initial-access + persistence beacon on foothold
    entry_svc_port = topo.nodes[entry_id]["open_ports"][0]
    _push_event(
        ts_off=1.2 + rng.uniform(0.1, 0.8),
        src_ip=ext_ip,
        dst_id=entry_id,
        dst_port=entry_svc_port,
        flows=rng.randint(3, 8),
        proto="HTTP" if entry_svc_port in (80, 443, 8080, 8443) else "TCP",
        bytes_val=rng.randint(900, 4800),
        dur_ms=rng.uniform(35.0, 180.0),
        syn=2,
        rst=0,
        ack=4,
        origin="external",
    )

    # 2) Pre-hop candidate probes & lateral hops (origin="internal")
    for h in range(len(hops) - 1):
        u = hops[h]
        v = hops[h + 1]
        t_start = hop_start_times[h]
        t_next = hop_start_times[h + 1]
        u_ip = topo.nodes[u]["ip"]

        probes = pre_probes_by_hop[h] if h < len(pre_probes_by_hop) else []
        for p_idx, p_cand in enumerate(probes):
            cand_ports = topo.nodes[p_cand]["open_ports"]
            for q_idx in range(rng.randint(1, 2)):
                t_probe = min(t_next - 0.35, t_start + 0.30 * (t_next - t_start) + p_idx * 0.65 + q_idx * 0.30)
                t_probe = max(t_start + 0.20, t_probe)
                p_port = cand_ports[q_idx % len(cand_ports)]
                _push_event(
                    ts_off=t_probe,
                    src_ip=u_ip,
                    dst_id=p_cand,
                    dst_port=p_port,
                    flows=rng.randint(1, 3),
                    proto="TCP",
                    bytes_val=128,
                    dur_ms=rng.uniform(8.0, 28.0),
                    syn=2,
                    rst=0,
                    ack=1,
                    origin="internal",
                )

        # Arrival & exploitation/persistence at v from pivot u
        v_ports = topo.nodes[v]["open_ports"]
        svc_port = v_ports[0]
        _push_event(
            ts_off=t_next,
            src_ip=u_ip,
            dst_id=v,
            dst_port=svc_port,
            flows=rng.randint(4, 14) if tempo != "slow" else rng.randint(2, 6),
            proto="HTTP" if svc_port in (80, 443, 8080, 8443) else "TCP",
            bytes_val=rng.randint(1400, 9600),
            dur_ms=rng.uniform(45.0, 260.0),
            syn=3,
            rst=0,
            ack=6,
            origin="internal",
        )
        # Late-stage persistence/exfiltration simulation on terminal hop
        if h == len(hops) - 2:
            _push_event(
                ts_off=t_next + rng.uniform(0.8, 2.2),
                src_ip=topo.nodes[v]["ip"],
                dst_id=u,
                dst_port=443 if 443 in topo.nodes[u]["open_ports"] else topo.nodes[u]["open_ports"][0],
                flows=rng.randint(2, 6),
                proto="TCP",
                bytes_val=rng.randint(4096, 32768),
                dur_ms=rng.uniform(120.0, 620.0),
                syn=1,
                rst=0,
                ack=8,
                origin="internal",
            )

    # 3) Benign background traffic + safe decoy bursts (never >= 8 ports and never >= 30 flows in 10 s)
    node_ids = sorted(topo.nodes.keys())
    n_decoy = rng.randint(cfg.decoy_bursts_per_campaign[0], cfg.decoy_bursts_per_campaign[1])
    for d_idx in range(n_decoy):
        decoy_src_ip = f"10.0.250.{10 + d_idx}"
        decoy_dst = rng.choice(node_ids)
        decoy_ports = rng.sample(list(BENIGN_PORTS), rng.randint(1, min(3, cfg.decoy_max_distinct_ports)))
        max_f_per_pkt = max(1, (cfg.decoy_max_flows_10s - 2) // max(1, len(decoy_ports)))
        t_decoy_base = rng.uniform(0.2, max(2.0, t_cur + 1.0))
        for p_idx, d_port in enumerate(decoy_ports):
            _push_event(
                ts_off=t_decoy_base + p_idx * 0.4,
                src_ip=decoy_src_ip,
                dst_id=decoy_dst,
                dst_port=d_port,
                flows=rng.randint(2, min(8, max_f_per_pkt)),
                proto="HTTP" if d_port in (80, 443, 8080) else "UDP",
                bytes_val=rng.randint(600, 4000),
                dur_ms=rng.uniform(15.0, 95.0),
                syn=1,
                rst=0,
                ack=3,
                origin="internal",
            )

    n_bg = rng.randint(cfg.background_events_per_campaign[0], cfg.background_events_per_campaign[1])
    for b_idx in range(n_bg):
        bg_src = f"10.0.251.{20 + b_idx}"
        bg_dst = rng.choice(node_ids)
        bg_port = rng.choice([80, 443, 53])
        _push_event(
            ts_off=rng.uniform(0.0, max(3.0, t_cur + 2.0)),
            src_ip=bg_src,
            dst_id=bg_dst,
            dst_port=bg_port,
            flows=rng.randint(1, 4),
            proto="UDP" if bg_port == 53 else "HTTP",
            bytes_val=rng.randint(180, 1400),
            dur_ms=rng.uniform(4.0, 40.0),
            syn=1,
            rst=0,
            ack=2,
            origin="external" if b_idx % 2 == 0 else "internal",
        )

    events_raw.sort(key=lambda r: (r["ts_offset_s"], r["dst_id"], r["dst_port"]))
    for seq_idx, ev in enumerate(events_raw, start=1):
        ev["seq"] = seq_idx

    ground_truth = {
        "campaign_id": campaign_id,
        "topo_id": topo.topo_id,
        "topo_family": topo.family,
        "start_wall_ts": round(base_wall_ts, 3),
        "policy_family": policy_name,
        "mixture_weights": list(mix_weights) if mix_weights else None,
        "tempo": tempo,
        "stealth": stealth,
        "entry_node": entry_id,
        "hop_sequence": hops,
        "hop_start_times": hop_start_times,
        "hop_stages": hop_stages,
        "pre_hop_probes": pre_probes_by_hop,
        "transitions": transitions_eval,
        "provenance": "lab_generated",
    }
    return events_raw, ground_truth
