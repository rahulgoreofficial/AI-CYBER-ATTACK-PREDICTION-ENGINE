"""
Decision-time step extractor over `data/campaigns_v1/` with strict causality and split integrity.

Every `DecisionStep` includes ONLY telemetry events with `ts_offset_s <= decision_ts < true_next_hop_ts`.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import numpy as np

from research.forecast.features import (
    CANONICAL_FEATURES,
    TopologyCache,
    build_topology_cache,
    extract_candidate_features,
)

# Max sequence length fed into the GRU stream encoder
MAX_SEQ_EVENTS = 20
SEQ_FEAT_DIM = 8


@dataclass
class DecisionStep:
    step_id: str
    campaign_id: str
    topo_id: str
    topo_family: str
    num_nodes: int
    policy_family: str
    tempo: str
    stealth: float
    step_idx: int
    current_id: str
    visited_ids: tuple[str, ...]
    candidates: list[str]
    y_idx: int
    true_next_id: str
    horizon_indices: set[int]  # indices into `candidates` that appear in future hops
    decision_ts: float
    lead_time_s: float
    X: np.ndarray  # shape [C, 22]
    event_seq: np.ndarray  # shape [L_max, 8] causal stream summary
    event_seq_len: int
    cand_hit_in_seq: np.ndarray  # shape [C, L_max] binary mask where event targeted candidate c
    topo_nodes: dict[str, dict[str, Any]]
    topo_cache: TopologyCache


def _encode_event_stream(
    topo_cache: TopologyCache,
    current_id: str,
    candidates: list[str],
    causal_events: list[dict[str, Any]],
    decision_ts: float,
) -> tuple[np.ndarray, int, np.ndarray]:
    """Encode last MAX_SEQ_EVENTS causal events up to decision_ts into fixed tensors."""
    seq = np.zeros((MAX_SEQ_EVENTS, SEQ_FEAT_DIM), dtype=np.float32)
    cand_map = {cid: idx for idx, cid in enumerate(candidates)}
    cand_hit = np.zeros((len(candidates), MAX_SEQ_EVENTS), dtype=np.float32)

    if not causal_events:
        return seq, 0, cand_hit

    cur_ip = str(topo_cache.nodes[current_id].get("ip") or "")
    tail = causal_events[-MAX_SEQ_EVENTS:]
    seq_len = len(tail)
    for t_i, ev in enumerate(tail):
        t_ev = float(ev.get("ts_offset_s", ev.get("ts", 0.0)))
        dt_rel = min(10.0, max(0.0, decision_ts - t_ev)) / 10.0
        is_from_cur = 1.0 if (cur_ip and str(ev.get("src_ip") or "") == cur_ip) else 0.0
        is_internal = 1.0 if str(ev.get("origin") or "external").lower() == "internal" else 0.0
        flows_log = min(1.0, np.log1p(max(1, int(ev.get("flows", 1) or 1))) / 6.2)
        bytes_log = min(1.0, np.log1p(max(0, int(ev.get("bytes", 0) or 0))) / 12.0)
        flags = ev.get("tcp_flags") or {}
        rst_flag = 1.0 if int(flags.get("rst", 0) or 0) > 0 else 0.0
        syn_flag = 1.0 if int(flags.get("syn", 0) or 0) > 0 else 0.0
        port_norm = min(1.0, float(ev.get("dst_port", 80) or 80) / 65535.0)

        seq[t_i] = (
            dt_rel,
            is_from_cur,
            is_internal,
            flows_log,
            bytes_log,
            rst_flag,
            syn_flag,
            port_norm,
        )
        dst = str(ev.get("dst_id") or "")
        if dst in cand_map:
            cand_hit[cand_map[dst], t_i] = 1.0

    return seq, seq_len, cand_hit


def load_raw_campaign_bundle(dataset_dir: Path | str, *, max_campaigns: int | None = None) -> dict[str, Any]:
    """Read raw campaign files once from disk so ablation & robustness sweeps avoid re-parsing JSONL."""
    ds_path = Path(dataset_dir)
    topos_doc = json.loads((ds_path / "topologies.json").read_text(encoding="utf-8"))
    splits = json.loads((ds_path / "splits.json").read_text(encoding="utf-8"))
    ceilings = json.loads((ds_path / "ceilings.json").read_text(encoding="utf-8"))
    metadata = json.loads((ds_path / "metadata.json").read_text(encoding="utf-8"))

    topo_caches: dict[str, TopologyCache] = {}
    topo_families: dict[str, str] = {}
    for t in topos_doc["topologies"]:
        nodes_map = {n["id"]: n for n in t["nodes"]}
        topo_caches[t["topo_id"]] = build_topology_cache(t["topo_id"], nodes_map, t["edges"])
        topo_families[t["topo_id"]] = str(t["family"])

    gt_list: list[dict[str, Any]] = []
    with (ds_path / "ground_truth.jsonl").open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if max_campaigns is not None and idx >= max_campaigns:
                break
            gt_list.append(json.loads(line))

    selected_cids = {gt["campaign_id"] for gt in gt_list}
    events_by_camp: dict[str, list[dict[str, Any]]] = defaultdict(list)
    with (ds_path / "events.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            ev = json.loads(line)
            cid = ev["campaign_id"]
            if cid in selected_cids:
                events_by_camp[cid].append(ev)

    return {
        "topo_caches": topo_caches,
        "topo_families": topo_families,
        "gt_list": gt_list,
        "events_by_camp": dict(events_by_camp),
        "splits": splits,
        "ceilings": ceilings,
        "metadata": metadata,
    }


def build_dataset_from_raw(
    raw_bundle: dict[str, Any],
    *,
    feature_mode: str = "both",
    include_internal_lateral: bool = True,
    drop_event_prob: float = 0.0,
    noise_events_ratio: float = 0.0,
    perturbation_seed: int = 20260410,
) -> dict[str, Any]:
    """Construct DecisionSteps cleanly from an already-loaded raw campaign bundle."""
    topo_caches: dict[str, TopologyCache] = raw_bundle["topo_caches"]
    topo_families: dict[str, str] = raw_bundle["topo_families"]
    gt_list: list[dict[str, Any]] = raw_bundle["gt_list"]
    events_by_camp: dict[str, list[dict[str, Any]]] = raw_bundle["events_by_camp"]
    splits = raw_bundle["splits"]
    ceilings = raw_bundle["ceilings"]
    metadata = raw_bundle["metadata"]

    rng = np.random.default_rng(perturbation_seed)
    steps: list[DecisionStep] = []
    steps_by_campaign: dict[str, list[DecisionStep]] = defaultdict(list)

    for gt in gt_list:
        cid = gt["campaign_id"]
        tid = gt["topo_id"]
        tc = topo_caches[tid]
        hops: list[str] = gt["hop_sequence"]
        hop_times: list[float] = [float(x) for x in gt["hop_start_times"]]
        camp_events = list(events_by_camp.get(cid, []))

        # Optional controlled telemetry dropout / spurious noise injection for robustness evaluation
        if drop_event_prob > 0.0 and camp_events:
            keep_mask = rng.random(len(camp_events)) >= drop_event_prob
            camp_events = [ev for ev, k in zip(camp_events, keep_mask) if k]
        if noise_events_ratio > 0.0 and camp_events:
            n_noise = int(round(len(camp_events) * noise_events_ratio))
            all_nids = tc.node_ids
            max_t = max(1.0, hop_times[-1])
            for _ in range(n_noise):
                src_nid = all_nids[int(rng.integers(0, len(all_nids)))]
                dst_nid = all_nids[int(rng.integers(0, len(all_nids)))]
                camp_events.append({
                    "campaign_id": cid,
                    "topo_id": tid,
                    "ts_offset_s": float(rng.uniform(0.0, max_t)),
                    "src_ip": str(tc.nodes[src_nid].get("ip", "10.0.252.1")),
                    "dst_id": dst_nid,
                    "dst_port": int(rng.choice([80, 443, 22, 8080, 53])),
                    "flows": int(rng.integers(1, 5)),
                    "proto": "TCP",
                    "bytes": 128,
                    "tcp_flags": {"syn": 1, "rst": 0, "ack": 1},
                    "origin": "internal",
                })
        camp_events.sort(key=lambda e: float(e.get("ts_offset_s", 0.0)))

        for h in range(len(hops) - 1):
            cur_id = hops[h]
            true_next = hops[h + 1]
            t_cur = hop_times[h]
            t_next = hop_times[h + 1]
            visited_list = list(hops[: h + 1])
            visited_set = set(visited_list)
            candidates = [nid for nid in tc.node_ids if nid not in visited_set]
            if true_next not in candidates:
                # Fallback if cycle occurred (not expected in Stage S3 valid paths)
                continue
            y_idx = candidates.index(true_next)
            cur_ip = str(tc.nodes[cur_id].get("ip") or "")

            # Strict causal decision time t_decision strictly before true compromise at t_next
            window_probes = [
                float(ev["ts_offset_s"])
                for ev in camp_events
                if t_cur < float(ev["ts_offset_s"]) < (t_next - 0.15)
                and cur_ip
                and str(ev.get("src_ip") or "") == cur_ip
            ]
            if len(window_probes) >= 2:
                decision_ts = min(t_next - 0.15, max(window_probes[1], t_cur + 0.25))
            elif len(window_probes) == 1:
                decision_ts = min(t_next - 0.15, max(window_probes[0] + 0.10, t_cur + 0.45 * (t_next - t_cur)))
            else:
                decision_ts = min(t_next - 0.15, t_cur + 0.65 * (t_next - t_cur))
            decision_ts = max(t_cur, decision_ts)
            lead_time_s = max(0.05, t_next - decision_ts)

            causal = [ev for ev in camp_events if float(ev["ts_offset_s"]) <= decision_ts + 1e-9]
            X = extract_candidate_features(
                tc,
                cur_id,
                candidates,
                causal,
                decision_ts,
                feature_mode=feature_mode,
                include_internal_lateral=include_internal_lateral,
            )
            ev_seq, seq_len, cand_hit = _encode_event_stream(tc, cur_id, candidates, causal, decision_ts)
            future_hops = set(hops[h + 1 : min(len(hops), h + 3)])
            horizon_indices = {candidates.index(nid) for nid in future_hops if nid in candidates}
            horizon_indices.add(y_idx)

            step_obj = DecisionStep(
                step_id=f"{cid}-h{h}",
                campaign_id=cid,
                topo_id=tid,
                topo_family=topo_families[tid],
                num_nodes=tc.num_nodes,
                policy_family=gt["policy_family"],
                tempo=gt["tempo"],
                stealth=float(gt["stealth"]),
                step_idx=h,
                current_id=cur_id,
                visited_ids=tuple(visited_list),
                candidates=candidates,
                y_idx=y_idx,
                true_next_id=true_next,
                horizon_indices=horizon_indices,
                decision_ts=round(decision_ts, 4),
                lead_time_s=round(lead_time_s, 4),
                X=X,
                event_seq=ev_seq,
                event_seq_len=seq_len,
                cand_hit_in_seq=cand_hit,
                topo_nodes=tc.nodes,
                topo_cache=tc,
            )
            steps.append(step_obj)
            steps_by_campaign[cid].append(step_obj)

    return {
        "steps": steps,
        "steps_by_campaign": dict(steps_by_campaign),
        "topo_caches": topo_caches,
        "splits": splits,
        "ceilings": ceilings,
        "metadata": metadata,
        "feature_names": list(CANONICAL_FEATURES),
    }


def load_campaign_dataset(
    dataset_dir: Path | str,
    *,
    max_campaigns: int | None = None,
    feature_mode: str = "both",
    include_internal_lateral: bool = True,
    drop_event_prob: float = 0.0,
    noise_events_ratio: float = 0.0,
    perturbation_seed: int = 20260410,
) -> dict[str, Any]:
    """Load materialized campaigns directory and construct strictly causal DecisionSteps."""
    raw = load_raw_campaign_bundle(dataset_dir, max_campaigns=max_campaigns)
    return build_dataset_from_raw(
        raw,
        feature_mode=feature_mode,
        include_internal_lateral=include_internal_lateral,
        drop_event_prob=drop_event_prob,
        noise_events_ratio=noise_events_ratio,
        perturbation_seed=perturbation_seed,
    )


def split_steps(
    dataset: dict[str, Any],
    split_scheme: str = "chronological",
) -> tuple[list[DecisionStep], list[DecisionStep], list[DecisionStep]]:
    """Return disjoint (train_steps, val_steps, test_steps) according to splits.json."""
    mapping = dataset["splits"][split_scheme]
    by_camp = dataset["steps_by_campaign"]

    def _collect(cids: list[str]) -> list[DecisionStep]:
        out: list[DecisionStep] = []
        for cid in cids:
            out.extend(by_camp.get(cid, []))
        return out

    tr = _collect(mapping["train"])
    va = _collect(mapping["val"])
    te = _collect(mapping["test"])
    if tr and va and te:
        return tr, va, te

    # Fallback ONLY when `--max-campaigns` subsamples fewer than full 5,000 IDs
    loaded_cids = list(by_camp.keys())
    n = len(loaded_cids)
    i1 = max(1, int(round(0.70 * n)))
    i2 = max(i1 + 1, int(round(0.85 * n)))
    return _collect(loaded_cids[:i1]), _collect(loaded_cids[i1:i2]), _collect(loaded_cids[i2:])
