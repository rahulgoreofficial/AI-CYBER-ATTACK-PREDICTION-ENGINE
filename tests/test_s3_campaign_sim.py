"""
Stage S3 verification tests for offline campaign simulator (`research/campaign_sim/`):
- Exact seed determinism across all artifacts
- Connected graph validation across 4 topology families (8-60 nodes)
- Valid graph hop paths and monotonic timestamps
- Zero ground-truth / policy leakage in Schema V2 events + Pydantic IngestEvent validation
- Benign decoy bursts trigger zero false alerts in SimBridge detector
- Uniform-random control yields chance-level Bayes ceiling within binomial tolerance
- Strict separation across chronological, unseen_topologies, and unseen_policies splits
"""

from __future__ import annotations

from collections import deque
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.sim_bridge import IngestEvent, SimBridge  # noqa: E402
from research.campaign_sim.ceilings import compute_ceilings_summary  # noqa: E402
from research.campaign_sim.config import CampaignSimConfig  # noqa: E402
from research.campaign_sim.dynamics import simulate_campaign  # noqa: E402
from research.campaign_sim.generate import generate_dataset  # noqa: E402
from research.campaign_sim.topologies import generate_topology_suite  # noqa: E402


def _bfs_connected(topo_dict: dict[str, Any]) -> bool:
    nodes = [n["id"] for n in topo_dict["nodes"]]
    adj: dict[str, set[str]] = {nid: set() for nid in nodes}
    for e in topo_dict["edges"]:
        adj[e["source"]].add(e["target"])
        adj[e["target"]].add(e["source"])
    seen: set[str] = {nodes[0]}
    q = deque([nodes[0]])
    while q:
        u = q.popleft()
        for v in adj[u]:
            if v not in seen:
                seen.add(v)
                q.append(v)
    return len(seen) == len(nodes)


def test_s3_determinism_identical_seed_and_outputs(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    out_diff = tmp_path / "run_diff"

    meta_a = generate_dataset(seed=777, num_campaigns=60, output_dir=str(out_a))
    meta_b = generate_dataset(seed=777, num_campaigns=60, output_dir=str(out_b))
    meta_diff = generate_dataset(seed=888, num_campaigns=60, output_dir=str(out_diff))

    assert meta_a == meta_b
    for fname in ("events.jsonl", "ground_truth.jsonl", "topologies.json", "splits.json", "ceilings.json", "metadata.json"):
        assert (out_a / fname).read_text(encoding="utf-8") == (out_b / fname).read_text(encoding="utf-8")

    assert (out_a / "events.jsonl").read_text(encoding="utf-8") != (out_diff / "events.jsonl").read_text(encoding="utf-8")


def test_s3_topologies_connected_paths_schema_v2_and_zero_leakage(tmp_path: Path) -> None:
    out_dir = tmp_path / "ds_check"
    generate_dataset(seed=20260410, num_campaigns=120, output_dir=str(out_dir))

    topos_doc = json.loads((out_dir / "topologies.json").read_text(encoding="utf-8"))
    topos = {t["topo_id"]: t for t in topos_doc["topologies"]}
    families = {t["family"] for t in topos.values()}
    assert {"tiered_enterprise", "barabasi_albert", "small_world", "erdos_renyi"}.issubset(families)

    node_counts = [t["num_nodes"] for t in topos.values()]
    assert min(node_counts) >= 8
    assert max(node_counts) <= 60
    assert min(node_counts) <= 12 and max(node_counts) >= 45

    adj_by_topo: dict[str, dict[str, set[str]]] = {}
    for tid, t in topos.items():
        assert _bfs_connected(t), f"Topology {tid} ({t['family']}) is disconnected"
        adj: dict[str, set[str]] = {n["id"]: set() for n in t["nodes"]}
        for n in t["nodes"]:
            assert 0.0 < n["vulnerability"] <= 1.0
            assert 0.0 < n["criticality"] <= 1.0
            assert 0.0 < n["exposure"] <= 1.0
        for e in t["edges"]:
            assert 0.0 < e["reachability"] <= 1.0
            adj[e["source"]].add(e["target"])
            adj[e["target"]].add(e["source"])
        adj_by_topo[tid] = adj

    forbidden_keys = {
        "campaign_hint",
        "policy_family",
        "hop_sequence",
        "hop_start_times",
        "true_next_id",
        "bayes_top1_id",
        "bayes_top3_ids",
        "next_target",
        "ground_truth",
        "benign_decoy",
    }
    policy_tokens = ("vuln_greedy", "proximity_first", "crit_seeking", "mixture", "uniform_random")

    seen_origins: set[str] = set()
    with (out_dir / "events.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            ev = json.loads(line)
            assert not (set(ev.keys()) & forbidden_keys), f"Leakage key found in event: {ev.keys()}"
            sess = str(ev.get("session_id", "")).lower()
            for pol in policy_tokens:
                assert pol not in sess
            # Validate strictly against live Telemetry Schema V2 Pydantic model
            parsed = IngestEvent.model_validate(ev)
            seen_origins.add(parsed.origin)

    assert seen_origins == {"external", "internal"}

    # Validate connected hop paths & split separation
    splits = json.loads((out_dir / "splits.json").read_text(encoding="utf-8"))
    gt_by_id: dict[str, dict[str, Any]] = {}
    with (out_dir / "ground_truth.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            gt = json.loads(line)
            gt_by_id[gt["campaign_id"]] = gt
            adj = adj_by_topo[gt["topo_id"]]
            hops = gt["hop_sequence"]
            starts = gt["hop_start_times"]
            assert 3 <= len(hops) <= 6
            assert len(hops) == len(starts)
            assert starts[0] == 0.0
            for i in range(len(hops) - 1):
                assert hops[i + 1] in adj[hops[i]], f"Invalid hop {hops[i]} -> {hops[i + 1]} in {gt['campaign_id']}"
                assert starts[i + 1] > starts[i]

    # Split integrity checks
    for scheme, parts in splits.items():
        tr, va, te = set(parts["train"]), set(parts["val"]), set(parts["test"])
        assert tr.isdisjoint(va) and tr.isdisjoint(te) and va.isdisjoint(te), f"Overlap in {scheme}"
        assert len(tr) + len(va) + len(te) == 120

    ut_train_topos = {gt_by_id[cid]["topo_id"] for cid in splits["unseen_topologies"]["train"]}
    ut_test_topos = {gt_by_id[cid]["topo_id"] for cid in splits["unseen_topologies"]["test"]}
    assert ut_train_topos.isdisjoint(ut_test_topos)

    up_train_pols = {gt_by_id[cid]["policy_family"] for cid in splits["unseen_policies"]["train"]}
    up_test_pols = {gt_by_id[cid]["policy_family"] for cid in splits["unseen_policies"]["test"]}
    assert "mixture" not in up_train_pols
    assert up_test_pols == {"mixture"}


def test_s3_benign_decoys_trigger_zero_false_alerts(tmp_path: Path) -> None:
    out_dir = tmp_path / "ds_decoy"
    generate_dataset(seed=99, num_campaigns=50, output_dir=str(out_dir))

    bridge = SimBridge(db_path=tmp_path / "decoy_check.db", rng_seed=1)
    try:
        topos_doc = json.loads((out_dir / "topologies.json").read_text(encoding="utf-8"))
        for t in topos_doc["topologies"]:
            for n in t["nodes"][:8]:
                bridge._devices[n["id"]] = {
                    "id": n["id"],
                    "name": n["id"],
                    "role": n["role"],
                    "criticality": n["criticality"],
                    "vulnerability": n["vulnerability"],
                    "open_ports": n["open_ports"],
                    "os": "Simulated",
                    "virtual": False,
                    "url": None,
                    "ip": n["ip"],
                    "status": "normal",
                    "online": True,
                    "last_seen": 9_999_999_999.0,
                    "blocked_attempts": 0,
                }

        # Replay benign decoy & background flows (10.0.250.* and 10.0.251.*) from campaigns into live detector
        from backend.app.services.sim_bridge import IngestIn

        decoy_events = []
        with (out_dir / "events.jsonl").open("r", encoding="utf-8") as fh:
            for line in fh:
                ev = json.loads(line)
                if ev["src_ip"].startswith(("10.0.250.", "10.0.251.")) and ev["dst_id"] in bridge._devices:
                    decoy_events.append(ev)

        assert len(decoy_events) >= 20
        for i in range(0, len(decoy_events), 10):
            batch = decoy_events[i: i + 10]
            # Use unique campaign source prefix per campaign so unrelated campaigns don't collide in 10s wall-clock test
            scoped = []
            for e in batch:
                e_copy = dict(e)
                e_copy["src_ip"] = f"{e['campaign_id'][-4:]}-{e['src_ip']}"[-15:]
                scoped.append(e_copy)
            bridge.ingest(IngestIn(events=scoped))

        st = bridge.get_state()
        assert st["incident"] is None
        assert len(st["alerts"]) == 0
    finally:
        bridge.stop_background_workers()


def test_s3_random_control_matches_chance_ceiling_within_tolerance(tmp_path: Path) -> None:
    cfg = CampaignSimConfig(seed=314159, num_campaigns=400, output_dir=str(tmp_path / "rand_ctrl"))
    rng = random.Random(cfg.seed)
    topos = generate_topology_suite(24, cfg.families, cfg.min_nodes, cfg.max_nodes, rng)
    gt_random: list[dict[str, Any]] = []
    for i in range(cfg.num_campaigns):
        topo = topos[i % len(topos)]
        _, gt = simulate_campaign(i + 1, topo, "uniform_random", 1767225600.0 + i * 10.0, cfg, rng)
        gt_random.append(gt)

    summary = compute_ceilings_summary(gt_random, {"all": {"train": [g["campaign_id"] for g in gt_random], "val": [], "test": []}})
    ov = summary["overall"]
    n_trans = ov["num_transitions"]
    assert n_trans >= 800

    obs_top1 = ov["bayes_optimal_top1"]["mean"]
    chance_top1 = ov["analytical_chance_top1"]
    se = math.sqrt(chance_top1 * (1.0 - chance_top1) / n_trans)
    assert abs(obs_top1 - chance_top1) <= max(0.035, 3.0 * se), (
        f"uniform_random Top-1={obs_top1} diverged from analytical chance={chance_top1} (3*SE={3*se:.4f})"
    )

    obs_top3 = ov["bayes_optimal_top3"]["mean"]
    chance_top3 = ov["analytical_chance_top3"]
    se3 = math.sqrt(chance_top3 * (1.0 - chance_top3) / n_trans)
    assert abs(obs_top3 - chance_top3) <= max(0.04, 3.0 * se3)


def test_s3_materialized_campaigns_v1_dataset_valid() -> None:
    ds_dir = PROJECT_ROOT / "data" / "campaigns_v1"
    meta = json.loads((ds_dir / "metadata.json").read_text(encoding="utf-8"))
    assert meta["provenance"] == "lab_generated"
    assert meta["schema_version"] == "2.0"
    assert meta["num_campaigns"] >= 5000
    assert meta["num_events"] >= 50000
    assert meta["node_count_range"][0] >= 8
    assert meta["node_count_range"][1] <= 60
    assert set(meta["topology_families"]) == {"tiered_enterprise", "barabasi_albert", "small_world", "erdos_renyi"}

    ceilings = json.loads((ds_dir / "ceilings.json").read_text(encoding="utf-8"))
    ur = ceilings["by_policy"]["uniform_random"]
    ur_obs = ur["bayes_optimal_top1"]["mean"]
    ur_chance = ur["analytical_chance_top1"]
    ur_se = math.sqrt(ur_chance * (1.0 - ur_chance) / max(1, ur["num_transitions"]))
    assert abs(ur_obs - ur_chance) <= max(0.03, 3.0 * ur_se)
    pred_obs = ceilings["predictable_policies_combined"]["bayes_optimal_top1"]["mean"]
    assert pred_obs > ur_chance + 0.15

    # Verify first 500 lines of events.jsonl parse cleanly under Telemetry Schema V2 without ground-truth keys
    with (ds_dir / "events.jsonl").open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if idx >= 500:
                break
            ev = json.loads(line)
            assert "campaign_hint" not in ev and "policy_family" not in ev
            IngestEvent.model_validate(ev)

