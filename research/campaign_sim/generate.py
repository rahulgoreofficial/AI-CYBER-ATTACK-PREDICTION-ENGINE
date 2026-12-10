"""
CLI and entry point for reproducible offline dataset generation (`data/campaigns_v1/`).

Usage:
    python -m research.campaign_sim.generate --seed 20260410 --config config/campaign_sim.yaml --out data/campaigns_v1
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Any

from research.campaign_sim.ceilings import compute_ceilings_summary
from research.campaign_sim.config import PROJECT_ROOT, load_campaign_config
from research.campaign_sim.dynamics import simulate_campaign
from research.campaign_sim.topologies import generate_topology_suite


def _build_splits(
    ground_truth_records: list[dict[str, Any]],
    topo_ids: list[str],
    train_frac: float,
    val_frac: float,
    unseen_policy_test: str,
) -> dict[str, dict[str, list[str]]]:
    n = len(ground_truth_records)
    # 1. Chronological split (already ordered monotonically by start_wall_ts)
    tr_end = int(round(n * train_frac))
    va_end = int(round(n * (train_frac + val_frac)))
    chrono = {
        "train": [gt["campaign_id"] for gt in ground_truth_records[:tr_end]],
        "val": [gt["campaign_id"] for gt in ground_truth_records[tr_end:va_end]],
        "test": [gt["campaign_id"] for gt in ground_truth_records[va_end:]],
    }

    # 2. Unseen topologies split (partition topology IDs cleanly across train / val / test)
    n_t = len(topo_ids)
    t_tr_end = max(1, int(round(n_t * train_frac)))
    t_va_end = max(t_tr_end + 1, int(round(n_t * (train_frac + val_frac)))) if n_t >= 3 else t_tr_end
    train_topos = set(topo_ids[:t_tr_end])
    val_topos = set(topo_ids[t_tr_end:t_va_end])
    unseen_topo = {"train": [], "val": [], "test": []}
    for gt in ground_truth_records:
        tid = gt["topo_id"]
        if tid in train_topos:
            unseen_topo["train"].append(gt["campaign_id"])
        elif tid in val_topos:
            unseen_topo["val"].append(gt["campaign_id"])
        else:
            unseen_topo["test"].append(gt["campaign_id"])

    # 3. Unseen policy family split (hold out unseen_policy_test completely to test)
    non_held = [gt for gt in ground_truth_records if gt["policy_family"] != unseen_policy_test]
    held = [gt for gt in ground_truth_records if gt["policy_family"] == unseen_policy_test]
    nh_tr_end = int(round(len(non_held) * (train_frac / max(1e-6, train_frac + val_frac))))
    unseen_pol = {
        "train": [gt["campaign_id"] for gt in non_held[:nh_tr_end]],
        "val": [gt["campaign_id"] for gt in non_held[nh_tr_end:]],
        "test": [gt["campaign_id"] for gt in held],
    }

    return {
        "chronological": chrono,
        "unseen_topologies": unseen_topo,
        "unseen_policies": unseen_pol,
    }


def generate_dataset(
    *,
    seed: int | None = None,
    config_path: Path | str | None = None,
    output_dir: Path | str | None = None,
    num_campaigns: int | None = None,
) -> dict[str, Any]:
    """Generate deterministic topologies, Schema V2 events, ground truth, splits, and ceilings."""
    cfg = load_campaign_config(
        config_path=config_path,
        seed_override=seed,
        num_campaigns_override=num_campaigns,
        output_dir_override=str(output_dir) if output_dir else None,
    )

    out_path = Path(cfg.output_dir)
    if not out_path.is_absolute():
        out_path = PROJECT_ROOT / out_path
    out_path.mkdir(parents=True, exist_ok=True)

    rng = random.Random(cfg.seed)
    topos = generate_topology_suite(
        num_topologies=cfg.num_topologies,
        families=cfg.families,
        min_nodes=cfg.min_nodes,
        max_nodes=cfg.max_nodes,
        rng=rng,
    )
    topo_map = {t.topo_id: t for t in topos}

    policy_names = list(cfg.policy_weights.keys())
    policy_w = [cfg.policy_weights[p] for p in policy_names]

    base_epoch = 1767225600.0  # Fixed reference epoch (2026-01-01T00:00:00Z) for strict determinism
    total_events = 0
    ground_truth_records: list[dict[str, Any]] = []

    events_file = out_path / "events.jsonl"
    gt_file = out_path / "ground_truth.jsonl"

    with events_file.open("w", encoding="utf-8", newline="\n") as ev_fh, gt_file.open(
        "w", encoding="utf-8", newline="\n"
    ) as gt_fh:
        for i in range(cfg.num_campaigns):
            topo = topos[i % len(topos)] if i < len(topos) else rng.choice(topos)
            pol = rng.choices(policy_names, weights=policy_w, k=1)[0]
            wall_ts = base_epoch + i * 18.0 + rng.uniform(0.0, 6.0)
            events, gt = simulate_campaign(i + 1, topo, pol, wall_ts, cfg, rng)
            for ev in events:
                ev_fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
            total_events += len(events)
            gt_fh.write(json.dumps(gt, separators=(",", ":")) + "\n")
            ground_truth_records.append(gt)

    topologies_payload = {
        "provenance": "lab_generated",
        "seed": cfg.seed,
        "count": len(topos),
        "topologies": [t.to_dict() for t in topos],
    }
    (out_path / "topologies.json").write_text(json.dumps(topologies_payload, indent=2) + "\n", encoding="utf-8")

    splits = _build_splits(
        ground_truth_records,
        topo_ids=[t.topo_id for t in topos],
        train_frac=cfg.train_frac,
        val_frac=cfg.val_frac,
        unseen_policy_test=cfg.unseen_policy_test,
    )
    (out_path / "splits.json").write_text(json.dumps(splits, indent=2) + "\n", encoding="utf-8")

    ceilings = compute_ceilings_summary(ground_truth_records, splits)
    (out_path / "ceilings.json").write_text(json.dumps(ceilings, indent=2) + "\n", encoding="utf-8")

    metadata = {
        "generator_version": cfg.generator_version,
        "schema_version": "2.0",
        "provenance": "lab_generated",
        "seed": cfg.seed,
        "config_hash": cfg.config_hash(),
        "generated_at_utc": datetime(2026, 4, 10, tzinfo=timezone.utc).isoformat(),
        "num_campaigns": cfg.num_campaigns,
        "num_topologies": len(topo_map),
        "num_events": total_events,
        "node_count_range": [min(t.num_nodes for t in topos), max(t.num_nodes for t in topos)],
        "topology_families": sorted({t.family for t in topos}),
        "policy_families": sorted(policy_names),
        "splits_counts": {
            scheme: {part: len(ids) for part, ids in parts.items()}
            for scheme, parts in splits.items()
        },
        "ceilings_summary": {
            "overall_bayes_top1": ceilings["overall"]["bayes_optimal_top1"]["mean"],
            "overall_bayes_top3": ceilings["overall"]["bayes_optimal_top3"]["mean"],
            "predictable_bayes_top1": ceilings["predictable_policies_combined"]["bayes_optimal_top1"]["mean"],
            "uniform_random_top1": ceilings["by_policy"].get("uniform_random", {}).get("bayes_optimal_top1", {}).get("mean"),
            "uniform_random_chance_top1": ceilings["by_policy"].get("uniform_random", {}).get("analytical_chance_top1"),
        },
    }
    (out_path / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberShield AI — Offline Campaign Simulator (Stage S3)")
    parser.add_argument("--seed", type=int, default=None, help="Random seed override")
    parser.add_argument("--config", type=str, default=None, help="Path to campaign_sim.yaml")
    parser.add_argument("--out", type=str, default=None, help="Output directory (default data/campaigns_v1)")
    parser.add_argument("--num-campaigns", type=int, default=None, help="Number of campaigns (default 5000)")
    args = parser.parse_args()

    meta = generate_dataset(
        seed=args.seed,
        config_path=args.config,
        output_dir=args.out,
        num_campaigns=args.num_campaigns,
    )
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
