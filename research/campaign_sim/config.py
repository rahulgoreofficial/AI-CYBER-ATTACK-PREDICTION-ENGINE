"""Configuration loader and canonical hashing for the offline campaign simulator."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "campaign_sim.yaml"


def _parse_scalar(val: str) -> Any:
    s = val.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [_parse_scalar(part.strip()) for part in inner.split(",") if part.strip()] if inner else []
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    return s


def _fallback_yaml_load(text: str) -> dict[str, Any]:
    """Minimal indentation-based YAML loader covering campaign_sim.yaml without external PyYAML."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    lines = text.splitlines()
    for idx, raw in enumerate(lines):
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        content = stripped.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if content.startswith("- "):
            val = _parse_scalar(content[2:])
            if isinstance(parent, list):
                parent.append(val)
            continue
        if ":" not in content:
            continue
        key, rest = content.split(":", 1)
        key = key.strip()
        rest_s = rest.strip()
        if rest_s:
            if isinstance(parent, dict):
                parent[key] = _parse_scalar(rest_s)
        else:
            # Peek next non-empty line to distinguish dict vs list
            next_is_list = False
            for nxt in lines[idx + 1:]:
                n_clean = nxt.split("#", 1)[0].strip()
                if not n_clean:
                    continue
                next_is_list = n_clean.startswith("- ")
                break
            container: Any = [] if next_is_list else {}
            if isinstance(parent, dict):
                parent[key] = container
            stack.append((indent, container))
    return root


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return dict(loaded) if isinstance(loaded, dict) else {}
    except ImportError:
        return _fallback_yaml_load(text)


@dataclass
class CampaignSimConfig:
    generator_version: str = "1.0.0"
    seed: int = 20260410
    num_campaigns: int = 5000
    output_dir: str = "data/campaigns_v1"
    num_topologies: int = 48
    min_nodes: int = 8
    max_nodes: int = 60
    families: list[str] = field(
        default_factory=lambda: ["tiered_enterprise", "barabasi_albert", "small_world", "erdos_renyi"]
    )
    policy_weights: dict[str, float] = field(
        default_factory=lambda: {
            "vuln_greedy": 0.25,
            "proximity_first": 0.22,
            "crit_seeking": 0.23,
            "mixture": 0.15,
            "uniform_random": 0.15,
        }
    )
    min_hops: int = 3
    max_hops: int = 6
    tempos: list[str] = field(default_factory=lambda: ["slow", "normal", "aggressive"])
    stealth_range: tuple[float, float] = (0.20, 0.90)
    pre_hop_probe_prob: float = 0.72
    decoy_bursts_per_campaign: tuple[int, int] = (1, 3)
    background_events_per_campaign: tuple[int, int] = (2, 5)
    decoy_max_distinct_ports: int = 4
    decoy_max_flows_10s: int = 20
    train_frac: float = 0.70
    val_frac: float = 0.15
    test_frac: float = 0.15
    unseen_policy_test: str = "mixture"

    def config_hash(self) -> str:
        payload = {k: v for k, v in self.__dict__.items() if k != "output_dir"}
        canonical = json.dumps(payload, sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_campaign_config(
    config_path: Path | str | None = None,
    *,
    seed_override: int | None = None,
    num_campaigns_override: int | None = None,
    output_dir_override: str | None = None,
) -> CampaignSimConfig:
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    raw: dict[str, Any] = _load_yaml_dict(path) if path.exists() else {}

    topo_cfg = raw.get("topologies") or {}
    pol_cfg = raw.get("policies") or {}
    dyn_cfg = raw.get("dynamics") or {}
    guard_cfg = raw.get("detector_guardrails") or {}
    split_cfg = raw.get("splits") or {}

    stealth_raw = dyn_cfg.get("stealth_range") or [0.20, 0.90]
    decoy_raw = dyn_cfg.get("decoy_bursts_per_campaign") or [1, 3]
    bg_raw = dyn_cfg.get("background_events_per_campaign") or [2, 5]

    cfg = CampaignSimConfig(
        generator_version=str(raw.get("generator_version", "1.0.0")),
        seed=int(seed_override if seed_override is not None else raw.get("seed", 20260410)),
        num_campaigns=int(num_campaigns_override if num_campaigns_override is not None else raw.get("num_campaigns", 5000)),
        output_dir=str(output_dir_override if output_dir_override is not None else raw.get("output_dir", "data/campaigns_v1")),
        num_topologies=int(topo_cfg.get("num_topologies", 48)),
        min_nodes=int(topo_cfg.get("min_nodes", 8)),
        max_nodes=int(topo_cfg.get("max_nodes", 60)),
        families=[str(x) for x in (topo_cfg.get("families") or ["tiered_enterprise", "barabasi_albert", "small_world", "erdos_renyi"])],
        policy_weights={str(k): float(v) for k, v in (pol_cfg.get("weights") or {}).items()}
        or {
            "vuln_greedy": 0.25,
            "proximity_first": 0.22,
            "crit_seeking": 0.23,
            "mixture": 0.15,
            "uniform_random": 0.15,
        },
        min_hops=int(dyn_cfg.get("min_hops", 3)),
        max_hops=int(dyn_cfg.get("max_hops", 6)),
        tempos=[str(x) for x in (dyn_cfg.get("tempos") or ["slow", "normal", "aggressive"])],
        stealth_range=(float(stealth_raw[0]), float(stealth_raw[1])),
        pre_hop_probe_prob=float(dyn_cfg.get("pre_hop_probe_prob", 0.72)),
        decoy_bursts_per_campaign=(int(decoy_raw[0]), int(decoy_raw[1])),
        background_events_per_campaign=(int(bg_raw[0]), int(bg_raw[1])),
        decoy_max_distinct_ports=int(guard_cfg.get("decoy_max_distinct_ports", 4)),
        decoy_max_flows_10s=int(guard_cfg.get("decoy_max_flows_10s", 20)),
        train_frac=float(split_cfg.get("train_frac", 0.70)),
        val_frac=float(split_cfg.get("val_frac", 0.15)),
        test_frac=float(split_cfg.get("test_frac", 0.15)),
        unseen_policy_test=str(split_cfg.get("unseen_policy_test", "mixture")),
    )
    return cfg
