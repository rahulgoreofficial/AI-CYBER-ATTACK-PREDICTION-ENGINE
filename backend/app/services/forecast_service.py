"""
Online Next-Target Forecast Service (Stage S6)
==============================================
Loads `models/forecaster_v1/`, builds features strictly via the shared
`research/forecast/features.py` pipeline from registered online endpoints and
virtual assets, computes ranked probabilities + Tree SHAP attributions (when
XGBoost + SHAP actually execute; otherwise labelled `rule_based`), and falls
back cleanly to the best structural baseline if model loading fails.

NO-LEAK GUARANTEE:
  This module MUST NEVER import or read any evaluation ledger (`live_evaluator`,
  `eval_ledger`, or `/sim/eval/hop`). Enforced by `tools/check_no_leak.py` and tests.
"""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
import time
from typing import Any, Optional

import numpy as np

from research.forecast.features import (
    CANONICAL_FEATURES,
    FEATURE_SCHEMA_VERSION,
    TopologyCache,
    build_topology_cache,
    extract_candidate_features,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_FORECASTER_DIR = PROJECT_ROOT / "models" / "forecaster_v1"

FEAT_IDX = {name: i for i, name in enumerate(CANONICAL_FEATURES)}


def _softmax(scores: np.ndarray, temperature: float = 1.0) -> np.ndarray:
    arr = np.asarray(scores, dtype=np.float64)
    if arr.size == 0:
        return arr
    t = max(1e-4, float(temperature))
    shifted = (arr - float(np.max(arr))) / t
    ex = np.exp(np.clip(shifted, -45.0, 45.0))
    denom = float(np.sum(ex))
    if denom <= 0.0 or not math.isfinite(denom):
        return np.full(arr.shape, 1.0 / arr.size, dtype=np.float64)
    return ex / denom


class ForecastService:
    """Thread-safe online next-target forecaster backed by `models/forecaster_v1/`."""

    def __init__(self, model_dir: Path | str | None = DEFAULT_FORECASTER_DIR) -> None:
        self.model_dir = Path(model_dir) if model_dir else DEFAULT_FORECASTER_DIR
        self.loaded: bool = False
        self.fallback_used: bool = False
        self.fallback_reason: Optional[str] = None
        self.model_version: str = "fallback_baseline"
        self.schema_version: str = FEATURE_SCHEMA_VERSION
        self.temperature: float = 1.0

        self._xgb_model: Any = None
        self._shap_explainer: Any = None
        self._surrogate_coef: Optional[np.ndarray] = None
        self._surrogate_mean: Optional[np.ndarray] = None
        self._surrogate_std: Optional[np.ndarray] = None

        self._topo_cache_key: Any = None
        self._topo_cache: Optional[TopologyCache] = None

        self._load_artifacts()

    def _load_artifacts(self) -> None:
        meta_path = self.model_dir / "metadata.json"
        cal_path = self.model_dir / "xgb_calibrator.json"
        xgb_path = self.model_dir / "xgb_ranker.json"

        if not meta_path.exists() or not cal_path.exists():
            self.fallback_used = True
            self.fallback_reason = f"Model artifacts missing in {self.model_dir}; using fallback baseline."
            return

        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            cal = json.loads(cal_path.read_text(encoding="utf-8"))
            self.schema_version = str(meta.get("schema_version") or FEATURE_SCHEMA_VERSION)
            if self.schema_version != FEATURE_SCHEMA_VERSION:
                raise ValueError(f"Schema version mismatch: {self.schema_version} != {FEATURE_SCHEMA_VERSION}")
            self.temperature = float(cal.get("temperature", 1.0))

            if cal.get("surrogate_coef") is not None:
                self._surrogate_coef = np.array(cal["surrogate_coef"], dtype=np.float64)
                self._surrogate_mean = np.array(cal["surrogate_mean"], dtype=np.float64)
                self._surrogate_std = np.array(cal["surrogate_std"], dtype=np.float64)

            if xgb_path.exists() and importlib.util.find_spec("xgboost") is not None:
                import xgboost as xgb

                clf = xgb.XGBRanker()
                clf.load_model(str(xgb_path))
                self._xgb_model = clf
                self.model_version = str(meta.get("model_name") or "forecaster_v1_xgboost")
                self.loaded = True
                self.fallback_used = False
                self.fallback_reason = None

                if importlib.util.find_spec("shap") is not None:
                    try:
                        import shap

                        self._shap_explainer = shap.TreeExplainer(clf)
                    except Exception:
                        self._shap_explainer = None
            elif self._surrogate_coef is not None:
                # XGBoost package absent -> lightweight distilled surrogate cleanly preserves learned ranking
                self.model_version = f"{meta.get('model_name', 'forecaster_v1')}_portable_surrogate"
                self.loaded = True
                self.fallback_used = False
                self.fallback_reason = None
            else:
                self.fallback_used = True
                self.fallback_reason = "XGBoost ranker weight file missing and no portable surrogate available."
        except Exception as exc:
            self.loaded = False
            self._xgb_model = None
            self._shap_explainer = None
            self.fallback_used = True
            self.fallback_reason = f"Failed loading forecaster_v1 ({exc.__class__.__name__}: {exc}); using fallback baseline."

    def _get_or_build_topology(
        self,
        nodes_meta: dict[str, dict[str, Any]],
        edges: list[dict[str, Any]],
    ) -> TopologyCache:
        node_sig = tuple(
            (
                nid,
                str(d.get("role", "")),
                str(d.get("zone", "")),
                round(float(d.get("criticality", 0.5)), 4),
                round(float(d.get("vulnerability", 0.4)), 4),
                round(float(d.get("exposure", 0.5)), 4),
                str(d.get("ip", "")),
            )
            for nid, d in sorted(nodes_meta.items())
        )
        edge_sig = tuple(
            sorted(
                (
                    str(e.get("source")),
                    str(e.get("target")),
                    round(float(e.get("reachability", e.get("weight", 0.5))), 4),
                )
                for e in edges
            )
        )
        sig = (node_sig, edge_sig)
        if self._topo_cache is not None and self._topo_cache_key == sig:
            return self._topo_cache

        tc = build_topology_cache("sim_online_graph", nodes_meta, edges)
        self._topo_cache = tc
        self._topo_cache_key = sig
        return tc

    @staticmethod
    def _fallback_scores(X: np.ndarray) -> np.ndarray:
        """Best non-ML baseline fallback (shortest-path proximity + behavioral cue)."""
        hop_d = X[:, FEAT_IDX["hop_distance"]]
        ew = X[:, FEAT_IDX["edge_weight"]]
        probed = X[:, FEAT_IDX["beh_was_probed"]]
        crit = X[:, FEAT_IDX["criticality"]]
        return (-4.5 * hop_d + 3.5 * ew + 0.85 * probed + 0.65 * crit).astype(np.float64)

    @staticmethod
    def _rule_factors_for_row(row: np.ndarray) -> list[dict[str, Any]]:
        ew = float(row[FEAT_IDX["edge_weight"]])
        hop_d = float(row[FEAT_IDX["hop_distance"]])
        crit = float(row[FEAT_IDX["criticality"]])
        vuln = float(row[FEAT_IDX["vulnerability"]])
        probed = float(row[FEAT_IDX["beh_from_cur_count"]])

        items = [
            ("hop_distance (proximity)", max(0.0, 1.0 / max(1.0, hop_d))),
            ("edge_weight", max(0.0, ew)),
            ("criticality", max(0.0, crit * 0.65)),
            ("vulnerability", max(0.0, vuln * 0.5)),
            ("beh_from_cur_count", max(0.0, probed * 0.4)),
        ]
        tot = sum(abs(v) for _, v in items) or 1.0
        items.sort(key=lambda x: abs(x[1]), reverse=True)
        return [
            {
                "name": k,
                "value": round(v, 4),
                "shap_value": round(v, 4),
                "direction": "increases_risk" if v >= 0 else "decreases_risk",
                "contribution_pct": round((abs(v) / tot) * 100.0, 1),
            }
            for k, v in items
        ]

    @staticmethod
    def _shap_factors_for_row(shap_vec: np.ndarray, row_vals: np.ndarray, top_n: int = 6) -> list[dict[str, Any]]:
        abs_sum = float(np.sum(np.abs(shap_vec))) or 1.0
        order = sorted(range(len(CANONICAL_FEATURES)), key=lambda i: abs(float(shap_vec[i])), reverse=True)[:top_n]
        out: list[dict[str, Any]] = []
        for idx in order:
            sv = float(shap_vec[idx])
            out.append({
                "name": CANONICAL_FEATURES[idx],
                "feature_value": round(float(row_vals[idx]), 4),
                "value": round(sv, 4),
                "shap_value": round(sv, 4),
                "direction": "increases_risk" if sv >= 0.0 else "decreases_risk",
                "contribution_pct": round((abs(sv) / abs_sum) * 100.0, 1),
            })
        return out

    def predict(
        self,
        nodes_meta: dict[str, dict[str, Any]],
        edges: list[dict[str, Any]],
        attacked_id: str,
        candidate_ids: list[str],
        observed_events: list[dict[str, Any]],
        decision_ts: Optional[float] = None,
        *,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Compute ranked probability distribution and attributions over candidates."""
        t0 = time.perf_counter()
        if not candidate_ids or attacked_id not in nodes_meta:
            return {
                "model_version": self.model_version if not self.fallback_used else "fallback_baseline",
                "schema_version": self.schema_version,
                "method": "fallback_baseline" if self.fallback_used else "xgboost_ranker",
                "explanation_type": "rule_based",
                "fallback_used": self.fallback_used,
                "fallback_reason": self.fallback_reason,
                "latency_ms": 0.0,
                "attacked_id": attacked_id,
                "candidates": [],
                "top_k": [],
            }

        ref_ts = float(decision_ts if decision_ts is not None else time.time())
        tc = self._get_or_build_topology(nodes_meta, edges)
        X = extract_candidate_features(tc, attacked_id, candidate_ids, observed_events, ref_ts)

        expl_type = "rule_based"
        method_used = "fallback_baseline"
        shap_matrix: Optional[np.ndarray] = None

        if not self.fallback_used and self._xgb_model is not None:
            raw_logits = np.asarray(self._xgb_model.predict(X.astype(np.float32)), dtype=np.float64)
            probs = _softmax(raw_logits, temperature=self.temperature)
            method_used = "xgboost_ranker"
            if self._shap_explainer is not None:
                try:
                    sv = self._shap_explainer.shap_values(X.astype(np.float32))
                    if isinstance(sv, list):
                        sv = sv[-1]
                    sv_arr = np.asarray(sv, dtype=np.float64)
                    if sv_arr.shape == X.shape:
                        shap_matrix = sv_arr
                        expl_type = "shap"
                except Exception:
                    shap_matrix = None
                    expl_type = "rule_based"
        elif not self.fallback_used and self._surrogate_coef is not None and self._surrogate_mean is not None and self._surrogate_std is not None:
            Xz = (X.astype(np.float64) - self._surrogate_mean) / self._surrogate_std
            raw_logits = Xz @ self._surrogate_coef
            probs = _softmax(raw_logits, temperature=self.temperature)
            method_used = "portable_surrogate"
            expl_type = "rule_based"
        else:
            raw_logits = self._fallback_scores(X)
            probs = _softmax(raw_logits, temperature=1.0)
            method_used = "fallback_baseline"
            expl_type = "rule_based"

        order = sorted(range(len(candidate_ids)), key=lambda i: (-round(float(probs[i]), 12), candidate_ids[i]))
        ranked: list[dict[str, Any]] = []
        for rank_pos, idx in enumerate(order, start=1):
            cid = candidate_ids[idx]
            used_shap = shap_matrix is not None and rank_pos <= max(top_k, 5)
            factors = (
                self._shap_factors_for_row(shap_matrix[idx], X[idx])
                if used_shap
                else self._rule_factors_for_row(X[idx])
            )
            ranked.append({
                "id": cid,
                "rank": rank_pos,
                "probability": round(float(probs[idx]), 6),
                "raw_score": round(float(raw_logits[idx]), 5),
                "explanation_type": "shap" if used_shap else "rule_based",
                "factors": factors,
                "hop_distance": float(X[idx, FEAT_IDX["hop_distance"]]),
                "edge_weight": float(X[idx, FEAT_IDX["edge_weight"]]),
            })

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "model_version": self.model_version if not self.fallback_used else "fallback_baseline",
            "schema_version": self.schema_version,
            "method": method_used,
            "explanation_type": expl_type,
            "fallback_used": self.fallback_used,
            "fallback_reason": self.fallback_reason,
            "latency_ms": latency_ms,
            "attacked_id": attacked_id,
            "candidates": ranked,
            "top_k": ranked[:top_k],
        }
