"""
Stage S5 ML streaming-window detector components:
1. Observable-only window feature extractor (never reads scenario names or campaign hints).
2. Isolation Forest anomaly scorer fitted strictly on benign background / decoy traffic.
3. XGBoost multiclass window pattern classifier + portable pure-NumPy linear/distance fallback.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from pathlib import Path
from typing import Any

import numpy as np

from research.forecast.features import extract_incident_properties

WINDOW_FEATURES: tuple[str, ...] = (
    "duration_s",
    "record_count_log",
    "total_flows_log",
    "distinct_ports",
    "distinct_destinations",
    "port_entropy",
    "sequentiality",
    "inter_arrival_mean_s",
    "burstiness",
    "rate_rps",
    "failed_conn_ratio",
    "stealth_score",
    "max_single_port_flows_log",
    "internal_origin_frac",
)

DETECTOR_CLASSES: tuple[str, ...] = (
    "benign",
    "PORT_SCAN_PATTERN",
    "HIGH_RATE_BURST",
    "LATERAL_PROBE",
)


def extract_window_vector(events: list[dict[str, Any]]) -> np.ndarray:
    """Extract 14-dim numeric feature vector from observable window events (zero labels read)."""
    if not events:
        return np.zeros(len(WINDOW_FEATURES), dtype=np.float32)

    props = extract_incident_properties(events)
    port_flows: dict[int, int] = {}
    internal_cnt = 0
    for ev in events:
        p = int(ev.get("dst_port", 0) or 0)
        port_flows[p] = port_flows.get(p, 0) + max(1, int(ev.get("flows", 1) or 1))
        if str(ev.get("origin") or "external").lower() == "internal":
            internal_cnt += 1

    max_port_flows = max(port_flows.values()) if port_flows else 0
    internal_frac = float(internal_cnt) / float(len(events))

    return np.array([
        float(props["duration_s"]),
        float(math.log1p(props["record_count"])),
        float(math.log1p(props["total_flows"])),
        float(props["distinct_ports"]),
        float(props["distinct_destinations"]),
        float(props["port_entropy"]),
        float(props["sequentiality"]),
        float(props["inter_arrival_mean_s"]),
        float(props["burstiness"]),
        float(props["rate_rps"]),
        float(props["failed_conn_ratio"]),
        float(props["stealth_score"]),
        float(math.log1p(max_port_flows)),
        float(internal_frac),
    ], dtype=np.float32)


@dataclass
class WindowDetectorModel:
    """
    Hybrid streaming window scorer:
    - IsolationForest fitted strictly on benign decoy/background windows
    - XGBClassifier predicting probability across DETECTOR_CLASSES
    - JSON-portable z-score distance & softmax linear surrogate for lightweight offline fallback
    """

    seed: int = 20260410
    iforest: Any = None
    xgb_clf: Any = None
    benign_mean: np.ndarray = field(default_factory=lambda: np.zeros(len(WINDOW_FEATURES), dtype=np.float64))
    benign_std: np.ndarray = field(default_factory=lambda: np.ones(len(WINDOW_FEATURES), dtype=np.float64))
    if_raw_min: float = -0.25
    if_raw_max: float = 0.25
    linear_W: np.ndarray | None = None  # shape [F, C]
    linear_b: np.ndarray | None = None  # shape [C]

    def fit(
        self,
        X_all: np.ndarray,
        y_labels: np.ndarray,
    ) -> "WindowDetectorModel":
        from sklearn.ensemble import IsolationForest
        import xgboost as xgb

        benign_mask = y_labels == 0
        X_benign = X_all[benign_mask].astype(np.float64)
        if X_benign.shape[0] < 5:
            X_benign = X_all.astype(np.float64)

        self.benign_mean = np.mean(X_benign, axis=0)
        self.benign_std = np.where(np.std(X_benign, axis=0) > 1e-5, np.std(X_benign, axis=0), 1.0)

        # Isolation Forest fitted strictly on benign windows ONLY (no attack examples seen)
        iso = IsolationForest(
            n_estimators=120,
            contamination=0.05,
            random_state=int(self.seed),
            n_jobs=1,
        )
        iso.fit(X_benign)
        self.iforest = iso

        raw_b = -iso.decision_function(X_benign)
        raw_all = -iso.decision_function(X_all.astype(np.float64))
        self.if_raw_min = float(np.percentile(raw_b, 2.0))
        self.if_raw_max = float(max(self.if_raw_min + 1e-4, np.percentile(raw_all, 98.0)))

        # XGBoost multiclass pattern classifier on window feature matrix
        clf = xgb.XGBClassifier(
            n_estimators=120,
            max_depth=4,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.90,
            objective="multi:softprob",
            num_class=len(DETECTOR_CLASSES),
            eval_metric="mlogloss",
            random_state=int(self.seed),
            n_jobs=2,
        )
        clf.fit(X_all.astype(np.float32), y_labels.astype(np.int32), verbose=False)
        self.xgb_clf = clf

        # Fit compact L2 multinomial surrogate (NumPy-portable across environments)
        from sklearn.linear_model import LogisticRegression

        Xz = (X_all.astype(np.float64) - self.benign_mean) / self.benign_std
        lr = LogisticRegression(max_iter=400, C=2.0)
        lr.fit(Xz, y_labels.astype(np.int32))
        self.linear_W = lr.coef_.T.astype(np.float64)
        self.linear_b = lr.intercept_.astype(np.float64)
        return self

    def score_batch(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return (anomaly_scores [N] in [0, 1], class_probs [N, 4])."""
        if X.shape[0] == 0:
            return np.zeros(0, dtype=np.float64), np.zeros((0, len(DETECTOR_CLASSES)), dtype=np.float64)

        Xf = X.astype(np.float64)
        if self.iforest is not None:
            raw = -self.iforest.decision_function(Xf)
            span = max(1e-5, self.if_raw_max - self.if_raw_min)
            anom = np.clip((raw - self.if_raw_min) / span, 0.0, 1.0)
        else:
            Xz = (Xf - self.benign_mean) / self.benign_std
            dist = np.sqrt(np.mean(np.square(Xz), axis=1))
            anom = 1.0 - np.exp(-0.28 * dist)

        if self.xgb_clf is not None:
            probs = self.xgb_clf.predict_proba(X.astype(np.float32)).astype(np.float64)
        elif self.linear_W is not None and self.linear_b is not None:
            Xz = (Xf - self.benign_mean) / self.benign_std
            logits = Xz @ self.linear_W + self.linear_b
            logits = logits - np.max(logits, axis=1, keepdims=True)
            ex = np.exp(np.clip(logits, -40.0, 40.0))
            probs = ex / np.sum(ex, axis=1, keepdims=True)
        else:
            probs = np.tile(np.array([[1.0, 0.0, 0.0, 0.0]]), (X.shape[0], 1))
        return anom, probs

    def score_window(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Score a single `(source, window)` event buffer."""
        vec = extract_window_vector(events).reshape(1, -1)
        anom_arr, probs_arr = self.score_batch(vec)
        anom_val = round(float(anom_arr[0]), 4)
        p_vec = probs_arr[0]
        class_probs = {cls_name: round(float(p_vec[i]), 4) for i, cls_name in enumerate(DETECTOR_CLASSES)}
        best_idx = int(np.argmax(p_vec))
        attack_prob = round(float(1.0 - p_vec[0]), 4)
        return {
            "iforest_anomaly": anom_val,
            "xgb_predicted_class": DETECTOR_CLASSES[best_idx],
            "xgb_attack_probability": attack_prob,
            "xgb_class_probs": class_probs,
            "scorer_mode": "xgboost+iforest" if (self.xgb_clf is not None and self.iforest is not None) else "portable_surrogate",
        }

    def save(self, out_dir: Path, metrics_summary: dict[str, Any] | None = None) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        if self.xgb_clf is not None:
            self.xgb_clf.save_model(str(out_dir / "xgb_window_clf.json"))
        if self.iforest is not None:
            try:
                import joblib

                joblib.dump(self.iforest, str(out_dir / "iforest.joblib"))
            except Exception:
                pass
        meta = {
            "seed": self.seed,
            "features": list(WINDOW_FEATURES),
            "classes": list(DETECTOR_CLASSES),
            "benign_mean": self.benign_mean.tolist(),
            "benign_std": self.benign_std.tolist(),
            "if_raw_min": self.if_raw_min,
            "if_raw_max": self.if_raw_max,
            "linear_W": self.linear_W.tolist() if self.linear_W is not None else None,
            "linear_b": self.linear_b.tolist() if self.linear_b is not None else None,
            "metrics": metrics_summary or {},
            "provenance": "lab_generated",
        }
        (out_dir / "detector_metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, out_dir: Path, *, allow_pickle_iforest: bool = True) -> "WindowDetectorModel":
        meta = json.loads((out_dir / "detector_metadata.json").read_text(encoding="utf-8"))
        obj = cls(
            seed=int(meta.get("seed", 20260410)),
            benign_mean=np.array(meta["benign_mean"], dtype=np.float64),
            benign_std=np.array(meta["benign_std"], dtype=np.float64),
            if_raw_min=float(meta.get("if_raw_min", -0.25)),
            if_raw_max=float(meta.get("if_raw_max", 0.25)),
            linear_W=np.array(meta["linear_W"], dtype=np.float64) if meta.get("linear_W") is not None else None,
            linear_b=np.array(meta["linear_b"], dtype=np.float64) if meta.get("linear_b") is not None else None,
        )
        xgb_p = out_dir / "xgb_window_clf.json"
        if xgb_p.exists():
            try:
                import xgboost as xgb

                c = xgb.XGBClassifier()
                c.load_model(str(xgb_p))
                obj.xgb_clf = c
            except Exception:
                obj.xgb_clf = None
        if_p = out_dir / "iforest.joblib"
        if allow_pickle_iforest and if_p.exists():
            try:
                import joblib

                obj.iforest = joblib.load(str(if_p))
            except Exception:
                obj.iforest = None
        return obj
