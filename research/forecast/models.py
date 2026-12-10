"""
Learned Stage S4 next-target ranking models & export utilities:
1. XGBoostRankerForecaster (pairwise ranking + validation temperature calibration)
2. GraphSAGEForecaster (2-layer PyTorch GraphSAGE over full topology + candidate/behaviour readout)
3. GRUStreamForecaster (PyTorch GRU over causal event stream + candidate attention readout)
4. EnsembleForecaster (validation-tuned weighted log-prob blend + calibration)
5. Export / loader for `models/forecaster_v1/`
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
from typing import Any

import numpy as np

from research.forecast.dataset import DecisionStep, MAX_SEQ_EVENTS, SEQ_FEAT_DIM
from research.forecast.features import CANONICAL_FEATURES, FEATURE_SCHEMA_VERSION, SCHEMA_PATH
from research.forecast.metrics import normalize_probs, rank_of_target

FEAT_IDX = {name: i for i, name in enumerate(CANONICAL_FEATURES)}


def _fit_temperature_on_val(
    logits_list: list[np.ndarray],
    true_indices: list[int],
    *,
    temps: tuple[float, ...] = (0.25, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0),
) -> float:
    best_t = 1.0
    best_nll = float("inf")
    for t in temps:
        tot_nll = 0.0
        for logits, y_i in zip(logits_list, true_indices):
            probs = normalize_probs(logits, temperature=t)
            tot_nll += -math.log(max(1e-12, float(probs[y_i])))
        avg_nll = tot_nll / max(1, len(logits_list))
        if avg_nll < best_nll:
            best_nll = avg_nll
            best_t = float(t)
    return best_t


def _mean_mrr(probs_list: list[np.ndarray], true_indices: list[int]) -> float:
    if not probs_list:
        return 0.0
    return float(sum(1.0 / rank_of_target(p, y) for p, y in zip(probs_list, true_indices)) / len(probs_list))


def _flatten_steps(steps: list[DecisionStep]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    if not steps:
        return np.zeros((0, len(CANONICAL_FEATURES)), dtype=np.float32), np.zeros(0, dtype=np.float32), np.zeros(0, dtype=np.int32)
    X_all = np.vstack([s.X for s in steps]).astype(np.float32)
    y_parts = []
    groups = np.array([len(s.candidates) for s in steps], dtype=np.int32)
    for s in steps:
        y_vec = np.zeros(len(s.candidates), dtype=np.float32)
        y_vec[int(s.y_idx)] = 1.0
        y_parts.append(y_vec)
    y_all = np.concatenate(y_parts)
    return X_all, y_all, groups


@dataclass
class XGBoostRankerForecaster:
    seed: int = 101
    temperature: float = 1.0
    best_params: dict[str, Any] = field(default_factory=dict)
    model: Any = None
    surrogate_coef: np.ndarray | None = None
    surrogate_mean: np.ndarray | None = None
    surrogate_std: np.ndarray | None = None

    def fit(self, train_steps: list[DecisionStep], val_steps: list[DecisionStep]) -> "XGBoostRankerForecaster":
        import xgboost as xgb

        X_tr, y_tr, g_tr = _flatten_steps(train_steps)
        X_va, y_va, g_va = _flatten_steps(val_steps)

        # Lightweight validation-only hyperparameter tuning (never sees test!)
        candidates_cfg = [
            {"max_depth": 4, "learning_rate": 0.08, "n_estimators": 140, "reg_lambda": 2.0},
            {"max_depth": 6, "learning_rate": 0.08, "n_estimators": 160, "reg_lambda": 2.0},
            {"max_depth": 4, "learning_rate": 0.14, "n_estimators": 180, "reg_lambda": 5.0},
        ]
        best_model = None
        best_val_mrr = -1.0
        best_cfg: dict[str, Any] = candidates_cfg[0]

        for cfg in candidates_cfg:
            clf = xgb.XGBRanker(
                objective="rank:pairwise",
                tree_method="hist",
                eval_metric="ndcg@3",
                subsample=0.85,
                colsample_bytree=0.90,
                random_state=int(self.seed),
                n_jobs=4,
                **cfg,
            )
            clf.fit(X_tr, y_tr, group=g_tr, verbose=False)
            raw_va = clf.predict(X_va)
            va_logits = self._split_flat_scores(raw_va, val_steps)
            va_probs = [normalize_probs(lg, temperature=1.0) for lg in va_logits]
            mrr = _mean_mrr(va_probs, [s.y_idx for s in val_steps])
            if mrr > best_val_mrr:
                best_val_mrr = mrr
                best_model = clf
                best_cfg = dict(cfg)

        self.model = best_model
        self.best_params = dict(best_cfg)

        # Fit scalar calibration temperature strictly on validation split
        raw_va_best = self.model.predict(X_va)
        va_logits_best = self._split_flat_scores(raw_va_best, val_steps)
        self.temperature = _fit_temperature_on_val(va_logits_best, [s.y_idx for s in val_steps])

        # Also fit a tiny L2 linear distillation surrogate for pure-NumPy environments cleanly
        mean = np.mean(X_tr, axis=0)
        std = np.where(np.std(X_tr, axis=0) > 1e-6, np.std(X_tr, axis=0), 1.0)
        Xz = (X_tr - mean) / std
        pred_tr = self.model.predict(X_tr)
        reg = 10.0 * np.eye(Xz.shape[1], dtype=np.float64)
        self.surrogate_coef = np.linalg.solve(Xz.T @ Xz + reg, Xz.T @ pred_tr).astype(np.float64)
        self.surrogate_mean = mean.astype(np.float64)
        self.surrogate_std = std.astype(np.float64)
        return self

    @staticmethod
    def _split_flat_scores(flat_scores: np.ndarray, steps: list[DecisionStep]) -> list[np.ndarray]:
        out: list[np.ndarray] = []
        offset = 0
        for s in steps:
            k = len(s.candidates)
            out.append(flat_scores[offset : offset + k])
            offset += k
        return out

    def predict_logits(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        if not steps:
            return []
        X_all = np.vstack([s.X for s in steps]).astype(np.float32)
        if self.model is not None:
            flat = self.model.predict(X_all)
        elif self.surrogate_coef is not None:
            Xz = (X_all - self.surrogate_mean) / self.surrogate_std
            flat = Xz @ self.surrogate_coef
        else:
            raise RuntimeError("XGBoostRankerForecaster is not fitted")
        return self._split_flat_scores(flat, steps)

    def predict_probs(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        return [normalize_probs(lg, temperature=self.temperature) for lg in self.predict_logits(steps)]

    def save(self, out_dir: Path) -> None:
        out_dir.mkdir(parents=True, exist_ok=True)
        if self.model is not None:
            self.model.save_model(str(out_dir / "xgb_ranker.json"))
        cal = {
            "temperature": self.temperature,
            "best_params": self.best_params,
            "seed": self.seed,
            "features": list(CANONICAL_FEATURES),
            "surrogate_coef": self.surrogate_coef.tolist() if self.surrogate_coef is not None else None,
            "surrogate_mean": self.surrogate_mean.tolist() if self.surrogate_mean is not None else None,
            "surrogate_std": self.surrogate_std.tolist() if self.surrogate_std is not None else None,
        }
        (out_dir / "xgb_calibrator.json").write_text(json.dumps(cal, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, out_dir: Path) -> "XGBoostRankerForecaster":
        cal = json.loads((out_dir / "xgb_calibrator.json").read_text(encoding="utf-8"))
        obj = cls(
            seed=int(cal.get("seed", 101)),
            temperature=float(cal.get("temperature", 1.0)),
            best_params=cal.get("best_params", {}),
        )
        if cal.get("surrogate_coef") is not None:
            obj.surrogate_coef = np.array(cal["surrogate_coef"], dtype=np.float64)
            obj.surrogate_mean = np.array(cal["surrogate_mean"], dtype=np.float64)
            obj.surrogate_std = np.array(cal["surrogate_std"], dtype=np.float64)
        xgb_path = out_dir / "xgb_ranker.json"
        if xgb_path.exists():
            try:
                import xgboost as xgb

                m = xgb.XGBRanker()
                m.load_model(str(xgb_path))
                obj.model = m
            except ImportError:
                obj.model = None
        return obj


def _node_input_matrix(step: DecisionStep) -> np.ndarray:
    """Construct [N, 12] causal graph-node tensor for GraphSAGE at decision time t (no future/labels)."""
    tc = step.topo_cache
    n = len(tc.node_ids)
    mat = np.zeros((n, 12), dtype=np.float32)
    visited_set = set(step.visited_ids)
    cand_row = {cid: idx for idx, cid in enumerate(step.candidates)}
    cur_idx = tc.node_index[step.current_id]

    for i, nid in enumerate(tc.node_ids):
        meta = tc.nodes[nid]
        mat[i, 0] = 1.0 if i == cur_idx else 0.0
        mat[i, 1] = 1.0 if nid in visited_set else 0.0
        mat[i, 2] = float(meta.get("vulnerability", 0.4))
        mat[i, 3] = float(meta.get("criticality", 0.5))
        mat[i, 4] = float(meta.get("exposure", 0.5))
        mat[i, 5] = float(tc.deg_cent.get(nid, 0.0))
        mat[i, 6] = float(tc.betw_cent.get(nid, 0.0))
        mat[i, 7] = float(tc.close_cent.get(nid, 0.0))
        mat[i, 8] = float(tc.pagerank.get(nid, 1.0))
        if nid in cand_row:
            r = cand_row[nid]
            mat[i, 9] = float(step.X[r, FEAT_IDX["is_direct_neighbor"]])
            mat[i, 10] = float(step.X[r, FEAT_IDX["beh_was_probed"]])
            mat[i, 11] = float(step.X[r, FEAT_IDX["beh_from_cur_count"]])
    return mat


class GraphSAGEForecaster:
    """2-layer GraphSAGE node encoder + edge-aware candidate compatibility scorer (fast padded batching)."""

    def __init__(self, seed: int = 101) -> None:
        self.seed = int(seed)
        self.temperature = 1.0
        self.best_params: dict[str, Any] = {}
        self.net: Any = None
        self.device: Any = None
        self._adj_cache_np: dict[str, np.ndarray] = {}

    @staticmethod
    def _build_module(torch_mod: Any, nn_mod: Any, in_node_dim: int, edge_feat_dim: int, hidden_dim: int) -> Any:
        class _GraphSAGEScorer(nn_mod.Module):
            def __init__(self) -> None:
                super().__init__()
                self.self1 = nn_mod.Linear(in_node_dim, hidden_dim)
                self.nbr1 = nn_mod.Linear(in_node_dim, hidden_dim, bias=False)
                self.self2 = nn_mod.Linear(hidden_dim, hidden_dim)
                self.nbr2 = nn_mod.Linear(hidden_dim, hidden_dim, bias=False)
                self.head = nn_mod.Sequential(
                    nn_mod.Linear(hidden_dim * 2 + edge_feat_dim, hidden_dim),
                    nn_mod.ReLU(),
                    nn_mod.Linear(hidden_dim, 1),
                )

            def encode_graph(self, X_nodes: Any, A_hat: Any) -> Any:
                # X_nodes: [B, N_max, D], A_hat: [B, N_max, N_max]
                h1 = torch_mod.relu(self.self1(X_nodes) + self.nbr1(torch_mod.bmm(A_hat, X_nodes)))
                h2 = torch_mod.relu(self.self2(h1) + self.nbr2(torch_mod.bmm(A_hat, h1)))
                return h2

            def score_candidates(
                self,
                H_nodes: Any,
                cur_indices: Any,
                cand_indices: Any,
                X_cand: Any,
            ) -> Any:
                b_idx = torch_mod.arange(H_nodes.size(0), device=H_nodes.device)
                h_cur = H_nodes[b_idx, cur_indices].unsqueeze(1).expand(-1, cand_indices.size(1), -1)
                h_cand = torch_mod.gather(
                    H_nodes,
                    1,
                    cand_indices.unsqueeze(-1).expand(-1, -1, H_nodes.size(-1)),
                )
                joined = torch_mod.cat([h_cand, h_cur, X_cand], dim=-1)
                return self.head(joined).squeeze(-1)

        return _GraphSAGEScorer()

    def _get_adj_np(self, step: DecisionStep) -> np.ndarray:
        if step.topo_id not in self._adj_cache_np:
            n = len(step.topo_cache.node_ids)
            A = np.eye(n, dtype=np.float32) * 0.5
            for i, u in enumerate(step.topo_cache.node_ids):
                for v, w in step.topo_cache.adj[u].items():
                    j = step.topo_cache.node_index[v]
                    A[i, j] = float(w)
            deg = np.sum(A, axis=1)
            d_inv = np.where(deg > 0.0, 1.0 / np.sqrt(deg), 0.0).astype(np.float32)
            self._adj_cache_np[step.topo_id] = (d_inv[:, None] * A) * d_inv[None, :]
        return self._adj_cache_np[step.topo_id]

    def _prepare_batches(self, steps: list[DecisionStep], batch_size: int, torch_mod: Any, *, include_y: bool) -> list[dict[str, Any]]:
        if not steps:
            return []
        feat_dim = len(CANONICAL_FEATURES)
        batches: list[dict[str, Any]] = []
        for start in range(0, len(steps), batch_size):
            chunk = steps[start : start + batch_size]
            B = len(chunk)
            n_max = max(len(s.topo_cache.node_ids) for s in chunk)
            c_max = max(len(s.candidates) for s in chunk)
            A_pad = np.zeros((B, n_max, n_max), dtype=np.float32)
            Xn_pad = np.zeros((B, n_max, 12), dtype=np.float32)
            cur_arr = np.zeros(B, dtype=np.int64)
            cidx_pad = np.zeros((B, c_max), dtype=np.int64)
            xc_pad = np.zeros((B, c_max, feat_dim), dtype=np.float32)
            mask = np.full((B, c_max), -1e4, dtype=np.float32)
            y_arr = np.zeros(B, dtype=np.int64)

            for r_i, s in enumerate(chunk):
                tc = s.topo_cache
                n = len(tc.node_ids)
                k = len(s.candidates)
                A_pad[r_i, :n, :n] = self._get_adj_np(s)
                Xn_pad[r_i, :n, :] = _node_input_matrix(s)
                cur_arr[r_i] = tc.node_index[s.current_id]
                cidx_pad[r_i, :k] = [tc.node_index[cid] for cid in s.candidates]
                xc_pad[r_i, :k, :] = s.X
                mask[r_i, :k] = 0.0
                if include_y:
                    y_arr[r_i] = int(s.y_idx)

            batches.append({
                "A": torch_mod.tensor(A_pad, dtype=torch_mod.float32, device=self.device),
                "Xn": torch_mod.tensor(Xn_pad, dtype=torch_mod.float32, device=self.device),
                "cur": torch_mod.tensor(cur_arr, dtype=torch_mod.long, device=self.device),
                "cidx": torch_mod.tensor(cidx_pad, dtype=torch_mod.long, device=self.device),
                "xc": torch_mod.tensor(xc_pad, dtype=torch_mod.float32, device=self.device),
                "mask": torch_mod.tensor(mask, dtype=torch_mod.float32, device=self.device),
                "y": torch_mod.tensor(y_arr, dtype=torch_mod.long, device=self.device),
                "sizes": [len(s.candidates) for s in chunk],
            })
        return batches

    def fit(self, train_steps: list[DecisionStep], val_steps: list[DecisionStep]) -> "GraphSAGEForecaster":
        import torch
        import torch.nn as nn
        import torch.nn.functional as F

        torch.manual_seed(self.seed)
        np.random.seed(self.seed)
        # Small batches [128, 60, 48] run reliably & very quickly on CPU without CUDA transfer overhead
        self.device = torch.device("cpu")
        self._adj_cache_np.clear()

        rng = np.random.default_rng(self.seed)
        tr_perm = [train_steps[i] for i in rng.permutation(len(train_steps))]
        tr_batches = self._prepare_batches(tr_perm, 128, torch, include_y=True)
        va_batches = self._prepare_batches(val_steps, 256, torch, include_y=False)

        feat_dim = len(CANONICAL_FEATURES)
        configs = [
            {"hidden_dim": 32, "lr": 3e-3, "epochs": 8},
            {"hidden_dim": 48, "lr": 2e-3, "epochs": 10},
        ]

        best_state = None
        best_val_mrr = -1.0
        best_cfg = configs[0]

        for cfg in configs:
            torch.manual_seed(self.seed)
            net = self._build_module(torch, nn, 12, feat_dim, cfg["hidden_dim"]).to(self.device)
            opt = torch.optim.AdamW(net.parameters(), lr=cfg["lr"], weight_decay=1e-4)

            for _ep in range(cfg["epochs"]):
                net.train()
                b_order = rng.permutation(len(tr_batches))
                for bi in b_order:
                    b = tr_batches[int(bi)]
                    H = net.encode_graph(b["Xn"], b["A"])
                    logits = net.score_candidates(H, b["cur"], b["cidx"], b["xc"]) + b["mask"]
                    loss = F.cross_entropy(logits, b["y"])
                    opt.zero_grad()
                    loss.backward()
                    opt.step()

            self.net = net
            va_logits = self._predict_from_batches(va_batches, torch)
            va_probs = [normalize_probs(lg, temperature=1.0) for lg in va_logits]
            mrr = _mean_mrr(va_probs, [s.y_idx for s in val_steps])
            if mrr > best_val_mrr:
                best_val_mrr = mrr
                best_cfg = dict(cfg)
                best_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}

        self.net = self._build_module(torch, nn, 12, feat_dim, best_cfg["hidden_dim"]).to(self.device)
        if best_state is not None:
            self.net.load_state_dict(best_state)
        self.best_params = best_cfg
        va_logits_final = self._predict_from_batches(va_batches, torch)
        self.temperature = _fit_temperature_on_val(va_logits_final, [s.y_idx for s in val_steps])
        return self

    def _predict_from_batches(self, batches: list[dict[str, Any]], torch_mod: Any) -> list[np.ndarray]:
        self.net.eval()
        out: list[np.ndarray] = []
        with torch_mod.no_grad():
            for b in batches:
                H = self.net.encode_graph(b["Xn"], b["A"])
                logits = self.net.score_candidates(H, b["cur"], b["cidx"], b["xc"]).cpu().numpy()
                for r_i, k in enumerate(b["sizes"]):
                    out.append(logits[r_i, :k].astype(np.float64))
        return out

    def predict_logits(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        import torch

        if not steps:
            return []
        if self.net is None:
            raise RuntimeError("GraphSAGEForecaster is not fitted")
        batches = self._prepare_batches(steps, 256, torch, include_y=False)
        return self._predict_from_batches(batches, torch)

    def predict_probs(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        return [normalize_probs(lg, temperature=self.temperature) for lg in self.predict_logits(steps)]


class GRUStreamForecaster:
    """PyTorch GRU over causal event streams fused with candidate structural+behaviour features."""

    def __init__(self, seed: int = 101) -> None:
        self.seed = int(seed)
        self.temperature = 1.0
        self.best_params: dict[str, Any] = {}
        self.net: Any = None
        self.device: Any = None

    @staticmethod
    def _build_module(torch_mod: Any, nn_mod: Any, feat_dim: int, hidden_dim: int) -> Any:
        class _GRUScorer(nn_mod.Module):
            def __init__(self) -> None:
                super().__init__()
                self.gru = nn_mod.GRU(SEQ_FEAT_DIM, hidden_dim, batch_first=True)
                self.head = nn_mod.Sequential(
                    nn_mod.Linear(hidden_dim * 2 + feat_dim, hidden_dim),
                    nn_mod.ReLU(),
                    nn_mod.Linear(hidden_dim, 1),
                )

            def forward(self, ev_seq: Any, cand_hit: Any, X_cand: Any) -> Any:
                seq_out, h_last = self.gru(ev_seq)
                cand_ctx = torch_mod.bmm(cand_hit, seq_out)
                global_ctx = h_last[-1].unsqueeze(1).expand(-1, X_cand.size(1), -1)
                joined = torch_mod.cat([cand_ctx, global_ctx, X_cand], dim=-1)
                return self.head(joined).squeeze(-1)

        return _GRUScorer()

    def _prepare_batches(self, steps: list[DecisionStep], batch_size: int, torch_mod: Any, *, include_y: bool) -> list[dict[str, Any]]:
        if not steps:
            return []
        feat_dim = len(CANONICAL_FEATURES)
        batches: list[dict[str, Any]] = []
        for start in range(0, len(steps), batch_size):
            batch = steps[start : start + batch_size]
            B = len(batch)
            c_max = max(len(s.candidates) for s in batch)
            seq_b = np.stack([s.event_seq for s in batch]).astype(np.float32)
            hit_pad = np.zeros((B, c_max, MAX_SEQ_EVENTS), dtype=np.float32)
            x_pad = np.zeros((B, c_max, feat_dim), dtype=np.float32)
            mask = np.full((B, c_max), -1e4, dtype=np.float32)
            y_arr = np.zeros(B, dtype=np.int64)
            for r_i, s in enumerate(batch):
                k = len(s.candidates)
                hit_pad[r_i, :k, :] = s.cand_hit_in_seq
                x_pad[r_i, :k, :] = s.X
                mask[r_i, :k] = 0.0
                if include_y:
                    y_arr[r_i] = int(s.y_idx)
            batches.append({
                "seq": torch_mod.tensor(seq_b, dtype=torch_mod.float32, device=self.device),
                "hit": torch_mod.tensor(hit_pad, dtype=torch_mod.float32, device=self.device),
                "x": torch_mod.tensor(x_pad, dtype=torch_mod.float32, device=self.device),
                "mask": torch_mod.tensor(mask, dtype=torch_mod.float32, device=self.device),
                "y": torch_mod.tensor(y_arr, dtype=torch_mod.long, device=self.device),
                "sizes": [len(s.candidates) for s in batch],
            })
        return batches

    def fit(self, train_steps: list[DecisionStep], val_steps: list[DecisionStep]) -> "GRUStreamForecaster":
        import torch
        import torch.nn as nn
        import torch.nn.functional as F

        self.device = torch.device("cpu")
        feat_dim = len(CANONICAL_FEATURES)
        configs = [
            {"hidden_dim": 32, "lr": 3e-3, "epochs": 8},
            {"hidden_dim": 48, "lr": 2e-3, "epochs": 9},
        ]
        rng = np.random.default_rng(self.seed)
        tr_perm = [train_steps[i] for i in rng.permutation(len(train_steps))]
        tr_batches = self._prepare_batches(tr_perm, 128, torch, include_y=True)
        va_batches = self._prepare_batches(val_steps, 256, torch, include_y=False)

        best_state = None
        best_val_mrr = -1.0
        best_cfg = configs[0]

        for cfg in configs:
            torch.manual_seed(self.seed)
            net = self._build_module(torch, nn, feat_dim, cfg["hidden_dim"]).to(self.device)
            opt = torch.optim.AdamW(net.parameters(), lr=cfg["lr"], weight_decay=1e-4)

            for _ep in range(cfg["epochs"]):
                net.train()
                b_order = rng.permutation(len(tr_batches))
                for bi in b_order:
                    b = tr_batches[int(bi)]
                    logits = net(b["seq"], b["hit"], b["x"]) + b["mask"]
                    loss = F.cross_entropy(logits, b["y"])
                    opt.zero_grad()
                    loss.backward()
                    opt.step()

            self.net = net
            va_logits = self._predict_from_batches(va_batches, torch)
            va_probs = [normalize_probs(lg, temperature=1.0) for lg in va_logits]
            mrr = _mean_mrr(va_probs, [s.y_idx for s in val_steps])
            if mrr > best_val_mrr:
                best_val_mrr = mrr
                best_cfg = dict(cfg)
                best_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}

        self.net = self._build_module(torch, nn, feat_dim, best_cfg["hidden_dim"]).to(self.device)
        if best_state is not None:
            self.net.load_state_dict(best_state)
        self.best_params = best_cfg
        va_logits_final = self._predict_from_batches(va_batches, torch)
        self.temperature = _fit_temperature_on_val(va_logits_final, [s.y_idx for s in val_steps])
        return self

    def _predict_from_batches(self, batches: list[dict[str, Any]], torch_mod: Any) -> list[np.ndarray]:
        self.net.eval()
        out: list[np.ndarray] = []
        with torch_mod.no_grad():
            for b in batches:
                logits = self.net(b["seq"], b["hit"], b["x"]).cpu().numpy()
                for r_i, k in enumerate(b["sizes"]):
                    out.append(logits[r_i, :k].astype(np.float64))
        return out

    def predict_logits(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        import torch

        if not steps:
            return []
        if self.net is None:
            raise RuntimeError("GRUStreamForecaster is not fitted")
        batches = self._prepare_batches(steps, 256, torch, include_y=False)
        return self._predict_from_batches(batches, torch)

    def predict_probs(self, steps: list[DecisionStep]) -> list[np.ndarray]:
        return [normalize_probs(lg, temperature=self.temperature) for lg in self.predict_logits(steps)]


@dataclass
class EnsembleForecaster:
    """Validation-tuned convex log-probability blend across XGBoost, GraphSAGE, and GRU."""

    weights: tuple[float, float, float] = (0.5, 0.25, 0.25)
    temperature: float = 1.0

    def fit(
        self,
        val_probs_list: tuple[list[np.ndarray], list[np.ndarray], list[np.ndarray]],
        val_true: list[int],
    ) -> "EnsembleForecaster":
        best_nll = float("inf")
        best_w = (0.5, 0.25, 0.25)
        p_xgb, p_gnn, p_gru = val_probs_list

        # Simplex grid search strictly on validation split
        grid = [
            (a / 10.0, b / 10.0, (10 - a - b) / 10.0)
            for a in range(11)
            for b in range(11 - a)
        ]
        for w0, w1, w2 in grid:
            tot_nll = 0.0
            for idx, y_i in enumerate(val_true):
                blend = w0 * p_xgb[idx] + w1 * p_gnn[idx] + w2 * p_gru[idx]
                s = float(np.sum(blend))
                if s > 0:
                    blend = blend / s
                tot_nll += -math.log(max(1e-12, float(blend[y_i])))
            avg = tot_nll / max(1, len(val_true))
            if avg < best_nll:
                best_nll = avg
                best_w = (w0, w1, w2)
        self.weights = best_w
        return self

    def predict_probs(
        self,
        probs_tuple: tuple[list[np.ndarray], list[np.ndarray], list[np.ndarray]],
    ) -> list[np.ndarray]:
        p0, p1, p2 = probs_tuple
        w0, w1, w2 = self.weights
        out: list[np.ndarray] = []
        for idx in range(len(p0)):
            blend = w0 * p0[idx] + w1 * p1[idx] + w2 * p2[idx]
            s = float(np.sum(blend))
            out.append((blend / s) if s > 0.0 else blend)
        return out


def export_forecaster_v1(
    export_dir: Path,
    xgb_model: XGBoostRankerForecaster,
    *,
    training_data_hash: str,
    model_label: str,
    seed: int,
    val_metrics: dict[str, Any],
    test_metrics: dict[str, Any],
) -> None:
    """Export trained Stage S4 forecaster bundle with schema + provenance metadata."""
    export_dir.mkdir(parents=True, exist_ok=True)
    xgb_model.save(export_dir)
    schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
    (export_dir / "feature_schema.yaml").write_text(schema_text, encoding="utf-8")
    meta = {
        "model_name": model_label,
        "schema_version": FEATURE_SCHEMA_VERSION,
        "training_data_hash": training_data_hash,
        "provenance": "lab_generated",
        "seed": int(seed),
        "features": list(CANONICAL_FEATURES),
        "val_metrics": val_metrics,
        "test_metrics": test_metrics,
    }
    (export_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
