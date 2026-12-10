"""
Separate Live Evaluation Ledger (Stage S6)
==========================================
Receives hop start telemetry (`POST /sim/eval/hop`) from the generator using
engine server timestamps, joins against prior historical forecasts in
`forecast_timeline` (strictly `forecast.ts <= hop.ts`), and exposes small-n
demo evaluation summaries labelled "demo statistics (small n)".

ISOLATION GUARANTEE:
  Nothing in `research/forecast/*` or `forecast_service.py` ever imports this module.
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class EvalHopIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    campaign_id: str = Field(..., min_length=1, max_length=128)
    from_id: str = Field(..., alias="from", min_length=1, max_length=128)
    to_id: str = Field(..., alias="to", min_length=1, max_length=128)


class LiveEvaluator:
    """Write-mostly hop evaluation ledger kept strictly separate from forecasting."""

    def __init__(self, db_path: Optional[Path] = None, *, disabled: bool = False) -> None:
        self._db_path = db_path
        self.disabled = bool(disabled)
        self._entries: list[dict[str, Any]] = []
        if self._db_path is not None and not self.disabled:
            self._init_table()
            self._load_entries()

    def _init_table(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS eval_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    campaign_id TEXT NOT NULL,
                    from_id TEXT NOT NULL,
                    to_id TEXT NOT NULL,
                    entry_json TEXT NOT NULL,
                    provenance TEXT NOT NULL DEFAULT 'lab_generated'
                )
                """
            )
            conn.commit()

    def _load_entries(self) -> None:
        assert self._db_path is not None
        try:
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT entry_json FROM eval_ledger ORDER BY id DESC LIMIT 100"
                ).fetchall()
                self._entries = []
                for r in reversed(rows):
                    try:
                        self._entries.append(json.loads(r["entry_json"]))
                    except Exception:
                        pass
        except Exception:
            self._entries = []

    def _persist_entry(self, entry: dict[str, Any]) -> None:
        if self._db_path is None or self.disabled:
            return
        try:
            with sqlite3.connect(str(self._db_path), timeout=5.0) as conn:
                conn.execute(
                    "INSERT INTO eval_ledger (ts, campaign_id, from_id, to_id, entry_json, provenance) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        entry["ts"],
                        entry["campaign_id"],
                        entry["from"],
                        entry["to"],
                        json.dumps(entry),
                        "lab_generated",
                    ),
                )
                conn.commit()
        except Exception:
            pass

    def record_hop(
        self,
        campaign_id: str,
        from_id: str,
        to_id: str,
        forecast_timeline: list[dict[str, Any]],
        *,
        server_ts: Optional[float] = None,
    ) -> dict[str, Any]:
        """
        Stamp hop with engine clock and join strictly against historical forecasts
        emitted at or before `hop_ts`.
        """
        hop_ts = float(server_ts if server_ts is not None else time.time())
        if self.disabled:
            return {
                "accepted": False,
                "disabled": True,
                "ts": hop_ts,
                "campaign_id": campaign_id,
                "from": from_id,
                "to": to_id,
                "evaluated": False,
            }

        prior = [f for f in forecast_timeline if float(f.get("ts", 0.0)) <= hop_ts]
        matched_forecast: Optional[dict[str, Any]] = None
        for f in reversed(prior):
            if f.get("attacked_id") == from_id:
                matched_forecast = f
                break
        if matched_forecast is None and prior:
            matched_forecast = prior[-1]

        rank: Optional[int] = None
        hit_at_1 = False
        hit_at_3 = False
        lead_time_s: Optional[float] = None
        model_version: Optional[str] = None
        forecast_ts: Optional[float] = None

        if matched_forecast is not None:
            forecast_ts = float(matched_forecast["ts"])
            lead_time_s = round(max(0.0, hop_ts - forecast_ts), 4)
            model_version = str(matched_forecast.get("model_version") or "unknown")
            cands = matched_forecast.get("candidates") or []
            for idx, c in enumerate(cands, start=1):
                if c.get("id") == to_id:
                    rank = int(c.get("rank", idx))
                    break
            if rank is not None:
                hit_at_1 = rank == 1
                hit_at_3 = rank <= 3

        entry: dict[str, Any] = {
            "ts": hop_ts,
            "campaign_id": campaign_id,
            "from": from_id,
            "to": to_id,
            "evaluated": matched_forecast is not None,
            "forecast_ts": forecast_ts,
            "model_version": model_version,
            "rank": rank,
            "hit_at_1": hit_at_1,
            "hit_at_3": hit_at_3,
            "lead_time_s": lead_time_s,
            "provenance": "lab_generated",
        }
        self._entries.append(entry)
        if len(self._entries) > 200:
            self._entries = self._entries[-200:]
        self._persist_entry(entry)
        return {"accepted": True, **entry}

    def reset_session(self) -> None:
        self._entries.clear()

    def get_summary(self) -> dict[str, Any]:
        if self.disabled:
            return {
                "label": "demo statistics (small n)",
                "disabled": True,
                "total_hops": 0,
                "evaluated_hops": 0,
                "hit_at_1_rate": None,
                "hit_at_3_rate": None,
                "mean_rank": None,
                "mean_lead_time_s": None,
                "entries": [],
                "provenance": "lab_generated",
            }

        evals = [e for e in self._entries if e.get("evaluated") and e.get("rank") is not None]
        n_eval = len(evals)
        return {
            "label": "demo statistics (small n)",
            "disabled": False,
            "total_hops": len(self._entries),
            "evaluated_hops": n_eval,
            "hit_at_1_rate": round(sum(1 for e in evals if e["hit_at_1"]) / n_eval, 4) if n_eval else None,
            "hit_at_3_rate": round(sum(1 for e in evals if e["hit_at_3"]) / n_eval, 4) if n_eval else None,
            "mean_rank": round(sum(int(e["rank"]) for e in evals) / n_eval, 3) if n_eval else None,
            "mean_lead_time_s": round(
                sum(float(e["lead_time_s"]) for e in evals if e.get("lead_time_s") is not None) / n_eval, 4
            ) if n_eval else None,
            "entries": list(self._entries[-30:]),
            "provenance": "lab_generated",
        }
