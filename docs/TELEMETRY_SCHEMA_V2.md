# CyberShield AI — Telemetry Schema V2 Specification

**Version:** 2.0  
**Applies to:** `POST /sim/ingest`, `GET /sim/state`, `GET /sim/export/audit.csv`, `GET /sim/export/incidents.json`, WebSocket `/ws/network`, and offline datasets under `data/campaigns_v1/`.

---

## 1. Design Principles

1. **Backward Compatible (Additive V1 -> V2):** All existing Schema V1 payloads containing only `{src_ip, dst_id, dst_port, flows}` remain 100% valid.
2. **Strict Boundary Validation:** Invalid field values, out-of-range ports/flows, oversized batches (`> 10` records), or forbidden leakage fields return **HTTP 422** with clean JSON (`{"detail": "..."}`) and zero Python stack traces.
3. **Zero Ground-Truth Leakage:** Telemetry records represent observable packet/flow metadata only. Explicit campaign labels or oracle hints (`campaign_hint`) are strictly forbidden (`422`), and unrequested extra keys are ignored cleanly.
4. **Provenance Tracking:** Live lab outputs and exports carry `"provenance": "lab_generated"` alongside explicit synthetic lab badges across all three web UIs.

---

## 2. `POST /sim/ingest` Request Schema

```json
{
  "events": [
    {
      "src_ip": "192.168.7.6",
      "dst_id": "PC-DEMO-01",
      "dst_port": 443,
      "flows": 1,
      "proto": "TCP",
      "bytes": 64,
      "duration_ms": 12.5,
      "tcp_flags": { "syn": 1, "rst": 0, "ack": 0 },
      "session_id": "recon_scan-ab12cd34",
      "seq": 1,
      "origin": "external"
    }
  ]
}
```

### Top-Level Wrapper (`IngestIn`)

| Field | Type | Constraints | Required | Notes |
| --- | --- | --- | --- | --- |
| `events` | `list[IngestEvent]` | `len(events) <= 10` | Yes | Batches with `> 10` events return HTTP `422`. |
| `campaign_hint` | *forbidden* | **Rejected (`422`)** | No | Strictly prohibited to prevent label/scenario leakage into detection or forecasting. |
| *unknown keys* | *any* | **Ignored** | No | Benign extra top-level keys are ignored via Pydantic `extra="ignore"`. |

### Event Record (`IngestEvent` V2)

| Field | Type | Default | Constraints | Required | Description |
| --- | --- | --- | --- | --- | --- |
| `src_ip` | `string` | — | `min_length=1`, `max_length=64` | **Yes** (V1) | Source IPv4/identifier string. |
| `dst_id` | `string` | — | `min_length=1`, `max_length=128` | **Yes** (V1) | Target endpoint or virtual node identifier. Unknown IDs return `200` and are ignored by the detector. |
| `dst_port` | `integer` | — | `1 <= dst_port <= 65535` | **Yes** (V1) | Destination port number (synthetic integer metadata; never connected to). |
| `flows` | `integer` | `1` | `1 <= flows <= 500` | Optional (V1) | Number of simulated flows represented by this record. |
| `proto` | `string \| null` | `null` | `max_length=16` | Optional (**V2**) | Transport/application protocol token (e.g., `TCP`, `UDP`, `ICMP`, `HTTP`). |
| `bytes` | `integer \| null` | `null` | `0 <= bytes <= 100000000` | Optional (**V2**) | Total synthetic byte volume across `flows`. |
| `duration_ms` | `number \| null` | `null` | `0.0 <= duration_ms <= 3600000.0` | Optional (**V2**) | Simulated flow duration in milliseconds. |
| `tcp_flags` | `TcpFlagsIn \| null` | `null` | `{"syn": int>=0, "rst": int>=0, "ack": int>=0}` | Optional (**V2**) | Observed TCP flag counts (`syn`, `rst`, `ack` default to `0` if omitted inside object). |
| `session_id` | `string \| null` | `null` | `max_length=128` | Optional (**V2**) | Synthetic session/run correlation identifier. |
| `seq` | `integer \| null` | `null` | `seq >= 0` | Optional (**V2**) | Monotonic per-session sequence counter from sender. |
| `origin` | `"external" \| "internal"` | `"external"` | Enumerated literal | Optional (**V2**) | `"external"` for initial perimeter/external records; `"internal"` for lateral-style telemetry originating from a previously alerted host. |
| `campaign_hint` | *forbidden* | — | **Rejected (`422`)** | Forbidden | Rejected at validation time (`@model_validator(mode="before")`) before extra fields are stripped. |
| *unknown fields* | *any* | — | Ignored | Ignored | Additional unknown fields are cleanly discarded (`ConfigDict(extra="ignore")`). |

### Validation & Server Error Behavior

- `dst_port` outside `1..65535` -> `422` `{"detail": "..."}`
- `flows` outside `1..500` -> `422` `{"detail": "..."}`
- `len(events) > 10` -> `422` `{"detail": "..."}`
- `campaign_hint` present anywhere (top-level or inside any event, case-insensitive) -> `422` `{"detail": "...campaign_hint..."}`
- Negative `bytes`, negative `duration_ms`, negative `seq`, negative `tcp_flags.*`, or invalid `origin` -> `422`
- Invalid JSON / wrong primitive types -> `422` `{"detail": "..."}` with zero traceback lines.

---

## 3. Provenance & Exports

| Endpoint | Provenance Field / Format |
| --- | --- |
| `GET /sim/state` | Top-level `"provenance": "lab_generated"`, `"source_label": "Source: synthetic lab telemetry"`, and `incident.provenance = "lab_generated"` when active. |
| `GET /sim/export/audit.csv` | Columns `ts,actor,action,target,result,detail,provenance` where every exported row has `provenance = "lab_generated"`. |
| `GET /sim/export/incidents.json` | JSON array of incident records; each incident entry includes `"provenance": "lab_generated"`. |
| Web UIs (Main, Generator, Endpoint) | Compact `"Lab telemetry"` header chip across all 3 apps; `"About this data"` modal on Main Dashboard linking to [docs/DATASET_CARD.md](docs/DATASET_CARD.md). |

---

## 4. WebSocket & Persistence Guarantees

1. **WebSocket `/ws/network`:**
   - Sends `sim_snapshot` immediately upon client connection (`full_scan` followed by `sim_snapshot` carrying `seq` and `ts`).
   - Every `sim_*` broadcast (`sim_telemetry`, `sim_alert`, `sim_forecast`, `sim_node_state`, `sim_containment`, `sim_verification`, `sim_incident_closed`, `sim_snapshot`) includes strictly monotonic `seq` (never resets across `POST /sim/reset`) and server `ts`.
   - Clients detecting a gap send `{"type": "request_sim_snapshot"}` to resynchronize from the backend source of truth.
2. **SQLite Migrations (`data/sim_audit.db`):**
   - Schema changes are tracked via `schema_migrations(version, applied_at, name)` and column existence checks (`PRAGMA table_info`).
   - Running `_init_db()` on fresh, pre-S2, or already-migrated databases is idempotent and non-destructive.
   - `audit_log` rows persist `(ts, actor, action, target, result, detail, provenance)` safely across restarts.
   - Incident lifecycle follows: `open` -> `forecast_ready` -> `contained` -> `closed` (closed explicitly via `restore-all` / `reset` or automatically after 60 s of quiet post-containment).
