# TICKET — r5: WebRTC and matchmaking SLO observability

## Charter
`docs/New Video Chat System Architecture.md` (§2 Operational SLOs: assignment p99 <= 2–4 s, assignment success rate > 97.90%; §7 Phase 2: "Instrument WebRTC observability (candidate types, TURN relay ratio, relay RTT, join latency) and configure alerts if TURN ratio spikes above 35% in consumer markets or assignment p99 exceeds 4 seconds").

## Goal
Instrument matchmaking assignment latency/success and WebRTC transport telemetry (ICE candidate type, TURN relay ratio, relay RTT, join latency), and expose an admin SLO summary + alert evaluation endpoint (`/v1/admin/metrics/slo`) flagging breaches against blueprint thresholds.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `src/call_center/routing.py`, `src/call_center/app.py`, and `migrations/001_init.sql` (`sessions`, `usage_events`).
- stage-1 RED: add failing tests proving:
  1. No endpoint exists to ingest client WebRTC connection telemetry (`candidate_type`, `relay_rtt_ms`, `join_latency_ms`).
  2. No `/v1/admin/metrics/slo` endpoint exists to compute assignment p99 latency, assignment success rate, TURN relay ratio, and active SLO alerts.
- stage-2 GREEN:
  1. Add migration `migrations/007_webrtc_observability.sql`:
     - `webrtc_telemetry` table (`tenant_id`, `session_id`, `candidate_type` in `('host','srflx','prflx','relay')`, `transport_protocol` in `('udp','tcp','tls')`, `relay_rtt_ms`, `join_latency_ms`, `reported_at`).
     - Index on `sessions (created_at, matched_at, state)` for fast windowed assignment SLO computation.
  2. Add endpoints in `src/call_center/app.py`:
     - `POST /v1/sessions/{session_id}/telemetry/webrtc` (caller/agent-authenticated ingestion of ICE candidate type, transport protocol, relay RTT, and join latency).
     - `GET /v1/admin/metrics/slo` (admin-authenticated windowed SLO computation over configurable `window_minutes`, returning `assignment_p99_ms`, `assignment_success_rate`, `turn_relay_ratio`, `relay_rtt_p95_ms`, `join_latency_p95_ms`, `sample_counts`, and structured `alerts` firing when `turn_relay_ratio > 0.35`, `assignment_p99_ms > 4000`, `relay_rtt_p95_ms > 30`, or `assignment_success_rate < 0.979`).
  3. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests.
- stage-3: write receipt to `.factory/receipts/r5_webrtc_observability.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Use PostgreSQL `PERCENTILE_CONT(0.99)` / `PERCENTILE_CONT(0.95)` for exact windowed percentiles without adding external Prometheus/StatsD runtime dependencies.
- Guard small-sample windows cleanly (return `null` / `0` without division-by-zero when a window has zero sessions).

## Measured state (do not re-derive)
- Currently only `usage_events` (`participant_seconds`, `recording_seconds`) is metered; `sessions.created_at` and `sessions.matched_at` already exist.
- Baseline verify: `.venv/bin/python -m pytest -q` -> `11 passed in 1.46s`.

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r5: WebRTC and matchmaking SLO observability

## What PASS proves
<one paragraph: affirmative invariants observed across healthy vs breached SLO windows (TURN relay ratio > 0.35 alert, assignment p99 > 4000 ms alert, relay RTT > 30 ms alert, and zero-sample safe output)>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not wire external pager/alertmanager webhooks or Grafana dashboards (returns structured JSON alerts for scraping/polling).
- Does not collect server-side LiveKit RTCP stats directly (relies on authenticated client WebRTC `getStats()` reports).
