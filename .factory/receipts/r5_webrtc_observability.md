# RECEIPT — r5: WebRTC and matchmaking SLO observability

## What PASS proves
The two r5 gates went RED-first (telemetry route 404 Not Found, `webrtc_telemetry`
relation missing, SLO route 404) before GREEN, and the landed suite (39 passed)
proves affirmative invariants across healthy vs breached SLO windows: distinct
WebRTC telemetry reports (relay/tls + host/udp) persist verbatim per session
participant with closed-set candidate_type/transport_protocol enums (422 on
'tcp'/'sctp'), cross-session tokens are scoped out (403), and
`GET /v1/admin/metrics/slo` computes exact `PERCENTILE_CONT` windowed metrics
(assignment p99 1976 ms healthy vs 4860 ms combined, relay RTT p95 44.5 ms,
join latency p95 2350 ms, success rate 8/9, TURN relay ratio 3/8) against a
deterministic linear-interpolation oracle, firing all four blueprint alerts in
the breached window (`turn_relay_ratio_high` > 0.35, `assignment_p99_breach`
> 4000 ms, `relay_rtt_high` > 30 ms, `assignment_success_rate_low` < 0.979)
while the healthy window returns zero alerts and the zero-sample 2-minute
window returns null metrics with `sample_counts` of 0 — no division by zero.
Admin auth is enforced (wrong key 403). Migration 007 applied on the dev DB
with both new indexes verified via `pg_indexes`.

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
.......................................                                  [100%]
39 passed in 3.50s
```

```bash
psql -h /var/run/postgresql call_center -tAc "SELECT filename FROM schema_migrations ORDER BY filename" && psql -h /var/run/postgresql call_center -tAc "SELECT indexname FROM pg_indexes WHERE indexname IN ('idx_webrtc_telemetry_window','idx_sessions_assignment_slo')"
001_init.sql
002_dual_mode_roulette.sql
003_join_gate_moderation.sql
004_periodic_moderation.sql
005_virtual_cam_signals.sql
006_strong_device_identity.sql
007_webrtc_observability.sql
idx_webrtc_telemetry_window
idx_sessions_assignment_slo
```

RED leg (gate proven failable before GREEN — pytest -k r5 while routes/table were absent):
```bash
.venv/bin/python -m pytest -q tests/test_end_to_end.py -k "r5"
>       assert r1.status_code == 200, r1.text
E       AssertionError: {"detail":"Not Found"}
E       assert 404 == 200
tests/test_end_to_end.py:2489: AssertionError
E   asyncpg.exceptions.UndefinedTableError: relation "webrtc_telemetry" does not exist
2 failed, 23 deselected in 0.57s
```

## What this does NOT prove (proof-limiting section — required)
- Does not wire external pager/alertmanager webhooks or Grafana dashboards (returns structured JSON alerts for scraping/polling).
- Does not collect server-side LiveKit RTCP stats directly (relies on authenticated client WebRTC `getStats()` reports).
- Does not prove client SDK integration: no browser/client actually calls `getStats()` or the ingest endpoint; only the API contract and persistence are exercised.
- Does not prove alert delivery latency or per-market (consumer vs enterprise) threshold segmentation — thresholds are the single blueprint §7 consumer-market set applied globally.
