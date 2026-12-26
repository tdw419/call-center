# RECEIPT — r1: Server-side periodic and adaptive frame moderation

## What PASS proves
Affirmative invariants observed on the landing tree (commit eef894b): active
public sessions are pulled from `GET /v1/admin/moderation/due-samples` with
DISTINCT cadences for DISTINCT trust inputs — trusted account (reputation >= 80,
zero strikes, account age > MODERATION_TRUST_ACCOUNT_AGE_SECONDS) scheduled at
20 s (0.05 fps), brand-new/low-trust account at 2 s (0.5 fps), and a
client-flag/report/text-toxicity burst escalation at 1 s (1.0 fps) — so the
0.05 fps baseline, 0.5 fps low-trust escalation, and 1.0 fps burst tiers are all
exercised, not just one. `POST /v1/sessions/{id}/moderation/flag` strictly
escalates (increments client_flag_count, sets moderation_burst_until, makes the
session immediately due, reports stage='burst_escalated', returns
server_checks_disabled=False) and rejects cross-session flags with 403 — it
never bypasses the server check, proven by a flagged session still being
REJECTED when its tapped frame violates policy. `POST
/v1/admin/sessions/{id}/moderation/sample` reuses
`ModerationGateway.evaluate_join_frame`: a clean periodic tap logs
moderation_checks stage='periodic' decision='pass' and advances
next_moderation_sample_at from NULL to a future timestamp at the trusted 20 s
cadence (non-zero activity before/after, no tautology); a burst_escalated tap
with a high-NSFW frame raises 403 and enforces the full mid-call pipeline:
room deleted at the SFU (spy deleted_rooms), innocent peer rescued back to
'queued' with room/peer cleared and passed join-gate status preserved, offender
struck (+1 strike, reputation 100 -> 65, cooldown set), and a
moderation_incidents row ('nsfw_violation', 'auto_enforced') recorded. All 11
pre-existing e2e tests plus scripts/verify_roulette.py remain green.

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
# .............                                                            [100%]
# 13 passed in 1.64s
```

```bash
.venv/bin/python scripts/verify_roulette.py
# spin A: {'session': '7a31dcb7-...', 'room': 't_00000000-...-p_cc5a1ecbe3c8', 'token': 'eyJhbG...NiIs...'}
# spin B: {'session': '428307f7-...', 'room': 't_00000000-...-p_cc5a1ecbe3c8', 'token': 'eyJhbG...NiIs...'}
# PASS: two strangers paired into room t_00000000-0000-0000-0000-000000000001_p_cc5a1ecbe3c8
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove live FFmpeg/LiveKit media track frame extraction against a real WebRTC stream (tested via `/v1/admin/sessions/{id}/moderation/sample` worker tap).
- Does not prove production GPU throughput or third-party API latency under concurrent room load.
- Does not prove the scheduled background worker auto-pulls the due-sample queue (the pull-queue contract is proven via the admin endpoint; wiring it into `_background_routing_loop`'s RUN_BACKGROUND_WORKER path is left to the capture-worker deployment).
- Does not prove CSAM hash-match enforcement through the periodic tap (the reject path is proven with a classifier NSFW violation; the csam_match short-circuit path was proven at the join gate in r0/Phase-1 tests and shares the same enforcement branch).
- Does not prove burst-window expiry over real wall-clock time (60 s window is configuration-proven, not time-lapse-proven).
