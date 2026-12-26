# TICKET — r1: Server-side periodic and adaptive frame moderation

## Charter
`docs/New Video Chat System Architecture.md` (§3 Moderation Inference Cost Comparison, §4 Recommended Multi-Tiered Moderation Pipeline stages 2–4, §7 Phase 2: "Add adaptive periodic moderation (0.05 fps baseline for trusted users, burst escalation on user reports or text-toxicity flags) paired with a human review queue").

## Goal
Add adaptive periodic moderation scheduling and burst-escalation endpoints on top of `ModerationGateway` so active public sessions are sampled at 0.05 fps (1 frame / 20 s) for trusted users and escalated to 0.5–1.0 fps for new/low-trust accounts, client pre-filter flags, or abuse reports, severing violating rooms and rescuing innocent peers automatically.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `src/call_center/moderation.py`, `src/call_center/app.py` (`_execute_join_gate`, `/v1/admin/sessions/{session_id}/join-gate`, `_background_routing_loop`), and `migrations/003_join_gate_moderation.sql`.
- stage-1 RED: add failing e2e tests in `tests/test_end_to_end.py` proving:
  1. No periodic sampling schedule or due-sessions endpoint exists yet.
  2. Low-trust/new accounts and flagged sessions do not receive burst sampling cadence (1–2 s vs 20 s trusted baseline).
  3. Mid-call periodic NSFW/CSAM hits do not trigger room termination + peer rescue + enforcement through a dedicated periodic tap.
- stage-2 GREEN:
  1. Add migration `migrations/004_periodic_moderation.sql` tracking per-session sampling state (`moderation_cadence_seconds`, `next_moderation_sample_at`, `moderation_burst_until`, `client_flag_count`).
  2. Implement cadence policy in `src/call_center/moderation.py`: trusted users (`reputation_score >= 80` and clean history) -> 20 s (0.05 fps); new/low-trust accounts -> 2 s (0.5 fps); client-flag / report / toxicity trigger -> 1 s (1.0 fps) burst window (`MODERATION_BURST_WINDOW_SECONDS`).
  3. Add endpoints in `src/call_center/app.py`:
     - `GET /v1/admin/moderation/due-samples` (admin/capture-worker pull queue of active sessions past `next_moderation_sample_at` with their target cadence & stage).
     - `POST /v1/sessions/{session_id}/moderation/flag` (untrusted client-side edge pre-filter / text-toxicity trigger that escalates cadence to burst without ever disabling server checks).
     - `POST /v1/admin/sessions/{session_id}/moderation/sample` (server-side SFU frame-tap ingest reusing `ModerationGateway.evaluate_join_frame`, advancing `next_moderation_sample_at`, logging `stage='periodic'|'burst_escalated'|'report_triggered'`, and enforcing room deletion + peer rescue + strikes/NCMEC incident on violation).
  4. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests.
- stage-3: write receipt to `.factory/receipts/r1_periodic_moderation.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Reuse `ModerationGateway` and `moderation_checks` / `moderation_incidents` from `003_join_gate_moderation.sql`; do not duplicate classification logic.
- Client-side flag endpoint is strictly an escalation trigger (cost-saving hint), never a bypass of server-side checks.
- Do not break any of the 11 existing e2e tests or `scripts/verify_roulette.py`.

## Measured state (do not re-derive)
- Repo root baseline commit: `ac5517a`.
- Baseline verify: `.venv/bin/python -m pytest -q` -> `11 passed in 1.46s`.
- `moderation_checks.stage` already permits `'join_gate'`, `'periodic'`, `'burst_escalated'`, `'report_triggered'`.

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r1: Server-side periodic and adaptive frame moderation

## What PASS proves
<one paragraph: affirmative invariants observed across trusted baseline 0.05 fps, low-trust/burst 0.5–1.0 fps escalation, due-sample selection, and mid-call violation room deletion + peer rescue>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove live FFmpeg/LiveKit media track frame extraction against a real WebRTC stream (tested via `/v1/admin/sessions/{id}/moderation/sample` worker tap).
- Does not prove production GPU throughput or third-party API latency under concurrent room load.
