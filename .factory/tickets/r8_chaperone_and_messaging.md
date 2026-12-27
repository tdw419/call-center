# TICKET — r8: Human-curated visible chaperone matchmaking and persistent SMS/WhatsApp WebSocket messaging (retroactive)

## Charter
Direct operator feature request built on top of `docs/New Video Chat System Architecture.md` (`public-chaperoned` queue uses `curated_chaperoned` mode + `pre_match` join gate + bidirectional `user_blocks`). Filed retroactively to record provenance for commit `899659ee3c8565fcd5813b4f19cd80df85270497`.

## Goal
Require human matchmaker curation for supervised introductions with a visibly disclosed digital chaperone inside LiveKit rooms and 3-way message threads, alongside persistent SMS/WhatsApp-style direct & chaperoned messaging over REST + WebSocket with delivery/read receipts and typing indicators.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): direct operator-requested build (bypassed autonomous `factory tick`).
- stage-1 RED: **NOT RECORDED ON DISK** (implemented directly without a prior RED-only commit; verified post-hoc via `tests/test_chaperone_and_messaging.py`).
- stage-2 GREEN: landed in `899659ee3c8565fcd5813b4f19cd80df85270497` (`migrations/009_chaperone_and_messaging.sql`, `src/call_center/auth.py`, `src/call_center/messaging.py`, `src/call_center/app.py`, `scripts/seed.py`, `tests/test_chaperone_and_messaging.py`) + companion PWA commit `875922a` in `tdw419/call-center-web`.
- stage-3: retroactive receipt filed at `.factory/receipts/r8_chaperone_and_messaging.md` + `queue_state.json` updated.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Honest provenance: this ticket and its receipt explicitly disclose that the build landed directly by operator instruction rather than through a RED-first lane tick.

## Measured state (do not re-derive)
- Parent commit before feature: `2a52fcb` (`42 passed`).
- Landed commit: `899659ee3c8565fcd5813b4f19cd80df85270497` (`45 passed`).
- Current verified HEAD: `519bf460bd3fa0725c8bb5f61c7e64a4b2c489b4` (`45 passed`).

## Receipt skeleton (first-pass format — fill on landing)
# RECEIPT — r8: Human-curated visible chaperone matchmaking and persistent SMS/WhatsApp WebSocket messaging (retroactive)

## What PASS proves
<see .factory/receipts/r8_chaperone_and_messaging.md>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest tests/test_chaperone_and_messaging.py -q -p no:warnings
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- <named limits>
