# TICKET — r7: Ranked 1:1 Debate Arena, ladder punch-up matchmaking, and pluggable AI judge (retroactive)

## Charter
Direct operator feature request built on top of `docs/New Video Chat System Architecture.md` (`public-debate` queue inherits all Phase 1/2 safety controls: 18+ gate, join gate, rate limiting, blocks, and SFU isolation). Filed retroactively to record provenance for commit `2a52fcbe0efdf0ddb33f9c71764b817a286939a0`.

## Goal
Provide a ranked 1:1 debate mode where debaters argue curated or custom motions, receive structured rubric scores and skill coaching via concession or a pluggable AI judge, earn points/levels with upset bonuses, and unlock challenging a higher-level / higher-points opponent upon winning.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): direct operator-requested build (bypassed autonomous `factory tick`).
- stage-1 RED: **NOT RECORDED ON DISK** (implemented directly without a prior RED-only commit; verified post-hoc via `tests/test_debate_arena.py`).
- stage-2 GREEN: landed in `2a52fcbe0efdf0ddb33f9c71764b817a286939a0` (`migrations/008_debate_arena.sql`, `src/call_center/debate.py`, `src/call_center/routing.py`, `src/call_center/app.py`, `src/call_center/config.py`, `scripts/seed.py`, `tests/test_debate_arena.py`) + companion PWA commit `a6a6d3a` in `tdw419/call-center-web`.
- stage-3: retroactive receipt filed at `.factory/receipts/r7_debate_arena.md` + `queue_state.json` updated.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Honest provenance: this ticket and its receipt explicitly disclose that the build landed directly by operator instruction rather than through a RED-first lane tick.

## Measured state (do not re-derive)
- Parent commit before feature: `477c485` (`39 passed`).
- Landed commit: `2a52fcbe0efdf0ddb33f9c71764b817a286939a0` (`42 passed`).
- Current verified HEAD: `519bf460bd3fa0725c8bb5f61c7e64a4b2c489b4` (`45 passed`).

## Receipt skeleton (first-pass format — fill on landing)
# RECEIPT — r7: Ranked 1:1 Debate Arena, ladder punch-up matchmaking, and pluggable AI judge (retroactive)

## What PASS proves
<see .factory/receipts/r7_debate_arena.md>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest tests/test_debate_arena.py -q -p no:warnings
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- <named limits>
