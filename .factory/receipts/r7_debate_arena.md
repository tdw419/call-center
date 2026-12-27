# RECEIPT — r7: Ranked 1:1 Debate Arena, ladder punch-up matchmaking, and pluggable AI judge (retroactive)

## What PASS proves
Retroactive provenance receipt for commit `2a52fcbe0efdf0ddb33f9c71764b817a286939a0` (built directly on operator request outside `factory tick`, independently verified on `519bf460bd3fa0725c8bb5f61c7e64a4b2c489b4`). The 3-test debate suite plus full 45-test regression suite prove: (1) full 1:1 debate lifecycle on `public-debate` (enqueue, pre-match join gate, symmetric pairing with curated topic motion and PRO/CON assignment, 400 rejection on zero-argument judging, round argument submission, heuristic AI verdict awarding +25 base points and coaching feedback, 409 double-judge guard, 403 loser guard on `/challenge-next`, and deterministic UUID-ordered `FOR UPDATE` locking in `settle_debate_match_tx`); (2) winner punch-up ladder matchmaking (`challenge_up=TRUE` skips an earlier-queued 0-pt Level-1 rookie and pairs a 25-pt winner directly against a 120-pt Level-2 Contender rather than a 1200-pt Level-5 Grandmaster, awards +39 pts = +25 base + +9 upset + +5 streak on win, and orders `/v1/debate/leaderboard` by points DESC); (3) level threshold boundaries (0/100/250/500/1000) and `OpenAICompatibleDebateJudge` request/response parsing via `httpx.MockTransport`.

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest tests/test_debate_arena.py -q -p no:warnings
...                                                                      [100%]
3 passed in 0.59s
```

```bash
.venv/bin/python -m pytest -q -p no:warnings
.............................................                            [100%]
45 passed in 5.44s
```

## What this does NOT prove (proof-limiting section — required)
- **No RED-first lane leg on disk:** This feature was built directly at operator request rather than dispatched through `factory tick`, so no pre-GREEN failing test commit exists in git history for `r7`.
- Does not prove live LLM judging quality against a real OpenAI/Ollama endpoint (the `OpenAICompatibleDebateJudge` adapter is verified against `httpx.MockTransport`; default provider is `HeuristicDebateJudge`).
- Does not prove dev console (`static/index.html`) UI coverage — the interactive Debate Arena UI lives in the companion PWA repository (`tdw419/call-center-web`).
- Does not govern difficulty-tiered motion curation beyond the static `DEBATE_MOTIONS` dictionary in `src/call_center/debate.py`.
