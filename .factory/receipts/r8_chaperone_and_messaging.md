# RECEIPT — r8: Human-curated visible chaperone matchmaking and persistent SMS/WhatsApp WebSocket messaging (retroactive)

## What PASS proves
Retroactive provenance receipt for commit `899659ee3c8565fcd5813b4f19cd80df85270497` (built directly on operator request outside `factory tick`, independently verified on `519bf460bd3fa0725c8bb5f61c7e64a4b2c489b4`). The 3-test chaperone & messaging suite plus full 45-test regression suite prove: (1) `curated_chaperoned` isolation (`POST /v1/admin/tick` returns `symmetric: null` when two join-gate-cleared candidates wait in `public-chaperoned`), human matchmaker lobby inspection + pairing (`POST /v1/chaperone/pair`) creating a visibly chaperoned meeting (`chaperone_visible=true`) and 3-way conversation, participant token claim clearing `reserved_until`, visible LiveKit chaperone JWT (`hidden: false`, `canSubscribe: true`, `canPublish: false`), and live supervision interventions (`warn`, `toggle_speak`, `mute_participant`, message redaction to `[Message removed by chaperone]`, and `terminate` with room deletion + strike/cooldown); (2) persistent SMS/WhatsApp direct messaging with canonical pair uniqueness, `client_msg_id` idempotency, `sent -> delivered -> read` receipt transitions with unread counts, and bidirectional `user_blocks` 403 enforcement; (3) real-time WebSocket `/v1/messaging/ws` delivery, typing indicators, `delivered` ack, and `read` receipts across two live connected clients.

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest tests/test_chaperone_and_messaging.py -q -p no:warnings
...                                                                      [100%]
3 passed in 0.75s
```

```bash
.venv/bin/python -m pytest -q -p no:warnings
.............................................                            [100%]
45 passed in 5.44s
```

## What this does NOT prove (proof-limiting section — required)
- **No RED-first lane leg on disk:** This feature was built directly at operator request rather than dispatched through `factory tick`, so no pre-GREEN failing test commit exists in git history for `r8`.
- Does not prove multi-worker horizontal WebSocket fan-out: `MessagingHub` is an in-process registry; multi-instance deployments require a Redis pub/sub fan-out layer between API workers.
- Does not prove live LiveKit media server room audio/video routing for a 3-participant visible chaperone session (SFU RPC calls are verified via `SpyLiveKit` and real HS256 JWT decoding).
- Does not prove push notifications (APNs / Web Push) for offline messaging recipients.
