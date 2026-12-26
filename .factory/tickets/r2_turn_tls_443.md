# TICKET — r2: TURN over TCP/TLS 443 config, ephemeral ICE credentials, and DTLS fingerprint check

## Charter
`docs/New Video Chat System Architecture.md` (§1 NAT Traversal Realities and Relay Sizing, §5 Critical 2026 Media Server Vulnerabilities, §7 Phase 1: "Provision regional TURN over TCP/TLS port 443 with ephemeral API-issued credentials", §7 Phase 2: "Enforce DTLS certificate `a=fingerprint` verification in your SFU security tests and enforce TLS/WSS on all signaling channels").

## Goal
Close the remaining Phase 1 TURN/TLS 443 gap by configuring LiveKit's built-in TURN-over-TLS on port 443 in `livekit.yaml` / `docker-compose.yml`, issuing short-lived HMAC-SHA1 ephemeral TURN credentials (RFC 5766 / LiveKit/coturn REST spec) in `/v1/sessions/{session_id}/token`, and adding an automated SDP/DTLS `a=fingerprint` + TLS signaling security test suite.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `livekit.yaml`, `docker-compose.yml`, `src/call_center/config.py`, `src/call_center/livekit_client.py`, and `src/call_center/app.py` (`/v1/sessions/{session_id}/token`).
- stage-1 RED: add failing tests in `tests/test_end_to_end.py` (or `tests/test_transport_security.py`) proving:
  1. `livekit.yaml` lacks a `turn:` TLS-443 section.
  2. `/v1/sessions/{session_id}/token` does not return `ice_servers` with time-bounded ephemeral TURNS (`turns:...:443?transport=tcp`) credentials.
  3. No DTLS `a=fingerprint` validator exists to reject empty/malformed/weak/mismatched SDP fingerprints.
- stage-2 GREEN:
  1. Update `livekit.yaml`, `docker-compose.yml`, `.env.example`, and `src/call_center/config.py` with TURN over TLS 443 configuration (`TURN_DOMAIN`, `TURN_TLS_PORT=443`, `TURN_SHARED_SECRET`, `TURN_CREDENTIAL_TTL_SECONDS=300`, `REQUIRE_WSS_IN_PROD`).
  2. Implement RFC 5766 / coturn time-limited HMAC-SHA1 ephemeral TURN credential generation (`mint_ephemeral_turn_credentials`) and return `ice_servers` in `/v1/sessions/{session_id}/token` when TURN is configured (forcing relay-only policy option for public stranger pools so peer IPs never leak).
  3. Add a DTLS SDP `a=fingerprint` verification helper (`verify_sdp_dtls_fingerprint`) that rejects missing, empty, non-SHA-256/weak, or mismatched certificate fingerprints and verifies WSS/HTTPS signaling URLs in production mode.
  4. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests.
- stage-3: write receipt to `.factory/receipts/r2_turn_tls_443.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Keep local dev mode (`docker-compose.yml` + `pytest`) working without requiring real Let's Encrypt certificates on disk.
- Never commit private TLS keys (`*.pem`, `*.key`) or production TURN secrets.

## Measured state (do not re-derive)
- Baseline `livekit.yaml` (14 lines) has only `port: 7880`, `rtc` (7881 + UDP 50000–50100), `keys`, `webhook`, `logging` — zero `turn:` block.
- Baseline verify: `.venv/bin/python -m pytest -q` -> `11 passed in 1.46s`.

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r2: TURN over TCP/TLS 443 config, ephemeral ICE credentials, and DTLS fingerprint check

## What PASS proves
<one paragraph: affirmative invariants observed for livekit.yaml TURN/TLS 443 config, ephemeral HMAC-SHA1 TURN credentials across >=3 identities/TTLs, and DTLS a=fingerprint rejection of malformed/mismatched certs>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove live TLS certificate issuance or end-to-end TURN packet relay through an external corporate firewall (requires production DNS + TLS certs).
- Does not penetrate-test the LiveKit Go/Pion binary's internal DTLS handshake directly over live sockets.
