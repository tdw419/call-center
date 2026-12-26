# RECEIPT — r2: TURN over TCP/TLS 443 config, ephemeral ICE credentials, and DTLS fingerprint check

## What PASS proves
`livekit.yaml` now carries a `turn:` block with `enabled: true`, `tls_port: 443`,
a configured domain, and `external_tls: true` (no Let's Encrypt cert files needed
on disk for local dev), and `docker-compose.yml` publishes host 443 on the
LiveKit service. `mint_ephemeral_turn_credentials` in
`src/call_center/livekit_client.py` implements the RFC 5766 / coturn REST
time-limited scheme — username = expiry unix timestamp, password =
base64(HMAC-SHA1(shared_secret, username)) — and the distinct-input gate proves
3 distinct TTLs mint 3 distinct username/credential pairs whose credentials
match an independently recomputed HMAC-SHA1 in the test, plus expiry shifting
with `now` and ValueError rejection of empty/short secrets, zero TTL, and empty
domain. `/v1/sessions/{session_id}/token` returns `ice_servers` with
`turns:turn.example.com:443?transport=tcp` (and TCP fallback) when TURN is
configured, credentials again verified against a recomputed HMAC-SHA1, with
`ice_transport_policy: "relay"` forced so public stranger pool peers never see
each other's IPs, and omits `ice_servers` entirely when TURN is unconfigured.
`verify_sdp_dtls_fingerprint` accepts a valid SHA-256 fingerprint (normalized
lowercase), and rejects missing, empty, weak-algorithm (sha-1/md5/sha-224),
malformed-hex, wrong-length, and expected-mismatch SDP fingerprints;
`verify_signaling_url` admits only wss:// and https://; and
`REQUIRE_WSS_IN_PROD=true` makes `create_app` reject insecure signaling URLs
while wss:// URLs construct fine. Three distinct caller identities each
received individually verifiable ephemeral credentials from the endpoint.

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
...........................                                              [100%]
27 passed in 1.99s
```

```bash
.venv/bin/python -m pytest tests/test_transport_security.py -q
.............                                                            [100%]
14 passed in 0.43s
```

RED-first evidence (before the GREEN commit, on the claimed-but-unfixed tree):
```bash
timeout 60 .venv/bin/python -m pytest tests/test_transport_security.py -q 2>&1 | tail -3
12 failed, 1 passed, 1 error in 0.39s
```
(12 RED failures + 1 fixture error via `dataclasses.replace` TypeError on the
then-nonexistent turn settings fields; the 1 pass was the backward-compat
guard `test_token_endpoint_omits_ice_servers_without_turn_config`, which must
stay green.)

## What this does NOT prove (proof-limiting section — required)
- Does not prove live TLS certificate issuance or end-to-end TURN packet relay through an external corporate firewall (requires production DNS + TLS certs).
- Does not penetrate-test the LiveKit Go/Pion binary's internal DTLS handshake directly over live sockets.
- Does not prove a running coturn/LiveKit process actually honors the minted credentials over the wire (no live TURN server was started in this rung; `external_tls: true` assumes an edge TLS terminator that is not provisioned in local dev).
- The `verify_sdp_dtls_fingerprint` gate validates SDP text supplied to it; it does not intercept or validate the browser's real SDP exchange at runtime — SFU-side wiring of that call into a live offer/answer path is future work.
