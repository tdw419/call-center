# RECEIPT — r4: Stronger device identity and ban-evasion hardening

## What PASS proves

The 37-test suite (32 baseline + 5 new r4 legs) exercises the full hardening
chain affirmatively: `POST /v1/public/device/challenge` issues a 32-byte
single-use TTL nonce bound to a base64 Ed25519 public key, and
`/v1/public/register` accepts a registration only when the client proves
possession by signing that exact nonce (`keypair_pop` attestation level).
Replay is rejected — a second registration reusing the same challenge_id
after atomic consumption gets 403 — as are expired challenges, malformed
base64/UUID material, and signatures from a different key. The
ban-evasion leg registers a user, hard-bans them through the real CSAM
hash-match enforcement path (which binds the banned user's HMAC-hashed
fingerprint as a permanent hard block and their /24 subnet as a
time-bounded risk signal via `_record_hard_ban_signals`), then proves a
FRESH random `device_token` from the same network + fingerprint is
rejected with 403 — the pre-r4 trivial evasion path is closed. The
flagged-subnet leg shows a registration from a subnet carrying a
non-hard risk signal is NOT hard-blocked but is trust-downgraded:
`reputation_score` capped at the configured ceiling (`trust_capped: true`)
and enqueue forces `moderation_burst_until` on the new session, decaying
when the `network_bans` row expires. Attestation policy gates prove
`DEVICE_REQUIRE_ATTESTATION=true` rejects legacy-token registrations while
the pluggable platform-attestation hook accepts a registered provider.
Signature verification is pure-python RFC 8032 Ed25519 (no dependency-pin
change, lane rule [3]); only keyed HMAC-SHA256 hashes of IPs, /24 (or /64)
subnets and fingerprints are ever stored or looked up — never plaintext.

## Commands and outputs (paired in the same fence)

```bash
.venv/bin/python -m pytest -q
.....................................                                    [100%]
37 passed in 3.11s
```

RED-first evidence (commit 4dd38b2, prior tick): the 5 r4 legs were
committed failing against the pre-GREEN tree — `test_r4_banned_fingerprint_blocks_fresh_token_evasion_red`,
`test_r4_device_challenge_keypair_pop_flow_red`, `test_r4_expired_challenge_rejected_red`,
`test_r4_flagged_subnet_caps_trust_and_forces_burst_red`,
`test_r4_attestation_policy_and_platform_hook_red` (5 RED, baseline 32 green).

## What this does NOT prove (proof-limiting section — required)

- Does not verify live Google Play Integrity or Apple App Attest cryptographic root certificates against vendor servers (adapter hook only until native mobile clients ship).
- Does not prevent ban evasion by an attacker who simultaneously rotates physical hardware, browser profile, and residential IP.
- Does not prove challenge-issuance rate limiting / DoS resistance on `/v1/public/device/challenge` (unauthenticated endpoint mints nonces at DB write cost; a dedicated rate limiter is out of this rung's scope).
- Does not prove fingerprint-hash durability across a browser-profile change: the fingerprint is client-supplied (hashed server-side), so a client-side fingerprint change defeats the hash binding just as it would the raw token.
- Does not exercise the IPv6 /64 subnet path in production network conditions (test traffic is loopback / IPv4).
