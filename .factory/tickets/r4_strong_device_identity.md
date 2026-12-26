# TICKET — r4: Stronger device identity and ban-evasion hardening

## Charter
`docs/New Video Chat System Architecture.md` (§2 Trust/Reputation Service, §4 Escalation, Evidence Preservation & Enforcement: "session lock, account ban, device/network risk signals", §6 Mandatory Registration & Compliance).

## Goal
Harden `public_users` identity beyond raw client-supplied `device_token` strings by adding server-issued challenge/keypair proof-of-possession, privacy-preserving hashed network/subnet risk signals, and cross-signal ban-evasion checks on registration and enqueue.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `src/call_center/app.py` (`/v1/public/register`, `/v1/public/enqueue`), `src/call_center/auth.py`, and `migrations/002_dual_mode_roulette.sql`.
- stage-1 RED: add failing tests proving:
  1. A banned user can trivially evade a ban by calling `/v1/public/register` with a newly generated random `device_token` from the same network/hardware fingerprint.
  2. No server-issued device challenge/attestation flow exists to bind a client keypair to `public_users`.
- stage-2 GREEN:
  1. Add migration `migrations/006_strong_device_identity.sql`:
     - `device_challenges` (short-lived single-use nonces)
     - `public_user_signals` (HMAC-hashed IP/24 subnet, browser/device fingerprint hash, attestation level `'legacy_token' | 'keypair_pop' | 'platform_attested'`)
     - `network_bans` / risk-signal ban table (hashed IP/subnet/fingerprint blocks with expiry so shared CGNAT IPs don't stay permanently poisoned).
  2. Add `POST /v1/public/device/challenge` and extend `/v1/public/register` to verify HMAC/Ed25519 challenge signatures (or pluggable attestation hook for Play Integrity / Apple App Attest / Turnstile), while recording hashed network + fingerprint risk signals.
  3. On hard bans (CSAM / 3-strike ban), record time-bounded hashed fingerprint & network risk signals; when a fresh `device_token` registers with a banned fingerprint hash -> reject `403`, and when registering from a flagged subnet -> downgrade initial trust (`reputation_score` capped, forces burst moderation cadence).
  4. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests (preserving backward compatibility for existing test registrations while enforcing attestation when required by config).
- stage-3: write receipt to `.factory/receipts/r4_strong_device_identity.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Store only salted/HMAC hashes of IPs and fingerprints (never plaintext IPs in risk-signal lookup tables) for GDPR/CCPA minimization.
- Subnet-level risk signals must expire automatically and trigger degraded trust/burst moderation rather than permanent blanket CGNAT bans; exact device-fingerprint/key bans hard-block.

## Measured state (do not re-derive)
- Currently `/v1/public/register` only hashes `body.device_token` via `hashlib.sha256` with no challenge, attestation, or network/fingerprint signal binding.
- Baseline verify: `.venv/bin/python -m pytest -q` -> `11 passed in 1.46s`.

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r4: Stronger device identity and ban-evasion hardening

## What PASS proves
<one paragraph: affirmative invariants observed across challenge/proof-of-possession verification, replay rejection, banned-fingerprint evasion blocking with fresh device_token, and flagged-subnet trust downgrade>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not verify live Google Play Integrity or Apple App Attest cryptographic root certificates against vendor servers (adapter hook only until native mobile clients ship).
- Does not prevent ban evasion by an attacker who simultaneously rotates physical hardware, browser profile, and residential IP.
