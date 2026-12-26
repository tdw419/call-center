-- 006_strong_device_identity.sql
-- Blueprint §2 Trust/Reputation Service, §4 Escalation/Evidence/Enforcement
-- ("session lock, account ban, device/network risk signals"), §6 Mandatory
-- Registration & Compliance. Hardens public_users identity beyond raw
-- client-supplied device_token strings:
--
--   * device_challenges: server-issued short-lived single-use nonces that a
--     client keypair (Ed25519) signs to prove possession at registration.
--   * public_user_signals: privacy-preserving hashed network/device signals
--     per public user. ONLY salted/HMAC hashes of IPs, /24 subnets and
--     hardware fingerprints are stored — never plaintext (GDPR/CCPA
--     minimization).
--   * network_bans: hashed signal blocks. Exact device-fingerprint bans are
--     hard blocks; subnet-level risk signals are non-hard and time-bounded
--     (expiry enforced at read time) so shared CGNAT pools degrade trust
--     (capped reputation + forced burst moderation cadence) instead of
--     staying permanently poisoned.

-- 1. Server-issued device challenges (proof-of-possession nonces)
CREATE TABLE device_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    nonce BYTEA UNIQUE NOT NULL,             -- 32 random bytes, single-use
    public_key TEXT NOT NULL,                -- base64 Ed25519 public key challenged
    fingerprint TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_device_challenges_expiry
    ON device_challenges (expires_at)
    WHERE consumed_at IS NULL;

-- 2. Per-user hashed network / device identity signals
CREATE TABLE public_user_signals (
    user_id UUID PRIMARY KEY REFERENCES public_users(id) ON DELETE CASCADE,
    subnet_hash BYTEA NOT NULL,              -- HMAC-SHA256(/24 or /64 subnet), keyed
    fingerprint_hash BYTEA,                  -- HMAC-SHA256(hardware fingerprint), keyed
    attestation_level TEXT NOT NULL DEFAULT 'legacy_token'
        CHECK (attestation_level IN ('legacy_token', 'keypair_pop', 'platform_attested')),
    flagged_subnet BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_public_user_signals_subnet ON public_user_signals (subnet_hash);

-- 3. Hashed network / fingerprint risk-signal ban table.
--    signal_kind='fingerprint' + hard_block=TRUE  -> exact hard block (ban evasion)
--    signal_kind='subnet'      + hard_block=FALSE -> time-bounded risk poison:
--        degrade trust (cap reputation, force burst cadence) and EXPIRE, never a
--        permanent blanket CGNAT ban.
CREATE TABLE network_bans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    signal_kind TEXT NOT NULL CHECK (signal_kind IN ('subnet', 'fingerprint')),
    signal_hash BYTEA NOT NULL,
    hard_block BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT NOT NULL DEFAULT '',
    source_user_id UUID,
    expires_at TIMESTAMPTZ,                  -- NULL = permanent (fingerprint hard blocks only)
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Subnet rows must always decay; only exact fingerprints may be permanent.
    CHECK (
        (signal_kind = 'subnet' AND expires_at IS NOT NULL)
        OR signal_kind = 'fingerprint'
    )
);

CREATE INDEX idx_network_bans_lookup ON network_bans (signal_kind, signal_hash);
