-- 002_dual_mode_roulette.sql
-- Adds Public Random vs Company Random dual-mode isolation, lightweight public
-- user/device provisioning with reputation, mutual symmetric video opt-in,
-- repeat-match cooldowns, and explicitly scoped user blocklists.

-- 1. Distinguish the isolated global public pool from private company tenants
ALTER TABLE tenants
    ADD COLUMN tenant_type TEXT NOT NULL DEFAULT 'company'
        CHECK (tenant_type IN ('public_pool', 'company'));

-- 2. Extend queues with symmetric matching controls
ALTER TABLE queues
    ADD COLUMN repeat_cooldown_hours INT NOT NULL DEFAULT 24 CHECK (repeat_cooldown_hours >= 0),
    ADD COLUMN prefer_different_group BOOLEAN NOT NULL DEFAULT FALSE;

-- 3. Symmetric peer linking, topic tags, and per-peer video opt-in
ALTER TABLE sessions
    ADD COLUMN peer_session_id UUID,
    ADD COLUMN topics TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN video_opt_in BOOLEAN NOT NULL DEFAULT FALSE,
    ADD FOREIGN KEY (tenant_id, peer_session_id) REFERENCES sessions (tenant_id, id);

-- 4. Lightweight public user / device identity + reputation / cooldown store
CREATE TABLE public_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    device_hash BYTEA UNIQUE NOT NULL,           -- SHA-256 of client device token / attestation
    display_name TEXT NOT NULL DEFAULT 'Guest',
    age_verified_18 BOOLEAN NOT NULL DEFAULT FALSE,
    reputation_score INT NOT NULL DEFAULT 100 CHECK (reputation_score BETWEEN 0 AND 100),
    strike_count INT NOT NULL DEFAULT 0 CHECK (strike_count >= 0),
    cooldown_until TIMESTAMPTZ,
    banned_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Repeat-match cooldown history (canonical user_a < user_b ordering)
CREATE TABLE match_history (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_a UUID NOT NULL,
    user_b UUID NOT NULL,
    last_matched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, user_a, user_b),
    CHECK (user_a < user_b)
);

-- 6. Explicitly scoped bidirectional safety blocklist
-- scope='global' requires tenant_id IS NULL (follows abuser across pools);
-- scope='tenant' requires tenant_id IS NOT NULL (scoped to a single workspace).
CREATE TABLE user_blocks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    blocker_id UUID NOT NULL,
    blocked_id UUID NOT NULL,
    scope TEXT NOT NULL DEFAULT 'tenant' CHECK (scope IN ('global', 'tenant')),
    tenant_id UUID REFERENCES tenants(id),
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (blocker_id != blocked_id),
    CHECK (
        (scope = 'global' AND tenant_id IS NULL)
        OR (scope = 'tenant' AND tenant_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX idx_user_blocks_unique_global
    ON user_blocks (blocker_id, blocked_id)
    WHERE scope = 'global';

CREATE UNIQUE INDEX idx_user_blocks_unique_tenant
    ON user_blocks (tenant_id, blocker_id, blocked_id)
    WHERE scope = 'tenant';

CREATE INDEX idx_sessions_symmetric_queued
    ON sessions (tenant_id, queue_id, created_at ASC)
    WHERE state = 'queued';

CREATE INDEX idx_sessions_topics_gin
    ON sessions USING GIN (topics);
