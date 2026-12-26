-- 001_init.sql (PostgreSQL 15+)
-- Core multi-tenant schema with DB-enforced tenant boundaries,
-- two-party consent, egress-row-first GDPR retention, supervisor roster, and metering.

-- 1. Tenants & billing/reaper policy knobs
CREATE TABLE tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    billing_model TEXT NOT NULL DEFAULT 'hybrid'
        CHECK (billing_model IN ('per_seat', 'per_minute', 'hybrid')),
    seat_limit INT NOT NULL DEFAULT 10 CHECK (seat_limit >= 1),
    max_missed_offers_before_offline INT NOT NULL DEFAULT 3 CHECK (max_missed_offers_before_offline >= 1),
    config JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Recording & GDPR retention policies
CREATE TABLE retention_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    recording_mode TEXT NOT NULL DEFAULT 'optional'
        CHECK (recording_mode IN ('disabled', 'optional', 'required_or_abort', 'required_fallback_text')),
    require_agent_consent BOOLEAN NOT NULL DEFAULT TRUE,
    retention_days INT NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    legal_hold_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    disclosure_version TEXT NOT NULL,
    disclosure_text TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- 3. Queues (consistent matching_mode values across all migrations)
CREATE TABLE queues (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    retention_policy_id UUID NOT NULL,
    name TEXT NOT NULL,
    matching_mode TEXT NOT NULL DEFAULT 'asymmetric_agent'
        CHECK (matching_mode IN ('asymmetric_agent', 'symmetric_random')),
    required_skills TEXT[] NOT NULL DEFAULT '{}',
    initial_mode TEXT NOT NULL DEFAULT 'chat'
        CHECK (initial_mode IN ('chat', 'audio', 'video')),
    allow_anonymous_walkin BOOLEAN NOT NULL DEFAULT FALSE,
    priority_weight INT NOT NULL DEFAULT 1,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id, retention_policy_id)
        REFERENCES retention_policies (tenant_id, id)
);

-- 4. Authenticated agents, mentors, or hosts
CREATE TABLE agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    display_name TEXT NOT NULL,
    skills TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'offline'
        CHECK (status IN ('offline', 'idle', 'reserved', 'busy')),
    max_concurrency INT NOT NULL DEFAULT 1 CHECK (max_concurrency >= 1),
    active_sessions INT NOT NULL DEFAULT 0 CHECK (active_sessions >= 0),
    missed_offers INT NOT NULL DEFAULT 0 CHECK (missed_offers >= 0),
    last_completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id)
);

-- 5. Authorized tenant supervisors (for silent QA monitoring & whisper/barge-in)
CREATE TABLE supervisors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    display_name TEXT NOT NULL,
    can_barge BOOLEAN NOT NULL DEFAULT TRUE,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id)
);

-- 6. Signed anonymous caller links (SHA-256 hashed secret; server-bound context)
CREATE TABLE caller_invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    queue_id UUID NOT NULL,
    token_hash BYTEA UNIQUE NOT NULL,
    context JSONB NOT NULL DEFAULT '{}',
    max_uses INT NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    uses_count INT NOT NULL DEFAULT 0 CHECK (uses_count >= 0),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, queue_id) REFERENCES queues (tenant_id, id)
);

-- 7. Sessions state machine (two-party consent gate, joined tracking, reservation timer)
CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    queue_id UUID NOT NULL,
    invite_id UUID REFERENCES caller_invites(id),
    requester_id UUID,
    agent_id UUID,
    state TEXT NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'matched', 'connecting', 'active', 'ended', 'abandoned')),
    priority INT NOT NULL DEFAULT 0,
    context JSONB NOT NULL DEFAULT '{}',
    room_name TEXT,
    -- Explicit two-party consent tracking
    caller_consent_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (caller_consent_status IN ('not_required', 'pending', 'granted', 'declined')),
    agent_consent_status TEXT NOT NULL DEFAULT 'not_required'
        CHECK (agent_consent_status IN ('not_required', 'pending', 'granted', 'declined')),
    consent_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (consent_status IN ('not_required', 'pending', 'granted', 'declined')),
    recording_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    video_escalated BOOLEAN NOT NULL DEFAULT FALSE,
    -- Authoritative participant tracking (non-hidden participants currently/ever joined)
    joined_participants TEXT[] NOT NULL DEFAULT '{}',
    -- Lifecycle timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    matched_at TIMESTAMPTZ,
    claimed_at TIMESTAMPTZ,
    reserved_until TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, queue_id) REFERENCES queues (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id)
);

-- 8. Append-only recording consent audit log
CREATE TABLE session_consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    actor_role TEXT NOT NULL CHECK (actor_role IN ('caller', 'agent', 'supervisor')),
    actor_identity TEXT NOT NULL,
    disclosure_version TEXT NOT NULL,
    granted BOOLEAN NOT NULL,
    ip_address INET,
    user_agent TEXT,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

-- 9. Recordings artifact lifecycle & GDPR erasure tracking
-- Row is inserted FIRST with status='starting' BEFORE LiveKit Egress is called
-- so a crash can never leave an untracked S3 artifact without expires_at.
CREATE TABLE recordings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    egress_id TEXT,
    storage_uri TEXT,
    status TEXT NOT NULL DEFAULT 'starting'
        CHECK (status IN ('starting', 'recording', 'ready', 'pending_deletion', 'deleted', 'failed')),
    duration_seconds INT,
    legal_hold BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    erasure_requested_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE UNIQUE INDEX idx_recordings_egress_id
    ON recordings (egress_id)
    WHERE egress_id IS NOT NULL;

CREATE UNIQUE INDEX idx_recordings_active_session
    ON recordings (tenant_id, session_id)
    WHERE status IN ('starting', 'recording');

-- 10. Idempotent billing / metering ledger
CREATE TABLE usage_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    session_id UUID,
    idempotency_key TEXT UNIQUE NOT NULL,
    metric TEXT NOT NULL
        CHECK (metric IN ('participant_seconds', 'recording_seconds', 'active_seat_day')),
    quantity BIGINT NOT NULL CHECK (quantity >= 0),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

-- Hot-path indexes
CREATE INDEX idx_sessions_queued
    ON sessions (tenant_id, queue_id, priority DESC, created_at ASC)
    WHERE state = 'queued';

CREATE INDEX idx_sessions_room_name
    ON sessions (room_name)
    WHERE room_name IS NOT NULL;

CREATE INDEX idx_sessions_reserved_timeout
    ON sessions (reserved_until)
    WHERE state = 'matched' AND reserved_until IS NOT NULL;

CREATE INDEX idx_agents_idle
    ON agents (tenant_id, last_completed_at ASC)
    WHERE status = 'idle';

CREATE INDEX idx_agents_skills_gin
    ON agents USING GIN (skills);

CREATE INDEX idx_recordings_expiry
    ON recordings (expires_at)
    WHERE status = 'ready' AND legal_hold = FALSE;

CREATE INDEX idx_recordings_starting_reconcile
    ON recordings (created_at)
    WHERE status = 'starting';

CREATE INDEX idx_usage_tenant_period
    ON usage_events (tenant_id, metric, occurred_at);
