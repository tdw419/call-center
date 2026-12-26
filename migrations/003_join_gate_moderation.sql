-- 003_join_gate_moderation.sql
-- Blueprint §4 & §7 Phase 1: Pre-match / Join Gate (T=0s)
-- Adds queue-level join gate modes, session blur/gate state, NCMEC/CSAM
-- exact + perceptual hash registry, append-only moderation checks, and
-- restricted incident/evidence escalation records.

-- 1. Queue-level join gate configuration
ALTER TABLE queues
    ADD COLUMN join_gate_mode TEXT NOT NULL DEFAULT 'disabled'
        CHECK (join_gate_mode IN ('disabled', 'pre_match', 'blur_overlay'));

-- 2. Session join-gate verification & peer blur state
ALTER TABLE sessions
    ADD COLUMN join_gate_status TEXT NOT NULL DEFAULT 'not_required'
        CHECK (join_gate_status IN ('not_required', 'pending', 'passed', 'review', 'rejected')),
    ADD COLUMN join_gate_checked_at TIMESTAMPTZ,
    ADD COLUMN peer_blurred BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX idx_sessions_join_gate_queued
    ON sessions (tenant_id, queue_id, join_gate_status, created_at ASC)
    WHERE state = 'queued';

-- 3. Known CSAM hash registry (NCMEC voluntary hash-sharing + perceptual dHash)
CREATE TABLE csam_hashes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source TEXT NOT NULL DEFAULT 'ncmec_voluntary',
    sha256 BYTEA UNIQUE,
    phash BIGINT,
    notes TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (sha256 IS NOT NULL OR phash IS NOT NULL)
);

CREATE INDEX idx_csam_hashes_active_phash
    ON csam_hashes (phash)
    WHERE active = TRUE AND phash IS NOT NULL;

-- 4. Append-only moderation frame inspection log
CREATE TABLE moderation_checks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    user_id UUID,
    stage TEXT NOT NULL DEFAULT 'join_gate'
        CHECK (stage IN ('join_gate', 'periodic', 'burst_escalated', 'report_triggered')),
    provider TEXT NOT NULL,
    frame_sha256 BYTEA NOT NULL,
    frame_phash BIGINT,
    decision TEXT NOT NULL
        CHECK (decision IN ('pass', 'review', 'reject', 'csam_match')),
    nsfw_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    violence_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    matched_csam_hash_id UUID REFERENCES csam_hashes(id),
    labels JSONB NOT NULL DEFAULT '[]',
    latency_ms INT NOT NULL DEFAULT 0,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX idx_moderation_checks_session
    ON moderation_checks (tenant_id, session_id, checked_at DESC);

-- 5. Restricted evidence metadata & Trust & Safety / NCMEC escalation queue
CREATE TABLE moderation_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    check_id UUID NOT NULL REFERENCES moderation_checks(id),
    user_id UUID,
    incident_type TEXT NOT NULL
        CHECK (incident_type IN ('csam_hash_match', 'nsfw_violation', 'violence_violation', 'borderline_review')),
    severity TEXT NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium')),
    escalation_status TEXT NOT NULL
        CHECK (escalation_status IN ('pending_ncmec_report', 'pending_human_review', 'auto_enforced', 'resolved_approved', 'resolved_banned')),
    evidence_sha256 BYTEA NOT NULL,
    evidence_metadata JSONB NOT NULL DEFAULT '{}',
    enforcement_action TEXT NOT NULL DEFAULT 'none',
    reviewed_by TEXT,
    reviewed_at TIMESTAMPTZ,
    retention_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX idx_moderation_incidents_status
    ON moderation_incidents (escalation_status, created_at ASC);
