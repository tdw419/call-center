-- 005_virtual_cam_signals.sql
-- Blueprint §4 & §7 Phase 2: multi-signal virtual camera and video-injection
-- defenses. Persists client camera-probe telemetry (device-list/UA coherence +
-- constraint-response probes) and a per-session spoof risk score that drives
-- burst-moderation escalation.

-- 1. Per-session spoof risk score (0-100). Single weak signals raise risk and
--    accelerate sampling; only crossing the burst threshold escalates further.
ALTER TABLE sessions
    ADD COLUMN spoof_risk_score SMALLINT NOT NULL DEFAULT 0
        CHECK (spoof_risk_score BETWEEN 0 AND 100);

-- 2. Append-only client camera-probe telemetry log
CREATE TABLE camera_probe_signals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    session_id UUID NOT NULL,
    user_id UUID,
    user_agent TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT '',
    video_input_count INT NOT NULL DEFAULT 0,
    audio_input_count INT NOT NULL DEFAULT 0,
    device_labels JSONB NOT NULL DEFAULT '[]',
    has_touch BOOLEAN,
    constraint_probe JSONB,
    risk_score SMALLINT NOT NULL DEFAULT 0
        CHECK (risk_score BETWEEN 0 AND 100),
    signals JSONB NOT NULL DEFAULT '[]',
    burst_recommended BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX idx_camera_probe_signals_session
    ON camera_probe_signals (tenant_id, session_id, created_at DESC);

-- 3. Extend the incident taxonomy with the virtual-cam spoof type so the
--    analyzer can log a moderation incident when risk crosses the threshold.
ALTER TABLE moderation_incidents
    DROP CONSTRAINT moderation_incidents_incident_type_check;
ALTER TABLE moderation_incidents
    ADD CONSTRAINT moderation_incidents_incident_type_check
    CHECK (incident_type IN (
        'csam_hash_match', 'nsfw_violation', 'violence_violation',
        'borderline_review', 'virtual_cam_spoof'
    ));
