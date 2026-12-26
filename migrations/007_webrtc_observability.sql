-- 007_webrtc_observability.sql (PostgreSQL 15+)
-- r5 (Blueprint §2/§7): client WebRTC transport telemetry ingestion and
-- windowed matchmaking assignment SLO computation.

-- Client getStats()-derived transport telemetry per session participant.
-- candidate_type follows the standard RTCIceCandidateType enumeration;
-- relay rows drive the TURN relay-ratio / relay-RTT SLO windows.
CREATE TABLE webrtc_telemetry (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    session_id UUID NOT NULL,
    candidate_type TEXT NOT NULL
        CHECK (candidate_type IN ('host', 'srflx', 'prflx', 'relay')),
    transport_protocol TEXT NOT NULL
        CHECK (transport_protocol IN ('udp', 'tcp', 'tls')),
    relay_rtt_ms DOUBLE PRECISION
        CHECK (relay_rtt_ms IS NULL OR relay_rtt_ms >= 0),
    join_latency_ms DOUBLE PRECISION
        CHECK (join_latency_ms IS NULL OR join_latency_ms >= 0),
    reported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id)
);

-- Window scans for the admin SLO summary (reported_at range filter).
CREATE INDEX idx_webrtc_telemetry_window
    ON webrtc_telemetry (reported_at);

-- Fast windowed assignment SLO computation over sessions
-- (created_at range scan + matched_at latency extraction + state filter).
CREATE INDEX idx_sessions_assignment_slo
    ON sessions (created_at, matched_at, state);
