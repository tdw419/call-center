-- 004_periodic_moderation.sql
-- Blueprint §4 stages 2-4 & §7 Phase 2: Server-side periodic + adaptive frame
-- moderation. Tracks per-session sampling state so a capture worker can pull a
-- due-sample queue: trusted users sampled at 0.05 fps (20s), new/low-trust at
-- 0.5 fps (2s), client-flag / report / toxicity triggers at 1.0 fps (1s) burst.

ALTER TABLE sessions
    ADD COLUMN moderation_cadence_seconds INT,
    ADD COLUMN next_moderation_sample_at TIMESTAMPTZ,
    ADD COLUMN moderation_burst_until TIMESTAMPTZ,
    ADD COLUMN client_flag_count INT NOT NULL DEFAULT 0;

-- Hot-path index for the due-sample pull queue
CREATE INDEX idx_sessions_moderation_due
    ON sessions (next_moderation_sample_at)
    WHERE state IN ('queued', 'matched', 'connecting', 'active')
      AND next_moderation_sample_at IS NOT NULL;
