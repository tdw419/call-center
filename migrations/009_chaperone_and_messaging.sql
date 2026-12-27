-- 009_chaperone_and_messaging.sql
-- Human-Curated Matchmaking + Visible Digital Chaperone Supervision
-- AND Persistent SMS / WhatsApp-Style Real-Time Messaging.

-- 1. Allow 'curated_chaperoned' queues (never auto-matched by random/asymmetric ticks)
ALTER TABLE queues
    DROP CONSTRAINT queues_matching_mode_check;
ALTER TABLE queues
    ADD CONSTRAINT queues_matching_mode_check
    CHECK (matching_mode IN ('asymmetric_agent', 'symmetric_random', 'curated_chaperoned'));

-- 2. Designated Matchmakers / Digital Chaperones
CREATE TABLE chaperones (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    display_name TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id)
);

-- 3. Persistent SMS / WhatsApp-style conversations (direct 1:1 or chaperoned 3-way)
CREATE TABLE conversations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    kind TEXT NOT NULL CHECK (kind IN ('direct', 'chaperoned')),
    direct_pair_key TEXT,
    title TEXT NOT NULL DEFAULT '',
    meeting_id UUID,
    chaperone_user_id UUID,
    chaperone_display_name TEXT,
    last_message_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_conversations_direct_pair
    ON conversations (tenant_id, direct_pair_key)
    WHERE kind = 'direct' AND direct_pair_key IS NOT NULL;

CREATE INDEX idx_conversations_tenant_recent
    ON conversations (tenant_id, last_message_at DESC NULLS LAST, created_at DESC);

CREATE TABLE conversation_members (
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    display_name TEXT NOT NULL DEFAULT 'User',
    member_role TEXT NOT NULL DEFAULT 'participant'
        CHECK (member_role IN ('participant', 'chaperone')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_read_message_id UUID,
    last_read_at TIMESTAMPTZ,
    PRIMARY KEY (conversation_id, user_id)
);

CREATE INDEX idx_conversation_members_user
    ON conversation_members (user_id, conversation_id);

CREATE TABLE messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_user_id UUID NOT NULL,
    sender_role TEXT NOT NULL DEFAULT 'participant'
        CHECK (sender_role IN ('participant', 'chaperone', 'system')),
    sender_display_name TEXT NOT NULL DEFAULT 'User',
    message_type TEXT NOT NULL DEFAULT 'text'
        CHECK (message_type IN ('text', 'chaperone_notice', 'system')),
    body TEXT NOT NULL,
    client_msg_id TEXT,
    status TEXT NOT NULL DEFAULT 'sent'
        CHECK (status IN ('sent', 'delivered', 'read')),
    flagged BOOLEAN NOT NULL DEFAULT FALSE,
    flagged_reason TEXT,
    redacted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_messages_client_idempotency
    ON messages (conversation_id, sender_user_id, client_msg_id)
    WHERE client_msg_id IS NOT NULL;

CREATE INDEX idx_messages_conversation_time
    ON messages (conversation_id, created_at ASC, id ASC);

CREATE TABLE message_receipts (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    delivered_at TIMESTAMPTZ,
    read_at TIMESTAMPTZ,
    PRIMARY KEY (message_id, user_id)
);

-- 4. Human-curated chaperoned meetings & chaperone supervision audit log
CREATE TABLE chaperoned_meetings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    chaperone_id UUID NOT NULL,
    session_a_id UUID NOT NULL,
    session_b_id UUID NOT NULL,
    user_a_id UUID NOT NULL REFERENCES public_users(id),
    user_b_id UUID NOT NULL REFERENCES public_users(id),
    room_name TEXT NOT NULL,
    conversation_id UUID REFERENCES conversations(id),
    intro_note TEXT NOT NULL DEFAULT '',
    chaperone_visible BOOLEAN NOT NULL DEFAULT TRUE,
    chaperone_joined BOOLEAN NOT NULL DEFAULT FALSE,
    chaperone_speaking BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'paused', 'ended', 'terminated_by_chaperone')),
    end_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, chaperone_id) REFERENCES chaperones (tenant_id, id),
    FOREIGN KEY (tenant_id, session_a_id) REFERENCES sessions (tenant_id, id),
    FOREIGN KEY (tenant_id, session_b_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX idx_chaperoned_meetings_sessions
    ON chaperoned_meetings (tenant_id, session_a_id, session_b_id);

CREATE INDEX idx_chaperoned_meetings_chaperone
    ON chaperoned_meetings (tenant_id, chaperone_id, status, created_at DESC);

CREATE TABLE chaperone_actions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    meeting_id UUID NOT NULL REFERENCES chaperoned_meetings(id) ON DELETE CASCADE,
    chaperone_id UUID NOT NULL,
    action_type TEXT NOT NULL
        CHECK (action_type IN (
            'pair_created', 'joined_room', 'warning_sent',
            'participant_muted', 'participant_unmuted',
            'speak_enabled', 'speak_disabled',
            'meeting_paused', 'meeting_resumed',
            'meeting_terminated', 'message_flagged'
        )),
    target_user_id UUID,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, chaperone_id) REFERENCES chaperones (tenant_id, id)
);

CREATE INDEX idx_chaperone_actions_meeting
    ON chaperone_actions (meeting_id, created_at ASC);
