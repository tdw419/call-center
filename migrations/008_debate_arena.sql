-- 008_debate_arena.sql
-- Ranked 1:1 Debate Arena & Ladder:
--   - public-debate symmetric queue with ladder matchmaking ("challenge next level / higher points")
--   - persistent debate_profiles (points, level, W/L/D, streak, challenge_up_active)
--   - structured debate_matches + debate_arguments with concession & pluggable AI Judge scoring

-- 1. Mark debate queues and punch-up challenge tickets
ALTER TABLE queues
    ADD COLUMN is_debate_queue BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE sessions
    ADD COLUMN challenge_up BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Persistent debater rating & ladder progression
CREATE TABLE debate_profiles (
    user_id UUID PRIMARY KEY REFERENCES public_users(id) ON DELETE CASCADE,
    points INT NOT NULL DEFAULT 0 CHECK (points >= 0),
    level INT NOT NULL DEFAULT 1 CHECK (level BETWEEN 1 AND 5),
    wins INT NOT NULL DEFAULT 0 CHECK (wins >= 0),
    losses INT NOT NULL DEFAULT 0 CHECK (losses >= 0),
    draws INT NOT NULL DEFAULT 0 CHECK (draws >= 0),
    win_streak INT NOT NULL DEFAULT 0 CHECK (win_streak >= 0),
    best_streak INT NOT NULL DEFAULT 0 CHECK (best_streak >= 0),
    challenge_up_active BOOLEAN NOT NULL DEFAULT FALSE,
    last_opponent_points INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_debate_profiles_leaderboard
    ON debate_profiles (points DESC, wins DESC, updated_at ASC);

-- 3. Structured 1:1 debate matches paired from symmetric debate queues
CREATE TABLE debate_matches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    room_name TEXT NOT NULL,
    topic TEXT NOT NULL DEFAULT 'general',
    motion TEXT NOT NULL,
    pro_session_id UUID NOT NULL,
    con_session_id UUID NOT NULL,
    pro_user_id UUID NOT NULL REFERENCES public_users(id),
    con_user_id UUID NOT NULL REFERENCES public_users(id),
    pro_starting_points INT NOT NULL DEFAULT 0,
    con_starting_points INT NOT NULL DEFAULT 0,
    pro_starting_level INT NOT NULL DEFAULT 1,
    con_starting_level INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'judging', 'completed', 'abandoned')),
    max_rounds INT NOT NULL DEFAULT 3 CHECK (max_rounds BETWEEN 1 AND 5),
    winner_side TEXT CHECK (winner_side IN ('pro', 'con', 'draw')),
    winner_user_id UUID REFERENCES public_users(id),
    resolution_type TEXT CHECK (resolution_type IN ('concession', 'ai_judge', 'draw')),
    pro_score INT CHECK (pro_score BETWEEN 0 AND 100),
    con_score INT CHECK (con_score BETWEEN 0 AND 100),
    pro_points_delta INT NOT NULL DEFAULT 0,
    con_points_delta INT NOT NULL DEFAULT 0,
    judge_provider TEXT,
    judge_feedback JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, pro_session_id) REFERENCES sessions (tenant_id, id),
    FOREIGN KEY (tenant_id, con_session_id) REFERENCES sessions (tenant_id, id)
);

CREATE INDEX idx_debate_matches_pro_session
    ON debate_matches (tenant_id, pro_session_id);

CREATE INDEX idx_debate_matches_con_session
    ON debate_matches (tenant_id, con_session_id);

-- 4. Per-round debate arguments submitted for AI Judge scoring & coaching
CREATE TABLE debate_arguments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    match_id UUID NOT NULL REFERENCES debate_matches(id) ON DELETE CASCADE,
    session_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public_users(id),
    side TEXT NOT NULL CHECK (side IN ('pro', 'con')),
    round_number INT NOT NULL CHECK (round_number >= 1),
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (match_id, side, round_number)
);

CREATE INDEX idx_debate_arguments_match
    ON debate_arguments (match_id, round_number ASC, created_at ASC);
