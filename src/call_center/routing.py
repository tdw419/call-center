from typing import Literal
import uuid
import asyncpg

from call_center.debate import ensure_debate_profile, pick_debate_motion


ConsentState = Literal["not_required", "pending", "granted", "declined"]


async def check_roulette_rate(
    conn: asyncpg.Connection,
    *,
    tenant_id,
    requester_id,
    max_sessions: int,
    window_seconds: int,
) -> bool:
    """Sliding-window anti-skip-spam gate (blueprint §2).

    Counts queue tickets (sessions) the requester has created inside the window.
    Because both /next and /enqueue create a session, one check throttles both
    skip-spam and ticket-ingestion floods. Returns True when under the cap.
    """
    count = await conn.fetchval(
        """
        SELECT COUNT(*) FROM sessions
        WHERE tenant_id = $1
          AND requester_id = $2
          AND created_at > NOW() - make_interval(secs => $3)
        """,
        tenant_id,
        requester_id,
        window_seconds,
    )
    return (count or 0) < max_sessions


def compute_effective_consent(
    *,
    recording_mode: str,
    require_agent_consent: bool,
    caller_status: str,
    agent_status: str,
) -> tuple[ConsentState, bool]:
    """Single source of truth for two-party recording consent gate.

    Returns (effective_consent_status, recording_enabled).
    """
    if recording_mode == "disabled":
        return "not_required", False

    if not require_agent_consent:
        if caller_status == "granted":
            return "granted", True
        if caller_status == "declined":
            return "declined", False
        return "pending", False

    # True two-party consent: both caller and agent/contractor must decide
    if caller_status == "declined" or agent_status == "declined":
        return "declined", False
    if caller_status == "granted" and agent_status == "granted":
        return "granted", True
    return "pending", False


async def run_asymmetric_match_tick(
    conn: asyncpg.Connection, *, reservation_ttl_seconds: int = 20
) -> dict | None:
    """Matches highest-priority, oldest waiting asymmetric session to longest-idle skilled agent."""
    async with conn.transaction():
        session = await conn.fetchrow(
            """
            SELECT s.id, s.tenant_id, s.queue_id, s.caller_consent_status,
                   q.required_skills, q.initial_mode,
                   rp.recording_mode, rp.require_agent_consent
            FROM sessions s
            JOIN queues q
              ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
            JOIN retention_policies rp
              ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
            WHERE s.state = 'queued'
              AND q.matching_mode = 'asymmetric_agent'
              -- Avoid cross-tenant / cross-skill head-of-line blocking
              AND EXISTS (
                  SELECT 1 FROM agents a
                  WHERE a.tenant_id = s.tenant_id
                    AND a.status = 'idle'
                    AND a.active_sessions < a.max_concurrency
                    AND a.skills @> q.required_skills
              )
            ORDER BY s.priority DESC, s.created_at ASC
            LIMIT 1
            FOR UPDATE OF s SKIP LOCKED
            """
        )
        if not session:
            return None

        agent = await conn.fetchrow(
            """
            SELECT id, user_id, display_name
            FROM agents
            WHERE tenant_id = $1
              AND status = 'idle'
              AND active_sessions < max_concurrency
              AND skills @> $2::TEXT[]
            ORDER BY last_completed_at ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
            """,
            session["tenant_id"],
            session["required_skills"],
        )
        if not agent:
            return None

        room_name = f"t_{session['tenant_id']}_s_{uuid.uuid4().hex[:12]}"
        agent_consent = (
            "pending"
            if (
                session["recording_mode"] != "disabled"
                and session["require_agent_consent"]
            )
            else "not_required"
        )
        effective_consent, recording_enabled = compute_effective_consent(
            recording_mode=session["recording_mode"],
            require_agent_consent=session["require_agent_consent"],
            caller_status=session["caller_consent_status"],
            agent_status=agent_consent,
        )

        await conn.execute(
            """
            UPDATE sessions
            SET agent_id = $1,
                state = 'matched',
                room_name = $2,
                agent_consent_status = $3,
                consent_status = $4,
                recording_enabled = $5,
                matched_at = NOW(),
                reserved_until = NOW() + make_interval(secs => $6)
            WHERE tenant_id = $7 AND id = $8
            """,
            agent["id"],
            room_name,
            agent_consent,
            effective_consent,
            recording_enabled,
            reservation_ttl_seconds,
            session["tenant_id"],
            session["id"],
        )

        await conn.execute(
            """
            UPDATE agents
            SET status = 'reserved',
                active_sessions = active_sessions + 1
            WHERE tenant_id = $1 AND id = $2
            """,
            session["tenant_id"],
            agent["id"],
        )

    return {
        "mode": "asymmetric_agent",
        "tenant_id": str(session["tenant_id"]),
        "session_id": str(session["id"]),
        "agent_id": str(agent["id"]),
        "room_name": room_name,
    }


async def run_symmetric_match_tick(
    conn: asyncpg.Connection, *, reservation_ttl_seconds: int = 20
) -> dict | None:
    """Pairs two queued users in the same symmetric queue (Public Random, Debate Ladder, or Company Random)."""
    async with conn.transaction():
        s1 = await conn.fetchrow(
            """
            SELECT s.id, s.tenant_id, s.queue_id, s.requester_id, s.topics,
                   s.join_gate_status, s.challenge_up,
                   s.context->>'department' AS department,
                   s.context->>'motion' AS requested_motion,
                   q.repeat_cooldown_hours, q.prefer_different_group,
                   q.join_gate_mode, q.is_debate_queue,
                   COALESCE(dp.points, 0) AS debate_points,
                   COALESCE(dp.level, 1) AS debate_level
            FROM sessions s
            JOIN queues q
              ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
            LEFT JOIN debate_profiles dp
              ON dp.user_id = s.requester_id
            WHERE s.state = 'queued'
              AND q.matching_mode = 'symmetric_random'
              AND s.requester_id IS NOT NULL
              AND s.join_gate_status NOT IN ('review', 'rejected')
              AND (q.join_gate_mode != 'pre_match' OR s.join_gate_status = 'passed')
              -- Avoid head-of-line blocking from lone waiters in other tenants/queues
              AND EXISTS (
                  SELECT 1 FROM sessions cand
                  WHERE cand.tenant_id = s.tenant_id
                    AND cand.queue_id = s.queue_id
                    AND cand.state = 'queued'
                    AND cand.id != s.id
                    AND cand.requester_id IS NOT NULL
                    AND cand.requester_id != s.requester_id
                    AND cand.join_gate_status NOT IN ('review', 'rejected')
                    AND (q.join_gate_mode != 'pre_match' OR cand.join_gate_status = 'passed')
                    AND NOT EXISTS (
                        SELECT 1 FROM user_blocks b
                        WHERE (
                            (b.scope = 'global')
                            OR (b.scope = 'tenant' AND b.tenant_id = s.tenant_id)
                        )
                        AND (
                            (b.blocker_id = s.requester_id AND b.blocked_id = cand.requester_id)
                            OR (b.blocker_id = cand.requester_id AND b.blocked_id = s.requester_id)
                        )
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM match_history mh
                        WHERE mh.tenant_id = s.tenant_id
                          AND mh.user_a = LEAST(s.requester_id, cand.requester_id)
                          AND mh.user_b = GREATEST(s.requester_id, cand.requester_id)
                          AND mh.last_matched_at > NOW() - make_interval(hours => q.repeat_cooldown_hours)
                    )
              )
            ORDER BY s.created_at ASC
            LIMIT 1
            FOR UPDATE OF s SKIP LOCKED
            """
        )
        if not s1:
            return None

        s2 = await conn.fetchrow(
            """
            SELECT s2.id, s2.requester_id, s2.context, s2.topics,
                   s2.join_gate_status, s2.challenge_up,
                   s2.context->>'motion' AS requested_motion,
                   COALESCE(dp2.points, 0) AS debate_points,
                   COALESCE(dp2.level, 1) AS debate_level
            FROM sessions s2
            LEFT JOIN debate_profiles dp2
              ON dp2.user_id = s2.requester_id
            WHERE s2.tenant_id = $1
              AND s2.queue_id = $2
              AND s2.state = 'queued'
              AND s2.id != $3
              AND s2.requester_id IS NOT NULL
              AND s2.requester_id != $4
              AND s2.join_gate_status NOT IN ('review', 'rejected')
              AND ($9 != 'pre_match' OR s2.join_gate_status = 'passed')
              -- Respect both global blocks and blocks scoped to this tenant
              AND NOT EXISTS (
                  SELECT 1 FROM user_blocks b
                  WHERE (
                      (b.scope = 'global')
                      OR (b.scope = 'tenant' AND b.tenant_id = $1)
                  )
                  AND (
                      (b.blocker_id = $4 AND b.blocked_id = s2.requester_id)
                      OR (b.blocker_id = s2.requester_id AND b.blocked_id = $4)
                  )
              )
              -- Respect repeat-match cooldown
              AND NOT EXISTS (
                  SELECT 1 FROM match_history mh
                  WHERE mh.tenant_id = $1
                    AND mh.user_a = LEAST($4, s2.requester_id)
                    AND mh.user_b = GREATEST($4, s2.requester_id)
                    AND mh.last_matched_at > NOW() - make_interval(hours => $5)
              )
            ORDER BY
              -- Debate ladder punch-up: when s1 won their last debate (challenge_up),
              -- prioritize opponents with strictly higher points / next level first!
              CASE
                WHEN $10 AND $11 THEN (COALESCE(dp2.points, 0) > $12)::INT
                ELSE 0
              END DESC,
              CASE
                WHEN $10 AND $11 AND COALESCE(dp2.points, 0) > $12
                  THEN -ABS(COALESCE(dp2.points, 0) - ($12 + 50))
                WHEN $10 AND $11
                  THEN COALESCE(dp2.points, 0)
                WHEN $10
                  THEN -ABS(COALESCE(dp2.points, 0) - $12)
                WHEN $6
                  THEN (s2.context->>'department' IS DISTINCT FROM $7)::INT
                ELSE COALESCE(array_length(ARRAY(
                    SELECT unnest(s2.topics) INTERSECT SELECT unnest($8::TEXT[])
                ), 1), 0)
              END DESC,
              COALESCE(array_length(ARRAY(
                  SELECT unnest(s2.topics) INTERSECT SELECT unnest($8::TEXT[])
              ), 1), 0) DESC,
              s2.created_at ASC
            LIMIT 1
            FOR UPDATE OF s2 SKIP LOCKED
            """,
            s1["tenant_id"],
            s1["queue_id"],
            s1["id"],
            s1["requester_id"],
            s1["repeat_cooldown_hours"],
            s1["prefer_different_group"],
            s1["department"],
            s1["topics"],
            s1["join_gate_mode"],
            s1["is_debate_queue"],
            s1["challenge_up"],
            s1["debate_points"],
        )
        if not s2:
            return None

        room_name = f"t_{s1['tenant_id']}_p_{uuid.uuid4().hex[:12]}"
        peer_blurred = (
            s1["join_gate_mode"] != "disabled"
            and not (
                s1["join_gate_status"] == "passed"
                and s2["join_gate_status"] == "passed"
            )
        )

        await conn.execute(
            """
            UPDATE sessions
            SET state = 'matched',
                room_name = $1,
                peer_session_id = CASE WHEN id = $2 THEN $3 ELSE $2 END,
                peer_blurred = $6,
                matched_at = NOW(),
                reserved_until = NOW() + make_interval(secs => $4)
            WHERE tenant_id = $5 AND id IN ($2, $3)
            """,
            room_name,
            s1["id"],
            s2["id"],
            reservation_ttl_seconds,
            s1["tenant_id"],
            peer_blurred,
        )

        await conn.execute(
            """
            INSERT INTO match_history (tenant_id, user_a, user_b, last_matched_at)
            VALUES ($1, LEAST($2::UUID, $3::UUID), GREATEST($2::UUID, $3::UUID), NOW())
            ON CONFLICT (tenant_id, user_a, user_b)
            DO UPDATE SET last_matched_at = EXCLUDED.last_matched_at
            """,
            s1["tenant_id"],
            s1["requester_id"],
            s2["requester_id"],
        )

        debate_info: dict | None = None
        if s1["is_debate_queue"]:
            p1 = await ensure_debate_profile(conn, s1["requester_id"])
            p2 = await ensure_debate_profile(conn, s2["requester_id"])
            req_motion = s1["requested_motion"] or s2["requested_motion"]
            topic, motion = pick_debate_motion(
                list(s1["topics"] or []),
                list(s2["topics"] or []),
                requested_motion=req_motion,
                seed_int=uuid.uuid4().int,
            )
            match_id = await conn.fetchval(
                """
                INSERT INTO debate_matches (
                    tenant_id, room_name, topic, motion,
                    pro_session_id, con_session_id,
                    pro_user_id, con_user_id,
                    pro_starting_points, con_starting_points,
                    pro_starting_level, con_starting_level
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                RETURNING id
                """,
                s1["tenant_id"],
                room_name,
                topic,
                motion,
                s1["id"],
                s2["id"],
                s1["requester_id"],
                s2["requester_id"],
                p1["points"],
                p2["points"],
                p1["level"],
                p2["level"],
            )
            # Consume challenge_up_active flag once the winner's punch-up match is assigned
            if s1["challenge_up"]:
                await conn.execute(
                    "UPDATE debate_profiles SET challenge_up_active = FALSE WHERE user_id = $1",
                    s1["requester_id"],
                )
            if s2["challenge_up"]:
                await conn.execute(
                    "UPDATE debate_profiles SET challenge_up_active = FALSE WHERE user_id = $1",
                    s2["requester_id"],
                )
            debate_info = {
                "debate_match_id": str(match_id),
                "topic": topic,
                "motion": motion,
                "pro_session_id": str(s1["id"]),
                "con_session_id": str(s2["id"]),
            }

    result = {
        "mode": "symmetric_random",
        "tenant_id": str(s1["tenant_id"]),
        "session_a": str(s1["id"]),
        "session_b": str(s2["id"]),
        "room_name": room_name,
        "peer_blurred": peer_blurred,
    }
    if debate_info is not None:
        result.update(debate_info)
    return result


async def reap_expired_reservations(conn: asyncpg.Connection) -> dict[str, int]:
    """Reaps ghosted reservations for BOTH asymmetric and symmetric sessions."""
    reaped_asymmetric = 0
    abandoned_symmetric = 0
    rescued_symmetric = 0

    async with conn.transaction():
        # A. Asymmetric ghosted offers: return caller to queue (preserving created_at)
        # and apply tenant policy knob max_missed_offers_before_offline.
        asym_rows = await conn.fetch(
            """
            SELECT s.id, s.tenant_id, s.agent_id, s.caller_consent_status,
                   t.max_missed_offers_before_offline
            FROM sessions s
            JOIN tenants t ON t.id = s.tenant_id
            WHERE s.state = 'matched'
              AND s.reserved_until IS NOT NULL
              AND s.reserved_until < NOW()
              AND s.peer_session_id IS NULL
            FOR UPDATE OF s SKIP LOCKED
            """
        )
        for row in asym_rows:
            await conn.execute(
                """
                UPDATE sessions
                SET state = 'queued',
                    agent_id = NULL,
                    room_name = NULL,
                    matched_at = NULL,
                    reserved_until = NULL,
                    agent_consent_status = 'not_required',
                    consent_status = caller_consent_status,
                    recording_enabled = FALSE
                WHERE tenant_id = $1 AND id = $2
                """,
                row["tenant_id"],
                row["id"],
            )
            if row["agent_id"]:
                await conn.execute(
                    """
                    UPDATE agents
                    SET active_sessions = GREATEST(active_sessions - 1, 0),
                        missed_offers = missed_offers + 1,
                        status = CASE
                            WHEN missed_offers + 1 >= $3 THEN 'offline'
                            WHEN GREATEST(active_sessions - 1, 0) = 0 THEN 'idle'
                            ELSE status
                        END
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    row["tenant_id"],
                    row["agent_id"],
                    row["max_missed_offers_before_offline"],
                )
            reaped_asymmetric += 1

        # B. Symmetric ghosted peers:
        # Ghosted peer (still state='matched' past reserved_until) -> 'abandoned'.
        # If its partner already claimed (state='connecting'), rescue partner back to 'queued'
        # preserving original created_at so they don't get stranded in an empty room.
        sym_ghosts = await conn.fetch(
            """
            SELECT id, tenant_id, peer_session_id
            FROM sessions
            WHERE state = 'matched'
              AND reserved_until IS NOT NULL
              AND reserved_until < NOW()
              AND peer_session_id IS NOT NULL
            ORDER BY id
            FOR UPDATE SKIP LOCKED
            """
        )
        ghost_ids = {row["id"] for row in sym_ghosts}

        for row in sym_ghosts:
            await conn.execute(
                """
                UPDATE sessions
                SET state = 'abandoned',
                    peer_session_id = NULL,
                    room_name = NULL,
                    reserved_until = NULL,
                    ended_at = NOW()
                WHERE tenant_id = $1 AND id = $2
                """,
                row["tenant_id"],
                row["id"],
            )
            abandoned_symmetric += 1

            partner_id = row["peer_session_id"]
            if partner_id and partner_id not in ghost_ids:
                rescued = await conn.fetchval(
                    """
                    UPDATE sessions
                    SET state = 'queued',
                        peer_session_id = NULL,
                        room_name = NULL,
                        matched_at = NULL,
                        claimed_at = NULL,
                        reserved_until = NULL,
                        video_opt_in = FALSE,
                        video_escalated = FALSE,
                        peer_blurred = (join_gate_status != 'not_required')
                    WHERE tenant_id = $1
                      AND id = $2
                      AND state IN ('matched', 'connecting')
                    RETURNING id
                    """,
                    row["tenant_id"],
                    partner_id,
                )
                if rescued:
                    rescued_symmetric += 1

    return {
        "reaped_asymmetric": reaped_asymmetric,
        "abandoned_symmetric": abandoned_symmetric,
        "rescued_symmetric": rescued_symmetric,
    }
