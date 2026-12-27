#!/usr/bin/env python3
"""Seeds Public Random pool + Acme Corp (Company Random, Support, Onboarding, Agent, Supervisor)."""
import asyncio
import json
from pathlib import Path
import sys
from uuid import UUID

import asyncpg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from call_center.config import Settings  # noqa: E402

PUBLIC_TENANT_ID = UUID("00000000-0000-0000-0000-000000000001")
ACME_TENANT_ID = UUID("11111111-1111-1111-1111-111111111111")
ACME_AGENT_ID = UUID("22222222-2222-2222-2222-222222222222")
ACME_AGENT_USER_ID = UUID("22222222-2222-2222-2222-222222222223")
ACME_SUPERVISOR_ID = UUID("33333333-3333-3333-3333-333333333333")
ACME_SUPERVISOR_USER_ID = UUID("33333333-3333-3333-3333-333333333334")
PUBLIC_CHAPERONE_ID = UUID("44444444-4444-4444-4444-444444444444")
PUBLIC_CHAPERONE_USER_ID = UUID("44444444-4444-4444-4444-444444444445")


async def seed(database_url: str) -> dict:
    conn = await asyncpg.connect(database_url)
    try:
        async with conn.transaction():
            # 1. Public Random pool tenant
            await conn.execute(
                """
                INSERT INTO tenants (id, slug, name, tenant_type, billing_model)
                VALUES ($1, 'public-open', 'Public Random Pool', 'public_pool', 'per_minute')
                ON CONFLICT (slug) DO NOTHING
                """,
                PUBLIC_TENANT_ID,
            )
            pub_policy = await conn.fetchval(
                """
                INSERT INTO retention_policies
                  (tenant_id, name, recording_mode, require_agent_consent, retention_days,
                   disclosure_version, disclosure_text)
                VALUES ($1, 'no-recording', 'disabled', FALSE, 1, 'v1-disabled', 'Calls are not recorded.')
                ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
                RETURNING id
                """,
                PUBLIC_TENANT_ID,
            )
            await conn.execute(
                """
                INSERT INTO queues
                  (tenant_id, retention_policy_id, name, matching_mode, initial_mode,
                   repeat_cooldown_hours, prefer_different_group, join_gate_mode)
                VALUES ($1, $2, 'public-random', 'symmetric_random', 'chat', 2, FALSE, 'pre_match')
                ON CONFLICT (tenant_id, name)
                DO UPDATE SET join_gate_mode = EXCLUDED.join_gate_mode
                """,
                PUBLIC_TENANT_ID,
                pub_policy,
            )

            await conn.execute(
                """
                INSERT INTO queues
                  (tenant_id, retention_policy_id, name, matching_mode, initial_mode,
                   repeat_cooldown_hours, prefer_different_group, join_gate_mode, is_debate_queue)
                VALUES ($1, $2, 'public-debate', 'symmetric_random', 'chat', 1, FALSE, 'pre_match', TRUE)
                ON CONFLICT (tenant_id, name)
                DO UPDATE SET join_gate_mode = EXCLUDED.join_gate_mode,
                              is_debate_queue = EXCLUDED.is_debate_queue
                """,
                PUBLIC_TENANT_ID,
                pub_policy,
            )

            await conn.execute(
                """
                INSERT INTO queues
                  (tenant_id, retention_policy_id, name, matching_mode, initial_mode,
                   repeat_cooldown_hours, prefer_different_group, join_gate_mode, is_debate_queue)
                VALUES ($1, $2, 'public-chaperoned', 'curated_chaperoned', 'chat', 2, FALSE, 'pre_match', FALSE)
                ON CONFLICT (tenant_id, name)
                DO UPDATE SET matching_mode = EXCLUDED.matching_mode,
                              join_gate_mode = EXCLUDED.join_gate_mode
                """,
                PUBLIC_TENANT_ID,
                pub_policy,
            )

            await conn.execute(
                """
                INSERT INTO chaperones (id, tenant_id, user_id, display_name, bio, active)
                VALUES ($1, $2, $3, 'Jordan (Lead Matchmaker & Chaperone)',
                        'Curates thoughtful 1:1 introductions and keeps online meetings clean, respectful, and honest.',
                        TRUE)
                ON CONFLICT (tenant_id, user_id) DO NOTHING
                """,
                PUBLIC_CHAPERONE_ID,
                PUBLIC_TENANT_ID,
                PUBLIC_CHAPERONE_USER_ID,
            )

            # 2. Acme Corp company tenant
            await conn.execute(
                """
                INSERT INTO tenants
                  (id, slug, name, tenant_type, billing_model, seat_limit, max_missed_offers_before_offline)
                VALUES ($1, 'acme', 'Acme Corp', 'company', 'hybrid', 25, 3)
                ON CONFLICT (slug) DO NOTHING
                """,
                ACME_TENANT_ID,
            )

            acme_social_policy = await conn.fetchval(
                """
                INSERT INTO retention_policies
                  (tenant_id, name, recording_mode, require_agent_consent, retention_days,
                   disclosure_version, disclosure_text)
                VALUES ($1, 'watercooler-unrecorded', 'disabled', FALSE, 1, 'v1-social',
                        'Watercooler chats are never recorded.')
                ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
                RETURNING id
                """,
                ACME_TENANT_ID,
            )

            acme_support_policy = await conn.fetchval(
                """
                INSERT INTO retention_policies
                  (tenant_id, name, recording_mode, require_agent_consent, retention_days,
                   disclosure_version, disclosure_text)
                VALUES ($1, 'support-two-party-required', 'required_or_abort', TRUE, 30,
                        'v2026-01-two-party',
                        'This support call may be recorded for QA and troubleshooting (retained 30 days). Do you consent?')
                ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name
                RETURNING id
                """,
                ACME_TENANT_ID,
            )

            # Company Random (Watercooler) queue
            await conn.execute(
                """
                INSERT INTO queues
                  (tenant_id, retention_policy_id, name, matching_mode, initial_mode,
                   repeat_cooldown_hours, prefer_different_group)
                VALUES ($1, $2, 'company-random', 'symmetric_random', 'chat', 168, TRUE)
                ON CONFLICT (tenant_id, name) DO NOTHING
                """,
                ACME_TENANT_ID,
                acme_social_policy,
            )

            # Company Tech Support queue (asymmetric, starts in chat, two-party recording required)
            await conn.execute(
                """
                INSERT INTO queues
                  (tenant_id, retention_policy_id, name, matching_mode, required_skills, initial_mode)
                VALUES ($1, $2, 'tech-support', 'asymmetric_agent', ARRAY['linux', 'hardware'], 'chat')
                ON CONFLICT (tenant_id, name) DO NOTHING
                """,
                ACME_TENANT_ID,
                acme_support_policy,
            )

            # Company Agent + Supervisor
            await conn.execute(
                """
                INSERT INTO agents (id, tenant_id, user_id, display_name, skills, status, max_concurrency)
                VALUES ($1, $2, $3, 'Alex (Tier-2 Support)', ARRAY['linux', 'hardware', 'billing'], 'idle', 2)
                ON CONFLICT (tenant_id, user_id) DO NOTHING
                """,
                ACME_AGENT_ID,
                ACME_TENANT_ID,
                ACME_AGENT_USER_ID,
            )
            await conn.execute(
                """
                INSERT INTO supervisors (id, tenant_id, user_id, display_name, can_barge, active)
                VALUES ($1, $2, $3, 'Morgan (QA Lead)', TRUE, TRUE)
                ON CONFLICT (tenant_id, user_id) DO NOTHING
                """,
                ACME_SUPERVISOR_ID,
                ACME_TENANT_ID,
                ACME_SUPERVISOR_USER_ID,
            )
    finally:
        await conn.close()

    return {
        "public_tenant_id": str(PUBLIC_TENANT_ID),
        "public_chaperone_id": str(PUBLIC_CHAPERONE_ID),
        "acme_tenant_id": str(ACME_TENANT_ID),
        "acme_agent_id": str(ACME_AGENT_ID),
        "acme_supervisor_id": str(ACME_SUPERVISOR_ID),
    }


async def main() -> None:
    settings = Settings.from_env()
    info = await seed(settings.database_url)
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
