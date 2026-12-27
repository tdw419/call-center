"""End-to-end and unit tests for the Ranked 1:1 Debate Arena & Ladder."""

import base64
import json
import os
from pathlib import Path
import struct
import sys
import uuid
import zlib

import asyncpg
import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from call_center.app import create_app  # noqa: E402
from call_center.config import Settings  # noqa: E402
from call_center.debate import (  # noqa: E402
    OpenAICompatibleDebateJudge,
    compute_match_points_delta,
    level_for_points,
)
from call_center.livekit_client import LiveKitGateway  # noqa: E402
from call_center.moderation import ModerationGateway, StubFrameClassifier  # noqa: E402
from migrate import apply_migrations  # noqa: E402
from seed import seed  # noqa: E402

TEST_DB_URL = os.environ.get(
    "DATABASE_URL", "postgresql:///call_center?host=/var/run/postgresql"
)
ADMIN_HEADERS = {"X-Admin-API-Key": "dev-admin-api-key"}


class SpyLiveKit(LiveKitGateway):
    def __init__(self, url: str, api_key: str, api_secret: str) -> None:
        super().__init__(url, api_key, api_secret)
        self.deleted_rooms: list[str] = []

    async def delete_room(self, *, room_name: str) -> None:
        self.deleted_rooms.append(room_name)


def _clean_png_b64(seed_byte: int = 12) -> str:
    w, h = 8, 8
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(((x * 24 + seed_byte) & 0xFF, (y * 24 + 40) & 0xFF, 160))

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )
    return base64.b64encode(png).decode("ascii")


@pytest.fixture
async def debate_env():
    settings = Settings(
        database_url=TEST_DB_URL,
        app_jwt_secret="test-secret-key-32-bytes-minimum-123456",
        admin_api_key="dev-admin-api-key",
        livekit_url="ws://localhost:7880",
        livekit_api_key="devkey",
        livekit_api_secret="devsecret_must_be_at_least_32_characters_long",
        s3_recording_bucket="test-bucket",
        run_background_worker=False,
    )
    await apply_migrations(TEST_DB_URL)

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            """
            TRUNCATE csam_hashes, usage_events, webrtc_telemetry, recordings,
                     session_consents, sessions,
                     caller_invites, match_history, user_blocks, public_users,
                     public_user_signals, network_bans, device_challenges,
                     supervisors, agents, queues, retention_policies, tenants
            CASCADE
            """
        )
    finally:
        await conn.close()

    await seed(TEST_DB_URL)
    spy_lk = SpyLiveKit(settings.livekit_url, settings.livekit_api_key, settings.livekit_api_secret)
    mod_gw = ModerationGateway(classifier=StubFrameClassifier())
    app = create_app(settings=settings, livekit_gateway=spy_lk, moderation_gateway=mod_gw)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, spy_lk, settings


async def _register_debater(client: httpx.AsyncClient, device: str, name: str) -> dict:
    resp = await client.post(
        "/v1/public/register",
        json={"device_token": device, "display_name": name, "age_verified_18": True},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _enqueue_and_clear_gate(
    client: httpx.AsyncClient,
    access_token: str,
    *,
    topics: list[str] | None = None,
    motion: str | None = None,
    challenge_higher: bool = False,
) -> dict:
    payload: dict = {"topics": topics or ["technology"], "challenge_higher": challenge_higher}
    if motion:
        payload["motion"] = motion
    enq = await client.post(
        "/v1/debate/enqueue",
        headers={"Authorization": f"Bearer {access_token}"},
        json=payload,
    )
    assert enq.status_code == 200, enq.text
    data = enq.json()

    gate = await client.post(
        f"/v1/sessions/{data['session_id']}/join-gate",
        headers={"Authorization": f"Bearer {data['session_token']}"},
        json={"frame_b64": _clean_png_b64(), "content_type": "image/png"},
    )
    assert gate.status_code == 200 and gate.json()["join_gate_status"] == "passed", gate.text
    return data


async def test_debate_full_match_ai_judge_awards_points_and_unlocks_challenge_up(debate_env):
    client, _spy_lk, _settings = debate_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    alice = await _register_debater(client, "debate-alice-0001", "Alice")
    bob = await _register_debater(client, "debate-bob-0002", "Bob")

    ea = await _enqueue_and_clear_gate(client, alice["access_token"], topics=["technology"])
    eb = await _enqueue_and_clear_gate(client, bob["access_token"], topics=["technology"])

    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick is not None
    assert tick["debate_match_id"]
    assert tick["topic"] == "technology"

    # Both debaters inspect their match state
    ma = (
        await client.get(
            f"/v1/debate/matches/by-session/{ea['session_id']}",
            headers=H(ea["session_token"]),
        )
    ).json()
    mb = (
        await client.get(
            f"/v1/debate/matches/by-session/{eb['session_id']}",
            headers=H(eb["session_token"]),
        )
    ).json()
    assert ma["match_id"] == mb["match_id"] == tick["debate_match_id"]
    assert {ma["your_side"], mb["your_side"]} == {"pro", "con"}
    assert ma["opponent_display_name"] == "Bob"

    # Judging with zero arguments must return 400
    empty_judge = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/judge",
        headers=H(ea["session_token"]),
    )
    assert empty_judge.status_code == 400

    # PRO (Alice) submits structured, evidence-backed argument + direct rebuttal
    pro_enq = ea if ma["your_side"] == "pro" else eb
    con_enq = eb if ma["your_side"] == "pro" else ea
    pro_user = alice if ma["your_side"] == "pro" else bob
    con_user = bob if ma["your_side"] == "pro" else alice

    r1_pro = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/arguments",
        headers=H(pro_enq["session_token"]),
        json={
            "round_number": 1,
            "body": (
                "Open-weight AI models accelerate safety research because independent researchers "
                "can audit weights and publish empirical benchmarks. Historically, open cryptography "
                "standards became stronger precisely through public scrutiny rather than secrecy."
            ),
        },
    )
    assert r1_pro.status_code == 200

    r1_con = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/arguments",
        headers=H(con_enq["session_token"]),
        json={"round_number": 1, "body": "Closed models are safer."},
    )
    assert r1_con.status_code == 200

    r2_pro = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/arguments",
        headers=H(pro_enq["session_token"]),
        json={
            "round_number": 2,
            "body": (
                "However, my opponent overlooks that closed models concentrate systemic risk in a "
                "few firms. Even if misuse exists, data shows transparent evaluation patches flaws faster."
            ),
        },
    )
    assert r2_pro.status_code == 200

    verdict = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/judge",
        headers=H(pro_enq["session_token"]),
    )
    assert verdict.status_code == 200, verdict.text
    v = verdict.json()
    assert v["winner_side"] == "pro"
    assert v["winner_user_id"] == pro_user["user_id"]
    assert v["pro_score"] > v["con_score"]
    assert v["pro_points_delta"] == 25
    assert v["challenge_next_level_unlocked"] is True
    assert "feedback_pro" in v["judge_feedback"] and "feedback_con" in v["judge_feedback"]

    # Double judging is rejected cleanly (409)
    dup = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/judge",
        headers=H(pro_enq["session_token"]),
    )
    assert dup.status_code == 409

    # Loser cannot call /challenge-next (403)
    loser_climb = await client.post(
        f"/v1/debate/matches/{ma['match_id']}/challenge-next",
        headers=H(con_enq["session_token"]),
        json={},
    )
    assert loser_climb.status_code == 403

    # Profiles reflect updated points + winner's challenge_up_active flag
    pro_prof = (await client.get("/v1/debate/profile", headers=H(pro_user["access_token"]))).json()
    con_prof = (await client.get("/v1/debate/profile", headers=H(con_user["access_token"]))).json()
    assert pro_prof["points"] == 25 and pro_prof["wins"] == 1 and pro_prof["challenge_up_active"] is True
    assert con_prof["points"] == 0 and con_prof["losses"] == 1 and con_prof["challenge_up_active"] is False


async def test_debate_winner_challenges_next_level_and_earns_upset_bonus(debate_env):
    client, spy_lk, _settings = debate_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    # 1) Alice beats Bob via concession -> Alice has 25 pts + challenge_up_active=True
    alice = await _register_debater(client, "ladder-alice-01", "Alice")
    bob = await _register_debater(client, "ladder-bob-02", "Bob")

    ea = await _enqueue_and_clear_gate(client, alice["access_token"], topics=["economics"])
    eb = await _enqueue_and_clear_gate(client, bob["access_token"], topics=["economics"])
    tick1 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    match1_id = tick1["debate_match_id"]
    room1 = tick1["room_name"]

    concede = await client.post(
        f"/v1/debate/matches/{match1_id}/concede",
        headers=H(eb["session_token"]),
    )
    assert concede.status_code == 200
    assert concede.json()["winner_user_id"] == alice["user_id"]

    # 2) Seed 3 waiting debaters at distinct ladder tiers:
    #    - Rookie (0 pts, Level 1)
    #    - Contender (120 pts, Level 2 — closest next level up for Alice!)
    #    - Grandmaster (1200 pts, Level 5)
    rookie = await _register_debater(client, "ladder-rookie-03", "Rookie")
    contender = await _register_debater(client, "ladder-contender-04", "Contender")
    gm = await _register_debater(client, "ladder-gm-05", "Grandmaster")

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        for uid, pts, lvl in [
            (rookie["user_id"], 0, 1),
            (contender["user_id"], 120, 2),
            (gm["user_id"], 1200, 5),
        ]:
            await conn.execute(
                """
                INSERT INTO debate_profiles (user_id, points, level)
                VALUES ($1, $2, $3)
                ON CONFLICT (user_id) DO UPDATE SET points = EXCLUDED.points, level = EXCLUDED.level
                """,
                uuid.UUID(uid),
                pts,
                lvl,
            )
    finally:
        await conn.close()

    # Winner clicks "Challenge Next Level" FIRST so Alice is s1 in the queue (challenge_up=True)
    climb = await client.post(
        f"/v1/debate/matches/{match1_id}/challenge-next",
        headers=H(ea["session_token"]),
        json={"topics": ["economics"]},
    )
    assert climb.status_code == 200, climb.text
    climb_data = climb.json()
    assert climb_data["challenge_up"] is True
    assert room1 in spy_lk.deleted_rooms

    # Pass fresh join gate for Alice's new challenge-up session
    g_alice = await client.post(
        f"/v1/sessions/{climb_data['new_session_id']}/join-gate",
        headers=H(climb_data["session_token"]),
        json={"frame_b64": _clean_png_b64(33), "content_type": "image/png"},
    )
    assert g_alice.status_code == 200

    # Rookie enqueues BEFORE Contender and Grandmaster to prove ladder prioritizes higher points over FIFO!
    _e_rookie = await _enqueue_and_clear_gate(client, rookie["access_token"], topics=["economics"])
    e_contender = await _enqueue_and_clear_gate(client, contender["access_token"], topics=["economics"])
    _e_gm = await _enqueue_and_clear_gate(client, gm["access_token"], topics=["economics"])

    tick2 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick2 is not None
    paired_sessions = {tick2["session_a"], tick2["session_b"]}
    # Alice MUST be paired with the Level-2 Contender (120 pts), NOT the 0-pt Rookie or 1200-pt GM!
    assert paired_sessions == {climb_data["new_session_id"], e_contender["session_id"]}

    # Verify Alice's match view shows her higher-level opponent
    m2 = (
        await client.get(
            f"/v1/debate/matches/by-session/{climb_data['new_session_id']}",
            headers=H(climb_data["session_token"]),
        )
    ).json()
    assert m2["opponent_display_name"] == "Contender"
    assert m2["opponent_starting_level"] == 2
    assert m2["opponent_starting_points"] == 120

    # Alice beats Contender -> earns base +25 + upset bonus + streak bonus!
    win2 = (
        await client.post(
            f"/v1/debate/matches/{m2['match_id']}/concede",
            headers=H(e_contender["session_token"]),
        )
    ).json()
    # winner_points=25, loser_points=120 -> upset = min(25, (95//20)+5)=9, streak=2 -> +5 => +39 pts!
    expected_delta, _ = compute_match_points_delta(
        winner_points=25, loser_points=120, winner_new_streak=2
    )
    assert expected_delta == 39
    alice_delta = win2["pro_points_delta"] if m2["your_side"] == "pro" else win2["con_points_delta"]
    assert alice_delta == expected_delta

    # Leaderboard ranks Grandmaster > Contender > Alice > Rookie/Bob
    lb = (await client.get("/v1/debate/leaderboard")).json()["leaderboard"]
    assert lb[0]["display_name"] == "Grandmaster" and lb[0]["level"] == 5
    names_in_order = [row["display_name"] for row in lb[:3]]
    assert names_in_order == ["Grandmaster", "Contender", "Alice"]
    assert lb[2]["points"] == 25 + expected_delta


async def test_openai_compatible_debate_judge_adapter_and_level_thresholds():
    assert level_for_points(0) == 1
    assert level_for_points(100) == 2
    assert level_for_points(250) == 3
    assert level_for_points(500) == 4
    assert level_for_points(1000) == 5

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-judge-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"] == "test-judge-model"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "winner_side": "con",
                                    "pro_score": 71,
                                    "con_score": 88,
                                    "rubric": {
                                        "pro": {"clarity": 19, "evidence": 20, "rebuttal": 14, "civility": 18},
                                        "con": {"clarity": 23, "evidence": 25, "rebuttal": 21, "civility": 19},
                                    },
                                    "feedback_pro": "Quantify tradeoffs more directly.",
                                    "feedback_con": "Excellent counter-examples and structured rebuttal.",
                                    "reasoning": "CON systematically dismantled PRO's core premise.",
                                }
                            )
                        }
                    }
                ]
            },
        )

    judge = OpenAICompatibleDebateJudge(
        api_url="https://judge.internal/v1/chat/completions",
        api_key="test-judge-key",
        model="test-judge-model",
        transport=httpx.MockTransport(handler),
    )
    verdict = await judge.judge(
        motion="Remote work strengthens innovation.",
        pro_arguments=[{"round_number": 1, "body": "Deep focus boosts output."}],
        con_arguments=[{"round_number": 1, "body": "Spontaneous collaboration drives breakthroughs."}],
    )
    assert verdict.winner_side == "con"
    assert verdict.con_score == 88
    assert verdict.pro_score == 71
    assert verdict.provider == "openai_compat_judge"
