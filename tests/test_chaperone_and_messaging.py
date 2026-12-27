"""End-to-end tests for Human-Curated Matchmaking + Visible Digital Chaperone
and Persistent SMS / WhatsApp-Style Messaging (REST + WebSocket).
"""

import base64
import os
from pathlib import Path
import struct
import sys
import uuid
import zlib

import asyncpg
import httpx
import jwt
import pytest
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from call_center.app import create_app  # noqa: E402
from call_center.config import Settings  # noqa: E402
from call_center.livekit_client import LiveKitGateway  # noqa: E402
from call_center.moderation import ModerationGateway, StubFrameClassifier  # noqa: E402
from migrate import apply_migrations  # noqa: E402
from seed import PUBLIC_CHAPERONE_ID, PUBLIC_TENANT_ID, seed  # noqa: E402

TEST_DB_URL = os.environ.get(
    "DATABASE_URL", "postgresql:///call_center?host=/var/run/postgresql"
)
ADMIN_HEADERS = {"X-Admin-API-Key": "dev-admin-api-key"}


class SpyLiveKit(LiveKitGateway):
    def __init__(self, url: str, api_key: str, api_secret: str) -> None:
        super().__init__(url, api_key, api_secret)
        self.permission_updates: list[dict] = []
        self.deleted_rooms: list[str] = []

    async def update_participant_permissions(
        self,
        *,
        room_name: str,
        identity: str,
        can_publish: bool,
        can_subscribe: bool = True,
        can_publish_data: bool = True,
        can_publish_sources: list[str] | None = None,
        hidden: bool = False,
    ) -> None:
        self.permission_updates.append(
            {
                "room_name": room_name,
                "identity": identity,
                "can_publish": can_publish,
                "can_subscribe": can_subscribe,
                "can_publish_data": can_publish_data,
                "can_publish_sources": can_publish_sources,
                "hidden": hidden,
            }
        )

    async def delete_room(self, *, room_name: str) -> None:
        self.deleted_rooms.append(room_name)


def _clean_png_b64(seed_byte: int = 21) -> str:
    w, h = 8, 8
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(((x * 24 + seed_byte) & 0xFF, (y * 24 + 40) & 0xFF, 150))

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


async def _reset_db():
    await apply_migrations(TEST_DB_URL)
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            """
            TRUNCATE chaperones, conversations, csam_hashes, usage_events,
                     webrtc_telemetry, recordings, session_consents, sessions,
                     caller_invites, match_history, user_blocks, public_users,
                     public_user_signals, network_bans, device_challenges,
                     supervisors, agents, queues, retention_policies, tenants
            CASCADE
            """
        )
    finally:
        await conn.close()
    await seed(TEST_DB_URL)


@pytest.fixture
async def chap_env():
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
    await _reset_db()
    spy_lk = SpyLiveKit(settings.livekit_url, settings.livekit_api_key, settings.livekit_api_secret)
    mod_gw = ModerationGateway(classifier=StubFrameClassifier())
    app = create_app(settings=settings, livekit_gateway=spy_lk, moderation_gateway=mod_gw)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, spy_lk, settings


async def _register(client: httpx.AsyncClient, dev: str, name: str) -> dict:
    r = await client.post(
        "/v1/public/register",
        json={"device_token": dev, "display_name": name, "age_verified_18": True},
    )
    assert r.status_code == 200, r.text
    return r.json()


async def _join_chaperoned_lobby(
    client: httpx.AsyncClient,
    access_token: str,
    *,
    topics: list[str],
    intent: str,
    bio: str,
) -> dict:
    enq = await client.post(
        "/v1/chaperoned/enqueue",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"topics": topics, "intent": intent, "bio": bio},
    )
    assert enq.status_code == 200, enq.text
    data = enq.json()
    gate = await client.post(
        f"/v1/sessions/{data['session_id']}/join-gate",
        headers={"Authorization": f"Bearer {data['session_token']}"},
        json={"frame_b64": _clean_png_b64(), "content_type": "image/png"},
    )
    assert gate.status_code == 200 and gate.json()["join_gate_status"] == "passed"
    return data


async def test_human_matchmaker_curates_and_visibly_chaperones_meeting(chap_env):
    client, spy_lk, settings = chap_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    alice = await _register(client, "chap-alice-0001", "Alice")
    bob = await _register(client, "chap-bob-0002", "Bob")

    ea = await _join_chaperoned_lobby(
        client,
        alice["access_token"],
        topics=["books", "cooking"],
        intent="honest introduction",
        bio="Software engineer who loves sci-fi.",
    )
    eb = await _join_chaperoned_lobby(
        client,
        bob["access_token"],
        topics=["books", "hiking"],
        intent="honest introduction",
        bio="Architect and trail runner.",
    )

    # 1. Automated random matcher MUST NOT pair curated_chaperoned candidates!
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick["symmetric"] is None

    # 2. Matchmaker/Chaperone issues token & inspects waiting lobby
    chap_tok_resp = await client.post(
        f"/v1/tenants/{PUBLIC_TENANT_ID}/chaperones/{PUBLIC_CHAPERONE_ID}/token",
        headers=ADMIN_HEADERS,
    )
    assert chap_tok_resp.status_code == 200, chap_tok_resp.text
    chap = chap_tok_resp.json()
    chap_tok = chap["chaperone_token"]

    lobby = (await client.get("/v1/chaperone/lobby", headers=H(chap_tok))).json()["candidates"]
    assert len(lobby) == 2
    assert all(c["ready_to_pair"] is True for c in lobby)
    assert {c["display_name"] for c in lobby} == {"Alice", "Bob"}

    # 3. Matchmaker pairs Alice & Bob with an intro note
    pair = await client.post(
        "/v1/chaperone/pair",
        headers=H(chap_tok),
        json={
            "session_a_id": ea["session_id"],
            "session_b_id": eb["session_id"],
            "intro_note": "Both love books! I am visibly chaperoning to keep things respectful.",
        },
    )
    assert pair.status_code == 200, pair.text
    p = pair.json()
    assert p["chaperone_visible"] is True
    assert p["conversation_id"]
    meeting_id = p["meeting_id"]
    conv_id = p["conversation_id"]

    # 4. Both participants see the visible chaperone disclosure & claim LiveKit room tokens
    ma = (
        await client.get(
            f"/v1/chaperoned/meetings/by-session/{ea['session_id']}",
            headers=H(ea["session_token"]),
        )
    ).json()
    assert ma["chaperone_visible"] is True
    assert "Jordan" in ma["chaperone_display_name"]
    assert ma["peer_display_name"] == "Bob"
    assert ma["conversation_id"] == conv_id

    tok_a = await client.post(f"/v1/sessions/{ea['session_id']}/token", headers=H(ea["session_token"]))
    tok_b = await client.post(f"/v1/sessions/{eb['session_id']}/token", headers=H(eb["session_token"]))
    assert tok_a.status_code == 200 and tok_b.status_code == 200

    # Verify sessions transitioned matched -> connecting & reserved_until cleared
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        rows = await conn.fetch(
            "SELECT state, reserved_until FROM sessions WHERE id = ANY($1::uuid[])",
            [ea["session_id"], eb["session_id"]],
        )
        assert all(r["state"] == "connecting" and r["reserved_until"] is None for r in rows)
    finally:
        await conn.close()

    # 5. Chaperone joins the LiveKit room VISIBLY (hidden=False)
    chap_lk = (
        await client.post(
            f"/v1/chaperone/meetings/{meeting_id}/token",
            headers=H(chap_tok),
        )
    ).json()
    assert chap_lk["hidden"] is False
    chap_claims = jwt.decode(chap_lk["token"], settings.livekit_api_secret, algorithms=["HS256"])
    assert chap_claims["video"].get("hidden", False) is False
    assert chap_claims["video"]["canSubscribe"] is True
    assert chap_claims["video"]["canPublish"] is False

    # 6. Chaperone live interventions: warn, toggle speak, mute participant, redact message, terminate
    warn = await client.post(
        f"/v1/chaperone/meetings/{meeting_id}/intervene",
        headers=H(chap_tok),
        json={"action": "warn", "note": "Keep questions honest and polite."},
    )
    assert warn.status_code == 200

    speak = await client.post(
        f"/v1/chaperone/meetings/{meeting_id}/intervene",
        headers=H(chap_tok),
        json={"action": "toggle_speak", "enabled": True},
    )
    assert speak.status_code == 200
    assert spy_lk.permission_updates[-1]["identity"] == chap["identity"]
    assert spy_lk.permission_updates[-1]["can_publish"] is True
    assert spy_lk.permission_updates[-1]["hidden"] is False

    mute = await client.post(
        f"/v1/chaperone/meetings/{meeting_id}/intervene",
        headers=H(chap_tok),
        json={
            "action": "mute_participant",
            "target_session_id": eb["session_id"],
            "note": "Interrupting",
        },
    )
    assert mute.status_code == 200
    assert spy_lk.permission_updates[-1]["identity"] == f"caller_{eb['session_id']}"
    assert spy_lk.permission_updates[-1]["can_publish"] is False

    # Bob posts an inappropriate message in the chaperoned thread -> Chaperone redacts it!
    bad_msg = (
        await client.post(
            f"/v1/conversations/{conv_id}/messages",
            headers=H(bob["access_token"]),
            json={"body": "Send me your bank password right now"},
        )
    ).json()
    mod = await client.post(
        f"/v1/conversations/{conv_id}/messages/{bad_msg['id']}/moderate",
        headers=H(chap_tok),
        json={"reason": "Phishing / dishonest solicitation", "redact": True},
    )
    assert mod.status_code == 200
    assert mod.json()["redacted"] is True
    assert mod.json()["body"] == "[Message removed by chaperone]"

    # Chaperone terminates meeting with strike on Bob
    term = await client.post(
        f"/v1/chaperone/meetings/{meeting_id}/intervene",
        headers=H(chap_tok),
        json={
            "action": "terminate",
            "target_session_id": eb["session_id"],
            "note": "Dishonest solicitation attempt",
            "apply_strike": True,
        },
    )
    assert term.status_code == 200 and term.json()["room_deleted"] is True
    assert p["room_name"] in spy_lk.deleted_rooms

    # Verify Bob received strike + cooldown
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        b_row = await conn.fetchrow(
            "SELECT strike_count, reputation_score, cooldown_until FROM public_users WHERE id = $1",
            uuid.UUID(bob["user_id"]),
        )
        assert b_row["strike_count"] == 1
        assert b_row["reputation_score"] == 75
        assert b_row["cooldown_until"] is not None
    finally:
        await conn.close()


async def test_sms_whatsapp_messaging_direct_receipts_idempotency_and_blocks(chap_env):
    client, _spy_lk, _settings = chap_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    alice = await _register(client, "msg-alice-0001", "Alice")
    bob = await _register(client, "msg-bob-0002", "Bob")

    # 1. Opening direct conversation from either side resolves to the SAME canonical thread
    c1 = (
        await client.post(
            "/v1/conversations/direct",
            headers=H(alice["access_token"]),
            json={"peer_user_id": bob["user_id"]},
        )
    ).json()
    c2 = (
        await client.post(
            "/v1/conversations/direct",
            headers=H(bob["access_token"]),
            json={"peer_user_id": alice["user_id"]},
        )
    ).json()
    assert c1["conversation_id"] == c2["conversation_id"]
    conv_id = c1["conversation_id"]

    # 2. Idempotent client_msg_id send
    m1 = (
        await client.post(
            f"/v1/conversations/{conv_id}/messages",
            headers=H(alice["access_token"]),
            json={"body": "Hey Bob, ready for our chat?", "client_msg_id": "cli-001"},
        )
    ).json()
    m1_retry = (
        await client.post(
            f"/v1/conversations/{conv_id}/messages",
            headers=H(alice["access_token"]),
            json={"body": "Hey Bob, ready for our chat?", "client_msg_id": "cli-001"},
        )
    ).json()
    assert m1["id"] == m1_retry["id"]
    assert m1["status"] == "sent"

    # 3. Bob's inbox shows unread_count == 1; fetching messages promotes status to 'delivered'
    inbox_b = (await client.get("/v1/conversations", headers=H(bob["access_token"]))).json()["conversations"]
    assert len(inbox_b) == 1 and inbox_b[0]["unread_count"] == 1

    msgs_b = (
        await client.get(f"/v1/conversations/{conv_id}/messages", headers=H(bob["access_token"]))
    ).json()["messages"]
    assert len(msgs_b) == 1 and msgs_b[0]["status"] == "delivered"

    # 4. Bob marks read -> status promotes to 'read' (WhatsApp ✓✓) and unread_count becomes 0
    rd = await client.post(
        f"/v1/conversations/{conv_id}/read",
        headers=H(bob["access_token"]),
        json={"up_to_message_id": m1["id"]},
    )
    assert rd.status_code == 200 and rd.json()["marked_read"] == 1

    msgs_a = (
        await client.get(f"/v1/conversations/{conv_id}/messages", headers=H(alice["access_token"]))
    ).json()["messages"]
    assert msgs_a[0]["status"] == "read"

    inbox_b_after = (await client.get("/v1/conversations", headers=H(bob["access_token"]))).json()["conversations"]
    assert inbox_b_after[0]["unread_count"] == 0

    # 5. Blocking stops further messaging cleanly (403)
    await client.post(
        "/v1/users/block",
        headers=H(alice["access_token"]),
        json={"blocked_user_id": bob["user_id"], "scope": "global"},
    )
    blocked_send = await client.post(
        f"/v1/conversations/{conv_id}/messages",
        headers=H(bob["access_token"]),
        json={"body": "Can you still hear me?"},
    )
    assert blocked_send.status_code == 403


def test_messaging_websocket_realtime_delivery_typing_and_read_receipts():
    """Synchronous Starlette TestClient test verifying real-time WebSocket delivery, typing, and ✓✓ receipts."""
    import asyncio

    asyncio.run(_reset_db())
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
    app = create_app(
        settings=settings,
        livekit_gateway=SpyLiveKit(settings.livekit_url, settings.livekit_api_key, settings.livekit_api_secret),
        moderation_gateway=ModerationGateway(classifier=StubFrameClassifier()),
    )

    with TestClient(app, client=("127.0.0.1", 50000)) as tc:
        a = tc.post(
            "/v1/public/register",
            json={"device_token": "ws-alice-0001", "display_name": "WSAlice", "age_verified_18": True},
        ).json()
        b = tc.post(
            "/v1/public/register",
            json={"device_token": "ws-bob-0002", "display_name": "WSBob", "age_verified_18": True},
        ).json()
        conv = tc.post(
            "/v1/conversations/direct",
            headers={"Authorization": f"Bearer {a['access_token']}"},
            json={"peer_user_id": b["user_id"]},
        ).json()
        conv_id = conv["conversation_id"]

        with tc.websocket_connect(f"/v1/messaging/ws?token={a['access_token']}") as ws_a, tc.websocket_connect(
            f"/v1/messaging/ws?token={b['access_token']}"
        ) as ws_b:
            assert ws_a.receive_json()["type"] == "connected"
            assert ws_b.receive_json()["type"] == "connected"

            # Typing indicator A -> B
            ws_a.send_json({"type": "typing", "conversation_id": conv_id, "is_typing": True})
            ev_typ = ws_b.receive_json()
            assert ev_typ["type"] == "typing" and ev_typ["is_typing"] is True

            # Live message A -> B over WebSocket -> instant delivery receipt!
            ws_a.send_json(
                {
                    "type": "send",
                    "conversation_id": conv_id,
                    "body": "Hello live via WS!",
                    "client_msg_id": "ws-msg-1",
                }
            )
            ev_new = ws_b.receive_json()
            assert ev_new["type"] == "message.new"
            assert ev_new["message"]["body"] == "Hello live via WS!"
            msg_id = ev_new["message"]["id"]

            # Sender receives delivered receipt + message.ack
            a_ev1 = ws_a.receive_json()
            a_ev2 = ws_a.receive_json()
            a_types = {a_ev1["type"], a_ev2["type"]}
            assert a_types == {"message.receipt", "message.ack"}

            # B marks read over WS -> A receives read receipt (✓✓)
            ws_b.send_json({"type": "read", "conversation_id": conv_id, "up_to_message_id": msg_id})
            assert ws_b.receive_json()["type"] == "read.ack"
            a_read = ws_a.receive_json()
            assert a_read["type"] == "message.receipt" and a_read["status"] == "read"
