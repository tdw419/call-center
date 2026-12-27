import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import uuid
import zlib

import asyncpg
import httpx
import jwt
from livekit import api as lk_api
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from call_center.app import create_app  # noqa: E402
from call_center.config import Settings  # noqa: E402
from call_center.ed25519 import ed25519_public_key, ed25519_sign  # noqa: E402
from call_center.livekit_client import LiveKitGateway  # noqa: E402
from call_center.moderation import (  # noqa: E402
    ClassifierResult,
    HttpWebhookModerationClassifier,
    ModerationGateway,
    OpenAIModerationClassifier,
    compute_frame_phash,
    phash_hamming_distance,
)
from migrate import apply_migrations  # noqa: E402
from seed import (  # noqa: E402
    ACME_AGENT_ID,
    ACME_SUPERVISOR_ID,
    ACME_TENANT_ID,
    PUBLIC_TENANT_ID,
    seed,
)

TEST_DB_URL = os.environ.get(
    "DATABASE_URL", "postgresql:///call_center?host=/var/run/postgresql"
)
ADMIN_HEADERS = {"X-Admin-API-Key": "dev-admin-api-key"}


def make_test_png(
    *,
    width: int = 16,
    height: int = 16,
    pattern: str = "gradient_a",
    pixel_tweaks: dict[tuple[int, int], tuple[int, int, int]] | None = None,
) -> bytes:
    """Build a valid 8-bit RGB PNG using stdlib only."""
    tweaks = pixel_tweaks or {}
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            if (x, y) in tweaks:
                r, g, b = tweaks[(x, y)]
            elif pattern == "gradient_a":
                r = (x * 16 + y * 3) & 0xFF
                g = (y * 14 + 20) & 0xFF
                b = ((x ^ y) * 12) & 0xFF
            elif pattern == "gradient_b":
                r = ((width - 1 - x) * 16) & 0xFF
                g = ((height - 1 - y) * 15) & 0xFF
                b = (x * 9 + 70) & 0xFF
            elif pattern == "checker":
                v = 230 if ((x // 2 + y // 2) % 2 == 0) else 25
                r, g, b = v, v, v
            else:
                r, g, b = 100, 140, 180
            raw.extend((r, g, b))

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw)))
        + chunk(b"IEND", b"")
    )


def make_test_png_b64(**kwargs) -> str:
    return base64.b64encode(make_test_png(**kwargs)).decode("ascii")


async def pass_join_gate(client: httpx.AsyncClient, enq: dict, pattern: str = "gradient_a") -> dict:
    resp = await client.post(
        f"/v1/sessions/{enq['session_id']}/join-gate",
        headers={"Authorization": f"Bearer {enq['session_token']}"},
        json={"frame_b64": make_test_png_b64(pattern=pattern), "content_type": "image/png"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


class SpyFrameClassifier:
    """Controllable frame classifier spy for deterministic join-gate e2e tests."""

    provider_name = "spy_moderation"

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.next_result: ClassifierResult | None = None
        self.next_error: Exception | None = None

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        self.calls.append(
            {
                "sha256": hashlib.sha256(frame_bytes).hexdigest(),
                "bytes": len(frame_bytes),
                "content_type": content_type,
            }
        )
        if self.next_error is not None:
            err = self.next_error
            self.next_error = None
            raise err
        if self.next_result is not None:
            res = self.next_result
            self.next_result = None
            return res
        return ClassifierResult(
            nsfw_score=0.02,
            violence_score=0.01,
            labels=[],
            provider=self.provider_name,
        )


class SpyLiveKitGateway(LiveKitGateway):
    """Uses REAL LiveKit JWT minting & webhook signature verification; spies on outbound RPC."""

    def __init__(self, url: str, api_key: str, api_secret: str, db_url: str) -> None:
        super().__init__(url, api_key, api_secret)
        self.db_url = db_url
        self.permission_updates: list[dict] = []
        self.egress_calls: list[dict] = []
        self.deleted_rooms: list[str] = []
        self.fail_next_egress: bool = False
        self.saw_starting_row_before_egress: bool = False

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

    async def start_room_composite_egress(
        self, *, room_name: str, filepath: str, bucket: str
    ) -> str:
        # REAL FIX #3 verification: assert recordings row ALREADY exists with status='starting'
        # BEFORE LiveKit egress even completes!
        conn = await asyncpg.connect(self.db_url)
        try:
            row = await conn.fetchrow(
                "SELECT id, status, expires_at FROM recordings WHERE storage_uri = $1",
                f"s3://{bucket}/{filepath}",
            )
            self.saw_starting_row_before_egress = bool(
                row and row["status"] == "starting" and row["expires_at"] is not None
            )
        finally:
            await conn.close()

        self.egress_calls.append(
            {"room_name": room_name, "filepath": filepath, "bucket": bucket}
        )
        if self.fail_next_egress:
            self.fail_next_egress = False
            raise RuntimeError("Simulated LiveKit Egress failure")
        return f"EG_{uuid.uuid4().hex[:10]}"

    async def delete_room(self, *, room_name: str) -> None:
        self.deleted_rooms.append(room_name)


def sign_livekit_webhook(payload: dict, api_key: str, api_secret: str) -> tuple[str, str]:
    """Produces a cryptographically valid LiveKit webhook body + Authorization JWT."""
    body = json.dumps(payload)
    sha256_b64 = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("utf-8")
    token = (
        lk_api.AccessToken(api_key, api_secret)
        .with_sha256(sha256_b64)
        .with_ttl(timedelta(minutes=5))
        .to_jwt()
    )
    return body, token


@pytest.fixture
async def mod_env():
    settings = Settings(
        database_url=TEST_DB_URL,
        app_jwt_secret="test-secret-key-32-bytes-minimum-123456",
        admin_api_key="dev-admin-api-key",
        livekit_url="ws://localhost:7880",
        livekit_api_key="devkey",
        livekit_api_secret="devsecret_must_be_at_least_32_characters_long",
        s3_recording_bucket="test-bucket",
        run_background_worker=False,
        reservation_ttl_seconds=20,
    )
    await apply_migrations(TEST_DB_URL)

    # Clean tables before each test for deterministic isolation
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
    spy_lk = SpyLiveKitGateway(
        settings.livekit_url,
        settings.livekit_api_key,
        settings.livekit_api_secret,
        TEST_DB_URL,
    )
    spy_classifier = SpyFrameClassifier()
    mod_gw = ModerationGateway(
        classifier=spy_classifier,
        nsfw_reject_threshold=settings.moderation_nsfw_reject_threshold,
        violence_reject_threshold=settings.moderation_violence_reject_threshold,
        review_threshold=settings.moderation_review_threshold,
        phash_hamming_threshold=settings.moderation_phash_hamming_threshold,
        fail_closed=settings.moderation_fail_closed,
    )
    app = create_app(
        settings=settings,
        livekit_gateway=spy_lk,
        moderation_gateway=mod_gw,
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, spy_lk, spy_classifier, settings


@pytest.fixture
async def env(mod_env):
    client, spy_lk, _spy_classifier, settings = mod_env
    yield client, spy_lk, settings


# =========================================================================
# TEST 1: CRITICAL #1 — Symmetric sessions claim & never loop-reap + ghost rescue
# =========================================================================
async def test_symmetric_claim_clears_reaper_and_ghost_rescues_partner(env):
    client, spy_lk, settings = env

    # Register & enqueue Peer A and Peer B in Public Random
    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-alpha-001", "display_name": "Alpha", "age_verified_18": True},
        )
    ).json()
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-beta-002", "display_name": "Beta", "age_verified_18": True},
        )
    ).json()

    enq_a = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_a['access_token']}"},
            json={"queue_name": "public-random", "topics": ["rust", "linux"]},
        )
    ).json()
    enq_b = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_b['access_token']}"},
            json={"queue_name": "public-random", "topics": ["linux", "music"]},
        )
    ).json()
    await pass_join_gate(client, enq_a, "gradient_a")
    await pass_join_gate(client, enq_b, "gradient_b")

    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick["symmetric"] is not None
    room = tick["symmetric"]["room_name"]

    # Both peers mint LiveKit tokens -> MUST transition matched -> connecting & clear reserved_until
    tok_a = await client.post(
        f"/v1/sessions/{enq_a['session_id']}/token",
        headers={"Authorization": f"Bearer {enq_a['session_token']}"},
    )
    tok_b = await client.post(
        f"/v1/sessions/{enq_b['session_id']}/token",
        headers={"Authorization": f"Bearer {enq_b['session_token']}"},
    )
    assert tok_a.status_code == 200 and tok_b.status_code == 200
    assert tok_a.json()["room_name"] == room == tok_b.json()["room_name"]

    # Verify DB state: both connecting, reserved_until IS NULL
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        rows = await conn.fetch(
            "SELECT state, reserved_until FROM sessions WHERE id = ANY($1::uuid[])",
            [enq_a["session_id"], enq_b["session_id"]],
        )
        assert all(r["state"] == "connecting" and r["reserved_until"] is None for r in rows)
    finally:
        await conn.close()

    # Run reaper -> MUST reap 0 symmetric sessions!
    reap_res = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["reaped"]
    assert reap_res == {"reaped_asymmetric": 0, "abandoned_symmetric": 0, "rescued_symmetric": 0}

    # Now test ghosting: Peer C claims, Peer D ghosts past reserved_until
    reg_c = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-gamma-003", "display_name": "Gamma", "age_verified_18": True},
        )
    ).json()
    reg_d = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-delta-004", "display_name": "Delta", "age_verified_18": True},
        )
    ).json()
    enq_c = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_c['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    enq_d = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_d['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    await pass_join_gate(client, enq_c, "gradient_a")
    await pass_join_gate(client, enq_d, "gradient_b")
    await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)

    # Only C claims; D ghosts
    assert (
        await client.post(
            f"/v1/sessions/{enq_c['session_id']}/token",
            headers={"Authorization": f"Bearer {enq_c['session_token']}"},
        )
    ).status_code == 200

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        orig_c_created = await conn.fetchval(
            "SELECT created_at FROM sessions WHERE id = $1", uuid.UUID(enq_c["session_id"])
        )
        await conn.execute(
            "UPDATE sessions SET reserved_until = NOW() - INTERVAL '5 seconds' WHERE id = $1",
            uuid.UUID(enq_d["session_id"]),
        )
    finally:
        await conn.close()

    reap2 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["reaped"]
    assert reap2["abandoned_symmetric"] == 1
    assert reap2["rescued_symmetric"] == 1

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        c_row = await conn.fetchrow(
            "SELECT state, room_name, peer_session_id, created_at FROM sessions WHERE id = $1",
            uuid.UUID(enq_c["session_id"]),
        )
        d_state = await conn.fetchval(
            "SELECT state FROM sessions WHERE id = $1", uuid.UUID(enq_d["session_id"])
        )
        assert d_state == "abandoned"
        assert c_row["state"] == "queued"
        assert c_row["room_name"] is None
        assert c_row["peer_session_id"] is None
        assert c_row["created_at"] == orig_c_created  # keeps front-of-queue position!
    finally:
        await conn.close()


# =========================================================================
# TEST 2: CRITICAL #2 — Two-sided SFU video escalation (Symmetric + Asymmetric)
# =========================================================================
async def test_two_sided_video_escalation_symmetric_and_asymmetric(env):
    client, spy_lk, settings = env

    # --- A. Symmetric mutual opt-in ---
    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "vid-peer-a-001", "display_name": "A", "age_verified_18": True},
        )
    ).json()
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "vid-peer-b-002", "display_name": "B", "age_verified_18": True},
        )
    ).json()
    enq_a = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_a['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    enq_b = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_b['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    await pass_join_gate(client, enq_a, "gradient_a")
    await pass_join_gate(client, enq_b, "gradient_b")
    await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)

    t_a = (
        await client.post(
            f"/v1/sessions/{enq_a['session_id']}/token",
            headers={"Authorization": f"Bearer {enq_a['session_token']}"},
        )
    ).json()
    t_b = (
        await client.post(
            f"/v1/sessions/{enq_b['session_id']}/token",
            headers={"Authorization": f"Bearer {enq_b['session_token']}"},
        )
    ).json()

    # Decode real LiveKit JWTs: initial chat mode MUST have canPublish=False
    claims_a = jwt.decode(t_a["token"], settings.livekit_api_secret, algorithms=["HS256"])
    claims_b = jwt.decode(t_b["token"], settings.livekit_api_secret, algorithms=["HS256"])
    assert claims_a["video"]["canPublish"] is False
    assert claims_b["video"]["canPublish"] is False

    # Peer A opts in -> waits for Peer B, zero SFU updates yet
    esc1 = (
        await client.post(
            f"/v1/sessions/{enq_a['session_id']}/escalate-video",
            headers={"Authorization": f"Bearer {enq_a['session_token']}"},
        )
    ).json()
    assert esc1["video_escalated"] is False
    assert esc1["waiting_for_peer"] is True
    assert len(spy_lk.permission_updates) == 0

    # Peer B opts in -> BOTH peers upgraded at SFU!
    esc2 = (
        await client.post(
            f"/v1/sessions/{enq_b['session_id']}/escalate-video",
            headers={"Authorization": f"Bearer {enq_b['session_token']}"},
        )
    ).json()
    assert esc2["video_escalated"] is True
    upgraded = {u["identity"] for u in spy_lk.permission_updates}
    assert upgraded == {f"caller_{enq_a['session_id']}", f"caller_{enq_b['session_id']}"}
    assert all(
        u["can_publish"] is True and "camera" in u["can_publish_sources"]
        for u in spy_lk.permission_updates
    )

    # --- B. Asymmetric caller + agent two-sided upgrade ---
    spy_lk.permission_updates.clear()
    inv = (
        await client.post(
            "/v1/invites",
            headers=ADMIN_HEADERS,
            json={"tenant_id": str(ACME_TENANT_ID), "queue_name": "tech-support", "context": {"ticket": "T-1"}},
        )
    ).json()
    red = (await client.post("/v1/invites/redeem", json={"token": inv["invite_token"]})).json()
    ag = (
        await client.post(
            f"/v1/tenants/{ACME_TENANT_ID}/agents/{ACME_AGENT_ID}/token",
            headers=ADMIN_HEADERS,
            json={"set_status": "idle"},
        )
    ).json()
    await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)

    # Both parties consent
    await client.post(
        f"/v1/sessions/{red['session_id']}/consent",
        headers={"Authorization": f"Bearer {red['session_token']}"},
        json={"disclosure_version": red["disclosure"]["version"], "granted": True},
    )
    await client.post(
        f"/v1/sessions/{red['session_id']}/consent",
        headers={"Authorization": f"Bearer {ag['agent_token']}"},
        json={"disclosure_version": red["disclosure"]["version"], "granted": True},
    )
    # Agent & caller claim tokens
    ag_tok = (
        await client.post(
            f"/v1/sessions/{red['session_id']}/token",
            headers={"Authorization": f"Bearer {ag['agent_token']}"},
        )
    ).json()
    c_tok = (
        await client.post(
            f"/v1/sessions/{red['session_id']}/token",
            headers={"Authorization": f"Bearer {red['session_token']}"},
        )
    ).json()
    assert jwt.decode(ag_tok["token"], settings.livekit_api_secret, algorithms=["HS256"])["video"]["canPublish"] is False
    assert jwt.decode(c_tok["token"], settings.livekit_api_secret, algorithms=["HS256"])["video"]["canPublish"] is False

    # Caller approves video -> BOTH caller AND agent upgraded at SFU!
    esc_asym = (
        await client.post(
            f"/v1/sessions/{red['session_id']}/escalate-video",
            headers={"Authorization": f"Bearer {red['session_token']}"},
        )
    ).json()
    assert esc_asym["video_escalated"] is True
    assert {u["identity"] for u in spy_lk.permission_updates} == {
        f"caller_{red['session_id']}",
        f"agent_{ACME_AGENT_ID}",
    }


# =========================================================================
# TEST 3: REAL #3, #4, #6 & MINOR #1 — Two-Party Consent, Supervisor, Row-First Egress, Metering
# =========================================================================
async def test_two_party_consent_supervisor_egress_row_first_and_metering(env):
    client, spy_lk, settings = env

    inv = (
        await client.post(
            "/v1/invites",
            headers=ADMIN_HEADERS,
            json={"tenant_id": str(ACME_TENANT_ID), "queue_name": "tech-support", "context": {"ticket": "SUP-99"}},
        )
    ).json()
    red = (await client.post("/v1/invites/redeem", json={"token": inv["invite_token"]})).json()
    sid = red["session_id"]

    ag = (
        await client.post(
            f"/v1/tenants/{ACME_TENANT_ID}/agents/{ACME_AGENT_ID}/token",
            headers=ADMIN_HEADERS,
            json={"set_status": "idle"},
        )
    ).json()
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    room_name = tick["asymmetric"]["room_name"]

    # 1. Both caller AND agent blocked with 412 before consenting
    r_c = await client.post(
        f"/v1/sessions/{sid}/token", headers={"Authorization": f"Bearer {red['session_token']}"}
    )
    r_a = await client.post(
        f"/v1/sessions/{sid}/token", headers={"Authorization": f"Bearer {ag['agent_token']}"}
    )
    assert r_c.status_code == 412 and "\n" not in r_c.json()["detail"]
    assert r_a.status_code == 412

    # 2. Stale disclosure version rejected with 409
    r_stale = await client.post(
        f"/v1/sessions/{sid}/consent",
        headers={"Authorization": f"Bearer {red['session_token']}"},
        json={"disclosure_version": "v-old", "granted": True},
    )
    assert r_stale.status_code == 409

    # 3. Caller grants -> agent STILL blocked until agent consents too (true two-party!)
    await client.post(
        f"/v1/sessions/{sid}/consent",
        headers={"Authorization": f"Bearer {red['session_token']}"},
        json={"disclosure_version": red["disclosure"]["version"], "granted": True},
    )
    assert (
        await client.post(
            f"/v1/sessions/{sid}/token", headers={"Authorization": f"Bearer {ag['agent_token']}"}
        )
    ).status_code == 412

    # Agent grants -> both mint tokens cleanly
    c_res = (
        await client.post(
            f"/v1/sessions/{sid}/consent",
            headers={"Authorization": f"Bearer {ag['agent_token']}"},
            json={"disclosure_version": red["disclosure"]["version"], "granted": True},
        )
    ).json()
    assert c_res["consent_status"] == "granted"
    assert c_res["recording_enabled"] is True

    assert (
        await client.post(
            f"/v1/sessions/{sid}/token", headers={"Authorization": f"Bearer {ag['agent_token']}"}
        )
    ).status_code == 200
    assert (
        await client.post(
            f"/v1/sessions/{sid}/token", headers={"Authorization": f"Bearer {red['session_token']}"}
        )
    ).status_code == 200

    # 4. Supervisor issuance, hidden listen JWT, and barge-in (REAL #6)
    sup = (
        await client.post(
            f"/v1/tenants/{ACME_TENANT_ID}/supervisors/{ACME_SUPERVISOR_ID}/token",
            headers=ADMIN_HEADERS,
        )
    ).json()
    sup_lk = (
        await client.post(
            f"/v1/sessions/{sid}/token",
            headers={"Authorization": f"Bearer {sup['supervisor_token']}"},
        )
    ).json()
    sup_claims = jwt.decode(sup_lk["token"], settings.livekit_api_secret, algorithms=["HS256"])
    assert sup_claims["video"]["hidden"] is True
    assert sup_claims["video"]["canPublish"] is False
    assert sup_claims["video"]["canPublishData"] is True

    # 5. LiveKit Webhooks: 1st join + hidden supervisor do NOT activate or start egress (MINOR #1)
    now_ts = int(datetime.now(timezone.utc).timestamp())
    for ev_id, ident in [("ev_j1", f"caller_{sid}"), ("ev_sup", sup["identity"])]:
        body, auth = sign_livekit_webhook(
            {"id": ev_id, "event": "participant_joined", "room": {"name": room_name}, "participant": {"identity": ident, "joinedAt": now_ts - 60}},
            settings.livekit_api_key,
            settings.livekit_api_secret,
        )
        assert (await client.post("/v1/webhooks/livekit", content=body, headers={"Authorization": auth})).status_code == 200

    s_mid = (
        await client.get(f"/v1/sessions/{sid}", headers={"Authorization": f"Bearer {red['session_token']}"})
    ).json()
    assert s_mid["state"] == "connecting"
    assert len(spy_lk.egress_calls) == 0

    # 2nd non-hidden participant joins -> activates AND starts egress ROW-FIRST (REAL #3)
    body2, auth2 = sign_livekit_webhook(
        {"id": "ev_j2", "event": "participant_joined", "room": {"name": room_name}, "participant": {"identity": f"agent_{ACME_AGENT_ID}", "joinedAt": now_ts - 30}},
        settings.livekit_api_key,
        settings.livekit_api_secret,
    )
    assert (await client.post("/v1/webhooks/livekit", content=body2, headers={"Authorization": auth2})).status_code == 200

    assert spy_lk.saw_starting_row_before_egress is True
    assert len(spy_lk.egress_calls) == 1

    # Supervisor barge-in upgrades hidden=False, canPublish=True
    barge = await client.post(
        f"/v1/sessions/{sid}/supervisor/barge",
        headers={"Authorization": f"Bearer {sup['supervisor_token']}"},
    )
    assert barge.status_code == 200
    assert spy_lk.permission_updates[-1]["identity"] == sup["identity"]
    assert spy_lk.permission_updates[-1]["hidden"] is False
    assert spy_lk.permission_updates[-1]["can_publish"] is True

    # Verify recordings row updated to 'recording' with egress_id, then complete via egress_ended
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        rec = await conn.fetchrow("SELECT egress_id, status FROM recordings WHERE session_id = $1", uuid.UUID(sid))
        assert rec["status"] == "recording" and rec["egress_id"] is not None
        egress_id = rec["egress_id"]
        # Backdate started_at by 45s so participant_left meters > 0 seconds
        await conn.execute(
            "UPDATE sessions SET started_at = NOW() - INTERVAL '45 seconds' WHERE id = $1",
            uuid.UUID(sid),
        )
    finally:
        await conn.close()

    # Participant left (send TWICE to verify idempotency!)
    leave_payload = {
        "id": "ev_leave_1",
        "event": "participant_left",
        "room": {"name": room_name},
        "participant": {"identity": f"caller_{sid}", "joinedAt": now_ts - 60},
    }
    b_l, a_l = sign_livekit_webhook(leave_payload, settings.livekit_api_key, settings.livekit_api_secret)
    assert (await client.post("/v1/webhooks/livekit", content=b_l, headers={"Authorization": a_l})).status_code == 200
    assert (await client.post("/v1/webhooks/livekit", content=b_l, headers={"Authorization": a_l})).status_code == 200

    # Egress ended + Room finished
    eg_payload = {
        "id": "ev_eg_done",
        "event": "egress_ended",
        "egressInfo": {
            "egressId": egress_id,
            "startedAt": (now_ts - 45) * 1_000_000_000,
            "endedAt": now_ts * 1_000_000_000,
            "error": "",
        },
    }
    b_eg, a_eg = sign_livekit_webhook(eg_payload, settings.livekit_api_key, settings.livekit_api_secret)
    assert (await client.post("/v1/webhooks/livekit", content=b_eg, headers={"Authorization": a_eg})).status_code == 200

    fin_payload = {"id": "ev_fin", "event": "room_finished", "room": {"name": room_name}}
    b_fin, a_fin = sign_livekit_webhook(fin_payload, settings.livekit_api_key, settings.livekit_api_secret)
    assert (await client.post("/v1/webhooks/livekit", content=b_fin, headers={"Authorization": a_fin})).status_code == 200

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        usage = await conn.fetch("SELECT metric, quantity FROM usage_events WHERE session_id = $1", uuid.UUID(sid))
        metrics = {r["metric"]: r["quantity"] for r in usage}
        assert len(usage) == 2  # idempotent: 1 participant_seconds + 1 recording_seconds
        assert metrics["participant_seconds"] >= 40
        assert metrics["recording_seconds"] == 45

        rec_final = await conn.fetchrow("SELECT status, duration_seconds FROM recordings WHERE egress_id = $1", egress_id)
        assert rec_final["status"] == "ready" and rec_final["duration_seconds"] == 45

        agent_row = await conn.fetchrow("SELECT status, active_sessions FROM agents WHERE id = $1", ACME_AGENT_ID)
        assert agent_row["status"] == "idle" and agent_row["active_sessions"] == 0
    finally:
        await conn.close()


# =========================================================================
# TEST 4: REAL #5 & MINOR #4 — Public Safety, Scoped Blocks, Next, Reaper Strike Policy
# =========================================================================
async def test_public_safety_scoped_blocks_company_cross_dept_and_reaper_knob(env):
    client, spy_lk, settings = env

    # Under-18 rejected
    r18 = await client.post(
        "/v1/public/register",
        json={"device_token": "underage-dev-01", "display_name": "Kid", "age_verified_18": False},
    )
    assert r18.status_code == 403

    # Company Random: Alice (eng), Bob (eng), Carol (design) -> Alice matches Carol (cross-dept!)
    emp_ids = [str(uuid.uuid4()) for _ in range(3)]
    emp_tokens = []
    for uid, name, dept in zip(emp_ids, ["Alice", "Bob", "Carol"], ["engineering", "engineering", "design"]):
        t = (
            await client.post(
                f"/v1/tenants/{ACME_TENANT_ID}/employees/token",
                headers=ADMIN_HEADERS,
                json={"user_id": uid, "display_name": name, "department": dept},
            )
        ).json()["employee_token"]
        emp_tokens.append((uid, dept, t))

    enqs = []
    for uid, dept, tok in emp_tokens:
        e = (
            await client.post(
                "/v1/company/enqueue",
                headers={"Authorization": f"Bearer {tok}"},
                json={"queue_name": "company-random", "department": dept},
            )
        ).json()
        enqs.append((uid, dept, e))

    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    matched_ids = {tick["symmetric"]["session_a"], tick["symmetric"]["session_b"]}
    # Alice (enqs[0]) MUST match Carol (enqs[2], design), NOT Bob (enqs[1], engineering)
    assert matched_ids == {enqs[0][2]["session_id"], enqs[2][2]["session_id"]}

    # Test tenant-scoped block vs global block:
    # Block between Alice & Carol scoped to PUBLIC_TENANT_ID does NOT stop Acme match,
    # while global block DOES prevent future matches.
    await client.post(
        "/v1/users/block",
        headers={"Authorization": f"Bearer {emp_tokens[0][2]}"},
        json={"blocked_user_id": emp_ids[1], "scope": "tenant", "reason": "test"},
    )
    # Also test "Next" + repeat cooldown + abuse report cooldown on public user
    p1 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "pub-next-01", "display_name": "P1", "age_verified_18": True},
        )
    ).json()
    p2 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "pub-next-02", "display_name": "P2", "age_verified_18": True},
        )
    ).json()
    s1 = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {p1['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    s2 = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {p2['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    await pass_join_gate(client, s1, "gradient_a")
    await pass_join_gate(client, s2, "gradient_b")
    m = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert m is not None

    # P1 clicks Next -> room deleted, P1 re-queued, and report_abuse puts P2 in cooldown
    nxt = await client.post(
        f"/v1/sessions/{s1['session_id']}/next",
        headers={"Authorization": f"Bearer {s1['session_token']}"},
    )
    assert nxt.status_code == 200
    assert m["room_name"] in spy_lk.deleted_rooms

    await client.post(
        "/v1/users/block",
        headers={"Authorization": f"Bearer {p1['access_token']}"},
        json={"blocked_user_id": p2["user_id"], "scope": "global", "report_abuse": True},
    )
    p2_requeue = await client.post(
        "/v1/public/enqueue",
        headers={"Authorization": f"Bearer {p2['access_token']}"},
        json={"queue_name": "public-random"},
    )
    assert p2_requeue.status_code == 429  # cooldown enforced!

    # Test MINOR #4: Reaper strike knob (max_missed_offers_before_offline = 3)
    inv = (
        await client.post(
            "/v1/invites",
            headers=ADMIN_HEADERS,
            json={"tenant_id": str(ACME_TENANT_ID), "queue_name": "tech-support", "context": {}},
        )
    ).json()
    red = (await client.post("/v1/invites/redeem", json={"token": inv["invite_token"]})).json()

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        for expected_strikes, expected_status in [(1, "idle"), (2, "idle"), (3, "offline")]:
            t = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
            assert t["asymmetric"]["session_id"] == red["session_id"]
            await conn.execute(
                "UPDATE sessions SET reserved_until = NOW() - INTERVAL '5 seconds' WHERE id = $1",
                uuid.UUID(red["session_id"]),
            )
            r = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["reaped"]
            assert r["reaped_asymmetric"] == 1
            ag_row = await conn.fetchrow(
                "SELECT status, missed_offers FROM agents WHERE id = $1", ACME_AGENT_ID
            )
            assert ag_row["missed_offers"] == expected_strikes
            assert ag_row["status"] == expected_status
    finally:
        await conn.close()


# =========================================================================
# TEST 5: Consent decline abort + Egress RPC failure marks row 'failed' (no orphan)
# =========================================================================
async def test_consent_decline_aborts_and_egress_failure_marks_failed(env):
    client, spy_lk, settings = env

    # A. Caller declines required recording -> session abandoned, agent released to idle
    inv = (
        await client.post(
            "/v1/invites",
            headers=ADMIN_HEADERS,
            json={"tenant_id": str(ACME_TENANT_ID), "queue_name": "tech-support", "context": {}},
        )
    ).json()
    red = (await client.post("/v1/invites/redeem", json={"token": inv["invite_token"]})).json()
    await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)

    dec = (
        await client.post(
            f"/v1/sessions/{red['session_id']}/consent",
            headers={"Authorization": f"Bearer {red['session_token']}"},
            json={"disclosure_version": red["disclosure"]["version"], "granted": False},
        )
    ).json()
    assert dec["status"] == "abandoned"

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        ag_row = await conn.fetchrow("SELECT status, active_sessions FROM agents WHERE id = $1", ACME_AGENT_ID)
        assert ag_row["status"] == "idle" and ag_row["active_sessions"] == 0
    finally:
        await conn.close()

    # B. Egress RPC failure marks pre-inserted recordings row as 'failed' (never orphaned)
    inv2 = (
        await client.post(
            "/v1/invites",
            headers=ADMIN_HEADERS,
            json={"tenant_id": str(ACME_TENANT_ID), "queue_name": "tech-support", "context": {}},
        )
    ).json()
    red2 = (await client.post("/v1/invites/redeem", json={"token": inv2["invite_token"]})).json()
    ag = (
        await client.post(
            f"/v1/tenants/{ACME_TENANT_ID}/agents/{ACME_AGENT_ID}/token",
            headers=ADMIN_HEADERS,
            json={"set_status": "idle"},
        )
    ).json()
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    room2 = tick["asymmetric"]["room_name"]
    sid2 = red2["session_id"]

    await client.post(
        f"/v1/sessions/{sid2}/consent",
        headers={"Authorization": f"Bearer {red2['session_token']}"},
        json={"disclosure_version": red2["disclosure"]["version"], "granted": True},
    )
    await client.post(
        f"/v1/sessions/{sid2}/consent",
        headers={"Authorization": f"Bearer {ag['agent_token']}"},
        json={"disclosure_version": red2["disclosure"]["version"], "granted": True},
    )
    await client.post(f"/v1/sessions/{sid2}/token", headers={"Authorization": f"Bearer {ag['agent_token']}"})
    await client.post(f"/v1/sessions/{sid2}/token", headers={"Authorization": f"Bearer {red2['session_token']}"})

    spy_lk.fail_next_egress = True
    now_ts = int(datetime.now(timezone.utc).timestamp())
    b1, a1 = sign_livekit_webhook(
        {"id": "ev_f1", "event": "participant_joined", "room": {"name": room2}, "participant": {"identity": f"caller_{sid2}", "joinedAt": now_ts}},
        settings.livekit_api_key,
        settings.livekit_api_secret,
    )
    await client.post("/v1/webhooks/livekit", content=b1, headers={"Authorization": a1})

    b2, a2 = sign_livekit_webhook(
        {"id": "ev_f2", "event": "participant_joined", "room": {"name": room2}, "participant": {"identity": f"agent_{ACME_AGENT_ID}", "joinedAt": now_ts}},
        settings.livekit_api_key,
        settings.livekit_api_secret,
    )
    with pytest.raises(RuntimeError, match="Simulated LiveKit Egress failure"):
        await client.post("/v1/webhooks/livekit", content=b2, headers={"Authorization": a2})

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        rec = await conn.fetchrow("SELECT status, expires_at FROM recordings WHERE session_id = $1", uuid.UUID(sid2))
        assert rec["status"] == "failed" and rec["expires_at"] is not None
    finally:
        await conn.close()


# =========================================================================
# TEST: Blueprint §2 — sliding-window skip/ticket flood gate on the roulette
# =========================================================================
async def test_roulette_rate_limit_blocks_skip_spam_and_flood(env):
    client, spy_lk, settings = env
    cap = settings.roulette_rate_max_sessions  # default 6
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    reg = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "pub-ratelimit-01", "display_name": "RL", "age_verified_18": True},
        )
    ).json()

    # First `cap` enqueues succeed, then the flood gate closes.
    last = None
    for i in range(cap):
        last = await client.post(
            "/v1/public/enqueue",
            headers=H(reg["access_token"]),
            json={"queue_name": "public-random"},
        )
        assert last.status_code == 200, f"enqueue #{i+1} unexpectedly failed: {last.text}"
    blocked = await client.post(
        "/v1/public/enqueue",
        headers=H(reg["access_token"]),
        json={"queue_name": "public-random"},
    )
    assert blocked.status_code == 429

    # /next re-queues too, so the same gate caps skip churn: a fresh user can
    # skip (cap - 1) times after their initial enqueue, then must 429.
    reg2 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "pub-ratelimit-02", "display_name": "RL2", "age_verified_18": True},
        )
    ).json()
    s = (
        await client.post(
            "/v1/public/enqueue",
            headers=H(reg2["access_token"]),
            json={"queue_name": "public-random"},
        )
    ).json()
    sid, tok = s["session_id"], s["session_token"]
    for i in range(cap - 1):
        nxt = await client.post(f"/v1/sessions/{sid}/next", headers=H(tok))
        assert nxt.status_code == 200, f"skip #{i+1} unexpectedly failed: {nxt.text}"
        sid = nxt.json()["new_session_id"]
        tok = nxt.json()["session_token"]
    last_skip = await client.post(f"/v1/sessions/{sid}/next", headers=H(tok))
    assert last_skip.status_code == 429, last_skip.text


# =========================================================================
# TEST 7: Blueprint §4 — Pre-match join gate blocks unverified users & unblurs clean pair
# =========================================================================
async def test_join_gate_pre_match_blocks_unverified_and_unblurs_clean_pair(mod_env):
    client, _spy_lk, spy_mod, _settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-clean-a-001", "display_name": "CleanA", "age_verified_18": True},
        )
    ).json()
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-clean-b-002", "display_name": "CleanB", "age_verified_18": True},
        )
    ).json()
    enq_a = (
        await client.post(
            "/v1/public/enqueue",
            headers=H(reg_a["access_token"]),
            json={"queue_name": "public-random"},
        )
    ).json()
    enq_b = (
        await client.post(
            "/v1/public/enqueue",
            headers=H(reg_b["access_token"]),
            json={"queue_name": "public-random"},
        )
    ).json()

    assert enq_a["join_gate_mode"] == "pre_match"
    assert enq_a["join_gate_status"] == "pending"
    assert enq_a["peer_blurred"] is True

    # Neither passed join gate -> matcher MUST NOT pair them!
    tick0 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick0["symmetric"] is None

    # Only A passes -> still cannot pair with unchecked B!
    res_a = await pass_join_gate(client, enq_a, "gradient_a")
    assert res_a["decision"] == "pass"
    assert res_a["join_gate_status"] == "passed"
    assert len(spy_mod.calls) == 1

    tick1 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick1["symmetric"] is None

    # B passes -> now both match AND peer_blurred flips to False!
    res_b = await pass_join_gate(client, enq_b, "gradient_b")
    assert res_b["join_gate_status"] == "passed"
    assert len(spy_mod.calls) == 2

    tick2 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick2["symmetric"] is not None
    assert tick2["symmetric"]["peer_blurred"] is False

    info_a = (await client.get(f"/v1/sessions/{enq_a['session_id']}", headers=H(enq_a["session_token"]))).json()
    assert info_a["join_gate_status"] == "passed"
    assert info_a["peer_blurred"] is False

    tok_a = await client.post(f"/v1/sessions/{enq_a['session_id']}/token", headers=H(enq_a["session_token"]))
    assert tok_a.status_code == 200
    assert tok_a.json()["peer_blurred"] is False


# =========================================================================
# TEST 8: Blueprint §4/§6 — CSAM exact SHA-256 + perceptual dHash match bans & logs NCMEC incident
# =========================================================================
async def test_join_gate_csam_exact_and_perceptual_hash_bans_and_logs_ncmec_incident(mod_env):
    client, _spy_lk, spy_mod, _settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    # Register a known-bad reference frame in csam_hashes via admin endpoint
    bad_png = make_test_png(pattern="gradient_a")
    reg_hash = await client.post(
        "/v1/admin/moderation/csam-hashes",
        headers=ADMIN_HEADERS,
        json={
            "source": "ncmec_voluntary",
            "frame_b64": base64.b64encode(bad_png).decode("ascii"),
            "notes": "synthetic test hash",
        },
    )
    assert reg_hash.status_code == 200, reg_hash.text
    hash_info = reg_hash.json()
    assert hash_info["sha256_hex"] == hashlib.sha256(bad_png).hexdigest()
    assert hash_info["phash"] is not None

    # 1) Exact SHA-256 hit -> 403, short-circuits before classifier, hard ban, pending_ncmec_report
    u1 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-csam-exact-01", "display_name": "Bad1", "age_verified_18": True},
        )
    ).json()
    e1 = (
        await client.post(
            "/v1/public/enqueue",
            headers=H(u1["access_token"]),
            json={"queue_name": "public-random"},
        )
    ).json()
    jg1 = await client.post(
        f"/v1/sessions/{e1['session_id']}/join-gate",
        headers=H(e1["session_token"]),
        json={"frame_b64": base64.b64encode(bad_png).decode("ascii"), "content_type": "image/png"},
    )
    assert jg1.status_code == 403
    assert len(spy_mod.calls) == 0  # Short-circuited! Never sent CSAM bytes to third-party API

    # Re-registering banned device MUST be rejected with 403
    re_reg = await client.post(
        "/v1/public/register",
        json={"device_token": "jg-csam-exact-01", "display_name": "Bad1", "age_verified_18": True},
    )
    assert re_reg.status_code == 403

    # 2) Near-duplicate perceptual dHash hit (1 tweaked pixel -> different SHA-256, same/close dHash!)
    tweaked_png = make_test_png(pattern="gradient_a", pixel_tweaks={(0, 0): (1, 1, 1)})
    assert hashlib.sha256(tweaked_png).digest() != hashlib.sha256(bad_png).digest()
    assert phash_hamming_distance(compute_frame_phash(bad_png), compute_frame_phash(tweaked_png)) <= 6

    u2 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-csam-phash-02", "display_name": "Bad2", "age_verified_18": True},
        )
    ).json()
    e2 = (
        await client.post(
            "/v1/public/enqueue",
            headers=H(u2["access_token"]),
            json={"queue_name": "public-random"},
        )
    ).json()
    jg2 = await client.post(
        f"/v1/sessions/{e2['session_id']}/join-gate",
        headers=H(e2["session_token"]),
        json={"frame_b64": base64.b64encode(tweaked_png).decode("ascii"), "content_type": "image/png"},
    )
    assert jg2.status_code == 403
    assert len(spy_mod.calls) == 0  # Also caught by perceptual hash before classifier!

    # Verify DB enforcement & NCMEC incident preservation
    incidents = (
        await client.get(
            "/v1/admin/moderation/incidents",
            headers=ADMIN_HEADERS,
            params={"escalation_status": "pending_ncmec_report"},
        )
    ).json()["incidents"]
    assert len(incidents) == 2
    assert all(
        inc["incident_type"] == "csam_hash_match"
        and inc["severity"] == "critical"
        and inc["enforcement_action"] == "permanent_ban_csam"
        for inc in incidents
    )

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        for uid in (u1["user_id"], u2["user_id"]):
            row = await conn.fetchrow(
                "SELECT reputation_score, strike_count, banned_at FROM public_users WHERE id = $1",
                uuid.UUID(uid),
            )
            assert row["banned_at"] is not None
            assert row["reputation_score"] == 0
            assert row["strike_count"] >= 3
    finally:
        await conn.close()


# =========================================================================
# TEST 9: Blueprint §4 — Blur-overlay mode unblurs on mutual pass & rescues peer on NSFW fail
# =========================================================================
async def test_join_gate_blur_overlay_unblurs_pair_and_rescues_peer_on_nsfw_reject(mod_env):
    client, spy_lk, spy_mod, settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    # Switch public-random to blur_overlay + initial_mode='video' to test blur-gated SFU unlock
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            """
            UPDATE queues
            SET join_gate_mode = 'blur_overlay', initial_mode = 'video'
            WHERE tenant_id = $1 AND name = 'public-random'
            """,
            PUBLIC_TENANT_ID,
        )
    finally:
        await conn.close()

    # --- Part A: Mutual pass lifts blur & upgrades SFU camera permissions ---
    ua = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "blur-a-001", "display_name": "BlurA", "age_verified_18": True},
        )
    ).json()
    ub = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "blur-b-002", "display_name": "BlurB", "age_verified_18": True},
        )
    ).json()
    ea = (await client.post("/v1/public/enqueue", headers=H(ua["access_token"]), json={"queue_name": "public-random"})).json()
    eb = (await client.post("/v1/public/enqueue", headers=H(ub["access_token"]), json={"queue_name": "public-random"})).json()

    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick is not None and tick["peer_blurred"] is True

    # Minting token while blurred MUST withhold camera publish!
    ta = (await client.post(f"/v1/sessions/{ea['session_id']}/token", headers=H(ea["session_token"]))).json()
    tb = (await client.post(f"/v1/sessions/{eb['session_id']}/token", headers=H(eb["session_token"]))).json()
    assert ta["peer_blurred"] is True and tb["peer_blurred"] is True
    assert jwt.decode(ta["token"], settings.livekit_api_secret, algorithms=["HS256"])["video"]["canPublish"] is False
    assert jwt.decode(tb["token"], settings.livekit_api_secret, algorithms=["HS256"])["video"]["canPublish"] is False

    # Peer A passes -> still blurred until Peer B also passes!
    p_a = await pass_join_gate(client, ea, "gradient_a")
    assert p_a["peer_blurred"] is True and p_a["waiting_for_peer"] is True
    assert len(spy_lk.permission_updates) == 0

    # Peer B passes -> BOTH unblur AND SFU camera publish unlocks!
    p_b = await pass_join_gate(client, eb, "gradient_b")
    assert p_b["peer_blurred"] is False and p_b["waiting_for_peer"] is False
    assert {u["identity"] for u in spy_lk.permission_updates} == {
        f"caller_{ea['session_id']}",
        f"caller_{eb['session_id']}",
    }

    # --- Part B: NSFW rejection mid-blur deletes room, penalizes offender, rescues innocent peer ---
    uc = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "blur-c-003", "display_name": "InnocentC", "age_verified_18": True},
        )
    ).json()
    ud = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "blur-d-004", "display_name": "NsfwD", "age_verified_18": True},
        )
    ).json()
    ec = (await client.post("/v1/public/enqueue", headers=H(uc["access_token"]), json={"queue_name": "public-random"})).json()
    ed = (await client.post("/v1/public/enqueue", headers=H(ud["access_token"]), json={"queue_name": "public-random"})).json()

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        orig_c_created = await conn.fetchval(
            "SELECT created_at FROM sessions WHERE id = $1", uuid.UUID(ec["session_id"])
        )
    finally:
        await conn.close()

    tick2 = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick2 is not None
    room_nsfw = tick2["room_name"]

    # Innocent C passes join gate
    await pass_join_gate(client, ec, "gradient_a")

    # Offender D fails classifier with high NSFW score
    spy_mod.next_result = ClassifierResult(
        nsfw_score=0.94,
        violence_score=0.01,
        labels=["explicit_nudity"],
        provider="spy_moderation",
    )
    fail_d = await client.post(
        f"/v1/sessions/{ed['session_id']}/join-gate",
        headers=H(ed["session_token"]),
        json={"frame_b64": make_test_png_b64(pattern="checker"), "content_type": "image/png"},
    )
    assert fail_d.status_code == 403
    assert room_nsfw in spy_lk.deleted_rooms

    # Innocent C MUST be rescued back to queued preserving created_at & passed status
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        c_row = await conn.fetchrow(
            "SELECT state, room_name, peer_session_id, join_gate_status, created_at FROM sessions WHERE id = $1",
            uuid.UUID(ec["session_id"]),
        )
        assert c_row["state"] == "queued"
        assert c_row["room_name"] is None
        assert c_row["peer_session_id"] is None
        assert c_row["join_gate_status"] == "passed"
        assert c_row["created_at"] == orig_c_created

        d_user = await conn.fetchrow(
            "SELECT strike_count, reputation_score, cooldown_until FROM public_users WHERE id = $1",
            uuid.UUID(ud["user_id"]),
        )
        assert d_user["strike_count"] == 1
        assert d_user["reputation_score"] == 65
        assert d_user["cooldown_until"] is not None
    finally:
        await conn.close()

    # Offender D is in cooldown and cannot immediately re-enqueue
    d_requeue = await client.post(
        "/v1/public/enqueue",
        headers=H(ud["access_token"]),
        json={"queue_name": "public-random"},
    )
    assert d_requeue.status_code == 429


# =========================================================================
# TEST 10: Blueprint §4 — Borderline score holds fail-closed for human review & admin resolution
# =========================================================================
async def test_join_gate_borderline_review_and_admin_resolution(mod_env):
    client, _spy_lk, spy_mod, _settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    u1 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-review-01", "display_name": "Rev1", "age_verified_18": True},
        )
    ).json()
    u2 = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-review-02", "display_name": "Rev2", "age_verified_18": True},
        )
    ).json()
    e1 = (await client.post("/v1/public/enqueue", headers=H(u1["access_token"]), json={"queue_name": "public-random"})).json()
    e2 = (await client.post("/v1/public/enqueue", headers=H(u2["access_token"]), json={"queue_name": "public-random"})).json()

    await pass_join_gate(client, e2, "gradient_b")

    # Borderline score (between 0.45 and 0.75) -> 202, fail-closed review, cannot match
    spy_mod.next_result = ClassifierResult(
        nsfw_score=0.58,
        violence_score=0.05,
        labels=["suggestive"],
        provider="spy_moderation",
    )
    r1 = await client.post(
        f"/v1/sessions/{e1['session_id']}/join-gate",
        headers=H(e1["session_token"]),
        json={"frame_b64": make_test_png_b64(pattern="gradient_a"), "content_type": "image/png"},
    )
    assert r1.status_code == 202
    r1_data = r1.json()
    assert r1_data["join_gate_status"] == "review"
    assert r1_data["peer_blurred"] is True
    inc_id = r1_data["incident_id"]

    # Matcher MUST NOT pair a session under human review
    assert (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"] is None

    # Admin approves the borderline incident -> session becomes passed and matches cleanly!
    res = await client.post(
        f"/v1/admin/moderation/incidents/{inc_id}/resolve",
        headers=ADMIN_HEADERS,
        json={"action": "approve", "reviewer": "mod-alice"},
    )
    assert res.status_code == 200
    assert res.json()["escalation_status"] == "resolved_approved"

    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick is not None
    assert tick["peer_blurred"] is False


# =========================================================================
# TEST 12: §7 Phase 2 — adaptive periodic moderation cadence policy,
# due-sample pull queue, and client-flag burst escalation
# =========================================================================
async def test_periodic_moderation_cadence_policy_due_samples_and_flag_burst(mod_env):
    client, spy_lk, spy_mod, settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    # Negative control: the due-samples pull queue requires an admin key
    r_noauth = await client.get("/v1/admin/moderation/due-samples")
    assert r_noauth.status_code in (401, 403, 422)

    # Trusted account: reputation 100, zero strikes, account older than the
    # trust-age window -> baseline 20s (0.05 fps) cadence
    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "per-trusted-a-001", "display_name": "Trusted", "age_verified_18": True},
        )
    ).json()
    # Fresh account: brand new -> low-trust 2s (0.5 fps) cadence
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "per-new-b-002", "display_name": "Fresh", "age_verified_18": True},
        )
    ).json()

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            "UPDATE public_users SET created_at = NOW() - INTERVAL '2 hours' WHERE id = $1",
            uuid.UUID(reg_a["user_id"]),
        )
    finally:
        await conn.close()

    enq_a = (await client.post("/v1/public/enqueue", headers=H(reg_a["access_token"]), json={"queue_name": "public-random"})).json()
    enq_b = (await client.post("/v1/public/enqueue", headers=H(reg_b["access_token"]), json={"queue_name": "public-random"})).json()
    await pass_join_gate(client, enq_a, "gradient_a")
    await pass_join_gate(client, enq_b, "gradient_b")
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick is not None  # matched -> both sessions are actively samplable

    # Pull queue: both active sessions due (next_moderation_sample_at IS NULL)
    due = (
        await client.get("/v1/admin/moderation/due-samples", headers=ADMIN_HEADERS)
    ).json()["sessions"]
    entries = {e["session_id"]: e for e in due}
    assert enq_a["session_id"] in entries
    assert enq_b["session_id"] in entries

    # DISTINCT-INPUT GATE: trusted=20s, new=2s are distinct cadences for
    # distinct trust inputs — an identical-output-for-all-inputs reader here
    # would mean the policy function is not wired up.
    assert entries[enq_a["session_id"]]["cadence_seconds"] == 20
    assert entries[enq_a["session_id"]]["stage"] == "periodic"
    assert entries[enq_b["session_id"]]["cadence_seconds"] == 2
    assert entries[enq_b["session_id"]]["stage"] == "periodic"

    # Client edge pre-filter flag: strictly an escalation trigger -> 1s burst
    flag1 = await client.post(
        f"/v1/sessions/{enq_b['session_id']}/moderation/flag",
        headers=H(enq_b["session_token"]),
        json={"reason": "client_edge_prefilter", "source": "nsfw_pre_filter"},
    )
    assert flag1.status_code == 200, flag1.text
    f1 = flag1.json()
    assert f1["cadence_seconds"] == 1
    assert f1["client_flag_count"] == 1
    assert f1["stage"] == "burst_escalated"

    # Flag counter advances (non-zero activity before any teardown asserts)
    flag2 = await client.post(
        f"/v1/sessions/{enq_b['session_id']}/moderation/flag",
        headers=H(enq_b["session_token"]),
        json={"reason": "text_toxicity", "source": "text_toxicity"},
    )
    assert flag2.status_code == 200
    assert flag2.json()["client_flag_count"] == 2

    # Due queue now shows B burst-escalated at 1s and immediately due,
    # while trusted A stays on the 20s periodic baseline
    due2 = (
        await client.get("/v1/admin/moderation/due-samples", headers=ADMIN_HEADERS)
    ).json()["sessions"]
    e2 = {e["session_id"]: e for e in due2}
    assert e2[enq_b["session_id"]]["cadence_seconds"] == 1
    assert e2[enq_b["session_id"]]["stage"] == "burst_escalated"
    assert e2[enq_a["session_id"]]["cadence_seconds"] == 20
    assert e2[enq_a["session_id"]]["stage"] == "periodic"

    # Flags are scoped: B's token cannot escalate A's session
    cross = await client.post(
        f"/v1/sessions/{enq_a['session_id']}/moderation/flag",
        headers=H(enq_b["session_token"]),
        json={"reason": "abuse", "source": "client_edge_prefilter"},
    )
    assert cross.status_code == 403


# =========================================================================
# TEST 13: §7 Phase 2 — periodic sample ingest reschedules cadence and
# mid-call NSFW hits sever the room + rescue the innocent peer
# =========================================================================
async def test_periodic_sample_ingest_reschedules_and_severs_room_on_violation(mod_env):
    client, spy_lk, spy_mod, settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "per-sample-a-001", "display_name": "SA", "age_verified_18": True},
        )
    ).json()
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "per-sample-b-002", "display_name": "SB", "age_verified_18": True},
        )
    ).json()
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            "UPDATE public_users SET created_at = NOW() - INTERVAL '2 hours' WHERE id = $1",
            uuid.UUID(reg_a["user_id"]),
        )
    finally:
        await conn.close()

    enq_a = (await client.post("/v1/public/enqueue", headers=H(reg_a["access_token"]), json={"queue_name": "public-random"})).json()
    enq_b = (await client.post("/v1/public/enqueue", headers=H(reg_b["access_token"]), json={"queue_name": "public-random"})).json()
    await pass_join_gate(client, enq_a, "gradient_a")
    await pass_join_gate(client, enq_b, "gradient_b")
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()["symmetric"]
    assert tick is not None
    room = tick["room_name"]

    # Both sessions due immediately (schedule never initialized)
    due = (
        await client.get("/v1/admin/moderation/due-samples", headers=ADMIN_HEADERS)
    ).json()["sessions"]
    assert {e["session_id"] for e in due} >= {enq_a["session_id"], enq_b["session_id"]}

    # Worker taps a clean frame from A -> pass, cadence advanced to trusted 20s
    sample_a = await client.post(
        f"/v1/admin/sessions/{enq_a['session_id']}/moderation/sample",
        headers=ADMIN_HEADERS,
        json={"frame_b64": make_test_png_b64(pattern="gradient_a"), "content_type": "image/png", "stage": "periodic"},
    )
    assert sample_a.status_code == 200, sample_a.text
    sa = sample_a.json()
    assert sa["decision"] == "pass"
    assert sa["stage"] == "periodic"
    assert sa["cadence_seconds"] == 20

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        row_a = await conn.fetchrow(
            """
            SELECT moderation_cadence_seconds, next_moderation_sample_at
            FROM sessions WHERE id = $1
            """,
            uuid.UUID(enq_a["session_id"]),
        )
        assert row_a["moderation_cadence_seconds"] == 20
        # NON-ZERO activity: schedule moved from NULL to a future timestamp
        assert row_a["next_moderation_sample_at"] is not None
        assert row_a["next_moderation_sample_at"] > datetime.now(timezone.utc)
        chk_a = await conn.fetchrow(
            """
            SELECT stage, decision FROM moderation_checks
            WHERE session_id = $1 ORDER BY checked_at DESC LIMIT 1
            """,
            uuid.UUID(enq_a["session_id"]),
        )
        assert chk_a["stage"] == "periodic" and chk_a["decision"] == "pass"
    finally:
        await conn.close()

    # Flag B's session (client pre-filter escalation), then the worker taps a
    # violating frame -> server-side check is NOT bypassed: reject, sever room,
    # rescue innocent peer A, strike offender B
    flag = await client.post(
        f"/v1/sessions/{enq_b['session_id']}/moderation/flag",
        headers=H(enq_b["session_token"]),
        json={"reason": "client_edge_prefilter", "source": "nsfw_pre_filter"},
    )
    assert flag.status_code == 200

    spy_mod.next_result = ClassifierResult(
        nsfw_score=0.94,
        violence_score=0.01,
        labels=["explicit_nudity"],
        provider="spy_moderation",
    )
    sample_b = await client.post(
        f"/v1/admin/sessions/{enq_b['session_id']}/moderation/sample",
        headers=ADMIN_HEADERS,
        json={"frame_b64": make_test_png_b64(pattern="checker"), "content_type": "image/png", "stage": "burst_escalated"},
    )
    assert sample_b.status_code == 403, sample_b.text

    assert room in spy_lk.deleted_rooms

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        row_b = await conn.fetchrow(
            "SELECT state, room_name, peer_session_id FROM sessions WHERE id = $1",
            uuid.UUID(enq_b["session_id"]),
        )
        assert row_b["state"] == "abandoned"
        assert row_b["room_name"] is None
        assert row_b["peer_session_id"] is None

        rescued = await conn.fetchrow(
            "SELECT state, room_name, peer_session_id, join_gate_status FROM sessions WHERE id = $1",
            uuid.UUID(enq_a["session_id"]),
        )
        assert rescued["state"] == "queued"
        assert rescued["room_name"] is None
        assert rescued["peer_session_id"] is None
        assert rescued["join_gate_status"] == "passed"

        offender = await conn.fetchrow(
            "SELECT strike_count, reputation_score, cooldown_until FROM public_users WHERE id = $1",
            uuid.UUID(reg_b["user_id"]),
        )
        assert offender["strike_count"] == 1
        assert offender["reputation_score"] == 65
        assert offender["cooldown_until"] is not None

        chk_b = await conn.fetchrow(
            """
            SELECT stage, decision FROM moderation_checks
            WHERE session_id = $1 ORDER BY checked_at DESC LIMIT 1
            """,
            uuid.UUID(enq_b["session_id"]),
        )
        assert chk_b["stage"] == "burst_escalated" and chk_b["decision"] == "reject"

        inc = await conn.fetchrow(
            """
            SELECT incident_type, severity, escalation_status
            FROM moderation_incidents WHERE session_id = $1
            """,
            uuid.UUID(enq_b["session_id"]),
        )
        assert inc is not None
        assert inc["incident_type"] == "nsfw_violation"
        assert inc["escalation_status"] == "auto_enforced"
    finally:
        await conn.close()


# =========================================================================
# TEST 11: Provider adapters (OpenAI + HTTP), fail-closed outage, and pure-Python PNG dHash
# =========================================================================
async def test_moderation_provider_adapters_fail_closed_and_png_dhash(mod_env):
    client, _spy_lk, spy_mod, _settings = mod_env
    H = lambda tok: {"Authorization": f"Bearer {tok}"}

    # 1. Pure-Python PNG dHash: near-duplicate small Hamming distance vs distinct image large distance
    png_a = make_test_png(pattern="gradient_a")
    png_a_tweak = make_test_png(pattern="gradient_a", pixel_tweaks={(2, 2): (5, 5, 5)})
    png_b = make_test_png(pattern="gradient_b")
    h_a = compute_frame_phash(png_a)
    h_a_tweak = compute_frame_phash(png_a_tweak)
    h_b = compute_frame_phash(png_b)
    assert phash_hamming_distance(h_a, h_a_tweak) <= 4
    assert phash_hamming_distance(h_a, h_b) >= 16

    # 2. OpenAIModerationClassifier via httpx.MockTransport
    async def openai_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-openai-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"] == "omni-moderation-latest"
        assert body["input"][0]["image_url"]["url"].startswith("data:image/png;base64,")
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "flagged": True,
                        "categories": {"sexual": True, "violence": False},
                        "category_scores": {"sexual": 0.91, "violence": 0.02},
                    }
                ]
            },
        )

    oa = OpenAIModerationClassifier(
        api_key="test-openai-key",
        transport=httpx.MockTransport(openai_handler),
    )
    oa_res = await oa.classify(png_a, "image/png")
    assert oa_res.nsfw_score == pytest.approx(0.91)
    assert oa_res.violence_score == pytest.approx(0.02)
    assert oa_res.labels == ["sexual"]

    # 3. HttpWebhookModerationClassifier via httpx.MockTransport
    async def http_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-http-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["sha256_hex"] == hashlib.sha256(png_b).hexdigest()
        return httpx.Response(
            200,
            json={
                "nsfw_score": 0.04,
                "violence_score": 0.88,
                "labels": ["graphic_violence"],
                "provider": "self_hosted_l4",
            },
        )

    hc = HttpWebhookModerationClassifier(
        url="https://mod.internal/v1/classify",
        api_key="test-http-key",
        transport=httpx.MockTransport(http_handler),
    )
    hc_res = await hc.classify(png_b, "image/png")
    assert hc_res.provider == "self_hosted_l4"
    assert hc_res.violence_score == pytest.approx(0.88)
    assert hc_res.labels == ["graphic_violence"]

    # 4. Classifier error fails closed -> 202 review, never silently passes!
    u = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "jg-outage-01", "display_name": "Outage", "age_verified_18": True},
        )
    ).json()
    e = (await client.post("/v1/public/enqueue", headers=H(u["access_token"]), json={"queue_name": "public-random"})).json()
    spy_mod.next_error = RuntimeError("Upstream moderation API timeout")

    outage_resp = await client.post(
        f"/v1/sessions/{e['session_id']}/join-gate",
        headers=H(e["session_token"]),
        json={"frame_b64": make_test_png_b64(pattern="gradient_a"), "content_type": "image/png"},
    )
    assert outage_resp.status_code == 202
    assert outage_resp.json()["join_gate_status"] == "review"
    assert outage_resp.json()["peer_blurred"] is True
    assert "classifier_error_fail_closed" in outage_resp.json()["labels"]


# =========================================================================
# TESTS r3: §7 Phase 2 — multi-signal virtual camera & video-injection defenses
# =========================================================================

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36"
)
DESKTOP_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


async def _queued_session(client, device_token):
    """Register + enqueue a public session (state 'queued', gate pending)."""
    reg = (
        await client.post(
            "/v1/public/register",
            json={
                "device_token": device_token,
                "display_name": "VcamProbe",
                "age_verified_18": True,
            },
        )
    ).json()
    enq = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg['access_token']}"},
            json={"queue_name": "public-random"},
        )
    ).json()
    assert enq["state"] == "queued"
    return enq


def _clean_telemetry(**overrides):
    payload = {
        "user_agent": DESKTOP_UA,
        "video_input_count": 2,
        "audio_input_count": 2,
        "device_labels": ["Integrated Webcam", "USB Microphone"],
        "has_touch": False,
        "platform": "Linux x86_64",
        "constraint_probe": {
            "requested": {"width": 1280, "height": 720, "fps": 30},
            "applied": {"width": 1280, "height": 720, "fps": 30},
            "response_ms": 142,
        },
    }
    payload.update(overrides)
    return payload


async def test_r3_camera_telemetry_endpoint_scores_coherence_red(mod_env):
    """RED: no ingest endpoint exists for client camera-probe telemetry and
    device/UA coherence is neither computed nor persisted."""
    client, spy_lk, spy_mod, settings = mod_env
    enq = await _queued_session(client, "vcam-tele-001")
    H = {"Authorization": f"Bearer {enq['session_token']}"}

    # Clean desktop telemetry: zero risk, no burst
    resp = await client.post(
        f"/v1/sessions/{enq['session_id']}/camera-telemetry",
        headers=H,
        json=_clean_telemetry(),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["risk_score"] == 0
    assert body["spoof_risk_score"] == 0
    assert body["burst_recommended"] is False

    # Spoofed profile: mobile UA + zero cameras + no touch + zero-latency probe
    spoof = await client.post(
        f"/v1/sessions/{enq['session_id']}/camera-telemetry",
        headers=H,
        json=_clean_telemetry(
            user_agent=MOBILE_UA,
            video_input_count=0,
            audio_input_count=0,
            device_labels=[],
            has_touch=False,
            platform="Linux armv8l",
            constraint_probe={
                "requested": {"width": 1280, "height": 720, "fps": 30},
                "applied": {"width": 1280, "height": 720, "fps": 30},
                "response_ms": 0,
            },
        ),
    )
    assert spoof.status_code == 200, spoof.text
    sbody = spoof.json()
    assert sbody["risk_score"] >= 50
    assert sbody["burst_recommended"] is True
    assert len(sbody["signals"]) >= 3
    assert sbody["spoof_risk_score"] >= 50
    assert sbody["burst_escalated"] is True
    assert sbody["cadence_seconds"] == settings.moderation_burst_cadence_seconds

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        sess = await conn.fetchrow(
            "SELECT spoof_risk_score, moderation_burst_until FROM sessions WHERE id = $1",
            uuid.UUID(enq["session_id"]),
        )
        assert sess["spoof_risk_score"] >= 50
        assert sess["moderation_burst_until"] is not None
        probe_rows = await conn.fetch(
            "SELECT risk_score, signals FROM camera_probe_signals WHERE session_id = $1 "
            "ORDER BY created_at ASC",
            uuid.UUID(enq["session_id"]),
        )
        # NON-ZERO activity: both telemetry submissions were persisted
        assert len(probe_rows) == 2
        assert probe_rows[0]["risk_score"] == 0
        assert probe_rows[1]["risk_score"] >= 50
    finally:
        await conn.close()

    # Scoped: a different session's token cannot submit telemetry here
    other = await _queued_session(client, "vcam-tele-002")
    cross = await client.post(
        f"/v1/sessions/{enq['session_id']}/camera-telemetry",
        headers={"Authorization": f"Bearer {other['session_token']}"},
        json=_clean_telemetry(),
    )
    assert cross.status_code == 403


async def test_r3_camera_telemetry_analyzer_signal_classification_red():
    """RED: the multi-signal analyzer is missing. It must classify >=3
    independent signals and treat virtual-cam labels strictly as a WEAK signal."""
    import call_center.moderation as mod

    analyze = getattr(mod, "analyze_camera_telemetry", None)
    assert analyze is not None, "analyze_camera_telemetry not implemented"

    clean = analyze(
        user_agent=DESKTOP_UA,
        video_input_count=2,
        audio_input_count=2,
        device_labels=["Integrated Webcam", "USB Microphone"],
        has_touch=False,
        platform="Linux x86_64",
        constraint_probe={
            "requested": {"width": 1280, "height": 720, "fps": 30},
            "applied": {"width": 1280, "height": 720, "fps": 30},
            "response_ms": 142,
        },
    )
    assert clean.risk_score == 0
    assert clean.signals == []
    assert clean.burst_recommended is False

    # DISTINCT-INPUT GATE: distinct spoofing profiles must produce distinct
    # signal classifications — identical-output-for-all-inputs is a broken
    # analyzer, not a pass.
    profiles = {
        "mobile_zero_cam": analyze(
            user_agent=MOBILE_UA,
            video_input_count=0,
            audio_input_count=0,
            device_labels=[],
            has_touch=False,
            platform="Linux armv8l",
        ),
        "zero_latency_probe": analyze(
            user_agent=DESKTOP_UA,
            video_input_count=2,
            audio_input_count=2,
            device_labels=["Integrated Webcam"],
            has_touch=False,
            platform="Linux x86_64",
            constraint_probe={
                "requested": {"width": 1280, "height": 720, "fps": 30},
                "applied": {"width": 640, "height": 360, "fps": 5},
                "response_ms": 0,
            },
        ),
        "virtual_label_only": analyze(
            user_agent=DESKTOP_UA,
            video_input_count=2,
            audio_input_count=2,
            device_labels=["OBS Virtual Camera"],
            has_touch=False,
            platform="Linux x86_64",
        ),
    }
    sig_sets = {k: tuple(s["signal"] for s in v.signals) for k, v in profiles.items()}
    assert len(set(sig_sets.values())) == len(profiles), sig_sets

    # Mobile UA + zero cameras + touch mismatch: strong profile -> burst
    assert profiles["mobile_zero_cam"].risk_score >= 50
    assert profiles["mobile_zero_cam"].burst_recommended is True

    # Constraint probe anomalies: non-responsive (0ms) + applied mismatch
    probe_signals = set(sig_sets["zero_latency_probe"])
    assert "probe_nonresponsive" in probe_signals
    assert "probe_constraint_mismatch" in probe_signals

    # Virtual-cam label alone is a WEAK signal: raises risk, never bursts
    assert profiles["virtual_label_only"].risk_score > 0
    assert profiles["virtual_label_only"].risk_score < 50
    assert profiles["virtual_label_only"].burst_recommended is False

    # Abnormal latency variance: suspiciously constant probe latency
    constant = analyze(
        user_agent=DESKTOP_UA,
        video_input_count=2,
        audio_input_count=2,
        device_labels=["Integrated Webcam"],
        has_touch=False,
        platform="Linux x86_64",
        constraint_probe={
            "requested": {"width": 1280, "height": 720, "fps": 30},
            "applied": {"width": 1280, "height": 720, "fps": 30},
            "response_ms": 42,
            "response_ms_history": [42, 42, 42, 42],
        },
    )
    const_signals = {s["signal"] for s in constant.signals}
    assert "probe_latency_zero_variance" in const_signals


async def test_r3_static_frame_injection_detection_red(mod_env):
    """RED: identical static frames across consecutive moderation checks are
    not detected as a static video-injection."""
    client, spy_lk, spy_mod, settings = mod_env
    enq = await _queued_session(client, "vcam-static-001")
    frame = make_test_png_b64(pattern="flat_static")

    detections = []
    for _ in range(3):
        resp = await client.post(
            f"/v1/admin/sessions/{enq['session_id']}/moderation/sample",
            headers=ADMIN_HEADERS,
            json={"frame_b64": frame, "content_type": "image/png", "stage": "periodic"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["decision"] == "pass"
        detections.append(body.get("spoof", {}).get("detection"))
    assert detections[-1] == "static_frames", detections

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        sess = await conn.fetchrow(
            "SELECT spoof_risk_score, moderation_burst_until FROM sessions WHERE id = $1",
            uuid.UUID(enq["session_id"]),
        )
        # NON-ZERO activity: risk actually accrued from repeated static frames
        assert sess["spoof_risk_score"] > 0
        assert sess["moderation_burst_until"] is not None
    finally:
        await conn.close()


async def test_r3_abab_looping_frame_detection_red(mod_env):
    """RED: a short A-B-A-B repeating frame loop across consecutive checks is
    not detected as a looping video-injection."""
    client, spy_lk, spy_mod, settings = mod_env
    enq = await _queued_session(client, "vcam-loop-001")

    # DISTINCT-INPUT GATE: A and B are genuinely distinct, non-degenerate phashes
    phash_a = compute_frame_phash(make_test_png(pattern="gradient_a"))
    phash_b = compute_frame_phash(make_test_png(pattern="gradient_b"))
    assert phash_a != 0 and phash_b != 0
    assert phash_hamming_distance(phash_a, phash_b) > 2

    detections = []
    for pattern in ("gradient_a", "gradient_b", "gradient_a", "gradient_b", "gradient_a"):
        resp = await client.post(
            f"/v1/admin/sessions/{enq['session_id']}/moderation/sample",
            headers=ADMIN_HEADERS,
            json={
                "frame_b64": make_test_png_b64(pattern=pattern),
                "content_type": "image/png",
                "stage": "periodic",
            },
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["decision"] == "pass"
        detections.append(body.get("spoof", {}).get("detection"))
    assert detections[-1] == "looping_frames", detections
    # Repeated detections accrue risk across the burst threshold (25 x 2 = 50)
    assert detections[-2] == "looping_frames", detections

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        sess = await conn.fetchrow(
            "SELECT spoof_risk_score FROM sessions WHERE id = $1",
            uuid.UUID(enq["session_id"]),
        )
        # Risk crossed the burst threshold (50) -> incident logged
        assert sess["spoof_risk_score"] >= 50
        inc = await conn.fetchrow(
            """
            SELECT incident_type, severity, escalation_status
            FROM moderation_incidents WHERE session_id = $1
            """,
            uuid.UUID(enq["session_id"]),
        )
        assert inc is not None
        assert inc["incident_type"] == "virtual_cam_spoof"
        assert inc["escalation_status"] == "pending_human_review"
    finally:
        await conn.close()


async def test_r3_legitimate_varied_frames_no_false_positive(mod_env):
    """FP guard: legitimate hardware with varied live frames must accrue zero
    spoof risk and log no incident."""
    client, spy_lk, spy_mod, settings = mod_env
    enq = await _queued_session(client, "vcam-clean-001")

    for pattern in ("gradient_a", "gradient_b", "checker", "gradient_a"):
        resp = await client.post(
            f"/v1/admin/sessions/{enq['session_id']}/moderation/sample",
            headers=ADMIN_HEADERS,
            json={
                "frame_b64": make_test_png_b64(pattern=pattern),
                "content_type": "image/png",
                "stage": "periodic",
            },
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["decision"] == "pass"
        assert body["spoof"]["detection"] is None
        assert body["spoof"]["burst_escalated"] is False

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        sess = await conn.fetchrow(
            "SELECT spoof_risk_score, moderation_burst_until FROM sessions WHERE id = $1",
            uuid.UUID(enq["session_id"]),
        )
        assert sess["spoof_risk_score"] == 0
        assert sess["moderation_burst_until"] is None
        inc = await conn.fetchval(
            "SELECT COUNT(*) FROM moderation_incidents WHERE session_id = $1",
            uuid.UUID(enq["session_id"]),
        )
        assert inc == 0
    finally:
        await conn.close()


# =========================================================================
# r4: Stronger device identity and ban-evasion hardening (Blueprint §2/§4/§6)
# =========================================================================


def _as_ip_client(base_client: httpx.AsyncClient, ip: str) -> httpx.AsyncClient:
    """A second client bound to a specific client IP via the ASGI scope."""
    app = base_client._transport.app
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(ip, 51000)),
        base_url="http://test",
    )


async def _register_and_hard_ban(client, *, ip, device_token, fingerprint):
    """Register an abuser (with a hardware fingerprint) from ``ip`` and hard-ban
    them through the real CSAM join-gate enforcement path. Returns user_id."""
    bad_png = make_test_png(pattern="gradient_a")
    H = lambda tok: {"Authorization": f"Bearer {tok}"}
    # Register the reference hash for the bad frame (exact-match short-circuit)
    reg_hash = await client.post(
        "/v1/admin/moderation/csam-hashes",
        headers=ADMIN_HEADERS,
        json={
            "source": "ncmec_voluntary",
            "frame_b64": base64.b64encode(bad_png).decode("ascii"),
            "notes": "r4 evasion-test synthetic hash",
        },
    )
    assert reg_hash.status_code == 200, reg_hash.text
    async with _as_ip_client(client, ip) as c:
        reg = await c.post(
            "/v1/public/register",
            json={
                "device_token": device_token,
                "display_name": "Abuser",
                "age_verified_18": True,
                "fingerprint": fingerprint,
            },
        )
        assert reg.status_code == 200, reg.text
        user = reg.json()
        enq = (
            await c.post(
                "/v1/public/enqueue",
                headers=H(user["access_token"]),
                json={"queue_name": "public-random"},
            )
        ).json()
        jg = await c.post(
            f"/v1/sessions/{enq['session_id']}/join-gate",
            headers=H(enq["session_token"]),
            json={
                "frame_b64": base64.b64encode(bad_png).decode("ascii"),
                "content_type": "image/png",
            },
        )
        assert jg.status_code == 403, jg.text
        return user["user_id"]


async def test_r4_banned_fingerprint_blocks_fresh_token_evasion_red(mod_env):
    """RED leg 1 (ticket): a banned user must NOT be able to evade a hard ban
    by registering a fresh random device_token from the same hardware
    fingerprint / network."""
    client, _spy_lk, _spy_mod, _settings = mod_env
    FP = "hw-fp-evasion-abc123"
    await _register_and_hard_ban(
        client, ip="203.0.113.10", device_token="r4-abuser-dev-01", fingerprint=FP
    )

    # Pre-state (non-zero activity): the ban is real — SAME device_token rejected
    same = await client.post(
        "/v1/public/register",
        json={"device_token": "r4-abuser-dev-01", "display_name": "Abuser", "age_verified_18": True},
    )
    assert same.status_code == 403, same.text

    # Evasion attempt: NEW random device_token, same fingerprint, same /24
    fresh_token = uuid.uuid4().hex + uuid.uuid4().hex
    async with _as_ip_client(client, "203.0.113.77") as c:
        ev = await c.post(
            "/v1/public/register",
            json={
                "device_token": fresh_token,
                "display_name": "Evader",
                "age_verified_18": True,
                "fingerprint": FP,
            },
        )
    assert ev.status_code == 403, (
        f"BAN EVASION: fresh device_token with banned fingerprint accepted: "
        f"{ev.status_code} {ev.text}"
    )


async def test_r4_device_challenge_keypair_pop_flow_red(mod_env):
    """RED leg 2 (ticket): server-issued device challenge binds a client
    keypair via proof-of-possession; single-use, replay-proof."""
    client, _spy_lk, _spy_mod, _settings = mod_env
    seed = uuid.uuid4().bytes + uuid.uuid4().bytes
    pk_b64 = base64.b64encode(ed25519_public_key(seed)).decode()
    async with _as_ip_client(client, "198.51.100.7") as c:
        ch = await c.post(
            "/v1/public/device/challenge",
            json={"public_key": pk_b64, "fingerprint": "hw-fp-pop-1"},
        )
        assert ch.status_code == 200, ch.text
        chj = ch.json()
        nonce = base64.b64decode(chj["nonce"])
        sig = base64.b64encode(ed25519_sign(nonce, seed)).decode()

        reg = await c.post(
            "/v1/public/register",
            json={
                "device_token": "r4-pop-dev-01",
                "age_verified_18": True,
                "public_key": pk_b64,
                "challenge_id": chj["challenge_id"],
                "signature": sig,
            },
        )
        assert reg.status_code == 200, reg.text
        assert reg.json()["attestation_level"] == "keypair_pop"

        # Replay: a consumed single-use challenge must NOT re-bind an account
        replay = await c.post(
            "/v1/public/register",
            json={
                "device_token": "r4-pop-dev-02",
                "age_verified_18": True,
                "public_key": pk_b64,
                "challenge_id": chj["challenge_id"],
                "signature": sig,
            },
        )
        assert replay.status_code == 403, f"CHALLENGE REPLAY ACCEPTED: {replay.text}"

        # Forged proof: different key signs the nonce for the same challenge key
        ch2 = await c.post("/v1/public/device/challenge", json={"public_key": pk_b64})
        assert ch2.status_code == 200, ch2.text
        other_seed = uuid.uuid4().bytes + uuid.uuid4().bytes
        bad_sig = base64.b64encode(
            ed25519_sign(base64.b64decode(ch2.json()["nonce"]), other_seed)
        ).decode()
        forged = await c.post(
            "/v1/public/register",
            json={
                "device_token": "r4-pop-dev-03",
                "age_verified_18": True,
                "public_key": pk_b64,
                "challenge_id": ch2.json()["challenge_id"],
                "signature": bad_sig,
            },
        )
        assert forged.status_code == 403, f"FORGED SIGNATURE ACCEPTED: {forged.text}"


async def test_r4_expired_challenge_rejected_red(mod_env):
    """Short-lived challenges: an expired nonce must not grant proof-of-possession."""
    client, _spy_lk, _spy_mod, _settings = mod_env
    seed = uuid.uuid4().bytes + uuid.uuid4().bytes
    pk_b64 = base64.b64encode(ed25519_public_key(seed)).decode()
    async with _as_ip_client(client, "198.51.100.8") as c:
        ch = (
            await c.post("/v1/public/device/challenge", json={"public_key": pk_b64})
        ).json()
        assert "challenge_id" in ch
        conn = await asyncpg.connect(TEST_DB_URL)
        try:
            await conn.execute(
                "UPDATE device_challenges SET expires_at = NOW() - INTERVAL '1 minute' "
                "WHERE id = $1",
                uuid.UUID(ch["challenge_id"]),
            )
        finally:
            await conn.close()
        sig = base64.b64encode(
            ed25519_sign(base64.b64decode(ch["nonce"]), seed)
        ).decode()
        reg = await c.post(
            "/v1/public/register",
            json={
                "device_token": "r4-pop-expired-01",
                "age_verified_18": True,
                "public_key": pk_b64,
                "challenge_id": ch["challenge_id"],
                "signature": sig,
            },
        )
        assert reg.status_code == 403, f"EXPIRED CHALLENGE ACCEPTED: {reg.text}"


async def test_r4_flagged_subnet_caps_trust_and_forces_burst_red(mod_env):
    """A hard-banned fingerprint also poisons its /24 as a time-bounded risk
    signal: same-subnet fresh registrations are allowed but trust-downgraded
    (capped reputation + forced burst moderation), and the risk signal expires."""
    client, _spy_lk, _spy_mod, settings = mod_env
    await _register_and_hard_ban(
        client, ip="203.0.113.10", device_token="r4-sub-abuser-01", fingerprint="hw-fp-sub-a"
    )

    # The ban recorded a NON-hard, time-bounded subnet risk signal
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        risk = await conn.fetchrow(
            "SELECT hard_block, expires_at FROM network_bans WHERE signal_kind = 'subnet' LIMIT 1"
        )
        assert risk is not None, "No subnet risk signal recorded on hard ban"
        assert risk["hard_block"] is False
        assert risk["expires_at"] > datetime.now(timezone.utc)
    finally:
        await conn.close()

    # Distinct-input control: a DIFFERENT subnet is unaffected (full trust)
    ctl = await client.post(
        "/v1/public/register",
        json={"device_token": "r4-sub-control-01", "age_verified_18": True, "fingerprint": "hw-fp-sub-ctl"},
    )
    assert ctl.status_code == 200, ctl.text
    assert ctl.json()["reputation_score"] == 100, ctl.text

    # Same subnet, different fingerprint, fresh token: allowed but degraded
    async with _as_ip_client(client, "203.0.113.99") as c:
        reg = await c.post(
            "/v1/public/register",
            json={"device_token": "r4-sub-evader-01", "age_verified_18": True, "fingerprint": "hw-fp-sub-b"},
        )
        assert reg.status_code == 200, reg.text
        assert reg.json()["reputation_score"] <= settings.network_flagged_subnet_reputation_cap
        enq = (
            await c.post(
                "/v1/public/enqueue",
                headers={"Authorization": f"Bearer {reg.json()['access_token']}"},
                json={"queue_name": "public-random"},
            )
        ).json()

        # Expired risk signal must no longer flag fresh registrations
        conn = await asyncpg.connect(TEST_DB_URL)
        try:
            await conn.execute(
                "UPDATE network_bans SET expires_at = NOW() - INTERVAL '1 minute' "
                "WHERE signal_kind = 'subnet'"
            )
            post_exp = await c.post(
                "/v1/public/register",
                json={"device_token": "r4-sub-postexp-01", "age_verified_18": True, "fingerprint": "hw-fp-sub-d"},
            )
            assert post_exp.status_code == 200, post_exp.text
            assert post_exp.json()["reputation_score"] == 100, post_exp.text
        finally:
            await conn.close()

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        sig_row = await conn.fetchrow(
            "SELECT flagged_subnet, attestation_level FROM public_user_signals WHERE user_id = $1",
            uuid.UUID(reg.json()["user_id"]),
        )
        assert sig_row is not None
        assert sig_row["flagged_subnet"] is True
        assert sig_row["attestation_level"] == "legacy_token"
        sess = await conn.fetchrow(
            "SELECT moderation_burst_until FROM sessions WHERE id = $1",
            uuid.UUID(enq["session_id"]),
        )
        assert sess["moderation_burst_until"] is not None, "Flagged subnet did not force burst moderation"
        assert sess["moderation_burst_until"] > datetime.now(timezone.utc)
    finally:
        await conn.close()


async def test_r4_attestation_policy_and_platform_hook_red(mod_env):
    """Backward compat (legacy_token default) + pluggable platform attestation
    hook + config-enforced attestation requirement."""
    client, _spy_lk, _spy_mod, _settings = mod_env
    app = client._transport.app

    # Legacy token registration still works by default (backward compat)
    reg = await client.post(
        "/v1/public/register",
        json={"device_token": "r4-legacy-dev-01", "age_verified_18": True},
    )
    assert reg.status_code == 200, reg.text
    assert reg.json()["attestation_level"] == "legacy_token"

    # Pluggable platform attestation hook (stand-in for Play Integrity / App Attest)
    app.state.device_attestation_hooks["test_vendor"] = (
        lambda token: token == "good-attestation-token"
    )
    plat = await client.post(
        "/v1/public/register",
        json={
            "device_token": "r4-plat-dev-01",
            "age_verified_18": True,
            "attestation_provider": "test_vendor",
            "attestation_token": "good-attestation-token",
        },
    )
    assert plat.status_code == 200, plat.text
    assert plat.json()["attestation_level"] == "platform_attested"

    bad = await client.post(
        "/v1/public/register",
        json={
            "device_token": "r4-plat-dev-02",
            "age_verified_18": True,
            "attestation_provider": "test_vendor",
            "attestation_token": "forged-token",
        },
    )
    assert bad.status_code == 403, f"Forged platform attestation accepted: {bad.text}"

    unknown = await client.post(
        "/v1/public/register",
        json={
            "device_token": "r4-plat-dev-03",
            "age_verified_18": True,
            "attestation_provider": "unregistered_vendor",
            "attestation_token": "whatever",
        },
    )
    assert unknown.status_code == 400, f"Unknown attestation provider accepted: {unknown.text}"

    # Policy knob: require attestation -> legacy registrations hard-fail
    app.state.settings = replace(app.state.settings, device_require_attestation=True)
    legacy2 = await client.post(
        "/v1/public/register",
        json={"device_token": "r4-legacy-dev-02", "age_verified_18": True},
    )
    assert legacy2.status_code == 403, "Legacy registration allowed while attestation required"
    plat2 = await client.post(
        "/v1/public/register",
        json={
            "device_token": "r4-plat-dev-04",
            "age_verified_18": True,
            "attestation_provider": "test_vendor",
            "attestation_token": "good-attestation-token",
        },
    )
    assert plat2.status_code == 200, plat2.text


# =========================================================================
# r5 (Blueprint §2/§7): WebRTC transport telemetry + matchmaking SLO observability
# =========================================================================

def _pcont(values: list[float], q: float) -> float | None:
    """PERCENTILE_CONT-equivalent linear interpolation (deterministic oracle)."""
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    pos = q * (len(s) - 1)
    lo = int(pos)
    if lo + 1 >= len(s):
        return s[-1]
    return s[lo] + (pos - lo) * (s[lo + 1] - s[lo])


async def test_r5_webrtc_telemetry_ingest_persists_and_scopes_red(mod_env):
    """RED: no ingest endpoint exists for client WebRTC connection telemetry
    (candidate_type / transport_protocol / relay_rtt_ms / join_latency_ms),
    and nothing persists or scopes it per session participant."""
    client, spy_lk, spy_mod, settings = mod_env
    enq = await _queued_session(client, "slo-tele-001")
    H = {"Authorization": f"Bearer {enq['session_token']}"}

    # Distinct-input gate: relay vs host reports must both land with their values
    r1 = await client.post(
        f"/v1/sessions/{enq['session_id']}/telemetry/webrtc",
        headers=H,
        json={
            "candidate_type": "relay",
            "transport_protocol": "tls",
            "relay_rtt_ms": 85.0,
            "join_latency_ms": 1234.0,
        },
    )
    assert r1.status_code == 200, r1.text
    b1 = r1.json()
    assert b1["candidate_type"] == "relay"
    assert b1["transport_protocol"] == "tls"

    r2 = await client.post(
        f"/v1/sessions/{enq['session_id']}/telemetry/webrtc",
        headers=H,
        json={
            "candidate_type": "host",
            "transport_protocol": "udp",
            "relay_rtt_ms": None,
            "join_latency_ms": 812.0,
        },
    )
    assert r2.status_code == 200, r2.text

    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        rows = await conn.fetch(
            """
            SELECT candidate_type, transport_protocol, relay_rtt_ms, join_latency_ms
            FROM webrtc_telemetry
            WHERE session_id = $1
            ORDER BY reported_at ASC
            """,
            uuid.UUID(enq["session_id"]),
        )
        # NON-ZERO activity: both distinct reports persisted, values preserved
        assert len(rows) == 2
        assert rows[0]["candidate_type"] == "relay"
        assert rows[0]["transport_protocol"] == "tls"
        assert float(rows[0]["relay_rtt_ms"]) == 85.0
        assert float(rows[0]["join_latency_ms"]) == 1234.0
        assert rows[1]["candidate_type"] == "host"
        assert rows[1]["relay_rtt_ms"] is None
        assert float(rows[1]["join_latency_ms"]) == 812.0
    finally:
        await conn.close()

    # Enum gates: candidate_type and transport_protocol are closed sets
    bad = await client.post(
        f"/v1/sessions/{enq['session_id']}/telemetry/webrtc",
        headers=H,
        json={"candidate_type": "tcp", "transport_protocol": "udp"},
    )
    assert bad.status_code == 422
    bad2 = await client.post(
        f"/v1/sessions/{enq['session_id']}/telemetry/webrtc",
        headers=H,
        json={"candidate_type": "relay", "transport_protocol": "sctp"},
    )
    assert bad2.status_code == 422

    # Scope gate: another session's token cannot write telemetry here
    other = await _queued_session(client, "slo-tele-002")
    cross = await client.post(
        f"/v1/sessions/{enq['session_id']}/telemetry/webrtc",
        headers={"Authorization": f"Bearer {other['session_token']}"},
        json={"candidate_type": "srflx", "transport_protocol": "udp"},
    )
    assert cross.status_code == 403


async def test_r5_admin_slo_summary_windows_alerts_and_empty_guard_red(mod_env):
    """RED: no admin SLO endpoint exists to compute assignment p99, assignment
    success rate, TURN relay ratio, relay/join percentiles, or evaluate
    blueprint alert thresholds over a configurable window."""
    client, spy_lk, spy_mod, settings = mod_env

    # No admin-authenticated SLO summary endpoint exists (RED: 404 route-missing;
    # post-GREEN the route exists and a wrong admin key is rejected 403).
    probe = await client.get(
        "/v1/admin/metrics/slo", headers={"X-Admin-API-Key": "wrong-key"}
    )
    assert probe.status_code in (403, 404), probe.text

    # ---- Seed two disjoint windows directly (deterministic fixtures) ----
    healthy_created = datetime.now(timezone.utc) - timedelta(minutes=9)
    breached_created = datetime.now(timezone.utc) - timedelta(minutes=55)

    healthy_lat = [500.0, 800.0, 1200.0, 2000.0]     # p99 ~1976ms -> no breach
    breached_lat = [1000.0, 2000.0, 3000.0, 5000.0]  # p99 4940ms -> breach
    healthy_join = [400.0, 600.0, 900.0, 1100.0]
    breached_join = [1000.0, 1200.0, 1500.0, 2500.0]
    breached_relay_rtt = [10.0, 40.0, 45.0]          # 3 relay rows -> ratio 3/8

    conn = await asyncpg.connect(TEST_DB_URL)
    session_ids: list[str] = []
    try:
        tenant = PUBLIC_TENANT_ID
        queue = await conn.fetchval(
            "SELECT id FROM queues WHERE tenant_id = $1 AND name = 'public-random'",
            tenant,
        )
        assert queue is not None

        async def seed_session(created_at, lat_ms):
            sid = await conn.fetchval(
                """
                INSERT INTO sessions (tenant_id, queue_id, state, created_at, matched_at)
                VALUES ($1, $2, 'ended', $3::timestamptz, $3::timestamptz + make_interval(secs => $4))
                RETURNING id
                """,
                tenant,
                queue,
                created_at,
                lat_ms / 1000.0,
            )
            return sid

        for lat in healthy_lat:
            session_ids.append(str(await seed_session(healthy_created, lat)))
        for lat in breached_lat:
            session_ids.append(str(await seed_session(breached_created, lat)))
        # One failed assignment in the breached window (still queued at eval time)
        failed_id = await conn.fetchval(
            """
            INSERT INTO sessions (tenant_id, queue_id, state, created_at)
            VALUES ($1, $2, 'queued', $3)
            RETURNING id
            """,
            tenant,
            queue,
            breached_created,
        )

        async def seed_telemetry(sid, when, cand, proto, rtt, join):
            await conn.execute(
                """
                INSERT INTO webrtc_telemetry
                    (tenant_id, session_id, candidate_type, transport_protocol,
                     relay_rtt_ms, join_latency_ms, reported_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                """,
                tenant,
                uuid.UUID(sid),
                cand,
                proto,
                rtt,
                join,
                when,
            )

        for i, sid in enumerate(session_ids[:4]):  # healthy window: all host
            await seed_telemetry(
                sid, healthy_created, "host", "udp", None, healthy_join[i]
            )
        # Breached window: 3 relay + 1 host across 4 sessions
        for i, sid in enumerate(session_ids[4:8]):
            cand = "relay" if i < 3 else "host"
            rtt = breached_relay_rtt[i] if i < 3 else None
            await seed_telemetry(
                sid, breached_created, cand, "tls", rtt, breached_join[i]
            )
    finally:
        await conn.close()

    # ---- Window 3: only healthy data -> zero alerts ----
    resp = await client.get(
        "/v1/admin/metrics/slo",
        params={"window_minutes": 15},
        headers={"X-Admin-API-Key": "wrong-key"},
    )
    assert resp.status_code == 403, "SLO endpoint must require admin auth"
    resp = await client.get(
        "/v1/admin/metrics/slo", params={"window_minutes": 15}, headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    healthy = resp.json()
    assert healthy["window_minutes"] == 15
    assert healthy["assignment_p99_ms"] == pytest.approx(_pcont(healthy_lat, 0.99), abs=1e-6)
    assert healthy["assignment_success_rate"] == pytest.approx(1.0, abs=1e-9)
    assert healthy["turn_relay_ratio"] == pytest.approx(0.0, abs=1e-9)
    assert healthy["relay_rtt_p95_ms"] is None  # no relay rows -> null, not 0
    assert healthy["join_latency_p95_ms"] == pytest.approx(_pcont(healthy_join, 0.95), abs=1e-6)
    assert healthy["sample_counts"]["sessions"] == 4
    assert healthy["sample_counts"]["matched_sessions"] == 4
    assert healthy["sample_counts"]["webrtc_reports"] == 4
    assert healthy["sample_counts"]["relay_reports"] == 0
    assert healthy["alerts"] == []

    # ---- Window 60: healthy + breached -> every breach alert fires ----
    resp = await client.get(
        "/v1/admin/metrics/slo", params={"window_minutes": 60}, headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    full = resp.json()
    all_lat = healthy_lat + breached_lat
    all_join = healthy_join + breached_join
    all_rtt = breached_relay_rtt  # only relay rows carry relay_rtt_ms
    assert full["assignment_p99_ms"] == pytest.approx(_pcont(all_lat, 0.99), abs=1e-6)
    assert full["assignment_success_rate"] == pytest.approx(8 / 9, abs=1e-6)
    assert full["turn_relay_ratio"] == pytest.approx(3 / 8, abs=1e-9)
    assert full["relay_rtt_p95_ms"] == pytest.approx(_pcont(all_rtt, 0.95), abs=1e-6)
    assert full["join_latency_p95_ms"] == pytest.approx(_pcont(all_join, 0.95), abs=1e-6)
    assert full["sample_counts"]["sessions"] == 9
    assert full["sample_counts"]["matched_sessions"] == 8
    assert full["sample_counts"]["webrtc_reports"] == 8
    assert full["sample_counts"]["relay_reports"] == 3
    fired = {a["alert"] for a in full["alerts"]}
    assert fired == {
        "assignment_p99_breach",          # p99 4860ms > 4000ms
        "assignment_success_rate_low",    # 8/9 < 0.979
        "turn_relay_ratio_high",          # 0.375 > 0.35
        "relay_rtt_high",                 # p95 43.5ms > 30ms
    }
    for a in full["alerts"]:
        assert a["value"] is not None and a["threshold"] is not None

    # ---- Empty window guard: zero sessions -> nulls/zeros, no div-by-zero ----
    resp = await client.get(
        "/v1/admin/metrics/slo", params={"window_minutes": 2}, headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    empty = resp.json()
    assert empty["assignment_p99_ms"] is None
    assert empty["assignment_success_rate"] is None
    assert empty["turn_relay_ratio"] is None
    assert empty["relay_rtt_p95_ms"] is None
    assert empty["join_latency_p95_ms"] is None
    assert empty["sample_counts"]["sessions"] == 0
    assert empty["sample_counts"]["webrtc_reports"] == 0
    assert empty["alerts"] == []
