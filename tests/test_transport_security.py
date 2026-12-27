"""r2: TURN over TCP/TLS 443 config, ephemeral ICE credentials, DTLS fingerprint check.

Blueprint §1 (NAT traversal / relay sizing), §5 (media server vulnerabilities),
§7 Phase 1 ("Provision regional TURN over TCP/TLS port 443 with ephemeral
API-issued credentials") and §7 Phase 2 ("Enforce DTLS certificate
a=fingerprint verification ... enforce TLS/WSS on all signaling channels").
"""

import base64
import hashlib
import hmac as hmac_mod
import json
import os
from dataclasses import replace
from pathlib import Path

import asyncpg
import httpx
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]

import sys  # noqa: E402

sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from call_center.config import Settings  # noqa: E402

TEST_DB_URL = os.environ.get(
    "DATABASE_URL", "postgresql:///call_center?host=/var/run/postgresql"
)
ADMIN_HEADERS = {"X-Admin-API-Key": "dev-admin-api-key"}
TURN_SECRET = "turn-shared-secret-at-least-32-characters!!"


# =========================================================================
# RED leg 1: livekit.yaml must configure TURN over TLS on port 443
# =========================================================================
def test_livekit_yaml_has_turn_tls_443():
    cfg = yaml.safe_load((ROOT / "livekit.yaml").read_text())
    assert "turn" in cfg, "livekit.yaml has no turn: section (baseline gap)"
    turn = cfg["turn"]
    assert turn.get("enabled") is True
    assert int(turn.get("tls_port", 0)) == 443, "TURN TLS must listen on 443"
    assert turn.get("domain"), "TURN must have a domain configured"
    # Local-dev constraint: no on-disk Let's Encrypt certs required.
    assert turn.get("external_tls") is True or not (
        turn.get("cert_file") and turn.get("key_file")
    ), "TURN config must not require real TLS certs on disk for local dev"


def test_docker_compose_maps_turn_tls_443():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    lk = compose["services"]["livekit"]
    port_strs = [str(p) for p in (lk.get("ports") or [])]
    assert any(
        p.split(":")[1].split("/")[0] == "443" for p in port_strs
    ), f"docker-compose must publish host 443 for TURN TLS, got {port_strs}"


# =========================================================================
# RED leg 2: RFC 5766 / coturn REST ephemeral credential minting
# =========================================================================
def _expected_coturn_password(secret: str, username: str) -> str:
    digest = hmac_mod.new(
        secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def test_mint_ephemeral_turn_credentials_distinct_ttl_outputs():
    from call_center.livekit_client import mint_ephemeral_turn_credentials

    now = 1_800_000_000
    mints = [
        mint_ephemeral_turn_credentials(
            shared_secret=TURN_SECRET,
            domain="turn.example.com",
            ttl_seconds=ttl,
            now=now,
        )
        for ttl in (120, 300, 600)
    ]

    # DISTINCT-INPUT GATE: >=3 distinct (username, credential) pairs for
    # distinct TTL inputs — a constant-output minter is a broken reader.
    usernames = {m["username"] for m in mints}
    creds = {m["credential"] for m in mints}
    assert len(usernames) == 3, f"distinct TTLs must mint distinct usernames, got {usernames}"
    assert len(creds) == 3, "distinct TTLs must mint distinct HMAC credentials"

    # Coturn REST spec: username = expiry unix ts, password = b64(HMAC-SHA1(secret, username))
    for m, ttl in zip(mints, (120, 300, 600)):
        assert m["username"].isdigit()
        assert int(m["username"]) == now + ttl
        assert hmac_mod.compare_digest(
            m["credential"], _expected_coturn_password(TURN_SECRET, m["username"])
        ), "credential is not base64(HMAC-SHA1(shared_secret, username))"

    urls = mints[0]["urls"]
    assert any(u.startswith("turns:") and ":443?transport=tcp" in u for u in urls), urls
    assert any(u.startswith("turn:") and ":443?transport=tcp" in u for u in urls), urls


def test_mint_ephemeral_turn_credentials_shifts_with_now():
    from call_center.livekit_client import mint_ephemeral_turn_credentials

    a = mint_ephemeral_turn_credentials(
        shared_secret=TURN_SECRET, domain="turn.example.com", ttl_seconds=300, now=1_800_000_000
    )
    b = mint_ephemeral_turn_credentials(
        shared_secret=TURN_SECRET, domain="turn.example.com", ttl_seconds=300, now=1_800_000_900
    )
    assert int(b["username"]) == int(a["username"]) + 900


def test_mint_ephemeral_turn_credentials_rejects_bad_inputs():
    from call_center.livekit_client import mint_ephemeral_turn_credentials

    with pytest.raises(ValueError):
        mint_ephemeral_turn_credentials(shared_secret="", domain="turn.example.com", ttl_seconds=300)
    with pytest.raises(ValueError):
        mint_ephemeral_turn_credentials(
            shared_secret=TURN_SECRET, domain="turn.example.com", ttl_seconds=0
        )
    with pytest.raises(ValueError):
        mint_ephemeral_turn_credentials(
            shared_secret=TURN_SECRET, domain="", ttl_seconds=300
        )


# =========================================================================
# RED leg 3: DTLS a=fingerprint + signaling URL verification
# =========================================================================
VALID_FP = "9A:2B:C3:4D:5E:6F:70:81:92:A3:B4:C5:D6:E7:F8:09:1A:2B:C3:4D:5E:6F:70:81:92:A3:B4:C5:D6:E7:F8:09"


def _sdp_with_fingerprint(fp: str, algo: str = "sha-256") -> str:
    return (
        "v=0\r\n"
        "o=- 123 123 IN IP4 0.0.0.0\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        f"a=fingerprint:{algo} {fp}\r\n"
        "a=setup:actpass\r\n"
    )


def test_verify_sdp_dtls_fingerprint_accepts_valid_sha256():
    from call_center.livekit_client import verify_sdp_dtls_fingerprint

    normalized = verify_sdp_dtls_fingerprint(_sdp_with_fingerprint(VALID_FP))
    assert normalized == VALID_FP.lower()


def test_verify_sdp_dtls_fingerprint_rejects_missing_or_empty():
    from call_center.livekit_client import verify_sdp_dtls_fingerprint

    no_fp = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(no_fp)
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint(""))
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint("   "))


def test_verify_sdp_dtls_fingerprint_rejects_weak_algorithms():
    from call_center.livekit_client import verify_sdp_dtls_fingerprint

    weak_sha1 = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33"
    for algo in ("sha-1", "md5", "sha-224"):
        with pytest.raises(ValueError):
            verify_sdp_dtls_fingerprint(_sdp_with_fingerprint(weak_sha1, algo=algo))


def test_verify_sdp_dtls_fingerprint_rejects_malformed_hex():
    from call_center.livekit_client import verify_sdp_dtls_fingerprint

    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint("zz:11:22:33" + ":00" * 28))
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint("AA:BB" + ":00" * 29 + ":0G"))
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint("AA:BB:CC"))  # wrong length


def test_verify_sdp_dtls_fingerprint_rejects_mismatch():
    from call_center.livekit_client import verify_sdp_dtls_fingerprint

    other_fp = "AB" + ":CD" * 31
    assert other_fp.lower() != VALID_FP.lower()
    with pytest.raises(ValueError):
        verify_sdp_dtls_fingerprint(_sdp_with_fingerprint(VALID_FP), expected=other_fp)
    # Matching expected fingerprint (case-insensitive) passes.
    out = verify_sdp_dtls_fingerprint(_sdp_with_fingerprint(VALID_FP), expected=VALID_FP)
    assert out == VALID_FP.lower()


def test_verify_signaling_url_requires_wss_or_https():
    from call_center.livekit_client import verify_signaling_url

    assert verify_signaling_url("wss://sfu.example.com") == "wss://sfu.example.com"
    assert verify_signaling_url("https://sfu.example.com") == "https://sfu.example.com"
    for bad in ("ws://localhost:7880", "http://api:8000", "tcp://whatever"):
        with pytest.raises(ValueError):
            verify_signaling_url(bad)


# =========================================================================
# RED leg 4: /v1/sessions/{id}/token returns ephemeral ice_servers when
# TURN is configured; production WSS enforcement at app construction
# =========================================================================
@pytest.fixture
async def turn_env():
    from call_center.app import create_app
    from call_center.livekit_client import LiveKitGateway
    from migrate import apply_migrations
    from seed import seed

    base = Settings(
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
    settings = replace(
        base,
        turn_domain="turn.example.com",
        turn_tls_port=443,
        turn_shared_secret=TURN_SECRET,
        turn_credential_ttl_seconds=300,
        turn_force_relay=True,
    )
    await apply_migrations(TEST_DB_URL)
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            """
            TRUNCATE csam_hashes, usage_events, recordings, session_consents, sessions,
                     caller_invites, match_history, user_blocks, public_users,
                     supervisors, agents, queues, retention_policies, tenants
            CASCADE
            """
        )
    finally:
        await conn.close()
    await seed(TEST_DB_URL)

    app = create_app(
        settings=settings,
        livekit_gateway=LiveKitGateway(
            settings.livekit_url, settings.livekit_api_key, settings.livekit_api_secret
        ),
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, settings


async def _match_public_pair(client: httpx.AsyncClient) -> tuple[dict, dict]:
    reg_a = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-turn-a-01", "display_name": "TurnA", "age_verified_18": True},
        )
    ).json()
    reg_b = (
        await client.post(
            "/v1/public/register",
            json={"device_token": "device-turn-b-02", "display_name": "TurnB", "age_verified_18": True},
        )
    ).json()
    enq_a = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_a['access_token']}"},
            json={"queue_name": "public-random", "topics": ["rust"]},
        )
    ).json()
    enq_b = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": f"Bearer {reg_b['access_token']}"},
            json={"queue_name": "public-random", "topics": ["rust"]},
        )
    ).json()
    await _pass_join_gate(client, enq_a, "gradient_a")
    await _pass_join_gate(client, enq_b, "gradient_b")
    tick = (await client.post("/v1/admin/tick", headers=ADMIN_HEADERS)).json()
    assert tick["symmetric"] is not None, "pair did not match"
    return enq_a, enq_b


async def _pass_join_gate(client: httpx.AsyncClient, enq: dict, pattern: str) -> None:
    import struct
    import zlib

    def make_png(pattern: str) -> bytes:
        raw = bytearray()
        for y in range(16):
            raw.append(0)
            for x in range(16):
                if pattern == "gradient_a":
                    r, g, b = (x * 16 + y * 3) & 0xFF, (y * 14 + 20) & 0xFF, ((x ^ y) * 12) & 0xFF
                else:
                    r, g, b = ((15 - x) * 16) & 0xFF, ((15 - y) * 15) & 0xFF, (x * 9 + 70) & 0xFF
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
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw)))
            + chunk(b"IEND", b"")
        )

    resp = await client.post(
        f"/v1/sessions/{enq['session_id']}/join-gate",
        headers={"Authorization": f"Bearer {enq['session_token']}"},
        json={
            "frame_b64": base64.b64encode(make_png(pattern)).decode("ascii"),
            "content_type": "image/png",
        },
    )
    assert resp.status_code == 200, resp.text


async def test_token_endpoint_returns_ephemeral_ice_servers(turn_env):
    client, settings = turn_env
    enq_a, enq_b = await _match_public_pair(client)

    tok_a = await client.post(
        f"/v1/sessions/{enq_a['session_id']}/token",
        headers={"Authorization": f"Bearer {enq_a['session_token']}"},
    )
    tok_b = await client.post(
        f"/v1/sessions/{enq_b['session_id']}/token",
        headers={"Authorization": f"Bearer {enq_b['session_token']}"},
    )
    assert tok_a.status_code == 200 and tok_b.status_code == 200
    body_a = tok_a.json()
    assert "ice_servers" in body_a, "token response must include ephemeral ice_servers when TURN is configured"
    ice = body_a["ice_servers"]
    assert isinstance(ice, list) and len(ice) >= 1
    entry = ice[0]
    assert any(u == "turns:turn.example.com:443?transport=tcp" for u in entry["urls"]), entry["urls"]
    assert entry["username"].isdigit()
    assert hmac_mod.compare_digest(
        entry["credential"],
        _expected_coturn_password(settings.turn_shared_secret, entry["username"]),
    ), "ice_servers credential is not coturn HMAC-SHA1 format"
    assert entry["username"].isdigit() and int(entry["username"]) > 0
    # Relay-only policy for public stranger pools so peer IPs never leak.
    assert entry.get("ice_transport_policy") == "relay"

    # Two distinct identities each get their own mint (both valid coturn format).
    body_b = tok_b.json()
    assert "ice_servers" in body_b
    assert hmac_mod.compare_digest(
        body_b["ice_servers"][0]["credential"],
        _expected_coturn_password(
            settings.turn_shared_secret, body_b["ice_servers"][0]["username"]
        ),
    )


async def test_token_endpoint_omits_ice_servers_without_turn_config():
    from call_center.app import create_app
    from call_center.livekit_client import LiveKitGateway
    from migrate import apply_migrations
    from seed import seed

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
    conn = await asyncpg.connect(TEST_DB_URL)
    try:
        await conn.execute(
            """
            TRUNCATE csam_hashes, usage_events, recordings, session_consents, sessions,
                     caller_invites, match_history, user_blocks, public_users,
                     supervisors, agents, queues, retention_policies, tenants
            CASCADE
            """
        )
    finally:
        await conn.close()
    await seed(TEST_DB_URL)
    app = create_app(
        settings=settings,
        livekit_gateway=LiveKitGateway(
            settings.livekit_url, settings.livekit_api_key, settings.livekit_api_secret
        ),
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            enq_a, _enq_b = await _match_public_pair(client)
            tok = await client.post(
                f"/v1/sessions/{enq_a['session_id']}/token",
                headers={"Authorization": f"Bearer {enq_a['session_token']}"},
            )
            assert tok.status_code == 200
            assert "ice_servers" not in tok.json(), (
                "no ice_servers should be advertised when TURN is not configured"
            )


def test_require_wss_in_prod_rejects_insecure_signaling():
    from call_center.app import create_app

    settings = Settings(
        database_url=TEST_DB_URL,
        app_jwt_secret="test-secret-key-32-bytes-minimum-123456",
        admin_api_key="dev-admin-api-key",
        livekit_url="ws://localhost:7880",
        livekit_api_key="devkey",
        livekit_api_secret="devsecret_must_be_at_least_32_characters_long",
        s3_recording_bucket="test-bucket",
        run_background_worker=False,
        require_wss_in_prod=True,
    )
    with pytest.raises(ValueError):
        create_app(settings=settings)

    # wss:// URL passes the gate
    ok = replace(settings, livekit_url="wss://sfu.example.com")
    create_app(settings=ok)
