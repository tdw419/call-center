"""Verify the chat-roulette spin sequence end-to-end against a live app.

Mirrors exactly what startRoulette() does in static/index.html:
register -> enqueue -> pre-match join gate -> (tick + poll until joinable) -> mint LiveKit token.
"""

import asyncio
import base64
import os
import struct
import sys
import zlib
from pathlib import Path

import asyncpg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import httpx  # noqa: E402
from migrate import apply_migrations  # noqa: E402
from seed import seed  # noqa: E402

from call_center.app import create_app  # noqa: E402
from call_center.config import Settings  # noqa: E402
from call_center.livekit_client import LiveKitGateway  # noqa: E402

ADMIN = {"X-Admin-API-Key": "dev-admin-api-key"}
DB_URL = os.environ.get(
    "DATABASE_URL", "postgresql:///call_center?host=/var/run/postgresql"
)


def _make_clean_png(seed_byte: int) -> str:
    """Generate a tiny valid 8x8 RGB PNG encoded as base64."""
    w, h = 8, 8
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(((x * 24 + seed_byte) & 0xFF, (y * 24 + 40) & 0xFF, 180))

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


async def enqueue(client: httpx.AsyncClient, device: str, topics: list[str], seed_byte: int = 10) -> dict:
    """Register + enqueue + pass T=0s join gate: the state startRoulette() sets up before spinning."""
    reg = (
        await client.post(
            "/v1/public/register",
            json={"device_token": device, "display_name": device, "age_verified_18": True},
        )
    ).json()
    enq = (
        await client.post(
            "/v1/public/enqueue",
            headers={"Authorization": "Bearer " + reg["access_token"]},
            json={"queue_name": "public-random", "topics": topics},
        )
    ).json()
    gate = await client.post(
        f"/v1/sessions/{enq['session_id']}/join-gate",
        headers={"Authorization": "Bearer " + enq["session_token"]},
        json={"frame_b64": _make_clean_png(seed_byte), "content_type": "image/png"},
    )
    assert gate.status_code == 200 and gate.json()["join_gate_status"] == "passed", gate.text
    return {"session": enq["session_id"], "token": enq["session_token"]}


async def poll(client: httpx.AsyncClient, who: dict) -> str:
    info = (
        await client.get(
            f"/v1/sessions/{who['session']}",
            headers={"Authorization": "Bearer " + who["token"]},
        )
    ).json()
    return info["state"]


async def mint(client: httpx.AsyncClient, who: dict) -> dict:
    minted = (
        await client.post(
            f"/v1/sessions/{who['session']}/token",
            headers={"Authorization": "Bearer " + who["token"]},
        )
    ).json()
    assert "token" in minted and minted["room_name"], minted
    return {"session": who["session"], "room": minted["room_name"], "token": minted["token"][:20] + "..."}


async def main() -> None:
    await apply_migrations(DB_URL)
    await seed(DB_URL)
    # Fresh slate like the test fixture: drop leftover rows from earlier runs.
    conn = await asyncpg.connect(DB_URL)
    await conn.execute(
        """
        TRUNCATE csam_hashes, usage_events, recordings, session_consents, sessions,
                 caller_invites, match_history, user_blocks, public_users,
                 supervisors, agents, queues, retention_policies, tenants
        CASCADE
        """
    )
    await conn.close()
    await seed(DB_URL)

    settings = Settings.from_env()
    app = create_app(
        settings=settings, livekit_gateway=LiveKitGateway("http://lk", "k", "s")
    )

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://t"
        ) as client:
            a = await enqueue(client, "verify-roulette-a", ["rust"], seed_byte=11)
            b = await enqueue(client, "verify-roulette-b", ["linux"], seed_byte=77)

            # The spin loop both startRoulette() callers run: tick + poll until paired.
            states = {"a": "queued", "b": "queued"}
            for _ in range(60):  # ~30s of spin iterations
                await client.post("/v1/admin/tick", headers=ADMIN)
                states["a"] = await poll(client, a)
                states["b"] = await poll(client, b)
                if states["a"] in ("matched", "connecting", "active"):
                    break
                await asyncio.sleep(0.05)

            assert states["a"] in ("matched", "connecting", "active"), states
            assert states["b"] == states["a"], states

            a_minted = await mint(client, a)
            b_minted = await mint(client, b)
            print("spin A:", a_minted)
            print("spin B:", b_minted)
            assert a_minted["room"] == b_minted["room"], "paired sessions must share one room"
            print("PASS: two strangers paired into room", a_minted["room"])


if __name__ == "__main__":
    asyncio.run(main())
