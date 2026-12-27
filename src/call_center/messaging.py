"""Real-time SMS / WhatsApp-style messaging hub & persistence helpers.

Supports:
  - Persistent 1:1 direct threads and 3-way visibly chaperoned threads
  - Idempotent message sending (client_msg_id)
  - Delivery & Read receipts (sent -> delivered -> read)
  - Live WebSocket push (messages, typing indicators, receipts, chaperone events)
  - Bidirectional blocklist enforcement (user_blocks global & tenant scopes)
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Literal
from uuid import UUID

import asyncpg
from fastapi import WebSocket


def direct_pair_key(user_a: UUID, user_b: UUID) -> str:
    """Canonical ordering key so two users share exactly one direct thread."""
    a, b = str(user_a), str(user_b)
    return f"{a}:{b}" if a < b else f"{b}:{a}"


async def is_blocked_between(
    conn: asyncpg.Connection,
    *,
    tenant_id: UUID,
    user_a: UUID,
    user_b: UUID,
) -> bool:
    """Return True if either user blocked the other globally or in this tenant."""
    val = await conn.fetchval(
        """
        SELECT 1 FROM user_blocks
        WHERE (
            scope = 'global'
            OR (scope = 'tenant' AND tenant_id = $1)
        )
        AND (
            (blocker_id = $2 AND blocked_id = $3)
            OR (blocker_id = $3 AND blocked_id = $2)
        )
        LIMIT 1
        """,
        tenant_id,
        user_a,
        user_b,
    )
    return val is not None


def serialize_message(row: Any) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "conversation_id": str(row["conversation_id"]),
        "sender_user_id": str(row["sender_user_id"]),
        "sender_role": row["sender_role"],
        "sender_display_name": row["sender_display_name"],
        "message_type": row["message_type"],
        "body": "[Message removed by chaperone]" if row["redacted"] else row["body"],
        "client_msg_id": row["client_msg_id"],
        "status": row["status"],
        "flagged": bool(row["flagged"]),
        "flagged_reason": row["flagged_reason"],
        "redacted": bool(row["redacted"]),
        "created_at": row["created_at"].isoformat(),
    }


async def persist_message_tx(
    conn: asyncpg.Connection,
    *,
    conversation_id: UUID,
    sender_user_id: UUID,
    sender_role: Literal["participant", "chaperone", "system"],
    sender_display_name: str,
    body: str,
    message_type: Literal["text", "chaperone_notice", "system"] = "text",
    client_msg_id: str | None = None,
) -> tuple[dict[str, Any], list[UUID], bool]:
    """Insert a message (idempotently by client_msg_id) and create recipient receipts.

    Returns (serialized_message, recipient_user_ids, created_new).
    """
    existing = None
    if client_msg_id:
        existing = await conn.fetchrow(
            """
            SELECT * FROM messages
            WHERE conversation_id = $1
              AND sender_user_id = $2
              AND client_msg_id = $3
            """,
            conversation_id,
            sender_user_id,
            client_msg_id,
        )

    members = await conn.fetch(
        "SELECT user_id FROM conversation_members WHERE conversation_id = $1",
        conversation_id,
    )
    recipient_ids = [r["user_id"] for r in members if r["user_id"] != sender_user_id]

    if existing is not None:
        return serialize_message(existing), recipient_ids, False

    row = await conn.fetchrow(
        """
        INSERT INTO messages (
            conversation_id, sender_user_id, sender_role, sender_display_name,
            message_type, body, client_msg_id, status
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 'sent')
        RETURNING *
        """,
        conversation_id,
        sender_user_id,
        sender_role,
        sender_display_name,
        message_type,
        body,
        client_msg_id,
    )

    for rid in recipient_ids:
        await conn.execute(
            """
            INSERT INTO message_receipts (message_id, user_id)
            VALUES ($1, $2)
            ON CONFLICT (message_id, user_id) DO NOTHING
            """,
            row["id"],
            rid,
        )

    await conn.execute(
        "UPDATE conversations SET last_message_at = $2 WHERE id = $1",
        conversation_id,
        row["created_at"],
    )

    return serialize_message(row), recipient_ids, True


class MessagingHub:
    """In-memory WebSocket connection registry for real-time messaging & chaperone events."""

    def __init__(self) -> None:
        self._sockets: dict[UUID, set[WebSocket]] = defaultdict(set)

    def connect(self, user_id: UUID, ws: WebSocket) -> None:
        self._sockets[user_id].add(ws)

    def disconnect(self, user_id: UUID, ws: WebSocket) -> None:
        conns = self._sockets.get(user_id)
        if not conns:
            return
        conns.discard(ws)
        if not conns:
            self._sockets.pop(user_id, None)

    def is_online(self, user_id: UUID) -> bool:
        return bool(self._sockets.get(user_id))

    async def send_to_user(self, user_id: UUID, event: dict[str, Any]) -> bool:
        conns = list(self._sockets.get(user_id) or ())
        if not conns:
            return False
        delivered = False
        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_json(event)
                delivered = True
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(user_id, ws)
        return delivered

    async def broadcast_to_users(
        self, user_ids: list[UUID], event: dict[str, Any]
    ) -> list[UUID]:
        delivered_to: list[UUID] = []
        for uid in set(user_ids):
            if await self.send_to_user(uid, event):
                delivered_to.append(uid)
        return delivered_to
