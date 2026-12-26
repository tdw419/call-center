from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

import jwt
from fastapi import Header, HTTPException, Request
from pydantic import BaseModel


class ActorClaims(BaseModel):
    tenant_id: UUID
    identity: str
    role: Literal["caller", "agent", "supervisor", "public_user", "employee"]
    session_id: UUID | None = None
    agent_id: UUID | None = None
    supervisor_id: UUID | None = None
    user_id: UUID | None = None


def issue_actor_jwt(
    claims: ActorClaims, secret: str, ttl_minutes: int = 120
) -> str:
    payload = claims.model_dump(mode="json")
    payload["exp"] = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_actor_jwt(token: str, secret: str) -> ActorClaims:
    try:
        data = jwt.decode(token, secret, algorithms=["HS256"])
        return ActorClaims(**data)
    except jwt.PyJWTError as exc:
        raise HTTPException(401, "Invalid or expired token") from exc


def get_actor(
    request: Request,
    authorization: str = Header(...),
) -> ActorClaims:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing Bearer token")
    secret = request.app.state.settings.app_jwt_secret
    return decode_actor_jwt(authorization[7:], secret)


def require_admin(
    request: Request,
    x_admin_api_key: str = Header(...),
) -> None:
    expected = request.app.state.settings.admin_api_key
    if x_admin_api_key != expected:
        raise HTTPException(403, "Invalid admin API key")
