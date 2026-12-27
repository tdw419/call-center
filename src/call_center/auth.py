from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
from typing import Literal
from uuid import UUID

import jwt
from fastapi import Header, HTTPException, Request
from pydantic import BaseModel


class ActorClaims(BaseModel):
    tenant_id: UUID
    identity: str
    role: Literal["caller", "agent", "supervisor", "public_user", "employee", "chaperone"]
    session_id: UUID | None = None
    agent_id: UUID | None = None
    supervisor_id: UUID | None = None
    chaperone_id: UUID | None = None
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


# ---------------------------------------------------------------------------
# r4 (Blueprint §2/§4/§6): stronger device identity — privacy-preserving
# hashed network/device signals. Only salted/HMAC hashes of IPs, subnets and
# fingerprints are ever stored or looked up (GDPR/CCPA minimization).
# ---------------------------------------------------------------------------

def hmac_signal(hmac_key: bytes, value: str) -> bytes:
    """Keyed HMAC-SHA256 of a network/device signal value. Never store plaintext."""
    return hmac.new(hmac_key, value.encode("utf-8"), hashlib.sha256).digest()


def subnet_of_ip(ip: str) -> str:
    """Coarse network bucket for an IP: /24 for IPv4, /64 for IPv6.

    Deliberately coarse: CGNAT/mobile pools collapse into one bucket so the
    risk signal can degrade trust without poisoning individual users.
    """
    addr = ipaddress.ip_address(ip)
    prefix = 24 if addr.version == 4 else 64
    net = ipaddress.ip_network((addr, prefix), strict=False)
    return str(net.network_address) + "/" + str(net.prefixlen)
