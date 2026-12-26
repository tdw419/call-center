from datetime import timedelta
import base64
import hashlib
import hmac
import re
import time
from typing import Any

from livekit import api as lk_api


TRACK_SOURCE_MAP = {
    "microphone": lk_api.TrackSource.MICROPHONE,
    "camera": lk_api.TrackSource.CAMERA,
    "screen_share": lk_api.TrackSource.SCREEN_SHARE,
}


# ---------------------------------------------------------------------------
# r2: TURN over TCP/TLS 443 — RFC 5766 / coturn REST ephemeral credentials
# (LiveKit "TURN with shared secret" REST scheme: username = expiry unix ts,
#  password = base64(HMAC-SHA1(shared_secret, username))).
# ---------------------------------------------------------------------------

_MIN_TURN_SECRET_LEN = 32


def mint_ephemeral_turn_credentials(
    *,
    shared_secret: str,
    domain: str,
    ttl_seconds: int,
    tls_port: int = 443,
    now: int | None = None,
) -> dict[str, Any]:
    """Mint time-limited ephemeral TURN credentials (coturn REST spec).

    Returns a dict with ``username``, ``credential`` and ``urls`` (TCP/TLS on
    the configured TLS port, default 443). Credentials are valid only until
    ``now + ttl_seconds``; the shared secret never leaves the server.
    """
    if not shared_secret or len(shared_secret) < _MIN_TURN_SECRET_LEN:
        raise ValueError(
            f"TURN shared secret must be at least {_MIN_TURN_SECRET_LEN} characters"
        )
    if ttl_seconds <= 0:
        raise ValueError("TURN credential TTL must be positive")
    if not domain:
        raise ValueError("TURN domain must be configured")

    expiry = int(now if now is not None else time.time()) + int(ttl_seconds)
    username = str(expiry)
    digest = hmac.new(
        shared_secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1
    ).digest()
    credential = base64.b64encode(digest).decode("ascii")
    return {
        "username": username,
        "credential": credential,
        "urls": [
            f"turns:{domain}:{tls_port}?transport=tcp",
            f"turn:{domain}:{tls_port}?transport=tcp",
        ],
    }


# ---------------------------------------------------------------------------
# r2: DTLS a=fingerprint verification (blueprint §7 Phase 2)
# ---------------------------------------------------------------------------

_FINGERPRINT_RE = re.compile(r"^a=fingerprint:([A-Za-z0-9-]+)\s+(\S+)\s*$", re.MULTILINE)
_MIN_SHA256_BYTES = 32


def verify_sdp_dtls_fingerprint(sdp: str, *, expected: str | None = None) -> str:
    """Validate every DTLS ``a=fingerprint`` in an SDP offer/answer.

    Rejects: missing fingerprints, empty values, weak/non-SHA-256 algorithms,
    malformed hex, and (when ``expected`` is given) mismatched certificates.
    Returns the normalized (lowercase, colon-separated) fingerprint.
    """
    matches = _FINGERPRINT_RE.findall(sdp)
    if not matches:
        raise ValueError("SDP contains no DTLS a=fingerprint attribute")
    for algo, value in matches:
        if algo.lower() != "sha-256":
            raise ValueError(f"weak or unsupported DTLS fingerprint algorithm '{algo}' (require sha-256)")
        if not value or not value.strip():
            raise ValueError("empty DTLS fingerprint value")
        hex_part = value.replace(":", "")
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", hex_part):
            raise ValueError(f"malformed SHA-256 fingerprint: '{value}'")
        if len(bytes.fromhex(hex_part)) < _MIN_SHA256_BYTES:
            raise ValueError("DTLS fingerprint too short to be a SHA-256 certificate hash")
    normalized = matches[0][1].lower()
    if expected is not None:
        if normalized != expected.strip().lower():
            raise ValueError(
                "DTLS fingerprint mismatch: certificate does not match expected identity"
            )
    return normalized


def verify_signaling_url(url: str) -> str:
    """Enforce TLS-secured signaling (WSS/HTTPS). Non-TLS schemes are rejected."""
    parsed = url.strip()
    if parsed.startswith("wss://") or parsed.startswith("https://"):
        return parsed
    raise ValueError(f"insecure signaling URL '{url}' (require wss:// or https://)")


class LiveKitGateway:
    """Thin gateway around livekit-api so crypto stays real while RPC can be faked in tests."""

    def __init__(self, url: str, api_key: str, api_secret: str) -> None:
        self.url = url
        self.api_key = api_key
        self.api_secret = api_secret

    def mint_token(
        self,
        *,
        identity: str,
        room_name: str,
        can_publish: bool,
        can_subscribe: bool = True,
        can_publish_data: bool = True,
        can_publish_sources: list[str] | None = None,
        hidden: bool = False,
        ttl_seconds: int = 120,
    ) -> str:
        grant_kwargs: dict[str, Any] = {
            "room_join": True,
            "room": room_name,
            "can_publish": can_publish,
            "can_subscribe": can_subscribe,
            "can_publish_data": can_publish_data,
            "hidden": hidden,
        }
        if can_publish_sources is not None:
            grant_kwargs["can_publish_sources"] = can_publish_sources

        grants = lk_api.VideoGrants(**grant_kwargs)
        return (
            lk_api.AccessToken(self.api_key, self.api_secret)
            .with_identity(identity)
            .with_ttl(timedelta(seconds=ttl_seconds))
            .with_grants(grants)
            .to_jwt()
        )

    def verify_webhook(self, body: str, auth_header: str) -> Any:
        receiver = lk_api.WebhookReceiver(
            lk_api.TokenVerifier(self.api_key, self.api_secret)
        )
        return receiver.receive(body, auth_header)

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
        sources = [
            TRACK_SOURCE_MAP[s]
            for s in (can_publish_sources or [])
            if s in TRACK_SOURCE_MAP
        ]
        async with lk_api.LiveKitAPI(
            self.url, self.api_key, self.api_secret
        ) as lk:
            await lk.room.update_participant(
                lk_api.UpdateParticipantRequest(
                    room=room_name,
                    identity=identity,
                    permission=lk_api.ParticipantPermission(
                        can_subscribe=can_subscribe,
                        can_publish=can_publish,
                        can_publish_data=can_publish_data,
                        can_publish_sources=sources,
                        hidden=hidden,
                    ),
                )
            )

    async def start_room_composite_egress(
        self, *, room_name: str, filepath: str, bucket: str
    ) -> str:
        async with lk_api.LiveKitAPI(
            self.url, self.api_key, self.api_secret
        ) as lk:
            info = await lk.egress.start_room_composite_egress(
                lk_api.RoomCompositeEgressRequest(
                    room_name=room_name,
                    file_outputs=[
                        lk_api.EncodedFileOutput(
                            filepath=filepath,
                            s3=lk_api.S3Upload(bucket=bucket),
                        )
                    ],
                )
            )
            return info.egress_id

    async def delete_room(self, *, room_name: str) -> None:
        async with lk_api.LiveKitAPI(
            self.url, self.api_key, self.api_secret
        ) as lk:
            await lk.room.delete_room(lk_api.DeleteRoomRequest(room=room_name))
