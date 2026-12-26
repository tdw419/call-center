from datetime import timedelta
from typing import Any

from livekit import api as lk_api


TRACK_SOURCE_MAP = {
    "microphone": lk_api.TrackSource.MICROPHONE,
    "camera": lk_api.TrackSource.CAMERA,
    "screen_share": lk_api.TrackSource.SCREEN_SHARE,
}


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
