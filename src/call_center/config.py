from dataclasses import dataclass
import os


@dataclass(frozen=True)
class Settings:
    database_url: str
    app_jwt_secret: str
    admin_api_key: str
    livekit_url: str
    livekit_api_key: str
    livekit_api_secret: str
    s3_recording_bucket: str
    run_background_worker: bool = False
    reservation_ttl_seconds: int = 20
    roulette_rate_max_sessions: int = 6
    roulette_rate_window_seconds: int = 30
    moderation_provider: str = "stub"
    moderation_api_key: str = ""
    moderation_http_url: str = ""
    moderation_aws_region: str = "us-east-1"
    moderation_timeout_seconds: float = 5.0
    moderation_nsfw_reject_threshold: float = 0.75
    moderation_violence_reject_threshold: float = 0.75
    moderation_review_threshold: float = 0.45
    moderation_phash_hamming_threshold: int = 6
    moderation_fail_closed: bool = True
    moderation_trusted_reputation_threshold: int = 80
    moderation_trust_account_age_seconds: float = 3600.0
    moderation_trusted_cadence_seconds: int = 20
    moderation_lowtrust_cadence_seconds: int = 2
    moderation_burst_cadence_seconds: int = 1
    moderation_burst_window_seconds: int = 60
    join_gate_max_frame_bytes: int = 2 * 1024 * 1024
    # r3: multi-signal virtual camera defenses (blueprint §7 Phase 2)
    moderation_spoof_burst_threshold: int = 50
    moderation_spoof_risk_penalty: int = 25
    # r2: TURN over TCP/TLS 443 (blueprint §7 Phase 1)
    turn_domain: str = ""
    turn_tls_port: int = 443
    turn_shared_secret: str = ""
    turn_credential_ttl_seconds: int = 300
    turn_force_relay: bool = True
    # r2: enforce TLS/WSS signaling in production (blueprint §7 Phase 2)
    require_wss_in_prod: bool = False
    # r4: stronger device identity & ban-evasion hardening (blueprint §2/§4/§6)
    device_challenge_ttl_seconds: int = 120
    device_signal_hmac_key: str = ""  # empty -> derived from app_jwt_secret
    device_require_attestation: bool = False
    network_flagged_subnet_reputation_cap: int = 40
    network_subnet_risk_ban_hours: int = 24
    network_flagged_subnet_burst_minutes: int = 60
    # Debate Arena: pluggable debate judge (stub | openai_compat)
    debate_judge_provider: str = "stub"
    debate_judge_api_url: str = ""
    debate_judge_api_key: str = ""
    debate_judge_model: str = "gpt-4o-mini"
    debate_judge_timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.environ.get(
                "DATABASE_URL",
                "postgresql://jericho@/call_center?host=/var/run/postgresql",
            ),
            app_jwt_secret=os.environ.get(
                "APP_JWT_SECRET",
                "dev-app-jwt-secret-change-me-in-production-32bytes",
            ),
            admin_api_key=os.environ.get("ADMIN_API_KEY", "dev-admin-api-key"),
            livekit_url=os.environ.get("LIVEKIT_URL", "ws://localhost:7880"),
            livekit_api_key=os.environ.get("LIVEKIT_API_KEY", "devkey"),
            livekit_api_secret=os.environ.get(
                "LIVEKIT_API_SECRET",
                "devsecret_must_be_at_least_32_characters_long",
            ),
            s3_recording_bucket=os.environ.get(
                "S3_RECORDING_BUCKET", "call-center-recordings-dev"
            ),
            run_background_worker=os.environ.get(
                "RUN_BACKGROUND_WORKER", "false"
            ).lower()
            in ("1", "true", "yes"),
            reservation_ttl_seconds=int(
                os.environ.get("RESERVATION_TTL_SECONDS", "20")
            ),
            roulette_rate_max_sessions=int(
                os.environ.get("ROULETTE_RATE_MAX_SESSIONS", "6")
            ),
            roulette_rate_window_seconds=int(
                os.environ.get("ROULETTE_RATE_WINDOW_SECONDS", "30")
            ),
            moderation_provider=os.environ.get("MODERATION_PROVIDER", "stub").lower(),
            moderation_api_key=os.environ.get("MODERATION_API_KEY", ""),
            moderation_http_url=os.environ.get("MODERATION_HTTP_URL", ""),
            moderation_aws_region=os.environ.get("MODERATION_AWS_REGION", "us-east-1"),
            moderation_timeout_seconds=float(
                os.environ.get("MODERATION_TIMEOUT_SECONDS", "5.0")
            ),
            moderation_nsfw_reject_threshold=float(
                os.environ.get("MODERATION_NSFW_REJECT_THRESHOLD", "0.75")
            ),
            moderation_violence_reject_threshold=float(
                os.environ.get("MODERATION_VIOLENCE_REJECT_THRESHOLD", "0.75")
            ),
            moderation_review_threshold=float(
                os.environ.get("MODERATION_REVIEW_THRESHOLD", "0.45")
            ),
            moderation_phash_hamming_threshold=int(
                os.environ.get("MODERATION_PHASH_HAMMING_THRESHOLD", "6")
            ),
            moderation_fail_closed=os.environ.get(
                "MODERATION_FAIL_CLOSED", "true"
            ).lower()
            in ("1", "true", "yes"),
            moderation_trusted_reputation_threshold=int(
                os.environ.get("MODERATION_TRUSTED_REPUTATION_THRESHOLD", "80")
            ),
            moderation_trust_account_age_seconds=float(
                os.environ.get("MODERATION_TRUST_ACCOUNT_AGE_SECONDS", "3600")
            ),
            moderation_trusted_cadence_seconds=int(
                os.environ.get("MODERATION_TRUSTED_CADENCE_SECONDS", "20")
            ),
            moderation_lowtrust_cadence_seconds=int(
                os.environ.get("MODERATION_LOWTRUST_CADENCE_SECONDS", "2")
            ),
            moderation_burst_cadence_seconds=int(
                os.environ.get("MODERATION_BURST_CADENCE_SECONDS", "1")
            ),
            moderation_burst_window_seconds=int(
                os.environ.get("MODERATION_BURST_WINDOW_SECONDS", "60")
            ),
            join_gate_max_frame_bytes=int(
                os.environ.get("JOIN_GATE_MAX_FRAME_BYTES", str(2 * 1024 * 1024))
            ),
            moderation_spoof_burst_threshold=int(
                os.environ.get("MODERATION_SPOOF_BURST_THRESHOLD", "50")
            ),
            moderation_spoof_risk_penalty=int(
                os.environ.get("MODERATION_SPOOF_RISK_PENALTY", "25")
            ),
            turn_domain=os.environ.get("TURN_DOMAIN", ""),
            turn_tls_port=int(os.environ.get("TURN_TLS_PORT", "443")),
            turn_shared_secret=os.environ.get("TURN_SHARED_SECRET", ""),
            turn_credential_ttl_seconds=int(
                os.environ.get("TURN_CREDENTIAL_TTL_SECONDS", "300")
            ),
            turn_force_relay=os.environ.get("TURN_FORCE_RELAY", "true").lower()
            in ("1", "true", "yes"),
            require_wss_in_prod=os.environ.get("REQUIRE_WSS_IN_PROD", "false").lower()
            in ("1", "true", "yes"),
            device_challenge_ttl_seconds=int(
                os.environ.get("DEVICE_CHALLENGE_TTL_SECONDS", "120")
            ),
            device_signal_hmac_key=os.environ.get("DEVICE_SIGNAL_HMAC_KEY", ""),
            device_require_attestation=os.environ.get(
                "DEVICE_REQUIRE_ATTESTATION", "false"
            ).lower()
            in ("1", "true", "yes"),
            network_flagged_subnet_reputation_cap=int(
                os.environ.get("NETWORK_FLAGGED_SUBNET_REPUTATION_CAP", "40")
            ),
            network_subnet_risk_ban_hours=int(
                os.environ.get("NETWORK_SUBNET_RISK_BAN_HOURS", "24")
            ),
            network_flagged_subnet_burst_minutes=int(
                os.environ.get("NETWORK_FLAGGED_SUBNET_BURST_MINUTES", "60")
            ),
            debate_judge_provider=os.environ.get(
                "DEBATE_JUDGE_PROVIDER", "stub"
            ).lower(),
            debate_judge_api_url=os.environ.get("DEBATE_JUDGE_API_URL", ""),
            debate_judge_api_key=os.environ.get("DEBATE_JUDGE_API_KEY", ""),
            debate_judge_model=os.environ.get("DEBATE_JUDGE_MODEL", "gpt-4o-mini"),
            debate_judge_timeout_seconds=float(
                os.environ.get("DEBATE_JUDGE_TIMEOUT_SECONDS", "15.0")
            ),
        )
