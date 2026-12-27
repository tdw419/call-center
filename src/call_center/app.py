import asyncio
import base64
import binascii
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
from typing import Any, Literal
from uuid import UUID

import asyncpg
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from call_center.auth import (
    ActorClaims,
    decode_actor_jwt,
    get_actor,
    hmac_signal,
    issue_actor_jwt,
    require_admin,
    subnet_of_ip,
)
from call_center.config import Settings
from call_center.debate import (
    DebateJudge,
    build_debate_judge,
    ensure_debate_profile,
    level_name,
    next_level_points,
    settle_debate_match_tx,
)
from call_center.ed25519 import ed25519_verify
from call_center.livekit_client import (
    LiveKitGateway,
    mint_ephemeral_turn_credentials,
    verify_signaling_url,
)
from call_center.messaging import (
    MessagingHub,
    direct_pair_key,
    is_blocked_between,
    persist_message_tx,
    serialize_message,
)
from call_center.moderation import (
    ALLOWED_FRAME_CONTENT_TYPES,
    ModerationGateway,
    analyze_camera_telemetry,
    analyze_phash_sequence,
    build_moderation_gateway,
    compute_frame_phash,
    compute_moderation_cadence_seconds,
)
from call_center.routing import (
    check_roulette_rate,
    compute_effective_consent,
    reap_expired_reservations,
    run_asymmetric_match_tick,
    run_symmetric_match_tick,
)

STATIC_DIR = Path(__file__).resolve().parents[2] / "static"


def _initial_join_gate(join_gate_mode: str) -> tuple[str, bool]:
    """Return (join_gate_status, peer_blurred) for a newly created session."""
    if join_gate_mode == "disabled":
        return "not_required", False
    return "pending", True


async def _record_hard_ban_signals(
    conn: asyncpg.Connection,
    user_id: UUID,
    reason: str,
    subnet_risk_hours: int,
) -> None:
    """r4 (blueprint §4): on a hard ban (CSAM / 3-strike), bind the banned
    user's hashed hardware fingerprint as a PERMANENT hard block and their /24
    subnet as a time-bounded (non-hard) risk signal, so registering a fresh
    device_token cannot trivially evade the ban. Only keyed HMAC hashes are
    stored — never plaintext IPs or fingerprints."""
    sig = await conn.fetchrow(
        "SELECT subnet_hash, fingerprint_hash FROM public_user_signals WHERE user_id = $1",
        user_id,
    )
    if sig is None:
        return
    if sig["fingerprint_hash"] is not None:
        await conn.execute(
            """
            INSERT INTO network_bans
                (signal_kind, signal_hash, hard_block, reason, source_user_id, expires_at)
            VALUES ('fingerprint', $1, TRUE, $2, $3, NULL)
            """,
            sig["fingerprint_hash"],
            reason,
            user_id,
        )
    if sig["subnet_hash"] is not None:
        await conn.execute(
            """
            INSERT INTO network_bans
                (signal_kind, signal_hash, hard_block, reason, source_user_id, expires_at)
            VALUES ('subnet', $1, FALSE, $2, $3, NOW() + make_interval(hours => $4))
            """,
            sig["subnet_hash"],
            reason,
            user_id,
            subnet_risk_hours,
        )


async def _background_routing_loop(app: FastAPI) -> None:
    """Periodic routing + reservation reaper loop when RUN_BACKGROUND_WORKER=true."""
    while True:
        try:
            async with app.state.pool.acquire() as conn:
                ttl = app.state.settings.reservation_ttl_seconds
                await run_asymmetric_match_tick(conn, reservation_ttl_seconds=ttl)
                await run_symmetric_match_tick(conn, reservation_ttl_seconds=ttl)
                await reap_expired_reservations(conn)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Keep background worker resilient across transient errors
            pass
        await asyncio.sleep(1.0)


def create_app(
    *,
    settings: Settings | None = None,
    livekit_gateway: LiveKitGateway | None = None,
    moderation_gateway: ModerationGateway | None = None,
    debate_judge: DebateJudge | None = None,
) -> FastAPI:
    cfg = settings or Settings.from_env()
    if cfg.require_wss_in_prod:
        verify_signaling_url(cfg.livekit_url)  # raises ValueError on non-TLS signaling
    lk_gw = livekit_gateway or LiveKitGateway(
        cfg.livekit_url, cfg.livekit_api_key, cfg.livekit_api_secret
    )
    mod_gw = moderation_gateway or build_moderation_gateway(cfg)
    judge_gw = debate_judge or build_debate_judge(cfg)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = cfg
        app.state.livekit = lk_gw
        app.state.moderation = mod_gw
        app.state.debate_judge = judge_gw
        app.state.messaging_hub = MessagingHub()
        app.state.pool = await asyncpg.create_pool(
            cfg.database_url, min_size=2, max_size=20
        )
        worker_task = None
        if cfg.run_background_worker:
            worker_task = asyncio.create_task(_background_routing_loop(app))
        try:
            yield
        finally:
            if worker_task:
                worker_task.cancel()
                try:
                    await worker_task
                except asyncio.CancelledError:
                    pass
            await app.state.pool.close()

    app = FastAPI(
        title="Dual-Mode Multi-Tenant Call Center & Roulette API",
        lifespan=lifespan,
    )

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/health")
    async def health(request: Request):
        async with request.app.state.pool.acquire() as conn:
            val = await conn.fetchval("SELECT 1")
        return {"status": "ok", "db": val == 1}

    @app.get("/")
    async def index():
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            return {"service": "call-center", "docs": "/docs"}
        return FileResponse(index_path)

    # ---------- 1. Public Random Provisioning & Enqueue ----------

    app.state.device_attestation_hooks = (
        {}
    )  # r4: pluggable platform attestation (Play Integrity / App Attest / Turnstile)

    class DeviceChallengeRequest(BaseModel):
        public_key: str = Field(..., min_length=43, max_length=512)
        fingerprint: str | None = Field(default=None, max_length=256)

    @app.post("/v1/public/device/challenge")
    async def device_challenge(body: DeviceChallengeRequest, request: Request):
        """r4 (§6): issue a short-lived single-use nonce the client keypair
        signs to prove possession at /v1/public/register (Ed25519)."""
        try:
            pk_bytes = base64.b64decode(body.public_key, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(400, "public_key must be base64")
        if len(pk_bytes) != 32:
            raise HTTPException(
                400, "public_key must be a 32-byte Ed25519 public key (base64)"
            )
        nonce = secrets.token_bytes(32)
        expires_at = datetime.now(timezone.utc) + timedelta(
            seconds=request.app.state.settings.device_challenge_ttl_seconds
        )
        async with request.app.state.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO device_challenges (nonce, public_key, fingerprint, expires_at)
                VALUES ($1, $2, $3, $4)
                RETURNING id, expires_at
                """,
                nonce,
                body.public_key,
                body.fingerprint or "",
                expires_at,
            )
        return {
            "challenge_id": str(row["id"]),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "algorithm": "ed25519",
            "expires_at": row["expires_at"].isoformat(),
        }

    class PublicRegisterRequest(BaseModel):
        device_token: str = Field(..., min_length=8)
        display_name: str = Field(default="Guest", max_length=64)
        age_verified_18: bool
        # r4: optional stronger identity material
        fingerprint: str | None = Field(default=None, max_length=256)
        public_key: str | None = Field(default=None, max_length=512)
        challenge_id: str | None = Field(default=None, max_length=64)
        signature: str | None = Field(default=None, max_length=512)
        attestation_provider: str | None = Field(default=None, max_length=64)
        attestation_token: str | None = Field(default=None, max_length=4096)

    @app.post("/v1/public/register")
    async def public_register(body: PublicRegisterRequest, request: Request):
        if not body.age_verified_18:
            raise HTTPException(403, "Must confirm age 18+ for Public Random Chat")

        cfg = request.app.state.settings
        hmac_key = (cfg.device_signal_hmac_key or cfg.app_jwt_secret).encode()

        # --- r4: verify identity proof BEFORE touching public_users ----------
        attestation_level = "legacy_token"
        if body.challenge_id or body.signature or body.public_key:
            if not (body.challenge_id and body.signature and body.public_key):
                raise HTTPException(
                    400, "Incomplete keypair proof-of-possession material"
                )
            try:
                challenge_uuid = UUID(body.challenge_id)
                pk_bytes = base64.b64decode(body.public_key, validate=True)
                sig_bytes = base64.b64decode(body.signature, validate=True)
            except (ValueError, binascii.Error):
                raise HTTPException(
                    400, "Malformed keypair proof-of-possession material"
                )
            if len(pk_bytes) != 32:
                raise HTTPException(
                    400, "public_key must be a 32-byte Ed25519 public key"
                )
            async with request.app.state.pool.acquire() as conn:
                challenge = await conn.fetchrow(
                    "SELECT nonce, public_key FROM device_challenges WHERE id = $1",
                    challenge_uuid,
                )
                if challenge is None or challenge["public_key"] != body.public_key:
                    raise HTTPException(
                        403, "Device challenge not found for this key"
                    )
                if not ed25519_verify(bytes(challenge["nonce"]), pk_bytes, sig_bytes):
                    raise HTTPException(
                        403, "Device challenge signature verification failed"
                    )
                # Single-use: consume atomically only if unexpired and unused
                marked = await conn.execute(
                    """
                    UPDATE device_challenges SET consumed_at = NOW()
                    WHERE id = $1 AND consumed_at IS NULL AND expires_at > NOW()
                    """,
                    challenge_uuid,
                )
                if marked != "UPDATE 1":
                    raise HTTPException(
                        403, "Device challenge is expired or already used"
                    )
            attestation_level = "keypair_pop"
        elif body.attestation_provider:
            hook = request.app.state.device_attestation_hooks.get(
                body.attestation_provider
            )
            if hook is None:
                raise HTTPException(400, "Unsupported attestation provider")
            if not body.attestation_token or not hook(body.attestation_token):
                raise HTTPException(403, "Platform attestation rejected")
            attestation_level = "platform_attested"
        if cfg.device_require_attestation and attestation_level == "legacy_token":
            raise HTTPException(403, "Device attestation required by policy")

        device_hash = hashlib.sha256(body.device_token.encode()).digest()
        client_ip = request.client.host if request.client else ""
        subnet_hash = hmac_signal(hmac_key, subnet_of_ip(client_ip) if client_ip else "")
        fingerprint_hash = (
            hmac_signal(hmac_key, body.fingerprint) if body.fingerprint else None
        )

        async with request.app.state.pool.acquire() as conn:
            public_tenant_id = await conn.fetchval(
                "SELECT id FROM tenants WHERE tenant_type = 'public_pool' LIMIT 1"
            )
            if not public_tenant_id:
                raise HTTPException(503, "Public random pool is not configured")

            # r4: cross-signal ban-evasion checks on hashed signals.
            # Exact banned fingerprint -> hard 403. Flagged subnet -> degraded
            # trust (time-bounded risk signal, auto-expires).
            flagged_subnet = False
            if fingerprint_hash is not None:
                fp_ban = await conn.fetchval(
                    """
                    SELECT 1 FROM network_bans
                    WHERE signal_kind = 'fingerprint' AND signal_hash = $1
                      AND (expires_at IS NULL OR expires_at > NOW())
                    LIMIT 1
                    """,
                    fingerprint_hash,
                )
                if fp_ban:
                    raise HTTPException(
                        403, "Device fingerprint is banned from Public Random Chat"
                    )
            subnet_ban = await conn.fetchrow(
                """
                SELECT hard_block FROM network_bans
                WHERE signal_kind = 'subnet' AND signal_hash = $1
                  AND (expires_at IS NULL OR expires_at > NOW())
                ORDER BY hard_block DESC
                LIMIT 1
                """,
                subnet_hash,
            )
            if subnet_ban is not None:
                if subnet_ban["hard_block"]:
                    raise HTTPException(
                        403, "Network is banned from Public Random Chat"
                    )
                flagged_subnet = True

            user = await conn.fetchrow(
                """
                INSERT INTO public_users (device_hash, display_name, age_verified_18)
                VALUES ($1, $2, TRUE)
                ON CONFLICT (device_hash)
                DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    age_verified_18 = TRUE,
                    last_seen_at = NOW()
                RETURNING id, display_name, reputation_score, strike_count,
                          cooldown_until, banned_at
                """,
                device_hash,
                body.display_name,
            )

            if user["banned_at"] is not None:
                raise HTTPException(403, "Device is banned from Public Random Chat")

            # r4: record hashed network + fingerprint signals (HMAC only)
            await conn.execute(
                """
                INSERT INTO public_user_signals
                    (user_id, subnet_hash, fingerprint_hash, attestation_level, flagged_subnet)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (user_id) DO UPDATE SET
                    subnet_hash = EXCLUDED.subnet_hash,
                    fingerprint_hash = EXCLUDED.fingerprint_hash,
                    attestation_level = EXCLUDED.attestation_level,
                    flagged_subnet = EXCLUDED.flagged_subnet,
                    updated_at = NOW()
                """,
                user["id"],
                subnet_hash,
                fingerprint_hash,
                attestation_level,
                flagged_subnet,
            )

            reputation_score = user["reputation_score"]
            if flagged_subnet:
                # Trust downgrade: cap initial reputation below the trusted
                # threshold so periodic moderation starts at low-trust cadence.
                reputation_score = await conn.fetchval(
                    """
                    UPDATE public_users SET reputation_score = LEAST(reputation_score, $1)
                    WHERE id = $2
                    RETURNING reputation_score
                    """,
                    cfg.network_flagged_subnet_reputation_cap,
                    user["id"],
                )

        token = issue_actor_jwt(
            ActorClaims(
                tenant_id=public_tenant_id,
                user_id=user["id"],
                identity=f"pub_{user['id']}",
                role="public_user",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "user_id": str(user["id"]),
            "tenant_id": str(public_tenant_id),
            "reputation_score": reputation_score,
            "attestation_level": attestation_level,
            "trust_capped": flagged_subnet,
            "access_token": token,
        }

    class PublicEnqueueRequest(BaseModel):
        queue_name: str = "public-random"
        topics: list[str] = Field(default_factory=list, max_length=5)

    @app.post("/v1/public/enqueue")
    async def public_enqueue(
        body: PublicEnqueueRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "public_user" or not actor.user_id:
            raise HTTPException(403, "Requires public_user token from /v1/public/register")

        clean_topics = [t.strip().lower()[:32] for t in body.topics if t.strip()]

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            user = await conn.fetchrow(
                """
                SELECT id, age_verified_18, banned_at, cooldown_until
                FROM public_users
                WHERE id = $1
                """,
                actor.user_id,
            )
            if not user or not user["age_verified_18"]:
                raise HTTPException(403, "Unverified public user")
            if user["banned_at"] is not None:
                raise HTTPException(403, "Account is banned")
            if user["cooldown_until"] and user["cooldown_until"] > datetime.now(timezone.utc):
                raise HTTPException(429, "Account is in moderation cooldown")

            # Sliding-window skip/ticket flood gate (blueprint §2)
            if not await check_roulette_rate(
                conn,
                tenant_id=actor.tenant_id,
                requester_id=actor.user_id,
                max_sessions=request.app.state.settings.roulette_rate_max_sessions,
                window_seconds=request.app.state.settings.roulette_rate_window_seconds,
            ):
                raise HTTPException(
                    429,
                    "Roulette rate limit: too many queue tickets; slow down",
                )

            q = await conn.fetchrow(
                """
                SELECT q.id, q.tenant_id, q.initial_mode, q.join_gate_mode, rp.recording_mode
                FROM queues q
                JOIN tenants t ON t.id = q.tenant_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE q.tenant_id = $1
                  AND t.tenant_type = 'public_pool'
                  AND q.name = $2
                  AND q.matching_mode = 'symmetric_random'
                """,
                actor.tenant_id,
                body.queue_name,
            )
            if not q:
                raise HTTPException(404, "Public random queue not found")

            consent_status = (
                "not_required" if q["recording_mode"] == "disabled" else "pending"
            )
            join_gate_status, peer_blurred = _initial_join_gate(q["join_gate_mode"])
            session = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, topics,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred
                )
                VALUES ($1, $2, $3, $4, $5, 'not_required', $5, $6, $7)
                RETURNING id, state, consent_status, join_gate_status, peer_blurred
                """,
                q["tenant_id"],
                q["id"],
                actor.user_id,
                clean_topics,
                consent_status,
                join_gate_status,
                peer_blurred,
            )

            # r4 (§2/§4): active subnet risk signal on the caller's /24 forces
            # burst moderation cadence for the new session. The signal
            # auto-expires with the network_bans row, so CGNAT pools are only
            # degraded for the risk window, not permanently.
            if await conn.fetchval(
                """
                SELECT 1
                FROM public_user_signals s
                JOIN network_bans b
                  ON b.signal_kind = 'subnet' AND b.signal_hash = s.subnet_hash
                WHERE s.user_id = $1
                  AND (b.hard_block OR b.expires_at > NOW())
                LIMIT 1
                """,
                actor.user_id,
            ):
                await conn.execute(
                    """
                    UPDATE sessions
                    SET moderation_burst_until = GREATEST(
                            COALESCE(moderation_burst_until, NOW()),
                            NOW() + make_interval(mins => $1)
                        )
                    WHERE tenant_id = $2 AND id = $3
                    """,
                    request.app.state.settings.network_flagged_subnet_burst_minutes,
                    q["tenant_id"],
                    session["id"],
                )

        session_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=q["tenant_id"],
                session_id=session["id"],
                user_id=actor.user_id,
                identity=f"caller_{session['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "session_id": str(session["id"]),
            "session_token": session_jwt,
            "state": session["state"],
            "initial_mode": q["initial_mode"],
            "join_gate_mode": q["join_gate_mode"],
            "join_gate_status": session["join_gate_status"],
            "peer_blurred": session["peer_blurred"],
            "topics": clean_topics,
        }

    # ---------- 2. Company Employee Auth & Enqueue (Company Random / Internal Support) ----------

    class IssueEmployeeTokenRequest(BaseModel):
        user_id: UUID
        display_name: str
        department: str = "general"

    @app.post(
        "/v1/tenants/{tenant_id}/employees/token",
        dependencies=[Depends(require_admin)],
    )
    async def issue_employee_token(
        tenant_id: UUID,
        body: IssueEmployeeTokenRequest,
        request: Request,
    ):
        async with request.app.state.pool.acquire() as conn:
            t = await conn.fetchrow(
                "SELECT id, tenant_type FROM tenants WHERE id = $1 AND tenant_type = 'company'",
                tenant_id,
            )
            if not t:
                raise HTTPException(404, "Company tenant not found")

        tok = issue_actor_jwt(
            ActorClaims(
                tenant_id=tenant_id,
                user_id=body.user_id,
                identity=f"emp_{body.user_id}",
                role="employee",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {"employee_token": tok, "tenant_id": str(tenant_id)}

    class CompanyEnqueueRequest(BaseModel):
        queue_name: str
        department: str = "general"
        context: dict[str, Any] = Field(default_factory=dict)

    @app.post("/v1/company/enqueue")
    async def company_enqueue(
        body: CompanyEnqueueRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "employee" or not actor.user_id:
            raise HTTPException(403, "Requires verified company employee token")

        ctx = {**body.context, "department": body.department}

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            q = await conn.fetchrow(
                """
                SELECT q.id, q.tenant_id, q.matching_mode, q.initial_mode, q.join_gate_mode,
                       rp.recording_mode, rp.disclosure_version, rp.disclosure_text
                FROM queues q
                JOIN tenants t ON t.id = q.tenant_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE q.tenant_id = $1
                  AND t.tenant_type = 'company'
                  AND q.name = $2
                """,
                actor.tenant_id,
                body.queue_name,
            )
            if not q:
                raise HTTPException(404, "Company queue not found")

            caller_consent = (
                "not_required" if q["recording_mode"] == "disabled" else "pending"
            )
            join_gate_status, peer_blurred = _initial_join_gate(q["join_gate_mode"])
            session = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred
                )
                VALUES ($1, $2, $3, $4::jsonb, $5, 'not_required', $5, $6, $7)
                RETURNING id, state, consent_status, join_gate_status, peer_blurred
                """,
                q["tenant_id"],
                q["id"],
                actor.user_id,
                json.dumps(ctx),
                caller_consent,
                join_gate_status,
                peer_blurred,
            )

        session_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=q["tenant_id"],
                session_id=session["id"],
                user_id=actor.user_id,
                identity=f"caller_{session['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "session_id": str(session["id"]),
            "session_token": session_jwt,
            "state": session["state"],
            "matching_mode": q["matching_mode"],
            "initial_mode": q["initial_mode"],
            "join_gate_mode": q["join_gate_mode"],
            "join_gate_status": session["join_gate_status"],
            "peer_blurred": session["peer_blurred"],
            "consent_status": session["consent_status"],
            "disclosure": (
                {
                    "version": q["disclosure_version"],
                    "text": q["disclosure_text"],
                }
                if q["recording_mode"] != "disabled"
                else None
            ),
        }

    # ---------- 3. Anonymous Signed Caller Links (External Support / Onboarding) ----------

    class CreateInviteRequest(BaseModel):
        tenant_id: UUID
        queue_name: str
        context: dict[str, Any] = Field(default_factory=dict)
        max_uses: int = 1
        expires_in_minutes: int = 60

    @app.post("/v1/invites", dependencies=[Depends(require_admin)])
    async def create_invite(body: CreateInviteRequest, request: Request):
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode()).digest()

        async with request.app.state.pool.acquire() as conn:
            q_id = await conn.fetchval(
                "SELECT id FROM queues WHERE tenant_id = $1 AND name = $2",
                body.tenant_id,
                body.queue_name,
            )
            if not q_id:
                raise HTTPException(404, "Queue not found for tenant")

            inv_id = await conn.fetchval(
                """
                INSERT INTO caller_invites
                  (tenant_id, queue_id, token_hash, context, max_uses, expires_at)
                VALUES ($1, $2, $3, $4::jsonb, $5, NOW() + make_interval(mins => $6))
                RETURNING id
                """,
                body.tenant_id,
                q_id,
                token_hash,
                json.dumps(body.context),
                body.max_uses,
                body.expires_in_minutes,
            )
        return {"invite_id": str(inv_id), "invite_token": raw_token}

    class RedeemInviteRequest(BaseModel):
        token: str

    @app.post("/v1/invites/redeem")
    async def redeem_caller_invite(body: RedeemInviteRequest, request: Request):
        token_hash = hashlib.sha256(body.token.encode()).digest()

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            invite = await conn.fetchrow(
                """
                UPDATE caller_invites
                SET uses_count = uses_count + 1
                WHERE token_hash = $1
                  AND revoked_at IS NULL
                  AND expires_at > NOW()
                  AND uses_count < max_uses
                RETURNING id, tenant_id, queue_id, context
                """,
                token_hash,
            )
            if not invite:
                raise HTTPException(401, "Invite link is invalid, expired, or already used")

            policy = await conn.fetchrow(
                """
                SELECT q.initial_mode, q.join_gate_mode,
                       rp.recording_mode, rp.disclosure_version, rp.disclosure_text
                FROM queues q
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE q.tenant_id = $1 AND q.id = $2
                """,
                invite["tenant_id"],
                invite["queue_id"],
            )
            caller_consent = (
                "not_required" if policy["recording_mode"] == "disabled" else "pending"
            )
            join_gate_status, peer_blurred = _initial_join_gate(policy["join_gate_mode"])
            session = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, invite_id, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred
                )
                VALUES ($1, $2, $3, $4, $5, 'not_required', $5, $6, $7)
                RETURNING id, state, consent_status, join_gate_status, peer_blurred
                """,
                invite["tenant_id"],
                invite["queue_id"],
                invite["id"],
                invite["context"],
                caller_consent,
                join_gate_status,
                peer_blurred,
            )

        caller_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=invite["tenant_id"],
                session_id=session["id"],
                identity=f"caller_{session['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "session_id": str(session["id"]),
            "session_token": caller_jwt,
            "state": session["state"],
            "initial_mode": policy["initial_mode"],
            "join_gate_mode": policy["join_gate_mode"],
            "join_gate_status": session["join_gate_status"],
            "peer_blurred": session["peer_blurred"],
            "consent_status": session["consent_status"],
            "recording_mode": policy["recording_mode"],
            "disclosure": (
                {
                    "version": policy["disclosure_version"],
                    "text": policy["disclosure_text"],
                }
                if policy["recording_mode"] != "disabled"
                else None
            ),
        }

    # ---------- 4. Agent & Supervisor Token Issuance ----------

    class AgentTokenRequest(BaseModel):
        set_status: Literal["idle", "offline"] | None = None

    @app.post(
        "/v1/tenants/{tenant_id}/agents/{agent_id}/token",
        dependencies=[Depends(require_admin)],
    )
    async def issue_agent_token(
        tenant_id: UUID,
        agent_id: UUID,
        body: AgentTokenRequest,
        request: Request,
    ):
        async with request.app.state.pool.acquire() as conn:
            agent = await conn.fetchrow(
                "SELECT id, user_id, display_name, status FROM agents WHERE tenant_id = $1 AND id = $2",
                tenant_id,
                agent_id,
            )
            if not agent:
                raise HTTPException(404, "Agent not found for tenant")
            if body.set_status:
                await conn.execute(
                    "UPDATE agents SET status = $1 WHERE tenant_id = $2 AND id = $3",
                    body.set_status,
                    tenant_id,
                    agent_id,
                )

        tok = issue_actor_jwt(
            ActorClaims(
                tenant_id=tenant_id,
                agent_id=agent["id"],
                user_id=agent["user_id"],
                identity=f"agent_{agent['id']}",
                role="agent",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {"agent_token": tok, "identity": f"agent_{agent['id']}"}

    @app.post(
        "/v1/tenants/{tenant_id}/supervisors/{supervisor_id}/token",
        dependencies=[Depends(require_admin)],
    )
    async def issue_supervisor_token(
        tenant_id: UUID,
        supervisor_id: UUID,
        request: Request,
    ):
        """Issues a scoped supervisor JWT for QA listen/whisper/barge-in."""
        async with request.app.state.pool.acquire() as conn:
            sup = await conn.fetchrow(
                """
                SELECT id, user_id, display_name, can_barge, active
                FROM supervisors
                WHERE tenant_id = $1 AND id = $2 AND active = TRUE
                """,
                tenant_id,
                supervisor_id,
            )
            if not sup:
                raise HTTPException(404, "Active supervisor not found for tenant")

        tok = issue_actor_jwt(
            ActorClaims(
                tenant_id=tenant_id,
                supervisor_id=sup["id"],
                user_id=sup["user_id"],
                identity=f"sup_{sup['id']}",
                role="supervisor",
            ),
            request.app.state.settings.app_jwt_secret,
            ttl_minutes=60,
        )
        return {
            "supervisor_token": tok,
            "identity": f"sup_{sup['id']}",
            "can_barge": sup["can_barge"],
        }

    # ---------- 5. Two-Party Recording Consent Capture ----------

    class ConsentRequest(BaseModel):
        disclosure_version: str
        granted: bool

    @app.post("/v1/sessions/{session_id}/consent")
    async def record_consent(
        session_id: UUID,
        body: ConsentRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role not in ("caller", "agent"):
            raise HTTPException(403, "Only caller or agent can record session consent")
        if actor.role == "caller" and actor.session_id != session_id:
            raise HTTPException(403, "Token not scoped to this session")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.agent_id, s.state,
                       s.caller_consent_status, s.agent_consent_status,
                       rp.recording_mode, rp.require_agent_consent, rp.disclosure_version
                FROM sessions s
                JOIN queues q
                  ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE s.tenant_id = $1 AND s.id = $2
                FOR UPDATE OF s
                """,
                actor.tenant_id,
                session_id,
            )
            if not row:
                raise HTTPException(404, "Session not found")
            if actor.role == "agent" and row["agent_id"] != actor.agent_id:
                raise HTTPException(403, "Agent not assigned to this session")
            if body.disclosure_version != row["disclosure_version"]:
                raise HTTPException(409, "Outdated disclosure version; refresh banner")

            await conn.execute(
                """
                INSERT INTO session_consents
                  (tenant_id, session_id, actor_role, actor_identity,
                   disclosure_version, granted, ip_address, user_agent)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """,
                actor.tenant_id,
                session_id,
                actor.role,
                actor.identity,
                body.disclosure_version,
                body.granted,
                request.client.host if request.client else None,
                request.headers.get("user-agent"),
            )

            decision = "granted" if body.granted else "declined"
            caller_status = (
                decision if actor.role == "caller" else row["caller_consent_status"]
            )
            agent_status = (
                decision if actor.role == "agent" else row["agent_consent_status"]
            )

            effective_consent, recording_enabled = compute_effective_consent(
                recording_mode=row["recording_mode"],
                require_agent_consent=row["require_agent_consent"],
                caller_status=caller_status,
                agent_status=agent_status,
            )

            if effective_consent == "declined" and row["recording_mode"] == "required_or_abort":
                await conn.execute(
                    """
                    UPDATE sessions
                    SET caller_consent_status = $1,
                        agent_consent_status = $2,
                        consent_status = 'declined',
                        recording_enabled = FALSE,
                        state = 'abandoned',
                        reserved_until = NULL,
                        ended_at = NOW()
                    WHERE tenant_id = $3 AND id = $4
                    """,
                    caller_status,
                    agent_status,
                    actor.tenant_id,
                    session_id,
                )
                if row["agent_id"]:
                    await conn.execute(
                        """
                        UPDATE agents
                        SET active_sessions = GREATEST(active_sessions - 1, 0),
                            status = CASE
                                WHEN GREATEST(active_sessions - 1, 0) = 0 AND status != 'offline' THEN 'idle'
                                ELSE status
                            END
                        WHERE tenant_id = $1 AND id = $2
                        """,
                        actor.tenant_id,
                        row["agent_id"],
                    )
                return {
                    "status": "abandoned",
                    "reason": "recording_required",
                    "consent_status": "declined",
                }

            await conn.execute(
                """
                UPDATE sessions
                SET caller_consent_status = $1,
                    agent_consent_status = $2,
                    consent_status = $3,
                    recording_enabled = $4
                WHERE tenant_id = $5 AND id = $6
                """,
                caller_status,
                agent_status,
                effective_consent,
                recording_enabled,
                actor.tenant_id,
                session_id,
            )

        return {
            "status": "recorded",
            "caller_consent_status": caller_status,
            "agent_consent_status": agent_status,
            "consent_status": effective_consent,
            "recording_enabled": recording_enabled,
        }

    # ---------- 6. Consent-Gated, Symmetric-Aware LiveKit Token Minting ----------

    @app.post("/v1/sessions/{session_id}/token")
    async def mint_livekit_token(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            s = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.agent_id, s.peer_session_id,
                       s.state, s.room_name, s.caller_consent_status,
                       s.agent_consent_status, s.consent_status, s.video_escalated,
                       s.join_gate_status, s.peer_blurred,
                       q.matching_mode, q.initial_mode, q.join_gate_mode,
                       rp.recording_mode, rp.require_agent_consent
                FROM sessions s
                JOIN queues q
                  ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE s.tenant_id = $1 AND s.id = $2
                FOR UPDATE OF s
                """,
                actor.tenant_id,
                session_id,
            )
            if not s:
                raise HTTPException(404, "Session not found")
            if actor.role == "caller" and actor.session_id != session_id:
                raise HTTPException(403, "Wrong session")
            if actor.role == "agent" and s["agent_id"] != actor.agent_id:
                raise HTTPException(403, "Agent not assigned")
            if actor.role not in ("caller", "agent", "supervisor"):
                raise HTTPException(403, "Role cannot join a media room")
            if s["state"] not in ("matched", "connecting", "active") or not s["room_name"]:
                raise HTTPException(409, f"Session not joinable in state '{s['state']}'")

            # Pre-match / blur-overlay join gate defense-in-depth (blueprint §4)
            if actor.role == "caller" and s["join_gate_mode"] == "pre_match":
                if s["join_gate_status"] != "passed":
                    raise HTTPException(
                        412,
                        "Pre-match join gate check must pass before joining",
                    )
            elif actor.role == "caller" and s["join_gate_mode"] == "blur_overlay":
                if s["join_gate_status"] in ("rejected", "review"):
                    raise HTTPException(
                        403,
                        "Session did not pass join gate moderation",
                    )

            # Two-party consent gate before any LiveKit JWT leaves the server
            if actor.role == "caller" and s["recording_mode"] != "disabled":
                if s["caller_consent_status"] == "pending":
                    raise HTTPException(
                        412,
                        "Recording consent disclosure must be answered before joining",
                    )
                if (
                    s["recording_mode"] == "required_or_abort"
                    and s["caller_consent_status"] != "granted"
                ):
                    raise HTTPException(403, "Recording consent is mandatory for this queue")

            if (
                actor.role == "agent"
                and s["recording_mode"] != "disabled"
                and s["require_agent_consent"]
            ):
                if s["agent_consent_status"] == "pending":
                    raise HTTPException(
                        412,
                        "Agent recording consent must be recorded before joining",
                    )
                if (
                    s["recording_mode"] == "required_or_abort"
                    and s["agent_consent_status"] != "granted"
                ):
                    raise HTTPException(403, "Agent recording consent is mandatory for this queue")

            # CRITICAL FIX #1: Clear reservation timer for BOTH asymmetric agents AND symmetric peers!
            if (
                s["matching_mode"] == "asymmetric_agent"
                and actor.role == "agent"
                and s["state"] == "matched"
            ):
                await conn.execute(
                    """
                    UPDATE sessions
                    SET state = 'connecting',
                        claimed_at = NOW(),
                        reserved_until = NULL
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    actor.tenant_id,
                    session_id,
                )
                await conn.execute(
                    "UPDATE agents SET status = 'busy' WHERE tenant_id = $1 AND id = $2",
                    actor.tenant_id,
                    actor.agent_id,
                )
            elif (
                s["matching_mode"] in ("symmetric_random", "curated_chaperoned")
                and actor.role == "caller"
                and s["state"] == "matched"
            ):
                await conn.execute(
                    """
                    UPDATE sessions
                    SET state = 'connecting',
                        claimed_at = NOW(),
                        reserved_until = NULL
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    actor.tenant_id,
                    session_id,
                )

        # Least-privilege SFU VideoGrants (withhold media publish while peer_blurred)
        if actor.role == "supervisor":
            lk_jwt = request.app.state.livekit.mint_token(
                identity=actor.identity,
                room_name=s["room_name"],
                can_publish=False,
                can_subscribe=True,
                can_publish_data=True,
                hidden=True,
            )
        elif s["peer_blurred"] or (s["initial_mode"] == "chat" and not s["video_escalated"]):
            lk_jwt = request.app.state.livekit.mint_token(
                identity=actor.identity,
                room_name=s["room_name"],
                can_publish=False,
                can_subscribe=True,
                can_publish_data=True,
            )
        elif s["initial_mode"] == "audio" and not s["video_escalated"]:
            lk_jwt = request.app.state.livekit.mint_token(
                identity=actor.identity,
                room_name=s["room_name"],
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_publish_sources=["microphone"],
            )
        else:
            lk_jwt = request.app.state.livekit.mint_token(
                identity=actor.identity,
                room_name=s["room_name"],
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_publish_sources=["microphone", "camera", "screen_share"],
            )

        response: dict[str, Any] = {
            "livekit_url": request.app.state.settings.livekit_url,
            "room_name": s["room_name"],
            "token": lk_jwt,
            "initial_mode": s["initial_mode"],
            "video_escalated": s["video_escalated"],
            "join_gate_status": s["join_gate_status"],
            "peer_blurred": s["peer_blurred"],
        }

        # r2 (blueprint §7 Phase 1): when TURN over TLS 443 is configured, hand
        # every joiner short-lived coturn-REST ephemeral ICE credentials so
        # restrictive NATs can always relay. Shared secret stays server-side.
        cfg = request.app.state.settings
        if cfg.turn_domain and cfg.turn_shared_secret:
            turn_creds = mint_ephemeral_turn_credentials(
                shared_secret=cfg.turn_shared_secret,
                domain=cfg.turn_domain,
                ttl_seconds=cfg.turn_credential_ttl_seconds,
                tls_port=cfg.turn_tls_port,
            )
            ice: dict[str, Any] = {
                "urls": turn_creds["urls"],
                "username": turn_creds["username"],
                "credential": turn_creds["credential"],
            }
            # Relay-only policy for public stranger pools so peer IPs never leak.
            if cfg.turn_force_relay:
                ice["ice_transport_policy"] = "relay"
            response["ice_servers"] = [ice]

        return response

    # ---------- 6b. Pre-Match / Blur-Overlay Join Gate (Blueprint §4 & §7 Phase 1) ----------

    class JoinGateRequest(BaseModel):
        frame_b64: str = Field(..., min_length=4)
        content_type: str = "image/png"

    class AdminJoinGateRequest(JoinGateRequest):
        stage: Literal["join_gate", "periodic", "burst_escalated", "report_triggered"] = "join_gate"

    async def _resolve_periodic_cadence(
        conn: asyncpg.Connection,
        *,
        requester_id: UUID | None,
        burst_until: datetime | None,
        client_flag_count: int,
        settings: Settings,
    ) -> tuple[int, bool]:
        """Effective periodic sampling cadence + burst flag for a session row."""
        now = datetime.now(timezone.utc)
        burst_active = client_flag_count > 0 or (
            burst_until is not None and burst_until > now
        )
        if burst_active:
            return settings.moderation_burst_cadence_seconds, True

        reputation_score: int | None = None
        strike_count = 0
        banned_at = None
        account_age_seconds: float | None = None
        if requester_id:
            u = await conn.fetchrow(
                """
                SELECT reputation_score, strike_count, banned_at, created_at
                FROM public_users WHERE id = $1
                """,
                requester_id,
            )
            if u:
                reputation_score = u["reputation_score"]
                strike_count = u["strike_count"]
                banned_at = u["banned_at"]
                account_age_seconds = (now - u["created_at"]).total_seconds()

        cadence = compute_moderation_cadence_seconds(
            reputation_score=reputation_score,
            strike_count=strike_count,
            banned_at=banned_at,
            account_age_seconds=account_age_seconds,
            trusted_reputation_threshold=settings.moderation_trusted_reputation_threshold,
            trust_account_age_seconds=settings.moderation_trust_account_age_seconds,
            trusted_cadence_seconds=settings.moderation_trusted_cadence_seconds,
            lowtrust_cadence_seconds=settings.moderation_lowtrust_cadence_seconds,
            burst_cadence_seconds=settings.moderation_burst_cadence_seconds,
        )
        return cadence, False

    async def _execute_moderation_frame(
        *,
        request: Request,
        session_id: UUID,
        tenant_id: UUID | None,
        frame_b64: str,
        content_type: str,
        stage: str = "join_gate",
        mode: Literal["join_gate", "periodic"] = "join_gate",
    ) -> dict[str, Any] | JSONResponse:
        if content_type not in ALLOWED_FRAME_CONTENT_TYPES:
            raise HTTPException(
                400,
                f"Unsupported frame content_type '{content_type}'; expected png, jpeg, or webp",
            )
        try:
            raw_bytes = base64.b64decode(frame_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(400, "Invalid base64 frame payload") from exc

        max_bytes = request.app.state.settings.join_gate_max_frame_bytes
        if not raw_bytes or len(raw_bytes) > max_bytes:
            raise HTTPException(
                400,
                f"Frame payload must be between 1 and {max_bytes} bytes",
            )

        # Pre-check session state before calling moderation provider (avoid wasted API calls)
        async with request.app.state.pool.acquire() as conn:
            if tenant_id is not None:
                pre = await conn.fetchrow(
                    """
                    SELECT s.id, s.tenant_id, s.state, s.join_gate_status
                    FROM sessions s
                    WHERE s.tenant_id = $1 AND s.id = $2
                    """,
                    tenant_id,
                    session_id,
                )
            else:
                pre = await conn.fetchrow(
                    "SELECT id, tenant_id, state, join_gate_status FROM sessions WHERE id = $1",
                    session_id,
                )
            if not pre:
                raise HTTPException(404, "Session not found")
            if pre["join_gate_status"] == "rejected":
                raise HTTPException(403, "Session already rejected by join gate")
            if pre["state"] not in ("queued", "matched", "connecting", "active"):
                raise HTTPException(409, f"Session cannot run join gate in state '{pre['state']}'")

            resolved_tenant_id = pre["tenant_id"]
            assessment = await request.app.state.moderation.evaluate_join_frame(
                conn,
                frame_bytes=raw_bytes,
                content_type=content_type,
            )

        room_to_delete: str | None = None
        identities_to_upgrade: list[str] = []
        upgrade_room_name: str = ""
        incident_id: UUID | None = None
        peer_blurred_out: bool = True
        waiting_for_peer: bool = False
        cadence_seconds: int | None = None
        next_sample_at: datetime | None = None

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            s = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.queue_id, s.requester_id, s.peer_session_id,
                       s.state, s.room_name, s.video_opt_in, s.video_escalated,
                       s.join_gate_status, s.peer_blurred, s.spoof_risk_score,
                       s.moderation_cadence_seconds, s.moderation_burst_until,
                       s.client_flag_count,
                       q.matching_mode, q.initial_mode, q.join_gate_mode
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                WHERE s.tenant_id = $1 AND s.id = $2
                FOR UPDATE OF s
                """,
                resolved_tenant_id,
                session_id,
            )
            if not s:
                raise HTTPException(404, "Session not found")
            if s["state"] not in ("queued", "matched", "connecting", "active"):
                raise HTTPException(409, f"Session ended during join gate ('{s['state']}')")

            check_id = await conn.fetchval(
                """
                INSERT INTO moderation_checks (
                    tenant_id, session_id, user_id, stage, provider,
                    frame_sha256, frame_phash, decision, nsfw_score,
                    violence_score, matched_csam_hash_id, labels, latency_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)
                RETURNING id
                """,
                s["tenant_id"],
                s["id"],
                s["requester_id"],
                stage,
                assessment.provider,
                assessment.frame_sha256,
                assessment.frame_phash,
                assessment.decision,
                assessment.nsfw_score,
                assessment.violence_score,
                assessment.matched_csam_hash_id,
                json.dumps(assessment.labels),
                assessment.latency_ms,
            )

            # r3 (Blueprint §4): server-side static/loop video-injection
            # detection over the session's recent perceptual frame hashes.
            recent_phash_rows = await conn.fetch(
                """
                SELECT frame_phash FROM moderation_checks
                WHERE tenant_id = $1 AND session_id = $2
                  AND frame_phash IS NOT NULL
                ORDER BY checked_at DESC
                LIMIT 16
                """,
                s["tenant_id"],
                s["id"],
            )
            spoof_detection = analyze_phash_sequence(
                [r["frame_phash"] for r in recent_phash_rows]
            )

            if assessment.decision == "pass":
                if mode == "periodic":
                    # Mid-call periodic tap: advance the sampling schedule by
                    # the effective cadence; join-gate / blur state untouched.
                    cadence_seconds, _burst = await _resolve_periodic_cadence(
                        conn,
                        requester_id=s["requester_id"],
                        burst_until=s["moderation_burst_until"],
                        client_flag_count=s["client_flag_count"],
                        settings=request.app.state.settings,
                    )
                    row = await conn.fetchrow(
                        """
                        UPDATE sessions
                        SET moderation_cadence_seconds = $3,
                            next_moderation_sample_at = NOW() + ($4 * INTERVAL '1 second')
                        WHERE tenant_id = $1 AND id = $2
                        RETURNING next_moderation_sample_at
                        """,
                        s["tenant_id"],
                        s["id"],
                        cadence_seconds,
                        float(cadence_seconds),
                    )
                    next_sample_at = row["next_moderation_sample_at"]
                else:
                    await conn.execute(
                        """
                        UPDATE sessions
                        SET join_gate_status = 'passed',
                            join_gate_checked_at = NOW()
                        WHERE tenant_id = $1 AND id = $2
                        """,
                        s["tenant_id"],
                        s["id"],
                    )
                    if s["peer_session_id"]:
                        peer = await conn.fetchrow(
                            """
                            SELECT id, join_gate_status, video_opt_in, video_escalated
                            FROM sessions
                            WHERE tenant_id = $1 AND id = $2
                            FOR UPDATE
                            """,
                            s["tenant_id"],
                            s["peer_session_id"],
                        )
                        if peer and peer["join_gate_status"] in ("passed", "not_required"):
                            peer_blurred_out = False
                            should_escalate = (
                                s["initial_mode"] == "video"
                                or s["video_escalated"]
                                or (s["video_opt_in"] and peer["video_opt_in"])
                            )
                            await conn.execute(
                                """
                                UPDATE sessions
                                SET peer_blurred = FALSE,
                                    video_escalated = CASE WHEN $4 THEN TRUE ELSE video_escalated END
                                WHERE tenant_id = $1 AND id IN ($2, $3)
                                """,
                                s["tenant_id"],
                                s["id"],
                                peer["id"],
                                should_escalate,
                            )
                            if should_escalate and s["room_name"]:
                                upgrade_room_name = s["room_name"]
                                identities_to_upgrade = [
                                    f"caller_{s['id']}",
                                    f"caller_{peer['id']}",
                                ]
                        else:
                            peer_blurred_out = True
                            waiting_for_peer = True
                    else:
                        # Passed while still queued; remains blurred until paired with another passed peer
                        peer_blurred_out = s["join_gate_mode"] != "disabled"

            elif assessment.decision == "review":
                peer_blurred_out = True
                await conn.execute(
                    """
                    UPDATE sessions
                    SET join_gate_status = 'review',
                        join_gate_checked_at = NOW(),
                        peer_blurred = TRUE
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    s["tenant_id"],
                    s["id"],
                )
                incident_id = await conn.fetchval(
                    """
                    INSERT INTO moderation_incidents (
                        tenant_id, session_id, check_id, user_id,
                        incident_type, severity, escalation_status,
                        evidence_sha256, evidence_metadata, enforcement_action,
                        retention_expires_at
                    )
                    VALUES (
                        $1, $2, $3, $4,
                        'borderline_review', 'medium', 'pending_human_review',
                        $5, $6::jsonb, 'hold_blurred',
                        NOW() + INTERVAL '30 days'
                    )
                    RETURNING id
                    """,
                    s["tenant_id"],
                    s["id"],
                    check_id,
                    s["requester_id"],
                    assessment.frame_sha256,
                    json.dumps(
                        {
                            "provider": assessment.provider,
                            "nsfw_score": assessment.nsfw_score,
                            "violence_score": assessment.violence_score,
                            "labels": assessment.labels,
                            "raw_summary": assessment.raw_summary,
                            "ip_address": request.client.host if request.client else None,
                            "user_agent": request.headers.get("user-agent"),
                        }
                    ),
                )

                if mode == "periodic":
                    # Borderline mid-call content: fail-closed review incident +
                    # keep burst-rate sampling until a human resolves it.
                    cfg = request.app.state.settings
                    cadence_seconds = cfg.moderation_burst_cadence_seconds
                    row = await conn.fetchrow(
                        """
                        UPDATE sessions
                        SET moderation_burst_until = GREATEST(
                                COALESCE(moderation_burst_until, NOW()),
                                NOW() + ($3 * INTERVAL '1 second')
                            ),
                            moderation_cadence_seconds = $4,
                            next_moderation_sample_at = NOW() + ($5 * INTERVAL '1 second')
                        WHERE tenant_id = $1 AND id = $2
                        RETURNING next_moderation_sample_at
                        """,
                        s["tenant_id"],
                        s["id"],
                        float(cfg.moderation_burst_window_seconds),
                        cadence_seconds,
                        float(cfg.moderation_burst_cadence_seconds),
                    )
                    next_sample_at = row["next_moderation_sample_at"]

            else:
                # Reject or CSAM hash match: immediately sever, rescue peer, preserve evidence, enforce
                peer_blurred_out = True
                room_to_delete = s["room_name"]
                await conn.execute(
                    """
                    UPDATE sessions
                    SET join_gate_status = 'rejected',
                        join_gate_checked_at = NOW(),
                        peer_blurred = TRUE,
                        state = 'abandoned',
                        room_name = NULL,
                        peer_session_id = NULL,
                        reserved_until = NULL,
                        ended_at = NOW()
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    s["tenant_id"],
                    s["id"],
                )

                peer_rescued = False
                if s["peer_session_id"]:
                    rescued_id = await conn.fetchval(
                        """
                        UPDATE sessions
                        SET state = 'queued',
                            peer_session_id = NULL,
                            room_name = NULL,
                            matched_at = NULL,
                            claimed_at = NULL,
                            reserved_until = NULL,
                            video_opt_in = FALSE,
                            video_escalated = FALSE,
                            peer_blurred = (join_gate_status != 'not_required')
                        WHERE tenant_id = $1
                          AND id = $2
                          AND state IN ('matched', 'connecting', 'active')
                        RETURNING id
                        """,
                        s["tenant_id"],
                        s["peer_session_id"],
                    )
                    peer_rescued = rescued_id is not None

                if assessment.decision == "csam_match":
                    incident_type = "csam_hash_match"
                    severity = "critical"
                    escalation_status = "pending_ncmec_report"
                    enforcement_action = "permanent_ban_csam"
                    retention_days = 90
                    if s["requester_id"]:
                        banned_row = await conn.fetchrow(
                            """
                            UPDATE public_users
                            SET strike_count = strike_count + 3,
                                reputation_score = 0,
                                banned_at = COALESCE(banned_at, NOW())
                            WHERE id = $1
                            RETURNING banned_at
                            """,
                            s["requester_id"],
                        )
                        # r4 (§4): hard ban -> bind hashed fingerprint (permanent)
                        # and /24 subnet (time-bounded risk) evasion signals.
                        if banned_row["banned_at"] is not None:
                            await _record_hard_ban_signals(
                                conn,
                                s["requester_id"],
                                "csam_hash_match",
                                request.app.state.settings.network_subnet_risk_ban_hours,
                            )
                else:
                    incident_type = (
                        "violence_violation"
                        if assessment.violence_score > assessment.nsfw_score
                        else "nsfw_violation"
                    )
                    severity = "high"
                    escalation_status = "auto_enforced"
                    enforcement_action = "strike_and_cooldown"
                    retention_days = 30
                    if s["requester_id"]:
                        strike_row = await conn.fetchrow(
                            """
                            UPDATE public_users
                            SET strike_count = strike_count + 1,
                                reputation_score = GREATEST(reputation_score - 35, 0),
                                cooldown_until = NOW() + INTERVAL '30 minutes',
                                banned_at = CASE WHEN strike_count + 1 >= 3 THEN NOW() ELSE banned_at END
                            WHERE id = $1
                            RETURNING banned_at
                            """,
                            s["requester_id"],
                        )
                        # r4 (§4): 3-strike hard ban -> evasion risk signals
                        if strike_row["banned_at"] is not None:
                            await _record_hard_ban_signals(
                                conn,
                                s["requester_id"],
                                "3_strike_ban",
                                request.app.state.settings.network_subnet_risk_ban_hours,
                            )

                incident_id = await conn.fetchval(
                    """
                    INSERT INTO moderation_incidents (
                        tenant_id, session_id, check_id, user_id,
                        incident_type, severity, escalation_status,
                        evidence_sha256, evidence_metadata, enforcement_action,
                        retention_expires_at
                    )
                    VALUES (
                        $1, $2, $3, $4,
                        $5, $6, $7,
                        $8, $9::jsonb, $10,
                        NOW() + make_interval(days => $11)
                    )
                    RETURNING id
                    """,
                    s["tenant_id"],
                    s["id"],
                    check_id,
                    s["requester_id"],
                    incident_type,
                    severity,
                    escalation_status,
                    assessment.frame_sha256,
                    json.dumps(
                        {
                            "provider": assessment.provider,
                            "nsfw_score": assessment.nsfw_score,
                            "violence_score": assessment.violence_score,
                            "labels": assessment.labels,
                            "matched_csam_hash_id": (
                                str(assessment.matched_csam_hash_id)
                                if assessment.matched_csam_hash_id
                                else None
                            ),
                            "raw_summary": assessment.raw_summary,
                            "room_name": room_to_delete,
                            "peer_rescued": peer_rescued,
                            "ip_address": request.client.host if request.client else None,
                            "user_agent": request.headers.get("user-agent"),
                        }
                    ),
                    enforcement_action,
                    retention_days,
                )

            # r3 (Blueprint §4): escalate spoof risk on static/loop detection.
            # Repeated detections accrue risk; crossing the burst threshold
            # logs a moderation incident. Skipped on reject/csam (session is
            # already severed above). Runs after the cadence branches so burst
            # sampling wins over the periodic reschedule.
            spoof_escalated = False
            spoof_incident_id: UUID | None = None
            spoof_score_out = s["spoof_risk_score"]
            if spoof_detection and assessment.decision in ("pass", "review"):
                cfg = request.app.state.settings
                upd = await conn.fetchrow(
                    """
                    UPDATE sessions
                    SET spoof_risk_score = LEAST(spoof_risk_score + $3, 100),
                        moderation_burst_until = GREATEST(
                            COALESCE(moderation_burst_until, NOW()),
                            NOW() + ($4 * INTERVAL '1 second')
                        ),
                        moderation_cadence_seconds = $5,
                        next_moderation_sample_at = NOW() + ($6 * INTERVAL '1 second')
                    WHERE tenant_id = $1 AND id = $2
                    RETURNING spoof_risk_score
                    """,
                    s["tenant_id"],
                    s["id"],
                    cfg.moderation_spoof_risk_penalty,
                    float(cfg.moderation_burst_window_seconds),
                    cfg.moderation_burst_cadence_seconds,
                    float(cfg.moderation_burst_cadence_seconds),
                )
                spoof_escalated = True
                spoof_score_out = upd["spoof_risk_score"]
                if spoof_score_out >= cfg.moderation_spoof_burst_threshold:
                    spoof_incident_id = await conn.fetchval(
                        """
                        INSERT INTO moderation_incidents (
                            tenant_id, session_id, check_id, user_id,
                            incident_type, severity, escalation_status,
                            evidence_sha256, evidence_metadata, enforcement_action,
                            retention_expires_at
                        )
                        VALUES (
                            $1, $2, $3, $4,
                            'virtual_cam_spoof', 'medium', 'pending_human_review',
                            $5, $6::jsonb, 'burst_moderation',
                            NOW() + INTERVAL '30 days'
                        )
                        RETURNING id
                        """,
                        s["tenant_id"],
                        s["id"],
                        check_id,
                        s["requester_id"],
                        assessment.frame_sha256,
                        json.dumps(
                            {
                                "detection": spoof_detection,
                                "recent_phash_samples": len(recent_phash_rows),
                                "provider": assessment.provider,
                                "ip_address": (
                                    request.client.host if request.client else None
                                ),
                                "user_agent": request.headers.get("user-agent"),
                            }
                        ),
                    )

        if room_to_delete:
            try:
                await request.app.state.livekit.delete_room(room_name=room_to_delete)
            except Exception:
                pass

        for ident in identities_to_upgrade:
            await request.app.state.livekit.update_participant_permissions(
                room_name=upgrade_room_name,
                identity=ident,
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_publish_sources=["microphone", "camera", "screen_share"],
            )

        if assessment.decision in ("reject", "csam_match"):
            raise HTTPException(
                403,
                "Join gate rejected: content policy violation",
            )

        payload = {
            "check_id": str(check_id),
            "decision": assessment.decision,
            "provider": assessment.provider,
            "nsfw_score": assessment.nsfw_score,
            "violence_score": assessment.violence_score,
            "labels": assessment.labels,
            "upgraded_identities": identities_to_upgrade,
        }
        payload["spoof"] = {
            "detection": spoof_detection["detection"] if spoof_detection else None,
            "period": spoof_detection["period"] if spoof_detection else None,
            "spoof_risk_score": spoof_score_out,
            "burst_escalated": spoof_escalated,
            "incident_id": str(spoof_incident_id) if spoof_incident_id else None,
        }
        if mode == "periodic":
            payload["stage"] = stage
            payload["cadence_seconds"] = cadence_seconds
            payload["next_moderation_sample_at"] = (
                next_sample_at.isoformat() if next_sample_at else None
            )
        else:
            payload["join_gate_status"] = (
                "passed" if assessment.decision == "pass" else "review"
            )
            payload["peer_blurred"] = peer_blurred_out
            payload["waiting_for_peer"] = waiting_for_peer
        if incident_id is not None:
            payload["incident_id"] = str(incident_id)
        if assessment.decision == "review":
            return JSONResponse(status_code=202, content=payload)
        return payload

    @app.post("/v1/sessions/{session_id}/join-gate")
    async def submit_join_gate(
        session_id: UUID,
        body: JoinGateRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Client/browser T=0s join-gate snapshot submission before unblurring."""
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(403, "Only the session caller can submit a join-gate frame")
        return await _execute_moderation_frame(
            request=request,
            session_id=session_id,
            tenant_id=actor.tenant_id,
            frame_b64=body.frame_b64,
            content_type=body.content_type,
            mode="join_gate",
        )

    @app.post(
        "/v1/admin/sessions/{session_id}/join-gate",
        dependencies=[Depends(require_admin)],
    )
    async def admin_submit_join_gate(
        session_id: UUID,
        body: AdminJoinGateRequest,
        request: Request,
    ):
        """Server-side SFU frame-capture worker hook for join-gate or periodic moderation."""
        return await _execute_moderation_frame(
            request=request,
            session_id=session_id,
            tenant_id=None,
            frame_b64=body.frame_b64,
            content_type=body.content_type,
            stage=body.stage,
            mode="join_gate",
        )

    # ---------- 6b-2. Adaptive Periodic Moderation (Blueprint §4 stages 2-4 & §7 Phase 2) ----------

    @app.get(
        "/v1/admin/moderation/due-samples",
        dependencies=[Depends(require_admin)],
    )
    async def list_due_moderation_samples(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ):
        """Pull queue for the SFU capture worker: active sessions whose
        next_moderation_sample_at is due (or never initialized), each with its
        target cadence and sampling stage."""
        async with request.app.state.pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT s.id, s.tenant_id, s.requester_id, s.state, s.room_name,
                       s.moderation_cadence_seconds, s.next_moderation_sample_at,
                       s.moderation_burst_until, s.client_flag_count,
                       s.join_gate_status, s.peer_blurred
                FROM sessions s
                WHERE s.state IN ('queued', 'matched', 'connecting', 'active')
                  AND (
                      s.next_moderation_sample_at IS NULL
                      OR s.next_moderation_sample_at <= NOW()
                  )
                ORDER BY COALESCE(s.next_moderation_sample_at, s.created_at) ASC
                LIMIT $1
                """,
                limit,
            )
            out = []
            for r in rows:
                cadence, burst_active = await _resolve_periodic_cadence(
                    conn,
                    requester_id=r["requester_id"],
                    burst_until=r["moderation_burst_until"],
                    client_flag_count=r["client_flag_count"],
                    settings=request.app.state.settings,
                )
                out.append(
                    {
                        "session_id": str(r["id"]),
                        "tenant_id": str(r["tenant_id"]),
                        "state": r["state"],
                        "room_name": r["room_name"],
                        "cadence_seconds": cadence,
                        "stage": "burst_escalated" if burst_active else "periodic",
                        "next_moderation_sample_at": (
                            r["next_moderation_sample_at"].isoformat()
                            if r["next_moderation_sample_at"]
                            else None
                        ),
                        "moderation_burst_until": (
                            r["moderation_burst_until"].isoformat()
                            if r["moderation_burst_until"]
                            else None
                        ),
                        "client_flag_count": r["client_flag_count"],
                        "join_gate_status": r["join_gate_status"],
                        "peer_blurred": r["peer_blurred"],
                    }
                )
        return {"sessions": out}

    class ModerationFlagRequest(BaseModel):
        reason: str = Field(default="client_edge_prefilter", max_length=128)
        source: str = Field(default="client_edge_prefilter", max_length=64)

    @app.post("/v1/sessions/{session_id}/moderation/flag")
    async def flag_session_moderation(
        session_id: UUID,
        body: ModerationFlagRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Client-side edge pre-filter / text-toxicity escalation trigger.

        Strictly a cost-saving hint: it accelerates server-side sampling to the
        burst cadence; it never disables or bypasses server-side checks.
        """
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(
                403, "Only the session caller can escalate moderation sampling"
            )
        cfg = request.app.state.settings
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                """
                UPDATE sessions
                SET client_flag_count = client_flag_count + 1,
                    moderation_burst_until = GREATEST(
                        COALESCE(moderation_burst_until, NOW()),
                        NOW() + ($3 * INTERVAL '1 second')
                    ),
                    next_moderation_sample_at = NOW()
                WHERE tenant_id = $1 AND id = $2
                  AND state IN ('queued', 'matched', 'connecting', 'active')
                RETURNING id, client_flag_count, moderation_burst_until
                """,
                actor.tenant_id,
                session_id,
                cfg.moderation_burst_window_seconds,
            )
            if not row:
                raise HTTPException(404, "Active session not found")
        return {
            "session_id": str(row["id"]),
            "client_flag_count": row["client_flag_count"],
            "burst_until": row["moderation_burst_until"].isoformat(),
            "cadence_seconds": cfg.moderation_burst_cadence_seconds,
            "stage": "burst_escalated",
            "server_checks_disabled": False,
        }

    # ---------- 6b-3. Client Camera-Probe Telemetry (Blueprint §4 & §7 Phase 2) ----------

    class CameraTelemetryRequest(BaseModel):
        user_agent: str = Field(default="", max_length=512)
        platform: str = Field(default="", max_length=128)
        video_input_count: int = Field(default=0, ge=0, le=64)
        audio_input_count: int = Field(default=0, ge=0, le=64)
        device_labels: list[str] = Field(default_factory=list, max_length=32)
        has_touch: bool | None = None
        constraint_probe: dict[str, Any] | None = None

    @app.post("/v1/sessions/{session_id}/camera-telemetry")
    async def submit_camera_telemetry(
        session_id: UUID,
        body: CameraTelemetryRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Ingest client media-capability telemetry and score virtual-camera
        spoofing risk via device-list/UA coherence + constraint-response probe
        analysis. Labels are a weak signal only; burst escalation requires the
        cumulative multi-signal risk to cross the configured threshold."""
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(
                403, "Only the session caller can submit camera telemetry"
            )
        cfg = request.app.state.settings
        probe = analyze_camera_telemetry(
            user_agent=body.user_agent,
            video_input_count=body.video_input_count,
            audio_input_count=body.audio_input_count,
            device_labels=body.device_labels,
            has_touch=body.has_touch,
            platform=body.platform,
            constraint_probe=body.constraint_probe,
            spoof_burst_threshold=cfg.moderation_spoof_burst_threshold,
        )

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                """
                UPDATE sessions
                SET spoof_risk_score = GREATEST(spoof_risk_score, $3),
                    moderation_burst_until = CASE WHEN $4 THEN
                        GREATEST(
                            COALESCE(moderation_burst_until, NOW()),
                            NOW() + ($5 * INTERVAL '1 second')
                        )
                    ELSE moderation_burst_until END,
                    moderation_cadence_seconds = CASE WHEN $4 THEN $6
                    ELSE moderation_cadence_seconds END,
                    next_moderation_sample_at = CASE WHEN $4 THEN NOW()
                    ELSE next_moderation_sample_at END
                WHERE tenant_id = $1 AND id = $2
                  AND state IN ('queued', 'matched', 'connecting', 'active')
                RETURNING id, spoof_risk_score, moderation_burst_until
                """,
                actor.tenant_id,
                session_id,
                probe.risk_score,
                probe.burst_recommended,
                float(cfg.moderation_burst_window_seconds),
                cfg.moderation_burst_cadence_seconds,
            )
            if not row:
                raise HTTPException(404, "Active session not found")

            await conn.execute(
                """
                INSERT INTO camera_probe_signals (
                    tenant_id, session_id, user_id, user_agent, platform,
                    video_input_count, audio_input_count, device_labels,
                    has_touch, constraint_probe, risk_score, signals,
                    burst_recommended
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10::jsonb,
                        $11, $12::jsonb, $13)
                """,
                actor.tenant_id,
                session_id,
                actor.user_id,
                body.user_agent,
                body.platform,
                body.video_input_count,
                body.audio_input_count,
                json.dumps(body.device_labels),
                body.has_touch,
                json.dumps(body.constraint_probe) if body.constraint_probe else None,
                probe.risk_score,
                json.dumps(probe.signals),
                probe.burst_recommended,
            )

        return {
            "session_id": str(row["id"]),
            "risk_score": probe.risk_score,
            "signals": probe.signals,
            "spoof_risk_score": row["spoof_risk_score"],
            "burst_recommended": probe.burst_recommended,
            "burst_escalated": probe.burst_recommended,
            "burst_until": (
                row["moderation_burst_until"].isoformat()
                if row["moderation_burst_until"]
                else None
            ),
            "cadence_seconds": (
                cfg.moderation_burst_cadence_seconds
                if probe.burst_recommended
                else None
            ),
        }

    # ---------- 6b-2. r5: WebRTC transport telemetry ingestion ----------

    class WebRTCTelemetryRequest(BaseModel):
        candidate_type: Literal["host", "srflx", "prflx", "relay"]
        transport_protocol: Literal["udp", "tcp", "tls"]
        relay_rtt_ms: float | None = Field(default=None, ge=0, le=60000)
        join_latency_ms: float | None = Field(default=None, ge=0, le=600000)

    @app.post("/v1/sessions/{session_id}/telemetry/webrtc")
    async def submit_webrtc_telemetry(
        session_id: UUID,
        body: WebRTCTelemetryRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Ingest client WebRTC getStats() transport telemetry (ICE candidate
        type, transport protocol, relay RTT, join latency) feeding the TURN
        relay-ratio / relay-RTT / join-latency SLO windows (blueprint §7)."""
        if actor.role not in ("caller", "agent") or actor.session_id != session_id:
            raise HTTPException(
                403, "Only the session caller or agent can submit WebRTC telemetry"
            )

        async with request.app.state.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO webrtc_telemetry
                    (tenant_id, session_id, candidate_type, transport_protocol,
                     relay_rtt_ms, join_latency_ms)
                SELECT tenant_id, id, $3, $4, $5, $6
                FROM sessions
                WHERE tenant_id = $1 AND id = $2
                  AND state IN ('queued', 'matched', 'connecting', 'active')
                RETURNING reported_at
                """,
                actor.tenant_id,
                session_id,
                body.candidate_type,
                body.transport_protocol,
                body.relay_rtt_ms,
                body.join_latency_ms,
            )
        if not row:
            raise HTTPException(404, "Active session not found")

        return {
            "session_id": str(session_id),
            "candidate_type": body.candidate_type,
            "transport_protocol": body.transport_protocol,
            "relay_rtt_ms": body.relay_rtt_ms,
            "join_latency_ms": body.join_latency_ms,
            "reported_at": row["reported_at"].isoformat(),
        }

    # ---------- 6b-3. r5: Admin SLO summary & alert evaluation ----------

    @app.get("/v1/admin/metrics/slo", dependencies=[Depends(require_admin)])
    async def admin_metrics_slo(
        request: Request,
        window_minutes: int = Query(default=60, ge=1, le=1440),
    ):
        """Windowed matchmaking/WebRTC SLO summary with blueprint alert
        evaluation (§2/§7). Exact percentiles via PERCENTILE_CONT; zero-sample
        windows return null metrics and never divide by zero."""
        async with request.app.state.pool.acquire() as conn:
            assignment = await conn.fetchrow(
                """
                SELECT
                    COUNT(*) AS total_sessions,
                    COUNT(matched_at) AS matched_sessions,
                    PERCENTILE_CONT(0.99) WITHIN GROUP (
                        ORDER BY EXTRACT(EPOCH FROM (matched_at - created_at)) * 1000
                    ) AS assignment_p99_ms
                FROM sessions
                WHERE created_at >= NOW() - make_interval(mins => $1)
                """,
                window_minutes,
            )
            transport = await conn.fetchrow(
                """
                SELECT
                    COUNT(*) AS total_reports,
                    COUNT(*) FILTER (WHERE candidate_type = 'relay') AS relay_reports,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (
                        ORDER BY relay_rtt_ms
                    ) AS relay_rtt_p95_ms,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (
                        ORDER BY join_latency_ms
                    ) AS join_latency_p95_ms
                FROM webrtc_telemetry
                WHERE reported_at >= NOW() - make_interval(mins => $1)
                """,
                window_minutes,
            )

        total_sessions = assignment["total_sessions"] or 0
        matched_sessions = assignment["matched_sessions"] or 0
        total_reports = transport["total_reports"] or 0
        relay_reports = transport["relay_reports"] or 0

        assignment_p99_ms = (
            round(float(assignment["assignment_p99_ms"]), 2)
            if assignment["assignment_p99_ms"] is not None
            else None
        )
        assignment_success_rate = (
            round(matched_sessions / total_sessions, 6) if total_sessions > 0 else None
        )
        turn_relay_ratio = (
            round(relay_reports / total_reports, 6) if total_reports > 0 else None
        )
        relay_rtt_p95_ms = (
            round(float(transport["relay_rtt_p95_ms"]), 2)
            if transport["relay_rtt_p95_ms"] is not None
            else None
        )
        join_latency_p95_ms = (
            round(float(transport["join_latency_p95_ms"]), 2)
            if transport["join_latency_p95_ms"] is not None
            else None
        )

        # Blueprint §7 alert thresholds (consumer-market SLO gates).
        alerts: list[dict[str, Any]] = []
        if turn_relay_ratio is not None and turn_relay_ratio > 0.35:
            alerts.append(
                {
                    "alert": "turn_relay_ratio_high",
                    "metric": "turn_relay_ratio",
                    "value": turn_relay_ratio,
                    "threshold": 0.35,
                }
            )
        if assignment_p99_ms is not None and assignment_p99_ms > 4000.0:
            alerts.append(
                {
                    "alert": "assignment_p99_breach",
                    "metric": "assignment_p99_ms",
                    "value": assignment_p99_ms,
                    "threshold": 4000.0,
                }
            )
        if relay_rtt_p95_ms is not None and relay_rtt_p95_ms > 30.0:
            alerts.append(
                {
                    "alert": "relay_rtt_high",
                    "metric": "relay_rtt_p95_ms",
                    "value": relay_rtt_p95_ms,
                    "threshold": 30.0,
                }
            )
        if assignment_success_rate is not None and assignment_success_rate < 0.979:
            alerts.append(
                {
                    "alert": "assignment_success_rate_low",
                    "metric": "assignment_success_rate",
                    "value": assignment_success_rate,
                    "threshold": 0.979,
                }
            )

        return {
            "window_minutes": window_minutes,
            "assignment_p99_ms": assignment_p99_ms,
            "assignment_success_rate": assignment_success_rate,
            "turn_relay_ratio": turn_relay_ratio,
            "relay_rtt_p95_ms": relay_rtt_p95_ms,
            "join_latency_p95_ms": join_latency_p95_ms,
            "sample_counts": {
                "sessions": total_sessions,
                "matched_sessions": matched_sessions,
                "webrtc_reports": total_reports,
                "relay_reports": relay_reports,
            },
            "thresholds": {
                "turn_relay_ratio": 0.35,
                "assignment_p99_ms": 4000.0,
                "relay_rtt_p95_ms": 30.0,
                "assignment_success_rate": 0.979,
            },
            "alerts": alerts,
        }

    class AdminPeriodicSampleRequest(JoinGateRequest):
        stage: Literal["periodic", "burst_escalated", "report_triggered"] = "periodic"

    @app.post(
        "/v1/admin/sessions/{session_id}/moderation/sample",
        dependencies=[Depends(require_admin)],
    )
    async def admin_submit_moderation_sample(
        session_id: UUID,
        body: AdminPeriodicSampleRequest,
        request: Request,
    ):
        """Server-side SFU frame-tap ingest for periodic/adaptive moderation.

        Reuses ModerationGateway.evaluate_join_frame: advances the per-session
        sampling schedule on pass, escalates to burst on borderline review, and
        on violation severs the room, rescues the innocent peer, and enforces
        strikes / NCMEC incidents exactly like the join gate.
        """
        return await _execute_moderation_frame(
            request=request,
            session_id=session_id,
            tenant_id=None,
            frame_b64=body.frame_b64,
            content_type=body.content_type,
            stage=body.stage,
            mode="periodic",
        )

    # ---------- 6c. Admin Moderation: CSAM Hash Registry & Incident Queue ----------

    class RegisterCsamHashRequest(BaseModel):
        source: str = "ncmec_voluntary"
        sha256_hex: str | None = None
        phash: int | None = None
        frame_b64: str | None = None
        notes: str | None = None

    @app.post(
        "/v1/admin/moderation/csam-hashes",
        dependencies=[Depends(require_admin)],
    )
    async def register_csam_hash(body: RegisterCsamHashRequest, request: Request):
        sha256_bytes: bytes | None = None
        phash_val: int | None = body.phash

        if body.frame_b64:
            try:
                raw = base64.b64decode(body.frame_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(400, "Invalid frame_b64") from exc
            sha256_bytes = hashlib.sha256(raw).digest()
            if phash_val is None:
                phash_val = compute_frame_phash(raw)

        if body.sha256_hex:
            try:
                sha256_bytes = bytes.fromhex(body.sha256_hex)
            except ValueError as exc:
                raise HTTPException(400, "Invalid sha256_hex") from exc
            if len(sha256_bytes) != 32:
                raise HTTPException(400, "sha256_hex must be 64 hex chars (32 bytes)")

        if sha256_bytes is None and phash_val is None:
            raise HTTPException(400, "Provide sha256_hex, phash, or frame_b64")

        async with request.app.state.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO csam_hashes (source, sha256, phash, notes)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (sha256)
                DO UPDATE SET
                    phash = COALESCE(EXCLUDED.phash, csam_hashes.phash),
                    notes = COALESCE(EXCLUDED.notes, csam_hashes.notes),
                    active = TRUE
                RETURNING id, source, sha256, phash, active
                """,
                body.source,
                sha256_bytes,
                phash_val,
                body.notes,
            )
        return {
            "id": str(row["id"]),
            "source": row["source"],
            "sha256_hex": row["sha256"].hex() if row["sha256"] else None,
            "phash": row["phash"],
            "active": row["active"],
        }

    @app.get(
        "/v1/admin/moderation/incidents",
        dependencies=[Depends(require_admin)],
    )
    async def list_moderation_incidents(
        request: Request,
        escalation_status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ):
        async with request.app.state.pool.acquire() as conn:
            if escalation_status:
                rows = await conn.fetch(
                    """
                    SELECT id, tenant_id, session_id, check_id, user_id,
                           incident_type, severity, escalation_status,
                           evidence_sha256, evidence_metadata, enforcement_action,
                           reviewed_by, reviewed_at, retention_expires_at, created_at
                    FROM moderation_incidents
                    WHERE escalation_status = $1
                    ORDER BY created_at DESC
                    LIMIT $2
                    """,
                    escalation_status,
                    limit,
                )
            else:
                rows = await conn.fetch(
                    """
                    SELECT id, tenant_id, session_id, check_id, user_id,
                           incident_type, severity, escalation_status,
                           evidence_sha256, evidence_metadata, enforcement_action,
                           reviewed_by, reviewed_at, retention_expires_at, created_at
                    FROM moderation_incidents
                    ORDER BY created_at DESC
                    LIMIT $1
                    """,
                    limit,
                )
        return {
            "incidents": [
                {
                    "id": str(r["id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "session_id": str(r["session_id"]),
                    "check_id": str(r["check_id"]),
                    "user_id": str(r["user_id"]) if r["user_id"] else None,
                    "incident_type": r["incident_type"],
                    "severity": r["severity"],
                    "escalation_status": r["escalation_status"],
                    "evidence_sha256_hex": r["evidence_sha256"].hex(),
                    "evidence_metadata": (
                        json.loads(r["evidence_metadata"])
                        if isinstance(r["evidence_metadata"], str)
                        else r["evidence_metadata"]
                    ),
                    "enforcement_action": r["enforcement_action"],
                    "reviewed_by": r["reviewed_by"],
                    "reviewed_at": r["reviewed_at"].isoformat() if r["reviewed_at"] else None,
                    "retention_expires_at": r["retention_expires_at"].isoformat(),
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ]
        }

    class ResolveIncidentRequest(BaseModel):
        action: Literal["approve", "confirm_violation"]
        reviewer: str = Field(default="trust-and-safety", max_length=128)

    @app.post(
        "/v1/admin/moderation/incidents/{incident_id}/resolve",
        dependencies=[Depends(require_admin)],
    )
    async def resolve_moderation_incident(
        incident_id: UUID,
        body: ResolveIncidentRequest,
        request: Request,
    ):
        room_to_delete: str | None = None
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            inc = await conn.fetchrow(
                """
                SELECT id, tenant_id, session_id, user_id, escalation_status
                FROM moderation_incidents
                WHERE id = $1
                FOR UPDATE
                """,
                incident_id,
            )
            if not inc:
                raise HTTPException(404, "Moderation incident not found")
            if inc["escalation_status"] != "pending_human_review":
                raise HTTPException(
                    409,
                    f"Incident cannot be resolved from status '{inc['escalation_status']}'",
                )

            s = await conn.fetchrow(
                """
                SELECT id, tenant_id, peer_session_id, room_name, state
                FROM sessions
                WHERE tenant_id = $1 AND id = $2
                FOR UPDATE
                """,
                inc["tenant_id"],
                inc["session_id"],
            )

            if body.action == "approve":
                new_status = "resolved_approved"
                await conn.execute(
                    """
                    UPDATE moderation_incidents
                    SET escalation_status = $1,
                        enforcement_action = 'human_approved',
                        reviewed_by = $2,
                        reviewed_at = NOW()
                    WHERE id = $3
                    """,
                    new_status,
                    body.reviewer,
                    incident_id,
                )
                if s and s["state"] in ("queued", "matched", "connecting", "active"):
                    await conn.execute(
                        """
                        UPDATE sessions
                        SET join_gate_status = 'passed',
                            join_gate_checked_at = NOW()
                        WHERE tenant_id = $1 AND id = $2
                        """,
                        s["tenant_id"],
                        s["id"],
                    )
                    if s["peer_session_id"]:
                        peer_status = await conn.fetchval(
                            """
                            SELECT join_gate_status FROM sessions
                            WHERE tenant_id = $1 AND id = $2
                            """,
                            s["tenant_id"],
                            s["peer_session_id"],
                        )
                        if peer_status in ("passed", "not_required"):
                            await conn.execute(
                                """
                                UPDATE sessions
                                SET peer_blurred = FALSE
                                WHERE tenant_id = $1 AND id IN ($2, $3)
                                """,
                                s["tenant_id"],
                                s["id"],
                                s["peer_session_id"],
                            )
            else:
                new_status = "resolved_banned"
                await conn.execute(
                    """
                    UPDATE moderation_incidents
                    SET escalation_status = $1,
                        enforcement_action = 'human_confirmed_strike',
                        reviewed_by = $2,
                        reviewed_at = NOW()
                    WHERE id = $3
                    """,
                    new_status,
                    body.reviewer,
                    incident_id,
                )
                if s:
                    room_to_delete = s["room_name"]
                    await conn.execute(
                        """
                        UPDATE sessions
                        SET join_gate_status = 'rejected',
                            peer_blurred = TRUE,
                            state = 'abandoned',
                            room_name = NULL,
                            peer_session_id = NULL,
                            reserved_until = NULL,
                            ended_at = NOW()
                        WHERE tenant_id = $1 AND id = $2
                        """,
                        s["tenant_id"],
                        s["id"],
                    )
                    if s["peer_session_id"]:
                        await conn.execute(
                            """
                            UPDATE sessions
                            SET state = 'queued',
                                peer_session_id = NULL,
                                room_name = NULL,
                                matched_at = NULL,
                                claimed_at = NULL,
                                reserved_until = NULL,
                                video_opt_in = FALSE,
                                video_escalated = FALSE,
                                peer_blurred = (join_gate_status != 'not_required')
                            WHERE tenant_id = $1
                              AND id = $2
                              AND state IN ('matched', 'connecting', 'active')
                            """,
                            s["tenant_id"],
                            s["peer_session_id"],
                        )
                if inc["user_id"]:
                    strike3_row = await conn.fetchrow(
                        """
                        UPDATE public_users
                        SET strike_count = strike_count + 1,
                            reputation_score = GREATEST(reputation_score - 35, 0),
                            cooldown_until = NOW() + INTERVAL '30 minutes',
                            banned_at = CASE WHEN strike_count + 1 >= 3 THEN NOW() ELSE banned_at END
                        WHERE id = $1
                        RETURNING banned_at
                        """,
                        inc["user_id"],
                    )
                    # r4 (§4): 3-strike hard ban -> evasion risk signals
                    if strike3_row["banned_at"] is not None:
                        await _record_hard_ban_signals(
                            conn,
                            inc["user_id"],
                            "3_strike_ban",
                            request.app.state.settings.network_subnet_risk_ban_hours,
                        )

        if room_to_delete:
            try:
                await request.app.state.livekit.delete_room(room_name=room_to_delete)
            except Exception:
                pass

        return {
            "incident_id": str(incident_id),
            "escalation_status": new_status,
            "action": body.action,
        }

    # ---------- 7. Two-Sided SFU Video Escalation (Asymmetric & Symmetric) ----------

    @app.post("/v1/sessions/{session_id}/escalate-video")
    async def escalate_to_video(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """CRITICAL FIX #2: Upgrades SFU permissions for BOTH participants in the room."""
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(403, "Only the session caller/peer can approve video escalation")

        identities_to_upgrade: list[str] = []
        room_name: str = ""

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            s = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.agent_id, s.peer_session_id,
                       s.state, s.room_name, s.join_gate_status, s.peer_blurred,
                       q.matching_mode, q.join_gate_mode
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                WHERE s.tenant_id = $1 AND s.id = $2
                FOR UPDATE OF s
                """,
                actor.tenant_id,
                session_id,
            )
            if not s or s["state"] not in ("connecting", "active") or not s["room_name"]:
                raise HTTPException(409, "Session not active or connecting")

            if s["join_gate_mode"] != "disabled" and s["join_gate_status"] != "passed":
                raise HTTPException(
                    412,
                    "Join gate check must pass before enabling video",
                )

            room_name = s["room_name"]

            if s["matching_mode"] == "asymmetric_agent":
                await conn.execute(
                    """
                    UPDATE sessions
                    SET video_opt_in = TRUE, video_escalated = TRUE
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    actor.tenant_id,
                    session_id,
                )
                identities_to_upgrade = [f"caller_{session_id}"]
                if s["agent_id"]:
                    identities_to_upgrade.append(f"agent_{s['agent_id']}")
            else:
                # Symmetric mutual video opt-in: require BOTH peers to opt in (and pass join gate)
                await conn.execute(
                    """
                    UPDATE sessions
                    SET video_opt_in = TRUE
                    WHERE tenant_id = $1 AND id = $2
                    """,
                    actor.tenant_id,
                    session_id,
                )
                peer = await conn.fetchrow(
                    """
                    SELECT id, video_opt_in, join_gate_status
                    FROM sessions
                    WHERE tenant_id = $1 AND id = $2
                    FOR UPDATE
                    """,
                    actor.tenant_id,
                    s["peer_session_id"],
                )
                if (
                    not peer
                    or not peer["video_opt_in"]
                    or (
                        s["join_gate_mode"] != "disabled"
                        and peer["join_gate_status"] != "passed"
                    )
                ):
                    return {
                        "video_escalated": False,
                        "waiting_for_peer": True,
                        "peer_blurred": bool(s["peer_blurred"]),
                        "upgraded_identities": [],
                    }

                await conn.execute(
                    """
                    UPDATE sessions
                    SET video_escalated = TRUE,
                        peer_blurred = FALSE
                    WHERE tenant_id = $1 AND id IN ($2, $3)
                    """,
                    actor.tenant_id,
                    session_id,
                    peer["id"],
                )
                identities_to_upgrade = [
                    f"caller_{session_id}",
                    f"caller_{peer['id']}",
                ]

        for ident in identities_to_upgrade:
            await request.app.state.livekit.update_participant_permissions(
                room_name=room_name,
                identity=ident,
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_publish_sources=["microphone", "camera", "screen_share"],
            )

        return {
            "video_escalated": True,
            "waiting_for_peer": False,
            "upgraded_identities": identities_to_upgrade,
        }

    # ---------- 8. Supervisor Barge-In ----------

    @app.post("/v1/sessions/{session_id}/supervisor/barge")
    async def supervisor_barge(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "supervisor" or not actor.supervisor_id:
            raise HTTPException(403, "Requires supervisor token")

        async with request.app.state.pool.acquire() as conn:
            sup = await conn.fetchrow(
                "SELECT can_barge FROM supervisors WHERE tenant_id = $1 AND id = $2 AND active = TRUE",
                actor.tenant_id,
                actor.supervisor_id,
            )
            if not sup or not sup["can_barge"]:
                raise HTTPException(403, "Supervisor does not have barge permission")

            s = await conn.fetchrow(
                "SELECT room_name, state FROM sessions WHERE tenant_id = $1 AND id = $2",
                actor.tenant_id,
                session_id,
            )
            if not s or s["state"] not in ("connecting", "active") or not s["room_name"]:
                raise HTTPException(409, "Session not active")

        await request.app.state.livekit.update_participant_permissions(
            room_name=s["room_name"],
            identity=actor.identity,
            can_publish=True,
            can_subscribe=True,
            can_publish_data=True,
            can_publish_sources=["microphone"],
            hidden=False,
        )
        return {"barged_in": True, "room_name": s["room_name"]}

    # ---------- 9. Symmetric "Next" Skip & User Blocking ----------

    @app.post("/v1/sessions/{session_id}/next")
    async def symmetric_next(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Ends current symmetric match and immediately re-queues the caller."""
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(403, "Wrong session")

        room_to_close: str | None = None
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            s = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.queue_id, s.requester_id, s.peer_session_id,
                       s.room_name, s.topics, s.context, q.matching_mode, q.join_gate_mode
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                WHERE s.tenant_id = $1 AND s.id = $2
                FOR UPDATE OF s
                """,
                actor.tenant_id,
                session_id,
            )
            if not s or s["matching_mode"] != "symmetric_random":
                raise HTTPException(400, "'Next' is only available for symmetric random queues")

            # Sliding-window skip-spam gate (blueprint §2): cap re-queue churn
            if not await check_roulette_rate(
                conn,
                tenant_id=actor.tenant_id,
                requester_id=s["requester_id"],
                max_sessions=request.app.state.settings.roulette_rate_max_sessions,
                window_seconds=request.app.state.settings.roulette_rate_window_seconds,
            ):
                raise HTTPException(
                    429,
                    "Skip rate limit exceeded; try again shortly",
                )

            room_to_close = s["room_name"]
            await conn.execute(
                """
                UPDATE sessions
                SET state = 'ended', ended_at = NOW(), reserved_until = NULL
                WHERE tenant_id = $1 AND id = $2
                """,
                actor.tenant_id,
                session_id,
            )
            if s["peer_session_id"]:
                await conn.execute(
                    """
                    UPDATE sessions
                    SET state = 'ended', ended_at = NOW(), reserved_until = NULL
                    WHERE tenant_id = $1 AND id = $2 AND state NOT IN ('ended', 'abandoned')
                    """,
                    actor.tenant_id,
                    s["peer_session_id"],
                )

            join_gate_status, peer_blurred = _initial_join_gate(s["join_gate_mode"])
            new_s = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, topics, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred
                )
                VALUES ($1, $2, $3, $4, $5, 'not_required', 'not_required', 'not_required', $6, $7)
                RETURNING id, state, join_gate_status, peer_blurred
                """,
                s["tenant_id"],
                s["queue_id"],
                s["requester_id"],
                s["topics"],
                s["context"],
                join_gate_status,
                peer_blurred,
            )

        if room_to_close:
            try:
                await request.app.state.livekit.delete_room(room_name=room_to_close)
            except Exception:
                pass

        new_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=actor.tenant_id,
                session_id=new_s["id"],
                user_id=actor.user_id,
                identity=f"caller_{new_s['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "new_session_id": str(new_s["id"]),
            "session_token": new_jwt,
            "state": new_s["state"],
            "join_gate_mode": s["join_gate_mode"],
            "join_gate_status": new_s["join_gate_status"],
            "peer_blurred": new_s["peer_blurred"],
        }

    class BlockUserRequest(BaseModel):
        blocked_user_id: UUID
        scope: Literal["global", "tenant"] = "tenant"
        reason: str | None = None
        report_abuse: bool = False

    @app.post("/v1/users/block")
    async def block_user(
        body: BlockUserRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if not actor.user_id:
            raise HTTPException(403, "User identity required to create a block")

        block_tenant = None if body.scope == "global" else actor.tenant_id
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            if body.scope == "global":
                await conn.execute(
                    """
                    INSERT INTO user_blocks (blocker_id, blocked_id, scope, tenant_id, reason)
                    VALUES ($1, $2, 'global', NULL, $3)
                    ON CONFLICT (blocker_id, blocked_id) WHERE scope = 'global' DO NOTHING
                    """,
                    actor.user_id,
                    body.blocked_user_id,
                    body.reason,
                )
            else:
                await conn.execute(
                    """
                    INSERT INTO user_blocks (blocker_id, blocked_id, scope, tenant_id, reason)
                    VALUES ($1, $2, 'tenant', $3, $4)
                    ON CONFLICT (tenant_id, blocker_id, blocked_id) WHERE scope = 'tenant' DO NOTHING
                    """,
                    actor.user_id,
                    body.blocked_user_id,
                    block_tenant,
                    body.reason,
                )

            if body.report_abuse:
                await conn.execute(
                    """
                    UPDATE public_users
                    SET strike_count = strike_count + 1,
                        reputation_score = GREATEST(reputation_score - 25, 0),
                        cooldown_until = NOW() + INTERVAL '15 minutes',
                        banned_at = CASE WHEN strike_count + 1 >= 3 THEN NOW() ELSE banned_at END
                    WHERE id = $1
                    """,
                    body.blocked_user_id,
                )

        return {"blocked": True, "scope": body.scope}

    # ---------- 10. Authoritative LiveKit Webhooks (Row-First Egress, Teardown & Metering) ----------

    @app.post("/v1/webhooks/livekit")
    async def livekit_webhook(request: Request, authorization: str = Header(...)):
        body = (await request.body()).decode("utf-8")
        try:
            event = request.app.state.livekit.verify_webhook(body, authorization)
        except Exception as exc:
            raise HTTPException(401, "Invalid LiveKit webhook signature") from exc

        event_type = event.event
        room_name = event.room.name if event.room else None
        participant = event.participant if hasattr(event, "participant") else None
        participant_identity = participant.identity if participant else None

        async with request.app.state.pool.acquire() as conn:
            if (
                event_type == "participant_joined"
                and room_name
                and participant_identity
                and not participant_identity.startswith("sup_")
            ):
                # Append non-hidden participant; only activate room once >= 2 participants joined.
                activated_rows = []
                async with conn.transaction():
                    rows = await conn.fetch(
                        """
                        SELECT id, tenant_id, queue_id, state, joined_participants,
                               recording_enabled, consent_status
                        FROM sessions
                        WHERE room_name = $1
                          AND state IN ('matched', 'connecting', 'active')
                        ORDER BY id
                        FOR UPDATE
                        """,
                        room_name,
                    )
                    for r in rows:
                        joined = list(r["joined_participants"] or [])
                        if participant_identity not in joined:
                            joined.append(participant_identity)
                        if r["state"] in ("matched", "connecting") and len(joined) >= 2:
                            await conn.execute(
                                """
                                UPDATE sessions
                                SET joined_participants = $1,
                                    state = 'active',
                                    started_at = COALESCE(started_at, NOW()),
                                    reserved_until = NULL
                                WHERE tenant_id = $2 AND id = $3
                                """,
                                joined,
                                r["tenant_id"],
                                r["id"],
                            )
                            activated_rows.append(r)
                        else:
                            await conn.execute(
                                """
                                UPDATE sessions
                                SET joined_participants = $1
                                WHERE tenant_id = $2 AND id = $3
                                """,
                                joined,
                                r["tenant_id"],
                                r["id"],
                            )

                # Trigger egress once for the room if consented & enabled (row-first)
                for row in activated_rows:
                    if row["recording_enabled"] and row["consent_status"] == "granted":
                        await _start_room_egress_row_first(
                            conn=conn,
                            lk_gateway=request.app.state.livekit,
                            bucket=request.app.state.settings.s3_recording_bucket,
                            session_row=row,
                            room_name=room_name,
                        )
                        break

            elif (
                event_type == "participant_left"
                and room_name
                and participant
                and not participant.identity.startswith("sup_")
            ):
                s = await conn.fetchrow(
                    "SELECT id, tenant_id, started_at FROM sessions WHERE room_name = $1 LIMIT 1",
                    room_name,
                )
                if s and s["started_at"] is not None:
                    joined_at = participant.joined_at or 0
                    active_start = int(s["started_at"].timestamp())
                    effective_start = max(joined_at, active_start)
                    now_s = int(datetime.now(timezone.utc).timestamp())
                    duration_s = max(0, now_s - effective_start)
                    if duration_s > 0:
                        await conn.execute(
                            """
                            INSERT INTO usage_events
                              (tenant_id, session_id, idempotency_key, metric, quantity)
                            VALUES ($1, $2, $3, 'participant_seconds', $4)
                            ON CONFLICT (idempotency_key) DO NOTHING
                            """,
                            s["tenant_id"],
                            s["id"],
                            f"lk:{event.id}",
                            duration_s,
                        )

            elif event_type == "room_finished" and room_name:
                async with conn.transaction():
                    ended_rows = await conn.fetch(
                        """
                        UPDATE sessions
                        SET state = 'ended',
                            reserved_until = NULL,
                            ended_at = COALESCE(ended_at, NOW())
                        WHERE room_name = $1
                          AND state NOT IN ('ended', 'abandoned')
                        RETURNING tenant_id, agent_id
                        """,
                        room_name,
                    )
                    for row in ended_rows:
                        if row["agent_id"]:
                            await conn.execute(
                                """
                                UPDATE agents
                                SET active_sessions = GREATEST(active_sessions - 1, 0),
                                    status = CASE
                                        WHEN GREATEST(active_sessions - 1, 0) = 0 AND status != 'offline'
                                            THEN 'idle'
                                        ELSE status
                                    END,
                                    last_completed_at = NOW()
                                WHERE tenant_id = $1 AND id = $2
                                """,
                                row["tenant_id"],
                                row["agent_id"],
                            )

            elif event_type == "egress_ended" and getattr(event, "egress_info", None):
                info = event.egress_info
                dur_s = (
                    max(0, int((info.ended_at - info.started_at) / 1_000_000_000))
                    if getattr(info, "ended_at", 0) and getattr(info, "started_at", 0)
                    else 0
                )
                new_status = "ready" if not (info.error or "") else "failed"

                # Match by egress_id first; fall back to storage_uri for crash-window reconciliation
                rec = await conn.fetchrow(
                    """
                    UPDATE recordings
                    SET status = $2,
                        duration_seconds = $3
                    WHERE egress_id = $1
                    RETURNING tenant_id, session_id
                    """,
                    info.egress_id,
                    new_status,
                    dur_s,
                )
                if not rec and getattr(info, "file_results", None):
                    filepath = info.file_results[0].filename
                    storage_uri = f"s3://{request.app.state.settings.s3_recording_bucket}/{filepath}"
                    rec = await conn.fetchrow(
                        """
                        UPDATE recordings
                        SET egress_id = $1,
                            status = $2,
                            duration_seconds = $3
                        WHERE storage_uri = $4 AND status = 'starting'
                        RETURNING tenant_id, session_id
                        """,
                        info.egress_id,
                        new_status,
                        dur_s,
                        storage_uri,
                    )

                if rec and dur_s > 0 and new_status == "ready":
                    await conn.execute(
                        """
                        INSERT INTO usage_events
                          (tenant_id, session_id, idempotency_key, metric, quantity)
                        VALUES ($1, $2, $3, 'recording_seconds', $4)
                        ON CONFLICT (idempotency_key) DO NOTHING
                        """,
                        rec["tenant_id"],
                        rec["session_id"],
                        f"lk:egress:{info.egress_id}",
                        dur_s,
                    )

        return {"ok": True}

    # ---------- 11. Session Inspection & Admin Routing Tick ----------

    @app.get("/v1/sessions/{session_id}")
    async def get_session(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        async with request.app.state.pool.acquire() as conn:
            s = await conn.fetchrow(
                """
                SELECT s.id, s.tenant_id, s.queue_id, s.agent_id, s.peer_session_id,
                       s.state, s.room_name, s.caller_consent_status,
                       s.agent_consent_status, s.consent_status,
                       s.recording_enabled, s.video_opt_in, s.video_escalated,
                       s.join_gate_status, s.join_gate_checked_at, s.peer_blurred,
                       s.joined_participants, s.context, s.topics,
                       q.matching_mode, q.initial_mode, q.join_gate_mode
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                WHERE s.tenant_id = $1 AND s.id = $2
                """,
                actor.tenant_id,
                session_id,
            )
        if not s:
            raise HTTPException(404, "Session not found")
        if actor.role == "caller" and actor.session_id != session_id:
            raise HTTPException(403, "Forbidden")
        if actor.role == "agent" and s["agent_id"] != actor.agent_id:
            raise HTTPException(403, "Forbidden")
        return {
            "id": str(s["id"]),
            "state": s["state"],
            "room_name": s["room_name"],
            "matching_mode": s["matching_mode"],
            "initial_mode": s["initial_mode"],
            "join_gate_mode": s["join_gate_mode"],
            "join_gate_status": s["join_gate_status"],
            "join_gate_checked_at": (
                s["join_gate_checked_at"].isoformat() if s["join_gate_checked_at"] else None
            ),
            "peer_blurred": s["peer_blurred"],
            "caller_consent_status": s["caller_consent_status"],
            "agent_consent_status": s["agent_consent_status"],
            "consent_status": s["consent_status"],
            "recording_enabled": s["recording_enabled"],
            "video_opt_in": s["video_opt_in"],
            "video_escalated": s["video_escalated"],
            "joined_participants": list(s["joined_participants"]),
            "context": json.loads(s["context"]) if isinstance(s["context"], str) else s["context"],
            "topics": list(s["topics"]),
        }

    # ---------- 12. Ranked 1:1 Debate Arena & Ladder ----------

    def _serialize_debate_profile(row: Any) -> dict[str, Any]:
        return {
            "user_id": str(row["user_id"]),
            "points": int(row["points"]),
            "level": int(row["level"]),
            "level_name": level_name(int(row["level"])),
            "next_level_points": next_level_points(int(row["points"])),
            "wins": int(row["wins"]),
            "losses": int(row["losses"]),
            "draws": int(row["draws"]),
            "win_streak": int(row["win_streak"]),
            "best_streak": int(row["best_streak"]),
            "challenge_up_active": bool(row["challenge_up_active"]),
            "last_opponent_points": row["last_opponent_points"],
        }

    @app.get("/v1/debate/profile")
    async def get_debate_profile(
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if not actor.user_id:
            raise HTTPException(403, "User identity required for debate profile")
        async with request.app.state.pool.acquire() as conn:
            prof = await ensure_debate_profile(conn, actor.user_id)
        return _serialize_debate_profile(prof)

    @app.get("/v1/debate/leaderboard")
    async def get_debate_leaderboard(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
    ):
        async with request.app.state.pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT dp.user_id, pu.display_name, dp.points, dp.level,
                       dp.wins, dp.losses, dp.draws, dp.win_streak, dp.best_streak
                FROM debate_profiles dp
                JOIN public_users pu ON pu.id = dp.user_id
                WHERE pu.banned_at IS NULL
                ORDER BY dp.points DESC, dp.wins DESC, dp.updated_at ASC
                LIMIT $1
                """,
                limit,
            )
        return {
            "leaderboard": [
                {
                    "rank": idx + 1,
                    "user_id": str(r["user_id"]),
                    "display_name": r["display_name"],
                    "points": int(r["points"]),
                    "level": int(r["level"]),
                    "level_name": level_name(int(r["level"])),
                    "wins": int(r["wins"]),
                    "losses": int(r["losses"]),
                    "draws": int(r["draws"]),
                    "win_streak": int(r["win_streak"]),
                    "best_streak": int(r["best_streak"]),
                }
                for idx, r in enumerate(rows)
            ]
        }

    class DebateEnqueueRequest(BaseModel):
        topics: list[str] = Field(default_factory=lambda: ["technology"], max_length=5)
        motion: str | None = Field(default=None, max_length=240)
        challenge_higher: bool = False

    @app.post("/v1/debate/enqueue")
    async def debate_enqueue(
        body: DebateEnqueueRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Enqueue an authenticated 18+ public user into the ranked public-debate ladder."""
        if actor.role != "public_user" or not actor.user_id:
            raise HTTPException(403, "Requires public_user token from /v1/public/register")

        clean_topics = [t.strip().lower()[:32] for t in body.topics if t.strip()]
        if not clean_topics:
            clean_topics = ["general"]

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            user = await conn.fetchrow(
                """
                SELECT id, age_verified_18, banned_at, cooldown_until,
                       reputation_score, created_at
                FROM public_users
                WHERE id = $1
                """,
                actor.user_id,
            )
            if not user or not user["age_verified_18"]:
                raise HTTPException(403, "Unverified public user")
            if user["banned_at"] is not None:
                raise HTTPException(403, "Account is banned")
            if user["cooldown_until"] and user["cooldown_until"] > datetime.now(timezone.utc):
                raise HTTPException(429, "Account is in moderation cooldown")

            if not await check_roulette_rate(
                conn,
                tenant_id=actor.tenant_id,
                requester_id=actor.user_id,
                max_sessions=request.app.state.settings.roulette_rate_max_sessions,
                window_seconds=request.app.state.settings.roulette_rate_window_seconds,
            ):
                raise HTTPException(
                    429,
                    "Roulette rate limit: too many queue tickets; slow down",
                )

            q = await conn.fetchrow(
                """
                SELECT q.id, q.tenant_id, q.initial_mode, q.join_gate_mode, rp.recording_mode
                FROM queues q
                JOIN tenants t ON t.id = q.tenant_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE q.tenant_id = $1
                  AND t.tenant_type = 'public_pool'
                  AND q.name = 'public-debate'
                  AND q.is_debate_queue = TRUE
                """,
                actor.tenant_id,
            )
            if not q:
                raise HTTPException(404, "Public debate queue not found")

            prof = await ensure_debate_profile(conn, actor.user_id)
            challenge_up = bool(body.challenge_higher or prof["challenge_up_active"])
            ctx: dict[str, Any] = {"mode": "debate"}
            if body.motion and body.motion.strip():
                ctx["motion"] = body.motion.strip()[:240]

            consent_status = (
                "not_required" if q["recording_mode"] == "disabled" else "pending"
            )
            join_gate_status, peer_blurred = _initial_join_gate(q["join_gate_mode"])
            cfg = request.app.state.settings
            cadence_s = compute_moderation_cadence_seconds(
                reputation_score=user["reputation_score"],
                account_age_seconds=(
                    datetime.now(timezone.utc) - user["created_at"]
                ).total_seconds(),
                burst_active=False,
                trusted_reputation_threshold=cfg.moderation_trusted_reputation_threshold,
                trust_account_age_seconds=cfg.moderation_trust_account_age_seconds,
                trusted_cadence_seconds=cfg.moderation_trusted_cadence_seconds,
                lowtrust_cadence_seconds=cfg.moderation_lowtrust_cadence_seconds,
                burst_cadence_seconds=cfg.moderation_burst_cadence_seconds,
            )

            session = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, topics, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred, challenge_up,
                    moderation_cadence_seconds
                )
                VALUES ($1, $2, $3, $4, $5::jsonb, $6, 'not_required', $6, $7, $8, $9, $10)
                RETURNING id, state, join_gate_status, peer_blurred, challenge_up
                """,
                q["tenant_id"],
                q["id"],
                actor.user_id,
                clean_topics,
                json.dumps(ctx),
                consent_status,
                join_gate_status,
                peer_blurred,
                challenge_up,
                cadence_s,
            )

        session_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=q["tenant_id"],
                session_id=session["id"],
                user_id=actor.user_id,
                identity=f"caller_{session['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "session_id": str(session["id"]),
            "session_token": session_jwt,
            "state": session["state"],
            "initial_mode": q["initial_mode"],
            "join_gate_mode": q["join_gate_mode"],
            "join_gate_status": session["join_gate_status"],
            "peer_blurred": session["peer_blurred"],
            "challenge_up": session["challenge_up"],
            "topics": clean_topics,
            "profile": _serialize_debate_profile(prof),
        }

    @app.get("/v1/debate/matches/by-session/{session_id}")
    async def get_debate_match_by_session(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(403, "Token not scoped to this session")

        async with request.app.state.pool.acquire() as conn:
            m = await conn.fetchrow(
                """
                SELECT dm.*,
                       pu_pro.display_name AS pro_name,
                       pu_con.display_name AS con_name
                FROM debate_matches dm
                JOIN public_users pu_pro ON pu_pro.id = dm.pro_user_id
                JOIN public_users pu_con ON pu_con.id = dm.con_user_id
                WHERE dm.tenant_id = $1
                  AND (dm.pro_session_id = $2 OR dm.con_session_id = $2)
                ORDER BY dm.created_at DESC
                LIMIT 1
                """,
                actor.tenant_id,
                session_id,
            )
            if not m:
                raise HTTPException(404, "No debate match found for session")

            args = await conn.fetch(
                """
                SELECT id, side, round_number, body, created_at
                FROM debate_arguments
                WHERE match_id = $1
                ORDER BY round_number ASC, created_at ASC
                """,
                m["id"],
            )

        your_side = "pro" if m["pro_session_id"] == session_id else "con"
        is_pro = your_side == "pro"
        feedback = (
            json.loads(m["judge_feedback"])
            if isinstance(m["judge_feedback"], str)
            else m["judge_feedback"]
        )
        return {
            "match_id": str(m["id"]),
            "room_name": m["room_name"],
            "status": m["status"],
            "topic": m["topic"],
            "motion": m["motion"],
            "max_rounds": m["max_rounds"],
            "your_side": your_side,
            "pro_session_id": str(m["pro_session_id"]),
            "con_session_id": str(m["con_session_id"]),
            "your_starting_points": m["pro_starting_points"] if is_pro else m["con_starting_points"],
            "your_starting_level": m["pro_starting_level"] if is_pro else m["con_starting_level"],
            "opponent_display_name": m["con_name"] if is_pro else m["pro_name"],
            "opponent_starting_points": m["con_starting_points"] if is_pro else m["pro_starting_points"],
            "opponent_starting_level": m["con_starting_level"] if is_pro else m["pro_starting_level"],
            "opponent_starting_level_name": level_name(
                m["con_starting_level"] if is_pro else m["pro_starting_level"]
            ),
            "winner_side": m["winner_side"],
            "you_won": m["winner_side"] == your_side,
            "resolution_type": m["resolution_type"],
            "pro_score": m["pro_score"],
            "con_score": m["con_score"],
            "pro_points_delta": m["pro_points_delta"],
            "con_points_delta": m["con_points_delta"],
            "your_points_delta": m["pro_points_delta"] if is_pro else m["con_points_delta"],
            "judge_provider": m["judge_provider"],
            "judge_feedback": feedback,
            "challenge_next_level_unlocked": (
                m["status"] == "completed" and m["winner_side"] == your_side
            ),
            "arguments": [
                {
                    "id": str(a["id"]),
                    "side": a["side"],
                    "round_number": a["round_number"],
                    "body": a["body"],
                    "created_at": a["created_at"].isoformat(),
                }
                for a in args
            ],
        }

    class DebateArgumentRequest(BaseModel):
        round_number: int = Field(..., ge=1, le=5)
        body: str = Field(..., min_length=1, max_length=2000)

    @app.post("/v1/debate/matches/{match_id}/arguments")
    async def submit_debate_argument(
        match_id: UUID,
        body: DebateArgumentRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "caller" or not actor.session_id or not actor.user_id:
            raise HTTPException(403, "Requires caller session token")

        clean_body = body.body.strip()
        if not clean_body:
            raise HTTPException(400, "Argument body cannot be blank")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT id, tenant_id, status, max_rounds, pro_session_id, con_session_id
                FROM debate_matches
                WHERE tenant_id = $1 AND id = $2
                FOR UPDATE
                """,
                actor.tenant_id,
                match_id,
            )
            if not m:
                raise HTTPException(404, "Debate match not found")
            if m["status"] != "active":
                raise HTTPException(409, f"Debate match is '{m['status']}', not accepting arguments")
            if body.round_number > m["max_rounds"]:
                raise HTTPException(400, f"round_number exceeds max_rounds ({m['max_rounds']})")

            if actor.session_id == m["pro_session_id"]:
                side = "pro"
            elif actor.session_id == m["con_session_id"]:
                side = "con"
            else:
                raise HTTPException(403, "Session is not a participant in this debate match")

            arg_id = await conn.fetchval(
                """
                INSERT INTO debate_arguments (match_id, session_id, user_id, side, round_number, body)
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (match_id, side, round_number)
                DO UPDATE SET body = EXCLUDED.body, created_at = NOW()
                RETURNING id
                """,
                match_id,
                actor.session_id,
                actor.user_id,
                side,
                body.round_number,
                clean_body,
            )

        return {
            "argument_id": str(arg_id),
            "match_id": str(match_id),
            "side": side,
            "round_number": body.round_number,
            "body": clean_body,
        }

    @app.post("/v1/debate/matches/{match_id}/concede")
    async def concede_debate_match(
        match_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Forfeit the debate cleanly; awards victory, points, and next-level challenge to opponent."""
        if actor.role != "caller" or not actor.session_id:
            raise HTTPException(403, "Requires caller session token")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT *
                FROM debate_matches
                WHERE tenant_id = $1 AND id = $2
                FOR UPDATE
                """,
                actor.tenant_id,
                match_id,
            )
            if not m:
                raise HTTPException(404, "Debate match not found")
            if m["status"] != "active":
                raise HTTPException(409, f"Debate match already '{m['status']}'")

            if actor.session_id == m["pro_session_id"]:
                winner_side = "con"
                conceded_by = "pro"
            elif actor.session_id == m["con_session_id"]:
                winner_side = "pro"
                conceded_by = "con"
            else:
                raise HTTPException(403, "Session is not a participant in this debate match")

            settlement = await settle_debate_match_tx(
                conn,
                match_row=m,
                winner_side=winner_side,
                resolution_type="concession",
                pro_score=100 if winner_side == "pro" else 0,
                con_score=100 if winner_side == "con" else 0,
                judge_provider="concession",
                judge_feedback={
                    "conceded_by": conceded_by,
                    "reasoning": f"{conceded_by.upper()} conceded the debate; {winner_side.upper()} wins.",
                    "feedback_pro": "Strong persuasion — ready to challenge the next level!"
                    if winner_side == "pro"
                    else "Sportsmanlike concession — review the opponent's winning argument and queue again.",
                    "feedback_con": "Strong persuasion — ready to challenge the next level!"
                    if winner_side == "con"
                    else "Sportsmanlike concession — review the opponent's winning argument and queue again.",
                },
            )
        return settlement

    @app.post("/v1/debate/matches/{match_id}/judge")
    async def judge_debate_match(
        match_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Adjudicate a debate via the pluggable DebateJudgeGateway, award points, and unlock ladder climb."""
        if actor.role != "caller" or not actor.session_id:
            raise HTTPException(403, "Requires caller session token")

        # Load match + arguments outside write lock before invoking external/LLM judge
        async with request.app.state.pool.acquire() as conn:
            pre = await conn.fetchrow(
                """
                SELECT id, tenant_id, motion, status, pro_session_id, con_session_id
                FROM debate_matches
                WHERE tenant_id = $1 AND id = $2
                """,
                actor.tenant_id,
                match_id,
            )
            if not pre:
                raise HTTPException(404, "Debate match not found")
            if actor.session_id not in (pre["pro_session_id"], pre["con_session_id"]):
                raise HTTPException(403, "Session is not a participant in this debate match")
            if pre["status"] != "active":
                raise HTTPException(409, f"Debate match already '{pre['status']}'")

            arg_rows = await conn.fetch(
                """
                SELECT side, round_number, body
                FROM debate_arguments
                WHERE match_id = $1
                ORDER BY round_number ASC, created_at ASC
                """,
                match_id,
            )

        if not arg_rows:
            raise HTTPException(400, "Submit at least one argument before requesting a verdict")

        pro_args = [dict(r) for r in arg_rows if r["side"] == "pro"]
        con_args = [dict(r) for r in arg_rows if r["side"] == "con"]
        verdict = await request.app.state.debate_judge.judge(
            motion=pre["motion"],
            pro_arguments=pro_args,
            con_arguments=con_args,
        )

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT *
                FROM debate_matches
                WHERE tenant_id = $1 AND id = $2
                FOR UPDATE
                """,
                actor.tenant_id,
                match_id,
            )
            if not m or m["status"] != "active":
                raise HTTPException(409, "Debate match was already settled")

            settlement = await settle_debate_match_tx(
                conn,
                match_row=m,
                winner_side=verdict.winner_side,
                resolution_type="draw" if verdict.winner_side == "draw" else "ai_judge",
                pro_score=verdict.pro_score,
                con_score=verdict.con_score,
                judge_provider=verdict.provider,
                judge_feedback={
                    "rubric": verdict.rubric,
                    "feedback_pro": verdict.feedback_pro,
                    "feedback_con": verdict.feedback_con,
                    "reasoning": verdict.reasoning,
                    "raw_summary": verdict.raw_summary,
                },
            )
        return settlement

    class ChallengeNextRequest(BaseModel):
        topics: list[str] | None = Field(default=None, max_length=5)
        motion: str | None = Field(default=None, max_length=240)

    @app.post("/v1/debate/matches/{match_id}/challenge-next")
    async def challenge_next_debate_level(
        match_id: UUID,
        body: ChallengeNextRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Winner's one-click ladder climb: closes current match session and re-queues with challenge_up=TRUE."""
        if actor.role != "caller" or not actor.session_id or not actor.user_id:
            raise HTTPException(403, "Requires caller session token")

        room_to_close: str | None = None
        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT dm.*, s.queue_id, s.topics AS session_topics, q.join_gate_mode, q.initial_mode
                FROM debate_matches dm
                JOIN sessions s ON s.tenant_id = dm.tenant_id AND s.id = $3
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                WHERE dm.tenant_id = $1 AND dm.id = $2
                FOR UPDATE OF dm
                """,
                actor.tenant_id,
                match_id,
                actor.session_id,
            )
            if not m:
                raise HTTPException(404, "Debate match not found")
            if actor.session_id not in (m["pro_session_id"], m["con_session_id"]):
                raise HTTPException(403, "Session is not a participant in this debate match")
            if m["status"] != "completed":
                raise HTTPException(409, "Complete the debate before challenging the next level")
            if m["winner_user_id"] != actor.user_id:
                raise HTTPException(403, "Only the debate winner unlocks Challenge Next Level")

            user = await conn.fetchrow(
                """
                SELECT id, banned_at, cooldown_until, reputation_score, created_at
                FROM public_users
                WHERE id = $1
                """,
                actor.user_id,
            )
            if not user or user["banned_at"] is not None:
                raise HTTPException(403, "Account is banned")
            if user["cooldown_until"] and user["cooldown_until"] > datetime.now(timezone.utc):
                raise HTTPException(429, "Account is in moderation cooldown")

            if not await check_roulette_rate(
                conn,
                tenant_id=actor.tenant_id,
                requester_id=actor.user_id,
                max_sessions=request.app.state.settings.roulette_rate_max_sessions,
                window_seconds=request.app.state.settings.roulette_rate_window_seconds,
            ):
                raise HTTPException(429, "Debate queue rate limit exceeded; try again shortly")

            room_to_close = m["room_name"]
            await conn.execute(
                """
                UPDATE sessions
                SET state = 'ended', ended_at = COALESCE(ended_at, NOW()), reserved_until = NULL
                WHERE tenant_id = $1 AND id IN ($2, $3) AND state NOT IN ('ended', 'abandoned')
                """,
                actor.tenant_id,
                m["pro_session_id"],
                m["con_session_id"],
            )

            next_topics = (
                [t.strip().lower()[:32] for t in body.topics if t.strip()]
                if body.topics is not None
                else list(m["session_topics"] or ["general"])
            ) or ["general"]
            ctx: dict[str, Any] = {"mode": "debate", "previous_match_id": str(match_id)}
            if body.motion and body.motion.strip():
                ctx["motion"] = body.motion.strip()[:240]

            join_gate_status, peer_blurred = _initial_join_gate(m["join_gate_mode"])
            cfg = request.app.state.settings
            cadence_s = compute_moderation_cadence_seconds(
                reputation_score=user["reputation_score"],
                account_age_seconds=(
                    datetime.now(timezone.utc) - user["created_at"]
                ).total_seconds(),
                burst_active=False,
                trusted_reputation_threshold=cfg.moderation_trusted_reputation_threshold,
                trust_account_age_seconds=cfg.moderation_trust_account_age_seconds,
                trusted_cadence_seconds=cfg.moderation_trusted_cadence_seconds,
                lowtrust_cadence_seconds=cfg.moderation_lowtrust_cadence_seconds,
                burst_cadence_seconds=cfg.moderation_burst_cadence_seconds,
            )

            new_s = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, topics, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred, challenge_up,
                    moderation_cadence_seconds
                )
                VALUES ($1, $2, $3, $4, $5::jsonb, 'not_required', 'not_required', 'not_required', $6, $7, TRUE, $8)
                RETURNING id, state, join_gate_status, peer_blurred, challenge_up
                """,
                actor.tenant_id,
                m["queue_id"],
                actor.user_id,
                next_topics,
                json.dumps(ctx),
                join_gate_status,
                peer_blurred,
                cadence_s,
            )
            prof = await ensure_debate_profile(conn, actor.user_id)

        if room_to_close:
            try:
                await request.app.state.livekit.delete_room(room_name=room_to_close)
            except Exception:
                pass

        new_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=actor.tenant_id,
                session_id=new_s["id"],
                user_id=actor.user_id,
                identity=f"caller_{new_s['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "new_session_id": str(new_s["id"]),
            "session_token": new_jwt,
            "state": new_s["state"],
            "join_gate_mode": m["join_gate_mode"],
            "join_gate_status": new_s["join_gate_status"],
            "peer_blurred": new_s["peer_blurred"],
            "challenge_up": True,
            "topics": next_topics,
            "profile": _serialize_debate_profile(prof),
        }

    # ---------- 13. Human-Curated Matchmaking & Visible Digital Chaperone ----------

    class CreateChaperoneRequest(BaseModel):
        tenant_id: UUID
        user_id: UUID
        display_name: str = Field(..., min_length=2, max_length=80)
        bio: str = Field(default="", max_length=300)

    @app.post("/v1/admin/chaperones", dependencies=[Depends(require_admin)])
    async def create_chaperone(body: CreateChaperoneRequest, request: Request):
        async with request.app.state.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO chaperones (tenant_id, user_id, display_name, bio, active)
                VALUES ($1, $2, $3, $4, TRUE)
                ON CONFLICT (tenant_id, user_id)
                DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    bio = EXCLUDED.bio,
                    active = TRUE
                RETURNING id, tenant_id, user_id, display_name, bio, active
                """,
                body.tenant_id,
                body.user_id,
                body.display_name.strip(),
                body.bio.strip(),
            )
        return {
            "chaperone_id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "user_id": str(row["user_id"]),
            "display_name": row["display_name"],
            "bio": row["bio"],
            "active": row["active"],
        }

    @app.post(
        "/v1/tenants/{tenant_id}/chaperones/{chaperone_id}/token",
        dependencies=[Depends(require_admin)],
    )
    async def issue_chaperone_token(
        tenant_id: UUID,
        chaperone_id: UUID,
        request: Request,
    ):
        async with request.app.state.pool.acquire() as conn:
            chap = await conn.fetchrow(
                """
                SELECT id, user_id, display_name, bio
                FROM chaperones
                WHERE tenant_id = $1 AND id = $2 AND active = TRUE
                """,
                tenant_id,
                chaperone_id,
            )
            if not chap:
                raise HTTPException(404, "Active chaperone not found for tenant")

        tok = issue_actor_jwt(
            ActorClaims(
                tenant_id=tenant_id,
                chaperone_id=chap["id"],
                user_id=chap["user_id"],
                identity=f"chaperone_{chap['id']}",
                role="chaperone",
            ),
            request.app.state.settings.app_jwt_secret,
            ttl_minutes=240,
        )
        return {
            "chaperone_token": tok,
            "chaperone_id": str(chap["id"]),
            "user_id": str(chap["user_id"]),
            "display_name": chap["display_name"],
            "identity": f"chaperone_{chap['id']}",
        }

    class ChaperonedEnqueueRequest(BaseModel):
        topics: list[str] = Field(default_factory=list, max_length=5)
        intent: str = Field(default="honest conversation", max_length=120)
        bio: str = Field(default="", max_length=300)

    @app.post("/v1/chaperoned/enqueue")
    async def chaperoned_enqueue(
        body: ChaperonedEnqueueRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Enter the human-curated chaperoned lobby (never auto-matched by random roulette)."""
        if actor.role != "public_user" or not actor.user_id:
            raise HTTPException(403, "Requires public_user token from /v1/public/register")

        clean_topics = [t.strip().lower()[:32] for t in body.topics if t.strip()]
        ctx = {
            "mode": "curated_chaperoned",
            "intent": body.intent.strip()[:120],
            "bio": body.bio.strip()[:300],
        }

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            user = await conn.fetchrow(
                """
                SELECT id, age_verified_18, banned_at, cooldown_until,
                       reputation_score, created_at
                FROM public_users
                WHERE id = $1
                """,
                actor.user_id,
            )
            if not user or not user["age_verified_18"]:
                raise HTTPException(403, "Unverified public user")
            if user["banned_at"] is not None:
                raise HTTPException(403, "Account is banned")
            if user["cooldown_until"] and user["cooldown_until"] > datetime.now(timezone.utc):
                raise HTTPException(429, "Account is in moderation cooldown")

            if not await check_roulette_rate(
                conn,
                tenant_id=actor.tenant_id,
                requester_id=actor.user_id,
                max_sessions=request.app.state.settings.roulette_rate_max_sessions,
                window_seconds=request.app.state.settings.roulette_rate_window_seconds,
            ):
                raise HTTPException(429, "Rate limit exceeded; slow down")

            q = await conn.fetchrow(
                """
                SELECT q.id, q.tenant_id, q.initial_mode, q.join_gate_mode, rp.recording_mode
                FROM queues q
                JOIN tenants t ON t.id = q.tenant_id
                JOIN retention_policies rp
                  ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
                WHERE q.tenant_id = $1
                  AND q.name = 'public-chaperoned'
                  AND q.matching_mode = 'curated_chaperoned'
                """,
                actor.tenant_id,
            )
            if not q:
                raise HTTPException(404, "Curated chaperoned queue not found")

            consent_status = (
                "not_required" if q["recording_mode"] == "disabled" else "pending"
            )
            join_gate_status, peer_blurred = _initial_join_gate(q["join_gate_mode"])
            cfg = request.app.state.settings
            cadence_s = compute_moderation_cadence_seconds(
                reputation_score=user["reputation_score"],
                account_age_seconds=(
                    datetime.now(timezone.utc) - user["created_at"]
                ).total_seconds(),
                burst_active=False,
                trusted_reputation_threshold=cfg.moderation_trusted_reputation_threshold,
                trust_account_age_seconds=cfg.moderation_trust_account_age_seconds,
                trusted_cadence_seconds=cfg.moderation_trusted_cadence_seconds,
                lowtrust_cadence_seconds=cfg.moderation_lowtrust_cadence_seconds,
                burst_cadence_seconds=cfg.moderation_burst_cadence_seconds,
            )

            session = await conn.fetchrow(
                """
                INSERT INTO sessions (
                    tenant_id, queue_id, requester_id, topics, context,
                    caller_consent_status, agent_consent_status, consent_status,
                    join_gate_status, peer_blurred, moderation_cadence_seconds
                )
                VALUES ($1, $2, $3, $4, $5::jsonb, $6, 'not_required', $6, $7, $8, $9)
                RETURNING id, state, join_gate_status, peer_blurred
                """,
                q["tenant_id"],
                q["id"],
                actor.user_id,
                clean_topics,
                json.dumps(ctx),
                consent_status,
                join_gate_status,
                peer_blurred,
                cadence_s,
            )

        session_jwt = issue_actor_jwt(
            ActorClaims(
                tenant_id=q["tenant_id"],
                session_id=session["id"],
                user_id=actor.user_id,
                identity=f"caller_{session['id']}",
                role="caller",
            ),
            request.app.state.settings.app_jwt_secret,
        )
        return {
            "session_id": str(session["id"]),
            "session_token": session_jwt,
            "state": session["state"],
            "matching_mode": "curated_chaperoned",
            "initial_mode": q["initial_mode"],
            "join_gate_mode": q["join_gate_mode"],
            "join_gate_status": session["join_gate_status"],
            "peer_blurred": session["peer_blurred"],
            "topics": clean_topics,
            "intent": ctx["intent"],
        }

    @app.get("/v1/chaperone/lobby")
    async def list_chaperone_lobby(
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Matchmaker view of waiting candidates in curated_chaperoned queues."""
        if actor.role != "chaperone" or not actor.chaperone_id:
            raise HTTPException(403, "Requires chaperone token")

        async with request.app.state.pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT s.id AS session_id, s.requester_id AS user_id,
                       pu.display_name, pu.reputation_score, pu.strike_count,
                       s.topics, s.context, s.join_gate_status, s.created_at
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                JOIN public_users pu ON pu.id = s.requester_id
                WHERE s.tenant_id = $1
                  AND q.matching_mode = 'curated_chaperoned'
                  AND s.state = 'queued'
                  AND pu.banned_at IS NULL
                ORDER BY (s.join_gate_status = 'passed')::INT DESC, s.created_at ASC
                """,
                actor.tenant_id,
            )

        candidates = []
        for r in rows:
            ctx = json.loads(r["context"]) if isinstance(r["context"], str) else (r["context"] or {})
            candidates.append(
                {
                    "session_id": str(r["session_id"]),
                    "user_id": str(r["user_id"]),
                    "display_name": r["display_name"],
                    "reputation_score": r["reputation_score"],
                    "strike_count": r["strike_count"],
                    "topics": list(r["topics"] or []),
                    "intent": ctx.get("intent", ""),
                    "bio": ctx.get("bio", ""),
                    "join_gate_status": r["join_gate_status"],
                    "ready_to_pair": r["join_gate_status"] == "passed",
                    "queued_at": r["created_at"].isoformat(),
                }
            )
        return {"candidates": candidates}

    class ChaperonePairRequest(BaseModel):
        session_a_id: UUID
        session_b_id: UUID
        intro_note: str = Field(
            default="Welcome! Your matchmaker is visibly chaperoning this meeting to keep the conversation clean and honest.",
            max_length=400,
        )

    @app.post("/v1/chaperone/pair")
    async def chaperone_create_pair(
        body: ChaperonePairRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Human matchmaker pairs two waiting candidates and creates a visibly chaperoned room + 3-way message thread."""
        if actor.role != "chaperone" or not actor.chaperone_id or not actor.user_id:
            raise HTTPException(403, "Requires chaperone token")
        if body.session_a_id == body.session_b_id:
            raise HTTPException(400, "Cannot pair a session with itself")

        # Deterministic lock ordering
        first_sid, second_sid = (
            (body.session_a_id, body.session_b_id)
            if str(body.session_a_id) < str(body.session_b_id)
            else (body.session_b_id, body.session_a_id)
        )

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            chap = await conn.fetchrow(
                "SELECT id, user_id, display_name FROM chaperones WHERE tenant_id = $1 AND id = $2 AND active = TRUE",
                actor.tenant_id,
                actor.chaperone_id,
            )
            if not chap:
                raise HTTPException(403, "Chaperone account inactive")

            sessions_rows = await conn.fetch(
                """
                SELECT s.id, s.tenant_id, s.queue_id, s.requester_id, s.state,
                       s.join_gate_status, q.matching_mode, q.join_gate_mode,
                       pu.display_name
                FROM sessions s
                JOIN queues q ON q.tenant_id = s.tenant_id AND q.id = s.queue_id
                JOIN public_users pu ON pu.id = s.requester_id
                WHERE s.tenant_id = $1 AND s.id IN ($2, $3)
                ORDER BY s.id ASC
                FOR UPDATE OF s
                """,
                actor.tenant_id,
                first_sid,
                second_sid,
            )
            if len(sessions_rows) != 2:
                raise HTTPException(404, "One or both candidate sessions not found")

            by_id = {r["id"]: r for r in sessions_rows}
            sa = by_id[body.session_a_id]
            sb = by_id[body.session_b_id]

            for s in (sa, sb):
                if s["matching_mode"] != "curated_chaperoned":
                    raise HTTPException(400, "Both sessions must be in a curated_chaperoned queue")
                if s["state"] != "queued":
                    raise HTTPException(409, f"Session {s['id']} is no longer queued ('{s['state']}')")
                if s["join_gate_mode"] == "pre_match" and s["join_gate_status"] != "passed":
                    raise HTTPException(412, f"Session {s['id']} has not passed the safety join gate")

            if sa["requester_id"] == sb["requester_id"]:
                raise HTTPException(400, "Cannot pair the same user with themselves")

            if await is_blocked_between(
                conn,
                tenant_id=actor.tenant_id,
                user_a=sa["requester_id"],
                user_b=sb["requester_id"],
            ):
                raise HTTPException(409, "Cannot pair users who have an active block between them")

            room_name = f"t_{actor.tenant_id}_chap_{secrets.token_hex(6)}"
            intro_text = body.intro_note.strip()

            # 1. Create persistent 3-way visibly chaperoned conversation
            conv_id = await conn.fetchval(
                """
                INSERT INTO conversations (
                    tenant_id, kind, title, chaperone_user_id, chaperone_display_name
                )
                VALUES ($1, 'chaperoned', $2, $3, $4)
                RETURNING id
                """,
                actor.tenant_id,
                f"{sa['display_name']} & {sb['display_name']} (Chaperoned by {chap['display_name']})",
                chap["user_id"],
                chap["display_name"],
            )
            for uid, dname, mrole in [
                (sa["requester_id"], sa["display_name"], "participant"),
                (sb["requester_id"], sb["display_name"], "participant"),
                (chap["user_id"], chap["display_name"], "chaperone"),
            ]:
                await conn.execute(
                    """
                    INSERT INTO conversation_members (conversation_id, user_id, display_name, member_role)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (conversation_id, user_id) DO NOTHING
                    """,
                    conv_id,
                    uid,
                    dname,
                    mrole,
                )

            # 2. Match both sessions into the chaperoned SFU room
            await conn.execute(
                """
                UPDATE sessions
                SET state = 'matched',
                    room_name = $1,
                    peer_session_id = CASE WHEN id = $2 THEN $3 ELSE $2 END,
                    peer_blurred = FALSE,
                    matched_at = NOW(),
                    reserved_until = NOW() + make_interval(secs => $4)
                WHERE tenant_id = $5 AND id IN ($2, $3)
                """,
                room_name,
                sa["id"],
                sb["id"],
                max(60, request.app.state.settings.reservation_ttl_seconds),
                actor.tenant_id,
            )

            # 3. Create chaperoned_meetings row + backlink conversation.meeting_id
            meeting_id = await conn.fetchval(
                """
                INSERT INTO chaperoned_meetings (
                    tenant_id, chaperone_id, session_a_id, session_b_id,
                    user_a_id, user_b_id, room_name, conversation_id,
                    intro_note, chaperone_visible
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE)
                RETURNING id
                """,
                actor.tenant_id,
                chap["id"],
                sa["id"],
                sb["id"],
                sa["requester_id"],
                sb["requester_id"],
                room_name,
                conv_id,
                intro_text,
            )
            await conn.execute(
                "UPDATE conversations SET meeting_id = $2 WHERE id = $1",
                conv_id,
                meeting_id,
            )

            await conn.execute(
                """
                INSERT INTO chaperone_actions (tenant_id, meeting_id, chaperone_id, action_type, note)
                VALUES ($1, $2, $3, 'pair_created', $4)
                """,
                actor.tenant_id,
                meeting_id,
                chap["id"],
                intro_text,
            )

            await conn.execute(
                """
                INSERT INTO match_history (tenant_id, user_a, user_b, last_matched_at)
                VALUES ($1, LEAST($2::UUID, $3::UUID), GREATEST($2::UUID, $3::UUID), NOW())
                ON CONFLICT (tenant_id, user_a, user_b)
                DO UPDATE SET last_matched_at = EXCLUDED.last_matched_at
                """,
                actor.tenant_id,
                sa["requester_id"],
                sb["requester_id"],
            )

            welcome_msg, recipient_ids, _ = await persist_message_tx(
                conn,
                conversation_id=conv_id,
                sender_user_id=chap["user_id"],
                sender_role="chaperone",
                sender_display_name=chap["display_name"],
                message_type="chaperone_notice",
                body=intro_text,
            )

        await request.app.state.messaging_hub.broadcast_to_users(
            recipient_ids,
            {
                "type": "chaperone.event",
                "event": "meeting_paired",
                "meeting_id": str(meeting_id),
                "room_name": room_name,
                "conversation_id": str(conv_id),
                "chaperone_display_name": chap["display_name"],
                "chaperone_visible": True,
                "intro_note": intro_text,
                "message": welcome_msg,
            },
        )

        return {
            "meeting_id": str(meeting_id),
            "room_name": room_name,
            "conversation_id": str(conv_id),
            "session_a_id": str(sa["id"]),
            "session_b_id": str(sb["id"]),
            "user_a_display_name": sa["display_name"],
            "user_b_display_name": sb["display_name"],
            "chaperone_display_name": chap["display_name"],
            "chaperone_visible": True,
            "intro_note": intro_text,
            "status": "active",
        }

    @app.get("/v1/chaperone/meetings")
    async def list_chaperone_meetings(
        request: Request,
        status: str | None = Query(default=None),
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "chaperone" or not actor.chaperone_id:
            raise HTTPException(403, "Requires chaperone token")

        async with request.app.state.pool.acquire() as conn:
            if status:
                rows = await conn.fetch(
                    """
                    SELECT cm.*, pua.display_name AS user_a_name, pub.display_name AS user_b_name
                    FROM chaperoned_meetings cm
                    JOIN public_users pua ON pua.id = cm.user_a_id
                    JOIN public_users pub ON pub.id = cm.user_b_id
                    WHERE cm.tenant_id = $1 AND cm.chaperone_id = $2 AND cm.status = $3
                    ORDER BY cm.created_at DESC
                    """,
                    actor.tenant_id,
                    actor.chaperone_id,
                    status,
                )
            else:
                rows = await conn.fetch(
                    """
                    SELECT cm.*, pua.display_name AS user_a_name, pub.display_name AS user_b_name
                    FROM chaperoned_meetings cm
                    JOIN public_users pua ON pua.id = cm.user_a_id
                    JOIN public_users pub ON pub.id = cm.user_b_id
                    WHERE cm.tenant_id = $1 AND cm.chaperone_id = $2
                    ORDER BY cm.created_at DESC
                    """,
                    actor.tenant_id,
                    actor.chaperone_id,
                )

        return {
            "meetings": [
                {
                    "meeting_id": str(r["id"]),
                    "room_name": r["room_name"],
                    "conversation_id": str(r["conversation_id"]) if r["conversation_id"] else None,
                    "session_a_id": str(r["session_a_id"]),
                    "session_b_id": str(r["session_b_id"]),
                    "user_a_id": str(r["user_a_id"]),
                    "user_b_id": str(r["user_b_id"]),
                    "user_a_display_name": r["user_a_name"],
                    "user_b_display_name": r["user_b_name"],
                    "chaperone_visible": r["chaperone_visible"],
                    "chaperone_joined": r["chaperone_joined"],
                    "chaperone_speaking": r["chaperone_speaking"],
                    "status": r["status"],
                    "intro_note": r["intro_note"],
                    "end_reason": r["end_reason"],
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ]
        }

    @app.get("/v1/chaperoned/meetings/by-session/{session_id}")
    async def get_chaperoned_meeting_by_session(
        session_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if actor.role != "caller" or actor.session_id != session_id:
            raise HTTPException(403, "Token not scoped to this session")

        async with request.app.state.pool.acquire() as conn:
            m = await conn.fetchrow(
                """
                SELECT cm.*,
                       c.display_name AS chaperone_name,
                       c.bio AS chaperone_bio,
                       pua.display_name AS user_a_name,
                       pub.display_name AS user_b_name
                FROM chaperoned_meetings cm
                JOIN chaperones c ON c.tenant_id = cm.tenant_id AND c.id = cm.chaperone_id
                JOIN public_users pua ON pua.id = cm.user_a_id
                JOIN public_users pub ON pub.id = cm.user_b_id
                WHERE cm.tenant_id = $1
                  AND (cm.session_a_id = $2 OR cm.session_b_id = $2)
                ORDER BY cm.created_at DESC
                LIMIT 1
                """,
                actor.tenant_id,
                session_id,
            )
            if not m:
                raise HTTPException(404, "No chaperoned meeting found for session")

            actions = await conn.fetch(
                """
                SELECT action_type, note, created_at
                FROM chaperone_actions
                WHERE meeting_id = $1
                ORDER BY created_at ASC
                """,
                m["id"],
            )

        is_a = m["session_a_id"] == session_id
        return {
            "meeting_id": str(m["id"]),
            "room_name": m["room_name"],
            "conversation_id": str(m["conversation_id"]) if m["conversation_id"] else None,
            "status": m["status"],
            "intro_note": m["intro_note"],
            "end_reason": m["end_reason"],
            "chaperone_visible": bool(m["chaperone_visible"]),
            "chaperone_display_name": m["chaperone_name"],
            "chaperone_bio": m["chaperone_bio"],
            "chaperone_joined": bool(m["chaperone_joined"]),
            "chaperone_speaking": bool(m["chaperone_speaking"]),
            "peer_display_name": m["user_b_name"] if is_a else m["user_a_name"],
            "peer_user_id": str(m["user_b_id"] if is_a else m["user_a_id"]),
            "actions": [
                {
                    "action_type": a["action_type"],
                    "note": a["note"],
                    "created_at": a["created_at"].isoformat(),
                }
                for a in actions
            ],
        }

    @app.post("/v1/chaperone/meetings/{meeting_id}/token")
    async def mint_chaperone_room_token(
        meeting_id: UUID,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Mint a VISIBLE LiveKit SFU token so the chaperone supervises transparently."""
        if actor.role != "chaperone" or not actor.chaperone_id or not actor.user_id:
            raise HTTPException(403, "Requires chaperone token")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT cm.*, c.display_name AS chaperone_name
                FROM chaperoned_meetings cm
                JOIN chaperones c ON c.tenant_id = cm.tenant_id AND c.id = cm.chaperone_id
                WHERE cm.tenant_id = $1 AND cm.id = $2
                FOR UPDATE OF cm
                """,
                actor.tenant_id,
                meeting_id,
            )
            if not m:
                raise HTTPException(404, "Chaperoned meeting not found")
            if m["chaperone_id"] != actor.chaperone_id:
                raise HTTPException(403, "Chaperone not assigned to this meeting")
            if m["status"] not in ("active", "paused"):
                raise HTTPException(409, f"Meeting is '{m['status']}' and cannot be joined")

            await conn.execute(
                "UPDATE chaperoned_meetings SET chaperone_joined = TRUE WHERE id = $1",
                meeting_id,
            )
            await conn.execute(
                """
                INSERT INTO chaperone_actions (tenant_id, meeting_id, chaperone_id, action_type, note)
                VALUES ($1, $2, $3, 'joined_room', 'Chaperone joined room visibly to supervise')
                """,
                actor.tenant_id,
                meeting_id,
                actor.chaperone_id,
            )

            notice_msg = None
            recipient_ids: list[UUID] = []
            if m["conversation_id"]:
                notice_msg, recipient_ids, _ = await persist_message_tx(
                    conn,
                    conversation_id=m["conversation_id"],
                    sender_user_id=actor.user_id,
                    sender_role="system",
                    sender_display_name=m["chaperone_name"],
                    message_type="system",
                    body=f"{m['chaperone_name']} is now present in the meeting room.",
                )

        # Visible chaperone grant (hidden=False) — transparent supervision!
        can_speak = bool(m["chaperone_speaking"])
        lk_jwt = request.app.state.livekit.mint_token(
            identity=actor.identity,
            room_name=m["room_name"],
            can_publish=can_speak,
            can_subscribe=True,
            can_publish_data=True,
            can_publish_sources=["microphone", "camera"] if can_speak else None,
            hidden=False,
        )

        if recipient_ids:
            await request.app.state.messaging_hub.broadcast_to_users(
                recipient_ids,
                {
                    "type": "chaperone.event",
                    "event": "joined_room",
                    "meeting_id": str(meeting_id),
                    "chaperone_display_name": m["chaperone_name"],
                    "chaperone_visible": True,
                    "message": notice_msg,
                },
            )

        return {
            "livekit_url": request.app.state.settings.livekit_url,
            "room_name": m["room_name"],
            "token": lk_jwt,
            "hidden": False,
            "chaperone_visible": True,
            "chaperone_speaking": can_speak,
        }

    class ChaperoneInterveneRequest(BaseModel):
        action: Literal[
            "warn",
            "toggle_speak",
            "mute_participant",
            "unmute_participant",
            "terminate",
        ]
        note: str = Field(default="", max_length=400)
        enabled: bool = True
        target_session_id: UUID | None = None
        apply_strike: bool = False

    @app.post("/v1/chaperone/meetings/{meeting_id}/intervene")
    async def chaperone_intervene(
        meeting_id: UUID,
        body: ChaperoneInterveneRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Live chaperone moderation controls: warn, speak/intervene, mute/unmute, or terminate meeting."""
        if actor.role != "chaperone" or not actor.chaperone_id or not actor.user_id:
            raise HTTPException(403, "Requires chaperone token")

        perm_update: dict[str, Any] | None = None
        room_to_delete: str | None = None
        broadcast_event: dict[str, Any] | None = None
        recipient_ids: list[UUID] = []

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            m = await conn.fetchrow(
                """
                SELECT cm.*, c.display_name AS chaperone_name
                FROM chaperoned_meetings cm
                JOIN chaperones c ON c.tenant_id = cm.tenant_id AND c.id = cm.chaperone_id
                WHERE cm.tenant_id = $1 AND cm.id = $2
                FOR UPDATE OF cm
                """,
                actor.tenant_id,
                meeting_id,
            )
            if not m:
                raise HTTPException(404, "Chaperoned meeting not found")
            if m["chaperone_id"] != actor.chaperone_id:
                raise HTTPException(403, "Chaperone not assigned to this meeting")
            if m["status"] not in ("active", "paused"):
                raise HTTPException(409, f"Meeting already '{m['status']}'")

            target_user_id: UUID | None = None
            if body.target_session_id is not None:
                if body.target_session_id == m["session_a_id"]:
                    target_user_id = m["user_a_id"]
                elif body.target_session_id == m["session_b_id"]:
                    target_user_id = m["user_b_id"]
                else:
                    raise HTTPException(400, "target_session_id is not in this meeting")

            if body.action == "warn":
                warn_text = body.note.strip() or "Please keep the conversation clean, respectful, and honest."
                action_type = "warning_sent"
                notice_text = f"Chaperone reminder: {warn_text}"
            elif body.action == "toggle_speak":
                action_type = "speak_enabled" if body.enabled else "speak_disabled"
                await conn.execute(
                    "UPDATE chaperoned_meetings SET chaperone_speaking = $2 WHERE id = $1",
                    meeting_id,
                    body.enabled,
                )
                perm_update = {
                    "room_name": m["room_name"],
                    "identity": actor.identity,
                    "can_publish": body.enabled,
                    "can_subscribe": True,
                    "can_publish_data": True,
                    "can_publish_sources": ["microphone", "camera"] if body.enabled else [],
                    "hidden": False,
                }
                notice_text = (
                    f"{m['chaperone_name']} enabled mic/camera to speak with the room."
                    if body.enabled
                    else f"{m['chaperone_name']} returned to silent visible supervision."
                )
            elif body.action in ("mute_participant", "unmute_participant"):
                if not body.target_session_id:
                    raise HTTPException(400, "target_session_id is required to mute/unmute a participant")
                unmuting = body.action == "unmute_participant"
                action_type = "participant_unmuted" if unmuting else "participant_muted"
                perm_update = {
                    "room_name": m["room_name"],
                    "identity": f"caller_{body.target_session_id}",
                    "can_publish": unmuting,
                    "can_subscribe": True,
                    "can_publish_data": True,
                    "can_publish_sources": ["microphone", "camera"] if unmuting else [],
                    "hidden": False,
                }
                reason_suffix = f" ({body.note.strip()})" if body.note.strip() else ""
                notice_text = (
                    f"Chaperone unmuted a participant{reason_suffix}."
                    if unmuting
                    else f"Chaperone muted a participant to keep the conversation clean{reason_suffix}."
                )
            else:
                # terminate
                reason = body.note.strip() or "Meeting ended by chaperone for guideline compliance"
                action_type = "meeting_terminated"
                room_to_delete = m["room_name"]
                await conn.execute(
                    """
                    UPDATE chaperoned_meetings
                    SET status = 'terminated_by_chaperone',
                        end_reason = $2,
                        ended_at = NOW()
                    WHERE id = $1
                    """,
                    meeting_id,
                    reason,
                )
                await conn.execute(
                    """
                    UPDATE sessions
                    SET state = 'ended', ended_at = COALESCE(ended_at, NOW()), reserved_until = NULL
                    WHERE tenant_id = $1 AND id IN ($2, $3) AND state NOT IN ('ended', 'abandoned')
                    """,
                    actor.tenant_id,
                    m["session_a_id"],
                    m["session_b_id"],
                )
                if body.apply_strike and target_user_id is not None:
                    await conn.execute(
                        """
                        UPDATE public_users
                        SET strike_count = strike_count + 1,
                            reputation_score = GREATEST(reputation_score - 25, 0),
                            cooldown_until = NOW() + INTERVAL '30 minutes',
                            banned_at = CASE WHEN strike_count + 1 >= 3 THEN NOW() ELSE banned_at END
                        WHERE id = $1
                        """,
                        target_user_id,
                    )
                notice_text = f"Meeting terminated by chaperone: {reason}"

            await conn.execute(
                """
                INSERT INTO chaperone_actions (
                    tenant_id, meeting_id, chaperone_id, action_type, target_user_id, note
                )
                VALUES ($1, $2, $3, $4, $5, $6)
                """,
                actor.tenant_id,
                meeting_id,
                actor.chaperone_id,
                action_type,
                target_user_id,
                body.note.strip() or notice_text,
            )

            notice_msg = None
            if m["conversation_id"]:
                notice_msg, recipient_ids, _ = await persist_message_tx(
                    conn,
                    conversation_id=m["conversation_id"],
                    sender_user_id=actor.user_id,
                    sender_role="chaperone",
                    sender_display_name=m["chaperone_name"],
                    message_type="chaperone_notice",
                    body=notice_text,
                )

            broadcast_event = {
                "type": "chaperone.event",
                "event": action_type,
                "meeting_id": str(meeting_id),
                "chaperone_display_name": m["chaperone_name"],
                "note": notice_text,
                "message": notice_msg,
            }

        if perm_update is not None:
            await request.app.state.livekit.update_participant_permissions(**perm_update)

        if room_to_delete:
            try:
                await request.app.state.livekit.delete_room(room_name=room_to_delete)
            except Exception:
                pass

        if recipient_ids and broadcast_event is not None:
            await request.app.state.messaging_hub.broadcast_to_users(
                recipient_ids, broadcast_event
            )

        return {
            "meeting_id": str(meeting_id),
            "action": body.action,
            "action_type": action_type,
            "note": notice_text,
            "room_deleted": room_to_delete is not None,
        }

    # ---------- 14. Persistent SMS / WhatsApp-Style Messaging & WebSocket ----------

    class CreateDirectConversationRequest(BaseModel):
        peer_user_id: UUID

    @app.post("/v1/conversations/direct")
    async def create_or_get_direct_conversation(
        body: CreateDirectConversationRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Open or fetch a canonical 1:1 SMS/WhatsApp-style direct thread (respects user_blocks)."""
        if not actor.user_id:
            raise HTTPException(403, "User identity required for messaging")
        if body.peer_user_id == actor.user_id:
            raise HTTPException(400, "Cannot create a direct conversation with yourself")

        pair_key = direct_pair_key(actor.user_id, body.peer_user_id)

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            me = await conn.fetchrow(
                "SELECT id, display_name, banned_at FROM public_users WHERE id = $1",
                actor.user_id,
            )
            peer = await conn.fetchrow(
                "SELECT id, display_name, banned_at FROM public_users WHERE id = $1",
                body.peer_user_id,
            )
            if not me or me["banned_at"] is not None:
                raise HTTPException(403, "Account is not eligible for messaging")
            if not peer or peer["banned_at"] is not None:
                raise HTTPException(404, "Recipient user not found")

            if await is_blocked_between(
                conn,
                tenant_id=actor.tenant_id,
                user_a=actor.user_id,
                user_b=body.peer_user_id,
            ):
                raise HTTPException(403, "Messaging is blocked between these users")

            conv = await conn.fetchrow(
                """
                SELECT id, kind, title, created_at
                FROM conversations
                WHERE tenant_id = $1 AND kind = 'direct' AND direct_pair_key = $2
                """,
                actor.tenant_id,
                pair_key,
            )
            if not conv:
                conv = await conn.fetchrow(
                    """
                    INSERT INTO conversations (tenant_id, kind, direct_pair_key, title)
                    VALUES ($1, 'direct', $2, $3)
                    RETURNING id, kind, title, created_at
                    """,
                    actor.tenant_id,
                    pair_key,
                    f"{me['display_name']} & {peer['display_name']}",
                )
                for uid, dname in [
                    (me["id"], me["display_name"]),
                    (peer["id"], peer["display_name"]),
                ]:
                    await conn.execute(
                        """
                        INSERT INTO conversation_members (conversation_id, user_id, display_name, member_role)
                        VALUES ($1, $2, $3, 'participant')
                        ON CONFLICT (conversation_id, user_id) DO NOTHING
                        """,
                        conv["id"],
                        uid,
                        dname,
                    )

        return {
            "conversation_id": str(conv["id"]),
            "kind": conv["kind"],
            "title": conv["title"],
            "peer_user_id": str(peer["id"]),
            "peer_display_name": peer["display_name"],
            "created_at": conv["created_at"].isoformat(),
        }

    @app.get("/v1/conversations")
    async def list_conversations(
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Inbox view: returns all direct and chaperoned conversations with last message & unread count."""
        if not actor.user_id:
            raise HTTPException(403, "User identity required")

        async with request.app.state.pool.acquire() as conn:
            convs = await conn.fetch(
                """
                SELECT c.id, c.kind, c.title, c.meeting_id, c.chaperone_user_id,
                       c.chaperone_display_name, c.last_message_at, c.created_at,
                       (
                           SELECT COUNT(*)
                           FROM message_receipts mr
                           JOIN messages m ON m.id = mr.message_id
                           WHERE m.conversation_id = c.id
                             AND mr.user_id = $2
                             AND mr.read_at IS NULL
                       ) AS unread_count
                FROM conversations c
                JOIN conversation_members cm
                  ON cm.conversation_id = c.id AND cm.user_id = $2
                WHERE c.tenant_id = $1
                ORDER BY COALESCE(c.last_message_at, c.created_at) DESC
                """,
                actor.tenant_id,
                actor.user_id,
            )
            conv_ids = [r["id"] for r in convs]
            members_by_conv: dict[UUID, list[dict[str, Any]]] = {}
            last_msg_by_conv: dict[UUID, dict[str, Any]] = {}
            if conv_ids:
                m_rows = await conn.fetch(
                    """
                    SELECT conversation_id, user_id, display_name, member_role
                    FROM conversation_members
                    WHERE conversation_id = ANY($1::uuid[])
                    ORDER BY joined_at ASC
                    """,
                    conv_ids,
                )
                for mr in m_rows:
                    members_by_conv.setdefault(mr["conversation_id"], []).append(
                        {
                            "user_id": str(mr["user_id"]),
                            "display_name": mr["display_name"],
                            "member_role": mr["member_role"],
                        }
                    )
                lm_rows = await conn.fetch(
                    """
                    SELECT DISTINCT ON (conversation_id) *
                    FROM messages
                    WHERE conversation_id = ANY($1::uuid[])
                    ORDER BY conversation_id, created_at DESC, id DESC
                    """,
                    conv_ids,
                )
                for lm in lm_rows:
                    last_msg_by_conv[lm["conversation_id"]] = serialize_message(lm)

        return {
            "conversations": [
                {
                    "conversation_id": str(c["id"]),
                    "kind": c["kind"],
                    "title": c["title"],
                    "meeting_id": str(c["meeting_id"]) if c["meeting_id"] else None,
                    "chaperone_user_id": str(c["chaperone_user_id"]) if c["chaperone_user_id"] else None,
                    "chaperone_display_name": c["chaperone_display_name"],
                    "unread_count": int(c["unread_count"] or 0),
                    "members": members_by_conv.get(c["id"], []),
                    "last_message": last_msg_by_conv.get(c["id"]),
                    "last_message_at": (
                        c["last_message_at"].isoformat() if c["last_message_at"] else None
                    ),
                    "created_at": c["created_at"].isoformat(),
                }
                for c in convs
            ]
        }

    @app.get("/v1/conversations/{conversation_id}/messages")
    async def list_conversation_messages(
        conversation_id: UUID,
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        actor: ActorClaims = Depends(get_actor),
    ):
        if not actor.user_id:
            raise HTTPException(403, "User identity required")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            member = await conn.fetchrow(
                """
                SELECT cm.user_id
                FROM conversation_members cm
                JOIN conversations c ON c.id = cm.conversation_id
                WHERE cm.conversation_id = $1 AND cm.user_id = $2 AND c.tenant_id = $3
                """,
                conversation_id,
                actor.user_id,
                actor.tenant_id,
            )
            if not member:
                raise HTTPException(403, "Not a member of this conversation")

            # Mark fetched messages as delivered to this recipient
            delivered_ids = await conn.fetch(
                """
                UPDATE message_receipts mr
                SET delivered_at = NOW()
                FROM messages m
                WHERE mr.message_id = m.id
                  AND m.conversation_id = $1
                  AND mr.user_id = $2
                  AND mr.delivered_at IS NULL
                RETURNING mr.message_id
                """,
                conversation_id,
                actor.user_id,
            )
            if delivered_ids:
                await conn.execute(
                    """
                    UPDATE messages
                    SET status = 'delivered'
                    WHERE id = ANY($1::uuid[]) AND status = 'sent'
                    """,
                    [r["message_id"] for r in delivered_ids],
                )

            rows = await conn.fetch(
                """
                SELECT * FROM (
                    SELECT * FROM messages
                    WHERE conversation_id = $1
                    ORDER BY created_at DESC, id DESC
                    LIMIT $2
                ) sub
                ORDER BY created_at ASC, id ASC
                """,
                conversation_id,
                limit,
            )

        return {"messages": [serialize_message(r) for r in rows]}

    class SendMessageRequest(BaseModel):
        body: str = Field(..., min_length=1, max_length=4000)
        client_msg_id: str | None = Field(default=None, max_length=128)

    async def _send_conversation_message(
        *,
        app_ref: FastAPI,
        tenant_id: UUID,
        conversation_id: UUID,
        sender_user_id: UUID,
        body_text: str,
        client_msg_id: str | None = None,
    ) -> dict[str, Any]:
        clean_body = body_text.strip()
        if not clean_body:
            raise HTTPException(400, "Message body cannot be blank")

        async with app_ref.state.pool.acquire() as conn, conn.transaction():
            conv = await conn.fetchrow(
                "SELECT id, tenant_id, kind FROM conversations WHERE id = $1 AND tenant_id = $2",
                conversation_id,
                tenant_id,
            )
            if not conv:
                raise HTTPException(404, "Conversation not found")

            mem = await conn.fetchrow(
                """
                SELECT user_id, display_name, member_role
                FROM conversation_members
                WHERE conversation_id = $1 AND user_id = $2
                """,
                conversation_id,
                sender_user_id,
            )
            if not mem:
                raise HTTPException(403, "Not a member of this conversation")

            # Enforce bidirectional blocklist on direct threads
            if conv["kind"] == "direct":
                other_id = await conn.fetchval(
                    """
                    SELECT user_id FROM conversation_members
                    WHERE conversation_id = $1 AND user_id != $2
                    LIMIT 1
                    """,
                    conversation_id,
                    sender_user_id,
                )
                if other_id and await is_blocked_between(
                    conn, tenant_id=tenant_id, user_a=sender_user_id, user_b=other_id
                ):
                    raise HTTPException(403, "Messaging is blocked between these users")

            msg_type = "chaperone_notice" if mem["member_role"] == "chaperone" else "text"
            msg, recipient_ids, created_new = await persist_message_tx(
                conn,
                conversation_id=conversation_id,
                sender_user_id=sender_user_id,
                sender_role=mem["member_role"],
                sender_display_name=mem["display_name"],
                message_type=msg_type,
                body=clean_body,
                client_msg_id=client_msg_id,
            )

        if created_new and recipient_ids:
            delivered_users = await app_ref.state.messaging_hub.broadcast_to_users(
                recipient_ids,
                {"type": "message.new", "message": msg},
            )
            if delivered_users:
                async with app_ref.state.pool.acquire() as conn, conn.transaction():
                    await conn.execute(
                        """
                        UPDATE message_receipts
                        SET delivered_at = COALESCE(delivered_at, NOW())
                        WHERE message_id = $1 AND user_id = ANY($2::uuid[])
                        """,
                        UUID(msg["id"]),
                        delivered_users,
                    )
                    await conn.execute(
                        "UPDATE messages SET status = 'delivered' WHERE id = $1 AND status = 'sent'",
                        UUID(msg["id"]),
                    )
                msg["status"] = "delivered"
                await app_ref.state.messaging_hub.send_to_user(
                    sender_user_id,
                    {
                        "type": "message.receipt",
                        "conversation_id": str(conversation_id),
                        "message_id": msg["id"],
                        "status": "delivered",
                    },
                )

        return msg

    @app.post("/v1/conversations/{conversation_id}/messages")
    async def send_conversation_message(
        conversation_id: UUID,
        body: SendMessageRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if not actor.user_id:
            raise HTTPException(403, "User identity required")
        return await _send_conversation_message(
            app_ref=request.app,
            tenant_id=actor.tenant_id,
            conversation_id=conversation_id,
            sender_user_id=actor.user_id,
            body_text=body.body,
            client_msg_id=body.client_msg_id,
        )

    class MarkReadRequest(BaseModel):
        up_to_message_id: UUID | None = None

    async def _mark_conversation_read(
        *,
        app_ref: FastAPI,
        tenant_id: UUID,
        conversation_id: UUID,
        reader_user_id: UUID,
        up_to_message_id: UUID | None = None,
    ) -> dict[str, Any]:
        async with app_ref.state.pool.acquire() as conn, conn.transaction():
            mem = await conn.fetchrow(
                """
                SELECT cm.user_id
                FROM conversation_members cm
                JOIN conversations c ON c.id = cm.conversation_id
                WHERE cm.conversation_id = $1 AND cm.user_id = $2 AND c.tenant_id = $3
                """,
                conversation_id,
                reader_user_id,
                tenant_id,
            )
            if not mem:
                raise HTTPException(403, "Not a member of this conversation")

            cutoff_ts = None
            if up_to_message_id is not None:
                cutoff_ts = await conn.fetchval(
                    "SELECT created_at FROM messages WHERE id = $1 AND conversation_id = $2",
                    up_to_message_id,
                    conversation_id,
                )

            if cutoff_ts is not None:
                updated = await conn.fetch(
                    """
                    UPDATE message_receipts mr
                    SET delivered_at = COALESCE(mr.delivered_at, NOW()),
                        read_at = NOW()
                    FROM messages m
                    WHERE mr.message_id = m.id
                      AND m.conversation_id = $1
                      AND mr.user_id = $2
                      AND mr.read_at IS NULL
                      AND m.created_at <= $3
                    RETURNING m.id AS message_id, m.sender_user_id
                    """,
                    conversation_id,
                    reader_user_id,
                    cutoff_ts,
                )
            else:
                updated = await conn.fetch(
                    """
                    UPDATE message_receipts mr
                    SET delivered_at = COALESCE(mr.delivered_at, NOW()),
                        read_at = NOW()
                    FROM messages m
                    WHERE mr.message_id = m.id
                      AND m.conversation_id = $1
                      AND mr.user_id = $2
                      AND mr.read_at IS NULL
                    RETURNING m.id AS message_id, m.sender_user_id
                    """,
                    conversation_id,
                    reader_user_id,
                )

            read_ids = [r["message_id"] for r in updated]
            if read_ids:
                await conn.execute(
                    "UPDATE messages SET status = 'read' WHERE id = ANY($1::uuid[])",
                    read_ids,
                )
                await conn.execute(
                    """
                    UPDATE conversation_members
                    SET last_read_message_id = $3, last_read_at = NOW()
                    WHERE conversation_id = $1 AND user_id = $2
                    """,
                    conversation_id,
                    reader_user_id,
                    read_ids[-1],
                )

        sender_ids = list({r["sender_user_id"] for r in updated if r["sender_user_id"] != reader_user_id})
        if sender_ids:
            await app_ref.state.messaging_hub.broadcast_to_users(
                sender_ids,
                {
                    "type": "message.receipt",
                    "conversation_id": str(conversation_id),
                    "reader_user_id": str(reader_user_id),
                    "message_ids": [str(mid) for mid in read_ids],
                    "status": "read",
                },
            )

        return {"conversation_id": str(conversation_id), "marked_read": len(read_ids)}

    @app.post("/v1/conversations/{conversation_id}/read")
    async def mark_conversation_read(
        conversation_id: UUID,
        body: MarkReadRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        if not actor.user_id:
            raise HTTPException(403, "User identity required")
        return await _mark_conversation_read(
            app_ref=request.app,
            tenant_id=actor.tenant_id,
            conversation_id=conversation_id,
            reader_user_id=actor.user_id,
            up_to_message_id=body.up_to_message_id,
        )

    class ModerateMessageRequest(BaseModel):
        reason: str = Field(..., min_length=2, max_length=240)
        redact: bool = True

    @app.post("/v1/conversations/{conversation_id}/messages/{message_id}/moderate")
    async def chaperone_moderate_message(
        conversation_id: UUID,
        message_id: UUID,
        body: ModerateMessageRequest,
        request: Request,
        actor: ActorClaims = Depends(get_actor),
    ):
        """Chaperone flags and optionally redacts an abusive/dishonest message in a chaperoned thread."""
        if actor.role != "chaperone" or not actor.chaperone_id or not actor.user_id:
            raise HTTPException(403, "Requires chaperone token")

        async with request.app.state.pool.acquire() as conn, conn.transaction():
            conv = await conn.fetchrow(
                """
                SELECT id, kind, meeting_id, chaperone_user_id
                FROM conversations
                WHERE id = $1 AND tenant_id = $2
                """,
                conversation_id,
                actor.tenant_id,
            )
            if not conv or conv["kind"] != "chaperoned" or conv["chaperone_user_id"] != actor.user_id:
                raise HTTPException(403, "Chaperone does not supervise this conversation")

            row = await conn.fetchrow(
                """
                UPDATE messages
                SET flagged = TRUE,
                    flagged_reason = $3,
                    redacted = $4
                WHERE id = $1 AND conversation_id = $2
                RETURNING *
                """,
                message_id,
                conversation_id,
                body.reason.strip(),
                body.redact,
            )
            if not row:
                raise HTTPException(404, "Message not found")

            if conv["meeting_id"]:
                await conn.execute(
                    """
                    INSERT INTO chaperone_actions (
                        tenant_id, meeting_id, chaperone_id, action_type, target_user_id, note
                    )
                    VALUES ($1, $2, $3, 'message_flagged', $4, $5)
                    """,
                    actor.tenant_id,
                    conv["meeting_id"],
                    actor.chaperone_id,
                    row["sender_user_id"],
                    body.reason.strip(),
                )

            members = await conn.fetch(
                "SELECT user_id FROM conversation_members WHERE conversation_id = $1",
                conversation_id,
            )
            recipient_ids = [r["user_id"] for r in members]

        serialized = serialize_message(row)
        await request.app.state.messaging_hub.broadcast_to_users(
            recipient_ids,
            {"type": "message.moderated", "message": serialized},
        )
        return serialized

    @app.websocket("/v1/messaging/ws")
    async def messaging_websocket(websocket: WebSocket, token: str = Query(...)):
        """Real-time SMS/WhatsApp WebSocket: live messages, typing indicators, receipts, chaperone events."""
        try:
            actor = decode_actor_jwt(token, websocket.app.state.settings.app_jwt_secret)
        except HTTPException:
            await websocket.close(code=1008)
            return

        if not actor.user_id:
            await websocket.close(code=1008)
            return

        hub: MessagingHub = websocket.app.state.messaging_hub
        await websocket.accept()
        hub.connect(actor.user_id, websocket)
        await websocket.send_json({"type": "connected", "user_id": str(actor.user_id)})

        try:
            while True:
                data = await websocket.receive_json()
                ev_type = data.get("type")
                if ev_type == "ping":
                    await websocket.send_json({"type": "pong"})
                elif ev_type == "typing":
                    conv_id_raw = data.get("conversation_id")
                    if not conv_id_raw:
                        continue
                    try:
                        conv_id = UUID(str(conv_id_raw))
                    except ValueError:
                        continue
                    async with websocket.app.state.pool.acquire() as conn:
                        is_mem = await conn.fetchval(
                            "SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2",
                            conv_id,
                            actor.user_id,
                        )
                        if not is_mem:
                            continue
                        others = await conn.fetch(
                            "SELECT user_id FROM conversation_members WHERE conversation_id = $1 AND user_id != $2",
                            conv_id,
                            actor.user_id,
                        )
                    await hub.broadcast_to_users(
                        [r["user_id"] for r in others],
                        {
                            "type": "typing",
                            "conversation_id": str(conv_id),
                            "user_id": str(actor.user_id),
                            "is_typing": bool(data.get("is_typing", True)),
                        },
                    )
                elif ev_type == "send":
                    conv_id_raw = data.get("conversation_id")
                    body_text = str(data.get("body", ""))
                    if not conv_id_raw or not body_text.strip():
                        await websocket.send_json({"type": "error", "detail": "Invalid send payload"})
                        continue
                    try:
                        msg = await _send_conversation_message(
                            app_ref=websocket.app,
                            tenant_id=actor.tenant_id,
                            conversation_id=UUID(str(conv_id_raw)),
                            sender_user_id=actor.user_id,
                            body_text=body_text,
                            client_msg_id=data.get("client_msg_id"),
                        )
                        await websocket.send_json({"type": "message.ack", "message": msg})
                    except HTTPException as exc:
                        await websocket.send_json(
                            {"type": "error", "status": exc.status_code, "detail": exc.detail}
                        )
                elif ev_type == "read":
                    conv_id_raw = data.get("conversation_id")
                    if not conv_id_raw:
                        continue
                    up_to = data.get("up_to_message_id")
                    try:
                        res = await _mark_conversation_read(
                            app_ref=websocket.app,
                            tenant_id=actor.tenant_id,
                            conversation_id=UUID(str(conv_id_raw)),
                            reader_user_id=actor.user_id,
                            up_to_message_id=UUID(str(up_to)) if up_to else None,
                        )
                        await websocket.send_json({"type": "read.ack", **res})
                    except HTTPException as exc:
                        await websocket.send_json(
                            {"type": "error", "status": exc.status_code, "detail": exc.detail}
                        )
        except WebSocketDisconnect:
            pass
        finally:
            hub.disconnect(actor.user_id, websocket)

    @app.post("/v1/admin/tick", dependencies=[Depends(require_admin)])
    async def admin_tick(request: Request):
        """Runs one asymmetric tick, one symmetric tick, and one reaper pass."""
        ttl = request.app.state.settings.reservation_ttl_seconds
        async with request.app.state.pool.acquire() as conn:
            asym = await run_asymmetric_match_tick(conn, reservation_ttl_seconds=ttl)
            sym = await run_symmetric_match_tick(conn, reservation_ttl_seconds=ttl)
            reaped = await reap_expired_reservations(conn)
        return {"asymmetric": asym, "symmetric": sym, "reaped": reaped}

    return app


async def _start_room_egress_row_first(
    *,
    conn: asyncpg.Connection,
    lk_gateway: LiveKitGateway,
    bucket: str,
    session_row: Any,
    room_name: str,
) -> UUID | None:
    """REAL FIX #3: Commits recordings row with status='starting' & expires_at BEFORE calling LiveKit."""
    key = f"tenants/{session_row['tenant_id']}/sessions/{session_row['id']}/{secrets.token_hex(4)}.mp4"
    storage_uri = f"s3://{bucket}/{key}"

    async with conn.transaction():
        retention_days = await conn.fetchval(
            """
            SELECT rp.retention_days
            FROM queues q
            JOIN retention_policies rp
              ON rp.tenant_id = q.tenant_id AND rp.id = q.retention_policy_id
            WHERE q.tenant_id = $1 AND q.id = $2
            """,
            session_row["tenant_id"],
            session_row["queue_id"],
        )
        rec_id = await conn.fetchval(
            """
            INSERT INTO recordings (tenant_id, session_id, storage_uri, status, expires_at)
            VALUES ($1, $2, $3, 'starting', NOW() + make_interval(days => $4))
            ON CONFLICT (tenant_id, session_id)
                WHERE status IN ('starting', 'recording')
                DO NOTHING
            RETURNING id
            """,
            session_row["tenant_id"],
            session_row["id"],
            storage_uri,
            retention_days,
        )

    if not rec_id:
        return None  # Egress already starting/running for this session

    try:
        egress_id = await lk_gateway.start_room_composite_egress(
            room_name=room_name,
            filepath=key,
            bucket=bucket,
        )
    except Exception:
        await conn.execute(
            "UPDATE recordings SET status = 'failed' WHERE id = $1",
            rec_id,
        )
        raise

    await conn.execute(
        """
        UPDATE recordings
        SET status = 'recording', egress_id = $1
        WHERE id = $2
        """,
        egress_id,
        rec_id,
    )
    return rec_id


app = create_app()
