# call-center

Multi-tenant SFU-routed 1:1 video chat, ranked debate ladder, human-curated visibly chaperoned matchmaking, and persistent SMS/WhatsApp-style real-time messaging backend built on **FastAPI**, **PostgreSQL 16**, and **LiveKit**.

> **Cross-platform Web-First PWA Frontend:** [tdw419/call-center-web](https://github.com/tdw419/call-center-web) (iOS Safari, Android Chrome, and Desktop browsers).

## Core Capabilities

- **SFU-Only Media & Transport Security (Blueprint §1 & §5):**
  - LiveKit SFU with least-privilege `VideoGrants`, TURN over TCP/TLS 443 (`livekit.yaml` + RFC 5766 / coturn REST ephemeral HMAC-SHA1 credentials), DTLS `a=fingerprint` validation, and optional `REQUIRE_WSS_IN_PROD`.
- **Trust, Safety & Multi-Tier Moderation (Blueprint §2, §4, §6):**
  - Mandatory registration + 18+ age gate, two-party versioned recording consent, sliding-window skip-spam throttling (`429`), bidirectional global/tenant `user_blocks`, repeat-match cooldowns, and ghost reservation reaping with partner rescue.
  - **T=0s Pre-Match / Blur-Overlay Join Gate:** local exact SHA-256 + 64-bit perceptual dHash CSAM hash matching (short-circuits before external APIs) + pluggable `ModerationGateway` (`stub`, `openai`, `http`, `rekognition`) with fail-closed `review` holds and NCMEC incident preservation.
  - **Adaptive Periodic Moderation:** 20 s (0.05 fps) trusted baseline, 2 s low-trust, 1 s burst escalation + mid-call room termination & peer rescue.
  - **Multi-Signal Virtual Camera Defenses:** device-list/UA coherence, constraint-response probe analysis, and server-side static/looping `frame_phash` detection.
  - **Stronger Device Identity & WebRTC SLO Observability:** Ed25519 challenge proof-of-possession, HMAC-hashed fingerprint/subnet ban-evasion signals, WebRTC telemetry ingest, and `/v1/admin/metrics/slo` alerting.
- **Ranked 1:1 Debate Arena & Ladder:**
  - `public-debate` queue with 5 skill tiers (Novice → Grandmaster), points + upset ("punch-up") bonuses, pluggable `DebateJudge` (`stub` heuristic + `openai_compat` LLM) with per-side skill coaching, concession, leaderboard, and winner-only **Challenge Next Level** matchmaking that pairs winners against higher-points opponents.
- **Human-Curated Matchmaking & Visible Digital Chaperone:**
  - `curated_chaperoned` queue (`public-chaperoned`, never auto-matched by random ticks) where a designated matchmaker reviews waiting candidates, pairs them with an introduction note, joins LiveKit **visibly** (`hidden=False`), and can send reminders, toggle speak/intervene, mute participants, redact messages, or end meetings cleanly.
- **Persistent SMS / WhatsApp-Style Real-Time Messaging:**
  - Direct 1:1 threads and 3-way chaperoned threads backed by PostgreSQL + real-time WebSocket (`/v1/messaging/ws`) with typing indicators, `client_msg_id` idempotency, delivery/read receipts (`sent` → `delivered` → `read`), and bidirectional block enforcement.

## Quickstart

```bash
# 1. Create virtualenv and install dependencies
uv sync --extra dev

# 2. Configure PostgreSQL (defaults to local peer auth DB `call_center`)
createdb call_center
cp .env.example .env

# 3. Apply migrations (001–009) and seed queues + default matchmaker
.venv/bin/python scripts/migrate.py
.venv/bin/python scripts/seed.py

# 4. Run API server
.venv/bin/uvicorn call_center.app:app --host 127.0.0.1 --port 8000
```

## Verification

```bash
.venv/bin/python -m pytest -q
.venv/bin/python scripts/verify_roulette.py
```

See [docs/New Video Chat System Architecture.md](docs/New%20Video%20Chat%20System%20Architecture.md) for the full architecture blueprint.
