"""Pluggable pre-match join-gate moderation pipeline (Blueprint §4 & §7 Phase 1).

Two-stage sequential funnel:
  1. Fast local CSAM hash matching (exact SHA-256 + 64-bit perceptual dHash
     Hamming distance against ``csam_hashes``). Short-circuits before calling
     any external image classifier.
  2. Pluggable NSFW / violence frame classifier (local stub, OpenAI Moderation,
     generic HTTP adapter for Hive/Sightengine/self-hosted GPU, or AWS Rekognition).

Fails closed by default on upstream classifier errors so an outage never
unblurs unmoderated video to a stranger.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import io
import re
import struct
import time
from typing import Any, Literal, Protocol
from uuid import UUID
import zlib

import asyncpg
import httpx

from call_center.config import Settings

ModerationDecision = Literal["pass", "review", "reject", "csam_match"]

ALLOWED_FRAME_CONTENT_TYPES = frozenset({"image/png", "image/jpeg", "image/webp"})
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_MAX_DECODED_PIXELS = 4_000_000
_MAX_PNG_RAW_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ClassifierResult:
    nsfw_score: float
    violence_score: float
    labels: list[str]
    provider: str
    raw_summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FrameAssessment:
    decision: ModerationDecision
    nsfw_score: float
    violence_score: float
    labels: list[str]
    provider: str
    latency_ms: int
    frame_sha256: bytes
    frame_phash: int
    matched_csam_hash_id: UUID | None = None
    raw_summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CameraProbeAssessment:
    """Multi-signal virtual-camera spoofing risk assessment (Blueprint §4)."""

    risk_score: int
    signals: list[dict[str, Any]]
    burst_recommended: bool


class FrameClassifier(Protocol):
    provider_name: str

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        ...


def u64_to_i64(val: int) -> int:
    """Convert unsigned 64-bit integer to PostgreSQL signed BIGINT."""
    val &= (1 << 64) - 1
    return val - (1 << 64) if val >= (1 << 63) else val


def phash_hamming_distance(a: int, b: int) -> int:
    """Hamming distance between two signed or unsigned 64-bit hashes."""
    return ((a ^ b) & ((1 << 64) - 1)).bit_count()


# r3 (Blueprint §4): multi-signal virtual camera & video-injection defenses.
#
# Device labels are treated strictly as a WEAK signal (browser extensions and
# virtual-camera drivers spoof MediaDeviceInfo.label trivially); a spoofing
# verdict always requires >=3 independent signal families:
#   1. device-list coherence (enumerated inputs vs UA platform expectations)
#   2. input-capability coherence (touch / platform consistency)
#   3. constraint-response probe analysis (applied vs requested, latency)
#   4. known virtual-cam label heuristics (weak, additive only)

_MOBILE_UA_RE = re.compile(
    r"android|iphone|ipad|ipod|windows phone|mobile|webos", re.IGNORECASE
)

# Known virtual-cam label substrings — WEAK signal only, never sufficient alone.
_VIRTUAL_CAM_LABEL_RE = re.compile(
    r"obs|virtual|v4l2loopback|xsplit|manycam|droidcam|e2esoft|snap camera"
    r"|iriun|epoccam|camtwist",
    re.IGNORECASE,
)

_PROBE_MISMATCH_RELATIVE_DELTA = 0.60
_PROBE_TIMEOUT_MS = 15_000
_PROBE_ZERO_VARIANCE_RATIO = 0.01


def analyze_camera_telemetry(
    *,
    user_agent: str,
    video_input_count: int,
    audio_input_count: int = 0,
    device_labels: list[str] | None = None,
    has_touch: bool | None = None,
    platform: str = "",
    constraint_probe: dict[str, Any] | None = None,
    spoof_burst_threshold: int = 50,
) -> CameraProbeAssessment:
    """Score virtual-camera spoofing risk from client media-capability telemetry.

    Weighted additive signals capped at 100; ``burst_recommended`` is true only
    when the cumulative score crosses ``spoof_burst_threshold`` so a single
    weak signal (e.g. a spoofed label) raises risk without escalating cadence.
    """
    signals: list[dict[str, Any]] = []
    labels = [str(lbl) for lbl in (device_labels or [])]
    is_mobile_ua = bool(_MOBILE_UA_RE.search(user_agent or ""))

    # Signal family 1: device-list coherence vs UA platform expectations
    if video_input_count <= 0:
        signals.append(
            {
                "signal": "empty_device_list",
                "weight": 35,
                "detail": "no enumerated video inputs (headless or virtualized)",
            }
        )
        if is_mobile_ua:
            # A phone / tablet reporting zero cameras is a strong spoof marker.
            signals.append(
                {
                    "signal": "mobile_ua_zero_cameras",
                    "weight": 25,
                    "detail": "mobile UA but zero video input devices",
                }
            )

    # Signal family 2: input-capability coherence (touch vs platform)
    if is_mobile_ua and has_touch is False:
        signals.append(
            {
                "signal": "touch_coherence_mismatch",
                "weight": 20,
                "detail": "mobile UA without touch input capability",
            }
        )

    # Signal family 3: constraint-response probe analysis
    if constraint_probe is not None:
        response_ms = constraint_probe.get("response_ms")
        if response_ms is None or response_ms <= 0:
            signals.append(
                {
                    "signal": "probe_nonresponsive",
                    "weight": 25,
                    "detail": "constraint probe returned no measurable latency",
                }
            )
        elif response_ms > _PROBE_TIMEOUT_MS:
            signals.append(
                {
                    "signal": "probe_timeout",
                    "weight": 15,
                    "detail": f"constraint probe latency {response_ms}ms exceeds limit",
                }
            )

        history = constraint_probe.get("response_ms_history")
        if isinstance(history, list) and len(history) >= 3:
            vals = [float(v) for v in history if isinstance(v, (int, float))]
            if len(vals) >= 3:
                mean = sum(vals) / len(vals)
                spread = max(vals) - min(vals)
                if mean > 0 and (spread / mean) < _PROBE_ZERO_VARIANCE_RATIO:
                    # Real capture hardware always shows timing jitter; a
                    # perfectly constant probe latency indicates emulation.
                    signals.append(
                        {
                            "signal": "probe_latency_zero_variance",
                            "weight": 15,
                            "detail": "constraint probe latency suspiciously constant",
                        }
                    )

        requested = constraint_probe.get("requested") or {}
        applied = constraint_probe.get("applied") or {}
        for dim in ("width", "height", "fps"):
            req_val = requested.get(dim)
            app_val = applied.get(dim)
            if (
                isinstance(req_val, (int, float))
                and isinstance(app_val, (int, float))
                and req_val > 0
            ):
                if abs(app_val - req_val) / req_val > _PROBE_MISMATCH_RELATIVE_DELTA:
                    signals.append(
                        {
                            "signal": "probe_constraint_mismatch",
                            "weight": 20,
                            "detail": f"applied {dim} {app_val} deviates from requested {req_val}",
                        }
                    )
                    break

    # Signal family 4: known virtual-cam labels — WEAK, additive only
    virtual_labels = sorted(
        {lbl for lbl in labels if _VIRTUAL_CAM_LABEL_RE.search(lbl)}
    )
    if virtual_labels:
        signals.append(
            {
                "signal": "virtual_cam_label",
                "weight": 10,
                "detail": f"virtual-cam label heuristic matched: {virtual_labels}",
            }
        )

    risk_score = min(sum(int(s["weight"]) for s in signals), 100)
    return CameraProbeAssessment(
        risk_score=risk_score,
        signals=signals,
        burst_recommended=risk_score >= spoof_burst_threshold,
    )


def analyze_phash_sequence(
    phashes: list[int],
    *,
    static_hamming_threshold: int = 2,
    static_min_samples: int = 3,
    loop_max_period: int = 4,
    loop_min_repeats: int = 2,
) -> dict[str, Any] | None:
    """Detect static-frame injection or short looping-frame replay (Blueprint §4).

    Inspects the recent per-session ``moderation_checks.frame_phash`` sequence:
    returns ``{"detection": "static_frames", ...}`` when the last
    ``static_min_samples`` frames are all mutually within
    ``static_hamming_threshold`` Hamming distance, or
    ``{"detection": "looping_frames", "period": p, ...}`` when the tail repeats
    with period 2..loop_max_period for at least ``loop_min_repeats`` cycles of
    genuinely distinct frames. Returns None for live, varied video.
    """
    n = len(phashes)
    if n == 0:
        return None

    # Static injection: the most recent samples are all near-identical frames.
    if n >= static_min_samples:
        tail = phashes[-static_min_samples:]
        if all(
            phash_hamming_distance(tail[i], tail[j]) <= static_hamming_threshold
            for i in range(len(tail))
            for j in range(i + 1, len(tail))
        ):
            return {
                "detection": "static_frames",
                "period": 0,
                "samples": static_min_samples,
            }

    # Looping replay: tail repeats with a short period of distinct frames.
    for period in range(2, loop_max_period + 1):
        need = period * loop_min_repeats
        if n < need:
            break
        tail = phashes[-need:]
        if all(
            phash_hamming_distance(tail[i], tail[i - period])
            <= static_hamming_threshold
            for i in range(period, need)
        ):
            frames = tail[-period:]
            # Require genuinely distinct frames, else it is a static run.
            if any(
                phash_hamming_distance(frames[i], frames[j])
                > static_hamming_threshold
                for i in range(period)
                for j in range(i + 1, period)
            ):
                return {
                    "detection": "looping_frames",
                    "period": period,
                    "samples": need,
                }
    return None


def compute_moderation_cadence_seconds(
    *,
    reputation_score: int | None,
    strike_count: int = 0,
    banned_at: Any | None = None,
    account_age_seconds: float | None = None,
    burst_active: bool = False,
    client_flag_count: int = 0,
    trusted_reputation_threshold: int = 80,
    trust_account_age_seconds: float = 3600.0,
    trusted_cadence_seconds: int = 20,
    lowtrust_cadence_seconds: int = 2,
    burst_cadence_seconds: int = 1,
) -> int:
    """Adaptive periodic moderation cadence policy (Blueprint §7 Phase 2).

    - Burst window (client pre-filter flag / abuse report / text-toxicity
      trigger) -> fastest cadence (default 1s, 1.0 fps). Never disables
      server-side checks; only escalates sampling frequency.
    - Trusted user (reputation >= threshold, zero strikes, not banned, and
      account older than the trust-age window) -> baseline 20s (0.05 fps).
    - New / low-trust accounts -> 2s (0.5 fps).
    - Non-public sessions without a reputation record default to the trusted
      baseline (company employees and signed invite callers are pre-vetted).
    """
    if burst_active or client_flag_count > 0:
        return burst_cadence_seconds
    if (
        reputation_score is None
        or reputation_score >= trusted_reputation_threshold
    ) and strike_count <= 0 and banned_at is None:
        if reputation_score is None:
            return trusted_cadence_seconds
        if (
            account_age_seconds is not None
            and account_age_seconds < trust_account_age_seconds
        ):
            return lowtrust_cadence_seconds
        return trusted_cadence_seconds
    return lowtrust_cadence_seconds


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_luma(frame_bytes: bytes) -> tuple[int, int, bytearray] | None:
    """Minimal safe 8-bit non-interlaced PNG decoder returning (width, height, luma)."""
    if not frame_bytes.startswith(_PNG_SIGNATURE):
        return None
    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_chunks: list[bytes] = []
    n = len(frame_bytes)
    while pos + 12 <= n:
        length = struct.unpack(">I", frame_bytes[pos : pos + 4])[0]
        ctype = frame_bytes[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > n:
            return None
        chunk = frame_bytes[data_start:data_end]
        pos = data_end + 4
        if ctype == b"IHDR" and length == 13:
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(
                ">IIBBBBB", chunk
            )
        elif ctype == b"IDAT":
            idat_chunks.append(chunk)
        elif ctype == b"IEND":
            break

    bpp_map = {0: 1, 2: 3, 4: 2, 6: 4}
    if (
        width <= 0
        or height <= 0
        or width * height > _MAX_DECODED_PIXELS
        or bit_depth != 8
        or interlace != 0
        or color_type not in bpp_map
        or not idat_chunks
    ):
        return None

    bpp = bpp_map[color_type]
    stride = width * bpp
    expected_len = height * (stride + 1)
    if expected_len > _MAX_PNG_RAW_BYTES:
        return None

    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_chunks), expected_len + 1)
    except zlib.error:
        return None
    if len(raw) < expected_len:
        return None

    prev = bytearray(stride)
    luma = bytearray(width * height)
    offset = 0
    for y in range(height):
        flt = raw[offset]
        offset += 1
        row = bytearray(raw[offset : offset + stride])
        offset += stride
        if flt == 1:  # Sub
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif flt == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif flt == 3:  # Average
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif flt == 4:  # Paeth
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth(left, up, up_left)) & 0xFF
        elif flt != 0:
            return None

        row_base = y * width
        if color_type in (0, 4):
            for x in range(width):
                luma[row_base + x] = row[x * bpp]
        else:
            for x in range(width):
                idx = x * bpp
                # Integer BT.601 luma approximation
                luma[row_base + x] = (
                    77 * row[idx] + 150 * row[idx + 1] + 29 * row[idx + 2]
                ) >> 8
        prev = row

    return width, height, luma


def _dhash_from_luma(width: int, height: int, luma: bytes | bytearray) -> int:
    """Compute signed 64-bit 9x8 difference hash (dHash) over grayscale pixels."""
    grid = [[0.0] * 9 for _ in range(8)]
    for gy in range(8):
        y0 = (gy * height) // 8
        y1 = max(y0 + 1, ((gy + 1) * height) // 8)
        for gx in range(9):
            x0 = (gx * width) // 9
            x1 = max(x0 + 1, ((gx + 1) * width) // 9)
            total = 0
            count = 0
            for y in range(y0, min(y1, height)):
                base = y * width
                for x in range(x0, min(x1, width)):
                    total += luma[base + x]
                    count += 1
            grid[gy][gx] = total / count if count else 0.0

    bits = 0
    for gy in range(8):
        for gx in range(8):
            bits = (bits << 1) | (1 if grid[gy][gx] > grid[gy][gx + 1] else 0)
    return u64_to_i64(bits)


def _simhash_64(data: bytes) -> int:
    """Fallback 64-bit byte-shingle SimHash when image decoding isn't available."""
    if not data:
        return 0
    weights = [0] * 64
    step = max(1, len(data) // 256)
    window = min(8, len(data))
    for i in range(0, max(1, len(data) - window + 1), step):
        shingle = data[i : i + window]
        digest = int.from_bytes(hashlib.blake2b(shingle, digest_size=8).digest(), "big")
        for bit in range(64):
            if (digest >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1
    bits = 0
    for bit in range(64):
        if weights[bit] >= 0:
            bits |= 1 << bit
    return u64_to_i64(bits)


def compute_frame_phash(frame_bytes: bytes) -> int:
    """Compute a 64-bit signed perceptual hash (dHash) for CSAM near-duplicate matching.

    Prefers Pillow when installed (covers JPEG/WebP/PNG), falls back to the built-in
    pure-Python 8-bit PNG dHash decoder, and finally to 64-bit shingle SimHash.
    """
    try:
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(frame_bytes)) as img:
            gray = img.convert("L").resize((9, 8))
            pixels = list(gray.getdata())
            bits = 0
            for y in range(8):
                row = y * 9
                for x in range(8):
                    bits = (bits << 1) | (1 if pixels[row + x] > pixels[row + x + 1] else 0)
            return u64_to_i64(bits)
    except Exception:
        pass

    decoded = _decode_png_luma(frame_bytes)
    if decoded is not None:
        return _dhash_from_luma(*decoded)

    return _simhash_64(frame_bytes)


class StubFrameClassifier:
    """Deterministic zero-dependency classifier for local dev and unit testing."""

    provider_name = "stub"

    def __init__(
        self,
        *,
        default_nsfw: float = 0.01,
        default_violence: float = 0.01,
        default_labels: list[str] | None = None,
    ) -> None:
        self.default_nsfw = default_nsfw
        self.default_violence = default_violence
        self.default_labels = list(default_labels or [])

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        return ClassifierResult(
            nsfw_score=self.default_nsfw,
            violence_score=self.default_violence,
            labels=list(self.default_labels),
            provider=self.provider_name,
            raw_summary={"bytes": len(frame_bytes), "content_type": content_type},
        )


class OpenAIModerationClassifier:
    """Adapter for OpenAI omni-moderation-latest image endpoint (Blueprint §4)."""

    provider_name = "openai_moderation"

    def __init__(
        self,
        *,
        api_key: str,
        endpoint: str = "https://api.openai.com/v1/moderations",
        model: str = "omni-moderation-latest",
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_key = api_key
        self.endpoint = endpoint
        self.model = model
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        if not self.api_key:
            raise RuntimeError("MODERATION_API_KEY is required for openai moderation provider")
        data_uri = f"data:{content_type};base64,{base64.b64encode(frame_bytes).decode('ascii')}"
        payload = {
            "model": self.model,
            "input": [{"type": "image_url", "image_url": {"url": data_uri}}],
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = await client.post(self.endpoint, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()

        result = (body.get("results") or [{}])[0]
        scores = result.get("category_scores") or {}
        categories = result.get("categories") or {}

        nsfw_score = max(
            float(scores.get("sexual", 0.0)),
            float(scores.get("sexual/minors", 0.0)),
        )
        violence_score = max(
            float(scores.get("violence", 0.0)),
            float(scores.get("violence/graphic", 0.0)),
            float(scores.get("self-harm", 0.0)),
        )
        labels = sorted(k for k, flagged in categories.items() if flagged)
        return ClassifierResult(
            nsfw_score=nsfw_score,
            violence_score=violence_score,
            labels=labels,
            provider=self.provider_name,
            raw_summary={"flagged": bool(result.get("flagged", False))},
        )


class HttpWebhookModerationClassifier:
    """Generic HTTP adapter for Hive / Sightengine / Rekognition proxy / self-hosted GPU."""

    provider_name = "http_moderation"

    def __init__(
        self,
        *,
        url: str,
        api_key: str = "",
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.url = url
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        if not self.url:
            raise RuntimeError("MODERATION_HTTP_URL is required for http moderation provider")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "frame_b64": base64.b64encode(frame_bytes).decode("ascii"),
            "content_type": content_type,
            "sha256_hex": hashlib.sha256(frame_bytes).hexdigest(),
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = await client.post(self.url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()

        return ClassifierResult(
            nsfw_score=float(body.get("nsfw_score", 0.0)),
            violence_score=float(body.get("violence_score", 0.0)),
            labels=[str(lbl) for lbl in (body.get("labels") or [])],
            provider=str(body.get("provider") or self.provider_name),
            raw_summary={
                k: v for k, v in body.items() if k in ("model", "request_id", "version")
            },
        )


class RekognitionModerationClassifier:
    """Optional AWS Rekognition DetectModerationLabels adapter (requires boto3)."""

    provider_name = "aws_rekognition"

    _NSFW_PARENTS = frozenset(
        {"Explicit Nudity", "Explicit", "Sexual Activity", "Non-Explicit Nudity of Intimate parts and Kissing"}
    )
    _VIOLENCE_PARENTS = frozenset(
        {"Violence", "Visually Disturbing", "Hate Symbols", "Self-Harm"}
    )

    def __init__(self, *, region_name: str = "us-east-1", min_confidence: float = 20.0) -> None:
        self.region_name = region_name
        self.min_confidence = min_confidence

    def _call_sync(self, frame_bytes: bytes) -> dict[str, Any]:
        try:
            import boto3  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required when MODERATION_PROVIDER=rekognition"
            ) from exc
        client = boto3.client("rekognition", region_name=self.region_name)
        return client.detect_moderation_labels(
            Image={"Bytes": frame_bytes},
            MinConfidence=self.min_confidence,
        )

    async def classify(self, frame_bytes: bytes, content_type: str) -> ClassifierResult:
        resp = await asyncio.to_thread(self._call_sync, frame_bytes)
        nsfw_score = 0.0
        violence_score = 0.0
        labels: list[str] = []
        for item in resp.get("ModerationLabels") or []:
            name = str(item.get("Name", ""))
            parent = str(item.get("ParentName", ""))
            conf = float(item.get("Confidence", 0.0)) / 100.0
            if name:
                labels.append(name)
            if name in self._NSFW_PARENTS or parent in self._NSFW_PARENTS:
                nsfw_score = max(nsfw_score, conf)
            if name in self._VIOLENCE_PARENTS or parent in self._VIOLENCE_PARENTS:
                violence_score = max(violence_score, conf)
        return ClassifierResult(
            nsfw_score=nsfw_score,
            violence_score=violence_score,
            labels=sorted(set(labels)),
            provider=self.provider_name,
            raw_summary={"label_count": len(labels)},
        )


class ModerationGateway:
    """Coordinates Stage-1 CSAM hash matching + Stage-2 NSFW/violence classification."""

    def __init__(
        self,
        *,
        classifier: FrameClassifier,
        nsfw_reject_threshold: float = 0.75,
        violence_reject_threshold: float = 0.75,
        review_threshold: float = 0.45,
        phash_hamming_threshold: int = 6,
        fail_closed: bool = True,
    ) -> None:
        self.classifier = classifier
        self.nsfw_reject_threshold = nsfw_reject_threshold
        self.violence_reject_threshold = violence_reject_threshold
        self.review_threshold = review_threshold
        self.phash_hamming_threshold = phash_hamming_threshold
        self.fail_closed = fail_closed

    async def evaluate_join_frame(
        self,
        conn: asyncpg.Connection,
        *,
        frame_bytes: bytes,
        content_type: str = "image/png",
    ) -> FrameAssessment:
        t0 = time.monotonic()
        frame_sha256 = hashlib.sha256(frame_bytes).digest()
        frame_phash = compute_frame_phash(frame_bytes)

        # Stage 1: Fast CSAM exact SHA-256 + perceptual dHash Hamming lookup
        csam_hit = await conn.fetchrow(
            """
            SELECT id, source,
                   CASE
                       WHEN sha256 = $1 THEN 0
                       ELSE bit_count((phash # $2)::bit(64))
                   END AS distance
            FROM csam_hashes
            WHERE active = TRUE
              AND (
                  sha256 = $1
                  OR (phash IS NOT NULL AND bit_count((phash # $2)::bit(64)) <= $3)
              )
            ORDER BY distance ASC
            LIMIT 1
            """,
            frame_sha256,
            frame_phash,
            self.phash_hamming_threshold,
        )
        if csam_hit:
            latency_ms = int((time.monotonic() - t0) * 1000)
            return FrameAssessment(
                decision="csam_match",
                nsfw_score=1.0,
                violence_score=0.0,
                labels=["csam_hash_match", str(csam_hit["source"])],
                provider="csam_hash_db",
                latency_ms=latency_ms,
                frame_sha256=frame_sha256,
                frame_phash=frame_phash,
                matched_csam_hash_id=csam_hit["id"],
                raw_summary={"hamming_distance": int(csam_hit["distance"])},
            )

        # Stage 2: NSFW / violence classification via pluggable provider
        try:
            cls_res = await self.classifier.classify(frame_bytes, content_type)
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            if self.fail_closed:
                return FrameAssessment(
                    decision="review",
                    nsfw_score=0.0,
                    violence_score=0.0,
                    labels=["classifier_error_fail_closed"],
                    provider=getattr(self.classifier, "provider_name", "unknown"),
                    latency_ms=latency_ms,
                    frame_sha256=frame_sha256,
                    frame_phash=frame_phash,
                    raw_summary={"error": type(exc).__name__},
                )
            raise

        latency_ms = int((time.monotonic() - t0) * 1000)
        if (
            cls_res.nsfw_score >= self.nsfw_reject_threshold
            or cls_res.violence_score >= self.violence_reject_threshold
        ):
            decision: ModerationDecision = "reject"
        elif max(cls_res.nsfw_score, cls_res.violence_score) >= self.review_threshold:
            decision = "review"
        else:
            decision = "pass"

        return FrameAssessment(
            decision=decision,
            nsfw_score=cls_res.nsfw_score,
            violence_score=cls_res.violence_score,
            labels=cls_res.labels,
            provider=cls_res.provider,
            latency_ms=latency_ms,
            frame_sha256=frame_sha256,
            frame_phash=frame_phash,
            raw_summary=cls_res.raw_summary,
        )


def build_moderation_gateway(settings: Settings) -> ModerationGateway:
    provider = settings.moderation_provider
    if provider == "openai":
        classifier: FrameClassifier = OpenAIModerationClassifier(
            api_key=settings.moderation_api_key,
            timeout_seconds=settings.moderation_timeout_seconds,
        )
    elif provider == "http":
        classifier = HttpWebhookModerationClassifier(
            url=settings.moderation_http_url,
            api_key=settings.moderation_api_key,
            timeout_seconds=settings.moderation_timeout_seconds,
        )
    elif provider == "rekognition":
        classifier = RekognitionModerationClassifier(
            region_name=settings.moderation_aws_region,
        )
    else:
        classifier = StubFrameClassifier()

    return ModerationGateway(
        classifier=classifier,
        nsfw_reject_threshold=settings.moderation_nsfw_reject_threshold,
        violence_reject_threshold=settings.moderation_violence_reject_threshold,
        review_threshold=settings.moderation_review_threshold,
        phash_hamming_threshold=settings.moderation_phash_hamming_threshold,
        fail_closed=settings.moderation_fail_closed,
    )
