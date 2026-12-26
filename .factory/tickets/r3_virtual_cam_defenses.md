# TICKET — r3: Multi-signal virtual camera and video-injection defenses

## Charter
`docs/New Video Chat System Architecture.md` (§4 Defending Against Virtual Cameras and Video Injection, §7 Phase 2: "Implement multi-signal virtual camera defenses (device-list coherence checks, constraint-response timing probes, and server-side static/loop detection)").

## Goal
Combine client media-capability telemetry (device-list/UA coherence and constraint-response probe timing) with server-side visual static-image and looping-frame perceptual hash detection over `moderation_checks` to score virtual-camera spoofing risk and escalate suspicious sessions to burst moderation or cooldown.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `src/call_center/moderation.py`, `src/call_center/app.py`, `static/index.html`, and `migrations/003_join_gate_moderation.sql`.
- stage-1 RED: add failing tests proving:
  1. No endpoint exists to ingest client camera-probe telemetry or compute device/UA coherence anomalies (e.g., mobile UA with 0 cameras, known virtual-cam anomalies, zero-latency/non-responsive constraint probe).
  2. Submitting identical static frames or a short repeating A-B-A-B frame loop across consecutive moderation checks is not detected as a loop/static injection.
- stage-2 GREEN:
  1. Add migration `migrations/005_virtual_cam_signals.sql` (`camera_probe_signals` table + `sessions.spoof_risk_score`).
  2. Implement multi-signal virtual-camera analyzer in `src/call_center/moderation.py`:
     - Browser/hardware coherence checks (UA vs enumerated video inputs, touch/screen consistency, headless/empty device list detection, known virtual-cam label heuristics treated strictly as weak signal).
     - Constraint-response probe analysis (requested vs applied width/height/fps delta and abnormal response latency variance).
     - Server-side static/loop detection over recent `moderation_checks.frame_phash` values for the session/user (detects static frames with Hamming distance <= 2 across N samples and repeating short loops of period 2–4).
  3. Add `POST /v1/sessions/{session_id}/camera-telemetry` endpoint + integrate server-side loop detection into frame evaluation; when `spoof_risk_score` crosses threshold, escalate session moderation cadence to burst and optionally log a moderation incident / reputation penalty.
  4. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests.
- stage-3: write receipt to `.factory/receipts/r3_virtual_cam_defenses.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`).
- Never rely solely on `MediaDeviceInfo.label` (blueprint explicitly notes browser extensions spoof labels); combine >=3 independent signals.
- Keep false-positive impact low on legitimate hardware: single weak signal raises risk/burst cadence rather than instant permanent ban.

## Measured state (do not re-derive)
- `moderation_checks` already persists `frame_sha256` and signed 64-bit `frame_phash` on every check.
- Baseline verify: `.venv/bin/python -m pytest -q` -> `11 passed in 1.46s`.

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r3: Multi-signal virtual camera and video-injection defenses

## What PASS proves
<one paragraph: affirmative invariants observed across >=3 distinct spoofing scenarios (UA/device mismatch, failed constraint probe, static/looping phash sequence) vs clean hardware telemetry>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove resistance against hardware HDMI capture-card injection playing live non-looping video.
- Does not benchmark ML-based synthetic deepfake overlay classification (deferred to Phase 3 GPU models).
