# RECEIPT — r3: Multi-signal virtual camera and video-injection defenses

## What PASS proves
With the r3 implementation landed, the gate proves affirmative invariants across four distinct spoofing scenarios against clean-hardware controls, all RED-first (5 tests failed on the untouched tree before the fix). (1) Client telemetry ingest: POST /v1/sessions/{id}/camera-telemetry persists a camera_probe_signals row per submission and scores coherence — a clean desktop profile (desktop UA, 2 cameras, coherent touch, matched constraint probe) scores risk 0 with no burst, while a mobile-UA + 0-camera + no-touch + zero-latency-probe profile produces >=3 independent signals (empty_device_list, mobile_ua_zero_cameras, touch_coherence_mismatch, probe_nonresponsive), crosses the burst threshold (50), persists spoof_risk_score >= 50 on the session row, and escalates moderation cadence to burst (1s). (2) Constraint-probe analysis: the analyzer classifies probe_nonresponsive and probe_constraint_mismatch (applied 640x360x5 vs requested 1280x720x30) plus probe_latency_zero_variance for suspiciously constant probe latency, with distinct profiles producing distinct signal sets (DISTINCT-INPUT gate, 3 distinct classifications). (3) Virtual-cam labels (e.g. "OBS Virtual Camera") are treated strictly as a weak signal: risk 10, never burst alone — satisfying the blueprint's label-spoofing caveat and the >=3-independent-signals constraint. (4) Server-side visual detection over moderation_checks.frame_phash: three identical static frames across consecutive periodic checks yield detection "static_frames" with accrued spoof risk and burst escalation; an A-B-A-B-A loop of two provably distinct phashes (>2 Hamming apart, non-zero) yields detection "looping_frames" on consecutive checks, accumulates 25+25=50 risk across the threshold, and logs a 'virtual_cam_spoof' moderation incident (medium, pending_human_review); four varied live frames (FP control) accrue zero risk, zero escalation, and zero incidents. Cross-session scoping is enforced (another session's token gets 403). Full suite: 32 passed (27 pre-existing baseline green by name-exclusion before GREEN, 5 new).

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
................................                                         [100%]
32 passed in 2.47s
```

```bash
.venv/bin/python -m pytest -q -k "r3_"
.....                                                                    [100%]
5 passed, 13 deselected in 0.67s
```

RED-first evidence (before the GREEN commit ced0efecad5ca98faf814a0af27e381dcecb0db7, on the RED commit f774233):
```bash
.venv/bin/python -m pytest -q tests/test_end_to_end.py -k "r3_"
FAILED tests/test_end_to_end.py::test_r3_camera_telemetry_endpoint_scores_coherence_red
FAILED tests/test_end_to_end.py::test_r3_camera_telemetry_analyzer_signal_classification_red
FAILED tests/test_end_to_end.py::test_r3_static_frame_injection_detection_red
FAILED tests/test_end_to_end.py::test_r3_abab_looping_frame_detection_red - A...
FAILED tests/test_end_to_end.py::test_r3_legitimate_varied_frames_no_false_positive
5 failed, 13 deselected in 0.73s
```

Baseline (pre-existing suite, name-excluded per lane rule [4] — no pre-existing failures):
```bash
.venv/bin/python -m pytest -q -k "not r3_"
...........................                                              [100%]
27 passed, 5 deselected in 1.96s
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove resistance against hardware HDMI capture-card injection playing live non-looping video.
- Does not benchmark ML-based synthetic deepfake overlay classification (deferred to Phase 3 GPU models).
- Does not prove client-side telemetry is unforgeable: the analyzer scores what the client reports (enumerate/readable signals only); a fully compromised client can fabricate coherent telemetry — server-side phash static/loop detection is the independent backstop, and it too only observes sampled frames.
- Does not prove detection of loops with period > 4 or high-entropy per-frame re-encodes that defeat the <=2 Hamming static threshold.
- Does not measure false-positive rates on real webcam fleets under motion-poor scenes (e.g. a genuinely still camera pointed at a wall is theoretically static-indistinguishable); burst escalation is deliberately non-punitive (no strike/ban on detection alone) to bound that residual risk.
