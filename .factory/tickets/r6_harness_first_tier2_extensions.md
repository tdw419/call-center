# TICKET — r6: Runtime Tier-2 extension layer via harness_first (CapabilityBroker + SubprocessSandbox)

## Charter
`docs/New Video Chat System Architecture.md` + `plugins/README.md` (Two-Tier Agentic Harness pattern from `harness_first`: Tier 1 frozen safety/media core, Tier 2 capability-scoped sandboxed feature plugins with SHA-256 staging, explicit admin GO activation, and reversible Journal undo).

## Goal
Embed `harness_first`'s Tier-1/Tier-2 runtime boundary into `call_center` so operators can stage, activate, invoke, and revert sandboxed feature extensions (e.g., custom matchmaking scorers, tenant hooks, webhook/SLO formatters) via admin APIs without granting ambient host authority or modifying Tier-1 safety invariants.

## Stages (probe → RED → GREEN → receipt)
- stage-0 (disruption 0): inspect `plugins/README.md`, `src/call_center/app.py`, `src/call_center/config.py`, and `harness_first`'s `CapabilityBroker`, `ExtensionRegistry`, `SubprocessSandbox`, `ToolSynthesizer`, and `Journal` APIs.
- stage-1 RED: add failing tests in `tests/test_end_to_end.py` proving:
  1. No `/v1/admin/extensions/*` endpoints exist to stage, activate, invoke, revoke, or undo Tier-2 extensions.
  2. An extension attempting ambient authority (`import subprocess`, `import socket`, `open(...)`) is not statically rejected before staging.
  3. An active extension cannot be invoked with a scoped, default-deny capability token and cleanly reverted via journal undo.
- stage-2 GREEN:
  1. Add `harness-first` integration module `src/call_center/extensions.py` wrapping `CapabilityBroker`, `EventLog`, `SubprocessSandbox`, `Journal`, `ExtensionRegistry`, and `ToolSynthesizer`, exposing an explicit allowlist of read-only broker methods (e.g. `session.summary`, `queue.stats`, `slo.snapshot`) with default-deny on everything else.
  2. Wire admin-gated endpoints in `src/call_center/app.py` (all protected by `require_admin`):
     - `POST /v1/admin/extensions/stage` (runs static hygiene/egress scan; stages SHA-256 pinned INERT extension)
     - `POST /v1/admin/extensions/{name}/activate` (explicit GO; verifies SHA-256 pin; journaled)
     - `POST /v1/admin/extensions/{name}/invoke` (executes inside `SubprocessSandbox` with scoped short-lived capability token and reports honest `isolation` level)
     - `POST /v1/admin/extensions/{name}/revoke` and `POST /v1/admin/extensions/undo` (reversible journal rollback)
     - `GET /v1/admin/extensions` (lists staged/active extensions, pins, and audit status)
  3. Keep Tier-1 invariants (age gate, CSAM hash match, two-party consent, SFU room tokens) strictly unreachable from Tier-2 broker methods.
  4. Verify `.venv/bin/python -m pytest -q` passes all existing + new tests.
- stage-3: write receipt to `.factory/receipts/r6_harness_first_tier2_extensions.md`, update `queue_state.json`, commit.

## Constraints
- Lane rules apply (see `.factory/queue_state.json`), including Rule 6 (record an ASK entry in the same commit if adding `harness-first` as an editable/local package in `pyproject.toml` / `.venv`).
- Zero ambient authority: Tier-2 extensions must never receive DB credentials, JWT secrets, LiveKit secrets, or raw filesystem paths outside the extension scratch dir.
- Every sandbox invocation result must surface `SandboxResult.isolation` truthfully.

## Measured state (do not re-derive)
- `Call Center` is already registered in `~/.config/harness_first/projects.json` with `plugins_dir="plugins"` and verified under `WorktreeVerifier` (`landlock_fs_tcp`, `11 passed in 1.53s`).
- `harness_first` has zero third-party runtime dependencies (`dependencies = []` in `harness_first_software/pyproject.toml`).

## Receipt skeleton (first-pass format — fill on landing)
Copy this skeleton to the receipt path at landing; replace every <...> and
delete nothing. The mechanical adjudicator re-runs each fenced command
verbatim and diffs the claimed output — a format failure costs a full
remediation round, so emit this shape on the FIRST attempt.

# RECEIPT — r6: Runtime Tier-2 extension layer via harness_first (CapabilityBroker + SubprocessSandbox)

## What PASS proves
<one paragraph: affirmative invariants observed across static egress rejection of ambient-authority code, inert staging + explicit GO activation, sandboxed capability-scoped invocation reporting honest isolation level, and reversible journal undo>

## Commands and outputs (paired in the same fence)
```bash
.venv/bin/python -m pytest -q
<actual output>
```

## What this does NOT prove (proof-limiting section — required)
- Does not prove hardening against kernel zero-day Landlock/seccomp escapes.
- Does not persist staged extensions across process restarts unless backed by a database/disk store (if in-memory registry is used).
