# Tier-2 Plugins (`harness_first` Boundary)

This directory is the **Tier-2 extension surface** for `call_center`, managed by
`harness_first` (`PatchPipeline(..., plugins_dir="plugins")` and the runtime
`ExtensionRegistry` / `CapabilityBroker` / `SubprocessSandbox` planned in rung `r6`).

## Tier Boundary

- **Tier 1 (Frozen Core — `src/call_center/`)**: Authentication, 18+ age gate,
  CSAM hash matching, two-party consent, rate limiting, SFU room isolation, and
  PostgreSQL migrations. Changes to Tier 1 only land through `software_factory`
  rungs or `harness_first`'s 3-gate worktree verifier (`RED -> GREEN -> SUITE`)
  plus explicit human `Apply` (`fix(ai-apply)`, reversible via `git revert`).
- **Tier 2 (Live Feature Plugins — `plugins/`)**: Additive, capability-scoped
  extensions (e.g., custom matching scorers, tenant disclosure/greeting hooks,
  webhook payload formatters, custom moderation heuristics). Plugins must have
  zero ambient host authority and pass static egress scanning before activation.
