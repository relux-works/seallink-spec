# Spec gaps — Bearer Sessions (`bearer_session`, `session_lifecycle`; SPEC-06 §5, module `bearer-sessions`)

Work stream: `src/sessions.rs`, `src/runners/sessions_r.rs`. Status: `bearer_session` 13/13 security +
2/2 matrix, `session_lifecycle` 48/48. Entry format: **Where** · **Vectors** · **Problem** · **Chosen** ·
**Patch**. Severity is the integrator's ranking.

- **SS-01 (HIGH) — Which in-session failures collapse to `SESSION_INVALID`.**
  Where: SPEC-06 §5 item 2 ("MUST re-run live §4 backing-grant verification") names the checks but not
  their refusal codes inside a session. Vectors: `branch-bearer-session-grant-closed` (durable grant
  closure -> `SESSION_INVALID`, not `GRANT_CLOSED`), `d10-b2-bearer-after-grant-rotation-refuse`,
  `d10-b2-bearer-0x0b-exact-hc-live-and-persisted-refuse`, `d10-b2-bearer-depth2-stop-coin-spent-refuse`,
  `d8-mk-2a-bearer-session-parent-na-exact-boundary`, `d15-bearer-session-parent-not-after-unix-exact-boundary`,
  `d16-bnd-session-issuance-anchor-live-exact-boundaries` (all `SESSION_INVALID`) versus
  `d16-mut-session-executor-ref-all-refusal-paths` (`GRANT_EXECUTOR_MISMATCH`, `MANIFEST_UNAVAILABLE`,
  `SERVICE_PROVIDER_UNBOUND`, `NAME_NOT_FOUND` keep their codes), `d13-mk-bearer-session-missing-required-quota-refuse`
  (`QUOTA_EXCEEDED`), `d13-h3-bearer-session-config-sha256-mismatch-refuse` (`CONTRACT_CONFIG_MISMATCH`),
  `d10-h9-bearer-args-schema-...` (`WIRE_MEMBER`, `INVOKE_CONSTRAINT_FAILED`).
  Chosen: closures, issuer role / `0x0b` / origin status, row / stop coin, height and calendar windows,
  issuance anchors, revocation seals and contract seals / windows -> `SESSION_INVALID` (journal faults keep
  `JOURNAL_*`); executor / provider binding, action, text ban, target authority, argument schema, `where`,
  quotas and runtime configuration keep their own codes.
  Patch: SPEC-06 §5 item 2: "Any failure of the live backing-grant re-verification (closures, issuer, origin,
  windows, anchors, seals, contract seals) refuses `SESSION_INVALID`; executor binding, action, target, argument,
  constraint, quota and configuration checks refuse with their own codes."
- **SS-02 (MEDIUM) — `proof_path` grant absent from the open bundle.**
  Where: SPEC-06 §5 item 1 / §4 Step 3a. Vector: `d8-mk-2a-session-open-missing-grant` (`SESSION_INVALID`)
  while the invocation pipeline refuses the same defect `WIRE_MEMBER` (`branch-inv-missing-grant-in-bundle`).
  Chosen: `SESSION_INVALID` on `session-open`. Patch: name the code in §5 item 1 or align with Step 3a.
- **SS-03 (MEDIUM) — Missing mandatory transport fields.**
  Where: SPEC-06 §5 item 2 ("plus mandatory `(action, target, arguments)`"), no code.
  Vectors: `d10-l1-bearer-reorged-anchor-and-missing-target-refuse`, `d10-h9-bearer-mail-read-missing-and-bad-meta-refuse`.
  Chosen: absent `action` / `target` / non-object `arguments` -> `SESSION_INVALID`; a present but
  schema-invalid `arguments` -> `WIRE_MEMBER`. Patch: state both codes.
- **SS-04 (HIGH) — `journal.sessions` seed (extends G-018).**
  Vectors: every `bearer_session` case. Keys observed: map keyed by `SHA256(UTF8(token))` hex with values
  `{closed, exp, grant_id, slot_binding, quotas?, session_id?, token_sha256?, proof_path?, root_recent_height?}`
  — none of which matches the `session-state` JournalEntry body (`op`, `expires_at`, `recorded_at`, ...).
  Chosen: both shapes are folded into one derived session record. Patch: seed sessions only through
  `initial_entries` of `session-state` bodies.
- **SS-05 (LOW) — Deterministic bearer tokens in `session_lifecycle`.**
  Where: RUNNERS.md §4.6 (`__FROM_OPEN__` capture). The step inputs `bearer_token` / `expect_bearer_token`
  are undefined; they inject / assert the "32-byte CSPRNG" token, which SPEC-06 §5 requires to be fresh.
  Chosen: `bearer_token` replaces the CSPRNG output for that `open` (so later steps' `"__FROM_OPEN__"`
  is deterministic); `expect_bearer_token: true` asserts that a well-formed 64-lowercase-hex token was
  returned. Patch: define the injection hook as test-only in RUNNERS.md.
- **SS-06 (LOW) — Debit order with several quotas.**
  Where: SPEC-06 §5 item 2 ("deterministic per-quota `session -> own -> [row]` order").
  Vectors: `d9-b4-session-use-32-quotas-96-debits-admit`, `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit`.
  Chosen: quotas in signed capability order, each emitting `session`, then `own`, then `row`; a capability
  quota without a matching session quota emits no `session` line. Patch: spell out the iteration and the
  no-session-quota case.
