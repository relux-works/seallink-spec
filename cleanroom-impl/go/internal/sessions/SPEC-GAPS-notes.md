# Bearer Sessions (`bearer-sessions`) — SPEC gaps found by the clean-room Go implementation

Scope: `internal/sessions` (verify_session_open / verify_bearer_session) and the
`bearer_session` / `session_lifecycle` runners (`internal/runner/sessions.go`), v1.0.0-draft.16.

## S-1 (HIGH) Bearer uses can bypass the backing grant's own / row quota accounts

- **Citations:** SPEC-06 §5 item 2 ("It then atomically debits **ONLY the `session.quotas` entries
  belonging to the matched capability** in deterministic per-quota `session -> own -> [row]` order");
  SPEC-06 §5 item 1 (open only requires session ceilings `<=` matching grant quotas plus the
  `required_quotas` entries; it never requires every capability quota to be mirrored).
- **Exposing vectors:** `d10-l1-bearer-reorged-anchor-and-missing-target-refuse` (opens with
  `quotas: []` against a `mail/read` capability carrying a `reads` quota, then admits uses);
  `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit`, `d9-b4-session-use-32-quotas-96-debits-admit`
  (debit counts consistent with either reading).
- **Problem:** a capability quota that the session-open omits is never debited on any
  account. Any number of sequential sessions (each `<= 3600 s`) can therefore exceed the grant's
  `own` ceiling and, for depth-2 grants, the parent row / pool budget (SPEC-06 §3 R8.5).
- **Chosen:** literal text (only mirrored session quotas are debited; `session`, `own`, `row` lines
  per mirrored quota).
- **Patch:** in §5 item 1 add "every quota of every backing capability MUST be present in
  `session.quotas` (same `kind`/`resource`/`unit`/`window`) -> `SESSION_INVALID`", or in item 2
  "additionally debit the `own` (and `row`) account for every quota of the matched capability not
  mirrored in `session.quotas`".

## S-2 (HIGH) Refusal codes of the per-use live §4 re-verification are unspecified

- **Citations:** SPEC-06 §5 item 2 ("MUST re-run live `§4` backing-grant verification ...";
  `SESSION_INVALID` is named only for the token format, `state`/`exp`, omitted `contract_env`, and
  machine clauses); CONFORMANCE.md §1.1 Bearer Sessions row (module refusal `SESSION_INVALID`).
- **Exposing vectors:** `SESSION_INVALID` required for: link.grant rotation `NAME_ROLE_CHANGED`
  (`d10-b2-bearer-after-grant-rotation-refuse`), live/persisted `0x0b` `CRED_ISSUER_CLOSED`
  (`d10-b2-bearer-0x0b-exact-hc-live-and-persisted-refuse`), `GRANT_ROW_STOPPED`
  (`d10-b2-bearer-depth2-stop-coin-spent-refuse`), `GRANT_WINDOW_CLOSED`
  (`d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` use-win-closed,
  `d8-mk-2a-bearer-session-depth2-parent-boundaries`, `d10-h10-bearer-contract-exact-not-after-height-refuse`,
  `d16-bnd-bearer-session-persisted-grant-not-after-unix-exact-eq-refuse`), anchor
  `CHAIN_FRAME_INVALID` / `CHAIN_RECENCY_INVALID` / `CHAIN_TX_CONSTRUCTION`
  (`d10-l1-bearer-0x02-batch-anchor-recheck`, `d10-l1-bearer-anchor-exact-boundaries`,
  `d10-l1-bearer-reorged-anchor-and-missing-target-refuse`, `d16-bnd-session-issuance-anchor-live-exact-boundaries`),
  contract `SEAL_SPENT` (`d9-m7-bearer-session-contract-seal-live-then-spent`). But specific codes are
  required for executor binding (`d16-mut-session-executor-ref-all-refusal-paths`: `GRANT_EXECUTOR_MISMATCH`,
  `MANIFEST_UNAVAILABLE`, `SERVICE_PROVIDER_UNBOUND`, `NAME_NOT_FOUND`; `d13-mk-bearer-session-executor-mismatch-refuse`),
  `CONTRACT_CONFIG_MISMATCH` (`d13-h3-bearer-session-config-sha256-mismatch-refuse`), `WIRE_MEMBER`,
  `INVOKE_CONSTRAINT_FAILED`, `QUOTA_*`, `CHAIN_TIP_STALE` (`d10-l1-bearer-class1-action-4000s-tip-stale`).
  At open the same §4 failures keep their codes (`d7-6b-session-open-closed-grant-refuse` -> `GRANT_CLOSED`,
  `d16-bnd-session-open-*-not-after-unix-exact-eq-refuse` -> `GRANT_WINDOW_CLOSED`).
- **Chosen:** on use, every refusal of §4 Steps 3a-10b (grant wire, durable closures, issuer /
  origin / ward, Step 8 contract, delegation incl. stop coin, height / calendar windows, issuance
  anchor, live seals) -> `SESSION_INVALID`, except `JOURNAL_LOST` / `JOURNAL_FENCED` and
  `CONTRACT_CONFIG_MISMATCH` / `CONTRACT_TERMS_MISMATCH`; chain observation (before lookup), Step 10c
  executor / `executor_ref` binding and everything after keep their codes. Open passes §4 codes through.
- **Patch:** add to §5 item 2: "Any refusal of the re-run §4 Steps 3a-10b (backing chain no longer
  live) MUST be reported as `SESSION_INVALID`; chain-observation, journal-continuity, executor
  binding (Step 10c), argument-schema, Step 11 and quota refusals keep their own codes."

## S-3 (MEDIUM) `session_id` derivation is unspecified

- **Citations:** SPEC-06 §5 item 1 ("mint a fresh `session_id`"); schemas/invocation.schema.json
  `SessionOpen.payload.session_id` (`extend`/`close` must carry it); the open returns only `bearer_token`.
- **Exposing vectors:** `d7-obj-session-open-full-lifecycle-admit` (extend/close),
  `d8-2a-session-use-durable-restart-and-non-widening-extend` (extend-widen-refuse),
  `d9-m7-bearer-session-close-by-issuer-and-auto-token-admit` (issuer-close): the signed extend/close
  objects embed `session_id = SHA256(JCS(open.payload))` (object_id of the open, SPEC-01).
- **Chosen:** `session_id = object_id(seallink-session-open/1 with op = "open")`.
- **Patch:** "`session_id` = `object_id` of the `op = "open"` `seallink-session-open/1` (SPEC-01 §5)."

## S-4 (MEDIUM) Open-time refusal code and order for quota ceilings and `exp` vs. `not_after_unix`

- **Citations:** SPEC-06 §5 item 1 (one parenthetical "... `<=` the backing grant's matching quota,
  AND every `required_quotas` entry ... `-> QUOTA_EXCEEDED`)"; "`exp <= not_after_unix` ...
  (`SESSION_INVALID`)" is listed before "Executor MUST run the complete §4 ...").
- **Exposing vectors:** ceiling `>` grant -> `SESSION_INVALID` (`d7-obj-session-open-full-lifecycle-admit`
  over-quota-refuse); missing `required_quotas` -> `QUOTA_EXCEEDED`
  (`d13-h3-session-open-mail-send-missing-required-quota-refuse`); `now == not_after_unix` (grant,
  contract, framework) -> `GRANT_WINDOW_CLOSED`, not `SESSION_INVALID`
  (`d16-bnd-session-open-{grant,contract,framework}-not-after-unix-exact-eq-refuse`) vs.
  `exp > not_after_unix` -> `SESSION_INVALID` (`d16-h04-session-open-exp-exceeds-grant-not-after-unix-refuse`).
  The contract / framework calendar check is §4 Step 12 (not part of the "§4 backing-grant chain").
- **Chosen:** ceiling -> `SESSION_INVALID`, `required_quotas` -> `QUOTA_EXCEEDED`; §4 chain + Step-12
  calendar recheck (`GRANT_WINDOW_CLOSED`) before the `exp <= not_after_unix` rule.
- **Patch:** split the sentence: "ceiling `>` grant quota -> `SESSION_INVALID`; missing `required_quotas`
  -> `QUOTA_EXCEEDED`", and "the `exp` bounds are evaluated after the §4 admission including the Step 12
  calendar recheck of leaf / root / contract / framework (`GRANT_WINDOW_CLOSED`)".

## S-5 (MEDIUM) Use-time Step 8 contract scope (assents) is undefined

- **Citations:** SPEC-06 §4 Step 8 / SPEC-05 §2.2 (bound contract verified with party assents);
  SPEC-06 §5 item 2 contract bullet (lists `contract_env`, live `contract_seal`, windows,
  `disclosed_clauses`, `runtime_config_sha256`, `framework_contract_env` — no assents);
  vectors/RUNNERS.md §4.6 `bearer_session` inputs (no assent input).
- **Exposing vectors:** `d9-m7-bearer-session-contract-seal-live-then-spent`, `d10-h10-bearer-missing-contract-and-expired-window-refuse`,
  `d13-h3-bearer-session-config-sha256-mismatch-refuse` (admit steps would fail `CONTRACT_ASSENT_INVALID`
  under a full Step 8).
- **Chosen:** open runs the full Step 8 (assents from the bundle); each use runs exactly the §5 item 2
  contract list.
- **Patch:** "Party assents are verified at `open` / `extend`; per-use contract verification is limited
  to the checks listed here."

## S-6 (LOW) Unstated session details resolved from vectors

- **Open replay** (`d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` replay-open ->
  `INVOKE_REPLAY`): SPEC-06 §5 never states single-use `nonce` semantics for session-open. Chosen:
  nonce single-use across `session-state` entries (and invocation nonces). Patch: add "a reused
  session-open `nonce` -> `INVOKE_REPLAY`".
- **Missing / non-object `action`/`target`/`arguments`** -> `SESSION_INVALID`
  (`d10-h9-bearer-args-schema-and-seconds-clock-regression-refuse` non-dict-args — its note says
  `INVOKE_CONSTRAINT_FAILED`; `d10-h9-bearer-mail-read-missing-and-bad-meta-refuse`,
  `d10-l1-bearer-reorged-anchor-and-missing-target-refuse`). §5 item 2 says "mandatory" with no code.
- **Session quota with no matching grant quota:** §5 item 1 is vacuous; chosen `SESSION_INVALID`
  (it could never be debited).
- **`session` account `blocks:N` bucket anchor:** registry/constraints.json `quota_windows` names only
  `own` (leaf `not_before_height`) and `row` (parent). Chosen: leaf `not_before_height`.
- **Open risk class:** no action exists at open; chosen Class 1 (strictest).
- **`close` scope:** chosen: full §4 re-run (needed to authenticate the issuer via the current
  `link.grant`), recipient or non-ward root issuer signature.
- **`proof_path` not persisted:** §5 item 2 re-verifies the anchor only "when `proof_path` was
  persisted"; the shared `exec.VerifyBacking` cannot skip the anchor, so such sessions fail closed
  (`SESSION_INVALID`).
- **Runner `journal.sessions` dict** (RUNNERS.md §4.6 undefined): keyed by `token_sha256` with
  `closed` / `exp` (`bnd-bearer-session-*`), unlike `session-state` bodies (`op` / `expires_at`).
  Both accepted.

## S-7 (LOW) Vector coverage: cases that cannot reach their stated property

A spec-faithful verifier refuses these for an unrelated, earlier reason (still the expected code):
`bnd-bearer-session-now-eq-exp-refuse`, `bnd-bearer-session-closed-only-refuse`,
`bnd-bearer-session-wrong-slot-only-refuse`, `branch-bearer-session-grant-closed` (tokens `sl_tok_*`
fail the M-16 64-hex gate first); `d8-mk-2a-bearer-session-parent-na-exact-boundary` (child signed by a
key other than `parent.delegate.key` and child `not_after_height` 760010 > parent 760000 — Step 9
`WIRE_SIGNATURE` precedes the Step 10 window); `d15-bearer-session-parent-not-after-unix-exact-boundary`
(child omits `not_after_unix` while the parent carries one -> Step 9 `GRANT_CHILD_WIDER`). Patch:
regenerate with 64-hex tokens and delegation-valid children.
