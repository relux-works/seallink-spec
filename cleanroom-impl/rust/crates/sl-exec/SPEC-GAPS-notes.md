# sl-exec: SPEC gaps (SealLink v1.0.0-draft.16)

Each entry: id, citation (with a short verbatim quote), exposing vectors, the interpretation this
implementation chose (marked `// SPEC-GAP <id>` in code), and a minimal spec patch. `EXEC-*` gaps
live in `crates/sl-exec`, `CONF-EX-*` gaps in `crates/sl-conform/src/runners/{exec,sessions}.rs`.

## EXEC-G1: precedence of local action profiles over the registry
- **Spec:** SPEC-06 §4 Step 11b: "Action registered in `registry/actions.json` (or explicit local extension config)".
- **Vectors:** `d8-mk-2a-session-open-non-bearer-action`, `d8-mk-2a-session-open-requires-contract`, `d16-mut-quota-non-integer-arg-fail-closed-refuse`, `d8-mk-2a-bearer-session-depth2-parent-boundaries`.
- **Interpretation:** `executor_cfg.action_profiles[action]` (same members as a registry entry) is used when present, else the registry entry; a local `target_regex` is accepted as the target grammar.
- **Patch:** "A local extension profile uses the `registry/actions.json` entry shape and takes precedence over the registry entry for the same action."

## EXEC-G2: a non-root grant at `proof_path[0]`
- **Spec:** SPEC-06 §4 Step 9: "parent delegation rights & depth `<= 2` (`GRANT_NOT_DELEGABLE`)"; but Step 7a already needs `root_grant.issuer`.
- **Vectors:** `d7-root-grant-missing-issuer-refuse`, `d8-mk-2a-session-open-child-at-root`.
- **Interpretation:** right after Step 3a, `proof_path[0]` must carry `issuer`, else `GRANT_NOT_DELEGABLE`; the remaining Step 9 rights checks stay at Step 9.
- **Patch:** add to Step 3a: "`proof_path[0]` MUST be a root grant (`GRANT_NOT_DELEGABLE`)".

## EXEC-G3: Step 7a order of `0x0b` vs continuity, and when role closures may be written
- **Spec:** SPEC-06 §4 Step 7a: "check canonical `link.grant` policy hash continuity (`NAME_ROLE_CHANGED`, authenticating `root_grant`'s signature against historical `link.grant` before writing any durable role closure), verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`)".
- **Vectors:** `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed`, `d10-l1-mempool-role-rotation-refuse`.
- **Interpretation:** the `0x0b` check runs before continuity (as 6c "`CRED_ISSUER_CLOSED` before `NAME_ROLE_CHANGED`"). A closure is written only if `signatures.policy == issuer.role_policy` and that policy is the `link.grant` pin in effect at the `recent_block` height.
- **Patch:** list `0x0b` first in 7a, and define "authenticated" as the policy equality above.

## EXEC-G4: R8.5 `root_cap(q)`
- **Spec:** SPEC-06 §3 item 3: "`pool_max(q) <= root_cap(q)` whenever the parent root grant itself carries a matching quota `q`" (`root_cap` is not defined).
- **Vectors:** `branch-delegation-r85`.
- **Interpretation:** `root_cap(q)` is the sum of `int(max)` over the root capabilities carrying `q` (same convention as `cap(g, q)`). If several `pools` entries share a tuple, the first one counts.
- **Patch:** "`root_cap(q)` = sum over root capabilities sharing `q` of `int(max)`; `pools` tuples MUST be distinct".

## EXEC-G5: where the child's linkage spend is checked
- **Spec:** SPEC-06 §4 Step 9: "R8.6 disjointness & ordinal row coin spend on `0x01` alongside child's own `(child_seal_txid, child_seal_vout + 1)` (`GRANT_ROW_INVALID` / `CHAIN_TX_CONSTRUCTION`)".
- **Vectors:** `bnd-delegation-same-action-wrong-target-refuse` and `bnd-delegation-child-not-before-earlier-than-root-refuse` expect `GRANT_CHILD_WIDER` although their child anchor lacks the child linkage; `d8-r3-b1-child-0x01-missing-seal-linkage-refuse` expects `CHAIN_TX_CONSTRUCTION`.
- **Interpretation (both readings):** the text puts the linkage check in Step 9, but the vectors need it after narrowing. Step 9 checks only the row-coin spend (`GRANT_ROW_INVALID`, also when the child anchor is unavailable). The child linkage is checked with Profile `W` at Step 10c (`CHAIN_TX_CONSTRUCTION`).
- **Patch:** move "alongside child's own `(child_seal_txid, child_seal_vout + 1)`" from Step 9 to Step 10c.

## EXEC-G6: `issuer_name_expiry_at_issuance`
- **Spec:** SPEC-06 §1.4: "`not_after_height <= issuer_name_expiry_at_issuance` for sealed grants".
- **Vectors:** `d7-bnd-b09-grant-not-after-eq-issuer-expiry-at-issuance-admit`, `d7-bnd-b09-grant-not-after-gt-issuer-expiry-at-issuance-refuse`.
- **Interpretation:** take the root issuer's latest confirmed update at height `<= h_anchor` (the issuance anchor height); expiry = `h_update + D` (`D = 36000` on main). It applies to every sealed grant of the chain, through the root issuer. The anchor height is read from the presented issuance tx before Step 10c verifies it.
- **Patch:** add "`issuer_name_expiry_at_issuance = h(last issuer update <= h_anchor) + D`".

## EXEC-G7: Profile `W` on `T` with unreported inputs; unconfirmed `T`
- **Spec:** SPEC-02 §5.1: "**Every input** of a seal-creation transaction `T` and an anchoring transaction `A` MUST be non-empty and native SegWit v0"; SPEC-06 Step 10c orders `W` before the seal state.
- **Vectors:** refusal matrix `SEAL_UNAVAILABLE` (`T` unconfirmed, expects `SEAL_UNAVAILABLE`, not `CHAIN_TX_CONSTRUCTION`); `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` (the child `T` reports no inputs).
- **Interpretation:** `W(T)` covers `T`'s reported inputs (none reported means nothing to check). If `T` is unknown or unconfirmed, `W(T)` and linkage are skipped, so the seal evaluation refuses `SEAL_UNAVAILABLE`. `A` must report at least one input.
- **Patch:** "If `T` is not confirmed on the active chain, Step 10c refuses `SEAL_UNAVAILABLE` (seal state) before construction checks".

## EXEC-G8: subject of the `SEAL_SPENT` closure of a grant seal; single-use without an invocation
- **Spec:** SPEC-02 §6.1: "Durably write permanent `closure` entry ... BEFORE returning refusal"; PROFILE-mail §6 / trace-01: "mempool seal spend -> `SEAL_SPENT` -> `GRANT_CLOSED`".
- **Vectors:** refusal matrix `GRANT_CLOSED` (closure `{subject_kind: grant}` with cause `SEAL_SPENT`), `trace-01-mail-offline-revoke`.
- **Interpretation:** a revoked grant seal (revocable, or a closing single-use spend) writes `ClosureSubject{subject_kind: "grant", subject_id: grant_id}` with cause `SEAL_SPENT`, so later admissions refuse `GRANT_CLOSED` at 6a. Evaluating a single-use seal with no invocation context refuses `SEAL_UNAVAILABLE`.
- **Patch:** "the closure subject of a spent grant seal is the grant (`subject_kind = "grant"`)".

## EXEC-G9: are manifest heads journaled during admission?
- **Spec:** SPEC-03 §3.2: "Verifiers journal `(seq, manifest_sha256, anchoring_txid)` for the manifest".
- **Vectors:** `d9-b2-crossed-order-settlements-golden-order-admit` (golden head commitment and `expect_total_entries = 2` after admission + commit of a mailbox / station grant), `d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay` (2 entries).
- **Interpretation:** admission checks manifests against journaled heads (`MANIFEST_ROLLBACK`) but appends no `manifest-head` entry (`RECORD_MANIFEST_HEADS = false`).
- **Patch:** state which entry points record heads (e.g. explicit manifest refresh only).

## EXEC-G10: holder manifest unavailable at Step 11d (concrete executor)
- **Spec:** PROFILE-mail §4: "binds this provider's exact `NamePin` for `("mail", <label>)` (`SERVICE_PROVIDER_UNBOUND` if missing or mismatched)"; Step 10d lists `MANIFEST_UNAVAILABLE` for `executor_ref`.
- **Vectors:** `d8-g7-08-concrete-mail-missing-holder-manifest-refuse`, `d10-m7-mailbox-missing-executor-pin-refuse`.
- **Interpretation:** at Step 11d `MANIFEST_UNAVAILABLE` maps to `SERVICE_PROVIDER_UNBOUND`, while `MANIFEST_MISMATCH` / `MANIFEST_ROLLBACK` keep their codes. `executor_cfg.pin` must be a structured `NamePin` naming this executor.
- **Patch:** "At Step 11d an unavailable holder manifest refuses `SERVICE_PROVIDER_UNBOUND`".

## EXEC-G11: quota debit arguments and unknown kinds
- **Spec:** SPEC-06 §2.2 item 1: "failing closed with `QUOTA_EXCEEDED` if the required argument is absent"; `registry/constraints.json` reserve formulas use `parse_uint64_str(...)`.
- **Vectors:** `d16-mut-quota-non-integer-arg-fail-closed-refuse`, `d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse`, `d16-mut-quota-tokens-missing-max-tokens-refuse`, `d16-mut-quota-coins-missing-amount-refuse`.
- **Interpretation:** a debit argument is a canonical `uint64_str` or a `uint53` integer; anything else, and any quota kind without a registered reserve formula, fails closed with `QUOTA_EXCEEDED`.
- **Patch:** "non-integer debit arguments and kinds without a reserve formula refuse `QUOTA_EXCEEDED`".

## EXEC-G12: chain pin of the invocation itself
- **Spec:** SPEC-06 §4 Step 4b: "Registered `LedgerBindingProfile` & chain/genesis pin -> `CHAIN_MISMATCH`".
- **Vectors:** `d7-inv-chain-mismatch-refuse`.
- **Interpretation:** Step 4b also requires `(network, genesis)` of the invocation (and again of the chain's grants / contracts) to equal the pinned chain.
- **Patch:** "4b includes the `(network, genesis)` of every presented signed object".

## EXEC-G13: journal partition mismatch at Step 5
- **Spec:** SPEC-06 §4 Step 5: "`(network, genesis)` partition & `journal_id` match (`JOURNAL_LOST`)"; §6 item 1: "MUST refuse cross-chain reuse with `CHAIN_MISMATCH` / `JOURNAL_LOST`".
- **Vectors:** `d16-b09-journal-cross-chain-genesis-mismatch` (expects `CHAIN_MISMATCH`).
- **Interpretation (both readings):** Step 5 text says `JOURNAL_LOST`, the vector says `CHAIN_MISMATCH`. A partition mismatch refuses `CHAIN_MISMATCH` (`FencedJournal::check_partition`), and `journal_id` / witness failures refuse `JOURNAL_LOST`.
- **Patch:** Step 5: "partition mismatch -> `CHAIN_MISMATCH`".

## EXEC-G14: unregistered host error inside `append`
- **Spec:** none (RUNNERS.md §4.6 `invocation`: "`write_race` CAS fault injection").
- **Vectors:** `d8-mk-write-race-value-error-wire-size`.
- **Interpretation:** an unregistered host error raised inside the reservation append fails closed with `WIRE_SIZE`.
- **Patch:** register the fail-closed code for host storage errors.

## EXEC-G15: `pre_effect_recheck` on a static snapshot
- **Spec:** SPEC-06 §4 Step 12: "Execute closed-bracket `pre_effect_recheck` (`SPEC-02 §4` -> ...)"; SPEC-02 §4 item 5.
- **Vectors:** `d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse`, `d16-h13-*`, `d7-r1b-closed-bracket-unified-clock-advances-past-exp-refuse`, `d16-bnd-rebracket-future-bound-exact-600-admit` (most vectors carry no `rebracket_tip`).
- **Interpretation:** with `chain.rebracket_tip` present, `check_rebracket` runs and its clock becomes `decision_now`. Without it, the recheck observed nothing new, so `decision_now = now`.
- **Patch:** "a snapshot without `rebracket_tip` represents a recheck identical to the initial observation".

## EXEC-G16: session-open with a `proof_path` grant missing from the bundle
- **Spec:** SPEC-06 §5 item 1 ("run the complete §4 backing-grant chain admission"), §4 Step 3a (`WIRE_MEMBER`).
- **Vectors:** `d8-mk-2a-session-open-missing-grant` (expects `SESSION_INVALID`).
- **Interpretation:** for session-open, a missing backing grant refuses `SESSION_INVALID`.
- **Patch:** "session-open: missing backing grant -> `SESSION_INVALID`".

## EXEC-G17: refusal codes of the live per-use backing-grant re-verification
- **Spec:** SPEC-06 §5 item 2: "**MUST re-run live `§4` backing-grant verification** against the current `grant_env`".
- **Vectors:** (`session_lifecycle`) `d7-bnd-6b-*` use-win-closed, `d8-mk-2a-bearer-session-depth2-parent-boundaries`, `d10-b2-*`, `d10-l1-*`, `d12-h5-*`, `d15-session-use-*`, `d16-bnd-session-*`; (`bearer_session`) `branch-bearer-session-grant-closed`, `d8-mk-2a-bearer-session-parent-na-exact-boundary`, `d15-bearer-session-parent-not-after-unix-exact-boundary`; versus `d16-mut-session-executor-ref-all-refusal-paths`, `d13-mk-bearer-session-*`, `d10-l1-bearer-class1-action-4000s-tip-stale`.
- **Interpretation:** liveness failures of Steps 6–10c refuse `SESSION_INVALID`. These include wire of the presented live envelopes, closures, issuer rotation, `0x0b`, windows, anchors / recency / `W`, seals, stop coins, contract seals, a missing `contract_env` / `parent_grant_env` / `grant_env`, and a moved `root_recent_height`. Chain observation, Step 10d executor binding, argument schema (`WIRE_MEMBER`), constraints (`INVOKE_CONSTRAINT_FAILED`), runtime config (`CONTRACT_CONFIG_MISMATCH`) and quotas keep their codes. Without a persisted `proof_path`, issuance anchors are not re-verified.
- **Patch:** add a code-mapping table to §5 item 2.

## EXEC-G18: Step 3a covers every presented grant and contract, including their chain pins
- **Spec:** SPEC-06 §4 Step 3a: "Wire pipeline on presented grant(s), optional contract(s), and optional manifest(s) -> `WIRE_*` / `ACTION_UNSUPPORTED`".
- **Vectors:** `d7-grant-chain-mismatch-refuse` (the altered-genesis bundle grant has a different id than `proof_path`; expects `CHAIN_MISMATCH`, not `WIRE_MEMBER`), `branch-inv-missing-grant-in-bundle` (no grant: `WIRE_MEMBER`), `d7-contract-chain-mismatch-refuse`, `d7-fw-chain-mismatch-refuse`.
- **Interpretation:** every `bundle.grants[]`, `contract` and `framework_contract` passes wire plus a `(network, genesis)` pin check (`CHAIN_MISMATCH`). Manifests get the wire check. Only then is `proof_path` resolved by `id(seallink-grant/1)` (`WIRE_MEMBER`).
- **Patch:** "3a: ... and each presented object's `(network, genesis)` (`CHAIN_MISMATCH`), before resolving `proof_path`".

## EXEC-G19: Step 7a / 7b order for origin-certified issuers
- **Spec:** SPEC-06 §4 Step 7a: "For autonomous issuers: check canonical `link.grant` ..."; Step 7b follows.
- **Vectors:** `d7-b03-ward-plain-grant-no-guardian-context-refuse` (ward without `link.grant`: `WARD_AUTONOMOUS_FORBIDDEN`, not `NAME_ROLE_CHANGED`), `d11-mut-grant-unresolved-0x13-without-origin-incomplete`.
- **Interpretation:** whether an issuer is autonomous is decided by 7b, so for an origin-certified issuer 7b runs first and the `link.grant` checks follow only if it is autonomous (State 4). A non-certified issuer runs the 7a role checks, then 7b (a guardian-quorum envelope on it refuses `WIRE_SIGNATURE`, `d7-b02-autonomous-issuer-foreign-ward-bundle-refuse`).
- **Patch:** "7a role checks apply after 7b classifies the issuer as autonomous".

## EXEC-G20: `mail/read` server-side keys vs signed arguments
- **Spec:** PROFILE-mail §4.1: "the provider MUST load `actual_message_meta` ... and verify the actual stored message's folder, `From` domain, and byte length satisfy every `where` predicate"; SPEC-06 §2.1: "evaluate every `where` predicate ... against `payload.arguments`".
- **Vectors:** `d10-h15-mail-read-exact-max-bytes-admit` (`max_bytes` / `sender_domain` absent from arguments: admit), refusal matrix `INVOKE_CONSTRAINT_FAILED` (`arguments.folder` violates `where.folder`, metadata matches: refuse).
- **Interpretation:** `folder`, `sender_domain` and `max_bytes` are always checked against `actual_message_meta` (`folder`, `sender_domain`, `size_bytes`). A server key is also checked against the arguments when the argument is supplied, and skipped there when omitted.
- **Patch:** spell out this rule in PROFILE-mail §4.1.

## EXEC-G21: the minted `session_id`
- **Spec:** SPEC-06 §5 item 1: "mint a fresh `session_id`".
- **Vectors:** every extend / close step of `session_lifecycle` (e.g. `d7-obj-session-open-full-lifecycle-admit`).
- **Interpretation:** `session_id = id(seallink-session-open/1)` of the `open` request.
- **Patch:** "`session_id = SHA256(JCS(open.payload))`".

## EXEC-G22: session `exp` lower bound
- **Spec:** SPEC-06 §5 item 1: "`exp <= now + 3600` AND `exp <= not_after_unix` ... (`SESSION_INVALID`)".
- **Vectors:** `d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` (steps `exp-eq-now`, `exp-3601`).
- **Interpretation:** `now < exp <= now + 3600` (`SESSION_INVALID`). The §4 calendar checks run first (`GRANT_WINDOW_CLOSED`, `d16-bnd-session-open-*`).
- **Patch:** "`now < exp <= now + 3600`".

## EXEC-G23: risk class of a session-open
- **Spec:** SPEC-06 §5 item 1 (complete §4 admission, whose Step 4f needs an action risk class).
- **Vectors:** `session_lifecycle` opens (no failing vector discriminates).
- **Interpretation:** the strictest (lowest) class among the backing grant's capability actions.
- **Patch:** state it.

## EXEC-G24: unknown `actual_quota_usage` keys
- **Spec:** SPEC-06 §2.2 item 3: "Pass 0 (structural 1-to-1 key pairing -> `WIRE_MEMBER`), Pass 1 (... out-of-range `actual_quota_usage`), Pass 2 (exact arithmetic & meter conservation -> `WIRE_MEMBER`)".
- **Vectors:** `d10-l12-extra-actual-quota-usage-key-wire-member`, `d10-m2-mixed-defect-receipt-overrun-beats-wire-member`.
- **Interpretation:** a metered key that is not reserved is a Pass-0 structural defect (`WIRE_MEMBER`). Meter mismatch is Pass 2, and own/row settled disagreement on one quota is Pass 2.
- **Patch:** list `actual_quota_usage` keys under Pass 0.

## EXEC-G25: refusal code of an unusable `required_act` notary act
- **Spec:** SPEC-06 §4 Step 9: "optional notary act (propagating `notary_log_ctx` -> `NOTARY_REQUIRED` / `LOG_COMPROMISED` / `LOG_ENTRY_REVOKED`)"; SPEC-05 §5 item 3 lists the act's own verification codes (`WIRE_*`, `CRED_ANCHOR_MISSING`, ...).
- **Vectors:** `d7-b04-required-act-junk-object-refuse` (`{}`), `d7-b04-required-act-string-refuse`, `d7-b04-required-act-wrong-child-refuse`, `d7-b04-required-act-missing-notary-act-refuse` (all `NOTARY_REQUIRED`), `d7-b04-revoked-notary-act-0x05-refuse` (`CRED_REVOKED_FOR_CAUSE`).
- **Interpretation:** under `required_act`, a missing, non-object or unverifiable act refuses `NOTARY_REQUIRED` (incl. its wire / anchor / signer failures). `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED` and `LOG_ENTRY_REVOKED` propagate.
- **Patch:** "Any failure of the presented act other than revocation / log status refuses `NOTARY_REQUIRED`".

## EXEC-G26: named recipient whose name carries no `m` pin
- **Spec:** SPEC-06 §4 Step 11a: "verify chain-anchored `recipient_manifest` + `recipient_auth_proof` (... -> `MANIFEST_UNAVAILABLE` / `MANIFEST_MISMATCH` / `AUTH_KEY_UNPINNED` / ...)"; SPEC-03 §4: "Missing bytes refuse `MANIFEST_UNAVAILABLE`".
- **Vectors:** `branch-recipient-name-missing-request-key`, `branch-inv-recipient-name-no-nostr` (a `recipient_manifest` is presented, the name has no `m`: `MANIFEST_UNAVAILABLE`).
- **Interpretation:** with no confirmed `m` pin there is no chain-anchored manifest, so Step 11a refuses `MANIFEST_UNAVAILABLE` before `sl_identity::verify_set_entry`. That function reports `MANIFEST_MISMATCH` for a presented manifest without a pin (its IDEN-G3).
- **Patch:** "a presented manifest for a name without `m` refuses `MANIFEST_UNAVAILABLE`".

## EXEC-G27: Step 7a order of the signature-policy binding vs continuity
- **Spec:** SPEC-06 §4 Step 7a: "check canonical `link.grant` policy hash continuity (`NAME_ROLE_CHANGED`, authenticating `root_grant`'s signature against historical `link.grant` before writing any durable role closure), verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`), and verify `issuer.role_policy` matches `link.grant` and equals `root_grant.signatures.policy` (`WIRE_SIGNATURE`)". The text orders authentication before closure *writes*, not before the continuity *refusal*.
- **Vectors:** `d10-h4-auth-before-close-and-policy-scoped-successor-survival` step `forged-zero-closures` (signed under a policy other than `issuer.role_policy`, old `recent_block`, `link.grant` rotated since; expects `WIRE_SIGNATURE` with zero entries / closures). Its step `authentic-old-closes-policy-a` expects `NAME_ROLE_CHANGED` plus a policy-scoped closure.
- **Interpretation:** `root.signatures.policy == issuer.role_policy` is checked first in 7a part 2 (`WIRE_SIGNATURE`), before `0x0b` and continuity. An authentic grant then follows the EXEC-G3 order. A rotation of an authentic grant writes its closure only if `issuer.role_policy` was the `link.grant` pin in effect at `recent_block`.
- **Patch:** 7a: "first require `root_grant.signatures.policy == issuer.role_policy` (`WIRE_SIGNATURE`); then `0x0b`; then continuity; then `issuer.role_policy` vs `link.grant`".

## CONF-EX-G1: `external_witness` / `write_token` inputs
- **Spec:** RUNNERS.md §4.6 `invocation` (optional `external_witness`, `write_token`; no shape given).
- **Vectors:** `d8-mk-append-journal-fenced`, `d8-mk-append-journal-lost`, `d8-mk-write-race-*`.
- **Interpretation:** `external_witness = {journal_id, pos, commitment, active_write_token}` replaces the snapshot's witness head, and the executor holds the active token iff `active_write_token == write_token` (default 1). `write_race`: `fence` fences the shared witness, `drift` advances the witness head, and `value_err` raises a host error, all right before the reservation append.
- **Patch:** document the shapes in RUNNERS.md §4.6.

## CONF-EX-G2: top-level verdict of `two_phase_commit` / `commit_edge`
- **Spec:** RUNNERS.md §4: "each sub-step asserts its own `(want_verdict, want_refusal)` and the top-level verdict is `"ADMIT"` iff all sub-steps and post-conditions pass".
- **Vectors:** `d7-r1a-retry-while-unsettled-returns-uncertain` (`UNCERTAIN`), `d7-b07-missing-receipt-blob-on-restart-refuses-replay`, `d7-r1a-commit-result-*`, `d8-*` / `d9-m3-*` commit edges (`REFUSE`).
- **Interpretation (both readings):** these runners have no per-step wants on their main sequence, and the vectors expect the sequence's first non-`ADMIT` outcome. The verdict is that first outcome (or `ADMIT`), and explicit sub-step wants (`extra_commits`, `admit_replay_after_p2`) are asserted.
- **Patch:** RUNNERS.md: "for `two_phase_commit` / `commit_edge` the verdict is the first non-`ADMIT` outcome of the main sequence".

## CONF-EX-G3: `commit_edge` evaluation order
- **Spec:** RUNNERS.md §4.6 `commit_edge` (inputs listed, order not given).
- **Vectors:** `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile` (`expect_total_entries = 2` while `extra_commits` later reach pos 3), `d10-m4-uncertain-admit-replay-returns-uncertain-then-reconciles`.
- **Interpretation:** Phase 1 → optional self-contained restart → primary commit → `second_receipt_env` → primary post-conditions (`admit_replay_after_p2`, `expect_total_entries`, head commitment, settlement order / `recorded_at`) → `extra_commits[]` → `expect_single_use_closure_count` → `post_restart_new_invocation` (its outcome is the verdict).
- **Patch:** document the order.

## CONF-EX-G4: optional `journal` in `session_lifecycle`
- **Spec:** RUNNERS.md §4.6 `session_lifecycle` (optional `journal`).
- **Vectors:** `d13-h3-session-open-mail-send-missing-required-quota-refuse`, `d13-h3-bearer-session-config-sha256-mismatch-refuse`, `d13-mk-session-open-agent-session-missing-config-sha256-refuse`.
- **Interpretation:** a fresh journal (`journal_id = 0^32`) is used when absent.
- **Patch:** state the default.

## CONF-EX-G5: deterministic bearer tokens in `session_lifecycle`
- **Spec:** SPEC-06 §5 item 1 ("a **32-byte CSPRNG bearer token**"); RUNNERS.md ("capturing `__FROM_OPEN__` bearer token").
- **Vectors:** `session_open` steps carrying `bearer_token` (incl. `d10-m16-bearer-non-64hex-token-refuse`, `bearer_token = "not-64-hex..."`) or `expect_bearer_token`.
- **Interpretation:** a step's `bearer_token` replaces the CSPRNG token and must still be 64 lowercase hex (`SESSION_INVALID`). Without it a CSPRNG token is minted. `token: "__FROM_OPEN__"` uses the token issued by the latest successful open.
- **Patch:** document `bearer_token` / `expect_bearer_token` in RUNNERS.md.
