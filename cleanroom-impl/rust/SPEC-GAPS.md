# SealLink v1.0.0-draft.16 — Clean-Room Rust Conformance Report (`SPEC-GAPS.md`)

> WORK IN PROGRESS — this file is appended to live while the implementation proceeds; the final
> ranked report replaces this header when the run completes.

## Raw gap log (chronological, unranked)

- G-001 (RUNNERS.md §1 vs §4): §1 claims a "complete, language-independent execution contract for all 9 suites",
  but §4 + `schemas/runner-contract.schema.json` only define the two runner-dispatched suites. The three "direct"
  suites and the four traces have no field-level contract; every key (`jcs_positive[].expected = "VALID"`,
  `negative_signaturesets`, `salted_set_merkle_construction`, ...) must be inferred from its name.
- G-002 (SPEC-01 §7 Step 2): relative precedence inside Step 2 between `WIRE_JSON` (syntax) and lexical depth
  `WIRE_SIZE` is not stated for a document that is both > 16 deep and syntactically broken.
- G-003 (SPEC-01 §7 Step 2): the lexical class "malformed ASCII numeric token" is defined by example only
  (`01`, `-01`, `+1`, `.5`, `-.5`, `1.`, `1e`, `1e+`, > 16 digits). Bare `-`, `+`, `.`, `1-2`, `0x10`, `1E5` are unspecified
  between `WIRE_JSON` and `WIRE_NUMBER`. Also: is a malformed numeric token reported at Step 2 (before
  `WIRE_DUPLICATE`) or deferred to Step 4c (after `WIRE_DUPLICATE` / `WIRE_VALUE`)? The parenthetical only covers `null`.
- G-004 (SPEC-01 §7 Step 2/4d): an unescaped raw control byte (`0x00..0x1f`) inside a JSON string is invalid
  RFC 8259 (=> `WIRE_JSON`) but is also a "forbidden string code point" (=> `WIRE_STRING`); precedence unstated.
- G-005 (vectors/wire-jcs-and-hashes.json `jcs_positive`): `expected: "VALID"` cases such as
  `{"terms_text":"Line 1\nLine 2","type":"seallink-grant/1"}` are valid only for Steps 1–5; they are not
  schema-valid `seallink-grant/1` objects. The suite does not say which pipeline prefix "VALID" asserts.
- G-006 (SPEC-06 §6 item 1 vs `wire-jcs-and-hashes.json#journal_commit_vectors`): spec says
  `c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n))` where `entry_n` is the wire-validated
  `seallink-journal-entry/1` carrying `pos == n` and `prev_commitment == c(n-1)`. The vector only reproduces when the
  preimage is the reduced 3-member projection `{"body","kind","pos"}` (no `type`, `journal_id`, `prev_commitment`),
  which is not a schema-valid JournalEntry. Found by brute-forcing 24 preimage shapes; exposing ids `step-1-closure`,
  `step-2-nonce`.
- G-007 (CONFORMANCE §1.1 vs `wire-jcs-and-hashes.json#device_signature_algorithms`): "every vector case belongs to
  module = core unless tagged" + "every core vector MUST pass with enabled_modules = {core}", yet
  `owner_command_fido2_es256` / `owner_command_fido2_eddsa` are untagged and only pass with `webauthn-fido2` enabled
  (core-only yields Step 9a ACTION_UNSUPPORTED). Direct suites carry no `module` tag at all.
- G-008 (`constraints-and-schemas.json#orig-disposer-rotation-forbids-retain-active`): SL-ORIG-015/016 item 3 forbids
  `retain_active` only "when disposer_pk or arbiter_pk changed relative to the previous roster revision", but the
  fixture supplies only the new roster fragment (no previous revision, no origin). The expected
  CHAIN_SCRIPT_UNSUPPORTED is reachable only by assuming the previous revision equals the `guardian_policy` of the
  sibling fixtures (disposer `022431aa…`).
- G-009 (`constraints-and-schemas.json#grant-terms-text-on-mechanical-mail`): filed under
  `negative_semantic_fixtures` ("Step 9a/9b") but expects GRANT_TEXT_FORBIDDEN, an executor admission refusal
  (SPEC-06 §1.5), not a wire-pipeline code; no entry point is named.
- G-010 (SPEC-01 §7 Step 6): how `type` is located is unspecified. Vectors require
  `{"payload":1,"signatures":{}}` -> WIRE_MEMBER (`branch-wire-payload-not-dict`) but `{"signatures":{}}` -> WIRE_TYPE
  (`branch-wire-missing-type-with-signatures`); "unknown, missing, or unregistered type MUST refuse WIRE_TYPE"
  would give WIRE_TYPE for both.
- G-011 (CONFORMANCE §2 item 1 vs SPEC-01 §7): CONFORMANCE cites "SPEC-01 §7 (Steps 1–10 …)", §7 defines Steps
  1–9b only. Meanwhile raw_wire vectors `d7-g09-origin-duplicate-seal-outpoint-refuse` (ORIGIN_UNVERIFIED) and
  `d7-g09-origin-recovery-seal-script-mismatch-refuse` (CHAIN_SCRIPT_UNSUPPORTED) expect origin structural
  invariants from the wire entry point, although §7 Step 9b.1's parenthetical assigns `guardian_policy` consistency
  to "domain verifiers". The missing "Step 10" (object-specific structural invariants + their order vs 9b.1–9b.6)
  is undefined.
- G-012 (RUNNERS §4.1): `max_bytes` (wire_raw), `max_bytes_override` and `max_wire_bytes` (raw_wire) semantics are not
  defined (Step 1 ceiling? Step 7 ceiling? post-check?). Matrix WIRE_SIZE case passes an untyped 28-byte object with
  `max_bytes = 16`, so it must act at Step 1 (a Step 7 override would yield WIRE_TYPE first).
- G-013 (SPEC-01 §4.1 rule 2): "well-formed, bounded-depth CBOR map" — depth bound value, indefinite-length items,
  duplicate map keys, and non-minimal integer encodings are unspecified.
- G-014 (PROFILE-artifact §3.1): AuxPoW rules needed for byte-exact behaviour are delegated to nc28.0 source
  (`GetExpectedIndex` LCG constants, reversed aux merkle root inside coinbase scriptSig, size/nonce placement after
  the root, single-`fabe6d6d` rule, index-bit branch folding). Not derivable from the spec text alone.
- G-015 (`wire-jcs-and-hashes.json#rfc9162_checkpoints_tree.checkpoint_content_addrs`): spec leaf is
  `C_i = H_tag(…, uint64_be(i+1) || object_id(cp.payload))`; vector field is named `…content_addrs` (values only
  reproduce when fed in as the 32-byte leaf input).
- G-016 (SPEC-01 §7 Step 9b.2 / SPEC-03 §4): per-scheme LocatorUri syntax is prose-level only (`https` "public
  host", `ipfs://<cid>`, `nostr:<nip19>`, `seallink://<name>…`, `sftp`); no grammar, so WIRE_STRING boundaries are
  implementation-defined beyond the exercised cases.
- G-017 (SPEC-01 §7 9b.1 vs `common.schema.json` RationalQuorum/QuorumMap descriptions vs registry WIRE_INTEGER
  description): §7 says guardian quorum/roster consistency lives in domain verifiers; schema descriptions and the
  registry say "Step 9b enforces … (WIRE_INTEGER)". Placement differs although the code is the same.
- G-018 (RUNNERS §4, all stateful runners): the `journal` input is "FencedJournal.from_dict(...)" — an
  implementation-private seed format. Observed keys with no definition anywhere in spec/schemas/RUNNERS:
  `closures` (map keyed by `<64hex>`, `<64hex>:<ordinal>`, `<txid>:<vout>`, and longer composite role keys, with
  values using either `cause` or `reason`), `auth_nonces`, `initial_entries` (entries lacking `type`/`pos`/
  `prev_commitment`), `sessions`, `migrations_applied`, `manifest_heads` (with `reg_key = "<txid>:<vout>"`),
  `log_heads`, `quotas_used` (with `scope = "own:<grant_id>"`, `quota_key = "kind|resource|unit|window"`),
  `witness_journal_id`, `witness_pos`, `witness_readable`, `pos`, `network`/`genesis`.
- G-019 (SPEC-01 §7 Step 8 cross-field list): vector
  `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` requires WIRE_MEMBER for a standalone
  `seallink-journal-entry/1` (`kind = "settlement"`, `outcome = "uncertain"`) whose `settlements[].released != "0"`.
  Neither `schemas/invocation.schema.json` nor the four Step 8 cross-field invariants express this.
- G-020 (SPEC-02 §6.1 table row 3): "`SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_SCRIPT_UNSUPPORTED`)"
  does not say which code applies to which cause. Vectors pin depth shortfall -> SEAL_UNAVAILABLE
  (`branch-seal-depth-insufficient`) and uncompilable policy -> CHAIN_SCRIPT_UNSUPPORTED; an on-chain script that
  mismatches a compilable policy is not pinned (SPEC-02 §3.2 item 2 says CHAIN_SCRIPT_UNSUPPORTED, §6.1 says
  `unavailable`).
- G-021 (SPEC-02 §4 / §2.2): the internal order of `check_chain_observation` is only implied (a parenthesised
  list in PROFILE-artifact §2 item 1). Vector `d7-r1b-bracket-void-precedes-peer-disagreement-refuse` cites
  "Step 4a ... Step 4d" which do not exist in SPEC-02 §4 (numbered 1–5).
- G-022 (SPEC-02 §3.2 item 1 vs `branch-name-value-over-520b`): spec restricts `OP_PUSHDATA2` name arguments to
  "256..520B" under "SealLink enforces this minimal canonical encoding strictly" (=> CHAIN_SCRIPT_UNSUPPORTED), but
  the vector pushes a 528-byte value with `4d1002` and expects NAME_VALUE_INVALID, i.e. the script grammar must
  accept > 520 bytes and the 520-byte limit is a value-level check.
- G-023 (SPEC-02 §3.2 "CHAIN_SCRIPT_UNSUPPORTED or NAME_HISTORY_UNAVAILABLE", SPEC-03 §1.2 "CHAIN_SCRIPT_UNSUPPORTED /
  NAME_VALUE_INVALID"): which code applies where is only pinned by vectors — unparseable script on the evaluated
  (target) update -> CHAIN_SCRIPT_UNSUPPORTED (`branch-name-bad-hex-script`,
  `d7-resolve-name-target-update-unsupported-script-refuse`), on an earlier historical update ->
  NAME_HISTORY_UNAVAILABLE (`d8-mk-resolve-name-corrupt-hist-script`), bad value anywhere -> NAME_VALUE_INVALID.
- G-024 (RUNNERS §4.2 `name_resolve`, `manifests`): the presentation `manifests` map is keyed by manifest sha256 in
  most cases and by owner *name* in others (`branch-manifest-hash-mismatch-only`), and `chain.manifests`
  (ChainView) is a second source; lookup key and source precedence are unspecified.
- G-025 (`wire-jcs-and-hashes.json#journal_commit_vectors` vs `security-conformance.json`
  `d7-h08-replay-fenced-write-token-refuses-journal-fenced`): the two suites disagree on the commitment preimage.
  Security vectors chain `c(1) = H_tag(journal/1, c0 || JCS(full entry incl. type, journal_id, pos,
  prev_commitment))` (matches SPEC-06 §6), the direct vector chains over `{body, kind, pos}` only (see G-006).
- G-026 (SPEC-05 §2.3 item 3 vs `d7-obj-termination-party-signed-0x08-admit`,
  `d13-m10-termination-by-contract-arbiter-admit`): "signed termination evidence committed inside a contract-seal
  spend (action 0x08)". The ADMIT vectors supply a `spend_txid` transaction with NO `inputs` (and the seal output
  carries no `spent_by_txid`), so a verifier that requires the 0x08 transaction to actually spend `contract.seal`
  refuses them. Whether seal-spend linkage is part of `verify_termination` is unstated; vectors require it not be.
- G-027 (RUNNERS §4.4 `verdict`, SPEC-05 §3 item 3): `anchor_txid` is optional evidence ("MAY include 0x03") —
  `d7-obj-verdict-ordinal2-chained-admit` omits it, `d7-vt-bad-0x03-anchor-refuse` presents a bad one. The spec does
  not say an absent anchor admits.
- G-028 (`d13-m10-termination-by-contract-arbiter-admit` vs SL-ARCH-006 / key-roles `arbiter`): the ADMIT vector's
  `contract.arbiter_signing_policy.pks[0]` (`bbedf6b3…`) is the x-coordinate of the on-chain ECDSA
  `seal.script_policy.keys.arbiter` (`03bbedf6b3…`), i.e. the same secp256k1 key used for both the on-chain seal
  branch and off-chain BIP-340 signing, which SL-ARCH-006 ("on-chain ECDSA keys NEVER sign off-chain BIP-340
  objects") and SPEC-05 §2.3 ("NEVER slice 02/03 from ECDSA keys") forbid in spirit. No rule says whether a
  verifier must refuse such key reuse. The same vector also carries no `spend_txid` at all and admits.
- G-029 (SPEC-06 §4 Step 9 vs Step 10c; `bnd-delegation-same-action-wrong-target-refuse`,
  `bnd-delegation-child-not-before-earlier-than-root-refuse`): Step 9 lists "ordinal row coin spend on `0x01`
  alongside child's own `(child_seal_txid, child_seal_vout + 1)` (`GRANT_ROW_INVALID` / `CHAIN_TX_CONSTRUCTION`)"
  BEFORE "mechanical child narrowing (`GRANT_CHILD_WIDER`)". In both vectors the child's `0x01` anchor spends only
  the row coin (no child linkage input) and the expected refusal is `GRANT_CHILD_WIDER`, so the child-linkage
  `CHAIN_TX_CONSTRUCTION` can only be a Step 10c check. Implemented that way (`d8-r3-b1-...-missing-seal-linkage`
  still refuses `CHAIN_TX_CONSTRUCTION` at 10c).
- G-030 (SPEC-06 §4 Step 11a; `d16-mut-named-recipient-2of2-sig-policy-refuse`): Step 11a lists the `sets.auth`
  entry seal (`SEAL_SPENT` / `SEAL_UNAVAILABLE`) before "verify `invocation.signatures.policy` equals the enrolled
  `AuthEntry` key (`WIRE_SIGNATURE`)". The vector spends the auth-entry seal AND presents a 2-of-2 policy and
  expects `WIRE_SIGNATURE` ("before auth-entry seal check"). Chosen: inclusion proof -> policy equality -> entry
  seal -> presence / authenticator flags. Whether a wrong 1-of-1 key with a spent seal is `WIRE_SIGNATURE` or
  `SEAL_SPENT` is not determined by any vector.
- G-031 (SPEC-06 §4 Step 3a vs Step 4b; `d7-grant-chain-mismatch-refuse`): the presented grant carries a foreign
  `genesis` while `proof_path[0].grant_id` still names the original grant id, so a Step-3a lookup by id fails first
  (`WIRE_MEMBER`, as in `branch-inv-missing-grant-in-bundle`). The vector expects `CHAIN_MISMATCH`, i.e. the
  `(network, genesis)` pin of every PRESENTED grant is checked at presentation, before proof-path lookup and before
  Step 3b/4a. The spec places the pin at Step 4b only.
- G-032 (SPEC-05 §2.1 item 3(b) vs `d8-r2-01-machine-clause-config-sha256-mismatch-refuse`): the spec says a
  disclosed `machine_terms.config_sha256 != contract.config_sha256` refuses `CONTRACT_TERMS_MISMATCH`; the vector
  expects `CONTRACT_CONFIG_MISMATCH`.
- G-033 (SPEC-05 §2.2 "Assent freshness anchored at conclusion/issuance" vs every contract-bound invocation ADMIT
  vector without `contract_anchor_txid`, e.g. `d7-bnd-r3b5-machine-clause-exact-window-admit`): the spec demands
  freshness against the confirmed `block_time` of the `0x01` grant anchor for unanchored contracts and
  `CHAIN_FRAME_INVALID` when that `block_time` is missing, "NEVER silently falling back to local wall-clock `now`".
  The `0x01` issuance transactions in those vectors carry no `block_time` and the cases ADMIT; only a presented
  `contract_anchor_txid` without `block_time` refuses (`d8-r2-02-...`). Implemented: anchor-time evaluation only when
  `bundle.contract_anchor_txid` is presented, otherwise the live decision clock.
- G-034 (RUNNERS.md §4.6 `invocation` "`write_race` CAS fault injection"; `d8-mk-write-race-cas-fenced`,
  `-cas-lost`, `-value-error-wire-size`): the three `write_race` modes (`"fence"`, `"drift"`, `"value_err"`), the
  `external_witness` object (`journal_id`, `pos`, `commitment`, `active_write_token`) and `write_token` are not
  defined in RUNNERS.md or any schema. `value_err` expects `WIRE_SIZE` for "an unregistered ValueError raised during
  journal.append" — an implementation-internal exception class with no normative counterpart.
- G-035 (extends G-018; matrix `INVOKE_REPLAY`, `JOURNAL_FENCED`, `QUOTA_CLOCK_REGRESSION`, security
  `branch-inv-journal-*`, `d7-b08-agent-session-checkpoint-zero-debit-admit`): further private journal-seed keys:
  `nonces` (`{nonce: invocation_id}`), `write_token_active`, `quota_watermarks` (keyed by bare
  `kind|resource|unit|window`, no account scope), `quotas_used` (`{scope: "own:<grant_id>", quota_key, bucket_id,
  used}`), `closures` keyed by ad-hoc strings (`"<txid>:<vout>"` meaning a seal for `SEAL_SPENT` but a row
  `(grant_id, ordinal)` for `GRANT_ROW_STOPPED`; `cause` or `reason`).
- G-036 (SPEC-06 §4 Step 7a vs `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed`): Step 7a orders
  `link.grant` continuity (`NAME_ROLE_CHANGED`) before the live `0x0b` status (`CRED_ISSUER_CLOSED`); the vector
  (rotation A->B->A after `recent_block` plus a `0x0b` on A) expects `CRED_ISSUER_CLOSED`. Step 6c states the
  opposite precedence only for DURABLE closures. Implemented `0x0b` first.
- G-037 (RUNNERS.md §4.6 `invocation` optional input `actual_quota_usage`; `bnd-inv-now-eq-iat-and-settle-eq-0-admit`):
  key grammar (`"seallink/count|mail/read|calls|term"` for a grant without quotas) and effect on the verdict are
  undefined; `verify_invocation` is specified as Phase-1 admission only. Ignored.
- G-038 (SL-GRNT-006 "evaluate every `where` predicate against `payload.arguments`" + `registry/constraints.json`
  `match_rule` vs PROFILE-mail-v1 §4.1; `d10-h15-mail-read-exact-max-bytes-admit`): the grant constrains
  `sender_domain` and `max_bytes`, the invocation supplies neither argument (both optional in `MailReadArgs`) and the
  case ADMITs on server metadata alone. Whether an absent constrained argument fails the predicate is unspecified;
  chosen: for `mail/read` `folder` / `sender_domain` / `max_bytes`, an absent argument defers to
  `actual_message_meta`, a present argument must match too.
- G-039 (SL-IDEN-008 "Verifiers journal `(seq, manifest_sha256, anchoring_txid)` ..." vs `commit_edge`
  `expect_total_entries` / `expect_head_commitment` and `multi_step_journal` `kind = "manifest"`): the spec says
  manifest heads are journaled but not WHICH entry points append `manifest-head` entries. Admission of a
  `mailbox:` invocation resolves the holder manifest with the `FencedJournal`, yet
  `d9-b2-crossed-order-settlements-golden-order-admit` (`expect_total_entries = 2`, golden head commitment) proves
  `verify_invocation` appends none; `d14-b11-manifest-per-set-rollback-and-removed-sets-replay` proves the
  multi-step `manifest` operation does persist heads and removal marks across `replay_restart`. Implemented:
  persistence only for the explicit `manifest` operation.
- G-040 (RUNNERS.md §4.6 `commit_edge`, `two_phase_commit`, `restart_recovery`, `multi_step_journal`,
  `sibling_rows_replay`): the per-step and post-condition inputs are listed by name only. Undefined: which
  sub-result becomes the top-level `(expected_verdict, expected_refusal)` when it is not `ADMIT` (`commit_edge`
  uses the first failing commit, else `second_receipt_env`, else `post_restart_new_invocation`); the shape of
  `extra_commits[]` (`label`, `receipt_env`, `restart_before`, `expect_pos`, `expect_zero_writes`,
  `check_balances[]`, `want_*`); `check_balances[]` rows (`scope`, `qkey`, `bucket_id`, `expected`);
  `expect_settlement_order` item grammar (`"<account>:<row_ordinal|''>:<kind>:<unit>"`); `multi_step_journal` step
  kinds and their per-kind inputs (`manifest` = `resolve_name` + `resolve_manifest`; `record_closure` =
  `{subject, cause, observed_at, observed_height}`), and `expect_entries_delta` / `expect_closures_delta`.
- G-041 (SPEC-06 §4 Step 7a "authenticating `root_grant`'s signature against historical `link.grant` before
  writing any durable role closure"; `d10-h4-auth-before-close-and-policy-scoped-successor-survival` step
  `forged-zero-closures`): a grant whose `issuer.role_policy` is the historical policy A but whose
  `signatures.policy` is a foreign key, presented after A was rotated away, must refuse `WIRE_SIGNATURE` (not
  `NAME_ROLE_CHANGED`). The spec only says no closure may be written; the refusal code for the unauthenticated
  case is not stated, and it contradicts the listed order (continuity `NAME_ROLE_CHANGED` before the
  `WIRE_SIGNATURE` policy equality).
- G-042 (SPEC-06 §2.2 item 3 Pass 1/2 vs `d8-r1-2-commit-result-receipt-reserved-mismatch-refuse`,
  `d8-mk-commit-reserved-mismatch-settled-eq-res`, `d10-m2-...`, `d10-l12-...`): the three passes are named but not
  defined. Derived from vectors: Pass 1 compares `receipt.settled` AND each metered `actual_quota_usage` value
  against the DURABLE reservation amount (`QUOTA_EXCEEDED`); Pass 2 requires `receipt.reserved == reservation
  amount`, `settled + released == reserved`, `released == 0` on `uncertain`, `settled == actual_quota_usage[qkey]`
  on terminal outcomes, equal `settled` on the `own` and `row` lines of one quota, and no `actual_quota_usage` key
  outside the reservation (`WIRE_MEMBER`). `actual_quota_usage` itself (a `kind|resource|unit|window -> integer`
  map) appears only as a runner input name.
- G-043 (RUNNERS.md §1 rows `trace-01..04`, "Sequential trace"; extends G-001): the four trace files have no
  execution contract at all — no step grammar, no statement of what an "executable" trace must reproduce. Each
  file has its own ad-hoc member set (`steps[]` with `chain_patch` / `journal_write {c_before, c_after, entry}` /
  `settlement_journal_write` / `receipt` / `result_object` / `expected_seal_refusal` in trace-01;
  `child_1_trace.step_a..step_f`, `crash_journal_writes`, `journal_chain`, `expected_settled_balances`
  (`"<scope>|<quota_key>"` keys), `confirm_use_tx_patch`, `station_*_journal_id`, `r85_*` / `r86_*` in trace-03).
  Readings adopted here: every `{canonical_jcs, content_addr, object, object_id, [signing_digest], [schema]}` record
  must reproduce its three hashes and validate against `schema`; `chain_patch` is a recursive object merge into the
  running ChainView; each step with `invocation` is one `verify_invocation` on the running journal, an ADMIT step
  is followed by `commit_result(receipt)`; `journal_write.entry` must equal the appended entry byte-for-byte and
  `c_after` its chained commitment; a step with `expected_seal_refusal` is a seal observation outside any request
  that writes the closure; refused steps write nothing. Under these readings trace-01 and trace-03 reproduce
  byte-exactly, but none of it is stated.
- G-044 (`conformance/schemas/chainview.schema.json#/$defs/ChainViewOutput` vs trace-01 step 3 `chain_patch`): the
  patched seal output carries `"spend_in_mempool": true`, a member the closed `ChainViewOutput` schema
  (`additionalProperties: false`: `script_pubkey_hex`, `value_sat`, `spent_by_txid`, `absent_from_utxo`) forbids;
  the spending transaction itself is absent from `txs`. Likewise trace-03 `confirm_use_tx_patch` sets
  `"mempool": false` and security vectors use `"confirmed_height": null`. A cold adapter validating snapshots
  against the published ABI schema would reject the trace's own chain state.
- G-045 (`schemas/invocation.schema.json` JournalEntry `closure.body.spend_txid` (optional) vs trace-01 step 3 and
  trace-03 `child_2_issuer_revocation.closure_journal_write`): the golden closure entries carry `spend_txid`
  (and `observed_height`), so the head commitment depends on them, but no normative text says when a closure MUST
  record `spend_txid` (here: a grant closure caused by a witnessed seal spend whose txid the view names) or
  `observed_height`. Two conforming executors may chain different commitments for the same observation.
