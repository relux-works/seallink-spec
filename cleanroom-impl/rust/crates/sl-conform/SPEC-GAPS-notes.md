# sl-conform: SPEC gap notes (harness contract)

Each entry gives the citation with a short quote, the exposing vectors, the reading this
harness implements (marked `// SPEC-GAP <id>` in the code), and a minimal patch.
Runner-specific gaps are logged by each runner's author.

Cross-reference: the meaning of the `wire_raw` `max_bytes` override is logged as
**CORE-G5**, and `_verify_object_wire` for `object` inputs as **CORE-G6**, both in
`crates/sl-core/SPEC-GAPS-notes.md`.

---

## CONF-G1: Matrix cases have no `id` or `note`

- **Citation:** `schemas/runner-contract.schema.json` `$defs/MatrixCase`: `"required": ["code","expected_refusal","inputs","module","rule","runner"]` and `additionalProperties: false`. `SecurityCase`, by contrast, requires `id` and `note`.
- **Vectors:** all 90 cases of `refusal-coverage-matrix.json`.
- **Ambiguity:** the harness must report failing case ids, but matrix cases have no id.
- **Interpretation:**
  - `Case.id` is the matrix `code`, which is unique across the 90 cases. `harness_selftest` asserts this.
  - `Case.rules` is `[rule]`.
  - `Case.note` is empty.
- **Patch:** add to RUNNERS.md §4: "A matrix case is identified by its `code` (unique per document)." Alternatively, add `id` to `MatrixCase`.

## CONF-G2: Migration `mode` values

- **Citation:** RUNNERS.md §2: "Migration verification mode | `mode` | `"activate"` (`"fence"` \| `"activate"`)". SPEC-07 §2: "staging (`mode = "stage"`) from activation (`mode = "activate"`, normative default)".
- **Vectors:**
  - `security-conformance.json` `migration` cases use `"stage"` (6) and `"activate"` (19);
  - one case uses `"bogus"`.
- **Ambiguity:** RUNNERS.md and SPEC-07 list different values for the same input. A harness that validated `mode` against RUNNERS.md would reject `"stage"`.
- **Interpretation:**
  - `VerifierConfig.mode` defaults to `"activate"`.
  - An input value is kept verbatim and not validated.
  - The migration runner accepts the SPEC-07 values and refuses others. That is runner semantics.
- **Patch:** RUNNERS.md §2: replace `("fence" | "activate")` with `("stage" | "activate")`.

## CONF-G3: Pass accounting for direct suites and traces

- **Citation:** RUNNERS.md §4, "Return convention", defines expected outcomes only for `refusal-coverage-matrix.json` and `security-conformance.json`. §1 lists the direct suites and traces only by "Format", for example "Direct crypto & wire primitives" or "Sequential trace".
- **Vectors:**
  - `wire-jcs-and-hashes.json`, `ledger-scripts-and-opreturn.json` and `constraints-and-schemas.json` use heterogeneous section shapes: lists of cases, dicts of golden values, nested positive/negative lists.
  - `trace-0N` files mix steps with data blocks.
- **Ambiguity:** nothing defines what "100%" means for these files, or when a stub that checks nothing should fail.
- **Interpretation (`direct/mod.rs`, `harness.rs`):**
  - An executor reports `Check { section, id, pass, detail }` items.
  - A **direct suite** passes iff every top-level key whose value is an object or array has at least one check and all checks pass. Each uncovered section counts as one failing item.
  - A **trace** passes iff it reports at least one check and all of them pass.
- **Patch:** RUNNERS.md §1: "For direct suites every element of every top-level section is one assertion. A suite passes when all assertions hold. For traces every `steps[]` element and every block carrying `expected_*` is one assertion."

## CONF-G4: Runner count, 44 vs 45

- **Citation:** RUNNERS.md §4 heading "Runner Execution Contracts (All 44 Runners)" and §4.6 "(`14` runners)". The §4.6 table has 15 rows. All §4 tables together list 45 runners, which equals the union of the `MatrixCase` (15) and `SecurityCase` (42) `runner` enums.
- **Vectors:** all runner-dispatched cases.
- **Ambiguity:** a harness that checks completeness against the stated 44 would miss one runner.
- **Interpretation:** `KNOWN_RUNNERS` holds 45 names, which is exactly the union of the schema enums. The `known_runners_match_contract` test checks this, and `Registry::register` refuses any other name.
- **Patch:** RUNNERS.md §4 heading: "All 45 Runners". §4.6: "(`15` runners)".

## CONF-G5: Is `inputs.chain` a valid ChainView?

- **Citation:** RUNNERS.md header: "ChainView ABI Schema: `conformance/schemas/chainview.schema.json`". The runner tables list `chain` as a required input but never say whether it must validate against `ChainViewSnapshot`.
- **Vectors:** 30 REFUSE cases carry a `chain` that fails `ChainViewSnapshot`. The domain refusal is expected in each case, never a schema-level one. Examples:
  - matrix `CRED_ANCHOR_MISSING`, `CRED_ISSUER_CLOSED`, `CRED_REVOKED_FOR_CAUSE` and `CRED_WINDOW_CLOSED` lack `blocks`;
  - matrix `SEAL_UNAVAILABLE` has `confirmed_height: null`;
  - `d10-h1-omitted-txindex-refuse` (→ `CHAIN_UNHEALTHY`) and `d10-h1-omitted-observation-bracket-refuse` (→ `CHAIN_OBSERVATION_VOID`) omit required members;
  - `branch-mig-no-chain` (→ `SERVICE_MIGRATION_INVALID`) has `chain: null`;
  - `d7-a05-mempool-*` and `d14-b12-*` carry malformed members.

  The full list is printed by `cargo test -p sl-core --test registry_schema chain_inputs -- --nocapture`. No ADMIT case has an invalid chain.
- **Ambiguity:** a harness or ChainView adapter that validated `chain` up front would refuse these cases with a different code than the one each case expects.
- **Interpretation:** the harness passes `inputs` verbatim and validates only the runner-contract key allowlist. Each ChainView consumer must handle missing or malformed members and refuse with the domain code the case expects.
- **Patch:** RUNNERS.md §2: "`chain` is not schema-validated by the harness. Absent or malformed ChainView members are verifier input faults, refused by the consuming check with its own code (e.g. `CHAIN_UNHEALTHY`, `CHAIN_OBSERVATION_VOID`, or the domain code)."

---

# Wire / ledger runners and Phase A direct suites

Files: `src/direct/wire_suite.rs`, `src/direct/ledger_suite.rs`, `src/direct/constraints_suite.rs`, `src/runners/wire.rs`, `src/runners/ledger.rs`. Pipeline gaps are logged in `crates/sl-wire/SPEC-GAPS-notes.md` (`WIRE-G*`).

## CONF-W1: `cpfp_anchor.regtest_evidence_dir` points into a non-normative tree

- **Citation:** `vectors/ledger-scripts-and-opreturn.json` `cpfp_anchor.regtest_evidence_dir = "conformance/p2a-regtest"`. RUNNERS.md header names `conformance/schemas/chainview.schema.json` as the only `conformance/` input.
- **Vectors:** `cpfp_anchor/regtest_evidence_dir`.
- **Ambiguity:** the item is a pointer to out-of-band regtest evidence, not to a checkable value. Every item must be checked, but the target is not a normative input of a vector-only verifier.
- **Interpretation:** only the form of the value is checked: a non-empty, relative, `..`-free path. The directory is never read.
- **Patch:** move `regtest_evidence_dir` under a `$comment`, or a key that RUNNERS.md §1 declares informative.

## CONF-W2: How metadata items of the direct suites are checked

- **Citation:** RUNNERS.md §1 defines the direct suites only by "Format". CONF-G3 requires every top-level section to report checks.
- **Vectors:** `rule` / `rules[]` members (`artifact_and_log_primitives.rules`, `clause_commitment.rule`, `device_signature_algorithms.rule`, `three_hashes_and_signatureset.rule`, `cpfp_anchor.rule`, `merkle_batch_0x02.rule`, `namecoin_consensus_retargets.rule`, guardian fixture `rule`s), plus `invariance_note`, `journal_id`, `salt_hex`, `input_content_addr`, `kv`, `checkpoint_content_addrs`.
- **Ambiguity:** these members carry no expected computation.
- **Interpretation:** every member is still a reported check:
  - A rule id must be cited, as an exact token, by `spec/*.md`, `profiles/*.md` or `CONFORMANCE.md`.
  - Notes and inputs are checked for the property they state. Examples: subsets share `object_id` and `signing_digest` but differ in `content_addr`; a hex field is `Hex64`; `kv` builds the stated tree.
- **Patch:** RUNNERS.md §1: list, per direct suite, which members are assertions and which are inputs or annotations.

## CONF-W3: `jcs_positive` "VALID" means Steps 1–5

- **Citation:** `wire-jcs-and-hashes.json` `jcs_positive[].expected = "VALID"`. The inputs (`{"a":1,...}`, `{"amount":...}`, the depth-16 nest) carry no registered `type`.
- **Vectors:** all 5 `jcs_positive` items.
- **Ambiguity:** the full SPEC-01 §7 pipeline would refuse them `WIRE_TYPE` at Step 6.
- **Interpretation:** positives must pass Steps 1–5 (`sl_core::parse_wire`) and round-trip byte for byte. Each `jcs_negative` must refuse its code both under Steps 1–5 and under the full pipeline (`sl_wire::verify_wire_bytes`). `negative_signaturesets` must refuse their code both under the full core-only pipeline and under the `sl_crypto::verify_signature_set` primitive.
- **Patch:** `jcs_positive`: rename `expected: "VALID"` to `"VALID_JCS"`, or state "Steps 1–5 only".

## CONF-W4: `script_parse` / `opreturn_decode` success outcome

- **Citation:** RUNNERS.md §4.1: "Calls `parse_name_output(...)`; error string is refusal code" (same wording for `decode_opreturn`).
- **Vectors:** matrix `CHAIN_SCRIPT_UNSUPPORTED` (`script_parse`) and `CHAIN_FRAME_INVALID` (`opreturn_decode`). Both are REFUSE cases.
- **Ambiguity:** the verdict for a successful parse is not stated.
- **Interpretation:** success → `ADMIT`; error → `REFUSE <LedgerError.code>`. An ignored `SLSC` sibling or a non-SLNK `OP_RETURN` also decodes successfully, so it is `ADMIT`.
- **Patch:** RUNNERS.md §4.1: "... returns `ADMIT` on success, else `REFUSE` with the error string as refusal code."

---

## Chain and journal runners (`src/runners/chain.rs`, `src/runners/journal.rs`)

Runner semantics live in `crates/sl-chain/SPEC-GAPS-notes.md` (CHAIN-G*) and
`crates/sl-journal/SPEC-GAPS-notes.md` (JOURNAL-G*). Harness-only items:

### CONF-CJ-G1: `journal_cas_fence` simulation

- **Citation:** RUNNERS.md §4.6 `journal_cas_fence`: "Simulates two replicas sharing an external CAS witness where Replica B bumps `active_write_token = 2` and stale Replica A (`write_token = 1`) attempts `append()` -> MUST fail `JOURNAL_FENCED`." Only `journal_id` is supplied.
- **Vectors:** `d8-g7-11-concurrent-writer-cas-fenced-journal-fenced`.
- **Interpretation:** replica A appends one `nonce` entry; B is a replica of A on the same witness and fences with a `recovery` entry (`write_token` 1 -> 2); A's next `append` is the outcome. The runner also asserts A is unchanged by the refusal and that B can still append (harness error otherwise).
- **Patch:** RUNNERS.md §4.6: specify the entries appended before and after fencing.

### CONF-CJ-G2: `journal_entry_wire` `expect_exact_bytes`

- **Citation:** RUNNERS.md §4.6 `journal_entry_wire`: optional `expect_exact_bytes`; its type is not defined.
- **Vectors:** none use it.
- **Interpretation:** an integer is compared with the emitted entry length; a string with the emitted bytes (UTF-8 or hex).
- **Patch:** runner-contract.schema.json: type `expect_exact_bytes`.

### CONF-CJ-G3: Partial witness heads in `replay_journal_tamper`

- **Citation:** RUNNERS.md §4.6 `replay_journal_tamper`: optional `witness_commitment`, `witness_pos`.
- **Vectors:** `d8-g7-11-replay-without-witness-fails-closed-journal-lost` (neither supplied).
- **Interpretation:** the witness head exists only when both are supplied; otherwise it is missing (`JOURNAL_LOST` under `require_witness`).
- **Patch:** RUNNERS.md §4.6: "`witness_pos` and `witness_commitment` are supplied together."

### CONF-CJ-G4: Journal writes in `name_resolve`

- **Citation:** RUNNERS.md §4.2 `name_resolve`: optional `journal`; durable effects are not specified for this runner.
- **Vectors:** `bnd-manifest-seq-eq-prev-same-sha-admit` (the only case with a `journal`).
- **Interpretation:** with a `journal`, detected role retirements (`NAME_ROLE_CHANGED`) and new manifest heads are journaled, as a stateful verifier would; without one, nothing is written. The seal runners never write closures (no journal input).
- **Patch:** RUNNERS.md §4.2: state the journal effects of `name_resolve`.

---

## Integration: multi-step and traces

`src/runners/multistep.rs` (`multi_step_journal`), `src/traces/trace01.rs`..`trace04.rs` and
their shared helpers `src/traces/util.rs`. Each runner or trace dispatches to the finished
crates; the items below are harness-level readings only.

### CONF-MS-G1: Verifier configuration of a `multi_step_journal` step

- **Citation:** RUNNERS.md §4.6 `multi_step_journal`: "Required `inputs`: `journal`, `steps`. Optional `inputs`: `expect_head_commitment`, `operator_min_depth`, `trusted_origin_issuer_pins`." The members of a step (`chain`, `executor_cfg`, `manifests`, ...) are not specified.
- **Vectors:** `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` (case-level `operator_min_depth = 6`), `d10-m1-two-anchor-cred-cutoff-scoped-and-idempotent-closure` and `d14-h05-journaled-guardian-slot-reappointment-admit` (case-level `trusted_origin_issuer_pins`).
- **Interpretation:** every step sees the RUNNERS.md §2 defaults overridden first by the case-level inputs and then by its own members (step wins). Each step's members are the inputs of the single-case runner of the same name (`invocation`, `credential`, `statement`, ...). `steps` and `journal` never reach a step.
- **Patch:** RUNNERS.md §4.6: "Each step carries the inputs of the runner named by `kind`; case-level optional inputs apply to every step unless the step overrides them."

### CONF-MS-G2: `expect_entries_delta` / `expect_closures_delta`

- **Citation:** RUNNERS.md §4.6 `multi_step_journal`: "asserting per-step `(want_verdict, want_refusal)` and entry/closure deltas". Neither delta is defined.
- **Vectors:** all 16 `multi_step_journal` cases.
- **Interpretation:** `expect_entries_delta` = journal entries appended by the step (`pos` after - `pos` before). `expect_closures_delta` = new keys in the durable closure index. A role closure tightened in place keeps its key, so it counts 0. A step without `want_verdict` (`record_closure`, `replay_restart`) asserts only its deltas.
- **Patch:** RUNNERS.md §4.6: "`expect_entries_delta` counts appended `seallink-journal-entry/1` records; `expect_closures_delta` counts newly closed subjects."

### CONF-MS-G3: Journal effect of a `manifest` step

- **Citation:** RUNNERS.md §4.6 lists `manifest` as a step kind with no pipeline. SPEC-03 §3.2 (`SL-IDEN-008`): monotonic per-set `seq` and `removed_sets` must hold "across restarts".
- **Vectors:** `d14-b11-manifest-per-set-rollback-and-removed-sets-replay`, `d14-h04-manifest-role-policy-collides-owner-refuse`.
- **Interpretation:** `resolve_name(name, expected_registration, expected_owner_policy)`, then `resolve_manifest(..., manifests, journal, record = true)`. The accepted head is journaled, so later steps and restarts see it; the identity verifiers keep `record_manifest_head = false` (PHASE3 note).
- **Patch:** RUNNERS.md §4.6: "`manifest`: `resolve_name` + `resolve_manifest`, journaling the accepted `manifest-head`."

### CONF-MS-G4: What `replay_restart` must reproduce

- **Citation:** RUNNERS.md §4.6 lists `replay_restart` as a step kind with no contract. For `restart_recovery` it asserts "identical `commitment`/`pos`/`quotas_used`/`quota_watermarks`/`receipts`". SPEC-06 §6 item 6: replay restores state "from unified ... entries verified against the durable content-addressed receipt store".
- **Vectors:** `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay`. Its snapshot journal seeds `auth_nonces`, the service-issued challenge records, which no journal entry carries.
- **Interpretation:** export the image (entries, receipt store, witness head) and replay it into a fresh journal (`FencedJournal::restore`, witness-verified). The replayed journal must reproduce `pos`, `commitment`, `quotas_used`, `quota_watermarks`, `receipts` and `reservations`, and every replayed closure and nonce must equal the live one. Snapshot-seeded records that no entry carries are not part of the persisted image. A full state-equality check would fail this case; its next step still refuses `AUTH_CHALLENGE_INVALID`, whether the nonce counts as unknown or as used.
- **Patch:** RUNNERS.md §4.6: "`replay_restart`: serialize `entries` + `receipt_store`, replay into a fresh `FencedJournal` (witness-verified) and continue; snapshot-only seed state is not persisted."

### CONF-TR-G1: What a trace executor asserts

- **Citation:** RUNNERS.md §1 gives one line of scope per trace (CONF-G3 covers pass accounting). The trace files mix steps, stage blocks, `expected_*` members, journal writes, receipts, chain patches and fixtures, and no format is specified.
- **Vectors:** `trace-01`..`trace-04`.
- **Interpretation (`traces/util.rs`):** one check per asserted field.
  - Every *fixture* (an object carrying `object` plus any of `canonical_jcs`, `content_addr`, `object_id`, `signing_digest`, `schema`): `JCS(object)`, `content_addr`, `object_id`, `H_tag(payload.type, payload_bytes)`, and closed-schema validity.
  - Every `{c_before, c_after, entry}` journal write: the live journal's entry at `entry.pos`, `c(pos-1)`, `c(pos)`, and the fixture's own `H_tag("seallink-journal/1", c_before || canonical_jcs) == c_after`.
  - Every `*_txid` / `opreturn_hex` pair: the exact `OP_RETURN` script, the decoded `SLNK` action and commitment, and confirmation.
  - Every `expected_verdict` / `expected_refusal` / `expected_*_refusal`: the outcome of the finished-crate entry point the block describes.
  - Every receipt: the signature under the pinned executor key and each payload member against the step context.
  - A refused or dropped request: zero journal writes and zero closures.
  - Each trace's `suite` / `version` header.
- **Patch:** RUNNERS.md §1: a short per-trace stage table naming the entry point and the members each block asserts.

### CONF-TR-G2: `chain_patch` semantics

- **Citation:** none. `chain_patch` (trace-01 steps 2–4, trace-03 `step_f_new_nonce_replay`, trace-04 step 3) and `confirm_use_tx_patch` (trace-03) are partial `ChainViewSnapshot` objects, e.g. `{"txs": {"<txid>": {"confirmed_height": 750110, "mempool": false}}}`.
- **Vectors:** the four traces.
- **Interpretation:** an RFC 7396 JSON merge patch applied cumulatively to the trace's chain state. Objects merge recursively; arrays and scalars replace; `null` deletes a member.
- **Patch:** RUNNERS.md §1: "`chain_patch` is an RFC 7396 merge patch applied to the current chain state before the step."

### CONF-TR-G3: Presentation and origin bundles of a trace

- **Citation:** RUNNERS.md §3.1 defines the `OriginBundle` keys; the traces carry the parts as separate fixtures (`grant`, `ledger_state.recipient_auth_proof`, `origin`, `guardian_records`, `stage_*`, `roster_transition`, `candidate_b2/b3`, ...) and never name a bundle.
- **Vectors:** `trace-01` (named recipient), `trace-02` (ward origin), `trace-03` (delegated chain), `trace-04` (ward agent).
- **Interpretation:**
  - **Invocation bundles:** trace-01 `{grants: [grant], manifests: <chain manifests>, recipient_auth_proof, recipient_manifest}`, the shape of the security cases; trace-03 `{grants: [parent_grant, child]}`; trace-04 `{grants: [grant_ref], origin_bundle}`.
  - **Origin bundles:** the §3.1 keys filled from the fixtures. `initial_guardian_disclosures` is reduced to `{slot: {salt_hex}}`, as §3.1 specifies. `opened_majority_unix` / `majority_salt_hex` come from `majority_disclosure`. For trace-02's recovery branches, every `candidate_*` binding goes in `recovery_bindings`.
- **Patch:** each trace states the presentation bundle of every request.

### CONF-TR-G4: Scope of chain patches and journals in trace-03

- **Citation:** trace-03 has sub-traces (`child_1_trace` steps a–f, `child_2_issuer_revocation`, `atomic_quota_rollback`), one patch inside `step_f_new_nonce_replay`, a top-level `confirm_use_tx_patch`, and journal ids `station_a_journal_id`, `station_a_crash_journal_id`, `station_b_journal_id`, `station_a_rollback_journal_id`.
- **Vectors:** `trace-03`. The child-2 closure entry has `observed_at = 1795220050`, the initial `now`, not step f's patched `1795220120`.
- **Interpretation:**
  - Each sub-trace starts from `initial_chain_state`.
  - `confirm_use_tx_patch` applies after `step_a` inside child 1, and step f's patch applies to step f only.
  - Each named journal is fresh: station A for child-1 steps a and c–f, the crash journal for step b, station B for child 2, and the rollback journal for the rollback.
- **Patch:** trace-03: state the chain state and journal of every sub-trace.

### CONF-TR-G5: `r85_aggregate_budget` members

- **Citation:** SPEC-06 R8.5: whole-parent aggregate budget. trace-03 `r85_aggregate_budget = {computed_totals, passed, pool_max_bytes, pool_max_calls}`. sl-exec exposes only the pass/fail `check_pool_budget`.
- **Vectors:** `trace-03`.
- **Interpretation:**
  - `computed_totals[kind|resource|unit|window] = Σ_groups rows(g) · cap(g, q)`, computed in the harness from the parent's `delegate.groups`.
  - `pool_max_calls` / `pool_max_bytes` = the sum of `delegate.pools[].max` with unit `calls` / `bytes`.
  - `passed` = `check_pool_budget(parent).is_ok()`.
  - The negative parents are wire-verified, then refuse through R8.5 followed by R8.6 (`check_row_disjointness`).
- **Patch:** trace-03: define the members; or sl-exec exposes the R8.5 demand map.

### CONF-TR-G6: `expected_active_recovery_seal`

- **Citation:** SPEC-04 §6 (`SL-ORIG-014`): a valid `0x10` cancel "preserves the continued `recovery_seal` at `(T_rec, next_recovery_vout)`". `OriginStatus` does not report the current recovery seal.
- **Vectors:** `trace-02` `name_recovery_positive_traces.branch_a/branch_b.expected_active_recovery_seal`.
- **Interpretation:**
  - The harness walks from `origin.name_recovery.recovery_seal` along confirmed `0x0c` spends: `(T_rec, binding.next_recovery_vout)` for the binding whose id the frame commits, until it reaches an unspent output.
  - It checks that output's scriptPubKey against the compiled `next_recovery_policy`.
  - It checks the active binding through `verify_origin_and_status`.
- **Patch:** add the continued recovery seal to the SPEC-04 status result, e.g. `OriginStatus.recovery_seal`.

### CONF-TR-G7: `expected_settled_balances` keys

- **Citation:** trace-03 `step_c_confirmed_execute.expected_settled_balances` keys `"<scope>|<kind>|<resource>|<unit>|<window>"`, e.g. `own:<grant_id>|seallink/bytes|station:fleet:tools|bytes|term`. SPEC-06 balances are keyed `(scope, qkey, bucket_id)`.
- **Vectors:** `trace-03`.
- **Interpretation:** `scope|qkey`, summed over buckets. Every line here has the single bucket `term`.
- **Patch:** include `bucket_id` in the key, or state that the key omits it.

### CONF-TR-G8: Seal observation and refused receipts in trace-01

- **Citation:** trace-01 step 3 (`witnessed_mempool_seal_spend_closure`) has no invocation, only `expected_seal_refusal = SEAL_SPENT`, `spend_txid` and a closure `journal_write`. Steps 2 and 4 carry signed `refused` receipts but no journal write.
- **Vectors:** `trace-01`.
- **Interpretation:**
  - **Step 3:** the executor evaluates the grant's revocable seal on the patched chain (`sl_exec::revocation::evaluate_grant_seal`, SPEC-06 §4 Step 10c). That writes the durable `grant` closure and refuses `SEAL_SPENT`.
  - **Refused receipts:** no reservation exists, so they are verified standalone: the wire pipeline, the signature under the pinned `executor.key`, `outcome = refused`, `refusal_code = expected_refusal`, `recorded_at = now`, the tip, and no `result_sha256`. They are never journaled.
- **Patch:** trace-01: name the step-3 entry point and say that refused receipts are not journaled.

### CONF-TR-G9: trace-02 stage heights and asserted-binding refusals

- **Citation:** trace-02 stage blocks give txids and derived outpoints, but no evaluation height. `expected_cancelled_b2_refusal` / `expected_superseded_b1_refusal` name a binding only through the key.
- **Vectors:** `trace-02`.
- **Interpretation:**
  - Each stage is checked by `verify_origin_and_status(at_height = confirmed_height(stage tx))`: slot phase, outpoint and occupant. The roster is checked live at the tip.
  - In `expected_<what>_<bN>_refusal`, `b1` is `name_binding` and `bN` is `candidate_bN`; the refusal is the outcome with `assert_binding_id = id(bN)`.
- **Patch:** trace-02: give each stage's evaluation height and the asserted binding id explicitly.

### Harness: empty selection under a filter

- Not a spec gap: RUNNERS.md defines no CLI.
- `slconform --runner X` used to print `FAIL 0/0` for a suite with no `X` cases. Such a suite now prints `not selected (no X cases)` and does not count against the run (`SuiteReport::not_selected` / `gate_ok`); exit code 2 if nothing at all is selected.
- `SuiteReport::ok` is unchanged and strict, so an unfiltered run, and the 100% gate in `tests/conformance.rs`, still fail on a suite that executes zero cases (`harness_selftest::empty_filtered_selection_is_not_selected`).

### Open failures outside sl-conform

- **`d10-h4-auth-before-close-and-policy-scoped-successor-survival`** (sl-exec), step 0 `forged-zero-closures`.
  - Expected `REFUSE / WIRE_SIGNATURE` with zero entries and zero closures.
  - Got `NAME_ROLE_CHANGED` (`step 7a: id/alice: link.grant changed at height 749998 after recent_block 749900`). No closure is written; only the refusal code is wrong.
  - Cause: `sl_exec::issuer::verify_autonomous_role` computes `authenticated = false` (`signatures.policy` ≠ `issuer.role_policy`) but still runs `resolve_role_policy`, refusing `NAME_ROLE_CHANGED` before its `WIRE_SIGNATURE` checks.
  - SPEC-06 §4 Step 7a requires "authenticating `root_grant`'s signature against historical `link.grant` before writing any durable role closure"; the vector expects the forged grant to refuse `WIRE_SIGNATURE`.
  - Steps 1–5 of the case pass.
- **`d10-l1-role-closure-idempotency-and-monotonic-tightening`** (sl-journal), steps 2 `hc-earlier-tighten` and 5 `rbh-later-tighten`.
  - Expected entries delta 1; got 0.
  - `FencedJournal::record_closure` returns `Ok(false)` whenever the canonical (cause-scoped) key exists, so a tighter `cutoff_height` (749400 → 749300) or later `retired_before_height` (749995 → 750000) is never persisted.
  - The idempotent steps 1 and 4 pass.
