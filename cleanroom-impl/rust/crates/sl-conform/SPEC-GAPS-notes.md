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
