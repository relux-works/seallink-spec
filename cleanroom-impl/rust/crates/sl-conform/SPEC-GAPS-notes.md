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
