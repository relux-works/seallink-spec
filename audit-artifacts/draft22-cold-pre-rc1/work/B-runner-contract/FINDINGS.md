<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I found 1 BLOCKER, 1 HIGH, 3 MEDIUM and 5 LOW in slice B (runner input contract, `20750ef`), so the answer to the slice question is **NO**.

The harness refused a `FINDINGS.md` write ("Subagents should return findings as text, not write report files"), so I did not try `FINDINGS.txt`. The full report is below for you to save. Scripts, PoCs and logs are in `audit-artifacts/draft22-cold-pre-rc1/work/B-runner-contract/`. All 10 PoCs print `RESULT: CONFIRMED`, and two consecutive runs gave byte-identical logs (sha256 `79f2b4e1…486e`).

Draft.22 did fix the name-level drift from draft.21:
- Top-level §4 parity is exact for SecurityCase.
- The JournalSeed, LogCtx, Bundle, ExecutorCfg and OriginBundle member lists now equal the schema.
- All 2805 cases validate against the closed schema.

What remains:
- An explicit RUNNERS §2.2 default contradicts two canonical rows (B-01).
- Nine rows pin refusal codes for wrongly-typed harness inputs whose handling nothing defines (B-02).
- Harness grammars that outcome-bearing vectors depend on are still undefined (B-04).
- Several fail-closed paths have no negative vectors, including 3 of the 7 policy-apply checks (B-03, B-05).

# Slice B — `B-runner-contract` (SealLink `v1.0.0-draft.22`, `20750ef`)

## 1. Scope & method

This was clean-room: I read no `tools/*.py` or other implementation code.

**Corpus read:**
- `vectors/RUNNERS.md` §2–§4 and §6;
- `schemas/runner-contract.schema.json` and `conformance/schemas/chainview.schema.json`;
- excerpts of SPEC-03, SPEC-05 and SPEC-06;
- `registry/refusal-codes.json` and `registry/actions.json`;
- all `vectors/*.json`.

**Tooling:**
- venv CPython 3.12.16 with jsonschema 4.23.0, plus a `referencing` registry over all 17 schema files.
- Pure-Python Restricted JCS, `object_id` and `H_tag`. They reproduce the `three_hashes_and_signatureset` golden exactly (object_id, content_addr and signing_digest).

| Task | What was computed | Script |
|---|---|---|
| 1 §4 parity | For each of the 58 (suite, runner) pairs: keys used in vectors vs the RUNNERS Required/Optional columns vs the closed per-runner `inputs` branch. A schema-guided walk gives the per-`$defs` member census for the nested objects. | `b_s4_inventory.py`, `b_def_usage.py`, `b_nested_prose_parity.py` |
| 1 validation | All matrix and security cases, both envelopes, and the trace chain/journal states. | `b_validate_vectors.py` |
| 2 defaults | §2 table and §2.0 overrides vs runner input keys, schema types and nullability, and vector values; also the risk-class tip-age scan. | `b_defaults_check.py`, `b_defaults_tip_age_scan.py` |
| 3 JournalSeed | §2.2 prose vs schema vs all 1026 seeds: key semantics, hash-chain consistency of full-form entries, and `chain_scope` binding via a predicate-level SPEC-06 §6(4) `check_continuity()`. | `b_verified_clean_checks.py`, `poc_journalseed_*.py` |
| 4 ChainView/LogCtx | Per-field usage, prose mentions and typing. | `b_def_usage.py`, `poc_contract_surface_zero_coverage.py` |
| 5 policy-apply | The SPEC-03:193 checks evaluated at predicate level on every policy-apply vector. | `poc_policy_apply_negatives.py` |
| 6 traces / §3 | §6 path resolution, digests, RFC 7396 vs the prose, assembly inputs, §3.1 keys, and §3.2 `forbid_ward` coverage. | `poc_trace_manifest_assembly.py`, `poc_failclosed_paths_without_vectors.py` |

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Runner name sets | `b_s4_inventory.py` | Security: 43 in RUNNERS §4 = 43 in the SecurityCase enum = 43 schema branches = 43 used. Matrix: 15 at every level. §4.1–§4.6 row counts (4/10/3/6/7/15) match their headers. |
| V2 | Top-level §4 parity (draft.21 H-2 / A-04) | `b_s4_inventory.log` | 0 omitted keys in both suites. 0 keys allowed by the schema but undocumented. Documented Required = schema `required` for all 58 branches, and no vector misses a Required key. SecurityCase properties equal the documented keys for 43/43 runners. |
| V3 | `expected_host_id` / `local_host_id` / `account_upgraded` (draft.21 H-2) | C9; P1 table in `poc_failclosed_paths_without_vectors.log` | `expected_host_id` occurs 0 times anywhere. `local_host_id` is used by 9 statement vectors, and every root-cancel ADMIT carries both `local_host_id` and `pending_override`. `account_upgraded` is documented (RUNNERS:211) and backed by SPEC-03:180. |
| V4 | Schema validity | `b_validate_vectors.log` | 17/17 schemas pass the metaschema. Matrix 90/90 and security 2715/2715 cases are valid, with valid envelopes, `total_cases` = 2715 and 0 duplicate ids. The 6 trace chain states are valid ChainViewSnapshots and the 2 trace journal states are valid JournalSeeds. |
| V5 | Nested-object name parity (draft.21 H-1, names only) | `b_nested_prose_parity.log` | Prose equals schema for JournalSeed 27/27, LogCtx 22/22, Bundle 22/22, ExecutorCfg 19/19, OriginBundle 15/15 and `recovery_epoch_cutoff` 3/3. ExternalWitness is the exception (B-07, D3). |
| V6 | JournalSeed and LogCtx closed (draft.21 L-9) | C1 | 0 open object placeholders reachable from either. |
| V7 | Seed key semantics | C2 | `sessions` keyed by SHA256(UTF8(token)) in 32/32 seeds. `auth_nonces` keyed by the presented nonce in 105/105. |
| V8 | `initial_entries` | C3, C4 | In 106 seeds, all 192 full-form entries have consistent `journal_id`, `pos` 1..N and `prev_commitment`. Shorthand bodies are identical to `JournalEntry` bodies for 12/12 kinds. |
| V9 | `actual_quota_usage` key format (§4 preamble) | C5 | 9 well-formed 4-part keys (8 in vectors, 1 in trace-03). The 3 malformed keys appear only in vectors that expect `WIRE_MEMBER`. |
| V10 | `raw_wire` takes exactly one of three input forms | C6 | Enforced by a schema `oneOf`; vectors use 147 / 14 / 11. |
| V11 | Module counts and matrix coverage | C7 | Module counts 2081/237/106/104/96/91 match the CHANGELOG. The matrix covers 90/90 registry codes, and every case has `code == expected_refusal`. |
| V12 | §3.1 `origin_anchor_txid` (never `origin_txid`) | C8 | 627 vs 0 occurrences. |
| V13 | policy-apply prose (draft.21 H-3) | `poc_policy_apply_negatives.log` | RUNNERS:165 and :213 now mirror SPEC-03:193. Negatives exist for (1), (2), (3c) and the missing-statement case. |
| V14 | §6 traces | `poc_trace_manifest_assembly.log` | 86/86 named paths resolve and 10/10 digest bindings hold. The 6/6 patches give identical results under RFC 7396 and the prose, which now strips nested `null` correctly (draft.21 L-2). trace-02 steps 5/7 are pinned to `ADMIT_WARD` (draft.21 A-06). The `grant.object.…` path and the `PROFILE-agent-v1 §4` citation are fixed. |
| V15 | Risk-class defaults | `b_defaults_tip_age_scan.log` | All 8 tip-age-sensitive cases are consistent with §2 / §2.0. |
| V16 | ChainView | `b_def_usage.log` | All 25 snapshot members are used and typed. Every used field has prose semantics except `expires_at_height` (Note 3). |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| B-01 | BLOCKER | Omitted JournalSeed `chain_scope`: the RUNNERS default contradicts 2 canonical rows, and no reading reproduces all vectors | RUNNERS.md:91; SPEC-06:204, :213, :215 |
| B-02 | HIGH | 9 rows pin codes for wrongly-typed harness inputs the schema allows; handling is undefined and differs by runner | RUNNERS.md:56, :107, :134–:137, :255–:256; runner-contract :424, :437, :462, :531, :563, :4038, :4076, :4857, :4910 |
| B-03 | MEDIUM | policy-apply: 3 of 7 normative checks have no discriminating negative | SPEC-03:193; RUNNERS.md:165, :213 |
| B-04 | MEDIUM | Harness grammars and shapes used by outcome-bearing vectors are undefined | RUNNERS.md:93–:99, :109, :246, :250; schema :85, :139, :1001, :6938, :7293; SPEC-06:69, :212 |
| B-05 | MEDIUM | 7 fail-closed paths enumerated by RUNNERS/SPEC have zero vectors | RUNNERS.md:151, :153, :154, :166; SPEC-03:196 |
| B-06 | LOW | MatrixCase rejects 66 keys that RUNNERS lists as optional; 6 same-named inputs are typed inconsistently | RUNNERS.md:211–:255; schema :2622 vs :4910, :4467, :4631, :5823 |
| B-07 | LOW | 12 statements in §2 / §2.0 / §2.2 / §3.1 contradict the schema or the vector data | RUNNERS.md:40, :47, :48, :72, :73, :79, :91, :109, :138 |
| B-08 | LOW | Step-runner contracts undocumented; post-conditions that decide the verdict are named nowhere | RUNNERS.md:179, :248; schema :1329, :1743 |
| B-09 | LOW | §6 trace manifests omit inputs the steps need | RUNNERS.md:333–:355 |
| B-10 | LOW | Contract surface added or documented in draft.22 is never exercised | RUNNERS.md:104, :109; CHANGELOG.md:25 |

### B-01 — BLOCKER: omitted JournalSeed `chain_scope`

**Anchors:**
- RUNNERS.md:91: "optional `network` & `genesis` or `chain_scope` (… **defaults to verifier `(pinned_network, pinned_genesis)`**)". An omitted scope therefore means a bound journal.
- SPEC-06:204: "omitting `chain_scope` fails closed `JOURNAL_LOST`".
- SPEC-06:215, §6(4):
  - step (1): "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` …, and any `external_witness.{network, genesis}` matches -> else `CHAIN_MISMATCH`";
  - step (2): "… matching `journal_id` & `(network, genesis)` -> else `JOURNAL_LOST`".
- SPEC-06:213: every `append` runs `check_continuity()`.

**Failure scenario:**
1. `d19-mc1-inv-unbound-journal-ew-wrong-net` and `-gen` (runner `invocation`) use the seed `{journal_id, external_witness{network:"regtest" | wrong genesis}}`. The chain, invocation and grants are all mainnet.
2. Under the RUNNERS default the journal is bound, so step (2) gives `JOURNAL_LOST`. The vectors and canonical rows expect `CHAIN_MISMATCH`, and the case note says "Unbound journal…".
3. The same journal configuration in `journal_cas_fence` (`d19-mc1-cas-ew-wrong-net`/`-gen`) expects `JOURNAL_LOST`.
4. Reading "omitted" as "unbound" fixes those 2 rows but breaks 24 others, including:
   - `d19-mc1-cont-unbound-witness-commitment-defaults-main` (ADMIT; its note says "omitted chain_scope defaults to mainnet scope");
   - 10 ADMIT seeds that carry `initial_entries`;
   - `branch-continuity-pos-gap`.
5. A RUNNERS-conforming Go or Rust runner therefore emits `JOURNAL_LOST, ok:false` for 2 rows and fails byte-identity.

**PoC:** `poc_journalseed_chain_scope_default.py` → `RESULT: CONFIRMED no reading of an omitted JournalSeed chain_scope reproduces all vectors (RUNNERS-literal R1 mispredicts 2 rows, unbound R2 mispredicts 24 rows)`. Under the RUNNERS reading, the predicate matches every journal-decided vector except those 2.

**Fix:**
- Keep the RUNNERS default.
- Add `"chain_scope": null` to those 2 seeds (which then give `CHAIN_MISMATCH` by §6(4) step (1)), or re-expect `JOURNAL_LOST`.
- Make SPEC-06:204 agree with §6(4) step (1).

### B-02 — HIGH: wrongly-typed harness inputs with undefined, inconsistent codes

**Anchors:**
- The schema explicitly allows these alternative types:
  - `chain: null` (lines :4857, :4038);
  - security `mode` as any string (:4910; the matrix branch has an enum at :2622);
  - federation `policy` as a string (:4076);
  - `Bundle.manifests` and `notary_act` as strings (:531, :563);
  - `OriginBundle.card`, `roster_records` and `recovery_bindings` as strings (:462, :424, :437).
- RUNNERS documents only the normal shapes (:56, :107, :134–:137, :255–:256).
- A search of SPEC, RUNNERS, CONFORMANCE, OPEN-QUESTIONS and the profiles finds no statement covering any of these cases.

**Scenario:** the same kind of malformation maps to different codes:

| Malformation | Vector(s) → code |
|---|---|
| `chain: null` | migration → `SERVICE_MIGRATION_INVALID`; federation → `CHAIN_UNHEALTHY` |
| string instead of object | `bundle.manifests` → `WIRE_JSON`; `bundle.notary_act` → `NOTARY_REQUIRED`; `origin_bundle.card` → `ORIGIN_UNVERIFIED`; `policy` → `FEDERATION_POLICY_DENIED` |
| string instead of list | `roster_records` and `recovery_bindings` → `ORIGIN_STATUS_INCOMPLETE` |
| `mode: "bogus"` | → `SERVICE_MIGRATION_INVALID` |

Neither uniform rule reproduces this set: "treat as absent" would ADMIT the `mode` and `card` rows, and "treat as a wire refusal" misses most of the others.

**PoC:** `poc_harness_type_confusion.py` → `RESULT: CONFIRMED 9 canonical rows … same malformation maps to different codes {'null-instead-of-object': ['CHAIN_UNHEALTHY','SERVICE_MIGRATION_INVALID'], 'string-instead-of-object': [...4 codes]}`

**Fix:** add a "malformed harness input → code" table to RUNNERS and align the vectors, or remove the alternative types from the schema.

**Severity note:** strictly this meets BLOCKER criterion 1 for at least 3 rows (both `chain:null` rows and `mode`). I graded it HIGH because these are harness fault-injection inputs and the prose is silent rather than contradictory.

### B-03 — MEDIUM: policy-apply negatives incomplete

**Anchors:**
- SPEC-03:193, check (3): "`statement_kind == "config-section"`, `object_id(config_stmt.payload) == cmd.payload.arguments.statement_id`, AND `body_sha256 == config_sha256` — plus `SHA256(config_bytes) == config_sha256` … `MANIFEST_MISMATCH`".
- RUNNERS.md:165 and :213 say the same, including "optional `SHA256(UTF8(expected_config_bytes))`".

**Scenario:**
- The 7 policy-apply vectors discriminate checks (1), (2), (3c) and the missing-statement case.
- Nothing discriminates (3a) `statement_kind`, (3b) the `statement_id`/`object_id` binding, or (3d) the raw config-bytes digest.
- `expected_config_bytes` and `paired_statement_device_proof` are never supplied.
- An implementation that skips the statement-id binding passes every vector. So does one that refuses a non-`config-section` statement with `MANIFEST_UNAVAILABLE` instead of `MANIFEST_MISMATCH`.

**PoC:** `poc_policy_apply_negatives.py` → `RESULT: CONFIRMED 3/7 normative policy-apply checks have no discriminating vector: ['(3a)', '(3b)', '(3d)'] (draft.22 adds negatives only for (1),(2),(3c))`

**Fix:** add 3 negatives cloned from `d22-fix19-policy-apply-paired-bad-digest-refuse`, plus one positive that supplies `expected_config_bytes`.

### B-04 — MEDIUM: undefined harness grammars and shapes

**Anchors:**
- RUNNERS:96 and :246, and schema `QuotaUsedEntry.scope` / `BalanceAssertion.scope` (`minLength:1` only) — no grammar for quota `scope`.
- RUNNERS:99 `ManifestHeadSeed.reg_key` (`minLength:1`) vs `StatementHeadSeed.reg_key`, which does have a pattern.
- RUNNERS:93 gives the closure key as `"<subject_kind>|<id_fields>"` and lists shorthands plus `_closure_subject_key(subject, cause)`.
- RUNNERS:109 `action_profiles`, RUNNERS:250 `session_token_map`.
- SPEC-06:212 keys nonces by "(scope, nonce)".

**Scenario (from the data):**
- Quota scope strings `own:<gid>`, `row:<gid>:<ord>` and `session:<sid>` are used 14 times in 6 cases, including the matrix `QUOTA_EXCEEDED` row. No prose defines them.
- `reg_key` is `<txid>:<vout>` in 6 seeds, including the matrix `MANIFEST_ROLLBACK` row.
- Closures:
  - 0 of 23 closure seeds use the documented `|` form; 16 use `<kind>:…`;
  - the shorthands `"<txid>:<vout>"` and `"<grant_id>:<row_ord>"` are syntactically identical;
  - `_closure_subject_key` is an undefined implementation symbol;
  - the difference between `cause` and `reason` is never stated (2 seeds use only `reason`).
- `action_profiles` appears in 4 outcome-bearing vectors:
  - the profiles are partial;
  - one uses an inline `args_schema`;
  - one uses a `target_regex` member that `registry/actions.json` doesn't have.
- `session_token_map` is pinned to `JOURNAL_LOST` in 2 rows, but its meaning is defined nowhere.
- The `nonces` seed uses a grant id as "scope", while the JournalEntry nonce `scope` is an enum.

Draft.21 E3-03 asked for exactly these grammars; only the member list was regenerated.

**PoC:** `poc_journalseed_grammar_gaps.py` → `RESULT: CONFIRMED … ['session_token_map semantics (2 outcome-bearing vectors)', 'action_profiles shape (4 outcome-bearing vectors)', 'quota scope strings (14 uses)', 'manifest_heads reg_key (6 uses)', "closure key grammar (prose '|' vs data ':')"]`

**Fix:**
- Add `pattern`s plus one sentence each for quota `scope` and `reg_key`.
- Document the `:` closure grammar (or require `subject` on every closure seed).
- Alias or drop `reason`.
- Give `action_profiles` a schema `$ref` with stated defaults.
- Define `session_token_map`.

### B-05 — MEDIUM: enumerated fail-closed paths with zero vectors

**Anchors:**
- RUNNERS:166: "`local_host_id` omitted/mismatched -> `DEVICE_UNAUTHORIZED`; `pending_override` omitted/mismatched -> `MANIFEST_MISMATCH`".
- SPEC-03:196: the same rule.
- RUNNERS:151, :153 and :154 list `WARD_AUTONOMOUS_FORBIDDEN` for `verify_contract_assents`, `verify_session_open` and the `verify_member_entry_proof` operator.

**Scenario:**
- All 9 root-cancel vectors supply both `local_host_id` and `pending_override`, so neither omission path is tested. That is the defect class of draft.21 E3-02.
- All 3 root-rotate vectors are device-signed early refusals. There is no `link.grant`-signed root-rotate vector: no ADMIT and no host-mismatch.
- There are 0 `WARD_AUTONOMOUS_FORBIDDEN` vectors for session-open, contract_assents and member_entry_proof.

**PoC:** `poc_failclosed_paths_without_vectors.py` → `RESULT: CONFIRMED 7 RUNNERS-enumerated fail-closed paths have zero vectors`

**Fix:** add one vector for each of the 7 paths.

### B-06 — LOW: per-suite optional keys and type drift

**Scenario:**
- Each "Both" runner has one Optional column, yet the MatrixCase branch rejects 66 documented keys across 11 runners. The D22-FIX-13 key-parity claim holds for SecurityCase only.
- Same-named inputs are typed inconsistently:
  - `mode` is an enum in matrix but any string in security;
  - `session_lifecycle.trusted_origin_issuer_pins` accepts bare `NameStr`, although RUNNERS §4.2 says bare strings refuse;
  - top-level `log_checkpoint.predecessor_chain` (50 vectors) is untyped and uncapped, while the `LogCtx` copy (1 vector) has `maxItems 64` — the draft.21 L-9 fix reached only the latter;
  - `journal_cas_fence.initial_entries` is untyped, unlike the closed JournalSeed version;
  - `reorg_prev_checkpoint` and its proof are typed in matrix but untyped in security.

**PoC:** `poc_s4_matrix_phantom_and_type_drift.py` → `RESULT: CONFIRMED 66 documented optional keys are rejected by MatrixCase for 11 'Both' runners; 6 same-named inputs typed inconsistently`

**Fix:** generate per-suite columns from the schema, and use one `$ref` per harness concept.

### B-07 — LOW: §2 / §2.0 / §2.2 / §3.1 drift

**PoC:** `poc_s2_prose_schema_drift.py` → `RESULT: CONFIRMED 12 …`

- **D1:** `profile.max_name_history_entries` and `profile.recency_window_blocks` (RUNNERS:40, :47) are not an input of any runner.
- **D2:** §2.0 says an explicit `null` is "Same as omitted" for `statement.journal`, `owner_command.journal` and `executor_cfg.actions`, but the schema rejects `null` for all three.
- **D3:** ExternalWitness:
  - prose: `{journal_id, network?, genesis?, pos, commitment?, active_write_token}`;
  - schema: no `required` (`{}` validates), plus 2 undocumented, unused members (`witness_pos`, `witness_commitment`).
- **D4:** `mailbox_bindings` and `station_slot_bindings` are typed in the prose but are bare objects in the schema. `action_profiles` has no shape at all.
- **D5:** guardian disclosures in the traces carry `commitment_hex`, which is outside the §3.1 shape.
- **D6:** RUNNERS:48 forbids `https://` entries in `allowed_fido2_origins`, yet 10 vectors configure them. What a forbidden entry should do is unspecified; the outcomes don't depend on it.

**Fix:** regenerate these rows from the schema, add `required` to ExternalWitness, and type the binding maps.

### B-08 — LOW: step-runner contracts undocumented

**Scenario:**
- `MultiStepJournalStep` has 93 members and 0 schema descriptions.
- `expect_entries_delta` (31 uses) and `expect_closures_delta` (27) are named nowhere in prose. They decide the top-level verdict per RUNNERS:179.
- `ExtraCommitSpec.expect_pos` (3) and `restart_before` (2) are likewise unnamed.
- How the step kinds `manifest` (14), `record_closure` (6) and `replay_restart` (12) map to calls is unstated.

**PoC:** `poc_step_contract_undocumented.py` → CONFIRMED.

**Fix:** add a per-kind step table to RUNNERS and descriptions to the step definitions in the schema.

### B-09 — LOW: §6 trace manifests omit needed inputs

**Scenario:** §6 never names:
- `trusted_origin_issuer_pins` in trace-02 and trace-04. With the §2 default `[]`, the ADMIT_WARD steps would fail origin verification.
- trace-04 `grant_ref`.
- The slot key for the guardian disclosure.
- How `majority_disclosure` maps to `opened_majority_unix` and `majority_salt_hex`.

The shorthands `jr`, `ba` and `bb` also remain. Draft.21 Note 4 is still open.

**PoC:** `poc_trace_manifest_assembly.py` → CONFIRMED.

**Fix:** name these inputs in §6.2 and §6.4.

### B-10 — LOW: untested contract surface

**Scenario:**
- `ExecutorCfg.trusted_epoch_anchor`, new in D22-FIX-10: 0 of 526 executor configurations use it (the TEA is only ever passed as a top-level input, 47 times).
- `Bundle.notary_log_ctx`: 0 uses.
- LogCtx: 10 of 22 members unused, including all `reorg_prev_*`.
- JournalSeed: 4 of 27 members unused.
- 86 documented §4 keys across 26 runners are never used, including `owner_command.expected_config_bytes`.
- No `chain_patch` contains a `null`, so the corrected RFC 7396 nested-`null` rule is untested.

**PoC:** `poc_contract_surface_zero_coverage.py` → CONFIRMED.

**Fix:** add an invocation vector using `executor_cfg.trusted_epoch_anchor` with `notary_log_ctx`, and one patch containing a nested `null`. Prune or mark the dead keys.

## 4. Notes (unconfirmed / no outcome impact)

1. **`pos >= 1` claim.** The replay-vs-header-only rule exists only in prose and in the schema's description text. `JournalSeed.pos` is `Uint53`, so no keyword enforces it. One seed exercises the header-only case; none tests an explicit `pos` equal to the number of entries.
2. **Implementation-derived expectations.** 614 of 2715 security vector notes cite reference-implementation line numbers (`L####`, "kills L…"). B-01 and B-02 come from this group; none of the `d22-*` cases do.
3. **`expires_at_height`.** One ChainView use, in an ADMIT case, with no prose definition. It appears to be informative only.
4. **Recovery fence.** `d19-mc1-cas-rec-boundary-7201-cleared-admit` clears the fence using only the recovery entry's own `boundary_header_time`. SPEC-06 §6(5) speaks of clearing via a `boundary` entry, while §6(4)(3) only checks `header_time > fenced_at + 7200s`. My predicate follows §6(4)(3) and matches all 5 such vectors; worth flagging to the journal slice.
5. **`init_verifier`.** All 15 refusal vectors expect `ORIGIN_UNVERIFIED`, including those with malformed `binding_profile` or `enabled_modules`. RUNNERS:196 states that code only for pins, but can be read as covering all constructor validation.
6. **`notary_act` Required column.** The wording is ambiguous about whether `chain` is required in Matrix. The schema requires it in both suites.

## 5. Files created

All are in `audit-artifacts/draft22-cold-pre-rc1/work/B-runner-contract/`. Each script has a `.log`, and the inventory, validation, usage and defaults scripts also write a `.json`.

- **Shared helpers:** `bcommon.py`
- **Census and checks:**
  - `b_s4_inventory.py`
  - `b_validate_vectors.py`
  - `b_def_usage.py`
  - `b_nested_prose_parity.py`
  - `b_defaults_check.py`
  - `b_defaults_tip_age_scan.py` (adapted from draft.21 slice A)
  - `b_verified_clean_checks.py`
- **PoCs:**
  - `poc_journalseed_chain_scope_default.py`
  - `poc_harness_type_confusion.py`
  - `poc_policy_apply_negatives.py`
  - `poc_journalseed_grammar_gaps.py`
  - `poc_failclosed_paths_without_vectors.py`
  - `poc_s4_matrix_phantom_and_type_drift.py`
  - `poc_s2_prose_schema_drift.py`
  - `poc_step_contract_undocumented.py`
  - `poc_trace_manifest_assembly.py`
  - `poc_contract_surface_zero_coverage.py`
- **Runner:** `run_all_pocs.py` and `run_all_pocs.log` (10/10 CONFIRMED in about 20 s, byte-identical across 2 runs).
