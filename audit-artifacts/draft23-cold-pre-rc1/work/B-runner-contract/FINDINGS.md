<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I found 1 BLOCKER, 0 HIGH, 4 MEDIUM and 6 LOW in slice B on draft.23 (`945e99c`). All 10 PoCs print `RESULT: CONFIRMED`, and two full runs gave byte-identical logs.

- **Fixed since draft.22:**
  - Top-level parity across RUNNERS, schema and vectors is exact for all 58 runner branches.
  - MatrixCase no longer rejects any of the 66 documented optional keys.
  - All 2,903 runner-dispatched cases and all trace states validate.
  - The omitted `JournalSeed.chain_scope` default is now consistent: 0 of 55 dependent seeds are mispredicted.
- **Still blocking:** the rewrite that fixed BLK-4 left one `journal_cas_fence` row with an explicit `chain_scope: null`. That row is now not derivable from the text (B-01).

# Slice B — `B-runner-contract` (SealLink `v1.0.0-draft.23`, `945e99c`)

## 1. Scope & method

This slice was clean-room: no `tools/*.py` or other implementation code was read.

**Corpus read:**
- `vectors/RUNNERS.md` §1–§7;
- `schemas/runner-contract.schema.json`, `schemas/profile-artifact.schema.json` (`NameHistoryCursor`), `conformance/schemas/chainview.schema.json`;
- the relevant parts of SPEC-02, SPEC-03, SPEC-04, SPEC-05, SPEC-06 and SPEC-07, PROFILE-artifact-v1 and PROFILE-mail-v1;
- `registry/refusal-codes.json` and `registry/actions.json`;
- all 9 `vectors/*.json` files;
- the canonical NDJSON, used only to locate rows.

**Tooling:**
- venv CPython 3.12.16 with jsonschema 4.23.0 and referencing 0.35.1. The registry is built from the 17 schema `$id`s, and all 2,048 `$ref`s resolve.
- Pure-Python Restricted JCS and `H_tag`, used to recompute journal `c(0)`.
- The draft.22 slice-B helpers were adapted in `bcommon.py`.

| Task | What was computed | Script |
|---|---|---|
| 1 Key parity | §4 Required/Optional columns vs the closed per-runner `inputs` branches vs the keys used in the vectors (58 branches). Nested prose vs schema vs usage for 20 harness objects. Same-name type consistency. | `b_s4_inventory.py`, `b_def_usage.py`, `b_nested_prose_parity.py`, `poc_type_drift.py` |
| 2 Closedness/defaults | Closedness of JournalSeed, LogCtx, ChainView and NameHistoryCursor. Every §2/§2.0/§2.2 default compared with SPEC/PROFILE and schema. `chain_scope` evaluated with a predicate-level SPEC-06 §6(4) `check_continuity()`. | `b_verified_clean_checks.py`, `poc_cas_null_chain_scope.py`, `poc_default_journal_ids.py` |
| 3 Validation | Matrix (root `oneOf` + MatrixCase) and security (one SecurityConformanceDocument pass). Traces: chain, patched-chain and journal states, executor configs, issuer pins. Negative fixtures checked to be invalid. | `b_validate_vectors.py` (93 s) |
| 4 Grammars | Alternate-type inputs, JournalSeed grammars, §5/§6 field and path parity, and the lead's omission-default inventory. | `b_alt_types_scan.py`, `b_journalseed_grammar.py`, `b_s6_path_resolution.py`, `b_omission_census.py`, `poc_omission_defaults_inventory.py`, `poc_h10_residual.py`, `poc_s5_expectation_fields.py`, `poc_trace02_majority_path.py` |
| 5 D23-FIX-11 | The `log_fraud` / `member_entry_proof` pins, the "complete tables" claim, and `ExecutorCfg.trusted_epoch_anchor`. | `b_verified_clean_checks.py`, `poc_coverage_residuals.py` |
| 6 Regression | Every prior slice-B item plus BLK-4, H-10, M-20, M-22, L-1, L-2, L-3 and L-6. | all of the above, `poc_traceability_ids.py` |

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Runner name sets | `b_s4_inventory.log` | 43 security runners in RUNNERS = enum = schema branches = vectors; matrix 15 at every level. §4.1–§4.6 row counts 4/10/3/6/7/15 match their headers. |
| V2 | §4 top-level key parity (prior H-2/L-3) | `b_s4_inventory.log`, `b_verified_clean_checks.log` | 0 used-but-undocumented keys. 0 documented keys rejected by the schema (draft.22 had 66 for MatrixCase). 0 schema-only keys. Required column = schema `required` for 58/58 branches, and 0 vectors miss a Required key. |
| V3 | Draft 2020-12 validation | `b_validate_vectors.log` | 17/17 schemas pass the metaschema; 2,048/2,048 `$ref`s resolve. Matrix 90/90 valid (root + MatrixCase). Security 2,813/2,813 valid, envelope valid, `total_cases` = 2813, 0 duplicate ids, and `RefusalMatrixDocument` rejects the security document. Traces: 6 chain states, 5 `chain_patch`-applied states, 2 journal states, 4 executor configs and 2 issuer pins are valid. All 17 negative ChainView fixtures and 10 negative schema fixtures are invalid as required. |
| V4 | Closedness | `b_verified_clean_checks.log` | JournalSeed, LogCtx, every ChainView object definition and NameHistoryCursor are closed. ChainView maps have typed values but no `propertyNames` (Note 6). |
| V5 | `NameHistoryCursor.custody_broken` (D23-FIX-07a) | same; tier2 census | Closed schema with 11 required members, `custody_broken: boolean`. The PROFILE-artifact §2 prose lists it. All 43 cursor instances carry it; `true` occurs on 3 cursors. 2 rows refuse `NAME_WRITER_UNVERIFIED` via `require_custody_chain`. |
| V6 | Nested prose = schema | `b_nested_prose_parity.log` | Equal for 18 objects: JournalSeed 27, ExternalWitness 6 (required `{journal_id, pos, active_write_token}`), `recovery_epoch_cutoff` 3, ClosureSeed 7, AuthNonceSeed 7, QuotaUsedEntry 4, QuotaWatermarkEntry 2, SessionSeed 13, ManifestHeadSeed 8, LogHeadSeed 22, StatementHeadSeed 8, MigrationAppliedSeed 6, LogCtx 22, Bundle 22, ExecutorCfg 19, OriginBundle 15, TrustedOriginIssuerPin 3, NameHistoryCursor 11. The exceptions are in B-08. |
| V7 | Omitted `JournalSeed.chain_scope` (prior BLK-4) | `poc_cas_null_chain_scope.log` Part B | RUNNERS:91 and SPEC-06:204 now agree on "bound to pins". 55 seeds depend on how omission is read: "bound" mispredicts 0 (draft.22: 2), "unbound" mispredicts 24. The two draft.22 rows now carry an explicit `null` and derive `CHAIN_MISMATCH`. |
| V8 | H-10 table | `b_verified_clean_checks.log` | 9/9 documented mappings match the 9 prior rows. |
| V9 | M-20 | same | RUNNERS:196 now states a uniform `ORIGIN_UNVERIFIED`; all 16 `init_verifier` refusal rows use it. |
| V10 | M-22 grammars | `b_journalseed_grammar.log`, schema | Quota `scope` and `reg_key` patterns are stated in both prose and schema. Closure keys use the `:` grammar: of 28 keys, 21 are canonical, 5 are shorthands (all disambiguated by `cause`) and 2 are free-form labels with `subject`. Nonce keys conform. `session_token_map` is defined (RUNNERS:256). `PendingOverride` is closed, with semantics in SPEC-03:196. All 13 instances carry `override_id`, `host_id` and `started_height`. |
| V11 | D23-FIX-11 | `b_verified_clean_checks.log` | `trusted_origin_issuer_pins` is in RUNNERS and schema for `log_fraud` (used by 4/174 rows) and `member_entry_proof` (1/11). `ExecutorCfg.trusted_epoch_anchor` has the same name in RUNNERS §2.2, the schema and 1 vector; see B-10 for coverage. |
| V12 | Refusal codes | inline check | The `CanonicalNdjsonRow` enum equals the 90 registry codes. All 87 security codes and 37 nested step codes are registered. Matrix covers 90/90. 0 verdict/refusal invariant violations. |
| V13 | Prior M-23 (B-05) | `b_verified_clean_checks.log` | All 7 fail-closed paths now have vectors (the `d23-fix14-m23-*` rows plus `contract_assents`). |
| V14 | Defaults stated one way | inline checks | These agree across RUNNERS and SPEC/PROFILE (the schema states no defaults except the `signer_class` description):<br>• risk classes: statement, owner_command, assent, credential, migration = 1; verdict, session_open, artifact-standard = 2; artifact-hardened = 1;<br>• `record_head`, `require_history`, `allow_reinstatement` = true;<br>• `max_total_0x14_steps` 16384;<br>• `mode` "activate";<br>• `effective_height` = `started_height` + 1008;<br>• `signer_class` "role";<br>• `actions` null ≡ omitted (the schema now admits null).<br>Exceptions: B-04, B-06, B-07, B-09(a). |
| V15 | §6 traces | `b_s6_path_resolution.log` | 24 dotted data paths named in §6: 23 resolve, 1 does not (B-02). trace-02/04 issuer pins equal the derived `{name, registration}`. The disclosure shape matches §3.1. |
| V16 | §5 section parity | inline check | Every data section/subsection is listed in §5.1–§5.3 and vice versa. Field names are the exception (B-03). |
| V17 | Determinism | `run_all_pocs.log`, `run_all_pocs.run2.log` | Byte-identical, sha256 `ecb01a91…9e29`. |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| B-01 | BLOCKER | `journal_cas_fence` explicit `chain_scope: null` row expects `JOURNAL_LOST`; the draft.23 text gives ADMIT or `CHAIN_MISMATCH` | SPEC-06:204, :213, :215; RUNNERS:91, :257; security-conformance.json:1860 (NDJSON 2112) |
| B-02 | MEDIUM | RUNNERS §6.2 majority-disclosure path does not exist in trace-02 (lead cross-check #1) | RUNNERS:338; trace-02:1511–1514; SPEC-04:40 |
| B-03 | MEDIUM | §5.2 expectation-field names do not match the ledger data (lead cross-checks #2 and #3) | RUNNERS:307, :308; ledger:447, :782, :823; SPEC-02:235–246 |
| B-04 | MEDIUM | Omitted top-level `chain_scope` default for `journal_cas_fence` / `replay_journal_tamper` is unstated; 12 rows depend on it | RUNNERS:91, :256, :257; SPEC-06:204 |
| B-05 | MEDIUM | H-10 residual: the "exhaustive" malformed-input table omits 2 schema-admitted alternates used by 4 rows, plus 10 explicit-null inputs | RUNNERS:110–115; schema :903, :6770 |
| B-06 | LOW | `credential.supported_kinds` default is unstated; 18 ADMIT rows rely on "omitted = all kinds" | SPEC-05:117; RUNNERS:236 |
| B-07 | LOW | §2.0 default journal-id digests contradict their own formula | RUNNERS:70, :71 |
| B-08 | LOW | Residual type drift and open or undefined harness members | schema :473, :734 vs :2727/:5005, :8869; chainview :208–209 |
| B-09 | LOW | RUNNERS text drift with no row impact, incl. regtest `D` (lead cross-check #4) | RUNNERS:126, :336, :48, :172; SPEC-02:49; SPEC-03:102 |
| B-10 | LOW | Coverage residuals: policy-apply check (3b), executor TEA, RFC 7396 null, unused members, undescribed step members | SPEC-03:193; RUNNERS:109, :252 |
| B-11 | LOW | CHANGELOG "strict 1-to-1 traceability" mislabels slice-B IDs | CHANGELOG.md:7, :24, :27, :30 |

**Lead cross-checks:**

| # | Verdict | Literal-runner effect | Finding |
|---|---|---|---|
| 1 | CONFIRMED | Fails to execute trace-02 (KeyError), or withholds the opening, which gives `ORIGIN_STATUS_INCOMPLETE` on ≥3 admit rows | B-02 MEDIUM |
| 2 | CONFIRMED | 7/7 criticality rows have no `expected_*` fields: KeyError, or vacuous PASS | B-03(a) MEDIUM |
| 3 | CONFIRMED | 2/2 `0x13` frames use `b2_reg_*`, so `decoded.reg_txid` raises KeyError. The `0x0c` names also differ from SPEC-02 (`target_reg_*`). | B-03(b) MEDIUM |
| 4 | CONFIRMED (text only) | No row changes. The only regtest ChainView lineages are 3 and 10 blocks old. The 2 regtest Tier-2 `NAME_EXPIRED` rows take `D` from the SPEC-02 profile. | B-09(a) LOW |

### B-01 — BLOCKER: explicit `chain_scope: null` on `journal_cas_fence` cannot be derived

**Anchors:**
- RUNNERS:91: "only an explicit `"chain_scope": null` creates an unbound journal tested under `SPEC-06 §6(4)(1)`".
- SPEC-06:204 (rewritten by draft.23): "a persisted non-empty journal (`pos > 0` or `witness_pos > 0` or `witness_commitment` set) lacking `chain_scope` fails closed `JOURNAL_LOST` …, whereas an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below". Draft.22's text was "omitting `chain_scope` fails closed `JOURNAL_LOST`".
- SPEC-06:213: "Every `append` MUST execute `check_continuity()` unconditionally".
- SPEC-06:215, step (1): "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches … -> else **`CHAIN_MISMATCH`**".
- RUNNERS:257: Replica A is initialised with `(journal_id, chain_scope, external_witness, …)` and then attempts `append(append_kind, append_body)`.

**Scenario:**
- Row `d19-mc1-cas-null-chain-scope-lost` (security-conformance.json:1860, NDJSON 2112) has these inputs:
  - `chain_scope: null`;
  - no initial entries;
  - an external witness `{journal_id, pos 0, active_write_token 1, commitment}` with no network or genesis; the commitment equals `c(0)` for main and the pinned genesis;
  - the same `nonce` append body that ADMITs in `d19-mc1-cas-rec-boundary-7201-cleared-admit` and `-bnd-entry-7201-cleared-admit`.
- Expected: `REFUSE JOURNAL_LOST`. The note says "FencedJournal.append with chain_scope=None MUST refuse JOURNAL_LOST."

Readings of the text, tested against all 5 explicit-null rows:

| Reading | This row | Other 4 rows (2 invocation, 2 name_resolve; all expect `CHAIN_MISMATCH`) |
|---|---|---|
| R1 (text as written): binding succeeds, the journal is intact, the append runs | ADMIT | all derive |
| R2: treat `external_witness.commitment` as an explicit witness commitment | `CHAIN_MISMATCH` | all derive |
| R3: treat `null` as "lacking" for non-empty journals | `JOURNAL_LOST` | all 4 mispredicted |
| R4: binding happens only inside verifier entrypoints; a bare `append` on an unbound journal refuses `JOURNAL_LOST` | `JOURNAL_LOST` | all derive |

R4 reproduces all 5 rows but is stated nowhere. It also contradicts SPEC-06 §6(2)/(4), which put binding inside `check_continuity()`, and RUNNERS §2's verifier pins.

The draft.22 Go peer passed this row under the old text. Draft.23's rewrite removed that basis.

**PoC:** `poc_cas_null_chain_scope.py` → `RESULT: CONFIRMED d19-mc1-cas-null-chain-scope-lost expects JOURNAL_LOST but SPEC-06 §6(1)/(4)(1) give continuity OK (append -> ADMIT) [R2: CHAIN_MISMATCH]; the only JOURNAL_LOST reading (R3) breaks [4 rows]; all 55 omitted-scope rows derive`

**Fix:** Either state R4 in SPEC-06 §6(4) and the RUNNERS `journal_cas_fence` row, or re-expect this row as ADMIT. Then re-pin the NDJSON.

### B-02 — MEDIUM: trace-02 majority path

**Anchors:**
- RUNNERS:338: "`opened_majority_unix = majority_disclosure.majority_unix`".
- trace-02:1511–1514: the data is `majority_disclosure.{commitment_hex, salt_hex, majority_obj: {majority_unix: 2363241600}}`.
- SPEC-04:40: with `claims.majority_commitment` present, verifiers "MUST require off-chain disclosure … before admitting any guardian action: withheld disclosure refuses **`ORIGIN_STATUS_INCOMPLETE`**".
- The trace-02 origin is a person with a guardian policy, and its `majority_commitment` equals `commitment_hex`.

**Scenario:**
- A runner that follows RUNNERS literally raises KeyError and cannot run trace-02.
- With a lenient getter it presents no opening. Then `trace-02#step-3` (ADMIT), `#step-5` and `#step-7` (ADMIT_WARD) become `ORIGIN_STATUS_INCOMPLETE`.

**PoC:** `poc_trace02_majority_path.py` → `RESULT: CONFIRMED … literal runner fails trace-02 or withholds the opening -> ORIGIN_STATUS_INCOMPLETE on >= 3 admit rows`

**Fix:** Change §6.2 to `majority_disclosure.majority_obj.majority_unix`, or flatten the data.

### B-03 — MEDIUM: §5.2 field vocabulary

**Anchors:**
- RUNNERS:307: `opreturn_criticality[]` "asserts `expected_action`, `expected_criticality`, `expected_loc_type`".
- RUNNERS:308: "`reg_txid`/`reg_vout` [on `0x0c`/`0x13`]".

**Scenario:**
- **(a) Criticality:** all 7 items (ledger:447) carry only `decoded`:
  - 5 have `{action, critical_scope}`;
  - 2 have `{action, advisory, commitment, loc_type, version}`.
- **(b) Frames:** the two `0x13` frames (ledger:782, :823) use `b2_reg_txid`/`b2_reg_vout`. SPEC-02:235/:238 name the `0x0c` fields `target_reg_*`, while the `0x0c` data uses `reg_*`.
- **Undefined vocabulary:** `decoded.version` (25/25 frames), `critical_scope` and `advisory` are not defined anywhere.
- **Effect:** a literal runner fails on 9 rows, or asserts nothing.

**PoC:** `poc_s5_expectation_fields.py` → `RESULT: CONFIRMED 7/7 opreturn_criticality rows lack the asserted expected_* fields and 2/2 0x13 opreturn_frames rows use b2_reg_* instead of RUNNERS' reg_*; a literal runner fails to execute 9 rows`

**Fix:** Rewrite the §5.2 bullets to the data's field names, and define `critical_scope`, `advisory` and `version`.

### B-04 — MEDIUM: top-level `chain_scope` default unstated (lead request: omission inventory)

**Anchors:**
- RUNNERS:91 scopes the default to JournalSeed: "when `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults …".
- RUNNERS:257 (`journal_cas_fence`) and :256 (`replay_journal_tamper`, which also takes `network` and `genesis`) give no default.
- SPEC-06:204 makes "a persisted non-empty journal … lacking `chain_scope`" refuse `JOURNAL_LOST`. Its harness exception covers only "an omitted `JournalSeed.chain_scope`".

**Scenario:** 12 `journal_cas_fence` rows derive only if the JournalSeed default is applied by analogy.
- SPEC-06's "lacking" rule mispredicts 8 of them, including 4 ADMITs:
  - `d19-mc1-cas-rec-boundary-7201-cleared-admit`
  - `d19-mc1-cas-bnd-entry-7201-cleared-admit`
  - `d19-mc1-cas-record-closure-idempotent-admit`
  - `d19-mc1-jcf-noew-lag-one-admit`
- An "unbound" reading turns all 12 into `CHAIN_MISMATCH`.

**Omission inventory, beyond the lead's raw-payload keys:**
- **Unstated and outcome-bearing (U):** this item, and `supported_kinds` (B-06).
- **Omission behaviour stated in owning text (S), 12 keys:**
  - `use_txid` (SPEC-06:64);
  - `local_executor_pin` (SPEC-07:36);
  - holder/dest proofs (SPEC-07:39);
  - `anchor_height` + `anchor_time` (SPEC-05:46);
  - `prev_verdict` (SPEC-05:85);
  - `heartbeat_max_blocks` (SPEC-05:102: "optional verifier-configured"; `d16-b05-…-admit` ADMITs with a head 30,010 blocks old);
  - `private_body_hex` (SPEC-03:104);
  - `actual_message_meta` (PROFILE-mail:86);
  - `trusted_checkpoint` / `current_time` (PROFILE-artifact:55);
  - `allow_unresolved_voluntary_rebind` (PROFILE-artifact:71);
  - `federation.chain` (SPEC-07:70);
  - `journal` (RUNNERS:90).
- **Unstated but no row depends (N):**
  - `issuer_role.require_custody_chain` / `resolve_at_tip`: 5 rows omit it, 0 have a custody break;
  - `expected_audience` / `expected_channel_binding` vs the AuthNonceSeed record: all 19 pairs agree.

**PoC:** `poc_omission_defaults_inventory.py` → `RESULT: CONFIRMED 2 additional optional-input omission defaults are outcome-bearing but unstated (30 dependent rows): ['journal_cas_fence.chain_scope', 'credential.supported_kinds']`

**Fix:** Extend the RUNNERS:91 sentence to every harness input that seeds a journal.

### B-05 — MEDIUM: H-10 table incomplete

**Anchors:**
- RUNNERS:110: "clean-room runners MUST map each malformed harness input to its exact documented code"; it lists 9 mappings.
- The schema also admits:
  - `FederationPeerCtx.manifests` `oneOf[map, string]` (:903);
  - `trusted_checkpoint` `anyOf[TrustedHeaderCheckpoint, object, string]` (:6770).

**Scenario:**
- `d17-mut-fed-pii-nondict-manifests-refuse` (NDJSON 1930) expects `FEDERATION_POLICY_DENIED`. The table's own analogy (`bundle.manifests` → `WIRE_JSON`) predicts a different code. The expected code is reachable only through two unrelated Phase-2 policy defects in the same row: `disclosure_fields` and `peer_id` are both omitted.
- Three `trusted_checkpoint` rows (string, `{height}`, missing `recent_11_times`) expect `TICKET_PROOF_INVALID`. That is derivable from PROFILE-artifact, but the table does not list them.
- 10 explicit-null inputs have no §2.0 "Explicit null" cell: `assent.origin_bundle` ×4, `notary_act.anchor_txid`, `migration.dest_accept_stmt`, and step `executor_cfg` / `grant_env` / `contract_env`.

**PoC:** `poc_h10_residual.py` → `RESULT: CONFIRMED 4 canonical rows use schema-admitted alternate input types missing from the 'exhaustive' H-10 table (+10 explicit-null inputs without stated behaviour)…`

**Fix:** Add the missing rows (and a general null ≡ omitted rule), or remove the alternate types from the schema. Make the federation row discriminate.

### B-06 — LOW: `supported_kinds` default

**Anchors:** SPEC-05:117: "Supported `credential_kind` -> `WIRE_TYPE`". RUNNERS:236 names the key with no default.

**Scenario:** 18 credential ADMIT rows omit it. `branch-cred-unsupported-kind` sets it and expects `WIRE_TYPE`.

**PoC:** `poc_omission_defaults_inventory.py` (U group).

**Fix:** State "omitted ⇒ every `credential_kind` is supported".

### B-07 — LOW: default journal ids

**Anchors:** RUNNERS:70 states `SHA256(UTF8("au-j"))` = `75d8b218…`; RUNNERS:71 states `SHA256(UTF8("sl-j"))` = `022d29a1…`.

**Scenario:** The actual digests are `5cf112c0…` and `f7ae9a83…`. Three rows use these default journals, but no outcome depends on the id.

**PoC:** `poc_default_journal_ids.py` → `RESULT: CONFIRMED 2 documented default journal_id digests disagree with their own formula`

**Fix:** Correct the prefixes, or drop them.

### B-08 — LOW: type drift and open or undefined members

**Scenario:** 27 input names have different schemas in different branches. Excluding the documented alternates, 14 remain unexplained:
- `reorg_prev_checkpoint(_proof)` and `assent_batch_proof`: untyped in security, typed in matrix;
- `cert_entry_proof.trust_root_pin`: `object` instead of `NamePin`;
- `expected_owner_policy`: `object` instead of `OwnerScriptPolicy`;
- `journal_cas_fence` `witness_commitment` / `witness_pos`: plain string / integer;
- the `commit_edge` / `two_phase_commit` `raw_*` and `executed_resource_path` inputs: missing the `\n` and length limits;
- `name`: plain string;
- `pinned_network`: plain string;
- `max_history_steps`: unbounded in `name_resolve`, 1..16384 in tier2;
- `anchor_txid`: strict in `verdict`, nullable elsewhere;
- `manifests`: open in `M:federation`.

Other drift:
- Top-level `log_checkpoint.predecessor_chain` (59 rows) is untyped and uncapped. The LogCtx version (1 row) is typed with `maxItems` 64.
- `StatementHeadSeed.reg_key` allows leading zeros; `ManifestHeadSeed.reg_key` does not.
- `initial_guardian_disclosures` is an open `object`.
- `ActionProfileOverride`: `target_regex` is defined in no normative file, yet `d16-mut-quota-…` uses it. 10 of its 20 members have no documented default.
- ChainViewTx has both `mempool` and `in_mempool`; only `in_mempool` has prose semantics (3 uses of `mempool`).

**PoC:** `poc_type_drift.py` → CONFIRMED.

**Fix:** Use one `$ref` per harness concept, close the remaining maps, and define or remove `target_regex` and `mempool`.

### B-09 — LOW: text drift with no row impact

**Scenario:**
- (a) RUNNERS:126 gives "`D = 36000` on Namecoin" without the regtest `D = 30` from SPEC-02:49.
- (b) RUNNERS:336 still uses the shorthand `journal=jr`.
- (c) RUNNERS:48 says forbidden FIDO2 origins are "silently ignored/rejected", which describes two different behaviours.
- (d) The §3.3 statement row (RUNNERS:172), stage 4, omits SPEC-03:102's "non-FIDO2 `expected_policy`" device-proof rejection.

**PoC:** `poc_runners_text_drift.py` → CONFIRMED (no row depends).

**Fix:** Editorial fixes for each item.

### B-10 — LOW: coverage residuals

**Scenario:**
- Policy-apply check (3b), `object_id(payload) == statement_id`, still has no discriminating negative. Checks (3a), (3c) and (3d) now do.
- `ExecutorCfg.trusted_epoch_anchor` is used only in `d23-fix14-l3-…-admit`, an ADMIT that a runner ignoring the member also passes. The lead found that the same row depends on raw-input omission.
- No `chain_patch` contains a nested `null`, so the RFC 7396 deletion rule is untested.
- Never-used members: LogCtx 10/22, JournalSeed 4/27, ExecutorCfg 4/19, Bundle 2/22. Across 26 runners, 81 documented keys are never used.
- The step definitions have 160 members and 0 descriptions, and the meaning of `expect_*_delta` is undefined.

**PoC:** `poc_coverage_residuals.py` → CONFIRMED.

**Fix:** Add a (3b) negative, an executor-TEA negative and a null patch; describe the step members.

### B-11 — LOW: traceability labels

**Anchors:**
- CHANGELOG:7 claims "1-to-1 `D23-FIX-01`–`D23-FIX-20` traceability".
- CHANGELOG:30, D23-FIX-17 (digest framing), cites "R22-5 BLK-4"; BLK-4 is the `chain_scope` default.
- CHANGELOG:24, D23-FIX-11, cites "R22-5 BLK-5"; BLK-5 is the same-block inert update, fixed by D23-FIX-12.
- H-10 and M-22 are cited by no D23-FIX entry. RUNNERS:110 cites H-10 under D23-FIX-14, whose CHANGELOG entry (:27) does not list H-10.

**PoC:** `poc_traceability_ids.py` → CONFIRMED.

**Fix:** Correct the ID map.

## 4. Prior-finding regression

| draft.22 ID | draft.23 status | Evidence |
|---|---|---|
| BLK-4 / slice B-01 | PARTLY | Omitted JournalSeed default fixed (V7). New explicit-null contradiction (B-01); `journal_cas_fence` default unstated (B-04). |
| H-10 / slice B-02 | PARTLY | 9/9 documented rows match (V8). Residual: B-05. |
| M-20 | FIXED | V9 |
| M-22 / slice B-04 | PARTLY | V10. `target_regex` and `ActionProfileOverride` defaults remain (B-08). |
| L-1 | FIXED | `CanonicalNdjsonRow` has 5 closed members. |
| L-2 | PARTLY | The phantom bullet, `rules`, merkle row order, `prev_roster` and the `schema` pointer are fixed. Decoded vocabulary and field names remain (B-03). |
| L-3 / slice B-06 (MatrixCase) | FIXED (keys); PARTLY (types) | 0 rejected keys (V2); type drift in B-08. |
| L-3 / slice B-07 (§2 drift) | PARTLY | D1–D5 fixed (ExternalWitness `required`, null `journal`/`actions`, typed binding maps, `commitment_hex`). D6 wording remains (B-09c). |
| L-3 / slice B-08 (steps) | PARTLY | Post-condition names and per-kind call targets are now in RUNNERS; 160 step members are undescribed (B-10). |
| L-3 / slice B-09 (§6) | PARTLY | Pins, `grant_ref`, slot key and branch names fixed. Majority path wrong (B-02); `jr` remains (B-09b). |
| L-3 / slice B-10 (untested surface) | PARTLY | TEA has 1 ADMIT-only row, `notary_log_ctx` 1 use, 81 keys never used, no null patch (B-10). |
| L-6 | FIXED | Stage order, `NAME_OWNER_MISMATCH`, `0x09` and `bearer_token` adoption fixed. Stage-4 nit in B-09d. |
| M-21 / slice B-03 | PARTLY | (3a), (3c), (3d) covered; (3b) missing (B-10). |
| M-23 / slice B-05 | FIXED | V13 |

## 5. Notes (unconfirmed)

1. **Reading R4 for B-01.** "Only verifier entrypoints bind" is the one reading that reproduces all five explicit-null rows. If that is the intent, B-01 becomes a documentation omission rather than a contradiction.
2. **Implementation-flavoured vector notes.** 43 vector notes still use Python idioms (`None`, `ValueError`, `PermissionError`, `_record_closure_checked`, `from_dict`). The D23-FIX-13 claim of zero remaining `L####` references holds (0).
3. **`max_history_steps`.** RUNNERS defines it as a harness override, while SPEC-02:38 says the 16384 bound is "NOT an operator-configurable constructor knob". No row conflicts; a one-line harness carve-out in SPEC-02 would remove the tension.
4. **`PendingOverride` optional members.** The schema requires only `override_id`, so the semantics of an omitted `host_id` or `started_height` are undefined. No row exercises them.
5. **Older notes unchanged.** The ambiguous `notary_act` Required column (prior Note 6) and the `pos >= 1` rule existing only in prose/description (prior Note 1) are unchanged.
6. **ChainView map keys.** `blocks`, `txs`, `names` and `outputs` have typed values but no `propertyNames`, so the "decimal vout string" and Hex64 key rules are prose-only.
7. **Raw-payload class.** Per the lead's instruction, I did not re-examine the raw-payload omission class in other runners.

## 6. Files created

All files are in `audit-artifacts/draft23-cold-pre-rc1/work/B-runner-contract/`. Each script has a `.log`, and the census, validation, usage and grammar scripts also write a `.json`.

- **Shared helpers:** `bcommon.py`
- **Census and checks:**
  - `b_s4_inventory.py`
  - `b_def_usage.py` (also writes `b_def_instances.json`)
  - `b_nested_prose_parity.py`
  - `b_validate_vectors.py`
  - `b_alt_types_scan.py`
  - `b_journalseed_grammar.py`
  - `b_omission_census.py`
  - `b_s6_path_resolution.py`
  - `b_verified_clean_checks.py` (15/15 PASS)
- **PoCs:**
  - `poc_cas_null_chain_scope.py`
  - `poc_trace02_majority_path.py`
  - `poc_s5_expectation_fields.py`
  - `poc_omission_defaults_inventory.py`
  - `poc_h10_residual.py`
  - `poc_default_journal_ids.py`
  - `poc_type_drift.py`
  - `poc_runners_text_drift.py`
  - `poc_coverage_residuals.py`
  - `poc_traceability_ids.py`
- **Runner:** `run_all_pocs.py`, with `run_all_pocs.log` and `run_all_pocs.run2.log` (10/10 CONFIRMED, byte-identical).
- **Reference only:** `prior_d22/` holds unmodified copies of the draft.22 slice-B scripts.
