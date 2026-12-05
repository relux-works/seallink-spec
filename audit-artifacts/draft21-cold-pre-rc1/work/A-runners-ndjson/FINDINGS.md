# Slice A — Clean-room runner / NDJSON contract (SealLink v1.0.0-draft.21, `bd4e015`)

*(Report returned by the slice-A auditor; saved verbatim by the lead because the sub-agent environment could not write `.md` files. The lead independently re-checked A-01, A-02 and the A-04 `expected_host_id` item against the raw artifacts; see `../lead/LEAD-LOG.md`.)*

**Answer to the slice question: NO.**
- Following `vectors/RUNNERS.md` literally, my independent generator yields **3,051 rows, sha256 `87f6020d35d893da27390e0eae2ec6b614021a4a4a66e94fe63adb67fa5c0119`**. The canonical file is 3,050 rows, `a785619c…89738`.
- The canonical file is reproduced byte-for-byte (3,050 rows, identical sha256) only after adopting two undocumented reference behaviours (A-01, A-02).
- Apart from those two, every reference row's `(id, verdict, refusal_code)` matches what RUNNERS §5–§7 + the vectors' expected fields imply.
- Two trace rows cannot be derived from vector fields at all (A-06). `--strict` mode marks them `UNDETERMINED` (sha256 `9e9266d7…afcd`).

## 1. Scope & method
- **Read (clean-room; no `tools/*.py` / implementation code):**
  - `vectors/RUNNERS.md`, all 398 lines;
  - `schemas/runner-contract.schema.json`: CanonicalNdjsonRow, JournalSeed + seed defs, MatrixCase/SecurityCase per-runner `inputs`, Bundle/OriginBundle/LogCtx;
  - `conformance/floor.json`, `registry/refusal-codes.json`, `registry/actions.json`;
  - spec excerpts: SPEC-02:183-187, SPEC-03:86-112/188-196, SPEC-04:51, SPEC-06:69-79/143/186-220, PROFILE-agent-v1 §3–§5, PROFILE-artifact-v1:52, CONFORMANCE.md §4;
  - all 9 `vectors/*.json`.
- **Tooling:** venv CPython 3.12.16 + jsonschema 4.23.0, with a `referencing` Registry over 15 `schemas/*.schema.json` + `chainview.schema.json`. All 9 PoCs confirm (`run_all_pocs.py`).

## 2. Verified clean
| # | Check | Evidence | Result |
|---|---|---|---|
| 1 | Every reference row valid vs `CanonicalNdjsonRow` | `check_row_invariants.py` | 3050/3050 valid |
| 2 | §7.1: REFUSE ⇔ non-empty registered code; `""` otherwise | same | 0 violations; all REFUSE codes registered |
| 3 | Verdicts in per-class set (direct: PASS/FAIL/REFUSE; runner/trace: ADMIT*/UNCERTAIN/REFUSE); FAIL only in `predicate_matches` | same | 0 violations (8 FAIL rows, all `predicate_matches`) |
| 4 | Ids unique per suite; suite order = floor.json | same | 0 duplicates; order matches |
| 5 | Every line is Restricted JCS + LF; no BOM/CR | same | 3050/3050 canonical |
| 6 | No `ok:true` row contradicts the vector's expected verdict/refusal | same, plus generator expectations | 0 contradictions over 3,048 comparable rows (2 unpinned → A-06); 0 `ok:false` |
| 7 | Matrix id = `case.code`, security id = `case.id`, traces `trace-0N#step-n` (4/8/9/4) | `cleanroom_diff.log` | 0 value diffs in matrix (90), security (2648), traces (25) |
| 8 | The 4 sample lines in §7.3 appear verbatim in the reference | grep | 4/4 present |
| 9 | Ids needing JCS/HTML escaping or non-ASCII | grep | 0 |
| 10 | Vector docs validate vs runner-contract defs | `validate_vector_docs.log` | matrix 0 errors (+ root `oneOf` valid); security 2648/2648 cases valid, envelope valid, `total_cases`=2648 |
| 11 | Schema hygiene | same | 16/16 schemas pass the Draft 2020-12 metaschema; 74/74 embedded golden objects in direct suites/traces valid; 10/10 `negative_schema_fixtures` fail the schema and 3/3 semantic negatives pass it, as intended |
| 12 | Runner inventory | `runner_inventory.py` | 45 documented (4+10+3+6+7+15 = §4 headers); 43 used in security, 15 in matrix; 0 undocumented runner names; Suite(s) column consistent |
| 13 | Matrix covers registry | inline | 90/90 registered codes; codes unique; `code == expected_refusal` 90/90 |
| 14 | `risk_class` defaults (§2/§2.0) vs SPEC-02:186-187 + `actions.json` | `defaults_tip_age_scan.log` | consistent; all 8 cases with 3600 < tip_age ≤ 5400 s agree with the default |
| 15 | `require_writer` defaults | inline survey | Tier-2 default `false` decides exactly 1 case; agrees with PROFILE-artifact-v1:52 |
| 16 | `owner_command` without `journal` (1 matrix + 3 security) | inline | all refuse at stages before the journal check (SPEC-03:190 order) |
| 17 | `au-j`/`sl-j` default journal ids; `journal_cas_fence` synthesized witness | inline survey | no expected outcome depends on them (Notes 1–2) |
| 18 | Every vector key path named in RUNNERS §6.1–§6.4 exists | `trace_paths_and_patches.log` | 98/98 |
| 19 | Trace digest bindings | same | trace-03 SHA-256(`raw_input_hex`) = `arguments.input_sha256` for all 6 invocations; trace-04 `message_sha256` 4/4; trace-01 MIME size 69 + sha256 match; trace-01 refusal receipts carry the expected codes |
| 20 | `chain_patch` merges | same | all 7 patches identical under RFC 7396 and RUNNERS prose; wholesale list replacement only where intended |
| 21 | policy-apply vectors (4) | `poc_policy_apply_equalities.py` | each outcome consistent with SPEC-03 (but non-discriminating, A-05) |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| A-01 | BLOCKER | Reference orders `device_signature_algorithms` rows against RUNNERS' explicit sorted order | RUNNERS.md:266, :385; ref lines 2966-2970; CONFORMANCE.md:64 |
| A-02 | BLOCKER | RUNNERS row rule for `log_entry_digests` yields a row the reference omits (3051 vs 3050 rows) | RUNNERS.md:277 |
| A-03 | HIGH | RUNNERS §2.2 JournalSeed "exact serialized formats" contradict the closed schema and all vector seeds | RUNNERS.md:89-102; runner-contract.schema.json:215-362, 6698, 6779/6788, 6845; SPEC-06:190, :220 |
| A-04 | HIGH | RUNNERS §4 input columns out of sync with vectors/schema; 14 case outcomes depend on undocumented keys | RUNNERS.md:201, 207, 215-216, 226, 249, 252; schema :1675/1682, :6184/6198; SPEC-03:196; SPEC-06:69, :77 |
| A-05 | HIGH | policy-apply pairing checks in RUNNERS contradict SPEC-03 (fields & codes); vectors can't discriminate | RUNNERS.md:162, :209; SPEC-03:193; invocation.schema.json:353-360 |
| A-06 | MEDIUM | `trace-02#step-5/7` verdict not pinned by the vector (RUNNERS allows ADMIT_WARD or ADMIT_AUTONOMOUS) | RUNNERS.md:332, :334, :365; SPEC-04:51 |
| A-07 | LOW | `CanonicalNdjsonRow` doesn't enforce what §7.1 says it enforces | RUNNERS.md:363, :367-370; schema :6621 |
| A-08 | LOW | RUNNERS §6 editorial: merge prose ≠ RFC 7396; wrong profile section cited; undefined shorthand paths | RUNNERS.md:319-321, :326, :338, :341-342; PROFILE-agent-v1.md:35, :46, :50 |
| A-09 | LOW | RUNNERS documents direct-suite sections no vector contains | RUNNERS.md:16-17, :282, :295 |

### A-01 — BLOCKER: `device_signature_algorithms` order
- **Anchors:**
  - RUNNERS.md:266: "keyed by sorted member name (`owner_command_ed25519`, `owner_command_fido2_eddsa`, `owner_command_fido2_es256`, `owner_command_p256_low_s`, `owner_command_ssh_ed25519` …)".
  - RUNNERS.md:385: "or sorted member key order for dict sections like `device_signature_algorithms`".
  - CONFORMANCE.md:64: the rc1 gate requires Go/Rust built "without reading `tools/`" to produce "byte-identical canonical NDJSON output".
- **Scenario:**
  - RUNNERS mandates the order ed25519, fido2_eddsa, fido2_es256, p256_low_s, ssh_ed25519, which is also the vector file's own member order.
  - The reference emits (lines 2966-2970) ed25519, **p256_low_s, ssh_ed25519, fido2_es256, fido2_eddsa**, so 4 rows move.
  - A RUNNERS-conforming Go/Rust runner therefore fails the rc1 byte-identity gate unless it copies an order written nowhere.
- **PoC:** `poc_dsa_order.py` → `RESULT: CONFIRMED reference emits device_signature_algorithms in a non-sorted order contradicting RUNNERS §5.1/§7.2`
- **Fix:** emit sorted key order in the reference and re-pin `canonical_ndjson_sha256` (or, less cleanly, document the exact emitted order in §5.1/§7.2).

### A-02 — BLOCKER: `log_entry_digests#input_content_addr`
- **Anchors:** RUNNERS.md:277: "`log_entry_digests` (`#<sorted_key>`, `PASS`)". There is no exclusion, unlike :266, which explicitly skips `"rule"`.
- **Scenario:**
  - The vector object has 4 members: `entry_0x01..03` and `input_content_addr`.
  - RUNNERS-literal output is 4 rows (3,051 total, sha256 `87f6020d…`); the reference emits 3 rows (lines 2940-2942), silently skipping the input value.
  - Adopting A-01 and A-02 together reproduces `a785619c…` byte-for-byte; nothing else differs.
- **PoC:** `poc_log_entry_digests_rowcount.py` → `RESULT: CONFIRMED RUNNERS §5.1 yields 4 log_entry_digests rows (3051 total); reference emits 3 (3050), skipping input_content_addr without any documented rule`. It also prints both generator digests and `byte-identical=True` in quirks mode.
- **Fix:** amend :277 to "rows for `entry_*` members only; `input_content_addr` is the shared input and emits no row", or move the input out of the dict.

### A-03 — HIGH: RUNNERS §2.2 JournalSeed prose vs schema & data
- **Anchors:**
  - RUNNERS.md:89 claims a "Closed typed schema … zero bare `{"type": "object"}` placeholders" plus "Exact serialized field & key formats".
  - :94 `auth_nonces` map `"<purpose>|<account_or_name>|<nonce>"`.
  - :95-96 `quotas_used`/`quota_watermarks` maps keyed `"<account>|…"`.
  - :97 `sessions` map `"<session_id>"` with `debits[]`.
  - :98 `manifest_heads` map `"<name>"` with `manifest_sha256`.
  - :93 `nonces` "list of `[scope, nonce]` pairs".
  - :92/:99 `cutoff_height`, `retired_before_height`, `recorded_at`, `next_log_vout`, `checkpoint_height`.
  - :102 receipt "or raw JCS string".
  - Schema: `sessions` has Hex64 propertyNames, and SessionSeed (schema:6788) is "keyed by token_sha256".
  - SPEC-06:190 "compares `SHA256(UTF8(token))`"; SPEC-06:220 "`quota_watermarks[qkey] = max(recorded_at)`".
- **Scenario:**
  - **9/9** seed fragments built exactly as §2.2 describes are rejected by the closed `JournalSeed` schema.
  - A seed without `journal_id` is accepted, although §2.2 calls it required.
  - `initial_entries[].body` accepts any object, so the "zero bare placeholders" claim is false.
  - All 990 vector seeds use the schema shapes:
    - `sessions` keys = SHA256(UTF8(token)) in 32/32 cases (session_id in 0);
    - `auth_nonces` keyed by bare nonce, 104/104;
    - `quotas_used`, `quota_watermarks` and `manifest_heads` are arrays;
    - watermark entries carry no account.
  - Following §2.2, an implementer fails to find seeded sessions. In 12 seeded `bearer_session` cases the expected result needs that lookup, and in ≥11 of them SPEC-06:190 orders it first. Example: `d17-mut-bearer-session-nbh-eq-recent-admit` expects ADMIT.
- **PoC:** `poc_journalseed_prose_vs_schema.py` → `RESULT: CONFIRMED 9/9 RUNNERS §2.2 JournalSeed formats are rejected by the closed schema; vectors key sessions by SHA256(UTF8(token)) (32/32) and auth_nonces by bare nonce (104/104), not as RUNNERS states`
- **Fix:**
  - Regenerate §2.2 from the `JournalSeed` schema, stating the meaning of each key: sessions = SHA256(UTF8(token)), auth_nonces = nonce, the closure key format, and the object form of nonces.
  - Drop the forbidden fields and fix "required".
  - Close `initial_entries[].body` or drop the claim.
- **Why HIGH, not BLOCKER:** schema + SPEC-06 + data agree with each other, so a careful implementer can resolve the conflict against the prose.

### A-04 — HIGH: per-runner input columns out of sync
- **Anchors:**
  - RUNNERS.md:201 (`statement` lists `local_host_id`), :207 (`auth_challenge` lists `upgraded_accounts`), :249 (`bearer_session` lists `raw_payload_bytes`/`raw_payload_hex`), :215/:216/:226/:252 (no `origin_bundles_by_oid`/`manifests`).
  - SPEC-03:196: root-cancel fails `DEVICE_UNAUTHORIZED` when "`subject.host_id != local_host_id`". The schema carries both `local_host_id` and `expected_host_id` (schema:6184/6198).
  - SPEC-06:69: quota keys "NEVER string concatenation with `|`!"; SPEC-06:77: "zero unknown keys in `actual_quota_usage`".
- **Scenario:**
  - **Undocumented keys:** 5 keys, used 25 times across 9 (suite, runner) pairs, appear in neither §4 nor the §2 table, and 14 case outcomes depend on them:
    - All 6 `d21-fix28-stmt-override-cancel-*` cases supply only `expected_host_id`. Read per RUNNERS/SPEC-03, `local_host_id` is absent, so all 6 rows (1 ADMIT, 4 MANIFEST_MISMATCH, 1 INVOKE_TIME_INVALID) would become DEVICE_UNAUTHORIZED.
    - `d20-fix23-account-upgraded-nameless-challenge-refuse` depends on `account_upgraded`.
    - `d21-fix24-bearer-raw-body-digest-mismatch-refuse` depends on `raw_body_hex`.
    - 6 nested-origin cases depend on `origin_bundles_by_oid`, e.g. `d20-a-fix07-depth8-origin-admit` (ADMIT_AUTONOMOUS).
  - **Documented keys the closed schema rejects:** 11, e.g. `auth_upgrade.allowed_fido2_origins`, `bearer_session.raw_payload_hex/bytes`, `federation.local_executor`, `log_checkpoint.expect_pos/restart_before`, `name_resolve.reg_key`, `notary_act.risk_class`.
  - **Required/property drift:** 10 (runner, suite) required-set mismatches and 37 property-set mismatches. `auth_upgrade.expected_account_id` is "Required" yet absent in 3 cases.
  - **Unstated serialization:** `actual_quota_usage` keys are pipe-joined `kind|resource|unit|window` in the vectors (3 cases expect `WIRE_MEMBER` on malformed keys), and that format is stated nowhere.
- **PoC:** `poc_runner_inputs_undocumented.py` → `RESULT: CONFIRMED 5 undocumented input keys (25 uses) incl. 14 outcome-relevant case uses; 11 RUNNERS-documented keys are rejected by the closed schema`
- **Fix:**
  - Generate the §4 Required/Optional columns mechanically from the schema's per-runner `inputs`.
  - Rename `expected_host_id`→`local_host_id` in vectors and schema, or define the alias.
  - Document `account_upgraded`, `raw_body_hex`, `origin_bundles_by_oid`, `manifests`, and the `actual_quota_usage` key serialization.
- **Severity note:** HIGH because the names are guessable. The `expected_host_id` case may warrant escalation, because the schema lists both keys and the natural reading gets 6 rows wrong.

### A-05 — HIGH: policy-apply equalities
- **Anchors:**
  - RUNNERS.md:162/:209: "enforces 3 equalities against `paired_statement.payload.body_sha256`, `paired_statement.payload.seq`, and `expected_config_bytes`, refusing `MANIFEST_MISMATCH`".
  - SPEC-03:193: "(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `…subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`], and (3) … `object_id(config_stmt.payload) == cmd.payload.arguments.statement_id`, AND `…body_sha256 == …config_sha256`" → MANIFEST_MISMATCH.
  - invocation.schema.json:353-360: `arguments` = {`statement_id`, `config_sha256`} with `additionalProperties:false`, so there is no `seq` operand.
- **Scenario:**
  - Config-section statement for `id/station-b` with a matching body + policy-apply to `id/station-a`: SPEC-03 gives DEVICE_UNAUTHORIZED; the RUNNERS reading accepts.
  - Re-sequenced statement (stale `statement_id`): SPEC gives MANIFEST_MISMATCH; RUNNERS accepts.
  - None of the 4 policy-apply vectors discriminates between the readings. There is no negative for issuer, host_id, statement_id or raw config bytes.
- **PoC:** `poc_policy_apply_equalities.py` → `RESULT: CONFIRMED … contradict SPEC-03:193 …; no `seq` operand exists; 0/4 vectors discriminate`. This is a predicate-level check and does not re-verify signatures.
- **Fix:** rewrite :162/:209 to mirror SPEC-03:193 (fields + codes, drop `seq`); add negative vectors for issuer, host_id, statement_id and config-bytes mismatches.

### A-06 — MEDIUM: trace-02 steps 5/7 unpinned
- **Anchors:** RUNNERS.md:332/:334 "verdict `ADMIT_WARD` / `ADMIT_AUTONOMOUS`"; :365 (`ok` = matched the vector's expected outcome); SPEC-04:51 "`ward` if `guardian_policy` present".
- **Scenario:**
  - Neither branch object has `expected_verdict`.
  - ADMIT_WARD follows only from running the SPEC-04 status logic: `guardian_policy` is present and majority_unix 2363241600 > now 1795220010.
  - A runner returning ADMIT_AUTONOMOUS passes every assertion §6.2 lists (so `ok:true`), yet changes the file sha256 (`d4832d19…`).
- **PoC:** `poc_trace02_unpinned_verdict.py` → `RESULT: CONFIRMED trace-02 steps 5/7 verdict is not pinned by the vector …`
- **Fix:** add `"expected_verdict": "ADMIT_WARD"` to both branches and require §6.2 to assert it.

### A-07 — LOW: row schema weaker than claimed
- **Anchors:** RUNNERS.md:363 "enforced BOTH by `CanonicalNdjsonRow` Draft 2020-12 JSON Schema AND `speclint.py`"; :369 "registered refusal code". The schema (:6621) has only a code pattern, a global verdict enum and a free `suite` string.
- **Scenario:** the schema accepts all 5 of these rows:
  - REFUSE with `NOT_A_REAL_CODE`;
  - PASS in a security row;
  - ADMIT_WARD in a direct-suite row;
  - suite `bogus.json`;
  - FAIL outside `predicate_matches`.
- **PoC:** `poc_ndjson_row_schema_weak.py` → `RESULT: CONFIRMED … accepts 5/5 rows that violate RUNNERS §7.1`
- **Fix:** add a `suite` enum, a generated registered-code enum and per-suite-class verdict `if/then`, or reword the claim.

### A-08 — LOW: §6 editorial
- (i) :320 says RFC 7396, but "else replace target[k] with a deep copy of v" keeps nested `null`s when the target key is absent or not an object. RFC 7396 removes them. Latent: 0 of the 7 current patches hit this.
- (ii) :338 cites "PROFILE-agent-v1 §3", but the `SHA256(raw_input_bytes) == arguments.input_sha256` rule is at PROFILE-agent-v1.md:50 (§4).
- (iii) `grant.payload.revocation.seal` (the vector path is `grant.object.payload…`), `ch_a`, `jr_a` and `rb2` are undefined.
- **PoC:** `poc_runners_s6_editorial.py` → `RESULT: CONFIRMED …`
- **Fix:** paste the RFC 7396 §2 pseudo-code, change §3→§4, and use full vector paths.

### A-09 — LOW: documented-but-absent sections
- **Anchors:** :17 lists "`mainnet_auxpow_archival`" in the ledger-suite scope; :295 and :282 give row patterns for `mainnet_auxpow_archival[]` and `rfc9162_consistency_proofs[]` (REFUSE/LOG_COMPROMISED).
- **Scenario:** neither key occurs in any `vectors/*.json`. So there are no archival AuxPoW rows and no negative RFC 9162 consistency-proof rows in the direct suites, despite the scope claims.
- **PoC:** `poc_absent_sections.py` → `RESULT: CONFIRMED …`
- **Fix:** add the vectors, or remove them from §1/§5.

## 4. Notes (unconfirmed / no current impact)
1. Default journal ids `SHA256("au-j")`/`SHA256("sl-j")` (§2.0) don't state the preimage encoding or the hex output form. The auth_upgrade default is never exercised (25/25 cases pass `journal`); the 3 journal-less `session_lifecycle` cases assert only booleans.
2. The `journal_cas_fence` synthesized witness binds the journal's `write_token`, whose default is specified nowhere. 0/26 case outcomes depend on it today.
3. 261 bare `{"type":"object"}` locations are reachable from runner inputs: 151 inline + 110 in shared `$defs`, covering 74 distinct top-level keys across 45/58 runner branches. There are 0 `true`/`{}` schemas and 0 `additionalProperties:true`.
   - Wire objects under test are open by design.
   - Harness-only inputs have no defined shape in schema or prose: `actual_message_meta`, `actual_quota_usage`, `pending_override`, `ExecutorCfg.mailbox_bindings/station_slot_bindings/action_profiles`, `FederationPolicy.trusted_peer_keys`, `LogCtx.*`.
   - Details in `open_placeholders.json`.
4. §6.2/§6.4 leave some input assembly unstated: the slot key for `initial_guardian_1_disclosure`, use of the top-level `trusted_origin_issuer_pins`, and trace-04 `grant_ref`. All can be inferred from key names.
5. `conformance/independent-verification.json` (RUNNERS.md:398) is not in the tag tree; the lead's rc1 dry-run covers it.

## 5. Files
All in this directory:
- **generator + outputs:** `cleanroom_expected_ndjson.py` (default / `--strict` / `--adopt-reference-quirks`), `cleanroom_expected.ndjson`, `cleanroom_expected_strict.ndjson`, `cleanroom_diff.log`, `cleanroom_diff_strict.log`, `cleanroom_diff_quirks.log`;
- **reference copy:** `reference_full.ndjson` (sha256 `a785619c…`);
- **checks:** `check_row_invariants.py`/`.log`, `validate_vector_docs.py`/`.log`, `enumerate_open_placeholders.py` → `open_placeholders.json`, `runner_inventory.py` → `runner_inventory.json`, `journalseed_shapes.py` → `journalseed_shapes.json`, `defaults_tip_age_scan.py`/`.log`, `trace_paths_and_patches.py`/`.log`;
- **PoCs:** `poc_dsa_order.py`, `poc_log_entry_digests_rowcount.py`, `poc_journalseed_prose_vs_schema.py`, `poc_runner_inputs_undocumented.py`, `poc_policy_apply_equalities.py`, `poc_trace02_unpinned_verdict.py`, `poc_ndjson_row_schema_weak.py`, `poc_runners_s6_editorial.py`, `poc_absent_sections.py`;
- `run_all_pocs.py`/`.log` (9/9 confirmed).
