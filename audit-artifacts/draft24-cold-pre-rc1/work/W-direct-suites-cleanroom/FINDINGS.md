# Slice W (`W-direct-suites-cleanroom`, clean-room): SealLink `v1.0.0-draft.24` @ `58ab5b5`

The harness blocked writing `FINDINGS.md`, so the full report is below.

**Answer.** Yes, with caveats.
- **New direct-suite rows: all 75 derive from the text.** My clean-room derivation reproduces every one, with 0 mismatches against the canonical NDJSON (constraints 52, wire 22, ledger 1).
  - 61 rows are fully DERIVABLE.
  - 10 are DERIVABLE only after correcting a RUNNERS defect: 9 FIDO2 refusal codes (W-02) and 1 module-gated signature set (W-04).
  - 4 are AMBIGUOUS: 3 FIDO2 allowlist rows (W-02) and 1 predicate row (W-03).
  - 0 are CONTRADICTED and 0 are UNSTATED.
- **Go23-peer disagreements (lead hint).** All 18 direct-suite rows where the draft.23 Go runner differs from canonical are governed by text that is new in draft.24. The draft.24 text derives the canonical outcome for every one.
- **The schemas the brief calls "closed" are closed.** The 4 named assertions hold in both schema and prose.
  - Across all 17 schemas, no object is open in a way that contradicts prose or changes a security decision.
  - Several new MUSTs have no refusing vector (W-05).
- **`runner-contract.schema.json`.**
  - Top-level key parity with RUNNERS is exact.
  - The validation claims RUNNERS makes hold: every runner-dispatched case and trace harness object validates, and every negative fixture is invalid as required.
  - Nested-object parity defects remain (W-06).
- **Parallel audit M1 (lead request) holds** and is W-01.
- **Findings:** 0 BLOCKER, 0 HIGH, 4 MEDIUM, 2 LOW.

## 1. Scope & method
- **Clean-room boundary.** I read no `tools/*.py`, no `conformance/**/*.py` and no Go/Rust clean-room code.
  - The lead's Go23 row diff was used only as a pointer.
  - The canonical NDJSON was opened only after each derivation, to compare.
- **Text read:**
  - SPEC-01 in full; SPEC-02 §3.1–3.2 and §5.2; SPEC-05 §6; SPEC-07 §2.1.
  - PROFILE-artifact §2, PROFILE-agent §4, PROFILE-mail §4.
  - RUNNERS §1–§7.
  - Registries: `locator-schemes`, `constraints`, `object-types`, `opreturn-actions`, `actions`.
  - All 17 schemas.
- **My own oracle libraries, written from the draft.24 text:**
  - `wcl_wire` implements SPEC-01 §7 Steps 1–5 as now worded: Step 2a is byte-level only, Step 2b halts on closer underflow, Step 2c replaces malformed tokens, and the LF allowlist is split envelope vs bare.
  - `wcl_locator` implements Step 9b.2 plus the registry: 2000::/3, `max_host_length`, sftp dot-segments, ssh only on ssh transports, NIP-19 TLV relay hints.
  - `wcl_fido` implements SPEC-01:72-94: allowlist validated at init, I-JSON underflow / integral-float / C1, origin grammar, `expected_hosts`, deterministic CBOR.
  - `wcl_pipeline` covers Steps 6–9b; `wcl_script` covers SPEC-02 §3.1.
  - `wcl_ec` is copied from the draft.23 clean-room audit library and re-verified against known answers.
- **Validation tooling:** jsonschema 4.23.0 and referencing 0.35.1 in the pinned venv.
- **Runs:** one heavy process at a time. The full runner ran twice; all PoC logs are byte-identical across runs, and the only differences elsewhere are elapsed-time fields.

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Oracle self-test | `wcl_selftest.py` | 96/96. Known-answer tests: BIP-340 v0/v1/v6, RFC 8032 T1/T2, RFC 6979 A.2.5, P-256 low-S. All 5 `jcs_positive`, the HTML golden, all 38 `jcs_negative` and all 45 `fido2_wire_checks` (old and new) reproduce under the draft.24 text |
| V2 | Task 1: every new row | `derive_new_direct_rows.py` (+ `.json`) | 75/75 equal canonical. Classes: 61 DERIVABLE, 10 DERIVABLE after a RUNNERS fix, 4 AMBIGUOUS. Per-row table below |
| V3 | New negatives isolate their rule | same | • 34/34 semantic fixtures pass Step 9b.2 once the offending locator is swapped for a public one. <br>• The rp_id fixture validates with `example.org`. <br>• `sigset-ed25519-equation-only-bad-sig`: R decodes and is not small-order, S<L, pk is valid; only the equation fails. <br>• `sigset-fido2-eddsa-origin-outside-rpid`: signature, challenge and rpIdHash are valid; it passes once the origin rule is dropped. <br>• The either_of_2 vector has JCS(a)<JCS(b), distinct x-coordinates, and passes without the 2-of-2-on-a rule. <br>• All 15 new FIDO2 items carry a valid raw signature |
| V4 | Precedence when one input breaks two wire rules | SPEC-01:203-205 | Stated. Step 2a rejects only trailing ASCII whitespace, and Step 2b (depth) runs "strictly BEFORE" Step 2c (trailing garbage), so `neg-trailing-depth-17-wire-size` gives WIRE_SIZE. The whole-tree order 3→4a→4b→4c→4d is stated at :205. A draft.23-style Step 2a would give WIRE_JSON, which is the Go23 result |
| V5 | Unicode and number edge cases; units | SPEC-01:17-22, :205, :210-211 | All stated: lone surrogate, the 6 noncharacters, C1, DEL, BOM, `-0`, `1e0`, `1e9999`, 2^53, depth 16/17. Sizes are counted in octets. :21 says "No Unicode normalization" |
| V6 | Go23 disagreements (lead hint) | `git show 945e99c:` greps | 18/18 explained by phrases with 0 hits in draft.23 and ≥1 in draft.24: `ldaps`/`ssh`/`filesystem`/`view-source`, 2000::/3, sftp dot-segments, transport SSRF (:235), uint53 cross-type rule (:177-179), I-JSON underflow/C1 (:87), the `ios:bundle-id` allowlist (:92), and the Step 2a/2b wording |
| V7 | Task 2: the four closed assertions | `census_closed_fields.py` | • TEA (`log.schema.json:358`, closed) requires `checkpoints_root` and `log_root_height`; matches SPEC-05:155-156. <br>• `NameHistoryCursor` (`profile-artifact.schema.json:133`, closed, 13 required) includes `h_seg`/`last_tx_index`; matches PROFILE-artifact:65-70. <br>• `migration-accept` subject requires `fencing_statement_id` (`manifest.schema.json:618`); matches SPEC-03:116 and SPEC-07:43. <br>• `product_id` bans `.`/`..`; matches PROFILE-artifact:29. <br>Instances: 75 valid TEAs; 69 cursors, 76 migration-accepts and 73 releases, all carrying the fields. <br>Pinning vectors: `d24-fix02-gatekeeper-tea-bad-anchor-refuse`, the fix07 `h_seg` pair, `d24-fix12-f32-…-fencing-id-mismatch-refuse`, and `d24-fix11-f26-…-dot-traversal-refuse` (isolated). Gaps are in W-05 |
| V8 | Task 2: closedness of all 17 schemas | `survey_closedness.py`, `survey_closedness_empirical.py` | • Static: 384 closed object subschemas. <br>• Non-closed objects are typed maps over user-keyed data, `Invocation.arguments` (profile-validated at Step 8), and the name-value root (open by SPEC-03:17). <br>• The three `DeviceKey*` mixins are closed at all 4 use sites via `unevaluatedProperties:false`. <br>• Empirical: an unknown member injected at every nested object of 88 instances covering 39/39 types is rejected everywhere except 17 expected opaque positions |
| V9 | Task 2: siblings of the `product_id` ban | `survey_path_like_ids.py` | Banned: `NormalizedResourcePath` (`.`, `..`, `//`); `MigrationInventory.path` (`..`, plus SPEC-07:30 normalization); sftp/ipfs/seallink locators; Gatekeeper prefixes and `release_floor` keys. Not banned, but hash-verified or exact-match: https/wss paths, `target`, `resource`, `tool_name`. Mail `folder` is in note N-1 |
| V10 | Task 3: key parity | `rc/b_s4_inventory.py` | 43 security + 15 matrix runners, names equal across RUNNERS, schema enum, schema branches and vectors. 0 keys used but undocumented, 0 documented but rejected at top level, 0 schema-only |
| V11 | Task 3: validation claims | `rc/b_validate_vectors.py` | • 17/17 schemas pass the metaschema; 2,073/2,073 `$ref` resolve. <br>• Matrix 90/90; security 2,891/2,891; `total_cases` 2,891; 0 duplicate ids. <br>• Traces: 6 chain, 5 patched, 2 journal, 4 executor and 2 pin states valid. <br>• 17 ChainView and 11 schema negative fixtures are invalid, as required |
| V12 | Canonical row schema | `check_row_schema_d24.py` | 3,414/3,414 rows are valid `CanonicalNdjsonRow`, Restricted-JCS framed, LF-only, and satisfy the §7.1 invariants |

**Task 1 per-row classification.**
- In the line columns, `c:` = `constraints-and-schemas.json`, `w:` = `wire-jcs-and-hashes.json`, `l:` = `ledger-scripts-and-opreturn.json`.
- In this table, "DERIVABLE (W-02)" and "DERIVABLE (W-04)" are the 10 DERIVABLE-after-RUNNERS-fix rows.

| NDJSON row | Vector line | Row(s) | Derived | Class | Governing text |
|---|---|---|---|---|---|
| 30 | c:1630 | `negative_schema_fixtures#d24-fido2-rpid-trailing-dot` | REFUSE WIRE_MEMBER | DERIVABLE | RUNNERS:324; SPEC-01:74, :216-217; `RpIdStr` |
| 40 | c:2007 | https `#frag` | WIRE_STRING | DERIVABLE | SPEC-01:236 (`#` on LocatorUri → 9b.2) |
| 41–47 | c:2055–2343 | `.internal`, `.local`, `.localdomain`, `.lan`, `.corp`, `.home.arpa`, `.localhost` | WIRE_STRING | DERIVABLE | SPEC-01:236; registry:28-29 |
| 48–61 | c:2391–3015 | 14 forbidden schemes (ftp … view-source, including `ssh` in a locator) | WIRE_STRING | DERIVABLE | SPEC-01:235; registry:97-114 |
| 62–65 | c:3063–3207 | hex IPv4, shorthand IPv4, upper-case host, 259-character host | WIRE_STRING | DERIVABLE | SPEC-01:236; registry:30-32 |
| 66–69 | c:3255–3399 | `[4000::1]`, `wss://127.0.0.1`, sftp `../`, nprofile TLV-1 relay `wss://127.0.0.1/relay` (checksum valid) | WIRE_STRING | DERIVABLE | SPEC-01:235-236, :238; registry:17, :27 |
| 70–73 | c:3447–3564 | transport-binding (https-tls-spki 127.0.0.1; ssh 10.0.0.5); card transports (https 169.254.169.254; nostr wss loopback) | WIRE_STRING | DERIVABLE | SPEC-01:235 |
| 89, 91–99 | c:3728–3823 | 10 `predicate_matches` uint53 rows | PASS/FAIL | DERIVABLE | SPEC-01:177-182; `constraints.json` `match_rule`s; RUNNERS:326 |
| 90 | c:3736 | `eq-uint53-int-pred-invalid-fail` | FAIL | AMBIGUOUS (W-03) | — |
| 115–120 | c:4021–4089 | 6 `predicate_narrowing` rows | PASS / REFUSE GRANT_CHILD_WIDER | DERIVABLE | SPEC-01:177-182; `narrowing_rule`; RUNNERS:327 |
| 3315–3316 | w:1569, w:1584 | default-port admits | PASS | DERIVABLE | SPEC-01:93 |
| 3317, 3319–3326 | w:1599–1710 | scheme mismatch, padded challenge, fragment, port `0443`, `HTTPS`, origin outside rp_id, `9007199254740992.0`, `1e-9999`, U+0085 | REFUSE WIRE_SIGNATURE | DERIVABLE (W-02) | SPEC-01:72, :87, :89, :93 |
| 3318, 3327, 3328 | w:1614, w:1725, w:1740 | allowlist entries that fail at verifier init | REFUSE WIRE_SIGNATURE | AMBIGUOUS (W-02) | SPEC-01:92 |
| 3329 | w:1755 | `ios:bundle-id` admit | PASS | DERIVABLE | SPEC-01:92(a) |
| 3364–3368 | w:1977–2001 | trailing depth-17; `-0`; `1e0`; `1e9999`; `\ud800` | WIRE_SIZE / WIRE_NUMBER ×3 / WIRE_STRING | DERIVABLE | SPEC-01:203-205, :210-211 |
| 3395 | w:3655 | ed25519 equation-only | WIRE_SIGNATURE | DERIVABLE | SPEC-01:63, :244-246 |
| 3396 | w:3691 | fido2-eddsa origin outside rp_id | WIRE_SIGNATURE | DERIVABLE (W-04) | SPEC-01:93, :246 |
| 221 | l:1135 | either_of_2 with 2-of-2 on a, canonical order | CHAIN_SCRIPT_UNSUPPORTED | DERIVABLE | SPEC-02:97; SPEC-01:251 |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| W-01 | MEDIUM | RUNNERS asserts `critical_scope: "critical_forward_only"`; all 5 vectors carry `"forward_only"`, a token defined nowhere in the corpus. A literal runner emits `ok:false` on 5 canonical rows (parallel audit M1, confirmed) | RUNNERS.md:313, :381; ledger:451, :459, :467, :475, :483; opreturn-actions.json:17 |
| W-02 | MEDIUM | The `fido2_wire_checks` REFUSE code now comes from `<expected_refusal>`, which 0/45 items carry (draft.23 had `"WIRE_SIGNATURE"`). The 3 new allowlist rows fail at "verifier initialization", whose only stated code is ORIGIN_UNVERIFIED | RUNNERS.md:285 (vs 945e99c:279), :48, :208; SPEC-01:72, :92 |
| W-03 | MEDIUM | `eq-uint53-int-pred-invalid-fail` expects FAIL, but both statements of the `eq` match rule evaluate `{"eq":100}` on 100 to TRUE | SPEC-01:177; constraints.json:11; common.schema.json:807; RUNNERS.md:326; c:3736 |
| W-04 | LOW | `negative_signaturesets` still has no module rule. Its 3 `webauthn-fido2` entries (1 new) give ACTION_UNSUPPORTED core-only vs canonical WIRE_SIGNATURE | RUNNERS.md:282, :283, :285, :88; w:3575, :3615, :3691 |
| W-05 | MEDIUM | New MUSTs on the new closed fields have no refusing vector: `last_tx_index` continuation, dot-segment `release_floor` keys, and the post-break `log_root_height` freeze on the TEA path. The new required members are never a schema fixture's only defect | profile-artifact.schema.json:147-149; PROFILE-artifact:29, :68, :70; SPEC-05:110, :160 |
| W-06 | LOW | RUNNERS ↔ runner-contract parity residue: `ancestor_log_ids` is documented on LogHeadSeed and the persisted log-head but both closed schemas reject it; MigrationAppliedSeed prose lacks 2 new members; `initial_guardian_disclosures` is still open; 14 same-name type drifts remain | RUNNERS.md:105, :107, :150, :170, :180; runner-contract:7557, :7829, :473; invocation.schema.json:921-958; SPEC-05:186, :189 |

### W-01 (MEDIUM): RUNNERS `critical_scope` value does not match the vectors

**Anchors**
- RUNNERS:313: "asserts `decoded` object fields: for critical-forward-only `0x15..0x1f` frames `{action, critical_scope: "critical_forward_only"}`".
- The 5 items at ledger:451–483 all carry `"critical_scope": "forward_only"`.
- The corpus vocabulary is only `critical_forward_only`: RUNNERS:17, `registry/opreturn-actions.json:17`, PROFILE-artifact:71. The bare token `forward_only` appears in none of the 41 files.
- RUNNERS:381 defines `ok` as true "iff the implementation's observed outcome matched the vector's expected outcome (including all asserted … post-conditions)".

**Failure scenario**
- A runner that emits `decoded` exactly as RUNNERS:313 prescribes produces `{"ok":false,…,"verdict":"PASS"}` for `opreturn_criticality#future-0x15/0x1a/0x1b/0x1c/0x1f-forward_only`. Canonical has `ok:true`, so the NDJSON hash differs.
- Only the `ok` bit depends on this field; the verdict and code do not.
- This is the draft.23 M-3/B-03(a) defect, re-introduced with a wrong value.
- Calibration: same class as draft.23 M-3, which was MEDIUM.

**PoC:** `poc_opreturn_criticality_scope_value.py` → `RESULT: CONFIRMED RUNNERS.md:313 asserts critical_scope='critical_forward_only' but 5/5 vectors carry 'forward_only' (a token absent from the corpus); a literal runner emits ok:false on 5 canonical ok:true PASS rows`

**Fix:** Make RUNNERS:313 and the 5 vectors use one value, and define that value in `opreturn-actions.json`.

### W-02 (MEDIUM): `fido2_wire_checks` refusal-code source

**Anchors**
- RUNNERS:285 now reads `"REFUSE"` / `<expected_refusal>`. Draft.23 (`945e99c` :279) read `"REFUSE"` / `"WIRE_SIGNATURE"`.
- Every other section that uses `<expected_refusal>` has the member on 100% of its items; `fido2_wire_checks` has it on 0/45.
- SPEC-01:72: "(`WIRE_SIGNATURE` on any failure)".
- SPEC-01:92: "verifier initialization MUST fail closed when configured with any invalid `allowed_origins` entry". No code is given.
- RUNNERS:208 (`init_verifier`): any constructor failure "maps uniformly to `REFUSE / ORIGIN_UNVERIFIED` in this harness runner".

**Failure scenario**
- 36 REFUSE rows (24 old, 12 new) get no code from RUNNERS. 33 of them derive WIRE_SIGNATURE unambiguously from SPEC-01:72.
- The 3 new rows are pure configuration failures in my verifier: `native-allowlist-web-scheme-rejected-refuse`, `native-origin-unknown-prefix-refuse`, `native-origin-c1-control-refuse`.
  - A runner that reuses its init path emits ORIGIN_UNVERIFIED, or produces no row.
  - Canonical is WIRE_SIGNATURE.
  - The security vector `d24-fix13-f08-init-verifier-bad-fido2-origin-refuse` pins ORIGIN_UNVERIFIED for the same class of input.

**PoC:** `poc_fido2_wire_refusal_code_source.py` → `RESULT: CONFIRMED RUNNERS.md:285 takes the code from <expected_refusal>, absent from 45/45 items (36 REFUSE rows; draft.23 said "WIRE_SIGNATURE"); 3 new rows fail at verifier initialization, for which the only stated mapping (RUNNERS.md:208) gives ORIGIN_UNVERIFIED, not the canonical WIRE_SIGNATURE`

**Fix:** Restore the literal WIRE_SIGNATURE at :285, and state that an invalid `allowed_origins` item refuses the row WIRE_SIGNATURE in the direct suite. Alternatively, add `expected_refusal` to all 36 items.

### W-03 (MEDIUM): the invalid-operand predicate matches under the literal rules

**Anchors**
- The vector at c:3736 is `{"arg":100,"pred":{"eq":100},"expected":false}`.
- SPEC-01:177 Invocation Match column: "`type(v) == type(op)` and `v == op`" → TRUE.
- `constraints.json:11` `match_rule`: `(type(arg) == type(operand) and arg == operand) or …` → TRUE.
- Only the Operand Form column (`string | bool`), the registry `operand_types` and `ConstraintPredicate.eq` (string|boolean, common.schema.json:807) exclude the integer operand.
- RUNNERS:326 states no pre-validation of predicates and no outcome for an invalid predicate.

**Failure scenario**
- An implementation of the registry rule observes a match and emits `ok:false` on NDJSON row 90, where canonical has `ok:true`.
- The sibling row `range-to-eq-int-invalid-fail` is derivable, because its rule requires `is_canonical_uint64_str`.
- The other 16 new predicate rows derive under all three readings: prose with operand validation, prose literal, and registry literal.
- Calibration: the lead may rate this HIGH under the draft.23 H-6 precedent. The text constrains the operand domain but never says what evaluating an out-of-domain predicate yields.

**PoC:** `poc_predicate_invalid_operand_match.py` → `RESULT: CONFIRMED registry match_rule (:11) and SPEC-01:177 both evaluate {eq:100} on arg 100 to TRUE; the vector expects FAIL, reachable only via an unstated operand pre-validation (RUNNERS.md:326)`

**Fix:** State that a predicate violating the Operand Form never matches (`FAIL`), or add `operand ∈ operand_types` to each registry `match_rule`.

### W-04 (LOW): module gating for `negative_signaturesets` still unstated (draft.23 A-03(d)/H-04(b))

**Anchors**
- RUNNERS:282 gives no module rule for `negative_signaturesets`.
- RUNNERS:283 and :285 state module enablement for the two sibling sections.
- RUNNERS:88 (§2.1) covers `case.module` of runner-dispatched cases only.

**Failure scenario**
- These 3 entries carry `"module": "webauthn-fido2"`: es256-tampered, eddsa-tampered and the new origin-outside-rpid.
- Run core-only, each refuses ACTION_UNSUPPORTED at Step 9a; canonical is WIRE_SIGNATURE.
- CHANGELOG D24-FIX-16 lists M-3, which contained this item, as closed.

**PoC:** `poc_sigset_module_gating.py` → `RESULT: CONFIRMED RUNNERS.md:282 gives no module rule for negative_signaturesets; 3/3 webauthn-fido2-tagged entries refuse ACTION_UNSUPPORTED core-only vs canonical WIRE_SIGNATURE`

**Fix:** State that module-tagged direct-suite entries run with `["core", module]`.

### W-05 (MEDIUM): new closed-field MUSTs without a refusing vector

**Anchors**
- `profile-artifact.schema.json:147-149`: "continuation pages starting at the same block `height` MUST enforce strictly ascending `tx_index > last_tx_index`"; PROFILE-artifact:68, :70.
- PROFILE-artifact:29: "neither `allowed_product_prefixes[]` nor `release_floor` keys may contain `.` or `..` path segments (`ARTIFACT_POLICY_DENIED`…)".
- SPEC-05:110 and :160: post-break `0x0b(log_seal)` freezes are scoped by `log_root_height >= h_seg`, including the TEA path.

**Failure scenario** (all 2,891 security cases plus matrix and traces):
- **(a)** Exactly 1 continuation page starts at the cursor height: `d12-b4-tier2-cursor-pagination-admit`, with tx_index 2 > 1, ADMIT. No vector has tx_index ≤ `last_tx_index`.
- **(b)** 0 vectors use a dot-segment `release_floor` key. Such a key silently never matches, so the rollback floor is lost; the MUST exists to fail that misconfiguration closed.
- **(c)** Of 74 TEA cases, the only one with a custody break is `d24-fix07-pre-theft-log-survives-post-break-0x0b-tea-admit` (ADMIT).
  - A custody break here means a non-SIGHASH_ALL owner change; the detector finds all 5 `d24-fix07` breaks.
  - The three TEA cases that expect CRED_ISSUER_CLOSED (d20/d21/d22) have no break.
  - So a verifier that treats every TEA-path log as pre-theft passes all vectors, which is the fail-open direction.
- **(d)** The TEA and cursor schema fixtures each omit 5–6 members, so the members newly required in draft.24 are never the only defect.

**PoC:** `poc_new_closed_field_coverage.py` → `RESULT: CONFIRMED no refusing vector for (a) last_tx_index continuation (only 1 ADMIT), (b) dot-segment release_floor keys (0 vectors), (c) TEA-path post-custody-break log_root_height freeze (0 refusing TEA cases with a custody break); (d) the new required members are never the only schema defect`

**Fix:** Add four vectors:
- a same-height continuation page with `tx_index == last_tx_index` → TICKET_PROOF_INVALID;
- a dot-segment `release_floor` key → ARTIFACT_POLICY_DENIED;
- the fix07 post-break refuse case run on the TEA path;
- one schema fixture per newly required member.

### W-06 (LOW): RUNNERS ↔ runner-contract parity residue

**Anchors and observations**
- **`ancestor_log_ids` on LogHeadSeed.** RUNNERS:105 (new in draft.24) lists `ancestor_log_ids[]` as an optional member. The closed LogHeadSeed (runner-contract:7557) rejects it.
- **`ancestor_log_ids` on the persisted log-head.** RUNNERS:180 says "persisted terminal handover ($O(1)$ with `ancestor_log_ids` …) … persist `log-head` (with … `ancestor_log_ids` …)". Against it:
  - the closed JournalEntry log-head body (invocation.schema.json:921-958) rejects the member;
  - SPEC-05:189 does not list it;
  - SPEC-05:186 prescribes a recursive walk.

  The precedence clause at RUNNERS:170 makes SPEC win.
- **MigrationAppliedSeed.** RUNNERS:107 omits `holder_registration`/`source_registration`, which draft.24 added to the schema (runner-contract:7829).
- **`initial_guardian_disclosures`.** It is still `{"type":"object"}` (runner-contract:473), although RUNNERS:150 fixes its member shape.
- **Type drift (re-run of draft.23 `poc_type_drift.py`).**
  - 14 of 27 same-name inputs still have divergent schemas.
  - `predecessor_chain` and `reorg_prev_*` are "typed" via `anyOf[typed, {"type":"object"}]`, which accepts any object.
  - Fixed since draft.23: `reg_key`, `target_regex`, `mempool`, `trust_root_pin`.

**PoC:** `poc_runner_contract_parity_d24.py` → `RESULT: CONFIRMED RUNNERS.md:105/:180 document ancestor_log_ids on LogHeadSeed / persisted log-head that the closed schemas reject (SPEC-05:189 has no such member); RUNNERS.md:107 omits 2 MigrationAppliedSeed members`

**Fix:**
- Remove `ancestor_log_ids` and "O(1)" from RUNNERS:105 and :180, or add the member consistently to both schemas and SPEC-05:189.
- Update :107.
- Close `initial_guardian_disclosures`.
- Use one `$ref` per same-name input.

## 4. Prior-finding regression

| draft.23 ID | Status | Evidence |
|---|---|---|
| M-2 / A-01 parse mode | FIXED | RUNNERS:312 names both modes; SPEC-02:126 defines them; 4 + 4 + 6 rows derive under them |
| M-17 / A-02 either_of_2 | FIXED | The new vector is isolated (V3) |
| M-18 / H-02 FIDO2 MUSTs | FIXED | Each of the 8 rules has ≥1 vector that flips under a rule-dropping mutant |
| M-19 / H-03 SSRF | FIXED | Mutants flip: non-public DNS 7, forbidden schemes 14, upper-case 1, >253 1, hex/shorthand 2. The registry now has `max_host_length: 253` |
| H-6 / H-01 sig-entry typing | FIXED (text) | SPEC-01:243 types the sig-entry key by `policy.alg`; tags are now SL-WIRE-012/013 |
| L-18 / H-05 | FIXED | AvatarRef.bytes carve-out; 0x01/0x02 in SL-WIRE-011 and the registry; Step 2a/2b text plus a vector |
| L-1 / A-04 | FIXED | Step 11b cited at RUNNERS:18 and :325 |
| L-16 part / H-06 | FIXED | `d23-fix07e` tags are now SL-WIRE-018 and cite §7 Step 9b.2 |
| M-3 / A-03, B-03, H-04 | PARTLY | Fixed: `*_bad_sig`, `expected_*`, `b2_reg_*`, `expected_hosts`/`allowed_origins`, trace-02 path. Open: W-01, W-02, W-04. D24-FIX-16 claims closure |
| H slice N-2 (ed25519 eq-only) | FIXED | `sigset-ed25519-equation-only-bad-sig` |
| B-01 null `chain_scope` | FIXED (text) | RUNNERS §2.0: "direct `append()` refuses `JOURNAL_LOST`" |
| B-02 / B-04 / B-05 / B-06 / B-07 | FIXED | §6.2 path; §2.0 `chain_scope` row; H-10 alternates plus a general null rule; `supported_kinds` row; digests `5cf112c0…`/`f7ae9a83…` correct |
| B-08 / L-4 type drift | PARTLY | 4 items fixed, rest remains (W-06) |
| A note 7; B note 6 | NOT FIXED (notes) | `CanonicalNdjsonRow.id` forbids only `\n`; ChainView maps have no `propertyNames` |

## 5. Notes (unconfirmed)
- **N-1: mail `folder` can carry a dot segment through a `prefix` constraint.** `mail/list` and `mail/read` allow `prefix` on `folder` (`actions.json`), but `folder` is a free string, unlike `NormalizedResourcePath`. So `"Work/../Private"` satisfies `prefix "Work/"`. Whether an executor resolves `..` is outside the corpus.
- **N-2: warm handover wording.** RUNNERS:180 still describes the "O(1)" warm handover shape from draft.23 BLK-3. The notes of `d24-fix05-warm-ho-*` say "Warm O(1)". Slice C owns those rows.
- **N-3: bare-host default port.** For a bare-host `expected_hosts` entry, the text does not say whose scheme sets the default port. Both new default-port vectors are https, so they derive either way.
- **N-4: vector coverage gaps.**
  - `native-origin-c1-control-refuse` is also caught by the I-JSON C1 rule, so it does not isolate the allowlist-C1 init rule.
  - The `product_id` vector tests `..` only; the schema rejects `.` as well (checked).
- **N-5: registry pseudo-code.** `match_rule` writes `2^53-1`, which is XOR if evaluated literally. SPEC-01:177 says "schema-typed uint53", but direct-suite arguments have no schema.
- **N-6: two codes for the same traversal.** In `MigrationInventory.path`, `a/../b` gives WIRE_MEMBER while `a\..\b` gives SERVICE_MIGRATION_INVALID (SPEC-07:30). No row depends on it.
- **N-7: CHANGELOG cross-reference.** D24-FIX-14 swaps R23-6 M-2 and M-17.

## 6. Files created
Everything is in `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/`. Nothing tracked was modified; `git status` shows only `audit-artifacts/` untracked.
- **Libraries:** `wcl_wire.py`, `wcl_locator.py`, `wcl_fido.py`, `wcl_pipeline.py`, `wcl_script.py`, `wcl_ec.py`, `wcl_selftest.py`.
- **Derivation and surveys:**
  - `derive_new_direct_rows.py` (+ `.json`);
  - `census_closed_fields.py`;
  - `survey_path_like_ids.py`, `survey_closedness.py`, `survey_closedness_empirical.py`;
  - `check_row_schema_d24.py`, `check_prior_regressions_d24.py`.
- **Runner-contract scripts (adapted from draft.23 slice B):** `rc/bcommon.py`, `rc/b_s4_inventory.py`, `rc/b_validate_vectors.py`, `rc/b_def_usage.py`, `rc/b_nested_prose_parity.py`, `rc/poc_type_drift.py`.
- **PoCs** (each exits 0 with `RESULT: CONFIRMED`):
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_opreturn_criticality_scope_value.py` (W-01)
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_fido2_wire_refusal_code_source.py` (W-02)
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_predicate_invalid_operand_match.py` (W-03)
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_sigset_module_gating.py` (W-04)
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_new_closed_field_coverage.py` (W-05)
  - `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/W-direct-suites-cleanroom/poc_runner_contract_parity_d24.py` (W-06)
- **Runner:** `run_all_W.sh`, with `run_all_W.log` / `run_all_W.run2.log` and the per-script logs in `logs/` and `logs_run2/`.
- **Reference:** `prior_d23/` holds copies of the draft.23 PoCs.
