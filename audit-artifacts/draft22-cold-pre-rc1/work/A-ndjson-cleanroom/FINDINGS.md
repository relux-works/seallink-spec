# Slice A (`A-ndjson-cleanroom`): SealLink v1.0.0-draft.22 (`20750ef`), clean-room

*(Saved by the lead from the slice auditor's final message; subagents cannot write report files in this environment.)*

**Answer: yes.** A blind team can reproduce all 3,148 canonical NDJSON rows from `vectors/RUNNERS.md` plus `vectors/*.json` alone.
- My generator reads only RUNNERS (the suite list is parsed from §7.2) and the vectors. On its first run it matched the canonical file byte-for-byte: 3,148 rows, sha256 `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc`.
- The diff against the reference gz shows 0 missing, 0 extra, 0 value and 0 order differences. The derivation had no bugs of mine to fix.
- `conformance/floor.json` is not needed, because RUNNERS §7.2 (:378-387) lists the 9 suites itself.
- 2,983 rows take their verdict/code from a vector field and 165 from RUNNERS text alone. No row was undetermined and none needed an interpretive assumption.

Running the spec semantics is a different matter. I re-derived every cheap direct-suite golden from SPEC/registry text, and two things break:
- SPEC-05's new RFC 9162 paraphrase is wrong (A-01, HIGH).
- One Ed25519 refusal code contradicts SPEC-01 (A-02, MEDIUM).
- Four LOW items are under-pinned RUNNERS text; each admits a reading that changes the digest.

## 1. Scope & method
- **Read (clean-room; no `tools/` or other implementation code):**
  - RUNNERS §1 and §5–§7, with §2–§4 for context;
  - `runner-contract.schema.json#/$defs/CanonicalNdjsonRow`;
  - `registry/{refusal-codes,constraints,opreturn-actions}.json`;
  - spec excerpts: SPEC-01 §1/§3, :63-72, :141-148, :240; SPEC-02 §3.2/§5.2/§5.3; SPEC-04:71/:88/:160; SPEC-05:153/:179/:185/:195/:234; SPEC-07:57-65; PROFILE-artifact-v1 §3/§3.2;
  - CONFORMANCE.md:64, OPEN-QUESTIONS.md:21, and all 9 vector files.
- The reference gz was opened only after my derivation had produced its digest.
- **Tools:** venv CPython 3.12.16 with jsonschema 4.23.0 and a `referencing` registry over the 17 schemas; pure `hashlib` for hashes. I used read-only `git show v1.0.0-draft.21:…` to compare against the previous draft.
- `run_all.py` runs all 16 scripts in sequence: 16/16 OK, 7/7 PoCs CONFIRMED.
- **Lead's flag on E2 `decoded` keys:** re-verified with independent code. It still confirms on draft.22 (9 rows; folded into A-06).

**RUNNERS sentences the derivation needed:**
- §7.2: :378-387 (suite list), :389 (global sort key), :390 (direct-suite ordering), :391 (matrix `id = case["code"]`), :392 (security `id = case["id"]`), :393 (trace ids and counts).
- §7.1: :364/:366 (row form) and :369-375 (field semantics).
- §4: :177 (matrix rows are REFUSE with `expected_refusal`) and :178 (security `(expected_verdict, expected_refusal)`, null on non-REFUSE).
- §5: :264-292, :296-307, :311-316.
- §6: :327-331 (trace-01 step-3 REFUSE/SEAL_SPENT), :335-340, :345-353 (trace-03 step-2 post-restart verdict; step-8/9 refusal fields), :355.

## 2. Verified clean
| # | Check | Evidence | Result |
|---|---|---|---|
| 1 | Clean-room derivation vs canonical | `derive_ndjson.py`, `diff_vs_reference.py` | Byte-identical, 3148 rows, `d4f6c325…`; 0 diffs; no row has keys beyond the 5 in §7.1 |
| 2 | Suite list without floor.json | parsed from RUNNERS:378-387 | Sorted; matches the §1 set, the schema `suite` enum and floor.json |
| 3 | `device_signature_algorithms` order (d21 A-01 / BLK-1, FORK #3) | `check_specific.py`, `alt_readings.py` V1 | **Fixed.** RUNNERS:271/:390 sorted order = vector key order = reference order; the old hard-coded order changes the digest |
| 4 | `log_entry_digests` row count (d21 A-02 / M-4) | `check_specific.py` | **Fixed.** RUNNERS:282 now states the rule: "for `entry_*` members only, skipping non-vector `"input_content_addr"`"; 3 rows |
| 5 | `claim_obj_golden#0` | `check_specific.py` | Id and PASS per :268. JCS(claim_obj) equals `canonical_jcs`; SHA256 equals `object_id` (SL-WIRE-011, unsigned object); key grammar ok |
| 6 | trace-02 step-5/7 (d21 A-06 / M-5) | `check_specific.py` | **Fixed.** Both branches carry `expected_verdict: "ADMIT_WARD"`; :337/:339 assert it |
| 7 | Trace step counts and ids | `check_specific.py` | 4/8/9/4, ids contiguous `trace-0N#step-n` |
| 8 | Matrix rows | `check_specific.py` | 90 rows; id = code in array order; all REFUSE with code = `expected_refusal`; codes unique and equal to the 90 in the registry |
| 9 | FAIL rows | `check_specific.py` | The 8 FAIL rows are exactly the `predicate_matches` items with `expected=false` |
| 10 | Section names (d21 A-09 / L-3) | `check_specific.py` | All top-level sections documented in both directions (12/12/6); `mainnet_auxpow_archival` removed. Remaining drift → A-04 |
| 11 | Verdict determinacy | `check_specific.py` | 2715 security cases: 1936 REFUSE with registered code; 582 ADMIT, 121 ADMIT_AUTONOMOUS, 75 ADMIT_WARD, 1 UNCERTAIN, all with null refusal. The 110 step-array cases are all ADMIT (:179). Matrix 90/90. **0 undetermined** |
| 12 | (suite, id) uniqueness | `check_specific.py` | 0 duplicates |
| 13 | `CanonicalNdjsonRow` vs §7.1 (d21 A-07 / L-1) | `check_row_schema.py` | **Fixed** for the invariants §7.1 claims: 22/22 crafted violations rejected; refusal enum = registry (90); 3148/3148 reference rows valid. Gap → A-03 |
| 14 | §7.3 sample lines | `check_jcs_samples.py` | 4/4 present verbatim |
| 15 | Restricted JCS / no HTML-escaping | `check_jcs_samples.py` | 3148/3148 lines equal our JCS re-serialization; 0 rows with non-ASCII, `<>&`, `\` or U+2028/9; LF-terminated, no CR or BOM |
| 16 | Direct goldens reproducible from SPEC/registry | `spot_check_goldens.py`, `check_predicates.py`, `check_constraints_schema_fixtures.py` | All reproduce. Two exceptions: RFC 9162 reproduces 16/16 only via RFC 9162 itself, not via SPEC-05 (A-01); guardian fixtures 7/8 schema-valid (A-06b). Full list below |
| 17 | RUNNERS-only refusal codes vs owning spec text | PoCs + manual | Consistent everywhere except 1 of 5 `ed25519_speccheck` negatives (A-02). Full list below |
| 18 | d21 A-08 (§6 editorial) | grep | **Fixed:** RFC 7396 recursion (:325), PROFILE-agent §4 (:343), full vector paths (:331) |

Row 16 in full:
- 75/75 embedded envelopes (JCS, object_id, signing_digest, content_addr); clause_commitment; journal_commit c0 and both steps.
- x25519 9/9; log_entry_digests 3/3; log_id ×2; artifact_target_ids 2/2; pii_disclosure; auxpow expected index 6/6.
- Checkpoints tree: MTH 3/4/5, empty root, inclusion, peaks.
- Merkle batch: root, 5 proofs, negative rejected.
- cast_to_bool 9/9; CSV 7/7.
- predicate_matches 15/15 and predicate_narrowing 15/15 from the registry rules.
- Schema fixtures: chainview 17/17 fail and schema 10/10 fail, as required; semantic 3/3 pass.

Row 17 in full:
- fido2 (16 rows) → WIRE_SIGNATURE (SPEC-01:72) ok.
- x25519 (9 rows) → WIRE_KEY ok.
- merkle negative → CHAIN_FRAME_INVALID (SPEC-02:284) ok.
- auxpow parent-is-auxpow → TICKET_PROOF_INVALID (PROFILE-artifact §3) ok.
- ed25519 mixed-order R → WIRE_SIGNATURE ok.
- ed25519_speccheck negatives: 4/5 ok; the identity-pk row is A-02.

I did not re-verify d21 A-03/A-04/A-05; they sit in RUNNERS §2–§4, the runner-contract slice. The lead's re-run gave A-03 NOT-CONFIRMED; the A-04/A-05 PoCs errored, so those are inconclusive.

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| A-01 | HIGH | SPEC-05's "Verbatim RFC 9162 §2.1.4.2" paraphrase inverts the `fr`/`sr` initialisation (new in draft.22) | SPEC-05:195; RUNNERS.md:269 |
| A-02 | MEDIUM | Identity-point Ed25519 key: WIRE_KEY per SPEC-01 and `negative_signaturesets`, but WIRE_SIGNATURE per RUNNERS and the canonical row | SPEC-01:63, :240; RUNNERS.md:272; SPEC-00:113 |
| A-03 | LOW | `CanonicalNdjsonRow` admits an undocumented 6th member `allow_malformed_chain` (new in draft.22) | runner-contract.schema.json:6607/:6619; RUNNERS.md:122, :364-375 |
| A-04 | LOW | §5.1 `artifact_and_log_primitives` inventory drift (dangling `rfc9162_consistency_proofs[]` bullet; `rules` unlisted) | RUNNERS.md:269, :275, :287 |
| A-05 | LOW | Order of rows inside `merkle_batch_0x02` is not pinned by the §7.2 dict-section rule | RUNNERS.md:299, :390 |
| A-06 | LOW | Direct-suite assertions under-specified: undefined `decoded` keys (9 rows; d21 E2-10 carry-over) and a mis-scoped guardian fixture (1 row) | RUNNERS.md:302-303, :312, :370; SPEC-02:235; registry/opreturn-actions.json:17-18, :181; SPEC-04:160 |

### A-01 — HIGH: SPEC-05:195 RFC 9162 paraphrase is inverted
**Anchors**
- SPEC-05:195, added by D22-FIX-08 (absent in draft.21): "(v) `0 < m < n` executes exact RFC 9162 §2.1.4.2 decomposition (… initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`, folding remaining `proof[i]` …)".
- RFC 9162 does the reverse:
  - when `m` is a power of 2, `first_hash` is prepended, so `fr = sr = first_root` and every `proof[i]` is folded;
  - otherwise `fr = sr = proof[0]` and `proof[1:]` is folded.

**Failure scenario**
- `rfc9162_consistency_proofs#non-pow2-3-in-5-pass` is valid per the vector. An implementation following SPEC-05:195 rejects it, emits `ok:false`, and the digest differs (V10 → sha256 `1176d269…`).
- Across 16 golden checks (15 standalone proofs plus `consistency_3_in_5` inside the checkpoints tree):

| Reading of SPEC-05:195 | Golden checks reproduced | Failures |
|---|---|---|
| RFC 9162 itself | 16/16 | none |
| Literal reading A | 11/16 | all 4 positives + the tree golden |
| Literal reading B | 11/16 | all 4 positives + the tree golden |
| Most charitable reading C | 12/16 | the 3 non-power-of-two positives + the tree golden |

- 5 canonical rows are affected.
- 18 security cases carry consistency proofs with 0 < m < n (7 with top-level ADMIT). They are at risk; I did not execute them.
- No false accept was seen: all 10 negatives are still rejected.

**PoC:** `poc_rfc9162_spec05_paraphrase.py` prints `RESULT: CONFIRMED SPEC-05:195 RFC 9162 paraphrase inverts fr/sr initialisation: RFC 9162 reproduces 16/16 vectors, the SPEC text fails 5/16 (literal A), 5/16 (literal B), 4/16 (charitable C) honest proofs`.

**Why HIGH rather than BLOCKER:** the same clause says "exact RFC 9162 §2.1.4.2", and RFC 9162 agrees with all vectors, so a careful implementer can resolve it, and the error fails closed. You may want to escalate under the strict "contradicts the 41-file corpus" criterion.

**Fix:** swap the two cases ("power of two: `fr = sr = first_root`, fold every `proof[i]`; else `fr = sr = proof[0]`, fold `proof[1:]`"), or paste RFC 9162 steps 1–7 verbatim with `HASH(0x01||L||R)` replaced by `M(L, R)`.

### A-02 — MEDIUM: Ed25519 identity-point key gets two different codes
**Anchors**
- SPEC-01:63: ed25519 key is "NOT one of the 8 small-order points (including the identity point; rejected with `WIRE_KEY`)".
- SPEC-01:240: "Any invalid curve point or forbidden key refuses **`WIRE_KEY`**".
- RUNNERS.md:272: `ed25519_speccheck[]` → "`"PASS"` or `"REFUSE"` / `"WIRE_SIGNATURE"`".
- SL-ARCH-010 (SPEC-00:113): prose and vectors that disagree make the release defective.

**Failure scenario**
- `ed25519_speccheck#ed25519-small-order-identity-pk` has `pubkey_hex = 0100…00`, which decodes to (0, 1), the identity point. It carries `expected_valid:false` and no code.
- The same key in `negative_signaturesets#sigset-ed25519-small-order-pk` expects WIRE_KEY.
- The canonical rows are REFUSE/WIRE_SIGNATURE and REFUSE/WIRE_KEY respectively.
- A primitive that validates keys as SPEC-01 requires emits WIRE_KEY for the first row (V9 → sha256 `93c24d1e…`).
- This has existed since draft.21 but was not reported then.

**PoC:** `poc_ed25519_identity_pk_code.py` prints `RESULT: CONFIRMED identity-point Ed25519 pk: SPEC-01:63 + negative_signaturesets -> WIRE_KEY, but RUNNERS:272 + canonical row ed25519_speccheck#ed25519-small-order-identity-pk -> WIRE_SIGNATURE (code not carried by the vector)`.

**Fix:** either:
- add `expected_refusal` to the `ed25519_speccheck` negatives (identity-pk → WIRE_KEY), use "REFUSE / `<expected_refusal>`" in :272, and re-pin the digest; or
- state in :272 that this section tests the bare verify primitive and every failure there maps to WIRE_SIGNATURE.

### A-03 — LOW: `allow_malformed_chain` accepted in `CanonicalNdjsonRow`
**Anchors**
- schema :6607/:6619: the closed row now has 6 properties; draft.21 had 5.
- RUNNERS §7.1 (:364-375) and the §7.3 samples define exactly 5 members.
- RUNNERS :122 defines the flag as a property of SecurityCase/MatrixCase only.

**Failure scenario**
- A runner that copies the case flag into its rows produces 10 schema-valid rows (the 10 flagged security cases, e.g. `d8-mk-h6-linkage-future-block-refuse`), and the file sha256 becomes `770057a8…`.
- Every other extra key is rejected, so the schema endorses exactly this one deviation.

**PoC:** `poc_row_schema_allow_malformed_chain.py` prints `RESULT: CONFIRMED CanonicalNdjsonRow accepts an undocumented 6th member allow_malformed_chain (any other extra key is rejected); 10 schema-valid rows of a flag-copying runner change the NDJSON sha256`.

**Fix:** remove `allow_malformed_chain` from `CanonicalNdjsonRow` and keep it on the case definitions.

### A-04 — LOW: §5.1 `artifact_and_log_primitives` inventory drift
**Anchors**
- :287 documents `artifact_and_log_primitives.rfc9162_consistency_proofs[]` with "`PASS` or `REFUSE / CHAIN_FRAME_INVALID`". In draft.21 this bullet said "…`LOG_COMPROMISED`, when present"; draft.22 dropped "when present".
- The vector has no such member. The 15 proofs sit at top level, documented at :269 with the prefix `rfc9162_consistency_proofs#`.
- The vector's `artifact_and_log_primitives.rules` member has no bullet and no skip rule, unlike `"rule"` (:271) and `"input_content_addr"` (:282).

**Failure scenario**
- Emitting the 15 proofs under the :287 prefix as well gives 3163 rows (V4, `eb046b54…`).
- Emitting a `rules#0` row gives 3149 rows (V5, `7d817d9c…`).
- The canonical file uses only the :269 pattern and skips `rules`.

**PoC:** `poc_alp_section_drift.py` prints `RESULT: CONFIRMED RUNNERS.md:287 documents a row pattern for a member absent from the vector (no 'when present'), duplicating the top-level pattern at RUNNERS.md:269 under a different id prefix`.

**Fix:** delete :287, and add to :275 that the non-vector `rules` member emits no row.

### A-05 — LOW: `merkle_batch_0x02` row order inside the prefix
**Anchors**
- :390: "preserving fixture array order (or sorted member key order for dict sections like `device_signature_algorithms` and `log_entry_digests`)".
- :299 lists root, then `proofs[]`, then `negative_tampered_proof`.

**Failure scenario**
- `merkle_batch_0x02` is a dict. Its row-producing members sort as `merkle_root < negative_tampered_proof < proofs`, which is also their order in the vector file.
- Applying the dict-section rule emits the negative row before `proof-0..4` (sha256 `5a5d5043…`). Only the :299 bullet order matches the canonical file.

**PoC:** `poc_merkle_batch_row_order.py` prints `RESULT: CONFIRMED applying RUNNERS.md:390 'sorted member key order for dict sections' to dict section merkle_batch_0x02 reorders 6 rows and changes the NDJSON sha256; only the §5.2 bullet order (RUNNERS.md:299) matches`.

**Fix:** state the order explicitly in :299 (root, then `proof-0..N-1`, then `negative_tampered_proof`), and limit the :390 dict rule to sections whose row ids are member keys.

### A-06 — LOW: direct-suite assertion semantics under-specified
**(a) Undefined `decoded` keys** (re-check of d21 E2-10 with new code)
- **Anchors:**
  - RUNNERS :302/:303 give only the id pattern and PASS; §5.2 never mentions `decoded`.
  - RUNNERS :370 requires the row to match "all asserted digests, commitments".
  - The spec/registry field names are `binding_id`, `target_reg_txid`, `target_reg_vout_le32` (SPEC-02:235, registry :181), plus the ranges `critical_forward_only_reserved_range` / `advisory_ignorable_range` (registry :17-18).
- **Observed:** 9 of 32 PASS rows assert keys that appear in none of the 41 normative files: `reg_txid`/`reg_vout` (NAME_BINDING ×2), `critical_scope` ×5, `advisory` ×2.

**(b) Mis-scoped guardian fixture**
- **Anchors:** :312 describes the section only as "`SL-ORIG-016` guardian policy structural checks"; RUNNERS never mentions `prev_roster` or SL-ORIG-015.
- **Observed:**
  - `orig-disposer-rotation-forbids-retain-active` is an SL-ORIG-015 roster-transition check with an extra `prev_roster` input.
  - Its `guardian_policy` fails the origin schema ("'next_roster_policy' was unexpected"), so the documented reading refuses WIRE_MEMBER at Step 8.
  - The canonical row is REFUSE/CHAIN_SCRIPT_UNSUPPORTED (SPEC-04:160).
  - The other 7 fixtures are schema-valid SL-ORIG-016 policies.

All these rows are still derivable from vector fields; only the semantic assertion has to be guessed.

**PoCs**
- `poc_decoded_vocab_undefined.py` prints `RESULT: CONFIRMED 9 direct-suite PASS rows assert decoded keys ['advisory', 'critical_scope', 'reg_txid', 'reg_vout'] that no normative file defines, and RUNNERS §5.2 does not define the PASS assertion`.
- `poc_guardian_fixture_scope.py` prints `RESULT: CONFIRMED ['orig-disposer-rotation-forbids-retain-active'] is an SL-ORIG-015 roster-transition fixture with undocumented input prev_roster whose guardian_policy fails the origin guardian_policy schema; RUNNERS.md:312 documents only SL-ORIG-016 guardian-policy checks`.

**Fix:**
- Define what a §5.2 PASS asserts, and rename the `decoded` keys to the SPEC/registry names or define them.
- Document the `prev_roster` variant in §5.3, or move it to its own section.

## 4. Notes (unconfirmed, no digest impact today)
1. The "NO HTML-escaping" rule in §7.1 is never exercised: no row contains `<>&` or non-ASCII, so Go's default `encoding/json` would also produce identical bytes.
2. **Invariants enforced by prose only (and not claimed for the schema):**
   - id↔suite consistency and the id grammar per suite;
   - matrix rows being REFUSE-only;
   - uniqueness and ordering.

   The schema also accepts CR, TAB or NUL inside `id` (it blocks only LF), although such ids cannot be written in Restricted JCS.
3. §7.1 does not say whether an `ok:false` row carries the observed or the expected verdict/code.
4. §7.1 :375 and §7.2 :378 cite `conformance/floor.json`, which is not a normative file; the list in §7.2 makes that redundant.
5. 17 single-verdict security cases have id suffixes that contradict `expected_verdict` (e.g. `…-35001-namecoin-profile-refuse` → ADMIT_AUTONOMOUS). The fields and notes agree and :178 makes the fields authoritative, so this is naming only (`id_suffix_vs_verdict.log`).
6. `predicate_narrowing#eq-int-vs-bool-type-fail` uses `{"eq": 1}`, an integer the registry does not allow as an `eq` operand. A strict implementation could refuse with a wire code first, but :316 pins GRANT_CHILD_WIDER.
7. For the rc1-gate slice: OPEN-QUESTIONS.md:21 omits `independent-verification.schema.json` from the corpus and `normative_content_sha256` from the gate digests, unlike CONFORMANCE.md:64.
8. RUNNERS §1 says "`x25519` 5 canonical low-order points / bit-255", but the vector has 9 entries, all correctly WIRE_KEY. Editorial only.

## 5. Files created
Everything is in `audit-artifacts/draft22-cold-pre-rc1/work/A-ndjson-cleanroom/`:
- **Generator and diff:** `derive_ndjson.py` (writes `derived.ndjson`, `derived_provenance.json`, `derive_ndjson.log`), `diff_vs_reference.py`, `alt_readings.py`, each with a `.log`.
- **Checks:** `check_row_schema.py`, `check_jcs_samples.py`, `check_specific.py`, `spot_check_goldens.py`, `check_predicates.py`, `check_constraints_schema_fixtures.py` (each with a `.log`), plus `id_suffix_vs_verdict.log`.
- **PoCs:** `poc_rfc9162_spec05_paraphrase.py`, `poc_ed25519_identity_pk_code.py`, `poc_row_schema_allow_malformed_chain.py`, `poc_alp_section_drift.py`, `poc_merkle_batch_row_order.py`, `poc_decoded_vocab_undefined.py`, `poc_guardian_fixture_scope.py`, each with a `.log`.
- **Runner:** `run_all.py` writes `run_all.log`.
