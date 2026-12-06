<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice A (`A-ndjson-cleanroom`): SealLink v1.0.0-draft.23 (`945e99c`), clean-room

**Answer.** Yes on both questions.
- **NDJSON:** a blind team can reproduce all 3,261 rows from `vectors/RUNNERS.md` plus `vectors/*.json`. My generator matched the canonical file byte for byte on its first run (sha256 `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`). The diff shows 0 missing, 0 extra, 0 value and 0 order differences.
- **Direct-suite goldens:** all 333 reproduce from SPEC, registry and schema text: wire 165/165, ledger 100/100, constraints 68/68. One exception needs a reading the text does not state (A-01).
- **D23-FIX-08 holds.** Implemented literally, SPEC-05:195 rules (i)–(v) reproduce every RFC 9162 consistency proof in every vector file.
- **Findings:** 2 MEDIUM, 2 LOW. No BLOCKER or HIGH.

## 1. Scope & method
- **Clean-room boundary:** I did not read `tools/*.py` or any other implementation code.
- **Normative text read:**
  - RUNNERS §1–§7 in full;
  - SPEC-01 in full;
  - SPEC-02 §3, §5, §6.3;
  - SPEC-03 §3.1;
  - SPEC-04 §3.1, §3.2, §3.5;
  - SPEC-05 §6–§7;
  - SPEC-06 §1.5 and §4 Step 11;
  - PROFILE-artifact §1–§3;
  - registries: object-types, opreturn-actions, actions, refusal-codes;
  - all 17 schemas, loaded through a `referencing` registry with the pinned jsonschema 4.23.0.
- **Other inputs:** CHANGELOG lines 5–33, the lead's draft.22 REPORT and the draft.22 slice A report. I adapted the draft.22 slice A generator and re-checked every rule against the draft.23 text; each rule carries a RUNNERS line anchor plus a literal phrase that is checked at run time (64 anchors).
- **Crypto:** all pure Python, written from the standards:
  - BIP-340;
  - RFC 8032 Ed25519 in the SPEC-01:63 strict cofactorless, non-small-order profile;
  - P-256 ECDSA over the pre-hashed digest with strict low-S;
  - the 103-byte SSHSIG preimage and the armored-signature parser;
  - webauthn-fido2: deterministic CBOR per RFC 8949 §4.2.1, an I-JSON clientDataJSON parser, origin and expected_hosts checks;
  - the sparse masked salted set tree, SMT256, fs-verity, RFC 9162, AuxPoW, the retarget, the CNameScript parser, OP_RETURN framing, ScriptPolicy compilation, and the 7-predicate algebra.
- **Ordering:** the canonical gz was opened only after the derivation had produced its digest.
- **Runs:** sequential, one Python process at a time; `run_all.py` runs 17 scripts, all as expected.
- **My own bugs fixed during the run (not spec issues):** I first read `allowed_where_predicates` as a flat list instead of a per-argument map, and I compared a P2WPKH policy's empty `witness_script_hex` against `None`.

## 2. Verified clean
| # | Check | Evidence | Result |
|---|---|---|---|
| 1 | Clean-room NDJSON vs canonical | `derive_ndjson.py`, `diff_vs_reference.py` | Byte-identical: 3,261 rows, sha256 `214c7a03…`. 0 missing / 0 extra / 0 value / 0 order diffs; one member set `{id, ok, refusal_code, suite, verdict}`; all rows `ok:true` |
| 2 | Suite list without floor.json | parsed from RUNNERS:383-392 | 9 suites, sorted; equals the schema `suite` enum and floor.json |
| 3 | Per-suite counts | `derive_ndjson.log` | constraints 68, ledger 100, matrix 90, security 2,813 (= `total_cases`), traces 4/8/9/4 (= RUNNERS §6), wire 165 |
| 4 | Where each verdict/code comes from | `derived_provenance.json` | See breakdown below |
| 5 | §7.1 framing and §7.3 samples | `check_jcs_samples.py`, `diff_vs_reference.py` | 4/4 samples present verbatim; LF-terminated, no CR or BOM; every line equals its Restricted-JCS re-serialization |
| 6 | `CanonicalNdjsonRow` | `check_row_schema.py` | 3,261/3,261 rows valid; refusal-code enum equals the registry (90); 23/23 claimed invariants enforced, including rejection of `allow_malformed_chain` |
| 7 | **D23-FIX-08** (SPEC-05:195 (i)–(v) literal) | `check_rfc9162_d23fix08.py` | Standalone + tree goldens 17/17. Embedded proofs: 31, literal = RFC 9162 on 31/31; all 9 proofs in ADMIT cases verify and are size-bound. Generated: literal = RFC on 8,064/8,064. The draft.22 wording would fail 5/17 goldens and all 9 ADMIT proofs |
| 8 | Wire goldens from text | `derive_wire_goldens.py` | 165/165; contents below |
| 9 | Ledger goldens from text | `derive_ledger_goldens.py` | 100/100; contents below. Namecoin `positive[]`/`negative[]` reproduce only under the strict reading (A-01) |
| 10 | Constraints goldens from text | `derive_constraints_goldens.py` | 68/68; contents below |
| 11 | Crypto self-test and negative discrimination | `check_crypto_selftest.py` | 12/12; details below |
| 12 | SPEC-01:64 "compatible with stock `ssh-keygen -Y sign -n seallink-v1`" | `check_sshsig_ssh_keygen.py` | OpenSSH 10.2p1 `-Y verify -n seallink-v1` reports "Good" over the raw 32-byte digest; `-n seallink-v2` is rejected |
| 13 | CHANGELOG claim "3,261 rows … sha256=214c7a03…" | rows 1 and 6 | True, reproduced clean-room |

Row 4 breakdown:
- 137 rows are decided by RUNNERS text alone (ledger 80, wire 57).
- 41 rows are RUNNERS literals that also equal a vector field.
- 3,015 rows come from a vector field that RUNNERS names.
- 48 rows take the verdict from a vector boolean and the code from RUNNERS.
- 20 rows take the code from a vector field RUNNERS does not name (18 `negative_signaturesets`, 2 `negative_semantic_fixtures`).
- No row is undetermined. 29 rows carry an interpretive note:
  - 5 `device_signature_algorithms` rows get PASS because their key lacks the `*_bad_sig` suffix;
  - 20 codes come from an unnamed `expected_refusal`, justified by RUNNERS §7.1 :375;
  - 2 literal ids map to the envelope members by name;
  - 2 trace-03 rows use code fields with different names.

Row 7 detail. The 31 embedded proofs are 24 `head_`, 1 `reorg_prev_` and 6 `release_head_` proofs. They appear in `log_checkpoint`, `notary_act` LogCtx, `predecessor_chain`, ticket `notarizations`/`absent_notary_proofs`/release, and `multi_step` cases. The 8,064 generated proofs are 2,016 honest ones (0<m<n≤64) plus a flip, append and drop mutant of each.

Row 8 contents:
- JCS: 5 positive and 33 negative, under SPEC-01 §7 Steps 1–5 precedence.
- 1 HTML-escaping golden; `clause_commitment`; `claim_obj_golden`; 16 RFC 9162 standalone proofs.
- Two 2-of-3 BIP-340 envelopes run through the full Step 1–9b pipeline.
- 18 negative SignatureSets, each refusing for the reason its id names.
- 5 device algorithms: ed25519, p256, ssh-ed25519, fido2-es256, fido2-eddsa.
- `ed25519_speccheck` 6; `fido2_wire_checks` 30, each refusing for the reason its id names.
- `journal_commit_vectors` 3.
- 44 `artifact_and_log_primitives` rows: target ids, AuxPoW index and parent rule, mixed-order R, fs-verity 4, `loc_type` frames 6, log-entry digests, `log_id` ×2, PII disclosure, checkpoints tree, sparse set D=16/20/34 including the tie-break and a slot index above 2^32, SMT256 ×2, SSHSIG, x25519 9.

Row 9 contents: CSV 7, CastToBool 9, Merkle batch 7, retargets 3, namecoin scripts 14, OP_RETURN criticality 7, frames 25, ignored 1, negative 15, script policies 11+1; the `cpfp_anchor` constants match SPEC-02 §3.4.

Row 10 contents:
- ChainView fixtures 17/17 are schema-invalid.
- Schema fixtures 10/10 are invalid against their pointers, and the leaf errors match the fixture ids.
- Semantic fixtures 3/3: one each via 9b.1, via 9b.5, and via SPEC-06 §1.5/11b.
- Guardian fixtures 8/8 via SL-ORIG-016 items 1–3, SL-ORIG-015 item 3 with `prev_roster`, and Step 10.
- Predicates 15/15 match and 15/15 narrowing.

Row 11 details:
- Known-answer tests pass: BIP-340 vectors 0/1/6, RFC 8032 tests 1/2, the RFC 6979 P-256 "sample" nonce, and the low-S rule.
- `sigset-p256-high-s` is otherwise valid; only the low-S rule refuses it.
- The new p256, ssh-ed25519 and fido2 tampered signatures are well-formed and fail only at the final equation.

**Alternative readings** (`alt_readings.py`). Each changes the digest:
| Variant | Rows changed | sha256 |
|---|---|---|
| V1: `*_bad_sig` rows synthesized | +5 | `d4b32188…` |
| V2: :395 dict rule applied to `merkle_batch_0x02` | 6 | `99a666d6…` |
| V3: :308 `reg_txid` asserted on 0x13 frames | 2 | `6fea9923…` |
| V4: :307 `expected_*` fields asserted | 7 | `22769a43…` |
| V5: Namecoin consensus reading | 3 | `d2f0d574…` |
| V6: rule (v) shifts `fn` only | 2 | `19b5dc82…` |
| V7: draft.22 rule (v) wording | 4 | `c41710d7…` |
| V8: identity-point key coded WIRE_KEY | 1 | `c12e86e8…` |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| A-01 | MEDIUM | `namecoin_prefix_scripts.positive/negative` has no defined parse mode. 3 of the 4 REFUSE goldens are consensus-valid CNameScripts, and one is byte-identical to a PASS golden (the direct-suite half of draft.22 M-12, claimed closed by D23-FIX-04, is unchanged) | RUNNERS.md:17, :306; SPEC-02:127, :138; CHANGELOG.md:12 |
| A-02 | MEDIUM | The only vector for "either_of_2 MUST NOT carry a 2-of-2 BranchKeySpec on branch a" also breaks canonical pair order, so the rule has no discriminating vector | SPEC-02:97, :81; SPEC-01:248; `ledger-scripts-and-opreturn.json`:1116 |
| A-03 | LOW | RUNNERS §5 names members and assertion fields the vectors do not carry (`*_bad_sig`, `expected_*`, `reg_*` on 0x13) and omits the module gating two new negatives need (draft.22 A-06a residue) | RUNNERS.md:276, :277, :307, :308 |
| A-04 | LOW | RUNNERS cites "Step 11c" for the terms-text ban; SPEC-06 numbers it Step 11b | RUNNERS.md:18, :319; SPEC-06:168-169 |

### A-01 (MEDIUM): Namecoin prefix-script goldens need an unstated parse mode
**Anchors**
- RUNNERS:17 describes the section as "Namecoin prefix scripts (+/-, consensus `CNameScript`)".
- RUNNERS:306 gives `positive[]` PASS and `negative[]` "`REFUSE / <expected_refusal>`". Only `consensus_raw_positive[]` is said to use the "binary-safe `CNameScript` parser `SPEC-02 §3.2`".
- SPEC-02:127: "SealLink-authored name outputs MUST use native SegWit v0 trailing `scriptPubKey`s …, minimal pushes …, and standard wallet drop forms".
- SPEC-02:138 (owner-authored updates): "alternative consensus drop forms matching `(OP_DROP | OP_2DROP | OP_NOP)+` with minimal pushes and valid SegWit v0 `<trailing_script_pubkey>` remain valid".

**Failure scenario**
- `negative#nc-noncanonical-drop-drop` is the script `5308…027b7d 75 75 0014…` and expects REFUSE/CHAIN_SCRIPT_UNSUPPORTED.
  - It is byte-identical to `consensus_raw_positive#cnamescript-noncanonical-drop-seq`, which expects PASS.
  - Draft.23's runner vector `d23-fix04-cnamescript-alt-drop-3x-admit` ADMITs an owner-authored update with the drop form `75 75 75` and a P2WPKH tail.
- `nc-bad-firstupdate-cleanup` (drop form `6d 75`) and `nc-name-new-19b-hash` also parse as valid consensus CNameScripts, with minimal pushes and a SegWit tail.
- An implementation that follows RUNNERS:17 and SPEC-02:138 observes PASS on these 3 rows and emits `ok:false` (V5, `d2f0d574…`).
- The goldens reproduce only under the SPEC-02:127 "SealLink-authored" profile (reading S, 100/100). That same profile rejects 5 of the 6 `consensus_raw_positive` goldens, so the two sub-arrays need two different parsers, and only one of them is named.
- Draft.22 D-06 (lead M-12) already said "RUNNERS.md §5.2 does not say which parse mode `namecoin_prefix_scripts.negative[]` uses". RUNNERS:306 is unchanged in draft.23. MEDIUM, as before; a careful reader can infer the mode from the separate consensus sub-array. The lead may weigh the false closure claim.

**PoC:** `poc_namecoin_prefix_parse_mode.py` prints `RESULT: CONFIRMED RUNNERS:306 states no parse mode for namecoin_prefix_scripts.negative[]; 3 of 4 REFUSE goldens [...] are consensus-valid minimal-push SegWit-tail CNameScripts …; ['nc-bad-firstupdate-cleanup', 'nc-noncanonical-drop-drop'] use alternative drop forms that SPEC-02:138 rule 3 and runner vector d23-fix04-cnamescript-alt-drop-3x-admit (ADMIT) treat as valid; negative#nc-noncanonical-drop-drop is byte-identical to PASS golden ['cnamescript-noncanonical-drop-seq']` (exit 0).

**Fix:** state in RUNNERS:17 and :306 that `positive[]`/`negative[]` test the SPEC-02:127 SealLink-authored construction profile: standard drop forms, minimal pushes, a SegWit v0 tail, a 20-byte NAME_NEW hash, refused with CHAIN_SCRIPT_UNSUPPORTED. This is distinct from validating observed or owner-authored updates. Alternatively, move the two alternative-drop-form scripts out of `negative[]`.

### A-02 (MEDIUM): the either_of_2 "no 2-of-2 on branch a" rule is not discriminated
**Anchors**
- SPEC-02:97: "**forbidding `a` from being a `2-of-2` `BranchKeySpec`** (… collides with `arbiter_or_both` … -> `CHAIN_SCRIPT_UNSUPPORTED`)".
- SPEC-01:248: the policy "MUST NOT encode `either_of_2` with a `2-of-2` `BranchKeySpec` on branch `a`".
- SPEC-02:81: pairs must be in strict canonical order, "`canonical_JCS(a) < canonical_JCS(b)` when either side is a `BranchKeySpec` object".
- The vector note (:1116): "D19-DEC-7D: … MUST refuse CHAIN_SCRIPT_UNSUPPORTED".

**Failure scenario**
- `script_policies_negative#either-of-2-2of2-branch-a-forbidden` has `a` = a 2-of-2 object and `b` = a single key.
  - `canonical_JCS(a)` starts with `{` (0x7B), which is greater than `"` (0x22), so the pair-order rule alone already refuses CHAIN_SCRIPT_UNSUPPORTED.
  - A verifier with no 2-of-2 rule emits the identical row.
- No other vector isolates the rule: 0 of 1,688 either_of_2 policies across the 9 files have a 2-of-2 on `a` with canonical order.
- An isolating policy is easy to build. The PoC uses `a` = 2-of-2 and `b` = 2-of-3, both objects with `JCS(a) < JCS(b)`; only the 2-of-2 rule refuses it.
- Such a policy compiles to the same script as `arbiter_or_both`, but the branch template name carries termination semantics (SPEC-02:85). The canonical-spelling MUST is therefore unprotected by any vector.
- MEDIUM per the brief's "missing negative vector for a normative MUST". No canonical row changes today.

**PoC:** `poc_either_of_2_rule_not_isolated.py` prints `RESULT: CONFIRMED the sole either_of_2 2-of-2-on-a negative is also refused by the canonical pair-order rule …; 0 of 1688 either_of_2 policies in the vectors isolate the rule, although an isolating policy is constructible` (exit 0).

**Fix:** add a negative where both branches are BranchKeySpec objects, `a` is 2-of-2 and `JCS(a) < JCS(b)`. Keep the current vector, relabelled as a pair-order negative.

### A-03 (LOW): RUNNERS §5 vocabulary does not match the draft.23 data
**(a) Phantom `*_bad_sig` members.**
- RUNNERS:277 says `device_signature_algorithms` holds "positive & negative primitive vectors … plus `*_bad_sig` cryptographic-equation negatives refusing `WIRE_SIGNATURE`".
- No vector file contains `_bad_sig`. The 5 equation negatives added in draft.23 sit in `negative_signaturesets[]` (:276): p256-tampered, ssh-ed25519-tampered, ssh-ed25519-wrong-namespace, fido2-es256-tampered and fido2-eddsa-tampered.
- A runner that treats the documented members as required changes the row set (V1).

**(b) Absent fields at :307.**
- `opreturn_criticality` "asserts `expected_action`, `expected_criticality`, `expected_loc_type`". None of the 7 items carries them.
- The items carry `decoded.{action, critical_scope}` or `decoded.{action, advisory, …}`. `critical_scope` and `advisory` appear in none of the 41 normative files (V4: 7 rows).

**(c) Wrong names at :308.** It asserts "`reg_txid`/`reg_vout` [on `0x0c`/`0x13`]", but both 0x13 items use `b2_reg_txid`/`b2_reg_vout`, the SPEC-02 §5.2 names (V3: 2 rows).

**(d) Missing module gating at :276.**
- The section text never mentions module gating, yet its 2 new items tagged `"module": "webauthn-fido2"` need the module enabled.
- RUNNERS §2.1 defines module selection only for matrix and security cases.
- With core-only gating both rows refuse ACTION_UNSUPPORTED at Step 9a instead of WIRE_SIGNATURE.

These items continue draft.22 A-06a: the vocabulary is now described, but with names that do not match the data.

**PoC:** `poc_runners_section_vocab_drift.py` prints `RESULT: CONFIRMED RUNNERS §5 names members/assertion fields absent from the vectors: *_bad_sig (:277, 0 members), expected_action/expected_criticality/expected_loc_type (:307, 0 of 7 items), reg_txid/reg_vout on 0x13 (:308, 0 of 2 items); critical_scope/advisory remain undefined in the 41-file corpus; :276 omits the webauthn-fido2 gating its 2 tagged negatives need` (exit 0).

**Fix:**
- Drop the `*_bad_sig` clause from :277.
- In :307/:308, list the real decoded keys, including `b2_reg_*`/`delay_blocks` for 0x13, and define `critical_scope:"forward_only"` and `advisory:true`.
- Extend the §2.1 module rule to module-tagged direct-suite items (`["core", module]`).

### A-04 (LOW): wrong SPEC-06 step cited for the terms-text ban
**Anchors**
- RUNNERS:18: "(plus real Step-11c mechanical-action `GRANT_TEXT_FORBIDDEN` check)".
- RUNNERS:319: "MUST execute the real `SPEC-06 §4 Step 11c` mechanical-action terms-text ban check".
- SPEC-06:168: "11b. Mechanical effect text ban … (`GRANT_TEXT_FORBIDDEN`)".
- SPEC-06:169: "11c. **Target authority verification** … -> `GRANT_TARGET_UNAUTHORIZED`".

**Failure scenario:** Step 11c can never yield GRANT_TEXT_FORBIDDEN. The row is still derivable from SPEC-06 §1.5 (SL-GRNT-005). The wrong citation was already present in draft.22.

**PoC:** `poc_step11c_citation.py` prints `RESULT: CONFIRMED RUNNERS.md:18,319 cite 'Step 11c' for the terms_text ban, which SPEC-06:168 defines as Step 11b …` (exit 0).

**Fix:** change "Step 11c" to "Step 11b" at RUNNERS:18 and :319.

## 4. Prior-finding regression
| draft.22 ID | Status at draft.23 | Evidence |
|---|---|---|
| H-1 (slice A-01) RFC 9162 rule (v) inverted | **FIXED** | SPEC-05:195 has the new wording and the draft.22 wording is gone. The literal rules reproduce 17/17 goldens and agree with RFC 9162 on 31/31 embedded and 8,064 generated proofs (`check_rfc9162_d23fix08.log`); the old wording failed 4 standalone goldens (V7) |
| M-3 (A-02) identity-point Ed25519 key code | **FIXED** | RUNNERS:278 now scopes `ed25519_speccheck` to raw `ed25519_verify` (→ WIRE_SIGNATURE) and keeps Step 9b.3 WIRE_KEY for envelopes; `sigset-ed25519-small-order-pk` = WIRE_KEY; SPEC-01:63 is consistent |
| L-1 (A-03) `CanonicalNdjsonRow` 6th member | **FIXED** | The schema has exactly 5 properties with `additionalProperties:false`; a row carrying `allow_malformed_chain` is rejected |
| L-13 implementation line numbers in vector notes | **FIXED** | 0 `L\d{3,5}` tokens and 0 tool or `.py:N` references in `vectors/*.json` (draft.22: 614 lines); the vectors-only speclint prints "meta-mutations skipped" |
| A-04 (L-2) phantom :287 bullet / undocumented `rules` | **FIXED** | The bullet is deleted; "skipping non-vector `rules`" is at :281 |
| A-05 (L-2) `merkle_batch_0x02` row order | **FIXED** | :304 says "emitted in exact fixed order"; the :395 dict rule would reorder 6 rows (V2) |
| A-06a (L-2) undefined `decoded` keys | **PARTLY** | The vocabulary is now described with wrong names → A-03 |
| A-06b (L-2) guardian fixture scope | **FIXED** | :317 documents `prev_roster`; 8/8 rows reproduce with SL-ORIG-016/015 mechanical checks |
| M-12 / draft.22 D-06 (direct-suite part) | **NOT FIXED** | :306 still states no parse mode; now also contradicted by a draft.23 runner vector → A-01 |
| Slice-A note 7: OPEN-QUESTIONS corpus | **FIXED** | OPEN-QUESTIONS now names the 41-file corpus and both digests |
| Slice-A notes 2, 3, 4, 5, 6, 8 | N/A (unchanged) | See §5 |

## 5. Notes (unconfirmed, no canonical-row impact)
1. **SPEC-05:195 (v):** the phrase "`fn = m - 1`, `sn = n - 1`, shifting right while `fn & 1`" does not say that `sn` shifts too. A reading that shifts only `fn` fails 2/17 goldens (V6). RFC 9162 is a normative reference and resolves it; suggested wording: "right-shift both `fn` and `sn`".
2. **PROFILE-artifact §3.1:** it uses `target(nBits)` / `target_to_compact` but never defines the compact encoding (sign and overflow), although §3.2 claims "100% self-contained … without consulting external C++ source". The 3 retarget goldens reproduce with the standard Bitcoin encoding.
3. **Slot-collision fixture entries:** the `sparse-set-d16-slot-collision-tiebreak` entries are not schema-valid `seallink-auth-entry/1` objects (no `network`/`owner`, explicit `alg:"bip340"`). The construction golden is unaffected; a runner that wire-validates entries would refuse.
4. **`sigset-ed25519-tampered-sig`** (from draft.22) refuses because its R is not a curve point, not at the equation. The raw Ed25519 equation is exercised by `ed25519_speccheck#ed25519-wrong-msg` and the ssh-ed25519 tampered vector. Slice H owns this coverage question.
5. **`ok:false` rows:** RUNNERS:375 still does not say which verdict or code such a row carries.
6. **floor.json:** :380 and :383 cite the non-normative `conformance/floor.json`; its list is identical to §7.2.
7. **Row schema:** it accepts CR, TAB or NUL inside `id`. id/suite structure and the matrix REFUSE-only rule are prose-only.
8. **Id suffixes:** 75 security ids have a `-refuse`/`-admit` suffix that contradicts `expected_verdict`. 60 are step-array runners, which are top-level ADMIT per :185; 15 are single-verdict (origin_status 13, commit_edge 2). The fields are authoritative (:184), so this is naming only.
9. **`predicate_narrowing#eq-int-vs-bool-type-fail`** uses `{"eq": 1}`, which is not a legal `eq` operand; :321 pins GRANT_CHILD_WIDER.
10. **x25519 count:** RUNNERS:16 says "x25519 5 canonical low-order points", but the vector has 9 entries.
11. **HTML escaping:** the NO-HTML-escaping rule in §7.1 is never exercised; 0 rows contain `<>&` or non-ASCII.

## 6. Files created
Everything is in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/A-ndjson-cleanroom/`:
- **Generator and diff:**
  - `derive_ndjson.py`, which writes `derived.ndjson` and `derived_provenance.json`;
  - `diff_vs_reference.py`;
  - `alt_readings.py`, which also writes `alt_readings.json`.
- **Libraries (clean-room):** `cl23_wire.py`, `cl23_ec.py`, `cl23_fido.py`, `cl23_pipeline.py`, `cl23_merkle.py`, `cl23_ledger.py`, `rfc9162_lib.py`.
- **Derivations and checks:**
  - `derive_wire_goldens.py`, `derive_ledger_goldens.py`, `derive_constraints_goldens.py` (each also writes a `.json`);
  - `check_rfc9162_d23fix08.py`, `check_row_schema.py`, `check_jcs_samples.py`, `check_prior_regressions.py`, `check_crypto_selftest.py`, `check_sshsig_ssh_keygen.py`.
- **PoCs:** `poc_namecoin_prefix_parse_mode.py`, `poc_either_of_2_rule_not_isolated.py`, `poc_runners_section_vocab_drift.py`, `poc_step11c_citation.py`.
- **Runner:** `run_all.py`, which writes `run_all.log` ("ALL AS EXPECTED: True").
- **Logs:** every script has a matching `<script>.log`.
