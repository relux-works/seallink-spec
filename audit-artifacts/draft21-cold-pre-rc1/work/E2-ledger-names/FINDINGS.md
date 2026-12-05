# Slice E2 — Ledger primitives, CNameScript, SLNK frames, 0x0c/0x13 recovery (`v1.0.0-draft.21`, `bd4e015`)

*(Report from the slice-E2 clean-room auditor, saved by the lead. The lead independently re-checked E2-01 against the raw files; see the end.)*

A clean-room build of 95 direct-suite rows reproduces them byte-for-byte, but only through a non-normative key mapping (E2-10). Findings:

| Severity | Count |
|---|---|
| BLOCKER | 1 |
| HIGH | 1 |
| MEDIUM | 7 |
| LOW | 3 |

## 1. Scope & method
- **Normative reading:**
  - SPEC-02 (all); SPEC-04 §2.2, §6, §6.1; SPEC-03 §1; PROFILE-artifact-v1 §3, §3.1, §3.2.
  - RUNNERS §2, §2.0, §2.3, §3.3, §4.1–4.5, §5.1–5.2, §7.
  - Registries: opreturn-actions, name-value, common, and the relevant profile-artifact, guardian, runner-contract and chainview `$defs`.
  - No `tools/` or other implementation code was read.
- **Namecoin Core reference:** tag `nc28.0` (signature verified on GitHub; commit `a08218ef2d44…`). Consensus sources were fetched read-only to `/tmp/…/dl-E2/` and never executed. The PoCs embed a transliteration of the relevant code.
- **Clean-room implementation:** `cleanroom_ledger.py`, pure Python built from the spec text. It covers:
  - consensus and strict CNameScript;
  - the SLNK decoder, including the critical and advisory ranges, SLSC, the 78 B 0x0c and the 82 B 0x13;
  - CScriptNum and CastToBool;
  - ScriptPolicy / BranchKeySpec compilation with secp256k1 point checks;
  - the 0x02 Merkle batch, retarget, GetExpectedIndex, and the CAuxPow header check.
- **Supporting runs:** 12 PoCs, 3 clean checks, and `spotcheck_cases.py`, which derives verdicts from text for 17 security cases. `run_all.sh` re-runs everything.

## 2. Verified clean
| # | Check | Result |
|---|---|---|
| V1 | 88 rows of `ledger-scripts-and-opreturn.json` | **88/88**. The NDJSON subset is byte-identical to the reference (95-row sha256 `88c713b9…abef`), but only via the non-normative key map (E2-10). |
| V2 | 6 `auxpow_expected_index_goldens` + `auxpow_parent_is_auxpow_reject#0` | **7/7**. The reject fails for exactly one reason: parent nVersion bit 0x100. |
| V3 | 16 consensus constants vs nc28.0 | **16/16 agree**. Covers MAX_VALUE_LENGTH 1023, MAX_VALUE_LENGTH_UI 520, MAX_NAME_LENGTH 255 (= NameStr max), MIN_FIRSTUPDATE_DEPTH 12, expiry 36000/30, "live iff H < h+D", 0.01 NMC lock, version 0x7100, auxpow start and legacy cutover 19200, BIP34/66/65/CSV/SegWit heights, regtest flags, Taproot never active on mainnet, and the retarget formula. |
| V4 | GetExpectedIndex: spec 32-bit LCG vs nc28.0 `uint64`, `rand %= mod` | 0 mismatches over 200,000 samples |
| V5 | CAuxPow rules (PROFILE §3.1/§3.2) vs `auxpow.cpp`/`validation.cpp` | equivalent; the magic `fabe6d6d` cannot overlap, so the search starts agree |
| V6 | Archival retargets 24192 / 30240 / 733824 | reproduced |
| V7 | All 8,918 SLNK frames in the corpus | every valid 0x0c is 78 B (988 frames), every valid 0x13 is 82 B (366 frames); decode failures match the case expectations |
| V8 | 32,386 name-output script fields; P2A, P2TR and bare multisig treated as non-name | consistent with SPEC-02 and nc28.0 |
| V9 | 0x0c/0x13 layouts across SPEC-02:235/243, SPEC-04:61/207/236 and the registry; display-order txids; delay schema bounds | consistent |
| V10 | Text-derived verdicts for 17 security cases | 15/17 match; the 2 DIFFs are E2-01 and E2-02 |
| V11 | Regtest `rand` length | all 75 tier2 raw txs have a 20 B rand, as nc28.0 regtest requires |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| E2-01 | **BLOCKER** | Empty-tail Tier-2 page: the text mandates `TICKET_PROOF_INVALID`; the vector and canonical NDJSON pin `NAME_VALUE_INVALID` | PROFILE-artifact-v1.md:68, :70, :52; security-conformance.json:2498 |
| E2-02 | HIGH | Under the D21-FIX-12 check order `d19-dec2c` is inert, yet the vector expects `ORIGIN_STATUS_INCOMPLETE` | SPEC-04:241, :244, :246; security-conformance.json:1761, :1398 |
| E2-03 | MEDIUM | SPEC-02 claims nc28.0's exact CNameScript but diverges on 4 consensus-valid script classes | SPEC-02:123, :127, :136, :69; SPEC-04:214; chainview.schema.json:69-72 |
| E2-04 | MEDIUM | SPEC-04:209 (never abort) contradicts :210 (abort) for unspent recovery targets; no vector | SPEC-04:209, :210 |
| E2-05 | MEDIUM | Binary-safe CNameScript (D21-DEC-3/FIX-08) has no runner-level vectors; the owner-authored drop-form rule is ambiguous | SPEC-02:127, :136, :138; PROFILE:80 |
| E2-06 | MEDIUM | 0x13 lower delay bound and non-UTF-8 target-name checks have no discriminating vector | SPEC-04:206, :243, :245 |
| E2-07 | MEDIUM | `tip_value_validated`: no initial value, wrong "closed" wording, missing negatives | PROFILE:68, :71; name-value.schema.json:7; profile-artifact.schema.json:133-145 |
| E2-08 | MEDIUM | The `either_of_2` 2-of-2-on-branch-a rule is not exercised by its own negative vector | SPEC-02:81, :97; ledger vectors:1043-1046 |
| E2-09 | MEDIUM | REFUSE fixtures are not materialized in `txs`; no precedence rule between lineage records and `txs` | RUNNERS.md:115; SPEC-02:68-69 |
| E2-10 | LOW | Vector assertion vocabularies (`decoded`/`parsed` keys, `rejected` outcome) are undefined | SPEC-02:235/243; registry; RUNNERS:289-302; runner-contract.schema.json:5258-5266 |
| E2-11 | LOW | 16 rules survive single-rule deletion in the direct suites | SPEC-02:79, 81, 86, 91, 127, 131, 220, 223, 277, 281; PROFILE:101 |
| E2-12 | LOW | Traceability drift (FIX labels, §-anchors, "80B 0x13" notes, 539 notes citing implementation lines) | PROFILE:50, :68; RUNNERS:164, :185; CHANGELOG:12 |

### E2-01 (BLOCKER)
- **Anchors:**
  - PROFILE-artifact-v1.md:68 — "`expected_cursor.tip_value_validated == true` whenever `writer_verified == true` (`TICKET_PROOF_INVALID` otherwise, closing the empty-terminal-page bypass!)".
  - PROFILE-artifact-v1.md:70 — "(`TICKET_PROOF_INVALID` on violation)".
  - PROFILE-artifact-v1.md:52 — the page refusal list. It has no `NAME_VALUE_INVALID`, and the profile never mentions that code.
- **Scenario:** `d21-fix09-t2-empty-tail-unvalidated-tip-refuse`.
  - Inputs: regtest, `updates = []`, `has_more = false`, `expected_cursor.writer_verified = true`, `tip_value_validated = false`.
  - Every earlier check passes. The text gives **REFUSE / TICKET_PROOF_INVALID**.
  - The vector and canonical row 2738 pin `NAME_VALUE_INVALID` with `ok: true`.
  - All 6 sibling Tier-2 invalid-value vectors use `TICKET_PROOF_INVALID`.
- **PoC:** `poc_t2_empty_tail_code.py` → `RESULT: CONFIRMED text mandates TICKET_PROOF_INVALID but vector/NDJSON pin NAME_VALUE_INVALID …` (exit 0).
- **Fix:** change the vector to `TICKET_PROOF_INVALID`. If `NAME_VALUE_INVALID` is intended instead, change :52/:68/:70 and every sibling vector together.

### E2-02 (HIGH)
- **Anchors:**
  - SPEC-04:241 — the T_offer consent check runs "**strictly BEFORE** any `b2_reg` truncation or lineage-health fail-closed check".
  - SPEC-04:244 — check (iii): the consent output on `b2_reg` must satisfy `h_offer < h_13`, otherwise "**ALWAYS inert on chain**".
  - SPEC-04:246 — check (v): runs "strictly AFTER `(i)–(iv)` pass".
- **Scenario:** two fixtures, neither of which has a consent input that qualifies "on `b2_reg`", so check (iii) makes both 0x13 inert. Check (v) is the only place they differ, and it is never reached.

  | Fixture | T_offer on | `b2_reg` | `absent_txids` for `b2_reg` | Vector expects |
  |---|---|---|---|---|
  | `d17-dec2` | `622fea27:0` | `abe9b2eb:0` | yes | ADMIT_AUTONOMOUS / outcome `rejected` |
  | `d19-dec2c` | `3c11dd9d:0` | `83221ffd:0` | none | REFUSE / `ORIGIN_STATUS_INCOMPLETE` |

  `ORIGIN_STATUS_INCOMPLETE` requires running (v) before (iii). The missing B_1 FIRSTUPDATE tx in `d19-dec2c` cannot explain the difference: `d11-0x13-delay-window-exact-minus1-refuse` shares that gap and expects `RECOVERY_FORBIDDEN`.
- **PoC:** `poc_x13_offer_vs_b2_existence.py` → `RESULT: CONFIRMED … ('ADMIT_AUTONOMOUS', None) vs ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')`.
- **Severity:** this would meet the BLOCKER bar under the natural reading. It is HIGH only because an unnatural reading (walking forward from the missing `b2_reg`) reproduces the vector.
- **Fix:** rebuild `d19-dec2c` so the T_offer really is on `b2_reg`, or expect ADMIT_AUTONOMOUS / `rejected`. State in :244 that "on `b2_reg`" means T_offer's lineage registration outpoint equals `b2_reg`.

### E2-03 (MEDIUM)
- **Anchors:**
  - SPEC-02:123 — parsers "MUST implement Namecoin Core `nc28.0`'s exact `CNameScript` consensus prefix grammar".
  - SPEC-02:127 — "`<trailing_script_pubkey>` is non-empty".
  - SPEC-02:136 and :69 — such outputs remain present with `history_truncated = false`.
  - nc28.0 `names.cpp` L33-37/L64 — `pc--; address = CScript(pc, script.end())`.
- **Scenario:** 4 consensus-valid script classes are classified differently:
  - E1: `…6d75` — nc28.0 sees a valid NAME_UPDATE with address `75`, which anyone can spend with OP_1; SealLink sees a non-name output.
  - E2: `…6d75 010014<h20>` — nc28.0 sees P2WPKH; SealLink sees `unsupported_script`.
  - E3: P2PK tail.
  - E4: truncated PUSHDATA1 tail.
  Combined with SPEC-04:214 ("zero truncation waivers"), these outputs escalate to `ORIGIN_STATUS_INCOMPLETE`. The effect is fail-closed divergence between implementations, not a false admit.
- **PoC:** `poc_cnamescript_core_divergence.py` → `RESULT: CONFIRMED … classify 4 consensus-valid script classes differently` (controls agree).
- **Fix:** define the trailing script as nc28.0's `getAddress()`, or drop "exact" and specify the classification. Add E1/E2 vectors.

### E2-04 (MEDIUM)
- **Anchors:** SPEC-04:209 — an "unspent self-funded SegWit `OP_NAME_FIRSTUPDATE` … MUST NEVER be aborted as `aborted_rec_invalid`". SPEC-04:210 — "If ANY purely on-chain target invariant fails (… late `h_firstupdate > h_rec`, wrong `link.origin` …) → `aborted_rec_invalid`".
- **Scenario:** an unspent self-funded SegWit target with a wrong `link.origin` gets opposite outcomes from the two lines. This is the normal case: 260 of 356 targets. Promoting it would reopen the cold-observer blind window. All 6 invalid self-funded targets in the vectors are already spent.
- **PoC:** `poc_0x0c_unspent_target_abort_conflict.py`.
- **Fix:** narrow :209 to "never aborted *solely because* `owner_policy` is `unknown_unspent_spk`". Add two vectors.

### E2-05 (MEDIUM)
- **Anchors:** SPEC-02:127 (standard drop forms for SealLink-authored outputs); :136 (alternative drops and non-minimal pushes stay in `updates[]`); :138 (owner-authored updates get `CHAIN_SCRIPT_UNSUPPORTED` only on non-minimal or > 1023 B pushes).
- **Scenario:** of 32,660 name scripts, only 3 direct parser rows exercise non-minimal pushes or non-standard drops. At runner level there are only 5 non-UTF-8 values. An owner-authored `75 75` can legitimately be accepted (per :138) or refused (per :127 plus the direct negative).
- **PoC:** `poc_cnamescript_runner_coverage.py`.
- **Fix:** state the drop-form verdict in :138, and add Tier-1/Tier-2 runner vectors.

### E2-06 (MEDIUM)
- **Scenario:** across 198 frames in 177 cases, `nr.delay_blocks` only takes the values 144 and 35000, so replacing `max(144, nr.delay_blocks)` with 144 changes nothing. No `b2_reg` name is ever non-UTF-8.
- **PoC:** `poc_x13_check_coverage.py`.
- **Fix:** add `nr.delay_blocks = 1008` with frame delay 144 (expect inert), and a non-UTF-8 target on a truncated `b2_reg`.

### E2-07 (MEDIUM)
- **Anchors:** PROFILE:68 defines the field against "closed `schemas/name-value.schema.json` AND SL-IDEN-003". name-value.schema.json:7 is `additionalProperties: true`. SPEC-02 never mentions the field.
- **Scenario:**
  - No initial value is defined before the first owner-authored update. A false-vs-vacuous-true choice splits verifiers between `TICKET_PROOF_INVALID` and ADMIT.
  - Every `next_cursor` in the vectors is `true`.
  - Missing vectors: an honest `false` continuation, a server under-claim, and a Page-1 legacy page with `has_more`.
- **PoC:** `poc_tvv_semantics.py`.
- **Fix:** define the initial value and its carry rule, fix the "closed" wording, and add the three vectors.

### E2-08 (MEDIUM)
- **Anchors:** SPEC-02:81 requires canonical order; :97 forbids `a` from being a 2-of-2 BranchKeySpec. The vector at 1043-1046 puts an object in `a` and a string in `b`.
- **Scenario:** an object always sorts after a string, so the vector is already rejected by ordering. Deleting the 2-of-2 rule leaves the suite at 88/88. A correctly ordered object/object policy compiles identically to `arbiter_or_both` (`0020230877…2fae`), which is exactly the aliasing the rule exists to prevent.
- **PoC:** `poc_either_of_2_2of2_isolation.py`.
- **Fix:** add a canonical-order object/object negative with `a` = 2-of-2.

### E2-09 (MEDIUM)
- **Scenario:** 547 of 552 ADMIT fixtures are fully materialized, but only 1 of 1,539 REFUSE fixtures is. 68 REFUSE fixtures (51 of them `origin_status`) include a tx lacking the output its lineage entry references, e.g. tx13 in `d11-0x13-delay-window-exact-minus1-refuse`. A verifier that treats `outputs` as authoritative (RUNNERS.md:115) can reach a different verdict.
- **PoC:** `poc_fixture_lineage_vs_txs.py`.
- **Fix:** materialize those fixtures, or state that lineage records are authoritative for name outputs.

### E2-10 / E2-11 / E2-12 (LOW)
- **E2-10:**
  - 12 direct rows assert `decoded` keys that no normative file defines: `commitment`, `reg_txid`, `reg_vout`, `critical_scope`, `advisory`. The spec and registry names are `binding_id`, `target_reg_txid`, `cand_id` and `typed_digest`.
  - RUNNERS §5.2 never defines the comparison.
  - The `expect_rebind_outcome` enum includes `rejected`, which SPEC-04 does not define.
  - PoC: `poc_decoded_keys_undefined.py`.
- **E2-11:** 16 single-rule deletions keep the direct suites at 95/95, while 4 control deletions are caught. Examples: version byte, `loc_type`/pointer length, Merkle de-dup and `steps ≤ 16`, CSV range, retarget clamp/`powLimit`/2015-branch, distinct x-coordinates, multisig order, point validity, BranchKeySpec bounds, either/both ordering, minimal pushes, NAME_NEW 20 B, empty tail. PoC: `poc_direct_suite_mutations.py`.
- **E2-12:** PROFILE:50/:68 FIX labels ≠ CHANGELOG:12; RUNNERS:185 cites "§2.1" (the grammar is §3.2); 8 vector notes say "80B 0x13"; RUNNERS:164 and 539 vector notes cite implementation functions or lines. PoC: `poc_editorial_drift.py`.

## 4. Notes (unconfirmed)
- N1: check (iii) is ambiguous when T_offer is on `b2_reg` but `b2_reg` is truncated before `h_offer`.
- N2: `d21-fix13-…-no-resurrect-refuse` matches only via positive absence.
- N3: PROFILE ignores an AuxPoW trailer on a non-AuxPoW header, while nc28.0 rejects it. Unreachable on the wire.
- N4: SPEC-02:119 cites `solver.cpp:146-148`; the actual lines are 145-147.
- N5: the regtest 20 B `rand` requirement is unstated (vectors comply).
- N6: the nc28.0 RPC returns ASCII `value_error` for non-ASCII values, so adapters must parse raw scripts (SPEC-02:69).
- N7: the SPEC-02:127 `0x01 <byte>` rule vs MINIMALDATA, for bytes 0x01–0x10 and 0x81.

## 5. Files
`cleanroom_ledger.py`/`.ndjson`/`.log`, `run_all.sh`/`.log`, `check_consensus_constants.py`, `check_corpus_frames.py`/`.log`, `spotcheck_cases.py`/`.log`, and 12 `poc_*.py`. Bulky nc28.0 sources and caches live in `/tmp/claude-1001/s/447856876254/scratchpad/dl-E2/`, outside the repo; the PoCs re-derive everything from `vectors/*.json`.

## Lead re-check of E2-01 (raw files)
- `grep -c NAME_VALUE_INVALID profiles/PROFILE-artifact-v1.md` → 0.
- PROFILE-artifact:68 contains "`expected_cursor.tip_value_validated == true` whenever `writer_verified == true` (`TICKET_PROOF_INVALID` otherwise, closing the empty-terminal-page bypass!)".
- Vector `d21-fix09-t2-empty-tail-unvalidated-tip-refuse`:
  - runner `tier2_name_history`, expected `REFUSE NAME_VALUE_INVALID`;
  - `page.updates = []`, `has_more = false`, `expected_cursor = {writer_verified: true, tip_value_validated: false}`;
  - note "MUST refuse NAME_VALUE_INVALID".
- Canonical NDJSON line 2738: `{"id":"d21-fix09-t2-empty-tail-unvalidated-tip-refuse","ok":true,"refusal_code":"NAME_VALUE_INVALID",…}`.
- CONFIRMED.
