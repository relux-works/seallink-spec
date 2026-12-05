# Slice D — Physical consistency of vector chain snapshots (`v1.0.0-draft.21`, `bd4e015`)

*(Report from the slice-D auditor, saved by the lead because the sub-agent could not write `.md`. The lead re-ran the D-1, D-2 and D-3 PoCs. All three reproduce; see "Lead re-run" at the end.)*

## Claim table
ADMIT* means expected verdict ADMIT, ADMIT_WARD or ADMIT_AUTONOMOUS. That is the scope the gate in `tools/speclint.py:2533` applies. The brief and RUNNERS.md:175 define "positive" more widely, to also include UNCERTAIN and every trace state.

| # | Claim | Count | Verdict |
|---|---|---|---|
| 1 | 0 positive/prerequisite `opreturn_hex` txs missing `outputs["0"]` | Positive: **0**. Prerequisite: **1** (`d20-fix34-seal-tx-same-block-funding-refuse`: a well-formed 0x01 frame, `outputs: {}`, used on the path to its refusal). Plus 2 deliberate precedence tests (`d19-mc1-*`), not counted. | **FALSE** (D-1) |
| 2 | 0 positive MTP(11) `floor((b-a)/6)` stalls | ADMIT*: **0/685**. Traces: **0/12**. UNCERTAIN: **1/1** (MTP flat over 2010 blocks, ≥335 s needed; not load-bearing) | **True for ADMIT\***; false by 1 under the RUNNERS verdict taxonomy (D-4) |
| 3 | 0 positive `firstupdate_self_funded: true` txs missing `OP_NAME_NEW` input | ADMIT* with no NAME_NEW input: **0/2582**. ADMIT* whose NAME_NEW is a *different* (registrar) script, so not self-funded per SPEC-02:149: **2**, of which **1 load-bearing**. UNCERTAIN: **3** FIRSTUPDATE txs absent from `txs`. | **Literally true for ADMIT\*, materially false** (D-3, D-4) |
| 4 | 0 `chain_obs` positive waivers | **0/13** (no waiver flags, no physical defects; all 3 `rebracket` positives also ADMIT under the full observation check) | **TRUE** |
| 5 | 0 load-bearing unmineable txs | Positive: **1** (`d19-mc3-v13-u13-version2-rejected`). REFUSE incidental: **0/101**. REFUSE by-design: 19. | **FALSE** (D-2) |

## 1. Method
- **Normative reading:** `chainview.schema.json`, RUNNERS §2.3/§3.3/§4/§6, SPEC-02 §2.1–§5.2, SPEC-04 L62/L234–252, the opreturn-actions registry, PROFILE-artifact-v1 L81.
- **tools/ reads** (allowed for slice D; each read is itself a doc-gap marker, see N-4): `speclint.py:2157–2555` (the gate; not trusted or reused), `build_refusal_matrix.py:784–1000` (for root causes), `seallink_verifier.py:2451–2570`.
- **Independent checker** (`physical_checker.py` + `pc_primitives.py`): own RIPEMD-160/HASH160, Namecoin name-script parser, SLNK frame decoder and RFC 7396 merge; no imports from `tools/`. It found **2490 ChainView instances**:
  - security `inputs.chain` 2132; `steps[].chain` 243; `pre/post_restart_steps` 4/7;
  - matrix 75; trace states (merged per RUNNERS §6) 12; negative schema fixtures 17.
  - Split: positive 686, trace 12, REFUSE 1775, schema-negative 17.
- **Load-bearing test:**
  - `oracle.py` runs single cases through the reference executors. All 3489 baseline runs reproduce the published verdicts.
  - `load_bearing.py` applies only physically consistent repairs, one defect class at a time. A defect is load-bearing only if EVERY physical repair changes the verdict.
  - `coverage_crosscheck.py` ties every incidental REFUSE defect to a verdict-preserving repair.
- **floor((b−a)/6):** each header time must exceed the median time past (MTP) of the previous 11 blocks. That gives MTP(a+6) ≥ MTP(a)+1, hence MTP(b)−MTP(a) ≥ ⌊(b−a)/6⌋. The bound is tight (25/25 random consensus-valid simulations). The normative corpus (SPEC-02:68) states only non-decreasing MTP (N-3).

## 2. Verified clean
| Check | Result |
|---|---|
| Positive/trace txs with `opreturn_hex` | 0 (only 3 in the whole suite, all REFUSE) |
| Name-update `opreturn_hex` present as an indexed zero-value output | 306/306 |
| SLNK outputs with nonzero value | 0 |
| ADMIT* + trace MTP (conflicts, non-monotonic, > tip MTP, > tip, floor/6, < tip header time) | 0/697 |
| ADMIT* self-funded FIRSTUPDATEs with a materialised NAME_NEW input | 2582/2582 (traces 38/38) |
| NAME_NEW HASH160(rand‖name) commitment | 0 mismatches |
| FIRSTUPDATE ≥ 12 blocks after NAME_NEW | 0 violations |
| Chain invariants on 698 positive/trace snapshots (blocks 1:1 and ≤ tip; tip block; bracket = tip; peers; lag ≤ 1; header − now ≤ 600; now ≥ watermark; tip MTP ≤ header) | 0 violations |
| Unmineable-tx checks on positive/trace snapshots (above-tip, block binding, double-spend, spend-before-parent, mempool parent, OP_RETURN spend, value creation, coinbase maturity, absent txids, cycles, name linearity, expired-name update, re-registration, names/txs agreement) | 0, except D-2 |
| `expired`/`expires_at_height` vs D = 36000 | 2/2, 1/1 correct |
| Claim 4 (`poc_chain_obs_positive_waiver.py`) | NOT-CONFIRMED 0/13, exit 1 |
| Incidental REFUSE defects (89 double-spends, 12 script mismatches, 11 missing prev inputs, 3 order/mempool/height) | 0 load-bearing; none without a repair |
| REFUSE MTP defects (1699 snapshots) | 0 load-bearing |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| D-1 | HIGH | A REFUSE vector requires a bare `opreturn_hex` with `outputs: {}` to be treated as a valid frame, which RUNNERS §2.3 forbids | RUNNERS.md:115, 160; SPEC-02:68; chainview.schema.json:220, 227; CHANGELOG.md:14 |
| D-2 | MEDIUM | A positive verdict depends on a version-2 (unmineable) name tx that contradicts `txs[txid].version = 0x7100` | SPEC-02:51, 69; SPEC-04:239; chainview.schema.json:107, 130, 215; CHANGELOG.md:47 |
| D-3 | MEDIUM | `firstupdate_self_funded: true` on two registrar-funded FIRSTUPDATEs; the gate checks only that *some* NAME_NEW input exists | SPEC-02:149; SPEC-04:62; PROFILE-artifact-v1.md:81; CHANGELOG.md:14; README.md:88 |
| D-4 | LOW | The gate's `startswith("ADMIT")` scope skips the only UNCERTAIN vector, which breaks claims 2 and 3 | RUNNERS.md:175; SPEC-02:68, 149; CHANGELOG.md:14, 59 |
| D-5 | LOW | trace-03, trace-04 and 20 step-array cases rewrite already-observed history without a reorg (tip unchanged) | SPEC-02:68; RUNNERS.md:317–322; CHANGELOG.md:47 |
| D-6 | LOW | The "systemic / zero-waiver" wording does not hold for REFUSE snapshots (71% of all snapshots) | README.md:88; CHANGELOG.md:7, 14; SPEC-02:51, 68 |

### D-1 (HIGH)
- **Anchors:**
  - RUNNERS.md:115: "a transaction with `opreturn_hex` and empty `outputs: {}` is reserved **strictly** for malformed-frame negative fixtures and MUST NOT be treated as a valid zero-value SLNK output".
  - chainview.schema.json:227: "retained for negative malformed-frame test fixtures only".
  - SPEC-02:68 contradicts both: "extraction precedence … `opreturns[] > 6a outputs{} > deprecated opreturn_hex`".
  - Claim at CHANGELOG.md:14: "Closed all `opreturn_hex` `outputs["0"]` omissions (D21-FIX-17)".
- **Scenario:** `d20-fix34-seal-tx-same-block-funding-refuse` expects REFUSE `CHAIN_TX_CONSTRUCTION`. Its grant anchor `33425504…` carries a well-formed 0x01 frame only as bare `opreturn_hex` with `outputs: {}`. The case tests same-block funding, not a malformed frame. Oracle results:
  - published as-is → `CHAIN_TX_CONSTRUCTION`;
  - `outputs["0"]` materialised → `CHAIN_TX_CONSTRUCTION`;
  - bare field stripped → **`CHAIN_FRAME_INVALID`**.
  So a clean-room verifier that follows RUNNERS §2.3 mismatches this canonical row.
- **Root cause (tools/):** the D21-FIX-17 normaliser (`build_refusal_matrix.py:784`) runs only under `materialize_opreturn`. This fixture comes from `_base_invocation_fixture()` (`build_draft20_suite.py:1433`).
- **PoC:** `poc_bare_opreturn_prerequisite.py` → `RESULT: CONFIRMED`.
- **Fix:** materialise `outputs["0"]` and drop `opreturn_hex` in this fixture (verdict unchanged, verified). Make SPEC-02:68 and the schema agree with RUNNERS.md:115.
- **Severity note:** if RUNNERS §2.3 is taken as controlling, this meets BLOCKER criterion 1. It is rated HIGH because it affects 1 row and SPEC-02:68 offers a normative reading that reproduces it.

### D-2 (MEDIUM)
- **Anchors:** SPEC-02:51 ("transaction version `0x7100`"); SPEC-04:239. The schema has `version` on both the name update (L130) and the tx (L215), with no precedence defined.
- **Scenario:** `d19-mc3-v13-u13-version2-rejected` expects ADMIT_AUTONOMOUS, with `names[id/alice-v1].updates[2].version = 2` but `txs[7e22c968…].version = 28928`. Oracle results:
  - both 0x7100 (consistent and mineable) → REFUSE `REBIND_OUTCOME_MISMATCH:promoted`;
  - name-update version omitted → same REFUSE;
  - both 2 (consistent but unmineable) → ADMIT_AUTONOMOUS.
- **PoC:** `poc_version_contradiction_positive.py` → `RESULT: CONFIRMED`.
- **Fix:** single source of truth for the version, fail closed on disagreement; move the check to a consistent negative vector or drop it.

### D-3 (MEDIUM)
- **Anchors:** SPEC-02:149 defines owner-authored as spending "a native SegWit OP_NAME_NEW output whose trailing scriptPubKey equals compile(owner_policy) … (`firstupdate_self_funded == true`)". SPEC-04:62 and PROFILE-artifact-v1.md:81 agree. The gate (`speclint.py:2437–2457`) accepts any spent NAME_NEW without comparing scripts.
- **Scenario:** in 2 ADMIT* vectors the FIRSTUPDATE spends a registrar NAME_NEW (`0014 36ffa343…`, witness key matches) while the name output belongs to a different owner.
  - `d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit` (ADMIT_WARD) becomes REFUSE `ACTIVE_NAME_MISMATCH:id/child-leo` when the flag is false, as the tx data implies. This one is load-bearing.
  - `d19-mc3-b2inv-idx0-authorship-guard-rejected` is not load-bearing.
- **Root cause:** a "fixture-non-self-namenew-key" substitution in `build_refusal_matrix.py:818, 963` leaves the flag `true`.
- **PoC:** `poc_selffunded_registrar_namenew.py` → `RESULT: CONFIRMED`.
- **Fix:** gate NAME_NEW script == FIRSTUPDATE script, plus a matching witness. Regenerate with an owner-funded NAME_NEW (ADMIT_WARD is preserved, verified).

### D-4 (LOW)
- **Scenario:** `d7-r1a-retry-while-unsettled-returns-uncertain` has MTP flat at 1795219995 over 2010 blocks, and 3 self-funded FIRSTUPDATEs absent from `txs`. Neither defect is load-bearing.
- **PoC:** `poc_uncertain_gate_scope.py`.
- **Fix:** treat every non-REFUSE verdict as positive in the gate, and repair the fixture.

### D-5 (LOW)
- **Scenario:**
  - trace-03 confirms a mempool use tx inside the unchanged tip block.
  - trace-04 inserts a retroactive spender at h = 749025 under the same tip.
  - 20 step-array cases (40 items) reuse block hashes across heights, move txs between blocks, spend retroactively, or change scripts.
  - None of this is load-bearing: a new-tip replay reproduces every step verdict.
- **PoC:** `poc_trace_timeline_rewrite.py`.
- **Fix:** advance the tip whenever a patch confirms or spends something.

### D-6 (LOW)
- **Scenario:** across the 1775 REFUSE snapshots, these defects appear (none is load-bearing as an incidental defect):

  | Defect | Count |
  |---|---|
  | MTP stall / non-monotonic | 1699 snapshots |
  | …of which break SPEC-02:68's explicit MUST | 110 |
  | Double-spends | 89 |
  | FIRSTUPDATE txs without a NAME_NEW input | 81 |
  | Self-funded FIRSTUPDATEs absent from `txs` | 5690 |
  | REFUSE verdicts depending on such an unevidenced flag | 258 |

- **PoC:** `poc_refuse_scope_exemption.py`.
- **Fix:** narrow the wording to "positive fixtures and traces", or extend the gate to REFUSE with a by-design allow-list. The latter also protects implementations that enforce SPEC-02:68 on input, which would otherwise diverge on up to 110 rows.

## 4. Notes (unconfirmed)
- **N-1:** RUNNERS.md:193 `chain_obs` with `rebracket: true` dispatches to `check_rebracket`, which the corpus never defines. The reference only checks the bracket and `rebracket_tip` clocks, and returns ADMIT even with `in_ibd = true` or a disagreeing peer. SPEC-02:193 requires the recheck to re-verify sync/lag and peers. No vector pins this.
- **N-2:** in positive fixtures MTP advances about 1 s per block (real chain: about 600 s), and tip header − tip MTP has a median of 5 s. The `d11-bnd-p1maj/p2maj` vectors compress 6.5 years into 2113 blocks.
- **N-3:** floor((b−a)/6) and the "same NAME_NEW script" self-funding test appear only in CHANGELOG/README and code.
- **N-4:** deciding load-bearing status, version precedence and `opreturn_hex` handling all needed reference-code reading. Vector notes cite implementation lines ("L6026", "C5 L8733/8734").
- **N-5:** `d19-mc5-fraud-anc-exact-budget-zero-refuse` reaches `CHAIN_FRAME_INVALID` only through 0x14 log-seal outputs each spent by up to 6 confirmed txs at one height. Its expected refusal cannot occur on a real chain.

## 5. Files
- **Checker:** `pc_primitives.py`, `physical_checker.py`, `physical_checker_results.json` (322 KB), `physical_checker.log`.
- **Load-bearing analysis:** `oracle.py`, `load_bearing.py`, `load_bearing_results.json` (1.5 MB), `load_bearing.log`, `coverage_crosscheck.py`/`.log`.
- **Survey:** `survey_chainviews.py`, `survey_chainviews2.py` (+ `.log`).
- **PoCs:** `poc_bare_opreturn_prerequisite.py` (D-1), `poc_version_contradiction_positive.py` (D-2), `poc_selffunded_registrar_namenew.py` (D-3), `poc_uncertain_gate_scope.py` (D-4), `poc_trace_timeline_rewrite.py` (D-5), `poc_refuse_scope_exemption.py` (D-6), `poc_chain_obs_positive_waiver.py` (claim 4, NOT-CONFIRMED). `poc_run.log` holds the final sequential run.

## Lead re-run (independent, venv312, from repo root)
- `poc_bare_opreturn_prerequisite.py` → baseline `('REFUSE','CHAIN_TX_CONSTRUCTION')`; materialised `outputs0` → same; bare field stripped → `('REFUSE','CHAIN_FRAME_INVALID')`. `RESULT: CONFIRMED`.
- `poc_version_contradiction_positive.py` → consistent+mineable (both 0x7100) gives `('REFUSE','REBIND_OUTCOME_MISMATCH:promoted')`; consistent+unmineable (both 2) gives `('ADMIT_AUTONOMOUS', None)`. `RESULT: CONFIRMED`.
- `poc_selffunded_registrar_namenew.py` → 2 positive self-funded FIRSTUPDATEs are registrar-funded per their own tx data; load-bearing for `d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit` (flag=false → `('REFUSE','ACTIVE_NAME_MISMATCH:id/child-leo')`). `RESULT: CONFIRMED`.
