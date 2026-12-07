I couldn't save `FINDINGS.md`: the harness blocks subagents from writing report files. The complete report is below for the lead to save. Everything else is in `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/C-logs-tea-handover/`.

# Slice C (`C-logs-tea-handover`): SealLink v1.0.0-draft.24 — 0x14 logs, TrustedEpochAnchor (TEA), handover, fraud proofs (white-box red team)

**Bottom line:** 2 BLOCKER, 1 HIGH, 2 MEDIUM, 4 LOW.
- **C-01 (BLOCKER):** the new D24-FIX-02 rule (ii) for pre-TEA epochs lets a verifier that pins a TEA admit a **shadow epoch**.
  - A holder of only the current `link.<role>` key forges a checkpoint at seq ≥ 2 that claims a genuine ancestor `log_id`.
  - The verifier ADMITs a notary act or release that exists in no public log.
  - A verifier that pins `expected_log_id` instead refuses the same input.
- **C-02 (BLOCKER):** the three rows the clean-room peers disputed (NDJSON 2524, 2477, 2516) cannot be derived from the text. Each ADMITs only through an unstated reference rule applied to a self-contradictory fixture. Draft.24's fixture update put wrong `log_root_height` values into 8 cases.
- **C-03 (HIGH):** no portable vector pins the claimed closures of red-team F-01, F-22 and F-36, or the new D24-FIX-02 rules. 9 of 10 fix-reversion mutants leave all 532 log vectors unchanged, and 3 of them also pass the reference's own `self_test()`. The CHANGELOG's "non-vacuous" pre-theft vectors are vacuous.

The reference itself does fix F-01, F-22, F-23 and F-36 (all four red-team PoCs re-run), and the warm-path fix for draft.23 BLK-3 holds.

## 1. Scope & method

**Target and reading:**
- Tag `v1.0.0-draft.24` (58ab5b5).
- Read: SPEC-05 §4.1 and §6 (:91–:228); CHANGELOG.md:8–34, including D24-FIX-02 and -04 to -07 in full.
- Diffed: `git diff 945e99c 58ab5b5` for SPEC-05, the log / invocation / runner-contract schemas, RUNNERS.md, and the relevant verifier functions (TEA validation, the `log_seal` freeze, predecessor walk, UTXO walk, `verify_log_checkpoint`, `verify_log_fraud` with `_auth_cp`, `_check_rec_sig_window` and `_cp_vout1_lawful`, and `_verify_log_tracked_item`).

**How I drove the reference:**
- All cases go through `build_security_suite.execute_security_case`, either on vector copies or on new fixtures built with the reference's own builders and normalized the way the suite does (helper `c24lib.py`).
- The draft.23 baseline was materialized read-only with `git show 945e99c:<path>` into scratch.
- Fix-reversion mutants run in scratch copies of `tools/`, and each child asserts it imported the mutant. No repo file was modified.
- Red-team PoCs F-01, F-22, F-23 and F-36 were re-run on draft.23, on draft.24, and on draft.24 with one fix reverted. They run under `python -O` so their draft.23 asserts are skipped.

**Lead requests covered:**
- hints (a)–(g);
- the three disputed rows (C-02);
- the Mode-4 binding question (C-04), which cites `work/lead/poc_mode4_bindings_unpinned.py`.

**Reproduce:** `bash audit-artifacts/draft24-cold-pre-rc1/work/C-logs-tea-handover/run_all.sh` (sequential, about 7 min). All 17 steps exit 0; the summary is in `logs/run_all.log`.

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | All 532 log, TEA, handover and fraud vectors (74 of them with a TEA) reproduce on the reference | `coverage_d24_log_branches.py`, `inventory_pre_tea_paths.py` | 532/532, 0 mismatches |
| V2 | Hint (f): former BLK-2 row `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit` (NDJSON 3104) | :155(i): seq 1 ≤ TEA.seq 2, `checkpoints_proof` (0,3) into the head. :158: head at TEA.seq+2 with `head_inclusion_proof` (1,3) and consistency (1→3) | ADMIT derivable |
| V3 | Hint (c): `d24-fix02-gatekeeper-tea-bad-anchor-refuse` | The flipped `TEA.checkpoints_root` makes the :158 TEA+2 consistency check fail, which tickets report as `TICKET_PROOF_INVALID`. The draft.23 reference (draft.24-only fields stripped) ADMITs it | Derivable and discriminating |
| V4 | Hint (a): `d24-fix04-mode4-perm-eol-p2a-spend-refuse` (old peer gave `CHAIN_TX_CONSTRUCTION`) | :221 says "FIRST require `cp_prev` carries `handover_next_vout` and `handover_next_policy` … BEFORE … then verify that `cp_next_tx` physically spends". The reference refuses at :12881, before the Witness W (Profile W) check on the zombie tx | Raw path derivable; structured sibling diverges (C-04) |
| V5 | Hint (d): `d23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse` | h_cp1 = 749200 = h_seg and h_c = 749200 ≤ h_cp, so the freeze applies under :105. The funding-height reading (749150) gives ADMIT, as does the draft.23 reference | Derivable and discriminating |
| V6 | Hint (e): `d24-fix11-m13-reorg-prev-checkpoint-admit` | :197 steps (1)–(4) plus the `reorg_prev` consistency proof (1→3) | ADMIT derivable (superfluous proofs ignored, see C-08) |
| V7 | Hint (g): the two `d24-fix05-warm-ho-interior-ancestor-*` rows | Step 0 persists the L0/L1/L2 heads. Step 1's warm walk (:186) refuses `CRED_ISSUER_CLOSED` (freeze) or `LOG_COMPROMISED` (closure). A row verdict of ADMIT means every step matched (RUNNERS.md:191) | Matches the text |
| V8 | Draft.23 BLK-3: warm journal holding only L4's terminal head | `check_blk3_warm_regression.py` | `CHAIN_FRAME_INVALID` (fails closed per :186) |
| V9 | Red-team scenarios on the draft.24 reference | `rerun_redteam_pocs.py`, `logs/rerun_redteam_f23.log` | F-01, F-22, F-23(2,4) and F-36 fixed in the reference (§4) |
| V10 | The pre-TEA path is live, and a seq-1 shadow is pinned | `poc_pre_tea_shadow_epoch.py`, controls C, A2 and B | Genuine item ADMITs; seq-1 shadow → `CHAIN_FRAME_INVALID` |
| V11 | TEA validator | `seallink_verifier.py:9998–10059` vs SPEC-05:155–156 and `log.schema.json:351–398` | Consistent |
| V12 | `d24-fix11-m13-catchup-inclusion-wrong-tree-size-refuse` | The proof is valid under its declared sizes (1,4) but not under the bound sizes (1,3) | Discriminating |
| V13 | Draft.23 C-07 residues | `_verify_rebound_pin` and `ignore_role_break` are gone from SPEC-05; the stray `log_id` in the d20 vector's `predecessor_chain[0]` is gone | Removed |
| V14 | F-22(2), F-36 and `is_head` rules: text vs reference | :218(iii) strict `<` matches :3899; :194 matches :11732; :189 and :199 match :11667 | Consistent |

## 3. Findings

| ID | Severity | Title | Anchors |
|---|---|---|---|
| C-01 | **BLOCKER** | D24-FIX-02 (ii) pre-TEA path accepts a shadow epoch at seq ≥ 2 because `genesis_seal_outpoint` is not pinned by `log_id` | SPEC-05:153, :155(ii), :161, :164; `seallink_verifier.py:11358–11365, 13274–13308, 13365–13366` |
| C-02 | **BLOCKER** | Disputed rows 2524, 2477 and 2516 rely on unstated reference rules plus self-contradictory fixtures; D24 fixtures carry wrong `log_root_height` values | SPEC-05:105, :155, :156, :157, :186, :189, :207, :221; `invocation.schema.json:949` |
| C-03 | HIGH | The D24-FIX-02/04/06/07 log fixes are not pinned by any portable vector (9 of 10 reversion mutants survive); the "non-vacuous" claim is false | CHANGELOG.md:11, :13, :15, :16; SPEC-05:155, :158, :189, :194, :195, :218, :225 |
| C-04 | MEDIUM | Mode-4 continuation bindings differ between the raw and structured representations; the canonical F-01 vector is refused by a check that predates D24 | SPEC-05:221, :225, :227; `seallink_verifier.py:12291, 12971–12981, 13061–13092` |
| C-05 | MEDIUM | RUNNERS.md promises `ancestor_log_ids` on persisted log-heads; the closed schemas reject it and the reference never writes it | RUNNERS.md:105, :180; `runner-contract.schema.json:7557`; `invocation.schema.json:925–988` |
| C-06 | LOW | Uncaught `AssertionError` in the pre-TEA branch, reachable with public data | `seallink_verifier.py:11359, 13284, 13293–13308` |
| C-07 | LOW | `d24-fix02-tea-plus2-broken-prev-id-refuse` refuses only because proofs are missing; the forged `prev_checkpoint_id` with valid proofs ADMITs | SPEC-05:158, :188; NDJSON 3131 |
| C-08 | LOW | The superfluous-proof rule is not applied on the reorg path, and no vector covers the rule | SPEC-05:195, :197; `seallink_verifier.py:11757–11826, 11841` |
| C-09 | LOW | SPEC-05:225 says "ALL six binding checks" but lists seven | SPEC-05:225 |

### C-01 (BLOCKER): pre-TEA rule (ii) accepts a shadow epoch

**Anchors:**
- SPEC-05:155(ii): an "*Earlier pre-TEA epoch* … [item is] authenticated via its own confirmed `0x14` spine back to `cp_item.genesis_seal_outpoint` (**cryptographically pinned by `cp_item.log_id`**) at `h_item <= h_head` + valid `link.<role>` signature at `h_item` + freeze/fraud checks".
- :153: `log_id` commits to `genesis_seal_outpoint`, `predecessor_log_id` and `predecessor_terminal_denials_root`.
- :161: "`predecessor_terminal_denials_root` is required at `seq == 1` iff `predecessor_log_id` is present, and forbidden at `seq >= 2`".
- :164: "verifiers defending against an issuer operating an unannounced shadow `0x14` log MUST pin `expected_log_id` (or `TrustedEpochAnchor`)".

**Why it fails:**
- For a successor epoch at seq ≥ 2, `log_id` cannot be recomputed from the data available, so the reference sets `skip_log_id_recompute = True` (:11365).
- It then walks the item's spine back to whatever genesis the checkpoint itself declares (:11546).
- The item is verified with `trusted_epoch_anchor=None` (:13297), and no `checkpoints_proof` is required (:13365–13366).

**Scenario** (`poc_pre_tea_shadow_epoch.py`; cases in `vector_shapes_pre_tea_shadow.json`):
- Setup: lineage L0 → L1 (3 checkpoints) → L2 → L3. The TEA is L3 seq 1 with `ancestor_log_ids` [L0, L1, L2]. The head is the genuine L3 seq 2.
- Attacker capability: the current `link.notary` or `link.release` key only. The attacker never uses the log's next-log or handover key.
- Attack steps:
  1. Fund G'.
  2. Broadcast S1 (a `0x14` tx with a junk commitment) spending G'.
  3. Broadcast S2 (a `0x14` tx) spending (S1, 1) and committing a seq-2 checkpoint `{log_id: L1, predecessor_log_id: L0, genesis_seal_outpoint: G', batch_root ∋ secret item}` signed with the role key.
  4. Both are confirmed at or before the head's height.
- Required by the spec: REFUSE, because G' is not L1's committed genesis.
- Observed:
```
[notary ] attack_tea_shadow_seq2               -> ADMIT None
[notary ] ctlA_expected_log_id_cold_chain      -> REFUSE CHAIN_FRAME_INVALID   (no TEA, expected_log_id=L0)
[notary ] ctlB_tea_shadow_seq1                 -> REFUSE CHAIN_FRAME_INVALID
[notary ] ctlC_tea_genuine_L1_seq2             -> ADMIT None
[notary ] ctlA2_genuine_expected_log_id_cold   -> ADMIT None
[release] identical five outcomes
RESULT: CONFIRMED
```

**Further observations:**
- A warm verifier bootstrapped from the TEA (empty journal) also ADMITs the shadow.
- Gatekeeper tickets pass the policy TEA into the same `_verify_log_tracked_item` (:13912–13931). This is inferred from the code path; I demonstrated it on the `notary_act` and `release` runners only.
- 0 of the 532 vectors reach this branch.
- The Rust peer independently reports "epoch-opening evidence" is missing from the text, and refuses where the reference admits.

**Fix:**
- Require authenticated epoch-opening evidence for non-root pre-TEA epochs at seq ≥ 2. Options:
  - present the epoch's seq-1 checkpoint (or its predecessor's terminal `denials_root`) so `log_id` is recomputed and the spine must reach the pinned genesis;
  - or carry per-ancestor `(genesis_seal_outpoint, predecessor_terminal_denials_root)` or a terminal-checkpoint commitment in the TEA.
- Add the shadow negative vector and a positive vector.

### C-02 (BLOCKER): the three disputed rows — text rulings

**Ruling:** for all three rows the text is ambiguous. **PoC:** `poc_disputed_rows_d24.py` → CONFIRMED.

| Row | Fixture contradiction | Text | Reference: tagged / peer fix / probe | Readings |
|---|---|---|---|---|
| 2524 `d19-mc5-fraud-target-sid-journal-head-admit` | The L1 head seed has `log_root_height` 749220 (its own height); the root L0 head has 749200 | :189 defines it as "exact `h_cp1` of root `L_0` `seq == 1`". :186 says "failing closed … if ANY interior persisted terminal head is absent or **mismatched**" ("mismatched" is undefined). :157 says to propagate `log_root_height` (`h_cp1` of `L0`) through every hop, with and without a TEA | ADMIT / ADMIT (L1 set to 749200) / ADMIT (L1 = 1, L0 = 9,000,000). The root-most value wins (:10559–10560) and is never compared | Reference: propagate → ADMIT. Go and Rust: "mismatched" → `CHAIN_FRAME_INVALID` |
| 2477 `d19-mc5-sri-cross-handover-tea-admit` | The TEA *is* L0's seq-1 checkpoint (tx at 749200) but declares 749980 | :155: the field "is `h_cp1`…". :156's validation list has no cross-check; the TEA is trusted policy | ADMIT / ADMIT (749200) / ADMIT (1) | Reference and Rust: trusted → ADMIT. Go: a defective anchor → `CHAIN_FRAME_INVALID`. The text leans toward ADMIT |
| 2516 `d19-mc5-fraud-authcp-exf-eq-seq-admit` | The seed claims `max_seq` 2 but carries seq 1's state id (43aaae94), txid and height (749200); `cp_prev` is the real seq 2 (15859cb7) | :189 (new in draft.24): same-seq equivocation "is mandatory for BOTH `is_head = true` and `is_head = false`". :207: "ZERO journal mutations until fraud is completely proven". :221: authenticate via the seal chain | ADMIT / ADMIT (seed rebuilt from the real seq 2) / **`log_checkpoint(cp_prev, is_head=False)` on the same pair → REFUSE `LOG_COMPROMISED`** | Rust applies :189 in fraud → `LOG_COMPROMISED`. The reference's `_auth_cp` skips the journal equivocation check, although its own checkpoint path performs it |

**Provenance:** draft.23 fixtures for rows 2524 and 2477 had no `log_root_height` at all; the wrong values came in with the D24-FIX-02/07 fixture update. The 2516 seed is unchanged from draft.23, but the new :189 sentence makes it disputable.

**Inventory** (`inventory_log_root_height.py`):
- 8 cases are provably inconsistent:
  - 7 declarations contradict the proven root seq-1 tx;
  - 2 lineages have conflicting heads.
- 3 of those 8 are ADMIT rows: the two above plus `d19-dec1b-stateful-jump-with-proof-admit` (declares 749985; the actual value is 749200).

**Fix:**
- Correct the fixtures; the peers' corrections keep the canonical outcomes (Rust reports 3,414/3,414).
- State in §6 three things:
  - (a) whether persisted or TEA `log_root_height` values are cross-checked, failing closed on conflict;
  - (b) what "mismatched" means in :186;
  - (c) whether `verify_log_fraud` applies the :189 equivocation check.

### C-03 (HIGH): the D24 log fixes are not pinned by any vector

**Evidence:** `poc_d24_fix_mutants_survive.py`, `nonvacuity_d24_on_d23_ref.py`, `rerun_redteam_pocs.py`, `logs/mutants_selftest.log`, `logs/m7_no_hseg_scoping.log`.

**Mutants** (one fix reverted each, replayed over all 532 log vectors):

| Mutant | Fix reverted | 532 vectors | Reference `self_test()` |
|---|---|---|---|
| M6 | F-01 binding | survives | killed (line 27657) |
| M1 | F-22 same-block `0x0b` | survives | killed (line 26558) |
| M2 | F-22 K1 window | survives | **survives** |
| M3 | F-36 consistency-only at +1 | survives | **survives** |
| M4 | F-36 `is_head` gating | survives | **survives** |
| M5 | L-8 superfluous proof | survives | killed (line 27611) |
| M9 | pre-TEA rule (ii) | survives | not run |
| M10 | seq == TEA.seq non-exact refusal | survives | not run |
| M11 | h_item ≤ h_head | survives | not run |
| M7 | h_seg scoping | killed, only by 2 re-timed d23 vectors | not run |

**The reverted behaviour is genuinely different** (red-team scenarios):
- F-01 frame-up: ADMIT on draft.23 and on M6; CFI on draft.24.
- F-22(2) same-block conviction: ADMIT on draft.23 and on M1; CFI on draft.24.
- F-22(1) with `rec_b_inclusion`: no conviction on draft.23 and on M2; conviction on draft.24.
- F-36 forged rewrite: ADMIT on M3; CFI on draft.24.
- H4-04: CFI on draft.23 and on M4; ADMIT on draft.24.

**Further evidence:**
- 22 of the 26 new d24 log vectors are reproduced by the unfixed draft.23 reference: 14 as-is, 22 once draft.24-only fields are stripped.
- There are 0 `d24-fix06-*` vectors.
- CHANGELOG.md:16 says D24-FIX-07 "added non-vacuous `0x0b(log_seal)` pre-theft survival … vectors". But `d24-fix07-pre-theft-log-survives-post-break-0x0b-{cold,tea}-admit` have h_cp 749000 < h_c 749250, so they ADMIT even with h_seg scoping deleted.
- TEA-path scoping has no discriminating vector.

**Why HIGH:** each missing vector alone would be MEDIUM. Together they leave the closures of red-team BLOCKER F-01 and HIGHs F-22, F-23 and F-36 with no portable regression protection, and the "non-vacuous" claim is materially false.

**Fix:** add one discriminating vector per rule. Shapes are provided in `vector_shapes_mode4_bindings.json` and `vector_shapes_pre_tea_shadow.json`. Also add:
- a same-block break at inclusion == h_intro;
- K1 with `rec_b_inclusion`;
- a consistency-only +1 step with untracked peaks;
- `is_head=false` below `max_seq`;
- an invalid superfluous proof;
- a non-exact seq == TEA.seq item;
- h_item > h_head;
- a non-vacuous TEA pre-theft vector (h_cp ≥ h_c ≥ h_seg > `log_root_height`).

### C-04 (MEDIUM): Mode-4 bindings, raw vs structured (lead request)

**Anchors:**
- :221 (shared preamble): "FIRST require `cp_prev` carries `handover_next_vout` and `handover_next_policy` … then verify that `cp_next_tx` physically spends `(cp_prev_txid, 1)`".
- :225 (raw): the binding list `np.log_id`, `np.prev_log_outpoint == {…cp_prev_txid…}`, `np.genesis_seal_outpoint`, `np.seq > cp_prev.seq`, `np.network`, `np.genesis`, `np.role`.
- :227 (structured): only "`cp_prev.payload.log_id == cp_next.payload.log_id == fraud.log_id` … **(4a)** `cp_prev.terminal == true` (including a post-terminal `L1_zombie` appended on `L_2`'s UTXO chain!)".

**(1) Which check refuses `d24-fix04-mode4-ho-keyholder-replay-refuse`:** the generic `_auth_cp` log-id test at `seallink_verifier.py:12291`. The vector is structured, and its honest successor's `log_id` (L1) ≠ `fraud.log_id` (L0). This check already existed in draft.23, and the draft.23 reference gives the same result.

**Missing vector shapes** (`poc_mode4_bindings_unvectored.py`; cases in `vector_shapes_mode4_bindings.json`):

| Case | intact | −:12978 | −:12979 | −both | −:12975 |
|---|---|---|---|---|---|
| B1 F-01 raw replay of A's own terminal checkpoint (handover key only) | CFI | CFI | CFI | **ADMIT** (honest A convicted) | CFI |
| B2 genuine A-signed, correct outpoint, seq == terminal | CFI | CFI | **ADMIT** | **ADMIT** | CFI |
| B3 genuine, seq+1, signed outpoint ≠ (T_term,1) | CFI | **ADMIT** | CFI | **ADMIT** | CFI |
| B4 genuine, seq+1, role `release` | CFI | CFI | CFI | CFI | **ADMIT** |
| C2 = B2's evidence presented **structured** | **ADMIT** | ADMIT | ADMIT | ADMIT | ADMIT |

- The `:12978` and `:12979` guards are each sufficient to block a replay. That is why the lead's single-line deletions keep the NDJSON byte-identical and do not enable a frame-up. Deleting both re-opens F-01, and no vector catches it.
- **(2) Text:** the bindings are stated only for the raw path (:225). The structured path differs in three ways:
  - it convicts C2, which raw refuses;
  - it accepts multi-hop descent (:13067), although :221 says "physically spends";
  - it skips the handover-fields-first rule: a structured permanent-EOL P2A spend gives `CHAIN_TX_CONSTRUCTION`, while the text and the raw path give `CHAIN_FRAME_INVALID` (`poc_mode4_structured_eol_precedence.py`).
- Rust applies the bindings on both paths and diverges on C2.
- I found no false conviction of an honest log; every asymmetric case needs the log's own role-key signature.

**Fix:** state one continuation predicate in :221 for both representations, decide whether a signed post-terminal object with seq ≤ `cp_prev.seq` convicts, and add vectors B1–B4 and C2.

### C-05 (MEDIUM): `ancestor_log_ids` on persisted log-heads

- RUNNERS.md:105 lists `ancestor_log_ids[]` among the optional `LogHeadSeed` fields.
- RUNNERS.md:180 says "persist `log-head` (with … `root_log_id`, `ancestor_log_ids`, `log_root_height`)".
- `LogHeadSeed` (`runner-contract.schema.json:7557`) and the log-head body (`invocation.schema.json:925–988`) are both closed and do not include it.
- **PoC** (`poc_runners_logheadseed_ancestor_ids.py`):
  - a seed carrying the field → `WIRE_MEMBER`;
  - `FencedJournal.append` of a head carrying the field → `WIRE_MEMBER`;
  - the reference's persisted head lacks the field.
- Both peers flagged this.
- **Fix:** drop the field from RUNNERS.md, or add it consistently to the schemas and the reference.

### C-06 (LOW): pre-TEA `AssertionError`

- `is_pre_tea_item` is computed from the item's `log_id` (:13284), but `verify_log_checkpoint` asserts on the checkpoint's own `log_id` (:11359).
- Trigger, using public data only: a genuine act from the TEA lineage, presented with any unrelated genuine successor-epoch checkpoint.
- Result: `AssertionError`. Under `python -O` the call refuses `CHAIN_FRAME_INVALID`.
- **PoC:** `poc_pre_tea_assert_crash.py`.
- **Fix:** check `log_id` equality before branching, and refuse instead of asserting.

### C-07 (LOW): the TEA+2 vector is mislabeled

- Its note reads "forged `prev_checkpoint_id` MUST refuse".
- Observed:
  - honest cp4 with the same inputs (no proofs) → CFI;
  - forged cp4 with valid TEA+2 proofs → **ADMIT**;
  - honest cp4 with proofs → ADMIT.
- This is consistent with :188, which leaves `prev_checkpoint_id` integrity to Mode 4.
- **PoC:** `poc_tea_plus2_vector_nonisolating.py`.
- **Fix:** re-note the vector and add the forged-with-proofs case.

### C-08 (LOW): superfluous proofs on the reorg path

- :195: "Whenever `head_consistency_proof` … is supplied on ANY checkpoint advance … MUST validate it … rather than silently ignoring it!"
- In `d24-fix11-m13-reorg-prev-checkpoint-admit`:
  - a corrupted `head_consistency_proof` (flipped hash, or `first` = 2) → still ADMIT;
  - a corrupted `head_inclusion_proof` → still ADMIT;
  - control: a corrupted `reorg_prev_consistency_proof` → CFI.
- The rule is executed by 0 vectors (line 11844).
- **PoC:** `poc_superfluous_proof_reorg_path.py`.
- **Fix:** validate supplied `head_*` proofs on the reorg path too, or state that `reorg_prev_*` supersedes them; add a vector.

### C-09 (LOW): editorial

SPEC-05:225 says "ALL six binding checks" and lists seven `np.*` checks (shown by `poc_runners_logheadseed_ancestor_ids.py`).

## 4. Prior-finding regression

| draft.23 ID | Status at draft.24 | Evidence |
|---|---|---|
| BLK-2 (TEA scope, slice C-01) | **FIXED** for same-epoch (i); the new rule (ii) is unsafe → C-01 | V2; 3 new positive vectors |
| BLK-3 (warm interior ancestor) | **FIXED** | V7, V8. The text now matches the reference, which already failed closed in draft.23 |
| H-10 (`log_root_height`) | **PARTLY** | Text and schema fixed (h_cp1, required). Fixtures wrong (C-02), pre-theft vectors vacuous (C-03), TEA scoping unvectored |
| M-13 (catch-up binding) | **PARTLY** | `tree_size` pinned (V12). The wrong-first and wrong-leaf-index vectors are invalid under their own declared sizes. `reorg_prev_*` vectors at the 5 wire sites: 0/0/0/0/0 |
| M-14(a) Gatekeeper/cred/release TEA | **FIXED** | 3 positive vectors and 1 negative |
| M-14(b) structured Mode-4 seq 1 `vout 1` | **FIXED** | `d24-fix04-mode4-seq1-illegal-vout1-admit` |
| M-14(c) log-issuer role break in Mode 4 | **NOT FIXED** | 0 of 36 raw Mode-4 vectors carry a non-`log_seal` `0x0b` |
| M-14(d) fraud-path strict stop | **NOT FIXED** | The d24 strict-stop vector still refuses with the trailing-entry check deleted (`check_prior_m14_residues.py`) |
| M-14(e) deeper-ancestor freeze | **NOT FIXED** | `d24-fix05-cold-deeper-ancestor-*` freezes the immediate predecessor |
| L-8 (superfluous proof) | **PARTLY** | Rule added at :195; 0 vectors; ignored on the reorg path (C-08) |
| C-07 (identifiers / stray `log_id`) | **FIXED** | V13 |
| C-08 (32-party contract cap) | N/A | Deferred as L-10 (CHANGELOG.md:32) |
| Notes N3, N4 | **FIXED** | :197(3) now says `journal=None`; :157 now says "after consuming the entry" |
| R23-3 F-01 | **FIXED** (reference + text) | draft.23 frame-up ADMIT → draft.24 CFI. Not pinned by vectors (C-03, C-04) |
| R23-3 F-22 | **FIXED** (reference + text) | (1) draft.23 CFI → draft.24 conviction; (2) draft.23 ADMIT → draft.24 CFI. Not pinned; M2 also passes `self_test` |
| R23-3 F-23 | **FIXED** in reference; part (3) leads to C-01 | (2) cold, warm and TEA all REFUSE now. (3) a short chain with TEA ADMITs via (ii), which is unsafe → C-01. (4) TEA+2 forged root: draft.23 ADMIT → draft.24 CFI |
| R23-3 F-36 | **FIXED** (reference + text) | H4-01 → CFI; H4-04 → ADMIT. Not pinned by vectors or `self_test` (M3, M4) |

## 5. Notes (unconfirmed)

- **N1:** for same-epoch rule (i), the reference walks the item's own spine down to genesis, below the TEA (:11546). The text lists no such requirement ("without requiring a UTXO chain walk through anchor"). Outcomes diverge only when pre-TEA history is unavailable, and no vector covers that.
- **N2:** in fraud `_auth_cp` (:12355–12366), a checkpoint in a non-root predecessor epoch uses that epoch's own seq-1 height as `log_root_height`, not the root's h_cp1. This matters only with post-break freezes. No vector exercises it; this is from code reading.
- **N3:** the genesis Mode-3 window [h_0, h_b] (:218, sanctioned by the text) leaves a retired or broken K1 record in a genesis checkpoint unconvictable. It is a sibling of F-22(1).
- **N4:** a verifier bootstrapped from a TEA must keep that TEA pinned; otherwise the :186 walk refuses `CHAIN_FRAME_INVALID`. This affects liveness only.
- **N5:** "mismatched" in :186 is undefined. Interior handover continuity cannot be re-checked because persisted heads have no `genesis_seal_outpoint`. The journal is self-written and I found no exploit.

## 6. Files created

All in `audit-artifacts/draft24-cold-pre-rc1/work/C-logs-tea-handover/` (I could not write `FINDINGS.md`):
- **PoCs** (each prints `RESULT: CONFIRMED` and exits 0):
  - `poc_pre_tea_shadow_epoch.py` (C-01)
  - `poc_disputed_rows_d24.py` (C-02)
  - `poc_d24_fix_mutants_survive.py` (C-03)
  - `poc_mode4_bindings_unvectored.py` and `poc_mode4_structured_eol_precedence.py` (C-04)
  - `poc_runners_logheadseed_ancestor_ids.py` (C-05, C-09)
  - `poc_pre_tea_assert_crash.py` (C-06)
  - `poc_tea_plus2_vector_nonisolating.py` (C-07)
  - `poc_superfluous_proof_reorg_path.py` (C-08)
- **Checks:**
  - `check_blk3_warm_regression.py`, `check_prior_m14_residues.py`
  - `inventory_log_root_height.py`, `inventory_pre_tea_paths.py`
  - `coverage_d24_log_branches.py`, `coverage_d24_fix06.py`
  - `nonvacuity_d24_on_d23_ref.py`, `rerun_redteam_pocs.py`
  - `extract_log_cases.py`, `materialize_d23_tree.sh`, `run_all.sh`
- **Library:** `c24lib.py`.
- **Vector shapes:** `vector_shapes_pre_tea_shadow.json`, `vector_shapes_mode4_bindings.json`.
- **Copies of prior work:** `prior_redteam/`, `prior_d23_c/`.
- **Other:** `diff_spec05_schemas.txt`; `logs/` (summary in `logs/run_all.log`).
- **Scratch, not durable:** `/tmp/claude-1001/s/511564478008/scratchpad/c-slice/` (draft.23 tree, mutant copies, `log_cases.json`).
