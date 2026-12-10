# Slice X1 (`X1-logs-names-spv`) — SealLink v1.0.0-draft.25 cold pre-rc1 white-box red team: 0x14 logs/TEA/fraud, name history & origin automaton (FORK #2/#3), Tier-2 SPV

**Target:** tag `v1.0.0-draft.25` = `93eb597`, in detached checkout `/home/agent/seallink-spec-d25-cold-1fd89b-x1`.

**Scope:** D25-FIX-04, -05, -06, -10, -11 and -12.

**Text read:**
- SPEC-05 §6 (:148–:228).
- SPEC-04 §6 / §6.1 (:200–:266).
- SPEC-02 :38, :136–:153, :330.
- PROFILE-artifact-v1 :52–:71.
- `schemas/log.schema.json` (TEA, LogCtx).
- `schemas/profile-artifact.schema.json` (`NameHistoryCursor`).

**Code read:** in `tools/seallink_verifier.py`:
- `verify_log_checkpoint`, `_verify_0x14_utxo_chain`, `_authenticate_predecessor_chain`/`_join_warm_tea`, `_verify_log_tracked_item`, `verify_log_fraud`/`_auth_cp`;
- `_scan_confirmed_0x0b_breaks`, `_log_seal_freeze_for_issuer`, `resolve_name`;
- `_owner_authorship_status`/`_classify_name_update_authorship`;
- `_binding_history_over_cap`/`_ok_until`, the origin automaton scheduling loop (`:7790–:7930`), `_check_0x10_at_h`;
- `verify_tier2_name_history_page`.

**Method:**
- Every outcome comes from `build_security_suite.execute_security_case` on single-field-mutated copies of published cases or on fixtures built with the reference builders (`x1lib.py`).
- Fix neutralization uses in-memory verifier patches (`x1mut.py`). No tracked file was modified; `git status` of the checkout is clean.
- The draft.24 C/F/lead PoCs are re-run from copies in `d24_rerun/`, with paths adapted to the three shards.
- Neither peer fails a row in this slice (both pass all 1,158 rows of S2; their S1/S3 failures are outside this slice). So the findings below are things the vectors do not exercise.

**Bottom line:** 1 BLOCKER, 2 HIGH, 1 MEDIUM, 1 LOW.
- **Genuinely closed:** the draft.24 BLOCKER C-01 (shadow epoch) and the F-03 `0x0c` brick.
- **New:** FORK #3 introduced a hijack (X1-01).
- **draft.24 carry-over:**
  - 17 items fixed.
  - Still open:
    - the three Mode-4 raw-binding mutants;
    - D24 P2;
    - F-06 f03, f15 and f16;
    - M-14(d)/(e).
- **Lead check:** the lead independently re-ran X1-01 and X1-02 in a fresh worktree; both CONFIRMED.

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| X1-01 | **BLOCKER** | FORK #3 0x10-veto forfeiture is counted non-causally (to window end) and applied to B_1 under a pending `0x13` (code-only). A hot-B_1-key thief voids the owner's confirmed `0x10`, the `0x13` matures, and the origin ADMITs the thief's B_2. The `0x0c` sibling lets a cancelled rogue recovery promote. | SPEC-04:213, :217, :248, :256, :258; SPEC-02:38, :330; `seallink_verifier.py:7827-7856`, `:7040` | `poc_overcap_veto_retroactive_0x13_hijack.py` |
| X1-02 | HIGH | An owner's `0x0b(log_seal)` freeze that is the issuer's 16,385th update is silently dropped. `_scan_confirmed_0x0b_breaks` truncates at the index prefix with no custody break and no fail-closed, so the frozen checkpoint ADMITs. | SPEC-05:155(ii), :176; SPEC-02:153, :330; `seallink_verifier.py:4075`, `:4134-4140`, `:10370` | `poc_log_seal_freeze_dropped_past_cap.py`, `poc_log_seal_freeze_dropped_real16k.py` |
| X1-03 | HIGH | 8 of 16 neutralized D25 fixes are unpinned by portable vectors, including all FORK #3 cap semantics and the F-09A/B P2PKH-theft `h_seg` stop. The three draft.24 Mode-4 raw L1_zombie bindings (`role`, `prev_log_outpoint`, `seq`) and D24-FIX-12 P2 are also still unpinned (lead re-run). | CHANGELOG.md:19-21; SPEC-04:213/:246/:248/:258; SPEC-02:153 | `poc_d25_fixes_unpinned_by_vectors.py` |
| X1-04 | MEDIUM | Non-isolating or non-discriminating D25 vectors: S2:1001 (FORK #1 shadow) refuses with the recompute removed; S1:1137 has no `0x10` to forfeit; S1:1136 does not assert the `0x13` outcome. | S2:1001, S1:1136, S1:1137 | `poc_fork1_shadow_vector_nonisolating.py`, `poc_fork3_vectors_nondiscriminating.py` |
| X1-05 | LOW | The draft.23 M-14(d)/(e) residues are still unvectored: the fraud-path strict stop vector refuses without the trailing check, and the deeper-ancestor freeze vector freezes only the immediate predecessor. | SPEC-05:157, :160 | `d24_rerun/C/check_prior_m14_residues.py` |

## Findings

### X1-01 (BLOCKER) — FORK #3 veto forfeiture is non-causal and is applied to B_1 under a pending 0x13: a hot-key thief nullifies the owner's confirmed 0x10 and hijacks the origin

**Text.**
- SPEC-04:256(b): "under all modes, an owner-authored (`SIGHASH_ALL`) `0x10(cand_id)` on `B_1` ... OR on `b2_reg` **immediately aborts `0x13` and restores `B_1`**."
- SPEC-04:213 / :258 grant over-cap *B_1* veto forfeiture **only "during a `pending_rec` window"** (pending `0x0c`). SPEC-04:248 grants over-cap forfeiture under a pending `0x13` **only to `B_2`** ("an over-cap non-truncated `B_2` ... forfeits `B_2`'s `0x10` veto").
- SPEC-02:38 / :330: the cap is "counted **non-retroactively** over strictly confirmed entries ... with `confirmed_height <= at_height`"; SPEC-04:217: "a valid `0x10` veto confirmed before lockout is NEVER retroactively invalidated".

**Reference.** `seallink_verifier.py:7843-7856` (pending `0x13`): `win_end_r = min(deadline - 1, eval_h)`; `if not self._binding_history_over_cap(nrec_rb1, win_end_r): rb_cancel_sources.append(act_ni)`. B_1 entries are counted up to the *end of the delay window / eval_h*, i.e. including updates confirmed **after** the cancel, and if the total exceeds the cap, **all** of B_1's `0x10` events are dropped from scheduling. Same non-causal count for pending `0x0c` at `:7827-7841` (`win_end`). The per-cancel check at `:7040` (`_binding_history_over_cap(nrec_c, h_q)`) is causal, but is never reached because the height is not scheduled.

**Attack** (mode `"none"` origin, where `0x10` is the owner's only defence; also any `dual_party_delayed` origin whose disposer/arbiter cannot act in time). Thief holds the hot B_1 owner key:
1. T_offer on its own B_2, then `0x13` on B_1 choosing `delay_blocks` up to `voluntary_rebind_max_delay_blocks = 35000` (SPEC-02:38).
2. Owner confirms an owner-authored `0x10(cand_id)` on B_1 — within the cap when it confirms. Text: 0x13 aborted, B_1 restored.
3. Thief appends routine owner-authored NAME_UPDATEs to B_1 until B_1 > 16,384 before `deadline - 1`. Even at one update per block, 16,385 updates fit in a 35,000-block window, at a cost of tx fees only. Doing this before the cancel works too: the cancel is then forfeited causally as well.
4. Thief's Step-3 activation on B_2. Reference: the cancel disappears, the 0x13 matures, origin ADMITs with the thief's B_2.

**PoC** `poc_overcap_veto_retroactive_0x13_hijack.py` (base S1:312 `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit`; cap via the spec-sanctioned `max_history_steps` harness override, RUNNERS.md:42):
```
  B owner 0x10 @h13+10                                   -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
  C owner 0x10 @h13+10, cap=4 (B_1 exactly at cap)       -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
  D owner 0x10 @h13+10, +2 thief updates, cap=16384      -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
  E owner 0x10 @h13+10, +2 thief updates, cap=4 [ATTACK] -> ADMIT_AUTONOMOUS active=id/alice-v2 rebind=promoted
  F = E evaluated at_height=749615 (after the cancel)     -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
  execute_security_case(E) with expect_active_name=id/alice-v2, expect_rebind_outcome=promoted -> ('ADMIT_AUTONOMOUS', None)
variant 2 (S1:891, rogue 0x0c cancelled by the adult owner's 0x10 @750015, D=144):
  J +2 later B_1 updates, cap=6 -> ADMIT_AUTONOMOUS active=id/leo-rec-50 recovery=promoted   (G/H/I controls: id/child-leo, cancelled_restored)
RESULT: CONFIRMED
```
- E vs F is a retroactive flip of the same chain: the origin is B_1 at h=749615 and the thief's B_2 at tip.
- Variant 2 is the `0x0c` sibling. It needs a colluding disposer and arbiter (the threat that the `0x10` veto exists to stop). Text :213 literally allows forfeiture under a pending `0x0c`, but not retroactively (:217, SPEC-02:38).
- A clean-room implementation that follows the text keeps the cancel. Mutant `f10_b1_keeps_veto_under_0x13` (see X1-03) changes no portable row, so the vectors cannot tell the two behaviours apart.

**Fix.**
- Evaluate over-cap forfeiture causally: a `0x10` counts iff B_1 has `<= 16,384` confirmed entries at `h_cancel` (the existing `:7040` check). Never drop an already-confirmed, in-cap `0x10` because of later updates.
- Remove B_1 forfeiture under a pending `0x13` (or specify it in SPEC-04 §6.1 with causal semantics).
- Add two vectors: "cancel, then spam B_1 over cap → `cancelled_restored`" for `0x13` and for `0x0c`.

### X1-02 (HIGH) — an owner's `0x0b(log_seal)` freeze is silently dropped when it is the issuer name's 16,385th update (index-prefix truncation in `_scan_confirmed_0x0b_breaks`)

**Text.**
- SPEC-05:176: after an owner-authored `0x0b(role="log_seal", h_c)`, "any `0x14` checkpoint in the frozen log or any handover descendant at `h_cp >= h_c` refuses `CRED_ISSUER_CLOSED`".
- SPEC-02:153 / :330: the 16,384 bound counts confirmed entries with `confirmed_height <= at_height`; scanning stops early **only** at a verified custody break (`current_h_seg > at_height`).
- No text truncates the `0x0b` scan at an index prefix without a custody break, and no text silently ignores frames beyond the prefix. A text-literal verifier either sees the freeze (REFUSE `CRED_ISSUER_CLOSED`) or, if it caps the whole lineage, fails closed `NAME_HISTORY_UNAVAILABLE`.

**Reference.**
- `seallink_verifier.py:10370-10371` calls `_scan_confirmed_0x0b_breaks(raw_rec, chain, at_height=log_root_height ...)`, and `log_root_height` is always set on log paths.
- `:4075`: `scan_cap = min(len(updates), self.max_history_steps) if at_height is not None`.
- `:4134-4140`: the tail loop over `updates[scan_cap:]` only checks `prev_input` chaining and block membership. It never decodes `0x0b` frames.
- Net effect: with no custody break, a freeze at index ≥ 16,384 is invisible, and `verify_log_checkpoint`, `_auth_cp` (fraud) and the TEA paths ADMIT.
- Role-compromise `0x0b` (`resolve_name`, `:3600-3700`) iterates the full list and is not affected. This control is included in the PoC.

**Scenario.**
- A high-volume issuer has made ≤ 16,384 name updates up to `h_cp`.
- A thief with its `link.<role>` key forges checkpoints at `h_cp ≥ h_c`.
- The owner's back-dated emergency `0x0b(log_seal, h_c)` confirms as update #16,385.
- Issuer verification at `h_cp` stays in-cap (non-retroactive), so every forged checkpoint in `[h_c, h_0x0b)` is ADMITted.

**PoC** `poc_log_seal_freeze_dropped_past_cap.py` (cap = index of the `0x0b` update via `max_history_steps`):
```
S2:540  d19-dec1d-...: 0x0b is update #3 @749996; h_cp=749990 (issuer entries <= h_cp: 2)
        published -> REFUSE CRED_ISSUER_CLOSED | cap=3 -> REFUSE CRED_ISSUER_CLOSED | cap=2 (0x0b = #cap+1) -> ADMIT
S2:979  d24-fix07-post-break-log-0x0b-freezes-refuse      ... cap=4 -> ADMIT
S2:1017 d25-w05c-tea-post-break-log-0x0b-freezes-refuse   ... cap=4 -> ADMIT   (TEA path)
S2:748  d20-fix11-0x0b-log-seal-survives-name-expired      ... cap=2 -> ADMIT   (log_fraud / _auth_cp)
S2:791  d21-fix04-multihop-tea-l0-0x0b-...-freezes-l2     ... cap=2 -> ADMIT
control resolve_name(at_height=749990, cap=2): compromise breaks seen=1 (not dropped)
RESULT: CONFIRMED 5/5
```

**No harness override** (`poc_log_seal_freeze_dropped_real16k.py`): RUNNERS.md:42 lists `max_history_steps` only for name runners, so this PoC uses a real issuer history instead. It is S2:540 with N routine owner-authored updates (one per block), the default cap of 16,384, and the `0x0b` commitment left unchanged.
```
inserted 16381: issuer entries=16384 (0x0b = entry #16384), entries <= h_cp = 16383 -> ('REFUSE', 'CRED_ISSUER_CLOSED')
inserted 16382: issuer entries=16385 (0x0b = entry #16385), entries <= h_cp = 16384 -> ('ADMIT', None)
RESULT: CONFIRMED
```

**Severity.**
- This is a false ADMIT under the reference.
- It is rated HIGH rather than BLOCKER only because it needs an issuer that is already at the history ceiling. SPEC-02:330 tells high-volume actors to rebind before 16,384 updates, but that is not enforceable for log issuers without origins.

**Fix.** In `_scan_confirmed_0x0b_breaks`, when no custody break stops the scan, either keep scanning the tail for owner-authored `0x0b` frames or fail closed `NAME_HISTORY_UNAVAILABLE`. Add one vector.

### X1-03 (HIGH) — 8 of 16 neutralized draft.25 fixes leave every affected portable row byte-identical, including the whole FORK #3 cap semantics and the F-09A/B P2PKH-theft stop

**Method.** `poc_d25_fixes_unpinned_by_vectors.py` with `x1mut.py`:
- Each mutant patches `seallink_verifier.py` in memory (one fix neutralized; no file touched).
- It recomputes the vectors-only rows of every case in the affected domain plus the 4 traces (25 rows), and diffs them against the unmutated reference:
  - log: 629 shard cases;
  - name: 802 `origin_status`, `name_resolve` and `tier2` cases.
- Baselines: log 654 rows, sha256 `15c40e1e…`; name 827 rows, sha256 `c4d4d559…`; 0 not-ok.

| Mutant (fix neutralized) | Rows changed | Assessment |
|---|---|---|
| `f10_b1_keeps_veto_under_0x13`: B_1 keeps its `0x10` under a pending `0x13` (text-literal SPEC-04:256(b)) | **0 / 827** | The vectors pin neither behaviour, so the X1-01 hijack rule is invisible to the oracle. |
| `f10_b1_keeps_veto_under_0x0c`: FORK #3(ii) forfeiture removed (veto kept, no INCOMPLETE) | **0 / 827** | S1:1137 carries no `0x10` (X1-04). |
| `f10_cap_ignored_in_automaton`: `_binding_history_over_cap` → False (no cap in any origin walk) | **0 / 827** | The FORK #3(i)/(ii) semantics *and* the 16,384 bound on origin lineage walks are unpinned. `origin_status` has only 3 `max_history_steps` rows (S1:1136, S1:1137, S1:1242), all ADMIT, and none refuses over-cap. |
| `f11_p2pkh_theft_not_hseg_stop`: `unsupported_script` (P2PKH) theft no longer an `h_seg` stop (F-09A `resolve_name` + F-09B 0x0b scan) | **0 / 827 + 0 / 654** | The D25-FIX-11 anti-brick for pre-theft eternal credentials and logs is unpinned. A Go/Rust implementation without it attests the same NDJSON. |
| `f11_no_prev_input_chaining_classify`: B08 block in `_classify_name_update_authorship` | 0 / 1481 | Redundant with `_owner_authorship_status` (`:3171-3175`). A full B08 revert (`f11_b08_full_revert`: missing or mismatched `prev_input` → `"no"`, a custody break) is killed by exactly 1 row: the draft.19 S1:815 `d19-mc2-auth-prev-vout-mismatch`, and only as a refusal-code change (NAME_HISTORY_UNAVAILABLE → NAME_WRITER_UNVERIFIED). The D25 vector S1:1141 does not kill it, and no admit/refuse outcome changes (`poc_d25_b08_full_revert.log`). |
| `f11_0b_scan_no_prev_input` (`:4079-4081`) | 0 / 654 | S2:1045 refuses through the `unavailable` + SLNK path. Redundant for that vector; low impact. |
| `f05_no_tea_lrh_crosscheck` (`:11765`) | 0 / 654 | Single cross-check site, redundant with other sites; low impact. |
| `f12_no_cursor_last_block_hash` (`:14938-14941`) | 0 / 827 | Redundant with the per-update same-height `block_hash` check; low impact. |
| killed: `f04_no_log_id_recompute_pre_tea` | 1 (S2:1067 only) | Pinned, but only by a mutation-pack row (X1-04). |
| killed: `f04_pre_tea_local_root_height` | 1 (S2:1003) | Pinned. |
| killed: `f04_no_issuer_role_precheck` | 2 | Pinned. |
| killed: `f05_no_superfluous_proof_check` | 5 | Pinned (C-08 closed). |
| killed: `f05_fraud_no_same_seq_equivocation` | 1 (S2:1073) | Pinned. |
| killed: `f06_structured_no_handover_first`, `f06_structured_no_zombie_seq` | 1 each (S2:1075, S2:1074) | Pinned. |
| killed: `f11_count_all_updates` (H05) | 2 (S1:1117, S1:1142) | Pinned. |

`RESULT: CONFIRMED 8/16 …`. Also still unpinned (lead re-run, below): the three Mode-4 raw zombie bindings (`role` `:13359`, `prev_log_outpoint` `:13362`, `seq` `:13363`), each 0/654 rows. The CI-reported survivor lines (`work/lead/vo_survivors_vs_d25_diff.survivors_d24.json`) are consistent with this. For example, `_binding_history_over_cap` `:5952/:5957` and `_scan_confirmed_0x0b_breaks` `:4061/:4081/:4132/:4138/:4140` match the four security-relevant survivors above.

**Fix.** Add one isolating vector per survivor:
- the X1-01 cancel-then-spam rows;
- S1:1137 with a B_1 `0x10` inside the pending window;
- an over-cap `origin_status` REFUSE row;
- a historical `at_height < h_seg` lookup across a P2PKH theft followed by over-cap spam, in both `resolve_name` and a log `0x0b` scan.

### X1-04 (MEDIUM) — the FORK #3 vectors do not exercise the semantics they are named for; S2:1001 (FORK #1 shadow) is non-isolating

- **S1:1137** `d25-fix10-fork3-overcap-b1-forfeits-0x10-veto-0x0c-promotes-admit`.
  - B_1 carries no `0x10` at all: updates 749005, 749015, 749410–749413, all frame-less. There is no veto to forfeit.
  - With the cap set to 16,384 the row is still ADMIT `id/alice-rec-f3b` (`poc_fork3_vectors_nondiscriminating.py`).
  - The row only proves "no INCOMPLETE brick". It does not pin "forfeits the veto", and it cannot tell causal from non-causal forfeiture (X1-01).
- **S1:1136** `d25-fix10-fork3-overcap-b2-renders-0x13-inert-0x0c-promotes-admit`.
  - Asserts only `expect_active_name`.
  - At cap 16,384 the 0x13 outcome is `intercepted_by_0x0c`; at cap 4 it is `rejected` (inert). The active name is `id/alice-rec-f3a` in both cases.
  - "renders 0x13 inert" is therefore not asserted. Adding `expect_rebind_outcome: "rejected"` would pin it.
- **S2:1001** `d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse` (note: "MUST fail recomputed log_id").
  - With the recomputation removed (mutant `f04_no_log_id_recompute_pre_tea`) it still refuses CHAIN_FRAME_INVALID.
  - The reason: its shadow item checkpoint is at **`seq = 1`** (`poc_fork3_vectors_nondiscriminating.log`). `log_id` was already recomputable there in draft.24 (draft.24 C-01 control B), so the row never exercises the seq ≥ 2 path that FORK #1 fixed. The refusal site is `:11701` in both runs (`poc_fork1_shadow_vector_nonisolating.log`).
  - The only portable row that kills that mutant is the D25-FIX-16 mutation-pack row S2:1067 (`d25m-f-pretea-wrong-pred-dr-refuse`).
  - The isolating shape is in `poc_fork1_shadow_epoch_d25.py`: a fresh G' → S1 → S2 spine that the walk accepts, with the genuine `pred_dr` supplied. Its draft.25 outcome is REFUSE, and ADMIT under the mutant.
- **Fix.**
  - Add a B_1 `0x10` inside the pending window plus post-cancel spam (X1-01 shape) to S1:1137.
  - Add `expect_rebind_outcome` to S1:1136.
  - Replace S2:1001's fixture with the isolating shadow shape.

### X1-05 (LOW) — draft.23 M-14(d)/(e) residues still have no isolating vector (carry-over)

- **PoC:** `d24_rerun/C/check_prior_m14_residues.py` on draft.25.
- **(d) Fraud-path strict stop:** with the trailing-entry check deleted, `d24-fix04-fraud-path-tea-strict-stop-refuse` and `d23-fix05-fraud-on-tea-trailing-pred-chain-refuse` still refuse CHAIN_FRAME_INVALID for another reason.
- **(e) Deeper-ancestor freeze:** `d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse` freezes only the immediate predecessor (lineage index [1]), not a deeper ancestor.
- **Fix:** add one isolating vector for each.

## Notes (not findings)
- **N1:** The 0x10 veto itself remains a hot-key brick by design. A thief holding the B_1 key can `0x10`-cancel every `0x0c` (SPEC-04:217, "proves the old keys are alive"). SPEC-04:247's sentence "a compromised hot `B_1` key can NEVER ... brick `0x0c` emergency recovery" is true only of the 16-attempt `0x13` cap it annotates.
- **N2:** Several CI-surviving refusal returns are dead or redundant code paths, with no security effect on their own. Examples: `verify_log_checkpoint:11644/:11649`, `_verify_state_record_inclusion_height:11013`, `_verify_log_tracked_item:13583`. In each case the downstream `log_id` recomputation or HEX64 guard decides the outcome.
- **N3:** `log_root_height` cross-checks are stated in SPEC-05:156/:186/:189. Each single site is redundant with another (`f05_no_tea_lrh_crosscheck` survives), and all inputs (TEA policy, self-written journal) are trusted. No exploit was found.

## Verified clean (draft.25 reference; numbers from the scripts in this directory)

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | All 629 log/TEA/handover/fraud/credential/notary/release/ticket rows + 802 origin_status/name_resolve/tier2 rows + 25 trace rows reproduce | `x1mut.py child … baseline` (baseline log sha256 15c40e1e…, name c4d4d559…) | 654 + 827 rows, 0 not-ok |
| V2 | FORK #1 (D25-FIX-04): seq-2 shadow epoch claiming pre-TEA `L1` with a fresh genesis, role key only | `poc_fork1_shadow_epoch_d25.py` (notary + release) | REFUSE CFI with and without (genuine) `predecessor_terminal_denials_root`; genuine L1 seq-2 item via branch (ii) ADMITs; with the recompute neutralized the shadow ADMITs → the fix is what blocks it |
| V3 | Pre-TEA spine walk cannot be satisfied by an attacker chain: `_verify_0x14_utxo_chain` requires exactly `seq-1` 0x14 hops ending in a spend of `cp.genesis_seal_outpoint`, which log_id now pins; single-use seals make a second path impossible | code review `:11298-11512`, `:11636-11703` | holds |
| V4 | `predecessor_terminal_denials_root` is bound: wrong value → recompute mismatch (S2:1067); forbidden on head / non-pre-TEA (S2:1068, `:13583`) | vectors + code | holds |
| V5 | 16,384 cap no longer bricks 0x0c recovery (draft.24 F-03 / BLK-6): B_k padded one entry over cap before h_rec, inside [h_rec,h_rec+D), after maturity | `check_overcap_brick_sweep.py` | 87 variants over 39 promoting vectors: 0 bricks |
| V6 | Over-cap attacker-owned B_2 at h_13 → 0x13 inert, 0x0c intercept/recovery promotes | `d24_rerun/F/poc_history_cap_bricks_0x0c.py` (b) | cap 3 → `rejected`, `id/alice-rec` active |
| V7 | Tier-2 `at_height` without a carried snapshot below `expected_cursor.height` fails closed | code `:14944-14975`, `:15156` | NAME_HISTORY_UNAVAILABLE path; snapshot `at_height` mismatch → TICKET_PROOF_INVALID (S2:1039) |
| V8 | Mode 4 structured L1_zombie: all seven bindings implied (log_id recompute in `_auth_cp` binds network/genesis/role/genesis_seal_outpoint; seq and descent checked) | code `:12594-12640`, `:13440-13470` | holds; matches SPEC-05:221/:227 |
| V9 | Reorg path: presenting `reorg_prev_*` on a live head cannot skip consecutive invariants; orphaned head forces `reorg_prev` binding + same-sid check | code `:12010-12140` | holds |
| V10 | Superfluous `head_*` proofs validated on cold, warm and reorg paths (C-08) | `d24_rerun/C/poc_superfluous_proof_reorg_path.py` + mutant f05 killed by 5 rows | holds |

## draft.24 carry-over status (re-run on draft.25 with paths adapted to the 3 shards; copies + `.d25.log` outputs in `d24_rerun/`)

| draft.24 item | PoC (re-run) | draft.25 result | Status |
|---|---|---|---|
| C-01 BLOCKER pre-TEA shadow epoch | `d24_rerun/C/poc_pre_tea_shadow_epoch.py`; `poc_fork1_shadow_epoch_d25.py` (adds the new `predecessor_terminal_denials_root`) | shadow seq-2 → REFUSE CFI with or without pred_dr; genuine L1 seq-2 item with pred_dr → ADMIT; with D25-FIX-04 recompute neutralized the shadow ADMITs | **FIXED** (reference + text :155(ii)) |
| C-02 BLOCKER disputed rows 2524/2477/2516 | `poc_disputed_rows_d24.py` | fixtures corrected (L1 lrh=749200; 2516 seed = real seq 2); probes with conflicting lrh → REFUSE CFI; :186 now defines "mismatched" | **FIXED** |
| C-03 HIGH D24 log fixes unpinned | superseded by X1-03 mutant run on D25 fixes | — | see X1-03 |
| C-04 MEDIUM Mode-4 raw vs structured | `poc_mode4_bindings_unvectored.py`, `poc_mode4_structured_eol_precedence.py` | C2 structured seq==terminal now REFUSE; structured P2A EOL → CFI; text :221 unified | **FIXED** (raw-binding pinning: see lead re-run) |
| C-05 MEDIUM `ancestor_log_ids` in RUNNERS | `poc_runners_logheadseed_ancestor_ids.py` | RUNNERS.md:105/:180 no longer list it | **FIXED** |
| C-06 LOW pre-TEA AssertionError | `poc_pre_tea_assert_crash.py` | no crash (fail-closed CFI) | **FIXED** |
| C-07 LOW TEA+2 vector mislabeled | `poc_tea_plus2_vector_nonisolating.py` | still CONFIRMED mechanically, but S2:966 note re-worded to "omitting required head_inclusion_proof & head_consistency_proof" | **FIXED** (note) |
| C-08 LOW superfluous proof on reorg path | `poc_superfluous_proof_reorg_path.py` | corrupted head_* proofs on reorg path → CFI | **FIXED** |
| C-09 LOW "six" vs seven | (same PoC) | :221/:225 now say "seven" | **FIXED** |
| d23 M-14(d)/(e) residues | `check_prior_m14_residues.py` | strict-stop vector still refuses with trailing check deleted; deeper-ancestor freeze vector still freezes the immediate predecessor | **STILL OPEN** (LOW) |
| BLK-3 warm interior ancestor | `check_blk3_warm_regression.py` | CFI | still fixed |
| F-01 BLOCKER feh == cutoff | `poc_feh_cutoff_equality.py` | SPEC-04:265 restored to `>=`; S1:1134/1135 pin both sides | **FIXED** |
| F-02 BLOCKER row 2295 b2inv idx0 | `poc_b2inv_idx0_unresolved_prev.py` (errors: fixture rebuilt) | S1:876 now coherent (`unsupported_script` FU + prev_input) → ADMIT; prev_input precedence in SPEC-02 | **FIXED** |
| F-03 HIGH history cap bricks 0x0c | `poc_history_cap_bricks_0x0c.py`, new `check_overcap_brick_sweep.py` | (a) cap 2 → promotes; (b) over-cap B_2 → 0x13 inert, alice-rec promotes; sweep: 87 padded variants over 39 promoting vectors, 0 bricks | **FIXED** (brick); new non-causal hijack X1-01 |
| F-04 HIGH unknown pre-trigger SPK code-only | `poc_unknown_pretrigger_spk_textgap.py` | text now states it; S1:1138 pins | **FIXED** |
| F-05 MEDIUM guardian policy overlap code-only | `poc_guardian_policy_overlap_textgap.py` | text added; S2:1021 pins | **FIXED** |
| F-06 MEDIUM six D24 fixes unpinned | `d24_rerun/F/poc_d24_fixes_unpinned.py` (mutcheck re-anchored for draft.25; f03 anchor now has `check_cap=False`) | f02 1/469, f17 1/1198, f20_3 1/1446 now flip (new d25 rows); **f03 0/453, f15 0/453, f16 0/453 still flip nothing** (S1:1138 refuses via another path) | **PARTLY** (3 of 6 still unpinned) |
| F-07 MEDIUM Tier-2 at_height ABI | `poc_tier2_at_height_abi_gap.py` | 25 tier2 cases carry at_height; schema accepts | **FIXED** |
| F-08 MEDIUM "earliest h_seg" claim | `poc_hseg_earliest_claim.py` | CHANGELOG/notes now say per-segment latest | **FIXED** (claim) |
| F-09 LOW hygiene (4) | `poc_low_text_hygiene.py` | a,b,c,d all gone | **FIXED** |
| F-10 LOW cursor block hash | `poc_cursor_block_hash_gap.py` | `NameHistoryCursor.last_block_hash` added; S2:1026/1043 | **FIXED** |

### Lead draft.24 PoCs, re-run with targeted case execution

**Method.** `d24_rerun/lead/lead_rerun_targeted_d25.py` re-runs `poc_mode4_bindings_unpinned.py` and `poc_d24_hardening_unpinned_by_vectors.py`.
- Patches are the same as in draft.24; anchors are re-checked against draft.25 and each matched exactly once.
- Instead of a full speclint it recomputes vectors-only rows:
  - log mutants: 629 log cases + 4 traces (654 rows, sha256 `15c40e1e…`);
  - P2/P3: all 3,307 shard cases + traces (3,332 rows, sha256 `36343278…`).
- It also runs the reference `self_test()` for P1–P3.
- Log: `d24_rerun/lead/lead_rerun_targeted_d25.log`. Final line: `RESULT: CONFIRMED`.

| draft.24 lead mutant | Rows changed on draft.25 | self_test | Status |
|---|---|---|---|
| Mode-4 raw L1_zombie binding `np.role == cp_prev.role` deleted (`:13359`) | **0 / 654** | — | **STILL OPEN** |
| binding `np.prev_log_outpoint == (cp_prev_txid, handover vout)` deleted (`:13362`) | **0 / 654** | — | **STILL OPEN** |
| binding `np.seq > cp_prev.seq` deleted (`:13363`) | **0 / 654** | — | **STILL OPEN** |
| P1 `_cp_vout1_lawful` → True | 8 (e.g. `d22-fix02-mode4-eol-non-p2a-vout1-convicts-admit` ADMIT → REFUSE) | FAIL | **FIXED** (pinned) |
| P2 `_backing_grant_preauth_ok` → True (D24-FIX-12, outside this slice) | **0 / 3,332** | FAIL | **STILL OPEN** (only `self_test` notices) |
| P3 `_validate_transport_endpoint` → True | 37 (`d25m-a-tb-bad-*-refuse` REFUSE → ADMIT) | FAIL | **FIXED** (pinned by the D25-FIX-16 pack) |

- Each of the three Mode-4 bindings has a security effect on its own. From `d24_rerun/C/poc_mode4_bindings_unvectored.d25.log`:
  - deleting the prev-outpoint binding convicts B3;
  - deleting the seq binding convicts B2;
  - deleting the role binding convicts B4;
  - deleting both prev-outpoint and seq convicts B1, the replay of A's own terminal checkpoint.
- The draft.25 pack only adds wrong-network and wrong-genesis zombie rows (S2:1130/1131) and convicting non-terminal raw rows (S2:1109–1115).
- So the SPEC-05:221 bindings `role`, `prev_log_outpoint` and `seq` (all within the "ALL seven" list) are still unpinned. They belong in X1-03's class: HIGH, fix not pinned by portable vectors.


## Reproduction

All paths are under `/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/X1-logs-names-spv/`. The checkout is argv[1] and defaults to `/home/agent/seallink-spec-d25-cold-1fd89b-x1`. The interpreter is `PY=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python`.

```
bash run_all_X1.sh [checkout]          # all X1 PoCs/checks sequentially (~35 min; mutant run dominates)
$PY -P -s poc_overcap_veto_retroactive_0x13_hijack.py [checkout]     # X1-01  (~3 s)
$PY -P -s poc_log_seal_freeze_dropped_past_cap.py [checkout]         # X1-02  (~3 s, harness cap)
$PY -P -s poc_log_seal_freeze_dropped_real16k.py [checkout]          # X1-02  (~30 s, real 16,385-entry history, default cap)
$PY -P -s poc_d25_fixes_unpinned_by_vectors.py [checkout] [mutants]  # X1-03  (~15 min; x1mut.py holds the mutant table)
$PY -P -s poc_fork1_shadow_vector_nonisolating.py [checkout]         # X1-04
$PY -P -s poc_fork3_vectors_nondiscriminating.py [checkout]          # X1-04
$PY -P -s poc_fork1_shadow_epoch_d25.py [checkout]                   # C-01 re-test (verified clean)
$PY -P -s check_overcap_brick_sweep.py [checkout]                    # F-03 / BLK-6 closure (verified clean)
$PY -P -s d24_rerun/lead/lead_rerun_targeted_d25.py [checkout]       # lead d24 PoCs, targeted
cd d24_rerun/C && $PY -P -s <poc>.py     # draft.24 slice C PoCs (X1_REPO env selects checkout); outputs *.d25.log
cd d24_rerun/F && $PY -P -s <poc>.py     # draft.24 slice F PoCs; outputs *.d25.log
```

**Helpers:**
- `x1lib.py` caches the three shards as one JSON file in the scratch directory (`X1_SCRATCH`). It computes rows exactly as speclint does: `enabled_modules=["core"]` for core cases and `require_jsonschema=True`.
- `origin_probe()` strips `expect_*` and returns the raw automaton outcome.
