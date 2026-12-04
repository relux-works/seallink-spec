# logs slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (e28f381)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

**Answer:** rc1 should not be frozen as-is from this slice. There is 1 BLOCKER (LOGS-01). Draft.19's two log blockers, B-1 and B-2, are fixed.

All PoCs plus the helper `loglab.py` are in this directory. Every PoC was re-run on the tree and drives the real `Tier1Verifier` offline. No tracked file was modified and no bytecode was written. Scratch notes and the probe are in `/tmp/claude-1001/s/391411962084/scratchpad/d20/logs/w/`: `COLD-CANDIDATES.md` (with an addendum), `probe_conclusive_fix.py`, `final_poc_run.log`.

## 1. Verdict

**1 BLOCKER, 0 HIGH, 6 MEDIUM, 2 LOW.**
- **B-1 is FIXED.** 13 ways for a third party to close a log through Mode 4 were tried; all are refused with zero closures.
- **B-2 is FIXED.** The verifier no longer reads an anchor from the presenter's `log_ctx`.
- **New BLOCKER, LOGS-01.** The spec tells an owner to publish a backdated `0x0b(role)` break when a role key leaks. Once the owner does, any third party can permanently close the operator's honest log. The closure (`LOG_COMPROMISED`) blocks every item, including the pre-`h_c` items the spec promises survive. The proof is built from the operator's own honest revocations signed during the compromise window. The fix changes fraud-proof verdicts, which become durable closures, on confirmed-chain facts.
- **The MEDIUMs** are mostly prose and vector gaps; LOGS-02 is an owner-only rollback weakness in the design.

## 2. Findings

| ID | Sev | Title | Key citations | PoC |
|---|---|---|---|---|
| LOGS-01 | BLOCKER | Honest backdated `0x0b(role)` turns the operator's revocations in the compromise window into "conclusive" Mode-3 fraud; any third party closes the whole log | SPEC-05:104, :109, :210, :212(iii), :220; verifier.py:10482-10492, :10776-10806 | `poc_role_0x0b_backdate_third_party_log_kill.py` |
| LOGS-02 | MEDIUM | Owner-only backdated `0x0b(log_seal)` rolls back revocations and makes a real Mode-3 fraud unprovable; verifiers split by arrival order | SPEC-05:107, :110(a–c), :175, :102 | `poc_log_seal_backdate_unrevokes_and_escapes_fraud.py` |
| LOGS-03 | MEDIUM | Stateful catch-up proof is "MAY"/"optional" in prose but required by a vector; it is keyed to the verifier's private state and each site has one slot | SPEC-05:194-196; PROFILE-artifact:35, :38; vector `d19-dec1b-stateful-jump-missing-proof-refuse` | `poc_stateful_catchup_needs_verifier_private_state.py` |
| LOGS-04 | MEDIUM | Unstated limit on how long items stay verifiable without a journal (cold verification); ADR-035 prescribes the wrong remedy | SPEC-05:154, :155, :157, :159, :162, :176, :102; ADR-035:37 | `poc_cold_verifiability_horizon.py` |
| LOGS-05 | MEDIUM | The "conclusive" signature-failure set has 7 codes in prose, 9 in the reference; a closing ADMIT vector depends on one of the extra two | SPEC-05:212; verifier.py:10482-10492 | `poc_conclusive_sig_err_set_vector_only.py` |
| LOGS-06 | MEDIUM | Nothing says how a verifier obtains or rotates a `TrustedEpochAnchor`; an operator-published anchor launders a handover that drops inherited denials | SPEC-05:155, :159-160; PROFILE-artifact:27; ADR-035:37; verifier.py:9977-9978, :10041-10042 | `poc_regress_b2_tea_policy_only.py` (R1) |
| LOGS-07 | MEDIUM | MUST with no vector: Mode-4b closure for a non-terminal `seq == 4096` | SPEC-05:154, :219; verifier.py:11258 | `poc_low_log_text_drift.py` (d) |
| LOGS-08 | LOW | Issuer-name expiry is an unstated, unrecoverable deadline for a log | SPEC-05 §6 (silent), :175 | `poc_issuer_expiry_kills_log.py` |
| LOGS-09 | LOW | Editorial: "4-site" rule lists 5 sites; ADR-035 contradicts SPEC-05:155; reference-internal names used as normative terms | SPEC-05:155, :160, :176, :189, :194, :211, :214-218 | `poc_low_log_text_drift.py` |

## 3. Details

### LOGS-01 (BLOCKER) — a third party kills an honest log after the owner's correct compromise response

**What is wrong.**
- SPEC-05:104 lets the owner backdate `h_c` anywhere in `reg_h <= h_c <= inclusion_height`. Backdating to the leak is the intended use: it voids forgeries made with the leaked key.
- SPEC-05:109 promises that a role break affects only items and state records anchored at or after `h_c`, with items before `h_c` "surviving", and that the break "NEVER retroactively kills the `0x14` checkpoint spine". Vector `d19-dec1c-0x0b-notary-does-not-kill-0x14-spine-admit` pins that intent.
- Mode 3 undoes the promise. SPEC-05:210, (3d) and (2c), together with SPEC-05:212(iii), treat `CRED_ISSUER_CLOSED` as *conclusive* fraud. Any revocation signed by the leaked key (K1) and committed in a checkpoint pair at or after `h_c` therefore becomes "proven fraud".
- The reference evaluates this against today's name history (`_check_rec_sig_window`), which includes breaks confirmed *after* the checkpoint — breaks the operator could not have known about.
- SPEC-05:220 then blocks 100% of the log.

**Why it matters at the freeze.**
- An operator keeps revoking until it discovers the leak, so the compromise window usually contains such records.
- The owner is left with a dilemma: void the forgeries and lose the log, or keep the log and leave the forgeries valid.
- Closures are durable, so verifiers that processed such a proof disagree forever with patched verifiers.

**PoC output tail:**
```
[1] tip=749420 (no 0x0b yet) verify_log_fraud(Mode 3 absent-slot, honest rec) -> REFUSE CHAIN_FRAME_INVALID closures=0
[2] after 0x0b(notary,K1,h_c=749250)@749500: old act B (h_anchor 749200 < h_c) -> ADMIT
[3] same fraud proof after the break -> ADMIT closure_cause=LOG_COMPROMISED new closures=1
[4] old act B -> REFUSE LOG_COMPROMISED ; head cp4 signed by new key K2 -> REFUSE LOG_COMPROMISED
CONFIRMED
```
Removing `CRED_ISSUER_CLOSED` from the set changes 0 of the 108 `log_fraud` vectors (scratch `w/probe_conclusive_fix.py`); only the prose pins this behaviour.

**Fix.**
- In Mode 2c and 3, count `rec_b`'s `0x0b` cutoff only against breaks confirmed at or before `h_b` (or `h_intro`).
- Keep the non-closing `CRED_ISSUER_CLOSED` refusal when verifying the affected items.
- Add two vectors: the scenario above must REFUSE with 0 closures; the same scenario with the break confirmed before `cp_b` must ADMIT.

### LOGS-02 (MEDIUM) — backdated `0x0b(log_seal)` lets the owner roll back revocations and erase fraud

- SPEC-05:110(b)/(c) make the last checkpoint below `h_c` a frozen head and explicitly allow a stateful verifier to roll back to it.
- Revocations in later checkpoints vanish, even with `allow_reinstatement=false` and with heartbeat enforcement: `[A3]` cold → ADMIT; `[A4]` stateful verifier at `max_seq=4` → ADMIT.
- A genuine Mode-3 deletion fraud at or after `h_c` becomes unprovable: `[B3]` refuses `CRED_ISSUER_CLOSED` with 0 closures. `[B4]` shows two verifiers disagreeing permanently: V1 refuses `LOG_COMPROMISED`, V2 admits.
- Only the owner can publish this break, hence MEDIUM rather than BLOCKER. A thief holding only the cold owner key does gain a revocation bypass on pinned logs it cannot otherwise write to.
- **Fix:** keep deny-only information, i.e. revocations validly signed by `link.<role>` stay effective after a freeze. At minimum, state the rollback and the non-convergence of fraud proofs; consider bounding how far `log_seal` can be backdated.

### LOGS-03 (MEDIUM) — stateful catch-up is required in practice but optional on paper

- SPEC-05:195 (no reorg) says the presenter "MAY supply EITHER" a proof keyed to `ex_head.max_seq` or `reorg_prev_*`, with no outcome when neither is supplied; compare :196 ("MUST", "missing → `CHAIN_FRAME_INVALID`"). PROFILE-artifact:35/:38 call the proof "optional".
- Vector `d19-dec1b-stateful-jump-missing-proof-refuse` (ex_head block still on the active chain, no proof supplied) requires REFUSE.
- The presenter cannot know the verifier's private `ex_head.max_seq`, and each of the 4 schema sites holds a single proof.
- PoC: `[2]` cold → ADMIT; `[3]` stateful → REFUSE `CHAIN_FRAME_INVALID`; `[5]` proofs for seq 1/2/3 → ADMIT/REFUSE/REFUSE; `[9]` the vector reproduces.
- **Fix (prose only):** make it a MUST with an explicit missing outcome; say the *verifier* fetches the proof for its own `max_seq`; drop "optional" from the profile.

### LOGS-04 (MEDIUM) — log-tracked items have a hard limit on cold verifiability

- A cold walk must fit everything above its trust root into 16384 steps; each log epoch can hold 4096 checkpoints.
- An anchor only moves the trust root forward; items in epochs behind it are refused (SPEC-05:157, "MUST descend from anchor").
- So once more than 16384 steps lie above an item's epoch, no cold configuration can verify it — roughly 4 full epochs, or about 114 days at one checkpoint per block. Nothing states this, and SPEC-05:102 implies the opposite.
- ADR-035:37 says to "pin a recent epoch `expected_log_id`", which does not shorten the walk.
- PoC (scaled model, budget/epoch = 16/4, same ratio as 16384/4096):
  - `[a]` no anchor: both items refused;
  - `[b]` pinning `expected_log_id`: refused;
  - `[c]` anchor at L5: L6 item admitted, L0 item refused;
  - `[e]` L0 item under an anchor at every epoch: all refused;
  - `[f]` the same anchor at L0 with the real 16384 budget: admitted.
- **Fix:** state the limit and correct ADR-035. Before rc1, either accept it explicitly (steer long-lived credentials to `eternal`) or allow hash-linked verification of epochs behind a trusted anchor. The second option turns refusals into admits, so it is cheaper to decide now.

### LOGS-05 (MEDIUM) — conclusive-failure set differs between prose and reference

- SPEC-05:212 lists 7 conclusive codes and 3 transient ones; `CHAIN_SCRIPT_UNSUPPORTED` is in neither list.
- The reference set has 9 codes, adding `CHAIN_SCRIPT_UNSUPPORTED` and `WIRE_DUPLICATE`.
- Vector `d19-mc5-fraud-sigwin-unsupported-script-admit` (ADMIT, log closed) passes with the shipped reference but returns `('REFUSE','CHAIN_SCRIPT_UNSUPPORTED')` with the prose set.
- **Fix:** enumerate the full set in the prose and state that any unlisted code refuses the proof.

### LOGS-06 (MEDIUM) — anchor provenance and rotation unspecified

- No normative rule covers how an anchor is derived or rotated; the only hint is ADR-035:37 ("mirroring CT/SPV checkpoints").
- The anchor is trusted blindly: its `predecessor_terminal_denials_root` replaces authentication of the predecessor log (verifier.py:9977), and its `predecessor_log_id` satisfies `expected_log_id` (verifier.py:10041).
- R1: a dishonest L1→L2 handover declares an empty inherited denial root. If the verifier pins the anchor the operator publishes, the item ADMITs, even with `expected_log_id = L1`, and L2's seq-1 checkpoint ADMITs.
- **Fix:** an anchor MUST be derived from the verifier's own completed verification of the lineage, not taken from the operator unverified; define rotation.

### LOGS-07 (MEDIUM) — non-terminal #4096 closure has no vector

The reference implements the Mode-4b closure at verifier.py:11258, but no `log_fraud` vector has `cp_next` with seq 4096 and `terminal=false`. An implementation without the clause passes every vector, and verifiers would then disagree on whether the log is closed. **Fix:** add an ADMIT vector.

### LOGS-08 (LOW) — issuer expiry ends the log

After the issuer's name expires:
- No new checkpoint is admitted (`NAME_EXPIRED`), so verifiers that enforce a heartbeat refuse every item (`CRED_WINDOW_CLOSED`).
- An end-of-life checkpoint is refused `NAME_EXPIRED` but still spends output 1, superseding the last good head; from then on every item refuses `CHAIN_FRAME_INVALID` for every verifier.

§6 is silent on this, and no third party can cause the expiry. **Fix:** require operators to hand over or retire the log before issuer expiry, and state the consequence.

### LOGS-09 (LOW) — editorial

- The "4-site" rule (SPEC-05:194) lists 5 sites.
- ADR-035:37 contradicts SPEC-05:155.
- `_log_seal_freeze_for_issuer`, `_verified_nodes`, `cur_op`, `ex_head_orphaned` and `pred_term_dr` are reference-internal names used as normative terms without definition. `cp_a_tail_seq` (:211) is defined nowhere, not even in the reference.

## 4. Verified clean, and how

- **No third-party Mode-4 closure (D20-DEC-1):** `poc_regress_b1_mode4_third_party_closure.py`, 0/13 closures.
  - Refused: bare genesis raw hex naming the victim (`WIRE_MEMBER`, or `CHAIN_FRAME_INVALID` with schemas off).
  - Refused: an attacker's own prior checkpoint naming the victim log.
  - Refused: spending the P2A sibling at vout 2 (`CHAIN_TX_CONSTRUCTION`).
  - Refused: an unlinked transaction.
  - Refused: an honest handover replayed as 4a under L1 or L2.
  - Refused: spends of the end-of-life P2A output, structured or raw.
  - Refused: the attacker's own terminal plus garbage naming the victim's L1 or L2.
  - Controls behave as specified: the operator's own raw continuation closes that log; a raw spend of a handover output closes L2, never L1.
- **Anchor is policy-only (D20-DEC-2):**
  - The schema walk finds the anchor only in `GatekeeperPolicy` and top-level runner inputs.
  - No `trusted_epoch_anchor` read in the reference comes from `log_ctx`.
  - An anchor in `log_ctx` is refused `WIRE_MEMBER`, even with schemas off.
  - A presenter's predecessor chain is authenticated.
  - A closure behind the anchor still refuses `LOG_COMPROMISED`.
  - The moved vector carries the anchor at top level.
- **Seq cap (D20-DEC-3):**
  - Text is consistent across SPEC-05:154, `log.schema.json:191`, CHANGELOG:12 and ADR-026:35.
  - Vectors cover #4096 terminal admit, #4096 non-terminal refuse, 4097 refuse, the 4096→4097 Mode-4b closure, and refusal of an honest 4095→4096 proof.
  - No third party can burn `seq` budget, because appending requires the seal key.
- **D20-DEC-7:** `0x0b(log_seal)` is an owner-authored self-update keyed to (name, registration), so a third party or later re-registrant cannot produce one. Vectors `d20-fix11-*` cover propagation across handover and survival of name expiry.
- **Reference vs vectors:** all 108 `log_fraud` vectors reproduce.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| B-1 | **FIXED** | Schema `dependentRequired`, SPEC-05:214/217/218, reference change, vectors `d20-dec1-*`. `poc_regress_b1…` → NOT REPRODUCED (0/13); the draft.19 PoC now gets `REFUSE WIRE_MEMBER` with no closure |
| B-2 | **FIXED** (new residual: LOGS-06) | `poc_regress_b2_tea_policy_only.py`, checks P1–P4 and C1 |
| `poc_tea_presenter_supplied.py` still prints CONFIRMED | False positive | Its only test is "the refusal code changed". The code moved from `CHAIN_FRAME_INVALID` to `WIRE_MEMBER` because the closed `LogCtx` rejects the member; the anchor is never honoured |
| `poc_tea_presenter_wipes_inherited_denials.py` (crashed) | Ported; FIXED | P1–P3 of the ported B-2 PoC |
| M-4 (`poc_seq_cap_not_in_schema.py` still CONFIRMED) | FIXED (documented design) | Its predicate is stale; the text is consistent everywhere |
| M-5 #4096 dead end | FIXED | SPEC-05:154/:167; vector `d20-dec9-…`; remaining gap: LOGS-07 |
| M-29 Gatekeeper pins | FIXED (design change) | Pins are now `ActorRegistrationPin`; a pinned `log_id` refuses eternal/revocable items `ARTIFACT_POLICY_DENIED` (PROFILE:31) |
| M-18 ticket risk class | PARTIALLY FIXED | PROFILE:27 now states 5400 s / 3600 s; still no vector in the 3600–5400 s band |
| M-12 artifact-ticket check order | **STILL OPEN** | `poc_gk_order_and_mapping_drift` part (a): 6/6 two-fault inputs differ from RUNNERS.md:127. Parts (b)/(c) are fixed; the PoC's last line says NOT REPRODUCED only because its test also requires (c) |
| Gatekeeper offline grace / `trusted_checkpoint` | FIXED / documented | The field is removed (`WIRE_MEMBER`); grace is "OS-configured" (PROFILE:25/27) |
| M-32 head freshness / `block_hash` code | FIXED | SPEC-05:175 now says MUST; SPEC-05:188 says `CRED_ANCHOR_MISSING` |

## 6. Dropped hypotheses

- **Any third-party Mode-4 closure:** 0/13, see §4.
- **Third-party P2A spend after end-of-life:** needs an issuer signature and fails Profile W.
- **LOGS-02 as a third-party attack:** only the owner can publish it, so MEDIUM.
- **A stale anchor silently drops revocations:** the anchor's own log is bound by `log_id` recomputation, and items behind the anchor are refused rather than admitted.
- **A third party forces a missed heartbeat or expiry:** expiry needs a missed owner renewal; delays from pinning a P2A output would be temporary (not tested).
- **Third-party `seq` burning:** needs the seal key.

## 7. Not covered

- Reorg and RBF variants of third-party fraud: read only, not exercised.
- Mode 2c and the routine-rotation variant (`NAME_ROLE_CHANGED`) of LOGS-01, i.e. records signed with K1 committed two or more checkpoints after a rotation; same code path, not separately PoC'd.
- Multi-fault refusal precedence inside `verify_log_checkpoint` / `verify_log_fraud`.
- An anchor transaction orphaned and re-broadcast.
- An independent re-implementation of the `compute_log_id` / RFC 9162 / SMT256 / `log_entry_digest` vectors.
