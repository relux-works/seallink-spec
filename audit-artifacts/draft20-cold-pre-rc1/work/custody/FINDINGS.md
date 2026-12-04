# custody slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (tag e28f381)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)* All 8 PoCs were re-run by the reviewer after their final edits and each ends `CONFIRMED`, exit 0. The private nc28.0 regtest node was stopped.

## 1. Verdict for the slice

**2 BLOCKER, 2 HIGH, 2 MEDIUM, 1 LOW. Do not freeze `rc1` until the two BLOCKERs are fixed.**

Most of the draft.20 redesign holds:
- the 78-byte `0x0c` frame;
- `aborted_rec_invalid` keeping `B_k` alive;
- verification from a minimal `{origin/1, active B_k}` backup;
- the `B_2`-poison fixes;
- the handover-block ordering rule.

Draft.19 B-7, B-8(b), B-9, H-10 and M-33 are fixed. The draft.19 B-8 property ("the party recovery is meant to defeat can block it forever") still fails in two places:
- **CUSTODY-01:** one standard Namecoin update of `B_1` carrying a consensus-valid but non-canonical DROP/NOP run is classified as *history truncation*. Under "zero truncation waivers" that is permanent `ORIGIN_STATUS_INCOMPLETE`. A locked-out State-3 guardian can send it, even before recovery starts.
- **CUSTODY-02:** an `0x13` with no consent input that names a truncated registration fails closed *before* the consent check. The key holder of an autonomous origin can kill it permanently with one transaction, the kill-switch ADR-021 says was removed.

Both fixes change normative rules (the SPEC-02 §3.2 grammar, the SPEC-04 §6.1 check order) and verdicts on confirmed chains.

## 2. Findings

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| CUSTODY-01 | BLOCKER | Non-canonical but consensus-valid name prefix on `B_1` is treated as truncation; one tx blocks `0x0c` recovery forever | SPEC-02:123, :131-133, :69; SPEC-04:213-214, :192, :37; nc_rpc_adapter.py:1500-1522 | `poc_regress_b8a_state3_guardian_one_update.py`, `poc_noncanonical_drop_blocks_recovery.py` (+ `evidence/`, live nc28.0) |
| CUSTODY-02 | BLOCKER | `0x13` without consent, naming a truncated lineage, fails closed before the consent check: permanent origin kill-switch | SPEC-04:241, :245; ADR-021:23, :42 | `poc_regress_b8bc_0x13_b2_poison_and_unconsented.py` |
| CUSTODY-03 | HIGH | `aborted_rec_invalid` and the initial-binding verdict depend on *later* updates; an abort can flip to "promoted" afterwards | SPEC-04:208, :210, :252; SPEC-03:44; seallink_verifier.py:5662-5665, :6349-6352 | `poc_aborted_rec_retroactive_promotion.py` |
| CUSTODY-04 | HIGH | Cold observer: 64 ignored `0x13` self-updates on any tracked lineage make every cold verification `CHAIN_UNHEALTHY` | nc_rpc_adapter.py:1776, :2102-2218, :2340-2344 | `poc_cold_observer_0x13_budget_brick.py` (+ `evidence/`) |
| CUSTODY-05 | MEDIUM | The 16384 history bound is not applied inside the automaton; an unstated 66,560-iteration ceiling is, and ignored frames consume it | SPEC-04:241, :257; ADR-035; seallink_verifier.py:6081-6088, :6715, :6773-6779, :7093-7094 | `poc_inert_0x13_hidden_loop_ceiling.py` |
| CUSTODY-06 | MEDIUM | `recovery_seal` spent before `h_bind` kills the origin for good; no prose says so, and §7 says the opposite | SPEC-04:215, :220-230, :274; seallink_verifier.py:6721-6722 | `poc_recovery_seal_spent_before_bind_kills_origin.py` |
| CUSTODY-07 | LOW | ADR-021 disagrees with the spec on two points | ADR-021:36, :42 vs SPEC-04:211, :253, :259 | `poc_regress_b9_h13_recovery_dead_ends.py` |

## 3. Finding details

**CUSTODY-01 (BLOCKER)**
- **What is wrong.**
  - Namecoin Core nc28.0 (`CNameScript`) accepts any run of `OP_DROP`/`OP_2DROP`/`OP_NOP` after the name pushes.
  - On the private regtest node (`-acceptnonstdtxn=0`), the recorded runs show four such variants (`756d`, `616d75`, `757575`, `6d7561`) accepted as standard, mined, and decoded as `name_update`. The `756d` case was re-checked on the running node (height 135, `nameOp` decoded).
  - SPEC-02:123 allows only "three exact prefix forms", and :132 requires that exact grammar to match "before treating an output as a name output". The unsupported-script list (:131, :69) does not cover this case.
  - The reference follows :132: the parser returns `None`, and the adapter drops the entry and sets `history_truncated` (nc_rpc_adapter.py:1500-1522). That contradicts SPEC-02:133 ("MUST remain present … `history_truncated = false`").
  - SPEC-04:214 ("Zero truncation waivers") then makes the refusal permanent.
- **Why it matters at the freeze.** Two readings of the text give ADMIT vs permanent REFUSE on the same chain. One standard tx is enough, and it can be sent before the recovery starts.
- **Evidence** (published vector `d10-h6-…-still-locked-out-0x10`, real adapter plus real verifier):
  - draft.19 variants (a)/(b)/(c) → `ADMIT_AUTONOMOUS`.
  - (d) `756d`, (e) `616d75`, (f) `757575` → `REFUSE ORIGIN_STATUS_INCOMPLETE` at 749620, 749744 and 750100.
  - The same update as a complete `unsupported_script` entry → `ADMIT_AUTONOMOUS`.
  - The replayed live transcript gives `history_truncated=True`, `first_error_height=135`, with the entry dropped. A poison 50 blocks *before* `T_rec` also blocks forever.
- **Fix.** Anything nc28.0 recognises as a name operation is a name output. Non-canonical prefixes become a complete, non-owner-authored `unsupported_script` entry; "truncated" is reserved for missing data. Fix the adapter and parser, and add vectors.

**CUSTODY-02 (BLOCKER)**
- **What is wrong.** SPEC-04:241 fixes the order: `B_1`-only checks, then the truncation check on `b2_reg` ("MUST fail closed"), then the filter that includes the consent check (:245). The holder of the active `B_1` key of an autonomous origin can send one `0x13` with no consent input that names any registration seen as truncated. With the reference adapter, one CUSTODY-01 update makes any registration "truncated", including one the attacker owns.
- **Evidence** (vector `d11-0x13-0x0c-intercept-phase3-wins-no-burn`, consent input removed):

  | Evaluated at | Result |
  |---|---|
  | 749599 | ADMIT |
  | 749600 (the frame) | `ORIGIN_STATUS_INCOMPLETE` |
  | 749764 (rescue maturity) | `ORIGIN_STATUS_INCOMPLETE` |
  | tip 749900 | `ORIGIN_STATUS_INCOMPLETE` |
  | Control: same frame, target lineage complete | ADMIT `id/alice-rec`, rescue promoted |

  Ward origins are unaffected: the State-4 check runs first.
- **Why it matters.** ADR-021:23 rejected the earlier design because it "turned theft of hot `P_1` into a permanent origin kill-switch", and ADR-021:42 claims "zero stolen-`P_1` recovery deadlock". This is exactly that kill-switch. The precondition is holding the active key of an autonomous origin, which already gives a `0x10` veto; unlike the veto, this needs one transaction and no further action.
- **Fix.** Check consent and the delay range before any `b2_reg` lineage-health test. Add a vector.

**CUSTODY-03 (HIGH)**
- **What is wrong.**
  - At maturity, the reference validates the target's first-update value strictly (schema plus SL-IDEN-003) only if the target has exactly one update *in the snapshot*, and leniently otherwise. Same pattern for `B_1` at :5662-5665.
  - The prose does not say which rule applies; SPEC-03:44 defines strict vs lenient only for `resolve_name`, role walks and Tier-2.
- **Effect.**
  - A later ordinary update of the target flips an abort into "promoted" at past heights.
  - Acts admitted under `B_k` become `ORIGIN_BINDING_INVALID`, after the owner's veto window has closed.
  - A follow-up honest recovery's JSON (`seq`, `supersedes`) stops matching.
  - This contradicts SPEC-04:208, :210 and :252.
- **Evidence.**
  - At_height 749700 goes from `id/child-leo` (aborted) to `id/child-leo-ok2` (promoted) after one target update at 750200.
  - `assert_binding_id=B_1` at 750100 → `ORIGIN_BINDING_INVALID`.
  - The 386 `origin_status` vectors were run against three patched rules (always strict, always lenient, as of `h_promo`): none changed, so no vector pins the rule.
- **Fix.** Make the value rule depend only on the transition height (JCS plus `link.origin` is enough). Add two vectors.

**CUSTODY-04 (HIGH)**
- **What is wrong.** Step 4b of the cold observer follows every well-formed `0x13` on any *tracked* lineage. At 64 names it sets `node_reachable=False`, so every check refuses `CHAIN_UNHEALTHY`.
- **Who can trigger it.** After a recovery, the hostile ex-holder still owns `B_1`, which every cold verifier must track; 64 standard self-updates (live transcript) are enough. The verifier needs none of those lineages: it admits without them.
- **Evidence.** Default budget → `CHAIN_UNHEALTHY`; a budget of 128 → healthy; unrelated names are unaffected, so the draft.20 mempool fix (D20-FIX-09) holds.
- **Fix (reference only).** Follow only frames the automaton could actually act on.

**CUSTODY-05 (MEDIUM)**
- **What is wrong.**
  - SPEC-04:257 says the 16384 history bound applies "across every lineage walk", but the automaton applies none.
  - It does apply `max_loop_iters = 66,560` (:6715), and every `0x13` on the active lineage is scheduled, including ignored ones.
  - SPEC-04:241 says ignored frames cost "zero … no DoS", and ADR-035 does not list this ceiling.
- **Evidence** (scaled settings giving a ceiling of 1088):

  | Ignored `0x13` frames on `B_1` | Result |
  |---|---|
  | 1000 | ADMIT; a 1003-entry lineage is walked despite a history bound of 2 |
  | 1100 | `ORIGIN_STATUS_INCOMPLETE`; the valid recovery never takes effect |

  With defaults this needs about 66,560 one-per-block updates (~15 months); the outcome is permanent.
- **Fix.** State one bound and its outcome; never schedule ignored frames.

**CUSTODY-06 (MEDIUM)**
- **What is wrong.** A recovery-seal spend below `h_bind` returns `ORIGIN_STATUS_INCOMPLETE` (:6721-6722).
  - The recovery table has no row for it, and SPEC-04:215 only says "inspect".
  - §7 (:274) promises such a spend "burns only future recovery".
  - Only vector `d17-mut-0x10-cancel-rebind-rec-spent-before-b1` pins the outcome. It still refuses with the tip 50,000 blocks later; the at-exact-`h_bind` vector admits.
- **Fix.** Specify the outcome, preferably `recovery_burned` with `B_1` still admitting.

**CUSTODY-07 (LOW)**
- ADR-021:36 says a `0x0c` promotion sets `awaiting_activation = True`; the spec (:211, :259) and the reference say `false`.
- ADR-021:42 claims "zero stolen-`P_1` recovery deadlock", which CUSTODY-02 and the remaining H-13 gap disprove; SPEC-04:253 documents the boundary, ADR-021 does not.

## 4. Verified clean

- **78-byte `0x0c` and 82-byte `0x13`.** Registry rows, SPEC-02/04 text and the reference encode/decode round trip agree; both are ≤ 83 bytes.
- **Baseline.** All 386 `origin_status` vectors pass on the tag.
- **Minimal backup.** `{origin/1, active B_k}` works: vector `d20-dec8-minimal-backup-…` passes, and the B-9(A) port needed only the final JSON.
- **Aborts are retryable.** `aborted_rec_invalid` keeps `B_k` admitting and the continuation seal is reusable (vector `d20-dec8-…-allows-later-0x0c-admit`).
- **D20-FIX-05.** Holds while `awaiting_activation` is set.
- **Ordering and caps.**
  - Same-block `0x0c` before `0x13`, and the Phase 4b cancels: their vectors pass in the baseline run.
  - A 257-hop recovery seal ends in `recovery_burned` with `B_k` still admitting (vector `d19-mc3-rec-seal-257-hops-burns-admit`).
- **D20-FIX-09.** Stranger and mempool frames are no longer followed.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| B-7 | FIXED | draft.19 PoC on draft.20: guardian `0x13` inside the handover block is rejected; the subject keeps the origin |
| B-8(a) | PARTIALLY FIXED: the three draft.19 encodings now admit; non-canonical DROP runs still brick (CUSTODY-01) | `poc_regress_b8a_…` |
| B-8(b) | FIXED | `poc_regress_b8bc_…`: 5 post-cancel / post-intercept variants admit |
| B-8(c) | STILL OPEN (CUSTODY-02) | `poc_regress_b8bc_…` |
| B-9 (A/B/C) | FIXED; the fix introduced CUSTODY-03 | `poc_regress_b9_h13_…` |
| H-10 | FIXED: a withheld majority opening now gives `INCOMPLETE` | draft.19 PoC re-run |
| H-12(a) | PARTIALLY FIXED: ceiling raised from 8,190 to 66,560, still unstated (CUSTODY-05) | `poc_inert_0x13_hidden_loop_ceiling.py` |
| H-12(b) | FIXED | vector `d19-mc3-rec-seal-257-hops-burns-admit` |
| H-12(c) | FIXED | draft.19 PoC re-run: 120 renewals admit; ×4 renewals cost ×2.4 time |
| H-13 | PARTIALLY FIXED: the thief's `b2` veto is denied only until activation, which the thief can do in the maturity block (→ `cancelled_restored`); documented in SPEC-04:253, contradicted by ADR-021:42 | `poc_regress_b9_h13_…` |
| H-14 | FIXED for strangers and the mempool; residual CUSTODY-04 | draft.19 PoC + CUSTODY-04 PoC |
| M-33 | FIXED: both binding modes now refuse alike | draft.19 PoC re-run |

## 6. Dropped hypotheses

- **Owner key burns the 1024-step budget** with `0x13` + same-block `0x10` cycles. Plausible, but only the active key holder can do it, and that holder already has the designed `0x10` veto. Not built.
- **Recovery target's ownership between first update and promotion is unchecked.** The recovering side chooses and holds the target; no attack found.
- **Ex-guardian captures the origin around handover.** The B-7 port is rejected; no new path found.
- **Cold vs warm discovery of the recovery target.** Only fail-closed `INCOMPLETE` results; no admit divergence.
- **257 hops by disposer + arbiter.** Bounded, ends in `recovery_burned`; by design.

## 7. Not covered

- Step-3 activation and `0x10` in the same transaction.
- `origin_bundle.pending_recovery_binding`.
- A field-by-field comparison of `origin.schema.json` with the prose.
- `trace-02` and GUIDE-01 consistency.
- An end-to-end test of the `6d7561` prefix: the reference parser accepts it with a 23-byte trailing script, not followed further.
- Draft.19 M-31 (the 255-block spend scan).
- A live, non-replayed re-run of CUSTODY-04.
- Whether a legacy-P2PKH first update alone yields a "truncated" lineage usable for CUSTODY-02.
