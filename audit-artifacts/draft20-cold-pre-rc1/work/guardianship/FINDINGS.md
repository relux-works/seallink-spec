# guardianship slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (`e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

All PoCs, the size-check script and two evidence logs are in this directory; they run offline, write nothing to the repo, and each was run on the tag by the reviewer. The predecessor's candidate list K1–K12 was re-run first.

## 1. Verdict for the slice

**1 BLOCKER (GUARD-01).** For one confirmed chain and one bundle, the active autonomous binding still depends on whether the optional majority opening is shown:
- **Opening shown:** the verifier admits the adult's binding B_2.
- **Opening withheld:** it admits B_3, a hostile recovery by `disposer + arbiter` that the adult had already cancelled with an owner `0x10`.

The draft.20 fix for draft.19 H-10 (`D20-FIX-04`) requires the opening only when the `0x10` is "not already locked out by `capacity/1`". That lock-out is itself lifted by an earlier adult emancipation, which on the calendar-majority path can only be seen with T. Fixing this changes verdicts on confirmed history.

Everything else is fixable after the freeze:
- The `8 × 32 / 128 KB` ward envelope fits, with 55.6 KiB left for the payload.
- Draft.19 B-6, H-4 and H-11 are fixed in prose and in the reference.
- Four MEDIUM findings remain, most importantly GUARD-02: 10 of 10 single-rule mutants of the draft.20 guardianship fixes pass the full vector run, while all 3 control mutants are killed.

## 2. Findings

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| GUARD-01 | BLOCKER | Withholding the majority opening flips the autonomous binding (adult B_2 ↔ rogue-recovery B_3) | SPEC-04:177, :217, :208; seallink_verifier.py:6253-6254, :6276 | `poc_majority_opening_binding_split.py` |
| GUARD-02 | MEDIUM | The draft.20 guardianship fixes (D20-DEC-7, D20-FIX-06, D20-DEC-9) are not pinned by any vector; `retain_active` of a `zero_authority` slot is ambiguous in prose | SPEC-04:128-130, :146-148, :157, :161, :35; verifier :7665, :7859-7863, :7452/:7544 | `poc_d20_guardian_rules_unpinned_by_vectors.py` + 2 logs |
| GUARD-03 | MEDIUM | Missing off-chain items burn a slot, even one a lawful successor now holds; prose says `ORIGIN_UNVERIFIED` and "strictly on-chain defects" | SPEC-04:41, :130, :138; verifier :7417/:7509, :7477 | `poc_presentation_gap_burns_successor_slot.py` |
| GUARD-04 | MEDIUM | The nesting limit for origin-certified actors exists only as the reference name `_visited_oids`; 2 vectors pin a counting rule the prose never states | SPEC-04:130; verifier :5528 | `poc_origin_depth8_guard_reference_only.py` |
| GUARD-05 | MEDIUM | Challenger/disposer key overlap: prose says `CHAIN_SCRIPT_UNSUPPORTED`, reference says `ORIGIN_UNVERIFIED`; no vector (draft.19 L-9, still open) | SPEC-04:71, :94; seallink_ref.py:3512-3514 | `poc_challenger_overlap_code_drift.py` |
| GUARD-06 | LOW | Slot state when an active seal is `absent_from_utxo` or spent badly in the mempool depends on the verifier's history; prose table says `halted` | SPEC-04:146, :130; verifier :7718-7755 | `poc_absent_from_utxo_state_drift.py` |
| GUARD-07 | LOW | Editorial drift | RUNNERS.md:152; invocation.schema.json:498; SPEC-04:43; PROFILE-agent-v1.md:95 | grep |

## 3. Finding details

**GUARD-01 (BLOCKER).**

*What is wrong.*
- SPEC-04:177 and :217 make the opening mandatory only "when … the origin was neither already locked out by `capacity/1` nor already State-4 autonomous before `h_cancel`".
- The same sentence at :217 then lifts the `capacity/1` lock-out ("UNLESS the origin had already completed authenticated State-4 emancipation strictly prior to `h_cancel`") and promises that "an already-emancipated State-4 adult MAY cancel a subsequent rogue `0x0c`".
- On the calendar path, State 4 means `block_times[h_promo] >= T` (:177), which only a verifier holding T can check.
- The reference follows this exactly: at :6253-6254 it skips the `ORIGIN_STATUS_INCOMPLETE` fail-closed path when `locked_by_cap` is true, and at :6276 it cannot establish the earlier emancipation without T, so it drops the adult's veto.

*Scenario.* All events are confirmed; the two bundles differ only in `opened_majority_unix` and `majority_salt_hex`:
1. The adult's own post-T recovery B_1→B_2 (fresh key K2) matures at a block whose median time is ≥ T.
2. A `capacity/1` is anchored later.
3. `disposer + arbiter` start a recovery B_2→B_3 to a thief's key K3.
4. The adult cancels it with an owner-authored `0x10` inside the delay window.

```
A (opening presented): ADMIT capacity=autonomous active_binding=id/leo-adult seq=2 ... emancipated_by_majority=True recovery_events=['promoted', 'cancelled_restored']
B (opening withheld) : ADMIT capacity=autonomous active_binding=id/leo-thief seq=3 ... emancipated_by_majority=False recovery_events=['promoted', 'promoted']
CONFIRMED: one confirmed chain admits two different autonomous bindings - B_2 (adult K2) ... B_3 (... thief K3) when it is withheld ...
```

*Why it blocks the freeze.*
- It is a split between conformant verifiers, and it forges authority: every verifier without T certifies K3 as the adult.
- The `0x10` veto that SPEC-04:217 promises against colluding `disposer + arbiter` stops working for those verifiers.
- The `capacity/1` only needs to be late, not malicious.
- SPEC-04:208 calls the automaton a "100% pure function of blockchain data", but that guarantee only covers withheld binding JSON.

Draft.19 rated this class HIGH; the reviewer rates it BLOCKER under the brief's definition (split between conformant verifiers, and a fix that flips verdicts on confirmed history).

*Fix.* In SPEC-04 :177/:217 and `_check_0x10_at_h`: if a majority commitment is present, the opening is withheld, and State 4 before `h_cancel` cannot be established without T, return `ORIGIN_STATUS_INCOMPLETE`. This covers a recovery or rebind that matured before `h_cancel` while the `capacity/1` handover was not complete by then. Drop the unconditional `capacity/1` exception, and add the scenario as a vector.

**GUARD-02 (MEDIUM).** Each mutant flips one rule in a private clone; the full `tools/speclint.py --vectors-only --require-jsonschema` run (9 suites plus schemas) still passes for every one:

| Mutant | Rule removed |
|---|---|
| m2 | D20-DEC-7: keep walking the slot after a `zero_authority` tenure (the core of the B-6 fix) |
| m3 | carry a `zero_authority` slot forward with `retain_active` |
| m1 | isolate a spent slot's issuer from a later `0x0b(cred)` |
| m5 | D20-FIX-06: persist the closure before advancing past a confirmed halt |
| m6 | D20-FIX-06: persist the closure when the seal is `absent_from_utxo` |
| m9 | D20-DEC-9: require `registration` and reject a bare valid `NameStr` |
| m12 | a slot spend at exactly `eff_h(R+1)` belongs to revision R |
| m8, m15 | withheld guardian record / wrong disclosure (see GUARD-03) |
| m14 | mempool burn of an active seal (see GUARD-06) |

The three controls are killed: m11 (roster boundary), m13 (`min_appoint_height`), and m7 (a failed `0x12` assent gives `zero_authority`).

m3 is not only untested, the prose is ambiguous:
- SPEC-04:157 allows `retain_active` only for a slot "that existed as an **active** slot".
- The state table treats `active` and `zero_authority` as distinct states.
- The reference accepts both (:7859-7863). A literal implementer would burn the retained slot, making every later lawful successor on that slot unreachable — the draft.19 B-6 harm coming back through `0x0f`.

*Why it matters.* Go and Rust implementations can pass every vector without the B-6, H-4 or D20-FIX-06 fixes, and adding vectors after rc1 changes the frozen NDJSON contract (2857 rows, `82ca338…`).

*Fix, before the freeze.*
- Add vectors for:
  - the successor after a `zero_authority` tenure (live and anchored assent);
  - `retain_active` of a `zero_authority` slot;
  - a later issuer `0x0b(cred)` on a slot record;
  - closure persistence (a deep halt followed by a 1-block reorg; `absent_from_utxo`);
  - `init_verifier` with the pins `"id/ok"` and `{"name":"id/ok"}`, both expected to REFUSE;
  - the `eff_h` boundary.
- Change SPEC-04:157 to "active or `zero_authority`".

```
CONFIRMED: 10/10 single-rule mutants of the draft.20 guardianship rules survive the full --vectors-only conformance run (...) while the boundary controls are killed.
```

**GUARD-03 (MEDIUM).**
- SPEC-04:41 says the `0x12` check "verifies exact commitment equality (`ORIGIN_UNVERIFIED` on mismatch)".
- SPEC-04:130 reserves `contested_burned` "strictly for confirmed on-chain UTXO/script structural defects".
- The reference behaves differently: a withheld or wrong initial-guardian disclosure (:7477), or a withheld committed record (:7417/:7509), sets the slot to terminal `contested_burned`, while the origin still returns `ADMIT_WARD`.
- Because the burn is terminal, a successor appointed later through halt → `0x0d` → `0x0e` is never reached.

Base case is the vector `d20-dec4-cast-to-bool-00-80-guardian-0x0e-csv-admit`:

```
baseline (full bundle)                                       -> ADMIT_WARD (slot1=active)
withhold initial_guardian_disclosures['1'] (private opening) -> ADMIT_WARD (slot1=contested_burned)
present a wrong salt for slot 1 disclosure                   -> ADMIT_WARD (slot1=contested_burned)
withhold the (superseded) 0x12 initial guardian record       -> ADMIT_WARD (slot1=contested_burned)
CONFIRMED: ...
```

On a wrong salt, a prose-following implementer refuses with `ORIGIN_UNVERIFIED` where the reference admits; no vector pins this (m8 and m15 survive).

*Fix.* Pick one rule and state it: either an off-chain gap gives `ORIGIN_STATUS_INCOMPLETE` / `ORIGIN_UNVERIFIED`, or prose says a gap burns the slot. Add a vector. Also state that the successor's bundle must carry the initial guardian's private disclosure for life.

**GUARD-04 (MEDIUM).**
- The only normative statement is SPEC-04:130: "cycle/depth guard `<= 8` via `_visited_oids`".
- It does not say which links count (issuer, authority, guardian), whether the root origin counts, or which refusal code applies.
- The vectors `d20-a-fix07-depth8-*` (admit) and `-depth9-*` (refuse) pin the reference's count, `len(visited) >= 8` (verifier :5528).

```
d20-a-fix07-depth9-origin-refuse expected=(REFUSE, ORIGIN_UNVERIFIED) reference=(REFUSE, ORIGIN_UNVERIFIED) 'hops<=8' reading=('ADMIT_AUTONOMOUS', None)
CONFIRMED: ...
```

*Fix.* Define the limit in the `resolve_actor` gate in SPEC-04 §2.1: which links count, "at most 8 distinct origin_ids including the root", and `ORIGIN_UNVERIFIED`.

**GUARD-05 (MEDIUM, still open from draft.19).**
- SPEC-04:94 requires zero shared x-coordinates between `challenger_pk` and `disposer_pk`, with `CHAIN_SCRIPT_UNSUPPORTED` "on overlap in `guardian_slot_pending`".
- The reference refuses `origin/1` and `guardian-roster/1` at wire time with `ORIGIN_UNVERIFIED` instead.
- SPEC-01 Step 10 never mentions the challenger, and 0 of 772 published policies or rosters overlap.
- A prose implementer would therefore admit such an origin, or refuse it with a different code.

The draft.19 PoC re-runs unchanged on the tag and prints CONFIRMED. *Fix:* add the check to SPEC-01 Step 10 with one code, plus a vector.

**GUARD-06 (LOW).** The SPEC-04:146 table says an active seal that is `absent_from_utxo` becomes `halted`. The reference returns:

```
(a) absent_from_utxo cold x2   -> ['contested_burned','contested_burned']
(a) absent_from_utxo journal x3 -> ['contested_burned','halted','halted']
(b) mempool non-clean spend, cold -> contested_burned
```

The verdict is `GUARDIAN_INACTIVE` either way; only the reported state differs. *Fix:* return `halted` at :7755 and for unconfirmed spends to a non-template script.

**GUARD-07 (LOW).**
- RUNNERS.md:152 calls the issuer pins a "closed `ActorRegistrationPin {name, registration, valid_from_height?}`". The shared `ActorRegistrationPin` schema is closed and has no `valid_from_height`, while 22 vector pins carry one; the correct schema is `TrustedOriginIssuerPin`.
- The `guardian_slot` closure schema (invocation.schema.json:498) still allows `slot`, although SPEC-04:128 says to omit it.
- SPEC-04:43 cites the reference function name `_same_actor_reg`.
- PROFILE-agent:95 asks only for "distinct (name, registration)" guardians, weaker than SPEC-04:86 (distinct names, distinct registrations and disjoint signer keys).

## 4. Verified clean

**Ward envelope `8 × 32 / 128 KB` (owner request B).** `check_ward_envelope_8x32_fit.py` builds the worst case with the reference `sign_guardian_envelope` and runs the wire pipeline with schemas enforced; every object returns OK. Worst case: 8 approvals, each 32-of-32, 255-character guardian names, `revision = 2^53-1`, network `regtest`.

| Object | Size / cap (bytes) | Margin |
|---|---|---|
| `guardian_approvals` member | 74,094 | — |
| ward `assent/1` | 75,531 / 131,072 | 55,541 |
| ward `termination/1` (2048-emoji reason) | 83,097 / 131,072 | 47,975 |
| room left for the payload | 56,965 (55.6 KiB) | — |
| `guardian/1` appointed, worst valid case | 16,042 / 16,384 | 342 |
| `guardian/1`, largest schema-valid `active_policy` | 16,334 / 16,384 | 50 |
| `guardian-roster/1` | 22,087 / 32,768 | 10,681 |
| `capacity/1` | 15,255 / 16,384 | 1,129 |
| `end/1` | 13,061 / 16,384 | 3,323 |

Prose, schema and registry state the same numbers:
- Prose: SPEC-04:71 ("~55 KiB payload headroom"), SPEC-01:126, SPEC-05:41, ADR-019:30 ("128 KB").
- Schema: 8 approvals, 32 signatures, 32 keys, slot and `revision_size` ≤ 8.
- Registry: 131072 for grant, assent, termination and statement.

Other checks that hold:
- **D20-DEC-9.** Closed pins are required in SPEC-04:35, in `runner-contract` `TrustedOriginIssuerPin` and in the verifier constructor. All 588 valid pins in the vectors carry `registration`; name-only shapes appear only in negative `init_verifier` cases, and no runner has a name-only default. The ported H-4 PoC shows a pin cannot follow a name across re-registration.
- **D20-FIX-06.** Closures are keyed `guardian_slot:{origin_id}:{outpoint}`; the draft.19 renumbering PoC now shows the halted slot stays `halted` after a renumbering `retain_active`.
- **D20-DEC-7 issuer/spine isolation.** The reference passes `ignore_role_break=True` at :5771, :5810, :7452, :7544 and :7834. Status-seal and roster isolation is pinned by `bnd-origin-{capacity,end}-…-isolated-*`, `d7-roster-0x0f-issuer-0x0b-isolated-admit` and `d20-dec7-*`.
- **`zero_authority` opens no new hole.** A failed assent only strips that tenure; the disposer can halt the `either_of_2` seal and re-appoint, so the ward is never stuck. An ex-guardian whose compromise height h_c ≤ h_app can void only their own approvals, which `0x0b` already allows.
- **Same-height boundaries.** `eval_h >= eff_h` and `h_app >= eff_h(R)` are pinned (m11 and m13 killed).

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| B-6 | **FIXED** in prose (:130) and reference; no vector covers the case where the successor survives (GUARD-02) | Draft.19 `poc_exguardian_0x0b_burns_slot.py` on the tag shows slot 1 `active(id/guardian-carol)` before and after the ex-guardian's `0x0b`; live and anchored assents admit; trigger C gives `zero_authority`. Ends NOT REPRODUCED. |
| H-4 | **FIXED** in prose, schema and constructor; no vector checks the refusal (m9 survives) | `poc_regress_h4_name_only_issuer_pin.py`: an R0 pin refuses with `ORIGIN_UNVERIFIED`; bare-name, `{name}` and `owner_policy` pins are rejected at init. Ends NOT REPRODUCED. |
| H-10 | **PARTIALLY FIXED.** The draft.19 scenario now refuses with `ORIGIN_STATUS_INCOMPLETE`; the `capacity/1` exception leaves the GUARD-01 variant open. | Draft.19 `poc_majority_opening_forks_binding.py`: NOT REPRODUCED. GUARD-01 PoC: CONFIRMED. |
| H-11 | **FIXED** in prose, reference and vectors; isolation of slot records is not pinned (m1) | Draft.19 `poc_issuer_0x0b_bricks_spent_status_spine.py`: ADMIT_AUTONOMOUS at all four break heights |
| L-9 | Renumbering and pin `owner_policy`: **FIXED**. Challenger code: **STILL OPEN** (GUARD-05) | |

## 6. Dropped hypotheses

- **Slot spend at `eff_h`:** the prose at SPEC-04:161 is clear; only the missing vector remains (folded into GUARD-02).
- **`zero_authority` as a way to strip guardians:** the effect is fail-closed and the disposer can repair it.
- **Spine records ignoring a `0x0b(cred)` confirmed before the spend:** SPEC-04:47 says "a later `0x0b`", but its own parenthetical supports the reference's behaviour.
- **The issuer voiding `origin/1` itself with a back-dated `0x0b(cred)`:** by design (SPEC-04:56, SPEC-02:260); spine isolation does not protect against a hostile issuer.
- **`guardian/1` worst case over 16 KiB:** it fits, with only 50–342 bytes to spare.

## 7. Not covered

Read only, with no experiments:
- `0x13` / State-4 interactions beyond GUARD-01 (custody reviewer).
- Edge cases of calendar terms (`not_after_unix`, `ceiling_height`).
- How the guardian event class is derived from `registry/actions.json`.
- trace-04 agent intake end to end, and the `AuthorityFrame` in PROFILE-agent.

Housekeeping: no node was started or left running; the private clones in scratch are clean; nothing was written in the repo outside `work/guardianship/`.
