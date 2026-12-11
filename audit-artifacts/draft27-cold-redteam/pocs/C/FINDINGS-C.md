# Surface C (+ X-06, X-07, X-11): Phase-2 results, SealLink `v1.0.0-draft.27` @ `bff3788`

Sub-reviewer C's results. The harness blocks subagent report files, so the lead auditor saved this copy in condensed form.

**Method.** Every case runs through `Tier1Verifier` via `../_harness.py` with strict schema validation. Fixtures come only from the repository's own builders or from published vectors. Warm-journal flows build the verifier and journal the same way the runner does (`_util.py`). Code anchors refer to `tools/seallink_verifier.py`.

| ID | Class | Severity | Script |
| --- | --- | --- | --- |
| C-01 | I | BLOCKER | `poc_C-01_mode4_raw_convicts_honest_rotation.py` |
| C-02 | I | MEDIUM | `poc_C-02_backdated_log_seal_freeze_unrevokes.py` |
| C-03 | I | HIGH | `poc_C-03_rec_b_inclusion_defeats_queued_rotation_leniency.py` |
| C-04 | I | MEDIUM | `poc_C-04_seal_keys_not_bound_to_parties.py` |
| C-05 | II | MEDIUM | `poc_C-05_included_leaf_invalid_record.py` |
| C-06 | I | MEDIUM | `poc_C-06_mode2_batched_not_applied.py` |
| C-07 / X-06 | I | LOW | `poc_C-07_h_formation_presenter_chosen.py` |
| C-08 | I | LOW | `poc_C-08_gossip_veto_unoverridable.py` |
| C-09 / X-07 | II | LOW | `poc_C-09_unauthenticated_anchor_height_time.py` |
| C-10 | III | n/a | `check_C-10_guardian_halt_race.py` |
| C-11 | I | LOW | `poc_C-11_maturing_successor_grace_pinning.py` |
| C-12 | I | MEDIUM | `poc_C-12_neutrality_slice_former_guardian_and_enumeration.py` |
| C-13 | II | LOW | `poc_C-13_tea_anchor_target_undefined.py` |
| C-14 | I | LOW | `poc_C-14_tea_vs_jump_proof_slot_deadlock.py` |
| C-15 | I | LOW | `poc_C-15_fraud_vs_freeze_order_split.py` |
| C-16 | I | LOW | `poc_C-16_freeze_boundary_cases.py` |
| C-17 | III | n/a | `check_C-17_tea_log_root_height_trusted.py` |
| C-18 | I | LOW | `poc_C-18_reorg_resign_convicted_either_way.py` |
| C-19 | I | LOW | `poc_C-19_termination_nonmonotonic.py` |
| C-20 | I | LOW | `poc_C-20_verdict_anchor_not_bound_to_seal.py` |
| C-21 | II | LOW | `poc_C-21_log_head_schema_vs_prose.py` |
| X-11 | III | n/a | `check_X-11_embedded_envelope_authenticity.py` |
| C-NEW-1 | I | LOW | `poc_C-NEW-1_unsealed_contract_any_termination_branch.py` |

## Class I / II

**C-01 (Class I, BLOCKER): an honest log can be convicted after a lawful name-state change.**
- **Trigger:** a public Mode-4 fraud proof built from an honestly signed checkpoint. The checkpoint confirmed in the same block as, or one block after, a lawful `link.<role>` rotation, a planned cold owner rotation, or a custody break by a third party.
- **Outcome:** a durable `LOG_COMPROMISED` lands on the whole lineage, and all pre-rotation items in the log are refused from then on.
- **Control:** a byte-identical checkpoint with no name-state change is refused `CHAIN_FRAME_INVALID` with zero closures.
- **Root cause:**
  - The raw `cp_next` path resolves the issuer at `h_cp_next` against the checkpoint's own pin, and treats `NAME_OWNER_MISMATCH`, `NAME_ROLE_CHANGED` and `NAME_WRITER_UNVERIFIED` as conclusive (`_CONCLUSIVE_FRAUD_SIG_ERRS` at :14316; :15199-15240 → :15260 → :15382-15397).
  - This contradicts SPEC-05:176 and SPEC-02:156. SPEC-05:238 mandates it.
- **Fix:** treat name or role failures as conclusive only if the checkpoint fails under every `(owner_policy, link.<role>)` active over `[h_cp_prev, h_cp_next]`, as Mode 2/3 already do (SPEC-05:230(iv)). Never treat them as conclusive after a custody break.

**C-02 (Class I, MEDIUM): a backdated `0x0b(log_seal)` freeze un-revokes credentials.**
- **Behaviour:** the freeze makes the last pre-`h_c` checkpoint the frozen head (SPEC-05:117(b)(c)). Revocations introduced after `h_c` are dropped along with issuances, so a revoked credential admits again even with `allow_reinstatement=false`. Warm verifiers ratchet their head down.
- **Fix:** keep revocations effective across a freeze; drop only issuances and reinstatements at or after `h_c`.

**C-03 (Class I, HIGH): the prover chooses which rule applies.**
- **Behaviour:** under SPEC-05:230, a prover-supplied `rec_b_inclusion` forces strict `h_intro` evaluation, while leniency for queued pre-rotation records applies only when the inclusion is omitted. A prover can therefore convict an honest log whose queued, legitimately signed record was introduced after a routine rotation.
- **Control:** the same proofs without the inclusion are refused.
- **Fix:** evaluate over `[h_lo, h_intro]` even when inclusion is proven. Treat a failure as conclusive only for a `0x0b(role)` confirmed before `h_intro`.

**C-04 (Class I, MEDIUM): contract seal keys are not bound to parties.**
- **Behaviour:**
  - The neutrality slice omits the on-chain `keys.arbiter` (:17623-17637).
  - Nothing maps `both_of_2` / `arbiter_or_both` keys to distinct parties.
  - Result: one party can hold the "arbiter" branch or both keys, and terminate the contract alone. The contract still passes assent verification.
- **Fix:** add `keys.arbiter` to the overlap slice, and bind each seal key to a distinct party (and the arbiter key to the arbiter).

**C-05 (Class II, MEDIUM): no fail-closed rule for an included leaf whose state record does not validate.**
- **Gap:** the SMT decision table (SPEC-05:109) lacks this row, and SPEC-05:211 lets the presenter omit `state_record_inclusion`.
- **Reference:** fails closed (`CHAIN_FRAME_INVALID`; :12889-12945).
- **Spec-literal model:** admits a revoked item after a key rotation. No vector pins this case.
- **Fix:** add a normative fail-closed row and a vector.

**C-06 (Class I, MEDIUM): Mode 2 convicts unapplied batched records.**
- **Behaviour:** Mode 2 implicitly assumes batched records are applied in the same checkpoint. No such rule exists, and handover seq 1 cannot apply them (SPEC-05:219, :193, :229). So a valid record batched into L1 seq 1, or a retried duplicate, convicts an honest log.
- **Fix:** add an operator MUST and forbid entries at handover seq 1, or exclude unapplied and duplicate records from Mode 2.

**C-07 / X-06 (Class I, LOW): `h_formation` is selectable or falls back to tip.**
- **Behaviour:** the cascade accepts any confirmed `0x07`, silently ignores invalid anchors, and falls back to `chain.tip_height` for unsealed contracts (SPEC-05:71-75; :17589-17621). A breaching party can therefore make neutrality evaluation follow its own later key changes.
- **Fix:** use the earliest authenticated anchor, independent of the bundle, and refuse invalid anchors.

**C-08 (Class I, LOW): artifact gossip vetoes cannot be overridden.**
- **Behaviour:** a gossip veto with a non-lineage `log_id` or a maximal `state_seq` can never be overridden (PROFILE-artifact-v1.md:30, :39), so honest releases can be censored.
- **Fix:** accept vetoes only from the pinned lineage, and bound `state_seq`.

**C-09 / X-07 (Class II, LOW): anchor height and time are not authenticated in the spec.**
- **Gap:** `anchor_height` and `anchor_time` are caller inputs to the assent verifiers, constrained only by pairing (SPEC-05:43(4), :73).
- **Reference:** its integrations derive them from the chain.
- **Spec-literal API:** lets the caller choose freshness and formation height.
- **Fix:** derive them from a verified anchor transaction, or mark them verifier-derived.

**C-11 (Class I, LOW): grace window after a revoking successor.**
- **Behaviour:** the previous head is accepted while a revoking successor is in the mempool or still maturing (SPEC-05:183). The successor transaction can be pinned through an optional P2A output.
- **Fix:** require TRUC when P2A is present, and cap the grace window.

**C-12 (Class I, MEDIUM): former guardians can block neutrality checks.**
- **Behaviour:** the neutrality slice resolves every former guardian at `h_formation` and fails closed. A former guardian's routine owner rotation or sale before `h_formation` therefore makes every later arbiter or moderated contract of that ward unverifiable.
- **Sub-case (Class II):** the spec-literal dormant-pin subset enumeration is exponential, while the reference avoids it.
- **Fix:** resolve former guardians on `(name, registration)` across rotations, and skip non-active guardians whose resolution fails.

**C-13 (Class II, LOW):** `anchor_target_cp` is undefined when a non-terminal trusted epoch anchor (TEA) log later hands over (SPEC-05:162(i)). Fix: define it and add a vector.

**C-14 (Class I, LOW):** the TEA continuity proofs and the warm-jump proofs share a single proof slot (SPEC-05:165 vs :202-203). A warm verifier whose policy adds a TEA below its head can never advance. Fix: use separate fields.

**C-15 (Class I, LOW):** whether a fraud proof or a backdated freeze is processed first decides `LOG_COMPROMISED` versus `CRED_ISSUER_CLOSED`, permanently. `0x0b` closures also have no depth requirement. Fix: make the outcome independent of order, and require depth before persisting.

**C-16 (Class I, LOW):** freeze boundary cases.
- A scoped freeze whose `h_c` precedes the scoped log's first checkpoint leaves pre-`h_c` items with no head.
- The heartbeat rules conflict between SPEC-05:148 and :206.

**C-18 (Class I, LOW):** after a reorg that reorders a rotation, an operator who obeys the "re-broadcast identical state" rule (SPEC-05:174) is convicted through C-01, and a re-signing operator is convicted by warm journals. Fix: exclude the issuer pin from `checkpoint_state_id`, and fix C-01.

**C-19 (Class I, LOW):** `verify_termination` is non-monotonic in confirmation depth (accepted in mempool, refused at depth 1, accepted again at full depth), and it checks statements against live keys.

**C-20 (Class I, LOW):** the `0x03` verdict anchor is not required to be inside a grant-seal spend, and the uniqueness of `tip_height` and ordinals is not checked.

**C-21 (Class II, LOW):** the log-head seed and journal schemas leave prose-mandatory fields optional (SPEC-05:180, :196), so verifiers default them differently.

**C-NEW-1 (Class I, LOW):** for a contract without `seal`, the `termination_branch` permission is never checked (:17991-17996), so a unilateral `either_party` or `issuer_only` detached termination is admitted. Fix: refuse when `contract.seal` is absent.

## Class III (defended)

- **C-10:** a halt seen in the mempool and a confirmed halt converge (spend-first guardian walk, :10092-10110). Only an evicted halt diverges, which is the documented SL-ARCH-003 behaviour.
- **C-17:** a TEA's `log_root_height` is trusted verifier policy and cannot be supplied by a presenter (SPEC-05:162-163).
- **X-11:** embedded checkpoints and items, `StateRecordInclusion` records and Mode-4 `cp_prev` are all re-authenticated, so forged embedded envelopes are refused (:15820-15838, :12606+, :12147+, :14458+).
