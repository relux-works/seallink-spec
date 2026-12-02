# Origin / identity / custody / guardianship / name-recovery domain — findings

Audited commit: 4522c4b (v1.0.0-draft.18). Domain auditor: origin. Status: COMPLETE for scope (SPEC-04 state machines + SPEC-03 §1-§3; SPEC-03 §5/§6 dropped per lead). Every PoC below was run from repo root and its real output pasted.

| ID | Severity (proposed) | One line |
| --- | --- | --- |
| F-01 | HIGH | Overlapping `0x0f` transitions unordered; reference applies undocumented `max(eff)` -> split on latest effective revision |
| F-02 | MEDIUM-HIGH | State-4 emancipation not sticky in reference: later rotation into a childhood key -> `GUARDIAN_TRANSFER_PENDING` |
| F-03 | HIGH | Open OQ-001 oracle + birth-date disclosure gate every action of emancipated adults for life |
| F-04 | HIGH (BLOCKER cand.) | `0x10` validity depends on unwritten custody-chain rule; owner veto silently voided -> split on active binding |
| F-05 | HIGH | One non-`SIGHASH_ALL` issuer renewal permanently bricks every later capacity/end/roster/appointment of all its wards |
| F-06 | MEDIUM | Bad declared `vacant_utxo`: origin-level refusal in prose, slot burn in reference |
| F-07 | HIGH (BLOCKER cand.) | Lawful mempool fast-halt writes no closure; eviction reinstates halted guardian (`halt_pending` reference-only) |
| F-08 | LOW | `key-roles.json` lacks disposer/challenger, mis-assigns 0x12/0x0d/0x0f/0x0c to guardian seal key |
| F-09 | HIGH (BLOCKER cand., mode none) | One historical non-`SIGHASH_ALL` renewal of B_1 or B_2 makes a `0x13` rebind permanently `ORIGIN_BINDING_INVALID` |
| F-10 | MEDIUM | No rotation path for `name_recovery` / `status_seal` L1 keys; GUIDE-01 custody section referenced but absent |
| F-11 | MEDIUM | Guardian/roster record signer when `capacity_authority != issuer` ambiguous (3 readings), unpinned |
| F-12 | LOW x4 | Recovery-table gap (vector-only rule), bundle field list, `RECOVERY_FORBIDDEN` retryable flag, unused `subject_initial_key` |
| F-13 | MEDIUM-HIGH | Rotating B_2 key after maturity but before activation -> permanent `ORIGIN_BINDING_INVALID` |


## Confirmed findings

### F-01 [HIGH, freeze-critical normative gap] Overlapping `0x0f` roster transitions are unordered; reference applies an undocumented `max(eff)` rule (split-brain on the "latest effective roster revision")

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:157` — "The new roster takes effect after `effective_delay_blocks` confirmations (`roster_eff_h = h_roster + effective_delay_blocks` ...). When evaluating a transition from Revision `R` to Revision `R + 1`, verifiers MUST trace Revision `R`'s slots strictly up to `roster_eff_h` (NOT `eval_h`) ... and then trace all spends occurring after `roster_eff_h` strictly inside Revision `R + 1`." `:156` only requires `revision == prev_revision + 1` and `prev_roster_outpoint == spent previous roster outpoint`; nothing forbids or orders a `0x0f` that spends `next_roster_vout` of a transition that has not yet taken effect. Admission depends on this: `:103` "`payload.guardian_context.revision` mismatch with latest effective roster revision ... -> `GUARDIAN_QUORUM_UNMET`".
- **Reference behaviour:** `tools/seallink_verifier.py:6576` `if eval_h < roster_eff_h: break` stops the walk at the first not-yet-effective transition, so R+2 can never be effective before R+1 (effective height = `max(eff(R+1), eff(R+2))`); `:6696` then refuses any approval whose `revision` differs.
- **Counterexample:** R1->R2 `0x0f` at h=749100, `effective_delay_blocks=900` (eff 750000); R2->R3 `0x0f` at h=749200 spending R2's `next_roster_vout`, delay 144 (its own formula: eff 749344). For every height 749344..749999 the reference says revision **1** is effective; a verifier applying §3.5(4) literally says revision **3**. A ward grant/assent with `guardian_context.revision = 1` is admitted by one and refused (`GUARDIAN_QUORUM_UNMET`) by the other; with revision 3, vice versa. The §3.5(4) trace rule is also self-contradictory here: a slot spend at h=749600 must be traced "inside R1" (R1 slots are traced up to eff(R2)=750000) and "strictly inside R3" (after eff(R3)=749344); since `0x0d` validity requires `record.revision == roster revision` (`seallink_verifier.py:6345`), which `revision` an appointment must carry in the window is undefined (not separately PoC'd). Reachable by `disposer+arbiter` alone (e.g. correcting a mistaken roster, or the freshly rotated keys of R2 acting before R2 is effective).
- **Coverage:** zero vectors contain two well-formed roster transitions (`vectors/*.json`), so a clean-room port cannot learn the reference rule from the suite.
- **PoC:** `poc_overlapping_roster.py` (real output):
  ```
  [spec] any rule for a 0x0f spending a not-yet-effective roster seal? NONE
  [vectors] cases with >=2 well-formed roster_records: 0
  [chain] 0x0f R1->R2 at 749100 delay 900 => roster_eff_h(R2) = 750000
  [chain] 0x0f R2->R3 at 749200 delay 144 => roster_eff_h(R3) = 749344  (spends R2's roster seal before R2 is effective)
    tip=749343: reference latest-effective revision=1 err=None | prose-literal revision=1
    tip=749344: reference latest-effective revision=1 err=None | prose-literal revision=3
    tip=749600: reference latest-effective revision=1 err=None | prose-literal revision=3
    tip=749999: reference latest-effective revision=1 err=None | prose-literal revision=3
    tip=750000: reference latest-effective revision=3 err=None | prose-literal revision=3
  CONFIRMED: overlapping 0x0f transitions are unordered in SPEC-04 §3.5; reference keeps revision 1 for heights 749344..749999 where R3's own roster_eff_h=749344 has passed (prose-literal => revision 3); no vector covers multi-transition roster chains
  ```
- **Why freeze-critical:** verdict-changing ambiguity in a `decided` state machine; any post-freeze choice flips admissions for already-anchored chains. No wire change needed.
- **Fix:** add to §3.5(4): "A `0x0f` whose `prev_roster_outpoint` was created by a transition with `roster_eff_h > h_roster(new)` is valid; revision `R+2` takes effect at `max(roster_eff_h(R+1), h_roster(R+2) + effective_delay_blocks(R+2))`, and Revision `R+1`'s slots are traced from `roster_eff_h(R+1)` to that height" (codifying the reference), or alternatively forbid it (`ORIGIN_STATUS_INCOMPLETE`). Add positive+negative multi-revision vectors.

### F-02 [MEDIUM-HIGH, split-brain on adult admission] State-4 emancipation is not sticky in the reference: a later routine rotation re-triggers the handover disjointness test and drops the adult back to `GUARDIAN_TRANSFER_PENDING`

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:188` (State 4 row): "**Mandatory pubkey disjointness & stickiness:** In BOTH paths, the emancipated `owner_policy` MUST share **zero** secp256k1 **32-byte x-coordinates** ... with `intended_owner_policy` or any pre-trigger guardian update ... Once completed at `h_emancipated`, State-4 autonomy is sticky at the `origin_id` level across subsequent `0x13` voluntary rebinds" and "**Effective active owner policy advances to `effective_binding.owner_policy`** ..., enabling autonomous grants, contracts, and routine owner key rotation." The text constrains *the emancipated* policy and calls completion sticky; it never says later rotations must stay disjoint.
- **Reference behaviour:** on every evaluation `tools/seallink_verifier.py:6081-6097` re-runs `_check_emancipation_handover` and `:4234` rejects if the **latest** owner policy shares any x-coordinate with `intended_owner_policy`/pre-trigger keys -> `GUARDIAN_TRANSFER_PENDING`. Bindings that entered via `0x13` skip this test entirely (`:6078` uses `voluntary_latest_pol`), so the same adult with the same key choice is autonomous or not depending on whether they rebound first.
- **Counterexample:** person ward `id/child-leo` (childhood policy 2-of-3 {parent_a, parent_b, registry}); `capacity/1` at 750050, handover to fresh key P1 at 750060, adult self-update at 750070 -> `ADMIT_AUTONOMOUS`. At 750080 the adult (owner-authored, SIGHASH_ALL) rotates to 2-of-3 {adult, adult_backup, parent_a} for social recovery. The reference now refuses every action `GUARDIAN_TRANSFER_PENDING` (retryable; reverts only if the adult rotates away again); a prose-literal ("sticky once completed") verifier admits. The only rotation vector (`d8-1b-state4-emancipated-subject-routine-owner-rotation-admit`) uses fresh keys, so the suite does not pin either reading.
- **PoC:** `poc_emancipation_not_sticky.py` (real output):
  ```
  [ref] after capacity/1 + handover + self-update (tip 750100): ('ADMIT_AUTONOMOUS', None)
  [ref] rotate to fresh 2-of-2 {adult, adult_backup} -> ('ADMIT_AUTONOMOUS', None)
  [ref] rotate to 2-of-3 {adult, adult_backup, parent_a} -> ('REFUSE', 'GUARDIAN_TRANSFER_PENDING')
  CONFIRMED: an already-emancipated (State 4) adult reverts to GUARDIAN_TRANSFER_PENDING after a routine owner-authored rotation into a policy containing a childhood-policy key; prose says State 4 is sticky
  ```
- **Severity rationale:** verdict-level divergence between conformant readings for autonomous adults (not a false-admit: the reference is stricter). Recoverable by the subject, but silently revokes an adult's autonomy (and their live grants' admissibility) for a key-management choice the prose permits. Normative fix needed before freeze; no wire change.
- **Fix:** state explicitly in §5.1 either (a) "disjointness is evaluated once, at `h_emancipated`; later owner-authored rotations never revert State 4" and change the reference to persist `h_emancipated` and skip `:4234` for updates after it (matching the `0x13` path), or (b) "every later effective owner policy MUST remain disjoint (`GUARDIAN_TRANSFER_PENDING` otherwise), including after `0x13`" and apply it to the voluntary path too. Add a vector for the overlapping rotation.

### F-03 [HIGH, lifelong DoS + split-brain while OQ-001 is open] The majority time oracle and the `majority_unix` disclosure gate every action of an already-emancipated adult, forever

- **Where (prose scopes it to guardian admission / wards):** `spec/SPEC-04-origin-and-guardianship.md:40` "verifiers MUST require off-chain disclosure `(salt, {"majority_unix": T})` **before admitting any guardian action**"; `:170` "`tip_median_time_past < T` MUST hold **for guardian admission**; omitting `tip_median_time_past` ... **when evaluating a ward** with `majority_commitment` MUST fail closed"; `:171` "**Guardian admission** is allowed ONLY if the entire credible UTC interval ..."; `spec/SPEC-02-ledger-and-names.md:62` "REQUIRED for evaluating any **ward** origin with `majority_commitment`". The oracle itself is unprofiled: `OPEN-QUESTIONS.md:12` OQ-001 `open`, and `spec/SPEC-00-architecture.md:115` "readers MUST fail closed on any unprofiled open construct". State 4 (`SPEC-04:188`) lists no time-oracle precondition and says autonomy is sticky.
- **Reference behaviour:** `tools/seallink_verifier.py:5007-5043` runs the disclosure check (`ORIGIN_STATUS_INCOMPLETE`) and the `credible_utc_interval`/MTP check (`GUARDIAN_TIME_BOUNDARY`, `:5035/:5037/:5040`) unconditionally, *before* the status/emancipation automaton, for any origin whose claims carry `majority_commitment` (mandatory for every person ward). `_verify_rebound_pin` (`:3050`) calls `verify_origin_and_status` on every name resolution of an origin-bound actor, so the refusal reaches every entrypoint.
- **Counterexample:** person ward emancipated early via `capacity/1` at h=750050 + handover + self-update (State 4, `ADMIT_AUTONOMOUS`). Same chain without `credible_utc_interval` (the v1.0 default while OQ-001 is open) -> `GUARDIAN_TIME_BOUNDARY`; with an interval straddling T -> `GUARDIAN_TIME_BOUNDARY`; adult declines to reveal birth date -> `ORIGIN_STATUS_INCOMPLETE`. The missing-interval and withheld-disclosure refusals hold for life (decades after majority); the straddle refusal hits every early-emancipated adult around their 18th birthday. Because guardians are resolved through the same gate (`forbid_ward=True`, `seallink_verifier.py:6753-6766`), a guardian who is herself a person-origin adult is likewise unusable without the oracle (follows from the same code path; not separately PoC'd). A prose-literal verifier (time checks only for guardian admission) admits all three. No vector covers an emancipated subject here.
- **Impact:** every human origin is permanently unusable for autonomous actions on any verifier without a (non-normative, open) UTC oracle, and adults must disclose their exact birth timestamp to every relying party for life -- contrary to the selective-disclosure intent of `SL-ARCH-012`/`SL-WIRE-014`. Split-brain between prose-literal and reference implementations on adult admission.
- **PoC:** `poc_adult_time_oracle.py` (real output):
  ```
  [ref] State-4 adult (capacity/1 at h=750050, T=2000000000) | baseline (oracle supplied, interval < T): ('ADMIT_AUTONOMOUS', None)
  [ref] State-4 adult (capacity/1 at h=750050, T=2000000000) | no credible_utc_interval (OQ-001 unprofiled): ('REFUSE', 'GUARDIAN_TIME_BOUNDARY')
  [ref] State-4 adult (capacity/1 at h=750050, T=2000000000) | interval straddles T (18th birthday +-100 s): ('REFUSE', 'GUARDIAN_TIME_BOUNDARY')
  [ref] State-4 adult (capacity/1 at h=750050, T=2000000000) | adult declines to disclose majority_unix: ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
  [vectors] GUARDIAN_TIME_BOUNDARY cases on a subject with capacity_record: 0
  CONFIRMED: an emancipated State-4 adult is refused GUARDIAN_TIME_BOUNDARY without the open OQ-001 oracle (or near T) and ORIGIN_STATUS_INCOMPLETE without disclosing majority_unix, although prose scopes both to guardian admission/wards
  ```
- **Fix:** normative rule: the live `[t_low, t_high]`/MTP test applies only while the subject would otherwise be admitted as a ward (State 1) or is in State 3 pending; once State 4 is reached (capacity path, or post-T recovery evaluated from chain `block_times`) it is skipped. Either state that the `majority_unix` opening remains mandatory for life (and why: block-time comparisons in the automaton) or define the conservative evaluation without it (treat all history as pre-trigger, which is strictly safer). Add vectors for both.

### F-04 [HIGH (BLOCKER candidate), split-brain on the active binding] `0x10` cancel validity depends on an unwritten "unbroken custody chain" rule; the reference silently voids a legitimate owner veto (and the prose, read literally, honours a hijacker's)

- **Where (normative):** `spec/SPEC-04-origin-and-guardianship.md:204` (SL-ORIG-014): "the live active registration `active_reg` (with its active `owner_policy`) MAY broadcast an owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` containing `OP_RETURN 0x10` ... **immediately restores admission under `B_k`**"; `spec/SPEC-02-ledger-and-names.md:246` semantic frames "require an owner-authored `SIGHASH_ALL` update"; `:140` (SL-LDGR-007.2) an earlier non-`SIGHASH_ALL` update leaves `writer_verified = false` "**without** permanently bricking the registration: a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true`". No text anywhere requires a custody chain back to the binding anchor for `0x10`; no vector has a `0x10` after a non-`SIGHASH_ALL` update.
- **Reference:** `tools/seallink_verifier.py:5297-5318` (`_check_0x10_at_h`, comment "L3-53 ... require unbroken owner-authored chain of custody up to u_idx") skips any cancel if ANY update between the binding anchor and the cancel is not owner-authored. Its own `resolve_name` (`:2736-2743`) still records the same `0x10` as a valid recovery cancel.
- **Counterexample (variant B):** ward `id/child-leo`; the (unchanged) ward owner policy once signs a `SIGHASH_SINGLE|ANYONECANPAY` self-update (h=749100), then a clean `SIGHASH_ALL` self-update (749200, writer-verified again per SL-LDGR-007.2). `disposer+arbiter` open `0x0c` -> `id/poc-b2` at 749600 (deadline 749744); the live owner vetoes with an owner-authored `SIGHASH_ALL` `0x10(id(B_2))` at 749650. Prose: cancelled, `B_k` restored. Reference: veto ignored, `B_2` promoted -> two conformant verifiers disagree on which registration *is* the origin, and the owner sovereignty guaranteed by SL-ORIG-014 is lost. **Variant C (opposite direction):** name taken through a `SIGHASH_NONE` transfer; after the taker's clean self-update the literal SPEC-02 rule makes the taker writer-verified, so a prose-literal verifier honours the taker's `0x10` and blocks the rescue; the reference ignores it. The reference's extra rule is a real security fix (stop hijacked names from vetoing) that the normative text never states, and it over-reaches to same-owner histories.
- **PoC:** `poc_0x10_custody_chain.py` (real output):
  ```
  [text] 'custody' rule for 0x10 in SPEC-02/SPEC-04: NONE
  [vectors] lineages with a 0x10 after an earlier non-SIGHASH_ALL update: 0
  [ref] A: control: clean history, owner 0x10 at 749650
         verify_origin_and_status -> err=None active=id/child-leo events=['cancelled_restored'] | resolve_name(id/child-leo)._recovery_cancels heights=[749650] (err=None)
  [ref] B: owner made one SIGHASH_SINGLE|ACP self-update at 749100, clean self-update 749200, owner 0x10 at 749650
         verify_origin_and_status -> err=None active=id/poc-b2 events=['promoted'] | resolve_name(id/child-leo)._recovery_cancels heights=[749650] (err=None)
  [ref] C: hijacker took name via SIGHASH_NONE transfer at 749100, clean self-update 749200, hijacker 0x10 at 749650
         verify_origin_and_status -> err=None active=id/poc-b2 events=['promoted'] | resolve_name(id/child-leo)._recovery_cancels heights=[749650] (err=None)
  CONFIRMED: the reference voids a SIGHASH_ALL owner 0x10 veto because of an earlier same-owner non-SIGHASH_ALL update (promoting the 0x0c candidate), via an unwritten custody-chain rule; prose-literal verifiers honour it (and, in variant C, honour a hijacker's veto) -> divergent active binding
  ```
- **Why freeze-critical:** decides which registration an origin is bound to (identity), with no vector pinning either reading. Precondition (a historical non-`SIGHASH_ALL` owner update) is unusual but explicitly designed-for by SL-LDGR-007.2.
- **Fix:** add a normative custody rule to SL-ORIG-014 (and the `0x13` cancel channel): "a `0x10` is valid iff authored (`SIGHASH_ALL`) by an `owner_policy` that descends from the binding anchor's policy through owner-authored `SIGHASH_ALL` ownership changes; same-`owner_policy` non-`SIGHASH_ALL` updates do not break custody" and make `_check_0x10_at_h` require continuity only across `new_spk != prev_spk` steps. Add vectors for both variants.

### F-05 [HIGH, reachable permanent third-party DoS; undocumented consequence of SPEC-04 "continuous owner-authored history" vs SPEC-02 recoverability] One non-`SIGHASH_ALL` renewal by a certifying institution permanently bricks every later status/roster record of all its wards

- **Where:** `spec/SPEC-02-ledger-and-names.md:140` (SL-LDGR-007.2): a non-`SIGHASH_ALL` update leaves `writer_verified = false` "**without** permanently bricking the registration: a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true` strictly from that clean self-update height forward". `spec/SPEC-04-origin-and-guardianship.md:43` authorities are verified "against continuous owner-authored history at that record's confirmed anchor height"; `:158` SL-ORIG-008 "so routine issuer key rotation never orphans wards". Vector `vectors/security-conformance.json` case `d17-mut-issuer-role-custody-chain-bad-sighash-refuse` (rules `["SL-LDGR-007"]`) expects `NAME_WRITER_UNVERIFIED` for an issuer history `[(748000, FIRSTUPDATE), (749000, sighash 0x81), (749500, clean 0x01)]` -- i.e. it cites SL-LDGR-007 for the opposite of SL-LDGR-007.2's restoration rule. `vectors/RUNNERS.md:154` (`issuer_role` row) does not list the `require_custody_chain` input that flips that verdict.
- **Reference:** `tools/seallink_verifier.py:3100-3107` (`require_custody_chain`) refuses if ANY update `1..target` is not owner-authored; used only for SPEC-04 authorities (origin `:4737`, end `:4951`, capacity `:4986`, `0x12` `:6281`, `0x0d` `:6354`, roster `:6564`).
- **Counterexample:** civil registry (issuer + capacity authority of `id/child-leo`) does one fee-sponsored `SIGHASH_ALL|ANYONECANPAY` renewal at 749050 and a clean renewal at 749060 (same owner policy, no compromise). Thereafter every `capacity/1` (750050) and every `0x0f` (749800) it signs for *any* of its wards is rejected; because those transactions already spent `status_seal` / `roster_seal`, each affected ward is permanently `ORIGIN_STATUS_INCOMPLETE` (agent wards forever -- `capacity/1` is their only exit; person wards until majority + `0x0c`). Origins anchored after 749050 are `ORIGIN_UNVERIFIED` from birth. The registry cannot repair its own history, and origins pin its `(name, registration)`.
- **PoC:** `poc_issuer_custody_brick.py` (real output):
  ```
  [RUNNERS.md] issuer_role row mentions require_custody_chain: False
  [vector] d17-mut-issuer-role-custody-chain-bad-sighash-refuse: rules=['SL-LDGR-007'] expected=REFUSE/NAME_WRITER_UNVERIFIED require_custody_chain=True issuer history (height, sighash)=[(748000, None), (749000, [129]), (749500, [1])]
  [ref] control: registry history all SIGHASH_ALL
         ward today: ('ADMIT_WARD', None) | capacity/1 @750050 + handover: ('ADMIT_AUTONOMOUS', None) | 0x0f roster @749800: ('ADMIT_WARD', None)
  [ref] registry made one 0x81 renewal @749050 (+clean renewal @749060)
         ward today: ('ADMIT_WARD', None) | capacity/1 @750050 + handover: ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE') | 0x0f roster @749800: ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
  CONFIRMED: after a single non-SIGHASH_ALL (0x81) renewal by the certifying registry, every later capacity/1 and 0x0f of its wards is refused and the already-spent status/roster spine is permanently ORIGIN_STATUS_INCOMPLETE, contradicting SL-LDGR-007.2's restoration rule (vector pins this citing SL-LDGR-007)
  ```
- **Severity rationale:** SPEC-04 `:43` does literally demand "continuous owner-authored history", so the reference is faithful to it; the defect is that this specific rule silently overrides SL-LDGR-007.2's general recoverability for exactly the institutions whose keys must last decades, with the permanent consequence for third parties (wards) stated nowhere (SPEC-04 §7 documents only malicious `status_seal` spends), and the pinning vector cites SL-LDGR-007 (the rule that says the opposite). Not attacker-triggerable without the institution's keys. Same root cause as F-04/F-09 (no single normative definition of "custody continuity").
- **Fix:** define continuity once (SPEC-02 §3.3): custody breaks only at a non-owner-authored change of `owner_policy` (`new_spk != prev_spk`); same-policy non-`SIGHASH_ALL` updates only suspend writer verification until the next clean self-update. Apply to SPEC-04 authorities and `0x10` (F-04); fix the vector's expectation/rule citation and document `require_custody_chain` in RUNNERS.md. If the strict rule is kept, state the permanent consequence in SPEC-04 §7 and forbid non-`SIGHASH_ALL` institutional updates in GUIDE-01.

### F-06 [MEDIUM, prose vs reference verdict split] A bad declared `vacant_utxo` is an origin-level refusal in SPEC-04 §2.1(4) but only a slot burn in the reference

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:38` "All seals declared in `origin/1` (`binding_seal`, `status_seal`, optional `roster_seal`, optional `recovery_seal`, and every `guardian_policy.slots[i].vacant_utxo`) MUST have pairwise-distinct outpoints, MUST be confirmed on the active chain, and MUST match their compiled `ScriptPolicy` (`ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED` / `ORIGIN_STATUS_INCOMPLETE` otherwise)."
- **Reference:** every other declared seal refuses the origin, but `trace_slot` (`tools/seallink_verifier.py:6221-6229`) maps an unconfirmed or wrong-script `vacant_utxo` to `contested_burned` and the origin is still returned as `ward`; approvals through the remaining slots keep being admitted where their quorum allows (here `routine_read`, required 1 of `revision_size` 2). No vector has a bad declared `vacant_utxo`.
- **PoC:** `poc_vacant_utxo_origin_level.py` (real output):
  ```
  [ref] slot-2 vacant_utxo script != both_of_2(disposer, arbiter): err=None capacity=ward slots={1: 'active', 2: 'contested_burned'}
  [ref] slot-2 vacant_utxo creation tx not on chain: err=None capacity=ward slots={1: 'active', 2: 'contested_burned'}
  [ref] (contrast) recovery_seal script mismatch: err=ORIGIN_STATUS_INCOMPLETE capacity=None slots={}
  [ref] (contrast) status_seal script mismatch: err=ORIGIN_STATUS_INCOMPLETE capacity=None slots={}
  [ref] required slots per class with revision_size=2: {'contract_assent': 2, 'custody_change': 2, 'effect_grant': 2, 'routine_read': 1}
  [vectors] origin_status cases with an unconfirmed/missing declared vacant_utxo: 0
  CONFIRMED: an unconfirmed or script-mismatched declared vacant_utxo leaves the origin admitted as a ward (slot burned only), while SPEC-04 §2.1(4) makes it an origin-level refusal like every other declared seal
  ```
- **Impact:** admit-vs-refuse split on ward actions for a mis-issued origin (or one whose slot-funding tx is reorged out). Bounded: the reference never lowers `required(E)` (computed on `revision_size`), so no quorum false-admit.
- **Fix:** either amend §2.1(4) to exclude `vacant_utxo` ("a missing/mismatched `vacant_utxo` places that slot in `contested_burned`, recoverable via `0x0f`") -- the reference behaviour, which is more robust -- or make the reference refuse; add a vector.

### F-07 [HIGH (normative false-admit in the reference; BLOCKER candidate)] A lawful mempool "fast halt" of a guardian is not durable: no closure is written and eviction reinstates the halted guardian

- **Where (normative):** `spec/SPEC-04-origin-and-guardianship.md:127` "Either `guardian` resigns OR `disposer_pk` halts immediately by spending the active slot seal ... to a fresh `vacant` UTXO ... **First observation in mempool permanently terminates that guardian's authority** (`GUARDIAN_INACTIVE` on ward actions; `SEAL_SPENT` on direct seal check) ... (only non-`vacant` burns **or unconfirmed mempool halts record permanent outpoint closure**)"; `spec/SPEC-02-ledger-and-names.md:272/277` "active guardian slot seal" is a standard revocable seal: mempool-witnessed spend -> `revoked` -> "Durably write permanent `closure` ... Reorgs or mempool eviction MUST NOT reopen a closed seal." SL-ARCH-003 "Fast to Halt ... with durable local closure".
- **Reference:** `tools/seallink_verifier.py:6478-6490` (draft.18 "D18-B07") maps an unconfirmed/shallow active->vacant spend to a reference-only `halt_pending` state with **zero** closure; when the halt tx leaves the mempool the walk returns `active`. A junk-script spend *does* write the closure (`:6491-6502`), so precisely the lawful emergency halt is the non-durable one. `halt_pending` is not a state of the normative slot table (§3.4) nor of any schema/registry/RUNNERS.md, yet vector `d18-b07-guardian-shallow-active-to-vacant-halt-pending` asserts `expect_slot_states={"1":"halt_pending"}`.
- **Counterexample:** disposer broadcasts an emergency halt of rogue guardian G1 (active `og1-init-0x12:0` -> `both_of_2(disposer, arbiter)`); a journaled verifier sees it in mempool (`halt_pending`, G1 cannot sign). The halt tx is evicted (low fee / mempool limits / not yet rebroadcast). Same verifier, same journal: G1 is `active` again and its `guardian_approvals[]` are admitted. A prose-conformant stateful verifier keeps G1 terminated forever -> split-brain, and the reference violates the "eviction MUST NOT reopen" rule.
- **PoC:** `poc_mempool_halt_not_durable.py` (real output):
  ```
  [normative] files defining `halt_pending`: NONE
  [vector] d18-b07-guardian-shallow-active-to-vacant-halt-pending asserts expect_slot_states={'1': 'halt_pending'}
  [ref] lawful fast halt to both_of_2(disposer, arbiter): in mempool -> (None, 'halt_pending'); durable closure written=False; after eviction -> (None, 'active')
  [ref] (contrast) spend to a junk script: in mempool -> (None, 'contested_burned'); durable closure written=True; after eviction -> (None, 'contested_burned')
  CONFIRMED: a disposer's lawful mempool fast-halt writes no closure and the halted guardian is 'active' again after eviction (normative text: permanent termination on first mempool observation, eviction never reopens); `halt_pending` exists only in the reference and a vector
  ```
- **Root cause / why it matters:** the prose wants two things that the reference's slot walk cannot both satisfy: a permanent closure on the old active outpoint *and* a later clean re-appointment through that outpoint (the walk checks the outpoint closure first, `:6458-6464`, and would burn the slot). D18-B07 resolved it by dropping the closure, which silently removes the halt's durability. Fix normatively: make the closure **guardian-scoped** (`(origin_id, slot, guardian_id)` terminated, durable, survives eviction) while the slot walk may still advance through a *confirmed* clean active->vacant spend; add `halt_pending` (or the chosen state) to the §3.4 table; add a journaled eviction vector.

### F-08 [LOW, registry vs prose] `registry/key-roles.json` has no `disposer`/`challenger` roles and assigns disposer/arbiter operations to the guardian's own seal key

- **Where:** `spec/SPEC-03-identity-and-custody.md:50` "All 25 key roles ... authoritatively fixed in `registry/key-roles.json`"; SL-ARCH-006 (closed signing domains per role). SPEC-04 defines distinct signers `disposer_pk`/`arbiter_pk`/`challenger_pk` and the guardian's seal key; `spec/SPEC-04-origin-and-guardianship.md:117` "Both `disposer_pk` and `arbiter_pk` co-sign one PSBT spending `vacant_utxo` ... `OP_RETURN 0x12`". Registry: `guardian_seal` (`registry/key-roles.json`, role `guardian_seal`) allows "Slot halt, initial activation (0x12), successor transition (0x0d), slot activation (0x0e), roster transition (0x0f), name binding (0x0c)" -- four of these are disposer+arbiter (or registrar) operations the guardian's key never performs; `arbiter` omits `0x12`; no role covers `disposer`, `challenger`, `status_seal`/`binding_seal` holders.
- **PoC:** `poc_key_roles_guardianship.py` -> `CONFIRMED: key-roles.json has no disposer/challenger roles, attributes 0x12/0x0d/0x0f/0x0c to the guardian's own seal key, and omits 0x12 from the arbiter role it must co-sign`.
- **Impact:** custody guidance only (no verifier consumes these entries; speclint checks only signed object types), but a wallet following the registry could co-locate the disposer function with a guardian's seal key, collapsing the 1-of-2 halt / 2-of-2 governance separation. Errata-level.
- **Fix:** add `disposer` and `challenger` roles (and `status_seal`/`binding_seal`/`recovery_seal` holder roles or a note), restrict `guardian_seal` to "resign own active seal; 0x0e CSV activation", add `0x12` to `arbiter`.

### F-09 [HIGH (BLOCKER candidate under `name_recovery.mode = "none"`: permanent identity loss); same root cause as F-04/F-05] One historical non-`SIGHASH_ALL` renewal of `B_1` (before) or `B_2` (after) a voluntary `0x13` rebind permanently invalidates the origin

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:244` "To admit live actions under `B_2`, `awaiting_activation` MUST be cleared, `b2_reg` MUST continue writer-verified / non-expired through `eval_h` (updating `effective_binding.owner_policy` to the current writer-verified policy on `B_2`)"; `:236` the `0x13` design is "preventing accidental self-burn under `name_recovery.mode = "none"`"; `spec/SPEC-02-ledger-and-names.md:140` writer verification is restored by the next clean `SIGHASH_ALL` self-update.
- **Reference:** `_check_b2_step3_activated` (`tools/seallink_verifier.py:4595-4596`) returns False if ANY update of `B_2`, for the binding's entire life, is not owner-authored; `:6064-6067` then refuses `ORIGIN_BINDING_INVALID`. Initial/recovery bindings are evaluated through `resolve_name`/handover logic, where the same history recovers.
- **Counterexample:** autonomous person, `0x13` `id/alice-v1 -> id/alice-v2` matured and activated at 749744 (`ADMIT_AUTONOMOUS`). At 749760 the subject renews `id/alice-v2` with a fee-sponsored `SIGHASH_ALL|ANYONECANPAY` signature, at 749770 with a normal one (same owner policy throughout). Reference: `ORIGIN_BINDING_INVALID` forever; under `mode = "none"` no `0x0c` exists and a new `0x13` is inert while the active binding is invalid -> the certified identity is lost. Same renewal pattern on an initial binding (emancipated adult): `ADMIT_AUTONOMOUS`. Prose-literal verifier: writer-verified again at 749770 -> admits.
- **PoC:** `poc_b2_custody_brick.py` (real output):
  ```
  [ref] mode=none: B_1->B_2 0x13 matured+activated @749744 -> ('ADMIT_AUTONOMOUS', None); + two clean renewals -> ('ADMIT_AUTONOMOUS', None); + one ALL|ANYONECANPAY renewal then a clean one -> ('REFUSE', 'ORIGIN_BINDING_INVALID')
  [ref] mode=dual_party_delayed: B_1->B_2 0x13 matured+activated @749744 -> ('ADMIT_AUTONOMOUS', None); + two clean renewals -> ('ADMIT_AUTONOMOUS', None); + one ALL|ANYONECANPAY renewal then a clean one -> ('REFUSE', 'ORIGIN_BINDING_INVALID')
  [ref] contrast: emancipated adult on an INITIAL binding, ALL|ANYONECANPAY renewal then clean renewal -> ('ADMIT_AUTONOMOUS', None)
  CONFIRMED: one non-SIGHASH_ALL renewal of B_2 after a completed 0x13 makes the origin ORIGIN_BINDING_INVALID forever (no recovery under mode 'none'), while the same renewal on an initial binding is harmless and SL-LDGR-007.2 says writer verification is restored
  ```
- **Variant (b), worse -- pre-rebind history of `B_1`:** the on-chain `0x13` filter (`:229-234`) never looks at `B_1`'s earlier history, so the rebind is promoted "unconditionally ... NEVER roll back to `B_1`" (`:237`); but the reference's off-chain `B_2` check `_validate_voluntary_rebind_tx` (`tools/seallink_verifier.py:4540-4542`) demands that every `B_1` update from the binding anchor to `T_rebind` be owner-authored. One `SIGHASH_ALL|ANYONECANPAY` renewal of `B_1` years earlier (cured by a clean renewal per SL-LDGR-007.2; Step 2 only requires the "current writer-verified `eff_pol_1`") therefore makes a perfectly valid, consented rebind `ORIGIN_BINDING_INVALID` forever. PoC `poc_b1_custody_rebind_burn.py` (real output):
  ```
  [ref] mode=none: B_1 renewal @749300 sighash=0x01, clean renewal @749310, then T_offer/0x13/activation (valid B_2 JSON) -> ('ADMIT_AUTONOMOUS', None); off-chain _validate_voluntary_rebind_tx -> [True]
  [ref] mode=none: B_1 renewal @749300 sighash=0x81, clean renewal @749310, then T_offer/0x13/activation (valid B_2 JSON) -> ('REFUSE', 'ORIGIN_BINDING_INVALID'); off-chain _validate_voluntary_rebind_tx -> [False]
  [ref] mode=dual_party_delayed: B_1 renewal @749300 sighash=0x01, ... -> ('ADMIT_AUTONOMOUS', None); off-chain _validate_voluntary_rebind_tx -> [True]
  [ref] mode=dual_party_delayed: B_1 renewal @749300 sighash=0x81, ... -> ('REFUSE', 'ORIGIN_BINDING_INVALID'); off-chain _validate_voluntary_rebind_tx -> [False]
  CONFIRMED: after one historical SIGHASH_ALL|ANYONECANPAY renewal of B_1, a valid 0x13 rebind is promoted on-chain but its B_2 JSON is rejected by an unwritten custody-chain rule -> ORIGIN_BINDING_INVALID forever (identity lost under mode 'none')
  ```
  This is exactly the "accidental self-burn under `name_recovery.mode = "none"`" the §6.1 design claims to prevent, and the on-chain/off-chain split means the chain promotes a rebind that can never become admissible.
- **Fix:** one normative custody-continuity definition (see F-05) applied uniformly to initial, recovery and voluntary bindings and to the on-chain `0x13` filter: same-policy non-`SIGHASH_ALL` updates suspend writer verification only until the next clean self-update; any check that can make a promoted `0x13` inadmissible must be part of the on-chain inertness filter. Add vectors for both variants.

### F-10 [MEDIUM, lifetime custody single point of failure; fixing it later needs new wire semantics] No rotation path exists for `name_recovery` or `status_seal` institutional L1 keys

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:202` every `0x0c` continuation is "`next_recovery_policy = both_of_2(disposer_pk, arbiter_pk)`" of the immutable origin (reference `tools/seallink_verifier.py:5226` burns any other policy); `status_seal`'s ScriptPolicy is fixed in `origin/1` and its only continuing record is `seallink-capacity/1` (= emancipation) -- `registry/object-types.json` has no status-key rotation record. `:43` delegates status-key custody to "`GUIDE-01 §1`", which never mentions `status_seal` or `recovery_seal`. `:158` SL-ORIG-008 ("routine issuer key rotation never orphans wards") and ADR-020's "80-year survival" cover only the issuer's *name/link.cred* rotation; guardian-roster `disposer/arbiter` do have a rotation path (`0x0f`), these spines do not.
- **Consequence:** loss (HSM retirement, institutional merger) of either recovery key permanently removes governed recovery -- the mechanism §2.1(3) relies on so that "guardian key loss or refusal at majority can never permanently lock a ward's identity"; loss of the `status_seal` key permanently removes both `capacity/1` and `end/1` (an agent ward can never be emancipated nor ended, although `:263` relies on `end/1` to terminate compromised agents). Over a human lifetime these keys must survive decades with no rotation.
- **PoC:** `poc_no_seal_key_rotation.py` (real output):
  ```
  [guide] GUIDE-01 mentions status_seal / recovery_seal: False / False
  [registry] object types that can spend status_seal: ['seallink-capacity/1', 'seallink-end/1'] (no rotation record)
  [ref] 0x0c rotating the recovery spine to new institutional keys: err=None recovery_burned=True events=['recovery_burned'] active=id/child-leo
  CONFIRMED: there is no rotation path for name_recovery or status_seal keys (rotating the recovery spine burns recovery; the only status_seal continuation is emancipation), and the custody guidance SPEC-04 delegates to GUIDE-01 §1 does not exist
  ```
- **Why before freeze:** adding a rotation record later is a new object/semantics (old verifiers would burn/INCOMPLETE the rotated spine -> split). Either add a governed rotation transition now (e.g. a `0x0c`-style key-rotation record co-signed by old disposer+arbiter with delay, and a status-key rotation record) or state the limitation explicitly in §7 and write the missing GUIDE-01 custody section (m-of-n `BranchKeySpec` with spare keys as the only mitigation).

### F-11 [MEDIUM, ambiguous authority rule, unpinned] Who may sign `seallink-guardian/1` / `seallink-guardian-roster/1` when `capacity_authority != issuer`

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:44-46`, three adjacent bullets with the same parenthetical shape: capacity "MUST match `origin.capacity_authority` (or `origin.issuer` if `capacity_authority` is omitted)" and end "... (or `origin.capacity_authority` if `end_authority` is omitted, or `origin.issuer` if both are omitted)" are exclusive fallbacks; guardian/roster "MUST match `origin.issuer` (or `origin.capacity_authority` when present)" can be read as (a) either, (b) capacity_authority replaces issuer when present (mirroring the fallbacks), or (c) issuer only.
- **Reference:** reading (a): `tools/seallink_verifier.py:4866` `allowed_guard_issuers = [op["issuer"]] + [capacity_authority]`.
- **Counterexample:** birth registry = `issuer`, family court = `capacity_authority`. A `0x12` record signed by the registry is `active` in the reference but burns the slot under (b); one signed by the court is `active` in the reference but burns under (c); the same split applies to `0x0f` (where a mismatch makes the ward permanently `ORIGIN_STATUS_INCOMPLETE`). The only vector with a distinct `capacity_authority` (`branch-status-cap-wrong-authority`) refuses earlier on the status spine and does not pin this.
- **PoC:** `poc_guardian_issuer_ambiguity.py` (real output):
  ```
  [vectors] ADMIT cases with guardian/roster records on an origin with a distinct capacity_authority: 0 | non-ADMIT cases containing such records (refuse earlier, do not pin): [('branch-status-cap-wrong-authority', 'ORIGIN_STATUS_INCOMPLETE')]
  [ref] 0x12 guardian record signed by origin.issuer (registry) while capacity_authority=court -> (None, 'active')  (reading (b) would burn slot 1)
  [ref] 0x12 guardian record signed by capacity_authority (court) -> (None, 'active')  (reading (c) would burn slot 1)
  CONFIRMED: the reference accepts guardian records from EITHER authority while the prose sentence admits three readings (either / capacity_authority-replaces-issuer / issuer-only) and no vector pins any of them
  ```
- **Fix:** reword to "`issuer` MUST match either `origin.issuer` or, if present, `origin.capacity_authority`" (or the intended alternative) and add one ADMIT vector per authority.

### F-13 [MEDIUM-HIGH, permanent identity loss under mode "none"; prose vs reference] Rotating `B_2`'s key after `0x13` maturity but before Step-3 activation permanently invalidates the origin

- **Where:** `spec/SPEC-04-origin-and-guardianship.md:226` `B_2` must be "invariant in `B_2.owner_policy` across the ENTIRE interval **`[h_offer, h_13 + D]`**"; `:244` Step 3 clears `awaiting_activation` "upon a confirmed owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + D` ... writing `link.origin = origin_id`", and live admission tracks "the current writer-verified policy on `B_2`". No text requires activation under the *original* `B_2` policy or forbids an owner-authored rotation in `(h_13 + D, h_act)`.
- **Reference:** `_check_b2_step3_activated` (`tools/seallink_verifier.py:4597-4599`) and `_check_b2_step3_activated_onchain` (`:4632-4638`) require the original policy on every update until activation; the rotation stays in history -> `ORIGIN_BINDING_INVALID` forever (`:6064-6067`).
- **Counterexample:** `0x13` matures at 749744; at 749750 the `B_2` owner (e.g. suspecting key exposure) rotates `id/alice-v2` to K2 (owner-authored, `SIGHASH_ALL`), then activates at 749760 under K2. Reference: `ORIGIN_BINDING_INVALID` in both recovery modes, permanently; under `mode = "none"` nothing can repair it. Prose-literal: valid activation -> admitted. Same rotation *after* activation is accepted.
- **PoC:** `poc_b2_rotation_before_activation.py` (real output):
  ```
  [ref] mode=none: activate under original key @749760 -> ('ADMIT_AUTONOMOUS', None); rotate @749750 then activate under new key @749760 -> ('REFUSE', 'ORIGIN_BINDING_INVALID'); activate @749760 then rotate @749770 -> ('ADMIT_AUTONOMOUS', None)
  [ref] mode=dual_party_delayed: activate under original key @749760 -> ('ADMIT_AUTONOMOUS', None); rotate @749750 then activate under new key @749760 -> ('REFUSE', 'ORIGIN_BINDING_INVALID'); activate @749760 then rotate @749770 -> ('ADMIT_AUTONOMOUS', None)
  CONFIRMED: an owner-authored B_2 key rotation after h_13+D but before Step-3 activation makes the origin ORIGIN_BINDING_INVALID permanently (identity lost under mode 'none'), although the prose limits B_2 owner-policy invariance to [h_offer, h_13+D]
  ```
- **Fix:** either extend the normative invariant to `[h_offer, h_act]` (activation MUST be by the original `B_2.owner_policy`) and warn wallets, or accept activation by any owner-authored descendant policy (reference change). Add a vector either way.

### F-12 [LOW x4, editorial / metadata / vector-only rules]

PoC for all four: `poc_low_batch.py` (real output, abridged):
```
[L1] table rows starting in pending_recovery: 2; of which cover a recovery_seal spend: 0
[L1] vector d17-b03-concurrent-0x0c-while-pending-burns-recovery -> expected ADMIT_WARD; reference: err=None recovery_burned=True active=id/d17-b03-b2 events=['recovery_burned', 'promoted']
[L2] reference without name_binding_txid -> ('REFUSE', 'ORIGIN_BINDING_INVALID'); without guardian_assents (expect slot 1 active) -> ('REFUSE', 'SLOT_STATE_MISMATCH:1:contested_burned')
[L3] RECOVERY_FORBIDDEN retryable=False description='Origin sets name_recovery=none, recovery delay incomplete, or cancelled by live OwnerPolicy (0x10).'; ...
[L4] subject_initial_key required by schema: True; spec mentions: 1; non-fixture verifier uses: ['_XONLY_KEY_FIELDS = frozenset({...})']
CONFIRMED: L1 recovery-table gap (vector-only rule), L2 origin_bundle field list incomplete, L3 RECOVERY_FORBIDDEN mis-flagged non-retryable, L4 subject_initial_key required but semantically unused
```
- **L1 Recovery-table gap:** `spec/SPEC-04-origin-and-guardianship.md:207-218` has no row for a spend of the successor `recovery_seal` while `pending_recovery(B_{k+1})` is open. The only definition is vector `d17-b03-concurrent-0x0c-while-pending-burns-recovery` (reference `tools/seallink_verifier.py:5942-5954`: burn recovery, yet still promote the stale `B_{k+1}` at its deadline). Fix: add the row (and say the pending candidate still matures).
- **L2 `origin_bundle` field list:** `:35` enumerates the bundle without `name_binding_txid` and `guardian_assents`, both mandatory in practice (`RUNNERS.md:90-91` lists them). Fix: sync the list.
- **L3 `RECOVERY_FORBIDDEN` retryability:** `registry/refusal-codes.json` marks it `retryable: false` while `:203` and `:243` use it for the transient `[h_rec, h_rec+delay)` / `[h_13, h_13+D)` windows that end in admission. Fix: split the code or mark retryable.
- **L4 `subject_initial_key`:** REQUIRED in `schemas/origin.schema.json`, described as "identifying the subject" (`:38`), never used by any normative rule or the reference (only x-only key validation). Either give it semantics before freeze (it is the only cryptographic link from certificate to subject) or make it optional/remove it.

## Verified clean

- **Baseline lint:** `python3 tools/speclint.py --require-jsonschema` at 4522c4b -> `PASS: 0 errors` (`90/90` refusal codes executed, `10/10` verifier mutations killed). None of F-01..F-13 is detected by it.
- **SPEC-03 §1.2 520-byte budget:** reference JCS encoder: all four role pins as `{"p":<64hex>}` + `origin` + `m{h, s=2^53-1}` = **510 B** (matches "at most 510 bytes"); adding `nostr` gives 585 B (over budget), consistent with the SHOULD-move-to-card guidance. `name-value.schema.json` `link` closed set {cred, grant, notary, release, origin} matches prose.
- **Quorum arithmetic (SL-ORIG-005/016):** exhaustive run of `required_guardian_slots` over all N=1..32, 1<=num<=den<=32, 1<=min<=N: 278,784 combinations, 0 with `required` outside `[1, N]` (every class satisfiable when all slots are active; ceil never rounds below the intended fraction). Monotonic-QuorumMap and `len(slots)==revision_size`, slot set `{1..N}`, distinct seal outpoints / roster vouts, `disposer != arbiter` (both policies), roster/new_vacant script = `both_of_2`, retain-ban on disposer/arbiter rotation, `effective_delay_blocks >=` floor: all enforced at Step 9b/10 (`seallink_ref.check_guardian_policy_integers/consistency`, `seallink_verifier.py:1919-1956`).
- **Abandoned Stage 1 (`0x0d` without `0x0e`):** `guardian_slot_pending` disposer/challenger branches carry no timeout, and the reference maps a veto spend recreating `both_of_2` at vout 0 to `vacant` at any height (`seallink_verifier.py:6447-6453`) -> no permanently locked slot.
- **CSV / window boundaries:** Stage 2 requires `h_act >= h_app + delay` (BIP-68 semantics; `:6421`, sequence check `:6426`); `0x0c`/`0x13` maturity at `H == h+D` is processed in Phase 2 before Phase-3 cancels (half-open `[h, h+D)`), same-block cancels in Phase 4b; roster `0x0d` on `new_vacant` requires `h >= h_roster + delay` (`:6329`). All consistent with the prose's inclusive/exclusive wording.
- **Same-block `0x0c` vs `0x13`:** Phase 4 processes `0x0c` first and rejects the `0x13` (`:5979-5989`); pinned by `d11-0x13-0x0c-*` vectors.
- **Initial `0x0c` binding (§2.2):** self-funded FIRSTUPDATE with `link.origin`, `h_origin < h_fu <= h_bind`, script equality, binding_seal spend + Profile W all enforced (`:4789-4861`).
- **Disposer rotation:** old active/vacant outputs become untracked once `new_vacant` is mandatory; no path found by which the old disposer/arbiter keys retain authority (`check_guardian_policy_consistency` keys_rotated).
- **`0x13` frame:** `encode_opreturn(0x13, ...)` = 80-byte script `6a05534c4e4b1348...`, matching SPEC-02 §5.2 and the registry.
- **Manifest monotonicity/removal (SL-IDEN-008):** `resolve_manifest`/`_commit_manifest_head` (`:3416-3562`) enforce seq/sha monotonicity only while the anchoring tx is active, carry removal marks across reorgs, and allow identical re-pins -- consistent with prose.

## Dropped leads

- Two origins binding one registration / recovery onto another origin's binding: impossible (`link.origin` on a self-funded FIRSTUPDATE must equal the binding origin; `seen_binding_regs`).
- Third-party griefing of `0x13`: only B_1's or B_2's owners can cancel; consent requires B_2 owner signature. Not an issue.
- `0x0c` intended as intercept but confirming at exactly `h_13 + D` (supersedes mismatch -> `recovery_burned`): consistent with prose; inherent confirmation-height race, mitigable by fee; not reported.
- Unknown-preimage `0x0c` in State 3 (no one can cancel) bricks the origin `ORIGIN_STATUS_INCOMPLETE`: requires disposer+arbiter collusion who can already rebind; documented trust model.
- Capacity/1 issued for an autonomous (non-ward) origin freezes it `GUARDIAN_TRANSFER_PENDING`: needs the status-key holder, who can already `end/1`; documented institutional DoS boundary.
- Malformed `roster_seal` spend permanently `ORIGIN_STATUS_INCOMPLETE` (no `roster_burned` state, unlike `recovery_burned`): stated in §3.5(4); disposer+arbiter can already starve the ward via `new_vacant`; folded into F-05/F-10 context, not separately reported.
- Unrelated presented `origin_bundle` is ignored instead of "refusing `ORIGIN_BINDING_INVALID` on mismatch" (§2.1(1)): the reference filter is needed for multi-party bundles; prose imprecision only.
- Guardian pending output spent via the guardian's CSV branch to the vacant script without `0x0e` -> reference `vacant`, prose "malformed spend" -> `contested_burned`: self-inflicted by the appointee, negligible impact.
- Identity transfer by selling an autonomous origin-bound name (effective owner follows rotations): inherent to permitted owner rotation; not a protocol contradiction.
- SPEC-03 §5/§6 (auth-challenge/upgrade, owner control plane, trust-root delay `D`): out of scope per lead's scope change.
