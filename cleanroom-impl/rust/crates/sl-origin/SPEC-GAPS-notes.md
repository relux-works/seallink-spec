# sl-origin — SPEC gaps and forced interpretations (SealLink v1.0.0-draft.16, SPEC-04)

Each entry: id, citation (short verbatim quote), exposing vector(s), the interpretation chosen
(marked `// SPEC-GAP <id>` in the code), and a minimal spec patch. "No vector" means the spec
text alone forced a choice.

---

## ORIG-G1 — Refusal code when the origin issuer cannot be resolved

- **Cite:** SPEC-04 §2.1 item 7: "Verified against `issuer.role_policy` (`link.cred`) **at `h_origin`** ... (`CRED_ISSUER_CLOSED`)". No code is given for a missing or re-registered issuer name.
- **Vectors:** `branch-origin-missing-issuer-name` (ORIGIN_UNVERIFIED), `stranger-signed-origin-rejected` (WIRE_SIGNATURE).
- **Interpretation:** a failure to resolve the issuer (`NAME_*`, history) refuses `ORIGIN_UNVERIFIED`. A signature or role policy that is not `link.cred` at `h_origin` keeps `WIRE_SIGNATURE`, and a `0x0b` break keeps `CRED_ISSUER_CLOSED`.
- **Patch:** §2.1 item 7, append: "An issuer `NamePin` that does not resolve at `h_origin` refuses `ORIGIN_UNVERIFIED`; signatures not under that `link.cred` refuse `WIRE_SIGNATURE`."

## ORIG-G2 — Refusal codes of `capacity/1` / `end/1` verification failures

- **Cite:** §2.1 item 6: "... `status_prev_outpoint` MUST equal ... (`ORIGIN_STATUS_INCOMPLETE` on mismatch)". The table also says "... unauthorized issuer. | `incomplete`". The spec does not say what a bad signature or a wrong genesis returns.
- **Vectors:** `stranger-signed-capacity-rejected` and `stranger-signed-end-record-rejected` (ORIGIN_STATUS_INCOMPLETE, never SUBJECT_ENDED); `bnd-origin-capacity-record-issuer-0x0b-closed-refuse` and `bnd-origin-end-record-issuer-0x0b-closed-refuse` (CRED_ISSUER_CLOSED); `d7-capacity-record-chain-mismatch-refuse` and `d7-end-record-chain-mismatch-refuse` (CHAIN_MISMATCH).
- **Interpretation:** a status record that fails anything (wire, `origin_id`, authority `NamePin`, `status_prev_outpoint`, issuer role or signature) refuses `ORIGIN_STATUS_INCOMPLETE`. The exceptions are a network/genesis mismatch (`CHAIN_MISMATCH`) and a `0x0b` break (`CRED_ISSUER_CLOSED`). Note that this differs from roster records (G3), which keep `WIRE_SIGNATURE`.
- **Patch:** §2.1 item 6, append: "Any other verification failure of a presented status record (including its signature) is `incomplete` (`ORIGIN_STATUS_INCOMPLETE`), except `CHAIN_MISMATCH` and `CRED_ISSUER_CLOSED`."

## ORIG-G3 — Refusal codes of `seallink-guardian-roster/1` failures

- **Cite:** §3.5 item 4: "While `roster_seal` is spent and `seallink-guardian-roster/1` is not presented (or fails verification ...), verifiers fail closed with `ORIGIN_STATUS_INCOMPLETE`." §3.5 item 3 / §3.2 give `CHAIN_SCRIPT_UNSUPPORTED` / `WIRE_INTEGER`.
- **Vectors:** `stranger-signed-roster-transition-rejected` (WIRE_SIGNATURE, contradicting "fails verification -> ORIGIN_STATUS_INCOMPLETE"); `branch-roster-missing-issuer-name`, `branch-roster-bad-prev-revision`, `d7-b15-roster-effective-delay-below-appointment-delay-refuse`, `d7-roster-0x0f-wrong-next-roster-script-refuse` (ORIGIN_STATUS_INCOMPLETE); `disposer-rotation-forbids-retain-active` (CHAIN_SCRIPT_UNSUPPORTED); `d7-roster-0x0f-issuer-0x0b-compromised-refuse` (CRED_ISSUER_CLOSED).
- **Interpretation:** these keep their own codes: the wire pipeline, `CHAIN_MISMATCH`, the SL-ORIG-016 invariants (`WIRE_INTEGER` / `ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`), `WIRE_SIGNATURE` and `CRED_ISSUER_CLOSED`. Everything else refuses `ORIGIN_STATUS_INCOMPLETE`: revision chain, `prev_roster_outpoint`, delay floor, issuer identity or resolution, and the next-roster and `new_vacant` outputs.
- **Patch:** §3.5 item 4: replace "or fails verification" with "or fails a structural / chain check (signature failures refuse `WIRE_SIGNATURE`)".

## ORIG-G4 — Ineligible `retain_active` / `retain_vacant` carry-over

- **Cite:** §3.5 item 2: "`retain_active`: Carries forward an unspent active slot outpoint ... that existed as an active slot in the immediately preceding revision". No refusal is defined for a carry-over that is not eligible at `roster_eff_h`, or that references the same outpoint twice.
- **Vectors:** none.
- **Interpretation:** the roster itself still verifies. That slot of revision R+1 has no authority (phase `unknown`), so a ward action citing it refuses `GUARDIAN_INACTIVE`. Eligibility means:
  - `retain_active`: the outpoint is active in R at `roster_eff_h` and `guardian_id == id(guardian/1)` of its occupant;
  - `retain_vacant`: the outpoint is vacant or initial-vacant in R at `roster_eff_h`.
- **Patch:** §3.5 item 2, add: "An ineligible or repeated carry-over leaves that slot without authority (`GUARDIAN_INACTIVE`)."

## ORIG-G5 — Validity of the incoming guardian's `seallink-assent/1`

- **Cite:** §3.4 item 1: "`G_init` signs `seallink-assent/1` (`target_type = "seallink-guardian/1"`)". SPEC-01 §7: "Wall-clock validity intervals ... `expires_at > issued_at` ... are enforced in their respective domain verifiers". No anchor time or freshness bound is defined for slot transitions.
- **Vectors:** `bnd-guardian-incoming-assent-exp-eq-iat-refuse`, `missing-guardian-assent-blocks-activation` (assent runner).
- **Interpretation:** a valid assent needs all of:
  - `target_id == id(guardian/1)` and `party_name == guardian.name`;
  - `expires_at > issued_at`;
  - signed under the guardian's `link.grant`, resolved at the transition height and pinned to the guardian `NamePin`.

  Without such an assent the `0x12` / `0x0d` is invalid and the slot is `contested_burned`.
- **Patch:** §3.4 item 1, add: "The guardian assent MUST satisfy `expires_at > issued_at` and verify under the guardian's `link.grant` at the transition height."

## ORIG-G6 — Which updates are "pre-trigger guardian updates" (emancipation disjointness)

- **Cite:** §5.1 State 4: "the emancipated `owner_policy` MUST share **zero** ... x-coordinates with `intended_owner_policy` or any pre-trigger guardian update ... or childhood `0x0c` owner policy".
- **Vectors:** `d7-bnd-emancipation-handover-seq2-2-updates-autonomous` and `d10-h5-post-majority-0x0c-handover-admits-autonomous` (the B_rec's own pre-promotion self-update must not count); `d14-b10-emancipation-cap-exact-height-boundary-admit` and `d14-b10-emancipation-majority-exact-time-boundary-admit` (strict `<` boundaries); `d10-l1-emancipation-missing-block-time-fail-closed`.
- **Interpretation:** the set is the owner policy of every update, on every binding the ward held (initial, superseded, current), confirmed before the trigger. Before the trigger means `h < h_cap` for a capacity trigger, or `block_time` missing or `< T` for a majority trigger. In Path 2 the post-trigger B_rec being emancipated is excluded. Childhood (pre-trigger) recovery bindings' policies are added.
- **Patch:** §5.1, define "pre-trigger guardian update" exactly as above.

## ORIG-G7 — `registered_bindings` naming another origin

- **Cite:** §2.1 item 3: "Two conflicting trusted origin certificates for one registration MUST refuse (`ORIGIN_UNVERIFIED`)". §2.2 item 4: "A registration already bound to one `origin_id` MUST refuse any second initial binding (`ORIGIN_BINDING_INVALID`)".
- **Vectors:** none.
- **Interpretation:** at the initial binding check, `registered_bindings[registration] != origin_id` refuses `ORIGIN_BINDING_INVALID`.
- **Patch:** §2.1 item 3: "(... `ORIGIN_UNVERIFIED`; a conflicting confirmed `0x0c` in `registered_bindings` refuses `ORIGIN_BINDING_INVALID` per §2.2 item 4)".

## ORIG-G8 — Spend of the continued recovery seal while a recovery is pending

- **Cite:** §6 Recovery Seal State Transition Table. It has no row for a spend of `(T_rec, next_recovery_vout)` while the line is in `pending_recovery(B_{k+1})`.
- **Vectors:** none.
- **Interpretation:** no `0x0c` can be valid in that state (it can supersede neither `B_k` nor the not-yet-active `B_{k+1}`). A confirmed spend is therefore provably malformed: `recovery_burned = true`, and the pending recovery itself is unaffected.
- **Patch:** add the table row: "`pending_recovery(B_{k+1})` | confirmed spend of the continued recovery seal | `pending_recovery(B_{k+1})`, `recovery_burned`".

## ORIG-G9 — Witness Profile W violation on a `recovery_seal` spend

- **Cite:** §6 item 2: "Any `binding_seal` or `recovery_seal` spend violating Witness Profile `W` refuses `CHAIN_TX_CONSTRUCTION`." The recovery table instead says: "**Confirmed** spend of `recovery_seal` that is provably malformed ... | `recovery_burned`".
- **Vectors:** `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery` (ADMIT_AUTONOMOUS, `recovery_burned = true`).
- **Interpretation:** a confirmed recovery-seal spend that violates Profile W burns the recovery line, following the vector. A `binding_seal` spend that violates Profile W still refuses `CHAIN_TX_CONSTRUCTION`, following the text (no vector).
- **Patch:** §6 item 2: "... `binding_seal` spend violating Profile `W` refuses `CHAIN_TX_CONSTRUCTION`; a confirmed `recovery_seal` spend violating Profile `W` is provably malformed (`recovery_burned`)."

## ORIG-G10 — `0x0c` recovery target-lineage violations

- **Cite:** §6 item 2: "... `updates[0].op == "NAME_FIRSTUPDATE"` confirmed at `h_firstupdate <= h_rec`, ... and that `updates[0]` commits `link.origin == origin_id` (`ORIGIN_BINDING_INVALID` on violation)."
- **Vectors:** `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` (burns, ADMIT); `d14-b10-0x0c-candidate-firstupdate-exact-hr-admit`; `d14-b10-0x0c-candidate-name-history-missing-incomplete` (ORIGIN_STATUS_INCOMPLETE).
- **Interpretation:** a missing or truncated target history refuses `ORIGIN_STATUS_INCOMPLETE`, as the text says. A violation in an existing target lineage makes the verified preimage invalid, so `recovery_burned` is set, following the vector; it does not refuse `ORIGIN_BINDING_INVALID`.
- **Patch:** §6 item 2: replace "(`ORIGIN_BINDING_INVALID` on violation)" with "(a violation makes the preimage invalid: `recovery_burned`)".

## ORIG-G11 — Meaning of the `at_time` input and the historical time context

- **Cite:** RUNNERS.md §4.4 lists `at_time` as an optional input but does not define it. SPEC-04 §4 defines admission only for live evaluation (`[t_low, t_high]`, `tip_median_time_past`).
- **Vectors:** `d8-mk-origin-at-time-eq-majority-pending` (GUARDIAN_TRANSFER_PENDING); `d8-mk-origin-hist-*`, which evaluate at `at_height` with the snapshot interval.
- **Interpretation:** `at_time` stands for both `[at_time, at_time]` and the MTP. Historical evaluation without `at_time` uses the snapshot's `credible_utc_interval` and `tip_median_time_past`. Tip freshness (G16) is checked only for live evaluation.
- **Patch:** RUNNERS.md §4.4: "`at_time`: historical BIP-113 time used as `t_low = t_high = tip_median_time_past` for the majority boundary."

## ORIG-G12 — Liveness checks on the effective binding at `eval_h`

- **Cite:** §5.1 State 1: "confirmed name binding matches current `owner_policy`". §6.1 Step 3: "(and continuing writer-verified / non-expired through `eval_h` ...)".
- **Vectors:**
  - `d11-0x13-t-rebind-changes-b1-owner-policy-restores-b1` (B_1's last update is an authored transfer, expected ADMIT_AUTONOMOUS);
  - `d11-0x13-t-rebind-non-empty-value-restores-b1` (B_1 value `{"link":{}}` fails the name-value schema, expected ADMIT_AUTONOMOUS);
  - `d12-h1-post-step3-b2-corrupted-refuse` (B_2 not owner-authored -> ORIGIN_BINDING_INVALID);
  - `d12-mut-active-binding-truncated-history-incomplete`;
  - `d12-mut-b2-step3-post-activation-exact-expiry-{refuse,minus1-admit}`;
  - `d12-mut-0x13-collect-malformed-slnk-frame-invalid`.
- **Interpretation:** the check works at lineage level, not through `resolve_name`:
  - complete history (`ORIGIN_STATUS_INCOMPLETE`);
  - in-effect malformed or critical `SLNK` frames (`CHAIN_FRAME_INVALID` / `ORIGIN_STATUS_INCOMPLETE`);
  - no owner-authored foreign `link.origin` (`ORIGIN_UNVERIFIED`);
  - not expired (`ORIGIN_BINDING_INVALID`).

  The name value is not re-validated. Wards additionally require `current owner_policy == binding.owner_policy`. Writer verification at `eval_h` is required only for a Step-3-activated voluntary binding. Other autonomous bindings follow their current owner policy.
- **Patch:** §5.1 / §6.1 item 4: list the liveness checks above. State that origin status does not re-validate name values, and that writer verification applies to Step-3 bindings only.

## ORIG-G13 — `awaiting_activation`: which binding is addressed, and the reported outcome

- **Cite:** §6.1 Step 3: "if `valid`, `B_2` supersedes `B_1` ... and enters **`awaiting_activation`** ... a second `0x13` (`B_2 -> B_3`) is forbidden, while emergency `0x0c` recovery remains permitted." Rebind outcomes are not defined by the spec.
- **Vectors:** `d11-0x13-awaiting-activation-forbids-second-0x13` (outcome `rejected` even though B_2 activates later); `d11-0x13-awaiting-activation-allows-emergency-0x0c-admit` (a `0x0c` with `seq = 3` and `supersedes_binding_id = id(B_2)` is valid during awaiting).
- **Interpretation:** at maturity (Valid) B_2 becomes the addressed binding and the outcome is `promoted`. Recovery and `0x13` attempts then address B_2, and live admission refuses `ORIGIN_BINDING_INVALID` until Step 3. Step 3 activation does not change the outcome.
- **Patch:** §6.1 Step 3: "Once matured, `B_2` is the binding addressed by later `0x0c` (`seq = B_2.seq + 1`, `supersedes_binding_id = id(B_2)`) and `0x13` frames."

## ORIG-G14 — Clock for calendar guardian terms

- **Cite:** §3.3 Pass 1: "calendar/ceiling term is unexpired at evaluation time/height". "Evaluation time" is not defined.
- **Vectors:** `bnd-guardian-calendar-term-exact-unix-refuse` (`not_after_unix == now`, refuse); `bnd-guardian-calendar-term-exact-ceil-refuse` (`ceiling_height == tip`, refuse).
- **Interpretation:** a term is expired iff `now >= not_after_unix` or `eval_h >= ceiling_height`. `now` is the snapshot `now`, or the caller's evaluation time (the anchor time for anchored contracts). An unknown clock fails closed.
- **Patch:** §3.3 Pass 1: "... unexpired: `now < not_after_unix` and `eval_h < ceiling_height` (`now` = verifier clock, or the anchor block time for anchored records)".

## ORIG-G15 — Distinct approving guardians

- **Cite:** §3.3 Pass 1: "all approving slots resolve to pairwise-distinct `(name, registration)` guardians".
- **Vectors:** `branch-ward-duplicate-guardian-registration`: two different names with the same registration outpoint must refuse GUARDIAN_INACTIVE, although the pairs differ.
- **Interpretation:** approving guardians must differ in name and also in registration, because one registration outpoint is one Namecoin name.
- **Patch:** §3.3 Pass 1: "pairwise-distinct names AND pairwise-distinct registrations".

## ORIG-G16 — Risk class of "tip is fresh under SPEC-02" at the majority boundary

- **Cite:** §4: "Guardian admission is allowed ONLY if ... and tip is fresh under `SPEC-02`." SPEC-02 freshness depends on `risk_class`.
- **Vectors:** none.
- **Interpretation:** for live evaluation of a ward with an opened majority, tip age over the Class-1 cutoff (3600 s) refuses `GUARDIAN_TIME_BOUNDARY`; missing clock fields also refuse it. `OriginConfig` carries no `risk_class` (the struct is kept stable for consumers), so the fail-safe Class 1 is always used.
- **Patch:** §4: "fresh under SPEC-02 §4 item 3 for the verifier's configured risk class".

## ORIG-G17 — Presenting recovery candidates under `name_recovery.mode = "none"`

- **Cite:** §6 item 1: "No third party can ever re-bind `origin_id` ... Attempting recovery refuses `RECOVERY_FORBIDDEN`."
- **Vectors:** `branch-recovery-forbidden-under-mode-none`.
- **Interpretation:** a non-empty `origin_bundle.recovery_bindings` under `mode = "none"` counts as an attempted recovery and refuses `RECOVERY_FORBIDDEN`.
- **Patch:** §6 item 1: "(including presenting `recovery_bindings` in an `origin_bundle`)".

## ORIG-G18 — Same-block `0x0c` vs. `0x13`: reported outcome

- **Cite:** §6.1 item 3 Phase 4: "processing `0x0c` **strictly before** `0x13` (so same-block `0x0c` beats `0x13` without `recovery_burned`)".
- **Vectors:** `d11-0x13-0x0c-same-block-phase4-wins-no-burn` (outcome `rejected`); `d11-0x13-0x0c-intercept-phase3-wins-no-burn` (outcome `intercepted_by_0x0c`).
- **Interpretation:** a `0x13` proposed in the same block as a `0x0c` is `rejected`. A `0x13` opened earlier and then intercepted is `intercepted_by_0x0c`.
- **Patch:** define the outcome names in RUNNERS.md §4.4 (`expect_rebind_outcome`).

## ORIG-G19 — Timing of the Path-2 subject self-update

- **Cite:** §5.1 State 4 item 2: "Confirmed `dual_party_delayed` `0x0c` recovery ... + confirmed subject-authored `SIGHASH_ALL` self-update". §6.1 Phase 1: "(including delayed `H_self > H_promo` self-update emancipation for post-trigger `B_rec`)".
- **Vectors:** `d7-bnd-emancipation-handover-seq2-2-updates-autonomous` (self-update before `h_rec`); `d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous`; `d11-bnd-p2cap-exact-boundary-admit`; `d11-0x13-phase1-h-self-gt-h-promo-emancipates-and-rebinds-admit`.
- **Interpretation:** any confirmed self-update under `B_rec.owner_policy` counts, including one before `h_rec` / `h_promo`. Emancipation takes effect at `max(h_promo, H_self)`.
- **Patch:** §5.1 State 4 item 2: "... self-update confirmed at any height; State 4 starts at `max(h_rec + delay_blocks, H_self)`".

## ORIG-G20 — `assert_binding_id` semantics and precedence

- **Cite:** RUNNERS.md §4.4 lists `assert_binding_id` but does not define it.
- **Vectors:** `d7-d01-recovery-burned-assert-wrong-binding-refuse` (RECOVERY_FORBIDDEN); `d8-r2g05-non-retroactive-0x10-before-t-stays-cancelled-after-t` (RECOVERY_FORBIDDEN, which must win over GUARDIAN_TRANSFER_PENDING); `d11-0x13-assert-superseded-b1-refuse` (ORIGIN_BINDING_INVALID); `d11-0x13-phase3-0x10-cancel-assert-b2-refuse` (RECOVERY_FORBIDDEN); `bnd-recovery-cancel-at-exact-deadline-not-cancelled-and-tip-eq-deadline-promotes` (ADMIT).
- **Interpretation:** the asserted id must be the effective binding. A superseded id refuses `ORIGIN_BINDING_INVALID`. A pending or cancelled `0x0c` / `0x13` candidate, or any id while the recovery line is burned, refuses `RECOVERY_FORBIDDEN`. Anything else refuses `ORIGIN_BINDING_INVALID`. The check runs after the automaton and before the admission state.
- **Patch:** RUNNERS.md §4.4: define `assert_binding_id` with these codes and this order.

## ORIG-G21 — Unknown-preimage `0x13` that cannot satisfy the delay bound

- **Cite:** §6.1 item 2: "if `min_d > profile.voluntary_rebind_max_delay_blocks`, the unknown preimage cannot satisfy valid voluntary rebind delay bounds and is ignored".
- **Vectors:** `d14-m05-unknown-preimage-delay-over-35000-rejected` (outcome `rejected`); `d14-m05-unknown-preimage-delay-exact-35000-stalls`.
- **Interpretation:** the frame is ignored and the outcome is reported as `rejected`.
- **Patch:** "... is ignored (outcome `rejected`)".

## ORIG-G22 — Incomplete B_2 history at proposal time

- **Cite:** §6.1 item 2: "Any invalid presented `0x13` preimage or failed precondition is deterministically rejected". Step 3 defines the three-valued status only at maturity.
- **Vectors:** `d13-mk-b2-history-truncated-at-h13-incomplete` (ORIGIN_STATUS_INCOMPLETE).
- **Interpretation:** the B_2 invariance check at `h_13` is also three-valued. A truncated or unavailable B_2 history fails closed with `ORIGIN_STATUS_INCOMPLETE` instead of being rejected.
- **Patch:** §6.1 item 2: "(a precondition that cannot be evaluated because `B_2` history is incomplete fails closed `ORIGIN_STATUS_INCOMPLETE`)".

## ORIG-G23 — Scope of `historical_existence_only`

- **Cite:** SPEC-05 §4.2 step 5: "`historical_existence_only` with `h_origin <= h_anchor`". The RUNNERS.md input is not defined.
- **Vectors:** `d10-m8-historical-existence-*` (4 cases).
- **Interpretation:** the check covers:
  - the certificate (including anchor `<= eval_h` and `link.cred`);
  - declared seals created and confirmed at `<= eval_h`;
  - persisted origin closure;
  - an optional `name_binding`, whose `origin_id`, `intended_name` and `intended_owner_policy` must match (`ORIGIN_BINDING_INVALID`).

  No `0x0c` anchor, status spine, roster or automaton is evaluated. Capacity is `ward` iff `guardian_policy` is present.
- **Patch:** SPEC-05 §4.2 / RUNNERS.md: define the existence-only check as above.

## ORIG-G24 — What counts as one automaton step

- **Cite:** §6.1 item 3: "enforce a fail-closed upper bound of `MAX_AUTOMATON_STEPS = 1024`". "Step" is not defined.
- **Vectors:** `d12-mut-0x13-automaton-step-cap-incomplete` (budget 1, two transition heights -> refuse); `d13-mk-automaton-steps-exact-budget-admit` (budget 2, two heights -> admit).
- **Interpretation:** one step is one event height at which at least one transition applies (any subphase). Heights where nothing relevant happens are free.
- **Patch:** §6.1 item 3: "Each event height at which at least one transition applies consumes one step."

## ORIG-G25 — Declared `vacant_utxo` that is unknown or unconfirmed

- **Cite:** §2.1 item 4: "All seals declared in `origin/1` (... every `guardian_policy.slots[i].vacant_utxo`) MUST ... be confirmed ... and MUST match their compiled `ScriptPolicy` (`ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED` / `ORIGIN_STATUS_INCOMPLETE` otherwise)". `vacant_utxo` is a bare `Outpoint`.
- **Vectors:** none.
- **Interpretation:** a confirmed `vacant_utxo` whose script is not `both_of_2(disposer_pk, arbiter_pk)` refuses `CHAIN_SCRIPT_UNSUPPORTED`. An unknown or unconfirmed one leaves only that slot without authority (its walk never activates). The whole origin is not refused.
- **Patch:** §2.1 item 4: name the code for an unconfirmed `vacant_utxo` (proposal: slot inactive).

## ORIG-G26 — For-cause (`0x0a`) halt re-appointment bar

- **Cite:** §3.4 item 4: "(optionally carrying `0x0a` for-cause withdrawal, which bars re-appointment without a new ruling)".
- **Vectors:** none.
- **Interpretation:** not enforced. No ruling object or lifting mechanism is defined, so a halted slot can be re-appointed.
- **Patch:** define the ruling object that lifts the bar, or drop the clause.

## ORIG-G27 — Guardian record violating SL-ORIG-016 script rules

- **Cite:** §3.2 item 3: "Every Stage 1 `pending_policy` MUST compile to `guardian_slot_pending` with ... (`CHAIN_SCRIPT_UNSUPPORTED` on script/key mismatch; `GUARDIAN_INACTIVE` on delay shortfall)". The slot table says: "Any other spend ... | `contested_burned`".
- **Vectors:** none for the script case (the delay case: `d7-b15-pre-effective-0x0d-on-new-vacant-burns-slot`).
- **Interpretation:** a `0x12` / `0x0d` / `0x0e` whose record violates the policy, key or delay rules is not a valid transition. The slot is `contested_burned` (`GUARDIAN_INACTIVE` on use); the origin does not refuse `CHAIN_SCRIPT_UNSUPPORTED`.
- **Patch:** §3.2 item 3: "... the transition is invalid and the slot is `contested_burned`".

## ORIG-G28 — Unconfirmed / unattributed `roster_seal` spend

- **Cite:** §3.4 item 4: "unconfirmed `0x12`/`0x0d`/`0x0e`/`0x0f` transition spends MUST NOT transition a vacant/pending slot into `contested_burned` (they are ignored until confirmed)". §3.5 item 4: "While `roster_seal` is spent and ... not presented ... fail closed with `ORIGIN_STATUS_INCOMPLETE`".
- **Vectors:** `d7-roster-seal-absent-from-utxo-refuse` (absent from the UTXO set -> ORIGIN_STATUS_INCOMPLETE). No vector for a mempool spend.
- **Interpretation:** a mempool spend, or a spend absent from the UTXO set with an unknown spender, refuses `ORIGIN_STATUS_INCOMPLETE` for live evaluation.
- **Patch:** §3.5 item 4: "(including an unconfirmed spend of `roster_seal`)".

## ORIG-G29 — `guardian_context.ward_name` mismatch: two codes in the vectors

- **Cite:** §3.3 step 2: "`payload.guardian_context.origin_id` or `ward_name` mismatch -> **`ORIGIN_UNVERIFIED`**".
- **Vectors:** `branch-ward-gc-wrong-ward-name` (assent runner: ORIGIN_UNVERIFIED) and `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` (statement runner: GUARDIAN_QUORUM_UNMET).
- **Interpretation:** `verify_guardian_approvals` follows the spec (`ORIGIN_UNVERIFIED`). The identity-link statement verifier (`sl-identity`) checks `ward_name == issuer.name` first.
- **Patch:** SPEC-03 §3.1 / RUNNERS.md §3.2: either align the statement vector with SL-ORIG-006, or state that an identity-link whose `ward_name != issuer.name` refuses `GUARDIAN_QUORUM_UNMET` before SL-ORIG-006 runs.
