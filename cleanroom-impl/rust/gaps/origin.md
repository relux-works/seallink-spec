# SPEC gaps found while implementing `verify_origin_and_status` / `origin_status`

Scope: `spec/SPEC-04`, `vectors/RUNNERS.md §3.1 / §4.4`, `conformance/schemas/chainview.schema.json`,
checked against the 205 `origin_status` cases of `vectors/security-conformance.json` and the 7 of
`vectors/refusal-coverage-matrix.json`. Each bullet: citation, exposing vectors, what had to be
guessed, minimal spec patch. Items marked *untested* are guesses no vector constrains.

## A. Runner contract (`RUNNERS.md §4.4`)

- **OG-01 Observation gate is not part of `origin_status`.** `RUNNERS.md §4.4` only says "Calls
  `verify_origin_and_status(...)`", while `SPEC-04 §4` requires "tip is fresh under `SPEC-02`".
  Nine vectors carry a chain that fails `check_chain_observation` yet expect an origin verdict:
  `CHAIN_OBSERVATION_VOID` for `branch-recovery-bad-0x0c-tx`, `branch-recovery-bad-candidate-seq`,
  `branch-recovery-missing-next-seal`, `branch-recovery-delay-not-elapsed`,
  `bnd-recovery-cancel-at-exact-deadline-not-cancelled-and-tip-eq-deadline-promotes`,
  `d8-r2g05-non-retroactive-0x10-before-t-stays-cancelled-after-t`,
  `d8-h29-full-history-0x10-survives-later-update-admit-ward`; `CHAIN_TIP_STALE` for
  `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit`,
  `d14-b10-emancipation-majority-exact-time-boundary-admit`. Guess: the runner never applies the
  SPEC-02 §4 gate. Patch: say so in §4.4 (or repair the `observation_bracket` / tip age of those
  fixtures).
- **OG-02 `assert_binding_id` is undefined.** Derived: equal to the admitted binding -> pass; a
  binding superseded by a promotion -> `ORIGIN_BINDING_INVALID` (`d11-0x13-assert-superseded-b1-refuse`);
  anything else (cancelled, pending, unknown id, burned recovery) -> `RECOVERY_FORBIDDEN`
  (`d11-0x13-phase3-0x10-cancel-assert-b2-refuse`, `d7-d01-recovery-burned-assert-wrong-binding-refuse`,
  matrix `RECOVERY_FORBIDDEN`). It is evaluated before the State-3 check:
  `d8-r2g05-...-stays-cancelled-after-t` expects `RECOVERY_FORBIDDEN` although `t_low >= T`.
  Patch: define the option and its precedence in §4.4.
- **OG-03 `expect_recovery_outcome` / `expect_rebind_outcome` vocabularies are undefined.** Values
  seen: `promoted`, `cancelled_restored`; `promoted`, `cancelled_restored`, `rejected`,
  `aborted_b2_invalid`, `intercepted_by_0x0c`. Guessed "outcome of the most recently processed
  proposal": `d11-0x13-awaiting-activation-forbids-second-0x13` expects `rejected` although the
  first rebind was promoted; `d11-0x13-0x0c-same-block-phase4-wins-no-burn` expects `rejected`
  (not `intercepted_by_0x0c`); `d14-m05-unknown-preimage-delay-over-35000-rejected` expects
  `rejected` for an ignored unknown preimage; inert frames leave no outcome
  (`d12-h1-non-sighash-all-0x13-inert-admit`). Patch: enumerate both sets and the "last wins" rule.
- **OG-04 `historical_existence_only` is undefined.** Derived from `d10-m8-historical-existence-*`:
  origin + trusted issuer + `0x09` anchor, `binding_seal` confirmed `<= eval_h`
  (`ORIGIN_BINDING_INVALID`), `status_seal` confirmed `<= eval_h` (`ORIGIN_STATUS_INCOMPLETE`),
  static consistency of an optional `name_binding`; no `0x0c` transaction, status spine, roster,
  recovery or time rule. Guess (*untested*): the returned capacity is `ward` iff `guardian_policy`
  is present. Patch: specify the mode.
- **OG-05 `at_time` is undefined.** Guess from `d8-mk-origin-at-time-eq-majority-pending`: it
  replaces `credible_utc_interval` by the point `[at_time, at_time]` and also stands in for
  `tip_median_time_past`. Patch: define it in §4.4 / SPEC-04 §4.
- **OG-06 Bundle key names differ.** `SPEC-04 §2.1 item 1` lists `voluntary_rebinds?`; `RUNNERS.md
  §3.1` and all vectors use `voluntary_rebind_bindings`. `initial_guardian_disclosures` is
  documented as `{slot: {salt_hex}}` but vectors also carry `name_pin`. Patch: align the lists.

## B. Refusal-code mapping

- **OG-07 Authority failures map to different codes per object.** `SPEC-04 §2.1 item 6` only says
  `ORIGIN_STATUS_INCOMPLETE` "on mismatch". Vectors: stranger-signed origin -> `WIRE_SIGNATURE`
  (`stranger-signed-origin-rejected`); stranger-signed roster -> `WIRE_SIGNATURE`
  (`stranger-signed-roster-transition-rejected`); stranger-signed `capacity/1` / `end/1` ->
  `ORIGIN_STATUS_INCOMPLETE` (`stranger-signed-capacity-rejected`, `stranger-signed-end-record-rejected`);
  origin issuer name absent on chain -> `ORIGIN_UNVERIFIED` (`branch-origin-missing-issuer-name`);
  roster issuer pin mismatch -> `ORIGIN_STATUS_INCOMPLETE` (`branch-roster-missing-issuer-name`);
  wrong `genesis` on origin / binding / capacity / end -> `CHAIN_MISMATCH`
  (`branch-origin-chain-mismatch`, `d7-binding-chain-mismatch-refuse`,
  `d7-capacity-record-chain-mismatch-refuse`, `d7-end-record-chain-mismatch-refuse`), checked
  before any signature. Patch: one table "object x failure -> code" incl. check order.
- **OG-08 Witness Profile `W` on `recovery_seal`.** `SPEC-04 §6` says a `binding_seal` or
  `recovery_seal` spend violating `W` "refuses `CHAIN_TX_CONSTRUCTION`", but
  `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery` expects `recovery_burned` with the
  origin admitted. Implemented: recovery spend -> burn; `binding_seal` spend ->
  `CHAIN_TX_CONSTRUCTION` (*untested*). The vectors' witnesses are P2WPKH-shaped `[sig, pubkey]`
  even on P2WSH seals and the pubkey is unrelated to the seal policy, so only "every non-final,
  non-selector item is strict DER + `SIGHASH_ALL`" is checkable. Patch: fix the sentence and state
  the ChainView witness contract.
- **OG-09 Recovery target-lineage violations.** `SPEC-04 §6` says `ORIGIN_BINDING_INVALID` when the
  candidate's `updates[0]` is not a `NAME_FIRSTUPDATE` at `h_fu <= h_rec`; vector
  `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` expects `recovery_burned`. Implemented:
  late / non-`FIRSTUPDATE` head -> burn; wrong trailing script, missing or foreign `link.origin`,
  registration bound to another origin in `registered_bindings` -> `ORIGIN_BINDING_INVALID`
  (*untested*); missing or truncated lineage -> `ORIGIN_STATUS_INCOMPLETE`
  (`d14-b10-0x0c-candidate-name-history-missing-incomplete`). Patch: split the cases in the table.
- **OG-10 Depth scope.** `operator_min_depth` is exercised for the origin anchor, the initial
  `0x0c`, status spends and roster spends (`d7-bnd-*-min-depth-*`, `d7-bnd-status-spend-depth-*`,
  `d7-bnd-roster-spend-depth-*`). Recovery `0x0c`, `0x13`, `0x10` carry no depth rule in the
  text; implemented without a depth gate (*untested*). Slot transitions wait for depth; a shallow
  spend of an active slot ends that guardian's authority.

## C. Automaton (`SPEC-04 §6`, `§6.1`)

- **OG-11 What one "automaton step" is.** `MAX_AUTOMATON_STEPS` has no unit.
  `d12-mut-0x13-automaton-step-cap-incomplete` (`max = 1`, refuses) and
  `d13-mk-automaton-steps-exact-budget-admit` (`max = 2`, admits with a proposal at `h_13` and
  maturity + Step 3 in one block) fix: one step per distinct event height at which a transition
  is applied (capacity, emancipation, proposal, maturity, cancel, Step 3); `h_bind`, `T_offer`
  and ordinary updates are not steps; refuse when `steps > max`. Patch: define the counter.
- **OG-12 Truncated lineages.** Neither the chainview schema nor `§6.1 item 4` says what remains
  usable. Derived: updates at `height >= first_error_height` are never indexed; a lineage is
  reliable through `first_error_height - 1`; `history_truncated` without `first_error_height` is
  reliable nowhere. Completeness is required through `eval_h` for the admitted binding
  (`d12-mut-active-binding-truncated-history-incomplete`,
  `d14-b09-indexed-events-excludes-exact-first-error-height`), through `min(deadline - 1, eval_h)`
  on `B_k` for the `0x10` window (`d11-0x13-first-error-height-at-exact-deadline-isolated-admit`
  vs `...-inside-window-incomplete`, `d8-mk-0x10-truncated-old-name-incomplete`,
  `d11-mut-pending-rec-*`), and through `h_13` resp. `h_13 + D` on `B_2`
  (`d13-mk-b2-history-truncated-at-h13-incomplete`,
  `d13-h1c-b2-history-truncated-at-exact-deadline-incomplete`). Patch: state these three windows.
- **OG-13 `0x10` lockout exception.** "already completed ... emancipation strictly prior to
  `h_cancel`" is implemented as `h_emancipated < h_cancel`; only
  `d10-h6-state4-adult-can-cancel-rogue-0x0c` (749744 < 749810) covers it. Same-block behaviour is
  *untested*.
- **OG-14 Unknown-preimage `0x0c` vs a pending `0x13`.** The text only lets a *valid presented*
  `0x0c` intercept `0x13`. Implemented: any well-formed `0x0c` with a unique `both_of_2`
  continuation opens `pending_recovery` (and removes the pending `0x13`), which still ends
  `ORIGIN_STATUS_INCOMPLETE` unless cancelled (*untested*).
- **OG-15 Empty name value on `T_offer`.** `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit`
  has a `B_3` offer update whose value is a zero-length push (not a valid SealLink name value)
  and must admit. Implemented: a zero-length value carries no `link.origin`; any other value that
  fails name-value validation makes `B_2` invalid (*untested*). Patch: say whether `B_2` updates
  must carry valid name values during `[h_offer, h_13 + D]`.
- **OG-16 Expiry of the admitted binding.** `d11-bnd-b2-update-exact-expiry-gap-rejected` keeps
  `B_1` admitted although its own lineage has a 36485-block gap (749015 -> 785500), so expiry
  gaps are enforced on `B_2` only. Implemented for `0x0c` bindings: `ORIGIN_BINDING_INVALID` when
  `eval_h >= last_update + name_expiry_blocks` (*untested*); gaps inside the lineage are not
  checked. Patch: state the liveness rule for `0x0c`-bound registrations.
- **OG-17 Version field location.** `nVersion = 0x7100` of `T_offer` / `T_rebind` appears both on
  the lineage update (`version`) and on `txs[txid].version`; some updates omit it
  (`d13-h1b-...`). Implemented: every present copy must be `0x7100`, at least one must exist.

## D. Emancipation (`SPEC-04 §5.1`)

- **OG-18 Subject self-update may precede promotion.** Path B demands a "confirmed
  subject-authored `SIGHASH_ALL` self-update" without ordering;
  `d7-bnd-emancipation-handover-seq2-2-updates-autonomous` has it at 749850, before `h_rec`
  (749900). Implemented: any owner-authored update of the candidate lineage after `updates[0]`;
  emancipation height is `max(h_promo, h_self)`.
- **OG-19 "Pre-trigger guardian update" set.** Not defined which lineages contribute. Implemented:
  `intended_owner_policy`, every childhood `0x0c` owner policy, and every update of a lineage
  that was (or is) the admitted binding under guardianship, unless the update is post-trigger
  (`height >= h_cap`, or `block_time >= T`; a missing `block_time` is pre-trigger); the own
  lineage of a post-trigger recovery binding is excluded. Covered by
  `d10-l1-emancipation-missing-block-time-fail-closed`,
  `d14-b10-emancipation-cap-exact-height-boundary-admit`,
  `d14-b10-emancipation-majority-exact-time-boundary-admit`,
  `d10-m9-emancipation-0x0c-overlapping-guardian-pubkey-refuse`.

## E. Guardian slots and roster (`SPEC-04 §3.4`, `§3.5`) — not decided by `origin_status` verdicts

- **OG-20 `guardian_seal_pk` is not a field.** It is named by `§3.2 item 3` / `§3.4` but absent
  from `seallink-guardian/1`. Implemented: the non-disposer key of `active_policy`
  (`active_policy == either_of_2(that key, active_roster.disposer_pk)`).
- **OG-21 Incoming guardian assent.** `§3.4` only says the guardian "signs `seallink-assent/1`".
  Implemented: `target_id == id(guardian/1)`, `party_name == guardian.name`,
  `issued_at < expires_at <= issued_at + 72 h`, signature under the guardian's `link.grant`
  resolved at the anchor height (`0x0b`-bounded). No anchor-time freshness: the fixtures carry no
  block time for `0x12` / `0x0d` transactions.
- **OG-22 Unverifiable slot transition.** A confirmed `0x12` / `0x0d` whose record, opening or
  assent does not verify is reported as `contested_burned` ("any other spend"), and the origin
  still admits as a ward. That state is verifier-local (better material could verify later), so
  a journaled consumer must not record a permanent slot closure from it. Patch: name a separate
  non-terminal state or say so explicitly.
- **OG-23 `retain_active` / `retain_vacant` ineligibility** at `roster_eff_h` has no code;
  implemented as `ORIGIN_STATUS_INCOMPLETE` (*untested*). A `0x0e` whose transaction carries no
  input data in the snapshot is accepted without the BIP-68 / witness checks (*untested*).
- **OG-24 Historical evaluation and a journaled origin closure.** `§5.1` gives no rule; implemented:
  a durable origin closure refuses `SUBJECT_ENDED` unless the evaluation is historical at a height
  below the closure's recorded `observed_height`, in which case the status spine decides
  (*untested*; `d8-mk-origin-persisted-closure` is live).
