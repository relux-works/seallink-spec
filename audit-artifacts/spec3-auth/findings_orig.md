# Area `orig` — Origin & Guardianship state machine (`0x0c`–`0x13`), ward approvals, emancipation / end

Audited commit `5a33f31`. Run any PoC from the repo root with
`.temp/venv/bin/python audit-artifacts/spec3-auth/<file>`; exit `0` means it reproduces. All eight are
deterministic, offline, and carry positive and negative controls. Captured outputs: `repro/poc_orig_*.txt`.
Fix snippets are untested sketches.

Line numbers are in `tools/seallink_verifier.py` unless a file is named; "SPEC-04:N" means
`spec/SPEC-04-origin-and-guardianship.md` line N.

| ID | Severity | Title | PoC |
| --- | --- | --- | --- |
| ORIG-01 | HIGH | Confirmed ward or ended subject admitted as an autonomous actor | `poc_orig_01_ward_bypass_registrar_funded_link_origin.py` |
| ORIG-02 | HIGH (availability, permanent) | Old-key holder bricks the origin by corrupting a superseded lineage | `poc_orig_02_recovery_bricked_by_lineage_corruption.py` |
| ORIG-03 | MEDIUM | `SUBJECT_ENDED` / superseded binding not enforced for role issuers and approving guardians | `poc_orig_03_end_gate_skipped_for_issuers_and_guardians.py` |
| ORIG-04 | LOW | `0x10` recovery cancel honoured without chain of custody from `B_k.owner_policy` | `poc_orig_04_recovery_cancel_0x10_without_chain_of_custody.py` |
| ORIG-05 | LOW | `verify_ward_approvals` checks signer-key disjointness in Pass 2 (wrong first refusal) | `poc_orig_05_ward_approval_pass1_signer_key_order.py` |
| ORIG-06 | LOW | `0x0c` binding/recovery validation contradicts SPEC-04 §2.2 / §6, pinned by published vectors | `poc_orig_06_0x0c_binding_validation_vs_spec.py` |
| ORIG-07 | LOW | `verify_origin_and_status` first-refusal order deviates from SPEC-06 §4 step 7b | `poc_orig_07_origin_status_refusal_order.py` |
| ORIG-08 | HIGH | `0x0c` automaton loses the recovery-seal chain (added after cross-check with the parallel audit) | `poc_orig_08_recovery_seal_tracking_lost.py` |

---

## ORIG-01 (HIGH) — confirmed `0x0c` ward or ended subject acts autonomously

**Spec.**
- SPEC-04:60 — the `FIRSTUPDATE` of every `0x0c`-bound registration MUST commit `link.origin` "so cold observers
  inspecting `name_history` immediately discover ward status from block 0 … without any blind window", and
  stripping it later "MUST NOT allow a ward to bypass guardianship (`WARD_AUTONOMOUS_FORBIDDEN` /
  `ORIGIN_UNVERIFIED`)".
- SPEC-04:97-99 (`SL-ORIG-006`), SPEC-04:189 (`SUBJECT_ENDED`), `spec/SPEC-05-contracts-and-credentials.md:27`,
  `vectors/RUNNERS.md:89`.

**Code.**
- `resolve_name` l.2209-2218 skips `link.origin` on `updates[0]` unless `firstupdate_self_funded` is true.
- The only fallback is `chain.raw["registered_bindings"]` (l.2534-2536, 5820-5825, 9368-9372).
- `verify_origin_and_status` l.4007-4015 accepts the binding regardless of self-funding, so the registration is
  a valid ward binding.
- `0x0c` commits only `id(name-binding)` (`registry/opreturn-actions.json:178`), so the index cannot be derived
  from chain data. `tools/nc_rpc_adapter.py` never emits it (0 occurrences).

**Attack.** The holders of the ward name's `owner_policy` threshold use only their own name keys. Typical holders
are former guardians after majority, roster removal, slot halt or `end/1`, or an agent-ward operator.
1. Register with a registrar-funded `FIRSTUPDATE` carrying `link.origin`; the registrar confirms the `0x0c`
   binding.
2. Never write `link.origin` in an owner-authored update; publish only `link.grant = K`.
3. Sign with `K` as an ordinary name.

The statement and the assent-as-autonomous-party are both admitted, even when the verifier is handed the bundle
proving ward status. The grant path takes the same branch when the bundle is omitted (by inspection,
l.9368-9406; not exercised).

```text
POSITIVE CONTROL  verify_origin_and_status(attack chain, bundle)                      -> capacity=ward
NEGATIVE CONTROL 1 (owner-authored update preserves link.origin): statement / assent  -> ORIGIN_UNVERIFIED (no bundle) / WARD_AUTONOMOUS_FORBIDDEN (bundle)
NEGATIVE CONTROL 2 (pre-seeded registered_bindings index): statement / assent         -> ORIGIN_UNVERIFIED / WARD_AUTONOMOUS_FORBIDDEN
ATTACK  ward identity-link statement, no bundle                                       -> ADMIT
ATTACK  ward identity-link statement, bundle PROVING ward status supplied             -> ADMIT
ATTACK  ward assent as autonomous contract party (with / without bundle)              -> ADMIT
ATTACK  (subject ended) statement, stripped history, end bundle supplied              -> ADMIT   (spec: SUBJECT_ENDED)
```

**Fix.** Make every valid binding detectable from history alone, and consult a supplied bundle in the gate.
Amend SPEC-04 §2.2 item 3 to match.
```diff
# verify_origin_and_status after l.4013-4015 (same predicate for the recovery target, l.4353-4364)
+ owner_pinned = bool(b_nrec["updates"][0].get("firstupdate_self_funded", False)) or any(
+     i > 0 and self._is_owner_authored_update(u, b_nrec["updates"][i - 1])
+     and (self._parse_update_value(u, binding["name"])[0] or {}).get("link", {}).get("origin") == origin_id
+     for i, u in enumerate(b_nrec["updates"]) if u.get("confirmed_height") is not None and u["confirmed_height"] <= eval_h)
+ if not owner_pinned:
+     return None, "ORIGIN_BINDING_INVALID"
# _verify_rebound_pin l.2534: also derive hist_oid from a supplied bundle whose verified binding names this registration
```

---

## ORIG-02 (HIGH) — permanent recovery griefing via lineage corruption

**Spec.**
- SPEC-04:185 — "former guardians lose `0x10` recovery-cancel veto immediately upon entering State 3 … so a
  hostile former guardian cannot block handover recovery" (also :170).
- SPEC-04:215 — pending recovery with no valid `0x10` promotes at the deadline.
- SPEC-04:234 — "post-rebind corruption of `B_1` NEVER poisons completed `B_2`".
- `spec/SPEC-02-ledger-and-names.md:66` defines `first_error_height`; `registry/refusal-codes.json:51` marks
  `ORIGIN_STATUS_INCOMPLETE` retryable, yet here it is permanent.

**Code.**
- l.4656-4660: while a `0x0c` is pending, a truncated `B_k` lineage returns `ORIGIN_STATUS_INCOMPLETE`, ignoring
  that State-3 lockout (l.4416-4437) already voids every `0x10` the gap could hide. The automaton replays from
  `h_bind` each time, so the refusal is permanent.
- l.4338-4345 (`_try_open_0x0c`): `history_truncated` on the recovery target is tested without
  `first_error_height` scoping.
- `tools/nc_rpc_adapter.py:1014-1031`: an unparseable name output sets `history_truncated` and
  `first_error_height`.

**Attack.** One consensus-valid non-SegWit `OP_NAME_UPDATE` of a name whose key the attacker already holds.
- **(A) State 3.** The former guardian's explicit `0x10` is correctly ignored, but corrupting the old lineage
  inside the window bricks the adult's recovery — still 10k blocks later and after a second `0x0c` retry.
- **(B) Finality.** After `B_1 → B_2 → B_3` has promoted, the holder of superseded `B_2`'s keys corrupts it at any
  later height and poisons `B_3`.

```text
(A) POSITIVE post-majority recovery, no interference                       -> autonomous:id/leo-adult
    NEGATIVE former guardian broadcasts 0x10 in window (locked out)        -> autonomous:id/leo-adult
    NEGATIVE old lineage corrupted AT the deadline (isolated)              -> autonomous:id/leo-adult
    ATTACK   former guardian corrupts old lineage inside the window        -> ORIGIN_STATUS_INCOMPLETE
    ATTACK   10k blocks later, after a second 0x0c retry (still bricked)   -> ORIGIN_STATUS_INCOMPLETE
(B) POSITIVE chain of two promoted recoveries                              -> ward:id/leo-3
    NEGATIVE superseded INITIAL binding B_1 corrupted (isolated)           -> ward:id/leo-3
    ATTACK   superseded recovery binding B_2 corrupted (after B_3)         -> ORIGIN_STATUS_INCOMPLETE
```

**Fix.**
```diff
# _try_open_0x0c l.4341
-                or cand_nrec_0c.get("history_truncated", False)
+                or not self._binding_history_ok_until(cand_nrec_0c, h_r)
# automaton l.4659
-                if not self._binding_history_ok_until(nrec_pr, win_end):
+                if not self._binding_history_ok_until(nrec_pr, win_end) and not _cancel_locked_out_from(nrec_pr, pending_rec["h_start"]):
                     return None, "ORIGIN_STATUS_INCOMPLETE"
# _cancel_locked_out_from: True iff the origin is a not-yet-autonomous ward and State-3 lockout (cap height, or
# BIP-113 time >= opened_majority) already holds at max(first_error_height, h_start)
```

---

## ORIG-03 (MEDIUM) — end / superseded-binding gate skipped for issuers and guardians

**Spec.**
- SPEC-04:189 — `end/1` "refuses all future admission (`SUBJECT_ENDED`)".
- SPEC-04:215 — "`B_k` permanently superseded (`ORIGIN_BINDING_INVALID`)".
- SPEC-04:84 — "Only an `autonomous` actor MAY hold a guardianship slot."
- `vectors/RUNNERS.md:95` — for `verify_credential` / `verify_notary_act` / `verify_release`, "`SUBJECT_ENDED` and
  active binding still checked".

**Code.**
- `_verify_rebound_pin` l.2531-2536 returns ok unless the name has a `0x13` or the caller passes
  `enforce_origin_if_bound`.
- `verify_issuer_role_at_height` l.2581 and the credential name-subject gate l.5991 do not pass it;
  `verify_set_entry` l.2812-2820 and `verify_statement` l.8570-8578 do.
- `verify_ward_approvals` l.5585-5590 runs the gate only when the guardian name has voluntary rebinds.

**Attack.** Whoever holds the role key of an ended or recovered-away origin-certified name keeps using it. Same
root cause as NR-01 in `REPORT.md` (named recipients); these are different entry points.

```text
(A) issuer ended @749900; credentials anchored @750000
    NEGATIVE issuer ended — origin status / statement by same issuer        -> SUBJECT_ENDED
    ATTACK   revocable / eternal credential issued AFTER the end (with or without issuer end bundle) -> ADMIT
(B) binding B_1 superseded by promoted 0x0c recovery
    NEGATIVE origin status asserting OLD binding id                        -> ORIGIN_BINDING_INVALID
    ATTACK   revocable / eternal credential by OLD pin anchored after supersession -> ADMIT
(C) ward needs 2-of-2; guardian #1 is origin-certified and ended
    NEGATIVE guardian #1 own origin status / own statement                  -> SUBJECT_ENDED
    ATTACK   ward assent approved with the ENDED guardian's key             -> ADMIT
```

**Fix.** Historical verification survives because the gate already evaluates at `at_height`.
```diff
# l.2581
-        rb_err = self._verify_rebound_pin(nrec, issuer_pin, origin_bundle, chain, journal, at_height=eval_h_opt)
+        rb_err = self._verify_rebound_pin(nrec, issuer_pin, origin_bundle, chain, journal, at_height=eval_h_opt, enforce_origin_if_bound=True)
# l.5585-5590: drop the `if gnrec.get("_voluntary_rebinds")` guard and pass enforce_origin_if_bound=True, forbid_ward=True
```

---

## ORIG-04 (LOW) — `0x10` cancel without chain of custody

**Spec.**
- SPEC-04:202 — "the live binding `B_k`'s exact `(name, registration, owner_policy)` MAY broadcast an
  owner-authored (`SIGHASH_ALL`) … `0x10`"; a valid `0x10` "cryptographically proves the old keys are alive".
- `spec/SPEC-02-ledger-and-names.md:135-137` (`SL-LDGR-007`); `registry/opreturn-actions.json:218-226`.

**Code.**
- `_check_0x10_at_h` l.4398-4409 checks only that the `0x10` update is signed by the immediately preceding
  update's policy.
- The custody pin `exp_prev_spk_hex` is passed for `0x13` cancels (l.4585-4590) but not for `0x0c` cancels
  (l.4569).
- For origins without `guardian_policy`, `effective_binding.owner_policy` is the last self-updater
  (l.4995-5007).

**Attack.** Precondition: one owner update carries a non-`SIGHASH_ALL` signature and a third party X rewrites the
name output to its own script. X then vetoes every governed recovery and becomes the subject's effective owner.
LOW because of that precondition.

```text
POSITIVE 1 governed 0x0c recovery, nobody cancels                  -> autonomous:id/adult-2 [promoted]
POSITIVE 2 real B_1 owner (SIGHASH_ALL) 0x10 in window             -> autonomous:id/adult [cancelled_restored]
NEGATIVE   0x10 frame inside a non-SIGHASH_ALL update is inert     -> autonomous:id/adult-2 [promoted]
ATTACK     hijacker X (never B_1.owner_policy) sends 0x10          -> autonomous:id/adult [cancelled_restored]
           effective_binding.owner_policy is now the hijacker's policy: True
```

**Fix.**
```diff
# _check_0x10_at_h: anchor = 0 (updates[0]) for 0x0c bindings / T_offer index for voluntary ones;
# require compile(upds_c[anchor].owner_policy) == compile(bnd.owner_policy)
-                if not self._is_owner_authored_update(u_c, upds_c[u_idx - 1]):
+                if not all(self._is_owner_authored_update(upds_c[i], upds_c[i - 1]) for i in range(anchor + 1, u_idx + 1)):
                     continue
```

---

## ORIG-05 (LOW) — signer-key disjointness evaluated in Pass 2

**Spec.** SPEC-04:102 puts "all signing public keys … pairwise disjoint across slots → `GUARDIAN_INACTIVE`" in Pass
1, "before testing any entry's cryptographic signature or `0x0b` break status". SPEC-04:103 — "Pass-1
`GUARDIAN_INACTIVE` always takes precedence over Pass-2 `CRED_ISSUER_CLOSED`". Also
`spec/SPEC-06-grants-and-delegation.md:148`, `CONFORMANCE.md:40`.

**Code.** Pass 1 (l.5556-5596) never looks at `sigs[].pk`. The check sits at l.5631-5633, after the deferred
policy mismatch (l.5600), the `0x0b` test (l.5609-5624, which also writes a role closure when a journal is
present) and signature verification.

```text
NEGATIVE both guardians publish the SAME link.grant key and both sign with it     -> GUARDIAN_INACTIVE
DEVIATION V1 guardian #2 signs slot 2 AND forges the slot-1 entry with his own key -> WIRE_SIGNATURE      (spec: GUARDIAN_INACTIVE)
DEVIATION V2 shared link.grant key + 0x0b break on guardian #1                     -> CRED_ISSUER_CLOSED  (spec: GUARDIAN_INACTIVE)
```

**Fix.** Move the four `slot_pks` / `seen_signer_pks` lines from l.5631-5634 into the Pass 1 loop, right after
`seen_guardian_regs.add(greg)`.

---

## ORIG-06 (LOW) — `0x0c` validation vs SPEC-04 §2.2 / §6

**Spec.**
- SPEC-04:59 — `FIRSTUPDATE` "with trailing output script matching `claims.intended_owner_policy`" …
  "`ORIGIN_BINDING_INVALID` on any mismatch".
- SPEC-04:200 — target-lineage checks give "`ORIGIN_BINDING_INVALID` on violation", and "Any `binding_seal` or
  `recovery_seal` spend violating Witness Profile `W` refuses `CHAIN_TX_CONSTRUCTION`".
- SPEC-04:216 — the burn row does not list these cases.

| Input | SPEC-04 | Code | Published vector |
| --- | --- | --- | --- |
| (1) Initial binding, `FIRSTUPDATE` owner script ≠ `intended_owner_policy`, or `updates[0].op` wrong | `ORIGIN_BINDING_INVALID` | `ADMIT_WARD` (l.4007-4015; recovery path l.4346-4364 does check) | — |
| (2) Recovery target lineage violation | `ORIGIN_BINDING_INVALID` | `recovery_burned`, old `B_k` admitted (l.4353-4364) | `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` expects `ADMIT_AUTONOMOUS` |
| (3) `recovery_seal` spend violates Profile W | `CHAIN_TX_CONSTRUCTION` | `recovery_burned`, old `B_k` admitted (l.4280-4288) | `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery` expects `ADMIT_AUTONOMOUS` |
| (4) `binding_seal` spend violates Profile W | `CHAIN_TX_CONSTRUCTION` (:200) vs `ORIGIN_BINDING_INVALID` (:59) | `ORIGIN_BINDING_INVALID` (l.3995-4003) | — |

Cases (2) and (3) are fail-open, and a clean-room implementation following SPEC-04:200 fails the published
vectors. For (1), name-resolving entry points still refuse later with `NAME_OWNER_MISMATCH`.

**Fix.** Add the missing initial-binding check. For (2)–(4), either implement SPEC-04:200 and regenerate the two
`d14-b10-*` vectors, or rewrite :200 and :216 to say these defects burn recovery.
```diff
# verify_origin_and_status l.4010-4015
+        fu0 = b_nrec["updates"][0]
+        if fu0.get("op") != "NAME_FIRSTUPDATE" or sl.compile_script_policy(fu0["owner_policy"])[0] != int_spk:
+            return None, "ORIGIN_BINDING_INVALID"
```

---

## ORIG-07 (LOW) — `verify_origin_and_status` refusal order

**Spec.** `spec/SPEC-06-grants-and-delegation.md:148` — "check in strict order: `ORIGIN_UNVERIFIED`,
`ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`,
`GUARDIAN_TIME_BOUNDARY`"; `CONFORMANCE.md:40`.

**Code.** The actual order is status spine (l.4026-4124) → majority opening and time boundary (l.4126-4165) →
binding automaton (l.4606-4947) → emancipation (l.4953-4975) → roster walk (l.5363-5421).

```text
DEVIATION roster_seal spent, roster withheld + time boundary     -> GUARDIAN_TIME_BOUNDARY    (spec: ORIGIN_STATUS_INCOMPLETE)
DEVIATION capacity/1 confirmed, no handover + time boundary      -> GUARDIAN_TIME_BOUNDARY    (spec: GUARDIAN_TRANSFER_PENDING)
DEVIATION wrong majority opening + status_seal spent by unknown  -> ORIGIN_STATUS_INCOMPLETE  (spec: ORIGIN_UNVERIFIED)
```

**Fix.** Verify the majority opening before the status-spine walk, and defer the `GUARDIAN_TIME_BOUNDARY` return
(keep a `time_boundary_pending` flag) until after emancipation and the roster walk. Alternatively relax step 7b
to the implemented order.

---

## ORIG-08 (HIGH) — the `0x0c` automaton loses the recovery-seal chain

Added by the lead auditor after cross-checking against the parallel audit on
`origin/audit/draft16-spec3-auth` @ `c7d3cad`, which reported both variants first (its AUTH-01 / AUTH-02).
Independent PoC: `poc_orig_08_recovery_seal_tracking_lost.py`. It corrects item 1 of the VERIFIED list below.

**Spec.** SPEC-04:210 (recovery seal spent without a known valid spender → `ORIGIN_STATUS_INCOMPLETE`), SPEC-04:211
(withheld preimage "NEVER silently reverts to `B_k`"), SPEC-04:213-215 (confirmed valid `0x0c` → `pending_recovery`,
promotion at the deadline). SPEC-04:212 defines the successor seal of a cancelled unknown-preimage recovery only
"if unique `both_of_2` output exists"; the non-unique case is unspecified.

**Code.**
- (A) l.4614-4617: `_inspect_active_rec_seal()` runs only while `pending_rec is None`; `_add_cand` (l.4621-4623)
  schedules only heights `>= cur_h`. A spend of the new continuation seal confirmed inside a pending window is
  dropped once a `0x10` resolves that window.
- (B) l.4297-4307: unknown preimage and `len(cont_vouts) != 1` → `active_recovery_seal = None`, no error.

```text
(A) second 0x0c spends the continuation seal while the first is still pending
  [ok ] control: 2nd 0x0c AFTER the 1st was cancelled (sequential)                   -> ward:id/leo-3
  [VULN] ATTACK : 2nd 0x0c inside the window, old-key holder then sends 0x10         -> ward:id/child-leo   active_recovery_seal=613fa718…:0 spent_on_chain=True
  [VULN] ATTACK : ... and a 3rd 0x0c 480 blocks later is ignored too (permanent)     -> ward:id/child-leo   active_recovery_seal=613fa718…:0 spent_on_chain=True
(B) unknown-preimage 0x0c whose tx has two outputs paying the recovery script
  [ok ] control: full bundle, 2 matching outputs                                     -> ward:id/leo-3
  [ok ] control: preimages withheld, 1 continuation output (fails closed)            -> ORIGIN_STATUS_INCOMPLETE
  [VULN] ATTACK : preimages withheld, 2 matching outputs                             -> ward:id/child-leo   active_recovery_seal=None
```

**Impact.** The old binding (lost or stolen keys) stays the admitted active binding. In (A) governed recovery is
gone for good: the verifier watches an outpoint that is already spent, so no later `0x0c` is ever seen. In (B) the
verdict depends on what the presenter withholds.

**Fix (sketch, untested).** (A) After a cancel or promotion, inspect the resulting live seal from the height it was
created (not from `cur_h`); a confirmed spend opens the next proposal or returns `ORIGIN_STATUS_INCOMPLETE`.
(B) Unknown preimage with a non-unique continuation output → `ORIGIN_STATUS_INCOMPLETE`; add that row to SPEC-04 §6.

---

## VERIFIED — NO EXPLOIT FOUND

"Dynamic" means exercised with scratch mutations against the real verifier; "review" means code read against
the rule.

1. **Unknown-preimage `0x0c` / continuation-seal hijack — single recovery with one continuation output only**
   (dynamic + review). A withheld preimage gives `ORIGIN_STATUS_INCOMPLETE` inside and after the window. Owner
   `0x10(H)` restores `B_k` and keeps the seal at `(T_rec, 0)`. Only disposer + arbiter can plant a `0x0c`.
   **Corrected:** the earlier wording ("the continuation seal is always the `both_of_2` output of `T_rec`") was
   too broad. Overlapping recoveries and recovery transactions with two matching outputs were not exercised and
   do break — see ORIG-08.
2. **`0x10` window boundaries** (dynamic). Ignored at `h_rec − 1`; cancels at `h_rec` and `h_rec + D − 1`; ignored
   at `h_rec + D` and later. `at_height` in `[h_rec, h_rec + D)` gives `RECOVERY_FORBIDDEN`. A wrong commitment
   or a non-`SIGHASH_ALL` carrier is inert.
3. **State-3 lockout of an explicit `0x10`** (dynamic) — holds; this is PoC 02's negative control.
4. **Presenter-supplied bundle members** (dynamic + review). A tampered origin gives `WIRE_SIGNATURE`; a foreign
   anchor txid `ORIGIN_UNVERIFIED`; a wrong or withheld majority opening `ORIGIN_UNVERIFIED` /
   `ORIGIN_STATUS_INCOMPLETE`. A withheld guardian record, assent or disclosure burns the slot; withheld
   capacity/end/roster records or recovery/rebind preimages give `ORIGIN_STATUS_INCOMPLETE`.
5. **`invalid_rec_preimages` malleability** (review). `object_id` and wire validity are both functions of the same
   JCS bytes, so no wire-invalid twin with the committed id exists.
6. **Trust anchoring** (dynamic). Pins are compared on name, registration and canonical `owner_policy`; any
   mismatch or an empty pin list gives `ORIGIN_UNVERIFIED`.
7. **Cross-origin substitution** (review). `_pick_origin_bundle_for_oid` requires an id match, and statement/grant
   paths also require `effective_binding` to equal the issuer `NamePin`.
8. **SLNK framing** (dynamic). Two frames, non-zero value, or reserved `0x06` on the recovery spend are treated as
   malformed; an `SLSC` sibling is ignored; per-action locators match the registry.
9. **Stage-2 `0x0e` CSV branch** (dynamic, 15 mutations of vector `bnd-guardian-pending-exact-csv-delay-admit`).
   Fourteen mutations refuse `GUARDIAN_INACTIVE`: bad sequence bits, early confirmation, veto-branch masquerade,
   witness shape, sighash, commitment, `vout 0` script, scriptSig. The fifteenth, a `0x80` selector, is correctly
   treated as FALSE and admitted.
10. **Guardian quorum** (dynamic + review). Duplicate slots fail at the wire step; duplicate guardian registrations
    and stale revisions are refused. Approvals are domain-separated by payload (including `guardian_context`),
    slot and name. `derive_guardian_event_class` never downgrades.
11. **Roster `0x0f`** (review + published vectors). Needs the roster-seal spend, issuer signature at anchor height,
    `prev_revision + 1` and the delay floor; `retain_*` is forbidden on key rotation; the old revision is halted
    after `roster_eff_h`.
12. **Emancipation without handover / forged emancipation** (review + dynamic control). Majority alone or
    `capacity/1` without handover gives `GUARDIAN_TRANSFER_PENDING`. State 4 needs authority-signed `capacity/1`
    plus owner-authored transfer plus subject self-update, or a post-trigger `0x0c` plus self-update, with key
    disjointness.
13. **Forged / early / unauthorised `end/1`** (review + dynamic). Needs the status-seal spend, exact
    `status_prev_outpoint`, the exact authority pin and `link.cred` at spend height; a withheld record gives
    `ORIGIN_STATUS_INCOMPLETE`.
14. **`0x13` automaton** (dynamic on `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit` + review). No
    consent spend is rejected; a withheld preimage gives `ORIGIN_STATUS_INCOMPLETE`; the window is exact; it
    requires autonomy and the full owner-authored chain; `0x13` cancels are custody-pinned.
15. **`evaluate_seal` / `evaluate_single_use_seal` / `_extract_single_use_branch` / `_tx_satisfies_witness_w`**
    (review) — consistent with SPEC-02 §6.1–§6.2 (the cross-feature closure issue NR-03 in `REPORT.md` is in the
    callers, not in these helpers).

## UNCONFIRMED / needs triage (no PoC files)

- **U1 — `verify_assent` trusts caller-supplied `(anchor_height, anchor_time)`.** Reproduced in scratch: after
  majority, a live call returns `GUARDIAN_TRANSFER_PENDING`, but passing a pre-majority `anchor_time` returns
  `ADMIT`. With `anchor_time` alone, the on-chain binding requirement at l.5753 is skipped. `admit_and_reserve`
  derives both from the confirmed `0x07` anchor (l.9525-9552), so this is exploitable only if an integrator or a
  `RUNNERS.md` §4.4 runner forwards presenter hints.
- **U2 — Wards as role issuers.** A ward's `link.cred` issues credentials autonomously (PoC 03 (B) positive
  control). `SL-ORIG-006` and `RUNNERS.md:95` do not clearly forbid it; design question.
- **U3 — Ward (not ended) guardian.** Same root cause as ORIG-03 (C); not exercised.
- **U4 — `_verify_guardian_incoming_assent`.** No `0x0b` check on the incoming guardian's key at `h_app` and no
  freshness check; not exercised, and it needs institutional co-signature anyway.
- **U5 — Roster records.** Duplicate `new_vacant_vout`, or one equal to `next_roster_vout`, is not rejected by
  `check_guardian_policy_consistency`. Institution-authored input; not exercised.
- **U6 — Historical lookups without `at_time`.** These use the tip clock for the majority cutoff. This can only
  cause false refusals; not exercised.
