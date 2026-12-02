# SealLink `v1.0.0-draft.18` — Targeted Adversarial Security Re-Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Ref:** `main` @ `4522c4baa63ca309034258e32f49db1fb4e2ef15` (tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee`)
- **Audit Branch:** `audit/draft18-targeted-security`
- **Artifacts Directory:** `audit-artifacts/draft18-targeted-security/`
- **PoC Suite Execution:** `11 / 11` runnable PoCs verified (`exit 0`, positive + negative controls against unmodified `4522c4b`) via `./audit-artifacts/draft18-targeted-security/run_all.sh` (logs in `logs/run_all.log`)
- **Note on Wire / Schema Impact:** All 11 confirmed findings are verifier / cold-observer implementation bugs. **Zero wire-format or Draft 2020-12 schema breaking changes are required** to remediate them before freezing `v1.0.0-rc1`.

---

## Executive Verdict: **NO-GO for freezing `v1.0.0-rc1`**

**Do NOT freeze `v1.0.0-rc1` on `4522c4baa63ca309034258e32f49db1fb4e2ef15`.**

While `v1.0.0-draft.18` closed the large majority of `draft.17` findings cleanly — including `FencedJournal` symmetric BIP-340 commitments (`D18-DEC-1`), `B-02` (`0x0c` trailing-space preimage), `B-03` (`halt_pending` guardian depth), `H-01` (`0x13` `T_offer` consent spend), `H-08` (FIDO2/WebAuthn + CBOR Tag 2/3 + SSRF), `H-11` (`removed_sets`), `H-14` (depth-2 `parent_row_caps`), `H-15` / `D18-DEC-6` (`migration` `label` + `stage` `dest_executor`), `H-16` (`verify_termination` witness branch), `D18-DEC-5` (Tier-2 SPV Page-1 bridge & closed `NameValue`), and CI/site publishing hardening — this adversarial re-audit reproduced **11 concrete vulnerabilities** (**3 BLOCKER, 4 HIGH, 3 MEDIUM, 1 LOW**), including second-order regressions in `D18-DEC-2`, `D18-DEC-3`, `D18-DEC-4`, `D18-DEC-7B`, and incomplete closures of `R17-1 B-01`, `R17-1 B-04`, `H-12`, `M-01`, and `M-02`.

| Severity | Count | IDs | Summary |
| --- | :---: | --- | --- |
| **BLOCKER** | **3** | `D18-AUD-B01`, `D18-AUD-B02`, `D18-AUD-B03` | Chained `B_2 -> B_3` `0x13` split-brain & garbage `B_2` laundering; cross-handover `0x14` jump-reorg equivocation bypass (`is_head=False`); cold-observer `max_hint_names` silent drop + `unknown_unspent_spk` split-brain resurrecting superseded `B_1`. |
| **HIGH** | **4** | `D18-AUD-H01`, `D18-AUD-H02`, `D18-AUD-H03`, `D18-AUD-H04` | `0x02` same-block & non-Profile-`W` funding ancestry bypass; honest `0x14` RBF wipes `checkpoints_peaks[]` (admitting forged `checkpoints_root`); 65th+ handover & `seq > max_total_0x14_steps` fraud immunization; `ColdNamecoinObserver._find_spender_cold` mempool RBF race -> permanent `SEAL_SPENT` closure. |
| **MEDIUM** | **3** | `D18-AUD-M01`, `D18-AUD-M02`, `D18-AUD-M03` | Inverted-window assent (`expires_at <= issued_at`) admitted in `verify_assent` + missing 72h TTL in `verify_migration`; raw JCS `bytes` dropped in `origin_bundle` (`guardian_records`, `guardian_assents`, `roster_records`); pre-auth `manifest-head` journal writes on `REFUSE` in `verify_cert_entry_proof` & `verify_member_entry_proof`. |
| **LOW** | **1** | `D18-AUD-L01` | `verify_origin_and_status` swallows forward-only `0x15..0x1f` on `updates[0]` (`NAME_FIRSTUPDATE`) & `_verify_rebound_pin` omits `origin_bundles_by_oid`. |

---

## `draft.17` Closure & `D18-DEC-1..7` Verification Matrix

| Prior Item / Decision | Status in `draft.18` (`4522c4b`) | Evidence / Notes |
| --- | --- | --- |
| `R17-1 B-01` / `D18-DEC-2` (Withheld/corrupted `B_2` + chained `B_2 -> B_3`, cold `0x13` discovery) | **REGRESSED / INCOMPLETE** | Single-hop withheld `B_2` (`RECOVERY_FORBIDDEN` + `awaiting_activation`) held up, **but** chained `B_2 -> B_3` splits verifiers & launders garbage `cand_id_B2` (**`D18-AUD-B01`**), and cold-observer `max_hint_names` padding + `unknown_unspent_spk` resurrect superseded `B_1` (**`D18-AUD-B03`**). |
| `R17-1 B-02` (Trailing-space `0x0c` preimage poisoning) | **CLOSED — VERIFIED** | `seallink_verifier.py:5080-5095` re-encodes via `_verify_object_wire` + JCS. |
| `R17-1 B-03` (Revoked guardian `halt_pending` depths `0..operator_min_depth-1`) | **CLOSED — VERIFIED** | `seallink_verifier.py:6481-6490` keeps slot `halt_pending` (neither `active`, `contested_burned`, nor `SEAL_SPENT`). |
| `R17-1 B-04` (Cross-handover `0x14` equivocation when `is_head=False`) | **INCOMPLETE** | Same-`seq` & `seq == max_seq + 1` moved out of `if is_head:`, **but** reorg-jump `ex_head_orphaned and seq > max_seq` remained inside `if journal is not None and is_head:` (**`D18-AUD-B02`**). |
| `R17-1 B-05` / `D18-DEC-1` (`FencedJournal` symmetric BIP-340 commitments, write-ahead staging vs CAS, `session_token_map`) | **CLOSED — VERIFIED** | `seallink_ref.py:164-183`, `seallink_verifier.py:750-1310` held up cleanly. |
| `D18-DEC-3` (`checkpoints_peaks[]`, unlimited stateful handovers, `cumulative_entries_count`) | **REGRESSED** | Honest same-`seq` RBF wipes `checkpoints_peaks` to `[]`, allowing forged `checkpoints_root` (**`D18-AUD-H02`**); 65th+ handover & `seq > max_total_0x14_steps` immunize logs against `verify_log_fraud` (**`D18-AUD-H03`**). |
| `D18-DEC-4` (Strict confirmed funding ancestry `ph_i < a_h`) | **REGRESSED** | `0x02` `is_batch_sib_linkage` heuristic lets any same-block change output `F:vout>=1` (even backed by non-Profile-`W` legacy tx) bypass `ph_i < a_h` (**`D18-AUD-H01`**). |
| `D18-DEC-5` (Closed `NameValue` + Tier-2 SPV Page-1 bridge & `registration_height`) | **CLOSED — VERIFIED** | `schemas/name-value.schema.json` closed; `seallink_verifier.py:9584-9950` held up cleanly. |
| `D18-DEC-6` / `H-15` (`verify_migration` `stage` `dest_executor` + mandatory `label`) | **CLOSED — VERIFIED** | `label` & `stage` `dest_executor` enforced; separate `SPEC-05 §2.2` 72h TTL omission on `holder_assent` noted in **`D18-AUD-M01`**. |
| `D18-DEC-7B` (`MTP(11)` + `block_time_lag_slack_seconds`) | **REGRESSED** | Adding 7200s slack in `verify_assent:6895-6902` broke implicit `issued_at < expires_at`, admitting inverted-window assents (**`D18-AUD-M01`**). |
| `H-01` (Unconsented `0x13` without `T_offer` spend) | **CLOSED — VERIFIED** | `seallink_verifier.py:5559-5579` enforces confirmed `b2_spk_13` spend under Witness Profile `W`. |
| `H-04`, `H-05`, `H-06`, `H-07`, `M-04` (`0x14` predecessor `denials_root`, `heartbeat_max_blocks`, `NAME_WRITER_UNVERIFIED`, shared-ancestry `_step_budget`, Mode 3 `seq_ib`) | **CLOSED — VERIFIED** | All 5 held up (`seallink_verifier.py:7482-8800`); long-log `verify_log_fraud` `ex_head=None` budget gap tracked separately in **`D18-AUD-H03`**. |
| `H-08` (FIDO2 `allowed_fido2_origins` + `expected_hosts`, CBOR Tag 2/3, `clientDataJSON`, SSRF `nostr:`/SIIT/`magnet:`/`sftp://`, strict `wit[:-1]`) | **CLOSED — VERIFIED** | `seallink_ref.py:1270-1740`, `2940-3015`, `4312-4610`, `registry/locator-schemes.json` held up cleanly. |
| `H-11` (`removed_sets` monotonicity across multi-branch reorgs) | **CLOSED — VERIFIED** | `seallink_verifier.py:1140-1210`, `3440-3555`. |
| `H-12` (Post-auth `manifest-head` writes) | **INCOMPLETE** | 7 main entrypoints fixed, **but** `verify_cert_entry_proof:10302` & `verify_member_entry_proof:10366` still write `manifest-head` before auth/match (**`D18-AUD-M03`**). |
| `H-14` (Depth-2 `parent_row_caps` narrowing + bearer/session R8.5) | **CLOSED — VERIFIED** | `seallink_verifier.py:11598-12148`, `12858-13400`. |
| `H-16` (`verify_termination` confirmed `c_seal` / witness branch / pubkey-disjoint arbiter) | **CLOSED — VERIFIED** | `seallink_verifier.py:10110-10285`, `seallink_ref.py:2295-2313`. |
| `H-18` (`unknown_unspent_spk` hiding `0x0b`) | **CLOSED — VERIFIED** | `seallink_verifier.py:2669-2674` refuses `NAME_HISTORY_UNAVAILABLE` on `slnk_u is not None or bad_u`. |
| `M-01` (Raw `bytes` in `origin_bundle`) | **INCOMPLETE** | Fixed on top-level/binding/capacity records, **but** `roster_records`, `guardian_records`, `guardian_assents` still filter `isinstance(..., dict)` only (**`D18-AUD-M02`**). |
| `M-02` (Forward-only `0x15..0x1f` swallowed) | **INCOMPLETE (edge case)** | Fixed for `updates[1:]`, **but** `_get_indexed_events:5459` skips `updates[0]` on `first_only` `firstupdate_self_funded` names (**`D18-AUD-L01`**). |
| `ColdNamecoinObserver` (`_find_spender_cold` RBF race, stop-coin `delegate.groups[].ranges`, `pre_effect_recheck`, `credible_utc_interval`) | **REGRESSED / PARTIAL** | Stop-coin ranges, `pre_effect_recheck` `blocks`, and `credible_utc_interval` default held up; `_find_spender_cold` mempool RBF race produces false `SEAL_SPENT` (**`D18-AUD-H04`**) and Step 4b `max_hint_names` silently drops `0x13` `b2_nm` (**`D18-AUD-B03`**). |
| CI / Release / Deploy workflows, `build_site.py`, `mutation_audit.py` | **CLOSED — VERIFIED** | Hash-pinned CI deps, `origin/main` signer/script staging, `_render_inline` XSS sanitization, archive tag verification, and 4-mode AST mutation floor held up cleanly. |

---

## Detailed Findings

---

### 1. [`D18-AUD-B01`] **BLOCKER** — Chained `0x13` (`B_1 -> B_2 -> B_3`) Split-Brain & Garbage `cand_id_B2` Laundering

- **Severity:** **BLOCKER**
- **Affected Files:**
  - `tools/seallink_verifier.py:5844-5887` (Phase 1 `0x13` maturity promotion)
  - `tools/seallink_verifier.py:5979-5986` (Phase 4 `0x13` precondition gate)
  - `tools/seallink_verifier.py:4527-4542` (`_validate_voluntary_rebind_tx` skips `active_binding` checks when `active_binding is None`)
- **Spec / Audit Ref:** `SPEC-04 §6.1`, `R17-1 B-01`, `D18-DEC-2`
- **PoC:** [`poc_01_b2_b3_chained_rebind_split_brain.py`](poc_01_b2_b3_chained_rebind_split_brain.py) (`exit 0`, log: [`logs/poc_01_b2_b3_chained_rebind_split_brain.log`](logs/poc_01_b2_b3_chained_rebind_split_brain.log))

#### Root Cause
When `B_1 -> B_2` (`0x13`) matures at `H = h_13 + D` in Phase 1:
- If `B_2` JSON is **not supplied** in `origin_bundle` (`cand_off is None`), lines `5845-5847` set `active_binding = None` and `active_binding_invalid = False`.
- If `B_2` JSON **is supplied** and fails off-chain validation (e.g., wrong `origin_id`, wrong `seq`, wrong `consent_outpoint`, or schema-invalid preimage matching `cand_id_B2`), lines `5847`/`5885-5886` set `active_binding = None` and **`active_binding_invalid = True`**.

Once `B_2` performs on-chain Step-3 activation (`_check_b2_step3_activated_onchain` clears `awaiting_activation = False`), a subsequent `B_2 -> B_3` (`0x13`) transition checks Phase 4 `precond_ok` at lines `5979-5986`:
```python
precond_ok = (
    not started_0x0c_at_h
    and pending_rec is None
    and pending_reb is None
    and is_autonomous
    and not awaiting_activation
    and not active_binding_invalid   # <-- TRUE when B_2 JSON was withheld, FALSE when invalid B_2 JSON was supplied!
)
```
Because `active_binding is not None` is **not required** (and `_validate_voluntary_rebind_tx:4528,4538` bypasses `active_binding` checks when `active_binding is None`), `B_2 -> B_3` opens and matures cleanly to `active_binding = B_3, active_binding_invalid = False` on Verifier A (which wasn't shown `B_2` JSON), while Verifier B (shown the invalid `B_2` JSON matching `cand_id_B2`) **rejects `B_2 -> B_3` at line 5985** and permanently refuses **`ORIGIN_BINDING_INVALID`**.

#### Impact
1. **Protocol-Breaking Consensus Split-Brain:** Two conformant verifiers reading the exact same Namecoin chain reach opposite verdicts (**`ADMIT id/b3`** vs **`REFUSE ORIGIN_BINDING_INVALID`**) controlled solely by whether an untrusted presenter includes or withholds `B_2` JSON.
2. **Unverified / Garbage Binding Laundering:** Even when `cand_id_B2` is 32 arbitrary random bytes (no valid `seallink-name-binding/1` for `B_2` ever existed), chaining `B_1 -> B_2 (Step 3) -> B_3 (Step 3)` launders the unverified hop into an admitted `B_3`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_01_b2_b3_chained_rebind_split_brain.py`)
```text
[POS-1A] Verifier A (B_2 JSON withheld, only B_1+B_3): err=None, active_name=id/b3
[POS-1B] Verifier B (invalid B_2 JSON supplied):       err='ORIGIN_BINDING_INVALID', active_name=None
[POS-2]  Garbage 32B cand_id_B2 (no B_2 ever existed) laundered to B_3: err=None, active_name=id/b3
[NEG-1]  At H=749180 (before B_2->B_3): without B_2 -> 'ORIGIN_STATUS_INCOMPLETE'; with invalid B_2 -> 'ORIGIN_BINDING_INVALID'
[NEG-2]  Valid B_1 -> B_2 -> B_3 with full chain: err=None, active_name=id/b3
SUCCESS: PoC 01 reproduced split-brain AND garbage B_2 laundering on draft.18.
```

#### Minimal Surgical Fix
Keep the on-chain automaton 100% independent of off-chain `B_2` JSON availability by **never branching `precond_ok` on `active_binding_invalid`**, AND track a latch `saw_unverified_binding_hop` / `saw_invalid_binding_hop` so final verdict evaluation ALWAYS requires every traversed voluntary-rebind hop to have a valid off-chain `seallink-name-binding/1` JSON (or fail closed `ORIGIN_STATUS_INCOMPLETE` if missing / `ORIGIN_BINDING_INVALID` if invalid):
```diff
--- a/tools/seallink_verifier.py
+++ b/tools/seallink_verifier.py
@@ -5844,10 +5844,12 @@
                     cand_off = rec_by_id.get(cand_id_rb)
                     if cand_off is None:
                         active_binding = None
                         active_binding_invalid = cand_id_rb in invalid_rec_preimages
+                        if active_binding_invalid:
+                            ever_invalid_binding_hop = True
+                        else:
+                            ever_missing_binding_hop = True
                     else:
                         ...
                         if off_match:
                             active_binding = cand_off
                             active_binding_invalid = False
                         else:
                             active_binding = None
                             active_binding_invalid = True
+                            ever_invalid_binding_hop = True
@@ -5981,7 +5983,6 @@
                     and pending_rec is None
                     and pending_reb is None
                     and is_autonomous
                     and not awaiting_activation
-                    and not active_binding_invalid
                 )
```
And at final status return (around line `6105`), fail closed `ORIGIN_BINDING_INVALID` if `ever_invalid_binding_hop` and `ORIGIN_STATUS_INCOMPLETE` if `ever_missing_binding_hop` (unless a subsequent valid `0x0c` recovery explicitly reset the spine to a verified `0x0c` binding). That guarantees identical on-chain transitions across all verifiers AND forbids laundering unverified/invalid intermediate bindings.

---

### 2. [`D18-AUD-B02`] **BLOCKER** — Cross-Handover Jump-Reorg `0x14` Equivocation Bypass (`is_head=False`)

- **Severity:** **BLOCKER**
- **Affected Files:**
  - `tools/seallink_verifier.py:7618-7628` (`_authenticate_predecessor_chain` calls `verify_log_checkpoint(..., is_head=False)`)
  - `tools/seallink_verifier.py:8166-8271` (`verify_log_checkpoint` reorg-jump equivocation branch trapped inside `if journal is not None and is_head:`)
- **Spec / Audit Ref:** `SPEC-05 §6`, `R17-1 B-04`
- **PoC:** [`poc_02_0x14_jump_reorg_handover_equivocation.py`](poc_02_0x14_jump_reorg_handover_equivocation.py) (`exit 0`, log: [`logs/poc_02_0x14_jump_reorg_handover_equivocation.log`](logs/poc_02_0x14_jump_reorg_handover_equivocation.log))

#### Root Cause
To close `R17-1 B-04`, `draft.18` moved the `p["seq"] == ex_head["max_seq"]` and `not ex_head_orphaned and p["seq"] == ex_head["max_seq"] + 1` journal checks out of `if journal is not None and is_head:` (lines `8168-8207`). However, the **reorg-jump equivocation check** (`if ex_head_orphaned and p["seq"] > ex_head["max_seq"]:`, lines `8216-8271`) was left inside `if journal is not None and is_head:` (line `8209`).

When a malicious operator:
1. Publishes `L_0 seq = 2` (`SID_2_A`, confirmed in block `B_old`), which the verifier persists in `FencedJournal`.
2. Reorgs `B_old` (`ex_head_orphaned = True`), mines equivocating `L_0 seq = 2` (`SID_2_B != SID_2_A`, rewriting `batch_root` / `denials_root`), immediately mines `L_0 seq = 3` (`terminal = True`, `handover_next_policy`), and mines `L_1 seq = 1` (`predecessor_log_id = L_0`).
3. Presents `L_1 seq = 1` with `predecessor_chain = [L_0 seq = 3]` to `verify_log_checkpoint(..., journal=j, is_head=True)`:

`_authenticate_predecessor_chain` verifies `L_0 seq = 3` with `is_head = False` (line `7623`). Lines `8168-8207` do nothing (`seq = 3 > max_seq = 2` and `ex_head_orphaned = True`), and line `8209` (`if journal is not None and is_head:`) is skipped entirely. **`verify_log_checkpoint` returns `ADMIT` and persists `L_1` with zero `LOG_COMPROMISED` closure on `L_0`.**

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_02_0x14_jump_reorg_handover_equivocation.py`)
```text
[POS] Cross-handover jump-reorg equivocation (L_1 with pred=[L_0 seq=3]): verdict=ADMIT, refusal=None, L_0_closure=None
[NEG-1] Direct L_0 seq=3 (is_head=True, no reorg proof): verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[NEG-2] Direct L_0 seq=3 (is_head=True, with reorg proof of SID_2_B): verdict=REFUSE, refusal=LOG_COMPROMISED, L_0_closure_written=True
SUCCESS: PoC 02 reproduced cross-handover jump-reorg equivocation bypass on draft.18.
```

#### Minimal Surgical Fix
Move the `if ex_head_orphaned and p["seq"] > ex_head["max_seq"]:` reorg-jump verification block (lines `8216-8271`) **out of `if journal is not None and is_head:`** into the unconditional `if journal is not None and ex_head is not None:` block at line `8168` (keeping only `need_persist` / `journal.append("log-head", ...)` gated by `if is_head:`), and allow optional per-hop `reorg_prev_*` witnesses inside `predecessor_chain[]` entries so honest reorg-then-handover can still prove `rp_sid == ex_state_id` while any missing or equivocating reorg-jump handover fails closed (`CHAIN_FRAME_INVALID` / `LOG_COMPROMISED`).

---

### 3. [`D18-AUD-B03`] **BLOCKER** — Cold-Observer `0x13` Silent Drop (`max_hint_names` Padding) & `unknown_unspent_spk` Split-Brain Resurrecting Superseded `B_1`

- **Severity:** **BLOCKER**
- **Affected Files:**
  - `tools/nc_rpc_adapter.py:1895-1903` (Step 4b `len(name_regs_view) >= max_hint_names: break` silently skips `b2_nm` with `node_reachable = True`)
  - `tools/seallink_verifier.py:5519-5521` (`b2_nrec is None` returns `(None, False)` -> `rejected` instead of `incomplete`)
  - `tools/seallink_verifier.py:5532-5535`, `4633-4638` (`sl.compile_script_policy({"kind": "unknown_unspent_spk", ...})` raises `ValueError`, caught and returned as `(None, False)` -> `rejected`)
- **Spec / Audit Ref:** `SPEC-04 §6.1`, `D18-DEC-2`
- **PoC:** [`poc_03_cold_observer_0x13_truncation_and_unknown_spk.py`](poc_03_cold_observer_0x13_truncation_and_unknown_spk.py) (`exit 0`, log: [`logs/poc_03_cold_observer_0x13_truncation_and_unknown_spk.log`](logs/poc_03_cold_observer_0x13_truncation_and_unknown_spk.log))

#### Root Cause
Two distinct defects allow a confirmed, consented, matured 80-byte `0x13 VOLUNTARY_REBIND` (`id/b1 -> id/b2`) to be silently classified as `rejected`, **resurrecting superseded `id/b1` as `ADMIT` active**:
1. **Untrusted `wire_objects` Hint-Padding (`nc_rpc_adapter.py:1896` + `seallink_verifier.py:5520`):** An attacker who still holds superseded `id/b1`'s key (e.g., the very compromised key Alice rotated away from!) posts a `NAME_UPDATE` on `id/b1` writing `{"link":{"origin":oid}}` and attaches 62 dummy names in `wire_objects`. `ColdNamecoinObserver.build_chain_view` fills `name_regs_view` to `64 == max_hint_names`, hits `if len(name_regs_view) >= max_hint_names: break` in Step 4b, **omits `id/b2` while reporting `node_reachable = True`**, and `Tier1Verifier._validate_0x13_onchain:5520` sees `b2_nrec is None` and returns `(None, False)` (`rejected` instead of `ORIGIN_STATUS_INCOMPLETE`), **returning `ADMIT` with superseded `id/b1` active**.
2. **`unknown_unspent_spk` Split-Brain (`seallink_verifier.py:5532-5535`):** When `id/b2` updated its owner key and off-chain `B_2` JSON is withheld, `ColdNamecoinObserver` emits `{"kind": "unknown_unspent_spk", "spk_hex": "<raw_spk>"}` on `id/b2`'s unspent tip output. `_validate_0x13_onchain:5532` calls `sl.compile_script_policy(b2_upds[-1]["owner_policy"])`, which raises `ValueError` on `unknown_unspent_spk` even though the exact `spk_hex` is already in the dict! Line `5534` catches `ValueError` and returns `(None, False)` (`rejected`), silently keeping superseded `id/b1` active while any verifier holding `B_2` JSON transitions to `id/b2` (direct split-brain!).

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_03_cold_observer_0x13_truncation_and_unknown_spk.py`)
```text
[POS-A] Padded wire_objects (62 dummy names): id/b2_in_view=False, node_reachable=True, err=None, active_name=id/b1
[NEG-A] Clean wire_objects (no dummy padding): id/b2_in_view=True, err='ORIGIN_STATUS_INCOMPLETE', active_name=None
[POS-B] Cold view with unknown_unspent_spk on B_2 tip: err=None, active_name=id/b1
[NEG-B] Resolved view with concrete B_2 owner_policy:  err='ORIGIN_STATUS_INCOMPLETE', active_name=None
SUCCESS: PoC 03 reproduced BOTH cold-observer 0x13 silent-drop / split-brain bugs on draft.18.
```

#### Minimal Surgical Fix
1. In `tools/nc_rpc_adapter.py:1895-1903`: give on-chain Step-4b `0x13` discovery a **dedicated budget** independent of untrusted `wire_objects` hint count (e.g., `rebind_discovered_count < 64`), and if Step-4b truncation OR `_get_raw_tx(b2_tid)` RPC failure occurs, set `utxo_rpc_failed = True` so `node_reachable` fails closed (`False`).
2. In `tools/seallink_verifier.py:5519-5535` (and `4633-4636`):
   - Extract `spk_hex` directly from `{"kind": "unknown_unspent_spk", "spk_hex": ...}` via a shared helper `_owner_policy_spk_hex(pol)` instead of letting `compile_script_policy` raise `ValueError`.
   - When `b2_nrec is None` in `_validate_0x13_onchain:5520`, verify whether `dec_13["b2_reg_txid"]` is absent from `chain.txs` / `chain.names` (unobserved!) and fail closed `(None, True)` (`ORIGIN_STATUS_INCOMPLETE`) whenever the observer did not prove `b2_reg` is non-existent/invalid.

---

### 4. [`D18-AUD-H01`] **HIGH** — Same-Block & Non-Profile-`W` Funding Ancestry Bypass on `0x02` Batch Issuance Anchors

- **Severity:** **HIGH**
- **Affected Files:** `tools/seallink_verifier.py:12808-12824` (`_verify_issuance_anchor_live`)
- **Spec / Audit Ref:** `SPEC-02 §5.1`, `D18-DEC-4`
- **PoC:** [`poc_04_0x02_batch_same_block_funding_bypass.py`](poc_04_0x02_batch_same_block_funding_bypass.py) (`exit 0`, log: [`logs/poc_04_0x02_batch_same_block_funding_bypass.log`](logs/poc_04_0x02_batch_same_block_funding_bypass.log))

#### Root Cause
In `_verify_issuance_anchor_live` (lines `12810-12821`), `D18-DEC-4` carved out a sibling-linkage heuristic for `0x02` batch anchors:
```python
is_batch_sib_linkage = (
    not is_linkage
    and dec_i["action"] == "0x02"
    and isinstance(pv_i, int)
    and not isinstance(pv_i, bool)
    and pv_i >= 1
    and chain.get_output(inp_i["prev_txid"], pv_i - 1) is not None
    and self._tx_satisfies_witness_w(ptx_i, chain)
)
if is_linkage or is_batch_sib_linkage:
    if ph_i is None or ph_i > a_h:
        return "CHAIN_TX_CONSTRUCTION"
```
This heuristic matches **ANY** ordinary same-block transaction `F` (`ph_i == a_h`) that has at least 2 outputs (`vout=0` recipient + `vout=1` change!) and spends SegWit v0 inputs — even if `F` is **NOT** a sibling seal-creation transaction and even if `F` itself is funded by a same-block **legacy P2PKH / `SIGHASH_NONE` / non-Profile-`W` / missing** transaction `M`! Notice lines `12825-12833` check `seal_tx`'s inputs (`ph_t < a_h`), but **never** check `ptx_i`'s inputs for `is_batch_sib_linkage`.

#### Impact
Completely defeats `D18-DEC-4` (`ph_i < a_h` confirmed funding ancestry against pre-confirmation malleability / same-block unconfirmed ancestor chains) for every `0x02` batch grant anchor simply by funding `A` from a same-block change output `F:vout=1`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_04_0x02_batch_same_block_funding_bypass.py`)
```text
[POS]   0x02 anchor funded by same-block F:vout=1 (F backed by non-W legacy M): err=None
[NEG-1] 0x02 anchor funded by same-block F:vout=0: err='CHAIN_TX_CONSTRUCTION'
[NEG-2] 0x01 anchor funded by same-block F:vout=1: err='CHAIN_TX_CONSTRUCTION'
SUCCESS: PoC 04 reproduced same-block & non-Profile-W funding ancestry bypass on 0x02 batch anchors.
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:12810-12824`, require that every `is_batch_sib_linkage` parent transaction `ptx_i` ALSO satisfy strict confirmed funding ancestry on ALL of its own inputs (`ph_sib_in < a_h` and Witness Profile `W`), matching lines `12827-12833` for `seal_tx`:
```python
if is_batch_sib_linkage:
    for sinp in ptx_i.get("inputs", []):
        if not isinstance(sinp, dict) or not isinstance(sinp.get("prev_txid"), str):
            return "CHAIN_TX_CONSTRUCTION"
        sptx = chain.get_tx(sinp["prev_txid"])
        sph = self._tx_confirmed_height(sptx, chain)
        if sph is None or sph >= a_h:
            return "CHAIN_TX_CONSTRUCTION"
```

---

### 5. [`D18-AUD-H02`] **HIGH** — Honest `0x14` RBF Wipes Persisted `checkpoints_peaks[]` (Admitting Forged `checkpoints_root`) & Unvalidated Persisted Peaks DoS

- **Severity:** **HIGH**
- **Affected Files:**
  - `tools/seallink_verifier.py:8284-8291` (`persisted_peaks = []` on honest RBF reorg)
  - `tools/seallink_verifier.py:8189-8196` (skips `checkpoints_root` check when `len(ex_peaks) != prev_sz.bit_count()`, never checks `rfc9162_root_from_peaks(ex_peaks, prev_sz) == ex_head["checkpoints_root"]`)
  - `tools/seallink_verifier.py:1299-1300` (`FencedJournal.append("log-head")` stores arbitrary `checkpoints_peaks` without root validation)
- **Spec / Audit Ref:** `SPEC-05 §6`, `D18-DEC-3`
- **PoC:** [`poc_05_0x14_rbf_wipes_checkpoints_peaks.py`](poc_05_0x14_rbf_wipes_checkpoints_peaks.py) (`exit 0`, log: [`logs/poc_05_0x14_rbf_wipes_checkpoints_peaks.log`](logs/poc_05_0x14_rbf_wipes_checkpoints_peaks.log))

#### Root Cause
1. When an honest same-`seq` RBF/reorg replaces a persisted head at any `seq` whose `tree_size = seq - 1` is not a power of 2 (e.g., `seq = 4`, `popcount(3) = 2`), `p["seq"] == ex_head["max_seq"]` so `computed_next_peaks` remains `None`. At persistence time (lines `8284-8291`), `((seq - 1) & (seq - 2)) == 0` is `False`, so line `8291` **overwrites the valid persisted `checkpoints_peaks` with `[]`**!
2. On the very next checkpoint (`seq = 5`), line `8190` checks `if isinstance(ex_peaks, list) and len(ex_peaks) == prev_sz.bit_count():` (`0 != 2`), **silently skipping incremental `checkpoints_root` verification**, returning **`ADMIT`** on an operator's **completely forged `checkpoints_root` (`0xdead...`)**, AND because `5 - 1 = 4` IS a power of 2, line `8289` persists `[forged_root]` as the new `checkpoints_peaks`!
3. Separately, neither `FencedJournal.append("log-head")` nor `verify_log_checkpoint:8189` verifies `sl.rfc9162_root_from_peaks(ex_peaks, prev_sz) == ex_head["checkpoints_root"]`; inconsistent persisted peaks of matching length cause an honest next checkpoint to trigger permanent `LOG_COMPROMISED`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_05_0x14_rbf_wipes_checkpoints_peaks.py`)
```text
[POS-1A] Honest RBF at seq=4 wiped checkpoints_peaks: before=2 peaks -> after=[]
[POS-1B] seq=5 with FORGED checkpoints_root=dededededededede... after seq=4 RBF: verdict=ADMIT, persisted_peaks=['dededededededededededededededededededededededededededededededede']
[NEG-1]  Same forged seq=5 WITHOUT prior seq=4 RBF: verdict=REFUSE, refusal=LOG_COMPROMISED
[POS-2]  Inconsistent persisted checkpoints_peaks[] -> honest seq=5 triggers false refusal='LOG_COMPROMISED'
SUCCESS: PoC 05 reproduced RBF checkpoints_peaks wipe + forged checkpoints_root ADMIT + unvalidated peaks DoS.
```

#### Minimal Surgical Fix
1. At `tools/seallink_verifier.py:8284-8291`: preserve `ex_head["checkpoints_peaks"]` on same-`seq` honest RBF (`elif ex_head is not None and p["seq"] == ex_head["max_seq"] and cp_state_id == ex_state_id and isinstance(ex_head.get("checkpoints_peaks"), list): persisted_peaks = list(ex_head["checkpoints_peaks"])`).
2. At `tools/seallink_verifier.py:1299` (`FencedJournal.append("log-head")`) and `8190`: validate that non-empty `checkpoints_peaks` satisfy `len(peaks) == (max_seq - 1).bit_count()` AND `sl.rfc9162_root_from_peaks(peaks, max_seq - 1) == checkpoints_root` (rejecting/failing closed `JOURNAL_CORRUPT` on corrupted persisted peaks rather than falsely convicting an honest log).

---

### 6. [`D18-AUD-H03`] **HIGH** — Permanent Fraud Immunization on 65th+ Stateful Handovers & Long Logs (`seq > max_total_0x14_steps`)

- **Severity:** **HIGH**
- **Affected Files:**
  - `tools/seallink_verifier.py:8392` (`verify_log_fraud` passes `journal=journal if pred_chain_f is None else None`)
  - `tools/seallink_verifier.py:8469-8473` (`verify_log_fraud` hard-codes `ex_head=None` in `_verify_0x14_utxo_chain`)
- **Spec / Audit Ref:** `SPEC-05 §6`, `D18-DEC-3`
- **PoC:** [`poc_06_0x14_handover_and_long_log_fraud_immunization.py`](poc_06_0x14_handover_and_long_log_fraud_immunization.py) (`exit 0`, log: [`logs/poc_06_0x14_handover_and_long_log_fraud_immunization.log`](logs/poc_06_0x14_handover_and_long_log_fraud_immunization.log))

#### Root Cause
Two asymmetric restrictions in `verify_log_fraud` prevent proving fraud on logs that `verify_log_checkpoint` **actively ADMITS**:
1. **65th+ Stateful Handover Immunization (`L8392`):** Suppose `FencedJournal` holds terminal log heads `L_0..L_63` (64 handovers). The operator hands over `L_63 -> L_64 -> L_65` before the verifier observes `L_64`, and commits provable fraud in `L_65`.
   - `verify_log_checkpoint(L_65, ..., predecessor_chain=[L_64], journal=j)` passes `journal=journal` unconditionally (line `8009`) and **ADMITS `L_65`**.
   - Yet `verify_log_fraud` line `8392` strips `journal=None` whenever `pred_chain_f` is non-None! Thus:
     - `predecessor_chain=[L_64]` -> `REFUSE CHAIN_FRAME_INVALID` (cannot anchor `L_64` to journaled `L_63`).
     - `predecessor_chain=None` -> `REFUSE CHAIN_FRAME_INVALID` (`L_64` is not in `journal`).
     - `predecessor_chain=[L_64..L_0]` (65 hops) -> `REFUSE CHAIN_FRAME_INVALID` (64-hop cold ceiling at line `7519`).
     - Even attempting to persist `L_64` retroactively via `verify_log_checkpoint(L_64, journal=j)` fails `CHAIN_FRAME_INVALID` because `L_64:vout=1` is already spent by `L_65`!
   - `L_65` is **permanently immunized** against fraud proofs on every verifier that missed `L_64`.
2. **Long-Log (`seq > max_total_0x14_steps`) Immunization (`L8471`):** A stateful verifier can advance a single log past `max_total_0x14_steps` (`16384`) in `O(1)` per checkpoint via `ex_head`. Because `verify_log_fraud` hard-codes `ex_head=None` at line `8471`, `_verify_0x14_utxo_chain` always walks back to `genesis_seal_outpoint`, exhausts `_step_budget`, and refuses **`CHAIN_FRAME_INVALID`** for any fraud occurring at `seq > max_total_0x14_steps`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_06_0x14_handover_and_long_log_fraud_immunization.py`)
```text
[POS-A0] verify_log_checkpoint(L_65, pred=[L_64], journal=L_0..L_63): verdict=ADMIT
[POS-A1] verify_log_fraud(L_65, pred=[L_64], journal):     verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[POS-A2] verify_log_fraud(L_65, pred=None, journal):       verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[POS-A3] verify_log_fraud(L_65, pred=all_65_hops, journal):verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[POS-A4] Retroactive verify_log_checkpoint(L_64) after L_65 spends vout=1: verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[NEG-A]  verify_log_fraud(L_65, pred=None, journal WITH L_64): verdict=ADMIT, cause=LOG_COMPROMISED
[POS-B0] Stateful verify_log_checkpoint ADMITTED seq=12 (> max_total_0x14_steps=10)
[POS-B1] verify_log_fraud(seq=12->13, max_total_0x14_steps=10, WITH journal): verdict=REFUSE, refusal=CHAIN_FRAME_INVALID
[NEG-B]  Same fraud proof with budget=64: verdict=ADMIT, cause=LOG_COMPROMISED
SUCCESS: PoC 06 reproduced BOTH 65th+ handover and long-log fraud immunization bugs on draft.18.
```

#### Minimal Surgical Fix
1. At `tools/seallink_verifier.py:8392`: pass `journal=journal` unconditionally to `_authenticate_predecessor_chain` (matching `verify_log_checkpoint:8009`; `_authenticate_predecessor_chain` uses `is_head=False` and never mutates `journal` on normal hops).
2. At `tools/seallink_verifier.py:8469-8472`: look up `ex_h_f = journal.log_heads.get(cp_p["log_id"]) if journal is not None else None` and pass `ex_head=ex_h_f` (when `ex_h_f` is on the active chain and `cp_p["seq"] > ex_h_f["max_seq"]`, or matching `cp_txid == ex_h_f["checkpoint_txid"]`) so stateful verifiers can authenticate fraud proofs at any `seq` they themselves admitted.

---

### 7. [`D18-AUD-H04`] **HIGH** — `ColdNamecoinObserver._find_spender_cold` Mempool RBF Race Emits False `absent_from_utxo=True` -> Permanent `SEAL_SPENT` Closure

- **Severity:** **HIGH**
- **Affected Files:** `tools/nc_rpc_adapter.py:939-1006` (`_find_spender_cold`)
- **Spec / Audit Ref:** `SPEC-06 §6`, `D18-B10`
- **PoC:** [`poc_07_cold_observer_rbf_false_seal_spent.py`](poc_07_cold_observer_rbf_false_seal_spent.py) (`exit 0`, log: [`logs/poc_07_cold_observer_rbf_false_seal_spent.log`](logs/poc_07_cold_observer_rbf_false_seal_spent.log))

#### Root Cause
In `_find_spender_cold`:
1. Step 1 calls `gettxout(txid, vout, True)` (`include_mempool=True`), which returns `None` when a mempool tx `M1` spends the confirmed UTXO.
2. Step 2c calls `gettxspendingprevout` -> returns `M1` and sets `live_recheck_used = True` (line `944`).
3. If `M1` is fee-bumped via standard BIP-125 RBF into `M2` before `getrawtransaction(M1, True)` executes (line `952`), `getrawtransaction` raises RPC `-5` (not found). Line `957` sets `stx = None`.
4. Because `live_recheck_used == True`, the `getrawmempool` fallback (lines `968-984`) is skipped.
5. Step 3 scans confirmed blocks (`M2` is unconfirmed -> not found).
6. Step 4 calls `_check_utxo_unspent()` -> `gettxout(txid, vout, True)` (`include_mempool=True`!), which **STILL returns `None`** because `M2` is spending `(txid, vout)` in the mempool!
7. Line `1006` returns `(None, True)` -> stamps `absent_from_utxo = True` on a confirmed UTXO that is **unspent on-chain**!

#### Impact
When a grantee fee-bumps their own `single_use_1_of_2` `0x11` execution tx (or a guardian fee-bumps a lawful halt tx), `Tier1Verifier.evaluate_single_use_seal` receives `absent_from_utxo = True` and writes a **permanent, irreversible `SEAL_SPENT` closure (`spend_txid = 0000...0000`)** into `FencedJournal`, permanently burning the grant (or marking a guardian slot `contested_burned`).

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_07_cold_observer_rbf_false_seal_spent.py`)
```text
[POS] Mempool RBF M1->M2 race: output={'script_pubkey_hex': '0020b415069c6433979197ab1494b7e942f9aff7fd4a235db382666012f5e0a16566', 'value_sat': 10000, 'absent_from_utxo': True}, evaluate_single_use_seal=('revoked', 'SEAL_SPENT'), permanent_journal_closure={'cause': 'SEAL_SPENT', 'observed_at': 1770000000, 'subject': {'subject_id': '24ec877cc6016def6f35e6b09dba88df13b37dc38cd1ab15a844f927f31e4e23', 'subject_kind': 'grant'}, 'observed_height': 750500, 'spend_txid': '0000000000000000000000000000000000000000000000000000000000000000'}
[NEG] No RBF race (M1 retrieved cleanly): absent_from_utxo=None, spent_by_txid=2a34a274bf578c8b049f266a1bd19df0f87ec6cc71b7e506766c507936303f4d, status=('pending_confirm', 'CHAIN_DEPTH_INSUFFICIENT'), permanent_closure=None
SUCCESS: PoC 07 reproduced ColdNamecoinObserver mempool RBF race -> false SEAL_SPENT on draft.18.
```

#### Minimal Surgical Fix
In `tools/nc_rpc_adapter.py:939-1006`:
1. Before returning `(None, True)` at Step 4, check `gettxout(txid, vout, False)` (`include_mempool=False`): if the UTXO is **still unspent in the confirmed UTXO set**, the spend is strictly in the mempool (RBF race!) — retry `gettxspendingprevout` / `getrawmempool` once, and if still unresolved due to concurrent RBF churn, raise `RuntimeError("MEMPOOL_RBF_CHURN")` (`CHAIN_UNHEALTHY`, zero permanent closures!) rather than EVER emitting `absent_from_utxo = True` for a confirmed-unspent UTXO!

---

### 8. [`D18-AUD-M01`] **MEDIUM** — Inverted-Window Assent (`expires_at <= issued_at`) Admitted in `verify_assent` & Missing 72h Assent TTL in `verify_migration`

- **Severity:** **MEDIUM**
- **Affected Files:**
  - `tools/seallink_verifier.py:6895-6902` (`verify_assent`)
  - `tools/seallink_verifier.py:13690-13700` (`verify_migration`)
- **Spec / Audit Ref:** `SPEC-05 §2.2`, `D18-DEC-7B`
- **PoC:** [`poc_08_assent_inverted_window_and_migration_ttl.py`](poc_08_assent_inverted_window_and_migration_ttl.py) (`exit 0`, log: [`logs/poc_08_assent_inverted_window_and_migration_ttl.log`](logs/poc_08_assent_inverted_window_and_migration_ttl.log))

#### Root Cause
1. **`verify_assent` (`D18-DEC-7B` regression):** Adding `slack_s = 7200` to `ap["issued_at"] > ref_t + slack_s` (line `6899`) broke the implicit invariant `issued_at <= ref_t < expires_at => issued_at < expires_at`, without adding an explicit `ap["expires_at"] <= ap["issued_at"]` check (unlike `_verify_guardian_incoming_assent:4102`, which does check it). An assent with `issued_at = anchor_t + 7000` and `expires_at = anchor_t + 5000` (negative lifetime `-2000s`, expired before issuance!) satisfies all three checks (`-2000 <= 259200`, `anchor_t + 7000 <= anchor_t + 7200`, `anchor_t < anchor_t + 5000`) and returns **`ADMIT`**.
2. **`verify_migration` missing 72h TTL:** `SPEC-05 §2.2` caps all `seallink-assent/1` objects at `expires_at - issued_at <= 259200` (72 hours). `verify_migration:13690-13700` checks `issued_at > chain.now` and `expires_at <= chain.now` but omits `(hap["expires_at"] - hap["issued_at"]) > 259200`, admitting a 10-year (`315,360,060s`) `holder_assent`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_08_assent_inverted_window_and_migration_ttl.py`)
```text
[POS-A] verify_assent with inverted window (issued_at=1769407000 > expires_at=1769405000): verdict=ADMIT, refusal=None
[NEG-A1] verify_assent with expires_at == anchor_time: verdict=REFUSE, refusal=CONTRACT_ASSENT_INVALID
[NEG-A2] verify_assent with TTL=259201s (>72h): verdict=REFUSE, refusal=CONTRACT_ASSENT_INVALID
[POS-B] verify_migration with 10-year holder_assent (TTL=315,360,060s >> 72h): verdict=ADMIT, refusal=None
[NEG-B] verify_migration with expired holder_assent: verdict=REFUSE, refusal=SERVICE_MIGRATION_INVALID
SUCCESS: PoC 08 reproduced inverted-window assent ADMIT & missing migration 72h TTL on draft.18.
```

#### Minimal Surgical Fix
```diff
--- a/tools/seallink_verifier.py
+++ b/tools/seallink_verifier.py
@@ -6897,7 +6897,8 @@
         if (
-            (ap["expires_at"] - ap["issued_at"]) > 259200
+            ap["expires_at"] <= ap["issued_at"]
+            or (ap["expires_at"] - ap["issued_at"]) > 259200
             or ap["issued_at"] > ref_t + slack_s
             or ref_t >= ap["expires_at"]
         ):
@@ -13695,6 +13696,7 @@
         if (
+            hap["expires_at"] <= hap["issued_at"]
+            or (hap["expires_at"] - hap["issued_at"]) > 259200
             or hap["issued_at"] > chain.now
             or chain.now >= hap["expires_at"]
         ):
```

---

### 9. [`D18-AUD-M02`] **MEDIUM** — Raw JCS `bytes` Silently Dropped in `origin_bundle` (`guardian_records`, `guardian_assents`, `roster_records`)

- **Severity:** **MEDIUM**
- **Affected Files:** `tools/seallink_verifier.py:6167-6198`
- **Spec / Audit Ref:** `SPEC-04`, `R17-1 M-01`
- **PoC:** [`poc_09_origin_bundle_raw_bytes_guardian_dropped.py`](poc_09_origin_bundle_raw_bytes_guardian_dropped.py) (`exit 0`, log: [`logs/poc_09_origin_bundle_raw_bytes_guardian_dropped.log`](logs/poc_09_origin_bundle_raw_bytes_guardian_dropped.log))

#### Root Cause
While `draft.18` updated `origin`, `card`, `name_binding`, `binding_records`, `voluntary_rebind_bindings`, and `capacity_records` in `origin_bundle` to accept raw canonical JCS `bytes`/`bytearray`, lines `6167-6198` still guard `roster_records`, `guardian_records`, and `guardian_assents` with `if isinstance(..., dict):` — silently discarding `bytes`/`bytearray` entries! As a result, valid active guardian slots are falsely classified as `contested_burned` (and valid roster transitions fail `ORIGIN_STATUS_INCOMPLETE`) whenever wire bytes are passed.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_09_origin_bundle_raw_bytes_guardian_dropped.py`)
```text
[NEG] origin_bundle with dicts:     err=None, slot_1_state=active
[POS-1] origin_bundle with raw JCS bytes (guardian_records + guardian_assents): err=None, slot_1_state=contested_burned
[POS-2] origin_bundle with raw JCS bytes (guardian_assents only):               err=None, slot_1_state=contested_burned
SUCCESS: PoC 09 reproduced raw-bytes guardian_records/guardian_assents silent drop -> false contested_burned.
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:6167-6198`, accept `isinstance(item, (dict, bytes, bytearray))` for `roster_records`, `guardian_records`, and `guardian_assents` and decode via `self._verify_object_wire(item, expected_type=...)`, matching the exact pattern used for `binding_records` and `capacity_records`.

---

### 10. [`D18-AUD-M03`] **MEDIUM** — Pre-Authentication `manifest-head` Journal Mutations on `REFUSE` in `verify_cert_entry_proof` & `verify_member_entry_proof`

- **Severity:** **MEDIUM**
- **Affected Files:** `tools/seallink_verifier.py:10302` (`verify_cert_entry_proof`), `tools/seallink_verifier.py:10366` (`verify_member_entry_proof`)
- **Spec / Audit Ref:** `SPEC-03 §3.2`, `R17-1 H-12`
- **PoC:** [`poc_10_preauth_manifest_head_cert_member_proof.py`](poc_10_preauth_manifest_head_cert_member_proof.py) (`exit 0`, log: [`logs/poc_10_preauth_manifest_head_cert_member_proof.log`](logs/poc_10_preauth_manifest_head_cert_member_proof.log))

#### Root Cause
Draft 18 added `record_manifest_head=False` across 7 entrypoints to ensure zero journal writes occur prior to caller authentication (`R17-1 H-12`). However, `verify_cert_entry_proof` (line `10302`) and `verify_member_entry_proof` (line `10366`) still call `self.verify_set_entry(..., journal=journal)` with the default `record_manifest_head=True`. An unauthenticated caller submitting a public `cert_proof` or `member_proof` paired with a forged statement or mismatched `member_pin` receives `REFUSE MANIFEST_MISMATCH`, **yet mutates `journal.entries` and `journal.manifest_heads`**.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_10_preauth_manifest_head_cert_member_proof.py`)
```text
[POS-1] verify_cert_entry_proof(forged stmt):   verdict=REFUSE, refusal=MANIFEST_MISMATCH, journal_entries=1, manifest_heads=[('id/org', '9e34a17fee929c86ecb9dc46b9e6de562d3cefa77ec80d7be9cbf91589d7672e:0')]
[POS-2] verify_member_entry_proof(wrong pin):   verdict=REFUSE, refusal=MANIFEST_MISMATCH, journal_entries=1, manifest_heads=[('id/org', '9e34a17fee929c86ecb9dc46b9e6de562d3cefa77ec80d7be9cbf91589d7672e:0')]
[NEG]   verify_statement(forged stmt):          verdict=REFUSE, refusal=NAME_ROLE_CHANGED, journal_entries=0, manifest_heads=[]
SUCCESS: PoC 10 reproduced pre-auth manifest-head journal mutation on REFUSE in cert/member entry proofs.
```

#### Minimal Surgical Fix
Pass `record_manifest_head=False` to `verify_set_entry` at lines `10302` and `10366`, and persist the manifest head via `_record_manifest_head_checked(...)` strictly **after** all statement signature / entry match / `_name_pin_equal` checks pass (immediately before returning `ADMIT`).

---

### 11. [`D18-AUD-L01`] **LOW** — `verify_origin_and_status` Swallows Forward-Only `0x15..0x1f` on `updates[0]` (`NAME_FIRSTUPDATE`) & `_verify_rebound_pin` Drops `origin_bundles_by_oid`

- **Severity:** **LOW**
- **Affected Files:**
  - `tools/seallink_verifier.py:5459` (`_get_indexed_events` loops `range(1, len(upds_b))`)
  - `tools/seallink_verifier.py:3051` (`_verify_rebound_pin` calls `verify_origin_and_status` without `origin_bundles_by_oid`)
- **Spec / Audit Ref:** `SPEC-02 §5.2`, `SPEC-04`, `R17-1 M-02`
- **PoC:** [`poc_11_firstupdate_forward_only_and_rebound_pin.py`](poc_11_firstupdate_forward_only_and_rebound_pin.py) (`exit 0`, log: [`logs/poc_11_firstupdate_forward_only_and_rebound_pin.log`](logs/poc_11_firstupdate_forward_only_and_rebound_pin.log))

#### Root Cause
1. In `verify_origin_and_status`, `_get_indexed_events` (line `5459`) loops `for idx in range(1, len(upds_b)):` — skipping `updates[0]`. On a `first_only` `firstupdate_self_funded=True` name carrying a forward-only critical `0x15..0x1f` `SLNK` OP_RETURN frame on `updates[0]`, `resolve_name` (line `2660`, starting at `idx=0`) properly refuses `ORIGIN_STATUS_INCOMPLETE`, while `verify_origin_and_status` silently swallows `0x15` and returns `ADMIT`.
2. `_verify_rebound_pin` (line `3051`) accepts `origin_bundles_by_oid` and uses it to look up `ob`, but omits `origin_bundles_by_oid=origin_bundles_by_oid` when calling `self.verify_origin_and_status(ob, chain, journal=journal, at_height=at_height, at_time=at_time)`. When `ob` has a guardian whose own name is origin-bound (requiring nested bundle resolution inside `_verify_guardian_incoming_assent:6287,6360`), the guardian slot silently degrades to `contested_burned`.

#### Verified Reproduction (`python3 audit-artifacts/draft18-targeted-security/poc_11_firstupdate_forward_only_and_rebound_pin.py`)
```text
[POS-A]  verify_origin_and_status (0x15 on updates[0]): err=None, active=id/b1
[NEG-A1] resolve_name             (0x15 on updates[0]): err='ORIGIN_STATUS_INCOMPLETE'
[NEG-A2] verify_origin_and_status (0x15 on updates[2]): err='ORIGIN_STATUS_INCOMPLETE'
[NEG-B] Direct verify_origin_and_status(origin_bundles_by_oid): err=None, slot_1_state=active
[POS-B1] Direct verify_origin_and_status(origin_bundles_by_oid=None): err=None, slot_1_state=contested_burned
[POS-B2] _verify_rebound_pin forwarded kwargs to verify_origin_and_status: [{'journal': None, 'at_height': None, 'at_time': None}]
SUCCESS: PoC 11 reproduced BOTH updates[0] 0x15 swallow and _verify_rebound_pin origin_bundles_by_oid drop.
```

#### Minimal Surgical Fix
1. In `_get_indexed_events:5459`, inspect `updates[0]` when `upds_b[0].get("firstupdate_self_funded") is True` for forward-only `0x15..0x1f` / malformed `SLNK` frames (matching `resolve_name:2660-2700`).
2. At `tools/seallink_verifier.py:3051`, pass `origin_bundles_by_oid=origin_bundles_by_oid` to `self.verify_origin_and_status(...)`.

---

## Areas Probed That HELD UP (`VERIFIED — NO EXPLOIT FOUND`)

Every surface below was actively audited in source and specs against `4522c4baa63ca309034258e32f49db1fb4e2ef15` and held up with no exploit found:

1. **Origin / `0x13` / `0x0c` / Guardian State Machines (`SPEC-04`):**
   - `R17-1 B-02` (trailing-space `0x0c` preimage poisoning): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:5080-5095` re-encodes via `_verify_object_wire` + `jcs_encode`).
   - `R17-1 B-03` (revoked guardian `halt_pending` at depths `0..operator_min_depth-1`): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:6481-6490`; neither `active`, nor `contested_burned`, nor `SEAL_SPENT` closure).
   - `H-01` (unconsented `0x13` without `T_offer` spend): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:5559-5579` enforces confirmed `b2_spk_13` input spend under Witness Profile `W`).
   - `Phase 2b` exact-maturity Step-3 activation (`h_act == h_13 + D`) & same-block `0x10`/`0x0c` priority (`0x0c` strictly before `0x13`, half-open `[h_start, deadline)`): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:5889-6028`).
   - `aborted_b2_invalid` vs off-chain forgery (single-hop): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:5797-5887` never reverts to `B_1` on off-chain mismatch once on-chain `0x13` matures).
   - `H-18` (`unknown_unspent_spk` hiding `0x0b`): `VERIFIED — NO EXPLOIT FOUND` (`seallink_verifier.py:2669-2674`).
2. **`0x14` Logs & Fraud (`SPEC-05 §6`):**
   - `H-04` (forged `seq == 1` `predecessor_terminal_denials_root`): `VERIFIED — NO EXPLOIT FOUND`.
   - `H-05` (handover-terminal `heartbeat_max_blocks` enforcement): `VERIFIED — NO EXPLOIT FOUND`.
   - `H-06` (`NAME_WRITER_UNVERIFIED` in `_CONCLUSIVE_FRAUD_SIG_ERRS`): `VERIFIED — NO EXPLOIT FOUND`.
   - `H-07` (`_step_budget` shared-ancestry `_verified_nodes` memoization for `seq <= max_total_0x14_steps`): `VERIFIED — NO EXPLOIT FOUND`.
   - `M-04` (Mode 3 `seq_ib` adjacency & single-transition-per-checkpoint rule): `VERIFIED — NO EXPLOIT FOUND`.
3. **`FencedJournal`, Manifests, Quotas, Actor Gates, Termination & Migration (`SPEC-03`, `SPEC-05`, `SPEC-06`, `SPEC-07`):**
   - Paired `seallink-journal-init/1` (JCS) + `seallink-journal-step/1` symmetric BIP-340 commitments (`D18-DEC-1`), write-ahead staging vs CAS advance, and bearer restart `session_token_map` integrity: `VERIFIED — NO EXPLOIT FOUND`.
   - `H-11` (`removed_sets` monotonicity across multi-branch reorgs): `VERIFIED — NO EXPLOIT FOUND`.
   - `H-14` (depth-2 `parent_row_caps` narrowing + bearer/session R8.5): `VERIFIED — NO EXPLOIT FOUND`.
   - `H-15` / `D18-DEC-6` (`verify_migration(mode="stage")` `dest_executor` validation + mandatory `label` binding across `stage`/`fence`/`accept`/`activate`): `VERIFIED — NO EXPLOIT FOUND`.
   - `verify_credential(eternal/log_tracked, name)` `0x0c` binding & `verify_set_entry` / `verify_member_entry_proof` `forbid_ward`: `VERIFIED — NO EXPLOIT FOUND`.
   - `H-16` (`verify_termination` confirmed `c_seal`, witness branch vs `termination_branch`, pubkey-disjoint arbiter): `VERIFIED — NO EXPLOIT FOUND`.
   - `root-cancel` `override_id` scope key: `VERIFIED — NO EXPLOIT FOUND`.
4. **FIDO2/WebAuthn, CBOR Tag 2/3, `LocatorUri` SSRF & Strict Profile `W` (`SPEC-01`, `SPEC-02`):**
   - `H-08` (`allowed_fido2_origins`, `expected_hosts`, `https://evil.localhost`, bare `host:port`, effective-port mismatch across all 6 entrypoints): `VERIFIED — NO EXPLOIT FOUND`.
   - CBOR Tag 2/3 bignums (non-canonical / leading-zero / numeric int-float-bignum duplicate keys, container depth `<= 16`) & `clientDataJSON` huge ints / I-JSON overflow / noncharacters: `VERIFIED — NO EXPLOIT FOUND`.
   - `LocatorUri` SSRF (`nostr:` NIP-19 TLV relay SSRF, IPv6 SIIT `::ffff:0:0:0/96`, `magnet:` `xt.*`/`mt`/`x.pe`, `sftp://`): `VERIFIED — NO EXPLOIT FOUND`.
   - Strict `wit[:-1]` Witness Profile `W` allowlist & prevout-to-witness script binding: `VERIFIED — NO EXPLOIT FOUND`.
5. **Tier-2 SPV, `ColdNamecoinObserver` (Other Surfaces), CI/Release/Deploy & Mutation Audit:**
   - Tier-2 SPV `D18-DEC-5` Page-1 pre-registration header bridge (`updates=[]` + `has_more=False`, no `final_owner_policy`/`next_cursor` leak) & `0x0b` `registration_height` lower bound across pages: `VERIFIED — NO EXPLOIT FOUND`.
   - `ColdNamecoinObserver` stop-coin discovery (`delegate.groups[].ranges` + 1-based ordinal), `pre_effect_recheck` `blocks`, and `credible_utc_interval` default (`allow_local_clock_for_testing=True` forbidden on non-`regtest`): `VERIFIED — NO EXPLOIT FOUND`.
   - `.github/workflows/{ci,release,deploy-site}.yml` (hash-pinned `requirements-ci.txt`, `origin/main` staging of `build_site.py`/`ALLOWED_SIGNERS`, zero-secret build job isolation), `tools/build_site.py` (`--archive-tags` + `--verify-signers`, `_render_inline` XSS/scheme filtering, `conformance/schemas/` publishing, `_headers` rule ceiling), and `tools/mutation_audit.py` (baseline gate, `conformance/floor.json` minimum site enforcement, `--strict-semantic` 4-mode classification): `VERIFIED — NO EXPLOIT FOUND`.

---

## Explicitly Dropped Hypotheses

The following hypotheses were investigated and **explicitly dropped** after verifying code/spec behavior:

1. **`verify_origin_and_status:4557` / `5876` `assert b2_st != "incomplete"` reachability:** Unreachable because line `5802` (`_check_b2_onchain_invariant(..., H)`) already returns `ORIGIN_STATUS_INCOMPLETE` for any truncated/unavailable `B_2` history up to `H >= h_start`.
2. **`_fido2_origin_matches_rp_id` `allowed_origins` short-circuiting before `rp_id`/`expected_hosts`:** Matches normative `SPEC-01 §4.1` line 88 (`(a) allowed_origins OR (b) https:// web origin`).
3. **`_verify_state_record_inclusion_height:7702` cross-handover `anc_ok = icp["log_id"] in valid_lids`:** Safe on the active canonical chain because `verify_log_checkpoint` verifies `inc_cp` is confirmed on the active UTXO chain of `L_pred` whose terminal `vout=1` is spent by `L_curr seq=1`, strictly bounding `h(inc_cp) <= h(L_pred_terminal) <= h(target_cp)`.
4. **`arbiter_or_both` multisig party keys in `_verify_0x08_witness_branch`:** `compile_script_policy:2295-2299` restricts `a` and `b` strictly to single compressed pubkeys.
5. **`CHANGELOG.md` line 10 `seallink-journal-init/1` prose formula vs `SPEC-06 §6` / `seallink_ref.py:164-183`:** Non-normative changelog prose typo only; normative specs, golden vectors, and code all agree on JCS encoding.
