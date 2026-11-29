# SealLink `v1.0.0-draft.16` Security Audit Report — Domain: `0x14` Transparency/Denial Logs, 3-Mode Fraud Proofs, Credentials, Notary Acts, Releases, Artifact Gatekeeper, and `0x15..0x1f` Criticality

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Base Commit Audited:** `5a33f315939b85a7c750747fd039f48c3cbe2cb9` (`origin/draft16-audit-unsigned`)
- **Audit Branch:** `audit/draft16-spec2-logs`
- **Verification Runtime:** `python3.11` with `jsonschema 4.26.0` (`enforce_schemas=True, require_jsonschema=True`)
- **Reproduction Output:** `audit-artifacts/spec2-logs/repro_output.txt` (all 16 PoCs + `verify_hardened_areas.py` verified exiting `0`)

---

## Executive Summary

End-to-end adversarial protocol and state-machine auditing of SealLink `v1.0.0-draft.16`'s `0x14` transparency/denial log, 3-mode fraud proof (`seallink-log-fraud/1`), verifiable credential (`seallink-credential/1`), general notary act (`seallink-notary/1`), release (`seallink-release/1`), `PROFILE-artifact-v1` Gatekeeper (`seallink-ticket/1`), verdict (`seallink-verdict/1`), and `0x15..0x1f` / `0x20..0x2f` `OP_RETURN` extension criticality domain uncovered **16 confirmed, concrete findings**:

| Severity | Count | Findings |
| --- | :-: | --- |
| **BLOCKER** | **6** | `F-01`, `F-02`, `F-03`, `F-04`, `F-05`, `F-06` |
| **HIGH** | **7** | `F-07`, `F-08`, `F-09`, `F-10`, `F-11`, `F-12`, `F-13` |
| **MEDIUM** | **2** | `F-14`, `F-15` |
| **LOW** | **1** | `F-16` |

### Summary Matrix

| ID | Severity | Title | Primary Location | PoC |
| --- | :-: | --- | --- | --- |
| **F-01** | `BLOCKER` | Mode 3 `illegal_reversion` absent-slot false-positive kill-switch permanently closes ANY honest log that ever reinstates an entry | `tools/seallink_verifier.py:7191-7229`, `spec/SPEC-05-contracts-and-credentials.md:168-171` | `poc_01_mode3_honest_reinstatement_killswitch.py` |
| **F-02** | `BLOCKER` | Complete 3-mode fraud evasion & silent `denials_root` wipe via corrupted `prev_checkpoint_id` (plus post-terminal continuation) | `tools/seallink_verifier.py:7315-7325`, `6486-6566`, `spec/SPEC-05-contracts-and-credentials.md:172` | `poc_02_3mode_fraud_evasion_prev_checkpoint_id.py` |
| **F-03** | `BLOCKER` | `_auth_cp` in `verify_log_fraud` never checks `prev_log_outpoint` spend or `0x14` UTXO chain (hot-key-only remote kill defeating HSM `log_seal` separation & Mode-1 retirement) | `tools/seallink_verifier.py:6933-6972` | `poc_03_unchained_0x14_hot_key_killswitch.py` |
| **F-04** | `BLOCKER` | `verify_log_checkpoint` `same_as_journal_head` omits `cp_txid == ex_head["checkpoint_txid"]`, enabling decoy-TX replay of revoked state & bypassing matured `vout 1` spend + `heartbeat_max_blocks` | `tools/seallink_verifier.py:6731-6741` | `poc_04_same_state_id_decoy_head_replay.py` |
| **F-05** | `BLOCKER` | Mode 2 `revocation_omission` off-by-one (`<` vs `<=`) allows same-`state_seq` revocation/reinstatement equivocation evading ALL 3 fraud modes | `tools/seallink_verifier.py:7088-7102`, `spec/SPEC-05-contracts-and-credentials.md:166` | `poc_05_mode2_same_state_seq_equivocation.py` |
| **F-06** | `BLOCKER` | `verify_artifact_ticket` `hardened` mode `target:` veto, `LOG_COMPROMISED`, and `heartbeat_max_blocks` bypassed via `0x04` eternal/revocable act from a log-pinned trusted notary | `tools/seallink_verifier.py:7791-7886, 7906-7915` | `poc_06_gatekeeper_hardened_target_veto_bypass.py` |
| **F-07** | `HIGH` | Mode 3 genesis `seq == 1` passes `h_lo_incl = None` instead of `h_0` (violating `SPEC-05 §6` `[h_0, h_b]`), falsely closing honest logs across queued key rotation | `tools/seallink_verifier.py:7156, 6981-6991`, `spec/SPEC-05-contracts-and-credentials.md:171` | `poc_07_genesis_queued_rotation_false_positive.py` |
| **F-08** | `HIGH` | Unauthenticated remote verifier crash (`KeyError: 'next_log_vout'`) via wire-valid terminal `checkpoint` hint | `tools/seallink_verifier.py:6702, 7416-7429` | `poc_08_terminal_prev_cp_keyerror_crash.py` |
| **F-09** | `HIGH` | Reorg-skip equivocation bypasses `FencedJournal` `checkpoint_state_id` check when advancing `seq > max_seq` across a reorg | `tools/seallink_verifier.py:6738-6741, 6806-6826` | `poc_09_reorg_skip_equivocation_bypass.py` |
| **F-10** | `HIGH` | `max_total_0x14_steps = 16384` cold-walk budget is reset per hop instead of shared cumulatively across `predecessor_chain` (65× DoS amplification = 1,064,960 steps) | `tools/seallink_verifier.py:6485, 6303-6318`, `spec/SPEC-05-contracts-and-credentials.md:152` | `poc_10_cold_walk_budget_reset_per_hop.py` |
| **F-11** | `HIGH` | `expected_log_id` / pinned `log_id` fails across legitimate `L1 -> L2` handovers in all 4 entrypoints AND drops cross-handover provisional gossip revocations | `tools/seallink_verifier.py:7381-7384, 7675, 7682, 7718, 7812, 7911, 7926` | `poc_11_expected_log_id_handover_and_gossip_bypass.py` |
| **F-12** | `HIGH` | `resolve_name` `hist_origins` loop validates JCS on all updates before authorship or `at_height`, retroactively destroying historical eternal/`log_tracked` documents and bricking registrations | `tools/seallink_verifier.py:2191-2219`, `spec/SPEC-02-ledger-and-names.md:231-235` | `poc_12_resolve_name_retroactive_history_taint.py` |
| **F-13** | `HIGH` | `verify_credential` and `verify_notary_act` write permanent `CRED_REVOKED_FOR_CAUSE` closures on unconfirmed or script-mismatched revocable seals | `tools/seallink_verifier.py:6034-6054, 6154-6170`, `spec/SPEC-02-ledger-and-names.md:259-263` | `poc_13_premature_closure_unconfirmed_mismatched_seal.py` |
| **F-14** | `MEDIUM` | Malformed / invalid-curve-key `rec_b` in `denials_root` causes Step 8/9b to reject Mode 2 & Mode 3 fraud proofs before closing the dishonest log | `tools/seallink_verifier.py:6893, 1419, 1443-1447`, `schemas/log.schema.json:386, 417` | `poc_14_invalid_rec_b_evades_fraud_proof.py` |
| **F-15** | `MEDIUM` | `verify_verdict` skips wire/signature/ordinal/contract/grant validation of `prev_verdict_env` (and crashes on missing `payload`), skips `check_chain_observation`, and skips `contract_obj` chain pinning | `tools/seallink_verifier.py:8254-8291` | `poc_15_verify_verdict_unverified_prev_and_chain.py` |
| **F-16** | `LOW` | `verify_notary_act` `contract-ruling` out-of-range `disclosed_clause_indices` returns `WIRE_INTEGER` instead of `SPEC-05 §5` mandated `CONTRACT_TERMS_MISMATCH` | `tools/seallink_verifier.py:6103-6104`, `spec/SPEC-05-contracts-and-credentials.md:125` | `poc_16_contract_ruling_refusal_code_mismatch.py` |

---

## Detailed Confirmed Findings

---

### F-01 [`BLOCKER`] — Mode 3 `illegal_reversion` Absent-Slot False-Positive Kill-Switch Against ANY Honest Log That Ever Reinstates an Entry

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:7191-7229` (`verify_log_fraud`, Mode 3 `spa["state"] == "absent"`)
  - `tools/seallink_verifier.py:7130-7159` (`verify_log_fraud`, Mode 3 genesis `seq == 1`)
  - `spec/SPEC-05-contracts-and-credentials.md:168-171`
  - `schemas/log.schema.json:457-468`
- **PoC:** `audit-artifacts/spec2-logs/poc_01_mode3_honest_reinstatement_killswitch.py`

#### Technical Root Cause & Exploit
In Mode 3 (`illegal_reversion`), when `smt_proof_a.state == "absent"` and `smt_proof_b.state == "included"`, `verify_log_fraud:7213-7224` sets `rev_ok = True` whenever `rec_b` has `type != "seallink-log-revocation/1"` OR `state_seq != 1` — **without requiring `cp_a` and `cp_b` to be adjacent (`cp_a.log_id == log_id and seq_b == seq_a + 1`)**:

```python
struct_bad_abs = (
    ...
    or rbp["type"] != "seallink-log-revocation/1"
    or rbp["state_seq"] != 1
)
if struct_bad_abs:
    rev_ok = True
```

Consider **any 100% honest log operator** executing the standard protocol lifecycle:
1. `cp_1`: issues entries; denial key `k` is `"absent"`.
2. `cp_2`: revokes `k` (`seallink-log-revocation/1`, `state_seq = 1`).
3. `cp_3`: reinstates `k` (`seallink-log-reinstatement/1`, `state_seq = 2`, `prev_record_id = content_addr(rev_1)`).

Any unprivileged attacker constructs a completely schema-valid `seallink-log-fraud/1` (`fraud_mode = "illegal_reversion"`) picking `cp_a = cp_1` (`absent`) and `cp_b = cp_3` (`included`, `rec_b = reinst_2`, valid RFC 9162 `checkpoints_proof`). `verify_log_fraud` returns **`ADMIT (fraud_proven=True)`** and permanently writes **`LOG_COMPROMISED`** to `FencedJournal`, destroying **100%** of the honest log's historical and future credentials, notary acts, and releases (even unrelated innocent entries). The identical kill-switch also works cross-handover (`cp_a = L1.cp_1` absent, `cp_b = L2.cp_2` reinstated) and even on adjacent checkpoints or genesis `seq == 1` if an honest operator emits `revoke (state_seq=1) -> reinstate (state_seq=2)` within a single batch.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_01_mode3_honest_reinstatement_killswitch.py
```
Observed: `verify_log_fraud` returns `ADMIT (closure_cause='LOG_COMPROMISED')` on both same-log and cross-handover honest logs; subsequent verification of an unrelated innocent act returns `REFUSE: LOG_COMPROMISED`.

#### Minimal Surgical Fix
1. **Protocol/Spec (`SPEC-05 §6` item 3 & 4.2):** Explicitly specify whether a single checkpoint batch may contain at most one state transition per `denial_key` (recommended: **yes**, enforce 1 transition per `denial_key` per checkpoint).
2. **Code (`tools/seallink_verifier.py:7213-7229`):** Restrict the initial-entry checks (`rbp["type"] != "seallink-log-revocation/1" or rbp["state_seq"] != 1`) in `struct_bad_abs` strictly to **same-log adjacent checkpoints** (`is_adjacent = (cp_a_lid == log_id and seq_b == seq_a + 1)`):
   ```python
   domain_bad_abs = (
       rbp["network"] != self.pinned_network
       or rbp["genesis"] != self.pinned_genesis
       or rbp["role"] != role
       or rbp["log_id"] not in valid_lids
       or rbp["denial_key"] != spa["key_str"]
       or not _same_actor_reg(rbp["issuer"], cp_a["payload"]["issuer"])
   )
   is_adj_abs = (cp_a_lid == log_id and seq_b == seq_a + 1)
   init_bad_abs = is_adj_abs and (rbp["type"] != "seallink-log-revocation/1" or rbp["state_seq"] != 1)
   if domain_bad_abs or init_bad_abs:
       rev_ok = True
   ```
   (If a single checkpoint batch is allowed to perform multiple transitions on one key, then `init_bad_abs` must be removed from both genesis `seq == 1` and absent-slot transitions altogether, leaving only `domain_bad_abs` and signature fraud.)

---

### F-02 [`BLOCKER`] — Complete 3-Mode Fraud Evasion & Silent `denials_root` Wipe via Corrupted `prev_checkpoint_id` (Plus Post-Terminal Continuation)

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:7315-7325` (`verify_log_fraud`, Mode 4 `invalid_checkpoint_chain`)
  - `tools/seallink_verifier.py:6486-6566` (`_verify_0x14_utxo_chain`)
  - `tools/seallink_verifier.py:6738-6741` (`verify_log_checkpoint`)
  - `spec/SPEC-05-contracts-and-credentials.md:172`
- **PoC:** `audit-artifacts/spec2-logs/poc_02_3mode_fraud_evasion_prev_checkpoint_id.py`

#### Technical Root Cause & Exploit
Two flaws combine to create a complete 3-mode fraud evasion and `denials_root` wipe:
1. In Mode 4 (`invalid_checkpoint_chain`, `tools/seallink_verifier.py:7315-7323`), `np_c.get("prev_checkpoint_id") == prev_oid` is treated as a **required precondition** rather than checking on-chain spend of `(cp_prev_txid, 1)` and flagging `prev_checkpoint_id != prev_oid` (or `pp_c["terminal"] is True`) as fraud:
   ```python
   chain_proven = (
       pp_c["seq"] == k - 1
       and np_c.get("prev_checkpoint_id") == prev_oid
       and sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]
       and (...)
   )
   ```
2. In `_verify_0x14_utxo_chain:6562`, every backward step past the first pushes `exp_oid = None`:
   ```python
   stack.append([{"txid": cand_tid, "vout": 1}, rem - 1, None, path_txids | {cur_op["txid"]}, None, 0])
   ```
   So when walking from `cp_3` back to a journaled `ex_head = cp_1`, line `6507` (`exp_oid is None or exp_oid == ex_head["checkpoint_object_id"]`) evaluates to `True`, allowing even a **stateful verifier that already persisted `cp_1`** to admit `cp_3` and overwrite `journal.log_heads`!

**End-to-End Exploit:**
1. Dishonest notary `N1` revokes malware `M` via `target:<M>|*` in `cp_1` (`tx_1`).
2. `N1` confirms `cp_2` (`tx_2` spending `(tx_1, 1)`) with `prev_checkpoint_id = fake_oid != object_id(cp_1.payload)`, `checkpoints_root = ckpt_leaf(1, fake_oid)`, and **`denials_root = SMT_EMPTY_ROOT`** (wiping `target:<M>|*`).
3. `N1` confirms `cp_3` (`tx_3` spending `(tx_2, 1)`) chaining cleanly from `cp_2` with `denials_root = SMT_EMPTY_ROOT`.
4. **Result:**
   - Fresh verifiers admit `cp_2` and `cp_3`.
   - Stateful verifiers (already holding `cp_1` in `journal.log_heads`) admit `cp_3` and overwrite `journal.log_heads` with `SMT_EMPTY_ROOT`.
   - `hardened` Gatekeeper (`verify_artifact_ticket`) using `cp_3` as `absent_notary_proof` **ADMITS the previously `target:`-vetoed malware `M`**.
   - **ALL 3 Fraud Modes (`revocation_omission`, `illegal_reversion`, and `invalid_checkpoint_chain` on both `(cp_1, cp_2)` and `(cp_2, cp_3)`) REFUSE `CHAIN_FRAME_INVALID`** (`cp_1` is absent from `cp_2`/`cp_3.checkpoints_root` breaking Modes 2 & 3; `cp_2.prev_checkpoint_id != object_id(cp_1)` fails Mode 4's precondition; `cp_3` chains cleanly from `cp_2`).
5. **Post-Terminal Continuation (Part B):** Similarly, spending `(cp_1_txid, 1)` of a `terminal = true` (`handover_next_policy`) checkpoint with a same-`log_id` `cp_2` (`seq = 2`) **ADMITS** on fresh verifiers and **evades Mode 4** because Mode 4 never checks `pp_c["terminal"] is True`.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_02_3mode_fraud_evasion_prev_checkpoint_id.py
```

#### Minimal Surgical Fix
In `verify_log_fraud` Mode 4 (`tools/seallink_verifier.py:7305-7325`) and `SPEC-05 §6` item 4.3:
1. Authenticate `cp_prev` and `cp_next` on the real `0x14` UTXO chain (see F-03) and prove on-chain direct spend: `np_c["prev_log_outpoint"] == {"txid": f_res["cp_prev_txid"], "vout": 1}` and `cp_next_tx` spends `(cp_prev_txid, 1)`.
2. Prove `invalid_checkpoint_chain` fraud whenever **ANY** of the following holds:
   - `pp_c["terminal"] is True` (illegal continuation of a terminal log under the same `log_id`);
   - `pp_c["seq"] != k - 1` (sequence jump/regression on direct `vout 1` spend);
   - `np_c.get("prev_checkpoint_id") != prev_oid` (broken `prev_checkpoint_id` link);
   - `sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]` AND (`np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(peaks, k - 2, sl.ckpt_leaf(k - 1, prev_oid))` OR `np_c["cumulative_entries_count"] != pp_c["cumulative_entries_count"] + np_c["batch_count"]`).
3. Note: in `schemas/log.schema.json#/$defs/LogFraudProof` Mode 4, make `peaks` optional when proving `terminal == True`, `seq != k - 1`, or `prev_checkpoint_id != prev_oid` (or accept `peaks: []` for those subcases).

---

### F-03 [`BLOCKER`] — `_auth_cp` in `verify_log_fraud` Never Verifies `prev_log_outpoint` Spend or `0x14` UTXO Chain (Hot-Key-Only Remote Log Kill)

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:6933-6972` (`verify_log_fraud` -> `_auth_cp`)
  - `spec/SPEC-05-contracts-and-credentials.md:165`
  - `profiles/PROFILE-artifact-v1.md:96`
- **PoC:** `audit-artifacts/spec2-logs/poc_03_unchained_0x14_hot_key_killswitch.py`

#### Technical Root Cause & Exploit
`SPEC-05 §6` item 4 retired offline Mode 1 equivocation specifically so that *"leaking a hot `link.<role>` key alone can never retroactively kill historical log entries"*, and `PROFILE-artifact-v1 §5` recommends placing `log_seal` (ECDSA) in separate HSM/cold custody from the hot `link.<role>` BIP-340 signer.

However, `_auth_cp` (`tools/seallink_verifier.py:6933-6972`) checks ONLY that `tx` has a confirmed `OP_RETURN 0x14` matching `content_addr(cp_e)` and a valid `link.<role>` signature at `h_c`. It **NEVER checks** that `tx` spent `cp_e.payload.prev_log_outpoint`, that `seq == 1` has `prev_log_outpoint == genesis_seal_outpoint`, or that `tx` lies on the log's single-use-seal `0x14` UTXO chain (`_verify_0x14_utxo_chain`).

**Exploit:** An attacker who compromises **only** the hot `link.<role>` key (with **zero** access to `log_seal`) spends their own unrelated UTXO in a confirmed decoy transaction carrying `OP_RETURN 0x14` committing a deliberately malformed `cp_fake` (`log_id = L_honest`, `seq = 1`, `checkpoints_root = 00*32`). While `verify_log_checkpoint` properly rejects `cp_fake` (`CHAIN_FRAME_INVALID`), `verify_log_fraud` Mode 4 accepts it, returns **`ADMIT (fraud_proven=True)`**, and permanently writes **`LOG_COMPROMISED`**, retroactively wiping **100%** of historical pre-compromise entries that `0x0b` `h_c` and Mode-1 retirement were designed to preserve.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_03_unchained_0x14_hot_key_killswitch.py
```

#### Minimal Surgical Fix
Inside `_auth_cp` (`tools/seallink_verifier.py:6933-6972`), verify single-use-seal chain membership before accepting any checkpoint in a fraud proof:
1. Enforce canonical `vout 0` `OP_RETURN` layout (matching `verify_log_checkpoint:6611-6620`).
2. Verify `cp_p["prev_log_outpoint"]` was genuinely spent by `tx` (matching `verify_log_checkpoint:6625-6634`).
3. For `cp_p["seq"] == 1`, require `cp_p["prev_log_outpoint"] == cp_p["genesis_seal_outpoint"]`.
4. For `cp_p["seq"] >= 2`, require `self._verify_0x14_utxo_chain(cp_p["seq"], cp_p["prev_log_outpoint"], cp_p["prev_checkpoint_id"], cp_p["genesis_seal_outpoint"], chain, ex_head=None)` (sharing the call-wide step budget per F-10).

---

### F-04 [`BLOCKER`] — `verify_log_checkpoint` `same_as_journal_head` Omits `cp_txid == ex_head["checkpoint_txid"]`, Enabling Decoy-TX Replay of Revoked State & Heartbeat Bypass

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:6731-6741, 6743-6770` (`verify_log_checkpoint`)
- **PoC:** `audit-artifacts/spec2-logs/poc_04_same_state_id_decoy_head_replay.py`

#### Technical Root Cause & Exploit
At `tools/seallink_verifier.py:6731-6741`:
```python
ex_state_id_chk = ex_head.get("checkpoint_state_id", ex_head.get("checkpoint_object_id")) if ex_head is not None else None
same_as_journal_head = (
    ex_head is not None
    and p["seq"] == ex_head["max_seq"]
    and cp_state_id == ex_state_id_chk
    and not ex_head_orphaned
)
if not same_as_journal_head:
    ...
    if not self._verify_0x14_utxo_chain(...):
        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
```
Because `same_as_journal_head` does **NOT** check `cp_txid == ex_head["checkpoint_txid"]` and `checkpoint_state_id` intentionally strips `prev_log_outpoint`:
1. Suppose a stateful verifier already persisted honest `cp_3` (`tx_3`, height `749210`, unrevoked) in `journal.log_heads`.
2. The honest operator then confirms matured `cp_4` (`tx_4`, spending `(tx_3, 1)`), **revoking** credential `C`. Replaying real `(cp_3, tx_3)` properly fails `CHAIN_FRAME_INVALID` because `(tx_3, 1)` is spent.
3. A hot-key-only attacker (zero `log_seal` access) or dishonest operator clones `cp_3.payload` changing **only** `prev_log_outpoint` to an attacker-controlled UTXO (`checkpoint_state_id` remains identical!), signs `cp_3_clone`, and anchors it in a decoy transaction `tx_3_clone` at a fresh height `749999` with an **unspent** `vout 1 = cp_3.next_log_policy`.
4. Presenting `(cp_3_clone, tx_3_clone)` to the stateful verifier hits `same_as_journal_head == True`, **skips `_verify_0x14_utxo_chain` completely**, checks `_check_vout1_liveness` against the unspent decoy `(tx_3_clone, 1)` instead of the spent `(tx_3, 1)`, and returns `confirmed_height = 749999` (also resetting `heartbeat_max_blocks`!). The **revoked credential `C` is ADMITTED**.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_04_same_state_id_decoy_head_replay.py
```

#### Minimal Surgical Fix
Require `cp_txid == ex_head["checkpoint_txid"]` inside `same_as_journal_head` (`tools/seallink_verifier.py:6732-6737`):
```python
same_as_journal_head = (
    ex_head is not None
    and p["seq"] == ex_head["max_seq"]
    and cp_state_id == ex_state_id_chk
    and cp_txid == ex_head["checkpoint_txid"]
    and not ex_head_orphaned
)
```
When `ex_head` is NOT orphaned, `cp_txid != ex_head["checkpoint_txid"]` will then run `_verify_0x14_utxo_chain` and fail (since no second confirmed tx on the active chain can spend the same `log_seal` chain at `seq == max_seq`).

---

### F-05 [`BLOCKER`] — Mode 2 `revocation_omission` Off-By-One (`<` vs `<=`) Enables Same-`state_seq` Revocation/Reinstatement Equivocation Evading ALL 3 Fraud Modes

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:7088-7102` (`verify_log_fraud`, Mode 2 `revocation_omission`)
  - `spec/SPEC-05-contracts-and-credentials.md:166`
- **PoC:** `audit-artifacts/spec2-logs/poc_05_mode2_same_state_seq_equivocation.py`

#### Technical Root Cause & Exploit
Compare Mode 3 (`tools/seallink_verifier.py:7273`), which correctly uses `<=` (`rbp["state_seq"] <= rap["state_seq"]`) for distinct records, against Mode 2 (`tools/seallink_verifier.py:7088-7090`):
```python
if not rb_domain_ok or rbp["state_seq"] < rp["state_seq"]:
    smt_omitted = True
elif sl.content_addr(rec_b) != sl.content_addr(rev):
    ...  # ONLY checks if rec_b signature is invalid!
```
Because two distinct state records for the same `denial_key` can never legitimately share the same `state_seq`:
1. At `cp_1`, dishonest operator revokes `cred` with `rev_1` (`state_seq = 1`).
2. At `cp_2`, dishonest operator includes `rev_2` (`seallink-log-revocation/1`, **`state_seq = 2`**, `prev_record_id = content_addr(rev_1)`) in `cp_2.batch_root` (`0x02`), while committing a validly signed **`seallink-log-reinstatement/1` `reinst_2`** at the **exact same `state_seq = 2`** (`prev_record_id = content_addr(rev_1)`) in `cp_2.denials_root`.
3. `verify_credential` against `cp_2` returns **`ADMIT`** (reinstated!).
4. **ALL 3 Fraud Modes REFUSE `CHAIN_FRAME_INVALID`:**
   - **Mode 2 (`revocation_omission`):** `2 < 2` is `False`, and `reinst_2` has a valid signature -> `smt_omitted = False`.
   - **Mode 3 (`illegal_reversion`, `cp_1 -> cp_2`):** `rev_1` (`state_seq = 1`) -> `reinst_2` (`state_seq = 2`, matching `prev_record_id`, valid signature) -> `rev_ok = False`.
   - **Mode 4 (`invalid_checkpoint_chain`):** checkpoint chain is valid -> `chain_proven = False`.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_05_mode2_same_state_seq_equivocation.py
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:7088` and `SPEC-05 §6` item 4.1 (2b), trigger unconditional fraud whenever `content_addr(rec_b) != content_addr(rev)` and `rbp["state_seq"] <= rp["state_seq"]`:
```python
if not rb_domain_ok or (sl.content_addr(rec_b) != sl.content_addr(rev) and rbp["state_seq"] <= rp["state_seq"]):
    smt_omitted = True
elif sl.content_addr(rec_b) != sl.content_addr(rev):
    ...
```

---

### F-06 [`BLOCKER`] — `verify_artifact_ticket` `hardened` Mode `target:` Veto, `LOG_COMPROMISED`, and `heartbeat_max_blocks` Bypassed via `0x04` Act of Log-Pinned Trusted Notary

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:7791-7886, 7906-7915` (`verify_artifact_ticket`)
  - `profiles/PROFILE-artifact-v1.md:33-35`
- **PoC:** `audit-artifacts/spec2-logs/poc_06_gatekeeper_hardened_target_veto_bypass.py`

#### Technical Root Cause & Exploit
When `GatekeeperPolicy.trusted_notaries[]` pins `log_id = L1` for trusted notary `N1` in `hardened` mode, `verify_artifact_ticket` is required to verify `N1`'s pinned `0x14` log `L1` for `target:<target_id>|*` non-revocation, `LOG_COMPROMISED` closure, and `heartbeat_max_blocks`.

However, inside the `for ne in tp["notarizations"]:` loop:
1. Lines `7791-7793` unconditionally mark `seen_trusted_notaries.add(n_key)` and `seen_trusted_log_ids.add(tn_match["log_id"])`.
2. Line `7800` branches on `if np["lifecycle"] == "log_tracked":` vs `else:` (line `7878`), which calls `self.verify_notary_act(n_env, ne.get("anchor_txid"), ...)` for `eternal` or `revocable` `0x04` acts — **never checking `L1`'s `target:<target_id>|*` SMT proof, `LOG_COMPROMISED` closure, or `heartbeat_max_blocks`**.
3. Later at line `7909`, the mandatory `hardened`-mode `absent_notary_proofs` loop skips `N1` because `tn_key in seen_trusted_notaries`!

**Exploit:** Even after `N1` publishes a `target:<M>|*` revocation in `L1` vetoing malware `M` (or after `L1` is permanently closed `LOG_COMPROMISED` in `journal`, or after `L1`'s heartbeat goes stale), an attacker includes an earlier `0x04` `eternal` notarization from `N1` (even an `"inconclusive"` one!) alongside `N2`'s `"pass"` notarization and omits `N1` from `absent_notary_proofs`. `verify_artifact_ticket` in `hardened` mode returns **`ADMIT`** for malware `M`.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_06_gatekeeper_hardened_target_veto_bypass.py
```

#### Minimal Surgical Fix
In `verify_artifact_ticket` (`tools/seallink_verifier.py:7791-7886, 7906-7915`):
- Track `verified_log_checked_notaries: set[str]` separately from `seen_trusted_notaries`, adding `n_key` (and `tn_match["log_id"]` to `seen_trusted_log_ids`) **only** when `np["lifecycle"] == "log_tracked"` and its `target:<target_id>|*` SMT check against `tn_match["log_id"]` succeeded.
- For any trusted notary with a pinned `tn["log_id"]` that presented a non-`log_tracked` (`0x04`) notarization, require either rejecting non-`log_tracked` acts for log-pinned notaries in `hardened` mode OR still requiring a verified `absent_notary_proof` against `tn["log_id"]` (checking `LOG_COMPROMISED`, `heartbeat_max_blocks`, and `target:<target_id>|*` SMT proof).

---

### F-07 [`HIGH`] — Mode 3 Genesis `seq == 1` False-Positive Kill-Switch on Honest Queued Key Rotation (`h_lo_incl = None` Violates `SPEC-05 §6` `[h_0, h_b]`)

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:7156, 6981-6991` (`verify_log_fraud`, `_check_rec_sig_window`)
  - `spec/SPEC-05-contracts-and-credentials.md:171`
- **PoC:** `audit-artifacts/spec2-logs/poc_07_genesis_queued_rotation_false_positive.py`

#### Technical Root Cause & Exploit
`SPEC-05 §6` item 4.2 explicitly specifies that for genesis `seq == 1`, `rec_b`'s signature/policy must be checked against **every** `(owner_policy, link.<role>)` policy active across **`[h_0, h_b]`** so honest operators who rotate `link.<role>` while a genesis `rec_b` is queued never suffer false `LOG_COMPROMISED`.

However, `tools/seallink_verifier.py:7156` calls:
```python
is_bad_g, nc_err_g = _check_rec_sig_window(rec_b, None, h_b)
```
Passing `h_lo_incl = None` causes `_check_rec_sig_window:6981-6991` to evaluate **only** `{h_b}`! If an honest operator queues `rec_b` signed under `K1` at `h = 749202`, rotates `K1 -> K2` at `h = 749205`, and confirms genesis `cp_1` (signed under `K2`) at `h_b = 749210`, submitting Mode 3 genesis fraud evaluates only `h = 749210` (`K2`), gets `WIRE_SIGNATURE`, and **falsely kills the honest log with `LOG_COMPROMISED`**.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_07_genesis_queued_rotation_false_positive.py
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:7156`, resolve `h_0` from the registration's first confirmed update height and pass `h_0` (failing non-conclusively with `NAME_HISTORY_UNAVAILABLE` if unavailable):
```python
iss_nrec_g = chain.get_name_for_registration(rbp["issuer"]["name"], rbp["issuer"]["registration"], historical=True)
if not isinstance(iss_nrec_g, dict) or not iss_nrec_g.get("updates") or iss_nrec_g["updates"][0].get("confirmed_height") is None:
    return VerifierResult("REFUSE", "NAME_HISTORY_UNAVAILABLE")
h_0_g = int(iss_nrec_g["updates"][0]["confirmed_height"])
is_bad_g, nc_err_g = _check_rec_sig_window(rec_b, h_0_g, h_b)
```

---

### F-08 [`HIGH`] — Unauthenticated Remote Verifier Crash (`KeyError: 'next_log_vout'`) via Wire-Valid Terminal `checkpoint` Hint

- **Severity:** `HIGH` (Remote Unauthenticated DoS / Crash)
- **Citations:**
  - `tools/seallink_verifier.py:6702` (`verify_log_checkpoint`)
  - `tools/seallink_verifier.py:7416-7429` (`_verify_log_tracked_item`)
- **PoC:** `audit-artifacts/spec2-logs/poc_08_terminal_prev_cp_keyerror_crash.py`

#### Technical Root Cause & Exploit
In `verify_log_checkpoint:6699-6716`, `prev_tx_ok` indexes `pp["next_log_vout"]` and `pp["next_log_policy"]` **before** line `6711` checks `pp["terminal"] is False`. Meanwhile, `_verify_log_tracked_item:7416-7429` automatically forwards an untrusted `checkpoint` (`cp`) as `prev_cp_env` (with `prev_cp_txid = cp_txid`) whenever `head_cp.payload.log_id == cp.payload.log_id` and `head_cp.payload.seq == cp.payload.seq + 1`.

Any unauthenticated attacker (zero key compromise) can take any publicly observed `seq >= 2` confirmed `head_checkpoint`, craft a wire- and schema-valid self-signed permanent-EOL (`terminal: true`, omitting `next_log_vout`) `checkpoint` at `seq = head_cp.seq - 1`, and pass it inside a `seallink-ticket/1` (or `log_ctx` to `verify_credential` / `verify_notary_act` / `verify_release`), triggering an unhandled **`KeyError: 'next_log_vout'`** crashing the verifier.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_08_terminal_prev_cp_keyerror_crash.py
```

#### Minimal Surgical Fix
Guard `prev_tx_ok` on `pp["terminal"] is False` (`tools/seallink_verifier.py:6699-6706`):
```python
prev_tx_ok = (
    pp["terminal"] is False
    and (
        prev_cp_txid is None
        or (
            prev_op == {"txid": prev_cp_txid, "vout": pp["next_log_vout"]}
            and prev_out.get("script_pubkey_hex") == sl.compile_script_policy(pp["next_log_policy"])[0].hex()
            and self._decode_opreturn_tx(chain.get_tx(prev_cp_txid), expected_action="0x14", expected_commitment=prev_caddr) is not None
        )
    )
)
```

---

### F-09 [`HIGH`] — Reorg-Skip Equivocation Bypasses `FencedJournal` `checkpoint_state_id` Check When Advancing `seq > max_seq` Across a Reorg

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:6738-6741, 6806-6826` (`verify_log_checkpoint`)
  - `spec/SPEC-05-contracts-and-credentials.md:158, 165`
- **PoC:** `audit-artifacts/spec2-logs/poc_09_reorg_skip_equivocation_bypass.py`

#### Technical Root Cause & Exploit
With offline Mode 1 retired, `FencedJournal` `checkpoint_state_id` comparison (`tools/seallink_verifier.py:6807`) is the sole defense preventing a dishonest operator from equivocating across a chain reorg. However, line `6807` checks ONLY `p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id`.

**Exploit:**
1. Verifier 1 verifies `cp_2_A` (`seq = 2`, block `B2_A`, `checkpoint_state_id = S_2A`) and persists `journal.log_heads[L] = {max_seq: 2, block_hash: B2_A, checkpoint_state_id: S_2A}`.
2. A 1-block reorg orphans `B2_A`. On the winning fork, the dishonest operator confirms a **divergent** `cp_2_B` (`seq = 2`, `checkpoint_state_id = S_2B != S_2A`, e.g., omitting an item or denial from `cp_2_A`) followed immediately by `cp_3_B` (`seq = 3`).
3. Presenting `cp_3_B` directly to Verifier 1 sees `ex_head_orphaned = True` (`eff_ex_head = None`), skips line `6807` because `3 != 2`, hits `p["seq"] > ex_head["max_seq"]`, and **silently overwrites `journal.log_heads[L]` with `cp_3_B`** with zero `LOG_COMPROMISED` detection!
4. Meanwhile, `cp_2_A` is orphaned (not confirmed on the active chain), so Modes 2/3/4 cannot close the log either (`CRED_ANCHOR_MISSING`).

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_09_reorg_skip_equivocation_bypass.py
```

#### Minimal Surgical Fix
When `ex_head is not None and ex_head_orphaned and p["seq"] > ex_head["max_seq"]`:
- Require the presenter to supply an inclusion proof of `ex_head`'s `seq = ex_head["max_seq"]` checkpoint (`cp_at_ex_seq` confirmed on the new active chain + RFC 9162 `checkpoints_proof` inside `p["checkpoints_root"]`), verify `checkpoint_state_id(cp_at_ex_seq.payload) == ex_head["checkpoint_state_id"]`, and **immediately record `LOG_COMPROMISED`** if `checkpoint_state_id` diverged (or refuse `CHAIN_FRAME_INVALID` if `cp_at_ex_seq` is withheld!). That guarantees honest RBF reorgs (identical `checkpoint_state_id`) continue cleanly while making reorg-skip equivocation impossible!

---

### F-10 [`HIGH`] — `max_total_0x14_steps = 16384` Cold-Walk Budget Is Reset Per Hop Instead of Shared Cumulatively Across `predecessor_chain` (65× DoS Amplification)

- **Severity:** `HIGH` (Algorithmic / I/O DoS + Direct Spec Violation)
- **Citations:**
  - `tools/seallink_verifier.py:6485` (`_verify_0x14_utxo_chain`)
  - `tools/seallink_verifier.py:6303-6318` (`_authenticate_predecessor_chain`)
  - `spec/SPEC-05-contracts-and-credentials.md:152`
- **PoC:** `audit-artifacts/spec2-logs/poc_10_cold_walk_budget_reset_per_hop.py`

#### Technical Root Cause & Exploit
`SPEC-05 §6` item 2 mandates:
> *"Across an entire verification call (including any `predecessor_chain` hops), verifiers MUST enforce a cumulative cold-walk UTXO budget of **`max_total_0x14_steps = 16384`** (refusing `CHAIN_FRAME_INVALID` if exceeded)."*

In `tools/seallink_verifier.py:6485`, `steps_left = self.max_total_0x14_steps` is initialized as a **fresh local variable** on every `_verify_0x14_utxo_chain` invocation. Consequently, a single `verify_log_checkpoint` call with a 64-hop `predecessor_chain` gets `65 × 16,384 = 1,064,960` UTXO steps (and `_verify_log_tracked_item` / `verify_artifact_ticket` multiply this further across `cp`, `state_record_inclusion`, 32 notarizations, and 32 absent-notary proofs). In `poc_10`, a 4-hop chain with 28 total steps (`4 × 7`) **ADMITS** under `max_total_0x14_steps = 10`.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_10_cold_walk_budget_reset_per_hop.py
```

#### Minimal Surgical Fix
Pass a single mutable budget counter `_step_budget: list[int] | None = None` initialized once to `[self.max_total_0x14_steps]` at the top-level verification entrypoint (`verify_log_checkpoint`, `_verify_log_tracked_item`, `verify_log_fraud`, `verify_artifact_ticket`) and threaded into `_authenticate_predecessor_chain`, recursive/internal `verify_log_checkpoint`, `_verify_state_record_inclusion_height`, and `_verify_0x14_utxo_chain`:
```python
budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
...
if budget[0] <= 0:
    return False
budget[0] -= 1
```

---

### F-11 [`HIGH`] — `expected_log_id` / Pinned `log_id` Fails Across Legitimate `L1 -> L2` Handovers in All 4 Entrypoints AND Drops Cross-Handover Provisional Gossip Revocations

- **Severity:** `HIGH` (Spec Violation + Handover Lockout + Provisional Gossip Revocation Bypass)
- **Citations:**
  - `tools/seallink_verifier.py:7381-7384` (`_verify_log_tracked_item`)
  - `tools/seallink_verifier.py:7675, 7682, 7718, 7812, 7911, 7926` (`verify_artifact_ticket`)
  - `spec/SPEC-05-contracts-and-credentials.md:143`
  - `profiles/PROFILE-artifact-v1.md:29`
- **PoC:** `audit-artifacts/spec2-logs/poc_11_expected_log_id_handover_and_gossip_bypass.py`

#### Technical Root Cause & Exploit
Both `SPEC-05 §6` item 1 and `PROFILE-artifact-v1 §2` item 3 explicitly require `expected_log_id` / policy-pinned `log_id` to succeed whenever the pinned `log_id` matches the verified head checkpoint's `log_id` **OR any authenticated predecessor in its handover chain (`expected_log_id in valid_lids`)**.

Instead, all 4 entrypoints compare strictly against `head_cp.payload.log_id` BEFORE authenticating `predecessor_chain`:
1. `_verify_log_tracked_item:7381-7384` refuses `CHAIN_FRAME_INVALID` for `verify_credential`, `verify_notary_act`, and `verify_release` pinning `L1` once `L1` hands over to `L2`.
2. `verify_artifact_ticket:7718` (release), `7812` (present notarization), and `7911, 7926` (absent notary proof) refuse `ARTIFACT_POLICY_DENIED` / `TICKET_PROOF_INVALID` when policy pins `L1` and the actor hands over `L1 -> L2`.
3. **Security Bypass (`verify_artifact_ticket:7675, 7682`):** For `provisional_revocations`, `tn["log_id"] == prp["log_id"]` (and `tr["log_id"] == prp["log_id"]`) silently **ignores** a valid live-key-signed provisional gossip revocation whenever the gossip revocation's `log_id` is an authenticated predecessor or handed-over successor of the policy-pinned `log_id` — causing Gatekeeper to **`ADMIT` a gossipped-revoked artifact**!

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_11_expected_log_id_handover_and_gossip_bypass.py
```

#### Minimal Surgical Fix
1. In `_verify_log_tracked_item`, move the `expected_log_id` check to **after** `verify_log_checkpoint(head_cp, ...)` and check `if expected_log_id is not None and expected_log_id not in valid_lids: return False, proof_err, {}`.
2. In `verify_artifact_ticket`:
   - For releases (`7718`), present notarizations (`7812`), and absent-notary proofs (`7911, 7926`), check `pinned_lid in valid_lids` after authenticating `head_checkpoint` + `predecessor_chain` (and match `absent_notary_proofs` by authenticated `valid_log_ids` rather than only exact `ap_item["log_id"] == tn_lid`).
   - For `provisional_revocations` (`7675, 7682`), do **not** drop a valid live-key-signed revocation from a trusted notary/release issuer (`_same_actor_reg` + `verify_issuer_role_at_height(..., resolve_at_tip=True)`) merely because `prp["log_id"] != tn["log_id"]` — or match `prp["log_id"]` against the union of policy-pinned `log_id` and authenticated `valid_log_ids` from the ticket!

---

### F-12 [`HIGH`] — `resolve_name` Retroactively Destroys Historical Eternal & `log_tracked` Documents and Permanently Bricks Names on Non-JCS / Non-`SIGHASH_ALL` / Registrar Updates

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:2191-2219` (`resolve_name`)
  - `spec/SPEC-02-ledger-and-names.md:137-138, 231-235`
  - `spec/SPEC-05-contracts-and-credentials.md:93, 95`
- **PoC:** `audit-artifacts/spec2-logs/poc_12_resolve_name_retroactive_history_taint.py`

#### Technical Root Cause & Exploit
In `resolve_name:2191-2219`, the `hist_origins` loop scans **every** update in `updates[]` and enforces `sl.jcs_validate(raw_val_s.encode("utf-8"), max_bytes=520)` -> `NAME_VALUE_INVALID` **before** checking authorship (`firstupdate_self_funded` / `_is_owner_authored_update`) AND **without gating on `confirmed_height <= at_height`**.

This breaks three explicit protocol invariants simultaneously:
1. **Subject/Issuer Transfer Survival (`SPEC-05 §4.1`):** If a diploma holder later transfers their name and the buyer writes ordinary non-JCS Namecoin DNS JSON (e.g., `{"ip": "1.2.3.4"}` containing whitespace), the subject's earlier eternal/`log_tracked` diploma anchored at `h_anchor < h_transfer` is **retroactively destroyed** (`NAME_VALUE_INVALID`).
2. **Forward-Only `0x15..0x1f` Preservation (`SPEC-02 §5.2`):** A future `0x15..0x1f` protocol upgrade that writes a v2 name value (>520B or non-v1 JCS) at `h_frame > h_anchor` retroactively destroys all earlier historical eternal/`log_tracked` documents at `h_anchor < h_frame` (`NAME_VALUE_INVALID`).
3. **Non-`SIGHASH_ALL` & Registrar Anti-Taint (`SPEC-02 §3.3`):** A non-`SIGHASH_ALL` update or registrar-funded `OP_NAME_FIRSTUPDATE` (`firstupdate_self_funded = False`) carrying a non-JCS placeholder permanently bricks the registration (`NAME_VALUE_INVALID`) even after a clean owner-authored `SIGHASH_ALL` self-update.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_12_resolve_name_retroactive_history_taint.py
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:2192-2219`:
1. Skip updates strictly after `at_height` when evaluating historically (`if at_height is not None and u.get("confirmed_height") is not None and int(u["confirmed_height"]) > at_height: continue`).
2. Check owner authorship (`idx_o == 0 and not firstupdate_self_funded`, or `not self._is_owner_authored_update(...)`) **before** validating JCS / returning `NAME_VALUE_INVALID`!

---

### F-13 [`HIGH`] — `verify_credential` and `verify_notary_act` Write Permanent `CRED_REVOKED_FOR_CAUSE` Closures on Unconfirmed or Script-Mismatched Revocable Seals

- **Severity:** `HIGH` (Permanent Journal Poisoning / DoS + Direct `SPEC-02 §6.1` Violation)
- **Citations:**
  - `tools/seallink_verifier.py:6034-6054` (`verify_credential`)
  - `tools/seallink_verifier.py:6154-6170` (`verify_notary_act`)
  - `spec/SPEC-02-ledger-and-names.md:259-263` (`SL-LDGR-011`)
- **PoC:** `audit-artifacts/spec2-logs/poc_13_premature_closure_unconfirmed_mismatched_seal.py`

#### Technical Root Cause & Exploit
`SPEC-02 §6.1` mandates that a seal whose creation transaction is **unconfirmed** or whose output script **mismatches `compile(seal.script_policy)`** has state `unavailable` and MUST refuse `SEAL_UNAVAILABLE` **without writing any permanent closure**.

Both `verify_credential:6034-6054` and `verify_notary_act:6154-6170` inspect `out.get("spent_by_txid")` + `0x0a`/`0x05` and immediately call `journal.record_closure(..., "CRED_REVOKED_FOR_CAUSE")` **before** calling `evaluate_seal` — completely bypassing the confirmation and `script_pubkey_hex == compile(seal["script_policy"])` checks! Spending an unconfirmed or script-mismatched output with any `0x0a`/`0x05` `OP_RETURN` permanently poisons `FencedJournal` with an irreversible `CRED_REVOKED_FOR_CAUSE` closure.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_13_premature_closure_unconfirmed_mismatched_seal.py
```

#### Minimal Surgical Fix
In both `verify_credential:6035-6054` and `verify_notary_act:6155-6170`, verify the creation tx is confirmed and `out["script_pubkey_hex"] == sl.compile_script_policy(seal["script_policy"])[0].hex()` **before** inspecting `spent_by_txid` / `0x0a` / `0x05` or writing any closure (or delegate seal confirmation + script matching directly to `evaluate_seal` first). Also note: `verify_notary_act` should accept an optional `withdrawal_doc` parameter matching `verify_credential` for `0x05` verification parity.

---

### F-14 [`MEDIUM`] — Malformed / Invalid-Key `rec_b` in `denials_root` Causes Wire Step 8/9b to Reject Mode 2 & Mode 3 Fraud Proofs Before Closing Dishonest Log

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:6893, 1419, 1443-1447` (`verify_log_fraud`, `verify_wire_bytes`, `_collect_curve_key_errors`)
  - `schemas/log.schema.json:386, 417` (`LogFraudProof.rec_b`)
- **PoC:** `audit-artifacts/spec2-logs/poc_14_invalid_rec_b_evades_fraud_proof.py`

#### Technical Root Cause & Exploit
When a dishonest operator commits a forged `rec_b` into `cp_b.denials_root` (either omitting a confirmed `0x02` revocation or illegally populating an SMT slot) whose `signatures.policy` contains an invalid curve point (e.g. `ff*32`), `m > len(pks)`, unsorted `pks`, or a schema violation (e.g. `state_seq = 0`), auditors trying to submit `seallink-log-fraud/1` carrying that `rec_b` are rejected at `verify_log_fraud:6893` (`verify_wire_bytes` Step 8 `WIRE_MEMBER` or Step 9b `WIRE_KEY` / `WIRE_SIGNATURE`) **before** fraud evaluation ever runs. While the targeted item itself still fails closed in `_check_smt_denial`, the dishonest operator escapes 100% `LOG_COMPROMISED` closure of all other items in the log.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_14_invalid_rec_b_evades_fraud_proof.py
```

#### Minimal Surgical Fix
In `LogFraudProof` (`schemas/log.schema.json`) and `verify_log_fraud`, permit an optional raw preimage field `rec_b_raw_hex` (or skip `_collect_curve_key_errors` / `LogStateRecord` schema rejection specifically on `fraud_obj["rec_b"]` when `obj_type == "seallink-log-fraud/1"`), treating any `rec_b` whose hash matches `smt_proof.value` and that fails `LogStateRecord` wire/schema/key validation as **conclusive Mode 2 / Mode 3 fraud**!

---

### F-15 [`MEDIUM`] — `verify_verdict` Skips Validation of `prev_verdict_env`, `check_chain_observation`, and `contract_obj` Chain Pinning

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:8254-8291` (`verify_verdict`)
  - `spec/SPEC-05-contracts-and-credentials.md:74-80`
- **PoC:** `audit-artifacts/spec2-logs/poc_15_verify_verdict_unverified_prev_and_chain.py`

#### Technical Root Cause & Exploit
`verify_verdict` exhibits four gaps:
1. For `ordinal >= 2` (`8276-8278`), it checks only `vp.get("prev_verdict_id") != sl.object_id(prev_verdict_env["payload"])` — it **never** verifies `prev_verdict_env` via `_verify_object_wire(..., expected_type="seallink-verdict/1")`, never checks its moderator signature, never checks `prev_verdict_env["payload"]["ordinal"] == vp["ordinal"] - 1`, never checks `contract_id` or `grant_id` equality, and raises an unhandled **`KeyError: 'payload'`** if `prev_verdict_env` lacks `"payload"`.
2. It never calls `self.check_chain_observation(chain)` even when verifying `anchor_txid` (`0x03`) against `chain`, admitting verdicts on unreachable / IBD / void-bracket / disagreeing chains.
3. It never verifies `c_res["network"] == self.pinned_network` and `c_res["genesis"] == self.pinned_genesis`.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_15_verify_verdict_unverified_prev_and_chain.py
```

#### Minimal Surgical Fix
In `tools/seallink_verifier.py:8270-8291`:
1. Check `c_res["network"] == self.pinned_network and c_res["genesis"] == self.pinned_genesis` (`CHAIN_MISMATCH`).
2. When `anchor_txid is not None`, call `obs_err = self.check_chain_observation(chain, risk_class=2)` and refuse on error.
3. When `vp["ordinal"] >= 2`, validate `prev_verdict_env` with `_verify_object_wire(prev_verdict_env, expected_type="seallink-verdict/1")`, verify `prev_p["ordinal"] == vp["ordinal"] - 1`, `prev_p["contract_id"] == vp["contract_id"]`, `prev_p["grant_id"] == vp["grant_id"]`, `prev_p["network"] == vp["network"]`, `prev_p["genesis"] == vp["genesis"]`, `vp["prev_verdict_id"] == sl.object_id(prev_p)`, and verify `prev_verdict_env["signatures"]` under `{"m": 1, "pks": [mod["moderator_key"]]}`.

---

### F-16 [`LOW`] — Spec↔Code Refusal-Code Mismatch on `contract-ruling` Out-of-Range `disclosed_clause_indices`

- **Severity:** `LOW` (Spec↔Code Refusal-Code Mismatch)
- **Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md:125` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)
  - `tools/seallink_verifier.py:6103-6104` (`WIRE_INTEGER`)
  - `tools/build_draft16_suite.py:1210, 1232` (`WIRE_INTEGER`)
- **PoC:** `audit-artifacts/spec2-logs/poc_16_contract_ruling_refusal_code_mismatch.py`

#### Technical Root Cause
`SPEC-05 §5` item 1 mandates:
> *"When an optional `contract_obj` (`seallink-contract/1`) is supplied alongside a `contract-ruling`, verifiers MUST cross-check `id(contract_obj) == details.contract_id` and every `idx` in `disclosed_clause_indices` satisfies `idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)."*

However, `tools/seallink_verifier.py:6104` returns `WIRE_INTEGER` (and `tools/build_draft16_suite.py:1232` asserts `WIRE_INTEGER`). Independent conformant implementations following `SPEC-05 §5` will emit `CONTRACT_TERMS_MISMATCH` and diverge from the reference verifier/vectors.

#### Reproduction
```bash
python3.11 audit-artifacts/spec2-logs/poc_16_contract_ruling_refusal_code_mismatch.py
```

#### Minimal Surgical Fix
Align `spec/SPEC-05-contracts-and-credentials.md:125` and `tools/seallink_verifier.py:6104` (+ conformance vector `d16-h13-contract-ruling-clause-index-oob-refuse`) on ONE refusal code (`CONTRACT_TERMS_MISMATCH` is cleaner for cross-object validation against an external `contract_obj`, since `WIRE_INTEGER` belongs to single-document Step 9b wire validation).

---

## Areas Audited That Held Up Under Adversarial Probing

All items below were adversarially probed and empirically verified in `audit-artifacts/spec2-logs/verify_hardened_areas.py`:

| Domain / Invariant | Status | Notes / Citations |
| --- | --- | --- |
| **Canonical Fixed-Depth-256 Logical Binary SMT (`smt_root`, `smt_prove`, `smt_verify_proof`)** | **VERIFIED — NO EXPLOIT FOUND** | `tools/seallink_ref.py:2996-3132`. Enforces MSB-first bitmap popcount equality, rejects non-canonical `sib == D[h-1]` on 1-bits, rejects stray `value` on `"absent"`, and domain-separates empty/leaf/node hashes. |
| **Acyclic RFC 9162 `checkpoints_root` (`ckpt_leaf`, `rfc9162_*`)** | **VERIFIED — NO EXPLOIT FOUND** | `tools/seallink_ref.py:2857-2991`. Fuzz-checked `n = 1..64` for `mth`, `inclusion_proof`, `verify_inclusion`, `peaks`, `root_from_peaks`, and `append_leaf_to_peaks`; leaves correctly bind `uint64_be(seq) \|\| object_id(cp.payload)` (signature-independent). |
| **`fsverity_sha256_digest` & `artifact_target_id` Params Exclusion** | **VERIFIED — NO EXPLOIT FOUND** | `tools/seallink_ref.py:2782-2806`, `schemas/log.schema.json:6-58`. Matches Linux kernel `FS_IOC_MEASURE_VERITY` empty-file vector (`3d248ca5...`); `target_id` strictly excludes `params`; `ArtifactIdentity` `oneOf` branches are disjoint. |
| **Unified `0x15..0x1f` `critical_forward_only` & `0x20..0x2f` `advisory_ignorable` Framing & Boundaries** | **VERIFIED — NO EXPLOIT FOUND** *(except F-12 non-JCS name-value side effect)* | `tools/seallink_ref.py:2188-2229`, `tools/seallink_verifier.py:1664-1682, 2229-2289`. Exact boundaries hold (`h_anchor < h_frame` admits, `h_anchor == h_frame` and `h_anchor > h_frame` and live/revocable refuse `ORIGIN_STATUS_INCOMPLETE`), outer-envelope check (`value_sat != 0`, dup `SLNK`, bad push) precedes criticality (`CHAIN_FRAME_INVALID`), `0x06` refused, `SLSC` ignored, `0x20..0x2f` well-formed ignored at all heights, non-`SIGHASH_ALL` inert, truncated history refuses `NAME_HISTORY_UNAVAILABLE`. |
| **`LOG_ENTRY_REVOKED` Non-Closing Split & Reinstatement Lifecycle** | **VERIFIED — NO EXPLOIT FOUND** | `registry/refusal-codes.json:70`, `tools/seallink_verifier.py:5948-5966, 6468-6470`. Active revocation returns `LOG_ENTRY_REVOKED` with zero durable closure; subsequent higher-`state_seq` `seallink-log-reinstatement/1` admits iff `allow_reinstatement = true` and refuses non-closing `LOG_ENTRY_REVOKED` iff `allow_reinstatement = false`. |
| **`log_tracked` `verify_credential` Historical `item_height` & `0x0b` `h_c` Boundary** | **VERIFIED — NO EXPLOIT FOUND** *(except F-11 `expected_log_id` handover & F-12 non-JCS future value)* | `tools/seallink_verifier.py:2588-2621, 5948-6007`. `subject.mode = "name"` evaluates at `item_height = h_cp` (surviving post-issuance transfer with valid JCS); `subject.mode = "origin"` uses `historical_existence_only = True`; `0x0b` preserves `h_anchor = h_c - 1` and closes `h_anchor = h_c` (`CRED_ISSUER_CLOSED`). |
| **Honest RBF Re-Anchoring After Genuine Reorg (Identical `checkpoint_state_id`)** | **VERIFIED — NO EXPLOIT FOUND** *(note F-04 & F-09 for dishonest cases)* | `tools/seallink_ref.py:148-151`, `tools/seallink_verifier.py:6719-6737, 6805-6856`. Re-signing identical payload with fresh BIP-340 `aux_rand` after a genuine block orphan atomically updates `FencedJournal.log-head` without false `LOG_COMPROMISED`; same-`seq` divergent `checkpoint_state_id` triggers `LOG_COMPROMISED`. |
| **Predecessor Chain Trailing Entry Rejection, 64-Hop Cap, Compromised Predecessor Propagation, & `predecessor_terminal_denials_root` Binding** | **VERIFIED — NO EXPLOIT FOUND** *(except F-10 cumulative step budget)* | `tools/seallink_verifier.py:6182-6328`. Trailing unused hops refused `CHAIN_FRAME_INVALID`; cycles and `> 64` hops refused; closed predecessor propagates `LOG_COMPROMISED`; `predecessor_terminal_denials_root` cryptographically immutable inside `log_id`. |
| **`contract-ruling` Non-Equivalence with `contract.seal` Spend** | **VERIFIED — NO EXPLOIT FOUND** *(except F-16 refusal code)* | `tools/seallink_verifier.py:6096-6105`. `outcome = "terminated"` writes zero `contract` closures and never terminates a contract or bound grants on its own. |
| **Gatekeeper `allowed_product_prefixes`, `release_floor`, Quorum, Global Deny-Wins `"fail"`, `"inconclusive"` Abstention, Duplicate Notary Rejection, & `hardened` `bootstrap_expires_at` Ban** | **VERIFIED — NO EXPLOIT FOUND** *(except F-06 & F-11)* | `tools/seallink_verifier.py:7625-7636, 7715, 7726, 7887-7905, 7954-7963`, `schemas/profile-artifact.schema.json:337, 353-363`. Prefix `/` segment boundary rejects `acme-evil/app` under `acme/`; `release_floor` enforced monotonically; `"fail"` vetoes regardless of entry order; `"inconclusive"` abstains even when `required_claims == []`; duplicate/overlapping notaries refused; `hardened` rejects `bootstrap_expires_at` (`WIRE_MEMBER`). |

---

## Full Reproduction Commands

Run all 16 confirmed PoC scripts plus the verified-invariants test suite (requires Python with `jsonschema`, e.g., `python3.11`):

```bash
for f in audit-artifacts/spec2-logs/poc_*.py audit-artifacts/spec2-logs/verify_hardened_areas.py; do
  echo "=== $f ==="
  python3.11 "$f" || exit 1
done
```
