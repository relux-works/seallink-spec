# SealLink `v1.0.0-draft.23` — Independent Cold-Start Cryptographic & Protocol Red-Team Audit Report

---

## Executive Verdict: **NO-GO for freezing `v1.0.0-rc1`**

SealLink `v1.0.0-draft.23` is **NOT ready to freeze as `v1.0.0-rc1`**. Although the core cryptographic primitives (BIP-340 Schnorr, cofactorless non-small-order Ed25519, canonical X25519, low-S P-256 ECDSA, 103-byte OpenSSH `SSHSIG`, and `Uint64Str` validation) held cleanly under adversarial testing, our two-phase cold-start audit uncovered **5 `BLOCKER` vulnerabilities** (4 **Class I** Spec+Implementation exploits and 1 **Class II** clean-room zero-PoW Tier-2 SPV forgery gap), **33 `HIGH` findings** (29 Class I, 4 standalone Class II), and **31 `MEDIUM`/`LOW` defects** across all five protocol surfaces — every single one empirically reproduced with positive exploit assertions and negative controls under strict Draft 2020-12 JSON Schema validation (`42/42` standalone PoCs passing in [`repro.log`](./repro.log)).

---

## Audit Metadata & Anti-Anchoring Protocol Attestation

| Field | Value |
| --- | --- |
| **Target Repository** | `https://github.com/relux-works/seallink-spec` |
| **Target Tag / Ref** | `v1.0.0-draft.23` |
| **Target Commit SHA** | `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` |
| **Target Tree SHA** | `5aa98fec19359ed4784e03819babb7cd29c42ca1` |
| **Target Tag Object SHA** | `d750960bd4acf0d7b05a84d4cec09d95024faff6` |
| **Audit Branch** | `audit/draft23-cold-redteam` |
| **Phase 1 Checkpoint (Commit #1)** | `417e387fcb9d3b968ec7d468afcd2ba2b800dfbf` (`HYPOTHESES.md`, 46 blind spec-only hypotheses committed strictly BEFORE inspecting `tools/`, `CHANGELOG.md`, `decisions/`, or git history) |
| **Runtime** | Python `3.14.4`, `jsonschema 4.19.2`, `seallink_verifier.jsonschema_available() == True` (strict Draft 2020-12 enforced in all 42 PoCs; `namecoind` absent on host — adapter tests run real `ColdNamecoinObserver` against deterministic RPC mocks + real BIP-141/143/AuxPoW proofs) |
| **Repo Integrity** | Zero modifications to any file outside `audit-artifacts/draft23-cold-redteam/` |

### Findings Summary Matrix

| Classification | `BLOCKER` | `HIGH` | `MEDIUM` / `LOW` Packs | Total Groups (`F-01`..`F-42`) |
| --- | :-: | :-: | :-: | :-: |
| **Class I — Spec + Implementation Exploit** | **4** (`F-01`..`F-04`) | **29** (`F-06`..`F-34`) | **4** (`F-39`..`F-42` — 31 sub-items) | **37** |
| **Class II — Spec-Only / Clean-Room Divergence** | **1** (`F-05`) | **4** (`F-35`..`F-38`)* | *(bundled in `F-39`..`F-42`)* | **5** |
| **Class III — `VERIFIED — NO EXPLOIT FOUND`** | — | — | — | **1 full hypothesis (`H1-06`) + 6 sub-cases + crypto baseline** |
| **Total Verified Standalone PoC Scripts** | **5** | **33** | **4** | **42 / 42 PASS (`0` FAIL)** |

*\*Additional Class II `HIGH`/`MEDIUM` clean-room gaps tightly coupled to Class I findings are verified inside `F-01`, `F-06`, `F-07`, `F-08`, `F-09`, `F-11`, `F-14`, `F-18`, `F-19`, `F-21`, `F-28`, `F-29`, `F-31`, `F-38`, and `F-39`..`F-42`.*

---

## Master Ranked Index (`F-01` – `F-42`)

| ID | Source ID(s) | Class | Severity | Surface | Title | PoC Script |
| --- | --- | :-: | :-: | :-: | --- | --- |
| **F-01** | `H4-02(2)` *(+ `(1),(3)` Class II)* | **Class I** | **BLOCKER** | S4 | Mode 4 Terminal Handover Keyholder Destroys Honest Terminated `L1` via Raw Replay | [`poc_01_mode4_handover_frameup.py`](./pocs/poc_01_mode4_handover_frameup.py) |
| **F-02** | `NEW-S3-04` | **Class I** | **BLOCKER** | S3 | `admit_and_reserve` & `verify_session_open` Bypass Persisted `guardian_slot` `SEAL_SPENT` Closures | [`poc_02_guardian_closure_bypass.py`](./pocs/poc_02_guardian_closure_bypass.py) |
| **F-03** | `NEW-S3-02` | **Class I** | **BLOCKER** | S3 | `0x0c` Intercept of `pending_reb` Skips `B_2` History Completeness (`ADMIT id/b3` vs `ADMIT id/b4` Split-Brain) | [`poc_03_rebind_intercept_splitbrain.py`](./pocs/poc_03_rebind_intercept_splitbrain.py) |
| **F-04** | `H3-03` | **Class I** | **BLOCKER** | S3 | Missing Optional `block_time` on Ward `0x10` Cancel Promotes Hijack (`ADMIT id/ward` vs `ADMIT id/hijack`) | [`poc_04_cancel_blocktime_splitbrain.py`](./pocs/poc_04_cancel_blocktime_splitbrain.py) |
| **F-05** | `H2-02` | **Class II** | **BLOCKER** | S2 | Tier-2 `updates[i].block_header_hex` Binding 100% Absent From Spec (Zero-PoW Clean-Room Forgery) | [`poc_05_tier2_header_binding_spec_gap.py`](./pocs/poc_05_tier2_header_binding_spec_gap.py) |
| **F-06** | `H5-08` | **Class I** | **HIGH** | S5 | Depth-2 R8.5 Window-Mismatch & Contract `machine_terms` `max=2` Unbounded Pool Bypass (up to 4,096x) | [`poc_06_r85_quota_and_contract_pool_bypass.py`](./pocs/poc_06_r85_quota_and_contract_pool_bypass.py) |
| **F-07** | `H1-04` | **Class I** | **HIGH** | S1 | `ClauseObject.machine_terms` Duplicate-Quota Ceiling Overwrite, Disabled Module Gate Bypasses & Schema Gaps | [`poc_07_clause_quota_overwrite_and_wire_gates.py`](./pocs/poc_07_clause_quota_overwrite_and_wire_gates.py) |
| **F-08** | `H1-07` | **Class I** | **HIGH** | S1 | `webauthn-fido2` Live Silent Apex Fallback (`verify_auth_challenge` & `verify_auth_upgrade`) & `allowed_origins` Gaps | [`poc_08_fido2_apex_fallback.py`](./pocs/poc_08_fido2_apex_fallback.py) |
| **F-09** | `H1-10`, `H1-11`, `NEW-S1-01` | **Class I** | **HIGH** | S1 | Multi-Surface SSRF Bypasses (`TransportBindingSubject.endpoint`, `wss://127.0.0.1/`, `localhost.localdomain`, IPv6, Future Schemes) | [`poc_09_ssrf_locators_and_endpoints.py`](./pocs/poc_09_ssrf_locators_and_endpoints.py) |
| **F-10** | `NEW-S1-02` | **Class I** | **HIGH** | S1 | `NameValue.nostr.names.<other>` Skips BIP-340 Curve Validation & `SL-IDEN-003` Role-Key Disjointness | [`poc_10_nostr_names_curve_and_disjointness.py`](./pocs/poc_10_nostr_names_curve_and_disjointness.py) |
| **F-11** | `H2-03` | **Class I** | **HIGH** | S2 | Tier-2 `NameHistoryCursor` Lacks `h_seg` (Defeating `D23-FIX-07b`) & `h_c < reg_h <= h_seg` Refusal Conflict | [`poc_11_tier2_hseg_and_0x0b_splitbrain.py`](./pocs/poc_11_tier2_hseg_and_0x0b_splitbrain.py) |
| **F-12** | `H2-05` | **Class I** | **HIGH** | S2 | `<= 256`-Block Cold Spend Scan Breaks `SL-LDGR-011` (`absent_from_utxo -> SEAL_SPENT`) on All >42h Unhinted Seals | [`poc_12_cold_spend_scan_256_cliff.py`](./pocs/poc_12_cold_spend_scan_256_cliff.py) |
| **F-13** | `NEW-S2-01` | **Class I** | **HIGH** | S2 | `nc_rpc_adapter.py:1708` Missing `OP_NAME_NEW` `hash20` Check Causes Two-Way Tier-1/Tier-2 `writer_verified` Split-Brain | [`poc_13_adapter_name_new_hash20_splitbrain.py`](./pocs/poc_13_adapter_name_new_hash20_splitbrain.py) |
| **F-14** | `H2-01` | **Class I/II** | **HIGH** | S2 | Post-Theft `16,385`-Update Spam Triggers Tier-2 Cliff, Unbounded Tier-1 Tail Scan, & Clean-Room Eternal Cred Wipe | [`poc_14_history_16384_spam_and_tail_dos.py`](./pocs/poc_14_history_16384_spam_and_tail_dos.py) |
| **F-15** | `NEW-S3-05` | **Class I** | **HIGH** | S3 | Missing Optional `block_time` at `H_self`/`h_13` Drops Adult `0x13` (`ADMIT id/b3` vs `ADMIT id/b2` Split-Brain) | [`poc_15_adult_rebind_blocktime_splitbrain.py`](./pocs/poc_15_adult_rebind_blocktime_splitbrain.py) |
| **F-16** | `NEW-S3-01`, `H3-05` | **Class I** | **HIGH** | S3 | Live `nc_rpc_adapter` Unspent Childhood `OP_NAME_UPDATE` / `0x0c` `unknown_unspent_spk` Bypasses Emancipation Key-Disjointness | [`poc_16_emancipation_unknown_spk_bypass.py`](./pocs/poc_16_emancipation_unknown_spk_bypass.py) |
| **F-17** | `NEW-S3-03` | **Class I** | **HIGH** | S3 | Ward Active Binding Skips Custody/Expiry Checks (Expired/Hijacked Ward `ADMIT`s) & Freezes `effective_binding` on Clean Rotation | [`poc_17_ward_binding_custody_and_rotation_bug.py`](./pocs/poc_17_ward_binding_custody_and_rotation_bug.py) |
| **F-18** | `H3-01` | **Class I** | **HIGH** | S3 | `512` `0x13`+`0x10` Cycles Exhaust `MAX_AUTOMATON_STEPS = 1024`, Permanently Bricking `0x0c` Emergency Recovery | [`poc_18_automaton_1024_recovery_brick.py`](./pocs/poc_18_automaton_1024_recovery_brick.py) |
| **F-19** | `H3-04` | **Class I** | **HIGH** | S3 | Same-Block `0x13`/`0x10` Before Step-3 Bypasses `awaiting_activation` & Non-`NameStr` `"ID/ALICE"` Bricks `name_recovery="none"` | [`poc_19_rebind_sameblock_and_namestr.py`](./pocs/poc_19_rebind_sameblock_and_namestr.py) |
| **F-20** | `H3-06(#2A,#2C,#3)`, `NEW-S5-04` | **Class I** | **HIGH** | S3/S5 | Two-Pass `journal=None` Resurrects Evicted Mempool Guardian Halt & `verify_migration:18613` Writes Pre-Auth Closures | [`poc_20_guardian_eviction_and_migration_preauth.py`](./pocs/poc_20_guardian_eviction_and_migration_preauth.py) |
| **F-21** | `H3-07` | **Class I** | **HIGH** | S3 | Emancipated Adult Permanently Locked Out of Pre-Emancipation Ward Contracts + Seal Schema Holes + Bogus `b1_id` at `seq=2` | [`poc_21_emancipated_adult_contract_lockout.py`](./pocs/poc_21_emancipated_adult_contract_lockout.py) |
| **F-22** | `H4-03(1,2)` | **Class I** | **HIGH** | S4 | `0x14` Fraud Dual Flaw: Retired+`0x0b` `K1` Smuggling Dead Zone & Same-Block `0x0b` False Conviction of Honest Log | [`poc_22_log_fraud_0x0b_smuggle_and_false_convict.py`](./pocs/poc_22_log_fraud_0x0b_smuggle_and_false_convict.py) |
| **F-23** | `H4-05(2,3,4)` | **Class I** | **HIGH** | S4 | `TrustedEpochAnchor` Tri-Bug: Unpersisted `log_root_height` Split-Brain, Stop-at-TEA Bricks Pre-TEA History, & `TEA+2` Bypass | [`poc_23_tea_log_root_history_and_seq2_bugs.py`](./pocs/poc_23_tea_log_root_history_and_seq2_bugs.py) |
| **F-24** | `H4-06(1-3)`, `NEW-S4-03`, `H4-09(3)` | **Class I** | **HIGH** | S4 | 1-Key Self-Contract Bypass, Ward Guardian as Arbiter, Party as Moderator, & `verify_termination` Discards `rerr_t` / Shadows `0x0b` | [`poc_24_contract_self_party_arbiter_and_termination.py`](./pocs/poc_24_contract_self_party_arbiter_and_termination.py) |
| **F-25** | `H4-07(1,2)` | **Class I** | **HIGH** | S4 | Depth-2 Child-First `ppath[-1]` Contract Anchor Bricks >72h Children & Flips `0x0b` Cutoff + Framework Fallback Omission | [`poc_25_depth2_contract_anchor_and_framework.py`](./pocs/poc_25_depth2_contract_anchor_and_framework.py) |
| **F-26** | `H4-08(1,2,3)` | **Class I** | **HIGH** | S4 | Gatekeeper Supply-Chain Bypasses: Handed-Over `L1` Gossip Veto Dropped (`standard`+`hardened`), `product_id` `..` Traversal, Duplicate Issuers | [`poc_26_gatekeeper_gossip_traversal_and_dups.py`](./pocs/poc_26_gatekeeper_gossip_traversal_and_dups.py) |
| **F-27** | `H5-01` | **Class I** | **HIGH** | S5 | Pre-Auth `FencedJournal`/CAS Witness Exhaustion at Step 5.5 (`sets.auth`) & Step 10c (`0x02` 65,536x Batch) | [`poc_27_preauth_journal_cas_exhaustion.py`](./pocs/poc_27_preauth_journal_cas_exhaustion.py) |
| **F-28** | `NEW-S5-01`, `H5-02` | **Class I** | **HIGH** | S5 | `0x02` Batch Shared Revocable Seal Resurrection (`G2` `ADMIT`s After Eviction) + `single_use` Branch-1 Clean-Room Gap | [`poc_28_batch_seal_resurrection_and_single_use.py`](./pocs/poc_28_batch_seal_resurrection_and_single_use.py) |
| **F-29** | `NEW-S5-02`, `H5-04` | **Class I** | **HIGH** | S5 | Permanent `FencedJournal` Deadlock on Crash During Two-Step `recovery` Commit + Clean-Room `SPEC-06:213-219` Gaps | [`poc_29_fenced_journal_recovery_deadlock.py`](./pocs/poc_29_fenced_journal_recovery_deadlock.py) |
| **F-30** | `H5-05` | **Class I** | **HIGH** | S5 | `statement-head` `signer_class` Partition Allows L2 Device `seq=1` to Roll Back Owner `link.grant` `seq=5` Policy | [`poc_30_statement_head_device_rollback.py`](./pocs/poc_30_statement_head_device_rollback.py) |
| **F-31** | `H5-06` | **Class I** | **HIGH** | S5 | `bearer-sessions` `session-terminate` Non-Atomic 2-Write Fencing Split (Session Stays Alive) & Multi-Cap `session.quotas` Bypass | [`poc_31_bearer_session_terminate_and_quotas.py`](./pocs/poc_31_bearer_session_terminate_and_quotas.py) |
| **F-32** | `H5-07` | **Class I** | **HIGH** | S5 | `service-migration` Unbound `predecessor_grant_seals[]` Equivocation, `stage` Desync, 7 Secret Export Bypasses, & Watermark Lockout | [`poc_32_service_migration_equivocation_and_filters.py`](./pocs/poc_32_service_migration_equivocation_and_filters.py) |
| **F-33** | `H5-09`, `NEW-S5-03` | **Class I** | **HIGH** | S5 | `federated-screening` Missing `executor.key` Check, Phase-2 Zero Capability/Delegate Checks, & Ephemeral Role Closure Reorg Resurrection | [`poc_33_federated_screening_auth_and_reorg.py`](./pocs/poc_33_federated_screening_auth_and_reorg.py) |
| **F-34** | `H5-10`, `H5-11` | **Class I** | **HIGH** | S5 | `root-cancel` Permanent Custody Deadlock After `0x0b(grant)` & `window_only` Unbounded Recency / Missing Name-Expiry Check | [`poc_34_root_cancel_deadlock_and_window_only.py`](./pocs/poc_34_root_cancel_deadlock_and_window_only.py) |
| **F-35** | `H5-03` | **Class II** | **HIGH** | S5 | Cross-Ward `AuthorityFrame` Injection in `agent/guardian-message` (`PROFILE-agent-v1:94-96` Omits Issuer `origin_id == pinned_ward_origin_id`) | [`poc_35_cross_ward_authority_frame_spec_gap.py`](./pocs/poc_35_cross_ward_authority_frame_spec_gap.py) |
| **F-36** | `H4-01`, `H4-04` | **Class II** | **HIGH** | S4 | Clean-Room `0x14` Log State Gaps: Cold-Start `peaks==[]` `seq==max_seq+1` History Rewrite & Unconditional `seq > max_seq` Brick | [`poc_36_log_peaks_rewrite_and_seq_monotonicity.py`](./pocs/poc_36_log_peaks_rewrite_and_seq_monotonicity.py) |
| **F-37** | `H3-02` | **Class II** | **HIGH** | S3 | Guardian `SEAL_SPENT` vs `eff_h(R+1)` Mempool-to-Confirmed Straddle & Resignation-in-Window Clean-Room Split-Brain | [`poc_37_guardian_straddle_and_resign_spec_gap.py`](./pocs/poc_37_guardian_straddle_and_resign_spec_gap.py) |
| **F-38** | `H2-04` | **Class II** *(+ Class I `MED`)* | **HIGH** | S2 | `NAME_ROLE_CHANGED` `max(retired_before_height)` Omitted From `SPEC-06:212` + Non-`SIGHASH_ALL` Mempool Transfer Ignored | [`poc_38_role_changed_tightening_and_mempool_transfer.py`](./pocs/poc_38_role_changed_tightening_and_mempool_transfer.py) |
| **F-39** | `H1-01..03,05,08,09`, `NEW-S1-03..07` | **Class I/II** | **MEDIUM/LOW** | S1 | Surface 1 Consolidated Pack (11 Wire/JCS/CBOR/FIDO2/URI Defects) | [`poc_39_surface1_wire_cbor_fido2_mediums.py`](./pocs/poc_39_surface1_wire_cbor_fido2_mediums.py) |
| **F-40** | `H2-06`, `H2-07`, `NEW-S2-02..03` | **Class I/II** | **MEDIUM/LOW** | S2 | Surface 2 Consolidated Pack (9 Script/Clock/Tier-2 Pagination/1-Header Bridge/Alias Defects) | [`poc_40_surface2_consensus_tier2_mediums.py`](./pocs/poc_40_surface2_consensus_tier2_mediums.py) |
| **F-41** | `NEW-S4-01..02,04..05`, `H4-03(3)`, `H4-09(1,2)` | **Class I/II** | **MEDIUM/LOW** | S4 | Surface 4 Consolidated Pack (7 Verdict Risk Class, Missing `at_time`, `record_closure`, Raw-Hex & Clause Window Defects) | [`poc_41_surface4_contracts_logs_mediums.py`](./pocs/poc_41_surface4_contracts_logs_mediums.py) |
| **F-42** | `H5-12` | **Class I** | **MEDIUM** | S5 | Surface 5 Consolidated Pack (`agent/session` `halt` Brick & `0`-Debit Flood, `mail/read` Folder Bypass, `uint53` `range->eq` Paradox, Cap Order) | [`poc_42_surface5_profile_constraints_mediums.py`](./pocs/poc_42_surface5_profile_constraints_mediums.py) |

---

## Section A — `BLOCKER` Findings (`F-01` – `F-05`)

### `F-01` (`H4-02(2)`) — Mode 4 Terminal Handover Keyholder Destroys Honest Terminated `L1` via Raw Replay
- **Classification:** **Class I — Confirmed Spec + Implementation Exploit** (plus **Class II `HIGH`** on `H4-02(1),(3)`)
- **Severity:** **BLOCKER**
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:221, 225, 227`; `tools/seallink_verifier.py:12207-12215, 12304-12307`
- **Root Cause:** In Mode 4 raw-hex fraud verification (`is_raw_terminal_l1_zombie_cand`), `seallink_verifier.py:12304-12307` checks ONLY `if raw_sig_err is not None or np_r.get("log_id") != pp_c["log_id"]: return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")` — **never** verifying that the parsed checkpoint `np_r` binds `np_r["prev_log_outpoint"] == {"txid": cp_prev_txid, "vout": exp_vout_r}` (nor `np_r["seq"] > pp_c["seq"]`, `network`, `genesis`, `role`). `SPEC-05:225` has the identical omission.
- **Attack Mechanics & Impact:** Honest log `L1` cleanly terminates with handover (`terminal=True`, `handover_next_policy = k_h2`, `handover_next_vout = 1`) to successor `L2`. Any holder of **`k_h2` alone** (with zero access to `L1`'s `link.<role>` signing key) spends `(T_ho_term, 1)` with `0x14 || content_addr(cp_ho_term)` — replaying the **public bytes of `cp_ho_term` itself** (which IS validly signed by `L1`'s `link.<role>` and carries `log_id == L1`) — and submits Mode 4 `cp_next_raw_hex = jcs_encode(cp_ho_term).hex()` targeting `log_id = L1`. `verify_log_fraud` returns **`ADMIT`** (`closure_cause: 'LOG_COMPROMISED'`) and durably closes `L1`, permanently destroying every historical `L1` credential, notarization, and release ever logged!
- **Bundled Class II `HIGH` Gaps (`H4-02(1),(3)`):** `tools/seallink_verifier.py:12211` and `11505-11523` defend permanent-EOL `P2A` destruction and honest handover `L1->L2` false conviction in Python, but `SPEC-05:221,225,227` places the `L1_zombie` carve-out before the handover-field check and omits `allow_predecessor=False` on structured Mode 4a — exposing clean-room Go/Rust verifiers.
- **Observed PoC Result ([`poc_01_mode4_handover_frameup.py`](./pocs/poc_01_mode4_handover_frameup.py)):**
  - Exploit: `verify_log_fraud` -> `ADMIT None {'closure_cause': 'LOG_COMPROMISED', 'fraud_proven': True, 'log_id': L1}`; subsequent verification of legitimate historical `L1` `cp_1` -> `REFUSE LOG_COMPROMISED`.
  - Negative controls: permanent-EOL `P2A` spend -> `REFUSE CHAIN_FRAME_INVALID`; all 4 honest handover `L1->L2` variants -> `REFUSE CHAIN_FRAME_INVALID`.
- **Remediation:** In BOTH `SPEC-05:225` and `seallink_verifier.py:12304-12307`, require `np_r["prev_log_outpoint"] == {"txid": cp_prev_txid, "vout": exp_vout_r}`, `np_r["seq"] > pp_c["seq"]`, `np_r["network"] == pinned_network`, `np_r["genesis"] == pinned_genesis`, and `np_r["role"] == role` before convicting `L1` as `L1_zombie` (a true `L1` keyholder equivocation must have signed a checkpoint explicitly referencing `(cp_prev_txid, handover_next_vout)`). Also enforce the handover-field requirement before `L1_zombie` in `SPEC-05:221` and `cp_prev.log_id == cp_next.log_id == fraud.log_id` on structured Mode 4a (`SPEC-05:227`).

---

### `F-02` (`NEW-S3-04`) — `admit_and_reserve` & `verify_session_open` Ignore Already-Persisted `guardian_slot` `SEAL_SPENT` Closures
- **Classification:** **Class I — Confirmed Implementation Exploit**
- **Severity:** **BLOCKER**
- **Citations:** `tools/seallink_verifier.py:16252-16274` (contrast `verify_statement:14579`, `verify_assent:8869`, `verify_termination:14219`, `verify_federated_screening:18918`)
- **Root Cause:** In `_verify_backing_grant_chain` (shared by `admit_and_reserve` and `verify_session_open`):
  1. Line 16252 calls `verify_origin_and_status(ob_iss_cand, chain, journal=None)` -> returns `wstate` with `slots[1]["state"] == "active"` (ignoring `FencedJournal`).
  2. Line 16262 validates `verify_ward_approvals(root_grant, wstate, ...)` against the `journal=None` `wstate` -> passes (`True`).
  3. Line 16268 re-runs `verify_origin_and_status(ob_iss_cand, chain, journal=journal)` -> reads `FencedJournal`, marks `wstate_j["slots"][1]["state"] == "halted"` (with `oerr_j = None`, since a halted slot is not an origin error), assigns `wstate = wstate_j` (L16274), **and NEVER re-calls `verify_ward_approvals(root_grant, wstate_j, ...)`!**
- **Attack Mechanics & Impact:** Even after an executor has already durably persisted a `guardian_slot` `SEAL_SPENT` closure in `FencedJournal` (e.g., from observing an emergency guardian halt in mempool or shallowly confirmed block prior to eviction/reorg), BOTH `admit_and_reserve` and `verify_session_open` ignore the persisted closure completely and return **`ADMIT`**, executing actions and opening bearer sessions authorized by a revoked/halted guardian.
- **Observed PoC Result ([`poc_02_guardian_closure_bypass.py`](./pocs/poc_02_guardian_closure_bypass.py)):**
  - Exploit (after persisted `guardian_slot` `SEAL_SPENT` closure in `j_b` and mempool eviction): `admit_and_reserve` -> **`ADMIT None`**; `verify_session_open` -> **`ADMIT None`**.
  - Negative control: `verify_statement` on the exact same `j_b` and `ch0` -> **`REFUSE GUARDIAN_INACTIVE`**.
- **Remediation:** Immediately after `wstate = wstate_j` at `seallink_verifier.py:16274`, re-run `verify_ward_approvals(root_grant, wstate_j, chain, journal=journal, ...)` (matching `verify_statement:14579` and `verify_assent:8869`), failing closed if any approving slot is halted/burned in `wstate_j`.

---

### `F-03` (`NEW-S3-02`) — `0x0c` Intercept of `pending_reb` (`0x13 B_1 -> B_2`) Skips `B_2` History Completeness
- **Classification:** **Class I — Confirmed Spec + Implementation Exploit**
- **Severity:** **BLOCKER**
- **Citations:** `tools/seallink_verifier.py:7258-7270, 7492-7506`; `spec/SPEC-04-origin-and-guardianship.md:242-255`
- **Root Cause:** While `pending_reb` (`0x13 B_1 -> B_2`, deadline `D`) is active, lines `7258-7270` check `_binding_history_ok_until` ONLY on `B_1` (NOT `B_2`) and consult `_get_name_index(b2_name, b2_reg)` solely for `evs_10`. When a `0x0c` recovery event arrives at `H < deadline`, lines `7492-7506` intercept and silently clear `pending_reb = None` **without verifying `_binding_history_ok_until(b2_nrec, H)` or `b2_ni["unavail_hs"]` on `B_2`**.
- **Attack Mechanics & Impact:**
  1. `B_1` opens `0x13(B_1 -> B_2, D=1000)` at `748750`; `B_2` cancels via `0x10` at `748800`.
  2. `B_1` lawfully opens `0x13(B_1 -> B_3, D=144)` at `748900`, promoting and activating `B_3` by `749050`.
  3. An attacker fires `0x0c(B_4, D=144)` at `749200` (`< 749750`); `B_3` lawfully cancels `0x0c(B_4)` via `0x10` at `749250`.
  4. Any Verifier B whose `id/b2` history is truncated at `first_error_height = 748790` (hiding `B_2`'s `0x10` — which `nc_rpc_adapter.py` legitimately sets on unparseable/corrupt `name_history` entries) keeps `pending_reb = B_2`, ignores `0x13(B_1 -> B_3)`, silently drops `pending_reb` when `0x0c(B_4)` intercepts at `749200`, ignores `B_3`'s `0x10` (thinking `B_1` is still active), and **promotes `B_4`**! Permanent opposite-identity split-brain (**`ADMIT id/b3`** vs **`ADMIT id/b4`**) instead of failing closed `ORIGIN_STATUS_INCOMPLETE`.
- **Observed PoC Result ([`poc_03_rebind_intercept_splitbrain.py`](./pocs/poc_03_rebind_intercept_splitbrain.py)):**
  - Verifier A (full `id/b2`): `err=None, active=id/b3`.
  - Exploit Verifier B (`id/b2` truncated@`748790` + `0x0c` intercept): **`err=None, active=id/b4`**.
  - Negative control Verifier B (same truncation, no `0x0c` intercept): `err=ORIGIN_STATUS_INCOMPLETE`.
- **Remediation:** Before resolving ANY height `H` (including `0x0c` intercept, `0x10` cancel, or maturity) while `pending_reb` is active, require `_binding_history_ok_until(b2_nrec, min(H, pending_reb["deadline"] - 1))` and zero `b2_ni["unavail_hs"]` up to that height; fail closed `ORIGIN_STATUS_INCOMPLETE` if `B_2` could have emitted an unseen `0x10` before `H`.

---

### `F-04` (`H3-03`) — Missing Optional `block_time` on Ward `0x10` Cancel Fails Open Into Attacker Hijack
- **Classification:** **Class I — Confirmed Spec + Implementation Exploit**
- **Severity:** **BLOCKER**
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:217`; `tools/seallink_verifier.py:6566-6589`; `conformance/schemas/chainview.schema.json`
- **Root Cause:** Both `SPEC-04:217` (*"failing closed as locked out if omitted"*) and `seallink_verifier.py:6567` (`locked_by_maj = (opened_majority is not None) and (cancel_bt is None or int(cancel_bt) >= opened_majority)`) treat a missing `block_time` on a ward's `0x10` cancellation as **locked out** (`continue` at L6589, silently discarding the cancel) rather than returning `"INCOMPLETE"` (`ORIGIN_STATUS_INCOMPLETE`).
- **Attack Mechanics & Impact:** Calling "locked out" a "fail-closed" default is inverted: discarding a ward's legitimate childhood `0x10` cancellation (even when `opened_majority_unix > now`!) causes an uncancelled rogue `0x0c` proposal to **promote `B_2` (`id/hijack`)**. On a `ChainView` with **`0` schema errors** against `conformance/schemas/chainview.schema.json`, Verifier A (with `block_time < T`) returns **`ADMIT id/ward`** while Verifier B (omitting optional `block_time`) returns **`ADMIT id/hijack`** — a spec-mandated permanent opposite-identity split-brain!
- **Observed PoC Result ([`poc_04_cancel_blocktime_splitbrain.py`](./pocs/poc_04_cancel_blocktime_splitbrain.py)):**
  - Negative control Verifier A (`block_time < T` at `749050`): `err=None, active=id/ward`.
  - Exploit Verifier B (omitting optional `block_time@749050`, `0` `chainview.schema.json` errors): **`err=None, active=id/hijack`**.
- **Remediation:** Fix both `SPEC-04:217` and `seallink_verifier.py:6567-6589`: when `opened_majority is not None` and `cancel_bt is None` (and State-4 strictly before `h_q` cannot already be established), return `"INCOMPLETE"` (`ORIGIN_STATUS_INCOMPLETE`) — NEVER silently discard the `0x10` cancellation!

---

### `F-05` (`H2-02`) — Tier-2 `updates[i].block_header_hex` Binding 100% Absent From Spec (Zero-PoW Clean-Room Forgery)
- **Classification:** **Class II — Confirmed Spec-Only / Clean-Room Divergence Vulnerability**
- **Severity:** **BLOCKER**
- **Citations:** `profiles/PROFILE-artifact-v1.md:69, 75-79`; `schemas/profile-artifact.schema.json:58-67, 101-111`; defended in `tools/seallink_ref.py:4410, 4720` (`dsha256(hdr)[::-1].hex() != bhash_hex`) & `tools/seallink_verifier.py:13745`
- **Root Cause:** `schemas/profile-artifact.schema.json` requires `updates[i].block_header_hex` and `updates[i].block_hash` alongside `headers[H].header_hex`, and `PROFILE-artifact-v1.md:69,76` instructs verifiers to verify PoW on `headers[]`, check `updates[i].block_hash == headers[H].block_hash`, and check Merkle inclusion against the block header — **but the string `block_header_hex` appears ZERO times across `spec/*.md` and `profiles/PROFILE-artifact-v1.md`!** Neither document states that `dsha256(updates[i].block_header_hex)` MUST equal `updates[i].block_hash` (and `headers[H].header_hex`).
- **Attack Mechanics & Impact:** A clean-room Go/Rust Tier-2 verifier reading `PROFILE-artifact-v1.md` + `profile-artifact.schema.json` validates real PoW on `headers[]`, matches `updates[i].block_hash == headers[H].block_hash`, and verifies the Merkle branch against `updates[i].block_header_hex[36:68]` without verifying `dsha256(block_header_hex) == block_hash`. An attacker swaps `updates[i].block_header_hex` to a zero-PoW dummy header committing to an arbitrary forged Merkle root and injects completely fabricated Namecoin name histories / keys / `0x0b` frames with **zero PoW cost**.
- **Observed PoC Result ([`poc_05_tier2_header_binding_spec_gap.py`](./pocs/poc_05_tier2_header_binding_spec_gap.py)):**
  - Normative corpus scan: `0` occurrences of `block_header_hex` in `spec/*.md` and `profiles/PROFILE-artifact-v1.md` vs `4` in `schemas/profile-artifact.schema.json`.
  - Clean-room literal verifier on forged zero-PoW Tier-2 update: **`('ADMIT', None)`**.
  - Reference `tools/` (`seallink_ref.py:4410, 4720`) on identical forged SegWit & Legacy proofs: **`REFUSE TICKET_PROOF_INVALID`**.
  - Negative control (valid `block_header_hex`): both clean-room and reference -> **`ADMIT`**.
- **Remediation:** Add an explicit normative MUST in `profiles/PROFILE-artifact-v1.md §3` (and `SPEC-02`): every `updates[i]` MUST enforce `updates[i].block_header_hex == headers[H].header_hex` AND `dsha256(bytes.fromhex(updates[i].block_header_hex))[::-1].hex() == updates[i].block_hash` (or remove redundant `updates[i].block_header_hex` from `profile-artifact.schema.json` and read the Merkle root directly from the PoW-verified `headers[H].header_hex`).

---

## Section B — Ranked Class I `HIGH` Findings (`F-06` – `F-34`)

### `F-06` (`H5-08`) — Depth-2 R8.5 Window-Mismatch & Contract `machine_terms` `max=2` Unbounded Pool Bypass
- **Class / Severity:** **Class I — `HIGH`** *(plus `8e` Class I `MEDIUM`, `8b` Class I `LOW`, `8c/8d` Class II `MEDIUM`)*
- **Citations:** `tools/seallink_ref.py:3351-3415`; `tools/seallink_verifier.py:14949-14951, 15636-15644, 16100-16104`; `spec/SPEC-06-grants-and-delegation.md:69, 100-114`; `spec/SPEC-01-wire-and-crypto.md:188`
- **Exploit:**
  1. **R8.5 Window-Mismatch (`8a-1`):** `check_whole_parent_budget_r85` (`seallink_ref.py:3368-3370`) compares `pools` against `root_caps` ONLY on identical 4-tuples `(kind, resource, unit, window)`. Putting `term max=2` on root and `blocks:100 max=4` in `delegate.pools` (2 rows × 2) bypasses R8.5 and depth-1 deduction -> **6 calls `ADMIT`** (`2 root + 4 child`) under a `max=2` root!
  2. **Contract `machine_terms` `max=2` Unbounded Pool Bypass (`8a-2`):** Putting only `mail/read` in `root.capabilities` and `mail/send term:4` in `delegate.pools` (2 rows × 2, scaling to **2,048 rows × 2 = 4,096 messages**!) bypasses BOTH `check_whole_parent_budget_r85` (empty `root_caps` for `mail/send`) AND `_verify_contract_disclosed_clauses` (`L16102` checks only leaf narrowing against contract, never `delegate.pools`) -> **4 calls `ADMIT`** under a `max=2` contract!
  3. **Child-Introduced Quota Contradiction (`8e`, `MEDIUM`):** `_capability_narrows` (`L14951`) admits child-introduced new quota keys (`blocks:50`) following `SPEC-01:188`, contradicting `SPEC-06:69,113`.
  4. **R8.6 `uint32` Overflow (`8b`, `LOW`):** `check_disjoint_ranges_r86` (`seallink_ref.py:3396`) computes `seal["vout"] + 1 = 2^32` without `< 0xFFFFFFFF` guard (`True`).
- **PoC ([`poc_06_r85_quota_and_contract_pool_bypass.py`](./pocs/poc_06_r85_quota_and_contract_pool_bypass.py)):** Verified `6` calls `ADMIT` (`8a-1`), `4` calls `ADMIT` (`8a-2`), `ADMIT` on `8e`, `True` on `8b`, plus negative controls (`GRANT_CHILD_WIDER`, `QUOTA_EXCEEDED`, `CONTRACT_TERMS_MISMATCH`).
- **Remediation:** Bound `delegate.pools` against both `root.capabilities` AND `contract.machine_terms` across all overlapping `(kind, resource, unit)` windows (requiring window equality or strict ceiling conservation); reject `seal.vout == 0xFFFFFFFF`; align `SPEC-01:188` vs `SPEC-06:69,113`.

### `F-07` (`H1-04`) — `ClauseObject.machine_terms` Duplicate-Quota Ceiling Overwrite, Disabled Module Gate Bypasses & Schema Gaps
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `args_schema`/Step 9a order, `DeviceSignatureEntry.pk`, UTF-16 `in`/`not_in`)*
- **Citations:** `tools/seallink_verifier.py:380-416, 501-510, 2070-2107, 14949, 16056-16105`; `spec/SPEC-01-wire-and-crypto.md:46, 212, 221`; `spec/SPEC-06-grants-and-delegation.md:129`
- **Exploit:**
  1. **`ClauseObject.machine_terms` Quota Overwrite & Disallowed-Op Bypass (`HIGH`):** `_verify_contract_disclosed_clauses` (`L16056-16105`) skips Step 9b.1/9b.5, and `_capability_narrows` (`L14949`) loads `pcap["quotas"]` into `{key: int(q["max"])}`, silently overwriting an earlier strict ceiling (`max: "5"`) with a later duplicate (`max: "100"`) — admitting `leaf_gp` with `max: "50"`! Also admits disallowed `where` op `{"to": {"prefix": "alice"}}` on `mail/send` and inverted `not_before_height >= not_after_height`.
  2. **Step 7b Disabled Optional-Module Gate Bypass (`MEDIUM`):** `SPEC-01:212` and `seallink_verifier.py:2070-2081` omit `seallink-journal-entry/1` (`session-state`, `session-use`, `migration-applied`, `nonce` w/ `scope="session-open"`) and `seallink-cert-entry/1` (`migration-accept`, `migration-fence`); all 6 pass core-only `verify_wire_bytes`.
  3. **Step 9a Opaque-Map False `ACTION_UNSUPPORTED` & Schema Gaps (`MEDIUM`):** `_is_opaque_user_map` (`L380-394`) omits `ClaimObject.value` & `NameValue`; `AuthChallenge`/`AuthUpgrade` alg mismatch, empty/bad `Credential.claim_commitments`, non-JCS `ClaimObject.value`, and ward `Assent` on `seallink-guardian/1` pass `verify_wire_bytes`.
- **PoC ([`poc_07_clause_quota_overwrite_and_wire_gates.py`](./pocs/poc_07_clause_quota_overwrite_and_wire_gates.py)):** Verified all exploits + negative controls.
- **Remediation:** Run full Step 9b.1 & 9b.5 validation (unique quota tuples, `allowed_where_predicates`, `validate_predicate`) on every disclosed `ClauseObject.machine_terms`; tighten `_capability_narrows` to reject duplicate quota keys; extend Step 7b module gates to journal/cert entry subtypes; tighten schema rules and resolve `SPEC-01:46` vs `SPEC-06:129`.

### `F-08` (`H1-07`) — `webauthn-fido2` Live Silent Apex Fallback & `allowed_origins` Gaps
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `MEDIUM` path-stripping trap)*
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:89-90`; `spec/SPEC-03-identity-and-custody.md:178`; `tools/seallink_ref.py:1547-1593`; `tools/seallink_verifier.py:246-308, 1972, 4608-4615, 4829-4836`
- **Exploit:** When `expected_rp_id` is configured and `_parse_service_origin(service_id)` returns `None` — e.g., `service_id="https://login.example.com?x=1"` or `"http://localhost:3000/v1"` (`allow_http_localhost=False`) — both `verify_auth_challenge` (`L4614-4615`) and `verify_auth_upgrade` (`L4835-4836`) silently fall back to `exp_hosts = frozenset({eff_exp_rp})`, **rejecting** the real subdomain while **ADMITTING** apex `https://example.com` / `https://localhost` replays! Furthermore, `_is_valid_native_fido2_origin` accepts `chrome-extension://`, `filesystem:`, and `view-source:`, and `Tier1Verifier.__init__` (`L1972`) silently ignores forbidden `https://` entries in `allowed_fido2_origins` instead of failing closed. Clean-room Go/Rust verifiers also suffer a path-stripping apex fallback on `https://login.example.com:8443/v1` (`SPEC-01:90` vs `SPEC-03:178`).
- **PoC ([`poc_08_fido2_apex_fallback.py`](./pocs/poc_08_fido2_apex_fallback.py)):** Verified full end-to-end `verify_auth_challenge` & `verify_auth_upgrade` apex replay `ADMIT` + negative controls.
- **Remediation:** Never fall back to apex `expected_rp_id` when `service_id` looks like a URI (`://`) that fails strict origin parsing — fail closed (`WIRE_SIGNATURE` / `WIRE_STRING`). Allowlist native FIDO2 schemes explicitly (`android:apk-key-hash:`, `ios:bundle-id:`) and raise on invalid `allowed_fido2_origins` at verifier initialization.

### `F-09` (`H1-10`, `H1-11`, `NEW-S1-01`) — Multi-Surface SSRF Bypasses Across Endpoints, `wss://` Locators, `localhost.localdomain`, IPv6 & Future Schemes
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `MEDIUM` on `NameValue.nostr.relays`, `magnet:` case/`x.pe.0`, NIP-19 >90-char BIP-173 cap)*
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:232-238`; `registry/locator-schemes.json:17-29, 95-108`; `schemas/manifest.schema.json:347`; `schemas/card.schema.json:46`; `tools/seallink_ref.py:5085-5403`; `tools/seallink_verifier.py:2255-2292, 3094-3100`
- **Exploit:**
  1. **`TransportBindingSubject.endpoint` & `Card.transports[].address` (`H1-10`):** Zero scheme/SSRF checks anywhere; full `verify_statement` returns **`ADMIT`** on `http://169.254.169.254/latest/meta-data/`, `https://user:pass@127.0.0.1/`, and `javascript:alert(1)`!
  2. **`wss://127.0.0.1/` & `wss://169.254.169.254/` in `LocatorUri` (`NEW-S1-01`):** `forbidden_schemes` blocks `"ws"` but omits `"wss"`, and `validate_locator_uri` only handles the 7 `allowed_schemes` — falling through to `L5402 return True` ("future scheme") on `Card.avatar.locators[]` and `profile-section`!
  3. **`localhost.localdomain` / `.localdomain` (`H1-11`):** Omitted from `registry/locator-schemes.json:27-28`, bypassing EVERY URI validator (`manifest.service.endpoint`, `card.links[]`, `card.relays[]`, `NameValue.nostr.relays`, NIP-19 TLV-1, `blossom://`, `sftp://`).
  4. **Unallocated/RFC 9780 IPv6 & Dangerous Future Schemes (`H1-11`):** `[100:0:0:1::1]`, `[::1:7f00:1]`, `[4000::1]` pass IPv6 denylist; `ldaps://127.0.0.1/`, `ssh://127.0.0.1/`, `filesystem:`, `view-source:` pass `Card.links[]`; fake `ipfs://b222...` passes regex-only CIDv1 check.
- **PoC ([`poc_09_ssrf_locators_and_endpoints.py`](./pocs/poc_09_ssrf_locators_and_endpoints.py)):** Verified all exploits + Class II checks + negative controls.
- **Remediation:** Enforce `validate_https_uri` / strict transport-specific URI validators on `TransportBindingSubject.endpoint` and `Card.transports[].address`; validate `wss:` via `validate_relay_uri` (or forbid in `LocatorUri`); add `localdomain` to `forbidden_suffixes`; switch IPv6 from denylist to Global Unicast `2000::/3` allowlist minus special ranges; replace open-ended "future scheme" acceptance with a strict allowlist (or forbid all authority-bearing unknown schemes); document `NameValue.nostr.relays`, `magnet:` case/`x.pe`, and NIP-19 length waiver in `SPEC-01`.

### `F-10` (`NEW-S1-02`) — `NameValue.nostr.names.<other>` Skips BIP-340 Curve Validation & `SL-IDEN-003` Disjointness
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `schemas/name-value.schema.json:56-63`; `tools/seallink_verifier.py:3072-3109` (called by `resolve_name:3152` & Tier-2 `L13798`)
- **Exploit:** `_check_name_value_disjointness` (`L3101-3103`) inspects ONLY `n_names["_"]` despite its docstring claiming all `nostr.names` keys are validated. Any non-`_` entry (e.g. `nostr.names["alice"]`) bypasses BOTH `sl.is_valid_xonly_pubkey` (accepting `"ff"*32 >= p`) AND `SL-IDEN-003` role-key disjointness (`nostr.names["alice"] == link.grant`) in both Tier-1 `resolve_name` and Tier-2 SPV!
- **PoC ([`poc_10_nostr_names_curve_and_disjointness.py`](./pocs/poc_10_nostr_names_curve_and_disjointness.py)):** Verified invalid `"ff"*32` and `link.grant` reuse pass `_check_name_value_disjointness` & `resolve_name`, while `"_"` negative controls fail closed.
- **Remediation:** Iterate all `for k, npk in n_names.items():`, enforcing `is_valid_xonly_pubkey(npk)` on every entry and disjointness against all SealLink role keys (while preserving `SPEC-03:43`'s explicit `owner_pk` note where intended).

### `F-11` (`H2-03`) — Tier-2 `NameHistoryCursor` Lacks `h_seg` (Defeating `D23-FIX-07b`) & `h_c < reg_h <= h_seg` Refusal Conflict
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `MEDIUM` double-break scalar `h_seg` prose ambiguity)*
- **Citations:** `tools/seallink_verifier.py:3330-3375, 3724-3755, 13689, 13816-13819, 13948-13960`; `spec/SPEC-02-ledger-and-names.md:153, 268`; `schemas/profile-artifact.schema.json:130-148`
- **Exploit:**
  1. **Tier-1 vs Tier-2 `h_seg` Split-Brain (`HIGH`):** On a real regtest SegWit lineage `U0(h=11)` -> `U1(h_seg=12, 0x81 theft)` -> `U2(h=13, 0x0b h_c=11 < h_seg=12)`, Tier-1 `resolve_name` marks `0x0b` inert (`_compromised_breaks=[]`), whereas Tier-2 `verify_tier2_name_history_page` (`L13816-13819`, both 1-page and 2-page split across `NameHistoryCursor` which omits `h_seg`) ADMITS with active `slnk_frame={'action':'0x0b','h_c':11}` — letting a post-theft hijacker retroactively kill pre-theft artifacts on Tier-2!
  2. **`h_c < reg_h <= h_seg` Refusal Conflict (`MEDIUM`):** `resolve_name(at_height=None)` (`L3355`) checks `h_c < reg_h` BEFORE `h_c < h_seg` (`L3359`), refusing `CHAIN_FRAME_INVALID` and contradicting `SPEC-02:153` ("NEVER refusing `CHAIN_FRAME_INVALID`") and `_scan_confirmed_0x0b_breaks:3738`.
- **PoC ([`poc_11_tier2_hseg_and_0x0b_splitbrain.py`](./pocs/poc_11_tier2_hseg_and_0x0b_splitbrain.py)):** Verified full regtest SegWit 1-page & 2-page split-brain + `h_c < reg_h <= h_seg` + double-break streaming + negative controls.
- **Remediation:** Add `h_seg` (`integer | null`) to `NameHistoryCursor` (`schemas/profile-artifact.schema.json`), update `h_seg` on every custody break in Tier-2, mark any post-break `0x0b` with `h_c < h_seg` inert in Tier-2, and check `h_c < h_seg` BEFORE `h_c < reg_h` in `resolve_name:3355`. Clarify per-segment streaming `h_seg` in `SPEC-02:153`.

### `F-12` (`H2-05`) — `<= 256`-Block Cold Spend Scan Breaks `SL-LDGR-011` (`absent_from_utxo -> SEAL_SPENT`)
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/nc_rpc_adapter.py:1170-1185, 2189-2212, 2607, 2714-2724`; `spec/SPEC-02-ledger-and-names.md:68, 297`
- **Exploit:** For ANY unhinted revocable seal spent `> 256` blocks (~42 hours) after creation (`gettxout(..., True)` and `(..., False)` both `None`), `_find_spender_cold` (`nc_rpc_adapter.py:1183-1185`) raises `SPENDER_SCAN_LIMIT_EXCEEDED: 391 > 256`, which NEVER reaches line 1194 (`absent_from_utxo=True`) and instead poisons `node_reachable = False` across the entire `ChainView`! `Tier1Verifier.evaluate_seal` returns `('unavailable', 'CHAIN_UNHEALTHY')` and writes **ZERO durable `SEAL_SPENT` closures**, completely defeating `SL-LDGR-011` (`SPEC-02:297`) for every revocable grant, contract, credential, auth, device, member, or stop-coin seal older than ~42 hours whenever the presenter omits `spend_txid_hint`.
- **PoC ([`poc_12_cold_spend_scan_256_cliff.py`](./pocs/poc_12_cold_spend_scan_256_cliff.py)):** Verified unhinted span `391 > 256` fails `CHAIN_UNHEALTHY` (`journal_pos=0`), while negative controls (span `<= 256` or hinted spend) return `SEAL_SPENT` (`journal_pos=1`).
- **Remediation:** For simple revocable seals that do NOT need the spender tx body (`grant`, `contract`, `credential`, `auth`, `device`, `member`, `stop_coin` — unlike state-carrying continuation seals `origin`/`guardian`/`0x14`), once confirmed `gettxout(..., include_mempool=False) is None` AND mempool scan finds no spender, emit `absent_from_utxo = True` (`SEAL_SPENT`) without failing `SPENDER_SCAN_LIMIT_EXCEEDED`!

### `F-13` (`NEW-S2-01`) — `nc_rpc_adapter.py:1708` Missing `OP_NAME_NEW` `hash20` Check Causes Two-Way Tier-1/Tier-2 Split-Brain
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/nc_rpc_adapter.py:1689-1741` vs `tools/seallink_ref.py:4559, 4813`
- **Exploit:** `_discover_name_lineages` checks `p_new.get("op") == "NAME_NEW" and p_new.get("trailing_script_pubkey") == t_spk_hex` (`L1708`) and immediately `break`s (`L1740`) **without verifying `p_new["hash20"] == HASH160(parsed["rand_bytes"] + parsed["name_bytes"])`**. On a multi-`OP_NAME_NEW` `OP_NAME_FIRSTUPDATE`:
  - `mode=false_true` (`vin[0]` decoy `OP_NAME_NEW(00*20, spk_user)` `SIGHASH_ALL`, `vin[1]` real `OP_NAME_NEW(hash20, spk_reg)`): Tier-1 adapter sets `firstupdate_self_funded=True` -> **`ADMIT`**, whereas Tier-2 (`seallink_ref.py:4559`) matches `vin[1]` and returns **`REFUSE NAME_WRITER_UNVERIFIED`**.
  - `mode=false_false` (`vin[0]` decoy `OP_NAME_NEW(00*20, spk_user)` `SIGHASH_NONE`, `vin[1]` real `OP_NAME_NEW(hash20, spk_user)` `SIGHASH_ALL`): Tier-1 breaks on `vin[0]` -> **`REFUSE NAME_WRITER_UNVERIFIED`**, whereas Tier-2 matches `vin[1]` and returns **`ADMIT`**.
- **PoC ([`poc_13_adapter_name_new_hash20_splitbrain.py`](./pocs/poc_13_adapter_name_new_hash20_splitbrain.py)):** Verified both directions of split-brain plus honest single-`NAME_NEW` negative controls.
- **Remediation:** In `nc_rpc_adapter.py:1708`, compute `expected_hash20 = sl.hash160(parsed["rand_bytes"] + parsed["name_bytes"])` and match strictly on `p_new["hash20"] == expected_hash20` (and remove early `break` on non-matching `OP_NAME_NEW` inputs).

### `F-14` (`H2-01`) — Post-Theft `16,385`-Update Spam Triggers Tier-2 Cliff, Unbounded Tier-1 Tail Scan, & Clean-Room Eternal Record Wipe
- **Class / Severity:** **Class I / Class II — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:3189-3226, 3320-3375, 3690-3755, 13732`; `spec/SPEC-02-ledger-and-names.md:38, 330`; `profiles/PROFILE-artifact-v1.md:53`
- **Exploit:** After hijacking a victim's Namecoin name at `h_seg`, an attacker broadcasts `16,385` updates:
  1. **Tier-2 Permanent Cliff (Class I):** `verify_tier2_name_history_page:13732` has no `at_height` and permanently refuses **`NAME_HISTORY_UNAVAILABLE`**, breaking Tier-2 verification of all pre-theft artifacts.
  2. **Unbounded Tier-1 Tail Scan (Class I) & Clean-Room Truncation Wipe (Class II):** `resolve_name` (`L3217-3320`) and `_scan_confirmed_0x0b_breaks` (`L3703-3714`) scan `len(updates)` unboundedly past `max_history_steps` (CPU DoS), while ANY clean-room adapter enforcing `max_name_history_entries = 16384` at RPC ingestion (`history_truncated = True`) causes `verify_credential(eternal, h_anchor < h_seg)` to return **`REFUSE NAME_HISTORY_UNAVAILABLE`**, retroactively wiping pre-theft eternal credentials despite `h_seg` isolation!
- **PoC ([`poc_14_history_16384_spam_and_tail_dos.py`](./pocs/poc_14_history_16384_spam_and_tail_dos.py)):** Verified Tier-1 unbounded tail scan, clean-room truncation wipe, Tier-2 cliff, and within-bound negative controls.
- **Remediation:** Bound the post-`h_seg` `0x0b` scan cleanly: once a verified custody break occurs at `h_seg > h_anchor`, NO post-break update at `h >= h_seg` can legally emit an effective `0x0b` for `h_c < h_seg` — stop scanning at `h_seg` for historical queries `at_height < h_seg` (including when `first_error_height >= h_seg`), and add historical `at_height` stop-at-`h_seg` support to Tier-2!

### `F-15` (`NEW-S3-05`) — Missing Optional `block_time` at `H_self`/`h_13` Silently Drops Adult `0x13` Rebind
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:6258-6267, 7323-7328`; `conformance/schemas/chainview.schema.json`
- **Exploit:** In Phase 1 (`seallink_verifier.py:7326`), `maj_at_h` is evaluated pointwise from `_block_time_at(H)` (which reads ONLY `chain.raw["block_times"]`, NOT `u.get("block_time")`), never latching monotonically once `block_times[h_promo] >= opened_majority` was already proven! Omitting optional `block_time` at `H_self`/`h_13` (`0` errors against `chainview.schema.json`, even with `block_times[h_promo] >= opened_majority` present) keeps `is_autonomous = False` across `h_13`, silently dropping the adult's lawful `0x13(B_2 -> B_3)` rebind, and then flips `is_autonomous = True` at `H == eval_h` -> Verifier A returns **`ADMIT id/b3`** while Verifier B returns **`ADMIT id/b2`**.
- **PoC ([`poc_15_adult_rebind_blocktime_splitbrain.py`](./pocs/poc_15_adult_rebind_blocktime_splitbrain.py)):** Verified `0` schema errors and opposite-identity split-brain `id/b3` vs `id/b2`.
- **Remediation:** Latch `maj_reached` monotonically once any confirmed block at `<= H` has `MTP >= opened_majority`, read `u.get("block_time")` as fallback in `_block_time_at`, and fail closed `ORIGIN_STATUS_INCOMPLETE` if `bt_h is None` whenever `opened_majority is not None` and `not maj_reached`.

### `F-16` (`NEW-S3-01`, `H3-05`) — Live `nc_rpc_adapter` Unspent Childhood `OP_NAME_UPDATE` / `0x0c` `unknown_unspent_spk` Bypasses Emancipation Key-Disjointness
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/nc_rpc_adapter.py:1675`; `tools/seallink_verifier.py:2998-3006, 5309-5333, 6200, 6722-6723, 6746`; `spec/SPEC-04-origin-and-guardianship.md:187` (`SL-ORIG-011`)
- **Exploit:** On an unspent childhood `OP_NAME_UPDATE` transfer (`u_0 = kw -> u_1 = unspent P2WSH 2-of-3(gm1, gm2, gm3)`), live `ColdNamecoinObserver._discover_name_lineages` (`nc_rpc_adapter.py:1675`) emits `{"kind": "unknown_unspent_spk", "spk_hex": ms_spk}`. `_classify_name_update_authorship` (`L2998-3006`) marks `u_1` as `status="ok"`, and `_extract_policy_pubkeys` (`L5309-5333`) returns `set()` — omitting `gm1, gm2, gm3` from `pre_trigger_pks`! A post-majority `0x0c` emancipation to `P2WPKH(gm1)` then returns **`ADMIT id/w2` (`capacity='autonomous'`)** reusing guardian key `gm1` (defeating `SL-ORIG-011`!). The same bypass affects unspent childhood `0x0c` (`H3-05 #2`), and unspent `0x0c` with `link.grant` (`H3-05 #1`) causes an adapter split-brain (`ADMIT id/w2` vs `ORIGIN_STATUS_INCOMPLETE`).
- **PoC ([`poc_16_emancipation_unknown_spk_bypass.py`](./pocs/poc_16_emancipation_unknown_spk_bypass.py)):** Verified end-to-end through live `ColdNamecoinObserver` -> `Tier1Verifier` + negative controls (`GUARDIAN_TRANSFER_PENDING`).
- **Remediation:** Treat any `unknown_unspent_spk` appearing on a childhood pre-trigger update (`u_1` or childhood `0x0c`) as `ORIGIN_STATUS_INCOMPLETE` during `SL-ORIG-011` emancipation key-disjointness evaluation unless the SPK preimage is supplied and matches `spk_hex` (since `pre_trigger_pks` cannot be proven disjoint from an unrevealed P2WSH script hash!).

### `F-17` (`NEW-S3-03`) — Ward Active Binding Skips Custody/Expiry/Alien-Origin Checks & Freezes `effective_binding`
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:7737-8497, 8490, 14199-14227`; `spec/SPEC-04-origin-and-guardianship.md:217`
- **Exploit:** `verify_origin_and_status` never calls `_verify_active_binding_custody_and_owner` when `capacity == "ward"`, and hardcodes `"effective_binding": active_binding` at `L8490`:
  - **(A) Expired/Hijacked Ward Still Admits:** Both an expired `id/b1` and a custody-broken (`0x02`) + hijacked `id/b1` carrying alien `link.origin = "ff"*32` return `(None, capacity='ward')` in `verify_origin_and_status` AND **`ADMIT None`** in `verify_termination` (`L14199-14227`, which never calls `resolve_name`)!
  - **(B) Clean Childhood `owner_policy` Rotation Bricks Ward:** After a clean 2-step rotation `kb1 -> kb_new` (`resolve_name` returns `err=None`), `effective_binding["owner_policy"]` remains frozen at stale `kb1` — bricking `verify_statement` under BOTH `kb_new` (`ORIGIN_UNVERIFIED`) and `kb1` (`NAME_OWNER_MISMATCH`) and `admit_and_reserve` (`ORIGIN_BINDING_INVALID`).
- **PoC ([`poc_17_ward_binding_custody_and_rotation_bug.py`](./pocs/poc_17_ward_binding_custody_and_rotation_bug.py)):** Verified both (A) and (B) + autonomous & unrotated negative controls.
- **Remediation:** Run `_verify_active_binding_custody_and_owner` for `capacity == "ward"` as well as `autonomous`, computing live `effective_binding["owner_policy"]` from the verified clean-custody active lineage tip.

### `F-18` (`H3-01`) — `512` `0x13`+`0x10` Cycles Exhaust `MAX_AUTOMATON_STEPS = 1024`, Permanently Bricking `0x0c` Recovery
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `MEDIUM` on untruncated `16,385` updates in `verify_origin_and_status`)*
- **Citations:** `tools/seallink_verifier.py:3206, 6375-6490, 7249, 7608-7611`; `spec/SPEC-04-origin-and-guardianship.md:214, 257`
- **Exploit:** An attacker holding a compromised `B_1` owner key + 1 `T_offer` tx on attacker-controlled `B_2` (520 consent outputs) broadcasts `512` `0x13`+`0x10` cycles on `B_1` (`1,026` total `B_1` updates `<< 16,384`). Each cycle consumes 2 automaton steps (`1,024` steps), forcing any subsequent emergency `0x0c` recovery to hit step `1,025 > 1,024` -> **permanent `ORIGIN_STATUS_INCOMPLETE`** (`L7608-7611`, `SPEC-04:257`), permanently defeating `dual_party_delayed` recovery! In addition, `16,385` updates brick `resolve_name` (`NAME_HISTORY_UNAVAILABLE`) and truncated `0x0c`, while Python's untruncated `verify_origin_and_status` diverges from `SPEC-04:257`'s `16,384` cap.
- **PoC ([`poc_18_automaton_1024_recovery_brick.py`](./pocs/poc_18_automaton_1024_recovery_brick.py)):** Verified `511` cycles -> `ADMIT id/b3` (neg-ctrl) vs `512` cycles -> `ORIGIN_STATUS_INCOMPLETE` (exploit), plus `16,385`-update checks.
- **Remediation:** Cap `0x13` voluntary rebind attempts per active binding (e.g., max `<= 16` cancelled/aborted `0x13` proposals per binding, ignoring further `0x13`s while keeping `0x0c` recovery executable!) OR give `0x0c` recovery a dedicated non-exhaustible priority budget independent of `0x13` noise. Enforce `max_name_history_entries` consistently across spec and code.

### `F-19` (`H3-04`) — Same-Block `0x13`/`0x10` Before Step-3 Bypasses `awaiting_activation` & Non-`NameStr` `"ID/ALICE"` Bricks `name_recovery="none"`
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `HIGH` on `H3-04 #1,#2,#3,#5b` spec contradictions)*
- **Citations:** `tools/seallink_verifier.py:5550, 5592-5615, 6931, 7018-7048, 7358-7376, 7537-7559`; `spec/SPEC-04-origin-and-guardianship.md:213, 238, 244-247, 264`
- **Exploit:**
  1. **Same-Block Intra-Block Bypass (`#4A, #4B`):** Phase 1 Step-3 activation (`L7358-7376`) executes before Phase 3/4 without checking intra-block update order `u_1` vs `u_2`! When `u_1` (`0x13(B_2->B_3)` or `0x10(a4_id)`) precedes `u_2 = Step-3` in the same block (with `u_2` spending `u_1`), `u_1` executes as if already activated -> ADMITS `id/a3` / cancels emergency `0x0c`!
  2. **Non-`NameStr` `"ID/ALICE"` Brick (`#6`):** `L6931` & `SPEC-04:245` check only UTF-8, not `NameStr`. Under `name_recovery="none"`, `"ID/ALICE"` promotes on-chain then fails `schemas/guardian.schema.json`, permanently bricking `origin_id` (`ORIGIN_STATUS_INCOMPLETE`).
  3. **Class II Contradictions (`#1, #2, #3, #5b`):** Early `link.origin == oid` (`SPEC-04:238` vs `:247`), `SIGHASH_NONE` same-policy self-update (`:238` vs `:247`), `b2_nrec` truncated before `T_offer` (`:244` vs `:246`), and `first_error_height == cutoff` (`:213` vs `:264`).
- **PoC ([`poc_19_rebind_sameblock_and_namestr.py`](./pocs/poc_19_rebind_sameblock_and_namestr.py)):** Verified `#4A`, `#4B`, `#6`, and all 4 Class II divergences + negative controls.
- **Remediation:** Track exact update index `step3_u_idx` within block `H` and reject any `0x13`/`0x10` at `u_idx < step3_u_idx`; enforce `NAME_RE` (`NameStr`) on `b2_name` at `L6931` and `SPEC-04:245`; reconcile all four `SPEC-04` `0x13` clauses.

### `F-20` (`H3-06(#2A,#2C,#3)` + `NEW-S5-04`) — Two-Pass `journal=None` Guardian Halt Resurrection & Pre-Auth `verify_migration:18613` Closure Writes
- **Class / Severity:** **Class I — `HIGH`** *(plus `#3` Class I `LOW` shared `2-of-4` quorum & `#1` Class II `LOW` refusal code)*
- **Citations:** `tools/seallink_verifier.py:8638-8640, 8814, 14199, 14559, 16252, 18416, 18613-18617, 18895`
- **Exploit:**
  1. **Mempool Guardian Halt Resurrection (`H3-06 #2A`, `HIGH`):** `admit_and_reserve:16252`, `verify_statement:14559`, `verify_assent:8814`, `verify_termination:14199`, and `verify_federated_screening:18895` call `verify_origin_and_status(..., journal=None)` first, then refuse `GUARDIAN_INACTIVE` in `verify_ward_approvals` and NEVER reach the `journal=journal` pass! Observing a live mempool halt of Slot 1 writes `0` closures; once evicted, replaying the exact same revoked guardian's grant/statement returns **`ADMIT`**!
  2. **Pre-Auth `verify_migration` CAS/Journal Exhaustion (`H3-06 #2C` + `NEW-S5-04`, `HIGH`):** Conversely, `verify_migration(mode="activate")` (`L18613`, also `L18416`) calls `verify_origin_and_status(ob_h, chain, journal=journal)` BEFORE verifying `holder_assent` signatures (`L18624/18672`) and with `dest_accept_stmt=None`! A forged `k_evil`-signed `holder_assent` writes durable `SEAL_SPENT` (ward guardian) AND `SUBJECT_ENDED` (ended-origin holder) closures, advancing `dest_executor`'s external CAS witness `0 -> 1` (violating `D22-FIX-05`/`D23-FIX-06`).
  3. **Shared `2-of-4` Quorum (`H3-06 #3`, `LOW`):** Two guardian slots sharing one `{"p": H(2-of-4)}` policy satisfy 2-of-2 quorum using disjoint key pairs `{k1,k2}` and `{k3,k4}`.
- **PoC ([`poc_20_guardian_eviction_and_migration_preauth.py`](./pocs/poc_20_guardian_eviction_and_migration_preauth.py)):** Verified all 3 exploits + negative controls.
- **Remediation:** For `#2A`, once cryptographic guardian signatures in `guardian_approvals` verify against the presented slot keys (preventing unauthenticated DoS), persist any observed `guardian_slot` `SEAL_SPENT` closure BEFORE returning `GUARDIAN_INACTIVE`! For `#2C`/`NEW-S5-04`, move `verify_origin_and_status(..., journal=journal)` strictly AFTER `dest_accept_stmt` & `holder_assent` authentication (matching `D22-FIX-05`).

### `F-21` (`H3-07`) — Emancipated Adult Permanently Locked Out of Pre-Emancipation Ward Contracts + Seal Schema Holes + Bogus `b1_id`
- **Class / Severity:** **Class I — `HIGH`** *(plus `#1,#2` Class I `MEDIUM`; `#3a` Class II `HIGH`; `#4a,#4b` Class II `MEDIUM`/`LOW`)*
- **Citations:** `schemas/contract.schema.json:63-71`; `schemas/origin.schema.json:24-27`; `schemas/guardian.schema.json:270`; `tools/seallink_verifier.py:5245-5246, 5940-5975, 6146, 6274, 14203, 14251-14257, 14971`
- **Exploit:**
  1. **Adult Lockout (`#3c`, `HIGH`):** `contract.schema.json:63-71` forbids `signing_policy` on ward parties. After clean post-majority `0x0c` emancipation to `id/w2`, the adult's `verify_termination` with `id/w2`'s `link.grant` refuses **`WIRE_SIGNATURE`** (`L14251-14257`), former guardians refuse **`GUARDIAN_QUORUM_UNMET`** (`L14203`), and `_party_matches_actor(ward_party, adult_pin)` returns **`False`** — permanently locking the emancipated adult out of terminating or exercising pre-emancipation contracts while the counterparty still returns `ADMIT`!
  2. **Seal Schema Holes (`#1`, `MEDIUM`):** `Origin.binding_seal` (`single_use_1_of_2`), `Origin.status_seal` (`guardian_slot_pending`), and `CapacityRecord.next_status_policy` (`guardian_slot_pending`) pass strict Draft 2020-12 schema AND `verify_origin_and_status`.
  3. **Bogus `b1_id` at `seq=2` (`#2`, `MEDIUM`):** `0x0c` committing bogus `b1_id = "aa"*32` refuses at `seq=1` then **ADMITS `id/w2`** at `seq=2` under both minimal and full bundles (`L5940-5975`).
  4. **Class II (`#3a` `HIGH`, `#4a` `MEDIUM`, `#4b` `LOW`):** Historical `at_time` for post-18 ward contracts (`L6146`) and incoming assent inverted-window / `>72h` TTL checks (`L5245-5246`) are defended in Python but omitted in `SPEC-04:130,174-178`; `recovery_seal` allows 257 hops (`L6274`) vs 256 elsewhere.
- **PoC ([`poc_21_emancipated_adult_contract_lockout.py`](./pocs/poc_21_emancipated_adult_contract_lockout.py)):** Verified all sub-cases + negative controls.
- **Remediation:** Resolve `ward_origin_id` through `origin_bundle` in `verify_termination` and `_party_matches_actor`: when `wstate["capacity"] == "autonomous"`, authenticate signatures against `wstate["effective_binding"]`'s live `link.grant` policy! Restrict `Origin.binding_seal`/`status_seal` & `next_status_policy` schemas to valid templates, enforce `b1_id` whenever `B_1` is provided, and document `at_time` / incoming assent TTL in `SPEC-04`.

### `F-22` (`H4-03(1,2)`) — `0x14` Fraud Mode 2c/3 Dual Flaw: Retired+`0x0b` `K1` Smuggling Dead Zone & Same-Block `0x0b` False Conviction
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:218(iii),(iv)`; `tools/seallink_verifier.py:3667, 11776-11801`
- **Exploit:**
  1. **Retired+`0x0b` `K1` Smuggling Dead Zone (`H4-03(1)`):** `_check_rec_sig_window` (`L11776-11801`) deems `rec_b` validly signed if ANY height in `[h_a, h_intro]` authenticates it — including `h_a < h_c` even when `rec_b_inclusion` cryptographically proves `rec_b` was introduced at `h_intro > h_c` after `K1 -> K2` rotation + `0x0b(K1, h_c)`! Dishonest `cp_b` smuggles `K1`-signed `rec3b` at `749680`: live verification fails (`WIRE_SIGNATURE`), yet `verify_log_fraud` returns **`REFUSE CHAIN_FRAME_INVALID`** both with and without `rec_b_inclusion`!
  2. **Same-Block `0x0b` Honest-Log False Conviction (`H4-03(2)`):** Non-strict `>` at `seallink_verifier.py:3667` (`if inc_h > max_break_inclusion_height: continue`) and `SPEC-05:218(iii)` (`inclusion_height <= h_intro`) includes an emergency `0x0b(h_c=749655)` broadcast in the exact same block `749660` as honest `cp_b`! `verify_log_fraud` returns **`ADMIT LOG_COMPROMISED`**, permanently destroying an honest log and all pre-compromise records `< h_c`!
- **PoC ([`poc_22_log_fraud_0x0b_smuggle_and_false_convict.py`](./pocs/poc_22_log_fraud_0x0b_smuggle_and_false_convict.py)):** Verified both flaws + negative controls (`inc_h == h_intro + 1 -> REFUSE CHAIN_FRAME_INVALID`).
- **Remediation:** When `rec_b_inclusion` proves `h_intro`, evaluate `rec_b`'s signature strictly at `h_intro` (NOT `[h_a, h_intro]`), so rotated+`0x0b`-broken `K1` smuggling is provably convicted! Change `SPEC-05:218(iii)` and `seallink_verifier.py:3667` to **strict inequality `inc_h < h_intro`** (`if inc_h >= max_break_inclusion_height: continue`) so same-block emergency `0x0b` races can never convict an honest operator.

### `F-23` (`H4-05(2,3,4)`) — `TrustedEpochAnchor` & `log-head` Tri-Bug: Unpersisted `log_root_height`, Stop-at-TEA History Brick, & `TEA+2` Bypass
- **Class / Severity:** **Class I — `HIGH`** (`(2),(3)`) / **`MEDIUM`** (`(4)`)
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:157-159`; `schemas/invocation.schema.json:925`; `schemas/log.schema.json:343`; `tools/seallink_verifier.py:9855-9879, 10259-10291, 10613-10626, 10799, 10887, 10977-11025, 11352, 12631-12667`
- **Exploit:**
  1. **Unpersisted `log_root_height` Split-Brain (`H4-05(2)`, `HIGH`):** Neither `FencedJournal` `log-head` nor `TrustedEpochAnchor` persists `log_root_height` (and `L10887` omits `anc_confirmed_heights`). After a custody break at `h_seg = 749630` and post-break `0x0b(log_seal, h_c=749635)` on an `L0` rooted at `749620 < 749630`: cold verifier (`predecessor_chain`) returns **`ADMIT`**, whereas BOTH warm journal verifier and TEA verifier return **`REFUSE CRED_ISSUER_CLOSED`**!
  2. **Stop-at-TEA Permanently Bricks Pre-TEA Historical Items (`H4-05(3)`, `HIGH`):** Stopping `predecessor_chain` loading at TEA (plus terminal TEA omitting `checkpoints_root`) causes valid pre-TEA historical items & rotated-key `StateRecordInclusion` (`ADMIT` without TEA) to permanently return **`REFUSE CHAIN_FRAME_INVALID`** under BOTH short and full `predecessor_chain`!
  3. **Non-Terminal `TEA.seq + 2` `checkpoint_state_id` Bypass (`H4-05(4)`, `MEDIUM`):** `L10977-11025, 10613-10626, 10669` checks `prev_checkpoint_id == TEA.checkpoint_state_id` only at hop 1 (`TEA+1`) and passes `exp_sid=None` on hop 2 (`TEA+2`) -> forged `cp_3` (`TEA+2`) with bogus `checkpoints_root` returns **`ADMIT`** (while neg-control `cp_2` returns `REFUSE LOG_COMPROMISED`)!
- **PoC ([`poc_23_tea_log_root_history_and_seq2_bugs.py`](./pocs/poc_23_tea_log_root_history_and_seq2_bugs.py)):** Verified all 3 bugs + negative controls.
- **Remediation:** Persist `log_root_height` in both `log-head` and `TrustedEpochAnchor` schemas and pass `anc_confirmed_heights` at `L10887`; include `checkpoints_root` (or predecessor anchor commitment) in `TrustedEpochAnchor` and permit verifying pre-TEA `predecessor_chain` entries against TEA's committed ancestor hashes; require full `prev_checkpoint_id` chain continuity (or RFC 9162 consistency proof to `TEA.checkpoints_root`) for ALL `seq > TEA.seq`.

### `F-24` (`H4-06(1-3)` + `NEW-S4-03` / `H4-09(3)`) — Contract 1-Key Self-Contract, Ward Guardian as Arbiter, Party as Moderator, & `verify_termination` Bugs
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md §2, :73, :85`; `tools/seallink_verifier.py:13999-14045, 14230-14273, 14982-14991, 16025-16034`
- **Exploit:**
  1. **1-Key Self-Contract Bypass (`H4-06(1)`, `HIGH`):** `_party_identity_key` (`L14982-14991`) keys named parties as `("name", name, reg)` and key-only parties as `("policy", policy_sha256)`, allowing `parties[0]` (`id/alice` + `K_A`) and `parties[1]` (key-only `K_A`) to pass as "distinct" parties in BOTH `verify_contract_assents` AND full `admit_and_reserve(agent/session)` (`requires_contract=True`) using a single key `K_A`!
  2. **Ward Guardian Accepted as Arbiter (`H4-06(2)`, `HIGH`):** `L14230-14249` only extracts forbidden arbiter keys from `party["signing_policy"]["pks"]`, which ward parties omit — admitting the ward's own guardian directly in `arbiter_signing_policy` in `verify_termination`!
  3. **Party Accepted as Moderator (`H4-06(3)`, `MEDIUM`):** `verify_verdict` returns **`ADMIT`** when `moderation.moderator_key == party.signing_policy.pks[0]` (whereas `verify_termination:14247` refuses `WIRE_SIGNATURE`).
  4. **`verify_termination` Discards `rerr_t` & Key-Only Shadowing Bypasses `0x0b` (`NEW-S4-03` / `H4-09(3)`, `HIGH`):** `L14252` checks only pinned `party["signing_policy"]`, `L14273` discards `rerr_t` (`rpol_t, _ = ...`), and `L14255` `break`s on the first matching party! After routine `link.grant` rotation `K_old -> K_new`, termination signed by **RETIRED `K_old`** returns **`ADMIT`** while **LIVE `K_new`** returns **`REFUSE WIRE_SIGNATURE`**; placing a key-only party before a named party sharing `K_old` skips `L14260-14300` and bypasses active `0x0b` (`ADMIT`)!
- **PoC ([`poc_24_contract_self_party_arbiter_and_termination.py`](./pocs/poc_24_contract_self_party_arbiter_and_termination.py)):** Verified all 4 exploits + negative controls.
- **Remediation:** Enforce pubkey-set disjointness across distinct contract parties (never allow a key-only party to reuse a named party's `signing_policy` / role keys); collect ward guardian keys (via `origin_bundle`) into forbidden arbiter keys; enforce party/moderator key disjointness in `verify_verdict`; in `verify_termination`, verify signatures against live resolved `rpol_t` (honoring `rerr_t`!) and check `0x0b` across ALL matching parties without breaking early on a key-only alias.

### `F-25` (`H4-07(1,2)`) — Depth-2 Child-First `ppath[-1]` Contract Anchor Selection & Framework Fallback Omission
- **Class / Severity:** **Class I — `HIGH`** (`(1)`) / **`MEDIUM`** (`(2)`)
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:46`; `tools/seallink_verifier.py:15913-15934, 15987-15995`
- **Exploit:**
  1. **Child-First `ppath[-1]` Selection (`H4-07(1)`, `HIGH`):** `_verify_contract_and_framework` (`L15987`) chooses `g_itxid = ppath[-1].get("issuance_txid") or ppath[0].get("issuance_txid")` (leaf child FIRST instead of root grant!). On an unanchored-via-`0x07` contract (assents TTL 72h): (a) depth-2 children issued `>72h` after contract assent are permanently **bricked** (`REFUSE CONTRACT_ASSENT_INVALID`) even though the depth-1 root was anchored at `+1h`; (b) when `a_h(child) < h_c < a_h(root)`, depth-2 child **bypasses `0x0b` (`ADMIT`)** while depth-1 root refuses `CRED_ISSUER_CLOSED`; (c) when `a_h(root) < h_c < a_h(child)`, depth-2 child suffers **false denial (`CRED_ISSUER_CLOSED`)** while depth-1 root returns `ADMIT`!
  2. **Framework Contract Omits `ppath` Fallback (`H4-07(2)`, `MEDIUM`):** `L15913-15934` checks only `framework_anchor_txid` / `contract_anchor_txid` (`0x07`), omitting the `ppath[0]` `0x01`/`0x02` fallback (`CONTRACT_ASSENT_INVALID`).
- **PoC ([`poc_25_depth2_contract_anchor_and_framework.py`](./pocs/poc_25_depth2_contract_anchor_and_framework.py)):** Verified `(1a)`, `(1b)`, `(1b-rev)`, and `(2)` + negative controls.
- **Remediation:** Always derive contract & framework anchor height deterministically from the earliest anchor (`min` of `0x07` and `ppath[0]` root-grant `0x01`/`0x02`, NOT leaf `ppath[-1]`), and apply the same `ppath[0]` fallback to framework contracts.

### `F-26` (`H4-08(1,2,3)`) — Gatekeeper Supply-Chain Bypasses: Handed-Over `L1` Gossip Veto Drop, `product_id` `..` Traversal, & Duplicate Issuers
- **Class / Severity:** **Class I — `HIGH`** (`(1),(2)`) / **`MEDIUM`** (`(3)`)
- **Citations:** `profiles/PROFILE-artifact-v1.md:39-43`; `schemas/log.schema.json:148`; `tools/seallink_verifier.py:12855-12860, 13001-13025, 13040, 13097, 13416`
- **Exploit:**
  1. **Handed-Over `L1` Emergency Gossip Veto Dropped (`H4-08(1)`, `HIGH`):** When an artifact bundle presents `L0_term` (e.g., while `L1` is pending/maturing), `p_lids | a_lids = {L0}`. An emergency live-signed `L1` malware revocation gossip `target:<malware>|*` hits `seallink_verifier.py:13416` (`if g_lid not in (p_lids | a_lids): continue`) and is **silently dropped**, returning **`ADMIT`** in **BOTH `standard` AND `hardened` modes**! (Same bug affects `role == "release"` gossip at `L13040, 13097`.)
  2. **`product_id` `..` Path Traversal (`H4-08(2)`, `HIGH`):** `log.schema.json:148` allows `.` segments (`^[a-z0-9._-]+/...`) and `L13001` checks raw `rel_p["product_id"].startswith(pref)`. A sub-issuer delegated ONLY `"org.example/sandbox/"` signs `"org.example/sandbox/../kernel"` (`release_seq=1` vs `release_floor["org.example/kernel"]=100`) and gets **`ADMIT`** — escaping BOTH prefix delegation AND `release_floor` rollback protection!
  3. **Duplicate `trusted_release_issuers` Downgrade & Config-Order Flip (`H4-08(3)`, `MEDIUM`):** Missing uniqueness validation (`L12855-12860`) + `"" < hex64` sort (`L13022`) permits an unpinned duplicate entry to downgrade a pinned-log issuer to eternal mode, and reverses verdicts based on config array order (`[strict, loose]` -> `REFUSE` vs `[loose, strict]` -> `ADMIT`).
- **PoC ([`poc_26_gatekeeper_gossip_traversal_and_dups.py`](./pocs/poc_26_gatekeeper_gossip_traversal_and_dups.py)):** Verified all 3 exploits + negative controls.
- **Remediation:** Accept emergency gossip signed by ANY pinned actor's live `link.<role>` key whenever `g_lid` is either in `p_lids | a_lids` OR is a lawful handover successor of any `L0_term` in `p_lids | a_lids` (or has `predecessor_log_id in (p_lids | a_lids)`). Forbid `.` and `..` path segments in `product_id` (both schema regex and code). Reject duplicate `(issuer_pin, prefix)` entries in `trusted_release_issuers` at policy load time.

### `F-27` (`H5-01`) — Pre-Auth `FencedJournal`/CAS Witness Exhaustion at Step 5.5 & Step 10c
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:15224-15240, 15390, 16680-16686, 16760, 17174`; `spec/SPEC-06-grants-and-delegation.md:146, 162-164`
- **Exploit:**
  1. **Step 5.5 (`admit_and_reserve:15390` & `verify_session_open:17174`):** `_verify_named_recipient_auth` calls `_verify_salted_set_entry_proof(..., journal=journal)` at `L15224-15239` BEFORE Step 7 authenticates `root_grant` signatures! An unauthenticated attacker sends forged grants naming `id/victim` + `recipient.mode="name"` (`id/attacker`) pointing at spent `sets.auth` seals -> every call writes a durable `SEAL_SPENT` closure and advances the external CAS witness (`0 -> 3` in `admit_and_reserve`, `0 -> 1` in `verify_session_open`).
  2. **Step 10c (`_verify_backing_grant_chain:16680-16686`):** Persists `closure(grant:<gid>, SEAL_SPENT)` BEFORE Step 10d (`GRANT_EXECUTOR_MISMATCH`) and Step 11d (`GRANT_TARGET_UNAUTHORIZED`)! One `0x02` batch tx by any stranger packing 65,536 self-issued grants sharing 1 spent seal targeting a wrong executor forces **65,536 distinct CAS writes** on any victim executor.
- **PoC ([`poc_27_preauth_journal_cas_exhaustion.py`](./pocs/poc_27_preauth_journal_cas_exhaustion.py)):** Verified Step 5.5 (`admit_and_reserve` & `verify_session_open`) and Step 10c (`0x02` batch) CAS exhaustion + unspent negative controls (`pos=0`).
- **Remediation:** Move `sets.auth` closure persistence strictly AFTER `root_grant` authentication AND `executor`/`target` authorization (Steps 10d & 11d), and check `GRANT_EXECUTOR_MISMATCH` before persisting any grant `SEAL_SPENT` closure!

### `F-28` (`NEW-S5-01`, `H5-02`) — `0x02` Batch Shared Revocable Seal Resurrection & `single_use` Branch-1 Clean-Room Gap
- **Class / Severity:** **Class I — `HIGH`** (`NEW-S5-01`) + **Class II — `MEDIUM`** (`H5-02`)
- **Citations:** `tools/seallink_verifier.py:2864-2867, 16220, 16680-16682, 17644-17684, 18844, 19003`; `spec/SPEC-06-grants-and-delegation.md:148-152, 163-164`; `spec/SPEC-02-ledger-and-names.md:307-313`
- **Exploit:**
  1. **`0x02` Batch Shared Revocable Seal Resurrection (`NEW-S5-01`, Class I `HIGH`):** `admit_and_reserve:16680`, `verify_bearer_session:17647/17684`, and `verify_federation_disclosure:19003` pass `subject_id=gid, subject_kind="grant"` to `evaluate_seal`, recording ONLY `grant:G1` and NEVER `seal:(tx_sh, vout)` (even though Step 6 explicitly looks up `subject_kind="seal"`!). When `G1` and `G2` share one `0x02` revocable seal `(tx_sh, 0)`, observing a mempool revocation on `G1` records `grant:G1`; after mempool eviction/1-block reorg, `G1` refuses `GRANT_CLOSED` while sibling **`G2` returns `ADMIT None`** on the exact same `FencedJournal`!
  2. **`single_use` Branch-1 Eviction (`H5-02`, Class II `MEDIUM`):** Python defends via `subject_kind="grant"` (`L2864-2867`), whereas `SPEC-02:307`/`SPEC-06:148,164` omit `subject_kind="grant"` while skipping `"seal"` closures for `single_use` — causing clean-room Go/Rust verifiers writing `"seal"` to resurrect revoked `single_use` grants after eviction.
- **PoC ([`poc_28_batch_seal_resurrection_and_single_use.py`](./pocs/poc_28_batch_seal_resurrection_and_single_use.py)):** Verified `G2` resurrection `ADMIT` + `G1`/`seal`-closure controls + `single_use` Class II divergence.
- **Remediation:** Record `subject_kind="seal"` (keyed by `(txid, vout)`) on every revocable `SEAL_SPENT` across `admit_and_reserve`, `verify_bearer_session`, and `verify_federation_disclosure` (in addition to or instead of `grant:gid`), and explicitly specify `subject_kind="grant"` for `single_use` branch-1 spends in `SPEC-02:307` and `SPEC-06:164`.

### `F-29` (`NEW-S5-02`, `H5-04`) — Permanent `FencedJournal` Deadlock on Crash During Two-Step `recovery` Commit
- **Class / Severity:** **Class I — `HIGH`** (`NEW-S5-02`) + **Class II — `HIGH`** (`H5-04`)
- **Citations:** `tools/seallink_verifier.py:1188-1199, 1360-1378, 1631-1652`; `spec/SPEC-06-grants-and-delegation.md:75-80, 213-219`
- **Exploit:**
  1. **Permanent Crash Deadlock (`NEW-S5-02`, Class I `HIGH`):** If the executor crashes after step 1 of `append("recovery", ...)` persists to local storage (`self.pos = 1`, `recovery_boundary_cleared = False`) BEFORE step 2 advances the external CAS witness (`ew["pos"] = 0`): on restart, `check_continuity()` returns `"JOURNAL_FENCED"` at **`L1188`** strictly BEFORE **`L1192`** can complete the `Pending` witness advance! Subsequent `append("boundary", ...)` to clear the fence hits **`L1366`** (`ew_pos 0 != self.pos 1`) and raises **`RuntimeError("JOURNAL_LOST")`** — permanently bricking the journal!
  2. **Clean-Room Recovery Spec Gaps (`H5-04`, Class II `HIGH`):** `boundary` append exemption (`L1361`), `max(...)` cutoff update (`L1648-1652`), and burned-quota refund blocking (`L1631-1645`) are all defended in Python but omitted from `SPEC-06:213-219`.
- **PoC ([`poc_29_fenced_journal_recovery_deadlock.py`](./pocs/poc_29_fenced_journal_recovery_deadlock.py)):** Verified `recovery` crash permanent deadlock (`JOURNAL_FENCED` + `RuntimeError: JOURNAL_LOST`) vs `nonce` crash neg-control (`ew.pos -> 1`), plus all 3 Class II defenses.
- **Remediation:** Move the `Pending` 1-entry witness completion (`L1192-1198`) **BEFORE** the `recovery_boundary_cleared` gate (`L1188`) in `check_continuity()`, and document all three recovery invariants normatively in `SPEC-06:213-219`.

### `F-30` (`H5-05`) — `statement-head` `signer_class` Partition Allows L2 Device `seq=1` to Roll Back Owner `link.grant` `seq=5` Policy
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:5130-5167, 14655, 14850-14925`; `spec/SPEC-03-identity-and-custody.md:102, 110, 193` (`SL-IDEN-006`, `SL-IDEN-011`); `schemas/invocation.schema.json:989-1004`
- **Exploit:** `statement-head` partitions monotonic `seq` tracking by `signer_class ∈ {"role", "device"}` with zero cross-class monotonicity! After owner `link.grant` (`signer_class="role"`) publishes hardened `config-section` `seq=5` (`ADMIT`), an L2 device (`signer_class="device"`, `presence="declared"`) signing `config-section` `seq=1` + `owner-command(policy-apply)` — or an attacker with **zero key compromise** replaying ANY previously valid older device statement at `seq=1` — returns **`ADMIT None`** on the exact same `FencedJournal`, rolling back the owner's `seq=5` policy!
- **PoC ([`poc_30_statement_head_device_rollback.py`](./pocs/poc_30_statement_head_device_rollback.py)):** Verified device `seq=1` + `policy-apply` rolls back role `seq=5` (`ADMIT`), while same-class negative controls refuse `MANIFEST_ROLLBACK`.
- **Remediation:** Unify `statement-head` monotonicity per `(owner, statement_kind, section_key)` across ALL `signer_class` values (requiring `seq > max(role_seq, device_seq)` or requiring `policy-apply` to reference a `config-section` whose `seq` strictly exceeds the highest applied `seq` across both classes).

### `F-31` (`H5-06`) — `bearer-sessions` `session-terminate` Non-Atomic 2-Write Fencing Split & Multi-Cap `session.quotas` Bypass
- **Class / Severity:** **Class I — `HIGH`** *(plus Class II `MEDIUM` on `slot_binding` & `extend` omission)*
- **Citations:** `tools/seallink_verifier.py:5169-5204, 17341-17375, 17950, 18109, 18221, 18227`; `spec/SPEC-06-grants-and-delegation.md:158, 180-195`
- **Exploit:**
  1. **`session-terminate` Non-Atomic 2-Write Split (`HIGH`):** `verify_owner_command` writes `nonce` (`L5169`) and then `session-state(op="close")` (`L5200`) in TWO separate CAS writes. If fencing occurs between Write #1 and Write #2, `verify_owner_command` returns `REFUSE JOURNAL_FENCED`; retrying the exact same signed `session-terminate` on the new primary returns **`REFUSE INVOKE_REPLAY`** (because `nonce` committed in Write #1!), while **`verify_bearer_session` continues returning `ADMIT` until TTL** — leaving a terminated bearer session permanently open!
  2. **Multi-Cap `session.quotas` Bypass (`MEDIUM`):** On a grant where `cap[0]` has quota `max=10` and `cap[1]` has no quotas, `verify_session_open` (`L17341-17351`) admits `session.quotas=[max=1]`, yet `verify_bearer_session` matching `cap[1]` writes ZERO `session-use` entries (`3x ADMIT`), completely bypassing `session.quotas`!
  3. **R8.5 Refusal Code Drift (`LOW`):** Returns `GRANT_CHILD_WIDER` (`L18221/18227`), contradicting `SPEC-06:190` (`SESSION_INVALID`).
- **PoC ([`poc_31_bearer_session_terminate_and_quotas.py`](./pocs/poc_31_bearer_session_terminate_and_quotas.py)):** Verified fencing split leaving session alive, multi-cap bypass, R8.5 drift, and Class II `slot_binding`/`extend` defenses + negative controls.
- **Remediation:** Commit `session-state(op="close")` and `nonce` in a **single atomic journal/CAS entry** (or commit `session-state` BEFORE `nonce` so retries remain idempotent!); enforce `session.quotas` across EVERY matched capability in `verify_bearer_session` (or disallow quota-free capabilities on quota-bearing sessions); document `slot_binding` per-use verification and `extend` rules in `SPEC-06:190`.

### `F-32` (`H5-07`) — `service-migration` Unbound `predecessor_grant_seals[]` Equivocation, `stage` Desync, 7 Secret Export Bypasses, & Watermark Lockout
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:75-110, 18487-18500, 18546-18564`; `spec/SPEC-07-services-and-portability.md:30, 36-45`; `schemas/invocation.schema.json:846-863, 1027, 1036-1078`
- **Exploit:**
  1. **Unbound `predecessor_grant_seals[]` Equivocation (`7a`, `HIGH`):** Neither `seallink-migration/1` nor `migration-accept` commits to `fencing_statement` or `predecessor_grant_seals[]`. With predecessor seal `S1` **UNSPENT** on-chain, an equivocated `migration-fence` with `predecessor_grant_seals=[]` reuses the **exact same `mig_env`, `holder_assent`, and `dest_accept_stmt`** and returns **`ADMIT None`** — activating the destination service while old grants remain live on `source_executor`!
  2. **`stage` Mode Desync (`7b`, `MEDIUM`):** `verify_migration(mode="stage")` returns at `L18488` BEFORE `L18495` checks `source_journal_pos`/`commitment`, admitting `pos=999999` + forged commitment!
  3. **7 Secret Export Filter Bypasses (`7c`, `MEDIUM`):** `mail/tls.pem\u200b` (ZWSP), `mail/tls.pem::$DATA` (NTFS ADS), `C:secrets/key.txt` (drive-relative), `application/pkcs8-encrypted`, `mail/key.pk8`, `mail/ssh.ppk`, and `mail/id_ed25519_sk` ALL bypass `_is_forbidden_export_item` and return **`ADMIT`** in `stage` mode! (`\u00a0` trailing dot is Class II for ASCII-only Go/Rust.)
  4. **Re-Registration Watermark Lockout (`7d`, `MEDIUM`):** `L18492` keys monotonic `source_journal_pos` without `registration` outpoints — permanently locking out any re-registered `id/holder` (`SERVICE_MIGRATION_INVALID`).
- **PoC ([`poc_32_service_migration_equivocation_and_filters.py`](./pocs/poc_32_service_migration_equivocation_and_filters.py)):** Verified all 4 exploits + negative controls.
- **Remediation:** Bind `fencing_statement_id` (or `predecessor_grant_seals_sha256`) into `migration-accept` / `holder_assent`; verify `source_journal_pos`/`commitment` in `stage` mode; replace export blocklist heuristics with a strict safe MIME/extension/ASCII-path allowlist (rejecting invisible Unicode, `:`, drive prefixes, and all private-key formats); include `holder.registration` & `source_executor.registration` in the `migration-applied` watermark key.

### `F-33` (`H5-09` + `NEW-S5-03`) — `federated-screening` Missing `executor.key` Check, Phase-2 Zero Checks, & Ephemeral Role Closure Resurrection
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:18834-18839, 18982-18996, 19074-19200`; `spec/SPEC-07-services-and-portability.md:56-75`; `schemas/runner-contract.schema.json:817-1003`
- **Exploit:**
  1. **Missing `grant.executor.key` Check (`HIGH`):** When `policy.local_executor_name` + `policy.executor_cfg.key` are set without `policy.local_executor` (matching `SPEC-07:70,75` and `runner-contract.schema.json:835-840` where `local_executor` is a `NamePin` without `key`), grants carrying `executor.key = k_ex_fake` return **`ADMIT None`** in BOTH Phase 1 and Phase 2!
  2. **Phase-2 Zero Checks & Dead `max_screening_cap` (`HIGH`):** Phase 2 (`pii_disclosure`) performs ZERO checks on `capabilities`, `terms_text`, or `delegate` — admitting mutating `mail/send` with zero quotas and arbitrary delegation! Phase 1 ignores `terms_text`, `delegate`, and dead schema field `max_screening_cap = 1` (admitting `max = "999999"`).
  3. **Ephemeral Role Closure Resurrection (`NEW-S5-03`, `HIGH`):** `verify_federation_disclosure` (`L18982-18996`) reads durable `role` closures from `journal` but NEVER persists them when observed live: on `link.grant` rotation it returns `REFUSE NAME_ROLE_CHANGED` with `j.pos == 0`, and after a 1-block reorg removing the rotation, replaying the exact same revoked grant returns **`ADMIT None`**!
- **PoC ([`poc_33_federated_screening_auth_and_reorg.py`](./pocs/poc_33_federated_screening_auth_and_reorg.py)):** Verified all 3 exploits + negative controls.
- **Remediation:** Always check `grant.executor.key == executor_cfg["key"]` (and extend `runner-contract.schema.json` `local_executor` with `key`); restrict Phase 2 `capabilities` strictly to read-only/disclosure actions without `delegate` or unapproved `terms_text` and enforce `max_screening_cap` in Phase 1; persist observed `NAME_ROLE_CHANGED`/`CRED_ISSUER_CLOSED` closures to `FencedJournal` in `verify_federation_disclosure` (after authenticating signatures).

### `F-34` (`H5-10`, `H5-11`) — `root-cancel` Permanent Custody Deadlock After `0x0b(grant)` & `window_only` Unbounded Recency / Name-Expiry Bypass
- **Class / Severity:** **Class I — `HIGH`**
- **Citations:** `tools/seallink_verifier.py:14603-14654, 16649-16664`; `spec/SPEC-03-identity-and-custody.md:196` (`SL-IDEN-012`); `spec/SPEC-06-grants-and-delegation.md:37, 46, 160-162` (`SL-GRNT-004`); `registry/opreturn-actions.json`
- **Exploit:**
  1. **`root-cancel` Permanent Custody Deadlock (`H5-10`, `HIGH`):** After emergency `0x0b(role="grant")` + rotating `link.grant`, `verify_statement(root-cancel, expected_policy=old_pol, ...)` refuses `CRED_ISSUER_CLOSED` under the old key (`L14642-14654`) and refuses `WIRE_SIGNATURE` under the rotated key (`L14603-14613`), and ZERO cold `OP_NAME_UPDATE` override-cancellation format/action/verifier exists anywhere in `registry/opreturn-actions.json` or `tools/` — trapping the owner in an unrecoverable custody override deadlock!
  2. **`window_only` Unbounded Recency & Skipped `SL-GRNT-004` Name Expiry (`H5-11`, `HIGH`):** `window_only` (`L16649-16664`) skips BOTH the `K = 432` recency ceiling (`recent_block = TIP_H - 2000` -> **`ADMIT`** under `allow_window_only=True`, enabling arbitrary pre-signed future replay!) AND the `SL-GRNT-004` issuer name-expiry ceiling (`not_after_height = TIP_H + 7 > name_expiry = TIP_H + 5` -> **`ADMIT`**, vs sealed neg-control `GRANT_WINDOW_CLOSED`)!
- **PoC ([`poc_34_root_cancel_deadlock_and_window_only.py`](./pocs/poc_34_root_cancel_deadlock_and_window_only.py)):** Verified both exploits + negative controls.
- **Remediation:** Allow `root-cancel` signed by the live rotated `link.grant` (or specify & implement the cold owner-signed `OP_NAME_UPDATE` override-cancellation frame in `SPEC-03` + `registry/opreturn-actions.json`); enforce `not_before_height - r_height <= K` (432) AND `not_after_height <= name_expiry` (`SL-GRNT-004`) on `window_only` grants!

---

## Section C — Standalone Class II `HIGH` Findings (`F-35` – `F-38`)

*(In addition to `F-05` Class II `BLOCKER`, and the Class II `HIGH` sub-cases verified inside `F-01`, `F-14`, `F-19`, `F-21`, and `F-29`.)*

### `F-35` (`H5-03`) — Cross-Ward `AuthorityFrame` Injection in `agent/guardian-message`
- **Class / Severity:** **Class II — `HIGH`**
- **Citations:** `profiles/PROFILE-agent-v1.md:51, 94-96` (`SL-AGNT-004`); defended in `tools/seallink_verifier.py:15084`
- **Divergence & Impact:** `PROFILE-agent-v1.md:96` specifies checking ONLY `invocation.target == "ward:" + pinned_ward_origin_id`, `arguments.origin_id == pinned_ward_origin_id`, and `arguments.subject_ward_name == ward_name` — **omitting** `wstate["origin_id"] == pinned_ward_origin_id` (`root_grant`'s verified issuer origin == pinned ward!). A clean-room Go/Rust host admits a valid 2-of-2 guardian `effect_grant` from an unrelated origin `O_B` targeting `ward:<O_victim>` and injects an arbitrary foreign `AuthorityFrame` into the victim ward's agent! (Also `:94` cites `grant.payload.guardian_context.revision` instead of `root_grant.payload.guardian_context.revision`.)
- **PoC ([`poc_35_cross_ward_authority_frame_spec_gap.py`](./pocs/poc_35_cross_ward_authority_frame_spec_gap.py)):** Cloned `trace-04` with controlled keys: clean-room `SL-AGNT-004` returns `ADMIT=True`, while `tools/seallink_verifier.py:15084` defends with `REFUSE GRANT_TARGET_UNAUTHORIZED`; `O_B -> O_B` positive control returns `ADMIT`.
- **Remediation:** Add explicit `root_grant`'s verified issuer `origin_id == pinned_ward_origin_id` to `PROFILE-agent-v1.md:96` and fix `:94` to `root_grant.payload.guardian_context.revision`.

### `F-36` (`H4-01`, `H4-04`) — Clean-Room `0x14` Log State Gaps: Cold-Start `peaks == []` History Rewrite & Unconditional `seq > max_seq` Brick
- **Class / Severity:** **Class II — `HIGH`** *(plus Class I `LOW` on direct `verify_log_checkpoint(..., is_head=False)`)*
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:189, 194-196, 199`; `tools/seallink_verifier.py:10231, 11073, 11138-11157, 11589, 12611`
- **Divergence & Impact:**
  1. **`H4-01` Cold-Start History Rewrite:** `SPEC-05:194` requires ONLY `head_consistency_proof` for `seq == prev_head.max_seq + 1`, putting `head_inclusion_proof` solely in `seq >= prev_head.max_seq + 2`. When `FencedJournal` cold-starts at `seq=4` (`popcount(3)=2`, `checkpoints_peaks == []`), RFC 9162 `consistency_proof(3, 4)` does NOT bind leaf `C_3` to `prev_head.checkpoint_state_id` — allowing a forged `cp_5` rewriting `C_3 -> C_FAKE_3` in clean-room Go/Rust! Python defends via `need_catchup` (`L11138-11157`, refusing `CHAIN_FRAME_INVALID` — which simultaneously breaks interop with a spec-literal presenter sending only `head_consistency_proof`).
  2. **`H4-04` Unconditional `seq > max_seq` Check:** `SPEC-05:189,199` mandates enforcing `seq > prev_head.max_seq` unconditionally regardless of `is_head`. Python implements this on public `verify_log_checkpoint(..., is_head=False)` (`L11073 -> REFUSE CHAIN_FRAME_INVALID`) and secretly bypasses it internally via private kwargs `_allow_historical_below_head=True, _skip_uncommitted_head_jump=True` (`L10231, 12611`) and `_auth_cp` (`L11589`). A clean-room Go/Rust verifier following `SPEC-05:189,199` permanently bricks historical items, `StateRecordInclusion`, and stateful Mode 4 fraud once `max_seq` advances!
- **PoC ([`poc_36_log_peaks_rewrite_and_seq_monotonicity.py`](./pocs/poc_36_log_peaks_rewrite_and_seq_monotonicity.py)):** Verified both divergences + negative controls.
- **Remediation:** Update `SPEC-05:194` to require `head_inclusion_proof` whenever `checkpoints_peaks` is empty (including `seq == prev_head.max_seq + 1`), and update `SPEC-05:189,199` (and public `verify_log_checkpoint`) to gate the `seq > max_seq` check strictly on `is_head == True`.

### `F-37` (`H3-02`) — Guardian `SEAL_SPENT` vs `eff_h(R + 1)` Mempool-to-Confirmed Straddle & Resignation-in-Window Clean-Room Split-Brain
- **Class / Severity:** **Class II — `HIGH`**
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:157, 161`; defended in `tools/seallink_verifier.py:8227, 8284-8288, 8442-8455`
- **Divergence & Impact:**
  1. **Mempool-to-Confirmed Straddle:** When `T_resign` is seen in mempool at `tip = eff_h(R+1)` (`observed_height = 748810`) and confirms at `748811 > eff_h(R+1)`, Python skips the durable closure check via `L8227` (`elif has_cutoff and h_stx_a > limit_h: return cur`), keeping both Stateful S and Cold C aligned on `vacant`. Clean-room Go/Rust implementing `SPEC-04:157` literally (`observed_height <= eff_h(R+1)`) permanently splits into `contested_burned` vs `vacant -> active Bob`!
  2. **Resignation Inside `[h_roster(R+1), eff_h(R+1)]`:** Python transitions only Slot 1 to `contested_burned` (`L8442-8455`), allowing Rev 2 and corrective Rev 3 `new_vacant` recovery — omitted from `SPEC-04:161`, causing literal clean-room verifiers to brick the entire roster spine (`ORIGIN_STATUS_INCOMPLETE`).
- **PoC ([`poc_37_guardian_straddle_and_resign_spec_gap.py`](./pocs/poc_37_guardian_straddle_and_resign_spec_gap.py)):** Verified both parts + eviction negative control.
- **Remediation:** Explicitly specify BOTH the confirmed-height override (`h_confirmed > eff_h(R+1)` supersedes an earlier mempool `observed_height <= eff_h(R+1)` closure) and the per-slot `contested_burned` fallback in `SPEC-04:157, 161`.

### `F-38` (`H2-04`) — `NAME_ROLE_CHANGED` `max(retired_before_height)` Spec Omission & Non-`SIGHASH_ALL` Mempool Transfer Ignored
- **Class / Severity:** **Class II — `HIGH`** (`#1`) + **Class I — `MEDIUM`** (`#2b`) + **Class II — `MEDIUM`** (`#2a`)
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:212`; `spec/SPEC-02-ledger-and-names.md:150, 154`; `tools/seallink_verifier.py:1227-1231, 1417-1421, 3499-3526`
- **Divergence & Exploit:**
  1. **`max(retired_before_height)` Omission (`Class II HIGH`):** Python `FencedJournal` (`L1227-1231, 1417-1421`) retains `max(retired_before_height)` (`100 -> 105 -> 102 => 105`), but `SPEC-06:212` mentions ONLY `min(cutoff_height)` — allowing clean-room Go/Rust verifiers to resurrect revoked grants after mempool eviction or `A->B->A->B` oscillation!
  2. **Non-`SIGHASH_ALL` (`0x81`) Mempool Transfer Silently Ignored (`Class I MEDIUM`):** `seallink_verifier.py:3499-3503` executes `if auth_m != "yes": continue` — silently ignoring a consensus-valid `SIGHASH_ALL|ANYONECANPAY` (`0x81`) mempool ownership transfer `P1 -> P2` and returning **`ADMIT`** for `P1`'s role policy! Meanwhile `SIGHASH_ALL` (`0x01`) mempool transfer returns `NAME_OWNER_MISMATCH`, contradicting `SPEC-02:150` (`owner_authored` requires `new_spk == prev_spk`) vs `SPEC-02:154`.
- **PoC ([`poc_38_role_changed_tightening_and_mempool_transfer.py`](./pocs/poc_38_role_changed_tightening_and_mempool_transfer.py)):** Verified `max(105)`, `0x81` mempool bypass `ADMIT`, `0x01` `NAME_OWNER_MISMATCH`, and negative controls.
- **Remediation:** Add `max(retired_before_height)` tightening to `SPEC-06:212`; treat ANY consensus-valid mempool `OP_NAME_UPDATE` changing `trailing_script_pubkey` (`new_spk != prev_spk`) as `NAME_OWNER_MISMATCH` regardless of sighash byte; reconcile `SPEC-02:150` vs `:154`.

---

## Section D — Consolidated `MEDIUM` / `LOW` Findings (`F-39` – `F-42`)

### `F-39` — Surface 1 Wire, JCS, CBOR & FIDO2 Pack ([`poc_39_surface1_wire_cbor_fido2_mediums.py`](./pocs/poc_39_surface1_wire_cbor_fido2_mediums.py))
| Sub-ID | Class | Sev | Finding Summary & Citations |
| --- | :-: | :-: | --- |
| `H1-01` | I + II | `MED` | Untyped multiline `ClauseObject` fails `verify_wire_bytes(..., allow_untyped=True)` & default `jcs_validate` (`WIRE_STRING`); `SPEC-01:21,208` omits envelope-vs-bare LF split & no-fallback rule (`seallink_ref.py:206-267`). |
| `H1-02` | I + II | `MED` | Lexical pre-parse depth scan (`seallink_ref.py:401-425,553-555`) returns `WIRE_SIZE` on depth-17+dup, truncated JSON, and trailing garbage; Step 4a (`L622`) is dead code; closer-underflow unspecified in `SPEC-01:201`. |
| `H1-03` | II | `MED` | `-0`, `1e0`, `1e9999`, 5000-digit ints, & `\uD800` surrogates defended in `seallink_ref.py:569-584`, but `SPEC-01:202-209` omits raw-token / surrogate-preserving scan requirements (Go/Rust `WIRE_JSON`/`WIRE_DUPLICATE` split-brain). |
| `H1-05` | I | `LOW` | Shared `H_tag("seallink-clause/1", ...)` across 5 commitment types (incl. raw private `profile-section` `body_bytes`, `seallink_ref.py:157-161`, `seallink_verifier.py:14523`); mitigated by 32B CSPRNG salts (`SPEC-01:144`). |
| `H1-08` | I + II | `MED` | `SPEC-01:81` & `seallink_ref.py:1393` enforce RFC 8949 §4.2.1 bytewise CBOR map sort, rejecting valid CTAP2/RFC 7049 §3.9 maps (`{-1:1, 24:2}`); numeric-dup/bool/NaN/Tag2-3 edge traps defended in Python (`L1295-1458`) but omitted from prose. |
| `H1-09` | I | `MED` | `_parse_fido2_client_data` (`seallink_ref.py:1632-1636`) accepts integral floats `> 2^53-1` (`9007199254740992.0`, `9007199254740992e0`, `1e20`) violating `SPEC-01:84`, plus `1e-9999` underflow (Go `ErrRange` split-brain). |
| `NEW-S1-03` | I | `MED` | `verify_wire_bytes(..., allow_untyped=True)` breaks every valid `NameValue` with `"m"` (`WIRE_SIGNATURE`, `seallink_verifier.py:485`) and every `ClaimObject` (`WIRE_KEY`, `L536`) via schema-blind heuristics. |
| `NEW-S1-04` | I | `MED` | C1 controls (`U+0080..U+009F`, e.g. `android:apk\x80`) bypass `_is_valid_native_fido2_origin` (`seallink_ref.py:1556`) & `_ijson_str_ok` (`L1596-1601`), passing `fido2_verify_entry` end-to-end. |
| `NEW-S1-05` | I | `MED` | Uppercase DNS hostnames (`https://EXAMPLE.COM/`, `blossom://EXAMPLE.COM/...`) accepted by `is_public_locator_host` (`seallink_ref.py:5204`), contradicting `SPEC-01:233` & `registry/locator-schemes.json:29`. |
| `NEW-S1-06` | I | `LOW` | Bech32-decoded NIP-19 TLV-1 relay hints skip `RelayUri` schema regex, admitting `wss://relay.example.com/<script>` in `Card.avatar.locators[]`; `sftp://` allows `/../../` dot-segment traversal. |
| `NEW-S1-07` | I | `LOW` | `_jcs_serialize` (`seallink_ref.py:340`) sorts UTF-16 keys before `_validate_string`, leaking raw Python `UnicodeEncodeError` as an unregistered refusal code; `_uses_webauthn_fido2` (`seallink_verifier.py:397-416`) omits `authenticator_data_hex`/`client_data_hex`. |

### `F-40` — Surface 2 Consensus, Scripts, Clock & Tier-2 Pack ([`poc_40_surface2_consensus_tier2_mediums.py`](./pocs/poc_40_surface2_consensus_tier2_mediums.py))
| Sub-ID | Class | Sev | Finding Summary & Citations |
| --- | :-: | :-: | --- |
| `H2-06(#1)` | I | `LOW` | `(2-of-2, 3-of-5)` `either_of_2` unexpressible (`seallink_ref.py:2503` -> `CHAIN_SCRIPT_UNSUPPORTED`); `arbiter_or_both` changes contract termination semantics (`SPEC-05:68,71`). |
| `H2-06(#2)` | II | `MED` | Consensus high-S ECDSA acceptance (`seallink_ref.py:4082,4111`, `seallink_verifier.py:2609`) omitted from `SPEC-02:150,204-205`. |
| `H2-06(#3)` | II | `LOW` | `target_to_bits` sign-bit shift (`seallink_ref.py:4872`) omitted from `PROFILE-artifact-v1:101`; `CScriptNum` & Namecoin 1-byte pushes verified clean. |
| `H2-06(#4)` | I + II | `MED` | `tip_first_sight = now + 99999999` completely unchecked (`seallink_verifier.py:2543-2549,2591-2597` -> `ADMIT`); `SPEC-02:61,64,183` `uint53` causes unsigned underflow in Rust/Go when `hdr_time > now`. |
| `H2-06(#5a)` | I | `LOW` | Dormant `m-of-n` `{"p": H(2-of-2)}` matching `owner_policy` accepted by `_check_name_value_disjointness` (`seallink_verifier.py:3110-3113`, checks only `1-of-1` hashes). |
| `H2-07(#1)` | I | `MED` | `NameHistoryCursor` lacks `tx_index`, and `seallink_verifier.py:13743` (`if idx > 0`) admits same-block reverse `tx_index` (`2 -> 1`) across a Tier-2 page boundary (refused on 1 page). |
| `NEW-S2-02` + `H2-07(#2)` | I | `MED` | `headers[0]` chainwork double-counted (`seallink_verifier.py:13581`) and `minItems: 1` (`profile-artifact.schema.json:166`) admits 1-header bridge pages (`updates=[]`, `has_more=True`, `nhc == tc`), enabling infinite 0-progress sync loops & satisfying `minimum_chainwork = work(tc)` with **0 newly mined PoW blocks**. |
| `H2-07(#3,#5)` | II | `MED` | BIP-143 non-standard sighash (`0x00`/`0x41`/`SIGHASH_SINGLE` `in_idx >= len(vout)`) exact in code (`seallink_ref.py:4299-4336`) but omitted from `PROFILE-artifact-v1:84`; `k >= 2` reconciliation (`:102`) unimplemented (`OQ-002`). |
| `NEW-S2-03` | I | `LOW` | Superseded `{"Link":1}` admits in `resolve_name` & `resolve_role_policy(None)`, refuses `WIRE_DUPLICATE` in `resolve_role_policy(10)`, refuses `TICKET_PROOF_INVALID` in Tier-2; superseded `{"a":1,"a":2}` returns `NAME_VALUE_INVALID` (`:3301`) vs `WIRE_DUPLICATE` (`:3136`). |

### `F-41` — Surface 4 Contracts, Logs & Journal Pack ([`poc_41_surface4_contracts_logs_mediums.py`](./pocs/poc_41_surface4_contracts_logs_mediums.py))
| Sub-ID | Class | Sev | Finding Summary & Citations |
| --- | :-: | :-: | --- |
| `NEW-S4-01` | I | `MED` | `verify_verdict` hardcodes `risk_class=1` (3600s, `seallink_verifier.py:13995`) vs `SPEC-05:85` Risk Class 2 (5400s), refusing valid `tip_age=4000s` with `CHAIN_TIP_STALE`. |
| `NEW-S4-02` | I | `MED` | `verify_notary_act` (`L9353`), `verify_release` (`L12772`), `verify_log_checkpoint` (`L10757`), `_verify_log_tracked_item` (`L12541,12624`), & `verify_credential(log_tracked)` (`L9067`) omit `at_time=h_anchor_bt`, diverging from `verify_credential(eternal)` (`L9189`) on human-origin `majority_unix`. |
| `NEW-S4-04` | I | `MED` | `FencedJournal.record_closure` (`L1225`) compares only `old_hc <= new_hc`, dropping a broader pre-break `log_seal` closure (`cutoff=120`, no `min_log_root_height`) when a narrow post-break closure (`cutoff=100, min_rh=100`) exists; `verify_contract_assents([])` (`L8963`) skips `check_chain_observation` (`LOW`). |
| `NEW-S4-05` | I | `LOW` | `_resolve_rec_b_height` (`seallink_verifier.py:11847-11855`) discards `inc_err`, collapsing `CHAIN_TX_CONSTRUCTION` to `CHAIN_FRAME_INVALID`. |
| `H4-03(3)` | I | `LOW` | `> 65536`-byte committed raw preimage fails `WIRE_MEMBER` (`schemas/log.schema.json:477,517,589` `maxLength: 131072`). |
| `H4-09(1)` | I + II | `LOW` | Multi-clause window intersection (`seallink_verifier.py:16089-16090`) rejects valid `mail/read` due to an unrelated `mail/send` clause window; framework clause enforcement (`L15964-15977`) under-specified at `SPEC-06:157`. |
| `H4-09(2)` | II | `MED` | `SPEC-05:144` requires `verify_notary_act` for `notary_mode != "none"`, directly contradicting `SPEC-06:120-121` & `seallink_verifier.py:16507` (`required_act` only). |

### `F-42` — Surface 5 Profile & Constraint Seams Pack ([`poc_42_surface5_profile_constraints_mediums.py`](./pocs/poc_42_surface5_profile_constraints_mediums.py))
| Sub-ID | Class | Sev | Finding Summary & Citations |
| --- | :-: | :-: | --- |
| `H5-12(12a)` | I (+ II) | `MED` | `agent/session` `seallink/duration` (`seallink_verifier.py:749-774`) bricks `op="halt"` when `max_wall_sec` is omitted or `"1"` (`QUOTA_EXCEEDED`, works only with `"0"`), while `0`-debit `starts` permits unbounded `checkpoint` journal flooding; `config_sha256` also enforced on `checkpoint`/`halt` (Class II vs `PROFILE-agent-v1:104`). |
| `H5-12(12b)` | I | `MED` | `mail/read` `_match_capability_where` (`seallink_verifier.py:15757-15770`) never enforces `arguments.folder == actual_message_meta.folder`, admitting forged `arguments.folder="inbox"` while reading `"receipts"` under `in:["inbox","receipts"]`. |
| `H5-12(12c)` | I | `MED` | `range -> eq/in` on `uint53` (`revision`): `narrows_predicate({"eq":"5"}, {"range":["1","10"]}) == True`, yet `match_predicate({"eq":"5"}, 5) == False` AND integer `{"eq":5}` fails `validate_predicate` (`seallink_ref.py:3274-3346`), permanently bricking child grants. |
| `H5-12(12d)` | I | `LOW` | Multi-cap first-match `break` (`seallink_verifier.py:15514, 18109`) makes `[broad(max=1), narrow(max=10)]` refuse `QUOTA_EXCEEDED` while `[narrow(max=10), broad(max=1)]` returns `ADMIT`. |

---

## Section E — Complete Phase-1 Hypothesis Traceability & Class III (`VERIFIED — NO EXPLOIT FOUND`) Inventory

### E.1 — Full Class III (`VERIFIED — NO EXPLOIT FOUND`) Inventory
Every item below was rigorously tested and confirmed **cleanly defeated by BOTH the normative specification and reference implementation**:

| Item / ID | Scope Tested | Verified Defense Citations |
| --- | --- | --- |
| **`H1-06`** | Multi-sig FIDO2 `mode="group"` partial-`UV` / mixed-origin bypass when `len(sigs) > policy.m` | `spec/SPEC-01-wire-and-crypto.md:72,79,124`; `tools/seallink_ref.py:1766-1773, 1942-1965` (`UV=1` and `expected_hosts` enforced on EVERY entry in `sigs[]`) |
| **Crypto Primitives Baseline** | BIP-340 (`r >= p`, `s >= n`), strict cofactorless Ed25519 (all 8 small-order points, cofactored `A+T2`), X25519 (all 5 low-order `u`-coords & bit 255), low-S NIST P-256 ECDSA, 103B OpenSSH `SSHSIG`, `Uint64Str` (`2^64-1` vs `2^64`) | `tools/seallink_ref.py:636-1276`; `schemas/common.schema.json:69` (all adversarial malleability & boundary vectors cleanly rejected) |
| **`H2-06(#5b)`** | `nostr.names.<other> == owner_pk` | Explicitly permitted by `spec/SPEC-03-identity-and-custody.md:43` |
| **`H2-07(#4)`** | Tier-2 `SLNK` (`0x06`, `0x20` advisory, `SLSC`, dup `SLNK`) & post-`0x13` `0x0b` on `B_1` | `tools/seallink_verifier.py:3320-3375, 13810-13845` (cleanly enforced) |
| **`H3-04(#5a)`** | Same-block `T_rec_1 -> T_cancel_1 -> T_rec_2` ordering | `tools/seallink_verifier.py:7480-7560` (cleanly yields `cancelled_restored` + `promoted`) |
| **`H3-07(#3b)`** | Origin issuer ended post-`h_origin` | `tools/seallink_verifier.py:3930, 5839-5850` (`resolve_at_tip=False` cleanly evaluates at `h_origin`) |
| **`H4-08(1a)`** | Omitted-notary `standard`-mode gossip drop (empty `a_lids`) | `tools/seallink_verifier.py:13416` (`REFUSE ARTIFACT_POLICY_DENIED`; note `1b` with `L0_term` present IS a Class I `HIGH` exploit in `F-26`) |
| **`H5-09 (unreg Phase-1)`** | Unregistered Phase-1 action (`custom/probe`) in `federated-screening` | `tools/seallink_verifier.py:19093` (`REFUSE FEDERATION_POLICY_DENIED`) |

### E.2 — 100% Traceability Matrix Across All 46 Phase-1 Hypotheses (`H1-01`..`H5-12`) & 24 White-Box Discoveries (`NEW-*`)

| Phase-1 ID | Final Class | Severity | Mapped Finding / Outcome | Phase-1 ID | Final Class | Severity | Mapped Finding / Outcome |
| --- | :-: | :-: | --- | --- | :-: | :-: | --- |
| `H1-01` | I + II | `MED` | `F-39` (`poc_39`) | `H4-01` | II | `HIGH` | `F-36` (`poc_36`) |
| `H1-02` | I + II | `MED` | `F-39` (`poc_39`) | `H4-02` | **I** (+ II) | **BLOCKER** | **`F-01`** (`poc_01`) |
| `H1-03` | II | `MED` | `F-39` (`poc_39`) | `H4-03` | I (+ II) | `HIGH` | `F-22` (`poc_22`), `F-41` (`poc_41`) |
| `H1-04` | I + II | `HIGH` | `F-07` (`poc_07`) | `H4-04` | II (+ I `LOW`) | `HIGH` | `F-36` (`poc_36`) |
| `H1-05` | I | `LOW` | `F-39` (`poc_39`) | `H4-05` | I (+ II) | `HIGH` | `F-23` (`poc_23`) |
| `H1-06` | **III** | `NONE` | **Class III — NO EXPLOIT** | `H4-06` | I (+ II) | `HIGH` | `F-24` (`poc_24`) |
| `H1-07` | I + II | `HIGH` | `F-08` (`poc_08`) | `H4-07` | I (+ II) | `HIGH` | `F-25` (`poc_25`) |
| `H1-08` | I + II | `MED` | `F-39` (`poc_39`) | `H4-08` | I (+ II/III) | `HIGH` | `F-26` (`poc_26`) |
| `H1-09` | I | `MED` | `F-39` (`poc_39`) | `H4-09` | I + II | `HIGH` | `F-24` (`poc_24`), `F-41` (`poc_41`) |
| `H1-10` | I + II | `HIGH` | `F-09` (`poc_09`) | `H5-01` | I | `HIGH` | `F-27` (`poc_27`) |
| `H1-11` | I + II | `HIGH` | `F-09` (`poc_09`) | `H5-02` | II (+ I) | `HIGH` | `F-28` (`poc_28`) |
| `H2-01` | I + II | `HIGH` | `F-14` (`poc_14`) | `H5-03` | II | `HIGH` | `F-35` (`poc_35`) |
| `H2-02` | **II** | **BLOCKER** | **`F-05`** (`poc_05`) | `H5-04` | II (+ I) | `HIGH` | `F-29` (`poc_29`) |
| `H2-03` | I (+ II) | `HIGH` | `F-11` (`poc_11`) | `H5-05` | I | `HIGH` | `F-30` (`poc_30`) |
| `H2-04` | II + I | `HIGH` | `F-38` (`poc_38`) | `H5-06` | I (+ II) | `HIGH` | `F-31` (`poc_31`) |
| `H2-05` | I | `HIGH` | `F-12` (`poc_12`) | `H5-07` | I (+ II) | `HIGH` | `F-32` (`poc_32`) |
| `H2-06` | I + II (+ III) | `MED` | `F-40` (`poc_40`) | `H5-08` | I (+ II) | `HIGH` | `F-06` (`poc_06`) |
| `H2-07` | I + II (+ III) | `MED` | `F-40` (`poc_40`) | `H5-09` | I (+ III) | `HIGH` | `F-33` (`poc_33`) |
| `H3-01` | I (+ II) | `HIGH` | `F-18` (`poc_18`) | `H5-10` | I | `HIGH` | `F-34` (`poc_34`) |
| `H3-02` | II | `HIGH` | `F-37` (`poc_37`) | `H5-11` | I | `HIGH` | `F-34` (`poc_34`) |
| `H3-03` | **I** | **BLOCKER** | **`F-04`** (`poc_04`) | `H5-12` | I (+ II) | `MED` | `F-42` (`poc_42`) |
| `H3-04` | I + II (+ III) | `HIGH` | `F-19` (`poc_19`) | `NEW-S1-01..07` | I | `HIGH`–`LOW` | `F-09`, `F-10`, `F-39` |
| `H3-05` | I | `HIGH` | `F-16` (`poc_16`) | `NEW-S2-01..03` | I | `HIGH`–`LOW` | `F-13`, `F-40` |
| `H3-06` | I (+ II) | `HIGH` | `F-20` (`poc_20`) | `NEW-S3-01..05` | **I** | **BLOCKER**–`HIGH` | **`F-02`**, **`F-03`**, `F-15`, `F-16`, `F-17` |
| `H3-07` | I + II (+ III) | `HIGH` | `F-21` (`poc_21`) | `NEW-S4-01..05` | I | `HIGH`–`LOW` | `F-24`, `F-41` |
| — | — | — | — | `NEW-S5-01..04` | I | `HIGH` | `F-28`, `F-29`, `F-33`, `F-20` |

---

## Section F — Pre-`v1.0.0-rc1` Hardening Roadmap

1. **P0 — Immediate Freeze Blockers (Must Fix Before `rc1`):**
   - **`F-01`:** Bind `prev_log_outpoint == (cp_prev_txid, exp_vout_r)` & `seq > pp_c["seq"]` in Mode 4 `L1_zombie` (`SPEC-05:225`, `seallink_verifier.py:12304-12307`), and close `H4-02(1),(3)` spec ordering gaps.
   - **`F-02`:** Re-run `verify_ward_approvals` on `wstate_j` at `seallink_verifier.py:16274` so persisted `guardian_slot` `SEAL_SPENT` closures cannot be bypassed in `admit_and_reserve` or `verify_session_open`.
   - **`F-03` & `F-04` (& `F-15`):** Check `B_2` history completeness before `0x0c` intercept of `pending_reb` (`L7258-7270, 7492-7506`); fail closed `ORIGIN_STATUS_INCOMPLETE` on missing `0x10` `cancel_bt` (`SPEC-04:217`, `L6567-6589`) and latch `maj_reached` monotonically (`L7326`).
   - **`F-05`:** Normatively mandate `updates[i].block_header_hex == headers[H].header_hex` and `dsha256(block_header_hex) == block_hash` in `PROFILE-artifact-v1.md §3` (or remove redundant `updates[i].block_header_hex`).
2. **P1 — High-Impact Protocol, Quota, Supply-Chain, & Journal Hardening:**
   - **Quotas & Contracts:** Close R8.5 window-mismatch & contract-pool bypasses (`F-06`), `ClauseObject.machine_terms` duplicate-quota overwrite (`F-07`), 1-key self-contracts / ward-guardian arbiters / `verify_termination` `rerr_t` discard (`F-24`), depth-2 `ppath[-1]` anchor bug (`F-25`), and emancipated-adult contract lockout (`F-21`).
   - **Logs & Supply-Chain Gatekeeper:** Fix `0x14` `K1` smuggling & same-block `0x0b` false conviction (`F-22`), persist `log_root_height` & fix TEA history/`TEA+2` (`F-23`), fix handed-over `L1` gossip drop & `product_id` `..` traversal (`F-26`), and fix clean-room `H4-01`/`H4-04` (`F-36`).
   - **Ledger, Adapter & Custody:** Add `h_seg` to `NameHistoryCursor` (`F-11`), fix `<= 256`-block cold spend scan `SL-LDGR-011` cliff (`F-12`), verify `OP_NAME_NEW` `hash20` in `nc_rpc_adapter.py:1708` (`F-13`), cap post-`h_seg` history scans (`F-14`), fix `unknown_unspent_spk` emancipation bypass (`F-16`), ward custody/rotation checks (`F-17`), `0x13` step-budget DoS (`F-18`), intra-block Step-3 ordering (`F-19`), and guardian eviction/pre-auth writes (`F-20`).
   - **Journal, Auth, SSRF & Optional Modules:** Fix `FencedJournal` `recovery` crash deadlock (`F-29`), batch shared-seal `subject_kind="seal"` closures (`F-28`), pre-auth CAS exhaustion (`F-27`), `statement-head` cross-class rollback (`F-30`), atomic `session-terminate` & multi-cap `session.quotas` (`F-31`), `service-migration` equivocation & secret allowlist (`F-32`), `federated-screening` `executor.key`/Phase-2/role-closure persistence (`F-33`), `root-cancel` deadlock & `window_only` bounds (`F-34`), `PROFILE-agent-v1:96` cross-ward check (`F-35`), FIDO2 apex fallback (`F-08`), SSRF guards (`F-09`), and `nostr.names.<other>` validation (`F-10`).

---

## Reproducibility

```bash
bash audit-artifacts/draft23-cold-redteam/run_all.sh
```

Full unedited run output (`42/42 PASSED, 0 FAILED`, strict Draft 2020-12 JSON Schema ON) is archived in [`repro.log`](./repro.log).
