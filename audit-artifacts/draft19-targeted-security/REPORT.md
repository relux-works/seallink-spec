# SealLink `v1.0.0-draft.19` — Adversarial Targeted Security Re-Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Ref / Tag:** `v1.0.0-draft.19` @ `fe8cc226fa1f4105bb15206e7299936c70227b0c` (tree `efbe61b3b3217a58894163782efe01b04629dc6e`)
- **Audit Branch:** `audit/draft19-targeted-security-recheck`
- **Audit Date:** 2026-12-03
- **PoC Suite Harness:** `audit-artifacts/draft19-targeted-security/run_all.sh` (**6/6 runnable PoCs exit `0`** against unmodified `fe8cc226fa1f4105bb15206e7299936c70227b0c`, with full positive and negative controls)

---

## Executive Summary & Pre-RC1 Freeze Verdict

### **VERDICT: NO-GO FOR FREEZING `v1.0.0-rc1`**

Every `v1.0.0-draft.18` hardening fix in Witness Profile `W`, 82-byte `0x13` chain-only origin state transitions, FIDO2/WebAuthn & CBOR depth, Unicode noncharacter rejection, `FencedJournal` attended recovery & bearer-session hardening, Tier-2 SPV cold-rotation, Gatekeeper gossip supersession, `ColdNamecoinObserver`, `tools/speclint.py`, `tools/mutation_audit.py`, and `.github/workflows/deploy-site.yml` **held up cleanly with zero regressions**.

However, **five exploitable security bugs (2 `BLOCKER`, 1 `HIGH`, 2 `MEDIUM`) and two residual discrepancies (`LOW`)** were discovered and reproduced with runnable PoCs — concentrated directly inside newly ratified `draft.19` code paths (`D19-DEC-1` `0x14` Mode 4 `cp_next_raw_hex` & `TrustedEpochAnchor`, `D19-DEC-4` durable `guardian_slot` closures, and `D19-DEC-10C` `release.yml` RC gating). Notably, **`B-01`** provides an **unauthenticated, zero-key global kill-switch** capable of permanently closing (`LOG_COMPROMISED`) *any* innocent `0x14` log on the network using two attacker-owned dust UTXOs, while **`B-02`** lets a presenter inject an untrusted `log_ctx["trusted_epoch_anchor"]` to bypass `0x14` predecessor chains, `LOG_COMPROMISED` closures, UTXO spines, and `expected_log_id` pinning in a single transaction.

`v1.0.0-rc1` **MUST NOT** be frozen until at minimum `B-01`, `B-02`, `H-01`, `M-01`, and `M-02` are patched (with `H-01` requiring a wire-level schema addition of `seq` to `TrustedEpochAnchor` in `schemas/log.schema.json` and `B-01` requiring an `issuer` field on Mode 4 `cp_next_raw_hex` in `schemas/log.schema.json` — both wire-visible schema changes that MUST land before RC1 freeze).

### Confirmed Findings Summary

| ID | Severity | Area | Summary | Exact Location(s) | PoC (Exit `0`) |
|---|---|---|---|---|---|
| **B-01** | **BLOCKER** | `0x14` Fraud (`D19-DEC-1B`) | Unauthenticated zero-key global kill-switch against **any** `0x14` log (`cred`/`notary`/`release`) via Mode 4 `cp_next_raw_hex` omitting `cp_prev` | `tools/seallink_verifier.py:9366, 9913-9954, 10016-10031`; `schemas/log.schema.json:510-556`; `spec/SPEC-05-contracts-and-credentials.md:205` | `poc_b01_log_fraud_zero_key_killswitch.py` |
| **B-02** | **BLOCKER** | `0x14` Anchors (`D19-DEC-1A`) | Untrusted presenter-supplied `log_ctx["trusted_epoch_anchor"]` accepted as local policy trust anchor in `_verify_log_tracked_item`, defeating UTXO spine, predecessor chain, `LOG_COMPROMISED` closure, revocations, & `expected_log_id` pinning | `tools/seallink_verifier.py:10072` (via `verify_credential:7711-7759`, `verify_notary_act:7903-7980`, `verify_release:10273-10335`, `verify_invocation:13389`) | `poc_b02_untrusted_log_ctx_epoch_anchor.py` |
| **H-01** | **HIGH** | `0x14` Anchors (`D19-DEC-1A`) | `TrustedEpochAnchor` omits `seq`; `_verify_0x14_utxo_chain` terminates at `anchor.checkpoint_txid` without enforcing `rem == anchor.seq`, enabling arbitrary `seq` reset (evading `seq <= 4096`) and 1-hop `seq` forgery | `schemas/log.schema.json:343-363`; `tools/seallink_verifier.py:8041-8063, 8765-8768, 8988-8994, 9482-9489`; `spec/SPEC-05-contracts-and-credentials.md:155, 170` | `poc_h01_trusted_epoch_anchor_seq_reset.py` |
| **M-01** | **MEDIUM** | Guardian Slots (`D19-DEC-4`) | Durable `halted` guardian slot closure is keyed by mutable `(origin_id, slot, outpoint)` instead of immutable `(origin_id, outpoint)`; a `0x0f` roster renumbering resurrects a halted guardian as `active` | `tools/seallink_verifier.py:367-368, 6995, 7056, 7151-7192`; `schemas/invocation.schema.json:478-487` | `poc_m01_guardian_halted_resurrection_on_0x0f_renumber.py` |
| **M-02** | **MEDIUM** | Release CI (`D19-DEC-10C`) | `.github/workflows/release.yml:69` regex `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$` silently skips the mandatory Go+Rust `independent-verification.json` gate for SemVer dotted RCs (`v1.0.0-rc.1`) and non-draft prereleases (`v1.0.0-beta.1`) | `.github/workflows/release.yml:28, 69` | `poc_m02_release_rc_gate_regex_bypass.py` |
| **L-01a** | **LOW** | Federation (`SPEC-07 §3`) | `verify_federation_disclosure:15557` omits `origin_bundles_by_oid` when calling `verify_origin_and_status`, causing valid ward issuers with origin-bound guardians to fail closed (`contested_burned` -> `GUARDIAN_INACTIVE`) | `tools/seallink_verifier.py:15557` | `poc_l01_low_discrepancies.py` |
| **L-01b** | **LOW** | Spec / Schema Drift (`D19-DEC-1A`) | `SPEC-05 §6` L154 states `1 <= seq <= 4096` is enforced strictly in `schemas/log.schema.json`, whereas `schemas/log.schema.json:189` leaves `seq` as `PositiveUint53` so Mode 4b `seq = 4097` fraud proofs remain schema-valid | `spec/SPEC-05-contracts-and-credentials.md:154`; `schemas/log.schema.json:189` | `poc_l01_low_discrepancies.py` |

---

## Closure Verification Matrix (`draft.19` Decisions, Bugfixes & Cross-Architect Reinforcements)

### 1. Ten Ratified Decisions (`D19-DEC-1`–`D19-DEC-10`)

| Decision | Scope | Audit Status | Notes / Linked Finding |
|---|---|---|---|
| **D19-DEC-1** | `0x14` `seq <= 4096`, `TrustedEpochAnchor`, warm $O(1)$ `root_log_id`, non-adjacent Mode 2/3, Mode 4 `cp_next_raw_hex`, `0x0b(log_seal)` | **REGRESSION FOUND** | `0x0b(log_seal)` freeze, `root_log_id`, non-adjacent Mode 2/3 arithmetic, and `L1_zombie` held up; **NEW regressions** in Mode 4 `cp_next_raw_hex` (`B-01`), untrusted `log_ctx["trusted_epoch_anchor"]` (`B-02`), `TrustedEpochAnchor` missing `seq` (`H-01`), and spec/schema `seq <= 4096` drift (`L-01b`). |
| **D19-DEC-2** | 82B `0x13` (`b2_reg_vout_le32`), chain-only custody automaton, `T_offer` `h_offer < h_13`, post-maturity `B_2` rotation, `absent_txids` | **CLOSED — VERIFIED** | Full 74B payload / 82B `OP_RETURN`, `T_offer` inertness, self-sufficient `B_k`, and fail-closed `ORIGIN_STATUS_INCOMPLETE` when `b2_reg` missing outside `absent_txids` all verified. |
| **D19-DEC-3** | Unified `SPEC-02 §3.3` authorship, `0x0c` anti-bricking, monotonic `0x0f` `eff_h`, `valid_from_height`, sticky State-4 privacy, `16384` history cap | **CLOSED — VERIFIED** | Verified across `resolve_name`, `_classify_name_update_authorship`, `verify_origin_and_status`, `_check_emancipation_handover`, and `_is_trusted_origin_issuer`. |
| **D19-DEC-4** | Durable `halted` guardian fast-halt (`SEAL_SPENT`) & spend-first slot walk | **PARTIAL — REGRESSION FOUND** | Spend-first slot walk & confirmed `active -> vacant -> 0x0d -> 0x0e` re-appointment held up; **NEW regression (`M-01`)** because `guardian_slot` closure keys include mutable `slot`, allowing `0x0f` slot renumbering to resurrect a halted guardian. |
| **D19-DEC-5** | Elimination of `is_batch_sib_linkage` same-block `0x02` funding exception | **CLOSED — VERIFIED** | `is_batch_sib_linkage` deleted; `_verify_issuance_anchor_live` strictly requires `ph_i < a_h` for every non-linkage, non-parent-row input. |
| **D19-DEC-6** | `federated-screening` mandatory local `policy.trust_root_pin` & canonical `seallink-pii-disclosure/1` `fields_sha256` | **CLOSED — VERIFIED** | Security checks hold in both phases (minor unrelated plumbing omission `L-01a` for origin-bound guardians in `verify_federation_disclosure:15557`). |
| **D19-DEC-7** | Ward capacity `8 × 32 / 128 KB`, Unicode noncharacters (`WIRE_STRING`), CBOR tag depth `<= 16`, `either_of_2` `a=2-of-2` forbidden, `"L"` removed | **CLOSED — VERIFIED** | All 5 sub-decisions verified in `seallink_ref.py`, `seallink_verifier.py`, and `schemas/*.json`. |
| **D19-DEC-8** | `FencedJournal` recovery `boundary_height`/`boundary_header_time` & `unsettled_reservations` burn; bearer `request_id`/`nonce`/`opener_auth_seal` | **CLOSED — VERIFIED** | Verified in `FencedJournal.apply_entry`, `verify_session_open`, and `verify_bearer_session`. |
| **D19-DEC-9** | Tier-2 SPV cold rotation & legacy `OP_NAME_NEW`, `max_tip_age_seconds`, Gatekeeper gossip supersession & `standard` vs `hardened` veto | **CLOSED — VERIFIED** | Verified in `verify_tier2_name_history_page`, `derive_tier2_owner_policy_from_witness`, and `verify_artifact_ticket`. |
| **D19-DEC-10** | Physical-Consistency Gate (`speclint.py`), `--vectors-only` & AST guards (`mutation_audit.py`), RC1 Go+Rust gate (`release.yml`), `OQ-010..015` decided | **PARTIAL — REGRESSION FOUND** | `D19-DEC-10A` and `D19-DEC-10B` verified solid; **NEW regression (`M-02`)** in `D19-DEC-10C` `.github/workflows/release.yml:69` RC regex misses `v1.0.0-rc.1` and other non-draft prereleases. |

### 2. Twenty-Three Engineering Bugfixes (`D19-FIX-01`–`D19-FIX-23`) & Cross-Architect Reinforcements

| Fix / Reinforcement | Verified Area | Status |
|---|---|---|
| `D19-FIX-01` | `is_head=False` jump-reorg equivocation + generalized stateful jump `checkpoints_proof` (`L9048-9150`) | **CLOSED — VERIFIED** |
| `D19-FIX-02` | Honest same-`seq` RBF `checkpoints_peaks[]` preservation (`L9238-9283`) | **CLOSED — VERIFIED** |
| `D19-FIX-03` | Bottom-up persisted terminal hop `log-head`, `prev_cp_env` check after equivocation, journal passed to `_authenticate_predecessor_chain` (`L8192-8365, L9154, L9284, L9383, L9497`) | **CLOSED — VERIFIED** |
| `D19-FIX-04` (#1–#6) | `ColdNamecoinObserver` (`0x14` `seq >= 259`, third-party `P2A` BFS DoS, fail-closed `max_hint_names` + `absent_txids`, mempool RBF false `SEAL_SPENT`, partial `funding_prevouts`, HTTP 404/timeout, 82B `0x13`) | **CLOSED — VERIFIED** |
| `D19-FIX-05` | Canonical P2WSH `witnessScript` template parser (`_parse_p2wsh_supported_template`), exact `len(sigs) == m`, mandatory `NULLDUMMY`, zero dead opcodes (`L2386-2540`) | **CLOSED — VERIFIED** |
| `D19-FIX-06` | `verify_assent` `expires_at <= issued_at`, `0x07` `contract_anchor_txid`, `_decision_now` across 7 entrypoints (`L7458-7490, L7841`) | **CLOSED — VERIFIED** |
| `D19-FIX-07` | Zero pre-auth journal writes (incl. `verify_migration(mode="stage")`, `verify_federation_disclosure`) | **CLOSED — VERIFIED** |
| `D19-FIX-08` | 7 `FencedJournal` edge bugs (token-map full-session closure at `L1411`, `peaks[]` validation, recovery burn) | **CLOSED — VERIFIED** |
| `D19-FIX-09` | 4.3 KB `jcs_validate` crash & strict hex whitespace rejection (`seallink_ref.py`) | **CLOSED — VERIFIED** |
| `D19-FIX-10` | Gatekeeper unified risk-class across inner calls (`L10376`) & same-notary `act:` gossip scoping (`L10401-10445`) | **CLOSED — VERIFIED** |
| `D19-FIX-11` | FIDO2 `is_valid_rp_id` first & native-only `allowed_origins` (`https://` / `http://` forbidden in `allowed_origins`; `L4132-4150, L4338, L4566`) | **CLOSED — VERIFIED** |
| `D19-FIX-12` | NIP-19 TLV relay SSRF, IPv6 SIIT `::ffff:0:0:0/96`, `nostr.relays` dict iteration (`L2863-2940, L3274`) | **CLOSED — VERIFIED** |
| `D19-FIX-13` | Pre-registration grant anchor (`a_h < h_firstupdate` -> `GRANT_WINDOW_CLOSED`, `L71-80` in `_verify_issuance_anchor_live`) | **CLOSED — VERIFIED** |
| `D19-FIX-14` | `framework_assents` & `config_sha256` binding (`verify_invocation`, `_verify_contract_and_framework`) | **CLOSED — VERIFIED** |
| `D19-FIX-15` | Migration `" ."` / export filter hardening (`verify_migration`) | **CLOSED — VERIFIED** |
| `D19-FIX-16` | Monotonic `statement-head` anti-rollback & durable `CRED_ISSUER_CLOSED` in `verify_assent`/`verify_statement` (`L7599`, `schemas/invocation.schema.json:966`) | **CLOSED — VERIFIED** |
| `D19-FIX-17` | `0x0e` BIP-68 `tx.version >= 2` & `0 <= nSequence <= 0xFFFFFFFF` (`L4884-4905`), `verify_verdict` unconditional `check_chain_observation` (`L11271`), bearer `executor_cfg["actions"]` (`L14773`), `max_name_history_entries = 16384` (`L1763`) | **CLOSED — VERIFIED** |
| `D19-FIX-18` | Tier-2 SPV BIP94 timewarp check (`L10929`), unseeded Page-1 bridge full timestamps (`L10960`), `next_cursor` binding `name`/`registration`/`registration_height` (`L11227`) | **CLOSED — VERIFIED** |
| `D19-FIX-19` | Embedded tag-name replay guard (`git cat-file tag`), Tag↔Version↔16 schema `$id` check, `origin/main` `trusted/tools/` isolation in `deploy-site.yml`, `--target "${TAG_COMMIT}"`, 2-seed determinism, `build_bundle.py --check`, `//` link rejection in `build_site.py` | **CLOSED — VERIFIED** |
| `D19-FIX-20` | `LedgerBindingProfile` parameterization (`L1521`) | **CLOSED — VERIFIED** |
| `D19-FIX-21` (#1–#8) | `machine_terms.config_sha256`, `migration-accept` missing `receipt_key`, bearer missing `executor_cfg`, `0x14` `block_hash`, `verify_migration` `local_executor_pin` first, unknown `actual_quota_usage` -> `WIRE_MEMBER`, pre-chain bundle validation, uniform missing-chain/journal codes | **CLOSED — VERIFIED** |
| `D19-FIX-22` | Live two-node `nc28.0` 9-trace dynamic `live_opreturn_provenance` (`19/19` actions) | **CLOSED — VERIFIED** |
| `D19-FIX-23` + 6 Cross-Architect Reinforcements | `nostr.relays` dict SSRF, `emancipated_by_majority` flag fix, clean `log_tracked` release `head_state_seq`, `runner-contract.schema.json`, `chainview.schema.json` `Content-Type`, `versionsort.suffix=-` | **CLOSED — VERIFIED** |

---

## Detailed Findings

---

### [B-01] BLOCKER — Unauthenticated Zero-Key Global Kill-Switch Against ANY `0x14` Log (`verify_log_fraud` Mode 4 `cp_next_raw_hex` Without `cp_prev`)

- **Severity:** **BLOCKER**
- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:9366` (`target_issuer_cp` is `None` when `"cp_next_raw_hex"` is used without `"cp_prev"`)
  - `tools/seallink_verifier.py:9913-9954` (Mode 4 `cp_next_raw_hex` branch; `else` block at `L9942-9950`)
  - `tools/seallink_verifier.py:10016-10031` (unconditional permanent `LOG_COMPROMISED` closure write on `{"log_id": log_id, "role": role, "subject_kind": "log"}`)
  - `schemas/log.schema.json:510-556` (`LogFraudProof` Mode 4 omits any `issuer` / `RoleIssuerPin` field)
  - `spec/SPEC-05-contracts-and-credentials.md:205` (Mode 4 specification for `cp_next_raw_hex` omits issuer/genesis-to-`log_id` authentication when `cp_prev` is absent)

#### Root Cause
In `D19-DEC-1B`, Mode 4 (`invalid_checkpoint_chain`) added `cp_next_raw_hex` so watchers can prove fraud when an operator commits unparseable or schema-invalid bytes inside a `0x14` `OP_RETURN`. When `cp_prev` is omitted (intended for a malformed `seq == 1` checkpoint), `verify_log_fraud` executes lines `9942-9954`:

```python
# tools/seallink_verifier.py:9366
target_issuer_cp = (f_res.get("cp_next") or f_res.get("cp_prev")) if mode == "invalid_checkpoint_chain" else f_res["cp_b"]

# tools/seallink_verifier.py:9913-9954
if "cp_next_raw_hex" in f_res:
    raw_cp_b = bytes.fromhex(f_res["cp_next_raw_hex"])
    raw_cp_caddr = sl.sha256(raw_cp_b).hex()
    if "cp_prev" in f_res:
        ...
    else:
        gen_tx_r = chain.get_tx(fraud_gen_op["txid"])
        if gen_tx_r is None or not self._tx_satisfies_witness_w(gen_tx_r, chain):
            return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
        ok_lr2, lay_vr_r2, _ = self._verify_0x14_tx_layout_and_spend(
            cp_next_txid, raw_cp_caddr, fraud_gen_op, chain, min_depth=self.operator_min_depth, require_block_hash=True
        )
        if lay_vr_r2 is not None:
            return lay_vr_r2
    ok_raw_cp, _ = self._verify_object_wire(raw_cp_b, expected_type="seallink-log-checkpoint/1")
    if ok_raw_cp:
        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
```

In this `else` branch:
1. **`log_id` is NEVER bound to `fraud_gen_op` or any `issuer`:** `sl.compute_log_id(...)` is **never called**! `fraud_gen_op` is taken blindly from the attacker's fraud proof, and `f_res["log_id"]` is taken blindly from the attacker's fraud proof.
2. **Zero cryptographic authentication of any victim key:** `gen_tx_r` and `cp_next_txid` only need to be valid Witness Profile `W` transactions spending any attacker-controlled UTXO and committing `0x14 || SHA256(b"{not-valid-json")`.
3. **No `0x0b(role="log_seal")` freeze check:** Unlike the `cp_prev` branch (`L9929-9931`), `_log_seal_freeze_for_issuer` is never checked, so even a cleanly EOL-frozen log is overwritten with `LOG_COMPROMISED`.
4. **Immediate global closure (`L10016-10031`):** `verify_log_fraud` immediately records a permanent `LOG_COMPROMISED` closure in `FencedJournal` for the victim's `{"log_id": log_id, "role": role, "subject_kind": "log"}` and returns `ADMIT` (`fraud_proven=True`).

#### Impact
**Complete, permissionless global Denial-of-Service against the entire SealLink `0x14` ecosystem.** Any third party holding **zero** victim keys, zero Namecoin names, and only two dust UTXOs can fabricate a single valid `seallink-log-fraud/1` proof targeting **any arbitrary `log_id`** across all three roles (`cred`, `notary`, `release` — including active logs, handed-over logs, and EOL-frozen logs). Every verifier, Gatekeeper, and service processing that fraud proof permanently bricks the victim's log (`LOG_COMPROMISED`), rejecting all future checkpoints, credentials, software releases, and notary acts under that log.

#### Proof of Concept & Observed Output
- **PoC Script:** `audit-artifacts/draft19-targeted-security/poc_b01_log_fraud_zero_key_killswitch.py`
- **Command:** `python3 audit-artifacts/draft19-targeted-security/poc_b01_log_fraud_zero_key_killswitch.py`
- **Observed Output (exit `0`):**
```text
[EXPLOIT] verify_log_fraud(zero-key Mode 4) -> verdict=ADMIT, code=None, details={'closure_cause': 'LOG_COMPROMISED', 'fraud_mode': 'invalid_checkpoint_chain', 'fraud_proven': True, 'log_id': '5bfd6e60ac5d68dd61f24f4f624140f8db3030df0aff0d2e29f55e29d0246e4c'}
[IMPACT]  post-attack verify_log_checkpoint -> verdict=REFUSE, code=LOG_COMPROMISED
[IMPACT]  post-attack verify_credential     -> verdict=REFUSE, code=LOG_COMPROMISED
[EXPLOIT] arbitrary notary log_id kill      -> verdict=ADMIT, details={'closure_cause': 'LOG_COMPROMISED', 'fraud_mode': 'invalid_checkpoint_chain', 'fraud_proven': True, 'log_id': '1ebe14c40698625da15f9ac30d065491d6a4924a42d0b73923e5d5c616630576'}
[CONTROL] valid checkpoint bytes in raw_hex -> verdict=REFUSE, code=CHAIN_FRAME_INVALID
[CONTROL] parsed cp_next with spoofed gen   -> verdict=REFUSE, code=CHAIN_FRAME_INVALID
PASS: PoC B-01 reproduced zero-key global 0x14 log kill-switch + negative controls verified.
```

#### Minimal Surgical Fix
1. **Schema (`schemas/log.schema.json` — `LogFraudProof` Mode 4):** When `cp_next_raw_hex` is used without `cp_prev`, **require** `"issuer"` (`NamePin` or `{name, registration}`) in `seallink-log-fraud/1` (and when `predecessor_log_id` is also present, require `predecessor_chain` / `TrustedEpochAnchor` so `predecessor_terminal_denials_root` is authenticated).
2. **Verifier (`tools/seallink_verifier.py:9366, 9942-9954`):**
   - Resolve `target_issuer = target_issuer_cp["payload"]["issuer"] if isinstance(target_issuer_cp, dict) else f_res.get("issuer")`.
   - In the `cp_next_raw_hex` without `cp_prev` branch (`L9942-9950`):
     1. Require `isinstance(target_issuer, dict)` (`CHAIN_FRAME_INVALID` otherwise).
     2. Recompute `exp_lid = sl.compute_log_id(self.pinned_network, self.pinned_genesis, role, target_issuer["name"], target_issuer["registration"], fraud_gen_op, predecessor_log_id=fraud_pred_lid, predecessor_terminal_denials_root=pred_term_dr)` and require `exp_lid == log_id` (`CHAIN_FRAME_INVALID` on mismatch).
     3. Verify `fraud_gen_op` was confirmed on the active chain AND check `_log_seal_freeze_for_issuer(target_issuer, log_id, chain, journal=journal, at_height=lr_data2["h_cp"])` -> `CRED_ISSUER_CLOSED` if frozen at `h_cp >= f_hc`.
     4. Wait — even with `compute_log_id(...) == log_id`, remember that `log_id` alone is just a hash of `(issuer, attacker_gen_op)`: an attacker could still compute `log_id_garbage` for their own `fraud_gen_op` + victim `issuer`, which is harmless because `log_id_garbage != victim_log_id`! Because `log_id` commits to `victim_gen_op`, the attacker CANNOT match `victim_log_id` without spending `victim_gen_op` (which requires the victim's single-use genesis seal key!).
     5. Additionally, verify `target_issuer` exists on-chain at `h_cp` (`resolve_name` with `expected_registration=target_issuer["registration"]`) so attackers cannot spam journal closures for nonexistent names.
3. **Spec (`spec/SPEC-05-contracts-and-credentials.md:205`):** Document the mandatory `issuer` binding, `compute_log_id(...) == log_id` check, and `0x0b(log_seal)` freeze check for Mode 4 `cp_next_raw_hex` without `cp_prev`.

---

### [B-02] BLOCKER — Untrusted Presenter-Supplied `log_ctx["trusted_epoch_anchor"]` Accepted as Local Policy Trust Anchor (`_verify_log_tracked_item`)

- **Severity:** **BLOCKER**
- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:10072` (`eff_anchor = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")`)
  - Reachable via `verify_credential` (`L7711-7759`), `verify_notary_act` (`L7903-7980`), `verify_release` (`L10273-10335`), and **unconditionally** via `verify_invocation` (`L13381-13394`, which passes untrusted `bundle.get("notary_log_ctx")` with `trusted_epoch_anchor=None`).
  - Redundant keys placed inside `log_ctx` in `verify_artifact_ticket` (`L10521, L10607`) despite already passing `trusted_epoch_anchor=...` explicitly at `L10532, L10624`.

#### Root Cause
`SPEC-05 §6` L155 explicitly defines `TrustedEpochAnchor` as an **optional local verifier policy input** (analogous to `TrustedHeaderCheckpoint` in Tier-2 SPV) that short-circuits both `_authenticate_predecessor_chain` (`L8958-8972`) and `_verify_0x14_utxo_chain` (`L8988-8994`):

```python
# tools/seallink_verifier.py:10072
eff_anchor = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")
```

Whenever a caller invokes `verify_credential`, `verify_notary_act`, `verify_release`, or `verify_invocation` without a locally configured `trusted_epoch_anchor` (the common case whenever a verifier relies on `expected_log_id = L_0`, `FencedJournal`, or standard genesis verification), `_verify_log_tracked_item` silently promotes the **untrusted presenter's `log_ctx["trusted_epoch_anchor"]`** into a local trust anchor!

Inside `verify_log_checkpoint`:
1. `L8958-8972`: Because `eff_anchor` matches the presenter's forged `cp_fake` (`log_id = L_fake`, `predecessor_log_id = L_0`), `_authenticate_predecessor_chain` is **completely skipped**, and `L_0` is inserted straight into `valid_lids` (`valid_lids.add(pred_lid)`), **satisfying `expected_log_id == L_0` shadow-log pinning without ever proving `L_0` handed over to `L_fake` and without ever checking `FencedJournal` for `L_0`'s permanent `LOG_COMPROMISED` closure!**
2. `L8988-8994`: Because `is_exact_epoch_anchor` is `True` (`cp_txid == anchor["checkpoint_txid"]`), `_verify_0x14_utxo_chain` is **completely skipped** — `cp_fake` does NOT even have to spend its declared `genesis_seal_outpoint` or any prior `0x14` UTXO spine!

#### Impact
Under the exact `0x14` threat model (a dishonest or compromised `link.<role>` signing key — the entire reason SealLink has on-chain single-use-seal UTXO spines, SMT monotonicity, and fraud proofs):
- A compromised `link.cred` / `link.notary` / `link.release` operator (or any presenter possessing one signed `cp_fake` anchored in a standalone `0x14` tx) can:
  1. **Bypass permanent `LOG_COMPROMISED` closures** recorded in `FencedJournal` for `L_0` (by setting `predecessor_log_id = L_0` in `cp_fake` and injecting a matching `log_ctx["trusted_epoch_anchor"]`).
  2. **Silently erase ALL prior SMT revocations** (by setting `cp_fake.denials_root = SMT_EMPTY_ROOT` and `seq = 2`, resetting any previously revoked credential, notary act, or release back to `"absent"`).
  3. **Bypass `expected_log_id = L_0` shadow-log pinning** (`L_0` is unconditionally added to `valid_lids`!).
  4. **Bypass `0x14` UTXO spine verification completely** (`is_exact_epoch_anchor == True` skips `_verify_0x14_utxo_chain`).
  5. **Exploit `verify_invocation` (`notary_mode == "required_act"`) unconditionally**, because `L13389` passes untrusted `bundle["notary_log_ctx"]` directly with `trusted_epoch_anchor=None`.

#### Proof of Concept & Observed Output
- **PoC Script:** `audit-artifacts/draft19-targeted-security/poc_b02_untrusted_log_ctx_epoch_anchor.py`
- **Command:** `python3 audit-artifacts/draft19-targeted-security/poc_b02_untrusted_log_ctx_epoch_anchor.py`
- **Observed Output (exit `0`):**
```text
[CONTROL] clean log_ctx (expected_log_id=L0, L0 closed) -> verdict=REFUSE, code=LOG_COMPROMISED
[EXPLOIT] log_ctx['trusted_epoch_anchor'] (verify_credential) -> verdict=ADMIT, details={'denial_key': 'cred:3133a26d16f6b61cf0a72be7b1baf9939f4fe9072eda6d136351797dc7159b17|*', 'frozen_by_log_seal': False, 'head_denials_root': 'eb70f696a4410a79b11b5d39d4ed57f16bf79a5dda3a630a98afcfc3caccdd16', 'head_height': 70, 'item_height': 70, 'log_id': '9685f36f51b7850f433a02983ff8ee2e3558ec5cfd73807cf441453e3bf5f3fb', 'pred_cps_by_lid': {}, 'valid_log_ids': ['916f2fc859895af4a58ae8887f3a5b95fed2af1756870b167abe3603e7fd608f', '9685f36f51b7850f433a02983ff8ee2e3558ec5cfd73807cf441453e3bf5f3fb']}
[CONTROL] clean notary log_ctx -> verdict=REFUSE, code=LOG_COMPROMISED
[EXPLOIT] injected notary log_ctx['trusted_epoch_anchor'] -> verdict=ADMIT
PASS: PoC B-02 reproduced untrusted log_ctx['trusted_epoch_anchor'] full 0x14 bypass + negative controls verified.
```

#### Minimal Surgical Fix
1. **`tools/seallink_verifier.py:10072`:** Never read `trusted_epoch_anchor` from untrusted `log_ctx`:
```diff
-        eff_anchor = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")
+        eff_anchor = trusted_epoch_anchor
```
2. **`tools/seallink_verifier.py:10521, 10607`:** Remove the redundant `"trusted_epoch_anchor"` keys from `rel_log_ctx` and `n_log_ctx` in `verify_artifact_ticket` (which already passes `trusted_epoch_anchor` explicitly from `tr_match`/`tn_match` policy at `L10532` and `L10624`).
3. **`tools/seallink_verifier.py:13381-13394` (`verify_invocation`):** Ensure `notary_trusted_epoch_anchor` (if supported) is taken strictly from trusted local `executor_cfg` / verifier policy, NEVER from presenter `bundle`.
4. **Defense-in-depth (`tools/seallink_verifier.py:8958-8972`):** Even for a legitimately policy-pinned `TrustedEpochAnchor`, if `journal` already holds a `LOG_COMPROMISED` closure for `anchor.predecessor_log_id`, fail closed `LOG_COMPROMISED`.

---

### [H-01] HIGH — `TrustedEpochAnchor` Omits `seq` Binding; `_verify_0x14_utxo_chain` Stops Without Checking `rem == anchor.seq` (Arbitrary `seq` Reset & `seq <= 4096` Cap Evasion)

- **Severity:** **HIGH**
- **Affected Files & Lines:**
  - `schemas/log.schema.json:343-363` (`TrustedEpochAnchor` has no `"seq"` property)
  - `tools/seallink_verifier.py:8041-8063` (`_validate_trusted_epoch_anchor` validates no `seq`)
  - `tools/seallink_verifier.py:8765-8768` (`_verify_0x14_utxo_chain`: `if anc_stop_txid is not None and tid == anc_stop_txid: return True`)
  - `tools/seallink_verifier.py:8988-8994` & `9482-9489` (`is_exact_epoch_anchor` in `verify_log_checkpoint` and `verify_log_fraud`)
  - `spec/SPEC-05-contracts-and-credentials.md:155, 170`

#### Root Cause
`D19-DEC-1A` introduced both the hard `1 <= seq <= 4096` per-log cap and `TrustedEpochAnchor` (`schemas/log.schema.json:343-363`). However, `TrustedEpochAnchor` commits to `{log_id, issuer_name, issuer_registration, genesis_seal_outpoint, checkpoint_state_id, checkpoint_txid, denials_root}` **without committing to `seq`**.

Consequently, inside `_verify_0x14_utxo_chain`:
```python
# tools/seallink_verifier.py:8765-8768
if anc_stop_txid is not None and tid == anc_stop_txid:
    return True
```
When the backward single-use-seal walk starts from `rem = p["seq"]`, steps back by `1` per physical `0x14` transaction hop, and hits `anc_stop_txid`, it **returns `True` unconditionally regardless of `rem`**.

#### Impact
Even when a cold verifier pins a **100% legitimate, operator-configured** `TrustedEpochAnchor` (for example, at `TX_4096` with `seq = 4096`), a dishonest log operator spending `(TX_4096, 1)` can:
1. **Reset `seq` backwards to `seq = 2`** on the very next `0x14` transaction (`TX_reset`), evading `D19-DEC-1A`'s hard `seq <= 4096` epoch cap and extending a single un-handed-over log epoch for another 4,095 checkpoints on every cold verifier anchored at `TX_4096`!
2. **Forge an arbitrarily inflated `seq` (e.g. `seq = 500` in 1 physical hop)** directly after the anchor, breaking the `delta = seq_b - seq_a` arithmetic invariant that `D19-DEC-1B` non-adjacent Mode 3 fraud proofs rely on (`state_seq <= state_seq_a + delta`: inflating `seq` by `+499` in one hop lets an operator perform multiple illicit revocations/reinstatements inside a single checkpoint without tripping Mode 3's `delta` bound!).

#### Proof of Concept & Observed Output
- **PoC Script:** `audit-artifacts/draft19-targeted-security/poc_h01_trusted_epoch_anchor_seq_reset.py`
- **Command:** `python3 audit-artifacts/draft19-targeted-security/poc_h01_trusted_epoch_anchor_seq_reset.py`
- **Observed Output (exit `0`):**
```text
[EXPLOIT] seq=4096 -> seq=2 reset on TrustedEpochAnchor -> verdict=ADMIT, details={'checkpoint_id': 'e26166c1d07f5e2014976c40482c11dc7d25d09d2c9c18976bb5e6f2597cac25', ..., 'seq': 2, 'terminal': False, ...}
[EXPLOIT] 1-hop seq=500 forgery on TrustedEpochAnchor   -> verdict=ADMIT, details={'checkpoint_id': '2c649d689d45aa698740ff9590977de38fb126f1b5e18370eca950c7b8f24c54', ..., 'seq': 500, 'terminal': False, ...}
[CONTROL] genesis walk 1-hop claiming seq=3             -> verdict=REFUSE, code=CHAIN_FRAME_INVALID
PASS: PoC H-01 reproduced TrustedEpochAnchor seq reset/forgery + negative control verified.
```

#### Minimal Surgical Fix
1. **Schema (`schemas/log.schema.json:343-363` — `TrustedEpochAnchor`):** Add required `"seq": {"type": "integer", "minimum": 1, "maximum": 4096}` to `TrustedEpochAnchor` (MUST land before `v1.0.0-rc1` wire freeze!).
2. **Verifier (`tools/seallink_verifier.py`):**
   - `_validate_trusted_epoch_anchor` (`L8041-8063`): Require `isinstance(anchor.get("seq"), int) and not isinstance(anchor.get("seq"), bool) and 1 <= anchor["seq"] <= 4096`.
   - `_verify_0x14_utxo_chain` (`L8765-8768`): Pass `anc_stop_seq = trusted_epoch_anchor["seq"]` and require exact sequence alignment:
     ```diff
     - if anc_stop_txid is not None and tid == anc_stop_txid:
     -     return True
     + if anc_stop_txid is not None and tid == anc_stop_txid:
     +     return rem == anc_stop_seq
     ```
   - `verify_log_checkpoint` (`L8988-8994`) & `verify_log_fraud` (`L9482-9489`): In `is_exact_epoch_anchor`, also require `p["seq"] == trusted_epoch_anchor["seq"]`, and reject any non-exact checkpoint whose `p["seq"] <= trusted_epoch_anchor["seq"]` when `trusted_epoch_anchor["log_id"] == p["log_id"]`.
3. **Spec (`spec/SPEC-05-contracts-and-credentials.md:155, 170`):** Add `seq` to the normative `TrustedEpochAnchor` definition and stop condition (`rem == anchor.seq`).

---

### [M-01] MEDIUM — Durable `halted` Guardian Slot Resurrects as `active` Across `0x0f` Roster Slot Renumbering

- **Severity:** **MEDIUM**
- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:367-368` (`_closure_subject_key`: `f"guardian_slot:{subject['origin_id']}:{subject['slot']}:{_outpoint_key(subject['outpoint'])}"`)
  - `tools/seallink_verifier.py:6995, 7056, 7151-7192` (`verify_origin_and_status`: durable `SEAL_SPENT` lookup/recording on `guardian_slot`)
  - `schemas/invocation.schema.json:478-487` (`ClosureSubject` `guardian_slot` requires `"slot"`)

#### Root Cause
`D19-DEC-4` replaced non-durable `halt_pending` with immediate durable `SEAL_SPENT` persistence on `active_outpoint` so a revoked guardian whose fast-halt transaction was observed in the mempool (or shallow block) can never be resurrected if that halt transaction is later evicted or reorged out.

However, `_closure_subject_key` (`tools/seallink_verifier.py:367-368`) includes the **mutable roster slot index `slot`** inside the durable closure key:
```python
if kind == "guardian_slot":
    return f"guardian_slot:{subject['origin_id']}:{subject['slot']}:{_outpoint_key(subject['outpoint'])}"
```
Meanwhile, `0x0f` roster transitions (`seallink-guardian-roster/1` `mode == "retain_active"`, `tools/seallink_verifier.py:7099-7126`) explicitly permit carrying an existing `active_outpoint` from `old_slot` (`1`) into a new `new_slot` (`2`). When Revision 2 moves Guardian G1's halted `active_outpoint` from slot `1` to slot `2`:
- Phase 1 wrote the closure under `guardian_slot:<origin_id>:1:<active_outpoint>`.
- After mempool eviction / shallow reorg of the halt tx, Revision 2 evaluates slot `2`, queries `guardian_slot:<origin_id>:2:<active_outpoint>` (`L7180`), gets a **cache miss**, and restores Guardian G1 to **`state == "active"`**!

#### Impact
A compromised or revoked guardian (whose fast-halt tx was observed by the verifier and recorded as a durable `SEAL_SPENT` closure, then evicted via mempool RBF/reorg) is **resurrected to `active`** whenever a `0x0f` roster transition renumbers slots (`retain_active`), permitting `verify_ward_approvals` to return **`ADMIT`** on ward grants/actions signed by the halted guardian — directly defeating `D19-DEC-4`'s core invariant.

#### Proof of Concept & Observed Output
- **PoC Script:** `audit-artifacts/draft19-targeted-security/poc_m01_guardian_halted_resurrection_on_0x0f_renumber.py`
- **Command:** `python3 audit-artifacts/draft19-targeted-security/poc_m01_guardian_halted_resurrection_on_0x0f_renumber.py`
- **Observed Output (exit `0`):**
```text
[PHASE 1] Rev 1 mempool halt observed -> slot 1 state='halted', closures=['guardian_slot:03d2e5779352bc15e9d3b246789265fe3e08ce72fe576329db749900a4f45476:1:b4cd51df66fda124ac58925ae7c2a90fc45589316c6be08c9dc3e226d63e1e51:1']
[PHASE 2] Rev 1 after halt eviction   -> slot 1 state='halted'
[EXPLOIT] Rev 2 renumbered to slot 2  -> slot 2 state='active' (RESURRECTED!)
[IMPACT]  verify_ward_approvals(revoked G1 in slot 2) -> ok=True, code=None, details={'derived_event_class': 'routine_read', 'verified_slots': [2], 'verified_guardians': ['id/g1'], 'verified_revision': 2}
[CONTROL] Rev 2 same slot 1           -> slot 1 state='halted', ward_approvals=(False, GUARDIAN_INACTIVE)
PASS: PoC M-01 reproduced durable halted guardian resurrection via 0x0f slot renumbering + negative control verified.
```

#### Minimal Surgical Fix
Key `guardian_slot` closures strictly by the immutable `(origin_id, outpoint)` pair (`active_outpoint` is a unique Bitcoin/Namecoin UTXO — never reused across slots):
```diff
--- a/tools/seallink_verifier.py
+++ b/tools/seallink_verifier.py
@@ -365,7 +365,7 @@ def _closure_subject_key(subject: dict[str, Any]) -> str:
     if kind == "origin_state":
         return f"origin_state:{subject['origin_id']}:{subject['state']}"
     if kind == "guardian_slot":
-        return f"guardian_slot:{subject['origin_id']}:{subject['slot']}:{_outpoint_key(subject['outpoint'])}"
+        return f"guardian_slot:{subject['origin_id']}:{_outpoint_key(subject['outpoint'])}"
     if kind == "log":
         return f"log:{subject['role']}:{subject['log_id']}"
```
(Keeping `"slot"` optional or informational in `schemas/invocation.schema.json:478-487`, or removing `"slot"` from `required` so clean-room Go/Rust journals also index strictly by `(origin_id, outpoint)`.)

---

### [M-02] MEDIUM — `.github/workflows/release.yml` RC/Final Dual-Implementation Gate Skips Dotted SemVer RC (`v1.0.0-rc.1`) & Non-Draft Pre-Release Tags

- **Severity:** **MEDIUM**
- **Affected Files & Lines:**
  - `.github/workflows/release.yml:28` (outer tag validation regex: `^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$`)
  - `.github/workflows/release.yml:69` (RC/Final Go+Rust dual-implementation gate regex: `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`)

#### Root Cause
`D19-DEC-10C` added a mandatory release-pipeline gate requiring `conformance/independent-verification.json` (signed off by independent Go **and** Rust implementations) before releasing any RC or final tag. Line 28 permits general SemVer prerelease tags with dots (such as `v1.0.0-draft.19`, `v1.0.0-rc.1`, `v1.0.0-beta.1`), while Line 69 checks an overly narrow allowlist regex without a dot:

```bash
# .github/workflows/release.yml:28
if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]]; then ...

# .github/workflows/release.yml:69
if [[ "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$ ]]; then
  echo "RC/Final tag ${TAG} requires verified independent Go + Rust conformance sign-off..."
```

Because `v1.0.0-rc.1` contains a dot (matching the exact `v1.0.0-draft.19` dotted SemVer convention used throughout this repository!), Line 28 **accepts** it while Line 69 **silently skips** the entire Go + Rust dual-implementation gate! The same bypass occurs for `v1.0.0-rc.2`, `v1.0.0-beta.1`, `v1.0.0-alpha.1`, and `v1.0.0-pre1`.

#### Impact
Publishing a release candidate tagged with standard dotted SemVer (`v1.0.0-rc.1`, matching `v1.0.0-draft.19`) or any non-draft prerelease tag (`v1.0.0-beta.1`) completely bypasses the `D19-DEC-10C` independent Go + Rust verification gate and publishes an official GitHub Release without clean-room verification.

#### Proof of Concept & Observed Output
- **PoC Script:** `audit-artifacts/draft19-targeted-security/poc_m02_release_rc_gate_regex_bypass.py`
- **Command:** `python3 audit-artifacts/draft19-targeted-security/poc_m02_release_rc_gate_regex_bypass.py`
- **Observed Output (exit `0`):**
```text
[EXTRACTED] release.yml:28 outer_re = ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$
[EXTRACTED] release.yml:69 rc_re    = ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$
[EXPLOIT] tag=v1.0.0-rc.1      -> outer_allowed=True, rc_gate_enforced=False
[EXPLOIT] tag=v1.0.0-rc.2      -> outer_allowed=True, rc_gate_enforced=False
[EXPLOIT] tag=v1.0.0-beta.1    -> outer_allowed=True, rc_gate_enforced=False
[EXPLOIT] tag=v1.0.0-alpha.1   -> outer_allowed=True, rc_gate_enforced=False
[EXPLOIT] tag=v1.0.0-pre1      -> outer_allowed=True, rc_gate_enforced=False
[CONTROL] tag=v1.0.0-rc1       -> outer_allowed=True, rc_gate_enforced=True
[CONTROL] tag=v1.0.0           -> outer_allowed=True, rc_gate_enforced=True
PASS: PoC M-02 reproduced dotted RC / non-draft prerelease bypass of release.yml Go+Rust gate.
```

#### Minimal Surgical Fix
Fail closed by gating **every tag except explicit `-draft.<N>` tags** (so `v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0-beta.1`, and `v1.0.0` are ALL gated):
```diff
--- a/.github/workflows/release.yml
+++ b/.github/workflows/release.yml
@@ -66,7 +66,7 @@ jobs:
       - name: Enforce independent Go + Rust verification gate for RC / final releases (D19-DEC-10C)
         run: |
           TAG="${GITHUB_REF_NAME}"
-          if [[ "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$ ]]; then
+          if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$ ]]; then
             echo "RC/Final tag ${TAG} requires verified independent Go + Rust conformance sign-off..."
```

---

### [L-01] LOW — Two Residual Plumbing / Spec-Schema Discrepancies (`L-01a` & `L-01b`)

#### `L-01a` — `verify_federation_disclosure:15557` Drops `origin_bundles_by_oid` on Issuer `verify_origin_and_status`
- **Location:** `tools/seallink_verifier.py:15557`
- **Cause:** `verify_federation_disclosure` forwards `origin_bundles_by_oid=peer_ctx.get("origin_bundles_by_oid")` at lines `15567`, `15637`, `15666`, and `15764`, but omits it at line `15557`:
  ```python
  wstate_f, woerr_f = self.verify_origin_and_status(ob_iss_f, chain, journal=journal)
  ```
- **Impact:** Fail-closed availability bug (no security bypass): whenever a valid ward issuer has an active guardian whose own identity has an autonomous `link.origin`, `trace_slot` cannot resolve the guardian's origin bundle during `verify_origin_and_status`, marks the guardian slot `contested_burned`, and refuses valid Phase-1 screening grants with `GUARDIAN_INACTIVE`.
- **Surgical Fix (`tools/seallink_verifier.py:15557`):**
  ```diff
  -            wstate_f, woerr_f = self.verify_origin_and_status(ob_iss_f, chain, journal=journal)
  +            wstate_f, woerr_f = self.verify_origin_and_status(
  +                ob_iss_f, chain, journal=journal, origin_bundles_by_oid=peer_ctx.get("origin_bundles_by_oid")
  +            )
  ```

#### `L-01b` — `SPEC-05 §6` L154 vs `schemas/log.schema.json:189` Drift on `seq <= 4096` Schema Enforcement
- **Location:** `spec/SPEC-05-contracts-and-credentials.md:154`; `schemas/log.schema.json:189`
- **Cause:** `SPEC-05 §6` L154 states:
  > Every `seallink-log-checkpoint/1` MUST satisfy **`1 <= seq <= 4096`** (enforced strictly in `schemas/log.schema.json` AND on both cold and stateful verifier paths...)
  However, `schemas/log.schema.json:189` intentionally keeps `LogCheckpoint.payload.seq` as `PositiveUint53` (`<= 9007199254740991`, no `"maximum": 4096`) because Mode 4b `seallink-log-fraud/1` embeds a `seq = 4097` `LogCheckpoint` inside `cp_next`!
- **Impact:** Clean-room Go/Rust implementers following `SPEC-05 §6` L154 literally and capping `LogCheckpoint.payload.seq` at `4096` in their wire/schema validator would reject valid Mode 4b `seq = 4097` fraud proofs with `WIRE_MEMBER` instead of admitting `LOG_COMPROMISED`.
- **Surgical Fix:** Update `spec/SPEC-05-contracts-and-credentials.md:154` to match `schemas/log.schema.json:189`'s actual description: `schemas/log.schema.json` accepts `PositiveUint53` so Mode 4b `seq > 4096` fraud proofs remain schema-valid, while verifiers MUST enforce `1 <= seq <= 4096` (`CHAIN_FRAME_INVALID`) on all cold/stateful checkpoint verification paths (outside Mode 4b `cp_next`).

#### PoC Output (`poc_l01_low_discrepancies.py`, exit `0`)
```text
[L-01a BUG]     verify_federation_disclosure(origin-bound guardian) -> verdict=REFUSE, code=GUARDIAN_INACTIVE
[L-01a CONTROL] verify_federation_disclosure(plain guardian)        -> verdict=ADMIT
[L-01b DRIFT]   SPEC-05 §6 claims schema enforces seq<=4096, but schemas/log.schema.json seq={'$ref': 'common.schema.json#/$defs/PositiveUint53', ...}
PASS: PoC L-01 reproduced L-01a & L-01b residual discrepancies + negative controls verified.
```

---

## Probed Areas That Held Up (`VERIFIED — NO EXPLOIT FOUND`)

All of the following `draft.19` surfaces were aggressively source-audited and probed with adversarial scenarios; **no exploit was found**:

1. **Witness Profile `W` Canonical P2WSH & Script Templates (`SPEC-02`, `D19-FIX-05`, `D19-DEC-5`, `D19-DEC-7C/D`):**
   - `_parse_p2wsh_supported_template` (`L2386-2465`): Strict opcode-by-opcode canonical parser rejects `OP_0 OP_IF..OP_DROP OP_1` dead branches, `OP_RETURN`, `OP_CODESEPARATOR`, trailing garbage, non-minimal pushes, and unknown opcodes.
   - `_witness_clause_matches` (`L2467-2472`): Enforces exact `len(sigs) == m` and mandatory empty `""` `NULLDUMMY` element for every `m-of-n` clause.
   - `compile_script_policy` & `BranchKeySpec`: Forbids `either_of_2` with `a = 2-of-2` (eliminating P2WSH script collision with `arbiter_or_both`).
   - `_is_0x0e_guardian_csv_branch` (`L4884-4905`): Enforces `tx.version >= 2`, `0 <= nSequence <= 0xFFFFFFFF`, block-based relative locktime bits, `delay >= min_delay`, and guardian CSV witness branch.
   - `_verify_issuance_anchor_live`: `is_batch_sib_linkage` completely removed; `ph_i < a_h` strictly enforced on all non-linkage, non-parent-row inputs; `schemas/grant.schema.json` enforces `revocation.construction: const "W"`.
2. **`0x14` Non-Adjacent Mode 2/3, `L1_zombie`, `0x0b(role="log_seal")` Owner Freeze & Warm Handovers (`SPEC-05 §6`, `D19-DEC-1` parts not affected by B-01/B-02/H-01):**
   - Non-adjacent Mode 2/3 `(cp_a, cp_b)` seal-chain ancestry walk (`_is_0x14_seal_chain_ancestor`), `state_seq <= state_seq_a + delta` bounds, cross-handover `_verify_state_record_inclusion_height`, and post-terminal `L1_zombie` continuation checks all held up.
   - `0x0b(role="log_seal", log_id?)`: Properly scoped by exact `log_id` or wildcard, enforces `owner_authored` on `0x0b`, isolates content-role `0x0b` (`cred`/`notary`/`release`) from `0x14` spines, and enforces `h_cp < h_c` cutoff cleanly.
   - `D19-FIX-01` / `D19-FIX-02` / `D19-FIX-03`: `is_head=False` jump-reorg equivocation, same-`seq` RBF `checkpoints_peaks[]` preservation, and bottom-up persisted terminal hop heads held up.
3. **82-Byte `0x13`, Chain-Only Origin Automaton, `absent_txids`, Sticky State 4 & `valid_from_height` (`SPEC-04`, `D19-DEC-2/3`, `D19-DEC-7A`):**
   - 82B `0x13` (`b2_reg_vout_le32` `<II`, 74B payload / 82B `OP_RETURN`, `vout > 65535` supported).
   - `_validate_0x13_onchain`: `T_offer` `h_offer < h_13` enforced inside inertness filter; missing `b2_reg_txid` fails closed `ORIGIN_STATUS_INCOMPLETE` unless explicitly listed in `ChainView.absent_txids`; post-maturity owner-authored `B_2` rotation (`D19-DEC-2B`) and self-sufficient `B_k` held up.
   - `0x0c` malformed spend anti-bricking with zero `state3_locked_tail` waiver; sticky adult State 4 gated strictly on `"guardian_policy" in origin` (wards cannot forge State 4 without on-chain emancipation); monotonic `eff_h(R+1) = max(eff_h(R), h_roster + delay)` on `0x0f`; `valid_from_height` enforced in `_is_trusted_origin_issuer`; `8 × 32 / 128 KB` ward approval capacity enforced across schemas and verifier.
4. **FIDO2/WebAuthn, CBOR Depth, Unicode Noncharacters, `federated-screening`, `FencedJournal` Recovery & Bearer Sessions (`SPEC-01`, `SPEC-06`, `SPEC-07`, `D19-DEC-6/7B/7C/8`, `D19-FIX-07/08/09/11/12/14/15/16`):**
   - `allowed_origins` strictly rejects `https://` and `http://` URLs (native app origins only); `is_valid_rp_id` runs before subdomain matching; `https://evil.localhost` and port mismatches rejected.
   - CBOR depth `<= 16` counts both containers and Major Type 6 tags (`tag(tag(...))` > 16 rejected); Unicode noncharacters (`U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF`) rejected in both JSON object keys and string values (`WIRE_STRING`).
   - `nostr.relays` dict SSRF, NIP-19 TLV relay SSRF, and IPv6 SIIT `::ffff:0:0:0/96` blocked.
   - `federated-screening`: Mandatory local `policy.trust_root_pin` enforced in both phases; canonical `seallink-pii-disclosure/1` `fields_sha256` validated strictly.
   - `FencedJournal` attended `recovery`: `boundary_header_time > fenced_at + 7200` enforced, all pre-fencing `unsettled_reservations` burned, `iat < boundary_header_time -> INVOKE_REPLAY`, `0x11 <= boundary_height -> consumed`.
   - `session-open`/`extend`/`close`: `request_id`/`nonce` restart replay binding and `opener_auth_seal` mempool Fast-to-Halt revocation held up.
5. **Tier-2 SPV, Gatekeeper Gossip, `ColdNamecoinObserver`, `mutation_audit.py`, `speclint.py`, `build_site.py` & `deploy-site.yml` (`PROFILE-artifact-v1`, `D19-DEC-9/10A/10B`, `D19-FIX-04/18/19`):**
   - Tier-2 SPV Page-1 witness-derived `owner_policy` cold-rotation, legacy registrar `OP_NAME_NEW` parity, `max_tip_age_seconds` boundary (`CHAIN_TIP_STALE`), BIP94 timewarp check, and `next_cursor` binding held up.
   - Gatekeeper `head_state_seq > gossip.state_seq` supersession, same-notary `act:` gossip scoping, and `standard` vs `hardened` veto semantics held up.
   - `tools/nc_rpc_adapter.py`: All 6 `D19-FIX-04` hardening fixes + `absent_txids` + 82B `0x13` cold discovery held up.
   - `tools/mutation_audit.py` (`--vectors-only`, `AssertionError` != `semantic_fail`, `return None` & boolean flag AST guards) and `tools/speclint.py` (Physical-Consistency Gate) held up.
   - `.github/workflows/{ci,deploy-site}.yml` and `tools/build_{site,bundle}.py`: Embedded tag-name replay guard (`git cat-file tag`), Tag↔Version↔16 schema `$id` check, `origin/main` `trusted/tools/` isolation in `${RUNNER_TEMP}` with read-only data symlinks, `--target "${TAG_COMMIT}"`, `versionsort.suffix=-`, and `//` link rejection in `build_site.py` all held up.

---

## Explicitly Dropped Hypotheses

The following adversarial hypotheses were investigated against `fe8cc226fa1f4105bb15206e7299936c70227b0c`, falsified, and **explicitly dropped**:

1. **Pre-recovery bearer session surviving attended `FencedJournal` recovery:** *Dropped.* Maximum bearer session lifetime is `3600 s`, whereas attended recovery strictly enforces `boundary_header_time > fenced_at + 7200`, guaranteeing every pre-fencing bearer session has already expired (`SESSION_EXPIRED`) once recovery clears.
2. **`tools/build_site.py` `_load_build_bundle` importing untrusted tagged `tools/build_bundle.py`:** *Dropped.* `tools/build_site.py:64-65` resolves `Path(__file__).resolve().parent / "build_bundle.py"` inside the `origin/main`-extracted `trusted/tools/` directory first, never executing tagged archive code.
3. **Mode 4d `peaks[]` wrong-length forgery in `verify_log_fraud`:** *Dropped.* `rfc9162_root_from_peaks` strictly enforces `len(peaks) == _popcount(tree_size)` and rejects mismatched peak counts cleanly.
4. **`_log_seal_freeze_for_issuer` calling `resolve_name(..., require_writer=False, require_history=False)`:** *Dropped.* `resolve_name` (`L3075-3082`) still enforces `owner_authored` on every `0x0b` frame regardless of `require_writer`, and `verify_issuer_role_at_height` enforces `require_history=True` immediately afterward.
5. **`ColdNamecoinObserver` `trusted_log_heads` skipping `log_genesis_outpoints` for a second log in multi-log Gatekeeper tickets:** *Dropped.* Step 2b backward UTXO walking plus `log_outpoints` still fetches the second log's genesis transaction and checks head liveness.

---

## Reproducibility & PoC Execution Summary

All PoCs run offline against unmodified `v1.0.0-draft.19` (`fe8cc226fa1f4105bb15206e7299936c70227b0c`) with zero external network dependencies and zero repository modifications:

```bash
./audit-artifacts/draft19-targeted-security/run_all.sh
```

| PoC Script | Finding | Exit Code | Log File |
|---|---|---|---|
| `poc_b01_log_fraud_zero_key_killswitch.py` | **B-01** (BLOCKER) | `0` (PASS) | `logs/poc_b01_log_fraud_zero_key_killswitch.log` |
| `poc_b02_untrusted_log_ctx_epoch_anchor.py` | **B-02** (BLOCKER) | `0` (PASS) | `logs/poc_b02_untrusted_log_ctx_epoch_anchor.log` |
| `poc_h01_trusted_epoch_anchor_seq_reset.py` | **H-01** (HIGH) | `0` (PASS) | `logs/poc_h01_trusted_epoch_anchor_seq_reset.log` |
| `poc_m01_guardian_halted_resurrection_on_0x0f_renumber.py` | **M-01** (MEDIUM) | `0` (PASS) | `logs/poc_m01_guardian_halted_resurrection_on_0x0f_renumber.log` |
| `poc_m02_release_rc_gate_regex_bypass.py` | **M-02** (MEDIUM) | `0` (PASS) | `logs/poc_m02_release_rc_gate_regex_bypass.log` |
| `poc_l01_low_discrepancies.py` | **L-01a & L-01b** (LOW) | `0` (PASS) | `logs/poc_l01_low_discrepancies.log` |

---

## Final Pre-RC1 Release Gate Checklist (`NO-GO` Until Closed)

Before tagging `v1.0.0-rc1` (and before freezing wire schemas for clean-room Go/Rust ports):

1. **[BLOCKER — Wire Schema + Verifier] Close `B-01`:** Require `issuer` on Mode 4 `cp_next_raw_hex` without `cp_prev` in `schemas/log.schema.json`, enforce `compute_log_id(...) == log_id`, resolve `issuer` at `h_cp`, and check `_log_seal_freeze_for_issuer` in `tools/seallink_verifier.py`.
2. **[BLOCKER — Verifier] Close `B-02`:** Delete the `else log_ctx.get("trusted_epoch_anchor")` fallback at `tools/seallink_verifier.py:10072` and remove redundant `trusted_epoch_anchor` keys from `rel_log_ctx`/`n_log_ctx` at `L10521, L10607`.
3. **[HIGH — Wire Schema + Verifier] Close `H-01`:** Add required `"seq": {"type": "integer", "minimum": 1, "maximum": 4096}` to `TrustedEpochAnchor` in `schemas/log.schema.json` and `SPEC-05 §6`, and enforce `rem == anchor["seq"]` in `_verify_0x14_utxo_chain:8766` and `p["seq"] == anchor["seq"]` on exact anchor hits (`L8988, L9482`).
4. **[MEDIUM — Verifier + Journal Schema] Close `M-01`:** Key `guardian_slot` durable closures strictly by immutable `(origin_id, outpoint)` in `_closure_subject_key:367-368`.
5. **[MEDIUM — Release CI] Close `M-02`:** Replace `.github/workflows/release.yml:69` allowlist with `if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$ ]]; then`.
6. **[LOW — Verifier + Spec] Close `L-01a` & `L-01b`:** Forward `origin_bundles_by_oid` at `tools/seallink_verifier.py:15557` and align `SPEC-05 §6` L154 prose with `schemas/log.schema.json:189`.
7. Add regression vectors for `B-01`, `B-02`, `H-01`, `M-01`, and `L-01a` to `vectors/security-conformance.json` and re-run `speclint.py` + `mutation_audit.py --vectors-only`.
