# Pre-Freeze Principal Protocol & Architecture Audit: SealLink `v1.0.0-draft.18`

- **Audit Target:** `https://github.com/relux-works/seallink-spec`
- **Base Commit:** `main` @ `4522c4baa63ca309034258e32f49db1fb4e2ef15` (tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee`)
- **Audit Branch:** `audit/draft18-cold-generalist`
- **Artifact Directory:** `audit-artifacts/draft18-cold-generalist/`
- **Execution Environment:** `/opt/homebrew/bin/python3.11` with `jsonschema 4.26.0` (Draft 2020-12 strict enforcement `enforce_schemas=True, require_jsonschema=True`), zero modifications to repository files.

---

## Executive Verdict: **NO-GO for `v1.0.0-rc1`**

SealLink `v1.0.0-draft.18` is **NOT ready to freeze as `v1.0.0-rc1`**.

While the repository has achieved impressive cryptographic hygiene, strong Witness Profile `W` construction, accurate Namecoin AuxPoW / difficulty-retarget consensus math, clean `FencedJournal` CAS chaining, and passing baseline CI checks (`tools/speclint.py --require-jsonschema` exits 0 with 0 errors), our cold-start unrestricted audit uncovered **5 BLOCKER**, **14 HIGH**, **7 MEDIUM**, and **1 consolidated LOW** findings — every behavioral finding independently reproduced with standalone runnable scripts (`poc_01`–`poc_11`, all exiting 0 under strict Draft 2020-12 `jsonschema` enforcement).

Freezing `v1.0.0-rc1` in its current state would lock in:
1. **Cross-verifier consensus split-brains** (`BLK-01`, `BLK-05c`), including permanent `0x0c` recovery-seal burn divergence and laundering of fabricated `0x13` bindings into autonomous `ADMIT`;
2. **Complete collapse of `0x14` transparency/denial log integrity after handover** (`BLK-02`, `BLK-04`), where a rogue operator can append a post-terminal zombie predecessor checkpoint onto a successor log's UTXO chain, wipe all revocations, admit revoked artifacts on hardened Gatekeepers, and remain **100% immune to all 3 watchtower fraud proof modes**;
3. **Permanent custody deadlocks** (`BLK-03`), allowing a compromised `B_1` keyholder or hostile former guardian (even after State-3 `0x10` lockout) to brick `0x0c` emergency recovery and emancipation forever with a single `0x15` `OP_RETURN` or custom P2WSH transfer;
4. **Live-chain permanent DoS & split-brain in the reference Tier-1 adapter** (`BLK-05`), bricking every honest `0x14` log at `seq >= 259` and allowing any unprivileged third party to permanently DoS any `P2A`-bearing seal/log or evict confirmed `0x13` targets via 64 global-mempool spam transactions;
5. **An unresolvable schema-vs-verifier contradiction in `schemas/log.schema.json`** (`BLK-04c`) plus an **irreversible on-chain wire-format truncation** (`HIGH-14`: `0x13` `b2_reg_vout` packed as `uint16_le` vs `Outpoint.vout: uint32`, trivially widenable to `82 B <= 83 B` pre-freeze and impossible post-freeze); and
6. **Severe CI / conformance blind spots** (`MED-01`, `MED-02`) that mask real surviving security mutants in `seallink_verifier.py` and break clean-room dual-implementation interoperability (`OQ-003`).

### Baseline CI / Tooling Verification
All baseline repository checks were executed first against unmodified commit `4522c4ba`:
- `/opt/homebrew/bin/python3.11 tools/speclint.py --require-jsonschema` → `PASS: 0 errors` ([speclint_baseline.log](speclint_baseline.log))
- `/opt/homebrew/bin/python3.11 tools/nc_rpc_adapter.py` → `PASS`
- `/opt/homebrew/bin/python3.11 conformance/traces-regtest/run_traces_regtest.py --self-check` → `PASS`
- `(cd conformance/traces-regtest && shasum -a 256 -c SHA256SUMS)` → `OK`
- `/opt/homebrew/bin/python3.11 tools/build_bundle.py --version "audit" --check` → `OK`
- `/opt/homebrew/bin/python3.11 tools/build_site.py --archive-tags auto --verify-signers ALLOWED_SIGNERS` → `PASS`
- `tools/mutation_audit.py --target all --mode all --list-sites` → `3499 sites`

---

## Summary Table of Confirmed Findings

| ID | Severity | Domain | One-Line Summary | PoC |
| --- | --- | --- | --- | --- |
| **BLK-01** | **BLOCKER** | Origin / `0x13` | Off-chain `active_binding_invalid` causes `0x13` consensus split-brain, `0x0c` recovery-seal burn divergence, & fabricated-`B_2` laundering | `poc_01` |
| **BLK-02** | **BLOCKER** | Logs / `0x14` | Post-terminal zombie `L1` checkpoint admitted on `L2`'s UTXO chain (immune to Fraud Modes 2/3/4) + `StateRecordInclusion` skips `pred_term.checkpoints_root` | `poc_05` |
| **BLK-03** | **BLOCKER** | Origin / `0x0c` | Compromised `B_1` keyholder or former guardian permanently bricks `0x0c` recovery & State-3 emancipation via `0x15` frame or custom P2WSH | `poc_09` |
| **BLK-04** | **BLOCKER** | Logs / `D18-DEC-3` | 4 interlocking stateful handover bugs: fraud escape past 64 hops, journal-gap deadlock, Mode-3 schema/verifier Catch-22, `rec_b_inclusion` failure | `poc_10` |
| **BLK-05** | **BLOCKER** | Adapter (`nc_rpc`) | Honest `0x14` log DoS at `seq=259`, unprivileged `P2A` permanent DoS, and unprivileged mempool `0x13` spam split-brain | `poc_09` |
| **HIGH-01** | **HIGH** | Guardianship | `D18-B07` `halt_pending` omits durable closure; evicted mempool / shallow halt resurrects guardian to `active` (`ADMIT`), violating `SL-ARCH-003` | `poc_02` |
| **HIGH-02** | **HIGH** | Ledger / Names | Tier-1 `_parse_update_value`, `resolve_role_policy`, & `_first_role_change_height` reject `OP_0` empty name values & registrar/seller updates | `poc_06`, `poc_11` |
| **HIGH-03** | **HIGH** | Wire / Crypto | Unhandled 4.3 KB `ValueError` crash DoS in `jcs_validate` + `bytes.fromhex` whitespace `IndexError` crash & 31 B sibling truncation | `poc_06` |
| **HIGH-04** | **HIGH** | Artifact Profile | `verify_artifact_ticket` Class-2 vs Class-1 `CHAIN_TIP_STALE` deadlock (`3601..5400s`), swallowed `CHAIN_MISMATCH`, cross-notary provisional `act:` veto | `poc_07` |
| **HIGH-05** | **HIGH** | WebAuthn / FIDO2 | `executor_cfg.expected_hosts` ignored across 5 entrypoints (`frozenset({exp_rp})`) — subdomains refused & apex phishing admitted | `poc_11` |
| **HIGH-06** | **HIGH** | Grants / Expiry | Pre-registration grant anchor (`a_h < h_firstupdate`) bypasses `SL-GRNT-004` `issuer_name_expiry_at_issuance` (`not_after_height = MAX_UINT53`) | `poc_11` |
| **HIGH-07** | **HIGH** | Journal / Recovery | Attended `recovery` fails to consume pre-fencing unsettled reservations — post-recovery `commit_result` refunds quota (`5 -> 0`) | `poc_11` |
| **HIGH-08** | **HIGH** | Contracts | `_verify_contract_and_framework` ignores `framework_assents`, framework `machine_clause_indices`, and framework `config_sha256` | `poc_11` |
| **HIGH-09** | **HIGH** | Federation | `verify_federation_disclosure` mutates journal (`evaluate_seal`) BEFORE grant signature auth AND fails open on `contract.config_sha256` | `poc_08`, `poc_11` |
| **HIGH-10** | **HIGH** | Logs / Reorg | Honest reorg/RBF at non-(power-of-2 + 1) `seq` wipes `checkpoints_peaks[]`, silently disabling incremental `checkpoints_root` fraud detection | `poc_08` |
| **HIGH-11** | **HIGH** | Migration | `_is_forbidden_export_item` secret-file path filter bypassed by `" ."` suffix + `verify_migration` mutates journal before refusing | `poc_08`, `poc_11` |
| **HIGH-12** | **HIGH** | Statements / Roles | `verify_statement` lacks monotonic `statement_heads` anti-rollback cache (`MANIFEST_ROLLBACK`) + durable `CRED_ISSUER_CLOSED` ignored | `poc_11` |
| **HIGH-13** | **HIGH** | Adapter (`nc_rpc`) | Partial `funding_prevouts` stub omits sibling change output in `pre_effect_recheck` -> false `CHAIN_TX_CONSTRUCTION` on valid Witness-W spends | `poc_09` |
| **HIGH-14** | **HIGH** | Wire Format (`0x13`) | Irreversible wire truncation: `0x13` packs `b2_reg_vout` as `uint16_le` vs `Outpoint.vout: uint32` (widening to `uint32_le` is `82 B <= 83 B`) | `poc_06` |
| **MED-01** | **MEDIUM** | CI / Conformance | `mutation_audit.py --mode logic` skips 79.4% of `If`-test `BoolOp`s (2 surviving security mutants); vacuous `D18-B12` check in `speclint.py` | `poc_03` |
| **MED-02** | **MEDIUM** | Schema / Runner | `LedgerBindingProfile` crash, `journal_cas_fence` ignoring all 8 inputs, `ConstraintPredicate.eq` LF gap, `NormalizedResourcePath` `"//"`, `RUNNERS.md` drift | `poc_04` |
| **MED-03** | **MEDIUM** | Scripts / P2WSH | `either_of_2(2-of-2, BranchKeySpec)` collides byte-for-byte with `arbiter_or_both` (`parse_p2wsh_owner_policy` misclassifies) | `poc_06` |
| **MED-04** | **MEDIUM** | Name Value / URIs | `nostr.relays` skips SSRF check; non-`"_"` `nostr.names` skips curve/disjointness; `validate_locator_uri` accepts `":foo"`/`"123:foo"`/`%2e%2e`; `HttpsUri` drift | `poc_06` |
| **MED-05** | **MEDIUM** | Contracts / Assent | `verify_assent` admits negative/zero lifetime under slack, ignores `_decision_now`, & ignores `contract_anchor_txid` | `poc_11` |
| **MED-06** | **MEDIUM** | Sessions / Verdicts | `verify_bearer_session` omits `executor_cfg["actions"]`; `record_closure` weakens unbounded `CRED_ISSUER_CLOSED`; `verify_verdict` skips IBD check | `poc_11` |
| **MED-07** | **MEDIUM** | Precedence / Spec | `admit_and_reserve` Step 3a, `commit_result` Pass 0 vs Pass 1, swallowed `JOURNAL_*` errors, & 4 Spec-vs-(Verifier+Vector) refusal contradictions | `poc_11` |
| **LOW-01** | **LOW** | Docs / ADRs / Site | Stale ADRs (`006`, `029`, `031`, `037`), `README`/`SPEC`/`RUNNERS.md` counts/clauses, hardcoded `live_actions_covered`, `build_site.py` MIME map | `poc_04` |

---

## BLOCKER Findings

### BLK-01: Consensus Split-Brain, `0x0c` Recovery-Seal Burn Divergence & Invalid-Binding Laundering in `D18-DEC-2` `0x13 VOLUNTARY_REBIND` Automaton
- **Locations:**
  - `spec/SPEC-04-origin-and-guardianship.md:231, 238, 240, 244, 250`
  - `tools/seallink_verifier.py:4528, 4538, 5559-5592, 5844-5904, 5979-5989`
- **Root Cause:**
  `D18-DEC-2` was designed so on-chain `0x13` state transitions are 100% blockchain-deterministic even when off-chain `B_2` JSON is withheld. However, BOTH `SPEC-04` and `seallink_verifier.py` compute `active_binding_invalid` strictly from whether an off-chain `B_2` preimage was supplied and validated (`L5847`, `L5886`), and then gate subsequent `B_2 -> B_3` `0x13` transitions in Phase 4 (`L5985`) on `and not active_binding_invalid`:
  - **Verifier A** (receives `[broken_B2, valid_B3]`): sets `active_binding_invalid = True` (`L5886`), rejects `B_2 -> B_3` at `L5985`, remains permanently at `(active_id = B_2, seq = 2, id/b2)`, and refuses `ORIGIN_BINDING_INVALID`.
  - **Verifier B** (receives `[valid_B3]` only — withholding `broken_B2`): leaves `active_binding_invalid = False` (`L5847`), clears `awaiting_activation` purely on-chain upon Step-3 `link.origin = origin_id` (`L5893-5904`), **accepts** `B_2 -> B_3` at `L5985`, skips `prev_binding_rb` checks because `prev_binding_rb is None` (`L4528, L4538`), resets `active_binding_invalid = False` (`L5882`), and returns **`ADMIT`** (`capacity = "autonomous"`, `binding.name = "id/b3"`, `seq = 3`).
  - Furthermore, `_validate_0x13_onchain` (`L5560-5579`) only checks that `tx13` spends *some* input matching `b2_spk_13` rather than verifying the `T_offer` `NAME_UPDATE` prevout and uninterrupted `B_2` owner policy (checked only when `B_2` JSON is present in `_validate_voluntary_rebind_tx`).
- **Impact:**
  1. **Consensus split-brain on identical `ChainView`:** Verifier A refuses `ORIGIN_BINDING_INVALID` at `id/b2 (seq=2)` while Verifier B admits `id/b3 (seq=3)`.
  2. **Permanent `0x0c` recovery-seal burn divergence:** A valid `0x0c` recovery targeting `B_3 (seq=4)` rescues Verifier B while permanently burning `recovery_seal` on Verifier A; conversely, a valid `0x0c` targeting `B_2 (seq=3)` rescues Verifier A while permanently burning `recovery_seal` on Verifier B.
  3. **Fabricated-`B_2` laundering:** Even when `cand_id_b2` is 32 bytes of random garbage with no `B_2` JSON ever existing and no `T_offer`, chaining `B_2 -> B_3` with valid `B_3` JSON launders the origin into full autonomous `ADMIT` on `id/b3`.
- **Reproduction:**
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_01_0x13_split_brain.py
  ```
  Observed output ([poc_01_0x13_split_brain.log](poc_01_0x13_split_brain.log)):
  - Case A: Verifier A (`[broken_B2, valid_B3]`) → `REFUSE ORIGIN_BINDING_INVALID`; Verifier B (`[valid_B3]`) → `ADMIT` (`id/b3, seq=3`).
  - Case B: `0x0c` targeting `B_3 (seq=4)` rescues Verifier B (`id/rec-b4`) while burning `recovery_seal` (`recovery_burned=True`) on Verifier A; `0x0c` targeting `B_2 (seq=3)` rescues Verifier A (`id/rec-b3`) while burning `recovery_seal` on Verifier B.
  - Case C: Fabricated garbage `cand_id_b2` chained to `B_3` → `ADMIT` (`id/b3, seq=3`).
- **Minimal Surgical Fix:**
  1. Move full on-chain `T_offer` (`NAME_UPDATE` input matching `b2_reg`) and uninterrupted `B_2` owner-policy continuity checks into `_validate_0x13_onchain` (zero off-chain dependency).
  2. Remove `and not active_binding_invalid` from Phase 4 `precond_ok` (`L5985`) and `SPEC-04 §6.1` so on-chain `(active_id, active_seq, active_reg, awaiting_activation)` is 100% identical across all verifiers regardless of off-chain JSON availability.
  3. Track a monotonic voluntary-chain taint (`voluntary_chain_missing` / `voluntary_chain_invalid`, cleared ONLY by a confirmed `0x0c` recovery promotion) so any missing or broken predecessor `B_k` in an uninterrupted `0x13` chain prevents `ADMIT` (`ORIGIN_STATUS_INCOMPLETE` / `ORIGIN_BINDING_INVALID`) even after subsequent `0x13` hops.

---

### BLK-02: `0x14` Handover Post-Terminal Zombie Checkpoint Admission, Total Fraud-Proof Immunity (Modes 2/3/4), and Cross-Handover `StateRecordInclusion` Ancestry Bypass
- **Locations:**
  - `spec/SPEC-05-contracts-and-credentials.md:160, 185, 194`
  - `tools/seallink_verifier.py:7689-7703` (`_verify_state_record_inclusion_height`), `7810-7921` (`_verify_0x14_utxo_chain`), `8866-8893` (`verify_log_fraud` Mode 4)
- **Root Cause:**
  1. **Cross-handover UTXO walk confusion (`L7870`):** Because a handover successor `L2` spends `L1_term:vout=1` as `L2.genesis_seal_outpoint`, every `0x14` transaction on `L2`'s chain links directly back through `L1_term` to `L1.genesis_seal_outpoint`. `_verify_0x14_utxo_chain` checks only `expected_action == "0x14"` and non-P2A `vout=1`, never verifying log boundaries. Thus a rogue operator can append a post-terminal zombie `L1` checkpoint `L1_zombie` (`log_id=L1, seq=4, terminal=False, denials_root=SMT_EMPTY_ROOT, checkpoints_root=00*32`) directly onto `L2`'s chain (spending `tx_L2_1:1`), and `_verify_0x14_utxo_chain` walks `tx_L2_1 -> tx_L1_2 -> tx_L1_1 -> gen_L1` and returns `True`!
  2. **Total immunity to ALL 3 fraud modes:**
     - **Mode 2 (`revocation_omission`) & Mode 3 (`illegal_reversion`)** require an RFC 9162 inclusion proof of `L1#1` in `L1_zombie.checkpoints_root` (`L8595, L8729`). Because `L1_zombie` commits a bogus `checkpoints_root = 00*32`, Modes 2 and 3 refuse `CHAIN_FRAME_INVALID`.
     - **Mode 4 (`invalid_checkpoint_chain`)** requires `cp_prev` to share `log_id == L1` (`L8870`) AND be directly spent by `cp_next.prev_log_outpoint` (`L8875`). Neither `cp_prev = L1#2` (not directly spent by `L1_zombie`) nor `cp_prev = L2#1` (`L2 != L1`) satisfies both checks — making it **mathematically impossible** to construct a valid `seallink-log-fraud/1` proof against `L1_zombie`!
  3. **Missing `checkpoints_proof` in `_verify_state_record_inclusion_height` (`L7689-7703`):** When `icp["log_id"] != tcp["log_id"]`, `L7702` blindly sets `anc_ok = icp["log_id"] in valid_lids` without verifying `checkpoints_proof` against `pred_cps_by_lid[icp["log_id"]]["payload"]["checkpoints_root"]` (unlike `_verify_log_tracked_item` `L9049-9077`). Consequently, if `L2` continues to `L2#3` spending `tx_L1_zombie:1`, `L1_zombie` (seq=4 > terminal `L1#2` seq=2, zero `checkpoints_proof`) is accepted as a valid `state_record_inclusion` for `L2#3`.
- **Impact:**
  - Any cold verifier — AND any stateful verifier that verified `L2#1` via `predecessor_chain=[L1#2]` (since `_authenticate_predecessor_chain` calls `is_head=False` and never persists `L1#2`) — returns **`ADMIT`** on `L1_zombie`, resurrecting terminated `L1` and erasing every prior revocation.
  - A **hardened Gatekeeper** pinned to `expected_log_id = L1` returns **`ADMIT`** on a **revoked** artifact via `L1_zombie`, and no watchtower can produce a fraud proof to close `L1`.
- **Reproduction:**
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_05_0x14_handover_zombie.py
  ```
  Observed output ([poc_05_0x14_handover_zombie.log](poc_05_0x14_handover_zombie.log)):
  - `A1. Cold verify_log_checkpoint(L1_zombie): verdict=ADMIT details.seq=4 terminal=False`
  - `A2a/b. Stateful verifier authenticated L2#1 via pred=[L1#2] (L1 in journal=False) -> verify_log_checkpoint(L1_zombie): verdict=ADMIT`
  - `A3. Hardened Gatekeeper pinned to L1 on REVOKED artifact X via L1_zombie: verdict=ADMIT`
  - `A4a..d. Fraud Modes 2, 3, 4(L1#2), 4(L2#1) -> ALL REFUSE CHAIN_FRAME_INVALID`
  - `B1. verify_release with R1_zombie (seq=4 > R1#2 terminal seq=2, NO checkpoints_proof) as state_record_inclusion: verdict=ADMIT`
- **Minimal Surgical Fix:**
  1. **Mode 4 cross-log / post-terminal fraud (Spec + Schema + Verifier):** Extend `SPEC-05 §6` Mode 4 (`invalid_checkpoint_chain`) and `schemas/log.schema.json` so that ANY confirmed `0x14` checkpoint `cp_next` claiming `log_id = L1` whose UTXO chain passes through a confirmed `cp_term` (`log_id = L1, terminal = true`) at ANY strictly earlier hop (`cp_next.seq > cp_term.seq`, authenticated by walking `cp_next.prev_log_outpoint` back to `(cp_term_txid, 1)` along `vout=1` `0x14` txs) — OR directly spending an `L2` checkpoint (`cp_prev.log_id != cp_next.log_id` where `cp_prev` is a handover descendant of `L1`) — is unconditional Mode 4 fraud closing `L1` (and optionally also closing `L2` if `L2` later spends `L1_zombie`). Even stronger: embed `log_id` (or `H(log_id || seq)`) in `0x14` or enforce that `0x14` UTXO walks refuse any intermediate checkpoint whose committed `log_id` differs, OR persist every authenticated terminal predecessor in `FencedJournal` (see `BLK-04`).
  2. **Fix `_verify_state_record_inclusion_height` (`L7689-7703`):** Resolve `anchor_target = pred_cps_by_lid[icp["log_id"]]` (or `journal.log_heads[icp["log_id"]]`) when `not same_log`, and require `icp["seq"] <= anchor_target["seq"]` with exact `icp_sid == at_sid` (when equal) or valid RFC 9162 `checkpoints_proof` into `anchor_target["checkpoints_root"]` (matching `_verify_log_tracked_item` `L9049-9077`).

---

### BLK-03: Custody Deadlock — Compromised `B_1` Keyholder or Former Guardian Permanently Bricks `0x0c` Recovery & State-3 Emancipation
- **Locations:**
  - `tools/seallink_verifier.py:5459-5496` (`_get_indexed_events`), `5732-5736` (`verify_origin_and_status`)
  - `tools/nc_rpc_adapter.py:1420` (`parse_p2wsh_owner_policy` returns `None` -> `unknown_unspent_spk`)
  - `spec/SPEC-02-ledger-and-names.md:249`; `spec/SPEC-04-origin-and-guardianship.md:187-218`
- **Root Cause:**
  `_get_indexed_events` records `uh` in `inc_hs` whenever ANY confirmed update on the active binding `B_1` either carries a reserved forward-only `0x15..0x1f` `OP_RETURN` (`L5488`) OR has `_owner_authorship_status == "unavailable"` (`L5464`, triggered when `B_1` is transferred to any custom non-SealLink P2WSH script such as `OP_1 OP_DROP <pk> OP_CHECKSIG` and spent once). In `verify_origin_and_status` at `L5735`, the automaton unconditionally aborts with `ORIGIN_STATUS_INCOMPLETE` (`if any(cur_h <= ih <= next_h_bound for ih in cur_inc_hs)`) **before** promoting a valid `0x0c` recovery to `B_2`.
- **Impact:**
  - **Bypasses State-3 `0x10` lockout (`D17-H05`):** After a ward reaches majority `T` or `seallink-capacity/1` confirms (State 3, where the former guardian is explicitly locked out from issuing `0x10` cancels), the hostile former guardian holding `B_1`'s owner key simply broadcasts a single `SIGHASH_ALL` update on `B_1` with a `0x15` `OP_RETURN` (or transfers `B_1` to a custom P2WSH), permanently bricking the subject's `0x0c` emancipation recovery forever.
  - **Defeats autonomous `dual_party_delayed` `0x0c` recovery:** An attacker who compromises `B_1`'s owner key — the exact threat model `0x0c` recovery is designed to rescue — can permanently brick recovery with one transaction.
- **Reproduction:**
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_09_custody_and_adapter_dos.py
  ```
  Observed output ([poc_09_custody_and_adapter_dos.log](poc_09_custody_and_adapter_dos.log)):
  - `1a. Baseline clean State-3 0x0c emancipation: err=None, capacity=autonomous, binding=id/adult1`
  - `1b. After former guardian puts reserved 0x15 frame on B_1 (h=749150, State 3): st=None, err=ORIGIN_STATUS_INCOMPLETE`
  - `1c. After former guardian transfers B_1 to custom P2WSH (unknown_unspent_spk): st=None, err=ORIGIN_STATUS_INCOMPLETE`
- **Minimal Surgical Fix:**
  1. In `verify_origin_and_status` (`L5732-5736`), do **NOT** abort on `cur_inc_hs` on `B_1` while a pending `0x0c` recovery can supersede `B_1` — instead evaluate `cur_inc_hs` ONLY on the final winning active binding (or when checking whether an active binding itself is valid at `eval_h` without being superseded).
  2. When checking for `0x10` cancellation during a pending `0x0c` window `[h_start, deadline - 1]`: in State 3 (where `0x10` is locked out), ignore `cur_inc_hs` completely (matching `D17-H05` `L5692-5710`); in States 1/2, ignore `0x15..0x1f` frames (which by `SPEC-02 §5.2` cannot be `0x10` cancels) and treat an `unknown_unspent_spk` update as a potential `0x10` cancel ONLY if that transaction carries an `SLNK` `0x10` `OP_RETURN` matching `pending_rec["cand_id"]` (since `0x10` cancels are explicitly visible on-chain in the transaction's `OP_RETURN`).

---

### BLK-04: `0x14` Unlimited Stateful Handover (`D18-DEC-3`) Broken — Fraud Escape, Permanent Journal-Gap Handover Deadlock, & Mode-3 Schema-vs-Verifier Catch-22
- **Locations:**
  - `schemas/log.schema.json:439, 464-466, 514`
  - `tools/seallink_verifier.py:7576-7589, 7623, 8149-8150, 8392, 8547, 8736-8742`
- **Root Cause (4 Interlocking Bugs):**
  1. **Fraud escape across unpersisted handover (`L8392`):** `verify_log_fraud` passes `journal=journal if pred_chain_f is None else None` to `_authenticate_predecessor_chain`. When `L_1..L_k` are in `journal.log_heads` and the operator hands over `L_k -> L_{k+1} -> L_{k+2}` before the verifier persists `L_{k+1}`, submitting `predecessor_chain=[L_{k+1}]` forces `journal=None` and fails `CHAIN_FRAME_INVALID`; manually persisting `L_{k+1}` (`is_head=True`) also fails `CHAIN_FRAME_INVALID` because `L_{k+1}:vout=1` is already spent (`L8149-8150`). Past `k >= 64` handovers, cold `predecessor_chain` (`maxItems: 64`) cannot reach `L_1`, rendering fraud in `L_{k+2}` permanently unprovable on stateful verifiers.
  2. **Permanent journal-gap handover deadlock (`L7623` + `L7576-7589`):** When `verify_log_checkpoint(L_3, predecessor_chain=[L_2], journal=j)` succeeds, Pass 2 (`L7623`) verifies `L_2` with `is_head=False`, **never persisting `L_2`** into `journal.log_heads`. When `L_3` later terminates and hands over to `L_4`, calling `verify_log_checkpoint(L_4, journal=j)` without `predecessor_chain` fails `CHAIN_FRAME_INVALID` because `L7576-7589` walks ALL ancestors in `journal.log_heads` and aborts on missing `L_2` — forcing callers to carry `L_2` forever until exceeding the 64-hop cold cap.
  3. **Mode 3 schema-vs-verifier Catch-22 (`schemas/log.schema.json:464-466` vs `seallink_verifier.py:8736-8742`):** When proving Mode 3 `illegal_reversion` from a journaled predecessor terminal `cp_a = L_1` into `cp_b = L_2` (omitting `predecessor_chain`), `schemas/log.schema.json:464-466` requires `checkpoints_proof` (`WIRE_MEMBER` if omitted), while `seallink_verifier.py:8736` forbids `"checkpoints_proof" in f_res` (`CHAIN_FRAME_INVALID` if supplied!).
  4. **`_resolve_rec_b_height` ignores `journal` (`L8547`):** Passes `journal=None` to `_verify_state_record_inclusion_height`, causing Mode 2/3 fraud proofs with `rec_b_inclusion` on stateful handover logs (without `predecessor_chain`) to fail `CHAIN_FRAME_INVALID` even though the identical proof succeeds with `predecessor_chain`.
- **Reproduction:**
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_10_0x14_stateful_handover_deadlock.py
  ```
  Observed output ([poc_10_0x14_stateful_handover_deadlock.log](poc_10_0x14_stateful_handover_deadlock.log)):
  - `1a/b. verify_log_fraud(L3_bad, pred=[L2], journal={L1}): REFUSE CHAIN_FRAME_INVALID; manual persist L2: REFUSE CHAIN_FRAME_INVALID`
  - `2a/b. Verified L3 via pred=[L2] + journal={L1}: L3 in journal=True, L2 in journal=False -> L4 without pred_chain: REFUSE CHAIN_FRAME_INVALID`
  - `3a/b. Mode 3 stateful omitting checkpoints_proof -> REFUSE WIRE_MEMBER; supplying checkpoints_proof -> REFUSE CHAIN_FRAME_INVALID`
  - `4a/b. Mode 3 + rec_b_inclusion WITH pred_chain -> ADMIT; STATEFUL (L1 in journal, no pred_chain) -> REFUSE CHAIN_FRAME_INVALID`
- **Minimal Surgical Fix:**
  1. Pass `journal=journal` unconditionally at `L8392` and `L8547`.
  2. In `_authenticate_predecessor_chain` Pass 2 (`L7617-7633`), persist each verified terminal predecessor hop into `journal.log_heads` when `journal is not None` and `is_head` (after full authentication succeeds) so no journal gap can ever form.
  3. Update `schemas/log.schema.json:464-466` so `checkpoints_proof` is optional whenever `predecessor_log_id` is present (enforced semantically in `verify_log_fraud` based on `cp_a.payload.log_id == log_id`).

---

### BLK-05: `ColdNamecoinObserver` (`tools/nc_rpc_adapter.py`) Live-Chain Permanent DoS & Mempool Consensus Split-Brain (3 Critical Bugs)
- **Locations:**
  - `tools/nc_rpc_adapter.py:342-344, 1002, 1560-1572, 1601-1602, 1706, 1788-1904`
  - `tools/seallink_verifier.py:5519-5521`
- **Root Cause:**
  1. **100% Permanent `CHAIN_UNHEALTHY` DoS on Every Honest `0x14` Log at `seq >= 259` (`L342-344, L1601-1602, L1788-1855`):** `_collect_wire_hints` enqueues `genesis_seal_outpoint` into `target_outpoints`. Step 4's generic spend BFS walks forward across `0x14` `vout=1` using `max_spend_hops = 257` instead of `max_log_chain_hops = 4096`. At `seq = 259`, `hop = 258 > 257`, `gettxout(tx_258, 1)` returns `None`, setting `utxo_rpc_failed = True` → `node_reachable = False` (`CHAIN_UNHEALTHY`).
  2. **Unprivileged Third-Party Permanent `CHAIN_UNHEALTHY` DoS via Anyone-Can-Spend `P2A` Outputs (`L1560-1572, L1002, L1796-1855`):** Although `L1560` excludes `P2A` (`51024e73`), `L1571` (`if spk_hex == p2a_hex or spk_hex in policies_by_spk: selected.add(n)`) unconditionally **re-adds every `P2A` output** to the tracked spend queue! Any unprivileged bystander or miner sweeping a `P2A` output `> 256` blocks after confirmation (or chaining 258 `P2A -> P2A` spends) triggers `SPENDER_SCAN_LIMIT_EXCEEDED` (`L1002`) → `utxo_rpc_failed = True` → permanent `node_reachable = False`.
  3. **Unprivileged Global-Mempool `0x13` Spam Causes Silent Consensus Split-Brain (`L1706, L1858-1904` + `seallink_verifier.py:5519-5521`):** `build_chain_view` puts ALL `getrawmempool` transactions into `collected_txs` (`L1706`). Step 4b (`L1861`) scans ALL of `collected_txs` (not just tracked name lineages) for 80 B `0x13` frames, sorts discovered target names alphabetically, and silently `break`s at `len(name_regs_view) >= max_hint_names` (`64`, `L1896`) **without setting `node_reachable = False`**. Broadcasting 64 unrelated mempool `0x13` txs pointing to names `"a/00".."a/63"` evicts `"id/victim-b2"` from `view["names"]` while keeping `node_reachable = True`, causing `Tier1Verifier._validate_0x13_onchain` (`L5519-5521`) to silently treat the victim's confirmed `0x13` rebind as inert and continue admitting superseded `B_1`.
- **Reproduction:**
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_09_custody_and_adapter_dos.py
  ```
  Observed output ([poc_09_custody_and_adapter_dos.log](poc_09_custody_and_adapter_dos.log)):
  - `2. Honest 0x14 log with seq=256: node_reachable=True; seq=259: node_reachable=False`
  - `3. Honest 0x14 EOL checkpoint whose P2A vout=1 was swept at +265 blocks: node_reachable=False`
  - `4a/b. Clean mempool: node_reachable=True, 'id/victim-b2' discovered=True; +64 mempool 0x13 spam txs: node_reachable=True, 'id/victim-b2' discovered=False`
- **Minimal Surgical Fix:**
  1. Remove `genesis_seal_outpoint` from the 257-hop forward seal queue (rely on Step 2b's 4096-hop backward `0x14` walk + head `vout=1` liveness check, or use `max_log_chain_hops` for `0x14` continuations).
  2. Delete `spk_hex == p2a_hex or` from `L1571`; never enqueue `P2A` (`51024e73`) outputs into Step 4's spend BFS.
  3. Restrict Step 4b `0x13` target discovery strictly to transactions belonging to `name_regs_view` update histories (never arbitrary global mempool transactions), and set `node_reachable = False` if `max_hint_names` is ever exceeded while resolving confirmed `0x13` targets.

---

## HIGH Findings

### HIGH-01: Guardian Mempool / Shallow Halt Resurrection (`D18-B07` `halt_pending` Violates `SL-ARCH-003` & `SPEC-04 §3.4`)
- **Locations:** `tools/seallink_verifier.py:6456-6503` vs `spec/SPEC-04-origin-and-guardianship.md:127`, `spec/SPEC-00-architecture.md:51` (`SL-ARCH-003`)
- **Root Cause:** `SPEC-04 §3.4:127` mandates: *"First observation in mempool permanently terminates that guardian's authority... only non-`vacant` burns or unconfirmed mempool halts record permanent outpoint closure."* Instead, `D18-B07` (`L6479-6488`) returns an undocumented `"halt_pending"` state with **0 journal closures**. When the mempool halt tx is evicted/dropped (or shallow block reorgs out), the halted guardian **resurrects to `state="active"`** on the same `FencedJournal` and gets **`ADMIT`** on ward `verify_statement`.
- **Reproduction:** `/opt/homebrew/bin/python3.11 audit-artifacts/draft18-cold-generalist/poc_02_guardian_mempool_resurrection.py` ([poc_02_guardian_mempool_resurrection.log](poc_02_guardian_mempool_resurrection.log)) — confirmed: mempool halt yields `halt_pending` with `0` closures, eviction resurrects guardian to `state="active"`, and ward `verify_statement` returns `ADMIT`.
- **Surgical Fix:** In `trace_slot` (`elif cur["state"] == "active"`), evaluate confirmed (`>= operator_min_depth`) lawful `active -> vacant` transitions FIRST (so confirmed lawful halts still cleanly advance to `vacant` for re-appointment even after a prior mempool closure), and immediately record a durable `guardian_slot` closure on `aop` upon first observation of any mempool or shallow halt.

### HIGH-02: Tier-1 `_parse_update_value`, `resolve_role_policy`, and `_first_role_change_height` Reject `OP_0` Empty Name Values & Non-Owner Registrar/Seller Updates
- **Locations:** `tools/seallink_verifier.py:2482-2485, 2775-2795, 2838, 2885-2912` vs `spec/SPEC-02-ledger-and-names.md:50`
- **Root Cause:** `SPEC-02 §2.1:50` mandates that an empty Namecoin value pushed as `OP_0` (`0x00`, 0 bytes) is equivalent to `{}`. `_parse_update_value` (`L2482-2485`) and mempool `resolve_role_policy` (`L2838`) pass `b""` directly to `sl.jcs_validate` and return `NAME_VALUE_INVALID`. Furthermore, `resolve_role_policy(..., recent_block_height=...)` (`L2775-2795`) and `_first_role_change_height` (`L2885-2912`) iterate over ALL updates from `updates[0]` without skipping non-owner-authored registrar `NAME_FIRSTUPDATE` or pre-transfer seller updates, causing valid registrar-funded names to fail with `NAME_VALUE_INVALID` and `_first_role_change_height` to return `None` (omitting `retired_before_height` on `NAME_ROLE_CHANGED` closures and permanently locking out rotated-back keys).
- **Reproduction:** `poc_06_wire_dos_and_op0.py` (Part 3, [log](poc_06_wire_dos_and_op0.log)) and `poc_11_fido2_grants_framework_journal.py` (Part 10d, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** In `_parse_update_value` and `L2838`, return `({}, None)` when `parsed["value"] == ""` (`OP_0`). In `resolve_role_policy` and `_first_role_change_height`, filter out non-owner-authored updates (`idx == 0 and not u.get("firstupdate_self_funded")` or `_owner_authorship_status != "yes"` or owner-policy transfers before current ownership) matching `resolve_name` `L2622-2637`.

### HIGH-03: Unhandled 4.3 KB Wire-Ingress Crash DoS (`jcs_validate`) & `bytes.fromhex` Whitespace Crash / Silent Hash Truncation
- **Locations:** `tools/seallink_ref.py:493` (`_sanitize_malformed_numbers_for_scan`), `3371` (`rfc9162_verify_inclusion`), `3541, 3569` (`smt_verify_proof`), `3791` (`verify_btc_merkle_branch`), `3925` (`verify_segwit_name_update_proof`), `4289` (`verify_namecoin_auxpow`)
- **Root Cause:**
  1. `_sanitize_malformed_numbers_for_scan` (`L493`) calls bare `json.loads(tok)` without `parse_int`, raising an unhandled `ValueError: Exceeds the limit (4300 digits)` on a 4,314-byte wire payload (`b'{"a":01,"b":' + b'1'*4301 + b'}'`) in both `jcs_validate()` and `Tier1Verifier.verify_wire_bytes()`.
  2. Python's `bytes.fromhex()` silently ignores ASCII whitespace. In 6 cryptographic verifiers that check `len(s) == 64` before `bytes.fromhex(s)` without `HEX64_RE.match(s)` or `len(b) == 32`: `"  " + "00"*31` causes an unhandled `IndexError` in `smt_verify_proof`, and `"  " + "aa"*31` is silently hashed as a **31-byte truncated sibling** returning `True` in `verify_btc_merkle_branch` and `rfc9162_verify_inclusion`.
- **Reproduction:** `poc_06_wire_dos_and_op0.py` (Parts 1 & 2, [log](poc_06_wire_dos_and_op0.log)).
- **Surgical Fix:** Pass `parse_int=lambda _s: 0, parse_float=lambda _s: 0.0` in `_sanitize_malformed_numbers_for_scan` `L493` (or validate token syntax with a strict regex instead of `json.loads`). Enforce `HEX64_RE.fullmatch(s)` (lowercase 64 hex chars, zero whitespace) at all 6 `bytes.fromhex` call sites.

### HIGH-04: `verify_artifact_ticket` Gatekeeper Bugs — Class-2 vs Class-1 `CHAIN_TIP_STALE` Deadlock, Swallowed `CHAIN_MISMATCH`, Cross-Notary Provisional `act:` Veto & `bootstrap_expires_at` Clock Bug
- **Locations:** `tools/seallink_verifier.py:7955, 8958-8968, 9139, 9220, 9227, 9243-9300, 9352-9357, 9475-9482, 9530-9538` vs `profiles/PROFILE-artifact-v1.md:27-42`
- **Root Cause:**
  1. **Class-2 vs Class-1 deadlock:** `verify_artifact_ticket` checks `check_chain_observation(chain, risk_class=2)` (`<= 5400s`, `L9220`), yet inner `verify_release` (`L9139`), `verify_log_checkpoint` (`L7955`), and `verify_notary_act` hardcode `risk_class=1` (`<= 3600s`) and the Gatekeeper swallows `CHAIN_TIP_STALE` into `TICKET_PROOF_INVALID` — making every tip aged `3601..5400s` fail with the wrong code!
  2. **Swallowed `CHAIN_MISMATCH`:** `L9353-9357`, `L9477-9482`, and `L9536-9538` fail to propagate `CHAIN_MISMATCH` (mapping it to `TICKET_PROOF_INVALID`), violating `PROFILE-artifact-v1.md:40`.
  3. **Cross-notary provisional `act:` veto & `LOG_COMPROMISED` bypass (`L9243-9300`):** Unlike `rel:` (fixed in `D18-M03` `L9281`), `trusted_present_act_ids` is a flat unkeyed set: Trusted Notary B can provisionally revoke Trusted Notary A's `act_id` (`ARTIFACT_POLICY_DENIED`), even when Notary B's log is already closed as `LOG_COMPROMISED` in `journal`!
  4. **`bootstrap_expires_at` (`L9227`):** Checks `chain.now` instead of closing-bracket `self._decision_now(chain)`.
- **Reproduction:** `poc_07_artifact_ticket_bugs.py` (Parts 1–4, [log](poc_07_artifact_ticket_bugs.log)).
- **Surgical Fix:** Pass `risk_class=2` (or `_skip_obs_check=True` once outer `check_chain_observation(risk_class=2)` passes) into inner calls; propagate `CHAIN_MISMATCH` and `CHAIN_TIP_STALE` verbatim per `PROFILE-artifact-v1.md:40`; key `trusted_present_act_ids` by `(notary_name, registration)` and reject provisional revocations from any `LOG_COMPROMISED` log; compare `bootstrap_expires_at` against `self._decision_now(chain)`.

### HIGH-05: FIDO2 `executor_cfg.expected_hosts` Ignored Across 5 Entrypoints — Subdomains Broken & Apex Phishing Admitted
- **Locations:** `tools/seallink_verifier.py:3920-3936, 4040` (`verify_owner_command`), `10390-10406, 10498, 10557` (`verify_statement`), `10851-10855` (`_verify_named_recipient_auth`), `10986-10993` (`admit_and_reserve`), `12498-12506` (`verify_session_open`) vs `spec/SPEC-06-grants-and-delegation.md §4 Step 5.5`, `SPEC-01 §4.1`, `vectors/RUNNERS.md:75, 166`
- **Root Cause:** All 5 sites hardcode `expected_hosts = frozenset({exp_rp})` instead of honoring `executor_cfg.get("expected_hosts")` (or accepting an explicit `expected_hosts` parameter). In addition, `L10987` and `L12499` inspect `s.get("alg") in sl.FIDO2_ALGS` on `signatures["sigs"][]` entries, which never carry `"alg"` (`"alg"` is on `signatures["policy"]`).
- **Impact:** Any multi-subdomain deployment using `rp_id = "example.com"` and `expected_hosts = ["mail.example.com"]` refuses legitimate `https://mail.example.com` assertions (`WIRE_SIGNATURE`) while admitting phished apex `https://example.com` assertions (`ADMIT`).
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Part 1, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Resolve `exp_hosts = frozenset(executor_cfg["expected_hosts"]) if executor_cfg.get("expected_hosts") else frozenset({exp_rp})` across all 5 entrypoints, add an optional `expected_hosts` parameter to `verify_owner_command` and `verify_statement`, and inspect `signatures.get("policy", {}).get("alg")` at `L10987`/`L12499`.

### HIGH-06: Pre-Registration Grant Anchor (`a_h < h_firstupdate`) Bypasses `SL-GRNT-004` `issuer_name_expiry_at_issuance`
- **Locations:** `tools/seallink_verifier.py:12834-12841` (`_verify_issuance_anchor_live`), `2786` (`resolve_role_policy`)
- **Root Cause:** `_verify_issuance_anchor_live` collects `iss_upd_at_a = [u["confirmed_height"] for u in updates if uh <= a_h]` and skips the `not_after_height <= max(iss_upd_at_a) + D` ceiling whenever `iss_upd_at_a` is empty (`if iss_upd_at_a and ...`). Meanwhile `resolve_role_policy` (`L2786`) has `if uh <= recent_block_height or not has_baseline:`, silently adopting `updates[0]` even when `updates[0].confirmed_height > recent_block_height`. Thus a grant anchored at `r_h < a_h < h_firstupdate` is admitted with `not_after_height = 9007199254740991` (`MAX_UINT53`), completely bypassing name expiry.
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Part 2, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Fail closed (`GRANT_WINDOW_CLOSED` / `CHAIN_RECENCY_INVALID`) whenever `iss_upd_at_a` is empty in `_verify_issuance_anchor_live` (`a_h < h_firstupdate`), and remove `or not has_baseline` at `L2786` (failing closed `NAME_HISTORY_UNAVAILABLE` / `NAME_ROLE_CHANGED` if no update exists at `<= recent_block_height`).

### HIGH-07: `FencedJournal` Attended Recovery Fails to Consume Pre-Fencing Unsettled Reservations — Post-Recovery Quota Refund & Double-Spend
- **Locations:** `tools/seallink_verifier.py:1301-1306` (`FencedJournal.append`), `12199-12345` (`commit_result`) vs `spec/SPEC-06-grants-and-delegation.md:209`
- **Root Cause:** `SPEC-06 §6` item 5 mandates that attended recovery *"conservatively treat all pre-fencing uncertain reservations as consumed."* `append("recovery", ...)` leaves `self.unsettled_reservations` intact. Once a `boundary` entry clears `recovery_boundary_cleared = True`, `commit_result` accepts a signed `outcome="refused", released="5"` receipt for a pre-fencing reservation and decrements `quotas_used` (`5 -> 0`), enabling post-recovery quota double-spend.
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Part 3, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Inside `FencedJournal.append` when `kind == "recovery"`, finalize every entry currently in `self.unsettled_reservations` into `self.terminal_invocations` (keeping its reserved quota permanently consumed and blocking any subsequent `commit_result` release/refund).

### HIGH-08: `_verify_contract_and_framework` Completely Ignores `framework_assents`, Framework `machine_clause_indices`, and Framework `config_sha256`
- **Locations:** `tools/seallink_verifier.py:11409-11446` vs `spec/SPEC-05-contracts-and-credentials.md §2.1-2.2`, `vectors/RUNNERS.md:73`
- **Root Cause:** When `contract.framework_id` is set, `_verify_contract_and_framework` checks only `fw_obj`'s seal, ID, nesting depth, and window. It never verifies `framework_assents`, never checks `framework_anchor_txid`, never validates `fw_obj.machine_clause_indices` / `framework_disclosed_clauses`, and never checks `fw_obj.config_sha256`.
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Part 6, [log](poc_11_fido2_grants_framework_journal.log)) — `admit_and_reserve` returns `ADMIT` with 0 `framework_assents`, undisclosed `machine_clause_indices=[0]`, and unmatched `config_sha256="88"*32`.
- **Surgical Fix:** Run the same assent verification (`verify_contract_assents` on `bundle.get("framework_assents")` + `framework_anchor_txid`) and `_verify_contract_disclosed_clauses` on `fw_obj` (using `bundle.get("framework_disclosed_clauses")`) before returning from `_verify_contract_and_framework`.

### HIGH-09: `verify_federation_disclosure` Unauthenticated Pre-Auth Journal Poisoning & Fail-Open `contract.config_sha256` Bypass
- **Locations:** `tools/seallink_verifier.py:13897-13901, 13931, 14012, 14101-14126` vs `spec/SPEC-05-contracts-and-credentials.md:36`, `spec/SPEC-07-services-and-portability.md:54`
- **Root Cause:**
  1. **Pre-auth journal poisoning (`L13897-13901`, `L13931`):** `evaluate_seal(..., journal=journal)` and `verify_origin_and_status(..., journal=journal)` run **before** `grant_env` signature authentication (`L13981`). Any unauthenticated attacker submitting a self-signed forged grant referencing any spent UTXO appends durable closures and advances the external CAS witness `pos`.
  2. **Fail-open `config_sha256` (`L14012`):** Sets `require_runtime_config = isinstance(policy.get("runtime_config_sha256"), str) or isinstance(policy.get("executor_cfg"), dict)`, skipping `contract.config_sha256` enforcement whenever policy omits both keys (`ADMIT` on unmatched `config_sha256="99"*32`).
- **Reproduction:** `poc_08_journal_migration_federation.py` (Part 2, [log](poc_08_journal_migration_federation.log)) and `poc_11_fido2_grants_framework_journal.py` (Part 5, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Verify `grant_env` issuer identity and signature (`L13905-13985`) strictly before any journal-writing call (`evaluate_seal` / `verify_origin_and_status`), pass `require_runtime_config=True` unconditionally at `L14012`, and persist `manifest-head` in Phase 2 only after `cmd_ok` (`L14119`) passes.

### HIGH-10: `verify_log_checkpoint` Wipes `checkpoints_peaks[]` on Honest Reorg/RBF at Non-(Power-of-2 + 1) `seq`
- **Locations:** `tools/seallink_verifier.py:8272-8291, 8189-8196`
- **Root Cause:** When an orphaned `ex_head` re-confirms honestly at the same `seq == ex_head["max_seq"]` with identical `checkpoint_state_id`, `computed_next_peaks` is `None`. For every `seq` where `seq - 1` is not a power of 2 (e.g., `seq = 4, 6, 7, 8, ...`), `L8291` overwrites `ex_head["checkpoints_peaks"]` with `[]`, silently disabling `L8190`'s incremental `checkpoints_root` fraud detection (`LOG_COMPROMISED`) on `seq + 1` and all following checkpoints until the next power of 2!
- **Reproduction:** `poc_08_journal_migration_federation.py` (Part 1, [log](poc_08_journal_migration_federation.log)) — honest reorg at `seq = 4` wipes `len(checkpoints_peaks): 2 -> 0`, and subsequent `seq = 5` with forged `checkpoints_root = "aa"*32` returns **`ADMIT`** instead of `LOG_COMPROMISED`.
- **Surgical Fix:** At `L8284-8291`, preserve `list(ex_head["checkpoints_peaks"])` whenever `ex_head is not None and p["seq"] == ex_head["max_seq"] and cp_state_id == ex_state_id and isinstance(ex_head.get("checkpoints_peaks"), list)`.

### HIGH-11: Secret-File Export Path Filter Bypass (`_is_forbidden_export_item`) & Pre-Auth Journal Mutation in `verify_migration`
- **Locations:** `tools/seallink_verifier.py:82-95, 13488-13509, 13538, 13562-13566, 13631, 13697-13698, 13754-13811`
- **Root Cause:**
  1. `_is_forbidden_export_item` (`L83-86`) runs `s.strip()` before `s.rstrip(".").lower()`, without re-stripping whitespace exposed after removing trailing dots, and checks `s == ".."` before stripping dots/spaces. Paths like `'secrets ./wallet.dat'`, `'keys . /dkim.txt'`, `'.seallink ./seed.bin'`, `'mail/tls.pem .'`, `'mail/.env .'`, `'mail/dkim.key .'`, and `'mail/.. ./a'` all return `False` (allowed into migration export!).
  2. `verify_migration(mode="activate")` commits `source_executor`'s `manifest-head` (`L13563`) and `holder`'s `manifest-head` (`L13764`) into the destination journal BEFORE verifying `inventory_sha256`, `fencing_statement`, `holder_assent`, and `dest_accept_stmt` (mutating destination `journal.pos` on refused calls). Additionally, `mode="stage"` passes `journal` (instead of `None`) at `L13538`, `L13697-13698` uses `chain.now` and omits the 72h TTL check on `holder_assent`, and `L13754-13811` swallows specific errors into `SERVICE_MIGRATION_INVALID`.
- **Reproduction:** `poc_08_journal_migration_federation.py` (Part 3, [log](poc_08_journal_migration_federation.log)) and `poc_11_fido2_grants_framework_journal.py` (Part 4, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Normalize each segment in `_is_forbidden_export_item` with `s.rstrip(". \t").strip().lower()` in a loop (and check `..` after stripping); defer all `_commit_manifest_head` calls in `verify_migration` until after Proof (d) succeeds; pass `None if mode == "stage" else journal` at `L13538`; check `holder_assent` 72h TTL against `self._decision_now(chain)`.

### HIGH-12: `verify_statement` Missing Monotonic `statement_heads` Anti-Rollback Cache (`MANIFEST_ROLLBACK`) & Durable `CRED_ISSUER_CLOSED` Role Closures Ignored
- **Locations:** `tools/seallink_verifier.py:7012` (`verify_assent`), `10272` (`verify_termination`), `10390-10630` (`verify_statement`) vs `spec/SPEC-03-identity-and-custody.md:102`, `vectors/RUNNERS.md:70, 121`
- **Root Cause:**
  1. Neither `FencedJournal` nor `verify_statement` persists `(seq, statement_content_addr)` per `(issuer.name, issuer.registration, statement_kind, subject_scope_key)`: `seq=2 -> seq=1 (rollback) -> conflicting seq=2` all return `ADMIT` with 0 journal writes instead of `MANIFEST_ROLLBACK`.
  2. `verify_assent`, `verify_statement`, and `verify_termination` check live `_is_policy_compromised_at` only — completely ignoring durable `CRED_ISSUER_CLOSED` role closures already recorded in `journal` (allowing reorged-out `0x0b` compromised keys to be re-accepted).
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Parts 7 & 8, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Add a `statement-head` journal entry / materialized `statement_heads` index enforcing monotonic `seq` and identical content on same `seq` (`MANIFEST_ROLLBACK`). Consult `journal.lookup_closure(role_subj, cause="CRED_ISSUER_CLOSED")` (and persist newly observed `0x0b` closures) in `verify_assent`, `verify_statement`, and `verify_termination`.

### HIGH-13: `nc_rpc_adapter.py` Partial `funding_prevouts` Stub Causes False `CHAIN_TX_CONSTRUCTION` in `pre_effect_recheck`
- **Locations:** `tools/nc_rpc_adapter.py:1041-1079, 1905-1920, 2123-2211`
- **Root Cause:** `build_chain_view` stores a partial stub `txs[tx_fund]["outputs"] = {"0": ...}` containing only the single referenced vout. When `pre_effect_recheck` discovers a new Witness-W spend consuming both the seal and wallet change `(tx_fund, 1)`, `tx_fund` is already in `known_txids`, so `_txd_to_view` skips fetching `prevout_script_pubkey_hex` for `(tx_fund, 1)`, causing `Tier1Verifier._tx_satisfies_witness_w` to return `False` (`CHAIN_TX_CONSTRUCTION`) on a valid Witness-W spend.
- **Reproduction:** `poc_09_custody_and_adapter_dos.py` (Part 5, [log](poc_09_custody_and_adapter_dos.log)).
- **Surgical Fix:** Populate all outputs on `funding_prevouts` stubs (or check whether `(prev_txid, str(prev_vout))` actually exists in `fresh["txs"][prev_txid]["outputs"]` before skipping `prevout_script_pubkey_hex` resolution).

### HIGH-14: Irreversible Pre-Freeze Wire-Format Truncation — `0x13 VOLUNTARY_REBIND` Encodes `b2_reg_vout` as `uint16_le` vs `Outpoint.vout: uint32`
- **Locations:** `spec/SPEC-02-ledger-and-names.md:220-226`, `tools/seallink_ref.py:2534, 2541, 2556, 2575, 2578`, `schemas/common.schema.json:62-66`
- **Root Cause:** Every `Outpoint.vout` across SealLink is `uint32` (`0..4294967295`), and a 1 MB Namecoin block can consensus-validly mine a transaction with `> 65535` outputs (up to ~111,000 minimum-size outputs), yet `0x13 VOLUNTARY_REBIND` packs `b2_reg_vout` as `uint16_le` (`<HI`, max `65535`). Widening `b2_reg_vout` to `uint32_le` (`<II`) produces a 74-byte payload (still direct push `0x4a <= 75 B`) and an **82-byte script** — still `<= 83 B` (`MAX_OP_RETURN_RELAY`)!
- **Impact:** Irreversible on-chain wire-format mismatch once `v1.0.0` freezes, with zero size penalty to fix now (`80 B -> 82 B <= 83 B`).
- **Reproduction:** `poc_06_wire_dos_and_op0.py` (Part 4, [log](poc_06_wire_dos_and_op0.log)).
- **Surgical Fix:** Widen `b2_reg_vout_le16` → `b2_reg_vout_le32` (`N = 74`, push `0x4a`, total 82 B `<= 83 B`) in `SPEC-02 §5.2`, `registry/opreturn-actions.json`, `seallink_ref.py` (`encode_opreturn` / `decode_opreturn` max length `82` / `83`), and regenerate `0x13` vectors before freezing `v1.0.0-rc1`.

---

## MEDIUM Findings

### MED-01: CI / Conformance Tooling False Assurances (`mutation_audit.py` Logic Blind Spot & Vacuous `speclint.py` `D18-B12` Lint)
- **Locations:** `tools/mutation_audit.py:107-140, 195`; `tools/speclint.py:1587-1592, 1713`; `conformance/traces-regtest/run_traces_regtest.py:6007-6010`
- **Root Cause:**
  1. `_is_null_or_type_guard` classifies ALL `in`/`not in` comparisons and `_is_short_circuit_guard_operand` classifies ALL bare `Name`/`Attribute`/`Subscript` LHS operands as short-circuit guards, silently skipping **79.4% (`656/826`)** of pre-`self_test` `If`-test `BoolOp`s in `seallink_verifier.py`. Two real security-critical mutants omitted by `mutation_audit.py --mode logic` **survive the entire `tools/speclint.py --require-jsonschema` suite (`PASS: 0 errors`)**:
     - `seallink_verifier.py:2123`: `if self.require_observation_bracket or c.get("observation_bracket") is not None:` (`or -> and`)
     - `seallink_verifier.py:10494`: `if expected_policy.get("alg") in sl.FIDO2_ALGS or sig_pol.get("alg") in sl.FIDO2_ALGS:` (`or -> and`)
  2. `tools/speclint.py:1587-1592` (`D18-B12` closed-inputs check) filters `if def_k.endswith("Inputs")` across `schemas/runner-contract.schema.json#/$defs` where **0 of 27** `$defs` end with `"Inputs"` (100% vacuous; `runner-contract.schema.json` retains 123 untyped `{"type": "object"}` subschemas contradicting `ADR-037:29`).
  3. `tools/speclint.py:1713` omits `vectors/RUNNERS.md` from version checks (leaving stale `v1.0.0-draft.17`), and `run_traces_regtest.py:6007-6010` emits a hardcoded literal `live_actions_covered` set rather than recording executed actions dynamically.
- **Reproduction:** `poc_03_mutation_audit_blindspot.py` ([log](poc_03_mutation_audit_blindspot.log)).
- **Surgical Fix:** Restrict `_is_short_circuit_guard_operand` to actual null/type guards (`isinstance`/`is None`/`is not None`), add negative tests covering `L2123` and `L10494`, fix `speclint.py:1587` to inspect `allOf` `then.properties.inputs` directly, include `vectors/RUNNERS.md` in version lint, and compute `live_actions_covered` dynamically in `run_traces_regtest.py`.

### MED-02: Schema, Registry, Runner Contract, and Clean-Room Interop Drift (`SL-ARCH-010`, Blocks `OQ-003`)
- **Locations:** `spec/SPEC-02-ledger-and-names.md:38,48-49`; `tools/seallink_verifier.py:1356-1364`; `tools/build_security_suite.py:48,1269-1294`; `schemas/runner-contract.schema.json:852-863,1429-1444,3857-3884`; `schemas/common.schema.json:765`; `schemas/profile-agent.schema.json:10`; `schemas/invocation.schema.json:97-107`; `registry/locator-schemes.json:8,56,58`; `vectors/RUNNERS.md:1,3,15,59,204`
- **Confirmed Defects (6/6 reproduced):**
  1. `LedgerBindingProfile` field drift: `SPEC-02` defines `supports_namecoin_tier2_spv` + `max_name_history_entries`; `seallink_verifier.py` defines `supports_namecoin_spv` and omits `max_name_history_entries`; `runner-contract.schema.json` accepts BOTH, causing `build_security_suite.py:48` to crash with `TypeError` on `SPEC-02`'s own field names.
  2. `journal_cas_fence` runner declares 8 optional inputs in `RUNNERS.md:204` and `runner-contract.schema.json`, while `build_security_suite.py:1269-1294` ignores all 8 and runs a hardcoded 2-replica test using only `journal_id`.
  3. `ConstraintPredicate.eq` (`common.schema.json:765`) omits `not: {pattern: "\n"}` and `maxLength` (asymmetric with `in`/`not_in`/`prefix`/`suffix`, violating `SL-WIRE-005`).
  4. `NormalizedResourcePath` (`profile-agent.schema.json:10`) accepts `"//"`.
  5. `Receipt` (`invocation.schema.json:97-107`) omits `outcome == "uncertain" => settlements[].released == "0"` (asymmetric with `JournalEntry:633-646`).
  6. `registry/locator-schemes.json:56` sets `ipfs.authority_forbids_userinfo: false` contradicting `:8` and `:58`.
- **Reproduction:** `poc_04_schema_and_runner_drift.py` ([log](poc_04_schema_and_runner_drift.log)).
- **Surgical Fix:** Unify `LedgerBindingProfile` to `SPEC-02`'s names across code and schema, wire `journal_cas_fence` inputs cleanly (or narrow its schema to `journal_id`), tighten the 4 schemas/registries above, and sync `vectors/RUNNERS.md` (`v1.0.0-draft.18`, 43 runners, exact JSON input keys).

### MED-03: `either_of_2(2-of-2, BranchKeySpec)` Byte-for-Byte WitnessScript Collision with `arbiter_or_both`
- **Locations:** `tools/seallink_ref.py:2174-2222, 2283-2313`; `tools/nc_rpc_adapter.py:1420`
- **Root Cause:** `either_of_2` with `a = {"m": 2, "pks": [p0, p1]}` and `b = BranchKeySpec` compiles to the exact same 145-byte `OP_IF OP_2 <p0> <p1> OP_2 OP_CHECKMULTISIG OP_ELSE <b_clause> OP_ENDIF` script as `arbiter_or_both(a=p0, b=p1, arbiter=b)`. `parse_p2wsh_owner_policy` checks `arbiter_or_both` first and misclassifies the `either_of_2` policy as `arbiter_or_both` on-chain.
- **Reproduction:** `poc_06_wire_dos_and_op0.py` (Part 5, [log](poc_06_wire_dos_and_op0.log)).
- **Surgical Fix:** Document canonical spelling preference in `SPEC-02 §3.1` (forbid `either_of_2` when `a` is a `2-of-2` `BranchKeySpec` — use `arbiter_or_both` — OR distinguish witnessScript encoding pre-freeze).

### MED-04: `name-value` `nostr.relays` Skips SSRF Checks, Non-`"_"` `nostr.names` Skips Curve/Disjointness, & `validate_locator_uri` / `HttpsUri` Validation Drift
- **Locations:** `tools/seallink_verifier.py:2457-2494`; `tools/seallink_ref.py:4415-4608`; `schemas/common.schema.json:209-224`
- **Root Cause:**
  1. `_parse_update_value` never calls `sl.validate_relay_uri` on `nostr.relays`, admitting SSRF private-IP relays (`wss://169.254.169.254/latest`, `wss://127.0.0.1/relay`), and `_check_name_value_disjointness` only checks `nostr.names["_"]`, allowing non-`"_"` entries to reuse `owner_policy` keys or carry off-curve x-coords.
  2. `validate_locator_uri` accepts RFC 3986-invalid schemes (`":foo"`, `"123:foo"`), accepts `%2e%2e` traversal in `seallink://`, treats uppercase schemes inconsistently (`HTTPS://` accepted, `BLOSSOM://` rejected), and allows deprecated RFC 7526 6to4 anycast `192.88.99.1`.
  3. `schemas/common.schema.json:213` `HttpsUri` rejects `"https://example.com?foo=bar"` while `validate_https_uri` accepts it.
- **Reproduction:** `poc_06_wire_dos_and_op0.py` (Part 6, [log](poc_06_wire_dos_and_op0.log)).
- **Surgical Fix:** Validate all `nostr.relays` with `sl.validate_relay_uri` and all `nostr.names` values in `_check_name_value_disjointness`; enforce strict lowercase RFC 3986 scheme regex `^[a-z][a-z0-9+.-]{1,15}$`, reject `%` in `seallink://`, add `192.88.99.0/24` to `registry/locator-schemes.json`, and align `HttpsUri` schema and `validate_https_uri`.

### MED-05: `verify_assent` Negative/Zero Lifetime Under Slack, Ignored `_decision_now`, and Ignored `contract_anchor_txid`
- **Locations:** `tools/seallink_verifier.py:6863, 6895-6902, 7034, 7071` vs `spec/SPEC-05-contracts-and-credentials.md:46, 53`
- **Root Cause:** `verify_assent` omits `ap["expires_at"] <= ap["issued_at"]` (admitting negative `-3000s` and zero `0s` lifetimes under `block_time_lag_slack_seconds = 7200`), evaluates live assents against `chain.now` instead of `self._decision_now(chain)`, and ignores `contract_anchor_txid` (falling back to `chain.now` when `anchor_height` is set and `anchor_time is None`).
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Part 9, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Add `ap["expires_at"] <= ap["issued_at"]` rejection, use `self._decision_now(chain)` for live assents, verify `contract_anchor_txid` (`0x07`) when supplied, and fail closed `CHAIN_FRAME_INVALID` if `anchor_height is not None and anchor_time is None`.

### MED-06: `verify_bearer_session` Missing `actions` Check, `record_closure` Unbounded-Cutoff Weakening, & `verify_verdict` Missing IBD Check
- **Locations:** `tools/seallink_verifier.py:1058-1062, 1166-1167, 9980-9983, 13215-13310`
- **Root Cause:**
  1. `verify_bearer_session` never enforces `executor_cfg["actions"]` (disabling an action does not stop active bearer sessions).
  2. `FencedJournal.record_closure` (`L1061`) & `append` (`L1166`) allow a finite `cutoff_height` (`500`) to overwrite an unbounded `CRED_ISSUER_CLOSED` (`cutoff_height=None`).
  3. `verify_verdict` (`L9980-9983`) skips `check_chain_observation` whenever `anchor_txid is None`, admitting verdicts while `in_ibd=True`.
- **Reproduction:** `poc_11_fido2_grants_framework_journal.py` (Parts 10a, 10b, 10c, [log](poc_11_fido2_grants_framework_journal.log)).
- **Surgical Fix:** Enforce `executor_cfg["actions"]` in `verify_bearer_session`; add `if old_hc is None: return None` at `L1061` (and preserve the stricter cutoff in `append`); run `check_chain_observation(chain, risk_class=1)` unconditionally in `verify_verdict`.

### MED-07: Refusal-Order Precedence Defects & Spec-vs-(Verifier+Vector) Refusal Contradictions
- **Locations:** `tools/seallink_verifier.py:3379-3380, 3942-3962, 7079-7090, 10422-10427, 10585, 10923-10959, 11583-11585, 11921-11922, 12278-12292, 12457-12481, 12742-12744, 13226-13227, 13488-13509`
- **Confirmed Defects:**
  - `commit_result` checks unknown `actual_quota_usage` keys in Pass 2 (`L12290`) after Pass 1 `QUOTA_EXCEEDED` instead of Pass 0 `WIRE_MEMBER` (`SPEC-06 §2.2`, reproduced in `poc_11` Part 10e).
  - `admit_and_reserve` Step 3a omits `(network, genesis)` `CHAIN_MISMATCH` checks on presented `contract`/`framework_contract`/`manifests` and checks `leaf_gid not in grants_by_id` (`WIRE_MEMBER`) before `"issuer" not in root_gp` (`GRANT_NOT_DELEGABLE`).
  - Swallowed `JOURNAL_*`/`CHAIN_*` errors in depth-2 `required_act` (`L11921-11922`), `member_class` (`L11976-12012`), `_validate_session_contract_env` (`L12742-12744`), and `verify_contract_assents` (`L7079-7090`).
  - 4 Spec-vs-(Verifier+Vector) contradictions requiring explicit pre-freeze resolution:
    1. `machine_terms.config_sha256 != contract.config_sha256`: code/vector = `CONTRACT_TERMS_MISMATCH` vs `SPEC-05:36` = `CONTRACT_CONFIG_MISMATCH`.
    2. Missing `service.receipt_key` on `migration-*` statement: code/vector = `WIRE_SIGNATURE` vs `SPEC-03:116-117` = `SERVICE_MIGRATION_INVALID`.
    3. Omitted `executor_cfg` in `verify_bearer_session`: code/vector = `GRANT_EXECUTOR_MISMATCH` vs `SPEC-06:183` = `SESSION_INVALID`.
    4. Set-head mismatch in `verify_set_entry`: code/vector = `MANIFEST_MISMATCH` vs `SPEC-03:87` = `AUTH_KEY_UNPINNED` / `DEVICE_UNAUTHORIZED`.
- **Surgical Fix:** Reconcile each precedence order and refusal code between prose, reference verifier, and conformance vectors so clean-room implementations match 100%.

---

## LOW Findings

### LOW-01: Normative Prose, ADR, & Release-Site Documentation Drift (`SL-ARCH-010`)
- **Locations:**
  - `decisions/ADR-006.md:29` (`CHAIN_FRAME_INVALID` vs `ORIGIN_STATUS_INCOMPLETE` for reserved `0x15..0x1f`)
  - `decisions/ADR-029.md:18, 31, 37` (obsolete stop-coin semantics)
  - `decisions/ADR-031.md:29` (obsolete `JournalEntry` quota serialization)
  - `decisions/ADR-037.md:29, 36`, `CONFORMANCE.md:65`, `OPEN-QUESTIONS.md:21` (claim `Traces 01–08` while 9 traces exist; `ADR-037` claims zero untyped objects while `runner-contract.schema.json` has 123)
  - `README.md:48` (claims 4-mode `log-fraud/1` vs actual 3-mode)
  - `spec/SPEC-05-contracts-and-credentials.md:194` (retains removed Mode 4 `(4b)` clause), `spec/SPEC-02-ledger-and-names.md:237` (table omits `80B` for `0x13`), `spec/SPEC-01-wire-and-crypto.md:74` (`RpIdStr` prose vs regex), `spec/SPEC-00-architecture.md:125`, `spec/SPEC-03-identity-and-custody.md:95, 168, 196`
  - `tools/speclint.py:16, 265, 593` (stale `89/89` and `40/40` comments), `tools/build_site.py:1543-1550` (omits `chainview.schema.json` from JSON `Content-Type` header rules)
- **Surgical Fix:** Synchronize the listed prose/ADR/header entries with the active schemas, registries, and traces before tagging `v1.0.0-rc1`.

---

## Clean / Verified Domains

The following domains were thoroughly audited (code, specs, schemas, registries, and tooling) and verified **sound** with no pre-freeze defects:

1. **Core Cryptographic Primitives (`tools/seallink_ref.py`):** BIP-340 Schnorr, strict low-S NIST P-256 ECDSA, RFC 8032 canonical non-small-order Ed25519, RFC 7748 canonical X25519 low-order rejection, SSH-Ed25519 (`SSHSIG`), and BIP-340 tagged domain separation across all object/Merkle/SMT/journal tags.
2. **Witness Profile `W` (`_tx_satisfies_witness_w`):** Strict native SegWit v0 prevout binding (`HASH160`/`SHA256`), empty `scriptSig`, canonical BIP-66 DER + `0x01` `SIGHASH_ALL`, and non-signature witness-stack restriction verified sound.
3. **Tier-2 SPV AuxPoW & Namecoin `nc28.0` Retarget Math (`SPEC-02`, `PROFILE-artifact-v1`, `seallink_ref.py`):** 64-byte leaf forgery guard, `CVE-2012-2459` odd-position duplicate rejection, BIP-141 witness commitment + wtxid tree binding, BIP-143 CompactSize `scriptCode`, high-S historical acceptance, recursive AuxPoW ban (`!parentBlock.IsAuxpow()`), `fStrictChainId`, `MTP(min(11, h))`, mandatory non-regtest `trusted_checkpoint`, and Page-1 pre-registration header bridging (`schemas/profile-artifact.schema.json:160-183`).
4. **`FencedJournal` Cryptographic Chain & CAS Fencing:** Symmetric paired `init`/`step` tags (`seallink-journal-init/1` & `seallink-journal-step/1`), write-ahead `_staged_entry` + atomic external CAS advance, and `replay_persisted_entries` default `require_witness=True` + mandatory `(network, genesis)` `chain_scope` + non-overwriting `session_token_map`.
5. **Manifest Monotonicity & `removed_sets` Across Reorgs:** `removed_sets` monotonic enforcement executes even when `prev_active` is `False` (`seallink_verifier.py:3536-3539`) and preserves prior `removed_sets` (`L3449-3453`).
6. **`commit_result` Core Conservation & `single_use`:** Step 9b.1 (`L1799`) enforces `reserved == settled + released` (`WIRE_INTEGER`), idempotent zero-write retries on terminal and uncertain receipts, and single-recording `single_use_consumed`.
7. **Core Grants & Quotas Accounting:** Acyclic `0x11` single-use attribution, depth-2 R8.5 whole-parent budget + direct delegating-root `root_cap - pool_max` deduction, R8.6 disjointness, Pass-1 `QUOTA_CLOCK_REGRESSION` before `QUOTA_EXCEEDED`, `station_slot_bindings`/`mailbox_bindings` full `NamePin` binding, and `arbiter_or_both` `both_together` witness check.
8. **`verify_auth_challenge` & `verify_auth_upgrade` (`L3564-3915`):** Proper `purpose`, `audience`, `channel_binding`, `expected_rp_id`, `expected_origin_hosts`, replay nonce checking, and post-auth `_commit_manifest_head`.
9. **Observation Bracket & `nc_rpc_adapter` Core Hygiene:** `check_chain_observation` bracket consistency, peer disagreement veto, monotonic clock watermark, linear tip-advance cache invalidation (`_sample_tip`), transactional watermark/first-sight disk persistence, and chained `M1 -> M2` mempool witness recovery.
10. **Release & Site Supply-Chain Pipeline (`.github/workflows/{ci,release,deploy-site}.yml`, `build_bundle.py`, `build_site.py`):** Clean SHA-pinned actions, detached SSH tag verification (`ALLOWED_SIGNERS`), reproducible tarball generation, verified CSP hash (`MguIPR6qNR8D3B+eAlK+bIRTZe8t3wkOY4B/56Me9FU=` = `sha256("window.print()")`), and genuine 19/19 `OP_RETURN` action coverage across Traces 01–09 in `run_traces_regtest.py`.

---

## Complete Reproducibility Index

Every PoC script below lives under `audit-artifacts/draft18-cold-generalist/`, executes standalone against unmodified commit `4522c4ba` with `/opt/homebrew/bin/python3.11`, and exits `0`:

| Script | Saved Output Log | Findings Covered |
| --- | --- | --- |
| [`poc_01_0x13_split_brain.py`](poc_01_0x13_split_brain.py) | [`poc_01_0x13_split_brain.log`](poc_01_0x13_split_brain.log) | `BLK-01` |
| [`poc_02_guardian_mempool_resurrection.py`](poc_02_guardian_mempool_resurrection.py) | [`poc_02_guardian_mempool_resurrection.log`](poc_02_guardian_mempool_resurrection.log) | `HIGH-01` |
| [`poc_03_mutation_audit_blindspot.py`](poc_03_mutation_audit_blindspot.py) | [`poc_03_mutation_audit_blindspot.log`](poc_03_mutation_audit_blindspot.log) | `MED-01` |
| [`poc_04_schema_and_runner_drift.py`](poc_04_schema_and_runner_drift.py) | [`poc_04_schema_and_runner_drift.log`](poc_04_schema_and_runner_drift.log) | `MED-02`, `LOW-01` |
| [`poc_05_0x14_handover_zombie.py`](poc_05_0x14_handover_zombie.py) | [`poc_05_0x14_handover_zombie.log`](poc_05_0x14_handover_zombie.log) | `BLK-02` |
| [`poc_06_wire_dos_and_op0.py`](poc_06_wire_dos_and_op0.py) | [`poc_06_wire_dos_and_op0.log`](poc_06_wire_dos_and_op0.log) | `HIGH-02`, `HIGH-03`, `HIGH-14`, `MED-03`, `MED-04` |
| [`poc_07_artifact_ticket_bugs.py`](poc_07_artifact_ticket_bugs.py) | [`poc_07_artifact_ticket_bugs.log`](poc_07_artifact_ticket_bugs.log) | `HIGH-04` |
| [`poc_08_journal_migration_federation.py`](poc_08_journal_migration_federation.py) | [`poc_08_journal_migration_federation.log`](poc_08_journal_migration_federation.log) | `HIGH-09`, `HIGH-10`, `HIGH-11` |
| [`poc_09_custody_and_adapter_dos.py`](poc_09_custody_and_adapter_dos.py) | [`poc_09_custody_and_adapter_dos.log`](poc_09_custody_and_adapter_dos.log) | `BLK-03`, `BLK-05`, `HIGH-13` |
| [`poc_10_0x14_stateful_handover_deadlock.py`](poc_10_0x14_stateful_handover_deadlock.py) | [`poc_10_0x14_stateful_handover_deadlock.log`](poc_10_0x14_stateful_handover_deadlock.log) | `BLK-04` |
| [`poc_11_fido2_grants_framework_journal.py`](poc_11_fido2_grants_framework_journal.py) | [`poc_11_fido2_grants_framework_journal.log`](poc_11_fido2_grants_framework_journal.log) | `HIGH-02`, `HIGH-05`–`HIGH-09`, `HIGH-11`, `HIGH-12`, `MED-05`–`MED-07` |

---

## Pre-Freeze Gate Checklist for `v1.0.0-rc1`

Before cutting `v1.0.0-rc1`, ALL of the following MUST land and be backed by new conformance vectors + live regtest assertions:
1. Resolve all **5 BLOCKERs** (`BLK-01` through `BLK-05`) across spec prose, `schemas/log.schema.json`, `tools/seallink_verifier.py`, and `tools/nc_rpc_adapter.py`.
2. Fix irreversible wire-format defect `HIGH-14` (`0x13` `b2_reg_vout` `uint16_le` → `uint32_le`, 82 B `<= 83 B`).
3. Fix all remaining **HIGH** verifier/wire/protocol defects (`HIGH-01` through `HIGH-13`).
4. Close the `mutation_audit.py --mode logic` blind spot (`MED-01`), fix `speclint.py` `D18-B12`, and eliminate clean-room runner/schema drift (`MED-02`, `MED-07`) so the blind dual-implementation gate (`OQ-003`) can execute cleanly.
