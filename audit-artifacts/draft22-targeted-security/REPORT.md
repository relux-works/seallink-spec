# SealLink `v1.0.0-draft.22` Targeted Adversarial Security Re-Audit

## 1. Executive Verdict

> **VERDICT: `NO-GO` for freezing `v1.0.0-rc1`**

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.22`
- **Target Commit:** `20750efe02d677e7ec7922bb781577bebe9f4c81`
- **Target Tree:** `8beb5f0692f5962cecd31346692140f923200ea3`
- **Target Tag Object:** `ff9ed4b92d6afa929c0629064a3082c93f57ca84`
- **Test Runtime:** Python `3.12.16`, hash-pinned `jsonschema==4.23.0` + `referencing==0.35.1` (strict Draft 2020-12 enabled throughout), live Namecoin Core `nc28.0` (`-acceptnonstdtxn=0`)

While `v1.0.0-draft.22` cleanly closes **all 7/7 exact PoC scripts** from the `draft.21` re-audit (`audit/draft21-targeted-security` @ `4d21342`) as well as `R21-6 B-01` and `R21-6 B-04`, adversarial testing uncovered **3 BLOCKER**, **1 HIGH**, and **1 MEDIUM** vulnerabilities — every single one backed by a standalone runnable PoC with explicit positive exploit assertions and negative controls executed via [`run_all.sh`](run_all.sh) (captured verbatim in [`repro.log`](repro.log), exit `0`) — plus **5 LOW / informational** findings:

| ID | Severity | Surface | Title | Standalone PoC |
| :-: | :-: | --- | --- | --- |
| **`B-01`** | **BLOCKER** | `0x13` / Observer (`D22-FIX-03`) | Complete bypass of `D22-FIX-03` via zero-extra-name `B_1` self-change or throwaway `0x7100` decoy permanently bricks `ColdNamecoinObserver -> Tier1Verifier` (`ORIGIN_STATUS_INCOMPLETE`), killing `0x0c` emergency recovery forever | [`poc_b01_0x13_self_change_and_decoy_observer_brick.py`](poc_b01_0x13_self_change_and_decoy_observer_brick.py) |
| **`B-02`** | **BLOCKER** | `0x14` Mode 4 (`D22-FIX-02`) | Complete zero-key bypass of `D22-FIX-02`: Mode 4 `cp_next_raw_hex` permanently convicts honest post-origin logs (`LOG_COMPROMISED`) via attacker-supplied `origin_bundle` (`WIRE_DUPLICATE` bytes, pure-JSON fake `0x09` `WIRE_SIGNATURE`, or upstream CA `CRED_ISSUER_CLOSED`) | [`poc_b02_mode4_origin_bundle_error_smuggling_log_kill.py`](poc_b02_mode4_origin_bundle_error_smuggling_log_kill.py) |
| **`B-03`** | **BLOCKER** | `CNameScript` (`D22-FIX-06`) | Second-order regression in `D22-FIX-06` (`had_drop_op` + `SPEC-02 §3.2`) rejects standard mainnet-relayable (`-acceptnonstdtxn=0`) `OP_NOP`-only `CNameScript` outputs, permanently bricking `ColdNamecoinObserver -> Tier1Verifier` (`history_truncated=True`) & Tier-2 SPV | [`poc_b03_op_nop_cnamescript_regression_observer_brick.py`](poc_b03_op_nop_cnamescript_regression_observer_brick.py) |
| **`H-01`** | **HIGH** | Pre-Auth Journal (`D22-FIX-05`) | Bypass & incomplete closure of `D22-FIX-05`: unauthenticated pre-auth `FencedJournal` & external CAS witness mutation across 5 public verifier entrypoints (`verify_assent`, `verify_termination`, `verify_auth_upgrade`, `verify_credential`, `verify_notary_act`) | [`poc_h01_preauth_journal_cas_mutation_bypasses.py`](poc_h01_preauth_journal_cas_mutation_bypasses.py) |
| **`M-01`** | **MEDIUM** | Release Gate (`D22-FIX-15`) | `D22-FIX-15` RC1/Final gate supply-chain & key-disjointness gaps: `*-draft.*` workflow bash glob skew omits `--implementer-signers` on non-draft tags like `v1.0.0-draft.rc1`, and wildcard OpenSSH principals (`*@seallink.org`) bypass single-key Go/Rust disjointness | [`poc_m01_rc1_gate_glob_skew_and_wildcard_key_bypass.py`](poc_m01_rc1_gate_glob_skew_and_wildcard_key_bypass.py) |
| `L-01..L-05` | LOW | Spec/Verifier Hygiene | 5 minor spec/code/defense-in-depth gaps (fail-closed or secondary pre-auth paths) | *(code audit; no severity inflation)* |

---

## 2. `draft.21` -> `draft.22` Closure Matrix

Every exact PoC from `audit/draft21-targeted-security` (`4d21342`) plus `R21-6 B-01` and `R21-6 B-04` was re-executed against unmodified `20750efe02d677e7ec7922bb781577bebe9f4c81`:

| Prior ID | Fix ID | Exact Prior PoC Result on `draft.22` | Underlying Class Status on `draft.22` |
| --- | --- | --- | --- |
| `R21-3 B-01` (`poc_b01_backdated_0x0b_omitted_inc_log_kill.py`) | `D22-FIX-01` | **CLOSED** (`REFUSE CHAIN_FRAME_INVALID`, `closures=0`) | **CLOSED** (verified multi-rotation & explicit `rec_b_inclusion`) |
| `R21-3 B-02` (`poc_b02_mode4_origin_unverified_false_conviction.py`) | `D22-FIX-02` | **CLOSED** (`origin_bundle=None -> REFUSE ORIGIN_UNVERIFIED`, `closures=0`) | **BYPASSED -> `B-02`** (error smuggling via attacker-supplied `origin_bundle` / upstream CA break) |
| `R21-3 B-03` (`poc_b03_unconsented_0x13_fee_input_observer_brick.py`) | `D22-FIX-03` | **CLOSED** (`plain_fee` `version=2` filtered -> `err=None`, `active=id/alice-rec`) | **BYPASSED -> `B-01`** (`B_1` self-change / throwaway `0x7100` decoy bricks `ColdNamecoinObserver -> Tier1Verifier`) |
| `R21-3 B-04` (`poc_b04_rc1_gate_untrusted_signers_and_single_key.py`) | `D22-FIX-15` | **CLOSED** (`--implementer-signers` passed on `v1.0.0`; exact-principal shared key rejected) | **PARTIALLY BYPASSED -> `M-01`** (`*-draft.*` glob skew + wildcard OpenSSH principal) |
| `R21-3 H-01` (`poc_h01_preauth_journal_cas_mutation.py`) | `D22-FIX-05` | **CLOSED (6/6 original sites)** (`j.pos=0 ew.pos=0 closures=0` on all 6 exact original harnesses) | **BYPASSED & INCOMPLETE -> `H-01`** (2 direct synthetic-contract bypasses + 3 unhardened entrypoints) |
| `R21-3 H-02` (`poc_h02_empty_tail_cnamescript_brick.py`) | `D22-FIX-06` | **CLOSED** (empty-tail `CNameScript` parses cleanly, `history_truncated=False`) | **SECOND-ORDER REGRESSION -> `B-03`** (`OP_NOP`-only `CNameScript` broken; standard under `nc28.0 -acceptnonstdtxn=0`) |
| `R21-3 M-01` (`poc_m01_mode4_seq1_and_eol_deadzone.py`) | `D22-FIX-02` | **CLOSED** (`seq == 1` structured & EOL non-P2A structured/raw all `ADMIT`) | **CLOSED** |
| `R21-6 B-01` (Compact TEA prefix / `ancestor_log_ids`) | `D22-FIX-04` | **CLOSED** (`L0..L5` with `TEA=L4` ADMITs; all 6 malformed `ancestor_log_ids` & smuggling probes REFUSE) | **CLOSED** (minor `L-04` note on `verify_artifact_ticket`) |
| `R21-6 B-04` (`RUNNERS.md` / NDJSON parity) | `D22-FIX-10/13/17` | **CLOSED** (strict schema & NDJSON parity verified) | **CLOSED** |

---

## 3. Ranked Security Findings

### `B-01` [BLOCKER] — Complete Bypass of `D22-FIX-03` (`R21-3 B-03`): Zero-Extra-Name `B_1` Self-Change or Throwaway `0x7100` Decoy `0x13` Permanently Bricks `ColdNamecoinObserver -> Tier1Verifier` (`ORIGIN_STATUS_INCOMPLETE`), Killing `0x0c` Emergency Recovery Forever

- **Standalone PoC:** [`poc_b01_0x13_self_change_and_decoy_observer_brick.py`](poc_b01_0x13_self_change_and_decoy_observer_brick.py)
- **Root Cause (`file:line`):**
  1. `tools/seallink_verifier.py:6797-6861` (`_validate_0x13_onchain`, `cand_non_b1_inputs` filter): `D22-FIX-03` filters `non_b1_inputs` by checking only whether the prevout transaction has `version == 0x7100` and contains *any* `NAME_FIRSTUPDATE`/`NAME_UPDATE` output whose `trailing_script_pubkey` matches `pv_spk_hex`. It **fails** to:
     - exclude name outputs whose `name_bytes == active_name.encode("utf-8")` (`B_1` itself — a name cannot execute a voluntary rebind to itself);
     - require that when `b2_tx_chk` is present as a `NAME_FIRSTUPDATE`, the candidate consent input's prevout tx carries a name output for `b2_reg`'s actual `name_bytes`.
  2. `tools/nc_rpc_adapter.py:2238-2351` (`_resolve_actionable_tracked_0x13`): The cold observer fetches `b2_txd = getrawtransaction(b2_tid)`, proves the `0x13` is unconsented (`matched_offer_tx is None`, or `b2_txd` is not even a `NAME_FIRSTUPDATE`, e.g., a coinbase tx), returns `None`, and **discards `b2_txd`** without materializing it in `collected_txs` (`chain["txs"]`) or `absent_txids`. Consequently, `Tier1Verifier` receives `cand_non_b1_inputs != []` and missing `b2_tx_chk`, hitting `tools/seallink_verifier.py:6894` -> `ORIGIN_STATUS_INCOMPLETE` permanently.
  3. Compounding defects: `tools/nc_rpc_adapter.py:1259` omits `"version"` on `funding_prevouts` stubs; and `tools/nc_rpc_adapter.py:5622` (`self_test #32`) erroneously set `value=_v_oid22` instead of `value=b"{}"` on `_tx_b1_13`, causing the test to short-circuit at `tools/seallink_verifier.py:6737` before ever exercising `cand_non_b1_inputs`.
- **Realistic Attacker Model:**
  A thief who compromises Alice's `B_1` (`id/alice`) owner key wants to prevent Alice + her independent arbiter from recovering her origin via `0x0c` (`dual_party_delayed` recovery to `id/alice-rec`).
  - **Vector 1 (`self_change`, ZERO extra names):** The thief sends one `NAME_UPDATE` on `B_1` with ordinary change `vout 1` paying back to `B_1`'s own P2WPKH, then one `0x13` spending `B_1:0` + `B_1`'s own change `vout 1`, pointing `b2_reg` at any unrelated confirmed stranger `NAME_FIRSTUPDATE` (`id/stranger`).
  - **Vector 2 (`self_change_coinbase`, ZERO extra names, non-name target):** Same `B_1` self-change input, pointing `b2_reg` at any unrelated historical coinbase tx (not even a name tx).
  - **Vector 3 (`thief_decoy`):** The thief spends `B_1:0` + change `vout 1` from a throwaway `0x7100` `NAME_FIRSTUPDATE` (`id/thief-decoy`) whose SPK matches `id/thief-decoy`, pointing `b2_reg` at `id/stranger`.
  Even after Alice and her arbiter execute and mature a 100% valid `0x0c` emergency recovery (`id/alice-rec`), every cold observer (`ColdNamecoinObserver -> Tier1Verifier.verify_origin_and_status`) permanently refuses Alice's origin with `ORIGIN_STATUS_INCOMPLETE`.
- **Observed Proof (`repro.log`):**
  ```text
  [NEGATIVE CONTROL: plain_fee (v2 wallet UTXO)]  node_reachable=True | err=None | active=id/alice-rec
  [EXPLOIT 1: self_change (0 extra names)]        node_reachable=True | err=ORIGIN_STATUS_INCOMPLETE | active=None
  [EXPLOIT 2: self_change_coinbase (non-name b2)] node_reachable=True | err=ORIGIN_STATUS_INCOMPLETE | active=None
  [EXPLOIT 3: thief_decoy (0x7100 decoy coin)]    node_reachable=True | err=ORIGIN_STATUS_INCOMPLETE | active=None
  ```
- **Minimal Surgical Fix:**
  1. In `tools/seallink_verifier.py:6835-6840`, inside `cand_non_b1_inputs`:
     - Exclude prevout name outputs where `_op.get("name_bytes") == active_name.encode("utf-8")` (eliminates Vectors 1 & 2 completely at the verifier layer).
     - Look up `b2_tx_chk = chain.get_tx(b2_reg["txid"])` before returning `incomplete`: if `b2_tx_chk` is present, parse `b2_reg["vout"]`; if it is not a valid UTF-8 `NAME_FIRSTUPDATE` (or `h_b2tx >= h_13`), return `(None, False)`; otherwise require `_op.get("name_bytes") == b2_name_bytes` on at least one `cand_non_b1_inputs` prevout tx (eliminates Vector 3 completely).
  2. In `tools/nc_rpc_adapter.py:2281-2351` (`_resolve_actionable_tracked_0x13`), whenever a tracked `0x13` has at least one `non_b1_vin` whose confirmed `0x7100` prevout tx carries a matching-SPK name output for a name `!= src_name` and `b2_txd` was already fetched (and proven unconsented or non-`NAME_FIRSTUPDATE`), materialize `collected_txs[b2_tid] = b2_txd` (1 tx per `0x13`, zero extra `name_history` calls -> zero DoS amplification) so `Tier1Verifier` can deterministically verify inertness without calling `name_history` on `b2_name`.
  3. In `tools/nc_rpc_adapter.py:1259`, copy `"version": int(ptx_prev["version"])` onto `funding_prevouts` stubs; and in `tools/nc_rpc_adapter.py:5622` (`self_test #32`), change `value=_v_oid22` to `value=b"{}"` and add regression tests for all 3 vectors above.

---

### `B-02` [BLOCKER] — Complete Zero-Key Bypass of `D22-FIX-02` (`R21-3 B-02`): Mode 4 `cp_next_raw_hex` Permanently Convicts Honest Post-Origin Transparency Logs (`LOG_COMPROMISED`) via Attacker-Supplied `origin_bundle` (`WIRE_DUPLICATE` Bytes, Pure-JSON Fake `0x09` `WIRE_SIGNATURE`, or Upstream CA `CRED_ISSUER_CLOSED`)

- **Standalone PoC:** [`poc_b02_mode4_origin_bundle_error_smuggling_log_kill.py`](poc_b02_mode4_origin_bundle_error_smuggling_log_kill.py)
- **Root Cause (`file:line`):**
  - `tools/seallink_verifier.py:11182-11192` (`_CONCLUSIVE_FRAUD_SIG_ERRS` includes `"WIRE_DUPLICATE"`, `"WIRE_SIGNATURE"`, `"CRED_ISSUER_CLOSED"`, `"NAME_NOT_FOUND"`, etc.).
  - `tools/seallink_verifier.py:11981-11993` (`verify_log_fraud` Mode 4 `cp_next_raw_hex`): calls `verify_issuer_role_at_height(sig_iss_r, parsed_cp, role, h_nr, ..., origin_bundle=origin_bundle, ignore_role_break=True)` and treats *any* returned `raw_sig_err in _CONCLUSIVE_FRAUD_SIG_ERRS` as conclusive checkpoint fraud (`lawful_basic = False` -> permanently writes `LOG_COMPROMISED` to the verifier's `FencedJournal`).
  - `tools/seallink_verifier.py:3899-3913` (`verify_issuer_role_at_height` -> `_verify_rebound_pin` -> `verify_origin_and_status` `:5669-5747`): `_verify_rebound_pin` invokes `verify_origin_and_status(ob)` **without** first checking `origin_id == expected_origin_id` and **without** isolating origin/CA verification errors from `parsed_cp`'s own role signature check. In particular, `verify_origin_and_status` directly propagates:
    - `"WIRE_DUPLICATE"` (on malformed duplicate-key raw bytes in `origin_bundle["origin"]`),
    - `"WIRE_SIGNATURE"` (on a pure-JSON attacker-anchored fake `0x09` naming trusted CA `id/gov`, signed by attacker's random key `k_atk`), and
    - `"CRED_ISSUER_CLOSED"` (when upstream CA `id/gov` publishes a `0x0b(role="cred")`, even though Mode 4 explicitly passed `ignore_role_break=True`!).
- **Realistic Attacker Model:**
  Consider any 100% honest transparency log operated by an actor that activates `link.origin` between two valid checkpoints `cp_1` (pre-origin, e.g., `B_2` registered in Step 1 of a standard `0x13` voluntary rebind `B_1 -> B_2`, publishing honest `cp_1` before Step 3) and `cp_2` (post-Step 3 `NAME_UPDATE` setting `link.origin = real_oid`). Both `cp_1` and `cp_2` independently `ADMIT`.
  An unauthenticated remote attacker holding **zero** log, operator, or CA keys submits a Mode 4 `seallink-log-fraud/1` with `cp_prev = cp_1`, `cp_next_raw_hex = jcs_encode(cp_2)`, paired with:
  - **Exploit A:** `origin_bundle={"origin": b'{"a":1,"a":2}'}` -> `_auth_cp(cp_1)` skips origin verification (`hist_oid is None` at `h_cp1`), then `cp_2` hits `WIRE_DUPLICATE` -> **`ADMIT`**, permanently recording `LOG_COMPROMISED`!
  - **Exploit B (pure JSON, zero raw `bytes`):** Attacker anchors a permissionless fake `0x09` naming trusted CA `id/gov` signed by `k_atk`, passes `ob_fake_json` -> `_auth_cp(cp_1)` passes, `cp_2` hits `WIRE_SIGNATURE` -> **`ADMIT`**, permanently recording `LOG_COMPROMISED`!
  - **Exploit C (upstream CA `0x0b(role="cred")`):** If upstream CA `id/gov` ever revokes its own `cred` key via back-dated `0x0b(role="cred")`, submitting `ob_real_bare` causes `cp_2` to return `CRED_ISSUER_CLOSED` despite `ignore_role_break=True` -> **`ADMIT`**, permanently recording `LOG_COMPROMISED`!
  Once `LOG_COMPROMISED` is written to the journal, even the honest pre-origin checkpoint `cp_1` is permanently refused.
- **Observed Proof (`repro.log`):**
  ```text
  [SANITY] Honest cp_1=ADMIT/None | Honest cp_2=ADMIT/None
  [NEGATIVE CONTROL 1: origin_bundle=None]    REFUSE ORIGIN_UNVERIFIED | closures=0
  [NEGATIVE CONTROL 2: honest ob_real]        REFUSE RECOVERY_FORBIDDEN | closures=0
  [EXPLOIT A: WIRE_DUPLICATE bytes]           Mode4=ADMIT/None closures=1 | honest cp_1 after=REFUSE LOG_COMPROMISED
  [EXPLOIT B: pure-JSON fake 0x09 WIRE_SIG]   Mode4=ADMIT/None closures=1 | honest cp_1 after=REFUSE LOG_COMPROMISED
  [EXPLOIT C: upstream CA CRED_ISSUER_CLOSED] Mode4=ADMIT/None closures=1 | honest cp_1 after=REFUSE LOG_COMPROMISED
  ```
- **Minimal Surgical Fix:**
  1. In `tools/seallink_verifier.py:11981-11993` (Mode 4 `cp_next_raw_hex`), decouple origin/rebind resolution from checkpoint signature verification: resolve `sig_iss_r` + `_verify_rebound_pin` **first** and treat **any** error returned by `_verify_rebound_pin` as a non-convicting `VerifierResult("REFUSE", rb_err)` (0 closures). Only errors from `parsed_cp`'s own `resolve_role_policy` / `sl.verify_signature_set` against `sig_iss_r`'s resolved `link.<role>` policy may convict `cp_next_raw_hex`.
  2. In `tools/seallink_verifier.py:3828-3841` (`_verify_rebound_pin`), validate that `ob["origin"]` is wire-valid and that `sl.object_id(origin_payload) == hist_oid` (when `hist_oid` is set) **before** calling `verify_origin_and_status`, returning `"ORIGIN_UNVERIFIED"` on any malformed or mismatched bundle.
  3. Exclude `"CRED_ISSUER_CLOSED"` from Mode 4 `cp_next_raw_hex` conviction (since `ignore_role_break=True` explicitly forbids `0x0b` role breaks from convicting checkpoint spines).

---

### `B-03` [BLOCKER] — Second-Order Regression in `D22-FIX-06` (`parse_name_output_raw` `had_drop_op` + `SPEC-02 §3.2`): Rejects Standard Mainnet-Relayable (`-acceptnonstdtxn=0`) `OP_NOP`-Only `CNameScript` Outputs, Permanently Bricking `ColdNamecoinObserver -> Tier1Verifier` (`history_truncated=True`), `0x0c` Recovery, & Tier-2 SPV

- **Standalone PoC:** [`poc_b03_op_nop_cnamescript_regression_observer_brick.py`](poc_b03_op_nop_cnamescript_regression_observer_brick.py)
- **Root Cause (`file:line`):**
  - `tools/seallink_ref.py:2720-2726` (`parse_name_output_raw`) and `spec/SPEC-02-ledger-and-names.md:127`: `D22-FIX-06` added `had_drop_op = False` requiring at least one `OP_DROP` (`0x75`) or `OP_2DROP` (`0x6d`) inside `(OP_DROP | OP_2DROP | OP_NOP)+`, explicitly rejecting `OP_NOP`-only (`0x61`) separator runs that `draft.21` accepted.
  - **Live Namecoin Core `nc28.0` discrepancy:** In `nc28.0` (`src/script/names.cpp`), `CNameScript` accepts `OP_NAME_UPDATE <name> <val> OP_NOP <P2WPKH>` as a **completely standard, mainnet-relayable** transaction (`decodescript` classifies it as `type: "witness_v0_keyhash"` with `nameOp.op == "name_update"`, and `testmempoolaccept` under `-acceptnonstdtxn=0` returns `allowed: true` — requiring **zero** mining power!). It mines cleanly, enters `name_history`, and spends cleanly back to a canonical `NAME_UPDATE` (leaving the extra name-op items harmlessly on the SegWit witness-program-ignored script stack, or popped/ignored by Namecoin Core's `CNameScript` strip before script evaluation).
- **Realistic Attacker Model:**
  Any thief who temporarily steals an owner key (or any non-standard wallet / name squatter prior to transfer) broadcasts ONE standard, mempool-relayable `OP_NAME_UPDATE <name> "{}" OP_NOP <P2WPKH>` transaction under default mainnet policy (`-acceptnonstdtxn=0`) with **zero mining power**. Even after the name is subsequently spent back to a canonical `OP_2DROP OP_DROP` `NAME_UPDATE` (or after `0x0c` recovery), `parse_name_output_raw` returns `None` on that historical `OP_NOP` output, causing `ColdNamecoinObserver` to permanently mark `history_truncated = True` -> `NAME_HISTORY_UNAVAILABLE` / `ORIGIN_STATUS_INCOMPLETE` / Tier-2 `TICKET_PROOF_INVALID` forever.
- **Observed Proof (`repro.log`, including live `nc28.0 -acceptnonstdtxn=0` execution):**
  ```text
  [UNIT] OP_NOP <P2WPKH> -> None | OP_DROP <P2WPKH> -> NAME_UPDATE | P2A -> None
  [NEGATIVE CONTROL: OP_DROP <P2WPKH>]  node_reachable=True | history_truncated=False | resolve_name err=None
  [POSITIVE EXPLOIT: OP_NOP <P2WPKH>]   node_reachable=True | history_truncated=True | resolve_name err=NAME_HISTORY_UNAVAILABLE
  [LIVE nc28.0 -acceptnonstdtxn=0 PROOF] decodescript=witness_v0_keyhash | testmempoolaccept.allowed=True | mined=f2396136b0f87661... | spend_back=a48d337620144e77... | parse_name_output_raw=None!
  ```
- **Minimal Surgical Fix:**
  1. In `tools/seallink_ref.py:2720-2726`, replace the `had_drop_op` check with `sep_count >= 1` for `_NAME_DROP_OPS = {OP_DROP, OP_2DROP, OP_NOP}` (matching `nc28.0` `CNameScript` while still rejecting `P2A` `51024e73`, `P2TR` `5120<32B>`, and bare multisigs because none of those have a separator opcode in `{0x61, 0x6d, 0x75}` after the exact argument pushes).
  2. Update `spec/SPEC-02-ledger-and-names.md:127` to remove the `at least one OP_DROP or OP_2DROP` restriction (keeping `(OP_DROP | OP_2DROP | OP_NOP)+` verbatim as written in the grammar table on lines 125 & 131–133), and update the `seallink_ref.py:7720` self-test accordingly.

---

### `H-01` [HIGH] — Bypass & Incomplete Closure of `D22-FIX-05` (`R21-3 H-01`): Unauthenticated Pre-Auth `FencedJournal` & External CAS Witness Mutation Across 5 Public Verifier Entrypoints

- **Standalone PoC:** [`poc_h01_preauth_journal_cas_mutation_bypasses.py`](poc_h01_preauth_journal_cas_mutation_bypasses.py)
- **Root Cause (`file:line`):**
  `D22-FIX-05` aimed to guarantee zero `FencedJournal` / external CAS witness mutation before caller authentication across all public verifier entrypoints, preventing unauthenticated journal bloat, CAS fence/epoch churn, and durable state writes by strangers. Five public entrypoints still violate this invariant (two via direct zero-key bypasses of `D22-FIX-05`, and three that were not hardened):
  1. **`verify_assent` / `verify_contract_assents` (`tools/seallink_verifier.py:8758-8796` — direct zero-key, zero-tx bypass of `D22-FIX-05`):** Line `8758` computes `ok_s` against the **caller-supplied** `contract.parties[].signing_policy` and passes `journal if ok_s else None` into `_verify_rebound_pin` at line `8781-8786` **before** validating `resolve_role_policy(pnrec, "grant", party["signing_policy"])` at line `8794`. An unauthenticated attacker simply constructs an off-chain synthetic `seallink-contract/1` pairing any public ended origin's `name_pin` (`id/dead-org`) with the attacker's own throwaway `signing_policy = k_atk`, signs the assent with `k_atk` (`ok_s = True`), and forces `verify_origin_and_status` to commit a durable `SUBJECT_ENDED` closure to `journal` and advance `external_witness["pos"]`!
  2. **`verify_termination` autonomous branch (`tools/seallink_verifier.py:13897-13928` — direct zero-key, zero-tx bypass of `D22-FIX-05`):** Identical synthetic-contract bypass: matches `matched_pol = pt["signing_policy"]` from caller-supplied `contract.parties[]` (`:13898`), verifies attacker's self-signature, and passes `journal` into `_verify_rebound_pin` (`:13918-13926`) before ever checking `resolve_role_policy(pnrec, "grant", matched_pol)`.
  3. **`verify_auth_upgrade` (`tools/seallink_verifier.py:4803-4837` — zero-key, zero-tx):** Calls `_verify_rebound_pin(..., journal=journal)` at line `4803` **before** authenticating the caller's provisional key via `_verify_salted_set_entry_proof(auth_proof, ...)` at line `4819`. Mutates `journal` and external CAS witness even with `auth_proof=None`.
  4. **`verify_credential` (`tools/seallink_verifier.py:8997, 9012, 9027`) + `verify_issuer_role_at_height` (`:3899, 3946` vs `:3956`):** Calls `_verify_rebound_pin(..., journal=journal)` on subject (`:8997`) and issuer (`:3899`), and persists `CRED_ISSUER_CLOSED` (`:3946`), **before** verifying `sl.verify_signature_set(..., expected_policy=rpol)` (`:3956`). A forged `lifecycle="revocable"` credential anchored with a 1-sat permissionless `0x09` OP_RETURN mutates `journal` and external CAS witness without any victim key.
  5. **`verify_notary_act` (`tools/seallink_verifier.py:9201` -> `verify_issuer_role_at_height:3899, 3946` vs `:3956`):** Same pre-signature ordering on a forged `lifecycle="revocable"` notary act anchored with a 1-sat permissionless `0x04` OP_RETURN. (The same `verify_issuer_role_at_height` path also affects `verify_release` at `:12462` for `0x0b` `CRED_ISSUER_CLOSED` writes.)
- **Observed Proof (`repro.log`):**
  ```text
  [NEGATIVE CONTROL] verify_assent (victim key, D22-FIX-05): REFUSE SUBJECT_ENDED        | j.pos=0 ew.pos=0 closures=0
  [EXPLOIT 1] verify_assent (attacker-key contract):     REFUSE SUBJECT_ENDED        | j.pos=1 ew.pos=1 closures=1
  [EXPLOIT 2] verify_termination (attacker-key contract):REFUSE SUBJECT_ENDED        | j.pos=1 ew.pos=1 closures=1
  [EXPLOIT 3] verify_auth_upgrade (auth_proof=None):     REFUSE SUBJECT_ENDED        | j.pos=1 ew.pos=1 closures=1
  [EXPLOIT 4] verify_credential (forged sig):            REFUSE SUBJECT_ENDED        | j.pos=1 ew.pos=1 closures=1
  [EXPLOIT 5] verify_notary_act (forged sig):            REFUSE SUBJECT_ENDED        | j.pos=1 ew.pos=1 closures=1
  ```
- **Minimal Surgical Fix:**
  1. In `verify_assent` (`:8780-8796`) and autonomous `verify_termination` (`:13917-13929`), call `resolve_role_policy(pnrec, "grant", party["signing_policy"])` **before** `_verify_rebound_pin`, passing `journal` into `_verify_rebound_pin` only when `ok_s and rerr_p is None` (otherwise `journal=None` read-only).
  2. In `verify_auth_upgrade` (`:4803-4837`), resolve the manifest read-only (`record_head=False`) and validate `_verify_salted_set_entry_proof(auth_proof, ..., journal=None)` (plus request signature) **before** calling `_verify_rebound_pin(..., journal=journal)`.
  3. In `verify_issuer_role_at_height` (`:3899-3963`), resolve `rpol` and check `sl.verify_signature_set(..., expected_policy=rpol)` **before** persisting any `SUBJECT_ENDED` (`_verify_rebound_pin`) or `CRED_ISSUER_CLOSED` closure to `journal`; similarly in `verify_credential` (`:8997-9027`), verify the issuer's signature before passing `journal=journal` to subject origin checks.

---

### `M-01` [MEDIUM] — `D22-FIX-15` RC1/Final Promotion Gate Supply-Chain & Key-Disjointness Gaps (`*-draft.*` Bash Glob Skew + Wildcard Principal Single-Key Bypass)

- **Standalone PoC:** [`poc_m01_rc1_gate_glob_skew_and_wildcard_key_bypass.py`](poc_m01_rc1_gate_glob_skew_and_wildcard_key_bypass.py)
- **Root Cause (`file:line`):**
  - **Part A (`*-draft.*` workflow bash glob skew):** Both `.github/workflows/release.yml:95-110` and `.github/workflows/deploy-site.yml:145-160` gate `origin/main` `implementer-signers` injection on the bash glob `if [[ "${TAG}" != *-draft.* ]]; then`. Meanwhile, `tools/verify_rc1_gate.py:46-47` defines `SEMVER_TAG_RE = ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$` and `DRAFT_TAG_RE = ^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$`. Any non-draft tag containing `-draft.` followed by non-digits (e.g., `v1.0.0-draft.rc1`) matches `SEMVER_TAG_RE`, matches `*-draft.*`, and does **not** match `DRAFT_TAG_RE`: the workflow takes the `else` branch, **omitting `--implementer-signers`**, so `verify_rc1_gate.py` runs the full non-draft gate against the **untrusted tag-committed** `root/conformance/implementer-signers` instead of `origin/main:conformance/implementer-signers`!
  - **Part B (OpenSSH wildcard principal bypasses single-key Go/Rust disjointness):** `tools/verify_rc1_gate.py:406-423` (`parse_ssh_allowed_signers`) parses `principals_tok` literally without rejecting OpenSSH wildcard/negation/CA tokens (`*`, `?`, `!`, `cert-authority`), and lines `672-680` check `imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust])` (where `imp_by_princ` uses `.get(p, set())` or key lookup against literal strings, while `ssh-keygen -Y verify` evaluates wildcard patterns such as `*@seallink.org`!). If a wildcard entry exists in `implementer-signers`, a **single SSH key** can sign both the Go (`go-imp@seallink.org`) and Rust (`rust-imp@seallink.org`) clean-room attestations and pass `verify_rc1_gate.py` with exit `0`.
- **Realistic Attacker Model:**
  - *Part A:* A compromised release signer (the exact threat model `D22-FIX-15` was built to defeat) commits attacker-controlled keys into `conformance/implementer-signers` on an unmerged branch and signs tag `v1.0.0-draft.rc1`, bypassing `origin/main`'s trusted Go/Rust implementer keypin in both `release.yml` and `deploy-site.yml`.
  - *Part B:* Any wildcard principal pattern (`*@seallink.org` or `*`) in `implementer-signers` silently collapses the two-independent-implementer invariant into a single-key check.
- **Observed Proof (`repro.log`):**
  ```text
  [EXPLOIT A: v1.0.0-draft.rc1 workflow else-branch] rc=0 | stdout=OK: Non-draft RC/Final gate passed for v1.0.0-draft.rc1 (cases=2, ndjson=9d6e476f5dd8a557..., normative_content=c69cebabaea0638b..., go=atk-go@evil.example, rust=atk-rust@evil.example)
  [NEGATIVE CONTROL: shared exact-principal key] rc=1 | stderr=ERROR: Go ('go-imp@seallink.org') and Rust ('rust-imp@seallink.org') implementer principals share an SSH public key in implementer-signers (D22-FIX-15)
  [EXPLOIT B: wildcard *@seallink.org 1-key]     rc=0 | stdout=OK: Non-draft RC/Final gate passed for v1.0.0 (cases=2, ndjson=9d6e476f5dd8a557..., normative_content=c69cebabaea0638b..., go=go-imp@seallink.org, rust=rust-imp@seallink.org)
  ```
- **Minimal Surgical Fix:**
  1. In `.github/workflows/release.yml:95` and `.github/workflows/deploy-site.yml:145`, replace `[[ "${TAG}" != *-draft.* ]]` with exact regex parity: `[[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-draft\.[0-9]+$ ]]` (or always extract `origin/main:conformance/implementer-signers` and unconditionally pass `--implementer-signers`).
  2. In `tools/verify_rc1_gate.py:406-423` (`parse_ssh_allowed_signers`), reject any principal token containing `*`, `?`, or `!` and reject `cert-authority` options; additionally, require `p_go in imp_by_princ and p_rust in imp_by_princ` and assert distinct verified SSH key fingerprints parsed from `ssh-keygen -Y verify` output (e.g., `Good "seallink-rc-attestation-v1" signature for ... with ... key SHA256:...`).

---

### Low / Informational Findings (`L-01` .. `L-05`)

- **`L-01` (`SPEC-02:149` vs `tools/seallink_verifier.py:2942`):** `SPEC-02 §3.3` states that a registrar-sponsored unspent `NAME_FIRSTUPDATE` sets `firstupdate_self_funded` to "`false` or omitted", whereas `seallink_verifier.py:2942` checks `u.get("firstupdate_self_funded") is False` strictly (an omitted field returns `status: "unavailable"` -> `NAME_HISTORY_UNAVAILABLE`). Fails closed (no bypass), but mismatches the spec wording. *Fix:* Clarify `SPEC-02:149` to require explicit `firstupdate_self_funded: false` (recommended, preserving fail-closed on missing adapter metadata).
- **`L-02` (`tools/nc_rpc_adapter.py:1259, 5622`):** `funding_prevouts` stubs omit `"version"` (`:1259`), and `self_test #32` (`:5622`) passes `value=_v_oid22` instead of `b"{}"` on `_tx_b1_13`, masking `D22-FIX-03` coverage. Tracked inside `B-01`'s surgical fix.
- **`L-03` (`tools/verify_rc1_gate.py:468-469`):** `_validate_manifest_schema` silently returns on `ImportError` if `jsonschema` is not installed locally (CI workflows do install `tools/requirements-ci.txt`). *Fix:* Fail closed unless an explicit `--allow-no-jsonschema` dev flag is passed.
- **`L-04` (`tools/seallink_verifier.py:12650-12654, 12719-12723, 12993`):** `verify_artifact_ticket` populates `pinned_actor_lids` / `allowed_ap_lids` from `TEA["log_id"]` and `TEA["root_log_id"]` without including intermediate `TEA["ancestor_log_ids"]` (either fails closed or is covered via `verified_actor_valid_lids` when checkpoints are verified). *Fix:* Union `TEA.get("ancestor_log_ids", [])` when validating multi-hop compact TEAs.
- **`L-05` (`tools/seallink_verifier.py:4960, 11408, 14313`):** Secondary pre-auth ordering cleanups: `verify_owner_command:4960` and `verify_statement:14313` pass `journal=journal` into `_verify_salted_set_entry_proof` prior to FIDO2 `expected_rp_id`/`expected_hosts`/`required_presence` checks (`:4994` / `:14350`, though the cryptographic FIDO2 assertion itself is verified inside the proof helper); and `verify_log_fraud:11408` invokes `_log_seal_freeze_for_issuer(..., persist_to_journal=True)` before `_auth_cp` signature verification (`:11467`). *Fix:* Defer journal persistence in all three until after caller/checkpoint authentication succeeds.

---

## 4. Dropped Hypotheses

1. **Non-canonical / unpadded OpenSSH base64 key aliasing in `verify_rc1_gate.py`:** Attempted to bypass `imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust])` by registering the same Ed25519 key twice under different base64 padding / trailing bits. **Result:** OpenSSH `ssh-keygen -Y verify` strictly rejects non-canonical/unpadded base64 keys (`invalid key`). Dropped (superseded by the genuine wildcard-principal bypass in `M-01`).
2. **`"1.0.0"` self-DoS in `compute_normative_content_sha256` on final `v1.0.0` promotion:** Tested whether normalizing `"1.0.0"` across all 41 normative files (including `registry/*.json` and `schemas/*.schema.json`) causes spurious regex collisions or promotion refusal. **Result:** Tested `draft.22`, simulated `v1.0.0-rc1`, and simulated `v1.0.0` across all 41 files -> 0 errors, exact digest match. Dropped.
3. **Pre-auth `SUBJECT_ENDED` journal mutation on `verify_log_checkpoint`:** Tested whether an unauthenticated forged checkpoint can trigger `SUBJECT_ENDED` journal closure persistence. **Result:** `verify_log_checkpoint` passes `at_height=h_cp` (`!= None`) and `ignore_role_break=True`, so `verify_origin_and_status` never writes closures (`j.pos=0`). Dropped.

---

## 5. `VERIFIED — NO EXPLOIT FOUND` Inventory

Every hypothesis below was actively attacked against unmodified `20750efe02d677e7ec7922bb781577bebe9f4c81` (with strict Draft 2020-12 schemas enabled) and **held**:

| Area / Fix ID | Attack Hypotheses Tested | Observed Outcome |
| --- | --- | --- |
| **`D22-FIX-01` (`_check_rec_sig_window`)** | Omitted `rec_b_inclusion` with post-`h_b` back-dated `0x0b(role)` break; multi-rotation windows across `[h_lo, h_hi]`; explicit `rec_b_inclusion` exact-height scoping | **HELD** — omitted `rec_b_inclusion` scopes breaks strictly to `max_break_inclusion_height=h_cand` (`REFUSE CHAIN_FRAME_INVALID`, `closures=0`); multi-rotation & explicit inclusion behave soundly |
| **`D22-FIX-02` (`seq == 1` & EOL P2A)** | Mode 4 `seq == 1` `vout 1` mismatch (handover vs non-terminal vs EOL); EOL terminal non-P2A `vout 1` across both structured `cp_next` and `cp_next_raw_hex` | **HELD** — all Mode 4 dead-zone cases now convict (`ADMIT`) cleanly |
| **`D22-FIX-04` (`TEA.ancestor_log_ids` & Pass-1 Prefix Retention)** | 6 malformed `ancestor_log_ids` variants (duplicates, wrong `[0]`/`[-1]`, `TEA.log_id` inside `ancestor_log_ids`, `ancestor_log_ids` without `predecessor_log_id`, >64 hops); `L0..L5` with `TEA=L4`: prefix injection, trailing junk, truncated prefix, tampered `L1` below `TEA`, unrelated `L_fake` smuggling into `known_lineage_lids`, interior `L1` `0x0b(role="log_seal", log_id=L1)` freeze bypass | **HELD** — all 6 malformed variants rejected; honest `L0..L5` below `TEA=L4` ADMITs; all forgery/smuggling probes REFUSE `CHAIN_FRAME_INVALID`; interior `L1` `0x0b(log_seal)` freeze reliably refuses `CRED_ISSUER_CLOSED` |
| **`D22-FIX-06` (Empty-tail, `minimal_pushes`, Sponsored `FIRSTUPDATE`, `P2PKH -> P2WPKH`)** | Empty-tail `CNameScript` (`tail == b""`); non-minimal push tracking on `owner_authored == True` vs `False`; registrar-sponsored unspent `FIRSTUPDATE` (`idx == 0`, `firstupdate_self_funded=False`) attempting to escalate `writer_verified=True` or authorize pinned roles; `P2PKH -> known P2WPKH` symmetry | **HELD** *(except `OP_NOP` regression `B-03`)* — empty-tail classifies `unsupported_script` with `history_truncated=False`; sponsored `FIRSTUPDATE` allows inert `require_writer=False` read (`_value_obj={}`), NEVER sets `writer_verified=True`, and refuses `require_writer=True` with `NAME_WRITER_UNVERIFIED` |
| **`D22-FIX-07` (Tier-2 Empty-Tail & `tip_value_validated`)** | Tier-2 empty-tail unvalidated tip pagination parity; `tip_value_validated` anti-spoof bypass attempts | **HELD** — aligned to `TICKET_PROOF_INVALID` independent of pagination; `tip_value_validated` intact |
| **`D22-FIX-08` (`root-cancel`, `op="extend"`, `reorg_prev_checkpoint`)** | `verify_statement` `root-cancel` with omitted `local_host_id` or omitted `pending_override`; `op="extend"` `bearer_token` rotation & retired-token replay; revoked `opener_auth_seal` operational refusal + durable `SEAL_SPENT` closure; `reorg_prev_checkpoint` binding edge cases & post-reorg stateful UTXO walk stop rule | **HELD** — omitted `local_host_id` refuses `DEVICE_UNAUTHORIZED`; omitted `pending_override` refuses `MANIFEST_MISMATCH`; retired tokens recorded in `superseded_token_sha256s` and blocked; revoked `opener_auth_seal` refuses `SESSION_INVALID` + durable `SEAL_SPENT`; reorg stop rules hold |
| **`D22-FIX-10` (Closed `JournalSeed` & RFC 7396 `null` Patch)** | Closed `JournalSeed` header-only `pos >= 1` replay; `initial_entries[].body` validation; RFC 7396 nested `null` merge patch on absent/scalar targets | **HELD** — header-only `pos >= 1` fails closed `JOURNAL_LOST`; nested `null`s stripped cleanly |
| **`D22-FIX-14/16` (41-File Digest, Workflows, `build_site.py`)** | Substantive smuggling across all 41 normative files (including `chainview.schema.json` `$ref`s and `independent-verification.schema.json`); `--promoted-from` bypass; `40`-hex `repo_commit` bypass; `CLOUDFLARE_*` secret scoping in `deploy-site.yml`; `build_site.py` per-format `.md`/`.html` archive traversal/symlink/`tools/` execution | **HELD** *(except `M-01`)* — 41-file normalization strictly anchored to version headers/`$id`; `CLOUDFLARE_*` strictly scoped to `deploy` job (`environment: production`); `build_site.py` validates SHA-256 and blocks symlinks/traversal |

---

## 6. Reproduction Instructions

From the repository root at commit `20750efe02d677e7ec7922bb781577bebe9f4c81`, with Python 3.11+ and `jsonschema` installed (and optional `namecoind`/`namecoin-cli` `nc28.0` on `PATH` for the live `-acceptnonstdtxn=0` proof in `B-03`):

```bash
PYTHON=/path/to/python3.12 audit-artifacts/draft22-targeted-security/run_all.sh
```

Expected exit code: `0` (all 5/5 standalone PoCs pass both positive exploit assertions and negative controls; full captured transcript in [`repro.log`](repro.log)).
