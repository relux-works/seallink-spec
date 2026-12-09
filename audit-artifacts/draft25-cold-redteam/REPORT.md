# Independent Cold-Start Cryptographic & Protocol Red-Team Audit Report — SealLink `v1.0.0-draft.25`

---

## 1. Executive Security Verdict: **`HOLD`**

**Recommendation:** **DO NOT** clear Unit 1 Core (`v1.0.0-draft.25`) into Unit 2 (`sl-pqc` + `rolling_owner`) or `v1.0.0-rc1` in its current state.

An independent, unanchored two-phase red-team audit of **SealLink `v1.0.0-draft.25`** uncovered **20 confirmed Class I exploits** (**4 BLOCKER**, **11 HIGH**, **5 MEDIUM**) and **4 confirmed Class II Spec-Only / Clean-Room Divergence vulnerabilities** (**1 HIGH**, **3 MEDIUM**) against unmodified commit `93eb5971579f5acc0088fda1f06384f96fe53363` under strict Draft 2020-12 JSON Schema validation (`enforce_schemas=True, require_jsonschema=True`). Every single Class I and Class II finding is backed by a standalone, strictly offline Python PoC containing both positive exploit assertions and explicit negative controls (`17/17` scripts passing via [`run_all.sh`](run_all.sh), full transcript in [`repro.log`](repro.log)).

### Why `HOLD` Is Mandatory

Four **BLOCKER** exploits directly break SealLink's core security guarantees across identity sovereignty, neutral dispute adjudication, and durable executor liveness:

1. **`F-01` [BLOCKER] — Retroactive `0x10` Cancellation Erasure (Identity Hijack) & Over-Cap `B_2` Recovery Bricking:** In `verify_origin_and_status`, an attacker (or normal post-cancel activity) pushing `B_1` past `max_name_history_entries` (`16,384`) **after** a legitimate pre-cap `0x10` cancellation (`h_cancel < h_promo`) causes `_binding_history_over_cap(nrec_pr, win_end)` to skip scheduling the already-finalized `0x10` cancellation — **retroactively un-cancelling `0x10` and hijacking the origin from `id/b1` to `id/b2`!** Independently, `_promote_pending_rec` calls `_binding_history_ok_until(cand_nrec_0c, h_promo)` with default `check_cap=True`, permanently bricking `B_1` with `ORIGIN_STATUS_INCOMPLETE` on an over-cap non-truncated `B_2` instead of deterministic `aborted_rec_invalid`.
2. **`F-02` [BLOCKER] — End-to-End Permanent `B_1` Bricking (Defeating `0x10` Cancel & `0x0c` Emergency Recovery) via `0x13 -> P2PKH B_2`:** Verified end-to-end through the **real** `ColdNamecoinObserver.build_chain_view()` piped into `Tier1Verifier.verify_origin_and_status()`. A compromised `B_1` hot key broadcasting a consensus-valid `0x13` pointing to a legacy P2PKH-registered `id/b2` (with a SegWit `T_offer` update) causes `ColdNamecoinObserver` (`nc_rpc_adapter.py:2394-2396`) to omit `id/b2` from `ChainView.names` while materializing `txs[b2_fu]`; `Tier1Verifier` (`seallink_verifier.py:7488-7578`) omits `_is_sw_v0_hex` and returns `(None, True)` -> **`ORIGIN_STATUS_INCOMPLETE` permanently**, even after `B_1` posts a valid `0x10` cancellation or `0x0c` emergency recovery!
3. **`F-03` [BLOCKER] — Complete Contract Arbiter / Moderator Disjointness & Party-Uniqueness Bypasses (4 Vectors):**
   - `_owner_policy_xonly_pks` ignores `kind == "branch"` (`both_of_2`/`either_of_2`/`arbiter_or_both`), letting a party's own `owner_policy` key act as neutral `moderator_key` / `arbiter_signing_policy`.
   - `_check_name_pin_actor` silently **fails open (`return None`)** on ANY `resolve_name` failure (omitted/expired/rotated name), bypassing `link.grant` and dormant `{"p": H}` disjointness.
   - Historical, replaced, vacated, `0x0f`-removed, and pre-emancipation ward guardians are omitted from `verify_origin_and_status()["slots"]`, allowing a ward's former guardian to collude as neutral contract moderator/arbiter.
   - `verify_verdict` and `verify_termination` never check party identity uniqueness (admitting self-contracts), and `_party_identity_key` assigns distinct keys to a ward party vs an autonomous party sharing identical `(name, registration)`.
4. **`F-04` [BLOCKER] — Unbounded Zero-Debit `agent/session` `op="halt"` `FencedJournal` Flooding via Bearer Sessions (Spec + Impl):** While `admit_and_reserve` caps `op="halt"` at `max(1, starts_ceiling)`, `verify_bearer_session` + `FencedJournal("session-use")` impose **zero cap** on zero-debit `op="halt"` calls (even with `starts.max == "0"`), appending unbounded durable `session-use` entries and advancing the external CAS witness on every call (25/25 ADMITs, `journal.pos 1 -> 26`).

In addition, **11 HIGH Class I findings** (`F-05`..`F-15`) expose historical `0x0b(log_seal)` erasure past `16,384` updates, unauthenticated/pre-refusal `FencedJournal` mutations across 3 major entrypoints (`admit_and_reserve`, `verify_migration(activate)`, `verify_credential`), an exponential backtracking CPU DoS in `check_whole_parent_budget_r85` (<5 KB schema-valid grant scaling `~3.8x` per `+2` items), 4 transport endpoint SSRF/case-dispatch/traversal bypasses (Spec + Impl), Witness-W parent-causality omission (accepting mempool/future/orphan parents), equivocating fork `ChainView.blocks[]` acceptance, 3 Tier-2 SPV historical `at_height` bricking bugs, FIDO2 `verify_statement` completely skipping `device_proof` while stamping `signer_class="device"`, a structured Mode 4b `verify_log_fraud` dead zone on root `L_0` sequence resets, a `single_use` `seal.vout = 0xFFFFFFFF` schema overflow bug (`seal_vout + 1 = 0x100000000`), and autonomous `0x0c` false bricking / ward `effective_binding` clobbering. Finally, **1 HIGH Class II normative contradiction (`C2-01`)** in `SPEC-05 §6:198` vs `:186/:189` causes spec-faithful clean-room Go/Rust verifiers to permanently self-brick on an honest root `L_0 seq == 1` reorg.

---

## 2. Audit Target, Runtime & Anti-Anchoring Protocol

| Attribute | Value |
| --- | --- |
| **Target Repository** | `https://github.com/relux-works/seallink-spec` |
| **Target Tag** | `v1.0.0-draft.25` (annotated tag object `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548`) |
| **Target Commit** | `93eb5971579f5acc0088fda1f06384f96fe53363` |
| **Target Tree** | `a974ab2ebef14acd141e7d84697e9a1edb97a81c` |
| **Delivery Branch** | `audit/draft25-cold-redteam` |
| **Phase 1 Checkpoint (Commit #1)** | `98da67ef07bd206191d860b105e911cead252441` ([`HYPOTHESES.md`](HYPOTHESES.md) — 35 blind spec-only hypotheses `H1-01`..`H5-09`, committed strictly before opening any file in `tools/`, `CHANGELOG.md`, `decisions/`, or git history) |
| **Runtime** | Python `3.14.4`, `jsonschema 4.19.2` + `referencing` (`enforce_schemas=True, require_jsonschema=True`, strict Draft 2020-12 enabled throughout; `namecoind` not installed; offline deterministic mocks used for RPC adapter PoC `F-02`) |
| **Repo Integrity** | Zero modifications to any file outside `audit-artifacts/draft25-cold-redteam/` |
| **PoC Suite Verification** | `17/17` standalone PoC scripts PASSED (`exit 0`, zero warnings); full log in [`repro.log`](repro.log) |

---

## 3. Master Findings Summary

### 3.1 Class I — Confirmed Spec + Implementation / Implementation Exploits (`20` Findings)

| ID | Severity | Scope | Phase-1 Ref | Summary | PoC Script |
| --- | --- | --- | --- | --- | --- |
| **`F-01`** | **BLOCKER** | Impl | `H3-01` | Post-`h_cancel` updates pushing `B_1` over cap retroactively erase pre-cap `0x10` cancellation (hijacking `B_1 -> B_2`); over-cap `B_2` bricks `B_1` with `ORIGIN_STATUS_INCOMPLETE` | [`poc_f01_origin_0x0c_cap_and_hijack.py`](pocs/poc_f01_origin_0x0c_cap_and_hijack.py) |
| **`F-02`** | **BLOCKER** | Impl (E2E) | `H3-04` | Real `ColdNamecoinObserver` + `Tier1Verifier` permanent `B_1` bricking (`ORIGIN_STATUS_INCOMPLETE`, unrecoverable via `0x10`/`0x0c`) via `0x13` targeting P2PKH-registered `B_2` | [`poc_f02_0x13_p2pkh_b2_brick.py`](pocs/poc_f02_0x13_p2pkh_b2_brick.py) |
| **`F-03`** | **BLOCKER** | Impl | `H4-01` | Contract arbiter/moderator disjointness & party uniqueness bypassed via: `branch` `owner_policy`, fail-open `resolve_name`, historical/emancipated ward guardians, duplicate parties | [`poc_f03_contract_disjointness_and_party_bypass.py`](pocs/poc_f03_contract_disjointness_and_party_bypass.py) |
| **`F-04`** | **BLOCKER** | **Spec + Impl** | `H5-03` | Unbounded zero-debit `agent/session` `op="halt"` `FencedJournal` flooding via `verify_bearer_session` even with `starts.max == "0"` | [`poc_f04_bearer_halt_journal_flood.py`](pocs/poc_f04_bearer_halt_journal_flood.py) |
| **`F-05`** | **HIGH** | Impl | `H2-02` | `stop-at-h_seg` bypasses `history_truncated=True` when `first_error_height` omitted; `_scan_confirmed_0x0b_breaks` erases `0x0b(log_seal)` past `max_history_steps`; `resolve_name(at_height)` ignores missing `prev_input` past `scan_cap` | [`poc_f05_history_truncation_and_0x0b_erasure.py`](pocs/poc_f05_history_truncation_and_0x0b_erasure.py) |
| **`F-06`** | **HIGH** | Impl | `H5-05`, `H4-05`, `H4-06` | Unauthenticated/pre-refusal `FencedJournal` mutations in `admit_and_reserve`/`verify_session_open` (forged depth-2 leaf -> `SEAL_SPENT`), `verify_migration(activate)` (ended source -> `SUBJECT_ENDED`), `verify_credential`/`notary`/`release` (`log-head`), and `verify_log_fraud` | [`poc_f06_preauth_journal_mutations.py`](pocs/poc_f06_preauth_journal_mutations.py) |
| **`F-07`** | **HIGH** | Impl | `H5-02` | Unbounded exponential backtracking CPU DoS in `check_whole_parent_budget_r85` (`O(64^1024)` without memoization/symmetry-breaking; <5 KB schema-valid grant scales `~3.8x` per `+2` items) | [`poc_f07_r85_exponential_dos.py`](pocs/poc_f07_r85_exponential_dos.py) |
| **`F-08`** | **HIGH** | **Spec + Impl** | `H1-06` | Transport endpoint SSRF (`fe80::1`, `localhost:80/admin`, `169.254.169.254/latest/meta-data`, `localhost.`), uppercase `Card.transports[].transport` dispatch bypass, and dot-segment/`%2e%2e` path traversal on `https://`/`ssh://`/`mls://` | [`poc_f08_transport_ssrf_and_dispatch.py`](pocs/poc_f08_transport_ssrf_and_dispatch.py) |
| **`F-09`** | **HIGH** | Impl | `H2-01` | `_tx_satisfies_witness_w()` omits parent-tx causality check, admitting confirmed Witness-W anchors/seals spending `in_mempool`, future-height (`h_p > h_tx`), or orphan-block parents | [`poc_f09_witness_w_parent_causality.py`](pocs/poc_f09_witness_w_parent_causality.py) |
| **`F-10`** | **HIGH** | Impl | `H2-04` | `check_chain_observation()` accepts conflicting fork `blocks = {H_A: 100, H_B: 100}` & far-future/non-monotonic `block_times`; `_check_provisional_auth_clock()` ignores `rebracket_tip.header_time` & `observation_bracket.consistent` | [`poc_f10_chainview_fork_and_provisional_clock.py`](pocs/poc_f10_chainview_fork_and_provisional_clock.py) |
| **`F-11`** | **HIGH** | Impl | `H2-05` | Tier-2 SPV historical `at_height` permanently bricked by post-`at_height` P2PKH theft (`unsupported_script`), post-`at_height` invalid owner value, and post-`at_height` updates exceeding `max_history_steps` | [`poc_f11_tier2_spv_at_height_bricking.py`](pocs/poc_f11_tier2_spv_at_height_bricking.py) |
| **`F-12`** | **HIGH** | Impl | `H1-05` | `verify_statement()` skips ALL `device_proof` / manifest / Merkle / seal / ceiling / `is_foreign_service` checks when `expected_policy` is FIDO2 while stamping `signer_class="device"` | [`poc_f12_statement_fido2_device_bypass.py`](pocs/poc_f12_statement_fido2_device_bypass.py) |
| **`F-13`** | **HIGH** | Impl | `H4-06` | Structured Mode 4b `verify_log_fraud()` dead zone & raw-vs-structured parity break: root `L_0` `seq >= 1 -> seq == 1` sequence reset across blocks is refused (`CHAIN_FRAME_INVALID`), while raw `cp_next_raw_hex` convicts cleanly | [`poc_f13_log_fraud_mode4b_deadzone.py`](pocs/poc_f13_log_fraud_mode4b_deadzone.py) |
| **`F-14`** | **HIGH** | **Schema + Impl** | `H5-01` | `schemas/grant.schema.json:196` uses `Vout` (`max 4294967295`) instead of `SealVout` (`max 4294967294`) on `single_use` grants, overflowing linkage `seal_vout + 1 = 4294967296` (wrapping to `0` in `uint32` Go/Rust verifiers) | [`poc_f14_single_use_seal_vout_overflow.py`](pocs/poc_f14_single_use_seal_vout_overflow.py) |
| **`F-15`** | **HIGH** | Impl | `H3-01` | Autonomous `0x0c` omits `allow_unspent_rec_fu` (falsely bricking valid unspent self-funded `B_2` with `ORIGIN_STATUS_INCOMPLETE`); ward `0x0c` clobbers `effective_binding.owner_policy` with internal `unknown_unspent_spk` | [`poc_f15_0x0c_unspent_auton_and_ward_clobber.py`](pocs/poc_f15_0x0c_unspent_auton_and_ward_clobber.py) |
| **`F-16`** | **MEDIUM** | **Schema + Impl** | `H4-05`, `H4-03`, `H4-07` | Superfluous `reorg_prev_*` accepted on cold start & `head_consistency_proof` on idempotent `seq >= 2`; superfluous `predecessor_terminal_denials_root` accepted on `ArtifactTicket` / `NotarizationTicketEntry`; `standard`-mode `absent_notary_proofs` ignored; `<=` unscoped `0x0b` overwrite | [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) |
| **`F-17`** | **MEDIUM** | Impl | `H2-03` | `resolve_role_policy` & `_first_role_change_height` update `baseline_owner_spk` on `O1 -> O2` transfer `<= recent_block_height` without clearing `O1`'s stale `baseline_entry = K1`, allowing `O2` publishing `K1` to evade `NAME_ROLE_CHANGED` | [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) |
| **`F-18`** | **MEDIUM** | **Schema + Impl** | `H1-07`, `H1-08` | `nostr.relays` accepts non-hex & off-curve map keys; `match_predicate('range')` admits `int >= 2^53`; nested `BranchKeySpec` `m-of-n` sub-clause dormant `{"p": H}` bypasses `_check_name_value_disjointness` | [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) |
| **`F-19`** | **MEDIUM** | **Schema + Impl** | `H5-04`, `H5-06` | `session-state.opener_auth_seal` typed as `Seal` instead of `RevocableSeal`; orphan `session-state(op="extend")` accepted by `append` & `replay`; `check_continuity` (`JOURNAL_FENCED`) vs `append` (`JOURNAL_LOST`) split when `external_witness is None`; `mail/read` `Uint64Str` `size_bytes` mismatch | [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) |
| **`F-20`** | **MEDIUM** | Impl | `H5-09` | `verify_rc1_gate._scan_whole_tree()` rejects symlinks (`120000`) but silently ignores uninitialized Git submodules / gitlinks (`mode 160000`), bypassing `--promoted-from` whole-tree diff | [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) |

### 3.2 Class II — Confirmed Spec-Only / Clean-Room Divergence Findings (`4` Findings)

| ID | Severity | Phase-1 Ref | Summary | PoC Script |
| --- | --- | --- | --- | --- |
| **`C2-01`** | **HIGH** | `H4-04` | **Normative Spec Contradiction:** `SPEC-05 §6:198` commands preserving persisted `log_root_height` on orphaned head reorgs, directly contradicting `:186/:189` (`log_root_height == confirmed_height` on root `L_0 seq == 1`). Python diverges from `:198` to stay alive, while spec-faithful clean-room Go/Rust verifiers permanently self-brick on an honest `L_0 seq == 1` reorg | [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) |
| **`C2-02`** | **MEDIUM** | `H2-04` | `verify_session_open` (`seallink_verifier.py:19066`) enforces Risk Class 1 (`3600s`) instead of `SPEC-02 §4:187` & `SPEC-06 §5:177`-mandated Risk Class 2 (`5400s`), falsely refusing valid session opens at `3600 < tip_age <= 5400` | [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) |
| **`C2-03`** | **MEDIUM** | `H3-05` | `F-16` unknown pre-trigger SPK fail-closed check (`seallink_verifier.py:6670, 7298, 7310`) covers only `unknown_unspent_spk`, missing unspent pre-trigger `unsupported_script` (legacy P2PKH hiding `k_w_adult`), allowing post-trigger `0x0c` emancipation to `autonomous` reusing the hidden key | [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) |
| **`C2-04`** | **MEDIUM** | `H2-06`, `H1-05` | Standalone `bits_to_target()` lacks `SetCompact` 256-bit overflow guard (`PROFILE-artifact-v1 §3.1`); `SPEC-01:93` `allow_localhost_fido2` vs `allow_http_localhost` naming mismatch & omitted `expected_hosts` in `verify_federation_disclosure`; `nc_rpc_adapter.pre_effect_recheck` omits `require_spender_tx=True`; hardcoded `"main"` network defaults | [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) |

---

## 4. Detailed Class I Findings

### `F-01` [BLOCKER, Class I — `H3-01`] Retroactive `0x10` Cancellation Erasure (Identity Hijack) & Over-Cap `B_2` Recovery Bricking

- **Locations:**
  - `tools/seallink_verifier.py:7826-7859` (`verify_origin_and_status` Phase 4 `0x10` scheduling)
  - `tools/seallink_verifier.py:7205-7206` (`_promote_pending_rec`)
  - Normative refs: `SPEC-04 §6 (SL-ORIG-013, SL-ORIG-014)`
- **Root Cause:**
  1. When scanning `B_1` for `0x10` cancellations inside `[h_rec, h_promo)`, lines `7826-7838` evaluate `self._binding_history_over_cap(nrec_pr, win_end)` where `win_end = min(h_promo - 1, eval_h)`. If `B_1` validly confirms a pre-cap `0x10` cancellation at `h_cancel < h_promo` (e.g., update #2 `<= cap`) and subsequently receives ordinary renewals or attacker-assisted updates **between `h_cancel` and `h_promo - 1`** pushing total `B_1` updates `<= win_end` over `max_name_history_entries` (`16,384`), `b1_over_cap` becomes `True` and the verifier **skips scheduling the already-finalized pre-cap `0x10` cancellation**! (Identical bug on `pending_reb` at `L7850-7854`, plus eager truncation check at `L7832-7835`.)
  2. In `_promote_pending_rec` (`L7205-7206`), validating the recovery target `cand_nrec_0c` invokes `_binding_history_ok_until(cand_nrec_0c, h_promo)` with default `check_cap=True`. For a non-truncated over-cap `B_2`, this returns `ORIGIN_STATUS_INCOMPLETE` instead of checking `_binding_history_over_cap` first and aborting deterministically as `aborted_rec_invalid` per `SPEC-04 §6`.
- **Security Impact:**
  - **Exploit A (Identity Hijack):** A legitimate owner who cancels a hostile `0x0c` recovery at `h = 210` (well under cap) sees their cancellation retroactively erased once `B_1` crosses `max_name_history_entries` before `h_promo`, silently transferring the origin to the attacker's `id/b2`!
  - **Exploit B (Permanent Recovery Bricking):** Any `0x0c` candidate targeting a non-truncated over-cap `B_2` permanently bricks `B_1` with `ORIGIN_STATUS_INCOMPLETE` instead of keeping `B_1` alive.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f01_origin_0x0c_cap_and_hijack.py`
  - Confirmed: Exploit A hijacked `id/b1 -> id/b2` (`outcome == "promoted"`) when updates at `h=260, 270, 280` pushed `B_1` to 5 updates (`> cap=4`) after a pre-cap `0x10` at `h=210`; negative controls at `tip=250` and `tip=360` with 4 updates (`<= cap=4`) kept `id/b1` alive (`cancelled_restored`). Exploit B returned `(None, "ORIGIN_STATUS_INCOMPLETE")` on non-truncated over-cap `B_2` (`5 > 4`); negative control with `B_2` at `<= cap` promoted cleanly.
- **Recommended Fix:**
  1. Scan `B_1` sequentially in block/update order strictly up to `max_name_history_entries`: honor any valid `0x10` cancellation whose own update index is `<= max_name_history_entries` (regardless of later updates pushed after `h_cancel`).
  2. In `_promote_pending_rec` (and `_validate_0x13_onchain`), check `if self._binding_history_over_cap(cand_nrec_0c, h_promo) and self._binding_history_ok_until(cand_nrec_0c, h_promo, check_cap=False): _abort_rec_invalid(); return None` strictly before checking truncation.

---

### `F-02` [BLOCKER, Class I — `H3-04` + `nc_rpc_adapter.py`] End-to-End Permanent `B_1` Bricking (Defeating `0x10` Cancel & `0x0c` Recovery) via `0x13` Targeting Legacy P2PKH `B_2`

- **Locations:**
  - `tools/nc_rpc_adapter.py:2394-2396` (`ColdNamecoinObserver._resolve_actionable_tracked_0x13`)
  - `tools/seallink_verifier.py:7488-7578` (`Tier1Verifier._validate_0x13_onchain`)
  - Normative refs: `SPEC-04 §6.1 (SL-ORIG-017)`, `SPEC-02 §5.1`
- **Root Cause:**
  - When a `NAME_UPDATE` on `B_1` carries an `OP_RETURN 0x13` referencing a `b2_reg_txid:vout` whose `OP_NAME_FIRSTUPDATE` has a **legacy P2PKH** trailing scriptPubKey (while a later SegWit `NAME_UPDATE` on `id/b2` produces a SegWit `T_offer` consent output spent by `B_1`'s `0x13` tx):
    1. `ColdNamecoinObserver` (`nc_rpc_adapter.py:2394-2396`) checks `if not _is_sw_v0_hex(b2_parsed.get("trailing_script_pubkey", "")): collected_txs[b2_tid] = b2_txd; return None`. It **materializes `txs[b2_fu]` into `ChainView.txs`**, yet **skips calling `name_history("id/b2")`** (so `"id/b2"` is absent from `ChainView.names`).
    2. `Tier1Verifier._validate_0x13_onchain` (`seallink_verifier.py:7480-7499`) parses `b2_fu` from `ChainView.txs` **without** checking `_is_sw_v0_hex(parsed_b2_txo["trailing_script_pubkey"])`, validates `T_offer` (`b2_offer_tx:1` matches `b2_name_bytes_opt`), and hits `L7577: if b2_name is None or b2_nrec is None: return None, True` -> **`ORIGIN_STATUS_INCOMPLETE`!**
- **Security Impact:**
  - A compromised `B_1` hot key (the exact threat model `dual_party_delayed` `0x0c` emergency recovery exists to survive!) can broadcast one cheap, consensus-valid Namecoin `0x13` targeting a P2PKH-registered `id/b2`, **permanently and irreversibly bricking the origin** across every verifier running `ColdNamecoinObserver + Tier1Verifier`. Neither a subsequent `0x10` cancellation nor `0x0c` emergency recovery can rescue the origin because `b2_fu` is immutably P2PKH on chain and `_validate_0x13_onchain` halts at `h_13` before processing later events.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f02_0x13_p2pkh_b2_brick.py` (runs real `ColdNamecoinObserver.build_chain_view()` piped directly into `Tier1Verifier.verify_origin_and_status()`).
  - Confirmed: With P2PKH `b2_fu` (even with valid `0x10` cancellation at `h=135`), `"id/b2" not in cv["names"]` and `verify_origin_and_status` returned `(None, "ORIGIN_STATUS_INCOMPLETE")`. Negative control with identical graph using SegWit `b2_fu` discovered `"id/b2"`, cancelled `0x13` cleanly at `h=135`, and preserved `st["binding"]["name"] == "id/b1"` (`err is None`).
- **Recommended Fix:**
  - In `seallink_verifier.py:7491-7499`, immediately return `(None, False)` (deterministically inert `0x13`) whenever `parsed_b2_txo["trailing_script_pubkey"]` is not a native SegWit v0 scriptPubKey (`P2WPKH` or `P2WSH`), matching `nc_rpc_adapter.py:2394` and `SPEC-04 §6.1` (non-SegWit `B_2` can never satisfy Witness Profile `W`).

---

### `F-03` [BLOCKER, Class I — `H4-01`] Contract Arbiter / Moderator Disjointness & Party-Uniqueness Bypasses (4 Independent Vectors)

- **Locations:**
  - `tools/seallink_verifier.py:15364-15371` (`_owner_policy_xonly_pks`)
  - `tools/seallink_verifier.py:15384-15385` (`_check_name_pin_actor`)
  - `tools/seallink_verifier.py:15422-15433`, `8414-8424`, `8888-8890`, `9125` (ward historical/emancipated guardians)
  - `tools/seallink_verifier.py:16653-16662`, `15441-15909` (`_party_identity_key`, `verify_verdict`, `verify_termination`)
  - Normative refs: `SPEC-05 §2.3, §3 (SL-CONT-003, SL-CONT-006)`
- **Root Cause:**
  1. **Branch `owner_policy` Blind Spot (`L15364-15371`):** `_owner_policy_xonly_pks` handles only `kind in ("key", "multisig")`, returning an empty set for `kind == "branch"` (`both_of_2`, `either_of_2`, `arbiter_or_both`) — allowing a party's own `owner_policy` key to serve as neutral `moderator_key` or `arbiter_signing_policy`.
  2. **Fail-Open `resolve_name` (`L15384-15385`):** `_check_name_pin_actor` executes `if nerr or nrec is None: return None`, silently **skipping** `link.grant` and dormant `{"p": H}` collision checks whenever a party's name is omitted from `ChainView`, expired, or rotated!
  3. **Omitted Historical / Emancipated Ward Guardians (`L15422-15433`, `L8414-8424`):** `verify_origin_and_status` omits `"slots"` on emancipated (`capacity == "autonomous"`) origins and drops replaced/vacated/`0x0f`-removed guardians from `slots`, so `_check_contract_neutral_actor_disjointness` never checks a ward's historical or pre-emancipation guardians against `moderator_key` / `arbiter_signing_policy`.
  4. **Party-Uniqueness Bypasses (`L15441-15909`, `L16653-16662`):** Neither `verify_verdict` nor `verify_termination` checks party uniqueness at all (admitting self-contracts where both parties share the exact same `(name, registration)`!). Additionally, `_party_identity_key` keys ward parties by `("ward", ward_origin_id)` vs autonomous parties by `("name", name, reg)`, letting one entity appear as both ward and autonomous party in `verify_contract_assents`.
- **Security Impact:**
  - Complete breakdown of neutral third-party dispute adjudication: a contracting party (or a ward's former guardian) can unilaterally issue binding `0x03` verdicts or `0x08` arbiter terminations, or construct self-dealing contracts.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f03_contract_disjointness_and_party_bypass.py`
  - Confirmed all 4 vectors (`ADMIT` on `verify_verdict` for branch `owner_policy`, omitted `id/bob`, emancipated ward's former guardian `k_g1_g`, and duplicate-party self-contract; plus `_party_identity_key(p_ward) != _party_identity_key(p_auto)`) alongside negative controls refusing `WIRE_SIGNATURE`.
- **Recommended Fix:**
  1. Reuse `Tier1Verifier._extract_policy_pubkeys(owner_policy)` (which recursively extracts all `BranchKeySpec` keys) inside `_owner_policy_xonly_pks`.
  2. Fail closed (`return nerr or "NAME_NOT_FOUND"`) in `_check_name_pin_actor` rather than `return None` when `resolve_name` fails (using `at_height=h_verdict` when verifying historical verdicts).
  3. Return a complete `historical_guardians` set from `verify_origin_and_status` (covering all initial, active, vacated, replaced, and `0x0f`-removed guardians even after emancipation) and enforce disjointness against it.
  4. Enforce party identity uniqueness in `verify_verdict` and `verify_termination` as well as `verify_contract_assents`, checking uniqueness across **both** `ward_origin_id` AND canonical `(name, registration)` (plus resolved origin ID if `link.origin` is present).

---

### `F-04` [BLOCKER, Class I — `H5-03` (Spec + Impl)] Unbounded Zero-Debit `agent/session` `op="halt"` `FencedJournal` Flooding via Bearer Sessions

- **Locations:**
  - `tools/seallink_verifier.py:20276-20376` (`verify_bearer_session`), `1786-1799` (`FencedJournal` `session-use`)
  - Normative refs: `SPEC-06 §2.2`, `profiles/PROFILE-agent-v1.md:107`
- **Root Cause:**
  - `admit_and_reserve` enforces a hard cap `max(1, starts_ceiling)` on zero-debit `agent/session` `op="halt"` invocations (so even `starts.max == "0"` permits exactly 1 emergency halt).
  - However, `verify_bearer_session` (and `SPEC-06 §2.2` / `PROFILE-agent-v1.md:107`) applies **no such cap** to `agent/session` `op="halt"` over an open bearer session (where `starts` debit is `0`). Every repeated `op="halt"` call passes quota checks, appends a new durable `session-use` entry to `FencedJournal`, and advances the external CAS witness!
- **Security Impact:**
  - Any grantee holding a bearer session token (even with `starts.max == "0"`, zero remaining quota!) can permanently flood the executor's append-only `FencedJournal` and exhaust CAS witness storage/IOPS at zero quota cost.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f04_bearer_halt_journal_flood.py`
  - Confirmed: Opening a bearer session with `starts.max == "0"` and issuing 25 consecutive `verify_bearer_session(..., action="agent/session", arguments={"op": "halt", ...})` calls yielded `25/25 ADMIT` and advanced `journal.pos` from `1 -> 26`. Negative control on `admit_and_reserve` with identical grant capped `op="halt"` strictly at 1 (`ADMIT`, `QUOTA_EXCEEDED`, `QUOTA_EXCEEDED`, `journal.pos == 1`).
- **Recommended Fix:**
  - Track per-session (and per-grant) `agent/session` `op="halt"` usage in `FencedJournal` (both `session-use` and `reservation`) and enforce the exact same `max(1, starts_ceiling)` (or `1` for `duration`-only) bound uniformly across `admit_and_reserve` AND `verify_bearer_session` — and codify this requirement explicitly in `SPEC-06 §2.2` and `PROFILE-agent-v1.md`.

---

### `F-05` [HIGH, Class I — `H2-02`] Omitted `first_error_height` Truncation Bypass, `0x0b(log_seal)` Erasure Past `16,384` Updates, & Missing `prev_input` Past `scan_cap`

- **Locations:**
  - `tools/seallink_verifier.py:3550`, `4099` (`resolve_name`, `_scan_confirmed_0x0b_breaks`)
  - `tools/seallink_verifier.py:4075-4141`, `10370-10372` (`_scan_confirmed_0x0b_breaks`)
  - `tools/seallink_verifier.py:3557-3559`, `3663-3667` (`resolve_name(at_height=...)`)
  - Normative refs: `SPEC-02 §3.3 (SL-LDGR-007)`, `SPEC-05 §4.1, §6`
- **Root Cause:**
  1. **Omitted `first_error_height` Bypass (`L3550`, `L4099`):** When `rec["history_truncated"] is True` and `first_error_height` is omitted (`None`), the `stop-at-h_seg` guard checks `if feh_u is None or feh_u < stop_h` inconsistently (returning `NAME_HISTORY_UNAVAILABLE` only when `feh` is checked on one branch, while skipping truncation rejection once a post-`at_height` custody break is encountered in `resolve_name` / `_scan_confirmed_0x0b_breaks`), hiding pre-break truncation and pre-break `0x0b` compromise records.
  2. **`0x0b(log_seal)` Erasure Past `max_history_steps` (`L4075-4141`):** `_scan_confirmed_0x0b_breaks(..., at_height=...)` caps its extraction loop at `scan_cap = min(len(updates), self.max_history_steps)`! If an owner legitimately issues a `0x0b(role="log_seal")` freeze at update #`max_history_steps + 1` (in an unbroken lineage with `history_truncated=False`), `_scan_confirmed_0x0b_breaks` silently ignores it instead of scanning the unbroken segment or failing closed `NAME_HISTORY_UNAVAILABLE` — allowing a compromised `0x14` log to remain unfrozen!
  3. **Missing `prev_input` Ignored Past `scan_cap` (`L3557-3559`, `L3663-3667`):** In `resolve_name(at_height=...)`, non-`SLNK` updates past `scan_cap` skip `prev_input` continuity verification instead of failing closed `NAME_HISTORY_UNAVAILABLE`.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f05_history_truncation_and_0x0b_erasure.py`
  - Confirmed all 3 sub-exploits + negative controls (explicit `first_error_height < h_seg` fails closed, pre-cap `0x0b` is detected, pre-cap missing `prev_input` returns `NAME_HISTORY_UNAVAILABLE`).
- **Recommended Fix:**
  - Treat `history_truncated=True` with `first_error_height=None` as unconditionally `NAME_HISTORY_UNAVAILABLE` (earliest error height unknown -> could precede `h_seg`).
  - Whenever `len(updates) > self.max_history_steps` before reaching a custody break (`h_seg`), fail closed `NAME_HISTORY_UNAVAILABLE` in both `resolve_name(at_height=...)` and `_scan_confirmed_0x0b_breaks(...)` rather than silently truncating the scan.

---

### `F-06` [HIGH, Class I — `H5-05` + `H4-05` #3 + `H4-06` #5] Universal Authenticate-Before-Write `FencedJournal` Bypasses (4 Entrypoints)

- **Locations:**
  - (a) `tools/seallink_verifier.py:16759-16817`, `17173-17184`, `19155-19164` (`_backing_grant_preauth_ok` -> `admit_and_reserve`, `verify_session_open`)
  - (b) `tools/seallink_verifier.py:20429`, `20487-20498` (`verify_migration(mode="activate")`)
  - (c) `tools/seallink_verifier.py:9810`, `10062`, `13584-13609`, `13892` (`verify_credential`, `verify_notary_act`, `verify_release` -> `_verify_log_tracked_item`)
  - (d) `tools/seallink_verifier.py:12563 -> 10882 -> 11605` (`verify_log_fraud` -> `_authenticate_predecessor_chain`)
  - Normative refs: `SPEC-06 §4`, `SPEC-07 §2`, `SPEC-05 §4.2, §6`
- **Root Cause:**
  - **(a) Forged Depth-2 Leaf Grant:** `_backing_grant_preauth_ok` validates `root_grant`'s issuer signature and `leaf_grant.executor`, but **never checks `"delegate" in root_gp`** and **never verifies `leaf_grant`'s delegate signature!** Any unauthenticated attacker reusing any publicly visible valid `root_grant` targeting `executor_cfg` (even a non-delegating grant!) + a forged depth-2 `leaf_grant` naming an attacker `recipient.mode="name"` with a spent `sets.auth` seal triggers durable `SEAL_SPENT` closure writes into the executor's `FencedJournal` despite returning `REFUSE`.
  - **(b) Unauthorized `verify_migration(mode="activate")`:** `eff_journal = journal` is passed into `_verify_rebound_pin` for `source_executor` immediately after checking `source_executor`'s signature — **before** verifying `holder_assent`, `dest_accept_stmt`, or `fencing_statement`. A rogue ended `source_executor` can inject durable `SUBJECT_ENDED` closures into `dest_executor`'s `FencedJournal` without any authorization from holder or destination.
  - **(c) Unauthenticated `log-head` Commits on Refused Credentials/Notary Acts/Releases:** `verify_credential`, `verify_notary_act`, and `verify_release` call `_verify_log_tracked_item` with `_defer_log_heads=None`, causing `verify_log_checkpoint(..., journal=journal, is_head=True)` to commit durable `log-head` (and predecessor terminal) entries **before** checking `cp.log_id`, `batch_proof`, or the item's signature!
  - **(d) Premature Closures in `verify_log_fraud`:** `verify_log_fraud` passes live `journal` into `_authenticate_predecessor_chain` (`L12563`) before proving fraud, allowing premature closures on refused fraud submissions.
- **Security Impact:**
  - Unauthenticated remote attackers can pollute executor/verifier `FencedJournal`s, burn CAS witness advances, and force persistent closure/log-head state transitions on refused requests.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f06_preauth_journal_mutations.py`
  - Confirmed all 3 primary PoC vectors (`j_exp.pos == 1` with `SEAL_SPENT`, `SUBJECT_ENDED`, and `log-head` written on `REFUSE`), each paired with a zero-write (`j_neg.pos == 0`) negative control.
- **Recommended Fix:**
  - In `_backing_grant_preauth_ok`, require `isinstance(root_gp.get("delegate"), dict)` and verify `leaf_grant`'s signature against `root_gp["delegate"]["key"]` (plus `leaf_gp["parent"]["grant_id"] == object_id(root_gp)`) before returning `True`.
  - In `verify_migration(activate)`, defer all `eff_journal` mutations until **after** authenticating `dest_accept_stmt`, `holder_assent`, and `fencing_statement`.
  - In `verify_credential`, `verify_notary_act`, `verify_release`, and `verify_log_fraud`, pass `_defer_log_heads=[]` / read-only closure buffers and flush to `journal` strictly after full verification succeeds (mirroring `verify_artifact_ticket`).

---

### `F-07` [HIGH, Class I — `H5-02`] Unbounded Exponential Backtracking CPU DoS in `check_whole_parent_budget_r85()`

- **Locations:**
  - `tools/seallink_ref.py:3491-3510` (`check_whole_parent_budget_r85` `_assign(idx)`)
  - Callers: `seallink_verifier.py:17378`, `18043`, `18385`, `19317`, `20166`, `20172`
- **Root Cause:**
  - `_assign(idx)` performs plain recursive depth-first backtracking across `item_cands` (up to `16 groups * 64 template caps = 1024` items) × `parent_capabilities` (up to `64` parent caps) with **no memoization, no symmetry breaking across identical parent capabilities, and no node/step budget** (`O(64^1024)` worst case).
  - With just 2 identical parent capabilities each having odd budget `2m + 1` and `n = 2m + 1` template capabilities each demanding `2` units, total capacity `4m + 2 == total_demand` passes the aggregate pool check, while pigeonhole unsatisfiability is discovered only at leaf depth `n`, forcing exploration of all `~2^n` symmetric partitions.
- **Security Impact:**
  - A single `< 5 KB` schema-valid delegating grant freezes any verifier executing `admit_and_reserve`, `verify_session_open`, `verify_bearer_session`, `_verify_backing_grant_chain`, or `_verify_contract_disclosed_clauses` indefinitely (`n = 63`, well within a single template's 64-cap schema limit, extrapolates to `> 10^12x` slower than `n = 17`).
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f07_r85_exponential_dos.py`
  - Confirmed on a `4854 B` strict Draft 2020-12 schema-valid grant: `n=11: 0.63 ms`, `n=13: 2.23 ms`, `n=15: 8.14 ms (x3.66)`, `n=17: 31.04 ms (x3.81)`. Negative control (`n=63` satisfiable): `0.20 ms`.
- **Recommended Fix:**
  - Deduplicate/canonicalize identical parent capability buckets (or skip already-tried identical residual `(pcap_remaining_tuple)` states at each recursion level), memoize `(idx, canonical_state)`, and enforce a strict hard search-node budget failing closed `GRANT_EXCEEDS_PARENT` (or require explicit `parent_capability_index` binding in `delegate.groups[].template.capabilities[]` in the spec).

---

### `F-08` [HIGH, Class I — `H1-06` (Spec + Impl)] Transport Endpoint SSRF, Private IPv6/Loopback/Metadata, Case-Dispatch, & Path-Traversal Bypasses

- **Locations:**
  - `tools/seallink_verifier.py:354-430` (`_validate_transport_endpoint`), `tools/seallink_ref.py` (`validate_https_uri`)
  - `schemas/card.schema.json:45` (`transports[].transport`)
  - Normative ref: `SPEC-01 §7 Step 9b.2`
- **Root Cause:**
  1. **Opaque `<scheme>:<opaque>` SSRF Smuggling (Spec + Impl, `L399-413`):** Any colon-bearing non-public address whose prefix matches `^[a-z][a-z0-9+.-]{1,15}:` and whose suffix isn't purely digits falls into the opaque URI fallback — admitting unbracketed private IPv6 literals (`fe80::1`, `fc00::1`, `fd12:3456::1`) and `host:port/path` internal URLs (`localhost:80/admin`, `a.localhost:80/x`, `meta.internal:80/x`) on **both** `seallink-card/1` and `seallink-statement/1(transport-binding)`.
  2. **Colon-Free Metadata/Loopback Path Bypass (`L423-430`):** Checks `low in LOCATOR_NONPUBLIC_DNS_NAMES`, `low.endswith(...)`, or `_TRANSPORT_BARE_IP_LIKE_RE.fullmatch(addr)` against the **entire** string, so appending `/path` or a trailing dot bypasses all checks (`169.254.169.254/latest/meta-data`, `127.0.0.1/admin`, `localhost.`, `localhost/admin` all ADMIT!).
  3. **Uppercase `Card.transports[].transport` Dispatch Bypass (`schemas/card.schema.json:45`, `L361-372, 416`):** `card.schema.json` permits uppercase `transport` (`"HTTPS"`, `"NOSTR"`, `"HTTPS-TLS-SPKI"`, `"EMAIL"`), while `_validate_transport_endpoint` compares lowercase literals — letting `"HTTPS"` carry `"fe80::1"` or `"mls://..."`, while `"EMAIL"` falsely refuses valid `"alice@example.org"`.
  4. **Path Traversal & Empty Segments (`L365, 384, 395`):** `https://example.org/../etc`, `https://example.org/%2e%2e/etc`, `ssh://example.com/%2e%2e/etc`, `ssh://example.com//etc`, and `mls://example.com/%2e%2e/etc` all ADMIT.
- **Security Impact:**
  - SSRF against cloud metadata (`169.254.169.254`), loopback (`127.0.0.1`, `localhost`), and link-local/ULA IPv6 (`fe80::/10`, `fc00::/7`) endpoints when SealLink clients/agents dial card or `transport-binding` addresses; directory traversal on downstream HTTP/SSH/custom URL fetchers.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f08_transport_ssrf_and_dispatch.py`
  - Confirmed all 4 exploit classes across both `seallink-card/1` and `seallink-statement/1(transport-binding)` + 8 negative controls refusing `WIRE_STRING`.
- **Recommended Fix:**
  - Tighten `schemas/card.schema.json` `transports[].transport` to lowercase (`^[a-z0-9._-]{1,64}$`) and normalize case in dispatch.
  - Before accepting opaque `<scheme>:<opaque>`, reject any address that parses as an IPv6 literal (`ipaddress.ip_address`), contains `::`, or whose `<host>:<port>/...` authority fails `is_public_locator_host`.
  - In the colon-free branch, strip any `/path` and trailing `.` before checking IP/nonpublic host rules.
  - Enforce RFC 3986 percent-decoded dot-segment (`..`, `.`, `%2e`) and empty-segment (`//`) bans uniformly across `https://`, `ssh://`, and custom authority-bearing URIs — and tighten `SPEC-01 §7 Step 9b.2` accordingly.

---

### `F-09` [HIGH, Class I — `H2-01` #3] `_tx_satisfies_witness_w()` Omits Parent-Transaction Causality Across All Witness-W Anchors & Seals

- **Locations:**
  - `tools/seallink_verifier.py:2895-3002` (`_tx_satisfies_witness_w`)
  - Affected callers: `evaluate_seal`, `evaluate_single_use_seal`, and every `0x03`, `0x04`, `0x05`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x0c`..`0x0f`, `0x11`..`0x14` anchor/spend check outside `0x01`/`0x02`.
  - Normative ref: `SPEC-02 §2.2:68`
- **Root Cause:**
  - `_tx_satisfies_witness_w(tx, chain)` retrieves `pout = chain.get_output(inp["prev_txid"], inp["prev_vout"])` (or falls back to `inp["prevout_script_pubkey_hex"]`) to validate the witness scriptPubKey, but **never checks** whether `prev_txid` is confirmed on the active chain at `confirmed_height <= h_tx`!
- **Security Impact:**
  - A confirmed anchor or seal-creation transaction spending an `in_mempool` parent, a future-height parent (`h_parent = 120 > h_tx = 105`), or an orphan/unlisted-block parent (block hash absent from `blocks[]`) passes `_tx_satisfies_witness_w` and `evaluate_seal` as `"unspent"`, violating `SPEC-02 §2.2:68` and allowing inconsistent/poisoned `ChainView` snapshots to authenticate invalid transactions.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f09_witness_w_parent_causality.py`
  - Confirmed: `mempool_parent`, `future_parent` (`120 > 105`), and `orphan_parent` all passed `_tx_satisfies_witness_w == True` and `evaluate_seal == ("unspent", None, None)`. Negative control (non-empty `script_sig_hex`) refused `("unavailable", "CHAIN_TX_CONSTRUCTION", None)`.
- **Recommended Fix:**
  - Inside `_tx_satisfies_witness_w(tx, chain)`, when `chain is not None` and `tx` is confirmed at `h_tx = self._tx_confirmed_height(tx, chain)`, require every input's `prev_txid` (when present in `chain`) to have `prev_h = self._tx_confirmed_height(prev_tx, chain)` with `prev_h is not None and prev_h <= h_tx` (and forbid `in_mempool` or unlisted-block parents on confirmed txs).

---

### `F-10` [HIGH, Class I — `H2-04` #1 & #2] `ChainView` Fork-Equivocating `blocks[]` / Future `block_times` & Provisional Auth Clock Bypasses

- **Locations:**
  - `tools/seallink_verifier.py:2749-2756` (`check_chain_observation`)
  - `tools/seallink_verifier.py:4883-4898` (`_check_provisional_auth_clock`)
  - `tools/nc_rpc_adapter.py:2884` (`fresh["now"]` overwrite)
  - Normative refs: `SPEC-02 §2.2:66`, `SPEC-02 §4 (SL-LDGR-015)`
- **Root Cause:**
  1. `check_chain_observation` checks only `blocks.get(tip_hash) == tip_height` — it never enforces that heights in `blocks[]` are unique (1-to-1) and `<= tip_height`, nor that `block_times` are monotonic and within future-time bounds (`<= now + S`). Two conflicting fork blocks at height `100` (`{H_A: 100, H_B: 100}`) plus far-future `block_times` pass `check_chain_observation` cleanly, allowing conflicting transactions from both forks at height `100` to verify as confirmed simultaneously!
  2. `_check_provisional_auth_clock` omits verifying `rebracket_tip.header_time - rb_now <= S` and omits `observation_bracket.consistent`, accepting provisional auth challenges on inconsistent brackets with far-future `rebracket_tip.header_time`.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f10_chainview_fork_and_provisional_clock.py`
  - Confirmed: `blocks={H_A: 100, H_B: 100, H_tip: 150}` with `now + 999999` block time returned `check_chain_observation == None` and both fork txs returned `_tx_confirmed_height == 100`; inconsistent bracket + `header_time = now + 100000` returned `_check_provisional_auth_clock == None`. Negative controls caught mismatched tip height (`CHAIN_OBSERVATION_VOID`) and `rb_now < now` (`CHAIN_CLOCK_ERROR`).
- **Recommended Fix:**
  - In `check_chain_observation`, enforce bijectivity (`len(set(blocks.values())) == len(blocks)`), `0 <= h <= tip_height`, and valid bounded `block_times` (returning `CHAIN_OBSERVATION_VOID` / `CHAIN_CLOCK_ERROR`).
  - In `_check_provisional_auth_clock`, enforce `rebracket_tip.header_time - rb_now <= S` (when present) and reject `observation_bracket.consistent is False`.

---

### `F-11` [HIGH, Class I — `H2-05`] Tier-2 SPV Historical `at_height` Permanent Bricking Across 3 Divergences from Tier-1

- **Locations:**
  - `tools/seallink_ref.py:4639-4641` (`verify_segwit_name_update_proof`)
  - `tools/seallink_verifier.py:14987-14988`, `15020`, `15039-15050` (`verify_tier2_name_history_page`)
  - Normative refs: `SPEC-02 §3.3:153`, `PROFILE-artifact-v1 §3`
- **Root Cause:**
  1. **Post-`at_height` P2PKH Theft (`seallink_ref.py:4639-4641`, `seallink_verifier.py:15020`):** `verify_segwit_name_update_proof` rejects any non-SegWit trailing scriptPubKey (e.g., legacy P2PKH) outright with `(False, None)` -> `TICKET_PROOF_INVALID`, instead of treating a SegWit -> `unsupported_script` transfer strictly after `at_height` as a `stop-at-h_seg` custody break.
  2. **Post-`at_height` Invalid Owner Value (`L15044-15050`):** Enforces UTF-8 / Restricted JCS / case-fold alias checks even on updates strictly **after** `at_height`, returning `TICKET_PROOF_INVALID` (diverging from Tier-1 `resolve_name:3609-3610` which ignores post-`at_height` values).
  3. **Post-`at_height` Cap Overflow (`L14987-14988`):** Counts updates strictly after `at_height` against `max_history_steps` (`16,384`), returning `NAME_HISTORY_UNAVAILABLE` even when `at_height` was already cleanly verified.
- **Security Impact:**
  - A thief who compromises a release issuer's or notary's Namecoin name and performs a single P2PKH transfer (or posts a non-JCS value or `> 16,384` updates) **permanently bricks all historical Tier-2 SPV artifact/release verification** for previously valid `at_height` snapshots, breaking Tier-1/Tier-2 parity.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f11_tier2_spv_at_height_bricking.py`
  - Confirmed all 3 bricking modes on consensus-valid regtest SPV pages at `at_height=1` (`TICKET_PROOF_INVALID`, `TICKET_PROOF_INVALID`, `NAME_HISTORY_UNAVAILABLE`) + clean `ADMIT` negative control.
- **Recommended Fix:**
  - In `verify_segwit_name_update_proof`, distinguish a consensus-valid spent-by-SegWit `NAME_UPDATE` whose **new** trailing scriptPubKey is `unsupported_script` (returning `new_owner_unsupported=True`) so `verify_tier2_name_history_page` treats it as an immediate `stop-at-h_seg` custody break when `uh > at_height`.
  - When `at_height is not None` and `uh > at_height`, skip non-`SLNK` value JCS/UTF-8 refusal (matching Tier-1 `resolve_name`) and do not let post-`at_height` updates fail on `max_history_steps` once a custody break is reached (or handle `0x0b` bounds identically to Tier-1).

---

### `F-12` [HIGH, Class I — `H1-05` 2nd-order] `verify_statement()` Silently Skips ALL `device_proof` Verification When `expected_policy` Is FIDO2

- **Locations:**
  - `tools/seallink_verifier.py:16144-16151`, `16202-16227`, `16316-16330` (`verify_statement`)
  - Normative ref: `SPEC-03 §3.1:102`
- **Root Cause:**
  - Line `16149` explicitly permits passing **both** `device_proof != None` and a FIDO2 `expected_policy` (`alg in {"fido2-es256", "fido2-eddsa"}`).
  - Line `16202` enters `if expected_policy is not None:`, completely bypassing `elif device_proof is not None:` (`L16317`) — skipping `is_foreign_service` ban, `owner_manifest` resolution, `sets.devices` Merkle membership proof, `device_seal` liveness, `scope_ceiling` enforcement, and `uv` presence!
  - Line `16316` then unconditionally sets `verified_signer_class = "device"` and returns `ADMIT`.
- **Security Impact:**
  - Any caller passing both a FIDO2 `expected_policy` and a `device_proof` (including foreign services with `is_foreign_service=True` and `owner_manifest=None`) accepts arbitrary bogus `device_proof` payloads while trusting `details["signer_class"] == "device"`, completely defeating device revocation (`device_seal`), scope ceilings, and the foreign-service device ban.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f12_statement_fido2_device_bypass.py`
  - Confirmed: `verify_statement(..., expected_policy=fido2_pol, device_proof={"completely": "bogus"}, owner_manifest=None, is_foreign_service=True)` returned `ADMIT` with `details["signer_class"] == "device"`. Two negative controls (`expected_policy=None` and BIP-340 `expected_policy`) both refused `DEVICE_UNAUTHORIZED`.
- **Recommended Fix:**
  - Unconditionally reject passing both `expected_policy is not None and device_proof is not None` at `L16149` (`DEVICE_UNAUTHORIZED`), and never stamp `signer_class = "device"` unless `device_proof` was actually verified (and `not is_foreign_service`).

---

### `F-13` [HIGH, Class I — `H4-06` #3 2nd-order] Structured Mode 4b `verify_log_fraud()` Dead Zone & Raw-vs-Structured Parity Break

- **Locations:**
  - `tools/seallink_verifier.py:12735-12740`, `13441-13451` (`verify_log_fraud` -> `_auth_cp`)
  - Normative ref: `SPEC-05 §6` (Mode 4b `invalid_checkpoint_chain`)
- **Root Cause:**
  - When dishonest root log `L_0` confirms `cp_prev` (`seq=1` at `h=105`) and then spends `(cp_prev_txid, 1)` at `h=110` to anchor an illegal `cp_next` with `seq=1` (a textbook Mode 4b sequence reset `1 -> 1`):
    1. Structured Mode 4b (`L13441`) calls `_auth_cp(cp_prev, cp_prev_txid)`, recording `cp_root_h_by_lid[lid] = 105`.
    2. Line `13449` then calls `_auth_cp(cp_next, cp_next_txid, allow_seq_above_cap=True, verify_utxo_chain=False)`, which executes `L12737-12739`: `if cp_p["seq"] == 1: if cp_f_root_h is not None and cp_f_root_h != h_c: return None, "CHAIN_FRAME_INVALID"`.
    3. Because `105 != 110`, structured Mode 4b **refuses to convict** (`CHAIN_FRAME_INVALID`, 0 closures written), whereas passing the **exact same `cp_next` bytes** via `cp_next_raw_hex` (raw Mode 4b path) **convicts cleanly (`ADMIT`, `LOG_COMPROMISED`)**!
- **Security Impact:**
  - Any root `L_0` log resetting `seq >= 1 -> seq == 1` across distinct blocks is unprovable through structured Mode 4b fraud proofs, breaking raw-vs-structured parity and letting a dishonest log evade structured conviction.
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f13_log_fraud_mode4b_deadzone.py`
  - Confirmed: Structured `cp_next` returned `REFUSE (CHAIN_FRAME_INVALID)` with `journal.pos == 0`; negative control using identical bytes via `cp_next_raw_hex` returned `ADMIT` and persisted `LOG_COMPROMISED` (`journal.pos == 1`).
- **Recommended Fix:**
  - Inside `_auth_cp`, skip the `cp_p["seq"] == 1` `cp_f_root_h != h_c` equality rejection when `verify_utxo_chain is False` (i.e., when authenticating a suspected fraudulent `cp_next` whose `seq == 1` reset is the very violation being proven!).

---

### `F-14` [HIGH, Class I — `H5-01` (Schema + Impl)] `single_use` Grant `revocation.seal.vout = 0xFFFFFFFF` Passes Strict Schema & Overflows `uint32` Linkage Output

- **Locations:**
  - `schemas/grant.schema.json:196` (uses `common.schema.json#/$defs/Vout` instead of `SealVout`)
  - `tools/seallink_verifier.py:19512` (`_verify_issuance_anchor_live`: `seal_obj["vout"] + 1`)
  - Normative refs: `SPEC-06 §1.2`, `schemas/common.schema.json#/$defs/SealVout`
- **Root Cause:**
  - `schemas/grant.schema.json:179` types `revocable` grants with `RevocableSeal` (enforcing `SealVout <= 4294967294 = 0xFFFFFFFE`), whereas `L196` types `single_use` grants with `Vout` (`<= 4294967295 = 0xFFFFFFFF`).
  - A `single_use` grant with `revocation.seal.vout == 4294967295` passes strict Draft 2020-12 JSON Schema validation and `_verify_object_wire()`, then feeds `seal_obj["vout"] + 1 == 4294967296` into `_verify_issuance_anchor_live`!
- **Security Impact:**
  - In clean-room Go/Rust verifiers storing `vout` as `uint32`, `seal_vout + 1` wraps modulo `2^32` to `0`, silently aliasing linkage output `vout 0` of the funding transaction (potentially authenticating a counterfeit linkage spend!), and produces cross-implementation refusal divergence (`CHAIN_TX_CONSTRUCTION` vs `WIRE_MEMBER`).
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f14_single_use_seal_vout_overflow.py`
  - Confirmed: `single_use` grant with `seal.vout = 4294967295` passed `validate_against_schema` and `_verify_object_wire()` (`linkage_vout == 0x100000000`, `uint32` wrap `== 0`). Negative control: identical `revocable` grant with `4294967295` refused `WIRE_MEMBER`, while `4294967294` passed.
- **Recommended Fix:**
  - Change `schemas/grant.schema.json:196` from `common.schema.json#/$defs/Vout` to `common.schema.json#/$defs/SealVout` (maximum `4294967294`), and explicitly assert `0 <= seal_obj["vout"] <= 0xFFFFFFFE` in `_verify_issuance_anchor_live`.

---

### `F-15` [HIGH, Class I — `H3-01` #4 2nd-order] Autonomous `0x0c` False Bricking on Unspent Self-Funded `B_2` & Ward `0x0c` `effective_binding` Clobber

- **Locations:**
  - `tools/seallink_verifier.py:8405-8407`, `8431-8433` (autonomous `0x0c` finalization omits `allow_unspent_rec_fu`)
  - `tools/seallink_verifier.py:6162`, `9145-9152` (ward `0x0c` clobbers `eff_binding_w["owner_policy"]`)
  - Normative ref: `SPEC-04 §6`
- **Root Cause:**
  1. When `ColdNamecoinObserver` observes a freshly-registered, never-spent `NAME_FIRSTUPDATE` recovery target `B_2` (validly `firstupdate_self_funded=True`), its observed `updates[0]["owner_policy"]` is `{"kind": "unknown_unspent_spk", "spk_hex": ...}` (the pubkey is not yet revealed on chain, while `b2_bind_p["owner_policy"]` commits the verified `OwnerScriptPolicy`).
  2. Autonomous `verify_origin_and_status` finalization (`L8405`, `L8431`) omits `allow_unspent_rec_fu=(active_binding.get("binding_mode") == "recovery")`, causing `_verify_active_binding_custody_and_owner` to return `ORIGIN_STATUS_INCOMPLETE` — **falsely bricking a validly recovered autonomous origin!**
  3. Ward finalization (`L9145`) passes `allow_unspent_rec_fu=True`, which returns `cust_pol_w = {"kind": "unknown_unspent_spk", "spk_hex": ...}` (`L6162`), and `L9152` then **clobbers `eff_binding_w["owner_policy"]`** (replacing the verified schema-valid `{"kind": "key", "pk": ...}` with the internal non-schema dict `unknown_unspent_spk`!).
- **Verification & Negative Control:**
  - PoC: `python3 audit-artifacts/draft25-cold-redteam/pocs/poc_f15_0x0c_unspent_auton_and_ward_clobber.py`
  - Confirmed: Autonomous `0x0c` onto unspent `unknown_unspent_spk` `B_2` returned `(None, "ORIGIN_STATUS_INCOMPLETE")`; ward `0x0c` succeeded yet clobbered `effective_binding["owner_policy"]["kind"] == "unknown_unspent_spk"`. Negative controls with a revealed `NAME_UPDATE` on `B_2` succeeded cleanly for both autonomous and ward with `kind == "key"`.
- **Recommended Fix:**
  - Pass `allow_unspent_rec_fu=(active_binding.get("binding_mode") == "recovery")` on both autonomous paths (`L8405`, `L8431`), and in all 3 paths (`L8412`, `L8438`, `L9151`), **do not** overwrite `eff_binding["owner_policy"]` when `cust_pol.get("kind") == "unknown_unspent_spk"` (after verifying `compile_script_policy(active_binding["owner_policy"])[0].hex() == cust_pol["spk_hex"]`).

---

### `F-16` [MEDIUM, Class I — `H4-05` #2 + `H4-03` #1 + `H4-07`] `0x14` / Gatekeeper Superfluous Proof & `0x0b` Overwrite Defects

- **Locations:**
  - `tools/seallink_verifier.py:12044-12146`, `12200-12243` (`verify_log_checkpoint`)
  - `schemas/profile-artifact.schema.json:291, 367` & `tools/seallink_verifier.py:14208-14245, 14412-14494` (`verify_artifact_ticket`)
  - `tools/seallink_verifier.py:4176` (`_scan_confirmed_0x0b_breaks` `<=` overwrite)
- **Root Cause & Impact:**
  - On cold start (`prev_head is None`), `verify_log_checkpoint` silently ignores completely bogus superfluous `reorg_prev_checkpoint` / `reorg_prev_checkpoint_txid` / `reorg_prev_consistency_proof` arguments (returning `ADMIT`), and on idempotent `cp.seq == prev_head.max_seq >= 2` accepts superfluous `head_consistency_proof = {"first": 1, "second": 1, "hashes": []}`.
  - `schemas/profile-artifact.schema.json:291, 367` permits superfluous `release_predecessor_terminal_denials_root` on `ArtifactTicket` even when `release` is omitted or `eternal`, and `predecessor_terminal_denials_root` on `NotarizationTicketEntry` even when `notary_act.lifecycle == "eternal"`.
  - In `standard` mode, `verify_artifact_ticket` (`L14453-14494`) silently ignores malformed `absent_notary_proofs` (`role != "notary"` / unmatched `log_id`).
  - `L4176` uses `<=`, letting a later same-`h_c` post-break unscoped `0x0b(log_seal)` overwrite an earlier unscoped `0x0b` record.
- **Verification & Negative Control:** Verified in [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) (`test_f16_0x14_and_gatekeeper_superfluous`) + negative controls.
- **Recommended Fix:** Reject any `reorg_prev_*` whenever no orphaned `prev_head` reorg is active; reject `head_consistency_proof` on idempotent `cp.seq == prev_head.max_seq`; forbid `*_predecessor_terminal_denials_root` on omitted/`eternal`/`revocable` entries in schema & verifier; validate `absent_notary_proofs` strictly in all modes; change `L4176` `<=` to `<`.

---

### `F-17` [MEDIUM, Class I — `H2-03` 2nd-order] Stale `O1` `baseline_entry` Preserved Across `O1 -> O2` Ownership Transfer `<= recent_block_height`

- **Locations:**
  - `tools/seallink_verifier.py:3796-3802`, `3949-3952` (`resolve_role_policy`, `_first_role_change_height`)
- **Root Cause & Impact:**
  - When owner `O1` publishes `link.grant = K1` at `h = 100`, then transfers the name to `O2` via a non-owner-authored update at `h = 105 <= recent_block_height = 110`, lines `3797-3799` update `baseline_owner_spk = cur_ospk (O2)` and `has_baseline = True` **without clearing `baseline_entry = K1`**!
  - If `O2` later publishes `link.grant = K1` at `h = 115 > recent_block_height = 110` (changing `O2`'s grant key from `None -> K1`), `L3819` compares `K1 == stale baseline_entry (K1)` and fails to trigger `NAME_ROLE_CHANGED`!
- **Verification & Negative Control:** Verified in [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) (`test_f17_stale_o1_baseline_on_transfer`): `O2` publishing `K1` returned `err is None`, whereas `O2` publishing `K2 != K1` (negative control) returned `NAME_ROLE_CHANGED`.
- **Recommended Fix:** Whenever `baseline_owner_spk` changes at `uh <= recent_block_height` (at `L3787`, `L3798`, `L3951`), reset `baseline_entry = None`.

---

### `F-18` [MEDIUM, Class I — `H1-07` + `H1-08` 2nd-order] `nostr.relays` Unvalidated Map Keys, `range` Predicate `>= 2^53`, & Nested `BranchKeySpec` Dormant `{"p": H}`

- **Locations:**
  - `schemas/name-value.schema.json:64-71` & `tools/seallink_verifier.py:3382-3388` (`nostr.relays`)
  - `tools/seallink_ref.py:3300-3307` (`match_predicate` `range`)
  - `tools/seallink_verifier.py:3411-3416` (`_check_name_value_disjointness`)
- **Root Cause & Impact:**
  1. `nostr.relays` has no `propertyNames` pattern in `schemas/name-value.schema.json:64-71` and no `is_valid_xonly_pubkey` check on map keys in `seallink_verifier.py:3382-3388`, admitting arbitrary non-hex (`"not-even-hex!"`) and off-curve hex map keys.
  2. `match_predicate` `range` (`seallink_ref.py:3301`) omits `0 <= arg <= MAX_UINT53` for Python `int` arguments (unlike `not_in`), admitting `int >= 2^53` (e.g., `2^53 + 42`), violating `SPEC-01 §6.2` `Uint53` domain constraints.
  3. `_check_name_value_disjointness` (`L3411-3416`) checks dormant `{"p": H}` only against single keys and the flat union `op_xs` of all keys in `owner_policy`, missing an `m-of-n` (`m >= 2`) `BranchKeySpec` sub-clause (e.g., `both_of_2(2-of-2(k1, k2), k3)` with dormant `{"p": H({m: 2, pks: [x1, x2]})}`).
- **Verification & Negative Control:** Verified in [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) (`test_f18_nostr_relays_range_and_branch_dormant`) + negative controls.
- **Recommended Fix:** Add `propertyNames: { "$ref": "common.schema.json#/$defs/XOnlyPubkey64" }` to `nostr.relays` plus `is_valid_xonly_pubkey` in verifier; add `0 <= arg <= MAX_UINT53` to `match_predicate` `range`; also hash every nested `BranchKeySpec` `m-of-n` sub-clause inside `_check_name_value_disjointness`.

---

### `F-19` [MEDIUM, Class I — `H5-04` + `H5-06`] `FencedJournal` `opener_auth_seal` Schema, Orphan `extend`, `JOURNAL_LOST` vs `JOURNAL_FENCED`, & `mail/read` `size_bytes`

- **Locations:**
  - `schemas/invocation.schema.json:776-779` (`opener_auth_seal` typed as `Seal` instead of `RevocableSeal`)
  - `tools/seallink_verifier.py:1464-1488`, `1723-1785` (orphan `session-state(op="extend")`)
  - `tools/seallink_verifier.py:1355-1356` vs `1546-1554` (`check_continuity` vs `append` when `external_witness is None`)
  - `tools/seallink_verifier.py:903-906` vs `17600-17609` (`mail/read` `actual_message_meta.size_bytes` `Uint64Str` vs `int`)
- **Root Cause & Impact:**
  1. `opener_auth_seal` in `session-state` uses `Seal` instead of `RevocableSeal` (right next to `member_entry_seal` which uses `RevocableSeal`), admitting `single_use_1_of_2` under strict Draft 2020-12 schema.
  2. `FencedJournal.append(..., validate_entry=True)` and `replay_persisted_entries` accept an orphan `session-state(op="extend")` for an unknown `session_id` with no prior `op="open"`, allowing corrupted/out-of-order session state persistence.
  3. When `external_witness is None` and `witness_pos > pos`, `check_continuity()` returns `"JOURNAL_FENCED"`, whereas `append()` raises `RuntimeError("JOURNAL_LOST")`, causing inconsistent fencing error handling.
  4. `mail/read` `actual_message_meta.size_bytes` formatted as canonical `Uint64Str` (`"1024"`, per `schemas/profile-mail.schema.json:53,79`) passes `_match_capability_where` (`True`) yet returns `None` (`QUOTA_EXCEEDED`) in `compute_quota_debit` (which requires raw Python `int`), falsely refusing valid `mail/read` invocations.
- **Verification & Negative Control:** Verified in [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) (`test_f19_journal_session_and_mail_read`) + negative controls.
- **Recommended Fix:** Type `opener_auth_seal` as `RevocableSeal`; reject `op in ("extend", "close")` when `prev_ss_chk is None` in `FencedJournal`; raise `PermissionError("JOURNAL_FENCED")` when `self.witness_pos > self.pos` at `L1552`; parse `actual_message_meta["size_bytes"]` via `_parse_quota_uint` in `compute_quota_debit`.

---

### `F-20` [MEDIUM, Class I — `H5-09` 2nd-order] `verify_rc1_gate._scan_whole_tree()` Silently Ignores Git Submodules / Gitlinks (`mode 160000`)

- **Locations:**
  - `tools/verify_rc1_gate.py:1013-1060` (`_scan_whole_tree`)
- **Root Cause & Impact:**
  - `_scan_whole_tree` scans `git ls-files -s -z` and rejects symlinks (`mode == "120000"`), but ignores `mode == "160000"` (Git submodule/gitlink commit entries). Because `os.walk()` traverses an uninitialized submodule path as an empty directory, `entries` never records the gitlink — so an attacker adding or retargeting a `mode 160000` gitlink between RC and Final releases completely bypasses `verify_promoted_from` whole-tree equivalence!
- **Verification & Negative Control:** Verified in [`poc_f16_to_f20_medium_class1.py`](pocs/poc_f16_to_f20_medium_class1.py) (`test_f20_rc1_gate_gitlink_bypass`) on a real local git repository: `_scan_whole_tree(clean_repo) == _scan_whole_tree(gitlink_repo)` despite `160000 <sha> vendor/sub` in `git ls-files -s`; negative control with `mode 120000` symlink raised `RuntimeError`.
- **Recommended Fix:** In `_scan_whole_tree`, immediately reject any git index mode other than `{"100644", "100755"}` (explicitly banning `160000` gitlinks as well as `120000` symlinks) and assert `set(entries.keys()) >= set(git_modes.keys())`.

---

## 5. Detailed Class II Findings (Spec-Only / Clean-Room Divergences)

### `C2-01` [HIGH, Class II — `H4-04`] Normative Contradiction in `SPEC-05 §6`: Root `L_0 seq == 1` Reorg Self-Bricks Clean-Room Verifiers

- **Locations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 lines `186`, `189`, `198`
  - `tools/seallink_verifier.py` (`verify_log_checkpoint` orphaned-head reorg path)
- **Root Cause & Clean-Room Impact:**
  - `SPEC-05 §6:198` normatively commands verifiers processing an orphaned-head reorg to **preserve the persisted `log_root_height`**, directly contradicting `SPEC-05 §6:186/:189` which requires `log_root_height == confirmed_height` for a root log `L_0` checkpoint with `seq == 1`.
  - When an honest root `L_0` `seq == 1` checkpoint originally confirmed at height `105` is reorged and re-confirmed at height `108` on the winning fork, Python silently diverges from `:198` by updating `j.log_heads[lid]["log_root_height"] = 108` (staying alive), whereas a clean-room Go/Rust verifier faithfully implementing `:198` preserves `log_root_height = 105` and then permanently fails `105 != 108` (`CHAIN_FRAME_INVALID`), **permanently self-bricking on an honest chain reorg!**
- **Verification & Negative Control:** Verified in [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) (`test_c2_01_l0_seq1_reorg_log_root_height_contradiction`) + non-reorg conflicting-height negative control (`CHAIN_FRAME_INVALID`).
- **Recommended Fix:** Amend `SPEC-05 §6:198` explicitly: on an orphaned-head reorg of a root `L_0` checkpoint with `seq == 1`, update `log_root_height` to the new active-chain `confirmed_height` of `seq == 1` (and for `seq >= 2` on an orphaned root `L_0`, re-derive `log_root_height` from the active-chain `seq == 1` transaction if `seq == 1` was also reorged); preserve `log_root_height` only for non-root successor logs anchored to an un-reorged `L_0`.

---

### `C2-02` [MEDIUM, Class II — `H2-04`] `verify_session_open` Enforces Risk Class 1 (`3600s`) Instead of Spec-Mandated Risk Class 2 (`5400s`)

- **Locations:**
  - `spec/SPEC-02-ledger-and-names.md` §4:187, `spec/SPEC-06-grants-and-execution.md` §5:177
  - `tools/seallink_verifier.py:19066` (`verify_session_open`)
- **Root Cause & Clean-Room Impact:**
  - Both `SPEC-02 §4` and `SPEC-06 §5` specify Risk Class 2 (`5400s` max tip age) for `verify_session_open`, while `seallink_verifier.py:19066` calls `check_chain_observation(chain, risk_class=1)` (`3600s`). A conforming Go/Rust executor admits session opens when `3600 < tip_age <= 5400`, whereas the Python reference verifier falsely refuses `CHAIN_TIP_STALE`.
- **Verification & Negative Control:** Verified in [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) (`test_c2_02_session_open_risk_class_mismatch`) at `tip_age = 4000s` (`CHAIN_TIP_STALE`) vs `3000s` (passes tip-freshness check).
- **Recommended Fix:** Align `seallink_verifier.py:19066` to `risk_class=2` (or explicitly update `SPEC-02 §4` / `SPEC-06 §5` if Risk Class 1 is intended).

---

### `C2-03` [MEDIUM, Class II — `H3-05`] `F-16` Pre-Trigger Unknown SPK Check Misses Unspent `unsupported_script` (Legacy P2PKH Key-Reuse Emancipation Bypass)

- **Locations:**
  - `tools/seallink_verifier.py:6670`, `7298`, `7310` (`verify_origin_and_status`)
  - Normative ref: `SPEC-04 §4` (State-4 emancipation fresh-key disjointness / `F-16`)
- **Root Cause & Clean-Room Impact:**
  - `SPEC-04 §4` mandates that emancipation handover (`State 4`) must never reuse any pre-trigger owner key and must fail closed `ORIGIN_STATUS_INCOMPLETE` if any pre-trigger owner scriptPubKey's pubkey is unrevealed on chain.
  - `seallink_verifier.py:6670, 7298, 7310` sets `unknown_pre_trigger_spk = True` **only** when `owner_policy["kind"] == "unknown_unspent_spk"`, missing unspent pre-trigger `kind == "unsupported_script"` (e.g., legacy P2PKH locking `HASH160(k_w_adult)` on `B_1`!). A post-trigger `0x0c` recovery onto `B_2` owned by `k_w_adult` then **emancipates to `capacity == "autonomous"` (`err is None`)** reusing the hidden pre-trigger key!
- **Verification & Negative Control:** Verified in [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) (`test_c2_03_f16_unsupported_script_pre_trigger_spk`): `unsupported_script` (`P2PKH(k_w_adult)`) emancipated cleanly to `capacity == "autonomous"`, while `unknown_unspent_spk` (negative control) failed closed `ORIGIN_STATUS_INCOMPLETE`.
- **Recommended Fix:** Set `unknown_pre_trigger_spk = True` whenever `bu_pol.get("kind") in ("unknown_unspent_spk", "unsupported_script")` (or any policy whose x-only keys cannot be completely extracted) at `L6670`, `L7298`, and `L7310`, and clarify explicitly in `SPEC-04 §4`.

---

### `C2-04` [MEDIUM, Class II — `H2-06` #2 + `H1-05` + `nc_rpc_adapter`] Spec-vs-Code Surface Divergences (`bits_to_target`, `allow_localhost_fido2`, `expected_hosts`, `pre_effect_recheck`)

- **Locations:**
  - `tools/seallink_ref.py:4988-4995` (`bits_to_target`) vs `profiles/PROFILE-artifact-v1.md §3.1`
  - `spec/SPEC-01-wire-and-crypto.md:93` (`allow_localhost_fido2`) vs `tools/seallink_verifier.py:2125` (`allow_http_localhost`)
  - `tools/seallink_verifier.py:21329-21366` (`verify_federation_disclosure` omits `expected_hosts` forwarding)
  - `tools/nc_rpc_adapter.py:2761-2768` (`pre_effect_recheck` omits `require_spender_tx=True`) and `seallink_verifier.py:14747-14754` / `nc_rpc_adapter.py:2325` (hardcoded `"main"` defaults)
- **Root Cause & Clean-Room Impact:**
  - `sl.bits_to_target(0x21010000)` returns a value `>= 2^256` without the Bitcoin Core `SetCompact` 256-bit overflow guard (`size > 34`, `mant > 0xff && size > 33`, `mant > 0xffff && size > 32`) required by `PROFILE-artifact-v1 §3.1` (risking overflow/bypass in any caller invoking `bits_to_target` standalone).
  - `SPEC-01:93` specifies dev flag name `allow_localhost_fido2`, whereas `Tier1Verifier.__init__` raises `TypeError` on `allow_localhost_fido2` and uses `allow_http_localhost`. Additionally, `verify_federation_disclosure` omits forwarding `policy.get("expected_hosts")` / `allowed_fido2_origins` to `verify_auth_challenge`.
  - `nc_rpc_adapter.py:2761-2768` omits `require_spender_tx=True` on seal rechecks inside `pre_effect_recheck`.
- **Verification & Negative Control:** Verified in [`poc_c2_01_to_c2_04_class2_divergences.py`](pocs/poc_c2_01_to_c2_04_class2_divergences.py) (`test_c2_04_compact_overflow_flag_mismatch_and_recheck`) + negative controls.
- **Recommended Fix:** Add the full `SetCompact` 256-bit overflow guard inside `sl.bits_to_target()`; reconcile `allow_localhost_fido2` vs `allow_http_localhost` between `SPEC-01` and `Tier1Verifier`; forward `expected_hosts` in `verify_federation_disclosure`; pass `require_spender_tx=True` in `pre_effect_recheck` and derive network from `self.binding_profile`.

---

## 6. Complete Phase-1 Hypothesis Disposition & Class III (`VERIFIED — NO EXPLOIT FOUND`) Inventory

Every single one of the **35 blind Phase-1 hypotheses (`H1-01`..`H5-09`)** from [`HYPOTHESES.md`](HYPOTHESES.md) was empirically audited against unmodified `93eb5971579f5acc0088fda1f06384f96fe53363`:

| Hypothesis | Surface | Final Classification | Linked Findings / Verification Summary |
| --- | --- | --- | --- |
| **`H1-01`** | 1: Wire & Crypto | **Class III — VERIFIED NO EXPLOIT FOUND** | Restricted JCS `ClauseObject` nested `\n` is strictly rejected (`SL-WIRE-005` checks exact path `("text",)` only); envelope-vs-bare partition has no root-`type` fallback; UTF-16 code-unit sort (`_utf16_sort_key`) accurately orders `U+10000 < U+E000`. |
| **`H1-02`** | 1: Wire & Crypto | **Class III — VERIFIED NO EXPLOIT FOUND** | Raw-token scanner enforces `SPEC-01 §7` Steps 2c–4d precedence (`WIRE_VALUE` / `WIRE_NUMBER` / `WIRE_DUPLICATE` / `WIRE_JSON` / `WIRE_SIZE`) without big-int DoS, with surrogate-preserving key comparison. |
| **`H1-03`** | 1: Wire & Crypto | **Class III — VERIFIED NO EXPLOIT FOUND** | Core `bip340`, low-S `p256`, strict cofactorless prime-order `ed25519` (rejecting all 8 small-order `A`/`R`, non-canonical `y >= p`, `-0`, `S >= L`), `ssh-ed25519` 103-byte `SSHSIG` domain separation, and `x25519` low-order/bit-255 checks all verified sound. |
| **`H1-04`** | 1: Wire & Crypto | **Class III — VERIFIED NO EXPLOIT FOUND** | RFC 8949 CBOR decoder (`ED=1`, cross-type numeric duplicate keys via exact rational/int comparison without `float(bignum)` overflow, Tag 2/3 minimal bstr, shortest floats, canonical NaN deduplication, MT 6 depth 16 cap) and I-JSON `clientDataJSON` checks all verified sound. |
| **`H1-05`** | 1: Wire & Crypto | **Class I (`F-12`) + Class II (`C2-04`)** | Core `rp_id`, default `{expected_rp_id}` `expected_hosts`, namespace-only `service_id`, and native `allowed_origins` sanitization are **defended**; however, 2nd-order `verify_statement` FIDO2+`device_proof` skip (`F-12` HIGH) and `allow_localhost_fido2` / `expected_hosts` divergence (`C2-04` MEDIUM) were confirmed. |
| **`H1-06`** | 1: Wire & Crypto | **Class I (`F-08` HIGH)** | `ipfs://` CIDv1 pad-bits/LEB128 varints, `nostr:` NIP-19 TLV-1 SSRF, `magnet:` query checks, and IPv6 special-purpose blocks are **defended**; however, 4 transport endpoint SSRF / uppercase dispatch / path traversal exploits (`F-08`, Spec + Impl) were confirmed. |
| **`H1-07`** | 1: Wire & Crypto | **Class I (`F-18` MEDIUM)** | `nostr.names.*` on-curve checks and top-level `owner_policy` x-only re-sort / multi-threshold `m'` dormant `{"p": H}` are **defended**; however, `nostr.relays` unvalidated map keys and nested `BranchKeySpec` `m-of-n` sub-clause dormant `{"p": H}` (`F-18`) were confirmed. |
| **`H1-08`** | 1: Wire & Crypto | **Class I (`F-18` MEDIUM)** | Python `bool`-is-`int` coercion guards, `not_in` negative-int rejection, and invalid operand checks are **defended**; however, `match_predicate` `range` omits `0 <= arg <= MAX_UINT53` (`F-18`). |
| **`H2-01`** | 2: Ledger & Names | **Class I (`F-09` HIGH)** | `either_of_2(2-of-2, b)` rejection, negated-key `02X`/`03X` x-coord disjointness, `CastToBool` >520B / `NULLDUMMY` / `P2A` / Taproot bans are **defended**; however, `_tx_satisfies_witness_w()` parent-tx causality omission (`F-09`) was confirmed. |
| **`H2-02`** | 2: Ledger & Names | **Class I (`F-05` HIGH)** | Basic `stop-at-h_seg` on `unsupported_script`/P2PKH and per-segment `current_h_seg` streaming are **defended**; however, omitted `first_error_height` truncation bypass, `0x0b(log_seal)` erasure past `max_history_steps`, and missing `prev_input` past `scan_cap` (`F-05`) were confirmed. |
| **`H2-03`** | 2: Ledger & Names | **Class I (`F-17` MEDIUM)** | `has_baseline == False` `K1 -> K2 -> K1`, pre-`K1` `recent_block_height`, and mempool rotation acceleration are **defended**; however, stale `O1` `baseline_entry` surviving `O1 -> O2` transfer `<= recent_block_height` (`F-17`) was confirmed. |
| **`H2-04`** | 2: Ledger & Names | **Class I (`F-10` HIGH) + Class II (`C2-02`)** | Custom non-`regtest` `clock_source` ban and `tip_age` clamping are **defended**; however, fork-equivocating `blocks[]` / future `block_times` + provisional auth clock bypasses (`F-10`) and `verify_session_open` Risk Class 1 vs 2 divergence (`C2-02`) were confirmed. |
| **`H2-05`** | 2: Ledger & Names | **Class I (`F-11` HIGH)** | Tip-expiry vs live `at_height`, `at_height_snapshot.tip_value_validated`, post-`at_height` `0x15` ignore, and `next_cursor.at_height_snapshot` anti-spoofing are **defended**; however, post-`at_height` P2PKH theft, invalid owner value, and cap overflow bricking (`F-11`) were confirmed. |
| **`H2-06`** | 2: Ledger & Names | **Class II (`C2-04` MEDIUM)** | Cross-page `last_block_hash`, `B >= 18144` retarget ancestor, SegWit AuxPoW `parent_coinbase_hex`, and `LegacyFirstUpdateProof` witness-strip guard (`H-9`) are **defended**; however, standalone `bits_to_target()` lacks the `SetCompact` 256-bit overflow guard (`C2-04`). |
| **`H3-01`** | 3: Origin & Guardians | **Class I (`F-01` BLOCKER, `F-15` HIGH)** | Genuine pre-cap over-cap `B_1` `0x10` forfeit and `unknown_unspent_spk` `link.*`/`nostr` rejection are **defended**; however, retroactive `0x10` erasure hijack + over-cap `B_2` bricking (`F-01`) and autonomous unspent `B_2` bricking / ward clobber (`F-15`) were confirmed. |
| **`H3-02`** | 3: Origin & Guardians | **Class III — VERIFIED NO EXPLOIT FOUND** | `0x12`/`0x0d`/`0x0e` BIP-68/112 checks, Pass-1 `link.grant` overlap across approving slots on all 4 ward envelope types (live & historical), `zero_authority` successor continuation, premature `0x0d` ban, and Step-10 `BranchKeySpec` x-coord disjointness all verified sound. |
| **`H3-03`** | 3: Origin & Guardians | **Class III — VERIFIED NO EXPLOIT FOUND** | Durable `guardian_slot` `SEAL_SPENT` closures across `0x0f` `retain_active` handle `observed_height=None` safely (no crash, fail closed `contested_burned`), distinguish evicted vs confirmed post-`eff_h` halts, and track slot renumbering cleanly. |
| **`H3-04`** | 3: Origin & Guardians | **Class I (`F-02` BLOCKER)** | Open-gap `(h_13 + D, h_act)` alien `link.origin`, `awaiting_activation` `B_2` truncation, `first_error_height >= cutoff` exact boundary, same-block Step-3 ordering, and 16-abort DoS cap are **defended**; however, real E2E `ColdNamecoinObserver + Tier1Verifier` permanent `B_1` bricking via P2PKH `b2_reg` (`F-02`) was confirmed. |
| **`H3-05`** | 3: Origin & Guardians | **Class II (`C2-03` MEDIUM)** | `02X`/`03X` negated-point reuse, same-block `h_cancel == h_emancipated` former-guardian `0x10`, `W1 -> W2` pre-majority rotation, and `unknown_unspent_spk` fail-closed are **defended**; however, `F-16` misses pre-trigger `unsupported_script` (P2PKH key-reuse emancipation bypass, `C2-03`). |
| **`H4-01`** | 4: Contracts & Logs | **Class I (`F-03` BLOCKER)** | `ClauseObject` duplicate quotas are **defended**; however, all 4 arbiter/moderator disjointness & party-uniqueness bypasses (`F-03`) were confirmed. |
| **`H4-02`** | 4: Contracts & Logs | **Class III — VERIFIED NO EXPLOIT FOUND** | `0x03` active-chain `blocks[]` & Profile-W anchor, `0x08` termination seal-spend (creation Profile W, branch match, retired named-party key rejection), symmetric `0x01`/`0x02` assent anchoring, and framework `config_sha256` all verified sound. |
| **`H4-03`** | 4: Contracts & Logs | **Class I (`F-16` MEDIUM)** | Core pre-TEA `predecessor_terminal_denials_root` and `TEA.log_root_height` freeze scoping in `verify_log_checkpoint` are **defended**; however, `ArtifactTicket` / `NotarizationTicketEntry` schemas permit superfluous `*_predecessor_terminal_denials_root` (`F-16`). |
| **`H4-04`** | 4: Contracts & Logs | **Class II (`C2-01` HIGH)** | Persisted/TEA `log_root_height` cross-checks on non-reorg paths are **defended**; however, `SPEC-05 §6:198` vs `:186/:189` normative contradiction on `L_0 seq == 1` reorgs self-bricks spec-faithful clean-room Go/Rust verifiers (`C2-01`). |
| **`H4-05`** | 4: Contracts & Logs | **Class I (`F-06` HIGH, `F-16` MEDIUM)** | Non-terminal TEA warm reorg/equivocation/upgrade checks are **defended**; however, pre-refusal `log-head` commits in `verify_credential`/`notary`/`release` (`F-06`) and superfluous `reorg_prev_*` / idempotent `head_consistency_proof` (`F-16`) were confirmed. |
| **`H4-06`** | 4: Contracts & Logs | **Class I (`F-06` HIGH, `F-13` HIGH)** | Mode 4 genesis `cp_next.seq != 1`, Mode-3 `L_1` `log_root_height`, permanent-EOL `P2A`, 7-check `L1_zombie`, and presenter `origin_bundle` isolation are **defended**; however, structured Mode 4b `L_0` `seq -> 1` dead zone (`F-13`) and premature `verify_log_fraud` journal writes (`F-06`) were confirmed. |
| **`H4-07`** | 4: Contracts & Logs | **Class I (`F-16` MEDIUM)** | Global longest-prefix & tie-breaking, handover provisional gossip, zero pre-refusal `log-head` writes in Gatekeeper, global deny-wins, and `hardened` mode `eternal` ban are **defended**; however, `standard`-mode malformed `absent_notary_proofs` ignore and ticket schema superfluous `predecessor_terminal_denials_root` (`F-16`) were confirmed. |
| **`H5-01`** | 5: Grants & Modules | **Class I (`F-14` HIGH)** | Confirmed exact schema-vs-prose defect: `schemas/grant.schema.json:196` uses `Vout` (`0xFFFFFFFF`) instead of `SealVout` (`0xFFFFFFFE`) on `single_use` grants (`F-14`). |
| **`H5-02`** | 5: Grants & Modules | **Class I (`F-07` HIGH)** | R8.5 per-parent-cap narrowing semantics & R8.6 `stop_first + count <= 2^32` bounds are **defended**; however, 2nd-order unbounded exponential backtracking CPU DoS in `check_whole_parent_budget_r85` (`F-07`) was confirmed. |
| **`H5-03`** | 5: Grants & Modules | **Class I (`F-04` BLOCKER)** | `admit_and_reserve` `checkpoint`/`halt` caps and `config_sha256` on all ops are **defended**; however, `verify_bearer_session` unbounded zero-debit `op="halt"` journal flooding (`F-04`, Spec + Impl) was confirmed. |
| **`H5-04`** | 5: Grants & Modules | **Class I (`F-19` MEDIUM)** | `F-31(b)` multi-capability session quotas, `member_entry_seal` persistence/enforcement, and `mail/read` folder/size bindings are **defended**; however, `opener_auth_seal` `Seal`-vs-`RevocableSeal` schema and `mail/read` `Uint64Str` `size_bytes` mismatch (`F-19`) were confirmed. |
| **`H5-05`** | 5: Grants & Modules | **Class I (`F-06` HIGH)** | `verify_member_entry_proof`, `verify_artifact_ticket`, `verify_federation_disclosure`, `verify_auth_*`, and `verify_owner_command` authenticate-before-write guards are **defended**; however, 4 major entrypoints (`admit_and_reserve`/`verify_session_open`, `verify_migration(activate)`, `verify_credential`/`notary`/`release`, `verify_log_fraud`) write to `FencedJournal` before full authentication (`F-06`). |
| **`H5-06`** | 5: Grants & Modules | **Class I (`F-19` MEDIUM)** | External-witness `JOURNAL_FENCED`, `Pending` 1-entry catch-up, monotonic recovery cutoff, unsettled-reservation burn, and closure monotonicity are **defended**; however, orphan `session-state(op="extend")` and `external_witness=None` `JOURNAL_LOST`-vs-`JOURNAL_FENCED` split (`F-19`) were confirmed. |
| **`H5-07`** | 5: Grants & Modules | **Class III — VERIFIED NO EXPLOIT FOUND** | `service-migration` 6-tuple watermark isolation, `fencing_statement_id` binding, `dest_executor.service.receipt_key` enforcement, and export denylist normalization (trailing dots/spaces, colons, leaf reserved dirs, `.env.`, `Cc`/`Cf`/`Zs`, `..` traversal) all verified sound. |
| **`H5-08`** | 5: Grants & Modules | **Class III — VERIFIED NO EXPLOIT FOUND** | Cross-class `statement-head` anti-rollback (incl. `seq = 2^53 - 1`), `root-cancel` post-`0x0b` rotated `link.grant` recovery (`F-34`), `policy-apply` paired `config-section` discrimination, and ward autonomous bans across optional modules all verified sound. |
| **`H5-09`** | 5: Grants & Modules | **Class I (`F-20` MEDIUM)** | `refs/seallink/trusted-main`, `refs/tags/origin/*` shadow-tag defense, Ed25519 prime-order subgroup (`l * P == O`), `ssh-rsa`/cert drop, and ASCII signer grammar are **defended**; however, `_scan_whole_tree()` ignores uninitialized Git submodules / gitlinks (`mode 160000`, `F-20`). |

---

## 7. Prioritized Remediation Roadmap to Clear Unit 1 Core (`v1.0.0-draft.26`)

1. **Immediate Blockers (Must Fix Before Unit 2 / `v1.0.0-rc1`):**
   - Fix `F-01` (`verify_origin_and_status` per-entry cap check on `0x10` + `_promote_pending_rec` `aborted_rec_invalid` on over-cap `B_2`).
   - Fix `F-02` (`_validate_0x13_onchain` `_is_sw_v0_hex` check on `b2_fu` matching `nc_rpc_adapter.py:2394`).
   - Fix `F-03` (branch `owner_policy` extraction, fail-closed `_check_name_pin_actor`, complete `historical_guardians` tracking post-emancipation/replacement, and universal party-uniqueness enforcement across `verify_verdict`/`verify_termination`/`_party_identity_key`).
   - Fix `F-04` (enforce `max(1, starts_ceiling)` / `1` `agent/session` `op="halt"` cap uniformly in `verify_bearer_session`, `SPEC-06 §2.2`, and `PROFILE-agent-v1.md`).
2. **High-Severity Security & Clean-Room Fixes (Must Fix Before `v1.0.0-rc1`):**
   - Fix `F-05`..`F-15` (omitted `first_error_height` fail-closed + unbroken `0x0b` cap handling; universal pre-auth deferral on `admit_and_reserve`/`verify_migration`/`verify_credential`/`verify_log_fraud`; memoize/bound `check_whole_parent_budget_r85`; tighten transport endpoint SSRF/case/traversal in `SPEC-01 §7 Step 9b.2`, `card.schema.json`, and verifier; enforce parent-tx causality in `_tx_satisfies_witness_w`; enforce bijective `blocks[]` & provisional clock bounds; fix Tier-2 SPV post-`at_height` P2PKH/value/cap bricking; ban simultaneous `expected_policy` + `device_proof` in `verify_statement`; fix structured Mode 4b `seq == 1` reset check; change `schemas/grant.schema.json:196` to `SealVout`; align autonomous/ward unspent `0x0c` handling).
   - Resolve `C2-01` (`SPEC-05 §6:198` vs `:186/:189` `L_0 seq == 1` reorg contradiction).
3. **Medium-Severity Hardening & Spec Reconciliation:**
   - Fix `F-16`..`F-20` and `C2-02`..`C2-04`, and convert all 17 standalone PoCs under [`pocs/`](pocs/) into permanent regression vectors in the conformance suite.
