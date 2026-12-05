# SealLink `v1.0.0-draft.21` — Final Pre-`v1.0.0-rc1` Targeted Security Re-Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.21` @ commit `bd4e015af0be5502baa41aeaeeb1e22023d1cf54`
- **Target Tree SHA:** `f532327945baa88afa4cada3e96d314078ddaffc`
- **Runtime Verified:** Python `3.14.4`, `jsonschema 4.19.2` (strict Draft 2020-12 enabled throughout; `tools/speclint.py --require-jsonschema`: `PASS: 0 errors` — `11` normative docs, `123` unique rule IDs, `39` object types, `90/90` refusal codes, `15` schemas + `1` conformance schema, `9` vector suites, `377` crypto/logic checks, `2765` live verifier checks, `10/10` verifier mutations killed, `17857` Draft 2020-12 schema checks), plus live Namecoin Core `v28.0` (`namecoind`) consensus verification
- **Delivery Branch:** `audit/draft21-targeted-security` (zero diffs outside `audit-artifacts/draft21-targeted-security/`)
- **Reproducibility:** `7/7` standalone Python PoC scripts pass (`exit 0`) via [`run_all.sh`](./run_all.sh), captured verbatim in [`repro.log`](./repro.log)

---

## 1. Executive Verdict: **NO-GO for freezing `v1.0.0-rc1`**

**Do NOT freeze `v1.0.0-rc1` on `v1.0.0-draft.21` (`bd4e015`).**

`draft.21` made substantial, verifiable security progress: it completely closed **22 of 25** `R20-6` (`0cf16e3`) PoCs and **5 of 8** `R20-5` (`2f08a16`) blockers outright — notably closing RFC 9162 §2.1.4 `0x14` consistency proofs (`D21-FIX-02`), multi-hop `TrustedEpochAnchor` lineage & `0x0b(log_seal)` freezes (`D21-FIX-04`), Tier-2 `NameHistoryCursor.tip_value_validated` empty-tail spoofing & consensus caps (`D21-FIX-09/10`), Gatekeeper absent-notary TEA `log_id` & global deny-wins (`D21-FIX-11/26`), `single_use + delegate` double-execution (`D21-FIX-16`), withheld majority opening fail-closed (`D21-FIX-15`), `FencedJournal` monotonicity & bearer-session raw-payload binding (`D21-FIX-24`), `build_site.py` tag-exec/symlink hardening, and `mutation_audit.py` baseline/floor guards (`D21-FIX-28`).

However, targeted adversarial re-auditing empirically reproduced **4 BLOCKER**, **2 HIGH**, **1 MEDIUM**, and **1 LOW** vulnerabilities against unmodified `bd4e015` under strict Draft 2020-12 schema validation — including **two severe second-order regressions introduced directly by `draft.21` fixes (`B-02`, `B-03`)**, **an unclosed bypass of `R20-5 B-1` (`B-01`)**, and **a complete bypass of the `D21-FIX-30` RC/Final conformance gate (`B-04`)**:

| ID | Severity | Area | Finding Summary | PoC (`run_all.sh`) |
|---|---|---|---|---|
| **B-01** | **BLOCKER** | `0x14` Logs (`D21-FIX-05`) | Back-dated `0x0b(role)` still allows any unprivileged third party to permanently kill an honest log (`LOG_COMPROMISED`) via Mode 3 with omitted `rec_b_inclusion` | [`poc_b01_backdated_0x0b_omitted_inc_log_kill.py`](./poc_b01_backdated_0x0b_omitted_inc_log_kill.py) (`PASS`) |
| **B-02** | **BLOCKER** | `0x14` Logs (`D21-FIX-03`) | Second-order regression: Mode 4 `cp_next_raw_hex` `_TRANSIENT_RAW_ERRS` denylist omits `ORIGIN_UNVERIFIED`, turning honest origin adoption into a zero-key permanent `LOG_COMPROMISED` kill-switch | [`poc_b02_mode4_origin_unverified_false_conviction.py`](./poc_b02_mode4_origin_unverified_false_conviction.py) (`PASS`) |
| **B-03** | **BLOCKER** | Origin / `0x13` / Adapter (`D21-FIX-12` + `D21-FIX-27(a)`) | Second-order regression: ONE standard mainnet unconsented `0x13` spending `B_1` + ONE ordinary wallet fee UTXO permanently bricks `ColdNamecoinObserver -> Tier1Verifier.verify_origin_and_status` (`ORIGIN_STATUS_INCOMPLETE`), killing `0x0c` emergency recovery forever | [`poc_b03_unconsented_0x13_fee_input_observer_brick.py`](./poc_b03_unconsented_0x13_fee_input_observer_brick.py) (`PASS`) |
| **B-04** | **BLOCKER** | Supply Chain / RC1 Gate (`D21-FIX-30`) | `release.yml` & `deploy-site.yml` omit `--implementer-signers` (reading untrusted tag-committed `conformance/implementer-signers`), AND `verify_rc1_gate.py` allows ONE SSH key / principal to attest BOTH `go` and `rust` | [`poc_b04_rc1_gate_untrusted_signers_and_single_key.py`](./poc_b04_rc1_gate_untrusted_signers_and_single_key.py) (`PASS`) |
| **H-01** | **HIGH** | Journals / CAS (`D21-FIX-24`) | Residual unauthenticated pre-auth `FencedJournal` & external CAS witness mutation across **6** verifier entrypoints (`admit_and_reserve`, `verify_session_open`, `verify_auth_challenge`, `verify_assent`, `verify_termination`, `verify_set_entry`) | [`poc_h01_preauth_journal_cas_mutation.py`](./poc_h01_preauth_journal_cas_mutation.py) (`PASS`) |
| **H-02** | **HIGH** | Consensus `CNameScript` (`D21-FIX-08`) | Live `nc28.0`-confirmed empty-tail `CNameScript` (`tail == b""`) rejected by `parse_name_output_raw` -> permanent `history_truncated = True` brick in `ColdNamecoinObserver -> Tier1Verifier` | [`poc_h02_empty_tail_cnamescript_brick.py`](./poc_h02_empty_tail_cnamescript_brick.py) (`PASS`) |
| **M-01** | **MEDIUM** | `0x14` Logs (`D21-FIX-03`) | Residual Mode 4 `invalid_checkpoint_chain` dead zones on genesis `seq == 1` (`next_log_policy` mismatch on `vout 1`) and EOL terminal non-P2A `vout 1` | [`poc_m01_mode4_seq1_and_eol_deadzone.py`](./poc_m01_mode4_seq1_and_eol_deadzone.py) (`PASS`) |
| **L-01** | **LOW** | Spec / Code Drift | `SPEC-02 §3.2:138` non-minimal push enforcement absent in `parse_name_output_raw`; minor `P2PKH -> known P2WPKH` vs `unknown_unspent_spk` historical refusal asymmetry | Code & spec inspection (no PoC required for LOW) |

None of `B-01`–`B-04`, `H-01`–`H-02`, or `M-01` requires breaking wire schema changes (all fixes are surgical verifier/adapter/workflow/prose patches — `H-02` also adjusts one line of `SPEC-02 §3.2:127`), so remediation before `v1.0.0-rc1` is fast and low-risk once verified with dedicated end-to-end regression tests.

---

## 2. `draft.20 -> draft.21` Closure Matrix

### 2.1 `R20-6` (`audit/draft20-targeted-security` @ `0cf16e3`, 25 PoCs)

All 25 `draft.20` PoC scripts from `0cf16e3` were extracted and executed directly against unmodified `bd4e015` (with `poc_m04` additionally re-checked directly against `build_bundle._assert_no_repo_symlinks` & `build_site.py` since its version gate tripped `draft.20 != draft.21`). **25/25 `draft.20` PoCs failed to exploit `bd4e015`**, with **3 partial closures / regressions** tracked below:

| `R20-6` PoC (`0cf16e3`) | `draft.21` Fix | Status on `bd4e015` | Notes / Residual Link |
|---|---|---|---|
| `poc_b01_0x14_jump_history_rewrite_and_peaks_wipe.py` | `D21-FIX-02` | **CLOSED** | RFC 9162 §2.1.4 consistency proof required across all 5 sites; fuzzed `0<=first<=second<=32` clean. |
| `poc_b02a_hostile_b1_2tx_unspent_brick.py` | `D21-FIX-08` | **CLOSED** | `P2PKH -> unknown_unspent_spk` returns `status="ok", owner_authored=False, custody_broken=True`. |
| `poc_b02b_nonutf8_0x13_0x0c_brick.py` | `D21-FIX-08/12` | **CLOSED** | Non-UTF-8 `NAME_FIRSTUPDATE` handled as inert (`0x13`) / `aborted_rec_invalid` (`0x0c`). |
| `poc_b03_tea_multihop_lineage_freeze_bypass_and_root_corruption.py` | `D21-FIX-04` | **CLOSED** | `root_log_id` & `anc_ids` preserved across `L0->L1->L2->L3`; `0x0b(log_seal)` targeting `L0`/`L1` enforced; post-freeze Mode 4 blocked. |
| `poc_b04_mode4_schema_valid_evasion_dead_zone.py` | `D21-FIX-03` | **PARTIAL / REGRESSED** | Original `seq>=2` bad-sig/log_id/batch dead zone closed, **BUT** introduced **B-02** (`ORIGIN_UNVERIFIED` false conviction) and left **M-01** (`seq==1` & EOL `vout 1` dead zones). |
| `poc_b05_tier2_empty_tail_pagination_bypass.py` | `D21-FIX-09` | **CLOSED** | `NameHistoryCursor.tip_value_validated` verified and enforced on empty-tail terminal pages. |
| `poc_b06_b2_awaiting_activation_and_ended_bypass.py` | `D21-FIX-14` | **CLOSED** | `_origin_bundle_references_reg` enforces origin checks on `awaiting_activation`/`SUBJECT_ENDED` across grants & bearer sessions. |
| `poc_b07_0x0c_unspent_self_funded_b2_recovery_bypass_and_brick.py` | `D21-FIX-13` | **CLOSED** | `ColdNamecoinObserver` derives concrete `owner_policy` from `NAME_NEW` witness; verifier never aborts `unknown_unspent_spk` to resurrect `B_1`. |
| `poc_h01_preauth_journal_and_cas_mutation.py` | `D21-FIX-24` | **PARTIAL** | Fixed 5 original sites (`verify_federation_disclosure`, `verify_migration`, `verify_statement`, `verify_owner_command`, issuer grant path), **BUT** missed 6 additional entrypoints (**H-01**). |
| `poc_h02_0x0f_retain_active_reorg_guardian_resurrection.py` | `D21-FIX-22` | **CLOSED** | `0x0f` separates `has_cutoff` from `is_hist_cutoff=False` on depth-1 reorg. |
| `poc_h03_0x0c_truncation_split_brain.py` | `D21-FIX-22` | **CLOSED** | `0x0c` checks target lineage truncation across full `(h_r, h_promo]` window. |
| `poc_h04_missing_blocks_bh_origin_name_spines.py` | `D21-FIX-22` | **CLOSED** | Active-chain `blocks[block_hash]` validated across all 8 name-update spines. |
| `poc_h05_reorg_prev_tea_deadlock_and_equivocation_evasion.py` | `D21-FIX-02/04` | **CLOSED** | `reorg_prev_checkpoint` `>= 2` hops above TEA + mandatory `reorg_prev_consistency_proof` closed. |
| `poc_h06_journal_monotonicity_closure_weakening_and_session_state.py` | `D21-FIX-24` | **CLOSED** | `FencedJournal` role closure monotonicity, duplicate `op="open"`, `op="extend"` pinned seal & rotated `token_sha256`, `removed_sets` union all enforced. |
| `poc_h07_bearer_session_missing_raw_payload_binding.py` | `D21-FIX-24` | **CLOSED** | `verify_bearer_session` enforces `D20-FIX-23` raw-payload digest/size binding symmetrically. |
| `poc_h08_adapter_stateful_0x14_brick_cutoff_and_reorg_hints.py` | `D21-FIX-27(a,b)` | **CLOSED (REGRESSED)** | Stateful `0x14` adapter & Step 4b DoS budget fixed, **BUT** Step 4b skipping unconsented `0x13` interacted with `_validate_0x13_onchain` to cause **B-03**! |
| `poc_m01_gatekeeper_tea_without_log_id_veto_bypass.py` | `D21-FIX-11` | **CLOSED** | Absent-notary TEA `log_id` binding enforced in `TrustedNotaryPin` schema & gatekeeper. |
| `poc_m02_gatekeeper_veto_and_log_compromised_masking.py` | `D21-FIX-26` | **CLOSED** | Global deny-wins non-masking (`"fail"` / `LOG_COMPROMISED` / gossip fraud) enforced. |
| `poc_m03_tier2_nonutf8_non_owner_update_brick.py` | `D21-FIX-08` | **CLOSED** | Tier-1 & Tier-2 parity on non-UTF-8 `0xff`/`0xe9` inert non-owner updates confirmed (`ADMIT`/`ADMIT`). |
| `poc_m04_build_site_hist_tag_exec_and_symlink_leak.py` | `D21-FIX-30` | **CLOSED** | Zero historical-tag `tools/` execution; `_assert_no_repo_symlinks` empirically catches injected `/etc/passwd` symlink; `--archived-assets-dir` SHA-256 checked. |
| `poc_m05_bearer_contract_seal_journal_swallow.py` | `D21-FIX-24` | **CLOSED** | `JOURNAL_FENCED` propagates out of bearer contract-seal validation. |
| `poc_m06_unconfirmed_slot_vacant_utxo_silenced.py` | `D21-FIX-22` | **CLOSED** | Unconfirmed/missing `vacant_utxo` fails closed `ORIGIN_STATUS_INCOMPLETE`. |
| `poc_l01_adapter_txindex0_minus5_and_boundary.py` | `D21-FIX-27(c)` | **CLOSED** | `-txindex=0` `-5`, `-50`, `-80` collisions all fail closed via `_RPC_MINUS5_RE`. |
| `poc_l02_workflows_persist_credentials_and_rc1_drift.py` | `D21-FIX-30` | **CLOSED (REGRESSED)** | `persist-credentials: false` & unified `verify_rc1_gate.py` added, **BUT** workflows omitted `--implementer-signers` (**B-04**). |
| `poc_l03_spec_compliance_defects.py` | `D21-FIX-22/25/31` | **CLOSED** | `verify_credential` Risk Class 1 (`3600s`), `verify_assent` `anchor_time`/`anchor_height` pairing, `WIRE_NUMBER` maximal token, no root `type` fallback all fixed. |

### 2.2 `R20-5` (`audit/draft20-cold-pre-rc1-4ada8464` @ `2f08a16`, 8 Blockers + Key Supply-Chain HIGH `H-2`)

| `R20-5` ID | Original Issue | `draft.21` Fix | Status on `bd4e015` | Notes |
|---|---|---|---|---|
| **B-1** | Third-party permanent `LOG_COMPROMISED` after prescribed back-dated `0x0b(role)` | `D21-FIX-05` | **OPEN (BYPASSED -> B-01)** | Fixed for `cp_b = cp_2` (`h_b < h_break`), **still exploitable** for `cp_b = cp_3` (`h_b >= h_break`) with omitted `rec_b_inclusion`! |
| **B-2** | Consensus `CNameScript` mismatch (`DROP`/`NOP` runs, non-minimal pushes) -> truncation brick | `D21-FIX-08` | **PARTIAL (-> H-02, L-01)** | `DROP`/`NOP` runs & non-UTF-8 values fixed, **but** live `nc28.0`-valid empty tail (`tail == b""`) still bricks (`H-02`), and non-minimal push `SPEC-02:138` check is unimplemented (`L-01`). |
| **B-3** | Unconsented `0x13` permanent origin kill-switch for hot `P_1` thief | `D21-FIX-12` + `D21-FIX-27(a)` | **REGRESSED (-> B-03)** | `len(non_b1_inputs) == 0` fixed, **but** adding ONE ordinary wallet fee UTXO on `0x13` pointing at ANY healthy confirmed stranger registration permanently bricks `ColdNamecoinObserver -> Tier1Verifier` (`ORIGIN_STATUS_INCOMPLETE`), making the kill-switch *easier* than before! |
| **B-4** | `single_use` root grant + `delegate` double-execution across 1-block reorg | `D21-FIX-16` | **CLOSED** | Banned in `schemas/grant.schema.json:415-422` AND verifier defense-in-depth `seallink_verifier.py:2168-2169` (`WIRE_MEMBER`). |
| **B-5** | Withheld majority opening certifies cancelled rogue recovery | `D21-FIX-15` | **CLOSED** | `seallink_verifier.py:6375` fails closed `ORIGIN_STATUS_INCOMPLETE` when `majority_opening_missing`. |
| **B-6** | Tier-2 schema caps below consensus (`tx_hex`, `coinbase_branch`) | `D21-FIX-10` | **CLOSED** | Raised to `maxLength: 2000070`, `coinbase_branch <= 1024`, wire cap `4 MiB` (`4194304 B`) for `seallink-tier2-name-history/1`. |
| **B-7** | `seallink-log-fraud/1` byte cap too small for 64 predecessor hops | `D21-FIX-07` | **CLOSED** | Raised `seallink-log-fraud/1` & `seallink-ticket/1` caps to `1,048,576 B` (`1 MiB`). |
| **B-8** | `vectors/RUNNERS.md` NDJSON reproducibility & 18 contradictory rows | `D21-FIX-29/31` | **CLOSED** | `speclint.py --strict --require-jsonschema` and `--vectors-only` emit identical canonical NDJSON; `0` errors. |
| **H-2** | RC1 Go+Rust gate accepts self-declaration | `D21-FIX-30` | **OPEN (BYPASSED -> B-04)** | `verify_rc1_gate.py` added SSH attestation, **but** both workflows trust tag-controlled `conformance/implementer-signers`, and `verify_rc1_gate.py` allows ONE key/principal to attest BOTH `go` and `rust`! |

---

## 3. Detailed Security Findings

### [BLOCKER] `B-01` — `D21-FIX-05` (`R20-5 B-1`) Bypass: Back-Dated `0x0b(role)` Still Lets Any Unprivileged Third Party Permanently Kill an Honest `0x14` Log (`LOG_COMPROMISED`) via Omitted `rec_b_inclusion`

- **Severity:** **BLOCKER** (direct bypass of `R20-5 B-1` / `D21-FIX-05`; weaponizes the spec's own mandatory key-compromise response into a zero-key permanent log kill-switch)
- **Root Cause Location:** [`tools/seallink_verifier.py#L11269-L11280`](../../tools/seallink_verifier.py#L11269-L11280) (`_check_rec_sig_window`) and [`tools/seallink_verifier.py#L11311-L11340`](../../tools/seallink_verifier.py#L11311-L11340) (`_resolve_rec_b_height`)
- **PoC:** [`poc_b01_backdated_0x0b_omitted_inc_log_kill.py`](./poc_b01_backdated_0x0b_omitted_inc_log_kill.py) (`PASS` in [`repro.log`](./repro.log))
- **Attacker Model:** Any unprivileged third party with **zero keys** using only public on-chain transactions and public checkpoints after an honest `0x14` log operator executes the spec-prescribed key-compromise response: rotating `link.<role>` from `K1 -> K2` at `h_break` (`749105`) with a back-dated `0x0b(role, h_c=749090)` while honestly having introduced a denial record under `K1` at `h_intro=749100` (`h_c <= h_intro < h_break`) in `cp_2`, followed by a normal `K2`-signed `cp_3` at `h_b=749110 > h_break`.
- **Technical Mechanism:**
  1. In Mode 3 (`illegal_reversion`) / Mode 2c (`revocation_omission`) fraud verification, `rec_b_inclusion` is schema-optional (`schemas/log.schema.json`).
  2. When the attacker submits Mode 3 fraud spanning `cp_a = cp_1` (`h_a=749095`) to `cp_b = cp_3` (`h_b=749110 > h_break=749105`) and **omits `rec_b_inclusion`**, `_resolve_rec_b_height` (line `11340`) returns `h_hi_incl = h_b = 749110`.
  3. `_check_rec_sig_window` (lines `11269-11280`) iterates over every candidate introduction height `h_cand in {749095, 749105, 749110}`, calling `verify_issuer_role_at_height(..., h_cand, ..., max_break_inclusion_height=h_hi_incl)` — passing `h_hi_incl = 749110` instead of `h_cand`!
  4. At `h_cand = 749095` (when `K1` WAS validly active and `0x0b` did not yet exist!), `max_break_inclusion_height = 749110 >= h_break = 749105` retroactively applies the future `0x0b(h_c=749090)` frame and returns `"CRED_ISSUER_CLOSED"` (which is in `_CONCLUSIVE_FRAUD_SIG_ERRS`).
  5. At `h_cand = 749105` and `749110` (after rotation to `K2`), `K1` returns `"WIRE_SIGNATURE"` (also conclusive).
  6. `_check_rec_sig_window` returns `(True, None)`, so `verify_log_fraud` returns **`ADMIT (fraud_proven=True)`** and writes a permanent durable **`LOG_COMPROMISED`** closure into `FencedJournal`, permanently invalidating even honest `cp_3` and pre-`h_c` records!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Mode 3 `cp_1 -> cp_2` (`h_b=749100 < h_break=749105`) returns `REFUSE CHAIN_FRAME_INVALID` with `0` closures.
  - *Positive Exploit:* Mode 3 `cp_1 -> cp_3` (`h_b=749110 > h_break=749105`) with omitted `rec_b_inclusion` returns **`ADMIT (fraud_proven=True)`** with **`1` durable closure**; subsequent `verify_log_checkpoint(cp_3, journal=j_exp)` is permanently refused **`LOG_COMPROMISED`**.
- **Minimal Surgical Fix:**
  In `tools/seallink_verifier.py:11269-11280`, when `rec_b_inclusion` was omitted (so `h_cand` is a hypothetical introduction height within `[h_lo_incl, h_hi_incl]` rather than a proven `inc_b` confirmation height), pass `max_break_inclusion_height=h_cand` to `verify_issuer_role_at_height` (never `h_hi_incl`!). Only when `rec_b_inclusion` explicitly proves the record was first introduced at `h_ib >= h_break` may a `0x0b` confirmed at `h_break` convict the record.

---

### [BLOCKER] `B-02` — `D21-FIX-03` Second-Order Regression: Mode 4 `cp_next_raw_hex` Denylist Omits `ORIGIN_UNVERIFIED`, Turning Honest Origin Adoption Into a Zero-Key Permanent `LOG_COMPROMISED` Kill-Switch

- **Severity:** **BLOCKER** (second-order regression introduced by `D21-FIX-03`; zero-key permanent `LOG_COMPROMISED` against any honest log whose issuer adopts `link.origin`)
- **Root Cause Location:** [`tools/seallink_verifier.py#L11702-L11734`](../../tools/seallink_verifier.py#L11702-L11734) (`_TRANSIENT_RAW_ERRS` denylist vs `self._CONCLUSIVE_FRAUD_SIG_ERRS` allowlist at line `10942`)
- **PoC:** [`poc_b02_mode4_origin_unverified_false_conviction.py`](./poc_b02_mode4_origin_unverified_false_conviction.py) (`PASS` in [`repro.log`](./repro.log))
- **Attacker Model:** Any unprivileged third party with **zero keys** observing an honest `0x14` log issuer adopt `link.origin = <oid>` between consecutive checkpoints `cp_1` (`h=749100`, pre-origin) and `cp_2` (`h=749105`, post-origin). Note that `seallink-log-fraud/1` (`schemas/log.schema.json`) has **no `origin_bundle` field**, so gossip verifiers receiving Mode 4 fraud proofs routinely evaluate them with `origin_bundle=None`.
- **Technical Mechanism:**
  1. When closing `R20-6 B-04`, `D21-FIX-03` checked `raw_sig_err` from `verify_issuer_role_at_height(sig_iss_r, parsed_cp, ...)` against a newly written `_TRANSIENT_RAW_ERRS` denylist (lines `11702-11712`) instead of the conclusive allowlist `self._CONCLUSIVE_FRAUD_SIG_ERRS` (`{"WIRE_SIGNATURE", "CRED_ISSUER_CLOSED", "NAME_NOT_FOUND", "NAME_EXPIRED", "NAME_OWNER_MISMATCH", "NAME_WRITER_UNVERIFIED", "NAME_VALUE_INVALID", "CHAIN_SCRIPT_UNSUPPORTED", "SUBJECT_ENDED"}`).
  2. `_TRANSIENT_RAW_ERRS` omits `"ORIGIN_UNVERIFIED"` (as well as `"ORIGIN_BINDING_INVALID"`, `"CHAIN_MISMATCH"`, `"CHAIN_DEPTH_INSUFFICIENT"`).
  3. On `(cp_prev=cp_1, cp_next_raw_hex=JCS(cp_2).hex())` with `origin_bundle=None`:
     - `_auth_cp(cp_1)` succeeds at `h=749100` (pre-origin).
     - `verify_issuer_role_at_height(cp_2, origin_bundle=None)` returns `"ORIGIN_UNVERIFIED"`.
     - `"ORIGIN_UNVERIFIED" not in _TRANSIENT_RAW_ERRS` -> line `11733` does NOT return!
     - Line `11743` sets `lawful_basic = (raw_sig_err is None and ...)` = **`False`**, skipping the `REFUSE CHAIN_FRAME_INVALID` guard at line `11793` and falling through to permanent **`LOG_COMPROMISED`** conviction!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* `verify_log_checkpoint(cp_1, is_head=False)` -> `ADMIT`; `verify_log_checkpoint(cp_2, origin_bundle=None)` -> non-closing `REFUSE ORIGIN_UNVERIFIED` (`0` closures).
  - *Positive Exploit:* `verify_log_fraud(Mode 4 cp_next_raw_hex=honest cp_2, origin_bundle=None)` -> **`ADMIT (fraud_proven=True)`** with **`1` durable closure**; honest pre-origin `cp_1` is now permanently refused **`LOG_COMPROMISED`**.
- **Minimal Surgical Fix:**
  Replace the `_TRANSIENT_RAW_ERRS` denylist at `tools/seallink_verifier.py:11702-11734` with the existing conclusive allowlist:
  ```python
  if raw_sig_err is not None and raw_sig_err not in self._CONCLUSIVE_FRAUD_SIG_ERRS:
      return VerifierResult("REFUSE", raw_sig_err)
  ```
  (Note: also ensure `"SUBJECT_ENDED"` is only treated as conclusive if an origin bundle was verified — which is already guaranteed since `verify_issuer_role_at_height` only returns `SUBJECT_ENDED` after verifying an origin bundle.)

---

### [BLOCKER] `B-03` — `D21-FIX-12` + `D21-FIX-27(a)` Second-Order Regression: One Standard Mainnet Unconsented `0x13` With an Ordinary Fee Input Permanently Bricks `ColdNamecoinObserver -> Tier1Verifier.verify_origin_and_status`, Killing `0x0c` Emergency Recovery

- **Severity:** **BLOCKER** (catastrophic second-order regression of `R20-5 B-3` & `ADR-021`; turns theft of hot key `P_1` into a 1-tx permanent origin kill-switch on every cold verifier!)
- **Root Cause Location:** [`tools/nc_rpc_adapter.py#L2238-L2351`](../../tools/nc_rpc_adapter.py#L2238-L2351) (`_resolve_actionable_tracked_0x13`) + [`tools/seallink_verifier.py#L6692-L6774`](../../tools/seallink_verifier.py#L6692-L6774) (`_validate_0x13_onchain`)
- **PoC:** [`poc_b03_unconsented_0x13_fee_input_observer_brick.py`](./poc_b03_unconsented_0x13_fee_input_observer_brick.py) (`PASS` in [`repro.log`](./repro.log))
- **Attacker Model:** Thief holding ONLY the compromised hot `B_1` key (`P_1`) of an autonomous origin (`id/alice`) — the exact adversary `0x0c` emergency recovery and `ADR-021` exist to defeat. Zero disposer, arbiter, issuer, or stranger keys required.
- **Technical Mechanism:**
  1. To stop unconsented `0x13` floods from exhausting `ColdNamecoinObserver`'s Step 4b discovery budget (`R20-6 H-08` / `R20-5 H-5`), `D21-FIX-27(a)` made `_resolve_actionable_tracked_0x13` skip fetching `b2_name` and `b2_reg_txid` whenever a tracked `0x13` lacks a verified `T_offer` consent input (`nc_rpc_adapter.py:2238-2351`). (Its own self-test at `nc_rpc_adapter.py:5359` checked only `ColdNamecoinObserver` output and never piped it into `Tier1Verifier.verify_origin_and_status`!)
  2. Meanwhile, `Tier1Verifier._validate_0x13_onchain` (`seallink_verifier.py:6695-6707`) ONLY treats an unconsented `0x13` as inert when `non_b1_inputs` is **empty** (`len == 0`).
  3. The thief broadcasts ONE standard mainnet P2WPKH `0x13` on `id/alice` (`value = "{}"`) spending:
     - `vin[0]`: `id/alice` (`B_1`), AND
     - `vin[1]`: ONE ordinary wallet fee-funding P2WPKH UTXO (`tx_fund:3`, already materialized by `ColdNamecoinObserver`!),
     and sets `b2_reg` in the 82-byte `0x13` frame to ANY healthy confirmed SegWit stranger `NAME_FIRSTUPDATE` (`id/stranger`).
  4. `ColdNamecoinObserver` builds a completely healthy `ChainView` (`node_reachable=True`) **without** `id/stranger` or `b2_reg_txid`.
  5. `Tier1Verifier._validate_0x13_onchain` sees `len(non_b1_inputs) == 1 > 0`, looks up `b2_nrec` -> `None`, reaches lines `6709-6739` -> returns `(None, True)` -> **`verify_origin_and_status` permanently refuses `ORIGIN_STATUS_INCOMPLETE`**, even AFTER Alice + Arbiter execute and mature a completely valid `0x0c` emergency recovery to `id/alice-rec` (`seq=2`)!
  6. Note that even if `b2_reg_txid` *were* materialized in `chain.raw["txs"]`, lines `6719-6739` STILL fall through to `return None, True` because `id/stranger` is a valid UTF-8 `NAME_FIRSTUPDATE`!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Identical `ColdNamecoinObserver -> Tier1Verifier.verify_origin_and_status` run without the single unconsented `0x13` cleanly recovers **`id/alice-rec` (`seq=2`, `err=None`)**.
  - *Positive Exploit:* Adding the single standard mainnet unconsented `0x13` (+ 1 ordinary fee UTXO) produces `node_reachable=True`, `stranger_fetched=False`, and **`verifier_err='ORIGIN_STATUS_INCOMPLETE'` (`state=None`) permanently**!
- **Minimal Surgical Fix:**
  In `tools/seallink_verifier.py:6695-6708` (BEFORE looking up `b2_nrec` or failing closed on missing/truncated `b2_nrec` at lines `6709-6774`), filter `non_b1_inputs` to **candidate `T_offer` consent inputs**:
  - For each `(ptxid, pvout)` in `non_b1_inputs`, inspect `ptx = chain.get_tx(ptxid)` (note `ColdNamecoinObserver` already materializes every funding prevout of `tx13` for Witness Profile W!).
  - If `ptx` is confirmed at `< h_13` AND (`ptx.get("version") != 0x7100` OR `ptx` contains NO `NAME_FIRSTUPDATE`/`NAME_UPDATE` output whose trailing scriptPubKey matches `ptx.outputs[pvout]`), that input is deterministically a plain non-consent fee UTXO — exclude it!
  - If **no** remaining input in `non_b1_inputs` is a candidate `T_offer` (and none is missing from `chain.txs`), return `(None, False)` (positively inert!) immediately without ever requiring `b2_nrec` or `b2_reg_txid`.
  - Add an E2E `ColdNamecoinObserver -> Tier1Verifier.verify_origin_and_status` regression test covering unconsented `0x13` with fee inputs + matured `0x0c` recovery.

---

### [BLOCKER] `B-04` — `D21-FIX-30` Unified RC/Final Conformance Gate Bypass: Untrusted Tag-Controlled `conformance/implementer-signers` in Release/Deploy Workflows + Single SSH Key / Principal Allowed to Attest Both `go` and `rust`

- **Severity:** **BLOCKER** (complete bypass of the `v1.0.0-rc1` / `v1.0.0` dual-implementation conformance gate — `R20-5 H-2` / `D21-FIX-30`)
- **Root Cause Location:**
  1. [`.github/workflows/release.yml#L90-L95`](../../.github/workflows/release.yml#L90-L95) & [`.github/workflows/deploy-site.yml#L53-L62`](../../.github/workflows/deploy-site.yml#L53-L62), [`:146-151`](../../.github/workflows/deploy-site.yml#L146-L151)
  2. [`tools/verify_rc1_gate.py#L296`](../../tools/verify_rc1_gate.py#L296), [`:370-410`](../../tools/verify_rc1_gate.py#L370-L410)
- **PoC:** [`poc_b04_rc1_gate_untrusted_signers_and_single_key.py`](./poc_b04_rc1_gate_untrusted_signers_and_single_key.py) (`PASS` in [`repro.log`](./repro.log))
- **Attacker Model:**
  - *(Part A)* A single compromised release tag signer (`ALLOWED_SIGNERS`) — the exact threat model `D21-FIX-30`'s key-separation check (`tools/verify_rc1_gate.py:350-356`) was designed to defeat — cutting a rogue `v1.0.0-rc1` or `v1.0.0` release and deploying it to `seallink.org` with **zero** Go or Rust implementers.
  - *(Part B)* Even after workflows pin `conformance/implementer-signers` from `origin/main`, a single compromised implementer key (or a single implementer principal) satisfying BOTH `go` and `rust` attestations without a second independent implementation.
- **Technical Mechanism:**
  1. Both `release.yml:90-95` and `deploy-site.yml:53-62, 146-151` stage `origin/main:ALLOWED_SIGNERS` into `${RUNNER_TEMP}/ALLOWED_SIGNERS` and pass `--release-signers "${RUNNER_TEMP}/ALLOWED_SIGNERS"`, **but NEITHER workflow stages `origin/main:conformance/implementer-signers` OR passes `--implementer-signers`**!
  2. Consequently, `tools/verify_rc1_gate.py:296` defaults `imp_signers` to `root / "conformance" / "implementer-signers"` inside the **untrusted checked-out tag (`--root .`)**. The attacker simply generates ONE fresh throwaway ED25519 SSH key (disjoint from `ALLOWED_SIGNERS`), commits it into `conformance/implementer-signers` inside the tag, self-signs both `go` and `rust` attestations into `conformance/independent-verification.json`, and passes BOTH `release.yml` and `deploy-site.yml` (`rc=0`)!
  3. Independently, `tools/verify_rc1_gate.py:370-410` never verifies that `verified_principals["go"] != verified_principals["rust"]` OR that the SSH public keys used for `go` and `rust` are disjoint — so ONE principal + ONE SSH key validly satisfies BOTH `go` and `rust` (`signers={'go': 'single-implementer@example.org', 'rust': 'single-implementer@example.org'}`)!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Reusing a key from `ALLOWED_SIGNERS` fails cleanly (`rc=1`, `MUST NOT reuse any SSH key from release ALLOWED_SIGNERS`).
  - *Positive Exploit A:* Running `tools/verify_rc1_gate.py` with the exact `release.yml`/`deploy-site.yml` CLI arguments succeeds (`rc=0`) for `v1.0.0-rc1` using a tag-injected throwaway SSH key (`signers={'go': 'rogue-throwaway@attacker.example', 'rust': 'rogue-throwaway@attacker.example'}`).
  - *Positive Exploit B:* Even with externally pinned `--implementer-signers`, a single principal + single SSH key passes `verify_rc1_gate` for `v1.0.0` (`verified_principals={'go': 'single-implementer@example.org', 'rust': 'single-implementer@example.org'}`).
- **Minimal Surgical Fix:**
  1. In both `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml`: stage `git show origin/main:conformance/implementer-signers > "${RUNNER_TEMP}/implementer-signers"` (also stage `tools/verify_rc1_gate.py` from `origin/main` in `release.yml`!) and pass `--implementer-signers "${RUNNER_TEMP}/implementer-signers"` unconditionally.
  2. In `tools/verify_rc1_gate.py:409-410`: enforce strictly distinct principals (`verified_principals["go"] != verified_principals["rust"]`) AND disjoint allowed key sets (`imp_by_princ[p_go].isdisjoint(imp_by_princ[p_rust])`), or require separate `go:`/`rust:` principal binding in `implementer-signers`.

---

### [HIGH] `H-01` — `D21-FIX-24` (`R20-6 H-01`) Incomplete: Unauthenticated Pre-Auth `FencedJournal` & External CAS Witness Mutation Remains Across 6 Verifier Entrypoints

- **Severity:** **HIGH** (unauthenticated durable state mutation & external CAS witness contention / split-brain fencing DoS across 6 public verification entrypoints)
- **Root Cause Location:**
  1. `admit_and_reserve` -> `_verify_named_recipient_auth` ([`tools/seallink_verifier.py#L14461`](../../tools/seallink_verifier.py#L14461) via [`:14682`](../../tools/seallink_verifier.py#L14682))
  2. `verify_session_open` -> `_verify_named_recipient_auth` ([`tools/seallink_verifier.py#L14461`](../../tools/seallink_verifier.py#L14461) via [`:16466`](../../tools/seallink_verifier.py#L16466))
  3. `verify_auth_challenge` ([`tools/seallink_verifier.py#L4522`](../../tools/seallink_verifier.py#L4522) — before `sets.auth` membership proof at `:4539`, leaving `auth_nonces[nonce]["used"] == False`)
  4. `verify_assent` / `verify_contract_assents` ([`tools/seallink_verifier.py#L8528`](../../tools/seallink_verifier.py#L8528) & [`:8591`](../../tools/seallink_verifier.py#L8591) — before `verify_ward_approvals` at `:8560` / `verify_signature_set(expected_policy=party["signing_policy"])` at `:8627`)
  5. `verify_termination` ward branch ([`tools/seallink_verifier.py#L13587`](../../tools/seallink_verifier.py#L13587) — before `verify_ward_approvals` at `:13597`)
  6. `verify_set_entry` ([`tools/seallink_verifier.py#L4101`](../../tools/seallink_verifier.py#L4101) — mutates journal & CAS even with `entry_proof=None`!)
- **PoC:** [`poc_h01_preauth_journal_cas_mutation.py`](./poc_h01_preauth_journal_cas_mutation.py) (`PASS` in [`repro.log`](./repro.log))
- **Attacker Model:** Unauthenticated remote caller holding **zero** victim, issuer, guardian, or executor keys, self-signing wire-valid requests with a fresh random key (`k_atk`) and supplying any public ended origin bundle (`SUBJECT_ENDED`).
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Already-fixed `verify_federation_disclosure` (`D21-FIX-24:18166`) returns `REFUSE WIRE_SIGNATURE` with `j.pos=0`, `ew.pos=0`, `closures=0`.
  - *Positive Exploits (6/6):* Every one of `admit_and_reserve`, `verify_session_open`, `verify_auth_challenge` (with `nonce_used=False`!), `verify_assent`, `verify_termination` (ward), and `verify_set_entry` (`entry_proof=None`) returns `REFUSE SUBJECT_ENDED` while advancing **`j.pos: 0 -> 1`**, **`ew["pos"]: 0 -> 1`**, and appending **`1` durable closure** BEFORE caller authentication!
- **Minimal Surgical Fix:**
  Follow the exact `D21-FIX-24` read-only pre-auth pattern (`journal=None` during pre-auth checks, persisting closures only after authenticating the caller's signature / `sets.auth` membership / `verify_ward_approvals`) in `_verify_named_recipient_auth`, `verify_auth_challenge`, `verify_assent`, and `verify_termination`. For `verify_set_entry`, authenticate `entry_proof` against the resolved manifest BEFORE invoking `_verify_rebound_pin(..., journal=journal)` / `evaluate_seal(..., journal=journal)`, or keep unauthenticated read-only lookups journal-read-only (`journal=None` for writes).

---

### [HIGH] `H-02` — Live `nc28.0` Consensus `CNameScript` Empty-Tail Mismatch (`parse_name_output_raw` Rejects `tail == b""`): Permanent `history_truncated = True` Brick via `ColdNamecoinObserver`

- **Severity:** **HIGH** (consensus-valid Namecoin script mismatch causing permanent `history_truncated = True` brick on `ColdNamecoinObserver -> Tier1Verifier`; requires miner inclusion since empty scriptPubKey is `nonstandard` under default relay policy, but once mined is permanent and unrecoverable)
- **Root Cause Location:** [`tools/seallink_ref.py#L2714-L2716`](../../tools/seallink_ref.py#L2714-L2716) (`if not tail: return None`) and [`spec/SPEC-02-ledger-and-names.md#L127`](../../spec/SPEC-02-ledger-and-names.md#L127)
- **PoC:** [`poc_h02_empty_tail_cnamescript_brick.py`](./poc_h02_empty_tail_cnamescript_brick.py) (`PASS` in [`repro.log`](./repro.log))
- **Live `nc28.0` Empirical Consensus Proof:**
  Tested 23 `CNameScript` encodings live against `/home/agent/namecoin/namecoin-28.0/bin/namecoind` (`v28.0`, regtest) and mined `53 08 69642f616c696365 02 7b7d 6d 75` (`OP_NAME_UPDATE "id/alice" "{}" OP_2DROP OP_DROP` with a **0-byte trailing scriptPubKey**) directly into regtest block `125`:
  - `namecoind` accepted the block under full consensus validation;
  - `name_history "id/alice"` listed the update with `"address": "<nonstandard>"`;
  - The output is anyone-can-spend (spendable with `scriptSig = 0x51` [`OP_TRUE`] back into a clean P2WPKH).
- **Technical Mechanism:**
  `D21-FIX-08` aligned `parse_name_output_raw` with `CNameScript` for `OP_DROP`/`OP_2DROP`/`OP_NOP` runs and non-UTF-8 values, **but line `2714` still executes `if not tail: return None`**. `ColdNamecoinObserver` treats `parse_name_output_raw(...) is None` on a `name_history` output as an unparseable gap and sets **`history_truncated = True`** permanently — bricking `resolve_name` (`NAME_HISTORY_UNAVAILABLE`), `0x0c` emergency recovery (`ORIGIN_STATUS_INCOMPLETE`), State-4 emancipation, and any subsequent honest buyer who spends the empty-tail output cleanly to P2WPKH!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Identical update with a 1-byte non-standard tail (`OP_TRUE = 0x51`) parses cleanly (`history_truncated=None`) and allows the subsequent buyer P2WPKH self-update to `ADMIT` (`err=None`).
  - *Positive Exploit:* Consensus-valid empty tail (`tail == b""`) yields `parse_name_output_raw(...) == None` -> `ColdNamecoinObserver` emits **`history_truncated=True`** -> `Tier1Verifier.resolve_name` permanently refuses **`NAME_HISTORY_UNAVAILABLE`**!
- **Minimal Surgical Fix:**
  In `tools/seallink_ref.py:2714-2716`, remove `if not tail: return None` (the preceding `if not had_drop_op: return None` guard already prevents false positives on `P2A`/`P2TR`/plain scripts because `OP_NAME_NEW`/`OP_NAME_FIRSTUPDATE`/`OP_NAME_UPDATE` + at least one `OP_DROP`/`OP_2DROP` is already required!). Emit `trailing_script_pubkey = ""` -> `owner_policy = {"kind": "unsupported_script"}`, `history_truncated = False`. Update `spec/SPEC-02-ledger-and-names.md:127` to allow an empty `<trailing_script_pubkey>` on observed consensus-valid non-owner updates.

---

### [MEDIUM] `M-01` — Residual Mode 4 `invalid_checkpoint_chain` Dead Zone on Genesis `seq == 1` (`next_log_policy` Mismatch on `vout 1`) and EOL Terminal Non-P2A `vout 1`

- **Severity:** **MEDIUM** (rogue log operator can violate genesis `next_log_policy` or EOL P2A `vout 1` script commitment with zero Mode 4 convictability)
- **Root Cause Location:** [`tools/seallink_verifier.py#L11692`](../../tools/seallink_verifier.py#L11692), [`:11785-11793`](../../tools/seallink_verifier.py#L11785-L11793), [`:11803-11816`](../../tools/seallink_verifier.py#L11803-L11816), [`:11836-11854`](../../tools/seallink_verifier.py#L11836-L11854)
- **PoC:** [`poc_m01_mode4_seq1_and_eol_deadzone.py`](./poc_m01_mode4_seq1_and_eol_deadzone.py) (`PASS` in [`repro.log`](./repro.log))
- **Technical Mechanism:**
  - *(Part A — Genesis `seq == 1` `vout 1` mismatch):* Rogue operator anchors genesis `cp_1` declaring `next_log_policy = K_decl`, while `cp_1_tx.vout[1]` actually pays to rogue `K_rogue != K_decl`, then advances to `cp_2` spending `(cp_1_tx, 1)` signed by `K_rogue`. Cold `verify_log_checkpoint(cp_2)` returns **`ADMIT`**; structured Mode 4 on `cp_1` (`:11803-11816`) never checks `vout 1` -> **`REFUSE CHAIN_FRAME_INVALID`**; raw-hex Mode 4 (`cp_prev=cp_1, cp_next_raw_hex=cp_2`) fails at `:11692` (`prev_v1_out != compile(cp_1.next_log_policy)`) -> **`REFUSE CHAIN_FRAME_INVALID`**!
  - *(Part B — EOL terminal non-P2A `vout 1`):* Rogue operator anchors EOL terminal `cp_2` (`terminal=True`, no `handover_next_policy`) whose `vout 1` is a spendable rogue P2WPKH instead of P2A (`51024e73`). Neither structured Mode 4 (`:11836-11854`) nor raw-hex Mode 4 (`:11785-11793`, which leaves `vout1_lawful=True` when `terminal=True` and `"handover_next_policy" not in np_r`) checks P2A -> BOTH return **`REFUSE CHAIN_FRAME_INVALID`**!
- **Empirical Evidence (`repro.log`):**
  - *Negative Control:* Mismatched `vout 1` on non-EOL `seq == 2` (with honest `cp_1`) IS properly convicted via Mode 4 `cp_next_raw_hex` (`ADMIT`, `fraud_proven=True`, `closures=1`).
  - *Positive Exploits (Parts A & B):* Both `seq == 1` `vout 1` mismatch (with `cp_2` live-admitted!) and EOL non-P2A `vout 1` fail `REFUSE CHAIN_FRAME_INVALID` on BOTH structured and raw-hex Mode 4 proofs.
- **Minimal Surgical Fix:**
  1. In structured Mode 4 `seq == 1` (`:11803-11814`): also check `cp_next_tx.vout[1]` against `compile(next_log_policy)` (if `!terminal`), `compile(handover_next_policy)` (if `terminal` & handover), or P2A (`51024e73`, if EOL `terminal`).
  2. In raw-hex Mode 4 (`:11785-11792`) and structured Mode 4 `seq >= 2` (`:11836-11852`): check EOL `terminal` `vout 1` against P2A (`51024e73`) / absence of spendable `vout 1` per `SPEC-05` layout rules.

---

### [LOW] `L-01` — Spec-vs-Code Drift: `SPEC-02 §3.2:138` Non-Minimal Push Enforcement & Minor `P2PKH -> Known P2WPKH` Historical Refusal Asymmetry

- **Severity:** **LOW** (non-exploitable conformance drift)
- **Locations:**
  1. [`spec/SPEC-02-ledger-and-names.md#L138`](../../spec/SPEC-02-ledger-and-names.md#L138) vs [`tools/seallink_ref.py#L2678-L2720`](../../tools/seallink_ref.py#L2678-L2720): `SPEC-02 §3.2:138` mandates refusing `CHAIN_SCRIPT_UNSUPPORTED` if an `owner_authored == true` `CNameScript` update uses non-minimal data pushes, yet `parse_name_output_raw` does not record/return push minimality, so neither Tier-1 nor Tier-2 enforces it. **Fix:** Either track `minimal_pushes: bool` in `parse_name_output_raw` and check it on `owner_authored == true` updates, or align `SPEC-02 §3.2:138` prose with consensus `CNameScript` acceptance.
  2. [`tools/seallink_verifier.py#L2930-L2938`](../../tools/seallink_verifier.py#L2930-L2938) vs [`:2989-2999`](../../tools/seallink_verifier.py#L2989-L2999): `_classify_name_update_authorship` returns `status="ok", owner_authored=False, custody_broken=True` for `P2PKH -> unknown_unspent_spk` (when unspent), whereas once spent (`P2PKH -> known P2WPKH`), querying that intermediate update returns `status="script_unsupported"`. Non-bricking because the buyer's subsequent clean self-update (`updates[2]`) resolves `ADMIT`, but returning `status="ok", owner_authored=False, custody_broken=True, owner_spk=u_spk` symmetrically when `prev_pol["kind"] == "unsupported_script"` at line `2992` eliminates the historical `require_writer=False` inconsistency.

---

## 4. Dropped Hypotheses & `VERIFIED — NO EXPLOIT FOUND` Inventory

In accordance with the zero-hand-waving evidence standard, every hypothesis we attacked and **failed to break** on `bd4e015` is documented transparently below:

### Dropped Hypotheses
1. **`unknown_unspent_spk` on Self-Funded `0x0c` `B_2` During Ward Emancipation:** Tested whether an unspent self-funded `0x0c` `B_2` could stall ward emancipation or resurrect `B_1`. **Dropped:** `D21-FIX-13` (`nc_rpc_adapter.py:1710` + `seallink_verifier.py:6246, 6489`) derives concrete `owner_policy` directly from the `NAME_NEW` spending witness in `ColdNamecoinObserver` and never aborts `unknown_unspent_spk` to resurrect `B_1`.
2. **RFC 9162 §2.1.4 Consistency Proof Edge Cases (`first == 0`, `first == second`, `first > second`, non-power-of-2 sizes):** Exhaustively fuzzed `sl.rfc9162_consistency_proof` / `sl.rfc9162_verify_consistency` across all `0 <= first <= second <= 32`, mutated proof nodes, swapped roots, and tested `first > second` semantic guards + empty `checkpoints_peaks == []` on `seq == max_seq + 1` + missing vs forged proof anti-DoS (`CHAIN_FRAME_INVALID` vs `LOG_COMPROMISED`) + `reorg_prev_consistency_proof` `dependentRequired`. **Dropped — no exploit found.**

### `VERIFIED — NO EXPLOIT FOUND` Inventory

| Attack Surface | Mechanisms Attacked on `bd4e015` | Verification Result |
|---|---|---|
| **RFC 9162 §2.1.4 Consistency Proofs (`D21-FIX-02`)** | All 5 wire sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, `ArtifactTicket`); exhaustive `0<=first<=second<=32` fuzzing; `first > second`; `checkpoints_peaks == []` post-jump; missing vs forged proof anti-DoS; `reorg_prev_consistency_proof` one-way `dependentRequired` | **VERIFIED — NO EXPLOIT FOUND** |
| **Multi-Hop TEA & Handover Lineage (`D21-FIX-04`, `D21-FIX-06/07`)** | `L0 -> L1 -> L2 -> L3` `root_log_id` & `anc_ids` preservation; `0x0b(log_seal)` targeting `L0` or `L1`; post-freeze Mode 4; `reorg_prev_checkpoint` `>= 2` hops above TEA; mandatory TEA hit; cross-handover transition budget `(A.tail_seq - A.seq) + sum(M.tail_seq - 1) + (B.seq - 1)`; `1,048,576 B` `log-fraud/1` & `ticket/1` caps | **VERIFIED — NO EXPLOIT FOUND** |
| **Consensus `CNameScript` Non-Empty Variants (`D21-FIX-08`)** | 22 non-empty `CNameScript` variants (`OP_DROP`/`OP_2DROP`/`OP_NOP` runs, non-minimal pushes, Latin-1 `0xe9` / `0xff` non-UTF-8 inert values) tested live on `namecoind v28.0` and across Tier-1 & Tier-2 parity (`P2PKH -> unknown_unspent_spk` zero brick & zero false `owner_authored=True`) | **VERIFIED — NO EXPLOIT FOUND** *(except empty tail -> **H-02** & spec drift -> **L-01**)* |
| **Tier-2 SPV Pagination & Consensus Caps (`D21-FIX-09/10`)** | Spoofing `NameHistoryCursor.tip_value_validated: true` on Page 1 with bad tip (`name-value.schema.json`, `SL-IDEN-003`, case-fold alias, `nostr.relays` SSRF) + empty Page 2 (`updates: []`); `(1 MiB, 4 MiB]` pages; `maxLength: 2000070`; `coinbase_branch <= 1024` | **VERIFIED — NO EXPLOIT FOUND** |
| **Gatekeeper Absent-Notary & Deny-Wins (`D21-FIX-11/26`)** | `TrustedNotaryPin` absent-notary TEA `log_id` binding; global deny-wins non-masking (`"fail"` / `LOG_COMPROMISED` / gossip fraud) | **VERIFIED — NO EXPLOIT FOUND** |
| **Origin / `0x0c` / Guardianship (`D21-FIX-13..15/22`)** | Unspent self-funded `0x0c` `B_2` recovery; retroactive `aborted_rec_invalid` (`<= h_promo`); `(h_r, h_promo]` truncation; `_origin_bundle_references_reg` on `awaiting_activation`/`SUBJECT_ENDED` across backing grants & bearer sessions; withheld majority opening fail-closed; depth-1 reorg `0x0f` `is_hist_cutoff=False`; unconfirmed `vacant_utxo -> ORIGIN_STATUS_INCOMPLETE`; active-chain `blocks[bh]` across all 8 name-update spines | **VERIFIED — NO EXPLOIT FOUND** |
| **Grants, Sessions, Journals & Statements (`D21-FIX-16/23/24/25`)** | `single_use + delegate` schema & runtime defense-in-depth (`WIRE_MEMBER`); `FencedJournal` `role` closure monotonicity, duplicate `op="open"`, `op="extend"` pinned `opener_auth_seal` pre-check & rotated `token_sha256` invalidation, `manifest-head.removed_sets` union; `verify_bearer_session` `D20-FIX-23` raw-payload binding & `JOURNAL_FENCED` propagation; `signer_class` junk `device_proof: {}`; migration watermark `source_name`; framework/grant assent `T_ref` & `verify_assent` `anchor_time`/`anchor_height`; `verify_credential` Risk Class 1 (`3600 s`); pre-auth safety on the 5 `D21-FIX-24` fixed entrypoints (`verify_federation_disclosure`, `verify_migration`, `verify_statement`, `verify_owner_command`, issuer grant path) | **VERIFIED — NO EXPLOIT FOUND** *(except residual 6 pre-auth entrypoints -> **H-01**)* |
| **Adapter, Site Builder & Mutation Oracle (`D21-FIX-27(b,c)/28/30`)** | `ColdNamecoinObserver` 4 stateful `0x14` fixes & `-txindex=0` `-5`/`-50`/`-80` regex; `tools/build_site.py` zero historical-tag execution, `--archived-assets-dir` SHA-256 enforcement, `_assert_no_repo_symlinks`; `tools/mutation_audit.py` unmodified baseline worker guard & closed `conformance/floor.json` | **VERIFIED — NO EXPLOIT FOUND** *(except Step 4b `0x13` interaction -> **B-03** & RC1 workflow gate -> **B-04**)* |
