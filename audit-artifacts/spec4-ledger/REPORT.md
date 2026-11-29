# SealLink `v1.0.0-draft.16` Security Audit Report — Spec 4: Ledger Binding, Namecoin Core `nc28.0` Consensus, Tier-2 SPV, Multi-Chain Isolation, `FencedJournal`, `ColdNamecoinObserver`, Regtest Evidence & Exploratory Draft Profiles

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Ref:** `draft16-audit-unsigned` (`5a33f315939b85a7c750747fd039f48c3cbe2cb9`)
- **Audit Branch:** `audit/draft16-spec4-ledger`
- **Consensus Reference:** Namecoin Core `nc28.0` (`src/validation.cpp`, `src/auxpow.cpp`, `src/pow.cpp`, `src/chain.h`, `src/primitives/pureheader.h`, `src/kernel/chainparams.cpp`, `src/consensus/params.h`, `src/script/names.cpp`, `src/names/main.cpp`)
- **Verification Environment:** Python `3.11.17`, `jsonschema 4.26.0`, `cryptography 44.0.0` (all PoCs executed with full Draft 2020-12 closed schema enforcement enabled; saved transcript in `audit-artifacts/spec4-ledger/reproduction_output.txt`)

---

## Executive Summary

| ID | Severity | Domain | Confirmed Finding | Primary File + Lines | PoC |
| --- | --- | --- | --- | --- | --- |
| **F-01** | **HIGH** | Tier-2 SPV | Page 1 starting at `OP_NAME_UPDATE` omits `OP_NAME_FIRSTUPDATE` (`updates[0]`), hiding owner-authored `0x13` / `0x15..0x1f` / malformed `SLNK` frames | `tools/seallink_verifier.py:8108-8135`, `profiles/PROFILE-artifact-v1.md:49` | `poc_01_tier2_spv_consensus.py` |
| **F-07** | **HIGH** | `FencedJournal` / Multi-Chain | Cross-chain state leaks & `JOURNAL_FENCED`/`JOURNAL_LOST` bypass in `admit_and_reserve`; omitted `_check_journal()` in public entrypoints; `replay_persisted_entries()` drops `chain_scope` | `tools/seallink_verifier.py:794-868, 1918-1956, 2871-2957, 3840-3866, 5678, 5855, 8943-8990` | `poc_03_fenced_journal_and_multichain.py` |
| **F-08** | **HIGH** | Multi-Chain Isolation | Hardcoded `network == "main"` in `ColdNamecoinObserver`; `verify_origin_and_status` omits `binding_profile is None`; `verify_contract_assents` swallows `CHAIN_MISMATCH`; untrusted `chain.raw["name_expiry_blocks"]` resurrects expired mainnet names | `tools/nc_rpc_adapter.py:358-359`, `tools/seallink_verifier.py:1159-1166, 1352-1355, 3865, 5893-5902` | `poc_03_fenced_journal_and_multichain.py` |
| **F-09** | **HIGH** | Name Authorship / `resolve_name` | Missing `owner_policy` continuity on `OP_NAME_UPDATE` transfers lets departing seller permanently poison `link.origin` or brick buyer via `0x13`/`0x15`; future/registrar non-JCS values retroactively kill historical `at_height` lookups | `tools/seallink_verifier.py:2192-2272` | `poc_04_firstupdate_origin_poison_and_observer.py` |
| **F-13** | **HIGH** | Auth / `PROFILE-sso-v1` | `verify_auth_challenge` & `verify_auth_upgrade` enforce BOTH `expected_rp_id` AND `_rp_id_matches_service`, unconditionally breaking `SPEC-03 §5` & `PROFILE-sso-v1` Mode A2 cross-domain IdP login | `tools/seallink_verifier.py:3013-3018, 3162-3167`, `spec/SPEC-03-identity-and-custody.md:165` | `poc_05_regtest_evidence_and_draft_profiles.py` |
| **F-02** | **MEDIUM** | Tier-2 SPV / `nc28.0` | MTP(11) timestamp check skipped whenever `len(recent_times) < 11` (accepts `nTime = 0` on `headers[1..10]` from genesis or checkpoint omitting `recent_11_times`) | `tools/seallink_verifier.py:8036-8051`, `schemas/profile-artifact.schema.json:30-42` | `poc_01_tier2_spv_consensus.py` |
| **F-03** | **MEDIUM** | Tier-2 SPV | Name expiry (`prev_h >= prev_h_u + name_expiry`) and monotonic tip (`prev_h >= prev_h_u`) omitted on terminal & non-empty continuation pages | `tools/seallink_verifier.py:8204-8252` | `poc_01_tier2_spv_consensus.py` |
| **F-05** | **MEDIUM** | Witness Profile W | `_spend_violates_profile_w` fails open on missing/empty/zero-sig/malformed-DER witnesses; `seal_tx` with `inputs: []` bypasses `_tx_satisfies_witness_w` | `tools/seallink_verifier.py:3559-3580, 9907, 10567` | `poc_02_witness_w_and_batch.py` |
| **F-06** | **MEDIUM** | Merkle Batch `0x02` | Valid multi-grant `0x02` Merkle batch anchor with same-block `T_1`, `T_2` falsely refused `CHAIN_TX_CONSTRUCTION` | `tools/seallink_verifier.py:9879-9888, 10572-10579`, `spec/SPEC-02-ledger-and-names.md:189-190` | `poc_02_witness_w_and_batch.py` |
| **F-10** | **MEDIUM** | Tier-1/Tier-2 Parity & Observer | Tier-1 `resolve_name` silently ignores `0x13`/`0x10` on self-funded `OP_NAME_FIRSTUPDATE` (diverging from Tier-2); `_extract_sighash_bytes` skips `wit[:-1]` and BIP-66 DER validation | `tools/seallink_verifier.py:2261`, `tools/nc_rpc_adapter.py:150-159` | `poc_04_firstupdate_origin_poison_and_observer.py` |
| **F-11** | **MEDIUM** | `ColdNamecoinObserver` & Rebracket | Hint-budget DoS on valid bundles (`512` txids / `4096` outpoints); `pre_effect_recheck` resurrects missing `consistent`, ignores `extra_names`, leaves `name_registrations` stale; `check_rebracket` `TypeError` crash | `tools/nc_rpc_adapter.py:1271-1272, 1319-1325, 1680-1721`, `tools/seallink_verifier.py:1820-1833` | `poc_04_firstupdate_origin_poison_and_observer.py` |
| **F-12** | **MEDIUM** | Regtest Evidence | Stale `observed-traces.json` SHA-256 pin for `tools/seallink_ref.py`; simulated/vacuous Trace 08 steps (`0x0B` non-name tx, `seq=1005` synthetic `ChainView`, `H-04` manual `rebracket_tip`, `B-09` vacuous `nmc:main` test) | `conformance/traces-regtest/observed-traces.json:20`, `conformance/traces-regtest/run_traces_regtest.py:4312-4353, 4574-4632` | `poc_05_regtest_evidence_and_draft_profiles.py` |
| **F-14** | **MEDIUM** | Draft Profiles | Concrete Core `v1.0.0-draft.16` schema, registry & `ScriptPolicy` contradictions in `rental`, `payment`, `ssh`, `wallet`, and `compute` drafts | `profiles/drafts/PROFILE-{rental,payment,ssh,wallet,compute}-v1.md` | `poc_05_regtest_evidence_and_draft_profiles.py` |
| **F-04** | **LOW** | Tier-2 SPV / Extensibility | Custom `extra_binding_profiles` with `supports_namecoin_spv=True` skips BIP34/65/66 checks in `_check_namecoin_version_rules`; mainnet `height==0` + `minimum_chainwork>0` cannot span 5000-header pagination | `tools/seallink_ref.py:3720-3764`, `tools/seallink_verifier.py:7987, 8002, 8058-8077` | `poc_01_tier2_spv_consensus.py` |

Zero `BLOCKER` issues were found in the core consensus cryptography, BIP-66 DER parser, `parse_raw_tx` length bounds, or `CAuxPow::check` implementation.

---

## Confirmed Findings

### F-01 [HIGH] — Tier-2 SPV Page 1 Starting at `OP_NAME_UPDATE` Bypasses `OP_NAME_FIRSTUPDATE` (`updates[0]`) Auditing

- **Locations:**
  - `tools/seallink_verifier.py:8108-8135` (`verify_tier2_name_history_page`)
  - `tools/seallink_ref.py:3524-3551` (`verify_segwit_name_update_proof`)
  - `profiles/PROFILE-artifact-v1.md:49` vs `spec/SPEC-02-ledger-and-names.md:231`
- **Root Cause & Impact:**
  On Page 1 (`"cursor_txid" not in pp`), `verify_tier2_name_history_page` sets `expected_prev = (registration.txid, registration.vout)` and accepts `idx == 0` when EITHER `pu["op"] == "NAME_FIRSTUPDATE"` matching `expected_prev`, **OR** `pu["op"] == "NAME_UPDATE"` spending `expected_prev` (`lines 8128-8133`). When a prover starts Page 1 at `OP_NAME_UPDATE`, `verify_segwit_name_update_proof` only extracts `trailing_script_pubkey` and `value_sat` from `prevout_tx_hex` (`OP_NAME_FIRSTUPDATE`); it **never** inspects `OP_NAME_FIRSTUPDATE`'s `OP_RETURN` outputs, `name-value.schema.json` validity, or `SL-IDEN-003` disjointness. A malicious Tier-2 server can silently hide an owner-authored `0x13 VOLUNTARY_REBIND`, `0x15..0x1f` forward-only critical frame, malformed `SLNK` frame, or `SL-IDEN-003` violation confirmed on `OP_NAME_FIRSTUPDATE`, violating `SPEC-02 §5.2` ("covering EVERY confirmed entry from `updates[0]` `OP_NAME_FIRSTUPDATE` through the tip").
- **Reproduction (`audit-artifacts/spec4-ledger/poc_01_tier2_spv_consensus.py`):**
  ```text
  [CONFIRMED F-01] Honest Page 1 -> REFUSE/ORIGIN_STATUS_INCOMPLETE; Prover omitting OP_NAME_FIRSTUPDATE (hiding 0x13) -> ADMIT (slnk_frame stripped!)
  ```
- **Minimal Surgical Fix:**
  Require Page 1 (when `"cursor_txid" not in pp` and `pp["updates"]` is non-empty) to start strictly with `OP_NAME_FIRSTUPDATE` at `idx == 0`, and align `profiles/PROFILE-artifact-v1.md:49` accordingly:
  ```python
  # tools/seallink_verifier.py:8128-8135
  if idx == 0 and allow_fu_match:
      chain_link_ok = (
          pu["op"] == "NAME_FIRSTUPDATE"
          and (spv_res["txid"], spv_res["name_vout"]) == expected_prev
      )
  else:
      chain_link_ok = (
          pu["op"] == "NAME_UPDATE"
          and (spv_res["spent_prev_txid"], spv_res["spent_prev_vout"]) == expected_prev
      )
  ```

---

### F-02 [MEDIUM] — Tier-2 SPV Skips `nc28.0` MTP(11) Check Whenever `len(recent_times) < 11`

- **Locations:**
  - `tools/seallink_verifier.py:8036-8051` (`verify_tier2_name_history_page`)
  - `schemas/profile-artifact.schema.json:30-42` (`TrustedHeaderCheckpoint`)
  - Reference consensus: Namecoin Core `nc28.0` `src/chain.h:286-298` (`CBlockIndex::GetMedianTimePast`) & `src/validation.cpp:4304-4306`
- **Root Cause & Impact:**
  Namecoin Core `nc28.0` enforces `block.nTime > pindexPrev->GetMedianTimePast()` for **every** block at `height >= 1`, taking the median of the `min(11, height)` preceding timestamps (`pbegin[(pend - pbegin) / 2]`). In contrast, `verify_tier2_name_history_page:8048-8051` checks `if len(recent_times) >= 11:`:
  1. Syncing from `height == 0` skips MTP for `headers[1..10]`, accepting arbitrary backward timestamps (`nTime = 0`), which also distorts the next 10 blocks' MTP window.
  2. Because `recent_11_times` is optional in `TrustedHeaderCheckpoint` (`schemas/profile-artifact.schema.json:30`) and allows `minItems: 1` (`line 39`), omitting `recent_11_times` or supplying `< min(11, height + 1)` timestamps on a checkpoint disables MTP(11) for up to 10 consecutive headers after the checkpoint (including across a retarget boundary).
- **Reproduction (`audit-artifacts/spec4-ledger/poc_01_tier2_spv_consensus.py`):**
  ```text
  [CONFIRMED F-02] (a) height=0..11 with 10 blocks at nTime=0 -> ADMIT; (b) TrustedHeaderCheckpoint omitting recent_11_times accepts nTime=0 -> ADMIT
  ```
- **Minimal Surgical Fix:**
  1. In `verify_tier2_name_history_page:8036-8051`: require `recent_11_times` on any `TrustedHeaderCheckpoint` with `height > 0` (`len(r11) == min(11, height + 1)`), and compute `nc28.0`-exact MTP whenever `recent_times` is non-empty:
  ```python
  if recent_times:
      win = sorted(recent_times[-11:])
      mtp = win[len(win) // 2]
      if ntime <= mtp:
          return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
  ```
  2. In `schemas/profile-artifact.schema.json` (`TrustedHeaderCheckpoint`), require `recent_11_times` when `height > 0` (or unconditionally with `minItems: 1, maxItems: 11`).

---

### F-03 [MEDIUM] — Tier-2 SPV Omits Name Expiry and Monotonic Tip Checks on Terminal & Non-Empty Continuation Pages

- **Locations:**
  - `tools/seallink_verifier.py:8204-8252` (`verify_tier2_name_history_page`)
- **Root Cause & Impact:**
  `verify_tier2_name_history_page` only checks `prev_h >= prev_h_u + name_expiry` inside the `if "next_cursor" in pp: ... else:` branch (`line 8217`, empty-updates continuation pages). It **never** checks `prev_h >= prev_h_u + name_expiry` on terminal pages (`has_more = false`) or non-empty continuation pages, and **never** checks `prev_h >= prev_h_u`. Consequently:
  1. A terminal continuation page (`cursor_height = 10`, `updates = []`, `has_more = false`) anchored at `trusted_checkpoint.height = 50000` (expired by `49,960` blocks on regtest `D = 30`, or `14,000` blocks on mainnet `D = 36000`) returns **`ADMIT`** with `verified_tip_height = 50000`.
  2. A continuation page with `headers[-1].height = 50 < cursor_height = 100` returns **`ADMIT`** with `verified_tip_height = 50` (tip regressing before `cursor_height`).
- **Reproduction (`audit-artifacts/spec4-ledger/poc_01_tier2_spv_consensus.py`):**
  ```text
  [CONFIRMED F-03] (a) Terminal page past expiry (cursor_h=10, tip=50000, D=30) -> ADMIT; (b) Continuation page with tip=50 < cursor_h=100 -> ADMIT
  ```
- **Minimal Surgical Fix:**
  Immediately after the `for idx, upd_p in enumerate(pp["updates"]):` loop (`tools/seallink_verifier.py:8204`), enforce both invariants unconditionally whenever `prev_h_u is not None`:
  ```python
  if prev_h_u is not None:
      if prev_h < prev_h_u:
          return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
      if prev_h >= prev_h_u + name_expiry:
          return VerifierResult("REFUSE", "NAME_EXPIRED")
  ```

---

### F-04 [LOW] — Custom `supports_namecoin_spv` Profile Skips BIP34/65/66 Version Rules & Mainnet `height == 0` Pagination Deadlock

- **Locations:**
  - `tools/seallink_ref.py:3720-3764` (`_check_namecoin_version_rules`)
  - `tools/seallink_verifier.py:7985-7991, 8002, 8058-8077` (`verify_tier2_name_history_page`)
  - `profiles/PROFILE-artifact-v1.md:39, 42`
- **Root Cause & Impact:**
  1. `verify_tier2_name_history_page:7987` checks `supports_namecoin_spv` without restricting `pp["network"] in ("main", "regtest")` (unlike `PROFILE-artifact-v1.md:42`). If a caller registers a custom `extra_binding_profiles` network (e.g., `"nmc:fork"` with `supports_namecoin_spv=True, is_regtest=False`), lines `8059/8062/8066` hardcode `network="main"` for retargets while `_check_namecoin_version_rules` only handles `if network == "main" / elif network == "regtest" / elif network == "testnet"`, silently skipping all BIP34/BIP65/BIP66 `base_ver` checks (accepting `nVersion = 0x00010100`, `base_ver = 0` at `height = 500000`).
  2. `verify_tier2_name_history_page:8002, 8076` supports mainnet sync without `trusted_checkpoint` when `headers[0]["height"] == 0 and minimum_chainwork > 0`. However, `schemas/profile-artifact.schema.json:116` caps `headers` at `maxItems: 5000` (yielding at most ~`1.1e16` chainwork from genesis, orders of magnitude below real mainnet work), and `TrustedHeaderCheckpoint` has no `cumulative_chainwork` field to accumulate work across pages — making the documented `height == 0` + `minimum_chainwork` mainnet mode unusable for any chain longer than 5,000 blocks.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_01_tier2_spv_consensus.py`):**
  ```text
  [CONFIRMED F-04] (a) _check_namecoin_version_rules(0x00010100, network='nmc:fork', height=500000) -> True (BIP34/65/66 skipped); (b) max 5000-header page work from genesis = 10995451832320000 (cannot meet real mainnet minimum_chainwork across pages)
  ```
- **Minimal Surgical Fix:**
  1. Fail closed in `_check_namecoin_version_rules`: `else: return False` for unknown `network`, and guard `pp["network"] in ("main", "regtest")` in `verify_tier2_name_history_page:7987`.
  2. Either add optional `cumulative_chainwork` (hex/uint string) to `TrustedHeaderCheckpoint` and verify `minimum_chainwork` only on the terminal page, or remove the unpaginatable `trusted_checkpoint = None` mainnet mode from `PROFILE-artifact-v1.md:39`.

---

### F-05 [MEDIUM] — Witness Profile W Fail-Open Gaps in `_spend_violates_profile_w` and Empty-`inputs` `seal_tx`

- **Locations:**
  - `tools/seallink_verifier.py:3559-3580` (`_spend_violates_profile_w`, called on `0x0c` `binding_seal` at line `4001` and `active_recovery_seal` at line `4283`)
  - `tools/seallink_verifier.py:9907` (`_verify_backing_grant_chain`) and `10567` (`_verify_issuance_anchor_live`)
- **Root Cause & Impact:**
  1. `_spend_violates_profile_w` returns `False` (meaning "satisfies Profile W") when `witness` is omitted, empty `[]`, `len < 2`, or contains **zero** ECDSA signatures; it also replaces `sl.parse_bip66_der_sig` with a naive length check `len(wb) == wb[1] + 3`, failing open on malformed `0x30`-prefixed non-BIP66 witnesses carrying `SIGHASH_NONE` (`0x02`) or non-canonical BIP-66 DER signatures.
  2. In `_verify_backing_grant_chain:9907` and `_verify_issuance_anchor_live:10567`, `(seal_tx is not None and seal_tx.get("inputs") and not self._tx_satisfies_witness_w(seal_tx))` short-circuits when `seal_tx` omits `"inputs"` or carries `"inputs": []`, skipping Witness Profile W verification on the seal-creation transaction `T` completely (even though `_tx_satisfies_witness_w(seal_tx)` itself returns `False`).
- **Reproduction (`audit-artifacts/spec4-ledger/poc_02_witness_w_and_batch.py`):**
  ```text
  [CONFIRMED F-05a] _spend_violates_profile_w fails open (returns False) on: missing witness, empty witness, zero-sig witness, malformed 0x30 SIGHASH_NONE, and non-canonical BIP-66 DER (all 5 rejected by _tx_satisfies_witness_w)
  [CONFIRMED F-05b] seal_tx with inputs=[] fails _tx_satisfies_witness_w (False), yet admit_and_reserve returns ADMIT (line 9907 truthiness skip)
  ```
- **Minimal Surgical Fix:**
  1. Replace `_spend_violates_profile_w` (`3559-3580`) with strict BIP-66 DER + `saw_sig` validation matching `_tx_satisfies_witness_w`:
  ```python
  @staticmethod
  def _spend_violates_profile_w(tx: dict[str, Any] | None, outpoint: dict[str, Any]) -> bool:
      if not tx or not isinstance(tx.get("inputs"), list):
          return True
      txid, vout = outpoint.get("txid"), outpoint.get("vout")
      matched = [i for i in tx["inputs"] if isinstance(i, dict) and i.get("prev_txid") == txid and i.get("prev_vout") == vout]
      if not matched:
          return True
      return not Tier1Verifier._tx_satisfies_witness_w({"inputs": matched})
  ```
  2. At lines `9907` and `10567`, remove the truthiness skip on `seal_tx.get("inputs")`:
  ```python
  or (seal_tx is not None and not self._tx_satisfies_witness_w(seal_tx))
  ```

---

### F-06 [MEDIUM] — Valid Multi-Grant Same-Block `0x02` Merkle Batch Anchors Falsely Refused `CHAIN_TX_CONSTRUCTION`

- **Locations:**
  - `tools/seallink_verifier.py:9878-9888` (`_verify_backing_grant_chain`)
  - `tools/seallink_verifier.py:10572-10579` (`_verify_issuance_anchor_live`)
  - Specification: `spec/SPEC-02-ledger-and-names.md:189-190` (§5.1)
- **Root Cause & Impact:**
  `SPEC-02 §5.1` explicitly allows seal-creation transaction `T` (providing linkage output `(T, vout + 1)`) and issuance anchor `A` to confirm in the **same block** (`ph_i == a_height`). In a `0x02` Merkle batch anchor committing multiple grants `G_1, G_2, ...`, batch anchor `A` spends every batched grant's linkage input `(T_1, v_1+1), (T_2, v_2+1), ...`. When verifying `G_1`, line `9886` sets `is_linkage = (inp_i["prev_txid"], inp_i.get("prev_vout")) == linkage_op_h6` (only `(T_1, v_1+1)`). For `G_2`'s linkage input `(T_2, v_2+1)`, `is_linkage` is `False`, so line `9887` (`not is_linkage and ph_i >= a_height`) falsely refuses **`CHAIN_TX_CONSTRUCTION`** whenever `T_1` and `T_2` confirm in the same block as `A`.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_02_witness_w_and_batch.py`):**
  ```text
  [CONFIRMED F-06] Valid 2-grant 0x02 Merkle batch anchor with same-block T_1, T_2 (h=102==a_height): control (h=101<102) -> ADMIT; same-block (h=102==102) -> REFUSE/CHAIN_TX_CONSTRUCTION
  ```
- **Minimal Surgical Fix:**
  For `0x02` batch anchors (`dec_i["action"] == "0x02"`), permit same-block confirmation (`ph_i <= a_height`) for any witness-W-verified input `ptx_i` whose predecessor output `prev_vout - 1` exists (a sibling grant's seal-creation tx `T_j`), or enforce `ph_i <= a_height` on all confirmed inputs of a `0x02` batch anchor (keeping `ph_i < a_height` for non-linkage inputs of single-grant `0x01` anchors).

---

### F-07 [HIGH] — `FencedJournal` Cross-Chain State Contamination & Continuity Bypass Across Entrypoints and Restart Replay

- **Locations:**
  - `tools/seallink_verifier.py:8943-8990` (`admit_and_reserve`)
  - `tools/seallink_verifier.py:1918-1956` (`evaluate_seal`), `1958` (`evaluate_single_use_seal`), `2871-2957` (`resolve_manifest`), `3840` (`verify_origin_and_status`), `5678` (`verify_assent`), `5855` (`verify_contract_assents`)
  - `tools/seallink_verifier.py:794-868` (`FencedJournal.replay_persisted_entries`)
  - Specification: `spec/SPEC-02-ledger-and-names.md:37` (§1.2)
- **Root Cause & Impact:**
  1. **Early replay before `_check_journal()` in `admit_and_reserve` (`8973-8990`):** For `recipient.mode in ("key", "group")`, `check_local_replay_or_crash()` runs at line `8974` — **before** `self._check_journal(journal)` at line `8988`. Passing a Chain-A-bound journal to a Chain-B verifier leaks Chain-A nonces (`INVOKE_REPLAY`), unsettled reservations (`UNCERTAIN`), or cached receipts (`ADMIT`) instead of refusing `CHAIN_MISMATCH`. Even worse, passing a **fenced** (`write_token_active=False`) and **lost** (`witness_readable=False`) journal with a cached receipt returns **`ADMIT`** instead of `JOURNAL_FENCED`/`JOURNAL_LOST`.
  2. **Public verifier entrypoints omitting `_check_journal()`:** `evaluate_seal`, `evaluate_single_use_seal`, `resolve_manifest`, `verify_origin_and_status`, `verify_assent`, and `verify_contract_assents` never call `self._check_journal(journal)`.
     - If a caller constructs `FencedJournal(jid)` omitting `chain_scope` (the default) and calls `evaluate_seal` / `resolve_manifest` on Chain A, closures and manifest heads are written while `journal.chain_scope` stays `None`; a Chain B verifier then binds and inherits Chain A's state.
     - Even when `journal.chain_scope` **is** bound to Chain A, Chain B calls to `evaluate_seal` and `resolve_manifest` still mutate Chain A's journal (`pos: 0 -> 2`) without returning `CHAIN_MISMATCH`.
  3. **Restart drops `chain_scope` (`794-868`):** `FencedJournal.replay_persisted_entries()` accepts no `chain_scope` parameter and always sets `j.chain_scope = None` (and persisted `seallink-journal-entry/1` entries omit `(network, genesis)`). After restart replay, a Chain-A journal silently binds to Chain B on first use and contaminates Chain B with all replayed nonces, closures, manifest heads, log heads, sessions, and quotas.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_03_fenced_journal_and_multichain.py`):**
  ```text
  [CONFIRMED F-07a] Chain-B admit_and_reserve on Chain-A-bound journal: (1) nonce leak -> INVOKE_REPLAY (should be CHAIN_MISMATCH); (2) Chain-A + FENCED + LOST journal with cached receipt -> ADMIT (bypassed CHAIN_MISMATCH, JOURNAL_FENCED & JOURNAL_LOST!)
  [CONFIRMED F-07b] evaluate_seal() & resolve_manifest() omit _check_journal(): (1) Chain-A write leaves chain_scope=None so Chain-B silently binds contaminated journal; (2) even with chain_scope=(regtest, GENESIS_REG), Chain-B evaluate_seal() & resolve_manifest() mutate Chain-A's journal (pos=0 -> 2) without CHAIN_MISMATCH
  [CONFIRMED F-07c] FencedJournal.replay_persisted_entries() resets chain_scope=None; Chain-B (main) verifier silently binds replayed Chain-A (regtest) journal & inherits all Chain-A nonces/closures
  ```
- **Minimal Surgical Fix:**
  1. Move `j_err = self._check_journal(journal)` in `admit_and_reserve` **above** line `8973` (`check_local_replay_or_crash`).
  2. Call `j_err = self._check_journal(journal)` at the start of `evaluate_seal`, `evaluate_single_use_seal`, `resolve_manifest`, `verify_origin_and_status`, `verify_assent`, and `verify_contract_assents` (and route `evaluate_seal`'s closure append through `_append_journal_checked` rather than bare `journal.record_closure`).
  3. Require `chain_scope: tuple[str, str]` in `FencedJournal.replay_persisted_entries()` (and persist `(network, genesis)` in the external witness / `journal_commit_init(journal_id, network, genesis)` so cross-chain replay fails `JOURNAL_LOST` / `CHAIN_MISMATCH`).

---

### F-08 [HIGH] — Multi-Chain Isolation Gaps, Hardcoded `network == "main"`, & Untrusted `name_expiry_blocks` Override

- **Locations:**
  - `tools/nc_rpc_adapter.py:358-359` (`ColdNamecoinObserver.__init__`)
  - `tools/seallink_verifier.py:3865` (`verify_origin_and_status`)
  - `tools/seallink_verifier.py:5855-5909` (`verify_contract_assents`)
  - `tools/seallink_verifier.py:1159-1166, 1352-1355` (`LedgerBindingProfile`, `_name_expiry_blocks`)
  - Specification: `spec/SPEC-02-ledger-and-names.md:35-37` (§1.2)
- **Root Cause & Impact:**
  1. **`ColdNamecoinObserver.__init__` (`nc_rpc_adapter.py:358-359`)** checks `if network == "main" and clock_mode != "operational":`, directly violating `SPEC-02 §1.2` ("security checks (`clock_mode='operational'`, ...) MUST key strictly on `not profile.is_regtest` (NEVER on `network == 'main'`)"). It allows `clock_mode="regtest_deterministic"` on `"slchain:main"`, `"nmc:main"`, and `"testnet"`.
  2. **`verify_origin_and_status` (`seallink_verifier.py:3865`)** checks `op["network"] != self.pinned_network` without checking `self.binding_profile is None`, failing to refuse `CHAIN_MISMATCH` on unregistered `<slug>:<net>` networks (`nmc:main` returns `ORIGIN_UNVERIFIED` instead of `CHAIN_MISMATCH`).
  3. **`verify_contract_assents` (`seallink_verifier.py:5893-5902`)** swallows `CHAIN_MISMATCH` (and `CHAIN_OBSERVATION_VOID`, `CHAIN_UNHEALTHY`, `JOURNAL_LOST`) returned by `verify_assent` into `CONTRACT_ASSENT_INVALID`.
  4. **`_name_expiry_blocks` (`seallink_verifier.py:1352-1355`)** gives precedence to untrusted `chain.raw["name_expiry_blocks"]` (which is not even a valid field in `conformance/schemas/chainview.schema.json`) over `self.binding_profile.name_expiry_blocks` — allowing a tampered/misconfigured `ChainView` snapshot to resurrect an expired mainnet name (`NAME_EXPIRED` -> resolved!). Additionally, `LedgerBindingProfile` omits `recency_window_blocks` required by `SPEC-02 §1.2` and accepts non-regtest custom profiles violating `voluntary_rebind_max_delay_blocks <= name_expiry_blocks - 1000`.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_03_fenced_journal_and_multichain.py`):**
  ```text
  [CONFIRMED F-08] (a) ColdNamecoinObserver allows regtest_deterministic on slchain:main/nmc:main/testnet; (b) verify_origin_and_status on unregistered nmc:main -> ORIGIN_UNVERIFIED (not CHAIN_MISMATCH); (c) verify_contract_assents swallows CHAIN_MISMATCH -> CONTRACT_ASSENT_INVALID; (d) chain.raw['name_expiry_blocks']=999999 resurrects expired mainnet name (NAME_EXPIRED -> resolved)!
  ```
- **Minimal Surgical Fix:**
  1. In `tools/nc_rpc_adapter.py:358`: resolve `profile` (or require explicit `is_regtest: bool = (network == "regtest")` backed by `DEFAULT_BINDING_PROFILES`) and reject `not is_regtest and clock_mode != "operational"`.
  2. In `verify_origin_and_status:3865`: change to `if self.binding_profile is None or op["network"] != self.pinned_network or op["genesis"] != self.pinned_genesis: return None, "CHAIN_MISMATCH"`.
  3. In `verify_contract_assents:5894-5902`: check `self.binding_profile is None` upfront and propagate `CHAIN_MISMATCH`, `CHAIN_OBSERVATION_VOID`, `CHAIN_UNHEALTHY`, `CHAIN_CLOCK_ERROR`, `CHAIN_TIP_STALE`, `CHAIN_NODE_DISAGREEMENT`, `JOURNAL_FENCED`, `JOURNAL_LOST`.
  4. In `_name_expiry_blocks:1352-1355`: use strictly `self.binding_profile.name_expiry_blocks` (never allow `chain.raw["name_expiry_blocks"]` to override a registered non-regtest profile); add `recency_window_blocks: int = 432` and `__post_init__` validation (`not is_regtest => voluntary_rebind_max_delay_blocks <= name_expiry_blocks - 1000`) to `LedgerBindingProfile`.

---

### F-09 [HIGH] — Departing Seller/Registrar Can Permanently Poison `link.origin` or Brick Buyer via `OP_NAME_UPDATE` Transfer; Retroactive `NAME_VALUE_INVALID` on Historical `at_height`

- **Locations:**
  - `tools/seallink_verifier.py:2192-2272` (`resolve_name`)
  - Contrast with Tier-2: `tools/seallink_ref.py:3636-3639` (`verify_segwit_name_update_proof`)
- **Root Cause & Impact:**
  1. In `resolve_name`, both the `hist_origins` loop (`line 2213`) and the SLNK frame loop (`line 2236`) check only `self._is_owner_authored_update(u, updates[idx - 1])` — which verifies solely that the *departing* previous owner signed with `SIGHASH_ALL`, **NOT** that `u["owner_policy"] == updates[idx - 1]["owner_policy"]`! (Contrast with line `2172` and Tier-2 `seallink_ref.py:3638-3639`, which both explicitly require unchanged `owner_policy` so ownership transfers have `owner_authored = False`!)
     - **Exploit A (`link.origin` poisoning / permanent bricking):** A registrar or marketplace seller transfers `id/alice` to Alice in `updates[1]` (`owner_policy = alice_pol`, signed by seller with `SIGHASH_ALL`) with value `{"link":{"origin":"<attacker_oid>"}}`. Even after Alice takes custody with a clean `SIGHASH_ALL` self-update `updates[2]`, `nrec["_historical_origin_id"]` is permanently poisoned to `<attacker_oid>` — and if Alice binds her genuine `<alice_oid>`, `len(hist_origins) == 2` **permanently bricks `id/alice` with `ORIGIN_UNVERIFIED`**!
     - **Exploit B (`0x13` / `0x15` permanent bricking):** On the same transfer `updates[1]`, the departing seller attaches a `0x13 VOLUNTARY_REBIND` (or `0x15..0x1f` forward-only critical frame) OP_RETURN, permanently bricking `id/alice` with **`ORIGIN_STATUS_INCOMPLETE`**!
  2. **Retroactive historical corruption (`lines 2192-2208`):** The `hist_origins` loop parses and JCS-validates **every** entry in `updates` without bounding by `at_height` (and before checking `firstupdate_self_funded` / `owner_authored`). A non-JCS or >520-byte value in a future update at height `h > at_height` (or in a non-self-funded registrar `updates[0]`) retroactively breaks eternal credentials verified at `at_height` with **`NAME_VALUE_INVALID`**.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_04_firstupdate_origin_poison_and_observer.py`):**
  ```text
  [CONFIRMED F-09] (a1) Seller transfer poisons _historical_origin_id=dededededede...; (a2) buyer binding genuine origin -> ORIGIN_UNVERIFIED; (b) seller transfer 0x13 permanently bricks buyer -> ORIGIN_STATUS_INCOMPLETE; (c) future non-JCS update at h=115 retroactively kills at_height=105 lookup -> NAME_VALUE_INVALID
  ```
- **Minimal Surgical Fix:**
  1. In `resolve_name` (`2213-2218` and `2236-2271`), define self-authorship strictly as `_is_owner_authored_update(u, prev_u)` **AND** identical compiled `owner_policy` (`_spk(u) == _spk(prev_u)`), matching line `2172` and Tier-2 `seallink_ref.py:3638` (while keeping `0x0b` compromise breaks valid when signed by `prev_owner` with `SIGHASH_ALL` even on a key-rotation update, per `SPEC-02 §5.2`).
  2. In `hist_origins` (`2192-2208`), skip updates with `at_height is not None and uh > at_height` and check ownership authorship **before** rejecting non-JCS values on non-owner-authored updates.

---

### F-10 [MEDIUM] — Tier-1 vs Tier-2 Parity Break on Self-Funded `OP_NAME_FIRSTUPDATE` `0x13` & `_extract_sighash_bytes` Non-DER Bug

- **Locations:**
  - `tools/seallink_verifier.py:2261` (`resolve_name`) vs `tools/seallink_verifier.py:8148-8163` (`verify_tier2_name_history_page`)
  - `tools/nc_rpc_adapter.py:150-159` (`_extract_sighash_bytes`)
- **Root Cause & Impact:**
  1. **Tier-1 vs Tier-2 parity break:** On a self-funded `OP_NAME_FIRSTUPDATE` (`firstupdate_self_funded == True`) carrying a valid `0x13 VOLUNTARY_REBIND` OP_RETURN, Tier-1 `resolve_name:2261` hits `if idx == 0: continue` and silently returns `ADMIT` with `_voluntary_rebinds = []`, whereas Tier-2 `verify_tier2_name_history_page:8161` refuses `ORIGIN_STATUS_INCOMPLETE`.
  2. **`_extract_sighash_bytes` (`nc_rpc_adapter.py:150-159`):** Iterates over the entire `txinwitness` (never excluding trailing pubkey/`witnessScript` `wit[-1]`) and accepts any hex string with `len >= 16` starting with `"30"` without calling `sl.parse_bip66_der_sig()`. A bogus non-DER item `"3000000000000001"` or a trailing `witnessScript` starting with `0x30` and ending with `0x01` is misclassified as a valid `SIGHASH_ALL` (`0x01`) signature.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_04_firstupdate_origin_poison_and_observer.py`):**
  ```text
  [CONFIRMED F-10] (a) Tier-1 resolve_name ignores 0x13 on self-funded OP_NAME_FIRSTUPDATE (ADMIT, _voluntary_rebinds=[] vs Tier-2 REFUSE/ORIGIN_STATUS_INCOMPLETE); (b) _extract_sighash_bytes accepts non-DER '3000000000000001' & trailing wit[-1] -> [0x01]
  ```
- **Minimal Surgical Fix:**
  1. Align `resolve_name:2261` and `verify_tier2_name_history_page:8161`: either forbid `0x13` on `OP_NAME_FIRSTUPDATE` in both (since `0x13` requires `OP_NAME_UPDATE` per `SPEC-04 §6.1` -> skip `idx == 0` in Tier-2 as well), or refuse `ORIGIN_STATUS_INCOMPLETE` in both.
  2. In `tools/nc_rpc_adapter.py:150-159`, slice `txinwitness[:-1]` and parse strictly with `sl.parse_bip66_der_sig`:
  ```python
  def _extract_sighash_bytes(txinwitness: list[str]) -> list[int]:
      if len(txinwitness) < 2:
          return []
      out: list[int] = []
      for item in txinwitness[:-1]:
          if not isinstance(item, str) or len(item) % 2 != 0:
              continue
          try:
              parsed = sl.parse_bip66_der_sig(bytes.fromhex(item))
          except ValueError:
              continue
          if parsed is not None:
              out.append(parsed[2])
      return out
  ```

---

### F-11 [MEDIUM] — `ColdNamecoinObserver` Hint-Budget DoS on Valid Bundles, `pre_effect_recheck` Bugs, & `check_rebracket` `TypeError` Crash

- **Locations:**
  - `tools/nc_rpc_adapter.py:1271-1272, 1319-1325` (`build_chain_view` hint budgets)
  - `tools/nc_rpc_adapter.py:1680-1721` (`pre_effect_recheck`)
  - `tools/seallink_verifier.py:1820-1833` (`check_rebracket`)
- **Root Cause & Impact:**
  1. **Hint-budget DoS on schema-valid bundles (`1271-1272, 1319-1325`):**
     - A schema-valid 3-notary `ArtifactTicket` where each notary carries a 64-hop `predecessor_chain` (`maxItems: 64` in `schemas/profile-artifact.schema.json:220`) expands to `3 * 64 * 3 = 576 > max_hint_txids (512)` -> raises `ValueError("Presenter hint budget exceeded (A-12)")`.
     - Even a **single** schema-valid delegation `Grant` with one `SL-GRNT-010` range (`count = 2048` + `stop_txid`) plus the grant's own seal expands to `2048 + 2048 + 1 = 4097 > max_hint_outpoints (4096)` -> raises `ValueError("Presenter hint budget exceeded (A-12)")` (and up to 16 ranges are permitted by schema!).
  2. **`pre_effect_recheck` (`1680-1721`):**
     - `prev_consistent = ob.get("consistent", True)` (`line 1715`) defaults to `True` when `"consistent"` is missing, resurrecting an invalid/incomplete `observation_bracket` to `consistent: True` (violating `SPEC-02 §2.2`).
     - `extra_names` not already present in `fresh["names"]` are silently ignored (`line 1682`).
     - `fresh["name_registrations"][nm][-1]` is a detached deepcopy from `fresh["names"][nm]`, leaving its `mempool_updates` stale after `pre_effect_recheck` updates only `fresh["names"][nm]`.
     - `_hdr_rpc_failed` is neither reset nor folded into `fresh["node_reachable"]` (unlike `build_chain_view:1330, 1561`).
  3. **`check_rebracket` (`seallink_verifier.py:1820-1833`):** Fails to validate `isinstance(..., int) and not isinstance(..., bool)` on `watermark` and `first_sight`, crashing with unhandled `TypeError` instead of returning `CHAIN_CLOCK_ERROR`.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_04_firstupdate_origin_poison_and_observer.py`):**
  ```text
  [CONFIRMED F-11] (a) Hint-budget DoS on valid 3-notary 64-hop ticket (>512 txids) & single count=2048 delegation range (>4096 outpoints); (b) pre_effect_recheck resurrects missing `consistent`->True, ignores extra_names, leaves name_registrations mempool_updates stale; (c) check_rebracket crashes with TypeError on non-int first_sight
  ```
- **Minimal Surgical Fix:**
  1. In `build_chain_view`: raise `max_hint_txids` / `max_hint_outpoints` to accommodate schema-valid bounds (or extract only the actually invoked delegation ordinal `(first + ordinal - 1)` instead of expanding all `2 * 2048` outpoints per range!).
  2. In `pre_effect_recheck`: change `ob.get("consistent", True)` to `ob.get("consistent") is True`; reset `self._hdr_rpc_failed = False` and include `and not self._hdr_rpc_failed` in `fresh["node_reachable"]`; mirror updated `mempool_updates` onto `fresh["name_registrations"][nm][-1]` and discover any unseen `extra_names`.
  3. In `check_rebracket:1823-1832`: add `not isinstance(watermark, int) or isinstance(watermark, bool) or not isinstance(first_sight, int) or isinstance(first_sight, bool)` to the `CHAIN_CLOCK_ERROR` guard.

---

### F-12 [MEDIUM] — Stale `observed-traces.json` Artifact Pin & Simulated/Vacuous Trace 08 Checks in Live Regtest Runner

- **Locations:**
  - `conformance/traces-regtest/observed-traces.json:20`
  - `conformance/traces-regtest/run_traces_regtest.py:4312-4329, 4331-4353, 4574-4587, 4589-4632`
  - `conformance/traces-regtest/README.md:27`
- **Root Cause & Impact:**
  1. **Stale hash pin:** `observed-traces.json:20` records `"tools/seallink_ref.py": "fef182edd53deaef..."`, which **mismatches** HEAD `tools/seallink_ref.py` (`8a09d7095f6ffbff...`). (`SHA256SUMS` only hashes the 3 files inside `conformance/traces-regtest/`, so `shasum -c` misses the drift in `tools/seallink_ref.py`.)
  2. **Simulated / vacuous Trace 08 steps inside `run_traces_regtest.py`:**
     - **8.2 `0x0B` (`4312-4329`):** Broadcasts `0x0B` on a random funding UTXO (`build_signed_tx([f_all[fi]], ...)`) rather than an `OP_NAME_UPDATE` spending `id/t8-univ`, asserts only `len(brk_tx) == 64`, and never invokes `ColdNamecoinObserver` or `Tier1Verifier`.
     - **8.2 `B-08` `seq=1005` (`4331-4353`):** 100% synthetic in-memory `ChainView` calling private `_verify_0x14_utxo_chain` — zero `nc28.0` transactions.
     - **8.4 `H-04` (`4574-4587`):** Manually mutates `ch_na_dict["rebracket_tip"]` in memory instead of calling `ColdNamecoinObserver.pre_effect_recheck()` as described in `conformance/traces-regtest/README.md:27`.
     - **8.5 `B-09` `unregistered_nmc_main` (`4629-4632`):** **Vacuous assertion** — passes `dip_env` (signed for `network="regtest", genesis=cl.genesis_hash`) to `Tier1Verifier(pinned_network="nmc:main", pinned_genesis=GENESIS_MAIN)`, so `cp["network"] != self.pinned_network` triggers `CHAIN_MISMATCH` even if `self.binding_profile is None` were never checked!
- **Reproduction (`audit-artifacts/spec4-ledger/poc_05_regtest_evidence_and_draft_profiles.py`):**
  ```text
  [CONFIRMED F-12] (a) observed-traces.json pins stale tools/seallink_ref.py=fef182edd53deaef... vs HEAD=8a09d7095f6ffbff...; (b) Trace 08 confirmed: 8.2 0x0B not on OP_NAME_UPDATE & unverified, 8.2 seq=1005 synthetic ChainView, 8.4 H-04 manual rebracket_tip dict mutation, 8.5 B-09 vacuous nmc:main test using regtest dip_env
  ```
- **Minimal Surgical Fix:**
  1. Re-run `run_traces_regtest.py` against HEAD `tools/seallink_ref.py` and refresh `observed-traces.json` + `SHA256SUMS` (and add a CI check verifying every `artifact_sha256` entry matches HEAD).
  2. In `run_traces_regtest.py`: broadcast `8.2 0x0B` on a real `OP_NAME_UPDATE` of `id/t8-univ` and verify via `ColdNamecoinObserver` + `Tier1Verifier`; invoke real `ColdNamecoinObserver.pre_effect_recheck()` in `8.4 H-04`; sign a genuine `network="nmc:main", genesis=GENESIS_MAIN` credential in `8.5 B-09`; and clearly separate offline unit checks (`seq=1005`, mainnet `hdr0`) from live `nc28.0` trace claims in `README.md`.

---

### F-13 [HIGH] — `verify_auth_challenge` & `verify_auth_upgrade` Unconditionally Reject `SPEC-03 §5` / `PROFILE-sso-v1` Mode A2

- **Locations:**
  - `tools/seallink_verifier.py:3013-3018` (`verify_auth_challenge`)
  - `tools/seallink_verifier.py:3162-3167` (`verify_auth_upgrade`)
  - Specification: `spec/SPEC-03-identity-and-custody.md:165` & `profiles/drafts/PROFILE-sso-v1.md:48, 53`
- **Root Cause & Impact:**
  `SPEC-03 §5` mandates validating FIDO2 `rp_id` *"strictly against explicit `expected_rp_id` if configured, **or** strictly matching the parsed ASCII hostname of `service_id`"*. `PROFILE-sso-v1` Mode A2 relies on this exact rule so a Relying Party (`service_id = "shop.example"`) can verify a passkey bound to the user's cross-domain IdP (`expected_rp_id = "auth.alice.me"`).
  However, both `verify_auth_challenge:3013-3018` and `verify_auth_upgrade:3162-3167` enforce **BOTH** conditions simultaneously with `or`:
  ```python
  if (
      not isinstance(sig_rp_id, str)
      or (expected_rp_id is not None and sig_rp_id != expected_rp_id)
      or not _rp_id_matches_service(sig_rp_id, service_id)
  ):
      return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
  ```
  Consequently, whenever `expected_rp_id` differs from `service_id` (every cross-domain Mode A2 SSO login or upgrade), `_rp_id_matches_service("auth.alice.me", "shop.example")` returns `False` and unconditionally refuses **`AUTH_CHALLENGE_INVALID`**, completely breaking Mode A2.
- **Reproduction (`audit-artifacts/spec4-ledger/poc_05_regtest_evidence_and_draft_profiles.py`):**
  ```text
  [CONFIRMED F-13] SPEC-03 §5 / PROFILE-sso-v1 Mode A2 (service_id='shop.example', expected_rp_id='auth.alice.me'): same-domain control -> ADMIT; verify_auth_challenge Mode A2 -> REFUSE/AUTH_CHALLENGE_INVALID; verify_auth_upgrade Mode A2 -> REFUSE/AUTH_CHALLENGE_INVALID
  ```
- **Minimal Surgical Fix:**
  Replace lines `3013-3018` (and identically `3162-3167` with `up_rp_id` / `expected_service_id`):
  ```python
  rp_ok = (
      (sig_rp_id == expected_rp_id)
      if expected_rp_id is not None
      else _rp_id_matches_service(sig_rp_id, service_id)
  )
  if not isinstance(sig_rp_id, str) or not rp_ok:
      return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
  ```

---

### F-14 [MEDIUM] — Exploratory Draft Profiles Contradict Core `v1.0.0-draft.16` Schemas, Registries, and `ScriptPolicy` Rules

- **Locations:**
  - `profiles/drafts/PROFILE-rental-v1.md:13, 16, 18` vs `schemas/grant.schema.json:85-97`, `schemas/contract.schema.json:6-22, 100-109`
  - `profiles/drafts/PROFILE-payment-v1.md:23` vs `schemas/manifest.schema.json:529-552`
  - `profiles/drafts/PROFILE-ssh-v1.md:42-46, 126-130` vs `spec/SPEC-02-ledger-and-names.md:78` (`SL-LDGR-004`) & `tools/seallink_ref.py:1878`
  - `profiles/drafts/PROFILE-wallet-v1.md:28-29` & `profiles/drafts/PROFILE-compute-v1.md:26-27` vs `registry/constraints.json:56-62, 91-106`
- **Root Cause & Impact:**
  1. **`PROFILE-rental-v1.md`:**
     - Line `16`: writes `recipient = {"mode": "name", "name_pin": NamePin(id/tenant), "min_presence": "uv"}` — fails closed `schemas/grant.schema.json` with `WIRE_MEMBER` (`mode="name"` uses flattened `name`, `registration`, `owner_policy`, no `name_pin` wrapper).
     - Line `18`: cites `contract.termination.seal` twice — fails closed `schemas/contract.schema.json` with `WIRE_MEMBER` (field is top-level `contract.seal`).
     - Line `13`: places `not_after_unix` in `machine_clause_indices[]` — fails closed `MachineClauseTerms` (`additionalProperties: false`; `not_after_unix` belongs in `contract.window`).
  2. **`PROFILE-payment-v1.md:23`:** writes `subject.body_sha256 MUST be salted` — fails closed `schemas/manifest.schema.json#/$defs/Statement` with `WIRE_MEMBER` (`body_sha256` is top-level `payload.body_sha256`, while `subject` has `additionalProperties: false`).
  3. **`PROFILE-ssh-v1.md:42-46, 126-130`:** both JSON examples place a negated-point pair (`020101...01` and `030101...01`, identical 32-byte x-coordinate) inside `multisig.pks[]` — rejected by `sl.compile_script_policy` with `CHAIN_SCRIPT_UNSUPPORTED` (`SL-LDGR-004`).
  4. **`PROFILE-wallet-v1.md:28-29` & `PROFILE-compute-v1.md:26-27`:** contradict `registry/constraints.json`:
     - Wallet uses units `sat`/`nmc_sat` (Core `seallink/coins` allows only `["atomic"]`), arg `amount_atomic` (Core `reserve_formula` reads `arguments['amount']`), and `memo_sha256 (hash_eq)` (Core `registry/constraints.json:61` explicitly forbids `hash_eq` on pre-hashed `*_sha256` arguments: *"use 'eq' for pre-hashed `*_sha256` digest arguments"*).
     - Compute uses unit `tokens` (Core `seallink/tokens` allows only `["input-token", "output-token"]`), unit `microusd` (Core `seallink/cost` requires `"<currency>/<scale>"` e.g. `USD/1e-6`), and args `max_output_tokens`/`max_cost_microusd` (Core `reserve_formula` reads `arguments['max_tokens']` / `arguments['max_cost']`).
- **Reproduction (`audit-artifacts/spec4-ledger/poc_05_regtest_evidence_and_draft_profiles.py`):**
  ```text
  [CONFIRMED F-14] Draft profile contradictions verified against Core v1.0.0-draft.16: (a) PROFILE-rental-v1 (recipient.name_pin, contract.termination.seal, MachineClauseTerms.not_after_unix -> WIRE_MEMBER); (b) PROFILE-payment-v1 (subject.body_sha256 forbidden by StatementPayload); (c) PROFILE-ssh-v1 (multisig.pks negated-point collision -> CHAIN_SCRIPT_UNSUPPORTED); (d) PROFILE-wallet-v1 & PROFILE-compute-v1 (units/args/hash_eq contradict registry/constraints.json)
  ```
- **Minimal Surgical Fix:**
  - `PROFILE-rental-v1.md`: flatten `recipient` (`mode, name, registration, owner_policy, min_presence`), replace `contract.termination.seal` with `contract.seal`, and move `not_after_unix` to `contract.window`.
  - `PROFILE-payment-v1.md:23`: change `subject.body_sha256` to `payload.body_sha256`.
  - `PROFILE-ssh-v1.md:42-46, 126-130`: replace the third example pubkey `030101...01` with a valid on-curve compressed secp256k1 pubkey having a distinct x-coordinate (and replace `0201...`/`0202...` with valid on-curve example keys).
  - `PROFILE-wallet-v1.md`: align to `unit: "atomic"`, `amount`, and `memo_sha256 (eq)`.
  - `PROFILE-compute-v1.md`: align to `unit: "output-token"`, `unit: "USD/1e-6"`, `max_tokens`, and `max_cost`.

---

## VERIFIED — NO EXPLOIT FOUND

The following audited targets held up cleanly under line-by-line comparison against Namecoin Core `nc28.0` C++ source and empirical test execution (`poc_01`–`poc_05`):

1. **`parse_raw_tx` tight bounds (`tools/seallink_ref.py:3248-3336`):** **VERIFIED — NO EXPLOIT FOUND.** Lower bounds (`51` bytes with `allow_empty_vout=True`, `60` bytes with `allow_empty_vout=False`, `+46`/`+9`/`+13`/`+4` guards) are mathematically exact; minimal varints, non-empty SegWit witness (`00 01` marker/flag), and 64-byte Merkle-leaf forgery rejection (`verify_segwit_name_update_proof:3432-3440`) hold up.
2. **`parse_bip66_der_sig` & `secp256k1_ecdsa_verify_bip66` (`tools/seallink_ref.py:3129-3206`):** **VERIFIED — NO EXPLOIT FOUND.** Strictly enforces BIP-66 canonical ASN.1 DER while accepting consensus-valid high-S signatures (`1 <= r, s < N`), matching `nc28.0` consensus.
3. **`encode_script_int(0..65535)`, `compile_script_policy`, `parse_p2wsh_multisig_script`, `is_witness_program_script`, `parse_name_output`/`encode_name_output` (`tools/seallink_ref.py:1670-2080`):** **VERIFIED — NO EXPLOIT FOUND.** Minimal BIP-68 CSV `CScriptNum` encoding across all `0..65535` boundaries (`0, 1..16, 17, 127, 128, 32767, 32768, 65535`), canonical ordering, and distinct x-coordinate enforcement hold up.
4. **`_tx_satisfies_witness_w` (`tools/seallink_verifier.py:1855-1887`):** **VERIFIED — NO EXPLOIT FOUND.** Properly slices `wit[:-1]`, parses BIP-66 DER + `0x01 SIGHASH_ALL`, requires `saw_sig == True`, rejects all non-`0x01` sighash types and malformed `0x30` items, and cleanly accepts all 8 legitimate P2WPKH/P2WSH branch witness templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending`).
5. **`verify_namecoin_auxpow`, `auxpow_expected_index`, `bits_to_target`, `target_to_bits`, `namecoin_retarget_ancestor_height`, `compute_namecoin_next_bits` (`tools/seallink_ref.py:3656-3861`):** **VERIFIED — NO EXPLOIT FOUND.** Verified directly against `nc28.0` `src/auxpow.cpp`, `src/pow.cpp`, `src/validation.cpp:1958-2012`, and `src/kernel/chainparams.cpp` (`BIP34=250000`, `BIP66=250000`, `BIP65=335000`, `nAuxpowStartHeight=19200`, `nLegacyBlocksBefore=19200`, `powLimit`, `H - 2017` post-AuxPoW ancestor, `!(parent_ver & 0x100)`, `fStrictChainId`, single `fabe6d6d` adjacency, `<= 20B` fallback, `len(chain_branch) <= 30`, `merkle_size == 1 << len`, `auxpow_expected_index` verified across 10,000 randomized trials against `nc28.0` `uint64_t` formula).
6. **`ColdNamecoinObserver` `recipient.mode="name"` `sets.auth` seal tracking & `seq > max_spend_hops` terminal `0x14` `handover_next_vout` discovery (`tools/nc_rpc_adapter.py:242-269, 1383-1481`):** **VERIFIED — NO EXPLOIT FOUND.** End-to-end mock-RPC tests confirm `ColdNamecoinObserver` discovers mempool spends of `recipient_auth_proof.entry.seal` UTXOs AND discovers spent `handover_next_vout=1` even on `seq = 17 > max_spend_hops (16)` terminal checkpoints via `prev_log_outpoint` -> `spent_map` -> `continuation_vouts_by_frame[("0x14", ca)]`.
7. **`check_chain_observation` core clock/peer/IBD/txindex guards (`tools/seallink_verifier.py:1690-1811`):** **VERIFIED — NO EXPLOIT FOUND.** Watermark rollback (`now < clock_watermark`), `future_bound_s` (`tip_header_time - now > S`), dual `tip_age` cutoffs (`3600s` RC1 / `5400s` RC2), `in_ibd`, `txindex`, `lag_limit`, and single-peer `CHAIN_NODE_DISAGREEMENT` veto all fail closed accurately.
8. **`conformance/traces-regtest/SHA256SUMS`, `conformance/p2a-regtest/`, `profiles/drafts/registry/payment-schemes.json`, and remaining draft profiles (`domain-binding`, `e2ee-messaging`, `social`, `xmpp`, `blob`, `names`):** **VERIFIED — NO EXPLOIT FOUND.** All `SHA256SUMS` entries match; `p2a-regtest` cleanly verifies TRUC v3 + `51024e73` 1p1c relay; `payment-schemes.json` cleanly warns against Taproot/BIP-352 on Namecoin; and the remaining six exploratory draft profiles contain no contradictions with Core `v1.0.0-draft.16` schemas or registries.

---

## Reproduction Commands

Run all 5 self-contained verification scripts (requires Python 3.11+ with `jsonschema` and `cryptography`):

```bash
/opt/homebrew/bin/python3.11 audit-artifacts/spec4-ledger/poc_01_tier2_spv_consensus.py
/opt/homebrew/bin/python3.11 audit-artifacts/spec4-ledger/poc_02_witness_w_and_batch.py
/opt/homebrew/bin/python3.11 audit-artifacts/spec4-ledger/poc_03_fenced_journal_and_multichain.py
/opt/homebrew/bin/python3.11 audit-artifacts/spec4-ledger/poc_04_firstupdate_origin_poison_and_observer.py
/opt/homebrew/bin/python3.11 audit-artifacts/spec4-ledger/poc_05_regtest_evidence_and_draft_profiles.py
```

Full recorded output from HEAD (`5a33f315939b85a7c750747fd039f48c3cbe2cb9`) is saved in `audit-artifacts/spec4-ledger/reproduction_output.txt`.
