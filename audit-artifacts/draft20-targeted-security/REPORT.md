# SealLink `v1.0.0-draft.20` — Final Pre-`v1.0.0-rc1` Targeted Security Re-Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Tag / Commit:** `v1.0.0-draft.20` @ `e28f381ac290cb6ac3a0d2368449585fa0393f85`
- **Target Tree SHA:** `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64`
- **Runtime Verified:** Python `3.14.4`, `jsonschema 4.19.2` (strict Draft 2020-12 enabled throughout; `tools/speclint.py --require-jsonschema`: `PASS: 0 errors`, `90/90` refusal codes, `2580` live verifier checks, `16826` schema checks; `seallink_ref.self_test()`: `PASS`)
- **Audit Branch:** `audit/draft20-targeted-security` (zero diffs outside `audit-artifacts/`)
- **Reproducibility:** `25/25` standalone PoC scripts pass (`exit 0`) via [`run_all.sh`](./run_all.sh), captured verbatim in [`repro.log`](./repro.log)

---

## 1. Executive Verdict: **NO-GO for freezing `v1.0.0-rc1`**

**Do NOT freeze `v1.0.0-rc1` on `v1.0.0-draft.20` (`e28f381`).**

While `draft.20` closed all **38/38** exact `draft.19` regression PoCs (`47c5226` [12 PoCs] and `8cf2f60` [26 PoCs]) and substantially hardened `CastToBool`, Witness Profile `W`, `TrustedEpochAnchor` policy-only binding, non-retroactive `0x0b`, `0x13` mempool/Profile-W gating, FIDO2 `expected_rp_id` / SSRF checks, and `release.yml` RC1 gating, adversarial red-teaming uncovered **24 empirically reproduced vulnerabilities** — including **7 BLOCKER** and **8 HIGH** defects, several of which are **second-order regressions introduced directly by `draft.20` fixes** (`D20-DEC-1..10`, `D20-FIX-01..40`) and **two of which (`B-01`, `B-05`) require wire/schema updates before the `rc1` schema freeze**:

| Severity | Count | Findings | Requires Schema / Wire Change Before `rc1`? |
|---|---:|---|---|
| **BLOCKER** | **7** | `B-01`, `B-02` (`a`/`b`), `B-03`, `B-04`, `B-05`, `B-06`, `B-07` | **Yes** (`B-01` RFC 9162 consistency proof / peaks wire object; `B-05` `NameHistoryCursor` terminal-validation cursor field; `M-01` `TrustedNotaryPin` schema) |
| **HIGH** | **8** | `H-01`, `H-02`, `H-03`, `H-04`, `H-05`, `H-06`, `H-07`, `H-08` | No (verifier / adapter / journal logic) |
| **MEDIUM** | **6** | `M-01`, `M-02`, `M-03`, `M-04`, `M-05`, `M-06` | `M-01` (`schemas/profile-artifact.schema.json`) |
| **LOW** | **3** | `L-01`, `L-02`, `L-03` (`a`–`d`) | No (adapter / CI / verifier / spec prose) |
| **TOTAL** | **24** | **25 standalone PoCs (`25/25` PASS in `run_all.sh`)** | — |

### Must-Fix Blockers Before `v1.0.0-rc1`

1. **`B-01` (`0x14` Stateful History Erasure & 99.7% `checkpoints_peaks=[]` Wipe):** Multi-step catch-up (`seq=3 -> seq=5`) only proves inclusion of single leaf `seq=3`, allowing total erasure of `cp_1..cp_2` into `FencedJournal`; worse, ANY honest skip catch-up landing on a non-`(2^k + 1)` `seq` (`4,084/4,096 = 99.7%` of checkpoints, e.g. `seq=1 -> seq=4`) wipes `checkpoints_peaks=[]`, allowing the very next consecutive checkpoint (`seq=4 -> seq=5`) to commit arbitrary `checkpoints_root = "de"*32` (erasing ALL history including `cp_4`) and lock it into `FencedJournal`. **Requires adding an RFC 9162 consistency proof (or persisted `checkpoints_root` + consistency proof) to the frozen `0x14` wire schemas prior to `rc1`.**
2. **`B-02` (Two Independent Hostile-`B_1` Permanent Bricks of `0x0c` Recovery & Age-18 Emancipation):** An attacker with compromised `B_1` (zero institutional keys) permanently bricks `0x0c` emergency recovery and State-4 emancipation with either **(a)** a 2-tx consensus-valid chain `B_1 -> P2PKH (unsupported_script) -> unspent P2WPKH (unknown_unspent_spk)` (`history_truncated=False`) OR **(b)** a 1-tx unconsented `0x13` pointing at any confirmed non-UTF-8 `OP_NAME_FIRSTUPDATE` (same bug on `0x0c` targeting non-UTF-8 `OP_NAME_FIRSTUPDATE` bricks `B_k` instead of `aborted_rec_invalid`).
3. **`B-03` (`TrustedEpochAnchor` & Multi-Hop Handover Lineage Corruption):** Multi-hop `L0 -> L1 -> L2 -> L3` drops `L0` (non-terminal `TEA(L2)`) or `L1` (terminal `TEA(L2)`), bypassing owner `0x0b(role="log_seal")` freezes (`ADMIT`), poisoning `journal.log_heads[L2/L3]["root_log_id"] = L1` (even WITHOUT TEA!), and letting a post-freeze attacker turn `verify_log_fraud` with `TEA(L2)` into a retroactive `LOG_COMPROMISED` kill-switch that destroys honest pre-freeze checkpoints.
4. **`B-04` (Mode 4 `invalid_checkpoint_chain` Evasion Dead Zone):** A dishonest log operator anchors a schema-valid broken `cp_2` (bad/rogue-key BIP-340 signature, wrong `log_id`, or `batch_count==0 & batch_root!=EMPTY`) between `cp_1` and live `cp_3`: cold verifiers `ADMIT cp_3` while EVERY Mode 4 path (`cp_next_raw_hex` and structured `cp_next`) refuses with zero `LOG_COMPROMISED` closure.
5. **`B-05` (Tier-2 SPV 2-Page Empty-Tail Pagination Bypass):** Splitting any name history across Page 1 (`has_more=True`, malicious tip update) + Page 2 (`has_more=False, updates=[]`, 100% schema-valid) completely bypasses `name-value.schema.json`, `SL-IDEN-003` key disjointness, case-fold alias ban, and `nostr.relays` SSRF (`wss://127.0.0.1:8080`) with `ADMIT` + `writer_verified=True` (also triggered organically on every `>5000`-block mainnet name). **Requires extending frozen `NameHistoryCursor` in `schemas/profile-artifact.schema.json` before `rc1`.**
6. **`B-06` (`awaiting_activation` & `SUBJECT_ENDED` Origin Gate Bypass for Unactivated `0x13` `B_2`):** `admit_and_reserve`, `verify_session_open`, and `verify_bearer_session` only check `origin_bundle["name_binding"]["registration"]` instead of `_origin_bundle_references_reg(...)`, completely skipping `verify_origin_and_status` for an unactivated `0x13` `B_2` and returning `ADMIT` even when `origin_bundle` proves `SUBJECT_ENDED`.
7. **`B-07` (`ColdNamecoinObserver` + `_promote_pending_rec` Unspent Self-Funded `B_2` Emergency-Recovery Bypass & Minimal Backup Brick):** For an unspent self-funded `OP_NAME_FIRSTUPDATE`, `ColdNamecoinObserver` inspects the `NAME_NEW` witness to set `firstupdate_self_funded=True` yet emits `owner_policy={"kind":"unknown_unspent_spk",...}`. `_parse_update_value_jcs_only:2991` raises `ValueError` -> `CHAIN_SCRIPT_UNSUPPORTED`, which `_promote_pending_rec:6359-6364` silently turns into `aborted_rec_invalid` — allowing a compromised superseded `B_1` attacker who omits `B_2` JSON to **bypass a confirmed, matured `0x0c` emergency recovery and be ADMITTED**, and permanently bricking `D20-DEC-8` minimal `{origin/1, active B_3}` backups (`ORIGIN_BINDING_INVALID`).

---

## 2. `draft.19` → `draft.20` Closure Matrix

All **38/38** original PoCs from the two `draft.19` targeted audits (`audit/draft19-targeted-security-agy` @ `47c5226` [12 PoCs] and `audit/draft19-targeted-security` @ `8cf2f60` [26 PoCs]) were extracted and re-executed verbatim against unmodified `e28f381` under strict Draft 2020-12 JSON Schema validation. **38/38 exited non-zero as originally written**, confirming initial closure of the specific `draft.19` reproducers, **however 11 families exhibited second-order regressions or unclosed sibling paths** documented in Section 3:

| `draft.19` Family / PoC Source | `draft.20` Fix Ref | Original PoC Re-Test on `e28f381` | `draft.20` Status & Regressions / Remaining Gaps |
|---|---|---|---|
| `47c5226/poc_01` & `8cf2f60/poc_b01` (Mode 4 kill-switch & forged anchor) | `D20-DEC-1`, `D20-DEC-2` | **CLOSED** (repro fails) | **REGRESSED / PARTIAL:** `B-04` (schema-valid bad-sig/log_id/batch Mode 4 dead zone); `B-03` (TEA lineage drops `L0`/`L1`, re-enabling post-freeze `LOG_COMPROMISED` kill-switch) |
| `47c5226/poc_02` & `8cf2f60/poc_h02,h03` (`0x14` jump rewrite & stateful deadlocks) | `D20-DEC-9`, `D20-FIX-10` | **CLOSED** (repro fails) | **REGRESSED / PARTIAL:** `B-01` (multi-step `3->5` still lacks RFC 9162 consistency proof; `1->4` wipes `checkpoints_peaks=[]` -> arbitrary `cp_5`); `H-05` (`reorg_prev_checkpoint` deadlock & equivocation evasion >=2 hops above TEA) |
| `47c5226/poc_03` & `8cf2f60/poc_b02,h01` (TEA zombie ancestor & `0x0b(log_seal)` bypasses) | `D20-DEC-2`, `D20-DEC-3`, `D20-FIX-36` | **CLOSED** (repro fails) | **REGRESSED:** `B-03` (multi-hop `L0->L1->L2->L3` with TEA drops `L0` or `L1` -> bypasses `0x0b(log_seal)` & corrupts `root_log_id`, including cold `L0->L1->L2` without TEA) |
| `47c5226/poc_04` & `8cf2f60/poc_b06` (`release.yml` RC1 catch-22 & dotted-RC bypass) | `D20-DEC-10`, `D20-FIX-17` | **CLOSED** (repro fails) | **MOSTLY CLOSED:** `release.yml` RC1 gate solid; minor `deploy-site.yml` parity drift & missing `persist-credentials: false` (`L-02`) |
| `47c5226/poc_05` & `8cf2f60/poc_h07` (Adapter handover & Tier-2 SLNK transfer brick) | `D20-FIX-09`, `D20-FIX-19` | **CLOSED** (repro fails) | **PARTIAL:** `M-03` (non-UTF-8 / non-minimal push on non-owner `FIRSTUPDATE`/transfer still bricks Tier-2); `H-08` (adapter 4-part `0x14` brick/cutoff/reorg bugs) |
| `47c5226/poc_06` & `8cf2f60/poc_b03` (`0x14` fraud blindspots & guardian resurrection) | `D20-DEC-7`, `D20-FIX-05,11,31` | **CLOSED** (repro fails) | **PARTIAL:** `H-02` (depth-1 reorg resurrects revoked guardian across `0x0f` `retain_active`); `M-06` (unconfirmed/missing `slot.vacant_utxo` silenced as `contested_burned`) |
| `47c5226/poc_07` & `8cf2f60/poc_b04,b05,h04,h05` (Hostile `B_1`, `0x13` mempool, State-4 `0x10`) | `D20-DEC-5`, `D20-DEC-8`, `D20-FIX-01..04` | **CLOSED** (repro fails) | **REGRESSED / PARTIAL:** `B-02a` (2-tx P2PKH->unspent P2WPKH brick); `B-02b` (1-tx non-UTF-8 `0x13`/`0x0c` brick); `B-06` (`awaiting_activation` & `SUBJECT_ENDED` bypass); `B-07` (unspent self-funded `B_2` `0x0c` recovery bypass & minimal backup brick); `H-03` (`0x0c` truncation split-brain); `H-04` (missing `blocks[bh]` on name spines) |
| `47c5226/poc_08` & `8cf2f60/poc_h06` (Origin recursion, org auth, fed pre-auth CAS) | `D20-FIX-07,08,14` | **CLOSED** (repro fails) | **PARTIAL:** `H-01` (unauthenticated pre-auth `FencedJournal`/CAS mutation persists across 5 entrypoints including `verify_federation_disclosure:17285-17300`); `L-03c` (`issuer_origin_bundle` dropped at `:17511`) |
| `47c5226/poc_09` & `8cf2f60/poc_h08` (Bearer `opener_auth_seal`, framework, `< h_T` funding) | `D20-DEC-6`, `D20-FIX-12,13,22` | **CLOSED** (repro fails) | **PARTIAL:** `H-06` (`op="open"` overwrites `opener_auth_seal`, `op="extend"` stale-token quota bypass); `H-07` (`verify_bearer_session` omits `D20-FIX-23` raw-payload binding); `M-05` (`JOURNAL_FENCED` swallowed into `SESSION_INVALID`) |
| `47c5226/poc_10` & `8cf2f60/poc_h09,m01` (Journal monotonicity, FIDO2 cfg, Gatekeeper vetoes) | `D20-FIX-15,16,24,33,34,38,39` | **CLOSED** (repro fails) | **PARTIAL:** `H-06` (`role` closure weakening & `manifest-head` `removed_sets` erasure); `M-01` (Gatekeeper TEA-without-`log_id` absent-notary veto bypass); `M-02` (Gatekeeper `"fail"` veto, gossip revocation, `LOG_COMPROMISED` masking); `L-03a/b` |
| `47c5226/poc_11` & `8cf2f60/poc_m02,m05` (URI/SSRF, CSV, `0x0b`, raw origin 64KB, UTXO cache) | `D20-DEC-4`, `D20-FIX-06,32,35,37` | **CLOSED** (repro fails) | **CLOSED** (solid; `B-05` bypasses `nostr.relays` SSRF via Tier-2 pagination, not URI validator itself) |
| `47c5226/poc_12` & `8cf2f60/poc_b07,h10,h11,m03,m04,m06,m07,l01` (Adapter, `build_site`, `speclint`, Tier-2) | `D20-FIX-09,17,19,20,21,26..30,40` | **CLOSED** (repro fails) | **PARTIAL:** `B-05` (Tier-2 empty-tail pagination bypass); `H-08` (adapter 4-part `0x14` defects); `M-04` (`build_site.py` executes historical signed tags' `tools/` + missing symlink ban outside `well-known/`); `L-01` (`nc28` `-txindex=0` `-5` / `-50` / `-80`) |

---

## 3. Ranked Vulnerability Findings

### BLOCKER Findings (`B-01`–`B-07`)

---

#### `B-01` [BLOCKER] — `0x14` Stateful Multi-Step Jump History Erasure (`seq=3 -> seq=5`) & Non-Power-of-2 `checkpoints_peaks=[]` Wipe (`seq=1 -> seq=4 -> seq=5`, 99.7% of `seq` Values)

- **Locations:** `tools/seallink_verifier.py:10173-10190, 10268-10284, 10384-10399`; `schemas/log.schema.json` (wire/schema gap)
- **PoC:** [`poc_b01_0x14_jump_history_rewrite_and_peaks_wipe.py`](./poc_b01_0x14_jump_history_rewrite_and_peaks_wipe.py) (`PASS` in `repro.log`)
- **Attacker Model:** Compromised or malicious `0x14` notary/release log operator presenting a multi-step catch-up jump to a stateful verifier (or waiting for ANY normal catch-up jump across >=2 checkpoints to land on a non-`(2^k + 1)` sequence number, which occurs for `4,084 / 4,096 = 99.7%` of checkpoint sequences).
- **Root Cause:**
  1. **Part A (Missing RFC 9162 consistency proof on `seq >= max_seq + 2`):** At `tools/seallink_verifier.py:10176-10190`, multi-step catch-up only verifies `rfc9162_verify_inclusion` for the **single leaf** `ckpt_leaf(ex_head["max_seq"], ex_state_id)` inside `p["checkpoints_root"]`. It NEVER verifies an RFC 9162 consistency proof showing `ex_head.checkpoints_root` (committing to leaves `0..max_seq-2`) is a prefix of `p["checkpoints_root"]`. Thus a malicious operator jumping `seq=3 -> seq=5` can replace `cp_1` and `cp_2` with arbitrary fake leaves while keeping leaf `3`, receive `ADMIT`, and lock the rewritten root into `journal.log_heads[log_id]["checkpoints_peaks"]`.
  2. **Part B (99.7% `checkpoints_peaks=[]` wipe):** At `tools/seallink_verifier.py:10384-10399`, after ANY multi-step jump, `persisted_peaks` is set to `[p["checkpoints_root"]]` ONLY when `new_sz == 0` or `sl._popcount(new_sz) == 1` (`seq == 2^k + 1`), and **`[]` otherwise**. On the very next consecutive checkpoint (`seq=4 -> seq=5`), line `:10277` checks `if isinstance(ex_peaks, list) and len(ex_peaks) == sl._popcount(prev_sz):` — which is `False` whenever `ex_peaks == []` and `prev_sz > 0`, **completely skipping `checkpoints_root` verification**! The operator puts arbitrary garbage (`"de"*32`) in `cp_5.checkpoints_root`, erasing ALL of `cp_1..cp_4` (including `cp_4` itself!), receives `ADMIT`, and locks `["de"*32]` into `checkpoints_peaks` (since `seq=5` has `tree_size=4=2^2`)!
- **Empirical Verification:**
  - *Negative Controls:* Step-by-step `3 -> 4'` on rewritten `cp_1/cp_2` refuses `LOG_COMPROMISED`; step-by-step `1 -> 2 -> 3 -> 4 -> 5'` with intact peaks refuses forged `cp_5` with `LOG_COMPROMISED`.
  - *Positive Exploits:* Jump `3 -> 5'` with erased `cp_1/cp_2` returns `ADMIT` and persists forged root; honest catch-up `1 -> 4` wipes `checkpoints_peaks = []`, then consecutive `4 -> 5'` returns `ADMIT` and persists `checkpoints_peaks = ["de"*32]`.
- **Minimal Surgical Fix (Pre-`rc1` Schema Update Required):**
  1. Persist `checkpoints_root` in `FencedJournal` `log-head` records (`log_heads[log_id]["checkpoints_root"]`) alongside `checkpoints_peaks`.
  2. Require a compact **RFC 9162 consistency proof** (`head_consistency_proof` / `reorg_prev_consistency_proof`, proving `ex_head.checkpoints_root` at `old_size = ex_head.max_seq - 1` is a prefix of `p["checkpoints_root"]` at `new_size = p["seq"] - 1`) in addition to leaf inclusion for `ex_head.max_seq` on every catch-up jump `seq >= max_seq + 2`, AND add the optional `head_consistency_proof` (or `checkpoints_peaks` frontier derivation directly from the consistency proof!) to the frozen `log.schema.json` / `profile-artifact.schema.json` catch-up objects.
  3. Never persist `checkpoints_peaks = []` for `new_sz > 0`: either derive the exact `popcount(new_sz)` peaks deterministically from the verified consistency + inclusion proof path, OR require a `checkpoints_root` consistency proof on the next step whenever `checkpoints_peaks` is absent (never silently skipping `checkpoints_root` verification at `:10277`).

---

#### `B-02` [BLOCKER] — Hostile `B_1` Permanent Bricking of `0x0c` Emergency Recovery & Age-18 State-4 Emancipation (Two Independent Consensus-Valid Attacks)

- **Locations:**
  - `B-02a`: `tools/seallink_verifier.py:185-200, 2857-2880, 6128-6129, 6751, 6784`; E2E `tools/nc_rpc_adapter.py:1564-1660`
  - `B-02b`: `tools/seallink_verifier.py:6300-6332, 6520-6546`; E2E `tools/nc_rpc_adapter.py:2178-2192`
- **PoCs:** [`poc_b02a_hostile_b1_2tx_unspent_brick.py`](./poc_b02a_hostile_b1_2tx_unspent_brick.py) & [`poc_b02b_nonutf8_0x13_0x0c_brick.py`](./poc_b02b_nonutf8_0x13_0x0c_brick.py) (`PASS` in `repro.log`)
- **Attacker Model:** An attacker who compromised ONLY `B_1`'s Namecoin key (zero institutional/Disposer/Arbiter keys) seeks to permanently brick `0x0c` emergency recovery and Age-18 State-4 emancipation for an autonomous or ward origin.
- **Root Cause:**
  - **`B-02a` (2-tx `P2PKH -> unspent P2WPKH`):** `D20-DEC-5` hardened single-tx `B_1 -> P2PKH` (`unsupported_script`), and `:2873` allows transfers to an unspent SPK (`unknown_unspent_spk`) ONLY when `prev_spk_unk` compiles cleanly (`prev_spk_unk is not None`). By spending `B_1` to a legacy P2PKH (`u1: owner_policy={"kind":"unsupported_script"}`) and then spending `u1` to any unspent P2WPKH (`u2: owner_policy={"kind":"unknown_unspent_spk"}`), `ColdNamecoinObserver` emits `history_truncated=False` with `u1=unsupported_script`, `u2=unknown_unspent_spk`. At `:2873`, `prev_spk_unk` is `None`, so `_classify_name_update_authorship` returns `status="unavailable"` -> `ni["unavail_hs"]` is populated -> `verify_origin_and_status:6751/6784` permanently refuses `ORIGIN_STATUS_INCOMPLETE`, completely blocking `0x0c` recovery and State-4 emancipation!
  - **`B-02b` (1-tx unconsented `0x13` / `0x0c` targeting non-UTF-8 `OP_NAME_FIRSTUPDATE`):** `ColdNamecoinObserver` skips non-UTF-8 name scripts when populating `names[]`/`name_registrations[]` (`nc_rpc_adapter.py:2178-2192`), yet places the confirmed raw tx in `chain.txs[]`. When `B_1` broadcasts a single unconsented `0x13` pointing at that confirmed non-UTF-8 `OP_NAME_FIRSTUPDATE` outpoint (zero `T_offer`!), `_validate_0x13_onchain:6520-6546` checks `parsed_b2_txo["op"] != "NAME_FIRSTUPDATE"` — which is `False` (it *is* a `NAME_FIRSTUPDATE`!) — and falls through to `return None, True` -> permanent `ORIGIN_STATUS_INCOMPLETE`! Identically, `_promote_pending_rec:6300-6332` bricks active `B_k` with `ORIGIN_STATUS_INCOMPLETE` instead of `aborted_rec_invalid` when a `0x0c` points at a non-UTF-8 `OP_NAME_FIRSTUPDATE`.
- **Empirical Verification:**
  - *Negative Controls:* 1-tx hostile P2PKH on `B_1` allows `0x0c` recovery & State-4 emancipation (`ADMIT id/p1-b2`); unconsented `0x13` targeting a confirmed `NAME_UPDATE` is inert (`ADMIT id/p2a-b2`); `0x0c` targeting `NAME_UPDATE` yields `aborted_rec_invalid` preserving `B_1`.
  - *Positive Exploits:* Both 2-tx `P2PKH -> unspent P2WPKH` and 1-tx non-UTF-8 `0x13` permanently brick the origin (`ORIGIN_STATUS_INCOMPLETE`), confirmed E2E through `ColdNamecoinObserver`; `0x0c` targeting non-UTF-8 `OP_NAME_FIRSTUPDATE` bricks `B_1` with `ORIGIN_STATUS_INCOMPLETE`.
- **Minimal Surgical Fix:**
  1. In `_classify_name_update_authorship` (`tools/seallink_verifier.py:2857-2880`): if `prev_u["owner_policy"]` has `kind == "unsupported_script"`, custody is ALREADY deterministically broken by an unsupported script — return `{"status": "ok", "owner_authored": False, "prev_owner_sighash_all": False, "same_owner": False, "custody_broken": True}` (never `"unavailable"`).
  2. In `_validate_0x13_onchain:6541-6545` and `_promote_pending_rec:6325-6331`: verify that `parsed_txo["name_bytes"]` decodes as valid UTF-8 AND passes SealLink name syntax (`sl.is_valid_name(...)`); if not, treat as positively inert (`return None, False` for `0x13`; `_abort_rec_invalid(); return None` for `0x0c`) rather than `ORIGIN_STATUS_INCOMPLETE`.

---

#### `B-03` [BLOCKER] — `TrustedEpochAnchor` & Multi-Hop Handover Lineage Corruption (`root_log_id` & `predecessor_log_id` Dropped) → Owner `0x0b(log_seal)` Freeze Bypass, Post-Freeze Retroactive `LOG_COMPROMISED` Kill-Switch, & `FencedJournal` Poisoning

- **Locations:** `tools/seallink_verifier.py:9333-9343, 9347-9386, 10018-10045, 10620-10624`
- **PoC:** [`poc_b03_tea_multihop_lineage_freeze_bypass_and_root_corruption.py`](./poc_b03_tea_multihop_lineage_freeze_bypass_and_root_corruption.py) (`PASS` in `repro.log`)
- **Attacker Model:** (1) Compromised log operator continuing on `L3` after the name owner froze ancestor `L0` or `L1` via `0x0b(role="log_seal")`; (2) Post-freeze attacker holding a leaked `log_seal` key invoking `verify_log_fraud` against a TEA-configured verifier to retroactively invalidate all pre-freeze credentials/receipts signed by `L2`.
- **Root Cause:**
  1. `_verify_log_checkpoint_core` (`:10018-10045`) and `_log_seal_freeze_for_issuer` (`:9333-9386`) compute `anc_ids` / `root_log_id` incorrectly on `>= 2`-hop handover chains (`L0 -> L1 -> L2 -> L3`):
     - **(1A)** When verifying `L3` with a **non-terminal** `TEA(L2, root_log_id=L0, predecessor_log_id=L1)`, the recursive walk stops at `L2` and constructs `root_log_id = L1` instead of `TEA.root_log_id = L0`, **dropping `L0` from `0x0b(log_seal)` freeze checks**, breaking `expected_log_id=L0` (`CHAIN_FRAME_INVALID`), and poisoning `journal.log_heads[L3]["root_log_id"] = L1`!
     - **(1B)** When verifying `L3` with a **terminal** `TEA(L2, root_log_id=L0, predecessor_log_id=L1)`, `TEA.predecessor_log_id = L1` is omitted from `anc_ids`, **completely bypassing an owner `0x0b(role="log_seal", log_id=L1)` freeze** (`ADMIT`)!
     - **(1C)** `verify_log_fraud` (`:10620-10624`) passes `anc_ids` omitting `TEA.predecessor_log_id = L1`, so when the owner froze `L1` at `h_c = 749420`, a post-freeze attacker anchoring a malicious `cp_next_raw_hex` on `L2` at `h >= h_c` triggers `verify_log_fraud -> ADMIT` and writes a durable **`LOG_COMPROMISED`** closure that **retroactively destroys all honest pre-freeze `L2` checkpoints (`h < h_c`)**!
     - **(1D — No TEA!)** Even on a pure cold multi-hop `L0 -> L1 -> L2` chain **without TEA**, `verify_log_checkpoint` writes `journal.log_heads[L2]["root_log_id"] = L1` instead of `L0`, poisoning subsequent `expected_log_id=L0` verification (`REFUSE CHAIN_FRAME_INVALID`)!
- **Empirical Verification:** All 4 sub-exploits (`1A-i`, `1A-ii`, `1B`, `1C`, `1D-i/ii`) and all 5 negative controls (cold chain freezes -> `CRED_ISSUER_CLOSED`, honest `L2_term` with `expected_log_id=L0` -> `ADMIT`, fraud proof without TEA -> `CRED_ISSUER_CLOSED` preserving pre-freeze `L2_cp1`) pass cleanly in `repro.log`.
- **Minimal Surgical Fix:**
  1. Propagate the exact verified lineage tuple `(root_log_id, frozenset(all_ancestor_log_ids))` up EVERY recursion frame of `verify_log_checkpoint` (and cache it in `_verified_nodes`), initializing from `{tea.log_id, tea.root_log_id, tea.predecessor_log_id}` (minus `None`) whenever a TEA terminates the walk — AND enforce `tea.root_log_id` as the authoritative `root_log_id` for both terminal and non-terminal TEAs.
  2. Pass the full `all_ancestor_log_ids` (including `tea.root_log_id` and `tea.predecessor_log_id`) into BOTH `verify_log_checkpoint`'s and `verify_log_fraud`'s `_log_seal_freeze_for_issuer` checks.

---

#### `B-04` [BLOCKER] — Mode 4 (`invalid_checkpoint_chain`) Complete Evasion Dead Zone Between `cp_next_raw_hex` and Structured `cp_next` on a Live Continuing `0x14` Log

- **Locations:** `tools/seallink_verifier.py:9792-9855, 11210-11212, 11238-11270`
- **PoC:** [`poc_b04_mode4_schema_valid_evasion_dead_zone.py`](./poc_b04_mode4_schema_valid_evasion_dead_zone.py) (`PASS` in `repro.log`)
- **Attacker Model:** Malicious `0x14` log operator who intentionally anchors a schema-valid broken checkpoint `cp_2` (e.g., signed with a rogue non-role BIP-340 key, wrong `log_id`, or `batch_count==0` with non-empty `batch_root`) and immediately advances the `log_seal` chain to a well-formed `cp_3` (or `L2_cp2` after handover).
- **Root Cause:**
  - `verify_log_fraud` Mode 4 splits into two mutually exclusive branches with a wide **dead zone** between them:
    - The raw-bytes path (`cp_next_raw_hex`, `:11238-11270`) REFUSES (`CHAIN_FRAME_INVALID`) whenever `cp_next_raw_hex` parses as a **schema-valid** `seallink-log-checkpoint/1` JSON envelope!
    - The structured path (`cp_next`, `:11210-11212`) runs `_auth_cp(cp_next)` — requiring a valid role signature, matching `log_id`, and valid `batch_count`/`batch_root` invariants — and REFUSES (`WIRE_SIGNATURE` / `CHAIN_FRAME_INVALID`) before checking Mode 4 fraud if ANY of those fail!
  - Meanwhile, cold verifiers verifying live head `cp_3` (or `L2_cp2`) only walk the on-chain UTXO chain without inspecting `cp_2`'s off-chain payload, so **`cp_3` returns `ADMIT` while ZERO watchtowers can EVER convict the log via Mode 4!**
- **Empirical Verification:**
  - *Negative Controls:* Valid-sig broken `cp_2` -> Mode 4 structured `ADMIT (LOG_COMPROMISED)`; wire-invalid `cp_2` -> Mode 4 raw `ADMIT (LOG_COMPROMISED)`.
  - *Positive Exploits:* Across all 4 dead-zone variants — `(3A)` rogue-key BIP-340 sig on `cp_2`, `(3B)` wrong `log_id` on `cp_2`, `(3C)` `batch_count==0 & batch_root!=EMPTY` on `cp_2`, and `(3D)` rogue-key BIP-340 sig on handover `L2_seq=1` — live `cp_3`/`L2_cp2` returns `ADMIT` while EVERY Mode 4 call (raw, structured `1->2`, structured `2->3`) returns `REFUSE` with `LOG_COMPROMISED=None`.
- **Minimal Surgical Fix:**
  - In `verify_log_fraud` Mode 4 (`tools/seallink_verifier.py:11238-11270`): once `cp_prev` is authenticated (with `0x0b(log_seal)` freeze check), `cp_next_tx` spends `cp_prev`'s `next_log_outpoint` (or `handover_next_outpoint`), and `SHA256(cp_next_raw_bytes)` matches `cp_next_tx`'s `0x14` commitment, **ANY** failure of `cp_next_raw_bytes` to pass full semantic + signature + `log_id` + `batch_root`/`batch_count` + `prev_checkpoint_id` validation as the valid successor to `cp_prev` MUST immediately convict the log (`ADMIT` + durable `LOG_COMPROMISED` closure on `cp_prev.log_id` or handover `L2` per `D20-DEC-1`) — eliminating the dead zone completely.

---

#### `B-05` [BLOCKER] — Tier-2 SPV 2-Page Empty-Tail Pagination Bypass of `name-value.schema.json`, `SL-IDEN-003` Key Disjointness, Case-Fold Alias Ban, & `nostr.relays` SSRF Denylist (+ Superseded Case-Fold Parity Split)

- **Locations:** `tools/seallink_verifier.py:3000-3004, 12451-12476, 12525-12539, 12605-12615, 12656-12681`; `schemas/profile-artifact.schema.json:175-236`
- **PoC:** [`poc_b05_tier2_empty_tail_pagination_bypass.py`](./poc_b05_tier2_empty_tail_pagination_bypass.py) (`PASS` in `repro.log`)
- **Attacker Model:** Any malicious Namecoin name owner or untrusted Tier-2 SPV proof server splits a name's history across 2 schema-valid `NameHistoryPage` responses: Page 1 (`has_more=True`) contains the malicious live tip update; Page 2 (`has_more=False, updates=[]`) advances headers to the chain tip (which also happens organically on every `>5000`-block mainnet name because `MAX_PAGE_HEADERS = 5000`).
- **Root Cause:**
  - In `Tier2Verifier.verify_name_history_page` (`:12525-12539`), full terminal validation (`name-value.schema.json`, `SL-IDEN-003` owner-key/role-key disjointness, case-fold alias ban `"LINK"`/`"M"`/`"NOSTR"`, and `nostr.relays` SSRF CIDR denylist) runs ONLY on the final update of a page when `has_more == False` AND `updates` is non-empty!
  - On Page 1 (`has_more=True`), the live tip update is treated as non-terminal (JCS-only, skipping schema/disjointness/case-fold/SSRF). On Page 2 (`has_more=False, updates=[]`), the loop over `updates` never executes, yet `cursor_out` returns `ADMIT` with `writer_verified=True` and the unvalidated malicious `accepted_value` from Page 1!
  - Additionally (Part B), even on a single page, superseded updates skip the case-fold alias check (`{"LINK": 1}`), causing a Tier-1 (`REFUSE WIRE_DUPLICATE` at `:3002-3003`) ↔ Tier-2 (`ADMIT`) parity split.
- **Empirical Verification:**
  - *Negative Controls:* Single-page Tier-2 (`REFUSE TICKET_PROOF_INVALID`) and Tier-1 `resolve_name` (`REFUSE NAME_VALUE_INVALID` / `WIRE_DUPLICATE`) reject all 3 payloads (`SL-IDEN-003` owner-key reuse as `link.release`, `wss://127.0.0.1:8080` SSRF relay, and case-fold alias `{"LINK":...,"link":{"notary":"not-a-hex-key"}}`).
  - *Positive Exploits:* 2-page empty-tail Tier-2 returns `Page1=ADMIT, Page2=ADMIT, writer_verified=True` with all 3 malicious values accepted verbatim; superseded `{"LINK": 1}` yields Tier-1 `WIRE_DUPLICATE` vs Tier-2 `ADMIT`.
- **Minimal Surgical Fix (Pre-`rc1` Schema Update Required):**
  1. Add boolean `accepted_value_terminal_validated` (or enforce full terminal validation on `cursor.accepted_value` + `cursor.current_owner_policy` when `not has_more` regardless of whether `updates` is empty!) — running `_validate_terminal_name_value(cursor_accepted_value, cursor_owner_policy)` at page finalization (`not has_more`) when `cursor_accepted_value` is non-empty and `not terminal_validated_this_page` requires zero schema bloat if computed directly from `cursor["accepted_value"]` + `cursor["current_owner_policy"]` on the final page (verify whether `NameHistoryCursor` already stores both fields; if `accepted_value` is stored as raw JSON or dict, validate it unconditionally when `has_more == False`!).
  2. Add the Tier-1 `:3002-3003` case-fold alias check (`any(k not in ("link", "m", "nostr") and k.casefold() in ("link", "m", "nostr") for k in val_obj)`) to Tier-2 superseded-update validation as well for 100% Tier-1 ↔ Tier-2 parity.

---

#### `B-06` [BLOCKER] — `awaiting_activation == True` & `SUBJECT_ENDED` Origin Gate Bypass in `admit_and_reserve`, `verify_session_open`, and `verify_bearer_session` for Unactivated `0x13` `B_2`

- **Locations:** `tools/seallink_verifier.py:14779-14796, 16247-16264`
- **PoC:** [`poc_b06_b2_awaiting_activation_and_ended_bypass.py`](./poc_b06_b2_awaiting_activation_and_ended_bypass.py) (`PASS` in `repro.log`)
- **Attacker Model:** Holder (or compromised key) of a voluntary-rebind candidate `B_2` whose `0x13` rebind matured into `awaiting_activation == True` (before Step-3 activation) — OR an ended organization/person (`SUBJECT_ENDED` via `seallink-end/1`) — presents grants/sessions issued by `B_2` alongside `origin_bundle` (whose `name_binding` is `B_1`).
- **Root Cause:**
  - Both `_verify_backing_grant_chain` (`:14779-14796`, called by `admit_and_reserve` & `verify_session_open`) and `verify_bearer_session` (`:16247-16264`) decide whether to invoke `verify_origin_and_status(ob, ...)` by checking ONLY `ob.get("name_binding", {}).get("registration") == iss_pin["registration"]` (instead of `self._origin_bundle_references_reg(ob, iss_pin["registration"])` or inspecting `voluntary_rebind_bindings` / `recovery_bindings` / on-chain `0x13`/`0x0c`!).
  - Because an unactivated `B_2` has not yet published `link.origin` (`hist_oid` is `None`) AND `ob["name_binding"]` is `B_1` (different registration!), the check evaluates `False` -> **`verify_origin_and_status` is completely skipped**, returning **`ADMIT`** even when `B_2` is `awaiting_activation == True` AND even when `origin_bundle` proves **`SUBJECT_ENDED`**!
- **Empirical Verification:**
  - *Negative Controls:* Direct `verify_origin_and_status` confirms `awaiting_activation == True` (`effective_binding == B_1`) and `SUBJECT_ENDED` once ended; `B_1` invocations fail with `SUBJECT_ENDED`.
  - *Positive Exploits:* `admit_and_reserve`, `verify_session_open`, and `verify_bearer_session` ALL return **`ADMIT`** for unactivated `B_2` both while `awaiting_activation == True` AND after `seallink-end/1` (`SUBJECT_ENDED`).
- **Minimal Surgical Fix:**
  - In `_verify_backing_grant_chain:14779-14796` and `verify_bearer_session:16247-16264`: replace the narrow `ob["name_binding"]["registration"]` check with `self._origin_bundle_references_reg(ob, iss_pin["registration"])` (AND when `ob` is explicitly supplied by the caller as `origin_bundle` or `issuer_origin_bundle`, always run `verify_origin_and_status` and refuse if `wstate["effective_binding"] != iss_pin` or `wstate["awaiting_activation"]` is `True`).

---

#### `B-07` [BLOCKER] — Unspent Self-Funded `0x0c` Recovery `B_2` Causes Compromised `B_1` Resurrection (Emergency Recovery Bypass) & Permanent Brick of Minimal `{origin/1, active B_3}` Backups

- **Locations:** `tools/nc_rpc_adapter.py:1603-1641`; `tools/seallink_verifier.py:2991, 6347-6364`
- **PoC:** [`poc_b07_0x0c_unspent_self_funded_b2_recovery_bypass_and_brick.py`](./poc_b07_0x0c_unspent_self_funded_b2_recovery_bypass_and_brick.py) (`PASS` in `repro.log`)
- **Attacker Model:**
  1. **Emergency Recovery Bypass:** A victim's `B_1` key is compromised. Disposer + Arbiter execute a consensus-valid, matured 78-byte `0x0c` emergency recovery to a fresh, unspent, self-funded `B_2`. Until `B_2` spends an extra `NAME_UPDATE`, the attacker holding compromised `B_1` presents the stale `{origin/1, B_1}` bundle (omitting `B_2` JSON) to any verifier using `ColdNamecoinObserver`.
  2. **Minimal Backup Brick:** An honest holder underwent 2 recoveries `B_1 -> B_2 (unspent self-funded) -> B_3` and retains only the `D20-DEC-8` minimal `{origin/1, active B_3}` backup (no `B_2` JSON).
- **Root Cause:**
  1. `ColdNamecoinObserver` (`tools/nc_rpc_adapter.py:1603-1641`) inspects `vin_f["txinwitness"]` on a self-funded SegWit `OP_NAME_FIRSTUPDATE` (`pos == 0`, whose `NAME_NEW` prevout matches `trailing_script_pubkey`) to verify SIGHASH_ALL and set `u_obj["firstupdate_self_funded"] = True`, **yet never extracts `owner_policy` from `vin_f["txinwitness"]`**, leaving `owner_policy = {"kind": "unknown_unspent_spk", "spk_hex": t_spk_hex}` whenever `B_2` JSON is absent from `wire_objects`.
  2. `Tier1Verifier._parse_update_value_jcs_only:2991` calls `sl.compile_script_policy(upd["owner_policy"])`, which raises `ValueError` on `"unknown_unspent_spk"` and returns `(None, "CHAIN_SCRIPT_UNSUPPORTED")`.
  3. `_promote_pending_rec:6352-6364` treats ANY `cfu_err is not None` as an invalid candidate and calls **`_abort_rec_invalid()`** — silently aborting the legitimate matured `0x0c` recovery to `B_2` and keeping **superseded `B_1` active** (or, on `B_1 -> B_2 -> B_3`, breaking `seq=3`'s predecessor link and permanently refusing active `B_3` with `ORIGIN_BINDING_INVALID`)!
- **Empirical Verification:**
  - *Part A (Live Adapter):* `ColdNamecoinObserver` on unspent self-funded `B_2` (with `{origin/1, B_1}` in `wire_objects`) emits `firstupdate_self_funded=True` and `owner_policy={"kind": "unknown_unspent_spk", "spk_hex": ...}`.
  - *Part B (Negative vs Exploit):* With `B_2` policy extracted, `B_2` ADMITs and stale `B_1` refuses `ORIGIN_STATUS_INCOMPLETE`; with the adapter's `unknown_unspent_spk`, `_promote_pending_rec` emits `aborted_rec_invalid` and **ADMITS compromised superseded `B_1` (`seq=1`)**!
  - *Part C (Negative vs Exploit):* On `B_1 -> B_2 -> B_3`, minimal `{origin/1, active B_3}` ADMITs `B_3 (seq=3)` when `B_2` policy is extracted, and is **permanently bricked (`ORIGIN_BINDING_INVALID`)** with the adapter's output.
- **Minimal Surgical Fix (Two-Layer Defense-in-Depth):**
  1. In `tools/nc_rpc_adapter.py:1636-1641`: when `p_new` matches `t_spk_hex` and `vin_f["txinwitness"]` is present, extract `owner_pol` from `vin_f["txinwitness"]` (P2WPKH 2-item pubkey or `sl.parse_p2wsh_owner_policy(wit[-1])` verified against `t_spk_hex`), update `u_obj["owner_policy"]`, and cache in `policies_by_spk[t_spk_hex]`.
  2. In `tools/seallink_verifier.py:2991` & `6347-6364`: if `cfu0["owner_policy"]["kind"] == "unknown_unspent_spk"` (an unspent SegWit v0 SPK whose witness script was not yet supplied), NEVER map it to `_abort_rec_invalid()`; either parse its JCS value against `_compile_spk_safe(cfu_pol)` (allowing self-describing on-chain `0x0c` promotion to proceed deterministically using `cfu_spk_b`!) or fail closed `ORIGIN_STATUS_INCOMPLETE` — NEVER resurrect superseded `B_1`.

---

### HIGH Findings (`H-01`–`H-08`)

---

#### `H-01` [HIGH] — Unauthenticated Pre-Auth `FencedJournal` & External CAS Witness Mutation on `REFUSE` Across 5 Entrypoints

- **Locations:** `tools/seallink_verifier.py:17285-17300` (`verify_federation_disclosure`), `14800, 14819, 14989` (`_verify_backing_grant_chain` via `admit_and_reserve` & `verify_session_open`), `13253, 13270, 13316` (`verify_statement`), `4791` (`verify_owner_command`), `16810` (`verify_migration`)
- **PoC:** [`poc_h01_preauth_journal_and_cas_mutation.py`](./poc_h01_preauth_journal_and_cas_mutation.py) (`PASS` in `repro.log`)
- **Attacker Model:** Unauthenticated remote attacker holding ZERO victim keys sends forged envelopes referencing any public on-chain ended origin (`seallink-end/1`) or `0x0b`-compromised issuer to exhaust CAS write quotas, cause write-token contention/fencing (`JOURNAL_FENCED`) against legitimate requests, and bloat persistent `FencedJournal` storage with arbitrary unrelated public closures on `REFUSE`d calls.
- **Root Cause:** Despite `D20-FIX-14(a)` deferring `evaluate_seal(..., journal=journal)` in `verify_federation_disclosure`, five entrypoints still pass the live mutable `journal` into `verify_origin_and_status` / `_verify_rebound_pin` / `_policy_compromised_cutoff` **BEFORE** authenticating the presented object's signature (e.g., `verify_federation_disclosure:17285-17300` invokes `verify_origin_and_status(..., journal=journal)` on attacker-supplied `peer_ctx["issuer_origin_bundle"]` BEFORE verifying `grant` signature at `:17350`!).
- **Empirical Verification:** Across all 5 entrypoints, unauthenticated forged envelopes advance `journal.pos`, advance `external_witness["pos"]`, mutate `journal.commitment`, and persist closures on `REFUSE`; negative controls without the public ended/broken reference perform zero journal/CAS writes.
- **Minimal Surgical Fix:** Run pre-auth origin/role lookups in read-only mode (`journal=None` for persistence, checking existing `journal.lookup_closure(...)` read-only), and persist newly discovered durable closures strictly AFTER authenticating the caller's signature/proof (or only when `origin_id`/`issuer` matches the verifier's local pinned `trust_root_pin` / verified signature).

---

#### `H-02` [HIGH] — Depth-1 Reorg Resurrection of Halted/Revoked Guardian Across `0x0f` `retain_active` Roster Transition

- **Locations:** `tools/seallink_verifier.py:7364, 7698, 7719, 7744, 7854, 7924`
- **PoC:** [`poc_h02_0x0f_retain_active_reorg_guardian_resurrection.py`](./poc_h02_0x0f_retain_active_reorg_guardian_resurrection.py) (`PASS` in `repro.log`)
- **Attacker Model:** A revoked/halted guardian (`g1`) whose `guardian_seal` was spent at depth 1 (triggering a `0x0f` `retain_active` roster transition) exploits a 1-block reorg (reverting the spend) to resurrect their guardian authority and execute an unauthorized `verify_statement` / ward action.
- **Root Cause:** When evaluating a live `0x0f` `retain_active` roster transition, `verify_origin_and_status` calls `_evaluate_guardian_slots` with `is_hist_cutoff=True` (`:7698/7719/7744/7854/7924`), which suppresses durable `SEAL_SPENT` closure recording and lookup (`:7364`). Consequently, a guardian seal spend observed prior to a depth-1 reorg is never persisted as a durable closure in `FencedJournal`, letting the revoked guardian resurrect after the reorg and obtain `ADMIT` on `verify_statement`.
- **Empirical Verification:** Negative control (direct `guardian_seal` spend without `0x0f` `retain_active`) records durable closure and refuses `GUARDIAN_REVOKED`/`SEAL_SPENT` post-reorg; positive exploit across `0x0f` `retain_active` leaves zero closure and returns `ADMIT` on `verify_statement` post-reorg.
- **Minimal Surgical Fix:** Only set `is_hist_cutoff=True` when the caller explicitly requested a historical replay (`at_height is not None`); during live tip evaluation (`at_height is None`), ALWAYS record and enforce durable `SEAL_SPENT` / `guardian` closures on every guardian slot across `0x0f` transitions.

---

#### `H-03` [HIGH] — Mainnet-Reachable Split-Brain (`ADMIT B_2` vs `ADMIT Superseded B_1`) on Truncated `0x0c` Target Lineage in `(h_r, h_promo]`

- **Locations:** `tools/seallink_verifier.py:6336-6372`
- **PoC:** [`poc_h03_0x0c_truncation_split_brain.py`](./poc_h03_0x0c_truncation_split_brain.py) (`PASS` in `repro.log`)
- **Attacker Model:** Two honest mainnet verifiers observing a valid `0x0c` recovery with `delay_blocks = 40000` (schema allows `144..525600`) where `B_2` was renewed at `h_renew` in `(h_r, h_promo]`: Verifier A has complete history; Verifier B's Namecoin node had a truncated `name_history` starting at `first_error_height = h_renew`.
- **Root Cause:** `_promote_pending_rec:6336` checks `self._binding_history_ok_until(cand_nrec_0c, h_r)` (only up to `h_r`!), then at `:6366-6372` checks whether `B_2` is unexpired at `h_promo` using truncated `cand_upds_promo` (which is missing the renewal at `h_renew > h_r`) — silently aborting the valid recovery as **`aborted_rec_invalid`** and **ADMITTING superseded `B_1`** instead of failing closed `ORIGIN_STATUS_INCOMPLETE`!
- **Empirical Verification:** Negative control (truncated at `first_error_height <= h_r`) fails closed `ORIGIN_STATUS_INCOMPLETE`; positive exploit (truncated at `h_r < first_error_height <= h_promo`) causes Verifier A to `ADMIT B_2` (rejecting `B_1`) while Verifier B aborts `0x0c` and **ADMITS superseded `B_1`**.
- **Minimal Surgical Fix:** Change line `6336` from `self._binding_history_ok_until(cand_nrec_0c, h_r)` to `self._binding_history_ok_until(cand_nrec_0c, h_promo)`.

---

#### `H-04` [HIGH] — Missing Active-Chain `blocks[block_hash]` Verification on All Name-Update Spines Inside `verify_origin_and_status`

- **Locations:** `tools/seallink_verifier.py:5097, 5294, 5356, 5403, 5657, 6083, 6338, 6551`
- **PoC:** [`poc_h04_missing_blocks_bh_origin_name_spines.py`](./poc_h04_missing_blocks_bh_origin_name_spines.py) (`PASS` in `repro.log`)
- **Attacker Model:** Stale/reorged or adversarial Namecoin RPC/ChainView containing a name update whose `block_hash` is NOT in `chain.blocks` (orphaned block) — e.g., an orphaned `0x10` cancel on `B_2` cancelling a confirmed `0x13` voluntary rebind so `admit_and_reserve` ADMITs superseded `B_1`.
- **Root Cause:** `D20-FIX-32` enforced active-chain `blocks[block_hash]` verification on transaction spines (`status_seal`, `recovery_seal`, `roster_seal`, `slot_utxo`), but ALL 8 name-update spine readers inside `verify_origin_and_status` (and `_get_name_index`, `_check_b2_step3_activated_onchain`, `_check_emancipation_handover`) still read `u.get("confirmed_height")` directly WITHOUT checking `chain.blocks.get(u.get("block_hash")) == int(u["confirmed_height"])`!
- **Empirical Verification:** Negative control (`resolve_name` on orphaned update fails closed `CHAIN_OBSERVATION_VOID`); positive exploit (orphaned `0x10` update on `B_2` missing from `chain.blocks`) cancels `0x13` inside `verify_origin_and_status` and causes `admit_and_reserve` to **ADMIT superseded `B_1`**.
- **Minimal Surgical Fix:** Add a shared helper `_update_confirmed_height(u, chain)` verifying `u.get("block_hash")` is present in `chain.raw["blocks"]` with matching height (failing closed `ORIGIN_STATUS_INCOMPLETE` / `CHAIN_OBSERVATION_VOID` on mismatch) and use it across all 8 name-update spine readers.

---

#### `H-05` [HIGH] — `verify_log_checkpoint` `reorg_prev_checkpoint` Permanent Stateful Deadlock & Reorg-Equivocation `LOG_COMPROMISED` Evasion at `>= 2` Handover Hops Above `TrustedEpochAnchor`

- **Locations:** `tools/seallink_verifier.py:10206-10226`
- **PoC:** [`poc_h05_reorg_prev_tea_deadlock_and_equivocation_evasion.py`](./poc_h05_reorg_prev_tea_deadlock_and_equivocation_evasion.py) (`PASS` in `repro.log`)
- **Attacker Model:** (1) Liveness: any honest stateful verifier pinned to `TEA(L0)` experiencing a 1-block reorg on `L2` (`>= 2` handover hops above `TEA(L0)`) is permanently deadlocked (`CHAIN_FRAME_INVALID`); (2) Integrity: a malicious log operator who equivocated at `L2_seq=2` during a reorg evades `LOG_COMPROMISED` closure on TEA-configured verifiers because `rp_res` fails with `CHAIN_FRAME_INVALID` before reaching line `:10241` (`rp_sid != ex_state_id`).
- **Root Cause:** At `tools/seallink_verifier.py:10206-10224`, the recursive `verify_log_checkpoint` call verifying `reorg_prev_checkpoint` passes `_anchor_lineage_verified=_anchor_lineage_verified` (which is `False` during the outer call on `L2` because `L2` had already resolved its predecessor `L1` via `predecessor_terminal_checkpoint` rather than matching `TEA(L0)` directly!) AND passes `predecessor_terminal_checkpoint` without propagating the already-verified ancestor chain. As a result, the inner call on `reorg_prev_checkpoint` fails lineage resolution (`CHAIN_FRAME_INVALID`), deadlocking honest recovery AND preventing `LOG_COMPROMISED` conviction on equivocation!
- **Empirical Verification:** Negative controls (1-hop `L1` above `TEA(L0)` and cold `L2` without TEA) both recover cleanly on honest reorg and emit `LOG_COMPROMISED` on equivocation; positive exploits (`L2` at 2 hops above `TEA(L0)`) permanently deadlock honest recovery with `CHAIN_FRAME_INVALID` AND evade `LOG_COMPROMISED` on equivocation.
- **Minimal Surgical Fix:** Pass `_anchor_lineage_verified=True` (since the outer call on `p` already authenticated the full `log_id` lineage and `rp_p["log_id"] == log_id`) AND pass `_verified_pred_denials_root=pred_term_dr` into the recursive `reorg_prev_checkpoint` verification call at `:10206-10224`.

---

#### `H-06` [HIGH] — `FencedJournal.append` & `replay_persisted_entries` Allow `role` Closure Weakening, Open-Session `op="open"` `opener_auth_seal` Overwrite, `op="extend"` Stale-Token Quota Bypass, and `manifest-head` `removed_sets` Erasure

- **Locations:** `tools/seallink_verifier.py:1294-1298, 1374-1375, 1456-1467, 1501-1504, 1525-1526`
- **PoC:** [`poc_h06_journal_monotonicity_closure_weakening_and_session_state.py`](./poc_h06_journal_monotonicity_closure_weakening_and_session_state.py) (`PASS` in `repro.log`)
- **Attacker Model:** Any caller, crash-recovery replay, or compromised host component appending or replaying journal records can violate 4 journal monotonicity invariants that `D20-FIX-16`/`D20-FIX-13` intended to seal:
  1. **`role` closure weakening (`:1374-1375`):** Appending a second `role` closure with a HIGHER `cutoff_height` (or `None`) overwrites an existing narrower `cutoff_height` (unlike `log_seal`, which enforces `min(cutoff_height)`!), re-admitting previously closed credentials!
  2. **Open-session `op="open"` `opener_auth_seal` overwrite (`:1294-1298, 1501-1504`):** A duplicate `op="open"` on an already-open `session_id` replaces `opener_auth_seal` with a different unspent UTXO, bypassing revocation of the original opener auth seal.
  3. **`op="extend"` stale-token quota bypass (`:1525-1526`):** `op="extend"` updates `token_sha256` without invalidating/rejecting calls presenting the previous token's quota accounting or enforcing strict extension ordering.
  4. **`manifest-head` `removed_sets` erasure (`:1456-1467`):** Replaying or appending a higher-seq `manifest-head` without repeating previously `removed_sets` erases `removed_sets` instead of taking a monotonic union, enabling set resurrection.
- **Empirical Verification:** All 4 positive exploits and all 4 negative controls (`log_seal` `min(cutoff_height)` preserved, `op="extend"` cannot change `opener_auth_seal`, valid non-duplicate session open/extend, monotonic seq check) pass in `repro.log`.
- **Minimal Surgical Fix:**
  1. Apply `min(cutoff_height)` narrowing (and `max(retired_before_height)` widening) to `subject_kind == "role"` closures symmetrically with `log_seal`.
  2. Reject duplicate `op="open"` for an already-existing `session_id` (unless byte-identical idempotent replay) in both `append` and `replay_persisted_entries`.
  3. Enforce `token_sha256` immutability/supersession tracking on `op="extend"` so revoked/superseded bearer tokens cannot reuse/bypass quotas.
  4. Merge `manifest-head` `removed_sets` monotonically (`union`) across sequence increments and reject shrinkage on replay.

---

#### `H-07` [HIGH] — `verify_bearer_session` Completely Omits `D20-FIX-23` Raw-Payload Digest & Size Binding on `mail/send` and `agent/brief`

- **Locations:** `tools/seallink_verifier.py:16341-16364, 16553-16563`
- **PoC:** [`poc_h07_bearer_session_missing_raw_payload_binding.py`](./poc_h07_bearer_session_missing_raw_payload_binding.py) (`PASS` in `repro.log`)
- **Attacker Model:** Compromised transport/relay or bearer-session caller swaps the raw email/brief payload bytes (or inflates payload bytes beyond `max_body_bytes` / `max_brief_bytes`) while keeping the signed `body_sha256` / `brief_sha256` argument header unchanged.
- **Root Cause:** `D20-FIX-23` enforced raw-payload digest (`raw_payload_bytes` vs `body_sha256`/`brief_sha256`) and exact byte-size quota enforcement (`len(raw_payload_bytes) <= max_bytes`) in `admit_and_reserve`, but `verify_bearer_session` (`:16341-16364, 16553-16563`) completely omits the `raw_payload_bytes` parameter and digest/size binding check — returning `ADMIT` even when `raw_payload_bytes` is tampered or exceeds the quota!
- **Empirical Verification:** Negative control (`admit_and_reserve` with tampered/oversized `raw_payload_bytes` refuses `PAYLOAD_DIGEST_MISMATCH` / `QUOTA_EXCEEDED`); positive exploit (`verify_bearer_session` accepts `mail/send` and `agent/brief` without raw payload verification, and ignores/lacks binding for `raw_payload_bytes`).
- **Minimal Surgical Fix:** Add optional-required `raw_payload_bytes: bytes | None = None` to `verify_bearer_session` and invoke the exact same `D20-FIX-23` raw-payload SHA-256 digest & byte-length quota check used by `admit_and_reserve` for `mail/send`, `agent/brief`, and any `raw_payload_required` action profile.

---

#### `H-08` [HIGH] — `ColdNamecoinObserver` 4-Part Stateful `0x14` Defect (`CHAIN_UNHEALTHY` Liveness Brick, `prev_log_outpoint` Cutoff Bypass, & Missing Reorg Hints)

- **Locations:** `tools/nc_rpc_adapter.py:397-434, 449-454, 462-473, 1942-1985`
- **PoC:** [`poc_h08_adapter_stateful_0x14_brick_cutoff_and_reorg_hints.py`](./poc_h08_adapter_stateful_0x14_brick_cutoff_and_reorg_hints.py) (`PASS` in `repro.log`)
- **Attacker Model:** Honest or adversarial peer submitting standard `draft.20` `0x14` wire objects (`StateRecordInclusion`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `ArtifactTicket`) to any verifier backed by `ColdNamecoinObserver`.
- **Root Cause:** Four coupled defects in `ColdNamecoinObserver`:
  - **(A) `StateRecordInclusion` `CHAIN_UNHEALTHY` Brick (`:407-416`):** When `trusted_log_heads` is configured for a log, `StateRecordInclusion` references `checkpoint_txid` (historical entry checkpoint) without populating `head_checkpoint_txid` cutoff hints correctly -> adapter walks past the 256-step cap and bricks with `CHAIN_UNHEALTHY` on normal >256-block logs!
  - **(B) `PredecessorTerminalCheckpoint` `CHAIN_UNHEALTHY` Brick (`:462-470`):** Handover tickets carrying `predecessor_terminal_checkpoint` force an unbounded walk back across the predecessor epoch even when `trusted_log_heads` / `trusted_epoch_anchor` already pins the epoch, bricking with `CHAIN_UNHEALTHY`.
  - **(C) `prev_log_outpoint` Bypasses `trusted_log_heads` O(1) Cutoff (`:471-473, 1942-1985`):** Extracting `prev_log_outpoint` unconditionally into `txids_to_fetch` triggers full backward BFS from `prev_log_outpoint` bypassing the `trusted_log_heads` stop-txid, enabling a remote DoS / >256-step `CHAIN_UNHEALTHY` brick on O(1) stateful verifiers!
  - **(D) Missing `reorg_prev_checkpoint_txid` & `release_reorg_prev_checkpoint_txid` (`:397-406, 449-454`):** The wire-object txid harvester never extracts `reorg_prev_checkpoint_txid` or `release_reorg_prev_checkpoint_txid`, so `ChainView.txs` omits them and stateful reorg recovery in `verify_artifact_ticket` / `verify_log_checkpoint` fails closed with `CHAIN_FRAME_INVALID`!
- **Empirical Verification:** All 4 parts (`A`, `B`, `C`, `D`) and their negative controls pass cleanly in `repro.log`.
- **Minimal Surgical Fix:** Harvest `reorg_prev_checkpoint_txid` and `release_reorg_prev_checkpoint_txid` into `txids_to_fetch`; scope `trusted_log_heads` stop-txids strictly by `log_id` across `StateRecordInclusion`, `PredecessorTerminalCheckpoint`, and `prev_log_outpoint` walks so O(1) cutoffs are never bypassed.

---

### MEDIUM Findings (`M-01`–`M-06`)

---

#### `M-01` [MEDIUM] — Hardened-Mode `GatekeeperPolicy` Absent-Notary Veto Fail-Open Bypass When `trusted_notaries[]` Pins `trusted_epoch_anchor` Without `log_id`

- **Locations:** `schemas/profile-artifact.schema.json:367-379`; `tools/seallink_verifier.py:12096-12099`
- **PoC:** [`poc_m01_gatekeeper_tea_without_log_id_veto_bypass.py`](./poc_m01_gatekeeper_tea_without_log_id_veto_bypass.py) (`PASS` in `repro.log`)
- **Attacker Model:** An artifact publisher omits an `absent_notary_proof` for Notary 2 (which actually published a `"fail"` denial!) against a hardened-mode Gatekeeper whose `GatekeeperPolicy.trusted_notaries[1]` pinned `trusted_epoch_anchor` without the optional `log_id` field (explicitly allowed by `schemas/profile-artifact.schema.json:367-379`!).
- **Root Cause:** `verify_artifact_ticket:12096-12099` skips enforcing `absent_notary_proof` for any trusted notary entry whose `tn.get("log_id")` is `None`, instead of falling back to `tn["trusted_epoch_anchor"]["root_log_id"]` / `tn["trusted_epoch_anchor"]["log_id"]`.
- **Empirical Verification:** Negative control (Notary 2 has `log_id` + TEA) refuses `TICKET_PROOF_INVALID`; positive exploit (Notary 2 has TEA without `log_id`, omitting `absent_notary_proof`) returns **`ADMIT`**.
- **Minimal Surgical Fix:** Require `log_id` in `TrustedNotaryPin` (`schemas/profile-artifact.schema.json`) AND resolve `eff_log_id = tn.get("log_id") or (tn.get("trusted_epoch_anchor") or {}).get("root_log_id") or (tn.get("trusted_epoch_anchor") or {}).get("log_id")` at `tools/seallink_verifier.py:12096`.

---

#### `M-02` [MEDIUM] — Gatekeeper (`verify_artifact_ticket`) Global Deny-Wins `"fail"` Veto, Provisional Gossip Revocation, `CHAIN_MISMATCH`, & `LOG_COMPROMISED` Journal Closure Masking

- **Locations:** `tools/seallink_verifier.py:11806-11807, 11891-11896, 11920-11923, 11946-11949, 12044-12047`
- **PoC:** [`poc_m02_gatekeeper_veto_and_log_compromised_masking.py`](./poc_m02_gatekeeper_veto_and_log_compromised_masking.py) (`PASS` in `repro.log`)
- **Attacker Model:** Attacker appends an invalid/unmatched notary entry (or poisoned `gossip` / `CHAIN_MISMATCH` entry) before or alongside a valid `"fail"` veto or `LOG_COMPROMISED` notarization entry to mask hard security refusal codes (`ARTIFACT_DENIED`, `LOG_COMPROMISED`, `CHAIN_MISMATCH`) into generic `TICKET_PROOF_INVALID` / `NOTARY_QUORUM_INSUFFICIENT`, or to bypass provisional gossip revocation / `LOG_COMPROMISED` checks when `k`-of-`n` threshold is met by other notaries.
- **Root Cause:** `verify_artifact_ticket` evaluates notary entries sequentially with early-return/continue logic that fails to ensure global deny-wins precedence (`ARTIFACT_DENIED` / `LOG_COMPROMISED` / `CHAIN_MISMATCH`) across ALL entries before returning quorum/proof errors, and skips journal `LOG_COMPROMISED` closure checks / provisional gossip checks on early exit paths.
- **Empirical Verification:** All 4 masking/bypass vectors and their negative controls pass cleanly in `repro.log`.
- **Minimal Surgical Fix:** Evaluate all notary entries and gossip revocations in a full sweep first, collecting hard security failures (`ARTIFACT_DENIED`, `LOG_COMPROMISED`, `CHAIN_MISMATCH`, `CHAIN_OBSERVATION_VOID`, `CHAIN_NODE_DISAGREEMENT`) with strict deny-wins priority before returning `TICKET_PROOF_INVALID` or `NOTARY_QUORUM_INSUFFICIENT`.

---

#### `M-03` [MEDIUM] — Tier-1 ↔ Tier-2 Parity Break & Permanent Tier-2 Liveness Brick via Non-UTF-8 Value / Non-Minimal Push on Non-Owner-Authored `OP_NAME_FIRSTUPDATE` & Ownership-Transfer `OP_NAME_UPDATE`

- **Locations:** `tools/seallink_ref.py:2815, 4415, 4454, 4657`
- **PoC:** [`poc_m03_tier2_nonutf8_non_owner_update_brick.py`](./poc_m03_tier2_nonutf8_non_owner_update_brick.py) (`PASS` in `repro.log`)
- **Attacker Model:** A registrar (during `OP_NAME_FIRSTUPDATE`) or previous owner (during an ownership-transfer `OP_NAME_UPDATE`) embeds non-UTF-8 bytes or a non-minimal pushdata opcode in the Namecoin value field before handing the name to the new SegWit owner.
- **Root Cause:** Under `D19-DEC-3A` / `D20-DEC-5`, values and SLNK frames on non-owner-authored updates are strictly inert (Tier-1 `resolve_name` returns `ADMIT`). However, `tools/seallink_ref.py:4415, 4454, 4657` (used by Tier-2 SPV) rejects non-UTF-8 bytes and non-minimal value pushes BEFORE checking `owner_authored`, permanently bricking Tier-2 SPV verification (`TICKET_PROOF_INVALID`) for a name that Tier-1 `resolve_name` cleanly admits!
- **Empirical Verification:** Negative controls (valid UTF-8 / minimal push on non-owner updates) return `ADMIT` on both Tier-1 and Tier-2; positive exploits return Tier-1 `ADMIT` vs Tier-2 `REFUSE TICKET_PROOF_INVALID`.
- **Minimal Surgical Fix:** Defer UTF-8 / JCS value parsing in `tools/seallink_ref.py` until AFTER authorship classification confirms `owner_authored == True`, and relax strict minimal-push rejection on inert non-owner-authored Namecoin consensus-valid scripts (matching Tier-1's `parse_name_output_raw`).

---

#### `M-04` [MEDIUM] — `tools/build_site.py` Breaks `deploy-site.yml` Tag-Isolation Boundary by Executing Historical Signed Tags' `tools/` Unsandboxed + Missing Symlink Ban Outside `well-known/`

- **Locations:** `tools/build_site.py:864-922, 1104-1114`; `.github/workflows/deploy-site.yml:195-200`
- **PoC:** [`poc_m04_build_site_hist_tag_exec_and_symlink_leak.py`](./poc_m04_build_site_hist_tag_exec_and_symlink_leak.py) (`PASS` in `repro.log`)
- **Attacker Model:** (A) An older signed tag (whose `tools/` predates sanitizer/security fixes on `origin/main` or came from a later-revoked historical signer) is executed unsandboxed inside `deploy-site.yml` despite `deploy-site.yml` staging `origin/main`'s `tools/` to `${RUNNER_TEMP}/trusted/tools/` specifically for tag isolation; (B) a commit or PR adds a symlink outside `well-known/` (e.g., `OPEN-QUESTIONS.md`, `guides/`, `spec/`), which `build_site.py` silently dereferences and publishes into the static site and release bundle.
- **Root Cause:**
  - **(A)** Because `deploy-site.yml:195-200` invokes `build_site.py --archive-tags auto --verify-signers <ALLOWED_SIGNERS>` without `--archived-assets-dir`, `_extract_archived_release` (`build_site.py:864-922`) checks out every historical signed tag and runs `<hist_tag>/tools/build_bundle.py` AND `<hist_tag>/tools/build_site.py` directly!
  - **(B)** `build_site.py:1104-1114` checks `is_symlink()` ONLY under `well-known/`, omitting all other repository paths read by `build_site.py` and `build_bundle.py`.
- **Empirical Verification:** Negative controls (without `--verify-signers` historical scripts do NOT execute; symlink inside `well-known/` exits `1` with `'Symlink forbidden inside well-known/'`); positive exploits execute BOTH historical `build_bundle.py` & `build_site.py` under exact `deploy-site.yml` flags AND dereference a symlink at `OPEN-QUESTIONS.md` into both `docs/OPEN-QUESTIONS.html` and the release `.md` bundle.
- **Minimal Surgical Fix:**
  1. Never execute `tools/` from historical git tags: always render archived tag content using the staged trusted `origin/main` `build_bundle.py` / `build_site.py` (or fetch immutable pre-built signed release assets via `--archived-assets-dir` verified against `SHA256SUMS`).
  2. Enforce a repository-wide symlink ban across ALL input trees (`spec/`, `profiles/`, `schemas/`, `registry/`, `guides/`, `decisions/`, `vectors/`, root `*.md`) in `build_site.py` and `build_bundle.py`.

---

#### `M-05` [MEDIUM] — `verify_bearer_session` Swallows `JOURNAL_FENCED` / `JOURNAL_LOST` Into `SESSION_INVALID` Inside `_validate_session_contract_env`

- **Locations:** `tools/seallink_verifier.py:15927, 16077-16085`
- **PoC:** [`poc_m05_bearer_contract_seal_journal_swallow.py`](./poc_m05_bearer_contract_seal_journal_swallow.py) (`PASS` in `repro.log`)
- **Attacker Model:** Concurrent host/CAS fencing event (`JOURNAL_FENCED`) or journal loss (`JOURNAL_LOST`) occurs during `evaluate_seal` on `contract.seal` or `framework_contract.seal` inside `verify_bearer_session`.
- **Root Cause:** `_validate_session_contract_env:15927` collapses non-None `evaluate_seal` errors (including `JOURNAL_FENCED` and `JOURNAL_LOST`) into `"SESSION_INVALID"`, masking a critical host-fencing/split-brain halt signal as a routine client session error (preventing the executor from halting/re-acquiring its write token!).
- **Empirical Verification:** Negative control (fencing during `grant.revocation.seal` propagates `JOURNAL_FENCED`); positive exploit (fencing during `contract.seal` or `framework_contract.seal` returns `REFUSE SESSION_INVALID` while `journal.write_token_active == False`).
- **Minimal Surgical Fix:** Propagate `JOURNAL_FENCED`, `JOURNAL_LOST`, `CHAIN_OBSERVATION_VOID`, and `CHAIN_NODE_DISAGREEMENT` verbatim out of `_validate_session_contract_env` before mapping seal-specific errors to `SESSION_INVALID`.

---

#### `M-06` [MEDIUM] — Unconfirmed / Missing / Missing-`blocks[bh]` `origin.guardian_policy.slots[i].vacant_utxo` Silenced as `contested_burned` Instead of Failing Closed

- **Locations:** `tools/seallink_verifier.py:7370-7383`
- **PoC:** [`poc_m06_unconfirmed_slot_vacant_utxo_silenced.py`](./poc_m06_unconfirmed_slot_vacant_utxo_silenced.py) (`PASS` in `repro.log`)
- **Attacker Model:** Partial/stale RPC or adversarial ChainView omits `slot[i].vacant_utxo`'s tx (or its `block_hash` from `chain.blocks`), suppressing a live guardian slot into `contested_burned` instead of failing closed `ORIGIN_STATUS_INCOMPLETE` — altering live quorum calculations (or permitting `verify_statement` / guardian actions when a slot's true state is unobserved!).
- **Root Cause:** At `tools/seallink_verifier.py:7370-7383`, when `slot["vacant_utxo"]`'s creation tx is missing, unconfirmed, or missing `blocks[bh]`, the verifier marks the slot `"contested_burned"` instead of returning `ORIGIN_STATUS_INCOMPLETE` (unlike `roster_seal` right above it, which fails closed `ORIGIN_STATUS_INCOMPLETE`).
- **Empirical Verification:** Negative control (missing `blocks[bh]` on `roster_seal` fails closed `ORIGIN_STATUS_INCOMPLETE`); positive exploits (missing `blocks[bh]` OR missing tx on Slot 2 `vacant_utxo`) mark Slot 2 `contested_burned` and allow `verify_statement` to **`ADMIT`**.
- **Minimal Surgical Fix:** Fail closed with `ORIGIN_STATUS_INCOMPLETE` whenever `vacant_utxo`'s funding tx is missing, unconfirmed, or fails active-chain `blocks[block_hash]` validation (reserve `contested_burned` strictly for confirmed on-chain invalid spends).

---

### LOW Findings (`L-01`–`L-03`)

---

#### `L-01` [LOW] — `ColdNamecoinObserver._is_rpc_not_found` & `_get_active_blockhash` Misclassify Real `nc28.0` `-txindex=0` `error code: -5` Stderr (and `-50`/`-80` Substring Collisions)

- **Locations:** `tools/nc_rpc_adapter.py:203-225, 863-871, 1029-1037`
- **PoC:** [`poc_l01_adapter_txindex0_minus5_and_boundary.py`](./poc_l01_adapter_txindex0_minus5_and_boundary.py) (`PASS` in `repro.log`)
- **Root Cause:** Real Namecoin Core `nc28.0` with `-txindex=0` returns `error code: -5\nerror message:\nNo such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries.` Because `_is_rpc_not_found` matches `"-5"` BEFORE checking for `"use -txindex"` / `"-txindex"`, it classifies a non-indexed node's missing-index error as a **confirmed absent txid** (`known_absent_txids`!) instead of setting `_tx_rpc_failed=True`. Furthermore, raw substring matching `"-5" in msg` / `"-8" in msg` lacks a non-digit boundary, falsely matching `-50` and `-80`.
- **Empirical Verification:** Both real `nc28.0` CLI/JSON-RPC `-txindex=0` stderr strings and `-50`/`-80` boundary collisions reproduce cleanly alongside negative controls (`-1`, bare `-txindex=0`).
- **Minimal Surgical Fix:** Reject any message containing `"-txindex"` / `"txindex"` BEFORE checking `-5`, and match RPC error codes with regex boundaries (`r"(?:error code:\s*|code[\"']?\s*:\s*)-5(?![0-9])"` and `-8(?![0-9])`).

---

#### `L-02` [LOW] — Missing `persist-credentials: false` on All 7 `actions/checkout` Steps in `ci.yml` & `release.yml` (Including `publish` With `contents: write`) + RC1 Gate Parity Drift in `deploy-site.yml`

- **Locations:** `.github/workflows/ci.yml:18, 81, 113`; `.github/workflows/release.yml:19, 178, 213, 236`; `.github/workflows/deploy-site.yml:176-186`
- **PoC:** [`poc_l02_workflows_persist_credentials_and_rc1_drift.py`](./poc_l02_workflows_persist_credentials_and_rc1_drift.py) (`PASS` in `repro.log`)
- **Root Cause:** `deploy-site.yml` correctly sets `persist-credentials: false` on `actions/checkout`, whereas all 3 `actions/checkout` steps in `ci.yml` and all 4 in `release.yml` — including `publish`, which holds `permissions: contents: write` — omit `persist-credentials: false` (persisting the `GITHUB_TOKEN` in `.git/config`). Additionally, `deploy-site.yml`'s RC1/Final NDJSON verification script lacks two defensive assertions present in `release.yml` (`py_total <= 0` and `"repo_commit"`/`"toolchain"` check).
- **Minimal Surgical Fix:** Add `persist-credentials: false` to all 7 `actions/checkout` steps in `ci.yml` and `release.yml`, and factor the shared RC1/Final NDJSON verification check into a single script/parity check used by both `release.yml` and `deploy-site.yml`.

---

#### `L-03` [LOW] — Normative Spec-Compliance Refusal-Code, Liveness, & Prose Divergences (`L-03a`–`L-03d`)

- **Locations:**
  - **`L-03a`:** `tools/seallink_verifier.py:15008-15017` — Depth-2 `required_act` in `admit_and_reserve` swallows `SUBJECT_ENDED` and `MANIFEST_ROLLBACK` from `verify_notary_act` into `NOTARY_REQUIRED` (whereas `SEAL_SPENT` is propagated).
  - **`L-03b`:** `tools/seallink_verifier.py:14449-14477` vs `spec/SPEC-05.md` §2.2:46 — `_verify_contract_and_framework` refuses `CONTRACT_ASSENT_INVALID` when `framework_anchor_txid` is omitted even when `contract_anchor_txid` is a confirmed `0x07` anchor, instead of falling back to `contract_anchor_txid` per `SPEC-05 §2.2:46`.
  - **`L-03c`:** `tools/seallink_verifier.py:17511` — `verify_federation_disclosure` resolves `ob_iss_f` from `peer_ctx["issuer_origin_bundle"]` (`D20-FIX-14(c)`) at `:17278-17300`, yet passes `origin_bundle=peer_ctx.get("origin_bundle")` into Phase-2 `verify_owner_command` at `:17511`, falsely refusing legitimate origin-bound holders with `ORIGIN_UNVERIFIED` whenever they supply the canonical `issuer_origin_bundle` key without `origin_bundle`.
  - **`L-03d` (Spec Prose):** `spec/SPEC-05.md` §6:211 states cross-handover Mode 3 `delta` adds `+ cp_b.seq`, whereas `tools/seallink_verifier.py` implements `+ max(0, cp_b.seq - 1)` (off-by-1 in prose).
- **PoC:** [`poc_l03_spec_compliance_defects.py`](./poc_l03_spec_compliance_defects.py) empirically proves `L-03a`, `L-03b`, and `L-03c` (with negative controls) in `repro.log`.
- **Minimal Surgical Fix:** Propagate `SUBJECT_ENDED`/`MANIFEST_ROLLBACK` at `:15008-15017`; fall back `framework_anchor_txid = bundle.get("framework_anchor_txid") or bundle.get("contract_anchor_txid")` at `:14449`; pass `origin_bundle=ob_iss_f` at `:17511`; align `SPEC-05 §6:211` prose with `+ max(0, cp_b.seq - 1)`.

---

## 4. Dropped Hypotheses (Tested & Disproved — NOT Vulnerabilities)

In strict adherence to zero-hand-waving standards, the following hypotheses were actively attacked and **disproved**:

1. **`verify_log_fraud:11205` discarding `f_hc_r, _` error return:** *Disproved.* `_auth_cp(cp_prev)` at `:10696` already executes `_log_seal_freeze_for_issuer` on the identical `(raw_rec, chain)` and returns `f_err` before `:11205` is reached.
2. **Forging `handover_next_policy` onto a Permanent EOL `TrustedEpochAnchor`:** *Disproved.* `checkpoint_state_id` hashes all payload fields except `prev_log_outpoint`, cryptographically binding `handover_next_policy` and `terminal` to the anchored checkpoint state.
3. **`tools/build_site.py` `/\` backslash URL sanitizer bypasses (`\evil.example`, `\t/\evil.example`, `&#x2f;`):** *Disproved.* Single leading `\` is same-origin in WHATWG URL parsers, ASCII whitespace/control bytes are stripped before scheme/authority checks, and `html.escape` neutralizes entity smuggling.
4. **`verify_migration:17040` `elif h_nrec.get("_voluntary_rebinds"):` ward bypass:** *Disproved.* Active ward bindings always publish `link.origin`, so `_historical_origin_id` is always populated before reaching the `elif` branch.
5. **Tier-2 `LegacyFirstUpdateProof` forging witness-authorized updates:** *Disproved.* `LegacyFirstUpdateProof` is restricted exclusively to witnessless non-authorizing `OP_NAME_FIRSTUPDATE` (`owner_authored=False`, inert value); subsequent updates still require `SegWitNameUpdateProof` with verified witness scripts and SIGHASH_ALL.

---

## 5. `VERIFIED — NO EXPLOIT FOUND` Inventory

The following `draft.20` attack surfaces were systematically hammered (via dedicated negative-sweep scripts and direct adversarial code/schema audits) and **held firm** on `e28f381`:

### Surface 1 — `0x14` Transparency Logs
- `#4096 terminal: true` enforcement (`seq == 4096` must be `terminal: true`; `seq > 4096` rejected by schema & verifier; `seallink_verifier.py:9765-9775`).
- Mode 3 unchanged denial record (`0` transitions) rejected (`seallink_verifier.py:11090-11140`); Mode 2/3 non-adjacent `delta >= 2` forged-signature check and cross-handover delta math (`max(0, cp_b.seq - 1)`).
- Mode 4 `cp_prev` mandatory & `L1_terminal -> L2` attribution (rogue handover `L2` convicts `L2` without faulting `L1`, `seallink_verifier.py:11195-11235`).
- `0x0b(role="log_seal")` non-owner `SIGHASH_NONE` `b"not-json"` immunity, post-`NAME_EXPIRED` Mode 4 survival, backdated `h_c <= h(ex_head)` stateful rollback enforcement, `ClosureSubject(subject_kind="log_seal")` `min(cutoff_height)` narrowing, `_check_vout1_liveness` missing-spender fail-closed, and `_verified_nodes` cache ordering (`seallink_verifier.py:9260-9390, 9650-9710`).
- Terminal-hop RBF handling (`reorg_prev_checkpoint` on terminal checkpoint at 0–1 hops above TEA) and 4-site catch-up wiring (`ArtifactTicket`, `NotarizationTicketEntry`, `AbsentNotaryProof`, `PredecessorTerminalCheckpoint`).

### Surface 2 — Witness Profile `W`, `CastToBool`, Origin `78B 0x0c` / `82B 0x13`, & Guardians
- Consensus `CastToBool` (`""`, `"00"`, `"80"`, `"02"`, negative zero, multi-byte zero) across all `OP_IF` templates (`both_of_2`, `either_of_2`, `guardian_slot_pending`, `delayed_recovery`), signature-position-only `sighash_bytes` extraction, and `0x0e` CSV uint32 `version in [2, 0xFFFFFFFF]` & BIP-68 `nSequence` non-malleability (`seallink_ref.py:2130-2260`, `seallink_verifier.py:5205-5242`).
- `0x13` `T_offer` Witness Profile `W`, multi-`T_offer` ambiguity rejection, `is_txid_known_absent` `txindex=False` & `chain.txs` contradiction guards, mempool `b2_reg_txid` inertness, `awaiting_activation` `0x10` ban, post-activation `B_2` conflicting `link.origin` rejection, and State-4 omitted `majority_disclosure` on historical `0x10` (`seallink_verifier.py:6252-6255, 6453-6640`).
- Non-retroactive `0x0b` (`zero_authority` tenure on failed incoming `guardian_assent`), spent `status_seal`/`roster_seal`/slot UTXO isolation, immutable `(origin_id, outpoint)` guardian closures, `absent_from_utxo` fail-closed on active seals, cyclic `origin_bundles_by_oid` depth-8 / `_visited_oids` guard, 256-hop `status_seal` & 257-hop `recovery_seal` caps, and 64 KB raw `origin_bundle` limit (`seallink_verifier.py:5527-5530, 5707-5826, 5980-6002, 7250-7420`).

### Surface 3 — Contracts, Grants, Bearer Sessions, Federation, FIDO2, & Journal
- Symmetric `0x01`/`0x02` anchored contract assents (`h_assent <= h_anchor`) vs unanchored live mode (`<= 72h`), `window_only` `issuance_txid` ban, `_verify_issuance_anchor_live` `seal_tx` funding `< h_T`, and `0x05` `withdrawal_doc` enforcement (`seallink_verifier.py:14300-14600`).
- Bearer sessions: `op="extend"` `opener_auth_seal` immutability + pre-check, `verify_bearer_session` `framework_contract.config_sha256` & `machine_clause_indices` enforcement (`seallink_verifier.py:15880-16120`).
- `verify_federation_disclosure` verifier-local `policy.disclosure_fields`, `peer_id == grant.recipient.name`, `require_runtime_config=True` (`seallink_verifier.py:17453-17485`).
- `FencedJournal` `from_dict`/`append` monotonicity for `recovery`, `statement-head` with `signer_class`, per-label `migration-applied`; `rebracket_tip["now"]` clock regression guard; `executor_cfg["expected_rp_id"]` across all 6 FIDO2 entrypoints; `allowed_origins` scheme ban, `#`-fragment rejection & SSRF CIDR denylist (`2001:30::/28`, loopback, link-local, RFC 1918, ULA, CGNAT); own-host control plane (`policy-apply`/`root-rotate`/`root-cancel`/`session-terminate`).

### Surface 4 — Tier-2 SPV, Gatekeeper, `ColdNamecoinObserver`, & Release Supply Chain
- Tier-2 `LegacyFirstUpdateProof` witnessless non-authorizing restriction, `entries_seen <= 16384` bound, `expected_cursor` schema enforcement, regtest `<11` headers handling, and BIP94 timewarp validation (`seallink_verifier.py:12400-12720`).
- Gatekeeper `ActorRegistrationPin` cold rotation + `custody_broken == false`, same-lineage gossip supersession + deferred `log-head` writes, and longest-prefix `trusted_release_issuers` matching (`seallink_verifier.py:11700-12150`).
- `ColdNamecoinObserver` Step 4b tracked-lineage scoping, `_check_txindex` `best_block_height >= tip_h`, frameless `vout 0` BFS guard, and Step 2b `vout==1`/non-P2A handling (`nc_rpc_adapter.py:720-850, 1700-1850`).
- `release.yml` `normative_tree_sha256` RC1 gate (no fixed-point cycle, no dotted-RC bypass, live Python NDJSON comparison), `python3 -I` invocation, `tools/speclint.py` `sys.path` isolation, `well-known/` symlink ban, `/\` backslash URL sanitizer, and immutable archive SHA-256 hashing (`tools/build_site.py`, `tools/speclint.py`, `tools/mutation_audit.py`).

---

## 6. Artifact Index

All deliverables reside under `audit-artifacts/draft20-targeted-security/` with zero modifications outside this directory:

- [`REPORT.md`](./REPORT.md) — This report
- [`run_all.sh`](./run_all.sh) — Master verification harness (verifies unmodified `e28f381` outside `audit-artifacts/`, runs all 25 PoCs, `exit 0` iff all reproduce)
- [`repro.log`](./repro.log) — Complete captured stdout of `run_all.sh` (`25/25 PoCs REPRODUCED CLEANLY`)
- [`_harness_s2.py`](./_harness_s2.py), [`_harness_s3.py`](./_harness_s3.py) — Shared strict Draft 2020-12 verification helpers
- **BLOCKER PoCs:** `poc_b01`..`poc_b07` (8 scripts: `poc_b02a` + `poc_b02b`)
- **HIGH PoCs:** `poc_h01`..`poc_h08` (8 scripts)
- **MEDIUM PoCs:** `poc_m01`..`poc_m06` (6 scripts)
- **LOW PoCs:** `poc_l01`..`poc_l03` (3 scripts)
