# SealLink `v1.0.0-draft.24` Independent Cold-Start Red-Team Security Audit Report

## 1. Executive Security Verdict

| Field | Value |
|---|---|
| **Target Repository** | `https://github.com/relux-works/seallink-spec` |
| **Target Ref / Commit** | `v1.0.0-draft.24` @ commit `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` (tree `487552175261ab2c8d2a81c6b785d1ef597ac5d5`, annotated tag `d54911cd6e383e234950fcc8861bf9f5e1da5620`) |
| **Methodology** | Strict Two-Phase Anti-Anchoring Audit: Phase 1 blind spec/schema-only threat modeling (`43` hypotheses `H1.1`–`H5.10`, committed in Commit #1 `93bd95aa203d005f5487155836cde8200e768267` before reading `tools/` or git history) followed by Phase 2 white-box empirical red-teaming against unmodified `58ab5b5a` |
| **Verification Environment** | Python 3.14.4, `jsonschema 4.19.2` (strict Draft 2020-12 enabled on all runs), offline unmodified `tools/seallink_verifier.py` / `tools/seallink_ref.py` / `tools/nc_rpc_adapter.py` / `tools/verify_rc1_gate.py` |
| **Overall Freeze Verdict** | **DO NOT FREEZE FOR `v1.0.0-rc1` — HOLD FOR `v1.0.0-draft.25` REMEDIATION** |

### Severity & Classification Breakdown

| Classification | BLOCKER | HIGH | MEDIUM | Total | Standalone PoC Verification |
|---|---:|---:|---:|---:|---|
| **Class I — Spec + Reference Impl Exploit** | **4** | **11** | **4** | **19** | `15/15` scripts PASS (`poc_c1_01`–`poc_c1_15`) |
| **Class II — Spec-Only / Clean-Room Divergence** | **0** | **2** | **5** | **7** | `2/2` scripts PASS (`poc_c2_01`–`poc_c2_02`) |
| **Class III — `VERIFIED — NO EXPLOIT FOUND`** | — | — | — | **17 hypotheses** (pure Class III) + hardened sub-vectors | Covered in §5 complete 43-hypothesis matrix |

All **17/17** standalone PoC scripts pass with both positive exploit/divergence assertions and explicit negative controls under strict Draft 2020-12 schema validation (`bash audit-artifacts/draft24-cold-redteam/run_all.sh`; full output captured in `repro.log`).

### Why `v1.0.0-draft.24` Must Not Freeze Without Remediation

Four **BLOCKER** exploits break core invariants of SealLink `v1.0.0-draft.24`:
1. **`F-01` (Pre-TEA Shadow Transparency Log Forgery):** An attacker with zero `log_seal` key control — and even using a completely unrelated Namecoin identity and `role="cred"` — can forge arbitrary pre-`TrustedEpochAnchor` (`TEA`) `0x14` checkpoints at `seq >= 2` (`_allow_pre_tea_ancestor=True` bypasses genesis `log_seal` verification and allows forging a fake genesis `seq=1` whose `next_log_policy` is attacker-controlled) that pass `verify_log_checkpoint` with `ADMIT` AND cannot even be convicted via `verify_log_fraud`.
2. **`F-02` (Unbounded Pre-Authentication `FencedJournal` / External CAS Exhaustion):** An unauthenticated remote attacker with zero victim keys can drive unbounded durable `closure` writes into a victim executor's `FencedJournal` and external CAS witness via `admit_and_reserve` (forged depth-2 grants reaching Step 8 contract closures or Step 9 `GRANT_ROW_STOPPED` before delegate signature verification), `verify_session_open` (Step 8), and `verify_migration(mode="activate")` (`profile-section` `fencing_statement` with spent `seal` evaluated before `statement_kind == "migration-fence"` or `holder_assent`).
3. **`F-03` (Tier-2 SPV Historical `at_height` Verification Collapse):** `verify_tier2_name_history_page(..., at_height=H)` breaks four core invariants simultaneously: (1) skips schema/`SL-IDEN-003`/SSRF validation on `at_height` values, (2) admits pre-registration `at_height < reg_h`, unverified writers under `require_writer=True`, and returns the rotated post-`at_height` key `K2` instead of historical `K1`, (3) allows post-`at_height` `0x15` critical frames to retroactively kill historical records, and (4) drops `at_height_seen` across multi-page continuations.
4. **`F-04` (`0x13 VOLUNTARY_REBIND` Truncated-History Rogue Hijack):** While `awaiting_activation == True`, `verify_origin_and_status` waives `history_truncated == True` on candidate `B_2` and promotes an unverified rogue binding `id/rogue3` to `capacity="autonomous"`.

Eleven **HIGH** Class I exploits (`F-05`–`F-15`) and two **HIGH** Class II clean-room divergences (`C2-01`, `C2-02`) compound these risks across R8.5 depth-2 quota conservation (100× amplification + false refusal), non-terminal TEA reorg/upgrade deadlocks & equivocation evasion, transport endpoint XSS/SSRF, WebAuthn/FIDO2 cross-host apex replay, Tier-1 history truncation/baseline-latch bypasses, live `namecoind` RPC adapter continuation-key typos, ward guardian/arbiter privilege escalation, RC1 promotion-gate supply-chain bypasses, Mode-3 fraud-proof `log_root_height` drops, and `agent/session` emergency-halt / `config_sha256` bypasses.

---

## 2. Master Ranked Findings Table

### 2.1 Class I — Confirmed Spec + Implementation Exploits

| ID | Sev | Surface / Hyp | Title | Primary Affected Files | PoC Script |
|---|---|---|---|---|---|
| **F-01** | **BLOCKER** | S4 / `H4.5` | Pre-TEA shadow `0x14` log forgery (zero `log_seal`, alien issuer/role, unconvictable) | `SPEC-05 §6`, `tools/seallink_verifier.py:10774,11358` | `poc_c1_01_pre_tea_shadow_log.py` |
| **F-02** | **BLOCKER** | S5 / `H5.4,H5.6,H5.8` | Unbounded pre-authentication `FencedJournal` & external CAS exhaustion (`admit_and_reserve`, `verify_session_open`, `verify_migration`) | `SPEC-06 §4/§5`, `SPEC-07 §2`, `tools/seallink_verifier.py:17315,17793,18577,19947` | `poc_c1_02_preauth_journal_exhaustion.py` |
| **F-03** | **BLOCKER** | S2 / `H2.6` | Tier-2 SPV `at_height` 4-vector collapse (`SL-IDEN-003`/SSRF skip, pre-reg/rotation/writer bypass, post-`at_height` `0x15` kill, pagination drop) | `PROFILE-artifact-v1 §3`, `tools/seallink_verifier.py:14395-14705` | `poc_c1_03_tier2_spv_at_height.py` |
| **F-04** | **BLOCKER** | S3 / `H3.2` | `0x13` `B_2` `history_truncated` waived while `awaiting_activation=True` promotes rogue binding | `SPEC-04 §6.1`, `tools/seallink_verifier.py:6706,6955-7150` | `poc_c1_04_b2_truncated_hijack.py` |
| **F-05** | **HIGH** | S5 / `H5.1` | R8.5 `check_whole_parent_budget_r85` cross-capability `max()` enables 100× quota amplification and falsely refuses lawful cross-window delegations | `SPEC-06 §3.2`, `tools/seallink_ref.py:3367` | `poc_c1_05_r85_quota_amplification.py` |
| **F-06** | **HIGH** | S4 / `H4.6` | Non-terminal `TEA` causes honest-reorg deadlock, multi-step reorg-equivocation `LOG_COMPROMISED` evasion, and permanent policy-TEA-upgrade brick | `SPEC-05 §6`, `tools/seallink_verifier.py:11704-11820` | `poc_c1_06_nonterminal_tea_reorg_deadlock.py` |
| **F-07** | **HIGH** | S1 / `H1.6` | `_validate_transport_endpoint` allows 11 XSS, SSRF, loopback, and traversal URI bypasses on `Card` and `transport-binding` `Statement` | `SPEC-01 §7`, `tools/seallink_verifier.py:345` | `poc_c1_07_transport_endpoint_xss_ssrf.py` |
| **F-08** | **HIGH** | S1 / `H1.5` | `service_id` vs `_NAME_STR_RE` collision silently falls back to apex `expected_rp_id` in `verify_auth_challenge` & `verify_auth_upgrade` (FIDO2 cross-host replay) | `SPEC-01 §4.1`, `tools/seallink_verifier.py:278,1990,4849,5075` | `poc_c1_08_service_id_namestr_fido2_replay.py` |
| **F-09** | **HIGH** | S2 / `H2.4` | Tier-1 `stop-at-h_seg` bypassed on P2PKH/non-W theft, omitted in `_scan_confirmed_0x0b_breaks`, and unbroken `> 16,384` history bricks `at_height` | `SPEC-02 §3.3`, `tools/seallink_verifier.py:3143,3408,3914` | `poc_c1_09_tier1_history_and_baseline.py` |
| **F-10** | **HIGH** | S2 / Phase-2 | `resolve_role_policy` `has_baseline` latch bug admits post-`recent_block_height` `K1 -> K2 -> K1` and `None -> G1` rotations | `SPEC-02 §3.3`, `tools/seallink_verifier.py:3644-3697` | `poc_c1_09_tier1_history_and_baseline.py` |
| **F-11** | **HIGH** | S2–S3 / Phase-2 | `nc_rpc_adapter._CONTINUATION_SEAL_KEYS` typo (`"roster_prev_outpoint"`) & missing `"prev_outpoint"` report active guardian/roster seals as `absent_from_utxo=True` | `tools/nc_rpc_adapter.py:207,585` | `poc_c1_10_rpc_adapter_continuation_keys.py` |
| **F-12** | **HIGH** | S4 / `H4.1,H4.3` | `verify_verdict` admits ward guardian as `moderator_key`; `verify_termination(arbiter)` admits hashed `{"p": H}` guardian or emancipated-ward key | `SPEC-05 §2.1/§2.2/§3`, `tools/seallink_verifier.py:14859,15105` | `poc_c1_11_ward_arbiter_moderator_bypass.py` |
| **F-13** | **HIGH** | S5 / `H5.10` | `verify_rc1_gate.verify_promoted_from` ignores critical release/CI/dependency files (`floor.json`, `requirements-ci.txt`, `run_traces_regtest.py`, `tools/*.so`, package shadowing) | `CONFORMANCE.md`, `tools/verify_rc1_gate.py:800` | `poc_c1_12_rc1_promotion_gate_bypass.py` |
| **F-14** | **HIGH** | S4 / `H4.7,H4.9` | `verify_log_fraud:12355` drops `L_0`'s `log_root_height` on intermediate handover epoch `L_1`, letting attacker evade Mode-3 conviction via `0x0b` | `SPEC-05 §6`, `tools/seallink_verifier.py:12355` | `poc_c1_13_fraud_log_root_height_and_journal.py` |
| **F-15** | **HIGH** | S4–S5 / `H4.2,H5.3` | `agent/session` emergency `halt` bricked when `max="0"`, and `checkpoint`/`halt` bypass mandatory `contract.config_sha256` | `SPEC-06`, `tools/seallink_verifier.py:835,852,17415` | `poc_c1_14_agent_session_mail_export_seams.py` |
| **F-16** | **MEDIUM** | S4–S5 / `H4.9,H4.10,H5.2,H5.6` | Premature / swallowed journal mutations in `verify_log_fraud`, `verify_member_entry_proof`, and `verify_artifact_ticket` gossip loop | `SPEC-05 §6`, `PROFILE-artifact-v1 §2`, `tools/seallink_verifier.py:12082,13648,15396` | `poc_c1_13_fraud_log_root_height_and_journal.py` |
| **F-17** | **MEDIUM** | S5 / `H5.3,H5.8` | `mail/read` with `where={}` ignores client `max_bytes`/`sender_domain`; `_is_forbidden_export_item` allows 5 secret-path patterns | `SPEC-06`, `SPEC-07 §2.1`, `tools/seallink_verifier.py:98,16960` | `poc_c1_14_agent_session_mail_export_seams.py` |
| **F-18** | **MEDIUM** | S3 / `H3.2,H3.7` | Origin edge bugs: `_check_b2_step3_activated_onchain` `last_idx` validation desync; `verify_origin_and_status(at_height, at_time=None)` live-tip majority brick | `SPEC-04 §4/§6`, `tools/seallink_verifier.py:5912,6428` | `poc_c1_15_origin_and_misc_medium_seams.py` |
| **F-19** | **MEDIUM** | S1,S4,S5 / `H1.1,H1.2,H4.2,H4.6,H5.5` | Protocol consistency & validation seams: `check_continuity` `JOURNAL_LOST` vs `JOURNAL_FENCED`; `verify_verdict` orphaned/non-W `0x03`; `ClauseObject` error code; dormant `SL-IDEN-003` `m'!=m`; cold-start bogus consistency proof | `SPEC-01/05/06`, `tools/seallink_verifier.py:1294,2171,3285,11841,14897` | `poc_c1_15_origin_and_misc_medium_seams.py` |

### 2.2 Class II — Confirmed Spec-Only / Clean-Room Divergence Vulnerabilities

| ID | Sev | Surface / Hyp | Title | Spec / Schema Gap vs Python Ref Defense | PoC Script |
|---|---|---|---|---|---|
| **C2-01** | **HIGH** | S4 / `H4.8` | Mode 4 `seallink-log-fraud/1` schema & `SPEC-05 §6` omit `cp_next.seq == 1` when `cp_prev` is omitted -> clean-room false-positive honest-log conviction | `schemas/log.schema.json`, `SPEC-05 §6` (Python ref checks `cp_next.seq == 1`) | `poc_c2_01_mode4_genesis_framing_and_fido2_default.py` |
| **C2-02** | **HIGH** | S1 / `H1.4` | `SPEC-01 §4.1:93` omits default `expected_hosts = {expected_rp_id}` when caller leaves `expected_hosts` unset -> subdomain FIDO2 replay in clean-room | `SPEC-01 §4.1` (Python ref defaults to `{expected_rp_id}`) | `poc_c2_01_mode4_genesis_framing_and_fido2_default.py` |
| **C2-03** | **MEDIUM** | S3 / `H3.1` | `SPEC-04 §6.1` omits open-gap `(h_13 + D, h_act)` alien `link.origin` check during `0x13` activation | `SPEC-04 §6.1` (Python ref enforces in `_check_b2_step3_activated_onchain`) | `poc_c2_02_spec_cleanroom_divergences.py` |
| **C2-04** | **MEDIUM** | S5 / `H5.1,H5.2` | `Vout` schema allows `0xFFFFFFFF` (`seal.vout + 1` wraps to `0` in Go `uint32`/Rust `u32`); `member_entry_seal` optionality splits journal commitments across implementations | `schemas/common.schema.json#/$defs/Vout`, `schemas/invocation.schema.json#/$defs/JournalEntry` | `poc_c2_02_spec_cleanroom_divergences.py` |
| **C2-05** | **MEDIUM** | S2 / `H2.5` | `PROFILE-artifact-v1 §3.1` never defines `target(nBits)` sign-bit (`0x00800000`) / `uint256`-overflow rejection AND states `B >= 20160` instead of `B >= 18144` | `profiles/PROFILE-artifact-v1.md:58,96,101` (`tools/seallink_ref.py:4899,5036`) | `poc_c2_02_spec_cleanroom_divergences.py` |
| **C2-06** | **MEDIUM** | S5 / `H5.8` | `SPEC-07 §2.1:30` omits per-segment leading-space trim in forbidden export path matching (`"mail/ .env.local"`, `"mail/ .."`) | `SPEC-07 §2.1` (Python ref trims per segment at `seallink_verifier.py:98`) | `poc_c2_02_spec_cleanroom_divergences.py` |
| **C2-07** | **MEDIUM** | S1 / `H1.2` | `SPEC-02`/`SPEC-03` omit mandatory x-only re-sort when hashing compressed-sorted `owner_policy.pks` for dormant `SL-IDEN-003` check | `SPEC-02 §3.3`, `SPEC-03` (Python ref re-sorts `op_xs` at `seallink_verifier.py:3288`) | `poc_c2_02_spec_cleanroom_divergences.py` |

---

## 3. Detailed Class I Findings (Confirmed Spec + Reference Implementation Exploits)

### `F-01` [BLOCKER] — Pre-TEA Shadow `0x14` Transparency Log Forgery (Zero `log_seal`, Alien Issuer/Role, Unconvictable)
- **Surface / Hypothesis:** Surface 4 (`0x14` Transparency Logs & `TrustedEpochAnchor`) / `H4.5`
- **Locations:** `spec/SPEC-05-contracts-and-credentials.md §6`, `tools/seallink_verifier.py:10774`, `11265`, `11358–11365`
- **Root Cause:** When verifying historical pre-TEA items (`is_pre_tea_sri == True`), `_verify_log_tracked_item` invokes `verify_log_checkpoint(..., _allow_pre_tea_ancestor=True)` (`:10774`). Inside `verify_log_checkpoint`, the branch `elif _allow_pre_tea_ancestor:` (`:11358`) **short-circuits** genesis/predecessor authentication on ANY pre-TEA epoch `L_pre` whenever `L_pre` is listed in `TEA.ancestor_log_ids` (or `TEA.predecessor_log_id`) without verifying the `0x14` genesis transaction's `log_seal` output (`vout 1`) or `L_pre`'s issuer/role binding. An attacker creates a fake `seq=1` `0x14` anchor (with an arbitrary attacker-controlled `next_log_policy` `G_FAKE`, never touching the legitimate `log_seal`) and a `seq=2` checkpoint signed by `G_FAKE` (or using a completely unrelated Namecoin name `id/evil-attacker` with `role="cred"`), and presents it as a historical pre-TEA checkpoint.
- **Adversarial Impact:** Total forgery of historical `notary`, `release`, and `cred` records in pre-TEA epochs with **zero** compromise of the legitimate issuer's `log_seal` or role keys. Worse, `verify_log_fraud` cannot even convict the shadow log because the shadow epoch fails genesis linkage checks (`CHAIN_FRAME_INVALID`).
- **Empirical Verification (`poc_c1_01_pre_tea_shadow_log.py`):**
  - Variant A (zero-`log_seal` shadow `L1` at `seq=2`): `ADMIT`.
  - Variant B (completely unrelated issuer `id/evil-attacker`, `role="cred"`): `ADMIT`.
  - Variant C (`verify_log_fraud` attempting to convict shadow `L1`): `REFUSE CHAIN_FRAME_INVALID` (0 closures written).
  - Negative Control (`seq=1` directly with `G_FAKE`): `REFUSE CHAIN_FRAME_INVALID`.
- **Minimal Surgical Fix:** Never waive genesis `log_seal` (`vout 0`/`vout 1`) or `(issuer, role)` binding under `_allow_pre_tea_ancestor`. Instead, require every pre-TEA epoch `L_pre` to authenticate its `seq == 1` genesis `0x14` transaction against the legitimate `L_pre` `genesis_seal_outpoint` (or bind `TEA.ancestor_log_anchors[]` carrying pinned `(log_id, genesis_seal_outpoint, terminal_checkpoints_root, terminal_seq)`), enforce `cp.issuer == tea.issuer` and `cp.role == tea.role`, and verify an RFC 9162 inclusion proof of the historical checkpoint into that pinned pre-TEA epoch's `terminal_checkpoints_root`.

---

### `F-02` [BLOCKER] — Unbounded Pre-Authentication `FencedJournal` & External CAS Exhaustion
- **Surface / Hypothesis:** Surface 5 (`FencedJournal`, Grants, Sessions, Service Migration) / `H5.4`, `H5.6`, `H5.8`
- **Locations:** `spec/SPEC-06-grants-and-delegation.md §4/§5`, `spec/SPEC-07-optional-modules.md §2`, `tools/seallink_verifier.py:17315–17405`, `17723–17800`, `18577`, `19942–19976`
- **Root Cause:** Three high-value ingress endpoints mutate the persistent `FencedJournal` (and advance the external CAS witness!) **before** authenticating the caller/delegate/holder:
  1. **Vector A1 (`admit_and_reserve`) & Vector A2 (`verify_session_open`):** For a depth-2 invocation/session-open referencing a valid non-delegable (or any valid) `root_grant` plus an attacker-forged `leaf_grant` (signed by a random attacker key), `_verify_backing_grant_chain` executes Step 8 (`verify_contract_bundle(..., journal=journal)`) **before** Step 9 verifies the delegate's signature on `leaf_grant` (or even checks whether `root_grant` has a `delegate` field!). Attaching an attacker-authored contract with a spent termination seal causes Step 8 to append a permanent `contract` `SEAL_SPENT` closure to `journal` and commit to the external CAS witness on every single request.
  2. **Vector A3 (`admit_and_reserve` Step 9):** On a delegable `root_grant`, Step 9 checks stop-coin spends and appends a permanent `GRANT_ROW_STOPPED` closure to `journal` (`:17793`) **before** verifying the delegate's signature on `leaf_grant`.
  3. **Vector B (`verify_migration(..., mode="activate")`):** Line `19947` calls `verify_statement(f_stmt_parsed, ..., journal=journal)` BEFORE checking `fsp.get("statement_kind") == "migration-fence"` (`:19967`) or verifying `holder_assent` (`:20000`). An arbitrary external attacker (`d/evil-src`, holding zero victim holder keys and no `holder_assent`) supplies a `statement_kind="profile-section"` statement carrying any spent UTXO in `seal`, forcing unbounded durable `SEAL_SPENT` journal & CAS writes before returning `SERVICE_MIGRATION_INVALID`.
- **Adversarial Impact:** Remote, unauthenticated disk/WAL exhaustion, external CAS quota exhaustion/thrashing, and closure-table pollution DoS against any SealLink executor or migration destination node.
- **Empirical Verification (`poc_c1_02_preauth_journal_exhaustion.py`):**
  - Vector A1: 3 forged depth-2 invocations -> 3 permanent contract closures (`j_a.pos: 0 -> 3`, `ext_witness_a["pos"] == 3`).
  - Vector A2: `verify_session_open` forged depth-2 -> +1 contract closure (`pos: 3 -> 4`).
  - Vector A3: Step 9 pre-delegate-sig `GRANT_ROW_STOPPED` -> +1 row closure (`pos: 4 -> 5`).
  - Vector B: 2 `verify_migration(mode="activate")` calls with `profile-section` + spent `seal` -> 2 `SEAL_SPENT` closures (`j_b.pos: 0 -> 2`, `ext_witness_b["pos"] == 2`).
  - Negative Controls: Depth-1 forged root signature -> `REFUSE WIRE_SIGNATURE` (0 writes); `verify_migration(mode="stage")` -> `ADMIT` (0 writes).
- **Minimal Surgical Fix:** Enforce a strict **authenticate-before-write** invariant across ALL verifier entrypoints:
  - In `_verify_backing_grant_chain`, verify `root_grant` signature, `root_grant.delegate` presence, and `leaf_grant` delegate signature (using read-only `journal=None` lookups) BEFORE executing Step 8 contract seal/closure writes or Step 9 `GRANT_ROW_STOPPED` writes.
  - In `verify_migration(mode="activate")`, verify `fsp.get("statement_kind") == "migration-fence"` (which forbids `seal` per schema), verify `holder_assent` and `dest_accept_stmt` signatures read-only, and stage/defer all journal mutations until authentication succeeds.

---

### `F-03` [BLOCKER] — Tier-2 SPV Historical `at_height` Verification Collapse (4 Vectors)
- **Surface / Hypothesis:** Surface 2 (Tier-2 SPV) / `H2.6`
- **Locations:** `profiles/PROFILE-artifact-v1.md §3`, `tools/seallink_verifier.py:14395–14400`, `14516–14526`, `14568`, `14667–14705`
- **Root Cause:** Four interacting defects in `verify_tier2_name_history_page(..., at_height=H)` break historical SPV soundness and liveness:
  1. **Vector 1 (`SL-IDEN-003` & SSRF bypass):** Line `14568` computes `is_final_terminal_upd = (not has_more) and (idx == len(updates) - 1) and (at_height is None)`. Whenever `at_height` is set, full `name-value.schema.json`, `SL-IDEN-003` disjointness, and SSRF `nostr.relays` validation are **never executed** on the update active at `at_height`!
  2. **Vector 2 (Pre-registration, unverified writer, & rotation inversion):** When `at_height` is supplied on a page without hitting a post-`at_height` custody break (`stopped_at_h_seg`), the early-exit block (`:14679–14705`) never runs and execution falls through to tip-level checks:
     - *2a:* `at_height=1 < registration_height=2` returns `ADMIT` instead of refusing.
     - *2b:* Unverified writer at `at_height=1` with `require_writer=True` returns `ADMIT` once a later update at `h=2` sets `writer_verified=True`.
     - *2c:* Lawful rotation `K1 -> K2` at `h=2` causes `at_height=1` to **refuse** the true historical owner `K1` (`TICKET_PROOF_INVALID`) and **admit** the future owner `K2` (`ADMIT`)! (Only when a custody break triggers `stopped_at_h_seg` does the verifier return `K1`!)
  3. **Vector 3 (Post-`at_height` `0x15` retroactive kill):** A critical forward-only `0x15` frame mined AFTER `at_height` (before any custody break) aborts the loop with `ORIGIN_STATUS_INCOMPLETE`, retroactively killing historical `at_height` verification.
  4. **Vector 4 (Multi-page `at_height_seen` loss):** `NameHistoryCursor` does not serialize `at_height_seen` / `at_height_*` snapshot fields across pages, so a multi-page continuation where `at_height` fell on Page 1 loses the snapshot and refuses `NAME_HISTORY_UNAVAILABLE` on Page 2.
- **Adversarial Impact:** Complete breakdown of historical Tier-2 SPV resolution (accepting invalid/SSRF/disjointness-violating values, wrong historical owners, pre-registration dates, unverified writers, and breaking multi-page historical proofs).
- **Empirical Verification (`poc_c1_03_tier2_spv_at_height.py`):** All 4 vectors + negative controls empirically confirmed (`Vector 1`: `ADMIT` vs NC `at_height=None -> TICKET_PROOF_INVALID`; `Vector 2a/2b/2c`: `ADMIT`/`ADMIT`/`K1=TICKET_PROOF_INVALID, K2=ADMIT` vs NC with custody break `K1=ADMIT, K2=TICKET_PROOF_INVALID`; `Vector 3`: `ORIGIN_STATUS_INCOMPLETE`; `Vector 4`: `NAME_HISTORY_UNAVAILABLE` vs NC `at_height=2 -> ADMIT`).
- **Minimal Surgical Fix:** In `verify_tier2_name_history_page`:
  - Treat the last update with `uh <= at_height` as the target snapshot (running full `name-value.schema.json` + `SL-IDEN-003` + SSRF checks on it once `uh > at_height` or terminal page is reached).
  - Unconditionally evaluate `expected_owner_policy`, `require_writer`, `tip_value_validated`, and `at_height >= registration_height` against the `at_height_*` snapshot (not the tip!) whenever `at_height is not None` — regardless of whether a post-`at_height` custody break occurred.
  - Ignore post-`at_height` `0x15..0x1f` frames once `uh > at_height` (except `0x0b` back-dating checks up to `h_seg`).
  - Carry the optional `at_height_snapshot` in `NameHistoryCursor` (or stop pagination cleanly as soon as the first update `uh > at_height` is authenticated and `at_height` non-expiry is established).

---

### `F-04` [BLOCKER] — `0x13 VOLUNTARY_REBIND` Truncated-History Waiver Promotes Rogue Binding
- **Surface / Hypothesis:** Surface 3 (Origin & Guardianship State Machine) / `H3.2`
- **Locations:** `spec/SPEC-04-origin-and-guardianship.md §6.1`, `tools/seallink_verifier.py:6706–6712`, `6955–7150`
- **Root Cause:** In `verify_origin_and_status`, while a legitimate `0x13` transition is pending (`awaiting_activation == True`), the `B_2` history evaluation truncates `upds_b` at `first_error_height` (`feh_b`) when `nrec_b["history_truncated"] == True` (`:6706–6712`) without failing closed with `ORIGIN_STATUS_INCOMPLETE` for the `awaiting_activation` window. Consequently, an adversary or truncated indexer view hiding post-truncation disqualifying events on `B_2` causes `verify_origin_and_status` to silently waive truncation and promote a rogue binding (`id/rogue3`) to `capacity="autonomous"`.
- **Adversarial Impact:** Account/origin takeover via truncated `B_2` history during `0x13` voluntary rebind activation, bypassing mandatory fail-closed `ORIGIN_STATUS_INCOMPLETE`.
- **Empirical Verification (`poc_c1_04_b2_truncated_hijack.py`):**
  - Exploit (`B_2` `history_truncated=True` at `h=180` while `awaiting_activation=True`): `ADMIT`, promoted rogue binding `id/rogue3` with `capacity="autonomous"`.
  - Negative Control (identical truncation with `awaiting_activation=False`): `REFUSE ORIGIN_STATUS_INCOMPLETE`.
- **Minimal Surgical Fix:** Whenever `nrec_b.get("history_truncated")` is `True` with `first_error_height <= eval_h` on any active or pending `0x13` candidate binding (`awaiting_activation == True`), immediately fail closed with `ORIGIN_STATUS_INCOMPLETE` — never treat a truncated suffix as clean activation history.

---

### `F-05` [HIGH] — R8.5 Cross-Capability `max()` Quota Amplification (100×) & Cross-Window False Refusal
- **Surface / Hypothesis:** Surface 5 (Depth-2 Delegation & R8.5) / `H5.1`
- **Locations:** `spec/SPEC-06-grants-and-delegation.md §3.2`, `tools/seallink_ref.py:3367` (`check_whole_parent_budget_r85`), `tools/seallink_verifier.py:16760,17402,17733`
- **Root Cause:** `check_whole_parent_budget_r85` aggregates parent quota caps across **all** parent capabilities sharing `(kind, resource, unit)` using `max(...)` instead of matching each delegate template capability strictly against the specific parent capability(ies) that it narrows. This causes two opposite security failures:
  1. **Exploit A (100× Quota Amplification):** A parent grant with `ls` (`max=1000` calls) AND `rm` (`max=10` calls) allows a delegator to mint `100` child rows each granting `rm` (`max=10` calls), because R8.5 compares `sum(rm) = 1000` against `max(ls=1000, rm=10) = 1000`! End-to-end `admit_and_reserve` admits an 11th `rm` invocation beyond the parent's `rm` ceiling of 10.
  2. **Exploit B (Cross-Capability Window Contamination):** A parent grant with `action_a` (`window="blocks:100"`) and `action_b` (`window="term"`) causes a completely lawful delegation of `action_b` (`window="term"`) to be **falsely refused** because `blocks:100` from unrelated `action_a` pollutes the global window set.
- **Adversarial Impact:** Unauthorized privilege/budget escalation (e.g., 100× amplification of destructive actions using a high-quota read action on the same parent grant) AND broken liveness for valid multi-capability delegations.
- **Empirical Verification (`poc_c1_05_r85_quota_amplification.py`):**
  - Exploit A: `ls=1000 + rm=10 -> 100 rm rows` passes R8.5 (`True`), and `admit_and_reserve` ADMITs 11/10 `rm` calls.
  - Exploit B: Cross-capability `blocks:100` vs `term` falsely returns `False` on lawful delegation.
  - Negative Control: Single-capability `rm=10` returns `R8.5=False` and `admit_and_reserve` refuses `CONTRACT_TERMS_MISMATCH`.
- **Minimal Surgical Fix:** Partition R8.5 budget accounting per-`(action, target-scope, kind, resource, unit, window)` — or explicitly match each delegate template capability `tcap` against the exact parent capability(ies) `pcap` where `_capability_narrows(tcap, pcap)` holds, and enforce `sum(child_row_budgets_drawing_from(pcap)) <= pcap.quota.max` (and window containment) per `pcap` rather than taking a global `max()` across unrelated actions.

---

### `F-06` [HIGH] — Non-Terminal `TEA` Reorg Deadlock, Multi-Step Equivocation Evasion, & Policy Upgrade Brick
- **Surface / Hypothesis:** Surface 4 (`0x14` Logs & `TrustedEpochAnchor`) / `H4.6`
- **Locations:** `spec/SPEC-05-contracts-and-credentials.md §6`, `tools/seallink_verifier.py:11704–11820`
- **Root Cause:** When a verifier has a persisted warm `log-head` (`ex_head`) AND a non-terminal `trusted_epoch_anchor` (`TEA`), three distinct failures arise in `verify_log_checkpoint`:
  1. **Vector A (Honest-Reorg Deadlock):** Under non-terminal `TEA.seq == 2`, an honest reorg re-anchoring `seq=3` fails with `CHAIN_FRAME_INVALID` (whereas the exact same honest reorg without `TEA` succeeds with `ADMIT`).
  2. **Vector B (Multi-Step Reorg-Equivocation Evasion):** When an equivocating log jumps `p["seq"] >= ex_max_seq + 2` (e.g., `seq 4 -> 6` after an orphaned `seq 4` head) under a non-terminal `TEA`, execution enters `:11772` and aborts with `CHAIN_FRAME_INVALID` at `:11796` **before** reaching equivocation detection at `:11812` — yielding 0 `LOG_COMPROMISED` closures! *(Nuance: single-step `seq == ex_max_seq + 1` is still caught at `:11717` via `p["prev_checkpoint_id"] != ex_state_id`, so evasion specifically targets `seq >= ex_max_seq + 2`.)*
  3. **Vector C (Policy TEA Upgrade Permanent Brick):** When an operator legitimately upgrades their pinned policy TEA from `seq=2` to `seq=3` while `journal` already holds a warm `ex_head` (e.g., advancing to `seq=5`), every valid catch-up proof shape (`leaf1`, `leaf2`, `fallback`) refuses `CHAIN_FRAME_INVALID` — permanently bricking the log on that node!
- **Adversarial Impact:** Operators pinning non-terminal TEAs suffer honest-reorg DoS, permanent lock-out upon routine policy TEA rotation, and missed `LOG_COMPROMISED` equivocation conviction on multi-step jumps.
- **Empirical Verification (`poc_c1_06_nonterminal_tea_reorg_deadlock.py`):** All 3 vectors + negative controls empirically confirmed (`Vector A`: `CHAIN_FRAME_INVALID` vs NC `ADMIT`; `Vector B`: `CHAIN_FRAME_INVALID`, 0 closures vs NC `LOG_COMPROMISED` + closure; `Vector C`: all 3 proof forms `CHAIN_FRAME_INVALID`).
- **Minimal Surgical Fix:** Separate TEA anchor validation (`TEA.seq <= cp.seq`) from warm `ex_head` advancement: once `ex_head` already supersedes `TEA` (`ex_head.max_seq >= TEA.seq`), drive reorg/catch-up/equivocation proofs strictly from `ex_head` (verifying `TEA` compatibility against `ex_head` via RFC 9162 consistency/inclusion if `TEA.seq > old_tea_seq`), and evaluate equivocation (`LOG_COMPROMISED`) before aborting on missing non-terminal TEA catch-up proofs.

---

### `F-07` [HIGH] — `_validate_transport_endpoint` 11 XSS, SSRF, Loopback, & Traversal Bypasses
- **Surface / Hypothesis:** Surface 1 (Wire, SSRF Locators & Transport Endpoints) / `H1.6`
- **Locations:** `spec/SPEC-01-wire-and-crypto.md §7`, `tools/seallink_verifier.py:345` (`_validate_transport_endpoint`)
- **Root Cause:** `_validate_transport_endpoint` uses fragile prefix/substring checks without leading/trailing whitespace rejection, scheme normalization, IPv4/IPv6 canonical parsing, or control/fragment filtering. Eleven dangerous endpoints pass `verify_wire_bytes` on BOTH `Card` (`seallink-card/1`) and `Statement(statement_kind="transport-binding")`:
  - Leading-space-smuggled `javascript:alert(1)` / `data:text/html,...` / `file:///etc/passwd`
  - Decimal/octal/hex/short IPv4 loopback (`http://2130706433/`, `http://0x7f000001/`, `http://127.1/`)
  - IPv4-mapped IPv6 loopback (`https://[::ffff:127.0.0.1]/`, `https://[::ffff:7f00:1]/`)
  - Cloud metadata IP (`http://169.254.169.254/latest/meta-data/`) / link-local / ULA / CGNAT bypasses
  - Backslash / userinfo / fragment smuggling (`https://evil.com\@127.0.0.1/`, `https://127.0.0.1#@safe.example/`)
- **Adversarial Impact:** Stored XSS in web/desktop SealLink clients rendering signed `Card` / `transport-binding` endpoints and SSRF against localhost/cloud metadata endpoints when clients auto-fetch published transport URLs.
- **Empirical Verification (`poc_c1_07_transport_endpoint_xss_ssrf.py`):** `11/11` bypasses accepted on BOTH `Card` and `transport-binding` `Statement`. Negative Control 1: `4/4` unspaced dangerous schemes / plain `127.0.0.1` refused `WIRE_STRING`. Negative Control 2: strict `LocatorUri` refuses `2/2`.
- **Minimal Surgical Fix:** Replace ad-hoc checks in `_validate_transport_endpoint` with strict RFC 3986 / WHATWG URL parsing identical to `LocatorUri`: forbid leading/trailing whitespace, control chars, `\`, `@` userinfo, and `#` fragments; allowlist schemes (`https://`, `wss://`, etc.); parse host via `ipaddress` (rejecting all non-global, loopback, link-local, RFC1918, CGNAT, multicast, unspecified, IPv4-mapped IPv6, and integer/octal/hex IPv4 literals).

---

### `F-08` [HIGH] — `service_id` vs `_NAME_STR_RE` Collision Enables Cross-Host Apex FIDO2 Replay
- **Surface / Hypothesis:** Surface 1 (`webauthn-fido2` & Auth Challenge/Upgrade) / `H1.5`
- **Locations:** `spec/SPEC-01-wire-and-crypto.md §4.1`, `tools/seallink_verifier.py:278` (`_parse_service_origin`), `1990` (`_NAME_STR_RE`), `4849` (`verify_auth_challenge`), `5075` (`verify_auth_upgrade`)
- **Root Cause:** In `verify_auth_challenge:4849` and `verify_auth_upgrade:5075`, when `_parse_service_origin(service_id)` returns `None`, the verifier falls back to `elif eff_exp_rp is not None and _NAME_STR_RE.fullmatch(service_id):` and binds the FIDO2 origin check to the **apex** `https://<expected_rp_id>`. However, `_NAME_STR_RE = ^[a-z0-9][a-z0-9./_-]{0,254}$` (`:1990`) does **NOT** require a valid Namecoin namespace prefix (`id/`, `d/`, `p/`, etc.)! Consequently, ALL FIVE of the following strings fail `_parse_service_origin` (because they have a path, trailing dot, or bare IP without `https://`) AND match `_NAME_STR_RE`:
  - `"evil.other.com/login"`
  - `"app.example.com/login"`
  - `"sub.localhost/login"`
  - `"127.0.0.1"`
  - `"evil.other.com."`
  Every one of them silently falls back to apex `https://example.com` (or `https://localhost`), returning **`ADMIT`** for a FIDO2 assertion minted at the apex origin! Meanwhile, `"app.example.com/login"` presented with a legitimate `https://app.example.com` assertion is rejected (`WIRE_SIGNATURE`).
- **Adversarial Impact:** Cross-host / cross-service WebAuthn assertion replay in both `verify_auth_challenge` and `verify_auth_upgrade`: a phishing/foreign `service_id` like `"evil.other.com/login"` or `"evil.other.com."` replays an assertion collected for apex `https://example.com`, defeating `rp_id`/origin scoping.
- **Empirical Verification (`poc_c1_08_service_id_namestr_fido2_replay.py`):** All five payloads return `ADMIT` against apex origin on `verify_auth_challenge` (`"evil.other.com/login"` also `ADMIT` on `verify_auth_upgrade`); `"app.example.com/login"` @ `https://app.example.com` returns `WIRE_SIGNATURE`. Negative Control: bare `"evil.other.com"` returns `REFUSE AUTH_CHALLENGE_INVALID`.
- **Minimal Surgical Fix:** Restrict the Namecoin-name fallback in `verify_auth_challenge:4849` and `verify_auth_upgrade:5075` to verified Namecoin namespaces (e.g., `^(?:id|d|p)/[a-z0-9][a-z0-9._-]{0,251}$` — forbidding arbitrary host/path strings, IP literals, and trailing dots), and refuse any unrecognized non-origin `service_id` with `AUTH_CHALLENGE_INVALID`.

---

### `F-09` [HIGH] — Tier-1 `stop-at-h_seg` Bypass on P2PKH Theft, Missing `_scan_confirmed_0x0b_breaks` Cutoff, & `16,384` Cliff
- **Surface / Hypothesis:** Surface 2 (Namecoin Ownership Continuity & `0x0b`) / `H2.4`
- **Locations:** `spec/SPEC-02-namecoin-ledger.md §3.3`, `tools/seallink_verifier.py:3143`, `3206`, `3408–3427`, `3914` (`_scan_confirmed_0x0b_breaks`)
- **Root Cause:** Three Tier-1 history-scanning bugs let an adversary brick historical `at_height` verification with `16,385`-update post-theft spam:
  - **`F-09A`:** Spending a stolen name through an `unsupported_script` (e.g., legacy P2PKH) marks `status == "ok"` / `custody_broken` differently at `:3143/:3206` such that `resolve_name(..., at_height=H)` misses the `stop-at-h_seg` early break and scans all `> 16,384` post-theft updates, refusing `NAME_HISTORY_UNAVAILABLE` (whereas an identical P2WPKH theft stops at `h_seg` and returns `ADMIT`).
  - **`F-09B`:** `_scan_confirmed_0x0b_breaks` (`:3914`) does NOT implement `stop-at-h_seg` at all, so scanning `0x0b` breaks on a stolen name flooded with `> 16,384` post-theft updates refuses `NAME_HISTORY_UNAVAILABLE` even after `resolve_name` stopped cleanly!
  - **`F-09C`:** An unbroken (non-stolen) name that accumulates `> max_history_steps` (`16,384`) lifetime updates bricks `resolve_name(..., at_height=H)` even when `H` lies cleanly within the first few updates (`NAME_HISTORY_UNAVAILABLE`).
- **Adversarial Impact:** A name thief using P2PKH (or any `0x0b` scan path) can trivially permanently brick all pre-theft eternal credentials, contracts, and origins via update flooding; long-lived legitimate names also brick historical queries at update `16,385`.
- **Empirical Verification (`poc_c1_09_tier1_history_and_baseline.py`):** `F-09A` P2PKH theft -> `NAME_HISTORY_UNAVAILABLE` (NC P2WPKH theft -> `ADMIT`); `F-09B` `_scan_confirmed_0x0b_breaks` -> `NAME_HISTORY_UNAVAILABLE`; `F-09C` unbroken `> max_history_steps` -> `NAME_HISTORY_UNAVAILABLE`.
- **Minimal Surgical Fix:** Treat any `unsupported_script` custody transition as a valid `h_seg` stop boundary for `at_height < h_seg`; mirror the exact `stop-at-h_seg` early termination inside `_scan_confirmed_0x0b_breaks`; and for unbroken historical queries at `at_height`, stop counting toward `max_history_steps` once `uh > at_height` (or separate pre-`at_height` prefix verification from `0x0b` back-date scanning).

---

### `F-10` [HIGH] — `resolve_role_policy` `has_baseline` Latch Admits Post-`recent_block_height` Rotations
- **Surface / Hypothesis:** Surface 2 (Phase-2 White-Box Discovery)
- **Locations:** `spec/SPEC-02-namecoin-ledger.md §3.3`, `tools/seallink_verifier.py:3644–3697`
- **Root Cause:** In `resolve_role_policy`, `has_baseline` starts `False` (`:3644`) and is only latched to `True` at `:3684` when an update is processed. If a name has no update `<= recent_block_height` (or updates happen strictly after `recent_block_height` when `has_baseline` is still `False`), lines `:3669` and `:3681` (`elif uh <= recent_block_height or not has_baseline:`) allow post-`recent_block_height` updates to **overwrite** the baseline! Consequently:
  - A `K1 -> K2 -> K1` owner/role rotation occurring AFTER `recent_block_height`, OR
  - A `None -> G1` role-key publication occurring AFTER `recent_block_height`,
  is silently admitted as if it were the pre-`recent_block_height` baseline instead of refusing `NAME_OWNER_MISMATCH` / `NAME_ROLE_CHANGED`!
- **Adversarial Impact:** Bypasses the `recent_block_height` anti-front-running / rotation-pinning invariant on grants and role-key resolution, allowing keys newly published or transiently hijacked after `recent_block_height` to authorize back-dated objects.
- **Empirical Verification (`poc_c1_09_tier1_history_and_baseline.py`):** `resolve_role_policy` returns `ADMIT` with the post-`recent_block_height` rotated policy on both `K1 -> K2 -> K1` and `None -> G1` scenarios; negative controls with a pre-`recent_block_height` baseline cleanly refuse `NAME_OWNER_MISMATCH` and `NAME_ROLE_CHANGED`.
- **Minimal Surgical Fix:** Remove `or not has_baseline` from `:3669` and `:3681`. If no confirmed update exists at `uh <= recent_block_height`, refuse (`NAME_NOT_FOUND` / `NAME_ROLE_CHANGED`) rather than promoting a post-`recent_block_height` update into the baseline; and always detect intermediate `K1 -> K2 -> K1` transitions after `recent_block_height` (comparing every intermediate update `uh > recent_block_height`, not just the tip).

---

### `F-11` [HIGH] — `nc_rpc_adapter` `_CONTINUATION_SEAL_KEYS` Typo & Missing Key Falsely Report Active Seals Spent
- **Surface / Hypothesis:** Surfaces 2–3 (Phase-2 White-Box Discovery in live `namecoind` RPC Adapter)
- **Locations:** `tools/nc_rpc_adapter.py:207–215`, `585`
- **Root Cause:** `_CONTINUATION_SEAL_KEYS` (`tools/nc_rpc_adapter.py:207`) contains `"roster_prev_outpoint"` (typo — the actual schema key in `RosterRecord` is **`"prev_roster_outpoint"`**) and completely omits **`"prev_outpoint"`** (the actual schema key in `GuardianRecord`)! When `gettxout` fails or an RPC error occurs while querying those continuation seals, the adapter fails to recognize them as continuation seals and falsely emits `node_reachable=True, absent_from_utxo=True` instead of failing closed (`node_reachable=False, absent_from_utxo=None`).
- **Adversarial Impact:** On live `namecoind` deployments, transient RPC errors or pruned UTXO lookups on `RosterRecord.prev_roster_outpoint` or `GuardianRecord.prev_outpoint` are misclassified as confirmed spends (`absent_from_utxo=True`), corrupting guardianship roster/slot state transitions and risking false durable `guardian_slot` closures.
- **Empirical Verification (`poc_c1_10_rpc_adapter_continuation_keys.py`):**
  - Vector 1 (`RosterRecord.prev_roster_outpoint`): `node_reachable=True, absent_from_utxo=True`.
  - Vector 2 (`GuardianRecord.prev_outpoint`): `node_reachable=True, absent_from_utxo=True`.
  - Negative Control (`status_prev_outpoint`, correctly listed): `node_reachable=False, absent_from_utxo=None`.
- **Minimal Surgical Fix:** Fix `"roster_prev_outpoint"` -> `"prev_roster_outpoint"` and add `"prev_outpoint"` to `_CONTINUATION_SEAL_KEYS` in `tools/nc_rpc_adapter.py:207`, and add unit tests asserting every continuation outpoint key across all schemas is covered.

---

### `F-12` [HIGH] — Ward Guardian `moderator_key` & Hashed `{"p": H}` Arbiter Disjointness Bypasses
- **Surface / Hypothesis:** Surface 4 (Contracts, Verdicts & `0x08` Termination) / `H4.1`, `H4.3`
- **Locations:** `spec/SPEC-05-contracts-and-credentials.md §2.1/§2.2/§3`, `tools/seallink_verifier.py:14859` (`verify_verdict`), `15105–15146` (`verify_termination`)
- **Root Cause:** Two key-disjointness gaps compromise neutral third-party (`moderator` / `arbiter`) isolation on ward contracts:
  1. **Vector 1 (`verify_verdict:14859`):** Checks `mod["moderator_key"] in all_party_pks_v`, where `all_party_pks_v` collects party role keys but **omits the active guardian keys** of a ward party. A ward's guardian can therefore sign a binding `seallink-verdict/1` as the "independent" `moderator_key` (`ADMIT`).
  2. **Vector 2 (`verify_termination:15105–15146`):** When `termination_branch == "arbiter"`, the verifier collects ward guardian `link.grant` pubkeys (and live autonomous ward `link.grant` pubkeys) to exclude them from `arbiter_signing_policy`. However, when a guardian's or emancipated ward's `link.grant` is published in **dormant hashed form `{"p": H}`**, the extractor only inspects cleartext pubkeys and **skips the hashed policy** — allowing the ward's guardian (Vector 2a) or an emancipated ward (Vector 2b) to act as the neutral contract `arbiter` and unilaterally terminate the contract via the `arbiter` branch!
- **Adversarial Impact:** Collusive self-adjudication and unilateral contract termination by a ward's guardian or emancipated ward masquerading as the neutral moderator/arbiter.
- **Empirical Verification (`poc_c1_11_ward_arbiter_moderator_bypass.py`):**
  - Vector 1 (ward guardian as `moderator_key` in `verify_verdict`): `ADMIT` (NC autonomous party key: `REFUSE WIRE_SIGNATURE`).
  - Vector 2a (`verify_termination(arbiter)` with hashed guardian `link.grant = {"p": H}`): `ADMIT` (NC unhashed guardian `link.grant`: `REFUSE WIRE_SIGNATURE`).
  - Vector 2b (`verify_termination(arbiter)` with hashed emancipated ward `link.grant = {"p": H}`): `ADMIT`.
- **Minimal Surgical Fix:**
  - In `verify_verdict`, include ALL active guardian `link.*` / `owner_policy` x-only keys of every ward party in `all_party_pks_v` (matching `verify_termination`).
  - In `verify_termination` (and `verify_verdict`), whenever a party/guardian `link.grant` (or any role field) is a dormant hash `{"p": H}`, compute `H(arbiter_signing_policy)` (and `H(sub-policies)` / individual `H({"m": 1, "pks": [pk]})` for every key in `arbiter_signing_policy`) and refuse if ANY hash equals `H` — or require cleartext disclosure of dormant `link.grant` whenever the `arbiter` branch is invoked.

---

### `F-13` [HIGH] — `verify_rc1_gate --promoted-from` Supply-Chain Tampering & Python Import Shadowing Bypass
- **Surface / Hypothesis:** Surface 5 (Release Promotion & Supply-Chain Gate) / `H5.10`
- **Locations:** `CONFORMANCE.md`, `tools/verify_rc1_gate.py:800` (`verify_promoted_from`)
- **Root Cause:** `verify_promoted_from()` enforces RC-to-Final immutability using an incomplete path allowlist/diff list that omits critical verification, conformance, and dependency files AND ignores native extensions / package-directory shadowing inside `tools/`:
  1. `conformance/traces-regtest/run_traces_regtest.py` (regtest conformance harness) — **not checked!**
  2. `conformance/floor.json` (minimum conformance vector/refusal floor) — **not checked!**
  3. `tools/requirements-ci.txt` (hash-pinned CI dependency lockfile) — **not checked!**
  4. `tools/seallink_verifier.cpython-312-x86_64-linux-gnu.so` (C extension shadowing `seallink_verifier.py` in Python's import precedence!) — **not checked!**
  5. `tools/seallink_verifier/__init__.py` (package directory shadowing `seallink_verifier.py`!) — **not checked!**
  *(Note: `conformance/implementer-signers`, planned for RC1, is likewise absent from the `verify_promoted_from` check list.)*
- **Adversarial Impact:** A compromised release build or malicious PR during the `v1.0.0-rcN -> v1.0.0` promotion window can backdoor the verifier via `.so` / package shadowing, weaken `floor.json`, hijack `requirements-ci.txt`, or neuter regtest traces while passing `verify_rc1_gate.py --promoted-from` with exit `0`.
- **Empirical Verification (`poc_c1_12_rc1_promotion_gate_bypass.py`):**
  - Exploit: `verify_promoted_from()` returns `PASS` despite tampering/planting all 5 files above.
  - Negative Control: A 1-byte edit to `tools/seallink_verifier.py` is cleanly caught (`Promotion forbids Python script modifications across RC -> Final`).
- **Minimal Surgical Fix:** Invert `verify_promoted_from` from a partial denylist to a **strict whole-tree diff allowlist**: diff the entire repository tree between `rcN` and `v1.0.0`, forbid ANY added, deleted, or modified file outside the exact metadata-retagged Markdown/schema/registry files (allowing ONLY the exact version-string diff hunks in those files), and explicitly forbid any new files under `tools/`, `conformance/`, `schemas/`, `registry/`, `spec/`, or `profiles/`.

---

### `F-14` [HIGH] — `verify_log_fraud` Drops `L_0` `log_root_height` on Intermediate Handover Epoch `L_1`
- **Surface / Hypothesis:** Surface 4 (`0x14` Logs & `0x0b` Back-Date Defense) / `H4.7`, `H4.9`
- **Locations:** `spec/SPEC-05-contracts-and-credentials.md §6`, `tools/seallink_verifier.py:12175–12214`, `12355`
- **Root Cause:** In a 3-epoch handover lineage `L_0 (h_cp1=20) -> L_1 (h=35,36) -> L_2 (h=40,45)` where a custody break occurred at `h_seg=30` and an attacker publishes a post-break `0x0b(role="log_seal", h_c=35)` on `L_1`, `_authenticate_predecessor_chain` accurately resolves `fraud_log_root_h = 20` (`L_0`'s `h_cp1`). However, at line `12355`:
  ```python
  cp_f_root_h: int | None = fraud_log_root_h if cp_p["log_id"] == log_id else None
  ```
  When Mode 3 (`illegal_reversion`) verifies `cp_a` belonging to intermediate epoch `L_1` (`cp_p["log_id"] == L_1 != L_2 == log_id`), line `12355` **drops** `fraud_log_root_h` to `None`! `_verify_cp(cp_a)` falls back to `L_1`'s local genesis height `35 >= h_seg=30`, erroneously accepts the attacker's post-break `0x0b` as valid against `L_1`, and returns `REFUSE CRED_ISSUER_CLOSED` instead of convicting the equivocating log with `LOG_COMPROMISED`!
- **Adversarial Impact:** A compromised log operator / thief who hands over `L_0 -> L_1 -> L_2` and breaks custody at `h_seg > h_cp1(L_0)` can inoculate earlier handover epochs `L_1` against Mode-3 fraud conviction by emitting a post-break `0x0b(role="log_seal")`.
- **Empirical Verification (`poc_c1_13_fraud_log_root_height_and_journal.py`):**
  - Exploit: Mode-3 `illegal_reversion` fraud proof across `L_0 -> L_1 -> L_2` with `h_seg=30` and `0x0b(h_c=35)` returns `REFUSE CRED_ISSUER_CLOSED` (0 fraud convictions).
  - Negative Control: Same proof without `0x0b` returns `ADMIT` + durable `LOG_COMPROMISED` conviction.
- **Minimal Surgical Fix:** Pass `fraud_log_root_h` (`L_0`'s authenticated `h_cp1`) to `_verify_cp` for **every** epoch `cp_p["log_id"] in valid_log_ids` (the entire authenticated handover lineage), not only when `cp_p["log_id"] == log_id`.

---

### `F-15` [HIGH] — `agent/session` Emergency `halt` Bricked at `max="0"` & `checkpoint`/`halt` Bypass `contract.config_sha256`
- **Surface / Hypothesis:** Surfaces 4–5 (`agent/session` Action Profile & Framework `config_sha256`) / `H4.2`, `H5.3`
- **Locations:** `spec/SPEC-06-grants-and-delegation.md`, `tools/seallink_verifier.py:832–855`, `17415`, `18615`
- **Root Cause:** Two distinct bugs in `agent/session` handling:
  - **`F-15A` (Emergency `halt` bricked at `max="0"`):** While `tools/seallink_verifier.py:835,852` explicitly sets `reserve=0` for `agent/session op="halt"` so emergency halts never fail due to exhausted starts/duration, the quota limit check compares `0 <= int(max)` / enforces `max > 0` (or rejects zero-max quotas before applying the `reserve=0` exemption), causing `admit_and_reserve` to refuse emergency `halt` with `QUOTA_EXCEEDED` whenever `max="0"`!
  - **`F-15B` (`checkpoint`/`halt` bypass `contract.config_sha256`):** Line `17415` only checks `contract_config_sha256` binding when `inv_arguments.get("op") == "start"` — omitting `op="checkpoint"` and `op="halt"`. An invocation for `checkpoint` or `halt` under a contract lacking `config_sha256` (or mismatching it) returns **`ADMIT`** instead of `CONTRACT_CONFIG_MISMATCH`!
- **Adversarial Impact:** Operators attempting to issue a `max="0"` halt-only emergency grant brick emergency shutdown (`F-15A`), while untethered `checkpoint`/`halt` invocations bypass mandatory framework `config_sha256` pinning (`F-15B`).
- **Empirical Verification (`poc_c1_14_agent_session_mail_export_seams.py`):**
  - `F-15A`: `agent/session halt` with `max="0"` -> `REFUSE QUOTA_EXCEEDED` (NC `max="1"` -> `ADMIT`, `reserve=0`).
  - `F-15B`: `checkpoint` & `halt` omitting `contract.config_sha256` -> BOTH `ADMIT` (NC `start` -> `REFUSE CONTRACT_CONFIG_MISMATCH`).
- **Minimal Surgical Fix:** Bypass quota exhaustion checks cleanly whenever effective `reserve == 0` for `agent/session op="halt"` (even when `max == "0"`), and enforce `contract.config_sha256` unconditionally across ALL `agent/session` ops (`start`, `checkpoint`, `halt`) matching `verify_session_open:18615`.

---

### `F-16` [MEDIUM] — Premature & Swallowed Journal Mutations (`verify_log_fraud`, `verify_member_entry_proof`, `verify_artifact_ticket`)
- **Surface / Hypothesis:** Surfaces 4–5 (Zero-Pre-Auth Mutation & Journal Fencing) / `H4.9`, `H4.10`, `H5.2`, `H5.6`
- **Locations:** `tools/seallink_verifier.py:12082–12360` (`verify_log_fraud`), `13648–13654` (`verify_artifact_ticket`), `15396` (`verify_member_entry_proof`)
- **Root Cause:** Three secondary pre-authentication / error-swallowing journal bugs:
  - **`F-16A` (`verify_log_fraud`):** Calls `verify_log_checkpoint(..., journal=journal)` on an invalid Mode-4 proof, writing a durable `log_seal` closure (`journal.pos: 0 -> 1`) BEFORE refusing `CHAIN_FRAME_INVALID`.
  - **`F-16B` (`verify_member_entry_proof:15396`):** Runs `verify_set_entry(..., journal=journal)` — writing a durable `SEAL_SPENT` closure (`journal.pos: 0 -> 1`) — BEFORE line `15414` checks `_name_pin_equal` against the expected issuer! *(Note: `CertEntry` has no `seal` field, so `SEAL_SPENT` pre-match mutation occurs specifically on `MemberEntry`.)*
  - **`F-16C` (`verify_artifact_ticket:13648–13654`):** The `provisional_revocations` gossip loop runs BEFORE notarization verification: (1) on an untrusted ticket it writes `CRED_ISSUER_CLOSED` (`pos: 0 -> 1`) pre-verification, and (2) when the journal becomes fenced mid-call right before `:13648` and no subsequent trusted notarization re-triggers a journal write, line `13653` catches and swallows `JOURNAL_FENCED` via `continue`, returning **`ARTIFACT_POLICY_DENIED`** instead of propagating **`JOURNAL_FENCED`** as mandated by `PROFILE-artifact-v1 §2.5`! *(Nuance: if a trusted notarization DOES follow `:13648`, `verify_notary_act` subsequently detects `write_token_active == False` and returns `JOURNAL_FENCED`.)*
  - *(Corroborating code observation: `verify_federation_disclosure:20679` also forwards `journal` into Phase-2 `origin_bundle` evaluation prior to full disclosure authorization.)*
- **Adversarial Impact:** Spurious journal closures on rejected inputs and violation of mandatory `JOURNAL_FENCED` propagation in Gatekeeper ticket verification.
- **Empirical Verification (`poc_c1_13_fraud_log_root_height_and_journal.py`):** Confirmed `F-16A` (`CHAIN_FRAME_INVALID`, `pos=1`), `F-16B` (`SEAL_SPENT`, `pos=1`), and `F-16C` (`pos=1` pre-auth mutation; fenced call returns `ARTIFACT_POLICY_DENIED` while `journal.check_continuity() == "JOURNAL_FENCED"`).
- **Minimal Surgical Fix:** Stage/defer journal closures inside `verify_log_fraud`, move `_name_pin_equal` before `verify_set_entry` in `verify_member_entry_proof`, and in `verify_artifact_ticket:13653` immediately propagate `JOURNAL_FENCED` / `JOURNAL_LOST` instead of `continue` (and run gossip verification read-only until ticket/notary trust checks succeed).

---

### `F-17` [MEDIUM] — `mail/read` Unchecked `max_bytes`/`sender_domain` & Export Secret-Path Denylist Bypasses
- **Surface / Hypothesis:** Surface 5 (Host Payload Bindings & `service-migration`) / `H5.3`, `H5.8`
- **Locations:** `spec/SPEC-06-grants-and-delegation.md`, `spec/SPEC-07-optional-modules.md §2.1`, `tools/seallink_verifier.py:98–145` (`_is_forbidden_export_item`), `16949–16980`
- **Root Cause:**
  - **`F-17A` (`mail/read:16960`):** When a grant's `mail/read` capability has `where={}`, the verifier never cross-checks client-supplied `arguments["max_bytes"]` or `arguments["sender_domain"]` against `actual_message_meta`, returning `True` even when the actual message exceeds `arguments["max_bytes"]` or comes from a different `sender_domain`. (Contrast `folder`, which IS unconditionally bound even when `where={}`!)
  - **`F-17B` (`_is_forbidden_export_item:131`):** Uses narrow filename/segment regexes that miss 5 common secret/credential path patterns: `"mail/secrets/"` (trailing slash directory), `"secrets"` (bare root dir), `".seallink"` (hidden app data dir), `"keys"` (bare keys dir), and `"mail/.env/creds.json"` (nested under `.env/`).
- **Adversarial Impact:** Clients relying on `mail/read` invocation arguments to constrain message size/sender fail open when `where={}` (`F-17A`), and migration export bundles can leak private keys or secret directories past the export denylist (`F-17B`).
- **Empirical Verification (`poc_c1_14_agent_session_mail_export_seams.py`):** `F-17A` `where={}` returns `True` (NC with `where.max_bytes` returns `False`); `F-17B` `5/5` secret paths allowed (NC `3/3` blocked).
- **Minimal Surgical Fix:** Bind client-supplied `arguments["max_bytes"]` and `arguments["sender_domain"]` unconditionally against `actual_message_meta` on `mail/read` whenever supplied, and broaden `_is_forbidden_export_item` (plus `SPEC-07 §2.1`) to strip trailing slashes and forbid ANY path segment matching `secrets`, `keys`, `.env`, `.seallink`, `.ssh`, `.gnupg`, or credential file extensions anywhere in the path hierarchy.

---

### `F-18` [MEDIUM] — Origin State-Machine Edge Bugs (`Step-3` `last_idx` Desync & Historical `at_time=None` Live-Tip Brick)
- **Surface / Hypothesis:** Surface 3 (Origin & Guardianship) / `H3.2`, `H3.7`
- **Locations:** `spec/SPEC-04-origin-and-guardianship.md §4/§6`, `tools/seallink_verifier.py:5912` (`_check_b2_step3_activated_onchain`), `6428` (`verify_origin_and_status`)
- **Root Cause:**
  - **`F-18a` (`:5912`):** `_check_b2_step3_activated_onchain` uses full `_parse_update_value` (schema + SSRF checks) ONLY on `idx == last_idx` and `_parse_update_value_jcs_only` on earlier updates. Thus an update `u1` at `h=20` carrying `link.origin == origin_id` PLUS an SSRF relay `wss://127.0.0.1` fails at `until_h=20` (`False`), yet **retroactively becomes valid (`True`)** at `until_h=30` once a benign renewal `u2` shifts `last_idx`!
  - **`F-18b` (`:6428`):** Calling `verify_origin_and_status(ward_bundle, chain, at_height=20, at_time=None)` on a minor origin AFTER the live tip has crossed `majority_unix` (e.g., at `h=50`, tip `h=100`) falls back to the live-tip `credible_utc_interval` instead of `block_times[str(at_height)]` and refuses `GUARDIAN_TRANSFER_PENDING`, bricking historical ward contract verification!
- **Adversarial Impact:** Non-monotonic `0x13` activation verdicts across heights (`F-18a`) and broken historical verification of pre-majority ward contracts once the ward reaches age 18 (`F-18b`).
- **Empirical Verification (`poc_c1_15_origin_and_misc_medium_seams.py`):** `F-18a`: `at20=False, at30=True`; `F-18b`: `at_time=None -> GUARDIAN_TRANSFER_PENDING` (NC `at_time=block_times["20"]` resolves `"ward"` cleanly).
- **Minimal Surgical Fix:** Apply uniform activation-value validation to the exact update that activates `link.origin` (independent of whether subsequent updates exist), and when `at_height is not None and at_time is None`, derive historical `at_time` from `chain.block_times[str(at_height)]` rather than live-tip `credible_utc_interval`.

---

### `F-19` [MEDIUM] — Consolidated Protocol Consistency & Validation Seams (5 Sub-Findings)
- **Surface / Hypothesis:** Surfaces 1, 4, 5 / `H1.1`, `H1.2`, `H4.2`, `H4.6`, `H5.5`
- **Locations:** `tools/seallink_verifier.py:1294`, `2171`, `3285`, `11841`, `14897`
- **Root Cause & Empirical Verification (`poc_c1_15_origin_and_misc_medium_seams.py`):**
  - **`F-19a` (`FencedJournal.check_continuity:1294`):** When external CAS witness advances ahead of a stale node (`witness_pos > pos`, `write_token_active == True`), returns `JOURNAL_LOST` instead of `JOURNAL_FENCED` (NC `write_token_active=False -> JOURNAL_FENCED`), breaking fencing distinction in automated recovery.
  - **`F-19b` (`verify_verdict:14897`):** Accepts a `seallink-verdict/1` whose `0x03` `anchor_txid` points to an **orphaned** transaction (whose `block_hash` is absent from `chain.blocks`) with an empty/legacy non-Witness-`W` witness -> `ADMIT` (NC wrong `0x03` commitment -> `CHAIN_FRAME_INVALID`).
  - **`F-19c` (`verify_wire_bytes(allow_untyped=True):2171`):** An unsorted `ClauseObject` carrying LF in `text` (`{"title":"t","text":"a\nb"}`) returns `WIRE_STRING` instead of `WIRE_NOT_CANONICAL` (NC sorted `{"text":"a\nb","title":"t"}` passes), violating Step 2b/2c error precedence.
  - **`F-19d` (`_check_name_value_disjointness:3285`):** For a 2-of-2 multisig `owner_policy`, publishing dormant `link.grant = {"p": H(1-of-2 same keys)}` with altered threshold `m'=1 != m=2` bypasses `SL-IDEN-003` (`True`; NC `m'=2 -> False`), allowing owner-key reuse under a lowered threshold!
  - **`F-19e` (`verify_log_checkpoint:11841,11863`):** On a cold start (no `ex_head`), passing a completely bogus `head_consistency_proof` is silently ignored and returns `ADMIT` (NC warm head `seq 1->2` refuses `CHAIN_FRAME_INVALID`).
- **Minimal Surgical Fix:** Return `JOURNAL_FENCED` on `witness_pos > pos` in `check_continuity`; enforce active-chain `_tx_confirmed_height` + `_tx_satisfies_witness_w` on `verify_verdict`'s `0x03` anchor tx; run canonical key-order check before strict-no-LF string check on `ClauseObject`; in `_check_name_value_disjointness`, test all thresholds `1 <= m' <= len(op_xs)` (plus single-key `1-of-1` subsets for each `x in op_xs`); and reject any superfluous invalid `head_consistency_proof` on cold start.

---

## 4. Detailed Class II Findings (Confirmed Spec-Only / Clean-Room Divergences)

These vulnerabilities are defended in Python `tools/seallink_verifier.py` / `tools/seallink_ref.py`, **but** a conforming Go/Rust clean-room implementation written strictly from `spec/` + `schemas/` IS exploitable or diverges in consensus/state hashes.

### `C2-01` [HIGH] — Mode 4 `seallink-log-fraud/1` Missing `cp_next.seq == 1` Guard Allows Honest-Log Framing
- **Surface / Hypothesis:** Surface 4 / `H4.8`
- **Spec / Schema Gap:** `schemas/log.schema.json#/$defs/LogFraudProof` (`mode == "invalid_handover_or_chain"`) and `SPEC-05 §6` make `cp_prev` optional without explicitly requiring `cp_next.seq == 1` whenever `cp_prev` is omitted!
- **Clean-Room Exploit (`poc_c2_01_mode4_genesis_framing_and_fido2_default.py`):** An attacker takes ANY honest `seq == 2` checkpoint from a legitimate log, omits `cp_prev`, and submits it as a Mode-4 fraud proof. It passes strict Draft 2020-12 schema validation (`VALID`), and a clean-room verifier following `SPEC-05 §6` literally compares `seq=2`'s `prev_log_outpoint` against `genesis_seal_outpoint`, finds a mismatch, and **permanently convicts the honest log as `LOG_COMPROMISED`!** Python ref defends (`CHAIN_FRAME_INVALID`).
- **Fix:** Add an `allOf` `if/then` constraint to `schemas/log.schema.json#/$defs/LogFraudProof` (`not required ["cp_prev"] => cp_next.payload.seq == 1`) AND state explicitly in `SPEC-05 §6` that omitting `cp_prev` in Mode 4 is valid **strictly iff** `cp_next.seq == 1` (`CHAIN_FRAME_INVALID` otherwise).

### `C2-02` [HIGH] — `SPEC-01 §4.1:93` Omits Default `expected_hosts = {expected_rp_id}`
- **Surface / Hypothesis:** Surface 1 / `H1.4`
- **Spec Gap:** `SPEC-01 §4.1` describes checking `origin` host against `expected_hosts`, and when `expected_hosts` is not configured by the caller, fails to state the mandatory default **`expected_hosts = {expected_rp_id}`** (allowing a clean-room verifier to accept any subdomain `*.<expected_rp_id>` such as `https://evil-sub.example.com`!).
- **Clean-Room Exploit (`poc_c2_01_mode4_genesis_framing_and_fido2_default.py`):** Clean-room suffix matching accepts `https://evil-sub.example.com` (`True`), whereas Python ref defaults `expected_hosts = {expected_rp_id}` and refuses `WIRE_SIGNATURE`.
- **Fix:** Normatively require in `SPEC-01 §4.1` that whenever `expected_hosts` is omitted or empty, verifiers MUST default to `{expected_rp_id}` (exact host match; subdomains MUST be explicitly enumerated).

### `C2-03` [MEDIUM] — `SPEC-04 §6.1` Omits Open-Gap `(h_13 + D, h_act)` Alien `link.origin` Check
- **Surface / Hypothesis:** Surface 3 / `H3.1`
- **Spec Gap:** `SPEC-04 §6.1` specifies checking `B_2` at `h_13 + D` and `h_act` without explicitly mandating rejection of an alien `link.origin != origin_id` published inside the open interval `(h_13 + D, h_act)`.
- **Verification (`poc_c2_02_spec_cleanroom_divergences.py`):** Clean-room admits (`True`), whereas Python ref rejects (`False`).
- **Fix:** Explicitly state in `SPEC-04 §6.1` that any owner-authored `link.origin != origin_id` on `B_2` across the entire closed range `[h_offer, h_act]` (including `(h_13 + D, h_act)`) disqualifies activation.

### `C2-04` [MEDIUM] — `Vout == 0xFFFFFFFF` `uint32` Wraparound & `member_entry_seal` Journal Commitment Split
- **Surface / Hypothesis:** Surface 5 / `H5.1`, `H5.2`
- **Schema / Spec Gap:**
  1. `schemas/common.schema.json#/$defs/Vout` permits `maximum: 4294967295` (`0xFFFFFFFF`). Because `0x01` issuance linkage uses `(seal.txid, seal.vout + 1)`, Go `uint32` / Rust `u32` wrapping addition wraps `0xFFFFFFFF + 1 -> 0`, aliasing vout `0`!
  2. `schemas/invocation.schema.json#/$defs/JournalEntry` documents `member_entry_seal` on `session-state` as "Optional", without normatively mandating when it MUST be included vs omitted — causing two conforming implementations to compute **divergent `FencedJournal.commitment` hashes** for the same session!
- **Verification (`poc_c2_02_spec_cleanroom_divergences.py`):** Schema accepts `vout == 0xFFFFFFFF` (`(0xFFFFFFFF + 1) & 0xFFFFFFFF == 0`), and omitting vs including `member_entry_seal` produces distinct `j_cr.commitment != j_py.commitment`.
- **Fix:** Cap `RevocableSeal.vout` / `Seal.vout` at `4294967294` (or `<= 65535` / checked non-overflowing `uint32`), and make `member_entry_seal` **MANDATORY** whenever a bearer session is backed by a `member_class` grant carrying a `MemberEntry.seal` (and **FORBIDDEN** otherwise).

### `C2-05` [MEDIUM] — `PROFILE-artifact-v1 §3.1` Omits `target(nBits)` Sign-Bit/Overflow Rules & Off-By-One `B >= 20160`
- **Surface / Hypothesis:** Surface 2 / `H2.5`
- **Spec Gap:** `profiles/PROFILE-artifact-v1.md §3.1:96,101` references `target(nBits)` without defining signed-compact decoding (`nBits & 0x00800000 != 0 -> invalid/0`) or 256-bit overflow rejection (in fixed-width `uint256`, `0x2200FF01` wraps mod $2^{256}$ to `0x01 << 248 <= powLimit`!). Additionally, line 58's parenthetical `(all mainnet epochs B >= 20160)` is **off by one epoch**: `namecoin_retarget_ancestor_height(18144 + 2016, "main") == 18143 == B - 1`, so `B - 1` actually starts at **`B >= 18144`**!
- **Verification (`poc_c2_02_spec_cleanroom_divergences.py`):** Confirmed naive `0x1D80FFFF` and fixed-u256 `0x2200FF01` wrap accept vs Python rejection, and confirmed `namecoin_retarget_ancestor_height(20160, "main") == 18143 == 18144 - 1`.
- **Fix:** Add an explicit normative `compact_to_target(nBits)` algorithm in `PROFILE-artifact-v1 §3.2` (rejecting sign bit `0x00800000`, `mant == 0`, and 256-bit overflow `exp > 34 or (mant > 0xff and exp > 33) or (mant > 0xffff and exp > 32)`), and fix line 58 `(all mainnet epochs B >= 18144)`.

### `C2-06` [MEDIUM] — `SPEC-07 §2.1:30` Omits Per-Segment Leading-Space Trim in Export Denylist
- **Surface / Hypothesis:** Surface 5 / `H5.8`
- **Spec Gap:** `SPEC-07 §2.1` omits per-segment leading/trailing whitespace trimming when matching forbidden export filenames/segments (`"mail/ .env.local"`, `"mail/ secrets/key.txt"`, `"mail/ id_rsa"`, `"mail/ .."`).
- **Verification (`poc_c2_02_spec_cleanroom_divergences.py`):** `4/4` bypasses accepted by a literal `SPEC-07 §2.1` clean-room implementation (Python ref blocks `4/4`).
- **Fix:** Mandate per-segment whitespace trimming (or reject any leading/trailing ASCII whitespace in path segments outright) in `SPEC-07 §2.1`.

### `C2-07` [MEDIUM] — `SL-IDEN-003` Compressed-vs-X-Only Sort Inversion on Dormant `owner_policy`
- **Surface / Hypothesis:** Surface 1 / `H1.2`
- **Spec Gap:** `owner_policy` multisig `pks` are sorted as 33-byte **compressed** pubkeys (`02...` < `03...`), whereas `ThresholdPolicy` `pks` are sorted as 32-byte **x-only** pubkeys. Whenever a `02` key has a larger x-coordinate than a `03` key (e.g., `024ec0...` < `03409a...`, but `4ec0...` > `409a...`), hashing `owner_policy`'s stripped x-only pubkeys without **re-sorting** misses a dormant `{"p": H}` `SL-IDEN-003` violation!
- **Verification (`poc_c2_02_spec_cleanroom_divergences.py`):** Demonstrated live compressed-vs-x-only sort inversion (`cpk_a < cpk_b and xpk_a > xpk_b`): un-resorted clean-room misses `SL-IDEN-003`, whereas Python (`:3288`) re-sorts `op_xs` and catches it.
- **Fix:** Explicitly specify in `SPEC-02 §3.3` / `SPEC-03` that dormant `SL-IDEN-003` comparison MUST strip the `02`/`03` prefix AND **re-sort the resulting x-only pubkeys lexicographically** (and per `F-19d`, check all thresholds `1 <= m' <= len(op_xs)` and individual 1-of-1 key hashes).

---

## 5. Complete Phase-1 Hypothesis Disposition & Class III (`VERIFIED — NO EXPLOIT FOUND`) Inventory

Every one of the **43** blind Phase-1 hypotheses (`H1.1`–`H5.10`) from `HYPOTHESES.md` (Commit #1) was empirically audited against unmodified `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`:

| Hyp | Surface | Final Classification | Linked Finding(s) / Verified Spec & Code Defense |
|---|---|---|---|
| `H1.1` | S1 | **Class I (M)** + Class III | **`F-19c`** (`ClauseObject` error code `WIRE_STRING` vs `WIRE_NOT_CANONICAL`); `x-seallink-allow-lf` path scoping verified sound (`seallink_verifier.py:2140-2190`). |
| `H1.2` | S1 | **Class I (M)** + **Class II (M)** | **`F-19d`** (dormant `m'!=m` multisig bypass) + **`C2-07`** (x-only re-sort); `nostr.names.<other>` disjointness verified sound. |
| `H1.3` | S1 | **Class III — VERIFIED** | `seallink_ref.cbor_decode_deterministic` strictly enforces RFC 8949 §4.2.1 minimal integer lengths, length-first canonical map key ordering, duplicate-key rejection, and bans indefinite lengths. |
| `H1.4` | S1 | **Class II (H)** + Class III | **`C2-02`** (missing default `{expected_rp_id}` in `SPEC-01 §4.1`); `clientDataJSON` I-JSON parsing & exact host/port checks verified sound in Python. |
| `H1.5` | S1 | **Class I (H)** | **`F-08`** (`service_id` vs `_NAME_STR_RE` apex fallback in `verify_auth_challenge` & `verify_auth_upgrade`). |
| `H1.6` | S1 | **Class I (H)** + Class III | **`F-07`** (11 `_validate_transport_endpoint` bypasses); `LocatorUri` (`magnet:`, `ipfs://`, `sftp://`, `seallink://`) & `nostr.relays` verified sound. |
| `H1.7` | S1 | **Class III — VERIFIED** | Step 7b module gating, Step 9b.3 `WIRE_KEY`, and Step 9b.6 `CHAIN_SCRIPT_UNSUPPORTED` reject invalid inputs cleanly without unhandled exceptions. |
| `H1.8` | S1 | **Class III — VERIFIED** | Step 9a `_contains_fido2_policy` skips opaque `details`/`arguments`/`claims` maps and strictly gates canonical policy paths. |
| `H2.1` | S2 | **Class III — VERIFIED** | Witness Profile `W` `CastToBool` (including negative zero `0x80` -> false) and `<= 520` B stack push limits enforced in `seallink_ref.py`. |
| `H2.2` | S2 | **Class III — VERIFIED** | `both_of_2` `BranchKeySpec` ordering, BIP-147 `NULLDUMMY`, and `guardian_slot_pending` `<D>` witness layout enforced in `seallink_ref.py`. |
| `H2.3` | S2 | **Class III — VERIFIED** | `0x0e` stage-2 activation enforces `nVersion >= 2`, BIP-68 CSV `nSequence`, and `h_act >= h_pend + D`. |
| `H2.4` | S2 | **Class I (H)** + Class III | **`F-09`** (P2PKH `stop-at-h_seg`, `_scan_confirmed_0x0b_breaks`, `> 16,384` cliff); `OP_NAME_FIRSTUPDATE` `SLNK` & streaming `h_seg` verified sound. |
| `H2.5` | S2 | **Class II (M)** + Class III | **`C2-05`** (`compact_to_target` sign/overflow & `B >= 20160` vs `18144`); SegWit `parent_coinbase` & `CAuxPow::check` verified sound. |
| `H2.6` | S2 | **Class I (B)** + Class III | **`F-03`** (Tier-2 SPV `at_height` 4-vector collapse); non-`at_height` pagination & same-block `tx_index` ordering verified sound. |
| `H2.7` | S2 | **Class III — VERIFIED** | Binary-safe `CNameScript` parser preserves raw non-UTF-8 pushes and renders non-owner updates inert across Tier-1 & Tier-2. |
| `H3.1` | S3 | **Class II (M)** | **`C2-03`** (`SPEC-04 §6.1` open-gap `(h_13 + D, h_act)` alien `link.origin`; Python defends). |
| `H3.2` | S3 | **Class I (B)** + **Class I (M)** | **`F-04`** (`B_2` truncated history waived while `awaiting_activation=True`) + **`F-18a`** (Step-3 `last_idx` desync). |
| `H3.3` | S3 | **Class III — VERIFIED** | State-4 emancipation checks pubkey disjointness across ALL historical/superseded `0x0c` bindings and `BranchKeySpec` x-coordinates. |
| `H3.4` | S3 | **Class III — VERIFIED** | Status-spine rejects duplicate `capacity/1` and `capacity/1` on guardian-less `person`/`agent` origins. |
| `H3.5` | S3 | **Class III — VERIFIED** | `0x10` cancellation lockout boundaries and adult-privacy `majority_commitment` disambiguation verified sound (`at_time=None` covered in `F-18b`). |
| `H3.6` | S3 | **Class III — VERIFIED** | `0x0f` roster slot duplication, straddle spends, `0x12` replay, and premature `0x0d` cleanly rejected in `seallink_verifier.py` (see `F-11` for live RPC adapter bug). |
| `H3.7` | S3 | **Class I (M)** + Class III | **`F-18b`** (`at_height, at_time=None` live-tip majority fallback); tip-level `guardian_slot` closures & post-`h_anchor` `0x0f` properly scoped. |
| `H3.8` | S3 | **Class III — VERIFIED** | `guardian_approvals[]` extra-slot bypass, cross-slot shared signer keys, and human-minor `indefinite` term rejected by `seallink_verifier.py`. |
| `H4.1` | S4 | **Class I (H)** + Class III | **`F-12` Vector 1** (`verify_verdict` ward guardian as `moderator_key`); party key-disjointness verified sound. |
| `H4.2` | S4 | **Class I (H)** + **Class I (M)** | **`F-15B`** (`agent/session` `checkpoint`/`halt` omit `config_sha256`) + **`F-19b`** (`verify_verdict` orphaned/non-W `0x03`). |
| `H4.3` | S4 | **Class I (H)** + Class III | **`F-12` Vector 2** (`verify_termination(arbiter)` hashed `{"p": H}` guardian/emancipated bypass); `spend_txid` branch & `vin` checks verified sound. |
| `H4.4` | S4 | **Class III — VERIFIED** | RFC 9162 §2.1.3 audit path & §2.1.4.2 consistency proof edge cases (power-of-2, `first==second`, `first==0`, bit folding) verified sound in `seallink_ref.py`. |
| `H4.5` | S4 | **Class I (B)** | **`F-01`** (Pre-TEA shadow `0x14` log forgery with zero `log_seal` and alien issuer/role). |
| `H4.6` | S4 | **Class I (H)** + **Class I (M)** | **`F-06`** (Non-terminal TEA reorg deadlock, multi-step equivocation evasion, policy TEA upgrade brick) + **`F-19e`** (cold-start bogus consistency proof). |
| `H4.7` | S4 | **Class I (H)** + Class III | **`F-14`** (`verify_log_fraud:12355` drops `L_0` `log_root_height` on `L_1`); warm-handover `verify_log_checkpoint` propagates `log_root_height` properly. |
| `H4.8` | S4 | **Class II (H)** | **`C2-01`** (Mode-4 schema/`SPEC-05 §6` omit `cp_next.seq == 1` when `cp_prev` omitted; Python ref defends). |
| `H4.9` | S4 | **Class I (H)** + **Class I (M)** | **`F-14`** + **`F-16A`** (`verify_log_fraud` premature journal closure on refuse); Mode-2/3 `rec_b`/key/cross-handover `delta` verified sound. |
| `H4.10` | S4 | **Class I (M)** + Class III | **`F-16C`** (`verify_artifact_ticket` gossip pre-auth write & `JOURNAL_FENCED` swallow); longest-prefix, lifecycle-downgrade, & global deny-wins verified sound. |
| `H5.1` | S5 | **Class I (H)** + **Class II (M)** | **`F-05`** (R8.5 cross-cap `max()` 100× amplification + window contamination) + **`C2-04a`** (`vout == 0xFFFFFFFF` wrap). |
| `H5.2` | S5 | **Class I (M)** + **Class II (M)** | **`F-16B`** (`verify_member_entry_proof` pre-match `SEAL_SPENT` write) + **`C2-04b`** (`member_entry_seal` optionality hash split). |
| `H5.3` | S5 | **Class I (H)** + **Class I (M)** | **`F-15A/B`** (`agent/session`) + **`F-17A`** (`mail/read` `where={}`); `bool`-vs-`int` & `window_only` verified sound. |
| `H5.4` | S5 | **Class I (B)** + Class III | **`F-02` Vector A2** (`verify_session_open` Step 8 pre-auth journal exhaustion); token reuse, backtracking, & window swap verified sound. |
| `H5.5` | S5 | **Class I (M)** + Class III | **`F-19a`** (`check_continuity` `JOURNAL_LOST` vs `JOURNAL_FENCED`); crash recovery, `recovery` burn, & `single_use` cutoff verified sound. |
| `H5.6` | S5 | **Class I (B)** + **Class I (M)** | **`F-02`** (unbounded pre-auth journal exhaustion in 3 entrypoints) + **`F-16`** (3 premature/swallowed journal mutations). |
| `H5.7` | S5 | **Class III — VERIFIED** | `statement-head` per-`(issuer, kind, signer_class, scope_key)` monotonic anti-rollback & restart idempotency verified sound. |
| `H5.8` | S5 | **Class I (B)** + **Class I (M)** + **Class II (M)** | **`F-02` Vector B** (`verify_migration` pre-auth `SEAL_SPENT`), **`F-17B`** (5 export secret-path bypasses), **`C2-06`** (inner-segment space trim); `source_journal_pos == 0` & `fencing_statement_id` equivocation verified sound. |
| `H5.9` | S5 | **Class III — VERIFIED** | `federated-screening`, `policy-apply`, `root-cancel`, and `root-rotate` core authorization seams verified sound *(recommend also gating `verify_federation_disclosure:20679` `origin_bundle` journal pass-through until disclosure auth completes)*. |
| `H5.10` | S5 | **Class I (H)** | **`F-13`** (`verify_rc1_gate --promoted-from` omitted release/CI files & `.so`/package shadowing). |

*(Plus two Phase-2 white-box second-order HIGH exploits discovered while inspecting `tools/`: **`F-10`** `resolve_role_policy` `has_baseline` latch bug and **`F-11`** `nc_rpc_adapter` `_CONTINUATION_SEAL_KEYS` typo/omission.)*

---

## 6. Prioritized `v1.0.0-draft.25` Remediation Roadmap

To safely unblock the `v1.0.0-draft.25` PQC migration and `v1.0.0-rc1` freeze:
1. **Gate 0 (Blockers — Mandatory before RC1):** Remediate **`F-01`** (pre-TEA genesis/issuer/role binding), **`F-02`** (strict authenticate-before-write across `admit_and_reserve`, `verify_session_open`, `verify_migration`), **`F-03`** (Tier-2 SPV `at_height` snapshot evaluation, schema/SSRF checks, post-`at_height` `0x15` exemption, and multi-page cursor persistence), and **`F-04`** (fail-closed `history_truncated` on `0x13` `B_2` during `awaiting_activation`).
2. **Gate 1 (High Security & Clean-Room Parity):** Remediate **`F-05`–`F-15`** and **`C2-01`–`C2-02`**, promoting every PoC in `audit-artifacts/draft24-cold-redteam/` into negative/positive conformance vectors in `vectors/security-conformance.json`.
3. **Gate 2 (Defense-in-Depth & Interop Tightening):** Remediate **`F-16`–`F-19`** and **`C2-03`–`C2-07`** to eliminate cross-implementation journal/consensus splits prior to Go/Rust clean-room RC1 sign-off.

---

## 7. Reproducibility & Verification Artifacts

All deliverables reside exclusively under `audit-artifacts/draft24-cold-redteam/` (zero modifications to any repository file outside this directory):
- `HYPOTHESES.md` — Phase-1 blind spec-only threat model (Commit #1 `93bd95a`, committed strictly before inspecting `tools/`).
- `poc_c1_01_pre_tea_shadow_log.py` through `poc_c1_15_origin_and_misc_medium_seams.py` — 15 standalone Class I PoCs with positive exploit + negative control assertions.
- `poc_c2_01_mode4_genesis_framing_and_fido2_default.py` and `poc_c2_02_spec_cleanroom_divergences.py` — 2 standalone Class II clean-room divergence PoCs.
- `run_all.sh` — Single-command runner enforcing strict Draft 2020-12 (`jsonschema`) and `PYTHONDONTWRITEBYTECODE=1`.
- `repro.log` — Complete execution transcript proving `17/17 PASS` against unmodified `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`.
