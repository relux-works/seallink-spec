# SealLink `v1.0.0-draft.19` — Adversarial Security Re-Audit Report (Pre-`v1.0.0-rc1` Gate)

- **Audited Repository:** `https://github.com/relux-works/seallink-spec`
- **Exact Audited Ref:** `v1.0.0-draft.19` @ commit `fe8cc226fa1f4105bb15206e7299936c70227b0c` (tree `efbe61b3b3217a58894163782efe01b04629dc6e`)
- **Audit Delivery Branch:** `audit/draft19-targeted-security` (zero modifications to existing repository files)
- **Baseline Conformance:** `python3.11 tools/speclint.py --require-jsonschema` — **PASS: 0 errors** (11 normative docs, 123 unique rule IDs, 39 object types, 90/90 refusal codes executed, 15 schemas, 9 vector suites, 329 crypto/logic checks, 2,522 live verifier checks, 15,852 Draft 2020-12 schema checks, `seallink_ref.self_test()` PASS, `seallink_verifier.self_test()` PASS)
- **PoC Suite:** `audit-artifacts/draft19-targeted-security/run_all.sh` — **26/26 standalone runnable PoCs reproduced** (`exit 0` iff reproduced, each with explicit positive & negative controls against unmodified `fe8cc226fa1f4105bb15206e7299936c70227b0c`; full execution log in `run_all.log`)

---

## Executive Summary & Release Verdict

> **BLUNT VERDICT: NO-GO FOR FREEZING `v1.0.0-rc1`.**

`v1.0.0-draft.19` made major architectural progress — Witness Profile `W` canonical P2WSH round-tripping (`D19-FIX-05`), same-block `0x02` funding enforcement (`D19-DEC-5`), Unicode noncharacters (`D19-DEC-7B`), CBOR tag+container depth (`D19-DEC-7C`), FIDO2 `allowed_origins`/`rp_id` hardening (`D19-FIX-11`), `federated-screening` local `trust_root_pin` + `seallink-pii-disclosure/1` (`D19-DEC-6`), `FencedJournal` recovery 7200s wait & unsettled-reservation burn (`D19-DEC-8A`), and the `8 × 32 / 128 KB` ward limits (`D19-DEC-7A`) **all held up under adversarial probing**.

However, **7 BLOCKER** and **11 HIGH** vulnerabilities (plus **7 MEDIUM** and **1 consolidated LOW** set) were live-reproduced against unmodified `fe8cc226fa1f4105bb15206e7299936c70227b0c` — including **multiple second-order regressions directly inside newly introduced `draft.19` features** (`Mode 4 cp_next_raw_hex`, `TrustedEpochAnchor`, `D19-DEC-4` durable `halted` guardian slots, `D19-DEC-3B` `0x0c` anti-bricking, `ColdNamecoinObserver` `0x13` discovery, `D19-DEC-8C` `opener_auth_seal`, `D19-DEC-9C` gossip supersession, and the `D19-DEC-10C` `v1.0.0-rc1` release gate itself, which contains a **cryptographic Git SHA-1 fixed-point deadlock making it literally impossible to cut `v1.0.0-rc1`**).

| Severity | Count | PoCs |
|---|---:|---|
| **BLOCKER** | 7 | `poc_b01` .. `poc_b07` |
| **HIGH** | 11 | `poc_h01` .. `poc_h11` |
| **MEDIUM** | 7 | `poc_m01` .. `poc_m07` |
| **LOW** | 1 (7 sub-items) | `poc_l01` |
| **Total** | **26** | **`run_all.sh` (26/26 exit `0`)** |

---

## Master Finding Index

| ID | Severity | Decision / Surface | Title | Primary Location(s) | Runnable PoC |
|---|---|---|---|---|---|
| **B-01** | **BLOCKER** | `D19-DEC-1B` / `0x14` Logs | Universal unauthenticated `0x14` log kill-switch via Mode 4 `cp_next_raw_hex` without `cp_prev` (+ unreachable handover `seq==1`) | `tools/seallink_verifier.py:9366, 9911-9954`; `schemas/log.schema.json:510-556` | `poc_b01_mode4_raw_hex_kill_switch.py` |
| **B-02** | **BLOCKER** | `D19-DEC-1A` / `0x14` Logs | Untrusted presenter `log_ctx["trusted_epoch_anchor"]` accepted by default (+ remote crash) AND policy-pinned `TrustedEpochAnchor` lacks `seq`/`terminal` -> admits `L1_zombie` & forged `seq` | `tools/seallink_verifier.py:10072, 8041-8063, 8697-8703, 8765-8768`; `schemas/log.schema.json:343-363` | `poc_b02_untrusted_epoch_anchor_and_zombie.py` |
| **B-03** | **BLOCKER** | `D19-DEC-4` / Guardians | Durable `halted` guardian resurrection via `0x0f` slot renumbering, depth-1 `active -> vacant` 1-block reorg, and `absent_from_utxo` missing closure | `tools/seallink_verifier.py:367-368, 6993-7065, 7144-7192`; `schemas/invocation.schema.json:482-486` | `poc_b03_guardian_halted_resurrection.py` |
| **B-04** | **BLOCKER** | `D19-DEC-3B` / Origin | Hostile `B_1` permanently bricks `0x0c` emergency recovery & State-4 emancipation via legacy P2PKH or complete-history `P2WSH(OP_TRUE)` | `tools/nc_rpc_adapter.py:1418-1437, 1490-1505`; `tools/seallink_verifier.py:2741-2744, 6190-6223` | `poc_b04_hostile_b1_bricks_0x0c.py` |
| **B-05** | **BLOCKER** | `D19-FIX-04` / Observer | Global unauthenticated mempool DoS kill-switch: 65 unconfirmed non-name `0x13` txs force `node_reachable=False` (`CHAIN_UNHEALTHY`) network-wide | `tools/nc_rpc_adapter.py:1790, 1971-2037, 2152-2159` | `poc_b05_mempool_0x13_dos_kill_switch.py` |
| **B-06** | **BLOCKER** | `D19-DEC-10C` / Release Gate | Cryptographic Git SHA-1 fixed-point deadlock in `release.yml` RC/Final gate (`doc["commit"] == TAG_COMMIT`) + `-rc.1` regex bypass + absent from `deploy-site.yml` | `.github/workflows/release.yml:43, 68-88`; `.github/workflows/deploy-site.yml` | `poc_b06_rc1_release_gate_deadlock.py` |
| **B-07** | **BLOCKER** | `D19-FIX-19` / Supply Chain | Tag-isolation & symlink-boundary breakdown in `deploy-site.yml` (non-isolated `python3 -`/`pip`, `speclint.py` `$PWD/tools` `sys.path`, missing `persist-credentials: false`, `well-known/` symlink dereference) | `.github/workflows/deploy-site.yml:48, 108-137`; `tools/speclint.py:37-39`; `tools/build_site.py:1010-1012` | `poc_b07_deploy_site_tag_isolation.py` |
| **H-01** | **HIGH** | `D19-DEC-1D` / `0x0b(log_seal)` | Six `0x0b(role="log_seal", log_id?)` flaws: handover `L_1` bypass + cold/warm split-brain, Mode 4 cross-epoch kill, post-expiry Mode 4 kill, missing-spender fail-open, backdate deadlock, schema mismatch | `tools/seallink_verifier.py:3400-3425, 8065-8119, 8282-8346, 8877-8879, 9052-9054, 9197-9202, 9929-9941`; `schemas/invocation.schema.json:463-476` | `poc_h01_0x0b_log_seal_bypasses.py` |
| **H-02** | **HIGH** | `D19-FIX-02` / `0x14` Logs | `ex_head_orphaned` + `seq == ex_head.max_seq + 1` skips all 3 stateful integrity checks (`prev_checkpoint_id`, `cumulative_entries_count`, `checkpoints_peaks[]`), admitting rewritten history without `LOG_COMPROMISED` | `tools/seallink_verifier.py:9066-9153, 9238-9254` | `poc_h02_reorg_skips_log_integrity.py` |
| **H-03** | **HIGH** | `D19-DEC-1` / `0x14` Logs | Irrecoverable stateful `0x14` deadlocks on missed `>= 2` checkpoints before handover, warm handover after non-genesis `TrustedEpochAnchor`, terminal handover RBF, and missing `reorg_prev_*` in `seallink-ticket/1` | `tools/seallink_verifier.py:8282-8376, 9095-9106, 9211-9212, 9283-9301`; `schemas/profile-artifact.schema.json` | `poc_h03_stateful_log_deadlocks.py` |
| **H-04** | **HIGH** | `D19-DEC-3C` / Origin | Sticky State-4 deferred `majority_opening_missing` fails OPEN on `0x10` State-3 lockout -> permanent cross-verifier binding split-brain (`B_1` vs `B_2`) | `tools/seallink_verifier.py:5437-5477, 5691-5713, 6569-6597` | `poc_h04_state4_0x10_split_brain.py` |
| **H-05** | **HIGH** | `D19-DEC-2` / Origin | Mempool-resident `b2_reg_txid` on `0x13` returns `ORIGIN_STATUS_INCOMPLETE` instead of inert -> cross-node split-brain and lets compromised `B_1` block `0x0c` rescue | `tools/seallink_verifier.py:5919-5943`; `tools/nc_rpc_adapter.py:2006-2011` | `poc_h05_mempool_b2_reg_txid_split_brain.py` |
| **H-06** | **HIGH** | `D19-DEC-3/4` / Guardians | All 6 ward protocol entrypoints drop `origin_bundles_by_oid` when calling `verify_origin_and_status`, breaking origin-certified (including Sticky State-4 adult) guardians (`GUARDIAN_INACTIVE`) | `tools/seallink_verifier.py:7501, 11470, 11781, 13195, 14603, 15318` | `poc_h06_ward_entrypoints_drop_origin_bundles.py` |
| **H-07** | **HIGH** | `D19-DEC-9A` / `D19-DEC-3A` | Tier-1 vs Tier-2 `SLNK` parity break: departing seller attaches malformed `SLNK` (or `0x0b`) on `A -> B` transfer -> ignored on Tier-1 (`ADMIT`), permanently bricks name on Tier-2 (`TICKET_PROOF_INVALID`) | `tools/seallink_verifier.py:11104-11127` vs `2852-2858, 3065-3095`; `profiles/PROFILE-artifact-v1.md:71` | `poc_h07_tier2_slnk_transfer_bricking.py` |
| **H-08** | **HIGH** | `D19-DEC-8C` / Sessions | `verify_session_open(op="extend")` never checks revoked `existing["opener_auth_seal"]` and overwrites it with extender's `seal2`, resurrecting stolen/halted bearer token `T` | `tools/seallink_verifier.py:1397-1398, 14180-14231, 14728-14740` | `poc_h08_session_extend_resurrects_revoked_token.py` |
| **H-09** | **HIGH** | `D19-DEC-9C` / Gatekeeper | Provisional gossip revocation deferral drops `log_id` / `valid_log_ids`: older `L1` reinstatement suppresses new `L2` gossip revocation (`ADMIT`), and unpinned `L2` gossip falsely vetoes clean pinned `L1` | `tools/seallink_verifier.py:10443-10483, 10791-10799`; `profiles/PROFILE-artifact-v1.md:30` | `poc_h09_gossip_deferral_ignores_log_id.py` |
| **H-10** | **HIGH** | `D19-FIX-04` / Observer | `ColdNamecoinObserver` false-positive `absent_txids` (async `txindex` lag + `_is_rpc_not_found` `"-5:"`/`-txindex=0`), frameless `vout 0` BFS DoS masking `SEAL_SPENT`, & Step 2b P2A mempool amplification | `tools/nc_rpc_adapter.py:183-217, 759-768, 1635-1645, 1829-1835, 1902-1918` | `poc_h10_adapter_false_absent_txids_and_bfs_dos.py` |
| **H-11** | **HIGH** | `D19-DEC-10B` / Tooling | Silent crash in `build_site.py:_extract_archived_release()` (`NameError: _page` -> 0/17 archived HTML editions) + `mutation_audit.py` AST blind spots (234 dynamic refusals, 161 `Assign` `BoolOp`s incl. observation brackets, 463 short-circuit suppressed `if`s) | `tools/build_site.py:839-868`; `tools/mutation_audit.py:224-225, 266-277, 354-360, 519-663` | `poc_h11_build_site_archived_crash_and_mutation_blindspots.py` |
| **M-01** | **MEDIUM** | Gatekeeper | `_PROPAGATE_HARD_ERRS` contains two unregistered dead codes (`CHAIN_VOID`, `CHAIN_DISAGREEMENT`) and propagates `CHAIN_DEPTH_INSUFFICIENT`/`CHAIN_TX_CONSTRUCTION` early, masking `"fail"` vetoes | `tools/seallink_verifier.py:10426-10439`; `profiles/PROFILE-artifact-v1.md:41-44` | `poc_m01_gatekeeper_hard_errs_masks_veto.py` |
| **M-02** | **MEDIUM** | `0x14` Logs | `_verify_0x14_utxo_chain` `_verified_nodes` cache hit precedes `vout != 1` check + 3 unhandled remote DoS crashes (`AssertionError` L10195, `TypeError` L10130, `TypeError` `seallink_ref.py:3419`) | `tools/seallink_verifier.py:8715-8724, 10130, 10195`; `tools/seallink_ref.py:3419` | `poc_m02_utxo_cache_vout_bypass_and_crashes.py` |
| **M-03** | **MEDIUM** | `D19-DEC-10A` / Linter | `speclint.py` Physical-Consistency Gate passes with 0 errors despite 7 temporal `ORPHAN_SPENT_BY` paradoxes (`d17-mut-confirmed-height-zero-admit` spent 749,980 blocks before creation!) and 2,521 `SPENT_BY_MISMATCH` (`39` forward + `2,482` reverse) across `vectors/*.json` | `tools/speclint.py:1835-2061` | `poc_m03_speclint_physical_consistency_gaps.py` |
| **M-04** | **MEDIUM** | `D19-FIX-04` / Observer | Step 4b skips refreshing `b2_name` `owner_policy` when already in `name_regs_view`; global `trusted_log_head_set` skips uncached logs' `log_genesis_outpoints` & omits `terminal` `handover_next_vout`; `_get_active_blockhash` `"-8:"` masks HTTP 404/timeout | `tools/nc_rpc_adapter.py:383-403, 804-810, 1883-1894, 1989-2035` | `poc_m04_adapter_b2_refresh_and_rpc_gaps.py` |
| **M-05** | **MEDIUM** | Origin | `binding_seal` Profile `W` violation returns `ORIGIN_BINDING_INVALID` (spec: `CHAIN_TX_CONSTRUCTION`); `_pick_origin_bundle_for_oid` hardcodes 16 KiB limit (normative: 64 KiB); 257th `0x13` inert cap & missing `status_seal`/lineage bounds | `tools/seallink_verifier.py:5254-5262, 5316-5424, 5916-5917, 7405-7408` | `poc_m05_origin_edge_bounds_and_caps.py` |
| **M-06** | **MEDIUM** | Tier-2 SPV | `expected_cursor` lacks schema validation & treats `name`/`registration` as optional (allowing terminal-page forgery); regtest unseeded `has_more` `< 11` headers deadlocks Page 2 | `tools/seallink_verifier.py:10908, 10962, 11038-11051`; `schemas/profile-artifact.schema.json:101` | `poc_m06_tier2_cursor_and_regtest_gaps.py` |
| **M-07** | **MEDIUM** | `D19-FIX-19` / Site | `build_site.py` markdown sanitizer bypassed by backslash protocol-relative URLs (`/\evil.example`, `\/evil.example`, `\\evil.example`); `_headers` omits `/conformance/schemas/*` | `tools/build_site.py:135-145, 1680-1700` | `poc_m07_build_site_backslash_url_bypass.py` |
| **L-01** | **LOW** | Spec / Schema / Hygiene | 7 confirmed parity & input-hygiene divergences (`HttpsUri` `#`, `either_of_2(2-of-2)` `WIRE_MEMBER` vs `CHAIN_SCRIPT_UNSUPPORTED`, `seq<=4096` schema gap, `0x0e` hex crash, `_is_hex64` whitespace/upper, `bool` in `check_guardian_policy_integers` + Py3.10 `.bit_count()`, `speclint` `chainview.schema.json` omissions) | See L-01 section below | `poc_l01_spec_schema_hygiene_divergences.py` |

---

## BLOCKER Findings

### B-01 [BLOCKER]: Universal Unauthenticated `0x14` Log Kill-Switch via Mode 4 `cp_next_raw_hex` Without `cp_prev` (+ Unreachable Handover `seq == 1`)
- **Locations:** `tools/seallink_verifier.py:9366, 9379-9408, 9911-9954, 10015-10031`; `schemas/log.schema.json:510-556`
- **Root Cause:** In `verify_log_fraud` (`fraud_mode == "invalid_checkpoint_chain"`), when `cp_next_raw_hex` is supplied and `cp_prev` is omitted (`seq == 1` genesis raw-bytes branch, lines `9942-9953`), the verifier validates ONLY that `fraud_gen_op` and `cp_next_txid` satisfy Witness Profile `W`, that `cp_next_txid` carries `SLNK 0x14` committing `SHA256(raw_cp_b)`, and that `raw_cp_b` fails `_verify_object_wire(..., "seallink-log-checkpoint/1")`. **It NEVER checks `compute_log_id(..., issuer, fraud_gen_op) == log_id`, never authenticates any issuer, and never checks `0x0b(role="log_seal")`**, because `LogFraudProof` has no `issuer` field when `cp_prev` and `cp_next` are both omitted!
  - Companion regression: on a handover log (`predecessor_log_id` present), line `9366` sets `target_issuer_cp = (f_res.get("cp_next") or f_res.get("cp_prev")) == None`, so line `9406` unconditionally returns `REFUSE CHAIN_FRAME_INVALID` — making Mode 4 `cp_next_raw_hex` completely unreachable at `seq == 1` of any handover epoch `L_2+`.
- **Impact & Reproduction (`poc_b01_mode4_raw_hex_kill_switch.py`):**
  - `[NEG]`: Honest victim release log `L_victim` verifies `cp1` cleanly (`ADMIT`).
  - `[POS-1]`: An unprivileged attacker with ZERO victim keys and ZERO victim transactions broadcasts two tiny Profile-W txs using their own UTXO committing `b"not-even-json"` in `OP_RETURN 0x14` and submits a 100% schema-valid `seallink-log-fraud/1` naming `log_id = L_victim`. `verify_log_fraud` returns **`ADMIT (fraud_proven=True)`** and permanently writes a `LOG_COMPROMISED` closure for `L_victim` into `FencedJournal`, killing every credential, release, and notary act on that log globally.
  - `[POS-2]`: Submitting Mode 4 `cp_next_raw_hex` for a handover log (`predecessor_log_id` set) at `seq == 1` refuses `CHAIN_FRAME_INVALID`.
- **Minimal Surgical Fix:**
  1. In `schemas/log.schema.json#/$defs/LogFraudProof` (`fraud_mode == "invalid_checkpoint_chain"`), require `issuer: ActorRegistrationPin` (and `predecessor_terminal_denials_root: Hex64` when `predecessor_log_id` is set) whenever `cp_prev` is omitted and `cp_next_raw_hex` is used.
  2. In `verify_log_fraud` (`seallink_verifier.py:9942`), recompute `exp_lid = sl.compute_log_id(network, genesis, role, issuer["name"], issuer["registration"], fraud_gen_op, predecessor_log_id=..., predecessor_terminal_denials_root=...)` and require `exp_lid == log_id` AND verify `_log_seal_freeze_for_issuer(issuer, log_id, chain, journal=journal, at_height=h_nr)` BEFORE admitting fraud!
  3. On handover `seq == 1` (`predecessor_log_id` set, `cp_prev` omitted), derive `issuer_pin` from `f_res["issuer"]` (cross-checked against `predecessor_chain[0]`) so Mode 4 `cp_next_raw_hex` is reachable on `L_2+`.

---

### B-02 [BLOCKER]: Untrusted Presenter `log_ctx["trusted_epoch_anchor"]` Accepted by Default (+ Remote Crash) AND Policy-Pinned `TrustedEpochAnchor` Admits `L1_zombie` & Forged `seq`
- **Locations:** `tools/seallink_verifier.py:10072, 8041-8063, 8697-8703, 8765-8768, 8901-9047`; `schemas/log.schema.json:343-363`
- **Root Cause (Two Compounding Defects):**
  1. `_verify_log_tracked_item:10072` executes:
     ```python
     eff_anchor = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")
     ```
     Whenever `verify_release`, `verify_credential`, or `verify_notary_act` is called with the default `trusted_epoch_anchor=None`, the verifier trusts a **`TrustedEpochAnchor` supplied by the untrusted presenter inside `log_ctx`** — contradicting `SPEC-05 §6` (line 155: *"local verifier policy input"*). Furthermore, `_validate_trusted_epoch_anchor` (`8041-8063`) never validates `isinstance(anchor, dict)` or Draft 2020-12 schema, enabling immediate remote crashes (`AttributeError`/`KeyError`).
  2. Even for legitimately **policy-pinned** `TrustedEpochAnchor`, `schemas/log.schema.json:343-363` omits `seq` and `terminal`. In `_verify_0x14_utxo_chain:8766`, hitting `tid == anc_stop_txid` returns `True` unconditionally **without checking `rem == anchor["seq"]` or `anchor["terminal"] is False`**!
- **Impact & Reproduction (`poc_b02_untrusted_epoch_anchor_and_zombie.py`):**
  - `[NEG-1]`: Without `log_ctx["trusted_epoch_anchor"]`, a rogue `cp_evil` (`predecessor_log_id=L0`, fake `genesis_seal_outpoint`, spending attacker's `vout=0`, empty `denials_root`) against a verifier pinning `expected_log_id=L0` (with `L0` already `LOG_COMPROMISED`!) refuses `LOG_COMPROMISED`.
  - `[POS-1]`: Injecting forged `log_ctx["trusted_epoch_anchor"]` skips `_authenticate_predecessor_chain` (line `8912`) AND skips `_verify_0x14_utxo_chain` (line `9013`), returning **`ADMIT`** despite `expected_log_id=L0`, `L0` being `LOG_COMPROMISED`, fake `genesis_seal_outpoint`, and zero `log_seal` custody!
  - `[POS-2]`: Supplying `log_ctx["trusted_epoch_anchor"] = "not-a-dict"` crashes the verifier with `AttributeError`.
  - `[NEG-2]` / `[POS-3]`: Under a legitimate **policy-pinned** `TrustedEpochAnchor` for terminal handover `cp1_term (seq=1, terminal=True)`, a cold walk without anchor refuses an illegal `L1_zombie` with forged `seq=500` (`CHAIN_FRAME_INVALID`), whereas passing the policy-pinned `TrustedEpochAnchor` **returns `ADMIT`**!
- **Minimal Surgical Fix:**
  1. Delete the untrusted fallback at `seallink_verifier.py:10072` (`eff_anchor = trusted_epoch_anchor` strictly from caller policy — NEVER read from `log_ctx`).
  2. Validate `trusted_epoch_anchor` against `schemas/log.schema.json#/$defs/TrustedEpochAnchor` inside `_validate_trusted_epoch_anchor` and call `_validate_trusted_epoch_anchor` before passing it into `_verify_0x14_utxo_chain` in `verify_log_fraud:9514`.
  3. Add required `seq` (`1..4096`) and `terminal` (`boolean`) to `TrustedEpochAnchor` (`schemas/log.schema.json` + `SPEC-05 §6`). In `_verify_0x14_utxo_chain:8766`, refuse continuation at `anc_stop_txid` if `anchor["terminal"] is True`, and require exact `rem == anchor["seq"]` (plus `cur_op == {"txid": anc_stop_txid, "vout": 1}`).

---

### B-03 [BLOCKER]: Durable `halted` Guardian Resurrection via `0x0f` Slot Renumbering, Depth-1 `active -> vacant` Reorg, and `absent_from_utxo` (`D19-DEC-4`)
- **Locations:** `tools/seallink_verifier.py:367-368, 6993-7065, 7144-7192`; `schemas/invocation.schema.json:482-486`
- **Root Cause (Three Independent Resurrection Paths):**
  1. **`0x0f` Slot Renumbering (`L367-368, L6995, L7146`):** `_closure_subject_key` includes `slot` (`f"guardian_slot:{origin_id}:{slot}:{outpoint}"`), and during `0x0f` `retain_active`, `trace_slot` runs with `is_hist_cutoff=True` (skipping `journal.lookup_closure`). When `0x0f` Revision 2 renumbers a previously halted guardian's `active_outpoint` (`aop`) from Slot 1 -> Slot 2, the tip lookup queries `guardian_slot:<oid>:2:<aop>`, misses `:1:<aop>`, and resurrects the evicted halted guardian as `active`!
  2. **Depth-1 Confirmed `active -> vacant` Reorg (`L7015-7022`):** When a clean `active -> vacant` halt spend is first observed ALREADY confirmed at `depth >= operator_min_depth` (`1` by default), lines `7018-7020` advance `cur` to `vacant` and `continue` **without persisting a durable `SEAL_SPENT` closure on `aop`**. A 1-block reorg that drops the halt tx resurrects the revoked guardian as `active` — directly violating `SPEC-02 §6.1` (*"Reorgs or mempool eviction MUST NOT reopen a closed seal"*).
  3. **`absent_from_utxo` Missing Closure (`L7063-7065`):** Unlike `evaluate_seal:2635`, `trace_slot` sets `cur["state"] = "contested_burned"` without recording a durable `SEAL_SPENT` closure on `slot_subj`, allowing reorg resurrection.
- **Impact & Reproduction (`poc_b03_guardian_halted_resurrection.py`):**
  - `[NEG-A]`: Evicting a mempool halt on Slot 1 WITHOUT `0x0f` renumbering keeps `slots[1].state == "halted"`.
  - `[POS-A]`: Applying `0x0f` Revision 2 (`retain_active` moving `aop` from Slot 1 -> Slot 2) resurrects the evicted halted guardian: `slots[2].state == "active"`.
  - `[POS-B]`: Observing a confirmed depth-1 clean `active -> vacant` halt (`operator_min_depth=1`) writes `0` closures; a 1-block reorg resurrects `slots[1].state == "active"`.
  - `[POS-C]`: `absent_from_utxo=True` writes `0` closures; subsequent reorg resurrects `slots[1].state == "active"`.
- **Minimal Surgical Fix:**
  1. Key `guardian_slot` closures by `(origin_id, outpoint)` independent of `slot` (or look up by outpoint across `1..8` when `slot` changes via `0x0f`) so `0x0f` renumbering can never clear a persisted `SEAL_SPENT` closure on an `active_outpoint`.
  2. In `trace_slot` (`L7015-7020`), persist `_record_closure_checked(journal, slot_subj, "SEAL_SPENT", ...)` **BEFORE** advancing to `vacant` even when `depth >= operator_min_depth` (safe under `D19-DEC-4`'s spend-first walk, which still advances to `vacant` whenever the confirmed spend is present!).
  3. In `trace_slot` (`L7063-7065`), persist `_record_closure_checked(journal, slot_subj, "SEAL_SPENT", ...)` whenever `aout.get("absent_from_utxo")` is observed (`not is_hist_cutoff`).

---

### B-04 [BLOCKER]: Hostile `B_1` Permanently Bricks `0x0c` Emergency Recovery & State-4 Emancipation (`D19-DEC-3B`)
- **Locations:** `tools/nc_rpc_adapter.py:1418-1437, 1490-1505`; `tools/seallink_verifier.py:2741-2744, 5868-5870, 6190-6195, 6222-6223`; `spec/SPEC-04-origin-and-guardianship.md:210-211`
- **Root Cause:** `SPEC-04 §6` line 210 explicitly guarantees that a hostile `B_1` (e.g., compromised `B_1` owner key or hostile guardian refusing age-18 emancipation) MUST NEVER block maturation/promotion of a valid `0x0c` recovery onto a clean successor `B_2`. After `D19-DEC-3B` removed the `state3_locked_tail` waiver, two consensus-valid `OP_NAME_UPDATE` attacks on `B_1` permanently break this guarantee:
  1. **Legacy `P2PKH` / non-SegWit transfer (`nc_rpc_adapter.py:1421-1437`):** When `B_1` transfers to a legacy `P2PKH` script (or writes invalid UTF-8 value bytes), `parse_name_output` raises `ValueError` and `nc_rpc_adapter` marks **`history_truncated = True, first_error_height = h_evil`** despite complete `name_history` RPC results! `seallink_verifier.py:6191` (`_binding_history_ok_until`) then refuses **`ORIGIN_STATUS_INCOMPLETE`** forever.
  2. **Complete-history SegWit v0 `P2WSH(OP_TRUE)` transfer + spend (`nc_rpc_adapter.py:1490-1505`, `seallink_verifier.py:2741-2744`):** `B_1` transfers to `P2WSH(0x51)` (`OP_TRUE`, `parse_name_output` succeeds!) and spends it in the next block. Because `parse_p2wsh_owner_policy(b"\x51")` fails, `nc_rpc_adapter` leaves BOTH `owner_policy` and `prev_input.witness_policy` as `{"kind": "unknown_unspent_spk", ...}` (with `history_truncated = False`!). `_owner_authorship_status` returns `"unavailable"`, populating `unavail_hs`, and `seallink_verifier.py:6194, 6222` refuses **`ORIGIN_STATUS_INCOMPLETE`** forever!
- **Impact & Reproduction (`poc_b04_hostile_b1_bricks_0x0c.py`):**
  - `[NEG]`: Clean `B_1` promotes `0x0c` recovery onto `id/alice-rec` (`ADMIT`).
  - `[POS-1]`: Legacy `P2PKH` on `B_1` causes `ColdNamecoinObserver._discover_name_lineages` to emit `history_truncated=True, first_error_height=11` -> `verify_origin_and_status` permanently refuses `ORIGIN_STATUS_INCOMPLETE`.
  - `[POS-2]`: Complete-history `P2WSH(OP_TRUE)` transfer+spend produces `history_truncated=False` + `unknown_unspent_spk` -> `verify_origin_and_status` permanently refuses `ORIGIN_STATUS_INCOMPLETE`.
- **Minimal Surgical Fix:**
  1. In `tools/nc_rpc_adapter.py:1418-1437`, separate RPC/missing-tx truncation (`history_truncated = True`) from consensus-valid non-SegWit/legacy/invalid-UTF-8 `OP_NAME_UPDATE`s: emit an update record with `owner_policy = {"kind": "unsupported_script"}` (and `history_truncated = False`), keeping `first_error_height` strictly for RPC truncation (or track a distinct `first_unsupported_height`).
  2. In `tools/nc_rpc_adapter.py:1490-1505`, when a P2WSH name output IS spent (witness observed!) and `parse_p2wsh_owner_policy(ws)` returns `None`, label it `{"kind": "unsupported_script"}` (NEVER `unknown_unspent_spk`!).
  3. In `tools/seallink_verifier.py`, ensure `"unsupported_script"` is treated as conclusively non-owner-authored (`"no"`, not `"unavailable"`) so complete-history unsupported scripts block live `B_1` admission (`NAME_OWNER_MISMATCH`) while allowing `0x0c` promotion onto clean `B_2`.

---

### B-05 [BLOCKER]: Global Unauthenticated Mempool DoS Kill-Switch in `ColdNamecoinObserver` Step 4b (`D19-FIX-04`)
- **Locations:** `tools/nc_rpc_adapter.py:1790, 1971-2037, 2152-2159`
- **Root Cause:** Line `1790` initializes `collected_txs = dict(mempool_txs)` (loading every transaction in the node's live mempool). Step 4b (`1974-2035`) then iterates over **all** `collected_txs.values()` looking for `0x13` frames **without restricting to confirmed `NAME_UPDATE`s belonging to tracked lineages in `name_regs_view`**. Any unprivileged third party broadcasting 65 tiny, standard, non-name P2WPKH self-spends carrying 82-byte `OP_RETURN SLNK 0x13` frames referencing 65 existing historical `OP_NAME_FIRSTUPDATE` outpoints causes Step 4b to discover 64 unrelated names, hit `len(name_regs_view) >= max_hint_names (64)` on the 65th, set `rebind_budget_exhausted = True`, and return **`node_reachable = False` (`CHAIN_UNHEALTHY`)** on EVERY `build_chain_view()` call network-wide!
- **Impact & Reproduction (`poc_b05_mempool_0x13_dos_kill_switch.py`):**
  - `[NEG]`: Clean mempool (`0` spam txs) -> `build_chain_view()` returns `node_reachable=True, names=0`.
  - `[POS]`: 65 unconfirmed non-name `0x13` mempool txs -> `build_chain_view()` (with ZERO requested target names or wire objects!) forces `names=64` and returns **`node_reachable=False` (`CHAIN_UNHEALTHY`)**.
- **Minimal Surgical Fix:** In `tools/nc_rpc_adapter.py:1974`, restrict Step 4b strictly to confirmed `NAME_UPDATE` transactions whose `txid` appears in `name_regs_view` (seeded from Step 1 `target_names` and newly discovered `rebind_b2_names_to_discover` across iterations), NEVER scanning arbitrary mempool or unrelated transactions in `collected_txs`.

---

### B-06 [BLOCKER]: Cryptographic SHA-1 Fixed-Point Deadlock + `-rc.1` Regex Bypass in `v1.0.0-rc1` Release Gate (`D19-DEC-10C`)
- **Locations:** `.github/workflows/release.yml:42-43, 68-88`; `.github/workflows/deploy-site.yml`
- **Root Cause:**
  1. **Cryptographic Impossibility (`release.yml:43, 73-78`):** `release.yml` checks out `TAG_COMMIT`, reads `conformance/independent-verification.json` FROM INSIDE `TAG_COMMIT`, and requires `doc.get("commit") == TAG_COMMIT`. Because `TAG_COMMIT` is the Git SHA-1 hash over the tree containing `conformance/independent-verification.json`, satisfying this condition requires a **Git SHA-1 fixed point** — it is mathematically impossible to ever pass the workflow for `v1.0.0-rc1` or `v1.0.0`!
  2. **SemVer Regex Bypass (`release.yml:69`):** `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$` is completely bypassed by dot-form SemVer tags such as `v1.0.0-rc.1` (matching the repo's own `v1.0.0-draft.19` convention).
  3. **Missing Gate & Authenticity:** `deploy-site.yml` omits the `independent-verification.json` gate altogether, and `release.yml` checks zero cryptographic signatures, schema validation, Go-vs-Rust NDJSON verdict parity, or regtest evidence inside `independent-verification.json`.
- **Impact & Reproduction (`poc_b06_rc1_release_gate_deadlock.py`):**
  - `[POS-1]`: Demonstrates in a real temporary Git repository that committing `conformance/independent-verification.json` with `commit = base_commit` produces `TAG_COMMIT != base_commit`, failing `release.yml:77`.
  - `[NEG]` / `[POS-2]` / `[POS-3]`: Confirms regex matches `v1.0.0-rc1` / `v1.0.0`, is completely bypassed by `v1.0.0-rc.1`, and is absent from `deploy-site.yml`.
- **Minimal Surgical Fix:**
  1. Bind `conformance/independent-verification.json` to the **content hashes of the frozen protocol artifacts** (`spec_sha256`, `schema_sha256`, `registry_sha256`, `vector_suite_sha256` — or `git tree` hash excluding `conformance/independent-verification.json`), OR verify an out-of-tree signed attestation (e.g., signed Git tag annotation / separate verification commit on `main` pointing to `TAG_COMMIT`). Never require a file inside `TAG_COMMIT` to embed `TAG_COMMIT` itself.
  2. Fix the regex to match any non-draft release tag (e.g., `^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.?[0-9]+)?$` or `^v[0-9]+\.[0-9]+\.[0-9]+($|-rc)`), enforce it identically in `deploy-site.yml`, and verify maintainer signature + Go/Rust NDJSON transcript digests.

---

### B-07 [BLOCKER]: Tag-Isolation & Symlink-Boundary Breakdown in `deploy-site.yml` & `tools/build_site.py` (`D19-FIX-19`)
- **Locations:** `.github/workflows/deploy-site.yml:48, 108-125, 134, 137`; `.github/workflows/release.yml:50, 70`; `tools/speclint.py:37-39`; `tools/build_site.py:1010-1012`
- **Root Cause:** `D19-FIX-19` intended to isolate `deploy-site.yml` by running `origin/main`'s `trusted/tools/` against a checked-out tag (`$PWD`) with read-only data symlinks, yet four gaps undermine that isolation boundary:
  1. `deploy-site.yml:108` (`python3 - "${TAG}" "${BARE_VER}"`, also `release.yml:50,70`) and `deploy-site.yml:134` (`python3 -m pip install`) invoke Python inside the untrusted tag working directory **without `-I` (or `-P`)**, placing CWD (`""`) at `sys.path[0]` ahead of stdlib (`json`, `pip`, etc.).
  2. `tools/speclint.py:37-39` executes `sys.path.append(str(ROOT / "tools"))` even when invoked from `trusted/tools/`, exposing optional third-party imports (e.g., `jsonschema/_format.py` optional format checkers not pinned in `requirements-ci.txt`) to modules in `$PWD/tools/`.
  3. `deploy-site.yml:48` (`actions/checkout`) omits `persist-credentials: false`, leaving the workflow's `GITHUB_TOKEN` in `.git/config`.
  4. `tools/build_site.py:1010-1012` runs `shutil.copytree(wk_src, out_dir / ".well-known", dirs_exist_ok=True)` with default `symlinks=False`, dereferencing symlinks inside `well-known/` pointing outside the directory into published Cloudflare Pages assets.
- **Impact & Reproduction (`poc_b07_deploy_site_tag_isolation.py`):**
  - `[POS-1]` / `[NEG-1]`: Confirms exact vulnerable lines in `deploy-site.yml`/`speclint.py`/`build_site.py`, and verifies non-isolated `python3` puts `""` (CWD) at `sys.path[0]` whereas `python3 -I` omits CWD.
  - `[POS-2]` / `[NEG-2]`: Confirms `shutil.copytree(..., dirs_exist_ok=True)` (default `symlinks=False`) dereferences a symlink inside `well-known/` to an external sentinel file and copies its contents into `site/.well-known/`.
- **Minimal Surgical Fix:**
  1. Pass `-I` (isolated mode) to `python3 -I -`, `python3 -I -m pip install`, and all `trusted/tools/*.py` invocations in `deploy-site.yml` and `release.yml` (passing `PYTHONPATH` only when needed via explicit trusted dir).
  2. In `tools/speclint.py:37-39`, remove `sys.path.append(str(ROOT / "tools"))` (import sibling modules strictly from `_THIS_DIR`).
  3. Add `persist-credentials: false` to `actions/checkout` in `deploy-site.yml`.
  4. In `tools/build_site.py:1010-1012`, reject any symlink inside `well-known/` (fail closed if `any(p.is_symlink() for p in wk_src.rglob("*"))` or verify every resolved target `is_relative_to(wk_src.resolve())`).

---

## HIGH Findings

### H-01 [HIGH]: Six `0x0b(role="log_seal", log_id?)` Owner Freeze Bypasses, Post-Expiry Mode-4 Kill, Missing-Spender Fail-Open, Stateful Deadlock, & Schema Mismatch (`D19-DEC-1D`)
- **Locations:** `tools/seallink_verifier.py:3400-3425, 8065-8119, 8214-8346, 8877-8879, 9052-9054, 9197-9202, 9929-9941`; `schemas/invocation.schema.json:463-476`
- **Root Causes & Live Reproduction (`poc_h01_0x0b_log_seal_bypasses.py`):**
  - **(a1) Cold handover bypass (`L3400-3425, L8877`):** `_log_seal_freeze_for_issuer` checks only unscoped breaks and breaks scoped to the **current epoch's `log_id`** (`L_1`), NEVER checking `root_log_id` (`L_0`) or ancestor `log_id`s in `valid_pred_lids`. An owner publishing `0x0b(role="log_seal", log_id=L_0, h_c=749985)` fails to block successor `L_1` at `h=749990` even when verifier pins `expected_log_id=L_0` (`[POS-A1]`: `ADMIT`, whereas unscoped `[NEG-A]` refuses `CRED_ISSUER_CLOSED`).
  - **(a2) Cold vs Warm split-brain (`L8282-8346`):** Even with backdated `h_c=749979 <= h(L_0)=749980`, `_authenticate_predecessor_chain` skips `_log_seal_freeze_for_issuer` on persisted `journal.log_heads[L_0]` -> `[POS-A2]`: `cold=CRED_ISSUER_CLOSED`, `warm=ADMIT`!
  - **(b) Mode 4 cross-epoch bypass (`L9929-9941`):** With `cp_prev = L_0_term`, `desc_spend_r` matches a post-freeze malformed `0x14` tx on `L_1` and checks `0x0b` ONLY against `log_id=L_0` — bypassing `0x0b(role="log_seal", log_id=L_1)` AND destroying honest finalized `L_0` (`[POS-B]`: targeting `L_1` -> `CRED_ISSUER_CLOSED`, targeting `L_0` -> `ADMIT` / `LOG_COMPROMISED`)!
  - **(c) Post-expiry Mode 4 destruction (`L8065-8108`):** `_log_seal_freeze_for_issuer` relies on `resolve_name` (which fails `NAME_EXPIRED` after `last_upd_h + D`) and silently returns `None`. After issuer name expiry, a stolen `log_seal` key bypasses even an **unscoped** `0x0b(role="log_seal")` via Mode 4 `cp_next_raw_hex` and permanently destroys all historical items `< h_c` (`[POS-C]`: `ADMIT` / `LOG_COMPROMISED`)!
  - **(d) Missing-spender fail-open (`L9197-9202`):** `_check_vout1_liveness` treats ANY `stx_nxt_h is None` (including `stx_nxt is None`, omitted from `chain.txs`!) as post-freeze and returns `True`, resurrecting superseded pre-freeze `cp1` (`[POS-D]`: `ADMIT`)!
  - **(e) Backdated `0x0b` stateful deadlock (`L8877-8879, L9052-9054`):** Once `cp2` is persisted in `journal.log_heads`, a backdated `0x0b(log_seal, h_c = h(cp2))` causes `cp2 -> CRED_ISSUER_CLOSED` and `cp1 -> CHAIN_FRAME_INVALID` (`seq < ex_head.max_seq`) on stateful verifiers while cold verifiers admit `cp1` (`[POS-E]`).
  - **(f) Schema mismatch (`schemas/invocation.schema.json:463-476`):** `ClosureSubject(subject_kind="role")` forbids `role="log_seal"` and `log_id` (`[POS-F]`: `WIRE_MEMBER`), contradicting `seallink_verifier.py:365, 8109-8119`.
- **Minimal Surgical Fix:**
  1. Check `_log_seal_freeze_for_issuer` across ALL `known_lineage_lids` (`{log_id} | valid_pred_lids`), including persisted `journal.log_heads` and `TrustedEpochAnchor` ancestors; in Mode 4 `cp_prev = terminal`, reject `desc_spend_r` across handover epochs (`cp_prev.terminal` handover cannot blame `L_0` for `L_1`'s `raw_hex`).
  2. Scan confirmed owner-authored `0x0b` updates directly from the registration's full `updates[]` regardless of name expiry at `at_height` (failing closed on `NAME_HISTORY_UNAVAILABLE`).
  3. In `_check_vout1_liveness:9201`, require `stx_nxt is not None` and either `stx_nxt_h >= freeze_hc` or genuine mempool (`stx_nxt.get("confirmed_height") is None and bool(stx_nxt.get("in_mempool"))`).
  4. Ignore `ex_head` rollback refusal (`p["seq"] < ex_head["max_seq"]`) when `freeze_hc is not None and ex_head.get("confirmed_height", 0) >= freeze_hc`.
  5. Add a `log_seal` branch to `ClosureSubject` in `schemas/invocation.schema.json` and persist observed `0x0b(log_seal)` freezes durably.

---

### H-02 [HIGH]: `ex_head_orphaned` + `seq == ex_head.max_seq + 1` Skips All 3 Stateful Incremental Integrity Checks (`D19-FIX-02`)
- **Locations:** `tools/seallink_verifier.py:9066-9153, 9238-9254`
- **Root Cause:** Line `9066` gates incremental integrity checks (`prev_checkpoint_id`, `cumulative_entries_count`, `append_rfc9162_leaf(ex_head.checkpoints_peaks, ...)`) on `if not ex_head_orphaned and p["seq"] == ex_head["max_seq"] + 1:`. When `ex_head` (`seq=3`) is orphaned and honestly re-mined, advancing to `seq=4` skips line `9066` and enters the `9095-9153` branch, which checks ONLY single-leaf inclusion of `C_3` at index `2` in `cp4.checkpoints_root` — allowing forged `prev_checkpoint_id`, arbitrary `cumulative_entries_count = 99999`, and rewritten historical leaves `C_1, C_2` without triggering `LOG_COMPROMISED` (and dropping `checkpoints_peaks` to `[]` even on honest logs!).
- **Impact & Reproduction (`poc_h02_reorg_skips_log_integrity.py`):**
  - `[NEG]`: Non-orphaned `seq=3 -> 4` with forged `prev_checkpoint_id`, `count=99999`, and rewritten `C_1, C_2` refuses `LOG_COMPROMISED`.
  - `[POS]`: After reorging `cp3`'s `block_hash`, the exact same forged `cp4` returns **`ADMIT`** and overwrites `journal.log_heads` (`cumulative_entries_count=99999`, `checkpoints_peaks=[]`).
- **Minimal Surgical Fix:** When `p["seq"] == ex_head["max_seq"] + 1`, enforce `prev_checkpoint_id == ex_state_id`, `cumulative_entries_count == ex_head["cumulative_entries_count"] + p["batch_count"]`, and `checkpoints_peaks[]` append consistency **even when `ex_head_orphaned` is `True`** (once `reorg_prev_checkpoint` confirms the re-mined `ex_head` has matching `checkpoint_state_id`).

---

### H-03 [HIGH]: Irrecoverable Stateful `0x14` Verifier Deadlocks (Missed Checkpoints Before Handover, Warm Handover After `TrustedEpochAnchor`, Terminal Handover RBF, & `seallink-ticket/1`)
- **Locations:** `tools/seallink_verifier.py:8282-8376, 9095-9106, 9211-9212, 9283-9301`; `schemas/profile-artifact.schema.json`
- **Root Causes & Live Reproduction (`poc_h03_stateful_log_deadlocks.py`):**
  - **(a) Missed `>= 2` checkpoints before `L_1 -> L_2` handover:** After persisting `L_1(seq=1)`, if `L_1` advances `seq=2, 3 (terminal)` and hands over to matured `L_2(seq=1)`, all 3 API paths fail to advance `journal.log_heads[L_1]` (`verify_log_checkpoint(L_2)` -> `CHAIN_FRAME_INVALID` at `L9106`; `L_1_term(is_head=True)` -> `CHAIN_FRAME_INVALID` at `L9212`; `L_1_term(is_head=False)` -> `ADMIT` without persisting at `L9283`), whereas cold verification `[NEG-A]` admits `L_2`.
  - **(b) Warm handover after non-genesis `TrustedEpochAnchor`:** Walking `journal.log_heads` at `L8314-8346` never checks `trusted_epoch_anchor`, so once `L_3` is persisted atop `TrustedEpochAnchor(L_2)`, warm verification of `L_4` refuses `CHAIN_FRAME_INVALID`!
  - **(c) Honest terminal handover RBF (`L9285-9291`):** Line `9288` only updates persisted hop `log-head` when `max_seq > ex_h_hop["max_seq"]` — omitting same-seq `ex_head_orphaned` updates. After honest RBF of `L_1_term`, `handover_next_outpoint` remains stuck at `tx_old`, breaking subsequent warm `L_2(seq=2)` with `CHAIN_FRAME_INVALID`.
  - **(d) `schemas/profile-artifact.schema.json`:** Omits `reorg_prev_checkpoint`/`reorg_prev_checkpoints_proof`, deadlocking stateful Gatekeepers on any skipped checkpoint `>= 2` or reorg.
- **Minimal Surgical Fix:** (a) Allow optional `reorg_prev_*` on `PredecessorChainEntry` (or allow `is_head=False` jump-catchup to persist verified terminal hop `log-head`); (b) check `trusted_epoch_anchor` inside the `while cur_pred_lid is not None:` journal walk at `L8314`; (c) update `journal.log_heads` for orphaned same-seq terminal hops at `L9288` matching `L9295-9300`; (d) add optional `reorg_prev_*` fields to `NotarizationTicketEntry` and `ArtifactTicket`.

---

### H-04 [HIGH]: Sticky State-4 Deferred `majority_opening_missing` Fails OPEN on `0x10` State-3 Lockout -> Split-Brain Binding Fork (`D19-DEC-3C`)
- **Locations:** `tools/seallink_verifier.py:5437-5439, 5476-5477, 5691-5713, 6569-6597`; `spec/SPEC-04-origin-and-guardianship.md:193, 208, 214`
- **Root Cause:** `D19-DEC-3C` deferred refusing `majority_opening_missing` until line `6571` (`if not is_autonomous:`) so emancipated adults need not reveal `majority_unix`. However, inside the binding automaton, `_check_0x10_at_h:5694` computes `locked_by_maj = (opened_majority is not None) and (...)` — evaluating to **`False` (fail-OPEN!)** whenever `opened_majority` is withheld (`majority_opening_missing == True`)! Thus a normatively locked-out post-majority `0x10` cancellation on `B_1` is erroneously accepted, aborting `0x0c` emancipation onto `B_2`; once `capacity/1` handover later sets `is_autonomous=True` on `B_1`, line `6570` skips `majority_opening_missing`!
- **Impact & Reproduction (`poc_h04_state4_0x10_split_brain.py`):**
  - `[NEG]`: Verifier A (receives `opened_majority_unix`) rejects locked-out `0x10` -> promotes **`id/ward-b2` (`autonomous`)**.
  - `[POS]`: Verifier B (attacker omits `opened_majority_unix`) accepts `0x10` -> aborts `B_2` -> completes `capacity/1` on `B_1` -> admits **`id/child-leo` (`autonomous`)** on the exact same blockchain!
- **Minimal Surgical Fix:** In `_check_0x10_at_h:5694`, whenever `majority_opening_missing` is `True` and `not locked_by_cap` (and not already `is_autonomous` strictly before `h_q`), return `"INCOMPLETE"` (`ORIGIN_STATUS_INCOMPLETE`) instead of silently treating `locked_by_maj = False`.

---

### H-05 [HIGH]: Mempool-Resident `b2_reg_txid` on `0x13` Causes Cross-Node Split-Brain and Blocks `0x0c` Recovery (`D19-DEC-2`)
- **Locations:** `tools/seallink_verifier.py:5919-5943`; `tools/nc_rpc_adapter.py:2006-2011`
- **Root Cause:** When a confirmed `0x13` at `h_13` references an unconfirmed mempool tx `tx_mem` as `b2_reg_txid`, `nc_rpc_adapter` fetches it with `allow_mempool=True` and omits it from `absent_txids`. In `_validate_0x13_onchain:5925-5943`, `h_b2tx` is `None`, so the function skips the `if h_b2tx is not None:` block and returns `(None, True)` -> **`ORIGIN_STATUS_INCOMPLETE`**, even though an unconfirmed mempool tx is positively proven NOT confirmed at `<= h_13`!
- **Impact & Reproduction (`poc_h05_mempool_b2_reg_txid_split_brain.py`):**
  - `[NEG]` (Node B, `tx_mem` evicted -> `absent_txids`): `0x13` is inert -> `0x0c` promotes `id/alice-rescue`.
  - `[POS]` (Node A, `tx_mem` in mempool): `0x0c` rescue is blocked with **`ORIGIN_STATUS_INCOMPLETE`** — allowing a compromised `B_1` key to cause cross-node split-brain and block `0x0c` rescue.
- **Minimal Surgical Fix:** In `_validate_0x13_onchain:5925`, if `b2_tx_chk` is present in `chain.txs` with `in_mempool=True` (and `confirmed_height is None`), return `(None, False)` (positively inert).

---

### H-06 [HIGH]: All 6 Ward Protocol Entrypoints Drop `origin_bundles_by_oid` in `verify_origin_and_status`, Breaking Origin-Certified Guardians
- **Locations:** `tools/seallink_verifier.py:7501, 11470, 11781, 13195, 14603, 15318` (plus internal calls at `5155, 5368, 5403, 6812, 6885, 7126`)
- **Root Cause:** All six ward entrypoints (`verify_assent`, `verify_termination`, `verify_statement`, `_verify_backing_grant_chain`, `_validate_session_backing_grant`, `verify_migration`) pass `origin_bundles_by_oid` to `verify_ward_approvals(...)` **but omit `origin_bundles_by_oid` when calling `verify_origin_and_status(...)` right before it**. Any guardian carrying `link.origin` (e.g., an origin-certified adult parent or Sticky State-4 former ward) fails `_verify_guardian_incoming_assent` (`ORIGIN_UNVERIFIED`) -> `trace_slot` marks their slot **`contested_burned`** -> `GUARDIAN_INACTIVE`.
- **Impact & Reproduction (`poc_h06_ward_entrypoints_drop_origin_bundles.py`):**
  - `[NEG]`: Calling `verify_origin_and_status(ob_ward, ch, origin_bundles_by_oid=obs_map)` directly succeeds with `slots[2].state == "active"`.
  - `[POS-1]`: Calling `verify_statement(stmt_env, ch, origin_bundle=ob_ward, origin_bundles_by_oid=obs_map)` returns **`REFUSE GUARDIAN_INACTIVE`**.
  - `[POS-2]`: Confirms all 6 call sites omit `origin_bundles_by_oid=origin_bundles_by_oid`.
- **Minimal Surgical Fix:** Forward `origin_bundles_by_oid=origin_bundles_by_oid` in all 6 `verify_origin_and_status(...)` call sites and in internal `verify_issuer_role_at_height(...)` calls inside `verify_origin_and_status`.

---

### H-07 [HIGH]: Tier-1 vs Tier-2 `SLNK` Parity Break & Permanent Tier-2 Name-Bricking on Ownership Transfer (`D19-DEC-9A`, `D19-DEC-3A`)
- **Locations:** `tools/seallink_verifier.py:11104-11127` vs `2852-2858, 3065-3095`; `profiles/PROFILE-artifact-v1.md:71` vs `spec/SPEC-02-ledger-and-names.md:139, 144-145, 250`
- **Root Cause:** Independently confirmed across Audit Tracks 3 and 4. `SPEC-02 §3.3` mandates that values and `SLNK` frames on ownership transfers (`owner_rotated == True`, `owner_authored == False`) are strictly inert. Tier-1 enforces `owner_authored`, whereas Tier-2 (`L11105`) sets `slnk_authorized = spv_res["prev_owner_sighash_all"]` on `OP_NAME_UPDATE` — evaluating to **`True` even when `owner_rotated == True`**!
- **Impact & Reproduction (`poc_h07_tier2_slnk_transfer_bricking.py`):**
  - `[NEG]`: Seller `A` transfers `id/bought -> B` with malformed `SLNK` (`6a05534c4e4b060100`), then `B` self-updates cleanly -> Tier-1 `resolve_name` ignores it (`ADMIT`).
  - `[POS-1]`: Tier-2 `verify_tier2_name_history_page` permanently bricks `id/bought` -> **`REFUSE TICKET_PROOF_INVALID`**.
  - `[POS-2]`: With a valid `0x0b` on transfer `A -> B`, Tier-1 records `0` breaks while Tier-2 attaches `slnk_frame = 0x0b` (`owner_authored=False`).
- **Minimal Surgical Fix:** Change `seallink_verifier.py:11105` to `slnk_authorized = spv_res["owner_authored"]` and remove the contradictory `prev_owner_sighash_all` clause in `profiles/PROFILE-artifact-v1.md:71`.

---

### H-08 [HIGH]: `verify_session_open(op="extend")` Overwrites Revoked `opener_auth_seal`, Resurrecting Stolen Bearer Token (`D19-DEC-8C`)
- **Locations:** `tools/seallink_verifier.py:1397-1398, 14180-14231, 14728-14740`; `spec/SPEC-06-grants-and-delegation.md:180-181`
- **Root Cause:** Under `D19-DEC-8C`, spending the `sets.auth` seal (`seal1`) of device `K1` that opened session `S` immediately fast-halts bearer token `T` (`SESSION_INVALID` + durable `SEAL_SPENT` closure). However, when another enrolled device `K2` (`seal2` still live) calls `verify_session_open(op="extend", session_id=S)`, `verify_session_open`:
  1. Never checks whether `existing["opener_auth_seal"]` (`seal1`) is closed or spent!
  2. Sets `eff_opener_seal = opener_auth_seal` (`seal2`) at line `14227` and overwrites `updated["opener_auth_seal"] = seal2` at line `1398`!
- **Impact & Reproduction (`poc_h08_session_extend_resurrects_revoked_token.py`):**
  - `[NEG]`: After `K1`'s `seal1` is spent in mempool, `verify_bearer_session(T)` immediately refuses `SESSION_INVALID` and records a durable `SEAL_SPENT` closure.
  - `[POS]`: `K2` (`seal2`) calls `op="extend"` -> `ADMIT` (overwriting `opener_auth_seal` from `seal1` to `seal2`) -> compromised bearer token `T` is **RESURRECTED (`ADMIT`)**!
- **Minimal Surgical Fix:** On `op == "extend"`, (1) evaluate `existing["opener_auth_seal"]` (if present) against `FencedJournal` closures and live `ChainView` — refusing `SESSION_INVALID` if closed or spent — and (2) NEVER overwrite `existing["opener_auth_seal"]` (preserve the original `opener_auth_seal` immutably, or require the extender's `opener_auth_seal` to equal `existing["opener_auth_seal"]`).

---

### H-09 [HIGH]: Gatekeeper Provisional Gossip Revocation Deferral Ignores `log_id` / `valid_log_ids` Lineage (`D19-DEC-9C`)
- **Locations:** `tools/seallink_verifier.py:10443-10483, 10791-10799`; `profiles/PROFILE-artifact-v1.md:30`
- **Root Cause:** `valid_gossip_vetoes` discards `prp["log_id"]` (`L10479`) and `verified_head_state_seq` keys solely on `(role, actor_key, denial_key)` (`L10482`), even though `state_seq` is strictly monotonic **only within a single `0x14` log lineage (`valid_log_ids`)**.
- **Impact & Reproduction (`poc_h09_gossip_deferral_ignores_log_id.py`):**
  - `[NEG]`: Same-log `L1` gossip at `state_seq=2` (`== head_state_seq=2`) properly refuses `ARTIFACT_POLICY_DENIED`.
  - `[POS-1]` (Cross-log suppression): Notary `N1`'s older `state_seq=2` reinstatement on `L1` silently suppresses a brand-new `state_seq=1` gossip revocation signed by `N1` on separate log `L2` -> **`ADMIT`**!
  - `[POS-2]` (Cross-log false veto): `N1`'s gossip revocation on unpinned staging log `L2` falsely vetoes clean pinned log `L1` -> **`ARTIFACT_POLICY_DENIED`**.
- **Minimal Surgical Fix:** Retain `prp["log_id"]` on every `valid_gossip_vetoes` entry, store `(head_state_seq, valid_log_ids)` per verified head, and allow `head_state_seq > g_sseq` supersession ONLY when `g_log_id in head_valid_log_ids` (and scope gossip vetoes to pinned `log_id` lineages when `trusted_notaries[].log_id` is pinned).

---

### H-10 [HIGH]: `ColdNamecoinObserver` False-Positive `absent_txids`, Frameless `vout 0` BFS DoS, & Step 2b P2A Mempool Amplification (`D19-FIX-04`)
- **Locations:** `tools/nc_rpc_adapter.py:183-217, 759-768, 1635-1645, 1829-1835, 1902-1918, 2006-2009`
- **Root Causes & Live Reproduction (`poc_h10_adapter_false_absent_txids_and_bfs_dos.py`):**
  - **(a1) Over-broad `_is_rpc_not_found` (`L206, L216`):** Matches bare `"-5:"` (returning `True` on `"rpc-5: broken pipe"`, `"upstream-5: HTTP 429 rate limited"`) AND matches `"no such mempool transaction"` (the exact `-txindex=0` error message!), whereas `[NEG-A]` `"rpc-4: broken pipe"` returns `False`.
  - **(a2) Async `txindex` lag (`L759-768`):** `_check_txindex()` checks only `synced: True`, ignoring `best_block_height < tip_height` (`198 < 200`). Confirmed `b2_reg_txid` at `h=199` returns RPC `-5` and is placed in **`absent_txids`** with `txindex=True, node_reachable=True` — silently neutralizing a real confirmed `0x13 VOLUNTARY_REBIND`!
  - **(b) Frameless `vout 0` BFS DoS (`L1635-1645, L1902-1918`):** Spending a revoked seal framelessly followed by 258 ordinary spends of `vout 0` hits `hop > 257 -> utxo_rpc_failed=True -> node_reachable=False` (`CHAIN_UNHEALTHY`), permanently masking `SEAL_SPENT`!
  - **(c) Step 2b P2A mempool amplification (`L1831-1835`):** Checks `vin["txid"] in seed_ref_txids` without requiring `vout == 1` or non-P2A; a mempool tx sweeping P2A `vout=2` of a `0x14` tx with a fake `0x14` forces backward `getrawtransaction` walks across all attached attacker chains (up to `64 * 4096 = 262,144` RPCs).
- **Minimal Surgical Fix:** (a) Require `best_block_height >= tip_h` in `_check_txindex(tip_h)` and restrict `_is_rpc_not_found` to structured RPC `-5` + `"no such mempool or blockchain transaction"` (never bare `"-5:"` or `"no such mempool transaction."`); (b) only follow frameless `vout 0` for guardian slot seals (stop at hop 1 for revocable/single-use seals); (c) require `vin["vout"] == 1` and non-P2A in Step 2b `L1832`.

---

### H-11 [HIGH]: Silent Crash in `tools/build_site.py:_extract_archived_release()` + `tools/mutation_audit.py` AST Blind Spots (`D19-DEC-10B`)
- **Locations:** `tools/build_site.py:839-868`; `tools/mutation_audit.py:224-225, 266-277, 316-317, 354-360, 503-508, 519-663`
- **Root Causes & Live Reproduction (`poc_h11_build_site_archived_crash_and_mutation_blindspots.py`):**
  - **(a) `build_site.py:854`:** Calls undefined `_page(..., standalone=True)` (actual function is `render_page(..., inline_css=True)`), crashing with `NameError`, silently swallowed by `except Exception: pass` at line `867`. Running `_extract_archived_release("v1.0.0-draft.18")` extracts 15 schemas (`[NEG-A]`) but generates **`0` `.html`/`.html.sha256` files** (`[POS-A]`)!
  - **(b) `mutation_audit.py` AST blind spots:** Measured directly on unmodified `tools/seallink_verifier.py` and `tools/nc_rpc_adapter.py`:
    - `refusal-return` finds 948 static sites (`[NEG-B]`) but **misses 234 dynamic `return VerifierResult("REFUSE", var)` sites** (`[POS-B1]`);
    - `logic` skips **161 `Assign`/`AnnAssign` `BoolOp`s** across verifier+adapter — including `nc_rpc_adapter.py:2133` (`consistent = ...`) and `2396` (`recheck_consistent = ...`), the core observation-bracket guards (`[POS-B2]`);
    - `_is_short_circuit_guard` suppresses **463 multi-clause `if` `BoolOp` sites** in `seallink_verifier.py` (`[POS-B3]`).
- **Minimal Surgical Fix:** (a) Replace `_page(..., standalone=True)` with `render_page(..., inline_css=True)` and log/raise instead of `except Exception: pass`; (b) extend `mutation_audit.py` to mutate `VerifierResult("REFUSE", <expr>)` returns, `Assign`/`AnnAssign` `BoolOp`s, and non-guard trailing edges inside `_is_short_circuit_guard`.

---

## MEDIUM Findings

### M-01 [MEDIUM]: Gatekeeper `_PROPAGATE_HARD_ERRS` Misspelled Codes & Spec Violation Masking `"fail"` Vetoes
- **Locations:** `tools/seallink_verifier.py:10426-10439`; `profiles/PROFILE-artifact-v1.md:41-44`; `registry/refusal-codes.json:22, 25`
- **Reproduction (`poc_m01_gatekeeper_hard_errs_masks_veto.py`):** Confirms dead unregistered strings `"CHAIN_VOID"` and `"CHAIN_DISAGREEMENT"` in `_PROPAGATE_HARD_ERRS` (`[POS-1]`), and reproduces live that `[shallow_notarization, confirmed_fail_veto]` returns `CHAIN_DEPTH_INSUFFICIENT` early (`[POS-2]`), masking `ARTIFACT_POLICY_DENIED` (`[NEG]` reversed order returns `ARTIFACT_POLICY_DENIED`), contradicting `PROFILE-artifact-v1.md §2 item 5`.
- **Fix:** Replace with `"CHAIN_OBSERVATION_VOID"` / `"CHAIN_NODE_DISAGREEMENT"`, and remove `"CHAIN_DEPTH_INSUFFICIENT"` and `"CHAIN_TX_CONSTRUCTION"` from `_PROPAGATE_HARD_ERRS`.

### M-02 [MEDIUM]: `_verify_0x14_utxo_chain` `_verified_nodes` Cache Bypasses `vout == 1` + Three Unhandled Remote Crashes
- **Locations:** `tools/seallink_verifier.py:8715-8724, 10130, 10195`; `tools/seallink_ref.py:3419`
- **Reproduction (`poc_m02_utxo_cache_vout_bypass_and_crashes.py`):**
  - `[NEG-A]` / `[POS-A]`: Standalone `cp2` spending `vout=2` refuses `CHAIN_FRAME_INVALID`, whereas with shared `_verified_nodes` warmed by valid `cp2`, line `8716` returns `True` BEFORE line `8722` checks `vout != 1` -> **`ADMIT`**!
  - `[POS-B/C/D]`: Reproduces `AssertionError` at `L10195` (`TrustedEpochAnchor(L1)` + `L0` item), `TypeError` at `L10130` (`seq=None` before wire validation), and `TypeError` at `seallink_ref.py:3419` (`hashes=None`).
- **Fix:** Move `if rem < 1 or cur_op.get("vout") != 1:` before the `_verified_nodes` cache lookup; guard `anchor_target_cp is None -> proof_err`, check `isinstance(..., int)` before `+ 1` at `L10130`, and validate `isinstance(hashes, list)` in `rfc9162_verify_inclusion`.

### M-03 [MEDIUM]: `tools/speclint.py` Physical-Consistency Gate (`D19-DEC-10A`) Misses Published Fixture Inconsistencies
- **Locations:** `tools/speclint.py:1835-2061`
- **Reproduction (`poc_m03_speclint_physical_consistency_gaps.py`):** While `speclint.py --vectors-only --require-jsonschema` exits `0` (`[NEG]`), scanning `vectors/*.json` reproduces **7** temporal `ORPHAN_SPENT_BY` (`h_spender < h_output`) paradoxes — including positive `ADMIT` vector `d17-mut-confirmed-height-zero-admit` where an output confirmed at `h=749981` claims `spent_by_txid` confirmed at `h=1` (749,980 blocks earlier!) — plus **2,521** bidirectional `SPENT_BY_MISMATCH` entries (**39** forward `spent_by_txid` mismatches + **2,482** reverse unmarked spends across `vectors/*.json`, including `trace-01` and `trace-03`).
- **Fix:** In `speclint.py`'s physical-consistency gate, enforce `h_spender >= h_output`, bidirectional `spent_by_txid <-> spender.inputs` consistency on positive vectors/traces, and monotonic block MTPs across ascending heights.

### M-04 [MEDIUM]: `ColdNamecoinObserver` Step 4b Stale `b2_name` Policy, Global `trusted_log_head_set` Suppression, & `_get_active_blockhash` `"-8:"` Masking
- **Locations:** `tools/nc_rpc_adapter.py:383-403, 804-810, 1883-1894, 1989-2035`
- **Reproduction (`poc_m04_adapter_b2_refresh_and_rpc_gaps.py`):**
  - `[NEG-A]` / `[POS-A]`: `build_chain_view(extra_names=["id/a1"])` discovers `id/a2` with `owner_policy="key"`, whereas `extra_names=["id/a1", "id/a2"]` skips Step 4b refresh leaving `id/a2` stuck at `unknown_unspent_spk`.
  - `[POS-B]`: `_collect_wire_hints` omits `terminal=True, handover_next_vout=1` from `log_outpoints`, and global `if not trusted_log_head_set:` skips uncached logs' `log_genesis_outpoints`.
  - `[NEG-C]` / `[POS-C]`: `"HTTP 404 from rpc-7: timed out"` sets `_hdr_rpc_failed=True`, whereas `"HTTP 404 from rpc-8: timed out"` matches bare `"-8:"` and leaves `_hdr_rpc_failed=False`.
- **Fix:** Backfill `unknown_unspent_spk` entries from `policies_by_spk` after Step 4b; include `handover_next_vout=1` in `log_outpoints` and scope `trusted_log_head_set` per log; apply transport-error exclusion + strict JSON-RPC `-8` matching in `_get_active_blockhash`.

### M-05 [MEDIUM]: Origin Verifier Refusal-Code, 16 KiB Raw-Bytes Limit, 257th `0x13` Inert Cap, & Missing Bounds
- **Locations:** `tools/seallink_verifier.py:5254-5262, 5316-5424, 5916-5917, 7405-7408`; `registry/object-types.json:154`; `spec/SPEC-04-origin-and-guardianship.md:47, 209, 253`
- **Reproduction (`poc_m05_origin_edge_bounds_and_caps.py`):**
  - `[NEG-A]` / `[POS-A]`: `origin_tx` Profile `W` violation returns `CHAIN_TX_CONSTRUCTION`, whereas `binding_seal` spend Profile `W` violation returns `ORIGIN_BINDING_INVALID` (contradicts `SPEC-04 §6:209`).
  - `[POS-B]`: `_pick_origin_bundle_for_oid:7407` hardcodes `max_bytes=16384`, silently dropping a valid 23,781-byte raw-bytes `seallink-origin/1` (normative limit: `65536` B).
  - `[POS-C]`: 257th `0x13` returns inert `(None, False)` instead of fail-closed `(None, True)` (`ORIGIN_STATUS_INCOMPLETE`), and `status_seal` loop (`L5316-5424`) omits the 256-transition bound (`SPEC-04 §2.1:47`).
- **Fix:** Return `CHAIN_TX_CONSTRUCTION` for `binding_seal` Profile `W` failures; raise `_pick_origin_bundle_for_oid` `max_bytes` to `65536`; fail closed `ORIGIN_STATUS_INCOMPLETE` on `seen_binding_regs` cap and add 256-transition bound on `seen_status_ops` + `max_name_history_entries` across direct lineage walks.

### M-06 [MEDIUM]: Tier-2 SPV `expected_cursor` Optional `name`/`registration` Forgery & Regtest Unseeded `has_more` `< 11` Header Deadlock
- **Locations:** `tools/seallink_verifier.py:10908, 10962, 11038-11051`; `schemas/profile-artifact.schema.json:101`
- **Reproduction (`poc_m06_tier2_cursor_and_regtest_gaps.py`):**
  - `[NEG-A]` / `[POS-A]`: With a 7-field `expected_cursor`, a forged terminal `updates=[]` page refuses `TICKET_PROOF_INVALID`; with a 5-field `expected_cursor` (omitting `name`/`registration`), it returns **`ADMIT`** with forged `details["name"] == "id/forged-other-name"` and forged `registration == ff..ff:99`.
  - `[POS-B]`: Regtest unseeded Page 1 (`height=11`, 2 headers, `has_more=True`) returns `ADMIT` with `len(next_header_checkpoint["recent_11_times"]) == 2`, which Page 2 immediately refuses with `TICKET_PROOF_INVALID`.
- **Fix:** Validate `expected_cursor` against `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` (making `name` and `registration` mandatory); remove `(not pp["updates"] or "next_header_checkpoint" in pp)` at `L10962`.

### M-07 [MEDIUM]: `tools/build_site.py` Backslash Protocol-Relative Link Sanitizer Bypass & Missing `chainview.schema.json` Headers
- **Locations:** `tools/build_site.py:135-145, 1680-1700`
- **Reproduction (`poc_m07_build_site_backslash_url_bypass.py`):** `[NEG]` confirms `//evil.example` and `javascript:` are stripped to plain text (`D19-FIX-19`), while `[POS-1]` reproduces that `/\evil.example`, `\/evil.example`, and `\\evil.example` bypass `lower_norm.startswith("//")` and emit clickable `<a href="...">` tags (normalized by browsers to protocol-relative URLs!). `[POS-2]` confirms `_headers` covers `/schemas/*` but omits `/conformance/schemas/*` (`chainview.schema.json`).
- **Fix:** Normalize `\` -> `/` before the `//` check (or reject any href starting with `[/\\]{2}`), and add `/conformance/schemas/*` to `_headers`.

---

## LOW Findings

### L-01 [LOW]: Consolidated Spec / Schema / Code Parity & Input-Hygiene Divergences
- **Reproduction (`poc_l01_spec_schema_hygiene_divergences.py`):**
  - **(a) `HttpsUri` `#` fragment:** `SPEC-01 §7:229` explicitly forbids `#` fragments, while `registry/locator-schemes.json:42`, `schemas/common.schema.json:213`, and `seallink_ref.py:4601-4615` accept `https://example.com/a#frag` (align spec or reject `#` in `validate_https_uri` + schema).
  - **(b) `D19-DEC-7D` refusal code:** `SPEC-02 §3.1:97` specifies `CHAIN_SCRIPT_UNSUPPORTED` for `either_of_2(a=2-of-2)`, whereas Step 8 JSON Schema (`schemas/common.schema.json:331-339`) returns `WIRE_MEMBER` before `compile_script_policy` runs.
  - **(c) `seq <= 4096` schema claim:** `SPEC-05 §6:154` states `schemas/log.schema.json` enforces `seq <= 4096`, whereas `LogCheckpoint.payload.seq` (`schemas/log.schema.json:190`) intentionally omits `maximum: 4096` so Mode 4 `cp_next` can parse `seq > 4096` (align SPEC-05 wording or route `seq > 4096` via `cp_next_raw_hex`).
  - **(d) `_is_0x0e_guardian_csv_branch:4910`:** Calls raw `bytes.fromhex(wit[-2])` before `_tx_satisfies_witness_w`, raising unhandled `ValueError` on malformed ChainView hex.
  - **(e) `nc_rpc_adapter._is_hex64:169`:** Uses `bytes.fromhex` without regex, accepting whitespace (`"a"*62 + "  "`) and uppercase (`"A"*64`).
  - **(f) Direct-call type hygiene & Python 3.9 parity:** `check_guardian_policy_integers` (`seallink_ref.py:3114`) accepts `bool` (`True`); `Tier1Verifier.__init__` (`L1743-1762`) lacks fallback validation on `TrustedOriginIssuerPin` when `require_jsonschema=False` and `jsonschema` is absent; `seallink_verifier.py:9075, 9246` uses Python 3.10+ `.bit_count()` despite `seallink_ref.py:3273`'s Python 3.9 `_popcount()`.
  - **(g) Minor doc/lint parity:** `speclint.py` omits `chainview.schema.json` in 4 loops (`L1338, 1367, 1622, 1781`) and checks `draft.`-only stale versions (`L1790`); `PROFILE-artifact-v1.md:75` mandates SegWit `00 01` unconditionally despite legacy registrar `OP_NAME_NEW` parity (`seallink_ref.py:3964-3975`) and omits the regtest BIP94 timewarp check enforced at `seallink_verifier.py:10930`; `SPEC-05 §6:182` states missing `cp_tx.block_hash` returns `CHAIN_UNHEALTHY` while code returns `CRED_ANCHOR_MISSING`; `_CONCLUSIVE_FRAUD_SIG_ERRS` (`L9324-9332`) includes 7th code `NAME_WRITER_UNVERIFIED` not listed in `SPEC-05 §6:204`; `TrustedEpochAnchor` lacks `root_log_id` for `expected_log_id=L_0`; `trusted_release_issuers` `tr_match` (`L10496-10504`) is order-dependent across overlapping prefixes on handover; `verify_ward_approvals` (`L7272-7300`) omits explicit `seen_guardian_names` check alongside `seen_guardian_regs`.

---

## Explicitly Dropped / Unconfirmed Hypotheses

The following adversarial hypotheses were explicitly constructed, probed against unmodified `fe8cc226fa1f4105bb15206e7299936c70227b0c`, and **dropped** because existing controls held up cleanly:
1. **Non-canonical P2WSH `witnessScript` bypass (`OP_0 OP_IF..OP_DROP OP_1`, `OP_RETURN`, `OP_CODESEPARATOR`, non-minimal CSV push, extra witness stack items, missing `NULLDUMMY`, `len(sigs) != m`):** Dropped — `_parse_p2wsh_supported_template` (`L2385-2464`) round-trips through `compile_script_policy` and `_tx_satisfies_witness_w` (`L2473-2568`) rejects every tested trick.
2. **Script collision between `either_of_2`, `arbiter_or_both`, and `single_use_1_of_2`:** Dropped — `D19-DEC-7D` + canonical `_branch_spec_sort_key` guarantees disjoint compiled `witnessScript` byte layouts.
3. **Same-block `0x02` batch funding bypass (`ph_i == a_h`) & dead `"L"` construction in `Grant.revocation`:** Dropped — `_verify_issuance_anchor_live` (`L14333-14355`) enforces strict `ph_i < a_h` on all non-linkage inputs and `schemas/grant.schema.json` enforces `"const": "W"`.
4. **P2A (`51024e73`) exploitation via Mode 4 `cp_next_raw_hex` or handover `L_2` `seq == 1` skip:** Dropped — `_tx_satisfies_witness_w` rejects non-SegWit-v0 prevouts, `_is_0x14_seal_chain_ancestor:8657` rejects P2A `vout 1`, and `_verify_0x14_utxo_chain:8769` requires `seq == 1` to spend `gen_op`.
5. **`0x0b` content-role (`cred`/`notary`/`release`) killing `0x14` spine:** Dropped — `verify_log_checkpoint` and `verify_log_fraud:_auth_cp` pass `ignore_role_break=True`, keeping content-role breaks isolated from `0x14` spines while still rejecting affected items/state records (`ignore_role_break=False`).
6. **Ward self-forgery of Sticky `State 4` without `capacity/1` or `majority_unix`:** Dropped — `origin_id` is chain-anchored in `link.origin`, `capacity/1` is anchored on `status_seal` + `capacity_authority`, and `pre_trigger_pks` disjointness blocks guardian-key reuse.
7. **FIDO2 `allowed_origins` `https://` bypass, malformed `rp_id`, CBOR tag nesting `> 16`, & Unicode noncharacters:** Dropped — `_fido2_origin_matches_rp_id` (`ref:1557-1586`) validates `is_valid_rp_id(rp_id)` first and rejects `http://`/`https://` in `allowed_origins`; `_cbor_consume_item` (`ref:1382-1431`) counts Major Types 4, 5, and 6 toward depth `<= 16`; `_validate_string` (`ref:272-286`) rejects all 66 noncharacters in both keys and values (`WIRE_STRING`).
8. **`federated-screening` vault bypass without `policy.trust_root_pin` or tampered `fields_sha256`:** Dropped — `verify_federation_disclosure` (`L15490-15809`) mandates local `policy.trust_root_pin` in both phases and validates canonical `sl.pii_disclosure_digest`.
9. **`FencedJournal` attended recovery `boundary_header_time <= fenced_at + 7200` bypass, unsettled-reservation resurrection, & `session-open` restart nonce replay:** Dropped — `FencedJournal.append("recovery")` (`L1437-1463`) enforces strict `> fenced_at + 7200` (`JOURNAL_FENCED`), forces unsettled reservations into `terminal_invocations` + `SINGLE_USE_CONSUMED`, and persists `(grant_id, nonce) -> request_id` atomically inside `session-state`.

---

## Verification Matrix — `VERIFIED — NO EXPLOIT FOUND` vs. Regressions

| Area / Decision / Fix | Status | Notes |
|---|---|---|
| **Surface 1: Witness Profile `W` (`D19-FIX-05`, `D19-DEC-5`, `D19-DEC-7D/E`)** | **VERIFIED — NO EXPLOIT FOUND** *(1 LOW code mismatch L-01b)* | Canonical P2WSH template round-trip, `NULLDUMMY`, exact `len(sigs)==m`, BIP-66 DER `0x01`, `0x0e` BIP-68 CSV lock (`version>=2`, flags, delay), `ph_i < a_h` on `0x02`, `"L"` dead in `Grant.revocation` all held up cleanly. |
| **Surface 2a: `0x14` `seq <= 4096` cap, non-adjacent Mode 2/3 `delta` & queued-rotation window, Mode 4 `L1_zombie` & `P2A` non-spendability, `0x0b` content-role spine isolation, same-seq RBF `peaks[]` (`D19-DEC-1C`, `D19-FIX-01/02/03`)** | **VERIFIED — NO EXPLOIT FOUND** | Core `seq<=4096` boundary, Mode 2/3 `state_seq <= state_seq_a + delta` arithmetic, cross-handover `_verify_state_record_inclusion_height`, P2A EOL non-spendability, and same-seq honest RBF `peaks[]` held up cleanly. |
| **Surface 2b: Mode 4 `cp_next_raw_hex`, `TrustedEpochAnchor`, `0x0b(log_seal)`, orphaned `seq+1`, stateful deadlocks (`D19-DEC-1A/B/D`)** | **FAILED — BLOCKERS & HIGHS** | **B-01**, **B-02**, **H-01**, **H-02**, **H-03**, **M-02**. |
| **Surface 3a: 82B `0x13` `uint32_le` framing, `T_offer` consent rules, post-maturity `B_2` rotation boundary, self-sufficient `B_k`, State-4 anti-forgery, `0x0f` monotonic `eff_h`, `valid_from_height`, `8 × 32 / 128 KB` ward caps (`D19-DEC-2`, `D19-DEC-3C`, `D19-DEC-7A`)** | **VERIFIED — NO EXPLOIT FOUND** | Exact 82B framing, `b2_reg_vout > 65535`, `h_offer == h_13` rejection, `h > h_13 + D` post-maturity rotation, `valid_from_height` boundary, monotonic `0x0f`, and `8 × 32 / 128 KB` caps all held up cleanly. |
| **Surface 3b: `D19-DEC-4` durable `halted` slots, `D19-DEC-3B` hostile `B_1` anti-bricking, State-4 `0x10` lockout, mempool `b2_reg_txid`, origin-certified guardians** | **FAILED — BLOCKERS & HIGHS** | **B-03**, **B-04**, **H-04**, **H-05**, **H-06**, **M-05**. |
| **Surface 4a: FIDO2 `allowed_origins`/`rp_id`, CBOR tag+container depth `<= 16`, Unicode noncharacters, `federated-screening`, `FencedJournal` recovery & `session-open` nonce replay (`D19-DEC-6/7B/7C/8A/8B`, `D19-FIX-07/08/11/12`)** | **VERIFIED — NO EXPLOIT FOUND** | All wire/FIDO2/CBOR/noncharacter/federation/recovery/nonce-replay controls held up cleanly under adversarial probing. |
| **Surface 4b: Bearer session `opener_auth_seal` on `op="extend"` (`D19-DEC-8C`)** | **FAILED — HIGH** | **H-08** (`op="extend"` overwrites revoked `opener_auth_seal`, resurrecting token `T`). |
| **Surface 5a: Tier-2 SPV cold rotation, AuxPoW, `nc28.0` retarget, `max_tip_age_seconds` (5400 vs 5401), Gatekeeper `standard` vs `hardened` quorum & `bootstrap_expires_at`, `ColdNamecoinObserver` RBF race & `funding_prevouts` stubs (`D19-DEC-9A/B`, `D19-FIX-04 #1/#4/#5`)** | **VERIFIED — NO EXPLOIT FOUND** | Core Tier-2 SPV PoW/retarget/cold-rotation/tip-age, Gatekeeper quorum/veto discharge, and `ColdNamecoinObserver` RBF-race & stub-merge logic held up cleanly. |
| **Surface 5b: `ColdNamecoinObserver` Step 4b / `absent_txids` / frameless BFS / Step 2b P2A, Tier-2 `SLNK` transfer parity, Gatekeeper gossip `log_id` & `_PROPAGATE_HARD_ERRS`, `release.yml`/`deploy-site.yml`/`build_site.py`/`mutation_audit.py`/`speclint.py` (`D19-DEC-9C/10`, `D19-FIX-04/19`)** | **FAILED — BLOCKERS & HIGHS** | **B-05**, **B-06**, **B-07**, **H-07**, **H-09**, **H-10**, **H-11**, **M-01**, **M-03**, **M-04**, **M-06**, **M-07**, **L-01**. |

---

## Final Verdict & Pre-`v1.0.0-rc1` Gate Checklist

### Verdict: **NO-GO for freezing `v1.0.0-rc1`**

Do **NOT** tag `v1.0.0-rc1` until all **7 BLOCKER** and **11 HIGH** findings are closed with regression tests added to `vectors/security-conformance.json` / `tools/nc_rpc_adapter.py`:
1. **Protocol / Verifier Blockers (`B-01..B-04`):** Bind Mode 4 `cp_next_raw_hex` to `issuer` + `compute_log_id` + `0x0b(log_seal)`; remove untrusted `log_ctx["trusted_epoch_anchor"]` fallback and add `seq`/`terminal` to `TrustedEpochAnchor`; key `guardian_slot` closures independent of `slot` and persist `SEAL_SPENT` on confirmed depth-1 `active -> vacant` and `absent_from_utxo`; emit `unsupported_script` (not `history_truncated` or `unknown_unspent_spk`) for consensus-valid legacy/non-template scripts on `B_1` so `0x0c` rescue cannot be bricked.
2. **Observer & CI/Release Blockers (`B-05..B-07`):** Restrict `ColdNamecoinObserver` Step 4b `0x13` discovery strictly to confirmed tracked name lineages; break the Git SHA-1 fixed-point deadlock in `.github/workflows/release.yml` (`D19-DEC-10C`) and fix the `-rc.1` regex + `deploy-site.yml` parity; isolate Python (`python3 -I`) and fix `speclint.py` `sys.path`, `persist-credentials: false`, and `well-known/` symlink handling in `deploy-site.yml`/`build_site.py`.
3. **High-Severity Regressions (`H-01..H-11`):** Close `0x0b(log_seal)` handover/expiry/fail-open/deadlock gaps, orphaned `seq+1` integrity skip, stateful `0x14` handover deadlocks, State-4 `0x10` split-brain, mempool `b2_reg_txid` split-brain, dropped `origin_bundles_by_oid` across all 6 ward entrypoints, Tier-2 `SLNK` transfer bricking, `session-open(extend)` `opener_auth_seal` resurrection, Gatekeeper gossip `log_id` scoping, adapter `txindex`/BFS/P2A flaws, `build_site.py:_page` crash, and `mutation_audit.py` AST blind spots.
