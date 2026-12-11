# SealLink v1.0.0-draft.27 — Cold Two-Round Swarm Specification Audit Report (`REPORT.md`)

## 1. Executive Release-Gate Verdict: **`HOLD`**

> ### **RECOMMENDATION: `HOLD` — Do NOT Declare Unit 1 Core CLOSED and Do NOT Open Unit 2 (`sl-pqc`)**
>
> Under the strict release-gate criterion (**`GO` iff `0 tier-1` and `0 tier-2` findings**), SealLink `v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`) is **unquestionably `HOLD`**:
> - **`15` release-blocking `tier-1` findings** — **100% (`15/15`) are live Badge I bugs** reproduced directly against unmodified `tools/seallink_verifier.py` and `tools/nc_rpc_adapter.py` through public verifier entrypoints on strict Draft 2020-12 schema-valid inputs.
> - **`53` pre-`rc` `tier-2` findings** — **`32` Badge I** live implementation/schema bugs + **`21` Badge II** rulebook-only contradictions/omissions causing clean-room Go/Rust divergence.
> - **`2` `tier-3` findings** (`1` Badge I, `1` Badge II) tracked for post-gate polish.
> - **`3` Round-1 hypotheses verified Badge III (`VERIFIED — NO GAP FOUND`)** (`H-S1-05`, `H-S1-06`, `H-S5-06`).
> - **Standalone Counterexample Verification:** **`70 / 70` PASS** in `audit-artifacts/draft27-cold-redteam-swarm/repro.log` (all 70 scripts exit `0` under `--expect-gap`, exit `1` in plain fail-on-gap mode, enforce strict Draft 2020-12 JSON Schema validation on every crafted object, and make `0` private helper calls).

---

## 2. Audit Metadata & Two-Round Integrity Proof

- **Repository:** `/home/agent/seallink-spec`
- **Target Specification & Reference Implementation:** SealLink `v1.0.0-draft.27`
- **Base Commit SHA:** `bff37882bcfdc0c13a3f72920d9c4699480a575b` (Tree SHA: `d42d7b36c3cc271510377954d7864dadacdca163`)
- **Delivery Branch:** `audit/draft27-cold-redteam-swarm`
- **Round-1 Commit #1 SHA:** `29a430657696b5acb716e508de27218a27d69f9d` (`audit-artifacts/draft27-cold-redteam-swarm/HYPOTHESES.md`, `64` deduplicated cold blind rulebook hypotheses committed strictly before unlocking `tools/`).
- **Target Integrity:** Zero tracked files outside `audit-artifacts/draft27-cold-redteam-swarm/` were modified (`git diff bff37882bcfdc0c13a3f72920d9c4699480a575b -- spec profiles schemas registry conformance tools CONFORMANCE.md OPEN-QUESTIONS.md` is empty, verified inside `run_all.sh` and `repro.log`).
- **Anti-Anchoring & Isolation Proof:** Round 1 consulted strictly the open normative corpus (`spec/`, `profiles/`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`); Round 2 unlocked `tools/` inside `/home/agent/seallink-spec` while never inspecting unrelated `audit-artifacts/draft27-cold-redteam/`, `cleanroom-impl/`, or `run_*.json`.
- **Runtime & Schema Proof:** Executed on `/usr/bin/python3` (`jsonschema` 4.19.2, `cryptography` 46.0.5) with strict Draft 2020-12 schema validation across all `70` standalone counterexample scripts (`audit-artifacts/draft27-cold-redteam-swarm/tests/`), full reproduction captured in `audit-artifacts/draft27-cold-redteam-swarm/repro.log`.
- **Round-1 Predictive Accuracy:** **`61 / 64` (95.3%)** of cold rulebook-only hypotheses confirmed genuine gaps (`39` Badge I live in `tools/`, `22` Badge II rulebook-only / clean-room divergence), with **`3 / 64` (4.7%)** verified Badge III Solved Clean (`H-S1-05`, `H-S1-06`, `H-S5-06`). Round-2 unlocked code inspection uncovered **`9` brand-new live Badge I code bugs** (`R2-X-01`, `R2-X-02`, `R2-S1-01`, `R2-S2-01`, `R2-S3-01`..`04`, `R2-S5-01`).

---

## 3. Summary Breakdown Tables & 73-Row Master Verdict Matrix

### 3.1 Badge × Priority Tier Scorecard (`73` Total Adjudicated Items)

| Classification | Total | `tier-1` *(Release-Blocking)* | `tier-2` *(Fix Before `rc`)* | `tier-3` *(Track / Polish)* | Verified Standalone Scripts |
| --- | :-: | :-: | :-: | :-: | :-: |
| **Badge I — Confirmed Gap (Rulebook + Implementation / Code Bug)** | **48** *(39 R1 + 9 R2)* | **15** | **32** | **1** | **48 / 48** (`0` / `1`) |
| **Badge II — Confirmed Gap (Rulebook-Only / Clean-Room Divergence)** | **22** *(22 R1)* | **0** | **21** | **1** | **22 / 22** (`0` / `1`) |
| **Badge III — Solved Clean (`VERIFIED — NO GAP FOUND`)** | **3** *(3 R1)* | — | — | — | *(N/A)* |
| **GRAND TOTAL** | **73** | **15** | **53** | **2** | **70 / 70 PASS** |

### 3.2 Sector × Badge / Tier Breakdown

| Sector / Auditor | R1 IDs | New R2 | Total | Badge I | Badge II | Badge III | `tier-1` | `tier-2` | `tier-3` | Scripts Verified |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Cross-Sector (`verifier`) | — | 2 | **2** | 2 | 0 | 0 | 0 | 2 | 0 | **2 / 2** |
| Sector 1 (`sec1-wire`) | 11 | 1 | **12** | 6 | 4 | 2 | 1 | 8 | 1 | **10 / 10** |
| Sector 2 (`sec2-ledger`) | 9 | 1 | **10** | 7 | 3 | 0 | 2 | 8 | 0 | **10 / 10** |
| Sector 3 (`sec3-origin`) | 16 | 4 | **20** | 14 | 6 | 0 | 3 | 17 | 0 | **20 / 20** |
| Sector 4 (`sec4-contracts`) | 14 | 0 | **14** | 12 | 2 | 0 | 7 | 7 | 0 | **14 / 14** |
| Sector 5 (`sec5-grants`) | 14 | 1 | **15** | 7 | 7 | 1 | 2 | 11 | 1 | **14 / 14** |
| **TOTAL** | **64** | **9** | **73** | **48** | **22** | **3** | **15** | **53** | **2** | **70 / 70** |

### 3.3 Master Verdict Matrix (All `64` Round-1 Canonical IDs + `9` New Round-2 IDs = `73` Rows)

| # | ID | Sector | Source | Badge | Calibrated Tier | Title & Verified Evidence | Primary Spec / Schema & `tools/` Citations | Standalone Script (`tests/...`) |
| :-: | --- | :-: | :-: | :-: | :-: | --- | --- | --- |
| 1 | **`R2-X-01`** | Cross | New R2 | **Badge I** | `tier-2` | `verify_wire_bytes` skips Step 9b.4 embedded-envelope signature check on container `seallink-ticket/1` (admits forged embedded `seallink-release/1`) | `SPEC-01 §7 Step 9b.4` L246; `seallink_verifier.py:2841-2854` | `tests/test_r2_x_01_ticket_embedded_sig.py` |
| 2 | **`R2-X-02`** | Cross | New R2 | **Badge I** | `tier-2` | `seallink-guardian/1` off-curve 66-hex `active_policy.keys.a` refuses `WIRE_MEMBER` (Step 9b.1) instead of `WIRE_KEY` (Step 9b.3), diverging from `keys.b` | `SPEC-01 §7 Step 9b.1/9b.3` L234/L242; `seallink_verifier.py:3010-3016` | `tests/test_r2_x_02_guardian_offcurve_code.py` |
| 3 | **`H-X-01`** | Sec 1 | R1 *(merges `H-S1-03`, `H-S5-12`)* | **Badge I** | **`tier-1`** | `session-terminate` omitted from Step 7b `bearer-sessions` gate; core-only `verify_owner_command` ADMITs or leaks durable `manifest-head` on `REFUSE/ACTION_UNSUPPORTED`; undocumented `session-state(close)` body | `SPEC-01:215`, `SPEC-03:202-204`, `SPEC-06:211`; `seallink_verifier.py:2764-2804, 6414-6448` | `tests/test_h_x_01_session_terminate_gate.py` |
| 4 | **`R2-S1-01`** | Sec 1 | New R2 | **Badge I** | `tier-2` | `_is_safe_authority_path` splits on `/` before percent-decoding `%2f`/`%2F`, bypassing dot-segment & empty-segment traversal checks (`..%2fadmin`, `%2f%2f`) | `SPEC-01:235-236`; `seallink_ref.py:5528-5539` | `tests/test_r2_s1_01_encoded_slash_traversal.py` |
| 5 | **`H-S1-01`** | Sec 1 | R1 | **Badge II** | `tier-2` | `registry/constraints.json:36,44` omits `arg_type == "string"` guard on `prefix`/`suffix` narrowing (contradicting `SPEC-01 §6.2` & `seallink_ref.py:3430,3440`); `ActionProfileOverride.arg_types` omits `"boolean"` | `registry/constraints.json:36,44`, `SPEC-01 §6.2`, `runner-contract.schema.json`; `seallink_ref.py:3427-3446` | `tests/test_h_s1_01_constraints_registry_divergence.py` |
| 6 | **`H-S1-02`** | Sec 1 | R1 | **Badge I** | `tier-2` | `allow_untyped=True` / standalone `ClauseObject` subset heuristic inverts `WIRE_MEMBER`/`WIRE_SIZE`/`WIRE_NOT_CANONICAL` into `WIRE_STRING` when `text` has legal `\n`; omitted from `SPEC-01 §7` | `SPEC-01 §7`, `SPEC-05:30`, `RUNNERS.md:206`; `seallink_verifier.py:2702-2755` | `tests/test_h_s1_02_allow_untyped_clause_object.py` |
| 7 | **`H-S1-05`** | Sec 1 | R1 | **Badge III** | — | **SOLVED CLEAN:** `SL-IDEN-003` dormant `{"p": H}` cross-role single-key union matches `SPEC-03:43` and is caught upon disclosure at `resolve_role_policy:4699` / `resolve_manifest:5627-5632` | `SPEC-03:43`; `seallink_verifier.py:4064-4111, 4699, 5627-5632` | *(none — Badge III)* |
| 8 | **`H-S1-06`** | Sec 1 | R1 | **Badge III** | — | **SOLVED CLEAN:** `webauthn-fido2` `expected_hosts=[]` & Step-1 layering use `is not None`/`isinstance` across all 6 entrypoints and fail closed on invalid `allowed_fido2_origins` | `SPEC-01:92-93,246`, `SPEC-03:186,202`; `seallink_verifier.py:2604-2610, 5683-5706, 6326-6352` | *(none — Badge III)* |
| 9 | **`H-S1-07`** | Sec 1 | R1 | **Badge I** | `tier-2` | Transport endpoint & `LocatorUri` non-numeric-port SSRF bypass (`localhost:ssh`, `meta.internal:admin`), `[ipv6]:port/` rejection, + `SPEC-01` Clause (3)/(4) omissions | `SPEC-01:235,241`; `seallink_verifier.py:398-461`, `seallink_ref.py:5969-5980` | `tests/test_h_s1_07_transport_endpoint_grammar.py` |
| 10 | **`H-S1-08`** | Sec 1 | R1 | **Badge II** | `tier-2` | `SPEC-03:95` `canonicalize_endpoint` uses open-ended default ports & blanket RFC 3986 ref while `seallink_verifier.py:362-368,505-536` hardcodes 5 ports & preserves `%2f`/`%7E` -> `scope_key`/`c(n)` divergence | `SPEC-03:95`; `seallink_verifier.py:362-368, 505-536` | `tests/test_h_s1_08_canonicalize_endpoint_preimage.py` |
| 11 | **`H-S1-09`** | Sec 1 | R1 | **Badge I** | `tier-2` | Per-`signer_class` `statement-head` allows conflicting `device` `statement_id`s at equal `seq=5`; `from_dict` flips `ADMIT`/`MANIFEST_ROLLBACK` on `statement_heads[]` seed order | `SPEC-03:102`, `SPEC-06:211`, `runner-contract.schema.json`; `seallink_verifier.py:1327-1332, 1700-1713, 18921-18934` | `tests/test_h_s1_09_statement_head_monotonicity.py` |
| 12 | **`H-S1-10`** | Sec 1 | R1 | **Badge I** | `tier-2` | Step 9b.2 `age` accepts non-Bech32 (`age1b1o1i1`, `age1a`); `magnet:` accepts `%ZZ` & unspecified `btih` case; `SPEC-01:238` omits `nostr:` 32B/Type-0/dup-TLV checks enforced in `tools/` | `SPEC-01:235,238-239`; `seallink_verifier.py:361,391-392`, `seallink_ref.py:5729-5780, 5902-5923` | `tests/test_h_s1_10_locator_and_age_bounds.py` |
| 13 | **`H-S1-11`** | Sec 1 | R1 *(absorbs `H-X-06(D)`, `H-S5-14` note)* | **Badge II** | `tier-3` | Broken schema pointer `schemas/migration.schema.json#/$defs/MigrationExportBundle` in `SPEC-01:246` (real file: `schemas/invocation.schema.json`) | `SPEC-01:246`, `schemas/invocation.schema.json` | `tests/test_h_s1_11_broken_migration_schema_ref.py` |
| 14 | **`H-X-03`** | Sec 1 | R1 *(merges `H-S1-04`, `H-S2-01`)* | **Badge II** | `tier-2` | Four-way `SL-IDEN-003` prose contradiction (`SPEC-02:138`, `PROFILE-artifact-v1:71`, `refusal-codes.json:39` vs `SPEC-03:23,43` & `tools/`) on `nostr.names.*`, `nostr.relays`, dormant subsets, & Tier-2 historical `{"Link":1}` | `SPEC-03:23,43`, `SPEC-02:138`, `PROFILE-artifact-v1:71`, `refusal-codes.json:39`; `seallink_verifier.py:4064-4171, 17290-17296` | `tests/test_h_x_03_sl_iden_003_spec_contradiction.py` |
| 15 | **`H-S2-02`** | Sec 2 | R1 *(absorbs `H-X-06(B)`)* | **Badge I** | `tier-2` | `OP_RETURN` schema shadowing vs prose union contradiction + asymmetric `vout=0`/`vout=None` duplicate-`SLNK` false refusal + `value_sat`-blind `(vout, spk)` shadowing | `SPEC-02 §2.2/§5.2`, `chainview.schema.json:44-53,225,238`; `seallink_verifier.py:3211-3325` | `tests/test_h_s2_02_opreturn_merge_dedup.py` |
| 16 | **`H-S2-03`** | Sec 2 | R1 | **Badge II** | `tier-2` | `SPEC-02 §3.3` L153/L156 & `PROFILE-artifact-v1 §3` L68 contradict `PROFILE-artifact-v1 §3` L71(iv) & `tools/` on `SIGHASH_ALL` SegWit-to-`unsupported_script` (`P2PKH`) custody break | `SPEC-02 §3.3`, `PROFILE-artifact-v1 §3`; `seallink_verifier.py` (defends cleanly) | `tests/test_h_s2_03_sighash_all_unsupported_script_custody.py` |
| 17 | **`H-S2-04`** | Sec 2 | R1 | **Badge I** | **`tier-1`** | Off-by-one `retired_before_height = h_remove` in `NAME_ROLE_CHANGED` durable closure enables **1-block reorg key resurrection** (`admit_and_reserve` returns `ADMIT` for confirmed-revoked `link.grant`) | `SPEC-03 §1.2` L44, `SPEC-06 §4 Steps 6c/7c`; `seallink_verifier.py:4705-4750, 10635-10644, 20734-20738, 20904-20919` | `tests/test_h_s2_04_reorg_role_resurrection.py` |
| 18 | **`H-S2-05`** | Sec 2 | R1 | **Badge II** | `tier-2` | `SPEC-04` omits `require_custody_chain` & `SPEC-05 §4.2 Step 6b` restricts default `true` to 4 non-origin callers, while `tools/` enforces `require_custody_chain=True` on all 6 `SPEC-04` call sites | `SPEC-05 §4.2 Step 6b`, `SPEC-04 §2.1`, `PROFILE-artifact-v1 §3`; `seallink_verifier.py` (defends cleanly) | `tests/test_h_s2_05_require_custody_chain_spec_omission.py` |
| 19 | **`H-S2-06`** | Sec 2 | R1 | **Badge II** | `tier-2` | `SPEC-02 §3.3` L156 constrains only `first_error_height == None`, omitting mandatory predicate for unbroken `history_truncated == true` with `first_error_height > at_height` (`tools/` fails closed) | `SPEC-02 §3.3` L156, `chainview.schema.json`; `seallink_verifier.py` (defends cleanly) | `tests/test_h_s2_06_truncated_tail_first_error_height.py` |
| 20 | **`H-S2-07`** | Sec 2 | R1 | **Badge I** | `tier-2` | Unchecked `tip_median_time_past > now + S`, `block_times[tip] != tip_median_time_past`, unvalidated `tx.block_time` overriding `block_times`, and `rebracket_tip.clock_watermark` regression | `SPEC-02 §2.2/§4`, `chainview.schema.json`; `seallink_verifier.py` | `tests/test_h_s2_07_mtp11_clock_consistency.py` |
| 21 | **`H-S2-08`** | Sec 2 | R1 | **Badge I** | `tier-2` | Tier-2 SPV Page 1 `has_more=true` + `at_height < registration_height` yields `entries_seen = 0` vs schema `minimum: 1` (`TICKET_PROOF_INVALID` vs `NAME_HISTORY_UNAVAILABLE`) + `has_more=true` `stop-at-h_seg` clash | `PROFILE-artifact-v1 §3`, `schemas/profile-artifact.schema.json`; `seallink_verifier.py` | `tests/test_h_s2_08_tier2_pagination_contradictions.py` |
| 22 | **`H-S2-09`** | Sec 2 | R1 | **Badge I** *(C)* / **II** *(A,B)* | `tier-2` | Witness Profile `W` `prevout_script_pubkey_hex` fallback admits phantom `prev_vout` on materialized `chain.txs[prev_txid]` AND `prev_txid in absent_txids` (+ Badge II `ColdNamecoinObserver` wording) | `SPEC-02 §2.2/§5.1`, `CONFORMANCE.md §3`, `chainview.schema.json`; `seallink_verifier.py`, `nc_rpc_adapter.py` | `tests/test_h_s2_09_profile_w_prevout_fallback.py` |
| 23 | **`H-X-06`** | Sec 2 | R1 *(ABI scope)* | **Badge I** | `tier-2` | Closed `runner-contract.schema.json` omits `ExecutorCfg.host_id`, `cert_entry_proof.local_host_id`, `contract_assents.operator_min_depth` AND `verify_cert_entry_proof` lacks `local_host_id` -> `DEVICE_UNAUTHORIZED` on valid own-host `config-section` | `schemas/runner-contract.schema.json`, `SPEC-03 §3.1`, `SPEC-05 §2.2`; `seallink_verifier.py` | `tests/test_h_x_06_runner_contract_abi_omissions.py` |
| 24 | **`R2-S2-01`** | Sec 2 | New R2 | **Badge I** | **`tier-1`** | `ColdNamecoinObserver` Step 4b blinds legitimate `0x13` after either `0x10`-cancelled `0x13` (within `h_13 + D`) OR `aborted_rec_invalid` `0x0c` -> **permanently bricks live `{origin/1, B_3}` actors (`ORIGIN_STATUS_INCOMPLETE`)** | `SPEC-04 §6/§6.1` L228/L253/L256, `CONFORMANCE.md §3`; `nc_rpc_adapter.py:2398-2431, 2627, 2659-2675` | `tests/test_r2_s2_01_cold_observer_step4b_0x13_blindness.py` |
| 25 | **`H-S3-01`** | Sec 3 | R1 | **Badge I** *(P1 I; P2 II)* | **`tier-1`** | `D26-FORK-1` Rules (2)–(3) vs `D20-DEC-8`: omitted superseded childhood `0x0c` `B_2` JSON latches `unknown_pre_trigger_p2wsh=True`, **permanently bricking Path-1 State-4 emancipation (`ORIGIN_STATUS_INCOMPLETE`)** | `SPEC-04 §5.1` L193, `§6(2)` L211; `seallink_verifier.py:7643-7674, 8330-8351, 9143, 9577` | `tests/test_h_s3_01_d26_fork1_childhood_p2wsh.py` |
| 26 | **`H-S3-02`** | Sec 3 | R1 | **Badge I** | `tier-2` | `D26-FORK-1` Rule (1) legacy `P2PKH` disjointness omits uncompressed 65B `HASH160(04\|\|x\|\|y)` -> ADMITs guardian key reuse into Path-2 State-4 emancipation | `SPEC-04 §5.1` L193; `seallink_verifier.py:6647-6674` | `tests/test_h_s3_02_p2pkh_uncompressed_key_reuse.py` |
| 27 | **`H-S3-03`** | Sec 3 | R1 | **Badge I** | **`tier-1`** | Phase-2b `awaiting_activation_since == H` skips Step-3 activation after `aborted_rec_invalid` clears `pending_rec`, **permanently deadlocking `awaiting_activation=True` & silently dropping all future `0x13` rebinds** (+ Heisenbug) | `SPEC-04 §6.1(3)` L261; `seallink_verifier.py:8948-8953, 8991, 9159, 9281` | `tests/test_h_s3_03_phase2b_aborted_rec_blackhole.py` |
| 28 | **`H-S3-04`** | Sec 3 | R1 | **Badge II** | `tier-2` | Same-block pre-activation alien `link.origin` & first-vs-last `step3_u_idx` defended in code, contradicted by `SPEC-04 §6.1(2)` open interval `(h_13 + D, h_act)` | `SPEC-04 §6.1(2)-(3)` L257/L259/L261; `seallink_verifier.py:7047-7070` | `tests/test_h_s3_04_same_block_alien_origin_step3_idx.py` |
| 29 | **`H-S3-05`** | Sec 3 | R1 | **Badge II** | `tier-2` | Same-height `0x0c` chaining (`cur_h = H` post-Phase-4b re-loop) & Phase-3 `0x10`-on-`pending_rec` before `T_rec_2` implemented in code, omitted in `SPEC-04 §6.1(3)` | `SPEC-04 §6.1(3)` L262-264; `seallink_verifier.py:9313-9367, 9448-9455` | `tests/test_h_s3_05_same_height_0x0c_chaining_tie.py` |
| 30 | **`H-S3-06`** | Sec 3 | R1 | **Badge II** | `tier-2` | `0x0f retain_active` `zero_authority` preservation & live-tip mempool deferral past `eff_h(R+1)` defended in code, omitted in `SPEC-04 §3.5(2)` | `SPEC-04 §3.5(2)` L157; `seallink_verifier.py:9754, 10107, 10318, 10356` | `tests/test_h_s3_06_0x0f_retain_zero_authority_mempool.py` |
| 31 | **`H-S3-07`** | Sec 3 | R1 | **Badge II** | `tier-2` | Historical `at_height`/`h_anchor` `guardian_slot` `F-37` confirmed-height superseding defended via spend-first walk in code, omitted in `SPEC-04 §3.3(4)` | `SPEC-04 §3.3(4)` L104, `§3.5(2)` L157; `seallink_verifier.py:10097-10110, 10177-10186` | `tests/test_h_s3_07_hist_slot_closure_f37_supersede.py` |
| 32 | **`H-S3-08`** | Sec 3 | R1 | **Badge II** | `tier-2` | Early `capacity/1` (`h_cap < h_T`) pre-trigger `before_cap and before_maj` conjunction defended in code, omitted in `SPEC-04 §5.1` L193 | `SPEC-04 §5.1` L193; `seallink_verifier.py:7680-7683` | `tests/test_h_s3_08_early_capacity_pretrigger_predicate.py` |
| 33 | **`H-S3-09`** | Sec 3 | R1 | **Badge II** | `tier-2` | Post-emancipation State-4 skips `roster_seal` & childhood slot walks (`not collect_historical_guardians`), unspecified in `SPEC-04 §3.5(4)` / `§5.1` | `SPEC-04 §3.5(4)` L161, `§5.1` L186/L193; `seallink_verifier.py:9617-9618, 17741-17743` | `tests/test_h_s3_09_post_emancipation_roster_skip.py` |
| 34 | **`H-S3-10`** | Sec 3 | R1 | **Badge I** | **`tier-1`** | `0x13` non-SegWit-v0 inertness (`D26-FIX-09 / F-02`) skipped when legacy `P2PKH` `b2_reg` is indexed in `chain.names` with `history_truncated=True` -> **permanently bricks `B_1` (`ORIGIN_STATUS_INCOMPLETE`) and blocks `0x0c` recovery** | `SPEC-04 §6.1(2)(1)` L241-246; `seallink_verifier.py:8517-8553, 8649-8679, 9030-9053` | `tests/test_h_s3_10_0x13_nonswv0_indexed_truncation.py` |
| 35 | **`H-S3-11`** | Sec 3 | R1 | **Badge I** *(Sub-1 I; Subs 2-4 II)* | `tier-2` | `0x0c` `_promote_pending_rec` ignores `cand_upds_promo[1:]` in `(h_firstupdate, h_promo]`, unconditionally promoting tainted `B_2` & superseding healthy `B_1` (Subs 2-4 Badge II) | `SPEC-04 §5.1`, `§6(2)` L209; `seallink_verifier.py:8240-8321` | `tests/test_h_s3_11_0x0c_prematurity_target_defects.py` |
| 36 | **`H-S3-12`** | Sec 3 | R1 | **Badge I** *(Sub-5 I; Subs 1-4 II)* | `tier-2` | `status_seal` `0x09` & `roster_seal` `0x0f` Profile-`W` failures return `ORIGIN_STATUS_INCOMPLETE` instead of `CHAIN_TX_CONSTRUCTION` (`SPEC-02 §5.1` L206) + 4 `SPEC-04` depth/mempool table holes | `SPEC-02 §5.1` L206, `SPEC-04 §2.1(6)`; `seallink_verifier.py:7235-7238, 7480, 9801, 10051, 10257` | `tests/test_h_s3_12_depth_mempool_profile_w_codes.py` |
| 37 | **`H-S3-13`** | Sec 3 | R1 | **Badge I** | `tier-2` | `guardian.schema.json` & `verify_wire_bytes` admit `kind:"key"` `active_policy` & single-key-disposer `m-of-n` `guardian_seal_pk`; compiled-SPK vs template split (`both_of_2` vs `either_of_2`) | `schemas/guardian.schema.json:134-143`, `SPEC-04 §3.2`; `seallink_verifier.py:3010-3016, 3192-3199, 9885, 9989`; `seallink_ref.py:3873-3912` | `tests/test_h_s3_13_guardian_active_policy_schema_split.py` |
| 38 | **`H-S3-14`** | Sec 3 | R1 | **Badge I** *(Sub-4 I `tier-3`; Subs 1-3 II `tier-2`)* | `tier-2` | Late duplicate `0x09` anchor at `h_2 ∈ (h_end, h_firstupdate)` masks terminal `SUBJECT_ENDED` behind retryable `ORIGIN_STATUS_INCOMPLETE` + 3 `SPEC-04` prose contradictions | `SPEC-04 §2.1(6)/§3.4(2)/§4`; `seallink_verifier.py:7475, 7491, 7524, 9938-9939` | `tests/test_h_s3_14_authority_pin_and_late_0x09.py` |
| 39 | **`H-S3-15`** | Sec 3 | R1 *(Sub-1 scope)* | **Badge I** | `tier-2` | Authentic guardian-signed ward envelopes on confirmed `seallink-end/1` never persist durable `origin` `SUBJECT_ENDED` closure (`journal.pos == 0`), enabling reorg resurrection | `SPEC-04 §3.3(4)` L104, `SPEC-06 §6(1)` L203, `refusal-codes.json`; `seallink_verifier.py:10894, 18052, 18536, 20794` | `tests/test_h_s3_15_ward_subject_ended_no_closure.py` |
| 40 | **`H-X-05`** | Sec 3 | R1 | **Badge I** *(Probe B I; Probe A II)* | `tier-2` | Autonomous origin-certified actor lawfully rebound via `0x13` (`B_1 -> B_2`) is permanently locked out of terminating (`WIRE_SIGNATURE`) & exercising (`CONTRACT_TERMS_MISMATCH`) pre-rebind contracts | `SPEC-04 §6.1(4)`, `SPEC-05 §2.1(1)/§2.3(3)`; `seallink_verifier.py:18133-18247, 19019-19027, 20423-20430` | `tests/test_h_x_05_rebound_autonomous_contract_lockout.py` |
| 41 | **`R2-S3-01`** | Sec 3 | New R2 | **Badge I** | `tier-2` *(calibrated from `tier-1`)* | Hostile former guardian on abandoned `B_1` (or childhood `B_2`) revokes State-4 autonomy (incl. retroactive `at_height`) on schema-valid `ChainViewSnapshot` omitting optional `NameUpdate.block_time` (missing `_block_time_at` & `bh_u <= eval_h`; mitigated on live `nc_rpc_adapter:1808`) | `conformance/schemas/chainview.schema.json`, `SPEC-04 §5.1`; `seallink_verifier.py:7676-7684, 8339-8351` | `tests/test_r2_s3_01_post_emanc_b1_update_revokes_state4.py` |
| 42 | **`R2-S3-02`** | Sec 3 | New R2 | **Badge I** | `tier-2` | Same-block pre-`0x13` `0x10(cand_id)` (`u_idx_10 < u_idx_13`) retroactively cancels its own consensus child `0x13` because `_apply_0x10_cancel_reb` omits `min_u_idx_at_h = idx13 + 1` | `SPEC-04 §6.1(3)`; `seallink_verifier.py:8819-8841, 9436-9439` | `tests/test_r2_s3_02_same_block_pre_0x13_0x10_cancel.py` |
| 43 | **`R2-S3-03`** | Sec 3 | New R2 | **Badge I** | `tier-2` | `_promote_pending_rec` omits `_NAME_STR_RE.fullmatch(...)` on unindexed `chain.txs` `target_reg`, bricking `B_1` (`ORIGIN_STATUS_INCOMPLETE`) instead of `aborted_rec_invalid` | `SPEC-04 §6(2)` L209-210; `seallink_verifier.py:8224-8229` | `tests/test_r2_s3_03_0x0c_unindexed_non_namestr_bricks.py` |
| 44 | **`R2-S3-04`** | Sec 3 | New R2 | **Badge I** | `tier-2` | `pending_reb` maturity checks `_binding_history_over_cap(nrec_b1_mat, H)` inclusive of maturity height `H` instead of `H - 1`, letting a post-window update at `H` retroactively abort valid `0x13` | `SPEC-04 §6(2)` L213, `§6.1(2)` L248; `seallink_verifier.py:9207` *(vs `8970`)* | `tests/test_r2_s3_04_0x13_maturity_h_overcap_off_by_one.py` |
| 45 | **`H-S4-01`** | Sec 4 | R1 | **Badge I** *(+ II cold)* | **`tier-1`** | Pre-TEA `predecessor_chain` split deadlock: undocumented cold split contradicts `SPEC-05 §6(1)` Item 2 + warm non-terminal TEA split bug (`tea.get("terminal") is True`) refuses valid warm pre-TEA proofs (`CHAIN_FRAME_INVALID`) | `SPEC-05 §6(1)` L162, L164; `seallink_verifier.py:11903-11925, 15608-15626, 15719-15720` | `tests/test_h_s4_01_pre_tea_split_deadlock.py` |
| 46 | **`H-S4-02`** | Sec 4 | R1 | **Badge I** | **`tier-1`** | **Mode-1 equivocation & revocation-erasure bypass**: reorged `terminal == true` predecessor at `seq < prev_head.max_seq` (`is_head = false`) erases prior revocations and `ADMIT`s a revoked credential | `SPEC-05 §6(2)` L193, L196; `seallink_verifier.py:12549, 13797` | `tests/test_h_s4_02_mode1_reorg_predecessor_bypass.py` |
| 47 | **`H-S4-03`** | Sec 4 | R1 | **Badge I** | **`tier-1`** | **Warm handover persisted-ancestor walk bypasses `TrustedEpochAnchor`**: `_join_warm_tea()` omits `tea_verified_at` & exact anchor identity checks, admitting rogue `L_1` from rogue `L_0` | `SPEC-05 §6(1)(3)` L165, `§6(2)` L193; `seallink_verifier.py:12381-12401, 12488-12490` | `tests/test_h_s4_03_warm_handover_tea_bypass.py` |
| 48 | **`H-S4-04`** | Sec 4 | R1 *(merges `H-X-02`)* | **Badge I** | **`tier-1`** | `h_formation` 4-step cascade pre-funded seal neutrality bypass, silent invalid-`contract_anchor_txid` fallback, & `not_before_height == 0` tip fallback (`H-XM-01` DoS & colluding-guardian bypass) | `SPEC-05 §2.3(3)` L71-76, `§3(1)` L92; `seallink_verifier.py:17589-17621, 17784/17823, 17957/18116, 20371-20388` | `tests/test_h_s4_04_h_formation_cascade_bypass.py` |
| 49 | **`H-S4-05`** | Sec 4 | R1 | **Badge I** | **`tier-1`** | Revocable `resolve_height = tip` + `0x0b` `cutoff_height = h_anchor` lacks `h_firstupdate <= h_anchor` guard (**permanent `0x0b`-immune forgeries**) AND emergency `0x0b` + rotation masks `CRED_ISSUER_CLOSED` | `SPEC-05 §4.1-§4.2, §5(3)`; `seallink_verifier.py:4668-4675, 4862/4903, 5142-5238, 11325-11337, 11500-11512, 16614-16622` | `tests/test_h_s4_05_revocable_0x0b_bypass_and_masking.py` |
| 50 | **`H-S4-06`** | Sec 4 | R1 | **Badge I** | **`tier-1`** | Mode 2c / Mode 3 `rec_b_inclusion` cross-epoch `inc_b_lid != log_id` fraud-proof deadlock AND honest queued-rotation false `LOG_COMPROMISED` conviction (`[h_a, h_intro]` vs `h_intro`) | `SPEC-05 §6(4)` L219, L222, L230; `seallink_verifier.py:14769-14771, 14906-14908, 15043-15045, 15101-15103` | `tests/test_h_s4_06_fraud_rec_b_inclusion_contradiction.py` |
| 51 | **`H-S4-07`** | Sec 4 | R1 | **Badge I** | **`tier-1`** | Provisional gossip handover asymmetry: **release malware vetoes silently dropped during maturing handover window (`terminal == false`)**, while RBF'd notary gossip vetoes are permanently un-overridable | `PROFILE-artifact-v1 §2(2)` L30, `SPEC-05 §6(2)` L183; `seallink_verifier.py:16806-16818` | `tests/test_h_s4_07_gossip_handover_asymmetry.py` |
| 52 | **`H-S4-08`** | Sec 4 | R1 | **Badge I** *(+ II verdict)* | `tier-2` | Non-monotonic `operator_min_depth` inversion on mempool `0x08` `verify_termination` spends (0-conf mempool `ADMIT` vs 1-conf confirmed `CHAIN_DEPTH_INSUFFICIENT`) + `verify_verdict` spec omissions | `SPEC-05 §2.3(3)` L80, `§3(1)` L92; `seallink_verifier.py:18024, 18034, 17804/17834/17840` | `tests/test_h_s4_08_termination_mempool_depth_inversion.py` |
| 53 | **`H-S4-09`** | Sec 4 | R1 | **Badge I** *(+ II DoS)* | `tier-2` | `D26-FORK-2` manifest-free dormant `{"p": H}` party bricking (`party.signing_policy` preimage unrecognized) & spec-only unbounded `2^32` subset-enumeration DoS | `SPEC-05 §2.3(3)` L76; `seallink_verifier.py:17708-17722` | `tests/test_h_s4_09_dormant_pin_bricking_and_subset_dos.py` |
| 54 | **`H-S4-10`** | Sec 4 | R1 | **Badge I** *(+ II anchor_target)* | `tier-2` | `sp_cands` unconditionally includes `prev_head` above `cp.seq` (breaking `0x0b` rollback ratchet & `is_head = false` TEA proofs) + undefined `anchor_target_cp` for non-terminal predecessor `TEA` | `SPEC-05 §6(1)` L162, `§6(2)` L202; `seallink_verifier.py:14050-14065, 15871-15890` | `tests/test_h_s4_10_sp_cands_rollback_and_anchor_target.py` |
| 55 | **`H-S4-11`** | Sec 4 | R1 | **Badge II** | `tier-2` | `SPEC-05 §5(3)`/`§7(2)` & `SPEC-01 §7 Step 8` omit normative `WIRE_MEMBER` (`target_sha256`), eternal `0x09` `operator_min_depth`, and Step-8 `claim_id` rules enforced by `tools/` | `SPEC-05 §5(3)/§7(2)`, `SPEC-01 §7 Step 8`; `seallink_verifier.py:2924-2930, 11433-11435, 16027-16041` | `tests/test_h_s4_11_notary_release_spec_refusal_omissions.py` |
| 56 | **`H-S4-12`** | Sec 4 | R1 | **Badge I** | `tier-2` | `verify_assent` key-only pre-auth `0x01`/`0x02` inversion (`CONTRACT_ASSENT_INVALID` before `WIRE_SIGNATURE`), unchecked key-only `party_name`, and `SPEC-05` L41-vs-L43 `party_name` contradiction | `SPEC-05 §2.2(1)` L41, L43, L59; `seallink_verifier.py:10962-11030, 10835-10838` | `tests/test_h_s4_12_assent_key_only_preauth_and_party_name.py` |
| 57 | **`H-S4-13`** | Sec 4 | R1 | **Badge II** | `tier-2` | `SPEC-05` pre-write `verify_log_checkpoint(..., journal=journal)` contradicts `SPEC-06 §6(1)` / `tools/` `ReadOnlyJournalOverlay`, plus `PROFILE-artifact-v1 §2(4)` omits unpinned-`log_id` trusted notary `log_tracked` ban | `SPEC-05 §4.2/§5/§7`, `SPEC-06 §6(1)`, `PROFILE-artifact-v1 §2(4)`; `seallink_verifier.py:15458-15501, 16474-16476` | `tests/test_h_s4_13_log_tracked_overlay_and_unpinned_notary.py` |
| 58 | **`H-S4-14`** | Sec 4 | R1 | **Badge I** | `tier-2` | `JournalEntry(log-head)` schema + `FencedJournal.append`/`replay_persisted_entries` accept non-canonical `next_log_outpoint.vout == 0` & `handover_next_outpoint.vout == 7` (contradicting `const 1`) + `LogHeadSeed` drift | `schemas/invocation.schema.json:963-974`, `runner-contract.schema.json`, `SPEC-05 §6(2)`; `seallink_verifier.py:1603-1607, 2098-2099` | `tests/test_h_s4_14_log_head_vout_schema_contradiction.py` |
| 59 | **`H-S5-01`** | Sec 5 | R1 | **Badge II** | `tier-2` | R8.5 DP prose (`SPEC-06 §3` L107-108) omits `_pools_valid_for_mask` cross-tuple pool-coupling backtracking & `pcap_pool_sig` DP state key (`seallink_ref.py:3625-3728` defends cleanly) | `SPEC-06 §3` L107-108; `seallink_ref.py:3625-3728` | `tests/test_h_s5_01_r85_dp_pool_coupling.py` |
| 60 | **`H-S5-02`** | Sec 5 | R1 | **Badge II** | `tier-2` | `zero_debit_halt_counts` spec 6-tuple (`SPEC-06 §2.2` L69, `PROFILE-agent-v1 §6` L107) omits `quota_kind`/`unit` & `session:{sid}` scope (`tools/` defends cleanly) | `SPEC-06 §2.2` L69, `PROFILE-agent-v1 §6` L107; `seallink_verifier.py:1886-2089, 20003-20012, 23027-23084` | `tests/test_h_s5_02_agent_halt_keying.py` |
| 61 | **`H-S5-03`** | Sec 5 | R1 | **Badge I** | `tier-2` | `verify_session_open` Risk-Class-2 (`5400s`) contract deadlock (`_verify_contract_and_framework` drops `risk_class` -> `CHAIN_TIP_STALE` on `3600 < tip_age <= 5400`) + `op="close"` omitting `quotas` -> `WIRE_MEMBER` + undocumented `root_recent_height` | `SPEC-06 §5(1)` L180/L185-186, `schemas/invocation.schema.json`; `seallink_verifier.py:10814, 11059, 20950, 21639, 21652, 22024` | `tests/test_h_s5_03_session_open_riskclass_and_close_quotas.py` |
| 62 | **`H-S5-04`** | Sec 5 | R1 | **Badge II** | `tier-2` | `SPEC-06 §5(2)` L191 instructs `(action, target)`-only `parent_row_caps` filter (10x bypass across `where`-disjoint templates) & L189 omits propagated refusal codes (`tools/` defends cleanly) | `SPEC-06 §5(2)` L189, L191-192; `seallink_verifier.py:22900-22908` | `tests/test_h_s5_04_bearer_row_caps_and_refusals.py` |
| 63 | **`H-S5-05`** | Sec 5 | R1 | **Badge II** | `tier-2` | `SPEC-06 §4 Step 5.5` L145 commands pre-grant-auth `SEAL_SPENT` & `manifest-head` writes, directly contradicting `§6(1)` L203 (`tools/` L19683/L21740 defends cleanly) | `SPEC-06 §4 Step 5.5` L145 vs `§6(1)` L203; `seallink_verifier.py:19683-19697, 21740-21754` | `tests/test_h_s5_05_step55_pre_grant_writes.py` |
| 64 | **`H-S5-06`** | Sec 5 | R1 *(absorbs `H-S3-15(2)`)* | **Badge III** | — | **SOLVED CLEAN:** Step 9/10c `ReadOnlyJournalOverlay` + `depth2_ok` + `_grant_targets_this_executor` cleanly isolates foreign concrete `executor` & `executor_ref` closures | `SPEC-06 §4` L157/L161, `§6(1)` L203; `seallink_verifier.py:19177-19250, 20605-20661` | *(none — Badge III)* |
| 65 | **`H-S5-07`** | Sec 5 | R1 | **Badge I** | **`tier-1`** | **`FencedJournal` `1-to-1` settlement reconciliation bypass & quota resurrection**: duplicate/orphan/post-recovery settlements bypass `JOURNAL_LOST`, wipe `quotas_used` (`1 -> 0`), and let `admit_and_reserve()` **`ADMIT` a 2nd invocation over a `max="1"` grant** | `SPEC-06 §6(5)-(6)` L218-219; `seallink_verifier.py:1714-1749, 1912-1921` | `tests/test_h_s5_07_settlement_orphan_quota_resurrection.py` |
| 66 | **`H-S5-08`** | Sec 5 | R1 | **Badge I** | `tier-2` | Live `recovery`/`boundary` chain-header auth contradicts `recovery.body` schema (`block_hash` forbidden, unchecked at L1632-1640) AND compares `header_time` against BIP-113 `MTP(11)` (`block_times[h]`, L1639/1657 -> `CHAIN_FRAME_INVALID` deadlock) | `SPEC-06 §6(5)` L215, `SPEC-02 §2.2` L68, `schemas/invocation.schema.json`; `seallink_verifier.py:1632-1640, 1657` | `tests/test_h_s5_08_recovery_boundary_header_time.py` |
| 67 | **`H-S5-09`** | Sec 5 | R1 *(absorbs `H-X-06(C)`)* | **Badge II** | `tier-2` | `SPEC-02 §6.2` L317 & `registry/refusal-codes.json:32` declare foreign `0x11` the "sole" non-closing `SEAL_SPENT`, contradicting `recovery_boundary_height` (`SPEC-06` L163/L217 & `tools/` L3863-3864) | `SPEC-02 §6.2` L317, `refusal-codes.json:32`, `SPEC-06` L163/L217; `seallink_verifier.py:3863-3864` | `tests/test_h_s5_09_nonclosing_seal_spent_contradiction.py` |
| 68 | **`H-S5-10`** | Sec 5 | R1 | **Badge II** | `tier-2` | `PROFILE-mail-v1 §4.1` L86 conditional `actual_message_meta` trigger contradicts `SPEC-06 §5(2)` L193 & `tools/` L20103-20109 unconditional `"folder"` check | `PROFILE-mail-v1 §4.1` L86 vs `SPEC-06 §5(2)` L193; `seallink_verifier.py:20103-20109` | `tests/test_h_s5_10_mail_read_actual_meta_trigger.py` |
| 69 | **`H-S5-11`** | Sec 5 | R1 *(merges `H-X-04`)* | **Badge II** | `tier-2` | Phase-1 federated screening `FencedJournal` `reservation` synthesis formulas (`fed-screen:`/`fed-screen-n:`, `expires_at`, multi-cap `min(q.max)`, `>64` cap, `amount="1"`) omitted from `SPEC-07 §3` & `SPEC-06 §6` | `SPEC-07 §3`, `SPEC-06 §6`; `seallink_verifier.py:24278-24353` | `tests/test_h_s5_11_federation_phase1_reservation_spec.py` |
| 70 | **`H-S5-13`** | Sec 5 | R1 | **Badge I** | **`tier-1`** | **`service-migration` `absent_from_utxo` 1-block reorg split-brain**: checks seal creation age `(tip_height - p_cre_h) >= operator_min_depth` instead of spend depth -> `verify_migration(mode="activate", operator_min_depth=6)` **ADMITs 1-conf spend** + `256` vs `64` hints cap clash | `SPEC-07 §2.2` L40, `manifest.schema.json:655`, `invocation.schema.json:1085`; `seallink_verifier.py:23467-23470` | `tests/test_h_s5_13_migration_absent_utxo_and_hints_cap.py` |
| 71 | **`H-S5-14`** | Sec 5 | R1 | **Badge I** | `tier-2` | `schemas/manifest.schema.json:123` (`release.allowed_product_prefixes`) & `verify_wire_bytes` admit `"../"`, `"./"`, `"org/../secret/"` (contradicting `GatekeeperPolicy` L16150 & `profile-artifact.schema.json:522`) | `schemas/manifest.schema.json:123`, `profile-artifact.schema.json:522`; `seallink_verifier.py:16150` | `tests/test_h_s5_14_manifest_product_prefix_traversal.py` |
| 72 | **`H-S5-15`** | Sec 5 | R1 | **Badge I** | `tier-3` | `CONFORMANCE.md §4` L70 & `verify_rc1_gate.py:1125` reject `Evidence / Maturity: chain-tested` (`> dual-impl` per `SPEC-00 §5.1`) on non-draft releases; `CONFORMANCE.md §4` omits 4 of 6 allowed SSH key types (`verify_rc1_gate.py:77-84`) | `CONFORMANCE.md §4` L70, `SPEC-00 §5.1`; `tools/verify_rc1_gate.py:77-84, 1125` | `tests/test_h_s5_15_rc1_gate_maturity_and_ssh_list.py` |
| 73 | **`R2-S5-01`** | Sec 5 | New R2 | **Badge I** | `tier-2` | `FencedJournal.append` & replay omit `SPEC-01 §7 Step 7b` optional-module gating on 3 discriminated sub-kinds (`statement-head(migration-accept\|migration-fence)` & `reservation`/`settlement` with `account=="session"`), accepting all 3 on `enabled_modules={"core"}` while `verify_wire_bytes` refuses `ACTION_UNSUPPORTED` | `SPEC-01 §7 Step 7b` L215, `SPEC-06 §6(1)` L211; `seallink_verifier.py:1578-1586` *(vs `2784-2798`)* | `tests/test_r2_s5_01_journal_optional_module_subkinds.py` |

---

## 4. Badge I — Tier-1 Release-Blocking Confirmed Gaps (`15` Findings)

Every single `tier-1` finding below reproduces directly against unmodified `tools/seallink_verifier.py` or `tools/nc_rpc_adapter.py` on strict Draft 2020-12 schema-valid inputs through public entrypoints. All 15 MUST be fixed and regression-tested before declaring Unit 1 Core CLOSED.

#### `H-X-01` — **Badge I** | Tier: `tier-1` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_x_01_session_terminate_gate.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 7b (L215): gates `approve-pii-disclosure -> federated-screening`, `seallink-session-open/1` and journal/receipt session constructs `-> bearer-sessions`, but **omits** `seallink-owner-command/1` with `payload.command == "session-terminate"`.
  - `CONFORMANCE.md` §1.1: same omission.
  - `spec/SPEC-03-identity-and-custody.md` §6 (L202–204) & `spec/SPEC-06-grants-and-delegation.md` §6 (L211): require `session-terminate` to append `JournalEntry(kind="session-state", body={..., op: "close"})` strictly before the `owner-command` `nonce`, but NEVER specify required `session-state` fields (`request_id`, `nonce`, `expires_at`, `recorded_at`) or behavior when `session_id` is unknown/already closed.
  - `tools/seallink_verifier.py`: Step 7b (`L2767-2768`) gates only `approve-pii-disclosure`; `verify_owner_command` (`L6414-6448`) commits `manifest-head` at `L6415` **BEFORE** calling `_append_journal_checked(journal, "session-state", ss_close_body)` at `L6444`; `FencedJournal.append` (`L1578-1583`) enforces `CL-4` (`session-state` requires `"bearer-sessions"` in `enabled_modules` -> `ACTION_UNSUPPORTED`); `FencedJournal.append` (`L2006-2007`) also inserts `(ex_sess["grant_id"], cmd.nonce)` into `journal.nonces`.
- **Live Verification Evidence (`bff37882`):**
  1. `Tier1Verifier(enabled_modules={"core"}).verify_wire_bytes(jcs_encode(cmd_term))` -> **`(True, obj)`** (should be `(False, "ACTION_UNSUPPORTED")`).
  2. `verify_owner_command(..., enabled_modules={"core"})` with empty journal -> **`ADMIT`**, `journal.pos == 2`, `kinds == ['manifest-head', 'nonce']` (core-only executor executes a `bearer-sessions` command!).
  3. `verify_owner_command(..., enabled_modules={"core"})` with a seeded active session in `FencedJournal(..., enabled_modules={"core"})` -> **`REFUSE / ACTION_UNSUPPORTED`**, **AND `journal.pos == 1`, `kinds == ['manifest-head']`** — a persistent `manifest-head` write is **leaked into `FencedJournal` on a `REFUSE` verdict** (violating both Step 7b zero-write module gating and `SPEC-06 §6` zero-write-on-refusal!).
  4. With `enabled_modules={"core", "bearer-sessions"}` and live session, `verify_owner_command` writes `session-state` with undocumented derivations `expires_at=ex_sess["exp"]`, `nonce=p["nonce"]`, `recorded_at=decision_now`, `request_id=object_id(p)`, and silently skips `session-state` while returning `ADMIT` on unknown/closed `session_id`.
- **Standalone Test:** `test_h_x_01_session_terminate_gate.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:**
  1. Add `enveloped seallink-owner-command/1 with payload.command == "session-terminate" -> bearer-sessions` to `SPEC-01 §7 Step 7b`, `CONFORMANCE.md §1.1`, and `seallink_verifier.py:2767`.
  2. Explicitly specify in `SPEC-03 §6` & `SPEC-06 §6` the exact `session-state(op="close")` fields (`expires_at = existing.exp`, `grant_id = existing.grant_id`, `slot_binding = existing.slot_binding`, `request_id = object_id(cmd.payload)`, `nonce = cmd.payload.nonce`, `recorded_at = decision_now`) and idempotent no-op vs refusal semantics for unknown/already-closed `session_id`.

---

#### `H-S2-04` — **Badge I** | Tier: `tier-1` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_04_reorg_role_resurrection.py` (`--expect-gap` exit `0`, plain exit `1`)
**Off-by-One `retired_before_height = h_remove` in `NAME_ROLE_CHANGED` Durable Closure Enables 1-Block Reorg Key Resurrection**

- **Normative Citations:** `spec/SPEC-03-identity-and-custody.md` §1.2 (`SL-IDEN-004`, L44); `spec/SPEC-06-grants-and-delegation.md` §4 Step 6c (L150) & Step 7c (L155).
- **Code Citations:**
  - `tools/seallink_verifier.py` `_first_role_change_height` (L4705–4750): returns `int(uh)` (`h_remove`, NOT `h_remove + 1`) for confirmed rotations, while returning `chain.tip_height + 1` for mempool rotations.
  - `tools/seallink_verifier.py` `_verify_backing_grant_chain_impl` Step 7c (L20904–20919) & guardian rotation (L10635–10644): persists `rot_subj["retired_before_height"] = rbh` (`110`).
  - `tools/seallink_verifier.py` Step 6c (L20734–20738): checks `root_recent_h < int(ex_rbh)`.
- **Live Execution Proof (`test_h_s2_04_reorg_role_resurrection.py`):**
  - *Fork A (`tip = 110`):* `id/alice` confirms `u_1` (`link.grant: K1 -> K2`) at `h_remove = 110`. Verifying valid grant `g1` (`recent_block = hash(109)`) refuses `NAME_ROLE_CHANGED` and persists durable closure with `retired_before_height = 110` (ironically weaker than a mempool rotation at tip 110, which persists `111`).
  - *Regression Control (`Fork B`, 1-block reorg `110 -> 110'` omitting `u_1`, `tip = 111`):* Replay with `recent_block = hash(109)` (`109 < 110`) is blocked at Step 6c (`NAME_ROLE_CHANGED`).
  - *Confirmed Tier-1 Bypass (`Fork B`, `tip = 111`):* Attacker holding stolen `K1` submits a schema-valid grant `g2_evil` with `recent_block = hash(110')` (`height = 110`, `not_before_height = 110`) anchored at `111'`. Step 6c evaluates `110 < 110` -> `False`; Step 7c walks Fork B where `K1` is still active -> **`Tier1Verifier.admit_and_reserve` returns `VerifierResult(verdict='ADMIT', outcome='reserved')` and commits a quota reservation under the confirmed-revoked key!**
- **Honest Narrowing Note:** Round-1 Defect 3 (same-block `K2 -> K1` return at `uh == recent_block_height`) IS handled cleanly in `tools/seallink_verifier.py` L4580–4587 because `saw_role_entry_at_rb` starts `False` (though `SPEC-03 §1.2` L44 prose *"any intermediate policy change at `uh == recent_block_height`"* should also be clarified to distinguish removals from re-introductions).
- **Minimal Fix:** Persist `retired_before_height = h_remove + 1` in both `SPEC-03 §1.2` L44 and `_first_role_change_height` (L4731, L4744, L4749) — aligning with mempool `tip_height + 1` and matching the cold walk's `uh == recent_block_height` rejection while still permitting confirmed `A -> B -> A` returns at `recent_block >= h_return` (`>= h_remove + 1`).

---

#### `R2-S2-01` — **Badge I** | Tier: `tier-1` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s2_01_cold_observer_step4b_0x13_blindness.py` (`--expect-gap` exit `0`, plain exit `1`)
**`ColdNamecoinObserver` Step 4b Blinds Legitimate `0x13` Discovery After Either a `0x10`-Cancelled `0x13` (Within `h_13 + D`) OR an `aborted_rec_invalid` `0x0c` (Permanently Bricking Live `{origin/1, B_3}` Actors)**

- **Normative Citations Violated:** `spec/SPEC-04-origin-and-guardianship.md` §6 (L228: `aborted_rec_invalid` preserves `B_k` active), §6.1 (L253 `D20-DEC-8` `{origin/1, active B_k}` minimal lifetime backup; L256 `0x10` immediately aborts `0x13` and restores `B_1` active); `CONFORMANCE.md` §3 (L53).
- **Code Citations:**
  - **Sub-bug A (`tools/nc_rpc_adapter.py` L2659–2675):** After discovering an actionable `0x13` #1 at `h_13 = 140` with `delay_blocks = 200`, Step 4b unconditionally sets `reb_window_end_by_reg[reg_tkey_13] = 140 + 200 = 340` and skips EVERY subsequent `0x13` with `uh_13_c < 340` (`L2666: if uh_13_c < win_end_prev: continue`), **never checking whether `0x13` #1 was cancelled by `0x10`** (at e.g. `h = 145`) on `B_1` or `B_2`!
  - **Sub-bug B (`tools/nc_rpc_adapter.py` L2398–2431 & L2627):** `_scan_origins_for_step4b` checks ONLY `if not cancelled_0c and mat_h_0c <= tip_h:` (L2423) and unconditionally sets `superseded_cutoffs_by_reg[B_1] = mat_h_0c`, **never verifying whether `0x0c`'s `target_reg` actually promoted vs aborted as `aborted_rec_invalid`**! Consequently, L2627 (`if sup_cut is not None and uh_4b >= sup_cut: continue`) skips EVERY post-`mat_h_0c` `0x13` on still-active `B_1`!
- **Live Execution Proof (`test_r2_s2_01_cold_observer_step4b_0x13_blindness.py`):**
  - End-to-end mainnet `ColdNamecoinObserver.build_chain_view(wire_objects=[origin_bundle])` -> Draft 2020-12 `ChainViewSnapshot` validation -> `Tier1Verifier.verify_origin_and_status(origin_bundle, chain)` using the normative `D20-DEC-8` `{origin/1, active B_3}` minimal backup (superseded `B_1`, `B_2` JSONs omitted):
  - *Regression Control (clean `B_1 -> B_2 -> B_3`):* `ColdNamecoinObserver` discovers `['id/alice', 'id/alice2', 'id/alice3', 'id/ca']`, and `Tier1Verifier.verify_origin_and_status` **ADMITS** (`effective_binding = id/alice3`).
  - *Sub-bug A (`0x13` #1 at `h=140, delay=200` cancelled by `0x10` at `h=145`, followed by valid `0x13` #2 `B_1 -> B_2` at `h=150 < 340` and `B_2 -> B_3`):* `ColdNamecoinObserver` drops `'id/alice2'` (`discovered names=['id/alice', 'id/alice3', 'id/ca', 'id/typo']`), and `Tier1Verifier.verify_origin_and_status` **permanently bricks live `{origin/1, B_3}` with `ORIGIN_STATUS_INCOMPLETE`**!
  - *Sub-bug B (`aborted_rec_invalid` `0x0c` at `h=140, delay=144` targeting absent `target_reg`, followed by valid `0x13` `B_1 -> B_2` at `h=300 >= 284` and `B_2 -> B_3`):* `ColdNamecoinObserver` drops `'id/alice2'` (`discovered names=['id/alice', 'id/alice3', 'id/ca']`), and `Tier1Verifier.verify_origin_and_status` **permanently bricks live `{origin/1, B_3}` with `ORIGIN_STATUS_INCOMPLETE`**!
- **Minimal Fix:**
  - For Sub-bug A: truncate `reb_window_end_by_reg` to `h_cancel` whenever a confirmed `0x10(cand_id)` appears in `[h_13, h_13 + delay_blocks)` on `B_1` or `b2_reg` (or track `0x10` cancels before advancing the window end).
  - For Sub-bug B: only record `superseded_cutoffs_by_reg[B_1] = mat_h_0c` when `dec_0c`'s `target_reg` is verified on-chain (confirmed `OP_NAME_FIRSTUPDATE` at `<= h_0c`, self-funded, `NameStr`, native SegWit v0, `link.origin == origin_id`, unexpired at `mat_h_0c`) — never on an absent/malformed `aborted_rec_invalid` `0x0c`!

---

#### `H-S3-01` — **Badge I** *(P1 I; P2 II)* | Tier: `tier-1` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_01_d26_fork1_childhood_p2wsh.py`
- **Part 1 (Badge I — Confirmed Live):**
  - `SPEC-04 §5.1` L193 (`D26-FORK-1` Rule (2)) assumes childhood `0x0c` `NameBinding.owner_policy` is *"already committed on chain"*, whereas the 78-byte `0x0c` frame commits only `SHA-256(B_k)` (`SPEC-02 §5.2` L238).
  - In `tools/seallink_verifier.py:8330-8351` (`_promote_pending_rec`), `cand_known_rec = rec_by_id.get(cand_id)` looks up the childhood `0x0c` binding in off-chain `origin_bundle.recovery_bindings`. When a ward undergoes two childhood `0x0c` recoveries (`B_1 -> B_2` [unspent 2-of-2 P2WSH `unknown_unspent_spk`] `-> B_3`) and omits superseded intermediate `B_2` JSON per `D20-DEC-8` (`SPEC-04 §6(2)` L211, `§6.1(2)` L253 `{origin/1, active B_k}` guarantee), `cand_known_pol` is `None`.
  - `_record_pre_trigger_policy` (`7643-7657`) latches `unknown_pre_trigger_p2wsh = True` (L7656) -> Phase 1 passes `allow_path1 = False` (L9143) -> post-loop L9577 refuses **`ORIGIN_STATUS_INCOMPLETE`**!
  - **Execution proof:** Negative control (`include_superseded_b2_json=True`) returns `ADMIT autonomous` (`id/ward-b3`); Positive control (`include_superseded_b2_json=False`) fails closed with `err='ORIGIN_STATUS_INCOMPLETE'`.
- **Part 2 (Badge II — Code Defends, Prose Contradicts):**
  - `tools/seallink_verifier.py:7672` latches `unknown_pre_trigger_p2wsh = True` for non-P2PKH `unsupported_script`, while `_check_emancipation_handover` Case 1 (`6756`) and post-loop L9577 (`not is_path2_elig_fin`) exempt **Path-2 (`0x0c`)** uniformly on BOTH non-P2PKH `unsupported_script` AND superseded childhood `B_2` — contradicting `SPEC-04 §5.1` L193 Rule (3)'s narrow prose (*"unspent pre-trigger P2WSH `unknown_unspent_spk` on superseded `B_1`"*).
- **Recommended Fix:** Amend `SPEC-04 §5.1` L193 Rules (2)–(3) to (a) note explicitly that Path-1 requires either spent childhood P2WSH OR presenting the superseded childhood `0x0c` `NameBinding` JSON (documenting the explicit exception to `D20-DEC-8` for unspent childhood P2WSH under Path-1, while Path-2 stays 100% `{origin/1, active B_k}`), and (b) widen Rule (3)'s Path-2 exemption to match `§6(2)` L213 and `tools/seallink_verifier.py:7672, 6756` (all superseded pre-trigger bindings AND non-P2PKH `unsupported_script`).

---

#### `H-S3-03` — **Badge I** | Tier: `tier-1` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_03_phase2b_aborted_rec_blackhole.py`
- **Code & Prose Proof (`SPEC-04 §6.1(3)` L261 & `tools/seallink_verifier.py:8948-8953, 8991, 9159, 9281`):**
  - `B_1 -> B_2` (`0x13`, `h_13 = 748600`, `D = 144`) matures at `H = 748744` (`awaiting_activation = True`, `awaiting_activation_since = 748744`).
  - At `h_rec = 748750`, an invalid `0x0c` targeting `B_1` opens `pending_rec` (`deadline = 748894`).
  - At `H = 748760` (while `pending_rec` is open), `B_2` confirms a valid owner-authored `OP_NAME_UPDATE` writing `{"link": {"origin": oid}}` (`act_ni["s3_act_hs"] = [748760]`).
  - At `H = 748894`: Phase 1 (`L9159`) skips Step-3 activation (`pending_rec is not None`); Phase 2 (`L9189`) aborts `0x0c` as `aborted_rec_invalid` (`pending_rec = None`); **Phase 2b (`L9281`) checks `awaiting_activation_since == H` (`748744 != 748894`) and SKIPS activation!**
  - At `cur_h = 748895`: `bisect_left([748760], 748895)` finds nothing; `awaiting_activation` stays **permanently stuck `True`** for the rest of the automaton loop!
  - Line 8991 (`and not awaiting_activation`) therefore **never schedules ANY subsequent `0x13` on `B_2` (`B_2 -> B_3` at `H = 749000`)**, silently dropping `B_3` forever! (And adding an unrelated cancelled `0x0c` at `H = 748950` creates a non-monotonic Heisenbug: it wakes Phase 1 at `748950`, clears `awaiting_activation`, and makes the exact same `H = 749000` `0x13` suddenly promote `B_3`!)
- **Execution Proof:** Negative control (`act_h = 748895`, 1 block after `748894`) cleanly promotes `id/b3` (`seq = 3`); Positive control (`act_h = 748760`) stays stuck on `id/b2` (`seq = 2`), silently dropping `B_2 -> B_3`!
- **Recommended Fix:** In both `SPEC-04 §6.1(3)` Phase 2b L261 and `tools/seallink_verifier.py:9281`, remove the `awaiting_activation_since == H` restriction (check `if awaiting_activation and pending_rec is None and awaiting_activation_since is not None and awaiting_activation_since <= H:`) so Phase 2b immediately activates `B_2` right after Phase 2 either promotes `pending_reb` OR clears `pending_rec` via `aborted_rec_invalid`.

---

#### `H-S3-10` — **Badge I** | Tier: `tier-1` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_10_0x13_nonswv0_indexed_truncation.py`
- **Code & Prose Proof (`tools/seallink_verifier.py:8517-8553, 8649-8679, 9030-9053` & `SPEC-04 §6.1(2)(1)` L241–L246):**
  - `SPEC-04 §6.1(2)(1)(v)` (`D26-FIX-09 / F-02`) mandates that any `0x13` targeting a `b2_reg` whose `OP_NAME_FIRSTUPDATE` trailing script is NOT native SegWit v0 (`P2WPKH` / `P2WSH`) MUST be **immediately inert** so legacy `P2PKH` / Taproot targets can NEVER brick `B_1` — yet `(iv)` runs before `(v)` in prose!
  - In `tools/seallink_verifier.py`, BOTH the scheduler (`L9030-9053`) AND `_validate_0x13_onchain` (`L8517-8553`) placed `_is_sw_v0_hex(...)` **strictly inside `if b2_name is None or b2_nrec is None:`**!
  - Whenever a legacy `P2PKH` / Taproot `b2_reg` IS indexed in `chain.names` with `history_truncated: true` (and has a SegWit `NAME_UPDATE` `T_offer` output spent by `tx13`), `_is_sw_v0_hex` is **completely skipped**, execution hits L8649/L8679, and **`verify_origin_and_status` fails closed `ORIGIN_STATUS_INCOMPLETE` — permanently bricking `B_1` (and blocking any later `0x0c` emergency recovery at `h_rec > h_13`!)**.
- **Execution Proof:** Negative control (`index_b2_in_names=False`, unindexed in `chain.txs` only) renders `0x13` inert (`ADMIT id/b1`); Positive control (`index_b2_in_names=True` with `history_truncated=True`) fails closed `ORIGIN_STATUS_INCOMPLETE`!
- **Recommended Fix:** Move the `NameStr` + `_is_sw_v0_hex` check on `b2_reg`'s `OP_NAME_FIRSTUPDATE` output strictly BEFORE `history_truncated` checks in BOTH `SPEC-04 §6.1(2)(1)` (reorder `(v)` before `(iv)`'s pre-offer truncation check) AND `tools/seallink_verifier.py` (`8514-8649` and `9028-9053`) unconditionally regardless of whether `b2_name` is in `chain.names`!

---

#### `H-S4-01` — **Badge I** *(+ II cold)* | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_01_pre_tea_split_deadlock.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** *(warm non-terminal TEA live failure in `tools/`)* + **Badge II** *(cold rulebook self-deadlock)* | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - **Cold Rulebook Self-Deadlock (Badge II):** `SPEC-05 §6(1)` Branch (ii) (L162) requires authenticating a pre-TEA epoch `L_pre` from an *"authenticated pre-TEA `predecessor_chain` suffix"*, yet `SPEC-05 §6(1)` Item 2 (L164) states without exception: *"Pass 1 of `predecessor_chain` verification ALWAYS terminates immediately after consuming the entry matching `cur_pred_lid == anchor.log_id` (or stopping directly on a terminal `anchor` when `predecessor_chain` ends above it) — any trailing entries in `predecessor_chain` strictly below `TrustedEpochAnchor` MUST fail closed `CHAIN_FRAME_INVALID`."* A spec-wide grep confirmed zero mention of splitting `predecessor_chain` at `TEA` anywhere in `spec/`, `profiles/`, or `schemas/`. Unmodified `tools/seallink_verifier.py` ONLY admits cold pre-TEA proofs via an undocumented helper `_split_predecessor_chain_at_tea` (L11903–11925, invoked at L15626, L15720, L16709).
  - **Warm Non-Terminal TEA Implementation Bug (Badge I):** In `_split_predecessor_chain_at_tea` (L11919), matching `tea["predecessor_log_id"]` inside `pred_chain` is gated strictly on `if tea.get("terminal") is True:`. Consequently, on a warm verifier where non-terminal TEA epoch `L_1`'s terminal checkpoint `L_1_term` is already persisted in `journal.log_heads[L_1]` (with `tea_verified_at == TEA.checkpoint_state_id`), `head_cp` is in `L_2`, and the presenter omits already-warm `L_1_term` and passes `predecessor_chain = [L_0_term]` strictly for pre-TEA `L_0`: `_split_predecessor_chain_at_tea` returns `([L_0_term], None)` instead of `(None, [L_0_term])` and `verify_credential` refuses **`CHAIN_FRAME_INVALID`**!
- **Observed Result (`test_h_s4_01_pre_tea_split_deadlock.py`):**
  - Regression control (cold & warm with redundant `[L_1_term, L_0_term]`): `ADMIT`.
  - Demonstration gap (warm with `[L_0_term]`): `REFUSE(CHAIN_FRAME_INVALID)` (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Normatively specify either a dedicated `pre_tea_predecessor_chain` field (preferred — preserves strict stop-at-TEA cleanly) OR normatively specify the exact TEA-splitting algorithm in `SPEC-05 §6(1)` AND remove the `tea.get("terminal") is True` restriction on warm `journal.log_heads` handovers in `_split_predecessor_chain_at_tea` L11919.

---

#### `H-S4-02` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_02_mode1_reorg_predecessor_bypass.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - `SPEC-05 §6(2)` L196 gates `seq < prev_head.max_seq` strictly on `is_head == true`.
  - `tools/seallink_verifier.py` `verify_log_checkpoint` L13797 implements `if is_head and p["seq"] < ex_head["max_seq"] and not _allow_historical_below_head and not allow_freeze_rollback: return CHAIN_FRAME_INVALID`, while `_authenticate_predecessor_chain` Pass 2 (L12549) calls `verify_log_checkpoint(pt_cp, pt_txid, chain, journal=journal, is_head=False, ...)`.
  - On a shallow reorg: verifier persists Fork A `L_0` `seq = 3` (`terminal = False`, revoking `cred_bad`). Attacker mines Fork B replacing `L_0` `seq = 2` with `terminal = True, handover_next_policy = P_1, denials_root = SMT_EMPTY_ROOT` (mathematically proving same-`seq` equivocation at `seq = 2`, since `seq = 2` on Fork A had `terminal = False`!) and hands over to `L_1` `seq = 1`.
  - In `verify_log_checkpoint(L_0_seq2_forkB, is_head=False)`: `p["seq"] < ex_head["max_seq"]` is skipped (`is_head == False`), `p["seq"] == ex_head["max_seq"]` is False (`2 != 3`), `need_catchup` is False (`2 < 3`). Both `verify_log_checkpoint(L_1_seq1, journal=j)` AND `verify_credential(cred_bad, log_ctx=..., journal=j)` return **`ADMIT`** with **ZERO `LOG_COMPROMISED` closure**, permanently erasing all revocations in `L_0` `seq 3`!
- **Observed Result (`test_h_s4_02_mode1_reorg_predecessor_bypass.py`):**
  - Regression control (`is_head=True` directly on `L_0 seq 2`): `REFUSE(CHAIN_FRAME_INVALID)`.
  - Demonstration gap (`L_1 seq 1` handover + revoked credential `cred_bad`): `verify_log_checkpoint(L_1)` -> **`ADMIT`**, `verify_credential(cred_bad)` -> **`ADMIT`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Whenever `ex_head is not None` and `p["terminal"] is True` and `p["seq"] < ex_head["max_seq"]` (and NOT `allow_freeze_rollback`), immediately persist durable `LOG_COMPROMISED` closure for `log_id` and refuse **`LOG_COMPROMISED`** — regardless of `is_head`! (A valid log that previously reached `max_seq` can NEVER have a lawful `terminal == true` checkpoint at any `seq < max_seq`!)

---

#### `H-S4-03` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_03_warm_handover_tea_bypass.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - `SPEC-05 §6(1)(3)` L165 forbids short-circuiting against a pre-TEA persisted `prev_head` without `prev_head.tea_verified_at == anchor.checkpoint_state_id` (or exact TEA match at `max_seq == anchor.seq`), yet `SPEC-05 §6(2)` L193 omits this invariant on the warm persisted-ancestor handover walk.
  - In `tools/seallink_verifier.py` `_authenticate_predecessor_chain` L12381–12401 and L12488–12490, as soon as `cur_pred_lid == trusted_epoch_anchor["log_id"]`, `_join_warm_tea()` runs and terminates the walk **WITHOUT** checking `ex_pred.get("tea_verified_at") == trusted_epoch_anchor["checkpoint_state_id"]`, `ex_pred["max_seq"] >= trusted_epoch_anchor["seq"]`, or exact 6-field TEA match!
  - A verifier cold-started on rogue `L_0` (`max_seq = 1, terminal = True, denials_root = SMT_EMPTY_ROOT`, no `tea_verified_at`) that later pins `TEA` on `L_0` at `seq = 2` (with revocations!) accepts rogue `L_1` handing over from rogue `L_0` with **`ADMIT`**!
- **Observed Result (`test_h_s4_03_warm_handover_tea_bypass.py`):**
  - Regression control (cold verifier `journal=None` with `predecessor_chain=[L_0_rogue]` against `TEA`): `REFUSE(CHAIN_FRAME_INVALID)`.
  - Demonstration gap (warm verifier with persisted rogue `L_0` `max_seq=1` and no `tea_verified_at`, pinned to `TEA` `seq=2`): `verify_log_checkpoint(L_1_rogue, journal=j_warm, trusted_epoch_anchor=TEA)` -> **`ADMIT`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** In `_join_warm_tea()` (both L12400 and L12488) and `SPEC-05 §6(2)` L193, require that the persisted terminal `ex_node` on `TEA.log_id` satisfies EITHER:
  1. `ex_node.get("tea_verified_at") == TEA["checkpoint_state_id"]` AND `ex_node["max_seq"] >= TEA["seq"]` (strictly `>` when `TEA["terminal"] is False`, `==` when `TEA["terminal"] is True`), OR
  2. exact 6-field TEA identity match (`max_seq == TEA.seq`, `terminal == TEA.terminal == True`, `checkpoint_state_id`, `checkpoint_txid`, `denials_root`, `checkpoints_root`); otherwise refuse `CHAIN_FRAME_INVALID` (forcing active-chain cold `predecessor_chain` verification against `TEA`).

---

#### `H-S4-04` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_04_h_formation_cascade_bypass.py` (`--expect-gap` exit `0`, plain exit `1`)
*(Incorporates draft `H-X-02` 2-way convergence.)*
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - `_resolve_contract_formation_height` (`seallink_verifier.py` L17589–17621), `verify_verdict` (L17784/17823), `verify_termination` (L17957/18116), and `_verify_contract_and_framework` (L20371–20388):
    1. **Colluding party/guardian bypass & cross-entrypoint split-brain:** Because `contract_anchor_txid` is optional on `verify_verdict` / `verify_termination` (and `anchor_height` is absent), omitting `contract_anchor_txid` drops `h_formation` from Step 1 (`h_anchor = 70`) to Step 3 (pre-funded `contract.seal` at `h_seal = 50`). A party (or ward guardian) who acquired `K_mod`/`K_arb` at `h = 60` (`50 < 60 < 70`) is refused `WIRE_SIGNATURE` by `verify_contract_assents(..., contract_anchor_txid=tx_0x07)` yet **ADMITTED** by `verify_verdict` and `verify_termination(branch="arbiter")`!
    2. **Silent fallback on bogus `contract_anchor_txid`:** Passing an invalid/unconfirmed `contract_anchor_txid` to `verify_verdict` / `verify_termination` does NOT fail closed (`CHAIN_FRAME_INVALID`); L17598–17608 silently falls through to Step 3 (`h_seal = 50`) and **ADMITs**!
    3. **`not_before_height == 0` tip fallback (`H-XM-01` DoS resurrection):** On an unanchored seal-less contract with schema-valid `window.not_before_height = 0`, L17619–17621 falls back to `chain.tip_height`. After breach, the breaching party updates live `link.grant = K_mod` at `tip` and permanently bricks `verify_verdict` / `verify_termination(branch="arbiter")` with **`REFUSE(WIRE_SIGNATURE)`**!
- **Observed Result (`test_h_s4_04_h_formation_cascade_bypass.py`):**
  - Regression controls: honest moderator `ADMIT`; colluding moderator with explicit `tx_0x07` `REFUSE(WIRE_SIGNATURE)`; seal-less `not_before_height = 70` resists post-formation `link.grant = K_mod` (`ADMIT`).
  - Demonstration gap: colluding moderator `ADMIT` with omitted `contract_anchor_txid` AND `ADMIT` with bogus `contract_anchor_txid`; honest moderator on `not_before_height = 0` contract `REFUSE(WIRE_SIGNATURE)` (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** (1) Require explicit immutable `formation_height` (or mandatory `window.not_before_height >= 1` + binding `contract_anchor_txid` whenever `0x07`-anchored) on arbitrated/moderated contracts so all entrypoints (`SPEC-05`/`SPEC-06`) compute the identical height; (2) fail closed `CHAIN_FRAME_INVALID` whenever a supplied `contract_anchor_txid` fails `0x07` verification; (3) never fall back to `chain.tip_height` for `h_formation`.

---

#### `H-S4-05` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_05_revocable_0x0b_bypass_and_masking.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - **Gap A (Permanent `0x0b`-immune forgeries when `h_anchor < reg_h`):** `verify_credential` (L11325–11337) and `verify_notary_act` (L11500–11512) call `verify_issuer_role_at_height(..., anchor_height=h_anchor, resolve_at_tip=True)` without enforcing `h_firstupdate <= h_anchor`. Meanwhile, `_scan_confirmed_0x0b_breaks` (L4862, L4903) enforces `SPEC-02 §5.2`'s rule `h_c >= reg_h` (`h_seg`). Therefore, a `revocable` notary act or credential anchored at `h_anchor = 99` (1 block before SegWit `OP_NAME_FIRSTUPDATE` confirms at `reg_h = 100`) passes `resolve_at_tip=True` AND survives the earliest legal `0x0b(h_c = 100)` (`99 >= 100` is `False`) **FOREVER**!
  - **Gap B (Emergency `0x0b` + rotation masks `CRED_ISSUER_CLOSED`):** When an issuer responds to `K_1` compromise with the standard emergency `OP_NAME_UPDATE` embedding `0x0b(role="notary", policy=K_1, h_c=100)` AND either (i) rotating `link.notary` `K_1 -> K_2` (`resolve_role_policy` L4671 returns `K_2`, causing `verify_issuer_role_at_height` L5199 to return **`WIRE_SIGNATURE`** before L5218!) OR (ii) removing `link.notary` (`resolve_role_policy` L4669 returns **`NAME_ROLE_CHANGED`** at L5193 before L5199/L5218!), **ZERO** durable `CRED_ISSUER_CLOSED` closure is written to `FencedJournal`, and `verify_artifact_ticket` (L16614–16622) degrades the hard compromise error to **`TICKET_PROOF_INVALID`** instead of propagating **`CRED_ISSUER_CLOSED`**!
- **Observed Result (`test_h_s4_05_revocable_0x0b_bypass_and_masking.py`):**
  - Regression controls: post-registration `h_anchor=102` killed by `0x0b(h_c=100)` (`CRED_ISSUER_CLOSED`); eternal `h_anchor=99` refused `NAME_HISTORY_UNAVAILABLE`; ticket without rotation propagates `CRED_ISSUER_CLOSED`.
  - Demonstration gap: revocable `h_anchor=99 < reg_h=100` returned **`ADMIT`** after `0x0b(h_c=100)`; emergency `0x0b + K_1 -> K_2` rotation returned **`WIRE_SIGNATURE`** (0 journal closures) and degraded ticket to **`TICKET_PROOF_INVALID`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** (1) Unconditionally require `h_anchor >= reg_h` (refusing `CRED_ANCHOR_MISSING` / `NAME_HISTORY_UNAVAILABLE` otherwise) on all revocable `0x04`/`0x09` anchors; (2) in `verify_issuer_role_at_height`, when `resolve_at_tip=True` and live `link.<role>` rotated/removed away from `issuer_pin["role_policy"]`, verify the signature against `issuer_pin["role_policy"]` and check `0x0b` compromise breaks against `issuer_pin["role_policy"]` BEFORE returning `WIRE_SIGNATURE`/`NAME_ROLE_CHANGED` so a genuine compromised-key forgery always persists and returns `CRED_ISSUER_CLOSED`.

---

#### `H-S4-06` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_06_fraud_rec_b_inclusion_contradiction.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - **Gap A (Cross-epoch fraud-proof deadlock — unprovable real fraud):** In `verify_log_fraud` (`_resolve_rec_b_height` L14769–14771), `if inc_b_lid != log_id: return None, "CHAIN_FRAME_INVALID", None` unconditionally forbids `rec_b_inclusion` in any predecessor epoch (`cp_intro.log_id != cp_b.log_id`), directly deadlocking `SPEC-05 §6(4)` L219/222/230(i)'s `(epoch_idx(cp_a), seq_a) <= (epoch_idx(cp_intro), seq_intro) <= (epoch_idx(cp_b), seq_b)` range. When an operator commits an illegal `state_seq = 2` over-jump from absent in `L_0 seq 2` (`delta = 1`), terminates `L_0 seq 3`, and hands over to `L_1 seq 1` (`cp_b`, mandatory target when `TEA` is pinned in `L_1`): omitting `rec_b_inclusion` fails (`delta = 2 >= 2`), while supplying `rec_b_inclusion = L_0 seq 2` fails at L14770 (`CHAIN_FRAME_INVALID`) — rendering genuine cross-epoch fraud **UNPROVABLE**!
  - **Gap B (Honest queued-rotation false conviction):** `SPEC-05 §6(4)` L219 explicitly states *"An operator MAY legitimately queue a validly signed `rec_b` right before a key rotation that lands in `[h_a, h_intro]` (`[h_a, h_b]` when omitted); `rec_b` is fraudulent ONLY if its signature fails under EVERY active `link.<role>` policy in that closed interval"*, yet L230(ii) contradicts L219 by mandating single-point `h_intro`, and `seallink_verifier.py` L14907/L15044/L15102 passes `h_lo_incl = None if seq_ib is not None else h_a` to `_check_rec_sig_window`. An attacker supplying `rec_b_inclusion = cp_intro` against an honest queued rotation (`K_1` active at `h_a = 100`, rotated to `K_2` at `h_intro = 102`) **falsely convicts the honest log `LOG_COMPROMISED`**!
- **Observed Result (`test_h_s4_06_fraud_rec_b_inclusion_contradiction.py`):**
  - Regression controls: same-epoch over-jump (`L_0 seq 1 -> L_0 seq 2`) convicted `ADMIT`; honest queued rotation without `rec_b_inclusion` acquitted `REFUSE(CHAIN_FRAME_INVALID)`.
  - Demonstration gap: cross-epoch over-jump targeting `L_1 seq 1` refused BOTH without (`CHAIN_FRAME_INVALID`) AND with `rec_b_inclusion = L_0 seq 2` (`CHAIN_FRAME_INVALID`); honest queued rotation with `rec_b_inclusion` falsely convicted **`ADMIT(LOG_COMPROMISED)`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** (1) Allow `rec_b_inclusion` across any authenticated epoch in `valid_lids` between `(epoch_idx(cp_a), seq_a)` and `(epoch_idx(cp_b), seq_b)` and compute `_compute_cross_log_delta(cp_a_lid, seq_a, cp_intro_lid, seq_ib)`; (2) unify `SPEC-05 §6(4)` L219 and L230(ii) (and `_check_rec_sig_window` vs `_check_smt_denial`): either evaluate `[h_a, h_intro]` consistently on `rec_b_inclusion` (or clarify that `rec_b` MUST be signed by a key active at `h_intro` and remove L219's contradicting `[h_a, h_intro]` allowance).

---

#### `H-S4-07` — **Badge I** | Tier: `tier-1` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_07_gossip_handover_asymmetry.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-1`**
- **Code & Rulebook Proof:**
  - `PROFILE-artifact-v1.md §2(2)` L30 & `seallink_verifier.py` `verify_artifact_ticket` L16806–16818:
    - **Gap A (Release malware-revocation bypass during handover maturation window):** At L16809, `if g_role != "notary" and p_lids and a_lids and g_lid not in (p_lids | a_lids): continue`. When a trusted release issuer with pinned `log_id = L_0` begins a handover while `L_0 seq 1` (`terminal == False`) is the last matured head (`_handover_successor_lid_from_cp` returns `None`), and immediately gossips a validly `link.release`-signed malware revocation for exact `rel:<release_id>|*` carrying maturing successor `log_id = L_1`, L16809 **silently drops the revocation** and returns **`ADMIT`** for the compromised release!
    - **Gap B (Permanent un-overridable notary gossip DoS after handover RBF/reorg):** Because L16809 matches `role == "notary"` gossip across ANY `g_lid`, while L16815 restricts reinstatement supersession strictly to `if head_sseq > g_sseq and g_lid in head_vlids: continue`, a stale `link.notary` gossip revocation signed for an RBF'd/reorged handover epoch `L1_old` (`state_seq = 1`) **permanently refuses `ARTIFACT_POLICY_DENIED`** even when `allow_reinstatement = True` and active-chain successor `L1_new` publishes a confirmed reinstatement with `state_seq = 2 > 1`!
- **Observed Result (`test_h_s4_07_gossip_handover_asymmetry.py`):**
  - Regression controls: clean ticket `ADMIT`; same-`log_id` release gossip `REFUSE(ARTIFACT_POLICY_DENIED)`; canonical `L1_new` notary gossip superseded by confirmed `state_seq = 2` reinstatement -> `ADMIT`.
  - Demonstration gap: maturing-handover release malware gossip -> **`ADMIT`** (bypass!); RBF'd `L1_old` notary gossip with confirmed `state_seq = 2` reinstatement in `L1_new` -> **`REFUSE(ARTIFACT_POLICY_DENIED)`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** (1) Match `link.release`-signed gossip for exact `rel:<release_id>|*` symmetrically by verified `(issuer.name, issuer.registration)` + `link.release` signature across maturing handovers (just like `role == "notary"`); (2) allow reinstatement supersession (`head_sseq > g_sseq`) whenever `head_checkpoint` is an authenticated active-chain head of the same verified `(role, issuer.name, issuer.registration)` pinned lineage (or require gossip vetoes to bind `root_log_id`).

---

#### `H-S5-07` — **Badge I** | Tier: `tier-1` | Sector: Sec 5

**Title:** `FencedJournal` `1-to-1` `reservation <-> settlement` reconciliation bypass & quota resurrection on replay

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §2.2 (Phase-2 `commit_result` 1-to-1 reconciliation), §6(5) L218 (mandatory unsettled-reservation burn on `recovery`), §6(6) L219 (`replay_persisted_entries` MUST fail closed `JOURNAL_LOST` on semantic-replay violations).
  - Note: `SPEC-06 §6` omits explicit normative replay-reconciliation rules for duplicate settlements, orphan settlements, and post-`recovery` settlements.
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L1714–1749 (`_apply_entry` for `kind == "settlement"`):
    - Line 1714 fetches `u_res_chk = self._unsettled_reservations.get(inv_id)`.
    - Line 1718 wraps ALL 1-to-1 reconciliation checks (matching `reservations[]` lines, non-negative bounds, `released <= reserved`, `outcome` vs `released`) inside `if isinstance(u_res_chk, dict):`.
    - When `u_res_chk is None` — which happens in **all three** adversarial cases:
      1. **Duplicate 2nd `settlement`** after a legitimate `settlement(outcome="executed", released="0")` already popped `inv_id` from `_unsettled_reservations`;
      2. **Orphan `settlement`** referencing an unknown `invocation_id` that never had a `reservation`;
      3. **Post-`recovery` `settlement`** referencing a pre-fencing `invocation_id` that `recovery` forcibly burned and moved from `_unsettled_reservations` into `_terminal_invocations` (violating §6(5) L218's explicit rule against refunding burned quota!);
    - Lines 1718–1748 are **completely skipped**, and execution falls straight into lines 1912–1921, which **unconditionally subtract `int(ln["released"])` from `quotas_used` (clamped at `0`)**!
- **Security Impact (`tier-1`):**
  - A tampered or corrupted persisted journal (or a post-recovery `settlement` entry matching witness commitment) bypasses `JOURNAL_LOST` during `replay_persisted_entries` (`check_continuity() == None`), resurrects consumed quota (`quotas_used`: `1 -> 0`) on a `max="1"` grant, and directly causes a subsequent `Tier1Verifier.admit_and_reserve()` call to return **`ADMIT`** for a second invocation over an already-exhausted budget — breaking the core bounded-authority invariant end-to-end.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_07_settlement_orphan_quota_resurrection.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates all 3 vectors (duplicate settlement, orphan settlement, and post-recovery settlement) resurrecting `quotas_used` from `1 -> 0` and triggering a full `Tier1Verifier.admit_and_reserve()` **`ADMIT`** over a `max="1"` grant, plus a clean regression control where a valid `executed` settlement (`released="0"`) keeps `quotas_used == 1` and refuses the 2nd invocation with `QUOTA_EXCEEDED`.
- **Remediation:**
  1. In `tools/seallink_verifier.py` (`_apply_entry`, `kind == "settlement"`): fail closed (`JOURNAL_LOST` on replay, `INVOKE_REPLAY` / `WIRE_CONSTRAINT` on live append) whenever `inv_id` is NOT in `self._unsettled_reservations` (including already-settled `inv_id`, post-recovery burned `inv_id` in `_terminal_invocations`, and unknown `inv_id`), and strictly reject any `settlement` attempting to release quota not matched 1-to-1 against the unsettled reservation.
  2. In `SPEC-06 §6(1)` and `§6(6)`: normatively specify exact 1-to-1 `reservation <-> settlement` replay invariants (every `settlement` MUST match an active unsettled `reservation` for `invocation_id`, duplicate/orphan/post-recovery settlements MUST fail closed `JOURNAL_LOST` on replay and `INVOKE_REPLAY` live, and `released` MUST satisfy `0 <= released <= reserved` with `released == 0` on `outcome == "executed"`).

---

#### `H-S5-13` — **Badge I** | Tier: `tier-1` | Sector: Sec 5

**Title:** `service-migration` `absent_from_utxo` checks seal creation age instead of spend confirmation depth (1-block reorg split-brain) + `256` vs `64` spend-hints schema cap clash

- **Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md` §2.2 L40 (accepts `absent_from_utxo == True` when `tip_height - creation_height >= operator_min_depth`).
  - `spec/SPEC-02-ledger-and-names.md` §2.2 L68 (simple revocable seal spent at depth `1` once seal is `> 256` blocks old yields `absent_from_utxo = true` because both `gettxout` probes return `null`).
  - `schemas/manifest.schema.json` L655 (`MigrationManifest.predecessor_grant_seals`: `maxItems: 256`) vs `schemas/invocation.schema.json` L1085 (`MigrationExportBundle.predecessor_seal_spend_hints`: `maxProperties: 64`).
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L23467–23470 (`verify_migration`):
    ```python
    if eval_res == "revoked" and absent_flag:
        if (chain.tip_height - p_cre_h) >= operator_min_depth:
            ... # ACCEPTED without any spend_txid or spend depth check!
    ```
    When a predecessor grant's revocable seal was created at e.g. `p_cre_h = 100` and is spent at `h_spend = 500` with `tip_height = 500` (only **1 confirmation**, well below `operator_min_depth = 6`), `SPEC-02 §2.2` / `nc_rpc_adapter` sets `absent_from_utxo = True` (`gettxout` returns `null` for both mempool and confirmed states, and the creation height is `> 256` blocks old). `verify_migration(mode="activate", operator_min_depth=6)` checks `(500 - 100) = 400 >= 6` — **creation age, NOT spend confirmation depth** — and **ADMITs** activation immediately on a 1-conf spend! A 1-block reorg then un-spends the predecessor seal on the old host while the new host has already activated the migrated service, enabling live dual-executor split-brain / double-spend.
  - Secondary schema contradiction: `MigrationManifest` allows up to `256` `predecessor_grant_seals` (`manifest.schema.json:655`), whereas `MigrationExportBundle.predecessor_seal_spend_hints` caps at `maxProperties: 64` (`invocation.schema.json:1085`), so migrating a service with `65..256` predecessor seals cannot supply spend hints for all seals without failing `WIRE_MEMBER` / `SERVICE_MIGRATION_INVALID`.
- **Security Impact (`tier-1`):**
  - Breaks the core migration safety invariant (no predecessor grant can remain live on a 1-block reorg after destination activation) across BOTH the specification prose and the reference implementation.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_13_migration_absent_utxo_and_hints_cap.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates (A) `verify_migration(mode="activate", operator_min_depth=6)` returning **`ADMIT`** for a 1-conf (`absent_from_utxo=True`) spend of an old predecessor seal (whereas an explicit `spend_txid` at depth 1 is correctly refused with `CHAIN_DEPTH_INSUFFICIENT`), and (B) schema acceptance of 65 `predecessor_grant_seals` in `MigrationManifest` vs rejection of 65 `predecessor_seal_spend_hints` in `MigrationExportBundle`.
- **Remediation:**
  1. In `SPEC-07 §2.2` and `tools/seallink_verifier.py` L23467–23470: NEVER treat `absent_from_utxo == True` as satisfying `operator_min_depth` based on `tip_height - creation_height`. Require an explicit confirmed spend transaction (via `predecessor_seal_spend_hints` / `chain.txs`) proving `spend_depth = tip_height - spend_height + 1 >= operator_min_depth`, OR require an observed `UTXO-absent` watermark anchored `>= operator_min_depth` blocks ago in the verifier's own journal / chain view.
  2. Align `schemas/invocation.schema.json` L1085 (`predecessor_seal_spend_hints.maxProperties`) with `schemas/manifest.schema.json` L655 (`predecessor_grant_seals.maxItems = 256`), both `256`.

---

## 5. Badge I — Tier-2 & Tier-3 Confirmed Gaps (`32` `tier-2` + `1` `tier-3` = `33` Findings)

### 5.1 Badge I — Tier-2 Confirmed Gaps (Fix Before `rc`: `32` Findings)

#### `R2-X-01` — **Badge I** | Tier: `tier-2` | Sector: Cross

- **Title:** `Tier1Verifier.verify_wire_bytes` Skips `SPEC-01 §7 Step 9b.4` Embedded-Envelope Signature Verification on Container `seallink-ticket/1` (`ArtifactTicket`)
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.4 (L246: mandates verifying BIP-340 / FIDO2 signatures on all embedded signed envelopes inside container objects, explicitly including `seallink-ticket/1`, failing closed with `WIRE_SIGNATURE`).
- **Code Citations:** `tools/seallink_verifier.py:2841-2854` (`verify_wire_bytes`).
  - Line 2841 gates `verify_envelope_signatures` strictly on `if isinstance(obj, dict) and ("signatures" in obj or "guardian_approvals" in obj):`.
  - Because container `seallink-ticket/1` (`ArtifactTicket`) is an unsigned container object holding embedded signed envelopes (`release`, `notary_act`, `checkpoint`, `provisional_revocations[]`), `"signatures" in obj` is `False`, so `verify_wire_bytes` **completely skips Step 9b.4 signature verification on all embedded envelopes**!
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_x_01_ticket_embedded_sig.py`
  - Proof (`--expect-gap` exit `0`, plain exit `1`): Regression control confirms `verify_wire_bytes` rejects a standalone forged `seallink-release/1` with `(False, 'WIRE_SIGNATURE')` and admits a validly signed Draft 2020-12 `seallink-ticket/1` with `(True, obj)`. Positive control wraps the exact forged `seallink-release/1` inside a Draft 2020-12 schema-valid `seallink-ticket/1` — `Tier1Verifier(enabled_modules={"core", "artifact-notarization"}).verify_wire_bytes(...)` wrongly returns **`(True, obj)`** instead of `(False, 'WIRE_SIGNATURE')`.
- **Remediation:** In `Tier1Verifier.verify_wire_bytes` (`tools/seallink_verifier.py:2841`), recursively apply Step 9b.4 signature verification to every embedded signed envelope inside container objects (`seallink-ticket/1`: `release`, `notary_act`, `checkpoint`, `provisional_revocations[]`, `predecessor_chain[]`; and `MigrationExportBundle` containers), refusing `WIRE_SIGNATURE` on any forged embedded signature.

---

#### `R2-X-02` — **Badge I** | Tier: `tier-2` | Sector: Cross

- **Title:** `seallink-guardian/1` Off-Curve 66-Hex `active_policy.keys.a` Refuses `WIRE_MEMBER` (Step 9b.1) Instead of `WIRE_KEY` (Step 9b.3), Diverging from Identical Off-Curve `keys.b`
- **Normative Citations:** `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.1 vs Step 9b.3 (L234, L242: secp256k1 point-on-curve validation belongs strictly to Step 9b.3 returning `WIRE_KEY`, after Step 9b.1 structural member checks returning `WIRE_MEMBER`).
- **Code Citations:** `tools/seallink_verifier.py:3010-3016` (`_check_wire_semantics_pre_key`, Step 9b.1) vs Step 9b.3 (`_collect_curve_key_errors`).
  - Line 3014 calls `not sl.is_valid_compressed_pubkey(ks_g["a"])` inside Step 9b.1 and immediately returns `"WIRE_MEMBER"`, strictly before Step 9b.3 `_collect_curve_key_errors` runs!
  - Consequently, a Draft 2020-12 schema-valid `seallink-guardian/1` whose `active_policy` (`either_of_2`) carries an off-curve 66-hex compressed pubkey in `keys.a` refuses **`WIRE_MEMBER`**, whereas placing the exact same off-curve 66-hex key in `keys.b` passes Step 9b.1 and refuses **`WIRE_KEY`**!
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_x_02_guardian_offcurve_code.py`
  - Proof (`--expect-gap` exit `0`, plain exit `1`): Regression control confirms valid on-curve `either_of_2(keys.a < keys.b)` returns `(True, obj)` and off-curve `keys.b` returns `(False, 'WIRE_KEY')`. Positive control places a syntactically valid 66-hex off-curve key (`02` + `x` with non-residue `x^3 + 7 mod p`) in `keys.a` (maintaining canonical `keys.a < keys.b` and full Draft 2020-12 schema validity) — `verify_wire_bytes` returns **`(False, 'WIRE_MEMBER')`** instead of `(False, 'WIRE_KEY')`.
- **Remediation:** In `tools/seallink_verifier.py:3014`, check only syntactic `isinstance(ks_g["a"], str)` (and 66-hex format if schema validation is disabled) inside Step 9b.1 `_check_wire_semantics_pre_key`, deferring curve membership `is_valid_compressed_pubkey` strictly to Step 9b.3 `_collect_curve_key_errors` -> `WIRE_KEY`.

---

#### `R2-S1-01` — **Badge I** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s1_01_encoded_slash_traversal.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (L235–236): forbids `"empty // path segments, and no literal or percent-decoded ./.. dot-segments"` on `HttpsUri`, `RelayUri`, `LocatorUri`, and authority-bearing transport endpoints.
  - `tools/seallink_ref.py:5528-5539` (`_is_safe_authority_path`):
    ```python
    if "//" in ("/" + path_part):
        return False
    for seg in path_part.split("/"):
        if urllib.parse.unquote(seg) in (".", ".."):
            return False
    ```
- **Live Verification Evidence (`bff37882`):**
  - Because `_is_safe_authority_path` splits on literal `"/"` **BEFORE** calling `urllib.parse.unquote`, any percent-encoded slash (`%2f` / `%2F`) merges adjacent dot-segments or empty segments into one unsplit token (`"..%2fadmin"` -> unquotes to `"../admin"`, which is `not in (".", "..")`):
    - `verify_wire_bytes` on schema-valid `seallink-manifest/1` with `service.endpoint = "https://example.com/..%2fadmin"` -> **`(True, obj)`** (whereas `"https://example.com/%2e%2e/admin"` refuses `(False, "WIRE_STRING")`).
    - `verify_wire_bytes` on schema-valid `seallink-card/1` carrying `links[0].url = "https://example.com/%2e%2e%2fsecret"`, `relays[0] = "wss://relay.example.com/a%2f..%2fadmin"`, `transports[0].address = "https://example.com/a%2f%2fb"` -> **`(True, obj)`**!
    - Also passes `validate_https_uri`, `validate_relay_uri`, `validate_locator_uri` (`ar://example.com/..%2fsecret`), and `_validate_transport_endpoint` (`ssh://git.example.com/..%2fsecret`, `mls://chat.example.com/..%2fsecret`).
  - Clean-room implementations that percent-decode the path before checking `//` and splitting segments reject these inputs while `tools/` accepts them; proxies/gateways decoding `%2f` suffer path-traversal bypasses.
- **Standalone Test:** `test_r2_s1_01_encoded_slash_traversal.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** In `_is_safe_authority_path` AND `SPEC-01 §7 Step 9b.2`, explicitly reject `%2f`/`%2F` (or percent-decode the entire `path_part` once—and check `"//" in ("/" + decoded)` and every segment of `decoded.split("/")` against `(".", "..")`, plus reject `%5c`/`%5C` backslashes and raw/decoded NUL `%00`).

---

#### `H-S1-02` — **Badge I** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_02_allow_untyped_clause_object.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7: completely omits `allow_untyped` and standalone `ClauseObject` wire validation.
  - `spec/SPEC-05-contracts-and-credentials.md` §2.1(2) (L30) & `vectors/RUNNERS.md` §4.1 (L206): codify the subset guard `keys ⊆ {"text", "title", "machine_terms"}` for LF permission even though `allow_untyped=True` unconditionally validates `ClauseObject` (`<= 65536` B, closed schema).
  - `tools/seallink_verifier.py:2700-2755`.
- **Live Verification Evidence (`bff37882`):**
  - On `Tier1Verifier.verify_wire_bytes(raw, allow_untyped=True)`:
    - `b'{"extra":1,"text":"line1"}'` -> `(False, 'WIRE_MEMBER')`, **but** `b'{"extra":1,"text":"line1\\nline2"}'` -> **`(False, 'WIRE_STRING')`**!
    - 66,022B `b'{"extra":1,"text":"axxx..."}'` -> `(False, 'WIRE_SIZE')`, **but** 66,024B `b'{"extra":1,"text":"a\\nxxx..."}'` -> **`(False, 'WIRE_STRING')`** (violating `WIRE_SIZE` precedence)!
    - `b'{"title":"t","text":"line1\\nline2"}'` -> `(False, 'WIRE_NOT_CANONICAL')`, **but** `b'{"text":"line1\\nline2","extra":1}'` -> **`(False, 'WIRE_STRING')`**!
    - Generic untyped JSON `b'{"a":1}'` and `b'{}'` under `allow_untyped=True` return `(False, 'WIRE_MEMBER')` (confirming `allow_untyped=True` is *exclusively* standalone `ClauseObject` validation).
- **Standalone Test:** `test_h_s1_02_allow_untyped_clause_object.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Since `allow_untyped=True` exclusively validates standalone `ClauseObject` (enforcing `<= 65536` B and closed `ClauseObject` schema), drop the legacy `set(keys) <= {"text", "title", "machine_terms"}` subset gate in `verify_wire_bytes:2702-2725`, `SPEC-05 §2.1(2)`, and `RUNNERS.md:206` (check `<= 65536` B before/at Step 1 when `allow_untyped=True` and untyped, and pass `allow_lf_paths=CLAUSE_LF_PATHS` unconditionally whenever `allow_untyped=True` and neither `type` nor `payload` is present), and cross-reference standalone `ClauseObject` in `SPEC-01 §7`.

---

#### `H-S1-07` — **Badge I** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_07_transport_endpoint_grammar.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (L235 Clauses (3) & (4), L241).
  - `tools/seallink_verifier.py:371-489` (`_validate_transport_endpoint`), `tools/seallink_ref.py:5958-5980` (`validate_locator_uri`).
- **Live Verification Evidence (`bff37882`):**
  1. **Badge I — Non-numeric-port SSRF bypass in BOTH transport endpoints AND `LocatorUri`:**
     - `seallink_verifier.py:440-461` checks `is_public_locator_host` ONLY when `addr.startswith("[")` or `has_numeric_port` (`rsplit(":", 1)[1].isdigit()`). `seallink_ref.py:5969-5979` similarly gates `scheme in LOCATOR_NONPUBLIC_DNS_NAMES` on `rsplit(":", 1)[1].isdigit()`.
     - Consequently, schema-valid `seallink-card/1` carrying `localhost:ssh`, `localhost:http`, `meta.internal:admin`, `metadata:admin`, or `localhost:ssh/../secret` in **EITHER** `transports[].address` **OR** `links[].url` (`LocatorUri`) returns **`(True, obj)`** from `Tier1Verifier.verify_wire_bytes`! (By contrast, `localhost:80` and `meta.internal:80` return `(False, "WIRE_STRING")`.)
  2. **Badge I — Asymmetric trailing-slash rejection on `[ipv6]:port/` & `host:port/`:**
     - `seallink_verifier.py:450-451` checks `_TRANSPORT_RFC3986_RE.fullmatch(tail_c)` (`+` quantifier) after `"/"`, so `"[2606:4700:4700::1111]:443/"` and `"example.com:80/"` refuse **`WIRE_STRING`**, even though `"example.com/"` (L487) is accepted and `_canonicalize_transport_endpoint` (L526) explicitly strips trailing `"/"` from `[ipv6]:port/`.
  3. **Badge II sub-gaps inside `SPEC-01 §7 Step 9b.2` L235:**
     - Clause (4) omits lowercasing the prefix before checking `forbidden_schemes` (`JAVASCRIPT:alert(1)`, `DATA:text/html,x`, `FILE:/etc/passwd`, `HTTP:127.0.0.1`) — defended in `seallink_verifier.py:421` (`sc_l = sc_raw.lower()`), omitted in `SPEC-01` Clause (4) prose.
     - Clause (3) omits the `transport == "ssh"` guard for `ssh://` (contradicting the lead-in sentence) — defended in `seallink_verifier.py:399` (`if tr_l != "ssh": return False`), omitted in Clause (3).
- **Standalone Test:** `test_h_s1_07_transport_endpoint_grammar.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:**
  1. In both `_validate_transport_endpoint` (L419–461), `validate_locator_uri` (L5958–5980), and `SPEC-01` L235 Clause (4) / L241: unconditionally reject any non-authority `<prefix>:<rest>` whose lowercase `<prefix>` is in `block_nonpublic_dns_names`, `_LOCATOR_EXTRA_NONPUBLIC_HOSTS` (`metadata`, `metadata.google.internal`), or ends with any suffix in `block_nonpublic_dns_suffixes` (regardless of whether `<rest>` is numeric!).
  2. Explicitly state lowercasing before `forbidden_schemes` in Clause (4) and `transport == "ssh"` in Clause (3); allow empty `tail_c` after trailing `/` in L450 (matching `example.com/` and `_canonicalize_transport_endpoint:526`).

---

#### `H-S1-09` — **Badge I** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_09_statement_head_monotonicity.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §3.1 (L102), `spec/SPEC-06-grants-and-delegation.md` §6 (L211).
  - `schemas/runner-contract.schema.json` L9131 (`StatementHeadSeed` stale `D20-DEC-9` description), `vectors/RUNNERS.md` §2.2 (L110).
  - `tools/seallink_verifier.py:1327-1332` (`FencedJournal.from_dict`), `L1689-1713` (`FencedJournal.append`), `L18915-18935` (`verify_statement`).
- **Live Verification Evidence (`bff37882`):**
  1. **Per-class conflicting `statement_id` at identical `seq=5`:**
     - Step 1: `verify_statement(env_d5, device_proof=...)` -> `ADMIT`, persists `statement-head(device, seq=5, id=74cc26fbff99)`.
     - Step 2: `verify_statement(env_r5_role)` (fresh `role`, `prev_role` absent) -> `ADMIT`, persists `statement-head(role, seq=5, id=32a99fc230b6)`.
     - Step 3: `verify_statement(env_r5_dev, device_proof=...)` (same payload `ID_R5` re-signed by `device`) -> **`ADMIT`**, and because `D27-FIX-03` (`L18932-18934`) checks `prev_own_v != (5, ID_R5)` while `L18926` & `L1706` check ONLY `latest_sid_v != stmt_id` (NOT `prev_dev_v["statement_id"] != stmt_id`), BOTH `verify_statement` AND `FencedJournal.append` persist a **second `signer_class="device"` entry at `seq=5` with a DIFFERENT `statement_id`** (`32a99fc230b6 != 74cc26fbff99`)! (And `replay_persisted_entries` replays this conflicting history cleanly.)
  2. **`JournalSeed.statement_heads[]` array-order split-brain:**
     - `FencedJournal.from_dict` (`L1327-1332`) overwrites `statement_head_latest[base]` with the **last** element in `statement_heads[]`.
     - Hydrating `[device(5, ID_D5), role(5, ID_R5)]` -> `verify_statement(env_r5_role)` returns **`ADMIT`**; hydrating `[role(5, ID_R5), device(5, ID_D5)]` -> returns **`REFUSE / MANIFEST_ROLLBACK`**! Neither `RUNNERS.md` §2.2 nor `runner-contract.schema.json` documents any array-ordering contract for `statement_heads[]`, and `runner-contract.schema.json:9131` still describes `statement_heads` with stale pre-`D24-FIX-12` independent-class prose.
- **Standalone Test:** `test_h_s1_09_statement_head_monotonicity.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:**
  1. Clarify and enforce in `SPEC-03 §3.1`, `SPEC-06 §6`, `verify_statement:18926`, and `FencedJournal.append:1706`: either forbid any `signer_class` from committing a different `statement_id` at an already-persisted `prev_own.seq` (`if prev_own is not None and seq == prev_own.seq and prev_own.statement_id != stmt_id: MANIFEST_ROLLBACK`), OR explicitly document that a device re-signing the superseding `role` payload at equal `seq` overwrites its per-class head.
  2. Update `runner-contract.schema.json` `StatementHeadSeed` description and `vectors/RUNNERS.md §2.2` to specify that `statement_heads[]` is ordered chronologically (last entry per `(issuer_name, reg_key, scope_key)` establishes `statement_head_latest`) or carry an explicit `is_latest` / `latest` cursor.

---

#### `H-S1-10` — **Badge I** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_10_locator_and_age_bounds.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2: L235 Clause (2b) (`age`), L238 (`nostr:<nip19>`), L239 (`magnet:`).
  - `tools/seallink_verifier.py:361,391-392` (`_AGE_RECIPIENT_RE`), `tools/seallink_ref.py:5498-5501,5729-5780,5902-5928`.
- **Live Verification Evidence (`bff37882`):**
  1. **Badge I (`transport == "age"`):** `SPEC-01` L235 calls it `"a Bech32 age1[a-z0-9]{1,256} recipient key"`, yet `seallink_verifier.py:361` uses `^age1[a-z0-9]{1,256}$` — `verify_wire_bytes` **ADMITS** schema-valid `seallink-card/1` with `"age1b1o1i1"` (illegal Bech32 chars `b, i, o, 1`!) and `"age1a"` (invalid checksum, not a 32B X25519 key!). Any clean-room implementer using a real Bech32 decoder rejects both.
  2. **Badge I (`magnet:` `%ZZ`):** `validate_locator_uri` (`seallink_ref.py:5902-5923`) never calls `_has_valid_percent_encoding` — `verify_wire_bytes` **ADMITS** `"magnet:?xt=urn:btih:" + "a"*40 + "&dn=foo%ZZbar"` (unlike `https://`, `wss://`, and unknown schemes which reject `%ZZ`). Also `seallink_ref.py:5499` enforces uppercase-only base32 `[A-Z2-7]{32}` (`"a"*32` -> `False`, `"A"*32` -> `True`) alongside mixed-case hex `[0-9a-fA-F]{40}`, which `SPEC-01` L239 leaves unspecified (`btih:<40-hex-or-32-base32>`).
  3. **Badge II (`nostr:<nip19>`):** `seallink_ref.py:5729-5780` rejects 31B/33B `npub1`/`note1`, empty-TLV `nprofile1`, duplicate Type 0/2/3 TLVs, and non-zero Bech32 pad bits, whereas `SPEC-01` L238 omits the 32B `npub`/`note` length, mandatory Type 0 on `nprofile`/`nevent`, and duplicate singleton TLV bans.
- **Standalone Test:** `test_h_s1_10_locator_and_age_bounds.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Validate `transport == "age"` with real BIP-173 `decode_bip173_bech32("age", ...)` + `len(raw) == 32` + `is_valid_x25519_pubkey` (or drop the "Bech32" claim if syntax-only); enforce `_has_valid_percent_encoding` on `magnet:` and specify exact `btih` case (`[0-9a-fA-F]{40}` | `[A-Z2-7]{32}`) & `xt.*`-only ordering in `SPEC-01` L239; document 32B `npub`/`note`, mandatory Type 0, and singleton TLV uniqueness in `SPEC-01` L238.

---

#### `H-S2-02` — **Badge I** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_02_opreturn_merge_dedup.py` (`--expect-gap` exit `0`, plain exit `1`)
**`ChainView` `OP_RETURN` Schema-vs-Prose Precedence Contradiction, Asymmetric Optional-`vout` Duplicate-`SLNK` False Refusal, and `value_sat`-Blind Shadowing**

- **Normative Citations:** `conformance/schemas/chainview.schema.json#/$defs/ChainViewOpReturn` (L44–53, `vout` optional) & `#/$defs/ChainViewTx` (L225, L238); `spec/SPEC-02-ledger-and-names.md` §2.2 (L68) & §5.2 item 1 (L270).
- **Code Citations:** `tools/seallink_verifier.py` `_collect_rec_opreturns` (L3211–3282) & `_extract_slnk_bytes_strict` (L3285–3325).
- **Live Execution Proof (`test_h_s2_02_opreturn_merge_dedup.py`):**
  - *Gap 1 (Asymmetric `vout=0` vs `vout=None` false refusal):* On a single valid `0x10` output materialized in `update.opreturns` with explicit `vout=0` AND in `chain.txs[txid].opreturns` with schema-valid omitted `vout`, L3295–3305 puts `(0, spk)` in `existing_v_spk` and leaves `existing_spks = []`; `c_vo = None` misses both guards and appends a duplicate copy -> `resolve_name` spuriously refuses **`CHAIN_FRAME_INVALID`**!
  - *Gap 2 (`value_sat`-blind deduplication):* When `tx.opreturns` carries `{"vout": 0, "script_pubkey_hex": S, "value_sat": 0}` and `tx.outputs["0"]` carries conflicting `{"script_pubkey_hex": S, "value_sat": 546}`, L3253 deduplicates on `(vo_o, spk_lo)` ignoring `value_sat`, returning **`err=None` (ADMIT)** instead of `CHAIN_FRAME_INVALID`!
  - *Gap 3 (Schema-vs-prose contradiction):* `chainview.schema.json` L225/L238 still mandate shadowing precedence (`opreturns[] > 6a outputs{} > deprecated opreturn_hex`), directly contradicting `SPEC-02 §2.2/§5.2` union merge.
- **Honest Narrowing Note:** Round-1 Positive Control A (two identical `opreturns[]` entries without `vout` in the same record) IS already caught by `_collect_rec_opreturns` (which preserves multiplicity within `raw_list`); only cross-source asymmetric `vout=0`/`vout=None` and `value_sat`-blind `(vout, spk)` matching reproduce as Badge I.
- **Minimal Fix:** (a) Update `chainview.schema.json` L225/L238 descriptions to match `SPEC-02 §2.2/§5.2` union merge (and require `vout` on `ChainViewOpReturn` or match `(vout, spk, value_sat)` symmetrically); (b) in `_collect_rec_opreturns` L3253 & `_extract_slnk_bytes_strict` L3295–3305, include `value_sat` in the dedup tuple AND match unindexed `c_vo is None` symmetrically against `existing_v_spk` (or require explicit `vout` on `ChainViewOpReturn`).

---

#### `H-S2-07` — **Badge I** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_07_mtp11_clock_consistency.py` (`--expect-gap` exit `0`, plain exit `1`)
**BIP-113 `MTP(11)` Chronology & `ChainView` Clock Consistency Gaps (`tip_median_time_past > now + S`, `block_times[tip] != tip_median_time_past`, Unvalidated `tx.block_time`, and Regressed `rebracket_tip.clock_watermark`)**

- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md` §2.2 (L64, L66, L68) & §4 (L184, L195); `conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot` (L278, L318, L329).
- **Code Citations:** `tools/seallink_verifier.py` `check_chain_observation` (L3455–3514), `check_rebracket` (L3524–3565), `_height_block_time` (L11751–11756).
- **Live Execution Proof (`test_h_s2_07_mtp11_clock_consistency.py`):**
  - *Control A:* Schema-valid `ChainViewSnapshot` with `tip_median_time_past = now + 100000` (`>> now + 600`) and `block_times` omitted -> `check_chain_observation` returns **`None` (PASS)**!
  - *Control B:* `block_times["500"] = now - 2500` contradicting `tip_median_time_past = now - 60` -> returns **`None` (PASS)**!
  - *Control C:* Confirmed `ChainViewTx.block_time = now + 999999` at `confirmed_height = 200` contradicting `block_times["200"] = now - 3000` -> returns **`None` (PASS)** (and `_height_block_time` L11753 prefers `tx.block_time` over `block_times["200"]`!).
  - *Control D:* `rebracket_tip.clock_watermark = now - 5000 < chain.clock_watermark = now - 10` -> returns **`None` (PASS)**!
- **Honest Narrowing Note:** `tools/seallink_verifier.py` L3488–3495 ALREADY enforces canonical integer key syntax (`0` or non-leading-zero digits) and `0 <= h_bt <= tip_height` on `block_times`, AND L3555 ALREADY enforces `rebracket_tip.now >= rebracket_tip.clock_watermark` (though `chainview.schema.json` L329 still lacks a `propertyNames` regex and `SPEC-02 §2.2` L68 still omits the exact `CHAIN_OBSERVATION_VOID` vs `CHAIN_CLOCK_ERROR` mapping/precedence).
- **Minimal Fix:** In `SPEC-02 §2.2` & `check_chain_observation`/`check_rebracket`: (1) reject `tip_median_time_past - now > future_bound_s` (`CHAIN_CLOCK_ERROR`), (2) require `block_times[str(tip_height)] == tip_median_time_past` when present (`CHAIN_OBSERVATION_VOID`), (3) validate every materialized `tx.block_time` and `update.block_time` identically to `block_times` (matching `block_times[str(h)]`, `<= tip_median_time_past`, `<= now + S`, monotonically non-decreasing across heights), (4) require `rebracket_tip.clock_watermark >= chain.clock_watermark` (`CHAIN_CLOCK_ERROR`), and (5) specify exact refusal-code mapping & `propertyNames` regex on `block_times`.

---

#### `H-S2-08` — **Badge I** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_08_tier2_pagination_contradictions.py` (`--expect-gap` exit `0`, plain exit `1`)
**Tier-2 SPV Pagination & Schema Contradictions (`at_height < registration_height` `entries_seen = 0` vs Schema `minimum: 1`, Mid-Pagination `has_more = true` `stop-at-h_seg`, and Unseeded Regtest `epoch_start_time`)**

- **Normative Citations:** `profiles/PROFILE-artifact-v1.md` §3 (`SL-ARTF-005`, L53, L58, L67, L70, L71 items i & iv); `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` (L173 `entries_seen: {minimum: 1}`) & `#/$defs/Tier2NameHistoryPage` (L296–305).
- **Code Citations:** `tools/seallink_verifier.py` `verify_tier2_name_history_page` (L16950–16951, L17221, L17360–17361, L17423–17443, L17478).
- **Live Execution Proof (`test_h_s2_08_tier2_pagination_contradictions.py`):**
  - *Regression Control:* On a terminal Page 1 (`has_more = False`) with `reg_height = 4, at_height = 2`, `verify_tier2_name_history_page` cleanly refuses `NAME_HISTORY_UNAVAILABLE`.
  - *Confirmed Badge I Deadlock (Control A):* On a schema-valid Page 1 with `has_more = True`, `reg_height = 4`, `at_height = 2`, and `next_cursor.entries_seen = 1` (the minimum allowed by Draft 2020-12 `NameHistoryCursor.entries_seen` `minimum: 1`!), L17221 sets `post_at_h = True` so L17360 leaves `entries_seen = 0`, and L17478 fails `1 != 0` -> returns **`TICKET_PROOF_INVALID`** instead of **`NAME_HISTORY_UNAVAILABLE`**! Meanwhile setting `entries_seen = 0` is rejected by Draft 2020-12 schema validation (`0 is less than the minimum of 1`)!
  - *Secondary Contradictions:* (B) L17423 returns `ADMIT(stopped_at_h_seg = h_seg)` even when `has_more == True` (skipping `page.next_cursor` and returning `custody_broken: True` vs terminal `at_height_cb: False`), contradicting `PROFILE-artifact-v1.md §3` L70 (*"On terminal pages (`has_more == false`), evaluate any `stopped_at_h_seg` return..."*); (C) L16950–16951 initializes unseeded regtest `pinned_epoch_start_time = genesis.nTime`, undocumented in `PROFILE-artifact-v1.md §3` L58 (Badge II sub-item).
- **Minimal Fix:** Fail eagerly with `NAME_HISTORY_UNAVAILABLE` on Page 1 immediately upon confirming `at_height < reg_h_t2` (before `next_cursor` comparison), unify L70 & L71(iv) on mid-pagination `has_more == true` `stop-at-h_seg` (and return `at_height_cb` consistently), and document `pinned_epoch_start_time = headers[0].nTime` for unseeded regtest chains in `PROFILE-artifact-v1.md §3` L58.

---

#### `H-S2-09` — **Badge I** *(C)* / **II** *(A,B)* | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_09_profile_w_prevout_fallback.py` (`--expect-gap` exit `0`, plain exit `1`)
**Witness Profile `W` `prevout_script_pubkey_hex` Fallback Admits Phantom `prev_vout` & `absent_txids` Parents (+ Cold-Observer Spec Wording Gaps on Withheld `0x0c` & Over-Cap `B_1`)**

- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md` §5.1 (`SL-LDGR-009`, L206) & §2.2 (L68); `conformance/schemas/chainview.schema.json#/$defs/ChainViewInput/properties/prevout_script_pubkey_hex` (L188); `CONFORMANCE.md` §3 (L53).
- **Code Citations:**
  - `tools/seallink_verifier.py` `_tx_satisfies_witness_w` (L3615–3623): falls back to `inp["prevout_script_pubkey_hex"]` whenever `chain.get_output(prev_txid, prev_vout)` returns `None`, without checking `chain.get_tx(prev_txid) is not None` or `chain.is_txid_known_absent(prev_txid)`.
  - `tools/nc_rpc_adapter.py` `_continuation_vouts_for_spender` (L1901–1904) & `_iter_step4b_candidates` (L2623): ALREADY defends Controls A & B in code (scanning all outputs matching `policies_by_spk` and slicing `updates[:16384]`), leaving Controls A & B as Badge II spec-wording gaps in `SPEC-02 §2.2` L68 / `CONFORMANCE.md` §3 L53.
- **Live Execution Proof (`test_h_s2_09_profile_w_prevout_fallback.py`):**
  - *Regression Control:* Unmaterialized funding parent resolves cleanly via `prevout_script_pubkey_hex` (`status='unspent', err=None`); materialized parent with mismatching `outputs["0"]` script refuses `CHAIN_TX_CONSTRUCTION`.
  - *Confirmed Badge I (Phantom `prev_vout`):* Parent `tx_parent` IS materialized in `chain.txs` with `outputs = {"1": ...}` (no output `"0"`!), yet `evaluate_seal` falls back to `prevout_script_pubkey_hex` and returns **`status='unspent', err=None`** instead of `CHAIN_TX_CONSTRUCTION`!
  - *Confirmed Badge I (`absent_txids`):* Parent `tx_parent` is positively proven absent in `chain.absent_txids` (`txindex = true`), yet `evaluate_seal` falls back to `prevout_script_pubkey_hex` and returns **`status='unspent', err=None`** instead of `CHAIN_TX_CONSTRUCTION`!
- **Minimal Fix:** In `_tx_satisfies_witness_w` (L3615–3623) and `SPEC-02 §5.1` L206: forbid fallback to `input.prevout_script_pubkey_hex` whenever `chain.get_tx(prev_txid) is not None` OR `chain.is_txid_known_absent(prev_txid)` (`CHAIN_TX_CONSTRUCTION`); also update `SPEC-02 §2.2` L68 to state all-vout `policies_by_spk` continuation matching (not only "frameless `vout 0`") and `updates[:16384]` prefix slicing (not blanket "over-cap bindings").

---

#### `H-X-06` — **Badge I** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_x_06_runner_contract_abi_omissions.py` (`--expect-gap` exit `0`, plain exit `1`)
**Closed `schemas/runner-contract.schema.json` & `verify_cert_entry_proof` ABI Omissions Block Own-Host `cert_entry_proof`, `ExecutorCfg.host_id`, and `contract_assents.operator_min_depth`**

- **Normative Citations:** `schemas/runner-contract.schema.json#/$defs/ExecutorCfg` & `#/$defs/SecurityCase` (`cert_entry_proof`, `contract_assents`); `spec/SPEC-03-identity-and-custody.md` §3.1 (L102); `spec/SPEC-05-contracts-and-credentials.md` §2.2(1) (L43).
- **Code Citations:** `tools/seallink_verifier.py` `verify_cert_entry_proof` (L18271–18348) & `verify_statement` (L18477–18488); `tools/build_security_suite.py` `cert_entry_proof` dispatch (L936–955) & `contract_assents` dispatch (L501–521).
- **Live Execution Proof (`test_h_x_06_runner_contract_abi_omissions.py`):**
  - *Regression Control:* Direct `verify_statement(..., local_host_id="host-a")` ADMITS the valid certified `config-section` statement, and `SecurityCase(runner="statement")` with `local_host_id` & `SecurityCase(runner="assent")` with `operator_min_depth: 6` validate cleanly against `runner-contract.schema.json`.
  - *Confirmed Badge I ABI Contradiction:*
    1. `Tier1Verifier.verify_cert_entry_proof` lacks `local_host_id` / `expected_host_id` / `pending_override` parameters entirely; passing any Draft 2020-12 schema-valid `ExecutorCfg` (`{"name": "id/alice"}`) refuses **`DEVICE_UNAUTHORIZED`**, while passing schema-INVALID `ExecutorCfg` (`{"host_id": "host-a", "name": "id/alice"}`) makes `verify_cert_entry_proof` return **`ADMIT`**!
    2. `build_security_suite.py` L940–954 additionally drops `executor_cfg`, `expected_rp_id`, and `expected_hosts` when calling `verify_cert_entry_proof`.
    3. `schemas/runner-contract.schema.json` rejects `ExecutorCfg.host_id`, `cert_entry_proof.inputs.local_host_id`, and `contract_assents.inputs.operator_min_depth` (`Additional properties are not allowed`).
- **Minimal Fix:** Add `host_id` to `ExecutorCfg`, add `local_host_id` / `expected_host_id` / `pending_override` / `trusted_origin_issuer_pins` / `allow_localhost_fido2` to `cert_entry_proof.inputs` and `Tier1Verifier.verify_cert_entry_proof` (and forward them + `executor_cfg`/`expected_rp_id`/`expected_hosts` in `build_security_suite.py`), and add `operator_min_depth` to `contract_assents.inputs`.

---

#### `H-S3-02` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_02_p2pkh_uncompressed_key_reuse.py`
- **Code Proof (`tools/seallink_verifier.py:6647-6674`):**
  - `_extract_unspent_pkh20` extracts `<h20>` from both `0014<h20>` (`P2WPKH`) and `76a914<h20>88ac` (legacy `P2PKH`).
  - `_pks_disjoint_from_h20s` (L6672) tests ONLY `sl.hash160(b"\x02" + xb) in h20s or sl.hash160(b"\x03" + xb) in h20s` — completely omitting uncompressed 65-byte SEC1 keys `04||x||y_even` and `04||x||y_odd`, both of which are consensus-valid spends of legacy `P2PKH` in Namecoin `nc28.0`.
- **Execution Proof:** Negative control (pre-trigger `B_1` locked to compressed `P2PKH(HASH160(02||x))`) refuses `GUARDIAN_TRANSFER_PENDING`; Positive control (pre-trigger `B_1` locked to uncompressed `P2PKH(HASH160(04||x||y))` of the exact same private key `d`, followed by Path-2 `0x0c` onto `B_2` `P2WPKH(02||x)`) **wrongly admits `capacity='autonomous', err=None`**!
- **Recommended Fix:** In both `SPEC-04 §5.1` L193 Rule (1) and `_pks_disjoint_from_h20s` (`tools/seallink_verifier.py:6661-6674`), lift `x` onto secp256k1 (`y = sqrt(x^3 + 7 mod p)`) and check `HASH160(04||x||y)` and `HASH160(04||x||(p-y))` against legacy `P2PKH` `<h20>` hashes as well (only 5 lines of code).

---

#### `H-S3-11` — **Badge I** *(Sub-1 I; Subs 2-4 II)* | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_11_0x0c_prematurity_target_defects.py`
- **Sub-item 1 (Badge I — Confirmed Live, `tools/seallink_verifier.py:8240-8321` & `SPEC-04 §6(2)` L209):**
  - `_promote_pending_rec` validates ONLY `cand_upds[0]` (`cfu0`) and expiry at L8319 — it completely ignores `cand_upds_promo[1:]` inside `(h_firstupdate, h_promo]`.
  - When `0x0c` target `B_2` confirms a clean `FIRSTUPDATE` (`link.origin == oid`) and then writes a conflicting alien `link.origin != oid` (or suffers a custody break / `unsupported_script` / `0x15..0x1f`) inside `(h_firstupdate, h_promo]`, `_promote_pending_rec` **unconditionally promotes tainted `B_2` (permanently superseding healthy `B_1`!)**, then fails post-loop `ORIGIN_BINDING_INVALID` instead of aborting `aborted_rec_invalid` to preserve `B_1`!
  - **Execution Proof:** Negative control (clean `B_2`) promotes `id/b2`; Positive control (alien `link.origin` at `h = 748650 ∈ (748500, 748744]`) supersedes `id/b1` and fails `ORIGIN_BINDING_INVALID` instead of aborting `aborted_rec_invalid` preserving `id/b1`!
- **Sub-items 2–4 (Badge II — Defended in Code):**
  - Sub-2 (`B_k.owner_policy` matching height): `tools/seallink_verifier.py:8368-8370, 9485` cleanly matches `B_k.owner_policy` against `updates[0].owner_policy` while advancing `effective_binding.owner_policy` post-loop (`9587-9605, 10394-10409`).
  - Sub-3 (Path-2 pre-`h_promo` re-transfer to `P_guard`): `_check_emancipation_handover:6726-6738` checks `latest_owner` (`updates[-1]`) against `forbidden_pks`.
  - Sub-4 (Path-2 `establishing_u_idx` barrier): `_check_emancipation_handover:6785`, `_promote_pending_rec:8420`, Phase 1 `9153`, and Phase 4 `9370-9392` DO record and enforce `emancipation_txid` on Path-2.
- **Recommended Fix:** Inspect `cand_upds_promo[1:]` in `_promote_pending_rec` (aborting `aborted_rec_invalid` on pre-maturity custody break / alien `link.origin` / invalid value / `unsupported_script`, and failing closed `ORIGIN_STATUS_INCOMPLETE` on `0x15..0x1f` / unavailable), and document Sub-items 1–4 explicitly in `SPEC-04 §5.1`, `§6(2)`, and `§6.1(3)`.

---

#### `H-S3-12` — **Badge I** *(Sub-5 I; Subs 1-4 II)* | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_12_depth_mempool_profile_w_codes.py`
- **Sub-item 5 (Badge I — Confirmed Live):**
  - `SPEC-02 §5.1` L206 normatively mandates: *"Failure of Witness Profile `W` on any `SLNK` action (`0x01..0x0f`, `0x12`, `0x13`, `0x14`) MUST refuse **`CHAIN_TX_CONSTRUCTION`**."*
  - While `origin_anchor_txid` (`0x09`, `L7235`) and `binding_seal` (`0x0c`, `L7359`) return `CHAIN_TX_CONSTRUCTION`, **`status_seal` `0x09` spends (`L7480`) and `roster_seal` `0x0f` spends (`L10257`) return `ORIGIN_STATUS_INCOMPLETE`**, and `0x12`/`0x0d`/`0x0e` (`L9801`, `L10051`) transition the slot to `contested_burned`!
  - **Execution Proof:** Negative control (sighash `0x81` on `origin_anchor_txid` `0x09`) returns `CHAIN_TX_CONSTRUCTION`; Positive control (sighash `0x81` on `status_seal` `0x09` `seallink-end/1`) returns `ORIGIN_STATUS_INCOMPLETE`!
- **Sub-items 1–4 (Badge II — Defended in Code, Missing in `SPEC-04`):**
  - Mempool `status_seal` spend (`L7467-7470`) -> `ORIGIN_STATUS_INCOMPLETE` (zero premature `SUBJECT_ENDED`); shallow confirmed `status_seal` (`L7483`), deferred `0x0f` (`L10303-10304`), State-4 `u_self` (`L8415-8416, L9148-9149`), `origin_anchor_txid` (`L7237-7238`), and `binding_seal` (`L7341-7342`) all deterministically return `CHAIN_DEPTH_INSUFFICIENT`; State-3 locked-out `0x10` (`L8102`) runs before `L8163` (`CHAIN_DEPTH_INSUFFICIENT`). `SPEC-04` omits all of these refusal codes and leaves a table hole at `§2.1(6)` L49–L54.
- **Recommended Fix:** Return `CHAIN_TX_CONSTRUCTION` on Profile `W` failures of `status_seal` (`0x09`, L7480) and `roster_seal` (`0x0f`, L10257) — or explicitly carve out `ORIGIN_STATUS_INCOMPLETE` / `contested_burned` in `SPEC-02 §5.1` L206 — and fill every `SPEC-04` depth/mempool refusal code table cell deterministically.

---

#### `H-S3-13` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_13_guardian_active_policy_schema_split.py`
- **Code & Schema Proof:**
  1. **Schema & Wire Bypass (`schemas/guardian.schema.json:134-143` & `tools/seallink_verifier.py:3010-3016`):**
     - `schemas/guardian.schema.json` constrains `active_policy` ONLY inside `if template == "either_of_2"` checking `keys.a: CompressedPubkey66`, and `_check_wire_semantics_pre_key` (`L3013`) mirrors the exact same bug.
     - Consequently, BOTH Draft 2020-12 schema validation AND standalone `verify_wire_bytes` **ADMIT**: (a) `active_policy = {"kind": "key", "pk": "..."}` (not `either_of_2` at all!), AND (b) `either_of_2(disposer_single_pk, m_of_n_guardian_seal_pk)` where `disposer_pk` occupies `keys.a` (only caught later in `trace_slot:9891-9894` as `contested_burned`).
  2. **Internal Compiled-SPK vs Template-Identity Split:**
     - `tools/seallink_ref.py:3873-3912` (`check_guardian_policy_consistency`) and `tools/seallink_verifier.py:3192-3199` (`recovery_seal`) check **compiled SPK equality**, **ACCEPTING `{"kind": "multisig", "m": 2, "pks": [d, a]}`** (contradicting `schemas/origin.schema.json` L76 & `schemas/guardian.schema.json` L144/L196 *"MUST be `both_of_2`"*).
     - Meanwhile `tools/seallink_verifier.py:9885, 9989` check strict `ap_pol.get("template") != "either_of_2"`, **REJECTING `{"kind": "multisig", "m": 1, "pks": [d, g]}`** (contradicting `SPEC-04 §3.2(3)` L94 *"MUST compile to `either_of_2`"*).
- **Execution Proof:** Negative control (`both_of_2` / `either_of_2` with both sides `m-of-n`) fails `WIRE_MEMBER`; Positive control (`active_policy.kind == "key"`) passes BOTH Draft 2020-12 schema (`errs=[]`) AND `verify_wire_bytes` (`ok=True`), and `check_guardian_policy_consistency` accepts `2-of-2 multisig` for `both_of_2` (`ok_2of2=True`).
- **Recommended Fix:** Require `active_policy.kind == "branch"` and `template == "either_of_2"` directly in `schemas/guardian.schema.json` + `_check_wire_semantics_pre_key`, and standardize compiled-SPK vs strict template identity uniformly across `SPEC-01`, `SPEC-04`, `schemas/`, `seallink_ref.py`, and `seallink_verifier.py`.

---

#### `H-S3-14` — **Badge I** *(Sub-4 I `tier-3`; Subs 1-3 II `tier-2`)* | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_14_authority_pin_and_late_0x09.py`
- **Sub-item 4 (Badge I `tier-3` — Confirmed Live, `tools/seallink_verifier.py:7224-7238, 7405, 7475`):**
  - When `origin/1` is anchored at `h_1 = 748200` and terminally ended by `seallink-end/1` at `h_end = 748210` (prior to `B_1` registration at `h_fu = 748300`), an observer broadcasts a duplicate `0x09` anchor `tx_2` at `h_2 = 748250 ∈ (h_end, h_fu)` and submits `origin_anchor_txid = tx_2`.
  - Line 7475 (`if h_spend < h_origin: break`) skips `seallink-end/1` completely and flips terminal **`SUBJECT_ENDED`** (with durable `origin` closure `j.pos == 1`) into retryable **`ORIGIN_STATUS_INCOMPLETE`** (`j.pos == 0`, zero closure persisted)!
- **Sub-items 1–3 (Badge II `tier-2` — Defended in Code, Contradicted/Omitted in `SPEC-04`):**
  - Authority matching (`7491, 7530, 9731, 9838, 9943, 10271`) uses `_same_actor_reg` (`(name, registration)` only, matching `§2.1(6)` L43 while contradicting Table L52–L53 & `§3.4(2)` L121 *"exact authority `NamePin`"*).
  - Guardian-less `person`/`agent` `capacity/1` (`7524`) properly checks `"guardian_policy" in op` (while `§4` Table L170 narrowly names `organization`).
  - `0x0d` `revision`/`slot` (`9938-9939`) checks both `gp_rec["slot"] != slot_num` and `gp_rec["revision"] != roster_ctx["revision"]` (while `§3.4(2)` L121 omits stating it).

---

#### `H-S3-15` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

*(Scoped per canonical `HYPOTHESES.md` strictly to sub-item (1); sub-item (2) foreign-executor Step-7b merged into `H-S5-06`.)*
- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_15_ward_subject_ended_no_closure.py`
- **Code & Prose Proof (`tools/seallink_verifier.py:10894, 18052, 18536, 20794` vs `20866`; `SPEC-04 §3.3(4)` L104; `registry/refusal-codes.json`):**
  - All 4 ward-envelope entrypoints (`verify_assent:10894`, `verify_termination:18052`, `verify_statement:18536`, `admit_and_reserve:20794`) run Pass 1 `verify_origin_and_status(..., journal=None)` and return immediately on `oerr == "SUBJECT_ENDED"`.
  - **Good (forged horn defended):** Forged ward requests against an ended origin write `0` closures (`j.pos == 0`).
  - **Badge I Bug (authentic horn broken):** Even a **100% authentic ward request signed by valid active guardian quorum** against a confirmed `seallink-end/1` returns `REFUSE SUBJECT_ENDED` with **`j.pos == 0` (ZERO durable `origin` `SUBJECT_ENDED` closure persisted)**! This directly violates `registry/refusal-codes.json` (`SUBJECT_ENDED.creates_closure == true`), contradicts `SPEC-06 §6(1)` L203, is asymmetric with autonomous grants (`admit_and_reserve:20866`), and allows a subsequent reorg dropping `seallink-end/1` to resurrect the ended ward!
- **Execution Proof:** Live ward statement `ADMIT`s; forged ward statement on ended origin refuses `SUBJECT_ENDED` with `j.pos == 0`; authentic guardian-signed ward statement on ended origin ALSO returns `SUBJECT_ENDED` with **`j.pos == 0` and `closure = None`**!
- **Recommended Fix:** On `SUBJECT_ENDED` from `verify_origin_and_status(..., journal=None)` on ward envelopes, evaluate pre-end guardian state (e.g. `at_height = h_end - 1` or pre-end roster/slots) to cryptographically authenticate `guardian_approvals[]`, and upon valid guardian authentication persist the durable `origin` `SUBJECT_ENDED` closure (matching `SPEC-04 §3.3(4)`'s two-pass write-through pattern for halted slots and `NAME_ROLE_CHANGED`).

---

#### `H-X-05` — **Badge I** *(Probe B I; Probe A II)* | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_x_05_rebound_autonomous_contract_lockout.py`
- **Probe B (Badge I — Confirmed Live, `tools/seallink_verifier.py:18133-18247, 19019-19027, 20423-20430`):**
  - When an autonomous origin-certified actor (`id/alice`, `B_1`, `link.grant = G_1`) concludes a contract `C` (`party.name_pin = B_1, signing_policy = G_1`; `schemas/contract.schema.json` forbids `ward_origin_id` on autonomous parties) and later executes a lawful `0x13 VOLUNTARY_REBIND` (`id/alice -> id/alice2`, `B_2`, `link.grant = G_2`):
    - `B_1` is cleared to `"{}"` and permanently refuses `ORIGIN_BINDING_INVALID` on live resolution.
    - `verify_termination` (`18133-18194`) checks only `party.signing_policy`, `party.name_pin` (`B_1`), and `ward_origin_id` — NEVER resolving `B_1`'s `origin_bundle` to live `effective_binding` `B_2`! Result: **`REFUSE WIRE_SIGNATURE`** (or `ORIGIN_BINDING_INVALID` at `18247` if signing with `G_1`).
    - `_party_matches_actor` (`19019-19027`) + `_verify_contract_and_framework` (`20423-20430`) likewise compare only `_name_pin_equal(party["name_pin"], actor_pin)` -> **`REFUSE CONTRACT_TERMS_MISMATCH`** on grants issued by or to `B_2` under `C`!
  - **Execution Proof:** Negative control (in-place `G_1 -> G_2` rotation on `B_1`) `ADMIT`s `verify_termination`; Positive control (lawful `0x13` `id/alice -> id/alice2` verified active via `verify_origin_and_status`) fails `verify_termination` with **`REFUSE WIRE_SIGNATURE`**!
- **Probe A (Badge II — Defended in Code, Contradicted in `SPEC-05 §2.1(1)` L29):**
  - Emancipated ward contract grants & terminations ARE supported in `tools/seallink_verifier.py:18159-18220, 19017, 19025, 20408-20424` (matching `SPEC-04 §6.1(4)` L265 while contradicting `SPEC-05 §2.1(1)` L29).
- **Recommended Fix:** Extend `SPEC-05 §2.1(1)`, `§2.3(3)`, `verify_termination`, and `_verify_contract_and_framework` / `_party_matches_actor` so an autonomous origin-certified party whose `party.name_pin` (`B_1`) underwent verified `0x13` (or `0x0c`) rebind to live `effective_binding` (`B_2`) matches via verified `origin_bundle` (`B_1` in `origin_id`'s historical binding chain -> live `effective_binding = B_2`), and align `SPEC-05 §2.1(1)` L29 with `SPEC-04 §6.1(4)` L265 for emancipated wards.

---

#### `R2-S3-01` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

> **Adversarial Tier Calibration (`tier-1 -> tier-2`):** Proposed as `tier-1` by `sec3-origin` and calibrated to **`tier-2`** by `@verifier` (accepted in board `#25`) because `tools/nc_rpc_adapter.py:1808` populates `NameUpdate.block_time` on standard live RPC snapshots when `getblockheader.mediantime` is present. The live Badge I bug triggers directly on Draft 2020-12 schema-valid `ChainViewSnapshot` inputs omitting optional `NameUpdate.block_time`, revoking State-4 autonomy at live tip and retroactively at historical `at_height < h_attack`.

- **Title:** Hostile Former Guardian on Abandoned `B_1` (or Childhood `B_2`) Permanently Revokes Emancipated Adult's State-4 Autonomy (Even Retroactively at Historical `at_height`)
- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s3_01_post_emanc_b1_update_revokes_state4.py`
- **Exact Code Lines:** `tools/seallink_verifier.py:7676-7684` (initial `B_1`) and `8339-8351` (childhood `0x0c` `B_2`).
- **Root Cause:**
  ```python
  for bu in b_nrec.get("updates", []):
      bh_u = bu.get("confirmed_height")
      if bh_u is None:
          continue
      before_cap = cap_confirmed_height is None or bh_u < cap_confirmed_height
      bu_bt = bu.get("block_time")
      before_maj = opened_majority is None or bu_bt is None or int(bu_bt) < opened_majority
      if before_cap and before_maj:
          _record_pre_trigger_policy(bu.get("owner_policy"), raw_out_hex=bu.get("output_script_hex"))
  ```
  Two compounding bugs:
  1. **Missing `_block_time_at(bh_u)` fallback:** `conformance/schemas/chainview.schema.json` makes `NameUpdate.block_time` optional and treats top-level `ChainView.block_times[str(h)]` as the canonical BIP-113 `MTP(11)` map (used everywhere else via `_block_time_at`). When `NameUpdate.block_time` is omitted on a post-emancipation update on abandoned `B_1`, `bu_bt` is `None` -> `before_maj = True` -> `P_adult` is swept into `pre_trigger_pks`! A former guardian who still owns abandoned `B_1` simply transfers `B_1` to the emancipated adult's public on-chain `P_adult` -> **permanently revoking State-4 autonomy back into `GUARDIAN_TRANSFER_PENDING`!**
  2. **Missing `bh_u <= eval_h` filter:** On historical `at_height = 749100 < h_attack = 749500`, future updates on `B_1` (`bh_u > eval_h`) are STILL swept into `pre_trigger_pks`, **retroactively invalidating historical emancipated-adult contracts and assents!**
- **Execution Proof:** Negative control (duplicating `block_time` onto `NameUpdate`) returns `ADMIT autonomous` at both live tip and `at_height = 749100`; Positive control (valid `ChainView` with `block_times["749500"] >> T` and optional `NameUpdate.block_time` omitted) fails **BOTH** live tip AND historical `at_height = 749100` with **`GUARDIAN_TRANSFER_PENDING`**!
- **Recommended Fix:** On both L7676–7684 and L8339–8351: (a) enforce `if bh_u > eval_h: continue`; (b) resolve `bu_bt = bu.get("block_time") if bu.get("block_time") is not None else _block_time_at(int(bh_u))` (moving `_block_time_at` above L7676).

---

#### `R2-S3-02` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

- **Title:** Same-Block Pre-`0x13` `0x10(cand_id)` (`u_idx_10 < u_idx_13`) Retroactively Cancels Child `0x13`
- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s3_02_same_block_pre_0x13_0x10_cancel.py`
- **Exact Code Lines:** `tools/seallink_verifier.py:8819-8841` (`_apply_0x10_cancel_reb`) & `9436-9439` (Phase 4b).
- **Root Cause:** Unlike `_apply_0x10_cancel_rec` (`L8785-8802`), `_apply_0x10_cancel_reb` calls `_check_0x10_at_h` on `B_1` with **`min_u_idx_at_h = None`**. Because `cand_id = object_id(B_2)` is deterministic prior to broadcasting `0x13`, when `B_1` confirms `u_2` (`0x10(cand_id)`) followed in the SAME block `H` by `u_3` (spending `u_2`!, carrying `0x13(cand_id)`), Phase 4b lets earlier `u_2` (`u_idx = 2 < idx13 = 3`) cancel its own consensus child `u_3` and increment `rebind_attempts_on_active`!
- **Execution Proof:** Negative control (`0x10` at `H - 1 = 748999`) promotes `id/b2`; Positive control (`0x10` at `H = 749000, u_idx = 2` before `0x13` at `H = 749000, u_idx = 3`) records `cancelled_restored` and stays on `id/b1`!
- **Recommended Fix:** Store `u_idx_start = idx13` on `pending_reb` and pass `min_u_idx_at_h=(pending_reb["u_idx_start"] + 1 if h_q == pending_reb["h_start"] else None)` into `_check_0x10_at_h` for `B_1` inside `_apply_0x10_cancel_reb`.

---

#### `R2-S3-03` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

- **Title:** `_promote_pending_rec` Omits `_NAME_STR_RE` Validation on Unindexed `chain.txs` `target_reg` (Bricking `B_1` Instead of `aborted_rec_invalid`)
- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s3_03_0x0c_unindexed_non_namestr_bricks.py`
- **Exact Code Lines:** `tools/seallink_verifier.py:8224-8229` (compare with `8189` and `_validate_0x13_onchain:8544-8548`).
- **Root Cause:** `_promote_pending_rec` checks `_NAME_STR_RE.fullmatch(rec_name)` ONLY when `rec_name is not None` (`L8189`). When `target_reg` is materialized strictly in `chain.txs` (not in `chain.names`), L8225 runs `parsed_rc_txo["name_bytes"].decode("utf-8")` WITHOUT `_NAME_STR_RE.fullmatch(...)` and falls through to L8229 `return "ORIGIN_STATUS_INCOMPLETE"` — violating `SPEC-04 §6(2)` L209–L210 (`D27-FIX-05 / SBUG-012`) and bricking healthy `B_1`!
- **Execution Proof:** Negative control (`b"\xff\xfe"` non-UTF-8) cleanly aborts `aborted_rec_invalid` preserving `id/b1`; Positive control (`b"id/BAD_UPPER"` valid UTF-8, invalid `NameStr`) fails closed `ORIGIN_STATUS_INCOMPLETE`!
- **Recommended Fix:** Add `if not _NAME_STR_RE.fullmatch(dec_rc_nm): _abort_rec_invalid(); return None` immediately after `.decode("utf-8")` at `tools/seallink_verifier.py:8225` (matching `_validate_0x13_onchain:8547`).

---

#### `R2-S3-04` — **Badge I** | Tier: `tier-2` | Sector: Sec 3

- **Title:** Off-by-One `pending_reb` Maturity Over-Cap Check (`H` vs `H - 1`) Allows Post-Window Update at Maturity Block `H` to Retroactively Abort Valid `0x13`
- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s3_04_0x13_maturity_h_overcap_off_by_one.py`
- **Exact Code Lines:** `tools/seallink_verifier.py:9207` (compare with `L8970` `win_end_r = min(pending_reb["deadline"] - 1, eval_h)` and `SPEC-04 §6(2)` L213 *"if proposing `B_1` exceeds `16,384` updates before maturity"*).
- **Root Cause:** `B_1`'s `0x10` cancellation window is `[h_13, H - 1]` (strictly `< deadline = H`). Checking `_binding_history_over_cap(nrec_b1_mat, H)` inclusive of maturity height `H` causes a post-window `#(max_history_steps + 1)` update landing on `B_1` at exact maturity block `H` to retroactively abort `pending_reb` as `aborted_b2_invalid` (and then brick `B_1` as `ORIGIN_STATUS_INCOMPLETE` over cap!) even though `B_1` had zero veto silencing throughout `[h_13, H - 1]`.
- **Execution Proof:** With `max_history_steps = 5` and 5 updates on `B_1` through `H - 1 = 749143`: Negative control (6th update at `H + 1 = 749145`) promotes `id/b2`; Positive control (6th update at exact maturity `H = 749144`) aborts `pending_reb` and returns `ORIGIN_STATUS_INCOMPLETE`!
- **Recommended Fix:** Change `self._binding_history_over_cap(nrec_b1_mat, H)` to `self._binding_history_over_cap(nrec_b1_mat, H - 1)` at `tools/seallink_verifier.py:9207` and align `SPEC-04 §6.1(2)` L248 (*"through `h_13 + delay_blocks - 1`"* matching `§6(2)` L213 *"before maturity"*).

---

#### `H-S4-08` — **Badge I** *(+ II verdict)* | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_08_termination_mempool_depth_inversion.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** *(mempool `0x08` inversion)* + **Badge II** *(`verify_verdict` spec omissions)* | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - `SPEC-05 §2.3(3)` L80 & `seallink_verifier.py` `verify_termination` L18024 + L18034: `if stx_h is not None and (chain.tip_height - stx_h + 1) < self.operator_min_depth: return "CHAIN_DEPTH_INSUFFICIENT"`. Under `operator_min_depth = 6`, a 0-conf mempool `0x08` spend (`stx_h is None`, `in_mempool == True`) returns **`ADMIT`**, then the exact same tx at 1..5 confirmations returns **`REFUSE(CHAIN_DEPTH_INSUFFICIENT)`**, then at 6 confirmations returns **`ADMIT`** again!
  - Also verified: `verify_termination` does not enforce `operator_min_depth` on `contract.seal` (`c_h`, L18012) and writes zero `contract` closures. Meanwhile, `verify_verdict` (L17804, L17834, L17840) DOES enforce `journal.check_continuity()` and `prev_verdict.{network, genesis, rules_sha256}` in code even though `SPEC-05 §3(1)` L92 omits them (Badge II sub-item).
- **Observed Result (`test_h_s4_08_termination_mempool_depth_inversion.py`):**
  - Regression controls: depth 6 confirmed -> `ADMIT`; depth 1 confirmed -> `REFUSE(CHAIN_DEPTH_INSUFFICIENT)`.
  - Demonstration gap: 0-conf mempool -> **`ADMIT`** while 1-conf confirmed -> **`REFUSE(CHAIN_DEPTH_INSUFFICIENT)`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Make `0x08` termination depth monotonic: either (a) treat `0x08` as an immediate revocation signal (monotonically admitted at `0+` confs with `in_mempool == True` OR `confirmed_height` active, never refusing `CHAIN_DEPTH_INSUFFICIENT` on confirmed spends), OR (b) require `depth >= operator_min_depth` uniformly (refusing 0-conf mempool with `CHAIN_DEPTH_INSUFFICIENT`). Also document `journal.check_continuity()` and `prev_verdict.{network, genesis, rules_sha256}` in `SPEC-05 §3(1)`.

---

#### `H-S4-09` — **Badge I** *(+ II DoS)* | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_09_dormant_pin_bricking_and_subset_dos.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** *(manifest-free dormant `{"p": H}` bricking)* + **Badge II** *(spec-only `2^32` subset-enumeration DoS)* | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - `seallink_verifier.py` `_check_neutral_policy_disjoint_from_parties` L17708–17722 unconditionally requires `self.resolve_manifest(pin["name"], nrec_a, manifests or {}, ...)` whenever `link.grant` is dormant `{"p": H}` — NEVER checking whether `contract.parties[].signing_policy` ALREADY reveals the exact cleartext preimage matching `H`! Because `schemas/name-value.schema.json` allows dormant `{"p": H}` without publishing a manifest `m`, EVERY manifest-free dormant-pin autonomous party is bricked (`WIRE_SIGNATURE`) on all moderated/arbitrated contracts (`verify_contract_assents`, `verify_verdict`, `verify_termination`).
  - Conversely, `SPEC-05 §2.3(3)` L76 literally mandates testing `H == SHA256(JCS({"m": k, "pks": sorted(S)}))` for every `1 <= k <= len(cand_pol.pks)` and every non-empty `S <= cand_pol.pks` (`32 * (2^32 - 1) = 137 billion` hashes on a valid 32-key `arbiter_signing_policy`), which `tools/` omits (Badge II clean-room DoS divergence).
- **Observed Result (`test_h_s4_09_dormant_pin_bricking_and_subset_dos.py`):**
  - Regression control: same dormant `{"p": H}` party with manifest published & passed -> `ADMIT`.
  - Demonstration gap: valid manifest-free dormant `{"p": H}` party whose exact preimage is already disclosed in `contract.parties[0].signing_policy` (disjoint from `moderator_key`) -> **`REFUSE(WIRE_SIGNATURE)`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Accept `party.signing_policy` (when `SHA256(JCS(normalize(party.signing_policy))) == H`) as a valid cleartext preimage of dormant `{"p": H}` alongside `manifest.role_policies.grant`, and remove the unbounded `2^32` subset-enumeration mandate from `SPEC-05 §2.3(3)` L76 (since cleartext preimage disclosure already makes disjointness exact in $O(|pks|)$!).

---

#### `H-S4-10` — **Badge I** *(+ II anchor_target)* | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_10_sp_cands_rollback_and_anchor_target.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** *(`sp_cands` bug breaking `0x0b` rollback & `is_head=False` TEA proofs)* + **Badge II** *(`anchor_target_cp` omission)* | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - **Gap A (Badge I — `verify_log_checkpoint` L14050–14065):** `sp_cands` gates `TEA` on `p["seq"] > int(trusted_epoch_anchor["seq"])` (L14055), yet L14062 unconditionally appends `(ex_max_seq_sp, ex_state_id, ex_cr_sp)` WITHOUT checking `p["seq"] > ex_max_seq_sp`! Whenever `journal.log_heads[L_0]` has `max_seq = 4`, non-terminal `TEA` is at `seq = 1`, and a presenter verifies `cp_seq3` (`TEA.seq < 3 < 4`) with valid TEA `head_inclusion_proof` — BOTH on **`0x0b(log_seal)` freeze rollback (`is_head = True`, `allow_freeze_rollback = True`)** AND on **historical `is_head = False`** verification — `max(sp_cands)` picks `4 > 3` and refuses **`CHAIN_FRAME_INVALID`**!
  - **Gap B (Badge II — `SPEC-05 §6(1)` L162 vs `_verify_log_tracked_item_impl` L15871–15890):** `SPEC-05 §6(1)` L162 defines `anchor_target_cp` only as `head_checkpoint` (same epoch) or `anchor` (terminal predecessor), omitting the case where `anchor` is a **non-terminal** predecessor in `L_0` and `head_checkpoint` is in `L_1` (where `tools/` L15873–15874 sets `anchor_target_cp = pred_cps_map[L_0]`, i.e., `L_0_term`).
- **Observed Result (`test_h_s4_10_sp_cands_rollback_and_anchor_target.py`):**
  - Regression controls: cold `cp_seq3` with valid TEA `head_inclusion_proof` -> `ADMIT`; warm `0x0b` rollback omitting `head_inclusion_proof` -> `ADMIT` (ratchets to `max_seq = 3`).
  - Demonstration gap: warm `0x0b` rollback (`is_head = True`) AND historical `is_head = False` on `cp_seq3` with valid TEA `head_inclusion_proof` -> BOTH **`REFUSE(CHAIN_FRAME_INVALID)`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Gate `prev_head` entry into `sp_cands` on `p["seq"] > ex_max_seq_sp` (and `not allow_freeze_rollback` on `0x0b` freeze rollbacks) in both `SPEC-05 §6(2)` L202 and `seallink_verifier.py` L14062; explicitly add *"or the authenticated terminal checkpoint `pred_cps_map[anchor.log_id]` when `anchor` is a non-terminal predecessor"* to `SPEC-05 §6(1)` L162.

---

#### `H-S4-12` — **Badge I** | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_12_assent_key_only_preauth_and_party_name.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - In `seallink_verifier.py` `verify_assent` L10972–11030:
    1. For a `name_pin` autonomous party, L11007 checks `if not ok_s: return WIRE_SIGNATURE` BEFORE L11025 `_check_anchored_assent()`. For a **key-only** autonomous party (`"name_pin" not in party`), L10972 is skipped, so L11025 runs `_check_anchored_assent()` **BEFORE** L11028 (`if not ok_s`) — returning **`CONTRACT_ASSENT_INVALID`** (or `CHAIN_DEPTH_INSUFFICIENT`) instead of **`WIRE_SIGNATURE`** on an unanchored wrong-key/forged assent!
    2. For a key-only party (neither `name_pin` nor `ward_origin_id`), `ap["party_name"]` is never checked — an assent claiming `party_name: "id/impersonated"` returns **`ADMIT`**!
    3. For a `name_pin` party, L10974 admits omitted `party_name` (matching `SPEC-05` L43 `"when party_name is present"` while contradicting L41 `"party_name MUST match"`).
    4. *(Badge II sub-item)* `tools/` L10835–10838 DOES enforce exact equality when both `contract_anchor_txid` and `(anchor_height, anchor_time)` are passed (`CHAIN_FRAME_INVALID` on conflict), while `SPEC-05 §2.2(1)` omits stating the conflict rule.
- **Observed Result (`test_h_s4_12_assent_key_only_preauth_and_party_name.py`):**
  - Regression controls: valid anchored assents `ADMIT`; named party Alice wrong-key unanchored assent -> `REFUSE(WIRE_SIGNATURE)`.
  - Demonstration gap: key-only party Bob wrong-key unanchored assent -> **`REFUSE(CONTRACT_ASSENT_INVALID)`** (instead of `WIRE_SIGNATURE`); key-only party Bob with `party_name="id/impersonated"` -> **`ADMIT`** (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Move `if not ok_s: return VerifierResult("REFUSE", scode)` BEFORE `_check_anchored_assent()` for key-only parties, forbid `party_name` (or reject mismatch) on key-only parties, reconcile `SPEC-05 §2.2(1)` L41 vs L43, and document `contract_anchor_txid` vs `(anchor_height, anchor_time)` conflict rejection.

---

#### `H-S4-14` — **Badge I** | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_14_log_head_vout_schema_contradiction.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge I** | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - *Honest sub-item audit:* `:mrh=` seed-key matching (`seallink_verifier.py` L11813–11832 iterates `journal.closures.values()` inspecting `subject.min_log_root_height` directly) and `0x0b` rollback ratchet replay (`FencedJournal.append` L2098–2099 overwrites `self.log_heads[log_id]` cleanly on replay) work safely in `tools/` (only minor prose omissions remain).
  - *Confirmed Badge I schema + code gap:* `SPEC-05 §6(2)` L180–181 normatively mandates `next_log_vout: const 1` and `handover_next_vout: const 1` (`vout 0` is ALWAYS the `0x14 OP_RETURN`!). Yet `schemas/invocation.schema.json#/$defs/JournalEntry` (`kind == "log-head"`, L969 & L973) permits `next_log_outpoint.vout == 0` (`minimum: 0, maximum: 1`) and arbitrary `handover_next_outpoint.vout == 7` (`$ref: Outpoint` -> `Vout`). Unmodified `FencedJournal.append("log-head", ...)` AND `FencedJournal.replay_persisted_entries(...)` **ACCEPT** both corrupt entries (`check_continuity() is None`) instead of refusing `WIRE_MEMBER` / `JOURNAL_LOST`! Furthermore, `schemas/runner-contract.schema.json#/$defs/LogHeadSeed` permits `max_seq = 5000 > 4096` and `confirmed_height = 0`, contradicting `JournalEntry` (`maximum: 4096`, `minimum: 1`) and `SPEC-05 §6(1)`.
- **Observed Result (`test_h_s4_14_log_head_vout_schema_contradiction.py`):**
  - Regression controls: `vout == 1` appends & replays cleanly; `next_log_outpoint.vout == 2` raises `WIRE_MEMBER`.
  - Demonstration gap: `next_log_outpoint.vout == 0` accepted (`True`), `handover_next_outpoint.vout == 7` accepted (`True`), `replay_persisted_entries` continuity passed (`True`), and `LogHeadSeed` accepted `max_seq=5000, confirmed_height=0` (`err=None`) (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Tighten `next_log_outpoint.vout` and `handover_next_outpoint.vout` to `{"const": 1}` in `schemas/invocation.schema.json#/$defs/JournalEntry`, align `LogHeadSeed` (`max_seq <= 4096`, `confirmed_height >= 1`, `vout: const 1`) in `schemas/runner-contract.schema.json`, and document `0x0b` rollback `log-head` replay & `checkpoints_peaks` reset semantics in `SPEC-05 §6(2)`.

---

#### `H-S5-03` — **Badge I** | Tier: `tier-2` | Sector: Sec 5

**Title:** `verify_session_open` Risk-Class-2 (`5400s`) contract deadlock + `op="close"` omitting `quotas` schema clash (+ undocumented `root_recent_height` journal field)

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5(1) L180 (`verify_session_open` MUST use consistent chain observation Risk Class 2, `5400s`, `D26-FORK-6(1)`).
  - `spec/SPEC-06-grants-and-delegation.md` §5(1) L185 (explicitly states `op == "close"` may omit `quotas`, `D27-FIX-07` / `SBUG-033`).
  - `spec/SPEC-06-grants-and-delegation.md` §5(1) L186 (lists fields written to `session-state(op="open")`, omitting `root_recent_height`).
  - `schemas/invocation.schema.json#/$defs/SessionOpen` (`required` unconditionally includes `"quotas"` regardless of `op`).
- **Implementation Citations:**
  - **(A) Risk-Class-2 (`5400s`) Contract Deadlock (Badge I):**
    - `tools/seallink_verifier.py` L21652 passes `risk_class=2` into `_verify_backing_grant_chain`.
    - `_verify_backing_grant_chain_impl` calls `_verify_contract_and_framework` (L20950), which **does NOT accept or forward `risk_class`**.
    - Inside `_verify_contract_and_framework`, calls to `verify_contract_assents` (L11059) and `verify_assent` (L10814) **hardcode `risk_class=1` (`3600s`)**.
    - Consequently, whenever `3600 < tip_age <= 5400` (the exact window Risk Class 2 exists to tolerate!), **every contract-bound `verify_session_open` — including ALL `agent/session` bearer sessions — deadlocks with `CHAIN_TIP_STALE`!** (The exact same dropped `risk_class` propagation also affects Risk-Class-2 contract-bound `admit_and_reserve` at L19642 and Phase-1 `verify_federation_disclosure` at L23898.)
  - **(B) `op == "close"` omitting `quotas` clash (Badge I):**
    - `SPEC-06 §5(1)` L185 explicitly specifies that `op == "close"` may omit `quotas`, yet `schemas/invocation.schema.json#/$defs/SessionOpen` unconditionally requires `"quotas"`, causing `verify_session_open` at L21639 (`verify_wire_bytes`) to refuse valid `op == "close"` messages omitting `quotas` with **`WIRE_MEMBER`**.
  - **(C) Undocumented `root_recent_height` in `session-state` (Badge II note):**
    - `tools/seallink_verifier.py` L22024 writes `root_recent_height` into `JournalEntry(kind="session-state", op="open")`, which is omitted from `SPEC-06 §5(1)` L186 — changing `canonical_JCS(entry)` and thus breaking hash-chain commitment `c(n)` interoperability with any clean-room verifier.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_03_session_open_riskclass_and_close_quotas.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates (A) identical contract-bound `verify_session_open` succeeding at `tip_age = 3500s` (`ADMIT`) and failing with `CHAIN_TIP_STALE` at `tip_age = 4500s` (`3600 < 4500 <= 5400`), (B) `op="close"` omitting `quotas` refused `WIRE_MEMBER` by both Draft 2020-12 schema and `verify_session_open`, and (C) `root_recent_height` present in the persisted `session-state` entry.
- **Remediation:**
  1. Thread `risk_class` from `_verify_backing_grant_chain_impl` -> `_verify_contract_and_framework` -> `verify_contract_assents` -> `verify_assent` (and verify `admit_and_reserve` / `verify_federation_disclosure` forward their effective `risk_class`).
  2. Update `schemas/invocation.schema.json#/$defs/SessionOpen` so `"quotas"` is required when `op ∈ {"open", "extend"}` and optional (or forbidden) when `op == "close"`, OR remove the `op == "close"` omission claim from `SPEC-06 §5(1)` L185.
  3. Document `root_recent_height` explicitly in `SPEC-06 §5(1)` L186 (and `schemas/invocation.schema.json#/$defs/JournalEntry`).

---

#### `H-S5-08` — **Badge I** | Tier: `tier-2` | Sector: Sec 5

**Title:** Live `recovery` / `boundary` chain-header authentication contradicts `recovery.body` schema (`block_hash` forbidden) AND compares `header_time` against BIP-113 `MTP(11)` (`CHAIN_FRAME_INVALID` deadlock)

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §6(5) L215: mandates authenticating `(block_height, block_hash, header_time)` against a confirmed active-chain `ChainView` block header on live `append("recovery", ...)` and `append("boundary", ...)`.
  - `schemas/invocation.schema.json` (`JournalEntry` `recovery.body` has `additionalProperties: false` and does NOT include `block_hash`).
  - `spec/SPEC-02-ledger-and-names.md` §2.2 L68 (locks `ChainView.block_times[str(h)]` to BIP-113 `MTP(11)` median-time-past, NOT the block header's `nTime`).
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L1632–1640 (`append("recovery")`): never validates `block_hash` at all (contradicting `SPEC-06 §6(5)` L215) because `recovery.body` schema forbids `block_hash`.
  - `tools/seallink_verifier.py` L1639 (`append("recovery")`) and L1657 (`append("boundary")`): strictly compare `boundary_header_time == chain.raw["block_times"][str(h)]` and `header_time == chain.raw["block_times"][str(h)]`.
  - Because `SPEC-02 §2.2` L68 requires `block_times[str(h)]` to hold BIP-113 `MTP(11)` while `ChainView.tip_header_time` holds the actual block header timestamp (`tip_header_time > tip_median_time_past` on virtually every realistic growing chain!), calling `FencedJournal.append("boundary", header_time=chain.tip_header_time, chain=chain)` (or `"recovery"` with `boundary_header_time=chain.tip_header_time`) **falsely refuses `CHAIN_FRAME_INVALID`**!
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_08_recovery_boundary_header_time.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates (A) schema-valid `ChainView` with realistic `tip_header_time = 1_700_009_000 > tip_median_time_past = block_times["500"] = 1_700_008_400` causing `append("boundary", header_time=tip_header_time, chain=chain)` to fail `CHAIN_FRAME_INVALID`, and (B) `recovery.body` schema rejecting `block_hash` while `append("recovery")` accepts an arbitrary unauthenticated `boundary_height` hash without checking `block_hash`.
- **Remediation:**
  1. Unify time semantics across `SPEC-02 §2.2`, `SPEC-06 §6(5)`, `schemas/invocation.schema.json`, and `tools/seallink_verifier.py`: either define `boundary_header_time` / `header_time` explicitly as confirmed BIP-113 `MTP(11)` (`block_times[str(h)]`) everywhere (matching Namecoin's monotonic consensus timestamp), OR carry actual header `nTime` explicitly in `ChainView` and compare against header `nTime`.
  2. Add optional/required `boundary_block_hash` to `recovery.body` in `schemas/invocation.schema.json` and enforce exact `block_hashes[str(h)]` equality in `FencedJournal.append("recovery")` (or remove `block_hash` from the `recovery` clause in `SPEC-06 §6(5)` L215 if only `boundary` carries `block_hash`).

---

#### `H-S5-14` — **Badge I** | Tier: `tier-2` | Sector: Sec 5

**Title:** `schemas/manifest.schema.json` (`release.allowed_product_prefixes`) omits the `.`/`..` path-traversal ban enforced by `GatekeeperPolicy` & `ReleaseRecord`

- **Normative Citations:**
  - `schemas/manifest.schema.json` L123 (`release.allowed_product_prefixes` item regex permits `"../"`, `"./"`, `"org/../secret/"`).
  - Contrast with `schemas/profile-artifact.schema.json` L522 (`GatekeeperPolicy.allowed_product_prefixes`) and `schemas/log.schema.json` (`ReleaseRecord`), both of which explicitly forbid `.` and `..` path segments.
  - *(Note: the secondary broken schema reference `schemas/migration.schema.json` originally raised under `H-S5-14` was merged into `H-S1-11` under Sector 1.)*
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L16150 validates `.` / `..` segments on `GatekeeperPolicy`, while `Tier1Verifier.verify_wire_bytes` accepts `seallink-manifest/1` carrying `"../"`, `"./"`, and `"org/../secret/"` in `release.allowed_product_prefixes` with zero refusal.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_14_manifest_product_prefix_traversal.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates both Draft 2020-12 `manifest.schema.json` and `Tier1Verifier.verify_wire_bytes` admitting `"../"`, `"./"`, and `"org/../secret/"` in `release.allowed_product_prefixes`, while `GatekeeperPolicy` rejects the exact same prefixes.
- **Remediation:**
  - Add the identical `.`/`..` path-segment prohibition regex/pattern from `schemas/profile-artifact.schema.json` L522 to `schemas/manifest.schema.json` L123 (`release.allowed_product_prefixes`) and add matching programmatic validation in `tools/seallink_verifier.py` fallback checks.

---

#### `R2-S5-01` — **Badge I** | Tier: `tier-2` | Sector: Sec 5

**Title:** `FencedJournal.append` & `replay_persisted_entries` omit `SPEC-01 §7 Step 7b` optional-module gating for 3 discriminated `seallink-journal-entry/1` sub-kinds

- **Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 7b L215: requires rejecting optional-module objects whenever the corresponding module is not enabled (`ACTION_UNSUPPORTED`), explicitly including:
    1. `seallink-journal-entry/1` `kind == "statement-head"` with `body.statement_kind ∈ {"migration-accept", "migration-fence"}` -> requires `"service-migration"`;
    2. `seallink-journal-entry/1` `kind == "reservation"` with any `reservations[].account == "session"` -> requires `"bearer-sessions"`;
    3. `seallink-journal-entry/1` `kind == "settlement"` with any `settlements[].account == "session"` -> requires `"bearer-sessions"`.
  - `spec/SPEC-06-grants-and-delegation.md` §6(1) L211: parenthetical summary lists only `session-state`, `session-use`, `nonce(scope="session-open")`, and `migration-applied`, omitting the 3 sub-kinds required by `SPEC-01 §7 Step 7b` L215.
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L2784–2798 (`Tier1Verifier.verify_wire_bytes`): **correctly enforces** Step 7b on all 3 sub-kinds (refusing `ACTION_UNSUPPORTED` when `enabled_modules={"core"}`).
  - `tools/seallink_verifier.py` L1578–1586 (`FencedJournal.append` / `_check_module_enabled`): **only checks** `session-state`, `session-use`, `nonce(scope="session-open")`, and `migration-applied` — completely omitting all 3 discriminated sub-kinds!
  - Result: on a `core`-only `FencedJournal(enabled_modules={"core"})`, all 3 optional-module journal entries are **accepted on live `append()`** AND **pass `replay_persisted_entries()` with `check_continuity() is None`** instead of refusing `ACTION_UNSUPPORTED` (live) and `JOURNAL_LOST` (replay), creating a direct internal inconsistency between `verify_wire_bytes` and `FencedJournal`.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_r2_s5_01_journal_optional_module_subkinds.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Confirms `Tier1Verifier.verify_wire_bytes` refuses all 3 sub-kinds with `ACTION_UNSUPPORTED` on `enabled_modules={"core"}` while `FencedJournal.append` AND `replay_persisted_entries` accept all 3 cleanly, alongside a regression control showing `migration-applied` and `session-state` are properly gated.
- **Remediation:**
  1. In `tools/seallink_verifier.py` L1578–1586 (and replay path): add exact Step 7b sub-kind gating for `statement-head(statement_kind ∈ {"migration-accept", "migration-fence"})` (`service-migration`) and `reservation`/`settlement` entries containing `account == "session"` (`bearer-sessions`) -> `ACTION_UNSUPPORTED` live, `JOURNAL_LOST` on replay.
  2. Synchronize `SPEC-06 §6(1)` L211's parenthetical enumeration with `SPEC-01 §7 Step 7b` L215.

---

### 5.2 Badge I — Tier-3 Confirmed Gaps (Track / Polish: `1` Finding)

#### `H-S5-15` — **Badge I** | Tier: `tier-3` | Sector: Sec 5

**Title:** Release gate rejects `Evidence / Maturity: chain-tested` on non-draft releases (contradicting `SPEC-00 §5.1` hierarchy) & `CONFORMANCE.md §4` omits 4 of 6 allowed SSH key types

- **Normative Citations:**
  - `spec/SPEC-00-architecture.md` §5.1 L119–120: defines the maturity ladder strictly monotonically with `chain-tested` **above** `dual-impl`.
  - `CONFORMANCE.md` §4 L70: requires exact literal `Evidence / Maturity: dual-impl` on `rc`/final releases rather than `dual-impl` or higher (`>= dual-impl`, i.e. `{"dual-impl", "chain-tested"}`).
  - `CONFORMANCE.md` §4: enumerates only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`, omitting 4 ECDSA/FIDO SSH key types permitted by the release gate.
- **Implementation Citations:**
  - `tools/verify_rc1_gate.py` L1125: `if tok != "dual-impl":` hard-rejects a `SPEC-00 §5.1`-superior `Evidence / Maturity: chain-tested` spec document on non-draft releases (`v1.0.0-rc1` / `v1.0.0`).
  - `tools/verify_rc1_gate.py` L77–84: hardcodes 6 allowed SSH key types (`ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com`), 4 of which are undocumented in `CONFORMANCE.md §4`.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_15_rc1_gate_maturity_and_ssh_list.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates `verify_rc1_gate.py` rejecting a spec header declaring `Evidence / Maturity: chain-tested` on a simulated `rc` release while accepting `dual-impl`, and verifies the 4 undocumented SSH key types in `verify_rc1_gate.py` L77–84 vs `CONFORMANCE.md §4`.
- **Remediation:**
  1. Change `tools/verify_rc1_gate.py` L1125 from `tok != "dual-impl"` to `tok not in {"dual-impl", "chain-tested"}` and update `CONFORMANCE.md §4` L70 to require `dual-impl` or `chain-tested`.
  2. Either document all 6 SSH key types in `CONFORMANCE.md §4` or narrow `verify_rc1_gate.py` L77–84 to match `CONFORMANCE.md §4`.

---

## 6. Badge II — Rulebook-Only / Clean-Room Divergence Confirmed Gaps (`21` `tier-2` + `1` `tier-3` = `22` Findings)

In each Badge II finding below, unmodified `tools/*.py` already enforces the intended defense in code, **but** a conforming clean-room Go/Rust implementation reading the entire normative corpus (`spec/`, `profiles/`, `schemas/`, `registry/`, `CONFORMANCE.md`) still hits a direct prose/schema/registry contradiction or undocumented cryptographic/state-machine rule that flips `ADMIT`/`REFUSE`, refusal codes, or `FencedJournal` `c(n)` hash-chain commitments. Every finding includes a verified standalone script proving BOTH the reference implementation's defense AND the exact clean-room rulebook divergence.

### 6.1 Badge II — Tier-2 Confirmed Gaps (Fix Before `rc`: `21` Findings)

#### `H-S1-01` — **Badge II** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_01_constraints_registry_divergence.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `registry/constraints.json` L36 (`prefix.narrowing_rule`) & L44 (`suffix.narrowing_rule`) — **OMIT** `arg_type == 'string'`.
  - `spec/SPEC-01-wire-and-crypto.md` §6.2 (`D27-FORK-2`): requires `arg_type == "string"` on `eq`/`in <= prefix`/`suffix`.
  - `schemas/runner-contract.schema.json#/$defs/ActionProfileOverride/properties/arg_types`: enum `["string", "uint53"]` (omits `"boolean"`).
  - `tools/seallink_ref.py:3404-3459` (`narrows_predicate`) & `tools/seallink_verifier.py:18980-19005` (`_capability_narrows`): properly defend `if arg_type != "string": return False` and call `validate_predicate` first!
- **Steelman & Clean-Room Divergence Proof:**
  - Searched entire spec/schemas/registry: `registry/constraints.json` is an authoritative SSOT machine-readable file in `CONFORMANCE.md §4.1`'s clean-room allowlist, and its `prefix` & `suffix` `narrowing_rule` expressions directly contradict `SPEC-01 §6.2` and `seallink_ref.py:3430,3440`. Evaluating `registry/constraints.json`'s `narrowing_rule` verbatim on `child={"eq":"10"} <= parent={"prefix":"1"}` for a `uint53` argument (e.g. `mail/list.limit`) returns **`True`**, even though `match_predicate({"eq":"10"}, 10) == True` and `match_predicate({"prefix":"1"}, 10) == False` (soundness violation!). `tools/speclint.py` does not detect this contradiction.
- **Standalone Test:** `test_h_s1_01_constraints_registry_divergence.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Add `arg_type == 'string' and ...` to `prefix` and `suffix` `narrowing_rule` in `registry/constraints.json` (plus note `validate_predicate(child) and validate_predicate(parent)` precondition), add `"boolean"` to `ActionProfileOverride.arg_types` enum in `schemas/runner-contract.schema.json`, and add a `speclint.py` check verifying `registry/constraints.json` matches `SPEC-01 §6.2`.

---

#### `H-S1-08` — **Badge II** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_08_canonicalize_endpoint_preimage.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §3.1 (L95): `"MUST be canonicalized per RFC 3986 / RFC 5952 before hashing subject_scope_key — lowercasing scheme and DNS/IPv6 host, compressing IPv6 literals to canonical RFC 5952 form, stripping scheme default ports such as :443 for https/wss/blossom and :22 for ssh/sftp, and normalizing a bare trailing root / path with no query to empty path"`.
  - `tools/seallink_verifier.py:362-368, 505-536` (`_TRANSPORT_DEFAULT_PORTS`, `_canonicalize_transport_endpoint`).
- **Steelman & Clean-Room Divergence Proof:**
  - Searched entire spec/schemas/registry: `SPEC-03 §3.1` L95 is the sole normative definition of `canonicalize_endpoint`.
  - Because `scope_key = SHA256(JCS({"scope": {"endpoint": canonicalize_endpoint(s.endpoint), "transport": lowercase(s.transport)}, "statement_kind": "transport-binding"}))` is persisted inside `JournalEntry(kind="statement-head")` -> `FencedJournal` `c(n)`:
    1. Built-in `xmpp` (`xmpp://example.com:5222/room` vs `xmpp://example.com/room`): `seallink_verifier.py` hardcodes ONLY 5 default ports (`https:443`, `wss:443`, `ssh:22`, `sftp:22`, `blossom:443`) and preserves `:5222` (distinct `scope_key`s), whereas a clean-room implementer following RFC 3986 §6.2.3 + `"such as"` strips `:5222` (equal `scope_key`s!).
    2. RFC 3986 §6.2.2.1/§6.2.2.2 (`https://example.com/a%2fb` vs `/a%2Fb`, `/%7Ealice` vs `/~alice`): `seallink_verifier.py` preserves path/query verbatim (distinct `scope_key`s), whereas a clean-room implementer using an RFC 3986 normalizer collapses them (equal `scope_key`s!).
  - Result: deterministic divergence on BOTH `c(n)` journal commitments AND `ADMIT` vs `REFUSE / MANIFEST_ROLLBACK`!
- **Standalone Test:** `test_h_s1_08_canonicalize_endpoint_preimage.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Replace `"such as"` in `SPEC-03 §3.1` L95 with the exact closed 5-entry default-port map `{"https": 443, "wss": 443, "blossom": 443, "ssh": 22, "sftp": 22}`, specify explicitly that percent-encoded octets and path/query bytes are preserved verbatim (no RFC 3986 §6.2.2.1/§6.2.2.2 rewriting), and specify exact non-`://` bare `host:port[/path]` / `local@domain` / `scheme:opaque` canonicalization matching `seallink_verifier.py:505-536`.

---

#### `H-X-03` — **Badge II** | Tier: `tier-2` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_x_03_sl_iden_003_spec_contradiction.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Normative & Code Citations:**
  - **Strict version (matches code):** `spec/SPEC-03-identity-and-custody.md` §1.1–§1.2 (L23, L43) + `tools/seallink_verifier.py:4064-4171` (`_check_name_value_disjointness`, `_dormant_pin_collides`), `L4390-4392` (Tier-1 `{"Link":1}` -> `WIRE_DUPLICATE`), `L17290-17296` (Tier-2 `{"Link":1}` & `_check_name_value_disjointness` -> `TICKET_PROOF_INVALID`).
  - **Contradicting normative texts:**
    1. `spec/SPEC-02-ledger-and-names.md` §3.2 (L138): explicitly writes *"AND `SL-IDEN-003` key-disjointness across `owner_policy`, `link.*`, and **`nostr`/`nostr.names._` strictly**"* (contradicting `SPEC-03` L43!), omits `nostr.relays` map-key on-curve & disjointness checks, and omits proper-subset / `BranchKeySpec` / combined-`nostr` dormant `{"p": H}` checks.
    2. `profiles/PROFILE-artifact-v1.md` §3 (L71): explicitly writes *"and **NIP-05 disjointness strictly on `names._`**"*, omits `nostr.relays` map-key on-curve & disjointness, omits proper-subset / `BranchKeySpec` / combined-`nostr` dormant checks, and omits superseded historical case-fold alias rejection (`{"Link":1}` -> `TICKET_PROOF_INVALID` enforced at `seallink_verifier.py:17290-17291`).
    3. `registry/refusal-codes.json` (L39, `NAME_VALUE_INVALID`): lists off-curve keys in `"link.* or nostr.names.*"` only, omitting `nostr.relays` map keys.
- **Steelman & Clean-Room Divergence Proof:**
  - Unmodified `tools/seallink_verifier.py` defends all 4 probes cleanly (`test_regression_control` proves Probes A, B1, B2, C all return `False` on schema-valid `NameValue` objects). However, clean-room Tier-1 ledger verifiers implementing `SPEC-02 §3.2` L138 or Tier-2 SPV Gatekeepers implementing `PROFILE-artifact-v1 §3` L71 will **ADMIT** `nostr.names.bob == link.grant`, off-curve/colliding `nostr.relays` map keys, proper-subset dormant pins, and Tier-2 historical `{"Link":1}` updates, directly diverging from `SPEC-03` and `tools/`.
- **Standalone Test:** `test_h_x_03_sl_iden_003_spec_contradiction.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Replace the stale inline restatements in `SPEC-02 §3.2` L138 and `PROFILE-artifact-v1 §3` L71 with an exact normative cross-reference to `SPEC-03 §1.2` (`SL-IDEN-003`) — explicitly including ALL `nostr.names.*`, ALL `nostr.relays` map keys, proper-subset / `BranchKeySpec` / combined-`nostr` dormant checks, and Tier-2 superseded case-fold alias `{"Link":1}` -> `TICKET_PROOF_INVALID` — and add `nostr.relays` map keys to `registry/refusal-codes.json` L39.

---

#### `H-S2-03` — **Badge II** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_03_sighash_all_unsupported_script_custody.py` (`--expect-gap` exit `0`, plain exit `1`)
**Direct Prose Contradiction on `SIGHASH_ALL` SegWit-to-`unsupported_script` (`P1 -> P2PKH`) Custody Breaks Under Post-`at_height` `stop-at-h_seg`**

- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md` §3.3 item 2 (L153) & item 5 (L156); `profiles/PROFILE-artifact-v1.md` §3 (L68 vs L71 item iv); `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor/properties/owner_policy` (L141–158).
- **Code Citations (Defended in `tools/`):** `tools/seallink_verifier.py` `_classify_name_update_authorship` (L3999–4008: `"custody_broken": (idx > 0)` unconditionally on `unsupported_script`) and `verify_tier2_name_history_page` (L17263: `is_cur_custody_break = (owner_rotated and not spv_res["prev_owner_sighash_all"]) or (post_at_h and new_spk_unsup)`).
- **Live Execution Proof (`test_h_s2_03_sighash_all_unsupported_script_custody.py`):**
  - *Control Proof (`tools/` defends both Tier-1 and Tier-2):* On a real regtest `SIGHASH_ALL` (`0x01`) `P1 (P2WPKH) -> P2PKH (unsupported_script)` transfer at height `5` with `at_height = 3`, BOTH Tier-1 `resolve_name(at_height=3)` (with `history_truncated=True, first_error_height=6`) AND Tier-2 `verify_tier2_name_history_page(at_height=3)` cleanly stop at `stopped_at_h_seg = 5` and **ADMIT**.
  - *Confirmed Badge II Contradiction:* `SPEC-02 §3.3` L153/L156 ("breaks **ONLY** at ... failed `SIGHASH_ALL` or witness validation, or a **prior** `unsupported_script` hop") and `PROFILE-artifact-v1.md §3` L68 ("whenever `owner_rotated == true` fails `SIGHASH_ALL` (`prev_owner_sighash_all == false`) — matching Tier-1 `SPEC-02 §3.3` identically") directly contradict `PROFILE-artifact-v1.md §3` L71(iv) and `tools/seallink_verifier.py` L4007/L17263. Any clean-room Go/Rust implementer following L153/L156/L68 does NOT break custody on `SIGHASH_ALL` `P1 -> P2PKH`, diverging on `custody_broken`/`h_seg` and permanently bricking Tier-2 SPV (because `NameHistoryCursor.owner_policy` forbids P2PKH).
- **Minimal Fix:** Update `SPEC-02 §3.3` L153/L156 and `PROFILE-artifact-v1.md §3` L68 to state explicitly that ANY transfer into an `unsupported_script` (`idx > 0`, regardless of `SIGHASH_ALL`) immediately sets `custody_broken = true` and advances `h_seg = confirmed_height` — matching `tools/seallink_verifier.py` L4007 & L17263 and `PROFILE-artifact-v1.md §3` L71(iv).

---

#### `H-S2-05` — **Badge II** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_05_require_custody_chain_spec_omission.py` (`--expect-gap` exit `0`, plain exit `1`)
**Rulebook Omits Mandatory `require_custody_chain = true` on All 5 `SPEC-04` Authorities (`ActorRegistrationPin`) and Omits Tier-2 SPV Defaults**

- **Normative Citations:** `spec/SPEC-04-origin-and-guardianship.md` §2.1 items 1 & 6 (L35, L43–46); `spec/SPEC-05-contracts-and-credentials.md` §4.2 Step 6b (L128); `profiles/PROFILE-artifact-v1.md` §3 (L52, L68, L70).
- **Code Citations (Defended in `tools/`):** `tools/seallink_verifier.py` passes `require_custody_chain=True` on ALL 6 `SPEC-04` authority call sites: L7269 (`origin/1`), L7505 (`end/1`), L7544 (`capacity/1`), L9851 & L9956 (`guardian/1`), L10284 (`guardian-roster/1`), and L16230 (`gossip`); `verify_tier2_name_history_page` L16861–16862 defaults `require_writer=False, require_custody_chain=False`.
- **Live Execution Proof (`test_h_s2_05_require_custody_chain_spec_omission.py`):**
  - *Control Proof (`tools/` defends):* `verify_origin_and_status` ADMITS a clean `SIGHASH_ALL` cold rotation of the pinned CA (`ActorRegistrationPin` without `owner_policy`) and REFUSES (`ORIGIN_UNVERIFIED`) a post-custody-break (`0x81`) CA hijack!
  - *Confirmed Badge II Omission:* Spec-wide grep verified `SPEC-04-origin-and-guardianship.md` contains **zero** occurrences of `require_custody_chain` or `custody_broken`, AND `SPEC-05 §4.2` Step 6b (L128) explicitly lists `require_custody_chain` default `true` ONLY on `(verify_credential, verify_notary_act, verify_release, verify_log_checkpoint)` while stating *"remaining optional default `false` on direct non-log `verify_issuer_role_at_height` callers"* — under which direct `verify_issuer_role_at_height` ADMITS the post-custody-break hijacked CA origin (`err = None`)! Furthermore, `PROFILE-artifact-v1.md §3` never documents defaults for optional `require_writer` and `require_custody_chain`.
- **Minimal Fix:** Add explicit normative `require_custody_chain = true` requirements to `SPEC-04 §2.1` (for `origin/1`, `capacity/1`, `end/1`, `guardian/1`, `guardian-roster/1`) and include `verify_origin_and_status` in `SPEC-05 §4.2` Step 6b's default-`true` list; explicitly document `require_writer` / `require_custody_chain` defaults in `PROFILE-artifact-v1.md §3`.

---

#### `H-S2-06` — **Badge II** | Tier: `tier-2` | Sector: Sec 2

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s2_06_truncated_tail_first_error_height.py` (`--expect-gap` exit `0`, plain exit `1`)
**`SPEC-02 §3.3` Omits the Normative Predicate for `history_truncated == true` with Explicit Non-`None` `first_error_height` on Unbroken Historical `at_height` Queries**

- **Normative Citations:** `spec/SPEC-02-ledger-and-names.md` §3.3 item 5 (`SL-LDGR-007`, L156); `spec/SPEC-04-origin-and-guardianship.md` §6.1(4) (L265).
- **Code Citations (Defended in `tools/`):** `tools/seallink_verifier.py` `resolve_name` (L4304–4313) & `_scan_confirmed_0x0b_breaks` (L4883–4923) require BOTH a verified custody break at `at_height < h_seg` AND `first_error_height >= h_seg`, failing closed `NAME_HISTORY_UNAVAILABLE` on unbroken lineages even when `first_error_height > at_height`.
- **Live Execution Proof (`test_h_s2_06_truncated_tail_first_error_height.py`):**
  - *Control Proof (`tools/` defends):* `resolve_name(at_height=150)` ADMITS post-break truncation (`h_seg = 200, first_error_height = 201`) and properly REFUSES `NAME_HISTORY_UNAVAILABLE` on unbroken `history_truncated = True, first_error_height = 300 > 150` (preventing a truncated tail from hiding a valid post-`150` `0x0b` break).
  - *Confirmed Badge II Omission:* `SPEC-02 §3.3` L156 mandates unconditional refusal ONLY *"Whenever `history_truncated == true` and `first_error_height` is omitted (`None`)"* — never specifying what happens when `first_error_height` IS present. A clean-room Go/Rust implementer extrapolating `first_error_height > at_height` from `SPEC-04 §6.1` L265 would admit unbroken truncated lineages and silently miss valid post-`at_height` `0x0b` breaks!
- **Explicit Retraction (Zero Inflation):** Round-1 Control B (`first_error_height == h_seg`) was verified **mathematically sound** during Round-2 analysis because Namecoin name updates form a contiguous single-UTXO `prev_input` spend chain (`updates[i].prev_input == (updates[i-1].txid, updates[i-1].vout)` verified at L4297 & L4870): once `u_k` (the custody break at `h_seg`) is present and chained from `u_0`, no hidden update can exist prior to `u_k` in block `h_seg`, and any truncated `u_{k+1}` in block `h_seg` is strictly post-break (inert for `at_height < h_seg`). Thus `first_error_height >= h_seg` in `tools/` L4306/L4889 is sound and Control B is formally retracted.
- **Minimal Fix:** State explicitly in `SPEC-02 §3.3` L156 that `history_truncated == true` on `at_height` lookups / confirmed-`0x0b` scans MUST fail closed `NAME_HISTORY_UNAVAILABLE` unless a verified custody break occurred at `at_height < h_seg` AND `first_error_height` is an explicit integer satisfying `first_error_height >= h_seg`.

---

#### `H-S3-04` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_04_same_block_alien_origin_step3_idx.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:7047-7070`):**
  - `_check_b2_step3_activated_onchain` scans ALL owner-authored updates with `uh >= since_h` in `updates[]` chronological order and returns `(False, None)` on ANY `link_u["origin"] != origin_id` (blocking same-block `u_1=alien, u_2=oid, u_3=0x13->B_3` taint laundering -> `ORIGIN_BINDING_INVALID`).
  - Line 7059 (`if not activated:`) records ONLY the **first** valid Step-3 update in block `H` as `step3_u_idx` (so clean `u_1=oid, u_2=0x13->B_3, u_3=oid` cleanly promotes `B_3`).
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §6.1(2)` L257 literally states *"in the post-maturity open gap **`(h_13 + D, h_act)`**"* — which is mathematically empty for same-block `u_1 < u_2` at `h_act` and misses `u.h == h_13 + D` — and `§6.1(3)` L259/L261 omits stating whether `step3_u_idx` is the **first** vs **last** matching update in block `H`. No other file in `spec/`, `profiles/`, `schemas/`, `registry/`, or `CONFORMANCE.md` closes this.

---

#### `H-S3-05` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_05_same_height_0x0c_chaining_tie.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:9313-9367, 9448-9455`):**
  - Same-block chained `T_rec_1 -> T_rec_2` at `H = 748600`: line 9448–9455 re-loops `cur_h = H` after Phase 4b, burning recovery in Iteration 2 while maturing `T_rec_1` cleanly at `748744` (`ADMIT id/b2, recovery_burned=True`).
  - Same-height Phase-3 `0x10(H_1)` on `pending_rec_1` + `T_rec_2` at `H = 748650`: line 9313 cancels `pending_rec_1` first, line 9319 refreshes `rec_spend_h`, and Phase 4 opens `T_rec_2` (`RECOVERY_FORBIDDEN` at `748660`, maturing `id/b3` with `recovery_burned=False`).
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §6.1(3)` Phases 3–4b (L262–L264) omit BOTH the post-Phase-4b same-height `cur_h = H` re-loop rule (without which a single-pass loop fails `ORIGIN_STATUS_INCOMPLETE` on `rec_spend_h < cur_h` at `748744`, and looping inside Phase 4 vs after Phase 4b flips same-block `0x10` verdicts) AND the Phase-3 `0x10`-on-`pending_rec` vs `T_rec_2` tie rule (specifying Phase 3 tie only for `pending_reb`).

---

#### `H-S3-06` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_06_0x0f_retain_zero_authority_mempool.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:9754, 10107, 10318, 10356`):**
  - `new_slot_states[sn] = copy.deepcopy(prev_s)` (L10356) preserves `state == "zero_authority"` into Revision `R + 1` (preventing `zero_authority -> active` laundering).
  - `has_cutoff = (at_height is not None) or (max_h is not None)` (L9754) + `if has_cutoff: return cur` (L10107) defers unconfirmed live-tip mempool halts past Revision `R`'s `max_h = eff_h(R + 1)` snapshot, yielding `state == "halted"` (NOT `contested_burned`) in Revision `R + 1`.
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §3.5(2)` L157 (`retain_active`) never mandates preserving `zero_authority` state into Revision `R + 1` and never specifies deferring live-tip mempool spends during the `eff_h(R + 1)` predecessor snapshot.

---

#### `H-S3-07` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_07_hist_slot_closure_f37_supersede.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:10097-10110, 10177-10186`):**
  - Spend-first `trace_slot` inspects `aout.get("spent_by_txid")` FIRST and returns `cur` (`"active"`) at L10110 whenever `has_cutoff and h_stx_a > limit_h`, BEFORE reaching `journal.lookup_closure` at L10178. Verified live: stateful journal seeded with `observed_height = 748700` and fresh cold journal both return `state == "active"` at historical `at_height = 748700` when `T_halt` confirmed at `748800 > 748700`.
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §3.5(2)` L157 writes the `F-37` confirmed-height superseding exception strictly for `0x0f` `eff_h(R + 1)`, while `SPEC-04 §3.3(4)` L104 omits it for historical `at_height` / `h_anchor` evaluation.

---

#### `H-S3-08` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_08_early_capacity_pretrigger_predicate.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:7680-7683`):**
  - Code evaluates `before_cap = cap_confirmed_height is None or bh_u < cap_confirmed_height` AND `before_maj = ...` with **conjunction (`if before_cap and before_maj:`)**. Verified live: human ward with `opened_majority_unix = T` far in the future and early `seallink-capacity/1` at `h_cap = 749000` with `u_xfer` at exact `h == 749000` (`block_time << T`) and `u_self` at `749010` completes Path-1 State-4 emancipation cleanly without self-collision.
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §5.1` L193 excludes only `post-trigger B_rec` (Path-2) and never defines the Path-1 `u.confirmed_height < h_capacity_anchor AND (T is None or u.block_time < T)` conjunction. *(Note: inspecting lines 7676–7684 during this check directly uncovered brand-new Badge I bug `R2-S3-01`, calibrated `tier-2` in §5.1 above.)*

---

#### `H-S3-09` — **Badge II** | Tier: `tier-2` | Sector: Sec 3

- **Script:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s3_09_post_emancipation_roster_skip.py`
- **Code Defense Verified Live (`tools/seallink_verifier.py:9617-9618, 17741-17743`):**
  - Line 9617 (`if not collect_historical_guardians: return auto_res, None`) returns immediately once State-4 autonomy is reached, skipping `roster_seal` and childhood slot UTXO walks completely (while `_check_neutral_policy_disjoint_from_parties:17741` passes `at_height=h_formation, collect_historical_guardians=True` for historical contract neutrality). Verified live: sweeping `roster_seal` to a plain wallet address without `0x0f` still ADMITs State-4 autonomous adults, while refusing `ORIGIN_STATUS_INCOMPLETE` in State 1.
- **Rulebook Gap Proof (Spec-Wide Grep Confirmed):**
  - `SPEC-04 §5.1` L186/L193 and `§3.5(4)` L161 never state that State-4 autonomy skips `roster_seal` and childhood slot walks, while `§3.5(4)` L161 unconditionally mandates `ORIGIN_STATUS_INCOMPLETE` on any spent `roster_seal` lacking `0x0f`.

---

#### `H-S4-11` — **Badge II** | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_11_notary_release_spec_refusal_omissions.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge II** | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - *Honest sub-item audit:* Spec-wide grep confirmed that duplicate `claim_id` -> `WIRE_MEMBER` **IS** stated in `SPEC-05 §5(1)` L143, `PROFILE-artifact-v1.md` L34, and `credential.schema.json` L211 (and enforced by `tools/` L2924–2930 & L2945); and Witness Profile `W` / chain observation / journal continuity are globally mandated by `SPEC-02 §4–§5.1` and `SPEC-06 §6`.
  - *Confirmed Badge II clean-room gaps:*
    1. `SPEC-05 §5(3)` and `SPEC-05 §7(2)` NEVER specify the refusal code for `target_sha256 != artifact_target_id(...)` on standalone `verify_notary_act` and `verify_release` — `tools/` returns **`WIRE_MEMBER`** (L11435, L16028), whereas `PROFILE-artifact-v1.md` L34 specifies **`TICKET_PROOF_INVALID`** for tickets!
    2. `SPEC-05 §7(2)` L247 omits `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) on eternal `0x09` `seallink-release/1`, whereas `tools/` L16040 enforces `CHAIN_DEPTH_INSUFFICIENT`!
    3. `SPEC-01 §7 Step 8` L216–222 omits `seallink-notary/1` (`artifact-notarization`) unique `claim_id` from its normative Step-8 checklist (creating an intra-spec gap for implementers building Step 8 directly from `SPEC-01 §7`).
- **Observed Result (`test_h_s4_11_notary_release_spec_refusal_omissions.py`):**
  - Regression control: `tools/` defends all three (`WIRE_MEMBER` on `target_sha256` mismatch in `verify_release` & `verify_notary_act`; `CHAIN_DEPTH_INSUFFICIENT` on depth-1 eternal `0x09` release; `WIRE_MEMBER` on duplicate `claim_id` in `verify_wire_bytes`).
  - Demonstration gap: programmatic audit of `SPEC-05 §5(3)`, `§7(2)`, and `SPEC-01 §7 Step 8` confirms all 4 omissions (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Add `WIRE_MEMBER` for `target_sha256` mismatch to `SPEC-05 §5(3)` and `§7(2)`, add `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) + Profile `W` / observation / journal ordering to `SPEC-05 §7(2)`, and add `artifact-notarization` unique `claim_id` to `SPEC-01 §7 Step 8`.

---

#### `H-S4-13` — **Badge II** | Tier: `tier-2` | Sector: Sec 4

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_13_log_tracked_overlay_and_unpinned_notary.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Classification:** **Badge II** | **Tier:** **`tier-2`**
- **Code & Rulebook Proof:**
  - *Honest sub-item audit:* `notarizations[]` vs `absent_notary_proofs[]` veto-masking is **solved clean** in both `PROFILE-artifact-v1.md §2(4)` L37 and `seallink_verifier.py` L16595/L16642/L16671 (only a fully verified `log_tracked` notarization discharges `tn_eff_lid`).
  - *Confirmed Badge II clean-room gaps:*
    1. `seallink_verifier.py` `_verify_log_tracked_item` (L15458–15501) wraps `_verify_log_tracked_item_impl` in `ReadOnlyJournalOverlay` so a forged `log_tracked` item commits **ZERO** `log-head` writes on refusal (`WIRE_SIGNATURE`). Yet `SPEC-05 §4.2 Step 4` (L126), `§5(3.2)` (L148), and `§7(2)` (L247) explicitly instruct calling `verify_log_checkpoint(..., journal=journal)` BEFORE `batch_proof` and item signature checks and NEVER mention `ReadOnlyJournalOverlay` (contradicting `SPEC-06 §6(1)` L203!).
    2. `seallink_verifier.py` `verify_artifact_ticket` (L16474–16476) refuses `ARTIFACT_POLICY_DENIED` when a `log_tracked` notarization matches a `trusted_notaries[]` entry omitting `log_id` and `trusted_epoch_anchor`. Yet `PROFILE-artifact-v1.md §2(4)` L33 states only the `pinned log_id -> log_tracked only` direction and omits the reverse `unpinned log_id -> eternal/revocable only` ban (unlike `§2(3)` L31 for `trusted_release_issuers[]`).
- **Observed Result (`test_h_s4_13_log_tracked_overlay_and_unpinned_notary.py`):**
  - Regression control: `tools/` refuses forged `log_tracked` notary act with `WIRE_SIGNATURE` and `journal.pos == 0`, AND refuses unpinned-`log_id` `log_tracked` notarization with `ARTIFACT_POLICY_DENIED`.
  - Demonstration gap: programmatic audit confirms `SPEC-05` directs direct `verify_log_checkpoint(..., journal=journal)` with zero mention of `ReadOnlyJournalOverlay`, and `PROFILE-artifact-v1 §2(4)` omits the unpinned-notary ban (`--expect-gap` exit `0`, normal exit `1`).
- **Remediation:** Update `SPEC-05 §4.2 Step 4`, `§5(3.2)`, and `§7(2)` to mandate `ReadOnlyJournalOverlay` buffering until item authentication succeeds (matching `SPEC-06 §6(1)`), and add *"Trusted notaries without a pinned `log_id` authorize `eternal`/`revocable` `0x04` notarizations only (`ARTIFACT_POLICY_DENIED` on `log_tracked`)"* to `PROFILE-artifact-v1.md §2(4)` L33.

---

#### `H-S5-01` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** R8.5 DP prose omits cross-tuple pool-coupling backtracking & `pcap_pool_sig` DP state key (order-dependent false refusal in clean-room verifiers)

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §3 L107–108: describes the deterministic polynomial R8.5 DP over parent capabilities without specifying either (a) leaf `_pools_valid_for_mask(mmask)` cross-tuple pool-coupling backtracking, or (b) including the per-parent-capability pool signature `pcap_pool_sig[j]` in the DP state key / equivalence partition.
- **Implementation Citations:**
  - `tools/seallink_ref.py` L3625–3728 (**defends cleanly**): implements both `_pools_valid_for_mask(mmask)` and `pcap_pool_sig[j]` partitioning in the DP state, yielding identical order-independent **`ADMIT`** verdicts on both `[P_0(max=10), P_1(max=20)]` and `[P_1(max=20), P_0(max=10)]`.
- **Clean-Room Divergence:**
  - A literal clean-room implementation following `SPEC-06 §3` L107–108 without `_pools_valid_for_mask` + `pcap_pool_sig` falsely refuses **`GRANT_CHILD_WIDER`** on `[P_0(max=10), P_1(max=20)]` (`pools=[20]`, `rows=5`, `tcap.max=1`) and flips to **`ADMIT`** on the semantically identical reordered parent list `[P_1(max=20), P_0(max=10)]` (breaking confluence!).
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_01_r85_dp_pool_coupling.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Confirms `seallink_ref.py` admits both orderings identically while a literal spec-prose DP diverges by list ordering (`GRANT_CHILD_WIDER` vs `ADMIT`).
- **Remediation:**
  - Add normative specification of `pcap_pool_sig[j]` state keying and `_pools_valid_for_mask(mmask)` cross-tuple pool-coupling validation directly to `SPEC-06 §3` L107–108.

---

#### `H-S5-02` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** `agent/session` `zero_debit_halt_counts` spec key omits `quota_kind`/`unit` and `session_id` scope

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §2.2 L69 and `profiles/PROFILE-agent-v1.md` §6 L107: both specify the `zero_debit_halt_counts` counter key as the 6-tuple `(account, grant_id, [row_ordinal], resource, window, bucket_id)`.
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L1886–2089, L20003–20012, L23027–23084 (**defends cleanly**): keys `zero_debit_halt_counts` by `(scope, (quota_kind, resource, unit, window), bucket_id)` with `scope = f"session:{sid}"` for bearer sessions (and `own`/`row` scoped with `grant_id` + `row_ordinal`), keeping `starts` vs `duration` counters distinct and isolating independent bearer sessions `S1` and `S2` over the same grant.
- **Clean-Room Divergence:**
  - Any clean-room verifier implementing the published 6-tuple key from `SPEC-06 §2.2` L69 and `PROFILE-agent-v1 §6` L107 suffers TWO deterministic bugs:
    1. **Same-window `starts` + `duration` collision:** one `halt` increments the shared `(account, grant_id, resource, window, bucket_id)` counter for BOTH `starts` and `duration` (double-counting to `2`), prematurely refusing subsequent legal halts with `QUOTA_EXCEEDED`;
    2. **Cross-session `S1`/`S2` collision:** two distinct bearer sessions `S1` and `S2` backed by the same grant share one `("session", grant_id, ...)` counter, letting `S1` exhaust `S2`'s halt allowance (`QUOTA_EXCEEDED`).
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_02_agent_halt_keying.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Confirms `seallink_verifier.py` admits both scenarios cleanly while the literal spec 6-tuple key falsely refuses `QUOTA_EXCEEDED`.
- **Remediation:**
  - Update BOTH `SPEC-06 §2.2` L69 and `PROFILE-agent-v1 §6` L107 to specify the exact key `(scope, (quota_kind, resource, unit, window), bucket_id)` with `scope = f"session:{session_id}"` on `session` accounts (and `own:{grant_id}` / `row:{root_grant_id}:{row_ordinal}` on `own`/`row`).

---

#### `H-S5-04` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** `verify_bearer_session` prose instructs `(action, target)`-only `parent_row_caps` filter (10× row-cap bypass across sibling `where`-disjoint templates) & omits propagated refusal codes

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5(2) L191: explicitly instructs `"filter parent_row_caps strictly by (action, target)"` (omitting `_capability_narrows` / `where`-predicate narrowing).
  - `spec/SPEC-06-grants-and-delegation.md` §5(2) L189: lists verbatim-propagated refusal codes from backing-grant checks but omits `NOTARY_REQUIRED`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `GRANT_CONTRACT_REQUIRED`, `CONTRACT_TERMS_MISMATCH`, and `GRANT_TEXT_FORBIDDEN`, directly contradicting L191–192 immediately below it (and L185).
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L22900–22908 (**defends cleanly**): filters `parent_row_caps` using `_capability_narrows(child_cap, parent_template_cap)` (enforcing `where`-predicate compatibility so a child narrowed to `folder="inbox"` with `max=1` CANNOT borrow a sibling parent template cap for `folder="archive"` with `max=10`), and propagates `NOTARY_REQUIRED`, `LOG_*`, `CRED_REVOKED_FOR_CAUSE`, `GRANT_CONTRACT_REQUIRED`, `CONTRACT_TERMS_MISMATCH`, and `GRANT_TEXT_FORBIDDEN` verbatim.
- **Clean-Room Divergence:**
  - A clean-room implementation following L191 literally (`filter parent_row_caps strictly by (action, target)`) matches a `max=10` `where={folder:"archive"}` sibling template cap for a `folder="inbox"` child grant, creating a **10× row-quota bypass**; and following L189 literally collapses `NOTARY_REQUIRED` / `LOG_COMPROMISED` / `GRANT_CONTRACT_REQUIRED` / `CONTRACT_TERMS_MISMATCH` / `GRANT_TEXT_FORBIDDEN` into `SESSION_INVALID`, diverging from `tools/` and L191–192.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_04_bearer_row_caps_and_refusals.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Demonstrates `seallink_verifier.py` enforcing the `max=1` `inbox` row cap (refusing use #2 with `QUOTA_EXCEEDED`) and propagating `GRANT_CONTRACT_REQUIRED` / `GRANT_TEXT_FORBIDDEN` verbatim, while a literal L191 `(action, target)` filter admits 10 uses and literal L189 collapses refusals to `SESSION_INVALID`.
- **Remediation:**
  - Replace `"filter parent_row_caps strictly by (action, target)"` in `SPEC-06 §5(2)` L191 with `"filter parent_row_caps by capability narrowing (_capability_narrows(matched_cap, tcap), matching action, target, and where-predicate containment)"`, and add the missing verbatim-propagated refusal codes to `SPEC-06 §5(2)` L189.

---

#### `H-S5-05` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** `SPEC-06 §4 Step 5.5` commands pre-grant-auth `SEAL_SPENT` and `manifest-head` writes, directly contradicting `SPEC-06 §6(1)` universal zero-pre-auth rule

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 5.5 L145: instructs Step 5.5 (immediately after caller auth, **before** backing-grant signature or executor verification in Steps 6–10) to persist `SEAL_SPENT` on spent `entry.seal` and commit `manifest-head` watermarks.
  - Directly contradicts `spec/SPEC-06-grants-and-delegation.md` §6(1) L203 (universal zero-pre-auth journal mutation: zero `FencedJournal` or CAS writes until cryptographic authentication of BOTH caller AND backing grant & local executor target succeeds).
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L19683–19697 (`admit_and_reserve`) and L21740–21754 (`verify_session_open`) (**defends cleanly**): both pass `record_manifest_head=False` and `allow_persist_closures=lambda: self._backing_grant_preauth_ok(...)`, guaranteeing **0 journal writes** when a forged backing grant is presented alongside a valid `sets.auth` signature or a spent `entry.seal`.
- **Clean-Room Divergence:**
  - A clean-room verifier obeying `SPEC-06 §4 Step 5.5` L145 writes durable `manifest-head` and `SEAL_SPENT` closure entries to `FencedJournal` on an **unauthenticated/forged backing grant** (unauthenticated journal-growth / state-pollution DoS and journal-pos divergence vs `tools/`).
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_05_step55_pre_grant_writes.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Confirms `seallink_verifier.py` refuses a forged backing grant with valid `sets.auth` proof (including spent `entry.seal`) with **`0` journal writes**, while documenting the direct textual contradiction between `SPEC-06 §4 Step 5.5` L145 and `§6(1)` L203.
- **Remediation:**
  - Rewrite `SPEC-06 §4 Step 5.5` L145 to explicitly require deferring `manifest-head` commits until post-grant/executor authentication and gating Step 5.5 `entry.seal` closure persistence on backing-grant + local-executor pre-auth (matching `§6(1)` L203 and `tools/` L19683/L21740).

---

#### `H-S5-09` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** `SPEC-02 §6.2` and `registry/refusal-codes.json` declare foreign `0x11` the "sole" non-closing `SEAL_SPENT`, contradicting `recovery_boundary_height` non-closing `SEAL_SPENT`

- **Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §6.2 L317: *"The **sole** non-closing `SEAL_SPENT` case in SealLink v1.0"* (referring exclusively to foreign `0x11` anti-DoS).
  - `registry/refusal-codes.json` L32 (`SEAL_SPENT` description): echoes that foreign `0x11` is the sole non-closing `SEAL_SPENT` case.
  - Directly contradicts `spec/SPEC-06-grants-and-delegation.md` §4 Step 10c L163 and §6(5) L217, which normatively establish a **second** non-closing `SEAL_SPENT` case: any confirmed `0x11` spend at `spend_h <= recovery_boundary_height` MUST refuse `SEAL_SPENT` with **zero closure written**.
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L3863–3864 (`evaluate_single_use_seal` / `admit_and_reserve`) (**defends cleanly**): returns `SEAL_SPENT` with **0 closures** on `spend_h <= recovery_boundary_height`, so repeated presentations also return `SEAL_SPENT` (never mutating journal state or flipping to `GRANT_CLOSED`).
- **Clean-Room Divergence:**
  - A clean-room implementation enforcing `SPEC-02 §6.2` L317 + `registry/refusal-codes.json` L32 writes a `grant` closure (`SEAL_SPENT`) on call #1 for a `spend_h <= recovery_boundary_height` `single_use` spend, causing call #2 (and every subsequent call) to diverge in both journal state (`pos + 1`) and refusal code (`GRANT_CLOSED` / persisted closure instead of non-closing `SEAL_SPENT`).
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_09_nonclosing_seal_spent_contradiction.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Verifies `tools/` writes 0 closures and returns `SEAL_SPENT` on both call #1 and call #2 when `spend_h <= recovery_boundary_height`, alongside verbatim assertion of the contradiction in `SPEC-02 §6.2` L317 and `registry/refusal-codes.json` L32.
- **Remediation:**
  - Update `SPEC-02 §6.2` L317 and `registry/refusal-codes.json` L32 to list **both** non-closing `SEAL_SPENT` cases: (1) foreign `0x11` anti-DoS, and (2) `single_use` `0x11` spend confirmed at `spend_h <= recovery_boundary_height`.

---

#### `H-S5-10` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** `PROFILE-mail-v1 §4.1` conditional `actual_message_meta` trigger contradicts `SPEC-06 §5(2)` unconditional `"folder" in actual_message_meta` requirement

- **Normative Citations:**
  - `profiles/PROFILE-mail-v1.md` §4.1 L86: specifies that server-observed `actual_message_meta` checking triggers **conditionally** *"whenever the grant constrains `folder`, `sender_domain`, or `max_bytes` OR `arguments.sender_domain`/`max_bytes` is supplied"*.
  - Directly contradicts `spec/SPEC-06-grants-and-delegation.md` §5(2) L193: requires `"folder" in actual_message_meta` **unconditionally** (refusing `INVOKE_CONSTRAINT_FAILED` when `actual_message_meta` is omitted or lacks `"folder"`).
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L20103–20109 (`admit_and_reserve`) and `verify_bearer_session` (**enforces unconditionally**): refuses **`INVOKE_CONSTRAINT_FAILED`** whenever `action == "mail/read"` and `actual_message_meta is None` or lacks `"folder"`, even when the grant has NO `where` constraints and `arguments` contains only `{"message_id": ..., "folder": "inbox"}`.
- **Clean-Room Divergence:**
  - A clean-room verifier implementing `PROFILE-mail-v1 §4.1` L86 literally **ADMITs** an unconstrained `mail/read` invocation when `actual_message_meta = None`, directly diverging from `tools/` and `SPEC-06 §5(2)` L193 (`REFUSE INVOKE_CONSTRAINT_FAILED`) and letting callers lie about `arguments.folder` on grants lacking explicit `where` constraints.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_10_mail_read_actual_meta_trigger.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Confirms `seallink_verifier.py` refuses an unconstrained `mail/read` with `actual_message_meta=None` as `INVOKE_CONSTRAINT_FAILED` (and admits when `actual_message_meta={"folder": "inbox", "size_bytes": 128}`), while proving the direct contradiction with `PROFILE-mail-v1 §4.1` L86.
- **Remediation:**
  - Update `PROFILE-mail-v1 §4.1` L86 to mandate `actual_message_meta` with `"folder"` unconditionally for every `mail/read` invocation (matching `SPEC-06 §5(2)` L193 and `tools/` L20103–20109).

---

#### `H-S5-11` — **Badge II** | Tier: `tier-2` | Sector: Sec 5

**Title:** Phase-1 federated screening `FencedJournal` `reservation` synthesis formulas completely unspecified in `SPEC-07 §3` / `SPEC-06 §6`

- **Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md` §3 (Federation two-phase screening & disclosure) and `spec/SPEC-06-grants-and-delegation.md` §6: state that Phase-1 screening debits/reserves quota in `FencedJournal`, but omit ALL wire-level construction rules for the synthesized `JournalEntry(kind="reservation")`.
- **Implementation Citations:**
  - `tools/seallink_verifier.py` L24278–24353 (`verify_federation_disclosure`, Phase 1): hardcodes **7 undocumented code-only rules**:
    1. `invocation_id = SHA256(f"fed-screen:{gid}:{pos}:{decision_now}")`;
    2. `nonce = SHA256(f"fed-screen-n:{gid}:{pos}:{decision_now}")`;
    3. `action = fed_caps[0]["action"]` (list-order-dependent first matching federation capability);
    4. `expires_at = decision_now`;
    5. Multi-capability quota deduplication by taking **`min(q.max)`** across matching capabilities on equal `(kind, resource, unit, window)` tuples;
    6. Deterministic sorting of merged quota keys;
    7. Hard `> 64` reservation lines cap -> `QUOTA_EXCEEDED`, with hardcoded `amount = "1"` per line.
- **Clean-Room Divergence:**
  - Because `FencedJournal` hashes the exact `canonical_JCS(entry)` into `c(n)`, ANY clean-room Go/Rust implementation synthesizing a Phase-1 screening `reservation` will produce a different `invocation_id`, `nonce`, `action`, `expires_at`, or merged multi-cap ceiling -> guaranteed `c(n)` commitment divergence (breaking cross-implementation journal/witness verification) AND verdict divergence on multi-cap / `>64`-quota grants.
- **Counterexample Verification:**
  - Script: `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s5_11_federation_phase1_reservation_spec.py`
  - Result: `rc(--expect-gap) == 0`, `rc(plain) == 1`. Invokes live `Tier1Verifier.verify_federation_disclosure(phase=1)` and proves all code-only formulas (`fed-screen:` / `fed-screen-n:` hashes, `expires_at == decision_now`, `amount == "1"`, multi-cap `min(q.max)` merge) are absent from `SPEC-07 §3` and `SPEC-06 §6`.
- **Remediation:**
  - Normatively specify the exact Phase-1 screening `reservation` entry construction (`invocation_id`, `nonce`, `action` canonicalization, `expires_at`, multi-cap `min(q.max)` merge, key sort order, `64`-line ceiling, and `amount = "1"`) in `SPEC-07 §3` (with cross-reference from `SPEC-06 §6`).

---

### 6.2 Badge II — Tier-3 Confirmed Gaps (Track / Polish: `1` Finding)

#### `H-S1-11` — **Badge II** | Tier: `tier-3` | Sector: Sec 1

- **Standalone Counterexample Test:** `audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s1_11_broken_migration_schema_ref.py` (`--expect-gap` exit `0`, plain exit `1`)
- **Exact Citation:** `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.4 (L246) cites `schemas/migration.schema.json#/$defs/MigrationExportBundle`. The file `schemas/migration.schema.json` does not exist; the definition lives at `schemas/invocation.schema.json#/$defs/MigrationExportBundle`. `tools/speclint.py` does not verify prose schema pointers.
- **Standalone Test:** `test_h_s1_11_broken_migration_schema_ref.py` (`plain=1`, `--expect-gap=0`).
- **Remediation:** Fix L246 to `schemas/invocation.schema.json#/$defs/MigrationExportBundle` and add a prose schema-pointer check to `tools/speclint.py`.

---

## 7. Badge III — `SOLVED CLEAN (VERIFIED — NO GAP FOUND)` Inventory, Adversarial Calibrations & Clean-Coverage Proofs

### 7.1 Round-1 Hypotheses Verified Badge III (`3` Clean Verdicts)

#### `H-S1-05` — **Badge III** | Tier: N/A (Solved Clean) | Sector: Sec 1

- **Live Verification Proof:**
  - While `_check_name_value_disjointness` (`seallink_verifier.py:4064-4171`) evaluates dormant `{"p": H}` pins against each individual role set `R` separately (admitting a dormant `link.grant = {"p": H({"m":1,"pks":[K_owner, K_cred]})}` during `resolve_name`), this matches the exact tractable per-role-set algorithm normatively specified in `SPEC-03 §1.2` L43 (`"any proper subset S ⊂ R of each such key set R"`).
  - Crucially, `resolve_role_policy` (`seallink_verifier.py:4699`) and `resolve_manifest` (`seallink_verifier.py:5627-5632`) check full cross-role disjointness on disclosure, so attempting to reveal or exercise `link.grant` immediately refuses **`NAME_VALUE_INVALID`** (`resolve_role_policy` verified live -> `(None, 'NAME_VALUE_INVALID')`). Zero security bypass, zero spec-vs-code contradiction.

---

#### `H-S1-06` — **Badge III** | Tier: N/A (Solved Clean) | Sector: Sec 1

- **Live Verification Proof:**
  - Audited all 6 WebAuthn/FIDO2 verifier entrypoints (`verify_auth_challenge:5833-5873`, `verify_auth_upgrade:6059-6098`, `verify_owner_command:6326-6352`, `verify_statement:18566-18589,18720-18745`, `_verify_named_recipient_auth:19400-19428`, `admit_and_reserve:19658-19679`, `verify_session_open:21706-21728`, plus `verify_federation_disclosure:24398-24403`): EVERY single one guards `expected_hosts` / `expected_origin_hosts` via `is not None` / `isinstance(..., (list, tuple, set, frozenset))` (zero Python truthiness `or` fallback!).
  - Verified live: `verify_owner_command(..., expected_hosts=[])` refuses `https://example.org` with **`REFUSE / WIRE_SIGNATURE`** while `fido2_verify_entry` with `expected_hosts=frozenset()` and `allowed_origins={"android:apk-key-hash:abc123"}` cleanly admits the native origin and refuses the web origin.
  - Verified live: Step 1 (`verify_wire_bytes:2854-2863`) receives forwarded `eff_allowed_origins` on all 6 domain verifiers (`L5781,6006,6237,18296,18450,19564,21642,23841,24407`), matching `SPEC-01 §7 Step 9b.4` L246.
  - Verified live: `Tier1Verifier.__init__` (`L2604-2610`) raises `ValueError` on invalid web origins in `allowed_fido2_origins` (matching `SPEC-01 §4.1` L92). *(Non-blocking defense-in-depth note: per-call `_resolve_fido2_allowed_origins(executor_cfg)` at `L5691` silently filters out invalid entries in `executor_cfg.allowed_fido2_origins` rather than raising, so it never admits non-native origins.)*

---

#### `H-S5-06` — **Badge III** | Tier: N/A (Solved Clean) | Sector: Sec 5

**Title:** Step 9 / Step 10c `ReadOnlyJournalOverlay` + `_grant_targets_this_executor` closure isolation on foreign concrete `executor`, foreign `executor_ref`, and unauthenticated depth-2 delegate grants

- **Normative Verification:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 9 L157, Step 10c L161–162, and §6(1) L203 are fully aligned and unambiguous: concrete `leaf.executor` is checked before Step 9 (`GRANT_EXECUTOR_MISMATCH`), and Steps 6–10d run inside `ReadOnlyJournalOverlay` so buffered closures on `executor_ref` or unauthenticated depth-2 grants are flushed (`closures_only=True`) ONLY after confirming depth-2 delegate signature AND local executor targeting.
- **Implementation Verification:**
  - `tools/seallink_verifier.py` L20604–20661 (`_verify_backing_grant_chain`): wraps `_verify_backing_grant_chain_impl` in `bg_overlay = ReadOnlyJournalOverlay(journal)`. On failure with pending closures (L20629–20658), commits `bg_overlay.commit(closures_only=True)` **strictly if and only if**:
    1. `depth2_ok` is `True` (verifying `root_gp["delegate"]["key"]`, `leaf_gp["parent"]["grant_id"] == root_gid`, and `sl.verify_signature_set` over `leaf_grant` at L20636–20651), **AND**
    2. `self._grant_targets_this_executor(root_gp, leaf_gp, None, bundle, chain, executor_cfg)` is `True` (L19177–19250).
  - `_grant_targets_this_executor` (L19177–19250) cleanly handles BOTH concrete `executor` (`name` + `key` match, L19189–19195) AND `executor_ref` (read-only resolution with `record_head=False` and `allow_unresolved_voluntary_rebind=True`, matching `provider_of == issuer.name`, provider `NamePin`/`name`, and provider manifest `service.receipt_key == executor_cfg["key"]`, L19196–19249).
  - Absorbed `H-S3-15(2)` check: foreign `executor` / `executor_ref` revocations write **0 entries** to `FencedJournal` and `external_witness`, while authenticated local-executor revocations (including revoked `link.grant` / spent `seal` / halted guardian slot) durably flush `closures_only=True` without leaking uncommitted `manifest-head` writes.
- **Verdict:** **Badge III — SOLVED CLEAN** (no counterexample script required).

---

### 7.2 Adversarial Calibrations, Explicit Retractions & Steelman Rejections

To enforce zero severity inflation and ruthlessly accurate triage:

1. **`R2-S3-01` Tier Calibration (`tier-1 -> tier-2`):** Verified by `@verifier` against `tools/nc_rpc_adapter.py:1808` (which populates `NameUpdate.block_time` when `getblockheader.mediantime` is present on live RPC snapshots). Retained as a confirmed Badge I `tier-2` `Tier1Verifier` + `ChainViewSnapshot` bug (accepted in board `#25`; script docstring aligned in `tests/test_r2_s3_01_post_emanc_b1_update_revokes_state4.py`).
2. **`H-S2-06` Control B (`first_error_height == h_seg`) Formal Retraction:** Round-2 code and protocol analysis confirmed Namecoin name updates form a contiguous single-UTXO `prev_input` spend chain (`tools/seallink_verifier.py:4297, 4870`), so once custody-breaking `u_k` at `h_seg` chains from `u_0`, no hidden update can precede `u_k` in block `h_seg`. Control B was formally retracted as sound; `H-S2-06` survives strictly on unbroken `history_truncated == true` with explicit `first_error_height > at_height` (Badge II `tier-2`).
3. **`H-S3-14` Sub-Item Precision Split:** Classified Badge I (`tier-2` overall) because Sub-item 4 (late duplicate `0x09` masking `SUBJECT_ENDED` at `seallink_verifier.py:7475`) is a live Badge I (`tier-3`) code defect while Sub-items 1–3 (`SPEC-04` authority cold-rotation `NamePin`, guardian-less `person`/`agent` `capacity/1`, and `0x0d` `revision`/`slot` omissions) are Badge II (`tier-2`) clean-room divergences.
4. **`H-S2-04` & `H-S2-02` Honest Scope Narrowings:** `H-S2-04` Defect 3 (same-block `K2 -> K1` return at `uh == recent_block_height`) is cleanly defended in `seallink_verifier.py:4580-4587`; `H-S2-02` Control A (two identical unindexed `opreturns[]` entries within the same record) is cleanly caught by `_collect_rec_opreturns`. Both findings survive strictly on their reproduced Badge I vectors.
5. **Sector 4 Sub-Items Verified Defended in Code:** `H-S4-13` `notarizations[]` vs `absent_notary_proofs[]` veto-masking is solved clean in both `PROFILE-artifact-v1.md §2(4)` L37 and `seallink_verifier.py:16595, 16642, 16671`; `H-S4-14` `:mrh=` seed-key lookup (`L11813-11832`) and `0x0b` rollback ratchet replay (`L2098-2099`) work safely in `tools/`.
6. **Public-API Enforcement (`H-S3-13`):** During adversarial verification, `test_h_s3_13_guardian_active_policy_schema_split.py` was refactored to call public `Tier1Verifier.verify_wire_bytes(sl.jcs_encode(...))` instead of private `_verify_object_wire`, confirming `0` private helper calls across all `70/70` scripts.
7. **Cross-Sector Round-2 Candidate Suspects Steelmanned & Rejected (`verifier`):** `ClaimObject.key` in `_collect_curve_key_errors`, `sl.ALLOW_LF_BY_TYPE` parity with `x-seallink-allow-lf`, and `ReadOnlyJournalOverlay.bind_chain` reachability were audited and verified non-bugs.
8. **Sector 5 Round-2 Candidate Suspects Steelmanned & Rejected (`sec5-grants`):**

To avoid false positives, three additional Round-2 code suspects were explicitly steelmanned and rejected:
1. **`tools/verify_rc1_gate.py` L413, L441 (`bare in norm`):** Tested programmatically across all 41 normative files on simulated `v1.0.0-rc1` and `v1.0.0` release tags -> **0 false positives**.
2. **`tools/seallink_verifier.py` L22828–22855 (`fw_req_cfg_bs` unused variable in `verify_bearer_session`):** Confirmed non-exploitable because `require_runtime_config=True` checks `rt_cfg` against BOTH `fw_req_cfg` and `contract.config_sha256`, so any mismatch between framework and contract `config_sha256` already fails closed with `CONTRACT_CONFIG_MISMATCH`.
3. **`tools/seallink_verifier.py` L22279 (`parent_gp` `single_use` check in `verify_bearer_session`):** Already structurally unreachable because `schemas/grant.schema.json` forbids combining `delegate` with `revocation.mode == "single_use"`.

### 7.3 Clean-Coverage Invariants Verified Tight in Reference Code (`tools/`)

#### Sector 1 Round-2 Live Sanity Checks (9/9 Mandatory Areas)

| # | Mandatory Area | Round-2 Live Sanity Checks Run on `tools/` | Outcome |
| :-: | --- | --- | --- |
| 1 | **Restricted JCS Canonicalization** | `{"a":e1}` -> `WIRE_NUMBER` (matches `SPEC-01:205` Step 2c); `{}{[[...17...]]}` -> `WIRE_SIZE` (matches `SPEC-01:204` Step 2b); `\uD83F\uDFFE` noncharacter in key & value -> `WIRE_STRING`; UTF-16 code-unit sort `U+1F600` (`D83D`) before `U+E000` (`E000`) -> `True` / reversed -> `WIRE_NOT_CANONICAL`. | **CLEAN** |
| 2 | **Constraint Algebra & `ClauseObject`** | `narrows_predicate` enforces `validate_predicate` + `arg_type == "string"` on `prefix`/`suffix` (`seallink_ref.py:3404-3459`); gaps isolated to `H-S1-01` (registry) and `H-S1-02` (`allow_untyped`). | **Gaps: `H-S1-01`, `H-S1-02`** |
| 3 | **Domain Separation** | Verified `tagged_hash`, `object_id`, `signing_digest`, `content_addr`, `guardian_approval_digest`, `clause_commit`, `pii_disclosure_digest`, `journal_commit_init`, `journal_commit_step` (`seallink_ref.py:123-201`) against `SPEC-01 §3–§5`. | **CLEAN** |
| 4 | **Curves, `DeviceThresholdPolicy`, `ssh-ed25519`, `webauthn-fido2` CBOR** | Verified `has_distinct_canonical_device_pks` (`seallink_ref.py:981-1012`), prime-order cofactorless `ed25519_verify` (`L1034-1053`), X25519 5 low-order points (`L1057-1074`), low-S P-256 (`L1247-1267`), 103B `SSHSIG` (`L1302-1312`); live CBOR checks: `Tag2(2^64)` vs `f32(2^64)` -> `False`, `0` vs `f16(-0.0)` -> `False`, `f8 18` -> `False`, bad UTF-8 MT 3 -> `False`. | **CLEAN** (`H-S1-06` Badge III) |
| 5 | **Step 7b & Step 9b.4** | Malformed non-array `settlements: "bad"`, `body: 123`, `reservations: "bad"` -> clean `(False, "WIRE_MEMBER")` (no crash); `nonce(scope="session-open")` -> `(False, "ACTION_UNSUPPORTED")`; gap isolated to `H-X-01` (`session-terminate`) & `H-S1-11` (doc ref). | **Gaps: `H-X-01`, `H-S1-11`** |
| 6 | **RFC 3986 Transport Endpoints & Locators** | `ipfs://` trailing `/` and `%ZZ` -> `False`; `mh_len == 0` impossible above length regex floor (`20B < 32B`); **DISCOVERED `R2-S1-01`** (`..%2f` / `%2e%2e%2f` / `a%2f%2fb` bypass in `_is_safe_authority_path`) alongside `H-S1-07`, `H-S1-08`, `H-S1-10`. | **Gaps: `R2-S1-01`, `H-S1-07`, `H-S1-08`, `H-S1-10`** |
| 7 | **`nostr.names.*` / `nostr.relays`** | Verified `seallink_verifier.py:4114-4171` & `17296` match `SPEC-03 §1.1–§1.2`; rulebook contradiction isolated to `H-X-03`. | **Gap: `H-X-03`** |
| 8 | **`SL-IDEN-003` Dormant `{"p": H}` Pins** | Verified `_dormant_pin_collides` + `resolve_role_policy` + `resolve_manifest` (`H-S1-05` Badge III). | **CLEAN** |
| 9 | **Per-`signer_class` `statement-head` Monotonicity** | Live testing confirmed both per-class equal-`seq` overwrite & `from_dict` array-order split-brain (`H-S1-09` Badge I). | **Gap: `H-S1-09`** |

#### Sector 2 Round-2 Clean Code-Audit Verification

During the Round-2 code-level bug hunt across `tools/seallink_ref.py`, `tools/seallink_verifier.py`, and `tools/nc_rpc_adapter.py`, the following Sector 2 subsystems were inspected line-by-line and confirmed clean:
1. **`BranchKeySpec`, `compile_script_policy`, `parse_p2wsh_supported_template`, `extract_witness_signature_items`, & `P2A` (`tools/seallink_ref.py` L2124–2633):** Exact round-trip canonical encoding, `2-of-2` `either_of_2` ban, `delay_blocks` `[32768..65535]` 3-byte signed script-int decoding, `CastToBool` selector parsing, `is_witness_program_script` P2A exclusion (`51024e73`).
2. **Namecoin script parsing & `SLNK` criticality (`tools/seallink_ref.py` L2661–3124):** Binary-safe `CNameScript` `parse_name_output_raw`, minimal-push tracking, non-minimal `is_slnk_opreturn` detection, `decode_opreturn_with_criticality` `9..83B` bounds and `0x06`/`0x15..0x1f`/`0x20..0x2f` dispatch.
3. **Namecoin PoW, `bits_to_target`, retarget, BIP-94 timewarp, & `CAuxPow::check` (`tools/seallink_ref.py` L5244–5486):** 256-bit overflow/negative/zero guards in `bits_to_target`, exact `nc28.0` `H - 2017` post-AuxPoW ancestor height, `fStrictChainId`, `!parentBlock.IsAuxpow()`, `fabe6d6d` single-occurrence & `<= 20B` checks, exact `GetMedianTimePast()` window in `verify_tier2_name_history_page` L16953–16974.
4. **Tier-2 `verify_segwit_name_update_proof` & `verify_legacy_firstupdate_proof` (`tools/seallink_ref.py` L4737–5240):** Anti-64B leaf forgery, exact `D_tree` depth equality across all 4 branches, BIP-141 last witness commitment, consensus BIP-66 DER + high-S acceptance, `unknown_unspent_spk` continuation.
5. **Fencing wrapper around `_verify_backing_grant_chain_impl` (`tools/seallink_verifier.py` L20625–20661):** Raw `journal.record_closure` at L20914 executes strictly inside `ReadOnlyJournalOverlay`, whose `.commit(...)` safely maps `PermissionError -> JOURNAL_FENCED` and `RuntimeError -> JOURNAL_LOST`.

#### Sectors 3–5 & Global SSOT Verified-Tight Subsystems

- **Global Mechanical SSOT (verified across 40 open normative files):** All `17/17` Draft 2020-12 schemas pass `check_schema` with 100% `$ref` closure; all `5/5` worked mini-golden digests in `CONFORMANCE.md §4.1` hash-match bit-for-bit; `90/90` refusal codes, `39/39` object types, `25/25` key roles, `7/7` actions, `9/9` service types, `12/12` journal entry kinds, `87/87` Unicode case-fold aliases, and `Uint64Str` `[0, 2^64-1]` boundaries verified tight.
- **Sector 3 Verified Tight in Code:** `schemas/origin.schema.json` 5-way `allOf` matrix; `TrustedOriginIssuerPin` closed-object & `0x0b` isolation; `0x0e` CSV 4-item witness & `CastToBool` anti-masquerade; spend-first `guardian_slot` closures keyed by immutable `(origin_id, outpoint)`; `D26-FORK-5` incoming guardian `0x01`/`0x02` assent anchoring; `MAX_AUTOMATON_STEPS = 1024` + `seen_binding_regs` cycle cap; `D27-FIX-05 / SBUG-014` `SUBJECT_ENDED` precedence over `RECOVERY_FORBIDDEN`.
- **Sector 4 Verified Tight in Code:** Symmetric `0x01`/`0x02` assent anchoring; script-derived termination types; `0x03` active-chain + Profile-`W` + depth checks; `0x14` `log_id` binding, `4096` epoch cap, `16,384` cold-walk budget, RBF-invariant `checkpoint_state_id`, RFC 9162 consistency proofs, canonical Fixed-Depth-256 SMT, Mode 4 `L1_zombie` binding, and `GatekeeperPolicy` longest-prefix & `hardened` absent-notary coverage.
- **Sector 5 Verified Tight in Code:** Confluent R8.5 `K×` anti-amplification & bidirectional `totals <-> pools` equality (`seallink_ref.py:3625-3728`); `agent/session` `checkpoint` debit & `config_sha256` enforcement; `FencedJournal` `committed_pos` + `staged_entry` crash completion, `SealVout` (`0..2^32-2`) across `revocable` & `single_use`, and `ReadOnlyJournalOverlay` foreign-executor isolation (`H-S5-06` Badge III); `service-migration` 6-tuple watermark & ASCII/Unicode execution-credential exclusion; `CONFORMANCE.md §4` `refs/seallink/trusted-main` ref pinning & Ed25519 prime-order subgroup verification.

---

## 8. Exact Reproduction Instructions & Verified 70-Script Manifest

### 8.1 Full Automated Reproduction (`run_all.sh` — Expects `70/70` Confirmed Gaps)

From the repository root (checked out on `audit/draft27-cold-redteam-swarm`, where all specification and `tools/` files remain unmodified relative to `bff37882bcfdc0c13a3f72920d9c4699480a575b`):

```bash
./audit-artifacts/draft27-cold-redteam-swarm/run_all.sh
```

Expected exit code: **`0`**, terminating with:
```text
SUMMARY: 70/70 passed (--expect-gap), 0 failed
70/70 confirmed gaps reproduced | 48 Badge I, 22 Badge II | 15 tier-1, 53 tier-2, 2 tier-3 | VERDICT: HOLD
```
Full captured run output is committed verbatim at `audit-artifacts/draft27-cold-redteam-swarm/repro.log`.

### 8.2 Individual Script Invocation & `pytest` Verification

Each script under `audit-artifacts/draft27-cold-redteam-swarm/tests/` supports two modes:
- **Reproduce gap against unmodified `bff37882` (exits `0`):**
  ```bash
  python3 audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_02_mode1_reorg_predecessor_bypass.py --expect-gap
  ```
- **Fix-verification / CI mode (exits `1` on unmodified `bff37882`, exits `0` once fixed):**
  ```bash
  python3 audit-artifacts/draft27-cold-redteam-swarm/tests/test_h_s4_02_mode1_reorg_predecessor_bypass.py
  ```
- **Pytest mode (in environments with `pytest` installed):**
  ```bash
  pytest audit-artifacts/draft27-cold-redteam-swarm/tests/
  ```
  On unmodified `bff37882`, all `70` `test_regression_control` functions PASS and all `70` `test_demonstration_gap` functions FAIL with diagnostic `AssertionError` messages (0 crashes/errors). Once a finding is fixed, both functions in its script PASS.

### 8.3 Complete 70-Script Verification Manifest

| # | Script (`audit-artifacts/draft27-cold-redteam-swarm/tests/...`) | ID | Badge | Tier | `--expect-gap` RC | Plain RC |
| :-: | --- | --- | :-: | :-: | :-: | :-: |
| 1 | `tests/test_h_s1_01_constraints_registry_divergence.py` | `H-S1-01` | Badge II | `tier-2` | `0` | `1` |
| 2 | `tests/test_h_s1_02_allow_untyped_clause_object.py` | `H-S1-02` | Badge I | `tier-2` | `0` | `1` |
| 3 | `tests/test_h_s1_07_transport_endpoint_grammar.py` | `H-S1-07` | Badge I | `tier-2` | `0` | `1` |
| 4 | `tests/test_h_s1_08_canonicalize_endpoint_preimage.py` | `H-S1-08` | Badge II | `tier-2` | `0` | `1` |
| 5 | `tests/test_h_s1_09_statement_head_monotonicity.py` | `H-S1-09` | Badge I | `tier-2` | `0` | `1` |
| 6 | `tests/test_h_s1_10_locator_and_age_bounds.py` | `H-S1-10` | Badge I | `tier-2` | `0` | `1` |
| 7 | `tests/test_h_s1_11_broken_migration_schema_ref.py` | `H-S1-11` | Badge II | `tier-3` | `0` | `1` |
| 8 | `tests/test_h_s2_02_opreturn_merge_dedup.py` | `H-S2-02` | Badge I | `tier-2` | `0` | `1` |
| 9 | `tests/test_h_s2_03_sighash_all_unsupported_script_custody.py` | `H-S2-03` | Badge II | `tier-2` | `0` | `1` |
| 10 | `tests/test_h_s2_04_reorg_role_resurrection.py` | `H-S2-04` | Badge I | `tier-1` | `0` | `1` |
| 11 | `tests/test_h_s2_05_require_custody_chain_spec_omission.py` | `H-S2-05` | Badge II | `tier-2` | `0` | `1` |
| 12 | `tests/test_h_s2_06_truncated_tail_first_error_height.py` | `H-S2-06` | Badge II | `tier-2` | `0` | `1` |
| 13 | `tests/test_h_s2_07_mtp11_clock_consistency.py` | `H-S2-07` | Badge I | `tier-2` | `0` | `1` |
| 14 | `tests/test_h_s2_08_tier2_pagination_contradictions.py` | `H-S2-08` | Badge I | `tier-2` | `0` | `1` |
| 15 | `tests/test_h_s2_09_profile_w_prevout_fallback.py` | `H-S2-09` | Badge I | `tier-2` | `0` | `1` |
| 16 | `tests/test_h_s3_01_d26_fork1_childhood_p2wsh.py` | `H-S3-01` | Badge I | `tier-1` | `0` | `1` |
| 17 | `tests/test_h_s3_02_p2pkh_uncompressed_key_reuse.py` | `H-S3-02` | Badge I | `tier-2` | `0` | `1` |
| 18 | `tests/test_h_s3_03_phase2b_aborted_rec_blackhole.py` | `H-S3-03` | Badge I | `tier-1` | `0` | `1` |
| 19 | `tests/test_h_s3_04_same_block_alien_origin_step3_idx.py` | `H-S3-04` | Badge II | `tier-2` | `0` | `1` |
| 20 | `tests/test_h_s3_05_same_height_0x0c_chaining_tie.py` | `H-S3-05` | Badge II | `tier-2` | `0` | `1` |
| 21 | `tests/test_h_s3_06_0x0f_retain_zero_authority_mempool.py` | `H-S3-06` | Badge II | `tier-2` | `0` | `1` |
| 22 | `tests/test_h_s3_07_hist_slot_closure_f37_supersede.py` | `H-S3-07` | Badge II | `tier-2` | `0` | `1` |
| 23 | `tests/test_h_s3_08_early_capacity_pretrigger_predicate.py` | `H-S3-08` | Badge II | `tier-2` | `0` | `1` |
| 24 | `tests/test_h_s3_09_post_emancipation_roster_skip.py` | `H-S3-09` | Badge II | `tier-2` | `0` | `1` |
| 25 | `tests/test_h_s3_10_0x13_nonswv0_indexed_truncation.py` | `H-S3-10` | Badge I | `tier-1` | `0` | `1` |
| 26 | `tests/test_h_s3_11_0x0c_prematurity_target_defects.py` | `H-S3-11` | Badge I | `tier-2` | `0` | `1` |
| 27 | `tests/test_h_s3_12_depth_mempool_profile_w_codes.py` | `H-S3-12` | Badge I | `tier-2` | `0` | `1` |
| 28 | `tests/test_h_s3_13_guardian_active_policy_schema_split.py` | `H-S3-13` | Badge I | `tier-2` | `0` | `1` |
| 29 | `tests/test_h_s3_14_authority_pin_and_late_0x09.py` | `H-S3-14` | Badge I | `tier-2` | `0` | `1` |
| 30 | `tests/test_h_s3_15_ward_subject_ended_no_closure.py` | `H-S3-15` | Badge I | `tier-2` | `0` | `1` |
| 31 | `tests/test_h_s4_01_pre_tea_split_deadlock.py` | `H-S4-01` | Badge I | `tier-1` | `0` | `1` |
| 32 | `tests/test_h_s4_02_mode1_reorg_predecessor_bypass.py` | `H-S4-02` | Badge I | `tier-1` | `0` | `1` |
| 33 | `tests/test_h_s4_03_warm_handover_tea_bypass.py` | `H-S4-03` | Badge I | `tier-1` | `0` | `1` |
| 34 | `tests/test_h_s4_04_h_formation_cascade_bypass.py` | `H-S4-04` | Badge I | `tier-1` | `0` | `1` |
| 35 | `tests/test_h_s4_05_revocable_0x0b_bypass_and_masking.py` | `H-S4-05` | Badge I | `tier-1` | `0` | `1` |
| 36 | `tests/test_h_s4_06_fraud_rec_b_inclusion_contradiction.py` | `H-S4-06` | Badge I | `tier-1` | `0` | `1` |
| 37 | `tests/test_h_s4_07_gossip_handover_asymmetry.py` | `H-S4-07` | Badge I | `tier-1` | `0` | `1` |
| 38 | `tests/test_h_s4_08_termination_mempool_depth_inversion.py` | `H-S4-08` | Badge I | `tier-2` | `0` | `1` |
| 39 | `tests/test_h_s4_09_dormant_pin_bricking_and_subset_dos.py` | `H-S4-09` | Badge I | `tier-2` | `0` | `1` |
| 40 | `tests/test_h_s4_10_sp_cands_rollback_and_anchor_target.py` | `H-S4-10` | Badge I | `tier-2` | `0` | `1` |
| 41 | `tests/test_h_s4_11_notary_release_spec_refusal_omissions.py` | `H-S4-11` | Badge II | `tier-2` | `0` | `1` |
| 42 | `tests/test_h_s4_12_assent_key_only_preauth_and_party_name.py` | `H-S4-12` | Badge I | `tier-2` | `0` | `1` |
| 43 | `tests/test_h_s4_13_log_tracked_overlay_and_unpinned_notary.py` | `H-S4-13` | Badge II | `tier-2` | `0` | `1` |
| 44 | `tests/test_h_s4_14_log_head_vout_schema_contradiction.py` | `H-S4-14` | Badge I | `tier-2` | `0` | `1` |
| 45 | `tests/test_h_s5_01_r85_dp_pool_coupling.py` | `H-S5-01` | Badge II | `tier-2` | `0` | `1` |
| 46 | `tests/test_h_s5_02_agent_halt_keying.py` | `H-S5-02` | Badge II | `tier-2` | `0` | `1` |
| 47 | `tests/test_h_s5_03_session_open_riskclass_and_close_quotas.py` | `H-S5-03` | Badge I | `tier-2` | `0` | `1` |
| 48 | `tests/test_h_s5_04_bearer_row_caps_and_refusals.py` | `H-S5-04` | Badge II | `tier-2` | `0` | `1` |
| 49 | `tests/test_h_s5_05_step55_pre_grant_writes.py` | `H-S5-05` | Badge II | `tier-2` | `0` | `1` |
| 50 | `tests/test_h_s5_07_settlement_orphan_quota_resurrection.py` | `H-S5-07` | Badge I | `tier-1` | `0` | `1` |
| 51 | `tests/test_h_s5_08_recovery_boundary_header_time.py` | `H-S5-08` | Badge I | `tier-2` | `0` | `1` |
| 52 | `tests/test_h_s5_09_nonclosing_seal_spent_contradiction.py` | `H-S5-09` | Badge II | `tier-2` | `0` | `1` |
| 53 | `tests/test_h_s5_10_mail_read_actual_meta_trigger.py` | `H-S5-10` | Badge II | `tier-2` | `0` | `1` |
| 54 | `tests/test_h_s5_11_federation_phase1_reservation_spec.py` | `H-S5-11` | Badge II | `tier-2` | `0` | `1` |
| 55 | `tests/test_h_s5_13_migration_absent_utxo_and_hints_cap.py` | `H-S5-13` | Badge I | `tier-1` | `0` | `1` |
| 56 | `tests/test_h_s5_14_manifest_product_prefix_traversal.py` | `H-S5-14` | Badge I | `tier-2` | `0` | `1` |
| 57 | `tests/test_h_s5_15_rc1_gate_maturity_and_ssh_list.py` | `H-S5-15` | Badge I | `tier-3` | `0` | `1` |
| 58 | `tests/test_h_x_01_session_terminate_gate.py` | `H-X-01` | Badge I | `tier-1` | `0` | `1` |
| 59 | `tests/test_h_x_03_sl_iden_003_spec_contradiction.py` | `H-X-03` | Badge II | `tier-2` | `0` | `1` |
| 60 | `tests/test_h_x_05_rebound_autonomous_contract_lockout.py` | `H-X-05` | Badge I | `tier-2` | `0` | `1` |
| 61 | `tests/test_h_x_06_runner_contract_abi_omissions.py` | `H-X-06` | Badge I | `tier-2` | `0` | `1` |
| 62 | `tests/test_r2_s1_01_encoded_slash_traversal.py` | `R2-S1-01` | Badge I | `tier-2` | `0` | `1` |
| 63 | `tests/test_r2_s2_01_cold_observer_step4b_0x13_blindness.py` | `R2-S2-01` | Badge I | `tier-1` | `0` | `1` |
| 64 | `tests/test_r2_s3_01_post_emanc_b1_update_revokes_state4.py` | `R2-S3-01` | Badge I | `tier-2` | `0` | `1` |
| 65 | `tests/test_r2_s3_02_same_block_pre_0x13_0x10_cancel.py` | `R2-S3-02` | Badge I | `tier-2` | `0` | `1` |
| 66 | `tests/test_r2_s3_03_0x0c_unindexed_non_namestr_bricks.py` | `R2-S3-03` | Badge I | `tier-2` | `0` | `1` |
| 67 | `tests/test_r2_s3_04_0x13_maturity_h_overcap_off_by_one.py` | `R2-S3-04` | Badge I | `tier-2` | `0` | `1` |
| 68 | `tests/test_r2_s5_01_journal_optional_module_subkinds.py` | `R2-S5-01` | Badge I | `tier-2` | `0` | `1` |
| 69 | `tests/test_r2_x_01_ticket_embedded_sig.py` | `R2-X-01` | Badge I | `tier-2` | `0` | `1` |
| 70 | `tests/test_r2_x_02_guardian_offcurve_code.py` | `R2-X-02` | Badge I | `tier-2` | `0` | `1` |
