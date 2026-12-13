# SealLink `v1.0.0-draft.27` — Phase 2 Python Reference Differential Audit & Engineering Viability Report

## 1. Executive Summary & Audit Isolation

- **Audited Target:** Pinned SealLink `v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`, **0 diff** on all upstream files) — covering the Python reference implementation, RPC adapter, conformance harness, lint, mutation-audit, vector generators, publication scripts, and RC release-gate stack under `tools/`, `conformance/`, and `vectors/`.
- **Strict Phase-1 -> Phase-2 Barrier:** Phase 2 began strictly **after** Phase 1 was locked as immutable audit artifacts in this repository (`41679a59` Lean 4 `SpecModel` + manifests, `6c1b1d75` `lean/spec-attestation.json` with `spec_attestation_sha256 = 4480a6324cf4ad499b01da1bd14babc8d0253def6df888cd1b217ddb661a6ccc`, `c2dde4e8` `phase1-formal-spec-audit.md`). Zero Phase-1 specification/schema findings (`SBUG-001`–`SBUG-020`) were modified or re-filed as code defects.
- **Audit Coverage & Evidence Discipline:** Five parallel read-only audit slices (`tools/seallink_ref.py`; `tools/seallink_verifier.py` L1–17,000; `tools/seallink_verifier.py` L17,001–33,529; `tools/nc_rpc_adapter.py` + `conformance/traces-regtest/run_traces_regtest.py` + `conformance/p2a-regtest/p2a_peer.py`; and `tools/verify_rc1_gate.py` + `speclint.py` + `mutation_audit.py` + `build_bundle.py` + `build_site.py` + 34 vector generator scripts) were examined statically and checked via isolated stdlib `python3 -B` commands against pinned `bff37882`. Each entry in Section 3 explicitly records its **evidence category** (direct entrypoint call, class/helper call, mocked adapter call, isolated source-fragment probe, parser/schema differential, or static AST/line-order check).
- **Headline Code-Defect Findings (`BUG-001`–`BUG-033`, strictly separate from Phase-1 `SBUG-001`–`SBUG-020`):**
  - **`33` verified Python implementation, harness, lint, and standalone gate discrepancies** (`1` P0, `4` P1, `28` P2 after defensive severity re-triage):
    - **`1` P0 (Critical Durability / Quota-Accounting Defect):** `BUG-001` — while the public `commit_result` entrypoint checks for an unsettled reservation (`21377-21408`), direct `FencedJournal.append('settlement', ...)` and durable `replay_persisted_entries()` (`1429-1445`) accept orphan, duplicate, and post-recovery burned settlements (`2113-2127`), erasing `quotas_used` down to `0` and overwriting `terminal_invocations` instead of failing closed (`JOURNAL_LOST` on persisted replay; rejection on direct append).
    - **`4` P1 (High Conformance / Security-Boundary Defects):** `BUG-002` (uncleared `recovery` drops monotonic `H5-04` boundary height/header time), `BUG-003` (`admit_and_reserve` omits Step 3a pre-chain `WIRE_MEMBER` for forbidden `window_only` fields), `BUG-004` (`verify_migration(mode='stage')` passes `journal=None`, admitting a rolled-back `seq=1` manifest signed by a retired `receipt_key` and skipping durable `SUBJECT_ENDED` closure lookup), and `BUG-009` (`verify_rc1_gate.normalize_normative_file` globally replaces release-tag URL prefixes across the two conformance-schema files, masking non-`$id`/`$ref` mutations during promotion).
    - **`28` P2 (Medium Conformance, Defensive Validation, Adapter Policy/Availability, Harness, Lint & Standalone Gate Hardening):** `BUG-005`–`BUG-008`, `BUG-010`, and `BUG-011`–`BUG-033` (including five items re-triaged from initial P1 to P2 after defensive review: caller-carried cursor validation `BUG-005`, wire `next_cursor` equality mitigated by verifier-returned cursor `BUG-006`, intentional stricter adapter clock configuration `BUG-007`, conservative fail-closed availability failure in `pre_effect_recheck` `BUG-008`, and standalone ordinary RC `SHA256SUMS` gate hardening where release CI already carries compensating checks `BUG-010`).
- **Headline Engineering Viability Verdict (detailed in Section 5):** **CONSTRAIN & DECOUPLE IMMEDIATELY — DO NOT USE AS PRODUCTION CODE OR SOLE NORMATIVE ORACLE; PRESERVE HIGH-VALUE RELEASE/REGTEST/RAW-PARSING ASSETS WHILE PROGRESSIVELY REPLACING THE MONOLITHIC VERIFIER WITH CLEAN-ROOM GO & RUST IMPLEMENTATIONS FOR RC1.**

## 2. Quantitative Forensics of the Python Reference Ecosystem

Static AST and source inspection of pinned `bff37882` shows that the repository currently houses **160,063 lines of Python across 44 files** plus **139.2 MB (`139,217,769` bytes; `103,734` lines across `11` JSON vector files)**. Note that `CONFORMANCE.md:76-78` already excludes the Python tooling from the 41-file normative specification digest; the operational coupling arises through vector generation, conformance runners, and release workflows:

| File / Group | Files | Physical LOC | Functions / Classes | Largest Single Routine | Key Maintainability Observation |
|---|---:|---:|---:|---|---|
| `tools/seallink_verifier.py` | 1 | 33,529 | 338 funcs / 20 classes | `self_test`: **7,712 LOC**; `verify_origin_and_status`: **3,266 LOC** | `Tier1Verifier` spans `21,968` LOC (`11` direct methods of `380–739` LOC); `9,036` LOC (`26.9%`) is embedded test functions (`self_test` `7,712` + `_self_test_impl` `1,324`) |
| `tools/seallink_ref.py` | 1 | 9,151 | 246 funcs / 1 class | `_self_test_impl`: **3,157 LOC** | `34.5%` embedded test code; variable-time pure-Python secret crypto; valuable binary-safe raw Namecoin parser (`2742–2808`); abbreviated clause-digest check (`6386–6387`) |
| `conformance/traces-regtest/run_traces_regtest.py` | 1 | 6,939 | 63 funcs / 1 class | `run_trace_09`: **1,034 LOC** | Valuable live two-node Namecoin regtest integration; tightly coupled via `708` `sl.*` + `115` `sv.*` calls and private internals (`_N`, `_G`, `_point_mul`, `_verify_0x14_utxo_chain`) |
| `tools/nc_rpc_adapter.py` | 1 | 6,347 | 119 funcs / 1 class | `self_test`: **3,201 LOC**; `build_chain_view`: **980 LOC** | `50.4%` embedded mock self-test; valuable raw Namecoin observation/decoding (`1464,1612`); duplicated initial vs recheck spend logic (`BUG-008`) |
| `tools/gen_vectors.py` | 1 | 4,561 | 20 funcs / 0 classes | `build_wire_vectors`: **939 LOC** | Imports both `seallink_ref` and `seallink_verifier`; computes expected JCS/IDs/commitments and Trace 04 `journal_writes` from the reference modules |
| `tools/speclint.py` | 1 | 3,437 | 31 funcs / 0 classes | `main`: **1,635 LOC** | Strong registry/schema/canonical-NDJSON producer checks (`3054–3314`), but no semantic cross-document contradiction checker (`0/20` Phase-1 SBUG coverage) and harness-synthesized refusal (`BUG-029`) |
| `tools/verify_rc1_gate.py` | 1 | 2,378 | 41 funcs / 0 classes | `run_self_test`: **623 LOC** | Strong signer grammar (`537–611,794–869`), SSHSIG OpenSSH verification (`935–980`), git mode/path checks (`228–265,1023–1055`), and promotion checks; global URL regex on two conformance schemas (`BUG-009`) |
| `tools/mutation_audit.py` | 1 | 2,280 | 36 funcs / 0 classes | `enumerate_sites`: **434 LOC** | Supplementary mutation-assurance runner; subprocess path classifies signal crashes as `semantic_fail` (`BUG-032`) |
| `tools/build_site.py` | 1 | 1,887 | — | — | Non-normative website publication tooling (separate from vector generators; tied to site deployment workflows) |
| `tools/build_bundle.py` + `conformance/p2a-regtest/p2a_peer.py` | 2 | 455 | 13 funcs / 0 classes | `build_bundle`: **151 LOC** | Compact, focused documentation publisher (`331` LOC) and standalone two-node P2A relay control (`124` LOC, `100,000` base units) |
| `tools/build_*.py` vector generators (`29` draft/mut + `2` boundary/branch + `2` refusal/security) | 33 | 89,099 | — | `build_draft26_mut_pack.py`: **8,422 LOC** | Together with `gen_vectors.py` (`4,561` LOC), all **34/34 actual vector generators (`93,660` LOC)** directly import both `seallink_ref` and `seallink_verifier` |
| **Total Python Codebase** | **44** | **160,063** | — | — | **15,394 LOC of embedded test spans across 3 core modules; 34/34 vector generators import both reference modules** |

Exact vector-generator breakdown (`34` files, `93,660` LOC, excluding `build_site.py` `1,887` LOC):
- `29` draft-numbered and draft-19 mutation builders: `78,829` LOC
- `2` boundary and branch builders: `3,544` LOC (subtotal `31` draft/mutation/boundary/branch builders: `82,373` LOC)
- `2` refusal-matrix and security-suite builders: `6,726` LOC
- `1` `gen_vectors.py`: `4,561` LOC

### 2.1 Embedded `self_test()` & Implementation-Coupled Mutation Coverage Forensics
Inspection of `tools/seallink_verifier.py:24488-33525` (`9,036` LOC across `self_test:24488-32199` [`7,712` lines] and `_self_test_impl:32202-33525` [`1,324` lines], `26.9%` of the file) illustrates why high line-level mutation kill scores (**100.0%** full-suite, **84.97%** portable verifier against an **84.5%** CI floor in `conformance/floor.json`, and **30.65%** portable reference primitives per `.github/workflows/release.yml:421`) do not guarantee completeness against specification contradictions or missing behavioral invariants (`BUG-001`–`BUG-006`):
- **No external vector loading in embedded tests:** `0` references to `vectors/`; inline fixtures invoke `seallink_ref` via **2,075 direct calls** (`2,170` attribute references to `sl.*`).
- **Test-time global registry overrides:** Mutates global `ACTION_PROFILES` across **6 assignments** (**3 overrides** at `27370, 32031, 32638` paired with **3 restorations** at `27386, 32038, 32669`), including stripping `required_quotas` on `agent/session` (`32031, 32638`) to reach duration-only branches (`20008-20011, 23034, 23079`) that are unreachable under the production `registry/actions.json` (`SBUG-020`).
- **Implementation-coupled test hooks:** Passes `enforce_schemas=False` at **13 executable keyword-argument sites** (`20` textual occurrences) and `validate_entry=False` at **6 executable sites**; patches `ReadOnlyJournalOverlay.commit` (`1` override at `32549` + `1` restoration at `32567`); defines **13** test-only subclasses (spanning instrumentation, fault injection, and check overrides); performs **619 AST accesses** to underscore-prefixed private attributes across **596 source lines**; and contains **41** `kills L...` annotations across **37 lines**.
- **Documented coverage limitations:** `_self_test_impl:32592-32597` exercises a specific Tier-2 rejection branch with `enforce_schemas=False` and an `at_height_snapshot` at `height == at_height == 1`, leaving the `BUG-005` cursor-validation gap unexercised. Likewise, `self_test:32334-32349` tests settlement reconciliation only when an unsettled reservation already exists, leaving `BUG-001` (orphan, duplicate, and recovery-burned settlements on direct `append`/`replay_persisted_entries`) uncovered.

## 3. Verified Phase-2 Python Code Defect Catalog (`BUG-001`–`BUG-033`)

Every entry below violates an **unambiguous** pinned `bff37882` specification clause, closed schema, runner contract, or locked Phase-1 formal invariant (zero overlap with locked Phase-1 `SBUG-001`–`SBUG-020`). Each finding specifies its exact **Evidence Category**; all printed stdlib `python3 -B` commands below were verified to execute cleanly with exit code `0` on pinned `bff37882` (catching expected exceptions where noted).

### 3.1 Summary Matrix (`1 P0`, `4 P1`, `28 P2`)

| ID | Sev | Pinned File & Lines (`bff37882`) | Evidence Category | Summary |
|---|---|---|---|---|
| `BUG-001` | **P0** | `tools/seallink_verifier.py:1429-1445,1714-1748,1902-1949,2113-2127` | Direct class/replay API (`FencedJournal.append` + `replay_persisted_entries`) | FencedJournal.append('settlement') and replay_persisted_entries() accept orphan, duplicate, and post-recovery burned settlements, double-refunding quotas_used and overwriting terminal_invocations |
| `BUG-002` | **P1** | `tools/seallink_verifier.py:2105-2112,2128-2134` | Direct class API (`FencedJournal.append`) | FencedJournal.append('recovery'/'boundary') drops monotonic boundary_height and boundary_header_time advancement when uncleared |
| `BUG-003` | **P1** | `tools/seallink_verifier.py:19582-19644,19743-19744,20692-20695` | Direct public entrypoint (`Tier1Verifier.admit_and_reserve`) | admit_and_reserve omits Step 3a pre-chain WIRE_MEMBER refusal for forbidden issuance_txid/batch_proof on window_only proof_path entries |
| `BUG-004` | **P1** | `tools/seallink_verifier.py:5653-5676,7254-7258,23181-23182,23274-23360` | Direct public entrypoint (`verify_migration`, `MANIFEST_ROLLBACK`) + static control-flow trace (`SUBJECT_ENDED`) | verify_migration(mode='stage') passes journal=None to resolve_manifest and _verify_rebound_pin, bypassing MANIFEST_ROLLBACK and durable closure lookups |
| `BUG-005` | **P2** | `tools/seallink_verifier.py:17160-17164,17176-17212` | Direct public entrypoint (`Tier1Verifier.verify_tier2_name_history_page`) | verify_tier2_name_history_page skips caller-carried expected_cursor.at_height_snapshot validation and admits unknown_unspent_spk when expected_cursor.height <= at_height |
| `BUG-006` | **P2** | `tools/seallink_verifier.py:17482,17565-17587` | Direct public entrypoint (`Tier1Verifier.verify_tier2_name_history_page`) | verify_tier2_name_history_page accepts continuation pages whose wire next_cursor omits mandatory at_height_snapshot after crossing at_height |
| `BUG-007` | **P2** | `tools/nc_rpc_adapter.py:703-726,2841-2856,3096-3111,4645-4663` | Mocked adapter entrypoint (`ColdNamecoinObserver.build_chain_view`) | ColdNamecoinObserver._resolve_credible_utc_interval makes optional credible_utc_interval mandatory on non-ward snapshots |
| `BUG-008` | **P2** | `tools/nc_rpc_adapter.py:1222-1234,2275-2291,2966-2993,3015-3019,3100-3107` | Mocked adapter entrypoint (`ColdNamecoinObserver.pre_effect_recheck`) | ColdNamecoinObserver.pre_effect_recheck sets require_spender_tx=True unconditionally, turning old simple revocable seal spends into node_reachable=False |
| `BUG-009` | **P1** | `tools/verify_rc1_gate.py:417-443,1202-1220,1316-1318` | Direct module helper (`verify_rc1_gate.normalize_normative_file`) | verify_rc1_gate.normalize_normative_file globally replaces release-tag URL prefixes across the two conformance-schema files, masking non-$id/$ref mutations during promotion |
| `BUG-010` | **P2** | `tools/verify_rc1_gate.py:1239-1273,1457-1465` | Isolated source-fragment probe (`verify_rc1_gate.py:1457-1465`) | verify_rc1_gate standalone ordinary RC path skips conformance/traces-regtest/SHA256SUMS reconciliation |
| `BUG-011` | **P2** | `tools/seallink_ref.py:3338-3361` | Direct helper call (`seallink_ref.validate_predicate`) | seallink_ref.validate_predicate omits 512-char length bound on eq/in/not_in and LF exclusion on all five string operators |
| `BUG-012` | **P2** | `tools/seallink_ref.py:3499-3521,3730` | Direct helper call (`seallink_ref.check_whole_parent_budget_r85`) | seallink_ref.check_whole_parent_budget_r85 joins returned quota tuple keys with unescaped '\|', colliding distinct custom quotas |
| `BUG-013` | **P2** | `tools/seallink_ref.py:368-402,557-559,620-628` | Private helper probe (`seallink_ref._collect_depth_and_value_errors`) | seallink_ref._collect_depth_and_value_errors omits the Step 4a AST container depth <= 16 check |
| `BUG-014` | **P2** | `tools/seallink_verifier.py:3211-3266,3285-3325` | Private helper probe (`Tier1Verifier._extract_slnk_bytes_strict`) | Tier1Verifier._collect_rec_opreturns counts duplicate identical indexed SLNK entries in opreturns[] as separate outputs |
| `BUG-015` | **P2** | `tools/seallink_verifier.py:2730-2903,5605-5625` | Direct public entrypoint (`Tier1Verifier.resolve_manifest`) | Tier1Verifier._verify_object_wire checks expected_type after optional-module and schema gates, returning ACTION_UNSUPPORTED instead of Step 6 WIRE_TYPE |
| `BUG-016` | **P2** | `tools/seallink_verifier.py:19156-19165` | Private helper probe (`Tier1Verifier._check_target_authority`) | Tier1Verifier._check_target_authority uses falsy `or` on station_slot_bindings[target], falling through to bare slot key when target is revoked to [] |
| `BUG-017` | **P2** | `tools/nc_rpc_adapter.py:703-723,2855,3111` | Private helper probe (`ColdNamecoinObserver._resolve_credible_utc_interval`) | ColdNamecoinObserver._resolve_credible_utc_interval accepts values exceeding uint53 (2^53 - 1) |
| `BUG-018` | **P2** | `tools/nc_rpc_adapter.py:935-955,2049,2941` | Private helper probe with mocked RPC (`_poll_comparison_peers`) | ColdNamecoinObserver._poll_comparison_peers substitutes lagging peer bestblockhash as hash_at_tip while marking peer healthy=True |
| `BUG-019` | **P2** | `tools/nc_rpc_adapter.py:957-961,2042-2049,2841-2856` | Mocked adapter entrypoint (`ColdNamecoinObserver.build_chain_view`) | ColdNamecoinObserver.build_chain_view executes cold getblockhash(0) genesis lookup outside the closing observation bracket |
| `BUG-020` | **P2** | `tools/nc_rpc_adapter.py:1440-1478,1675-1792` | Private helper probe with mocked RPC (`_discover_name_lineages`) | ColdNamecoinObserver omits observed trailing spk_hex on unsupported_script owner_policy records |
| `BUG-021` | **P2** | `tools/nc_rpc_adapter.py:117-132,1353-1355,1491-1493,1823-1825` | Private helper probe (`ColdNamecoinObserver._txd_to_view`) | Module-level nc_rpc_adapter._extract_opreturns emits optional opreturns arrays exceeding schema maxItems=64 |
| `BUG-022` | **P2** | `conformance/traces-regtest/run_traces_regtest.py:261-293` | Private harness helper (`run_traces_regtest._bip143_sighash`) | run_traces_regtest._bip143_sighash hashes all outputs instead of the matching-index output for SIGHASH_SINGLE |
| `BUG-023` | **P2** | `conformance/traces-regtest/run_traces_regtest.py:4240-4250` | Isolated extraction-fragment probe (`run_traces_regtest.py:4243-4246`) | run_traces_regtest._extract_header_proof leaves AuxPoW parsed_nonce=0 on no-magic merged-mining commitments with nonzero nonce |
| `BUG-024` | **P2** | `conformance/traces-regtest/run_traces_regtest.py:4257-4272` | Parser differential on archived Trace 09 output (`parse_name_output_raw` vs `parse_name_output`) | run_traces_regtest._extract_spv_proof calls strict authoring parse_name_output instead of consensus-raw parse_name_output_raw |
| `BUG-025` | **P2** | `conformance/traces-regtest/run_traces_regtest.py:3064-3088,3090-3103` | Static AST vs JSON Schema comparison (`profile-agent.schema.json`) | Trace 04 binds receipts to a schema-incompatible AgentGuardianMessageResult missing 3 required fields with 2 unknown fields and non-JCS frame digest |
| `BUG-026` | **P2** | `conformance/traces-regtest/run_traces_regtest.py:2593-2624,3071-3103` | Static source line-order inspection (`run_traces_regtest.py`) | Traces 03 (single-use) and 04 construct and sign outcome='executed' receipts BEFORE calling admit_and_reserve() |
| `BUG-027` | **P2** | `tools/verify_rc1_gate.py:72-75,417-428` | Direct module helper (`verify_rc1_gate.normalize_normative_file`) | verify_rc1_gate.normalize_normative_file rejects valid compact JSON schemas having sibling properties on the root $id line |
| `BUG-028` | **P2** | `tools/verify_rc1_gate.py:1467-1474,1518-1524` | Isolated source-fragment probe (`verify_rc1_gate.py:1467-1474`) | verify_rc1_gate --ndjson boundary counts arbitrary non-canonical lines via splitlines() without validating row schema or suite coverage |
| `BUG-029` | **P2** | `tools/speclint.py:1278-1295, tools/mutation_audit.py:1660-1679` | Isolated source-fragment probe (`speclint.py:1281-1300`) | speclint and mutation_audit synthesize GRANT_TEXT_FORBIDDEN in the harness from ACTION_PROFILES instead of invoking the Step 11b domain verifier |
| `BUG-030` | **P2** | `tools/speclint.py:1119-1256` | Isolated source-fragment probe (`speclint.py:1120-1256`) | speclint ledger runner never reads or asserts cpfp_anchor P2A integrity constants |
| `BUG-031` | **P2** | `tools/build_security_suite.py:561-575,597-611` | Isolated source-fragment probe (`build_security_suite.py:564-575,601-611`) | build_security_suite restart_recovery runner drops raw_input_hex and executed_resource_path when invoking verify_invocation |
| `BUG-032` | **P2** | `tools/mutation_audit.py:1210-1234,1824-1834,1906,1966-1980` | Private helper probe (`mutation_audit._classify_outcome`) | mutation_audit subprocess classifier counts signal-killed crashes (e.g. SIGSEGV returncode=-11) as strict semantic mutation kills |
| `BUG-033` | **P2** | `tools/speclint.py:539-561` | Isolated source-fragment probe (`speclint.py:548-560`) | speclint Trace 03 balance check ignores extra unexpected quota buckets in quotas_used |

### 3.2 Critical & High Severity Defects (`BUG-001`–`BUG-004`, `BUG-009` — Full Reproducers)

#### BUG-001 (`P0`) — FencedJournal.append('settlement') and replay_persisted_entries() accept orphan, duplicate, and post-recovery burned settlements, double-refunding quotas_used and overwriting terminal_invocations
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:1429-1445,1714-1748,1902-1949,2113-2127`
- **Violated Normative Clause:** `SPEC-06 §2.2 (SPEC-06:75-82), SPEC-06 §6(5)-(6) (SPEC-06:218-219)`
- **Evidence Category:** Direct class/replay API (`FencedJournal.append` + `replay_persisted_entries`)
- **Root Cause:** While the public `commit_result` entrypoint checks for an unsettled reservation at `seallink_verifier.py:21377-21408`, direct `FencedJournal.append('settlement', ...)` and durable `replay_persisted_entries()` (`1429-1445`) gate 1-to-1 settlement reconciliation on `if isinstance(u_res_chk, dict):` (`L1718`). When `invocation_id` is absent from `unsettled_reservations` (duplicate settlement, orphan settlement, or a reservation burned by `recovery` at `2113-2127`), validation skips `L1718-1748` and `L1912-1945` subtracts `released` from `quotas_used` and overwrites `terminal_invocations[inv_id]`.
- **Concrete Impact:** On restart/replay (`SPEC-06:218-219`), corrupted or tampered persisted journals replay cleanly (`store_readable=True`, `check_continuity() is None`) instead of failing closed `JOURNAL_LOST`, erasing consumed quota buckets down to `0` and overwriting terminal receipts/outcomes. Direct `FencedJournal.append('settlement', ...)` likewise accepts invalid settlements instead of rejecting them.
- **Expected:** Direct `append('settlement', ...)` rejects duplicate/orphan/post-recovery settlements; persisted `replay_persisted_entries(...)` fails closed (`JOURNAL_LOST`) instead of accepting corrupted entries (`quotas_used[bk]` should stay `25` and `inv1` remain `executed`).
- **Observed (reproduced on `bff37882`):** `True None 0 refused refused` (duplicate, orphan, and recovery-burned settlements all accepted on live append and replay; `quotas_used` erased to `0`; `terminal_invocations[inv1]` overwritten and `inv3` settled post-recovery).
```bash
python3 -B -c '
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; SC = ("main", G); H = lambda s: sl.sha256(s.encode()).hex()
gid, inv1, inv2, inv3 = H("g"), H("i1"), H("i2"), H("i3")
rl = lambda a: {"account": "own", "amount": str(a), "bucket_id": "term", "grant_id": gid, "quota_kind": "seallink/count", "resource": "mailbox:id/a:w", "unit": "messages", "window": "term"}
sl_ = lambda s, r: {"account": "own", "bucket_id": "term", "grant_id": gid, "quota_kind": "seallink/count", "released": str(r), "resource": "mailbox:id/a:w", "settled": str(s), "unit": "messages", "window": "term"}
j = sv.FencedJournal(H("j"), chain_scope=SC)
j.append("reservation", {"action": "mail/send", "expires_at": 2000, "grant_id": gid, "invocation_id": inv1, "nonce": H("n1"), "recorded_at": 1000, "reservations": [rl(10)]})
j.append("reservation", {"action": "mail/send", "expires_at": 2000, "grant_id": gid, "invocation_id": inv2, "nonce": H("n2"), "recorded_at": 1001, "reservations": [rl(10)]})
j.append("reservation", {"action": "mail/send", "expires_at": 2000, "grant_id": gid, "invocation_id": inv3, "nonce": H("n3"), "recorded_at": 1001, "reservations": [rl(10)]})
j.append("settlement", {"grant_id": gid, "invocation_id": inv1, "outcome": "executed", "receipt_sha256": H("r1"), "recorded_at": 1002, "settlements": [sl_(5, 5)]})
j.append("settlement", {"grant_id": gid, "invocation_id": inv1, "outcome": "refused", "receipt_sha256": H("r2"), "recorded_at": 1003, "settlements": [sl_(5, 5)]})
j.append("settlement", {"grant_id": gid, "invocation_id": H("orphan"), "outcome": "refused", "receipt_sha256": H("r3"), "recorded_at": 1004, "settlements": [sl_(0, 10)]})
ch = sv.ChainView({"blocks": {H("b10"): 10}, "block_times": {"10": 9000}, "genesis": G, "network": "main", "tip_height": 10})
j.append("recovery", {"boundary_header_time": 9000, "boundary_height": 10, "fenced_at": 1005, "new_write_token": 2, "prev_write_token": 1}, chain=ch)
j.append("settlement", {"grant_id": gid, "invocation_id": inv3, "outcome": "refused", "receipt_sha256": H("r4"), "recorded_at": 1006, "settlements": [sl_(0, 10)]})
rep = sv.FencedJournal.replay_persisted_entries(j.journal_id, j.entries, chain_scope=SC, witness_pos=j.pos, witness_commitment=j.commitment)
bk = (f"own:{gid}", ("seallink/count", "mailbox:id/a:w", "messages", "term"), "term")
print(rep.store_readable, rep.check_continuity(), rep.quotas_used[bk], rep.terminal_invocations[inv1]["outcome"], rep.terminal_invocations[inv3]["outcome"])
'
```

#### BUG-002 (`P1`) — FencedJournal.append('recovery'/'boundary') drops monotonic boundary_height and boundary_header_time advancement when uncleared
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:2105-2112,2128-2134`
- **Violated Normative Clause:** `SPEC-06 §6(5) (SPEC-06:215 H5-04); lean/SealLinkD27/Journal.lean:219-240`
- **Evidence Category:** Direct class API (`FencedJournal.append`)
- **Root Cause:** Both `recovery` (L2107-2112) and `boundary` (L2129-2134) only advance `recovery_boundary_height` / `recovery_boundary_header_time` when `header_time > fenced_at + 7200`, discarding the monotonic `max(existing, new)` update while uncleared.
- **Concrete Impact:** Immediately after an uncleared `recovery(boundary_height=500, boundary_header_time=8200, fenced_at=1000)`, `recovery_boundary_height` remains `None`; if followed by a clearing `boundary(block_height=499, header_time=8201)` against a reorged fork with monotonic `block_times` (`499->8201, 500->8202`), `recovery_boundary_height` settles at `499` instead of `max(500, 499) == 500`, weakening the single-use spend cutoff.
- **Expected:** `after_recovery: 500 8200 False` then `after_boundary: 500 True` (`max(500, 499) == 500`).
- **Observed (reproduced on `bff37882`):** `after_recovery: None None False` then `after_boundary: 499 True` (uncleared `recovery` dropped `boundary_height=500`).
```bash
python3 -B -c '
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; H = lambda s: sl.sha256(s.encode()).hex()
j = sv.FencedJournal(H("j3"), chain_scope=("main", G))
j.append("recovery", {"boundary_header_time": 8200, "boundary_height": 500, "fenced_at": 1000, "new_write_token": 2, "prev_write_token": 1})
print("after_recovery:", j.recovery_boundary_height, j.recovery_boundary_header_time, j.recovery_boundary_cleared)
ch = sv.ChainView({"blocks": {H("b499"): 499, H("b500"): 500}, "block_times": {"499": 8201, "500": 8202}, "genesis": G, "network": "main", "tip_height": 500})
j.append("boundary", {"block_hash": H("b499"), "block_height": 499, "header_time": 8201}, chain=ch)
print("after_boundary:", j.recovery_boundary_height, j.recovery_boundary_cleared)
'
```

#### BUG-003 (`P1`) — admit_and_reserve omits Step 3a pre-chain WIRE_MEMBER refusal for forbidden issuance_txid/batch_proof on window_only proof_path entries
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:19582-19644,19743-19744,20692-20695`
- **Violated Normative Clause:** `SPEC-06 §1.4 (SPEC-06:46), SPEC-06 §4 Step 3a (SPEC-06:134,160)`
- **Evidence Category:** Direct public entrypoint (`Tier1Verifier.admit_and_reserve`)
- **Root Cause:** Step 3a resolves `proof_path` grants without checking `revocation.mode == 'window_only'` entries for forbidden `issuance_txid`/`batch_proof`; the check runs only inside Step 6 (L20692-20695).
- **Concrete Impact:** Malformed `window_only` invocations return Step 4/5/5.5/5.6 refusals (`CHAIN_TIP_STALE`, `JOURNAL_FENCED`, `WIRE_SIGNATURE`, etc.) instead of deterministic Step 3a `WIRE_MEMBER`.
- **Expected:** `WIRE_MEMBER` (Step 3a pre-chain refusal).
- **Observed (reproduced on `bff37882`):** `CHAIN_TIP_STALE` (Step 4 ran before Step 3a checked `window_only`).
```bash
python3 -B -c '
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_genesis=G, require_jsonschema=False, allow_window_only=True)
sk_i, sk_r, sk_e = sl.deterministic_privkey("i"), sl.deterministic_privkey("r"), sl.deterministic_privkey("e")
gp = {"capabilities": [{"action": "mail/read", "target": "mailbox:id/a:w"}], "executor": {"key": sl.xonly_pubkey(sk_e), "name": "id/e"}, "genesis": G, "issuer": {"name": "id/a", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sk_i)}, "registration": {"txid": H("reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(sk_i)]}}, "network": "main", "not_after_height": 110, "not_before_height": 100, "recent_block": H("rb"), "recipient": {"key": sl.xonly_pubkey(sk_r), "mode": "key"}, "revocation": {"mode": "window_only"}, "type": "seallink-grant/1"}
ge = sl.sign_envelope(gp, [sk_i]); gid = sl.object_id(gp)
ip = {"action": "mail/read", "arguments": {"folder": "inbox", "max_bytes": "1024", "msg_id": "m1"}, "executor": gp["executor"], "exp": 8000, "genesis": G, "iat": 1000, "network": "main", "nonce": H("n"), "proof_path": [{"grant_id": gid, "issuance_txid": H("forbid")}], "target": "mailbox:id/a:w", "type": "seallink-invocation/1"}
ie = sl.sign_envelope(ip, [sk_r])
ch = sv.ChainView({"best_header_height": 105, "blocks": {H("b"): 105, H("rb"): 95}, "clock_watermark": 1000, "comparison_peers": [{"hash_at_tip": H("b"), "healthy": True, "height": 105, "id": "p1"}], "genesis": G, "in_ibd": False, "network": "main", "node_reachable": True, "now": 7000, "observation_bracket": {"consistent": True, "end": {"hash": H("b"), "height": 105}, "start": {"hash": H("b"), "height": 105}}, "tip_first_sight": 100, "tip_hash": H("b"), "tip_header_time": 100, "tip_height": 105, "txindex": True})
print(v.admit_and_reserve(ie, {"grants": [ge]}, ch, sv.FencedJournal(H("j"), chain_scope=("main", G)), gp["executor"]).refusal_code)
'
```

#### BUG-004 (`P1`) — verify_migration(mode='stage') passes journal=None to resolve_manifest and _verify_rebound_pin, bypassing MANIFEST_ROLLBACK and durable closure lookups
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:5653-5676,7254-7258,23181-23182,23274-23360`
- **Violated Normative Clause:** `SPEC-07 §2.2(1) (SPEC-07:36), SPEC-03 §3.2 (SPEC-03:145-150, SL-IDEN-008), SPEC-04:196, SPEC-06:203`
- **Evidence Category:** Direct public entrypoint (`verify_migration`, `MANIFEST_ROLLBACK`) + static control-flow trace (`SUBJECT_ENDED`)
- **Root Cause:** To prevent writes in `stage` mode, `L23182` sets `eff_journal = None` (and `L23354` passes `None` for `dest_executor`) instead of passing a non-committed `ReadOnlyJournalOverlay`. As a result, `resolve_manifest` skips `journal.manifest_heads` watermark checks (`5653-5676`) and `verify_origin_and_status` skips durable `SUBJECT_ENDED` origin-closure lookups (`7254-7258`).
- **Concrete Impact:** Live reproducer confirms `verify_migration(..., mode='stage')` returns `ADMIT` on a rolled-back `seq=1` manifest signed by a retired `receipt_key` even after `journal` recorded `seq=2`. Static control-flow inspection at `23182`/`23354` -> `7254-7258` separately shows that durable `SUBJECT_ENDED` closure records are not consulted in `stage` mode.
- **Expected:** `REFUSE` (`MANIFEST_ROLLBACK`, zero writes).
- **Observed (reproduced on `bff37882`):** `ADMIT` (rolled-back `seq=1` manifest signed by retired `receipt_key` admitted in `stage` mode).
```bash
python3 -B -c '
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_genesis=G, require_jsonschema=False, enabled_modules=sv.ALL_OPTIONAL_MODULES)
sk_so, sk_sr1, sk_sr2, sk_do, sk_ho = [sl.deterministic_privkey(x) for x in ("so","sr1","sr2","do","ho")]
sp, dp, hp = [{"kind": "key", "pk": sl.compressed_pubkey(k)} for k in (sk_so, sk_do, sk_ho)]
sr, dr, hr = [{"txid": H(x), "vout": 0} for x in ("sr","dr","hr")]
m1 = {"network": "main", "owner": "id/src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example", "receipt_key": sl.xonly_pubkey(sk_sr1), "service_type": "mail", "tls_spki_sha256": H("spki")}, "type": "seallink-manifest/1", "updated_at": 1000}
m2 = {**m1, "seq": 2, "service": {**m1["service"], "receipt_key": sl.xonly_pubkey(sk_sr2)}, "updated_at": 1100}
h1, h2 = sl.content_addr(m1), sl.content_addr(m2)
srec = sv.make_name_history("id/src", sr, sp, {"m": {"h": h1, "s": 1}}, first_height=90, update_height=95)
drec = sv.make_name_history("id/dst", dr, dp, {}, first_height=90, update_height=95)
blks = {H(f"b{i}"): i for i in range(85, 106)}
for u in srec["updates"] + drec["updates"]: u["block_hash"] = H("b" + str(u["confirmed_height"]))
ch = sv.ChainView({"best_header_height": 105, "blocks": blks, "clock_watermark": 1000, "comparison_peers": [{"hash_at_tip": H("b105"), "healthy": True, "height": 105, "id": "p1"}], "genesis": G, "in_ibd": False, "names": {"id/dst": drec, "id/src": srec}, "network": "main", "node_reachable": True, "now": 1500, "observation_bracket": {"consistent": True, "end": {"hash": H("b105"), "height": 105}, "start": {"hash": H("b105"), "height": 105}}, "tip_first_sight": 1490, "tip_hash": H("b105"), "tip_header_time": 1480, "tip_height": 105, "txindex": True, "txs": {H("a2"): {"block_hash": H("b100"), "confirmed_height": 100}}})
j = sv.FencedJournal(H("j5"), chain_scope=("main", G), enabled_modules=sv.ALL_OPTIONAL_MODULES)
j.append("manifest-head", {"anchoring_txid": H("a2"), "manifest_sha256": h2, "name": "id/src", "registration": sr, "seq": 2})
mid = H("m"); inv = {"holder_name": "id/h", "items": [], "label": "work", "migration_id": mid, "service_type": "mail"}
mp = {"dest_executor": {"name": "id/dst", "owner_policy": dp, "registration": dr}, "genesis": G, "holder": {"name": "id/h", "owner_policy": hp, "registration": hr}, "inventory_sha256": sl.sha256(sl.jcs_encode(inv)).hex(), "issued_at": 1490, "journal_commitment": H("jc"), "journal_pos": 1, "label": "work", "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": {"name": "id/src", "owner_policy": sp, "registration": sr}, "type": "seallink-migration/1"}
print(v.verify_migration(sl.sign_envelope(mp, [sk_sr1]), {"inventory": inv, "source_journal_commitment": H("jc"), "source_journal_pos": 1}, j, ch, {h1: m1}, mode="stage", local_executor_pin=mp["dest_executor"]).verdict)
'
```

#### BUG-009 (`P1`) — verify_rc1_gate.normalize_normative_file globally replaces release-tag URL prefixes across the two conformance-schema files, masking non-$id/$ref mutations during promotion
- **Code Anchor (`bff37882`):** `tools/verify_rc1_gate.py:417-443,1202-1220,1316-1318`
- **Violated Normative Clause:** `CONFORMANCE.md:70,86,91, SPEC-00:121`
- **Evidence Category:** Direct module helper (`verify_rc1_gate.normalize_normative_file`)
- **Root Cause:** For the two conformance-schema files (`conformance/schemas/chainview.schema.json` and `conformance/schemas/receipt-journal.schema.json`), `normalize_normative_file` runs raw substring count/replace of the release-tag URL prefix over the entire JSON text instead of restricting rewrites to root `$id` and `$ref` string values.
- **Concrete Impact:** Tag-dependent mutations inside non-`$id`/`$ref` fields (e.g., `description`, `const`, or property names) in those two conformance schemas vanish from `normative_content_sha256` during RC-to-final label-only promotion checks.
- **Expected:** Description is not rewritten (rejected by residual-label check).
- **Observed (reproduced on `bff37882`):** Prints `https://seallink.org/releases/<RELEASE_TAG>/schemas/example` (silently rewritten).
```bash
python3 -B -c "import json,runpy; f=runpy.run_path('tools/verify_rc1_gate.py')['normalize_normative_file']; p='conformance/schemas/chainview.schema.json'; t='v1.0.0-rc1'; u='https://seallink.org/releases/'+t+'/'; j={'\$id':u+p,'\$ref':u+'schemas/common.schema.json','description':u+'schemas/example'}; print(json.loads(f(p,json.dumps(j,indent=2).encode(),t))['description'])"
```

### 3.3 Medium Severity Conformance, Validation, Adapter, Harness, Lint & Gate Findings (`BUG-005`–`BUG-008`, `BUG-010`–`BUG-033`)

#### BUG-005 (`P2`) — verify_tier2_name_history_page skips caller-carried expected_cursor.at_height_snapshot validation and admits unknown_unspent_spk when expected_cursor.height <= at_height
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:17160-17164,17176-17212` | **Clause:** `profiles/PROFILE-artifact-v1.md:68, schemas/profile-artifact.schema.json:148,177-196; ArtifactSPV.lean:279-290`
- **Evidence Category:** Direct public entrypoint (`Tier1Verifier.verify_tier2_name_history_page`)
- **Root Cause & Impact:** L17160 sets `allow_cur_unk` whenever `'at_height_snapshot' in expected_cursor` without requiring `expected_cursor['height'] > at_height`; L17177 then skips the `elif` validation block and copies `unknown_unspent_spk` directly into `at_height_pol`. Impact: Because `expected_cursor` is caller/verifier-carried continuation state rather than untrusted presenter wire input, this is a defensive validation gap (re-triaged to `P2`): a malformed carried cursor with an invalid `at_height_snapshot` and `unknown_unspent_spk` at `cursor.height <= at_height` is ADMITted with `final_owner_policy.kind == 'unknown_unspent_spk'` instead of refusing `TICKET_PROOF_INVALID`.
- **Expected vs Observed:** Expected: `REFUSE` (`TICKET_PROOF_INVALID` / `CHAIN_SCRIPT_UNSUPPORTED`). Observed: `ADMIT unknown_unspent_spk`.
```bash
python3 -B -c '
import sys, struct; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=RT, require_jsonschema=False, enabled_modules=sv.ALL_OPTIONAL_MODULES)
def mine(p, m, ts):
    for n in range(10000):
        hb = struct.pack("<I32s32sIII", 0x10004, p, m, ts, 0x207FFFFF, n)
        if sl.verify_namecoin_header_pow(hb.hex(), network="regtest", height=10): return hb, sl.dsha256(hb)
h10, h10l = mine(b"\x01"*32, b"\x11"*32, 1700000000); h11, h11l = mine(h10l, b"\x22"*32, 1700000600)
tc = {"block_hash": h10l[::-1].hex(), "epoch_start_time": 1699999000, "height": 10, "nbits_hex": "207fffff", "recent_11_times": [1699999990 + i for i in range(11)]}
pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("k"))}; spk = sl.compile_script_policy(pol)[0].hex(); reg = {"txid": H("r"), "vout": 0}
pg = {"cursor_height": 10, "cursor_txid": H("c"), "cursor_vout": 0, "genesis": RT, "has_more": False, "headers": [{"header_hex": h10.hex(), "height": 10}, {"header_hex": h11.hex(), "height": 11}], "limit": 10, "name": "id/t", "network": "regtest", "registration": reg, "type": "seallink-tier2-name-history/1", "updates": []}
cur = {"at_height_snapshot": {"at_height": 999999, "custody_broken": True, "height": 999999, "owner_policy": pol, "tip_value_validated": False, "writer_verified": False}, "custody_broken": False, "entries_seen": 1, "h_seg": 1, "height": 10, "last_block_hash": h10l[::-1].hex(), "last_tx_index": 1, "name": "id/t", "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk}, "registration": reg, "registration_height": 1, "tip_value_validated": True, "txid": H("c"), "vout": 0, "writer_verified": True}
r = v.verify_tier2_name_history_page(pg, pol, trusted_checkpoint=tc, expected_cursor=cur, at_height=10, current_time=1700001000)
print(r.verdict, r.details["final_owner_policy"]["kind"])
'
```

#### BUG-006 (`P2`) — verify_tier2_name_history_page accepts continuation pages whose wire next_cursor omits mandatory at_height_snapshot after crossing at_height
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:17482,17565-17587` | **Clause:** `profiles/PROFILE-artifact-v1.md:68,70-71 (H-S2-05); ArtifactSPV.lean:374`
- **Evidence Category:** Direct public entrypoint (`Tier1Verifier.verify_tier2_name_history_page`)
- **Root Cause & Impact:** L17482 checks `('at_height_snapshot' in nc and nc['at_height_snapshot'] != computed_ah_snap)` instead of requiring exact wire equality (`nc.get('at_height_snapshot') != computed_ah_snap`). Impact: Conformance discrepancy (re-triaged to `P2`): a presenter-supplied continuation page stripping `next_cursor.at_height_snapshot` after crossing `at_height` is ADMITted instead of refusing `TICKET_PROOF_INVALID`. However, `seallink_verifier.py:17565-17587` constructs its own returned `next_cursor` independently (preserving `at_height_snapshot` in `result.details['next_cursor']`), mitigating downstream verifier-state corruption.
- **Expected vs Observed:** Expected: `REFUSE` (`TICKET_PROOF_INVALID`). Observed: `ADMIT False True` (wire `next_cursor` missing `at_height_snapshot` was accepted; verifier's independently returned `result.details['next_cursor']` retains `at_height_snapshot`).
```bash
python3 -B -c '
import sys, struct; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
RT = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=RT, require_jsonschema=False, enabled_modules=sv.ALL_OPTIONAL_MODULES)
def mine(p, m, ts):
    for n in range(10000):
        hb = struct.pack("<I32s32sIII", 0x10004, p, m, ts, 0x207FFFFF, n)
        if sl.verify_namecoin_header_pow(hb.hex(), network="regtest", height=10): return hb, sl.dsha256(hb)
h10, h10l = mine(b"\x01"*32, b"\x11"*32, 1700000000); h11, h11l = mine(h10l, b"\x22"*32, 1700000600)
tc = {"block_hash": h10l[::-1].hex(), "epoch_start_time": 1699999000, "height": 10, "nbits_hex": "207fffff", "recent_11_times": [1699999990 + i for i in range(11)]}
pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("k"))}; reg = {"txid": H("r"), "vout": 0}
cur = {"at_height_snapshot": {"at_height": 5, "custody_broken": False, "height": 5, "owner_policy": pol, "tip_value_validated": True, "writer_verified": True}, "custody_broken": False, "entries_seen": 1, "h_seg": 1, "height": 10, "last_block_hash": h10l[::-1].hex(), "last_tx_index": 1, "name": "id/t", "owner_policy": pol, "registration": reg, "registration_height": 1, "tip_value_validated": True, "txid": H("c"), "vout": 0, "writer_verified": True}
nc = {k: val for k, val in cur.items() if k != "at_height_snapshot"}
pg = {"cursor_height": 10, "cursor_txid": H("c"), "cursor_vout": 0, "genesis": RT, "has_more": True, "headers": [{"header_hex": h10.hex(), "height": 10}, {"header_hex": h11.hex(), "height": 11}], "limit": 10, "name": "id/t", "network": "regtest", "next_cursor": nc, "registration": reg, "type": "seallink-tier2-name-history/1", "updates": []}
r = v.verify_tier2_name_history_page(pg, pol, trusted_checkpoint=tc, expected_cursor=cur, at_height=5, current_time=1700001000)
print(r.verdict, "at_height_snapshot" in nc, "at_height_snapshot" in r.details.get("next_cursor", {}))
'
```

#### BUG-007 (`P2`) — ColdNamecoinObserver._resolve_credible_utc_interval makes optional credible_utc_interval mandatory on non-ward snapshots
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:703-726,2841-2856,3096-3111,4645-4663` | **Clause:** `SPEC-02:56,65, conformance/schemas/chainview.schema.json:266-270,282-287`
- **Evidence Category:** Mocked adapter entrypoint (`ColdNamecoinObserver.build_chain_view`)
- **Root Cause & Impact:** `_resolve_credible_utc_interval()` deliberately raises `ValueError` when no interval/provider is configured and `allow_local_clock_for_testing=False` (documented and tested as a local observer policy at `708,4645-4663`), even though `SPEC-02:65` and `chainview.schema.json` make `credible_utc_interval` optional in non-ward snapshots. Impact: Adapter availability/configuration-policy friction (re-triaged to `P2`): non-ward observer setups cannot construct snapshots without an external time-interval provider or test-only flag.
- **Expected vs Observed:** Expected: `None` (non-ward snapshot omits optional `credible_utc_interval`). Observed: `ValueError: credible_utc_interval is required (...)`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;h='a'*64;b=dict(chain='regtest',blocks=1,headers=1,bestblockhash=h,initialblockdownload=False);d=dict(getblockchaininfo=b,getblockheader=dict(height=1,time=1000,mediantime=999),getindexinfo=dict(txindex=dict(synced=True,best_block_height=1)),getrawmempool=[],getblockhash='b'*64);o=O(lambda m,*a:d[m],[('p',lambda m,*a:b if not a else h)],clock_mode='regtest_deterministic');
try: print(o.build_chain_view().get('credible_utc_interval'))
except ValueError as e: print('ValueError:', str(e).splitlines()[0])"
```

#### BUG-008 (`P2`) — ColdNamecoinObserver.pre_effect_recheck sets require_spender_tx=True unconditionally, turning old simple revocable seal spends into node_reachable=False
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:1222-1234,2275-2291,2966-2993,3015-3019,3100-3107` | **Clause:** `SPEC-02:68,193-197`
- **Evidence Category:** Mocked adapter entrypoint (`ColdNamecoinObserver.pre_effect_recheck`)
- **Root Cause & Impact:** Initial `build_chain_view` distinguishes simple revocable seals from state-carrying/single-use seals (`1222-1234,2275-2291`), whereas `pre_effect_recheck` passes `require_spender_tx=True` unconditionally (`2989`), raising `SPENDER_SCAN_LIMIT_EXCEEDED` and collapsing it into `node_reachable=False`. Impact: Conservative fail-closed availability failure (re-triaged to `P2`): an ordinary old revocable seal spend triggers a false node-unreachability error during pre-effect recheck instead of recording `absent_from_utxo=True`.
- **Expected vs Observed:** Expected: `(None, True)` then `True {'0': {'absent_from_utxo': True}}`. Observed: `(None, True)` then `False {'0': {}}`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;h='a'*64;b=dict(chain='regtest',blocks=300,headers=300,bestblockhash=h,initialblockdownload=False);d=dict(getblockchaininfo=b,getblockheader=dict(height=300,time=1000,mediantime=999),getindexinfo=dict(txindex=dict(synced=True,best_block_height=300)),getrawmempool=[],gettxout=None,gettxspendingprevout=[{}],getblockhash='b'*64);o=O(lambda m,*a:d[m],[('p',lambda m,*a:b if not a else h)],allow_local_clock_for_testing=True,clock_mode='regtest_deterministic');o._get_block_by_height=lambda n:dict(tx=[]);k='c'*64;u=o.build_chain_view();u['txs'][k]=dict(confirmed_height=1,outputs={'0':{}});print(o._find_spender_cold(k,0,1,300,{}));v=o.pre_effect_recheck(u,[(k,0)]);print(v['node_reachable'],v['txs'][k]['outputs'])"
```

#### BUG-010 (`P2`) — verify_rc1_gate standalone ordinary RC path skips conformance/traces-regtest/SHA256SUMS reconciliation
- **Code Anchor (`bff37882`):** `tools/verify_rc1_gate.py:1239-1273,1457-1465` | **Clause:** `CONFORMANCE.md:67-68,78,85, SPEC-00:121`
- **Evidence Category:** Isolated source-fragment probe (`verify_rc1_gate.py:1457-1465`)
- **Root Cause & Impact:** The ordinary RC verification path (`1457-1465`) hashes `observed-traces.json` directly against the manifest without reconciling `conformance/traces-regtest/SHA256SUMS` (which is checked on the promotion path at `1239-1273`). Impact: Standalone gate hardening (re-triaged to `P2`): compensating controls already check `SHA256SUMS` in release CI (`.github/workflows/release.yml:211-215`), the trace runner (`run_traces_regtest.py:6672-6689`), and final promotion (`1239-1273`), but standalone ordinary RC invocations do not detect a stale or missing `SHA256SUMS` file.
- **Expected vs Observed:** Expected: Reads both `observed-traces.json` and `conformance/traces-regtest/SHA256SUMS`. Observed: `['conformance/traces-regtest/observed-traces.json']` (`SHA256SUMS` ignored).
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; import hashlib; s=Path('tools/verify_rc1_gate.py').read_text().splitlines(); seen=[]; data=b'fake trace data'; root=Path('.'); doc={'live_traces_sha256':hashlib.sha256(data).hexdigest()}; _sha256_bytes=lambda b:hashlib.sha256(b).hexdigest(); _assert_path_chain_no_symlink=lambda r,p:(seen.append(p) or N(is_file=lambda:True,read_bytes=lambda:data)); exec('\n'.join(x[4:] for x in s[1456:1465])); print(seen)"
```

#### BUG-011 (`P2`) — seallink_ref.validate_predicate omits 512-char length bound on eq/in/not_in and LF exclusion on all five string operators
- **Code Anchor (`bff37882`):** `tools/seallink_ref.py:3338-3361` | **Clause:** `SPEC-01:173-183, schemas/common.schema.json:813-855; Constraints.lean:108-124`
- **Evidence Category:** Direct helper call (`seallink_ref.validate_predicate`)
- **Root Cause & Impact:** `validate_predicate` checks length `<= 512` only on `prefix`/`suffix` and never rejects `\n` (LF) on any of `eq`/`in`/`not_in`/`prefix`/`suffix`. Impact: Standalone helper discrepancy: `validate_predicate` accepts >512-char and multiline strings rejected by `common.schema.json` and locked `Constraints.operandValid` (schema-enforced ingress validates against `common.schema.json` separately).
- **Expected vs Observed:** Expected: `[True]*5`, `[False]*5`, `[False]*5`. Observed: `[True]*5`, `[True, True, True, False, False]`, `[True]*5`.
```bash
python3 -B -S -c "from tools.seallink_ref import validate_predicate as valid; check=lambda x:[valid(p) for p in ({'eq':x},{'in':[x]},{'not_in':[x]},{'prefix':x},{'suffix':x})]; print(check('a'*512),check('a'*513),check('a'+chr(10)+'b'))"
```

#### BUG-012 (`P2`) — seallink_ref.check_whole_parent_budget_r85 joins returned quota tuple keys with unescaped '|', colliding distinct custom quotas
- **Code Anchor (`bff37882`):** `tools/seallink_ref.py:3499-3521,3730` | **Clause:** `SPEC-01:168,191, SPEC-06:105-106, schemas/common.schema.json:877-887`
- **Evidence Category:** Direct helper call (`seallink_ref.check_whole_parent_budget_r85`)
- **Root Cause & Impact:** L3730 converts internal 4-tuples `(kind, resource, unit, window)` into `"|".join(k)` without escaping `|`, which `common.schema.json` allows in `resource` and `unit`. Impact: Lossy reported totals: distinct custom quota keys `(a|b, c)` and `(a, b|c)` collide into one key in `r85_aggregate_budget.computed_totals`, making reported totals input-order-dependent.
- **Expected vs Observed:** Expected: Two distinct totals (`1` and `2`) regardless of order. Observed: Single colliding key with order-dependent value (`2` then `1`).
```bash
python3 -B -S -c "from tools import seallink_ref as s; q=[dict(kind='org.example/count',resource=r,unit=u,window='term',max=m) for r,u,m in [('a|b','c','1'),('a','b|c','2')]]; c=dict(action='org.example/run',target='x',quotas=q); d=dict(pools=q,groups=[dict(ranges=[dict(count=1)],template=dict(capabilities=[c]))]); print(s.check_whole_parent_budget_r85(d,[c])); q.reverse(); print(s.check_whole_parent_budget_r85(d,[c]))"
```

#### BUG-013 (`P2`) — seallink_ref._collect_depth_and_value_errors omits the Step 4a AST container depth <= 16 check
- **Code Anchor (`bff37882`):** `tools/seallink_ref.py:368-402,557-559,620-628` | **Clause:** `SPEC-01:17,204,207-208; Wire.lean:435-446`
- **Evidence Category:** Private helper probe (`seallink_ref._collect_depth_and_value_errors`)
- **Root Cause & Impact:** `_collect_depth_and_value_errors` tracks `depth` during recursion without ever comparing `depth > 16` or adding `WIRE_SIZE` to `errors`, leaving the `WIRE_SIZE` priority entry at L626 dead. Impact: Missing defense-in-depth AST invariant when `_collect_depth_and_value_errors` is invoked directly (raw `jcs_validate` still enforces the public wire depth limit via the lexical scan at `557-559`).
- **Expected vs Observed:** Expected: `['WIRE_SIZE']` from `_collect_depth_and_value_errors`. Observed: `(18, True) [] (False, 'WIRE_SIZE')`.
```bash
python3 -B -S -c "import json; from tools import seallink_ref as s; t=json.dumps(dict(x=json.loads('['*17+']'*17))); e=set(); s._collect_depth_and_value_errors(json.loads(t),None,(),0,e); print(s._scan_container_depth(t),sorted(e),s.jcs_validate(t.encode()))"
```

#### BUG-014 (`P2`) — Tier1Verifier._collect_rec_opreturns counts duplicate identical indexed SLNK entries in opreturns[] as separate outputs
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:3211-3266,3285-3325` | **Clause:** `SPEC-02:68,269-270, conformance/schemas/chainview.schema.json:44-52,113,234-238`
- **Evidence Category:** Private helper probe (`Tier1Verifier._extract_slnk_bytes_strict`)
- **Root Cause & Impact:** Initial `opreturns[]` collection appends every entry without deduplicating identical `(vout, script_pubkey_hex, value_sat)` observations against prior elements in the same array. Impact: A valid transaction with one indexed SLNK output fails `_extract_slnk_bytes_strict` when an adapter repeats an identical observation in `opreturns[]`.
- **Expected vs Observed:** Expected: `[True, True, True]`. Observed: `[True, True, False]`.
```bash
python3 -I -S -B -c "import sys,os; os.environ['SEALLINK_ROOT']='.'; sys.path.insert(0,'tools'); import seallink_verifier as v; s=bytes.fromhex('6a05534c4e4b012201'+'aa'*32+'00'); o=dict(value_sat=0,script_pubkey_hex=s.hex()); x=dict(o,vout=1); f=v.Tier1Verifier._extract_slnk_bytes_strict; print([f(dict(outputs={'1':o},opreturns=[x]*i))==(s,False) for i in (0,1,2)])"
```

#### BUG-015 (`P2`) — Tier1Verifier._verify_object_wire checks expected_type after optional-module and schema gates, returning ACTION_UNSUPPORTED instead of Step 6 WIRE_TYPE
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:2730-2903,5605-5625` | **Clause:** `SPEC-01:213-217, SPEC-03:166; Wire.lean:435-451,542-545`
- **Evidence Category:** Direct public entrypoint (`Tier1Verifier.resolve_manifest`)
- **Root Cause & Impact:** `_verify_object_wire` validates `expected_type` at L2899-2902 AFTER `verify_wire_bytes` has already executed Step 7b optional-module gating and Step 8 schema checks. Impact: Presenting a `seallink-ticket/1` where `seallink-manifest/1` is expected refuses `ACTION_UNSUPPORTED` (module-dependent) instead of deterministic Step 6 `WIRE_TYPE`.
- **Expected vs Observed:** Expected: `WIRE_TYPE`. Observed: `ACTION_UNSUPPORTED`.
```bash
python3 -I -S -B -c "import sys,os; os.environ['SEALLINK_ROOT']='.'; sys.path.insert(0,'tools'); import seallink_verifier as v; t=v.Tier1Verifier(); c=v.ChainView(dict(network='main',genesis=t.pinned_genesis)); n='id/subject1'; m={'_value_obj':{'m':dict(h='0'*64,s=1)}}; print(t.resolve_manifest(n,m,{n:dict(type='seallink-ticket/1')},c)[1])"
```

#### BUG-016 (`P2`) — Tier1Verifier._check_target_authority uses falsy `or` on station_slot_bindings[target], falling through to bare slot key when target is revoked to []
- **Code Anchor (`bff37882`):** `tools/seallink_verifier.py:19156-19165` | **Clause:** `profiles/PROFILE-agent-v1.md:49`
- **Evidence Category:** Private helper probe (`Tier1Verifier._check_target_authority`)
- **Root Cause & Impact:** L19158 computes `station_bindings.get(target_str) or station_bindings.get(s_slot) or []`, treating an explicitly configured empty list `[]` as absent. Impact: Revoking a station slot by setting `station_slot_bindings['station:id/st:prod'] = []` fails open whenever a non-normative bare `'prod'` entry exists.
- **Expected vs Observed:** Expected: `GRANT_TARGET_UNAUTHORIZED`. Observed: `None` (admitted via bare `'prod'` fallback).
```bash
python3 -B -c '
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_genesis=G, require_jsonschema=False)
att = {"name": "id/att", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("att"))}, "registration": {"txid": H("r"), "vout": 0}}
print(v._check_target_authority("station:id/st:prod", sv.ACTION_PROFILES["agent/tool"], att, {}, {}, {}, sv.ChainView({"genesis": G, "network": "main", "tip_height": 1}), sv.FencedJournal(H("j"), chain_scope=("main", G)), {"name": "id/st", "station_slot_bindings": {"station:id/st:prod": [], "prod": [att]}}))
'
```

#### BUG-017 (`P2`) — ColdNamecoinObserver._resolve_credible_utc_interval accepts values exceeding uint53 (2^53 - 1)
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:703-723,2855,3111` | **Clause:** `SPEC-02:65, conformance/schemas/chainview.schema.json:282-287, schemas/common.schema.json:52-56`
- **Evidence Category:** Private helper probe (`ColdNamecoinObserver._resolve_credible_utc_interval`)
- **Root Cause & Impact:** Interval validation checks `int`, non-`bool`, non-negativity, and ordering, omitting the `<= 9007199254740991` upper bound. Impact: Constructs ChainView intervals unrepresentable under closed `chainview.schema.json`.
- **Expected vs Observed:** Expected: `ValueError` (exceeds `uint53` max `9007199254740991`). Observed: `[0, 9007199254740992]`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;print(O(None,[])._resolve_credible_utc_interval((0,2**53),1000))"
```

#### BUG-018 (`P2`) — ColdNamecoinObserver._poll_comparison_peers substitutes lagging peer bestblockhash as hash_at_tip while marking peer healthy=True
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:935-955,2049,2941` | **Clause:** `SPEC-02:67,183, conformance/schemas/chainview.schema.json:16-41`
- **Evidence Category:** Private helper probe with mocked RPC (`_poll_comparison_peers`)
- **Root Cause & Impact:** When `peer_height < tip_height`, `_poll_comparison_peers` skips `getblockhash(tip_height)`, populates `hash_at_tip` with the peer's own lower-height `bestblockhash`, and sets `healthy=True`. Impact: Conflates inability to supply a comparison hash at `tip_height` with healthy peer disagreement at `tip_height`.
- **Expected vs Observed:** Expected: Peer marked unable to supply height-10 hash (no wrong-height `hash_at_tip`). Observed: `['getblockchaininfo'] True 9 True`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;q=[];c=lambda m,*a:q.append(m) or dict(blocks=9,initialblockdownload=False,bestblockhash='a'*64);p=O(None,[('p',c)])._poll_comparison_peers(10)[0];print(q,p['healthy'],p['height'],'hash_at_tip' in p)"
```

#### BUG-019 (`P2`) — ColdNamecoinObserver.build_chain_view executes cold getblockhash(0) genesis lookup outside the closing observation bracket
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:957-961,2042-2049,2841-2856` | **Clause:** `SPEC-02:60,182`
- **Evidence Category:** Mocked adapter entrypoint (`ColdNamecoinObserver.build_chain_view`)
- **Root Cause & Impact:** The lazy `genesis_hash` property invokes `getblockhash(0)` during final dict construction AFTER `_sample_tip()` closes the observation bracket. Impact: Violates the prescribed observation-bracket RPC ordering on cold observer instances (limited practical impact given genesis-hash immutability).
- **Expected vs Observed:** Expected: `getblockhash(0)` executed before the closing tip sample. Observed: `[('getblockchaininfo',), ('getblockhash', 0)]`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;q=[];h='a'*64;b=dict(chain='regtest',blocks=1,headers=1,bestblockhash=h,initialblockdownload=False);d=dict(getblockchaininfo=b,getblockheader=dict(height=1,time=1000,mediantime=999),getindexinfo=dict(txindex=dict(synced=True,best_block_height=1)),getrawmempool=[],getblockhash='b'*64);o=O(lambda m,*a:q.append((m,*a)) or d[m],[('p',lambda m,*a:b if not a else h)],clock_mode='regtest_deterministic');o.build_chain_view(credible_utc_interval=(1029,1031));print(q[-2:])"
```

#### BUG-020 (`P2`) — ColdNamecoinObserver omits observed trailing spk_hex on unsupported_script owner_policy records
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:1440-1478,1675-1792` | **Clause:** `SPEC-02:69,137, conformance/schemas/chainview.schema.json:66-73`
- **Evidence Category:** Private helper probe with mocked RPC (`_discover_name_lineages`)
- **Root Cause & Impact:** Multiple owner-policy builders reduce non-template trailing scripts (e.g., 25-byte P2PKH) to `{'kind': 'unsupported_script'}` without preserving `spk_hex`. Impact: Prose-level emission discrepancy (`SPEC-02:137` requires preserving the observed script, while `chainview.schema.json:66-73` only requires `kind`), causing snapshots to omit observed trailing script bytes.
- **Expected vs Observed:** Expected: `{'kind': 'unsupported_script', 'spk_hex': '76a91411...88ac'}`. Observed: `{'kind': 'unsupported_script'}` (`spk_hex` omitted).
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;h='a'*64;s='76a914'+'11'*20+'88ac';t=dict(txid=h,blockhash=h,vout=[dict(n=0,scriptPubKey=dict(hex='520469642f6114'+'00'*20+'006d6d'+s))]);o=O(lambda *a:[dict(txid=h,vout=0,height=12)],[]);o._get_raw_tx=lambda *a,**k:t;o._active_confirmed_height=lambda *a:(12,1000);print(o._discover_name_lineages('id/a',{},{},{})[0]['updates'][0]['owner_policy'])"
```

#### BUG-021 (`P2`) — Module-level nc_rpc_adapter._extract_opreturns emits optional opreturns arrays exceeding schema maxItems=64
- **Code Anchor (`bff37882`):** `tools/nc_rpc_adapter.py:117-132,1353-1355,1491-1493,1823-1825` | **Clause:** `SPEC-02:56,68, conformance/schemas/chainview.schema.json:113,136,222-225,234-238`
- **Evidence Category:** Private helper probe (`ColdNamecoinObserver._txd_to_view`)
- **Root Cause & Impact:** Module-level `_extract_opreturns()` (`nc_rpc_adapter.py:117`) collects all OP_RETURN outputs and callers emit the optional list unconditionally even when length > 64. Impact: Valid transactions with >64 OP_RETURN outputs produce schema-invalid ChainView snapshots solely due to the redundant optional array.
- **Expected vs Observed:** Expected: All 65 indexed outputs preserved; optional `opreturns` respects `maxItems: 64` or omitted. Observed: `65 65` (schema-invalid `opreturns` array of length 65).
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'tools');from nc_rpc_adapter import ColdNamecoinObserver as O;t=dict(txid='a'*64,vout=[dict(n=i,value=0,scriptPubKey=dict(hex='6a')) for i in range(65)]);x=O(None,[])._txd_to_view(t,set(),{},set());print(len(x['outputs']),len(x['opreturns']))"
```

#### BUG-022 (`P2`) — run_traces_regtest._bip143_sighash hashes all outputs instead of the matching-index output for SIGHASH_SINGLE
- **Code Anchor (`bff37882`):** `conformance/traces-regtest/run_traces_regtest.py:261-293` | **Clause:** `profiles/PROFILE-artifact-v1.md:84`
- **Evidence Category:** Private harness helper (`run_traces_regtest._bip143_sighash`)
- **Root Cause & Impact:** The regtest harness BIP-143 builder sets `hashOutputs` to zero only for `SIGHASH_NONE` and hashes all outputs for every other base type, omitting `SIGHASH_SINGLE` single-output selection (note: `seallink_ref.py:4673-4678` handles `SIGHASH_SINGLE` separately). Impact: Scoped to the regtest transaction-builder harness: produces wrong sighashes if exercised with `SIGHASH_SINGLE` or `SIGHASH_SINGLE|ANYONECANPAY`.
- **Expected vs Observed:** Expected: `[False, True, True, True]` (`SIGHASH_SINGLE` & `SINGLE|ANYONECANPAY` ignore output 1). Observed: `[False, True, False, False]`.
```bash
python3 -I -B -S -c "import os,sys;os.environ['SEALLINK_ROOT']='.';sys.path.insert(0,'conformance/traces-regtest');import run_traces_regtest as r;f=lambda k,n:r._bip143_sighash(2,[dict(txid='11'*32,vout=0)],[(10,b'a'),(n,b'b')],0,0,b'x',50,k);print([f(k,11)==f(k,12) for k in (1,2,3,131)])"
```

#### BUG-023 (`P2`) — run_traces_regtest._extract_header_proof leaves AuxPoW parsed_nonce=0 on no-magic merged-mining commitments with nonzero nonce
- **Code Anchor (`bff37882`):** `conformance/traces-regtest/run_traces_regtest.py:4240-4250` | **Clause:** `profiles/PROFILE-artifact-v1.md:97,128-133; ArtifactSPV.lean:53-59`
- **Evidence Category:** Isolated extraction-fragment probe (`run_traces_regtest.py:4243-4246`)
- **Root Cause & Impact:** `parsed_nonce` defaults to `0` and is updated only when `fabe6d6d` magic is found, ignoring the nonce offset in no-magic early-root coinbase commitments. Impact: Isolated extraction-fragment discrepancy: exports corrupted AuxPoW proofs whenever a valid no-magic parent coinbase uses a nonzero nonce.
- **Expected vs Observed:** Expected: `41 7 7`. Observed: `41 7 0`.
```bash
python3 -I -B -S -c "import json,textwrap,struct;p='conformance/traces-regtest/';a=json.load(open(p+'trace-07-tier2-spv-fixture.json'))['full_page']['headers'][0]['auxpow'];ss_b=bytes.fromhex(a['parent_coinbase_hex'])[42:79]+(7).to_bytes(4,'little');exec(textwrap.dedent(''.join(open(p+'run_traces_regtest.py').readlines()[4242:4246])));print(len(ss_b),int.from_bytes(ss_b[37:41],'little'),parsed_nonce)"
```

#### BUG-024 (`P2`) — run_traces_regtest._extract_spv_proof calls strict authoring parse_name_output instead of consensus-raw parse_name_output_raw
- **Code Anchor (`bff37882`):** `conformance/traces-regtest/run_traces_regtest.py:4257-4272` | **Clause:** `SPEC-02:123-127,135-138, profiles/PROFILE-artifact-v1.md:80-83`
- **Evidence Category:** Parser differential on archived Trace 09 output (`parse_name_output_raw` vs `parse_name_output`)
- **Root Cause & Impact:** `_extract_spv_proof` (`4267`) parses spent predecessor name outputs with strict `sl.parse_name_output()` and skips inputs on `ValueError`, rejecting consensus-valid OP_NOP-only name outputs. Impact: Tier-2 SPV proof extraction drops spent predecessor outputs using consensus-valid OP_NOP-only scripts (the differential check compares both parsers on an archived Trace 09 output; it does not establish failure of complete archived Trace 09 execution).
- **Expected vs Observed:** Expected: `NAME_UPDATE` from consensus-raw parser. Observed: `raw: NAME_UPDATE`, while `strict` (`parse_name_output`, called at `_extract_spv_proof:4267`) prints `strict ValueError: CHAIN_SCRIPT_UNSUPPORTED`.
```bash
python3 -I -B -S -c "import sys,json;sys.path.insert(0,'tools');import seallink_ref as s;d=json.load(open('conformance/traces-regtest/observed-traces.json'));t=next(v for k,v in d.items() if k.startswith('trace_09'));h=t['verdicts']['d23_fix04_live_cnamescript_op_nop_only_standard']['op_nop_raw_tx_hex'];b=s.parse_raw_tx(bytes.fromhex(h))['vout'][0]['script_pubkey'];print('raw:', s.parse_name_output_raw(b)['op']);
try: print('strict:', s.parse_name_output(b)['op'])
except ValueError as e: print('strict ValueError:', e)"
```

#### BUG-025 (`P2`) — Trace 04 binds receipts to a schema-incompatible AgentGuardianMessageResult missing 3 required fields with 2 unknown fields and non-JCS frame digest
- **Code Anchor (`bff37882`):** `conformance/traces-regtest/run_traces_regtest.py:3064-3088,3090-3103` | **Clause:** `profiles/PROFILE-agent-v1.md:93-98, schemas/profile-agent.schema.json:17-21,131-153`
- **Evidence Category:** Static AST vs JSON Schema comparison (`profile-agent.schema.json`)
- **Root Cause & Impact:** `gm_result` omits `frame_sha256`, `recorded_at`, `verified_slots`, includes unknown `authority_frame_sha256` and `verified_revision`, and hashes a custom prefix instead of canonical JCS `AuthorityFrame`. Impact: Trace 04 signs receipts committing to the `result_sha256` digest of an `AgentGuardianMessageResult` object that conforming profile decoders reject.
- **Expected vs Observed:** Expected: `[] []` (all required fields present, zero unknown properties). Observed: `['frame_sha256', 'recorded_at', 'verified_slots'] ['authority_frame_sha256', 'verified_revision']`.
```bash
python3 -I -B -S -c "import json,ast;d=json.load(open('schemas/profile-agent.schema.json'))[chr(36)+'defs']['AgentGuardianMessageResult'];a=ast.parse(''.join(open('conformance/traces-regtest/run_traces_regtest.py').readlines()[3063:3070]).strip());k={x.value for x in a.body[0].value.keys};print(sorted(set(d['required'])-k),sorted(k-d['properties'].keys()))"
```

#### BUG-026 (`P2`) — Traces 03 (single-use) and 04 construct and sign outcome='executed' receipts BEFORE calling admit_and_reserve()
- **Code Anchor (`bff37882`):** `conformance/traces-regtest/run_traces_regtest.py:2593-2624,3071-3103` | **Clause:** `SPEC-06:69,74-75, profiles/PROFILE-agent-v1.md:93-98`
- **Evidence Category:** Static source line-order inspection (`run_traces_regtest.py`)
- **Root Cause & Impact:** Both traces sign `rcpt_su1` (L2594) and `rcpt_ok` (L3071) prior to `admit_and_reserve` (L2613, L3093), contradicting Trace 04's README and comments. Impact: Two-phase regtest traces predetermine executed outcomes instead of proving post-admission execution and receipt binding.
- **Expected vs Observed:** Expected: Strictly increasing `(admit_line, sign_receipt_line, commit_line)` tuples for all 3 traces. Observed: `[(1190, 1199, 1216), (2613, 2594, 2624), (3093, 3071, 3096)]` (Traces 03 & 04 sign before admission).
```bash
python3 -I -B -S -c "s=open('conformance/traces-regtest/run_traces_regtest.py').readlines();line=lambda a:next(i for i,x in enumerate(s,1) if x.strip().startswith(a+' = '));print([(line(p),line(r),line(c)) for p,r,c in [('p1_admit','rcpt_step1','res_admit'),('p1_su1','rcpt_su1','p2_su1'),('p1_t4','rcpt_ok','r_ok')]])"
```

#### BUG-027 (`P2`) — verify_rc1_gate.normalize_normative_file rejects valid compact JSON schemas having sibling properties on the root $id line
- **Code Anchor (`bff37882`):** `tools/verify_rc1_gate.py:72-75,417-428` | **Clause:** `CONFORMANCE.md:86,90,93`
- **Evidence Category:** Direct module helper (`verify_rc1_gate.normalize_normative_file`)
- **Root Cause & Impact:** Regex requires the root `$id` line to end immediately after `$id` + optional `,`/`}`, rejecting valid compact single-line JSON schemas. Impact: Diverges from the specified compact-JSON normalization rule when fed compact schemas.
- **Expected vs Observed:** Expected: Valid normalized compact schema JSON. Observed: `RuntimeError: Expected exactly 1 exact root '$id' line matching ...`.
```bash
python3 -B -c "import json,runpy; f=runpy.run_path('tools/verify_rc1_gate.py')['normalize_normative_file']; p='schemas/common.schema.json'; t='v1.0.0-rc1'; j={'\$id':'https://seallink.org/releases/'+t+'/'+p,'type':'object'};
try: print(f(p,json.dumps(j,separators=(',',':')).encode(),t).decode())
except RuntimeError as e: print('RuntimeError:', e)"
```

#### BUG-028 (`P2`) — verify_rc1_gate --ndjson boundary counts arbitrary non-canonical lines via splitlines() without validating row schema or suite coverage
- **Code Anchor (`bff37882`):** `tools/verify_rc1_gate.py:1467-1474,1518-1524` | **Clause:** `CONFORMANCE.md:64,67, vectors/RUNNERS.md:378-392, schemas/runner-contract.schema.json:7350-7359`
- **Evidence Category:** Isolated source-fragment probe (`verify_rc1_gate.py:1467-1474`)
- **Root Cause & Impact:** The gate hashes the NDJSON file and counts `splitlines()` without verifying canonical row members or required suites. Impact: Independent gate hardening: while producer-side validation exists in `speclint.py:3054-3314` and release CI cross-compares Python modes (`.github/workflows/release.yml:108-110`), standalone `verify_rc1_gate --ndjson` accepts malformed handoff rows (e.g., `{}\n`).
- **Expected vs Observed:** Expected: Rejection of non-canonical `{}` NDJSON row. Observed: `1` (counted and hashed as valid runner output).
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; import hashlib; s=Path('tools/verify_rc1_gate.py').read_text().splitlines(); ndjson_path=N(is_file=lambda:True,read_bytes=lambda:b'{}\n'); _assert_not_symlink=lambda *a:None; _sha256_bytes=lambda b:hashlib.sha256(b).hexdigest(); exec('\n'.join(x[4:] for x in s[1466:1474])); print(py_total)"
```

#### BUG-029 (`P2`) — speclint and mutation_audit synthesize GRANT_TEXT_FORBIDDEN in the harness from ACTION_PROFILES instead of invoking the Step 11b domain verifier
- **Code Anchor (`bff37882`):** `tools/speclint.py:1278-1295, tools/mutation_audit.py:1660-1679` | **Clause:** `vectors/RUNNERS.md:331,387, SPEC-06:165-167`
- **Evidence Category:** Isolated source-fragment probe (`speclint.py:1281-1300`)
- **Root Cause & Impact:** After a wire parse, both harnesses inspect `ACTION_PROFILES` and directly emit `GRANT_TEXT_FORBIDDEN` instead of calling the actual verifier condition at `seallink_verifier.py:19777-19779`. Impact: A regression in the verifier's mechanical-action text ban leaves this fixture and its NDJSON row green.
- **Expected vs Observed:** Expected: Invokes Step 11b domain verifier check instead of synthesizing refusal. Observed: `(True, 'REFUSE', 'GRANT_TEXT_FORBIDDEN')` manufactured solely from `ACTION_PROFILES`.
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; s=Path('tools/speclint.py').read_text().splitlines(); neg={'id':'synthetic','stage':'post_wire_mechanical_check','expected_refusal':'GRANT_TEXT_FORBIDDEN','object':{'payload':{'terms_text':'example','capabilities':[{'action':'mail/read'}]}}}; ok_w,code_w=True,'OK'; sv=N(ACTION_PROFILES={'mail/read':{'mechanical':True}}); errors=[]; ndjson_rows=[]; _emit_ndjson_row=lambda *a:print(a[3:]); exec('\n'.join(x[12:] for x in s[1280:1300]))"
```

#### BUG-030 (`P2`) — speclint ledger runner never reads or asserts cpfp_anchor P2A integrity constants
- **Code Anchor (`bff37882`):** `tools/speclint.py:1119-1256` | **Clause:** `vectors/RUNNERS.md:315, SPEC-02:172,321-325`
- **Evidence Category:** Isolated source-fragment probe (`speclint.py:1120-1256`)
- **Root Cause & Impact:** The ledger vector loop never inspects `cpfp_anchor` (`51024e73`, 240 base units, TRUC v3) required by `vectors/RUNNERS.md:315`. Impact: Restricted to the ledger-suite integrity check (live P2A controls exist separately in Trace 03 and `p2a_peer.py`): corrupted `cpfp_anchor` constants pass `speclint` with zero errors.
- **Expected vs Observed:** Expected: Integrity error for malformed `p2a_dust_floor_base_units: 239`. Observed: `[]` (`cpfp_anchor` never inspected).
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; s=Path('tools/speclint.py').read_text().splitlines(); vectors={'ledger-scripts-and-opreturn.json':{'cpfp_anchor':{'p2a_dust_floor_base_units':239},'script_policies':[],'namecoin_prefix_scripts':{'positive':[],'negative':[]},'opreturn_frames':[],'opreturn_negative':[],'merkle_batch_0x02':{'unsorted_input_digests':[],'merkle_root':'x','proofs':[],'negative_tampered_proof':{}}}}; sl=N(build_merkle_tree=lambda _:('x',None),verify_merkle_proof=lambda _:False); errors=[]; checked=0; ndjson_rows=None; _emit_ndjson_row=lambda *a:None; exec('\n'.join(x[4:] for x in s[1119:1256])); print(errors)"
```

#### BUG-031 (`P2`) — build_security_suite restart_recovery runner drops raw_input_hex and executed_resource_path when invoking verify_invocation
- **Code Anchor (`bff37882`):** `tools/build_security_suite.py:561-575,597-611` | **Clause:** `vectors/RUNNERS.md:83,265, schemas/runner-contract.schema.json:1183-1229,6352-6359, PROFILE-agent-v1:50`
- **Evidence Category:** Isolated source-fragment probe (`build_security_suite.py:564-575,601-611`)
- **Root Cause & Impact:** Both pre- and post-restart loops omit `raw_input_bytes` and `executed_resource_path` defined in the closed `RestartStep` ABI. Impact: Digest- and path-bound `agent/tool` restart cases lose host inputs, causing false refusals or matching refusals for the wrong reason.
- **Expected vs Observed:** Expected: `b'ab' docs/test` twice. Observed: `None None` twice.
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; s=Path('tools/build_security_suite.py').read_text().splitlines(); step=dict(invocation={},bundle={},raw_input_hex='6162',executed_resource_path='docs/test'); v=N(verify_invocation=lambda *a,**k:print(k.get('raw_input_bytes'),k.get('executed_resource_path'))); inp={'executor_cfg':{}}; ch=journal=restarted=raw_msg=None; exec('\n'.join(x[12:] for x in s[563:575])); exec('\n'.join(x[12:] for x in s[600:611]))"
```

#### BUG-032 (`P2`) — mutation_audit subprocess classifier counts signal-killed crashes (e.g. SIGSEGV returncode=-11) as strict semantic mutation kills
- **Code Anchor (`bff37882`):** `tools/mutation_audit.py:1210-1234,1824-1834,1906,1966-1980` | **Clause:** `CONFORMANCE.md:63, conformance/floor.json:46-66`
- **Evidence Category:** Private helper probe (`mutation_audit._classify_outcome`)
- **Root Cause & Impact:** `_classify_outcome` routes any nonzero subprocess exit without a Python traceback to `semantic_fail`, including negative signal exit codes (the separate forked execution path classifies abnormal child termination as an exception). Impact: On the subprocess path, mutated children terminating via OS signals are classified as `semantic_fail` without returning a conformance verdict (no measured inflation of published kill rates is established).
- **Expected vs Observed:** Expected: Runtime/crash classification excluded from strict semantic kills. Observed: `semantic_fail`.
```bash
python3 -B -c "from subprocess import CompletedProcess; from runpy import run_path; f=run_path('tools/mutation_audit.py')['_classify_outcome']; print(f(CompletedProcess([], -11, '', ''),vectors_only=True)[0])"
```

#### BUG-033 (`P2`) — speclint Trace 03 balance check ignores extra unexpected quota buckets in quotas_used
- **Code Anchor (`bff37882`):** `tools/speclint.py:539-561` | **Clause:** `vectors/RUNNERS.md:364,387, SPEC-06:76-80,170`
- **Evidence Category:** Isolated source-fragment probe (`speclint.py:548-560`)
- **Root Cause & Impact:** Balance checks iterate only over `expected_settled_balances` keys and never compare the full observed `quotas_used` key set against the expected set. Impact: Extra unintended quota debits created in journal state escape Trace 03 conformance assertions.
- **Expected vs Observed:** Expected: Balance-set mismatch error for extra `('extra', 'q', 'term')` bucket. Observed: `[]`.
```bash
python3 -B -c "from pathlib import Path; from types import SimpleNamespace as N; s=Path('tools/speclint.py').read_text().splitlines(); exp_c={'expected_settled_balances':[{'account':'own','quota_key':'q','bucket_id':'term','used':1}]}; jr_a=N(quotas_used={('own','q','term'):1,('extra','q','term'):1}); sv=N(_normalize_qkey=lambda v:v); errors=[]; exec('\n'.join(x[12:] for x in s[547:560])); print(errors)"
```

## 4. Phase-1 `SBUG-001`–`SBUG-020` Differential Parity Matrix & Diagnostic Coverage Analysis

The table below maps how the pinned `bff37882` Python stack behaves on every locked Phase-1 specification/schema contradiction documented in the companion audit artifact `phase1-formal-spec-audit.md` (`7` P1, `13` P2). None of these 20 entries are re-filed as Phase-2 `BUG-*`.

| Phase-1 SBUG | Sev | Python Parity | Python Anchor(s) | Observed Behavior vs Locked Phase-1 Model |
|---|---|---|---|---|
| `SBUG-001` | P1 | `patched` | `seallink_verifier.py:3858-3865,21256-21262` | Applies recovery-boundary D27-FORK-1 exemption (non-closing `SEAL_SPENT`, zero closure written) vs literal `SPEC-02:317`/`refusal-codes.json:32`. |
| `SBUG-002` | P1 | `upstream_literal` (schema-enabled) | `seallink_verifier.py:2805-2814,3043`; `seallink_ref.py:5843-5853` | Schema-enabled pipeline rejects host `#frag` at Step 8 (`WIRE_MEMBER`) before Step 9b.2 (`WIRE_STRING`); distinct fragment positions remain separated. |
| `SBUG-003` | P1 | `mixed` (consumer defaults vs schema) | `seallink_verifier.py:2417-2418,2485-2492,3393-3414,4260,4290`; `nc_rpc_adapter.py:1840-1855,2851,2890`; `speclint.py:1518-1527` | Adapter emits `txs`/`blocks` and omits `history_truncated` when clean; `ChainView.__init__` copies input while individual consumers apply defaults; `speclint` validates against the pinned schema. |
| `SBUG-004` | P1 | `upstream_literal` (`SPEC-03:102`) | `seallink_verifier.py:18590-18633` | Permits live rotated `link.grant` fallback for BOTH `root-cancel` and `root-rotate` (`SPEC-03:102` vs `SPEC-03:208`), matching `Identity.lean:807-811`. |
| `SBUG-005` | P1 | `patched` | `seallink_verifier.py:11225-11234,11490-11499` | Otherwise valid shallow confirmed `0x09`/`0x04` anchors return `CHAIN_DEPTH_INSUFFICIENT`; absent anchors return `CRED_ANCHOR_MISSING`. |
| `SBUG-006` | P1 | `mixed` (schema enforcement vs runtime) | `seallink_verifier.py:21639,21864,21941,22003`; `speclint.py:1460-1483` | When schema validation executes (note `require_jsonschema=False` permits fallback when `jsonschema` is unavailable and does not disable an installed validator), pinned schema unconditionally requires `quotas` (`WIRE_MEMBER`); runtime logic tolerates omitted `quotas` on `op=='close'` when schema enforcement is bypassed. |
| `SBUG-007` | P1 | `patched` (`LOG_COMPROMISED`-first) | `seallink_verifier.py:16186-16197,16528-16532,16623-16634,16820-16823` | Defers `verdict=='fail'` and continues scanning so `LOG_COMPROMISED` always wins regardless of notary array order. |
| `SBUG-008` | P2 | `patched` | `seallink_ref.py:3427-3446`; `seallink_verifier.py:18980-19004` | Loads `arg_types` from `registry/actions.json` and enforces D27-FORK-2 declared-type guard on prefix/suffix narrowing. |
| `SBUG-009` | P2 | `patched` | `seallink_verifier.py:2841-2865,10797-10818`; `gen_vectors.py:91-99,3300,3326` | Treats `seallink-contract/1` as an unsigned bare document with separately signed `seallink-assent/1` envelopes. |
| `SBUG-010` | P2 | `patched` (runtime) / `unimplemented` (prose lint) | `seallink_verifier.py:23240,23310`; `speclint.py:1971-2028` | Runtime loads `MigrationExportBundle` (`23240`) and `MigrationInventory` (`23310`) from `schemas/invocation.schema.json`; `speclint.py` never checks the stale `schemas/migration.schema.json` prose link. |
| `SBUG-011` | P2 | `patched` | `seallink_verifier.py:6515-6559,10861-10889`; `nc_rpc_adapter.py:546-554` | Supports `seallink-assent/1` batch leaves under `0x02` Merkle roots across both guardian and contractual assent paths. |
| `SBUG-012` | P2 | `patched` | `seallink_verifier.py:11845-11848,15647-15654`; `run_traces_regtest.py:3899-3937` | Binds `0x14` frame to checkpoint content address and checks item inclusion against `payload.batch_root`. |
| `SBUG-013` | P2 | `mixed` (raw parser vs schema cap) | `seallink_ref.py:2742-2808`; `nc_rpc_adapter.py:1610-1620,1710-1725`; `conformance/schemas/chainview.schema.json:108,131` | Raw parser & adapter emit full >10,000 B `output_script_hex`, which fails `chainview.schema.json:108,131` `maxLength: 20000`. |
| `SBUG-014` | P2 | `patched` (admission) / **diverges from Lean** (durable state) | `seallink_verifier.py:5555-5574,5659-5679`; `Identity.lean:237-240` | Admission matches the patched interpretation (admitting unchanged `(seq, hash)` renewal on a new anchoring txid), **but durable state differs from the locked Lean model**: `Identity.lean:237-240` records the changed anchor under default recording, whereas `seallink_verifier.py:5565-5572` can preserve the previous anchor. |
| `SBUG-015` | P2 | `patched` | `seallink_verifier.py:8385-8423,9143-9156` | Recognizes Path 2 calendar-majority emancipation even when the status seal remains unspent. |
| `SBUG-016` | P2 | `patched` | `seallink_verifier.py:9757-9775,9797-9813`; `run_traces_regtest.py:1530-1546` | Enforces `both_of_2(disposer, arbiter)` on vacant-slot `0x12` initial activation. |
| `SBUG-017` | P2 | `patched` | `seallink_verifier.py:13323-13325,14156-14174` | Allows permanent end-of-life terminal checkpoint at `seq=4096` without handover policy; rejects `seq=4097` on ordinary admission. |
| `SBUG-018` | P2 | `patched` | `seallink_verifier.py:11447-11451`; `run_traces_regtest.py:3891-3894` | Reads `payload.notary` directly, matching closed `credential.schema.json`. |
| `SBUG-019` | P2 | `mixed` (runtime vs schema) | `seallink_verifier.py:21419-21425`; `run_traces_regtest.py:1199-1223,3071-3103` | Schema permits omitting `settlements`; verifier defaults omitted `settlements` to `[]` (passing when zero reservation lines exist, refusing `WIRE_MEMBER` when any reservation line—even amount `0`—exists); Traces 01/04 omit `settlements` on quota-free receipts. |
| `SBUG-020` | P2 | `upstream_literal` | `seallink_verifier.py:19913-19937,20008-20011,22909-22939,23034,23079` | Enforces `registry/actions.json` `starts` quota, leaving the duration-only branches (`20008-20011,23034,23079`) unreachable under the production registry (test-only overrides at `32031,32638`). |

### 4.1 Structural Analysis: Absence of Independent Diagnostic Coverage for Phase-1 Contradictions
Static inspection of `tools/speclint.py` (`3,437` LOC) and `tools/mutation_audit.py` (`2,280` LOC) shows why none of the 20 locked Phase-1 contradictions (`0/20`) had independent diagnostic checks in the existing lint/mutation suite:
1. **Syntax-oriented prose lint:** `speclint.py:1971-2028` verifies structural presence of `SL-*` rule identifiers, object types, and refusal codes as strings, without a semantic model of precedence, conditional requirements, or cross-document state-machine consistency (`SBUG-001, 004, 005, 007, 014, 015, 016, 017, 018, 020`), and does not verify prose-referenced schema paths (`SBUG-010`).
2. **Schema-first (not prose-first) fixture validation:** `speclint.py:1400-1562` validates fixtures constructed to satisfy the pinned JSON Schemas rather than deriving independent accept/reject expectations directly from normative prose. In the locked Phase-1 audit artifacts, the **5 mechanical prose-first schema-audit divergences** in `lean/schema-audit-prose-first.json:9208-9292` map to **4 distinct SBUGs** (`DIV-W1-03` -> `SBUG-002`; `DIV-W2-03A` & `DIV-W2-03C` -> `SBUG-003`; `DIV-W2-04` -> `SBUG-013`; `DIV-W6-01` -> `SBUG-006`), while the 5th schema-vs-prose defect (`SBUG-019`) is represented separately in `lean/prose-expectations-frozen.json:740-748` and `lean/SealLinkD27/GrantsDelegation.lean:1181-1212`. None of these five schema-vs-prose splits are flagged by `speclint.py`.
3. **Admission-level patching vs mixed runtime/schema/durability divergence:** At the admission level, `seallink_verifier.py` implements the author's intended `patched` behavior on `13/20` entries (`SBUG-001, 005, 007, 008, 009, 010, 011, 012, 014, 015, 016, 017, 018`), qualified by mixed schema/runtime behavior on `SBUG-003, 006, 013, 019` and a **durable-state divergence on `SBUG-014`** (`Identity.lean:237-240` records the changed anchor under default recording whereas `seallink_verifier.py:5565-5572` can preserve the previous anchor). Meanwhile `SBUG-020` leaves duration-only branches dead under the production registry except under test-only `ACTION_PROFILES` overrides. Together, these splits create concrete cross-implementation interoperability risk whenever independent Go and Rust teams implement strictly from the normative prose and closed schemas.

## 5. Engineering Viability Verdict & Concrete Recommendations on the Python Reference Scripts in `seallink-spec`

### 5.1 Executive Verdict

> **VERDICT: CONSTRAIN & QUARANTINE NOW; DO NOT USE AS PRODUCTION CODE OR SOLE NORMATIVE ORACLE; PRESERVE HIGH-VALUE RELEASE/REGTEST/RAW-PARSING ASSETS WHILE PROGRESSIVELY REPLACING THE MONOLITHIC VERIFIER WITH INDEPENDENT CLEAN-ROOM GO & RUST IMPLEMENTATIONS FOR RC1.**

The Python tooling in `seallink-spec` (`160,063` LOC across `44` files) delivered genuine engineering value across `draft.7` through `draft.27` — building a **4,008-case security-conformance corpus (including `2,869` `REFUSE` cases and `1,139` positive/uncertain cases)**, binary-safe raw Namecoin consensus parsing (`seallink_ref.py:2742-2808` and `nc_rpc_adapter.py:1464,1612`), rigorous release-gate signature/promotion checks (`verify_rc1_gate.py` coordinated with `.github/workflows/release.yml:24-38` and `deploy-site.yml:51-61`), and live two-node Namecoin regtest controls (including the `100,000`-base-unit standalone P2A relay check in `conformance/p2a-regtest/p2a_peer.py:91-103` + `observed-result.json:7-16` and the `239`/`240`-sat negative/positive P2A dust-floor boundary controls in Trace 03 at `run_traces_regtest.py:2434-2478` + `observed-traces.json:412-419`).

Importantly, `CONFORMANCE.md:48-56` already distinguishes the reference verifier from operational production requirements, and `CONFORMANCE.md:64-78` already mandates independent clean-room Go and Rust qualification while placing the Python scripts outside the 41-file normative digest. **As SealLink approaches RC1, however, our measured observations and engineering judgment identify four structural risks that require bounding the Python stack immediately:**

1. **Monolithic complexity & duplicated validation paths:** A `33,529`-LOC single-file verifier (`Tier1Verifier`: `21,968` LOC; `verify_origin_and_status`: `3,266` LOC; `11` direct methods of `380–739` LOC) creates high maintenance risk. Alongside it, this audit uncovered concrete accounting, boundary, precedence, and stage-mode defects (`BUG-001` P0; `BUG-002`, `BUG-003`, `BUG-004` P1) plus adapter/SPV discrepancies (`BUG-005`–`BUG-008`).
2. **Implementation-coupled oracle circularity:** All `34/34` actual vector generators (`93,660` LOC) import both `seallink_ref.py` and `seallink_verifier.py`; `gen_vectors.py` derives expected JCS bytes, IDs, digests, and Trace 04 `journal_writes` from the implementation under test; and `9,036` LOC of embedded verifier tests rely heavily on internal helpers (`2,075` `sl.*` calls, `619` private attribute accesses, `13` executable `enforce_schemas=False` kwargs, `6` `ACTION_PROFILES` assignments, `41` `kills L...` annotations). High mutation scores on enumerated sites do not provide completeness against missing invariants or cross-document contradictions.
3. **Non-production-grade pure-Python secret cryptography:** `seallink_ref.py` implements secp256k1/BIP-340, P-256, and Ed25519 scalar arithmetic in variable-time Python arbitrary-precision integers with data-dependent branches. It MUST remain strictly bounded to deterministic public-input test fixtures and NEVER be used for production secret-bearing signing or custody.
4. **Operational coupling inside the specification repository:** Even though `CONFORMANCE.md:76-78` excludes Python files from the 41-file normative digest, housing `160K` LOC of imperative Python (`89,099` LOC across `33` historical `build_*.py` suites plus `1,887` LOC in `build_site.py`) and `139.2 MB` of generated JSON inside `seallink-spec` couples release workflows, trusted-script staging, and clean-room conformance verification to one heavily patched prototype.

### 5.2 Component-by-Component Engineering Disposition

| Component | LOC | Disposition | Rationale & Concrete Boundary |
|---|---:|---|---|
| `tools/seallink_verifier.py` | 33,529 | **CONSTRAIN -> PROGRESSIVELY REPLACE** | Fix `BUG-001` (P0) and `BUG-002`–`BUG-004` (P1) immediately while preserving regression behavior and migration evidence during Go/Rust qualification; extract the `9,036`-LOC embedded `self_test` / `_self_test_impl` blocks before retiring inline coverage; **do NOT treat as normative oracle or production base**. |
| `tools/seallink_ref.py` | 9,151 | **CONSTRAIN & SPLIT** | Preserve readable public-input reference primitives and binary-safe raw Namecoin consensus parsing (`2742–2808`). Fix `BUG-011`–`BUG-013`, delete dead `_is_malformed_number_error`, and expand the abbreviated clause-digest check (`6386–6387`). **Strictly prohibit** production secret-bearing operations; extract `_self_test_impl` (`3,157` LOC). |
| `tools/nc_rpc_adapter.py` | 6,347 | **RETAIN & REFACTOR** | Raw Namecoin observation and decoding (`1464,1612`) have independent value. Fix `BUG-008` (shared initial/recheck seal classification), clarify or relax `BUG-007` non-ward UTC interval policy, fix `BUG-017`–`BUG-021`, extract `self_test()` (`3,201` LOC), and split RPC transport / decoder / spend-resolver modules. |
| `tools/verify_rc1_gate.py` | 2,378 | **KEEP & HARDEN** | Strongest reusable engineering asset in `tools/`: preserve canonical signer grammar (`537–611,794–869`), OpenSSH SSHSIG verification (`935–980`), git mode/path checks (`228–265,1023–1055`), and promotion checks (working alongside qualified trusted-main ref controls in `.github/workflows/release.yml:24–38` and `deploy-site.yml:51–61`). Fix `BUG-009` (parse JSON AST spans on the two conformance schemas instead of raw substring replacement), harden `BUG-010` (`SHA256SUMS` on standalone ordinary RC gate), `BUG-027` (compact JSON `$id`), and `BUG-028` (standalone NDJSON validation). |
| `tools/speclint.py` | 3,437 | **DECOMPOSE & STRENGTHEN** | Preserve existing registry, schema, coherence, archival retarget (`1210–1219`), and canonical NDJSON producer checks (`3054–3314`). Split `main()` (`1,635` LOC), add independent cross-document prose-vs-schema consistency checks, and fix `BUG-029` (invoke verifier check at `19777–19779`), `BUG-030` (`cpfp_anchor`), and `BUG-033` (exact `quotas_used` key-set equality). |
| `tools/mutation_audit.py` | 2,280 | **RETAIN AS SUPPLEMENTARY ASSURANCE** | Fix `BUG-032` on the subprocess path so signal crashes never count as `semantic_fail`. Treat mutation scores as supplementary coverage signals rather than a completeness proof; modifying or retiring the existing CI mutation gate requires an explicit conformance-policy revision. |
| `tools/gen_vectors.py` + `33` `tools/build_*.py` | 93,660 | **FREEZE PROVENANCE -> TRANSITION INCREMENTALLY** | Preserve independently grounded known answers, historical regression inputs, and reproducibility while adding provenance tagging (without silently breaking the closed fixture contract). Transition away from the `31` accumulated draft/mutation/boundary/branch scripts (`82,373` LOC) once dual Go+Rust differential testing is live; fix `BUG-031` in `restart_recovery`. |
| `conformance/traces-regtest/run_traces_regtest.py` + `p2a_peer.py` | 7,063 | **KEEP & IMPROVE** | Genuine two-node Namecoin regtest evidence (nine archived traces, Trace 03 `239`/`240`-sat P2A boundary controls, and standalone `100,000`-base-unit `p2a_peer.py` relay check) is worth keeping. Separate live chain evidence from offline algorithmic boundary fixtures, fix `BUG-022`–`BUG-026`, decouple from private `sl._*`/`sv._*` internals, and expand coverage (high-S DER, legacy witnessless firstupdate, magic-prefixed AuxPoW, separating regtest BIP94 from mainnet difficulty-retarget checks per `PROFILE-artifact-v1.md:91,95,99–101` alongside existing archival checks at `speclint.py:1210–1219`). |
| `tools/build_bundle.py` | 331 | **KEEP** | Appropriately bounded documentation publisher (`331` LOC) with hash/registry determinism checks; keep strictly non-normative. |
| `tools/build_site.py` | 1,887 | **KEEP (NON-NORMATIVE PUBLICATION)** | Retain as non-normative website publication tooling and track its deployment workflow dependencies (`deploy-site.yml`) explicitly during any tooling relocation. |

### 5.3 Concrete 3-Horizon Action Plan for Upstream Spec Maintainers

#### Horizon 1 — Immediate Pre-RC1 Corrections (Planning Estimate: ~1–2 Weeks, Staffing-Dependent)
1. **Resolve the 20 locked Phase-1 specification/schema contradictions** documented in `phase1-formal-spec-audit.md` (`SBUG-001`–`SBUG-020`) across normative prose, registries, and closed schemas — prioritizing the 7 P1 contradictions (`SBUG-001`–`SBUG-007`) and the five schema-vs-prose splits (`SBUG-002, 003, 006, 013, 019`) so independent Go and Rust teams share unambiguous contracts.
2. **Patch `BUG-001` (P0) and `BUG-002`–`BUG-004`, `BUG-009` (P1)** across `seallink_verifier.py` and `verify_rc1_gate.py` immediately, followed by the P2 conformance, adapter, harness, and standalone-gate items (`BUG-005`–`BUG-008`, `BUG-010`–`BUG-033`), preserving all existing release CI controls while hardening standalone paths.
3. **Introduce explicit vector provenance without silently altering the closed fixture contract:** Tag fixture provenance (`external_standard` | `authored_normative` | `live_regtest_raw` | `reference_generated`) via a coordinated schema/contract revision, and require cross-checking of reference-generated expectations against an independent verifier or formal model.
4. **Reinforce the non-normative and non-production boundary on `tools/`:** Maintain explicit precedence banners (`SPEC-00:114`, `CONFORMANCE.md:48–56`) prohibiting production secret-bearing custody through pure-Python scalar arithmetic.

#### Horizon 2 — Controlled Tooling Separation & Test Migration (Pre-`v1.0.0`)
1. **Decouple implementation dependencies across release and test workflows:** Because Python tooling is already outside the 41-file normative digest (`CONFORMANCE.md:76–78`), the real separation task is untangling implementation dependencies across `speclint.py:39–44`, `.github/workflows/release.yml:24–36`, `deploy-site.yml`, `mutation_audit.py`, and `run_traces_regtest.py:149–184` before relocating heavy conformance/generator scripts to a companion repository or clearly demarcated non-normative directory.
2. **Migrate regression tests BEFORE deleting embedded coverage:** Move the valuable regression and isolated fault-injection checks out of the `15,394` LOC of embedded `self_test` blocks (`seallink_verifier.py` `9,036` + `seallink_ref.py` `3,157` + `nc_rpc_adapter.py` `3,201`) into external test suites, clearly distinguishing fault-injection tests from production-configuration conformance evidence and eliminating unnecessary global `ACTION_PROFILES` mutations or schema bypasses.
3. **Consolidate historical vector builders incrementally:** Transition away from the `31` draft-by-draft/mutation/boundary/branch generator scripts (`82,373` LOC) toward domain-owned declarative fixture sets validated against the closed Draft 2020-12 schemas and prose-first differential checks.

#### Horizon 3 — Independent RC1 / `v1.0.0` Assurance Architecture
1. **Execute the clean-room dual-implementation mandate (`CONFORMANCE.md:64–78`) with an explicit independence protocol:**
   - **Clean-Room Go & Rust Implementations:** Build independent Go and Rust verifiers backed by vetted constant-time cryptographic libraries, strictly honoring the existing clean-room reader allowlist (which excludes both `tools/` and external formal-audit artifacts during initial implementation development).
   - **Post-Implementation Differential & Formal Evaluation:** Publish an explicit independence protocol separating clean-room implementation from subsequent cross-implementation differential fuzzing, live two-node Namecoin regtest validation (`run_traces_regtest.py` + `p2a_peer.py`), and comparison against an independently maintained formal specification model (such as the companion Lean 4 `SpecModel` audit artifact under `lean/`, keeping candid track of its disclosed modeling abstractions from `phase1-formal-spec-audit.md` Section 6).
   - **Architectural Proposal — Verified Pure Core:** Extracting a `#![no_std]` `#![forbid(unsafe_code)]` pure decision core for formal refinement against a Lean 4 `SpecModel` is a strong long-term assurance direction whose full-protocol refinement scope, replay/linkage coverage, and trusted computing base should be scoped and demonstrated explicitly before gating releases on it.
2. **Amend the release contract before retiring the Python verifier:** Because the current release contract explicitly requires live-computed Python canonical NDJSON, complete retirement of `seallink_verifier.py` requires an amended release contract and replacement evidence workflow once dual Rust+Go conformance is green. Retain Python where it delivers durable, bounded value: hardened `verify_rc1_gate.py`, live two-node Namecoin regtest orchestration (`run_traces_regtest.py` + `p2a_peer.py`), `build_bundle.py`, and `build_site.py`.

## 6. Verification & Review Record

- **Upstream Integrity:** `git diff --quiet bff37882 -- spec/ schemas/ registry/ profiles/ conformance/ CONFORMANCE.md OPEN-QUESTIONS.md tools/ vectors/` = exit `0` (zero diff on any pinned upstream file); locked Phase-1 artifacts (`lean/` and `phase1-formal-spec-audit.md`) remain unmodified.
- **Reproducer & Static Verification:** All `33` findings (`BUG-001`–`BUG-033`) are classified by explicit evidence category in Section 3.1; all printed stdlib `python3 -B` checks executed with exit code `0` on pinned `bff37882` (without modifying upstream files). Archived regtest traces and the two-node P2A network control were inspected statically via pinned artifacts rather than re-executed over a live network.
- **Defensive Review & Remediation:** An initial draft of this report underwent an independent read-only defensive review checking source anchors, normative citations, severity rationale, AST/LOC forensics, Phase-1 SBUG parity, architectural fairness, and publication hygiene. That review returned `CHANGES_REQUIRED` across seven acceptance criteria (anchor/evidence separation, severity re-triage of `BUG-005`–`BUG-008` and `BUG-010`, generator/AST/corpus/P2A count corrections, schema-divergence and `SBUG-014` durable-state parity, release-workflow/contract alignment, and removal of internal audit workflow markers). All seven criteria were remediated directly in this finalized revision; no separate post-edit re-review was run.

