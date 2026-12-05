# Cold-Start Pre-`v1.0.0-rc1` Readiness Qualification Report — SealLink `v1.0.0-draft.21`

- **Audit Date (UTC):** `2026-12-05`
- **Role:** Cold-Start Protocol Standards Reviewer & Systems Auditor (zero prior context)
- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.21` (tag object `b25b0a42baf5ac6efce2c3f28f19cceabc6999f4`, SSH-verified against `ALLOWED_SIGNERS`: `ivan@relux.works`, ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`)
- **Target Commit:** `bd4e015af0be5502baa41aeaeeb1e22023d1cf54` (SSH-verified)
- **Target Tree:** `f532327945baa88afa4cada3e96d314078ddaffc`
- **Delivery Branch:** `audit/draft21-cold-pre-rc1`
- **Live Endpoints Audited:** `https://seallink.org/`, `https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.21`

---

## 1. Executive Verdict

### **VERDICT: `NO-GO` for freezing `v1.0.0-rc1` on commit `bd4e015`**

**Core Protocol & Verification Assessment (Strong):**
The core SealLink v1.0 wire protocol (`SPEC-00`–`SPEC-07`, decided `PROFILE-mail-v1` / `PROFILE-agent-v1` / `PROFILE-artifact-v1`), all `10` normative registries (`39` object types, `90` refusal codes), all `16` closed Draft 2020-12 schemas (`0` broken `$ref`s), the deterministic `3,050`-row canonical NDJSON suite (`sha256 = a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738`), the honest AST mutation audit (`5,141/5,141` [`100.0%`] full strict-semantic kills; `3,071/3,709` [`82.8%`] portable `--vectors-only` verifier; `300/1,255` [`23.9%`] calibrated strict-semantic `--vectors-only` ref), the live Namecoin `nc28.0` regtest proofs (`19/19` raw-tx `OP_RETURN` decoding, `21/21` `artifact_sha256`, `p2a-regtest` untouched), and the unified SSH-attested RC1 gate (`tools/verify_rc1_gate.py`) exhibited **ZERO core cryptographic, consensus-logic, or reference-verifier algorithmic defects**.

**Why `NO-GO` Before Freezing `v1.0.0-rc1`:**
Under `CONFORMANCE.md §4`, tagging `v1.0.0-rc1` cryptographically freezes `normative_tree_sha256` (which includes `vectors/RUNNERS.md`, `spec/`, `schemas/`, `registry/`, decided `profiles/PROFILE-*.md`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `conformance/schemas/chainview.schema.json`) and `vectors_tree_sha256` (`vectors/*.json`), requiring independent blind Go and Rust clean-room implementations to reproduce all `3,050` canonical NDJSON rows byte-for-byte **without reading `tools/*.py`**. This cold audit surfaced **4 concrete clean-room / fixture blockers** directly inside the frozen RC1 corpus (`B-01`–`B-04`), plus **3 high-priority specification/wire/ADR coherence defects** (`H-01`–`H-03`), that would break blind Go/Rust clean-room parity on `bd4e015` and force an immediate `v1.0.0-rc2` churn:

1. **`B-01` (`vectors/RUNNERS.md §2.2` & `§2.3`):** `JournalSeed` and `ChainView` field names, key formats, and container types in `RUNNERS.md` directly contradict `schemas/runner-contract.schema.json`, `conformance/schemas/chainview.schema.json`, and live `vectors/*.json` on 12+ fields (e.g., `quotas_used`, `quota_watermarks`, `manifest_heads` documented as maps instead of arrays; `sessions` keyed by `session_id` instead of `token_sha256`; `nonces` documented as `[scope, nonce]` pairs instead of `{scope: Hex64}`; `inputs[].witness_hex`/`names[].registrations[]` instead of `inputs[].witness`/`name_registrations[]`; `LogCtx` omitted).
2. **`B-02` (`vectors/security-conformance.json#d20-fix34-seal-tx-same-block-funding-refuse` vs `vectors/RUNNERS.md §2.3` `D21-FIX-17`):** Prerequisite `0x01` anchor tx `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193` still carries `"outputs": {}` with bare `"opreturn_hex"`. **Empirically verified:** a verifier obeying `RUNNERS.md §2.3` L115 literally (*"MUST NOT be treated as a valid zero-value `SLNK` output"*) emits **`CHAIN_FRAME_INVALID`** instead of **`CHAIN_TX_CONSTRUCTION`**, breaking byte-identical NDJSON parity.
3. **`B-03` (`vectors/RUNNERS.md:162, 209` `owner_command(policy-apply)`):** Instructs clean-room runners to enforce an impossible equality against `paired_statement.payload.seq` (`policy-apply` arguments contain only `statement_id` and `config_sha256`) and omits the actual three checks and refusal codes in `SPEC-03 §6:193` (`NAME_OWNER_MISMATCH`, `DEVICE_UNAUTHORIZED`, `MANIFEST_MISMATCH`).
4. **`B-04` (`vectors/RUNNERS.md §4` & `§5.1:277`):** Omitting the skip rule for `"input_content_addr"` inside `artifact_and_log_primitives.log_entry_digests` causes a clean-room runner following `§5.1` literally to emit **`3,051` rows instead of `3,050`**; furthermore, `RUNNERS.md §4` omits actively used live vector input keys on **13 runners** (`expected_host_id`, `account_upgraded`, `raw_body_hex`, `manifests`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins`, `pinned_network`/`pinned_genesis`), lists phantom/schema-forbidden keys on **7 runners**, omits live `multi_step_journal` step kind `migration`, and marks `auth_upgrade.expected_account_id` Required though 3 live vectors omit it.

Separately (classified strictly as **Operational / Deployment Status**, NOT a protocol defect): GitHub Release `v1.0.0-draft.21` published cleanly (`immutable: true`, byte-identical to local builds), and `OP-01` branch/tag rulesets and `environment: production` are active; however, `Release` workflow `47484888327` failed in `Deploy seallink.org to Cloudflare Pages` (`ID 145587375803`) with Cloudflare API `Authentication error [code: 10000]`, leaving live `https://seallink.org/` stuck on `v1.0.0-draft.20` (`HTTP 404` on all `v1.0.0-draft.21` schemas/bundles and un-synced `draft.3..draft.7` `.html` archives) until the `production` environment Cloudflare API token permissions are fixed and `deploy-site.yml` is re-run.

All protocol/corpus findings are surgical documentation, schema, and single-fixture fixes requiring **zero protocol redesign**. Resolving `B-01`–`B-04` and `H-01`–`H-03` (plus re-deploying `seallink.org`) will yield a clean `GO` for `v1.0.0-rc1`.

---

## 2. Ranked Findings Table (Protocol, Clean-Room Corpus & Documentation)

*(Operational deployment / GitHub ops items are tracked separately in Section 6.)*

| ID | Severity | Area | Location(s) | Summary & Concrete Impact |
| --- | --- | --- | --- | --- |
| **B-01** | **BLOCKER** | Clean-Room Harness (`JournalSeed`, `ChainView`, `LogCtx`) | `vectors/RUNNERS.md:90-102, 116, 118` vs `schemas/runner-contract.schema.json:85-413, 691-785, 6698-7090` & `conformance/schemas/chainview.schema.json:155-191, 334-340` | `RUNNERS.md §2.2` contradicts `runner-contract.schema.json` and live `vectors/*.json` on container types, key formats, and field names for `closures`, `nonces`, `auth_nonces`, `quotas_used`, `quota_watermarks`, `sessions`, `manifest_heads`, `log_heads`, `statement_heads`, `migrations_applied`, `receipt_store`, and omits `recovery_epoch_cutoff` & `LogCtx` (22 fields). `RUNNERS.md §2.3` names nonexistent `inputs[].witness_hex`, `inputs[].witness_policy`, and `names[].registrations[]` (actual: `inputs[].witness`, `prev_input.witness_policy`, `name_registrations[]`). Live shorthand bare-key `closures` (`<txid>:<vout>`, `<grant_id>`, `"role-pa-1"`) are undocumented. |
| **B-02** | **BLOCKER** | Vector Physical Consistency (`D21-FIX-17`) | `vectors/security-conformance.json` (`d20-fix34-seal-tx-same-block-funding-refuse`) & `vectors/RUNNERS.md:115` vs `conformance/schemas/chainview.schema.json:220, 227` | Prerequisite `0x01` anchor tx `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193` carries `"outputs": {}` and bare `"opreturn_hex"`, violating `D21-FIX-17`. Strictly enforcing `RUNNERS.md:115` flips the verdict from `CHAIN_TX_CONSTRUCTION` to **`CHAIN_FRAME_INVALID`**, breaking clean-room NDJSON parity. (`RUNNERS.md:115` also conflicts with `chainview.schema.json:220`'s fallback precedence.) |
| **B-03** | **BLOCKER** | Clean-Room Spec Coherence (`policy-apply`) | `vectors/RUNNERS.md:162, 209` vs `spec/SPEC-03-identity-and-custody.md:193` & `schemas/invocation.schema.json:353-362` | `RUNNERS.md` instructs runners to enforce an impossible equality against `paired_statement.payload.seq` (`policy-apply` `arguments` only allows `statement_id` and `config_sha256`), omits `issuer == trust_root_pin` (`NAME_OWNER_MISMATCH`), `subject.host_id == target_executor` (`DEVICE_UNAUTHORIZED`), and `object_id == statement_id` (`MANIFEST_MISMATCH`), and leaves `expected_config_bytes` encoding (raw UTF-8 vs hex) unspecified. |
| **B-04** | **BLOCKER** | Clean-Room NDJSON Parity & Runner Inputs | `vectors/RUNNERS.md:194-252, 277` vs `schemas/runner-contract.schema.json` & live `vectors/*.json` | (1) `RUNNERS.md:277` omits skipping `"input_content_addr"` in `log_entry_digests`, causing literal clean-room runners to emit **`3,051` rows instead of `3,050`**. (2) `RUNNERS.md §4` omits live input keys on **13 runners** (`statement.expected_host_id` [6 live cases], `auth_challenge.account_upgraded`, `bearer_session.raw_body_hex` [3 live cases], `federation.manifests` [7 live cases], `commit_edge.raw_body_hex` [2 live cases], `origin_bundles_by_oid`, `trusted_origin_issuer_pins`, `pinned_network`/`pinned_genesis`), lists phantom/schema-forbidden keys on **7 runners** (`raw_payload_bytes`/`raw_payload_hex`, `local_executor`, `multi_step_journal` listing `log_fraud` while omitting live `migration`), and marks `auth_upgrade.expected_account_id` Required though 3 live vectors omit it. |
| **H-01** | **HIGH** | Physical Wire Feasibility (`1 MiB` Multi-Notary & Mainnet Maxima) | `registry/object-types.json:429, 440`, `spec/SPEC-05-contracts-and-credentials.md:205`, `profiles/PROFILE-artifact-v1.md`, `schemas/profile-artifact.schema.json:239-366` | (1) **`seallink-ticket/1` (`1,048,576 B`):** Unaddressed multi-notary wire overflow — even `1 notary + 1 release` (`2 × 64` typical `32-of-32` hops) = `1,689,781 B`; `6 × 2-of-3 + release` (`~1.10 MiB`) and `8 × 1-of-1 + release` overflow `1 MiB`; even at **0 handover hops**, `32` typical `32-of-32` notaries + release (distinct `checkpoint`/`head`) = **`1,395,706 B > 1 MiB`** (fits max `24` typical or `~9` mainnet-max `32-of-32` notaries). (2) **`seallink-log-fraud/1` (`1,048,576 B`):** Typical `P2WPKH` `64 × 32-of-32` fits (`827–903 KB`), but true mainnet maxima (`15-of-15` ×2, 255B name, `smt=256×2`) reaches **`1,056,158 B`** (Mode 3, `+7,582 B` over `1 MiB`), and with 64 KiB `*_raw_hex` reaches `1,093,817 B`–`1,174,043 B`, contradicting `SPEC-05 §6:205`'s unqualified claim. |
| **H-02** | **HIGH** | Schema vs Spec Conflict (`ExecutorCfg`) | `schemas/runner-contract.schema.json:621-690` vs `spec/SPEC-05-contracts-and-credentials.md:155` & `vectors/RUNNERS.md:107` | `ExecutorCfg` (`additionalProperties: false`) omits `trusted_epoch_anchor`, contradicting both `SPEC-05 §6:155` and `RUNNERS.md:107`. |
| **H-03** | **HIGH** | ADR Normative Coherence (8 Contradictions across 9 ADRs) | `decisions/ADR-014, 019, 020, 026, 027, 028, 032, 033, 037, 038` | 8 contradicting/stale *Decision* statements: `ADR-019:29`/`ADR-020:33` retain abolished `D20-FIX-04` `before locked_by_cap` exception (`SPEC-04:177,217` `D21-FIX-15`); `ADR-026:35`/`ADR-028:30` state `4-site`/2-site catch-up instead of `5-site` (`SPEC-05:195`); `ADR-032:5,33` keys `source_journal_pos` by 2-tuple `(service_type, label)` vs 4-tuple (`SPEC-07:43` `D21-FIX-23`); `ADR-027:31` claims `LegacyFirstUpdateProof` verifies `scriptSig` (contradicts `PROFILE-artifact-v1:75`); `ADR-033:28-29` overstates `member_class <= 1 h` and unconditional `runtime_config_sha256`; `ADR-037:5,29,31` uses `vector_suite_sha256` & stale `108/75` regtest counts; `ADR-038:31,34` claims 4-mode `adapter` & historical-tag builder execution; `ADR-014:24` vs `:30` internally contradicts on bundling `runner-contract.schema.json`. |
| **M-01** | **MEDIUM** | Broken Normative Schema Pointer | `spec/SPEC-06-grants-and-delegation.md:212` vs `schemas/invocation.schema.json:571-579` | References `schemas/invocation.schema.json#/$defs/ClosureCause`, which does not exist in `$defs` (the closure `cause` enum is inlined inside `JournalEntry`). |
| **M-02** | **MEDIUM** | SSRF Parameter Omission in `SPEC-03` | `spec/SPEC-03-identity-and-custody.md:168` vs `spec/SPEC-01-wire-and-crypto.md:236` & `registry/locator-schemes.json:68` | `SPEC-03 §4` omits `mt=` from forbidden `magnet:` SSRF parameters (contradicting `SPEC-01 §7:236` and `registry/locator-schemes.json:68`). |
| **M-03** | **MEDIUM** | Tier-2 `4 MiB` Wording & Step-Citation Drift | `registry/object-types.json:454`, `profiles/PROFILE-artifact-v1.md:50` vs `spec/SPEC-01-wire-and-crypto.md:198, 211` & `decisions/ADR-027:31` | `registry/object-types.json:454` still calls `4 MiB` a `"4 MiB consensus-exact page ceiling"` (contradicting `PROFILE-artifact-v1:50,54` & `ADR-027:31`'s profile transport bound with mandatory Tier-1 fallback). `PROFILE-artifact-v1:50` cites `SPEC-01 §7 Step 2` instead of **Step 1** (pre-parse ceiling, L198) / **Step 7** (per-type cap, L211). |
| **M-04** | **MEDIUM** | Stale `4-site` Catch-Up Count in Normative Docs | `spec/SPEC-00-architecture.md:103`, `CONFORMANCE.md:33` vs `spec/SPEC-05-contracts-and-credentials.md:195` & `profiles/PROFILE-artifact-v1.md:31, 35, 38` | Both `SPEC-00:103` and `CONFORMANCE.md:33` still say `"4-site stateful catch-up"` instead of **`5-site`** (including `AbsentNotaryProof`). |
| **M-05** | **MEDIUM** | `trace-03` Runner Citation & Section Reference | `vectors/RUNNERS.md:338`, `vectors/trace-03-delegation-pool-single-use.json:722, 960, 1029` vs `profiles/PROFILE-agent-v1.md:50` | `RUNNERS.md:338` cites `PROFILE-agent-v1 §3` (action table) instead of **`§4`** (raw input digest binding) and omits `child_2_issuer_revocation.raw_input_hex` (L960); `trace-03:722, 1029` retain old Step `3b`/`3c` labels (now `5.5`/`5.6`). |
| **M-06** | **MEDIUM** | Schema Duplicate Synonyms & Tight Wire Ceiling Claims | `schemas/runner-contract.schema.json:3240, 3255`, `spec/SPEC-01-wire-and-crypto.md:122`, `spec/SPEC-06-grants-and-delegation.md:179`, `schemas/invocation.schema.json:427-431, 806-834` | (1) `runner-contract.schema.json` carries unused synonym keys (`expect_registration` vs `expected_registration`, `upgraded_accounts` vs `account_upgraded`, `local_host_id` vs `expected_host_id`) and undocumented `MatrixCase` vs `SecurityCase` required-key divergences. (2) `seallink-session-open/1` (`16,384 B`) claims `<= 24` FIDO2 signers, but with Chrome's `"crossOrigin":false` `24` signers = `16,965 B > 16,384 B` (fits max `23` at 0 quotas; max `2` at schema-max FIDO2 fields). (3) `seallink-journal-entry/1` `session-use` (`maxItems: 96`) reaches `66,513 B > 65,536 B` at schema max (live-reachable max via valid `session-open` is `65,034 B <= 65,536 B`), and `BucketIdStr`/`SingleLine` lack `maxLength`. |
| **L-01** | **LOW** | Broken ADR Cross-Reference Link | `guides/GUIDE-01-custody-and-signers.md:40` | Links to nonexistent `../decisions/ADR-017-quantum-readiness-and-cryptographic-agility.md#L35` (actual file: `../decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md#L35`). All `336` local links inside `decisions/` passed. |
| **L-02** | **LOW** | Minor Editorial / Schema Polish | `vectors/RUNNERS.md:264`, `spec/SPEC-06-grants-and-delegation.md:166-167`, `schemas/runner-contract.schema.json:6903`, `decisions/README.md:15-20`, `decisions/ADR-001,003,005,007,011,013,021,022,025,031` | `RUNNERS.md:264` erroneously attributes `clause_commit` to `claim_obj_golden`; `SPEC-06:166-167` jumps from `11.` to `11b.`; `LogHeadSeed.checkpoints_peaks` has `maxItems: 64` vs `53`; `decisions/README.md` uses 6 composite status badges missing from its legend; minor non-contradictory ADR omissions (e.g., `ADR-005:32` omits `both_of_2`/`single_use_1_of_2`, `ADR-031:29` lists 10 of 12 `JournalEntry.kind` values). |

---

## 3. Scope 1 Audit Details — Clean-Room Implementability, Physical Wire Maxima & 38-ADR Coherence

### 3.1 End-to-End Clean-Room Implementability (`3,050` Canonical NDJSON Rows)
Independently audited strictly from `spec/`, `profiles/PROFILE-*.md`, `schemas/`, `registry/`, `conformance/schemas/chainview.schema.json`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`, and `guides/GUIDE-01`:

- **Verified Clean & Deterministic:**
  - **Normative Corpus Counts:** `11` normative docs (`8` `SPEC-*` + `3` decided `PROFILE-*`), `123` unique `SL-*` rule IDs, `10` normative registries (`39` object types, `90` refusal codes — `90/90` referenced in normative docs and covered in `refusal-coverage-matrix.json`), `16` schemas (`15` in `schemas/` + `conformance/schemas/chainview.schema.json`, `0` broken `$ref`s), `0` open `v1.0.0-rc1` blockers in `OPEN-QUESTIONS.md`.
  - **`RUNNERS.md §7` & `CanonicalNdjsonRow`:** Closed enum `["PASS","FAIL","ADMIT","ADMIT_WARD","ADMIT_AUTONOMOUS","REFUSE","UNCERTAIN"]`, `refusal_code` strictly registered iff `REFUSE` else `""`, suite ordering matches `conformance/floor.json["required_vector_suites"]`, `refusal-coverage-matrix.json` uses `id = case["code"]` (`90/90` unique), `security-conformance.json` uses `id = case["id"]` (`2,648` unique), traces emit `4 + 8 + 9 + 4 = 25` rows, and direct suites (`68 + 88 + 131 = 287` rows) sort stably by prefix before `#`.
  - **Independent audit of emitted `3,050` NDJSON rows:** `0` `CanonicalNdjsonRow` schema errors, `0` non-canonical JCS lines, `0` enum/refusal-code violations, `0` `ok=false` rows, and **`0` contradictory `ok=true` rows** across all `3,050` rows.
  - **`RUNNERS.md §2.0` per-runner defaults:** All 11 documented default overrides (`tier2_name_history.require_writer=false`, `auth_challenge`/`auth_upgrade`/`session_lifecycle`/`statement`/`owner_command` `journal` handling, `chain_obs`/`credential` `risk_class=1`, `log_checkpoint.is_head=true`, `name_resolve.record_head=true`, `journal_cas_fence.external_witness`) are internally consistent with `§2` and live vectors (except `§4.3:208` erroneously marking `auth_upgrade.expected_account_id` Required while 3 live vectors omit it).
  - **`trace-03` raw tool input:** Both `child_1_trace.raw_input_hex` (`sha256 = 8c2bdb699c04eb80c6918b86ec3a35418f5277ed48754a416271e1e47fdb93d8`, `43 B`) and `atomic_quota_rollback.raw_input_hex` (`sha256 = a5f454a908b2694b65059f5d0212f52fe06734ca1a3345f1a7650f990537106d`, `50 B`) match `invocation.object.payload.arguments.input_sha256` exactly (note `M-05`: `RUNNERS.md:338` cites `§3` instead of `§4` and omits `child_2_issuer_revocation.raw_input_hex`).
  - **`policy-apply` `payload.body_sha256`:** Verified exact in `SPEC-03 §6:193` and live vector `d20-fix22-own-host-policy-apply-admit` (`paired_statement.payload.body_sha256 == cmd.payload.arguments.config_sha256 == 18ddda20c9e1...`), **but** `RUNNERS.md:162, 209` misdescribes the three equalities and invents `paired_statement.payload.seq` (`B-03`).
- **Blockers Preventing Blind Clean-Room Parity Without Reading `tools/*.py`:**
  - `B-01` (`JournalSeed` & `ChainView` contradictions + omitted `LogCtx`), `B-02` (`d20-fix34` bare `opreturn_hex` with `outputs: {}` flipping to `CHAIN_FRAME_INVALID` under strict `RUNNERS.md §2.3`), `B-03` (`policy-apply` nonexistent `seq` check), and `B-04` (`log_entry_digests.input_content_addr` `3,051` vs `3,050` rows + 13 runners missing live input keys / 7 runners listing phantom keys).

### 3.2 Physical Wire Feasibility at Protocol Maxima
Exact canonical Restricted RFC 8785 JCS UTF-8 byte counts computed directly from `schemas/*.schema.json`:

| Construct / Ceiling | Configured Limit | Computed Exact Worst-Case JCS Size | Assessment |
| --- | ---: | --- | --- |
| **`seallink-member-entry/1`** (`registry/object-types.json:83`) | `8,192 B` | **`4,179 B`** schema max (`4,119 B` mainnet `main`) | **PASS (Exact match to `4,179 B`; `4,013 B` headroom)** |
| **`seallink-log-fraud/1`** (`registry/object-types.json:429`, `SPEC-05 §6:205`) | `1,048,576 B` | `32-of-32` typical (`P2WPKH`, short name, 64 bare hops): **`827,704 B`** (Mode 4) / **`839,901–841,265 B`** (Mode 2) / **`902,739 B`** (Mode 3 `smt=256×2`).<br>**Mainnet max (`15-of-15` ×2, 255B name, 64 bare hops = `946,561–947,329 B`):** Mode 3 (`smt=256×2`, no raw hex) = **`1,056,158 B`** (**`+7,582 B` OVER**); with 64 KiB `*_raw_hex`: Mode 4 = **`1,093,817 B`**, Mode 2 = **`1,169,958 B`**, Mode 3 = **`1,174,043 B`** (**OVER**). | **HIGH (`H-01`)**: `~823 KB` holds only for `P2WPKH`/short-name without max `*_raw_hex` or reorg hop. Qualify `SPEC-05 §6:205` or document `TrustedEpochAnchor`/hop ceiling. |
| **`seallink-ticket/1`** (`registry/object-types.json:440`) | `1,048,576 B` | 1 notary (no release), `32-of-32` typ, 64 hops = `846,032 B` (`826.2 KiB`).<br>**Multi-notary collisions:** `1 notary + 1 release` (`2 × 64` `32-of-32` typ) = **`1,689,781 B`**; `8 × 2-of-3 + release` = **`1,448,178 B`** (breaks at `6 + release`); `10 × 1-of-1 + release` = **`1,417,329 B`** (breaks at `8 + release`); **even at `0` handover hops**, `32` typ `32-of-32` notaries + release (distinct `checkpoint`/`head`) = **`1,395,706 B`** (`32` max `32-of-32` + release = **`3,452,601 B`**; fits max `24` typ / `~9` max). | **HIGH (`H-01`)**: Unaddressed multi-notary wire-cap overflow across `notarizations[0..32]` + `absent_notary_proofs[0..32]` + `release`. Needs explicit operational notary/hop bounds or cap adjustment. |
| **`seallink-tier2-name-history/1`** (`registry/object-types.json:451`, `SPEC-01 §7:198,211`) | `4,194,304 B` | Realistic mainnet AuxPoW header ≈ `2,367 B` (`~1,771` headers / `4 MiB`); 3× `2,000,070`-hex txs in 1 `SegWitNameUpdateProof` = `6,009,223 B > 4 MiB` (normatively falls back to Tier-1). | **MEDIUM (`M-03`)**: `4 MiB` cap works with Tier-1 fallback, but `registry/object-types.json:454` still calls it `"consensus-exact"` and `PROFILE-artifact-v1:50` cites `Step 2` instead of `Step 1`/`Step 7`. |
| **`2,000,070` hex & `coinbase_branch <= 1024`** (`schemas/profile-artifact.schema.json:12,15`) | `1,000,035 B` / `1024` hashes | Covers 100% of consensus coinbase/legacy txs (`<= 999,946 B` BIP-141 max SegWit coinbase) and standard relay SegWit txs (`<= 400k` WU); does not cover `~4M` WU witness-heavy SegWit txs (`~7.99M` hex), correctly handled via mandatory Tier-1 fallback. `coinbase_branch <= 1024` & `chain_branch <= 30` match `nc28.0` `CAuxPow::check`. | **PASS** (profile transport bounds with Tier-1 fallback; fix `M-03` description in `object-types.json:454`). |
| **Other Critical Budgets** | `520 B` name-value; `65,536 B` journal-entry; `16,384 B` session-open | 4× `{"p": H}` + `origin` + `m(U53)` = **`510 B <= 520 B`** (exact). `seallink-end/1` (`13,118 B`), `log-revocation/1` (`13,197 B`), `log-reinstatement/1` (`13,200 B`), `origin/1` (`34,818 B <= 65,536 B`), `GuardianApprovals` (`74,073 B` inside `131,072 B`) all exact. Note `M-06` on `session-open/1` (`24` Chrome FIDO2 signers = `16,965 B > 16,384 B`) and `session-use` (`66,513 B` schema max; `65,034 B` reachable max). | **PASS with `M-06`** |

### 3.3 Normative Coherence of All 38 ADRs (`decisions/ADR-001`–`ADR-038` + `decisions/README.md`)
- **All `336` local links and `#anchor` fragments inside `decisions/` passed (`0` broken).** One external link to `ADR-017` in `guides/GUIDE-01-custody-and-signers.md:40` is broken (`L-01`).
- **Spotlight ADRs Checked:**
  - `ADR-010`, `ADR-024`: **100% Coherent** (zero contradictions or omissions).
  - `ADR-005`, `ADR-011`, `ADR-021`, `ADR-031`: **Coherent on Decisions** with minor non-contradictory omissions (`ADR-005:32` omits `both_of_2`/`single_use_1_of_2`; `ADR-011:37` partial `allowed_origins` forbidden-scheme list; `ADR-021:37` `"257-hop"` vs `ADR-035:32` `"> 257"`; `ADR-031:29` lists 10 of 12 `JournalEntry.kind` values).
  - `ADR-027` (`C-06`) and `ADR-033` (`C-07`): **Contradictions found** (`ADR-027:31` claims `LegacyFirstUpdateProof` verifies `scriptSig`, contradicting `PROFILE-artifact-v1:75`; `ADR-033:28-29` overstates `member_class <= 1 h` omitting `member_entry_seal` and overstates unconditional `runtime_config_sha256`).
- **All 8 ADR Contradictions (`H-03`):**
  1. `ADR-019:29` & `ADR-020:33`: Retain abolished `D20-FIX-04` `before locked_by_cap` exception, contradicting `SPEC-04:177, 217` (`D21-FIX-15`).
  2. `ADR-026:5, 35` & `ADR-028:30`: Claim `4-site` (2-site in `ADR-028`) catch-up, omitting 5th site `AbsentNotaryProof` (`SPEC-05 §6:195`, `PROFILE-artifact-v1:31,35,38`, `D21-FIX-02`, `D21-FIX-26`).
  3. `ADR-032:5, 33`: Keys `migration-applied` `source_journal_pos` by 2-tuple `(service_type, label)`, contradicting `SPEC-07 §2.2:43` & `SPEC-06 §6:212` 4-tuple `(holder_name, service_type, label, source_name)` (`D21-FIX-23`).
  4. `ADR-037:5, 29, 31`: Uses `vector_suite_sha256` instead of `vectors_tree_sha256` and stale `draft.20` regtest metrics (`108` verdicts / `75` raw txs vs actual `draft.21` `110` / `78`).
  5. `ADR-038:31, 34`: Claims 4 modes on `adapter` (actual: 3 modes, excluding `wrong-code`), historical-tag builder execution (explicitly banned in `deploy-site.yml:8-10`), and `well-known/`-only symlink ban (actual: repo-wide).
  6. `ADR-027:31`: States `LegacyFirstUpdateProof` verifies legacy `scriptSig` (contradicts `PROFILE-artifact-v1:75` — witnessless, zero `scriptSig` verification, `owner_authored = false`).
  7. `ADR-033:28-29`: Overstates `member_class <= 1 h` (omits `member_entry_seal` in `SPEC-06 §5:185-188`) and unconditional `runtime_config_sha256` (`SPEC-07 §3:70` applies whenever the contract declares `config_sha256`), and omits `D21-FIX-24` bearer-session upgrades & Phase-2 `local_executor_name`.
  8. `ADR-014:24` vs `:30` (internal contradiction): L24 rejects bundling `runner-contract.schema.json` while L30 mandates bundling both `runner-contract.schema.json` and `chainview.schema.json` in Part V of `build_bundle.py`.

---

## 4. Scope 2 Empirical Verification Log (at `bd4e015`)

### 4.1 Independent `speclint.py` Determinism & Canonical `3,050`-Row NDJSON Parity
- **Environment:** Linux, `Python 3.14.4`, `jsonschema 4.19.2` (`/usr/lib/python3/dist-packages`, so `-P -s` ran natively with zero user site-packages fallback).
- **Distinct runtime hash seeds verified:**
  ```text
  PYTHONHASHSEED=1  python3 -P -s -c 'print(hash("seallink-seed-probe"))' -> 1872304965013072234
  PYTHONHASHSEED=42 python3 -P -s -c 'print(hash("seallink-seed-probe"))' -> 5549968693502786398
  ```
- **Run 1 (Full):** `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/d21-cold-full.ndjson`
  - Result: **`PASS: 0 errors.`** (`11` normative docs, `123` rule IDs, `39` object types, `90/90` refusal codes executed, `15` schemas + `1` conformance, `9` suites, `377` crypto/logic checks, `2,765` live verifier checks, `10/10` verifier mutations killed, `17,857` Draft 2020-12 schema checks).
- **Run 2 (`--vectors-only`):** `PYTHONHASHSEED=42 python3 -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/d21-cold-vo.ndjson`
  - Result: **`PASS: 0 errors.`** (`377` crypto/logic checks, `2,765` live verifier checks, `17,857` Draft 2020-12 schema checks).
- **Byte-for-byte comparison (`cmp -s` + `sha256sum` + `wc -l`):**
  - Lines: **`3,050`** (`constraints-and-schemas.json`: `68`, `ledger-scripts-and-opreturn.json`: `88`, `refusal-coverage-matrix.json`: `90`, `security-conformance.json`: `2,648`, `trace-01`: `4`, `trace-02`: `8`, `trace-03`: `9`, `trace-04`: `4`, `wire-jcs-and-hashes.json`: `131`).
  - SHA-256 (both files): **`a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738`** (`BYTE-IDENTICAL: YES`).

### 4.2 Independent `vectors/*.json` Physical Consistency Audit
Independently audited all `2,648` security cases (`45,701` tx records, `2,393` positive ChainViews, `40` positive Tier-2 SPV pages / `94` headers), all `90` matrix cases, and all `4` sequential traces:

| Physical Invariant | Observed Count | Result |
| --- | ---: | --- |
| Positive `opreturn_hex` txs missing `outputs["0"]` (`value_sat == 0`) | `0` | **PASS** |
| Prerequisite `opreturn_hex` txs (in non-malformed-frame negative cases) missing `outputs["0"]` | **`1`** | **FAIL (`B-02`)** — `d20-fix34-seal-tx-same-block-funding-refuse`, tx `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193` (`outputs: {}`). (Two `d19-mc1-*` cases intentionally populate both `outputs["0"]` and a distinct `opreturn_hex` to test precedence.) |
| Positive `MTP(11)` `floor((b-a)/6)` stalls or height conflicts (ChainViews & Tier-2 headers) | `0` | **PASS** |
| Positive `firstupdate_self_funded: true` materialized txs (`2,689` checked) missing `OP_NAME_NEW` (`0x51`) input | `0` | **PASS** |
| Positive `chain_obs` waivers (`13` positive cases checked for `require_observation_bracket`, consistent bracket, healthy `comparison_peers`) | `0` | **PASS** |
| Load-bearing unmineable txs (negative sats, nonzero `SLNK` `OP_RETURN`, zero-input/output raw Tier-2 txs) | `0` | **PASS** |

### 4.3 Honest AST Mutation Audit (`tools/mutation_audit.py` + `conformance/floor.json`)
- **Unmodified-baseline zero-error guard:** Verified in `tools/mutation_audit.py:1431-1456, 1984-1994` (`_verify_worker_units_baseline` executes every distinct forked worker unit path on unmodified code and aborts if any error occurs, eliminating false-positive kills).
- **Closed `conformance/floor.json` fail-closed verification:** Tested `9` mutated `floor.json` variants (deleting `mutation_min_sites.adapter`, `mutation_min_sites.ref.logic`, `mutation_min_kill_pct.full.ref`, `mutation_min_kill_pct.vectors_only.ref`, `vectors_only.verifier.all`, `vectors_only.ref.wrong-code`; adding unknown target/op keys; boolean int type) plus a live CLI invocation (`--list-sites`) on a temp copy missing `vectors_only.ref.logic` -> **10/10 rejected fail-closed (`rc = 1`)**.
- **Independent Local Execution (`--workers 10`):**

| Run | Target | Total Sites | Killed (Total) | `semantic_fail` (Strict-Semantic) | `exception` | `timeout` | `survived` | Floor Bar (`conformance/floor.json`) | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| **Full** (`--target all --mode all`) | **All 3 files** | **`5,141`** | **`5,141` (`100.0%`)** | **`5,141` (`100.0%`)** | `0` | `0` | `0` | `100.0%` | **PASS** |
| — Full breakdown | `seallink_verifier.py` | `3,709` | `3,709` (`100.0%`) | `3,709` (`100.0%`) | `0` | `0` | `0` | `100.0%` | **PASS** |
| — Full breakdown | `seallink_ref.py` | `1,255` | `1,255` (`100.0%`) | `1,255` (`100.0%`) | `0` | `0` | `0` | `100.0%` | **PASS** |
| — Full breakdown | `nc_rpc_adapter.py` | `177` | `177` (`100.0%`) | `177` (`100.0%`) | `0` | `0` | `0` | `100.0%` | **PASS** |
| **`--vectors-only`** | **`seallink_verifier.py`** | **`3,709`** | **`3,071` (`82.80%`)** | **`3,071` (`82.80%`)** | `0` | `0` | `638` | `>= 82.5%` | **PASS** |
| — `verifier` VO | `boundary` / `logic` / `refusal-return` / `wrong-code` | `414` / `1029` / `1382` / `884` | `376` (`90.82%`) / `878` (`85.33%`) / `1052` (`76.12%`) / `765` (`86.54%`) | identical (`0` exc) | `0` | `0` | `38`/`151`/`330`/`119` | `90.5`/`85.0`/`76.0`/`86.0%` | **PASS** |
| **`--vectors-only`** | **`seallink_ref.py`** | **`1,255`** | `333` (`26.53%`) | **`300` (`23.90%`)** | `33` | `0` | `922` | `>= 23.5%` | **PASS** |
| — `ref` VO (`strict_semantic`) | `boundary` / `logic` / `refusal-return` / `wrong-code` | `320` / `249` / `500` / `186` | `110`/`73`/`116`/`34` | **`97` (`30.31%`) / `68` (`27.31%`) / `101` (`20.20%`) / `34` (`18.28%`)** | `13`/`5`/`15`/`0` | `0` | `210`/`176`/`384`/`152` | `30.0`/`27.0`/`20.0`/`18.0%` | **PASS** |

### 4.4 Regtest Evidence Verification (`conformance/traces-regtest/` & `conformance/p2a-regtest/`)
- `conformance/traces-regtest/SHA256SUMS`: `observed-traces.json: OK`, `trace-07-tier2-spv-fixture.json: OK`.
- `python3 -P -s conformance/traces-regtest/run_traces_regtest.py --self-check`: **PASS** (`AST sl/sv/nca + refusal-code registry + 82B 0x13 + D17-B15 branch + Trace 01/08 gates + SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified`).
- Independent script verification: **`21/21` `artifact_sha256`** digests match current worktree files byte-for-byte; **`19/19` `live_opreturn_provenance`** raw transactions independently parsed from raw hex verify exact non-witness double-SHA256 TXID and exact zero-value `SLNK` `OP_RETURN` action byte (`0x01`–`0x14` excl. `0x06`).
- `conformance/p2a-regtest/`: `SHA256SUMS` (`README.md`, `p2a_peer.py`, `observed-result.json`) all `OK`; git history confirms untouched since `4ff84e2` (`v1.0.0-draft.2`).

---

## 5. Scope 3 Proof — Unified SSH-Attested RC1 Gate Dry-Run (`tools/verify_rc1_gate.py`)

Executed in a fresh temporary `git clone` of `bd4e015` with two newly generated Ed25519 implementer keys (`go-impl@example.test`, `rust-impl@example.test`) disjoint from `ALLOWED_SIGNERS`, signing canonical `seallink-rc-attestation-v1` payloads via `ssh-keygen -Y sign`, using live Python NDJSON (`/tmp/d21-cold-full.ndjson`, `3,050` rows):

- **Computed Corpus Digests at `bd4e015`:**
  - `normative_tree_sha256 = 3990d484240737bd338ff6a5fd708c55e95751102d222ac3963f599efd92a444`
  - `vectors_tree_sha256   = 5fd1ec8b5090e2596ccc726af9567ffc19727ce9209097be5c0334ec4e31f1bb`
  - `live_traces_sha256    = 1eaead2d7a3fded58327bcc22f221d1d67c4c72686252cc8a9491f705bec6416`
  - `canonical_ndjson_sha256 = a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738` (`py_total = 3050`)

| Test Case | `v1.0.0-rc1` | `v1.0.0-rc.1` | Observed Behavior / Error |
| --- | :---: | :---: | --- |
| Valid Go + Rust detached SSH attestations (`seallink-rc-attestation-v1`, disjoint signers) | **PASS (`rc=0`)** | **PASS (`rc=0`)** | `OK: Non-draft Go + Rust + Python RC/Final gate verified ... (3050 cases ...)` |
| Draft tag `v1.0.0-draft.21` with `--skip-if-draft` | **SKIP (`rc=0`)** | — | `SKIP: draft tag v1.0.0-draft.21 does not require non-draft Go + Rust RC/Final gate.` |
| Tampered `vectors_tree_sha256` | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `vectors_tree_sha256 mismatch` |
| Tampered `normative_tree_sha256` | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `normative_tree_sha256 mismatch` |
| Empty NDJSON (`py_total == 0`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `Live Python canonical NDJSON output is empty (py_total <= 0)` |
| Empty / whitespace `toolchain` (`go`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `'go' entry missing non-empty 'toolchain'` |
| Empty `repo_commit` (`rust`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `'rust' entry missing non-empty 'repo_commit'` |
| Reused release SSH key from `ALLOWED_SIGNERS` in `implementer-signers` | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `conformance/implementer-signers MUST NOT reuse any SSH key from release ALLOWED_SIGNERS` |
| Bad SSH signature (rogue Ed25519 key) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `Could not verify signature.` |
| Signed payload / signature mismatch (mutated `toolchain`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `Signature verification failed: incorrect signature` |
| Cross-tag signature replay (`rc1` <-> `rc.1`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `Signature verification failed: incorrect signature` |
| Wrong SSH signature namespace (`git` instead of `seallink-rc-attestation-v1`) | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `Couldn't verify signature: namespace does not match` |
| Tampered `vector_suite_sha256` | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `vector_suite_sha256 does not match tagged vectors/*.json` |
| Tampered `live_traces_sha256` | **FAIL-CLOSED (`rc=1`)** | **FAIL-CLOSED (`rc=1`)** | `live_traces_sha256 mismatch` |

**Result:** **27/27** dry-run assertions passed (`2/2` positive RC tags, `1/1` draft skip, `24/24` single-field & cryptographic tamper rejections). Both `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml` invoke `verify_rc1_gate.py` identically.

---

## 6. Live Supply-Chain Parity, Edge Config & Operational Posture (`OP-01`)

*(Strictly classified as **Operational / Deployment Status**, separate from protocol defects.)*

### 6.1 GitHub Release `v1.0.0-draft.21` vs Local Reproducibility & Live `https://seallink.org/`
- **GitHub Release `v1.0.0-draft.21` (`published_at: 2026-12-05T07:01:58Z`, `target_commitish: bd4e015af0be5502baa41aeaeeb1e22023d1cf54`, `immutable: true`, `prerelease: true`):**
  - `seallink-spec-v1.0.0-draft.21.md`: `1,505,440 B`, `sha256 = ead097d7d67940ac906b0418e370bb0f2ae2b57883e817e842da53fb4afdca79` — matches `.sha256` asset **and** local `build_bundle.py` build from `bd4e015` **byte-for-byte**.
  - `seallink-spec-v1.0.0-draft.21.html`: `2,066,254 B`, `sha256 = d28a4d6024eab86b32c37c59d286ae5feccfc88287081ec1f6f6954a8d9605b5` — matches `.sha256` asset **and** local `build_site.py` build from `bd4e015` **byte-for-byte**.
- **OPS DEPLOYMENT FAILURE (Release Workflow `47484888327`):**
  - All 19 lint, full mutation, `--vectors-only` mutation, aggregate floor, release publish, and static-site build (`ID 145586480339`: `874 files, version=v1.0.0-draft.21, archived=19, bundle_sha256=ead097d7...`) jobs **PASSED**.
  - Job `Deploy seallink.org to Cloudflare Pages` (`ID 145587375803`, bound to `environment: production`) **FAILED** at `2026-12-05T07:05:49Z` with:
    `✘ [ERROR] A request to the Cloudflare API (/accounts/***/pages/projects/seallink-org) failed. Authentication error [code: 10000]`
  - **Observed Live Impact on `https://seallink.org/` (at `2026-12-05T08:03Z`):**
    - `https://seallink.org/` still serves **`v1.0.0-draft.20`** (`38,653 B`).
    - All `15/15` `/releases/v1.0.0-draft.21/schemas/*.schema.json`, `/releases/v1.0.0-draft.21/conformance/schemas/chainview.schema.json`, and `/releases/v1.0.0-draft.21/seallink-spec-v1.0.0-draft.21.{md,html}` return **HTTP 404**.
    - `/decisions/` returns **HTTP 200** referencing all `38` ADRs (`ADR-001`..`ADR-038`; `.html` returns `200`).
- **Historical Archive Parity (`v1.0.0-draft.3`–`v1.0.0-draft.21`, `seallink.org` vs GitHub Releases):**
  - `v1.0.0-draft.3`–`draft.20` **Markdown (`.md`)**: **`17/17` BYTE-IDENTICAL SHA-256 MATCH** (`v1.0.0-draft.17` has no GitHub Release).
  - `v1.0.0-draft.8`–`draft.20` **HTML (`.html`)**: **`12/12` BYTE-IDENTICAL SHA-256 MATCH**.
  - `v1.0.0-draft.3`–`draft.7` **HTML (`.html`)**: **`5/5` MISMATCH** (`~2.8–3.3 KB` delta vs GitHub Releases) solely because the `draft.21` site build (which adds `gh release download` verbatim historical asset staging per `D21-FIX-30`) has not yet deployed due to the Cloudflare API token error above.
  - `v1.0.0-draft.21` **`.md` & `.html`**: **HTTP 404** on `seallink.org` pending Cloudflare re-deploy.
- **User-Agent & Cloudflare Edge Injection Audit (`https://seallink.org/` & `/decisions/`):**
  - `curl/8.5.0`, Chrome browser UA, `python-requests/2.32.3`, `Go-http-client/2.0`, and `reqwest/0.12.9` ALL receive **HTTP 200** with byte-identical responses and **ZERO** Cloudflare Web Analytics (`cloudflareinsights.com` / `beacon.min.js`) or Email Obfuscation (`email-decode.min.js` / `__cf_email__` / `cdn-cgi/l/email-protection`) injection.
  - `Python-urllib/3.12` receives **HTTP 403 (`error code: 1010`)**, attributable strictly to Cloudflare Pages' platform-level default block on bare `Python-urllib` user-agents (distinct from zone analytics/email-obfuscation config).

### 6.2 GitHub Operational Posture (`OP-01` — Live API Verification)

| Control | Status | Live Evidence (`relux-works/seallink-spec`) |
| --- | :---: | --- |
| **Branch Ruleset on `main`** | **ACTIVE** | Ruleset `28805365` (`"Protect main"`, created `2026-12-05T05:48:02Z`): `enforcement: "active"`, `~DEFAULT_BRANCH`, rules: `deletion`, `non_fast_forward`, `required_signatures`, `pull_request`, `required_status_checks` (`Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check` + `Portable Verifier Aggregate Floor Gate (>= 82.5%)`). |
| **Tag Ruleset on `v*`** | **ACTIVE** | Ruleset `28805408` (`"Protect immutable release tags"`, created `2026-12-05T05:50:17Z`): `enforcement: "active"`, `refs/tags/v*`, rules: `deletion`, `non_fast_forward`, `creation`, `update`, `required_signatures`, `required_linear_history`. |
| **Deployment Environment `production`** | **ACTIVE** *(token needs Pages:Edit)* | Environment `29658173266` (created `2026-12-05T05:50:37Z`) with custom deployment branch policy `69596928` (`name: "v*"`, `type: "tag"`). Needs updated `CLOUDFLARE_API_TOKEN` with `Account -> Cloudflare Pages -> Edit` permission to fix `code: 10000` deploy failure. |
| **Immutable Releases** | **ACTIVE (verified on `draft.21`)** | `GET /repos/.../immutable-releases` returns HTTP 403 to non-admin PAT, but GitHub Release `v1.0.0-draft.21` (published `2026-12-05T07:01:58Z`) returns `"immutable": true` on the GitHub Releases API (older pre-enablement releases `draft.20` and earlier show `"immutable": false`). |

---

## 7. Concrete Pre-`v1.0.0-rc1` Remediation Checklist

1. **Fix `B-01`, `B-03`, `B-04`, `M-05` in `vectors/RUNNERS.md`:**
   - Synchronize `§2.2` (`JournalSeed`, plus add `LogCtx` and document shorthand bare-key `closures` lookup semantics) and `§2.3` (`ChainView` `inputs[].witness`, `prev_input.witness_policy`, `name_registrations[]`) verbatim with `schemas/runner-contract.schema.json` and `conformance/schemas/chainview.schema.json`.
   - Correct `§3.3:162` & `§4.3:209` `owner_command(policy-apply)` to match `SPEC-03 §6:193` (removing nonexistent `payload.seq`, documenting all 3 equalities + exact refusal codes + `expected_config_bytes` encoding).
   - Add `"skipping non-vector \"input_content_addr\""` to `§5.1:277` (`log_entry_digests`), reconcile all 13 omitted live input keys and 7 phantom keys in `§4` (making `auth_upgrade.expected_account_id` optional and updating `multi_step_journal` step kinds), and fix `§6.3:338` (`PROFILE-agent-v1 §4` + `child_2_issuer_revocation.raw_input_hex`).
2. **Fix `B-02` in `vectors/security-conformance.json` (and align `RUNNERS.md §2.3` vs `chainview.schema.json`):**
   - Materialize `"outputs": {"0": {"value_sat": 0, "script_pubkey_hex": "<opreturn_hex>"}}` on tx `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193` in `d20-fix34-seal-tx-same-block-funding-refuse` (via generator + two-seed regeneration), and make `RUNNERS.md:115` and `chainview.schema.json:220, 227` agree unambiguously on bare `opreturn_hex` handling.
3. **Fix `H-01`, `H-02`, `H-03`, `M-01`–`M-04`, `L-01`:**
   - Add explicit operational notary/hop wire-budget bounds (or cap guidance) for `seallink-ticket/1` and `seallink-log-fraud/1` (`PROFILE-artifact-v1.md`, `SPEC-05 §6:205`, `ADR-035`).
   - Add `trusted_epoch_anchor` to `schemas/runner-contract.schema.json#/$defs/ExecutorCfg` (`H-02`).
   - Update the 8 contradicting ADR *Decision* statements (`ADR-014, 019, 020, 026, 027, 028, 032, 033, 037, 038`), fix `SPEC-06:212` (`ClosureCause`), `SPEC-03:168` (`mt=`), `registry/object-types.json:454` + `PROFILE-artifact-v1:50`, `SPEC-00:103` + `CONFORMANCE.md:33` (`5-site`), and `guides/GUIDE-01-custody-and-signers.md:40` (`ADR-017` filename).
4. **Ops Action (Independent of Protocol):** Update `CLOUDFLARE_API_TOKEN` in the `production` GitHub environment with `Account -> Cloudflare Pages -> Edit` permission and dispatch `.github/workflows/deploy-site.yml` for `v1.0.0-draft.21` to restore live `/releases/v1.0.0-draft.21/` endpoints and `draft.3..draft.7` verbatim HTML parity.
