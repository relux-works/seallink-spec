# SealLink `v1.0.0-draft.24` — Independent Cold-Start Clean-Room & Systems Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.24`
  - **Tag Object:** `d54911cd6e383e234950fcc8861bf9f5e1da5620`
  - **Commit SHA:** `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`
  - **Tree SHA:** `487552175261ab2c8d2a81c6b785d1ef597ac5d5`
- **Runtime:** Python `3.12.16` isolated venv (`-P -s`) with hash-pinned `tools/requirements-ci.txt` (`jsonschema==4.23.0`, `referencing==0.35.1`, `attrs==24.2.0`, `rpds-py==0.20.1`, `jsonschema-specifications==2024.10.1`)
- **Audit Mode:** Cold-start clean-room verification & systems audit (zero prior context assumed; clean detached worktree at `58ab5b5`; blind NDJSON + 4-digest derivation performed strictly before reading `tools/*.py`)
- **Audit Date (UTC):** `2026-12-07`
- **Delivery Branch:** `audit/draft24-cold-pre-rc1-neon` (`audit/draft24-cold-pre-rc1` already existed on `origin`)

---

## 1. Executive Verdict

**VERDICT: SOUND FOR `v1.0.0-rc1` FREEZE (0 BLOCKER, 0 HIGH, 0 MEDIUM, 4 Minor Non-Blocking `LOW` Findings for `draft.25`).**

SealLink `v1.0.0-draft.24` (`58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`) is **implementable from a blind clean-room reading of the 41-file normative corpus alone**, internally coherent across prose, all 10 SSOT registries, all 17 Draft 2020-12 closed JSON Schemas, all 38 ADRs, all 9 vector suites, and both live `nc28.0` regtest proofs, and operationally ready to advance into `v1.0.0-rc1` (with the 4 minor non-blocking `LOW` polish items below + the 2 already-logged `LOW` items rolling cleanly into `draft.25` if a final polish cut is desired before `rc1`):

- **Blind Clean-Room Reproducibility (`0` peeks at `tools/*.py`):** Strictly from `CONFORMANCE.md §4.1`, `vectors/RUNNERS.md §5–§7`, `conformance/floor.json`, `conformance/traces-regtest/SHA256SUMS`, and `vectors/*.json`, an independent clean-room script reproduced **all `3,414/3,414` canonical NDJSON rows to the exact byte** (`sha256 = 7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff`) and independently computed all **4 attestation digests** (`normative_tree_sha256`, `normative_content_sha256`, `vectors_tree_sha256`, `live_traces_sha256`) identically to `tools/verify_rc1_gate.py`.
- **Two-Seed Local Determinism & Global `ChainView` Coherence:** `speclint.py --strict --require-jsonschema` (`PYTHONHASHSEED=1`) and `--vectors-only` (`PYTHONHASHSEED=42`) both exited `0` (`0` errors, `0` contradictory `ok=true` rows, byte-identical `3,414`-row NDJSON matching the blind prediction). An independent audit of all **2,736 `ChainView` snapshots** across all 9 vector suites found **`0` violations** across every non-exempt snapshot (`26` explicitly justified negative `allow_malformed_chain: true` cases, `0` positive/`UNCERTAIN` exempt flags, `vectors/security-conformance.json` = `98,728,486 B` = `94.15 MiB < 96 MiB`).
- **Mutation Audits:** Full-mode strict-semantic AST mutation audit achieved **`5,492 / 5,492` (`100.0%`, `0` exceptions, `0` timeouts, `0` survivors)**. Portable `--vectors-only` audits passed all `conformance/floor.json` floors with `0` timeouts (`seallink_ref.py`: **`344/1,278 = 26.9%`** [`>= 26.4%`]; `seallink_verifier.py` under `--mode all --workers 4`: **`3,213/4,034 = 79.6%`** [`>= 79.2%`, surfacing `L-02` below], matching CI split-mode `3,214/4,034 = 79.67%, exc=0`).
- **Regtest Evidence & Triple-Check `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run:** `conformance/traces-regtest/` (`--self-check`, `SHA256SUMS`, persisted `op_nop_raw_tx_hex` verified to double-SHA256 `d02ce7f7...` with `OP_NOP` `0x61` before P2WPKH, `21/21` dual `artifact_sha256` & `artifact_content_sha256`, `19/19` raw-tx `OP_RETURN`, `final_tip_height = 1375`) and `conformance/p2a-regtest/` (untouched tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`) all passed. A full synthetic `v1.0.0-rc1 -> v1.0.0` clone dry-run passed every positive gate (`verify_rc1_gate`, `run_traces_regtest --self-check`, `speclint --vectors-only`) and failed closed on **100%** of adversarial controls (`4/4` `BLK-4` `sk-` aliases, `24/24` `H-1` raw-byte separators, `11/11` `BLK-7` signer controls, `M-25` numeric RC ranking, `4/4` `M-26` trace/SHA256SUMS tampers, `37/37` `M-27` `tools/*.py` 1-byte flips, `41/41` pinned normative 1-byte flips, and missing `GUIDE-01` bump).
- **Live Supply-Chain & Site Parity (`https://seallink.org/` vs Immutable GitHub Release `v1.0.0-draft.24`):** GitHub Release `v1.0.0-draft.24` (`immutable: true`, Release workflow `47893749775` `22/22` jobs succeeded) matches `https://seallink.org/releases/v1.0.0-draft.24/` **100% byte-for-byte with ZERO edge injection** across `.md` (`1,688,321 B`, `3be9777b...`), `.html` (`2,303,421 B`, `c338aeb3...`), `.sha256` sidecars, all `17/17` live schemas (`application/schema+json; charset=utf-8`, `CORS: *`, `immutable`), `5/5` User-Agents (`HTTP 200`), and post-deploy historical archives `draft.2`–`draft.23` (`0` mismatches).

---

## 2. Ranked Findings Table (Genuinely NEW Findings Only)

| ID | Severity | Location | Summary & Concrete `draft.25` Remediation |
| --- | :-: | --- | --- |
| **`L-01`** | **LOW** | `CONFORMANCE.md:87, 88, 94, 97` + `tools/build_site.py:106` *(also `CHANGELOG.md:12`)* | **Invalid backslash-escaped backticks inside single-backtick Markdown code spans + missing double-backtick parser in `build_site.py`:** In CommonMark/GFM, `\` does not escape `` ` `` inside inline code spans. Empirically verified via GitHub's `/markdown` (`mode=gfm`) API: on `CONFORMANCE.md:87–88` (`- **Version:** \`<bare>\``), `<bare>` falls outside `<code>` and is **stripped completely** as an unknown raw HTML tag in rendered GitHub view, while lines `94` & `97` leak literal `\` inside `<code>` and render `**Version:**` as bold `<strong>` instead of literal Markdown. Independently, `tools/build_site.py:106` uses `` re.sub(r"`([^`]+)`", _code_sub, text) `` without CommonMark double-backtick support, breaking even valid `` `` (`v<bare>`) `` `` on `CONFORMANCE.md:88` in live `seallink.org` HTML (`seallink-spec-v1.0.0-draft.24.html:1039`). **Fix:** Replace `\`-escaped backticks in `CONFORMANCE.md:87, 88, 94, 97` (and `CHANGELOG.md:12`) with CommonMark double-backtick spans (`` `` - **Version:** `<bare>` `` ``) or fenced `text` blocks, and extend `tools/build_site.py:106` to match `` ``(.+?)`` `` (with CommonMark single-space trimming) before single-backtick spans. *(Note: raw Markdown text and all `verify_rc1_gate.py` hashes `0895f8d5...`, `34687cd6...`, `d9c2c214...` are unaffected.)* |
| **`L-02`** | **LOW** | `tools/mutation_audit.py:1800, 1837, 1878` + `tools/seallink_verifier.py:12296` | **Chunk-order-dependent `exception=1` under `--target verifier --mode all --strict-semantic --vectors-only` (`README.md:106`):** Running the unified `--mode all` command with `--workers 4` produced `3,213/4,034 (79.6%), exception=1, timeout=0` (`refusal-return: 1,104/1,493, exc=1` at `L10267` in `_verify_0x14_tx_layout_and_spend`), whereas CI's split per-mode job (`--mode refusal-return` alone) and targeted `--functions _verify_0x14_tx_layout_and_spend` both produced `3,214/4,034 (79.67%), exc=0`. Root cause: per-worker mutable `func_hints` carries hot killers across modes in the same stride chunk; prior `logic` kills at `L10263`/`L10264` prepended `log_fraud` case `d19-mc5-fraud-anc-m3-same-seq-seal-desc-refuse` ahead of `log_checkpoint` cases. When `admit_vr_tuple` mutated `L10267` to `(True, VerifierResult("ADMIT", None), {})`, `seallink_verifier.py:12296` (`if lay_vr_f is not None: return None, lay_vr_f.refusal_code`) returned `(None, None)`, hitting `AssertionError(verify_log_fraud)` (`exception` instead of `semantic_fail`). Zero runtime impact on unmodified `Tier1Verifier`; all `floor.json` gates still pass. **Fix:** Guard `seallink_verifier.py:12296` (and `12894`) against `refusal_code is None`, and prevent `func_hints` shortcuts in `mutation_audit.py` from turning a deterministic `semantic_fail` into `exception`. |
| **`L-03`** | **LOW** | `tools/speclint.py:3041–3099` | **Nested `conformance/floor.json` closed-schema parity gap in `speclint.py`:** Although `tools/speclint.py:3041` states `# D23-FIX-14 (R22-7 L3): Enforce strict closed top-level + nested schema on conformance/floor.json!`, `speclint.py` only validates top-level keys and non-object roots (`[]`), passing (`rc=0, PASS: 0 errors.`) when an unknown nested key is inserted into `mutation_min_sites.verifier` (e.g. `"bogus": 1`). `tools/mutation_audit.py:_validate_floor_schema` (`:173–250`) catches and rejects this (`rc=1`), so CI/Release cannot be bypassed. **Fix:** Mirror or import `mutation_audit._validate_floor_schema` inside `tools/speclint.py:3041–3099`. |
| **`L-04`** | **LOW** | `README.md:76`, `decisions/README.md:7`, `tools/build_site.py:13` | **Minor stale counts in non-normative prose/docstrings:** `README.md:76` states `12 forbidden schemes` while `registry/locator-schemes.json` (`SPEC-03:168`) defines `16` `forbidden_schemes`; `decisions/README.md:7` states `23 draft iterations` on `v1.0.0-draft.24`; `tools/build_site.py:13` module docstring says `14 Draft 2020-12 JSON Schemas` while publishing all `17/17`. Zero normative impact. **Fix:** Sync prose/docstring counts in `draft.25`. |

**Already-Logged `draft.25` `LOW` Items (Confirmed Present, Excluded from New Count):**
1. `tools/verify_rc1_gate.py:1425` — PEP 701 backslash inside f-string expression (`b'{\"spec_version\":\"1.0.0-rc1\"}\\n'`) requires Python 3.12+ (SyntaxError on Python 3.11).
2. `CHANGELOG.md:7` — Prose arithmetic nit (`+57` vs actual `3,214 - 3,149 = +65` more killed portable verifier sites than `draft.23`).

**Operational Note (Non-Finding):** GitHub Actions workflows (`.github/workflows/{ci,release,deploy-site}.yml`) emit runner annotations warning that the SHA-pinned `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`, and `actions/download-artifact` targets still declare Node.js 20 and are currently auto-upgraded to Node.js 24 by GitHub runners; bumping pinned action SHAs to Node.js 24-native releases will silence those annotations cleanly.

---

## 3. Empirical Verification Log

### 3.1 Scope 1 — Clean-Room Implementability & 41-File Normative Coherence

1. **Blind 4-Digest Computation (strictly from `CONFORMANCE.md §4.1` prose, zero reads of `tools/*.py`):**
   - Verified `CONFORMANCE.md §4.1` worked mini-golden:
     - Normalized schema snippet `sha256` = `667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0` (EXACT MATCH)
     - Normalized markdown header `sha256` = `0895f8d5024b2c9dcca5497dd78d9e18721a7efd25c3a0ee32d4a6a7311aee3f` (EXACT MATCH)
     - 2-entry manifest tree digest = `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` (EXACT MATCH)
   - Verified `vectors/RUNNERS.md` line-1 worked example `sha256` = `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` (EXACT MATCH).
   - Verified `CONFORMANCE.md §4.1` non-release OpenSSH attestation golden (`example-go@test.invalid`, payload `sha256 = 4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`) with stock `ssh-keygen -Y verify -n seallink-rc-attestation-v1`: `rc=0`, `Good "seallink-rc-attestation-v1" signature for example-go@test.invalid with ED25519 key SHA256:IWZiVf0dwnkNzlgDcWWGEN2jI3ftwvqJrnRuqarAHV0`.
   - Independently computed all **4 attestation digests** at `v1.0.0-draft.24` (`58ab5b5`):
     - `normative_tree_sha256`: `0b9d827c47466ead1d98220c9e24626ce3186156684b9a7f836e18c11d5793ce` (41 pinned regular non-symlink `100644` files)
     - `normative_content_sha256`: `0f0a264802b61644853257fdb64af826cea7eaee9d8c1fd43c82f879d6f167df` (`0` remaining un-normalized tag/bare occurrences across all 41 files; verified byte-identical to `tools/verify_rc1_gate.py`)
     - `vectors_tree_sha256`: `a1a0c9351fc693a3db30e7772eab186e2753bbf607def4e2bf750838ec8346d7` (9 pinned `vectors/*.json` files)
     - `live_traces_sha256`: `3d6570d21d0e82653a978674de54ac13d66b5156c505f6d0e6dd01ba41b88a05` (matching `conformance/traces-regtest/SHA256SUMS`)
2. **Blind 3,414-Row Canonical NDJSON Prediction (strictly from `vectors/RUNNERS.md §5–§7` + `vectors/*.json`, before reading `tools/*.py`):**
   - Predicted `3,414` rows across all 9 suites (`constraints-and-schemas.json`: `120`, `ledger-scripts-and-opreturn.json`: `101`, `refusal-coverage-matrix.json`: `90`, `security-conformance.json`: `2,891`, `trace-01`: `4`, `trace-02`: `8`, `trace-03`: `9`, `trace-04`: `4`, `wire-jcs-and-hashes.json`: `187`).
   - Blind-predicted SHA-256: `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff` — **100% byte-identical** (`cmp -s` exit `0`) to `tools/speclint.py --emit-ndjson` output!
3. **Normative Governance Headers, `OPEN-QUESTIONS.md`, & Host Zero-Default Contract:**
   - Verified `- **Version:** \`1.0.0-draft.24\`` and `- **Status:** \`decided\`` across all 12 normative specs/profiles (`CONFORMANCE.md`, `SPEC-00..07`, `PROFILE-mail-v1`, `PROFILE-agent-v1`, `PROFILE-artifact-v1`) plus `vectors/RUNNERS.md` (`Status: decided`) and `OPEN-QUESTIONS.md` (`Version: 1.0.0-draft.24`).
   - Verified `OPEN-QUESTIONS.md`: `OQ-006` `Blocks: chain-tested` (`0` open items blocking `v1.0.0`; `OQ-001/002/003/004/007` are `post-1.0`; `OQ-010..015` are `decided`).
   - Verified exact host payload/path zero-default contract (`D24-FIX-01`) coherently documented in `vectors/RUNNERS.md §2.0/§4`, `profiles/PROFILE-agent-v1.md §4`, `spec/SPEC-06-grants-and-delegation.md`, and enforced unconditionally in `tools/seallink_verifier.py` (`admit_and_reserve` `:16686–16730`, `verify_bearer_session`).
4. **Closed Draft 2020-12 JSON Schemas (`17/17`) & Registries (`10/10`):**
   - All `17/17` schemas pass `Draft202012Validator.check_schema`, carry exact `$id` `https://seallink.org/releases/v1.0.0-draft.24/<rel>`, and enforce strict closed objects (`additionalProperties: false` or `unevaluatedProperties: false` on every referencing parent of `DeviceKeySpec`/`DeviceEntryKeySpec`; only `name-value.schema.json` root intentionally permits non-SealLink Namecoin fields while banning all 87 case-fold aliases of `link`/`m`/`nostr`, and `Invocation.payload.arguments` is bounded by `maxProperties` + profile schemas).
   - Verified all four newly hardened schema definitions:
     - `schemas/log.schema.json#/$defs/TrustedEpochAnchor`: closed, requires both `checkpoints_root` (`Hex64`) and `log_root_height` (`PositiveUint53`).
     - `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor`: closed, requires both `h_seg` (`Uint53`) and `last_tx_index` (`PositiveUint53`).
     - `schemas/manifest.schema.json#/$defs/Statement` (`statement_kind == "migration-accept"`): closed `subject` requires `fencing_statement_id` (`Hex64`).
     - `schemas/log.schema.json#/$defs/ReleaseRecord.payload.product_id`: bans `.` and `..` path segments via `allOf: [{not: {pattern: "\n"}}, {not: {pattern: "(^|/)\\.{1,2}(/|$)"}}]`.
   - All `10/10` normative `registry/*.json` files carry `"version": "1.0.0-draft.24"` (`actions`: `7`, `artifact-schemes`: `5`, `constraints`: `7` predicates / `6` quota kinds, `crypto-algorithms`: `17`, `key-roles`: `25`, `locator-schemes`: `7` allowed / `16` forbidden / `26` SSRF rules, `object-types`: `39`, `opreturn-actions`: `20`, `refusal-codes`: `90`, `service-types`: `9`).
5. **All 38 ADRs & Local Link Integrity:**
   - Verified `decisions/ADR-001` through `decisions/ADR-038` (`38/38` sequential, all indexed in `decisions/README.md`) with `0` contradicting *Decision* lines (`ADR-021`, `ADR-037`, `ADR-038` aligned to `draft.24` 4-mode `verifier`/`ref` vs 3-mode `adapter`, 78B `0x0c` / 82B `0x13`, `h_seg`, `log_root_height`).
   - Verified **`0` broken local file paths** and **`0` broken Markdown heading anchors** across all **75 `.md` files** in the repository.
   - Verified `0` symlinks and `0` CRLF files across the entire tracked tree.

---

### 3.2 Scope 2 — Local Execution, Global `ChainView` Coherence, `floor.json` Fail-Closed, Mutation Audits, & Regtest Integrity

1. **Two-Seed `speclint.py` Execution (hash-pinned Python 3.12.16 venv):**
   - Hash-seed independence confirmed: `PYTHONHASHSEED=1` (`1872304965013072234`) `!=` `PYTHONHASHSEED=42` (`5549968693502786398`).
   - `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson full.ndjson` -> **exit `0`**, `PASS: 0 errors.` (`11 normative docs | 123 unique rule IDs | 39 object types | 90 refusal codes (90/90 executed) | 15 schemas (+2 conformance) | 9 vector suites (508 crypto/logic checks, 3008 live verifier checks, 10/10 verifier mutations killed, 19628 Draft 2020-12 schema checks) | NDJSON: 3414 rows`).
   - `PYTHONHASHSEED=42 python3 -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson vo.ndjson` -> **exit `0`**, `PASS: 0 errors.`.
   - `cmp -s full.ndjson vo.ndjson` -> **IDENTICAL**; `cmp -s full.ndjson blind_predicted.ndjson` -> **IDENTICAL**; `sha256` = `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff`; all `3,414/3,414` rows validated against `schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow` with **`0` contradictory `ok=true` rows**.
   - `tools/nc_rpc_adapter.py` -> **exit `0`**, `nc_rpc_adapter self_test PASS`.
   - `tools/build_bundle.py --version v1.0.0-draft.24 --check` -> **exit `0`**, `2 independent builds identical: 1688321 bytes, sha256=3be9777b9e07c8f098eb6e11f211e9ff8052f39d24dd96d15ea595ea751000d5`.

2. **Independent Global `ChainView` Physical Coherence Audit (all 9 `vectors/*.json` files):**
   - Discovered **2,736 `ChainView` snapshots** across all 9 suites (including patched sequential trace steps); `26` negative cases carry `allow_malformed_chain: true` (`25` in `security-conformance.json`, `1` in `refusal-coverage-matrix.json`), **`0` positive or `UNCERTAIN` cases carry `allow_malformed_chain: true`**.
   - Across all non-exempt snapshots (positive, `UNCERTAIN`, and non-exempt negative):
     - Competing confirmed spends: **`0`**
     - `spent_by_txid` vs `inputs[]` / `spent: false` contradictions: **`0`**
     - Name-output vs `OP_RETURN` `vout` collisions: **`0`**
     - Parent `confirmed_height` > spender `confirmed_height` inversions: **`0`**
     - Block / tx / name-update height > `tip_height`: **`0`**
     - `firstupdate_self_funded == true` trailing SPK mismatches: **`0`**
     - Bare `opreturn_hex` (missing `6a` output in `outputs{}`): **`0`**
     - `observation_bracket` mismatches (`2,696` non-exempt brackets checked): **`0`**
     - `opreturns[]` vs `outputs{}` or non-zero `SLNK` `value_sat` mismatches: **`0`**
   - Compact `vectors/security-conformance.json` size: **`98,728,486 bytes` (`94.15 MiB < 96 MiB`)**.

3. **Closed `conformance/floor.json` Fail-Closed Audit:**
   - Unknown top-level key (`"rogue_key": 1`): `speclint.py` `rc=1` (`ERROR: conformance/floor.json: unknown top-level keys ['rogue_key']`), `mutation_audit.py --list-sites` `rc=1` (`ERROR: conformance/floor.json: unknown top-level keys ['rogue_key']`).
   - Non-object root (`[]`): `speclint.py` `rc=1` (`ERROR: conformance/floor.json must be a JSON object`), `mutation_audit.py --list-sites` `rc=1` (`ERROR: conformance/floor.json: top-level must be a JSON object`).
   - Unknown nested key (`mutation_min_sites.verifier.bogus = 1`): `mutation_audit.py --list-sites` `rc=1` (`ERROR: conformance/floor.json: unknown mutation_min_sites.verifier op 'bogus'`); `speclint.py` `rc=0` (logged as **`L-03`** above).

4. **Independent AST Mutation Audit Results (at `58ab5b5`):**

   | Audit Run | Target | Mode | Killed / Total | Kill % | Floor % | Exc | Tmo | Result |
   | --- | --- | --- | :-: | :-: | :-: | :-: | :-: | :-: |
   | **Full (`--target all --mode all --strict-semantic --min-kill-pct 100`)** | `nc_rpc_adapter.py` | `boundary` | `64 / 64` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `nc_rpc_adapter.py` | `logic` | `77 / 77` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `nc_rpc_adapter.py` | `refusal-return` | `39 / 39` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_ref.py` | `boundary` | `333 / 333` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_ref.py` | `logic` | `248 / 248` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_ref.py` | `refusal-return` | `511 / 511` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_ref.py` | `wrong-code` | `186 / 186` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_verifier.py` | `boundary` | `464 / 464` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_verifier.py` | `logic` | `1,127 / 1,127` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_verifier.py` | `refusal-return` | `1,493 / 1,493` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | | `seallink_verifier.py` | `wrong-code` | `950 / 950` | `100.0%` | `100.0%` | `0` | `0` | **PASS** |
   | **Full Aggregate** | **All 3 files** | **All** | **`5,492 / 5,492`** | **`100.0%`** | **`100.0%`** | **`0`** | **`0`** | **PASS** |
   | **Portable `--vectors-only`** | `seallink_verifier.py` (`--mode all --workers 4`) | `boundary` | `391 / 464` | `84.3%` | `83.8%` | `0` | `0` | **PASS** |
   | | | `logic` | `917 / 1,127` | `81.4%` | `80.9%` | `0` | `0` | **PASS** |
   | | | `refusal-return` | `1,104 / 1,493` | `73.9%` | `73.5%` | `1`* | `0` | **PASS** (`L-02`) |
   | | | `wrong-code` | `801 / 950` | `84.3%` | `83.8%` | `0` | `0` | **PASS** |
   | **Portable Verifier Aggregate** | `seallink_verifier.py` | **All** | **`3,213 / 4,034`** *(CI split: `3,214 / 4,034`)* | **`79.6%`** *(CI: `79.67%`)* | **`79.2%`** | **`1`* (`0` CI)** | **`0`** | **PASS** |
   | **Portable `--vectors-only`** | `seallink_ref.py` (`--mode all --workers 4`) | `boundary` | `100 / 333` | `30.0%` | `29.5%` | `14` | `0` | **PASS** |
   | | | `logic` | `81 / 248` | `32.7%` | `32.0%` | `5` | `0` | **PASS** |
   | | | `refusal-return` | `122 / 511` | `23.9%` | `23.3%` | `18` | `0` | **PASS** |
   | | | `wrong-code` | `41 / 186` | `22.0%` | `21.5%` | `0` | `0` | **PASS** |
   | **Portable Ref Aggregate** | `seallink_ref.py` | **All** | **`344 / 1,278`** | **`26.9%`** | **`26.4%`** | **`37`** | **`0`** | **PASS** |

   *\*Single order-dependent exception at `tools/seallink_verifier.py:10267` under unified `--mode all --workers 4` (`L-02`); split per-mode CI (`job 146913723876`) and targeted `--functions _verify_0x14_tx_layout_and_spend` both report `exc=0` (`3,214/4,034 = 79.67%`).*

5. **Regtest Proofs (`conformance/traces-regtest/` & `conformance/p2a-regtest/`):**
   - `conformance/traces-regtest/run_traces_regtest.py --self-check` -> **exit `0`** (`AST sl/sv/nca + refusal-code registry + 82B 0x13 + D17-B15 branch + Trace 01/08 gates + SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified`).
   - `(cd conformance/traces-regtest && sha256sum -c SHA256SUMS)` -> `observed-traces.json: OK`, `trace-07-tier2-spv-fixture.json: OK`.
   - Independently recomputed all `21/21` `artifact_sha256` AND all `21/21` normalized `artifact_content_sha256` entries against working-tree files: **21/21 exact match**.
   - Independently decoded all `19/19` `live_opreturn_provenance` `raw_tx_hex` payloads (double-SHA256 legacy serialization txid + 0-sat `SLNK` `OP_RETURN` output byte for `0x01`–`0x05`, `0x07`–`0x14`): **19/19 exact match**.
   - Independently decoded Trace 09 `d23_fix04_live_cnamescript_op_nop_only_standard.op_nop_raw_tx_hex` (`478 B`): double-SHA256 txid = `d02ce7f7aa155a4251ba0f29d06ed27f6899a2bd3b5172e4463dc95014cbb619` (exact match with `op_nop_txid`), `vout 0` carries `OP_NAME_UPDATE` (`0x53`) for `"id/t9-cnamescript"` separated strictly by `OP_NOP` (`0x61`) before native `P2WPKH` (`0014...`).
   - Verified `final_tip_height = 1375`, `spec_version = "1.0.0-draft.24"`.
   - Verified `conformance/p2a-regtest/` untouched since `v1.0.0-draft.2` (`4ff84e225a03c2b82c507de822f473dfb379c1eb`), exact git tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`, `sha256sum -c SHA256SUMS` (`README.md`, `p2a_peer.py`, `observed-result.json`: all `OK`).

---

### 3.3 Scope 3 — Triple-Check `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run Proof & Live Supply-Chain / Site Parity

#### A. Built-in Gate Self-Test & Independent Synthetic `v1.0.0-rc1 -> v1.0.0` Clone Dry-Run

1. `tools/verify_rc1_gate.py --self-test` -> **exit `0`**:
   `verify_rc1_gate --self-test PASS (stray-backslash, mini-golden + RUNNERS example, SSHSIG extract, 15/15 BLK-7/H-1 controls, BLK-4 sk- aliases, M-25 numeric RC select, M-26/M-27 promotion tamper controls, 41/9 pinned)`.
2. **Independent Synthetic Clone Dry-Run (`v1.0.0-rc1 -> v1.0.0`):**
   - Cloned `58ab5b5` into an isolated git repository; generated 3 distinct ephemeral SSH Ed25519 keys (`release@test.invalid`, `go-auditor@test.invalid`, `rust-auditor@test.invalid`).
   - **Commit 1 (SSH-signed annotated tag `v1.0.0-rc1`):** Bumped release labels across all 41 normative files + `GUIDE-01` to `1.0.0-rc1`, updated synthetic `observed-traces.json` `spec_version` / `artifact_sha256` + `SHA256SUMS` to match `v1.0.0-rc1`, signed Go & Rust 11-field JCS attestations (`seallink-rc-attestation-v1`), wrote `conformance/independent-verification.json`, signed & verified annotated tag `v1.0.0-rc1`:
     - `verify_rc1_gate.py --tag v1.0.0-rc1 --require-explicit-signers` -> **PASS** (`cases=3414, ndjson=7e6c63f73721ac58..., normative_content=0f0a264802b61644..., go=go-auditor@test.invalid, rust=rust-auditor@test.invalid`).
   - **Commit 2 (SSH-signed annotated tag `v1.0.0`, promoted from detached `v1.0.0-rc1` worktree):** Bumped ONLY the exact release-label metadata across the 41 normative files + `GUIDE-01` to `1.0.0` (`v1.0.0`), carrying over all 9 `vectors/*.json`, `conformance/traces-regtest/*` (`SHA256SUMS`, `observed-traces.json`, `trace-07-tier2-spv-fixture.json`), and all `37` tracked `tools/*.py` **verbatim byte-identical**; confirmed `normative_tree_sha256` changed while `normative_content_sha256` (`0f0a2648...`), `vectors_tree_sha256`, `live_traces_sha256`, and `canonical_ndjson_sha256` stayed byte-identical; re-signed fresh `v1.0.0` Go & Rust attestations:
     - `verify_rc1_gate.py --tag v1.0.0 --promoted-from <rc_wt> --promoted-from-tag v1.0.0-rc1 --require-explicit-signers` -> **PASS**
     - `conformance/traces-regtest/run_traces_regtest.py --self-check` on promoted `v1.0.0` (with verbatim `v1.0.0-rc1` `observed-traces.json`) -> **PASS**
     - `tools/speclint.py --strict --require-jsonschema --vectors-only` on promoted `v1.0.0` -> **PASS: `0` errors**
   - **Adversarial Fail-Closed Controls Executed Against Promoted `v1.0.0` (100% Rejected):**
     - **`BLK-4` (`4/4`):** `ssh-ed25519` + `sk-ssh-ed25519@openssh.com` same key; two `sk-ssh-ed25519` distinct apps same key; `ALLOWED_SIGNERS` release key wrapped as `sk-ssh-ed25519`; `ecdsa-sha2-nistp256` + `sk-ecdsa-sha2-nistp256@openssh.com` same key -> **ALL FAIL CLOSED**.
     - **`H-1` (`24/24`):** All 12 control/line-separator byte sequences (`0x0b` VT, `0x0c` FF, `0x0d` CR, `0x1c` FS, `0x1d` GS, `0x1e` RS, `0x00` NUL, `0x7f` DEL, `U+0085` NEL, `U+2028` LS, `U+2029` PS, `U+00A0` NBSP) injected into BOTH `implementer-signers` AND `ALLOWED_SIGNERS` -> **ALL 24/24 FAIL CLOSED**.
     - **`BLK-7` (`11/11`):** `*`, `?`, `!`, `cert-authority`, quoted decoy options, wrong namespace, trailing comment, direct shared pubkey, direct release-key reuse, duplicate principal in manifest, swapped Go/Rust sigs -> **ALL 11/11 FAIL CLOSED**.
     - **`M-25` Numeric RC Ranking:** Verified via CLI stdin (`["v1.0.0-rc1","v1.0.0-rc9","v1.0.0-rc.10","v1.0.0-rc.2"] -> "v1.0.0-rc.10"`; duplicates `rc1`+`rc.1`, `rc1`+`rc01`, and `rc0`/`rc.0` all fail closed) AND verified identically wired into BOTH `.github/workflows/release.yml:113` and `.github/workflows/deploy-site.yml:154`.
     - **`M-26` (`4/4`):** `trace-07` 1B flip (raw & rehashed `SHA256SUMS`), `observed-traces.json` 1B flip, `SHA256SUMS` trailing newline -> **ALL 4/4 FAIL CLOSED**.
     - **`M-27` (`37/37`):** 1-byte flip in EVERY SINGLE tracked `tools/*.py` script -> **ALL 37/37 FAIL CLOSED**.
     - **Normative Corpus (`41/41`):** 1-byte flip in EVERY SINGLE ONE of the 41 pinned normative files -> **ALL 41/41 FAIL CLOSED**.
     - **Missing `GUIDE-01` Bump (`1/1`):** Reverting `guides/GUIDE-01-custody-and-signers.md` Version back to `1.0.0-rc1` failed closed in `speclint.py`: `ERROR: guides/GUIDE-01-custody-and-signers.md: stale protocol version '1.0.0-rc1' (expected '1.0.0')`.

#### B. Live `https://seallink.org/` vs Immutable GitHub Release `v1.0.0-draft.24` Parity

- **GitHub Release `v1.0.0-draft.24`:** Workflow `47893749775` succeeded (`22/22` jobs), published `2026-12-07T20:33:57Z`, `target_commitish = 58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`, **`immutable: true`**, `prerelease: true`, `draft: false`.
- **Byte-for-Byte Bundle Parity (GitHub Release == `https://seallink.org/releases/v1.0.0-draft.24/` == Local Clean-Room Build):**
  - `seallink-spec-v1.0.0-draft.24.md`: **`1,688,321 B`**, `sha256 = 3be9777b9e07c8f098eb6e11f211e9ff8052f39d24dd96d15ea595ea751000d5` (**100% byte-identical**)
  - `seallink-spec-v1.0.0-draft.24.md.sha256`: `99 B`, `sha256 = 3cecb225ba27c0d776e74cf1e4803505a975d1d16cd3b6a960f8d24aefcef912` (**100% byte-identical**)
  - `seallink-spec-v1.0.0-draft.24.html`: **`2,303,421 B`**, `sha256 = c338aeb368cf22e0bea290c252daf714c3e98c80b01972e7c77046a36b8eec68` (**100% byte-identical; ZERO Cloudflare/beacon/rocket-loader edge injection**)
  - `seallink-spec-v1.0.0-draft.24.html.sha256`: `101 B`, `sha256 = d3318491b4cebe2ecb7ed23fe68bfcb208e6a246ab6ca1dbe38f10cd3a1ebed1` (**100% byte-identical**)
- **Live Schema Parity (`17/17`):** All 15 `schemas/*.schema.json` + 2 `conformance/schemas/*.schema.json` under `https://seallink.org/releases/v1.0.0-draft.24/` returned `HTTP 200`, `Content-Type: application/schema+json; charset=utf-8`, `Access-Control-Allow-Origin: *`, `Cache-Control: public, max-age=31536000, immutable`, and **100% byte-identical** to `58ab5b5`. Missing schema path `/releases/v1.0.0-draft.24/schemas/does-not-exist.schema.json` returned `HTTP 404` (no SPA fallback).
- **Post-Deploy Historical Archive Parity (`draft.2`–`draft.23`):** All `21` published GitHub Releases (`draft.2`–`draft.16`, `draft.18`–`draft.23`, with `draft.21`–`draft.23` `immutable: true`) matched `https://seallink.org/releases/<tag>/` across every `.md`/`.html`/`.sha256` asset with **`0` mismatches**, and `draft.17` `.md` (`1,157,165 B`) returned `HTTP 200`.
- **User-Agent Compatibility Matrix (`HTTP 200` across all 5 endpoints `/`, `common.schema.json`, `independent-verification.schema.json`, `.md`, `.html`):**
  - `curl/8.5.0`: `200 / 200 / 200 / 200 / 200`
  - `Chrome/131`: `200 / 200 / 200 / 200 / 200`
  - `python-requests/2.32.3`: `200 / 200 / 200 / 200 / 200`
  - `Go-http-client/2.0`: `200 / 200 / 200 / 200 / 200`
  - `reqwest/0.12.9`: `200 / 200 / 200 / 200 / 200`
