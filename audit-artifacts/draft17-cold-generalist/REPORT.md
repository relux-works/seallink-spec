# SealLink `v1.0.0-draft.17` Cold-Start Pre-`rc1` Freeze Audit Report

- **Audit Role:** Principal Protocol & Architecture Auditor (Cold-Start Generalist)
- **Target Specification:** SealLink `v1.0.0-draft.17`
- **Repository:** `https://github.com/relux-works/seallink-spec`
- **Base Commit Verified:** `42cffe8ab9d2e207ffaab8b6b9e406068df43995` (tree `d722b48f95dd769fd5709e415096d4db0de29c70`)
- **Audit Branch:** `audit/draft17-cold-generalist-neon`
- **Artifacts Directory:** `audit-artifacts/draft17-cold-generalist/` (0 existing tracked repository files modified)
- **Executive Verdict:** **NO-GO for `v1.0.0-rc1`**

---

## 1. Executive Verdict: **NO-GO for `v1.0.0-rc1`**

SealLink `v1.0.0-draft.17` is an unusually thorough and architecturally coherent protocol specification: its cryptographic primitives, Restricted JCS pipeline, canonical `ScriptPolicy` / P2WSH compilation, `0x0c`/`0x10`/`0x13` origin recovery automaton, `0x14` single-use-seal transparency/denial log UTXO walk, two-phase `admit_and_reserve` / `commit_result` reconciliation, and live two-node Namecoin `nc28.0` regtest architecture are genuinely strong.

**However, the specification and reference conformance suite are NOT ready to freeze as `v1.0.0-rc1` today.** This audit confirmed **3 BLOCKERs**, **4 HIGHs**, **6 MEDIUMs**, and **4 LOWs** — every single one reproduced programmatically against the exact base commit:

1. **Irreversible wire-format contradictions (`BLOCKER-01`, `BLOCKER-02`):** Freezing `v1.0.0-rc1` right now would lock in a **3-way cryptographic contradiction** on `FencedJournal` `c(0)` (`SPEC-06:199` vs `vectors/RUNNERS.md:70,210` vs `tools/seallink_ref.py:171` & all golden vectors — three completely different 32-byte digests) and a **normative hash-preimage contradiction** on `0x14` `checkpoints_root` / `prev_checkpoint_id` (`checkpoint_state_id` in `SPEC-05`/`schemas/log.schema.json`/`seallink_verifier.py` vs `object_id(payload)` in `SPEC-00:100`/`registry/object-types.json:397`/`vectors/RUNNERS.md:172,209`). No independent clean-room implementation can interoperate across both the prose/registries and the reference vectors without breaking `SL-ARCH-010`.
2. **Mainnet Tier-2 SPV bootstrapping contradiction (`BLOCKER-03`):** `profiles/PROFILE-artifact-v1.md:57,62,65` normatively forbids empty `updates[]` on Page 1 (`expected_cursor == null`), while `schemas/profile-artifact.schema.json:178-190`, `tools/seallink_verifier.py:9386-9573`, and `conformance/traces-regtest/run_traces_regtest.py:4771-4778` all allow Page-1 header-only bridging. Any clean-room Gatekeeper obeying the prose is permanently unable to verify any mainnet name registered `> ~436` blocks after its local `trusted_checkpoint`.
3. **End-to-end security & revocation bypasses in the reference stack (`HIGH-01`, `HIGH-02`, `HIGH-04`):**
   - `tools/nc_rpc_adapter.py` completely fails to observe delegated grant stop coins on **every** Draft 2020-12 schema-valid delegated grant with `range.count > 16` (because `_collect_wire_hints` reads nonexistent `delegate.ranges` instead of `delegate.groups[*].ranges`), AND shifts every row/stop lookup by `+1` due to 0-based ordinal arithmetic (`SPEC-06 §3` is 1-based). End-to-end, `ColdNamecoinObserver` + `Tier1Verifier.verify_invocation()` **silently ADMITS** a child grant whose stop coin was confirmed spent on-chain (`GRANT_ROW_STOPPED` bypassed). Test 23 masked both bugs with a schema-invalid fake grant.
   - `tools/seallink_ref.py:1478-1481` and `tools/seallink_verifier.py:428,3646,3823` accept `https://evil.localhost` under `rp_id == "localhost"`, violating `SPEC-01 §4.1:88` (`SL-WIRE-012`).
   - `tools/nc_rpc_adapter.py:789` swallows transient RPC errors (timeouts/503s) in `_get_raw_tx` without marking `node_reachable = False`; during Step 4b `0x13` discovery, a transient timeout silently omits `B_2` from `ChainView`, causing `Tier1Verifier.verify_origin_and_status()` to **silently ADMIT superseded `B_1`**. Single-pass Step 4b also drops multi-hop withheld `0x13` chains (`B_1 -> B_2 -> B_3`).

**Path to GO:** None of the 3 BLOCKERs or 4 HIGHs indicate a broken underlying protocol design. Every finding has a small, surgical, deterministic fix (listed in Section 6). Resolving the 3 BLOCKERs and 4 HIGHs (plus the 6 MEDIUMs) before tagging `v1.0.0-rc1` will cleanly turn this verdict into **GO**.

---

## 2. Baseline Verification & Environment

All baseline repository checks were executed unaltered under Python 3.11 (`jsonschema 4.26.0`; full captured log in `audit-artifacts/draft17-cold-generalist/logs/baseline_ci.log`):

| Check | Command | Result |
| --- | --- | --- |
| Base commit & tree | `git rev-parse HEAD HEAD^{tree}` | `42cffe8ab9d2e207ffaab8b6b9e406068df43995` / `d722b48f95dd769fd5709e415096d4db0de29c70` |
| Linter, schemas & vectors | `python3.11 tools/speclint.py --require-jsonschema` | PASS (`11` docs, `123` rule IDs, `39` object types, `90/90` refusal codes, `15` schemas, `9` vector suites, `309` vector checks, `1863` live verifier checks, `10/10` mutations killed, `11955` schema checks) |
| Cold RPC observer tests | `python3.11 tools/nc_rpc_adapter.py` | PASS (`ALL OFFLINE COLD OBSERVER TESTS PASSED`) |
| Regtest runner self-check | `python3.11 conformance/traces-regtest/run_traces_regtest.py --self-check` | PASS (`ALL REGTEST RUNNER SELF-CHECKS PASSED`) |
| Regtest evidence checksums | `(cd conformance/traces-regtest && shasum -a 256 -c SHA256SUMS)` | PASS (`OK`) |
| Bundle build check | `python3.11 tools/build_bundle.py --version 42cffe8 --check` | PASS (`OK`) |

Every check above passed cleanly — demonstrating why static conformance floors alone did not catch the cross-document contradictions and adapter bugs reported below.

---

## 3. Summary of Confirmed Findings

| ID | Severity | Component(s) | Short Title | PoC |
| --- | --- | --- | --- | --- |
| **BLOCKER-01** | **BLOCKER** | `SPEC-06`, `RUNNERS.md`, `seallink_ref.py`, `vectors/` | 3-way irreversible wire-format contradiction on `FencedJournal` `c(0)` | `poc_01_journal_c0_three_way_contradiction.py` |
| **BLOCKER-02** | **BLOCKER** | `SPEC-00`, `SPEC-05`, `object-types.json`, `RUNNERS.md` | Contradictory `checkpoints_root` & `prev_checkpoint_id` hash preimage (`checkpoint_state_id` vs `object_id`) | `poc_02_checkpoints_root_preimage_contradiction.py` |
| **BLOCKER-03** | **BLOCKER** | `PROFILE-artifact-v1`, `profile-artifact.schema.json`, `seallink_verifier.py` | Tier-2 SPV mainnet Page-1 bootstrapping deadlock / prose vs schema & verifier contradiction | `poc_03_tier2_spv_page1_bootstrapping.py` |
| **HIGH-01** | **HIGH** | `nc_rpc_adapter.py`, `grant.schema.json`, `SPEC-06` | Delegated grant stop-coin revocation bypass (`delegate.ranges` vs `delegate.groups[].ranges`) & 0-based ordinal bug | `poc_04_nc_adapter_stop_coin_revocation_bypass.py` |
| **HIGH-02** | **HIGH** | `seallink_ref.py`, `seallink_verifier.py`, `SPEC-01` | WebAuthn/FIDO2 `https://evil.localhost` subdomain bypass under `rp_id == "localhost"` (`SL-WIRE-012`) | `poc_05_fido2_evil_localhost_bypass.py` |
| **HIGH-03** | **HIGH** | `SPEC-01`, `SPEC-06`, `seallink_ref.py`, `seallink_verifier.py`, `vectors/` | Duplicate `delegate.pools[]` refusal-code contradiction (`GRANT_CHILD_WIDER` vs `WIRE_CONSTRAINT`) | `poc_07_spec_schema_verifier_contradictions.py` |
| **HIGH-04** | **HIGH** | `nc_rpc_adapter.py`, `seallink_verifier.py` | Transient RPC error swallowing fails open on matured `0x13` (admits superseded `B_1`) & single-pass Step 4b drops multi-hop `0x13` | `poc_06_nc_adapter_rpc_swallow_and_multihop_0x13.py` |
| **MEDIUM-01** | **MEDIUM** | `seallink_verifier.py`, `SPEC-03` | `_parse_service_host` unconditionally rejects valid bare `host:port` `service_id`s (`AUTH_CHALLENGE_INVALID`) | `poc_07_spec_schema_verifier_contradictions.py` |
| **MEDIUM-02** | **MEDIUM** | `SPEC-06`, `invocation.schema.json`, `seallink_verifier.py` | 3-way contradiction on `seallink-session-open/1` journal nonce recording (`"session"` vs `"session-open"` vs `session-state`) | `poc_07_spec_schema_verifier_contradictions.py` |
| **MEDIUM-03** | **MEDIUM** | `SPEC-01`, `locator-schemes.json`, `seallink_verifier.py` | `ipfs://` CIDv0 (`Qm...`) allowed by `SPEC-01` but forbidden (`WIRE_STRING`) by registry and verifier | `poc_07_spec_schema_verifier_contradictions.py` |
| **MEDIUM-04** | **MEDIUM** | `SPEC-03`, `seallink_verifier.py` | `_statement_subject_scope_key` wraps hash preimage and drops `override_id` on `root-cancel` (scope collision) | `poc_07_spec_schema_verifier_contradictions.py` |
| **MEDIUM-05** | **MEDIUM** | `ci.yml`, `release.yml`, `mutation_audit.py`, `floor.json` | CI "100% kill bar" omits 51.3% of mutation sites (`logic` mode) and `--strict-semantic`, masking real survival gaps | `poc_08_mutation_audit_ci_blindspots.py` |
| **MEDIUM-06** | **MEDIUM** | `key-roles.json`, `SPEC-05`, `seallink_verifier.py` | `moderator` key role omits `seallink-termination/1` authorized by `SPEC-05` & verifier | `poc_07_spec_schema_verifier_contradictions.py` |
| **LOW-01** | **LOW** | `RUNNERS.md`, `seallink_verifier.py` | `ChainView.apply_patch` performs shallow 2-level merge without `null` deletion vs documented recursive RFC 7396 | `poc_07_spec_schema_verifier_contradictions.py` |
| **LOW-02** | **LOW** | `build_site.py`, `chainview.schema.json` | Archived release snapshots omit `conformance/schemas/chainview.schema.json` despite its release `$id` | `poc_07_spec_schema_verifier_contradictions.py` |
| **LOW-03** | **LOW** | `PROFILE-mail-v1.md` | Stale pipeline reference (`Step 11a` instead of `SPEC-06 §4 Step 5.5`) | `poc_07_spec_schema_verifier_contradictions.py` |
| **LOW-04** | **LOW** | `SPEC-01`, `seallink_verifier.py` | `SPEC-01 §7` Step 9b.1 prose claims `guardian-roster` consistency is deferred to domain verifiers, but verifier enforces it in Steps 9b.1/10 | `poc_07_spec_schema_verifier_contradictions.py` |

---

## 4. Detailed Confirmed Findings

### BLOCKER Findings

---

#### [BLOCKER-01] 3-Way Irreversible Wire-Format Contradiction on `FencedJournal` `c(0)` (`SL-ARCH-010`, `SL-GRNT-014`)

- **Exact Citations:**
  - `spec/SPEC-06-grants-and-delegation.md:199` — `c(0) = H_tag("seallink-journal/1", journal_id_32B || UTF8(network) || 0x00 || genesis_32B)`
  - `vectors/RUNNERS.md:70,210` — `c(0) = SHA256("seallink/journal-init/v1" || journal_id_32B || network_utf8 || genesis_32B)`
  - `tools/seallink_ref.py:162-171` (`journal_commit_init`), `vectors/wire-jcs-and-hashes.json` (`journal_commit_vectors.c0`), `vectors/trace-01-mail-offline-revoke.json`, `vectors/trace-03-delegation-pool-single-use.json`, `vectors/security-conformance.json` — `H_tag("seallink-journal/1", journal_id_32B || genesis_32B || UTF8(network))`

- **Root Cause & Post-Freeze Impact:**
  Three normative parts of the specification suite specify three mutually incompatible cryptographic formulas for the genesis hash-chain commitment `c(0)` of every `FencedJournal`. Every subsequent entry `entry_1..entry_n` chains `prev_commitment = c(n-1)` directly into the wire-serialized `seallink-journal-entry/1` JSON and into the external CAS witness. Consequently, any clean-room implementation written from `SPEC-06` or `vectors/RUNNERS.md` will produce completely incompatible `c(0)..c(n)` digests and fail every stateful vector (`wire-jcs-and-hashes.json`, `trace-01`, `trace-03`, and `security-conformance.json`). Because `c(0)` is persisted permanently in external CAS witnesses, this cannot be patched silently after freezing `v1.0.0`.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_01_journal_c0_three_way_contradiction.py`):**
  ```text
  journal_id = ab0e8304b890288c416d8c7d781f24470dc2a90fdb1e69181d326d62d9d12f5f
  network    = 'main'
  genesis    = 000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770

  [1] SPEC-06:199 formula  : 5fed19ca5416a177b6557ae0eb83b523013c8c349b45f15d5e83b13ea92b1bca
  [2] RUNNERS.md:70,210    : 07d0ad0c105bb88f1be1a0118996ce9228dda44c535b54df62ee0d09c53d2b1e
  [3] seallink_ref.py:171  : 9131232c0207b0251e77333313d80a3d6c5cb76b17c966c5455e74b3dc31018d
  [=] wire-jcs vector c0   : 9131232c0207b0251e77333313d80a3d6c5cb76b17c966c5455e74b3dc31018d

  CONFIRMED BLOCKER-01: 3-way cryptographic divergence in FencedJournal c(0).
    step-1 c_after (ref/vector): a6716d2e4e45c43f6d5399481cae271430f4782e4e7f8eb6635b151bac9d55ff
    step-1 c_after (SPEC-06)   : 45eba33c13e5f76587ef4dc6473415a9a4e733e9abf332d3c35de758a1d11f2c
  ```

- **Minimal Surgical Fix:**
  Choose ONE canonical formula and synchronize all files in lockstep:
  - **Recommended (smallest blast radius & cryptographically injective because `journal_id_32B` and `genesis_32B` are fixed 32-byte fields):** Keep `c(0) = H_tag("seallink-journal/1", journal_id_32B || genesis_32B || UTF8(network))` in `tools/seallink_ref.py:171` and all vectors, and update `spec/SPEC-06-grants-and-delegation.md:199` and `vectors/RUNNERS.md:70,210` to match it verbatim.
  - *(Alternative: adopt `SPEC-06:199` with `0x00` framing in `seallink_ref.py:171`, `vectors/RUNNERS.md:70,210`, and regenerate all affected vectors.)*

---

#### [BLOCKER-02] Normative `checkpoints_root` & `prev_checkpoint_id` Preimage Contradiction (`checkpoint_state_id` vs `object_id(payload)`) (`SL-ARCH-010`, `SL-CONT-012`)

- **Exact Citations:**
  - **Using `checkpoint_state_id(cp.payload)` (excludes `prev_log_outpoint` for honest RBF invariance):**
    - `spec/SPEC-05-contracts-and-credentials.md:156-160`
    - `schemas/log.schema.json:120,192`
    - `registry/opreturn-actions.json:269`
    - `tools/seallink_ref.py:149-152,3235`
    - `tools/seallink_verifier.py:7449,7699,8386`
  - **Contradicting normative files still mandating `object_id(payload)`:**
    - `spec/SPEC-00-architecture.md:100` (`prev_checkpoint_id/C_i on object_id(payload)`)
    - `registry/object-types.json:397` (`acyclic RFC 9162 checkpoints_root over object_id(payload) predecessors 1..(seq-1)`)
    - `vectors/RUNNERS.md:172,209` (`object_id(payload) prev_checkpoint_id/C_i`, `checkpoint_object_ids[]`)

- **Root Cause & Post-Freeze Impact:**
  `prev_log_outpoint` is a required field on every `seallink-log-checkpoint/1`, so `object_id(payload)` and `checkpoint_state_id(payload)` are **always distinct 32-byte digests**. Any clean-room implementer building RFC 9162 `checkpoints_root` or `prev_checkpoint_id` from `SPEC-00`, `registry/object-types.json`, or `vectors/RUNNERS.md` will diverge from `SPEC-05`, `schemas/log.schema.json`, and all `0x14` log vectors on every checkpoint with `seq >= 2` and break honest RBF fee-bumping.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_02_checkpoints_root_preimage_contradiction.py`):**
  ```text
  cp1 checkpoint_state_id         : 809f8969d670a6bb816855ec07ae5a3d0bb0da96a38cec48f00b9ce8e71bfa7b
  cp1 object_id(payload)          : 534b63118358593c583a6cb59974da82c6f32563dec97325b593cce978e3c359
  seq=2 checkpoints_root (SPEC-05): 371af6e298a3f8cab6b210d45159701de399acc278b81eb2d61e9c86f13545b1
  seq=2 checkpoints_root (SPEC-00): caeaf16ef2f8bef2063f1651635375661ab0868149e574e96f6de2ad4033a3c9

  CONFIRMED BLOCKER-02: Irreversible checkpoints_root & prev_checkpoint_id preimage contradiction.
  ```

- **Minimal Surgical Fix:**
  Update `spec/SPEC-00-architecture.md:100`, `registry/object-types.json:397`, and `vectors/RUNNERS.md:172,209` to specify `checkpoint_state_id(payload)` (matching `SPEC-05:156-160`, `schemas/log.schema.json:120,192`, `registry/opreturn-actions.json:269`, and the reference implementation).

---

#### [BLOCKER-03] Tier-2 SPV Mainnet Bootstrapping Deadlock / Prose vs Schema & Verifier Contradiction (`PROFILE-artifact-v1`, `SL-ARTF-005`)

- **Exact Citations:**
  - `profiles/PROFILE-artifact-v1.md:54,57,62,65`
  - `schemas/profile-artifact.schema.json:168-201`
  - `tools/seallink_verifier.py:9386-9573` (`verify_tier2_name_history_page`)
  - `conformance/traces-regtest/run_traces_regtest.py:4771-4778`

- **Root Cause & Post-Freeze Impact:**
  `PROFILE-artifact-v1.md` normatively mandates ALL four of:
  1. `headers[0].height == trusted_checkpoint.height` (`L54`) with strictly contiguous headers (`L52`);
  2. 1 MiB page cap (~2.4 KB per mainnet AuxPoW header -> `<= ~436` blocks per page, `L57`);
  3. Header-only bridging (`updates: []`, `has_more: true`) is *"Allowed ONLY on continuation pages (`expected_cursor != null`); Page 1 (`expected_cursor == null`) MUST NOT have empty `updates[]`"* (`L57`, repeated at `L62`: *"Page 1 MUST be non-empty (`len(updates) >= 1`) ... empty `updates[]` MUST refuse `TICKET_PROOF_INVALID`"*);
  4. Whenever `has_more == true`, `page.next_cursor` MUST be present (`L65`).

  Taken together, this prose **mathematically forbids verifying ANY mainnet name registered more than ~436 blocks (~3 days) after a release-pinned `trusted_checkpoint`**!

  In direct contradiction to the prose, `schemas/profile-artifact.schema.json:178-190` explicitly permits pre-registration Page-1 header-only bridging (`cursor_txid` absent, `has_more: true`, `updates: []`, `next_header_checkpoint` required, `next_cursor` forbidden), `tools/seallink_verifier.py:9386-9573` **ADMITS** it (returning `next_header_checkpoint` and omitting `next_cursor`), and `run_traces_regtest.py:4771-4778` generates such pages. Any clean-room Gatekeeper built to `PROFILE-artifact-v1.md` will reject valid mainnet bridging pages with `TICKET_PROOF_INVALID` and fail to bootstrap Tier-2 SPV on mainnet.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_03_tier2_spv_page1_bootstrapping.py`):**
  ```text
  Schema validation (schemas/profile-artifact.schema.json): VALID
  Tier1Verifier.verify_tier2_name_history_page (expected_cursor=None, updates=[]): ADMIT (refusal=None)
    returned next_header_checkpoint.height = 3
    returned has 'next_cursor'?            = False

  Mainnet capacity math: 1 MiB (1048576 B) / ~2400 B AuxPoW header ~= 436 blocks/page.
  Under PROFILE-artifact-v1.md:57,62,65 prose (forbidding Page-1 updates=[]), any name
  registered > ~436 blocks after trusted_checkpoint is UNVERIFIABLE on mainnet.
  ```

- **Minimal Surgical Fix:**
  1. Update `profiles/PROFILE-artifact-v1.md:57,62,65` (and `vectors/RUNNERS.md:175`) to match `schemas/profile-artifact.schema.json:168-201` and `seallink_verifier.py:9386-9573`: explicitly allow pre-registration header-only bridging pages when `expected_cursor == null`, `updates == []`, `has_more == true`, `next_header_checkpoint` is present, and `next_cursor` is omitted (so callers advance `trusted_checkpoint = next_header_checkpoint` with `expected_cursor = null` until reaching the page containing `OP_NAME_FIRSTUPDATE`), while still forbidding `updates == []` with `has_more == false` on Page 1.
  2. As defense-in-depth in `tools/seallink_verifier.py:9516`, explicitly refuse `TICKET_PROOF_INVALID` when `expected_cursor is None and not verified_updates and not pp.get("has_more")` (in case `enforce_schemas=False` is ever used), and add a dedicated `tier2_name_history` conformance vector for pre-registration Page-1 bridging.

---

### HIGH Findings

---

#### [HIGH-01] `tools/nc_rpc_adapter.py`: Delegated Grant Stop-Coin Revocation Bypass & 0-Based Ordinal Off-By-One Bug (`SL-GRNT-010`, `SL-GRNT-011`)

- **Exact Citations:**
  - `tools/nc_rpc_adapter.py:284-295` (`_collect_wire_hints` reads `del_obj.get("ranges")`)
  - `tools/nc_rpc_adapter.py:399-417,425` (`_expand_delegate_range_outpoints` uses `base_ord = 0` and caps `standalone_ranges` at `count <= 16`)
  - `tools/nc_rpc_adapter.py:2867-2884` (Test 23 constructs schema-invalid `delegate.ranges` and asserts 0-based `ordinal=42 -> vout=42`)
  - `schemas/grant.schema.json:213-298` (`delegate` has `groups[].ranges[]`, `additionalProperties: false`, `count: 1..2048`)
  - `spec/SPEC-06-grants-and-delegation.md:100-102` & `tools/seallink_verifier.py:11373` (1-based `ordinal`, `offset = ordinal - cur_ord - 1`)

- **Root Cause & Impact:**
  Two compounded defects break delegated grant observation in the reference cold Namecoin observer:
  1. **Schema-path mismatch (`L288`):** `_collect_wire_hints` checks `isinstance(del_obj.get("ranges"), list)`, which NEVER exists on any Draft 2020-12 schema-valid `seallink-grant/1` (`delegate.groups[*].ranges` is the normative path; top-level `delegate.ranges` fails `schemas/grant.schema.json` with `WIRE_MEMBER`). Thus `delegate_ranges_by_grant` is always empty. Each range dict falls into `standalone_ranges`, where `L425` silently skips any range with `count > 16` (even though `schemas/grant.schema.json:286` allows `1..2048`).
  2. **0-based vs 1-based ordinal off-by-one (`L399-411`):** Even after fixing `groups`, `_expand_delegate_range_outpoints` computes `base_ord = 0; if base_ord <= ord_i < base_ord + cnt: off = ord_i - base_ord` instead of 1-based `SPEC-06 §3` (`cur_ord + 1 <= ord_i <= cur_ord + cnt; off = ord_i - cur_ord - 1`). For `ordinal = 1`, it checks `vout = stop_first + 1` instead of `stop_first + 0` (leaving the real stop coin unchecked!), and silently drops `ordinal == count`.
  3. **End-to-end Revocation Bypass:** Whenever `stop_txid` is already fetched into `ChainView.txs` (e.g., row coins and stop coins co-funded in one funding tx, or another output of `stop_txid` already observed) and `range.count > 16` (or at `ordinal = 1..count` even after fixing `groups` if the 0-based bug remains), `ColdNamecoinObserver` NEVER calls `gettxout` or `_find_spender_cold` on the stop coin. It emits the spent stop coin into `ChainView.txs` as **unspent**, and `Tier1Verifier.verify_invocation()` **silently ADMITS the revoked/stopped child grant** instead of refusing `GRANT_ROW_STOPPED`! When `stop_txid` is in a separate unobserved tx, every schema-valid delegated grant with `count > 16` suffers permanent DoS (`SEAL_UNAVAILABLE`).

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_04_nc_adapter_stop_coin_revocation_bypass.py`):**
  ```text
  [Part A] nc_rpc_adapter.py Test 23 fixture vs schemas/grant.schema.json -> INVALID (WIRE_MEMBER...)
  [Part A] _expand_delegate_range_outpoints for 1-based ordinals {1, 20} (first=10, stop_first=50, count=20):
           Expected (SPEC-06 §3 1-based): (aa.., 10), (bb.., 50), (aa.., 29), (bb.., 69)
           Actual   (nc_rpc_adapter)    : [('aaaa...aaaa', 11), ('bbbb...bbbb', 51)]

  [Part B] Stop coin (txid_pool_fund, vout=20) is CONFIRMED SPENT on-chain by 7132c409a3f72fab... at h=108.
           Did ColdNamecoinObserver call gettxout on stop coin (vout=20)? False
           ChainView output['20'] emitted by ColdNamecoinObserver: {'script_pubkey_hex': '0014b8cfe08a3ade7c692befbbb7f32cb4d90978aff1', 'value_sat': 10000}
           Tier1Verifier.verify_invocation() verdict on REVOKED/STOPPED child grant: ADMIT (refusal=None)
           With stop coin spend observed, Tier1Verifier correctly returns: REFUSE (GRANT_ROW_STOPPED)
  ```

- **Minimal Surgical Fix:**
  1. In `tools/nc_rpc_adapter.py:284-295`, iterate `del_obj.get("groups", [])` in order and flatten `[r for g in del_obj["groups"] if isinstance(g, dict) for r in g.get("ranges", []) if isinstance(r, dict)]` into `delegate_ranges_by_grant[gid]`.
  2. In `tools/nc_rpc_adapter.py:399-417`, use 1-based ordinals matching `seallink_verifier.py:11373`:
     ```python
     cur_ord = 0
     for r in ranges:
         ...
         for ord_i in ordinals:
             if cur_ord + 1 <= ord_i <= cur_ord + cnt:
                 off = ord_i - cur_ord - 1
                 ...
         cur_ord += cnt
     ```
  3. Replace Test 23 (`nc_rpc_adapter.py:2867-2884`) with a **Draft 2020-12 schema-valid** delegated parent + child grant (`delegate.groups[].ranges[]`, `count = 2048`, 1-based `ordinal = 1` -> `vout = first + 0`, `ordinal = 42` -> `vout = first + 41`, `ordinal = 2048` -> `vout = first + 2047`), plus an end-to-end stop-coin spend test.

---

#### [HIGH-02] WebAuthn/FIDO2 `https://evil.localhost` Subdomain Bypass (`SL-WIRE-012`)

- **Exact Citations:**
  - `spec/SPEC-01-wire-and-crypto.md:88` (*"for `rp_id == 'localhost'`, ONLY exact host `localhost` — `http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`, forbidding subdomains like `http://evil.localhost`."*)
  - `tools/seallink_ref.py:1478-1481` (`_fido2_origin_matches_rp_id`)
  - `tools/seallink_verifier.py:428` (`_rp_id_matches_service`), `3646` (`verify_auth_challenge`), `3823` (`verify_auth_upgrade`)

- **Root Cause & Impact:**
  `_fido2_origin_matches_rp_id` only restricts `scheme == "http"` to `host == "localhost"` (`L1478`), and then permits `host == rp_id or host.endswith("." + rp_id)` (`L1480`). The exact same suffix check appears in `_rp_id_matches_service` (`L428`), `verify_auth_challenge` (`L3646`), and `verify_auth_upgrade` (`L3823`). Consequently, `origin = "https://evil.localhost"` (or `https://sub.evil.localhost:8443`) under `rp_id = "localhost"` bypasses origin validation across primitive, signature-set, and full `Tier1Verifier.verify_auth_challenge()` admission, directly violating `SL-WIRE-012`.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_05_fido2_evil_localhost_bypass.py`):**
  ```text
  _fido2_origin_matches_rp_id('http://evil.localhost', 'localhost')       = False
  _fido2_origin_matches_rp_id('https://evil.localhost', 'localhost')      = True  <-- BYPASS!
  _fido2_origin_matches_rp_id('https://sub.evil.localhost:8443','localhost') = True  <-- BYPASS!
  _rp_id_matches_service('localhost', 'https://evil.localhost')           = True  <-- BYPASS!
  sl.verify_signature_set (origin='https://evil.localhost', rp_id='localhost') = (True, OK)
  Tier1Verifier.verify_auth_challenge (origin='https://evil.localhost', rp_id='localhost') = ADMIT (refusal=None)
  ```

- **Minimal Surgical Fix:**
  - In `tools/seallink_ref.py:1480`: change `if not (host == rp_id or host.endswith("." + rp_id)):` to `if not (host == rp_id or (rp_id != "localhost" and host.endswith("." + rp_id))):`.
  - Apply the identical `rp_id != "localhost"` guard in `tools/seallink_verifier.py:428`, `3646`, and `3823`, and add negative conformance vectors for `https://evil.localhost` under `rp_id = "localhost"`.

---

#### [HIGH-03] Duplicate `delegate.pools[]` Refusal-Code Contradiction (`GRANT_CHILD_WIDER` vs `WIRE_CONSTRAINT`)

- **Exact Citations:**
  - `spec/SPEC-06-grants-and-delegation.md:105,157` — mandates `GRANT_CHILD_WIDER` at Step 9 (`"delegate.pools[] MUST contain pairwise-distinct (kind, resource, unit, window) tuples (GRANT_CHILD_WIDER on duplicate pool key)"`)
  - `tools/seallink_ref.py:2883` (`check_whole_parent_budget_r85`) — detects duplicate `delegate.pools[]` so Step 9 returns `GRANT_CHILD_WIDER`
  - `spec/SPEC-01-wire-and-crypto.md:233` (Step 9b.5) — lists ONLY `Capability.quotas[]` and `seallink-session-open/1` `payload.quotas[]` for `WIRE_CONSTRAINT`
  - `tools/seallink_verifier.py:1945-1953` & `vectors/security-conformance.json` (`d17-mut-wire-duplicate-delegate-pool-key-refuse`) — rejects duplicate `delegate.pools[]` at Step 9b.5 with **`WIRE_CONSTRAINT`**, preempting Step 9 completely

- **Root Cause & Impact:**
  A clean-room implementation following `SPEC-01 §7` Step 9b.5 and `SPEC-06 §3,§4` Step 9 will return `GRANT_CHILD_WIDER` on a grant with duplicate `delegate.pools[]` keys (and pass `raw_wire`), thereby failing the normative conformance test `d17-mut-wire-duplicate-delegate-pool-key-refuse` which expects `REFUSE / WIRE_CONSTRAINT`.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_07_spec_schema_verifier_contradictions.py`):**
  ```text
  [HIGH-03] Duplicate delegate.pools[]:
            SPEC-06:105,157 + sl.check_whole_parent_budget_r85 -> ok=False (maps to GRANT_CHILD_WIDER in Step 9)
            seallink_verifier._verify_object_wire (Step 9b.5)  -> (False, WIRE_CONSTRAINT)
            security-conformance.json expected_refusal         -> WIRE_CONSTRAINT
  ```

- **Minimal Surgical Fix:**
  Uniformly enforce duplicate `delegate.pools[]` at `SPEC-01 §7` Step 9b.5 (`WIRE_CONSTRAINT`, matching `Capability.quotas[]` and `seallink-session-open/1` `payload.quotas[]` and existing vector `d17-mut-wire-duplicate-delegate-pool-key-refuse`): add `seallink-grant/1` `payload.delegate.pools[]` to `spec/SPEC-01-wire-and-crypto.md:233`, and update `spec/SPEC-06-grants-and-delegation.md:105,157` to note that duplicate `delegate.pools[]` fails Step 1 / Step 3a (`WIRE_CONSTRAINT`).

---

#### [HIGH-04] `tools/nc_rpc_adapter.py`: Transient RPC Error Swallowing Fails Open on `0x13` & Single-Pass Step 4b Drops Multi-Hop Rebinds

- **Exact Citations:**
  - `tools/nc_rpc_adapter.py:787-790` (`_get_raw_tx` catches ALL `RuntimeError`s and returns `None` without failing `node_reachable`)
  - `tools/nc_rpc_adapter.py:1780-1818` (Step 4b single-pass `0x13` `b2_reg_txid` discovery)
  - `tools/seallink_verifier.py:5394-5396` (`_validate_0x13_onchain` returns `(None, False)` when `b2_nrec is None`, treating `0x13` as inert!)

- **Root Cause & Impact:**
  1. **Transient RPC failure -> Fail-open admission of superseded `B_1`:** `_get_raw_tx` catches every `RuntimeError` indiscriminately — conflating `-5 No such transaction` with transient node timeouts, HTTP 503s, or connection resets — and returns `None` without poisoning `node_reachable`. During Step 4b (`L1795`), if `getrawtransaction(b2_reg_txid)` times out transiently, `ColdNamecoinObserver` silently omits `id/b2` from `ChainView.names` while emitting `node_reachable = True`. `Tier1Verifier.verify_origin_and_status()` then hits `L5395` (`b2_nrec is None -> return None, False`), treats the matured `0x13` voluntary rebind as **on-chain inert**, and **silently admits superseded `B_1` as the active autonomous binding**!
  2. **Single-pass Step 4b drops multi-hop withheld `0x13` chains (`B_1 -> B_2 -> B_3`):** Step 4b (`L1780-1818`) scans `collected_txs` once and adds `B_2`'s transactions into `collected_txs` at `L1812` **after** the `for txd_13 in list(collected_txs.values())` loop has already exited. Any second voluntary rebind `0x13` on `B_2` pointing to `B_3` is never discovered, omitting `B_3` and its maturity `block_times` from `ChainView`.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_06_nc_adapter_rpc_swallow_and_multihop_0x13.py`):**
  ```text
  [Baseline: Healthy RPC on withheld 0x13 (B_1 -> B_2 -> B_3)]
    node_reachable    = True
    discovered names  = ['id/b1', 'id/b2', 'id/registry']
    verify_origin_and_status(B_1 bundle) -> state=None, err=ORIGIN_STATUS_INCOMPLETE

  [Part 1: Transient RPC timeout on getrawtransaction(b2_reg_txid) during Step 4b]
    node_reachable    = True  (BUG: timeout swallowed, kept True!)
    'id/b2' in names  = False  (BUG: silently omitted!)
    verify_origin_and_status(B_1 bundle) -> err=None, capacity=autonomous, active_binding=id/b1

  [Part 2: Multi-hop withheld 0x13 chain B_1 -> B_2 -> B_3 (healthy RPC)]
    'id/b2' discovered? True
    'id/b3' discovered? False  (BUG: Step 4b runs only 1 pass!)
    b3_reg_txid in txs? False
  ```

- **Minimal Surgical Fix:**
  1. In `tools/nc_rpc_adapter.py:787-790`, distinguish `-5` (`"error code: -5"` / `"error code -5"` / `"No such mempool or blockchain transaction"`) from transport/node errors; on any non-`-5` `RuntimeError`, set `self._tx_rpc_failed = True` (wired into `node_reachable = False`, matching `_hdr_rpc_failed` and `utxo_rpc_failed`).
  2. Wrap Step 4b (`L1780-1818`) in a bounded fixed-point worklist loop (e.g., up to `max_rebind_hops = 64`, tracking `scanned_13_txids`) until no new `b2_name` lineages are added to `name_regs_view`.

---

### MEDIUM Findings

---

#### [MEDIUM-01] `tools/seallink_verifier.py:400` (`_parse_service_host`): Valid Bare `host:port` `service_id` Unconditionally Rejected (`SL-IDEN-010`)

- **Exact Citations:**
  - `spec/SPEC-03-identity-and-custody.md:178` — permits `host[:<1..65535>]` or `https://host[:<1..65535>][/path]`
  - `tools/seallink_verifier.py:393,400,406-412` — docstring explicitly states `bare host[:port]`, but `L400` executes `elif "://" in service_id or any(ch in service_id for ch in "/?#\\@:"): return None`, unconditionally rejecting `":"` before `L406` ever parses the port!

- **Reproduction (`poc_07`):**
  `_parse_service_host('auth.example.com:8443') == None` and `_parse_service_host('localhost:8443', allow_http_localhost=True) == None` (both refuse `AUTH_CHALLENGE_INVALID`), whereas `_parse_service_host('https://auth.example.com:8443') == 'auth.example.com'`.

- **Minimal Surgical Fix:**
  Remove `":"` from the reject character set at `tools/seallink_verifier.py:400` (`"/?#\\@"` instead of `"/?#\\@:"`), letting `L406-412` enforce strict `host:port` (`1..65535`, no leading zero, single colon) uniformly for both bare and `https://` `service_id`s.

---

#### [MEDIUM-02] 3-Way Contradiction on `seallink-session-open/1` Journal Nonce Recording (`SL-GRNT-013`)

- **Exact Citations:**
  - `spec/SPEC-06-grants-and-delegation.md:179` — *"single-use `nonce` (`INVOKE_REPLAY`, persisted under `scope = "session"` with `invocation_id = SHA256(JCS(open.payload))`)"*
  - `schemas/invocation.schema.json:665` — `JournalEntry(kind="nonce").body.scope` enum is `["invocation", "auth", "assent", "owner-command", "session-open"]` (`"session"` fails Draft 2020-12 validation with `WIRE_MEMBER`!)
  - `tools/seallink_verifier.py:12189-12209` — writes NO `kind="nonce"` entry at all; embeds `"nonce": sp["nonce"]` directly inside the single atomic `kind="session-state"` entry (`schemas/invocation.schema.json:739`)

- **Reproduction (`poc_07`):**
  Validating the exact `JournalEntry(kind="nonce", body={"scope": "session", ...})` mandated by `SPEC-06:179` against `schemas/invocation.schema.json#/$defs/JournalEntry` fails with `WIRE_MEMBER`.

- **Minimal Surgical Fix:**
  Align `spec/SPEC-06-grants-and-delegation.md:179` with the single atomic `session-state` entry implemented in `seallink_verifier.py:12189-12209` (and `schemas/invocation.schema.json:739`), documenting that `seallink-session-open/1` persists its single-use `nonce` inside `JournalEntry(kind="session-state")` rather than a separate `kind="nonce"` entry (and either remove unused `"session-open"` from `schemas/invocation.schema.json:665` or document it explicitly as reserved for standalone session-open nonce logging).

---

#### [MEDIUM-03] `ipfs://` CIDv0 (`Qm...`) Contradiction Between `SPEC-01 §7` and Registry / Verifier (`SL-ARCH-010`)

- **Exact Citations:**
  - `spec/SPEC-01-wire-and-crypto.md:225` — *"ipfs://<cid> (valid CIDv0 `Qm...` or CIDv1 multibase)"*
  - `registry/locator-schemes.json:58` — *"IPFS CIDv1 content-addressed URI (ipfs://<cidv1>[/<path>]; forbids CIDv0 'Qm...', empty CID, or authority userinfo)."*
  - `tools/seallink_verifier.py:210` — enforces CIDv1 only (refuses `ipfs://Qm...` with `WIRE_STRING`)

- **Reproduction (`poc_07`):**
  `seallink_verifier._validate_locator_uri_step9b("ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG") == False`, while CIDv1 `ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi` returns `True`.

- **Minimal Surgical Fix:**
  Update `spec/SPEC-01-wire-and-crypto.md:225` to match the SSOT `registry/locator-schemes.json:58` (CIDv1 only; CIDv0 `Qm...` forbidden with `WIRE_STRING`).

---

#### [MEDIUM-04] `SPEC-03 §3.1:94-101` vs `tools/seallink_verifier.py:431-454` (`_statement_subject_scope_key`): Wrapper Mismatch & `root-cancel` `override_id` Collision

- **Exact Citations:**
  - `spec/SPEC-03-identity-and-custody.md:94-101` — defines bare per-kind hashes (`SHA256(JCS({...}))`) and specifies `"root-cancel" -> SHA256(JCS({"host_id": s.host_id, "override_id": s.override_id}))`
  - `tools/seallink_verifier.py:448-454` — groups `"root-cancel"` with `"root-rotate"` as `{"host_id": subj["host_id"]}` (dropping `override_id`) and hashes `{"scope": scope_obj, "statement_kind": skind}`

- **Root Cause & Impact:**
  1. Every statement kind produces a different `subject_scope_key` hash in `seallink_verifier.py` vs `SPEC-03 §3.1`.
  2. Dropping `override_id` on `root-cancel` causes cancellations of two distinct overrides on the same `host_id` to collide in the same monotonic `seq` bucket (unlike `SPEC-03:99`).

- **Reproduction (`poc_07`):**
  ```text
  [MEDIUM-04] _statement_subject_scope_key on distinct root-cancel override_ids:
              SPEC-03:99 override 11.. : 97c099ba1bb3fefb8aef9b006f352fba09d4f5b2701731193eee16f846300512
              SPEC-03:99 override 22.. : f141fa12c3300d3ab7127c5e60caf8ad4c60799cc660295ae75d821295ddb03a  (distinct)
              verifier.py:448-454 11.. : d8c194472c59e56eebbddc1470892b1b3f949224ba81d0a61fc79b7f675c62a6
              verifier.py:448-454 22.. : d8c194472c59e56eebbddc1470892b1b3f949224ba81d0a61fc79b7f675c62a6  (COLLIDES!)
  ```

- **Minimal Surgical Fix:**
  Separate `"root-cancel"` in `tools/seallink_verifier.py:448` to `{"host_id": subj["host_id"], "override_id": subj["override_id"]}`, and align the outer hash formula between `SPEC-03 §3.1:94-101` and `seallink_verifier.py:454` (either unwrap `scope_obj` in `seallink_verifier.py` since callers already key by `(issuer.name, issuer.registration, statement_kind, subject_scope_key)`, or document the `{"scope": ..., "statement_kind": ...}` wrapper explicitly in `SPEC-03 §3.1`).

---

#### [MEDIUM-05] False Assurances in CI & Release Mutation Audits (`.github/workflows/{ci,release}.yml`, `tools/mutation_audit.py`, `conformance/floor.json`)

- **Exact Citations:**
  - `.github/workflows/ci.yml:59,76` & `.github/workflows/release.yml:60,77`
  - `conformance/floor.json:25-39`
  - `tools/mutation_audit.py`

- **Root Cause & Empirical Evidence:**
  CI and Release workflows advertise a `"100% kill bar"` across `verifier`, `ref`, and `adapter`, creating a false assurance of exhaustive test coverage:
  1. **51.3% of all enumerated mutation sites (`--mode logic`, `and` ↔ `or`) are never run in CI or Release** (`2,576 / 5,025` sites: `1,961` in `seallink_verifier.py`, `419` in `seallink_ref.py`, `196` in `nc_rpc_adapter.py`). Running `--target adapter --mode logic` empirically yields **51 / 196 surviving mutants (74.0% killed; only 72 / 196 = 36.7% `semantic_fail`)** — including `nc_rpc_adapter.py:1795` (`b2_txd = collected_txs.get(b2_tid) or self._get_raw_tx(...)`, proving Step 4b cold discovery was never exercised when `b2_tid` wasn't already cached!) and `nc_rpc_adapter.py:611` (stale header detection). Spot-checking `verifier --mode logic --functions _parse_service_host,_rp_id_matches_service` yields **7 / 10 surviving mutants (30.0% killed)** — including `L400` (`MEDIUM-01`) and `L428` (`HIGH-02`) — and `ref --mode logic --functions _fido2_origin_matches_rp_id` yields `L1460` surviving.
  2. **CI omits `--strict-semantic`**, counting uncaught crashes (`RuntimeError`/`TypeError`) as "killed". On `adapter --mode refusal-return`, adding `--strict-semantic` drops the kill rate from **100.0% (12/12)** to **66.7% (8/12)**.
  3. **`nc_rpc_adapter.py`'s self-test never validates its synthetic fixtures against `schemas/*.schema.json`**, allowing Test 23 (`L2867`) to pass with a schema-invalid `delegate.ranges` fixture that completely masked `HIGH-01`.

- **Reproduction (`python3.11 audit-artifacts/draft17-cold-generalist/poc_08_mutation_audit_ci_blindspots.py`):**
  ```text
  Enumerated 5025 mutation sites [target=all, mode=all]:
    * tools/nc_rpc_adapter.py      | boundary: 56  | logic: 196  | refusal-return: 12
    * tools/seallink_ref.py        | boundary: 261 | logic: 419  | refusal-return: 272 | wrong-code: 152
    * tools/seallink_verifier.py   | boundary: 313 | logic: 1961 | refusal-return: 738 | wrong-code: 645
  => Untested logic sites: 2576/5025 (51.3%)

  Adapter refusal-return WITH --strict-semantic: 8/12 killed (66.7%) | semantic_fail=8, exception=4, not_killed=4
  Adapter logic mode (excluded from CI)        : 145/196 killed (74.0%) | semantic_fail=72, exception=73, not_killed=51
  ```

- **Minimal Surgical Fix:**
  Add `logic` mode (at least on `adapter` and security-critical verifier/ref functions, or tracked in `conformance/floor.json` with a monotonic floor) and `--strict-semantic` to `.github/workflows/ci.yml` and `.github/workflows/release.yml`; validate synthetic wire objects in `nc_rpc_adapter.py`'s self-test against `schemas/*.schema.json`.

---

#### [MEDIUM-06] `registry/key-roles.json:136` Omits `seallink-termination/1` for `moderator` Role

- **Exact Citations:**
  - `registry/key-roles.json:129-138` (`moderator.allowed_operations = ["seallink-verdict/1"]`)
  - `spec/SPEC-05-contracts-and-credentials.md:64` & `tools/seallink_verifier.py:9768` (authorize `contract.moderation.moderator_key` to sign `seallink-termination/1` on `termination_branch == "arbiter"`)

- **Reproduction (`poc_07`):** Verified `seallink-termination/1` is absent from `registry/key-roles.json` `moderator.allowed_operations`.

- **Minimal Surgical Fix:**
  Add `"seallink-termination/1"` to `moderator.allowed_operations` in `registry/key-roles.json:136` (or clarify `arbiter_signing_policy` vs `moderator_key` consistently across `SPEC-05:64` and `key-roles.json`).

---

### LOW Findings

---

#### [LOW-01] `vectors/RUNNERS.md:234-236` vs `tools/seallink_verifier.py:1553-1565` (`ChainView.apply_patch`)
- `RUNNERS.md:234-236` specifies recursive RFC 7396 JSON Merge Patch (including `null` deletion). `ChainView.apply_patch` only merges 2 levels deep for 5 hardcoded keys and does not delete keys when patched with `null` (reproduced in `poc_07`: patching `txs[txid]["outputs"]["0"]` wipes sibling output `"1"` and `"0".script_pubkey_hex`; patching `tip_hash: null` sets `None` instead of deleting the key).
- **Minimal Surgical Fix:** Replace `ChainView.apply_patch` with a 10-line recursive RFC 7396 helper matching `RUNNERS.md:234-236`.

#### [LOW-02] `tools/build_site.py:680` Omits `conformance/schemas/chainview.schema.json` From Archived Releases
- `conformance/schemas/chainview.schema.json:3` declares `"$id": "https://seallink.org/releases/v1.0.0-draft.17/conformance/schemas/chainview.schema.json"`, but `_extract_archived_release` (`build_site.py:680`) only extracts `("schemas", "registry", "vectors")`, causing archived release `$id` URLs for `chainview.schema.json` to 404.
- **Minimal Surgical Fix:** Include `"conformance/schemas"` in `_extract_archived_release` in `tools/build_site.py:680`.

#### [LOW-03] `profiles/PROFILE-mail-v1.md:107` Stale Pipeline Step Reference (`Step 11a` -> `Step 5.5`)
- References removed `Step 11a` of `SPEC-06 §4` (recipient authentication was moved to `Step 5.5`).
- **Minimal Surgical Fix:** Change `Step 11a` to `Step 5.5` at `profiles/PROFILE-mail-v1.md:107`.

#### [LOW-04] `spec/SPEC-01-wire-and-crypto.md:223` vs `tools/seallink_verifier.py:1905-1912, 2020-2027` (`guardian-roster` Wire-Stage Placement Drift)
- `SPEC-01 §7:223` explicitly lists `guardian-roster` consistency as deferred to domain verifiers (`ORIGIN_UNVERIFIED`), whereas `seallink_verifier.py` enforces `check_guardian_policy_integers` at Step 9b.1 (`WIRE_INTEGER`) and `check_guardian_policy_consistency` at Step 10 (`ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`). *(Minor companion notes: `SPEC-03 §3.1:95` mentions "(omitting `endpoint` if absent)" on `transport-binding` while `schemas/manifest.schema.json:343` makes `endpoint` required; `seallink_verifier.py:13384-13401` omits the `elif h_nrec.get("_voluntary_rebinds"):` fallback present at `L11242`/`L12554`/`L13197`, though genuine origin-bound names always carry `_historical_origin_id` from `link.origin`.)*
- **Minimal Surgical Fix:** Update `SPEC-01:217-223,237-238` to list `seallink-origin/1` `guardian_policy` and `seallink-guardian-roster/1` integer checks under Step 9b.1 (`WIRE_INTEGER`) and structural consistency under Step 10.

---

## 5. Clean / Verified Domains

The following protocol domains and reference subsystems were thoroughly audited across prose, JSON Schemas, registries, reference code (`seallink_ref.py`, `seallink_verifier.py`, `nc_rpc_adapter.py`), and regtest tooling, and verified **sound with zero confirmed defects**:

1. **Wire Canonicalization & Cryptography (`SPEC-01`):** Restricted RFC 8785 JCS (UTF-16 key ordering, depth-16 bound, strict whole-tree error precedence `WIRE_SIZE -> WIRE_UTF8 -> WIRE_JSON -> WIRE_CANONICAL -> WIRE_INTEGER -> WIRE_STRING`, `x-seallink-allow-lf` path isolation); BIP-340 Schnorr; NIST P-256 low-S enforcement; cofactorless RFC 8032 Ed25519 small-order rejection; X25519 bit-255/low-order rejection; 103-byte `SSHSIG` (`PROTOCOL.sshsig`); deterministic RFC 8949 CBOR depth `<= 16` + duplicate key rejection; strict I-JSON `clientDataJSON` parser; universal `signatures.policy` binding (`SL-WIRE-013`).
2. **Namecoin Prefix Scripts, `ScriptPolicy` & Witness Profile `W` (`SPEC-02`):** Exact `OP_NAME_NEW` / `OP_NAME_FIRSTUPDATE` / `OP_NAME_UPDATE` parsing; BIP-68 `CScriptNum` CSV (`<= 65535`); canonical pair ordering and x-coordinate disjointness across `ScriptPolicy` / `BranchKeySpec`; `P2WSH` branch compilation and round-trip parsing (`parse_p2wsh_multisig_script`); prevout-bound Witness Profile `W` (`HASH160`/`SHA256`, BIP-66 DER, `SIGHASH_ALL`); `SLNK` `OP_RETURN` framing (`0x01`–`0x14`, forward-only `0x15..0x1f`, advisory `0x20..0x2f`, ignored `SLSC`); Namecoin `nc28.0` AuxPoW (`!parentBlock.IsAuxpow()`, `GetExpectedIndex`, archival `H - 2017` retarget math, `MTP(min(11, h))`).
3. **Origin, Guardianship, Emancipation & Recovery Automaton (`SPEC-04`):** `status_seal`, `binding_seal`, `recovery_seal`, and `roster_seal` (`0x0f`, `retain_active`/`retain_vacant` forbidden on key rotation) state machines; 4-state ward admission & unified authenticated emancipation (strict post-trigger promotion timing, x-coordinate disjointness against guardian keys, non-retroactive `0x10` lockout, sticky State-4 autonomy); deterministic 5-subphase (`1 -> 2 -> 3 -> 4 -> 4b`) `0x0c`/`0x13`/`0x10` automaton (`MAX_AUTOMATON_STEPS = 1024`, zero split-brain on withheld `B_2` JSON, `first_error_height` lineage isolation). *(Note: only the observer RPC swallowing / single-pass discovery in `nc_rpc_adapter.py` failed — `HIGH-04` — while the verifier automaton itself is sound.)*
4. **Contracts, Credentials, `0x14` Transparency/Denial Logs & Fraud Proofs (`SPEC-05`):** N-party BIP-340 salted contracts, framework nesting, confirmed contract-seal termination with arbiter separation; `eternal` / `revocable` / `log_tracked` credentials, notary acts, and releases; `0x14` single-use-seal UTXO chain walk, handover `predecessor_chain` (`<= 64`, newest-first), Fixed-Depth-256 SMT (`SMT_EMPTY_ROOT`), and 3-mode seal-chain-authenticated `seallink-log-fraud/1` (including queued role-rotation `[h_a, h_intro]` / `[h_a, h_b]` verification; a preliminary `AssertionError` hypothesis on `seq == 1` sponsor-registered issuers was rigorously checked and **disproved** because `_auth_cp` enforces `require_writer=True` prior to `L8373`).
5. **Two-Phase Execution, Single-Use Attribution, Bearer Sessions, Migration & Federation (`SPEC-06`, `SPEC-07`):** Two-phase `admit_and_reserve()` + `commit_result()` 1-to-1 reservation reconciliation, crash-in-effect-window `UNCERTAIN` recovery, and witness-verified restart reconstruction; acyclic `0x11` single-use seal consumption and foreign-spend anti-DoS; `FencedJournal` CAS writer fencing (`JOURNAL_FENCED` / `JOURNAL_LOST`) and `(network, genesis)` partition isolation; bearer session live re-verification and `own`/`row`/`session` quota debiting; `service-migration` (`migration-accept`/`migration-fence`) and `federated-screening` Contour A isolation.
6. **Live Regtest Harness (`conformance/traces-regtest/run_traces_regtest.py`):** 2-node `nc28.0` topology (`Node A` wallet/miner vs `Node B` cold `rpcwhitelist` read-only observer), `P2A` (`51024e73`, 240 sat) empirical relay evidence, and SHA-256 evidence manifest integrity.

---

## 6. Minimal Pre-`v1.0.0-rc1` Freeze Checklist

Complete these exact surgical items before tagging `v1.0.0-rc1`:

1. **[BLOCKER-01]** Lock `FencedJournal` `c(0) = H_tag("seallink-journal/1", journal_id_32B || genesis_32B || UTF8(network))` in `spec/SPEC-06-grants-and-delegation.md:199` and `vectors/RUNNERS.md:70,210` (matching `tools/seallink_ref.py:171` and all golden vectors).
2. **[BLOCKER-02]** Replace `object_id(payload)` / `checkpoint_object_ids[]` with `checkpoint_state_id(payload)` in `spec/SPEC-00-architecture.md:100`, `registry/object-types.json:397`, and `vectors/RUNNERS.md:172,209`.
3. **[BLOCKER-03]** Update `profiles/PROFILE-artifact-v1.md:57,62,65` (and `vectors/RUNNERS.md:175`) to permit pre-registration Page-1 header-only bridging (`expected_cursor == null`, `updates: []`, `has_more: true`, `next_header_checkpoint` required, `next_cursor` omitted), add the non-schema guard in `seallink_verifier.py:9516`, and add a Page-1 bridging vector.
4. **[HIGH-01]** Fix `tools/nc_rpc_adapter.py:284-295` (`delegate.groups[*].ranges`) and `L399-417` (1-based `ordinal`), and replace Test 23 (`L2867-2884`) with a schema-valid delegated grant + end-to-end stop-coin revocation test.
5. **[HIGH-02]** Add `rp_id != "localhost"` guard on suffix matching in `tools/seallink_ref.py:1480` and `tools/seallink_verifier.py:428,3646,3823`, plus negative vectors for `https://evil.localhost`.
6. **[HIGH-03]** Add `delegate.pools[]` to `spec/SPEC-01-wire-and-crypto.md:233` (`WIRE_CONSTRAINT`) and update `spec/SPEC-06-grants-and-delegation.md:105,157`.
7. **[HIGH-04]** Fail closed on non-`-5` RPC errors in `tools/nc_rpc_adapter.py:789` (`node_reachable = False`) and convert Step 4b (`L1780-1818`) into a bounded fixed-point loop for multi-hop `0x13` discovery.
8. **[MEDIUM-01..06 & LOW-01..04]** Fix `_parse_service_host` (`L400`), `SPEC-06:179` session nonce prose, `SPEC-01:225` `ipfs://` CIDv0 prose, `_statement_subject_scope_key` (`L448-454`), `registry/key-roles.json:136` (`moderator`), `ChainView.apply_patch` (`L1553-1565`), `build_site.py:680` (`conformance/schemas`), `PROFILE-mail-v1.md:107`, `SPEC-01:223`, and strengthen CI mutation coverage (`--strict-semantic` + `logic` mode + schema validation of adapter test fixtures).
