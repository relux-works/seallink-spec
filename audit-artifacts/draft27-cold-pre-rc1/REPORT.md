# SealLink `v1.0.0-draft.27` — Independent Cold-Start Pre-RC1 Audit Report

- **Audit Target:** Tag `v1.0.0-draft.27` (`git@github.com:relux-works/seallink-spec.git`)
- **Audit Date (UTC):** `2026-12-11`
- **Delivery Branch:** `audit/draft27-cold-pre-rc1-agy` *(appended `-agy` suffix because `audit/draft27-cold-pre-rc1` was already taken on `origin`; branched strictly from `v1.0.0-draft.27`, containing exclusively `audit-artifacts/draft27-cold-pre-rc1/REPORT.md`)*
- **Methodology:** Six-role independent cold-start audit from fresh Git clones with hash-pinned Python `3.11.18` and `3.12.16` virtual environments (`pip install --require-hashes -r tools/requirements-ci.txt`), including a strictly isolated blind clean-room 4,584-row conformance evaluator (`0` reads/imports of `tools/*.py`), independent normative/schema/ADR/link verification, independent 11-suite physical & journal coherence verification, full AST + portable `--vectors-only` honest mutation verification, end-to-end synthetic `v1.0.0-rc1 -> v1.0.0` promotion dry-run (`5/5` positive, `51/51` negative controls), and live immutable GitHub Release + `https://seallink.org/` supply-chain parity verification.

---

## Executive Verdict

> ### **VERDICT: `GO` — Declare Unit 1 Core (`v1.0.0-draft.27`) CLOSED and Open Unit 2 (`sl-pqc`)**
>
> - **Gate Rule (`0 BLOCKER / 0 CRITICAL / 0 HIGH`):** **PASSED** — **`0 BLOCKER` / `0 CRITICAL` / `0 HIGH` / `6 MEDIUM` / `21 LOW`** (deduplicated and independently cross-verified across all 5 specialist auditors).
> - **Blind Clean-Room Conformance Proof:** An independent 37,028-line Python implementation built strictly from the 41 normative files, 11 vector suites, `SHA256SUMS`, and `floor.json` (with **zero** reads or imports of `tools/*.py`) reproduced **4,584 / 4,584** rows (`779,690 B`) with **100% byte-for-byte identity** against `tools/speclint.py` across Python `3.11.18` and `3.12.16` (`PYTHONHASHSEED=1` and `42`, full and `--vectors-only`): `sha256 = 78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194`, and independently matched all **4 / 4** `CONFORMANCE.md §4.1` attestation digests bit-for-bit.
> - **Honest Mutation Proof:** Full AST mutation killed **6,347 / 6,347 (`100.0%`, `0` exc/tmo/surv)**; pure portable `--vectors-only` killed **`verifier` 4,048 / 4,764 (`84.97% >= 84.50%`, `0` exc, `0/4,764` split-vs-unified diffs)** and **`ref` 426 / 1,390 (`30.65% >= 29.80%`, `42` honestly non-killed exc)**.
> - **Promotion Gate & Live Supply-Chain Proof:** `verify_rc1_gate.py --self-test` passed on Python `3.11.18` and `3.12.16` (all `6/6` `D27-FIX-01` controls); synthetic `v1.0.0-rc1 -> v1.0.0` passed `5/5` positive controls and rejected `51/51` negative controls (`exit=1`) across all 11 groups `(a)`–`(k)`; GitHub Release `v1.0.0-draft.27` is live with `immutable: true` and 100% byte-identical `.md` (`1,845,140 B`), `.html` (`2,514,862 B`), and `17/17` live schemas on `https://seallink.org/` with `0` edge injection.
> - **Scope Boundary Reminder:** Declaring Unit 1 Core CLOSED at `v1.0.0-draft.27` opens Unit 2 (`sl-pqc`) while preserving `v1.0.0-rc1`'s mandatory dual-implementation (`Go + Rust`, `11/11` `dual-impl`) attestation gate (`CONFORMANCE.md §4`). The 6 `MEDIUM` and 21 `LOW` items below are non-blocking prose cross-reference lags, clean-room clarification points, and non-normative tooling polish items tracked for pre-RC1 hygiene.

---

## 1. Verified Git Target & Cryptographic Provenance

| Artifact | Expected | Independently Verified | Status |
|---|---|---|---|
| Annotated tag object (`refs/tags/v1.0.0-draft.27`) | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` | **PASS** |
| Dereferenced commit (`v1.0.0-draft.27^{commit}`) | `bff37882bcfdc0c13a3f72920d9c4699480a575b` | `bff37882bcfdc0c13a3f72920d9c4699480a575b` | **PASS** |
| Git root tree (`HEAD^{tree}`) | `d42d7b36c3cc271510377954d7864dadacdca163` | `d42d7b36c3cc271510377954d7864dadacdca163` | **PASS** |
| Tag SSH signature (`git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v v1.0.0-draft.27`) | Authorized maintainer in `ALLOWED_SIGNERS` | `Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs` (`exit=0`) | **PASS** |
| Hash-pinned Python venvs (`pip install --require-hashes -r tools/requirements-ci.txt`, 5 pkgs / 111 hashes) | Python 3.11 & 3.12+ | Python `3.11.18` & `3.12.16` (`attrs==24.2.0`, `jsonschema==4.23.0`, `jsonschema-specifications==2024.10.1`, `referencing==0.35.1`, `rpds-py==0.20.1`) | **PASS** |

---

## 2. Ranked Findings Table (Deduplicated & Independently Verified)

**Summary Count:** **`0 BLOCKER` / `0 CRITICAL` / `0 HIGH` / `6 MEDIUM` / `21 LOW`** (Total: `27` findings).  
Every finding below was independently verified directly against `v1.0.0-draft.27` (`bff37882`) before ranking.

### 2.1 `BLOCKER` / `CRITICAL` / `HIGH` Findings

| ID | Severity | Location | Finding |
|---|:-:|---|---|
| *(none)* | — | — | **0 BLOCKER, 0 CRITICAL, 0 HIGH findings.** |

### 2.2 `MEDIUM` Findings (`6` — Spec Cross-Reference Lag & Clean-Room Specification Clarity)

None of the 6 `MEDIUM` findings represent a protocol security flaw, schema bypass, or conformance divergence: in every case, the canonical normative specification, closed Draft 2020-12 schemas, 4,584 pinned conformance vectors, and reference verifier agree unambiguously. Each caused avoidable clean-room friction or an intra-normative summary lag and should be cleaned up prior to `v1.0.0-rc1`.

| ID | Severity | Location (`file:line`) | Independently Verified Description | Source |
|---|:-:|---|---|---|
| **AUD-M01** | **MEDIUM** | `spec/SPEC-02-ledger-and-names.md:138`; `profiles/PROFILE-artifact-v1.md:71`; *(non-normative)* `decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md:30` | **Stale `SL-IDEN-003` NIP-05 disjointness summary contradicting canonical `SPEC-03`:** Canonical `spec/SPEC-03-identity-and-custody.md:23,43` (`D26-FIX-04`) expanded `SL-IDEN-003` key-disjointness to the combined set of all `nostr` keys (`nostr.names.* ∪ nostr.relays` map keys), which both Tier-1 and Tier-2 reference verifiers (`tools/seallink_verifier.py:4114-4148,4689-4699`) and the `D26-FIX-04` conformance vectors enforce. However, cross-reference summaries in normative `SPEC-02:138` (`nostr/nostr.names._ strictly`), normative `PROFILE-artifact-v1:71` (`NIP-05 disjointness strictly on names._`), and non-normative `ADR-017:30` still state the pre-`draft.26` `names._`-only scope. | `cleanroom` (#2) + `normative-audit` (NA-L01) |
| **AUD-M02** | **MEDIUM** | `registry/constraints.json:36,44` | **`prefix`/`suffix` `narrowing_rule` pseudocode lags `D27-FORK-2` (`SBUG-001`) `arg_type == "string"` guard:** `spec/SPEC-01-wire-and-crypto.md:180-185`, `registry/actions.json` (`arg_types` on 7/7 actions), `schemas/runner-contract.schema.json` (`ActionProfileOverride.arg_types`), and `d27-sbug001-*` vectors normatively require `eq`/`in <= prefix`/`suffix` narrowing strictly when `arg_type == "string"`. While `registry/constraints.json:34,42` already lists `"arg_types": ["string"]`, the `narrowing_rule` strings at `L36` and `L44` omit an explicit `arg_type == 'string'` conjunct. | `cleanroom` (#3) + `normative-audit` (NA-L03) |
| **AUD-M03** | **MEDIUM** | `spec/SPEC-01-wire-and-crypto.md §4.1:72-125` vs `schemas/common.schema.json:648,655` | **Omitted WebAuthn byte ceilings in `SPEC-01 §4.1` prose:** `schemas/common.schema.json:648,655` enforces `clientDataJSON <= 2048 B` and `authenticatorData <= 1024 B`, and standalone low-level vector `d26-clientdata-over-2048b-refuse` (`vectors/wire-jcs-and-hashes.json:2166`) enforces the 2048 B cap directly inside `verify_webauthn_fido2` outside JSON Schema (`tools/seallink_ref.py:1765`), but `SPEC-01 §4.1` prose omits both numeric ceilings. | `cleanroom` (#5) |
| **AUD-M04** | **MEDIUM** | `schemas/invocation.schema.json:427-431`; `spec/SPEC-06-grants-and-delegation.md §2.2:70-73` | **Undocumented semantic `<= 2^53 - 1` cap on `BucketIdStr`:** `BucketIdStr` regex `^(term\|(blk\|sec):(0\|[1-9][0-9]{0,15}))$` syntactically permits 16-digit decimals exceeding `2^53 - 1` (`9007199254740991`), while `tools/seallink_verifier.py:1617-1621` enforces `int(...) <= 9007199254740991` (`WIRE_MEMBER`) without explicit statement in `SPEC-06 §2.2` or `SPEC-01 §7`. | `cleanroom` (#8) |
| **AUD-M05** | **MEDIUM** | `spec/SPEC-06-grants-and-delegation.md:211` vs `spec/SPEC-05-contracts-and-credentials.md §6:196` | **`log-head` `checkpoints_peaks == []` cold-start sentinel omitted from `SPEC-06 §6`:** `SPEC-06:211` states unconditionally that `log-head` enforces `rfc9162_bag_peaks(checkpoints_peaks) == checkpoints_root`, without cross-referencing the cold-start/jump `[]` sentinel (`popcount(max_seq - 1) > 1` and `checkpoints_root != EMPTY_CHECKPOINTS_ROOT`) documented in `SPEC-05 §6:196` (or live `append("log-head")` `WIRE_MEMBER` refusal). | `cleanroom` (#9) |
| **AUD-M06** | **MEDIUM** | `spec/SPEC-04-origin-and-guardianship.md §4:178, §5.1:193` | **Undocumented `block_times` fallbacks exercised by 7 legacy vectors:** Normative prose specifies deriving historical `eval_t` from `chain.block_times[str(at_height)]` and evaluating `block_times[h_rec + delay_blocks] >= T`, whereas 5 legacy `at_height` vectors and 2 legacy `0x0c` vectors omit `chain.block_times` and rely on fallback to live `cui`/`tip_mtp` (`tools/seallink_verifier.py:7214-7221`) and confirmed-tx `block_time`/`deadline_block_time` (`tools/seallink_verifier.py:7784-7795`). Live `nc_rpc_adapter.py` always populates `block_times`. | `cleanroom` (#12) |

### 2.3 `LOW` Findings (`21` — Editorial Typos, Non-Normative Tooling & Clean-Room Polish)

| ID | Severity | Location (`file:line`) | Independently Verified Description | Source |
|---|:-:|---|---|---|
| **AUD-L01** | **LOW** | `spec/SPEC-01-wire-and-crypto.md:246` | Parenthetical cites non-existent `schemas/migration.schema.json#/$defs/MigrationExportBundle`; actual definition is `schemas/invocation.schema.json#/$defs/MigrationExportBundle` (`L1071`, matching `registry/object-types.json:369`). Sole dangling inline schema citation across all 41 normative files (0 broken JSON `$ref`s). | `normative-audit` (NA-L02) + `cleanroom` (#1) |
| **AUD-L02** | **LOW** | `tools/speclint.py:2817` | Latent `NameError` typo in non-normative linter fallback path: `p_tx_m = txs_m.get(u_pi["txid"])` references undefined `txs_m` instead of local `txs` (AST-verified single `Load`, 0 `Store`s across all 3,437 lines). Unreachable on the 4,584-row corpus (`0` non-exempt name-update witness inputs omit inline `prevout_script_pubkey_hex`). | `vectors-coherence` (VC-L01) |
| **AUD-L03** | **LOW** | `decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md:32`; `decisions/README.md:7` | Stale informative counts in non-normative `decisions/`: `ADR-037:32` cites `78` Node B raw txs vs actual `82` (`sum(live_opreturn_action_counts) = 82` in `observed-traces.json`); `decisions/README.md:7` cites `25 draft iterations` while `L3` states `Baseline Specification: 1.0.0-draft.27`. | `normative-audit` (NA-L04) |
| **AUD-L04** | **LOW** | `tools/mutation_audit.py:1458-1474, 1717-1730` | `non_exec_vecs` runs only when `"ref"` is targeted, omitting `speclint.py:804-814`'s `Tier1Verifier.verify_wire_bytes()` checks on `wire-jcs-and-hashes.json` `negative_signaturesets` during `--target verifier --vectors-only`. Strictly conservative (can only slightly under-count portable kills, never over-count). | `mutation-audit` (MA-L01) |
| **AUD-L05** | **LOW** | `tools/mutation_audit.py:965-981, 1068-1070` | Non-normative AST mutation operator scope boundaries: `refusal-return` checks literal names `("ValueError", "PermissionError", "RuntimeError")`, omitting custom subclass `raise _JsonConstantError` (`seallink_ref.py:442`); `wrong-code` mutates code literals inside `ast.Return`/`ast.Raise` rather than keyword arguments (`unpinned_err=...`) or set appends (`errs.add(...)`). All 90/90 refusal codes remain covered by vectors. | `mutation-audit` (MA-L02) |
| **AUD-L06** | **LOW** | `tools/mutation_audit.py:83-87, 1771-1788`; `tools/build_security_suite.py:459,468,1479` | `build_security_suite.py` is in `HARNESS_FILES` and has 3 defensive type-narrowing assertions (`assert nrec is not None`, `assert st_o is not None`). Empirically verified `0 / 6,347` Full AST kills and `0 / 4,048` portable verifier kills triggered any `HARNESS_FILES` `AssertionError`. | `mutation-audit` (MA-L03) |
| **AUD-L07** | **LOW** | `spec/SPEC-04-origin-and-guardianship.md:38` vs `schemas/origin.schema.json:94` | `SPEC-04:38` groups `vacant_utxo` with `Seal` objects in prose, whereas `schemas/origin.schema.json:94` defines `vacant_utxo` strictly as `Outpoint` (`{txid, vout}`). | `cleanroom` (#4) |
| **AUD-L08** | **LOW** | `vectors/wire-jcs-and-hashes.json` (`journal_commit_vectors.steps[0].entry`) | Sample closure `JournalEntry` in hash-chain vector omits `body.observed_height`, which `schemas/invocation.schema.json#/$defs/JournalEntry` requires for live entries. | `cleanroom` (#6) |
| **AUD-L09** | **LOW** | `spec/SPEC-01-wire-and-crypto.md:237`; `registry/locator-schemes.json:64-65` | Prose/registry omit explicit RFC 3986 `pchar` character exclusions (e.g., `[`, `]`) on `ipfs://` path components enforced by `d17-mut-uri-ipfs-bad-path-char` (`WIRE_STRING`). | `cleanroom` (#7) |
| **AUD-L10** | **LOW** | `spec/SPEC-02-ledger-and-names.md §2.2:68, §6.1:302` | Prose maps `block_times` defects to "`CHAIN_OBSERVATION_VOID`/`CHAIN_CLOCK_ERROR`" and shallow seal depth to "`SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT`)" without disambiguating each sub-case inline (pinned by vectors). | `cleanroom` (#10) |
| **AUD-L11** | **LOW** | `vectors/security-conformance-01-wire-identity-origin.json` (`d19-mc3-em-state3-lockout-uncompilable-latest-owner`) | Negative fixture has non-monotonic `updates[]` heights (`updates[2]` at `749100`, `updates[3]` at `749099`); verified legitimately exempt (`allow_malformed_chain: true`, `expected: REFUSE / ORIGIN_BINDING_INVALID`). | `cleanroom` (#11) |
| **AUD-L12** | **LOW** | `spec/SPEC-04-origin-and-guardianship.md §3.4` | Omits explicit refusal-code split on `0x0f` roster defects (structural/issuer/delay -> `ORIGIN_STATUS_INCOMPLETE`, stranger sig -> `WIRE_SIGNATURE`, disposer rotation with `retain_*` -> `CHAIN_SCRIPT_UNSUPPORTED`, duplicate `retain_*` outpoints -> per-slot `contested_burned`). | `cleanroom` (#13) |
| **AUD-L13** | **LOW** | `spec/SPEC-03-identity-and-custody.md §5 Step (3):181` | Omits explicit note that `observation_bracket.consistent == false`, `rebracket_tip` `header_time`/`first_sight` (`CHAIN_OBSERVATION_VOID`), and `+600s` future bound (`CHAIN_CLOCK_ERROR`) also apply to provisional key-only `auth-challenge` (`d26m-s2-pac-*`). | `cleanroom` (#14) |
| **AUD-L14** | **LOW** | `spec/SPEC-05-contracts-and-credentials.md §2.2:43` | Omits Step (7) evaluation ordering for ward parties where anchored `0x01`/`0x02` Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`) precedes `verify_ward_approvals` quorum checks. | `cleanroom` (#15) |
| **AUD-L15** | **LOW** | `spec/SPEC-05-contracts-and-credentials.md §2.3` | Omits three `termination` edge details: `contract_id` mismatch -> `CONTRACT_ID_MISMATCH`; `spend_txid` on seal-less contract -> `CHAIN_FRAME_INVALID`; `arbiter` branch `D26-FORK-2` ward origin check precedes `allowed_arb_pols`. | `cleanroom` (#16) |
| **AUD-L16** | **LOW** | `spec/SPEC-05-contracts-and-credentials.md §6(1)-(2):169,184` | Omits explicit note that explicit `required_depth` overrides `operator_min_depth` on top-level checkpoint (rather than `max`) while cold predecessors still use `operator_min_depth`, and `CHAIN_DEPTH_INSUFFICIENT` on a cold predecessor collapses to `CHAIN_FRAME_INVALID`. | `cleanroom` (#17) |
| **AUD-L17** | **LOW** | `spec/SPEC-05-contracts-and-credentials.md §6(2):182, §6(4)` | Omits explicit note that inner `_auth_cp` `network`/`genesis` mismatch refuses `CHAIN_FRAME_INVALID` (not `CHAIN_MISMATCH`), and `§6(2)` implicitly caps permanent EOL checkpoint outputs to `len(vout) <= 3` (`vout ∈ {0, 1, 2}`). | `cleanroom` (#18) |
| **AUD-L18** | **LOW** | `spec/SPEC-06-grants-and-delegation.md §1.1, §4 Step 8` | Does not explicitly state that a grant bound to a contract carrying `window.not_after_unix` need not declare `grant.not_after_unix` itself; vector `d7-bnd-framework-exact-window-and-unix-admit` enforces `grant.not_after_unix <= contract.window.not_after_unix` only when present (while enforcing `now < contract.window.not_after_unix` directly). | `cleanroom` (#19) |
| **AUD-L19** | **LOW** | `profiles/PROFILE-mail-v1.md §4(2)`; `spec/SPEC-06-grants-and-delegation.md §1.3` | Does not state that missing holder manifest on a concrete-executor `mailbox:` target collapses `MANIFEST_UNAVAILABLE` -> `SERVICE_PROVIDER_UNBOUND` (`d8-g7-08-concrete-mail-missing-holder-manifest-refuse`), whereas `executor_ref` Step 10d propagates `MANIFEST_UNAVAILABLE`. | `cleanroom` (#20) |
| **AUD-L20** | **LOW** | `profiles/PROFILE-mail-v1.md §4.1` | Lists only `folder`, `sender_domain`, and `max_bytes` as checked against `actual_message_meta`, omitting that any other constrained argument (e.g., `message_id`) present in `actual_message_meta` must also satisfy `where[arg_name]` (`d17-mut-where-nonmailread-actual-meta-fail`). | `cleanroom` (#21) |
| **AUD-L21** | **LOW** | `spec/SPEC-07-services-and-portability.md §3` | Does not specify exact precedence between federation policy constraints (omitted `local_executor_*`, `external_mutation == false`, `trusted_peers`, `disclosure_fields`) vs grant-level checks and optional `trusted_peers` in Phase 2 `pii_disclosure`. | `cleanroom` (#22) |

---

## 3. Blind Clean-Room Reproduction Proof (`cleanroom` vs `speclint` & `verify_rc1_gate`)

### 3.1 Strict Isolation & Honesty Verification

The `cleanroom` specialist worked in an isolated clone checked out at `v1.0.0-draft.27` (`bff37882`) under a hash-pinned Python `3.12.16` venv with **zero** access to `tools/*.py`, `/home/agent/seallink-spec`, or swarm board messages prior to posting `[done]`. Independent lead-verifier inspection of the clean-room source tree confirmed:

- **Genuine from-scratch implementation:** **37,028 lines** across **16 independent Python modules** (`cr_crypto.py` 2,178 L, `cr_ledger.py` 1,608 L, `cr_wire.py` 2,852 L, `cr_chainview.py` 2,738 L, `cr_identity.py` 2,277 L, `cr_origin.py` 4,010 L, `cr_contracts.py` 2,133 L, `cr_creds.py` 904 L, `cr_logs.py` 4,388 L, `cr_grants.py` 3,949 L, `cr_journal.py` 1,826 L, `cr_artifact_spv.py` 1,950 L, `cr_modules.py` 3,443 L, `cr_direct_runner.py` 659 L, `eval_cleanroom.py` 1,808 L, `attestation_digests.py` 305 L).
- **Zero reference contamination:** `grep -rn 'tools/' cr_*.py eval_cleanroom.py attestation_digests.py` returned **0** imports/reads (sole match is a docstring comment `"without consulting any file under tools/."`).
- **Zero hardcoded vector IDs & zero verdict echoing:** `0` hardcoded vector IDs (`d10-..d27-`) anywhere in the evaluator; `0` reads of `expected_verdict`/`expected_refusal` inside any domain verifier module (comparison occurs strictly in the outer conformance harness after verdict computation).

### 3.2 Five-Way Byte-Identical Canonical Conformance NDJSON (`4,584` Rows)

Direct byte comparison (`cmp`) and SHA-256 verification confirmed **100% bit-for-bit identity** across the blind clean-room evaluator and all four reference `tools/speclint.py` runs across Python `3.11.18` and `3.12.16` with distinct `PYTHONHASHSEED` values:

| Source / Run | Python | `PYTHONHASHSEED` | Mode | Rows | Exact Bytes | NDJSON SHA-256 | Parity |
|---|---|---:|---|---:|---:|---|---|
| **Blind Clean-Room (`eval_cleanroom.py`)** | `3.12.16` | default | Blind from 41 normative files | **4,584** | **779,690** | `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | **EXACT** |
| `speclint.py --strict --require-jsonschema` | `3.11.18` | `1` | Full | **4,584** | **779,690** | `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | **EXACT** |
| `speclint.py --strict --require-jsonschema --vectors-only` | `3.11.18` | `42` | Vectors-only | **4,584** | **779,690** | `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | **EXACT** |
| `speclint.py --strict --require-jsonschema` | `3.12.16` | `1` | Full | **4,584** | **779,690** | `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | **EXACT** |
| `speclint.py --strict --require-jsonschema --vectors-only` | `3.12.16` | `42` | Vectors-only | **4,584** | **779,690** | `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | **EXACT** |

- **Per-suite breakdown (`11 / 11` suites matching `conformance/floor.json`, `0` mismatches, `0` schema errors, `0` contradictory `ok=true` rows):**
  - `constraints-and-schemas.json`: **133** (`PASS`: 21, `FAIL`: 15, `REFUSE`: 97)
  - `ledger-scripts-and-opreturn.json`: **109** (`PASS`: 80, `REFUSE`: 29)
  - `refusal-coverage-matrix.json`: **90** (`REFUSE`: 90 — `90/90` registered refusal codes executed)
  - `security-conformance-01-wire-identity-origin.json`: **1,516** (`ADMIT`: 216, `ADMIT_AUTONOMOUS`: 162, `ADMIT_WARD`: 94, `REFUSE`: 1,044)
  - `security-conformance-02-logs-contracts-spv.json`: **1,425** (`ADMIT`: 340, `REFUSE`: 1,085)
  - `security-conformance-03-grants-sessions-modules.json`: **1,067** (`ADMIT`: 326, `UNCERTAIN`: 1, `REFUSE`: 740)
  - `trace-01-mail-offline-revoke.json`: **4** (`ADMIT`: 1, `REFUSE`: 3)
  - `trace-02-guardian-succession-assent.json`: **8** (`ADMIT`: 2, `ADMIT_WARD`: 2, `REFUSE`: 4)
  - `trace-03-delegation-pool-single-use.json`: **9** (`ADMIT`: 2, `UNCERTAIN`: 1, `REFUSE`: 6)
  - `trace-04-agent-guardian-intake.json`: **4** (`ADMIT`: 1, `REFUSE`: 3)
  - `wire-jcs-and-hashes.json`: **219** (`PASS`: 76, `REFUSE`: 143)
  - **Total Verdict Distribution:** `REFUSE`: 3,244 | `ADMIT`: 888 | `PASS`: 177 | `ADMIT_AUTONOMOUS`: 162 | `ADMIT_WARD`: 96 | `FAIL`: 15 | `UNCERTAIN`: 2 (**Total = 4,584**).

### 3.3 Three-Way Cross-Verification of All 4 Attestation Digests (`CONFORMANCE.md §4 / §4.1`)

| Digest | Blind `cleanroom` (from §4.1 prose only) | Independent `normative-audit` (§4.1) | `tools/verify_rc1_gate.py` (`promotion-gate`) | Agreement |
|---|---|---|---|:-:|
| `normative_tree_sha256` | `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952` | `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952` | `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952` | **EXACT** |
| `normative_content_sha256` | `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b` | `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b` | `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b` | **EXACT** |
| `vectors_tree_sha256` | `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249` | `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249` | `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249` | **EXACT** |
| `live_traces_sha256` | `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` | `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` | `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` *(also == `conformance/traces-regtest/SHA256SUMS`)* | **EXACT** |

- **Worked Examples in `CONFORMANCE.md §4 / §4.1` (independently recomputed by BOTH `cleanroom` and `normative-audit`):**
  - Mini-golden (`L92-95`): `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` (**EXACT MATCH**).
  - `vectors/RUNNERS.md` line-1 heading (`L96-97`): `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2` (**EXACT MATCH**).
  - OpenSSH non-release verification golden (`L109-126`): payload SHA-256 `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6` + `ssh-keygen -Y verify -f signers -I example-go@test.invalid -n seallink-rc-attestation-v1 -s sig` exited `0` (`Good "seallink-rc-attestation-v1" signature`).

---

## 4. Empirical Verification Log — Normative Corpus, Schemas, Registry, ADRs & Links

1. **41-File Normative Manifest & Headers (`PASS`):**
   - Exact **41** regular (`100644`) ASCII-sorted files matching `CONFORMANCE.md §4.1` and `tools/verify_rc1_gate.py:PINNED_NORMATIVE_FILES` (`14` Markdown + `10` `registry/*.json` + `15` `schemas/*.schema.json` + `2` `conformance/schemas/*.schema.json`).
   - **41 / 41** version-stamped `1.0.0-draft.27` (`0` residual un-normalized release labels post-§4.1 normalization); **13 / 13** decided Markdown docs carry ``- **Status:** `decided` `` (`OPEN-QUESTIONS.md` carries `- **Purpose:** ...`).
   - Draft maturity headers: `spec/SPEC-00-architecture.md` = `` `prose` ``; all **10 / 10** `SPEC-01..07` + `PROFILE-{agent,artifact,mail}-v1.md` = `` `vectors` ``.
2. **`CONFORMANCE.md §4 / §4.1` CommonMark / GFM Rendering (`PASS`):**
   - Pure UTF-8, LF-only, verified via `markdown_it.MarkdownIt("commonmark").enable("table")` + CommonMark §6.1 inline code-span lexical check: tables (`L13-19`, `L28-34`), fenced code blocks (`L103-105`, `L111-113`, `L115-117`, `L119-126`), all 10 double-backtick inline spans (`L70/87/88/94/97`), and nested lists all render cleanly with zero raw-HTML swallowing.
3. **Closed Draft 2020-12 Schemas — `17 / 17` (`PASS`):**
   - **17 / 17** pass `jsonschema.Draft202012Validator.check_schema()`, exact `"$schema": "https://json-schema.org/draft/2020-12/schema"`, exact release-tagged `$id`, `0` deprecated keywords, `0` broken `$ref`s (`56` release `$ref` prefixes in `chainview.schema.json`, `17` in `independent-verification.schema.json`).
   - Every wire object schema enforces `additionalProperties: false` or Draft 2020-12 `unevaluatedProperties: false` (`4/4` `DeviceKey*` mixin composition sites closed via `unevaluatedProperties: false`; `Capability.extensions` enforces `{"not": {}}`; intentional open/typed exceptions in `name-value.schema.json` root and typed maps verified against normative rules).
   - **Targeted positive + negative tests (`25 / 25 PASS`):** `ActionProfileOverride.arg_types` (`7/7`), `MultiStepJournalStep.expect_root_log_id` (`9/9`), `journal_cas_fence` `anyOf` (`9/9`). Live validation of all `4,008 / 4,008` `SecurityCase` and `90 / 90` `MatrixCase` entries against `schemas/runner-contract.schema.json` produced `0` errors.
4. **Registry Coherence (`PASS`, `AUD-M02` noted):**
   - `registry/actions.json`: `7 / 7` actions / `33 / 33` arguments match `schemas/profile-{mail,agent}.schema.json`, `SPEC-01 §6.2`, and all `574` `seallink-invocation/1` payloads across all 11 suites 1-to-1 (sole non-matching arg is intentional negative test `closed-schema-unknown-profile-argument`).
   - All 10 registries consistent (`39` object types + `19` internal domains, `90` refusal codes, `20` OP_RETURN actions [`19` active + `0x06` reserved], `17` crypto algorithms, `7` allowed + `20` forbidden locator schemes, `25` key roles, `5` artifact schemes, `7` predicates).
5. **All `38` ADRs (`decisions/`):**
   - Exact count = **38** (`ADR-001`..`ADR-038` + `decisions/README.md`). `0` unknown `SL-*` rule IDs (across 123 unique rules), `0` unknown wire types, `0` unknown refusal codes. `36 / 38` completely clean; `ADR-017:30` stale `names._` scope recorded in `AUD-M01` and `ADR-037:32` / `decisions/README.md:7` stale counts recorded in `AUD-L03`.
6. **Unit-2 Leakage & Premature Go/Rust Parity Claims (`PASS` — `0` Violations):**
   - `sl-pqc`, `rolling_owner` / `rolling-owner`, and `unit-2` / `unit 2`: **0** hits repository-wide. Zero PQC tokens in any of the 17 schemas or `tools/seallink_{ref,verifier}.py` / `nc_rpc_adapter.py`. Only benign reserved-extension placeholders (`registry/crypto-algorithms.json` `"status": "reserved_optional_module"`, `SPEC-00/01` extension boundary) and non-normative roadmap/history notes exist.
   - `conformance/independent-verification.json` and `conformance/implementer-signers`: **properly absent**; `0` premature `dual-impl` headers; `README.md` / `CHANGELOG.md` explicitly frame `v1.0.0-draft.27` as `vectors` maturity prior to independent Go+Rust clean-room re-qualification.
7. **Link & Anchor Integrity Across All `75` `.md` Files (`PASS`):**
   - Exact `.md` count = **75** (`git ls-files '*.md'` == filesystem `rglob('*.md')` == `75`).
   - Audited via both `markdown_it` AST parser (**543** links: 536 local incl. 8 `#anchors`, 7 external) and lexical CommonMark scanner (**544** links: 537 local, 7 external) using GitHub-flavored `github-slugger` rules: **0 broken relative/local file links**, **0 broken `#heading-anchor` links**.

---

## 5. Empirical Verification Log — Speclint, 11-Suite Physical Coherence, Floor & Regtest Traces

### 5.1 Determinism & Reference / Adapter Self-Tests (Python `3.11.18` & `3.12.16`)

All 8 commands exited `0` with `0` errors:

```bash
PYTHONHASHSEED=1  venv311/bin/python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson py311_full.ndjson
PYTHONHASHSEED=42 venv311/bin/python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson py311_vo.ndjson
PYTHONHASHSEED=1  venv312/bin/python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson py312_full.ndjson
PYTHONHASHSEED=42 venv312/bin/python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson py312_vo.ndjson
venv311/bin/python -P -s tools/seallink_ref.py --self-test
venv312/bin/python -P -s tools/seallink_ref.py --self-test
venv311/bin/python -P -s tools/nc_rpc_adapter.py --self-test
venv312/bin/python -P -s tools/nc_rpc_adapter.py --self-test
```

- `speclint.py` (3.11 & 3.12 identical): `11 normative docs | 123 unique rule IDs | 39 object types | 90 refusal codes (90/90 executed) | 15 schemas (+2 conformance) | 11 vector suites (555 crypto/logic checks, 4125 live verifier checks, 10/10 verifier mutations killed [full], 25737 Draft 2020-12 schema checks) | NDJSON: 4584 rows (sha256=78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194) | PASS: 0 errors.`
- `seallink_ref.py --self-test` (3.11 & 3.12 identical): `PASS | clause_commit=b030a8a82ef79e9d6829f08c2e0bfc74db8b6c259a3b052988027ecc50ffd368`.
- `nc_rpc_adapter.py --self-test` (3.11 & 3.12 identical): `PASS (D18 + D19 + D20-DEC-4/5/8 + D20-FIX-09 #1..#9 + D21-FIX-08/13/27 + D22-FIX-03/06 + D23-FIX-02 + D25 + D26-W3)`.

### 5.2 Independent 11-Suite Physical & Journal Coherence Audit (Zero `speclint` Imports)

Independently audited **3,678** chain snapshots, **2,019** journal contexts, and **288** multi-step/journal/reorg cases across all 11 `vectors/*.json` files:

| Check / Invariant | Non-Exempt Violations | Exempt (`allow_malformed_chain: true`) | Status |
|---|---:|---:|:-:|
| **(1)** Empty `outputs: {}` + `opreturn_hex` / missing `value_sat: 0` output | **0** | 5 txs (3 negative `REFUSE` cases) + 1 conflict test | **PASS** |
| **(2)** Conflicting `opreturn_hex` / `opreturns[]` vs non-empty `outputs{}` | **0** | 1 tx (`d26-fix11-hs210-conflicting-outputs-and-opreturn-hex-refuse`) | **PASS** |
| **(3)** Unintended `root_recent_height` mismatches (`47 / 47` checked) | **0** | 0 | **PASS** |
| **(4)** Non-reconciling `settlements: []` (`11 / 11` checked) or general settlement mismatch | **0** | 0 | **PASS** |
| **(5)** Missing `spent_by_txid` reciprocal input / reverse input conflict | **0** | 1 (`d19-mc6-term-0x08-input-not-spending-seal-refuse`) / 407 double-spend tests | **PASS** |
| **(6)** Cached `log-head` active-chain height/hash conflict (`274 / 274` checked; all 16 diffs are orphaned/reorged block hashes) | **0** | 0 | **PASS** |
| Positive (`ADMIT*`) or `UNCERTAIN` rows with `allow_malformed_chain: true` | **0** | `76 / 76` total verified strictly `REFUSE` (`75` security + `1` matrix `CHAIN_OBSERVATION_VOID`) | **PASS** |
| BIP-113 MTP(11) plateaus (`10`-block & `6`-block) | **0** | **0** | **PASS** |
| Global `ChainView` coherence (MTP realizability, monotonicity, brackets, double-spends, cycles, temporal prevouts, name history) | **0** | All strictly negative `allow_malformed_chain: true` fixtures | **PASS** |

- **Security Shard Sizes (Ceiling: `<= 55.00 MiB` / `57,671,680 B`):**
  - `vectors/security-conformance-01-wire-identity-origin.json`: **`42,478,688 B` (`40.51 MiB`)** — **PASS**
  - `vectors/security-conformance-02-logs-contracts-spv.json`: **`50,498,614 B` (`48.16 MiB`)** — **PASS**
  - `vectors/security-conformance-03-grants-sessions-modules.json`: **`41,266,251 B` (`39.35 MiB`)** — **PASS**

### 5.3 `conformance/floor.json` Monotonicity & Fail-Closed Rejection Matrix

- **Monotonicity (`v1.0.0-draft.26` -> `v1.0.0-draft.27`):** All 11 `required_vector_suites` identical; across **35** numeric thresholds: **12 strictly increased, 23 equal, 0 decreased** (`min_security_cases` `3,998 -> 4,008`, `min_security_refuse_cases` `2,865 -> 2,869`, `min_vector_checks` `553 -> 555`, `min_exec_checks` `4,115 -> 4,125`, `min_schema_checks` `25,582 -> 25,737`, `mutation_min_sites.ref.refusal-return` `568 -> 570`, `verifier.{refusal-return,wrong-code,logic}` `+1` each, `vectors_only.ref.{all,boundary,refusal-return}` `+0.3/+0.3/+0.2%`).
- **Fail-Closed Rejection Matrix (tested in ephemeral temp copies; zero clean-repo edits):**

| Negative / Control Case | `tools/speclint.py --vectors-only` (3.12) | `tools/mutation_audit.py --list-sites` (3.11 & 3.12) | Exact Rejection Diagnostic |
|---|---:|---:|---|
| Unmutated `floor.json` (positive control) | `rc=0` PASS | `rc=0` PASS | `PASS: 0 errors.` / `Enumerated 6347 mutation sites` |
| **(a)** Duplicate top-level key (`min_schemas`) | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: invalid JSON (duplicate JSON key 'min_schemas')` |
| **(a)** Duplicate nested key (`refusal-return` / `vectors_only.verifier.all`) | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: invalid JSON (duplicate JSON key '...')` |
| **(b)** Unknown top-level key | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: unknown top-level keys [...]` |
| **(c)** Unknown nested key in `mutation_min_sites` (`target` & `op`) | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: unknown mutation_min_sites ...` |
| **(c)** Unknown nested key in `mutation_min_kill_pct` (`bucket`, `target`, `mode`) | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: unknown mutation_min_kill_pct ...` |
| **(d)** Top-level empty list `[]` | `rc=1` REJECT | `rc=1` REJECT | `conformance/floor.json: top-level must be a JSON object` |
| **(d)** Empty list `[]` for `required_vector_suites` / `mutation_min_sites` / `mutation_min_kill_pct` | `rc=1` REJECT | `rc=1` REJECT | `must be a non-empty list of strings` / `missing or non-object '...'` |
| Additional controls (`mutation_audit.py`): missing keys/file, bool-as-int, `>100%`, violated site floor, `--vectors-only --target adapter`, vacuous `0/0` | — | `rc=1` REJECT (all) | Exact fail-closed diagnostics verified (`17/17` on 3.12, `13/13` on 3.11) |

### 5.4 Regtest Traces & `conformance/p2a-regtest/` Verification

- **`conformance/traces-regtest/run_traces_regtest.py --self-check`:** `PASS` (`rc=0`) on BOTH Python `3.11.18` and `3.12.16`.
- **`sha256sum -c conformance/traces-regtest/SHA256SUMS`:** **2 / 2 OK** (`observed-traces.json` = `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc`; `trace-07-tier2-spv-fixture.json` = `7481930ad659070eef358e23dbbe6db69f7c0d66cc2473db285fe18d3dd827b9`, `48,627 B`).
- **Dual `21 / 21` artifact hashes:** `artifact_sha256` (`21/21` raw match) and `artifact_content_sha256` (`21/21` release-label-normalized match via `verify_rc1_gate.normalize_normative_file`).
- **`19 / 19` raw-tx `SLNK` `OP_RETURN` provenance:** All 19 non-reserved actions (`0x01..0x05, 0x07..0x14`) independently decoded from raw hex with recomputed `txid = sha256d(non_witness)[::-1]`, `value_sat == 0`, confirmed on Namecoin Core `280000` (`/Satoshi:28.0.0/`).
- **Persisted `op_nop_raw_tx_hex`:** `478 B`, recomputed `txid = d02ce7f7aa155a4251ba0f29d06ed27f6899a2bd3b5172e4463dc95014cbb619`, `OP_NAME_UPDATE` (`0x53`) for `id/t9-cnamescript` with raw `OP_NOP` (`0x61`) separator before native P2WPKH `0014e0be5aa1ce2d5718f2edf068a511c54c79e095b6`, `verdict = ADMIT`, `testmempoolaccept_allowed = true`.
- **`final_tip_height`:** **`1375`** (`initial_tip_height = 175`, `spec_version = "1.0.0-draft.27"`).
- **`conformance/p2a-regtest/`:** Untouched since `v1.0.0-draft.2` (`commit 4ff84e225a03c2b82c507de822f473dfb379c1eb`, `0`-byte diff `draft.2..draft.27`); exact git tree hash **`2e513a722d7f0cd900a13aece0f31289349f2a5b`**; `sha256sum -c SHA256SUMS` **3 / 3 OK**.

---

## 6. Empirical Verification Log — Honest Mutation Audit (`Full AST` & Portable `--vectors-only`)

### 6.1 Mutation Honesty Audit (`PASS`)

Direct audit of `tools/mutation_audit.py` (2,280 L) and `.github/workflows/{ci,release}.yml` confirmed:
- Unmodified baseline + per-unit worker baseline checks abort immediately on harness misconfiguration (`L1237-1273, L1530-1577`).
- Under `--strict-semantic`, ONLY `"semantic_fail"` counts as killed (`L1979`); runtime exceptions and timeouts **never** count as kills (empirically confirmed when host OOM `SIGKILL` `status 9` during an extra 12-worker run classified all 24 killed children as `"exception"` and failed closed with `exit=1`).
- Zero `self_test()` / Python meta-mutation leakage under `--vectors-only`; `SKIP_FUNCTIONS` covers strictly `self_test`/`_self_test_impl` + 3 test-only ChainView builders with `0` live callers; `EC_IDENTITY_FUNCS` covers strictly elliptic-curve point at infinity $\mathcal{O}$.
- Zero fake harness `AssertionError` kills across all **6,347** Full AST results and all **4,764** portable `verifier` results (`0` kills from `HARNESS_FILES`).

### 6.2 Full AST Mutation Audit — **`6,347 / 6,347 (100.0%, 0 exc/tmo/surv)`**

- **Command:** `venv312/bin/python -I tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers 12 --json-out full-all.json`
- **Runtime & Exit:** `4,461.7s` (12 workers), `exit=0`.

| Target File | `refusal-return` | `wrong-code` | `boundary` | `logic` | Total Killed / Sites | Exc / Tmo / Surv | Kill % | Status |
|---|---:|---:|---:|---:|---:|---|---:|:-:|
| `tools/seallink_verifier.py` | `1,735 / 1,735` | `1,076 / 1,076` | `575 / 575` | `1,378 / 1,378` | **`4,764 / 4,764`** | `0 / 0 / 0` | **100.00%** | **PASS** |
| `tools/seallink_ref.py` | `570 / 570` | `194 / 194` | `353 / 353` | `273 / 273` | **`1,390 / 1,390`** | `0 / 0 / 0` | **100.00%** | **PASS** |
| `tools/nc_rpc_adapter.py` | `39 / 39` | — | `71 / 71` | `83 / 83` | **`193 / 193`** | `0 / 0 / 0` | **100.00%** | **PASS** |
| **GRAND TOTAL** | **`2,344 / 2,344`** | **`1,270 / 1,270`** | **`999 / 999`** | **`1,734 / 1,734`** | **`6,347 / 6,347`** | **`0 / 0 / 0`** | **100.00%** | **PASS** |

### 6.3 Pure Portable `--vectors-only` Mutation Audit (Split CI vs Unified `--mode all`)

| Target & Mode | Split CI Killed / Total (%) | Split Exc / Tmo / Surv | Unified `--mode all` Killed / Total (%) | Unified Exc / Tmo / Surv | `floor.json` Floor | Site-by-Site Diff | Status |
|---|---:|---|---:|---|---:|---:|:-:|
| `verifier / refusal-return` | `1,391 / 1,735` (`80.17%`) | `0 / 0 / 344` | `1,391 / 1,735` (`80.17%`) | `0 / 0 / 344` | `79.60%` | `0` | **PASS** |
| `verifier / wrong-code` | `963 / 1,076` (`89.50%`) | `0 / 0 / 113` | `963 / 1,076` (`89.50%`) | `0 / 0 / 113` | `88.90%` | `0` | **PASS** |
| `verifier / boundary` | `517 / 575` (`89.91%`) | `0 / 0 / 58` | `517 / 575` (`89.91%`) | `0 / 0 / 58` | `89.20%` | `0` | **PASS** |
| `verifier / logic` | `1,177 / 1,378` (`85.41%`) | `0 / 0 / 201` | `1,177 / 1,378` (`85.41%`) | `0 / 0 / 201` | `85.10%` | `0` | **PASS** |
| **`verifier` Aggregate (`all`)** | **`4,048 / 4,764` (`84.97%`)** | **`0 / 0 / 716`** | **`4,048 / 4,764` (`84.97%`)** *(710.0s, 10w)* | **`0 / 0 / 716`** | **`84.50%`** | **`0 / 4,764`** | **PASS** |
| `ref / refusal-return` | `154 / 570` (`27.02%`) | `20 / 0 / 396` | `154 / 570` (`27.02%`) | `20 / 0 / 396` | `26.20%` | `0 / 570` | **PASS** |
| `ref / wrong-code` | `47 / 194` (`24.23%`) | `0 / 0 / 147` | `47 / 194` (`24.23%`) | `0 / 0 / 147` | `23.50%` | `0 / 194` | **PASS** |
| `ref / boundary` | `113 / 353` (`32.01%`) *(w6)* | `14 / 0 / 226` | `113 / 353` (`32.01%`) | `14 / 0 / 226` | `31.30%` | `0 / 353` | **PASS** |
| `ref / logic` | *(CI runs `ref/all`)* | — | `112 / 273` (`41.03%`) | `8 / 0 / 153` | `40.00%` | — | **PASS** |
| **`ref` Aggregate (`all`)** | **`314 / 1,117` checked split** | — | **`426 / 1,390` (`30.65%`)** *(761.5s, 12w)* | **`42 / 0 / 922`** | **`29.80%`** | **`0 / 1,117`** | **PASS** |

- **Surviving-Mutant Audit:** All `716` surviving portable `verifier` mutants (`429` uncovered non-`jsonschema` fallback / API constructor / schema-shadowed inner guards + `287` covered defense-in-depth / internal fencepost / compound-invariant branches) and `964` non-killed `ref` mutants (`606` uncovered builder/encoder paths + `316` covered + `42` genuine runtime exceptions) are `100.0%` killed in Full AST and show **zero hidden critical protocol test gaps**.

---

## 7. Triple-Check `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run Proof

### 7.1 Hardened Gate Self-Test & Workflow Supply-Chain Audit

- **`tools/verify_rc1_gate.py --self-test` (`Python 3.11.18` & `3.12.16`):** Both exited **`0`** with identical full confirmation including all **`6 / 6` `D27-FIX-01`** speclint/replay/runtime controls (`L2149-2222` verified directly) and `41/11` pinned corpus.
- **`.github/workflows/{ci,release,deploy-site}.yml`:** All `5 / 5` unique external actions (`29 / 29` occurrences: `actions/checkout@3d3c42e5...` `v7.0.1`, `actions/setup-python@6d4fd22b...` `v7.1.0`, `actions/upload-artifact@cf430e03...` `v7.0.2`, `actions/download-artifact@9000827c...` `v8.0.2`, `cloudflare/wrangler-action@953926a2...` `v4.1.3`) verified exact upstream commit match and `runs.using = node24`. Verified `refs/tags/origin/*` shadow-tag guard, tag-immune `refs/seallink/trusted-main` (`--no-tags`), zero tag-code execution (`python3 -I` from `${RUNNER_TEMP}`), `tag_commit` TOCTOU pinning, `persist-credentials: false`, `--require-hashes`, and `environment: production` manual approval isolation (empirically witnessed live during Release run `48813133797`).

### 7.2 Synthetic Promotion Dry-Run — Positive Controls (`5 / 5 PASS`, `rc = 0`)

Executed in a fresh disposable bare remote + working clone branched from `v1.0.0-draft.27` (`bff37882`) using real ephemeral Ed25519 SSH signing keys:
- Maintainer (`ALLOWED_SIGNERS`, `namespaces="git"`): `ssh-ed25519 SHA256:KCkTVs8CPj9sGX22nxJdOCeCz18hVPJvr36XuotBSAo`
- Go implementer (`conformance/implementer-signers`, `namespaces="seallink-rc-attestation-v1"`): `ssh-ed25519 SHA256:2dqDm+xhBWtxqkX3DPd4+jmCWApCK/J882bjT2Iwi7c`
- Rust implementer (`conformance/implementer-signers`, `namespaces="seallink-rc-attestation-v1"`): `ssh-ed25519 SHA256:9vDtyOrMJpkn9GvCbOOz5VV5fCWdl5a9MRT1b6jtrSA`
- Synthetic `v1.0.0-rc1` (`1b17b48fc1be4ac63ede4a88035d27316c1f9100`, `11/11` `dual-impl`) -> `v1.0.0` (`617b1606a338906c71928e9f92cf006abbd1b86b`): distinct raw `normative_tree_sha256` (`c0371325...` -> `17c7d8fc...`), **100% preserved** `normative_content_sha256` (`06487fc2c8a7903e1506a1cead611cc6bc26de37bb15e21d25d3810af08deb39`), `vectors_tree_sha256` (`9a9ddc78...`), `live_traces_sha256` (`94844fc7...`), and 4,584-row NDJSON (`78f0418b...`).

| # | Positive Control | Exit | Result |
|---|---|---:|---|
| P1 | `verify_rc1_gate.py --tag v1.0.0-rc1` (`Python 3.11.18`) | `0` | `OK: Non-draft RC/Final gate passed for v1.0.0-rc1 (cases=4584, ndjson=78f0418ba5b0d1ef..., go=go-impl@dryrun.invalid, rust=rust-impl@dryrun.invalid)` |
| P2 | `verify_rc1_gate.py --tag v1.0.0-rc1` (`Python 3.12.16`) | `0` | Identical `OK` output (`cases=4584`, `11/11 dual-impl`, distinct Go+Rust SSHSIG verified) |
| P3 | `verify_rc1_gate.py --tag v1.0.0 --promoted-from <rc1-wt> --promoted-from-tag v1.0.0-rc1` (`Python 3.11.18`) | `0` | `OK: Non-draft RC/Final gate passed for v1.0.0 (cases=4584, ndjson=78f0418ba5b0d1ef..., normative_content=06487fc2c8a7903e...)` |
| P4 | `verify_rc1_gate.py --tag v1.0.0 --promoted-from <rc1-wt> --promoted-from-tag v1.0.0-rc1` (`Python 3.12.16`) | `0` | Identical `OK` output (full RC1 manifest re-verification + whole-tree allowlist pass) |
| P5 | `refs/seallink/trusted-main` immunity vs adversarial `refs/tags/origin/main` & `refs/tags/seallink/trusted-main` | `0` | Naive `origin/main` resolved to evil commit `90ff5206...`; `git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main` resolved strictly to true `main` `617b1606...` |

### 7.3 Synthetic Promotion Dry-Run — Negative Fail-Closed Controls (`51 / 51 REJECTED`, `rc = 1` across ALL 11 Groups `(a)`–`(k)`)

| Group | # | Negative Control | Exit | Exact Rejection Output (`stderr`) |
|---|---|---|---:|---|
| **(a)** | 1–2 | `D26-FORK-7`: `0/11` `dual-impl` on `v1.0.0` & `v1.0.0-rc1` | `1` | `ERROR: Non-draft tag '...' requires '- **Evidence / Maturity:** \`dual-impl\`' across all 11 decided SPEC/PROFILE docs (0/11 passed; D26-FORK-7 / M1)` |
| **(a)** | 3–4 | `D26-FORK-7`: `10/11` `dual-impl` (`SPEC-00=prose`; `PROFILE-mail-v1=vectors`) | `1` | `ERROR: Non-draft tag 'v1.0.0' requires ... (10/11 passed; D26-FORK-7 / M1): <file>: found '<prose\|vectors>' (expected 'dual-impl')` |
| **(b)** | 5–6 | `160000` gitlink entry in git index (`v1.0.0` & `v1.0.0-rc1`) | `1` | `ERROR: Git submodule/gitlink entry (mode 160000) forbidden in tag ...: vendor/evil-sub (D26-FIX-17 / F-20)` |
| **(c)** | 7–8 | `120000` symlink entry in git index (`v1.0.0` & `v1.0.0-rc1`) | `1` | `ERROR: Git symlink entry forbidden in tag ...: badlink` |
| **(d)** | 9 | `H-S5-10`: `conformance/schemas/chainview.schema.json` with `0` release `$ref` prefixes | `1` | `ERROR: Expected at least 1 release-tagged $ref prefix '"https://seallink.org/releases/v1.0.0-rc1/schemas/' in conformance/schemas/chainview.schema.json, found 0 (D26-FIX-17 / H-S5-10)` |
| **(e)** | 10 | `refs/tags/origin/main` shadow-tag workflow guard (`release.yml:26`, `deploy-site.yml:51`) | `1` | `ERROR: shadow tag under refs/tags/origin/* detected` |
| **(f)** | 11–13 | `ssh-rsa` key in `implementer-signers`, `ssh-rsa` SSHSIG in manifest, `ssh-rsa` in `ALLOWED_SIGNERS` | `1` | `ERROR: Forbidden or unsupported SSH (public )?key type...: 'ssh-rsa'` |
| **(g)** | 14–20 | Ed25519 mixed-order torsion `K+T2` (`ssh-ed25519` & `sk-ssh-ed25519` & crafted SSHSIG), order-2 `T2`, identity `O`, non-canonical `y>=p`, non-canonical `x==0, sign==1` | `1` | `ERROR: Ed25519 public key is not in the prime-order subgroup` / `Ed25519 identity point is forbidden` / `Non-canonical Ed25519 public key encoding (y >= p)` / `Invalid or non-canonical Ed25519 curve point` |
| **(h)** | 21–23 | `sk-ssh-ed25519@openssh.com` (shared Go/Rust & reusing `ALLOWED_SIGNERS`) + `sk-ecdsa-sha2-nistp256@openssh.com` (`BLK-4`) | `1` | `ERROR: Go and Rust implementer principals share an SSH public key (or sk- alias)` / `MUST NOT reuse any SSH key (or sk- key alias) from release ALLOWED_SIGNERS (D24-FIX-18 / BLK-4)` |
| **(i)** | 24–31 | `H-1` separator injection (`0x0b` VT, `0x0c` FF, `0x0d` CR, `0x1c` FS, `0x1d` GS, `0x1e` RS, `0x00` NUL, `0xc2 0xa0` NBSP — all 8 individually) | `1` | `ERROR: Forbidden byte 0x{0b,0c,0d,1c,1d,1e,00,c2} at byte offset 298 in conformance/implementer-signers (only 0x09, 0x0a, and printable ASCII 0x20..0x7e permitted; D24-FIX-18 / H-1)` |
| **(j)** | 32–43 | `BLK-7` 12 signer/SSHSIG/grammar controls: same principal, same key across distinct principals, `ALLOWED_SIGNERS` key reuse, untrusted key, empty `attestation_sig`, wrong SSHSIG namespace (`git`), wildcard `*`, `cert-authority`, comma-separated principals, 4/5-token trailing comment, 6-token quoted decoy | `1` | `ERROR: ... MUST use distinct principals` / `distinct cryptographic SSH public keys` / `not authorized for principal` / `'' is too short` / `PROTOCOL.sshsig namespace mismatch` / `wildcard/pattern character forbidden` / `cert-authority forbidden` / `Invalid principal` / `Non-canonical entry` |
| **(k)** | 44–51 | Whole-tree `--promoted-from` allowlist violations: modify `tools/speclint.py`, modify `conformance/floor.json`, modify prose in `GUIDE-01` (`L04`), add extra file, delete `SLIP-TEMPLATE.md`, chmod `100644->100755`, native `.so` under `tools/` (`H09`), omit `--promoted-from` on `v1.0.0` (`L23`) | `1` | `ERROR: Promotion whole-tree allowlist violated` / `Promotion diff detected outside exact Version header in guides/GUIDE-01-custody-and-signers.md (L04)` / `Promotion whole-tree file set mismatch` / `Promotion file mode changes forbidden` / `Forbidden binary/extension/bytecode file under tools/` / `Final semver tag 'v1.0.0' MUST provide --promoted-from` |

---

## 8. Live Supply-Chain & `https://seallink.org/` Parity Table

- **Live CI & Release Pipelines:** `CI` (`main` run `48813114646`, `success` `17:54:45Z`) and `Release` (`v1.0.0-draft.27` run `48813133797`, **`22 / 22` jobs `success`**, `18:33:57Z`; `Deploy seallink.org to Cloudflare Pages` paused at `status: waiting` for manual `environment: production` approval by `ivanopcode` — empirically confirming secret-isolation gate).
- **Immutable GitHub Release `v1.0.0-draft.27`:** Release ID `478651989`, `target_commitish = bff37882bcfdc0c13a3f72920d9c4699480a575b`, `published_at = 2026-12-11T18:16:24Z`, **`immutable: true`** (verified via unauthenticated public REST API, authenticated `gh api`, and GitHub Release HTML UI `Immutable` badge).

### 8.1 Release Asset Byte-Exact Parity (`v1.0.0-draft.27`)

| Asset | Exact Bytes | SHA-256 Digest | GH == Live `seallink.org` | Live `.sha256` Sidecar | GH == Local Cold Build | Edge Injection Markers |
|---|---:|---|:-:|:-:|:-:|:-:|
| `seallink-spec-v1.0.0-draft.27.md` | **`1,845,140`** | `a2f8bd668b296160966b884fe43bd29bd5b9a345c6afba803da5430738208986` | **100% Byte-Identical** | **Match** | **100% Byte-Identical** | **`0`** |
| `seallink-spec-v1.0.0-draft.27.html` | **`2,514,862`** | `8f33ec8dad0f58aa5add00e360c35f0d49931f4c02577dc16061ba1f2f0e0007` | **100% Byte-Identical** | **Match** | **100% Byte-Identical** | **`0`** |

*(Cloudflare Pages canonicalizes `.../seallink-spec-v1.0.0-draft.27.html` via `HTTP/2 308` to extensionless `.../seallink-spec-v1.0.0-draft.27` with `cache-control: public, max-age=31536000, immutable`, serving 100% byte-identical HTML and zero Cloudflare scripts/email-obfuscation/beacon injections.)*

### 8.2 Live `17 / 17` Schema Parity Under `https://seallink.org/releases/v1.0.0-draft.27/`

All **17 / 17** live schemas returned HTTP `200` (`content-type: application/schema+json; charset=utf-8`, `cache-control: public, max-age=31536000, immutable`) and matched commit `bff37882` **100% byte-for-byte**:

| Schema Path (under `/releases/v1.0.0-draft.27/`) | Bytes | SHA-256 (`Live == bff37882`) |
|---|---:|---|
| `schemas/card.schema.json` | 3,203 | `b67dade52e3072939ec26331c3b6a972e1ddaed13fe72b8d0f42d9480d9b1e62` |
| `schemas/common.schema.json` | 38,314 | `29d1e3cd958b447d07bb395ef192b970f4ed4ce6948473c3e28e7595449bcb7d` |
| `schemas/contract.schema.json` | 12,969 | `5f124e369222b4d26388be1013f440bcfda1777189c3d6c02aad0e6999b5c020` |
| `schemas/credential.schema.json` | 15,627 | `1b83126a533d3c23e11e7e5f18d93a598b6724653700cfac84b9e4aabaa89057` |
| `schemas/grant.schema.json` | 19,733 | `c187ff942be2faea7469fe9364b6f8652a9a56b01c56fe449b3f8310dca1911c` |
| `schemas/guardian.schema.json` | 17,457 | `94b600b5e0987ad47f469bd9bc2a05ef097dcee34fb6b7a6c0e9a5dc5ee33f49` |
| `schemas/invocation.schema.json` | 62,021 | `0b75cd9c90877ecb6d0425375a1ac5eb4806d0f57708c2c9546813cdcbf07b70` |
| `schemas/log.schema.json` | 34,396 | `830b9d986c6657fd2768e97f910b2972dfdbd8ba195aa040b748341794f801c9` |
| `schemas/manifest.schema.json` | 34,694 | `7aeded5a06c72056480992225e4a6b649f16932b05f8deb55886cdf024a65a9e` |
| `schemas/name-value.schema.json` | 4,183 | `711d14d6d6ae81b37b459baeaf88807efcde32e5e8f6227649aa35583305867e` |
| `schemas/origin.schema.json` | 8,150 | `77dfb5c2a13c518d6628e05aba5ec0b5867c854c318aac56afeb8f73f9e7be19` |
| `schemas/profile-agent.schema.json` | 7,325 | `d01aa9c62bbae6e113f31d0604bad2d66c2a78fe0cc8236ad010b7423822cf09` |
| `schemas/profile-artifact.schema.json` | 29,479 | `0b149993167849624f917f4999da329a3fba09c01c977b81a9866cc28cf27662` |
| `schemas/profile-mail.schema.json` | 4,706 | `24dfbfa200a8326dbd75f881e5f7550c9d95ef75e1346eddf5046f9b879605d5` |
| `schemas/runner-contract.schema.json` | 281,850 | `0eed9aa1f2b1ae3c4563b43e6fd6f44bd0d62e749069213eda92f41b249e697a` |
| `conformance/schemas/chainview.schema.json` | 19,856 | `07b08b0926b84939042aebab34518ee7ca875bdbf9472116be776ba721480ae0` |
| `conformance/schemas/independent-verification.schema.json` | 6,884 | `7ffc9716f6df99b64e4180c543e170c188c47e974a4d0e5f3fd8ca33bd718d8e` |

### 8.3 Historical Archive Parity (`draft.2`–`draft.26`) & 5-Client HTTP `200` Check

- **Historical Archives (`25 / 25` Drafts, `v1.0.0-draft.2`..`v1.0.0-draft.26`):** `25 / 25` live on `https://seallink.org/` (`index=200`, `.md=200`, `.html=200`, `schemas/common.schema.json=200`), `25 / 25` matching `.md.sha256` & `.html.sha256` sidecars, **100% byte-identical** against every published GitHub Release asset (`24 / 24` `.md`, `23 / 23` `.html`; `draft.2` has no GH `.html` asset and `draft.17` is a signed git tag without a GH release), `draft.21`..`draft.26` verified `immutable: true`, and **`0` edge injection markers** across all 25 drafts.
- **5-Client / User-Agent Verification (`10 / 10` HTTP `200`):**

| Client | User-Agent | `https://seallink.org/` | `https://seallink.org/releases/v1.0.0-draft.27/` |
|---|---|---|---|
| `curl` (binary) | `curl/8.18.0` | HTTP `200` (`43,442 B`) | HTTP `200` (`13,026 B`) |
| Chrome UA | `Mozilla/5.0 ... Chrome/131.0.0.0 Safari/537.36` | HTTP `200` (`43,442 B`) | HTTP `200` (`13,026 B`) |
| Python `requests` UA (`urllib`) | `python-requests/2.32.3` | HTTP `200` (`43,442 B`) | HTTP `200` (`13,026 B`) |
| Go `net/http` (real `HTTP/2.0`) | `Go-http-client/2.0` | HTTP `200` (`43,442 B`) | HTTP `200` (`13,026 B`) |
| `reqwest` UA | `reqwest/0.12.9` | HTTP `200` (`43,442 B`) | HTTP `200` (`13,026 B`) |

---

## 9. Closure Sign-Off

Under the `0 BLOCKER / 0 CRITICAL / 0 HIGH` release-readiness criterion, **`v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`) PASSES ALL EMPIRICAL GATES**:

- **`GO`** to declare **Unit 1 Core CLOSED** and open **Unit 2 (`sl-pqc`)**.
- Recommended non-blocking pre-RC1 hygiene before tagging `v1.0.0-rc1`: resolve `AUD-M01`..`AUD-M06` (normative prose cross-reference synchronization) and `AUD-L01`..`AUD-L02` (`SPEC-01:246` schema path typo and `tools/speclint.py:2817` `txs_m -> txs`).
