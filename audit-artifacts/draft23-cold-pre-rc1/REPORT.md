# Cold-Start Pre-`v1.0.0-rc1` Readiness Qualification Report — SealLink `v1.0.0-draft.23`

- **Audit Role:** Independent Cold-Start Protocol Standards Reviewer & Systems Auditor (zero prior context assumed)
- **Audit Date (UTC):** `2026-12-06`
- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.23` (annotated SSH-signed tag verified against `ALLOWED_SIGNERS`: `Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`)
- **Verified Git Objects:**
  - Tag object: `d750960bd4acf0d7b05a84d4cec09d95024faff6`
  - Commit SHA: `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`
  - Tree SHA: `5aa98fec19359ed4784e03819babb7cd29c42ca1`
- **Live Endpoints Audited:** `https://seallink.org/`, `https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.23`
- **Runtime Environment:** Fresh hash-pinned Python 3.12 virtualenv (`pip install --require-hashes -r tools/requirements-ci.txt` → `jsonschema==4.23.0`, `referencing==0.35.1`, `rpds-py==0.20.1`, `attrs==24.2.0`, `jsonschema-specifications==2024.10.1`), 12 CPU cores, Linux.

---

## Executive Verdict

> ### **VERDICT: `GO` for freezing `v1.0.0-rc1`**
>
> **Findings Summary:** `0 BLOCKER` · `0 HIGH` · `1 MEDIUM` · `2 LOW` · `OP-01` classified strictly as operational status.
>
> SealLink `v1.0.0-draft.23` (`945e99c2f0dc4c0b10bc331a743aeabff2cf267f`) satisfies every normative, cryptographic, schema, physical-coherence, mutation-resilience, promotion-gate, regtest-evidence, and live supply-chain qualification criterion required to freeze `v1.0.0-rc1` and begin blind dual-implementation Go + Rust qualification.
>
> **Pre-tag polish recommendation (non-blocking, 2 tiny doc edits foldable into the `v1.0.0-rc1` metadata bump):**
> 1. **`F-01` (`MEDIUM`, 4 chars in `CONFORMANCE.md:88`):** Add escaped backticks `` (`v<bare>`) `` -> `` (`<RELEASE_TAG>`) `` on the `vectors/RUNNERS.md` line-1 normalization rule so a blind clean-room implementer who follows `CONFORMANCE.md §4.1` literally cannot drop the backticks and diverge on `normative_content_sha256`.
> 2. **`F-02` (`LOW`, 1 clause in `vectors/RUNNERS.md:277`):** Remove the stale `"plus *_bad_sig cryptographic-equation negatives"` phrasing from `device_signature_algorithms` (those 8 negative cryptographic-equation vectors reside in `three_hashes_and_signatureset.negative_signaturesets`).

---

## Ranked Findings Table

| ID | Severity | Location | Finding & Empirical Impact | Recommended Action |
| --- | :-: | --- | --- | --- |
| **`F-01`** | **`MEDIUM`** | `CONFORMANCE.md:88` vs. `vectors/RUNNERS.md:1` & `tools/verify_rc1_gate.py:65` | **Missing backticks in `vectors/RUNNERS.md` line-1 normalization rule.** `CONFORMANCE.md §4.1` line 88 specifies replacing `(v<bare>)` -> `(<RELEASE_TAG>)` (without backticks) immediately next to `- **Version:** \`<bare>\`` -> `- **Version:** \`<RELEASE_VERSION>\`` (which explicitly escapes backticks). However, `vectors/RUNNERS.md:1` actually reads ``# SealLink Conformance Vector Runner Contract (`v1.0.0-draft.23`)`` (with backticks), and `tools/verify_rc1_gate.py:65` matches and preserves those backticks (`(`<RELEASE_TAG>`)`). During our blind clean-room computation before reading `tools/*.py`, a literal `(v<bare>)` match threw an `AssertionError`; replacing `` (`v<bare>`) `` with literal `(<RELEASE_TAG>)` (dropping backticks) yields `d2bb0a871c5af7515561039f5ff13f2fa4c1cd4802505f0f147a57a9ff3fead4`, whereas preserving backticks yields the gate's exact `normative_content_sha256` (`ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b`). Does not affect wire behavior or NDJSON, and any reader inspecting `vectors/RUNNERS.md:1` who substitutes only the inner `v<bare>` substring matches the gate, but clarifying the exact backticks eliminates blind-team hash friction. | Update `CONFORMANCE.md:88` to `` (`v<bare>`) `` -> `` (`<RELEASE_TAG>`) `` when bumping version labels for `v1.0.0-rc1`. |
| **`F-02`** | **`LOW`** | `vectors/RUNNERS.md:277` vs. `vectors/wire-jcs-and-hashes.json` | **Stale prose reference to `*_bad_sig` inside `device_signature_algorithms`.** `vectors/RUNNERS.md §5.1` line 277 states `device_signature_algorithms` contains `owner_command_*` *"plus `*_bad_sig` cryptographic-equation negatives refusing `WIRE_SIGNATURE`"*. In `vectors/wire-jcs-and-hashes.json` and the canonical NDJSON, `device_signature_algorithms` holds strictly the 5 positive entries (`owner_command_ed25519`, `owner_command_fido2_eddsa`, `owner_command_fido2_es256`, `owner_command_p256_low_s`, `owner_command_ssh_ed25519`, plus metadata `"rule"`), while all 8 bad-sig / high-S / wrong-namespace cryptographic-equation negatives (`sigset-tampered-sig`, `sigset-p256-high-s`, `sigset-ed25519-tampered-sig`, `sigset-p256-tampered-sig`, `sigset-ssh-ed25519-tampered-sig`, `sigset-ssh-ed25519-wrong-namespace`, `sigset-fido2-es256-tampered-sig`, `sigset-fido2-eddsa-tampered-sig`) live in `three_hashes_and_signatureset.negative_signaturesets` (18 total rows). Zero effect on clean-room NDJSON parity (`3,261` rows) because runners iterate actual JSON members. | Update `vectors/RUNNERS.md:277` to note `device_signature_algorithms` holds the 5 positive primitives and cross-reference `negative_signaturesets` for the bad-sig negatives. |
| **`F-03`** | **`LOW`** | `decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md` (`## Decision` item 3) | **Informative ADR verdict-count lag (`110` vs. `111`).** Non-normative `ADR-037` (timeline `draft.1 -> draft.22`) still cites `110` live cold-observed verdicts from `draft.21`/`draft.22`, whereas `draft.23` (`conformance/traces-regtest/README.md` and `observed-traces.json`) records **111** live cold-observed verdicts (+4 offline checks, 78 Node B raw txs, `final_tip_height = 1375`) following Trace 09 §9.6 (`d23_fix04_live_cnamescript_op_nop_only_standard`). Zero normative contradiction across any ADR *Decision* line. | Optional editorial refresh of `ADR-037` count to `111` (informative only). |

*Zero `BLOCKER` findings. Zero `HIGH` findings.*

---

## Scope 1 — End-to-End Clean-Room Implementability & 41-File Normative Coherence

### 1.1 Exact Pinned 41-File Corpus & Independent Clean-Room Digest Reproduction
Executed strictly from `CONFORMANCE.md §4.1` + `vectors/*.json` + `conformance/traces-regtest/SHA256SUMS` prior to reading `tools/verify_rc1_gate.py`, then cross-checked byte-for-byte against `tools/verify_rc1_gate.py`:

| Verification Item | Clean-Room Observed Digest / Result | `verify_rc1_gate.py` / Expected | Match |
| --- | --- | --- | :-: |
| Pinned normative corpus count & git mode | `41` regular non-symlink `100644` files (ASCII-sorted) | `41` (`PINNED_NORMATIVE_FILES`) | **PASS** |
| Pinned vector corpus count & git mode | `9` regular non-symlink `100644` files (ASCII-sorted) | `9` (`PINNED_VECTOR_SUITES`) | **PASS** |
| `CONFORMANCE.md §4.1` mini-golden (`a.md` + `b.json`, zero stray backslashes) | `667bcef1...` + `0895f8d5...` → `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` | `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` | **PASS** |
| `CONFORMANCE.md §4.1` OpenSSH attestation golden (`v0.0.0-example.1`) | Payload SHA-256 `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`; `ssh-keygen -Y verify` → `Good "seallink-rc-attestation-v1" signature ... SHA256:IWZiVf0dwnkNzlgDcWWGEN2jI3ftwvqJrnRuqarAHV0` | Exact golden | **PASS** |
| `normative_tree_sha256` (`v1.0.0-draft.23`) | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` | **PASS** |
| `normative_content_sha256` (`v1.0.0-draft.23`, preserving `RUNNERS.md:1` backticks; see `F-01`) | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` | **PASS** *(see `F-01`)* |
| `vectors_tree_sha256` (`v1.0.0-draft.23`) | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` | **PASS** |
| `live_traces_sha256` (from `conformance/traces-regtest/SHA256SUMS` & raw file) | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` | **PASS** |

### 1.2 Targeted Normative Coherence Checks
- **`SPEC-05:195(v)` RFC 9162 §2.1.4.2 Initializer:** Verified mathematically against RFC 9162 §2.1.4.2 for both power-of-two `m` (e.g., `m=1, 2, 4`: prepends `first_root` / initializes `fr = sr = first_root` and folds `proof[0..]`) and non-power-of-two `m` (e.g., `m=3, n=4`; `m=5, n=7`: requires `len(proof) >= 1`, initializes `fr = sr = proof[0]`, folds `proof[1..]` with `M(L, R) = H_tag("seallink-log-ckpt-node/1", L || R)`, requiring `sn == 0`, `fr == first_root`, `sr == second_root`). Exact match with all 16 `rfc9162_consistency_proofs` vectors.
- **`SPEC-00 §5.1(5)` vs. `CONFORMANCE.md §4` Promotion Parity:** Full semantic and procedural parity confirmed (updating strictly release-label metadata across the 41 normative files preserves `normative_content_sha256`, verbatim carry-over of all 9 `vectors/*.json` + `observed-traces.json` + `SHA256SUMS`, automatic `tools/verify_rc1_gate.py --promoted-from` enforcement, fresh final-tagged Go + Rust SSH attestations, any normative delta forces `v1.0.0-rc(N+1)`, non-normative editorial errata outside the 41 normative files and `vectors/` permitted only when all hashes and live regtest evidence remain byte-identical).
- **`OPEN-QUESTIONS.md:21` & Provisional Constants:** Line 21 mirrors `CONFORMANCE.md §4` / `§4.1` verbatim (41-file clean-room corpus + `vectors/*.json` + `SHA256SUMS`, Go + Rust 100% NDJSON parity, `verify_rc1_gate.py`, dual normative digests, `conformance/implementer-signers`, live 2-node `nc28.0` Traces 01–09). All numeric constants `OQ-010..OQ-015` are `decided` and locked; `OQ-005` is closed; `OQ-001..004, OQ-007` are `post-1.0`; `OQ-006` blocks `v1.0.0` (`chain-tested`), not `rc1`.
- **Closed Schema Closure (`additionalProperties: false`):**
  - `schemas/runner-contract.schema.json#/$defs/JournalSeed`: closed (`27` typed props, required `['journal_id']`)
  - `schemas/runner-contract.schema.json#/$defs/LogCtx`: closed (`22` typed props)
  - `schemas/runner-contract.schema.json#/$defs/MatrixCase`: closed (`7` props: `allow_malformed_chain`, `code`, `expected_refusal`, `inputs`, `module`, `rule`, `runner`)
  - `schemas/runner-contract.schema.json#/$defs/SecurityCase`: closed (`9` props: `allow_malformed_chain`, `expected_refusal`, `expected_verdict`, `id`, `inputs`, `module`, `note`, `rules`, `runner`)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot`: closed (`25` props, `17` required)
  - `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor`: closed (`11` required props including `custody_broken`, `tip_value_validated`, `entries_seen`, `writer_verified`)
  - `schemas/log.schema.json#/$defs/TrustedEpochAnchor`: closed (`17` props, `10` required, including `ancestor_log_ids`)
  - `conformance/schemas/independent-verification.schema.json#/$defs/IndependentVerificationManifest`: closed (`7` required props; empirically confirmed fail-closed on extra property `schema_version` during dry-run).
- **`vectors/RUNNERS.md §2–§7` Key Parity:** Programmatically parsed all `45` runners documented in `RUNNERS.md §4` (`15` Matrix + `43` Security, union `45`) and diffed against BOTH `schemas/runner-contract.schema.json` AND every actual input key across all `90` Matrix cases and `2,813` Security cases → **`0` undocumented keys, `0` extra keys, `0` required-key mismatches**. All `3,261` NDJSON rows conform to `CanonicalNdjsonRow` (`0` schema errors, `0` JCS errors, `0` ordering diffs vs. `RUNNERS.md §7.2`).
- **Negative Signature-Math & FIDO2 Challenge-Binding Coverage (`vectors/wire-jcs-and-hashes.json`):**
  - `three_hashes_and_signatureset.negative_signaturesets` (`18` vectors): covers tampered BIP-340 (`sigset-tampered-sig`), P-256 high-S (`sigset-p256-high-s`), tampered P-256 (`sigset-p256-tampered-sig`), Ed25519 small-order pubkey (`sigset-ed25519-small-order-pk`), tampered Ed25519 (`sigset-ed25519-tampered-sig`), tampered `ssh-ed25519` & wrong SSHSIG namespace (`sigset-ssh-ed25519-tampered-sig`, `sigset-ssh-ed25519-wrong-namespace`), and tampered FIDO2 (`sigset-fido2-es256-tampered-sig`, `sigset-fido2-eddsa-tampered-sig`).
  - `ed25519_speccheck` (`6` vectors) + `artifact_and_log_primitives.ed25519_mixed_order_R_reject`: covers identity/small-order `A` & `R`, mixed-order `R`, non-canonical `S >= L`, wrong message.
  - `fido2_wire_checks` (`30` vectors): covers `clientdata-wrong-challenge-refuse`, `authdata-wrong-rpid-hash-refuse`, `clientdata-wrong-type-refuse`, `clientdata-cross-origin-true-refuse`, `clientdata-top-origin-present-refuse`, `expected-hosts-port-mismatch-refuse`, `expected-hosts-explicit-port-admit`, deterministic CBOR depth 16/17 & non-canonical encodings, and I-JSON depth/BOM/duplicate/noncharacter/surrogate checks.
- **All 38 ADRs (`decisions/ADR-001..038` + `decisions/README.md`):** Read every `## Decision` section across all 38 ADRs plus `decisions/README.md` and ran automated cross-checks against all `90` refusal codes, `39` object types, `17` schemas, `41` normative files, and wire sizes/bounds → **`0` contradicting normative *Decision* lines** (minor informative lag in `ADR-037` noted as `F-03`).
- **Repository-Wide Local Link & Anchor Audit:** Checked all `75` tracked `.md` files (`418` local file and `#heading` anchor links, excluding code spans/fences), explicitly including `guides/GUIDE-01-custody-and-signers.md:40` (`../decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md#consequences-and-trade-offs`) → **`0` broken file links, `0` broken anchor links**.

---

## Scope 2 — Independent Local Execution, Global `ChainView` Physical Coherence & Honest Mutation Audit

### 2.1 Dual-Seed `speclint.py` & Canonical NDJSON Verification (at `945e99c`)
Executed inside the fresh hash-pinned Python 3.12 virtualenv (`/tmp/venv-d23-audit`):

```text
PYTHONHASHSEED=1 /tmp/venv-d23-audit/bin/python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/full.ndjson
-> SealLink speclint: 11 normative docs | 123 unique rule IDs | 39 object types | 90 refusal codes (90/90 executed)
   | 15 schemas (+2 conformance) | 9 vector suites (432 crypto/logic checks, 2930 live verifier checks,
   10/10 verifier mutations killed, 18968 Draft 2020-12 schema checks)
   | NDJSON: 3261 rows -> /tmp/full.ndjson (sha256=214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2)
   PASS: 0 errors.

PYTHONHASHSEED=42 /tmp/venv-d23-audit/bin/python3 -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
-> SealLink speclint: ... | NDJSON: 3261 rows -> /tmp/vo.ndjson (sha256=214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2)
   PASS: 0 errors.

cmp /tmp/full.ndjson /tmp/vo.ndjson -> BYTE-IDENTICAL OK (3261 lines, 0 bytes diff)
```

Independent audit over all `3,261` NDJSON rows (`constraints-and-schemas.json: 68`, `ledger-scripts-and-opreturn.json: 100`, `refusal-coverage-matrix.json: 90`, `security-conformance.json: 2813`, `trace-01: 4`, `trace-02: 8`, `trace-03: 9`, `trace-04: 4`, `wire-jcs-and-hashes.json: 165`):
- `CanonicalNdjsonRow` Draft 2020-12 schema errors: **`0`**
- Restricted JCS single-line LF-terminated formatting errors: **`0`**
- Duplicate `(suite, id)` keys: **`0`**
- `ok=false` rows or contradictory `ok=true` rows vs. vector expectations: **`0`**
- `verdict`/`refusal_code` invariant violations: **`0`**

### 2.2 Independent Global `ChainView` Physical-Coherence Audit (All 9 Vector Suites)
Wrote an independent physical-coherence auditor recursively extracting and evaluating every `ChainView` snapshot (including post-`chain_patch` trace states) across all 9 `vectors/*.json` files (**`2,647` snapshots** audited; `21` negative-only `allow_malformed_chain: true` cases inspected individually and confirmed to intentionally test malformed/bracket/cycle/orphan/future-height chains):

| Physical-Coherence Invariant | Positive & Non-Exempt Negative Violations | Result |
| --- | :-: | :-: |
| Competing confirmed spends (incl. name-history prevouts & consecutive updates) | `0` | **PASS** |
| `spent_by_txid` vs. `inputs[]` contradictions (bidirectional) | `0` *(note: 3 negative `bad-witness-w` fixtures omit optional `spent_by_txid` on funding inputs, with `0` contradictions)* | **PASS** |
| `vout` collisions (duplicate inputs, name `vout` vs. `OP_RETURN` `vout`) | `0` | **PASS** |
| Parent `confirmed_height` > spender `confirmed_height` / confirmed spending mempool | `0` | **PASS** |
| Active block / tx / name-update height > `tip_height` | `0` | **PASS** |
| `firstupdate_self_funded == true` script mismatches (`NAME_NEW` vs. `FIRSTUPDATE` / `owner_policy`) | `0` | **PASS** |
| Bare `opreturn_hex` without materialized zero-value `6a` output or `opreturns[]` | `0` (positive: `0`, non-exempt negative: `0`) | **PASS** |
| Contract / framework seals funded after assent (`block_time > assent.issued_at`) | `0` | **PASS** |
| Stale `observation_bracket` (`consistent == true` mismatching `tip_hash`/`tip_height`) | `0` | **PASS** |
| Positive `allow_malformed_chain: true` opt-outs | `0` (all `21` opt-outs are `REFUSE` negative controls) | **PASS** |

### 2.3 Honest AST Mutation Audit & Closed `conformance/floor.json`
1. **Closed Top-Level `conformance/floor.json` Fail-Closed Proof:** Injected an unknown top-level key `"evil_unknown_top_key": 123` inside a fresh clone's `conformance/floor.json` → **BOTH** `tools/mutation_audit.py --list-sites` AND `tools/speclint.py --strict --require-jsonschema` **FAILED CLOSED** (`conformance/floor.json: unknown top-level keys ['evil_unknown_top_key']`).
2. **Full Mode (`tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers 12`, `3947.8s`):**

| Target | `refusal-return` | `wrong-code` | `boundary` | `logic` | Total Killed | Exc / Tmo / Surv |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| `tools/seallink_verifier.py` | `1410/1410` (100.0%) | `898/898` (100.0%) | `423/423` (100.0%) | `1050/1050` (100.0%) | **`3781/3781` (100.00%)** | `0 / 0 / 0` |
| `tools/seallink_ref.py` | `504/504` (100.0%) | `186/186` (100.0%) | `322/322` (100.0%) | `249/249` (100.0%) | **`1261/1261` (100.00%)** | `0 / 0 / 0` |
| `tools/nc_rpc_adapter.py` | `39/39` (100.0%) | *(N/A)* | `63/63` (100.0%) | `76/76` (100.0%) | **`178/178` (100.00%)** | `0 / 0 / 0` |
| **Combined Full Total** | **`1953/1953`** | **`1084/1084`** | **`808/808`** | **`1375/1375`** | **`5220/5220` (100.00%)** | **`0 / 0 / 0`** |

3. **Pure Portable `--vectors-only` Mode (`--strict-semantic --vectors-only --workers 12`):**

| Target | `refusal-return` (Floor) | `wrong-code` (Floor) | `boundary` (Floor) | `logic` (Floor) | Aggregate (Floor) | Exc / Tmo |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| `tools/seallink_verifier.py` | `1082/1410` **76.74%** (`>=76.2%`) | `784/898` **87.31%** (`>=87.0%`) | `388/423` **91.73%** (`>=91.0%`) | `895/1050` **85.24%** (`>=85.2%`) | **`3149/3781` (83.28% >= 83.0%)** | `0 / 0` |
| `tools/seallink_ref.py` | `113/504` **22.42%** (`>=22.0%`) | `40/186` **21.51%** (`>=21.0%`) | `100/322` **31.06%** (`>=30.5%`) | `75/249` **30.12%** (`>=29.0%`) | **`328/1261` (26.01% >= 25.5%)** | `35* / 0` |

*\*Under `--strict-semantic`, the 35 `exception` outcomes on `seallink_ref.py --vectors-only` are honestly NOT counted as killed (`semantic_fail = 328/1261 = 26.01%`), with `0` timeouts.*

### 2.4 `conformance/traces-regtest/` & `conformance/p2a-regtest/`
- `conformance/traces-regtest/run_traces_regtest.py --self-check`: **PASS** (`AST sl/sv/nca + refusal-code registry + 82B 0x13 + D17-B15 branch + Trace 01/08 gates + SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified`).
- `conformance/traces-regtest/SHA256SUMS`: **OK** (`observed-traces.json` + `trace-07-tier2-spv-fixture.json`).
- Independent verification of dual **`21/21` `artifact_sha256` & `artifact_content_sha256`**: **`0` raw mismatches, `0` normalized mismatches** (4 `.py` scripts raw-exact + 17 schemas/registries raw + normalized).
- Live `OP_RETURN` coverage: **`19/19`** non-reserved v1.0 action bytes (`0x01`–`0x14` excl. `0x06`) across **`78`** dynamically decoded Node B raw transactions (`live_opreturn_provenance` = 19 entries).
- **Trace 09 §9.6 (`d23_fix04_live_cnamescript_op_nop_only_standard`):** Confirmed recorded in `observed-traces.json` (`op_nop_txid = d02ce7f7aa155a4251ba0f29d06ed27f6899a2bd3b5172e4463dc95014cbb619`, `testmempoolaccept_allowed = true`, `history_truncated = false`, `updates_count = 5`, `verdict = "ADMIT"`).
- `conformance/traces-regtest/README.md`: Accurate — `111` live cold-observed verdicts (`5+10+13+3+10+9+15+21+25 = 111`) + `4` `offline_supplementary_checks`, `78` raw txs, `final_tip_height = 1375`, `elapsed_seconds = 1436.12`, `node_b_rpcwhitelist_enforced = true`.
- `conformance/p2a-regtest/`: **UNTOUCHED** — `git rev-parse HEAD:conformance/p2a-regtest` = **`2e513a722d7f0cd900a13aece0f31289349f2a5b`** (exact match) and `sha256sum -c SHA256SUMS` = **OK** (`README.md`, `p2a_peer.py`, `observed-result.json`).

---

## Scope 3 — Triple-Check `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run, Hardened Gate, & Live Supply-Chain / Ops Audit

### 3.1 Fresh-Clone `tools/verify_rc1_gate.py` & `BLK-7` / Filesystem / Dependency Matrix
Executed in an isolated fresh clone of commit `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` using freshly generated OpenSSH Ed25519 keypairs (`rel`, `go`, `rust`):

- `tools/verify_rc1_gate.py --self-test`: **PASS** (`stray-backslash, mini-golden, SSHSIG extract, 9/9 BLK-7 controls, 41/9 pinned`).
- **`v1.0.0-draft.23`:** `--skip-if-draft` → **PASS** (exits 0 with notice); without `--skip-if-draft` → **FAIL CLOSED** (requires `independent-verification.json`).
- **`v1.0.0-rc1` (distinct Go + Rust attestations):** **PASS** (`cases=3261`, `ndjson=214c7a03b79d877c...`, `normative_content=ccd82c0ef3f98c92...`).
- **`v1.0.0-rc.1` (dotted RC tag variant, distinct Go + Rust attestations):** **PASS**.
- **All `14/14` Negative Controls FAILED CLOSED:**

| Negative Control | Observed Fail-Closed Error | Result |
| --- | --- | :-: |
| `BLK-7`: Same principal (`go == rust`) | `Go and Rust clean-room attestations MUST use distinct principals` | **FAIL CLOSED** |
| `BLK-7`: Distinct principals sharing same SSH pubkey | `Go and Rust clean-room attestations MUST be signed by distinct SSH public keys (D23-FIX-16)` | **FAIL CLOSED** |
| `BLK-7`: Wildcard `*` principal (`*@test.invalid`) | `OpenSSH wildcard/pattern character forbidden in conformance/implementer-signers at line 1` | **FAIL CLOSED** |
| `BLK-7`: Wildcard `?` principal (`go?cleanroom@...`) | `OpenSSH wildcard/pattern character forbidden in conformance/implementer-signers at line 1` | **FAIL CLOSED** |
| `BLK-7`: Negation `!` principal (`!evil,go-...`) | `OpenSSH wildcard/pattern character forbidden in conformance/implementer-signers at line 1` | **FAIL CLOSED** |
| `BLK-7`: Quoted option decoy (`namespaces="... ssh-ed25519 AAAA"`) | `Non-canonical entry in conformance/implementer-signers at line 1: expected 3 or 4 tokens` | **FAIL CLOSED** |
| `BLK-7`: `cert-authority` option | `cert-authority forbidden in conformance/implementer-signers at line 1` | **FAIL CLOSED** |
| `BLK-7`: `ALLOWED_SIGNERS` key reuse | `conformance/implementer-signers MUST NOT reuse any SSH key from release ALLOWED_SIGNERS` | **FAIL CLOSED** |
| `BLK-7`: Single implementation (missing Rust) | `independent-verification.json failed closed schema validation` | **FAIL CLOSED** |
| `BLK-7`: Wrong `PROTOCOL.sshsig` namespace (`git`) | `PROTOCOL.sshsig namespace mismatch: 'git' != 'seallink-rc-attestation-v1'` | **FAIL CLOSED** |
| Missing normative file (`OPEN-QUESTIONS.md` deleted) | `Expected regular file in normative corpus: OPEN-QUESTIONS.md` | **FAIL CLOSED** |
| Symlinked normative file (`OPEN-QUESTIONS.md` symlink) | `Symlink forbidden inside normative/vector corpus: OPEN-QUESTIONS.md` | **FAIL CLOSED** |
| Non-`0o100644` git mode (`CONFORMANCE.md` → `100755`) | `Pinned normative corpus entry 'CONFORMANCE.md' must have git mode 100644 (got '100755')` | **FAIL CLOSED** |
| Missing `jsonschema` package (clean Python 3.12 venv) | `jsonschema/referencing packages are mandatory for independent-verification schema validation` | **FAIL CLOSED** |

### 3.2 Simultaneous Triple-Check `v1.0.0-rc1 -> v1.0.0` Promotion Dry-Run Proof
In the isolated fresh clone, we tagged an authentic `v1.0.0-rc1` commit, checked it out into a detached `git worktree` (matching CI's exact `git worktree add --detach` mechanism), and promoted to `v1.0.0` updating **strictly** the exact release-label metadata across the 41 normative files (plus non-normative `guides/GUIDE-01-custody-and-signers.md`'s `- **Version:**` header required by `tools/speclint.py:2137` — release runbook note) while keeping **all 9 `vectors/*.json`, `observed-traces.json`, `SHA256SUMS`, and all `.py` scripts 100% verbatim byte-identical**:

| Simultaneous Triple-Check Gate / Tamper Test on `v1.0.0` | Observed Result |
| --- | --- |
| **1/3:** `tools/speclint.py --strict --require-jsonschema --emit-ndjson` | **PASS (`0` errors, `3,261` rows, `sha256 = 214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`, byte-identical to RC1 & draft.23)** |
| **2/3:** `conformance/traces-regtest/run_traces_regtest.py --self-check` | **PASS** (raw `artifact_sha256` on 4 `.py` scripts + normalized `artifact_content_sha256` on 17 schemas/registries verified) |
| **3/3:** `tools/verify_rc1_gate.py --tag v1.0.0 --promoted-from <wt-rc1> --promoted-from-tag v1.0.0-rc1 --require-explicit-signers` | **PASS** (`go=go-cleanroom@test.invalid`, `rust=rust-cleanroom@test.invalid`) |
| `normative_tree_sha256` (raw 41-file digest) | Distinct: `RC1 = 0b81ae14bac42d2c8b3575df1d29600275ed255eddaf76a4c025ad46abec3444` → `v1.0.0 = 83b3824470c3f5ecf9483f00e7e57d0122011d728c2dfe1826c5bda53197b844` |
| `normative_content_sha256` (normalized 41-file digest) | **Byte-identical across `draft.23 == RC1 == v1.0.0`**: `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` |
| `vectors_tree_sha256` & `9/9 vectors/*.json` | **Byte-identical `RC1 == v1.0.0`**: `ffa6934ffdf44fffe702425a929aeacbeedc826e5ed6760f055104a447cd4ff5` |
| `live_traces_sha256` & `observed-traces.json` + `SHA256SUMS` | **Byte-identical `RC1 == v1.0.0`**: `84179c3dec38c40e0fead9807fd3701531baf09ed0231342475a4b5d3d03a76e` |
| **`41/41` 1-byte normative flips** (each of 41 normative files appended with `\n`) | **`41/41` FAILED CLOSED** on BOTH `--promotion-only` AND full `--promoted-from` gate |
| **`4/4` 1-byte `.py` tool tampering** (`seallink_verifier.py`, `seallink_ref.py`, `nc_rpc_adapter.py`, `run_traces_regtest.py`) | **`4/4` FAILED CLOSED** (`AssertionError: RC->Final promotion forbids Python script changes in observed-traces.json`) |

### 3.3 CI Workflow Security Audit (`.github/workflows/release.yml`, `deploy-site.yml`, `ci.yml`)
- **Isolated zero-tag-exec `rc1_gate` job (`release.yml:12–153`):** Stages all 7 trusted Python tools, `ALLOWED_SIGNERS`, and `requirements-ci.txt` strictly via `git show origin/main:...` into `${RUNNER_TEMP}/trusted/tools/`, verifies SSH tag signature + embedded tag-name replay header + `git merge-base --is-ancestor "${TAG_COMMIT}" origin/main`, verifies Tag ↔ `SPEC-*.md` Version ↔ all `17` schema `$id`s, installs `--require-hashes` deps from `origin/main`, and executes `SEALLINK_ROOT="$PWD" python3 -I "${RUNNER_TEMP}/trusted/tools/speclint.py"` and `verify_rc1_gate.py` with **zero tag-controlled Python execution**.
- **Automatic `--promoted-from` on final semver tags (`release.yml:111–143`, `deploy-site.yml:152–184`):** Both workflows identically detect `^v([0-9]+\.[0-9]+\.[0-9]+)$`, resolve the latest matching `${TAG}-rc*` tag, verify its SSH signature + embedded tag header + `origin/main` ancestry, check it out via `git worktree add --detach`, and pass `--promoted-from` + `--promoted-from-tag` + `--require-explicit-signers` to `verify_rc1_gate.py`.
- **Job pinning & secret isolation:** Exact `TAG_COMMIT` flows from `rc1_gate.outputs.tag_commit` to `lint`, `mutation_audit`, `vectors_only_mutation_audit`, `vectors_only_aggregate`, `publish`, and `deploy_site` (with `secrets: inherit` at `release.yml:421` and mandatory non-empty `tag_commit` enforcement in `deploy-site.yml:81–87`). `deploy-site.yml` isolates Cloudflare secrets strictly to the `deploy` job (`environment: production`), builds in a zero-secret `build` job with `persist-credentials: false` and `python3 -I`, and `Release` workflow run `#25` for `v1.0.0-draft.23` succeeded across all **22/22 jobs**.

### 3.4 Live `https://seallink.org/` vs. Immutable GitHub Release & `OP-01` Ops Status
- **GitHub Release `v1.0.0-draft.23`:** Verified **`immutable: true`**, `target_commitish = 945e99c2f0dc4c0b10bc331a743aeabff2cf267f`.
- **Exact `.md` & `.html` Byte-Parity (Zero CDN Tampering):**
  - `seallink-spec-v1.0.0-draft.23.md`: **`1,628,898` B**, SHA-256 `bc187f93ad610705a3bfa7ddee2d6b90c588f6d546d5b938ff2fa01d6da22b34` — **100% byte-identical** across GitHub Release, `.sha256`, and `https://seallink.org/releases/v1.0.0-draft.23/seallink-spec-v1.0.0-draft.23.md`.
  - `seallink-spec-v1.0.0-draft.23.html`: **`2,226,390` B**, SHA-256 `83e963fa95f91efcfbf1b7b0e289cebd311fa48362b7b29849225016dc114361` — **100% byte-identical** across GitHub Release, `.sha256`, and `https://seallink.org/releases/v1.0.0-draft.23/seallink-spec-v1.0.0-draft.23.html`.
  - **Zero Cloudflare injection:** `0` matches for `cloudflareinsights.com`, `beacon.min.js`, `__cf_email__`, `email-decode.min.js`, or `/cdn-cgi/l/email-protection` across the release `.html`, homepage `/`, and archived `.html`.
- **Live Schemas (`17/17`):** All `15` `schemas/*.schema.json` + `2` `conformance/schemas/*.schema.json` under `https://seallink.org/releases/v1.0.0-draft.23/` are **17/17 byte-identical** to commit `945e99c`, served with `HTTP/2 200`, `content-type: application/schema+json; charset=utf-8`, `access-control-allow-origin: *`, `cache-control: public, max-age=31536000, immutable`, `x-content-type-options: nosniff`.
- **Historical Archives (`draft.2` `.md` + `draft.3..draft.22` `.md`/`.html`):**
  - All `20` historical GitHub Releases (`v1.0.0-draft.2` `.md` + `v1.0.0-draft.3..16, 18..22` `.md`/`.html` = **`39/39` GitHub Release assets**): **100% byte-identical** on `https://seallink.org/releases/<tag>/` (`v1.0.0-draft.21` and `v1.0.0-draft.22` also confirmed `immutable: true`).
  - `v1.0.0-draft.17`: No GitHub Release exists (`HTTP 404`; signed git tag `e25a1288a5bf06a0a748218124be81b9c9e71b2f` exists); `seallink.org` serves valid data-only-rendered `.md` (`1,157,165` B, `30e81a23...`) and `.html` (`1,602,942` B, `1cb21d6d...`) matching their live `.sha256` files with `0` Cloudflare injection.
- **Multi-User-Agent HTTP 200 Matrix:** `curl/8.5.0`, `Chrome/131`, `python-requests/2.32.3`, `Go-http-client/2.0`, and `reqwest/0.12.9` all returned **HTTP 200 OK** across `/`, `/releases/v1.0.0-draft.23/schemas/common.schema.json`, and `/releases/v1.0.0-draft.23/seallink-spec-v1.0.0-draft.23.md`.
- **GitHub `OP-01` Posture (Classified Strictly as Operational Status — Not a Spec Defect):**
  - Tag Ruleset `28805408` (`Protect immutable release tags`, `active`): locks `refs/tags/v*` with `creation`, `update`, `deletion`, `non_fast_forward`, `required_signatures`, `required_linear_history`, `current_user_can_bypass: "never"`.
  - Branch Ruleset `28805365` (`Protect main`, `active`): locks `~DEFAULT_BRANCH` with `deletion`, `non_fast_forward`, `required_signatures`, `required_linear_history`, `pull_request` (`required_approving_review_count: 0`, reflecting single-maintainer operational mode), and `required_status_checks` (`Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check`, `Portable Verifier Aggregate Floor Gate`; note that the 11 full `Mutation Audit` matrix jobs remain mandatory pre-publish gates in `release.yml`).
  - Immutable GitHub Releases: **Active** (`immutable: true` verified on `v1.0.0-draft.21`–`v1.0.0-draft.23`).
