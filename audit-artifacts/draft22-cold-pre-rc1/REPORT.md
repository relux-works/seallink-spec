# SealLink `v1.0.0-draft.22` Cold-Start Pre-`v1.0.0-rc1` Readiness Qualification Report

- **Audit Date (UTC):** `2026-12-06` (`00:05Z`–`01:35Z`)
- **Auditor Role:** Cold-Start Protocol Standards Reviewer & Systems Auditor (zero prior context)
- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.22`
  - Annotated tag object: `ff9ed4b92d6afa929c0629064a3082c93f57ca84`
  - Target commit: `20750efe02d677e7ec7922bb781577bebe9f4c81`
  - Git tree: `8beb5f0692f5962cecd31346692140f923200ea3`
  - OpenSSH tag signature (`ALLOWED_SIGNERS`): **VALID** (`Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`)
- **Live Endpoints Audited:** `https://seallink.org/`, `https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.22`
- **Delivery Branch:** `audit/draft22-cold-pre-rc1` (zero modifications to tracked files)

---

## 1. Executive Verdict

### **Verdict: `CONDITIONAL GO` for freezing `v1.0.0-rc1`**
*(**`GO`** on 41-file protocol design, wire budgets, cryptographic specification, deterministic conformance corpus, and dual-digest RC1/promotion enforcement — **0 `BLOCKER`s, 0 `HIGH` protocol defects**; **`NO-GO` on cutting the `v1.0.0-rc1` tag directly without fixing the `HIGH` automated Cloudflare Pages deployment failure [`F-01`] and completing the mandatory blind Go + Rust dual-implementation gate per `CONFORMANCE.md §4`**.)*

| Qualification Dimension | Result | Notes |
| --- | :-: | --- |
| 41-File Normative Coherence & Closed Schemas | **PASS** | All 41 files pinned to `1.0.0-draft.22`; 0 open input/wire schemas; 0 broken local links |
| Clean-Room `3,148`-Row NDJSON Reproducibility | **PASS** | Exact `3,148/3,148` row IDs predicted without reading `tools/*.py` (`F-04` minor phantom sub-bullet in `RUNNERS.md:287`) |
| Wire-Budget Claims (`8,192 B` / `1 MiB` / `4 MiB` / FIDO2) | **PASS** | Independently verified via exact byte serialization arithmetic |
| All 38 ADRs (`ADR-001`..`ADR-038`) + `README.md` | **PASS w/ 1 `LOW`** | 0 broken local links (incl. `GUIDE-01:40`); 1 non-normative Decision contradiction in `ADR-023:5,31` (`F-03`) |
| Independent Local `speclint.py` (2 Hash Seeds, `-P -s`) | **PASS** | `0` errors; byte-identical `3,148`-row NDJSON (`d4f6c325...`) across `PYTHONHASHSEED=1` vs `42` |
| Global `ChainView` Physical Coherence (`D22-FIX-17/18`) | **PASS w/ `MEDIUM`** | `0` double-spends / `vout` collisions / tip-overflow / `FIRSTUPDATE` script mismatches; 3 residual fixture/linter gaps (`F-02`) |
| Local Full (`5,179`) & Portable `--vectors-only` Mutation Audits | **PASS** | Full `5,179/5,179 (100.0%, 0 exc/tmo)`; `--vectors-only` `verifier 83.31% >= 83.0%` & `ref 25.54% >= 25.0%`; 6/6 `floor.json` fail-closed probes PASS |
| Regtest Proofs (`traces-regtest/` & `p2a-regtest/`) | **PASS** | `--self-check` PASS; `21/21` `artifact_sha256`; `19/19` raw-tx `OP_RETURN` (`78` txs); `p2a-regtest` tree `2e513a72...` untouched |
| 41-File Dual-Digest RC1 & `rc1 -> v1.0.0` Promotion Gate | **PASS** | All negative auth/key/commit probes FAIL CLOSED; synthetic promotion PASS; **41/41** 1-byte tamper probes (incl. 17th schema) FAIL CLOSED |
| GitHub Release `v1.0.0-draft.22` & Built Site Artifact | **PASS** | Release `immutable: true`, `.md`/`.html` byte-identical; built `seallink-site` artifact `39/39` archive assets + `17/17` schemas + `39/39` `/decisions/` PASS |
| **Live `https://seallink.org/` Deployment** | **FAIL (`HIGH` Ops)** | Automated deploy job `145895814960` failed (`CLOUDFLARE_API_TOKEN` unset; `release.yml:344-353` lacks `secrets: inherit`); live site still serves `v1.0.0-draft.21` (`F-01`) |
| GitHub `OP-01` Governance Posture | **OPS STATUS** | Immutable releases active; signed-tag & `main` rulesets active; strictly ops posture, not protocol defect |

### Pre-`v1.0.0-rc1` Action Conditions
1. **Mandatory (`F-01`, `HIGH` — CI/Ops, outside 41 normative files):** Fix `.github/workflows/release.yml:344-353` to pass `secrets: inherit` (or explicit `secrets:` inputs) and move `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` into the `production` GitHub environment so release tags automatically deploy to Cloudflare Pages. Trigger `workflow_dispatch` on `deploy-site.yml` for `v1.0.0-draft.22` immediately if blind implementers will fetch live `draft.22` `$id` schemas from `seallink.org`.
2. **Mandatory (`CONFORMANCE.md §4`):** Execute blind clean-room Go and Rust implementations against the 41-file corpus, achieve `3,148/3,148` byte-identical canonical NDJSON parity + live two-node `nc28.0` regtest Traces `01–09`, and commit distinct-principal, disjoint-key SSH attestations in `conformance/independent-verification.json` + `conformance/implementer-signers`.
3. **Strongly Recommended Prior to Cutting `v1.0.0-rc1` (`F-02` `MEDIUM`, `F-03`–`F-05` `LOW`):** Remediate the 3 `ChainView` fixture/linter physical-coherence edge gaps (`F-02`), remove the redundant `vectors/RUNNERS.md:287` phantom sub-bullet (`F-04`), sync `OPEN-QUESTIONS.md:21` with `CONFORMANCE.md §4` (`F-05`), and correct `decisions/ADR-023:5,31` (`F-03`) **before** starting the final Go/Rust `v1.0.0-rc1` attestation freeze so `normative_content_sha256` and `vectors_tree_sha256` remain completely untouched during `v1.0.0-rc1 -> v1.0.0` promotion.

---

## 2. Ranked Findings Table

| ID | Severity | Domain | Location | Summary |
| --- | :-: | --- | --- | --- |
| **`F-01`** | **`HIGH`** | CI / Ops (Live Supply Chain) | `.github/workflows/release.yml:344-353`, `.github/workflows/deploy-site.yml:15-24,218-223` | `release.yml` calls reusable workflow `deploy-site.yml` without `secrets: inherit` (or explicit `secrets:`), causing automated Cloudflare Pages deploy job `145895814960` (run `47582875345`, and earlier `draft.21` run `47484888327`) to fail with missing `CLOUDFLARE_API_TOKEN`. Live `https://seallink.org/` still serves `v1.0.0-draft.21` (`HTTP 404` on `/releases/v1.0.0-draft.22/*`, pre-fix 88-byte mismatch on live `draft.2` `.md`). |
| **`F-02`** | **`MEDIUM`** | Test Vectors / Linter (`D22-FIX-18`) | `vectors/security-conformance.json`, `vectors/refusal-coverage-matrix.json`, `tools/speclint.py:2308,2322,2407-2422,2619-2621` | Three residual `ChainView` physical-coherence gaps bypass `speclint.py`: **(a)** `ADMIT` fixture `d18-dec7b-historical-assent-within-block-time-slack-admit` (and companion `-over-block-time-slack-refuse`) has `contract.seal` MTP (`h=749000`, `block_time=1795218989`) `> assent.payload.issued_at` (`1795217200`, 1,789s inversion) and `inputs.anchor_time=1795210000` at `h=749990` contradicting both `seal_tx.block_time` and `assent_anchor_tx.block_time=1795219975` (`speclint.py:2407,2621` checks only `inputs["bundle"]`); **(b)** `24` non-exempt fixtures (`10` non-`bad_prev_ok` incl. 2 `commit_edge` cases whose Phases 1–2 `ADMIT`, + `14` `bad_prev_ok`) have forward `spent_by_txid` pointing to a tx whose `inputs[]` does not spend that outpoint (`speclint.py:2308` gated behind `if is_positive:`); **(c)** `1` non-exempt negative fixture (`d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse`) spends a funding tx at `h=749400` from a tx confirmed at `h=749000` (`speclint.py:2322` skips entire `inputs` loop on `allow_bad_prevout`). |
| **`F-03`** | **`LOW`** | Non-Normative ADR Editorial | `decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md:5,31` | History (`L5`) and Decision (`L31`) state `role == "log_seal"` `requires log_id` / has `required log_id`, contradicting normative `SPEC-05:107`, `schemas/credential.schema.json#/$defs/CredentialBreak` (`L111, L124-126`), `registry/object-types.json:289`, and `ADR-023:31`'s own subsequent notation `0x0b(role="log_seal", log_id?)` (`log_id` is **optional** for `role == "log_seal"`). |
| **`F-04`** | **`LOW`** | Normative Harness Doc (`RUNNERS.md`) | `vectors/RUNNERS.md:287` | Lists a phantom sub-bullet `rfc9162_consistency_proofs[]` under `§5.1 artifact_and_log_primitives`, whereas in `vectors/wire-jcs-and-hashes.json` and canonical NDJSON all 15 consistency proofs reside exclusively at the top level (`rfc9162_consistency_proofs#<item.id>`, already specified at `RUNNERS.md:269`). A blind runner unconditionally indexing `artifact_and_log_primitives["rfc9162_consistency_proofs"]` will fail with a missing-key error. |
| **`F-05`** | **`LOW`** | Normative Doc Summary Drift | `OPEN-QUESTIONS.md:21` | Pre-`v1.0.0-rc1` Blind Dual-Impl Gate note omits `conformance/schemas/independent-verification.schema.json` (mentions only `chainview.schema.json`) and omits `normative_content_sha256` (mentions only `normative_tree_sha256`), trailing the authoritative 41-file dual-digest gate in `CONFORMANCE.md §4` (`L64-68`). |

*(Zero `BLOCKER` findings. Zero `HIGH` protocol defects.)*

---

## 3. Detailed Finding Analysis & Reproduction Evidence

### `F-01` (`HIGH` — CI / Live Ops): Automated `seallink.org` Deployment Fails Due to Missing `secrets: inherit`
- **Observed Live State (`2026-12-06T01:32:34Z`):**
  - `https://seallink.org/` (`HTTP 200`, `39,150 B`, `sha256 = f08f2b90e46d9f7e434536bde82f9c14709a0fd162b4697fd167a3ae79bc9135`) still serves **`v1.0.0-draft.21`**.
  - All `v1.0.0-draft.22` live endpoints return **`HTTP 404`** (`2,105 B`):
    - `https://seallink.org/releases/v1.0.0-draft.22/seallink-spec-v1.0.0-draft.22.md` -> `404`
    - `https://seallink.org/releases/v1.0.0-draft.22/seallink-spec-v1.0.0-draft.22.html` -> `404`
    - `https://seallink.org/releases/v1.0.0-draft.22/schemas/common.schema.json` -> `404` (all 15 `schemas/` + 2 `conformance/schemas/` `$id` URLs `404`)
  - Live `https://seallink.org/releases/v1.0.0-draft.2/seallink-spec-v1.0.0-draft.2.md` still serves the pre-`draft.22` re-rendered file (`441,471 B`, `sha256 = 7828b3198a6d66869f57af6a9aecf403b4c832bb72dbe2ffc5eb14b26c9eb59c`, an 88-byte diff against GitHub Release's `441,383 B`, `sha256 = 1521cfe55d68b60c010bbe510ab38c1fb3fb92681216183d3902a7d80345361f`).
- **Root Cause:** In `Release` workflow run `47582875345` (`v1.0.0-draft.22`), all 19 validation/mutation/publish/site-build jobs **PASSED**, including `Deploy seallink.org (Post-Gate) / Verify Signed Tag & Build seallink.org Static Site (No Secrets)` (`job 145894852725`). However, `Deploy seallink.org (Post-Gate) / Deploy seallink.org to Cloudflare Pages` (`job 145895814960`) failed at `00:58:32Z` with:
  ```text
  [ERROR] In a non-interactive environment, it's necessary to set a CLOUDFLARE_API_TOKEN environment variable for wrangler to work.
  ```
  `.github/workflows/release.yml:344-353` invokes `uses: ./.github/workflows/deploy-site.yml` **without `secrets: inherit`** (nor explicit `secrets:` passing). GitHub Actions never forwards repository-level secrets into a called reusable workflow unless `secrets: inherit` or explicit `secrets:` declarations are used. This is the exact same failure that occurred on `v1.0.0-draft.21` (`run 47484888327`), which was subsequently deployed via manual `workflow_dispatch` (`run 47529414582`).
- **Proof `build_site.py` Itself Is Clean:** Downloading the `seallink-site` artifact (`id: 15962715440`, `23,105,795 B`) produced by run `47582875345` and verifying it against GitHub Releases + `20750ef` confirmed:
  - **39/39** release assets (`v1.0.0-draft.2` `.md` preserved verbatim at `441,383 B` `1521cfe55d...`, plus `v1.0.0-draft.3..draft.16` and `draft.18..draft.22` both `.md` AND `.html`) match GitHub Releases **100% SHA-256 byte-identically** (`0` mismatches; `v1.0.0-draft.17` is tag-only with no GitHub Release; `v1.0.0-draft.1` is intentionally skipped by `deploy-site.yml:170`).
  - **17/17** schemas match `20750ef` byte-identically under BOTH `/releases/v1.0.0-draft.22/` and root (`/schemas/`, `/conformance/schemas/`).
  - **39/39** `/decisions/*.html` pages (`index.html` + `ADR-001`..`ADR-038`) built cleanly with zero Cloudflare beacon/email-obfuscation injection.
- **Fix:** Add `secrets: inherit` (or explicit `secrets:` block in both `release.yml` and `deploy-site.yml`) and scope `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` strictly as `production` environment secrets to match the isolation comment at `deploy-site.yml:13`.

### `F-02` (`MEDIUM` — Vectors / Linter): Three Residual `ChainView` Physical-Coherence Gaps (`D22-FIX-18`)
An independent physical-coherence auditor scanned all `2,544` `ChainView` snapshots across `trace-01..04`, `refusal-coverage-matrix.json`, and `security-conformance.json` (`10` `allow_malformed_chain`-exempt cases excluded):
- **Verified `0` violations:** competing confirmed double-spends (`0`), name/OP_RETURN `vout` collisions (`0`), `confirmed_height > tip_height` (`0`), `firstupdate_self_funded` script mismatches (`0`), bare `opreturn_hex` without `outputs["0"]` (`0`), stale positive observation brackets (`0`), unconfirmed mempool parent of confirmed spend (`0`).
- **Residual violations uncovered:**
  1. **Contract seal MTP > assent `issued_at` & contradictory `anchor_time` on `ADMIT` fixture:**
     - `d18-dec7b-historical-assent-within-block-time-slack-admit` (`runner=assent`, `expected_verdict=ADMIT`, `allow_malformed_chain=false`):
       - `contract.seal.txid` (`5966309e91af3822...`): `confirmed_height = 749000`, `block_time = 1795218989`
       - `assent.payload.issued_at = 1795217200` (`1,789s` **earlier** than `contract.seal.block_time`)
       - `inputs.anchor_height = 749990`, `inputs.anchor_time = 1795210000`, whereas `assent_anchor_tx` at `confirmed_height = 749990` has `block_time = 1795219975` (`9,975s` later than `inputs.anchor_time`, and `8,989s` later than `seal_tx` at `h=749000`).
     - Companion negative fixture `d18-dec7b-historical-assent-over-block-time-slack-refuse` (`expected_refusal=CONTRACT_ASSENT_INVALID`) has the same inversion (`seal.block_time = 1795218980 > issued_at = 1795217201`; `assent_anchor_tx.block_time = 1795219995` vs `inputs.anchor_time = 1795210000`).
     - **Linter blind spot:** `tools/speclint.py:2407-2422, 2621` only evaluates contract-seal-vs-assent chronology when `inputs["bundle"]` is present, skipping standalone `runner="assent"` and `runner="contract_assents"`.
  2. **Forward `spent_by_txid` vs `spender.inputs[]` contradiction (`24` non-exempt cases):**
     - `10` non-`bad_prev_ok` cases:
       - `security-conformance.json` (`9`): `d9-m3-single-use-auto-derived-use-txid-admit` (`commit_edge`, Phases 1–2 `ADMIT` on this `ChainView`, Phase 3 `REFUSE/INVOKE_REPLAY`), `d9-m3-single-use-self-contained-restart-commit-admit` (same), `d9-m3-commit-action-mismatch-from-reservation-refuse`, `d10-l1-federation-ward-missing-origin-bundle-refuse`, `d19-mc1-recovery-burns-unsettled-single-use`, `d19-mc2-su-recovery-boundary-eq`, `d19-mc5-pred-hop-eol-no-handover-pol-refuse`, `d19-mc6-term-0x08-input-not-spending-seal-refuse`, `d21-fix28-orig-sseal-non-w-refuse`.
       - `refusal-coverage-matrix.json` (`1`): `ORIGIN_STATUS_INCOMPLETE` (`5ba988437a3c:0` -> `b95481e8fdb4`).
     - Plus `14` `bad_prev_ok` cases (`13` in `security-conformance.json` + `GRANT_ROW_INVALID` in `refusal-coverage-matrix.json`).
     - **Linter blind spot:** `tools/speclint.py:2308` gated `spent_by_txid -> sp_tx.inputs[]` inside `if is_positive:` (and `commit_edge` cases with terminal `REFUSE/INVOKE_REPLAY` get `is_pos_i = False`).
  3. **Parent > spender height inversion (`1` non-exempt negative fixture):**
     - `d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse` (`runner=termination`, `expected_refusal=CHAIN_TX_CONSTRUCTION`): confirmed tx `5966309e91af` (`confirmed_height = 749000`) spends `9b61a089214f:0` (`confirmed_height = 749400`, `400` blocks in the future).
     - **Linter blind spot:** `tools/speclint.py:2322, 2619` skips the entire `inputs` loop (including temporal `ph > tx_h`) whenever `allow_bad_prevout` is set.

### `F-03` (`LOW` — Non-Normative ADR): `ADR-023` Contradicts Optional `log_id` for `0x0b(role="log_seal")`
- `decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md:5` states: `role == "log_seal" forbids compromised_policy & requires log_id`.
- `decisions/ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md:31` states: `OR required log_id (and FORBIDDEN compromised_policy) for role == "log_seal"`, immediately contradicting its own later sentence in line `31` (`0x0b(role="log_seal", log_id?)`) as well as normative `SPEC-05:107`, `schemas/credential.schema.json#/$defs/CredentialBreak` (`L111, L124-126`: `"then": { "not": { "required": ["compromised_policy"] } }`), and `registry/object-types.json:289` (optional `log_id`; omitting freezes all `0x14` logs under `(issuer.name, issuer.registration)`).

### `F-04` (`LOW` — `vectors/RUNNERS.md`): Phantom Sub-Bullet Under `artifact_and_log_primitives`
- `vectors/RUNNERS.md:269` accurately specifies top-level `rfc9162_consistency_proofs[]` -> `id = "rfc9162_consistency_proofs#<item.id>"` (matching all `15` canonical NDJSON rows and `vectors/wire-jcs-and-hashes.json`).
- `vectors/RUNNERS.md:287` redundantly lists `rfc9162_consistency_proofs[]` a second time inside `artifact_and_log_primitives`, where no such key exists in `vectors/wire-jcs-and-hashes.json`. Deleting line `287` eliminates any clean-room parser trap.

### `F-05` (`LOW` — `OPEN-QUESTIONS.md`): Incomplete Pre-`rc1` Gate Summary
- `OPEN-QUESTIONS.md:21` lists only `conformance/schemas/chainview.schema.json` and `normative_tree_sha256`, omitting the 17th schema (`conformance/schemas/independent-verification.schema.json`) and `normative_content_sha256` specified in `CONFORMANCE.md §4` (`L64-68`).

---

## 4. Full Empirical Verification Log

### 4.1 Scope 1: End-to-End Clean-Room Implementability & 41-File Coherence
- **41-File Normative Set Verified:** `spec/SPEC-00..07` (`8`), `profiles/PROFILE-{mail,agent,artifact}-v1.md` (`3`), `CONFORMANCE.md` + `OPEN-QUESTIONS.md` + `vectors/RUNNERS.md` (`3`), `registry/*.json` (`10`), `schemas/*.schema.json` (`15`), `conformance/schemas/{chainview,independent-verification}.schema.json` (`2`) = **`41` files**. Zero stale `draft.<N>` versions or `$id`/`$ref` mismatches.
- **Blind Clean-Room `3,148`-Row Prediction (without reading `tools/*.py`):** Strictly parsing `vectors/RUNNERS.md §§5–7` + `vectors/*.json` yielded exact **`3,148` rows** matching canonical NDJSON 100% by `(suite, id, verdict, refusal_code)`:
  - `constraints-and-schemas.json`: `68`
  - `ledger-scripts-and-opreturn.json`: `100`
  - `refusal-coverage-matrix.json`: `90` (`90/90` registered refusal codes)
  - `security-conformance.json`: `2,715` (`core`: `2,081`, `artifact-notarization`: `237`, `bearer-sessions`: `106`, `service-migration`: `104`, `federated-screening`: `96`, `webauthn-fido2`: `91`)
  - `trace-01-mail-offline-revoke.json`: `4`
  - `trace-02-guardian-succession-assent.json`: `8` (including pinned `trace-02#step-5` & `trace-02#step-7` -> `ADMIT_WARD`)
  - `trace-03-delegation-pool-single-use.json`: `9`
  - `trace-04-agent-guardian-intake.json`: `4`
  - `wire-jcs-and-hashes.json`: `150` (including sorted `device_signature_algorithms` [`owner_command_ed25519`, `owner_command_fido2_eddsa`, `owner_command_fido2_es256`, `owner_command_p256_low_s`, `owner_command_ssh_ed25519`, skipping `"rule"`], `log_entry_digests` skipping `"input_content_addr"`, `claim_obj_golden#0`, and `15` top-level `rfc9162_consistency_proofs#<id>` rows)
- **Runner Input & Schema Parity:** Verified all `45` runners across `vectors/RUNNERS.md §4`, `schemas/runner-contract.schema.json`, and vector suites: **`0` omitted keys, `0` phantom keys, `0` required-key diffs, `0` open input schemas**. Confirmed:
  - `JournalSeed`: `27` properties, `0` bare `{"type":"object"}` placeholders, `12` closed `JournalEntryShorthand` branches, `pos >= 1` rule matching `branch-continuity-pos-gap`.
  - `LogCtx` (`22` props), `ExecutorCfg` (`19` props incl. `trusted_epoch_anchor -> log.schema.json#/$defs/TrustedEpochAnchor`), `Bundle`, and `ChainView` full prose ↔ schema ↔ vectors parity.
  - `policy-apply` contract in `vectors/RUNNERS.md:165,213` matches `SPEC-03:193` verbatim (all 3 exact equalities + mandatory paired `config-section` statement).
  - 5-site RFC 9162 consistency proof coverage (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, `ArtifactTicket` `release_*`) with schema `dependentRequired`.
- **`CONFORMANCE.md §4.1` 11-Field SSH Attestation Golden:**
  - Exact 1-line JSON + `\n` SHA-256 verified: `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`.
  - `ssh-keygen -Y verify -f implementer-signers -I example-go@test.invalid -n seallink-rc-attestation-v1`: **`rc = 0`** (`Good "seallink-rc-attestation-v1" signature for example-go@test.invalid with ED25519 key SHA256:IWZiVf0dwnkNzlgDcWWGEN2jI3ftwvqJrnRuqarAHV0`).
- **Wire-Budget Arithmetic Verification:**
  - `seallink-member-entry/1` (`<= 8,192 B`): worst-case 15-of-15 multisig `owner_policy` + 15-of-15 `seal` + 255 B names + 16×64 B roles = `4,179 B <= 8,192 B` (exceeded old `4,096 B` cap, fits `8,192 B` cleanly).
  - `seallink-log-fraud/1` & `seallink-ticket/1` (`<= 1,048,576 B` / `1 MiB`): 64×32-of-32 P2WPKH `predecessor_chain` ~`803–846 KB <= 1 MiB`; explicit TEA/hop operational bounds present at `SPEC-05:205–206` and `PROFILE-artifact-v1:23`.
  - `seallink-tier2-name-history/1` (`<= 4,194,304 B` / `4 MiB`): honored at `SPEC-01 §7` Steps 1 & 7 with mandatory Tier-1 full-node fallback documented at `PROFILE-artifact-v1:50`.
  - `seallink-session-open/1` (`<= 16,384 B`): 32-of-32 BIP-340 = `9,621 B`; FIDO2 per-signer cost `615 B` (minimal) / `693 B` (Chrome) / `911 B` (Chrome+comment) yields `<= 23` minimal / `<= 17` typical Chrome `crossOrigin:false` signers, matching `SPEC-01:122` and `SPEC-06:179`.
- **All 38 ADRs (`decisions/ADR-001`..`038` + `decisions/README.md`) & Local Links:** `0` broken local links across all Markdown files (explicitly verified `guides/GUIDE-01-custody-and-signers.md:40` -> `ADR-017#L35`); `1` Decision contradiction in `ADR-023:5,31` (`F-03`).

### 4.2 Scope 2: Independent Local Execution, Mutation Audits & Regtest Proofs (at `20750ef`)
Executed in a pristine detached clone (`/tmp/draft22-clean` at `20750efe02d677e7ec7922bb781577bebe9f4c81`) using a fresh Python `3.12.16` virtual environment (`/tmp/venv-d22`) with `jsonschema==4.23.0` installed via `pip install --require-hashes -r tools/requirements-ci.txt`.

1. **Two-Seed Deterministic `speclint.py` & NDJSON Parity (`-P -s`):**
   - Runtime hash-seed separation probe: `PYTHONHASHSEED=1` -> `hash("seallink") == 1872304965013072234` vs `PYTHONHASHSEED=42` -> `5549968693502786398`.
   - Full run:
     ```bash
     PYTHONHASHSEED=1 /tmp/venv-d22/bin/python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/full.ndjson
     ```
     Result: **`PASS: 0 errors`** | `11 normative docs | 123 unique rule IDs | 39 object types | 90 refusal codes (90/90 executed) | 15 schemas (+2 conformance) | 9 vector suites (412 crypto/logic checks, 2832 live verifier checks, 10/10 verifier mutations killed, 18320 Draft 2020-12 schema checks)`.
   - Portable `--vectors-only` run:
     ```bash
     PYTHONHASHSEED=42 /tmp/venv-d22/bin/python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
     ```
     Result: **`PASS: 0 errors`**.
   - Byte-identity & NDJSON invariant check: `cmp -s /tmp/full.ndjson /tmp/vo.ndjson` **`PASS`** (`3,148` rows, `sha256 = d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc`), `0` `ok != true` rows, `0` contradictory `ok=true` rows.
   - Reference adapter self-test: `nc_rpc_adapter.py --self-test` **`PASS`**.

2. **Honest 4-Mode AST Mutation Audits & Closed `conformance/floor.json`:**
   - Verified `_verify_worker_units_baseline` (`tools/mutation_audit.py:1446-1492`) executes every distinct forked worker unit (`trace-01..04`, `negative_semantic_fixtures`, `refusal-coverage-matrix`, `security-conformance`) on unmodified source before mutating.
   - Verified `6/6` closed `conformance/floor.json` fail-closed probes (missing file, unknown target, missing required `vectors_only` mode, unknown bucket, site-count floor violation, unknown `vectors_only` mode): all exited `rc = 1`.
   - Local `--list-sites` enumerated **`5,179` sites** matching `conformance/floor.json` exactly.
   - **Local Execution Results (`12` workers, `--strict-semantic`):**

   | Audit Run | Target / Mode | Killed / Total | Kill % | `floor.json` Min | `sem_fail` | `exc` | `tmo` | `surv` | Verdict |
   | --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
   | **Full (`3596.8s`)** | **ALL (`adapter`+`ref`+`verifier`)** | **`5,179 / 5,179`** | **`100.00%`** | `100.0%` | `5,179` | `0` | `0` | `0` | **PASS** |
   | Full | `tools/nc_rpc_adapter.py` (3 modes) | `177 / 177` | `100.00%` | `100.0%` | `177` | `0` | `0` | `0` | **PASS** |
   | Full | `tools/seallink_ref.py` (4 modes) | `1,257 / 1,257` | `100.00%` | `100.0%` | `1,257` | `0` | `0` | `0` | **PASS** |
   | Full | `tools/seallink_verifier.py` (4 modes) | `3,745 / 3,745` | `100.00%` | `100.0%` | `3,745` | `0` | `0` | `0` | **PASS** |
   | **`--vectors-only` (`478.3s`)** | **`verifier` (aggregate)** | **`3,120 / 3,745`** | **`83.31%`** | `83.0%` | `3,120` | `0` | `0` | `625` | **PASS** |
   | `--vectors-only` | `verifier / boundary` | `382 / 419` | `91.17%` | `91.0%` | `382` | `0` | `0` | `37` | **PASS** |
   | `--vectors-only` | `verifier / logic` | `891 / 1,040` | `85.67%` | `85.2%` | `891` | `0` | `0` | `149` | **PASS** |
   | `--vectors-only` | `verifier / refusal-return` | `1,070 / 1,396` | `76.65%` | `76.2%` | `1,070` | `0` | `0` | `326` | **PASS** |
   | `--vectors-only` | `verifier / wrong-code` | `777 / 890` | `87.30%` | `87.0%` | `777` | `0` | `0` | `113` | **PASS** |
   | **`--vectors-only`** | **`ref` (aggregate)** | **`321 / 1,257`** | **`25.54%`** | `25.0%` | `321` | `34`* | `0` | `902` | **PASS** |
   | `--vectors-only` | `ref / boundary` | `99 / 322` | `30.75%` | `30.5%` | `99` | `13`* | `0` | `210` | **PASS** |
   | `--vectors-only` | `ref / logic` | `72 / 249` | `28.92%` | `28.5%` | `72` | `5`* | `0` | `172` | **PASS** |
   | `--vectors-only` | `ref / refusal-return` | `110 / 500` | `22.00%` | `21.5%` | `110` | `16`* | `0` | `374` | **PASS** |
   | `--vectors-only` | `ref / wrong-code` | `40 / 186` | `21.51%` | `21.0%` | `40` | `0` | `0` | `146` | **PASS** |

   *\*Under `--strict-semantic`, the 34 `ref` exception outcomes are properly counted as NOT killed (`not_killed = 936 = 902 survived + 34 exception`), confirming strict-semantic honesty.*

3. **Regtest Artifacts Verification (`conformance/traces-regtest/` & `conformance/p2a-regtest/`):**
   - `conformance/p2a-regtest/`: `sha256sum -c SHA256SUMS` **PASS**; git tree hash `2e513a722d7f0cd900a13aece0f31289349f2a5b` verified untouched.
   - `conformance/traces-regtest/`:
     - `sha256sum -c SHA256SUMS` **PASS**.
     - `python3 conformance/traces-regtest/run_traces_regtest.py --self-check` **PASS**.
     - `21/21` `artifact_sha256` entries independently verified against tracked files.
     - `19/19` non-reserved v1.0 `SLNK OP_RETURN` action bytes (`0x01`–`0x14` excl. `0x06`) independently decoded across `78` raw transactions.
     - `README.md` accurately documents `v1.0.0-draft.22` (`110` live `Tier1Verifier` verdicts + `4` `offline_supplementary_checks`, `final_tip_height: 1374`, `1447.85 s`).

---

### 4.3 Scope 3A: 41-File Dual-Digest RC1 & Promotion Gate Dry-Run Proof
Executed `tools/verify_rc1_gate.py` in fresh isolated clones with synthetic OpenSSH Ed25519 keypairs across `v1.0.0-draft.22`, `v1.0.0-rc1`, `v1.0.0-rc.1`, and `v1.0.0`:

| Dry-Run Case | Expected | Actual | Evidence |
| --- | :-: | :-: | --- |
| `v1.0.0-draft.22 --skip-if-draft` | PASS (`rc=0`) | **PASS (`0`)** | Draft tag skips cleanly |
| `v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0` with `--skip-if-draft` & no manifest | FAIL CLOSED (`rc=1`) | **FAIL CLOSED (`1`)** | 3/3 non-draft tags enforced |
| Valid distinct Go + Rust principals & disjoint Ed25519 keys (`v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0`) | PASS (`rc=0`) | **PASS (`0`)** | 3/3 tags verified; 41 normative files hashed |
| Single principal attesting both `go` and `rust` | FAIL CLOSED (`rc=1`) | **FAIL CLOSED (`1`)** | Rejected distinct-principal check |
| Two distinct principals sharing 1 SSH public key | FAIL CLOSED (`rc=1`) | **FAIL CLOSED (`1`)** | Rejected disjoint-key-set check |
| Reused `ALLOWED_SIGNERS` release key in `implementer-signers` | FAIL CLOSED (`rc=1`) | **FAIL CLOSED (`1`)** | Rejected release-signer separation check |
| Non-40-lowercase-hex `repo_commit` (`short7`, `upper40`, `nonhex40`) | FAIL CLOSED (`rc=1`) | **FAIL CLOSED (`1`)** | 3/3 rejected by schema & gate |
| Synthetic 41-file `v1.0.0-rc1 -> v1.0.0 --promoted-from` (metadata-only label bump) | PASS (`rc=0`) | **PASS (`0`)** | Raw `normative_tree_sha256` changed (`7dd4913a...` -> `b5d2a120...`); `normative_content_sha256` byte-identical (`c69cebabaea0638ba5f2722631e7c247cf14bc2708322491e33777fdb7f5c7ca`) |
| **1-byte tampering in EVERY ONE of the 41 normative files** (incl. 17th schema `conformance/schemas/independent-verification.schema.json`) | **41/41 FAIL CLOSED (`rc=1`)** | **41/41 FAIL CLOSED (`1`)** | Verified on BOTH `--promotion-only` and full gate |

Workflow symmetry verified: both `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml` extract `tools/verify_rc1_gate.py`, `ALLOWED_SIGNERS`, and `conformance/implementer-signers` strictly from `origin/main` (zero historical-tag code execution).

---

### 4.4 Scope 3B: Live Supply-Chain, Historical Archive & Ops Posture Audit
1. **Local Bundle Build vs. Immutable GitHub Release `v1.0.0-draft.22`:**
   - GitHub Release metadata: `published_at = 2026-12-06T00:54:48Z`, `target_commitish = 20750efe02d677e7ec7922bb781577bebe9f4c81`, **`immutable = true`**, `prerelease = true`, `draft = false`.
   - `seallink-spec-v1.0.0-draft.22.md`: **`1,575,966 B`**, `sha256 = 9a70e9d86fbda97c4ad141b1b9e4b4118b4342f0fd1c508649a285f376039774` — **byte-identical** between local build, GitHub Release, and CI `seallink-site` artifact.
   - `seallink-spec-v1.0.0-draft.22.html`: **`2,157,130 B`**, `sha256 = 99b698c45c840c8649f1d4a0af45a3d98efe84de341316a466f86268a3d2d1ef` — **byte-identical** between local build, GitHub Release, and CI `seallink-site` artifact.
2. **Historical Archives Parity (`v1.0.0-draft.2` & `v1.0.0-draft.3..draft.21`):**
   - **Live `https://seallink.org/`** (currently running `draft.21` build due to `F-01`):
     - `v1.0.0-draft.3..draft.16` and `v1.0.0-draft.18..draft.21` (`18` releases, `36` `.md`+`.html` files; `draft.17` has no GitHub Release): **36/36 SHA-256 byte-identical** to GitHub Releases.
     - `v1.0.0-draft.2` `.md`: currently shows legacy 88-byte mismatch (`441,471 B` vs `441,383 B`), which is **already fixed (`441,383 B`, `1521cfe55d...`) in the undeployed `draft.22` `seallink-site` artifact (`39/39` exact matches)**.
3. **Cloudflare Edge Injection & Multi-User-Agent Check (Live `https://seallink.org/`):**
   - Zero Cloudflare Web Analytics beacons (`cloudflareinsights` / `beacon.min.js`) and zero Email Obfuscation (`__cf_email__` / `email-protection`) observed on live `/` and `/decisions/`.
   - Multi-UA HTTP status on `https://seallink.org/`:
     - `curl`: **`200`** (`39,150 B`)
     - `Chrome`: **`200`** (`39,150 B`)
     - `python-requests`: **`200`** (`39,150 B`)
     - `Go-http-client`: **`200`** (`39,150 B`)
     - `reqwest`: **`200`** (`39,150 B`)
     - `Python-urllib`: `403` / Cloudflare `error code: 1010` *(noted separately as Cloudflare platform-layer default User-Agent filtering, not a SealLink site or protocol defect)*.
4. **GitHub `OP-01` Governance Posture *(strictly Ops Status — NOT a protocol defect)*:**
   - **Immutable Releases:** Enabled (`immutable: true` verified on `v1.0.0-draft.21` and `v1.0.0-draft.22`).
   - **Ruleset `28805408` ("Protect immutable release tags", `refs/tags/v*`):** Enforces deletion, non-FF, creation, update, `required_signatures`, `required_linear_history`.
   - **Ruleset `28805365` ("Protect main", `~DEFAULT_BRANCH`):** Enforces deletion, non-FF, `required_signatures`, `required_linear_history`, PR (`required_approving_review_count: 0`, `require_extra_approval_for_unattributed_changes: true`), and `required_status_checks` (`Spec Lint...` + `Portable Verifier Aggregate Floor Gate (>= 83.0%)`, `strict_required_status_checks_policy: false`).
   - **Environment `production`:** Custom tag deployment policy `v*` only (`can_admins_bypass: true`).
