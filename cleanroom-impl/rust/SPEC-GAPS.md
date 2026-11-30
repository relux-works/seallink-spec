# SealLink v1.0.0-draft.16 Clean-Room Conformance Audit & `SPEC-GAPS.md` (Rust)

- **Target Specification:** SealLink `v1.0.0-draft.16` (`draft16-audit-unsigned`, base commit `5a33f315939b85a7c750747fd039f48c3cbe2cb9`)
- **Implementation Language / Crate:** Rust (`cleanroom-impl/rust/`, Rust edition 2024, `rustc 1.100.0`)
- **Air-Gap Compliance:** Implemented strictly from normative inputs (`CONFORMANCE.md`, `spec/SPEC-00..07-*.md`, `profiles/PROFILE-*.md`, `registry/*.json`, `schemas/*.schema.json`, `conformance/schemas/chainview.schema.json`, `vectors/RUNNERS.md`, and `vectors/*.json`). Zero access to `tools/*.py`, `conformance/traces-regtest/*.py`, `CHANGELOG.md`, `archive/`, or git commit history/diffs.
- **Test Execution Command:**
  ```bash
  cd cleanroom-impl/rust && cargo test --release
  ```

---

## 1. Vector Suite Conformance Summary (Zero Skipped Cases)

All **9 executable vector suites** pass **100%** in release mode with **0 failures**, **0 ignored/skipped cases**, and **0 compiler warnings**.

| # | Vector Suite | Scope / Sub-Checks | Passed | Failed | Skipped | Status | Spec Ambiguities? |
| :-: | --- | --- | :-: | :-: | :-: | :-: | --- |
| 1 | `vectors/wire-jcs-and-hashes.json` | JCS (`5` pos / `27` neg), `clause_commitment`, `journal_commit_vectors` (`c0` + `2` steps), 3 hashes & `SignatureSet` (`2` pos / `9` neg), `device_signature_algorithms` (`5` algs incl. `webauthn-fido2` gate), `ed25519_speccheck` (`4` + mixed-order `R`), `x25519` (`9`), `sshsig`, `fsverity-sha256` (`4`), `loc_type_frames` (`6`), `log_id` (`2`), `log_entry_digests` (`3`), RFC 9162, salted sparse Merkle (`4`, `D = 16/20/34` incl. index `> 2^32`), SMT-256 (`2`), `CAuxPow` parent rejection | **100%** (all sections) | 0 | 0 | **PASS** | Clean on all crypto/JCS/Merkle/PoW primitives; see `SPEC-GAP-10` for stripped `journal_commit_vectors` entries |
| 2 | `vectors/ledger-scripts-and-opreturn.json` | `script_policies` (`11`), `bip68_csv_golden` (`7`), `opreturn_frames` (`19`), `opreturn_criticality` (`7`), `opreturn_ignored` (`1`), `opreturn_negative` (`6`), `namecoin_prefix_scripts` (`4` pos / `2` neg), `namecoin_consensus_retargets` (`3`), `merkle_batch_0x02` (`5` proofs + tampered), `cpfp_anchor` | **100%** (all sections) | 0 | 0 | **PASS** | **None — 100% clean, zero ambiguities** |
| 3 | `vectors/constraints-and-schemas.json` | `predicate_matches` (`15`), `predicate_narrowing` (`12`), `negative_schema_fixtures` (`4`), `negative_semantic_fixtures` (`3`), `negative_guardian_consistency_fixtures` (`8`) | **42 / 42** | 0 | 0 | **PASS** | Minor suite grouping note (`SPEC-GAP-12`) |
| 4 | `vectors/refusal-coverage-matrix.json` | All `90` registered refusal codes across `15` runners | **90 / 90** | 0 | 0 | **PASS** | See `SPEC-GAP-02`, `SPEC-GAP-04` |
| 5 | `vectors/security-conformance.json` | All `1,399` cases across `42` runners and all `6` modules (`core`: `1081`, `artifact-notarization`: `120`, `bearer-sessions`: `60`, `federated-screening`: `53`, `service-migration`: `43`, `webauthn-fido2`: `42`) | **1,399 / 1,399** | 0 | 0 | **PASS** | See `SPEC-GAP-01` through `SPEC-GAP-11` |
| 6 | `vectors/trace-01-mail-offline-revoke.json` | `4` sequential steps (offline delegation, `mail/read` admit + `mime_sha256`, `where` refusal, mempool seal spend, durable `GRANT_CLOSED`, exact journal commitments) | **4 / 4** | 0 | 0 | **PASS** | See `SPEC-GAP-04`, `SPEC-GAP-07` |
| 7 | `vectors/trace-02-guardian-succession-assent.json` | `stage_0`, `stage_1`, `stage_2`, `roster_transition`, `3` `assent_verdicts`, `co_tenant_same_role_contract`, `name_recovery_positive_traces` (both branches) | **100%** (all stages) | 0 | 0 | **PASS** | See `SPEC-GAP-04` |
| 8 | `vectors/trace-03-delegation-pool-single-use.json` | `r85_aggregate_budget`, `r85_negative_parent`, `r86_negative_parent`, `atomic_quota_rollback`, `child_1_trace` (single-use crash/restart/replay & exact journal commitments), `child_2_issuer_revocation` | **100%** (all stages) | 0 | 0 | **PASS** | See `SPEC-GAP-04` |
| 9 | `vectors/trace-04-agent-guardian-intake.json` | `4` sequential steps (`agent/guardian-message` ward intake, exact journal commitments, `AuthorityFrame` verification, downgraded quorum refusal) | **4 / 4** | 0 | 0 | **PASS** | See `SPEC-GAP-04` |

**Suites with zero specification ambiguities:** `vectors/ledger-scripts-and-opreturn.json` passed 100% cleanly on first derivation directly from `SPEC-02`, with zero ambiguities or undocumented edge cases. All cryptographic, JCS, `ed25519` cofactorless, `ssh-ed25519`, `webauthn-fido2`, `x25519`, `fsverity-sha256`, sparse masked salted Merkle (`D = 16, 20, 34`), RFC 9162, SMT-256, and `CAuxPow` primitives in `vectors/wire-jcs-and-hashes.json` likewise matched `SPEC-01`, `SPEC-02`, `SPEC-03`, and `SPEC-05` verbatim.

---

## 2. Ranked `SPEC-GAP` Findings

Findings are ranked strictly by severity (`BLOCKER` / `HIGH` / `MEDIUM` / `LOW`). Zero `BLOCKER` gaps prevented protocol implementation, while **4 `HIGH`**, **7 `MEDIUM`**, and **1 `LOW`** concrete ambiguities/contradictions forced empirical derivation from the conformance vectors.

---

### `SPEC-GAP-01` (`HIGH`): `SPEC-03 §3.1` Contradicts Conformance Vectors on `"migration-accept"` Signer Key (`link.grant` vs. `manifest.service.receipt_key`)

- **Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §3.1, line 103 (`statement_kind` signer matrix):
    `| "migration-accept" | link.grant (bip340 SignatureSet) ONLY — NEVER device key |`
  - `spec/SPEC-07-services-and-portability.md` §2.2 item 4(d), line 43: states *"Verified `dest_executor`-signed `seallink-statement/1` (`statement_kind = "migration-accept"`...)"* without naming which key signs it.
- **Exposing Vectors (`vectors/security-conformance.json`, runner `migration`):**
  - `d7-obj-migration-4step-cutover-admit`
  - `d8-2a-migration-activate-full-proofs-admit`
  - `d8-mk-2a-migration-assent-exact-iat-admit`
  - `d10-h14-migration-spent-predecessor-seal-and-fence-admit`
  - `d10-l1-migration-exact-depth-predecessor-spend-admit`
- **Mismatch Observed:**
  In all 5 positive `migration` vectors, `dest_accept_stmt` (`statement_kind = "migration-accept"`) is signed by `dest_executor`'s **`manifest.service.receipt_key`**, NOT `link.grant`. In fact, `id/mail-host-b`'s on-chain Namecoin name value (`{"m":{"h":"...","s":1}}`) omits `link.grant` entirely. Strictly enforcing `SPEC-03 §3.1` line 103 rejects all 5 positive cut-over vectors.
- **Minimal Concrete Spec Patch:**
  Update `spec/SPEC-03-identity-and-custody.md` §3.1 line 103 and `spec/SPEC-07-services-and-portability.md` §2.2 item 4(d) to align on one signer key — specifically, change `"migration-accept"` Permitted Signer in `SPEC-03 §3.1` line 103 to **`Incoming destination service.receipt_key (bip340 SignatureSet) ONLY (matching migration-fence symmetry) — NEVER device key`** (or explicitly state `service.receipt_key` with fallback to `link.grant` if both are intended, and document the exact rule in `SPEC-07 §2.2` item 4(d)).

---

### `SPEC-GAP-02` (`HIGH`): `SPEC-02 §2.2` `ChainView.blocks[block_hash] == confirmed_height` Mandate Contradicts 50+ Conformance Fixtures

- **Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §2.2, line 65:
    *"Every confirmed tx MUST carry `confirmed_height` (`uint53`, omitted — NEVER `null` — on unconfirmed mempool txs), verify `confirmations >= 1` and `blocks[block_hash] == confirmed_height` (adapters MUST populate `blocks[block_hash] = confirmed_height` for **ALL** confirmed transactions included in `txs` so reorg checks never mistake a confirmed block for orphaned)"*
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewTx`
- **Exposing Vectors:**
  - `vectors/refusal-coverage-matrix.json`: `LOG_ENTRY_REVOKED`
  - `vectors/security-conformance.json`: `d11-0x14-checkpoint-seq1-admit`, `d11-0x14-checkpoint-seq2-admit`, `d11-0x14-checkpoint-seq4-handover-admit`, `d11-fraud-*`, `d11-notary-act-artifact-log-tracked-admit`, `d11-release-log-tracked-admit`, `d13-h7b-*`, `d15-cred-log-tracked-*`, `d16-h02-*` (50+ cases across `log_checkpoint`, `log_fraud`, `credential`, `notary_act`, `release`, `artifact_ticket`).
  - Related partial-fixture omissions: `d7-obj-termination-party-signed-0x08-admit` omits both `tx.inputs` and `seal_out.spent_by_txid` on its `0x08` spend tx; `d10-l1-federation-ward-screening-admit` omits output `"1"` on `seal_tx` despite `issuance_tx` spending `(seal_txid, 1)`.
- **Mismatch Observed:**
  In 50+ passing conformance fixtures, confirmed transactions in `chain.txs` omit their `block_hash` from `chain.blocks` altogether; additionally, `seq = 2` `0x14` checkpoint fixtures carry a synthetic `block_hash` at `confirmed_height = 749990` while `chain.blocks` maps a *different* `recent_block` hash to height `749990`. Implementing `SPEC-02 §2.2` line 65 literally (rejecting any confirmed tx whose `block_hash` is absent from `chain.blocks`, or whose height collides with an unrelated `blocks` entry) breaks 50+ conformance cases. To pass, a verifier can only reject `tx.block_hash` when `blocks.get(tx.block_hash)` is present and maps to a different height (`blocks[bh] != confirmed_height`).
- **Minimal Concrete Spec Patch:**
  1. Either regenerate the conformance fixtures so `chain.blocks` faithfully maps every confirmed `tx.block_hash -> confirmed_height` (with distinct hashes per height) and `d7-obj-termination` / `d10-l1-federation-ward-screening` populate complete `inputs` / linkage outputs; **or**
  2. Document explicitly in `SPEC-02 §2.2` and `conformance/schemas/chainview.schema.json` that `tx.block_hash` is checked against `chain.blocks` ONLY when `blocks` contains `tx.block_hash` (with absence treated as unchallenged in synthetic ChainView snapshots, while production Tier 1 adapters enforce `getblockhash(h) == block_hash`).

---

### `SPEC-GAP-03` (`HIGH`): `SPEC-06 §5` Leaves `session_id` Unspecified ("mint a fresh `session_id`") While Vectors Hardcode `object_id(session_open)`

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5 item 1 (`op = "open"`), line 173:
    *"mint a fresh `session_id` and a 32-byte CSPRNG bearer token..."*
  - `schemas/invocation.schema.json#/$defs/JournalReservationLine` (lines 482–500) & `JournalEntry(kind = "session-use")` (lines 745–768)
- **Exposing Vectors (`vectors/security-conformance.json`, runner `session_lifecycle`):**
  - `d7-obj-session-open-full-lifecycle-admit`
  - `d8-2a-session-use-durable-restart-and-non-widening-extend`
  - `d9-m7-bearer-session-close-by-issuer-and-auto-token-admit`
  - `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit`
- **Mismatch Observed:**
  1. `SPEC-06 §5` states "mint a fresh `session_id`", implying a server-generated CSPRNG ID. However, all 4 multi-step `session_lifecycle` vectors pre-compute `session_id` deterministically as `object_id(session_open) = SHA256(canonical_JCS(session_open.payload))` and hardcode that exact hex string in subsequent `extend`/`close` envelopes and `check_balances` (`scope = "session:<session_id>"`). Any implementation that mints a random `session_id` fails all 4 vectors.
  2. In `schemas/invocation.schema.json#/$defs/JournalReservationLine`, there is no `session_id` property; when `account == "session"`, `debits[]` inside `session-use` must overload the `grant_id` field to store `session_id` (so replay reconstructs `session:<session_id>` balances). This overloading is undocumented.
- **Minimal Concrete Spec Patch:**
  In `SPEC-06 §5` item 1 (`op = "open"`), replace *"mint a fresh `session_id`"* with **`derive session_id = object_id(session_open) = SHA256(canonical_JCS(session_open.payload))`**, and add a normative note on `JournalReservationLine` (`schemas/invocation.schema.json`) clarifying that `grant_id` carries `session_id` when `account == "session"`.

---

### `SPEC-GAP-04` (`HIGH`): Underspecified Runner Fixture ABIs, Undocumented Post-Condition Enums, and Unspecified `trace-01..04-*.json` Schemas

- **Normative Citations:**
  - `schemas/runner-contract.schema.json`
  - `vectors/RUNNERS.md` §3–§4
  - `vectors/trace-01-mail-offline-revoke.json`, `vectors/trace-02-guardian-succession-assent.json`, `vectors/trace-03-delegation-pool-single-use.json`, `vectors/trace-04-agent-guardian-intake.json`
- **Exposing Vectors:**
  - `origin_status` post-conditions (`expect_recovery_outcome` / `expect_rebind_outcome`): `d10-h6-*`, `d13-h1b-*`, `d13-mk-*`, `d14-*`
  - `invocation` CAS fault injection (`write_race`): `d8-mk-write-race-cas-fenced`, `d8-mk-write-race-cas-lost`, `d8-mk-write-race-value-error-wire-size`
  - `session_lifecycle`: `d9-m7-bearer-session-close-by-issuer-and-auto-token-admit`, `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit`, `d10-h9-*`
  - `bundle.grants` dual encoding: array `[grant, ...]` vs. map `{grant_id: grant}` across `invocation` and `session_lifecycle`
  - All 4 `vectors/trace-01..04-*.json` suites
- **Mismatch Observed:**
  1. `schemas/runner-contract.schema.json` leaves complex inputs (`bundle`, `journal`, `executor_cfg`, `log_ctx`, `expected_child_binding`, `policy`, `peer_ctx`, `steps[]`) as unconstrained `{}`.
  2. `origin_status` tests assert undocumented string enums for `expect_recovery_outcome` and `expect_rebind_outcome`: `{"cancelled_restored", "promoted", "rejected", "aborted_b2_invalid", "intercepted_by_0x0c", "awaiting_activation", "unknown_stalled"}` — none of these strings appear in `SPEC-04` or `vectors/RUNNERS.md`.
  3. `vectors/RUNNERS.md` §4.6 lists `write_race` on `invocation` without documenting its three string values (`"fence"` -> `JOURNAL_FENCED`, `"drift"` -> `JOURNAL_LOST`, `"value_err"` -> `WIRE_SIZE`).
  4. `session_lifecycle` `session_open` steps pass undocumented `bearer_token` and `expect_bearer_token` fields, and `bearer_session` steps pass `expect_debit_count`.
  5. `vectors/trace-01..04-*.json` have zero schema or runner documentation in `vectors/RUNNERS.md` or `schemas/runner-contract.schema.json`; each file uses a different ad-hoc JSON layout (e.g., `trace-01` wraps `recipient_manifest` inside `{object, canonical_jcs, content_addr}` whereas `invocation` bundles pass raw objects).
- **Minimal Concrete Spec Patch:**
  1. Add closed `$defs` to `schemas/runner-contract.schema.json` for `Bundle`, `JournalInit`, `ExecutorCfg`, `LogCtx`, `FederationPolicy`, `FederationPeerCtx`, `SessionStep`, `MultiStepJournalStep`, `write_race` enum (`["fence", "drift", "value_err"]`), and `origin_status` outcome enums (`["cancelled_restored", "promoted", "rejected", "aborted_b2_invalid", "intercepted_by_0x0c", "awaiting_activation", "unknown_stalled"]`).
  2. Standardize `bundle.grants` to a single representation (or explicitly document array-or-map acceptance in `RUNNERS.md` §3).
  3. Add a §5 section to `vectors/RUNNERS.md` specifying the verification contract and structure for `trace-01..04-*.json`.

---

### `SPEC-GAP-05` (`MEDIUM`): `schemas/invocation.schema.json` Omits `outcome == "uncertain" => released == "0"` Rule Tested as Step 8 `WIRE_MEMBER`

- **Normative Citations:**
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (lines 601–626)
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 8
- **Exposing Vectors (`vectors/security-conformance.json`):**
  - `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` (`raw_wire`)
  - `d16-mut-journal-uncertain-settlement-released-nonzero-refuse` (`journal_entry_wire`)
- **Mismatch Observed:**
  Both vectors expect standalone wire validation (`verify_wire_bytes` / `FencedJournal.append`) to fail with Step 8 **`WIRE_MEMBER`** when a `seallink-journal-entry/1` (`kind == "settlement"`) has `body.outcome == "uncertain"` and any `body.settlements[]` item has `released != "0"`. However, `schemas/invocation.schema.json` contains no `if/then` schema constraint restricting `released` to `"0"` for `outcome == "uncertain"`, so a Draft 2020-12 schema validator compiled directly from the normative schema accepts both payloads unless a hardcoded post-schema rule is added.
- **Minimal Concrete Spec Patch:**
  Add to `body` of the `kind == "settlement"` branch in `schemas/invocation.schema.json#/$defs/JournalEntry`:
  ```json
  "allOf": [
    {
      "if": { "properties": { "outcome": { "const": "uncertain" } } },
      "then": {
        "properties": {
          "settlements": {
            "items": { "properties": { "released": { "const": "0" } } }
          }
        }
      }
    }
  ]
  ```

---

### `SPEC-GAP-06` (`MEDIUM`): Undocumented or Spec-Contradicting Refusal-Code Mappings Across `bearer_session`, `federation`, `journal` Partition, `statement`, and `auth_upgrade`

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 5 (line 140), §5 (lines 176–181), §6 item 1 (line 190)
  - `spec/SPEC-07-services-and-portability.md` §3 (line 53)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.1 (`SL-ORIG-006`) / `spec/SPEC-03-identity-and-custody.md` §5
- **Exposing Vectors (`vectors/security-conformance.json`):**
  - `bearer_session` / `session_lifecycle`: `d7-bnd-6b-session-open-and-bearer-all-boundaries-admit`, `d8-mk-2a-bearer-session-*`, `d9-m7-bearer-session-contract-seal-live-then-spent`, `d10-b2-bearer-*`, `d10-h9-bearer-args-schema-*`, `d10-h10-bearer-contract-exact-not-after-height-refuse`, `d10-l1-bearer-*`, `d12-h5-bearer-session-recent-block-reorg-refuse`, `d15-bearer-session-*`, `d16-bnd-bearer-session-*`, `d16-bnd-session-issuance-anchor-*`, `d16-mut-session-executor-ref-all-refusal-paths`
  - `federation`: `d16-mut-federation-missing-contract-refuse`, `d16-mut-federation-missing-framework-contract-refuse`, `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse`, `d16-bnd-federation-recent-block-eq-anchor-height-refuse`
  - `invocation`: `d16-b09-journal-cross-chain-genesis-mismatch`
  - `assent` vs `statement`: `branch-ward-gc-wrong-ward-name` vs `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse`
  - `auth_challenge` vs `auth_upgrade`: `bnd-auth-challenge-exp-eq-iat-refuse` / `d7-bnd-auth-challenge-exp-eq-iat-refuse` vs `d7-bnd-auth-upgrade-exp-eq-iat-refuse`
- **Mismatch Observed:**
  1. **`verify_bearer_session` (`SPEC-06 §5`):** The spec says to *"re-run live §4 backing-grant verification"* and explicitly cites `CRED_ISSUER_CLOSED` before `NAME_ROLE_CHANGED` (line 177), yet the conformance vectors collapse all backing-grant liveness/window/seal/anchor/role-rotation/`0x0b`/stop-coin/`recent_block`-reorg failures (`GRANT_WINDOW_CLOSED`, `SEAL_SPENT`, `NAME_ROLE_CHANGED`, `CRED_ISSUER_CLOSED`, `GRANT_ROW_STOPPED`, `CHAIN_FRAME_INVALID`, `CHAIN_TX_CONSTRUCTION`) into **`SESSION_INVALID`**, while preserving `GRANT_EXECUTOR_MISMATCH`, `SERVICE_PROVIDER_UNBOUND`, `MANIFEST_UNAVAILABLE`, `NAME_NOT_FOUND`, `CONTRACT_CONFIG_MISMATCH`, `WIRE_MEMBER`, `INVOKE_CONSTRAINT_FAILED`, `QUOTA_EXCEEDED`, and `QUOTA_CLOCK_REGRESSION`. Furthermore, non-object `arguments` returns `SESSION_INVALID`, whereas object `arguments` failing profile schema returns `WIRE_MEMBER`.
  2. **`verify_federation_disclosure` (`SPEC-07 §3`):** Line 53 explicitly lists `-> CONTRACT_NOT_PRESENTED / CONTRACT_ID_MISMATCH / SEAL_SPENT / GRANT_WINDOW_CLOSED / CONTRACT_TERMS_MISMATCH` for contract checks (and `SPEC-02 §4` specifies `CHAIN_RECENCY_INVALID` for `A <= R`), yet the 3 `d16-*-federation-*contract*` vectors expect **`FEDERATION_POLICY_DENIED`**, and `d16-bnd-federation-recent-block-eq-anchor-height-refuse` expects **`CHAIN_FRAME_INVALID`** (whereas missing `recent_block` in `d12-mut-fed-missing-recent-block-recency-invalid` expects `CHAIN_RECENCY_INVALID`).
  3. **Journal partition mismatch (`SPEC-06 §4` Step 5 vs `§6` item 1):** Step 5 line 140 mandates `JOURNAL_LOST` for `(network, genesis)` partition mismatch, while `§6` item 1 says `CHAIN_MISMATCH / JOURNAL_LOST`, and `d16-b09-journal-cross-chain-genesis-mismatch` requires **`CHAIN_MISMATCH`**.
  4. **Cross-entry-point minor divergences:** `guardian_context.ward_name` mismatch expects `ORIGIN_UNVERIFIED` in `verify_assent` (`branch-ward-gc-wrong-ward-name`) vs `GUARDIAN_QUORUM_UNMET` in `verify_statement(identity-link)` (`d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse`); `expires_at == issued_at` expects `AUTH_CHALLENGE_EXPIRED` in `verify_auth_challenge` vs `AUTH_CHALLENGE_INVALID` in `verify_auth_upgrade`.
- **Minimal Concrete Spec Patch:**
  1. Add an explicit refusal-mapping table in `SPEC-06 §5` listing which backing-grant errors collapse to `SESSION_INVALID` vs. propagate verbatim, and specify `recent_block` height change relative to persisted `root_recent_height` -> `SESSION_INVALID`.
  2. Align `SPEC-07 §3` line 53 with the `d16-*-federation-*` contract/recency refusal codes (or update the 4 vectors to match `SPEC-07 §3`).
  3. Update `SPEC-06 §4` Step 5 line 140 to state `(network, genesis) partition match (CHAIN_MISMATCH), then journal_id match (JOURNAL_LOST)`.
  4. Document the exact refusal code for `ward_name` mismatch in `SPEC-03 §3.1` (`identity-link`) and for `expires_at <= issued_at` in `SPEC-03 §5` (`auth-challenge` vs `auth-upgrade`).

---

### `SPEC-GAP-07` (`MEDIUM`): Ambiguous `manifest-head` Journal Emission During `verify_invocation`

- **Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §3.2 (`SL-IDEN-008`, lines 132–135)
  - `spec/SPEC-06-grants-and-delegation.md` §2.2 & §4 Step 12 (line 164) & §6 item 1 (line 190)
- **Exposing Vectors:**
  - `vectors/trace-01-mail-offline-revoke.json` (step 1 expects `reservation` at `pos = 1` with exact `c_after`)
  - `vectors/security-conformance.json`: `d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay` (`expect_total_entries = 2`: 1 reservation + 1 settlement) vs. `d14-b11-manifest-per-set-rollback-and-removed-sets-replay` (expects `manifest-head` persistence on explicit `manifest` resolution steps)
- **Mismatch Observed:**
  `SPEC-03 §3.2` and `SPEC-06 §6` require persisting `manifest-head` entries in `FencedJournal`, while `SPEC-06 §2.2` and `§4` Step 12 require Phase-1 `verify_invocation` to emit a single atomic `reservation` entry. If `resolve_manifest` appends a `manifest-head` entry while verifying `recipient_manifest` / `holder_manifest` inside `verify_invocation`, `trace-01` step 1 fails journal commitment verification (`pos = 2` instead of `1`) and `d8-r3-b2` fails `expect_total_entries = 2`.
- **Minimal Concrete Spec Patch:**
  Clarify in `SPEC-03 §3.2` and `SPEC-06 §4` Steps 10d/11a that `verify_invocation` verifies manifests read-only against any already-persisted `manifest-head` watermarks (enforcing `MANIFEST_ROLLBACK`) without appending `manifest-head` entries inside the Phase-1 invocation transaction; `manifest-head` entries are appended only by explicit manifest-sync / `resolve_manifest` maintenance operations.

---

### `SPEC-GAP-08` (`MEDIUM`): `predecessor_chain[]` Ordering Unspecified in `SPEC-05 §6` and `schemas/log.schema.json`

- **Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6
  - `schemas/log.schema.json`
  - `vectors/RUNNERS.md` §4.5 (`log_checkpoint`)
- **Exposing Vectors (`vectors/security-conformance.json`, runner `log_checkpoint`):**
  - `d11-0x14-handover-*`, `d15-0x14-predecessor-chain-*`
- **Mismatch Observed:**
  Neither `SPEC-05 §6` nor `vectors/RUNNERS.md` specifies whether `predecessor_chain[]` is ordered newest-to-oldest or oldest-to-newest. Conformance fixtures supply `[immediate_predecessor, ..., oldest_ancestor]` (newest-to-oldest), requiring verifiers to iterate in reverse to authenticate handover linkage bottom-up from the oldest ancestor to the current log's `predecessor_log_id`.
- **Minimal Concrete Spec Patch:**
  State explicitly in `SPEC-05 §6` and `vectors/RUNNERS.md` §4.5 that `predecessor_chain[]` is ordered newest-to-oldest (`predecessor_chain[0]` is the immediate predecessor matching `checkpoint.predecessor_log_id`, and `predecessor_chain[k]` precedes `predecessor_chain[k-1]`).

---

### `SPEC-GAP-09` (`MEDIUM`): Empty `OP_0` (0-Byte) Namecoin Name Value in `0x13` `T_offer` Fixtures Contradicts `SPEC-03 §1` / `schemas/name-value.schema.json`

- **Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §1
  - `schemas/name-value.schema.json`
- **Exposing Vectors (`vectors/security-conformance.json`, runners `origin_status`, `name_resolve`):**
  - `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit`
  - `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit`
- **Mismatch Observed:**
  `SPEC-03 §1` and `schemas/name-value.schema.json` define every name value as a JCS JSON object (`<= 520` bytes, minimum `"{}"`). However, these two vectors encode a 0-byte `OP_0` (`0x00`) value push inside intermediate `OP_NAME_UPDATE` `output_script_hex` (`T_offer` / renewal). A strict `parse_name_value` rejects 0-byte non-JSON payloads as `WIRE_SYNTAX` / `NAME_VALUE_INVALID` unless `value.is_empty()` is special-cased as `{}`.
- **Minimal Concrete Spec Patch:**
  Either state explicitly in `SPEC-02 §2.1` / `SPEC-03 §1` that an empty 0-byte (`OP_0`) Namecoin name value push is treated as the empty SealLink object `{}` (carrying no `link` or `m` fields), or update those two fixtures to encode `"{}"` (`0x027b7d`).

---

### `SPEC-GAP-10` (`MEDIUM`): `vectors/wire-jcs-and-hashes.json#journal_commit_vectors` Uses Stripped 3-Field Entries Violating `SPEC-06 §6`

- **Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (line 190)
  - `schemas/invocation.schema.json#/$defs/JournalEntry`
- **Exposing Vector:**
  - `vectors/wire-jcs-and-hashes.json` (`journal_commit_vectors.steps[0..1].entry`)
- **Mismatch Observed:**
  `SPEC-06 §6` item 1 requires every `entry_n` hashed into `c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n))` to be a full schema-valid `seallink-journal-entry/1` containing `type`, `journal_id`, `pos`, `prev_commitment`, `kind`, and `body`. The golden vector `journal_commit_vectors` hashes stripped 3-field objects `{body, kind, pos}` omitting `type`, `journal_id`, and `prev_commitment`. (By contrast, `trace-01`, `trace-03`, `trace-04`, and `security-conformance.json` all hash full 6-field `seallink-journal-entry/1` objects.)
- **Minimal Concrete Spec Patch:**
  Update `vectors/wire-jcs-and-hashes.json#journal_commit_vectors` to use full schema-valid 6-field `seallink-journal-entry/1` objects (recomputing `c_after`), or explicitly annotate `journal_commit_vectors` as testing only the raw `H_tag("seallink-journal/1", ...)` hash-chaining primitive without wire validation.

---

### `SPEC-GAP-11` (`MEDIUM`): Factual Inaccuracies in `vectors/RUNNERS.md` (`migration.mode`, `release` Lifecycles, Runner Counts)

- **Normative Citations:**
  - `vectors/RUNNERS.md` §2 line 54, §4 header line 99, §4.5 line 154, §4.6 header line 160
  - `spec/SPEC-07-services-and-portability.md` §2.2 line 34
  - `spec/SPEC-05-contracts-and-credentials.md` §7 & `schemas/log.schema.json#/$defs/ReleaseRecord`
- **Exposing Vectors:**
  - All `migration` vectors using `mode: "stage"` (e.g., `d7-obj-migration-stage-zero-writes-admit`)
  - All `release` vectors (`schemas/log.schema.json` restricts `ReleaseRecord.lifecycle` strictly to `["eternal", "log_tracked"]`)
- **Mismatch Observed:**
  1. `vectors/RUNNERS.md` §2 line 54 gives the `migration` `mode` enum as `("fence" | "activate")`; the normative enum in `SPEC-07 §2.2` line 34 and all conformance vectors is **`("stage" | "activate")`**.
  2. `vectors/RUNNERS.md` §4.5 line 154 lists `release` lifecycles as `log_tracked / eternal / revocable`, whereas `SPEC-05 §7` and `schemas/log.schema.json` strictly forbid `"revocable"` on `seallink-release/1` (`enum: ["eternal", "log_tracked"]`).
  3. `vectors/RUNNERS.md` §4 line 99 says `(All 44 Runners)` and §4.6 line 160 says `(14 runners)`, whereas §4.6 contains 15 rows and the combined suites (`security-conformance.json` + `refusal-coverage-matrix.json`) contain **45** distinct runner names (`4 + 10 + 3 + 6 + 7 + 15 = 45`).
- **Minimal Concrete Spec Patch:**
  In `vectors/RUNNERS.md`:
  - Line 54: change `("fence" | "activate")` -> `("stage" | "activate")`.
  - Line 154: change `log_tracked / eternal / revocable` -> `log_tracked / eternal`.
  - Line 99: change `44 Runners` -> `45 Runners`; line 160: change `14 runners` -> `15 runners`.

---

### `SPEC-GAP-12` (`LOW`): `vectors/constraints-and-schemas.json#negative_semantic_fixtures` Includes Step 11c Domain Refusal `GRANT_TEXT_FORBIDDEN`

- **Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 (Steps 8, 9a, 9b)
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 11c (line 161)
- **Exposing Vector:**
  - `vectors/constraints-and-schemas.json` (`negative_semantic_fixtures`, id `grant_mechanical_terms_text`)
- **Mismatch Observed:**
  `negative_semantic_fixtures` pairs two `SPEC-01 §7` Step 9b wire-pipeline cases with `grant_mechanical_terms_text` expecting `GRANT_TEXT_FORBIDDEN`, which `SPEC-06 §4` Step 11c specifies as an action-profile / invocation admission check rather than a wire-layer check. Placing it in the wire/schema fixture array can mislead implementers into putting `GRANT_TEXT_FORBIDDEN` inside `SPEC-01 §7` Step 9b instead of `SPEC-06 §4` Step 11c (where `registry/actions.json` action metadata is evaluated).
- **Minimal Concrete Spec Patch:**
  Add an explicit `"stage": "domain_action_check"` annotation (or separate section) to `grant_mechanical_terms_text` in `vectors/constraints-and-schemas.json` clarifying that it tests `SPEC-06 §4` Step 11c rather than `SPEC-01 §7` Step 9b.
