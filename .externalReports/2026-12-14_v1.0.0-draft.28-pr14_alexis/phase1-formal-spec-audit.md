# SealLink v1.0.0-draft.28 — Phase 1: Incremental Formal Spec, Schema & Registry Audit

## 1. Scope & Audited Revision

| Field | Value |
| --- | --- |
| **Target PR / Version** | `relux-works/seallink-spec` PR #14 (`v1.0.0-draft.28`) |
| **Audited Commit** | `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (Git tree `2366c0bf68ed587b0c711a8f2399659be95eb848`) |
| **Baseline Commit** | `v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`, Git tree `d42d7b36c3cc271510377954d64dadacdca163`) |
| **PR Diff Footprint** | `125` files changed (`+10,978 / -3,641` LOC), including post-audit closure commits `ac86af60` and `59b1cd42` |
| **Normative Corpus Audited** | All `53` changed normative/conformance files across `spec/SPEC-00..07`, `profiles/PROFILE-{agent,artifact,mail}-v1`, `schemas/*.schema.json`, `conformance/schemas/*.schema.json`, `registry/*.json`, `CONFORMANCE.md`, and `vectors/RUNNERS.md` |
| **Formal Verification Engine** | Lean 4 `v4.36.0` (`--wfail`, `0` warnings, `0` `sorry`/`admit`/`bv_decide`/`axiom`; `{propext, Classical.choice, Quot.sound}` only) |

### Summary Verdict (Phase 1)

- **Draft.27 `SBUG-001..020` Closure:** **`17/20` CLOSED**, **`1/20` PARTIALLY_CLOSED** (`SBUG-002` `P1` — `SPEC-01:242` fixed, `registry/locator-schemes.json:41,50` left stale), **`2/20` OPEN** (`SBUG-011` `P2`, `SBUG-015` `P2`).
- **New Draft.28 Spec/Schema Defects (`SBUG-D28-001..006`):** **`3 P1`**, **`3 P2`** (`6` total, all independently verified against exact `59b1cd42` anchors and mechanically witnessed in Lean 4 and/or recursive JSON Schema audit).
- **Recommended Action:** Fix the `3` new `P1` spec/schema defects (`SBUG-D28-001..003`) and the `1` remaining `P1` partial closure (`SBUG-002` registry drift) before tagging `v1.0.0-draft.28` (plus the `5` `P2` prose/registry polish items for clean closure).

---

## 2. Draft.27 `SBUG-001..020` Closure Scorecard (`bff37882` -> `59b1cd42`)

| ID | Draft.27 Sev | Status | `59b1cd42` Evidence Anchor | Verification Notes |
| --- | :---: | :---: | --- | --- |
| `SBUG-001` | P1 | **CLOSED** | `spec/SPEC-02-ledger-and-names.md:323`, `spec/SPEC-00-architecture-and-glossary.md:49`, `registry/refusal-codes.json:32` | All three locations now enumerate both non-closing `SEAL_SPENT` cases (foreign `0x11` mismatch and `spend_h <= recovery_boundary_height`). |
| `SBUG-002` | P1 | **PARTIALLY_CLOSED** | Fixed: `spec/SPEC-01-wire-and-crypto.md:242`<br>Stale: `registry/locator-schemes.json:41,50` | `SPEC-01:242` accurately documents the Step 8 (`WIRE_MEMBER`) vs Step 9b.2 (`WIRE_STRING`) `#` split on `LocatorUri`, but `registry/locator-schemes.json:41,50` was NOT updated and still assigns all `LocatorUri` `#` fragments to Step 9b.2 `WIRE_STRING`. Mechanized in `d27_sbug002_registry_locator_residual_witness`. |
| `SBUG-003` | P1 | **CLOSED** | `spec/SPEC-02-ledger-and-names.md:68-69` | Prose updated to match `conformance/schemas/chainview.schema.json`: `txs, blocks (required)`, `history_truncated: bool (optional, defaults to false)`. |
| `SBUG-004` | P1 | **CLOSED** | `spec/SPEC-03-identity-and-custody.md:215` | `root-rotate` now explicitly permits fallback to live rotated `link.grant` after `0x0b` compromise, matching `SPEC-03:110`. |
| `SBUG-005` | P1 | **CLOSED** | `registry/refusal-codes.json:66` | Distinguishes shallow anchor (`CHAIN_DEPTH_INSUFFICIENT`) from missing anchor (`CRED_ANCHOR_MISSING`), matching `SPEC-05:111`. |
| `SBUG-006` | P1 | **CLOSED** | `schemas/invocation.schema.json:132,171-174` | `SessionOpen` now requires `quotas` strictly for `op ∈ {"open", "extend"}` (optional on `"close"`). Mechanically confirmed: `schema-audit` case `DIV-W6-01-SESSION-CLOSE-OMIT-QUOTAS` flipped from `CASE_VIOLATION` (draft.27) to `PASS` (draft.28). |
| `SBUG-007` | P1 | **CLOSED** | `profiles/PROFILE-artifact-v1.md:42` | Adds deterministic precedence: `LOG_COMPROMISED` wins over deferred `"fail"` verdict regardless of notary iteration order. |
| `SBUG-008` | P2 | **CLOSED** | `registry/constraints.json:36,44` | Adds `arg_type == 'string'` guard to `prefix`/`suffix` `narrowing_rule` and `narrowing_parameters`. |
| `SBUG-009` | P2 | **CLOSED** | `spec/SPEC-01-wire-and-crypto.md:126` | Removes `seallink-contract/1` from signed objects and explicitly classifies it as unsigned. |
| `SBUG-010` | P2 | **CLOSED** | `spec/SPEC-01-wire-and-crypto.md:252` | Corrected pointer to `schemas/invocation.schema.json#/$defs/MigrationExportBundle`. |
| `SBUG-011` | P2 | **OPEN** | `spec/SPEC-02-ledger-and-names.md:282` | Still claims `0x02 BATCH_ANCHOR` is *"permitted for **root grants ONLY** — never depth-2 child grants"*, omitting `seallink-assent/1` leaves permitted by `registry/opreturn-actions.json:80,83,133`, `SPEC-04:132`, and `SPEC-05:59`. |
| `SBUG-012` | P2 | **CLOSED** | `spec/SPEC-02-ledger-and-names.md:292` | Splits `0x02`/`0x04`/`0x09` `op_return.commitment` binding from `0x14` `payload.batch_root` binding. |
| `SBUG-013` | P2 | **CLOSED** | `spec/SPEC-02-ledger-and-names.md:136` (`ac86af60` + `59b1cd42`) | Accurately states the `ChainView` `20,000`-hex (`10,000` B) cap matching consensus `MAX_SCRIPT_SIZE` without overclaiming representability of larger unspendable outputs. |
| `SBUG-014` | P2 | **CLOSED** | `spec/SPEC-03-identity-and-custody.md:153-154` | Explicitly specifies unchanged-pin renewal `T2` preserving `anchoring_txid = T1` and skipping redundant head write. |
| `SBUG-015` | P2 | **OPEN** | `spec/SPEC-04-origin-and-guardianship.md:20` | Summary table still claims unspent `status_seal` *"proves **neither emancipation nor subject end has occurred**"*, contradicting Path-2 calendar-majority `0x0c` emancipation (`SPEC-04:179,194`). |
| `SBUG-016` | P2 | **CLOSED** | `spec/SPEC-04-origin-and-guardianship.md:27` | Adds `0x12 GUARDIAN_INITIAL_ACTIVATION` to the `both_of_2(disposer_pk, arbiter_pk)` enumeration. |
| `SBUG-017` | P2 | **CLOSED** | `spec/SPEC-05-contracts-and-credentials.md:169` | Permits either successor handover OR permanent EOL (`terminal == true`, no `handover_next_policy`) at `<= 4096`. |
| `SBUG-018` | P2 | **CLOSED** | `spec/SPEC-05-contracts-and-credentials.md:154` | Updated from `notary.issuer.{name,registration}` to `(notary.name, notary.registration)`. |
| `SBUG-019` | P2 | **CLOSED** | `spec/SPEC-06-grants-and-delegation.md:88` | Explicitly defines omitted `settlements[]` on quota-free receipts as equivalent to `[]`. |
| `SBUG-020` | P2 | **CLOSED** | `spec/SPEC-06-grants-and-delegation.md:69,199`, `profiles/PROFILE-agent-v1.md:108` | Scopes duration-only halt cap strictly to local `ActionProfileOverride` profiles. |

---
## 3. New Draft.28 Spec & Schema Defects (`SBUG-D28-001`–`SBUG-D28-006`)

Every finding below was independently verified verbatim against `59b1cd42` and witnessed in Lean 4 (`SealLinkD27.Draft28Delta`) and/or the recursive JSON Schema boundary audit.

### 3.1 High Severity (`P1` — `3` Findings)

#### `SBUG-D28-001` (`P1`) — `schemas/guardian.schema.json` widens `active_policy.keys.a` to `BranchKeySpec`, accepting multisig `keys.a` in contradiction with `SPEC-04` and its own description
- **Anchors (`59b1cd42`):**
  - Schema regression: `schemas/guardian.schema.json:133,179` (`"a": { "$ref": "common.schema.json#/$defs/BranchKeySpec" }` in both `initial` and `appointed` `GuardianRecord` variants, introduced in commit `ac479a51`).
  - Contradicted normative rules: `spec/SPEC-04-origin-and-guardianship.md:92,96` (`"guardian_seal_pk MUST strictly be a single CompressedPubkey66, NOT a BranchKeySpec m-of-n object"`), `schemas/guardian.schema.json:138,184` (`"where guardian_seal_pk is a single CompressedPubkey66"`), and `spec/SPEC-02-ledger-and-names.md:81` (canonical JCS ordering for `either_of_2(a, b)`: ASCII `"` `0x22` < `{` `0x7b`, so a single `CompressedPubkey66` string ALWAYS sorts into `keys.a` when paired with a threshold `disposer_pk` object in `keys.b`).
- **Root Cause & Impact:** Widening `active_policy.keys.a` from `CompressedPubkey66` to `BranchKeySpec` causes Draft 2020-12 JSON Schema validation at Step 8 to **accept** a `GuardianRecord` whose `active_policy.keys.a` is an `m-of-n` multisig object (making `guardian_seal_pk` non-single-key or allowing two multisig branches). Meanwhile, the reference verifier (`tools/seallink_verifier.py:3338-3344`) enforces single-string `keys.a` manually inside Step 9b.1 (`WIRE_MEMBER`), creating a Step-8-schema vs Step-9b-code divergence for independent JSON-Schema-driven implementations.
- **Mechanized Proof & Witness:**
  - Recursive schema audit: `UPSTREAM-CHAR-D28-SBUG-001-GUARDIAN-KEYS-A-MULTISIG` (`expect: "accept"` -> **PASSED**, proving `schemas/guardian.schema.json#/$defs/GuardianRecord` accepts `keys.a = {"m": 1, "pks": [pk1, pk2]}`), and prose-first audit `DIV-D28-01-GUARDIAN-KEYS-A-MULTISIG` (`expect: "reject"` -> **`CASE_VIOLATION`**).
  - Lean 4 witness: `SealLinkD27.Draft28Delta.guardian_active_policy_keys_a_schema_regression_witness`.
- **Minimal Fix:** Restore `"a": { "$ref": "common.schema.json#/$defs/CompressedPubkey66" }` at `schemas/guardian.schema.json:133,179` (leaving `"b": { "$ref": "common.schema.json#/$defs/BranchKeySpec" }`, since canonical JCS order always places the single `CompressedPubkey66` string in `keys.a` even when `disposer_pk` is a threshold object — and when `disposer_pk` is also a single `CompressedPubkey66`, both `a` and `b` are `CompressedPubkey66` strings!).

#### `SBUG-D28-002` (`P1`) — Direct internal contradiction in `SPEC-04` on `retain_active` when a pre-cutoff durable `SEAL_SPENT` closure confirms above `eff_h(R + 1)`
- **Anchors (`59b1cd42`):**
  - Updated rule (`SPEC-04:130,159`): `SPEC-04:130` states *"A historical cutoff includes a durable halt with `observed_height <= limit_h`, even when the current spender is unconfirmed or confirmed after the cutoff."* `SPEC-04:159` (`§3.5`) states `retain_active` burns the slot to `contested_burned` when a durable `SEAL_SPENT` closure exists with `observed_height <= eff_h(R + 1)` **"including when the current spend confirms above the cutoff."**
  - Stale contradictory rule (`SPEC-04:132`, `§3.4`): Still states `contested_burned` applies *"including when a durable `SEAL_SPENT` closure left by an evicted halt exists with `observed_height <= eff_h(R + 1)` **and no later confirmation above `eff_h(R + 1)`**."*
- **Root Cause & Impact:** Under identical inputs (`observed_height = 100`, `eff_h(R + 1) = 105`, later spend confirmation `h_confirmed = 110`), `§3.4` (`SPEC-04:132`) retains the slot as `active` in Revision `R + 1` while `§3.5` (`SPEC-04:159`) transitions it to `contested_burned`, causing consensus divergence across independent verifiers on `0x0f` roster carry-over.
- **Mechanized Witness:** `SealLinkD27.Draft28Delta.retain_active_post_cutoff_confirm_contradiction_witness`.
- **Minimal Fix:** Update `spec/SPEC-04-origin-and-guardianship.md:132` to match `SPEC-04:130,159`: replace *"left by an evicted halt exists with `observed_height <= eff_h(R + 1)` and no later confirmation above `eff_h(R + 1)`"* with *"exists with `observed_height <= eff_h(R + 1)`, including when the current spend confirms above `eff_h(R + 1)`."*

#### `SBUG-D28-003` (`P1`) — `SPEC-05 §3` (`verify_verdict`) still mandates superseded `D26-FORK-2` subset enumeration and fail-closed historical resolution, directly contradicting `SPEC-05 §2.3` (`D28-FORK-1`)
- **Anchors (`59b1cd42`):**
  - New rule (`spec/SPEC-05-contracts-and-credentials.md:71-76`, `D28-FORK-1`): Mandates polynomial dormant-pin preimage checking (**"Never enumerate subsets"**), explicitly decrees **"Inactivity of a former guardian alone cannot invalidate the contract"**, forbids caller-supplied height overrides, refuses `not_before_height > tip_height` with `CHAIN_FRAME_INVALID`, and enforces on-chain `arbiter_or_both` neutrality at both slices.
  - Superseded contradictory rule (`spec/SPEC-05-contracts-and-credentials.md:92`, `§3` `verify_verdict`): Still mandates **"the complete fail-closed `D26-FORK-2` neutrality disjointness check ... covering `link.grant` & dormant `{"p": H}` across thresholds/subsets, and ALL historical ward guardians active at or prior to `h_formation`, failing closed if `resolve_name(..., at_height=h_formation)` fails!"**
  - Additional stale `D26-FORK-2` references: `spec/SPEC-05-contracts-and-credentials.md:43,70` and `vectors/RUNNERS.md:243-245`.
- **Root Cause & Impact:** An implementation following `SPEC-05:92` verbatim fails closed (`NAME_EXPIRED`) on any moderated-contract verdict whose former guardian's registration later expired or became inactive, and attempts exponential subset enumeration on dormant `{"p": H}` pins — directly contradicting `D28-FORK-1` (`SPEC-05:71-76`).
- **Mechanized Witness:** `SealLinkD27.Draft28Delta.verdict_neutrality_d26_vs_d28_contradiction_witness`.
- **Minimal Fix:** Rewrite `SPEC-05:92` (and update the `D26-FORK-2` labels at `SPEC-05:43,70` and `vectors/RUNNERS.md:243-245`) to reference `D28-FORK-1` (`§2.3` item 3) directly without repeating superseded `D26-FORK-2` subset-enumeration or fail-closed former-guardian requirements.

---

### 3.2 Medium Severity (`P2` — `3` Findings)

#### `SBUG-D28-004` (`P2`) — `SPEC-01:252` Step 9b.4 mandates recursive verification of `"provisional revocations"` inside `seallink-ticket/1`, which is not a field of closed `ArtifactTicket`
- **Anchors (`59b1cd42`):** `spec/SPEC-01-wire-and-crypto.md:252` (*"recursively on all embedded envelopes of `seallink-ticket/1` (including release, notary act, checkpoint, **provisional revocations** and predecessor chain)"*) vs closed `schemas/profile-artifact.schema.json#/$defs/ArtifactTicket` (`additionalProperties: false`, properties: `type, network, genesis, artifact, release, release_anchor_txid, release_log_proof, notary_acts, chain_headers, name_history_pages, spv_proofs, generated_at` — NO `provisional_revocations` field) and `vectors/RUNNERS.md:257` (where `provisional_revocations` is an out-of-band verifier argument).
- **Mechanized Witness:** `SealLinkD27.Draft28Delta.ticket_step9b4_nonexistent_provisional_revocations_witness`.
- **Minimal Fix:** Clarify `SPEC-01:252` that recursive Step 9b.4 verification on `seallink-ticket/1` covers embedded `release`, `notary_acts[]` (act, checkpoint, predecessor chain, and embedded revocations/reinstatements inside `state_proofs`/`predecessor_chain`), while out-of-band `provisional_revocations` passed to `verify_artifact_ticket` are validated as standalone envelopes.

#### `SBUG-D28-005` (`P2`) — `SPEC-01:224-228` Step 8 cross-field membership list omits four `seallink-notary/1` `target_sha256 == details.*` bindings newly mandated by `SPEC-05:142-145`
- **Anchors (`59b1cd42`):** `spec/SPEC-01-wire-and-crypto.md:227` lists ONLY `seallink-notary/1 (contract-ruling): target_sha256 == details.contract_id`, omitting the four additional Step 8 `WIRE_MEMBER` bindings newly added in `spec/SPEC-05-contracts-and-credentials.md:142-145`:
  - `contract-notarization`: `target_sha256 == details.contract_id`
  - `certified-copy`: `target_sha256 == details.original_sha256`
  - `fact-attestation`: `target_sha256 == details.fact_sha256`
  - `child-within-parent`: `target_sha256 == details.child_grant_id`
- **Mechanized Witness:** `SealLinkD27.Draft28Delta.step8_notary_target_binding_omission_witness`.
- **Minimal Fix:** List all five `seallink-notary/1` Step 8 `target_sha256 == details.*` bindings together in `SPEC-01:227` (alongside the `artifact-notarization` `H_tag` check).

#### `SBUG-D28-006` (`P2`) — `SPEC-06:225` consecutive sentences contradict on whether a non-clearing `recovery` advances `recovery_boundary_header_time`
- **Anchors (`59b1cd42`):** `spec/SPEC-06-grants-and-delegation.md:225`:
  - Sentence 1 (`H5-04`): *"both `recovery` and `boundary` entries advance `recovery_boundary_height` and `recovery_boundary_header_time` strictly via `max(existing, new)`."*
  - Sentence 2 (immediately following): *"A non-clearing recovery advances the height watermark immediately. A clearing boundary advances the time watermark."*
- **Formal Analysis:** Because `fenced_at` is monotonic (`fenced1 <= fenced2`), any non-clearing `recovery` (`b_non <= fenced1 + 7200`) is strictly dominated by any later clearing `boundary` (`b_clear > fenced2 + 7200`, proven in `recovery_clearing_time_strictly_dominates_non_clearing`: `b_non < b_clear`). Thus the post-clearing cutoff converges to `b_clear`, but intermediate uncleared journal state and replay tests observe divergent `recovery_boundary_header_time` (`Some b_non` vs `None`, witnessed in `recovery_non_clearing_time_watermark_contradiction_witness`). The reference verifier implements Sentence 2 (`after_recovery = (500, None, False)`).
- **Minimal Fix:** Reconcile Sentence 1 and Sentence 2 at `SPEC-06:225` explicitly: state that `recovery` always advances `recovery_boundary_height` via `max(existing, new)` immediately, while `recovery_boundary_header_time` advances via `max(existing, new)` strictly on clearing `recovery` or clearing `boundary` entries (`header_time > fenced_at + 7200`).

---

## 4. Incremental Lean 4 Formal Model & Recursive JSON Schema Verification Evidence

### 4.1 Lean 4 Model Extension (`SealLinkD27.Draft28Delta`)

The warm `v1.0.0-draft.27` 15-module Lean 4 formal model (`216` public theorems, `202` pinned rule-theorem bindings covering `123/123` `SL-*` rules) was extended with a 16th module, `SealLinkD27.Draft28Delta` (`28` new public theorems), formalizing and mechanically verifying all new draft.28 protocol invariants and defect witnesses:

| Domain | New Draft.28 Invariants & Witnesses Proven in `SealLinkD27.Draft28Delta` (`28` Theorems) |
| --- | --- |
| **Nonce Scope & Optional Modules** | `parseNonceScope_iff`, `nonce_same_scope_duplicate_rejected`, `nonce_scope_disjoint_no_unscoped_fallback`, `nonce_session_open_disabled_fails_closed` |
| **Tip Clock Bounds & Validated Tx Time Limit** | `tip_clock_bounds_checked_independently_of_empty_txs`, `tip_clock_inclusive_endpoints_admit`, `validated_tx_time_limit_tighter_when_tip_mtp_present`, `validated_tx_time_limit_uses_local_bound_when_tip_mtp_absent` |
| **`ChainView` Script Cap (`59b1cd42`)** | `chainview_script_cap_matches_consensus_max_script_size`, `chainview_unspendable_oversize_script_unrepresentable` |
| **Single-Use `0x11` & Non-Closing `SEAL_SPENT`** | `single_use_unwitnessed_absent_is_non_closing_unavailable`, `single_use_exact_two_non_closing_seal_spent_cases`, `single_use_witnessed_revocation_closes` |
| **Statement-Head Set/Time Anti-Rollback** | `device_set_republish_cannot_revert_set_seq`, `device_set_republish_reset_requires_strictly_newer_not_before`, `role_supersede_device_requires_seq_or_strictly_later_not_before` |
| **Guardianship, `D28-FORK-4` & `0x10` Veto** | `childhood_recovery_never_auto_emancipates_d28`, `matured_b2_retains_0x10_veto_during_awaiting_activation` |
| **Journal Recovery & Settlement** | `recovery_clearing_time_strictly_dominates_non_clearing`, `prior_store_lost_exhausts_pre_boundary_quota_grants`, `settlement_orphan_or_burned_rejected` |
| **Formal Defect Witnesses** | `d27_sbug002_registry_locator_residual_witness`, `guardian_active_policy_keys_a_schema_regression_witness` (`SBUG-D28-001`), `retain_active_post_cutoff_confirm_contradiction_witness` (`SBUG-D28-002`), `verdict_neutrality_d26_vs_d28_contradiction_witness` (`SBUG-D28-003`), `ticket_step9b4_nonexistent_provisional_revocations_witness` (`SBUG-D28-004`), `step8_notary_target_binding_omission_witness` (`SBUG-D28-005`), `recovery_non_clearing_time_watermark_contradiction_witness` (`SBUG-D28-006`) |

### 4.2 Recursive JSON Schema Audit (`2,327` Subschema Pointers, `98` Cases)

- **Main Schema Audit (`schema-audit-manifest.json`):** **`PASSED`** (`0` blocking findings):
  - `2,327 / 2,327` recursive subschema pointers inventoried and reviewed across all `17` JSON Schemas (`1,401` mapped to verified Lean 4 declarations, `926` explicitly reviewed/exempt, `0` unreviewed, `0` stale; `+28` net pointers vs draft.27's `2,299`: `4` removed from `guardian.schema.json`, `32` added across draft.28 schema updates).
  - `98 / 98` positive/negative boundary cases executed and passed (`0` failed, `0` errored), including `10` new draft.28 boundary cases (nonce scope, `prior_store_lost`, moderated contract `not_before_height >= 1`, `ChainView` `output_script_hex` `20,000`-hex boundary, `SessionOpen` `close` without `quotas`, and `SBUG-D28-001` characterization).
- **Prose-First Differential Audit (`schema-audit-prose-first.json`, `6` Cases):**
  - `DIV-W6-01-SESSION-CLOSE-OMIT-QUOTAS` (`SBUG-006`): **`PASSED`** (flipped from `CASE_VIOLATION` in draft.27 -> confirms `SBUG-006` fixed in `schemas/invocation.schema.json`).
  - `DIV-D28-01-GUARDIAN-KEYS-A-MULTISIG` (`SBUG-D28-001`): **`CASE_VIOLATION`** (schema accepts multisig `keys.a`, contradicting `SPEC-04:92,96` and `guardian.schema.json:138,184`).
  - `DIV-W1-03-LOCATOR-HOST-FRAG` (`SBUG-002`): **`CASE_VIOLATION`** (documents residual `registry/locator-schemes.json:41,50` mismatch with `LocatorUri` schema pattern).
  - `DIV-W2-03A`, `DIV-W2-03C` (`SBUG-003`), `DIV-W2-04` (`SBUG-013`): schema unchanged; closed in draft.28 by updating `SPEC-02` prose to match schema.

### 4.3 Cryptographic Proof-Tree Attestation (`spec-model-attestation/v1`)

| Metric / Digest | Verified Value |
| --- | --- |
| **Attestation Format & Validation** | `spec-model-attestation/v1` — `--validate-attestation-stdin --spec-only` exit `0` (**PASS**) |
| **Upstream Commit / Git Tree** | `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` / `2366c0bf68ed587b0c711a8f2399659be95eb848` (`dirty = false`) |
| **Lean Toolchain & Binary SHA-256** | `leanprover/lean4:v4.36.0` (`a4c5d3dfc1672faf014e59bd17724035259ff0d22a4ffbdf5a75e142f564817e`) |
| **Modules / Public Theorems / Pinned Bindings** | `16` modules / `244` public theorems / `230` v2 kernel-pinned bindings (`202` unchanged + `28` new) covering `123/123` (`100%`) `SL-*` rules (`0` unmodeled) |
| **Allowed Axioms (`CheckAxioms.lean`)** | `{propext, Classical.choice, Quot.sound}` only (`0` `sorry`, `0` `admit`, `0` `bv_decide`, `0` custom `axiom`, `0` warnings under `--wfail`) |
| **Attestation SHA-256** | `fde887f3fe077845e10e909756a7ab43ab7f8037af552536e523484b101e638c` |
| **Lean Sources SHA-256** | `5bf6c2ae4047cc0f6746a217b173cfe34ef63a948a46a322aa27ae7a5baa3853` |
| **CheckAxioms SHA-256** | `f03a55e9effa3fe4d7ffc1280adfa275b06a9c9fee0f5cfe5b415f751c638355` |
| **Manifest SHA-256** | `dad8b495cedee167c615c7374d6598276a502d74abf06a865feebbedcb162d76` |
| **Schema Audit Result SHA-256** | `b871093d0005346da377e95b242cb3a6e1e94eb3bd42ff736e4834123ffd5de2` |
| **Verifier SHA-256** | `fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7` |
