# SealLink Conformance Vector Runner Contract (`v1.0.0-draft.16`)

- **Version:** `1.0.0-draft.16`
- **Status:** `decided` (normative conformance harness specification)
- **Companion Schema:** [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json)
- **ChainView ABI Schema:** [`conformance/schemas/chainview.schema.json`](../conformance/schemas/chainview.schema.json)

This document specifies the **complete, language-independent execution contract** for all 9 conformance vector suites under `vectors/` so an independent clean-room verifier (Rust, Go, TypeScript, C, Python, etc.) can execute **100%** of `vectors/*.json` strictly from `spec/`, `schemas/`, `registry/`, and this document without reading any Python reference implementation.

---

## 1. Suite Inventory

| Vector Suite | Format | Scope |
| --- | --- | --- |
| `wire-jcs-and-hashes.json` | Direct crypto & wire primitives | Restricted JCS (+/-), 3 hashes, `clause_commit`, BIP-340 `SignatureSet`, cofactorless Ed25519, low-S P-256, OpenSSH `ssh-ed25519` 103B `SSHSIG` (+ stock `ssh-keygen` sig), `webauthn-fido2`, `x25519` low-order/bit-255, sparse masked salted Merkle construction (`D = 16, 20, 34`, indices `> 2^32`), `fsverity-sha256`, `artifact_target_id`, `compute_log_id`, `log_entry_digest`, RFC 9162, SMT256, `journal_commit`. |
| `ledger-scripts-and-opreturn.json` | Direct ledger primitives | Namecoin prefix scripts (+/-), `ScriptPolicy` compilation (incl. `BranchKeySpec`), BIP-68 CSV `CScriptNum` (`16/17/127/128/32767/32768/65535`), `P2A` CPFP, `SLNK` `OP_RETURN` (`0x01`–`0x14`, `0x15..0x1f` `critical_forward_only`, `0x20..0x2f` `advisory_ignorable`, `SLSC` ignored), Merkle batch `0x02`, Namecoin archival retargets (`H - 2017`) & `CAuxPow`. |
| `constraints-and-schemas.json` | Direct algebra & wire pipeline | All 7 Constraint Algebra predicates (match + narrowing), Step 8 uniform `WIRE_MEMBER` + Step 9a/9b negative semantic fixtures, and `SL-ORIG-016` guardian policy consistency fixtures. |
| `trace-01-mail-offline-revoke.json` | Sequential trace | `PROFILE-mail-v1` `mail/read` (`executor_ref`, `recipient.mode = "name"` via `sets.auth` `AuthEntryProof`, MIME check, mempool seal spend -> `SEAL_SPENT` -> `GRANT_CLOSED`). |
| `trace-02-guardian-succession-assent.json` | Sequential trace | Origin `0x09` + binding `0x0c`, `0x12` initial activation, `0x0d`->`0x0e` succession, `0x0f` roster, ward contract `guardian_approvals[]` (`seallink-guardian-approval/1`), co-tenant `party_id`, and both `name_recovery` continuation branches (`0x10` cancel vs promotion). |
| `trace-03-delegation-pool-single-use.json` | Sequential trace | Depth-2 delegation R8.5/R8.6, atomic dual-account (`own` + `row`) reservation/settlement & rollback, `0x11` single-use consumption, crash `UNCERTAIN` + witness-verified journal restart recovery, replay idempotency, issuer revocation. |
| `trace-04-agent-guardian-intake.json` | Sequential trace | `PROFILE-agent-v1` `agent/guardian-message` (`strict_drop`, inactive slot, downgraded `event_class`, 2-of-2 `ADMIT` Authority Frame). |
| `refusal-coverage-matrix.json` | Runner-dispatched cases (`90` cases) | Executable `90/90` refusal-code coverage across all registered codes in `registry/refusal-codes.json` (15 runners; validated by `schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument`). |
| `security-conformance.json` | Runner-dispatched cases (`1399` cases) | Exhaustive adversarial, acceptance, boundary, multi-step, and regression suite across all 5 optional modules (42 runners; validated by `schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument`). |

---

## 2. Explicit Verifier Defaults (Zero Hidden Implicit Behavior)

Every case in `refusal-coverage-matrix.json` and `security-conformance.json` instantiates a fresh verifier with the following **exact normative defaults** unless overridden by an explicit key inside `case.inputs`:

| Parameter | Input Key | Default Value |
| --- | --- | --- |
| Pinned network | `pinned_network` | `"main"` |
| Pinned genesis hash | `pinned_genesis` | `"000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"` (Namecoin mainnet) |
| Operator min confirmation depth | `operator_min_depth` | `1` |
| Allow root `window_only` grants | `allow_window_only` | `false` |
| Trusted origin issuer pins | `trusted_origin_issuer_pins` | `[]` (none trusted) |
| Enforce closed Draft 2020-12 schemas | *(always on)* | `true` (Step 8 -> uniform `WIRE_MEMBER`) |
| Max name-history walk steps | `max_history_steps` | `4096` |
| Max `0x13` automaton steps | `max_automaton_steps` | `1024` |
| Max cumulative `0x14` walk steps | `max_total_0x14_steps` | `16384` |
| Observation bracket check | `require_observation_bracket` | `true` |
| Reading-node lag limit (`LAG`) | *(fixed verifier config)* | `1` block |
| Future header timestamp bound (`S`) | *(fixed verifier config)* | `600` seconds |
| Grant recency ceiling (`K`) | *(fixed verifier config)* | `432` blocks |
| Native FIDO2 allowed origins | `allowed_fido2_origins` | `[]` (strict `https://<host>[:port]` only) |
| Log reinstatement allowed | `allow_reinstatement` | `true` |
| Foreign-service verifier flag | `is_foreign_service` | `false` |
| Risk class for chain freshness | `risk_class` | `1` (`3600s` max tip age; Class 2 = `5400s`) |
| Seal confirmation depth | `required_depth` | `max(1, operator_min_depth)` |
| Name resolution writer check | `require_writer` | `true` |
| Name resolution history check | `require_history` | `true` |
| Migration verification mode | `mode` | `"activate"` (`"fence"` \| `"activate"`) |
| Provisional auth algorithm | `expected_provisional_auth_alg` | `"bip340"` |
| Tier-2 SPV minimum chainwork | `minimum_chainwork` | `0` |
| Journal witness verification | `require_witness` / `write_token_active` | `true` / `true` |

### 2.1 Module Selection & Gating (`case.module` & `inputs.enabled_modules`)

Every case carries `case.module ∈ {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}`:
1. If `inputs.enabled_modules` is present, configure the verifier with that exact set of modules.
2. Else if `case.module == "core"`, configure the verifier strictly with **`enabled_modules = ["core"]`** (all 5 optional modules disabled -> any optional construct MUST fail closed with `ACTION_UNSUPPORTED`!).
3. Else (`case.module` is one of the 5 optional modules), configure `enabled_modules = ["core", case.module]`.

---

## 3. Canonical Bundle Keys & `forbid_ward` Matrix

### 3.1 `OriginBundle` Key Contract
The `origin_bundle` object passed to origin-aware entry points uses these exact canonical field names (matching `SPEC-04 §6.1` — note **`origin_anchor_txid`**, NEVER `origin_txid`):
- `origin`: `seallink-origin/1` envelope
- `origin_anchor_txid`: 64-hex txid of the confirmed `0x09` anchor transaction
- `name_binding`: initial `seallink-name-binding/1` object
- `name_binding_txid`: 64-hex txid of the confirmed `0x0c` anchor transaction
- `guardian_records[]`, `guardian_assents[]`, `roster_records[]`: optional lists of governance envelopes
- `recovery_bindings[]`, `voluntary_rebind_bindings[]`: optional candidate `seallink-name-binding/1` objects
- `capacity_record`, `end_record`: optional `seallink-capacity/1` / `seallink-end/1` envelopes
- `initial_guardian_disclosures`: optional map `{ "<slot>": { "salt_hex": "<64hex>" } }`
- `opened_majority_unix`, `majority_salt_hex`: optional disclosed human majority boundary

### 3.2 `forbid_ward` Policy per Verifier Entry Point

| Verifier Entry Point | Ward Handling (`capacity == "ward"`) | Refusal on Autonomous Ward Action |
| --- | --- | --- |
| `verify_auth_challenge` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_auth_upgrade` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_owner_command` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_statement` (no `guardian_approvals`) | **`forbid_ward = true`** | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_statement` (`identity-link` + `guardian_approvals`) | Verified against active guardian quorum (`event_class = "contract_assent"`) | `GUARDIAN_QUORUM_UNMET` / `GUARDIAN_INACTIVE` |
| `verify_invocation` / `admit_and_reserve` | Ward issuer grants MUST carry valid `guardian_approvals[]` (quorum derived from action/event class); ward acting autonomously refused | `WARD_AUTONOMOUS_FORBIDDEN` / `GUARDIAN_QUORUM_UNMET` |
| `verify_assent` / `verify_contract_assents` | Ward party MUST carry `guardian_approvals[]` (`contract_assent`); self-signed ward assent refused | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_termination` | Ward party requires `guardian_approvals[]`; ward `arbiter` branch refused | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_migration` / `verify_federation_disclosure` / `verify_session_open` | Ward holder requires `guardian_approvals[]` on underlying grant/assent | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_credential` / `verify_notary_act` / `verify_release` / `verify_set_entry` / `verify_member_entry_proof` / `verify_origin_and_status` | **`forbid_ward = false`** (wards may be subjects/members/cert holders; `SUBJECT_ENDED` and active binding still checked) | `SUBJECT_ENDED` / `ORIGIN_UNVERIFIED` |

---

## 4. Runner Execution Contracts (All 44 Runners)

Return convention:
- In **`refusal-coverage-matrix.json`**, every case expects a single refusal code `expected_refusal` (verifier verdict is `REFUSE` with `refusal_code == expected_refusal`).
- In **`security-conformance.json`**, every case expects `(expected_verdict, expected_refusal)` where `expected_verdict ∈ {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "REFUSE", "UNCERTAIN"}` and `expected_refusal` is `null` on non-`REFUSE` verdicts. For multi-step runners (`session_lifecycle`, `multi_step_journal`, `sibling_rows_replay`, `restart_recovery`, `commit_edge`, `two_phase_commit`), each sub-step asserts its own `(want_verdict, want_refusal)` and the top-level verdict is `"ADMIT"` iff all sub-steps and post-conditions pass!

### 4.1 Wire, Script & Primitive Runners (`4` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `wire_raw` | Matrix | `raw_hex` | `max_bytes` | Calls `verify_wire_bytes(bytes.fromhex(raw_hex), max_bytes_override=max_bytes)` (`SPEC-01 §7` Steps 1–9b). |
| `raw_wire` | Security | *(one of)* `raw_bytes_utf8`, `raw_bytes_hex`, `object` | `enabled_modules`, `expected_type`, `max_wire_bytes`, `max_bytes_override` | If raw bytes/utf8: `verify_wire_bytes(...)`. If `object`: `_verify_object_wire(object, expected_type=...)` + optional `len(jcs_encode(obj)) <= max_wire_bytes` -> `WIRE_SIZE`. |
| `script_parse` | Matrix | `script_hex` | — | Calls `parse_name_output(bytes.fromhex(script_hex))` (`SPEC-02 §2.1`); error string is refusal code. |
| `opreturn_decode` | Matrix | `script_hex` | — | Calls `decode_opreturn(bytes.fromhex(script_hex))` (`SPEC-02 §5.2`); error string is refusal code. |

### 4.2 Ledger, Identity, Manifest & Set Runners (`10` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `init_verifier` | Security | `trusted_origin_issuer_pins` | `pinned_network`, `pinned_genesis`, `enabled_modules` | Validates verifier constructor pins (bare strings without `NamePin` structure -> `REFUSE / ORIGIN_UNVERIFIED`). |
| `chain_obs` | Security | `chain` | `rebracket`, `require_observation_bracket`, `risk_class` | Calls `check_rebracket(chain, risk_class)` if `rebracket` else `check_chain_observation(chain, risk_class)`. |
| `seal` | Security | `chain`, `seal` | `required_depth` | Calls `evaluate_seal(seal, chain, required_depth)` (`max(required_depth, operator_min_depth)`). |
| `single_use_seal` | Security | `chain`, `invocation_content_addr`, `seal` | `use_txid`, `required_depth` | Calls `evaluate_single_use_seal(seal, use_txid, invocation_content_addr, required_depth, chain)`. |
| `name_resolve` | Security | `chain`, `name` | `at_height`, `check_manifest`, `check_role`, `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `max_history_steps`, `presented_role_policy`, `recent_block_height`, `require_writer`, `require_history` | Calls `resolve_name(...)`; if `check_role`, chains `resolve_role_policy(...)`; if `check_manifest`, chains `resolve_manifest(...)`. |
| `issuer_role` | Security | `anchor_height`, `chain`, `envelope`, `issuer_pin`, `role` | `journal`, `origin_bundle`, `resolve_at_tip` | Calls `verify_issuer_role_at_height(issuer_pin, envelope, role, anchor_height, chain, ...)`. |
| `set_entry` | Security | `chain`, `entry_proof`, `owner_manifest`, `owner_name`, `set_kind` | `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `required_depth` | Calls unified chain-anchored `verify_set_entry(entry_proof, set_kind, owner_name, chain, ...)` (`Q7b`). |
| `cert_entry_proof` | Security | `cert_proof`, `chain`, `owner_manifest`, `statement` | `device_proof`, `is_foreign_service`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `private_body_hex`, `private_body_salt_hex` | Calls chain-anchored `verify_cert_entry_proof(cert_proof, statement, chain, ...)` (`verify_set_entry("certs")` + `verify_statement`, `H-07`). |
| `member_entry_proof` | Security | `chain`, `member_pin`, `member_proof`, `operator_manifest`, `operator_name` | `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `required_depth` | Calls chain-anchored `verify_member_entry_proof(...)` (`verify_set_entry("members")` + `NamePin` equality + `operator_min_depth`). |
| `statement` | Security | `chain`, `statement` | `device_proof`, `enabled_modules`, `expected_policy`, `is_foreign_service`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `owner_manifest`, `private_body_hex`, `private_body_salt_hex`, `trusted_origin_issuer_pins` | Calls `verify_statement(...)` (`SL-ARCH-006`, `H-01` foreign device ban, salted private `profile-section`, `forbid_ward`). |

### 4.3 Authentication & Owner Control Runners (`3` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `auth_challenge` | Both | `chain`, `challenge`, `journal`, `service_id` | `allowed_fido2_origins`, `auth_proof`, `enabled_modules`, `expected_audience`, `expected_channel_binding`, `expected_registration`, `expected_rp_id`, `expect_registration`, `manifests`, `origin_bundle` | Calls `verify_auth_challenge(...)` (`forbid_ward = true`, `webauthn-fido2` gating, `expected_rp_id`, durable nonce). |
| `auth_upgrade` | Security | `auth_proof`, `chain`, `expected_provisional_auth_pubkey`, `expected_service_id`, `manifests`, `upgrade` | `enabled_modules`, `expected_account_id`, `expected_audience`, `expected_channel_binding`, `expected_provisional_auth_alg`, `expected_provisional_rp_id`, `expected_rp_id`, `journal`, `operator_min_depth`, `origin_bundle` | Calls `verify_auth_upgrade(...)` (`forbid_ward = true`, verifier-issued `nonce`, provisional `rp_id` continuity). |
| `owner_command` | Both | `chain`, `command`, `device_proof`, `is_foreign_service` | `enabled_modules`, `expected_target_executor`, `journal`, `manifests`, `origin_bundle`, `owner_manifest` | Calls `verify_owner_command(...)` (`forbid_ward = true`, `is_foreign_service` -> `DEVICE_UNAUTHORIZED`, `operator_min_depth`). |

### 4.4 Origin, Guardianship & Contract Runners (`6` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `origin_status` | Both | `chain`, `origin_bundle`, `trusted_origin_issuer_pins` | `assert_binding_id`, `at_height`, `at_time`, `expect_active_name`, `expect_rebind_outcome`, `expect_recovery_burned`, `expect_recovery_outcome`, `historical_existence_only`, `journal`, `max_automaton_steps`, `operator_min_depth` | Calls `verify_origin_and_status(...)`; returns `ADMIT_WARD` or `ADMIT_AUTONOMOUS` (or `REFUSE`), checking optional post-condition assertions. |
| `assent` | Both | `assent`, `chain`, `contract` | `anchor_height`, `anchor_time`, `assent_anchor_txid`, `assent_batch_proof`, `contract_anchor_txid`, `enabled_modules`, `journal`, `operator_min_depth`, `origin_bundle`, `trusted_origin_issuer_pins` | Calls `verify_assent(...)` (BIP-340 party or ward `guardian_approvals[]`, historical anchor check). |
| `contract_assents` | Security | `assents`, `chain`, `contract` | `anchor_height`, `anchor_time`, `assent_anchors`, `contract_anchor_txid`, `journal`, `origin_bundle`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins` | Calls `verify_contract_assents(...)` (verifies full multi-party coverage & unique `party_id`). |
| `termination` | Security | `chain`, `contract`, `termination` | `journal`, `origin_bundle`, `origin_bundles_by_oid`, `spend_txid`, `trusted_origin_issuer_pins` | Calls `verify_termination(...)` (`H-13 #3`: strict `termination_branch` signer separation; `arbiter` branch forbids ordinary parties and requires explicit BIP-340 `arbiter_signing_policy`). |
| `verdict` | Security | `chain`, `contract`, `verdict` | `anchor_txid`, `prev_verdict` | Calls `verify_verdict(...)` (moderator violation verdict chain). |
| `historical_rereg` | Security | `chain`, `name`, `new_owner_policy`, `new_registration`, `old_anchor_txid`, `old_credential`, `old_owner_policy`, `old_registration`, `pinned_genesis`, `pinned_network`, `post_expiry_anchor_txid`, `post_expiry_credential` | — | Verifies simultaneously from ONE `ChainView`: new holder `resolve_name` `ADMIT`, old holder live `NAME_OWNER_MISMATCH`, old historical `eternal` credential `ADMIT`, and post-expiry credential `NAME_EXPIRED`. |

### 4.5 Credentials, Notary, Releases, `0x14` Logs & `PROFILE-artifact-v1` Runners (`7` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `credential` | Both | `chain`, `credential` | `allow_reinstatement`, `anchor_txid`, `expected_log_id`, `heartbeat_max_blocks`, `issuer_origin_bundle`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle`, `pinned_network`, `supported_kinds`, `trusted_origin_issuer_pins`, `withdrawal_doc` | Calls `verify_credential(...)` (supports `eternal`, `revocable`, `log_tracked` historical subject at `h_cp`, `LOG_ENTRY_REVOKED`, `expected_log_id`). |
| `notary_act` | Both | `chain` + `notary` *(Security)* or `notary_act` *(Matrix)* | `allow_reinstatement`, `allowed_notaries`, `anchor_txid`, `contract_obj`, `expected_child_binding`, `expected_log_id`, `expected_notary_name`, `heartbeat_max_blocks`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle`, `trusted_origin_issuer_pins` | Calls `verify_notary_act(...)` (including `contract-ruling` optional `contract_obj` cross-check and `log_tracked`). |
| `release` | Security | `chain`, `release` | `allow_reinstatement`, `anchor_txid`, `expected_log_id`, `heartbeat_max_blocks`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle` | Calls `verify_release(...)` (`link.release`, `artifact_target_id`, `log_tracked` / `eternal` / `revocable`). |
| `log_checkpoint` | Both | `chain`, `checkpoint`, `checkpoint_txid` | `expect_closure_written`, `expect_journal_writes`, `expect_log_head_txid`, `genesis_seal`, `is_head`, `journal`, `max_total_0x14_steps`, `operator_min_depth`, `origin_bundle`, `predecessor_chain`, `predecessor_terminal_checkpoint`, `prev_checkpoint`, `prev_checkpoint_txid`, `replay_restart_check`, `required_depth` | Calls `verify_log_checkpoint(...)` (`0x14` iterative UTXO walk, `object_id(payload)` `prev_checkpoint_id`/`C_i`, honest RBF `checkpoint_state_id`, optional journal restart replay check). |
| `log_fraud` | Security | `chain`, `fraud` | `expect_zero_closures`, `expect_zero_writes`, `journal`, `operator_min_depth`, `origin_bundle`, `post_fraud_log_ctx`, `post_fraud_policy`, `post_fraud_release`, `post_fraud_ticket` | Calls `verify_log_fraud(...)` (Modes 2/3/4; on valid fraud writes `LOG_COMPROMISED` closure and optionally runs `post_fraud_ticket`/`post_fraud_release`). |
| `artifact_ticket` | Both | `chain`, `policy`, `ticket` | `enabled_modules`, `journal`, `origin_bundles_by_oid`, `provisional_revocations` | Module `artifact-notarization`: calls `verify_artifact_ticket(...)` (`PROFILE-artifact-v1` Gatekeeper `m-of-n`, `release_floor`, `fsverity-sha256`, deny-wins). |
| `tier2_name_history` | Security | `expected_owner_policy`, `page`, `pinned_network` | `allow_unresolved_voluntary_rebind`, `current_time`, `enabled_modules`, `expect_final_owner_policy_is_none`, `expect_next_cursor_owner_policy`, `expect_next_header_checkpoint`, `expect_owner_authored`, `minimum_chainwork`, `pinned_genesis`, `trusted_checkpoint` | Module `artifact-notarization`: calls `verify_tier2_name_history_page(...)` (Namecoin `nc28.0` SPV `CAuxPow`, `!parentBlock.IsAuxpow()`, mandatory mainnet `trusted_checkpoint`/`minimum_chainwork` + `current_time`, `SegWitNameUpdateProof`). |

### 4.6 Grants, Two-Phase Execution, Journal & Optional Module Runners (`14` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `invocation` | Both | `bundle`, `chain`, `executor_cfg`, `invocation`, `journal` | `actual_message_meta`, `actual_quota_usage`, `allow_window_only`, `enabled_modules`, `expect_zero_closures`, `expect_zero_writes`, `external_witness`, `operator_min_depth`, `raw_message_hex`, `require_observation_bracket`, `trusted_origin_issuer_pins`, `use_txid`, `write_race`, `write_token` | Calls `verify_invocation(...)` (full 12-step admission incl. `Q5`/`Q8` `recipient_auth_proof`, `H-04` Step 12 `not_after_unix`, `H-10` quota kinds, `write_race` CAS fault injection). |
| `two_phase_commit` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `invocation`, `journal_id` | `actual_quota_usage`, `drop_receipt_blob_on_restart`, `expect_cached_receipt_ca`, `raw_message_hex`, `receipt_env`, `retry_before_commit`, `use_txid` | Exercises Phase 1 `admit_and_reserve()` -> optional pre-commit `UNCERTAIN` retry (0 writes) -> Phase 2 `commit_result(receipt_env)` -> full journal serialization & witness-verified `replay_persisted_entries()` -> post-restart retry idempotency (0 writes). |
| `commit_edge` | Security | `chain`, `executor_cfg`, `journal_id`, `receipt_env` | `actual_message_meta`, `actual_quota_usage`, `admit_replay_after_p2`, `bundle`, `expect_head_commitment`, `expect_settlement_order`, `expect_settlement_recorded_at`, `expect_single_use_closure_count`, `expect_total_entries`, `extra_commits`, `invocation`, `override_grant_id`, `post_restart_new_invocation`, `second_receipt_env`, `self_contained_restart`, `skip_phase1`, `use_txid` | Exercises edge cases of `admit_and_reserve()` + `commit_result()` (settlement ordering, idempotent/conflicting second commits, self-contained restarts, single-use closure counts). |
| `single_use_anti_dos` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `foreign_invocation`, `foreign_use_txid`, `good_invocation`, `good_use_txid`, `journal_id` | — | Verifies foreign `0x11` spend returns `SEAL_SPENT` with 0 journal writes, leaving the real grantee's `good_invocation` + `good_use_txid` able to `ADMIT`. |
| `sibling_rows_replay` | Security | `chain`, `check_balances`, `executor_cfg`, `journal`, `steps` | — | Runs sequential sibling-row `verify_invocation` steps, replays persisted entries into a fresh `FencedJournal`, and verifies exact `(scope, qkey, bucket_id)` balances on both live and replayed journals. |
| `restart_recovery` | Security | `executor_cfg`, `journal_id`, `post_restart_steps`, `pre_restart_steps` | `trusted_origin_issuer_pins` | Runs `pre_restart_steps`, serializes `entries` + `receipt_store`, replays into a fresh `FencedJournal` asserting identical `commitment`/`pos`/`quotas_used`/`quota_watermarks`/`receipts`, then executes `post_restart_steps`. |
| `multi_step_journal` | Security | `journal`, `steps` | `expect_head_commitment`, `operator_min_depth`, `trusted_origin_issuer_pins` | Executes sequential stateful journal operations (`invocation`, `credential`, `federation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `statement`, `origin_status`, `manifest`, `record_closure`, `replay_restart`) asserting per-step `(want_verdict, want_refusal)` and entry/closure deltas. |
| `continuity` | Security | `journal` | — | Calls `FencedJournal.from_dict(journal).check_continuity()`. |
| `replay_journal_tamper` | Security | `entries`, `journal_id` | `receipt_store`, `require_witness`, `witness_commitment`, `witness_pos`, `write_token_active` | Calls `FencedJournal.replay_persisted_entries(...)` followed by `check_continuity()` to test tamper, truncation, witness mismatch, and fencing refusals. |
| `journal_cas_fence` | Security | `journal_id` | — | Simulates two replicas sharing an external CAS witness where Replica B bumps `active_write_token = 2` and stale Replica A (`write_token = 1`) attempts `append()` -> MUST fail `JOURNAL_FENCED`. |
| `journal_entry_wire` | Security | `body`, `journal_id`, `kind` | `expect_exact_bytes`, `expect_gt_16384` | Calls `FencedJournal.append(kind, body)` (which MUST reject invalid entries before mutating journal state), checks byte bounds (`<= 65536`), and asserts the emitted canonical JCS bytes pass `verify_wire_bytes`. |
| `bearer_session` | Both | `chain`, `journal`, `slot_binding`, `token` | `action`, `actual_message_meta`, `arguments`, `contract_env`, `disclosed_clauses`, `enabled_modules`, `executor_cfg`, `expect_zero_writes`, `framework_contract_env`, `grant_env`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `parent_grant_env`, `target` | Module `bearer-sessions`: calls `verify_bearer_session(...)` (`SPEC-06 §5`, `CORE-10` live `executor_ref`, `required_quotas`, `machine_clause_indices`, `not_after_unix`). |
| `session_lifecycle` | Security | `executor_cfg`, `steps` | `enabled_modules`, `journal`, `manifests` | Module `bearer-sessions`: executes sequential `session_open` (capturing `__FROM_OPEN__` bearer token), `bearer_session` (where explicit per-step `executor_cfg` or `manifests` overrides top-level defaults, including `null` / `{}`), and `replay_restart` steps with per-step verdict, debit-count, and balance assertions. |
| `migration` | Both | `chain`, `export_bundle`, `journal`, `manifests`, `migration` | `dest_accept_stmt`, `enabled_modules`, `expect_zero_writes`, `holder_assent`, `local_executor_pin`, `mode`, `operator_min_depth`, `origin_bundle`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins` | Module `service-migration`: calls `verify_migration(...)` (`SPEC-07 §2`). |
| `federation` | Both | `chain`, `grant`, `peer_ctx`, `policy` | `enabled_modules`, `journal`, `trusted_origin_issuer_pins` | Module `federated-screening`: calls `verify_federation_disclosure(...)` (`SPEC-07 §3`, `H-08` contract/executor/Profile-W/linkage verification). |
