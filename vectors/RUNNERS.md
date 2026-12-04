# SealLink Conformance Vector Runner Contract (`v1.0.0-draft.20`)

- **Version:** `1.0.0-draft.20`
- **Status:** `decided` (normative conformance harness specification)
- **Companion Schema:** [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json)
- **ChainView ABI Schema:** [`conformance/schemas/chainview.schema.json`](../conformance/schemas/chainview.schema.json)

This document specifies the **complete, language-independent execution contract** for all 9 conformance vector suites under `vectors/` so an independent clean-room verifier (Rust, Go, TypeScript, C, Python, etc.) can execute **100%** of `vectors/*.json` strictly from `spec/`, `schemas/`, `registry/`, and this document without reading any reference implementation.

---

## 1. Suite Inventory

| Vector Suite | Format | Scope |
| --- | --- | --- |
| `wire-jcs-and-hashes.json` | Direct crypto & wire primitives (`§5.1`) | Restricted JCS (+/-, incl. Unicode noncharacters -> `WIRE_STRING`), 3 hashes, `clause_commit`, BIP-340 `SignatureSet`, cofactorless Ed25519, low-S P-256, OpenSSH `ssh-ed25519` 103B `SSHSIG` (+ stock `ssh-keygen` sig), `webauthn-fido2` (tagged `module: "webauthn-fido2"`), `x25519` 5 canonical low-order points / bit-255, sparse masked salted Merkle construction (`D = 16, 20, 34`, slot-collision tie-breaking, indices `> 2^32`), `fsverity-sha256`, `artifact_target_id`, `compute_log_id`, `log_entry_digest`, RFC 9162 (`checkpoint_state_ids`), SMT256, `CAuxPow` `GetExpectedIndex` goldens, `seallink-pii-disclosure/1` golden, `journal_commit` (symmetric BIP-340 tagged `seallink-journal-init/1` & `seallink-journal-step/1` + 6-field `seallink-journal-entry/1`). |
| `ledger-scripts-and-opreturn.json` | Direct ledger primitives (`§5.2`) | Namecoin prefix scripts (+/-), `ScriptPolicy` compilation (incl. `BranchKeySpec`, rejecting `either_of_2(2-of-2, b)` at Step 9b.6), BIP-68 CSV `CScriptNum` (`16/17/127/128/32767/32768/65535`), `P2A` CPFP, `SLNK` `OP_RETURN` (`0x01`–`0x14` incl. 78-byte self-describing `0x0c` with uint32 `target_reg_vout` and 82-byte self-describing `0x13` with uint32 `b2_reg_vout`, `0x15..0x1f` `critical_forward_only`, `0x20..0x2f` `advisory_ignorable`, `SLSC` ignored), Merkle batch `0x02`, Namecoin archival retargets (`H - 2017`). |
| `constraints-and-schemas.json` | Direct algebra & wire pipeline (`§5.3`) | All 7 Constraint Algebra predicates (match + narrowing), Step 8 uniform `WIRE_MEMBER` + Step 9a/9b/10 negative semantic fixtures (plus annotated post-wire mechanical-action check), and `SL-ORIG-016` guardian policy consistency fixtures. |
| `trace-01-mail-offline-revoke.json` | Sequential trace (`§6.1`) | `PROFILE-mail-v1` `mail/read` (`executor_ref`, `recipient.mode = "name"` via `sets.auth` `AuthEntryProof`, `ledger_state.mime_bytes_hex`, mempool seal spend -> `SEAL_SPENT` -> `GRANT_CLOSED`). |
| `trace-02-guardian-succession-assent.json` | Sequential trace (`§6.2`) | Origin `0x09` + binding `0x0c`, `0x12` initial activation, `0x0d`->`0x0e` succession, `0x0f` roster, ward contract `guardian_approvals[]` (`seallink-guardian-approval/1`), co-tenant `party_id`, and both `name_recovery` continuation branches (`0x10` cancel vs promotion). |
| `trace-03-delegation-pool-single-use.json` | Sequential trace (`§6.3`) | Depth-2 delegation R8.5/R8.6, atomic dual-account (`own` + `row`) reservation/settlement & rollback, `0x11` single-use consumption, crash `UNCERTAIN` + witness-verified journal restart recovery, replay idempotency, issuer revocation. |
| `trace-04-agent-guardian-intake.json` | Sequential trace (`§6.4`) | `PROFILE-agent-v1` `agent/guardian-message` (`strict_drop`, inactive slot, downgraded `event_class`, 2-of-2 `ADMIT` Authority Frame). |
| `refusal-coverage-matrix.json` | Runner-dispatched cases (`90` cases) | Executable `90/90` refusal-code coverage across all registered codes in `registry/refusal-codes.json` (`15` runners; validated by `schemas/runner-contract.schema.json#/$defs/RefusalMatrixDocument`). |
| `security-conformance.json` | Runner-dispatched cases | Exhaustive adversarial, acceptance, boundary, multi-step, and regression suite across all 5 optional modules (`43` runners; validated by `schemas/runner-contract.schema.json#/$defs/SecurityConformanceDocument`). |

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
| Max name-history walk entries | `profile.max_name_history_entries` | `16384` (consensus `LedgerBindingProfile` parameter) |
| Max `0x13` automaton steps | `max_automaton_steps` | `1024` |
| Max cumulative `0x14` walk steps | `max_total_0x14_steps` | `16384` (hard per-log `seq <= 4096`) |
| Log checkpoint head check | `is_head` | `true` (checks `vout 1` liveness & heartbeat unless explicitly `false` or frozen by `0x0b(log_seal)`) |
| Observation bracket check | `require_observation_bracket` | `true` |
| Reading-node lag limit (`LAG`) | *(fixed verifier config)* | `1` block |
| Future header timestamp bound (`S`) | *(fixed verifier config)* | `600` seconds |
| Grant recency ceiling (`K`) | `profile.recency_window_blocks` | `432` blocks |
| Native FIDO2 allowed origins | `allowed_fido2_origins` | `[]` (native non-web app origins only, e.g., `android:apk-key-hash:...` / `ios:bundle-id:...`; web `http://`, `https://`, `file:`, `javascript:`, `data:`, `vbscript:` and whitespace are FORBIDDEN in `allowed_fido2_origins` — web origins use `expected_hosts`) |
| Manifest head persistence (`SL-IDEN-008`) | `record_head` | `true` (persisted on confirmed manifests strictly after journal continuity check; empty `sets` / `removed_sets` omitted) |
| Log reinstatement allowed | `allow_reinstatement` | `true` |
| Foreign-service verifier flag | `is_foreign_service` | `false` (note: `verify_statement` / `verify_cert_entry_proof` require mandatory `trust_root_pin` whenever `device_proof` is supplied) |
| Risk class for chain freshness | `risk_class` | Per-entrypoint default: **`2` (`5400s`)** for `verify_session_open`, `verify_verdict`, and `verify_artifact_ticket(mode="standard")`; **`1` (`3600s`)** for `verify_artifact_ticket(mode="hardened")` and all other entrypoints |
| Seal confirmation depth | `required_depth` | `max(1, operator_min_depth)` |
| Name resolution writer check | `require_writer` | `true` |
| Name resolution history check | `require_history` | `true` |
| Migration verification mode | `mode` | `"activate"` (`"stage"` \| `"activate"`) |
| Provisional auth algorithm | `expected_provisional_auth_alg` | `"bip340"` |
| Tier-2 SPV minimum chainwork | `minimum_chainwork` | `0` |
| Tier-2 SPV terminal tip max age | `max_tip_age_seconds` | `5400` seconds (`CHAIN_TIP_STALE` when exceeded) |
| Journal witness verification | `require_witness` / `write_token_active` | `true` / `true` |

### 2.1 Module Selection & Gating (`case.module` & `inputs.enabled_modules`)

Every case carries `case.module ∈ {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}`:
1. If `inputs.enabled_modules` is present, configure the verifier with that exact set of modules.
2. Else if `case.module == "core"`, configure the verifier strictly with **`enabled_modules = ["core"]`** (all 5 optional modules disabled -> any optional construct MUST fail closed with `ACTION_UNSUPPORTED`!).
3. Else (`case.module` is one of the 5 optional modules), configure `enabled_modules = ["core", case.module]`.

### 2.2 Language-Independent `JournalSeed`, `Bundle`, `ExecutorCfg`, and Fault-Injection Contracts

- **`JournalSeed` (`inputs.journal`):** Represents the initial persisted state of a `(network, genesis)`-partitioned `FencedJournal` (`SPEC-06 §6`) prior to case execution. **Zero hidden default journal (`D20-FIX-21`):** omitting `inputs.journal` passes `journal = None` verbatim to the entrypoint (refusing `JOURNAL_LOST` on every entrypoint that mandates a journal — `invocation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `bearer_session`, `migration`, `federation`; stateless entrypoints like `credential`, `notary_act`, `release`, `log_checkpoint`, `log_fraud`, `artifact_ticket`, `name_resolve`, `statement`, `origin_status` run read-only without journal mutation when `journal` is omitted). Fields:
  - `journal_id` (required `Hex64`), optional `network` & `genesis` or explicit `chain_scope` (`null` or `[network, genesis]`; defaulting to the verifier's `(pinned_network, pinned_genesis)` if omitted; initial commitment `c(0) = H_tag("seallink-journal-init/1", canonical_JCS({"genesis": genesis_hex, "journal_id": journal_id_hex, "network": network}))`, step commitment `c(n) = H_tag("seallink-journal-step/1", c(n-1)_32B || canonical_JCS(entry_n))`), optional `pos` / `commitment` / `write_token` / `write_token_active` / `witness_readable` / `witness_pos` / `witness_journal_id` / `witness_commitment` / `external_witness` (`{journal_id, network, genesis, pos, commitment, active_write_token}`), optional `initial_entries[]` (ordered list of `{kind, body}` or full 6-field `seallink-journal-entry/1` records replayed in sequence from `pos = 1`), and optional pre-populated durable index snapshots (`closures`, `nonces` [explicitly scoped `(scope, nonce)` / `(grant_id, nonce)`], `auth_nonces`, `quotas_used` [structured 4-element `[kind, resource, unit, window]` `qkey` entries], `quota_watermarks`, `sessions`, `manifest_heads` [including `anchoring_txid`], `log_heads` [including `checkpoints_peaks` & `cumulative_entries_count`], `statement_heads` [including `signer_class ∈ {"role","device"}`], `migrations_applied` [including `service_type`, `label`, `source_journal_pos`], `receipt_store`).
- **`Bundle` (`inputs.bundle`):** Presentation bundle passed to `invocation`, `two_phase_commit`, `commit_edge`, `single_use_anti_dos`, `sibling_rows_replay`, `restart_recovery`, `session_lifecycle`, and `multi_step_journal`:
  - `grants`: either a list of `seallink-grant/1` envelopes or a map `{ "<grant_id>": GrantEnvelope }`;
  - optional `manifests` (map `{ "<name>": ManifestEnvelope }` or `{ "<sha256>": ManifestEnvelope }`), `recipient_manifest`, `contract`, `contract_anchor_txid`, `contract_assents[]`, `assent_anchors` (`{ "<party_id>": { "txid": Hex64, "batch_proof"?: MerkleProof } }`), `framework_contract`, `framework_anchor_txid`, `framework_assents[]`, `framework_assent_anchors`, `disclosed_clauses` (`{ "<index_str>": ClauseObject }`), `framework_disclosed_clauses`, `recipient_auth_proof` (`AuthEntryProof`), `member_proof` / `member_proofs` (`MemberEntryProof`), `notary_act`, `notary_anchor_txid`, `notary_log_ctx`, `origin_bundle`, `origin_bundles_by_oid` (`{ "<origin_id>": OriginBundle }`), `runtime_config_sha256`.
- **`ExecutorCfg` (`inputs.executor_cfg`):** Local executor configuration:
  - `name` & `key` (or `pin: NamePin`), optional `registration`, `owner_policy`, `service_type`, `actions[]` (if omitted, all registered actions for `service_type` are enabled), `action_profiles` (local SLIP overrides), `mailbox_bindings` (`{ "mailbox:<owner>:<label>": NamePin | {"origin_id": Hex64} }`), `station_slot_bindings` (`{ "station:<host>:<slot>": NamePin[] }`), `pinned_ward_origin_id` (`Hex64`), `expected_rp_id`, `expected_hosts[]`, `allowed_fido2_origins[]`, `trusted_epoch_anchor` (`TrustedEpochAnchor`, local verifier policy only!), `runtime_config_sha256`, `self_hosted`, `allow_window_only`, `operator_min_depth` (`int`).
- **Journal write fault injection (`inputs.write_race`):** Language-independent simulation of storage/witness faults during journal commit:
  - `"fence"`: external CAS witness rejects the write due to a superseded replica token -> **`JOURNAL_FENCED`**;
  - `"drift"`: external CAS witness head disagrees with the local expected `(pos, commitment)` -> **`JOURNAL_LOST`**;
  - `"oversized_entry"` (legacy alias `"value_err"`): serialized `seallink-journal-entry/1` exceeds the 65,536-byte wire ceiling (`SPEC-06 §6`) -> **`WIRE_SIZE`**.

---

## 3. Canonical Bundle Keys & `forbid_ward` Matrix

### 3.1 `OriginBundle` Key Contract
The `origin_bundle` object passed to origin-aware entry points uses these exact canonical field names (matching `SPEC-04 §6.1` — note **`origin_anchor_txid`**, NEVER `origin_txid`):
- `origin`: `seallink-origin/1` envelope
- `origin_anchor_txid`: 64-hex txid of the confirmed `0x09` anchor transaction
- `name_binding`: initial `seallink-name-binding/1` object (REQUIRED when `active_seq == 1`; optional and MAY be omitted whenever `active_seq > 1` using 78-byte self-describing `0x0c`, `D20-DEC-8`)
- `name_binding_txid`: 64-hex txid of the confirmed 78-byte `0x0c` anchor transaction
- `guardian_records[]`, `guardian_assents[]`, `roster_records[]`: optional lists of governance envelopes
- `recovery_bindings[]`, `voluntary_rebind_bindings[]`: optional candidate `seallink-name-binding/1` objects
- `capacity_record`, `end_record`: optional `seallink-capacity/1` / `seallink-end/1` envelopes
- `card`: optional `seallink-card/1` envelope (`card.kind == origin_class`, `card.name == bound_name`)
- `initial_guardian_disclosures`: optional map `{ "<slot>": { "salt_hex": "<64hex>", "name_pin"?: NamePin } }`
- `opened_majority_unix`, `majority_salt_hex`: optional disclosed human majority boundary

### 3.2 `forbid_ward` Policy per Verifier Entry Point

| Verifier Entry Point | Ward Handling (`capacity == "ward"`) | Refusal on Autonomous / Invalid Ward Action |
| --- | --- | --- |
| `verify_auth_challenge` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_auth_upgrade` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_owner_command` | **`forbid_ward = true`** (unconditional) | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_statement` (no `guardian_approvals`) | **`forbid_ward = true`** | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_statement` (`identity-link` + `guardian_approvals`) | Verified against active guardian quorum (`event_class = "contract_assent"`); `ward_name` mismatch refuses `ORIGIN_UNVERIFIED` | `ORIGIN_UNVERIFIED` / `GUARDIAN_QUORUM_UNMET` / `GUARDIAN_INACTIVE` |
| `verify_invocation` / `admit_and_reserve` | Ward issuer grants MUST carry valid `guardian_approvals[]` (quorum derived from action/event class); ward acting autonomously refused | `WARD_AUTONOMOUS_FORBIDDEN` / `GUARDIAN_QUORUM_UNMET` |
| `verify_assent` / `verify_contract_assents` | Ward party MUST carry `guardian_approvals[]` (`contract_assent`); self-signed ward assent refused | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_termination` | Ward party requires `guardian_approvals[]`; ward signing an `arbiter` branch refuses `WIRE_SIGNATURE` (mismatched arbiter signing policy) | `WARD_AUTONOMOUS_FORBIDDEN` / `WIRE_SIGNATURE` |
| `verify_migration` / `verify_federation_disclosure` / `verify_session_open` | Ward holder requires `guardian_approvals[]` on underlying grant/assent | `WARD_AUTONOMOUS_FORBIDDEN` |
| `verify_credential` / `verify_notary_act` / `verify_release` / `verify_set_entry` (`certs`) / `verify_origin_and_status` | **`forbid_ward = false`** (wards may be subjects/cert holders; `SUBJECT_ENDED` and active binding still checked; `verify_set_entry` on `auth`/`devices`/`members` and `verify_member_entry_proof` enforce `forbid_ward = true` on the owning/operator actor) | `SUBJECT_ENDED` / `ORIGIN_UNVERIFIED` / `WARD_AUTONOMOUS_FORBIDDEN` |

### 3.3 Deterministic Multi-Stage Validation Order Summary (`SL-ARCH-010`)

To guarantee 100% deterministic refusal-code agreement across independent clean-room implementations (Rust, Go, TypeScript, Python), every domain entrypoint MUST evaluate stages in this fixed order (returning the first refusal). *(Normative precedence: the owning `spec/SPEC-*.md` and `profiles/PROFILE-*.md` sections are authoritative over this summary table.)*

| Entrypoint | Fixed Normative Validation Order |
| --- | --- |
| **Wire Ingress (`SPEC-01 §7`)** | `1–4` UTF-8/I-JSON (`WIRE_JSON` / `WIRE_SIZE` depth `> 16` / `WIRE_DUPLICATE` / `WIRE_VALUE` / `WIRE_NUMBER` / `WIRE_STRING`) -> `5` JCS (`WIRE_NOT_CANONICAL`) -> `6` Type (`WIRE_TYPE`) -> `7` Size (`WIRE_SIZE`) -> `7b` Optional-module type gate (`ACTION_UNSUPPORTED`) -> `8` Closed Draft 2020-12 schema + cross-field membership (`WIRE_MEMBER`) -> `9a` `webauthn-fido2` gate (`ACTION_UNSUPPORTED`) -> `9b` Fixed semantic passes (`WIRE_INTEGER -> WIRE_STRING -> WIRE_KEY -> WIRE_SIGNATURE -> WIRE_CONSTRAINT -> CHAIN_SCRIPT_UNSUPPORTED`) -> `10` Chain-independent origin structural invariants (`ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`). |
| **`verify_invocation` (`SPEC-06 §4`)** | `1` Wire -> `2a` `[iat, exp)` -> `2b` Executor -> `3` Bundle wire & `(network, genesis)` -> `4` Chain observation (`VOID -> MISMATCH -> UNHEALTHY -> DISAGREEMENT -> CLOCK -> TIP_STALE`) -> `5` Journal continuity -> `5.5` Recipient auth (`key`/`group`/`name`, pre-auth manifest `record_head=false`) -> `5.6` Replay / cached receipt / unsettled `single_use` (`INVOKE_REPLAY`) -> `6` Closures (`GRANT_CLOSED -> ROW_STOPPED -> CRED_ISSUER_CLOSED -> NAME_ROLE_CHANGED -> SEAL_SPENT/SUBJECT_ENDED`) -> `7` Issuer/origin/ward -> `8` Contract/framework -> `9` Depth-2 delegation -> `10` Window/anchor/Profile `W`/seal/`executor_ref` -> `11` Action/text-ban/target/constraints/host payload digests -> `12` `pre_effect_recheck` + Pass-1 watermarks (`QUOTA_CLOCK_REGRESSION`) + ceiling (`QUOTA_EXCEEDED`) + atomic `reservation`. |
| **`verify_auth_challenge` / `verify_auth_upgrade` (`SPEC-03 §5`)** | Wire -> `network`/`genesis` (`CHAIN_MISMATCH`) -> unconditional `clock_watermark` (`CHAIN_CLOCK_ERROR`) & `check_chain_observation` -> mandatory `_check_journal` (`JOURNAL_LOST` / `JOURNAL_FENCED`) -> `expected_account_id` (mandatory on `auth-upgrade`, upgraded cells refuse nameless `auth-challenge`) / `service_id` / `audience` / `channel_binding` / `purpose`-scoped nonce / `expires_at > issued_at` (`AUTH_CHALLENGE_INVALID`) -> `[issued_at, expires_at)` (`AUTH_CHALLENGE_EXPIRED`) -> FIDO2 `expected_rp_id` OR exact host match (`AUTH_CHALLENGE_INVALID`) & `expected_hosts` (`WIRE_SIGNATURE`) -> nonce anti-replay (`INVOKE_REPLAY`) -> name + universal origin/ward gate (`forbid_ward=true`) + pre-auth `resolve_manifest(record_head=false)` -> `sets.auth` `AuthEntryProof` + seal + signature & presence (`AUTH_KEY_UNPINNED` / `WIRE_SIGNATURE`) -> post-auth `manifest-head` + `nonce` journal commit. |
| **`verify_owner_command` / `verify_statement` (`SPEC-03 §3, §6`)** | Wire -> `is_foreign_service` (`DEVICE_UNAUTHORIZED`) -> `network`/`genesis` (`CHAIN_MISMATCH`) -> `target_executor == expected_target_executor` (`DEVICE_UNAUTHORIZED`) -> `check_chain_observation` -> mandatory `_check_journal` (`JOURNAL_LOST` / `JOURNAL_FENCED`) -> `recovery_epoch_cutoff` & `nonce` replay (`INVOKE_REPLAY`) -> `[iat, exp)` / `[not_before, not_after)` (`INVOKE_TIME_INVALID`) -> mandatory `trust_root_pin` (`NAME_OWNER_MISMATCH` on `owner_command` and device-signed `statement`) -> name + universal origin/ward gate + pre-auth `resolve_manifest(record_head=false)` -> `sets.devices` / `link.grant` / `service.receipt_key` signature + ceiling/presence/FIDO2 (`expected_rp_id`, `expected_hosts`) -> `statement-head` monotonic `seq` per `signer_class` (`MANIFEST_ROLLBACK`) -> post-auth `manifest-head` + `nonce`/`statement-head` commit (`session-terminate` closes session; `policy-apply` verifies 3 equalities against `config-section`). |
| **`verify_log_checkpoint` (`SPEC-05 §6`)** | Wire -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal` -> `seq <= 4096` & `(seq == 4096 => terminal == true)` -> policy-only `TrustedEpochAnchor` validation -> `LOG_COMPROMISED` & `0x0b(log_seal)` closures (including behind anchor) -> `predecessor_chain` / persisted terminal handover ($O(1)$) + `log_id` recomputation + predecessor equivocation check -> `0x14` active-chain tx (`CRED_ANCHOR_MISSING` on missing `block_hash`) + Profile `W` + UTXO spine induction -> `ex_head` issuer/equivocation/RBF/4-site catch-up `head_inclusion_proof` & `reorg_prev_*`/`checkpoints_peaks[]`/`cumulative_entries_count` checks -> issuer `link.<role>` + `0x0b` + universal origin gate -> `is_head` unspent `vout 1` + heartbeat -> persist `log-head` (with `checkpoints_peaks[]`, `cumulative_entries_count`, `root_log_id`). |
| **`verify_migration` (`SPEC-07 §2`)** | Optional-module gate (`ACTION_UNSUPPORTED`) -> Wire -> `local_executor_pin` (`GRANT_EXECUTOR_MISMATCH`) -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal` -> closed `MigrationExportBundle` -> source & dest `forbid_ward=true` + source `service.receipt_key` sig + `MigrationInventory` allowlist & `(migration_id, holder_name, service_type, label)` + `inventory_sha256` -> (`stage` returns `ADMIT` with 0 writes) -> (`activate`) `(a)` `migration-fence` + spent `predecessor_grant_seals[]` -> `(b)` holder assent + origin/ward -> `(c)` holder `providers[]` `(service_type, label, dest_executor)` (`SERVICE_PROVIDER_UNBOUND`) -> `(d)` `migration-accept` (`dest_executor.service.receipt_key`) + uniqueness + per-`(holder, service_type, label)` monotonic `source_journal_pos` -> persist `migration-applied`. |
| **`verify_artifact_ticket` (`PROFILE-artifact-v1 §2`)** | Optional-module gate -> `journal.check_continuity()` -> `check_chain_observation(risk_class=1 if hardened else 2)` (`CHAIN_OBSERVATION_VOID`, `CHAIN_MISMATCH`, `CHAIN_UNHEALTHY`, `CHAIN_NODE_DISAGREEMENT`, `CHAIN_CLOCK_ERROR`, `CHAIN_TIP_STALE`) -> closed `GatekeeperPolicy` (`ActorRegistrationPin`) + `bootstrap_expires_at` + duplicate `trusted_notaries` -> Wire (`seallink-ticket/1`) -> `target_sha256 == artifact_target_id` -> stage `log-head` writes -> same-lineage provisional gossip deny-wins -> `release` (longest-prefix, pinned `log_id` no downgrade, `release_floor`) -> ALL trusted notarizations (global `"fail"` deny-wins before non-veto errors incl. `CHAIN_DEPTH_INSUFFICIENT`/`CHAIN_TX_CONSTRUCTION`) -> `absent_notary_proofs[]` (`hardened` mandatory, pre-validated before journal mutation) -> quorum check -> flush staged `log-head` writes strictly on `ADMIT`. |

---

## 4. Runner Execution Contracts (`43` Security / `15` Matrix Runners)

Return convention:
- In **`refusal-coverage-matrix.json`**, every case expects a single refusal code `expected_refusal` (verifier verdict is `REFUSE` with `refusal_code == expected_refusal`).
- In **`security-conformance.json`**, every case expects `(expected_verdict, expected_refusal)` where `expected_verdict ∈ {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "REFUSE", "UNCERTAIN"}` and `expected_refusal` is `null` on non-`REFUSE` verdicts.
  - For step-array runners (`session_lifecycle`, `multi_step_journal`, `sibling_rows_replay`, `restart_recovery`), each sub-step asserts its own `(want_verdict, want_refusal)` and the top-level verdict is `"ADMIT"` iff all sub-steps and post-conditions pass.
  - For **`two_phase_commit`** and **`commit_edge`**, the runner returns the terminal verdict `(verdict, refusal_code)` of the configured operation sequence (`ADMIT`, `UNCERTAIN`, or `REFUSE` with exact `refusal_code`, e.g., `INVOKE_REPLAY`, `WIRE_MEMBER`, `QUOTA_EXCEEDED`), matched directly against the case's `(expected_verdict, expected_refusal)`.

### 4.1 Wire, Script & Primitive Runners (`4` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `wire_raw` | Matrix | `raw_hex` | `max_bytes` | Runs the full wire verification pipeline (`SPEC-01 §7` Steps 1–10) on `bytes.fromhex(raw_hex)` with optional size cap `max_bytes`. |
| `raw_wire` | Security | *(one of)* `raw_bytes_utf8`, `raw_bytes_hex`, `object` | `enabled_modules`, `expected_type`, `max_wire_bytes`, `max_bytes_override` | If raw bytes/utf8: full `SPEC-01 §7` Steps 1–10. If decoded `object`: canonicalizes to JCS bytes (checking optional `<= max_wire_bytes` -> `WIRE_SIZE`) and runs the full `SPEC-01 §7` pipeline (Steps 1–10 including size and `expected_type` at Step 6). |
| `script_parse` | Matrix | `script_hex` | — | Parses Namecoin prefix script (`SPEC-02 §2.1`); parse error is the refusal code. |
| `opreturn_decode` | Both | `script_hex` *(Matrix)* or `script_pubkey_hex` *(Security)* | — | Decodes `SLNK` `OP_RETURN` script (`SPEC-02 §5.2`); decode error is the refusal code. |

### 4.2 Ledger, Identity, Manifest & Set Runners (`10` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `init_verifier` | Security | — | `binding_profile`, `enabled_modules`, `pinned_genesis`, `pinned_network`, `trusted_origin_issuer_pins` | Validates verifier constructor pins & `LedgerBindingProfile` (`trusted_origin_issuer_pins` MUST be closed `ActorRegistrationPin` `{name, registration, valid_from_height?}` objects — bare strings or missing `registration` -> `REFUSE / ORIGIN_UNVERIFIED`). |
| `chain_obs` | Security | `chain` | `rebracket`, `require_observation_bracket`, `risk_class` | Calls `check_rebracket(chain, risk_class)` if `rebracket` else `check_chain_observation(chain, risk_class)`. |
| `seal` | Security | `chain`, `seal` | `required_depth` | Calls `evaluate_seal(seal, chain, required_depth)` (`max(required_depth, operator_min_depth)`). |
| `single_use_seal` | Security | `chain`, `invocation_content_addr`, `seal` | `use_txid`, `required_depth` | Calls `evaluate_single_use_seal(seal, use_txid, invocation_content_addr, required_depth, chain)`. |
| `name_resolve` | Security | `chain`, `name` | `at_height`, `check_manifest`, `check_role`, `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `max_history_steps`, `presented_role_policy`, `recent_block_height`, `record_head`, `require_writer`, `require_history` | Calls `resolve_name(...)`; if `check_role`, chains `resolve_role_policy(...)`; if `check_manifest`, chains `resolve_manifest(..., record_head=record_head)` (default `record_head = true`). |
| `issuer_role` | Security | `anchor_height`, `chain`, `envelope`, `issuer_pin`, `role` | `journal`, `origin_bundle`, `require_custody_chain`, `resolve_at_tip` | Calls `verify_issuer_role_at_height(issuer_pin, envelope, role, anchor_height, chain, ...)`. |
| `set_entry` | Security | `chain`, `entry_proof`, `owner_manifest`, `owner_name`, `set_kind` | `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `required_depth` | Calls unified chain-anchored `verify_set_entry(entry_proof, set_kind, owner_name, chain, ...)`. |
| `cert_entry_proof` | Security | `cert_proof`, `chain`, `owner_manifest`, `statement` | `device_proof`, `executor_cfg`, `expected_hosts`, `expected_rp_id`, `is_foreign_service`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `private_body_hex`, `private_body_salt_hex`, `trust_root_pin` | Calls chain-anchored `verify_cert_entry_proof(cert_proof, statement, chain, ...)` (`verify_set_entry("certs")` + `verify_statement`; `trust_root_pin` mandatory when `device_proof` present). |
| `member_entry_proof` | Security | `chain`, `member_pin`, `member_proof`, `operator_manifest`, `operator_name` | `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `required_depth` | Calls chain-anchored `verify_member_entry_proof(...)` (`verify_set_entry("members")` + `NamePin` equality + `operator_min_depth`). |
| `statement` | Security | `chain`, `statement` | `allowed_fido2_origins`, `device_proof`, `enabled_modules`, `executor_cfg`, `expected_hosts`, `expected_policy`, `expected_rp_id`, `is_foreign_service`, `journal`, `local_host_id`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `owner_manifest`, `pending_override`, `private_body_hex`, `private_body_salt_hex`, `trust_root_pin`, `trusted_origin_issuer_pins` | Calls `verify_statement(...)` (`SL-ARCH-006`, foreign device ban, mandatory `trust_root_pin` when `device_proof` present, `statement-head` monotonic `seq` per `signer_class`, salted private `profile-section`, immutable per-kind `subject_scope_key`, `root-rotate`/`root-cancel` override checks, `forbid_ward`). |

### 4.3 Authentication & Owner Control Runners (`3` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `auth_challenge` | Both | `chain`, `challenge`, `journal`, `service_id` | `allowed_fido2_origins`, `auth_proof`, `enabled_modules`, `executor_cfg`, `expected_audience`, `expected_channel_binding`, `expected_origin_hosts`, `expected_registration`, `expected_rp_id`, `expect_registration`, `manifests`, `origin_bundle`, `upgraded_accounts` | Calls `verify_auth_challenge(...)` (`forbid_ward = true`, `webauthn-fido2` gating, exact host / explicit `expected_rp_id`, scoped `purpose: "auth-challenge"` nonce, unconditional `clock_watermark`, upgraded provisional cells refuse nameless challenges). |
| `auth_upgrade` | Security | `auth_proof`, `chain`, `expected_account_id`, `expected_provisional_auth_pubkey`, `expected_service_id`, `manifests`, `upgrade` | `allowed_fido2_origins`, `enabled_modules`, `executor_cfg`, `expected_audience`, `expected_channel_binding`, `expected_origin_hosts`, `expected_provisional_auth_alg`, `expected_provisional_rp_id`, `expected_rp_id`, `journal`, `operator_min_depth`, `origin_bundle` | Calls `verify_auth_upgrade(...)` (`forbid_ward = true`, mandatory `expected_account_id`, scoped `purpose: "auth-upgrade"` verifier-issued `nonce`, provisional `rp_id` continuity via `expected_provisional_rp_id`). |
| `owner_command` | Both | `chain`, `command`, `device_proof`, `is_foreign_service` | `allowed_fido2_origins`, `enabled_modules`, `executor_cfg`, `expected_hosts`, `expected_rp_id`, `expected_target_executor`, `journal`, `l2_statement`, `manifests`, `origin_bundle`, `owner_manifest`, `trust_root_pin` | Calls `verify_owner_command(...)` (`forbid_ward = true`, `is_foreign_service` -> `DEVICE_UNAUTHORIZED`, mandatory `trust_root_pin` + `expected_target_executor` + `journal`, `iat <= now < exp -> INVOKE_TIME_INVALID`, `operator_min_depth`; `session-terminate` closes `arguments.session_id`; `policy-apply` enforces 3 equalities against `l2_statement` `config-section`). |

### 4.4 Origin, Guardianship & Contract Runners (`6` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `origin_status` | Both | `chain`, `origin_bundle`, `trusted_origin_issuer_pins` | `assert_binding_id`, `at_height`, `at_time`, `expect_active_name`, `expect_emancipated_by_majority`, `expect_rebind_outcome`, `expect_recovery_burned`, `expect_recovery_outcome`, `expect_slot_states`, `historical_existence_only`, `journal`, `max_automaton_steps`, `operator_min_depth` | Calls `verify_origin_and_status(...)` (including 100% chain-only 78-byte `0x0c` & 82-byte `0x13` 6-subphase automaton with `aborted_rec_invalid` / `aborted_b2_invalid`, `{origin/1, active B_k}` minimal backup, unified on-chain `T_offer`, slot-independent durable `halted` guardian fast-halt, `zero_authority` failed-assent tenures, and sticky adult State 4); returns `ADMIT_WARD` or `ADMIT_AUTONOMOUS` (or `REFUSE`), checking optional post-condition assertions. |
| `assent` | Both | `assent`, `chain`, `contract` | `anchor_height`, `anchor_time`, `assent_anchor_txid`, `assent_batch_proof`, `contract_anchor_txid`, `enabled_modules`, `journal`, `operator_min_depth`, `origin_bundle`, `trusted_origin_issuer_pins` | Calls `verify_assent(...)` (BIP-340 party or ward `guardian_approvals[]`, symmetric `0x01`/`0x02` on-chain anchoring for ALL parties of anchored contracts, historical anchor check). |
| `contract_assents` | Security | `assents`, `chain`, `contract` | `anchor_height`, `anchor_time`, `assent_anchors`, `contract_anchor_txid`, `journal`, `origin_bundle`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins` | Calls `verify_contract_assents(...)` (verifies full multi-party coverage, symmetric `0x01`/`0x02` `assent_anchors` for anchored contracts, & unique `party_id`). |
| `termination` | Security | `chain`, `contract`, `termination` | `journal`, `origin_bundle`, `origin_bundles_by_oid`, `spend_txid`, `trusted_origin_issuer_pins` | Calls `verify_termination(...)` (strict `termination_branch` vs seal compatibility, arbiter separation requiring explicit BIP-340 `arbiter_signing_policy`, and `spend_txid` confirmed seal-spend + Profile `W` check). |
| `verdict` | Security | `chain`, `contract`, `verdict` | `anchor_txid`, `prev_verdict` | Calls `verify_verdict(...)` (Risk Class 2 chain observation + moderator violation verdict chain enforcing matching `contract_id` & `grant_id` + optional `0x03` anchor check). |
| `historical_rereg` | Security | `chain`, `name`, `new_owner_policy`, `new_registration`, `old_anchor_txid`, `old_credential`, `old_owner_policy`, `old_registration`, `pinned_genesis`, `pinned_network`, `post_expiry_anchor_txid`, `post_expiry_credential` | — | Verifies simultaneously from ONE `ChainView`: new holder `resolve_name` `ADMIT`, old holder live `NAME_OWNER_MISMATCH`, old historical `eternal` credential `ADMIT`, and post-expiry credential `NAME_EXPIRED`. |

### 4.5 Credentials, Notary, Releases, `0x14` Logs & `PROFILE-artifact-v1` Runners (`7` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `credential` | Both | `chain`, `credential` | `allow_reinstatement`, `anchor_txid`, `expected_log_id`, `heartbeat_max_blocks`, `issuer_origin_bundle`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle`, `pinned_network`, `supported_kinds`, `trusted_epoch_anchor`, `trusted_origin_issuer_pins`, `withdrawal_doc` | Calls `verify_credential(...)` (supports `eternal`, `revocable`, `log_tracked` historical subject at `h_cp`, `LOG_ENTRY_REVOKED`, `expected_log_id`, policy-only `trusted_epoch_anchor`, universal origin gate). |
| `notary_act` | Both | `chain` + `notary` *(Security)* or `notary_act` *(Matrix)* | `allow_reinstatement`, `allowed_notaries`, `anchor_txid`, `contract_obj`, `expected_child_binding`, `expected_log_id`, `expected_notary_name`, `heartbeat_max_blocks`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle`, `risk_class`, `trusted_epoch_anchor`, `trusted_origin_issuer_pins`, `withdrawal_doc` | Calls `verify_notary_act(...)` (including `0x05` `withdrawal_doc` verification parity, `contract-ruling` optional `contract_obj` cross-check, policy-only `trusted_epoch_anchor`, and `log_tracked`). |
| `release` | Security | `chain`, `release` | `allow_reinstatement`, `anchor_txid`, `expected_log_id`, `heartbeat_max_blocks`, `journal`, `log_ctx`, `operator_min_depth`, `origin_bundle`, `trusted_epoch_anchor` | Calls `verify_release(...)` (`link.release`, `artifact_target_id`, policy-only `trusted_epoch_anchor`, `log_tracked` / `eternal`). |
| `log_checkpoint` | Both | `chain`, `checkpoint`, `checkpoint_txid` | `expect_closure_written`, `expect_cumulative_entries_count`, `expect_journal_writes`, `expect_log_head_txid`, `expect_peaks_len`, `expected_log_id`, `genesis_seal`, `head_inclusion_proof`, `is_head`, `journal`, `max_total_0x14_steps`, `operator_min_depth`, `origin_bundle`, `predecessor_chain`, `predecessor_terminal_checkpoint`, `prev_checkpoint`, `prev_checkpoint_txid`, `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, `reorg_prev_checkpoints_proof`, `replay_restart_check`, `required_depth`, `trusted_epoch_anchor` | Calls `verify_log_checkpoint(...)` (`seq <= 4096` & `#4096 terminal: true`, policy-only `TrustedEpochAnchor` cold/warm stop, `0x0b(log_seal)` EOL freeze + handover propagation, `0x14` UTXO walk, 4-site stateful jump `head_inclusion_proof` / `reorg_prev_*`, honest same-`seq` RBF `peaks[]` retention, `checkpoints_peaks[]` & `cumulative_entries_count` assertions). |
| `log_fraud` | Security | `chain`, `fraud` | `expect_zero_closures`, `expect_zero_writes`, `journal`, `operator_min_depth`, `origin_bundle`, `post_fraud_log_ctx`, `post_fraud_policy`, `post_fraud_release`, `post_fraud_ticket`, `trusted_epoch_anchor` | Calls `verify_log_fraud(...)` (seal-chain-authenticated Modes 2/3/4 incl. non-adjacent seal-chain descent, Mode 4 `cp_next_raw_hex` requiring `cp_prev` + strict `L1_terminal -> L2` attribution, Mode 3 unchanged leaf `CHAIN_FRAME_INVALID` & unconditional `rec_b` sig window + cross-handover delta, decoupled Mode 4d count, post-terminal `L1_zombie`, `<= 1` transition/key/checkpoint `state_seq` arithmetic, and policy-only `TrustedEpochAnchor` stop). |
| `artifact_ticket` | Both | `chain`, `policy`, `ticket` | `enabled_modules`, `journal`, `origin_bundle`, `origin_bundles_by_oid`, `provisional_revocations` | Module `artifact-notarization`: calls `verify_artifact_ticket(...)` (`PROFILE-artifact-v1` Gatekeeper `ActorRegistrationPin`, `m-of-n` quorum, `log_tracked`-scoped absent-notary `target:` veto, pinned `log_id` no downgrade, `valid_log_ids` handover, 4-site stateful catch-up, `release_floor`, `fsverity-sha256`, same-lineage gossip `state_seq` supersession with zero pre-refusal `log-head` write, global deny-wins). |
| `tier2_name_history` | Security | `expected_owner_policy`, `page`, `pinned_network` | `allow_unresolved_voluntary_rebind`, `current_time`, `enabled_modules`, `expect_bridged_pre_registration`, `expect_entries_seen`, `expect_final_owner_policy`, `expect_final_owner_policy_is_none`, `expect_next_cursor`, `expect_next_cursor_owner_policy`, `expect_next_header_checkpoint`, `expect_owner_authored`, `expect_writer_verified`, `expected_cursor`, `expected_registration`, `max_tip_age_seconds`, `minimum_chainwork`, `pinned_genesis`, `require_writer`, `trusted_checkpoint` | Module `artifact-notarization`: calls `verify_tier2_name_history_page(...)` (Namecoin `nc28.0` SPV `CAuxPow`, BIP94 regtest timewarp, Page-1 cold-rotation witness derivation, `LegacyFirstUpdateProof` & legacy registrar `OP_NAME_NEW` parity, exact `OP_NAME_*` locator, `entries_seen <= 16384` + `writer_verified`, terminal `final_owner_policy == expected_owner_policy` & `max_tip_age_seconds` `CHAIN_TIP_STALE`, `expected_registration`, `NameHistoryCursor` binding `name` & `registration`). |

### 4.6 Grants, Two-Phase Execution, Journal & Optional Module Runners (`15` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `invocation` | Both | `bundle`, `chain`, `executor_cfg`, `invocation`, `journal` | `actual_message_meta`, `actual_quota_usage`, `allow_window_only`, `enabled_modules`, `executed_resource_path`, `expect_zero_closures`, `expect_zero_writes`, `external_witness`, `operator_min_depth`, `raw_body_hex`, `raw_brief_hex`, `raw_input_hex`, `raw_message_hex`, `require_observation_bracket`, `trusted_origin_issuer_pins`, `use_txid`, `write_race`, `write_token` | Calls `verify_invocation(...)` (full `SPEC-06 §4` admission pipeline including Steps 5.5/5.6 early auth & replay across all modes, `mailbox_bindings`, host payload digest checks `raw_body_hex`/`raw_brief_hex`/`raw_input_hex`/`executed_resource_path`, Step 12 `not_after_unix`, and `write_race` CAS fault injection). |
| `two_phase_commit` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `invocation`, `journal_id` | `actual_quota_usage`, `drop_receipt_blob_on_restart`, `expect_cached_receipt_ca`, `raw_message_hex`, `receipt_env`, `retry_before_commit`, `use_txid` | Exercises Phase 1 `admit_and_reserve()` -> optional pre-commit `UNCERTAIN` retry (0 writes) -> Phase 2 `commit_result(receipt_env)` -> full journal serialization & witness-verified restart replay -> post-restart retry idempotency (0 writes); returns terminal `(verdict, refusal_code)`. |
| `commit_edge` | Security | `chain`, `executor_cfg`, `journal_id`, `receipt_env` | `actual_message_meta`, `actual_quota_usage`, `admit_replay_after_p2`, `bundle`, `expect_head_commitment`, `expect_settlement_order`, `expect_settlement_recorded_at`, `expect_single_use_closure_count`, `expect_total_entries`, `extra_commits`, `invocation`, `override_grant_id`, `post_restart_new_invocation`, `second_receipt_env`, `self_contained_restart`, `skip_phase1`, `use_txid` | Exercises edge cases of `admit_and_reserve()` + `commit_result()` (settlement ordering, Pass 0/1/2 reconciliation, idempotent/conflicting second commits, self-contained restarts, single-use closure counts); returns terminal `(verdict, refusal_code)`. |
| `single_use_anti_dos` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `foreign_invocation`, `foreign_use_txid`, `good_invocation`, `good_use_txid`, `journal_id` | — | Verifies foreign `0x11` spend returns `SEAL_SPENT` with 0 journal writes, leaving the real grantee's `good_invocation` + `good_use_txid` able to `ADMIT`. |
| `sibling_rows_replay` | Security | `chain`, `check_balances`, `executor_cfg`, `journal`, `steps` | — | Runs sequential sibling-row `verify_invocation` steps, replays persisted entries into a fresh journal, and verifies exact `(scope, qkey, bucket_id)` balances on both live and replayed journals. |
| `restart_recovery` | Security | `executor_cfg`, `journal_id`, `post_restart_steps`, `pre_restart_steps` | `trusted_origin_issuer_pins` | Runs `pre_restart_steps`, serializes `entries` + `receipt_store`, replays into a fresh journal asserting identical `commitment`/`pos`/`quotas_used`/`quota_watermarks`/`receipts`, then executes `post_restart_steps`. |
| `multi_step_journal` | Security | `journal`, `steps` | `expect_head_commitment`, `operator_min_depth`, `trusted_origin_issuer_pins` | Executes sequential stateful journal operations (`invocation`, `credential`, `federation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `statement`, `origin_status`, `manifest`, `record_closure`, `replay_restart`) asserting per-step `(want_verdict, want_refusal)` and entry/closure deltas. |
| `continuity` | Security | `journal` | — | Instantiates journal from `JournalSeed` and evaluates `check_continuity()`. |
| `replay_journal_tamper` | Security | `entries`, `journal_id` | `genesis`, `network`, `receipt_store`, `require_witness`, `session_token_map`, `witness_commitment`, `witness_pos`, `write_token_active` | Replays persisted entries with optional external CAS witness `(witness_pos, witness_commitment)` and evaluates `check_continuity()` to test tamper, truncation, witness mismatch, cross-chain replay, and fencing refusals. |
| `journal_cas_fence` | Security | `journal_id` | `append_body`, `append_kind`, `chain_scope`, `external_witness`, `initial_entries`, `replica_b_advance`, `store_readable`, `use_closure_helper`, `witness_commitment`, `witness_journal_id`, `witness_pos`, `witness_readable`, `write_token`, `write_token_active` | Declarative CAS witness fencing test: initializes Replica A with `(journal_id, chain_scope, external_witness, write_token, initial_entries, store_readable, witness_readable, witness_pos, witness_journal_id, witness_commitment, write_token_active)`, optionally executes `replica_b_advance` (`{new_write_token, append_kind, append_body}`) advancing the shared external witness, then attempts Replica A's `append(append_kind, append_body)` (or `record_closure` when `use_closure_helper == true`) -> returns `ADMIT` or `REFUSE` with the exact refusal code (`JOURNAL_FENCED` / `JOURNAL_LOST` / `WIRE_MEMBER` / etc.). |
| `journal_entry_wire` | Security | `body`, `journal_id`, `kind` | `expect_exact_bytes`, `expect_gt_16384` | Calls journal `append(kind, body)` (which MUST reject invalid entries before mutating journal state), checks byte bounds (`<= 65536`), and asserts the emitted canonical JCS bytes pass `SPEC-01 §7`. |
| `bearer_session` | Both | `chain`, `journal`, `slot_binding`, `token` | `action`, `actual_message_meta`, `arguments`, `contract_env`, `disclosed_clauses`, `enabled_modules`, `executor_cfg`, `expect_zero_writes`, `framework_contract_env`, `framework_disclosed_clauses`, `grant_env`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `parent_grant_env`, `target` | Module `bearer-sessions`: calls `verify_bearer_session(...)` (`SPEC-06 §5`: full matched-capability `own`/`row` debit + mirrored `session` debit, live `executor_ref`, `required_quotas`, `opener_auth_seal` & `member_entry_seal` checks, `contract` + `framework_contract` `machine_clause_indices` & `config_sha256`, `not_after_unix`). |
| `session_lifecycle` | Security | `executor_cfg`, `steps` | `enabled_modules`, `journal`, `manifests`, `trusted_origin_issuer_pins` | Module `bearer-sessions`: executes sequential `session_open` (capturing `__FROM_OPEN__` bearer token, `session_id = object_id(open.payload)`), `bearer_session` (where explicit per-step `executor_cfg` or `manifests` overrides top-level defaults, including `null` / `{}`), and `replay_restart` steps with per-step verdict, `expect_debit_count`, `expect_bearer_token`, and balance assertions. |
| `migration` | Both | `chain`, `export_bundle`, `journal`, `manifests`, `migration` | `dest_accept_stmt`, `enabled_modules`, `expect_zero_writes`, `holder_assent`, `local_executor_pin`, `mode`, `operator_min_depth`, `origin_bundle`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins` | Module `service-migration`: calls `verify_migration(...)` (`SPEC-07 §2`, mandatory `label` binding against `MigrationInventory.label` & `holder.manifest.providers[]`, `migration-accept` strictly signed by `dest_executor.service.receipt_key`, per-label monotonic `source_journal_pos`). |
| `federation` | Both | `chain`, `grant`, `peer_ctx`, `policy` | `enabled_modules`, `journal`, `trusted_origin_issuer_pins` | Module `federated-screening`: calls `verify_federation_disclosure(...)` (`SPEC-07 §3`: pre-auth ordering before `evaluate_seal(..., journal)`, separate `issuer_origin_bundle` vs `recipient_origin_bundle`, full Step-8 `contract_id`/`machine_clause_indices`/unconditional `config_sha256` verification, `A == R -> CHAIN_RECENCY_INVALID`, `all()` quotas, `external_mutation == false`, `trusted_peer_keys`, `local_executor_name`, Phase-2 mandatory `trust_root_pin` + `expected_target_executor` + verifier-local `policy.disclosure_fields` + `peer_id == grant.recipient.name`). |

---

## 5. Direct Vector Suites Contract (`Phase A`)

### 5.1 `vectors/wire-jcs-and-hashes.json`
Each top-level section asserts exact deterministic byte/hex outputs or refusal codes:
- `jcs_positive[]`: raw UTF-8 strings (`input_utf8`) that MUST pass `SPEC-01 §7` Steps 1–5 (`expected: "VALID"`).
- `jcs_negative[]`: raw byte hex (`input_hex`) that MUST fail Steps 1–5 with the exact `expected_refusal` (including Unicode noncharacters -> `WIRE_STRING`).
- `three_hashes_and_signatureset`: golden `object_id`, `signing_digest`, `content_addr`, and BIP-340 `SignatureSet` verification over an envelope.
- `clause_commitment`: salted `clause_commit(clause, salt)` golden digest.
- `device_signature_algorithms`: positive & negative primitive vectors for `p256`, `ed25519`, `ssh-ed25519` (103B `SSHSIG` + stock OpenSSH `.sig`), and `webauthn-fido2` (`fido2-es256`, `fido2-eddsa` — each WebAuthn entry is explicitly tagged `"module": "webauthn-fido2"` and requires the optional module to be enabled).
- `ed25519_speccheck`: cofactorless RFC 8032 Ed25519 edge vectors plus the 5 canonical `x25519` low-order u-coordinates and bit-255 rejection cases.
- `artifact_and_log_primitives`: `artifact_target_ids`, `auxpow_expected_index_goldens`, `auxpow_parent_is_auxpow_reject`, `ed25519_mixed_order_R_reject`, `fsverity_sha256_linux`, `loc_type_frames`, `log_entry_digests`, `log_id_golden`, `log_id_with_predecessor`, `pii_disclosure_golden`, `rfc9162_checkpoints_tree`, `salted_set_merkle_construction` (`D = 16, 20, 34`, including indices `> 2^32` and collision tie-breaking), `smt256_fixed_depth`, `smt256_multi_leaf`, `sshsig_real_keygen`, and `x25519_low_order_rejects`.
- `journal_commit_vectors`: symmetric BIP-340 tagged `c(0) = H_tag("seallink-journal-init/1", canonical_JCS({"genesis", "journal_id", "network"}))` and sequential `c(n) = H_tag("seallink-journal-step/1", c(n-1)_32B || canonical_JCS(entry_n))` over full 6-field schema-valid `seallink-journal-entry/1` records.

### 5.2 `vectors/ledger-scripts-and-opreturn.json`
- `namecoin_prefix_scripts`: positive (`NAME_NEW`, `NAME_FIRSTUPDATE`, `NAME_UPDATE`, `OP_0`) and negative script-parsing vectors.
- `script_policies`: `ScriptPolicy` / `OwnerScriptPolicy` / `BranchKeySpec` compilation to exact `scriptPubKey` & `witnessScript` hex.
- `bip68_csv_golden`: exact `CScriptNum` encoding of relative locktime delays (`16, 17, 127, 128, 32767, 32768, 65535`).
- `cpfp_anchor`: standard 4-byte `P2A` (`51024e73`) witness v1 anchor script and dust floor (`240` sat; optional `$comment` notes informative regtest evidence path).
- `opreturn_frames`, `opreturn_criticality`, `opreturn_ignored`, `opreturn_negative`: exact encoding/decoding of `SLNK` `0x01`–`0x14` (including 78-byte self-describing `0x0c` with uint32 `target_reg_vout` and 82-byte self-describing `0x13` with uint32 `b2_reg_vout`), `0x15..0x1f` (`critical_forward_only`), `0x20..0x2f` (`advisory_ignorable`), `SLSC` ignored sibling prefix, and negative frame errors (`CHAIN_FRAME_INVALID`, including legacy 42-byte `0x0c` and legacy 80-byte `0x13`).
- `script_policies_negative`: invalid `ScriptPolicy` inputs that MUST refuse `CHAIN_SCRIPT_UNSUPPORTED` (including `either_of_2` with `2-of-2` branch `a`).
- `merkle_batch_0x02`: `seallink-merkle-leaf/1` & `seallink-merkle-node/1` root & proof verification.
- `namecoin_consensus_retargets`: archival Namecoin mainnet `H - 2017` retarget heights (`24192`, `30240`, `733824`) *(AuxPoW `CAuxPow` / `GetExpectedIndex` goldens live in `wire-jcs-and-hashes.json#artifact_and_log_primitives.auxpow_expected_index_goldens`)*.

### 5.3 `vectors/constraints-and-schemas.json`
- `predicate_matches[]`: Constraint Algebra evaluation (`eq`, `in`, `not_in`, `prefix`, `suffix`, `range`, `hash_eq`) -> `true`/`false`.
- `predicate_narrowing[]`: monotonic child-vs-parent narrowing checks -> `true`/`false`.
- `negative_schema_fixtures[]`: wire objects failing Step 8 closed Draft 2020-12 schema validation -> uniform **`WIRE_MEMBER`**.
- `negative_semantic_fixtures[]`: schema-valid objects failing Step 9a (`ACTION_UNSUPPORTED`), Step 9b (`WIRE_INTEGER`..`CHAIN_SCRIPT_UNSUPPORTED`), or Step 10 (`ORIGIN_UNVERIFIED`). Any entry tagged `"stage": "post_wire_mechanical_check"` (such as `grant-terms-text-on-mechanical-mail`) tests the `SPEC-06 §4 Step 11c` mechanical-action `GRANT_TEXT_FORBIDDEN` check rather than `SPEC-01 §7`.
- `negative_guardian_consistency_fixtures[]`: `SL-ORIG-016` guardian policy structural checks.

---

## 6. Sequential End-to-End Traces Contract (`Phase B`)

All four sequential traces execute against a stateful `ChainView` and `FencedJournal` initialized from `initial_chain_state` / `initial_journal_state` (or `chain_state`):

- **Normative `chain_patch` Merge Semantics (RFC 7396 JSON Merge Patch):** Whenever a trace step carries `"chain_patch"`, apply a **recursive RFC 7396 JSON Merge Patch** onto the current `ChainView` state object:
  - For every key `(k, v)` in `patch`: if `v` is `null`, delete key `k` from `target` (if present); else if both `target[k]` and `v` are JSON objects, recursively merge `v` into `target[k]`; else replace `target[k]` with a deep copy of `v`.
  - Lists (e.g., `outputs`, `updates`, `opreturns`) are replaced wholesale when specified in `patch`, per RFC 7396.
- **§6.1 `trace-01-mail-offline-revoke.json`:** Initializes `Tier1Verifier` + `FencedJournal` from `initial_chain_state`, `initial_journal_state`, and `executor_config`. For each step in `steps[]`: apply `chain_patch` (if present), run `verify_invocation` (checking `actual_message_meta` & `ledger_state.mime_bytes_hex`), assert exact `(expected_verdict, expected_refusal)`, `result_object` / `result_sha256` (on `ADMIT`), signed `seallink-receipt/1` (`receipt`), and `journal_write` / `settlement_journal_write` commitments.
- **§6.2 `trace-02-guardian-succession-assent.json`:** Verifies `origin` (`0x09`) + `name_binding` (`0x0c`), initial activation (`0x12`), two-stage succession (`0x0d`->`0x0e`), roster transition (`0x0f`), ward contract assents (`assent_verdicts[]`), co-tenant `party_id` isolation (`co_tenant_same_role_contract`), and both `name_recovery_positive_traces` branches (`branch_a_timely_0x10_cancel_restores_b1` and `branch_b_post_delay_recovery_promotes_b3`, asserting `expected_active_binding_id`, `expected_active_recovery_seal`, and `expected_cancelled_b2_refusal` / `expected_superseded_b1_refusal`).
- **§6.3 `trace-03-delegation-pool-single-use.json`:** Verifies `r85_aggregate_budget` (positive + `r85_negative_parent` + `r86_negative_parent`), executes `child_1_trace[]` (`admit_and_reserve`, crash `UNCERTAIN`, `confirm_use_tx_patch`, `commit_result`, witness-verified restart replay, idempotent retry), `atomic_quota_rollback` (dual-account `own` + `row` structured 4-element `[kind, resource, unit, window]` quota keys verified across live and replayed journals), and `child_2_issuer_revocation`.
- **§6.4 `trace-04-agent-guardian-intake.json`:** Initializes ward agent origin bundle + `executor_config` (`pinned_ward_origin_id`), executes each step in `steps[]` (inactive guardian slot, downgraded `event_class = "routine_read"`, `strict_drop`, and 2-of-2 `ADMIT`), asserting exact `(expected_verdict, expected_refusal)`, `frame_sha256`, and `result_sha256`.

---

## 7. Canonical NDJSON Conformance Output Contract (`D20-DEC-10`)

To enable byte-identical cross-language conformance verification (`cmp` / SHA-256 comparison across Python, Go, Rust, and future implementations for the `v1.0.0-rc1` dual-implementation gate in `CONFORMANCE.md §4`), every conformance runner MUST support emitting a canonical **newline-delimited JSON (NDJSON)** file (`tools/speclint.py --require-jsonschema --emit-ndjson <path>`).

### 7.1 Row Schema & Encoding (`schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow`)
- Each line is **strictly one single-line Restricted RFC 8785 JCS JSON object** (UTF-8, lexicographically sorted keys, zero extra whitespace, NO HTML-escaping of `& < >`) terminated by a single LF byte (`\n`, `0x0a`), conforming to `CanonicalNdjsonRow`:
  ```json
  {"id":"...","ok":true,"refusal_code":"","suite":"...","verdict":"..."}
  ```
- Field semantics:
  - `id` (`string`, `1..256`): exact deterministic case or trace-step identifier (`§7.2`).
  - `ok` (`boolean`): `true` iff the implementation's observed outcome matched the vector's expected outcome (including all asserted digests, commitments, and post-conditions), else `false`.
  - `refusal_code` (`string`): exact observed registered refusal code (e.g. `"WIRE_MEMBER"`, `"SEAL_SPENT"`) when refused, OR empty string **`""`** when not refused (NEVER `null`, keeping every NDJSON line 100% Restricted JCS!).
  - `suite` (`string`): exact suite filename from `conformance/floor.json["required_vector_suites"]` (e.g. `"security-conformance.json"`).
  - `verdict` (`string`): exact observed verdict — `"PASS"` or `"REFUSE"` for the 3 direct primitive suites (`constraints-and-schemas.json`, `ledger-scripts-and-opreturn.json`, `wire-jcs-and-hashes.json`); `"ADMIT"`, `"ADMIT_WARD"`, `"ADMIT_AUTONOMOUS"`, `"UNCERTAIN"`, or `"REFUSE"` for the 2 runner suites (`refusal-coverage-matrix.json`, `security-conformance.json`) and 4 sequential traces (`trace-01`..`trace-04`).

### 7.2 Exact Deterministic Suite & Row Ordering
1. **Suite order:** Sorted lexicographically matching `conformance/floor.json["required_vector_suites"]`:
   1. `constraints-and-schemas.json`
   2. `ledger-scripts-and-opreturn.json`
   3. `refusal-coverage-matrix.json`
   4. `security-conformance.json`
   5. `trace-01-mail-offline-revoke.json`
   6. `trace-02-guardian-succession-assent.json`
   7. `trace-03-delegation-pool-single-use.json`
   8. `trace-04-agent-guardian-intake.json`
   9. `wire-jcs-and-hashes.json`
2. **Per-suite row granularity & exact array order:**
   - **Direct primitive suites (`constraints-and-schemas.json`, `ledger-scripts-and-opreturn.json`, `wire-jcs-and-hashes.json`):** Iterate top-level test sections in sorted key order, emitting one row per vector in exact array order using `id = "<section>#<vector_id_or_index>"` (`verdict = "PASS"` on valid/positive check or `"REFUSE"` with observed `refusal_code` on negative check).
   - **Runner-dispatched suites (`refusal-coverage-matrix.json`, `security-conformance.json`):** Emit one row per entry in `cases[]` in exact array order using `id = case["id"]` (`verdict ∈ {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "REFUSE"}`).
   - **Sequential E2E traces (`trace-01`..`trace-04`):** Emit one row per executed step in exact deterministic step order keyed as **`<trace_id>#step-<n>`** (`1`-based sequential step index matching the trace execution steps in `§6.1–§6.4`).

### 7.3 Normative Sample Output
```jsonl
{"id":"jcs_negative#nonchar-fdd0","ok":true,"refusal_code":"WIRE_STRING","suite":"wire-jcs-and-hashes.json","verdict":"REFUSE"}
{"id":"rc-wire-member","ok":true,"refusal_code":"WIRE_MEMBER","suite":"refusal-coverage-matrix.json","verdict":"REFUSE"}
{"id":"trace-01#step-1","ok":true,"refusal_code":"","suite":"trace-01-mail-offline-revoke.json","verdict":"ADMIT"}
```
The SHA-256 digest of the complete UTF-8 LF-terminated NDJSON file (`canonical_ndjson_sha256`) and exact line count (`total_cases`) MUST match identically across Python (`speclint.py --emit-ndjson`), Go, and Rust in `conformance/independent-verification.json`.
