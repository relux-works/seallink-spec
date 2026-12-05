# SealLink Conformance Vector Runner Contract (`v1.0.0-draft.21`)

- **Version:** `1.0.0-draft.21`
- **Status:** `decided` (normative conformance harness specification)
- **Companion Schema:** [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json)
- **ChainView ABI Schema:** [`conformance/schemas/chainview.schema.json`](../conformance/schemas/chainview.schema.json)

This document specifies the **complete, language-independent execution contract** for all 9 conformance vector suites under `vectors/` so an independent clean-room verifier (Rust, Go, TypeScript, C, Python, etc.) can execute **100%** of `vectors/*.json` strictly from `spec/`, `schemas/`, `registry/`, and this document without reading any reference implementation.

---

## 1. Suite Inventory

| Vector Suite | Format | Scope |
| --- | --- | --- |
| `wire-jcs-and-hashes.json` | Direct crypto & wire primitives (`§5.1`) | Restricted JCS (+/-, incl. Unicode noncharacters -> `WIRE_STRING` and numeric syntax tokens -> `WIRE_NUMBER`), HTML-escaping goldens, 3 hashes, `clause_commit`, `claim_obj_golden`, BIP-340 `SignatureSet` (+/-), cofactorless Ed25519, low-S P-256, OpenSSH `ssh-ed25519` 103B `SSHSIG` (+ stock `ssh-keygen` sig), `webauthn-fido2` (`device_signature_algorithms` + `fido2_wire_checks`, tagged `module: "webauthn-fido2"`), `x25519` 5 canonical low-order points / bit-255, sparse masked salted Merkle construction (`D = 16, 20, 34`, slot-collision tie-breaking, indices `> 2^32`), `fsverity-sha256`, `artifact_target_id`, `compute_log_id`, `log_entry_digest`, RFC 9162 (`checkpoint_state_ids` & §2.1.4 consistency proofs), SMT256, `CAuxPow` `GetExpectedIndex` goldens, `seallink-pii-disclosure/1` golden, `journal_commit` (symmetric BIP-340 tagged `seallink-journal-init/1` & `seallink-journal-step/1` + 6-field `seallink-journal-entry/1`). |
| `ledger-scripts-and-opreturn.json` | Direct ledger primitives (`§5.2`) | Namecoin prefix scripts (+/-, consensus `CNameScript`), `ScriptPolicy` compilation (+/-, incl. `BranchKeySpec`, rejecting `either_of_2(2-of-2, b)` at Step 9b.6), BIP-68 CSV `CScriptNum` (`16/17/127/128/32767/32768/65535`), `P2A` CPFP, `SLNK` `OP_RETURN` (`0x01`–`0x14` incl. 78-byte self-describing `0x0c` with uint32 `target_reg_vout` and 82-byte self-describing `0x13` with uint32 `b2_reg_vout`, `0x15..0x1f` `critical_forward_only`, `0x20..0x2f` `advisory_ignorable`, `SLSC` ignored), Merkle batch `0x02`, Namecoin archival retargets (`H - 2017`), `mainnet_auxpow_archival`, and consensus `cast_to_bool_checks`. |
| `constraints-and-schemas.json` | Direct algebra & wire pipeline (`§5.3`) | All 7 Constraint Algebra predicates (`predicate_matches` + `predicate_narrowing`), Step 8 uniform `WIRE_MEMBER` (`negative_schema_fixtures`), ChainView ABI negative fixtures (`negative_chainview_schema_fixtures` -> `CHAIN_UNHEALTHY`), Step 7b/9a/9b/10 negative semantic fixtures (plus real Step-11c mechanical-action `GRANT_TEXT_FORBIDDEN` check), and `SL-ORIG-016` guardian policy consistency fixtures. |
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
| Risk class for chain freshness | `risk_class` | Per-entrypoint default: for `invocation` and `bearer_session`, derived per-action from `registry/actions.json` (`2` [`5400s`] for `mail/list`, `mail/read`, `agent/brief`; `1` [`3600s`] for `mail/send`, `agent/tool`, `agent/session`, `agent/guardian-message`); **`2` (`5400s`)** for `verify_session_open`, `verify_verdict`, and `verify_artifact_ticket(mode="standard")`; **`1` (`3600s`)** for `verify_credential`, `verify_artifact_ticket(mode="hardened")`, `chain_obs`, and all other entrypoints |
| Seal confirmation depth | `required_depth` | `max(1, operator_min_depth)` |
| Name resolution writer check | `require_writer` | **`true`** for `name_resolve`; **`false`** for `tier2_name_history` (see `§2.0`) |
| Name resolution history check | `require_history` | `true` |
| Migration verification mode | `mode` | `"activate"` (`"stage"` \| `"activate"`) |
| Provisional auth algorithm | `expected_provisional_auth_alg` | `"bip340"` |
| Tier-2 SPV minimum chainwork | `minimum_chainwork` | `0` |
| Tier-2 SPV terminal tip max age | `max_tip_age_seconds` | `5400` seconds (`CHAIN_TIP_STALE` when exceeded) |
| Journal witness verification | `require_witness` / `write_token_active` | `true` / `true` |

### 2.0 Per-Runner Default Overrides (Normative Disambiguation)

Clean-room runners MUST apply the exact per-runner defaults below when the corresponding optional key is omitted from `case.inputs`:

| Runner | Parameter | Behavior When Omitted from `case.inputs` | Explicit `null` Behavior |
| --- | --- | --- | --- |
| `tier2_name_history` | `require_writer` | **`false`** (unlike `name_resolve`, which defaults `true`; Tier-2 cases requiring writer attribution explicitly pass `"require_writer": true`) | — |
| `auth_challenge` | `journal` | Required by `schemas/runner-contract.schema.json` (`JournalSeed \| null`) | Passes `journal = None` -> refuses **`JOURNAL_LOST`** |
| `auth_upgrade` | `journal` | Instantiates a fresh empty `(pinned_network, pinned_genesis)` journal (`journal_id = SHA256("au-j")`) | Passes `journal = None` -> refuses **`JOURNAL_LOST`** |
| `session_lifecycle` | `journal` | Instantiates a fresh empty `(pinned_network, pinned_genesis)` journal (`journal_id = SHA256("sl-j")`) | — |
| `statement` | `journal` | Passes `journal = None` (read-only stateless verification; `statement-head` and `manifest-head` persistence are skipped) | Same as omitted |
| `owner_command` | `journal` | Passes `journal = None` -> refuses **`JOURNAL_LOST`** (journal is mandatory for `verify_owner_command`) | Same as omitted |
| `chain_obs` | `risk_class` | **`1`** (`3600s`) | — |
| `credential` | `risk_class` | **`1`** (`3600s`, per `SPEC-02 §4` and `D21-FIX-25`) | — |
| `log_checkpoint` | `is_head` | **`true`** | — |
| `name_resolve` | `record_head` | **`true`** (effective only when `journal` is supplied) | — |
| `journal_cas_fence` | `external_witness` | Synthesizes a fresh active default `ExternalWitness` bound to the journal's `(journal_id, network, genesis, pos, commitment, write_token)` | Explicit `null` runs without an external witness |

### 2.1 Module Selection & Gating (`case.module` & `inputs.enabled_modules`)

Every case carries `case.module ∈ {"core", "bearer-sessions", "service-migration", "federated-screening", "artifact-notarization", "webauthn-fido2"}`:
1. If `inputs.enabled_modules` is present, configure the verifier with that exact set of modules.
2. Else if `case.module == "core"`, configure the verifier strictly with **`enabled_modules = ["core"]`** (all 5 optional modules disabled -> any optional construct MUST fail closed with `ACTION_UNSUPPORTED`!).
3. Else (`case.module` is one of the 5 optional modules), configure `enabled_modules = ["core", case.module]`.

### 2.2 Language-Independent `JournalSeed`, `Bundle`, `ExecutorCfg`, and Fault-Injection Contracts

- **`JournalSeed` (`inputs.journal`):** Closed typed schema (`schemas/runner-contract.schema.json#/$defs/JournalSeed`, zero bare `{"type": "object"}` placeholders) representing the initial persisted state of a `(network, genesis)`-partitioned `FencedJournal` (`SPEC-06 §6`) prior to case execution. Omitting `inputs.journal` passes `journal = None` unless listed in `§2.0` (`auth_upgrade`, `session_lifecycle`). Entrypoints requiring a journal (`invocation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `bearer_session`, `migration`, `federation`) refuse **`JOURNAL_LOST`** when `journal = None`; stateless/read-only entrypoints (`credential`, `notary_act`, `release`, `log_checkpoint`, `log_fraud`, `artifact_ticket`, `name_resolve`, `statement`, `origin_status`) execute read-only without journal mutation when `journal = None`. Exact serialized field & key formats:
  - Core header: `journal_id` (required `Hex64`), optional `network` & `genesis` or `chain_scope` (`null` or `[network, genesis]`; defaults to verifier `(pinned_network, pinned_genesis)`), `pos`, `commitment` (`c(0) = H_tag("seallink-journal-init/1", canonical_JCS({"genesis", "journal_id", "network"}))`, `c(n) = H_tag("seallink-journal-step/1", c(n-1)_32B || canonical_JCS(entry_n))`), `write_token`, `write_token_active`, `store_readable`, `witness_readable`, `witness_pos`, `witness_journal_id`, `witness_commitment`, `external_witness` (`{journal_id, network, genesis, pos, commitment, active_write_token}`), and `initial_entries[]` (replayed in sequence from `pos = 1`).
  - Closed durable snapshot indices:
    - `closures`: map keyed by canonical closure key (`"<subject_kind>|<id_fields>"`) -> `ClosureSeed` (`subject` matching `ClosureSubject`, `reason`, optional `cutoff_height`, `retired_before_height`, `recorded_at`);
    - `nonces`: list of `[scope, nonce]` pairs (e.g. `["<grant_id>", "<nonce>"]` or `["owner-command:<target_executor>", "<nonce>"]`);
    - `auth_nonces`: map `"<purpose>|<account_or_name>|<nonce>"` -> `AuthNonceSeed` (`service_id`, `issued_at`, `expires_at`);
    - `quotas_used`: map `"<account>|<quota_key_json>|<bucket_id>"` -> integer used total, where `quota_key_json` is canonical 4-element `[kind, resource, unit, window]` JSON (e.g. `["calls","mail/read","calls","term"]`);
    - `quota_watermarks`: map `"<account>|<quota_key_json>"` -> monotonic `uint53` unix timestamp;
    - `sessions`: map `"<session_id>"` -> `SessionSeed` (`grant_id`, `slot_binding`, `exp`, `closed`, optional `opener_auth_seal`, `token_sha256`, `superseded_token_sha256s[]`, `debits[]`);
    - `manifest_heads`: map `"<name>"` -> `ManifestHeadSeed` (`seq`, `manifest_sha256`, `anchoring_txid`, optional `sets`, `removed_sets`);
    - `log_heads`: map `"<log_id>"` -> `LogHeadSeed` (`max_seq`, `checkpoint_txid`, `checkpoint_state_id`, `checkpoints_root`, `checkpoints_peaks[]`, `cumulative_entries_count`, `issuer_name`, `issuer_registration`, `role`, `terminal`, optional `root_log_id`, `handover_next_policy`, `next_log_vout`, `recorded_at`, `checkpoint_height`; negative corruption fixtures strictly match `CorruptLogHeadFaultSeed`);
    - `statement_heads`: list of `StatementHeadSeed` (`issuer_name`, `statement_kind`, `signer_class ∈ {"role","device"}`, `scope_key`, `seq`, `statement_id`);
    - `migrations_applied`: list of `MigrationAppliedSeed` (`migration_id`, `holder_name`, `service_type`, `label`, `source_name`, `source_journal_pos`);
    - `receipt_store`: map `"<receipt_sha256>"` -> canonical `seallink-receipt/1` object or raw JCS string.
- **`Bundle` (`inputs.bundle`):** Presentation bundle passed to `invocation`, `two_phase_commit`, `commit_edge`, `single_use_anti_dos`, `sibling_rows_replay`, `restart_recovery`, `session_lifecycle`, and `multi_step_journal`:
  - `grants`: either a list of `seallink-grant/1` envelopes or a map `{ "<grant_id>": GrantEnvelope }`;
  - optional `manifests` (map `{ "<sha256>": ManifestEnvelope }` or `{ "<name>": ManifestEnvelope }`), `recipient_manifest`, `contract`, `contract_anchor_txid`, `contract_assents[]`, `assent_anchors` (`{ "<party_id>": { "txid": Hex64, "batch_proof"?: MerkleProof } }`), `framework_contract`, `framework_anchor_txid`, `framework_assents[]`, `framework_assent_anchors`, `disclosed_clauses` (`{ "<index_str>": ClauseObject }`), `framework_disclosed_clauses`, `recipient_auth_proof` (`AuthEntryProof`), `member_proof` / `member_proofs` (`MemberEntryProof`), `notary_act`, `notary_anchor_txid`, `notary_log_ctx`, `origin_bundle`, `origin_bundles_by_oid` (`{ "<origin_id>": OriginBundle }`), `runtime_config_sha256`.
- **`ExecutorCfg` (`inputs.executor_cfg`):** Local executor configuration:
  - `name` & `key` (or `pin: NamePin`), optional `registration`, `owner_policy`, `service_type`, `actions[]` (if omitted, all registered actions for `service_type` are enabled), `action_profiles` (local SLIP overrides), `mailbox_bindings` (`{ "mailbox:<owner>:<label>": NamePin | {"origin_id": Hex64} }`), `station_slot_bindings` (`{ "station:<host>:<slot>": NamePin[] }`), `pinned_ward_origin_id` (`Hex64`), `expected_rp_id`, `expected_hosts[]`, `allowed_fido2_origins[]`, `trusted_epoch_anchor` (`TrustedEpochAnchor`, local verifier policy only!), `runtime_config_sha256`, `self_hosted`, `allow_window_only`, `operator_min_depth` (`int`).
- **Journal write fault injection (`inputs.write_race`):** Language-independent simulation of storage/witness faults during journal commit:
  - `"fence"`: external CAS witness rejects the write due to a superseded replica token -> **`JOURNAL_FENCED`**;
  - `"drift"`: external CAS witness head disagrees with the local expected `(pos, commitment)` -> **`JOURNAL_LOST`**;
  - `"oversized_entry"` (legacy alias `"value_err"`): serialized `seallink-journal-entry/1` exceeds the 65,536-byte wire ceiling (`SPEC-06 §6`) -> **`WIRE_SIZE`**.

### 2.3 ChainView ABI Field Semantics (`conformance/schemas/chainview.schema.json`)

- **Indexed `txs[txid].outputs` vs bare `opreturn_hex` (`D21-FIX-17`):** `txs[txid].outputs` (keyed by string decimal vout `"0"`, `"1"`, …) is authoritative for ALL monetary value (`value_sat == 0` for `SLNK` outputs) and `script_pubkey_hex` extraction. Every valid or prerequisite transaction carrying an `SLNK` `OP_RETURN` MUST materialize its real zero-value indexed output (e.g., `outputs["0"] = {"value_sat": 0, "script_pubkey_hex": "<opreturn_hex>"}`); a transaction with `opreturn_hex` and empty `outputs: {}` is reserved **strictly** for malformed-frame negative fixtures and MUST NOT be treated as a valid zero-value `SLNK` output.
- **`inputs[].witness_policy` vs `witness_hex`:** When `inputs[i].witness_hex` is present, verifiers MUST parse raw witness stack items directly to evaluate Witness Profile `W`, consensus `CastToBool`, and signature-position-only `sighash_bytes` extraction. `inputs[i].witness_policy` carries pre-parsed observer witness policy metadata when testing witness-policy matching on simplified fixtures without raw scripts.
- **`manifests` lookup precedence:** When resolving a manifest hash `m.h` for `name`, verifiers search (1) caller-supplied `bundle.manifests` / `inputs.manifests` by exact 64-hex `SHA256(JCS(manifest))` key, (2) caller-supplied `manifests` by owner `name` key (verified against `m.h`), and (3) `chain.manifests` fallback by `m.h` then `name` (still strictly verified against `SHA256(JCS(manifest)) == m.h` and `SPEC-01 §7`).
- **`names[name].expired` & registration isolation:** `expired: true` reflects tip height `>= last_confirmed_update_height + D` (`D = 36000` on Namecoin) for live resolution; historical `eternal` and `log_tracked` credentials, notary acts, and releases anchored at `h_anchor <= expiry_height` remain valid against their historical `registration` record in `names[name].registrations[]` / `updates[]`.
- **Active-chain block verification:** Every confirmed transaction or name update at `(confirmed_height, block_hash)` is on the active chain iff `blocks[block_hash] == confirmed_height` and `confirmed_height <= tip_height`.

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
| **`verify_owner_command` (`SPEC-03 §6`)** | Wire -> `is_foreign_service` (`DEVICE_UNAUTHORIZED`) -> `network`/`genesis` (`CHAIN_MISMATCH`) -> `target_executor == expected_target_executor` (`DEVICE_UNAUTHORIZED`) -> `check_chain_observation` -> mandatory `_check_journal` (`JOURNAL_LOST` / `JOURNAL_FENCED`) -> `recovery_epoch_cutoff` & `nonce` replay (`INVOKE_REPLAY`) -> `[iat, exp)` (`INVOKE_TIME_INVALID`) -> mandatory `trust_root_pin` (`NAME_OWNER_MISMATCH`) -> name + universal origin/ward gate (`forbid_ward=true`) + pre-auth `resolve_manifest(record_head=false)` (zero pre-auth journal mutation) -> `sets.devices` seal & signature + ceiling/presence/FIDO2 (`expected_rp_id`, `expected_hosts`) -> command-specific semantics (`session-terminate` closes existing session; `policy-apply` REQUIRES `paired_statement` `config-section` [missing -> `MANIFEST_UNAVAILABLE`] and enforces 3 equalities against `config_stmt.payload.body_sha256`, `config_stmt.payload.seq`, and `expected_config_bytes`, refusing `MANIFEST_MISMATCH` on mismatch) -> post-auth `manifest-head` + `nonce` + closure commit. |
| **`verify_statement` (`SPEC-03 §3`)** | Wire -> `is_foreign_service` when `device_proof` present (`DEVICE_UNAUTHORIZED`) -> `network`/`genesis` (`CHAIN_MISMATCH`) -> `check_chain_observation` -> optional `_check_journal` when `journal` provided (stateless read-only when omitted) -> `[not_before, not_after)` (`INVOKE_TIME_INVALID`) -> refuse `DEVICE_UNAUTHORIZED` if `device_proof` is supplied on `root-rotate`/`root-cancel`/ward paths -> mandatory `trust_root_pin` when `device_proof` present -> name + universal origin/ward gate + pre-auth `resolve_manifest(record_head=false)` (zero pre-auth journal mutation) -> verify exact branch (`sets.devices` -> `signer_class="device"`, OR `link.grant`/`service.receipt_key` -> `signer_class="role"`, deriving `signer_class` strictly from verified branch) + `root-rotate`/`root-cancel` override checks -> `statement-head` monotonic `seq` per `(issuer, statement_kind, signer_class, scope_key)` (`MANIFEST_ROLLBACK`) -> post-auth `manifest-head` + `statement-head` commit. |
| **`verify_origin_and_status` (`SPEC-04 §6`)** | Wire & raw-bundle 64 KiB cap -> `network`/`genesis` -> `check_chain_observation` -> trusted `ActorRegistrationPin` issuer check -> active-chain `0x09` anchor + `blocks[bh]` verification across ALL 8 name-update spine readers -> 78-byte `0x0c` initial/recovery binding walk (checking `_binding_history_ok_until(..., h_promo)` and `confirmed_height <= h_promo` target value; never calling `_abort_rec_invalid` on `unknown_unspent_spk`) + 82-byte `0x13` voluntary-rebind automaton (evaluating `B_1`-only checks, `[max(144, nr.delay_blocks), max_vol_d]`, `T_offer` consent, and valid UTF-8 target name BEFORE `b2_reg` truncation/lineage checks!) -> `0x08` capacity/end & withheld `majority_commitment` (`ORIGIN_STATUS_INCOMPLETE` unless State 4 strictly before `h_cancel` is provable without `T`) -> `0x0f`/`0x0d`/`0x0e` guardian roster (`is_hist_cutoff=false` on live tip `0x0f` `retain_active`; unconfirmed/missing `vacant_utxo` -> `ORIGIN_STATUS_INCOMPLETE`; `absent_from_utxo` active seal -> `"halted"`). |
| **`verify_log_checkpoint` (`SPEC-05 §6`)** | Wire -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal` -> `seq <= 4096` & `(seq == 4096 => terminal == true)` -> policy-only `TrustedEpochAnchor` validation (mandatory encounter on configured lineage; full multi-hop `(root_log_id, anc_ids)` propagation) -> `LOG_COMPROMISED` & `0x0b(log_seal)` closures (including all ancestors & behind anchor) -> `predecessor_chain` / persisted terminal handover ($O(1)$) + `log_id` recomputation + predecessor equivocation check -> `0x14` active-chain tx (`CRED_ANCHOR_MISSING` on missing `block_hash`) + Profile `W` + UTXO spine induction -> `ex_head` issuer/equivocation/RBF/5-site catch-up `head_inclusion_proof` AND mandatory RFC 9162 §2.1.4 `head_consistency_proof` / `reorg_prev_consistency_proof` (whenever `seq >= max_seq + 2` or `peaks == []` with `max_seq > 1`) & `checkpoints_peaks[]`/`cumulative_entries_count` checks -> issuer `link.<role>` + `0x0b` + universal origin gate -> `is_head` unspent `vout 1` + heartbeat -> persist `log-head` (with `checkpoints_root`, `checkpoints_peaks[]`, `cumulative_entries_count`, `root_log_id`). |
| **`verify_migration` (`SPEC-07 §2`)** | Optional-module gate (`ACTION_UNSUPPORTED`) -> Wire -> `local_executor_pin` (`GRANT_EXECUTOR_MISMATCH`) -> `network`/`genesis` -> `check_chain_observation` -> `_check_journal` -> closed `MigrationExportBundle` -> source & dest `forbid_ward=true` + source `service.receipt_key` sig (zero pre-auth journal mutation) + `MigrationInventory` allowlist & `(migration_id, holder_name, service_type, label)` + `inventory_sha256` -> (`stage` returns `ADMIT` with 0 writes) -> (`activate`) `(a)` `migration-fence` + spent `predecessor_grant_seals[]` -> `(b)` holder assent + origin/ward -> `(c)` holder `providers[]` `(service_type, label, dest_executor)` (`SERVICE_PROVIDER_UNBOUND`) -> `(d)` `migration-accept` (`dest_executor.service.receipt_key`) + uniqueness + per-`(holder, service_type, label, source_name)` monotonic `source_journal_pos` -> persist `migration-applied`. |
| **`verify_artifact_ticket` (`PROFILE-artifact-v1 §2`)** | Optional-module gate -> `journal.check_continuity()` -> `check_chain_observation(risk_class=1 if hardened else 2)` (`CHAIN_OBSERVATION_VOID`, `CHAIN_MISMATCH`, `CHAIN_UNHEALTHY`, `CHAIN_NODE_DISAGREEMENT`, `CHAIN_CLOCK_ERROR`, `CHAIN_TIP_STALE`) -> closed `GatekeeperPolicy` (`ActorRegistrationPin`) + `bootstrap_expires_at` + duplicate `trusted_notaries` -> Wire (`seallink-ticket/1`, `<= 1 MiB`) -> `target_sha256 == artifact_target_id` -> stage `log-head` writes -> same-lineage provisional gossip deny-wins -> `release` (longest-prefix, pinned `log_id` no downgrade, `release_floor`, consistency proofs) -> ALL trusted notarizations (global deny-wins across `"fail"`, `LOG_COMPROMISED`, `CHAIN_MISMATCH`, and verified gossip fraud before non-veto errors incl. `CHAIN_DEPTH_INSUFFICIENT`/`CHAIN_TX_CONSTRUCTION`) -> `absent_notary_proofs[]` (`hardened` mandatory, TEA bound to notary `log_id`, pre-validated before journal mutation) -> quorum check -> flush staged `log-head` writes strictly on `ADMIT`. |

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
| `name_resolve` | Security | `chain`, `name` | `anchoring_txid_active`, `at_height`, `check_manifest`, `check_role`, `expected_owner_policy`, `expected_registration`, `journal`, `manifests`, `max_history_steps`, `presented_role_policy`, `recent_block_height`, `record_head`, `reg_key`, `require_writer`, `require_history` | Calls `resolve_name(...)` (`max_history_steps` sets `profile.max_name_history_entries` override when present; default `16384`); if `check_role`, chains `resolve_role_policy(...)`; if `check_manifest`, chains `resolve_manifest(..., record_head=record_head)` (default `record_head = true`). |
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
| `owner_command` | Both | `chain`, `command`, `device_proof`, `is_foreign_service` | `allowed_fido2_origins`, `enabled_modules`, `executor_cfg`, `expected_config_bytes`, `expected_hosts`, `expected_rp_id`, `expected_target_executor`, `journal`, `manifests`, `origin_bundle`, `owner_manifest`, `paired_statement`, `paired_statement_device_proof`, `trust_root_pin` | Calls `verify_owner_command(...)` (`forbid_ward = true`, `is_foreign_service` -> `DEVICE_UNAUTHORIZED`, mandatory `trust_root_pin` + `expected_target_executor` + `journal`, `iat <= now < exp -> INVOKE_TIME_INVALID`, `operator_min_depth`; `session-terminate` closes `arguments.session_id`; `policy-apply` REQUIRES `paired_statement` (`config-section` `seallink-statement/1`, missing -> `MANIFEST_UNAVAILABLE`, verified with optional `paired_statement_device_proof`) and enforces 3 equalities against `paired_statement.payload.body_sha256`, `paired_statement.payload.seq`, and `expected_config_bytes`, refusing `MANIFEST_MISMATCH` on mismatch). |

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
| `log_checkpoint` | Both | `chain`, `checkpoint`, `checkpoint_txid` | `expect_closure_written`, `expect_closures_delta`, `expect_cumulative_entries_count`, `expect_entries_delta`, `expect_journal_writes`, `expect_log_head_txid`, `expect_peaks_len`, `expect_pos`, `expect_root_log_id`, `expected_log_id`, `genesis_seal`, `head_consistency_proof`, `head_inclusion_proof`, `is_head`, `journal`, `max_total_0x14_steps`, `operator_min_depth`, `origin_bundle`, `predecessor_chain`, `predecessor_terminal_checkpoint`, `prev_checkpoint`, `prev_checkpoint_txid`, `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, `reorg_prev_checkpoints_proof`, `reorg_prev_consistency_proof`, `replay_restart_check`, `required_depth`, `restart_before`, `trusted_epoch_anchor` | Calls `verify_log_checkpoint(...)` (`seq <= 4096` & `#4096 terminal: true`, policy-only `TrustedEpochAnchor` cold/warm stop with mandatory encounter & multi-hop `expect_root_log_id` equality, `0x0b(log_seal)` EOL freeze + full-lineage handover propagation, `0x14` UTXO walk, 5-site stateful jump `head_inclusion_proof` + RFC 9162 §2.1.4 `head_consistency_proof` / `reorg_prev_consistency_proof`, honest same-`seq` RBF `peaks[]` retention, `checkpoints_peaks[]` & `cumulative_entries_count` assertions). |
| `log_fraud` | Security | `chain`, `fraud` | `expect_zero_closures`, `expect_zero_writes`, `journal`, `operator_min_depth`, `origin_bundle`, `post_fraud_log_ctx`, `post_fraud_policy`, `post_fraud_release`, `post_fraud_ticket`, `trusted_epoch_anchor` | Calls `verify_log_fraud(...)` (`<= 1 MiB`; seal-chain-authenticated Modes 2/3/4 incl. non-adjacent seal-chain descent, Mode 4 `cp_next_raw_hex` requiring `cp_prev` + full lawful-successor check eliminating the dead zone + strict `L1_terminal -> L2` attribution, Mode 3 unchanged leaf `CHAIN_FRAME_INVALID` & unconditional `rec_b` sig window evaluating `0x0b(role)` strictly at inclusion height `<= h_b` + cross-handover delta `(A.tail_seq - A.seq) + sum(M.tail_seq - 1) + (B.seq - 1)`, decoupled Mode 4d count, post-terminal `L1_zombie`, `<= 1` transition/key/checkpoint `state_seq` arithmetic, and policy-only `TrustedEpochAnchor` stop). |
| `artifact_ticket` | Both | `chain`, `policy`, `ticket` | `enabled_modules`, `expect_zero_writes`, `journal`, `origin_bundle`, `origin_bundles_by_oid`, `provisional_revocations` | Module `artifact-notarization`: calls `verify_artifact_ticket(...)` (`seallink-ticket/1 <= 1 MiB`, `PROFILE-artifact-v1` Gatekeeper `ActorRegistrationPin`, `m-of-n` quorum, `log_tracked`-scoped absent-notary `target:` veto with TEA bound to notary `log_id`, pinned `log_id` no downgrade, `valid_log_ids` handover, 5-site stateful catch-up incl. RFC 9162 §2.1.4 consistency proofs, `release_floor`, `fsverity-sha256`, same-lineage gossip `state_seq` supersession with zero pre-refusal `log-head` write, global deny-wins across `"fail"`, `LOG_COMPROMISED`, `CHAIN_MISMATCH`, and gossip fraud). |
| `tier2_name_history` | Security | `expected_owner_policy`, `page`, `pinned_network` | `allow_unresolved_voluntary_rebind`, `current_time`, `enabled_modules`, `expect_bridged_pre_registration`, `expect_entries_seen`, `expect_final_owner_policy`, `expect_final_owner_policy_is_none`, `expect_next_cursor`, `expect_next_cursor_owner_policy`, `expect_next_header_checkpoint`, `expect_owner_authored`, `expect_writer_verified`, `expected_cursor`, `expected_registration`, `max_history_steps`, `max_tip_age_seconds`, `minimum_chainwork`, `pinned_genesis`, `require_writer`, `trusted_checkpoint` | Module `artifact-notarization`: calls `verify_tier2_name_history_page(...)` (`seallink-tier2-name-history/1 <= 4 MiB`, `require_writer` defaults to **`false`**, Namecoin `nc28.0` SPV `CAuxPow` with `coinbase_branch <= 1024` & `tx/prevout/coinbase <= 2,000,070` hex profile transport caps, consensus-exact binary-safe `CNameScript` leaving non-owner non-UTF-8/non-minimal updates inert, `NameHistoryCursor.tip_value_validated` server anti-spoofing, BIP94 regtest timewarp, Page-1 cold-rotation witness derivation, `LegacyFirstUpdateProof` & legacy registrar `OP_NAME_NEW` parity, `entries_seen <= max_history_steps` [default `16384`] + `writer_verified`, terminal `final_owner_policy == expected_owner_policy` & `max_tip_age_seconds` `CHAIN_TIP_STALE`, `expected_registration`, `NameHistoryCursor` binding `name` & `registration`). |

### 4.6 Grants, Two-Phase Execution, Journal & Optional Module Runners (`15` runners)

| Runner | Suite(s) | Required `inputs` | Optional `inputs` | Exact Pipeline |
| --- | --- | --- | --- | --- |
| `invocation` | Both | `bundle`, `chain`, `executor_cfg`, `invocation`, `journal` | `actual_message_meta`, `actual_quota_usage`, `allow_window_only`, `enabled_modules`, `executed_resource_path`, `expect_zero_closures`, `expect_zero_writes`, `external_witness`, `operator_min_depth`, `raw_body_hex`, `raw_brief_hex`, `raw_input_hex`, `raw_message_hex`, `require_observation_bracket`, `trusted_origin_issuer_pins`, `use_txid`, `write_race`, `write_token` | Calls `verify_invocation(...)` (full `SPEC-06 §4` admission pipeline including Steps 5.5/5.6 early auth & replay across all modes, `mailbox_bindings`, host payload digest checks `raw_body_hex`/`raw_brief_hex`/`raw_input_hex`/`executed_resource_path`, Step 12 `not_after_unix`, and `write_race` CAS fault injection). |
| `two_phase_commit` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `invocation`, `journal_id` | `actual_quota_usage`, `drop_receipt_blob_on_restart`, `expect_cached_receipt_ca`, `raw_message_hex`, `receipt_env`, `retry_before_commit`, `use_txid` | Exercises Phase 1 `admit_and_reserve()` -> optional pre-commit `UNCERTAIN` retry (0 writes) -> Phase 2 `commit_result(receipt_env)` -> full journal serialization & witness-verified restart replay -> post-restart retry idempotency (0 writes); returns terminal `(verdict, refusal_code)`. |
| `commit_edge` | Security | `chain`, `executor_cfg`, `journal_id`, `receipt_env` | `actual_message_meta`, `actual_quota_usage`, `admit_replay_after_p2`, `bundle`, `expect_head_commitment`, `expect_settlement_order`, `expect_settlement_recorded_at`, `expect_single_use_closure_count`, `expect_total_entries`, `extra_commits`, `invocation`, `override_grant_id`, `post_restart_new_invocation`, `second_receipt_env`, `self_contained_restart`, `skip_phase1`, `use_txid` | Exercises edge cases of `admit_and_reserve()` + `commit_result()` (settlement ordering, Pass 0/1/2 reconciliation, idempotent/conflicting second commits, self-contained restarts, single-use closure counts); returns terminal `(verdict, refusal_code)`. |
| `single_use_anti_dos` | Security | `actual_message_meta`, `bundle`, `chain`, `executor_cfg`, `foreign_invocation`, `foreign_use_txid`, `good_invocation`, `good_use_txid`, `journal_id` | — | Verifies foreign `0x11` spend returns `SEAL_SPENT` with 0 journal writes, leaving the real grantee's `good_invocation` + `good_use_txid` able to `ADMIT`. |
| `sibling_rows_replay` | Security | `chain`, `check_balances`, `executor_cfg`, `journal`, `steps` | — | Runs sequential sibling-row `verify_invocation` steps, replays persisted entries into a fresh journal, and verifies exact `(scope, qkey, bucket_id)` balances on both live and replayed journals. |
| `restart_recovery` | Security | `executor_cfg`, `journal_id`, `post_restart_steps`, `pre_restart_steps` | `trusted_origin_issuer_pins` | Runs `pre_restart_steps`, serializes `entries` + `receipt_store`, replays into a fresh journal asserting identical `commitment`/`pos`/`quotas_used`/`quota_watermarks`/`receipts`, then executes `post_restart_steps`. |
| `multi_step_journal` | Security | `journal`, `steps` | `account_upgraded`, `expect_closures_delta`, `expect_entries_delta`, `expect_head_commitment`, `expect_pos`, `operator_min_depth`, `quota_key`, `restart_before`, `trusted_origin_issuer_pins` | Executes sequential stateful journal operations (`invocation`, `credential`, `federation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `statement`, `origin_status`, `manifest`, `log_checkpoint`, `log_fraud`, `record_closure`, `replay_restart`) asserting per-step `(want_verdict, want_refusal)` and entry/closure/pos deltas (`restart_before` replays journal before executing the step). |
| `continuity` | Security | `journal` | — | Instantiates journal from `JournalSeed` and evaluates `check_continuity()`. |
| `replay_journal_tamper` | Security | `entries`, `journal_id` | `genesis`, `network`, `receipt_store`, `require_witness`, `session_token_map`, `witness_commitment`, `witness_pos`, `write_token_active` | Replays persisted entries with optional external CAS witness `(witness_pos, witness_commitment)` and evaluates `check_continuity()` to test tamper, truncation, witness mismatch, cross-chain replay, and fencing refusals. |
| `journal_cas_fence` | Security | `journal_id` | `append_body`, `append_kind`, `chain_scope`, `external_witness`, `initial_entries`, `replica_b_advance`, `store_readable`, `use_closure_helper`, `witness_commitment`, `witness_journal_id`, `witness_pos`, `witness_readable`, `write_token`, `write_token_active` | Declarative CAS witness fencing test: initializes Replica A with `(journal_id, chain_scope, external_witness, write_token, initial_entries, store_readable, witness_readable, witness_pos, witness_journal_id, witness_commitment, write_token_active)`, optionally executes `replica_b_advance` (`{new_write_token, append_kind, append_body}`) advancing the shared external witness, then attempts Replica A's `append(append_kind, append_body)` (or `record_closure` when `use_closure_helper == true`) -> returns `ADMIT` or `REFUSE` with the exact refusal code (`JOURNAL_FENCED` / `JOURNAL_LOST` / `WIRE_MEMBER` / etc.). |
| `journal_entry_wire` | Security | `body`, `journal_id`, `kind` | `expect_exact_bytes`, `expect_gt_16384` | Calls journal `append(kind, body)` (which MUST reject invalid entries before mutating journal state), checks byte bounds (`<= 65536`), and asserts the emitted canonical JCS bytes pass `SPEC-01 §7`. |
| `bearer_session` | Both | `chain`, `journal`, `slot_binding`, `token` | `action`, `actual_message_meta`, `arguments`, `contract_env`, `disclosed_clauses`, `enabled_modules`, `executor_cfg`, `expect_zero_writes`, `framework_contract_env`, `framework_disclosed_clauses`, `grant_env`, `manifests`, `origin_bundle`, `origin_bundles_by_oid`, `parent_grant_env`, `raw_payload_bytes`, `raw_payload_hex`, `target` | Module `bearer-sessions`: calls `verify_bearer_session(...)` (`SPEC-06 §5`: full matched-capability `own`/`row` debit + mirrored `session` debit, live `executor_ref`, `required_quotas`, `opener_auth_seal` & superseded-token rejection & `member_entry_seal` checks, `contract` + `framework_contract` `machine_clause_indices` & `config_sha256`, host raw-payload digest/size binding via `raw_payload_bytes`/`raw_payload_hex`, `not_after_unix`, verbatim propagation of `JOURNAL_FENCED`/`JOURNAL_LOST`/`CHAIN_OBSERVATION_VOID`/`CHAIN_NODE_DISAGREEMENT`). |
| `session_lifecycle` | Security | `executor_cfg`, `steps` | `enabled_modules`, `journal`, `manifests`, `trusted_origin_issuer_pins` | Module `bearer-sessions`: executes sequential `session_open` (capturing `__FROM_OPEN__` bearer token, `session_id = object_id(open.payload)`), `bearer_session` (where explicit per-step `executor_cfg` or `manifests` overrides top-level defaults, including `null` / `{}`), and `replay_restart` steps with per-step verdict, `expect_debit_count`, `expect_bearer_token`, and balance assertions (defaults to fresh empty journal if `journal` omitted, `§2.0`). |
| `migration` | Both | `chain`, `export_bundle`, `journal`, `manifests`, `migration` | `dest_accept_stmt`, `enabled_modules`, `expect_zero_writes`, `holder_assent`, `local_executor_pin`, `mode`, `operator_min_depth`, `origin_bundle`, `origin_bundles_by_oid`, `trusted_origin_issuer_pins` | Module `service-migration`: calls `verify_migration(...)` (`SPEC-07 §2`, mandatory `label` binding against `MigrationInventory.label` & `holder.manifest.providers[]`, `migration-accept` strictly signed by `dest_executor.service.receipt_key`, per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos`, zero pre-auth journal mutation). |
| `federation` | Both | `chain`, `grant`, `peer_ctx`, `policy` | `enabled_modules`, `expect_zero_writes`, `journal`, `local_executor`, `trusted_origin_issuer_pins` | Module `federated-screening`: calls `verify_federation_disclosure(...)` (`SPEC-07 §3`: zero pre-auth journal mutation before authentication, separate `issuer_origin_bundle` vs `recipient_origin_bundle`, full Step-8 `contract_id`/`machine_clause_indices`/unconditional `config_sha256` verification, `A == R -> CHAIN_RECENCY_INVALID`, `all()` quotas, `external_mutation == false`, `trusted_peer_keys`, `local_executor_name`, Phase-2 mandatory `trust_root_pin` + `expected_target_executor` + verifier-local `policy.disclosure_fields` + `peer_id == grant.recipient.name`). |

---

## 5. Direct Vector Suites Contract (`Phase A`)

### 5.1 `vectors/wire-jcs-and-hashes.json`
Every top-level test section and exact NDJSON row-ID pattern (`§7.2`):
- `jcs_positive[]`: raw UTF-8 strings (`input_utf8`) passing `SPEC-01 §7` Steps 1–5 (`id = "jcs_positive#<item.id>"`, `verdict = "PASS"`).
- `jcs_negative[]`: raw byte hex (`input_hex`) failing Steps 1–5 with `expected_refusal` (incl. Unicode noncharacters -> `WIRE_STRING`, malformed numeric tokens -> `WIRE_NUMBER`; `id = "jcs_negative#<item.id>"`, `verdict = "REFUSE"`).
- `jcs_html_escaping_goldens[]`: raw UTF-8 JCS strings containing `& < >` verifying zero HTML escaping (`id = "jcs_html_escaping_goldens#<item.id>"`, `verdict = "PASS"`).
- `clause_commitment`: salted `clause_commit(clause_obj, salt_hex)` golden digest (`id = "clause_commitment#0"`, `verdict = "PASS"`).
- `claim_obj_golden`: canonical `ClaimObject` JCS, `object_id`, and salted `clause_commit` (`id = "claim_obj_golden#0"`, `verdict = "PASS"`).
- `three_hashes_and_signatureset`: golden `object_id`, `signing_digest`, `content_addr`, and BIP-340 `SignatureSet` subsets (`id = "three_hashes_and_signatureset#2of3_ab"` and `"three_hashes_and_signatureset#2of3_ac"`, `verdict = "PASS"`) plus `negative_signaturesets[]` (`id = "negative_signaturesets#<item.id>"`, `verdict = "REFUSE"`).
- `device_signature_algorithms`: positive primitive vectors keyed by sorted member name (`owner_command_ed25519`, `owner_command_fido2_eddsa`, `owner_command_fido2_es256`, `owner_command_p256_low_s`, `owner_command_ssh_ed25519`, skipping non-vector `"rule"`; `id = "device_signature_algorithms#<key>"`, `verdict = "PASS"`). WebAuthn entries carry `"module": "webauthn-fido2"`.
- `ed25519_speccheck[]`: cofactorless RFC 8032 Ed25519 edge vectors (`id = "ed25519_speccheck#<item.id>"`, `verdict = "PASS"` or `"REFUSE"` / `"WIRE_SIGNATURE"`).
- `fido2_wire_checks[]`: WebAuthn/FIDO2 authenticatorData, CBOR, clientDataJSON, origin, and signature checks (`module: "webauthn-fido2"`; `id = "fido2_wire_checks#<item.id>"`, `verdict = "PASS"` or `"REFUSE"` / `"WIRE_SIGNATURE"`).
- `journal_commit_vectors`: initial commitment `c0` (`id = "journal_commit_vectors#init"`, `verdict = "PASS"`) followed by `steps[]` in array order (`id = "journal_commit_vectors#<step.id>"`, `verdict = "PASS"`).
- `artifact_and_log_primitives`: composite sub-sections emitted with prefix `"artifact_and_log_primitives.<subsection>#<id_or_0>"`:
  - `artifact_target_ids[]` (`#<item.id>`, `PASS`),
  - `auxpow_expected_index_goldens[]` (`#<item.id>`, `PASS`),
  - `auxpow_parent_is_auxpow_reject` (`#0`, `REFUSE / TICKET_PROOF_INVALID`),
  - `ed25519_mixed_order_R_reject` (`#0`, `REFUSE / WIRE_SIGNATURE`),
  - `fsverity_sha256_linux[]` (`#<item.id>`, `PASS`),
  - `loc_type_frames[]` (`#<item.id>`, `PASS`),
  - `log_entry_digests` (`#<sorted_key>`, `PASS`),
  - `log_id_golden` (`#0`, `PASS`),
  - `log_id_with_predecessor` (`#0`, `PASS`),
  - `pii_disclosure_golden` (`#0`, `PASS`),
  - `rfc9162_checkpoints_tree` (`#0`, `PASS`),
  - `rfc9162_consistency_proofs[]` (`#<item.id>`, `PASS` or `REFUSE / LOG_COMPROMISED`, when present),
  - `salted_set_merkle_construction[]` (`#<item.id>`, `PASS`),
  - `smt256_fixed_depth` (`#0`, `PASS`),
  - `smt256_multi_leaf` (`#0`, `PASS`),
  - `sshsig_real_keygen` (`#0`, `PASS`),
  - `x25519_low_order_rejects[]` (`#<0-based-index>`, `REFUSE / WIRE_KEY`).

### 5.2 `vectors/ledger-scripts-and-opreturn.json`
Every top-level test section and exact NDJSON row-ID pattern (`§7.2`):
- `bip68_csv_golden[]`: `CScriptNum` encodings (`id = "bip68_csv_golden#<item.id>"`, `PASS`).
- `cast_to_bool_checks[]`: consensus `CastToBool` truthiness checks (`id = "cast_to_bool_checks#<item.id>"`, `PASS`).
- `cpfp_anchor`: normative reference constant fixture (`P2A` `51024e73`, `240` sat, TRUC v3; asserted as suite integrity check, emits no standalone NDJSON row).
- `merkle_batch_0x02`: root (`"merkle_batch_0x02#root"`, `PASS`), each proof in `proofs[]` (`"merkle_batch_0x02#proof-<0-based-index>"`, `PASS`), and `negative_tampered_proof` (`"merkle_batch_0x02#negative_tampered_proof"`, `REFUSE / CHAIN_FRAME_INVALID`).
- `namecoin_consensus_retargets.mainnet_archival[]`: archival retarget heights (`id = "namecoin_consensus_retargets#<height>"`, `PASS`) and optional `mainnet_auxpow_archival[]` (`id = "mainnet_auxpow_archival#<item.id>"`, `PASS` or `REFUSE / TICKET_PROOF_INVALID`).
- `namecoin_prefix_scripts`: `positive[]` (`id = "namecoin_prefix_scripts.positive#<item.id>"`, `PASS`), `negative[]` (`id = "namecoin_prefix_scripts.negative#<item.id>"`, `REFUSE / <expected_refusal>`), and `consensus_raw_positive[]` (`id = "namecoin_prefix_scripts.consensus_raw_positive#<item.id>"`, `PASS`, binary-safe `CNameScript` parser `SPEC-02 §3.2`).
- `opreturn_criticality[]`: (`id = "opreturn_criticality#<item.id>"`, `PASS`).
- `opreturn_frames[]`: (`id = "opreturn_frames#<item.id>"`, `PASS`).
- `opreturn_ignored[]`: (`id = "opreturn_ignored#<item.id>"`, `PASS`).
- `opreturn_negative[]`: (`id = "opreturn_negative#<item.id>"`, `REFUSE / <expected_refusal>`).
- `script_policies[]`: (`id = "script_policies#<item.id>"`, `PASS`).
- `script_policies_negative[]`: (`id = "script_policies_negative#<item.id>"`, `REFUSE / <expected_refusal>`).

### 5.3 `vectors/constraints-and-schemas.json`
Every top-level test section and exact NDJSON row-ID pattern (`§7.2`):
- `negative_chainview_schema_fixtures[]`: invalid `ChainView` documents validated against `conformance/schemas/chainview.schema.json`, each declaring `expected_refusal: "CHAIN_UNHEALTHY"` (`id = "negative_chainview_schema_fixtures#<item.id>"`, `verdict = "REFUSE"`, `refusal_code = "CHAIN_UNHEALTHY"`).
- `negative_guardian_consistency_fixtures[]`: `SL-ORIG-016` guardian policy structural checks (`id = "negative_guardian_consistency_fixtures#<item.id>"`, `verdict = "REFUSE"`, `refusal_code = <expected_refusal>`).
- `negative_schema_fixtures[]`: wire objects failing Step 8 closed Draft 2020-12 schema validation (`id = "negative_schema_fixtures#<item.id>"`, `verdict = "REFUSE"`, `refusal_code = "WIRE_MEMBER"`).
- `negative_semantic_fixtures[]`: schema-valid objects failing Step 7b/9a (`ACTION_UNSUPPORTED`), Step 9b (`WIRE_INTEGER`..`CHAIN_SCRIPT_UNSUPPORTED`), or Step 10 (`ORIGIN_UNVERIFIED`). Entries tagged `"stage": "post_wire_mechanical_check"` (such as `grant-terms-text-on-mechanical-mail`) MUST execute the real `SPEC-06 §4 Step 11c` mechanical-action terms-text ban check, emitting `verdict = "REFUSE"`, `refusal_code = "GRANT_TEXT_FORBIDDEN"` (`id = "negative_semantic_fixtures#<item.id>"`).
- `predicate_matches[]`: Constraint Algebra evaluation (`eq`, `in`, `not_in`, `prefix`, `suffix`, `range`, `hash_eq`) -> `verdict = "PASS"` when `expected == true`, OR **`verdict = "FAIL"`, `refusal_code = ""`** when `expected == false` (`id = "predicate_matches#<item.id>"`).
- `predicate_narrowing[]`: monotonic child-vs-parent narrowing checks -> `verdict = "PASS"` when narrowed (`expected == true`), OR `verdict = "REFUSE"`, `refusal_code = "GRANT_CHILD_WIDER"` when widened (`expected == false`) (`id = "predicate_narrowing#<item.id>"`).

---

## 6. Sequential End-to-End Traces Contract (`Phase B`)

All four sequential traces execute against a stateful `ChainView` and `FencedJournal` initialized from `initial_chain_state` / `initial_journal_state` (or `chain_state`).

- **Normative `chain_patch` Merge Semantics (RFC 7396 JSON Merge Patch):** Whenever a trace step carries `"chain_patch"`, apply a **recursive RFC 7396 JSON Merge Patch** onto the current `ChainView` state object:
  - For every key `(k, v)` in `patch`: if `v` is `null`, delete key `k` from `target` (if present) at ANY nesting depth; else if both `target[k]` and `v` are JSON objects, recursively merge `v` into `target[k]`; else replace `target[k]` with a deep copy of `v`.
  - Lists (e.g., `outputs`, `updates`, `opreturns`) are replaced wholesale when specified in `patch`, per RFC 7396.
- **§6.1 `trace-01-mail-offline-revoke.json` (`4` NDJSON rows: `trace-01#step-1..4`):**
  - Pre-check: verify `steps[0].result_object.object.{size_bytes, mime_sha256}` against `ledger_state.mime_bytes_hex`.
  - Iterate `steps[]` (`1`-based `step-1..4`), applying `chain_patch` first when present:
    - Steps with `"invocation"` (`step-1`, `step-2`, `step-4`): run `verify_invocation` with `actual_message_meta` and `receipt` cache; assert `(expected_verdict, expected_refusal)`, `journal_write`, and `settlement_journal_write`.
    - Step without `"invocation"` (`step-3`, mempool revocation observation): run `evaluate_seal(grant.payload.revocation.seal, chain, required_depth=1, journal=jr, subject_id=grant.object_id, subject_kind="grant")` asserting `expected_seal_refusal == "SEAL_SPENT"` and `journal_write`; emit `verdict = "REFUSE"`, `refusal_code = "SEAL_SPENT"`.
- **§6.2 `trace-02-guardian-succession-assent.json` (`8` NDJSON rows: `trace-02#step-1..8`):**
  - Construct `origin_bundle` from `origin`, `origin_anchor_txid`, `name_binding`, `name_binding_txid`, `stage_0_initial_activation` + `stage_1_appointment` `guardian_record`/`guardian_assent`, `roster_transition.roster_record`, `initial_guardian_1_disclosure`, and `majority_disclosure`.
  - Exact ordered step manifest:
    1. `trace-02#step-1`..`step-3`: each item in `assent_verdicts[0..2]` via `verify_assent(assent, contract, origin_bundle, chain)` (checking `verified_slots`, `verified_revision`, `derived_event_class`).
    2. `trace-02#step-4`: `co_tenant_same_role_contract` via `verify_contract_assents(contract, assents, None, chain)` (checking `expected_covered_party_ids`).
    3. `trace-02#step-5`: `name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1` via `verify_origin_and_status({**origin_bundle, "recovery_bindings": [candidate_b2]}, ChainView(ba.chain_state))` (checking `expected_active_binding_id`, `expected_active_recovery_seal`; verdict `ADMIT_WARD` / `ADMIT_AUTONOMOUS`).
    4. `trace-02#step-6`: Branch A `assert_binding_id = object_id(candidate_b2)` via `verify_origin_and_status(...)` -> `REFUSE / <expected_cancelled_b2_refusal>`.
    5. `trace-02#step-7`: `name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3` via `verify_origin_and_status({**origin_bundle, "recovery_bindings": [candidate_b2, candidate_b3]}, ChainView(bb.chain_state))` (checking `expected_active_binding_id`, `expected_active_recovery_seal`; verdict `ADMIT_WARD` / `ADMIT_AUTONOMOUS`).
    6. `trace-02#step-8`: Branch B `assert_binding_id = object_id(name_binding)` via `verify_origin_and_status(...)` -> `REFUSE / <expected_superseded_b1_refusal>`.
- **§6.3 `trace-03-delegation-pool-single-use.json` (`9` NDJSON rows: `trace-03#step-1..9`):**
  - Pre-checks (asserted as trace integrity; do not emit separate NDJSON rows): `r85_aggregate_budget`, `r85_negative_parent`, `r86_negative_parent`.
  - Supply real raw tool input bytes (`raw_input_bytes` from `child_1_trace.raw_input_hex` / `atomic_quota_rollback.raw_input_hex`) to `verify_invocation` per `PROFILE-agent-v1 §3`.
  - Exact ordered step manifest:
    1. `trace-03#step-1`: `child_1_trace.step_a_mempool_unconfirmed` (`verify_invocation` with `use_txid = use_txid_wrapper`, `actual_quota_usage`, `raw_input_bytes` before `confirm_use_tx_patch`).
    2. *(Apply `confirm_use_tx_patch` onto `ch_a`.)* `trace-03#step-2`: `child_1_trace.step_b_crash_in_effect_window` on fresh crash journal (`station_a_crash_journal_id`): Phase 1 crash (`simulate_crash_before_settlement=true` -> `UNCERTAIN`), witness-verified `replay_persisted_entries`, retry (`rb2` -> `UNCERTAIN`, 0 writes). Emits `rb2` verdict (`UNCERTAIN`).
    3. `trace-03#step-3`: `child_1_trace.step_c_confirmed_execute` on `jr_a` (`ADMIT`, exact `journal_chain` & `expected_settled_balances`).
    4. `trace-03#step-4`: `child_1_trace.step_d_unauthenticated_replay_rejected` (`REFUSE / WIRE_SIGNATURE`).
    5. `trace-03#step-5`: `child_1_trace.step_e_authenticated_replay_same_invocation_id` (`ADMIT`, cached receipt, 0 writes).
    6. `trace-03#step-6`: `child_1_trace.step_f_new_nonce_replay` (applying optional `chain_patch`, `REFUSE / INVOKE_REPLAY`).
    7. `trace-03#step-7`: `atomic_quota_rollback` on fresh journal (`station_a_rollback_journal_id`, `REFUSE / QUOTA_EXCEEDED`, 0 writes, balances empty).
    8. `trace-03#step-8`: `child_2_issuer_revocation.first_invocation` on `station_b_config`/`station_b_journal_id` (`REFUSE / SEAL_SPENT`, `closure_journal_write`).
    9. `trace-03#step-9`: `child_2_issuer_revocation.subsequent_invocation` (`REFUSE / GRANT_CLOSED`).
- **§6.4 `trace-04-agent-guardian-intake.json` (`4` NDJSON rows: `trace-04#step-1..4`):**
  - Initializes ward agent origin bundle + `executor_config` (`pinned_ward_origin_id`) + `raw_message_utf8`. Iterates `steps[]` (`1`-based `step-1..4`), applying optional `chain_patch` and running `verify_invocation` with `raw_message_bytes`, asserting `(expected_verdict, expected_refusal)`, `derived_event_class`, `verified_slots`, `verified_guardians`, `journal_write`, and `settlement_journal_write`.

---

## 7. Canonical NDJSON Conformance Output Contract (`D20-DEC-10`, `D21-DEC-1`)

To enable byte-identical cross-language conformance verification (`cmp` / SHA-256 comparison across Python, Go, Rust, and future implementations for the `v1.0.0-rc1` dual-implementation gate in `CONFORMANCE.md §4`), every conformance runner MUST support emitting a canonical **newline-delimited JSON (NDJSON)** file (`tools/speclint.py --require-jsonschema --emit-ndjson <path>`).

### 7.1 Row Schema, Closed Verdict Enum & Strict Invariant (`schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow`)
- Each line is **strictly one single-line Restricted RFC 8785 JCS JSON object** (UTF-8, lexicographically sorted keys, zero extra whitespace, NO HTML-escaping of `& < >`) terminated by a single LF byte (`\n`, `0x0a`), conforming to `CanonicalNdjsonRow`:
  ```json
  {"id":"...","ok":true,"refusal_code":"","suite":"...","verdict":"..."}
  ```
- **Closed verdict enum & mandatory `refusal_code` invariant (enforced BOTH by `CanonicalNdjsonRow` Draft 2020-12 JSON Schema AND `speclint.py`):**
  - `id` (`string`, `1..256`): exact deterministic case or trace-step identifier (`§7.2`).
  - `ok` (`boolean`): `true` iff the implementation's observed outcome matched the vector's expected outcome (including all asserted digests, commitments, and post-conditions), else `false`. Zero rows may emit `ok: true` while contradicting the vector's `expected_refusal` / `expected_verdict`.
  - `verdict` (`string`, closed enum):
    - Direct primitive suites (`constraints-and-schemas.json`, `ledger-scripts-and-opreturn.json`, `wire-jcs-and-hashes.json`): **`"PASS"`** (positive check / predicate matched), **`"FAIL"`** (non-refusal boolean predicate non-match, specifically `predicate_matches` rows with `expected == false`), or **`"REFUSE"`** (protocol refusal with a registered refusal code).
    - Runner-dispatched suites (`refusal-coverage-matrix.json`, `security-conformance.json`) and sequential traces (`trace-01`..`trace-04`): **`"ADMIT"`**, **`"ADMIT_WARD"`**, **`"ADMIT_AUTONOMOUS"`**, **`"UNCERTAIN"`**, or **`"REFUSE"`**.
  - `refusal_code` (`string`): **strictly a non-empty registered refusal code from `registry/refusal-codes.json` iff `verdict == "REFUSE"`, and strictly `""` for EVERY non-`REFUSE` verdict (`"PASS"`, `"FAIL"`, `"ADMIT"`, `"ADMIT_WARD"`, `"ADMIT_AUTONOMOUS"`, `"UNCERTAIN"`).** NEVER `null`, NEVER `""` alongside `"REFUSE"`, and NEVER non-empty alongside `"PASS"`/`"FAIL"`/`"ADMIT"`/`"UNCERTAIN"`.
  - `suite` (`string`): exact suite filename from `conformance/floor.json["required_vector_suites"]` (e.g. `"security-conformance.json"`).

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
2. **Global sort key & per-suite row granularity:**
   - Rows are ordered stably by `(suite, id.split("#", 1)[0] if suite in DIRECT_SUITES else "", emission_index)`.
   - **Direct primitive suites (`constraints-and-schemas.json`, `ledger-scripts-and-opreturn.json`, `wire-jcs-and-hashes.json`):** Sorted lexicographically by the section prefix before `#` (exact section names listed in `§5.1–§5.3`), preserving fixture array order (or sorted member key order for dict sections like `device_signature_algorithms` and `log_entry_digests`) within each section prefix.
   - **`refusal-coverage-matrix.json`:** Emit one row per entry in `cases[]` in exact array order using **`id = case["code"]`** (e.g. `"WIRE_MEMBER"`, `"SEAL_SPENT"`).
   - **`security-conformance.json`:** Emit one row per entry in `cases[]` in exact array order using **`id = case["id"]`**.
   - **Sequential E2E traces (`trace-01`..`trace-04`):** Emit one row per executed step in the exact manifest order of `§6.1–§6.4`, keyed as **`<trace_id>#step-<n>`** (`1`-based sequential integer: `trace-01#step-1..4`, `trace-02#step-1..8`, `trace-03#step-1..9`, `trace-04#step-1..4`).

### 7.3 Normative Sample Output
*(Verified directly against `python3 tools/speclint.py --strict --require-jsonschema --emit-ndjson` output:)*
```jsonl
{"id":"predicate_matches#eq-str-fail","ok":true,"refusal_code":"","suite":"constraints-and-schemas.json","verdict":"FAIL"}
{"id":"negative_semantic_fixtures#grant-terms-text-on-mechanical-mail","ok":true,"refusal_code":"GRANT_TEXT_FORBIDDEN","suite":"constraints-and-schemas.json","verdict":"REFUSE"}
{"id":"WIRE_MEMBER","ok":true,"refusal_code":"WIRE_MEMBER","suite":"refusal-coverage-matrix.json","verdict":"REFUSE"}
{"id":"trace-01#step-1","ok":true,"refusal_code":"","suite":"trace-01-mail-offline-revoke.json","verdict":"ADMIT"}
```
The SHA-256 digest of the complete UTF-8 LF-terminated NDJSON file (`canonical_ndjson_sha256`), exact `vectors_tree_sha256`, and exact line count (`total_cases`) MUST match identically across Python (`speclint.py --emit-ndjson`), Go, and Rust in `conformance/independent-verification.json`.
