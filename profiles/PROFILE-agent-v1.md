# PROFILE-agent-v1: Bounded Autonomous Agent Tasks, Tool Execution, Isolated Sessions, and Guardian Intake

- **Version:** `1.0.0-draft.29`
- **Service Type:** `agent-session` (`registry/service-types.json`)
- **Status:** `decided`
- **Evidence / Maturity:** `vectors` (`vectors/trace-03-delegation-pool-single-use.json`, `vectors/trace-04-agent-guardian-intake.json`, `vectors/refusal-coverage-matrix.json`)
- **Requires:** `SPEC-01`, `SPEC-02`, `SPEC-03`, `SPEC-04`, `SPEC-05`, `SPEC-06`, `SPEC-07`
- **Schemas:** `schemas/profile-agent.schema.json`

---

## 1. Purpose

This profile defines normative SealLink authorization for autonomous software agents operating on local or hosted stations (including external isolation runtimes such as Swarma Runtime). It separates four distinct operational boundaries:

1. **Cognitive work delegation (`agent/brief`):** Authorizes an agent run to perform bounded reasoning or drafting work, where prose `terms_text` is permitted strictly as cognitive guidance.
2. **Mechanical host tool execution (`agent/tool`):** Authorizes concrete typed tool calls (filesystem read/write, repository operations, sandboxed commands) where `terms_text` is strictly forbidden.
3. **Contract-bound isolated sessions (`agent/session`):** Authorizes starting, checkpointing, or halting a long-lived agent session bound to a bilateral contract and verified `config_sha256`.
4. **Guardian-verified instruction intake (`agent/guardian-message`):** Normatively specifies how an agent runtime's host boundary verifies guardian-authorized instructions for a `ward` agent against its read-only pinned `seallink-origin/1` and live guardianship slots (`vectors/trace-04-agent-guardian-intake.json`).

---

## 2. Manifest Declarations and Mutual Authentication (`SL-AGNT-001`, `decided`)

1. An agent host station `id/station-a` declares in its `seallink-manifest/1` `service`:
   - `service_type`: `"agent-session"`
   - `actions`: subset of `["agent/brief", "agent/tool", "agent/session", "agent/guardian-message"]`
   - `receipt_key`: pinned BIP-340 `receipt` key
   - `endpoint`: `HttpsUri` (for remote endpoints; local Unix domain sockets are configured strictly via operator-local runtime configuration and MUST NOT appear in `manifest.service.endpoint`)
   - `tls_spki_sha256` (for remote endpoints): pinned TLS SPKI hash (or signed `transport-binding` statement in `certs`).
2. **Concrete executor required:** Because agent sessions, tool invocations, and guardian instruction delivery carry stateful quotas, sandboxes, and authority boundaries, `executor_ref` is FORBIDDEN across all `agent/*` actions (`GRANT_EXECUTOR_REF_FORBIDDEN`).

---

## 3. Orthogonal Action Properties Table

| Action | Kind | `external_mutation` | `discloses_data` | `quota_consuming` | `allows_executor_ref` | `requires_contract` | `require_seal` | Risk Class |
| --- | --- | :-: | :-: | :-: | :-: | :-: | :-: | --- |
| `agent/brief` | Cognitive work (`terms_text` allowed) | `false` | `false` | `true` (`seallink/count` `starts`) | `false` | `false` | `false` *(root `window_only` allowed by policy)* | Class 2 (90m) |
| `agent/tool` | Mechanical effect (`GRANT_TEXT_FORBIDDEN`) | `true` | `true` | `true` (`seallink/count` `calls`) | `false` | `false` | `true` *(or `single_use`)* | Class 1 (60m) |
| `agent/session` | Mechanical effect (`GRANT_TEXT_FORBIDDEN`) | `true` | `false` | `true` (`seallink/count` `starts`) | `false` | `true` (`config_sha256` mandatory) | `true` | Class 1 (60m) |
| `agent/guardian-message` | Mechanical effect (`GRANT_TEXT_FORBIDDEN`) | `false` | `false` | `false` | `false` | `false` | `true` *(live grant + slot seals; `event_class = "effect_grant"`)* | Class 1 (60m) |

---

## 4. Target, Closed Schemas, Arguments, and `result_sha256` (`SL-AGNT-002`, `decided`)

- **Target grammar and target authority:**
  - `agent/brief`, `agent/tool`, `agent/session`: `station:<host_name>:<workspace_or_slot>` (e.g., `station:id/station-a:repo-seallink`). The host MUST verify `<host_name> == executor.name` AND enforce fail-closed local host binding with **exclusive `if/else` precedence** (`D20-FIX-25`): if `executor_cfg.station_slot_bindings` is configured, the root grant's issuer `NamePin` MUST match an entry in `station_slot_bindings[target]` (`NamePin[]`); ONLY when `station_slot_bindings` is absent does self-ownership (`issuer` equals the verified `<host_name>` station owner `NamePin`) apply (any other issuer MUST refuse `GRANT_TARGET_UNAUTHORIZED`). `resource_path` MUST conform to `NormalizedResourcePath` (forbidding `..` path traversal segments; `schemas/profile-agent.schema.json`).
  - **Mandatory host payload-to-digest & resource-path enforcement (`MUST`, `D20-FIX-23`, `D24-FIX-01`):** Before launching `agent/brief`, the host MUST verify that supplied raw brief bytes are present and satisfy **`SHA256(raw_brief_bytes) == arguments.brief_sha256`** (`INVOKE_CONSTRAINT_FAILED` on omission or mismatch); before executing `agent/tool`, the host MUST unconditionally verify that supplied raw tool input bytes are present and satisfy **`SHA256(raw_input_bytes) == arguments.input_sha256`** (`INVOKE_CONSTRAINT_FAILED` on omission or mismatch) AND — strictly whenever `arguments.resource_path` is present — verify that the actual executed canonical path `executed_resource_path` is supplied and equals **`arguments.resource_path`** (`INVOKE_CONSTRAINT_FAILED` on omission or mismatch). Omitting any mandatory host payload or path input has NO default and MUST fail closed `INVOKE_CONSTRAINT_FAILED`.
  - `agent/guardian-message`: `ward:<origin_id_64hex>`. The host MUST pin `pinned_ward_origin_id` in read-only host config (`ORIGIN_UNVERIFIED` if absent), MUST confirm `origin_id == pinned_ward_origin_id` (`GRANT_TARGET_UNAUTHORIZED` on mismatch), and MUST refuse autonomous non-ward grants (`WARD_AUTONOMOUS_FORBIDDEN`).
- **Closed schemas:** All `invocation.arguments` and returned result objects MUST validate strictly against `schemas/profile-agent.schema.json`:
  - `agent/brief`: `AgentBriefArgs` -> `AgentBriefResult`
  - `agent/tool`: `AgentToolArgs` -> `AgentToolResult`
  - `agent/session`: `AgentSessionArgs` -> `AgentSessionResult`
  - `agent/guardian-message`: `AgentGuardianMessageArgs` -> `AgentGuardianMessageResult`
- **Normative `result_sha256` (`SL-AGNT-003`, `decided`):** For every `outcome = "executed"` receipt, `receipt.payload.result_sha256` MUST equal `SHA256(canonical_JCS(result_object))`.
- **Replay semantics (`SPEC-06 §2.2`, `§4 Step 5.6`, `D27-FIX-07` / `SBUG-027`):** Duplicate `invocation_id` for `agent/brief`, `agent/tool`, `agent/session`, or `agent/guardian-message` MUST NOT spawn a second run, second tool execution, or duplicate Authority Frame delivery: if an unsettled reservation exists (a crash interrupted execution inside the external-effect window before terminal `settlement` and receipt persistence, with NO stored receipt yet), the host MUST return zero-write `verdict = "UNCERTAIN"` (`outcome = "uncertain"`) retaining the reservation (never re-executing); once a terminal non-`uncertain` (`executed` / `refused`) `settlement` is committed with verified persisted receipt bytes, the host returns the stored signed receipt (and if a terminal non-`uncertain` `settlement` is committed while the receipt blob is missing, refuses **`INVOKE_REPLAY`** without re-executing). Even when an invocation consumes no quota (such as `agent/guardian-message`), the host MUST commit a terminal `settlement` journal entry referencing `receipt_sha256` (`SPEC-06 §6`, `SL-GRNT-014`) so the `invocation_id -> receipt` index survives process restarts without losing the cached reply.

### 4.1 Constrained Arguments and Predicates

| Action | Argument | Schema Type | Supported `where` Predicates |
| --- | --- | --- | --- |
| `agent/brief` | `task_id` | `string` | `eq`, `in`, `prefix`, `hash_eq` |
| `agent/brief` | `brief_sha256` | `hex64` | `eq`, `in` |
| `agent/brief` | `max_duration_sec` | `uint64_str` | `range` |
| `agent/brief` | `artifact_channel` *(optional)* | `string` | `eq`, `in`, `prefix`, `hash_eq` |
| `agent/tool` | `tool_name` | `string` | `eq`, `in`, `not_in` |
| `agent/tool` | `input_sha256` | `hex64` | `eq`, `in` |
| `agent/tool` | `resource_path` | `string` | `eq`, `in`, `not_in`, `prefix`, `hash_eq` |
| `agent/tool` | `max_output_bytes` | `uint64_str` | `range` |
| `agent/tool` | `max_tokens` *(optional)* | `uint64_str` (`tokens`) | `range` |
| `agent/tool` | `max_cost` *(optional)* | `uint64_str` (atomic currency units matching `seallink/cost` quota `unit`) | `range` |
| `agent/session` | `op` | `string` (`start \| checkpoint \| halt`) | `eq`, `in` |
| `agent/session` | `session_slot` | `string` | `eq`, `in`, `prefix`, `hash_eq` |
| `agent/session` | `config_sha256` | `hex64` | `eq`, `in` |
| `agent/session` | `max_wall_sec` | `uint64_str` | `range` |
| `agent/guardian-message` | `origin_id` | `hex64` | `eq` |
| `agent/guardian-message` | `subject_ward_name` | `NameStr` | `eq` |
| `agent/guardian-message` | `revision` | `PositiveUint53` (`uint53`) | `range` |
| `agent/guardian-message` | `message_sha256` | `hex64` | `eq`, `in` |
| `agent/guardian-message` | `channel` | `string` | `eq`, `in`, `not_in`, `hash_eq` |
| `agent/guardian-message` | `delivery_mode` | `string` (`strict_drop \| untrusted_fallback`) | `eq` |

---

## 5. Normative Guardian Message Verification (`SL-AGNT-004`, `decided`)

An agent host or Bridge mediating incoming guardian messages for a `ward` agent (`origin_class = "agent"`, `guardian_policy` present) MUST distinguish between **guardian grant authorization** (the ward's `seallink-grant/1` carrying `guardian_context` and `guardian_approvals[]`) and **invocation delivery** (the signed `seallink-invocation/1` signed by the grant's recipient — either the guardian's own delivery key or an authorized Bridge relay key — carrying `AgentGuardianMessageArgs`), and MUST execute the following deterministic check before delivering any privileged instruction into an agent session's Authority Frame:

1. **Read-only origin pin (mandatory):** Load the agent's locally pinned `pinned_ward_origin_id`, `seallink-origin/1`, and `(network, genesis)` from read-only host storage outside agent write reach (`SPEC-03 §6`; refuse `ORIGIN_UNVERIFIED` if unpinned). Autonomous grants (lacking `guardian_context` / `guardian_approvals[]`) MUST refuse `WARD_AUTONOMOUS_FORBIDDEN`.
2. **Event class assignment (`effect_grant`):** Because guardian messages direct privileged agent behavior, `agent/guardian-message` MUST be classified as **`event_class = "effect_grant"`** (NEVER `routine_read`; `SPEC-04 §3.1`). A ward grant claiming `event_class = "routine_read"` for `agent/guardian-message` MUST refuse with `GUARDIAN_QUORUM_UNMET`.
3. **Full admission pipeline & ward checks:** Execute `SPEC-06 §4` on the `seallink-invocation/1` and its ward `seallink-grant/1`:
   - Confirm `status_seal` is unspent (`ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`) and the latest effective `roster_seal` revision matches both `root_grant.payload.guardian_context.revision` and `arguments.revision` (`ORIGIN_STATUS_INCOMPLETE`, `GUARDIAN_QUORUM_UNMET`).
   - Verify `grant.guardian_approvals[]` per `SL-WIRE-013` and `SL-ORIG-006`: every cited slot seal is `active` and unspent on the host's Tier 1 node (`GUARDIAN_INACTIVE`), every `guardian_approvals[i].signatures` matches that guardian's live `link.grant` policy (`WIRE_SIGNATURE`), all approving slots resolve to pairwise-distinct guardian `name`s, pairwise-distinct `registration` outpoints, AND BOTH pairwise-disjoint verifying signer public keys (`sigs[].pk`) AND pairwise-disjoint resolved `link.grant` policy pubkeys (`gpol.pks`) (`GUARDIAN_INACTIVE` on duplicate name, duplicate registration outpoint, shared signer key, or overlapping `link.grant` policy pubkey across slots, matching `SPEC-04 §3.1`, `D26-FIX-10` / `H-S3-10`), and the count meets `required("effect_grant")` against `revision_size` (`GUARDIAN_QUORUM_UNMET`).
   - Confirm `invocation.target == "ward:" + pinned_ward_origin_id` AND `root_grant.issuer`'s verified origin satisfies `wstate.origin_id == pinned_ward_origin_id` (`GRANT_TARGET_UNAUTHORIZED`, preventing cross-ward `AuthorityFrame` injection!), `arguments.origin_id == pinned_ward_origin_id`, `arguments.subject_ward_name == ward_name`, AND require raw message bytes `raw_message_bytes` to be supplied and satisfy `SHA256(raw_message_bytes) == arguments.message_sha256` (plus any `where.message_sha256` `eq`/`in` predicate when the grant pins one exact message digest) (`INVOKE_CONSTRAINT_FAILED`).
4. **Normative default `delivery_mode = "strict_drop"`:** For ward agents, **`strict_drop` is the normative default** (`AgentGuardianMessageArgs.delivery_mode`): any unauthenticated, malformed, or refused external message MUST be dropped at the Bridge/host boundary before entering the model context. Hosts MAY permit `untrusted_fallback` ONLY when explicitly enabled by local administrator policy and strictly isolated outside the Authority Frame.
5. **Canonical `AuthorityFrame` & receipt:** Only after steps 1–3 succeed MAY the host construct the canonical JCS `AuthorityFrame` (`schemas/profile-agent.schema.json#/$defs/AuthorityFrame`), compute `frame_sha256 = SHA256(canonical_JCS(AuthorityFrame))`, and emit `AgentGuardianMessageResult` (`delivered = true`, `verified_slots`, `verified_guardians`, `message_sha256`, `frame_sha256`, `recorded_at`) + signed `seallink-receipt/1` (`vectors/trace-04-agent-guardian-intake.json`).

---

## 6. Contract-Bound Sessions, Quotas, and `config_sha256` (`SL-AGNT-005`, `decided`)

1. **`agent/session` contract requirement:** Every `agent/session` grant MUST bind `contract_id` (`GRANT_CONTRACT_REQUIRED`), and the bound `seallink-contract/1` MUST carry `config_sha256` (`SL-CONT-006`). Before executing ANY `agent/session` operation (`op ∈ {"start", "checkpoint", "halt"}`), the host MUST compute the hash of the assembled runtime profile, skills, and tool allowlist and require exact equality with both `contract.config_sha256` and `arguments.config_sha256` (`CONTRACT_CONFIG_MISMATCH`, unconditionally across all three ops, `D24-FIX-12` / `F-42`, `D25-FIX-08` / `F-15B`).
2. **Quota reservation (`FORK #4`, `D25-FIX-08`):**
   - `agent/brief` and `agent/session` (`op = "start"` and `op = "checkpoint"`) reserve `1` unit from `{"kind":"seallink/count","resource":"<exact target>","unit":"starts"}` (where `unit = "starts"` counts BOTH `start` and `checkpoint` operations to prevent zero-debit journal flooding, `D24-FIX-12` / `F-42`).
   - A start-anew recovery preserves emergency halt authority. The ordinary per-bucket halt limit still applies. Any runtime configuration digest MUST come from the trusted local executor. A digest supplied by a caller can only be compared with this trusted value.
   - Emergency `agent/session` with `op = "halt"` reserves **`0`** units on BOTH `seallink/count` (`unit = "starts"`) AND `seallink/duration` — admitted even when quota `max == "0"` or start/wall-clock quotas are already exhausted (`used + 0 <= ceiling`, `D25-FIX-08` / `F-15A`) — while capping total zero-debit `halt` executions per `(account, grant_id, row_ordinal_or_null, quota_kind, resource, unit, window, bucket_id)` (counted uniformly across **BOTH** `FencedJournal` `reservation` entries AND `session-use` entries carrying explicit `action == "agent/session"` and `op == "halt"` with matching `amount == "0"`, decrementing on `commit_result(outcome = "refused")`, and NEVER miscounting `op == "start"` with `max_wall_sec == "0"`, `D26-FIX-16` / `F-04` / `H-S5-02`) at **`max(1, starts_ceiling)`** when `seallink/count` (`unit = "starts"`) is declared, and strictly **`1`** when only `seallink/duration` (without `starts`) is declared — which applies only to a local `ActionProfileOverride` that drops the `starts` requirement, since the registered `agent/session` profile (`registry/actions.json`) always requires `seallink/count` (`unit = "starts"`) (preventing zero-debit `halt` journal flooding across both signed invocations and bearer sessions; excess halts refuse **`QUOTA_EXCEEDED`**, `FORK #4` / `E-04`).
   - `agent/tool` reserves `1` unit from `{"kind":"seallink/count","resource":"<exact target>","unit":"calls"}` (plus `max_tokens` against any `seallink/tokens` quota and `max_cost` against any `seallink/cost` quota declared on the capability, requiring exact `quota.resource == target` for required `"{target}"` quotas -> `QUOTA_EXCEEDED` on missing or mismatched `resource`).
   - For delegated child grants, reservations debit both the child's `own` account and the parent's `row` account (`SPEC-06 §2.2`), bounded across all sibling rows by R8.5 (`SPEC-06 §3`).
3. **Bearer sessions:** An admitted `agent/session` MAY open a short-lived (`<= 3600s`) `seallink-session-open/1` bearer slot for non-signing model SDKs (`SPEC-06 §5`), restricted strictly to compute/tool quotas inside the session ceiling; irreversible financial transfers MUST NOT use bearer sessions. In a session over several capabilities, a quota that appears only on another action's capability (for example `seallink/cost` on `agent/tool`) never debits or refuses `agent/session`, so an emergency `halt` is never blocked by it (`SPEC-06 §5`, `D28P2-FORK-10(1)`).

---

## 7. Export Boundary (`SPEC-07 §2`)

An `agent-session` migration manifest (`seallink-migration/1`) exports workspace files, conversation transcripts, checkpoint artifacts, signed receipts, and accounting evidence (settled starts/calls/costs + uncertain reservations). It NEVER exports host signing keys, Keyholder private keys, upstream API tokens, TLS private keys, or active bearer session tokens.
