# GUIDE-03: Curator v2 Joint Interoperability Prerequisites

- **Version:** `1.0.0-draft.29`
- **Status:** Informative Implementation Guide (non-normative)
- **Purpose:** Preserve the ratified Joint ADR attachment and explain the incremental handoff; binding rules live in [SPEC-00 §§8–10](../spec/SPEC-00-architecture.md) and [CONFORMANCE §§1.2–1.4](../CONFORMANCE.md).

PR 4A builds on landed PR 3 `9abfe735c417efbc908a0e4c7a40f26bf2eabf57`. PR 1 started from draft.28 `c725e644ffde94761093255290d3b9bd3dbb437e`. The attachment below retains its earlier review baselines and wording. [SPEC-01 §7.1](../spec/SPEC-01-wire-and-crypto.md) defines the signed wire, and [SPEC-03 §§9–12](../spec/SPEC-03-identity-and-custody.md) defines the active ledger authority checks.

The default remains `seallink_v1`. The explicit `seallink_v2` profile now includes the Core manifest alongside the seven signed PR 2 families. [Trace 10](../conformance/traces-regtest/observed-traces.json) runs real `namecoin:regtest` name spends, same-script suspension and repair, policy rotation, version 2 scoped breaks, atomic recovery and retirement. The [portable controller suite](../vectors/controller-continuity-v2.json) covers both `ml-dsa-65` and `slh-dsa-sha2-192s`. Curator must verify ledger authority separately from signed wire validity.

The [machine-readable prerequisite handoff](../conformance/joint-interop-v2-prereq.json) remains a deterministic projection of the pinned [wire/hash](../vectors/wire-jcs-and-hashes.json) and [constraint/schema](../vectors/constraints-and-schemas.json) suites. It preserves the inert digest-only golden below. The PR 2 [signed-wire signer handoff](../conformance/joint-interop-v2-signer.json) projects real signed envelopes and signer-boundary cases from [pqc-wire-v2.json](../vectors/pqc-wire-v2.json); `tools/speclint.py` checks both handoffs for byte equality. Neither handoff is an additional normative file.

Curator draft.14 at `ffe3c33fd72ce7fa591996d9c59b90cd23eb26fb` defines the reserved `custody-signer/1` request and response API used by these fixtures: structured canonical payload bytes in `jcs_payload_b64`, explicit profile, algorithm, object type, role and authorization context. The handoff is for proposed 14B signing support, not evidence that a live Curator signer executed it. Curator 14A recognizes well-formed `seallink_v2` requests only to refuse `MODULE_UNSUPPORTED`, `reason = "module_unimplemented"`, with zero fallback and side effects.

Continuing-custodian handover (7a) and full transfer (7b) both change control and require successor acceptance. The latter also needs prior cold consent to the new custodian. Recovery needs a confirmed control break. Retirement is cold-only. Retain each break ID, confirmation height and cutoff separately. A missing proof suspends new reliance without erasing verified closures.

[Suite 15](../vectors/product-modules-v2.json) verifies direct and tracked releases, same-target reviews and deliberately unrelated acts. Signed product transactions commit the full envelope address. The logical item ID continues to address withdrawals across threshold subsets. Direct evidence can report `none` or `presented_only` veto coverage. Only tracked evidence with verified required authorities can claim `complete`. These local cases leave the two Curator handoffs and the four-field 14B convergence for PR 4C untouched.

[Suite 14](../vectors/core-authority-v2.json) adds the six remaining mandatory Core types, current selection by salted certificate scope, membership and management, host-scoped and private statements, public KEM pins and two-phase authority. A verified signature alone is a snapshot. Require current selection for both management directions and for the member's reciprocal statement on every affiliated grant. A direct private opening contains no grant. A pending uncertain receipt keeps its original hold until an authenticated final receipt. PR 4A preserves both prior handoffs and all 5,879 PR 3 rows.

The [owner amendment of 2026-12-16](../decisions/ADR-039-lean-core-pqc-first-and-controller-continuity.md) stages PR 4B for all eight product modules including `notarization-v1`, then PR 4C for four-field Curator 14B convergence, linked `release/2` and `notary/2` evidence, `evidence_mode`, `subject_mapping_version` and GUIDE-02. Draft.29 PR 5 retains Python, `formal/tla/`, live two-node `nc28.0` and all seven cross-repository acceptance families. Full independent Go and Rust 100.00% qualification is mandatory for rc1. There is no live 14B or release qualification claim. Never use the pure-Python fixtures for production signing or custody.

## Supplied ratified attachment (verbatim; informative copy)

# Joint Architecture Decision Records 1–5: SealLink `v1.0.0-draft.29` ↔ Curator v2 `draft.14A` / `14B`

- **Date:** `2026-12-15`
- **Status:** **Ratified Unanimously** *(Owner + SealLink CAA-1 + SealLink CAA-2 + Independent Refactoring Review + Curator v2 Chief Architect)*
- **Baselines:**
  - SealLink: `v1.0.0-draft.28` (`PR #14` @ `35ff29e87c5f7b401ca2fab3616f11afbb80fd07`, transitioning to `v1.0.0-draft.29`)
  - Curator v2: `origin/v2/draft-13` (`81f95903a291cfca0bc3a172db140df5f5dc2267`, transitioning to `draft.14A` → `draft.14B`)
- **Synchronization Rule:** Curator **`draft.14A`** executes immediately using Joint ADRs 1–2 (and reserving `seallink_v2` as `MODULE_UNSUPPORTED` / `reason: "module_unimplemented"` with zero fallback to `seallink_v1`). Curator **`draft.14B`** advances incrementally in lockstep with `SealLink draft.29` (`PR 2` → signer fixtures, `PR 3` → controller continuity, `PR 4` → membership & artifact evidence) and qualifies jointly with `SealLink draft.29` PR 5 against all 7 shared acceptance fixture families below.

---

## Joint ADR 1 — Shared `ArtifactIdentity` Golden Vector & Record Namespace Ownership

### 1.1 Canonical Target Calculation (Byte-Exact Shared Anchor)
- Both SealLink and Curator compute `target_sha256` strictly over the canonical JCS pair `{"digest", "scheme"}`, excluding `params`:
  ```text
  target_sha256 = H_tag("seallink-artifact-id/1", UTF8(JCS({"digest": <hex64>, "scheme": <scheme>})))
  where H_tag(tag, data) = SHA256(SHA256(ASCII(tag)) || SHA256(ASCII(tag)) || data)
  ```
- **Stability across `draft.29` PQC migration:** `seallink-artifact-id/1` and `target_sha256` remain on `SHA-256` (256-bit classical / 128-bit Grover 2nd-preimage security). Only signing preimages move to `H_tag512`.

### 1.2 Pinned Cross-Repository Golden Fixture (`tree-digest-sha256-ignores-ds-store`)
- **Positive Control:**
  - `scheme`: `"works.relux.curator/dir-tree-sha256"`
  - `digest`: `"82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"`
  - Canonical JCS input: `{"digest":"82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d","scheme":"works.relux.curator/dir-tree-sha256"}`
  - **Expected `target_sha256`:** `3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105` *(independently reproduced by both SealLink and Curator reference verifiers)*.
- **Negative Control (Boundary Refusal):**
  - `scheme`: `"works.relux.curator/dir-tree-sha512"` (`128`-lowercase-hex digest)
  - Remains a valid local Curator artifact scheme, and MUST be refused strictly with **`WIRE_MEMBER`** at the SealLink interchange boundary. Implementations MUST NEVER truncate, re-hash, or relabel a SHA-512 directory digest to fit a `Hex64` slot.

### 1.3 Strict Type Ownership & Anti-Collision Rule
- The **`seallink-*`** type prefix is reserved strictly for unmodified, versioned SealLink records.
- Curator renames its 5 colliding HTTPS-registry / reference types in `draft.14A`:
  - `seallink-release/1` → **`curator-registry-release/2`** *(signed)*
  - `seallink-notary/1` → **`curator-registry-notary/2`** *(signed)*
  - `seallink-log-revocation/1` → **`curator-registry-log-revocation/2`** *(signed)*
  - `seallink-log-reinstatement/1` → **`curator-registry-log-reinstatement/2`** *(signed)*
  - `seallink-ticket/1` (local reference) → **`curator-trust-ticket-ref/2`** *(unsigned reference; dependent enclosing signatures, commitments, proofs, and checkpoints regenerated)*
- **Zero signature carryover:** Changing a signed record's type requires fresh signing and regenerated dependent records; prior claims of zero re-signing across these separated domains are explicitly replaced.
- **Revocation subject isolation:** Every local status observation records `{source, subject_kind, subject_mapping_version, verification_profile, original_content_addr}` (`release_id` vs `SHA256(payload)` never conflated). A reversible external status change MUST NEVER clear a permanent local Curator closure.

### 1.4 Orthogonal Curator Integration Modules
Curator splits legacy `seallink-trust-v1` into two independent modules (neither puts Namecoin into Curator Core):
1. **`seallink-artifact-v1`** (`trust-verifier/1 verify-artifact`): answers *"Are these package bytes acceptable?"* Zero dependency on `service-broker/1` or `custody-signer/1`.
2. **`seallink-authority-v1`** (`service-broker/1` + `custody-signer/1`, with signer dependency scoped specifically to `broker_kind == "seallink_invocation_broker"` inside `acquire-endpoint`): answers *"May this agent perform this action now?"* Live authority lives strictly outside immutable `generation` locks.

---

## Joint ADR 2 — Nested Compact `name_value v2` & Fail-Closed Version Discrimination

### 2.1 Canonical Wire Shape (Compact JCS Order)
```json
{"link":{"c":"r","ctrl":"<64-lowercase-hex>","v":2},"m":{"h":"<64-lowercase-hex>","s":1}}
```
- `link.v`: integer `2` (explicit `name_value` schema version discriminator)
- `link.c`: `"r"` (Reduced-Exposure Rolling Custody mode — activated directly on `OP_NAME_FIRSTUPDATE` for new `v2` genesis [Path A], or via a subsequent owner-authored `OP_NAME_UPDATE` when upgrading an existing `v1` registration [Path B])
- `link.ctrl`: `Hex64` — `object_id` (`SHA-256(UTF8(JCS(payload)))`) of the active `seallink-controller-record/2` *(deliberate payload-ID pin; verifiers MUST still retrieve and verify the full signed envelope independently, using `content_addr` to address exact signed bytes)*
- `m`: `{"h": <Hex64 manifest content_addr>, "s": <PositiveUint53 manifest seq>}`

### 2.2 Empirically Verified Size & Legacy `draft.28` Refusal Matrix

| Shape | Compact JCS Bytes (`s=1` / `s=2^53-1`) | `draft.28` `name-value.schema.json` | `draft.28` `Tier1Verifier.resolve_name` |
| --- | ---: | :---: | :---: |
| `draft.28` control fixture | `168 B` | Valid | `Resolved` |
| Rejected flat top-level `v=2` | `172 B` / `187 B` | **Valid (LEAK!)** | **Resolved (LEAK!)** |
| **Adopted nested `link` `v=2`** | **`181 B` / `196 B`** | **`WIRE_MEMBER`** | **`NAME_VALUE_INVALID`** |

### 2.3 Mandatory Reader Invariants
1. **Explicit profile selection, zero silent fallback:** A `v2` reader MUST select the `seallink_v2` profile explicitly and MUST NEVER silently retry a failed `v2` name value under `v1` semantics.
2. **Namespace preservation (`SL-IDEN-002`):** Top-level Namecoin keys remain clean for DNS/`nostr`/owner metadata (`324–339 B` free out of the `520 B` Namecoin budget).
3. **Manifest authorization independence:** Observing an unchanged `link.ctrl` proves ONLY that `ControllerRecord` did not change; it provides **zero** authorization for an updated `m`. Any manifest head change MUST be validly signed under the active scoped operating policy committed by `ControllerRecord.role_policies_sha256`.

---

## Joint ADR 3 — Frozen `seallink_v2` Signing Profile for `custody-signer/1`

### 3.1 Exact Byte Formulas (Zero Ambiguity)
```text
profile        = "seallink_v2"
B              = UTF8(JCS(payload))
T              = SHA512(ASCII(payload.type))
signing_digest = SHA512(T || T || B)               # 64 raw bytes
FIPS message   = signing_digest                    # 64 raw bytes (pure ML-DSA / SLH-DSA)
FIPS context   = ASCII("seallink-v2:" || alg_id)   # e.g. "seallink-v2:ml-dsa-65"
object_id      = SHA256(B)                         # 32 bytes / 64 lowercase hex
content_addr   = SHA256(UTF8(JCS(complete_envelope)))
```

### 3.2 Suite Minimums, Wire Types, & Envelope Rules
- **SealLink Core MTI (2 suites, NIST Cat 3):** `ml-dsa-65` (working authority) and `slh-dsa-sha2-192s` (cold control & recovery roots).
- **SealLink Full Registry (7 PQ/hybrid IDs):** `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`. Curator retains all 7 local MTI suites in `curator_v2`; `seallink_v2` pins PQ-only (`pq_category >= 1`) with **zero fallback** to classical `seallink_v1`. Optional composite hybrids (`p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) MUST publish exact component preimage inputs before activation.
- **Wire types:** Changed `draft.29` signed objects carry suffix **`/2`** (`seallink-controller-record/2`, `seallink-manifest/2`, `seallink-grant/2`, `seallink-invocation/2`, `seallink-receipt/2`, `seallink-statement/2`, `seallink-credential-break/2`, `seallink-release/2`, `seallink-notary/2`, `seallink-log-revocation/2`, `seallink-log-reinstatement/2`). The signing profile (`seallink_v2`), protocol release (`1.0.0-draft.29`), and payload type version (`/2`) are strictly separate identifiers; never infer format from key length.
- **Indexed signatures & single policy:** `sigs: [{"i": <uint53>, "sig": "<canonical-base64url>"}]` (strictly ascending `0 <= i < len(policy.pks)`, DoS bound `sum(len(sigs)) <= 24`); single verified `policy` on the envelope + `role_policy_sha256` inside `payload` for role-issued records.
- **Curator `draft.14A` reservation contract:** In `14A`, any recognized well-formed request targeting `seallink_v2` MUST return:
  ```json
  {"verdict": "refuse", "refusal_code": "MODULE_UNSUPPORTED", "reason": "module_unimplemented"}
  ```
  with zero classical retry and zero side effects.

### 3.3 Pinned Prerequisite Preimage Golden Vector (Inert Synthetic Payload — Verifies Digest Only)
- **Payload (`seallink-controller-record/2`):**
  ```json
  {"controller_epoch":1,"controller_policy_sha256":"1111111111111111111111111111111111111111111111111111111111111111","created_at":1765756800,"genesis":"000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770","genesis_nonce":"4444444444444444444444444444444444444444444444444444444444444444","network":"namecoin:main","recovery_policy_sha256":"2222222222222222222222222222222222222222222222222222222222222222","role_policies_sha256":"3333333333333333333333333333333333333333333333333333333333333333","type":"seallink-controller-record/2"}
  ```
- **`object_id` (`SHA256(B)`):** `6fde67bfec0010d72d68e6d02ad06895fac9c058e676daadd8eb012844a63c65`
- **`signing_digest` (`H_tag512`):** `f72ddaa4c7ecbad931af0118823f29a9520c7e5c8a55e3e1838ee23821a552f7764d27ae5c1c6c5166d48fa1c89fa188e154f59c53f093e96d62d26eda0d143d`
- **`ctx` (`ml-dsa-65`):** ASCII `"seallink-v2:ml-dsa-65"` (hex `7365616c6c696e6b2d76323a6d6c2d6473612d3635`)
- **`ctx` (`slh-dsa-sha2-192s`):** ASCII `"seallink-v2:slh-dsa-sha2-192s"` (hex `7365616c6c696e6b2d76323a736c682d6473612d736861322d31393273`)
*(Full live PQ-signed golden vectors across every `seallink_v2` object family ship in `SealLink draft.29` PR 2 for Curator `14B`.)*

---

## Joint ADR 4 — `actor_id`, `controller_epoch`, `affiliation_ref`, & Proof Availability on `0x0b`

### 4.1 Non-Self-Referential `actor_id` Genesis Derivation
```text
genesis_preimage = {
  "controller_policy_sha256": <Hex64>,
  "created_at": <PositiveUint53>,
  "genesis": <Hex64>,
  "genesis_nonce": <Hex64>,
  "network": <CanonicalV2Network>,     # "namecoin:main" on Namecoin mainnet
  "recovery_policy_sha256": <Hex64>
}
actor_id = H_tag("seallink-actor-id/2", UTF8(JCS(genesis_preimage)))
```
- **Canonical `v2` network identifier & mandatory recovery root:** New `v2` genesis records MUST use canonical `"namecoin:main"` on Namecoin mainnet (rejecting legacy `"main"` alias at the `v2` signed boundary; historical `v1` `"main"` bytes stay intact) and MUST provide a non-empty `recovery_policy_sha256` (`Hex64`, never omitted). Future ledger migrations MUST carry an explicit mapping to the original `(network, genesis)` and MUST NEVER re-derive `actor_id` from a later controller or ledger.
- **Two distinct entry points & genesis vs. epoch-1 rotation:** (a) a verifier projecting these exact 6 fields from the **genesis** `seallink-controller-record/2` (`controller_epoch == 1` AND **`prev_ctrl_id` omitted** — never literal `null`, which fails `SL-WIRE-004` `WIRE_VALUE`; `controller_epoch == 1` alone does NOT identify genesis, because a subsequent planned rotation inside epoch 1 MUST carry `prev_ctrl_id == object_id(prev.payload)` while preserving the original `actor_id`!); and (b) a closed 6-field helper rejecting `actor_id`, `signatures`, `prev_ctrl_id`, `role_policies_sha256`, or any unknown member with `WIRE_MEMBER`.
- **Creation metadata:** Generate the 6-field tuple once and persist it before retrying registration; treat `created_at` strictly as a declared UTC epoch-second value with no independent evidentiary authority.
- **Golden derivation (`397 B` canonical JCS preimage for the synthetic record in §3.3):**
  - `actor_id = e020d6cbb94e29d023b2874c0c5a934920a8caaf99f8436abdd02a606dd951d3` *(control: substituting legacy `network = "main"` yields `61b1ae6ab3fa4dd3040c7b24501681018335540a531c2aec6a61e3553bb7b7fe`, demonstrating why alias rejection at the `v2` signed boundary is mandatory)*.

### 4.2 `affiliation_ref` Membership Condition (Optional Field on Core `GrantPayload`)
For same-chain bilateral grants (`network` and `genesis` live once on the outer signed grant):
```json
{
  "affiliation_ref": {
    "org_actor_id": "<Hex64>",
    "org_controller_epoch": 1,
    "member_entry_id": "<Hex64 payload ID of sets.members entry>",
    "reciprocal_statement_id": "<Hex64 payload ID of bilateral acceptance Statement/2>",
    "required_roles": ["reviewer"]
  }
}
```
- **Subject binding:** The member subject is strictly the grant recipient's `(actor_id, controller_epoch)`. Verifiers MUST verify the identical subject on BOTH `member_entry_id` and `reciprocal_statement_id`.
- **Roles:** `required_roles` is a sorted, unique, non-empty array; every listed role MUST be currently attested in both bilateral proofs.
- **No unconditional registration pin & no fake freshness floor:** Name and registration outpoint serve as current binding evidence unless a resource explicitly adds a registration-pin constraint; no `min_verified_height` field is included because a lower height bound cannot prove freshness. Revalidation MUST run at open, extension, and every protected use (while preserving a separately authenticated path to close/reconcile).
- **Non-revival:** Once revoked and observed, new protected invocations stop; rejoining under a new enrollment (`new member_entry_id` / `reciprocal_statement_id`) NEVER revives the old grant.

### 4.3 Scoped `0x0b` Breaks & Missing-Proof `Unavailable` Semantics
- **Scoped `0x0b` does NOT increment `controller_epoch`:** A role-scoped `0x0b` break (e.g., compromised `release` or `notary` key) invalidates strictly the affected role under its cutoff rule without bumping `controller_epoch` or disturbing unrelated mail, agent, or membership rights. `controller_epoch` increments ONLY on control transfer or recovery of compromised control.
- **Missing off-chain PQ proof → `Unavailable`:** When a visible L1 `ctrl` transition or applicable `0x0b` commitment lacks its off-chain PQ-signed proof (`ControllerRecord/2` or `CredentialBreak/2`):
  1. New reliance returns fail-closed **`Unavailable`** (never accept a successor solely because it holds the Namecoin name).
  2. Never infer permanent compromise solely from a missing document.
  3. Preserve all independently established permanent Curator closures and historical execution receipts.
  4. Mirrors or complete presenter-supplied proof bundles MAY satisfy verification while the issuer is offline (retrieval/retention obligations are explicitly specified in `draft.29` PR 3).

---

## Joint ADR 5 — Unified Artifact Verification Evidence Contract (`evidence_mode`)

Both SealLink artifact evidence modes share Curator's common `Observation → Admission → Obligations` envelope and preserve existing signed Git and offline-bundle `anchor_type` paths. Only a present SealLink ledger observation selects `evidence_mode`.

### 5.1 Unified Field Matrix

| Field | Scope | Exact Semantics |
| --- | --- | --- |
| **`evidence_mode`** | Discriminator | `"seallink_direct_release"` \| `"seallink_transparency"` |
| **`issuer`** | Common | `{actor_id, controller_epoch, name, role_policy_sha256}` |
| **`release_id`** | Common | `object_id` (`SHA256(UTF8(JCS(release.payload)))`) |
| **`content_addr`** | Common | `SHA256(UTF8(JCS(complete_signed_release_envelope)))` |
| **`product`, `version`, `sequence`** | Common | Exact release metadata from verified `ReleaseRecord/2` |
| **`artifact_identity`, `target_sha256`** | Common | Verified `ArtifactIdentity` + `seallink-artifact-id/1` digest (`Joint ADR 1`) |
| **`subject_mapping_version`** | Common | Explicit versioned formula tag (e.g., `"seallink-object-id-sha256-v2"`) |
| **`break_status`** | Common | Role compromise status for publisher/notary roles (`none` / `compromised_at_cutoff` / `unavailable`) |
| **`observation_point`** | Common | Authenticated ledger anchor/tip height, block hash, and observation timestamp |
| **`release_anchor`** | `seallink_direct_release` | `{txid, block_height, block_hash, seal_opcode: "0x09"}` (**ZERO** fabricated checkpoint/log fields!) |
| **`presented_acts[]`** | Both | Explicitly presented verified `NotaryAct/2` items (`act_id`, `notary`, `act_kind`, `claims`, `anchor`, `withdrawal_status`) |
| **`per_authority_status[]`** | `seallink_transparency` | Verified per-authority log inclusion, SMT `rel:`/`act:`/`target:` status, freshness, rollback lineage, and claim evidence |
| **`veto_coverage`** | Both | `"none"` \| `"presented_only"` *(direct release max)* \| `"complete"` *(transparency ONLY when every locally required veto authority has fresh coverage)* |

### 5.2 Non-Negotiable Decision Boundaries
1. **Curator owns local quorum & verdict:** SealLink returns structured per-authority and per-claim evidence; Curator computes per-claim counts, enforces local trust floors/consent/containment, and emits the final local admission verdict. Never reduce remote policy to a single opaque boolean.
2. **`SPEC-05 §6` role boundary preserved:** The publisher's `release` log establishes `rel:`; each `notary` establishes `act:` and `target:` strictly under its own authority. A publisher proof can NEVER discharge absent-notary vetoes.
3. **No automatic global ban from one notary withdrawal; no silent un-closure:** A notary withdrawal is evaluated under local policy and does not automatically ban bytes globally; an externally reversible status NEVER clears a permanent local Curator closure.

---

## Cross-Repo Acceptance Criteria (`SealLink draft.29` PR 5 × `Curator draft.14B`)

Claiming live interoperability requires passing paired positive and negative controls across **all 7 acceptance fixture families** (plus the 2 prerequisite fixtures from Joint ADRs 2 & 3):

1. **Exact package:** Identical `works.relux.curator/dir-tree-sha256` → `3b94482f…3105` on both readers; strict `WIRE_MEMBER` refusal on `dir-tree-sha512` (zero truncation/relabeling).
2. **Signed release:** Identical original bytes, `issuer`, `product`, `version`, `sequence`, `target_sha256`, and verdict; refuse wrong schema or signer domain (`seallink_v1` / `curator_v2`).
3. **Direct vs. transparency coverage:** Publication-only policy admits qualified `seallink_direct_release` (`veto_coverage = "none"` / `"presented_only"`, zero fake checkpoints); stricter veto policy refuses missing veto coverage unless `seallink_transparency` proves `veto_coverage = "complete"`.
4. **Withdrawal & closure preservation:** Identical subject mapping (`subject_mapping_version`) and outcome under agreed policy; notary withdrawal does not auto-ban bytes globally; permanent local Curator closures survive reversible external changes.
5. **Named agent continuity:** Routine lease renewal and planned `controller_policy` rotation preserve compatible live bindings; `controller_epoch` increment or revoked/replaced `affiliation_ref` requires reauthorization; scoped role `0x0b` does not bump `controller_epoch`; missing PQ proof returns `Unavailable`.
6. **Broker & custody signer:** Exact `Receipt/2` bound to locally authorized operation; refuse absent signer or broker; never infer external execution from local launch success.
7. **Crash recovery & reconciliation:** Second independent implementation reads persisted state and reconciles a lost response — zero double submission, zero stale admission, zero lost closure, and authorized close remains possible.
