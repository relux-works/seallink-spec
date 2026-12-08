# ADR-022: `seallink-statement/1` Signer Matrix, Foreign-Verifier Device Isolation, Salted Private `profile-section`, and `subject_scope_key`

- **Status:** `Accepted (v1.0)`
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.13` -> `draft.14` (`D14-B06` signer matrix) -> `draft.16` (foreign-verifier ban across all kinds, salted private body, `subject_scope_key`) -> `draft.20` (`D20-DEC-9` `FencedJournal` `statement-head` with `scope_key`, `statement_id`, and `signer_class ∈ {"role", "device"}`; `D20-FIX-12` mandatory local `trust_root_pin` when `device_proof` present + `0x0b` closure persistence + `HEX64` salt guard; `D20-FIX-22` own-host control plane `policy-apply`/`override_id`) -> `draft.22` (`D22-FIX-12` foreign refusal of own-host-only `statement_kind`s even when `link.grant`-signed)
- **Normative Anchors:** [`SPEC-03 §3.1, §6`](../spec/SPEC-03-identity-and-custody.md), `SL-ARCH-006`, `SL-IDEN-006`, [`schemas/manifest.schema.json`](../schemas/manifest.schema.json)
- **Related ADRs:** [ADR-008](ADR-008-salted-sha256-disclosure-vs-zk-in-core-v1.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md), [ADR-032](ADR-032-four-proof-service-migration-and-receipt-key-parity.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Actors publish heterogeneous self-signed declarations — host configuration sections, E2EE/SSH transport bindings, identity links, public/private profile sections, host trust-root rotations, and service-migration statements. Without tight boundaries, a single compromised local daemon key (`sets.devices`, `ceiling = 1`) could forge third-party transport bindings, an unsalted private profile section leaked phone numbers in seconds, and per-kind `seq` monotonicity broke concurrent multi-device bindings.

## Decision Drivers

- Keep Core object count minimal by unifying self-signed declarations under one closed discriminated envelope (`seallink-statement/1`).
- Prevent local owner-control device keys (`sets.devices`) from ever speaking to foreign relying parties (`SL-ARCH-006`).
- Allow concurrent independent statements of the same `statement_kind` (e.g., multiple SSH hosts or MLS devices) while still preventing per-subject sequence rollbacks.

## Considered Alternatives (and Why Rejected)

- **Separate top-level object types for SSH/Matrix/OpenPGP/profile/migration statements:** Bloats Core with dozens of domain-specific schemas.
- **Blocking `is_foreign_service` only on `config-section` (`draft.15` bug `H-01`):** Allowed a low-privilege L1 device key to publish forged Matrix E2EE keys, `identity-link`s, or payment `profile-section`s accepted by foreign peers!
- **Scoping `statement.seq` by `(issuer, statement_kind)` or `statement_id`:** Scoping by kind collided across concurrent devices; scoping by `statement_id` was circular because `object_id` already includes `seq`.
- **Unsalted `body_sha256` on private `profile-section`:** Vulnerable to trivial offline brute-force (`S14:M5`).

## Decision

1. **Normative definition of "foreign verifier", strict signer matrix, & local `trust_root_pin` (`SPEC-03 §3.1, §6`, `D20-FIX-12`, `D20-FIX-22`):** Only a local host/daemon explicitly configured to obey `issuer` as its controller (supplying a verifier-local `trust_root_pin` whenever `device_proof` is present) may accept `sets.devices`-signed statements (`config-section` requires `ceiling == 2` and non-`"none"` presence; `transport-binding`/`identity-link`/`profile-section` require `ceiling >= 1`). **Any foreign verifier (`is_foreign_service = True`) MUST refuse ALL device-signed statements AND ALL own-host-only `statement_kind ∈ {"config-section", "root-rotate", "root-cancel"}` (even when `link.grant`-signed) with `DEVICE_UNAUTHORIZED`** — accepting `link.grant` only for foreign-allowed kinds (or `guardian_approvals[]` for ward `identity-link`, or `service.receipt_key` for `migration-fence`/`migration-accept`). Own-host control-plane commands (`policy-apply`, `root-rotate`, `root-cancel`, `session-terminate`) enforce explicit `host_id` / `config-section` / `override_id` / `effective_height` (`D = 1008`) bindings and `0x0b` role-closure checks inside `expected_policy` paths (`D20-FIX-12`, `D20-FIX-22`).
2. **Salted private `profile-section`:** `visibility == "private"` forbids public `locators` (`WIRE_MEMBER`) and requires 32-byte lowercase hex `private_body_salt_hex` (`HEX64`) producing `H_tag("seallink-clause/1", salt_32B || body_bytes)`.
3. **Subject-scoped, cross-class anti-rollback `statement-head` in `FencedJournal` (`D20-DEC-9`, `D20-FIX-24`, `D24-FIX-12`, `D25-FIX-17`):** `seq` anti-rollback is persisted inside `FencedJournal` (`kind = "statement-head"`, closed schema carrying `scope_key`, `statement_id = object_id(payload)` idempotent across authorized re-signing, `seq` monotonic, and required **`signer_class ∈ {"role", "device"}`**) keyed per `(issuer_name, issuer_registration, scope_key)` with **cross-class tracking** (`SPEC-03 §3.1`): device statements MUST satisfy `seq >= max(prev_device_seq, prev_role_seq)` (preventing a device from rolling back below a committed `link.grant` role head), while `role` statements enforce `seq >= prev_role_seq` and reject equal-`seq` replay of a superseded non-latest head when a newer cross-class head exists — preventing both cross-class rollback AND unattended L1 device `seq = 2^53 - 1` DoS against the owner's `link.grant` statements!

## Consequences and Trade-offs

- **Benefits:** Supports SSH, Matrix/MLS, OpenPGP, `age`, domain profiles, host control, and migrations under 1 object type with strict blast-radius containment and journal-fenced cross-class anti-rollback immune to device-vs-role `seq` exhaustion.
- **Costs / Accepted Limits:** Verifiers must supply accurate `is_foreign_service` and local `trust_root_pin` context for device-signed statements.

## Reconsideration / Evolution Path (`v2` / SLIP)

New `statement_kind` variants and `(transport, key_alg)` pairings are added cleanly via SLIP without changing the `seallink-statement/1` envelope.
