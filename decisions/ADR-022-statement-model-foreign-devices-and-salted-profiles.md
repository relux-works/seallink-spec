# ADR-022: `seallink-statement/1` Signer Matrix, Foreign-Verifier Device Isolation, Salted Private `profile-section`, and `subject_scope_key`

- **Status:** `Accepted (v1.0)`
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.13` -> `draft.14` (`D14-B06` signer matrix) -> `draft.16` (foreign-verifier ban across all kinds, salted private body, `subject_scope_key`)
- **Normative Anchors:** [`SPEC-03 §3.1, §6`](../spec/SPEC-03-identity-and-custody.md), `SL-ARCH-006`, `SL-IDEN-006`, [`schemas/manifest.schema.json`](../schemas/manifest.schema.json)
- **Related ADRs:** [ADR-008](ADR-008-salted-sha256-disclosure-vs-zk-in-core-v1.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md), [ADR-032](ADR-032-four-proof-service-migration-and-receipt-key-parity.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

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

1. **Normative definition of "foreign verifier" & strict signer matrix (`SPEC-03 §3.1`):** Only a local host/daemon explicitly configured to obey `issuer` as its controller may accept `sets.devices`-signed statements (`config-section` requires `ceiling == 2` and non-`"none"` presence; `transport-binding`/`identity-link`/`profile-section` require `ceiling >= 1`). **Any foreign verifier (`is_foreign_service = True`) MUST refuse ALL device-signed statements (`DEVICE_UNAUTHORIZED`)** — accepting only `link.grant` (or `guardian_approvals[]` for ward `identity-link`, or `service.receipt_key` for `migration-fence`/`migration-accept`).
2. **Salted private `profile-section`:** `visibility == "private"` forbids public `locators` (`WIRE_MEMBER`) and requires 32-byte salted `H_tag("seallink-clause/1", salt_32B || body_bytes)`.
3. **Subject-scoped `seq`:** `seq` anti-rollback is scoped per `(issuer.name, issuer.registration, statement_kind, subject_scope_key)` (canonical immutable subject key, fixing `D17-H08`), tracked in the caller's local anti-rollback cache rather than bloating `FencedJournal`.

## Consequences and Trade-offs

- **Benefits:** Supports SSH, Matrix/MLS, OpenPGP, `age`, domain profiles, host control, and migrations under 1 object type with strict blast-radius containment.
- **Costs / Accepted Limits:** Verifiers must supply accurate `is_foreign_service` context, and `statement.seq` anti-rollback is caller-maintained outside `FencedJournal`.

## Reconsideration / Evolution Path (`v2` / SLIP)

New `statement_kind` variants and `(transport, key_alg)` pairings are added cleanly via SLIP without changing the `seallink-statement/1` envelope.
