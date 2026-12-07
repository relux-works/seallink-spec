# ADR-008: Salted SHA-256 Selective-Disclosure Commitments (`SL-WIRE-014`) Instead of ZK-SNARK / BBS+ in Core v1.0

- **Status:** `Accepted (v1.0)` *(Unlinkable ZK / BBS+ presentations: `Deferred to v2 / SLIP`)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` (`seallink-clause/1` for contracts & majority) -> `draft.15` (`origin.claims.identity_commitments`) -> `draft.16` (salted private `profile-section`)
- **Normative Anchors:** [`SPEC-01 §5`](../spec/SPEC-01-wire-and-crypto.md), `SL-WIRE-014`, [`SPEC-04 §2.1`](../spec/SPEC-04-origin-and-guardianship.md), [`OPEN-QUESTIONS.md §4`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-010](ADR-010-three-object-hashes-and-closed-json-schemas.md), [ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md), [ADR-022](ADR-022-statement-model-foreign-devices-and-salted-profiles.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Origins (`majority_unix`, `identity_commitments`), bilateral contracts (`clause_commitments`), verifiable credentials (`claim_commitments`), and private profile sections require hiding sensitive attributes on public/signed documents while allowing verifiable disclosure of individual items later.

## Decision Drivers

- Zero trusted setup, minimal cryptographic footprint, and universal auditability across pure-Rust, Go, Python, and TypeScript clean-room verifiers.
- Prevent offline dictionary/brute-force attacks against low-entropy fields (birthdates, phone numbers, standard legal clauses).
- Preserve a clean layering hook so post-v1.0 zero-knowledge proofs do not require replacing v1.0 origin or credential formats.

## Considered Alternatives (and Why Rejected)

- **BBS+ / CL-signatures / ZK-SNARKs in Core v1.0:** Requires pairing-friendly curves (BLS12-381) or arithmetic circuits, complex specification of proof systems, incompatibility with standard HSM/WebAuthn/SSH hardware signers, and a steep barrier to independent clean-room verification.
- **Unsalted `SHA-256(value)` commitments:** Trivially cracked for low-entropy domains — a `draft.15` audit PoC brute-forced an unsalted phone number in a private `profile-section` in 3.1 seconds.

## Decision

Standardize **salted BIP-340 tagged SHA-256 selective disclosure** (`SL-WIRE-014`) across all v1.0 private claims:

```text
commit(salt_32B, obj) = H_tag("seallink-clause/1", salt_32B || canonical_JCS(obj))
```

where `salt_32B` is an independent 32-byte CSPRNG salt per committed field (never reused across fields), and raw byte bodies such as private `profile-section` payloads use `H_tag("seallink-clause/1", salt_32B || body_bytes)`. Applied uniformly to `claims.majority_commitment`, `claims.identity_commitments`, `contract.clause_commitments`, `credential.claim_commitments`, and private `profile-section.body_sha256`.

## Consequences and Trade-offs

- **Benefits:** Zero new cryptographic assumptions beyond SHA-256, ~5 lines of verifier code in every language, immune to low-entropy dictionary attacks, and compatible with all v1.0 hardware signers.
- **Costs / Accepted Limits:** Revealing the same signed credential or origin to two colluding verifiers is linkable via the parent signature and `object_id` (no cryptographic unlinkability in v1.0).

## Reconsideration / Evolution Path (`v2` / SLIP)

Unlinkable ZK-SNARK or BBS+ presentations are explicitly scoped as a future Optional Module SLIP (`zk-presentations`, `OPEN-QUESTIONS.md §4`) layered cleanly atop v1.0 credentials and origins.
