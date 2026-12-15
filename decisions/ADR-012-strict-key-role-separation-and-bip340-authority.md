# ADR-012: Strict Key-Role Separation (`SL-ARCH-006`): BIP-340 Authority Layer vs. Multi-Algorithm Client Layer

- **Status:** `Accepted (v1.0)`
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1` (`SL-ARCH-006`) -> `draft.14` (`SL-IDEN-003` disjointness) -> `draft.16` (removed ECDSA `arb_spec[2:]` slicing + dormant `{"p": H}` collision check)
- **Normative Anchors:** [`SPEC-00 §2`](../spec/SPEC-00-architecture.md), [`SPEC-03 §1.2`](../spec/SPEC-03-identity-and-custody.md), [`registry/key-roles.json`](../registry/key-roles.json), `SL-ARCH-006`, `SL-IDEN-003`
- **Related ADRs:** [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Mixing cryptographic keys across signing layers (L1 Bitcoin/Namecoin ECDSA vs. L2 BIP-340 Schnorr) or across authority tiers (messaging keys, daily device keys, grant-issuing keys, cold `owner_policy` keys) creates subtle cross-protocol signature attacks and privilege escalation.

## Decision Drivers

- Eliminate every possibility of ECDSA/Schnorr cross-protocol key reuse (`SL-ARCH-006`).
- Keep institutional authority verification (`link.*`, `guardian_approvals[]`, contracts, `0x0b`, `0x14`) uniform and simple (`bip340` `ThresholdPolicy`).
- Allow end-user devices and grant recipients to leverage platform hardware (`p256`, `ed25519`, `ssh-ed25519`, `fido2-*`) without weakening authority isolation.

## Considered Alternatives (and Why Rejected)

- **Multi-algorithm authority roles and mixed hardware guardian quorums:** Explodes schema complexity across `contract.schema.json`, `guardian.schema.json`, `log.schema.json`, and `0x0b` `compromised_policy` normalization.
- **Stripping `02`/`03` from L1 ECDSA `arbiter` keys for L2 `seallink-termination/1` (`draft.15` bug):** Directly violated `SL-ARCH-006` by reusing a single secp256k1 private key across both ECDSA (on-chain seal spend) and BIP-340 Schnorr (off-chain termination envelope).
- **Skipping dormant `{"p": H}` pins during `SL-IDEN-003` checks:** Allowed enrolling an actor's hidden `link.grant` BIP-340 key inside `sets.auth`, bypassing role separation (`S3:F-09`).

## Decision

Enforce a clean two-tier cryptographic boundary (`SL-ARCH-006`, `registry/key-roles.json`):

1. **Authority layer (strictly BIP-340 `ThresholdPolicy`):** `link.grant`, `link.cred`, `link.notary`, `link.release`, `guardian_approvals[]`, `contract.parties[].signing_policy`, `arbiter_signing_policy` (explicit independent BIP-340 key, never sliced from L1 ECDSA), `moderation.moderator_key`, and `service.receipt_key`.
2. **Client / recipient layer (multi-algorithm `DeviceKeySpec`):** `sets.auth`, `sets.devices`, `grant.recipient(mode="key")`, and `recipient_rule(mode="exact_key")`.
3. **Strict cross-role key disjointness (`SL-IDEN-003`):** Every role policy key set MUST be disjoint from `owner_policy`, sibling roles, `nostr`, and disclosed `sets.auth`/`sets.devices` BIP-340 keys — including checking `SHA256(JCS({"m":1,"pks":[k]})) != pin["p"]` against dormant `{"p": H}` pins!

## Consequences and Trade-offs

- **Benefits:** Clean blast-radius containment, zero ECDSA↔Schnorr key reuse, uniform authority verification, and native hardware-key support for contract-bound grants via `recipient.mode = "name"` + `sets.auth` ([ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md)).
- **Costs / Accepted Limits:** Institutions cannot compose heterogeneous `2-of-3` authority multisigs mixing YubiKey P-256 and BIP-340 keys in v1.0.

## Reconsideration / Evolution Path (`v2` / SLIP)

Multi-algorithm authority roles (notably for PQC hybrid authority keys `bip340+ml-dsa-65`) can be introduced via a future v2/SLIP extension of `ThresholdPolicy`.
