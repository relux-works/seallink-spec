# ADR-010: Three Separated Object Hashes (`id`, BIP-340 Tagged `digest`, `content_addr`) and Closed Draft 2020-12 Schemas

- **Status:** `Accepted (v1.0)`
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1` -> closed-schema parity hardened across `draft.7`–`draft.17` -> `draft.19` (`D19-DEC-7A` `128 KB` ward envelope `max_bytes`; explicit `name-value.schema.json` `SL-IDEN-002` coexistence note)
- **Normative Anchors:** [`SPEC-01 §3`](../spec/SPEC-01-wire-and-crypto.md), `SL-WIRE-010`, `SL-WIRE-011`, [`schemas/`](../schemas/)
- **Related ADRs:** [ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md), [ADR-013](ADR-013-portable-three-stage-wire-pipeline.md), [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Signed objects in SealLink participate simultaneously in logical references (`grant_id`, `contract_id`, `origin_id`), cryptographic signatures (potentially `m-of-n` multisig with different valid signer subsets), and content-addressed off-chain storage. Simultaneously, unknown fields smuggled into signed JSON can silently alter semantics between new issuers and old verifiers.

## Decision Drivers

- Prevent cross-type signature replay across all 39 object types and Merkle leaf domains.
- Keep logical object IDs invariant across valid `m-of-n` signature subsets and re-signing with fresh randomness (`aux_rand`).
- Guarantee fail-closed rejection of unknown members or unprofiled `extensions`.

## Considered Alternatives (and Why Rejected)

- **Single untagged `SHA256(envelope)` for ID, signing, and storage:** Changes `grant_id`/`contract_id` whenever a different `2-of-3` multisig subset signs the exact same payload, and lacks cross-type domain separation on signatures.
- **Open schemas (`additionalProperties: true`) with ignore-unknown-fields:** Allows an issuer to attach a new restriction (e.g., `max_spend_usd` or `not_after_unix`) that an older verifier silently ignores, causing catastrophic fail-open authorization!

## Decision

1. **Three distinct hash functions (`SPEC-01 §3`, `SL-WIRE-011`):**
   - **Object Identifier (`id` / `object_id`):** `SHA256(payload_bytes)` — signature-independent logical identifier over canonical JCS `payload` (or full document for unsigned objects).
   - **Typed Signing Digest (`digest` / `signing_digest`):** BIP-340 tagged hash `H_tag(payload.type, payload_bytes)` where `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)` using exact ASCII `payload.type` — per-type domain-separated 32-byte signing input.
   - **Content Address (`content_addr`):** `SHA256(signed_bytes)` — exact SHA-256 content address of the complete canonical JCS signed envelope (used for retrieval pins and signed-form on-chain anchors).
2. **Strictly closed Draft 2020-12 JSON Schemas (`SL-WIRE-010`) & calibrated byte caps (`D19-DEC-7A`):** All closed wire schemas enforce `additionalProperties: false` (or `unevaluatedProperties: false` on `allOf` compositions) and reject populated `extensions` (`WIRE_MEMBER`), verified mechanically by `speclint.py` (with the explicit, intentional exception of `schemas/name-value.schema.json`, which retains `additionalProperties: true` at the Namecoin name-value root so SealLink `link` records coexist peacefully with non-SealLink Namecoin fields per `SL-IDEN-002`). To accommodate full `8 × 32`-key guardian approval sets without shrinking `ThresholdPolicy <= 32`, `max_bytes` for the 4 ward-signable envelopes (`contract`, `grant`, `manifest`, `statement`) is calibrated to `131,072 B` (`128 KB`).

## Consequences and Trade-offs

- **Benefits:** Zero cross-type signature confusion, multisig-stable logical IDs, content-addressed off-chain integrity, and fail-closed safety against unknown constraints.
- **Costs / Accepted Limits:** Adding any new optional field to a Core object requires a new versioned object type (e.g., `/2`) or an explicitly negotiated optional module rather than silent forward-compatible field injection.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible for v1.0 wire objects.
