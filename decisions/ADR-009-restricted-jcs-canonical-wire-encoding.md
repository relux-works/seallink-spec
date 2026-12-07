# ADR-009: Restricted RFC 8785 JCS Canonical Wire Encoding Instead of CBOR or Protobuf

- **Status:** `Accepted (v1.0)`
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1` -> `draft.14` (CPython >4300-digit / Arabic-Indic hardening) -> `draft.17` (strict depth `<= 16` I-JSON & RFC 8949 §4.2.1 CBOR isolated to `webauthn-fido2`) -> `draft.19` (`D19-DEC-7B` Unicode noncharacter rejection `SL-WIRE-005` / `WIRE_STRING`, `D19-FIX-11` combined CBOR tag+container depth `<= 16`) -> `draft.21` (`D21-FIX-32` / `M-32` exact Unicode code-point duplicate-key comparison clarification) -> `draft.22` (`D22-FIX-12` complete `SL-WIRE-005` forbidden character set)
- **Normative Anchors:** [`SPEC-01 §1–§2, §7`](../spec/SPEC-01-wire-and-crypto.md), `SL-WIRE-001`..`SL-WIRE-009`, [`CONFORMANCE.md §2`](../CONFORMANCE.md)
- **Related ADRs:** [ADR-010](ADR-010-three-object-hashes-and-closed-json-schemas.md), [ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md), [ADR-013](ADR-013-portable-three-stage-wire-pipeline.md), [ADR-015](ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Every SealLink document is hashed (`object_id`, `signing_digest`, `content_addr`) and independently re-verified across Python, Rust, Go, TypeScript, and hardware signers. Even a single-byte ambiguity in serialization (key order, whitespace, float formatting, Unicode escaping, duplicate keys, or `null`) breaks signature verification or enables parser-differential attacks.

## Decision Drivers

- Byte-for-byte deterministic canonicalization with zero implementation ambiguity across languages.
- Human-inspectable, diffable wire objects for legal contracts, credentials, and audit forensics.
- Zero silent repair: verifiers must reject non-canonical inputs (`WIRE_NOT_CANONICAL`) rather than re-encoding and signing over mutated bytes.

## Considered Alternatives (and Why Rejected)

- **CBOR for all Core objects:** Multiple competing canonical profiles (indefinite-length items, non-minimal integers, IEEE-754 float16/32/64 duplicates — a real bug surfaced even in WebAuthn's small CBOR extension map during `draft.16` audits!) and poor human auditability.
- **Protobuf / FlatBuffers:** Not canonical by design (unknown field preservation, field reordering, default-value omission make raw-byte signing brittle).
- **Full RFC 8785 JCS including IEEE-754 floats and `null`:** Cross-language `ES6 Number.prototype.toString()` float formatting and `null`-vs-omitted member ambiguity are frequent sources of subtle interop bugs.

## Decision

Standardize **Restricted RFC 8785 JCS** (`SPEC-01 §1–§2`) for all 39 canonical wire types:

1. Valid UTF-8 with no BOM and no trailing bytes (`WIRE_JSON`), nesting depth `<= 16`, per-type `max_bytes` (`WIRE_SIZE`).
2. Strict prohibition of `null` (`WIRE_VALUE`), duplicate keys (compared strictly by exact Unicode code point after JSON escape decoding, `WIRE_DUPLICATE`), control characters `< U+0020` (except `\n` `U+000A` in permitted multiline strings), `U+007F` (DEL), C1 controls `U+0080..U+009F`, unpaired surrogates, AND Unicode noncharacters `U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF` (`SL-WIRE-005` -> `WIRE_STRING`, `D19-DEC-7B`), and all floats/exponents/negative signs/leading zeros (`WIRE_NUMBER`); integers above `2^53 - 1` use canonical decimal strings (`Uint64Str`).
3. Re-encoded Restricted JCS bytes MUST equal input bytes verbatim (`WIRE_NOT_CANONICAL`) — zero silent normalization.
4. *(Narrow exception:)* WebAuthn's external `authenticatorData` extension map in optional module `webauthn-fido2` uses strict RFC 8949 §4.2.1 deterministic CBOR (combined tag+container depth `<= 16` per `D19-FIX-11`, no numeric/float duplicates) strictly because FIDO2 authenticators emit CBOR on wire.

## Consequences and Trade-offs

- **Benefits:** 100% byte-identical hashes across 8 independent Go and Rust clean-room implementations without a single float-formatting or schema-canonicalization bug; immediately readable by engineers and auditors.
- **Costs / Accepted Limits:** ~20–30% larger wire footprint than binary encodings, and strict rejection of hand-formatted JSON (producers must canonicalize before transmission).

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible for v1.0 wire objects; a binary encoding could only be introduced as a separate v2 wire framing.
