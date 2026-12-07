# ADR-013: Portable 3-Stage Wire Pipeline (`Step 8 WIRE_MEMBER` / `Step 9a` / `Step 9b`) Instead of JSON Schema Error-Tree Mapping

- **Status:** `Accepted (v1.0)`
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1`–`draft.15` (`x-seallink-refusal` + `PRECEDENCE`) -> replaced in `draft.16` (`Q3`) -> verified across 8 Go/Rust clean-room ports in `draft.17` -> `draft.20` (`D20-FIX-23` deterministic Step 2/6 intra-step refusal partition; `D20-DEC-9` `either_of_2(2-of-2)` enforced at Step 9b.6 `CHAIN_SCRIPT_UNSUPPORTED`) -> `draft.22` (`D22-FIX-12` Step 2c lexical partition vs. Step 4c `WIRE_NUMBER` emission alignment)
- **Normative Anchors:** [`SPEC-01 §7`](../spec/SPEC-01-wire-and-crypto.md), `SL-WIRE-018`, [`CONFORMANCE.md §2`](../CONFORMANCE.md)
- **Related ADRs:** [ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md), [ADR-010](ADR-010-three-object-hashes-and-closed-json-schemas.md), [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Through `draft.15`, `SPEC-01 §7 Step 8` derived fine-grained refusal codes (`WIRE_STRING`, `WIRE_INTEGER`, `WIRE_KEY`, `WIRE_CONSTRAINT`, `CHAIN_SCRIPT_UNSUPPORTED`) by walking the JSON Schema validator's error AST via custom `x-seallink-refusal` annotations and a 9-rank `PRECEDENCE` table. When an independent clean-room Go port (`santhosh-tekuri/jsonschema/v6`) ran 54,556 schema mutants against `draft.15`, **1,744 mutants diverged** from Python `jsonschema` solely due to library-specific `oneOf` traversal order and relative `err.path` reporting!

## Decision Drivers

- Guarantee 100% deterministic first-refusal agreement across Python, Rust (`jsonschema` / custom structs), Go (`santhosh-tekuri/jsonschema/v6`), and TypeScript (`ajv`) — even on multi-defect inputs.
- Eliminate dependence on any specific JSON Schema engine's internal error-reporting tree.
- Keep `ACTION_UNSUPPORTED` firing cleanly before cryptographic parsing when an optional module (like `webauthn-fido2`) is disabled.

## Considered Alternatives (and Why Rejected)

- **Keeping `x-seallink-refusal` + `PRECEDENCE` with patched path normalization:** Even after emulating Python's relative `err.path` in Go, 32 mutants still diverged (`S13:B2`), and schema guards like `not: {"pattern": "\n"}` emitted spurious annotated sub-errors.
- **Hand-writing all structural validation without JSON Schema:** Loses Draft 2020-12 machine-readable `$id` schemas and automated schema-conformance tooling.

## Decision

Replace error-tree mapping with a **strictly portable 3-stage wire validation pipeline** (`SPEC-01 §7`):

1. **Steps 1–7b (Pre-schema, `D20-FIX-23`, `D22-FIX-12`):** Size/depth (`WIRE_SIZE`), UTF-8/JSON (`WIRE_JSON`), duplicates (`WIRE_DUPLICATE`), `null` (`WIRE_VALUE`), numbers (lexically partitioned in Step 2c; `WIRE_NUMBER` emitted deterministically in Step 4c after Step 3 `WIRE_DUPLICATE`, Step 4a `WIRE_SIZE`, and Step 4b `WIRE_VALUE`), control chars/noncharacters (`WIRE_STRING`), Restricted JCS (`WIRE_NOT_CANONICAL`), registered type (`WIRE_TYPE`), per-type `max_bytes` (`WIRE_SIZE`), and type/sub-kind optional-module gate (`ACTION_UNSUPPORTED`).
2. **Step 8 (Closed Draft 2020-12 JSON Schema):** **ANY** JSON Schema validation failure (missing/extra member, regex/length/enum/bound mismatch, populated `extensions`, invalid `ScriptPolicy.kind`) maps unconditionally to **`WIRE_MEMBER`** — zero reliance on schema-engine ASTs or `x-seallink-refusal`.
3. **Step 9a (Feature/algorithm optional-module gate):** Detect disabled optional-module constructs inside Core objects (e.g., `fido2-*`, `presence`/`min_presence ∈ {"up","uv"}`) -> **`ACTION_UNSUPPORTED`** before semantic/crypto checks.
4. **Step 9b + Step 10 (Fixed deterministic typed pass, `D20-DEC-9`):** `WIRE_INTEGER` (semantic range/order checks) -> `WIRE_STRING` (`LocatorUri` SSOT check) -> `WIRE_KEY` (off-curve / non-canonical curve points by schema path) -> `WIRE_SIGNATURE` (embedded policy & crypto sigs including `guardian_approvals[]`) -> `WIRE_CONSTRAINT` (predicate/quota semantics) -> `CHAIN_SCRIPT_UNSUPPORTED` (`m > n`, unsorted `pks`, `either_of_2(a = 2-of-2)`, `branch` in Tier-2) -> Step 10 chain-independent origin/guardian structural invariants.

## Consequences and Trade-offs

- **Benefits:** Immediately unlocked **100% pass rates across 4+ independent blind Go and Rust clean-room ports** (`1,489/1,489` vector matches on `draft.16`, zero schema-engine divergence), and deleted hundreds of lines of brittle AST-mapping code.
- **Costs / Accepted Limits:** Syntactically malformed fields that fail JSON Schema regexes (e.g., 63-char hex pubkey or unknown `ScriptPolicy.kind = "p2tr"`) return `WIRE_MEMBER` rather than `WIRE_KEY` or `CHAIN_SCRIPT_UNSUPPORTED`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible for v1.0 wire conformance.
