# ADR-015: Conservative 7-Predicate Constraint Algebra, `GRANT_TEXT_FORBIDDEN` (`SL-ARCH-004`), and Ban on Floating-Point Arithmetic

- **Status:** `Accepted (v1.0)`
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1` -> `draft.7` (`GRANT_TEXT_FORBIDDEN`) -> `draft.16` (strict `hash_eq` without literal hex bypass) -> `draft.21` (`D21-FIX-32` / `M-32` Step 8 `WIRE_MEMBER` vs. Step 9b `WIRE_CONSTRAINT` unknown/disallowed operator split)
- **Normative Anchors:** [`SPEC-00 §2`](../spec/SPEC-00-architecture.md), [`SPEC-01 §6`](../spec/SPEC-01-wire-and-crypto.md), [`registry/constraints.json`](../registry/constraints.json), `SL-ARCH-004`, `SL-WIRE-016`, `SL-WIRE-017`
- **Related ADRs:** [ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md), [ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md), [ADR-029](ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

In autonomous-agent delegation, two catastrophic failure modes recur across authorization systems: (1) expressive policy languages (regex/CEL/WASM) where mechanical attenuation checking (`child <= parent`) becomes undecidable or vulnerable to ReDoS; and (2) mixing natural-language instructions ("do not send money to strangers") with machine-executed grants, creating a false sense of enforcement when an executor ignores prose.

## Decision Drivers

- `narrows_predicate(child, parent)` MUST be 100% decidable, total, conservative (fail-closed), and polynomial-time across all languages.
- Mechanical effect executors must never silently ignore human-written operative restrictions.
- Quota, range, and quorum arithmetic must never suffer IEEE-754 floating-point precision loss across JS/TS, Python, Go, and Rust.

## Considered Alternatives (and Why Rejected)

- **Regex / CEL / Rego / WASM predicates:** Language containment (`L(child) ⊆ L(parent)`) is undecidable or exponential; ReDoS and sandbox escapes turn every verifier into a target.
- **Permitting `terms_text` on mechanical actions (`mail/send`, `agent/tool`, `wallet/spend`):** Misleads human grantors into thinking natural-language limits are enforced by executors.
- **Accepting literal 64-hex digests as `hash_eq` arguments (`draft.15` bug `S13:M11`):** Allowed a caller who knew only the public commitment hash (not the preimage) to satisfy `hash_eq`.
- **IEEE-754 floats for costs/quotas/quorums:** Introduces cross-language rounding drift above `2^53`.

## Decision

1. **Closed 7-predicate Constraint Algebra (`SPEC-01 §6`, `registry/constraints.json`):** Exactly `eq`, `in`, `not_in`, `prefix`, `suffix`, `range` (exact integer/Uint64Str), and `hash_eq` (strictly comparing `SHA256(UTF8(arg)) == val`, never accepting a literal hex digest bypass). Unknown operators fail closed at Step 8 (`WIRE_MEMBER`); known operators disallowed for a registered action refuse `WIRE_CONSTRAINT` at Step 9b, and `narrows_predicate` uses conservative, provably sound narrowing rules.
2. **Mechanical Effect Text Ban (`SL-ARCH-004`):** Any mechanical action (`actions.json` `mechanical = true`) carrying operative `terms_text` MUST refuse **`GRANT_TEXT_FORBIDDEN`**. Prose directs human/agent work; typed fields and L1 scripts authorize effects.
3. **Zero floating-point arithmetic (`CONFORMANCE.md §2`):** All `uint53`, `Uint64Str`, quota debits, rational guardian quorums, and R8.5/R8.6 pool sums use exact integer arithmetic.

## Consequences and Trade-offs

- **Benefits:** Trivial, bug-free, ReDoS-proof narrowing across every clean-room port; zero "prose illusion" on automated actions; exact cross-language arithmetic.
- **Costs / Accepted Limits:** Rich domain constraints (e.g., complex recipient filters) must be structured into typed profile arguments (such as `sender_domain` in `PROFILE-mail-v1`).

## Reconsideration / Evolution Path (`v2` / SLIP)

Additional decidable predicates require a v2 / SLIP specification complete with a formal soundness proof of `narrows_predicate`. `SL-ARCH-004` and the no-float invariant are permanent.
