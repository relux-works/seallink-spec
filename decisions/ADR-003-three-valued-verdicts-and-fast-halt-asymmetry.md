# ADR-003: Three-Valued Verdict Semantics (`Admit` / `Refuse` / `Close` + `UNCERTAIN`) and Fast-to-Halt Asymmetry

- **Status:** `Accepted (v1.0)`
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` -> `draft.7` (`UNCERTAIN` crash recovery) -> `draft.17` (explicit `(verdict, refusal_code, durable_journal_effects)` triple)
- **Normative Anchors:** [`SPEC-00 §2`](../spec/SPEC-00-architecture.md), `SL-ARCH-002`, `SL-ARCH-003`, [`SPEC-06 §4, §6`](../spec/SPEC-06-grants-and-delegation.md), [`registry/refusal-codes.json`](../registry/refusal-codes.json)
- **Related ADRs:** [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Distributed verifiers face transient network faults, unconfirmed mempool revocations, chain reorgs, and mid-execution process crashes. A naive binary `valid/invalid` API blurs non-closing presentation errors, permanent revocations, and unsettled side-effect executions — causing either silent double-execution after crashes or accidental permanent lockouts on reversible denials.

## Decision Drivers

- Stopping a compromised agent or stolen credential must happen at mempool speed (seconds), while adding devices or transferring identity must resist reorgs and haste.
- Verifiers must never conflate a retryable/reversible denial (e.g., `LOG_ENTRY_REVOKED`, `CHAIN_TIP_STALE`) with an irreversible durable closure (`SEAL_SPENT`, `LOG_COMPROMISED`, `SUBJECT_ENDED`).
- Conformance tests and clean-room implementations require an unambiguous machine contract for durable journal side effects.

## Considered Alternatives (and Why Rejected)

- **Binary `ADMIT` / `REFUSE` without explicit closure semantics:** Leaves implementers guessing which refusals must durably close a subject in the journal; led to `CRED_REVOKED_FOR_CAUSE` colliding with reversible SMT denials prior to `draft.16`.
- **Confirmations-only revocation (ignoring mempool spends):** Leaves a 10–60 minute window during which a compromised keyholder or agent can drain quotas after the owner broadcasts a revocation transaction.
- **Mempool-speed additions/transfers:** Allows an attacker to race unconfirmed RBF transactions to add unauthorized devices or hijack pending transitions.

## Decision

Codify **Three-Valued Verdict Semantics & Explicit Journal Effects** (`SL-ARCH-002`) paired with **Fast to Halt, Slow to Add or Transfer** (`SL-ARCH-003`):

1. Every verification produces a deterministic 3-tuple `(verdict, refusal_code, durable_journal_effects)`:
   - **`Admit`:** Authorized under all checks (plus two-phase `UNCERTAIN` on retry of an unsettled reservation so zero second effect occurs).
   - **`Refuse` (non-closing):** Transient, invalid, or reversible refusal (`LOG_ENTRY_REVOKED`, `CHAIN_TIP_STALE`, `WIRE_*`); writes **zero** closure entries.
   - **`Close` (permanent):** Durably commits a closure entry to `FencedJournal` **before** returning the refusal (`SEAL_SPENT`, `LOG_COMPROMISED`, `SUBJECT_ENDED`, `CRED_REVOKED_FOR_CAUSE`, `CRED_ISSUER_CLOSED`).
2. **Asymmetry:** Validated seal spends close authority on first observation — including local mempool as a fail-closed local accelerator — while confirmed chain state establishes the shared consensus fact across independent observers. Adding keys/devices, appointing guardians, changing rosters, transferring names, and recovering identities strictly require confirmed blocks and governed delays.

## Consequences and Trade-offs

- **Benefits:** Sub-second local revocation without waiting for block mining, crash-safe idempotency (`UNCERTAIN`), and strict machine-testable separation between reversible and permanent refusals.
- **Costs / Accepted Limits:** A local mempool spend that later gets dropped or double-spent away still leaves a conservative local closure (by design: once an owner signed a revocation spend, the key/grant is treated as revoked).

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible core security invariant after `v1.0`.
