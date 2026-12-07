# ADR-002: Institutional Neutrality, Actor-Agnostic Core (`SL-ARCH-008`), and No Global Root of Trust

- **Status:** `Accepted (v1.0)`
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` -> formalized in `SPEC-00 §1.1, §2, §3.1` (`draft.3`–`draft.15`) -> clarified symmetric human/agent/institution rails (`draft.18`)
- **Normative Anchors:** [`SPEC-00 §1.1, §2, §3.1`](../spec/SPEC-00-architecture.md), `SL-ARCH-001`, `SL-ARCH-008`, `SL-ARCH-009`
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Real-world identity, credentials, contracts, and powers of attorney involve civil registries, universities, licensed notaries, courts, corporations, individuals, and autonomous software agents. A global protocol must interoperate with all of them without becoming a political gatekeeper, replacing courts, or discriminating by actor species.

## Decision Drivers

- Avoid the geopolitical and systemic fragility of X.509's globally trusted CA root store.
- Prevent protocol rules from asserting legal truth ("this person was truly born" or "this contract is fair"), which cryptography cannot prove.
- Support people, organizations, and autonomous agents with one unified set of primitives rather than parallel sub-protocols.

## Considered Alternatives (and Why Rejected)

- **Global CA / consortium root store (X.509 / eIDAS-only model):** Fails across jurisdictions and creates single points of coercive or operational compromise.
- **On-chain DAO courts or protocol-enforced legal arbitration:** Conflates token-voting or protocol consensus with legal jurisdiction and cannot bind real-world enforcement.
- **Separate wire protocols for humans vs. organizations vs. AI agents:** Doubles implementation complexity and bakes transient policy prejudices into frozen wire formats.
- **Self-declared entity types (`card.kind` as authority):** Allows trivial impersonation of persons or accredited institutions.

## Decision

SealLink enforces **strict institutional neutrality** and an **actor-agnostic Core** (`SL-ARCH-001`, `SL-ARCH-008`, `SL-ARCH-009`):

1. **Local trust roots only:** Civil registries, universities, notaries, and arbiters are ordinary named actors. Which issuers a verifier trusts is strictly local verifier configuration (`trusted_origin_issuer_pins`, `GatekeeperPolicy`, `allowed_notaries`) — never presenter-supplied and never baked into the protocol.
2. **Cryptographic facts, not legal truth:** SealLink proves *who* signed *what*, under *which* authority chain, and *when* it was anchored or revoked. Real-world consent and legal enforceability stay outside the wire protocol.
3. **Two orthogonal axes & symmetric cooperation rails:** Every actor sits independently on **Certified Class** (`person`, `agent`, `organization`, `unverified` — established solely by a verified `seallink-origin/1`, never `card.kind`) and **Legal Capacity** (`ward` vs. `autonomous`). Every Core primitive — sovereign names, grants (powers of attorney), contracts, guardianship quorums, credentials (diplomas/licenses), and notarizations — works symmetrically across person-to-person, person-to-agent, agent-to-agent, and organization workflows, providing open cryptographic and ledger rails that operate alongside existing institutions rather than attempting to replace them.

## Consequences and Trade-offs

- **Benefits:** Works equally for a national civil registry, a bank pinning corporate counterparties, a school issuing diplomas, or two pseudonymous peers pinning each other's keys directly; zero global trust monopoly.
- **Costs / Accepted Limits:** Verifiers and domain ecosystems must curate and distribute their own trust lists (e.g., government ministry pins, university consortium pins, or OS Gatekeeper notary rosters).

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible foundational invariant of SealLink. Trust-list distribution formats may be standardized as optional ecosystem profiles without changing Core neutrality.
