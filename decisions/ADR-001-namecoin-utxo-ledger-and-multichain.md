# ADR-001: Namecoin L1 UTXO Ledger for v1 and Multi-Chain Isolation (`LedgerBindingProfile`)

- **Status:** `Accepted (v1.0)` *(Cross-chain bridges: `Deferred to v2 / SLIP`)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` (Namecoin v1) -> `draft.15` (`SPEC-02 §1.2` qualified networks) -> `draft.17` (fail-closed `LedgerBindingProfile`)
- **Normative Anchors:** [`SPEC-00 §Why SealLink`](../spec/SPEC-00-architecture.md#why-seallink), [`SPEC-02 §1.1–§1.2`](../spec/SPEC-02-ledger-and-names.md), `SL-LDGR-001`, [`OPEN-QUESTIONS.md §4`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-017](ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md), [ADR-027](ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

SealLink requires a globally verifiable, permissionless substrate providing exactly two primitives: **unique human-readable names** bound to cryptographic policies and **single-use spends (seals)** that make revocation observable even when an issuer is offline. At the same time, Core must not permanently hard-code a single blockchain's consensus quirks so the protocol can scale onto future Utreexo-enabled or post-quantum UTXO chains without redesigning off-chain envelopes.

## Decision Drivers

- Name ownership and update rules must be enforced by **miner consensus**, not an external off-chain indexer that verifiers must trust.
- Revocation must rely on minimal, deterministic UTXO state transitions without smart-contract VM attack surfaces.
- Verifiers mounting multiple independent chains must never experience cross-chain replay, clock-guard bypasses, or colliding journal outpoints.

## Considered Alternatives (and Why Rejected)

- **Bitcoin-only + off-chain name overlay:** Bitcoin L1 has no consensus-enforced name uniqueness; every verifier would have to trust an overlay parser or re-index the entire history of arbitrary `OP_RETURN` claims.
- **EVM / smart-contract chains (ENS, Solidity registries):** Introduces a Turing-complete VM attack surface, stateful account-tree bloat, expensive full-node validation, and complex gas/MEV semantics far beyond SealLink's two primitives.
- **DID / DNSSEC / Nostr-only identity:** DNSSEC centralizes trust in ICANN and root-zone custodians; Nostr relays offer no consensus anti-double-spend for single-use revocations or globally unique names.
- **Permissive multi-chain syntax without binding profiles (`draft.15`):** Accepting arbitrary `<chain-slug>:<net>` strings before registering a binding profile caused fail-open regressions where `"nmc:main"` bypassed `trusted_checkpoint`, `nBits` retargeting, and `regtest_deterministic` clock guards.
- **Native cross-chain bridge semantics:** Adds multi-chain finality assumptions and bridge-oracle risks unnecessary for single-ledger identity and grant verification.

## Decision

Adopt **Namecoin** (verified against **Namecoin Core `nc28.0`** as the reference node baseline) as **Namecoin Binding Profile v1** (`network ∈ {"main", "regtest"}`) — the only live ledger whose name ownership and updates are validated directly by miner consensus while secured by Bitcoin merge-mining (`CAuxPow`). Isolate Core semantics behind an abstract `ChainView` and a strict `(network, genesis)` `LedgerBindingProfile` registry (`SPEC-02 §1.2`):

1. Every signed object and `FencedJournal` chain-binding `c(0)` binds strictly to one `(network, genesis)` pair.
2. Qualified `<chain-slug>:<net>` identifiers are syntactically reserved in `common.schema.json#/$defs/Network`, but verifiers MUST fail closed with `CHAIN_MISMATCH` unless a registered `LedgerBindingProfile` is explicitly mounted for that `(network, genesis)`.
3. Chain-specific constants (`name_expiry_blocks`, `voluntary_rebind_max_delay_blocks`, `recency_window_blocks`, `max_name_history_entries`, `supports_namecoin_tier2_spv`, `is_regtest`) live on `LedgerBindingProfile` rather than hard-coded literal `"main"` / `"regtest"` branches.

## Consequences and Trade-offs

- **Benefits:** Consensus-validated names with Bitcoin merge-mining hashpower, deterministic UTXO state machine, compact Tier-1 full nodes (`-prune=1 + sidecar`), strong Tier-2 SPV via `CAuxPow`, and zero cross-chain state contamination.
- **Costs / Accepted Limits:** Binding Profile v1 inherits Namecoin's 520-byte `OP_NAME_UPDATE` value ceiling, 36,000-block mainnet renewal cadence (`D = 36,000`), absence of Taproot (`P2TR`), and lack of block-header UTXO commitments (preventing trustless Tier-2 UTXO verification for effect executors).

## Reconsideration / Evolution Path (`v2` / SLIP)

Additional chains (e.g., a future Utreexo-enabled Namecoin upgrade or a minimal post-quantum UTXO chain) are onboarded cleanly by publishing a new `LedgerBindingProfile` SLIP without altering Core wire schemas. Cross-chain bridges remain explicitly out of scope for v1.0.
