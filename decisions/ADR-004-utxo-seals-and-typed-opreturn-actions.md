# ADR-004: Single-Use UTXO Seals and Dedicated 1-Byte `OP_RETURN` Action Codes (`0x01`–`0x14`)

- **Status:** `Accepted (v1.0)` *(Collapsing into `RevocationRef` / single `SEAL_SPEND_EVIDENCE`: `Rejected — Hold the Line`)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` (`0x01`–`0x11`) -> `draft.2` (`0x12`) -> `draft.11` (`0x13`, `0x14`) -> reaffirmed `draft.15`–`draft.17` -> `draft.20` (`D20-DEC-8` 78-byte self-describing `0x0c` binding `B_k.registration`; `82 B` `0x13`) -> `draft.21` (`D21-FIX-32` / `R20-4` root-only opt-in `window_only` exception cross-reference) -> `draft.22` (`D22-FIX-12` `actions.json` `require_seal == false` alignment)
- **Normative Anchors:** [`SPEC-02 §5–§6`](../spec/SPEC-02-ledger-and-names.md), [`SPEC-06 §1.4`](../spec/SPEC-06-grants-and-delegation.md), [`registry/opreturn-actions.json`](../registry/opreturn-actions.json), `SL-LDGR-010`, `SL-LDGR-012`
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md), [ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

External audits during `draft.15` proposed two structural consolidations: (1) replacing explicit per-object revocation fields with one abstract union `RevocationRef = seal | log` across all revocable types, and (2) replacing the 19 typed `SLNK` `OP_RETURN` action bytes (`0x01`–`0x14`) with a single generic `SEAL_SPEND_EVIDENCE` opcode.

## Decision Drivers

- Cold read-only observers (`ColdNamecoinObserver`) and lightweight indexers must classify on-chain events (`0x0b` compromise, `0x0c` binding, `0x10` cancel, `0x13` rebind, `0x14` log checkpoint) directly from raw transactions without fetching arbitrary off-chain JSON.
- Instant mempool-speed revocation (UTXO seals for grants, contracts, devices, origin spines, guardian slots) has fundamentally different security, latency, and closure semantics from batched, potentially reversible transparency logs (`0x14`).

## Considered Alternatives (and Why Rejected)

- **Universal `RevocationRef = seal | log` on every object:** Would permit `log`-based revocation for active grants or contracts (destroying instant mempool-speed `SL-ARCH-003` termination and exposing executors to log-checkpoint latency/equivocation) or force unnecessary UTXO churn for million-scale diploma/release catalogs.
- **Single generic `SEAL_SPEND_EVIDENCE` `OP_RETURN` action:** Strips semantic discrimination from the ledger layer; cold observers and `0x0c`/`0x10`/`0x13` state machines could no longer distinguish a cancellation from an issuance or compromise break without downloading off-chain preimages, creating DoS and censorship surfaces.
- **Unframed raw `OP_RETURN` hashes:** Risks colliding with unrelated Namecoin protocols (mitigated by 4-byte `SLNK` `534c4e4b` prefix and reserved sibling `SLSC` `534c5343`).

## Decision

Retain **explicit domain-appropriate revocation primitives** and **dedicated 1-byte `SLNK` `OP_RETURN` action codes (`0x01`–`0x14`, `0x06` reserved)**:

1. Real-time authority objects (grants, contracts, `sets.{auth,devices,members}` entries, origin `status_seal`/`roster_seal`/`recovery_seal`, guardian slots) bind to single-use UTXO **seals**. *(Narrow exception per `SPEC-06 §1.4`, [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md): **root-only, opt-in `revocation.mode = "window_only"` grants** — strictly non-delegatable, non-child, `not_after_height - not_before_height <= 12` blocks, forbidding `issuance_txid`, refused by default with `GRANT_SEAL_REQUIRED` unless BOTH local executor policy explicitly opts in AND the action's `registry/actions.json` entry has `require_seal == false` (`require_seal == true` always overrides executor opt-in), and still terminated immediately upon issuer `link.grant` rotation/removal `NAME_ROLE_CHANGED`.)*
2. High-volume attestations (`cred`, `notary`, `release`) additionally support `0x14 LOG_CHECKPOINT` transparency/denial logs with Fixed-Depth-256 SMTs.
3. Every on-chain commitment uses the uniform `OP_RETURN PUSH5("SLNK" || action_byte) PUSH_N(payload)` envelope (`<= 83` script bytes relay limit — including the `78 B` self-describing `0x0c` binding frame and `82 B` self-describing `0x13` voluntary-rebind frame) with explicit action codes registered in `registry/opreturn-actions.json`.

## Consequences and Trade-offs

- **Benefits:** Instant O(1) on-chain classification by cold observers, zero off-chain preimage dependency for event routing, clean separation of mempool-instant seals vs. batched transparency logs.
- **Costs / Accepted Limits:** 19 active opcodes to maintain in `registry/opreturn-actions.json`, and wallets managing seals must implement strict UTXO coin-control to avoid accidentally spending active seals as fee inputs.

## Reconsideration / Evolution Path (`v2` / SLIP)

Existing action bytes `0x01`–`0x14` are frozen in v1.0. New actions are assigned strictly inside `0x15`–`0x1f` (forward-only critical) or `0x20`–`0x2f` (advisory) via SLIP ([ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md)).
