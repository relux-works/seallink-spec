# ADR-035: Bounded Stateless Walk Ceilings (`64 / 256 / 1024 / 4096 / 16384`, `max_total_0x14_steps = 16384`) Without On-Chain Compaction in v1.0

- **Status:** `Accepted (v1.0)` *(Cryptographic history compaction / ZK-rollups: `Deferred to v2 / SLIP`)*
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.11` (`predecessor_chain <= 16`) -> `draft.15` (`256` -> broke 64 KiB cap & hit `RecursionError`) -> `draft.16` (`64`, iterative walk, `max_total_0x14_steps = 16384`) -> `draft.17` (cumulative cross-hop budget, `max_spend_hops = 257`, `max_name_history_entries` on `LedgerBindingProfile`) -> `draft.18` (`D18-DEC-3` unlimited $O(1)$ stateful handover resume via `FencedJournal` `log-head`, bounding `64` / `16,384` strictly to cold stateless walks) -> `draft.19` (`D19-DEC-1A` `seq <= 4096` per-log `MUST` + `TrustedEpochAnchor` cold/fraud bootstrap + `root_log_id` $O(1)$ warm handover; `max_name_history_entries` default raised to `16384` as consensus profile parameter) -> `draft.20` (`D20-FIX-04` `O(N log N)` custody automaton, `recovery_seal` 257-hop `recovery_burned` alignment, `256`-transition `status_seal` cap, & non-retroactive `16384` prefix counting) -> `draft.21` (`D21-DEC-2` mandatory `TrustedEpochAnchor` enforcement & `1 MiB` [`1,048,576 B`] `seallink-log-fraud/1` cap; `D21-FIX-32` / `M-7`/`M-10`/`R20-4` strictly `> 16,384` name-history bound, 257-hop exhaustion vs. additional hop, & honest cold-verifiability horizon)
- **Normative Anchors:** [`SPEC-02 §1.2`](../spec/SPEC-02-ledger-and-names.md), [`SPEC-04 §3`](../spec/SPEC-04-origin-and-guardianship.md), [`SPEC-05 §6`](../spec/SPEC-05-contracts-and-credentials.md), [`schemas/log.schema.json`](../schemas/log.schema.json)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-017](ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Cold stateless verifiers must walk on-chain update histories, `status_seal`/roster/slot spines, and `0x14` log predecessor chains. In `draft.15`, raising `predecessor_chain` to `256` without recalibrating `seallink-log-fraud/1.max_bytes` (`65,536 B`) made portable fraud proofs fail `WIRE_SIZE` after ~32 handovers (`~450 KiB` at 256 hops!), recursive `_verify_0x14_utxo_chain` crashed with `RecursionError` at `seq >= 1001`, and resetting the step counter per handover hop (`D17-H11`) enabled `O(H * 4096)` CPU/RPC amplification!

## Decision Drivers

- Guarantee deterministic, bounded CPU/stack/RPC work for every cold stateless verification call — zero recursion, zero unbounded amplification.
- Ensure the maximum legal `predecessor_chain` comfortably fits inside `seallink-log-fraud/1.max_bytes` even with `2-of-3` multisig checkpoints and full SMT/RFC-9162 proofs.
- Avoid introducing complex cryptographic history-compaction proofs (SNARKs/recursive accumulators) into Core v1.0.

## Considered Alternatives (and Why Rejected)

- **Unbounded walks or `predecessor_chain <= 256` (`draft.15`):** Exceeded `65,536 B` by ~7x, broke `ColdNamecoinObserver.max_hint_txids = 256` around ~85 hops, and permitted `> 1,000,000` cold UTXO fetches per fraud proof.
- **Recursive UTXO chain traversal (`draft.11`–`draft.15`):** Crashed Python's call stack (`RecursionError`) around `seq ~ 1000`, well below the `4096` handover cadence!
- **Skipping predecessor UTXO walks on stateless verifiers:** Unsafe — a compromised `link.<role>` could forge a terminal checkpoint on an unrelated UTXO with an empty `denials_root` and hand over to wipe revocations (`S16:AUDIT-H04`).

## Decision

Lock **iterative traversal** with harmonized, explicit numeric ceilings:

1. **`0x14` handovers (`D18-DEC-3`, `D19-DEC-1A`, `D21-DEC-2`):** Every `0x14` log MUST enforce `seq <= 4096` before rolling over. `predecessor_chain <= 64` (and `predecessor_logs <= 64`) and the cumulative cross-hop budget `max_total_0x14_steps = 16,384` (never reset between hops, with shared-ancestry memoization in `verify_log_fraud`) apply strictly to a **cold stateless walk** from a verifier-pinned **`TrustedEpochAnchor` (TEA)** (enforced mandatorily whenever configured per `D21-DEC-2`, with zero silent fallback off-pin) or genesis (`seallink-log-fraud/1.max_bytes = 1,048,576` = `1 MiB`; `ColdNamecoinObserver.max_hint_txids = 1024`). **Stateful verifiers** holding a persisted `terminal == true` `JournalEntry(kind="log-head")` (carrying `checkpoints_peaks[]` + `cumulative_entries_count` + `root_log_id`, ~1–2 KiB per tracked log, `< 0.5 ms` per incremental step) authenticate successor handovers in $O(1)$ **without** counting persisted terminal heads against the `64`-hop ceiling, allowing long-lived logs to roll over indefinitely, while cold verifiers and fraud proofs bootstrap from a policy-pinned `TrustedEpochAnchor` after `> 64` handovers.
2. **Spines, custody automaton, & histories (`D20-FIX-04`, `M-7`, `M-10`):** `256` transitions (`<= 257` seals, matching `ColdNamecoinObserver.max_spend_hops = 257`) cap `status_seal`, `roster_seal`, `recovery_seal`, and guardian slots — distinguishing valid traversal up to the `257`-hop bound from an **additional hop exceeding `257` (`> 257` hop exhaustion)**, which cleanly marks `recovery_burned = true` on `recovery_seal` (preserving active `B_k`) and fails closed on `status_seal`/`roster_seal`/slot spines rather than hanging or diverging between observer and verifier. The multi-generation custody automaton executes in `O(N log N)` worst-case time; and `max_name_history_entries` is a consensus `LedgerBindingProfile` parameter with Namecoin v1 default **`16,384`** counted strictly along the non-retroactive prefix `confirmed_height <= at_height`, refusing `NAME_HISTORY_UNAVAILABLE` strictly when the confirmed count is **`> 16,384`** (giving decades of headroom for high-activity names without retroactively breaking historical evaluations).

## Consequences and Trade-offs

- **Benefits:** Zero stack overflows, bounded worst-case cold verification latency, **unlimited lifetime** for stateful `0x14` logs (`~2 MiB` RAM for 1,000 tracked logs), $O(1) / O(\log N)$ verification scaling even under `100 MB` L1 blocks, and guaranteed portability of fraud proofs within `1 MiB`.
- **Costs / Accepted Limits:** Fresh cold stateless verifiers on `0x14` logs older than `64` handovers or `16,384` cumulative cold steps cannot walk from genesis alone (pinning `expected_log_id` alone does NOT shorten the predecessor walk); long-horizon deployments MUST either bootstrap cold verifiers with a verifier-policy **`TrustedEpochAnchor` (TEA)** (enforced mandatorily per `D21-DEC-2`), operate as **warm stateful verifiers** persisting `JournalEntry(kind="log-head")`, or use **`eternal`** (`0x09`/`0x04`) anchors for century-scale zero-TEA archival objects. Ultra-high-write executors (>100 journal mutations/sec) scale via `journal_id` sharding until post-v1.0 journal compaction ([ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md)).

## Reconsideration / Evolution Path (`v2` / SLIP)

Cryptographic log/history compaction (e.g., recursive SNARK checkpoints) and witnessed `FencedJournal` compaction snapshots can further reduce cold-walk and restart footprints in v2 via Optional Module SLIPs.
