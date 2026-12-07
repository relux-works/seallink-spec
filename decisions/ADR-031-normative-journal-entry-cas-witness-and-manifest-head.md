# ADR-031: `seallink-journal-entry/1` as a Normative Wire Type, Chain-Bound `c(0)`, External CAS Witness (`OQ-003`), and Default `record_head = True` (`SL-IDEN-008`)

- **Status:** `Accepted (v1.0)` *(`OQ-003` external CAS witness wire protocol: `Open`)*
- **Chapter:** E. Grants, Delegation, Quotas, Journal & Services (`SPEC-06` / `SPEC-07`)
- **History:** `draft.7`–`draft.8` (Decision 3 `JournalEntry` + CAS witness) -> `draft.16` (`(network, genesis)` partitioning) -> `draft.17` (chain-bound `c(0)`, `D17-B11` replay preservation, `D17-H18` `record_head = True` + `removed_sets` across reorgs) -> `draft.18` (`D18-DEC-1` paired `seallink-journal-init/1` JCS + `seallink-journal-step/1` tags; monotonic `removed_sets` + post-auth `manifest-head` writes) -> `draft.19` (`D19-DEC-8A` attended `recovery` `boundary_height`/`boundary_header_time` + forced `unsettled_reservations` burn; `D19-DEC-8B` restart-idempotent `session-state` `request_id`/`nonce`/`opener_auth_seal`; `D19-DEC-1A` `log-head.root_log_id`) -> `draft.20` (`D20-FIX-06` immutable `(origin_id, outpoint)` `guardian_slot` closure; `D20-FIX-10` `ClosureSubject(subject_kind="log_seal")`, canonical `statement-head` with `signer_class`, omitted empty `manifest-head.sets`, `boundary` kind; `D20-FIX-24` `FencedJournal.from_dict` & `recovery_boundary_cleared` hardening) -> `draft.21` (`D21-FIX-32` / `L-18` `DOCS-03a/b` `ClosureSubject(subject_kind="log_seal")` and `statement-head` `scope_key`/`statement_id` schema sync)
- **Normative Anchors:** [`SPEC-06 §6`](../spec/SPEC-06-grants-and-delegation.md), [`SPEC-03 §3.2`](../spec/SPEC-03-identity-and-custody.md), [`schemas/invocation.schema.json`](../schemas/invocation.schema.json), `SL-GRNT-014`, `SL-IDEN-008`, [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md), [ADR-032](ADR-032-four-proof-service-migration-and-receipt-key-parity.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

An executor's local journal enforces quota limits, `single_use` finality, durable closures (`SEAL_SPENT`, `LOG_COMPROMISED`), manifest anti-rollback (`SL-IDEN-008`), and exclusive service cut-over (`source_journal_commitment`). Auditors asked two key questions: (1) should `seallink-journal-entry/1` be a normative wire type or an implementation-private appendix; and (2) should `resolve_manifest` write `manifest-head` automatically (`record_head = True`) on domain entrypoints or remain opt-in read-only?

## Decision Drivers

- Make `source_journal_commitment` verifiable across heterogeneous implementations (e.g., migrating from a Go executor to a Rust executor under `SPEC-07 §2`).
- Detect local disk/VM snapshot rollbacks that would otherwise silently reset spent quotas, nonces, and closures (`JOURNAL_LOST` / `JOURNAL_FENCED`).
- Ensure `SL-IDEN-008` (manifest and per-set anti-rollback + non-resurrection of removed sets) is armed by default in production rather than silently disabled.

## Considered Alternatives (and Why Rejected)

- **Moving `JournalEntry` to a non-normative appendix (`S13:L8`):** Breaks cross-implementation verification of `source_journal_commitment` during `service-migration` and eliminates deterministic journal-commitment conformance vectors across clean-room ports.
- **Unpartitioned `c(0)` or ad-hoc binary concatenation sharing one tag (`draft.15`–`draft.17`):** Early unpartitioned keys permitted cross-chain collisions (`S8:H9`), and manual byte concatenation under a shared `"seallink-journal/1"` tag caused a three-way formula drift across `SPEC-06`, `RUNNERS.md`, and `seallink_ref.py` in `draft.17`.
- **Keeping `record_head = False` on all 14 domain entrypoints (`D17-H18` Variant A — rejected by CAA-1):** Silently disarmed `SL-IDEN-008` in every production executor that passed `journal` to domain entrypoints without also wiring a separate sync daemon!

## Decision

1. **Normative `seallink-journal-entry/1` (`D19-DEC-8A`, `D19-DEC-8B`, `D20-FIX-06`, `D20-FIX-10`, `D20-FIX-24`):** Keep `JournalEntry` in `registry/object-types.json` with closed schema validation on every `append()`, `from_dict()`, and `replay_persisted_entries()`, serializing reservations/settlements as structured `JournalReservationLine` / `JournalSettlementLine` objects and supporting `boundary`, `recovery`, `closure`, `statement-head`, `manifest-head`, `log-head`, `session-state`, and `migration-applied` entry kinds. Attended start-anew `recovery` entries (`D19-DEC-8A`) require `boundary_height` and `boundary_header_time` (`> fenced_at + 7200s`), burn any pre-recovery `unsettled_reservations`, and prevent unauthorized `recovery_boundary_cleared` bypasses (`D20-FIX-24`); `closure` supports `ClosureSubject(subject_kind="log_seal")` and immutable `(origin_id, outpoint)` `guardian_slot` closures (surviving `0x0f` slot renumbering); `statement-head` enforces canonical `scope_key`/`statement_id`/`signer_class`; `manifest-head` omits empty `sets`; `session-state` (`D19-DEC-8B`) persists `request_id`, `nonce`, and immutable `opener_auth_seal` for restart-idempotent bearer session retries; and `log-head` carries `root_log_id` (`D19-DEC-1A`) for $O(1)$ warm handovers.
2. **Paired BIP-340 domain-separated commitments (`D18-DEC-1`) & CAS witness (`OQ-003`):** Compute the genesis commitment via canonical JCS (matching `seallink-log-id/1` and `seallink-artifact-id/1`, eliminating manual byte-order bugs) and separate chain steps under a distinct paired tag:
   - `c(0) = H_tag("seallink-journal-init/1", canonical_JCS({"genesis": genesis_hex, "journal_id": journal_id_hex, "network": network}))`
   - `c(n) = H_tag("seallink-journal-step/1", c(n-1)_32B || canonical_JCS(entry_n))`
   Preserve `chain_scope = (network, genesis)` across `replay`, partition all journal keys per `(network, genesis)`, stage locally before CAS `advance`, and require mandatory external CAS witness verification `(witness_pos, witness_commitment, write_token)` on restart (`JOURNAL_LOST` / `JOURNAL_FENCED`).
3. **Fail-safe post-auth `record_head = True` & monotonic `removed_sets` (`D17-H18`, `D18-B09`):** Whenever `journal is not None`, domain entrypoints authenticate the caller first (preventing unauthenticated journal advances on refused requests) and then automatically record confirmed `manifest-head` updates while keeping `removed_sets` high-water marks strictly monotonic across multi-branch reorgs (`SL-IDEN-008`).

## Consequences and Trade-offs

- **Benefits:** Byte-identical journal commitments across Python, Go, and Rust with zero domain overlap between genesis and steps; strong protection against VM snapshot rollback; automatic manifest anti-rollback in production.
- **Costs / Accepted Limits:** Production executors need an external CAS witness service outside the local backup domain (wire transport left operator-local under `OQ-003`). Because a single `journal_id` serializes mutations through one CAS register and replays from `c(0)` on restart, high-throughput services scale horizontally by sharding independent `journal_id` partitions (e.g., per account/tenant shard) and periodic journal epoch rollover.

## Reconsideration / Evolution Path (`v2` / SLIP)

An interoperable network protocol for the external CAS witness (`OQ-003`, e.g., HTTP CAS / Raft) and a witnessed `journal-snapshot` compaction entry (bounding restart replay latency for ultra-high-write executors doing hundreds/thousands of mutations per second) can be standardized via post-v1.0 SLIPs without altering v1.0 `seallink-journal-entry/1` records.
