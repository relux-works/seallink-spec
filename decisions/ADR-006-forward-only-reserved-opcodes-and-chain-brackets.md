# ADR-006: Forward-Only Critical Reserved Opcodes (`0x15`–`0x1f`), Advisory Range (`0x20`–`0x2f`), and Strict Chain Observation Brackets

- **Status:** `Accepted (v1.0)`
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.6` (observation brackets) -> `draft.10` (`0x15`–`0x2f` split) -> `draft.16` (removal of retroactive `0x1b`–`0x1f`) -> `draft.17` (`blocks[block_hash] == confirmed_height`) -> `draft.19` (`D19-DEC-2C` fail-closed `ChainView.absent_txids` non-existence attestation) -> `draft.20` (`D20-DEC-5` observed `unsupported_script` with `history_truncated = false`, `D20-FIX-02` `is_txid_known_absent` requires `txindex == true`, `D20-FIX-08` immediate `cur_fwd_hs` refresh on `B_1 -> B_2` promotion, `D20-FIX-18` unconditional `rebracket_tip.now >= clock_watermark`) -> `draft.22` (`D22-FIX-12` explicit `owner_authored` (`SIGHASH_ALL`) precondition on `0x15`–`0x1f`)
- **Normative Anchors:** [`SPEC-02 §2.2, §4, §5.2`](../spec/SPEC-02-ledger-and-names.md), [`registry/opreturn-actions.json`](../registry/opreturn-actions.json), `SL-LDGR-008`, `SL-LDGR-015`
- **Related ADRs:** [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-023](ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md), [ADR-036](ADR-036-canonical-device-key-specs-and-local-time-constants.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Two subtle Ledger-layer threats surfaced across `draft.10`–`draft.16`: (1) how v1.0 verifiers should react when encountering future `SLNK` opcodes without either missing critical future revocations or allowing a malicious/post-quantum name owner to destroy already-anchored historical records; and (2) ensuring that `ChainView` snapshots faithfully bind every confirmed transaction to the active chain without stale-tip or split-bracket inconsistencies.

## Decision Drivers

- Future soft-fork extensions (e.g., reversible adult capacity SLIP) must fail closed on un-upgraded v1.0 verifiers for *new* actions at or after `h_frame`.
- Historical eternal diplomas and contracts anchored strictly *before* `h_frame` must remain indestructible by a future 9-byte unknown frame.
- Every confirmed transaction in `ChainView` must cryptographically belong to the observed active chain (`blocks[block_hash] == confirmed_height`), verified inside a consistent opening/closing observation bracket.

## Considered Alternatives (and Why Rejected)

- **Retroactive critical range `0x1b`–`0x1f` (`draft.10`–`draft.15`):** A current (or future post-quantum) key owner could emit a single 9-byte `6a05534c4e4b1b0100` frame and retroactively kill every historical diploma ever issued by that name (`S13:H3`).
- **Ignoring all unknown opcodes (`0x15`–`0x2f`):** Un-upgraded v1.0 verifiers would silently return `ADMIT` after a future critical revocation opcode was mined.
- **Unchecked `confirmed_height` without `blocks[block_hash]` cross-check (`draft.1`–`draft.16`):** Allowed inconsistent or orphaned transactions in `ChainView` (`D17-B14`, independently caught by 4 strict clean-room Go/Rust ports).

## Decision

1. **Opcode reservation split (`registry/opreturn-actions.json`, `D20-FIX-08`, `D22-FIX-12`):** Collapse `0x1b`–`0x1f` into a single strictly **`critical_forward_only`** range **`0x15`–`0x1f`**: any **owner-authored (`SIGHASH_ALL`)** unknown opcode in `0x15`–`0x1f` confirmed at `h_frame` fails closed (**`ORIGIN_STATUS_INCOMPLETE`**; non-owner-authored or non-`SIGHASH_ALL` frames are completely inert) for live operations and anchors at `h_anchor >= h_frame` (refreshing active-lineage `0x15`–`0x1f` height sets immediately upon Phase-2 `B_1 -> B_2` binding promotion), while preserving historical proofs anchored strictly at `h_anchor < h_frame` (whereas reserved `0x06` or unknown opcodes outside `0x15`–`0x2f` refuse `CHAIN_FRAME_INVALID`). Range **`0x20`–`0x2f`** remains **`advisory_ignorable`**.
2. **Observation brackets, active-block binding, `absent_txids`, & observed `unsupported_script` (`SPEC-02 §2.2, §4`, `SL-LDGR-015`, `D19-DEC-2C`, `D20-DEC-5`, `D20-FIX-02`, `D20-FIX-18`):** Require `blocks[tx.block_hash] == tx.confirmed_height` for every confirmed transaction, enforce dual tip-age (`max(now - tip_header_time, now - tip_first_sight)`), monotonic `clock_watermark` (enforcing `rebracket_tip["now"] >= clock_watermark` and `>= chain.now` unconditionally), comparison-node `LAG`, an opening/closing observation bracket (`require_observation_bracket = True`) with unified `decision_now` in `pre_effect_recheck`, explicit `ChainView.absent_txids` non-existence attestation requiring `txindex == true` (so missing `0x0c`/`0x13` target `b2_reg_txid` lookups fail closed `ORIGIN_STATUS_INCOMPLETE` unless explicitly proven absent on-chain), and strict separation between observed hostile updates (`owner_policy = {"kind": "unsupported_script"}` with `history_truncated = false`) and genuine RPC truncation (`history_truncated = true`).

## Consequences and Trade-offs

- **Benefits:** Protects historical proofs from 9-byte retroactive destruction while maintaining fail-closed forward extensibility; eliminates stale/orphaned `ChainView` split-brain across all clean-room ports.
- **Costs / Accepted Limits:** Future retroactive opcodes cannot be added inside `SLNK` v1 (by design — policy-scoped retroactive compromise is handled strictly by `0x0b` per [ADR-023](ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md)).

## Reconsideration / Evolution Path (`v2` / SLIP)

New critical forward-only opcodes are allocated in `0x15`–`0x1f` and non-critical metadata opcodes in `0x20`–`0x2f` via SLIP. The forward-only rule is permanent for v1.0.
