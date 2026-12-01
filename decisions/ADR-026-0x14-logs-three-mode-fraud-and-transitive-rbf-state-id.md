# ADR-026: `0x14` Transparency/Denial Logs: 3-Mode Fraud Proofs, `LOG_ENTRY_REVOKED`, Removal of Mode 1 & `denials_delta_root`, and Transitive RBF `checkpoint_state_id`

- **Status:** `Accepted (v1.0)` *(Offline Mode 1 `equivocation` & `denials_delta_root`: `Rejected / Removed`)*
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.11` (`0x14` notary/release) -> `draft.15` (`role="cred"`) -> `draft.16` (removed Mode 1 & `denials_delta_root`, added `LOG_ENTRY_REVOKED`) -> `draft.17` (`checkpoint_state_id` in `prev_checkpoint_id`/`C_i`, Mode 4 UTXO linkage, `D17-B05`–`B10`) -> `draft.18` (`D18-DEC-3` unlimited stateful handovers, persisted `checkpoints_peaks[]` + `cumulative_entries_count` in `log-head`, explicit cold-start vs. Mode 4 boundary, predecessor equivocation check on `is_head=False`)
- **Normative Anchors:** [`SPEC-05 §6`](../spec/SPEC-05-contracts-and-credentials.md), [`schemas/log.schema.json`](../schemas/log.schema.json), `SL-CONT-012`
- **Related ADRs:** [ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md), [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-023](ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md), [ADR-035](ADR-035-bounded-stateless-walk-ceilings-without-compaction.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

`0x14 LOG_CHECKPOINT` scales issuance and reversible revocation across `notary`, `release`, and `cred` logs via a UTXO-chained checkpoint spine (`batch_root`, Fixed-Depth-256 SMT `denials_root`, RFC 9162 `checkpoints_root`). Across `draft.13`–`draft.16`, audits exposed 7 interlocking defects: offline Mode 1 `equivocation` (`poc10`) let a single leaked/rotated hot key retroactively kill century-old diplomas; `denials_delta_root` was unverified dead weight; `CRED_REVOKED_FOR_CAUSE` conflated permanent closure with reversible SMT denials; a rogue operator could evade all fraud modes via an `"absent"` SMT slot (`S3:F-07`) or a Mode 4 wrong `prev_checkpoint_id` (`D17-B07`); and hashing `prev_checkpoint_id`/`C_i` from `object_id` (which included `prev_log_outpoint`) broke honest multi-depth RBF on grandchild `seq 3` (`D17-B09`)!

## Decision Drivers

- Preserve strict append-only, non-equivocating transparency and provable fraud closure (`LOG_COMPROMISED`) without false kills on honest RBF reorgs or routine key rotations (`[h_a, h_intro]` queued-record window).
- Eliminate every unverified field and every keyless or single-hot-key retroactive kill-switch.
- Separate reversible SMT denial (`LOG_ENTRY_REVOKED`) from permanent seal closure (`CRED_REVOKED_FOR_CAUSE`).

## Considered Alternatives (and Why Rejected)

- **Keeping offline Mode 1 `equivocation` (`draft.11`–`draft.15`):** Any compromised or rotated hot `link.<role>` key could sign two unanchored `seq = 1` checkpoints and permanently poison stateful verifiers' historical diplomas without holding `name_owner` or `log_seal` (`poc10`).
- **Keeping `denials_delta_root` with a 5th fraud mode:** Added complexity for zero security gain because `denials_root` (Fixed-Depth-256 SMT) already commits the complete revocation state at every checkpoint.
- **Computing `prev_checkpoint_id` and RFC 9162 leaves `C_i` from `content_addr` or full `object_id`:** Re-signing with new `aux_rand` or RBF-replacing `T_1` changed `prev_log_outpoint` in `T_2`, breaking `T_3` with false `LOG_COMPROMISED` (`D17-B09`); conversely, excluding `prev_checkpoint_id`/`checkpoints_root` from `checkpoint_state_id` weakened ancestor history binding (and a naive `reorg_same_state` checking only `denials_root` allowed `batch_root` substitution!).

## Decision

Finalize `0x14` logs around five clean invariants:

1. **Three verified roots only:** Delete `denials_delta_root`; every `seallink-log-checkpoint/1` commits strictly `batch_root`, `denials_root` (SMT-256), and `checkpoints_root` (RFC 9162).
2. **Inductive outpoint-free `checkpoint_state_id` (`Fork #1` Variant A):** Define `checkpoint_state_id(cp.payload) = SHA256(canonical_JCS(cp.payload minus "prev_log_outpoint"))` and compute BOTH `prev_checkpoint_id` and RFC 9162 leaves `C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || checkpoint_state_id_32B(cp_{i+1}.payload))` from it. Strict mathematical induction guarantees **arbitrary-depth RBF transitivity** while catching any `batch_root`/`denials_root`/ancestor tampering — including `O(log N)` detection of `seq > max_seq` reorg equivocation via `checkpoints_root`!
3. **Confirmed-only 3-mode `seallink-log-fraud/1` (`Q2`, `D17-B05`–`B08`):** Delete offline Mode 1 (uniqueness of `seq` is enforced on-chain by UTXO `next_log_vout` and locally by `FencedJournal` `log-head` binding exact `cp_txid`). Retain Modes 2 (`revocation_omission`, `<=` on `state_seq` + `rec_b` signature check), 3 (`illegal_reversion`, covering genesis/`absent` slots with strict `seq_b == seq_a + 1` adjacency + `[h_a, h_intro]` queued-rotation grace window), and 4 (`invalid_checkpoint_chain`, proving linkage via on-chain `vout == 1` spend and catching continuation after `terminal: true`), all authenticating the full UTXO chain back to `genesis_seal_outpoint`.
4. **Clear refusal codes (`Q7f`):** Permanent log fraud writes **`LOG_COMPROMISED`**; reversible SMT denial returns non-closing **`LOG_ENTRY_REVOKED`** (allowing `reinstatement` when `allow_reinstatement = true`); permanent seal spend keeps **`CRED_REVOKED_FOR_CAUSE`**.
5. **Exact historical coordinate (`B-05`), cold vs. incremental `checkpoints_root` boundary, & unlimited stateful handovers (`D18-DEC-3`):** `log_tracked` credentials verify subject & issuer historically at confirming `item_height = h_cp` (not `head_height` or live tip). On a cold start (`ex_head is None`, `seq >= 2`), `verify_log_checkpoint` authenticates the complete UTXO single-use-seal chain down to `genesis_seal_outpoint` plus head signature/policy, while internal `prev_checkpoint_id`/`checkpoints_root` integrity over undisclosed historical payloads is publicly policed by Mode 4 fraud proofs (avoiding gigabyte payload transfers on cold verification). Stateful verifiers persist **`checkpoints_peaks[]`** (`<= 53` hashes, `~384 B` at `seq = 4096`) and **`cumulative_entries_count`** inside `JournalEntry(kind="log-head")`, cryptographically verifying `append_rfc9162_leaf` at every `k -> k+1` step, checking `FencedJournal` equivocation on every authenticated predecessor checkpoint (even when `is_head=False`), and resuming terminal predecessor handovers in $O(1)$ **without** counting persisted heads against the cold `64`-hop walk bound.

## Consequences and Trade-offs

- **Benefits:** Closes all 7 historical `0x14` audit bugs cleanly; supports multi-depth RBF, routine key rotation, and reversible diploma/release denials with zero false closures.
- **Costs / Accepted Limits:** Offline double-signing that never gets anchored on-chain is no longer a portable fraud proof (acceptable because unanchored checkpoints cannot spend `next_log_vout` or enter the canonical chain).

## Reconsideration / Evolution Path (`v2` / SLIP)

The `0x14` checkpoint schema and `checkpoint_state_id` hash formula are frozen for v1.0.
