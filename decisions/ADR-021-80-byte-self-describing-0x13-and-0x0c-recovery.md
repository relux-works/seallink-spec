# ADR-021: 82-Byte Self-Describing `0x13` (`VOLUNTARY_REBIND`) and 42/74-Byte `0x0c` Recovery with Preimage-Free `0x10` Cancel & Burn Semantics

- **Status:** `Accepted (v1.0)`
- **Chapter:** C. Identity, Manifests & Guardianship (`SPEC-03` / `SPEC-04`)
- **History:** `draft.11` (`0x13`) -> `draft.14` (`D14-B09/B10` burn recovery) -> `draft.16` (`0x10` cancel of unknown `0x0c`) -> `draft.17` (80-byte self-describing `0x13`, deletion of `unknown_rebind_stalled`) -> `draft.18` (`D18-DEC-2` unified on-chain maturity table, on-chain `awaiting_activation` & `T_offer` spend, `Phase 2b`; `D18-DEC-7A` 0-guardian ward `0x10` veto preserved) -> `draft.19` (`D19-DEC-2A` widened to **82 B** with `b2_reg_vout_le32` 4B; 100% chain-only automaton removing `active_binding_invalid` + on-chain `T_offer` `h_offer < h_13` + post-maturity `B_2` rotation `D19-DEC-2B` + fail-closed `absent_txids` `D19-DEC-2C` + `0x0c` anti-bricking & removal of `state3_locked_tail` waiver `D19-DEC-2D`)
- **Normative Anchors:** [`SPEC-04 §6–§6.1`](../spec/SPEC-04-origin-and-guardianship.md), [`registry/opreturn-actions.json`](../registry/opreturn-actions.json), `SL-ORIG-013`, `SL-ORIG-017`
- **Related ADRs:** [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Autonomous identity owners need two distinct name-migration paths: unilateral **voluntary rebinding (`0x13`)** to move cleanly to a new name without arbiter involvement, and **dual-party delayed recovery (`0x0c`)** via `disposer + arbiter` when the owner loses keys. In `draft.11`–`draft.16`, because `0x13` committed only `cand_id(32B)`, withholding the off-chain `B_2` JSON triggered `unknown_rebind_stalled`, creating a severe consensus split-brain between verifiers who had `B_2` and those who did not (`D17-B01`).

## Decision Drivers

- Eliminate every consensus split-brain between verifiers observing the same blockchain with different off-chain preimage caches.
- Ensure a thief who steals hot `owner_policy P_1` cannot permanently brick emergency `0x0c` recovery by broadcasting a fake `0x13` without a preimage and waiting out `min_d`.
- Ensure a defective or hostile `0x0c` spent by a buggy arbiter cannot brick the honest owner's active binding `B_k`.

## Considered Alternatives (and Why Rejected)

- **Keeping 42B `0x13` and banning `0x0c` after `h_13 + min_d` (`D17-B01` Variant A — rejected by CAA-1):** Turned theft of hot `P_1` into a permanent origin kill-switch! An attacker with `P_1` could emit a random 32B `0x13`, wait 24 hours (`144` blocks), and lock out `0x0c` recovery forever.
- **Unconditional `0x0c` override of stalled `0x13` (Variant C):** Re-introduced split-brain — a verifier without `B_2` would accept `0x0c` while the legitimate owner vetoed it via `0x10` on `B_2`!
- **Refusing `ORIGIN_BINDING_INVALID` on malformed `0x0c` (instead of burn recovery):** Gave a hostile arbiter a unilateral kill-switch over the owner's live identity.
- **Unconditional `0x13` promotion even when `B_2` breaks on-chain during delay (`draft.17` prose vs. code):** Would permanently burn an autonomous owner's identity under `nr.mode = "none"` if `B_2` expired or rotated owner keys during `[h_13, h_13 + D]`.
- **Disabling ward `0x10` recovery veto when `active_guardians == 0` (`D18-DEC-7A`):** Fatal collusion bypass — because the same `disposer + arbiter` pair controls guardian slot halts (`0x0f`), disabling `0x10` at zero guardians would let a colluding `disposer + arbiter` vacate all slots and then hijack the ward's name via `0x0c` without veto!

## Decision

1. **82-byte self-describing `0x13 VOLUNTARY_REBIND` & 100% chain-only automaton (`registry/opreturn-actions.json`, `D18-DEC-2`, `D19-DEC-2A..2C`):** Pack `version(1B=0x01) || cand_id(32B) || b2_reg_txid(32B) || b2_reg_vout_le32(4B) || delay_blocks_le32(4B) || loc_type(1B=0x00)` = **74-byte payload** (`<= 75B` direct push `0x4a`, **82 script bytes `<= 83B`** Namecoin relay ceiling, supporting full 32-bit `vout > 65535`). Every verifier reads `B_2.registration` and `delay_blocks` directly from the ledger, requires `tx13` to spend an on-chain `T_offer` consent UTXO locked to `b2_reg`'s confirmed owner script confirmed strictly at `h_offer < h_13` (checked inside the on-chain inertness filter), requires `absent_txids` fail-closed non-existence attestation before treating an unseen `b2_reg_txid` as non-existent (`D19-DEC-2C`), returns uniform `RECOVERY_FORBIDDEN` across `[h_13, h_13 + D)`, and **completely eliminates both `unknown_rebind_stalled` and `active_binding_invalid`**:
   - At maturity `H == h_13 + D`, a **purely on-chain `B_2` invariant failure** (expiry, owner script rotation, or alien `link.origin`) deterministically aborts the rebind (`aborted_b2_invalid`) and **preserves `B_1` active** across all verifiers.
   - If the on-chain `B_2` invariant holds, all verifiers **unconditionally promote** `(active_id = cand_id, active_seq = k + 1, active_reg = b2_reg)` with **`awaiting_activation = True` derived strictly on-chain** (cleared only by confirmed `SIGHASH_ALL` Step-3 activation writing `link.origin = origin_id` at `h_act >= h_13 + D`, evaluated in explicit **Phase 2b** for same-height `h_act == h_13 + D`, and handling post-maturity `B_2` owner-key rotation deterministically per `D19-DEC-2B`). The active binding transition depends strictly on chain state, and the active `B_k` document is self-sufficient when presented (never invalidated retroactively by missing off-chain preimages of superseded historical bindings).
2. **42/74-byte `0x0c NAME_BINDING`, preserved `0x10` sovereignty, & anti-bricking (`D18-DEC-7A`, `D19-DEC-2D`):**
   - Unknown `0x0c` preimage enters a pending window where the live owner's confirmed `0x10` before deadline rescues cleanly (closing `S13:H4`), with `>= 2` continuation outputs failing closed (`D17-B03`).
   - Any malformed `0x0c` (Profile W failure, missing continuation, `FIRSTUPDATE > h_r`, invalid preimage — never poisoned by a trailing-whitespace duplicate of a valid preimage) **burns only `recovery_seal` (`recovery_burned = True`)** while keeping active binding `B_k` alive (`6a`). The legacy `state3_locked_tail` waiver is **removed** (`D19-DEC-2D`), eliminating all off-chain split-brain paths in State 3 recovery.
   - Owner-key `0x10` cancellation remains active even when a `ward` has `0` active guardians (protecting against `disposer + arbiter` collusion); a 0-guardian ward cannot authorize any action, and an agent with irrecoverably compromised `owner_policy` is closed cleanly via `status_seal` (`SUBJECT_ENDED`).

## Consequences and Trade-offs

- **Benefits:** Zero consensus split-brain (100% chain-only transition automaton), full 32-bit `vout` parity with Namecoin transactions, zero stolen-`P_1` recovery deadlock, zero `unknown_rebind_stalled` / `active_binding_invalid` / `state3_locked_tail` complexity, and full owner protection against defective arbiter spends.
- **Costs / Accepted Limits:** 82-byte `0x13` leaves no space for a 32-byte off-chain locator (`loc_type` is fixed at `0x00`), and `0x13` maximum delay on Namecoin is bounded by `35,000 < D = 36,000` (so `nr.delay_blocks > 35,000` disables `0x13` on Namecoin by construction, documented explicitly in `SPEC-04 §6.1`).

## Reconsideration / Evolution Path (`v2` / SLIP)

Frozen for `0x0c` and `0x13` in v1.0. Faster chains with larger expiry windows parameterize `voluntary_rebind_max_delay_blocks` via `LedgerBindingProfile`.
