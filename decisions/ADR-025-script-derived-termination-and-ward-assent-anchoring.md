# ADR-025: Script-Derived Contract Termination (`0x08`) and Strictly Anchored (`0x01`/`0x02`) Historical Ward Assent

- **Status:** `Accepted (v1.0)` *(Ward `assent_output` path: `Rejected / Removed`)*
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.1` (`SL-ARCH-004`) -> `draft.14` (`D14-H08`) -> `draft.16` (removed ECDSA slicing on arbiter) -> `draft.17` (`6b` removed ward `assent_output`, `6d` enforced `0x08` seal spend & Profile W) -> `draft.18` (`D18-DEC-7B` `ChainViewTx.block_time = BIP-113 MTP(11)` + `LedgerBindingProfile.block_time_lag_slack_seconds`; pubkey-disjoint arbiter & confirmed `c_seal` spend)
- **Normative Anchors:** [`SPEC-05 §2.1–§2.3`](../spec/SPEC-05-contracts-and-credentials.md), `SL-ARCH-004`, `SL-ARCH-006`, `SL-CONT-004`, `SL-CONT-005`
- **Related ADRs:** [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Two contract-layer weaknesses were exposed during `draft.15`–`draft.16` audits: (1) `verify_termination` (`0x08`) verified the `OP_RETURN` commitment without actually verifying that `spend_txid` spent `contract.seal` with Profile W along the matching `termination_branch`, and earlier sliced L1 ECDSA keys into BIP-340; and (2) historical ward contract assent (`D14-H08`) accepted an `assent_output` path that checked only whether *some* `assent_output` was spent by `0x07`, without binding that output to the ward's guardian keys!

## Decision Drivers

- Contract termination authority MUST derive strictly from the L1 `contract.seal.script_policy` (`SL-ARCH-004`), never from prose or an unspent/unrelated `0x08` transaction.
- Historical ward contract assent at `anchor_height` must cryptographically prove it existed at `<= anchor_height` (preventing post-emancipation or post-halt backdating) without violating `SL-ARCH-006` (ECDSA vs. BIP-340 separation).

## Considered Alternatives (and Why Rejected)

- **Keeping `0x08` as a detached document unrelated to `contract.seal` spend:** Allowed a party to present an `0x08` frame anchored in a dummy transaction while `contract.seal` remained unspent (or spent via a conflicting branch).
- **Enforcing N-of-N P2WSH `assent_output` with ward guardians' keys (`Fork 6b` Proposal — rejected by CAA-1):** Cryptographically impossible and violates `SL-ARCH-006`! A ward's guardian quorum is a nested `t-of-m` threshold over guardians whose own `link.grant` policies are `k_i-of-n_i` **BIP-340** keys — inexpressible as flat L1 ECDSA `P2WSH`!

## Decision

1. **Tight `0x08` termination verification (`6d`, `draft.18`):** When `spend_txid` is supplied to `verify_termination`, the verifier MUST verify that `contract.seal` exists on the active chain matching `compile_script_policy`, is confirmed spent by `spend_txid` under Witness Profile W along the exact witness branch matching `termination_branch` (`arbiter` vs. `both`/`unilateral`), and is signed off-chain by an explicit BIP-340 `arbiter_signing_policy` / `moderation.moderator_key` whose public-key set is strictly disjoint from all party keys (never sliced from L1 ECDSA). When `spend_txid is None`, verification is explicitly documented as a pre-broadcast detached document check.
2. **Strict `0x01`/`0x02` anchoring for historical ward assent (`6b`) & chain-abstracted `MTP(11)` freshness (`D18-DEC-7B`):** Path `(a)` (`contract.assent_output`) is **removed** for wards. Every historical ward contract assent at `anchor_height` MUST be anchored on-chain via confirmed `0x01` (or `0x02` batch Merkle proof) committing `content_addr(assent_env)` at `h_assent <= anchor_height`. Across Core, `ChainViewTx.block_time` is locked to **BIP-113 `MTP(11)`** (preventing single-block miner timestamp manipulation), and historical `seallink-assent/1` freshness enforces `issued_at <= anchor_block_time + profile.block_time_lag_slack_seconds` and `anchor_block_time < expires_at` — where `block_time_lag_slack_seconds` (`7200` s on Namecoin Binding Profile v1 `main`/`regtest`) is parameterized on `LedgerBindingProfile` so freshly signed contracts anchored within ~1 hour never falsely fail against `MTP(11)` while keeping Core chain-agnostic.

## Consequences and Trade-offs

- **Benefits:** Airtight L1↔L2 termination binding, zero ECDSA/BIP-340 mixing, and 100% compatibility with arbitrary `t-of-m` nested guardian quorums for ward contracts.
- **Costs / Accepted Limits:** Wards entering historical contracts require anchoring `content_addr(assent_env)` via `0x01` (or a cheap shared `0x02` Merkle batch) at or before `anchor_height`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible for v1.0 contracts.
