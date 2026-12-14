# ADR-025: Script-Derived Contract Termination (`0x08`) and Strictly Anchored (`0x01`/`0x02`) Historical Contract Assent

- **Status:** `Accepted (v1.0)` *(Ward `assent_output` path: `Rejected / Removed`)*
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.1` (`SL-ARCH-004`) -> `draft.14` (`D14-H08`) -> `draft.16` (removed ECDSA slicing on arbiter) -> `draft.17` (`6b` removed ward `assent_output`, `6d` enforced `0x08` seal spend & Profile W) -> `draft.18` (`D18-DEC-7B` `ChainViewTx.block_time = BIP-113 MTP(11)` + `LedgerBindingProfile.block_time_lag_slack_seconds`; pubkey-disjoint arbiter & confirmed `c_seal` spend) -> `draft.20` (`D20-DEC-6` symmetric confirmed `0x01`/`0x02` anchoring for **all** parties on BOTH `0x07`-anchored AND grant-anchored contracts, deletion of dead `assent_output` field, & `window_only` `issuance_txid` ban; honest `MTP(11)` wording) -> `draft.21` (`D21-FIX-32` / `H-7`/`L-18` `D20-DEC-6` full anchored-contract scope & citation sync) -> `draft.22` (`D22-FIX-12` arbiter vs. party-branch `0x08` off-chain signer matrix)
- **Normative Anchors:** [`SPEC-05 §2.1–§2.3`](../spec/SPEC-05-contracts-and-credentials.md), `SL-ARCH-004`, `SL-ARCH-006`, `SL-CONT-004`, `SL-CONT-005`
- **Related ADRs:** [ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Two contract-layer weaknesses were exposed during `draft.15`–`draft.16` audits: (1) `verify_termination` (`0x08`) verified the `OP_RETURN` commitment without actually verifying that `spend_txid` spent `contract.seal` with Profile W along the matching `termination_branch`, and earlier sliced L1 ECDSA keys into BIP-340; and (2) historical ward contract assent (`D14-H08`) accepted an `assent_output` path that checked only whether *some* `assent_output` was spent by `0x07`, without binding that output to the ward's guardian keys!

## Decision Drivers

- Contract termination authority MUST derive strictly from the L1 `contract.seal.script_policy` (`SL-ARCH-004`), never from prose or an unspent/unrelated `0x08` transaction.
- Historical ward contract assent at `anchor_height` must cryptographically prove it existed at `<= anchor_height` (preventing post-emancipation or post-halt backdating) without violating `SL-ARCH-006` (ECDSA vs. BIP-340 separation).

## Considered Alternatives (and Why Rejected)

- **Keeping `0x08` as a detached document unrelated to `contract.seal` spend:** Allowed a party to present an `0x08` frame anchored in a dummy transaction while `contract.seal` remained unspent (or spent via a conflicting branch).
- **Enforcing N-of-N P2WSH `assent_output` with ward guardians' keys (`Fork 6b` Proposal — rejected by CAA-1):** Cryptographically impossible and violates `SL-ARCH-006`! A ward's guardian quorum is a nested `t-of-m` threshold over guardians whose own `link.grant` policies are `k_i-of-n_i` **BIP-340** keys — inexpressible as flat L1 ECDSA `P2WSH`!

## Decision

1. **Tight `0x08` termination verification & live-key / neutral-actor disjointness (`6d`, `draft.18`, `D24-FIX-11`, `D25-FIX-09`):** When `spend_txid` is supplied to `verify_termination`, the verifier MUST verify that `contract.seal` exists on the active chain matching `compile_script_policy`, is confirmed spent by `spend_txid` under Witness Profile W along the exact witness branch matching `termination_branch` (`arbiter` vs. `both`/`unilateral`), and is signed off-chain strictly under an explicit BIP-340 `arbiter_signing_policy` (the moderator key is eligible only in its absence) whose public-key set is strictly disjoint from ALL party keys, active/historical ward-guardian `link.grant` keys, and emancipated-ward keys — **including dormant `{"p": H}` `link.grant` pins** (checking the committed preimage in the manifest or party signing policy at formation and at every authenticated assent height; never sliced from L1 ECDSA, `H08`) — when `termination_branch == "arbiter"`, or under the authorizing party's `signing_policy` / `link.grant` at spend confirmation & `effective_binding` (or ward `guardian_approvals[]`) for party branches (`issuer_only`, `either_party`, `both_together`). When `spend_txid is None`, verification is explicitly documented as a pre-broadcast detached document check.
2. **Symmetric `0x01`/`0x02` anchoring for all historical contract assents (`6b`, `D20-DEC-6`) & chain-abstracted `MTP(11)` freshness (`D18-DEC-7B`):** The legacy `contract.assent_output` field is **removed** entirely from `schemas/contract.schema.json`. Whenever a contract is anchored on-chain at `anchor_height` — **whether `0x07`-anchored OR grant-anchored** via a sealed contract-bound grant's verified `0x01`/`0x02` anchor (matching `SPEC-05 §2.2`, while forbidding `issuance_txid` on `window_only` grants under `D20-DEC-6`, and preserving zero-tx live unanchored mode when `anchor_height` is absent) — **every** party's historical `seallink-assent/1` (both ward and autonomous actors) MUST be anchored on-chain via confirmed `0x01` (or `0x02` batch Merkle proof) committing `content_addr(assent_env)` at `h_assent <= anchor_height`, eliminating post-compromise or post-key-rotation backdating symmetrically across all signers. Across Core, `ChainViewTx.block_time` is locked to **BIP-113 `MTP(11)`** (preventing single-block miner timestamp manipulation), and historical `seallink-assent/1` freshness enforces `issued_at <= anchor_block_time + profile.block_time_lag_slack_seconds` and `anchor_block_time < expires_at` — where `block_time_lag_slack_seconds` (`7200` s on Namecoin Binding Profile v1 `main`/`regtest`) is parameterized on `LedgerBindingProfile` to tolerate normal ~1 hour `MTP(11)` lag relative to wall-clock signing while keeping Core chain-agnostic.

## Consequences and Trade-offs

- **Benefits:** Airtight L1↔L2 termination binding, zero ECDSA/BIP-340 mixing, and 100% compatibility with arbitrary `t-of-m` nested guardian quorums for ward contracts.
- **Costs / Accepted Limits:** Wards entering historical contracts require anchoring `content_addr(assent_env)` via `0x01` (or a cheap shared `0x02` Merkle batch) at or before `anchor_height`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Irreversible for v1.0 contracts.
