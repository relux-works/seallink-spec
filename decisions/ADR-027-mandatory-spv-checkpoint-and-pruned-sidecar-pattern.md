# ADR-027: Mandatory Non-Regtest `trusted_checkpoint` (with `recent_11_times`) in Tier-2 SPV and `namecoind -prune=1 + sidecar` Pattern (`OQ-002`)

- **Status:** `Accepted (v1.0)` *(General Tier-2 UTXO verification for effect executors: `Deferred to v2 / SLIP`, tracked `open` under `OQ-002` in `OPEN-QUESTIONS.md`)*
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.11` (`PROFILE-artifact-v1`) -> `draft.14` (`D14-B08`) -> `draft.16` (`!parentBlock.IsAuxpow()`) -> `draft.17` (removed height-0 mainnet mode, mandatory `recent_11_times`, `expected_cursor`) -> `draft.18` (`D18-DEC-5` explicit non-authorizing Page-1 pre-registration header bridge + `registration_height` in `NameHistoryCursor`) -> `draft.19` (`D19-DEC-9A` Tier-2 cold rotation & legacy registrar `OP_NAME_NEW` parity; `max_tip_age_seconds = 5400s` default; local pruned-node offline OS verification model) -> `draft.20` (`D20-DEC-9` `LegacyFirstUpdateProof` + Tier-2 `SLNK` `owner_authored` parity + `4 MiB` page cap + `NameHistoryCursor` `name`/`registration`/`entries_seen`/`writer_verified` + regtest BIP94 timewarp alignment) -> `draft.21` (`D21-FIX-11` / `R20-4`/`R20-5`/`R20-8` clarified hex chars vs. bytes and Tier-2 profile transport bounds [`2,000,070` hex tx/coinbase, `coinbase_branch <= 1024`, `4 MiB` page ceiling] with mandatory Tier-1 full-node fallback vs. exact consensus `chain_branch <= 30`; `OQ-002` status alignment)
- **Normative Anchors:** [`profiles/PROFILE-artifact-v1.md §3`](../profiles/PROFILE-artifact-v1.md), [`SPEC-02 §1.1`](../spec/SPEC-02-ledger-and-names.md), `SL-ARTF-004`..`SL-ARTF-006`, [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-028](ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Light clients verifying software/content releases (`PROFILE-artifact-v1`) cannot run a full `-txindex=1` Namecoin node on every laptop or phone. However, early Tier-2 SPV prototypes suffered low-difficulty mainnet header forgery (mined in ~2 min on CPU or ~45 s on 1 ASIC when starting from `height == 0` without `minimum_chainwork`), missed `nc28.0`'s `!parentBlock.IsAuxpow()` check (`src/validation.cpp:1995-1998`), made `recent_11_times` optional (skipping MTP(11)), and left paginated `cursor_*` unbound across pages.

## Decision Drivers

- Match Namecoin Core `nc28.0` consensus (`CAuxPow::check`, `!parentBlock.IsAuxpow()`, `H - 2017` retarget, MTP(11), `+2h` future timestamp) with zero divergence (verified against `423/423` real mainnet retargets and `129/129` real mainnet AuxPoW blocks!).
- Make low-difficulty header forgery cryptographically infeasible on mainnet.
- Give Tier-1 server operators a low-disk deployment path without forcing multi-gigabyte raw block archives.

## Considered Alternatives (and Why Rejected)

- **Single-page mainnet genesis bootstrap (`trusted_checkpoint = None`, `headers[0].height == 0` under `minimum_chainwork`):** Mathematically impossible! With `headers.maxItems = 5000`, blocks `0..4999` accumulate only `~2^55.6` work vs. real Namecoin mainnet `~2^94` (`10^11x` shortfall), creating dead code or dangerous `minimum_chainwork = 1` workarounds (`D17-H23`).
- **Multi-page `provisional_sync_state` spanning 170+ SPV pages (`Fork #5` Variant B):** Adds an entire stateful header-sync wire protocol inside single-page artifact verification right before `rc1`.
- **Removing `!parentBlock.IsAuxpow()` (`D14-B04` mistake):** Upstream `namecoin-core nc28.0 src/validation.cpp:1995-1998` explicitly rejects parent blocks with bit `0x100` (`auxpow->getParentBlock().IsAuxpow()`), even though `src/auxpow.cpp` does not!
- **Using Tier-2 SPV for general effect executors (`SPEC-06`) today:** Because Namecoin block headers lack UTXO-set commitments, a single SPV provider can omit an unspent-to-spent seal spend (omission attack).

## Decision

1. **Mandatory `trusted_checkpoint` + `recent_11_times` on non-regtest (`PROFILE-artifact-v1 §3`):** On `main` (and all non-regtest profiles), `trusted_checkpoint` (with mandatory `recent_11_times` of exact length `min(height + 1, 11)`) and `current_time` are **strictly required** (`height == 0` without checkpoint is `regtest`-only). Checkpoints are fed from a background header syncer, pinned release checkpoint, or `k >= 2` / BIP-157 providers.
2. **`SegWitNameUpdateProof` & `LegacyFirstUpdateProof`, Page-1 pre-registration header bridge, `NameHistoryCursor`, profile transport bounds, & Tier-1/Tier-2 parity (`D17-B16`, `D18-DEC-5`, `D19-DEC-9A`, `D20-DEC-9`, `D21-FIX-11`):** When `expected_cursor is None`, a page containing `updates[]` MUST begin with `OP_NAME_FIRSTUPDATE` — supporting both SegWit (`SegWitNameUpdateProof`) and witnessless legacy registrar registrations (`LegacyFirstUpdateProof`, verifying legacy input `scriptSig` + `OP_NAME_NEW` prevout tx without rejecting witnessless txs!); an empty `updates: []` Page 1 is permitted **strictly when `has_more == True`** as a non-authorizing **pre-registration header bridge** returning ONLY `next_header_checkpoint` (never `next_cursor` or `final_owner_policy`, while empty terminal Page 1 refuses `TICKET_PROOF_INVALID`). Tier-2 `SLNK` transfers check exact `owner_authored` parity with Tier-1 (ignoring third-party `SLNK` frames on ownership transfer), enforce `nc28.0` regtest BIP94 timewarp rules and exact Namecoin consensus **`chain_branch <= 30`**, and bound Tier-2 JSON wire fields to **`2,000,070` hex characters** (`1,000,035` serialized bytes) for `tx_hex`/`prevout_tx_hex`/`coinbase_tx_hex`/`parent_coinbase_hex`, **`coinbase_branch <= 1024`**, and the **`4 MiB` (`4,194,304 B`)** `seallink-tier2-name-history/1` page ceiling — explicitly documented as **profile transport bounds with mandatory Tier-1 full-node fallback** (not consensus-exact caps, since valid Namecoin SegWit transactions/blocks or deeper parent coinbase trees can exceed Tier-2 JSON transport bounds!). `NameHistoryCursor` carries `name`, `registration`, `registration_height`, `entries_seen`, `writer_verified`, and `tip_value_validated` (so `0x0b` enforces `registration_height <= h_c <= update_height`, `max_name_history_entries` counts cumulatively across pages, and cold `owner_policy` rotations track identically to Tier-1, verified live on 2-node `nc28.0` Trace 07). Tip `NAME_EXPIRED` and `max_tip_age_seconds` (default `5400s`, `OQ-013`) are enforced unconditionally, and `verify_namecoin_auxpow` enforces `!parentBlock.IsAuxpow()` (`nc28.0 validation.cpp:1995-1998`).
3. **Compact Tier-1 & offline pruned-node operational pattern (`SPEC-02 §1.1`):** Tier-1 full-node verifiers run either `namecoind -txindex=1 -namehistory=1` OR compact `namecoind -prune=1` paired with a local SealLink sidecar indexer (which also enables offline verification on user OS clients against locally indexed SealLink seals/updates with an explicit freshness horizon warning when the local node is behind the live tip).

## Consequences and Trade-offs

- **Benefits:** Eliminates mainnet SPV header forgery, achieves 100% `nc28.0` consensus fidelity, closes pagination/expiry gaps, and keeps Tier-1 storage compact.
- **Costs / Accepted Limits:** Tier-2 SPV guarantees prefix authenticity and requires `k >= 2` diverse header/RPC providers for tail/head completeness; general effect executors still require Tier-1 (`OQ-002`).

## Reconsideration / Evolution Path (`v2` / SLIP)

General Tier-2 UTXO verification (`OQ-002`) unlocks automatically as an Optional Module SLIP if Namecoin adopts Utreexo / block-header UTXO commitments or under a future `LedgerBindingProfile`.
