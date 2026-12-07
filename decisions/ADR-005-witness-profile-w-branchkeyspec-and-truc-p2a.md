# ADR-005: Witness Profile W (`SegWit v0` + `SIGHASH_ALL`), `BranchKeySpec` (`OQ-007`), and TRUC v3 / `P2A` CPFP (`OQ-006`)

- **Status:** `Accepted (v1.0)` *(`OQ-006` mainnet propagation: `Open`; `OQ-007` MPC: `Open non-blocking`)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.2` (P2A regtest) -> `draft.7` (`BranchKeySpec` P2WSH `2..5`) -> `draft.16` (BIP-66 DER parser) -> `draft.17` (unified Profile W + `wit[-1]` prevout binding across all inputs) -> `draft.18` (`D18-DEC-4` strict witness allowlist, fail-closed `ph_i < a_h` funding height check, 100% Profile-W positive fixtures, real `240`-sat live P2A regtest) -> `draft.19` (`D19-FIX-05` canonical P2WSH `witnessScript` template parser, `D19-DEC-7D` `either_of_2` `2-of-2` exclusion, `D19-DEC-5` strict `0x02` `ph_i < a_h`, `D19-DEC-7C` `Grant.revocation.construction = "W"` only) -> `draft.20` (`D20-DEC-4` consensus `CastToBool` `OP_IF` selectors & template signature-position `sighash_bytes`, `D20-FIX-34` `ph_t < h_T` seal funding height check, `D20-DEC-9` Step 9b.6 `either_of_2(2-of-2)` alignment) -> `draft.21` (`D21-FIX-32` / `L-18` `DOCS-03e` `p2a-regtest` vs. `traces-regtest` Trace 03 attribution) -> `draft.22` (`D22-FIX-12` all 5 canonical P2WSH branch templates enumerated) -> `draft.24` (`D24-FIX-16`/`D24-FIX-17` Tier-1 structural coherence vs. Tier-2/regtest ECDSA mineability scope)
- **Normative Anchors:** [`SPEC-02 §3, §5, §6.3`](../spec/SPEC-02-ledger-and-names.md), `SL-LDGR-004`, `SL-LDGR-007`, `SL-LDGR-013`
- **Informative / Evidence Refs:** [`conformance/p2a-regtest/`](../conformance/p2a-regtest/), [`conformance/traces-regtest/`](../conformance/traces-regtest/)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

On a UTXO chain, unauthenticated or malleable witnesses allow third parties to rewrite `OP_RETURN` payloads (`SIGHASH_NONE`/`ANYONECANPAY`) or forge name-update authorship (`SL-LDGR-007`). Simultaneously, emergency revocation spends must defeat transaction pinning without forcing institutional custody (disposers, arbiters, challengers) into single-key hot wallets or experimental MPC.

## Decision Drivers

- Guarantee non-malleable `OP_RETURN` and `OP_NAME_UPDATE` commitment binding across every input of a protocol transaction.
- Support native institutional `m-of-n` custody on branch scripts without exceeding P2WSH script-size or consensus limits.
- Ensure compatibility with actual Namecoin Core `nc28.0` consensus and relay rules (no Taproot, `nVersion = 0x7100` non-TRUC name transactions, `240`-sat `P2A` dust floor, `minrelaytxfee = 0.001 NMC/1000 vB`).

## Considered Alternatives (and Why Rejected)

- **Legacy P2PKH / P2SH or Taproot (`P2TR`):** Legacy inputs suffer txid malleability; Taproot is **not activated** on Namecoin, meaning witness v1 outputs (`OP_1 <32B>`) are anyone-can-spend by miners!
- **Lax Profile W checking (`startswith("30")` on single outpoint only, `draft.15`–`draft.16`):** Allowed empty witnesses or a second `SIGHASH_NONE|ANYONECANPAY` input to malleate `0x0c`/`0x13` transactions, and failed to verify that `wit[-1]` matched the spent `prevout.script_pubkey_hex` (`SPEC-GAP-CORE-10`).
- **Mandatory threshold-ECDSA MPC for institutional roles (`OQ-007`):** High cryptographic and operational barrier for courts/registries compared to standard offline PSBT `P2WSH` multisig.
- **TRUC v3 on Namecoin `OP_NAME_UPDATE` transactions:** Rejected by `nc28.0` consensus (`nVersion = 0x7100` conflicts with `nVersion = 3`).

## Decision

Standardize three coupled Layer-1 transaction invariants:

1. **Unified Witness Profile W (`D18-DEC-4`, `D19-FIX-05`, `D19-DEC-5`, `D19-DEC-7C`, `D20-DEC-4`, `D20-FIX-34`):** Every input of **every** seal-creation and anchoring transaction (`0x01`, `0x02`, `0x04`, `0x05`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x0c`, `0x0d`, `0x0e`, `0x0f`, `0x11`, `0x12`, `0x13`, `0x14`) — and the **spent previous name input** of `OP_NAME_UPDATE` authorship (`SL-LDGR-007`, whereas fee inputs on `0x0b`/`0x10` updates are NOT subject to Profile W!) — MUST have `len(inputs) >= 1`, empty `scriptSig` (native SegWit v0 `P2WPKH`/`P2WSH`), cryptographic witness-to-prevout binding (`HASH160(wit[-1]) == spk[2:22]` for P2WPKH, `SHA256(wit[-1]) == spk[2:34]` for P2WSH), **canonical P2WSH `witnessScript` template parsing** (verifying `wit[-1]` matches a legal SealLink single-key, `m-of-n` multisig, or one of the 5 canonical branch templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending`) with exact `len(sigs) == m`, empty `""` `NULLDUMMY`, and consensus **`CastToBool`** evaluation of every `OP_IF` branch selector — since `MINIMALIF` is relay-only policy, NOT SegWit v0 consensus, `sighash_bytes` are extracted exclusively from the actual signature stack positions of the parsed template, never scanning a branch selector as a DER signature!), strict BIP-66 DER signatures ending with `0x01` `SIGHASH_ALL`, and fail-closed verified confirmation height `< h_T` on seal-creation funding inputs (`D20-FIX-34`) and `< anchor_height` on all non-linkage anchor funding inputs (enforced strictly on `0x02` too). `Grant.revocation.construction` is strictly frozen to `"W"` (enforced at runtime even without JSON Schema per `D20-FIX-39`). All positive synthetic Tier-1 conformance snapshots pass global structural UTXO/script/ordering/Profile-W coherence with indexed zero-value `outputs[]` and zero test shortcuts (using deterministic placeholder non-mined DER witness bytes for Tier-1 offline portability, while full consensus secp256k1 ECDSA mineability is proved in Tier-2 SPV fixtures and live two-node `nc28.0` regtest).
2. **`BranchKeySpec` (`OQ-007` resolved for branch roles, `D19-DEC-7D`, `D20-DEC-9`):** Institutional branch participants (`disposer_pk`, `arbiter_pk`, `challenger_pk`, `arbiter_or_both.arbiter`) accept either a single compressed secp256k1 key or compact native `P2WSH` `m-of-n` (`2 <= n <= 5`, strictly sorted keys) via offline PSBT. To prevent canonical script collisions between `either_of_2` and `arbiter_or_both`, `either_of_2` forbids `2-of-2` multisig in branch `a` (permitted syntactically in `common.schema.json` and rejected deterministically at Step 9b.6 as `CHAIN_SCRIPT_UNSUPPORTED`).
3. **TRUC v3 + `P2A` (`51024e73`) CPFP (`OQ-006`):** Non-name revocation spends MAY use TRUC v3 (`nVersion = 3`) with a `240`-sat `P2A` anchor for 1p1c `submitpackage` fee-bumping — verified live on two-node `nc28.0` via both the standalone `100,000`-sat positive CPFP package relay control in `conformance/p2a-regtest/` and the exact `240`-sat dust-floor positive check plus `239`-sat `dust` negative control in `conformance/traces-regtest/` **Trace 03**; name transactions remain `nVersion = 0x7100` with standard RBF.

## Consequences and Trade-offs

- **Benefits:** Eliminates `OP_RETURN`/name-value malleability, closes `SPEC-GAP-CORE-10`, gives institutions zero-MPC hardware PSBT multisig, and provides anti-pinning CPFP for urgent seal revocations.
- **Costs / Accepted Limits:** Native SegWit v0 only on Namecoin v1; `BranchKeySpec` caps multisig branches at `n <= 5` (top-level `OwnerScriptPolicy` allows up to `15-of-15`); mainnet TRUC/P2A miner relay qualification remains open under `OQ-006`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Taproot / BIP-340 L1 witness scripts can be enabled in a future `LedgerBindingProfile` SLIP once activated on L1; external threshold-ECDSA MPC signing for single-key `P2WPKH` outputs (`OQ-007`) is already an independent deployment option outside the v1.0 wire freeze (`OPEN-QUESTIONS.md`).
