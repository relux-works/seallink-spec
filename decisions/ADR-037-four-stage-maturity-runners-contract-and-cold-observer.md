# ADR-037: Four-Stage Maturity Bar (`prose -> vectors -> dual-impl -> chain-tested`), `RUNNERS.md` Contract, and Read-Only `ColdNamecoinObserver`

- **Status:** `Accepted (v1.0)`
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.1` (4-stage maturity) -> `draft.5` (`ColdNamecoinObserver`) -> `draft.8` (9-method `rpcwhitelist`) -> `draft.16` (`RUNNERS.md` + `runner-contract.schema.json`) -> `draft.17` (blind Go/Rust clean-room ports, live 8-trace `nc28.0` proof) -> `draft.18` (closed typed per-runner schemas, declarative fixtures, 100% Profile-W positive vectors, caller-supplied `credible_utc_interval`, 19/19 live `nc28.0` action bytes + real `240`-sat P2A) -> `draft.19` (`D19-DEC-10A` Physical-Consistency Gate across all positive fixtures; `D19-FIX-04 #1..#6` `ColdNamecoinObserver` hardening + `absent_txids`; `Traces 01–09` dynamic 19/19 raw-tx provenance; `D19-DEC-10C` RC1 gate requiring independent Go AND Rust 100% pass manifest `conformance/independent-verification.json`)
- **Normative Anchors:** [`CONFORMANCE.md §3–§4`](../CONFORMANCE.md), [`vectors/RUNNERS.md`](../vectors/RUNNERS.md), [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json), [`conformance/traces-regtest/`](../conformance/traces-regtest/)
- **Related ADRs:** [ADR-013](ADR-013-portable-three-stage-wire-pipeline.md), [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-038](ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the normative specifications ([`spec/`](../spec/SPEC-00-architecture.md)), closed Draft 2020-12 schemas (`schemas/`), and 10 machine-readable registries (`registry/`) prevail (`SL-ARCH-010`).

## Context and Problem Statement

Many protocol specifications claim readiness with only a single reference implementation acting as an undocumented oracle (`SL-ARCH-010` violation). During `draft.15`, external reviewers proved that blind Rust/Go implementation was impossible because 41 conformance runners and 26 default inputs existed solely inside Python (`tools/build_security_suite.py`).

## Decision Drivers

- Prove spec self-sufficiency via **independent blind clean-room implementations** in disjoint languages (Rust and Go) without reading Python.
- Enforce strict separation of privilege on live blockchain verification: verifiers MUST NEVER hold RPC wallet permissions.
- Verify real Namecoin Core `nc28.0` consensus behavior end-to-end rather than relying purely on mocked chain dictionaries.

## Considered Alternatives (and Why Rejected)

- **Single-language Python reference as sole oracle:** Masks implicit defaults, language-specific JSON quirks, and spec omissions.
- **Giving the Tier-1 verifier full RPC credentials to `namecoind`:** Compromising a verifier daemon would immediately drain the operator's Namecoin wallet and hijack active seals!
- **Mock-only tests without live `nc28.0` traces:** Failed to catch real `nc28.0` consensus details (`240`-sat P2A dust, `nVersion = 0x7100` non-TRUC, 3-byte `CScriptNum` `03ffff00`, `name_update` `destAddress` rotation, `!parentBlock.IsAuxpow()`).

## Decision

1. **Four-stage maturity bar & Physical-Consistency Gate (`CONFORMANCE.md §4`, `D19-DEC-10A`, `D19-DEC-10C`):** `prose -> vectors -> dual-impl -> chain-tested`. Every positive conformance snapshot MUST pass the mechanical **Physical-Consistency Gate** inside `speclint.py` (single-active-UTXO no double-spend, funding height strictly `< spend_height`, unique height-to-block-hash, full Profile-W `inputs` + indexed `outputs[]`, and `require_observation_bracket = true`), strictly typed per-runner schemas in `schemas/runner-contract.schema.json` (58 closed runners, zero empty `{}` subschemas, zero Python-only fixture shortcuts). Freezing `v1.0.0-rc1` (and final `v1.0.0`) is mechanically gated in `release.yml` on signed **`conformance/independent-verification.json`** proving **both** blind clean-room **Go and Rust** implementations pass **100%** of all 9 `vectors/*.json` suites with byte-identical NDJSON alongside live two-node `nc28.0` regtest execution.
2. **Cold read-only observer (`tools/nc_rpc_adapter.py`, `D19-FIX-04 #1..#6`):** Node B in live regtest proofs enforces a dedicated 9-method read-only `rpcwhitelist` user (`seallink_obs`, verified to return HTTP 403 on `sendrawtransaction`), validating `txindex=1` via `getindexinfo`, active-chain reorg filtering, bounded fixed-point multi-hop `0x13` discovery + explicit `absent_txids` non-existence attestation, funding prevout heights for Profile W, caller-supplied `credible_utc_interval` (never silently fabricated in production), fail-closed RPC error propagation, and file-locked `clock_watermark` persistence.
3. **Immutable live `nc28.0` evidence (`Traces 01–09`):** `conformance/p2a-regtest/` (2-node `P2A` 1p1c TRUC proof) is strictly preserved untouched, while `conformance/traces-regtest/run_traces_regtest.py` executes live 2-node `nc28.0` **Traces 01–09** (**94** live cold-observed `Tier1Verifier` verdicts, **19/19 (100%)** v1.0 `OP_RETURN` action bytes `0x01`–`0x14` excl. `0x06` dynamically decoded across 67 Node B raw txs with full `live_opreturn_provenance`, exact `240`-sat P2A relay/spend + `239`-sat `dust` rejection, 82B `0x13`, `0x0b(log_seal)` + live reorg `peaks[]` retention, durable `halted` guardian re-appointment, live Trace 07 Tier-2 cold-rotation SPV, and `service-migration`), plus offline `--self-check` and `SHA256SUMS` / `artifact_sha256` verification in CI.

## Consequences and Trade-offs

- **Benefits:** Proved real-world clean-room implementability across 10+ independent Go and Rust ports + 7,469-mutant Go↔Rust differential fuzzing; guarantees physically realistic fixtures and read-only verifier security on real `nc28.0`.
- **Costs / Accepted Limits:** Maintaining `RUNNERS.md`, `runner-contract.schema.json`, the Physical-Consistency Gate, and 9 live two-node `nc28.0` regtest traces adds significant release-engineering rigor to every draft.

## Reconsideration / Evolution Path (`v2` / SLIP)

Permanent governance and conformance standard of SealLink.
