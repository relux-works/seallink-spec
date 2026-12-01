# ADR-037: Four-Stage Maturity Bar (`prose -> vectors -> dual-impl -> chain-tested`), `RUNNERS.md` Contract, and Read-Only `ColdNamecoinObserver`

- **Status:** `Accepted (v1.0)`
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.1` (4-stage maturity) -> `draft.5` (`ColdNamecoinObserver`) -> `draft.8` (9-method `rpcwhitelist`) -> `draft.16` (`RUNNERS.md` + `runner-contract.schema.json`) -> `draft.17` (8 blind Go/Rust clean-room ports, live 8-trace `nc28.0` proof)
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

1. **Four-stage maturity bar (`CONFORMANCE.md §4`):** `prose -> vectors -> dual-impl -> chain-tested`. Freezing `v1.0.0-rc1` explicitly requires blind clean-room verification in Rust/Go strictly from `spec/`, `schemas/`, `registry/`, and `vectors/RUNNERS.md` + `schemas/runner-contract.schema.json` (with zero hidden defaults and `require_observation_bracket = true`).
2. **Cold read-only observer (`tools/nc_rpc_adapter.py`):** Node B in live regtest proofs enforces a dedicated 9-method read-only `rpcwhitelist` user (`seallink_obs`, verified to return HTTP 403 on `sendrawtransaction`), validating `txindex=1` via `getindexinfo`, active-chain reorg filtering, and file-locked `clock_watermark` persistence.
3. **Immutable live `nc28.0` evidence:** `conformance/p2a-regtest/` (2-node `P2A` 1p1c TRUC proof) is strictly preserved untouched, while `conformance/traces-regtest/run_traces_regtest.py` executes live 2-node Traces 01–08 (`71` live cold-observed verdicts + offline `--self-check` in CI).

## Consequences and Trade-offs

- **Benefits:** Proved real-world clean-room implementability across 8 independent Go and Rust ports + 7,469-mutant Go↔Rust differential fuzzing; guarantees read-only verifier security on real `nc28.0`.
- **Costs / Accepted Limits:** Maintaining `RUNNERS.md`, `runner-contract.schema.json`, and 8 live two-node `nc28.0` regtest traces adds significant release-engineering rigor to every draft.

## Reconsideration / Evolution Path (`v2` / SLIP)

Permanent governance and conformance standard of SealLink.
