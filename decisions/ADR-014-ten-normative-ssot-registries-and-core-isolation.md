# ADR-014: Exact 10 Normative SSOT Registries, `SL-ARCH-010`, and Isolation of Exploratory Drafts & Test Schemas

- **Status:** `Accepted (v1.0)`
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.1` (7 registries) -> `draft.15` (10 normative + accidental `payment-schemes.json` leak) -> `draft.16` (strict 10-registry allowlist, `ChainViewSnapshot` moved) -> `draft.17` (`conformance/floor.json`) -> `draft.20` (`D20-DEC-10` `conformance/schemas/chainview.schema.json` audited in all 4 `speclint.py` schema loops & included alongside `runner-contract.schema.json` in `build_bundle.py`) -> `draft.22` (`D22-FIX-12`/`D22-FIX-14` resolved Part IV vs. Part V rejected-alternative wording & dynamic `conformance/schemas/*.schema.json` enumeration including `independent-verification.schema.json`)
- **Normative Anchors:** [`SPEC-00 §5.1`](../spec/SPEC-00-architecture.md), `SL-ARCH-010`, [`registry/`](../registry/), [`conformance/schemas/chainview.schema.json`](../conformance/schemas/chainview.schema.json)
- **Related ADRs:** [ADR-010](ADR-010-three-object-hashes-and-closed-json-schemas.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md), [ADR-038](ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

During the `draft.15` 15-reviewer audit, two systemic packaging/SSOT defects emerged: (1) prose drifted from registries/schemas in >=7 places (`SSHSIG`, `seallink-set-mask`, `CertEntry`, `rp_id`, `LocatorUri`), violating `SL-ARCH-010`; and (2) `tools/build_bundle.py`'s `registry/*.json` glob silently embedded exploratory `payment-schemes.json` into Part IV ("Normative SSOT") and published it live under `/releases/v1.0.0-draft.15/registry/`, while test-harness ABI `ChainViewSnapshot` sat inside normative `schemas/common.schema.json`.

## Decision Drivers

- Make machine-readable registries and closed schemas the unambiguous Single Source of Truth (`SL-ARCH-010`), verified mechanically by `speclint.py`.
- Keep the normative release bundle (`build_bundle.py`) 100% free of exploratory drafts, vendor strings, and test-harness ABIs.
- Preserve live `$id` availability for conformance harness schemas without inflating the normative wire schema count.

## Considered Alternatives (and Why Rejected)

- **Directory globbing `registry/*.json` in `build_bundle.py` / `build_site.py`:** Automatically promotes any experimental JSON file dropped into `registry/` into the frozen normative standard.
- **Keeping `ChainViewSnapshot` inside normative wire `schemas/common.schema.json` rather than isolating it under `conformance/schemas/` (alongside `independent-verification.schema.json` in the bundle's Schema appendix, Part V, separate from the Part IV Registries):** Blurs the boundary between on-the-wire protocol objects and test-runner/verification presentation contracts.
- **Keeping vendor-specific `works.relux.curator/content-v2` with `status: "decided"` inside `registry/artifact-schemes.json`:** Pollutes a neutral standard registry with one vendor's scheme (belongs in `PROFILE-artifact-v1` reverse-DNS examples).

## Decision

1. **Strict 10-registry normative allowlist:** `speclint.py`, `build_bundle.py`, and `build_site.py` enforce an exact allowlist of 10 files in `registry/` (`actions`, `artifact-schemes`, `constraints`, `crypto-algorithms`, `key-roles`, `locator-schemes`, `object-types`, `opreturn-actions`, `refusal-codes`, `service-types`) and hard-fail if any file inside `registry/` carries `status == "exploratory-draft"`.
2. **Clean directory separation (`D19-FIX-19`, `D20-DEC-10`, `D22-FIX-14`):** Exploratory registries live under `profiles/drafts/registry/` (e.g., `payment-schemes.json`); conformance schemas (`conformance/schemas/chainview.schema.json`, `conformance/schemas/independent-verification.schema.json`, enumerated dynamically) are audited identically to `schemas/*.schema.json` across all 4 `speclint.py` loops (load/`$ref`, Go/Rust RE2 regex portability, closed-object `additionalProperties: false`, and `$id` version parity); `schemas/runner-contract.schema.json` and `conformance/schemas/*.schema.json` are served at their live `$id`s and packaged explicitly as companion conformance schemas in Part V of `build_bundle.py`; non-normative ADRs live in `decisions/` strictly outside `build_bundle.py`.
3. **Mechanical `SL-ARCH-010` enforcement:** `speclint.py` cross-checks prose formulas, registry constants, closed schema fields, `wire_role`/`module` metadata, and live vectors on every commit.

## Consequences and Trade-offs

- **Benefits:** Clean normative perimeter, zero accidental draft leakage into immutable releases, and automated drift detection before human review.
- **Costs / Accepted Limits:** Adding any new normative registry requires explicit updates to the allowlist and `conformance/floor.json`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Additional normative registries may be introduced only via an approved SLIP bumping the minor/major specification version.
