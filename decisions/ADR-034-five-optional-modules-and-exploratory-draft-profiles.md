# ADR-034: Logical Isolation of 5 Optional Conformance Modules (`enabled_modules = {"core"}`) and Separation of 3 Decided Profiles vs. 12 `profiles/drafts/`

- **Status:** `Accepted (v1.0)` *(6 reserved `open` `service_type`s in `OPEN-QUESTIONS.md §3`: `Deferred to SLIP`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** F. Profiles, Modularity, Operations & Conformance
- **History:** `draft.7`–`draft.8` (4 optional modules) -> `draft.15` (`profiles/drafts/` + 4-section site) -> `draft.16` (5th module `webauthn-fido2`, fail-closed `core`-only default) -> `draft.22` (`D22-FIX-12` untagged direct vector default `"core"` alignment)
- **Normative Anchors:** [`CONFORMANCE.md §1.1`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md §3`](../OPEN-QUESTIONS.md)
- **Informative / Evidence Refs:** [`profiles/README.md`](../profiles/README.md), [`profiles/drafts/README.md`](../profiles/drafts/README.md)
- **Related ADRs:** [ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md), [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Not every SealLink deployment needs every subsystem: a standalone mail server does not need Tier-2 SPV Gatekeeper, and an offline CLI release verifier does not need WebAuthn browser origin policies. At the same time, real-world domains (SSH, SSO/OIDC, Silent Payments, Matrix/MLS/OpenPGP, social feeds, physical rentals) need concrete blueprints demonstrating Core expressiveness without bloating or destabilizing the frozen v1.0 Core.

## Decision Drivers

- Allow minimal Core-only verifiers to pass 100% of Core conformance without implementing unrelated optional subsystems.
- Ensure disabled optional subsystems fail closed deterministically (`ACTION_UNSUPPORTED`, never `WIRE_TYPE` or silent `ADMIT`).
- Shield the frozen v1.0 Core from premature domain-profile churn while publishing honest exploratory blueprints for ecosystem builders.

## Considered Alternatives (and Why Rejected)

- **Physically splitting optional-module schemas across separate repositories:** Breaks single-pass `Step 7b` / `Step 9a` discrimination between recognized-but-disabled (`ACTION_UNSUPPORTED`) and unknown (`WIRE_TYPE`) constructs, and fractures the single-file release bundle.
- **Enabling all 5 optional modules by default:** Forces every integrator to expose unneeded parsing and verification surfaces by accident.
- **Placing exploratory profiles (`ssh`, `sso`, `payment`) inside normative `profiles/`:** Would block v1.0 freeze on external ecosystem details (e.g., `sshd AuthorizedKeysCommand`, OIDC portal relays, Bitcoin BIP-352 Taproot vs. Namecoin).

## Decision

1. **Logical isolation of 5 opt-in v1.0 Conformance Modules (`CONFORMANCE.md §1.1`):** `bearer-sessions`, `service-migration`, `federated-screening`, `artifact-notarization`, and `webauthn-fido2`. Every verifier defaults fail-closed to **`enabled_modules = {"core"}`**; disabled modules return strictly `ACTION_UNSUPPORTED` with zero journal mutation. Every object type in `registry/object-types.json` and every case in `vectors/refusal-coverage-matrix.json` and the 3 domain-sharded `vectors/security-conformance-0{1,2,3}-*.json` suites (plus optional-module direct items such as `fido2_wire_checks`) carries an explicit `"module"` tag, while untagged direct cases default to `"core"`, so clean-room implementations test exact subsets.
2. **Strict profile taxonomy:**
   - **3 Decided Standard Profiles (`profiles/`):** `PROFILE-mail-v1`, `PROFILE-agent-v1`, `PROFILE-artifact-v1` (closed schemas, 100% vector-verified, bundled in releases).
   - **12 Exploratory Draft Profiles (`profiles/drafts/`):** Non-normative SLIP blueprints (`ssh`, `sso`, `payment`, `e2ee-messaging`, `social`, `domain-binding`, plus the 6 reserved `open` service-type skeletons `xmpp`, `blob`, `wallet`, `names`, `compute`, `rental`), excluded from the normative bundle and visually flagged with an amber warning banner on `seallink.org`.

## Consequences and Trade-offs

- **Benefits:** Clean modular opt-in surface, zero accidental bloat of v1.0 Core, clear ecosystem roadmap without holding v1.0 hostage.
- **Costs / Accepted Limits:** Core `registry/object-types.json` still lists optional-module type names (39 total) so `Step 7b` can distinguish `ACTION_UNSUPPORTED` from `WIRE_TYPE`.

## Reconsideration / Evolution Path (`v2` / SLIP)

Promoting any exploratory draft profile or adding a 6th optional module follows [`SLIP-TEMPLATE.md`](../SLIP-TEMPLATE.md) and the `SPEC-07 §4.1` checklist.
