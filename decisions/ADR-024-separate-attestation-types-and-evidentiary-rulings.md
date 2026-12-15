# ADR-024: Separate `credential/1`, `notary/1`, and `release/1` Types, and Evidentiary `contract-ruling` vs. `verdict/1`

- **Status:** `Accepted (v1.0)` *(Merging into `attestation/1` or merging `verdict/1` + `contract-ruling`: `Rejected — Hold the Line`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** D. Contracts, Attestations, `0x14` Logs & Tier-2 SPV (`SPEC-05` / Artifact)
- **History:** `draft.1` (`credential`/`notary`/`verdict`) -> `draft.11` (`release/1`) -> `draft.15` (`contract-ruling`) -> reaffirmed `draft.16`–`draft.17` -> `draft.20` (`D20-FIX-16` `0x05` `withdrawal_doc` verification in `verify_notary_act`; `D20-DEC-9` `16,384 B` ceiling for `seallink-end/1`) -> `draft.21` (`D21-FIX-32` / `L-12`/`L-18` `D20-DEC-9` citation & `seallink-credential-withdrawal/1` `0x05` withdrawal doc sync)
- **Normative Anchors:** [`SPEC-05 §3–§5`](../spec/SPEC-05-contracts-and-credentials.md), [`registry/object-types.json`](../registry/object-types.json), `SL-CONT-007`..`SL-CONT-011`
- **Related ADRs:** [ADR-002](ADR-002-institutional-neutrality-and-no-global-ca.md), [ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md), [ADR-028](ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Because `seallink-credential/1`, `seallink-notary/1`, and `seallink-release/1` all share the `0x14` transparency-log transport (`role ∈ {"cred", "notary", "release"}`), reviewers during `draft.15` asked whether all three should collapse into a single `seallink-attestation/1 {role, body}` wrapper — and whether `seallink-notary/1 (act_kind = "contract-ruling")` should merge with `seallink-verdict/1`.

## Decision Drivers

- Keep verification semantics transparent: identical data wrappers must never trick implementers into conflating distinct trust, time-coordinate, and authority rules.
- Preserve strict separation between contract-internal moderation (`verdict/1` signed by `contract.moderation.moderator_key`) and external independent notary/court rulings (`contract-ruling` signed by `link.notary`).
- Never let a standalone evidentiary ruling masquerade as an on-chain contract termination (`SL-ARCH-004`).

## Considered Alternatives (and Why Rejected)

- **Collapsing `credential/1`, `notary/1`, and `release/1` into `seallink-attestation/1` (`S13 #6`):** Hides complexity behind a tagged union without deleting a single line of verification logic (`subject`/`lifecycle` vs. `act_kind`/`contract_id`/`child_binding` vs. `product_id`/`release_seq`/`target`), blurs per-type `max_bytes` and schema pointers, and breaks domain separation of `signing_digest` (`H_tag(type, ...)`).
- **Merging `seallink-verdict/1` and `contract-ruling`:** Conflates two distinct trust roles (contract-bound rule moderator vs. external licensed notary/court) and two distinct on-chain actions (`0x03` vs. `0x04`/`0x14`).
- **Allowing `contract-ruling (outcome = "terminated")` to terminate grants without spending `contract.seal`:** Violates `SL-ARCH-004` and `SL-CONT-005` by letting an arbitrary notary cancel a contract's on-chain seal without holding the seal keys.

## Decision

1. **Preserve 3 distinct attestation types:** `seallink-credential/1` (subject-bound `eternal`/`revocable`/`log_tracked` credentials with `item_height = h_cp` historical subject evaluation), `seallink-notary/1` (general, artifact, child-within-parent, and `contract-ruling` acts — with `verify_notary_act` additionally enforcing `0x05` `withdrawal_doc` matching when a `seallink-credential-withdrawal/1` withdrawal document is presented alongside a spent revocation seal, `D20-FIX-16`; separately, subject-end `seallink-end/1` was raised to `16,384 B` under `D20-DEC-9` for 32-of-32 multisig envelopes), and `seallink-release/1` (content-agnostic software/artifact releases with monotonic `release_seq`).
2. **Preserve clear arbitration boundaries:** `seallink-verdict/1` (`0x03`) is a detached moderation anchor signed by `contract.moderation.moderator_key`; `seallink-notary/1 (contract-ruling)` (`disclosed_clause_indices ∈ [0..255]`, `target_sha256 == details.contract_id`) is strictly **evidentiary** — its `outcome` values (`upheld`, `breach`, `terminated`, `dismissed`, `modified`) certify a notary's finding and NEVER mutate immutable `contract_id` or spend `contract.seal`!

## Consequences and Trade-offs

- **Benefits:** Self-documenting schemas, clean per-type domain separation, and crystal-clear evidentiary vs. authoritative boundaries for legal/compliance consumers.
- **Costs / Accepted Limits:** Adds 2 object types compared to a generic union (39 vs. 37), and contract profiles must explicitly specify how a court ruling coordinates with an arbiter's `0x08` seal spend.

## Reconsideration / Evolution Path (`v2` / SLIP)

New domain attestation semantics use reverse-DNS `credential_kind` / `scheme` fields inside these 3 types without minting new Core object types (`act_kind` is a closed 6-value enum in v1.0; adding new `act_kind` values requires an Optional Module SLIP updating `schemas/credential.schema.json`).
