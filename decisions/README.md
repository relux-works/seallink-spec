# SealLink Architecture Decision Records (ADR)

- **Baseline Specification:** `1.0.0-draft.17` (`42cffe8`)
- **Status:** **Informative (Non-Normative)** — excluded from the normative release bundle (`tools/build_bundle.py`) and from `spec/`, `schemas/`, `registry/`, and `profiles/`.
- **Web Edition:** **[seallink.org/decisions/](https://seallink.org/decisions/)**

> **Purpose of This Registry:** SealLink `v1.0` evolved through **17 draft iterations**, **35+ independent adversarial security audits**, **8 blind clean-room Go and Rust ports**, and live two-node Namecoin Core `nc28.0` proofs. Every record below permanently preserves **what problem was faced, which alternatives were considered and rejected, why the frozen `v1.0` choice won, what trade-offs were knowingly accepted, and how a choice can (or cannot) be revisited in `v2` or via SLIP** — so future implementers and auditors never have to re-litigate closed design battles from scratch.
>
> **Normative Precedence:** In any discrepancy between an ADR and the protocol specification, the normative documents in [`spec/`](../spec/SPEC-00-architecture.md), closed Draft 2020-12 schemas in [`schemas/`](../schemas/), and the 10 machine-readable SSOT registries in [`registry/`](../registry/) prevail (`SL-ARCH-010`).

---

## Status Legend and Quick Navigation

| Badge | Meaning |
| --- | --- |
| `Accepted (v1.0)` | Active, frozen architectural decision in SealLink `v1.0` Core. |
| `Accepted (v1.0) · Optional Module` | Active `v1.0` decision scoped to one of the 5 opt-in conformance modules ([`CONFORMANCE.md §1.1`](../CONFORMANCE.md)). |
| `Accepted (v1.0) · Deferred Extension` | `v1.0` boundary locked; clean post-`v1.0` extension hook reserved for `v2` / SLIP ([`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)). |
| `Rejected — Hold the Line` | Alternative explicitly evaluated during audits and rejected to preserve Core minimalism, symmetry, or security invariants. |

**Chapters (38 Decisions):**
- [Chapter A: Architecture, L1 Ledger, and Threat Model](#chapter-a-architecture-l1-ledger-and-threat-model) (`ADR-001`–`ADR-008`)
- [Chapter B: Wire Format, Cryptography, and Schemas](#chapter-b-wire-format-cryptography-and-schemas) (`ADR-009`–`ADR-015`)
- [Chapter C: Identity, Manifests, and Guardianship (`SPEC-03` and `SPEC-04`)](#chapter-c-identity-manifests-and-guardianship-spec-03-and-spec-04) (`ADR-016`–`ADR-023`)
- [Chapter D: Contracts, Attestations, `0x14` Logs, and Tier-2 SPV (`SPEC-05` and Artifact)](#chapter-d-contracts-attestations-0x14-logs-and-tier-2-spv-spec-05-and-artifact) (`ADR-024`–`ADR-028`)
- [Chapter E: Grants, Delegation, Quotas, Journal, and Services (`SPEC-06` and `SPEC-07`)](#chapter-e-grants-delegation-quotas-journal-and-services-spec-06-and-spec-07) (`ADR-029`–`ADR-033`)
- [Chapter F: Profiles, Modularity, Operations, and Conformance](#chapter-f-profiles-modularity-operations-and-conformance) (`ADR-034`–`ADR-038`)

---

## Chapter A: Architecture, L1 Ledger, and Threat Model

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md)** | Namecoin L1 UTXO Ledger for v1 & Multi-Chain Isolation (`LedgerBindingProfile`) | `Accepted (v1.0)` · `Deferred Extension` | `draft.1 -> draft.17` | `SPEC-00`, `SPEC-02 §1.1–1.2`, `SL-LDGR-001` |
| **[ADR-002](ADR-002-institutional-neutrality-and-no-global-ca.md)** | Institutional Neutrality, Actor-Agnostic Core (`SL-ARCH-008`), & No Global Root CA | `Accepted (v1.0)` | `draft.1 -> draft.15` | `SPEC-00 §1.1, §2, §3.1`, `SL-ARCH-001/008` |
| **[ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md)** | Three-Valued Verdict Semantics (`Admit`/`Refuse`/`Close` + `UNCERTAIN`) & Fast-to-Halt Asymmetry | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-00 §2`, `SL-ARCH-002`, `SL-ARCH-003` |
| **[ADR-004](ADR-004-utxo-seals-and-typed-opreturn-actions.md)** | Single-Use UTXO Seals & Dedicated 1-Byte `OP_RETURN` Action Codes (`0x01`–`0x14`) | `Accepted (v1.0)` · `Hold the Line` | `draft.1 -> draft.17` | `SPEC-02 §5–6`, `registry/opreturn-actions.json` |
| **[ADR-005](ADR-005-witness-profile-w-branchkeyspec-and-truc-p2a.md)** | Witness Profile W (`SegWit v0` + `SIGHASH_ALL`), `BranchKeySpec` (`OQ-007`), & TRUC/P2A (`OQ-006`) | `Accepted (v1.0)` · `Open OQ-006/007` | `draft.2 -> draft.17` | `SPEC-02 §3, §5, §6.3`, `conformance/p2a-regtest/` |
| **[ADR-006](ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md)** | Forward-Only Critical Reserved Opcodes (`0x15`–`0x1f`), Advisory (`0x20`–`0x2f`), & Observation Brackets | `Accepted (v1.0)` | `draft.6 -> draft.17` | `SPEC-02 §2.2, §4, §5.2`, `SL-LDGR-008/015` |
| **[ADR-007](ADR-007-availability-only-transport-and-ssrf-safe-locators.md)** | Availability-Only Storage/Transport (`SL-ARCH-007`), SSRF-Safe `LocatorUri` SSOT, & Deferred `OQ-004` | `Accepted (v1.0)` · `Deferred Extension` | `draft.1 -> draft.16` | `SPEC-03 §4`, `registry/locator-schemes.json` |
| **[ADR-008](ADR-008-salted-sha256-disclosure-vs-zk-in-core-v1.md)** | Salted SHA-256 Selective-Disclosure Commitments (`SL-WIRE-014`) vs. ZK-SNARK / BBS+ in Core v1.0 | `Accepted (v1.0)` · `Deferred Extension` | `draft.1 -> draft.16` | `SPEC-01 §5`, `SL-WIRE-014`, `OPEN-QUESTIONS §4` |

---

## Chapter B: Wire Format, Cryptography, and Schemas

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md)** | Restricted RFC 8785 JCS Canonical Wire Encoding (No `null`, No `float`, Depth `<= 16`) vs. CBOR/Protobuf | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-01 §1–2`, `SL-WIRE-001..007` |
| **[ADR-010](ADR-010-three-tagged-hashes-and-closed-json-schemas.md)** | Three Separated BIP-340 Tagged Hashes (`object_id`, `signing_digest`, `content_addr`) & Closed Schemas | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-01 §3`, `SL-WIRE-008..010`, `schemas/` |
| **[ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md)** | 4 Core `mti_v1` Algorithms (`bip340`, `p256`, `ed25519`, 103B `ssh-ed25519`) + Optional Module `webauthn-fido2` | `Accepted (v1.0)` · `Optional Module` | `draft.3 -> draft.17` | `SPEC-01 §4.1`, `CONFORMANCE §1.1`, `crypto-algorithms.json` |
| **[ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md)** | Strict Key-Role Separation (`SL-ARCH-006`): BIP-340 Authority Layer vs. Multi-Algorithm Client Layer | `Accepted (v1.0)` | `draft.1 -> draft.16` | `SPEC-03 §1.2`, `registry/key-roles.json`, `SL-IDEN-003` |
| **[ADR-013](ADR-013-portable-three-stage-wire-pipeline.md)** | Portable 3-Stage Wire Pipeline (`Step 8 WIRE_MEMBER` / `9a` / `9b`) vs. JSON Schema Error-Tree Mapping | `Accepted (v1.0)` | `draft.16 -> draft.17` | `SPEC-01 §7`, `SL-WIRE-018`, `CONFORMANCE §2` |
| **[ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md)** | Exact 10 Normative SSOT Registries, `SL-ARCH-010`, & Isolation of Draft Registries & Test Schemas | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-00 §5.1`, `SL-ARCH-010`, `registry/` |
| **[ADR-015](ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md)** | Conservative 7-Predicate Algebra (`hash_eq` Strictly `sha256`), `GRANT_TEXT_FORBIDDEN`, & Zero Float | `Accepted (v1.0)` | `draft.1 -> draft.16` | `SPEC-01 §6`, `SL-ARCH-004`, `registry/constraints.json` |

---

## Chapter C: Identity, Manifests, and Guardianship (`SPEC-03` and `SPEC-04`)

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-016](ADR-016-sparse-masked-salted-merkle-and-unified-set-head.md)** | Unified `seallink-set-head/1` & Sparse Masked Salted Merkle Sets (`D = 16/20/34`, Keyed-PRF Slots) | `Accepted (v1.0)` | `draft.13 -> draft.16` | `SPEC-03 §3.1`, `SL-IDEN-006`, `manifest.schema.json` |
| **[ADR-017](ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md)** | 520-Byte `name_value` Budget Without Indirect `role_table` & `owner_policy` / `{"p": H}` Stability | `Accepted (v1.0)` · `Deferred Extension` | `draft.1 -> draft.16` | `SPEC-03 §1.1–1.2`, `GUIDE-01`, `name-value.schema.json` |
| **[ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md)** | `recipient.mode = "name"` via `manifest.sets.auth` (`AuthEntryProof` + `min_presence`) & Zero-Authority `nostr` | `Accepted (v1.0)` | `draft.16 -> draft.17` | `SPEC-03 §1.1`, `SPEC-06 §1, §4`, `SL-ARCH-006` |
| **[ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md)** | Guardianship (`SPEC-04`) Inside Core v1.0 & Strictly One-Way Capacity (`ward -> autonomous`) | `Accepted (v1.0)` · `Hold the Line` | `draft.1 -> draft.17` | `SPEC-00 §3.1`, `SPEC-04 §1, §5, §7`, `OPEN-QUESTIONS §4` |
| **[ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md)** | Two-Stage Guardian Succession (`0x0d -> 0x0e` CSV `-> 0x0f`), Domain `guardian_approvals[]`, & `(name, reg)` Authorities | `Accepted (v1.0)` · `Open OQ-001` | `draft.2 -> draft.17` | `SPEC-04 §2.1, §3–5`, `SL-ORIG-005..010` |
| **[ADR-021](ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md)** | 80-Byte Self-Describing `0x13` (`VOLUNTARY_REBIND`) & 42/74B `0x0c` Recovery with `0x10` Cancel & Burn Semantics | `Accepted (v1.0)` | `draft.11 -> draft.17` | `SPEC-04 §6–6.1`, `opreturn-actions.json`, `SL-ORIG-013/017` |
| **[ADR-022](ADR-022-statement-model-foreign-devices-and-salted-profiles.md)** | `seallink-statement/1` Signer Matrix, Foreign-Verifier Device Isolation, Salted Private Profiles, & `subject_scope_key` | `Accepted (v1.0)` | `draft.13 -> draft.17` | `SPEC-03 §3.1, §6`, `SL-ARCH-006`, `manifest.schema.json` |
| **[ADR-023](ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md)** | Policy-Scoped `0x0b` (`KEY_COMPROMISE_BREAK`) & Physical Bounds (`registration_height <= h_c <= confirmed_height`) | `Accepted (v1.0)` | `draft.5 -> draft.17` | `SPEC-05 §4.1`, `opreturn-actions.json`, `SL-CONT-009` |

---

## Chapter D: Contracts, Attestations, `0x14` Logs, and Tier-2 SPV (`SPEC-05` and Artifact)

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md)** | Separate `credential/1`, `notary/1`, & `release/1` Types, and Evidentiary `contract-ruling` vs. `verdict/1` | `Accepted (v1.0)` · `Hold the Line` | `draft.1 -> draft.17` | `SPEC-05 §3–5`, `object-types.json`, `SL-CONT-007..011` |
| **[ADR-025](ADR-025-script-derived-termination-and-ward-assent-anchoring.md)** | Script-Derived Contract Termination (`0x08`) & Strictly Anchored (`0x01`/`0x02`) Historical Ward Assent | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-05 §2.1–2.3`, `SL-ARCH-004/006`, `SL-CONT-004/005` |
| **[ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md)** | `0x14` Logs: 3-Mode Fraud Proofs, `LOG_ENTRY_REVOKED`, Removal of Mode 1 & `denials_delta_root`, Transitive RBF `checkpoint_state_id` | `Accepted (v1.0)` | `draft.11 -> draft.17` | `SPEC-05 §6`, `log.schema.json`, `SL-CONT-012` |
| **[ADR-027](ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md)** | Mandatory Non-Regtest `trusted_checkpoint` (with `recent_11_times`) in Tier-2 SPV & `namecoind -prune=1 + sidecar` (`OQ-002`) | `Accepted (v1.0)` · `Open OQ-002` | `draft.11 -> draft.17` | `PROFILE-artifact-v1 §3`, `SPEC-02 §1.1`, `SL-ARTF-004..006` |
| **[ADR-028](ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md)** | Content-Agnostic `seallink-release/1`, Linux `fsverity-sha256`, & Strict Gatekeeper Quorum / `target:` Veto | `Accepted (v1.0)` · `Optional Module` | `draft.11 -> draft.17` | `PROFILE-artifact-v1 §1–2, §5`, `artifact-schemes.json` |

---

## Chapter E: Grants, Delegation, Quotas, Journal, and Services (`SPEC-06` and `SPEC-07`)

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-029](ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md)** | Strictly Bounded Depth-2 Delegation with Atomic `row` Coins, `R8.5`/`R8.6` Pool Algebra, & `K = 432` (`OQ-012`) | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-06 §1–3`, `SL-ARCH-005`, `SL-GRNT-004/009..012` |
| **[ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md)** | Two-Phase Execution (`admit_and_reserve -> commit_result`), 1-to-1 Receipt Reconciliation, Injective Quotas, & `window_only <= 12` | `Accepted (v1.0)` | `draft.1 -> draft.17` | `SPEC-06 §1.4, §2.2, §4, §6`, `SL-GRNT-006..008/014` |
| **[ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md)** | `seallink-journal-entry/1` as Normative Wire Type, Chain-Bound `c(0)`, External CAS Witness (`OQ-003`), & Default `record_head = True` | `Accepted (v1.0)` · `Open OQ-003` | `draft.7 -> draft.17` | `SPEC-06 §6`, `SPEC-03 §3.2`, `SL-GRNT-014`, `SL-IDEN-008` |
| **[ADR-032](ADR-032-four-proof-service-migration-and-receipt-key-parity.md)** | Four-Proof Exclusive Service Migration (`stage` vs. `activate`) & Unified `service.receipt_key` Signer Parity | `Accepted (v1.0)` · `Optional Module` | `draft.7 -> draft.17` | `SPEC-07 §2`, `SPEC-03 §3.1`, `SL-SERV-002/003` |
| **[ADR-033](ADR-033-federated-screening-contour-a-and-bearer-sessions.md)** | Two-Phase Federated Screening (Contour A 1-Hop PII) & Live-Rechecked `bearer-sessions` | `Accepted (v1.0)` · `Optional Module` | `draft.7 -> draft.17` | `SPEC-06 §5`, `SPEC-07 §3`, `SL-GRNT-013`, `SL-SERV-004` |

---

## Chapter F: Profiles, Modularity, Operations, and Conformance

| ID | Decision | Status | Timeline | Key Normative Anchors |
| --- | --- | --- | --- | --- |
| **[ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md)** | Logical Isolation of 5 Optional Modules (`enabled_modules = {"core"}`) & 3 Decided Profiles vs. 12 `profiles/drafts/` | `Accepted (v1.0)` · `Deferred Extension` | `draft.7 -> draft.16` | `CONFORMANCE §1.1`, `profiles/`, `profiles/drafts/` |
| **[ADR-035](ADR-035-bounded-stateless-walk-ceilings-without-compaction.md)** | Bounded Stateless Walk Ceilings (`64/256/1024/4096`, `max_total_0x14_steps = 16384`) Without Compaction in v1.0 | `Accepted (v1.0)` · `Deferred Extension` | `draft.11 -> draft.17` | `SPEC-02 §1.2`, `SPEC-04 §3`, `SPEC-05 §6`, `log.schema.json` |
| **[ADR-036](ADR-036-canonical-device-key-specs-and-local-time-constants.md)** | Canonical `DeviceKeySpec` / `DeviceEntryKeySpec` (Zero Dual Encodings) & Verifier-Owned Time Constants (`OQ-010`–`OQ-015`) | `Accepted (v1.0)` · `Provisional OQ-010..015` | `draft.1 -> draft.17` | `common.schema.json`, `SPEC-02 §4`, `OPEN-QUESTIONS §2` |
| **[ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md)** | Four-Stage Maturity (`prose -> vectors -> dual-impl -> chain-tested`), `RUNNERS.md` Contract, & Read-Only `ColdNamecoinObserver` | `Accepted (v1.0)` | `draft.1 -> draft.17` | `CONFORMANCE §3–4`, `vectors/RUNNERS.md`, `conformance/traces-regtest/` |
| **[ADR-038](ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md)** | Triple-File 6-Operator AST Mutation Audits, Monotonic `conformance/floor.json`, & Signed Releases (`ALLOWED_SIGNERS`) | `Accepted (v1.0)` | `draft.4 -> draft.17` | `conformance/floor.json`, `tools/mutation_audit.py`, `ALLOWED_SIGNERS` |

---

## How to Propose, Amend, or Supersede an ADR

1. **ADRs are immutable historical records:** Never silently overwrite an accepted ADR's rationale after release. If a post-`v1.0` SLIP or `v2` design supersedes a previous decision, mark the old record `Superseded by ADR-NNN` and link both ways.
2. **Proposing a new architectural change:** Follow [`SLIP-TEMPLATE.md`](../SLIP-TEMPLATE.md) for any normative wire, registry, optional-module, or profile change, and record the resulting decision as the next sequential `decisions/ADR-NNN-<slug>.md` entry.
3. **Open items:** Active unresolved profiles, provisional constants, and deferred `v2` boundaries remain tracked normatively in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md).
