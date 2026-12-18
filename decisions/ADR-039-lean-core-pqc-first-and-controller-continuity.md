# ADR-039: Lean Core Architecture, PQC-First Authority (`seallink_v2`), and Three-Entity Controller Continuity (`actor_id` × `controller_epoch` × `controller_policy`)

- **Status:** `Proposed (v1.0.0-draft.29)` *(ratified across SealLink CAA-1, SealLink CAA-2, Independent Refactoring Review, and Curator v2 Chief Architecture; becomes `Accepted (v1.0)` upon `draft.29` PR 1 merge)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model *(cross-listed in Chapter F: Profiles, Modularity, Operations & Conformance)*
- **History:** Post-`v1.0.0-draft.28` (`Unit 1` archival classical baseline) architectural consolidation combining Lean Core layering, PQC-first wire migration, Controller Continuity, and byte-exact Curator v2 (`draft.14`) interoperability.
- **Amends / Partially Supersedes:** [ADR-011](ADR-011-four-core-mti-algorithms-and-webauthn-module.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-017](ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md), [ADR-019](ADR-019-guardianship-in-core-and-one-way-capacity.md), [ADR-020](ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md), [ADR-021](ADR-021-self-describing-0x13-and-0x0c-recovery.md), [ADR-023](ADR-023-policy-scoped-0x0b-compromise-and-hc-bounds.md), [ADR-024](ADR-024-separate-attestation-types-and-evidentiary-rulings.md), [ADR-027](ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md), [ADR-029](ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md)
- **Normative Anchors:** [`SPEC-00`](../spec/SPEC-00-architecture.md), [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-ledger-and-names.md), [`SPEC-03`](../spec/SPEC-03-identity-and-custody.md), [`SPEC-06`](../spec/SPEC-06-grants-and-delegation.md), [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Informative / Evidence Refs:** [`guides/GUIDE-03-curator-v2-interop.md`](../guides/GUIDE-03-curator-v2-interop.md), [`conformance/joint-interop-v2-prereq.json`](../conformance/joint-interop-v2-prereq.json)
- **Related ADRs:** [ADR-001](ADR-001-namecoin-utxo-ledger-and-multichain.md), [ADR-002](ADR-002-institutional-neutrality-and-no-global-ca.md), [ADR-003](ADR-003-three-valued-verdicts-and-fast-halt-asymmetry.md), [ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md), [ADR-010](ADR-010-three-object-hashes-and-closed-json-schemas.md), [ADR-026](ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md), [ADR-028](ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md), [ADR-030](ADR-030-two-phase-execution-receipt-reconciliation-and-quotas.md), [ADR-031](ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md), [ADR-037](ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md), [ADR-038](ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the pinned normative corpus (`CONFORMANCE.md §4.1`) prevails (`SL-ARCH-010`).

---

## 1. Context and Problem Statement

By `v1.0.0-draft.28`, SealLink achieved high empirical rigor (`4,941+` deterministic conformance rows, `100%` AST mutation kills across triple-file suites, live `nc28.0` regtest proofs, and `100.00%` independent Go and Rust parity at `draft.27`). However, two structural pressures converged simultaneously before freezing `v1.0.0-rc1`:

1. **Mandatory Core Overgrowth & State-Machine Concentration:**
   - Mandatory `Tier 1 Verifier` Core had expanded to `35` core object types (out of `39` total) and coupled unrelated domains into every compliant implementation: civil guardianship, calendar majority `T`, Path-1/Path-2 ward emancipation, 8-slot guardian rosters, judicial arbitration verdicts, optional multi-page Tier-2 SPV proofs (alongside the low-level `CAuxPow` helper exercised by the core wire suite), `0x14` transparency logs, and depth-2 `R8.5` delegation pools.
   - Across `draft.24 -> draft.28` adversarial audits, `80%` of the protocol had reached maturity while `15` of `18` late-stage blockers concentrated in four entangled stateful automata (`OriginAutomaton` / ward emancipation, `0x14` handover/freeze, `FencedJournal` recovery cutoffs, and `StatementHead` ordering), where local patches interacted across domain boundaries.
   - Clean-room implementers building a mail server, an artifact verifier, or an agent-rental broker were forced to implement civil guardianship and judicial arbitration just to claim Core conformance.
2. **December 2026 Elliptic-Curve Migration Urgency:**
   - Accelerated post-quantum migration timelines announced in December 2026 (NSA urgent PQC call, NIST reaffirmation, Cloudflare advancing full PQC cutover to 2027, frontier AI labs advancing PQC timelines to H1 2027, `libsecp256k1` maintainers flagging ECC migration urgency for Bitcoin, and Chrome's March 15, 2027 public CA deadline) made shipping SealLink `v1.0` with classical elliptic-curve (`BIP-340` / `P-256` / `Ed25519`) application authority unacceptable.
   - Designing PQC-first and Lean Core as two separate breaking eras would double schema churn, clean-room Go/Rust rewrites, and cross-repo integration cost with Curator v2 (`draft.14`).
3. **Rolling Custody vs. Static Namecoin `owner_policy` Conflict:**
   - Reducing long-lived classical key exposure on Namecoin L1 requires rolling the Namecoin UTXO output script (`new_spk != prev_spk`) on routine renewals. Under `draft.28` (`SPEC-02 §3.3`, `SPEC-05 §4.1`), static `owner_policy` stability was conflated with actor identity and `0x0b` compromise authentication, making routine L1 key rotation collide with custody continuity.

---

## 2. Decision Drivers & North Star Principle

> **Core North Star:** *Only what two previously unknown actors need to establish verifiable relationships and grant bounded, revocable authority belongs in mandatory Core.*

1. **Clean, Implementable Mandatory Core:** Any independent Go, Rust, or TypeScript implementation MUST be able to ship a complete Core verifier without implementing civil guardianship, judicial arbitration, Tier-2 SPV, `0x14` logs, or depth-2 delegation pools.
2. **PQC-First Application Authority:** All `v1.0` (`draft.29+`) protocol authority MUST be post-quantum by default, with zero silent downgrade or fallback to classical `seallink_v1` signatures.
3. **Orthogonal Product Modularity:** Every major ecosystem use case — identity & communication, next-generation mail, agent cognitive-capacity rental with contracts, verifiable artifact/skill releases with optional transparency logs, and delegated budget pools — MUST remain cleanly expressible as independent, composable v1.0 modules with an explicit dependency graph.
4. **Honest, Narrow Security Claims:** Never claim "zero exposure" while Namecoin L1 scripts remain classical `secp256k1`; separate L1 availability/binding from L2 post-quantum authority honestly.
5. **Byte-Exact Ecosystem Interoperability:** Eliminate namespace collisions and duplicated trust semantics between SealLink (`draft.29`) and Curator v2 (`draft.14A`/`14B`).

---

## 3. Considered Alternatives (and Why Rejected)

1. **Ship Classical `v1.0.0-rc1` on `draft.28` and Defer Both Lean Core and PQC to `v2.0`:**
   - *Rejected:* Locks clean-room Go/Rust SDKs, Curator v2, and external integrators into classical ECC application authority right before 2027 PQC deadlines, while forcing every implementer to carry civil guardianship and SPV inside Core.
2. **Split Lean Core (`draft.29`) and PQC (`draft.30`) into Two Sequential Breaking Wire Eras:**
   - *Rejected:* Forces two incompatible `name_value` layouts, two rounds of `/2` -> `/3` object-type churn, and two clean-room Go/Rust + Curator re-qualifications. Delivering both in one unified `draft.29` architecture implemented via five incremental, independently testable PRs eliminates double churn while preserving clean review boundaries.
3. **Remove `Artifact Release` or `0x14 Transparency` from v1.0 Entirely:**
   - *Rejected:* Autonomous agents installing third-party skills/tools MUST verify publisher identity, release authenticity, independent auditor acts, revocation status, and local admissibility. Moreover, `0x14` transparency logs are required for `2-of-3` absent-notary veto coverage and targeted `rel:`/`target:` revocation (`0x09` `ReleaseRecord` is eternal). Both stay in v1.0 as **two separate optional modules** (`artifact-release-v1` and `transparency-v1`), decoupled from mandatory Core and from Tier-2 SPV.
4. **Encode `name_value v2` Using Top-Level Keys `{"v":2,"c":"r","ctrl":"...","m":...}`:**
   - *Rejected:* Empirically tested against `draft.28` `schemas/name-value.schema.json` and `Tier1Verifier.resolve_name`: because `draft.28` sets top-level `"additionalProperties": true` (`SL-IDEN-002` coexistence with DNS/owner fields), flat top-level `v=2` silently passes legacy schema validation and resolves! It also pollutes the shared Namecoin root JSON namespace. Nesting `{"link":{"c":"r","ctrl":"<64hex>","v":2},"m":{"h":"<64hex>","s":<uint53>}}` costs only `+9 B` (`181–196 B`), keeps root Namecoin keys clean, and provably fails closed on legacy `draft.28` readers (`WIRE_MEMBER` / `NAME_VALUE_INVALID`).
5. **Increment `controller_epoch` on Every Role-Scoped `0x0b` Compromise:**
   - *Rejected:* Compromising an automated CI `release` signing key MUST NOT cascade into invalidating corporate mail, active agent grants, and bilateral organization memberships. Scoped `0x0b` invalidates strictly the affected role under its cutoff rule; `controller_epoch` increments ONLY on a change of controlling party or recovery of compromised control.

---

## 4. Decision

### 4.1 Layered Conformance Architecture (`CONFORMANCE.md` Amendment)

SealLink `v1.0` (`draft.29+`) adopts a three-tier architecture: **Mandatory Lean Core (3 compact blocks)**, **8 Independent v1.0 Product Modules (with an explicit dependency graph)**, and **3 Deferred Post-v1.0 SLIPs**.

#### A. Mandatory Lean Core (3 Compact Blocks)

Every conforming `Tier 1 Verifier` implements **ONLY** these three blocks by default (`enabled_modules = {"core"}`):

| Core Block | Normative Responsibilities | Key Primitives |
| --- | --- | --- |
| **1. Core Identity** | Actor genesis (`actor_id`), PQ key/policy validation (`seallink_v2`), Namecoin L1 Tier-1 observation (`name_value v2`), `ControllerRecord` continuity, signed `Manifest` & `sets`, UTXO single-use/revocation seals, role-scoped `0x0b` breaks, and planned key/controller rotation | `ControllerRecord/2`, `Manifest/2`, `SetHead/2`, `CredentialBreak/2`, `name_value v2` (`link.v = 2`), Tier-1 `ChainView` |
| **2. Core Relationships** | Verifiable bilateral and organizational relationships without institutional hardcoding | `Statement/2` (`member-of`, `managed-by`, mutual `identity-link`), `sets.members`, `TransportBinding/2` |
| **3. Core Authority** | Direct bounded, revocable grants with **optional signed versioned membership condition (`affiliation_ref`)**, two-phase invocation/reservation, signed execution receipts, revocation, and fenced journal persistence (`FencedJournal` + CAS witness) | `Grant/2` (+ optional `affiliation_ref`), `Invocation/2`, `Receipt/2`, `JournalEntry/2` |

> **Uniform `affiliation_ref` Membership Condition:** Placing an optional signed versioned `affiliation_ref` directly on Core `GrantPayload` eliminates ad-hoc per-domain membership plumbing across mail, agent rental, sessions, and projects. Live rights stay outside immutable Curator `generation` locks; removing a member stops new protected invocations upon observation, and rejoining under a new enrollment never revives a revoked grant.

#### B. Eight opt-in product modules

The dependency relation in [the registry](../registry/modules.json) has twelve nodes and sixteen distinct directed edges. It includes three isolated deferred SLIPs. Core has no dependency. Every product requires Core. Rental also requires contracts at construction. An operation adds the dependencies below, including the requirements of every proof it actually evaluates.

| Module | Operations | Additional dependencies |
| --- | --- | --- |
| `notarization-v1` | Seven notary acts, credentials and their individual withdrawals | Transparency for either log-tracked family |
| `artifact-release-v1` | Direct release, notarized release, log-tracked release, hardened gatekeeper | Notarization for reviews, transparency for logs, both for the hardened path |
| `transparency-v1` | Checkpoints, state records, SMT proofs, fraud and freezes | None |
| `contracts-v1` | Agreements, assents and script-derived termination | Notarization for a notarized contract |
| `delegation-pools-v1` | Depth-two grants, aggregate budgets, row and stop coins | Notarization when a child requires a notary act |
| `devices-auth-v1` | Foreign authentication, own-host commands, public cards | None |
| `mail-v1` | Standalone list, read and send | Contracts for bound mail and migration. Devices for screening and PII approval |
| `agent-rental-v1` | Open, extend, use and close a bounded session | Contracts unconditionally |

A log-tracked review nested in a contract, release or delegation requires transparency even when the outer object has no log. A disabled edge refuses `ACTION_UNSUPPORTED` before any journal or witness mutation. An authenticated historical prefix MUST remain replayable when the operator disables a product.

**Active module dependencies.** Arrows point toward the required module. Solid lines apply at construction. Dotted lines apply to selected operations. The three deferred SLIPs have no edges.

```mermaid
flowchart LR
    CORE["core"]
    DEV["devices-auth-v1"]
    CON["contracts-v1"]
    MAIL["mail-v1"]
    RENT["agent-rental-v1"]
    ART["artifact-release-v1"]
    NOTARY["notarization-v1"]
    LOG["transparency-v1"]
    DEL["delegation-pools-v1"]

    DEV --> CORE
    CON --> CORE
    MAIL --> CORE
    RENT --> CORE
    RENT --> CON
    ART --> CORE
    NOTARY --> CORE
    LOG --> CORE
    DEL --> CORE
    MAIL -. "migration or contract-bound mail" .-> CON
    MAIL -. "screening or disclosure" .-> DEV
    ART -. "review or hardened gate" .-> NOTARY
    ART -. "tracked release or hardened gate" .-> LOG
    NOTARY -. "tracked act or credential" .-> LOG
    CON -. "notarized contract" .-> NOTARY
    DEL -. "required act" .-> NOTARY
```

#### C. Three Deferred Post-v1.0 SLIPs (Removed from v1.0 Mandatory Core)

| Deferred SLIP | Moved Out of v1.0 Core | Mandatory Fail-Closed Boundary in v1.0 |
| --- | --- | --- |
| **`SLIP-SPV` (Tier-2 SPV)** | Multi-page `SegWitNameUpdateProof`, `NameHistoryCursor`, and optional Tier-2 SPV ticket verification *(distinct from the low-level `CAuxPow` header helper retained only if exercised by wire tests)* | Tier-1 read-only node + pruned sidecar (`SPEC-02 §1.1`) remains the v1.0 ledger observation standard; Tier-2 objects fail closed (`ACTION_UNSUPPORTED` / `WIRE_TYPE`). |
| **`SLIP-CIVIL` (Civil Registry & Guardianship)** | `SPEC-04` civil ward/minor capacity, calendar majority `T`, Path-1/Path-2 emancipation, 8-slot guardian roster, `0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x10`/`0x12`/`0x13` ward machinery | Historical `draft.28` `link.origin` names and unimplemented civil opcodes MUST fail closed explicitly (never silently treated as autonomous or bypassed via a naive opcode-range hack!). Non-civil controller delegation is modeled cleanly in Core via `managed-by` + `ControllerRecord`. |
| **`SLIP-ARBITRATION` (Judicial Verdicts)** | `seallink-verdict/1` evidentiary rulings and moderator/arbiter neutrality cascades | Contracts retain cooperative and script-derived `0x08` termination in `contracts-v1`; third-party judicial rulings defer to `SLIP-ARBITRATION`. |

> **Vector Preservation Discipline:** Existing `draft.28` (`v1`) vectors are NEVER silently deleted during `draft.29` refactoring. Every case moved to a module or superseded by `v2` is recorded in an explicit predecessor-to-successor migration map, and every `draft.29` PR adds paired positive and negative vectors covering its new invariants.

---

### 4.2 PQC-First Cryptography & Wire Format (`seallink_v2`)

1. **Mandatory Core PQ Minimum (2 Orthogonal NIST Category 3 Families):**
   - **`ml-dsa-65`** (NIST FIPS 204, lattice-based): primary everyday L2 authority (grants, invocations, receipts, statements, releases, notary acts, operational roles).
   - **`slh-dsa-sha2-192s`** (NIST FIPS 205 §11.2.2, stateless hash-based using SHA-256 and SHA-512; zero lattice assumption): cold long-lived `controller_policy` and `recovery_policy` roots.
2. **Full 7-Algorithm PQ / Hybrid Registry (`registry/crypto-algorithms.json`):**
   - Core MTI: `ml-dsa-65`, `slh-dsa-sha2-192s`.
   - Module / Optional Registry IDs: `ml-dsa-44`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `p256+ml-dsa-65` (`devices-auth-v1` hardware-backed Secure Enclave / TPM / YubiKey 5 hybrid), `ssh-mldsa44-ed25519` (`devices-auth-v1` OpenSSH 10.6+ composite).
   - Classical `pq_category == 0` algorithms (`bip340`, bare `p256`, bare `ed25519`, `ssh-ed25519`, `fido2-es256/eddsa`) are **FORBIDDEN** for `seallink_v2` authority records; any classical device-only profile in `devices-auth-v1` is strictly bounded (`ceiling <= 1`, zero `risk_class == 1` or `external_mutation` or `discloses_data` authority).
   - **Data-disclosure PQ default:** `mail/read` and `mail/list` carry `discloses_data = true` and require PQ-backed authority by default (dropping the earlier classical exception).
   - **Curator Compatibility:** SealLink's 2-suite Core minimum does NOT weaken Curator Core's 7-suite MTI PQC requirement; Curator's `custody-signer/1` pins `seallink_v2` explicitly with zero fallback to classical `seallink_v1`.
3. **Canonical `seallink_v2` Preimage, Context, & Envelope Layout:**
   - **Canonical payload bytes:** `B = UTF8(JCS(payload))`
   - **Tag digest:** `T = SHA512(ASCII(payload.type))`
   - **Signing digest (`H_tag512`, `64 B`):** `signing_digest = SHA512(T || T || B)`
   - **FIPS 204/205 message & context (pure `ml-dsa-*` / `slh-dsa-*`):** `M = signing_digest` (`64` raw bytes), `ctx = ASCII("seallink-v2:" || alg_id)` *(domain-separated from any `seallink-v1:` context!)*
   - **Object hashes (unchanged `SHA-256` — 256-bit classical / 128-bit Grover 2nd-preimage security):**
     - `object_id = SHA256(B)`
     - `content_addr = SHA256(UTF8(JCS(complete_envelope)))`
     - `target_sha256 = H_tag("seallink-artifact-id/1", UTF8(JCS({"digest", "scheme"})))` *(unchanged across `draft.28` -> `draft.29`!)*
   - **Wire-type versioning:** All changed `draft.29` wire record types take suffix **`/2`** (e.g., `seallink-controller-record/2`, `seallink-manifest/2`, `seallink-grant/2`, `seallink-invocation/2`, `seallink-receipt/2`, `seallink-statement/2`, `seallink-credential-break/2`, `seallink-release/2`, `seallink-notary/2`, `seallink-log-revocation/2`, `seallink-log-reinstatement/2`). Never infer wire version from key length.
   - **Single `policy` + `role_policy_sha256` + indexed `sigs[].i`:**
     - Signatures use strictly ascending indexed entries `sigs: [{"i": <uint53>, "sig": "<canonical-base64url>"}]` (`0 <= i < len(policy.pks)`, envelope DoS ceiling `sum(len(sigs)) <= 24`).
     - Role-issued envelopes carry ONE copy of the verified `policy` at envelope level and bind `role_policy_sha256` inside `payload` (eliminating policy duplication; in our measured `16-of-16 ML-DSA-65` reference fixture, the single-policy layout measures `113,332 B <= 131,072 B`, treated strictly as a fixture measurement rather than a universal upper bound over arbitrary payloads).
4. **Honest L1 Security Terminology — *Reduced-Exposure Rolling Custody*:**
   - SealLink **NEVER** claims "Zero-Exposure" on Namecoin `nc28.0`. Namecoin L1 spend scripts remain classical `secp256k1` (`P2WPKH` / `P2WSH`).
   - **Narrow honest guarantee:** Rolling Custody eliminates long-lived reused exposed L1 public keys by rotating the Namecoin output script on routine updates while binding every material control, role, and manifest authorization to off-chain PQ proofs (`ControllerRecord/2`, `CredentialBreak/2`). Mempool frontrunning and Namecoin L1 consensus disruption remain explicitly documented L1 threat boundaries; neither can forge an off-chain PQ transition or steal an `actor_id`'s `controller_epoch` without compromising `controller_policy` or `recovery_policy`.

---

### 4.3 Three-Entity Controller Continuity (`actor_id` × `controller_epoch` × `controller_policy`) & Nested `name_value v2`

#### A. Separation of Three Distinct Entities

| Entity | Meaning | Derivation / Format | When It Changes |
| --- | --- | --- | --- |
| **`actor_id`** | Who the actor is over its lifetime | Non-self-referential genesis hash: `H_tag("seallink-actor-id/2", UTF8(JCS(genesis_preimage)))` (`Hex64`), where `genesis_preimage` commits to `{controller_policy_sha256, created_at, genesis, genesis_nonce, network, recovery_policy_sha256}` (`recovery_policy_sha256` is mandatory `Hex64`; canonical `v2` `network = "namecoin:main"` on Namecoin mainnet; aliases like `"main"` rejected at the `v2` signed boundary; strictly excludes `actor_id`, `signatures`, `prev_ctrl_id`, `role_policies_sha256`, and mutable names; `created_at` is a declared UTC epoch-second value with no independent evidentiary authority) | **Never** during the actor's lifetime *(preserved across rotations and future ledger migrations via explicit mapping to original `(network, genesis)`)* |
| **`controller_epoch`** | Which period of controlling authority the actor is currently in | `PositiveUint53` (`1, 2, ...`), monotonically increasing | **ONLY** upon change of controlling party or recovery of compromised control (`recovery_policy` takeover) |
| **`controller_policy`** | Which PQ threshold key policy currently authorizes control operations | PQ `ThresholdPolicy` (`pq_category >= 1`, `ml-dsa-65` / `slh-dsa-sha2-192s`) committed via `controller_policy_sha256` inside `ControllerRecord/2` | Upon planned key rotation by the same controller (epoch preserved) OR upon epoch transition |

#### B. Nested Compact `name_value v2` (98 B without a manifest, 181–196 B with one) & Activation Paths

```json
{"link":{"c":"r","ctrl":"<64-lowercase-hex-ControllerRecord-object-id>","v":2},"m":{"h":"<64-lowercase-hex-manifest-content-addr>","s":1}}
```

- **Canonical JCS byte length:** **`181 B`** at `s = 1`, **`196 B`** at `s = 9007199254740991` (`< 38%` of Namecoin's `520 B` budget, leaving `324–339 B` for DNS/`nostr`/owner keys under `SL-IDEN-002`).
- **Discriminator fields inside `link`:** `v = 2` (protocol name-value version), `c = "r"` (rolling-custody mode), `ctrl` (`SHA-256` **`object_id`** of the active `seallink-controller-record/2` payload — a deliberate departure from signed-envelope `content_addr` pinning; verifiers MUST still retrieve and verify the complete signed `ControllerRecord/2` envelope independently, using `content_addr` to address exact signed bytes).
- **Two explicit activation paths (reconciling new genesis vs. `v1` upgrade):**
  - **Path A — New `v2` Actor Genesis:** `OP_NAME_FIRSTUPDATE` writes `{"link":{"c":"r","ctrl":"<obj_id(CR_1)>","v":2},...}` directly, activating `v2` rolling custody from genesis with zero classical `v1` phase.
  - **Path B — Upgrading an Existing `v1` Registration:** An existing classical `draft.28` (`v1`) registration activates `v2` rolling custody via a subsequent `SIGHASH_ALL` spend by the previous owner, retaining or rotating the script and committing `link.v = 2`, `link.c = "r"`, and `link.ctrl = obj_id(CR_1)` (preserving the earlier `v4` transition rule for pre-existing registrations while leaving historical `v1` bytes untouched).
- **Verified fail-closed against `draft.28` readers:** Because `draft.28` `schemas/name-value.schema.json` enforces `"additionalProperties": false` inside `properties.link`, legacy readers reject `{"link":{"c":"r","ctrl":"...","v":2},...}` at schema validation (`WIRE_MEMBER`) and in `Tier1Verifier.resolve_name` (`NAME_VALUE_INVALID`). In addition, `v2` readers MUST explicitly select profile `seallink_v2` and MUST NEVER silently retry a failed `v2` value as `v1`.
- **Manifest authorization invariant:** Reusing an unchanged `ctrl` hash proves ONLY that `ControllerRecord` did not change; it supplies **zero** authorization for a modified manifest head `m`. Every new `m` MUST be validly signed under the active scoped operating policy committed by `ControllerRecord.role_policies_sha256`.

#### C. Authoritative 10-Row Lifecycle Transition Table

| # | Lifecycle Event | L1 On-Chain Change | Required Off-Chain PQ Proof | `actor_id` | `controller_epoch` | Effect on Existing Grants, Affiliations & Historical Receipts |
| -: | --- | --- | --- | :---: | :---: | --- |
| 1 | **Actor Genesis (Path A) / `v1 -> v2` Upgrade (Path B)** | Path A: `OP_NAME_FIRSTUPDATE` with `link.v=2`, `c="r"`, `ctrl = obj_id(CR_1)`; Path B: subsequent owner-authored `OP_NAME_UPDATE` from an existing `v1` registration | `CR_1` (the **first** record: `controller_epoch=1` AND **`prev_ctrl_id` omitted** — never literal `null`, which fails `SL-WIRE-004` `WIRE_VALUE`; note `controller_epoch == 1` alone does NOT identify genesis — subsequent epoch-1 planned-rotation records `CR_2+` MUST carry `prev_ctrl_id = obj_id(CR_{k-1})`) signed by initial `controller_policy` | Created (`H_tag`) | `1` | Establishes actor identity and initial role policies |
| 2 | **Routine lease renewal** | Spend the immediately preceding name output with `SIGHASH_ALL` and rotate its native SegWit v0 script. Keep `ctrl` and `m`. | No new PQ signature | Unchanged | Unchanged | Same-script reuse suspends new reliance. A valid rolling spend restores it without accepting the suspended update's pins. |
| 3 | **Manifest update** | Advance `m`, keep `ctrl`. | New `Manifest/2` signed by the active manifest policy | Unchanged | Unchanged | Retain the registration sequence watermark across omission, role rotation and epoch changes. |
| 4 | **Planned key rotation** | Advance `link.ctrl` to a successor record. | Current A signs and distinct B supplies detached `successor_acceptance`. Preserve R. | Unchanged | Unchanged | Preserve compatible grants and historical receipts. |
| 5 | **Scoped policy rotation** | Advance `link.ctrl` and `role_policies_sha256`. | Current A signs. Preserve R. | Unchanged | Unchanged | Only the rotated role changes. |
| 6 | **Scoped compromise** | Publish a 50-byte `0x0b` version 2 frame. | Active A or R signs `seallink-credential-break/2`. | Unchanged | Unchanged | Close the named role and broken policy from the signed cutoff. Other roles remain independent. |
| 7a | **Internal handover** | Advance `link.ctrl` once. | Current A signs and distinct B accepts. R remains the custodian, disclosed to both parties. | Unchanged | +1 | Prior-epoch grants require reauthorization. Preserve historical receipts. |
| 7b | **Full ownership transfer** | Advance `link.ctrl` once, replacing R with R′ in the same record. | Current A signs, prior R supplies detached `recovery_consent` and distinct B supplies detached `successor_acceptance` committing R′. | Unchanged | +1 | Prior R permanently loses recovery and retirement authority. Preserve historical receipts. |
| 8 | **Compromised-control recovery** | Advance `link.ctrl` after or atomically with a confirmed `0x0b(control)` closing A. | Active R signs and distinct B accepts. R may retain or replace the cold policy. | Unchanged | +1 | The verified break must already be confirmed and effective by this update. Prior-epoch authority expires. |
| 9 | **Unavailable evidence** | Observe a required commitment without a retrievable proof. | Missing record, map, break, acceptance or consent | Unchanged | Unverified | `CONTROLLER_PROOF_UNAVAILABLE` suspends new reliance. Absence neither establishes compromise nor erases a durable closure. |
| 10 | **Voluntary retirement** | Anchor the next `ControllerRecord/2` with `terminated: true` through `link.ctrl`. | Only active cold R signs the primary record. | Unchanged | Frozen | `SUBJECT_ENDED` from confirmation. Preserve earlier evidence and authenticated close or reconcile paths. The v1 `0x09` action is unchanged. |

A denotes operational control, B its successor, and R the cold recovery authority. Every epoch increment MUST replace A with a distinct B and carry B's acceptance of the exact proposed payload. Acceptance proves consent to that record, without proving current signer availability. Losing R permanently forecloses both voluntary retirement (Row 10) and full ownership transfer (Row 7b). Agent rental uses grants and sessions only. It never changes `controller_epoch`.

The executable rules are SPEC-02 §§9–10 and SPEC-03 §§9–12. A same-epoch change of R is invalid. An A-signed increment that changes R requires R's detached consent. Recovery by R requires a verified control break. These authorities remain separate even when an update and a break confirm together.

---

## 5. Consequences, Trade-offs, & Verification Plan

### Owner amendment of 2026-12-17

Commit the **complete signed envelope** at every signed product anchor. Retain the payload ID for logical identity and withdrawal across signer subsets. Controller links and version-2 breaks remain payload commitments. See SPEC-02 §11.

A controller or active recovery policy may sign a log-seal freeze under the existing version-2 break opcode. Check its scope against authenticated handover ancestry and checkpoint time. Preserve distinct journal records for issuer policy breaks, log-seal freezes and proven fraud. See SPEC-05 §13.

### Benefits
- **Dramatically smaller mandatory Core:** New clean-room Go, Rust, and TypeScript implementations target 3 crisp blocks instead of civil guardianship, optional multi-page SPV, judicial verdicts, and delegation pools.
- **Quantum-resilient Day-1 authority:** Eliminates classical ECC exposure on every v1.0 protocol signature before 2027 migration deadlines while keeping the measured `16-of-16 ML-DSA-65` reference fixture at `113,332 B <= 131,072 B`.
- **TLA+-isomorphic core state machines:** Separating `actor_id` / `controller_epoch` / `controller_policy` and removing entangled civil guardianship unlocks direct model-checking in `formal/tla/` (`FencedJournal.tla`, `ControllerContinuity.tla`, `LogHandover.tla`, `GrantAffiliation.tla`).
- **Zero-collision Curator v2 integration:** Shared `ArtifactIdentity`, orthogonal `seallink-artifact-v1` vs `seallink-authority-v1`, non-colliding record types, and uniform `evidence_mode` / `affiliation_ref` contracts.

### Costs / Accepted Limits
- **Larger L2 signatures:** `ML-DSA-65` (`3,309 B`) and `SLH-DSA-SHA2-192s` (`16,224 B`) increase off-chain envelope sizes vs `64 B` BIP-340; mitigated by single-copy `policy` + `role_policy_sha256` and indexed `sigs[].i`.
- **Off-chain PQ proof availability dependency:** Because Namecoin's `520 B` budget cannot hold PQ signatures on-chain, verifying controller transitions and `0x0b` breaks depends on retrieving off-chain PQ documents (via issuer, mirrors, or presenter bundles), failing closed to `Unavailable` when absent.
- **Breaking wire transition from `draft.28` (`v1`) to `draft.29` (`v2`):** Mitigated by archiving `v1.0.0-draft.28` cleanly as the final classical baseline, using `/2` wire types and nested `link.v = 2`, and maintaining explicit fixture migration maps.

### Implementation roadmap (`v1.0.0-draft.29`)

**Owner-ratified roadmap amendment (2026-12-16).** Stage 4 now has three ordered pull requests. The qualification boundary follows [CONFORMANCE §4](../CONFORMANCE.md). Mandatory independent Go and Rust clean-room qualification at **100.00%** moves from draft.29 PR 5 to the `v1.0.0-rc1` release gate. Preserve the pinned reader inputs, canonical transcripts, implementer attestation checks and live evidence required there. This staging decision conveys no live interoperability or release qualification.

Every PR below MUST ship with **both positive and negative conformance vectors** and green CI before the next PR merges:

1. **PR 1 (Architecture & Joint Interop Freeze):** `ADR-039`, `decisions/README.md`, `CONFORMANCE.md` layered taxonomy & `registry/modules.json` DAG (`42` normative files), `SPEC-00` Actor/Controller model & 10-row transition table, `OPEN-QUESTIONS.md` deferred SLIPs, `guides/GUIDE-03-curator-v2-interop.md`, and frozen **Joint ADRs 1–5** prerequisite golden fixtures (`ArtifactIdentity`, nested `name_value v2`, `seallink_v2` `H_tag512` preimage, `actor_id` genesis derivation + epoch-1 rotation chain, and paired Joint ADR 5 `evidence_mode` policy-shape controls).
2. **PR 2 (PQC Wire & `seallink_v2` Crypto):** `SPEC-01`, `registry/crypto-algorithms.json`, `registry/object-types.json` (`/2`), `H_tag512`, `ctx = "seallink-v2:" || alg`, indexed `sigs[].i`, single `policy` + `role_policy_sha256`, `ml-dsa-65` + `slh-dsa-sha2-192s` Core + 7-suite registry, and real signed golden vectors for Curator `14B`.
3. **PR 3 (Controller Continuity, Rolling Custody, & PQ `0x0b`):** `SPEC-02`, `SPEC-03`, `ControllerRecord/2`, nested `name_value v2` verifier, PQ-authenticated `0x0b` `CredentialBreak/2`, `Unavailable` proof-availability handling, and explicit fail-closed historical `link.origin` refusal.
4. **Staged delivery of authority and products**
   - **PR 4A** completes all twelve mandatory Core types. It delivers salted sets, current certificate selection, bilateral management, direct private disclosure, grant affiliation, public KEM pins, and a separately fenced journal with reconcilable uncertain receipts. Management needs current evidence on both sides and conveys no execution rights. The pre-migration module registry stays intact.
   - **PR 4B** implements the eight product modules, including the newly separated `notarization-v1`, with a 12-node graph. The two constructor controls migrate from 28 to 32 and from 15 to 23 checks. The original ten explicit selector checks stay byte-exact.
   - **PR 4C** completes all four Curator 14B convergence fields, linked `release/2` and `notary/2` evidence and `guides/GUIDE-02-protocol-scenarios.md`.
5. **PR 5** closes `v1.0.0-draft.29` on the Python reference, `formal/tla/` models with trace replay, live two-node Namecoin `nc28.0` regtest and all seven cross-repository Curator 14B acceptance families.

---

## 6. Reconsideration / Evolution Path (`v2` / SLIP)

- New PQ algorithm families (e.g., Falcon / FN-DSA, stateful XMSS, PQ-FIDO2 COSE `-49`) can be added via `registry/crypto-algorithms.json` without changing the `seallink_v2` preimage formula or `ControllerRecord/2` structure.
- Deferred subsystems (`SLIP-SPV`, `SLIP-CIVIL`, `SLIP-ARBITRATION`) re-enter strictly as independent optional SLIP modules with zero expansion of mandatory Lean Core.
- Replacing Namecoin with a future native post-quantum L1 ledger requires ONLY a new `LedgerBindingProfile` (`ADR-001`) while keeping `actor_id` derivation structure, `ControllerRecord/2`, `seallink_v2`, and all Core/module schemas intact.
