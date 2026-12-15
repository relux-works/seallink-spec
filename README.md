# SealLink Protocol Specification

**Version:** `1.0.0-draft.29`

**Status:** Draft.29 PR 1 architecture and interoperability prerequisite freeze

**Evidence / Maturity:** Active `seallink_v1`: `vectors` for SPEC-01 through SPEC-07 and the three decided profiles. SPEC-00 remains `prose`.

**Authors:** Ivan Oparin, Alexey Grigorev  
**License:** Prose under CC BY 4.0; registries, schemas, vectors, and tooling under MIT ([LICENSE.md](LICENSE.md)).

> **Web Edition & Release Bundles:** Browse the rendered HTML / Print-to-PDF edition and live `$id` JSON Schemas at **[seallink.org](https://seallink.org/)**, or download the compiled single-file Markdown and HTML bundles with SHA-256 checksums from [GitHub Releases](https://github.com/relux-works/seallink-spec/releases). *(Note: For byte-exact SHA-256 verification of the standalone `.html` bundle, verify the signed GitHub Release asset rather than the live CDN URL, because Cloudflare edge proxies may inject analytics/optimization tags into HTML responses; `.md`, `.json`, and `.schema.json` artifacts match byte-for-byte on both endpoints.)*

---

## Draft.29 PR 1 scope

PR 1 freezes the [Lean Core, controller continuity and Joint ADRs 1–5 contract](spec/SPEC-00-architecture.md), adds the [module dependency SSOT](registry/modules.json), and preserves the entire draft.28 `seallink_v1` runtime corpus. The exact normative inventory is 42 files: 11 registries and 17 schemas (28 JSON files), with 11 maturity documents and 11 vector suites unchanged. Target `seallink_v2` capabilities remain `proposed` / `unimplemented`.

[ADR-039](decisions/ADR-039-lean-core-pqc-first-and-controller-continuity.md) records the architecture; the [Curator interop guide](guides/GUIDE-03-curator-v2-interop.md) preserves the ratified Joint ADR attachment, and the [generated prerequisite JSON](conformance/joint-interop-v2-prereq.json) projects pinned positive/negative suite cases with a byte-equality gate. These checks cover prerequisite bytes and shapes, legacy refusals and dependency isolation. They do not establish live PQ verification, live Curator draft.14B interoperability or rc1 readiness. PR 2 adds PQC signing, PR 3 controller verification, PR 4 affiliation/product modules/evidence, and PR 5 independent qualification, TLA+, regtest and seven cross-repository acceptance families.

## Design Rationale

**Why SealLink Exists (and Why a Decentralized Ledger):**
SealLink began with a concrete engineering problem: how to build a safe **delegation and trust layer** between parties who do not necessarily trust each other — and between the autonomous agents acting on their behalf. We expect an agentic internet and economy where individuals and organizations do not merely use one assistant each, but orchestrate vast multi-agent systems spanning **billions to hundreds of billions of entities, credentials, and bounded permissions**. Making the internet natively safe at that scale requires rethinking foundational pillars — identity, authentication, delegated grants, contracts, and verifiable revocation — without a single central gatekeeper. Fifteen years after its invention, blockchain technology remains largely niche outside DeFi; yet **to the best of our knowledge**, globally verifiable identity, non-equivocating revocation, and cryptographic accountability across mutually untrusting actors and agents can only be grounded in cryptography paired with a decentralized ledger.

**Cooperation Across People, Agents, and Institutions:**
Every SealLink primitive is designed symmetrically for cooperation among **people, organizations, and autonomous agents** — person-to-person, person-to-agent, and agent-to-agent alike. While designing a delegation and contract layer for human–agent interaction, a clear insight emerged: such a protocol reaches full expressive power when it can also support the workflows of existing institutions. SealLink provides open cryptographic and ledger rails for sovereign names, powers of attorney (grants), contracts, guardianship quorums, diplomas, licenses, and notarizations — giving courts, notaries, civil registries, universities, corporate security teams, and internet-native communities verifiable, internet-native mechanisms for cooperation and accountability that work alongside existing institutions rather than attempting to replace them.

**Why Namecoin for v1 (and UTXO as the Base Layer):**
SealLink needs only two ledger primitives: **unique human-readable names** and **single-use spends (seals)**. Instead of layering a general-purpose VM and smart contracts onto a stateful account tree, SealLink treats the UTXO ledger itself as one minimal, deterministic state machine. **Namecoin** is the only live chain where name ownership and updates are **validated directly by miner consensus** (not by an external off-chain parser) while being **secured by Bitcoin merge-mining hashpower**. Even without UTXO-set commitments in block headers, consensus-validated names plus `CAuxPow` already give light clients strong SPV guarantees (Tier 2). Because Core is strictly chain-isolated (`SPEC-02 §1.2`), the exact same protocol scales transparently if Namecoin adopts **block-header UTXO commitments (Utreexo)** and larger blocks — or onto a future minimal UTXO chain that fixes the well-understood 15-year Bitcoin/Namecoin edge cases (UTXO commitments, block capacity, PQC signatures) at a fraction of an EVM node's cost.

> **Architecture Decision Records (39 ADRs — Informative):** For the complete architectural history — every key design dilemma, considered alternative, accepted trade-off, and `v2`/SLIP evolution path across `draft.1`–`draft.29` — start at **[`decisions/README.md`](decisions/README.md)** (organized into Chapters A–F, `ADR-001`–`ADR-039`) or browse the web edition at **[seallink.org/decisions/](https://seallink.org/decisions/)**. *(Strictly non-normative and excluded from the normative specification bundles.)*

---

## Overview

The following feature overview describes the preserved active `seallink_v1` runtime; target modular boundaries are described above and in `CONFORMANCE §§1.2–1.4`.

SealLink is an open protocol enabling **intelligent actors — people, organizations, and autonomous software agents** — to register sovereign identities, relationships, contracts, obligations, verifiable credentials, and revocable powers of attorney (grants) so that any verifier can check them independently on its own ledger node without trusting the issuer's server, a central registry, or the message transport.

- **Sovereign Identity:** A name on a public UTXO-and-name ledger (Namecoin Binding Profile v1) binds an actor to its role keys/on-chain role-policy pins, `ScriptPolicy` (`P2WPKH` or native `P2WSH` `m-of-n` multisig), uniform privacy-preserving `origin` commitment, and one `seallink-manifest/1` head with pinned `NamePin` providers.
- **Unified Authorization:** A unilateral, canonically encoded `seallink-grant/1` expresses fine-grained capabilities via a decidable 7-predicate Constraint Algebra (`eq`, `in`, `not_in`, `prefix`, `suffix`, `range`, `hash_eq`) and separate additive `quotas`, with optional bilateral contract binding (`seallink-contract/1`) and bounded depth-2 re-delegation (enforcing whole-parent budget sums and disjoint coin ranges).
- **Issuer-Independent Revocation:** Every revocable authority is tied to an unspent transaction output (a **seal**). Spending the seal closes the authority across observing verifiers at mempool speed with durable local closure — even when the issuer's infrastructure is offline.
- **Origin and Multi-Guardian Quorums:** Eternal `seallink-origin/1` certificates (`person`, `agent`, `organization`) with salted privacy commitments, explicit `BranchKeySpec` authorities (`disposer_pk`/`arbiter_pk`/`challenger_pk` supporting either a single compressed secp256k1 key or compact native `P2WSH` `m-of-n` multisig, `2 <= n <= 5`), authenticated `status_seal` / `roster_seal` / `recovery_seal` continuation spines, single-use name bindings, direct initial (`0x12`) and acyclic two-stage (`0x0d`/`0x0e`) guardianship, roster transitions (`0x0f`), independent per-slot `guardian_approvals[]`, and 4-class linear verifier-derived quorums enforce protocol-level non-autonomy for wards while supporting clean emancipation (calendar majority `T` or confirmed `capacity/1`) and dual-mode name recovery.

---

## Specification Suite

| Document | Scope | Status | Maturity |
| --- | --- | :-: | :-: |
| [SPEC-00-architecture.md](spec/SPEC-00-architecture.md) | Positioning, 8 Core Principles, Actor Ontology, Role Glossary, Governance, Threat Model, References | `decided` | `prose` |
| [SPEC-01-wire-and-crypto.md](spec/SPEC-01-wire-and-crypto.md) | Restricted RFC 8785 JCS, Dual Integers, BIP-340 Tagged Hashes, `SignatureSet` & `guardian_approvals[]` Policy Binding, Salted Disclosure, 7-Predicate Constraint Algebra, Wire Pipeline | `decided` | `vectors` |
| [SPEC-02-ledger-and-names.md](spec/SPEC-02-ledger-and-names.md) | Abstract `ChainView`, Namecoin Binding v1 (`NAME_NEW` / `NAME_FIRSTUPDATE` / `NAME_UPDATE`, CSV/SegWit), `ScriptPolicy`, `SIGHASH_ALL` Writer Check, Freshness, Witness `W`, `SLNK` `OP_RETURN`, Merkle Batch `0x02`, UTXO Seals & TRUC/P2A CPFP | `decided` | `vectors` |
| [SPEC-03-identity-and-custody.md](spec/SPEC-03-identity-and-custody.md) | 520B Name Value (Multi-Role Keys & On-Chain Policy Pins, Uniform `origin` Pin), Key Taxonomy & Cold Reserve, `manifest/1` & Pinned `providers[]`, Entity Card, 4-Channel Cascade, Provisional Onboarding & Name Auth, Owner Control | `decided` | `vectors` |
| [SPEC-04-origin-and-guardianship.md](spec/SPEC-04-origin-and-guardianship.md) | Origin Certificates (Salted Commitments, `status_seal`, `roster_seal`, `disposer_pk`/`arbiter_pk`/`challenger_pk`), Single-Use Name Binding (`binding_mode`), $N$-Slot Guardianship & 4-Class Quorums, Ward Non-Autonomy, Initial (`0x12`) & Two-Stage (`0x0d`/`0x0e`) Activation, Roster Transitions (`0x0f`), Consistency Invariants (`SL-ORIG-016`), Emancipation, `end/1`, Dual-Mode `name_recovery` (`0x10`), Voluntary Autonomous Name Rebinding (`0x13`, `SL-ORIG-017`) | `decided` | `vectors` |
| [SPEC-05-contracts-and-credentials.md](spec/SPEC-05-contracts-and-credentials.md) | N-Party Salted Contracts (`ward_origin_id`, `machine_clause_indices`), Framework Nesting, Confirmed Seal Termination, Symmetric `assent/1` (with `guardian_approvals[]`), Config Hash, Verifiable Credentials (`eternal`/`revocable`/`log_tracked`, `h_c`, `0x0b` `role ∈ {"cred","notary","grant","release","log_seal"}`), General & Artifact Notary Acts, Violation Verdicts, `0x14 LOG_CHECKPOINT` Transparency/Denial Logs (`seq <= 4096`, `TrustedEpochAnchor`, RFC 9162 `checkpoints_root`, Fixed-Depth-256 SMT, 3-Mode `log-fraud/1`) & `seallink-release/1` (`link.release`) | `decided` | `vectors` |
| [SPEC-06-grants-and-delegation.md](spec/SPEC-06-grants-and-delegation.md) | Universal `grant/1` (`executor` vs Stateless `executor_ref`, Seal vs Root `window_only`, Acyclic `single_use` `0x11`, Ward `guardian_approvals[]`), `invocation/1` & `receipt/1`, Depth-2 Re-Delegation (`R8.5`/`R8.6`), Early-Auth Admission Pipeline, Crash-in-Effect-Window `uncertain` Recovery, Bearer Sessions, Anti-Rollback Fenced Journals | `decided` | `vectors` |
| [SPEC-07-services-and-portability.md](spec/SPEC-07-services-and-portability.md) | Sovereign Provider Authority & Pinned TLS Mutual Auth, Replaceable Services & Exclusive Cut-Over (`migration/1`), Federated Screening & Progressive PII Disclosure (Contour A), SLIP Extension Checklists | `decided` | `vectors` |

### Standard Profiles, Governance, SSOT, Vectors, Conformance Evidence, and Guides

- **Standard Profiles ([`profiles/`](profiles/README.md)):**
  - [PROFILE-mail-v1.md](profiles/PROFILE-mail-v1.md) — Sovereign email hosting and delegated mailbox access (`mail/list`, `mail/read`, `mail/send`).
  - [PROFILE-agent-v1.md](profiles/PROFILE-agent-v1.md) — Bounded autonomous agent briefs (`agent/brief`), tool calls (`agent/tool`), contract-bound isolated sessions (`agent/session`), and `strict_drop` guardian message verification (`agent/guardian-message`).
  - [PROFILE-artifact-v1.md](profiles/PROFILE-artifact-v1.md) — Optional module `artifact-notarization`: decentralized artifact notarization & release Gatekeeper (`seallink-ticket/1` over local `ChainView`, `m-of-n` quorum, `inconclusive`, absent-notary `target:` SMT veto, unspent `next_log_vout` head freshness, `TrustedEpochAnchor`, `release_floor`, Linux `FS_IOC_MEASURE_VERITY` `fsverity-sha256`, closed 4-key `DenialKeyStr` `act:`/`rel:`/`cred:`/`target:` provisional gossip deny-wins) and standalone consensus-exact Tier-2 SPV (`seallink-tier2-name-history/1`, unbroken `OP_NAME_FIRSTUPDATE` + `OP_NAME_UPDATE` chain scoped to `key`/`multisig` up to `15-of-15`, cold rotation & legacy registrar `OP_NAME_NEW` parity, `max_tip_age_seconds`, 7-check `SegWitNameUpdateProof` accepting high-S BIP-66 DER, Namecoin `nc28.0` `CAuxPow::check` & `H - 2017` difficulty retarget).
- **Exploratory Draft Extension Profiles — Non-Normative ([`profiles/drafts/`](profiles/drafts/README.md)):**
  - Non-normative `exploratory-draft` blueprints illustrating post-v1.0 SLIP profiles built over Core: [PROFILE-ssh-v1.md](profiles/drafts/PROFILE-ssh-v1.md) (Zero-MITM OpenSSH & grant-gated access), [PROFILE-sso-v1.md](profiles/drafts/PROFILE-sso-v1.md) (OIDC broker & stateless Passkey portal), [PROFILE-payment-v1.md](profiles/drafts/PROFILE-payment-v1.md) (+ [`profiles/drafts/registry/payment-schemes.json`](profiles/drafts/registry/payment-schemes.json) exploratory registry), [PROFILE-e2ee-messaging-v1.md](profiles/drafts/PROFILE-e2ee-messaging-v1.md) (Matrix/XMPP/Signal/Telegram/MLS/OpenPGP/`age`), [PROFILE-social-v1.md](profiles/drafts/PROFILE-social-v1.md) (`SLSC`/Nostr), [PROFILE-domain-binding-v1.md](profiles/drafts/PROFILE-domain-binding-v1.md) (`OQ-004`), [PROFILE-rental-v1.md](profiles/drafts/PROFILE-rental-v1.md) (contract-bound hardware-key access via `sets.auth` + `min_presence`), plus reserved `open` skeletons (`xmpp`, `wallet`, `compute`, `blob`, `names`).
- **Governance & Conformance:**
  - [CONFORMANCE.md](CONFORMANCE.md) — Conformance roles, 5 optional-declaration v1.0 modules (`SPEC-06 §5` Bearer Sessions, `SPEC-07 §2` Service Migration, `SPEC-07 §3` Federated Screening & PII Disclosure, `PROFILE-artifact-v1` Artifact Notarization & Tier-2 SPV, `SPEC-01 §4.1` `webauthn-fido2`), mandatory behavioral invariants, and maturity progression criteria.
  - [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md) — Authoritative registry of all `open` rules, provisional numeric constants, and unprofiled service types.
  - [SLIP-TEMPLATE.md](SLIP-TEMPLATE.md) — SealLink Improvement Proposal template and lifecycle process.
  - [CHANGELOG.md](CHANGELOG.md) — Release history.
  - [`conformance/p2a-regtest/`](conformance/p2a-regtest/) — Reproducible two-node Namecoin Core `nc28.0` `P2A` 1p1c TRUC v3 package-relay positive control and SHA-256 checksums.
  - [Live traces](conformance/traces-regtest/) exercise nine scenarios on two Namecoin Core 28 nodes. The offline self-check verifies the recorded observations and artifact digests.
- **Machine-Readable Registries ([`registry/`](registry/) — exact 11 normative SSOT files):**
  - [`modules.json`](registry/modules.json) — Target seven-product-module DAG, per-operation dependencies, owned object types, deferred SLIPs and explicit active-v1 preservation mapping; target runtime remains proposed/unimplemented.
  - [`object-types.json`](registry/object-types.json) — 39 canonical `seallink-*/1` types (unified `seallink-set-head/1` with `set_kind ∈ {"auth","devices","certs","members"}` and 4 domain-separated leaf types `seallink-{auth,device,cert,member}-entry/1`), byte limits (`seallink-tier2-name-history/1` `4194304` B, `seallink-log-fraud/1` & `seallink-ticket/1` `1048576` B, `seallink-end/1` / `seallink-log-revocation/1` / `seallink-log-reinstatement/1` / `auth-challenge/1` / `auth-upgrade/1` `16384` B, `seallink-member-entry/1` `8192` B), signing roles, and schema links.
  - [`refusal-codes.json`](registry/refusal-codes.json) — 90 deterministic refusal codes (including `LOG_COMPROMISED`, non-closing reversible `LOG_ENTRY_REVOKED`, `ACTION_UNSUPPORTED`, `GRANT_TARGET_UNAUTHORIZED`, `TICKET_PROOF_INVALID`, `ARTIFACT_POLICY_DENIED`) with closure and retryability flags.
  - [`actions.json`](registry/actions.json) — 7 standard profile actions with orthogonal flags (`external_mutation`, `discloses_data`, `quota_consuming`, `allows_executor_ref`, `requires_contract`, `require_seal`), target regexes, and target-authority rules.
  - [`artifact-schemes.json`](registry/artifact-schemes.json) — 5 canonical Core artifact hash schemes (`sha256`, `fsverity-sha256`, `oci-digest-sha256`, `git-tree-sha256`, `apple-cdhash-sha256`) with `target_id_inputs = ["digest", "scheme"]` (strictly excluding `params`).
  - [`opreturn-actions.json`](registry/opreturn-actions.json) — `SLNK` (`534c4e4b`) `OP_RETURN` action bytes (`0x01`–`0x14` incl. 78-byte self-describing `0x0c`, 82-byte self-describing `0x13`, and `0x14` for `notary`/`release`/`cred` logs, `0x06` reserved, `0x15`–`0x1f` strictly `critical_forward_only`, `0x20`–`0x2f` `advisory_ignorable`), locator types (`0x00`, `0x01`, `0x02`, `0x03` `ipfs_cidv1_dag_pb`, `0x04` `bt_v2_private`, `0x05`), and reserved sibling prefix `SLSC` (`534c5343`).
  - [`key-roles.json`](registry/key-roles.json) — 25 actor-agnostic key roles (including `release`, `log_seal`), curves, custody tiers, and signing domain constraints (`nostr` strictly zero-authority; `sets.auth` handles `recipient.mode = "name"`).
  - [`service-types.json`](registry/service-types.json) — 9 standard service types (including `sso`) + reverse-domain extension grammar.
  - [`constraints.json`](registry/constraints.json) — 7 conservative Constraint Algebra predicates, namespaced quota kinds (`seallink/*`), and profile debit/settlement bindings.
  - [`locator-schemes.json`](registry/locator-schemes.json) — Sole SSOT for off-chain `LocatorUri` allowlist (`https`, `blossom`, `ipfs`, `magnet`, `nostr`, `sftp`, `seallink`), 20 forbidden schemes & credential-authority ban, `well_known_max_redirects: 0`, and normative SSRF protection IP ranges.
  - [`crypto-algorithms.json`](registry/crypto-algorithms.json) — Algorithmic-neutrality registry separating the 4 deterministic `mti_v1` signature schemes (`bip340`, `p256`, `ed25519`, `ssh-ed25519`) + supporting primitives (`ecdsa-secp256k1-bip66`, `sha256`, `hash160`, `x25519`, `sha256-spki`, `sha256-fingerprint`) from the 5th optional module `webauthn-fido2` (`fido2-es256`, `fido2-eddsa`) and equal-footing `reserved_optional_module` slots (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`).
- **Formal JSON Schemas ([`schemas/`](schemas/)):** 17 total Draft 2020-12 schemas — 14 closed core wire schemas (`common`, `name-value`, `manifest`, `card`, `origin`, `guardian`, `contract`, `credential`, `grant`, `invocation`, `log`, `profile-mail`, `profile-agent`, `profile-artifact`) + [`schemas/runner-contract.schema.json`](schemas/runner-contract.schema.json) (`15` in `schemas/`) + [`conformance/schemas/chainview.schema.json`](conformance/schemas/chainview.schema.json) & [`conformance/schemas/independent-verification.schema.json`](conformance/schemas/independent-verification.schema.json) (`2` conformance schemas).
- **Executable Conformance Vectors ([`vectors/`](vectors/) — contract documented in [`vectors/RUNNERS.md`](vectors/RUNNERS.md)):**
  - `wire-jcs-and-hashes.json` — Restricted JCS positive/negative, 3 hashes, `clause_hash`, BIP-340 `SignatureSet`, RFC 8032 Ed25519, strict low-S NIST P-256, OpenSSH `ssh-ed25519` (`PROTOCOL.sshsig` 103B preimage + stock `ssh-keygen -Y sign` signature), WebAuthn/CTAP2 `fido2-es256` & `fido2-eddsa` (`UP`/`UV`) golden vectors, plus sparse masked salted Merkle construction vectors for `D = 16, 20, 34` (including indices `> 2^32`).
  - `ledger-scripts-and-opreturn.json` — All 3 Namecoin prefix scripts, all `ScriptPolicy` compilations, BIP-68 CSV `CScriptNum` golden vectors (`16/17/127/128/32767/32768/65535`), `P2A` CPFP (`240`-sat dust floor, mandatory TRUC v3 for zero-fee), `SLNK` `OP_RETURN` hex frames (`0x01`–`0x14`), and 5-leaf Merkle batch `0x02` inclusion proofs.
  - `constraints-and-schemas.json` — All 7 Constraint Algebra predicates (match + narrowing + conservative rejections) and negative schema/semantic fixtures (including `SL-ORIG-016` guardianship consistency, Step 8 uniform `WIRE_MEMBER` + Step 9a/9b deterministic passes, and `disposer_pk` rotation `retain_active` refusal cases).
  - `trace-01-mail-offline-revoke.json` — Executable end-to-end mail trace (offline issuer, `recipient.mode = "name"` via `sets.auth` `AuthEntryProof`, 69B MIME `mail/read` receipt, constraint refusal, mempool seal spend -> `GRANT_CLOSED`).
  - `trace-02-guardian-succession-assent.json` — Executable end-to-end guardianship trace (initial activation `0x12` + domain-separated per-slot guardian assent, halt, acyclic Stage 1 `0x0d` -> Stage 2 `0x0e`, roster `0x0f`, ward contract `ward_origin_id` + `party_id` + `guardian_approvals[]`, co-tenant same-role `party_id` contract assent, and both positive `name_recovery` continuation branches: timely `0x10` restoration of `B_1` and post-delay promotion to `B_3`).
  - `trace-03-delegation-pool-single-use.json` — Executable end-to-end delegation & single-use trace (2 groups sharing 1 pool under R8.5/R8.6, atomic dual-account `own` + `row` multi-quota reservation/settlement & partial-failure rollback, acyclic `0x11` single-use execution, crash-in-effect-window `uncertain` recovery, post-settlement replay idempotency, new-nonce `INVOKE_REPLAY`, issuer revocation -> `GRANT_CLOSED`).
  - `trace-04-agent-guardian-intake.json` — Executable end-to-end `PROFILE-agent-v1` `agent/guardian-message` trace (`strict_drop`, inactive guardian `GUARDIAN_INACTIVE`, downgraded `routine_read` -> `GUARDIAN_QUORUM_UNMET`, valid `effect_grant` + `guardian_approvals[]` -> `ADMIT` + Authority Frame `AgentGuardianMessageResult`).
  - `refusal-coverage-matrix.json` — Executable conformance matrix driving all `90/90` registered refusal codes (`core`: `85`, `artifact-notarization`: `2`, `bearer-sessions`: `1`, `service-migration`: `1`, `federated-screening`: `1`) with Draft 2020-12 schema-validated semantic fixtures through `tools/seallink_verifier.py` and `tools/seallink_ref.py`.
  - The three security conformance shards cover wire and identity, logs and contracts, and grants and sessions. The 55 MiB limit applies separately to each shard. [RUNNERS.md](vectors/RUNNERS.md) defines the eleven-suite runner contract.
- **Informative Guides & Traceability:**
  - [decisions/README.md](decisions/README.md) — **Architecture Decision Records (`ADR-001`–`ADR-039`, Non-Normative)**: master index organized across 6 chapters (A: Architecture & L1 Ledger; B: Wire Format & Crypto; C: Identity & Guardianship; D: Contracts, `0x14` Logs & Tier-2 SPV; E: Grants, Quotas, Journal & Services; F: Profiles, Modularity & Conformance), recording context, rejected alternatives, trade-offs, and `v2`/SLIP paths; also browsable at [seallink.org/decisions/](https://seallink.org/decisions/).
  - [GUIDE-01-custody-and-signers.md](guides/GUIDE-01-custody-and-signers.md) — Hardware/cold custody, "Who needs which roles" operational matrix, `64-hex` vs `{"p": ...}` & no routine `owner_policy` rotation guidance, `ssh-ed25519` 103B `SSHSIG` / optional `webauthn-fido2` (`UP`/`UV`, DER->low-S) signers, `BranchKeySpec` native `P2WSH` `m-of-n` institutional custody, BIP-340 vs ECDSA HSM separation for `cred`/`notary`/`release`/`log_seal`, Namecoin `namepsbt` & `destAddress`, Tier 1 `-txindex=1 -namehistory=1` RPC observation (`tools/nc_rpc_adapter.py`, 9-method `rpcwhitelist`), two-phase crash-safe delegation & restart recovery, Agent Isolation Runtime integration, and TLS SPKI pinning / managed CDN guidance.
  - [archive/rule-inventory.md](archive/rule-inventory.md) — Complete per-rule conformance index covering all 123 declared `SL-*` rules plus migration traceability from the historical draft corpus.

---

## Unit 1 change index

The preserved draft.28 portable baseline has 4,944 rows, including 360 additions since draft.27. Twenty of them cover the pre-merge closure, seven the external audit closure, 44 the second pre-merge round and the last three the external draft.28 audit residuals, all described in the [change log](CHANGELOG.md). The three security shards hold 1,644, 1,516 and 1,206 cases respectively. The [runner contract](vectors/RUNNERS.md) defines the expected verdicts and refusal codes. Current PR 1 adds 111 prerequisite assertions documented in [RUNNERS §5.4](vectors/RUNNERS.md#54-joint-interoperability-architecture-prerequisites-111-rows).

The [change log](CHANGELOG.md) records how removing repeated checks affected verifier site counts. All four site minima exceed their draft.27 values. Detection thresholds are unchanged.

The identifiers below map the draft.27 review inputs to the draft.28 changes. This index describes scope. The pull request records verification results and any outstanding checks.

| Change | Findings | Decision | Scope |
| --- | --- | --- | --- |
| D28-FIX-01 | D28-B01, D28-H01 | | Executable predicate rules and local argument schemas |
| D28-FIX-02 | D28-H02, D28-M01 | | Standalone clauses, signed carriers and identity keys |
| D28-FIX-03 | D28-H27, D28-H28, D28-M07 | D28-FORK-7 | Device set watermarks, owner recovery and endpoint validation |
| D28-FIX-04 | D28-M07 | | Closed schemas and runner inputs |
| D28-FIX-05 | D28-B03, D28-H23, D28-H26, D28-M06 | | Output observations, role retirement and custody |
| D28-FIX-06 | D28-H24 | | Cold observer lineage, spend and block checks |
| D28-FIX-07 | D28-H25, D28-M06 | | Witness binding and continuity between SPV pages |
| D28-FIX-08 | D28-B12, D28-B14, D28-H11, D28-M04 | | Rebind and recovery promotion |
| D28-FIX-09 | D28-B13, D28-H08 | D28-FORK-4 | Capacity timing and childhood key history |
| D28-FIX-10 | D28-H09, D28-H10, D28-H12, D28-M04 | | Roster delay and durable guardian closures |
| D28-FIX-11 | D28-B05, D28-H04, D28-H05, D28-M02 | D28-FORK-1 | Contract formation, neutrality and termination |
| D28-FIX-12 | D28-B06, D28-B07, D28-B08, D28-B09, D28-B10, D28-H06, D28-H07 | D28-FORK-2 | Historical signing policies and checkpoint continuity |
| D28-FIX-13 | D28-B11, D28-M03 | | Release gossip and reinstatement |
| D28-FIX-14 | D28-B02, D28-H13, D28-H14, D28-H15, D28-H16, D28-H17 | D28-FORK-5 | Settlement reconciliation, recovery and deferred journal writes |
| D28-FIX-15 | D28-H18, D28-H22, D28-M05 | D28-FORK-6 | Deterministic delegation budget, mailbox pins and halt accounting |
| D28-FIX-16 | D28-H19, D28-H20 | D28-FORK-8 | Session authorization and module gates |
| D28-FIX-17 | D28-B04, D28-H03, D28-H21 | D28-FORK-3, D28-FORK-9 | Confirmed migration spends and metered federation |
| D28-FIX-18 | D28-H29, D28-M08 | D28-FORK-10 | Release promotion, attestation checks and site rendering |
| D28-FIX-19 | Cross-cutting | | Targeted regression vectors across the existing eleven suites |
| D28-FIX-20 | Cross-cutting | | Version metadata, conformance floors and live trace evidence |
| D28-FIX-21 | External audit BUG-004–006, 009, 010, 012, 013, 015–033; SBUG-002–005, 007, 009, 012–014, 016–020 | BUG-007 WONTFIX (D18-H13) | Migration staging, Tier-2 snapshots, wire type order, release gate, cold observer, traces and harnesses |
| D28-FIX-22 | Pre-merge round 2: RT-B blockers, high, medium and low items (H-S1-01–H-S6-15, NB-*, C-S3-04); SWARM tier-2 and listed tier-3 items; PRERC1 H-01–H-04, M-01–M-03, L-01; SBUG-011, SBUG-015, BUG-002 | D28P2-FORK-1–D28P2-FORK-12 | Statement heads, wire and SSRF, Tier-2 SPV, ledger, cold observer, origin automaton, guardian slots, logs, contracts, journal, sessions, release gate and site |
| D28-FIX-23 | External draft.28 audit residuals BUG-003, SBUG-D28-001, BUG-D28-001, BUG-D28-012 | | Guardian seal key schema at Step 8, rotated guardian tenures in neutrality, pre-chain window_only proof path members |

## Automated Verification and Release Bundles

> **Reference tooling, not production code.** The Python scripts in `tools/`, including `tools/seallink_ref.py` and `tools/seallink_verifier.py`, exist for reference checks, conformance, regtest traces and release gates.
> Their cryptography is pure Python and runs in variable time.
> Production systems must use independent clean-room, constant-time implementations in a compiled language such as Go or Rust.

Run `python3 -m pip install --require-hashes -r tools/requirements-ci.txt` inside an isolated Python environment. Run `python3 -I tools/gen_vectors.py` to regenerate the eleven JSON suites in `vectors/`. `gen_vectors.py` also writes the generated handoff `conformance/joint-interop-v2-prereq.json` from the two pinned suites `vectors/wire-jcs-and-hashes.json` and `vectors/constraints-and-schemas.json`. The generator calls `tools/build_draft28_suite.py` through the security suite builder. The identity, origin and journal batches live in `tools/build_draft28_identity.py`, `tools/build_draft28_origins.py` and `tools/build_draft28_journal.py`. The pre-merge closure controls live in `tools/build_draft28_closure.py`, `tools/build_draft28_closure_identity.py` and `tools/build_draft28_closure_logs.py`. The external audit regressions are the last group in `tools/build_draft28_suite.py`. They reuse the same runner and generate no additional suites. Run `python3 -I tools/verify_rc1_gate.py --self-test` to check the release gate with temporary signing identities. The self-tests for `tools/seallink_ref.py` and `tools/nc_rpc_adapter.py` run with `python3 <path> --self-test` and report on stdout. Run `python3 -I tools/build_site.py --version v1.0.0-draft.29 --archive-tags none --out site` for a local preview in `site/`. See [the trace instructions](conformance/traces-regtest/README.md) for node setup and artifact paths.

`tools/speclint.py --strict` also checks the target module DAG and transitive independence, executes the paired Joint ADR prerequisite controls, and byte-compares `conformance/joint-interop-v2-prereq.json` to the pinned suite projection. The guide and JSON are published by `tools/build_site.py` alongside GUIDE-01, with output in `site/`; `tools/build_bundle.py --check` checks deterministic bundle generation and the exact 11-registry set. The RC gate (`tools/verify_rc1_gate.py`) owns the exact 42-file normative inventory check.

Run the specification linter (validating the exact 11 normative registries, `SL-ARCH-010` prose-vs-registry/schema parity, cross-registry signer coherence, rule uniqueness, Draft 2020-12 metaschemas, closed `ChainViewSnapshot` / `runner-contract` / emitted `JournalEntry` schema validity, `tools/nc_rpc_adapter.py` offline self-test, cryptographic verification, live execution of every trace, all `90/90` refusal codes, all `39/39` object types, and verifier-check mutation self-tests), triple-file multi-operator mutation audits, and the single-file bundle check locally:

```bash
python3 -I tools/speclint.py --strict --require-jsonschema
python3 -I tools/mutation_audit.py --target all --mode refusal-return --strict-semantic --min-kill-pct 100
python3 -I tools/mutation_audit.py --target all --mode wrong-code --strict-semantic --min-kill-pct 100
python3 -I tools/mutation_audit.py --target all --mode boundary --strict-semantic --min-kill-pct 100
python3 -I tools/mutation_audit.py --target all --mode logic --strict-semantic --min-kill-pct 100
python3 -I tools/mutation_audit.py --target verifier --mode all --strict-semantic --vectors-only
python3 -I tools/mutation_audit.py --target ref --mode all --strict-semantic --vectors-only
python3 -I tools/build_bundle.py --version v1.0.0-draft.29 --check
```

Pushing a signed release tag (`v*`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which fetches `refs/heads/main` into an explicit tag-immune `refs/seallink/trusted-main` ref (rejecting any shadow `refs/tags/origin/*`), verifies the tag signature against `refs/seallink/trusted-main:ALLOWED_SIGNERS`, runs the full lint and triple-file 4-mode (`verifier`, `ref`) / 3-mode (`adapter`) strict-semantic mutation audit matrix (`refusal-return`, `wrong-code`, `boundary`, `logic` across `seallink_verifier.py` and `seallink_ref.py`; `refusal-return`, `boundary`, `logic` across `nc_rpc_adapter.py`), compiles the entire specification into deterministic Markdown and standalone HTML bundles (`seallink-spec-<tag>.{md,html}` + `.sha256`), publishes a GitHub Release, and only after all gates and publication pass triggers [`.github/workflows/deploy-site.yml`](.github/workflows/deploy-site.yml) to deploy `seallink.org` automatically.
