# SPEC-00: SealLink Architecture, Ontology, and Governance

- **Version:** `1.0.0-draft.29`
- **Status:** `decided` (normative rules tagged `decided` or `open`; open items tracked in `OPEN-QUESTIONS.md`)
- **Evidence / Maturity:** `prose`
- **Authors:** Ivan Oparin, Alexey Grigorev
- **Normative Language:** RFC 2119 and RFC 8174 (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY`)
- **Conformance:** `CONFORMANCE.md`

---

> **Draft.29 PR 4A applicability (`decided`).** The default remains `seallink_v1` with `core` alone. Explicit `seallink_v2` enables the twelve Core types, the controller history in §9, public pin validation in SPEC-01 §§7.1–7.2, the single-use rules in SPEC-02 §6.2, identity and relationships in SPEC-03 §§9–14 and direct authority in SPEC-06 §§9–11. A signed snapshot alone cannot select a current key or authorize execution. All 5,879 PR 3 rows remain binding.

## Why SealLink

**Why SealLink Exists (and Why a Decentralized Ledger):**
SealLink began with a concrete engineering problem: how to build a safe **delegation and trust layer** between parties who do not necessarily trust each other — and between the autonomous agents acting on their behalf. We expect an agentic internet and economy where individuals and organizations do not merely use one assistant each, but orchestrate vast multi-agent systems spanning **billions to hundreds of billions of entities, credentials, and bounded permissions**. Making the internet natively safe at that scale requires rethinking foundational pillars — identity, authentication, delegated grants, contracts, and verifiable revocation — without a single central gatekeeper. Fifteen years after its invention, blockchain technology remains largely niche outside DeFi; yet **to the best of our knowledge**, globally verifiable identity, non-equivocating revocation, and cryptographic accountability across mutually untrusting actors and agents can only be grounded in cryptography paired with a decentralized ledger.

**Cooperation Across People, Agents, and Institutions:**
Every SealLink primitive is designed symmetrically for cooperation among **people, organizations, and autonomous agents** — person-to-person, person-to-agent, and agent-to-agent alike. While designing a delegation and contract layer for human–agent interaction, a clear insight emerged: such a protocol reaches full expressive power when it can also support the workflows of existing institutions. SealLink provides open cryptographic and ledger rails for sovereign names, powers of attorney (grants), contracts, guardianship quorums, diplomas, licenses, and notarizations — giving courts, notaries, civil registries, universities, corporate security teams, and internet-native communities verifiable, internet-native mechanisms for cooperation and accountability that work alongside existing institutions rather than attempting to replace them.

**Why Namecoin for v1 (and UTXO as the Base Layer):**
SealLink needs only two ledger primitives: **unique human-readable names** and **single-use spends (seals)**. Instead of layering a general-purpose VM and smart contracts onto a stateful account tree, SealLink treats the UTXO ledger itself as one minimal, deterministic state machine. **Namecoin** is the only live chain where name ownership and updates are **validated directly by miner consensus** (not by an external off-chain parser) while being **secured by Bitcoin merge-mining hashpower**. Even without UTXO-set commitments in block headers, consensus-validated names plus `CAuxPow` already give light clients strong SPV guarantees (Tier 2). Because Core is strictly chain-isolated (`SPEC-02 §1.2`), the exact same protocol scales transparently if Namecoin adopts **block-header UTXO commitments (Utreexo)** and larger blocks — or onto a future minimal UTXO chain that fixes the well-understood 15-year Bitcoin/Namecoin edge cases (UTXO commitments, block capacity, PQC signatures) at a fraction of an EVM node's cost.

---

## 1. Abstract and Positioning

SealLink is a protocol that enables intelligent actors — **people, organizations, and autonomous software agents** — to register sovereign identities, relationships, contracts, obligations, verifiable credentials, and revocable powers of attorney (grants) so that any verifier can validate them independently on its own ledger node without trusting the issuer's server, a central registry, or the message transport.

A name on a public UTXO-and-name ledger binds an actor to its cryptographic role keys and policies. A canonically encoded, cryptographically signed document expresses a relationship or capability. Every revocable relationship is bound to an unspent transaction output (a **seal**); spending that seal terminates the relationship across all observing verifiers without contacting the issuer's infrastructure.

### 1.1 Non-Goals and Institutional Boundaries

SealLink defines exact boundaries for what cryptography can and cannot establish:

- **Does not replace legal institutions.** A civil registry, licensed notary, court, or corporate registrar is represented as an actor with a name and keys. Whether to trust a given notary or registry is strictly a local verifier policy choice.
- **Does not prove ground truth or legal validity.** SealLink proves who signed what, under which authority chain, and when it was anchored or revoked. Real-world birth, consent free of coercion, and judicial fairness remain outside the protocol.
- **Does not mandate key storage, message transport, or agent OS isolation.** Hardware enclaves, personal key services, Nostr/Matrix/XMPP transports, and agent isolation runtimes (such as Swarma Runtime) are external specifications consuming SealLink (`guides/GUIDE-01-custody-and-signers.md`).
- **Does not hard-code one blockchain.** Core semantics depend on an abstract ledger interface (`ChainView`, `SPEC-02`); Namecoin is Binding Profile v1.
- **One-way legal capacity model.** In v1.0, legal capacity transitions at most once (`ward` -> `autonomous`). Adult conservatorship or reversible capacity states are outside v1.0 scope.

---

## 2. The Eight Core Principles

Every conforming SealLink implementation and extension profile **MUST** uphold these eight invariants:

| Rule ID | State | Principle |
| --- | --- | --- |
| `SL-ARCH-001` | `decided` | **Independent Verification.** The party executing an effect or relying on a claim MUST verify every identity, chain history, anchor, and seal on its own ledger view. Pins MUST come from local verifier configuration, never from presenter-supplied input. |
| `SL-ARCH-002` | `decided` | **Three-Valued Verdict Semantics & Explicit Journal Effects.** Every verification produces a deterministic 3-tuple `(verdict, refusal_code, durable_journal_effects)` where `verdict` is `Admit`, `Refuse` (non-closing; transient or invalid presentation, zero closure written — including reversible `LOG_ENTRY_REVOKED`), or `Close` (permanent, durably journaled closure written BEFORE returning the refusal, e.g. a revocation `SEAL_SPENT` (the two non-closing single-use cases in `SPEC-02 §6.2` are Refuse), `LOG_COMPROMISED`, `SUBJECT_ENDED`, `CRED_REVOKED_FOR_CAUSE`). Where a verification helper returns a refusal tuple for a closing cause, the durable closure entry MUST be committed before returning. Unknown, unavailable, or unsupported evidence MUST NEVER degrade to Admit. |
| `SL-ARCH-003` | `decided` | **Fast to Halt, Slow to Add or Transfer.** Revocation via seal spend acts upon first validated observation (including local mempool as a fail-closed local accelerator) with durable local closure; confirmed chain state establishes the deterministic consensus fact shared across independent observers. Adding devices, appointing successor guardians, changing guardian rosters, transferring names, and recovering identities require confirmed chain state and mandatory delay where governed. |
| `SL-ARCH-004` | `decided` | **Prose Directs Work; Typed Fields and Scripts Authorize Effects.** Mechanical effect executors MUST decide solely from typed machine fields and on-chain scripts and MUST refuse grants carrying operative free-text terms (`GRANT_TEXT_FORBIDDEN`). Contract termination rules derive exclusively from the contract seal script, never from prose. |
| `SL-ARCH-005` | `decided` | **Monotonic Attenuation.** Delegated authority MUST ONLY narrow relative to its parent across capabilities, constraints, additive quotas, whole-parent pool sums, presence minimums, confirmation depths, and validity windows. Every verifier checks narrowing mechanically. |
| `SL-ARCH-006` | `decided` | **Strict Key-Role Separation.** Every key role has a closed set of permitted signing domains (`registry/key-roles.json`, coherent with `registry/object-types.json`). Messaging keys (`nostr`) NEVER grant or exercise protocol authority; `auth` keys (`sets.auth`) authenticate sessions and invoke grants granted to `recipient.mode = "name"` without ever issuing grants, credentials, or contract assents; owner-control device keys (`sets.devices`) NEVER authenticate to foreign verifiers; on-chain ECDSA keys NEVER sign off-chain BIP-340 objects. |
| `SL-ARCH-007` | `decided` | **Availability-Only Storage and Transport.** Off-chain stores, mirrors, and transports (inline, Blossom, HTTPS `.well-known`, Nostr, Matrix) are trusted for availability only. Content-addressed SHA-256 pins and cryptographic signatures establish authenticity regardless of delivery channel. |
| `SL-ARCH-008` | `decided` | **Actor-Agnostic Core with Origin-Certified Class.** Core mechanics treat all actors identically; refusing an actor solely for being human, corporate, or an agent is invalid unless required by explicit policy. Certified subject class (`person`, `agent`, `organization`) is established solely by a trusted `seallink-origin/1` certificate, never by self-declaration. |

---

## 3. Actor Ontology and Role Glossary

### 3.1 Two Orthogonal Axes

Every SealLink actor sits along two independent axes (`SL-ARCH-009`, `decided`):

1. **Certified Class** (fixed at origin; immutable):
   - `person` — human individual certified by a birth origin certificate (`origin_class = "person"`).
   - `agent` — materialized software agent certified by a materialization origin certificate (`origin_class = "agent"`).
   - `organization` — legal entity, collective, or institution certified by an incorporation origin certificate (`origin_class = "organization"`).
   - `unverified` — any ledger name (or ephemeral key-only actor) without a verified origin certificate. Fully usable for permissionless and pseudonymous interaction.
2. **Legal Capacity / Autonomy** (transitions at most once, one-way: `ward` -> `autonomous`):
   - `ward` — non-fully-autonomous actor (minor human child, or software agent prior to recognized legal capacity). Its name UTXO is controlled by a guardian/custodian `ScriptPolicy`; autonomous commitments signed solely by the ward are rejected at the protocol layer (`SPEC-04`).
   - `autonomous` — actor controlling its own name `ScriptPolicy` and executing grants and contracts in its own right (adult person, organization, unverified actor, or emancipated agent).

### 3.2 Canonical Role Glossary

| Normative Term (EN) | Companion Projection Term (RU) | Definition |
| --- | --- | --- |
| **Actor** | Актор | Any participant (person, organization, agent, or unverified key/name). |
| **Issuer** | Доверитель / Издатель | Actor issuing a grant, credential, origin certificate, or notary act. |
| **Recipient** | Поверенный / Получатель | Actor (single key, name via `sets.auth`, or `m-of-n` group) authorized to invoke a grant. |
| **Executor** | Исполнитель | Concrete service or host verifying a grant and executing the authorized action. |
| **Guardian** | Опекун | Autonomous actor holding an active guardianship slot responsible for a ward. |
| **Ward** | Подопечный | Actor in `ward` capacity represented by one or more guardians. |
| **Notary** | Нотариус | Independent third party certifying documents, facts, contracts, or optional delegations. |
| **Arbiter** | Арбитр | Independent party named in a contract seal / `arbiter_signing_policy` or origin recovery/succession rule (e.g., court or arbitration key). |
| **Seal** | Печать | Dedicated ledger UTXO whose validated spend terminates or consumes a specific right or transition. |
| **Provider** | Провайдер | Service actor bound by `NamePin` in a holder's `seallink-manifest/1` for a labeled `service_type`. |

---

## 4. Protocol Layer Architecture

The SealLink v1.0 specification is organized as eight orthogonal normative documents plus pluggable domain profiles, 11 machine-readable normative registries, 19 Draft 2020-12 JSON Schemas (14 legacy core wire schemas + `runner-contract.schema.json` + `wire-v2.schema.json` + `name-value-v2.schema.json` in `schemas/`, plus `conformance/schemas/chainview.schema.json` and `conformance/schemas/independent-verification.schema.json`), and executable conformance vectors (`vectors/RUNNERS.md`):

| Spec | Layer | Owns |
| --- | --- | --- |
| **`SPEC-00`** | Foundation | Principles, actor ontology, role glossary, threat model, governance. |
| **`SPEC-01`** | Wire & Crypto | Restricted RFC 8785 JCS, dual integers, BIP-340 tagged hashes, 3 hashes, 4-algorithm `mti_v1` signature core (`bip340`, `p256`, `ed25519`, `ssh-ed25519` 103B `PROTOCOL.sshsig`) + 5th optional module `webauthn-fido2` (`fido2-es256`/`fido2-eddsa` with strict IPv4-free `rp_id`, `UP`/`UV`, deterministic CBOR depth `<= 16`, origin & I-JSON depth `<= 16` rules), canonical `DeviceKeySpec` & `presence`, `SignatureSet`, `DeviceSignatureSet` & slot-bound `guardian_approvals`, universal policy binding, salted selective disclosure, strict 7-predicate Constraint Algebra, and library-independent Steps 1–10 wire pipeline (Step 8 `WIRE_MEMBER`, Step 9a `webauthn-fido2`, Step 9b fixed semantic order, Step 10 chain-independent origin/guardian structural invariants). |
| **`SPEC-02`** | Ledger Binding | Abstract `ChainView` (`conformance/schemas/chainview.schema.json`, incl. `absent_txids`), registered `LedgerBindingProfile` multi-chain/multi-genesis architecture (`chains[(network, genesis)] -> ChainView`, consensus `max_name_history_entries = 16384` non-retroactive prefix bound, fail-closed `CHAIN_MISMATCH`), Namecoin Binding v1 (`NAME_NEW` / `NAME_FIRSTUPDATE` / `NAME_UPDATE` grammars, mandatory active-chain `blocks[block_hash] == confirmed_height`, monotonic `MTP(11)`, CSV `<= 65535`/SegWit), `ScriptPolicy` & `OwnerScriptPolicy` (compiled-SPK equality, forbidding `either_of_2(2-of-2, b)` collision at Step 9b.6), unified `§3.3` authorship & custody continuity (`SL-LDGR-007`, non-owner `unsupported_script` with `history_truncated = false`), multi-node freshness (`LAG = 1`, `S = 600s`, `3600s/5400s`), strict canonical-template prevout-bound Witness Profile `W` (`CastToBool` selectors + signature-position `sighash_bytes`), `SLNK` `OP_RETURN` (incl. `0x03`/`0x04` locators, 78-byte self-describing `0x0c` name binding, 82-byte self-describing `0x13` voluntary rebind, `0x14` `cred`/`notary`/`release` logs, strictly forward-only reserved `0x15`–`0x1f`, and reserved sibling prefix `SLSC`), Merkle batch `0x02` (`prevout_h < anchor_h` & `ph_t < h_t`), UTXO seals & TRUC/P2A CPFP. |
| **`SPEC-03`** | Identity & Custody | 520-byte name value (multi-role keys / on-chain role-policy pins + uniform `origin` pin + `m` head; `nostr` zero authority), key taxonomy & cold emergency reserve, `manifest/1` (unified `seallink-set-head/1` committing depth-16/16/20/34 PRF-slotted sparse masked salted-Merkle sets `auth`, `devices`, `certs`, `members` with chain-anchored verification; default-on `record_head=true` anti-rollback head persistence & unconditional `removed_sets` enforcement; `card/1` avatars & links; optional `manifest.{cred,notary,release}.log` discovery hints; `statement/1` with immutable per-kind `subject_scope_key`, monotonic `statement-head` anti-rollback journal entries, salted private `profile-section`, `(transport, key_alg)` matrix, and foreign-verifier device ban; self-service incl. `sso`; pinned labeled `providers[]`), SSOT `registry/locator-schemes.json` + `well_known_max_redirects = 0`, 4-channel cascade, provisional onboarding & name auth (with OR-logic `expected_rp_id`, scoped `purpose` nonces & provisional `rp_id` continuity), owner control plane (`sets.devices`, L0–L2, mandatory `trust_root_pin` & `expected_target_executor`). |
| **`SPEC-04`** | Origin & Guardianship | Eternal `origin/1` (salted privacy commitments incl. `claims.identity_commitments`, `status_seal`, `roster_seal`, explicit `disposer_pk`/`arbiter_pk`/`challenger_pk`, required `(name, registration)` `TrustedOriginIssuerPin` + `valid_from_height`), single-use 78-byte self-describing `0x0c` `name-binding/1` (mandatory `firstupdate_self_funded == true`, true `{origin/1, active B_k}` backup, deterministic `aborted_rec_invalid`), `N <= 8` equal guardian slots (`zero_authority` tenure on failed incoming assent, UTXO-spine `0x0b(cred)` isolation, slot-independent `(origin_id, outpoint)` durable closures) & 4-class verifier-derived quorums, ward non-autonomy, initial (`0x12`), two-stage (`0x0d`/`0x0e`, `appointment_delay_blocks <= 65535`) activation & durable mempool/depth-1/absent fast-halt (`halted` + spend-first walk), monotonic roster transitions (`0x0f`), sticky adult-privacy emancipation (`capacity/1`, fail-closed `0x10`-during-`pending_rec` majority check), `end/1` (`16384 B`), dual-mode `name_recovery` (`delay_blocks <= 525600`, `recovery_burned` on 257-hop cap, `0x0c` anti-bricking vs hostile `B_1`) & 100% chain-only custody automaton with deterministic 82-byte self-describing voluntary autonomous rebinding (`0x13`, `OP_0`/`"{}"`, unique `T_offer` Profile `W`, post-cancel `B_2` isolation, handover-block ordering, `awaiting_activation` `0x10` ban, `aborted_b2_invalid`). |
| **`SPEC-05`** | Contracts & Credentials | N-party BIP-340 salted contracts (`ward_origin_id` for ward parties, `machine_clause_indices`, optional BIP-340 `arbiter_signing_policy`), framework nesting, confirmed contract seal termination (strict `termination_branch` & arbiter separation, seal-spend Profile `W`), symmetric `assent/1` (`guardian_approvals[]` for wards; symmetric `0x01`/`0x02` assent anchoring for ALL parties on anchored `0x07` contracts and zero-tx unanchored live mode; `profile.block_time_lag_slack_seconds` historical MTP freshness), agreed config hash, verifiable credentials (`eternal`/`revocable`/`log_tracked` `0x14` `role="cred"`, `h_c`, historical `item_height` subject check), general notary acts (incl. `artifact-notarization`, `0x05` `withdrawal_doc`, & evidentiary `contract-ruling`), actor-agnostic `seallink-release/1`, `0x14` transparency/denial logs (hard `1 <= seq <= 4096` & mandatory `#4096 terminal: true`, strictly policy-only closed `TrustedEpochAnchor`, 5-site stateful catch-up, 3 verifiable roots, warm `O(1)` UTXO/RPC handovers + `root_log_id`, `0x0b(role="log_seal", log_id?)` owner self-update freeze propagating across handovers & surviving expiry, `prev_checkpoint_id`/`C_i` on `checkpoint_state_id(payload)`, transitive `checkpoint_state_id` honest RBF, incremental `checkpoints_peaks[]` & `cumulative_entries_count`, `LOG_COMPROMISED` vs non-closing `LOG_ENTRY_REVOKED`, Fixed-Depth-256 SMT, 3-mode seal-chain-authenticated confirmed `log-fraud/1` with Mode 3 unchanged-leaf refusal & Mode 4 `cp_next_raw_hex` requiring `cp_prev` + strict `L1_terminal -> L2` attribution), violation verdicts (`grant_id` continuity) & salted request attribution. |
| **`SPEC-06`** | Grants & Delegation | Universal `grant/1` (unilateral base + optional contract + ward `guardian_approvals[]`, optional `not_after_unix` rechecked at Step 12, `min_depth <= 1440` with monotonic depth-2 narrowing, `recipient.mode = "name"` via presentation-bundle `sets.auth` `AuthEntryProof` + optional `min_presence`, hardware-signed `DeviceSignatureSet` `key`/`group`/`exact_key` recipients), concrete `executor` vs stateless `executor_ref`, UTXO seal (`construction = "W"`) vs root-only `window_only`, acyclic single-use attribution (`0x11`), `invocation/1` & `receipt/1`, depth-2 re-delegation (R8.5 aggregate budget + R8.6 disjoint coin ranges + depth-34 `MemberEntryProof`), early-auth & replay admission pipeline (Steps 5.5/5.6 across all modes), crash-in-effect-window `uncertain` recovery, bearer sessions (`session_id = object_id(open.payload)`, `request_id`+`nonce` in `session-state`, `opener_auth_seal` fast-to-halt, full `own`/`row` debit), `(network, genesis)`-partitioned & symmetric BIP-340 tagged (`seallink-journal-init/1` / `seallink-journal-step/1`) anti-rollback fenced journals with `recovery_epoch_cutoff` (`boundary_height`/`boundary_header_time`) & unsettled-reservation burn. |
| **`SPEC-07`** | Services & Portability | Grant-gated executor contract, provider authority & pinned transport mutual auth, replaceable service cut-over (`migration/1` with mandatory `label`, `migration-accept` strictly under `dest_executor.service.receipt_key`), federated screening & progressive PII disclosure (Contour A, mandatory local `policy.trust_root_pin` & `policy.local_executor_name`, canonical `seallink-pii-disclosure/1` `fields_sha256` preimage, concrete `executor` + full Step-8 `contract_id` verification), extension/SLIP checklists. |

---

## 5. Specification Governance, Authority, and Maturity

### 5.1 Single Source of Truth (`SL-ARCH-010`, `decided`)

1. **Prose defines normative behavior; the 11 normative `registry/*.json` files, 19 Draft 2020-12 schemas (14 legacy core wire schemas + `runner-contract.schema.json` + `wire-v2.schema.json` + `name-value-v2.schema.json` in `schemas/`, plus `conformance/schemas/*.schema.json`), and `vectors/*.json` define exact identifiers, grammars, and required outcomes.** If prose, schemas, registries, and test vectors disagree, the specification release is defective. An implementation is NEVER the normative oracle.
2. **Human books and whitepapers are downstream projections** of this specification. Where any guide, ADR, or projection disagrees with the 45-file normative corpus (`CONFORMANCE.md §4.1`: `spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `schemas/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, and `vectors/RUNNERS.md`), the normative specification prevails. Exploratory drafts under `profiles/drafts/` (including `profiles/drafts/registry/`) are non-normative and MUST NOT appear inside `registry/`.
3. **Rule States and activation:** The target draft.29 architecture in §8–10 is `decided` as an interface contract; `proposed` / `unimplemented` labels describe runtime activation, never permission to accept unverifiable target records. The module registry distinguishes active v1 declarations from target v2 declarations. **Rule States:** Every normative rule carries one of two states: `decided` (normative requirement) or `open` (explicitly unresolved and tracked in `OPEN-QUESTIONS.md`; readers MUST fail closed on any unprofiled open construct).
4. **Evidence / Maturity Levels:** Each specification document independently tracks its empirical maturity:
   - `prose` — normative text and schemas authored and lint-checked;
   - `vectors` — deterministic positive/negative and end-to-end RFC 8448-style byte traces published and verified against schemas and reference cryptography;
   - `dual-impl` — verified byte-for-byte identical canonical NDJSON (`vectors/RUNNERS.md §7`) across at least two independent clean-room implementations with disjoint cryptographic and JSON stacks (Go and Rust required by the `v1.0.0-rc1` release gate per `CONFORMANCE.md §4`);
   - `chain-tested` — advancing strictly after `dual-impl` (matching `CONFORMANCE.md §4`), requires all end-to-end traces (`trace-01`–`trace-09`) executed with raw transaction artifacts via a cold read-only observer against **BOTH** a live two-node Namecoin Core `nc28.0` regtest network (`conformance/p2a-regtest/` and `conformance/traces-regtest/`) **AND** production/mainnet propagation and fee-competition conditions across both independent clean-room implementations (Go and Rust).
5. **Release Freeze (`v1.0.0-rc1` -> `v1.0.0`) and Post-Freeze Evolution (`Registry Update` vs. `Optional Module SLIP` vs. Core SLIP):** Per `CONFORMANCE.md §4`, after tagging `v1.0.0-rc1` (gated by `dual-impl` plus live two-node regtest traces), promoting an authenticated release candidate (`v1.0.0-rcN`) to final `v1.0.0` updates **strictly** the release-label metadata fields across the 45 normative files (leaving `normative_content_sha256`, `vectors_tree_sha256`, `canonical_ndjson_sha256`, `live_traces_sha256`, and `total_cases` identical, verified via `tools/verify_rc1_gate.py --promoted-from`, with fresh final-tagged Go and Rust SSH attestations). Any normative change beyond those exact release-label metadata fields invalidates `normative_content_sha256` / `vectors_tree_sha256` and **MUST** cut a new release candidate (`v1.0.0-rc2`, …) with fresh Go and Rust clean-room re-qualification and signed attestations before `v1.0.0`. The whole-tree allowlist in CONFORMANCE §4 also applies to editorial changes. Any file or mode change outside that allowlist requires a new candidate. Once `v1.0.0` freezes, changes follow a three-tier governance process:
   - **Lightweight `Registry Update`:** Additive, non-breaking entries in `registry/locator-schemes.json` (safe-by-design RFC 3986 URI schemes enforced at runtime Step 9b against the registry without changing closed schemas, passing SSRF and credential-leakage review) and metadata/reserved-slot registrations in `registry/crypto-algorithms.json` or `registry/service-types.json` MAY be published via a lightweight `Registry Update` PR + security review + conformance vectors without opening a Core SLIP.
   - **Optional Module SLIP:** Enabling a new active wire signature algorithm (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`), new `service_type` enum member, or new `artifact-schemes.json` hash scheme on the wire requires an Optional Module SLIP shipped synchronously with a versioned schema extension and conformance vectors; v1.0 verifiers without that module enabled fail closed (`ACTION_UNSUPPORTED` / `WIRE_KEY` / `WIRE_MEMBER`).
   - **Core SLIP (`SLIP-TEMPLATE.md`):** Breaking wire-format changes, MTI cryptographic suite changes, consensus/ledger rules, new refusal codes, and new canonical object types require a numbered SealLink Improvement Proposal (`SLIP-TEMPLATE.md`) with full normative prose, Draft 2020-12 schemas, and executable conformance vectors.
6. **Algorithmic Neutrality (active `seallink_v1`; target `seallink_v2` in §8–10):** The preserved v1 runtime mandates a minimal, byte-deterministic **Mandatory-To-Implement (`mti_v1`)** cryptographic core (`bip340`, `p256`, `ed25519`, `ssh-ed25519`, `ecdsa-secp256k1-bip66`, `sha256`, `hash160`, `x25519`, `sha256-spki`, `sha256-fingerprint` in `registry/crypto-algorithms.json`) with zero WebAuthn/CBOR/web-origin dependencies in Core, ships **`webauthn-fido2`** (`fido2-es256`, `fido2-eddsa`) as an official v1.0 **Optional Module** (`CONFORMANCE.md §1.1`), and reserves equal-footing **`reserved_optional_module`** slots for national and post-quantum suites (including `ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, and `brainpoolp256r1`) with fail-closed `ACTION_UNSUPPORTED` / `WIRE_KEY` / `WIRE_MEMBER` isolation when disabled.

---

## 6. Global Threat Model and Privacy Default

### 6.1 Honest Security Guarantees (`SL-ARCH-011`, `decided`)

- **Issuer-independent, observer-local mempool-speed revocation vs. confirmed-chain determinism:** SealLink separates two distinct tiers of ledger observation: (1) **confirmed-chain facts** (block anchors, confirmed seals, name histories, confirmed spends) which are deterministic across all independent verifiers observing the same active chain tip; and (2) **local mempool observations**, which act strictly as **fail-closed local accelerators** for revocation (seals) and in-flight name-update visibility. SealLink does not promise zero-latency global simultaneous revocation across the Internet; it guarantees that any observing verifier reading its own healthy node permanently closes an authority upon first validated observation of a seal spend (in its mempool or in a block), without depending on the issuer's server.
- **Compromised executor limit:** Cryptography bounds whom an honest executor admits and creates auditable receipts and dispute bundles; it cannot prevent a compromised executor from misusing credentials it legitimately holds or copying already-disclosed plaintext.
- **Privacy by default (`SL-ARCH-012`, `decided`):** The public ledger MUST carry only cryptographic commitments (hashes and UTXO seals) — never personal names, birth dates, family graphs, private ward lists, or plaintext contract terms. Sensitive fields inside `seallink-origin/1` (initial guardians and majority timestamps) and private `profile-section` statements use salted selective-disclosure commitments (`SPEC-01 §5`, `SPEC-03 §3.1`, `SPEC-04 §2`). Off-chain signed documents default to private delivery (`loc_type = 0x00`, inline or E2EE transport); public publication via `seallink-card/1` or public mirrors is strictly opt-in. Note that public ledger graphs (UTXO spend timing and name-update frequency) remain observable to chain analysts.

---

## 7. References

### 7.1 Normative References
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8259]** Bray, T., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017.
- **[RFC8785]** Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020.
- **[RFC8032]** Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017.
- **[BIP-340]** Wuille, P., Nick, J., and T. Ruffing, "Schnorr Signatures for secp256k1", BIP-340.
- **[BIP-141]** Lombrozo, E., Lau, J., and P. Wuille, "Segregated Witness (Consensus layer)", BIP-141.
- **[BIP-143]** Lau, J. and P. Wuille, "Transaction Signature Verification for Version 0 Witness Program", BIP-143.
- **[BIP-112]** BtcDrak, Friedenbach, M., and E. Lombrozo, "CHECKSEQUENCEVERIFY", BIP-112.
- **[BIP-174]** Chow, A., "Partially Signed Bitcoin Transaction Format", BIP-174.
- **[SEC1]** Certicom Research, "SEC 1: Elliptic Curve Cryptography", Version 2.0, May 2009.
- **[JSON-SCHEMA-2020-12]** Wright, A., Andrews, H., Hutton, B., and G. Dennis, "JSON Schema: A Media Type for Describing JSON Documents", Draft 2020-12.

### 7.2 Informative References
- **[RFC8448]** Thomson, M., "Example Handshake Traces for TLS 1.3", RFC 8448, January 2019.
- **[BIP-431]** Sanders, G., "Topology Restrictions for Pinning (TRUC)", v3 transactions in Bitcoin Core v28 / Namecoin Core `nc28.0`.
- **[BIP-433]** Sanders, G., "Pay to Anchor (P2A)", witness v1 anchor output `51024e73` in Bitcoin Core v28 / Namecoin Core `nc28.0`.
- **[NC28]** Namecoin Core `nc28.0`, `src/script/names.cpp`, `src/script/solver.cpp`, `src/policy/policy.cpp`.


## 8. Draft.29 Lean Core and Target Module Contract (`decided`; full module runtime `proposed` / `unimplemented`)

**Core North Star:** Only what two previously unknown actors need to establish verifiable relationships and grant bounded, revocable authority belongs in mandatory Core.

The binding target graph is [`registry/modules.json`](../registry/modules.json). `requires[]` is unconditional; `operation_requires{}` adds dependencies only for the named operation. An enabled operation MUST include the transitive closure of both sets. No target node is active merely because it appears in the registry. Cycles, unknown targets, core dependencies on optional/deferred nodes, and transitive forbidden dependencies MUST be rejected. `mail/list`, `mail/read` and `mail/send` require only Core; migration and contract-bound mail additionally require `contracts-v1`; federated screening and `approve-pii-disclosure` additionally require `devices-auth-v1` and remain unavailable until their successor contract is implemented. `artifact-release-v1` MUST NOT depend transitively on contracts, agent rental, or transparency; `transparency-v1` MUST NOT depend transitively on `slip-spv`. Disabled modules refuse `ACTION_UNSUPPORTED` with zero journal mutation.

### 8.1 Layered target architecture (`CONFORMANCE.md` amendment)

SealLink `v1.0` (`draft.29+`) adopts a three-tier architecture: **Mandatory Lean Core (3 compact blocks)**, **7 Independent v1.0 Product Modules (with an explicit dependency graph)**, and **3 Deferred Post-v1.0 SLIPs**.

#### A. Mandatory Lean Core (3 Compact Blocks)

Every conforming `Tier 1 Verifier` implements **ONLY** these three blocks by default (`enabled_modules = {"core"}`):

| Core Block | Normative Responsibilities | Key Primitives |
| --- | --- | --- |
| **1. Core Identity** | Actor genesis (`actor_id`), PQ key/policy validation (`seallink_v2`), Namecoin L1 Tier-1 observation (`name_value v2`), `ControllerRecord` continuity, signed `Manifest` & `sets`, UTXO single-use/revocation seals, role-scoped `0x0b` breaks, and planned key/controller rotation | `ControllerRecord/2`, `Manifest/2`, `SetHead/2`, `CredentialBreak/2`, `name_value v2` (`link.v = 2`), Tier-1 `ChainView` |
| **2. Core Relationships** | Verifiable bilateral and organizational relationships without institutional hardcoding | `Statement/2` (`member-of`, `managed-by`, mutual `identity-link`), `sets.members`, `TransportBinding/2` |
| **3. Core Authority** | Direct bounded, revocable grants with **optional signed versioned membership condition (`affiliation_ref`)**, two-phase invocation/reservation, signed execution receipts, revocation, and fenced journal persistence (`FencedJournal` + CAS witness) | `Grant/2` (+ optional `affiliation_ref`), `Invocation/2`, `Receipt/2`, `JournalEntry/2` |

> **Uniform `affiliation_ref` Membership Condition:** Placing an optional signed versioned `affiliation_ref` directly on Core `GrantPayload` eliminates ad-hoc per-domain membership plumbing across mail, agent rental, sessions, and projects. Live rights stay outside immutable Curator `generation` locks; removing a member stops new protected invocations upon observation, and rejoining under a new enrollment never revives a revoked grant.

**Core selection and authority.** The optional `sets.certs` directory authenticates current values for fresh readers. Bilateral `managed-by` requires independent, current, opposite statements and an exact subject payload commitment. It confers no operational permission. A private profile opening under `SL-ARCH-012` uses an independent salted digest and needs no execution grant. Admission checks the reservation and every follow-up settlement budget before publishing one atomic reservation. Uncertain receipts preserve the original holds for authenticated final reconciliation.

**Owner amendment of 2026-12-16.** ADR-039 §5 divides stage 4 into PR 4A for mandatory Core, PR 4B for eight product modules with `notarization-v1` split out and the 12-node, 15-check migration, then PR 4C for all four Curator 14B convergence fields, linked evidence and GUIDE-02. The seven-module table and graph below describe the unchanged pre-4B registry. Draft.29 PR 5 requires Python, TLA+, two-node `nc28.0` and seven joint acceptance families. Independent Go and Rust qualification at 100.00% is mandatory at rc1 under CONFORMANCE §4.

#### B. Seven Independent v1.0 Product Modules (Opt-In, Explicit Dependency Graph)

None of the seven modules below is mandatory for all implementations. Disabled modules MUST fail closed deterministically with **`ACTION_UNSUPPORTED`** and zero journal mutation. Implementing a module requires implementing its explicit upstream dependencies:

| Module ID | Scope & Capabilities | Explicit Module Dependencies |
| --- | --- | --- |
| **`devices-auth-v1`** | Interactive devices, SSO (`auth-challenge`/`auth-upgrade`), `sets.devices`, `owner-command`, `card`, hardware hybrids (`p256+ml-dsa-65`, `ssh-mldsa44-ed25519`), WebAuthn/FIDO2 | `core` |
| **`contracts-v1`** | Bilateral/multi-party agreements (`contract/2`), `assent/2`, cooperative/script-derived `0x08` termination | `core` |
| **`mail-v1`** | Standalone mail actions (`mail/list`, `mail/read`, `mail/send` — PQ-backed default for `mail/read` & `mail/list` via `discloses_data = true`), `mailbox_bindings`; optional federated screening PII disclosure (`SPEC-07 §3`), 4-proof cooperative service migration (`service-migration`), & contract-bound mail ops | `core` *(basic standalone mail requires NO `contracts-v1` and NO `devices-auth-v1`; `contracts-v1` assent is per-operation for migration & contract-bound mail ops, and `devices-auth-v1` is per-operation for owner-command/device-proof federated PII disclosure)* |
| **`agent-rental-v1`** | Cognitive-capacity rental: `agent/brief`, `agent/tool`, `agent/session` (`start`/`checkpoint`/`halt`), bearer sessions (`session-open`/`session-use`/`session-terminate`) | `core`, `contracts-v1` |
| **`artifact-release-v1`** | Direct `0x09` `ReleaseRecord/2` publication, `ArtifactIdentity` (`seallink-artifact-id/1`), direct `0x04`/`0x05` `NotaryAct/2` & withdrawals (`evidence_mode = "seallink_direct_release"`) | `core` |
| **`transparency-v1`** | `0x14` transparency & denial logs, fixed-depth-256 SMT (`rel:`, `act:`, `cred:`, `target:`), `TrustedEpochAnchor`, 3-mode `LogFraudProof`, Gatekeeper absent-notary veto (`evidence_mode = "seallink_transparency"`) | `core`, `artifact-release-v1` *(strictly independent of Tier-2 SPV!)* |
| **`delegation-pools-v1`** | Bounded depth-2 `delegate` grants, `row`/`stop` coins, `R8.5`/`R8.6` confluent DP budget pools | `core` |

```mermaid
flowchart LR
    CORE["Lean Core (Identity + Relationships + Authority)"]
    DEV["devices-auth-v1"]
    CON["contracts-v1"]
    MAIL["mail-v1"]
    RENT["agent-rental-v1"]
    ART["artifact-release-v1"]
    LOG["transparency-v1 (0x14)"]
    DEL["delegation-pools-v1"]

    DEV --> CORE
    CON --> CORE
    MAIL --> CORE
    MAIL -. "migration / contract-bound ops" .-> CON
    MAIL -. "federated PII disclosure" .-> DEV
    RENT --> CORE
    RENT --> CON
    ART --> CORE
    LOG --> CORE
    LOG --> ART
    DEL --> CORE
```

#### C. Three Deferred Post-v1.0 SLIPs (Removed from v1.0 Mandatory Core)

| Deferred SLIP | Moved Out of v1.0 Core | Mandatory Fail-Closed Boundary in v1.0 |
| --- | --- | --- |
| **`SLIP-SPV` (Tier-2 SPV)** | Multi-page `SegWitNameUpdateProof`, `NameHistoryCursor`, and optional Tier-2 SPV ticket verification *(distinct from the low-level `CAuxPow` header helper retained only if exercised by wire tests)* | Tier-1 read-only node + pruned sidecar (`SPEC-02 §1.1`) remains the v1.0 ledger observation standard; Tier-2 objects fail closed (`ACTION_UNSUPPORTED` / `WIRE_TYPE`). |
| **`SLIP-CIVIL` (Civil Registry & Guardianship)** | `SPEC-04` civil ward/minor capacity, calendar majority `T`, Path-1/Path-2 emancipation, 8-slot guardian roster, `0x0c`/`0x0d`/`0x0e`/`0x0f`/`0x10`/`0x12`/`0x13` ward machinery | Historical `draft.28` `link.origin` names and unimplemented civil opcodes MUST fail closed explicitly (never silently treated as autonomous or bypassed via a naive opcode-range hack!). Non-civil controller delegation is modeled cleanly in Core via `managed-by` + `ControllerRecord`. |
| **`SLIP-ARBITRATION` (Judicial Verdicts)** | `seallink-verdict/1` evidentiary rulings and moderator/arbiter neutrality cascades | Contracts retain cooperative and script-derived `0x08` termination in `contracts-v1`; third-party judicial rulings defer to `SLIP-ARBITRATION`. |

> **Vector Preservation Discipline:** Existing `draft.28` (`v1`) vectors are NEVER silently deleted during `draft.29` refactoring. Every case moved to a module or superseded by `v2` is recorded in an explicit predecessor-to-successor migration map, and every `draft.29` PR adds paired positive and negative vectors covering its new invariants.

---


The diagram depicts the target graph; the JSON registry is the exact dependency SSOT, including per-operation edges. `delegation-pools-v1` refines Core-owned `seallink-grant/2` for `delegate` operations without taking ownership of direct grants. Shared object refinement never enables the optional module implicitly.

### 8.2 PQC-first target wire contract

**Registry activation boundary.** SPEC-01 §7 registers ten signed and four unsigned `/2` families. Twelve belong to mandatory Core. Release and notary retain their signed-wire and scoped-role checks only. The two KEM pins are public transport metadata, separate from the seven PQ/hybrid signature algorithms. The remaining 15 ownership entries in `registry/modules.json` are staged.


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


## 9. Three-Entity Controller Continuity (`decided`, active under `seallink_v2`)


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


### 9.1 Interpretation and prerequisite limits

A predecessor is the payload ID `object_id(CR_{k-1}.payload)`. A non-genesis replacement MUST reference its current predecessor even within epoch 1 (`CONTROLLER_CONTINUITY_INVALID` on a broken link). Genesis omits the field. Explicit null refuses `WIRE_VALUE` at wire ingress. Derive the actor only once, using the six genesis fields and `namecoin:main` or `namecoin:regtest`. The PR 1 mainnet and synthetic digest examples remain unchanged. The latter intentionally omits actor and signatures and cannot serve as a live record.

Retirement uses only the R-signed terminal record referenced by `link.ctrl`. `Unavailable` maps to the retryable refusal `CONTROLLER_PROOF_UNAVAILABLE`. The verifier preserves established closures, earlier evaluations and authenticated close or reconcile paths. SPEC-03 §12 defines per-break confirmation and cutoff heights and the retention obligations under Joint ADR 4.

## 10. Binding Joint ADRs 1–5 Interface Contract (`decided`; incremental activation)

The following binding sections reproduce the ratified Joint ADR contract; full release labels are shortened here solely for release-label normalization. The complete supplied attachment, including its historical review-baseline metadata, is preserved verbatim in the informative [Curator interop guide](../guides/GUIDE-03-curator-v2-interop.md). The actual PR 1 source baseline is the tagged draft.28 commit `c725e644ffde94761093255290d3b9bd3dbb437e`; historical attachment commit IDs are not delivery evidence. The generated [prerequisite handoff](../conformance/joint-interop-v2-prereq.json) remains a projection of historical pinned cases. PR 2 adds the [signer handoff](../conformance/joint-interop-v2-signer.json) from actual signed wire fixtures; both are non-normative and byte-pinned by the linter. The signer handoff targets proposed Curator 14B, without claiming live full cross-repository interoperability or rc1 readiness.

## Joint ADR 1 — Shared `ArtifactIdentity` Golden Vector & Record Namespace Ownership

### 1.1 Canonical Target Calculation (Byte-Exact Shared Anchor)
- Both SealLink and Curator compute `target_sha256` strictly over the canonical JCS pair `{"digest", "scheme"}`, excluding `params`:
  ```text
  target_sha256 = H_tag("seallink-artifact-id/1", UTF8(JCS({"digest": <hex64>, "scheme": <scheme>})))
  where H_tag(tag, data) = SHA256(SHA256(ASCII(tag)) || SHA256(ASCII(tag)) || data)
  ```
- **Stability across `draft.29` PQC migration:** `seallink-artifact-id/1` and `target_sha256` remain on `SHA-256` (256-bit classical / 128-bit Grover 2nd-preimage security). Only signing preimages move to `H_tag512`.

### 1.2 Pinned Cross-Repository Golden Fixture (`tree-digest-sha256-ignores-ds-store`)
- **Positive Control:**
  - `scheme`: `"works.relux.curator/dir-tree-sha256"`
  - `digest`: `"82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"`
  - Canonical JCS input: `{"digest":"82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d","scheme":"works.relux.curator/dir-tree-sha256"}`
  - **Expected `target_sha256`:** `3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105` *(independently reproduced by both SealLink and Curator reference verifiers)*.
- **Negative Control (Boundary Refusal):**
  - `scheme`: `"works.relux.curator/dir-tree-sha512"` (`128`-lowercase-hex digest)
  - Remains a valid local Curator artifact scheme, and MUST be refused strictly with **`WIRE_MEMBER`** at the SealLink interchange boundary. Implementations MUST NEVER truncate, re-hash, or relabel a SHA-512 directory digest to fit a `Hex64` slot.

### 1.3 Strict Type Ownership & Anti-Collision Rule
- The **`seallink-*`** type prefix is reserved strictly for unmodified, versioned SealLink records.
- Curator renames its 5 colliding HTTPS-registry / reference types in `draft.14A`:
  - `seallink-release/1` → **`curator-registry-release/2`** *(signed)*
  - `seallink-notary/1` → **`curator-registry-notary/2`** *(signed)*
  - `seallink-log-revocation/1` → **`curator-registry-log-revocation/2`** *(signed)*
  - `seallink-log-reinstatement/1` → **`curator-registry-log-reinstatement/2`** *(signed)*
  - `seallink-ticket/1` (local reference) → **`curator-trust-ticket-ref/2`** *(unsigned reference; dependent enclosing signatures, commitments, proofs, and checkpoints regenerated)*
- **Zero signature carryover:** Changing a signed record's type requires fresh signing and regenerated dependent records; prior claims of zero re-signing across these separated domains are explicitly replaced.
- **Revocation subject isolation:** Every local status observation records `{source, subject_kind, subject_mapping_version, verification_profile, original_content_addr}` (`release_id` vs `SHA256(payload)` never conflated). A reversible external status change MUST NEVER clear a permanent local Curator closure.

### 1.4 Orthogonal Curator Integration Modules
Curator splits legacy `seallink-trust-v1` into two independent modules (neither puts Namecoin into Curator Core):
1. **`seallink-artifact-v1`** (`trust-verifier/1 verify-artifact`): answers *"Are these package bytes acceptable?"* Zero dependency on `service-broker/1` or `custody-signer/1`.
2. **`seallink-authority-v1`** (`service-broker/1` + `custody-signer/1`, with signer dependency scoped specifically to `broker_kind == "seallink_invocation_broker"` inside `acquire-endpoint`): answers *"May this agent perform this action now?"* Live authority lives strictly outside immutable `generation` locks.

---

## Joint ADR 2 — Nested Compact `name_value v2` & Fail-Closed Version Discrimination

### 2.1 Canonical Wire Shape (Compact JCS Order)
```json
{"link":{"c":"r","ctrl":"<64-lowercase-hex>","v":2},"m":{"h":"<64-lowercase-hex>","s":1}}
```
- `link.v`: integer `2` (explicit `name_value` schema version discriminator)
- `link.c`: `"r"` (Reduced-Exposure Rolling Custody mode — activated directly on `OP_NAME_FIRSTUPDATE` for new `v2` genesis [Path A], or via a subsequent owner-authored `OP_NAME_UPDATE` when upgrading an existing `v1` registration [Path B])
- `link.ctrl`: `Hex64` — `object_id` (`SHA-256(UTF8(JCS(payload)))`) of the active `seallink-controller-record/2` *(deliberate payload-ID pin; verifiers MUST still retrieve and verify the full signed envelope independently, using `content_addr` to address exact signed bytes)*
- `m`: `{"h": <Hex64 manifest content_addr>, "s": <PositiveUint53 manifest seq>}`

### 2.2 Empirically Verified Size & Legacy `draft.28` Refusal Matrix

| Shape | Compact JCS Bytes (`s=1` / `s=2^53-1`) | `draft.28` `name-value.schema.json` | `draft.28` `Tier1Verifier.resolve_name` |
| --- | ---: | :---: | :---: |
| `draft.28` control fixture | `168 B` | Valid | `Resolved` |
| Rejected flat top-level `v=2` | `172 B` / `187 B` | **Valid (LEAK!)** | **Resolved (LEAK!)** |
| **Adopted nested `link` `v=2`** | **`181 B` / `196 B`** | **`WIRE_MEMBER`** | **`NAME_VALUE_INVALID`** |

### 2.3 Mandatory Reader Invariants
1. **Explicit profile selection, zero silent fallback:** A `v2` reader MUST select the `seallink_v2` profile explicitly and MUST NEVER silently retry a failed `v2` name value under `v1` semantics.
2. **Namespace preservation (`SL-IDEN-002`):** Top-level Namecoin keys remain clean for DNS/`nostr`/owner metadata (`324–339 B` free out of the `520 B` Namecoin budget).
3. **Manifest authorization independence:** Observing an unchanged `link.ctrl` proves ONLY that `ControllerRecord` did not change; it provides **zero** authorization for an updated `m`. Any manifest head change MUST be validly signed under the active scoped operating policy committed by `ControllerRecord.role_policies_sha256`.

---

## Joint ADR 3 — Frozen `seallink_v2` Signing Profile for `custody-signer/1`

### 3.1 Exact Byte Formulas (Zero Ambiguity)
```text
profile        = "seallink_v2"
B              = UTF8(JCS(payload))
T              = SHA512(ASCII(payload.type))
signing_digest = SHA512(T || T || B)               # 64 raw bytes
FIPS message   = signing_digest                    # 64 raw bytes (pure ML-DSA / SLH-DSA)
FIPS context   = ASCII("seallink-v2:" || alg_id)   # e.g. "seallink-v2:ml-dsa-65"
object_id      = SHA256(B)                         # 32 bytes / 64 lowercase hex
content_addr   = SHA256(UTF8(JCS(complete_envelope)))
```

### 3.2 Suite Minimums, Wire Types, & Envelope Rules
- **SealLink Core MTI (2 suites, NIST Cat 3):** `ml-dsa-65` (working authority) and `slh-dsa-sha2-192s` (cold control & recovery roots).
- **SealLink Full Registry (7 PQ/hybrid IDs):** `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`. Curator retains all 7 local MTI suites in `curator_v2`; `seallink_v2` pins PQ-only (`pq_category >= 1`) with **zero fallback** to classical `seallink_v1`. Optional composite hybrids (`p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) MUST publish exact component preimage inputs before activation.
- **Wire types:** Changed `draft.29` signed objects carry suffix **`/2`** (`seallink-controller-record/2`, `seallink-manifest/2`, `seallink-grant/2`, `seallink-invocation/2`, `seallink-receipt/2`, `seallink-statement/2`, `seallink-credential-break/2`, `seallink-release/2`, `seallink-notary/2`, `seallink-log-revocation/2`, `seallink-log-reinstatement/2`). The signing profile (`seallink_v2`), protocol release (`draft.29`), and payload type version (`/2`) are strictly separate identifiers; never infer format from key length.
- **Indexed signatures & single policy:** `sigs: [{"i": <uint53>, "sig": "<canonical-base64url>"}]` (strictly ascending `0 <= i < len(policy.pks)`, DoS bound `sum(len(sigs)) <= 24`); single verified `policy` on the envelope + `role_policy_sha256` inside `payload` for role-issued records.
- **Curator `draft.14A` reservation contract:** In `14A`, any recognized well-formed request targeting `seallink_v2` MUST return:
  ```json
  {"verdict": "refuse", "refusal_code": "MODULE_UNSUPPORTED", "reason": "module_unimplemented"}
  ```
  with zero classical retry and zero side effects.

### 3.3 Pinned Prerequisite Preimage Golden Vector (Inert Synthetic Payload — Verifies Digest Only)
- **Payload (`seallink-controller-record/2`):**
  ```json
  {"controller_epoch":1,"controller_policy_sha256":"1111111111111111111111111111111111111111111111111111111111111111","created_at":1765756800,"genesis":"000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770","genesis_nonce":"4444444444444444444444444444444444444444444444444444444444444444","network":"namecoin:main","recovery_policy_sha256":"2222222222222222222222222222222222222222222222222222222222222222","role_policies_sha256":"3333333333333333333333333333333333333333333333333333333333333333","type":"seallink-controller-record/2"}
  ```
- **`object_id` (`SHA256(B)`):** `6fde67bfec0010d72d68e6d02ad06895fac9c058e676daadd8eb012844a63c65`
- **`signing_digest` (`H_tag512`):** `f72ddaa4c7ecbad931af0118823f29a9520c7e5c8a55e3e1838ee23821a552f7764d27ae5c1c6c5166d48fa1c89fa188e154f59c53f093e96d62d26eda0d143d`
- **`ctx` (`ml-dsa-65`):** ASCII `"seallink-v2:ml-dsa-65"` (hex `7365616c6c696e6b2d76323a6d6c2d6473612d3635`)
- **`ctx` (`slh-dsa-sha2-192s`):** ASCII `"seallink-v2:slh-dsa-sha2-192s"` (hex `7365616c6c696e6b2d76323a736c682d6473612d736861322d31393273`)
*(This original PR 1 synthetic payload remains immutable digest-only evidence and is not a schema-valid live ControllerRecord. PR 2 adds actual signatures for the original seven `/2` families in `vectors/pqc-wire-v2.json`, with a signer handoff for proposed Curator `14B`; the remaining target families and full cross-repository qualification are deferred.)*

---

## Joint ADR 4 — `actor_id`, `controller_epoch`, `affiliation_ref`, & Proof Availability on `0x0b`

### 4.1 Non-Self-Referential `actor_id` Genesis Derivation
```text
genesis_preimage = {
  "controller_policy_sha256": <Hex64>,
  "created_at": <PositiveUint53>,
  "genesis": <Hex64>,
  "genesis_nonce": <Hex64>,
  "network": <CanonicalV2Network>,     # "namecoin:main" on Namecoin mainnet
  "recovery_policy_sha256": <Hex64>
}
actor_id = H_tag("seallink-actor-id/2", UTF8(JCS(genesis_preimage)))
```
- **Canonical `v2` network identifier & mandatory recovery root:** New `v2` genesis records MUST use canonical `"namecoin:main"` on Namecoin mainnet (rejecting legacy `"main"` alias at the `v2` signed boundary; historical `v1` `"main"` bytes stay intact) and MUST provide a non-empty `recovery_policy_sha256` (`Hex64`, never omitted). Future ledger migrations MUST carry an explicit mapping to the original `(network, genesis)` and MUST NEVER re-derive `actor_id` from a later controller or ledger.
- **Two distinct entry points & genesis vs. epoch-1 rotation:** (a) a verifier projecting these exact 6 fields from the **genesis** `seallink-controller-record/2` (`controller_epoch == 1` AND **`prev_ctrl_id` omitted** — never literal `null`, which fails `SL-WIRE-004` `WIRE_VALUE`; `controller_epoch == 1` alone does NOT identify genesis, because a subsequent planned rotation inside epoch 1 MUST carry `prev_ctrl_id == object_id(prev.payload)` while preserving the original `actor_id`!); and (b) a closed 6-field helper rejecting `actor_id`, `signatures`, `prev_ctrl_id`, `role_policies_sha256`, or any unknown member with `WIRE_MEMBER`.
- **Creation metadata:** Generate the 6-field tuple once and persist it before retrying registration; treat `created_at` strictly as a declared UTC epoch-second value with no independent evidentiary authority.
- **Golden derivation (`397 B` canonical JCS preimage for the synthetic record in §3.3):**
  - `actor_id = e020d6cbb94e29d023b2874c0c5a934920a8caaf99f8436abdd02a606dd951d3` *(control: substituting legacy `network = "main"` yields `61b1ae6ab3fa4dd3040c7b24501681018335540a531c2aec6a61e3553bb7b7fe`, demonstrating why alias rejection at the `v2` signed boundary is mandatory)*.

### 4.2 `affiliation_ref` Membership Condition (Optional Field on Core `GrantPayload`)
For same-chain bilateral grants (`network` and `genesis` live once on the outer signed grant):
```json
{
  "affiliation_ref": {
    "org_actor_id": "<Hex64>",
    "org_controller_epoch": 1,
    "member_entry_id": "<Hex64 payload ID of sets.members entry>",
    "reciprocal_statement_id": "<Hex64 payload ID of bilateral acceptance Statement/2>",
    "required_roles": ["reviewer"]
  }
}
```
- **Subject binding:** The member subject is strictly the grant recipient's `(actor_id, controller_epoch)`. Verifiers MUST verify the identical subject on BOTH `member_entry_id` and `reciprocal_statement_id`.
- **Roles:** `required_roles` is a sorted, unique, non-empty array; every listed role MUST be currently attested in both bilateral proofs.
- **No unconditional registration pin & no fake freshness floor:** Name and registration outpoint serve as current binding evidence unless a resource explicitly adds a registration-pin constraint; no `min_verified_height` field is included because a lower height bound cannot prove freshness. Revalidation MUST run at open, extension, and every protected use (while preserving a separately authenticated path to close/reconcile).
- **Non-revival:** Once revoked and observed, new protected invocations stop; rejoining under a new enrollment (`new member_entry_id` / `reciprocal_statement_id`) NEVER revives the old grant.

### 4.3 Scoped `0x0b` Breaks & Missing-Proof `Unavailable` Semantics
- **Scoped `0x0b` does NOT increment `controller_epoch`:** A role-scoped `0x0b` break (e.g., compromised `release` or `notary` key) invalidates strictly the affected role under its cutoff rule without bumping `controller_epoch` or disturbing unrelated mail, agent, or membership rights. `controller_epoch` increments ONLY on control transfer or recovery of compromised control.
- **Missing off-chain PQ proof → `Unavailable`:** When a visible L1 `ctrl` transition or applicable `0x0b` commitment lacks its off-chain PQ-signed proof (`ControllerRecord/2` or `CredentialBreak/2`):
  1. New reliance returns fail-closed **`Unavailable`** (never accept a successor solely because it holds the Namecoin name).
  2. Never infer permanent compromise solely from a missing document.
  3. Preserve all independently established permanent Curator closures and historical execution receipts.
  4. Mirrors or complete presenter-supplied proof bundles MAY satisfy verification while the issuer is offline (retrieval/retention obligations are explicitly specified in `draft.29` PR 3).

---

## Joint ADR 5 — Unified Artifact Verification Evidence Contract (`evidence_mode`)

Both SealLink artifact evidence modes share Curator's common `Observation → Admission → Obligations` envelope and preserve existing signed Git and offline-bundle `anchor_type` paths. Only a present SealLink ledger observation selects `evidence_mode`.

### 5.1 Unified Field Matrix

| Field | Scope | Exact Semantics |
| --- | --- | --- |
| **`evidence_mode`** | Discriminator | `"seallink_direct_release"` \| `"seallink_transparency"` |
| **`issuer`** | Common | `{actor_id, controller_epoch, name, role_policy_sha256}` |
| **`release_id`** | Common | `object_id` (`SHA256(UTF8(JCS(release.payload)))`) |
| **`content_addr`** | Common | `SHA256(UTF8(JCS(complete_signed_release_envelope)))` |
| **`product`, `version`, `sequence`** | Common | Exact release metadata from verified `ReleaseRecord/2` |
| **`artifact_identity`, `target_sha256`** | Common | Verified `ArtifactIdentity` + `seallink-artifact-id/1` digest (`Joint ADR 1`) |
| **`subject_mapping_version`** | Common | Explicit versioned formula tag (e.g., `"seallink-object-id-sha256-v2"`) |
| **`break_status`** | Common | Role compromise status for publisher/notary roles (`none` / `compromised_at_cutoff` / `unavailable`) |
| **`observation_point`** | Common | Authenticated ledger anchor/tip height, block hash, and observation timestamp |
| **`release_anchor`** | `seallink_direct_release` | `{txid, block_height, block_hash, seal_opcode: "0x09"}` (**ZERO** fabricated checkpoint/log fields!) |
| **`presented_acts[]`** | Both | Explicitly presented verified `NotaryAct/2` items (`act_id`, `notary`, `act_kind`, `claims`, `anchor`, `withdrawal_status`) |
| **`per_authority_status[]`** | `seallink_transparency` | Verified per-authority log inclusion, SMT `rel:`/`act:`/`target:` status, freshness, rollback lineage, and claim evidence |
| **`veto_coverage`** | Both | `"none"` \| `"presented_only"` *(direct release max)* \| `"complete"` *(transparency ONLY when every locally required veto authority has fresh coverage)* |

### 5.2 Non-Negotiable Decision Boundaries
1. **Curator owns local quorum & verdict:** SealLink returns structured per-authority and per-claim evidence; Curator computes per-claim counts, enforces local trust floors/consent/containment, and emits the final local admission verdict. Never reduce remote policy to a single opaque boolean.
2. **`SPEC-05 §6` role boundary preserved:** The publisher's `release` log establishes `rel:`; each `notary` establishes `act:` and `target:` strictly under its own authority. A publisher proof can NEVER discharge absent-notary vetoes.
3. **No automatic global ban from one notary withdrawal; no silent un-closure:** A notary withdrawal is evaluated under local policy and does not automatically ban bytes globally; an externally reversible status NEVER clears a permanent local Curator closure.

---

## Cross-Repo Acceptance Criteria (`SealLink draft.29` PR 5 × `Curator draft.14B`)

Claiming live interoperability requires passing paired positive and negative controls across **all 7 acceptance fixture families** (plus the 2 prerequisite fixtures from Joint ADRs 2 & 3):

1. **Exact package:** Identical `works.relux.curator/dir-tree-sha256` → `3b94482f…3105` on both readers; strict `WIRE_MEMBER` refusal on `dir-tree-sha512` (zero truncation/relabeling).
2. **Signed release:** Identical original bytes, `issuer`, `product`, `version`, `sequence`, `target_sha256`, and verdict; refuse wrong schema or signer domain (`seallink_v1` / `curator_v2`).
3. **Direct vs. transparency coverage:** Publication-only policy admits qualified `seallink_direct_release` (`veto_coverage = "none"` / `"presented_only"`, zero fake checkpoints); stricter veto policy refuses missing veto coverage unless `seallink_transparency` proves `veto_coverage = "complete"`.
4. **Withdrawal & closure preservation:** Identical subject mapping (`subject_mapping_version`) and outcome under agreed policy; notary withdrawal does not auto-ban bytes globally; permanent local Curator closures survive reversible external changes.
5. **Named agent continuity:** Routine lease renewal and planned `controller_policy` rotation preserve compatible live bindings; `controller_epoch` increment or revoked/replaced `affiliation_ref` requires reauthorization; scoped role `0x0b` does not bump `controller_epoch`; missing PQ proof returns `Unavailable`.
6. **Broker & custody signer:** Exact `Receipt/2` bound to locally authorized operation; refuse absent signer or broker; never infer external execution from local launch success.
7. **Crash recovery & reconciliation:** Second independent implementation reads persisted state and reconciles a lost response — zero double submission, zero stale admission, zero lost closure, and authorized close remains possible.
