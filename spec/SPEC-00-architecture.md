# SPEC-00: SealLink Architecture, Ontology, and Governance

- **Version:** `1.0.0-draft.27`
- **Status:** `decided` (normative rules tagged `decided` or `open`; open items tracked in `OPEN-QUESTIONS.md`)
- **Evidence / Maturity:** `prose`
- **Authors:** Ivan Oparin, Alexey Grigorev
- **Normative Language:** RFC 2119 and RFC 8174 (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY`)
- **Conformance:** `CONFORMANCE.md`

---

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

The SealLink v1.0 specification is organized as eight orthogonal normative documents plus pluggable domain profiles, 10 machine-readable normative registries, 17 closed Draft 2020-12 JSON Schemas (14 core wire schemas + `runner-contract.schema.json` in `schemas/`, plus `conformance/schemas/chainview.schema.json` and `conformance/schemas/independent-verification.schema.json`), and executable conformance vectors (`vectors/RUNNERS.md`):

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

1. **Prose defines normative behavior; the 10 normative `registry/*.json` files, 17 closed Draft 2020-12 schemas (14 core wire schemas + `runner-contract.schema.json` in `schemas/`, plus `conformance/schemas/*.schema.json`), and `vectors/*.json` define exact identifiers, grammars, and required outcomes.** If prose, schemas, registries, and test vectors disagree, the specification release is defective. An implementation is NEVER the normative oracle.
2. **Human books and whitepapers are downstream projections** of this specification. Where any guide, ADR, or projection disagrees with the 41-file normative corpus (`CONFORMANCE.md §4.1`: `spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `schemas/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, and `vectors/RUNNERS.md`), the normative specification prevails. Exploratory drafts under `profiles/drafts/` (including `profiles/drafts/registry/`) are non-normative and MUST NOT appear inside `registry/`.
3. **Rule States:** Every normative rule carries one of two states: `decided` (normative requirement) or `open` (explicitly unresolved and tracked in `OPEN-QUESTIONS.md`; readers MUST fail closed on any unprofiled open construct).
4. **Evidence / Maturity Levels:** Each specification document independently tracks its empirical maturity:
   - `prose` — normative text and schemas authored and lint-checked;
   - `vectors` — deterministic positive/negative and end-to-end RFC 8448-style byte traces published and verified against schemas and reference cryptography;
   - `dual-impl` — verified byte-for-byte identical canonical NDJSON (`vectors/RUNNERS.md §7`) across at least two independent clean-room implementations with disjoint cryptographic and JSON stacks (Go and Rust required by the `v1.0.0-rc1` release gate per `CONFORMANCE.md §4`);
   - `chain-tested` — advancing strictly after `dual-impl` (matching `CONFORMANCE.md §4`), requires all end-to-end traces (`trace-01`–`trace-09`) executed with raw transaction artifacts via a cold read-only observer against **BOTH** a live two-node Namecoin Core `nc28.0` regtest network (`conformance/p2a-regtest/` and `conformance/traces-regtest/`) **AND** production/mainnet propagation and fee-competition conditions across both independent clean-room implementations (Go and Rust).
5. **Release Freeze (`v1.0.0-rc1` -> `v1.0.0`) and Post-Freeze Evolution (`Registry Update` vs. `Optional Module SLIP` vs. Core SLIP):** Per `CONFORMANCE.md §4`, after tagging `v1.0.0-rc1` (gated by `dual-impl` plus live two-node regtest traces), promoting an authenticated release candidate (`v1.0.0-rcN`) to final `v1.0.0` updates **strictly** the release-label metadata fields across the 41 normative files (leaving `normative_content_sha256`, `vectors_tree_sha256`, `canonical_ndjson_sha256`, `live_traces_sha256`, and `total_cases` identical, verified via `tools/verify_rc1_gate.py --promoted-from`, with fresh final-tagged Go and Rust SSH attestations). Any normative change beyond those exact release-label metadata fields invalidates `normative_content_sha256` / `vectors_tree_sha256` and **MUST** cut a new release candidate (`v1.0.0-rc2`, …) with fresh Go and Rust clean-room re-qualification and signed attestations before `v1.0.0` (strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical). Once `v1.0.0` freezes, changes follow a three-tier governance process:
   - **Lightweight `Registry Update`:** Additive, non-breaking entries in `registry/locator-schemes.json` (safe-by-design RFC 3986 URI schemes enforced at runtime Step 9b against the registry without changing closed schemas, passing SSRF and credential-leakage review) and metadata/reserved-slot registrations in `registry/crypto-algorithms.json` or `registry/service-types.json` MAY be published via a lightweight `Registry Update` PR + security review + conformance vectors without opening a Core SLIP.
   - **Optional Module SLIP:** Enabling a new active wire signature algorithm (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`), new `service_type` enum member, or new `artifact-schemes.json` hash scheme on the wire requires an Optional Module SLIP shipped synchronously with a versioned schema extension and conformance vectors; v1.0 verifiers without that module enabled fail closed (`ACTION_UNSUPPORTED` / `WIRE_KEY` / `WIRE_MEMBER`).
   - **Core SLIP (`SLIP-TEMPLATE.md`):** Breaking wire-format changes, MTI cryptographic suite changes, consensus/ledger rules, new refusal codes, and new canonical object types require a numbered SealLink Improvement Proposal (`SLIP-TEMPLATE.md`) with full normative prose, Draft 2020-12 schemas, and executable conformance vectors.
6. **Algorithmic Neutrality:** SealLink v1.0 mandates a minimal, byte-deterministic **Mandatory-To-Implement (`mti_v1`)** cryptographic core (`bip340`, `p256`, `ed25519`, `ssh-ed25519`, `ecdsa-secp256k1-bip66`, `sha256`, `hash160`, `x25519`, `sha256-spki`, `sha256-fingerprint` in `registry/crypto-algorithms.json`) with zero WebAuthn/CBOR/web-origin dependencies in Core, ships **`webauthn-fido2`** (`fido2-es256`, `fido2-eddsa`) as an official v1.0 **Optional Module** (`CONFORMANCE.md §1.1`), and reserves equal-footing **`reserved_optional_module`** slots for national and post-quantum suites (including `ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, and `brainpoolp256r1`) with fail-closed `ACTION_UNSUPPORTED` / `WIRE_KEY` / `WIRE_MEMBER` isolation when disabled.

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
