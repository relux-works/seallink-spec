# SealLink Open Questions and Provisional Parameters

- **Version:** `1.0.0-draft.27`
- **Purpose:** Authoritative registry of every unresolved design item, provisional numeric constant, deferred extension, and unprofiled standard service type. Per `SPEC-00 §5.1`, readers MUST fail closed on any unprofiled `open` construct.

---

## 1. Open Normative Profiles and Protocols

| ID | Owning Spec | Status | Blocks | Topic | Current Safe Fallback / Blocking Scope |
| --- | --- | :-: | :-: | --- | --- |
| `OQ-001` | `SPEC-04 §4` (`SL-ORIG-010`) | `open` | `post-1.0` | **Trusted calendar time-interval oracle** for human majority boundary `T` (`[t_low, t_high]`). | Fail closed (`GUARDIAN_TIME_BOUNDARY`) whenever credible UTC bounds cannot be established or straddle `T`. Candidate profiles: multi-source Roughtime / signed NTS quorum + chain MTP floor. |
| `OQ-002` | `SPEC-02 §1.1` (`SL-LDGR-002`, `ADR-027`) | `open` | `post-1.0` | **General Tier 2 light / proof-bundle verifier profile** (`k >= 2` independent UTXO/name proof servers or future authenticated UTXO commitments). | Tier 1 full-node verifier remains required for all effect executors. Per `ADR-027`, a dedicated consensus-exact Tier-2 SPV profile for artifact notarization & name-history verification (`seallink-tier2-name-history/1`, `SegWitNameUpdateProof`, `LegacyFirstUpdateProof`, Namecoin AuxPoW & retarget, profile transport caps `2,000,070` hex / `1024`-hash `coinbase_branch` / `4 MiB` page with mandatory Tier-1 full-node fallback, and `trusted_checkpoint` fed by a background SPV header-syncer from block `0`, a pinned release checkpoint, or `k >= 2` independent header/RPC providers) is specified in optional module `PROFILE-artifact-v1.md`; general effect-executor Tier-2 UTXO verification remains post-v1.0. |
| `OQ-003` | `SPEC-06 §6` (`SL-GRNT-014`) | `open` | `post-1.0` | **External CAS witness wire protocol** (`advance(journal_id, token, pos, from_commit, to_commit)`). | State machine and fencing invariants are `decided`; interoperable wire transport (e.g., HTTP CAS / Raft / consensus-backed service) remains operator-local until profiled. |
| `OQ-004` | `SPEC-03 §4` (`SL-IDEN-009`, `ADR-007`) | `open` | `post-1.0` | **HTTPS `.well-known` domain-binding verification** (Channel 2 pairing between `id/<label>` and `d/<label>` or DNSSEC/NIP-05). | Per `ADR-007`, Channel 0 (inline) and Channel 1 (local cache / configured mirrors) work unconditionally; Channel 2 is an unauthenticated, strictly SHA-256 hash-pinned optional delivery hint whose availability or domain-binding never affects validity. |
| `OQ-006` | `SPEC-02 §6.3` (`SL-LDGR-013`) | `open` | `chain-tested` | **Production propagation qualification for TRUC v3 / `P2A` (`51024e73`) CPFP revocation.** | Two-node Namecoin Core `nc28.0` regtest 1p1c `submitpackage` + P2P propagation + confirmation is verified both standalone (`conformance/p2a-regtest/`) and end-to-end inside live `Tier1Verifier` Trace 03 (`conformance/traces-regtest/`, covering `minrelaytxfee = 0.001 NMC/1000 vB` and `240`-sat `P2A` dust floor). Independent operator administration, fee competition, and mainnet propagation remain required before `chain-tested` maturity (`CONFORMANCE.md §4`). |
| `OQ-007` | `SPEC-02 §3.1` (`SL-LDGR-004`) | `open` | `post-1.0` | **Optional threshold-ECDSA MPC qualification for single-key `P2WPKH` outputs.** | **Resolved for institutional branch roles in `v1.0.0-draft.7`:** `BranchKeySpec` natively supports BOTH single `CompressedPubkey66` AND compact native `P2WSH` `m-of-n` (`2 <= n <= 5`) multisig via offline PSBT for `disposer_pk`, `arbiter_pk`, `challenger_pk`, and `arbiter_or_both.arbiter` (verified live on `nc28.0` alongside `P2WSH` `namepsbt` name outputs). Optional external threshold-ECDSA MPC signing for single-key `P2WPKH` outputs remains an independent deployment option outside the v1.0 wire freeze. |

> **Recently closed:** `OQ-005` (**Hardware device & recipient algorithms**) was closed in `v1.0.0-draft.15` and cleanly partitioned in `v1.0.0-draft.16`: deterministic 103-byte OpenSSH `ssh-ed25519` (`PROTOCOL.sshsig` `-n seallink-v1` / `sha512`) sits in Core `mti_v1`, while WebAuthn/CTAP2 `fido2-es256` & `fido2-eddsa` (`rp_id`, canonical `presence ∈ {"up", "uv"}`, strict I-JSON & origin enforcement) constitute the 5th official Optional Module **`webauthn-fido2`** (`SPEC-01 §4.1`, `CONFORMANCE.md §1.1`).
>
> **Pre-`v1.0.0-rc1` Blind Dual-Impl Gate (`Blocks: rc1`):** Before freezing `v1.0.0-rc1`, **both** independent clean-room verifiers (**Go and Rust**) MUST be implemented strictly from the clean-room reader allowlist defined in `CONFORMANCE.md §4.1` item 1 (the 41-file normative corpus, all 11 `vectors/*.json` suites, `conformance/traces-regtest/SHA256SUMS`, and `conformance/floor.json` — without reading `tools/`) and pass **100%** of all 11 `vectors/*.json` suites with byte-identical canonical NDJSON (`vectors/RUNNERS.md §7`, verified via `tools/verify_rc1_gate.py` checking cycle-free dual normative digests `normative_tree_sha256` & `normative_content_sha256`, `vectors_tree_sha256`, `live_traces_sha256`, `canonical_ndjson_sha256`, and detached SSH implementer attestations via `conformance/implementer-signers` in `conformance/independent-verification.json`) alongside live two-node `nc28.0` regtest execution of `conformance/traces-regtest/run_traces_regtest.py` (**Traces 01–09**).

---

## 2. Decided Numeric Constants (Promoted & Locked for v1.0)

| ID | Owning Spec | Constant | Decided Value | Calibration Basis |
| --- | --- | --- | --- | --- |
| `OQ-010` | `SPEC-02 §4` (`SL-LDGR-008`) | `LAG` (reading-node header lag bound) | **`1` block — `decided`** | Promoted in `v1.0.0-draft.19`: verifier-owned config (never overridable by `ChainViewSnapshot`, `SL-LDGR-015`); Namecoin block propagation telemetry. |
| `OQ-011` | `SPEC-02 §4` (`SL-LDGR-008`) | `S` (block header future-timestamp bound) | **`600` seconds — `decided`** | Promoted in `v1.0.0-draft.19`: verifier-owned config (never overridable by `ChainViewSnapshot`, `SL-LDGR-015`); Namecoin consensus vs clock skew tolerances. |
| `OQ-012` | `SPEC-02 §4` (`SL-LDGR-008`) | `K` (grant `recent_block` recency ceiling) | **`432` blocks (~72 h) — `decided`** | Frozen in `v1.0.0-draft.7`: balances offline signing ceremonies against bounded replay/history walks. |
| `OQ-013` | `SPEC-02 §4` (`SL-LDGR-008`) | Risk Class 1 / Class 2 `tip_age` cutoffs | **`3600s` / `5400s` — `decided`** | Promoted in `v1.0.0-draft.19`: Namecoin block-interval tail distribution (9.88 min mean); also Tier-2 SPV default `max_tip_age_seconds = 5400s`. |
| `OQ-014` | `SPEC-03 §6` (`SL-IDEN-012`) | Host trust-root admin override delay `D` | **`1008` blocks (~7 d) — `decided`** | Promoted in `v1.0.0-draft.19` and finalized in `SPEC-03 §6`: fresh `override_id`, `effective_height = h_start + 1008`, and durable `root-cancel` cancel marker (`SL-IDEN-012`). |
| `OQ-015` | `SPEC-04 §6` (`SL-ORIG-013`) | Dual-party `name_recovery` minimum delay | **`144` blocks min (`1008` recommended) — `decided`** | Promoted in `v1.0.0-draft.19`: live-owner liveness & cancellation window. |

---

## 3. Unprofiled Standard Service Types (`registry/service-types.json`)

The following standard `service_type` names are reserved with `status = "open"` pending dedicated SLIP profiles meeting the `SPEC-07 §4.1` checklist:

| `service_type` | Planned Profile | Notes |
| --- | --- | --- |
| `xmpp` | `PROFILE-xmpp-v1.md` | Sovereign XMPP hosting bound via `manifest.providers[]`. |
| `blob` | `PROFILE-blob-v1.md` | Grant-aware content-addressed blob store (Blossom BUD-01/02/04). |
| `wallet` | `PROFILE-wallet-v1.md` | `seallink/coins` spend & budget execution (concrete executor, UTXO seal, no bearer sessions). |
| `names` | `PROFILE-names-v1.md` | Delegated update-only ledger name operations. |
| `compute` | `PROFILE-compute-v1.md` | Metered LLM/compute proxy (`seallink/cost`, `seallink/tokens`, root `window_only`, bearer sessions). |
| `rental` | `PROFILE-rental-v1.md` | Contract-bound physical/digital asset lease (`requires_contract = true`, arbiter seal). |

---

## 4. Institutional and Scope Boundaries Explicitly Outside v1.0

- **Reversible adult legal capacity (conservatorship):** v1.0 enforces strictly one-way `ward -> autonomous`. Reversible adult capacity fits cleanly as a future Optional Module SLIP extending the `status_seal` spine and critical forward-only `0x15`–`0x1f` actions (`SPEC-02 §5.2`, `SPEC-04 §7`) addressing judicial contestation and restoration without altering v1.0 wire formats.
- **Cross-chain bridge semantics:** v1.0 verifiers MAY mount multiple independent ledgers simultaneously via `chains[(network, genesis)] -> ChainView` (`SPEC-02 §1.2`), including future Ledger Binding Profiles using qualified `<chain-slug>:<net>` identifiers; however, every object and verification session binds strictly to one `(network, genesis)` pair with zero cross-chain bridge semantics.
- **Zero-Knowledge / Unlinkable Credential Presentations (ZK-SNARK / BBS+):** v1.0 uses lightweight salted SHA-256 selective-disclosure commitments (`SPEC-01 §5`) for zero trusted setup and universal auditability; unlinkable ZK proof presentations are cleanly layered as a post-v1.0 Optional Module SLIP.
- **Institutional `status_seal` / `recovery_seal` key-resilience beyond `BranchKeySpec`:** In v1.0, institutional authorities protect `status_seal` and `recovery_seal` using native `BranchKeySpec` `m-of-n` (`2 <= n <= 5`) or cold `P2WSH` multisig custody (`SPEC-04 §2.1`, `§7`). Multi-authority fallback or re-keying of a compromised `status_seal` / `recovery_seal` spine without an on-chain spend is explicitly post-v1.0 SLIP scope.
