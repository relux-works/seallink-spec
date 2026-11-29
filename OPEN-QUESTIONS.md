# SealLink Open Questions and Provisional Parameters

- **Version:** `1.0.0-draft.16`
- **Purpose:** Authoritative registry of every unresolved design item, provisional numeric constant, deferred extension, and unprofiled standard service type. Per `SPEC-00 §5.1`, readers MUST fail closed on any unprofiled `open` construct.

---

## 1. Open Normative Profiles and Protocols

| ID | Owning Spec | Status | Topic | Current Safe Fallback / Blocking Scope |
| --- | --- | :-: | --- | --- |
| `OQ-001` | `SPEC-04 §4` (`SL-ORIG-010`) | `open` | **Trusted calendar time-interval oracle** for human majority boundary `T` (`[t_low, t_high]`). | Fail closed (`GUARDIAN_TIME_BOUNDARY`) whenever credible UTC bounds cannot be established or straddle `T`. Candidate profiles: multi-source Roughtime / signed NTS quorum + chain MTP floor. |
| `OQ-002` | `SPEC-02 §1.1` (`SL-LDGR-002`) | `open` | **General Tier 2 light / proof-bundle verifier profile** (`k >= 2` independent UTXO/name proof servers or future authenticated UTXO commitments). | Tier 1 full-node verifier remains required for all effect executors. A dedicated consensus-exact Tier-2 SPV profile for artifact notarization & name-history verification (`seallink-tier2-name-history/1`, `SegWitNameUpdateProof`, Namecoin AuxPoW & retarget) is specified in optional module `PROFILE-artifact-v1.md`; general effect-executor Tier-2 UTXO verification remains post-v1.0. |
| `OQ-003` | `SPEC-06 §6` (`SL-GRNT-014`) | `open` | **External CAS witness wire protocol** (`advance(journal_id, token, pos, from_commit, to_commit)`). | State machine and fencing invariants are `decided`; interoperable wire transport (e.g., HTTP CAS / Raft / consensus-backed service) remains operator-local until profiled. |
| `OQ-004` | `SPEC-03 §4` (`SL-IDEN-009`) | `open` | **HTTPS `.well-known` domain-binding verification** (Channel 2 pairing between `id/<label>` and `d/<label>` or DNSSEC/NIP-05). | Channel 0 (inline) and Channel 1 (local cache / configured mirrors) work unconditionally; Channel 2 is optional and hash-pinned only. |
| `OQ-006` | `SPEC-02 §6.3` (`SL-LDGR-013`) | `open` | **Production propagation qualification for TRUC v3 / `P2A` (`51024e73`) CPFP revocation.** | Two-node Namecoin Core `nc28.0` regtest 1p1c `submitpackage` + P2P propagation + confirmation is verified both standalone (`conformance/p2a-regtest/`) and end-to-end inside live `Tier1Verifier` Trace 03 (`conformance/traces-regtest/`, covering `minrelaytxfee = 0.001 NMC/1000 vB` and `240`-sat `P2A` dust floor). Independent operator administration, fee competition, and mainnet propagation remain open before `chain-tested` maturity. |
| `OQ-007` | `SPEC-02 §3.1` (`SL-LDGR-004`) | `open` *(non-blocking)* | **Optional threshold-ECDSA MPC qualification for single-key `P2WPKH` outputs.** | **Resolved for institutional branch roles in `v1.0.0-draft.7`:** `BranchKeySpec` natively supports BOTH single `CompressedPubkey66` AND compact native `P2WSH` `m-of-n` (`2 <= n <= 5`) multisig via offline PSBT for `disposer_pk`, `arbiter_pk`, `challenger_pk`, and `arbiter_or_both.arbiter` (verified live on `nc28.0` alongside `P2WSH` `namepsbt` name outputs). Optional external threshold-ECDSA MPC signing for single-key `P2WPKH` outputs remains an independent deployment option outside the v1.0 wire freeze. |
| `OQ-008` | `SPEC-01 §4.1` (`SL-WIRE-012`) | `open` *(non-blocking; optional module `webauthn-fido2` only)* | **Authority of the enrolled WebAuthn origin.** WebAuthn signs an opaque challenge, so the origin admitted by the exact relying-party origin binding can request a signature over ANY SealLink digest (`invocation`, `owner-command`, device `statement`, `session-open`), not only `auth-challenge` / `auth-upgrade`. | Exact origin binding is `decided` (`SPEC-01 §4.1`): only the `rp_id` host itself, the `service_id` host (auth flows), or an `allowed_fido2_origins` entry is accepted. Candidate hardening: restrict `fido2-*` to `auth-challenge` / `auth-upgrade`, or pin the exact signing origin(s) inside `DeviceKeyCore`. |
| `OQ-009` | `SPEC-03 §5` (`SL-IDEN-010`) | `open` | **`expected_rp_id` semantics for a relying party unrelated to `service_id`.** `SPEC-03 §5` item 1 reads "against explicit `expected_rp_id` if configured, **or** … the hostname of `service_id`", and `profiles/drafts/PROFILE-sso-v1.md` Mode A2 relies on that opt-in (service `shop.example`, `rp_id = auth.alice.me`). | The reference verifier fails closed: `rp_id` MUST match `expected_rp_id` (when configured) **AND** be the `service_id` host or a parent domain of it (`AUTH_CHALLENGE_INVALID` otherwise), so Mode A2 is not yet admitted. The exact origin binding already accepts `host(origin) == rp_id`, so either reading can be adopted without changing it. |

> **Recently closed:** `OQ-005` (**Hardware device & recipient algorithms**) was closed in `v1.0.0-draft.15` and cleanly partitioned in `v1.0.0-draft.16`: deterministic 103-byte OpenSSH `ssh-ed25519` (`PROTOCOL.sshsig` `-n seallink-v1` / `sha512`) sits in Core `mti_v1`, while WebAuthn/CTAP2 `fido2-es256` & `fido2-eddsa` (`rp_id`, canonical `presence ∈ {"up", "uv"}`, strict I-JSON & origin enforcement) constitute the 5th official Optional Module **`webauthn-fido2`** (`SPEC-01 §4.1`, `CONFORMANCE.md §1.1`).
>
> **Pre-`v1.0.0-rc1` Blind Dual-Impl Gate:** Before freezing `v1.0.0-rc1`, an independent clean-room verifier in Rust or Go MUST be implemented strictly from `spec/`, `schemas/`, `registry/`, and `vectors/RUNNERS.md` (without reading the Python reference verifier) and pass 100% of all `vectors/*.json` suites alongside live two-node `nc28.0` regtest execution of `conformance/traces-regtest/run_traces_regtest.py` (Traces 01–08).

---

## 2. Provisional Numeric Constants (Subject to Empirical Calibration Before Freeze)

| ID | Owning Spec | Constant | Provisional Value | Calibration Basis |
| --- | --- | --- | --- | --- |
| `OQ-010` | `SPEC-02 §4` (`SL-LDGR-008`) | `LAG` (reading-node header lag bound) | `1` block | Verifier-owned config (never overridable by `ChainViewSnapshot`, `SL-LDGR-015`); Namecoin block propagation telemetry. |
| `OQ-011` | `SPEC-02 §4` (`SL-LDGR-008`) | `S` (block header future-timestamp bound) | `600` seconds | Verifier-owned config (never overridable by `ChainViewSnapshot`, `SL-LDGR-015`); Namecoin consensus vs clock skew tolerances. |
| `OQ-012` | `SPEC-02 §4` (`SL-LDGR-008`) | `K` (grant `recent_block` recency ceiling) | **`432` blocks (~72 h) — `decided`** | Frozen in `v1.0.0-draft.7`: balances offline signing ceremonies against bounded replay/history walks. |
| `OQ-013` | `SPEC-02 §4` (`SL-LDGR-008`) | Risk Class 1 / Class 2 `tip_age` cutoffs | `3600s` / `5400s` | Namecoin block-interval tail distribution (9.88 min mean). |
| `OQ-014` | `SPEC-03 §6` (`SL-IDEN-012`) | Host trust-root admin override delay `D` | `1008` blocks (~7 d) | Incident response window for human owners. |
| `OQ-015` | `SPEC-04 §6` (`SL-ORIG-013`) | Dual-party `name_recovery` minimum delay | `144` blocks min (`1008` recommended) | Live-owner liveness & cancellation window. |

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
