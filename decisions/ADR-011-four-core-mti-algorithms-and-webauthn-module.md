# ADR-011: Four Core `mti_v1` Algorithms (`bip340`, `p256`, `ed25519`, 103B `ssh-ed25519`) + 5th Optional Module `webauthn-fido2` (`OQ-005`)

- **Status:** `Accepted (v1.0)` *(OpenSSH `sk-*` / ECDSA SSH & PQC: `Deferred to v2 / SLIP`)*
- **Amendment:** Amended in draft.29 by [ADR-039](ADR-039-lean-core-pqc-first-and-controller-continuity.md).
- **Chapter:** B. Wire Format, Cryptography & Schemas
- **History:** `draft.3` (`p256`/`ed25519`) -> `draft.15` (`OQ-005` hardware wrappers) -> `draft.16` (extracted `webauthn-fido2`) -> `draft.17` (local `expected_rp_id`, CBOR §4.2.1, I-JSON `<= 16`) -> `draft.19` (`D19-FIX-11` non-web-only `allowed_origins` & combined CBOR tag+container depth `<= 16`, `D19-FIX-12` strict `RpIdStr` check) -> `draft.20` (`D20-FIX-12` unified `expected_rp_id` across all 6 FIDO2 entrypoints, `D20-FIX-38` `allowed_origins` dangerous-scheme ban, `D20-DEC-9` `RpIdStr` prose↔schema alignment, `D20-FIX-20/21` Ed25519 small-order `R` pins & `AUTH_CHALLENGE_INVALID` RP-ID alignment) -> `draft.21` (`D21-FIX-32` / `L-18` `DOCS-03c` exact 6 FIDO2 entrypoint names) -> `draft.22` (`D22-FIX-12` exact 5 PQC/national reserved slots vs. `sk-*`)
- **Normative Anchors:** [`SPEC-01 §4.1`](../spec/SPEC-01-wire-and-crypto.md), [`CONFORMANCE.md §1.1`](../CONFORMANCE.md), [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json), `SL-WIRE-012`
- **Related ADRs:** [ADR-009](ADR-009-restricted-jcs-canonical-wire-encoding.md), [ADR-012](ADR-012-strict-key-role-separation-and-bip340-authority.md), [ADR-018](ADR-018-named-recipient-sets-auth-and-zero-authority-nostr.md), [ADR-034](ADR-034-five-optional-modules-and-exploratory-draft-profiles.md), [ADR-036](ADR-036-canonical-device-key-specs-and-local-time-constants.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Hardware signers (Secure Enclave, YubiKey, OpenSSH agents, WebAuthn passkeys) are vital for real-world custody (`OQ-005`). However, embedding WebAuthn/FIDO2 straight into Core `mti_v1` during `draft.15` dragged a second non-JCS JSON parser (`clientDataJSON`), CBOR `authenticatorData` parsing, and browser origin/RP-ID security policy into every minimal offline verifier — generating ~45% of all `draft.15` blockers!

## Decision Drivers

- Keep Core `mti_v1` purely byte-deterministic, offline-auditable, and free of browser-origin policy or secondary JSON/CBOR parsers.
- Support real unmodified OpenSSH (`ssh-keygen -Y sign`) and standard hardware curves (`P-256`, `Ed25519`) in Core without wire incompatibility.
- Ensure WebAuthn/FIDO2 verification, when enabled, is completely watertight against `UP=0` silent signing, cross-RP confused-deputy relay, subdomain phishing, and duplicate-key `clientDataJSON` smuggling.

## Considered Alternatives (and Why Rejected)

- **Keeping `fido2-es256` / `fido2-eddsa` inside Core `mti_v1` (`draft.15`):** Forced offline release/diploma verifiers to implement WebAuthn origin policies, I-JSON duplicate-key rejection, and RFC 8949 CBOR validation; caused massive spec-vs-code drift.
- **Draft.15 prose SSHSIG (`seallink` / `sha256` / raw `digest`, 68 B):** Wire-incompatible with stock OpenSSH `ssh-keygen -Y sign`, which always hashes the message (`SHA512(digest)`).
- **Adding OpenSSH `sk-*` (`sk-ssh-ed25519@openssh.com`) or ECDSA SSH in MTI v1.0:** `PROTOCOL.u2f` uses `"ssh:"` application strings incompatible with RFC-1035 `RpIdStr` and lacks `clientDataJSON`, expanding Core surface unnecessarily.
- **Changing pre-hashed `p256` for browser WebCrypto (`NONEwithECDSA` unavailable):** Breaks symmetry with `bip340`/`ed25519` and standard HSM/Secure Enclave APIs; browsers instead use `fido2-es256` (or `ed25519`).

## Decision

Partition `OQ-005` cleanly into **4 Core `mti_v1` algorithms** and a **5th Optional Module `webauthn-fido2`**:

1. **Core `mti_v1`:**
   - `bip340` (secp256k1 Schnorr, 32B x-only),
   - `p256` (NIST P-256 ECDSA, compressed 33B pubkey, strict low-S raw 64B `r||s` over 32B `digest`),
   - `ed25519` (RFC 8032 strict cofactorless, rejecting small-order/non-canonical points including small-order `R` and `S >= L`, pinned by dedicated conformance vectors),
   - `ssh-ed25519` (deterministic 103B `PROTOCOL.sshsig` preimage: `b"SSHSIG" || str("seallink-v1") || str("") || str("sha512") || str(SHA512(digest32))`, verified live against stock OpenSSH `ssh-keygen -Y sign -n seallink-v1`), plus `hash160` (`RIPEMD160(SHA256(x))`) for SegWit P2WPKH/Namecoin `OP_NAME_NEW` commitments.
2. **Optional Module `webauthn-fido2` (`fido2-es256`, `fido2-eddsa`):** Disabled by default (`ACTION_UNSUPPORTED` on Step 9a). When enabled, enforces unconditional `UP = 1`, `AT = 0`, exact 37B (`ED = 0`) or strict RFC 8949 §4.2.1 deterministic CBOR map with combined tag+container depth `<= 16` (`ED = 1`, `D19-FIX-11`), strict I-JSON depth `<= 16` `clientDataJSON` (no BOM, duplicates, noncharacters, `NaN`/`Infinity`, `crossOrigin != true`, no `topOrigin`), strict `https://` origin binding to IPv4-free RFC-1035 `rp_id` (validated strictly against `RpIdStr` where the final label begins with an ASCII letter, permitting `rp_id = "localhost"` with `https://localhost[:port]` and opt-in dev `http://localhost[:port]` strictly under explicit `allow_localhost_fido2 = true`; `rp_id` mismatch refuses `AUTH_CHALLENGE_INVALID` on auth challenges, with `service_id` fallback restricted strictly to Namecoin namespaces `^(?:id|d|p)/...`, and `allowed_origins` restricted exclusively to the closed two-prefix native allowlist `android:apk-key-hash:` / `ios:bundle-id:`, banning `https://`, `http://`, unknown schemes, and whitespace per `D20-FIX-38` / `D25-FIX-13`), client-side DER-to-raw low-S normalization, unified **locally configured `expected_rp_id`** (`expected_rp_id or executor_cfg.get("expected_rp_id") or self.expected_rp_id`) across all 6 FIDO2 entrypoints (`verify_statement`, `verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `admit_and_reserve`, `verify_session_open` per `D20-FIX-12`), and **mandatory default `expected_hosts = {expected_rp_id}`** on all non-`service_id` FIDO2 objects (`SPEC-01 §4.1`, `D25-FIX-13` / `B05`) so sibling subdomains and cross-port origins cannot spoof assertions when `expected_hosts` is omitted.

## Consequences and Trade-offs

- **Benefits:** Pure, tiny Core crypto surface; real `ssh-keygen` interop out of the box; WebAuthn security hardened to production standards without burdening non-web verifiers; clear `authenticator-asserted` (not overstated `hardware-attested`) terminology.
- **Costs / Accepted Limits:** Browsers using passkeys require verifiers to opt into `webauthn-fido2`; OpenSSH `sk-*` hardware keys and PQC/national suites wait for post-v1.0 SLIPs (5 PQC/national `reserved_optional_module` slots already reserved in `registry/crypto-algorithms.json`).

## Reconsideration / Evolution Path (`v2` / SLIP)

Post-quantum (`ml-dsa-65`, `bip340+ml-dsa-65`), national suites (`gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`), and OpenSSH `sk-*` plug directly into `registry/crypto-algorithms.json` as equal-footing optional modules via SLIP.
