# PROFILE-e2ee-messaging-v1: Independent E2EE Messenger & Encryption Key Authentication (Zero Safety Numbers)

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.24`)
- **Status:** `exploratory-draft (non-normative)` — NOT part of the frozen v1.0 Core conformance bar; candidate for a post-v1.0 Standard Profile SLIP (`SPEC-07 §4`).
- **Core Primitives Used:** `SPEC-01` (`x25519` RFC 7748 canonical bit-255 cleared & non-low-order, `ed25519`, `p256`, `bip340`, `sha256-fingerprint` RFC 9580 v6), `SPEC-03` (`link.grant`-signed `seallink-statement/1` `statement_kind = "transport-binding"` in unified depth-20 `manifest.sets.certs` `seallink-set-head/1`, subject-scoped `statement.seq`, optional disposable `seal`).

---

## 1. Security Model & Contour Isolation

Messaging apps parse untrusted media (images, video, voice notes, archives) and therefore face elevated client-side 0-day risk. `PROFILE-e2ee-messaging-v1` enforces **strict contour isolation**:
1. **Messaging keys NEVER enter `sets.devices` or `link.*`:** An E2EE client generates its own local identity/encryption keypair (`X25519`, `Ed25519`, OpenPGP v6, `age`, or MLS signature key) inside the messenger sandbox without access to `name_owner` or `grant` private keys.
2. **`link.grant`-signed binding (`transport-binding`):** The messenger exports ONLY its public key to the user's SealLink wallet, which signs a `seallink-statement/1 (statement_kind = "transport-binding")` using the user's **`link.grant`** policy (NEVER a `sets.devices` key, which is refused with `DEVICE_UNAUTHORIZED` by foreign verifiers per `SL-ARCH-006`!) anchored in the user's depth-20 `manifest.sets.certs` (`seallink-set-head/1` with `set_kind = "certs"`) with an optional disposable UTXO `seal` (`tx_revoke` pre-signed with `P2A` CPFP).
3. **Concurrent multi-transport statements (`statement.seq` scoping):** Because Core scopes `statement.seq` per **`(issuer.name, issuer.registration, statement_kind, SHA256(canonical_JCS(subject)))`** (`SPEC-03 §3.1`), an actor cleanly maintains independent concurrent `transport-binding` statements across Matrix, XMPP, OpenPGP, `age`, and multiple MLS devices without `seq` collision!
4. **Zero Safety Numbers & Zero Trust in Messenger Servers:** When `id/alice` opens a chat with `id/bob`, Alice's client verifies `id/bob`'s `transport-binding` directly against Namecoin (`m.h -> sets.certs -> SetEntryMerkleProof -> verify_set_entry`), mathematically defeating server-side MITM key injection without out-of-band Safety Number QR scanning or centralized Key Transparency servers!

---

## 2. Supported Transports & Key Bindings (Exact Core `schemas/manifest.schema.json` Matrix)

Every `(transport, key_alg)` pair below matches the normative `TransportBindingSubject` compatibility matrix in SealLink Core `v1.0.0-draft.24` (`schemas/manifest.schema.json`):

| `transport` | Allowed `key_alg` (Core Schema) | `endpoint` Convention | Use Case |
| --- | --- | --- | --- |
| `matrix` | `ed25519` | `@alice:matrix.example` (or `matrix://...`) | Matrix Cross-Signing Master Key (MSK) or Ed25519 device identity verification |
| `xmpp` | `sha256-spki` / `ed25519` / `x25519` / `sha256-fingerprint` | `alice@xmpp.example` | XMPP OMEMO identity key / TLS SPKI authentication |
| `signal` | `x25519` / `ed25519` | Signal ACI / handle | Eliminates manual Signal Safety Number verification (canonical bit-255 `x25519`) |
| `telegram` | `ed25519` / `sha256-fingerprint` | `@alice` / E2EE overlay handle | Overlay E2EE verification on Telegram-compatible dual-mode clients |
| `mls` | `ed25519` / `p256` | `mls://<delivery-service>/id/alice/<device-id>` | **MLS (RFC 9420)** credential leaf `SignaturePublicKey` for multi-device E2EE group & 1:1 messaging over Nostr/relays |
| `openpgp` | `ed25519` / `p256` / `sha256-fingerprint` | `alice@example.org` | **RFC 9580 OpenPGP v6** 32-byte SHA-256 primary key fingerprint (`sha256-fingerprint`) or raw Ed25519/P-256 key *(Note: legacy OpenPGP v4 uses 20-byte SHA-1 fingerprints and MUST NOT be zero-padded into 32-byte `sha256-fingerprint`!)* |
| `age` | `x25519` | `age1...` / label | Modern file & backup encryption key (`age-encryption.org/v1`, canonical bit-255 `x25519`) |
| `nostr` | `bip340` | `wss://relay.example` | Nostr messaging / NIP-44 / relay endpoint binding |
| `email` | `ed25519` / `p256` / `sha256-fingerprint` | `alice@example.org` | S/MIME (SHA-256 cert fingerprint) / OpenPGP v6 email encryption binding |

---

## 3. MLS (RFC 9420) Multi-Device Overlay & Fast Revocation

1. **Multi-device E2EE via MLS (`transport = "mls"`):** Each of `id/alice`'s messaging clients publishes an MLS `BasicCredential` referencing `NamePin(id/alice)` plus a `link.grant`-signed `transport-binding` statement committing its MLS leaf `ed25519`/`p256` public key (distinct per-device `endpoint`) and an individual disposable UTXO `seal`. Adding a phone or laptop adds a new MLS leaf without sharing private keys between devices.
2. **Revocation vs. MLS Epoch Commit:** Spending a lost phone's `statement.seal` signals `SEAL_SPENT` to every MLS group peer at mempool speed, prompting peers to emit an MLS `Remove` proposal; **post-compromise security (PCS) takes effect only once a group member commits the `Remove` proposal and advances the MLS epoch** (clients MUST block outbound application messages to the revoked leaf until the committed epoch removes it!).
3. **Stale/revoked key behavior:** Clients verifying a peer's `transport-binding` MUST enforce `not_before <= now < not_after`, monotonic `seq` per subject, `SL-IDEN-003` name history, and live `statement.seal` (`SEAL_SPENT` -> hard red warning & block outbound encryption!).
4. **Selective disclosure:** Private messaging bindings (e.g., an unlisted personal Matrix or Signal handle) omit public mirrors and are proven on-demand via depth-20 `SetEntryMerkleProof` directly inside the initial E2EE handshake!
