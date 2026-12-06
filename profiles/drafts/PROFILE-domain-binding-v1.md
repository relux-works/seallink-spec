# PROFILE-domain-binding-v1: Channel 2 HTTPS `.well-known`, `.bit` (`d/`), and DNSSEC Domain Binding

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.23`)
- **Status:** `exploratory-draft (non-normative)` — NOT part of the frozen v1.0 Core conformance bar; candidate profile for **`OQ-004`** (`OPEN-QUESTIONS.md`, `SPEC-03 §4` `SL-IDEN-009`; `OQ-004` remains `open` until a formal SLIP passes review).
- **Core Primitives Used:** `SPEC-03 §4` (4-channel non-exclusive cascade, `registry/locator-schemes.json` SSOT SSRF & `well_known_max_redirects = 0` protection), `SPEC-03 §3.1` (unified `seallink-set-head/1` depth-20 `sets.certs`, `link.grant`-signed `transport-binding` `https-tls-spki`), `SPEC-02` (Namecoin `d/` namespace).

---

## 1. Purpose & Non-Exclusive Availability Invariant

Channel 2 (`https://<domain>/.well-known/seallink/<object>/<sha256>`) is strictly an **optional availability hint** (`SL-ARCH-007`, `SL-IDEN-009`):
- Authenticity ALWAYS comes from exact `SHA256(bytes) == m.h` (or confirmed manifest pin) — NEVER from HTTPS CA trust alone.
- Channel 0 (inline presentation) and Channel 1 (local cache / Blossom / mirrors) ALWAYS work unconditionally, even for opaque names (`id/u-8f3a91c4e2`) with zero domain.

`PROFILE-domain-binding-v1` specifies how an actor `id/<label>` explicitly and bi-directionally binds an Internet DNS domain (`example.org`) or Namecoin `.bit` domain (`d/<label>`) for Channel 2 discovery and human-facing display without enabling spoofed domain hijacking.

---

## 2. Three Bi-Directional Domain Binding Mechanisms

A verifier MUST treat a domain binding as **verified** ONLY when BOTH directions match (`id/` -> domain AND domain -> `id/`). Generic display-only `card.links[]` entries or coincidental shared-custodian `owner_policy` keys are **NEVER** sufficient on their own as bilateral domain-binding proof! Every forward claim MUST be an explicit `link.grant`-signed `seallink-statement/1 (statement_kind = "transport-binding", transport = "https-tls-spki", key_alg = "sha256-spki", endpoint = "https://<domain>")` anchored in `id/<label>`'s confirmed `sets.certs` (or `manifest.service.endpoint = "https://<domain>"` + `tls_spki_sha256`), and every reverse claim MUST name the exact `(name, registration: {"txid", "vout"})` (plus `network` and `genesis`):

### 2.1 Namecoin Native `.bit` Binding (`id/<label>` <-> `d/<label>`)
1. **Forward claim (`id/` -> `d/`):** `id/<label>` publishes a `link.grant`-signed `seallink-statement/1 (statement_kind = "transport-binding", transport = "https-tls-spki", key_alg = "sha256-spki", endpoint = "https://<label>.bit")` inside `sets.certs` (or `manifest.service.endpoint = "https://<label>.bit"` + `tls_spki_sha256`).
2. **Reverse claim (`d/` -> `id/`):** Namecoin `d/<label>`'s confirmed `OP_NAME_UPDATE` JSON carries `"seallink": {"network": "main", "name": "id/<label>", "registration": {"txid": "<64hex>", "vout": 0}}` (explicitly matching the structured `Outpoint` representation used everywhere in SealLink!).
3. **Zero-CA TLS:** Clients connect to `<label>.bit` authenticating TLS strictly against the verified `tls_spki_sha256` / `https-tls-spki` pin (never relying on WebPKI CAs!).

### 2.2 Classic DNS / DNSSEC Binding (`_seallink.<domain>`)
1. **Forward claim:** `id/<label>` publishes a `link.grant`-signed `seallink-statement/1 (statement_kind = "transport-binding", transport = "https-tls-spki", key_alg = "sha256-spki", endpoint = "https://<domain>")` inside `sets.certs` (NEVER relying on display-only `card.links[]`!).
2. **Reverse claim (DNSSEC-validated TXT record):**
   ```text
   _seallink.example.org. IN TXT "v=seallink1; net=main; name=id/alice; reg_txid=<64hex>; reg_vout=0"
   ```
   Verifiers validating DNSSEC MUST require `AD` (Authenticated Data) from a local validating resolver and confirm exact `(network, name, registration.txid, registration.vout)` equality.

### 2.3 HTTPS `.well-known` Mutual Discovery & Blob Layout
When DNSSEC is unavailable, HTTPS `.well-known/seallink/identity.json` provides a **WebPKI-only mutable discovery hint** (distinct from immutable content-addressed Channel 2 blobs below) that MUST be cross-verified against the actor's confirmed forward `transport-binding` (`sets.certs` / `manifest.service`) on Namecoin:
- **`/.well-known/seallink/identity.json` (unhashed mutable reverse-correlation pointer; strict `<= 4 KiB` JCS cap, never trusted as a signed SealLink object):**
  ```json
  {
    "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
    "name": "id/alice",
    "network": "main",
    "registration": { "txid": "<64hex>", "vout": 0 }
  }
  ```
- **Content-addressed immutable object endpoints (`Cache-Control: public, max-age=31536000, immutable`, `Access-Control-Allow-Origin: *`):**
  - `/.well-known/seallink/manifest/<sha256>`
  - `/.well-known/seallink/blobs/<sha256>` (cards, set heads, proofs, public profile sections, tickets)
- **Mandatory SSRF & zero-redirect hardening (`SPEC-03 §4`, SSOT `registry/locator-schemes.json`):** Clients fetching Channel 2 `.well-known` URLs MUST unmap IPv4-mapped IPv6 (`::ffff:0:0/96`), block ALL non-global RFC 6890 / NAT64 / 6to4 / Teredo addresses, pin resolved socket IPs against DNS rebinding, enforce **`well_known_max_redirects = 0`** (rejecting ALL HTTP 3xx redirects on `.well-known` endpoints to prevent redirect-based SSRF or cross-domain hijacking!), enforce `max_bytes` (`<= 1 MiB` for content-addressed blobs; `<= 4 KiB` for `identity.json`), and for all content-addressed `/manifest/<sha256>` and `/blobs/<sha256>` endpoints verify `SHA256(bytes) == expected_sha256` before JSON parsing!
