# ADR-007: Availability-Only Storage & Transport (`SL-ARCH-007`), SSRF-Safe `LocatorUri` SSOT, and Deferred Channel 2 (`OQ-004`)

- **Status:** `Accepted (v1.0)` *(`OQ-004` `.well-known` / DNSSEC domain binding: `Open` in `OPEN-QUESTIONS.md`; optional / deferred outside Core v1.0 / SLIP)*
- **Chapter:** A. Architecture, L1 Ledger & Threat Model
- **History:** `draft.1` (`SL-ARCH-007`) -> `draft.14` (`registry/locator-schemes.json`) -> `draft.16` (sole SSOT, `well_known_max_redirects = 0`) -> `draft.20` (`D20-DEC-9` `#` fragment ban across `HttpsUri`/`RelayUri`/`LocatorUri`, `D20-FIX-23` explicit language-independent SSRF CIDR list incl. `2001:db8::/32`, `3fff::/20`, `2001:30::/28`) -> `draft.21` (`D21-FIX-32` / `M-32` auto-fetch allowlist vs. unrecognized non-forbidden scheme wire validation & `OQ-004` status alignment) -> `draft.22` (`D22-FIX-11`/`D22-FIX-12` `sftp`/`seallink` fetch policy & `magnet:` `mt=` alignment)
- **Normative Anchors:** [`SPEC-00 §2`](../spec/SPEC-00-architecture.md), [`SPEC-03 §4`](../spec/SPEC-03-identity-and-custody.md), [`registry/locator-schemes.json`](../registry/locator-schemes.json), `SL-ARCH-007`, `SL-IDEN-009`, [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)
- **Related ADRs:** [ADR-014](ADR-014-ten-normative-ssot-registries-and-core-isolation.md), [ADR-022](ADR-022-statement-model-foreign-devices-and-salted-profiles.md)

> **Non-Normative Record:** This Architecture Decision Record documents design rationale, considered alternatives, and trade-offs. In any conflict, the 41-file normative corpus (`CONFORMANCE.md §4.1`: [`spec/`](../spec/SPEC-00-architecture.md), decided `profiles/PROFILE-*.md`, `schemas/`, `conformance/schemas/`, `registry/`, [`CONFORMANCE.md`](../CONFORMANCE.md), [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md), and [`vectors/RUNNERS.md`](../vectors/RUNNERS.md)) prevails (`SL-ARCH-010`).

## Context and Problem Statement

Manifests, entity cards, avatars, contracts, and log batches live off-chain and must be retrievable over heterogeneous networks (inline bundles, Blossom mirrors, IPFS, BitTorrent v2, Nostr, HTTPS). Untrusted locator strings embedded in public objects are a classic SSRF, credential-exfiltration, and active-content (SVG/XSS) attack vector.

## Decision Drivers

- Verifiers must never trust any mirror, CDN, relay, or transport for authenticity — only availability.
- Fetching a presenter-supplied `LocatorUri` or avatar must never reach loopback/link-local/RFC-1918 infrastructure, follow open HTTP redirect chains, leak embedded URI credentials, or execute active scripts.
- Channel 0 (inline) and Channel 1 (local cache / configured mirrors) must operate completely offline from DNS and HTTPS CAs.

## Considered Alternatives (and Why Rejected)

- **Trusting transport TLS / relay identity for document authenticity:** Violates offline verification and turns every mirror or relay into a trusted authority.
- **Unrestricted URI schemes and HTTP redirects (`<= 3` in early `SPEC-03`):** Created 3-way prose/registry drift (`gopher`/`ldap`/`smb` vs. `ws`/`blob`/`vbscript`), allowed `magnet:?tr=https://internal.corp/...` SSRF, and permitted redirect-to-metadata-IP attacks.
- **Allowing `image/svg+xml` in `card.avatar`:** Exposes every client rendering profile cards to embedded JavaScript and XXE payloads.
- **Mandating HTTPS `.well-known` domain binding in Core v1.0 (`OQ-004`):** Couples Core verification to DNS/CA infrastructure before reciprocal proof semantics are finalized.

## Decision

1. **Availability-only 4-channel cascade (`SL-ARCH-007`):** Channel 0 (inline) -> Channel 1 (local cache / Blossom / IPFS / configured mirrors) -> optional Channel 2 (`.well-known`, hash-pinned only, `OQ-004` open) -> Channel 3 (Nostr/P2P). Every fetched object is verified strictly against its pinned `SHA-256` (and cryptographic signature for signed object types; unsigned content-addressed objects such as `seallink-manifest/1` and `seallink-set-head/1` are authenticated strictly by their on-chain/manifest SHA-256 pin).
2. **Single SSOT `registry/locator-schemes.json` (`D20-DEC-9`, `D20-FIX-23`, `D22-FIX-11`, `D22-FIX-12`, `D25-FIX-13`, `D26-FIX-03`, `D26-FIX-18`):** Enforces a closed 7-scheme `LocatorUri` syntax allowlist (`https`, `blossom`, `ipfs`, `magnet`, `nostr`, `sftp` [never auto-fetched without explicit operator opt-in], `seallink` [logical identifier only, never direct network fetch]; unrecognized non-forbidden RFC 3986 schemes pass wire validation without auto-fetch, while `wss://` in any `LocatorUri` field is validated strictly via `RelayUri` rules — never treated as an unvalidated future scheme — matching `SPEC-01 §7` and `registry/locator-schemes.json`), **20 explicitly forbidden schemes** (`http`, `ws`, `javascript`, `data`, `file`, `ftp`, `blob`, `vbscript`, `gopher`, `ldap`, `ldaps`, `dict`, `smb`, `ssh`, `filesystem`, `view-source`, `about`, `chrome-extension`, `moz-extension`, `redis`), ban on URI credentials (`user@`) and `#` fragments (uniform across `HttpsUri`, `RelayUri`, `LocatorUri`, and `transport-binding` `endpoint`s — enforcing strict `ssh://` / `https://` / `wss://` / `host:port` grammar with zero query/fragment/userinfo/private-IP bypasses), strict `blossom://<host>/<64hex>`, canonical CIDv1 `ipfs://` (`bafy...`/`bafk...`), and tracker-free `magnet:` syntax (no `tr=/ws=/xs=/as=/x.pe=/mt=`), **`well_known_max_redirects: 0`**, and an explicit language-independent SSRF blocked CIDR list (`ssrf_protection_rules`, including `require_ipv6_global_unicast_cidr: "2000::/3"`, `2001:db8::/32`, `3fff::/20`, and RFC 9374 `2001:30::/28` rather than runtime-specific `ipaddress.is_global`).
3. **Raster-only avatars:** `card.avatar` permits only `image/png`, `image/jpeg`, `image/webp`, `image/avif` (`<= 10 MiB`, SHA-256 verified before sandboxed decode, EXIF/XMP/ICC stripped; SVG strictly forbidden).

## Consequences and Trade-offs

- **Benefits:** Zero transport trust assumptions, deterministic Step 9b.2 `WIRE_STRING` validation across implementations, strong default SSRF/XSS hygiene.
- **Costs / Accepted Limits:** Domain-to-name cryptographic binding (`.well-known` / DNSSEC / NIP-05) remains non-normative in v1.0 (`profiles/drafts/PROFILE-domain-binding-v1.md`, `OQ-004`).

## Reconsideration / Evolution Path (`v2` / SLIP)

Domain binding (`OQ-004`) and additional content-addressed locator schemes are added cleanly via SLIP updates to `registry/locator-schemes.json`.
