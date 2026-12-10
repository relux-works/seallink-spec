# PROFILE-social-v1: SealLink Social (`SLSC`), Sovereign Profiles, Nostr Relays as Organizations, and L1 Anchoring

- **Version:** `0.1.0-draft` (targeting SealLink Core `1.0.0-draft.26`)
- **Status:** `exploratory-draft (non-normative)` — NOT part of the frozen v1.0 Core conformance bar; candidate for a post-v1.0 Standard Profile SLIP + companion Nostr NIPs (`NIP-XX`, `NIP-YY`).
- **Reserved Sibling `OP_RETURN` Prefix:** `SLSC` (`534c5343`, officially reserved in `registry/opreturn-actions.json` & ignored by `SLNK` Core verifiers per `SPEC-02 §5.2`, using versioned typed framing `SLSC <ver:1B=0x01> <kind:1B> <payload>` so sub-profiles never collide)
- **Core Primitives Used:** `SPEC-03` (`seallink-card/1` avatars & links, unified `seallink-set-head/1` depth-20 `sets.certs` salted `profile-section` & `identity-link`, depth-34 `sets.members` `MemberEntryProof`, strictly zero-authority top-level `nostr` field), `SPEC-05` (`seallink-credential/1` `log_tracked` with `LOG_COMPROMISED` / `LOG_ENTRY_REVOKED`, `seallink-release/1`).

---

## 1. Sovereign Social & Professional Profiles

SealLink already provides every cryptographic building block required for full-featured social, professional (LinkedIn-class), and private (e.g., dating / community) profiles without any central platform lock-in:

1. **Public Card (`seallink-card/1`, `manifest.sets.card`):** `display`, `role`, `contact`, `transports[]`, `relays[]` (`wss://`), primary `avatar` + up to 8 contextual `avatars` (`AvatarRef`, sandboxed raster-only), and up to 32 `links[]` (`LocatorUri` conforming to `registry/locator-schemes.json`).
2. **Modular Profile Sections (`seallink-statement/1`, `statement_kind = "profile-section"` in depth-20 `sets.certs`):**
   - Arbitrary reverse-domain `section_kind` documents (`org.seallink.social/bio`, `org.seallink.career/resume`, `org.seallink.social/portfolio`, `org.seallink.social/dating`), each carrying an independent monotonic `seq` scoped to `(issuer.name, issuer.registration, statement_kind, SHA256(JCS(subject)))`.
   - Supports `visibility = "public"` (with `locators[]`) AND `visibility = "private"` (forbidding `locators[]`, committing `body_sha256 = H_tag("seallink-clause/1", body_salt_32B || body_bytes)`, hidden inside depth-20 `sets.certs` and selectively revealed via `SetEntryMerkleProof`).
3. **Unilateral vs. Bilateral Identity & Organizational Verification (`identity-link` + depth-34 `sets.members` + `seallink-credential/1`):**
   - **Strict Unilateral vs. Bilateral Distinction:** A single actor's `identity-link` statement is **unilateral** (a self-claim only) and MUST be labeled as unverified unless the named `peer` publishes a **reciprocal** `identity-link` (or `seallink-member-entry/1`) verified against the peer's own confirmed ledger history!
   - **Multi-persona proof (`same-controller`):** An actor can maintain separate `id/alice-dating` and `id/alice-pro` names, keeping them unlinkable publicly while proving common control selectively to one trusted peer via **reciprocal** `identity-link (relation = "same-controller")` + depth-20 `SetEntryMerkleProof` from both names!
   - **Verified employment & membership (`member-of`):** Organization `id/acme` includes `NamePin(id/alice)` with `roles: ["staff-engineer"]` and disposable `seal` in depth-34 `sets.members` (`seallink-set-head/1` + `seallink-member-entry/1`), while `id/alice` publishes a reciprocal `identity-link (relation = "member-of", peer = NamePin(id/acme), roles = ["staff-engineer"])`. Relying parties treat the **intersection of mutually attested `roles[]`** as verified active membership.
   - **Work-history / diploma attestations (`seallink-credential/1`):** Universities and former employers issue `eternal` or `log_tracked` (`0x14`, `role = "cred"`, distinguishing permanent `LOG_COMPROMISED` / `CRED_REVOKED_FOR_CAUSE` from reversible `LOG_ENTRY_REVOKED`) credentials; the holder references chosen credentials from their `org.seallink.career/resume` `profile-section`.

---

## 2. Nostr Relay as a SealLink Organization (`id/relay-relux`)

A Nostr relay operates as a standard sovereign SealLink actor (`id/relay-relux`) with **strict separation of HTTP management vs. WebSocket relay URIs** (matching `schemas/manifest.schema.json` & `schemas/card.schema.json`):

- **`manifest.service.endpoint` (`HttpsUri`, `https://` ONLY):** Points to the relay's NIP-11 / administrative HTTPS endpoint (e.g., `https://relay.relux.works`) with pinned `tls_spki_sha256` and `receipt_key`.
- **`card.relays[]` (`RelayUri`, `wss://`) and/or `transport-binding (transport = "nostr", key_alg = "bip340")`:** Publishes the actual WebSocket relay URL (`wss://relay.relux.works`) and pinned TLS/Nostr keys.
- **Anti-spam membership & instant ban (`sets.members` depth-34):** Paying or verified relay members receive a `seallink-member-entry/1` inside the relay's depth-34 sparse Merkle tree (`seallink-set-head/1`, supporting up to $2^{34}$ members with `~3.1–3.9 KiB` proofs and zero member-list scraping). Banning a spammer spends their single disposable member `seal` (`SEAL_SPENT`)!
- **Zero lock-in:** Users can belong to 3–5 relays simultaneously and switch relays in minutes while keeping `id/<user>` and all followers intact.

---

## 3. Proposed Nostr Improvement Proposals (`NIP-XX` & `NIP-YY`)

1. **`NIP-XX` — Namecoin `id/` Sovereign Identity & Key Rotation:**
   - Reuses SealLink's strictly **zero-authority** optional top-level `nostr` field in Namecoin's 520-byte `name-value` (`SPEC-03 §1.1`, direct 64-hex or NIP-05 `names._`) plus `link.grant`-signed `transport-binding (transport = "nostr", key_alg = "bip340")` for verifiable Nostr key rotation surviving compromise of an old Nostr `nsec` (remembering that `nostr` NEVER authorizes SealLink grants or authentication!).
   - Clients display verified SealLink handles (`id/alice`) alongside optional `origin_class` badges (`person` / `organization` / `agent`) checked locally against user-configured `trusted_origin_issuer_pins`.
2. **`NIP-YY` — L1 Merkle Anchoring for Nostr Relays & Authors (`SLSC` `OP_RETURN`):**
   - Relays or authors periodically commit Merkle roots of Nostr event IDs into standalone Namecoin `OP_RETURN` transactions using the reserved **`SLSC` (`534c5343`)** prefix with explicit sub-version/kind bytes (`SLSC 0x01 0x01 <merkle_root_32B>` for Nostr event archives; `SLSC 0x01 0x02 <statement_sha256_32B>` for ceremonial social attestations — keeping sub-kinds disjoint and strictly separate from `SLNK` transactions so Namecoin's 1-`OP_RETURN` standard relay policy is never violated!).
   - **Honest availability & completeness boundary:** Archived event bundles distributed over Blossom (`loc_type = 0x01`), BitTorrent v2 (`0x02`/`0x04`), or IPFS (`0x03`) are verified by set-union over `event.id` against confirmed `SLSC` Merkle anchors. An `SLSC` anchor proves *existence and integrity* of the archived event set as of block height `h` — it does **NOT** guarantee that off-chain mirrors remain online (availability depends on at least one surviving copy) and does **NOT** prove that the author/relay omitted no unanchored events outside that set!

---

## 4. Stateless `SLSC` L1 Anchoring vs. Stateful Relay Execution Boundary

| Dimension | Stateless `SLSC` L1 Anchoring (`NIP-YY`) | Stateful Relay Execution (`id/relay-relux`) |
| --- | --- | --- |
| **Primary Primitive** | Standalone `OP_RETURN SLSC 0x01 <kind> <32B>` commitment | `seallink-grant/1` / `seallink-invocation/1` + `sets.members` (`D=34`) |
| **`FencedJournal` Required?** | **NO** — purely stateless chain-anchor verification | **YES** — mandatory `(network, genesis)`-partitioned CAS journal (`SPEC-06 §6`) |
| **Replay & Quota Enforcement** | None (anchoring is idempotent timestamping) | Atomic `reservation` / `settlement` debits, nonce replay, & durable closures |
| **Revocation / Ban Mechanism** | Immutable historical archive anchor (no revocation state) | Live UTXO spend of disposable member `seal` (`SEAL_SPENT`) & grant seals |
| **Chain Observation Requirement** | Confirmed `SLSC` inclusion at block height `h` | Live `ChainView` observation bracket + comparison peer + `pre_effect_recheck` |
| **Core v1.0 Conformance Scope** | Ignored by `SLNK` Core verifiers (`SPEC-02 §5.2`, non-normative draft) | Reuses Core `SPEC-03` / `SPEC-06` verification rules verbatim |
