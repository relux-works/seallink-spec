# SealLink `v1.0.0-draft.23` — Phase 1 Blind Spec-Only Attack Hypotheses

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Target Ref / Tag:** `v1.0.0-draft.23`
- **Target Commit / Tree / Tag Object:** `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` / `5aa98fec19359ed4784e03819babb7cd29c42ca1` / `d750960bd4acf0d7b05a84d4cec09d95024faff6`
- **Audit Protocol:** Phase 1 Strict Spec-Only Blind Threat Model (Commit #1). Zero files outside `spec/`, `profiles/PROFILE-*.md`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md`, and `OPEN-QUESTIONS.md` were read, grepped, or inspected prior to this commit (`tools/`, `vectors/`, `CHANGELOG.md`, `decisions/`, `git log`/`git diff`, and other `audit/*` branches strictly excluded).

---

## Executive Summary of Phase-1 Hypotheses

Across all five protocol surfaces and cross-module seams, blind adversarial analysis of the normative `v1.0.0-draft.23` specification corpus surfaced **46 concrete attack hypotheses** spanning cryptographic soundness, ledger/SPV consensus verification, state-machine split-brain / permanent bricking, journal/witness exhaustion, and clean-room Go/Rust/Python divergence traps:

| Surface | Hypothesis IDs | Count | Top Adversarial Themes |
| --- | --- | :-: | --- |
| **1. Wire, Crypto, Hardware Auth & SSRF** | `H1-01` – `H1-11` | 11 | JCS/pipeline precedence contradictions, `ClauseObject` `\n` conflict, CBOR RFC 8949 vs CTAP2 & numeric-key traps, FIDO2 `allowed_origins` & `service_id` apex fallback, `TransportBindingSubject`/`nostr.relays`/`magnet:` SSRF bypasses |
| **2. Namecoin Consensus, Scripts & Tier-2 SPV** | `H2-01` – `H2-07` | 7 | `16,385`-update post-theft `0x0b` cliff defeating `h_seg`, unbound Tier-2 `block_header_hex` zero-PoW forgery, missing Tier-2 `h_seg` & multi-break `h_seg`, `NAME_ROLE_CHANGED` tightening & mempool transfer contradiction, `256`-block scan breaking `SEAL_SPENT`, high-S/minimal-push/BIP-143/`CScriptNum` traps |
| **3. Origin & Guardianship State Machine** | `H3-01` – `H3-07` | 7 | Hostile `B_1` permanent bricking (`16,385` updates / `1024` automaton steps), `0x0f` `retain_active` mempool-straddle split-brain & roster-spine DoS, fail-open `cancel_block_time` `ADMIT B_2` split-brain, `0x13` Phase-2b/truncation/intra-block races, `unknown_unspent_spk` split-brain, `SL-ORIG-006` Pass-1 vs `D23-FIX-06` deadlock |
| **4. Contracts, Credentials, `0x14` Logs & Gatekeeper** | `H4-01` – `H4-09` | 9 | Empty-`peaks` `seq == max_seq + 1` history rewrite (`C_{k-1}` unconstrained), Mode 4 `P2A` permanent-EOL destruction & handover `L1` frame-up / honest handover false conviction, Mode 2c/3 retired-key dead zone & same-block `0x0b` false conviction, `is_head=false` Mode 4 immunity, TEA/non-terminal & unpersisted `log_root_height`, self-contract 1-key bypass, Gatekeeper gossip drop & `product_id` `..` traversal |
| **5. Grants, Delegation, `FencedJournal` & Optional Modules** | `H5-01` – `H5-12` | 12 | Pre-auth `FencedJournal` CAS exhaustion at Step 5.5/10c, `single_use` branch-1 revocation resurrection on eviction, cross-ward `AuthorityFrame` injection, `recovery`+`boundary` deadlock & unupdated cutoff & burned-quota refund, `statement-head` L2 rollback of `link.grant`, `bearer-sessions` ignored `session.quotas` & unchecked `slot_binding`, `service-migration` `predecessor_grant_seals` equivocation & path bypasses, R8.5 window mismatch, `federated-screening` missing `executor.key`/Phase-2 caps, `root-cancel` `0x0b` deadlock, `window_only` unbounded pre-signing |

---

## Surface 1: Wire Format, Cryptography, Hardware Auth (`webauthn-fido2`) & SSRF

### `H1-01` — `SL-WIRE-005` `\n` Allowlist Contradiction on Untyped `ClauseObject` vs `NameValue` & Dual-Path Envelopes
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:21, 208` (`SL-WIRE-005`, Step 4d); `schemas/contract.schema.json:23-33, 197`; `schemas/name-value.schema.json:7`; `schemas/grant.schema.json:152-158`.
- **Hypothesis / Attack Vector:** `SL-WIRE-005` permits `\n` on standalone `ClauseObject` (`text` only) while forbidding `\n` on all untyped objects (lacking root `type`), and Step 4d keys the allowlist strictly by root `type` / `payload.type`. Because `ClauseObject` carries no `type` member (`{"text":"Line 1\nLine 2"}`), the exact same JSON bytes are simultaneously a valid standalone `ClauseObject` (must accept) and an untyped `name-value` (must refuse `WIRE_STRING`). Furthermore, `SL-WIRE-005` lists both `payload.terms_text` and `terms_text` (and `payload.reason`/`reason`) without specifying whether root `"payload"` presence disables root-level LF allowance or whether Step 6's no-fallback rule applies at Step 4d (e.g., `{"payload":{"type":"seallink-grant/1",...},"signatures":...,"terms_text":"a\nb"}` -> `WIRE_STRING` vs `WIRE_MEMBER`).
- **Phase 2 Test Plan:** Test `parse_canonical_wire` / `validate_wire` on standalone multiline `ClauseObject`, untyped `{"text":"a\nb"}`, dual-typed envelopes, and root-level `terms_text`/`reason` with `\n`.

### `H1-02` — Step 2b Immediate `WIRE_SIZE` Contradicts Step 2c/3/4a `WIRE_DUPLICATE -> WIRE_SIZE` Precedence & Unmatched-Closer Underflow
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:201-205` (Steps 2b, 2c, 3, 4a).
- **Hypothesis / Attack Vector:** Step 2b mandates an iterative pre-parse delimiter scan that immediately refuses `WIRE_SIZE` if nesting depth `> 16`, making Step 4a unreachable and contradicting Step 2c/3/4a's explicit whole-tree precedence (`Step 3 WIRE_DUPLICATE -> Step 4a WIRE_SIZE`). Concrete triggers: (a) `{"a":1,"a":2,"b":[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]}` (duplicate key + depth 17: Step 2b gives `WIRE_SIZE` vs Step 3 gives `WIRE_DUPLICATE`); (b) truncated invalid JSON at depth 17 (`WIRE_SIZE` vs `WIRE_JSON`); (c) unmatched closers `{"a":}}}}}}}}}}}}}}}}}}[[[[[[[[[[[[[[[[[[` where depth underflow behavior is unspecified.
- **Phase 2 Test Plan:** Execute all three payloads against the reference wire parser and compare against literal Step 2b vs Step 3->4a readings.

### `H1-03` — Step 2c/4c/4d Cross-Language Parser Traps: `-0`, `1e0`, `1e9999`, `>4300`-Digit Integers, & Escaped Lone Surrogates `\uD800`
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:21, 34, 202-209` (`SL-WIRE-005`, `SL-WIRE-007`, Steps 2c–5).
- **Hypothesis / Attack Vector:**
  1. Valid RFC 8259 `-0` and `1e0` are not replaced in Step 2c, and Step 4c prose omits signed zero (`-0`) and integer exponents (`1e0`) — risking Step 4c bypass into Step 4d (`{"a":-0,"b":"\t"}` returning `WIRE_STRING`) or Step 5 (`WIRE_NOT_CANONICAL`) instead of `WIRE_NUMBER`.
  2. Valid RFC 8259 huge numbers (`{"a":1e9999,"b":null}`, `{"a":<5000 '9's>,"b":null}`) MUST reach Step 4b (`WIRE_VALUE`) or Step 3 (`WIRE_DUPLICATE`), but Python 3.11+ (`sys.int_max_str_digits=4300`), Go, and Rust `serde_json` throw parse-time errors at Step 2 (`WIRE_JSON`).
  3. Escaped lone surrogates (`{"\uD800":1,"\uD800":2}`, `{"a":"\uD800","b":null}`, `{"a":"\uD800","b":01}`, `{"\uD800":1,"\uD801":2}`) are valid RFC 8259 JSON, yet Go `encoding/json` replaces both `\uD800` and `\uD801` with `U+FFFD` (false `WIRE_DUPLICATE`) and Rust UTF-8 decoders fail at Step 2 (`WIRE_JSON`).
- **Phase 2 Test Plan:** Test all payloads against the reference wire parser under Python 3.14 and assess clean-room Go/Rust divergence.

### `H1-04` — Wire Pipeline Ordering Contradictions, Optional-Module Gate Blind Spots, & Schema Validation Gaps
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:46, 212, 214, 221, 240, 243, 245`; `spec/SPEC-06-grants-and-delegation.md:129`; `schemas/common.schema.json:631, 947-955`; `schemas/credential.schema.json:64-69`; `schemas/invocation.schema.json:200-228, 760-863`; `schemas/manifest.schema.json:298-301`; `schemas/contract.schema.json:135-186, 203-234`.
- **Hypothesis / Attack Vector:**
  1. `SL-WIRE-010` (`SPEC-01:46`) puts `Invocation.arguments` `args_schema` in Step 8 (`WIRE_MEMBER`) BEFORE Step 9a (`ACTION_UNSUPPORTED`), whereas `SPEC-06 §4 Step 1` (`:129`) puts `profile argument schema` AFTER Step 9a.
  2. Step 7b omits `seallink-journal-entry/1` (`kind ∈ {"session-state", "session-use", "migration-applied"}` and `nonce` `scope="session-open"`) and `seallink-cert-entry/1` (`statement_kind ∈ {"migration-accept", "migration-fence"}`), bypassing disabled-module `ACTION_UNSUPPORTED` gating.
  3. Step 9a skip-list omits `ClaimObject.value` and `NameValue`, risking false `ACTION_UNSUPPORTED` when owner-defined keys carry `"presence": "up"`.
  4. `AuthChallenge` / `AuthUpgrade` schemas do not bind `payload.auth_alg == signatures.policy.alg`; `DeviceSignatureEntry.pk` allows 64/66 hex regardless of `alg` (`WIRE_KEY` vs `WIRE_SIGNATURE`); `Credential.claim_commitments` lacks `minProperties: 1` and `propertyNames` regex; `ClaimObject.value` schema permits depth-2 `null`/floats; `in`/`not_in` UTF-16 code-unit sort (`\U00010000` `<` `\uE000`) diverges from Python/Rust/Go UTF-8 `<` string comparison; `ClauseObject.machine_terms` lacks Step 9b.1/9b.5 checks; `Assent` with `guardian_approvals` + `target_type = "seallink-guardian/1"` passes Step 8 despite no `GuardianEventClass` mapping.
- **Phase 2 Test Plan:** Test every sub-case against reference wire/domain validators and Draft 2020-12 schemas.

### `H1-05` — Cross-Domain Commitment Aliasing via Shared `H_tag("seallink-clause/1", ...)` Across 5 Types Including Raw Private `profile-section` Bytes
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:141-148`; `spec/SPEC-03-identity-and-custody.md:104`; `spec/SPEC-04-origin-and-guardianship.md:39-42`; `spec/SPEC-05-contracts-and-credentials.md:32, 112`.
- **Hypothesis / Attack Vector:** Five distinct objects — `ClauseObject`, `ClaimObject`, `majority_commitment`, `initial_guardian_commitment`, and arbitrary raw bytes of private `profile-section` `body_sha256` — all use the identical domain tag `"seallink-clause/1"`. Raw `body_bytes` equal to `canonical_JCS(ClauseObject | ClaimObject | NamePin | {"majority_unix": T})` produce an identical commitment under the same salt, violating domain separation across contexts if any blind/external commitment is reused.
- **Phase 2 Test Plan:** Verify cross-type commitment identity in reference helper functions and assess cryptographic impact.

### `H1-06` — Multi-Sig FIDO2 `mode = "group"` Partial-`UV` Bypass When `len(sigs) > policy.m`
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:72, 79, 124`; `spec/SPEC-06-grants-and-delegation.md:25, 145`.
- **Hypothesis / Attack Vector:** On a `1-of-2` FIDO2 group grant requiring `presence = "uv"`, a presenter supplies `sigs = [sig_pk1(UP=1, UV=1), sig_pk2(UP=1, UV=0)]` (or `sig_pk2` with mismatched `origin` / `expected_hosts`). Both pass Step 9b.4 (`UP=1`), and any domain verifier checking `count(valid_uv_sigs) >= policy.m` rather than enforcing `UV=1` and `expected_hosts` on **every** entry in `sigs[]` falsely admits the downgraded signature entry.
- **Phase 2 Test Plan:** Construct a `1-of-2` FIDO2 group grant (`presence="uv"`) and invocation with 1 `UV=1` + 1 `UV=0` signature and execute `admit_and_reserve`.

### `H1-07` — `webauthn-fido2` `allowed_origins` Case/Scheme Bypass & `service_id` Path-Stripping Silent Apex Fallback
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:89-90`; `spec/SPEC-03-identity-and-custody.md:178`.
- **Hypothesis / Attack Vector:**
  1. `allowed_origins` denylist (`http:`, `https:`, `ws:`, etc.) may be checked case-sensitively (admitting `"HTTPS://evil.example.com"`) or omit dangerous schemes (`chrome-extension:`, `filesystem:`, `view-source:`), or silently skip forbidden entries instead of failing closed.
  2. In `verify_auth_challenge` / `verify_auth_upgrade`, when `expected_rp_id = "example.com"` and `service_id = "https://login.example.com:8443/v1"` (valid per `SPEC-03:178`) or `"login.example.com:8443"`, failing to parse `service_id` as a canonical web origin triggers fallback to `{expected_rp_id}` (`example.com:443`) — blocking the real subdomain/port while admitting apex-origin `https://example.com` replays!
  3. Explicit default port `"https://example.com:443"` and bare `"localhost"` under `local_dev_http` (`http://localhost` port 80 vs 443) may diverge.
- **Phase 2 Test Plan:** Test `verify_auth_challenge`, `verify_auth_upgrade`, and low-level FIDO2 origin verifier with uppercase `HTTPS://` in `allowed_origins`, `service_id` with `/path` and `:port`, explicit `:443`, and `http://localhost`.

### `H1-08` — `authenticatorData` CBOR RFC 8949 §4.2.1 vs CTAP2 Canonical Sorting & Numeric-Duplicate Traps
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:81`.
- **Hypothesis / Attack Vector:**
  1. `SPEC-01:81` mandates RFC 8949 §4.2.1 (bytewise map-key order), conflicting with real FIDO2/CTAP2 authenticators (RFC 7049 §3.9 length-first order) while omitting map-key sorting from its explicit prohibition list.
  2. Python `bool` is a subclass of `int` (`0 == False`, `1 == True`), so naive set deduplication falsely rejects valid CBOR maps `{0: 1, false: 2}` / `{1: 1, true: 2}`, while `{0: 1, -0.0: 2}`, `{0.0: 1, -0.0: 2}`, `{-1: 1, -1.0: 2}`, `{NaN: 1, NaN: 2}`, `{2^53: 1, 2^53.0: 2}`, non-canonical NaNs, invalid UTF-8 Major Type 3, invalid 2-byte simple values `0xf8 0x00..0x1f`, and container/tag map keys at depth 16 evade incomplete decoders.
- **Phase 2 Test Plan:** Fuzz the reference CBOR extension parser with all edge cases above.

### `H1-09` — `clientDataJSON` I-JSON Numeric, Escaped-Key, Surrogate-Noncharacter, & `crossOrigin`/`topOrigin` Edge Cases
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:84-87`.
- **Hypothesis / Attack Vector:** Test `clientDataJSON` with: (a) finite floats `> 2^53 - 1` (`9007199254740992.0`, `1e20`); (b) `1e-9999` underflow (Go `ErrRange` vs Python `0.0`); (c) escaped duplicate keys (`"\u006frig\u0069n"` + `"origin"`); (d) astral surrogate-pair noncharacters (`\uD83F\uDFFE` = `U+1FFFE`); (e) non-bool `crossOrigin` (`null`, `1`, `"false"`); (f) `topOrigin: null` / `""`; (g) depth-16 vs depth-17 nesting.
- **Phase 2 Test Plan:** Test all payloads against reference `clientDataJSON` verification.

### `H1-10` — Complete SSRF / Scheme Validation Omission on `TransportBindingSubject.endpoint`, `Card.transports[].address`, & `NameValue.nostr.relays`
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:232`; `spec/SPEC-03-identity-and-custody.md:168`; `spec/SPEC-07-services-and-portability.md:17`; `schemas/manifest.schema.json:347`; `schemas/card.schema.json:46`; `schemas/name-value.schema.json:69`.
- **Hypothesis / Attack Vector:** `TransportBindingSubject.endpoint` (used by `SPEC-07 §1(3)` for `https-tls-spki` provider mutual auth) and `Card.transports[].address` are unconstrained strings omitted from Step 9b.2, accepting cleartext/private/metadata URLs (`http://169.254.169.254/`, `https://user:pass@127.0.0.1/`). `NameValue.nostr.relays` is required by `SPEC-03:168` to enforce `RelayUri` + SSRF, yet omitted from `SPEC-01:232` and `PROFILE-artifact-v1:71`, allowing `wss://127.0.0.1/` inside on-chain name values (and creating `WIRE_STRING` vs `NAME_VALUE_INVALID` divergence).
- **Phase 2 Test Plan:** Test `seallink-statement/1` (`transport-binding`), `seallink-card/1` (`transports[]`), and `resolve_name` / Tier-2 SPV with loopback/RFC1918/link-local/cleartext URLs in those fields.

### `H1-11` — `LocatorUri` (`magnet:`, `nostr:`, `ipfs:`, `https:`, `seallink:`) SSRF & Parser Bypasses
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:232-238`; `registry/locator-schemes.json:17-108`; `schemas/common.schema.json:209-239`.
- **Hypothesis / Attack Vector:**
  1. **`magnet:`:** Uppercase SSRF params (`&TR=http://127.0.0.1/`, `&WS=...`, `&MT=...`, `&X.PE=...`), indexed `&x.pe.0=127.0.0.1:6881` (or `key.split(".")[0]` missing `"x.pe"` entirely!), valueless `&tr`, missing-`?` `magnet:xt=...`.
  2. **`nostr:<nip19>`:** BIP-173 90-char limit vs long NIP-19 URIs; missing Type 0 TLV; non-32B `npub1`/`note1`; non-zero 5-to-8 padding bits; uppercase Bech32 `nostr:NPUB1...`; embedded `wss://127.0.0.1` or `wss://localhost.localdomain` TLV Type-1 relay hints.
  3. **`https:` / `blossom:` / `sftp:` / `ipfs:` / `seallink:`:** `https://localhost.localdomain/` (missing from `block_nonpublic_dns_suffixes`); `https://example.com:/` (empty port); `https://example.com:0443/` (leading zero); `https:127.0.0.1` & `https:user@127.0.0.1` (non-`//` branch of `LocatorUri` regex); `ipfs://` non-CIDv1 `b2222...` / `%2e%2e` traversal; `seallink://id/..` / trailing slash; IPv6 `100:0:0:1::/64` & `::1:7f00:1`; `ldaps:`/`ssh:`/`filesystem:` accepted as "future schemes" in `Card.links[]`.
- **Phase 2 Test Plan:** Test every payload through `seallink-card/1` / `seallink-manifest/1` / `seallink-statement/1` wire validation.

---

## Surface 2: Namecoin Consensus, Scripts, Ownership Continuity & Tier-2 SPV

### `H2-01` — Post-Theft `16,385`-Update Spam Defeats `h_seg` Isolation & Retroactively Destroys All Pre-Theft Eternal Records
- **Citations:** `spec/SPEC-02-ledger-and-names.md:38, 153, 330` (`SL-LDGR-007`, `D23-FIX-07b`); `spec/SPEC-05-contracts-and-credentials.md:105` (`SL-CONT-009`, `D20-FIX-11`).
- **Hypothesis / Attack Vector:** `SPEC-02:38, 330` promises non-retroactive counting of `max_name_history_entries = 16384` (`confirmed_height <= at_height`) so historical eternal records never hit a cliff. Yet `SPEC-05:105` mandates scanning the registration's full confirmed `updates[]` history up to tip for `0x0b` breaks while failing closed `NAME_HISTORY_UNAVAILABLE`. A hijacker who steals an issuer's name via a non-`SIGHASH_ALL` transfer at `h_seg` simply appends `16,385` `OP_NAME_UPDATE`s, causing every historical verification of pre-theft eternal origins, credentials, notary acts, releases, and `0x14` logs to fail closed `NAME_HISTORY_UNAVAILABLE` — completely bypassing `h_seg` isolation!
- **Phase 2 Test Plan:** Test historical `verify_credential` (`eternal`) / `verify_notary_act` / `verify_origin` at `h_anchor = 10` when the issuer registration has 16,385 confirmed updates (or post-`h_seg` spam past 16,384).

### `H2-02` — Tier-2 SPV `updates[i].block_header_hex` Unbound to `headers[block_height]` / `block_hash` (Zero-PoW Forgery Trap)
- **Citations:** `profiles/PROFILE-artifact-v1.md:69, 75-79` (`SL-ARTF-005`); `schemas/profile-artifact.schema.json:58-67, 101-111`.
- **Hypothesis / Attack Vector:** `PROFILE-artifact-v1 §3` requires `updates[i].block_hash == headers[H].block_hash` and checks Merkle branches against `block_header.hashMerkleRoot`, but NEVER explicitly requires `updates[i].block_header_hex == headers[H].header_hex` (or `block_hash(updates[i].block_header_hex) == updates[i].block_hash`). A clean-room implementation reading `hashMerkleRoot` from `updates[i].block_header_hex` admits arbitrary zero-PoW forged `OP_NAME_UPDATE`s (forged `link.notary`/`link.release` or suppressed `0x0b`) paired with a valid `headers[]` chain.
- **Phase 2 Test Plan:** Construct a `Tier2NameHistoryPage` with valid `headers[]` and matching `updates[i].block_hash`, but a different `updates[i].block_header_hex` committing to a forged tx; test against `verify_tier2_name_history`.

### `H2-03` — Tier-2 Missing `h_seg` in `NameHistoryCursor`, Multi-Break `h_seg` Ambiguity, & `h_c < reg_h <= h_seg` Conflict
- **Citations:** `spec/SPEC-02-ledger-and-names.md:153, 268` (`SL-LDGR-007`, `SL-LDGR-010`); `profiles/PROFILE-artifact-v1.md:68, 71`; `schemas/profile-artifact.schema.json:130-148`.
- **Hypothesis / Attack Vector:**
  1. Closed `NameHistoryCursor` carries `custody_broken: bool` without `h_seg`, and Tier-2 SPV omits post-break `0x0b(h_c < h_seg)` inertness -> Tier-1 ignores post-theft backdated `0x0b` while Tier-2 applies it (Tier-1/Tier-2 split-brain).
  2. On two custody breaks (`h_seg_1 < h_seg_2`), "latest update at which `custody_broken` became `true`" either pins `h_seg_1` (allowing second hijacker to kill `[h_seg_1, h_seg_2)` records) or retroactively applies `h_seg_2` to nullify legitimate `[h_seg_1, h_seg_2)` `0x0b` breaks.
  3. Post-break `0x0b` with `h_c < reg_h <= h_seg` triggers `CHAIN_FRAME_INVALID` (`SPEC-02:268`) vs strictly inert (`SPEC-02:153`).
- **Phase 2 Test Plan:** Test Tier-2 multi-page post-break `0x0b`, Tier-1 double-break `h_seg_1 < h_seg_2` with `0x0b` in both segments, and post-break `0x0b(h_c < reg_h)`.

### `H2-04` — `NAME_ROLE_CHANGED` Missing `max(retired_before_height)` Tightening & Mempool Transfer `owner_authored` Contradiction
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:212`; `spec/SPEC-03-identity-and-custody.md:44`; `spec/SPEC-02-ledger-and-names.md:150, 154`; `schemas/invocation.schema.json:463-476`.
- **Hypothesis / Attack Vector:**
  1. `SPEC-06:212` tightens role closures only via `min(cutoff_height)`, omitting `max(retired_before_height)` for `NAME_ROLE_CHANGED`. Repeated mempool evictions (`tip=100`, then `tip=105`) or `A -> B -> A -> B` rotations fail to raise `retired_before_height`, allowing resurrection of grants issued in `[101, 120)`.
  2. `SPEC-02:150` defines `owner_authored == true` strictly for `new_spk == prev_spk` (non-transfer), directly contradicting `SPEC-02:154` ("Any valid owner-authored (`SIGHASH_ALL`) mempool `OP_NAME_UPDATE` that ... transfers the name to a different `owner_policy`"). A literal implementation silently ignores mempool ownership transfers (`P1 -> P2`) — AND non-`SIGHASH_ALL` consensus-valid mempool transfers!
- **Phase 2 Test Plan:** Test `FencedJournal` role-closure updates on `NAME_ROLE_CHANGED` with increasing `retired_before_height`, and test mempool ownership transfer (`new_spk != prev_spk`, both `SIGHASH_ALL` and non-`SIGHASH_ALL`) in `resolve_name` / `admit_and_reserve`.

### `H2-05` — `<= 256`-Block Cold Spend Scan Forces `CHAIN_UNHEALTHY` Instead of `absent_from_utxo -> SEAL_SPENT` on Seals Older Than ~42h
- **Citations:** `spec/SPEC-02-ledger-and-names.md:68, 297` (`SL-LDGR-015`, `SL-LDGR-011`).
- **Hypothesis / Attack Vector:** `SPEC-02:68` mandates failing closed `CHAIN_UNHEALTHY` (`SPENDER_SCAN_LIMIT_EXCEEDED`) whenever an unhinted cold UTXO spend scan exceeds `256` blocks. For any revocable grant/contract/auth/device/member seal spent `> 256` blocks after creation, `absent_from_utxo = true` -> durable `SEAL_SPENT` (`SPEC-02:297`) is never reached; the adapter fails with retryable `CHAIN_UNHEALTHY` and writes zero closure!
- **Phase 2 Test Plan:** Inspect `tools/nc_rpc_adapter.py` cold-scan logic and test how unhinted spent seals `> 256` blocks old behave vs continuation spines (`0x0c`/`0x0f`/`0x14`).

### `H2-06` — `ScriptPolicy`, Witness Profile `W`, `CScriptNum`, High-S ECDSA, `tip_age` Underflow, & `SL-IDEN-003` Edge Traps
- **Citations:** `spec/SPEC-02-ledger-and-names.md:64, 67, 81, 86, 97, 99, 127, 138, 150, 181-183, 204-205, 307`; `spec/SPEC-03-identity-and-custody.md:17, 43`; `profiles/PROFILE-artifact-v1.md:84, 96, 101`.
- **Hypothesis / Attack Vector:**
  1. Forbidding `2-of-2` on `either_of_2.a` blocks valid `(2-of-2, 3-of-5)` `either_party` contract seals (`SPEC-05:68-71` forbids parties from signing `arbiter_or_both`) and `2-of-2` `disposer_pk` + `k-of-n` guardian/status seals.
  2. High-S ECDSA (`S > N/2`) witness malleability in Witness Profile `W` / Tier-1 (omitted from `SPEC-02`, required in `PROFILE-artifact-v1:84`).
  3. `CScriptNum` sign-bit byte extension (`delay_blocks = 128`, `32768`, `65535`), `target_to_compact` sign-bit shift, Namecoin 1-byte minimal push (`0x01 0x05` vs `OP_5`).
  4. Unsigned `tip_age` underflow when `tip_header_time > now` (`<= now + 600s`) and unchecked `tip_first_sight > now`; lagging `comparison_peers` (`peer.height < tip_height`).
  5. `SL-IDEN-003`: dormant `{"p": H}` matching `m-of-n` `owner_policy` (`{"m": 2, "pks": [x1, x2]}`), `nostr.names.<other>` exempt from disjointness, and 87-alias refusal code conflict (`WIRE_DUPLICATE` vs `NAME_VALUE_INVALID`).
- **Phase 2 Test Plan:** Test all 5 sub-items against `seallink_ref.py` and `seallink_verifier.py`.

### `H2-07` — Tier-2 SPV Pagination, BIP-143, `SLNK`, Post-`0x13` `0x0b` Reachability, & `k >= 2` Reconciliation Traps
- **Citations:** `profiles/PROFILE-artifact-v1.md:57, 68-71, 83-84, 102`; `spec/SPEC-02-ledger-and-names.md:264-271`; `spec/SPEC-04-origin-and-guardianship.md:265`; `spec/SPEC-05-contracts-and-credentials.md:105`.
- **Hypothesis / Attack Vector:**
  1. `NameHistoryCursor` omits `tx_index`, allowing same-block reverse-`tx_index` updates across a page boundary.
  2. `minimum_chainwork` double-counts `headers[0]` across consecutive pages.
  3. BIP-143 `SIGHASH_SINGLE` (`input_index >= len(vout)`) and consensus-valid non-standard sighash bytes (`0x00`, `0x41`) on mined non-owner updates.
  4. `SLNK` `0x06`/`0x20..0x2f`/`SLSC`/duplicate-`SLNK` parity in Tier-2 and post-`0x13` `0x0b` reachability on superseded `B_1` (where `0x13` itself sits in `B_1`'s history!).
  5. `k >= 2` reconciliation prose contradiction (`PROFILE-artifact-v1:102`).
- **Phase 2 Test Plan:** Test multi-page same-block `tx_index`, `minimum_chainwork`, BIP-143 sighash edge cases, Tier-2 `SLNK` opcodes, and post-`0x13` `0x0b` lookup on `B_1`.

---

## Surface 3: Origin & Guardianship State Machine

### `H3-01` — Permanent Anti-Recovery & Anti-Emancipation Origin Bricking via `16,385`-Update Spam or `MAX_AUTOMATON_STEPS = 1024` Exhaustion
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:213-214, 257` (`SL-ORIG-013`, `SL-ORIG-017`, `D20-DEC-5`); `spec/SPEC-02-ledger-and-names.md:38, 330`.
- **Hypothesis / Attack Vector:**
  1. A hostile ward custodian holding `B_1` (refusing age-18 handover) or a thief who stole an adult's `B_1` key spams `16,385` ordinary empty `OP_NAME_UPDATE`s on `B_1` before `h_rec + delay_blocks`. Because `max_name_history_entries = 16384` triggers `history_truncated = true` and `SPEC-04:214` forbids truncation waivers inside `pending_rec`, BOTH `capacity/1` handover AND `0x0c` emergency recovery permanently fail closed `ORIGIN_STATUS_INCOMPLETE` — bricking `origin_id` forever!
  2. A stolen autonomous `B_1` executes `513` cycles of valid `0x13` + `0x10` cancel (`1026 > 1024` non-inert scheduled event heights, only 1026 updates `<< 16384`) — permanently exhausting `MAX_AUTOMATON_STEPS = 1024` (`ORIGIN_STATUS_INCOMPLETE`) before any `0x0c` can mature! (And on a ward, `1025` orphan `0x10` frames if scheduled unconditionally.)
- **Phase 2 Test Plan:** Construct both traces (16,385 updates on `B_1` during `0x0c`, and 513 `0x13`+`0x10` cycles / 1,025 orphan `0x10`s) and run `verify_origin` / `admit_and_reserve`.

### `H3-02` — Permanent Stateful-vs-Cold Split-Brain & Single-Guardian Roster-Spine Bricking in `0x0f` `retain_active`
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:128-129, 157-161` (`SL-ORIG-007`, `SL-ORIG-015`, `D20-FIX-06`, `D23-FIX-07f`); `schemas/invocation.schema.json:492-502, 583`.
- **Hypothesis / Attack Vector:**
  1. **Mempool-to-Confirmed Straddle of `eff_h(R + 1)`:** Guardian Alice (retained via `0x0f` `retain_active` with `eff_h(R + 1) = 244`) broadcasts a clean resignation in mempool at `tip = 244` which confirms at block `245`. Stateful Verifier S records `guardian_slot` `SEAL_SPENT` at `observed_height = 244 <= eff_h(244)`; at `tip = 245`, S's `eff_h = 244` snapshot sees no confirmed spend `<= 244` and enforces the closure -> Slot 1 is `halted` at `244` -> `retain_active` FAILS permanently for S, while Cold Verifier C sees `U_alice` unspent at `244` -> `retain_active` succeeds and C admits successor Bob forever!
  2. **Single-Guardian `roster_seal` Spine Bricking:** Mallory (retained via `retain_active` in `R + 1`) resigns at `h ∈ [h_roster(R+1), eff_h(R+1)]`. `SPEC-04:161` implies failing the entire `0x0f` (`ORIGIN_STATUS_INCOMPLETE`, permanently bricking even corrective `R + 2`), contradicting `SPEC-04:157` (`contested_burned` on that slot only).
- **Phase 2 Test Plan:** Reproduce both scenarios (mempool straddle of `eff_h(R + 1)` comparing stateful vs cold verifier, and resignation inside `[h_roster, eff_h]` followed by `R + 2`) in `seallink_verifier.py`.

### `H3-03` — Fail-Open `ADMIT B_2` vs `ADMIT B_1` Split-Brain When `cancel_block_time` Is Omitted During `0x10` Majority Lockout
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:177, 193, 217` (`SL-ORIG-014`, `D21-FIX-15`); `conformance/schemas/chainview.schema.json:103, 317`.
- **Hypothesis / Attack Vector:** `SPEC-04:217` explicitly specifies that when `majority_commitment` is opened to `T` and `cancel_block_time` is omitted, verifiers treat `0x10` as "locked out" (discarding the cancellation!) rather than failing closed `ORIGIN_STATUS_INCOMPLETE`. Discarding `0x10` lets a pending `0x0c` hijack promote and **ADMIT `B_2`**, splitting against a verifier with `cancel_block_time < T` that **ADMITS `B_1`**. (Also test missing `block_times[h_promo]` on calendar-majority `0x0c` emancipation.)
- **Phase 2 Test Plan:** Run a `0x10`-cancelled `0x0c` on a person ward with `opened_majority_unix` supplied and `cancel_block_time` omitted from both the update and `block_times`.

### `H3-04` — `0x13 VOLUNTARY_REBIND` Contradictions, Pre-Truncation `T_offer` Split-Brain, Intra-Block Races, & Non-`NameStr` Bricking
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:213, 215, 238, 241-249, 255-264` (`SL-ORIG-017`); `schemas/common.schema.json:180-186`.
- **Hypothesis / Attack Vector:**
  1. `SPEC-04:238` ("free of any `link.origin` until Step 3") vs `:247` ("no alien `link.origin` across `[h_firstupdate, h_13 + D]`"): writing `link.origin == origin_id` before `h_13 + D` (or same-height Phase 2b `h_act == h_13 + D`) causes split-brain or breaks Phase 2b.
  2. `writer_verified` (`:238`) vs `unbroken custody` (`:247`) when `B_2` has a same-policy non-`SIGHASH_ALL` self-update during `(h_offer, h_13 + D]`.
  3. Pre-truncation `T_offer` check (`:244` before `:246`): when `b2_reg` is truncated before `T_offer`, Step `(iii)` sees 0 offers -> declares `tx13` inert (`ADMIT B_1`) instead of `ORIGIN_STATUS_INCOMPLETE`, splitting against a full-history verifier (`ADMIT B_2`).
  4. Same-block Step-3 activation (`u_2`) + chained `0x13` (`u_1` preceding `u_2` in `updates[]`) or `0x10` (`u_1` preceding `u_2`) bypasses `awaiting_activation == true` because Phase 1/2b runs before Phase 3/4 without intra-block order checks.
  5. Same-block `T_rec_1 -> T_cancel_1 -> T_rec_2` and concurrent `0x13` proposals; `first_error_height < cutoff` contradiction (`:213` vs `:264`); valid-UTF-8 non-`NameStr` `"ID/ALICE"` `b2_reg` promoted on chain -> permanently un-admissible under `name_recovery = "none"`.
- **Phase 2 Test Plan:** Test all six sub-scenarios against `verify_origin` / `_resolve_origin_automaton`.

### `H3-05` — `unknown_unspent_spk` Adapter-Dependent `0x0c` Split-Brain & Unspent Childhood `0x0c` Emancipation Key-Reuse Bypass
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:193, 209` (`SL-ORIG-011`, `SL-ORIG-013`, `D21-FIX-13`, `D23-FIX-14`); `spec/SPEC-03-identity-and-custody.md:43`.
- **Hypothesis / Attack Vector:**
  1. Unspent self-funded `0x0c` target `B_2` with `P2WSH(OP_TRUE)` (no role/nostr keys) or with `link.grant`: witness-extracting adapter vs `unknown_unspent_spk` adapter diverge (`aborted_rec_invalid` vs `ADMIT B_2` vs `ORIGIN_STATUS_INCOMPLETE`), and a later spend at `h > h_promo` retroactively flips the `<= h_promo` verdict.
  2. Unspent childhood `0x0c` `B_2` (`unknown_unspent_spk` `P2WSH 2-of-3(K1,K2,K3)`, omitted JSON under `{origin/1, active B_3}`) followed by post-majority `0x0c` emancipation to `B_3 = P2WPKH(K1)` bypasses emancipation key-disjointness because `B_2`'s constituent keys are hidden.
- **Phase 2 Test Plan:** Test both scenarios in `seallink_verifier.py` and inspect `nc_rpc_adapter.py`'s `OP_NAME_NEW` witness extraction.

### `H3-06` — `SL-ORIG-006` Pass-1 vs Pass-2 Contradiction, Pass-1 Mempool Halt vs `D23-FIX-06` Deadlock, & Shared-Policy Quorum Loophole
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md:86, 104-105, 108, 128-129`; `spec/SPEC-06-grants-and-delegation.md:155, 204`; `spec/SPEC-03-identity-and-custody.md:44`.
- **Hypothesis / Attack Vector:**
  1. Guardian `link.grant` rotation contradicts between Pass-1 (`GUARDIAN_INACTIVE`, `SPEC-04:104`), Pass-2 (`WIRE_SIGNATURE`, `SPEC-04:105, 108`), and `SPEC-03:44` (`NAME_ROLE_CHANGED`).
  2. `SL-ORIG-006` Pass-1 evaluates mempool slot halts BEFORE Pass-2 verifies `entry.signatures.policy == guardian.link.grant`. Either Pass-1 persists `guardian_slot` `SEAL_SPENT` on forged envelopes (violating `D23-FIX-06` zero-pre-auth journal mutation), OR defers persistence (so mempool eviction resurrects the halted guardian!).
  3. `sigs[].pk`-only disjointness allows two guardian slots (`id/g1`, `id/g2`) sharing one `2-of-4` `link.grant` policy to meet a 2-slot quorum using `{K1,K2}` and `{K3,K4}`.
- **Phase 2 Test Plan:** Test forged ward grant with mempool-halted slot against `FencedJournal`, guardian `link.grant` rotation refusal code, and 2-slot shared `2-of-4` policy.

### `H3-07` — Origin/Status Seal Schema Holes, `B_1` `binding_id` Minimal-Bundle Split-Brain, Historical Ward Contracts Post-Majority, & Incoming Assent Gaps
- **Citations:** `schemas/origin.schema.json:24-27`; `schemas/guardian.schema.json:270`; `spec/SPEC-04-origin-and-guardianship.md:35, 56, 61, 130, 174-178, 208`; `spec/SPEC-05-contracts-and-credentials.md:29, 45, 72`.
- **Hypothesis / Attack Vector:**
  1. `Origin.binding_seal`, `Origin.status_seal`, and `CapacityRecord.next_status_policy` allow `single_use_1_of_2` and `guardian_slot_pending` in schema and Step 10.
  2. When `active_seq > 1` and `B_1` JSON is omitted, skipping `frame_0x0c.binding_id == SHA256(JCS(reconstructed_B_1))` causes full-bundle (`ORIGIN_BINDING_INVALID`) vs minimal-bundle (`ADMIT B_2`) split-brain.
  3. Concluded anchored ward contracts verified after age 18 (`SL-ORIG-010` missing `at_height` rule) or after origin issuer `seallink-end/1` / `0x13` (evaluated at `tip` vs `h_origin`), and adult unable to terminate/grant on pre-emancipation ward contract.
  4. `SPEC-04:130` incoming guardian assent omits `expires_at > issued_at` (allowing inverted window `ref_time < expires_at <= issued_at <= ref_time + 7200`!) and `ref_time - issued_at <= 259200`; `recovery_seal` 256 vs 257 hop off-by-one.
- **Phase 2 Test Plan:** Test every sub-case against schemas and `seallink_verifier.py`.

---

## Surface 4: Contracts, Credentials, `0x14` Transparency Logs & Gatekeeper

### `H4-01` — Stateful `log-head` History Rewrite via Unbound Leaf `C_{k-1}` on `seq == prev_head.max_seq + 1` with Empty `checkpoints_peaks`
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:188, 190-196` (`SL-CONT-012`, `D21-FIX-02`).
- **Hypothesis / Attack Vector:** After a cold start at `seq = k` where `popcount(k - 1) > 1` (e.g. `k = 4`, so `checkpoints_peaks = []` and `checkpoints_root = MTH(C_0, C_1, C_2)` excludes `C_3 = C(4, cp_4)`), advancing by `+1` to `cp_5` (`seq == prev_head.max_seq + 1`) requires ONLY `head_consistency_proof(first=3, second=4)` (Line 194) and NOT `head_inclusion_proof` for `C_3` (which Line 195-196 gates on `seq >= max_seq + 2`). RFC 9162 consistency proof `(3 -> 4)` places **zero cryptographic constraint on the 4th leaf `C_3`**, allowing a dishonest log to replace `C(4, cp_4)` with an arbitrary forged leaf `C_FAKE_3` in `cp_5.checkpoints_root` and permanently lock the rewritten tree (`checkpoints_peaks = [cp_5.checkpoints_root]`) into `FencedJournal.log_heads`!
- **Phase 2 Test Plan:** Cold-start `FencedJournal` at `cp_4`, present `cp_5` whose `checkpoints_root` replaces leaf index 3 with `C_FAKE_3` plus valid `head_consistency_proof(3, 4)`, and execute `verify_log_checkpoint`.

### `H4-02` — Mode 4 `invalid_checkpoint_chain`: Anyone-Can-Spend `P2A` Destruction of Honest Permanent-EOL Logs, Handover Keyholder Frame-Up of Terminated `L1`, & Honest Handover `L1 -> L2` False Conviction
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:175, 221-227` (`SL-CONT-012`, `D22-FIX-02`); `schemas/log.schema.json:571-619`.
- **Hypothesis / Attack Vector:**
  1. **Unprivileged `P2A` Destruction of Permanent-EOL Logs:** Line 175 permits permanent-EOL checkpoints (`terminal=true`, no `handover_next_policy`) to put an anyone-can-spend `P2A` (`51024e73`) at `vout 1`. Any stranger can spend `(T_eol, 1)` with `0x14 || content_addr(old_L1_cp)` and submit Mode 4 (`cp_next` or `cp_next_raw_hex`) to permanently close honest `L1` with `LOG_COMPROMISED`!
  2. **Handover Keyholder Frame-Up of Honest Terminated `L1`:** Holding only `handover_next_policy` (NOT `L1`'s `link.<role>` key), a party spends `(T_L1_term, 1)` with `0x14 || content_addr(old_L1_cp)`. Without enforcing `cp_next.payload.prev_log_outpoint == (cp_prev_txid, 1)`, Mode 4 convicts honest `L1` as `L1_zombie` instead of `L2`!
  3. **Honest Handover `L1 -> L2` False Conviction:** Lines 221, 226–227 apply Mode 4a (`cp_prev.terminal == true`) and 4b–4d to `cp_next_tx` spending `handover_next_vout` with zero carve-out for lawful `L2(seq = 1)`, convicting every honest handover!
- **Phase 2 Test Plan:** Execute all three Mode 4 attacks against `verify_log_fraud` (both structured `cp_next` and `cp_next_raw_hex`).

### `H4-03` — Mode 2c / Mode 3 Unprovable-Fraud Dead Zones & Same-Block `0x0b` Honest-Log False Conviction
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:204, 209, 211-218` (`SL-CONT-012`, `D21-FIX-05`, `D22-FIX-01`); `schemas/log.schema.json:473-480, 513-520, 540-547, 585-592`.
- **Hypothesis / Attack Vector:**
  1. **Retired/`0x0b`-Broken Key Smuggling Dead Zone:** Dishonest log omits `rec_b` (signed by retired/`0x0b`-broken `K1`) from `batch_root` and writes it directly into `denials_root` at `h_b` after `K1 -> K2` + `0x0b(K1, h_c)`. Mode 2c/3 tests `[h_a, h_b]` inclusive of `h_a` where `K1` was valid -> fraud proof fails! (And Line 218(iv) uses `[h_a, h_intro]` even when `rec_b_inclusion` IS supplied!)
  2. **Same-Block `0x0b` False Conviction:** Line 218(iii) checks `inclusion_height <= h_intro` (non-strict `<=`), falsely convicting an honest log (`LOG_COMPROMISED`, wiping `< h_c`) when a legitimate checkpoint and an emergency `0x0b(h_c = H)` confirm in the same block `H`.
  3. **`> 65536`-Byte Preimage Dead Zone:** Anchoring `65,537` garbage bytes in `0x14` / `denials_root` exceeds `cp_next_raw_hex`/`rec_b_raw_hex` `maxLength: 131072` hex -> unprovable `WIRE_MEMBER`.
  4. **Mode 3 Handover Genesis & Cross-Handover `rec_b.log_id` Traps:** Schema allows omitting `cp_a` on handover `L1(seq = 1)` (`predecessor_log_id` present); Lines 212/217 omit `rec_b.log_id in valid_log_ids`.
- **Phase 2 Test Plan:** Run Mode 2c and Mode 3 proofs for all four scenarios against `verify_log_fraud`.

### `H4-04` — Unconditional `seq < prev_head.max_seq` Rejection on `is_head = false` Blocks Stateful Mode-4 Fraud & Historical Item Verification
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:189, 199, 207`.
- **Hypothesis / Attack Vector:** Lines 189 & 199 reject `seq < prev_head.max_seq` regardless of `is_head`. Once a stateful verifier records `log_heads[L1].max_seq = 10`, verifying an earlier historical item anchor `checkpoint` (`seq = 2`), `StateRecordInclusion` (`seq = 2`), or Mode 4 fraud proof (`seq = 2 -> 3`) fails with `CHAIN_FRAME_INVALID`, granting stateful fraud immunity!
- **Phase 2 Test Plan:** Advance `FencedJournal.log_heads` to `seq = 5`, then verify a `seq = 2` item and submit a Mode 4 fraud proof over `seq = 2 -> 3` with the same `journal`.

### `H4-05` — `TrustedEpochAnchor` Stop-at-TEA Contradiction, Unpersisted `log_root_height`, `StateRecordInclusion` Bricking, & Missing Handover Role/Issuer Binding
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:105, 155-160, 169, 186, 188-189, 194, 197, 204`; `schemas/log.schema.json:343-398`; `schemas/invocation.schema.json:478-490, 921-978`.
- **Hypothesis / Attack Vector:**
  1. Strict stop-at-TEA (`SPEC-05:157`, stopping immediately when `cur_pred_lid == anchor.log_id`) contradicts non-terminal TEA handover (`SPEC-05:159`, `anchor(L0, seq=1, terminal=false) -> L0(seq=2, terminal=true) -> L1(seq=1)`).
  2. Neither `TrustedEpochAnchor` nor `JournalEntry(log-head)` stores `log_root_height`, breaking `D23-FIX-07b` `min_log_root_height` post-custody-break `0x0b(log_seal)` isolation on warm/TEA verifiers.
  3. Stop-at-TEA bricks `StateRecordInclusion` for pre-TEA rotated `link.<role>` keys.
  4. TEA continuation at `p.seq == anchor.seq + 2` bypasses `prev_checkpoint_id == anchor.checkpoint_state_id` (`R22-4 F-07`).
  5. Missing handover `pred.role == cp.role` and `(pred.issuer.name, pred.issuer.registration) == (cp.issuer.name, cp.issuer.registration)` checks (cross-role/cross-issuer handover confusion); cold-start `peaks == []` replay contradiction (`SPEC-05:188` vs `:189`).
- **Phase 2 Test Plan:** Test non-terminal TEA handover, `0x0b(log_seal)` post-`h_seg` under TEA/warm head, `p.seq == anchor.seq + 2` state forgery, cross-role handover, and cold-start `log-head` replay.

### `H4-06` — Single-Actor Self-Contract Bypass (Named + Key-Only Aliasing) & Ward Arbiter/Moderator Separation Blind Spot
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:28-29, 71-72, 85` (`SL-CONT-002`, `SL-CONT-005`, `SL-CONT-007`); `schemas/contract.schema.json:49-74, 110-124`.
- **Hypothesis / Attack Vector:**
  1. Alice lists herself as `parties[0]` (named: `name_pin = id/alice`, `signing_policy = K_A`) AND `parties[1]` (key-only: `signing_policy = K_A`). Because distinct-party checks compare `(name, registration)` vs `signing_policy` in disjoint domains, Alice passes `verify_contract_assents` and issues a `requires_contract = true` grant (`recipient = key: K_A`) unilaterally with ONE key!
  2. `termination_branch == "arbiter"` checks `arbiter_signing_policy.pks` / `moderator_key` disjointness ONLY against `parties[].signing_policy.pks`, missing ward parties (whose guardians' `link.grant` keys can serve as arbiter/moderator!).
  3. `verify_verdict` omits checking `moderator_key` disjointness and `verdict.rules_sha256 == contract.moderation.rules_sha256`.
- **Phase 2 Test Plan:** Test 1-key self-contract in `verify_contract_assents` + `admit_and_reserve`, ward-guardian-as-arbiter in `verify_termination`, and tampered `rules_sha256`/party-as-moderator in `verify_verdict`.

### `H4-07` — Depth-2 Child-First `issuance_txid` Precedence Bricking / `h_anchor` Forward Shift & Framework Anchor Fallback Gap
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:27, 43-46, 59` (`SL-CONT-004`, `D20-DEC-6`, `D21-FIX-25`).
- **Hypothesis / Attack Vector:**
  1. On a depth-2 contract-bound grant without `0x07`, deriving `h_anchor` from `child.issuance_txid` first (`SPEC-05:46`) both bricks any child issued `> 72h` after contract conclusion AND allows shifting `h_anchor` forward (or pre-anchoring `a_h(child) < h_c < a_h(root)`) by omitting `contract_anchor_txid`.
  2. Framework contracts omit sealed-grant `0x01`/`0x02` fallback when `framework_anchor_txid` and `contract_anchor_txid` are omitted, expiring after 72h.
  3. Autonomous party origin/ward/end evaluation height (`h_anchor` vs `tip`) is unspecified.
- **Phase 2 Test Plan:** Test depth-2 contract-bound grant >72h after assent, pre-anchored child `a_h(C) < h_c < a_h(P)`, framework contract without `0x07`, and autonomous party post-anchor emancipation/`seallink-end/1`.

### `H4-08` — Gatekeeper Policy Bypasses: Handed-Over Gossip Veto Drop, `product_id` `..` Traversal, Duplicate `trusted_release_issuers`, & Shadow-Log `absent_notary_proof`
- **Citations:** `profiles/PROFILE-artifact-v1.md:27-44` (`SL-ARTF-003`, `SL-ARTF-004`); `schemas/profile-artifact.schema.json:279-309, 368-444`; `schemas/log.schema.json:148`.
- **Hypothesis / Attack Vector:**
  1. **Handed-Over Gossip Drop (`standard` mode):** Pinned notary (`L0`) hands over to `L1` and emits emergency gossip `target:<malware>|*` with `gossip.log_id = L1`. An attacker omits that notary from a `standard`-mode ticket -> cold Gatekeeper has no `L0 -> L1` link, drops the gossip veto, and **admits the malware**!
  2. **`product_id` `..` Traversal:** Sub-issuer delegated `"org.example/sandbox/"` signs `product_id = "org.example/sandbox/../kernel"`, winning longest-prefix matching over `"org.example/"` and bypassing `release_floor["org.example/kernel"]`!
  3. **Duplicate `trusted_release_issuers` same-`issuer_pin` ambiguity** allows bypassing pinned `log_id` / lifecycle checks.
  4. **`absent_notary_proof` pre-validation** (`absent_notary_proof.log_id ∈ {trusted_notary.log_id, head_checkpoint.log_id}`) trivially accepts ANY shadow log `L_shadow == head_checkpoint.log_id`, risking pre-refusal `journal.log_heads` pollution; `GatekeeperPolicy` allows TEA without `log_id`.
- **Phase 2 Test Plan:** Test all four scenarios against `verify_artifact_ticket`.

### `H4-09` — Contract `machine_clause_indices`, Framework Clauses, `notary_mode == "optional_stop"`, & Termination Rotation Contradictions
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:36-37, 72, 120, 144, 235`; `spec/SPEC-06-grants-and-delegation.md:120-121, 157, 193`; `schemas/contract.schema.json:93-98`.
- **Hypothesis / Attack Vector:**
  1. Empty/omitted `machine_clause_indices` vs mandatory narrowing; multi-clause window intersection vs matched-clause window; framework `disclosed_clauses` & `config_sha256` checked in bearer sessions (`SPEC-06:193`) but omitted in `admit_and_reserve` (`SPEC-06:157`).
  2. `SPEC-05:144` requires `child-within-parent` notary act for `notary_mode != "none"`, contradicting `SPEC-06:120` (`optional_stop`).
  3. `verify_termination` validates live `link.grant` against frozen `party.signing_policy`, breaking termination after routine key rotation; credential `subject.mode == "name"` origin/end/ward gate height unspecified.
- **Phase 2 Test Plan:** Test all four seams against `admit_and_reserve`, `verify_termination`, `verify_credential`, and `verify_notary_act`.

---

## Surface 5: Grants, Delegation, `FencedJournal` & Optional-Module Seams

### `H5-01` — Pre-Auth `FencedJournal` / CAS Witness Exhaustion via Step 5.5 (`recipient.mode = "name"`), Step 10c (`SEAL_SPENT`), & `service-migration` Step 4(a)
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:146, 162-164, 169, 186, 204` (`SL-GRNT-012`, `SL-GRNT-014`, `D23-FIX-06`); `spec/SPEC-07-services-and-portability.md:40-45`.
- **Hypothesis / Attack Vector:**
  1. **Zero-Grant Stranger CAS Exhaustion at Step 5.5:** An unauthenticated stranger owning `id/attacker` presents a **forged** `seallink-grant/1` `G_fake` (naming any victim issuer, passing Step 3a self-consistent sig check) with `recipient = {mode: "name", name: "id/attacker"}` and a signed invocation. Step 5.5 (`SPEC-06:146`) authenticates `id/attacker` and **immediately writes `manifest-head` AND durable `SEAL_SPENT` closures for `entry.seal`** BEFORE Step 7c discovers `G_fake` is forged! Packing 65,536 already-spent UTXOs into `id/attacker`'s `sets.auth` yields 65,536 unauthenticated CAS writes on any executor!
  2. **Non-Customer Self-Issued Grant Exhaustion at Step 10c:** Any non-customer with a real name self-issues a grant targeting a victim's mailbox with a spent seal -> Step 7c passes -> Step 10c writes durable `SEAL_SPENT` BEFORE Step 10d/11c checks `SERVICE_PROVIDER_UNBOUND` / `GRANT_TARGET_UNAUTHORIZED`!
  3. **`service-migration` Step 4(a) Pre-Accept Writes:** Rogue `source_executor` triggers `manifest-head` / `statement-head` writes in Step 4(a) before `holder_assent` (4b) and `dest_executor` `migration-accept` (4d).
- **Phase 2 Test Plan:** Execute all three attacks against `admit_and_reserve` and `verify_migration` with a `FencedJournal` and assert whether `journal.pos` advances on refused unauthenticated calls.

### `H5-02` — `single_use` Branch-1 Revocation Resurrection on Mempool Eviction / 1-Block Reorg & Grant-vs-Seal Closure Divergence
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:148-152, 163-164`; `spec/SPEC-02-ledger-and-names.md:307-313`; `profiles/PROFILE-mail-v1.md:111-112`.
- **Hypothesis / Attack Vector:** Step 6 (`SPEC-06:148`) skips `seal` closures for `single_use` grants so Step 10c branch attribution remains decisive. If Step 10c writes only `subject_kind = "seal"` (rather than `"grant"`) upon observing an issuer's mempool branch-`1` revocation spend, then evicting/reorging that mempool tx and replacing it with the grantee's branch-`0` `0x11` spend causes Step 6 to skip the `seal` closure and Step 10c to **ADMIT and execute the revoked `single_use` grant**! Also verify `revocable` grant closure subject (`"grant"` vs `"seal"` vs both) against `PROFILE-mail-v1:111-112` (`GRANT_CLOSED` with 1 journal step) and aliased seals.
- **Phase 2 Test Plan:** Observe branch-1 mempool revocation of a `single_use` grant, remove the mempool tx, confirm branch-0 `0x11`, and call `admit_and_reserve` with the same `FencedJournal`.

### `H5-03` — Cross-Ward `AuthorityFrame` Injection in `agent/guardian-message`
- **Citations:** `profiles/PROFILE-agent-v1.md:51, 94-96` (`SL-AGNT-002`, `SL-AGNT-004`); `schemas/runner-contract.schema.json:691-693`.
- **Hypothesis / Attack Vector:** `PROFILE-agent-v1:51, 96` validates `invocation.target == "ward:" + pinned_ward_origin_id`, `arguments.origin_id == pinned_ward_origin_id`, and `arguments.subject_ward_name == ward_name`, without explicitly requiring **`root_grant`'s verified issuer `origin_id` (`guardian_context.origin_id`) == `pinned_ward_origin_id`**. A foreign ward `O_B` (with its own guardians) issues a valid `effect_grant` for `agent/guardian-message` with `target = "ward:" + O_A`, `arguments.origin_id = O_A`, and `arguments.subject_ward_name = O_B_name`, injecting a forged `AuthorityFrame` into ward `O_A`! (Also test depth-2 `agent/guardian-message` where `:94` checks `grant.payload.guardian_context.revision` instead of `root_grant`.)
- **Phase 2 Test Plan:** Construct foreign ward `O_B` issuing `agent/guardian-message` targeting `ward:<O_A>` and execute `admit_and_reserve`.

### `H5-04` — `FencedJournal` Attended Recovery Deadlock, Unupdated Epoch Cutoff Double-Execution, & Post-Recovery Burned-Quota Refund
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:75-80, 213-220` (`SL-GRNT-007`, `SL-GRNT-014`); `schemas/invocation.schema.json:874-910`.
- **Hypothesis / Attack Vector:**
  1. **Unupdated Cutoff in Two-Step `recovery -> boundary`:** Appending `recovery` (`boundary_header_time <= fenced_at + 7200`) followed by `boundary` (`header_time > fenced_at + 7200`) clears `recovery_boundary_cleared = true` without advancing `(boundary_height, boundary_header_time)` to `(boundary.block_height, boundary.header_time)` — permitting replay of invocations with `iat` during the 7200s wait and double-execution of `single_use` `0x11` spends confirmed in `(recovery.boundary_height, boundary.block_height]`.
  2. **Append Deadlock:** Unconditional `check_continuity()` on every `append` (`SPEC-06:213`) refuses `JOURNAL_FENCED` while `recovery_boundary_cleared == false` (`:215`), deadlocking `append("boundary", ...)` itself!
  3. **Post-Recovery Burned-Quota Refund:** Calling `commit_result` with a `refused` receipt (`released = reserved`) on a pre-fencing unsettled reservation that was forcibly burned by `append("recovery", ...)` (`:219`) may refund permanently burned quota back into available balances!
  4. **Monotonicity & Replay Gaps:** Non-monotonic `boundary_height`/`boundary_header_time` across repeated `recovery` entries; `Pending` entry completion (`store.pos == witness.pos + 1`) vs restart replay; `settlement`/`session-use` `seconds:*` watermark replay.
- **Phase 2 Test Plan:** Test all four scenarios directly against `FencedJournal`, `admit_and_reserve`, and `commit_result`.

### `H5-05` — `statement-head` `signer_class` Partition Allows Compromised L2 Device to Roll Back Owner `link.grant` `config-section` Policy
- **Citations:** `spec/SPEC-03-identity-and-custody.md:102, 110, 193` (`SL-IDEN-006`, `SL-IDEN-011`); `schemas/invocation.schema.json:989-1004`.
- **Hypothesis / Attack Vector:** Because `statement-head` is partitioned by `signer_class ∈ {"role", "device"}` with zero cross-class dominance check, once the owner's cold/isolated `link.grant` publishes a hardened `config-section` at `seq = 5` (`signer_class = "role"`), a compromised L2 device (`presence = "declared"`) can sign a downgraded `config-section` at `seq = 1` + `policy-apply` under `signer_class = "device"` and silently overwrite `link.grant`'s `seq = 5` policy without triggering `MANIFEST_ROLLBACK`.
- **Phase 2 Test Plan:** Verify `link.grant` `config-section` at `seq = 5`, then verify device-signed `config-section` at `seq = 1` + `owner-command(policy-apply)` on the same `FencedJournal`.

### `H5-06` — `bearer-sessions` Unenforced `session.quotas`, Unchecked `slot_binding`, Optional `member_entry_seal` Drift, & `session-terminate` Atomicity/Schema Break
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:158, 180-195` (`SL-GRNT-013`); `spec/SPEC-03-identity-and-custody.md:190-192`; `schemas/invocation.schema.json:760-835`; `registry/refusal-codes.json:95`.
- **Hypothesis / Attack Vector:**
  1. `SPEC-06:195` debits `session` ONLY when mirrored in `capability.quotas` ("quota-free bearer uses write zero `session-use` entries"): `session.quotas` on a quota-free grant (`mail/read`) OR with a different `window` (`blocks:10` vs grant's `term`) is completely unenforced! And `extend` omitting a prior session quota widens it back to `grant_cap`.
  2. `slot_binding` is never checked during `verify_bearer_session`, permitting cross-slot token reuse under a multi-slot grant.
  3. Optional `member_entry_seal` diverges `journal_commitment` and revocation latency (0s vs 3600s) across implementations.
  4. `owner-command(session-terminate)` writes non-atomic `nonce` + `session-state(op="close")` (lacking required `grant_id`/`slot_binding` for unknown sessions); R8.5 refusal code in `verify_bearer_session` contradicts (`GRANT_CHILD_WIDER` at `:158` vs `SESSION_INVALID` at `:190`); `agent/session` `arguments.config_sha256` & `QUOTA_CLOCK_REGRESSION` ordering in `verify_bearer_session`.
- **Phase 2 Test Plan:** Test quota-free grant + `session.quotas`, window-mismatched `session.quotas`, `extend` omitting quota, cross-slot `verify_bearer_session`, `session-terminate` on unknown/open session, and R8.5 failure inside `verify_bearer_session`.

### `H5-07` — `service-migration` Unbound `predecessor_grant_seals[]` Equivocation, `source_journal_pos` Desync, Path-Filter Bypasses, & Name-Only Watermark Lockout
- **Citations:** `spec/SPEC-07-services-and-portability.md:30, 36-45` (`SL-SERV-002`, `SL-SERV-003`); `schemas/invocation.schema.json:846-863, 1027, 1036-1078`; `schemas/manifest.schema.json:614-663`.
- **Hypothesis / Attack Vector:**
  1. **Unbound `predecessor_grant_seals[]` Equivocation:** Neither `seallink-migration/1` nor `migration-accept` commits to `fencing_statement` or `predecessor_grant_seals[]`. A rogue `source_executor` shows `[S1, S2]` to the holder to collect `holder_assent`, then gives `dest_executor` a `migration-fence` with `predecessor_grant_seals = []` -> `dest_executor` activates while `S1`/`S2` remain unspent!
  2. **`source_journal_pos` / `source_journal_commitment` Desync:** `stage` never checks `export_bundle.source_journal_pos == migration.journal_pos`; `activate` is ambiguous on 3-way equality (`migration == export_bundle == fencing_statement`).
  3. **Secret Path & Media-Type Bypasses:** `"mail/tls.pem.\u00a0."` (Unicode NBSP defeats `rstrip(". \t")`), `"mail/.. . /secret"` (post-strip `..`), `"C:secrets/key.txt"` / `\` traversal bypassing `invocation.schema.json:1027`, and `application/pkcs8-encrypted` / `.pk8` / `.ppk` / `id_ed25519_sk`.
  4. **Re-Registration Lockout & Unconfirmed Spend Ambiguity:** `migration-applied` keys monotonic `source_journal_pos` without `registration` outpoints; `SPEC-07:40` doesn't explicitly rule out mempool-only spends of `predecessor_grant_seals[]`.
- **Phase 2 Test Plan:** Test all four attacks against `verify_migration` (`stage` and `activate`).

### `H5-08` — Depth-2 R8.5 Window-Mismatch & Contract-Pool Bypass, `SL-WIRE-017` Child-Introduced Quota Contradiction, & `uint32` `vout` Overflows
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:69, 100-114, 158, 192`; `spec/SPEC-01-wire-and-crypto.md:184-188`; `spec/SPEC-02-ledger-and-names.md:207-209`; `schemas/grant.schema.json:284-296`.
- **Hypothesis / Attack Vector:**
  1. Root grant with `window = "term"` and `delegate.pools` with `window = "blocks:100"` bypasses `pool_max <= root_cap` and depth-1 `root_cap - pool_max` deduction; contract `machine_terms` does not bound `delegate.pools`; `parent_row_caps` filtered strictly by `(action, target)` ignores `where` (misattributing caps when a template has two capabilities with the same `(action, target)` and different `where`).
  2. `SPEC-01:188` permits child-introduced quotas, contradicting `SPEC-06:69, 113`.
  3. `stop_first + count <= 2^32` and `seal_vout < 2^32 - 1` (`seal_vout + 1` overflow) unchecked; row-coin height contradiction (`<= parent.recent_block` in `SPEC-06:100` vs `== h_A` in `SPEC-02:209`); child adding `contract_id` when parent omits it.
- **Phase 2 Test Plan:** Test all sub-cases against `admit_and_reserve` and `verify_bearer_session`.

### `H5-09` — `federated-screening` Missing `executor.key` & Phase-2 `capabilities`/`terms_text`/`delegate` Checks & Unspecified `route_hops`/`max_screening_cap`
- **Citations:** `spec/SPEC-07-services-and-portability.md:56-75` (`SL-SERV-004`); `schemas/runner-contract.schema.json:817-1003`.
- **Hypothesis / Attack Vector:**
  1. `SPEC-07:70, 75` checks `grant.executor.name == policy.local_executor_name` but NEVER checks `grant.executor.key` against the local executor's pinned receipt key!
  2. Phase 2 (`pii_disclosure`) enforces zero checks on `grant.capabilities[]`, `terms_text`, or `delegate`; Phase 1 leaves unregistered custom actions' `external_mutation` unspecified.
  3. `route_hops[0]` forbidden-role field name (`role`/`kind`/`type`), `max_screening_cap`, `allowed_peers` vs `trusted_peers`, and `trusted_peer_keys` value schema are unspecified in `SPEC-07 §3`.
- **Phase 2 Test Plan:** Test `verify_federation_disclosure` with mismatched `grant.executor.key`, Phase-2 `terms_text` / mutating `mail/send` capability / `delegate`, unregistered Phase-1 action, and `route_hops` field variations.

### `H5-10` — `root-cancel` Custody Deadlock After `0x0b(role="grant")` & Unspecified Cold `OP_NAME_UPDATE` Override Cancellation
- **Citations:** `spec/SPEC-03-identity-and-custody.md:196` (`SL-IDEN-012`); `registry/opreturn-actions.json`.
- **Hypothesis / Attack Vector:** When a host admin starts a hostile 1008-block `pending_override` AND the owner's hot `link.grant` is compromised (forcing cold `0x0b(role="grant", h_c)`), `root-cancel` under the old `pinned_grant_policy` refuses `CRED_ISSUER_CLOSED`, `root-cancel` under rotated `link.grant` refuses `WIRE_SIGNATURE`, and the cold `OP_NAME_UPDATE` cancellation path has zero defined wire format, `OP_RETURN` action, or verifier implementation — permanently locking the owner out of cancelling the takeover.
- **Phase 2 Test Plan:** Test `verify_statement` (`root-cancel`) after `0x0b(role="grant")` and inspect whether any cold `OP_NAME_UPDATE` cancel mechanism exists in `tools/`.

### `H5-11` — `window_only` Unbounded Future Pre-Signing (`recent_block` Lacks `+ K` Recency Ceiling)
- **Citations:** `spec/SPEC-06-grants-and-delegation.md:37, 46, 160-162` (`SL-GRNT-004`).
- **Hypothesis / Attack Vector:** Because `window_only` skips Step 10c (`r_h < a_h <= r_h + K`), Step 10a checks only `not_before_height >= recent_block_height` and `not_after_height - not_before_height <= 12`. A transient `link.grant` compromise at block `100` can pre-sign arbitrarily far-future 12-block `window_only` grants (`[50000, 50012)`) citing `recent_block = 100`, defeating the `K = 432` recency bound whenever `link.grant` is not rotated.
- **Phase 2 Test Plan:** Construct a `window_only` grant citing `recent_block` at height `100` with window `[1000, 1012)` at `tip_height = 1005` (`1005 > 100 + 432`) and execute `admit_and_reserve` with `window_only` opted in.

### `H5-12` — Profile & Constraint Seams (`agent/session` `checkpoint`/`halt`, `mail/read` Forged `arguments.folder` & Rebind Manifest, `range -> eq/in` `uint53`)
- **Citations:** `profiles/PROFILE-agent-v1.md:104-106`; `profiles/PROFILE-mail-v1.md:63-64, 86`; `registry/constraints.json:11, 19, 52, 75, 87`; `spec/SPEC-06-grants-and-delegation.md:30, 69, 167-170`.
- **Hypothesis / Attack Vector:**
  1. `agent/session`: `0`-debit exemption applies only to `seallink/count (unit="starts")`, so adding `seallink/duration` bricks `op="halt"` once duration is exhausted, while `0`-debit `starts` permits unbounded `checkpoint` journal flooding; `arguments.config_sha256 == contract.config_sha256` ambiguity on `checkpoint`/`halt`.
  2. `mail/read`: missing `arguments.folder == actual_message_meta.folder` and `arguments.sender_domain == actual_message_meta.sender_domain` check allows forged folder/sender_domain in signed invocations/receipts; `mailbox_bindings[target]` with `{origin_id}` after `0x0c`/`0x13` rebind creates `<owner_name>` vs `root_grant.issuer` manifest contradiction.
  3. `range -> eq/in` attenuation (`uint64_str`) passes `SL-WIRE-016` on `uint53` arguments (`revision`) but always fails `eq`/`in` type-exact invocation matching (`SL-WIRE-009`); multi-capability matching order when two capabilities share `(action, target)` with distinct `where`/`quotas` is unspecified.
- **Phase 2 Test Plan:** Test all three profile/constraint seams against `admit_and_reserve` and `check_capability_narrowing`.
