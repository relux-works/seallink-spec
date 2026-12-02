# SPEC-01: Wire Format, Cryptography, Thresholds, and Constraint Algebra

- **Version:** `1.0.0-draft.18`
- **Status:** `draft` (normative rules `decided`; 4-algorithm `mti_v1` signature core + 5th optional module `webauthn-fido2`)
- **Evidence / Maturity:** `vectors` (`vectors/wire-jcs-and-hashes.json`, `vectors/constraints-and-schemas.json`, `vectors/refusal-coverage-matrix.json`)
- **Registries:** `registry/object-types.json`, `registry/refusal-codes.json`, `registry/constraints.json`, `registry/crypto-algorithms.json`, `registry/locator-schemes.json`
- **Schemas:** `schemas/common.schema.json`

---

## 1. Canonical Serialization (Restricted RFC 8785 JCS)

Every canonical SealLink document — signed or unsigned, including manifests, cards, lists, contracts, origins, credentials, grants, invocations, receipts, and journal entries — **MUST** use exactly one wire encoding: **Restricted RFC 8785 JSON Canonicalization Scheme (JCS)** ([RFC8785], [RFC8259]).

| Rule ID | State | Requirement | Refusal |
| --- | --- | --- | --- |
| `SL-WIRE-001` | `decided` | Every input MUST NOT exceed the global pre-parse ceiling of `1048576` bytes (`1 MiB`) and, once `type` is identified, MUST NOT exceed `max_bytes` registered for its `type` in `registry/object-types.json`. Container nesting depth MUST NOT exceed `16` (the root JSON object has depth `1`; each nested JSON object `{...}` or array `[...]` increments depth by `1`; scalar values do not increment depth). | `WIRE_SIZE` |
| `SL-WIRE-002` | `decided` | Input MUST be valid UTF-8 with no BOM and no leading or trailing bytes (including leading or trailing ASCII whitespace), parsing as exactly one RFC 8259 JSON object. | `WIRE_JSON` |
| `SL-WIRE-003` | `decided` | No JSON object at any nesting level MAY contain duplicate member names (compared after escape decoding). | `WIRE_DUPLICATE` |
| `SL-WIRE-004` | `decided` | Allowed JSON values are objects, arrays, strings, number-form integers (`SL-WIRE-007`), and booleans (`true`, `false`). The literal `null` is FORBIDDEN everywhere: optional fields MUST be omitted rather than set to `null`. | `WIRE_VALUE` |
| `SL-WIRE-005` | `decided` | Every string (including member names) MUST consist solely of Unicode scalar values `>= U+0020`, excluding `U+007F` (DEL), the C1 control block `U+0080..U+009F`, unpaired surrogates, and all Unicode noncharacters (`U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF` across all planes, matching RFC 7493 I-JSON and `clientDataJSON`). **Multiline prose exception:** `U+000A` (LF, encoded as `\n` under RFC 8785) is permitted ONLY at the exact four schema paths annotated with `"x-seallink-allow-lf": true`: `seallink-grant/1` (`payload.terms_text` / `terms_text`), `seallink-termination/1` (`payload.reason` / `reason`), `seallink-card/1` (`role`), and standalone `ClauseObject` (`text` ONLY; `ClauseObject` carries no `terms_text` member). Untyped objects (including `name-value` objects, which lack a root `type`) have **NO** `\n` exception. LF at any other path, CR (`U+000D`), TAB (`U+0009`), and all other `< U+0020` code points remain FORBIDDEN everywhere. No Unicode normalization is performed; string equality is exact code-point equality. | `WIRE_STRING` |
| `SL-WIRE-006` | `decided` | The verifier MUST re-serialize the parsed value under RFC 8785 (no insignificant whitespace; object keys sorted by UTF-16 code units; literal UTF-8 strings with ONLY `\"`, `\\`, and `\n` where permitted; canonical decimal integers) and MUST refuse unless the re-serialized octets are byte-for-byte identical to the input. A reader MUST NEVER repair non-canonical input. | `WIRE_NOT_CANONICAL` |

> **Implementation note:** Standard library JSON serializers that HTML-escape `<`, `>`, `&`, or `U+2028`, or parse numbers via IEEE 754 `float64`, violate `SL-WIRE-006` and `SL-WIRE-007`. Verifiers MUST implement a dedicated strict JCS parser and serializer with explicit depth bounds (avoiding host recursion-limit crashes on hostile inputs). All regular expressions in `schemas/*.schema.json` and `registry/*.json` use lookaround-free syntax compatible with Draft 2020-12 ECMA-262, Python `re`, and Go `regexp` (RE2).

---

## 2. Exact Integer Forms

No numeric value in SealLink may pass through IEEE 754 binary64 floating-point arithmetic.

| Rule ID | State | Requirement | Refusal |
| --- | --- | --- | --- |
| `SL-WIRE-007` | `decided` | **Number form (`uint53`):** JSON integer token `0` or `[1-9][0-9]*` with no sign, fraction, exponent, or leading zero, value `<= 9007199254740991` (`2^53 - 1`), and within the schema's field bound. Used for heights, `vout`, sequence numbers, thresholds, and Unix seconds. | `WIRE_NUMBER` (malformed token or > `2^53 - 1`), `WIRE_MEMBER` (schema bound), `WIRE_INTEGER` (Step 9b relational bound) |
| `SL-WIRE-008` | `decided` | **String form (`uint64_str`):** JSON string matching `^(0|[1-9][0-9]{0,19})$` with unsigned integer value `<= 18446744073709551615` (`2^64 - 1`). Used for monetary amounts, costs, token counts, byte sizes, quota ceilings, and range bounds. | `WIRE_MEMBER` (syntax/overflow), `WIRE_INTEGER` (arithmetic/reconciliation) |
| `SL-WIRE-009` | `decided` | Schema form is strictly enforced: a `uint53` where `uint64_str` is required (or vice versa) MUST refuse without coercion (`WIRE_MEMBER`). All arithmetic (sums, products, quota debits) MUST use exact integer or exact rational arithmetic without wrap; arithmetic overflow refuses before any reservation or effect (`WIRE_INTEGER` during parse/attenuation; `QUOTA_EXCEEDED` during debit reservation). | `WIRE_MEMBER`, `WIRE_INTEGER`, `QUOTA_EXCEEDED` |

---

## 3. Object Types, Three Hashes, and Domain Separation

Every registered SealLink object type in `registry/object-types.json` carries its exact string identifier in `type` (top-level for unsigned pinned objects, or `payload.type` for signed envelopes).

| Rule ID | State | Requirement | Refusal |
| --- | --- | --- | --- |
| `SL-WIRE-010` | `decided` | **Closed schemas.** Every object type has a closed member set (`additionalProperties: false` or `unevaluatedProperties: false`) defined in `schemas/` (plus action profile schemas for `Invocation.arguments`). Unknown, missing, or unregistered `type` values MUST refuse immediately (`WIRE_TYPE`). Any Draft 2020-12 schema violation refuses deterministically with `WIRE_MEMBER`. | `WIRE_TYPE` (unknown type), `WIRE_MEMBER` (any Step 8 schema error) |
| `SL-WIRE-011` | `decided` | **Three distinct hashes.** For any object with canonical `payload_bytes` (the JCS bytes of `payload` for signed objects, or the full document for unsigned objects) and `signed_bytes` (full JCS bytes of the complete signed envelope, either `{"payload":...,"signatures":...}` or `{"guardian_approvals":...,"payload":...}`):<br>1. **Object Identifier (`id`):** `SHA256(payload_bytes)` — excludes signatures and guardian approvals; immune to signature randomness.<br>2. **Typed Signing Digest (`digest`):** BIP-340 tagged hash `H_tag(payload.type, payload_bytes)` where `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)` and `tag` is the exact ASCII bytes of `payload.type` (e.g. `"seallink-grant/1"`).<br>3. **Content Address (`content_addr`):** `SHA256(signed_bytes)` — covers the entire signed envelope; used for retrieval pins and signed-form anchoring (`0x04`, `0x09`, `0x0d`, `0x0f`, `0x11`, `0x12`, `0x14`). | — |

---

## 4. Keys, Signatures, and Unified `SignatureSet`

SealLink defines one off-chain multi-signature and threshold envelope used uniformly across single-key actors, multi-key organizations, joint recipient groups, guardian quorums, and notary colleges.

### 4.1 Key Encodings & Optional `webauthn-fido2` Module (`SL-WIRE-012`, `decided`)

SealLink v1.0 separates its minimal, byte-deterministic **Mandatory-To-Implement (`mti_v1`)** core (4 off-chain signature algorithms, 1 on-chain ledger key encoding, and key-agreement/pinning digests) from the official **`webauthn-fido2`** optional module (`fido2-es256`, `fido2-eddsa`, authoritatively indexed in `registry/crypto-algorithms.json`):

| Algorithm / Role | Tier | Public Key Hex Encoding | Signature Hex Encoding & Canonical Framing | Normative Spec |
| --- | --- | --- | --- | --- |
| `bip340` (default for all protocol objects) | `mti_v1` | 64 lowercase hex (`xonly_64hex`): valid secp256k1 x-coordinate (even Y). | 128 lowercase hex (64B BIP-340 Schnorr over `digest`). | [BIP-340] |
| `p256` (device / auth / grant recipient keys) | `mti_v1` | 66 lowercase hex (`02`/`03` + 32B X): valid compressed SEC 1 point on NIST P-256. | 128 lowercase hex (64B raw `r \|\| s`, strict low-S `s <= n/2`, over pre-hashed `e = big_endian_uint256(digest)` without double-hashing). *(Note: W3C WebCrypto lacks `NONEwithECDSA` and always hashes; browser clients MUST use `fido2-es256` under `webauthn-fido2`, whereas native/HSM/Secure Enclave signers use raw `p256`.)* | [SEC1] |
| `ed25519` (device / auth / grant recipient keys) | `mti_v1` | 64 lowercase hex: strictly canonical compressed Ed25519 point (`y < p`, canonical sign bit) that is NOT one of the 8 small-order points (including the identity point; rejected with `WIRE_KEY`). | 128 lowercase hex (64B strict non-small-order cofactorless PureEdDSA over `M = digest`: canonical non-small-order `R`, `0 <= S < L`, `k = SHA512(R \|\| A \|\| M) mod L`, strict equation `[S]B == R + [k]A`). | [RFC8032] (strict cofactorless profile) |
| `ssh-ed25519` (OpenSSH `PROTOCOL.sshsig` wrapper for device / auth / grant recipient keys) | `mti_v1` | 64 lowercase hex (identical strict non-small-order Ed25519 point encoding). | 128 lowercase hex (64B strict cofactorless Ed25519 signature over the exact **103-byte** OpenSSH `SSHSIG` preimage `b"SSHSIG" \|\| string("seallink-v1") \|\| string("") \|\| string("sha512") \|\| string(SHA512(digest))`, where `string(x) = uint32_be(len(x)) \|\| x`). Directly compatible with stock OpenSSH `ssh-keygen -Y sign -n seallink-v1` over the raw 32-byte `digest`. | [SSHSIG], [RFC8032] |
| `fido2-es256` (WebAuthn / CTAP2 P-256 wrapper; requires `rp_id`) | `optional_module` (`webauthn-fido2`) | 66 lowercase hex (valid compressed NIST P-256 point). | 128 lowercase hex (64B raw `r \|\| s`, strict low-S `s <= n/2`; clients MUST normalize WebAuthn ASN.1 DER signatures to canonical 64B raw low-S `r \|\| s`) paired with per-signature `authenticator_data_hex` and `client_data_hex`. Verifies over `SHA256(authenticator_data \|\| SHA256(client_data_json))`. | [WEBAUTHN-L2], [SEC1] |
| `fido2-eddsa` (WebAuthn / CTAP2 Ed25519 wrapper; requires `rp_id`) | `optional_module` (`webauthn-fido2`) | 64 lowercase hex (strict non-small-order Ed25519 point). | 128 lowercase hex (64B strict cofactorless Ed25519 signature over `authenticator_data \|\| SHA256(client_data_json)`) paired with `authenticator_data_hex` and `client_data_hex`. | [WEBAUTHN-L2], [RFC8032] |
| Ledger `ScriptPolicy` keys (`SPEC-02`) | `mti_v1` | 66 lowercase hex (`compressed_66hex`, `02`/`03` + 32B X): valid secp256k1 point. | DER ECDSA + `0x01` (`SIGHASH_ALL`) inside SegWit v0 witness. | [BIP-141], [BIP-143] |
| `x25519` / `sha256-spki` / `sha256-fingerprint` (`transport-binding` / TLS / OpenPGP v6 pin) | `mti_v1` | 64 lowercase hex (`Hex64`). For `x25519`, MUST be strictly canonical (`(raw[31] & 0x80) == 0` AND little-endian `u < 2^255 - 19`) and MUST NOT equal any of the 5 canonical low-order u-coordinates from `cr.yp.to/ecdh.html` (`0`, `1`, `325606250916557431795983626356110631294008115727848805560023387167927233504`, `39382357235489614581723060781553021112529911719440698176882885853963445705823`, and `2^255 - 20 = 57896044618658097711785492504343953926634992332820282019728792003956564819948`; the other 7 values of the 12-entry `cr.yp.to` list already fail bit-255 / `u < p` canonicality; `WIRE_KEY`). | Key agreement (`x25519`), SPKI digest pin (`sha256-spki`), or RFC 9580 OpenPGP v6 SHA-256 fingerprint pin (`sha256-fingerprint`; non-signing). | [RFC7748] / [RFC7469] / [RFC9580] |

#### Optional Module `webauthn-fido2` Normative Verification Rules

Whenever `enabled_modules` does **NOT** include `"webauthn-fido2"`, any object containing `alg ∈ {"fido2-es256", "fido2-eddsa"}`, `auth_alg ∈ {"fido2-es256", "fido2-eddsa"}`, `presence ∈ {"up", "uv"}`, `min_presence ∈ {"up", "uv"}`, `authenticator_data_hex`, or `client_data_hex` MUST refuse at **Step 9a** with **`ACTION_UNSUPPORTED`** and zero journal writes. When `"webauthn-fido2"` IS enabled, EVERY FIDO2 signature entry MUST satisfy ALL of the following rules (`WIRE_SIGNATURE` on any failure):

1. **`rp_id` strict syntax & local verifier RP binding:** `rp_id` MUST satisfy `RpIdStr` (`schemas/common.schema.json`: `"localhost"` or strict lowercase RFC-1035 multi-label DNS name `>= 2` labels, max 253 chars, whose final TLD label contains at least one ASCII letter `[a-z]` — forbidding IPv4 literals, bare TLDs, `/`, `_`, and ports), and verifiers MUST validate `is_valid_rp_id(rp_id)` **FIRST** before checking any allowlist or origin binding. Every domain verifier accepting FIDO2 assertions (`admit_and_reserve`, `verify_session_open`, `verify_owner_command`, `verify_statement`, `verify_auth_challenge`, `verify_auth_upgrade`) MUST bind `signatures.policy.rp_id` against an explicit local `expected_rp_id` (from `executor_cfg.expected_rp_id`, explicit method argument, or verifier configuration — or for `auth-challenge`/`auth-upgrade` without `expected_rp_id`, exact hostname equality with the parsed ASCII hostname of `service_id`, per `SPEC-03 §5`; naive registrable-suffix matching that could accept multi-label public suffixes such as `co.uk` is FORBIDDEN). An unconfigured or mismatched `expected_rp_id` MUST fail closed **`WIRE_SIGNATURE`**.
2. **`authenticatorData` exact layout & deterministic CBOR extensions:**
   - `len(authenticator_data) >= 37` bytes;
   - `authenticator_data[0:32] == SHA256(UTF8(rp_id))`;
   - **Unconditional User Presence (`UP`):** `authenticator_data[32] & 0x01 == 0x01` MUST ALWAYS hold (zero-flag `0x00` assertions are FORBIDDEN unconditionally, regardless of whether `"up"` or `"uv"` is requested);
   - **User Verification (`UV`):** when required presence is `"uv"`, `authenticator_data[32] & 0x04 == 0x04` MUST hold;
   - **Attested Credential Data (`AT`) forbidden:** `authenticator_data[32] & 0x40 == 0x00` MUST hold on `webauthn.get` assertions (RFU bits `0x02`/`0x20` are ignored per [WEBAUTHN-L2]);
   - **Extension Data (`ED`):** when `authenticator_data[32] & 0x80 == 0x00`, `len(authenticator_data)` MUST equal **exact `37` bytes** (zero trailing garbage). When `authenticator_data[32] & 0x80 == 0x80`, bytes `authenticator_data[37:]` MUST parse as exactly one deterministic [RFC8949] §4.2.1 CBOR map consuming all remaining bytes with zero trailing bytes: max nesting depth **`16`** counting **both containers (arrays/maps) AND CBOR Major Type 6 tags** (root map = depth `1`; each nested array, map, or Major Type 6 tag increments depth by `1`), indefinite-length items forbidden, non-shortest-form argument lengths/integers forbidden, non-canonical floats forbidden, and duplicate map keys (including numeric duplicates across integer/float encodings) forbidden;
   - **Backup flags (`BE` `0x08`, `BS` `0x10`) & `signCount` (`authenticator_data[33:37]`):** Because WebAuthn assertions without enrollment-time AAGUID/attestation verification cannot cryptographically prove non-extractable hardware residency alone, SealLink describes FIDO2 presence strictly as **authenticator-asserted** (not "hardware-attested"). Verifiers requiring device-bound non-synced authenticators MAY additionally enforce policy `BS == 0` (and monotonic `signCount` tracking when `signCount > 0`).
3. **Strict I-JSON `clientDataJSON` parsing & exact `(scheme, host, effective_port)` origin binding:**
   - `client_data_json` MUST be valid UTF-8 with NO BOM, parsed by a strict RFC 8259 / I-JSON ([RFC7493]) parser with max nesting depth **`16`** that rejects duplicate member names at any depth, non-finite numbers (`NaN`, `Infinity`, `-Infinity`, overflowed exponents such as `1e9999`), integer values outside the I-JSON safe range **`[-(2^53 - 1), 2^53 - 1]`**, unpaired surrogates, Unicode noncharacters (`U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF`), and non-object roots;
   - `clientData.type == "webauthn.get"`;
   - `clientData.challenge == base64url_nopad(digest)` (exact 43-char unpadded base64url encoding of the 32-byte signing `digest`);
   - `clientData.crossOrigin` MUST NOT be `true` (if present, MUST be `false`), and `clientData.topOrigin` MUST NOT be present;
   - **Strict `origin` validation:** First validate `is_valid_rp_id(rp_id)`. Then `clientData.origin` MUST be a non-empty string satisfying EITHER:
     - *(a) Native-client allowlist only:* an exact entry in an explicitly configured native-client `allowed_origins` list (e.g., `android:apk-key-hash:...` or `ios:bundle-id:...`, empty by default; **`http://` and `https://` web origins are STRICTLY FORBIDDEN inside `allowed_origins`** and MUST be ignored/rejected so web origins can NEVER bypass `rp_id` and `expected_hosts` verification); OR
     - *(b) Canonical web origin `(scheme, host, effective_port)`:* a strict lowercase `https://<ascii-host>[:<port>]` web origin with NO path, NO query (`?`), NO fragment (`#`), NO backslash (`\`), NO userinfo (`@`), optional port strictly in `1..65535` (no leading zero; effective port defaults to `443` for `https` and `80` for `http`), where `<ascii-host>` is a valid non-IP DNS hostname (IP literals forbidden) that equals `rp_id` or ends with `"." + rp_id` (and for `rp_id == "localhost"`, ONLY exact host `localhost` — `https://localhost[:<1..65535>]`, or `http://localhost[:<1..65535>]` **strictly** when an explicit non-production local-dev flag is enabled, forbidding subdomains like `http://evil.localhost`). Furthermore, whenever a domain verifier knows the exact expected host(s) (`expected_hosts`, derived from `executor_cfg.expected_hosts`, `expected_rp_id`, or parsed `service_id` host), `<ascii-host>` MUST belong to `expected_hosts` (preventing sibling-subdomain or apex-domain phishing against `rp_id`). Any other scheme (`http://evil.com`, `HTTPS://...`, `javascript:...`) MUST refuse `WIRE_SIGNATURE`.
4. **Client ES256 DER normalization:** WebAuthn browsers and CTAP2 authenticators emit ES256 signatures as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`. Clients MUST convert DER to canonical 64-byte raw low-S `r || s` (`if s > n/2: s = n - s`) before encoding `sig` on the SealLink wire.

#### Canonical `presence` Semantics (`DeviceKeySpec` & `DeviceEntry`)

SealLink uses ONE canonical enum field `presence` with zero dual encoding (`presence: bool` and `presence_attestation` are removed):
- **On `DeviceEntry` (`sets.devices`):** `presence` is ALWAYS required:
  - For non-FIDO2 algorithms (`bip340`, `p256`, `ed25519`, `ssh-ed25519`): `presence ∈ {"none", "declared"}`. `"none"` denotes an unattended daemon key (`ceiling ∈ {0, 1}`, strictly forbidden from L2); `"declared"` denotes a local-policy interactive key permitting `ceiling == 2`.
  - For FIDO2 algorithms (`fido2-es256`, `fido2-eddsa`, optional `webauthn-fido2` module): `presence ∈ {"up", "uv"}` (`"none"` and `"declared"` are forbidden because `UP = 1` is always checked).
- **On `AuthEntry`, `Grant.recipient(mode="key")`, `RecipientRule(mode="exact_key")`, and `Grant.recipient(mode="group")`:**
  - For non-FIDO2 algorithms: `presence` MUST BE OMITTED (single canonical encoding).
  - For FIDO2 algorithms (`fido2-es256`, `fido2-eddsa`): `presence ∈ {"up", "uv"}` is REQUIRED.
- **On `Grant.recipient(mode="name")` and `RecipientRule(mode="exact_name" | "member_class")`:** optional `min_presence ∈ {"up", "uv"}` requires the recipient's enrolled `sets.auth` key and live assertion to satisfy `presence >= min_presence` under the total order `none (0) < declared (1) < up (2) < uv (3)` (gated by optional module `webauthn-fido2`).
- Every failed presence or `UP`/`UV` check across ALL entrypoints refuses uniformly with **`WIRE_SIGNATURE`**.

**Algorithmic neutrality and post-quantum / hash transition model:** `registry/crypto-algorithms.json` separates the minimal `mti_v1` core from optional modules (`webauthn-fido2`) and equal-footing `reserved_optional_module` slots (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`). Future transitions require zero retroactive ambiguity because: (a) every object type carries an explicit major version suffix (`/1` -> `/2`), (b) `DeviceKeyCore` and `DeviceThresholdPolicy` carry an algorithm discriminator (omitted for canonical `bip340`), (c) every signing/Merkle/SMT digest is domain-separated by tag, and (d) on-chain `SLNK` reserves strictly forward-only critical actions `0x15`–`0x1f` (`SPEC-02 §5.2`) so historical records anchored prior to a future upgrade are never retroactively destroyed.

### 4.2 Signed Envelope, `SignatureSet`, `DeviceSignatureSet`, `guardian_approvals`, and Authoritative Policy Binding (`SL-WIRE-013`, `decided`)

Every signed SealLink object has one of two exact top-level shapes:

1. **Ordinary signed envelope** (all signed objects without `payload.guardian_context`):
```json
{"payload":{...},"signatures":{"policy":{"m":1,"pks":["..."]},"sigs":[{"pk":"...","sig":"..."}]}}
```
2. **Ward guardian-quorum envelope** (permitted ONLY on `seallink-grant/1`, `seallink-assent/1`, `seallink-termination/1`, and `seallink-statement/1` with `statement_kind = "identity-link"` when `payload.guardian_context` is present):
```json
{"guardian_approvals":[{"guardian_name":"id/guardian-a","revision":1,"signatures":{"policy":{"m":1,"pks":["..."]},"sigs":[{"pk":"...","sig":"..."}]},"slot":1}],"payload":{...}}
```

Verification rules over `digest = H_tag(payload.type, canonical_JCS(payload))`:

1. **Structural validity (`SignatureSet` / `DeviceSignatureSet`):** `policy.m` MUST satisfy `1 <= m <= len(policy.pks) <= 32`. `policy.pks` MUST be strictly sorted in ascending lexicographical hex order with no duplicates. Each entry in `sigs` carries strictly `{"pk","sig"}` for non-FIDO2 algorithms, or strictly `{"authenticator_data_hex","client_data_hex","pk","sig"}` for `alg ∈ {"fido2-es256", "fido2-eddsa"}` (`DeviceSignatureEntry` in `schemas/common.schema.json`), and `sigs` MUST be ordered by strictly ascending lexicographical `pk` with no duplicate `pk` (`WIRE_SIGNATURE` / `WIRE_MEMBER` otherwise).
2. **Canonical algorithm restriction (single encoding):** Standard `ThresholdPolicy` MUST omit `policy.alg` (implicitly `"bip340"`; supplying `"alg": "bip340"` is forbidden and refuses with `WIRE_MEMBER` so every policy has a single canonical encoding). `DeviceThresholdPolicy` + `DeviceSignatureSet` (permitted **ONLY** on `seallink-owner-command/1`, `seallink-statement/1`, `seallink-auth-challenge/1`, `seallink-auth-upgrade/1`, `seallink-invocation/1`, and `seallink-session-open/1`, plus `seallink-grant/1` `recipient` / `recipient_rule.exact_key`) either omits `policy.alg` (`"bip340"`, `xonly_64hex` keys) or sets `"alg"` to `"p256"` (`compressed_66hex`), `"ed25519"` (`ed25519_64hex`), `"ssh-ed25519"` (`ed25519_64hex`), `"fido2-es256"` (`compressed_66hex` + required `rp_id`), or `"fido2-eddsa"` (`ed25519_64hex` + required `rp_id`). All other signed objects (including `seallink-grant/1` issuer envelopes, `seallink-credential/1`, `seallink-notary/1`, `seallink-release/1`, `seallink-log-checkpoint/1`, `seallink-contract/1`, `seallink-assent/1`, and every `guardian_approvals[i].signatures`) MUST omit `policy.alg` and use `"bip340"`.
3. **Cryptographic verification (`SignatureSet` / `DeviceSignatureSet`):** Each entry in `sigs` MUST name a `pk` present in `policy.pks`, MUST appear strictly once in ascending `pk` order, and MUST verify strictly against `digest` under the effective algorithm (including 103B `SSHSIG` framing for `ssh-ed25519`, and full `webauthn-fido2` checks for `fido2-*`). Verified distinct entries in `sigs` MUST number `>= policy.m`. For `seallink-auth-challenge/1` and `seallink-auth-upgrade/1` using `fido2-*`, `payload.rp_id == signatures.policy.rp_id` MUST hold (`WIRE_SIGNATURE`).
4. **Universal authoritative policy binding (ALL object types without exception):** Because `signatures.policy` lies outside `payload`, `signatures.policy` is NEVER trusted on its own. Every verifier MUST independently derive the **expected signing policy** (and required `presence` / `rp_id` where applicable) from authoritative state (e.g., on-chain `link.<role>` for `grant`/`cred`/`notary`/`release`, `contract.parties[i].signing_policy`, `contract.arbiter_signing_policy`, `grant.recipient`, `grant.delegate.key`, `service.receipt_key`, a verified salted sparse Merkle `seallink-auth-entry/1` under `manifest.sets.auth` (`seallink-set-head/1`), a verified salted sparse Merkle `seallink-device-entry/1` under `manifest.sets.devices` (`seallink-set-head/1`), or each active slot guardian's resolved `link.grant` policy for `guardian_approvals[i].signatures`) and MUST require exact equality between `signatures.policy` and the derived expected policy. Any mismatch refuses with `WIRE_SIGNATURE`.
5. **Guardian quorum approvals (`guardian_approvals[]`, `SPEC-04`):** When `payload.guardian_context` is present (permitted ONLY on `seallink-grant/1`, `seallink-assent/1`, `seallink-termination/1`, and `seallink-statement/1` with `statement_kind = "identity-link"`, each carrying `max_bytes = 131072` so up to `8 × 32-of-32` fits cleanly), the payload cryptographically binds `(origin_id, ward_name, revision, event_class)` and the envelope MUST use `guardian_approvals[]` (and MUST NOT carry top-level `signatures`). Entries in `guardian_approvals[]` (`1..8` items) MUST be ordered by strictly ascending `slot` (`1..8`, no duplicate slots; `WIRE_SIGNATURE` otherwise), and every entry's `revision` MUST equal `payload.guardian_context.revision` (`GUARDIAN_QUORUM_UNMET` otherwise). **Slot-bound signing digest:** Each guardian approval entry `i` MUST sign the slot-bound domain-separated digest:
   ```text
   approval_digest(i) = H_tag("seallink-guardian-approval/1",
                              signing_digest(payload) || uint32_be(entry.slot) || UTF8(entry.guardian_name))
   ```
   preventing a single signature from being replayed across multiple slots. For each entry, the verifier resolves slot `slot` at the active roster revision (at tip for live objects, or at confirmed contract anchor height `h_anchor` for anchored historical contracts per `SPEC-04 §3.3` and `SPEC-05 §2.2`): if the slot is not `active` or its active guardian's name does not equal `entry.guardian_name`, refuse `GUARDIAN_INACTIVE`; otherwise derive that guardian's `link.grant` policy at that evaluation height and verify `entry.signatures` over `approval_digest(i)` under rules 1–4 with exact policy equality (`WIRE_SIGNATURE` on policy or signature mismatch). All approving slots MUST resolve to pairwise-distinct guardian `name`s AND pairwise-distinct `registration` outpoints AND all verifying signer public keys (`entry.signatures.sigs[].pk`) MUST be pairwise disjoint across approving slots (`GUARDIAN_INACTIVE` on duplicate guardian name, duplicate registration outpoint, or shared signing key across slots). The count of distinct satisfied slots MUST satisfy `required(derived_event_class)` against `revision_size` (`GUARDIAN_QUORUM_UNMET` on shortfall).

---

## 5. Salted Selective Disclosure Commitments

Contracts (`SPEC-05`), origin certificates (`SPEC-04`), private `profile-section` statements (`SPEC-03`), and privacy-sensitive credentials (`SPEC-05`) use salted commitments so a holder can reveal one item without disclosing siblings or permitting offline dictionary guesses (`SL-WIRE-014`, `decided`).

- **Normative commitment formula:**
  ```text
  commit(salt_32B, obj) = H_tag("seallink-clause/1", salt_32B || canonical_JCS(obj))
                        = SHA256(SHA256("seallink-clause/1") || SHA256("seallink-clause/1") || salt_32B || canonical_JCS(obj))
  ```
  (and for raw byte bodies such as private `profile-section` payloads: `H_tag("seallink-clause/1", salt_32B || body_bytes)`), where `salt_32B` is an **independent 32-byte CSPRNG salt** (encoded on wire as 64 lowercase hex when transmitted). Issuers MUST generate a fresh, independent 32-byte CSPRNG salt for every committed clause, claim, private statement body, `majority_commitment`, and `initial_guardian_commitment` — salts MUST NEVER be reused across items.
- **Reference byte vector (`vectors/wire-jcs-and-hashes.json`):**
  For `salt_32B = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` and `obj = {"text":"Room inspection"}` (JCS bytes `7b2274657874223a22526f6f6d20696e7370656374696f6e227d`):
  `commit(salt_32B, obj) = b030a8a82ef79e9d6829f08c2e0bfc74db8b6c259a3b052988027ecc50ffd368` *(verified in `vectors/wire-jcs-and-hashes.json`)*.
- **Disclosure proof:** Presenter supplies `(salt_hex, canonical_JCS(obj))` (or `(salt_hex, body_bytes)`) alongside the containing object. The verifier recomputes `commit` and requires exact byte equality with the committed digest.
- **Operational boundary:** Losing `salt_32B` permanently forfeits selective disclosure of that item. Salts provide hiding against offline guessing, not encryption of stored plaintext.
- **Zero-Knowledge / Unlinkable Disclosure Extension Path:** SealLink v1.0 deliberately uses lightweight salted SHA-256 commitments (`H_tag("seallink-clause/1", ...)`) for zero trusted setup, tiny proofs, and universal auditability. Unlinkable zero-knowledge presentations (e.g., BBS+ or ZK-SNARKs) layer cleanly as a post-v1.0 **Optional Module SLIP** over `seallink-credential/1` and `seallink-origin/1` without modifying v1.0 wire formats.

---

## 6. Structured Capability and Constraint Algebra

To guarantee decidable, mechanical attenuation (`child <= parent`) across all verifiers while remaining readable for human typed-display on signers, SealLink defines a closed 7-predicate lattice over action arguments (`SL-WIRE-015`, `decided`).

### 6.1 Capability Shape

Each entry in `capabilities[]` (max `64` entries) has:
- `action`: exact lowercase slash-separated leaf (`^[a-z0-9._-]+(/[a-z0-9._-]+)+$`). Exact string equality only; prefixes grant nothing.
- `target`: structured resource identifier (e.g., `mailbox:id/alice:work`). Exact match unless narrowed by profile target rules.
- `where` *(optional, max `32` keys)*: map of `arg_name -> ConstraintPredicate`. Keys combine by implicit logical `AND`. An omitted `where` or empty map `where: {}` represents an unconstrained conjunction (admitting any valid invocation arguments for `action`). For any `action` registered in `registry/actions.json`, every predicate operator used in `where` MUST be listed in that action's `allowed_where_predicates` (`WIRE_CONSTRAINT` otherwise).
- `quotas` *(optional, max `32` entries)*: array of additive stateful counters (`kind, resource, unit, max, window`), strictly separated from stateless `where` predicates. All entries within one capability's `quotas[]` MUST have pairwise distinct `(kind, resource, unit, window)` tuples (`WIRE_CONSTRAINT` on duplicate tuple).
- `extensions` *(reserved)*: MUST NOT be present in v1.0; any presence MUST refuse at Step 8 with `WIRE_MEMBER`.

### 6.2 The Seven Predicates and Conservative Pairwise Attenuation (`SL-WIRE-016`, `decided`)

For an invocation argument value `v` (a missing constrained argument ALWAYS fails with `INVOKE_CONSTRAINT_FAILED`, except for explicitly server-observed profile fields such as `mail/read` `sender_domain` and `max_bytes` mapped to `actual_message_meta.size_bytes` per `PROFILE-mail-v1.md §4.1`). Array operands of `in` and `not_in` MUST be non-empty, strictly sorted in ascending UTF-16 code-unit order, with no duplicates (`WIRE_MEMBER` on duplicates in Step 8; `WIRE_CONSTRAINT` on unsorted order in Step 9b). For `range([min, max])`, `int(min) <= int(max)` MUST hold (`WIRE_CONSTRAINT` otherwise).

| Op | Operand Form | Invocation Match (`arg v`) | Conservative Attenuation (`child <= parent`) |
| --- | --- | --- | --- |
| `eq` | `string \| bool` | `type(v) == type(op)` and `v == op` | `child` is `eq(op)` |
| `in` | sorted unique nonempty array `<= 256` of `string` | `v` is `string` and `v in op` | `child` is `in(S')` with `S' ⊆ op`, OR `eq(x)` (`x` is `string`) with `x in op` |
| `not_in` | sorted unique nonempty array `<= 256` of `string` | `v` is `string` and `v not in op` | `child` is `not_in(S')` with `op ⊆ S'`, OR `in(S')` with `S' ∩ op = ∅`, OR `eq(x)` (`x` is `string`) with `x not in op` |
| `prefix` | nonempty `string` | `v` is `string` and `v.starts_with(op)` | `child` is `prefix(p')` with `p'.starts_with(op)`, OR `eq(x)` / `in(S')` where every element is a `string` starting with `op` |
| `suffix` | nonempty `string` | `v` is `string` and `v.ends_with(op)` | `child` is `suffix(s')` with `s'.ends_with(op)`, OR `eq(x)` / `in(S')` where every element is a `string` ending with `op` |
| `range` | `[uint64_str min, uint64_str max]`, `0 <= min <= max <= 2^64-1` | `v` is canonical `uint64_str` (exact grammar, `<= 2^64-1`, no leading zeros/newlines) or schema-typed `uint53` integer with `min <= int(v) <= max` | `child` is `range([a,b])` with `min <= a <= b <= max`, OR `eq(x)` / `in(S')` where every element is a canonical `uint64_str` with `min <= int(x) <= max` |
| `hash_eq` | `hex64` | `v` is `string` and `SHA256(UTF8(v)) == op` *(strict preimage hash only; NEVER literal `v == op` — pre-hashed `*_sha256` fields use `eq` or `in`)* | `child` is `hash_eq(op)` |

> **Conservative comparison semantics:** The table above is intentionally conservative and performs no syntactic rewriting. For example, a parent using `eq("Invoices")` rejects a child using singleton `in(["Invoices"])`; to narrow `eq(x)`, a child MUST emit `eq(x)`.

**Universal Capability Attenuation Rule (`SL-WIRE-017`, `decided`):**
A child capability `C` narrows a parent capability `P` iff:
1. `C.action == P.action` and `C.target == P.target`;
2. For every key `k` present in `P.where`, `k` MUST be present in `C.where` and `C.where[k] <= P.where[k]` per the table above (`C.where` MAY add additional keys not present in `P.where`);
3. For every quota `(kind, resource, unit, window)` present in `P.quotas`, `C.quotas` MUST contain a matching quota with `int(C.max) <= int(P.max)`, and any additional quota introduced by `C.quotas` for the same `(kind, resource, unit)` MUST use a valid registered `window` kind (and MUST NOT replace a parent quota's `window` with an incompatible counting mode).

**Complexity bound:** Pairwise predicate comparison runs in $O(|op|)$ time. Checking a child capability list of length $|C| \le 64$ against a parent template list of length $|P| \le 64$ with at most $|W| \le 32$ `where` keys runs in $O(|C| \cdot |P| \cdot |W| \cdot |op|)$ bounded deterministic time without scripts or external notaries.

---

## 7. Deterministic Wire Validation Pipeline

Every verifier parsing any SealLink object **MUST** execute checks in this exact library-independent order and return the **first** failure (`SL-WIRE-018`, `decided`). Refusal codes are completely decoupled from JSON Schema engine error-tree internals, ensuring 100% identical refusal codes across Rust, Go, TypeScript, and Python validators:

1. **Pre-parse global size (`<= 1048576` bytes)** (`SL-WIRE-001`) -> `WIRE_SIZE`.
2. **Strict UTF-8 / JSON syntax / lexical depth** (`SL-WIRE-001`, `SL-WIRE-002`): reject UTF-8 BOM, invalid UTF-8, leading/trailing bytes (including ASCII whitespace), non-object root, unclosed containers, non-RFC-8259 identifier tokens (`NaN`, `Infinity`, `-Infinity`), or non-ASCII numerals (`0١`) as `WIRE_JSON`. Reject container-only nesting depth `> 16` (`WIRE_SIZE`) via iterative lexical scan before recursive decoding. Malformed ASCII numeric tokens — leading zeros (`01`, `-01`), explicit `+` (`+1`), leading/trailing dots (`.5`, `-.5`, `1.`), bare exponents (`1e`, `1e+`), and over-length ASCII integer digit strings (`> 16` digits, checked lexically BEFORE any host `int()` conversion) — MUST map deterministically to `WIRE_NUMBER` rather than `WIRE_JSON` (while still scanning the whole tree in Step 4b so any `null` elsewhere takes precedence as `WIRE_VALUE`).
3. **Duplicate object member names** across the entire JSON tree (`SL-WIRE-003`) -> `WIRE_DUPLICATE`.
4. **Whole-tree value / number / string scan (strict precedence across the whole AST):**
   - `a.` Any container depth `> 16` -> `WIRE_SIZE`.
   - `b.` Any disallowed `null` value anywhere in the tree (`SL-WIRE-004`) -> `WIRE_VALUE` (strictly BEFORE `WIRE_NUMBER` and `WIRE_STRING`, so `{"a":"\t","b":null}` MUST return `WIRE_VALUE`).
   - `c.` Any floating-point number, negative integer, or integer `> 9007199254740991` (`SL-WIRE-007`) -> `WIRE_NUMBER`.
   - `d.` Any forbidden string code point (`< U+0020`, `U+007F..U+009F`, unpaired surrogate, or Unicode noncharacter `U+FDD0..U+FDEF` / `U+xxFFFE` / `U+xxFFFF`) anywhere in keys or values, applying the exact 4-path `x-seallink-allow-lf` allowlist (`SL-WIRE-005`, keyed by root `type` / `payload.type`) -> `WIRE_STRING`.
5. **Restricted RFC 8785 byte-for-byte round-trip** (`SL-WIRE-006`) -> `WIRE_NOT_CANONICAL`.
6. **Registered `type` check** (`SL-WIRE-010`, `registry/object-types.json`): locate `type` at root (or `payload.type` when root contains `"payload"`). A present non-object `payload` refuses **`WIRE_MEMBER`**; a missing, unregistered, or unexpected `type` refuses **`WIRE_TYPE`**.
7. **Per-type `max_bytes` check** (`registry/object-types.json`: e.g. `16384` for `seallink-auth-challenge/1` / `seallink-auth-upgrade/1`, `65536` for `seallink-manifest/1`, `131072` for ward-signable `seallink-grant/1` / `seallink-assent/1` / `seallink-statement/1` / `seallink-termination/1`, `262144` for `seallink-log-fraud/1`, `1048576` for `seallink-invocation/1`) -> `WIRE_SIZE`.
7b. **Object-type optional-module gate (`CONFORMANCE.md §1.1`):** If the object's `type` or discriminated sub-kind belongs to a disabled optional v1.0 module (`seallink-session-open/1` -> `bearer-sessions`; `seallink-migration/1`, `seallink-statement/1` with `statement_kind ∈ {"migration-accept", "migration-fence"}`, or `seallink-assent/1` with `target_type = "seallink-migration/1"` -> `service-migration`; `seallink-owner-command/1` with `command = "approve-pii-disclosure"` -> `federated-screening`; `seallink-ticket/1` or `seallink-tier2-name-history/1` -> `artifact-notarization`), refuse uniformly with **`ACTION_UNSUPPORTED`** and zero journal writes.
8. **Closed Draft 2020-12 JSON Schema validation (`SL-WIRE-010` -> `WIRE_MEMBER`):**
   - Validate the parsed object against the closed Draft 2020-12 schema registered for its `type` in `registry/object-types.json`. **ANY** JSON Schema validation error (unknown member, missing required field, wrong JSON type, regex/pattern/const/enum failure, min/max bound violation, populated `extensions`, invalid `ScriptPolicy` template name, malformed hex length, duplicate `uniqueItems`, or `seallink-journal-entry/1` `settlement` with `outcome == "uncertain"` and `released != "0"`) maps **unconditionally to `WIRE_MEMBER`** — zero reliance on schema-engine AST error-tree inspection or `x-seallink-refusal` annotations.
   - Immediately after schema validation, enforce cross-field structural membership invariants that JSON Schema cannot express standalone:
     - `seallink-receipt/1`: if `refusal_code` is present, it MUST be registered in `registry/refusal-codes.json` (`WIRE_MEMBER`);
     - `seallink-contract/1`: every `parties[].party_id` MUST be distinct (`WIRE_MEMBER`);
     - `seallink-notary/1` (`contract-ruling`): `target_sha256` MUST equal `details.contract_id` (`WIRE_MEMBER`);
     - `seallink-manifest/1`: every `(service_type, label)` pair in `providers[]` MUST be distinct (`WIRE_MEMBER`).
9a. **Optional `webauthn-fido2` module gate (`CONFORMANCE.md §1.1` -> `ACTION_UNSUPPORTED`):**
   - Inspect the schema-validated object (skipping opaque user-keyed maps: `Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`, `ArtifactIdentity.params`, `Invocation.arguments`, `Capability.where`, `Card.avatars`) for any FIDO2 construct (`alg ∈ {"fido2-es256", "fido2-eddsa"}`, `auth_alg ∈ {"fido2-es256", "fido2-eddsa"}`, `presence ∈ {"up", "uv"}`, `min_presence ∈ {"up", "uv"}`, `authenticator_data_hex`, `client_data_hex`). If any is present and `"webauthn-fido2"` is NOT in `enabled_modules`, refuse immediately with **`ACTION_UNSUPPORTED`** and zero journal writes.
9b. **Fixed deterministic semantic passes (executed in this exact order across the whole document):**
   1. **`WIRE_INTEGER` pass (relational integer bounds, ordering, and exact arithmetic):**
      - `seallink-receipt/1`: every `settlements[]` entry satisfies exact integer `int(reserved) == int(settled) + int(released)`;
      - `seallink-contract/1`: `window.not_after_height > window.not_before_height` (when present); `machine_clause_indices[]` is strictly ascending (`idx[i] < idx[i+1]`) and every `idx < len(clause_commitments)`;
      - `seallink-notary/1` (`contract-ruling`): `details.disclosed_clause_indices[]` (when present) is strictly ascending (`idx[i] < idx[i+1]`);
      - `seallink-grant/1`: `not_after_height > not_before_height`; if `revocation.mode == "window_only"`, `not_after_height - not_before_height <= 12`;
      - `seallink-credential/1`: `not_after_height > not_before_height` (when present);
      - `seallink-origin/1` (`guardian_policy`) and `seallink-guardian-roster/1`: `revision_size ∈ [1, 8]`, every `QuorumMap` entry satisfies `1 <= num <= den <= 8` and `1 <= min <= revision_size`, required slots are monotonically non-decreasing (`routine_read <= effect_grant <= contract_assent <= custody_change`), `len(slots) == revision_size`, and slot numbers form the exact set `1..revision_size`.
      *(Wall-clock validity intervals `exp > iat` / `expires_at > issued_at` / `not_after > not_before`, cross-revision `guardian-roster` key/script consistency, `0x14` log-checkpoint root invariants, and `tier2` SPV page bounds are enforced in their respective domain verifiers so domain-specific refusal codes such as `AUTH_CHALLENGE_EXPIRED`, `INVOKE_TIME_INVALID`, `SESSION_INVALID`, `CONTRACT_ASSENT_INVALID`, `ORIGIN_UNVERIFIED`, `CHAIN_FRAME_INVALID`, and `TICKET_PROOF_INVALID` are preserved.)*
   2. **`WIRE_STRING` pass (`LocatorUri`, `HttpsUri`, and `RelayUri` policy against SSOT `registry/locator-schemes.json`):**
      - Every `LocatorUri` field in the document (`seallink-card/1` `avatar`/`avatars`/`links`, `seallink-statement/1` `profile-section` `locators`), plus every `HttpsUri` (`seallink-manifest/1` `service.endpoint` and `cred`/`notary`/`release` `mirror_endpoints[]`) and `RelayUri` (`seallink-card/1` `relays[]`), MUST pass `registry/locator-schemes.json` SSRF and per-scheme checks (`WIRE_STRING` on violation): any scheme in `forbidden_schemes` (`http`, `ws`, `javascript`, `data`, `file`, `ftp`, `blob`, `vbscript`, `gopher`, `ldap`, `dict`, `smb`) refuses **`WIRE_STRING`**; every scheme in `allowed_schemes` (plus `wss://` for `RelayUri`) MUST satisfy its strict per-scheme ABNF and SSRF policy:
        - `https://<public-host>[:<1..65535>][/<path>][?<query>]` (`HttpsUri` forbids `#` fragment, whitespace, control characters, and `\`), `wss://<public-host>[:<1..65535>][/<path>][?<query>]`, `blossom://<public-host>[:<1..65535>]/<64hex>`, and `sftp://<public-host>[:<1..65535>]/<path>` (where `sftp://` requires a non-empty `/<path>` and forbids `?` and `#`): forbid userinfo (`@`), ports outside `1..65535` or leading zeros, `localhost`/`*.localhost`, internal/local DNS suffixes (`.internal`, `.local`, `.home.arpa`, `.corp`, `.lan`), and ALL [RFC6890] non-global IPv4/IPv6/IPv4-mapped/SIIT/6to4/special-use (`192.88.99.0/24`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `5f00::/16`, `2001:20::/28`, etc.) literals;
        - `ipfs://<cidv1>[/<path>]`: MUST carry a valid CIDv1 multibase identifier (CIDv0 `Qm...` is **FORBIDDEN**, matching `registry/locator-schemes.json`), forbids userinfo (`@`), `?`, `#`, and `\`, and any optional `/<path>` MUST have non-empty slash-separated segments forbidding empty `//`, `.`, `..`, and percent-encoded path traversal;
        - `nostr:<nip19>`: valid NIP-19 prefix (`nevent1`, `naddr1`, `note1`, `npub1`, `nprofile1`) with real BIP-173 Bech32 polymod checksum == `1`, strict TLV payload lengths & UTF-8 (`nprofile` 32B Type 0; `nevent` 32B Type 0/2 & 4B Type 3; `naddr` valid UTF-8 Type 0 + mandatory 32B Type 2 + 4B Type 3), AND every embedded NIP-19 TLV Type `1` (`relay`) hint URL MUST satisfy `RelayUri` (`wss://`) + public-host SSRF rules;
        - `magnet:?xt=urn:(btmh:1220<64-lower-hex>|btih:<40-hex-or-32-base32>)[&...]*`: requires at least one valid `xt` parameter, validates **every** `xt` and `xt.*` parameter against the exact `btmh`/`btih` grammar, and forbids `;`, `#` fragments, percent-encoded keys, and any `tr`, `ws`, `xs`, `as`, `x.pe`, or `mt` base parameter keys (including indexed `tr.0=`);
        - `seallink://<ns>/<name>[/<path>]`: requires at least two path segments (`<ns>/<name>` matching `NameStr`, e.g. `seallink://id/alice[/...]`, forbidding `@\?#:`, `%` percent-encoding, empty segments, `.`, and `..`);
        unrecognized non-forbidden future schemes MUST match strict RFC 3986 lowercase scheme `^[a-z][a-z0-9+.-]{1,15}$` (`WIRE_STRING` otherwise) and MUST NEVER be auto-fetched.
   3. **`WIRE_KEY` pass (schema-path-driven curve & key-encoding validation across the whole document):**
      - Validate EVERY typed key field at its schema-defined path (`bip340` x-only secp256k1, `p256`/`fido2-es256` compressed NIST P-256, `ed25519`/`ssh-ed25519`/`fido2-eddsa` strict non-small-order Ed25519, `x25519` canonical bit-255 == 0 & `u < 2^255 - 19` & non-low-order, compressed secp256k1 `ScriptPolicy`/`BranchKeySpec` keys) — even if unused in the current signature subset — strictly skipping user-keyed opaque maps (`Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`, `ArtifactIdentity.params`, `Invocation.arguments`, `Capability.where`, `Card.avatars`) and accumulating errors across the entire document without short-circuiting. Any invalid curve point or forbidden key refuses **`WIRE_KEY`**.
   4. **`WIRE_SIGNATURE` pass (embedded `ThresholdPolicy` / `DeviceThresholdPolicy` bounds & cryptographic signatures):**
      - Every embedded `ThresholdPolicy` and `DeviceThresholdPolicy` across the document MUST satisfy `1 <= m <= len(pks) <= 32` and strictly ascending `pks[]` (`WIRE_SIGNATURE`).
      - For any signed envelope (`signatures` or `guardian_approvals`), enforce strictly ascending `sigs[].pk` / `guardian_approvals[].slot`, verify `payload.rp_id == signatures.policy.rp_id` on `fido2-*` `auth-challenge`/`auth-upgrade`, and verify cryptographic self-consistency of every signature (including `SSHSIG`, `webauthn-fido2`, and every `guardian_approvals[i].signatures` against its embedded policy) and threshold `>= policy.m` (`SL-WIRE-013` -> `WIRE_SIGNATURE`). Because Step 9b.4 runs inside the wire pipeline before any domain checks, tampered `guardian_approvals` signatures ALWAYS refuse `WIRE_SIGNATURE` before `SL-ORIG-006` Pass 1 and before cached-receipt replay (`SPEC-06 §4 Step 5.6`).
   5. **`WIRE_CONSTRAINT` pass (Constraint Algebra & quota deduplication):**
      - Every `ConstraintPredicate` `in`/`not_in` operand array is strictly sorted ascending in UTF-16 code units (`arr[i] < arr[i+1]`), every `range` satisfies `int(min) <= int(max)`, and every operator used for a registered standard `action` is listed in `registry/actions.json` `allowed_where_predicates` (`WIRE_CONSTRAINT`).
      - No `Capability.quotas[]`, `seallink-grant/1` `delegate.pools[]`, or `seallink-session-open/1` `payload.quotas[]` contains duplicate `(kind, resource, unit, window)` tuples (`WIRE_CONSTRAINT`).
   6. **`CHAIN_SCRIPT_UNSUPPORTED` pass (`ScriptPolicy` semantic validation):**
      - Every `ScriptPolicy` / `OwnerScriptPolicy` / `BranchKeySpec` in the document MUST satisfy `1 <= m <= len(pks)`, strictly ascending `pks[]`, canonical pair ordering (`a < b`), pairwise distinct 32-byte x-coordinates across all keys within the same `ScriptPolicy`, and MUST NOT encode `either_of_2` with a `2-of-2` `BranchKeySpec` on branch `a` (canonical form is `arbiter_or_both`; `SPEC-02 §3.1` -> `CHAIN_SCRIPT_UNSUPPORTED`).
      - Inside `seallink-tier2-name-history/1`, `cursor_owner_policy`, `next_cursor.owner_policy`, and `final_owner_policy` MUST have `kind ∈ {"key", "multisig"}` (`kind == "branch"` refuses `CHAIN_SCRIPT_UNSUPPORTED`).
10. **Chain-independent `seallink-origin/1` structural invariants (`SPEC-04 §2.1(4), §3.2(1–3)`):**
    - For `seallink-origin/1`, verify that all named seal outpoints (`status_seal`, `binding_seal`, `recovery_seal`, `roster_seal`, and every `guardian_policy.slots[].vacant_utxo`) are pairwise distinct (`ORIGIN_UNVERIFIED`), that `disposer_pk` and `arbiter_pk` x-coordinates are pairwise disjoint (`ORIGIN_UNVERIFIED`), and that `name_recovery.recovery_seal.script_policy` (when `mode == "dual_party_delayed"`) compiles to the exact `both_of_2(disposer_pk, arbiter_pk)` policy (`CHAIN_SCRIPT_UNSUPPORTED`).

---

## 8. Security Considerations

- **No blind digest signing:** Signing services MUST parse the canonical object, validate `type`, display human-readable fields (for presence-gated keys), and compute the tagged digest internally — never sign an opaque caller-supplied 32-byte digest.
- **No signature malleability as replay:** `id = SHA256(payload_bytes)` excludes `signatures`, ensuring re-signing the same payload with fresh randomness or a different valid subset of an `m-of-n` `SignatureSet` never produces a new grant ID, contract ID, or invocation deduplication key.
- **No `null` ambiguity:** Banning `null` eliminates parser divergence between absent optional fields and `null`-valued fields.
- **Fail-closed extensions & modules:** Any unrecognized `type`, predicate operator, disabled optional module, or populated `extensions` field refuses unconditionally.
- **Policy binding:** Because `signatures.policy` sits outside `payload_bytes`, verifiers MUST always compare `signatures.policy` against an independently derived expected policy (`SL-WIRE-013` item 4).

---

## 9. References

- **Normative:** [RFC2119], [RFC8174], [RFC8259], [RFC8785], [RFC8032], [RFC8949], [BIP-340], [SEC1], [WEBAUTHN-L2], [SSHSIG], [RFC9580], [JSON-SCHEMA-2020-12].
- **Informative:** [RFC8448].
