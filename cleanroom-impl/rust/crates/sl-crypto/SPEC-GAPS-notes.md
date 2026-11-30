# sl-crypto: SPEC gaps and forced interpretations (v1.0.0-draft.16)

Each entry lists the spec citation, the exposing vector(s), the interpretation implemented
(code marked `// SPEC-GAP <id>`), and a minimal spec patch.

---

## SLCRYPTO-G1: is `DeviceSignatureEntry.pk` a typed key field for the Step 9b.3 `WIRE_KEY` pass?

- **Citation:** SPEC-01 §7 Step 9b.3: "Validate EVERY typed key field at its schema-defined path (`bip340` x-only secp256k1, `p256`/`fido2-es256` compressed NIST P-256, `ed25519`/`ssh-ed25519`/`fido2-eddsa` strict non-small-order Ed25519, …)". `schemas/common.schema.json`: `SignatureEntry.pk` is `$ref XOnlyPubkey64`, but `DeviceSignatureEntry.pk` is only `pattern: ^([0-9a-f]{64}|0[23][0-9a-f]{64})$`, with no alg-dependent key type.
- **Exposing vectors:** none directly. `negative_signaturesets/sigset-ed25519-small-order-pk` (`WIRE_KEY`) puts the bad key in both `policy.pks` and `sigs[].pk`, so either reading passes it.
- **Interpretation:** `policy.pks` is always validated under the effective algorithm (`WIRE_KEY`). For a `SignatureSet` (`Threshold` kind), `sigs[].pk` is also validated as `XOnlyPubkey64`, because it is schema-typed. For a `DeviceSignatureSet`, `sigs[].pk` is not key-validated on its own: it must be a member of the already-validated `policy.pks`, so an invalid key that is not a member is `WIRE_SIGNATURE` (rule 3), not `WIRE_KEY`.
- **Patch:** in SPEC-01 §7 Step 9b.3, add: "`DeviceSignatureEntry.pk` is validated under `policy.alg` (or: is not a typed key field; a non-member `pk` refuses `WIRE_SIGNATURE` at 9b.4)."

## SLCRYPTO-G2: exact grammar of the strict web `origin`

- **Citation:** SPEC-01 §4.1 FIDO2 rule 3: "a strict lowercase `https://<ascii-host>[:<port>]` web origin with NO path, NO query (`?`), NO fragment (`#`), NO backslash (`\`), NO userinfo (`@`), optional port strictly in `1..65535`, where `<ascii-host>` equals `rp_id` or ends with `"." + rp_id` (and for `rp_id == "localhost"`, `http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`)".
- **Exposing vectors:** `security-conformance.json` `d16-b02-fido2-clientdata-origin-{http,userinfo,path,query,backslash}-refuse` and `d16-b02-fido2-native-origin-{with,without}-allowlist-*` all pass under the choices below. No vector decides the edge cases.
- **Interpretation:**
  1. The scheme must be exactly lowercase `https://` (or `http://` only when `rp_id == "localhost"`).
  2. `<ascii-host>` must be a sequence of lowercase LDH labels, using the same label grammar as `RpIdStr`. Empty labels (`a..rp`, a trailing dot) and `%`-escapes are refused.
  3. The port must be canonical decimal with no leading zero (`:0443` is refused). An explicit default port (`:443`) is accepted.
  4. For `rp_id == "localhost"`, only the exact host `localhost` is accepted, with either scheme. `https://foo.localhost` is refused.
  5. `allowed_origins` is an exact string match, independent of `rp_id`.
  6. A trailing `/` counts as a path and is refused.
- **Patch:** give an ABNF: `origin = ("https://" / "http://" if rp_id=="localhost") host [":" port]`, `host = label *("." label)` (RpIdStr label grammar), `port = %x31-39 *4DIGIT` with value `<= 65535`. State whether subdomains of `localhost` are allowed.

## SLCRYPTO-G3: what "well-formed, bounded-depth CBOR map" admits (`ED = 1`)

- **Citation:** SPEC-01 §4.1 FIDO2 rule 2: "bytes `authenticator_data[37:]` MUST parse as exactly one well-formed, bounded-depth CBOR map ([RFC8949]) consuming all remaining bytes with zero trailing bytes".
- **Exposing vectors:** `d16-b02-fido2-ed1-valid-cbor-map-admit` (`a101f5`; its note says "exact canonical CBOR map"), `d16-b02-fido2-authdata-ed1-nonmap-cbor-refuse` (`8101`), `d16-b02-fido2-authdata-ed1-trailing-garbage-refuse` (`a101f5ff`).
- **Interpretation:** RFC 8949 well-formedness (Appendix C) of exactly one top-level item of major type 5, with no trailing bytes, plus:
  - Depth bound: 16 nested containers. Tags also count, to bound recursion. The number mirrors `SL-WIRE-001`.
  - Indefinite-length maps, arrays and strings are accepted when properly terminated.
  - Text strings must be valid UTF-8.
  - Reserved additional-info values 28–30, stray breaks, and two-byte simple values below 32 are refused.
  - Duplicate map keys, non-shortest integer or length encodings, non-sorted keys, tags, floats and simple values are accepted. No CTAP2-canonical requirement is applied, despite the word "canonical" in the vector note.
- **Patch:** "… one RFC 8949 well-formed map of nesting depth `<= 16` (tags count). Indefinite lengths {are|are not} permitted. Text strings MUST be valid UTF-8. Duplicate keys {MUST refuse | are ignored}. CTAP2 canonical encoding {is | is not} required."

## SLCRYPTO-G4: strict I-JSON `clientDataJSON` details

- **Citation:** SPEC-01 §4.1 FIDO2 rule 3: "`client_data_json` MUST be valid UTF-8 with NO BOM, parsed by a strict RFC 8259 / I-JSON parser that rejects duplicate member names at any depth, `NaN`, `Infinity`, `-Infinity`, and non-object roots"; "`clientData.crossOrigin` MUST NOT be `true` (if present, MUST be `false`)".
- **Exposing vectors:** `d16-b02-fido2-clientdata-{dup-key,utf8-bom,crossorigin-true,toporigin-present}-refuse`. Several ADMIT vectors use RFC 8259 whitespace (`{"challenge": "…", …}`).
- **Interpretation:**
  - RFC 8259 insignificant whitespace is accepted.
  - Duplicate names are compared after escape decoding, so `"type"` duplicates `"type"`.
  - Unpaired surrogate escapes and Unicode noncharacters are refused (RFC 7493 §2.1). Unescaped control characters are refused (RFC 8259).
  - Container depth is bounded at 16. No bound is specified; the number mirrors `SL-WIRE-001`.
  - `type`, `challenge` and `origin` must be JSON strings. A present `crossOrigin` that is not the literal `false` (e.g. the string `"false"`) is refused. A present `topOrigin` of any value is refused.
  - Unknown extra members (e.g. `tokenBinding`) are accepted.
- **Patch:** list these explicitly. Add "a depth bound of 16" and "`crossOrigin`, if present, MUST be the JSON boolean `false`".

## SLCRYPTO-G5: flag bits and presence inputs not covered by rule 2

- **Citation:** SPEC-01 §4.1 FIDO2 rule 2: "`authenticator_data[32] & 0x01 == 0x01` MUST ALWAYS hold"; "when required presence is `"uv"`, `authenticator_data[32] & 0x04 == 0x04` MUST hold"; BE/BS: "Verifiers … MAY additionally enforce policy `BS == 0`".
- **Exposing vectors:** `d16-b02-fido2-authdata-at1-refuse` (`0x45`), and `d15-hw-*-fido2-uv-unmet-refuse` / `d15-hw-statement-fido2-up-unmet-refuse`, where the required presence comes from the enrolled entry.
- **Interpretation:**
  - The RFU bits `0x02` and `0x20` are ignored.
  - `BS = 1` with `BE = 0` is not refused.
  - `BS == 0` is an opt-in (`Fido2Policy::require_bs_zero`).
  - `signCount` is not checked; it is returned in `AssertionInfo` for callers that track monotonicity.
  - When no authoritative presence is known (the pure wire pass), only `UP` is required. `UV` is required iff the caller passes `Presence::Uv`.
- **Patch:** "RFU flag bits are ignored. `BS` without `BE` {is ignored | refuses}. When no authoritative presence is available (Step 9b.4 self-consistency pass), only `UP` is checked."

## SLCRYPTO-G6: the "12 RFC 7748 low-order u-coordinates"

- **Citation:** SPEC-01 §4.1 table (`x25519`): "MUST NOT equal any of the 12 [RFC7748] low-order u-coordinates (`WIRE_KEY`)". RFC 7748 itself enumerates no such list.
- **Exposing vectors:** `artifact_and_log_primitives.x25519_low_order_rejects`. It has 9 entries. Two of them (`00…80` = 2^255 and `ff…ff`) are not low-order and are refused only by the bit-255 rule.
- **Interpretation:** the 12 values are every 256-bit little-endian integer congruent mod `p = 2^255-19` to `0`, `1`, `p-1`, or one of the two order-8 u-coordinates (`e0eb7a7c…b800`, `5f9c95bc…1157`). These are `keys::X25519_LOW_ORDER`. After the canonical checks (`bit 255 == 0`, `u < p`), only 5 of them remain reachable.
- **Patch:** list the 12 hex encodings verbatim in SPEC-01 §4.1 (or say "u ∈ {0, 1, p−1, u8a, u8b} after canonical checks").

## SLCRYPTO-G7: duplicate `policy.pks`: `WIRE_MEMBER` or `WIRE_SIGNATURE`?

- **Citation:** SPEC-01 §4.2 rule 1: "`policy.pks` MUST be strictly sorted in ascending lexicographical hex order with no duplicates … (`WIRE_SIGNATURE` / `WIRE_MEMBER` otherwise)". §7 Step 9b.4: "strictly ascending `pks[]` (`WIRE_SIGNATURE`)". The schemas `ThresholdPolicy.pks` / `DeviceThresholdPolicy.pks` carry `uniqueItems: true` (a Step 8 `WIRE_MEMBER` condition).
- **Exposing vectors:** `negative_signaturesets/sigset-duplicate-pk` duplicates `sigs[].pk`, which is not `uniqueItems`, and expects `WIRE_SIGNATURE`. No vector covers duplicates in `policy.pks`.
- **Interpretation:** duplicate `policy.pks` give `WIRE_MEMBER` (Step 8 runs first). Unsorted unique `pks` give `WIRE_SIGNATURE`. Duplicate or unsorted `sigs[].pk` give `WIRE_SIGNATURE`.
- **Patch:** in rule 1, split the codes: "duplicate `policy.pks` → `WIRE_MEMBER` (schema `uniqueItems`); unsorted `pks`, or unsorted/duplicate `sigs[].pk` → `WIRE_SIGNATURE`."

## SLCRYPTO-G8: invalid `rp_id` syntax: `WIRE_MEMBER` (schema) or `WIRE_SIGNATURE` (FIDO2 rule 1)?

- **Citation:** SPEC-01 §4.1: "When `"webauthn-fido2"` IS enabled, EVERY FIDO2 signature entry MUST satisfy ALL of the following rules (`WIRE_SIGNATURE` on any failure): 1. `rp_id` strict syntax …". Yet `DeviceThresholdPolicy.rp_id` is `$ref RpIdStr`, which fails at Step 8 → `WIRE_MEMBER`, and Step 8 precedes Step 9a/9b.
- **Exposing vectors:** none.
- **Interpretation:** in a `SignatureSet` (`check_policy_shape`), a bad `rp_id` gives `WIRE_MEMBER` (Step 8 precedence). The standalone assertion verifier (`fido2::verify_assertion`, used when `rp_id` comes from authoritative state rather than a schema-validated wire field) returns `WIRE_SIGNATURE` per rule 1.
- **Patch:** in rule 1, add: "(unreachable for schema-validated wire policies, which already refuse `WIRE_MEMBER` at Step 8; applies to `rp_id` derived from authoritative state)".
