# SPEC-GAPS notes: `internal/slcrypto` (clean-room Go, SealLink v1.0.0-draft.16)

These are the places where the spec, registry, or schemas leave per-signature crypto or key-validity behaviour open, and where I had to make a choice to pass the vectors or to decide adversarial edge cases. Every choice is implemented as stated and covered by tests in `slcrypto_test.go` and `fido2_test.go`. Severities are guesses.

Sources read: `spec/SPEC-01-wire-and-crypto.md`, `spec/SPEC-02-ledger-and-names.md`, `profiles/PROFILE-artifact-v1.md`, `registry/crypto-algorithms.json`, `schemas/common.schema.json`, `vectors/wire-jcs-and-hashes.json`, `vectors/security-conformance.json` (`webauthn-fido2` cases), and `vectors/RUNNERS.md`.

---

## G-CBOR: the ED=1 extension CBOR has no fixed strictness level or depth bound (MEDIUM)

- **Citation:** SPEC-01 §4.1, webauthn-fido2 rule 2, "Extension Data (`ED`)" (line 81): "bytes `authenticator_data[37:]` MUST parse as exactly one well-formed, bounded-depth CBOR map ([RFC8949]) consuming all remaining bytes". The registry entries for `fido2-es256` and `fido2-eddsa` say only "strict ED=1 CBOR".
- **Exposing vectors:** `security-conformance.json` `d16-b02-fido2-ed1-valid-cbor-map-admit` (`a101f5`), `d16-b02-fido2-authdata-ed1-nonmap-cbor-refuse` (`8101`), and `d16-b02-fido2-authdata-ed1-trailing-garbage-refuse` (`a101f5ff`). Only these trivial shapes are pinned.
- **What is open:**
  1. The depth bound is never stated.
  2. "Well-formed" in RFC 8949 (Appendix C) still admits several things that implementations commonly reject: indefinite-length maps, arrays, and strings; **duplicate map keys** (RFC 8949 §5.6 calls these invalid, but they are still well-formed); non-preferred integer and length encodings (`18 01`); invalid UTF-8 inside text strings; unknown tags; and the empty map `a0`.
  3. A Python verifier using a decoder library that rejects duplicates or indefinite lengths gives a different verdict from a hand-rolled well-formedness checker.
- **What I chose:** literal RFC 8949 Appendix C well-formedness.
  - Top-level major type 5, definite or indefinite length, consuming every byte.
  - Depth bound 16. The top-level map is depth 1, and every nested array, map, or tag adds 1.
  - Rejected: reserved additional-information values 28..30; `ai=31` on major types 0, 1, and 6; a stray `0xff` break; an indefinite map with an odd number of items; wrong-type or nested-indefinite string chunks; and two-byte simple values below 32.
  - Not rejected: duplicates, non-preferred encodings, invalid UTF-8 in text strings, tags, NaN, and `a0`.
- **Minimal patch (SPEC-01 line 81):** replace "well-formed, bounded-depth CBOR map ([RFC8949])" with:
  > "…MUST parse as exactly one CBOR map that is well-formed per RFC 8949 Appendix C, with container nesting depth ≤ 16 (top-level map = 1; each nested array/map/tag +1). Duplicate keys, indefinite-length items, and non-preferred encodings MUST be rejected (CTAP2 canonical CBOR, RFC 8949 §4.2.1)."

  Or state explicitly that only well-formedness is checked. Then add vectors for `bf01f5ff`, `a20101 0102`, `a1180101`, and a depth-17 nest.

## G-IJSON-1: no ADMIT vector pins clientDataJSON whitespace or unknown members (MEDIUM)

- **Citation:** SPEC-01 §4.1 rule 3 (line 83 onward): "parsed by a strict RFC 8259 / I-JSON parser that rejects duplicate member names at any depth, `NaN`, `Infinity`, `-Infinity`, and non-object roots".
- **Exposing vectors:**
  - `d16-b02-fido2-clientdata-crossorigin-true-refuse`, `-toporigin-present-refuse`, `-origin-http-refuse`, `-origin-userinfo-refuse`, `-origin-path-refuse`, `-origin-query-refuse`, and `-origin-backslash-refuse` all use `", "` and `": "` whitespace, but every one of them is a **refusal**. A parser that rejects whitespace passes all of them, for the wrong reason.
  - No vector carries an unknown member. Chrome emits `"other_keys_can_be_added_here"`, and `tokenBinding` exists too.
  - SealLink objects use closed schemas everywhere else, so a reasonable implementer could reject unknown clientData members, or apply the SL-WIRE-002 no-whitespace rule. Real browser assertions would then fail at random.
- **What I chose:**
  - RFC 8259 whitespace is accepted between tokens and before or after the root.
  - Unknown members are ignored, as WebAuthn L2 §5.8.1 requires.
  - Member order is free. The ADMIT vector `d16-b02-fido2-ed1-valid-cbor-map-admit` already uses sorted keys.
  - SealLink JCS rules are **not** applied to clientDataJSON.
- **Minimal patch (rule 3, first bullet):** add
  > "clientDataJSON is not a SealLink canonical document: SL-WIRE-002..007 do not apply; RFC 8259 insignificant whitespace and member order are free; members other than `type`, `challenge`, `origin`, `crossOrigin`, `topOrigin` MUST be ignored."

  Add one ADMIT vector with whitespace and an extra member.

## G-IJSON-2: I-JSON details left open (LOW)

- **Citation:** SPEC-01 §4.1 rule 3 (lines 83–87).
- **Exposing vectors:** none. Only `d16-b02-fido2-clientdata-dup-key-refuse` and `-utf8-bom-refuse` exist.
- **What is open:**
  1. Nesting-depth bound.
  2. RFC 7493 §2.1 says messages "MUST NOT include" surrogates or noncharacters. It is unclear whether a "strict I-JSON parser" must reject escaped unpaired surrogates (`\ud800`) and noncharacters (U+FFFE, U+FDD0..U+FDEF).
  3. Numbers with fractions or exponents, and the double-precision magnitude rule (I-JSON §2.2 SHOULD).
  4. `null` values.
  5. Type rules: is `"crossOrigin":"false"` or `"crossOrigin":null` "present and not false"? Is `"topOrigin":null` "present"?
- **What I chose:**
  - Depth bound 16, mirroring SL-WIRE-001.
  - Reject escaped unpaired surrogates, and noncharacters whether raw or escaped. Reject raw control characters below U+0020.
  - Accept the full RFC 8259 number grammar without converting it. No member that SealLink reads is numeric.
  - Accept `null` as a value.
  - `crossOrigin` must be absent or exactly JSON `false`. Anything else, including `null` and `"false"`, refuses.
  - `topOrigin` with any value, including `null`, refuses.
  - `type`, `challenge`, and `origin` must be JSON strings. Names and values are compared after escape decoding.
- **Minimal patch:** add one sentence to rule 3 listing these five decisions.

## G-ORIGIN: the `<ascii-host>` and `<port>` grammar is not specified (MEDIUM)

- **Citation:** SPEC-01 §4.1 rule 3, "Strict `origin` validation" (line 88): "a strict lowercase `https://<ascii-host>[:<port>]` web origin … optional port strictly in `1..65535`, where `<ascii-host>` equals `rp_id` or ends with `"." + rp_id` (and for `rp_id == "localhost"`, `http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`)".
- **Exposing vectors:** `d16-b02-fido2-clientdata-origin-{http,userinfo,path,query,backslash}-refuse`, `d16-bnd-rpid-service-port-65535-admit`, and the `d16-b02-fido2-native-origin-*` pair.
- **What is open:**
  1. `https://.example.org` literally "ends with `.example.org`", which leaves an empty label.
  2. Trailing-dot hosts (`https://sso.example.org.`), `_`, `%`-escapes, and IDN.
  3. Whether ports may have leading zeros (`:0443`, `:00001`) or be empty (`https://x:`).
  4. Whether the explicit default port `:443` is allowed. Browsers never serialize it.
  5. For `rp_id == "localhost"`, whether `https://a.localhost` passes under the general clause, and whether `http://a.localhost` is allowed.
- **What I chose:**
  - Any prefix in front of `"." + rp_id` must be one or more lowercase LDH labels, using the `RpIdStr` per-label grammar: no empty labels and no trailing dot. The total host length must be ≤ 253.
  - The port must be canonical decimal: no sign, no leading zero, 1–5 digits, value 1..65535. An explicit `:443` is accepted, because the rule only requires 1..65535.
  - For `rp_id == "localhost"` the host must be exactly `localhost`, with the scheme `http` or `https`. This is the stricter, exhaustive reading.
  - Native allowlist entries are compared by exact string match, and an empty origin always refuses, even if `""` is in the allowlist.
- **Minimal patch:** add an ABNF:
  ```
  web-origin = scheme "://" host [ ":" port ]
  scheme     = "https" / "http"      ; "http" only when rp_id == "localhost"
  host       = rp_id / 1*(label ".") rp_id      ; total <= 253, no trailing dot
  label      = [a-z0-9] [ *61([a-z0-9-]) [a-z0-9] ]
  port       = %x31-39 *4DIGIT       ; value 1..65535
  ; rp_id == "localhost"  =>  host MUST equal "localhost"
  ```

## G-ED-MIXED: mixed-order Ed25519 keys are valid, but no vector pins them (MEDIUM)

- **Citation:** SPEC-01 §4.1 `ed25519` row (line 63). Keys are only required to be "NOT one of the 8 small-order points". Signatures use the "strict equation `[S]B == R + [k]A`". The same applies to `ssh-ed25519` and `fido2-eddsa`.
- **Exposing vectors:** none. `artifact_and_log_primitives.ed25519_mixed_order_R_reject` covers a mixed-order **R** only, with a prime-order A.
- **Issue:**
  - A key `A = [a]B + T`, with T of order 8, passes WIRE_KEY.
  - With the exact cofactorless equation, honest signatures from that key verify only when `[k]T = 0`, which happens for about 1/8 of messages.
  - A common optimisation computes `[S]B + [(L−k) mod L]A`, negating the scalar instead of the point. That differs from the spec equation by `[L]A = [5]T ≠ 0`.
  - So an attacker-crafted key can split verifiers on a signature, which conflicts with SealLink's identical-verdict goal.
  - My own first draft had exactly this bug. `TestEd25519MixedOrderKeyExactEquation` now pins it.
- **What I chose:** follow the text. Mixed-order A is accepted as a key. The verifier evaluates `[S]B == R + [k]A` exactly, negating the point A and never the scalar.
- **Minimal patch (preferred):** in the `ed25519` row and in the WIRE_KEY pass, add:
  > "…and MUST lie in the prime-order subgroup (`[L]A == identity`), rejecting mixed-order points."

  Alternatively, add a vector with a mixed-order A carrying one accepting (`k ≡ 0 mod 8`) and one rejecting signature.

## G-RPID-IP: the `RpIdStr` regex is looser than the "RFC-1035 DNS name" prose (LOW)

- **Citation:** SPEC-01 §4.1 rule 1 (line 74) says "strict lowercase RFC-1035 multi-label DNS name". `schemas/common.schema.json` `RpIdStr` (line 81) has the pattern `^(localhost|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$`.
- **Exposing vectors:** `d16-b02-rpid-bare-tld-refuse` covers the bare TLD only.
- **Issue:**
  - The regex accepts all-numeric labels, so IPv4 literals such as `127.0.0.1` and numeric TLDs such as `example.123` pass.
  - The RFC 1035 preferred name syntax requires labels to start with a letter.
  - WebAuthn requires the RP ID to be a valid domain, so browsers refuse IP RP IDs.
  - A prose-following implementation and a schema-following one will disagree.
- **What I chose:** the schema regex verbatim. It is the machine-checkable source, and Step 8 applies it anyway.
- **Minimal patch:** make the last label start with a letter:
  `^(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$`

## G-X25519-LIST: "the 12 [RFC7748] low-order u-coordinates" are not in RFC 7748 (LOW)

- **Citation:** SPEC-01 §4.1 `x25519` row (line 68). The registry `x25519` entry says "rejecting all 12 RFC 7748 low-order u-coordinates".
- **Exposing vector:** `artifact_and_log_primitives.x25519_low_order_rejects`. It has 9 entries: 7 of the commonly cited 12, plus `2^255` and `2^256−1`.
- **Issue:**
  - RFC 7748 does not enumerate any low-order points. It only suggests the all-zero output check (§6.1).
  - The well-known 12-entry list comes from D. J. Bernstein's "Which public keys are 'invalid'?" page (cr.yp.to/ecdh.html): `0, 1, c1, c2, p−1, p, p+1, p+c1, p+c2, 2p−1, 2p, 2p+1`.
  - Only 5 of those are canonical. The other 7 are already rejected by the bit-255 and `u < p` checks.
  - An implementer looking in RFC 7748 for "the 12" finds nothing.
- **What I chose:** the canonicality checks, then a check against all 12 values, so the effective set is the 5 canonical values `{0, 1, c1, c2, p−1}`. A test cross-checks each of them with `x/crypto/curve25519` (all-zero output).
- **Minimal patch:** list the 5 canonical values in little-endian hex:
  - `00…00`
  - `01 00…00`
  - `e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800`
  - `5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157`
  - `ecff…ff7f`

  Cite cr.yp.to instead of RFC 7748, and note that the other 7 are excluded by canonicality.

## G-FIDO2-FLAGS: RFU flag bits and BE/BS consistency are unspecified (LOW)

- **Citation:** SPEC-01 §4.1 rule 2 (lines 76–82). Only UP, UV, AT, and ED are constrained, and `BS == 0` is an optional verifier policy.
- **Exposing vectors:** none.
- **Issue:** the rule is silent on the RFU bits `0x02` and `0x20`, and on the inconsistent state BE=0 with BS=1, which WebAuthn L3 §6.1.3 calls invalid. A strict implementation might reject these.
- **What I chose:** ignore RFU, BE, BS, and signCount by default.
- **Minimal patch:** add to rule 2:
  > "Flag bits other than UP/UV/AT/ED (RFU `0x02`, `0x20`; BE `0x08`; BS `0x10`) and `signCount` MUST NOT affect the verdict unless an explicit verifier policy (e.g. `BS == 0`) is configured."

## G-ECDSA-HIGHS: Tier-1 "strict DER" does not say whether high-S is allowed (LOW)

- **Citation:**
  - SPEC-02 §3.3 item 2 (line 137) and §5.1 SL-LDGR-009 (line 186): "valid strict (BIP-66) ASN.1 DER ending with `SIGHASH_ALL`".
  - PROFILE-artifact-v1 §3 check 7 (line 62): "Tier-2 verifiers MUST NOT reject consensus-valid high-S".
- **Exposing vectors:** none in my scope.
- **Issue:**
  - BIP-66 constrains the encoding only. LOW_S (BIP-146) is relay policy, not nc28.0 consensus.
  - SPEC-02 never says whether Tier-1 accepts high-S. Reading "strict" as LOW_S would refuse `CHAIN_TX_CONSTRUCTION` or the writer check on mined, consensus-valid transactions, which is a Tier-1/Tier-2 split.
- **What I chose:**
  - `ParseStrictDER` checks BIP-66 encoding only, without the trailing hash-type byte, so DER is 8..72 bytes.
  - `VerifyECDSASecp256k1(..., allowHighS)` leaves the decision to the caller. I recommend passing `true` everywhere, to match consensus.
- **Minimal patch (SPEC-02 §3.3 item 2 and §5.1):** add
  > "(BIP-66 encoding only; high-S `s > n/2` is accepted, matching nc28.0 consensus and PROFILE-artifact-v1 §3)".

---

### Non-gaps (decided by the text; recorded for reviewers)

- The ES256 message representative is `SHA256(authData || SHA256(cdj))`, used directly as `e`. EdDSA signs `authData || SHA256(cdj)` without pre-hashing.
- `challenge` is compared byte-exactly with `base64url_nopad(digest)` as a string. Padded and standard-alphabet encodings refuse.
- An explicit `"alg":"bip340"` is a WIRE_MEMBER concern of the SignatureSet layer. `VerifyByAlg` accepts `""` and `"bip340"` alike, and refuses `fido2-*` (use `VerifyFido2`).
- Ed25519 R uses the same strict decode as A (canonical, not small order). A mixed-order R passes decoding, but the cofactorless equation always rejects it (vector `ed25519_mixed_order_R_reject`).
