<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice H (`H-wire-crypto-registry`, clean-room): SealLink `v1.0.0-draft.23` @ `945e99c`

**Summary:** 6 findings: 0 BLOCKER, 0 HIGH, 3 MEDIUM and 3 LOW. There are also 20 verified-clean checks. I did not read `tools/*.py` or any other implementation code.

- **Prior H-3 (signature math) is fixed.** Each of the six algorithms now has at least one signature that is well-formed but cryptographically invalid.
  - For `p256`, `ssh-ed25519`, `fido2-es256` and `fido2-eddsa` these are the five new `negative_signaturesets` entries. Each one passes every encoding and WebAuthn rule and fails only the signature equation.
  - Under a verifier that skips the equation, each of these flips from `REFUSE/WIRE_SIGNATURE` to `PASS` in a full SPEC-01 §7 pipeline.
  - `ed25519` still has such negatives only at the primitive level.
- **Prior H-4 is fixed for the seven rules it named.** This includes the challenge binding: in `clientdata-wrong-challenge-refuse` everything is valid, including the signature, except the challenge.
- **Eight other `webauthn-fido2` rules still have no vector that tells a conforming verifier from one that skips the rule (H-02).** Two of these rules were added by D23-FIX-07e itself.
- **New: one canonical row needs a rule that is not written anywhere (H-01).** `d19-mc1-wire-sigset-offcurve-sig-entry-pk` expects `WIRE_KEY`, which requires treating `DeviceSignatureEntry.pk` as a typed key. The literal Step 9b.3 text gives `WIRE_SIGNATURE`.
- **New: Step 9b.2 SSRF rules with no vector (H-03).** Unvectored branches include hex and shorthand IPv4 forms (which the draft.23 text names), non-public DNS suffixes, 10 of the 12 forbidden schemes, uppercase hosts and hosts over 253 characters.
- **Lower-severity items:**
  - The RUNNERS §5.1 rewrite describes vectors that do not exist. This is the peer-reported `*_bad_sig` item, which I confirm (H-04).
  - Draft.22 L-12 is not fixed (H-05).
  - The D23-FIX-07e traceability tags are wrong (H-06).

To re-run everything, from the repo root: `bash audit-artifacts/draft23-cold-pre-rc1/work/H-wire-crypto-registry/run_all_H.sh`. It ran in 6 min 12 s, one Python process at a time, and writes its logs to `logs/`.

## 1. Scope & method

**Scope:**
- SPEC-01 in full, and SPEC-00 §4–§5.1.
- CONFORMANCE §1.1, §2, §4 and §4.1.
- RUNNERS §2–§2.1, §3.3, §4.1, §5.1 and §5.3.
- All 10 `registry/*.json` files.
- `schemas/common.schema.json`, plus the schema parts it depends on here:
  - the DeviceSignatureSet users in `invocation.schema.json`;
  - `card.schema.json` AvatarRef;
  - `independent-verification.schema.json`.
- Vectors:
  - all of `wire-jcs-and-hashes.json` and `constraints-and-schemas.json`;
  - the 13 `wire_raw` cases of `refusal-coverage-matrix.json`;
  - in `security-conformance.json`: the 91 `webauthn-fido2` cases, 6 other cases that carry FIDO2 constructs, and all 175 `raw_wire` cases.

**Method (clean-room):**
- **Code base.** I started from the libraries of the draft.22 slice H (`hlib`, `hcrypto`, `hwire`) and wrote three new modules from the corpus only:
  - `sigcheck.py`: a per-algorithm classifier that sorts each signature failure into key, encoding, WebAuthn rule, or equation only. Each rule can be switched off on its own.
  - `locator.py`: Step 9b.2, written from SPEC-01:231–238 and `registry/locator-schemes.json`.
  - `hsign.py`: BIP-340 and Ed25519 signing, used to build counterexamples.
- **Crypto self-test.** Before using the crypto as an oracle I checked it against known answers:
  - BIP-340 vector 0 (sign and verify);
  - RFC 8032 TEST 1 and TEST 2;
  - RFC 6979 §A.2.5 P-256 (r, s);
  - an SSHSIG round trip with stock `ssh-keygen`.
- **What "discriminates" means here.** A vector discriminates a rule if two things hold:
  - my full verifier reproduces the vector's expected outcome;
  - a copy of the verifier with only that rule removed does not.

  For security cases I count an entry only when that entry decides the case's outcome. That means the case expects `REFUSE/WIRE_SIGNATURE`, or it expects a non-REFUSE verdict and the rule is an "admit" path.
- **Canonical NDJSON** was used for diagnosis only: rows 2066, 3143–3183 and 3226–3243.

## 2. Verified clean

All scripts are in `audit-artifacts/draft23-cold-pre-rc1/work/H-wire-crypto-registry/` and are run with `…/venv312/bin/python -P -s <script>`.

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Crypto oracle known-answer tests | `hcrypto_selftest.py` | 27/27 pass |
| V2 | Re-derive `wire-jcs-and-hashes` and `constraints-and-schemas` from the text | `run_wire_vectors.py`, `run_wire_primitives_extra.py` | 202 + 25 rows, 0 mismatches with the vectors. 0 verdict/code differences against canonical NDJSON on 225 of the 233 rows. The 8 rows not derived belong to other slices: salted-set ×5, smt256 ×2, auxpow-parent ×1. |
| V3 | SPEC-01 §7 Steps 1–10, including a full Step 9b.2 | `run_raw_wire_cases.py` | 187/188 `raw_wire` + `wire_raw` rows reproduce (see note below the table). The single mismatch is H-01. |
| V4 | Task 1: signature inventory | `sig_inventory.py` | 6,823 entries in signed objects plus 38 standalone primitives. Every positive verifies. The per-algorithm table is below. |
| V5 | New negatives test exactly one rule each | `verify_isolated_negatives.py` | 14/14 test one rule only (see note below the table). |
| V6 | Task 2: FIDO2 rule matrix | `fido2_must_matrix.py` | 45 rules; 32 have at least one discriminating vector. 0 classifier/vector mismatches on the 30 primitives and the 8 full-pipeline envelopes. The rest is H-02. |
| V7 | 90 refusal codes | `check_refusal_codes.py` | 90 registered and unique; 90/90 cited in the 41 files; 90/90 appear in vectors; 0 unregistered codes in vectors |
| V8 | Step → code mapping and fixed Step-9b order | `check_wire_order.py` | `WIRE_INTEGER → WIRE_STRING → WIRE_KEY → WIRE_SIGNATURE → WIRE_CONSTRAINT → CHAIN_SCRIPT_UNSUPPORTED` is identical in SPEC-01 §7, CONFORMANCE §2 item 1 and RUNNERS §3.3. Every one of the 16 codes the wire vectors expect can be produced by some SPEC-01 §7 step. |
| V9 | Ed25519 identity-key code (prior M-3) | `run_wire_vectors.py` | Both canonical rows reproduce under RUNNERS:278: `negative_signaturesets#sigset-ed25519-small-order-pk` gives `WIRE_KEY`, and `ed25519_speccheck#ed25519-small-order-identity-pk` gives `WIRE_SIGNATURE`. |
| V10 | Registries vs schemas vs SPEC lists | `check_registries.py` | 123 checks hold, including:<br>• `crypto-algorithms` `mti_v1` = exactly the 10 ids of SPEC-00 §5.1(6), plus 2 `optional_module` and 5 reserved;<br>• the 12 forbidden schemes = SPEC-01:232;<br>• 23 CIDRs ⊆ the 38 registered;<br>• `0x0c` is 78 B and `0x13` is 82 B. |
| V11 | 39 object types | `check_object_types.py` | 39/39 consistent |
| V12 | Text invariants | `check_wire_text_invariants.py` | 4 allow-LF paths; the Step 9a and 9b.3 opaque-map lists are equal; the domain-separation tags are disjoint |
| V13 | Versions, `$id`, `$ref` | `check_versions_ids_refs.py` | 41/41 labels; 17/17 `$id`; 2,048/2,048 `$ref` resolve offline |
| V14 | Type → byte-cap citations | `check_cap_citations.py` | 61/61 |
| V15 | Regex dialect claim | `check_regex_engines.py` (Python / Go RE2 / node) | 0 compile failures, 0 non-LF divergences; this includes the new `public_dns_hostname_pattern` |
| V16 | D23 public-host rule vs positive vectors | `check_public_host_vectors.py` | 2,904 URIs (82 distinct). No non-REFUSE vector has a LocatorUri, HttpsUri or RelayUri host that the new rule refuses. The 3 flagged hosts are auth-challenge `service_id` values, which SPEC-03 §5 governs instead. |
| V17 | FIDO2 session-open capacity (prior L-10) | `poc_fido2_session_open_bound.py` | Not confirmed (prior defect gone): on a 680 B payload, 25 minimal signers, 23 Chrome signers and 17 Chrome signers with the extra member fit, as the text now says |
| V18 | RFC 9162 rule (v) (prior H-1) | `run_wire_vectors.py` | SPEC-05:195 now matches RFC 9162. 16/16 vectors derive; the old inverted wording would refuse 4 of them. |
| V19 | Attestation contract (prior M-1 / L-11) | `check_attestation_framing.py` | • The worked mini-golden reproduces.<br>• The OpenSSH golden gives `Good` with `ssh-keygen` and fails after a 1-byte change.<br>• Schema: `language` enum `{go, rust}` with `contains` for both, and an ASCII `PrincipalStr`.<br>• `py_total` is gone.<br>• My computed `normative_tree_sha256` 67e4bef9… and `vectors_tree_sha256` 602c1d5c… equal the lead's values. |
| V20 | SL rule ids | inline count | 123 distinct `SL-*` ids in spec and profiles, matching the CHANGELOG. All 108 ids tagged in security vectors are defined. |

**Notes on V3.** The 187 matching rows include:
- all 42 `WIRE_STRING` locator vectors, including the 3 new `d23-fix07e` ones;
- 15 `WIRE_KEY`, 9 `WIRE_INTEGER` and 6 `CHAIN_SCRIPT_UNSUPPORTED` rows;
- 4 `ACTION_UNSUPPORTED` rows (Steps 7b and 9a);
- 32 ADMIT rows.

**Notes on V5.** The 14 vectors are:
- 7 FIDO2 wire checks: the wrong challenge (`910p…` versus b64url(digest) `pbbs…`), rpIdHash, type, non-finite number, noncharacter, bignum and indefinite length. In each case the signature over `authData||SHA256(cdj)` is valid.
- 6 signature sets that fail only the equation. `sigset-ssh-ed25519-wrong-namespace` is a genuine SSHSIG by the same key over the same digest under the namespace `"wrong-ns"`.
- `ed25519-wrong-msg`.

**Task 1 — per-algorithm table** (`sig_inventory.py`). "Distinct" counts unique signature entries; "uses" counts every occurrence across all suites.

| Algorithm | Positives that verify (distinct / uses) | Equation-only negatives | Negative that flips to PASS when only the equation is skipped (full pipeline) | Encoding / key / rule negatives |
|---|---|---|---|---|
| `bip340` | 3,277 / 6,661 | 19 distinct entries in 20 cases; 12 of the cases expect `WIRE_SIGNATURE` | `negative_signaturesets#sigset-tampered-sig` (wire-jcs:2632) | 2 invalid x-only keys |
| `p256` | 20 / 42 | 2 | `sigset-p256-tampered-sig` (:3236) | 2 high-S |
| `ed25519` | 10 / 13 in signed objects, plus 1 primitive | **0 in signed objects**; 2 primitives: `ed25519_speccheck#ed25519-wrong-msg` (:1187) and `ed25519_mixed_order_R_reject` (:84) | primitive level only | In signed objects: 1 small-order key (`WIRE_KEY`) and 1 R that does not decode (`sigset-ed25519-tampered-sig`, :2949). As primitives: 4. |
| `ssh-ed25519` | 7 / 10, plus `sshsig_real_keygen` (verified with `ssh-keygen`) | 2 | `sigset-ssh-ed25519-tampered-sig` (:3272) and `-wrong-namespace` (:3308) | 0 |
| `fido2-es256` | 47 / 84 | 1 | `sigset-fido2-es256-tampered-sig` (:3344) | 24 WebAuthn-rule failures |
| `fido2-eddsa` | 11 / 13, plus 6 primitive admits | 1 | `sigset-fido2-eddsa-tampered-sig` (:3384) | 1 UP failure, plus 24 `fido2_wire_checks` rule negatives |

**Task 2 — FIDO2 rules that have a discriminating vector** (`fido2_must_matrix.py`). New in draft.23 means the vector was added in draft.23. Lines refer to wire-jcs unless marked "security".
- **Flags:**
  - UP=1: `d15-hw-statement-fido2-up-unmet-refuse` (security:1212).
  - AT=0: `d16-b02-fido2-authdata-at1-refuse`.
  - UV when presence is `uv`: 7 security cases (the four `d15-hw-*-uv-unmet`, `d16-mut-statement-…-uv-missing`, `d17-mut-owner-cmd-…-uv-missing`, `d19-mc6-named-rcpt-…-uv-missing`).
- **Extension data (ED):**
  - ED=0 means exactly 37 B: `d16-b02-…-ed0-trailing`.
  - ED=1 requires a single CBOR map with no trailing bytes: `…-ed1-nonmap-cbor` and `…-ed1-trailing-garbage`.
  - Depth ≤ 16, counting tags: `cbor-depth-17` and `cbor-tag-plus-container-depth-17`, plus 2 `d17-h12` cases.
- **Deterministic CBOR:**
  - No indefinite lengths: :1248, :1260, :1272.
  - Shortest-form arguments: `cbor-noncanonical-int`.
  - Canonical floats: `cbor-noncanonical-float`.
  - No duplicate keys, including int/float duplicates: 3 `d17-h12` cases.
  - Keys sorted: `cbor-unsorted-map-keys`.
  - Preferred bignum encoding: :1344 (new in draft.23).
- **`clientDataJSON`:**
  - No BOM, and no duplicate members: wire and `d16-b02` vectors.
  - Depth ≤ 16; integers within ±(2^53−1); no unpaired surrogates.
  - No NaN, Infinity or overflowed exponent: :1500 (new in draft.23).
  - No noncharacters: :1512 (new in draft.23).
  - `type == "webauthn.get"`: :1488 (new in draft.23).
  - Challenge binding: :1464 (new in draft.23).
  - `crossOrigin` and `topOrigin`: wire and `d16-b02` vectors.
- **RP binding:** rpIdHash: :1476 (new in draft.23).
- **Origin:**
  - `https` only, no path, no query, no userinfo: `d16-b02` vectors.
  - Native allowlist entry is honoured: `d16-b02-fido2-native-origin-with-allowlist-admit`.
  - Exact expected host: `d17-bs3-fido2-subdomain-origin-phish-refuse`.
- **Expected-hosts port:**
  - Effective port 8443 ≠ 443: :1539 (new in draft.23) and `d18-h01-fido2-port-mismatch-refuse`.
  - Explicit `host:port` entry: :1554 (new in draft.23).
- **Presence and RP-id binding at the domain level:**
  - `min_presence`: `d16-q5-…-min-presence-uv-unmet-by-ssh`, `d16-q8-…`, `d16-bnd-d2-…-equal-up-admit`.
  - Effective RP-id binding: `d17-mut-owner-cmd-fido2-{no-expected-rp,rp-mismatch}`, `d19-mc6-*-rpid-mismatch`, `d16-b04-…` (`AUTH_CHALLENGE_INVALID`).
  - `payload.rp_id == policy.rp_id`: `d16-mut-wire-fido2-payload-vs-policy-rpid-mismatch-refuse`.
  - Step 9a gate: `d16-q1-*`, `d19-mc1-wire-auth-challenge-fido2-core-only`.
- **Signature equation:** :3344 and :3384.
- **Covered only indirectly.** These have no isolating vector, but they are implied by other rules or tested together with them:
  - the object root, which is implied by `type` (`clientdata-non-object-root-refuse` exists);
  - backslash, also caught by the path and host rules;
  - IP-literal host, implied by `RpIdStr` plus the RP binding.

### Answer to the lead's peer-triangulation query

- **Confirmed: RUNNERS.md:277.** It places "`*_bad_sig` cryptographic-equation negatives" in `device_signature_algorithms`. That dictionary (wire-jcs:943) has only the 5 positive keys plus `rule`, and the string `bad_sig` appears in no vector file. This becomes finding H-04.
- **Confirmed: the five equation-only negatives** are at wire-jcs:3236/3272/3308/3344/3384. Each one is isolated (V5) and each flips under the equation-skip verifier (V4).
- **`bip340` and `ed25519`:**
  - `bip340` does have equation-only negatives: `sigset-tampered-sig` (wire-jcs:2632) flips, and 11 more security/matrix cases that expect `WIRE_SIGNATURE` contain bad BIP-340 equations.
  - `ed25519` has none in a signed object. `sigset-ed25519-tampered-sig` (:2949) fails on R decoding. It has equation-only negatives only as the primitives `ed25519-wrong-msg` (:1187) and `ed25519_mixed_order_R_reject` (:84); see N-2.
- **Rust's anchors are correct but incomplete.**
  - :1344 is the CBOR bignum check, :1539 is the port mismatch, and :3236 is the p256 equation.
  - The challenge, rpIdHash and type controls are at :1464, :1476 and :1488. All three are isolated (V5).

## 3. Findings

| ID | Severity | Title | Anchors |
|---|---|---|---|
| H-01 | MEDIUM | `d19-mc1-wire-sigset-offcurve-sig-entry-pk` (canonical row 2066, `WIRE_KEY`) needs `DeviceSignatureEntry.pk` treated as a key of `policy.alg`. Neither SPEC-01 nor the schema says so, and the literal "schema-path-driven" Step 9b.3 gives `WIRE_SIGNATURE`. | SPEC-01:239–240, :124; common.schema.json:626 vs :617; invocation.schema.json:47; security-conformance.json:1814 |
| H-02 | MEDIUM | 8 `webauthn-fido2` rules still have no discriminating vector. 2 of them are the new D23-FIX-07e `expected_hosts` rules; the D23-FIX-07e rp_id forms also have no vector. | SPEC-01:74, :86, :89, :90; CONFORMANCE:34; CHANGELOG:19, :27 |
| H-03 | MEDIUM | Step 9b.2 SSRF rules with no discriminating vector: hex and shorthand IPv4 (named by D23-FIX-07e), non-public DNS suffixes, 10/12 forbidden schemes, uppercase hosts, hosts > 253 chars. The registry hostname pattern also has no length bound. | SPEC-01:232–233; locator-schemes.json:28–30, :39, :95–108; CHANGELOG:19, :27 |
| H-04 | LOW | RUNNERS §5.1 (rewritten in draft.23) does not match the data: phantom `*_bad_sig` members; no mention of the module tag on the FIDO2 `negative_signaturesets` entries; the new `fido2_wire_checks.expected_hosts` input is undocumented. | RUNNERS.md:276, :277, :279; wire-jcs:943, :2289, :1535, :1550 |
| H-05 | LOW | Draft.22 L-12 is not fixed: `AvatarRef.bytes` is uint53 although byte sizes should use `uint64_str`; SL-WIRE-011 omits the 0x01/0x02 assent anchoring; Step 2a/2b precedence is still ambiguous and has no vector. This contradicts the CHANGELOG claim of 100% closure. | SPEC-01:35, :47, :200–201; card.schema.json:68; opreturn-actions.json:28, :35; SPEC-05:59; CHANGELOG:7 |
| H-06 | LOW | D23-FIX-07e traceability is wrong: the three new vectors cite a "SPEC-01 §6.4" that does not exist and tag `SL-WIRE-007` (the uint53 rule); the off-curve vector is tagged `SL-WIRE-005`; CHANGELOG 07e describes an `is_valid_rp_id` change the text does not contain. | security-conformance.json:2770–2772, :1814; SPEC-01:21, :34, :233; CHANGELOG:19 |

### H-01 (MEDIUM): a sig-entry key type that the corpus never states

**What the text says**
- SPEC-01:239–240, Step 9b.3: "**`WIRE_KEY` pass (schema-path-driven curve & key-encoding validation …)** — Validate EVERY typed key field at its schema-defined path (`bip340` x-only secp256k1, `p256`/`fido2-es256` compressed NIST P-256, …)".
- SPEC-01:124, the rule applied at Step 9b.4: "Each entry in `sigs` MUST name a `pk` present in `policy.pks`" → `WIRE_SIGNATURE`.

**What the schemas say**
- `SignatureEntry.pk` is `$ref XOnlyPubkey64` (common.schema.json:617).
- `DeviceSignatureEntry.pk` is only a pattern, `^([0-9a-f]{64}|0[23][0-9a-f]{64})$` (:626), with no key type.
- `Invocation.signatures` is a `DeviceSignatureSet` (invocation.schema.json:47).

**The vector**
- security-conformance.json:1814, `d19-mc1-wire-sigset-offcurve-sig-entry-pk`, a `raw_wire` case on a `seallink-invocation/1`:
  - the policy is valid bip340 with m=1;
  - `sigs[0].pk = ff…ff`, which has x ≥ p and is not in `policy.pks`.
- It expects `REFUSE/WIRE_KEY`, with the note "off-curve sigs[0].pk MUST refuse WIRE_KEY" and `rules: ["SL-WIRE-005"]`.

**Failure scenario**
- An implementer following the text checks only the key fields that the schema types. The off-curve key then reaches Step 9b.4, is not in the policy, and the case refuses `WIRE_SIGNATURE`.
- The NDJSON row then differs from the canonical one, so the rc1 gate fails.
- `WIRE_KEY` is reachable only by typing `DeviceSignatureEntry.pk` by `policy.alg`, which is stated nowhere. That reading reproduces 175/175 `raw_wire` rows; the literal reading reproduces 174/175.
- This is the only vector in the corpus with an invalid-for-algorithm sig-entry key that is not in `policy.pks`.
- Both peer implementations reproduce the row, so they inferred the rule from the vector. Under the draft.22 lead calibration ("the text omits the rule for a canonical row that the peers reproduced by inference") this would be rated HIGH.

**PoC:** `poc_device_sig_entry_pk_typing.py`. Observed: `RESULT: CONFIRMED -- literal Step 9b.3 reading gives ('REFUSE', 'WIRE_SIGNATURE'), vector needs ('REFUSE', 'WIRE_KEY'), reachable only by typing DeviceSignatureEntry.pk by policy.alg (stated nowhere)`.

**Fix:** state in SPEC-01 Step 9b.3 that every `sigs[].pk` of a `SignatureSet` or `DeviceSignatureSet` is a typed key field of the policy's algorithm, and mirror this in the schema with alg-conditional `$ref`s. Alternatively, re-expect the vector as `WIRE_SIGNATURE`. In either case, fix its `rules` tag.

### H-02 (MEDIUM): `webauthn-fido2` rules with no discriminating vector

**What the text requires**
- SPEC-01:86: `challenge` must be the "exact 43-char unpadded base64url encoding".
- SPEC-01:89: web and dangerous schemes inside `allowed_origins` "are STRICTLY FORBIDDEN … and MUST be rejected so unsafe or web origins can NEVER bypass `rp_id` and `expected_hosts` verification".
- SPEC-01:90:
  - the origin is "a strict lowercase `https://<ascii-host>[:<port>]` … NO fragment (`#`) … optional port strictly in `1..65535` (no leading zero …)";
  - the host "equals `rp_id` or ends with `"." + rp_id`";
  - for `expected_hosts`: "an omitted port defaults to `443` for `https` … `(scheme, <ascii-host>, effective_port)` MUST match … on exact `(host, effective_port)` — and exact `scheme` whenever the entry carries a scheme";
  - "Any other scheme (`http://evil.com`, `HTTPS://...`, …) MUST refuse `WIRE_SIGNATURE`".
- CHANGELOG:19: 07e documents the "WebAuthn `effective_port` default-port matching".
- CHANGELOG:27: "98 new portable vectors covering `D23-FIX-01..14`".

**What I tested**

Each rule was dropped from the verifier on its own. The mutant changed 0 vector outcomes across:
- the 30 `fido2_wire_checks`;
- 8 full-pipeline FIDO2 envelopes;
- 93 FIDO2 entries in security cases (with `allowed_fido2_origins`, `expected_hosts` explicit or derived per SPEC-03 §5, and presence applied).

For each rule, a freshly signed `fido2-eddsa` assertion (my own key) shows the two verifiers disagree:

| Rule | Counterexample | Spec verdict | Mutant verdict |
|---|---|---|---|
| Default-port equivalence (D23-FIX-07e) | origin `https://auth.example.org:443` with `expected_hosts ["auth.example.org"]` | valid | invalid |
| Scheme-bearing entry (D23-FIX-07e) | entry `http://auth.example.org:443` with origin `https://auth.example.org` | refuse | admit |
| Allowlist scheme filter | origin `http://evil.example` with an allowlist containing it | refuse | admit |
| Exact challenge encoding | padded challenge (`…=`) | refuse | admit |
| Fragment | `https://auth.example.org#x` | refuse | admit |
| Port syntax | `:0443` | refuse | admit |
| Lowercase | `HTTPS://auth.example.org` | refuse | admit |
| Origin → rp_id binding without `expected_hosts` (Step 9b.4) | origin `https://evil.example` | refuse | admit |

**Additional observations**
- The origin → rp_id rule, including the localhost-exact rule, is tested only together with `expected_hosts` (`d18-h01-fido2-evil-localhost-refuse`, `d17-bs3-…-phish-refuse`). There is no wire-level vector for it.
- 10 security cases already list a web origin inside `allowed_fido2_origins`. All 10 give the same outcome whether the filter exists or not.
- No vector uses a trailing-dot or non-canonical IPv4 rp_id. Only `127.0.0.1` and `com` are used, and both refuse with `WIRE_MEMBER` at Step 8. `RpIdStr` already rejects the D23 forms at Step 8, so risk is low.

**PoC:** `poc_fido2_remaining_undiscriminated.py`. Observed: `RESULT: CONFIRMED -- 8 webauthn-fido2 MUST(s) with no discriminating vector: ['eh-default-port', 'expected-hosts-scheme', 'origin-native-filter', 'challenge-exact-encoding', 'origin-fragment', 'origin-port', 'origin-case', 'origin-rp']`.

**Fix:**
- Add one correctly signed `fido2_wire_checks` vector per counterexample above, including both default-port directions as admits.
- Add one FIDO2 `negative_signaturesets` envelope whose origin lies outside `rp_id`.
- Add one trailing-dot rp_id vector (`WIRE_MEMBER`).

### H-03 (MEDIUM): Step 9b.2 SSRF rules with no discriminating vector

**What the text requires**
- SPEC-01:232: forbidden schemes `http, ws, javascript, data, file, ftp, blob, vbscript, gopher, ldap, dict, smb` → `WIRE_STRING`.
- SPEC-01:233: forbid "`localhost`/`home.arpa` and internal/local DNS suffixes (`.localhost`, `.internal`, `.local`, `.home.arpa`, `.corp`, `.lan`)". The new D23 text requires "a strict lowercase … hostname (`<= 253` chars …) … deterministically blocking … octal `0177.0.0.1`, hex `0x7f.0.0.1`, shorthand `127.1`, decimal integer `2130706433`".
- The registry mirrors this at locator-schemes.json:28–30 and :39, and calls itself the "sole SSOT".

**What I tested**

My Step 9b.2 implementation reproduces all 42 `WIRE_STRING` vectors. These five mutants each change 0 of the 188 `raw_wire`/`wire_raw` rows:
- drop the non-public DNS suffix and name rule;
- keep only `http` and `javascript` as forbidden schemes (the only two with a vector);
- lowercase the host before checking;
- drop the 253-character limit;
- reject only octal and pure-integer IPv4 forms.

**Failure scenario**
- I took the `d23-fix07e` statement and re-signed it with my own key; with a public locator it passes.
- With each of the following locators it gives `WIRE_STRING` under the spec and `PASS` under the corresponding mutant:
  - `https://metadata.internal/latest`, plus `.local`, `.lan`, `.corp`, `.home.arpa` and `.localhost` variants (6 probes);
  - `ftp://`, `ws://`, `data:`, `file://`, `blob:`, `vbscript:`, `gopher://`, `ldap://`, `dict://`, `smb://` (10 probes);
  - `https://CDN.Example.org/x`;
  - a 259-character host;
  - `https://0x7f.0.0.1/x` and `https://127.1/x`.
- The hex and shorthand forms resolve to loopback under common OS resolvers.
- Separately, `public_dns_hostname_pattern` accepts a 259-character host. SPEC-01 bounds hostnames at 253, but the registry, which calls itself the sole SSOT, never states the bound.

**PoC:** `poc_locator_ssrf_coverage.py`. Observed: `RESULT: CONFIRMED -- 5 Step-9b.2 rule(s) with no discriminating vector: ['nonpublic-dns', 'forbidden-subset', 'uppercase-host', 'dns-253', 'hex-shorthand-ipv4']; registry pattern unbounded: True`.

**Fix:**
- Add `raw_wire` refusal vectors for:
  - each non-public suffix and name;
  - each of the 10 forbidden schemes that have no vector;
  - `0x7f.0.0.1` and `127.1`;
  - an uppercase host;
  - a host longer than 253 characters.
- Add a `max_host_length: 253` field to the registry, or bound the pattern.

### H-04 (LOW): RUNNERS §5.1 does not match `wire-jcs-and-hashes.json`

Both peers reported part (a); I confirm it.

- **(a) Phantom `*_bad_sig` members.** RUNNERS.md:277 (changed in draft.23 from "positive primitive vectors" to "positive & negative … plus `*_bad_sig` cryptographic-equation negatives refusing `WIRE_SIGNATURE`") does not match the data. `device_signature_algorithms` has only the 5 positive keys plus `rule`; the negatives are in `negative_signaturesets`.
- **(b) Undocumented module tag.** RUNNERS.md:276 says nothing about the `"module": "webauthn-fido2"` tag that 2 of the 18 `negative_signaturesets` now carry.
  - With `{core}` enabled, both refuse `ACTION_UNSUPPORTED`.
  - With `{core, webauthn-fido2}` enabled, both refuse `WIRE_SIGNATURE`, which is the expected result.
- **(c) Undocumented input.** RUNNERS.md:279 does not document `expected_hosts`, which 2 new vectors carry. A runner that ignores it gets `PASS` for `expected-hosts-port-mismatch-refuse`, which expects REFUSE.

**PoC:** `poc_runners_wire_section_drift.py`. Observed: `RESULT: CONFIRMED`.

**Fix:**
- Restore "positive vectors" at :277 and point to `negative_signaturesets` for the equation negatives.
- At :276, apply the RUNNERS §2.1 rule 3 module selection to module-tagged entries.
- At :279, document `expected_hosts`.

### H-05 (LOW): draft.22 L-12 is not fixed

The CHANGELOG:7 claims 100% closure of R22-5 L-1 to L-17, but none of these three parts changed. SPEC-01 changed only at :90, :122 and :233 in draft.23.
- **Byte sizes.**
  - SPEC-01:35 (SL-WIRE-008) says `uint64_str` is "Used for … byte sizes".
  - `card.schema.json:68` defines `"bytes": {"type": "integer", …}`, so `"bytes":"1234"` is refused `WIRE_MEMBER`.
- **Anchor list.**
  - SL-WIRE-011 (SPEC-01:47) lists signed-form anchoring as `0x04, 0x09, 0x0d, 0x0f, 0x11, 0x12, 0x14`.
  - SPEC-05:59 and the registry descriptions of 0x01/0x02 also commit `content_addr(assent/1)`.
  - The `commitment` fields of 0x01/0x02 (opreturn-actions.json:28, :35) omit this.
- **Step 2a vs 2b.**
  - SPEC-01:200–201 leave the order ambiguous.
  - The input `{"a":1}` followed by 17 nested arrays gives `WIRE_JSON` under one reading and `WIRE_SIZE` under another.
  - The only trailing-bytes vector has depth 1.

**PoCs:** `poc_wire_prose_registry_drift.py` and `poc_step2_trailing_depth_ambiguity.py`, both `RESULT: CONFIRMED`.

**Fix:** as in draft.22.
- Make `AvatarRef.bytes` a `Uint64Str`, or carve it out of SL-WIRE-008.
- List 0x01/0x02 in SL-WIRE-011 and in the registry.
- Define Step 2a as byte-level only and add one vector.

### H-06 (LOW): D23-FIX-07e traceability

- **Vector tags.**
  - security-conformance.json:2770–2772: all three `d23-fix07e` vectors cite "SPEC-01 §6.4" and carry `rules: ["SL-WIRE-007"]`.
  - SPEC-01 has no §6.4 (its sections are 6, 6.1 and 6.2). The rule lives at §7 Step 9b.2 (:233), and SL-WIRE-007 (:34) is the uint53 number rule.
  - :1814 is tagged SL-WIRE-005, the string rule (:21).
  - CONFORMANCE §4 relies on these tags for its rule-coverage audit.
- **CHANGELOG wording.** CHANGELOG:19 says 07e "Documented `is_valid_rp_id` trailing-dot & non-canonical IPv4 SSRF rejection (`SPEC-01 §7`, …)". Yet draft.23 left `RpIdStr` and SPEC-01 §4.1 rule 1 unchanged (checked with `git show 20750ef:`) and added no rp_id vector. The §7 change is the locator `<public-host>` rule.

**PoC:** `poc_d23_wire_traceability.py`. Observed: `RESULT: CONFIRMED`.

**Fix:** retag the four vectors (SL-WIRE-018 / locator rule; SL-WIRE-012/013), cite §7 Step 9b.2, and correct the CHANGELOG entry.

## 4. Prior-finding regression

| Draft.22 ID (lead / slice) | Status at draft.23 | Evidence |
|---|---|---|
| H-3 / H-01 (no well-formed but invalid p256, ssh-ed25519, fido2-es256, fido2-eddsa signature) | **FIXED** | 5 new `negative_signaturesets` (wire-jcs:3236/3272/3308/3344/3384) fail only the equation and flip under the equation-skip verifier (V4, V5). `ed25519` is still primitive-only (N-2). |
| H-4 / H-02 (7 FIDO2 rules including the challenge) | **FIXED** for those 7 | Vectors at :1464 (challenge, isolated), :1476 (rpIdHash), :1488 (type), :1500 (non-finite), :1512 (noncharacter), :1344 (bignum, now validly signed), :1524 (root, which can only ever be caught together with `type`). The other rules become H-02. |
| H-1 / H-03 (RFC 9162 power-of-two rule inverted) | **FIXED** | SPEC-05:195 now prepends `first_root` when m is a power of two; 16/16 vectors derive. |
| M-1 / H-04 (attestation digests undefined) | **PARTLY** | CONFORMANCE §4.1 now defines the file lists, the `rel:sha256\n` framing and the normalization, and the mini-golden reproduces. However, the RUNNERS line-1 rule "`(v<bare>)` -> `(<RELEASE_TAG>)`" matches nothing: the actual line 1 has "(`` `v1.0.0-draft.23` ``)", i.e. the tag is wrapped in backticks. Keeping vs dropping the backticks gives `normative_content_sha256` ccd82c0e… vs d2bb0a87…, exactly as the lead computed (`poc_runners_title_normalization.py`). Reproduced in `check_attestation_framing.py`. |
| L-10 / H-05 (FIDO2 session-open bounds) | **FIXED** | V17 |
| L-11 / H-06 (attestation contract drift a–e) | **FIXED** | V19; the CHANGELOG now says 11-field; OPEN-QUESTIONS now uses the 41-file corpus. |
| L-12 / H-07 (AvatarRef.bytes; SL-WIRE-011 list) | **NOT FIXED** | Becomes H-05. |
| L-12 / H-09 (Step 2a/2b precedence) | **NOT FIXED** | Becomes H-05. |
| L-2 part / H-08 (RUNNERS §5.1/§5.3) | **FIXED** | The phantom `rfc9162` sub-bullet is removed; `prev_roster` and the fixture `schema` pointer are documented. A new §5.1 drift was introduced; see H-04. |
| M-3 (Ed25519 identity key: `WIRE_KEY` vs `WIRE_SIGNATURE`) | **FIXED** | RUNNERS:278 now limits `WIRE_SIGNATURE` to the raw primitive and keeps `WIRE_KEY` for envelopes; both rows reproduce (V9). |
| Notes N-1, N-2, N-4, N-6 (draft.22) | Unchanged, informational | N-1 is my N-1 below; N-4 is my N-2. |

## 5. Notes (unconfirmed or informational)

- **N-1: Python `$` matches before a final LF.** This causes 406 probe divergences on 147 patterns. The divergence cannot reach the wire: the schemas guard with `not: {pattern: "\n"}` and Step 4d forbids LF.
- **N-2: Ed25519 equation coverage.** For `ed25519` the equation is tested only by primitives. An implementation with a separate code path for signed objects could skip the equation there without failing any vector. Adding `sigset-ed25519-tampered-sig`-style vector with a decodable R would close this.
- **N-3: allowlist wording.** SPEC-01:89 says forbidden entries in `allowed_origins` "MUST be rejected", while RUNNERS:48 says they are "silently ignored/rejected". Whether this means a configuration error or ignoring the entry is not pinned down. All 10 vectors involved give the same outcome either way.
- **N-4: default port for bare entries.** For a bare-host `expected_hosts` entry, it is unclear whose scheme sets the default port (443 or 80). This only matters for local-dev `http://localhost`.
- **N-5: derivation order.** SPEC-01:90 lists "`executor_cfg.expected_hosts`, `expected_rp_id`, or parsed `service_id` host". SPEC-03:178 makes the service origin take precedence over `expected_rp_id`, and `d15-hw-auth-challenge-fido2-es256-uv-admit` needs SPEC-03's order. This is not a contradiction if SPEC-01's list is read as unordered.
- **N-6: rows not derived here.** 8 canonical rows of the two direct suites belong to other slices: salted-set ×5, smt256 ×2, auxpow-parent ×1.

## 6. Files created

All files are in `audit-artifacts/draft23-cold-pre-rc1/work/H-wire-crypto-registry/`. Nothing outside this directory was modified (`git status` shows only `audit-artifacts/` as untracked).

**Libraries:**
- `hlib.py`, `hcrypto.py`, `cgrep.py` (adapted from draft.22).
- `hwire.py`, adapted from draft.22. Changes: it delegates to `sigcheck`; Step 9b.2 runs through `locator.py`; Step 10 now covers name-recovery checks and seal distinctness; Step 9b.6 covers the tier2 owner policy; and a `TYPE_SIG_ENTRY_PK` switch selects the H-01 reading.
- New: `sigcheck.py`, `locator.py`, `hsign.py`.

**Evidence scripts:**
- `hcrypto_selftest.py`, `run_wire_vectors.py`, `run_wire_primitives_extra.py`, `run_raw_wire_cases.py`
- `sig_inventory.py`, `verify_isolated_negatives.py`, `fido2_must_matrix.py`, `extract_sc_fido2.py`
- `check_registries.py`, `check_refusal_codes.py`, `check_wire_order.py`, `check_object_types.py`, `check_wire_text_invariants.py`, `check_versions_ids_refs.py`, `check_cap_citations.py`
- `check_regex_engines.py` (with `regex_engines/{main.go,go.mod,run.js}`)
- `check_public_host_vectors.py`, `check_attestation_framing.py`

**PoCs:**

| PoC | Finding | Result |
|---|---|---|
| `poc_device_sig_entry_pk_typing.py` | H-01 | CONFIRMED |
| `poc_fido2_remaining_undiscriminated.py` | H-02 | CONFIRMED |
| `poc_locator_ssrf_coverage.py` | H-03 | CONFIRMED |
| `poc_runners_wire_section_drift.py` | H-04 | CONFIRMED |
| `poc_wire_prose_registry_drift.py` | H-05 | CONFIRMED |
| `poc_step2_trailing_depth_ambiguity.py` | H-05 | CONFIRMED |
| `poc_d23_wire_traceability.py` | H-06 | CONFIRMED |
| `poc_fido2_session_open_bound.py` | regression of draft.22 L-10 | NOT-CONFIRMED, i.e. fixed |

**Runner and logs:**
- `run_all_H.sh`; its full run is in `logs/run_all_H.log` (6 min 12 s).
- `logs/*.log` and `logs/*.json` hold one log and the measurements per script.
- `prior_d22/` holds read-only copies of the draft.22 slice-H scripts I started from.
