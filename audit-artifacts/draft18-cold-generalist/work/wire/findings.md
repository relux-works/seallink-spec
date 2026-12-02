# Wire & crypto domain audit — SealLink v1.0.0-draft.18 @ 4522c4b

Auditor: wire/crypto domain (cold start). Work dir: `audit-artifacts/draft18-cold-generalist/work/wire/`.
All PoCs run from repo root: `python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_<name>.py`.

Severity rubric used here: BLOCKER/HIGH as defined by the lead; **MEDIUM** = normative artifacts (prose ↔ prose ↔ vector ↔ reference) contradict each other so that a verifier faithful to one normative text fails conformance vectors or disagrees on ADMIT vs REFUSE for correctly signed input (no forged-data false-admit); **LOW** = refusal-code-only divergence on invalid input, or documentation/contract defects.

Baseline re-tested: `python3 tools/speclint.py --require-jsonschema` → "PASS: 0 errors" (39 object types, 90/90 refusal codes executed, 12143 schema checks).

**No BLOCKER or HIGH found in the wire/crypto domain.** Canonical bytes, the three hashes, all 18 internal hash domains, the four MTI signature schemes, SSHSIG, sparse sets and the constraint algebra were independently re-derived from prose and agree with vectors and reference (see "Verified clean").

## Confirmed findings (by severity)

### W-01 [MEDIUM] FIDO2 origin matching: SPEC-01 rule 3 is host-only with ports allowed; reference AND a conformance vector require (host, default port) — prose-faithful verifiers fail the suite and split on admission

**Where.** `spec/SPEC-01-wire-and-crypto.md:88` (rule 3, "Strict `origin` validation"): origin is "`https://<ascii-host>[:<port>]` ... optional port strictly in `1..65535`", for localhost "`http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`", and "whenever a domain verifier knows the exact expected host(s) (`expected_hosts`, derived from `expected_rp_id` or parsed `service_id` host), `<ascii-host>` MUST belong to `expected_hosts`". Rule 1 (`:74`) makes `expected_rp_id` mandatory at every FIDO2 domain verifier, so `expected_hosts` always exists.
Reference: `tools/seallink_verifier.py:4040, 10498, 10557, 10855, 10993, 12506` hard-code `expected_hosts = frozenset({expected_rp_id})` (owner-command, statement x2, named recipient, key/group recipient, session-open); `tools/seallink_ref.py:1528` (`_expected_host_matches_origin`) turns a bare-host entry into "`eh_port = 443 if scheme == "https" else 80`" and compares `(host, port)`; auth-challenge derives a ported entry from `service_id` (`seallink_verifier.py:255-266`).
Vector: `vectors/security-conformance.json` case `d18-h01-fido2-port-mismatch-refuse` (origin `https://sso.example.org:8443`, rp_id `sso.example.org`, `service_id` `https://sso.example.org`) expects `REFUSE WIRE_SIGNATURE` — under rule 3 the host equals rp_id and the parsed `service_id` host, so a prose-faithful verifier admits it and fails the vector.

**Counterexample (domain level).** Conformance case `d15-hw-owner-command-fido2-uv-admit` (ADMIT). Re-sign only the FIDO2 assertion (same key `deterministic_p256_privkey("d15-hw-p256")`, same `authenticator_data`, same digest) with `clientData.origin = "https://seallink.local:8443"` (rp_id and `expected_rp_id` `seallink.local`). Prose → ADMIT; reference → `REFUSE WIRE_SIGNATURE`. Same for `http://localhost:3000` with rp_id `localhost` — the dev origin the prose explicitly enumerates is unusable at every reference domain verifier.

**Why it matters.** Normative prose contradicts a normative vector (SL-ARCH-010 "release is defective"), and conformant implementations disagree on admission of correctly signed WebAuthn assertions (optional module, so not Core-blocking). After freeze, changing origin semantics changes which deployed authenticator origins work. Related contract gap: `vectors/RUNNERS.md:166` lists an optional `expected_hosts` input for `owner_command`, but `verify_owner_command` has no such parameter and `tools/build_security_suite.py:196-210` ignores it.

**Fix.** Rewrite rule 3 to the semantics the suite already pins: "the origin's (scheme, host, effective port) MUST equal an `expected_hosts` entry; a bare host — including the one derived from `expected_rp_id` — denotes port 443 (`https`) / 80 (`http://localhost`); other ports require an explicit `host:port` entry", and drop the unconditional "`[:<1..65535>]`" allowances. Add ported-origin vectors for owner-command and invocation.

PoC: `poc_fido2_origin_port.py`
```
[code] seallink_verifier.py hard-codes expected_hosts = {expected_rp_id} at lines [4040, 10498, 10557, 10855, 10993, 12506]
[run] original case (origin https://seallink.local): ('ADMIT', None)  expected=(ADMIT, None)
[ref primitive] fido2_verify_entry(origin=https://seallink.local:8443, rp_id=seallink.local, expected_hosts=None) -> True (flags=0x05; UP+UV set)
[ref primitive] same with expected_hosts={'seallink.local'} (as every domain verifier passes) -> False
[run] mutated case (origin https://seallink.local:8443): ('REFUSE', 'WIRE_SIGNATURE')
[ref primitive] http://localhost:3000, rp_id=localhost: rule-3 only -> True; with expected_hosts={'localhost'} -> False
[vector] d18-h01-fido2-port-mismatch-refuse: origin=https://sso.example.org:8443 rp_id=sso.example.org service_id=https://sso.example.org expected=(REFUSE, WIRE_SIGNATURE) ref=('REFUSE', 'WIRE_SIGNATURE')
[prose] host 'sso.example.org' == rp_id, port 8443 in range, host == parsed service_id host => rule 3 satisfied; a prose-faithful verifier fails this vector
CONFIRMED: prose admits FIDO2 origins with explicit ports (host-only expected_hosts match) but every reference domain verifier refuses them WIRE_SIGNATURE (implicit port 443/80) -> conformant implementations split on admission; vector d18-h01-fido2-port-mismatch-refuse encodes the reference semantics against the prose
```

### W-05 [MEDIUM] SPEC-01 §4.1 rule 1 (auth-challenge/upgrade rp_id binding) contradicts SPEC-03 §5, the reference and four vectors

**Where.** `spec/SPEC-01-wire-and-crypto.md:74`: verifiers "MUST bind `signatures.policy.rp_id` against an explicit local `expected_rp_id` (... — or for `auth-challenge`/`auth-upgrade` without `expected_rp_id`, the parsed ASCII hostname of `service_id`). An unconfigured or mismatched `expected_rp_id` MUST fail closed **`WIRE_SIGNATURE`**." `spec/SPEC-03-identity-and-custody.md:178`: "if explicit `expected_rp_id` is configured, requiring `sig_rp_id == expected_rp_id` ..., else requiring `sig_rp_id` to match the parsed ASCII hostname of `service_id` (exact host or registrable suffix, ... with `AUTH_CHALLENGE_INVALID`)". Reference: `tools/seallink_verifier.py:3644` / `:3804` return `AUTH_CHALLENGE_INVALID`; `:268` `_rp_id_matches_service` accepts any DNS suffix.

**Counterexamples (vectors in `vectors/security-conformance.json`).** `d16-b04-fido2-expected-rp-id-mismatch-refuse`, `d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse`, `d15-hw-auth-upgrade-fido2-bad-rpid-refuse` expect `AUTH_CHALLENGE_INVALID` where SPEC-01 mandates `WIRE_SIGNATURE`; `d16-bnd-rpid-service-port-65535-admit` (rp_id `example.org`, `service_id` `https://sso.example.org:65535`, no `expected_rp_id`) expects **ADMIT** where SPEC-01's "bound against the parsed hostname" refuses. A clean-room verifier written from SPEC-01 fails all four.
Sub-point: SPEC-03's "registrable suffix" is undefined without a Public Suffix List; the reference accepts any suffix (`_rp_id_matches_service('co.uk', 'https://shop.example.co.uk') == True`), WebAuthn's "registrable domain suffix" would not.

**Impact.** Normative prose ↔ prose ↔ vector contradiction with one admission split (optional module, not a forged-data false-admit). Fixable in prose only, but must be fixed before freeze because the vectors are the conformance oracle.

**Fix.** Replace the parenthetical and last sentence of rule 1 with SPEC-03's rule ("... else rp_id equals the `service_id` host or is a DNS-label suffix of it with ≥ 2 labels; any mismatch refuses `AUTH_CHALLENGE_INVALID` for auth-challenge/auth-upgrade and `WIRE_SIGNATURE` elsewhere") and replace "registrable suffix" in SPEC-03 with that exact definition (or mandate a PSL snapshot).

PoC: `poc_fido2_rpid_binding.py`
```
[SPEC-01 §4.1 rule 1] rp_id bound against hostname(service_id); mismatched expected_rp_id -> WIRE_SIGNATURE
[SPEC-03 §5 item 1 ] rp_id == expected_rp_id, else exact host OR registrable suffix of service_id; mismatch -> AUTH_CHALLENGE_INVALID
  d16-b04-fido2-expected-rp-id-mismatch-refuse: rp_id=example.org expected_rp_id=sso.example.org service_id=sso.example.org | vector=('REFUSE', 'AUTH_CHALLENGE_INVALID') reference=('REFUSE', 'AUTH_CHALLENGE_INVALID') | SPEC-01 rule 1 => ('REFUSE', 'WIRE_SIGNATURE')  [CONTRADICTS SPEC-01]
  d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse: rp_id=evil.org expected_rp_id=example.org service_id=sso.example.org | vector=('REFUSE', 'AUTH_CHALLENGE_INVALID') reference=('REFUSE', 'AUTH_CHALLENGE_INVALID') | SPEC-01 rule 1 => ('REFUSE', 'WIRE_SIGNATURE')  [CONTRADICTS SPEC-01]
  d15-hw-auth-upgrade-fido2-bad-rpid-refuse: rp_id=evil.org expected_rp_id=example.org service_id=sso.example.org | vector=('REFUSE', 'AUTH_CHALLENGE_INVALID') reference=('REFUSE', 'AUTH_CHALLENGE_INVALID') | SPEC-01 rule 1 => ('REFUSE', 'WIRE_SIGNATURE')  [CONTRADICTS SPEC-01]
  d16-bnd-rpid-service-port-65535-admit: rp_id=example.org expected_rp_id=None service_id=https://sso.example.org:65535 | vector=('ADMIT', None) reference=('ADMIT', None) | SPEC-01 rule 1 => ('REFUSE', 'WIRE_SIGNATURE')  [CONTRADICTS SPEC-01]
CONFIRMED: SPEC-01 §4.1 rule 1 contradicts SPEC-03 §5, the reference and 4 conformance vectors (refusal code AUTH_CHALLENGE_INVALID vs WIRE_SIGNATURE, and registrable-suffix rp_id ADMIT vs hostname-equality REFUSE)
```

### W-02 [LOW] Wire-pipeline refusal partitions not derivable from SPEC-01 §7 (reference heuristics)

**Where.** `spec/SPEC-01-wire-and-crypto.md:193` claims "100% identical refusal codes across Rust, Go, TypeScript, and Python validators"; CONFORMANCE.md §2.1 makes the first refusal code normative. Four partitions are left to reference heuristics:
- (a) `:196` lists only examples of "Malformed ASCII numeric tokens" (`01`, `-01`, `+1`, `.5`, `-.5`, `1.`, `1e`, `1e+`, >16 digits) → `WIRE_NUMBER`; everything else is syntax → `WIRE_JSON`. `tools/seallink_ref.py:421` (`_is_malformed_number_error`) / `:457` (`_sanitize_malformed_numbers_for_scan`) classify by error-position shape: `1.`→NUMBER but `1.e5`→JSON, `1e+`→NUMBER but `1e+-5`→JSON, `+1`→NUMBER but `+.5`→JSON, `1.5.`→NUMBER but `1.5.3`→JSON.
- (b) `:196` maps "unclosed containers" to `WIRE_JSON` and depth >16 to `WIRE_SIZE` in the same step; `tools/seallink_ref.py:541` runs the lexical depth scan first, so `{"a":` + 16×`[` (unclosed AND depth 17) → `WIRE_SIZE`, and `{"a" 1,"b":` + 16×`[`…`]` + `}` (syntax error at byte 5, total depth 17) → `WIRE_SIZE` while the same with 15 arrays (depth 16) → `WIRE_JSON`. "Depth" of syntactically broken input is undefined in prose.
- (c) `:204` "locate `type` at root (or `payload.type` when root contains `"payload"`)"; `tools/seallink_verifier.py:1656` falls back to root `type` when `payload` lacks `type`: `{"payload":{},"type":"seallink-card/1"}` → `WIRE_MEMBER` (prose → `WIRE_TYPE`).
- (d) `:237` Step 9b.4 "For any signed envelope … verify cryptographic self-consistency of every signature"; `tools/seallink_verifier.py:1717` verifies only the root envelope. A `seallink-ticket/1` with a corrupted nested `notary_act` signature passes Steps 1–10 and is refused `TICKET_PROOF_INVALID` by the domain verifier; a whole-document reading of 9b.4 gives `WIRE_SIGNATURE`.

**Impact / severity.** Every input is refused in both readings — no admission split, not freeze-critical for the wire format; it only falsifies the "identical refusal codes" claim for hostile inputs, none of which is covered by a vector.

**Fix.** (a) Define the class normatively: "a maximal run of `[0-9+\-.eE]` beginning a value position that is not an RFC 8259 number → `WIRE_NUMBER`". (b) State that the string-aware bracket counter (define it) runs before syntax validation and its result wins, or the reverse. (c) Replace the reference fallback with prose behaviour (or amend prose). (d) State that 9b.4 covers the root envelope only (nested envelopes are verified by their domain verifiers), or extend the reference.

PoC: `poc_wire_refusal_partition.py`
```
(a) malformed numeric tokens (prose lists examples only: 01 -01 +1 .5 -.5 1. 1e 1e+ >16 digits -> WIRE_NUMBER)
    1.     -> WIRE_NUMBER  | 1.e5   -> WIRE_JSON
    1e+    -> WIRE_NUMBER  | 1e+-5  -> WIRE_JSON
    +1     -> WIRE_NUMBER  | +.5    -> WIRE_JSON
    .5     -> WIRE_NUMBER  | .e5    -> WIRE_JSON
    1.5.   -> WIRE_NUMBER  | 1.5.3  -> WIRE_JSON
(b) depth>16 vs syntax error / unclosed containers (prose Step 2 maps unclosed containers to WIRE_JSON, depth>16 to WIRE_SIZE)
    missing ':' + depth 17   b'{"a" 1,"b":[[[[[[[[[[[[['    -> WIRE_SIZE
    missing ':' + depth 16   b'{"a" 1,"b":[[[[[[[[[[[[['    -> WIRE_JSON
    unclosed, depth 17       b'{"a":[[[[[[[[[[[[[[[['       -> WIRE_SIZE
(c) Step 6: root contains "payload" without payload.type
    {"payload":{},"type":"seallink-card/1"} -> reference WIRE_MEMBER; prose (payload.type missing) -> WIRE_TYPE
(d) Step 9b.4 on a seallink-ticket/1 whose NESTED notary_act signature is corrupted
    nested sig self-check -> (False, 'WIRE_SIGNATURE'); wire Steps 1-10 -> True; domain -> ('REFUSE', 'TICKET_PROOF_INVALID')
    whole-document reading of 9b.4 -> WIRE_SIGNATURE
CONFIRMED: four wire-pipeline refusal partitions (malformed-number class, depth-vs-syntax precedence, Step-6 type fallback, nested-envelope 9b.4 scope) are reference heuristics not derivable from SPEC-01 §7; clean-room verifiers can emit different first refusal codes for the same bytes
```

### W-03 [LOW] FIDO2 CBOR extension depth: prose bounds containers, reference also counts tags

**Where.** `spec/SPEC-01-wire-and-crypto.md:81`: ED=1 extensions must be one deterministic CBOR map with "max container nesting depth **`16`** (root map = depth `1`)". `tools/seallink_ref.py:1364` (`_cbor_consume_item`): `if major in (4, 5, 6): next_depth = depth + 1` — tags (major type 6) consume depth (its comment says "max container/tag nesting depth = 16", wording absent from prose).

**Counterexample.** `ext = (a101)×16 || c1 00` (16 nested maps, innermost value `tag1(0)`): container depth 16 → valid per prose; reference `_is_valid_cbor_map` → False, so a correctly signed `fido2-es256` assertion with flags `0x85` and this extension fails `fido2_verify_entry` → `WIRE_SIGNATURE`. Same for one map + 16 nested tags. The only tag-bearing vector (`d18-m01-cbor-tag2-bignum-noncanonical-refuse`, ext `a101c24101`) tests bignum canonicality, not depth.

**Impact / severity.** Signer-crafted authenticatorData only (real authenticators emit flat maps); optional module; verdict split between conformant implementations on a validly signed assertion. LOW.

**Fix.** One sentence in rule 2: "each array, map, **or tag** increments depth" (matching code), plus a boundary vector with a tag at depth 16/17.

PoC: `poc_cbor_tag_depth.py`
```
[prose] SPEC-01 §4.1 rule 2: ED=1 extensions: 'max container nesting depth 16 (root map = depth 1)'
[code] seallink_ref._cbor_consume_item: `if major in (4, 5, 6): next_depth = depth + 1` -> tags (major 6) consume depth
[ref] 16 maps, leaf = uint 0                     ext=a101a101a101a101a101a101a101a101a101a101a101a101a101a101a101a10100 -> True (prose container depth <= 16 -> True)
[ref] 16 maps, leaf = tag1(0)  [16 containers]   ext=a101a101a101a101a101a101a101a101a101a101a101a101a101a101a101a101c100 -> False (prose container depth <= 16 -> True)
[ref] 1 map + 16 nested tags   [1 container]     ext=a101c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c100 -> False (prose container depth <= 16 -> True)
[ref] fido2_verify_entry(validly signed, flags=0x85 UP|ED, ext=16 maps + tag) -> False
[vectors] cases whose ED extension contains a CBOR tag head: [('d18-m01-cbor-tag2-bignum-noncanonical-refuse', 'a101c24101', 'WIRE_SIGNATURE')]  (none at the depth-16 boundary)
CONFIRMED: reference counts CBOR tags toward the depth-16 limit that prose defines over containers only; a validly signed assertion with 16 nested maps + a tagged leaf is refused WIRE_SIGNATURE by the reference but valid per prose (no vector exercises a tag at the depth boundary)
```

### W-04 [LOW] RUNNERS.md §5.1 wire-suite contract does not match `vectors/wire-jcs-and-hashes.json`

**Where.** `vectors/RUNNERS.md:3` "Version: `1.0.0-draft.17`" (everything else is draft.18); `:217` "`jcs_positive[]`: raw UTF-8 strings (`raw_utf8` / `input_hex`)" but every positive vector uses `input_utf8`; `:218` "`jcs_negative[]`: raw inputs (`raw_hex` / `raw_utf8`)" but every negative vector uses `input_hex`; `:223` claims the sparse masked set vectors include "indices `> 2^32` and collision tie-breaking" but all four trees have ≤ 1 entry (no slot collision, no shared internal node); `:222` places the x25519 low-order/bit-255 cases under `ed25519_speccheck`, they live in `artifact_and_log_primitives.x25519_low_order_rejects`. `vectors/RUNNERS.md:8` promises a clean-room runner can execute 100% of vectors "strictly from spec/, schemas/, registry/, and this document". (`schemas/runner-contract.schema.json` does not cover the direct suites at all.)

**Impact.** A clean-room runner built from the contract finds no JCS inputs; the collision tie-breaking rule of SPEC-03 §3.1 (publisher-side) is untested. (I rebuilt all four set roots and proofs from SPEC-03 prose only and they match; a prose-only builder and `build_salted_set_merkle` also agree on forced-collision trees with D=2..16, N≤8 — so the rule is consistent, merely uncovered.) No wire-format impact.

**Fix.** Correct the field names/locations and version header; add one multi-entry, forced-collision sparse-set vector (e.g. D=16, N≥3 with a ctr≥1 slot); extend `runner-contract.schema.json` to the direct suites.

PoC: `poc_runners_wire_contract.py`
```
[1] RUNNERS.md version header = 1.0.0-draft.17; registry/vector version = 1.0.0-draft.18 / 1.0.0-draft.18
[2] jcs_positive: RUNNERS names ['input_hex', 'raw_utf8'], vectors use ['input_utf8']
    jcs_negative: RUNNERS names ['raw_hex', 'raw_utf8'], vectors use ['input_hex']
[3] RUNNERS claims sparse-set vectors cover 'collision tie-breaking': True; vector trees (id, #entries): [('sparse-set-d16-empty', 0), ('sparse-set-d16-auth', 1), ('sparse-set-d20-certs', 1), ('sparse-set-d34-members-gt-2pow32', 1)]
[4] RUNNERS puts x25519 low-order cases under ed25519_speccheck: True; present there: False; actually in artifact_and_log_primitives.x25519_low_order_rejects: True
CONFIRMED: RUNNERS.md §5.1 wire-suite contract diverges from the vector file (version, field-names, collision-coverage, x25519-location); a runner built only from RUNNERS.md cannot locate the JCS inputs and over-trusts coverage
```

### W-06 [LOW] ADR-015 / ADR-009 document wire refusal codes that SPEC-01 and the reference do not produce

**Where.** `decisions/ADR-015-seven-predicate-algebra-and-mechanical-effect-safety.md:30` "Unknown operators fail closed (`WIRE_CONSTRAINT`)" — but `schemas/common.schema.json` `ConstraintPredicate` is a closed `oneOf` of the 7 operators, so an unknown operator fails Step 8 → `WIRE_MEMBER` (SPEC-01 §7 Step 8 "ANY JSON Schema validation error ... maps unconditionally to `WIRE_MEMBER`"). `decisions/ADR-009-restricted-jcs-canonical-wire-encoding.md:32` "Strict prohibition of ... duplicate or Unicode-folded keys (`WIRE_DUPLICATE`)" for all 39 wire types — but `spec/SPEC-01-wire-and-crypto.md:19/21` compare member names "after escape decoding" with "No Unicode normalization ... exact code-point equality" (fold aliases are a name-value-only rule, SPEC-03 §1).

**Counterexample.** Vector grant with `where.folder = {"bogus_op":"Invoices"}` → `WIRE_MEMBER`; `{"é":1,"é":0}` (NFD and NFC keys) → VALID.

**Impact.** Non-normative records only (they defer to spec), but they are the rationale implementers consult; a reader following ADR-009 would refuse canonical objects the suite accepts. LOW.

**Fix.** ADR-015: "... fail closed (`WIRE_MEMBER` at Step 8)". ADR-009: "duplicate keys after escape decoding (`WIRE_DUPLICATE`; Unicode-fold aliases only for name-value top-level keys, SPEC-03 §1)".

PoC: `poc_adr_wire_contradictions.py`
```
[ADR-015] grant with where.folder = {'bogus_op': ...} -> (False, 'WIRE_MEMBER')  (ADR says WIRE_CONSTRAINT)
[ADR-009] b'{"e\xcc\x81":1,"\xc3\xa9":0}' (NFC 'é' and NFD 'é' as two keys) -> VALID  (ADR says WIRE_DUPLICATE)
CONFIRMED: ADR-015 and ADR-009 document refusal codes (WIRE_CONSTRAINT for unknown predicate operators; WIRE_DUPLICATE for Unicode-folded keys) that SPEC-01 and the reference do not produce
```

## Verified clean (what was checked, how)

Supporting scripts (no CONFIRMED line; evidence only), run from repo root: `check_prose_hashes.py`, `check_sparse_set_prose.py`, `check_constraint_fuzz.py`.

- **Restricted JCS (SL-WIRE-001..006) vs reference parser.** 45 hand-built edge inputs through `seallink_ref.jcs_validate`: `-0`, `1e0`, `1E5`, `1.0` → WIRE_NUMBER; `\u0041` (escaped printable A), `\/`, escaped surrogate pair → WIRE_NOT_CANONICAL; lone `\ud800`/`\udc00`, `\u007f`, `\u001f`, `\u0000` in key → WIRE_STRING; raw TAB, CESU-8 surrogate, overlong UTF-8, BOM, leading/trailing whitespace → WIRE_JSON; `2^53-1` valid / `2^53` WIRE_NUMBER; `{"a":1,"a":2}` → WIRE_DUPLICATE; UTF-16 vs code-point key order (U+1F512 vs U+E000) accepted only in UTF-16 order; noncharacters U+FFFE/U+FDD0 and U+2028 accepted (prose forbids only <U+0020, DEL, C1, unpaired surrogates — consistent); null precedes NUMBER precedes STRING. Prose and code agree on every well-defined case (the ill-defined partitions are W-02).
- **Three hashes, typed digest, clause commitment, journal commitments — independent prose-only re-implementation** (`check_prose_hashes.py`: own JCS, own tagged hash, own BIP-340 verifier from the BIP text, OpenSSL for P-256/Ed25519): both 2-of-3 envelopes (canonical bytes, `object_id`, `signing_digest`, `content_addr`, all BIP-340 sigs, threshold), `clause_commitment`, journal `c0`→`c2`, and all five `device_signature_algorithms` vectors (p256 low-S, ed25519, ssh-ed25519, fido2-es256, fido2-eddsa incl. challenge = base64url_nopad(digest), rpIdHash, UP, signed message `authData||SHA256(cdj)`) reproduce exactly.
- **Domain tags.** All `tagged_hash(...)` call sites in `seallink_ref.py`/`seallink_verifier.py` use exactly the 18 strings in `registry/object-types.json` `reserved_internal_domains` + object-type strings + `BIP0340/*`; every internal tag is defined in prose (SPEC-01/02/03/04/05/06); none equals an object type (`seallink-journal/1` appears only as a negative self-test assertion). Every framing is unambiguous (fixed-width fields, single variable-length tail: approval digest `digest32||u32 slot||name`, set-slot `seed||leaf||u32`, set-mask `seed||u8||u64`, log-entry `u8||32`, ckpt-leaf `u64||32`, smt-leaf `32||32`, clause `salt32||JCS|body`).
- **Cross-type / cross-chain / cross-algorithm replay.** Signing digest is tagged with `payload.type`; guardian approvals use their own tag and bind slot+name; all 23 signed payload schemas require `network` and `genesis`; same Ed25519 key under ed25519 / ssh-ed25519 / fido2-eddsa signs 32 B / 103 B / ≥69 B messages (no overlap; matching SSHSIG prefix would need a SHA-256 preimage of `SHA256(rp_id)`); p256 vs fido2-es256 replay needs a SHA-256 collision. Every domain `verify_signature_set` call passes `expected_policy` (exact-equality binding, SL-WIRE-013 rule 4) — only the wire self-consistency call (`seallink_verifier.py:1725`) does not, as specified. Guardian envelopes require `guardian_context` by schema (`oneOf`), and vice versa.
- **Ed25519 (strict cofactorless).** 30 random sigs: reference == OpenSSL == RFC 8032 signing; S+L rejected by both; non-canonical A encodings (y ≥ p) rejected by reference, *loaded* by OpenSSL — prose explicitly requires canonical/non-small-order, so implementers must add the check (not a defect). Vector `ed25519_mixed_order_R_reject`: R canonical, not small-order, has torsion; cofactored equation holds, cofactorless fails (reference and OpenSSL reject) — semantics pinned.
- **P-256.** 40/40 reference sigs verify under OpenSSL `Prehashed(SHA256)` (incl. digest `ff..ff` ≥ n); all 40 high-S twins accepted by OpenSSL and rejected by reference as prose requires; OpenSSL DER → `p256_der_to_raw_low_s` verifies.
- **SSHSIG.** Live `ssh-keygen -Y sign -n seallink-v1` (OpenSSH 10.2) over a raw 32-byte digest: namespace `seallink-v1`, hash `sha512`, reconstructed preimage is 103 bytes and `ssh_ed25519_verify` accepts; layout/length identical in SPEC-01 §4.1, registry, GUIDE-01, ADR-011 and code.
- **x25519** low-order list: prose decimals == `_X25519_LOW_ORDER_U`; all five map to 0 under scalar-8 ladder; bit-255 covered by `u < p`. **BIP-66 parser** matches Bitcoin `IsValidSignatureEncoding`, high-S accepted as stated.
- **Sparse masked salted Merkle sets** (`check_sparse_set_prose.py`): all four vector roots and every proof rebuilt from SPEC-03 §3.1 prose only (slot PRF, `M(level,prefix)`, empty root `M(D,0)`, bottom-up folding, D=16/20/34, slot 17075411532 > 2^32); prose builder == reference on forced-collision multi-entry trees (D=2..16, N≤8). Leaf/node/mask tags distinct; batch-tree vs set-tree confusion would need a tagged-hash collision.
- **Constraint algebra** (`check_constraint_fuzz.py` + an earlier 200k run): 100k random parent/child predicate pairs over all 7 operators, strings incl. surrogate-pair code points, bools, ints, uint64 edge strings → 5,485 narrowing pairs, 0 cases where child admits an argument the parent refuses. All 27 predicate vectors match prose; registry `constraints.json` rules match prose and `narrows_predicate`.
- **Integers.** `Uint64Str` schema regex tested on 51,666 boundary/random strings → exactly `[0, 2^64-1]` canonical; `UINT64_STR_RE` (20-digit) is always paired with a `<= 2^64-1` value check.
- **Pipeline order** 1→2→3→4a–d→5→6→7→7b→8→9a→9b.1–6→10 matches `verify_wire_bytes` (`seallink_verifier.py:1638-1732`) by reading and spot runs; per-type `max_bytes` in prose (SPEC-01 §7 Step 7, SPEC-03/05/06 per-object mentions) == registry == code; WIRE_KEY accumulates across the whole document.
- **Schema closedness / depth.** Every non-conditional object schema is closed (`additionalProperties:false` or `unevaluatedProperties:false` at the composing site, incl. all three `DeviceKeySpec` users); only name-value, `Invocation.arguments` and runner-contract are intentionally open. Maximum schema-permitted nesting depth per type ≤ 13 (grant), so no legitimate object can hit the depth-16 wall.
- **FIDO2 detail rules** (UP unconditional, UV when required, AT forbidden, ED=0 ⇒ exactly 37 B, I-JSON parser: BOM/dup keys/non-finite/surrogates/noncharacters, `type`, challenge, `crossOrigin`, `topOrigin`, `https` + lowercase host, IP literals, userinfo/path/query/fragment, `evilexample.com` vs `example.com` suffix, trailing dot, `*.localhost`) all implemented as written; every FIDO2 domain entrypoint enforces `expected_rp_id` + `expected_hosts` (W-01 concerns only the port semantics).

## Dropped leads (one line each)

- Algorithm agility: closed `Sig128`/pk patterns, `ThresholdPolicy` without `alg`, SL-WIRE-013 rule 2 "MUST omit policy.alg" mean authority-layer PQC needs a Core change; but no text claims otherwise ("versioned schema extension", v1.0 verifiers fail closed WIRE_MEMBER) — only "equal-footing" wording overstates. Not a contradiction.
- Salted disclosure: one tag (`seallink-clause/1`) for clauses, claims, majority, guardian and raw profile bodies; context is fixed by the signed container field, salt is fixed-width ⇒ no second-preimage or cross-context opening.
- Signature-set malleability: third parties can trim surplus m-of-n sigs or rewrite the unsigned `signatures.policy`, changing `content_addr` but never `id`; exact policy equality and content_addr-committed anchors make this harmless (at most a retry).
- `content_addr` is formally defined only for signed envelopes (SL-WIRE-011) but used for unsigned heads; the only sensible reading (SHA-256 of full JCS = `object_id`) is what everyone computes.
- WebAuthn and `ssh-keygen -Y sign` over a raw digest are inherently blind signers (SPEC-01 §8 "no blind digest signing" cannot be enforced by the authenticator); origin/rp_id/namespace binding is the only mitigation — design note, not a wire defect.
- RpIdStr prose "final label contains a letter" vs schema "letter-leading final label": rp_id is schema-validated and origin hosts must equal/suffix it, so no verdict impact.
- Nested `Credential.claims` / `Invocation.arguments` opaque-map skipping keyed on root type: these maps never appear nested in a wire object, so no misdetection.
- LocatorUri SSRF host check (numeric/octal/hex IPv4 forms, IPv4-mapped IPv6, `*.localhost`): rejected via strict `ipaddress` + alpha-leading final label; left to the origin/SSRF auditor.
- Ed25519 batch (cofactored) verification would accept what single verification rejects; prose pins the single cofactorless equation, so batch verifiers are simply non-conformant.
