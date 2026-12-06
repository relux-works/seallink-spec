<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

I couldn't save `FINDINGS.md` because the harness blocks subagents from writing report files, and I didn't try `FINDINGS.txt` for the same reason. The complete report is below.

# Slice H (`H-wire-crypto-registry`, clean-room): SealLink `v1.0.0-draft.22` @ `20750ef`

**Summary:** 9 findings (2 HIGH, 2 MEDIUM, 5 LOW) and 18 verified-clean checks. I read no `tools/*.py` or other implementation code.

The wire, crypto and registry text agrees with itself:
- All 210 rows I re-derived from the corpus match the vectors and the canonical NDJSON (185 core rows plus 25 primitive rows; 8 rows not derived).
- The 39 object types, 90 refusal codes and 10 registries agree across registries, schemas and prose.

The serious problems are in the conformance vectors, not the text:
- For four signature algorithms (`p256`, `ssh-ed25519`, `fido2-es256`, `fido2-eddsa`), no vector holds a well-formed but cryptographically invalid signature.
- No vector checks that the FIDO2 challenge matches the signing digest.
- So an implementation that skips these checks would pass 100% of the vectors, with byte-identical NDJSON, while accepting forged envelopes.

Two pieces of new draft.22 text are defective:
- **D22-FIX-08:** the "verbatim" RFC 9162 paraphrase in SPEC-05 inverts the power-of-two rule.
- **D22-FIX-14:** the attestation contract never defines its three tree digests.

To re-run everything: `bash audit-artifacts/draft22-cold-pre-rc1/work/H-wire-crypto-registry/run_all_H.sh` from the repo root (3 min 9 s measured, one process, venv Python). Logs go to `logs/`.

## 1. Scope & method

**Scope:**
- SPEC-01, and SPEC-00 §4 and §5.
- All 10 `registry/*.json` and all 15 `schemas/*.schema.json`.
- `conformance/schemas/{chainview,independent-verification}.schema.json` and `CONFORMANCE.md`.
- `vectors/wire-jcs-and-hashes.json`, `vectors/constraints-and-schemas.json`, and RUNNERS §5.1 and §5.3.
- Cross-reads needed to derive vector outcomes: SPEC-02 §5.2, SPEC-04 §3.2, SPEC-05 §6–7, SPEC-06 §6, SPEC-07 §3, PROFILE-artifact §3.2.

**Method (clean-room):**
- **`hlib.py`:** the 41-file corpus, an offline registry over all 17 schemas, Restricted JCS, and the three hashes.
- **`hcrypto.py`:** pure-Python BIP-340, strict low-S P-256, strict Ed25519, the 103-byte SSHSIG preimage, and X25519 checks. Self-tested against published BIP-340, RFC 8032 and RFC 6979 vectors.
- **`hwire.py`:** the SPEC-01 §7 pipeline (Steps 1–10) written from the text, plus the SPEC-01 §4.1 WebAuthn checks (strict CBOR, I-JSON clientData, origin).
- **Cross-engine regex check:** every regex compiled and probed in Python, Go RE2 (`go build`) and ECMA-262 (`node`).
- **Coverage analysis:** for each check, a copy of my verifier with only that check removed, re-run over every FIDO2 or signature entry in all 9 suites. `security-conformance.json` is parsed once per script.
- **Canonical NDJSON:** consulted only after derivation, for diagnosis.

## 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | Version labels in the 41 files; schema `$id`s | `check_versions_ids_refs.py` | 14/14 Markdown labels, RUNNERS line 1, 10/10 registry versions, 17/17 `$id = …/v1.0.0-draft.22/<path>`. Every `draft.22` string sits exactly at a position CONFORMANCE:66 normalises. Only 9 older `draft.N` mentions remain, all historical, in OPEN-QUESTIONS. |
| V2 | `$ref` resolution offline | same | 1,998/1,998 resolve to a corpus schema and valid pointer, with no nested `$id`. 104/104 vector `schema` pointers and 39/39 registry schema targets also resolve. |
| V3 | 39 object types: registry ↔ schema ↔ prose | `check_object_types.py` | Each type's const set is exactly its own type; the `signed` flag matches the envelope shape. `DeviceSignatureSet` appears exactly on the 6 types SPEC-01:123 allows; `guardian_approvals` exactly on the 4 ward types. Module tags match Step 7b. 23/23 signed types are ≥ 16,384 B; the 4 ward types are 131,072 B. `signer_roles` ⊆ key-roles. Every `seallink-*/N` token in the corpus is registered or reserved. |
| V4 | 90 refusal codes | `check_refusal_codes.py` | 90 unique; 90/90 cited in the 41 files and 90/90 used in vectors; 0 unregistered codes in vectors. The 8 `creates_closure` codes equal the `ClosureCause` enum minus `SINGLE_USE_CONSUMED`. |
| V5 | Registry parity (123 checks) | `check_registries.py` | Constraints: 7 predicates equal the `ConstraintPredicate` oneOf and the SPEC-01 §6.2 order. Actions: where-keys ⊆ args. Crypto: the 10 `mti_v1` ids equal SPEC-00 §5.1(6); 2 optional; 5 reserved. Locators: 12 forbidden schemes as in SPEC-01 9b.2; the 23 CIDRs cited in prose ⊆ the 38 registered. OP_RETURN: 0x01–0x14 contiguous, 0x06 reserved, ranges 0x15–0x1f and 0x20–0x2f, **0x0c 78 B (push 0x46)**, **0x13 82 B (0x4a)**, 0x0b 50 B, standard 42/74 B. Artifact and service types match their schemas. The `Uint64Str` regex equals [0, 2^64−1] on 5,633 samples. |
| V6 | SL-WIRE-005 and domain separation | `check_wire_text_invariants.py` | Exactly 4 `x-seallink-allow-lf` paths, none with a pattern. 350 regexes, none with lookaround. All 24 `H_tag` tags are registered or reserved, and the two sets are disjoint. The Step 9a and 9b.3 opaque-map lists are identical. |
| V7 | SPEC-01 regex-dialect claim | `check_regex_engines.py` | 350/350 compile in Python, RE2 and ECMA-262 (`u` flag). 0 non-newline divergences in `schemas/` and `registry/`; the trailing-newline case is note N-1. |
| V8 | Clean-room derivation of both suites | `run_wire_vectors.py` | **187 rows, 0 mismatches** against vector expectations; **0 diffs** against canonical NDJSON on the 185 suite rows. Covers JCS ±, the HTML golden, `clause_commitment`, `claim_obj`, 15 RFC 9162 cases, signature sets ±, `device_signature_algorithms` 5, ed25519 speccheck 6, fido2_wire_checks 21, journal 3, SSHSIG (stock `ssh-keygen` reports Good), x25519 9, and all constraints-and-schemas sections. |
| V9 | `artifact_and_log_primitives` | `run_wire_primitives_extra.py` | 25/25: target ids, fsverity ×4, `loc_type` frames ×6, log-entry digests, log ids ×2, PII disclosure, RFC 9162 tree, AuxPoW index ×6. |
| V10 | CONFORMANCE §4.1 OpenSSH golden | `check_attestation_golden.py` | The payload line plus newline has SHA-256 **`4dda6b71…c3b6`** and 11 fields, already in sorted-compact JCS form. `ssh-keygen -Y verify -f signers -I example-go@test.invalid -n seallink-rc-attestation-v1` reports **Good**. It correctly fails without the newline, with a flipped digit, with namespace `seallink-v1`, and with the wrong principal. The SSHSIG blob's namespace, hash and key all match. |
| V11 | Fields of the new schema | same + PoC | `repo_commit` is `^[0-9a-f]{40}$` with the newline guard. `tag` follows the semver pattern. `total_cases` is `PositiveUint53`, the NDJSON line count (RUNNERS:403). The schema is closed at all 4 levels; its 9 suite keys equal the 9 suites. |
| V12 | `seallink-member-entry/1` ≤ 8,192 B | `check_member_entry_cap.py` | The absolute schema maximum is **4,179 B** and is schema-valid. |
| V13 | SPEC-01:122 figures | inline / PoC | A 32-of-32 `SignatureSet` is exactly **8,932 B**; a 32-of-32 BIP-340 session-open is 9,412 B. |
| V14 | Type→byte-cap citations | `check_cap_citations.py` | **61/61** claims agree with the registry (41 in the 41 files; the rest in README, ADRs, guides and CHANGELOG). 2 non-claims excluded, e.g. ADR-035:13's historical draft.15 value. |
| V15 | FIDO2 rules that vectors do test | `poc_fido2_undiscriminated_musts.py` | UP, AT, extra authData bytes when ED=0, all CBOR rules except bignums, clientData BOM/depth/duplicate/unsafe-integer/surrogate, `crossOrigin`, `topOrigin`, origin. |
| V16 | Signature equations that vectors do test | `poc_sig_math_unexercised.py` | BIP-340 (4 `WIRE_SIGNATURE` cases) and Ed25519 (2 primitive vectors). Guardian-approval slot-bound digests verify on every positive entry. |
| V17 | Earlier draft.21 issues | — | M-4 (`log_entry_digests` input key) is fixed. L-13(c) (`repo_commit` regex) is fixed. |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| H-01 | HIGH | No vector holds a well-formed but invalid `p256`, `ssh-ed25519`, `fido2-es256` or `fido2-eddsa` signature. A verifier that never checks those signatures passes 100% of vectors with identical NDJSON. | SPEC-01:62, 64–66, 124, 243; CONFORMANCE:63–64 |
| H-02 | HIGH | 7 webauthn-fido2 MUSTs have no discriminating vector, including the challenge-to-digest binding. A verifier that ignores the challenge admits tampered payloads. | SPEC-01:77, 81, 84–86; CONFORMANCE:34, 63 |
| H-03 | MEDIUM | SPEC-05 §6 (v), new "verbatim RFC 9162" text from D22-FIX-08, inverts the power-of-two rule; read literally it refuses 4/5 positive proof vectors. | SPEC-05:195; RUNNERS:269 |
| H-04 | MEDIUM | The rc1 attestation's tree digests have no construction anywhere in the corpus, though implementers must sign them; the gate also checks `py_total`, which the closed schema forbids. | CONFORMANCE:65–67, 70, 74–77; SPEC-00:121; RUNNERS:403 |
| H-05 | LOW | FIDO2 session-open signer bounds are still mislabelled after D22-FIX-11: 26 minimal signers fit, not ≤ 23; Chrome's normal clientData fits 23, not ≤ 17. | SPEC-01:122; SPEC-06:179 |
| H-06 | LOW | The attestation contract has drifted from its new schema: no `go`/`rust` constraint, an engine-dependent `\s` regex, payload bytes not pinned, CHANGELOG says "10-field", OPEN-QUESTIONS is stale. | CONFORMANCE:68, 74–77; schema :32, :81–87, :142–149; OPEN-QUESTIONS:21; CHANGELOG:29 |
| H-07 | LOW | SPEC-01's descriptive lists disagree with schema and registry: `AvatarRef.bytes` is uint53 although SL-WIRE-008 says byte sizes use `uint64_str`; SL-WIRE-011's anchor list omits 0x01/0x02 assent anchoring. | SPEC-01:35–36, 47; card.schema.json:68; SPEC-05:59; opreturn-actions.json |
| H-08 | LOW | RUNNERS §5.1/§5.3 omit or misstate inputs the rows depend on: a phantom sub-section, an undocumented `prev_roster`, an undocumented `schema` pointer. | RUNNERS:269, 287, 311–313; SPEC-04:94 |
| H-09 | LOW | SPEC-01 §7 Step 2a (trailing bytes → `WIRE_JSON`) vs Step 2b (depth → `WIRE_SIZE`) is ambiguous, and no vector pins it. | SPEC-01:200–201 |

### H-01 (HIGH): four signature algorithms are never tested with a bad signature

**What the text requires**
- SPEC-01:62–66 define verification for each algorithm:
  - **`p256`:** "strict low-S … over pre-hashed `e`".
  - **`ssh-ed25519`:** "over the exact **103-byte** … `SSHSIG` preimage".
  - **`fido2-es256` / `fido2-eddsa`:** "Verifies over `SHA256(authenticator_data || SHA256(client_data_json))`".
- SPEC-01:124 (rule 3): every sig "MUST verify strictly against `digest` under the effective algorithm (including 103B `SSHSIG` framing … full `webauthn-fido2` checks …)". Step 9b.4 (SPEC-01:243) applies it.
- CONFORMANCE:64: the rc1 gate requires implementations to "pass **100%** … with byte-identical canonical NDJSON".

**What I tested**
- I collected 4,616 signature entries from cases that expect a refusal, plus 22 standalone primitive negatives.
- For each algorithm I ran a copy of my verifier that skips only the final signature equation. It keeps every encoding, range, low-S, small-order and WebAuthn check.

**What I found**

| Algorithm | Refusing cases the skip would flip | Why no vector catches it |
|---|---|---|
| `bip340` | 4 | caught |
| `ed25519` | 0 (but 2 primitive vectors) | caught by the primitives |
| `p256` | 0 | its only invalid entries are 2 high-S signatures (caught by the low-S check) and 1 off-curve key (refused earlier, `WIRE_KEY` at Step 9b.3) |
| `ssh-ed25519` | 0 | no invalid entries in any vector |
| `fido2-es256` | 0 | its 24 invalid entries all fail an earlier check |
| `fido2-eddsa` | 0 | its 1 invalid entry fails the UP check first |

**Consequence:**
- I retargeted the `owner_command_{p256_low_s,ssh_ed25519,ed25519}` payloads and kept their original signatures, and corrupted one signature byte in each FIDO2 vector.
- In all 5 demos the full verifier answers `REFUSE/WIRE_SIGNATURE` and the equation-skipping verifier answers `PASS`.

**PoC:** `poc_sig_math_unexercised.py`. Observed: `RESULT: CONFIRMED -- no vector holds a well-formed but cryptographically invalid signature for ['p256', 'ssh-ed25519', 'fido2-es256', 'fido2-eddsa']`.

**Fix:**
- Add, for each of these 4 algorithms, one negative signature set and one `security-conformance` case whose signature is well-formed (low-S, decodable R, S < L, valid WebAuthn fields) but made over a different digest.
- Add an SSHSIG signed under the wrong namespace.

### H-02 (HIGH): FIDO2 rules with no discriminating vector, including the challenge binding

**What the text requires**
- SPEC-01:86: `clientData.challenge == base64url_nopad(digest)`. This is the only link between a FIDO2 signature and the SealLink payload.
- SPEC-01:77: `authenticator_data[0:32] == SHA256(UTF8(rp_id))`.
- SPEC-01:85: `clientData.type == "webauthn.get"`.
- SPEC-01:81: authData extensions must be a deterministic RFC 8949 §4.2.1 CBOR map (which brings in preferred bignum encoding).
- SPEC-01:84: clientData must reject non-finite numbers (e.g. `1e9999`), noncharacters and non-object roots.

**What I tested**
- I re-verified all 116 FIDO2 entries in all suites (93 in `security-conformance.json`, 23 in `wire-jcs-and-hashes.json`). The count matches the raw `client_data_hex` occurrences.
- I then removed one rule at a time.

**What I found**
- Removing any of these 6 rules changes nothing: rpIdHash, bignum encoding, non-finite numbers, noncharacters, non-object root, `type`.
- Removing the challenge check changes one entry only, `d17-mut-fido2-ip-rp-id-refuse`. That case's payload was mutated without re-signing and is expected to be refused at Step 8 (`WIRE_MEMBER`), so its outcome does not change.
- `d18-m01-cbor-tag2-bignum-noncanonical-refuse` also carries an invalid signature, so a verifier without the bignum rule still outputs the expected `REFUSE/WIRE_SIGNATURE`.
- Concrete false admit: take `owner_command_fido2_es256`, change `target_executor` and `nonce`, keep the original assertion.
  - Full verifier: `REFUSE/WIRE_SIGNATURE`.
  - Challenge-blind verifier: `PASS`.

**PoC:** `poc_fido2_undiscriminated_musts.py`. Observed: `RESULT: CONFIRMED -- 7 SPEC-01 §4.1 MUST(s) have no discriminating vector: ['rpIdHash', 'CBOR-bignum', 'ij-nonfinite', 'ij-nonchar', 'ij-root', 'type', 'challenge']`.

**Fix:** add one correctly-signed negative per rule:
- a challenge for a different digest;
- an rpIdHash for another relying party;
- `type: "webauthn.create"`;
- `1e9999` in clientData;
- U+FDD0 in clientData;
- an array root;
- a tag-2 bignum below 2^64 with a valid signature.

### H-03 (MEDIUM): SPEC-05 §6 (v) inverts RFC 9162's power-of-two rule

**What the text says:** SPEC-05:195 (D22-FIX-08, titled "**Verbatim** RFC 9162 §2.1.4.2"): "initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`, folding remaining `proof[i]`".

**What RFC 9162 says:** the opposite. When `m` is a power of two, prepend `first_root`, so `fr = sr = first_root`; otherwise start from `proof[0]`.

**Scenario:** followed literally, the text refuses `pow2-2-in-5-pass`, `non-pow2-3-in-5-pass`, `non-pow2-5-in-7-pass` and `non-pow2-6-in-9-pass`; the RFC reading matches 15/15. The literal reading fails closed (no false admit), but it breaks valid catch-ups at all 5 consistency-proof sites.

**PoC:** `poc_rfc9162_init_inverted.py`. Observed: `RESULT: CONFIRMED -- SPEC-05 literal reading refuses 4 positive vector(s) …; RFC 9162 reading matches 15/15`.

**Fix:** swap the two branches of the parenthetical, and state that RFC 9162 prevails if the paraphrase ever disagrees.

### H-04 (MEDIUM): rc1 attestation digests are undefined in the corpus

**What the text requires**
- CONFORMANCE:74–77: every implementer signs an 11-field payload containing `normative_tree_sha256`, `normative_content_sha256`, `vectors_tree_sha256` and `live_traces_sha256`.
- CONFORMANCE:66–67 names these digests ("raw cycle-free", "release-label-normalized", "exact") but gives no construction.
- CONFORMANCE:70: `vectors_tree_sha256` must stay identical across the rc1 → v1.0.0 promotion.
- CONFORMANCE:65: the gate checks `py_total > 0`.

**What I found**
- 8, 9 and 11 sentences mention the three tree digests; none defines one. Undefined:
  - the file list and order, path encoding, framing, and the normalisation placeholder;
  - the meaning of "cycle-free";
  - whether `vectors/RUNNERS.md` (a normative file inside `vectors/`) is in the vectors tree.
- Five reasonable constructions over the 41 files give five different digests. Two conforming implementers therefore cannot agree on, or check, the values they sign.
- If the vectors tree does include RUNNERS.md, a promotion that changes only release labels alters it under all 5 constructions, contradicting CONFORMANCE:70.
- Promotion also leaves `"version": "1.0.0-rcN"` inside all 9 vector files of the final release.
- `py_total` cannot occur in the closed schema.

**PoC:** `poc_attestation_digests_undefined.py`. Observed: `RESULT: CONFIRMED -- no construction specified for ['normative_tree_sha256', 'normative_content_sha256', 'vectors_tree_sha256']; 5 plausible 41-file constructions give 5 different digests; RUNNERS-inclusive vectors digest changes on label-only promotion (5/5); py_total not in schema`.

**Fix:**
- Define each digest normatively, e.g. SHA-256 of a sorted `"<sha256>  <path>\n"` manifest over an explicit file list, with an explicit placeholder.
- State whether RUNNERS.md is in the vectors tree.
- Remove `py_total` or add it to the schema.
- This completes draft.21 L-13(a), which was only partially fixed.

### H-05 (LOW): FIDO2 session-open bounds still mislabelled

**What the text says:** SPEC-01:122 and SPEC-06:179: "`<= 23` minimal / `<= 17` typical Chrome `crossOrigin:false` … ~580–690 B per entry".

**What I measured** (minimal 454 B payload, every envelope schema-valid):

| Scenario | Signers that fit in 16,384 B | Bytes per entry |
|---|---|---|
| Smallest legal: `rp_id` `a.b`, `fido2-eddsa`, no `crossOrigin` | **26** (exactly 16,384 B) | 541 |
| Chrome's normal `crossOrigin:false` clientData, 11-char `rp_id` | **23** | 599 |
| Chrome's randomly injected extra member | 17 | 817 |

The text attaches draft.21's numbers to the wrong scenarios, and the stated per-entry range covers neither the minimal case (541 B) nor the case that gives 17 (817 B). This is draft.21 L-6 reworded, not fixed.

**PoC:** `poc_fido2_session_open_bound.py`. Observed: `RESULT: CONFIRMED -- smallest legal FIDO2 signers: 26 fit …; Chrome crossOrigin:false … 23 fit …; the '<= 17' figure needs 817 B entries …`.

**Fix:** restate as "≤ 26 minimal, 23 standard, 17 with Chrome's injected member (~541–845 B per entry)".

### H-06 (LOW): attestation contract drift

- **(a) Language not constrained.** CONFORMANCE:77 says `"<go|rust>"` and CONFORMANCE:68 requires distinct Go and Rust principals. The schema's `language` is a free pattern (lines 81–87) and `implementations` has no uniqueness rule (142–149), so manifests with `[go, go]` or `[go, python]` validate.
- **(b) `\s` differs by engine.** `PrincipalStr` `^[^\s]+$` (line 32) accepts NBSP, U+2028 and vertical tab under Go RE2 but rejects them under Python and ECMA-262.
- **(c) Payload bytes not pinned.** §4.1 says "sorted compact JSON", not RFC 8785/JCS. A `toolchain` with non-ASCII characters or `<>&` gives 3 different signed byte strings under common serializers.
- **(d) Field count.** CHANGELOG:29 says "10-field"; there are 11.
- **(e) OPEN-QUESTIONS stale.** OPEN-QUESTIONS:21 omits the new schema and `normative_content_sha256`.

**PoC:** `poc_iv_schema_drift.py`. Observed: `RESULT: CONFIRMED -- attestation-contract drift a-e observed`.

**Fix:**
- Make `language` an enum `{go, rust}` and require both via `contains`.
- Replace `\s` with an explicit ASCII class.
- Mandate Restricted JCS plus a trailing newline for the payload.
- Sync CHANGELOG and OPEN-QUESTIONS.

### H-07 (LOW): SPEC-01 descriptive lists out of sync

- **Byte sizes:**
  - SPEC-01:35–36 say byte sizes use `uint64_str` and that the wrong form "MUST refuse … `WIRE_MEMBER`".
  - `card.schema.json:68` types `AvatarRef.bytes` as an integer, so `"bytes":"1234"` is refused.
  - Every other byte-size field in the schemas is `Uint64Str`.
- **Anchor list:**
  - SL-WIRE-011 (SPEC-01:47) lists content-address anchoring as `0x04, 0x09, 0x0d, 0x0f, 0x11, 0x12, 0x14`.
  - SPEC-05:59 also commits `content_addr(assent/1)` via 0x01/0x02.
  - The registry's machine-readable `commitment` fields for 0x01/0x02 omit that alternative.
- **PoC:** `poc_wire_prose_registry_drift.py` (CONFIRMED).
- **Fix:** align `AvatarRef.bytes` with SL-WIRE-008 (or carve it out), and list 0x01/0x02 in SL-WIRE-011 and the registry.

### H-08 (LOW): RUNNERS §5.1/§5.3 gaps

- **(a) Phantom sub-section.**
  - RUNNERS:287 lists an `artifact_and_log_primitives.rfc9162_consistency_proofs[]` sub-section.
  - The data has no such sub-section; the cases exist only at the top level (RUNNERS:269).
  - This is draft.21 L-3 half-fixed.
- **(b) Undocumented `prev_roster`.**
  - The fixture `orig-disposer-rotation-forbids-retain-active` depends on a `prev_roster` object that RUNNERS never mentions.
  - With it: `CHAIN_SCRIPT_UNSUPPORTED`, as expected. Without it: `PASS`.
  - SPEC-04:94 does say the rule is "relative to the previous roster revision".
- **(c) Undocumented `schema` pointer.**
  - 5 of the 10 `negative_schema_fixtures` are untyped sub-schema objects.
  - Run through SPEC-01 §7 they stop at Step 6 with `WIRE_TYPE`. Only validating against the fixture's undocumented `schema` pointer gives the expected `WIRE_MEMBER`.
- **PoC:** `poc_runners_5x_drift.py` (CONFIRMED).
- **Fix:** delete RUNNERS:287, document `prev_roster`, and state that these fixtures are validated against `fixture.schema`.

### H-09 (LOW): Step 2a vs 2b precedence

- **The ambiguity:** Step 2a (SPEC-01:200) refuses leading or trailing bytes with `WIRE_JSON` before Step 2b (SPEC-01:201) scans depth (> 16 → `WIRE_SIZE`). Finding trailing bytes needs a structural scan, and the text doesn't say whether 2a works on bytes or structure.
- **Probes:**
  - `{"a":1}` followed by 17 `[` and 17 `]` gives `WIRE_JSON` under one reading and `WIRE_SIZE` under another.
  - A second probe gives `WIRE_JSON` / `WIRE_SIZE` / `WIRE_SIZE` across three readings.
  - The only trailing-bytes vector is depth 1.
- **PoC:** `poc_step2_trailing_depth_ambiguity.py` (CONFIRMED, 2 probes disagree).
- **Fix:** define 2a as byte-level only, so trailing data is reported as `WIRE_JSON` by the 2c parse after 2b; add one vector.

## 4. Notes (unconfirmed or informational)

- **N-1: Python `$` matches before a final newline.** 144 patterns therefore diverge from RE2 and ECMA on `"X\n"`. This can't reach the wire: Step 4d rejects newlines outside the 4 allow-listed fields (none of which has a pattern), and the schemas add `not:"\n"` guards. 35 `$`-anchored patterns lack the guard; none of them can receive a newline on the wire.
- **N-2: fsverity defined only by reference.** The fsverity tree layout (a one-block file's root is that block's hash; 128-hash packed levels) is defined only by reference to Linux. A literal "Merkle root over blocks" implementation fails `fsverity-13b`. It is derivable from the Linux reference and pinned by 4 vectors.
- **N-3: worst-case figures not re-measured.** SPEC-01:122's "13118–13200 B" worst-case envelopes were not re-measured here; draft.21 measured 13,044–13,118 B, all within the cap.
- **N-4: Ed25519 equation covered only by primitives.** `sigset-ed25519-tampered-sig` corrupts R so it no longer decodes, so the Ed25519 equation is covered only by the standalone primitive vectors.
- **N-5: rows not derived here.** I did not derive 8 rows: `salted_set_merkle_construction` ×5, `smt256_*` ×2, `auxpow_parent_is_auxpow_reject` ×1. They belong to the SPEC-03, SPEC-05 and PROFILE-artifact slices.
- **N-6: stale signatures in mutated-payload vectors.** Several mutated-payload vectors keep stale signatures. They are valid Step 8 tests but add no signature coverage.

## 5. Files created

All in `audit-artifacts/draft22-cold-pre-rc1/work/H-wire-crypto-registry/`.

**Libraries:**
- `hlib.py`
- `hcrypto.py`
- `hwire.py`
- `schema_ub.py`, copied from draft.21 slice B
- `cgrep.py`

**Checks:**
- `check_versions_ids_refs.py`
- `check_object_types.py`
- `check_refusal_codes.py`
- `check_registries.py`
- `check_wire_text_invariants.py`
- `check_regex_engines.py`, with `regex_engines/{main.go,go.mod,run.js}`; the Go binary is rebuilt on demand
- `check_attestation_golden.py`
- `check_member_entry_cap.py`
- `check_cap_citations.py`
- `run_wire_vectors.py`
- `run_wire_primitives_extra.py`

**PoCs:**
- `poc_sig_math_unexercised.py` (H-01)
- `poc_fido2_undiscriminated_musts.py` (H-02)
- `poc_rfc9162_init_inverted.py` (H-03)
- `poc_attestation_digests_undefined.py` (H-04)
- `poc_fido2_session_open_bound.py` (H-05)
- `poc_iv_schema_drift.py` (H-06)
- `poc_wire_prose_registry_drift.py` (H-07)
- `poc_runners_5x_drift.py` (H-08)
- `poc_step2_trailing_depth_ambiguity.py` (H-09)

**Runner:** `run_all_H.sh`. Each PoC prints a `RESULT:` line and exits 0 when confirmed.

**Logs (`logs/`):**
- `*.log` and JSON measurements
- `attest_golden/`: the signers, payload and signature files used for `ssh-keygen`
- `sshsig_vector/`
- `run_all_H.log`: the full run, 3 min 9 s

Nothing outside this work directory was modified.
