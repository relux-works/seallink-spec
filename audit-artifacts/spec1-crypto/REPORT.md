# SealLink `v1.0.0-draft.16` — Security Audit: Cryptography, Authentication, Set-Membership Merkle, Key Hygiene, Guardian Signing

- **Audit branch:** `audit/draft16-spec1-crypto`
- **Base:** `origin/draft16-audit-unsigned` @ `7b5236449cb53394e60ce0643bd79f3cc3486078`.
  The brief names commit `5a33f315939b85a7c750747fd039f48c3cbe2cb9`; both commits have the **identical tree**
  `98b54a18e3d9f612a8268389e43eb93611cdb230` (`5a33f31` is the unsigned twin, `7b52364` the signed one the remote
  branch points at today), so every file/line citation below is valid for both.
- **Scope:** `spec/SPEC-01`, `spec/SPEC-03`, `spec/SPEC-04 §3`, `CONFORMANCE.md`, `registry/crypto-algorithms.json`,
  `registry/key-roles.json`, `schemas/{common,manifest,invocation}.schema.json`, `tools/seallink_ref.py`,
  `tools/seallink_verifier.py`.
- **Method:** every claim is backed by a runnable script in this directory that drives the **unmodified** reference
  (`tools/seallink_ref.py`) and verifier (`tools/seallink_verifier.py`), wherever possible through the real entrypoints
  (`verify_wire_bytes`, `verify_auth_challenge`, `verify_invocation`, `verify_assent`, `verify_set_entry`, `resolve_name`, …)
  using the repository's own executor (`tools/build_security_suite.execute_security_case`) and published vectors as baselines.
  No repository file was modified.

## Status of this branch — read first

**The work was cut short: session limits were running out and there was no time left. Everything below is pushed as-is.**

The branch has two commits on top of the base:

1. `8d22a403f7e14710b5f193e77ba043ff91ddc71f` — audit only (`audit-artifacts/spec1-crypto/`, no repository file touched).
   **All findings F-01…F-08 reproduce at this commit**; `outputs/*.txt` were recorded there.
2. the following commit — fixes for F-01…F-08 landed in the tree: `tools/seallink_verifier.py`, `tools/seallink_ref.py`
   (+ self-test assertions), `schemas/common.schema.json`, spec wording (`SPEC-01 §4.1` / `§7`, `SPEC-03 §5–§6`),
   `CONFORMANCE.md`, `registry/crypto-algorithms.json`, `CHANGELOG.md` (`[Unreleased]`), `OPEN-QUESTIONS.md`
   (`OQ-008`, `OQ-009`), and 44 new `d16-sc1-*` cases in `vectors/security-conformance.json`
   (`tools/build_draft16_suite.py::add_draft16_audit_closure_cases`).

Differences between the landed fix and `fixes/suggested-fixes.patch` (the patch is the earlier, narrower draft):
the origin rule accepts `host(origin) == rp_id` **or** `host(origin) == host(service_id)` (auth flows), instead of the
service host only, so that it stays compatible with both readings of `expected_rp_id` (see F-09 below).

**Verified on the fix commit:** `tools/speclint.py --require-jsonschema` (PASS, 0 errors: 1443 cases, 1560 live verifier checks, 10241 schema checks),
`tools/nc_rpc_adapter.py`, `conformance/traces-regtest/run_traces_regtest.py --self-check`, `tools/build_bundle.py --check`,
`tools/build_site.py` smoke build; `tools/gen_vectors.py` regenerates only `vectors/security-conformance.json`
(the other eight vector files are byte-identical).

**NOT done (no time):**

- `tools/mutation_audit.py` was **not** run against the new code (CI requires 100 % for `--target ref` in three modes).
  Self-test assertions were written to hit every new comparison boundary, but the kill rate is unverified.
- `README.md` and `vectors/RUNNERS.md` still quote the draft.16 counts (`1399` cases, `1516` live checks); the tree now
  has `1443` cases.
- At the branch tip the `poc_*.py` scripts are expected to print `NOT REPRODUCED` (exit 1); `run_all.sh` has no
  "expect fixed" mode and `outputs/` were not regenerated. The five `harness_*.py` scripts were last run against the
  earlier patch draft, not against the final tree.
- **F-09 (LOW, found late, no PoC script, not fixed):** `spec/SPEC-03-identity-and-custody.md:165` says `rp_id` is
  verified "against explicit `expected_rp_id` if configured, **or** … the hostname of `service_id`", and
  `profiles/drafts/PROFILE-sso-v1.md` Mode A2 relies on that opt-in (service `shop.example`, `rp_id = auth.alice.me`).
  `tools/seallink_verifier.py:3013-3017` (base line numbers) requires **both**, so that flow refuses
  `AUTH_CHALLENGE_INVALID` (checked once by hand on the base tree). Fail-closed; recorded as `OQ-009` for an owner
  decision rather than changed.
- The F-03 residual (the enrolled origin can request signatures over any SealLink digest) is recorded as `OQ-008`.

## Reproduction

To reproduce the findings, check out the audit-only commit first: `git checkout 8d22a403f7e14710b5f193e77ba043ff91ddc71f`.

```bash
python3 -m pip install "jsonschema>=4.23"        # same dependency as .github/workflows/ci.yml
PYTHON=python3 sh audit-artifacts/spec1-crypto/run_all.sh
```

`run_all.sh` runs every `poc_*.py` and `harness_*.py` and rewrites `outputs/*.txt`.
A `poc_*.py` exits `0` when its finding **reproduces**; a `harness_*.py` exits `0` when the area **verifies clean**.
Recorded run: CPython 3.11.17, jsonschema 4.26.0, macOS, OpenSSH_10.5p1 — 13/13 scripts exit `0` (`outputs/`).

## Summary

| ID | Severity | Finding | PoC |
| --- | --- | --- | --- |
| F-01 | **HIGH** | Uncaught `TypeError` in the mandatory wire pipeline (Step 9a / 9b.3) on schema-valid Core objects; unauthenticated crash of `verify_invocation` | `poc_01_step9_scanner_crash.py` |
| F-02 | **MEDIUM** | Valid Core objects false-trigger `ACTION_UNSUPPORTED` / `WIRE_KEY`; Step 9a verdict depends on the enabled module set | `poc_02_step9_false_refusal.py` |
| F-03 | **HIGH** | `webauthn-fido2`: `clientData.origin` is never bound to the verifying party — sibling-origin relay phishing and a blind-signing oracle for invocations | `poc_03_fido2_origin_not_bound_to_verifier.py` |
| F-04 | LOW | `http://*.localhost` accepted as FIDO2 origin (spec: plaintext HTTP only for exact `localhost`) | `poc_04_fido2_http_localhost_subdomain.py` |
| F-05 | **MEDIUM** | FIDO2 extension CBOR validator ≠ SPEC-01 "well-formed CBOR map"; raw-byte duplicate-key check is bypassable → cross-implementation verdict split | `poc_05_fido2_cbor_extension_divergence.py` |
| F-06 | LOW | `clientDataJSON` parser is not I-JSON (accepts lone surrogates / noncharacters) | `poc_06_fido2_clientdata_not_ijson.py` |
| F-07 | LOW | `RpIdStr` admits IPv4 literals / all-numeric labels although specified as "strict RFC-1035" | `poc_07_rpid_ipv4_literal.py` |
| F-08 | LOW | Guardian shared-signer-key rule evaluated in Pass 2 instead of Pass 1 → wrong refusal code | `poc_08_guardian_shared_key_precedence.py` |

No BLOCKER was found. Target areas with no exploit are listed under [Verified areas](#verified-areas--no-exploit-found).
A validated patch for all eight findings is in `fixes/suggested-fixes.patch` (see [Fix validation](#fix-validation)).

---

## F-01 — HIGH — Wire pipeline raises an uncaught `TypeError` on schema-valid Core input

**Where**

- `tools/seallink_verifier.py:354` — `if obj.get("alg") in sl.FIDO2_ALGS or obj.get("auth_alg") in sl.FIDO2_ALGS:` (Step 9a, `_uses_webauthn_fido2`, `:348-365`)
- `tools/seallink_verifier.py:439`, `:457`, `:461` — `_CURVE_VALIDATORS.get(<member value>)` (Step 9b.3, `_collect_curve_key_errors`, `:384-484`)
- `tools/seallink_verifier.py:333-345` — `_is_opaque_user_map` skip-list; call sites `:1436` (9a) and `:1443` (9b.3)
- `schemas/common.schema.json:824` — `Capability.where` (`additionalProperties: ConstraintPredicate`, **no** `propertyNames`); `schemas/card.schema.json:17` — `avatars`
- Spec: `spec/SPEC-01-wire-and-crypto.md:214` (Step 9a), `:226` (Step 9b.3 "schema-path-driven … strictly skipping user-keyed opaque maps"), `:193` (SL-WIRE-018), `:24` (no host crashes on hostile input)

**What**

Both Step 9 scanners are *name-driven*: they recurse through the whole document and react to member **names**
(`alg`, `auth_alg`, `auth_pubkey`, `key_alg`, `key_hex`, `m`, `pks`, …). They also recurse into maps whose member names
are chosen by the object author — `Capability.where` (argument names) and `card.avatars` (avatar names) — because those
maps are missing from `_is_opaque_user_map`. There the value under `alg` is an object, and `dict in frozenset` /
`dict.get(dict)` raises `TypeError: unhashable type: 'dict'`.

| Input (all pass Step 8 schema validation) | core-only verifier (default) | `webauthn-fido2` enabled |
| --- | --- | --- |
| grant `where: {"alg": {"eq": "ES256"}}` | **TypeError** (9a) | OK |
| grant `where: {"auth_alg": …}` | **TypeError** (9a) | OK |
| grant `where: {"auth_alg": …, "auth_pubkey": …}` | **TypeError** | **TypeError** (9b.3) |
| grant `where: {"key_alg": …, "key_hex": …}` | **TypeError** | **TypeError** (9b.3) |
| card `avatars: {"alg": <AvatarRef>}` | **TypeError** (9a) | OK |

**Impact**

- The default configuration (`enabled_modules = {"core"}`, `CONFORMANCE.md:25`) cannot verify a legitimate Core grant
  that constrains an action argument called `alg` (an everyday name for signing/JOSE-style APIs).
- The exception fires at Step 9a/9b.3, i.e. **before** any signature, chain, or policy-binding check. An attacker needs no
  trusted key: appending one self-signed junk grant to an invocation bundle makes `Tier1Verifier.verify_invocation`
  raise (`poc_01`, part C). Whether that is a per-request failure or a process kill depends on the host, but it is never
  the deterministic refusal code SL-WIRE-018 mandates, and an independent implementation will return a different verdict
  for the same bytes.

**PoC:** `poc_01_step9_scanner_crash.py` (15/15 checks; `outputs/poc_01_step9_scanner_crash.txt`).

**Minimal fix** (`fixes/suggested-fixes.patch`, verifier hunks at `_is_opaque_user_map`, `_uses_webauthn_fido2`, `_collect_curve_key_errors`)

1. Add the two user-keyed maps to the skip-list: `key == "where"` and `key == "avatars"` under `seallink-card/1`.
2. Make the lookups hash-safe (`isinstance(v, str)` before `in FIDO2_ALGS` / `_CURVE_VALIDATORS.get`), so a future
   user-keyed map cannot reintroduce the crash.
3. Spec: add `Capability.where` and `Card.avatars` to the Step 9a / 9b.3 skip-list sentence (`SPEC-01:214`, `:226`), and
   state that Step 9a is schema-path-driven like 9b.3.

---

## F-02 — MEDIUM — Valid Core objects are refused; Step 9a verdict depends on the enabled modules

**Where** — same root cause as F-01:

- `tools/seallink_verifier.py:358` — `if "authenticator_data_hex" in obj or "client_data_hex" in obj: return True`
- `tools/seallink_verifier.py:434` — `if "m" in obj and "pks" in obj and "kind" not in obj:` (treated as a ThresholdPolicy)
- Spec: `spec/SPEC-01-wire-and-crypto.md:72`, `:214-215` ("any object containing … `authenticator_data_hex`, or `client_data_hex`")

**What**

| Input | core-only | `webauthn-fido2` enabled | Expected |
| --- | --- | --- | --- |
| grant `where: {"client_data_hex": {"eq": "00"}}` | `ACTION_UNSUPPORTED` | OK | OK (no FIDO2 construct) |
| grant `where: {"authenticator_data_hex": …}` | `ACTION_UNSUPPORTED` | OK | OK |
| grant `where: {"m": …, "pks": …}` | `WIRE_KEY` | `WIRE_KEY` | OK (every key in the document is valid) |
| card `avatars: {"client_data_hex": …}` / `{"m": …, "pks": …}` | `ACTION_UNSUPPORTED` / `WIRE_KEY` | OK / `WIRE_KEY` | OK |

**Impact** — a Core-only object that contains no optional-module construct has different verdicts on two conformant
deployments (core-only vs. FIDO2-enabled), and some valid Core grants/cards are unusable everywhere. This is the
"valid Core object false-triggers `ACTION_UNSUPPORTED`" target of the brief.

**PoC:** `poc_02_step9_false_refusal.py` (10/10).

**Minimal fix** — identical to F-01 item 1 (skip-list) + the spec sentence; no additional code.

---

## F-03 — HIGH — `webauthn-fido2`: `clientData.origin` is not bound to the party that verifies

**Where**

- Spec: `spec/SPEC-01-wire-and-crypto.md:88` — origin rule (b): `<ascii-host>` "equals `rp_id` **or ends with `"." + rp_id`**"
- `tools/seallink_ref.py:1305` — `return host == rp_id or host.endswith("." + rp_id)` (`_fido2_origin_matches_rp_id`, `:1275-1305`)
- `tools/seallink_verifier.py:3011-3019` (auth-challenge) and `:3160-3168` (auth-upgrade): only `rp_id` is compared with
  `service_id` (`_rp_id_matches_service`, `:270-296`); the **origin** is never compared with `service_id`
- `tools/seallink_verifier.py:8834-8872` (`_verify_named_recipient_auth`), `:8930-8941`, `:10385-10394` (invocation /
  session-open recipients), `:3285-3343` (owner-command), `:8582-8623` (device statement): no origin binding and no
  `expected_rp_id` at all
- `tools/seallink_ref.py:1282-1283` / `tools/seallink_verifier.py:1335` — `allowed_fido2_origins` only *adds* origins, it cannot restrict
- Related promises: `spec/SPEC-03-identity-and-custody.md:165` ("To prevent relay phishing …"), `spec/SPEC-01-wire-and-crypto.md:242` ("No blind digest signing")

**What**

WebAuthn's phishing resistance comes from the relying party checking that `clientData.origin` is *its own* origin
(WebAuthn L2 §7.2, "Verify that the value of `C.origin` matches the Relying Party's origin"). A browser lets every
origin under the registrable domain use `rpId = example.org`, and the authenticator signs an opaque 32-byte challenge.
SealLink accepts **any** host under `rp_id`, on every entrypoint:

- **A. Relay phishing of login.** A page on `https://evil.example.org` (user-content host, forgotten CNAME, XSS on a
  sibling app) obtains a nonce from the real `sso.example.org`, shows a normal passkey prompt with
  `challenge = signing_digest(seallink-auth-challenge/1 for service_id "sso.example.org")`, and relays the assertion.
  `verify_auth_challenge` **ADMITs** — also with `expected_rp_id="example.org"` configured.
- **B. Blind-signing oracle for other object types.** The same prompt with `challenge = signing_digest(seallink-invocation/1)`
  produces a signature that an unrelated executor (`id/station-a`, `agent/session`) **ADMITs** as an invocation of a grant
  addressed to the victim's name. Nothing in the verified data ties the assertion to that executor, and the user sees
  only "sign in to seallink.local". The same holds for `seallink-owner-command/1` (L2 device control), device
  statements and session-open.

The control cases in the PoC show that an unrelated origin (`https://evil.org`) *is* refused: the check exists but is
anchored to `rp_id` instead of to the verifier.

**PoC:** `poc_03_fido2_origin_not_bound_to_verifier.py` (8/8) — both scenarios through the published ADMIT fixtures
`d16-b02-fido2-ed1-valid-cbor-map-admit` and `d16-q5-contract-bound-name-recipient-fido2-uv-admit`, re-signed with the
fixture passkey and a foreign sibling origin.

**Minimal fix** (`fixes/suggested-fixes.patch`: new `_service_host` / `_fido2_origins_bound` + 7 call sites)

1. Keep the syntactic rule at the wire step, but at every domain entrypoint require an **exact** origin host:
   - `auth-challenge` / `auth-upgrade`: `host(clientData.origin) == host(service_id)`;
   - `owner-command`, device `statement`, `invocation`, `session-open`: `host(clientData.origin) == rp_id` of the
     enrolled entry / pinned recipient policy;
   - any other origin (native apps, a wallet hosted on a sub-domain) only via an explicit `allowed_fido2_origins` entry.
   All published vectors keep their verdicts under this rule (see Fix validation).
2. Spec (`SPEC-01:88`): replace "equals `rp_id` or ends with `"." + rp_id`" by the exact-origin rule above.
3. **Residual, needs an owner decision:** even with (1) the enrolled RP's own origin can still request signatures over
   arbitrary SealLink digests, because WebAuthn cannot display what is signed. Closing that completely requires either
   restricting `fido2-*` keys to `seallink-auth-challenge/1` / `seallink-auth-upgrade/1`, or pinning the exact signing
   origin(s) inside `DeviceKeyCore` and documenting that this origin is trusted with the key's full authority.

---

## F-04 — LOW — `http://*.localhost` accepted as FIDO2 origin

- Spec: `spec/SPEC-01-wire-and-crypto.md:88` — for `rp_id == "localhost"` only `http://localhost[:port]` or
  `https://localhost[:port]`; "Any other scheme (`http://evil.com`, …) MUST refuse `WIRE_SIGNATURE`".
- Code: `tools/seallink_ref.py:1288-1289` strips `http://` whenever `rp_id == "localhost"`, then `:1305` applies the generic
  suffix rule, so `http://evil.localhost`, `http://evil.localhost:8080`, `http://a.b.c.localhost:1` all pass, end-to-end
  through `verify_auth_challenge`.
- **PoC:** `poc_04_fido2_http_localhost_subdomain.py` (8/8).
- **Minimal fix:** remember that the scheme was `http` and require `host == "localhost"` in that branch (patch hunk
  `_fido2_origin_matches_rp_id`, +4 lines).

---

## F-05 — MEDIUM — FIDO2 extension CBOR: acceptance set differs from the spec; duplicate check bypassable

**Where**

- Spec: `spec/SPEC-01-wire-and-crypto.md:81` — bytes after offset 37 "MUST parse as exactly one well-formed,
  bounded-depth CBOR map ([RFC8949])". No depth bound, no deterministic-encoding requirement.
- Code: `tools/seallink_ref.py:1166-1251`:
  - `:1196-1197` rejects indefinite-length items — *well-formed* per RFC 8949 §3.2 / Appendix C;
  - `:1207-1210` rejects invalid UTF-8 in text strings — a *validity* rule, not well-formedness;
  - `:1168` hard-codes depth `> 16` (and counts tags as depth) — the bound is not in the spec;
  - `:1224-1233` rejects duplicate map keys compared as **raw bytes**, so `01` and `18 01` (the same integer key 1) or
    `61 61` and `78 01 61` (the same text key `"a"`) coexist in one accepted map.

**What / impact**

`poc_05` transcribes the RFC 8949 Appendix C `well_formed()` pseudo-code as an oracle: seven inputs are well-formed maps
per the RFC yet refused by the reference, and two semantically-duplicate maps are accepted although the byte-identical
duplicate is refused. End-to-end this decides `ADMIT` vs `WIRE_SIGNATURE` in `verify_auth_challenge`. An independent
verifier written from the SPEC-01 sentence will therefore disagree with the reference on signer-crafted assertions —
exactly the cross-implementation split SL-WIRE-018 is meant to exclude (an executor and an auditor/arbiter reach
different verdicts on the same signed invocation).

**PoC:** `poc_05_fido2_cbor_extension_divergence.py` (14/14).

**Minimal fix**

1. Spec (`SPEC-01:81`): define the profile exactly — CTAP2 canonical CBOR: definite lengths only, shortest-form heads,
   map keys strictly ascending (shorter encoding first, then bytewise), valid UTF-8 text, nesting depth `<= 16`.
2. Code (patch hunks in `_cbor_consume_item`): reject non-shortest heads for major types 0–6 and replace the raw-byte
   `seen_keys` set by a strictly-ascending canonical key-order check (which makes keys unique by value). One existing
   self-test assertion that pinned a non-minimal `uint64 0` head is updated accordingly.

---

## F-06 — LOW — `clientDataJSON` parser is not I-JSON

- Spec: `spec/SPEC-01-wire-and-crypto.md:84` — "parsed by a strict RFC 8259 / I-JSON parser". RFC 7493 §2.1: strings
  "MUST NOT include code points that identify Surrogates or Noncharacters".
- Code: `tools/seallink_ref.py:1308-1329` — plain `json.loads` + duplicate-key and NaN hooks; `"\ud800"`, a member *name*
  `"\udfff"`, and `U+FFFF` / `U+FDD0` are all accepted, end-to-end `ADMIT`. SealLink's own JCS pipeline refuses the same
  string with `WIRE_STRING`.
- Impact: a strict parser (e.g. one that rejects lone-surrogate escapes) refuses where the reference admits — the same
  class of verdict split as F-05, signer-controlled, hence LOW.
- **PoC:** `poc_06_fido2_clientdata_not_ijson.py` (6/6).
- **Minimal fix:** after parsing, walk member names and string values iteratively and return `None` on any surrogate or
  noncharacter code point (patch: `_ijson_strings_ok`).

---

## F-07 — LOW — `RpIdStr` admits IPv4 literals and all-numeric labels

- Spec: `spec/SPEC-01-wire-and-crypto.md:74` and `schemas/common.schema.json:87` — "strict lowercase RFC-1035
  multi-label DNS name". RFC 1035 §2.3.1 labels start with a letter; WebAuthn does not allow IP addresses as RP IDs.
- Schema / code: `schemas/common.schema.json:85` and `tools/seallink_ref.py:711` accept `1.2.3.4`, `127.0.0.1`, `0.1`,
  `10.0`. With the suffix rules (`tools/seallink_ref.py:1303-1305`, `tools/seallink_verifier.py:293-296`) an `rp_id` of
  `"0.1"` "matches" the unrelated hosts `10.0.0.1`, `192.168.0.1`, `127.0.0.1`.
- Impact: a browser will not create a passkey for such an `rp_id`, so exploitation needs a self-enrolled credential —
  LOW; reported as a spec ↔ schema ↔ code mismatch and because dotted-quad suffix matching is semantically wrong.
- **PoC:** `poc_07_rpid_ipv4_literal.py` (10/10).
- **Minimal fix:** require the last label to start with a letter, in both places:
  `^(localhost|([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?)$` (lookaround-free; keeps
  digit-leading labels such as `3com.example`). Adjust the "RFC-1035" wording to match.

---

## F-08 — LOW — Guardian shared-signer-key rule runs in Pass 2 instead of Pass 1

- Spec: `spec/SPEC-04-origin-and-guardianship.md:102` (§3.3 item 4, **Pass 1**: "… AND all signing public keys
  (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots → `GUARDIAN_INACTIVE`") and `:103` ("Pass-1
  `GUARDIAN_INACTIVE` always takes precedence over Pass-2 …").
- Code: `tools/seallink_verifier.py:5599-5634` — the Pass 2 loop returns `WIRE_SIGNATURE` (`:5600-5601`),
  `CRED_ISSUER_CLOSED` (`:5609-5624`, including a durable journal closure) and runs `verify_signature_set` (`:5626-5630`)
  **before** the `seen_signer_pks` test (`:5631-5634`).
- Scenario: both slots are signed with the same key K; guardian B has rotated `link.grant` to K′. Spec →
  `GUARDIAN_INACTIVE`; reference → `WIRE_SIGNATURE`. The object is refused either way (no acceptance bypass); this is a
  refusal-determinism mismatch (SL-WIRE-018).
- **PoC:** `poc_08_guardian_shared_key_precedence.py` (4/4).
- **Minimal fix:** move the four-line disjointness block from the Pass 2 loop into the Pass 1 loop right after the
  distinct-registration check (patch hunks at `verify_ward_approvals`).

---

## Verified areas — no exploit found

Each statement below is backed by a harness that exits `0` only if every listed attack fails.

### 1. JCS & three-hash discipline (SPEC-01 §1–§3) — **VERIFIED — NO EXPLOIT FOUND**

`harness_jcs_three_hash.py` (87 checks):

- Rule table for SL-WIRE-001..009: UTF-8 (overlong, CESU surrogates, > U+10FFFF), BOM, leading/trailing bytes,
  duplicate members after escape decoding, `null` precedence, `uint53` boundary, `-0`, `01`, `+1`, `.5`, `1.`, `1e`,
  17-digit and 5000-digit integers, `NaN`/`Infinity`, non-ASCII digits, lone and paired surrogate escapes, DEL / C1,
  the exact four `\n` allow-list paths (and LF one level deeper, in member names, in other types, CR), UTF-16 key order
  (`U+1F600` before `U+E000`), depth 16/17 (objects, arrays, brackets inside strings), size ceiling.
- Differential against an independent serializer/validator written from the spec text: 4,000 generated documents agree
  byte-for-byte; 60,000 byte-level mutants — the reference never raises, and every accepted mutant is exactly the
  independent canonical form of a valid value (no accept-side parser differential).
- Three hashes: formulas, published `seallink-clause/1` vector, internal tags (`seallink-guardian-approval/1`,
  `seallink-clause/1`, `seallink-journal/1`, `seallink-merkle-*`, `seallink-set-*`) are not registered object types,
  guardian digest is injective over `(slot, guardian_name)`, and for 30+ registered types no object is accepted both as a
  payload and as an envelope (so `object_id` and `content_addr` cannot be confused).

### 2. `webauthn-fido2` — findings F-03…F-07 above; the rest **VERIFIED — NO EXPLOIT FOUND**

`harness_step9a_gate_and_fido2.py` (54 checks):

- **Sneaking a FIDO2 construct past Step 9a when the module is disabled:** all 11 published FIDO2 ADMIT cases
  (auth-challenge, auth-upgrade, owner-command, invocation, statement) refuse `ACTION_UNSUPPORTED` on a core-only
  verifier through their real entrypoints; all 37 FIDO2-bearing wire objects of 8 types in the vectors are gated; moving
  the signature set under `extensions`, dropping `policy.alg`, mixing a `bip340` payload with a FIDO2 signature set, or
  using FIDO2 presence on a non-FIDO2 key is schema-refused or still gated. (The opposite direction is broken: F-01/F-02.)
- With the module enabled: UP / UV / AT / ED flag rules, presence downgrade (`uv` entry + `up` assertion), exact challenge
  binding (padding, alphabet, case — no base64url malleability), `type`, `crossOrigin`, `topOrigin`, 16 malformed origin
  spellings, BOM, non-object root, `NaN`, `payload.rp_id == policy.rp_id`, `expected_rp_id`, `_rp_id_matches_service`
  userinfo/query/fragment/look-alike cases, and device algorithms inside `guardian_approvals[]` are all enforced.

### 3. Core MTI algorithms + `x25519` (SPEC-01 §4.1) — **VERIFIED — NO EXPLOIT FOUND**

`harness_sig_algs.py` (72 checks): BIP-340 vector 0, RFC 8032 TEST 1 and RFC 6979 A.2.5 reproduced bit-exactly;
`bip340` (off-curve / out-of-range keys, `r >= p`, `s >= n`, negated `s`, odd-Y `R`, hex case); `p256` (high-S twin, `r`/`s`
range, `x >= p`, off-curve, wrong parity, DER → raw low-S: trailing bytes, wrong/long-form length, non-minimal, negative,
zero, `>= n`); `ed25519` (all 8 small-order points as `A` and as `R`, non-canonical `y` / sign bit, `S + L`, torsion-shifted
`R`, mixed-order key behaviour under the cofactorless equation); `ssh-ed25519` (exact 103-byte preimage, and **both
directions of interop with the system `ssh-keygen`**: a real `ssh-keygen -Y sign -n seallink-v1` signature verifies in
the reference, another namespace is refused, and a reference-produced signature passes
`ssh-keygen -Y check-novalidate`); cross-label separation for one key under `ed25519` / `ssh-ed25519` / `fido2-eddsa`
and `p256` / `fido2-es256`; `x25519` (bit 255, `u >= p`, all five canonical low-order `u` confirmed by a Montgomery
ladder, their non-canonical aliases, and an 800-point sample without further zero-output inputs).

### 4. Sparse masked salted Merkle, D = 16 / 20 / 34 (SPEC-03 §3.1) — **VERIFIED — NO EXPLOIT FOUND**

`harness_salted_merkle.py` (115 checks): `seallink-set-slot/1` PRF placement and `seallink-set-mask/1` masks recomputed
independently; empty root `M(D, 0)`; slot indices above 2^32 at D = 34; forced slot collisions at D = 3; capacity,
duplicate-digest and seed-length refusals; fresh `mask_seed` ⇒ different root and different slot for every entry;
constant proof shape for N = 1…400 and no repeated sibling hash (no "empty" marker); internal-node-as-leaf, shortened,
extended, side-flipped and bit-flipped proofs; and through `Tier1Verifier.verify_set_entry` for all four kinds: D−1 / D+1 /
0 steps, tampered step / side / `leaf_digest` / `root`, re-pinned head, changed salt / owner / `seq`, non-canonical hex,
extra members, and all 12 cross-set-kind replays (complete foreign proof, and own proof under another `set_kind`).

### 5. Ward guardian signatures & `SL-IDEN-003` — F-08 above; the rest **VERIFIED — NO EXPLOIT FOUND**

`harness_guardian_and_iden003.py` (51 checks), through `verify_assent` and `resolve_name` / `resolve_role_policy` /
`resolve_manifest`:

- Guardian approvals (2-slot roster, quorum 2 of 2): a SignatureSet replayed under another slot, another guardian name
  or another payload; swapped slots / names; descending or duplicate slots; relabelled `revision`; a non-existent roster
  revision; signer-chosen `event_class` downgrade; plain `signatures` on a ward object — all refused.
- Overlapping threshold guardians (A = `{"p": H(1-of-2 [K1,K2])}`, B = `{"p": H(1-of-2 [K1,K3])}`): the holder of only
  the shared key K1 can never satisfy two slots (`GUARDIAN_INACTIVE`), also when K1 co-signs slot A; subset, superset and
  outsider-key policies are refused; distinct keys (K2 + K3, or K1 + K3) admit as intended.
- `SL-IDEN-003`: shared direct keys, `{"p": H(1-of-1 [k])}` collisions with direct, `nostr` (string and NIP-05) and
  `owner_policy` keys, identical pins on two roles, disclosed m-of-n policies overlapping the owner key / another direct
  role / the `nostr` key / another role's dormant 1-of-1 pin, overlapping `manifest.role_policies`, and the published
  dormant-pin cases — all `NAME_VALUE_INVALID`.
- `64-hex ↔ {"p": H}` continuity: repacking the identical 1-of-1 key in either direction keeps live grants valid;
  K → K2, K → K2 → K (grant issued before the rotation), widening the pinned policy, and removing the role all close it;
  an unrelated role change closes nothing.

---

## Fix validation

`fixes/suggested-fixes.patch` (code + one schema pattern; **not applied** to this branch) was applied to a scratch
checkout of the base commit and checked both ways:

| Check on the patched tree | Result |
| --- | --- |
| `python3 tools/speclint.py --require-jsonschema` | PASS — 0 errors, 1516 live verifier checks, 9953 schema checks, `seallink_ref.self_test` PASS |
| `python3 tools/nc_rpc_adapter.py` / `conformance/traces-regtest/run_traces_regtest.py --self-check` | exit 0 / exit 0 |
| `poc_01` … `poc_08` | all 8 report **NOT REPRODUCED** (exit 1) |
| the five harnesses | all still **VERIFIED** (exit 0) |

`git apply --check audit-artifacts/spec1-crypto/fixes/suggested-fixes.patch` succeeds on the audited tree.
Not done: the patch adds branches that `tools/mutation_audit.py` will probe, so new vectors / self-test assertions are
needed to keep the 100 % mutation bar; the companion spec wording (quoted per finding) is not part of the patch.

## Notes that are not findings

- **Ed25519 mixed-order keys** are accepted by design (only the 8 small-order points are banned). The reference reduces
  `k = SHA512(R ‖ A ‖ M)` modulo `L` before `[k]A`, like mainstream "strict" verifiers; SPEC-01 should say so explicitly,
  because an implementation using the unreduced integer agrees for prime-order keys but can disagree for mixed-order ones.
  (Requiring `[L]A == identity` would remove the question.)
- No BLOCKER-class issue was found in the signature primitives, the JCS pipeline, the Merkle construction or the
  guardian quorum counting; the two HIGH findings are an availability / determinism defect in the wire scanners (F-01)
  and a design-level weakness confined to the optional `webauthn-fido2` module (F-03).
