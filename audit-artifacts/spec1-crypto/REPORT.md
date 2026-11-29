# SealLink `v1.0.0-draft.16` — Cryptography, Authentication, Salted Merkle, Key-Hygiene & Guardian-Signing Security Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Commit:** `5a33f315939b85a7c750747fd039f48c3cbe2cb9` (`draft16-audit-unsigned`)
- **Audit Branch:** `audit/draft16-spec1-crypto`
- **Verification Environment:** Python 3.11 (`/opt/homebrew/bin/python3.11`) with full Draft 2020-12 `jsonschema 4.26.0`, `cryptography`, and `/usr/bin/ssh-keygen`
- **Scope:** `spec/SPEC-01-wire-and-crypto.md`, `spec/SPEC-03-identity-and-custody.md`, `spec/SPEC-04-origin-and-guardianship.md` (§3), `CONFORMANCE.md`, `registry/*.json`, `schemas/*.schema.json`, `tools/seallink_ref.py`, `tools/seallink_verifier.py`

---

## Executive Summary

| Severity | Count | Findings |
| --- | ---: | --- |
| **BLOCKER** | 1 | [F-01](#f-01-blocker-cross-rp-webauthn-confused-deputy--phishing-bypass-across-all-non-auth-challenge-fido2-entrypoints) |
| **HIGH** | 5 | [F-02](#f-02-high-missing-originwardend0x0c-recovery-gate-on-guardians), [F-03](#f-03-high-missing-originsubject_endedward-gate-for-named-grant-recipients), [F-04](#f-04-high-webauthn-origin--service_id-bypasses-httpevillocalhost--cross-ip-partial-suffix-rp_id01), [F-05](#f-05-high-cbor-extension-parser-accepts-non-canonical-lengths--semantically-duplicate-map-keys), [F-06](#f-06-high-_parse_fido2_client_data-violates-i-json-rfc-7493--lone-surrogates-1e9999--infinity--stack-depth-non-determinism) |
| **MEDIUM** | 7 | [F-07](#f-07-medium-sl-iden-003-dormant-p-h-role-key-collision-bypass-in-resolve_manifest), [F-08](#f-08-medium-step-9a-_uses_webauthn_fido2-false-triggers-action_unsupported-on-valid-core-objects), [F-09](#f-09-medium-verify_auth_challenge--verify_auth_upgrade-break-explicit-expected_rp_id-for-namepin-service_id), [F-10](#f-10-medium-verify_ward_approvals-checks-seen_signer_pks-in-pass-2-instead-of-pass-1-sl-orig-006-violation--spurious-journal-write), [F-11](#f-11-medium-jcs-sl-wire-005-lf-allowlist-bypass-in-name-value-envelopepayload-path-confusion--step-2-precedence-differentials), [F-12a](#f-12a-medium-raw-wire-bytes-ingress-crashes-typeerrorvalueerror-across-7-verifier-entrypoints), [F-12b](#f-12b-medium-step-9b2-locatoruri-allows-loopbacklink-local-https-literals-and-indexed-magnet-parameters) |
| **LOW** | 3 | [F-12c](#f-12c-low-derive_guardian_event_class-short-circuits-contract_id-before-custody_change-actions), [F-12d](#f-12d-low-name-value-full-vs-simple-case-folding-divergence-on-16-ligature-aliases), [F-12e](#f-12e-low-standalone-seallink_ref-hex-validator-looseness--unhandled-indexerror-in-fido2_verify_entry) |

All 12 standalone PoCs (`poc_01_*.py`–`poc_12_*.py`) and the clean-domain verification harness (`harness_verified_clean_domains.py`) pass cleanly with `exit 0`. Full verbatim execution transcripts are archived in [`repro_outputs.txt`](./repro_outputs.txt).

---

## Confirmed Vulnerabilities & Spec↔Schema↔Code Mismatches

---

### F-01 `[BLOCKER]`: Cross-RP WebAuthn Confused-Deputy / Phishing Bypass Across All Non-Auth-Challenge FIDO2 Entrypoints

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py`: `_verify_named_recipient_auth` (L8799–8872, specifically L8834–8852 passing attacker-controlled `sig_pol.get("rp_id")` as `expected_rp_id`), `admit_and_reserve` (L8928–8942, L9021), `verify_session_open` (L10386–10399), `verify_owner_command` (L3249–3361, specifically L3335 passing `expected_rp_id=sig_pol.get("rp_id")`), `verify_statement` (L8484–8661, specifically L8611 passing `expected_rp_id=sig_pol.get("rp_id")`)
  - `spec/SPEC-01-wire-and-crypto.md`: §4.1 (L70–89) — specifies `rp_id` binding for `auth-challenge`/`auth-upgrade` in `SPEC-03 §5`, but specifies **no verifier-side `expected_rp_id` binding** on `seallink-invocation/1`, `seallink-session-open/1`, `seallink-owner-command/1`, or L2 `seallink-statement/1`.
- **Root Cause & Exploit Mechanism:**
  1. **Named recipient invocations & session opens (`admit_and_reserve`, `verify_session_open`):** An actor stores all `fido2-*` passkeys for every Relying Party in their single shared `sets.auth` tree. When verifying a named-recipient invocation or session-open, `_verify_named_recipient_auth` extracts `sig_pol.get("rp_id")` from the untrusted incoming signature and feeds it directly into `_verify_salted_set_entry_proof(..., expected_rp_id=sig_pol.get("rp_id"))` without comparing `rp_id` to the executing service's own `expected_rp_id`.
  2. **Exploit:** Alice signs into an untrusted third-party site (`game.evil.com`), enrolling a `fido2-es256` key with `rp_id="game.evil.com"` in `sets.auth` and presenting her `manifest` + `AuthEntryProof`. Later, `game.evil.com` constructs an invocation (or session-open) targeting Alice's bank/mail executor (`id/mail-a`) under Alice's grant, computes `challenge = base64url_nopad(signing_digest(inv_payload))`, and triggers `navigator.credentials.get({rpId: "game.evil.com", challenge})`. Alice's OS/authenticator displays **only `game.evil.com`** (zero bank/executor UI). `game.evil.com` submits the resulting WebAuthn assertion + `AuthEntryProof` to `id/mail-a`'s `admit_and_reserve()` or `verify_session_open()`. Both return `ADMIT`.
  3. **Owner control plane (`verify_owner_command`, L2 `verify_statement`):** Identical bug via `sets.devices` (`expected_rp_id=sig_pol.get("rp_id")` at L3335 and L8611). Any untrusted/compromised L2 FIDO2 device RP (`dev-ui.untrusted.example`) enrolled in `sets.devices` can sign `keyholder-halt`, `rotate-device`, `approve-pii-disclosure`, or `config-section` statements targeting a completely different production host (`prod-host.example.com`) whose `verify_owner_command()` / `verify_statement()` does not accept or enforce an `expected_rp_id`.
  4. **Key/group recipients (`admit_and_reserve` L8930–8941, `verify_session_open` L10386–10395):** `expected_rp_id` is pinned only to whatever `rp_id` appears in `grant.recipient`, with no executor-side RP check.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_01_fido2_cross_rp_confused_deputy.py`](./poc_01_fido2_cross_rp_confused_deputy.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_01_fido2_cross_rp_confused_deputy.py
  ```
- **Observed Output:**
  ```text
  [1] admit_and_reserve (rp_id=game.evil.com -> executor id/mail-a): ADMIT (refusal=None)
  [2] verify_session_open (rp_id=game.evil.com -> executor id/mail-a): ADMIT (refusal=None)
  [3] verify_owner_command L2 keyholder-halt (rp_id=dev-ui.untrusted.example -> target prod-host.example.com): ADMIT (refusal=None)
  [4] verify_statement L2 config-section (rp_id=dev-ui.untrusted.example -> host prod-host.example.com): ADMIT (refusal=None)
  ```
- **Minimal Surgical Fix:**
  - Require an explicit verifier-configured `expected_rp_id: str` parameter (or `self.expected_rp_id`) on `admit_and_reserve`, `verify_session_open`, `verify_owner_command`, and L2 `verify_statement` whenever a FIDO2 signature is verified.
  - Refuse (`WIRE_SIGNATURE`) if `sig_alg in sl.FIDO2_ALGS` and `expected_rp_id is None` or `sig_pol.get("rp_id") != expected_rp_id` (and for `mode in ("key", "group")`, require `rcpt_spec.get("rp_id") == expected_rp_id`).
  - Document this normative `expected_rp_id` requirement in `SPEC-01 §4.1`, `SPEC-03 §6`, and `SPEC-05` so executors/hosts never accept cross-RP assertions.

---

### F-02 `[HIGH]`: Missing Origin/Ward/End/`0x0c`-Recovery Gate on Guardians

- **Severity:** `HIGH`
- **Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md`: §3.1 item 4 (L84 — *"Only an `autonomous` actor MAY hold a guardianship slot"*), §3.3 item 4 (L102), `SL-ORIG-012` (L189 — ended subjects cannot act)
  - `tools/seallink_verifier.py`: `verify_ward_approvals` (L5575–5590), `_verify_guardian_incoming_assent` (L3394–3412)
- **Root Cause & Exploit Mechanism:**
  - In `verify_ward_approvals` (L5575–5590), `_verify_rebound_pin()` is called **only** when `gnrec.get("_voluntary_rebinds")` is non-empty, and omits `enforce_origin_if_bound=True` and `forbid_ward=True`.
  - In `_verify_guardian_incoming_assent` (L3394–3412), no origin/capacity/end/`0x0c` check is performed at all (nor is a `0x0b` break check performed on incoming guardian assent).
  - Consequently, three forbidden actor states are accepted both as active guardians during `0x12`/`0x0d` activation and when satisfying ward quorums in `verify_ward_approvals()`:
    1. A non-emancipated **ward** (`capacity == "ward"`) acting as guardian of another ward.
    2. A terminally ended actor (**`SUBJECT_ENDED`** via `seallink-end/1` spending `status_seal`).
    3. A compromised old name registration already superseded by **`0x0c` dual-party name recovery** (`effective_name == "id/parent-a-new"`).
- **PoC:** [`audit-artifacts/spec1-crypto/poc_02_guardian_origin_ward_ended_bypass.py`](./poc_02_guardian_origin_ward_ended_bypass.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_02_guardian_origin_ward_ended_bypass.py
  ```
- **Observed Output:**
  ```text
  [ward] Direct check on id/parent-a origin: capacity=ward, err=None, effective_name=id/parent-a
  [ward] verify_ward_approvals (...): ok=True, err=None, details={'derived_event_class': 'routine_read', 'verified_slots': [1], 'verified_guardians': ['id/parent-a'], 'verified_revision': 1}
  [ended] Direct check on id/parent-a origin: capacity=None, err=SUBJECT_ENDED, effective_name=None
  [ended] verify_ward_approvals (...): ok=True, err=None, ...
  [recovered_0x0c] Direct check on id/parent-a origin: capacity=autonomous, err=None, effective_name=id/parent-a-new
  [recovered_0x0c] verify_ward_approvals (...): ok=True, err=None, ...
  ```
- **Minimal Surgical Fix:**
  - In BOTH `verify_ward_approvals` (Pass 1, L5575–5590) and `_verify_guardian_incoming_assent` (L3394–3412), unconditionally invoke the universal origin/rebind/end/capacity gate whenever `gnrec` carries `link.origin` (or `gnrec.get("_voluntary_rebinds")`) using `enforce_origin_if_bound=True, forbid_ward=True` (and requiring `effective_name == gname` + active registration matching `gpin["registration"]`), mapping any failure (`SUBJECT_ENDED`, `WARD_AUTONOMOUS_FORBIDDEN`, superseded `0x0c`, or missing/unverified origin bundle) to `GUARDIAN_INACTIVE` (or `False` in `_verify_guardian_incoming_assent`).

---

### F-03 `[HIGH]`: Missing Origin/`SUBJECT_ENDED`/Ward Gate for Named Grant Recipients

- **Severity:** `HIGH`
- **Citations:**
  - `spec/SPEC-03-identity-and-custody.md`: §5 item 2 (L166 — universal origin/rebind/end gate with `forbid_ward = true`)
  - `spec/SPEC-04-origin-and-guardianship.md`: `SL-ORIG-012` (L189), §3.3 (L95–104)
  - `tools/seallink_verifier.py`: `_verify_named_recipient_auth` (L8811–8826) vs. `verify_auth_challenge` (L3044–3054)
- **Root Cause & Exploit Mechanism:**
  - Unlike `verify_auth_challenge` (L3044–3054), `_verify_named_recipient_auth` (used by `admit_and_reserve` and `verify_session_open` for `recipient.mode == "name"`) guards `_verify_rebound_pin()` behind `if r_nrec.get("_voluntary_rebinds"):` and omits `enforce_origin_if_bound=True, forbid_ward=True`.
  - A **`SUBJECT_ENDED`** actor or non-emancipated **`ward`** actor is properly refused by `verify_auth_challenge` (`SUBJECT_ENDED` / `WARD_AUTONOMOUS_FORBIDDEN`), yet is **`ADMIT`ted** when executing grants or opening bearer sessions as a named recipient.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_03_named_recipient_origin_bypass.py`](./poc_03_named_recipient_origin_bypass.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_03_named_recipient_origin_bypass.py
  ```
- **Observed Output:**
  ```text
  [ended] Control verify_auth_challenge: verdict=REFUSE, refusal=SUBJECT_ENDED
  [ended] EXPLOIT admit_and_reserve (named recipient): verdict=ADMIT, refusal=None

  [ward] Control verify_auth_challenge: verdict=REFUSE, refusal=WARD_AUTONOMOUS_FORBIDDEN
  [ward] EXPLOIT admit_and_reserve (named recipient): verdict=ADMIT, refusal=None
  ```
- **Minimal Surgical Fix:**
  - In `_verify_named_recipient_auth` (L8817–8826), remove the `if r_nrec.get("_voluntary_rebinds"):` guard and call `self._verify_rebound_pin(r_nrec, rcpt_spec, r_ob, chain, journal, origin_bundles_by_oid=r_obs, enforce_origin_if_bound=True, forbid_ward=True)` unconditionally (matching `verify_auth_challenge` L3044–3054).

---

### F-04 `[HIGH]`: WebAuthn `origin` & `service_id` Bypasses (`http://evil.localhost` + Cross-IP Partial Suffix `rp_id="0.1"`)

- **Severity:** `HIGH`
- **Citations:**
  - `spec/SPEC-01-wire-and-crypto.md`: §4.1 items 1 & 3 (L74, L88)
  - `schemas/common.schema.json`: `RpIdStr` (L81–88)
  - `tools/seallink_ref.py`: `RP_ID_RE` (L711), `_fido2_origin_matches_rp_id` (L1275–1305)
  - `tools/seallink_verifier.py`: `_rp_id_matches_service` (L270–296)
- **Root Cause & Exploit Mechanism:**
  1. **`http://evil.localhost` bypass (`_fido2_origin_matches_rp_id` L1287–1305):** `SPEC-01 §4.1` L88 restricts `http://` strictly to `http://localhost[:<1..65535>]` (exact host `"localhost"`). However, L1287–1288 allows `scheme == "http"` whenever `rp_id == "localhost"`, and L1305 accepts `host.endswith("." + rp_id)`, thereby accepting `http://evil.localhost` (and arbitrary subdomains over plaintext HTTP).
  2. **Numeric IPv4 & partial-IP suffix bypass (`RpIdStr` / `RP_ID_RE` / `_fido2_origin_matches_rp_id` / `_rp_id_matches_service`):** `RpIdStr` permits all-numeric labels (`[a-z0-9]`). Consequently, `rp_id = "0.1"` is accepted as a valid two-label "DNS name". Under the `.endswith("." + rp_id)` rule in both `_fido2_origin_matches_rp_id` and `_rp_id_matches_service`, an assertion produced for `origin = "https://127.0.0.1"` (where `"127.0.0.1".endswith(".0.1")`) authenticates to a completely different host `service_id = "https://10.0.0.1"` (`"10.0.0.1".endswith(".0.1")`). RFC 6265 / WebAuthn §5.4.1 / WHATWG URL forbid IP literals as RP IDs and forbid domain-suffix matching on IP addresses.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_04_fido2_origin_rpid_bypass.py`](./poc_04_fido2_origin_rpid_bypass.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_04_fido2_origin_rpid_bypass.py
  ```
- **Observed Output:**
  ```text
  [1] verify_auth_challenge (rp_id='localhost', origin='http://evil.localhost'): ADMIT (refusal=None)
  [2] verify_auth_challenge (rp_id='0.1', origin='https://127.0.0.1', service_id='https://10.0.0.1'): ADMIT (refusal=None)
  ```
- **Minimal Surgical Fix:**
  - In `schemas/common.schema.json` (`RpIdStr`) and `tools/seallink_ref.py` (`RP_ID_RE`), require the final TLD label to contain at least one ASCII letter (or conform to RFC 1123 / ICANN TLD rules: `(?![0-9]+$)`, e.g., final label `([a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])`), eliminating all numeric IPv4 and partial-IP suffixes (`"0.1"`, `"127.0.0.1"`).
  - In `_fido2_origin_matches_rp_id` (L1287–1305), enforce `if scheme == "http": return rp_id == "localhost" and host == "localhost"`.
  - In both `_fido2_origin_matches_rp_id` and `_rp_id_matches_service`, reject IPv4/IPv6 literal hosts (`ipaddress.ip_address(host)` succeeds) before applying suffix matching.

---

### F-05 `[HIGH]`: CBOR Extension Parser Accepts Non-Canonical Lengths & Semantically Duplicate Map Keys

- **Severity:** `HIGH`
- **Citations:**
  - `spec/SPEC-01-wire-and-crypto.md`: §4.1 item 2 (L81 — *"parse as exactly one well-formed, bounded-depth CBOR map ([RFC8949])"*)
  - `tools/seallink_ref.py`: `_cbor_consume_item` (L1166–1244, specifically L1182–1205 and L1229–1240), `_is_valid_cbor_map` (L1247–1251)
- **Root Cause & Exploit Mechanism:**
  - `_cbor_consume_item` accepts non-minimal argument encodings (`ai=24..27` encoding values that fit in smaller widths, violating CTAP2 §6 / RFC 8949 §4.2 deterministic CBOR).
  - Map duplicate-key detection (`seen_keys.add(k_raw)` at L1234–1236) compares raw encoded byte slices rather than decoded semantic keys.
  - As a result, all 5 invalid / semantically duplicate-key / non-canonical CBOR extension maps pass `verify_wire_bytes()` and `verify_auth_challenge()` with `ADMIT`:
    1. `{"a": true, "a": false}` (`a26161f5780161f4` — duplicate text key via `ai=1` vs `ai=24`)
    2. `{1: true, 1: false}` (`a201f51801f4` — duplicate integer key via `ai=1` vs `ai=24`)
    3. `{{1:2, 3:4}: "x", {3:4, 1:2}: "y"}` (`a2a2010203046178a2030401026179` — duplicate nested map key with reordered pairs)
    4. `{0.0: true, 0.0: false}` (`a2f90000f5fa00000000f4` — duplicate float key `float16` vs `float32`)
    5. `{0: false}` with 8-byte map header (`bb000000000000000100f4`, `ai=27` for count `1`)
  - Strict RFC 8949 §5.6 / CTAP2 §6 verifiers (Rust `ciborium`/`coset`, Go `fxamacker/cbor` `DupMapKeyEnforcedAPF`, Java/C++ CTAP2 parsers) reject these inputs, creating cross-implementation signature verification consensus splits on identical signed documents.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_05_cbor_duplicate_keys_noncanonical.py`](./poc_05_cbor_duplicate_keys_noncanonical.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_05_cbor_duplicate_keys_noncanonical.py
  ```
- **Observed Output:**
  ```text
  [1] {"a": true, "a": false} (duplicate text key via ai=1 vs ai=24)
      hex=a26161f5780161f4 -> verify_wire_bytes=OK, verify_auth_challenge=ADMIT
  [2] {1: true, 1: false} (duplicate integer key via ai=1 vs ai=24)
      hex=a201f51801f4 -> verify_wire_bytes=OK, verify_auth_challenge=ADMIT
  [3] {{1:2, 3:4}: "x", {3:4, 1:2}: "y"} (duplicate nested map key in different order)
      hex=a2a2010203046178a2030401026179 -> verify_wire_bytes=OK, verify_auth_challenge=ADMIT
  [4] {0.0: true, 0.0: false} (duplicate float key float16 vs float32)
      hex=a2f90000f5fa00000000f4 -> verify_wire_bytes=OK, verify_auth_challenge=ADMIT
  [5] {0: false} with 8-byte non-minimal map header (ai=27)
      hex=bb000000000000000100f4 -> verify_wire_bytes=OK, verify_auth_challenge=ADMIT
  ```
- **Minimal Surgical Fix:**
  - Enforce RFC 8949 §4.2 / CTAP2 canonical CBOR inside `_cbor_consume_item`:
    1. Require minimal integer/length encoding (`ai==24 -> val >= 24`, `ai==25 -> val >= 256`, `ai==26 -> val >= 65536`, `ai==27 -> val >= 2**32`).
    2. Require CTAP2 / RFC 8949 §4.2.1 canonical map key ordering (bytewise lexicographic ascending order of canonically encoded keys, which simultaneously guarantees zero semantic duplicate keys across all types including nested maps, integers, and strings) OR compare normalized semantic key representations and reject non-canonical float encodings.
  - Specify CTAP2 / RFC 8949 §4.2 deterministic encoding explicitly in `SPEC-01 §4.1` item 2.

---

### F-06 `[HIGH]`: `_parse_fido2_client_data` Violates I-JSON (RFC 7493) — Lone Surrogates, `1e9999` → `Infinity`, & Stack-Depth Non-Determinism

- **Severity:** `HIGH`
- **Citations:**
  - `spec/SPEC-01-wire-and-crypto.md`: §4.1 item 3 (L84 — *"parsed by a strict RFC 8259 / I-JSON parser that rejects duplicate member names at any depth, `NaN`, `Infinity`, `-Infinity`, and non-object roots"*)
  - `tools/seallink_ref.py`: `_parse_fido2_client_data` (L1308–1329)
- **Root Cause & Exploit Mechanism:**
  - `_parse_fido2_client_data` calls Python's stdlib `json.loads(text, object_pairs_hook=..., parse_constant=_forbid_constant)` with no surrogate rejection, no `parse_float` overflow check, and no nesting-depth bound:
    1. **Lone UTF-16 surrogates (`\uD800`):** Violates I-JSON RFC 7493 §2.1; Python decodes `U+D800` silently while Rust `serde_json` / Go / strict I-JSON parsers reject it.
    2. **Float overflow (`1e9999`):** Python evaluates `float("1e9999") == inf` **without invoking `parse_constant`**, violating RFC 7493 §2.2 and `SPEC-01 §4.1` L84's ban on `Infinity`.
    3. **Unbounded nesting & non-deterministic Python `RecursionError`:** A valid-sized `clientDataJSON` (`<= 2048` B) can nest 200+ arrays (exceeding Rust `serde_json`'s default depth limit of 128) and still `ADMIT` in Python; at depth 900 (`1921` B `<= 2048` B), the exact same signed assertion flips between `True` and `False` inside Python depending on the caller's stack frame depth because `except Exception: return None` catches `RecursionError`.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_06_clientdata_ijson_divergence.py`](./poc_06_clientdata_ijson_divergence.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_06_clientdata_ijson_divergence.py
  ```
- **Observed Output:**
  ```text
  [1] Lone surrogate \uD800: parsed['x']=U+D800 -> verify_auth_challenge=ADMIT
  [2] Overflow float 1e9999: parsed['x']=inf (isinf=True) -> verify_auth_challenge=ADMIT
  [3] Depth-200 nested array (exceeds serde_json limit 128): verify_auth_challenge=ADMIT
  [4] Depth-900 clientDataJSON (1921B <= 2048B): shallow_stack=True, +120_frames=False
  ```
- **Minimal Surgical Fix:**
  - In `_parse_fido2_client_data` (L1308–1329):
    1. Run an iterative lexical container-depth scan rejecting depth `> 16` (or a spec-pinned fixed constant, e.g. `<= 32`) **before** `json.loads`.
    2. Pass `parse_float=_strict_float` rejecting `not math.isfinite(float(s))`.
    3. Walk all decoded strings (both keys and values) rejecting any code point in `0xD800..0xDFFF` (unpaired surrogates).
  - Pin the exact maximum `clientDataJSON` nesting depth (e.g., `<= 16`) in `SPEC-01 §4.1` item 3.

---

### F-07 `[MEDIUM]`: `SL-IDEN-003` Dormant `{"p": H}` Role-Key Collision Bypass in `resolve_manifest`

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-03-identity-and-custody.md`: §1.2 `SL-IDEN-003` (L27–58), §2 `role_policies` (L123)
  - `tools/seallink_verifier.py`: `resolve_manifest` (L2896–2902), `_collect_role_key_sets` (L2597–2636), `resolve_role_policy` (L2663–2690)
- **Root Cause & Exploit Mechanism:**
  - `resolve_role_policy()` enforces `SL-IDEN-003` against dormant `{"p": H}` pins on other roles by computing `_collect_dormant_role_pin_hashes(name_rec)` and checking whether any disclosed single-key `{"m": 1, "pks": [pk]}` hashes to another role's dormant `{"p": H}` pin.
  - `resolve_manifest()` (L2896–2902) validates role-key disjointness via `_collect_role_key_sets(name_rec, man)` **without** checking disclosed keys (including keys expanded in `manifest.role_policies.*`, `link.*`, `owner_policy`, and `nostr`) against dormant `{"p": H}` hashes on unexpanded roles.
  - Thus, an identity with `link.grant = {"p": H(K)}` and `link.cred = {"p": H(K)}` (where `manifest.role_policies` discloses only `grant`) is refused by `resolve_role_policy("grant", ...)` with `NAME_VALUE_INVALID`, yet **passes `resolve_manifest()` with `err=None`**.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_07_sl_iden_003_dormant_pin_manifest.py`](./poc_07_sl_iden_003_dormant_pin_manifest.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_07_sl_iden_003_dormant_pin_manifest.py
  ```
- **Observed Output:**
  ```text
  [1] resolve_name('id/colliding'): err=None
  [2] Control resolve_role_policy('grant', grant_pol): err=NAME_VALUE_INVALID (expected NAME_VALUE_INVALID)
  [3] EXPLOIT resolve_manifest('id/colliding'): err=None, admitted=True
  ```
- **Minimal Surgical Fix:**
  - In `resolve_manifest` (L2896–2902), compute `dormant_pins = self._collect_dormant_role_pin_hashes(name_rec)` and reject (`NAME_VALUE_INVALID`) if any dormant pin `H` matches `SHA256(JCS({"m": 1, "pks": [pk]}))` for any key `pk` in a **different** role (from `owner_policy`, `nostr`, `link.<other>`, or `manifest.role_policies.<other>`), OR matches `SHA256(JCS(pol))` for any expanded `manifest.role_policies.<other>` policy.

---

### F-08 `[MEDIUM]`: Step 9a `_uses_webauthn_fido2` False-Triggers `ACTION_UNSUPPORTED` on Valid Core Objects

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-01-wire-and-crypto.md`: §7 Step 9a (L214–215)
  - `schemas/common.schema.json`: `Capability.where` (L824–828 — user-keyed predicate map)
  - `schemas/card.schema.json`: `avatars` (L17–23 — user-keyed avatar variant map)
  - `tools/seallink_verifier.py`: `_is_opaque_user_map` (L333–345), `_uses_webauthn_fido2` (L348–365)
- **Root Cause & Exploit Mechanism:**
  - `_uses_webauthn_fido2` recursively scans arbitrary dict keys for `"authenticator_data_hex"`, `"client_data_hex"`, etc., relying on `_is_opaque_user_map()` to skip user-keyed maps.
  - `_is_opaque_user_map()` omits `Capability.where` (e.g. `where: {"authenticator_data_hex": {"eq": "..."}}` on a `seallink-grant/1`) and `seallink-card/1`'s `avatars` map (e.g. `avatars: {"client_data_hex": "https://..."}`).
  - Consequently, 100% valid Core-only BIP-340 grants and Core cards fail Step 9a with `ACTION_UNSUPPORTED` whenever `"webauthn-fido2"` is disabled.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_08_step9a_fido2_false_positive.py`](./poc_08_step9a_fido2_false_positive.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_08_step9a_fido2_false_positive.py
  ```
- **Observed Output:**
  ```text
  [1] Core BIP-340 seallink-grant/1 (where.authenticator_data_hex): core_only=(False, ACTION_UNSUPPORTED), with_fido2=True
  [2] Core seallink-card/1 (avatars.client_data_hex): core_only=(False, ACTION_UNSUPPORTED), with_fido2=True
  ```
- **Minimal Surgical Fix:**
  - Add `("where", "seallink-grant/1")` and `("avatars", "seallink-card/1")` (and any other `additionalProperties` user-keyed maps in `schemas/*.schema.json`, e.g. `metadata`, `details`, `tags` if present) to `_is_opaque_user_map()`, or better, drive `_uses_webauthn_fido2` strictly by schema-defined FIDO2 field paths rather than an unconstrained recursive key search.

---

### F-09 `[MEDIUM]`: `verify_auth_challenge` & `verify_auth_upgrade` Break Explicit `expected_rp_id` for NamePin `service_id`

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-03-identity-and-custody.md`: §5 item 1 (L165 — *"verifying `rp_id` strictly against explicit `expected_rp_id` if configured, **or** strictly matching the parsed ASCII hostname of `service_id`"*)
  - `tools/seallink_verifier.py`: `verify_auth_challenge` (L3013–3018), `verify_auth_upgrade` (L3162–3167)
- **Root Cause & Exploit Mechanism:**
  - Both functions enforce:
    ```python
    (expected_rp_id is not None and sig_rp_id != expected_rp_id)
    or not _rp_id_matches_service(sig_rp_id, service_id)
    ```
  - This uses logical **AND** (refuse if *either* fails) instead of the spec's **`if expected_rp_id is not None ... else _rp_id_matches_service(...)`**.
  - Because `service_id` is legitimately allowed to be a NamePin such as `"id/sso-host"` (`SPEC-03 §5` L165), `_rp_id_matches_service("sso.example.org", "id/sso-host")` ALWAYS returns `False`. Passing explicit `expected_rp_id="sso.example.org"` therefore unconditionally fails with `AUTH_CHALLENGE_INVALID`, making FIDO2 authentication impossible for NamePin-identified services.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_09_auth_expected_rp_id_and_vs_or.py`](./poc_09_auth_expected_rp_id_and_vs_or.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_09_auth_expected_rp_id_and_vs_or.py
  ```
- **Observed Output:**
  ```text
  [1] verify_auth_challenge (service_id='id/sso-host', expected_rp_id='sso.example.org'): REFUSE (AUTH_CHALLENGE_INVALID)
  [2] verify_auth_upgrade (service_id='id/sso-host', expected_rp_id='sso.example.org'): REFUSE (AUTH_CHALLENGE_INVALID)
  ```
- **Minimal Surgical Fix:**
  - Replace L3013–3017 and L3162–3166 with:
    ```python
    rp_ok = (
        (sig_rp_id == expected_rp_id)
        if expected_rp_id is not None
        else _rp_id_matches_service(sig_rp_id, service_id)
    )
    if not isinstance(sig_rp_id, str) or not rp_ok:
        return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
    ```

---

### F-10 `[MEDIUM]`: `verify_ward_approvals` Checks `seen_signer_pks` in Pass 2 Instead of Pass 1 (`SL-ORIG-006` Violation + Spurious Journal Write)

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md`: §3.3 `SL-ORIG-006` items 4 & 5 (L102–103 — *"Pass 1 — All slot states before any signature or `0x0b` checks: ... AND all signing public keys (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots -> `GUARDIAN_INACTIVE`"*; *"Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2 `CRED_ISSUER_CLOSED`"*)
  - `tools/seallink_verifier.py`: `verify_ward_approvals` (L5554–5637, specifically L5600, L5615–5624, L5630–5634)
- **Root Cause & Exploit Mechanism:**
  - `verify_ward_approvals` defers the `seen_signer_pks` disjointness check to the **end of Pass 2** (L5631–5634), *after*:
    1. `0x0b` `CredentialBreak` checks (L5615–5624), which return `CRED_ISSUER_CLOSED` **and mutate the fenced journal with a durable closure entry**, and
    2. Policy equality (`L5600`) and signature verification (`L5630`), which return `WIRE_SIGNATURE`.
  - When two slots share a signing key `K1` (e.g., overlapping `1-of-2 [K1, K2]` and `[K1, K3]` policies) and Slot 1 has a `0x0b` break or policy mismatch, the verifier returns `CRED_ISSUER_CLOSED` (plus a spurious journal write) or `WIRE_SIGNATURE` instead of Pass-1 `GUARDIAN_INACTIVE`.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_10_ward_approvals_pass1_precedence.py`](./poc_10_ward_approvals_pass1_precedence.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_10_ward_approvals_pass1_precedence.py
  ```
- **Observed Output:**
  ```text
  [A] 0x0b on Slot 1 + shared K1 across Slot 1 & 2: ok=False, err=CRED_ISSUER_CLOSED (expected GUARDIAN_INACTIVE), journal_entries=1
  [B] Policy mismatch on Slot 1 + shared K1 across Slot 1 & 2: ok=False, err=WIRE_SIGNATURE (expected GUARDIAN_INACTIVE)
  ```
- **Minimal Surgical Fix:**
  - Move the `seen_signer_pks` pairwise-disjointness check across all `entry["signatures"]["sigs"][i]["pk"]` directly into Pass 1 (before line 5594), returning `(False, "GUARDIAN_INACTIVE", ...)` with zero journal writes on any shared `pk`.

---

### F-11 `[MEDIUM]`: JCS `SL-WIRE-005` `\n` Allowlist Bypass in `name-value`, Envelope/Payload Path Confusion, & Step 2 Precedence Differentials

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-01-wire-and-crypto.md`: §1 `SL-WIRE-005` (L21), §7 Steps 2 & 4d (L196, L202)
  - `tools/seallink_ref.py`: `ALLOW_LF_BY_TYPE` (L178–183), `_extract_root_type` (L191–200), `_is_malformed_number_error` (L367–397), `jcs_validate` (L418–455)
  - `tools/seallink_verifier.py`: `_parse_update_value` (L2084), `verify_wire_bytes` (L1384–1389)
- **Root Cause & Exploit Mechanism:**
  Four distinct JCS / Step 2–4 bugs:
  1. **`SL-WIRE-005` `\n` bypass into untyped `name-value` (`_parse_update_value` L2084):** Because `name-value` allows arbitrary extra keys (only `link`, `m`, `nostr` are closed), embedding `"type":"seallink-card/1"` in an on-chain Namecoin `name-value` causes `jcs_validate` to activate `ALLOW_LF_BY_TYPE["seallink-card/1"]` and accept literal `\n` in `role` (or `bio`), bypassing `SL-WIRE-005` inside `resolve_name()`.
  2. **Envelope top-level vs payload LF path confusion (`ALLOW_LF_BY_TYPE` L178–183):** `ALLOW_LF_BY_TYPE["seallink-grant/1"]` contains `("terms_text",)` **without** distinguishing whether the root object is a bare payload or a signed envelope (`{"payload": ..., "signatures": ...}`). A signed envelope with `\n` at the *top-level* `terms_text` escapes Step 4d (`WIRE_STRING`) and reaches Step 8 (`WIRE_MEMBER`).
  3. **`_extract_root_type()` vs Step 6 priority divergence (`_extract_root_type` L191–200 vs `verify_wire_bytes` L1384–1389):** `_extract_root_type()` checks top-level `obj["type"]` BEFORE `obj["payload"]["type"]`, whereas Step 6 reads `payload["type"]` first. On a dual-type envelope `{type: "seallink-card/1", payload: {type: "seallink-grant/1", terms_text: "a\nb"}}`, Step 4d uses `"seallink-card/1"` and rejects valid `payload.terms_text` with `WIRE_STRING`.
  4. **Step 2 precedence differentials (`jcs_validate` L418–421, `_is_malformed_number_error` L367–397):**
     - Container depth `> 16` runs BEFORE BOM / non-object root checks, so BOM+depth17 and `[...]`+depth17 return `WIRE_SIZE` instead of `WIRE_JSON`.
     - `_is_malformed_number_error` fires even at **object-key** position, so `{+1:2}` and `{.5:2}` return `WIRE_NUMBER`, whereas `{1:2}` returns `WIRE_JSON`.
- **PoC:** [`audit-artifacts/spec1-crypto/poc_11_jcs_lf_allowlist_and_step2_bugs.py`](./poc_11_jcs_lf_allowlist_and_step2_bugs.py)
  ```bash
  /opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_11_jcs_lf_allowlist_and_step2_bugs.py
  ```
- **Observed Output:**
  ```text
  [1] resolve_name('id/lf-bypass') with \n in name-value.role: err=None, role='line1\nline2'
      Control without spoofed 'type': ok=False, err=WIRE_STRING
  [2] Envelope with \n at top-level 'terms_text': ok=False, err=WIRE_MEMBER (expected Step 4d WIRE_STRING)
  [3] Dual-type object: _extract_root_type='seallink-card/1' (rejects payload.terms_text \n as WIRE_STRING), while Step 6 reads payload.type='seallink-grant/1'
  [4] Step 2 differentials: BOM+depth17=WIRE_SIZE, arr+depth17=WIRE_SIZE, {+1:2}=WIRE_NUMBER, {.5:2}=WIRE_NUMBER, {1:2}=WIRE_JSON
  ```
- **Minimal Surgical Fix:**
  1. Pass an explicit `allow_lf=False` flag from `_parse_update_value` to `jcs_validate` so `name-value` NEVER enables `ALLOW_LF_BY_TYPE`.
  2. Split `ALLOW_LF_BY_TYPE` into bare-object vs signed-envelope paths (requiring `("payload", "terms_text")` when `"payload"` is present, never bare `("terms_text",)` on an envelope), and align `_extract_root_type()` priority with Step 6 (`payload["type"]` when `"payload"` is a dict, else top-level `type` only when `"payload"` is absent).
  3. In `jcs_validate`, check UTF-8 / BOM / leading-trailing bytes / `{` root BEFORE depth `> 16`, and do not trigger `_is_malformed_number_error` when the parser error expects a property name (`Expecting property name enclosed in double quotes`).

---

### F-12 `[MEDIUM / LOW]`: Concrete Spec↔Schema↔Code Mismatches & Verifier/Library Crashes

All 5 sub-findings below are reproduced together in [`audit-artifacts/spec1-crypto/poc_12_misc_spec_code_mismatches.py`](./poc_12_misc_spec_code_mismatches.py):
```bash
/opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/poc_12_misc_spec_code_mismatches.py
```

#### F-12a `[MEDIUM]`: Raw Wire `bytes` Ingress Crashes (`TypeError`/`ValueError`) Across 7 Verifier Entrypoints
- **Citations:** `tools/seallink_verifier.py`: `resolve_manifest` (L2892), `verify_auth_challenge` (L3022, L3080), `verify_auth_upgrade` (L3171, L3230), `verify_owner_command` (L3285, L3342), `verify_assent` (L5786, L5847), `verify_termination` (L8323, L8361, L8366), `verify_statement` (L8533, L8582, L8622, L8635).
- **Issue:** Each entrypoint accepts `dict | bytes`, parses wire bytes via `_verify_ingress()` into a local `parsed` dict (`c_res`/`u_res`/`o_res`/`m_res`), and then indexes the **original** `bytes` parameter (`challenge_env["signatures"]`, `stmt_env["signatures"]`, `sl.content_addr(man)`) instead of the parsed dict — throwing unhandled `TypeError` / `ValueError` on valid canonical wire `bytes` inputs.
- **Observed Output:**
  ```text
  [1a] verify_auth_challenge(raw_bytes) crashed: TypeError: byte indices must be integers or slices, not str
  [1b] verify_statement(raw_bytes) crashed: TypeError: a bytes-like object is required, not 'str'
  [1c] resolve_manifest(raw_bytes) crashed: ValueError: WIRE_JSON
  ```
- **Minimal Surgical Fix:** Reassign the parsed dict back to the local variable (`challenge_env = c_res`, `man = m_res`, `stmt_env = s_res`, etc.) immediately after `_verify_ingress()` succeeds in all 7 methods.

#### F-12b `[MEDIUM]`: Step 9b.2 `LocatorUri` Allows Loopback/Link-Local `https://` Literals and Indexed Magnet Parameters
- **Citations:** `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (L225 — *"no userinfo/loopback/link-local literal"*, *"forbidding `tr=`, `ws=`, `xs=`, `as=`, `x.pe=` SSRF parameters"*); `tools/seallink_verifier.py` `_validate_locator_uri_step9b` (L70–130, specifically L78–99 and L118–126).
- **Issue:** `_validate_locator_uri_step9b` never checks `https://` hosts against `localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, `169.254.0.0/16`, or `fe80::/10`, and checks magnet query keys strictly against `{"tr", "ws", "xs", "as", "x.pe"}` without rejecting BEP-0009/BEP-0019 indexed forms (`tr.0=`, `ws.0=`, `xs.0=`, `as.0=`).
- **Observed Output:**
  ```text
  [4] Card with loopback/link-local/indexed-magnet locators: verify_wire_bytes=True (expected False, WIRE_STRING)
  ```
- **Minimal Surgical Fix:** In `_validate_locator_uri_step9b`: parse `https://` host, reject `localhost` / `*.localhost` and any `ipaddress.ip_address(h)` where `is_loopback or is_link_local or is_unspecified`; for `magnet:`, reject any query key `k` whose base `k.split(".", 1)[0]` is in `{"tr", "ws", "xs", "as"}` or equals `"x.pe"`.

#### F-12c `[LOW]`: `derive_guardian_event_class` Short-Circuits `contract_id` Before `custody_change` Actions
- **Citations:** `spec/SPEC-04-origin-and-guardianship.md` §3.1 item 2 (L70, L77 — *highest matching class applies*; any grant with a `custody_change` action MUST derive `custody_change`); `tools/seallink_ref.py` `derive_guardian_event_class` (L2731–2732).
- **Issue:** L2731–2732 returns `"contract_assent"` immediately when `"contract_id" in payload`, BEFORE iterating capabilities for `custody_change` actions registered in `registry/actions.json`. A contract-bound grant carrying a `custody_change` action is downgraded from `custody_change` to `contract_assent`.
- **Observed Output:**
  ```text
  [2] derive_guardian_event_class: without contract_id='custody_change', WITH contract_id='contract_assent' (downgraded!)
  ```
- **Minimal Surgical Fix:** Initialize `best = "contract_assent" if "contract_id" in payload else "routine_read"` (instead of returning early at L2732) and continue taking `max` across all capabilities.

#### F-12d `[LOW]`: `name-value` Full vs Simple Case-Folding Divergence on 16 Ligature Aliases
- **Citations:** `schemas/name-value.schema.json` (L9–18 — explicit simple-case-fold alternation of 71 aliases); `tools/seallink_verifier.py` `_parse_update_value` (L2087 — uses Python `str.casefold()`).
- **Issue:** `str.casefold()` applies Unicode **full** case folding (`"\ufb05".casefold() == "st"`), so 16 ligature variants (`no\ufb05r`, `no\ufb06r`, etc.) are valid under `schemas/name-value.schema.json` yet refused as `WIRE_DUPLICATE` by `resolve_name()`.
- **Observed Output:**
  ```text
  [3] name-value key 'no\ufb05r': name-value.schema.json=None (VALID), resolve_name='WIRE_DUPLICATE' (DIVERGENCE)
  ```
- **Minimal Surgical Fix:** Either extend `schemas/name-value.schema.json`'s `not` pattern to include the 16 full-casefold ligature keys (`\ufb05`, `\ufb06` in `nostr`) and state Unicode full case-folding in `SPEC-03 §1.1`, or align `_parse_update_value` to ASCII/simple case folding matching the schema.

#### F-12e `[LOW]`: Standalone `seallink_ref.py` Hex-Validator Looseness & Unhandled `IndexError` in `fido2_verify_entry`
- **Citations:** `tools/seallink_ref.py`: `is_valid_xonly_pubkey` (L621–628), `is_valid_compressed_pubkey` (L631–638), `_p256_decompress` (L993–1000), `fido2_verify_entry` (L1382–1395).
- **Issue:** Direct callers of `seallink_ref.py` (outside `verify_wire_bytes`'s Step 8 schema regex) hit two bugs: (1) `int(hex_pk, 16)` accepts spaces, `+`, and `_` (e.g., `"02" + " " * 63 + "1"` passes `_p256_decompress`), and (2) `bytes.fromhex(auth_data_hex)` ignores whitespace, so `"00 " * 25` has `len(auth_data_hex) == 75 >= 74` yet decodes to 25 bytes `< 37`, causing an unhandled `IndexError` at `auth_data[32]` (L1392).
- **Observed Output:**
  ```text
  [5] Standalone seallink_ref: spaced P256 pk accepted=True, fido2_verify_entry crashed with IndexError: index out of range
  ```
- **Minimal Surgical Fix:** Enforce strict lowercase hex (`HEX_LOWER_RE.fullmatch(s)`) at the top of `is_valid_xonly_pubkey`, `is_valid_compressed_pubkey`, `_p256_decompress`, and `fido2_verify_entry` (checking `len(auth_data) < 37` on the decoded `bytes`, not `len(auth_data_hex)`).

---

## Target Areas Explicitly Verified Clean

Each area below underwent adversarial testing via [`audit-artifacts/spec1-crypto/harness_verified_clean_domains.py`](./harness_verified_clean_domains.py) (`exit 0`):
```bash
/opt/homebrew/bin/python3.11 audit-artifacts/spec1-crypto/harness_verified_clean_domains.py
```

1. **All 4 Core MTI Signature Algorithms + `x25519` (Wire-Validated Path) — VERIFIED — NO EXPLOIT FOUND**
   - `bip340`: Verified against official BIP-340 test vectors; off-curve `x`, `x >= p`, `r >= p`, `s >= n`, and wrong lengths rejected.
   - `p256`: Verified against OpenSSL (`cryptography`) bidirectional sign/verify, strict low-S rejection (`s > n/2`), `r == 0` / `s == 0` rejection, and `p256_der_to_raw_low_s` normalization.
   - `ed25519`: Verified against OpenSSL (`cryptography`) bidirectional interop; all 8 small-order `A` and `R` points, non-canonical `y >= p`, non-canonical zero sign bit, `S >= L`, and cofactor-only equations rejected under strict cofactorless `[S]B == R + [k]A`.
   - `ssh-ed25519`: Verified exact 103-byte `PROTOCOL.sshsig` preimage (`SSHSIG` magic + `"seallink-v1"` namespace + `sha512`) and live bidirectional interop against `/usr/bin/ssh-keygen -Y sign` and `-Y verify`.
   - `x25519`: Verified all 12 RFC 7748 low-order points, bit-255 set (`>= 2^255`), and non-canonical `u >= 2^255 - 19` rejected as `WIRE_KEY` at Step 9b.3.
2. **Sparse Masked Salted Merkle (`D = 16, 20, 34`) — VERIFIED — NO EXPLOIT FOUND**
   - Verified `M(D, 0)` empty roots for `D ∈ {16, 20, 34}`, `> 2^32` 64-bit slot arithmetic on `D = 34` (`max_slot = 15784635432 > 2^32`), unique positional `seallink-set-mask/1` masks (40/40 distinct empty masks, zero occupancy/size leakage), `seallink-set-slot/1` collision handling, and rejection of cross-set-kind (`auth`/`devices`/`certs`/`members`) and internal-node second-preimage proofs.
3. **Three-Hash Discipline & Domain-Tag Separation (`SPEC-01 §3`) — VERIFIED — NO EXPLOIT FOUND**
   - Verified all 39 registered `object-types.json` type strings are pairwise disjoint from all 17 internal BIP-340 domain tags; `object_id`, `signing_digest`, and `content_addr` remain strictly domain-separated.
4. **Guardian Approval Digest Replay Resistance & Overlapping-Threshold Core Disjointness — VERIFIED — NO EXPLOIT FOUND**
   - Verified `seallink-guardian-approval/1` digest prevents cross-slot, cross-guardian, and cross-revision replay; verified `seen_signer_pks` prevents satisfying a `2-of-3` quorum with a single key shared across overlapping `1-of-2 [K1, K2]` and `[K1, K3]` guardian policies (subject to Pass-1/Pass-2 precedence bug [F-10](#f-10-medium-verify_ward_approvals-checks-seen_signer_pks-in-pass-2-instead-of-pass-1-sl-orig-006-violation--spurious-journal-write) and missing guardian origin gate [F-02](#f-02-high-missing-originwardend0x0c-recovery-gate-on-guardians)).
5. **Step 9a Disabled-FIDO2 Bypass Resistance — VERIFIED — NO EXPLOIT FOUND**
   - Tested all FIDO2 carrier types (`auth-challenge`, `auth-upgrade`, `grant` with `min_presence`, `grant` with `fido2-es256` recipient, `device-entry`, `auth-entry`) with `enabled_modules={"core"}`; all refuse at Step 9a with `ACTION_UNSUPPORTED` (converse false-positive is [F-08](#f-08-medium-step-9a-_uses_webauthn_fido2-false-triggers-action_unsupported-on-valid-core-objects)).
6. **`SL-IDEN-003` `64-hex ↔ {"p": H}` Continuity & `A -> B -> A` Rotation Detection — VERIFIED — NO EXPLOIT FOUND**
   - Verified `64-hex -> {"p": H} -> 64-hex` repacking preserves role-policy continuity while `A -> B -> A` intermediate rotation is rejected with `NAME_ROLE_CHANGED` (dormant `{"p": H}` collision gap in `resolve_manifest` is [F-07](#f-07-medium-sl-iden-003-dormant-p-h-role-key-collision-bypass-in-resolve_manifest)).

---

## Reproduction Index

Run the entire PoC suite and clean-domain verification harness:
```bash
for f in audit-artifacts/spec1-crypto/poc_*.py audit-artifacts/spec1-crypto/harness_verified_clean_domains.py; do
  echo "=== $f ===" && /opt/homebrew/bin/python3.11 "$f" || exit 1
done
```

| Finding | Severity | Script |
| --- | --- | --- |
| F-01 | `BLOCKER` | [`poc_01_fido2_cross_rp_confused_deputy.py`](./poc_01_fido2_cross_rp_confused_deputy.py) |
| F-02 | `HIGH` | [`poc_02_guardian_origin_ward_ended_bypass.py`](./poc_02_guardian_origin_ward_ended_bypass.py) |
| F-03 | `HIGH` | [`poc_03_named_recipient_origin_bypass.py`](./poc_03_named_recipient_origin_bypass.py) |
| F-04 | `HIGH` | [`poc_04_fido2_origin_rpid_bypass.py`](./poc_04_fido2_origin_rpid_bypass.py) |
| F-05 | `HIGH` | [`poc_05_cbor_duplicate_keys_noncanonical.py`](./poc_05_cbor_duplicate_keys_noncanonical.py) |
| F-06 | `HIGH` | [`poc_06_clientdata_ijson_divergence.py`](./poc_06_clientdata_ijson_divergence.py) |
| F-07 | `MEDIUM` | [`poc_07_sl_iden_003_dormant_pin_manifest.py`](./poc_07_sl_iden_003_dormant_pin_manifest.py) |
| F-08 | `MEDIUM` | [`poc_08_step9a_fido2_false_positive.py`](./poc_08_step9a_fido2_false_positive.py) |
| F-09 | `MEDIUM` | [`poc_09_auth_expected_rp_id_and_vs_or.py`](./poc_09_auth_expected_rp_id_and_vs_or.py) |
| F-10 | `MEDIUM` | [`poc_10_ward_approvals_pass1_precedence.py`](./poc_10_ward_approvals_pass1_precedence.py) |
| F-11 | `MEDIUM` | [`poc_11_jcs_lf_allowlist_and_step2_bugs.py`](./poc_11_jcs_lf_allowlist_and_step2_bugs.py) |
| F-12a–e | `MEDIUM`/`LOW` | [`poc_12_misc_spec_code_mismatches.py`](./poc_12_misc_spec_code_mismatches.py) |
| Clean Domains | `VERIFIED` | [`harness_verified_clean_domains.py`](./harness_verified_clean_domains.py) |
| Full Log | — | [`repro_outputs.txt`](./repro_outputs.txt) |
