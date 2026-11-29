# Area `wire` — Wire pipeline determinism (SPEC-01 §7 Step 8 → 9a → 9b) and `LocatorUri` SSRF

**Verifier under test:** `tools/seallink_verifier.py`, `tools/seallink_ref.py` (unmodified, tree `5a33f31`).
**Run a PoC:** from the repo root, `.temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_<nn>_<slug>.py`. Exit
`0` = defect reproduces, `1` = not reproduced, `2` = controls failed. All PoCs are deterministic, offline and
write nothing. Captured outputs: `repro/poc_wire_*.txt`.

| ID | Sev. | Title | PoC |
| --- | --- | --- | --- |
| WIRE-01 | MEDIUM | Unhandled `TypeError` (no refusal code) for a schema-valid grant / card whose user-keyed map has a key named `alg`, `auth_alg`, `key_alg`; reachable pre-auth through `verify_invocation` | `poc_wire_01_where_argname_typeerror_crash.py` |
| WIRE-02 | LOW | Schema-valid grant / card falsely refused `WIRE_KEY` when a user-keyed map has keys `m` + `pks` | `poc_wire_02_where_m_pks_false_wire_key.py` |
| WIRE-03 | MEDIUM | Step 9b.2 admits `https://` locators with loopback / link-local / private IP literals (SPEC-01 says `WIRE_STRING`) | `poc_wire_03_locator_https_loopback_linklocal.py` |
| WIRE-04 | MEDIUM | `magnet:` SSRF-parameter ban bypassed by `%74r=`, `tr.1=`, `dn=x;tr=` | `poc_wire_04_locator_magnet_param_filter_bypass.py` |
| WIRE-05 | LOW | "Strict per-scheme syntax" is shallow for `ipfs://`, `nostr:`, `seallink://`; the shipped positive vector is not valid NIP-19 | `poc_wire_05_locator_per_scheme_syntax_shallow.py` |
| WIRE-06 | MEDIUM | Guardian quorum/slot `WIRE_INTEGER` is emitted after `WIRE_KEY` / `WIRE_SIGNATURE`; spec, registry and schema disagree on where it belongs | `poc_wire_06_guardian_quorum_wire_integer_order.py` |
| WIRE-07 | LOW | Lexically malformed number masks a `null` (`WIRE_NUMBER` instead of the mandated `WIRE_VALUE`) | `poc_wire_07_malformed_number_masks_null.py` |
| WIRE-08 | LOW | Step 6 type extraction: `WIRE_MEMBER` for a document with no `type`, `WIRE_TYPE` for a typed card with an unknown member, two precedence rules in one pipeline | `poc_wire_08_type_extraction_payload_precedence.py` |
| WIRE-09 | LOW | `sigs[].pk` is never visited by the `WIRE_KEY` pass | `poc_wire_09_sig_entry_pk_skips_wire_key_pass.py` |
| WIRE-10 | LOW | Step 9a scan scope undefined: reference skips opaque maps (plus `extensions`), spec text says "any object" | `poc_wire_10_step9a_scan_scope_undefined.py` |

No BLOCKER or HIGH finding was confirmed in this area. Nothing found lets a presenter get an object with an
invalid signature, unknown member, disabled-module construct or invalid key admitted and acted upon. The
confirmed issues are an availability break (WIRE-01), two holes in the wire-level locator filter (WIRE-03,
WIRE-04), and refusal-code or ordering divergences that break the `vectors → dual-impl` bar (the rest).

**Fix validation.** The nine code hunks below were applied to an in-memory copy of both modules (no repo file
touched). Result: `refusal-coverage-matrix.json` 90/90 still pass; `security-conformance.json` 1397/1399 pass —
the two changes are the ones the fixes intend (`branch-wire-payload-not-dict` → `WIRE_TYPE`, WIRE-08;
`d13-c2-card-avatar-and-links-admit` → `WIRE_STRING`, its `npub` has an invalid checksum, WIRE-05). All 10 PoCs
flip to exit `1` with controls intact.

---

## WIRE-01 — Unhandled `TypeError` on schema-valid `where` / `avatars` keys (MEDIUM)

**Normative text**
- `spec/SPEC-01-wire-and-crypto.md:161` — `where` is a "map of `arg_name -> ConstraintPredicate`", with no
  restriction on argument names; `schemas/common.schema.json:824` — `Capability.where` has no `propertyNames`.
- `schemas/card.schema.json:17` — `avatars` `propertyNames` `^[a-z0-9][a-z0-9._-]{0,31}$` admits `alg`,
  `auth_alg`, `key_alg`.
- `spec/SPEC-01-wire-and-crypto.md:193` and `CONFORMANCE.md:40` — the pipeline must return the first failure
  deterministically; `:227` — the WIRE_KEY pass is "schema-path-driven" and skips user-keyed maps.

**Code**
- `tools/seallink_verifier.py:354` — `obj.get("alg") in sl.FIDO2_ALGS` (a `frozenset`). When the value is a
  predicate dict this raises `TypeError: unhashable type: 'dict'`.
- `:456-463` — `_CURVE_VALIDATORS.get(obj["auth_alg"])` and `…get(obj["key_alg"])` raise the same way.
- `:333-345` — `_is_opaque_user_map` does not list `where` or `avatars`.
- `:8907-8910` — `admit_and_reserve` calls `_verify_object_wire(g)` with no exception guard; `:10296` and `:11451`
  call the same helper.

**Attack narrative.** A capability for a custom action constrains an argument called `alg`
(`"where":{"alg":{"eq":"ed25519"}}`). The object is schema-valid. With the mandatory default
`enabled_modules={"core"}` the Step 9a detector raises, and `verify_wire_bytes`, `_verify_object_wire` and
`verify_invocation` propagate a raw `TypeError`.
1. A legitimately issued, chain-anchored grant can never be used with a core-only verifier. The same bytes are
   `ADMIT` once `webauthn-fido2` is enabled, so the verdict depends on an unrelated module flag.
2. An unauthenticated presenter needs no key: the crash is in Step 9a, before signature verification, so a
   tampered grant with a stale signature raises instead of returning `WIRE_SIGNATURE`.
3. `auth_alg`+`auth_pubkey` and `key_alg`+`key_hex` crash the Step 9b.3 walker under any module set.
   `seallink-card/1` `avatars:{"alg":…}` crashes `verify_wire_bytes` on the card.

**Minimal fix** (also fixes WIRE-02). `where` values are closed `ConstraintPredicate`s and `avatars` values are
closed `AvatarRef`s; neither can carry key material, and both have dedicated passes (9b.5 / 9b.2).
```diff
--- a/tools/seallink_verifier.py
@@ def _is_opaque_user_map(key, parent_key, root_type):
     if key == "extensions":
         return True
+    if root_type == "seallink-grant/1" and key == "where":
+        return True
+    if root_type == "seallink-card/1" and key == "avatars":
+        return True
@@ def _uses_webauthn_fido2(...)
-    if obj.get("alg") in sl.FIDO2_ALGS or obj.get("auth_alg") in sl.FIDO2_ALGS:
+    if any(isinstance(obj.get(k), str) and obj[k] in sl.FIDO2_ALGS for k in ("alg", "auth_alg")):
@@ def _collect_curve_key_errors(...)
-        fn = _CURVE_VALIDATORS.get(obj["auth_alg"])
+        fn = _CURVE_VALIDATORS.get(obj["auth_alg"]) if isinstance(obj["auth_alg"], str) else None
-        fn = _CURVE_VALIDATORS.get(obj["key_alg"])
+        fn = _CURVE_VALIDATORS.get(obj["key_alg"]) if isinstance(obj["key_alg"], str) else None
```
Also add `Capability.where` and `Card.avatars` to the opaque-map list at `spec/SPEC-01-wire-and-crypto.md:227`
(see WIRE-10).

---

## WIRE-02 — False `WIRE_KEY` refusal for `where:{"m":…,"pks":…}` / `avatars:{"m":…,"pks":…}` (LOW)

**Normative text** — `spec/SPEC-01-wire-and-crypto.md:227`: "Validate EVERY typed key field at its schema-defined
path … Any invalid curve point or forbidden key refuses `WIRE_KEY`". `registry/refusal-codes.json:16`:
`WIRE_KEY` = "Invalid curve point, non-canonical/small-order Ed25519 key, or low-order … X25519 key".

**Code** — `tools/seallink_verifier.py:434-446`: any dict with members `m` and `pks` and no `kind` is treated as a
`ThresholdPolicy`. `pks` not being a list sets `bad_key`, giving `WIRE_KEY` at `:1443-1445`. The dict here is
the `where` map itself.

**Attack narrative.** A wallet-style capability constraining arguments `m` and `pks` is schema-valid and
contains no invalid key, yet the reference refuses it `WIRE_KEY` at wire level and in `verify_invocation`.
Renaming the two keys with the same predicates gives `ADMIT`. An implementation following the
"schema-path-driven" text admits, so the two diverge.

**Minimal fix** — the `_is_opaque_user_map` hunk of WIRE-01.

---

## WIRE-03 — `https://` loopback / link-local / private literals pass Step 9b.2 (MEDIUM)

**Normative text**
- `spec/SPEC-01-wire-and-crypto.md:225` — "`https://<public-host-or-path>` with no userinfo/loopback/link-local
  literal … refusing **`WIRE_STRING`** on violation".
- `registry/locator-schemes.json:16-19` — `policy: deny_all_non_globally_reachable_rfc6890`, `block_loopback`,
  `block_private_rfc1918`, `block_link_local`.
- `spec/SPEC-03-identity-and-custody.md:87` — avatars are content-addressed and fetched by rendering clients;
  `:155` is the SSRF paragraph.
- `schemas/common.schema.json:217` — the `LocatorUri` authority charset admits IP literals and brackets, so Step
  9b is the only wire-level gate.

**Code** — `tools/seallink_verifier.py:78-84`:
```python
if scheme_l in ("https", "sftp", "seallink"):
    if not rest.startswith("//"): return False
    auth = rest[2:].split("/", 1)[0]
    if not auth or any(ch in auth for ch in "@\\?#"): return False
    return True
```
The host is never parsed. The four excluded characters are already impossible after the schema pattern, so
Step 9b.2 adds nothing for `https`.

**Attack narrative.** Anyone can publish a `seallink-card/1` or `profile-section` statement whose
`avatar.locators` point at `https://127.0.0.1:8443/admin/shutdown?confirm=1`, `https://[::1]/…`,
`https://169.254.169.254/latest/meta-data/…`, `https://[::ffff:127.0.0.1]/…` or `https://10.0.0.1/…`. The
reference declares the card wire-valid. A client relying on the locator allowlist then issues a GET with
attacker-chosen port, path and query to a loopback, metadata or intranet endpoint when rendering the card; the
SHA-256 check happens only after the request. The fetch-time rules of SPEC-03 §4 are a second layer, but the
wire-level layer SPEC-01 mandates is absent. Syntactically broken authorities (`https://:443/x`, `https://[/x`,
`https://a:b:c/x`, `https://example.org:99999999/x`) are admitted too. Loopback and link-local are named
verbatim in SPEC-01:225; the RFC 1918 row follows from "`<public-host>`" plus the registry policy, which is a
weaker textual basis.

**Minimal fix**
```diff
--- a/tools/seallink_verifier.py
+import ipaddress
+_HTTPS_AUTH_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?)(?::([1-9][0-9]{0,4}))?$")
+_NUMERIC_HOST_RE = re.compile(r"^(0[xX][0-9A-Fa-f]*|[0-9]+)(\.(0[xX][0-9A-Fa-f]*|[0-9]+))*$")
+
+def _https_authority_is_public(auth: str) -> bool:
+    m = _HTTPS_AUTH_RE.match(auth)
+    if not m or (m.group(2) and int(m.group(2)) > 65535):
+        return False
+    host = m.group(1).rstrip(".").lower()
+    if host == "localhost" or host.endswith(".localhost"):
+        return False
+    lit = host[1:-1] if host.startswith("[") else host
+    try:
+        ip = ipaddress.ip_address(lit)
+    except ValueError:  # 127.1 / 2130706433 / 0x7f.1 are inet_aton spellings of IPv4 literals
+        return not host.startswith("[") and not _NUMERIC_HOST_RE.match(lit)
+    ip = getattr(ip, "ipv4_mapped", None) or ip
+    return ip.is_global and not ip.is_multicast
@@ def _validate_locator_uri_step9b(uri):
         if not auth or any(ch in auth for ch in "@\\?#"):
             return False
+        if scheme_l == "https" and not _https_authority_is_public(auth):
+            return False
         return True
```
Add `wire_raw` negative vectors for `https://127.0.0.1/…`, `https://[::1]/…`, `https://169.254.169.254/…`.
`blossom://` should reuse the same host check (see U2).

---

## WIRE-04 — `magnet:` forbidden-parameter filter bypass (MEDIUM)

**Normative text**
- `spec/SPEC-01-wire-and-crypto.md:225` — magnet locators forbid "`tr=`, `ws=`, `xs=`, `as=`, `x.pe=` SSRF
  parameters".
- `registry/locator-schemes.json:59` — those parameters "are FORBIDDEN on wire (WIRE_STRING) to prevent SSRF
  tracker/webseed probing"; `:34` repeats it.
- `schemas/common.schema.json:217` — the opaque-form charset admits `%`, `.` and `;`.

**Code** — `tools/seallink_verifier.py:67,93-99`:
```python
for param in rest[1:].lower().split("&"):
    if param.startswith(("tr=", "ws=", "xs=", "as=", "x.pe=")):
        return False
```
This is a raw-text prefix test: no percent-decoding of the name, no handling of the magnet `.N` index suffix,
and `&` is the only separator.

**Attack narrative.** The same parameters are admitted when spelled three other ways:
- `%74r=` — RFC 3986 §6.2.2.2 makes `%74` equivalent to `t`, and standard query parsers decode names.
- `tr.1=`, `ws.1=`, `x.pe.1=` — the magnet numbered-parameter convention; the code itself treats `xt.1=` as "not
  `xt`".
- `dn=x;tr=` — `;` as pair separator.

A card avatar `magnet:?xt=urn:btmh:1220<h>&%74r=http://127.0.0.1:2375/…` is wire-valid, and a torrent-capable
client announces to the embedded URL. This is a textual stretch in one respect: the spec lists exact
spellings, and the finding argues the re-spelled forms are the same parameters. The only shipped negative
vector (`d14-h06-locator-uri-magnet-http-tracker-refuse`) covers literal `&tr=`.

**Minimal fix** — replace the denylist with an allowlist of literal, un-encoded names:
```diff
--- a/tools/seallink_verifier.py
-_MAGNET_FORBIDDEN_PARAM_PREFIXES = ("tr=", "ws=", "xs=", "as=", "x.pe=")
+_MAGNET_ALLOWED_PARAMS = frozenset({"xt", "dn", "xl"})
     if scheme_l == "magnet":
-        if not rest.startswith("?") or not _MAGNET_XT_RE.search(rest[1:]):
+        if not rest.startswith("?") or ";" in rest or "#" in rest or not _MAGNET_XT_RE.search(rest[1:]):
             return False
-        for param in rest[1:].lower().split("&"):
-            if param.startswith(_MAGNET_FORBIDDEN_PARAM_PREFIXES):
+        for param in rest[1:].split("&"):
+            name = param.split("=", 1)[0]
+            if "%" in name or "+" in name or re.sub(r"\.[0-9]+$", "", name.lower()) not in _MAGNET_ALLOWED_PARAMS:
                 return False
         return True
```
State the allowlist in SPEC-01:225 and `registry/locator-schemes.json`.

---

## WIRE-05 — `ipfs://`, `nostr:`, `seallink://` per-scheme syntax is shallow (LOW)

**Normative text** — `spec/SPEC-01-wire-and-crypto.md:225` requires strict per-scheme syntax (`ipfs://<cid>`,
`nostr:<nip19>`, `seallink://<name>...`) or `WIRE_STRING`. `registry/locator-schemes.json:53` says "IPFS CIDv1
content-addressed URI", `:65` "NIP-19 bech32 Nostr entity URI", `:77` "`seallink://<name>[/<path>]`".

**Code** — `tools/seallink_verifier.py:63`: the ipfs authority is `[A-Za-z0-9][A-Za-z0-9._~-]*`, so any hostname
or IPv4 literal passes. `:64`: nostr is checked for the bech32 charset only, with no checksum. `:78-84`:
`seallink` shares the generic branch and only needs a non-empty authority.

**Attack narrative.**
- `ipfs://127.0.0.1/api/v0/id`, `ipfs://localhost/x` and `ipfs://example.org/../../admin` are not CIDs but are
  wire-valid.
- A `nostr:npub1…` with a wrong bech32 checksum is not a NIP-19 entity but is wire-valid.
- The shipped positive vector `d13-c2-card-avatar-and-links-admit` (built at
  `tools/build_draft13_suite.py:3398`) itself uses `nostr:npub1qqqq…5z0q4k`, whose BIP-173 checksum is invalid.
  The vector suite therefore pins the lax behaviour against the registry text.
- `seallink://NOT_A_NAME:99/x` is outside the `NameStr` character set.

**Minimal fix**
```diff
-_IPFS_LOCATOR_RE = re.compile(r"^ipfs://[A-Za-z0-9][A-Za-z0-9._~-]*(/…)?$")
+_IPFS_LOCATOR_RE = re.compile(r"^ipfs://(?:b[a-z2-7]{58,}|z[1-9A-HJ-NP-Za-km-z]{48,}|f[0-9a-f]{72,})(/…)?$")   # CIDv1 multibase only
     if scheme_l == "ipfs":
-        return bool(_IPFS_LOCATOR_RE.match(uri))
+        return bool(_IPFS_LOCATOR_RE.match(uri)) and "/../" not in uri + "/" and "/./" not in uri + "/"
     if scheme_l == "nostr":
-        return bool(_NOSTR_LOCATOR_RE.match(uri))
+        return bool(_NOSTR_LOCATOR_RE.match(uri)) and sl.bech32_checksum_ok(uri[6:])   # new helper: BIP-173 polymod == 1
   (https/sftp/seallink branch)
+        if scheme_l == "seallink" and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,254}", auth):
+            return False
```
Regenerate `d13-c2-card-avatar-and-links-admit` with a checksum-valid `npub`.

---

## WIRE-06 — Guardian quorum/slot `WIRE_INTEGER` executed after `WIRE_KEY` / `WIRE_SIGNATURE` (MEDIUM)

**Normative text — three artifacts, three answers**
- `CONFORMANCE.md:40` (and `schemas/common.schema.json:5`) fix the Step 9b order as `WIRE_INTEGER -> WIRE_STRING
  -> WIRE_KEY -> WIRE_SIGNATURE -> WIRE_CONSTRAINT -> CHAIN_SCRIPT_UNSUPPORTED`.
- `registry/refusal-codes.json:11` defines `WIRE_INTEGER` as a violation "in Step 9b (…, guardian quorum/slot
  bounds, …)". `schemas/common.schema.json:702` and `:708` say "Step 9b enforces … (WIRE_INTEGER)".
  `spec/SPEC-04-origin-and-guardianship.md:90-91` also assigns `WIRE_INTEGER`.
- `spec/SPEC-01-wire-and-crypto.md:217-223` lists only receipt, contract, notary, grant and credential in Step
  9b.1, and says `guardian_policy` / `guardian-roster` consistency is "enforced in their respective domain
  verifiers".

**Code** — `tools/seallink_verifier.py:1653-1660`: `_check_wire_semantics_post_key` calls
`sl.check_guardian_policy_consistency` as its last action, after key validation (`:1443`), signature
verification (`:1456`), `WIRE_CONSTRAINT` and `CHAIN_SCRIPT_UNSUPPORTED`, and returns that function's
`WIRE_INTEGER` (`tools/seallink_ref.py:2630,2639,2646,2649,2652`) from `verify_wire_bytes`.

**Consequence.** For one `seallink-guardian-roster/1` (the same code path serves `seallink-origin/1`
`guardian_policy`): quorum defect alone → `WIRE_INTEGER` from the wire pipeline (contradicts SPEC-01:223);
quorum defect + off-curve key → `WIRE_KEY`, quorum defect + bad signature → `WIRE_SIGNATURE` (contradict the
fixed order as read with the registry and schema). Neither a registry-faithful nor a SPEC-01-faithful
implementation can match the reference's refusal codes (`CONFORMANCE.md:64`). No vector pins the multi-defect
order. There is no admission impact.

**Minimal fix** — run the integer part in pass 9b.1:
```diff
--- a/tools/seallink_verifier.py
@@ def _check_wire_semantics_pre_key(self, obj):
         elif t == "seallink-credential/1":
             if "not_after_height" in payload and payload["not_after_height"] <= payload["not_before_height"]:
                 return "WIRE_INTEGER"
+        elif t in ("seallink-origin/1", "seallink-guardian-roster/1"):
+            gp_i = payload.get("guardian_policy") if t == "seallink-origin/1" else payload
+            if isinstance(gp_i, dict):
+                ok_i, code_i = sl.check_guardian_policy_consistency(gp_i)
+                if not ok_i and code_i == "WIRE_INTEGER":
+                    return "WIRE_INTEGER"
--- a/spec/SPEC-01-wire-and-crypto.md   (Step 9b.1)
+      - `seallink-origin/1` (`guardian_policy`) / `seallink-guardian-roster/1`: `RationalQuorum` bounds, `QuorumMap` monotonicity and exact slot coverage (`SL-ORIG-016` items 1–2).
```
Add two `wire_raw` vectors (quorum + off-curve key, quorum + bad signature → `WIRE_INTEGER`).

---

## WIRE-07 — Malformed numeric token masks `null` (LOW)

**Normative text** — `spec/SPEC-01-wire-and-crypto.md:196`: malformed ASCII numeric tokens "MUST map
deterministically to `WIRE_NUMBER` rather than `WIRE_JSON` (while still scanning the whole tree in Step 4b so any
`null` elsewhere takes precedence as `WIRE_VALUE`)". `:200` puts `WIRE_VALUE` "strictly BEFORE `WIRE_NUMBER` and
`WIRE_STRING`".

**Code** — `tools/seallink_ref.py:451-464`: tokenisation is delegated to `json.loads`. On a `JSONDecodeError`
that looks like a malformed number the function returns `WIRE_NUMBER` at once, so the Step 4b scan (`:472-478`)
never runs. Only number forms `json.loads` can parse (float, negative, > 2^53−1, > 16 digits) honour the
precedence. `{"a":01,"b":null}`, `{"a":+1,"b":null}`, `{"a":.5,"b":null}`, `{"a":1e,"b":null}` → `WIRE_NUMBER`
(spec `WIRE_VALUE`). The same early return pre-empts Step 3: `{"a":01,"a":2}` gives `WIRE_NUMBER`, although
`WIRE_DUPLICATE` precedes Step 4c.

**Minimal fix**
```diff
--- a/tools/seallink_ref.py
+def _has_null_token(text: str) -> bool:
+    """String-aware lexical scan for a JSON `null` literal in value position (SPEC-01 §7 Step 4b)."""
+    in_str = esc = False
+    for i, ch in enumerate(text):
+        if in_str:
+            if esc: esc = False
+            elif ch == "\\": esc = True
+            elif ch == '"': in_str = False
+        elif ch == '"':
+            in_str = True
+        elif ch == "n" and text.startswith("null", i) and text[i - 1:i] in (":", "[", ",") and text[i + 4:i + 5] in (",", "}", "]"):
+            return True
+    return False
@@ def jcs_validate(...)
         if _is_malformed_number_error(text, exc.pos):
+            if _has_null_token(text):
+                return False, "WIRE_VALUE"
             return False, "WIRE_NUMBER"
```
Alternatively, delete the parenthetical at SPEC-01:196 and state that lexically malformed numbers are Step 2
failures. Either way add the vector `{"a":01,"b":null}`.

---

## WIRE-08 — Step 6 `type` extraction: wrong codes and two precedence rules (LOW)

**Normative text**
- `spec/SPEC-01-wire-and-crypto.md:46` — "Unknown, missing, or unregistered `type` values MUST refuse immediately
  (`WIRE_TYPE`)". `:42` — the type is "top-level for unsigned pinned objects, or `payload.type` for signed
  envelopes". `:204,207` — Step 6 precedes Step 8. `:202` — the LF allowlist is "keyed by root `type` /
  `payload.type`".
- Vector `branch-wire-payload-not-dict` (built at `tools/build_branch_suite.py:514-516`, citing SL-WIRE-010) pins
  `{"payload":1,"signatures":{}}` → `WIRE_MEMBER`, while the neighbouring
  `branch-wire-missing-type-with-signatures` pins `{"signatures":{}}` → `WIRE_TYPE`. Neither document has a
  `type`; the spec sentence gives `WIRE_TYPE` for both.

**Code**
- `tools/seallink_verifier.py:1384-1389` — if `payload` is present and not a dict, return `WIRE_MEMBER`; otherwise
  take `payload.type` (payload wins).
- `tools/seallink_ref.py:191-200` — `_extract_root_type`, used for the Step 4d LF allowlist: top-level `type`
  wins.

**Consequence.** (a) a document with no `type` anywhere is refused with a Step 8 code at Step 6; (b) a valid
`seallink-card/1` with one unknown member gets `WIRE_MEMBER`, unless that member is called `payload`, in which
case it gets `WIRE_TYPE`; (c) for a card with `"role":"a\nb"` plus `"payload":{"type":"seallink-invocation/1"}`,
Step 4d applies the card LF allowlist while Step 6/8 validate an invocation.

**Minimal fix** — one extraction rule for the whole pipeline:
```diff
--- a/tools/seallink_verifier.py
-        if "payload" in obj:
-            if not isinstance(obj["payload"], dict):
-                return False, "WIRE_MEMBER"
-            obj_type = obj["payload"].get("type")
-        else:
-            obj_type = obj.get("type")
+        obj_type = sl._extract_root_type(obj)   # same rule as the Step 4d LF allow-list
```
Change the expectation of `branch-wire-payload-not-dict` to `WIRE_TYPE` and state the precedence in SPEC-01 §3.

---

## WIRE-09 — `sigs[].pk` is not covered by the `WIRE_KEY` pass (LOW)

**Normative text** — `spec/SPEC-01-wire-and-crypto.md:227`: "Validate EVERY typed key field at its schema-defined
path … even if unused in the current signature subset … accumulating errors across the entire document". Pass
9b.3 precedes 9b.4. `schemas/common.schema.json:564-572`: `SignatureEntry.pk` is `$ref XOnlyPubkey64`.

**Code** — `tools/seallink_verifier.py:384-484`: `_collect_curve_key_errors` has no rule for a `pk` member of a
`sigs[]` entry. For a top-level envelope the off-curve `pk` is caught later at `tools/seallink_ref.py:1617` as
`WIRE_SIGNATURE`. Envelopes embedded in unsigned carriers (`seallink-ticket/1`, `seallink-log-fraud/1`) are not
signature-checked by the wire pipeline at all, so the document is admitted at wire level with an invalid curve
point in a typed key field. Impact is limited to the refusal code and stage (the domain verifier is expected to
reject the embedded signature; not confirmed which code it returns).

**Minimal fix**
```diff
--- a/tools/seallink_verifier.py
@@ def _collect_curve_key_errors(...)   # before "# 4. Single named key fields"
+    if isinstance(obj.get("sigs"), list) and isinstance(obj.get("policy"), dict):
+        alg_s = obj["policy"].get("alg", "bip340")
+        fn_s = _CURVE_VALIDATORS.get(alg_s) if isinstance(alg_s, str) else None
+        if fn_s is not None and any(isinstance(e, dict) and isinstance(e.get("pk"), str) and not fn_s(e["pk"]) for e in obj["sigs"]):
+            bad_key = True
```

---

## WIRE-10 — Step 9a scan scope is undefined; reference and literal text diverge (LOW)

**Normative text**
- `spec/SPEC-01-wire-and-crypto.md:72` — "any object containing `alg ∈ {…}`, `auth_alg ∈ {…}`, `presence ∈
  {"up","uv"}`, `min_presence ∈ {…}`, `authenticator_data_hex`, or `client_data_hex` MUST refuse at Step 9a with
  `ACTION_UNSUPPORTED`". `:215` — "Inspect the schema-validated object for any FIDO2 construct". Neither has a
  carve-out.
- `spec/SPEC-01-wire-and-crypto.md:227` — the only opaque-map carve-out is in Step 9b.3, and it lists five maps.

**Code** — `tools/seallink_verifier.py:360-362`: `_uses_webauthn_fido2` applies `_is_opaque_user_map` to Step 9a
as well. `:335-336`: that helper also skips any member named `extensions` at any depth, which is not in the spec
list, and does not skip `Capability.where`.

**Consequence.** Under the default `enabled_modules={"core"}`, a credential with `claims:{"alg":"fido2-es256"}`
or an invocation with `arguments:{"presence":"uv"}` is `ADMIT` for the reference and `ACTION_UNSUPPORTED` for an
implementation that follows the text literally. The reference is also not self-consistent: the invocation
argument `client_data_hex` is ignored, but a grant `where` key constraining that same argument is treated as a
FIDO2 construct. This is a spec-text gap more than a code bug; the reference behaviour is the sensible one.

**Minimal fix** — make the text match the code, with one shared list for 9a and 9b.3:
```diff
--- a/spec/SPEC-01-wire-and-crypto.md
@@ Step 9a  (and the same wording at §4.1 line 72)
-   - Inspect the schema-validated object for any FIDO2 construct (…).
+   - Inspect the schema-validated object for any FIDO2 construct (…) at its schema-defined path, strictly skipping the user-keyed maps listed in Step 9b.3.
@@ Step 9b.3
-   … (`Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`, `ArtifactIdentity.params`, `Invocation.arguments`) …
+   … (`Credential.claims`, `Credential.claim_commitments`, `Origin.claims.identity_commitments`, `ArtifactIdentity.params`, `Invocation.arguments`, `Capability.where`, `Card.avatars`) …
```
Drop the blanket `key == "extensions"` skip from `_is_opaque_user_map` and add one `wire_raw` vector per map.

---

## VERIFIED — NO EXPLOIT FOUND

A corpus of wire-valid objects for all 39 types was harvested from `vectors/*.json`.

1. **Steps 1–5 raw ingress** — BOM; leading/trailing space, LF, FF, NUL, NBSP, ZWSP; array, string and empty
   root; invalid, overlong and CESU-8 UTF-8; lone and paired surrogate escapes; DEL, C1 and raw control
   characters; escaped LF outside the allowlist; duplicate keys (plain, after escape decoding, nested, with
   `null`); `-0`, `-1`, floats, exponents, `2^53`, 17-digit and 20-digit integers; `NaN`, `-Infinity`; non-ASCII
   digits; `0x10`, `1_0`; non-canonical escapes, whitespace and key order; depth 16 vs 17; brackets inside
   strings. Every case returned the prescribed code except WIRE-07.
2. **LF allowlist** — LF is admitted only at card `role` (of the paths tested). `display`, `contact`,
   `links[].label` and CR are refused. A forged extra top-level `type` cannot carry the allowlist into another
   type's payload.
3. **Steps 6 / 7 / 7b** — unknown and reserved-internal types give `WIRE_TYPE`. Per-type `max_bytes` is checked
   before the module gate and before Step 8. `session-open`, `migration`, `ticket`, `tier2-name-history`,
   statement `migration-accept` and owner-command `approve-pii-disclosure` give `ACTION_UNSUPPORTED` under core;
   `session-open` does so even when schema-invalid. Core objects (`release`, `log-fraud`, notary
   `artifact-notarization`, journal entries) are not wrongly gated.
4. **Step 8 closed schemas** — an unknown member injected into every object node (504 node paths over 39 types)
   gives `WIRE_MEMBER` everywhere except the intended open maps. Removing or re-typing `signatures` /
   `guardian_approvals`, bare payloads, and envelopes with both give `WIRE_MEMBER`. No unsigned type has a
   top-level `payload`. All 48 regexes in `schemas/` and `registry/` are fully anchored. The `Uint64Str` regex
   matches the exact `2^64-1` bound (boundaries plus 200,000 random values).
5. **Step 9a FIDO2 gate bypass** — every corpus object containing a FIDO2 construct gives `ACTION_UNSUPPORTED`
   under core. No closed-schema position lets a real FIDO2 construct sit under a skipped key. 9a fires after
   Step 8 and before 9b.1.
6. **Step 9b pairwise order** on double-defect grants and statements: integer+key → `WIRE_INTEGER`; locator+key →
   `WIRE_STRING`; constraint+bad signature → `WIRE_SIGNATURE`; constraint+bad script → `WIRE_CONSTRAINT`; bad
   script+bad signature → `WIRE_SIGNATURE`; embedded `ThresholdPolicy` `m > n` or unsorted → `WIRE_SIGNATURE`;
   `ScriptPolicy` `m > n` → `CHAIN_SCRIPT_UNSUPPORTED`; tier-2 `kind:"branch"` → `CHAIN_SCRIPT_UNSUPPORTED`.
   Exception: WIRE-06.
7. **WIRE_KEY coverage** — an off-curve value substituted at every 64/66-hex leaf of the corpus gives `WIRE_KEY`
   at every schema key path, including envelopes embedded in `ticket` and `log-fraud`. Hand-built objects covered
   `service.receipt_key`, `providers[].transport_key`, `moderator_key`, `role_policies`, recipient `key` /
   `group`, and transport-binding `key_hex` for each algorithm. `delegate.key`, `delegate.child_seal_key` and
   `recipient_rule.exact_key` were checked by code reading only. Ed25519 and X25519 validators reject the
   non-canonical and small/low-order encodings tried. Exception: WIRE-09.
8. **WIRE_CONSTRAINT** — unsorted `in`, `range` min > max, duplicate quota tuple, registered action with unknown
   argument, and a `where` key named `extensions` all give `WIRE_CONSTRAINT`.
9. **LocatorUri, other vectors** — upper/mixed-case schemes (`WIRE_MEMBER` from the schema); forbidden schemes;
   userinfo, `?`/`#` in authority; `https:host`, `https:/host`, `https:///host`; blossom port 0 / 65536,
   upper-case host or hash, extra path, IPv6 host; magnet upper-case names, missing `xt`, `xt.1`, fragment, empty
   parameter; `nostr://`, `nsec1`, short payload. Every `LocatorUri` schema position is visited by Step 9b.2, and
   no other type or profile argument schema carries one. No verifier call site dereferences a locator.
10. **Exceptions in the wire pipeline** — 4,000 mutations of `authenticator_data_hex` / `client_data_hex` on 19
    FIDO2 envelopes produced no unhandled exception. Only WIRE-01 raises.
11. **Raw vs object path** — `_verify_object_wire(dict)` re-encodes to canonical JCS and runs the same pipeline.
    The only difference is the loss of pre-parse byte defects, which is the declared boundary in
    `CONFORMANCE.md` §3 item 3.

## UNCONFIRMED / design observations (not counted as findings)

- **U1 (UNCONFIRMED):** a `nostr:nprofile1…` whose bech32 TLV carries the relay hint `ws://127.0.0.1:6379/` is
  wire-valid as an avatar locator. `registry/locator-schemes.json:65` says relay hints "MUST obey wss:// + SSRF
  rules" but does not assign a wire-level refusal.
- **U2 (UNCONFIRMED):** `blossom://127.0.0.1/<64hex>`, `blossom://169.254.169.254/<64hex>` and
  `blossom://2130706433/<64hex>` are wire-valid. SPEC-01:225 states the literal ban only for `https`, yet
  `registry/locator-schemes.json:47` says blossom is dereferenced over HTTPS "with identical SSRF guards". Same
  exposure as WIRE-03.
- **U3 (design):** `HttpsUri` (`service.endpoint`, `mirror_endpoints[].url`) accepts loopback and link-local hosts
  at Step 8 with no Step 9b check. The spec imposes only fetch-time rules there.
- **U4 (design):** the forbidden-scheme denylist lets `ldaps:`, `tftp:`, `ftps:`, `telnet:`, `jar:https://…!/`,
  `view-source:`, `feed:javascript:…`, `x-javascript:` and `ms-msdt:` through as "unrecognized future schemes".
  As specified, but `card.links[]` are human-clicked; an allowlist would be safer.
- **U5 (design):** magnet `mt=` and a second, non-content-addressed `xt=` are not in the spec's forbidden list
  and are admitted. The WIRE-04 allowlist covers `mt=`.
- **U6 (editorial):** `CONFORMANCE.md:40` refers to "Steps 1–10" of SPEC-01 §7, which defines steps 1–7, 7b, 8,
  9a, 9b only.
- **U7 (editorial):** `registry/locator-schemes.json` has `authority_forbids_userinfo: false` for `ipfs` /
  `magnet` / `nostr`, while `syntax_invariants.forbid_userinfo_at_authority: true` and the schema pattern forbid
  `@` in every `//` authority.
- **U8 (out of area, UNCONFIRMED):** `schemas/profile-agent.schema.json#/$defs/NormalizedResourcePath` forbids
  literal `.` / `..` segments but accepts `/a/%2e%2e/b`, `/a/..%2fb` and `/a\..\b`. Whether that is exploitable
  depends on executor path decoding.
- **U9 (reference performance, not measured):** the schema allows up to 32 guardian approvals × 32 signatures per
  envelope, all verified in pure Python before any policy binding, with attacker-chosen keys.
