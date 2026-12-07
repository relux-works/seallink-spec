## Slice H (`H-wire-crypto-auth`, white-box red team): SealLink `v1.0.0-draft.24` @ `58ab5b5`

The harness blocked writing `FINDINGS.md`, so the complete report is below. All scripts, PoCs and logs are in `audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/`.

**Result: 9 findings — 0 BLOCKER, 3 HIGH, 1 MEDIUM, 5 LOW — plus 16 verified-clean checks.**

**Headlines**
- **H-01 (HIGH, borderline BLOCKER).** The canonical row `d24-fix13-f10-nostr-other-offcurve-refuse` (NDJSON 3201, `REFUSE NAME_VALUE_INVALID`) depends on a curve check for `nostr.names.<other>`. No normative text states that check.
  - The text points the other way: SPEC-03:23 says "Only `"_"` is read", and SPEC-02:138 lists the name-value checks without it.
  - The schema pattern accepts the value. The CHANGELOG's "added … curve validation" changed code only.
  - Removing just that loop from the reference flips the row to ADMIT. The draft.23 Go clean-room, built from identical text, also ADMITs.
- **H-04 (HIGH).** D24-FIX-13 rewrote the list of expected-host sources at SPEC-01:93 and dropped `expected_rp_id` as a general source. The reference still applies an implicit `expected_hosts = {expected_rp_id}` at all 6 non-auth FIDO2 sites.
  - A verifier that follows the text literally admits `https://evil.<rp_id>` and `https://<rp_id>:8443` assertions on L2 owner-commands, device statements, invocations and session-open. The reference refuses them `WIRE_SIGNATURE`.
  - The draft.23 text listed `expected_rp_id` as a host source, so this sibling-subdomain protection was lost in draft.24.
- **H-02 (HIGH).** D24-FIX-15 claims "exact error-precedence parity" for SPEC-03, but 7 of 9 two-fault probes on the auth and owner entry points diverge from the authoritative SPEC-03 order and from RUNNERS:176/177.
  - `verify_auth_challenge` and `verify_auth_upgrade` share one RUNNERS row, yet return different first codes for the same fault pair.
- **F-08 is fixed in the reference** (17/17 probes), and the CHANGED/GONE rows are determined by the text. However, the text's NameStr branch also captures bare-host `service_id`s, which re-opens an apex fallback the reference does not have (H-03).
- **The wire pipeline (SPEC-01 §7) is clean on precedence: 19/19 two-fault probes match.** Also clean:
  - CBOR (35 probes) and the SSRF host rule (61 probes);
  - x-only key validation and JCS key ordering;
  - SSHSIG interop with stock `ssh-keygen`;
  - isolation of the new M-18/M-19 vectors (10 FIDO2 + 34 SSRF).
- **To re-run:** `bash audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/run_all_H.sh` runs 20 scripts, one Python process at a time, in about 45 s.

### 1. Scope & method

**Scope**
- SPEC-01 in full.
- SPEC-03 §1, §4, §5 and §6.
- SPEC-07 (the SSRF and export parts).
- PROFILE-mail-v1 §2.2 and PROFILE-agent-v1 §2.
- Registries: `crypto-algorithms`, `locator-schemes`, `constraints`, `refusal-codes`, `opreturn-actions`.
- Schemas: `common` and `card`.
- `git diff 945e99c 58ab5b5` for SPEC-01/03/07, `registry/` and `schemas/common.schema.json`, plus the matching hunks of `seallink_verifier.py` and `seallink_ref.py`.
- CHANGELOG lines 22 (D24-FIX-13), 24 (D24-FIX-15) and 33 (errata).

**Method**
1. **Text-vs-reference parity** on:
   - the rp_id/origin algorithm and where expected hosts come from;
   - CBOR and clientDataJSON (I-JSON) parsing;
   - SSRF host and scheme rules, and transport endpoints;
   - x-only keys, JCS, and the migration export denylist.
2. **Sibling sweep:**
   - all 6 FIDO2 entry points;
   - every URI-typed schema field;
   - every x-only key site in name values.
3. **Driving the reference** with mutated copies of canonical vectors, using `execute_security_case` or calling the helpers directly. FIDO2 assertions were re-signed with the builders' deterministic keys (`tools/build_draft15_suite.py:76-81`) or with my own keys.
4. **Precedence:** 19 wire-level and 9 SPEC-03 two-fault probes, plus one policy-apply probe.
5. **Prior findings:** I re-checked R23-6 H-6, M-18, M-19, L-16, L-18, H-7 and L-14, and red-team R23-3 F-08, F-09, F-10 and F-39. The red-team PoCs are copied into `prior_r23_3/` and driven by `regress_*.py`.

The canonical NDJSON was used for diagnosis only.

### 2. Verified clean

| # | Check | Evidence | Result |
|---|---|---|---|
| V1 | SPEC-01 §7 precedence, two faults per probe. Pairs checked: <br>• 2a vs 2b (BOM or trailing space vs depth 17); 2c (malformed number) vs 3; <br>• 3 vs 4b, 4b vs 4c, 4c vs 4d, 4d vs 5, 5 vs 6, 6 vs 7; <br>• payload.type with no fallback to root `type`; <br>• 7b vs 8, 8 vs 9a, 9a vs 9b.3; <br>• 9b.1 vs 9b.3, 9b.2 vs 9b.3, 9b.2 vs 9b.4, 9b.3 vs 9b.4, 9b.4 vs 9b.5; <br>• Step 10 outpoint distinctness vs recovery script. | `check_wire_precedence.py` | 19/19 |
| V2 | CBOR rules at SPEC-01:81-84: <br>• RFC 8949 bytewise key order (CTAP2 length-first is rejected); <br>• booleans distinct from integers; ±0 and bignum/float numeric duplicates rejected; <br>• shortest floats; NaN must be `f97e00`; Infinity as f16; <br>• Tag 2/3 at least 9 bytes with no leading zero; <br>• depth 16 including tags; no indefinite lengths; no non-shortest integers or simple values; no trailing bytes. | `check_cbor_rules.py` | 35/35 |
| V3 | Public-host rule on 61 spellings: <br>• RFC 1918, loopback, link-local, CGNAT, 0/8; <br>• `2130706433`, `0x7f.1`, `127.1`, `0177.0.0.1`; <br>• IPv4-mapped IPv6, ULA, fe80 with zone, NAT64, 6to4, Teredo, `4000::`, `3fff::`, `5f00::`; <br>• userinfo and `%2f` tricks; <br>• trailing dot, uppercase, `_`, IDN U-label, `.localdomain`, longer than 253 characters, bad ports; <br>• 7 public controls. | `check_ssrf_hosts.py` | 61/61 |
| V4 | BIP-340 x-only validity vs an independent on-curve test (x=0, p−1, ≥p, 2^256−1, G.x), plus uppercase and 63-hex inputs. | `check_xonly_validation.py` | clean |
| V5 | The SSHSIG 103-byte preimage interoperates with OpenSSH 10 `ssh-keygen -Y sign -n seallink-v1`. | `check_sshsig_keygen.py` | clean |
| V6 | JCS: keys sorted by UTF-16 code units (😀 before U+FFFD; code-point order gives `WIRE_NOT_CANONICAL`); integer forms; escape rules. | inline probe | matches SL-WIRE-006/-007 |
| V7 | R23-6 M-18: each FIDO2 MUST now has an isolating vector. Each has a valid signature, authData equal to the baseline, and exactly one changed clientData member or input. | `check_m18_m19_isolation.py` | 10/10 |
| V8 | R23-6 M-19: all `d24-locator-*`, `d24-transport-*` and `d24-card-transport-*` fixtures refuse `WIRE_STRING`, and become ADMIT when only the Step 9b.2 validators are switched off. | same | 34/34 |
| V9 | uint53 coercion for eq/in/not_in/range: the reference matches the SPEC-01 §6.2 table and the vectors. | `check_constraints_uint53.py` | 19/19 |
| V10 | F-08 on auth-challenge and auth-upgrade: <br>• malformed, `?` or `http://localhost` (dev flag off) service_ids refuse `AUTH_CHALLENGE_INVALID`; <br>• honest controls admit; <br>• `chrome-extension:`, `filesystem:`, `view-source:`, C1 and empty native origins are rejected; <br>• verifier initialisation raises on an `https://` allowed origin. | `regress_f08.py` | 17/17 |
| V11 | The original F-09 bypasses are refused. | `regress_f09.py` | 17/17 |
| V12 | F-10 in the reference: <br>• off-curve `names.<k>` is refused; <br>• `names.bob == link.grant` is admitted, per SPEC-03:43; <br>• `names._ == link.grant` is refused. | `regress_f10_f39.py` | 4/4 |
| V13 | F-39 sub-items H1-01/02/03/08/09 and NEW-S1-03..07 behave as fixed, and each has matching text in SPEC-01. | same | 26/26 |
| V14 | Policy-apply order: the canonical row reproduces, and an issuer-mismatch + wrong-kind probe returns `NAME_OWNER_MISMATCH`, per SPEC-03:193 order (1). | `regress_r23_6.py`, `scratch/probe_policy_apply.py` | holds |
| V15 | Step 9b.2 covers every URI-typed schema field in the reference: card avatar/avatars/links/relays/transports, manifest endpoint and mirror endpoints, statement locators and the transport-binding endpoint. `NameValue.nostr.relays` is checked at name resolution. | code read + V8 | complete |
| V16 | No hostile FIDO2 origin is admitted by the reference: sibling subdomain, apex, cross-port, `HTTPS://`, userinfo, path, query, fragment, backslash, IP literal, trailing dot, `evil.localhost`, punycode look-alike. | V10, H-04 PoC, 93-entry scan (`scan_fido_origins.py`) | none admitted |

**Lead-hint rows: does the draft.24 text determine the canonical outcome?**

| Row | Canonical | Determined by text? | Anchor |
|---|---|---|---|
| `d24-fix13-f08-init-verifier-bad-fido2-origin-refuse` | `ORIGIN_UNVERIFIED` | Yes | SPEC-01:92 "verifier initialization MUST fail closed"; RUNNERS:48, :208 |
| `d24-fix13-f10-nostr-other-offcurve-refuse` | `NAME_VALUE_INVALID` | **No** | see **H-01** |
| `d19-mc2-{ac,au}-fido2-sub-localhost-refuse` | `AUTH_CHALLENGE_INVALID` | Yes | SPEC-03:178 names "`https://sub.localhost`" among the incompatible origins that "MUST fail closed"; auth-upgrade inherits this via SPEC-03:181 |
| `d19-mc1-fido2-origin-bad-rp-host` (was ADMIT) | `AUTH_CHALLENGE_INVALID` | Yes | SPEC-03:178 "ANY malformed URI" |
| `fido2_wire_checks#clientdata-underflow-1e-9999-refuse`, `#clientdata-c1-control-u0085-refuse` | `WIRE_SIGNATURE` | Yes | SPEC-01:87 |
| `fido2_wire_checks#native-origin-ios-bundle-admit` | PASS | Yes | SPEC-01:92 (a); RUNNERS:285 now passes the item's `allowed_origins`. Safety: see N-2. |
| `jcs_negative#neg-trailing-depth-17-wire-size` | `WIRE_SIZE` | Yes | SPEC-01:203 (2a covers only BOM, first byte and trailing whitespace) and :204 ("even if … trailing bytes") |
| 11 SSRF rows (`ldaps`, `ssh`, `filesystem`, `view-source`, `[4000::1]`, `wss://127.0.0.1`, `sftp ..`, transport-binding https/ssh, card https/nostr) | `WIRE_STRING` | Yes, and each is isolated (V8) | SPEC-01:235-236; registry `forbidden_schemes` and `require_ipv6_global_unicast_cidr` |

**Your three FIDO2 questions**

*Does the text now define the exact matching rule?* For the origin string, yes. SPEC-01:93 (b) fixes:
- **Scheme:** lowercase `https`; `http` only for exact `localhost` with the dev flag.
- **Host:** an ASCII DNS name equal to rp_id or a subdomain of it, never `*.localhost`.
- **Port:** 1..65535 with no leading zero; the effective default is 443 or 80.
- **Forbidden:** IP literals, trailing dot, uppercase. IDN hosts are accepted only as A-labels, via `RpIdStr`.

The gaps are in where expected hosts come from (H-03, H-04) and in case normalisation of `service_id` (N-3).

*Is any honest browser flow now refused?* Not by the draft.24 auth changes. The two removed ADMIT rows accepted a `https://localhost` origin for a service at `https://sub.localhost`, an apex fallback that no browser produces. Three older limits remain:
- non-auth entry points refuse consoles on a subdomain or a non-default port unless `expected_hosts` is configured (H-04);
- `ssh://user@host` transport endpoints are refused (H-08);
- localhost flows have zero positive vectors (H-09).

*Is any hostile origin still accepted?* The reference admits none (V16). The literal text does admit two:
- an apex-origin assertion for a mismatched bare-host `service_id` (H-03);
- sibling-subdomain and cross-port assertions on owner-command, statement, invocation and session-open (H-04).

### 3. Findings

| ID | Severity | Title | Anchors |
|---|---|---|---|
| H-01 | HIGH (borderline BLOCKER) | Canonical row 3201 needs a curve check on `nostr.names.<other>` that no text states; the text says only `_` is read | SPEC-03:23, :43, :44; SPEC-02:138; refusal-codes.json:39; name-value.schema.json:56-63; CHANGELOG.md:22 |
| H-02 | HIGH | SPEC-03 auth and owner precedence: 7/9 two-fault probes diverge and the sibling entry points disagree, contradicting D24-FIX-15 | SPEC-03:178, :179, :181, :190; SPEC-01:246; RUNNERS.md:170, :176, :177; CHANGELOG.md:24 |
| H-03 | MEDIUM | SPEC-03:178's NameStr branch captures bare-host `service_id`s, giving an apex fallback in the text that the reference refuses | SPEC-03:178; SPEC-01:93; `NameStr` |
| H-04 | HIGH | The D24-FIX-13 rewrite of SPEC-01:93 dropped `expected_rp_id` as a host source; the reference keeps it at 6 sites; the literal text admits sibling-subdomain and cross-port assertions on owner-command, statement, invocation and session-open | SPEC-01:93; SPEC-03:190; SPEC-06:24, :25, :145, :146, :184; seallink_verifier.py:5317, :15585, :15736, :16281, :16541, :18488 |
| H-05 | LOW | `ipfs://` must be a "valid CIDv1" but the reference checks only a regex; R23-3 F-09 item 7 is claimed closed but is not | SPEC-01:237; seallink_ref.py:5126, :5423 |
| H-06 | LOW | SPEC-01:74 ("unconfigured expected_rp_id MUST fail closed") contradicts 3 canonical ADMIT rows; SPEC-03:181 cites the private helper `_rp_id_matches_service` | SPEC-01:74; SPEC-03:181 |
| H-07 | LOW | The SPEC-07 export denylist says ASCII-lowercase; the reference uses Unicode `str.lower()`, which maps U+212A to `k`. R23-6 L-14 is only partly fixed | SPEC-07:30; seallink_verifier.py:103, :124 |
| H-08 | LOW | Transport endpoints: the reference enforces rules the text does not state, refuses the honest form `ssh://git@host`, and its result depends on scheme case | SPEC-01:235; seallink_verifier.py:345-372 |
| H-09 | LOW | No positive FIDO2 vector has `rp_id = localhost`, and the local-dev flag is not a runner input | SPEC-01:93; RUNNERS §2, §4.3 |

#### H-01 (HIGH, borderline BLOCKER): `d24-fix13-f10-nostr-other-offcurve-refuse` rests on an unstated rule

**What the text says**
- **SPEC-03:23:** the `nostr` member is `"<64hex>"` or `{"names":{"_":"<64hex>"},"relays":{...}}`, then: "Only `"_"` is read. **Strictly zero protocol authority**".
- **SPEC-03:43:** key disjointness covers "`nostr` (direct 64-hex string OR NIP-05 **`names._` strictly** — never arbitrary `names.<other>`!)".
- **SPEC-02:138** lists the checks on owner-authored name values: "strict UTF-8 + `<= 520` B + canonical Restricted JCS + case-fold alias check … + `schemas/name-value.schema.json` (plus `SL-IDEN-003` key-disjointness …)". The only `NAME_VALUE_INVALID` causes it names are "UTF-8 / `521..1023`-byte / other JCS / schema / disjointness violations". SPEC-03:44 repeats this.
- **registry/refusal-codes.json:39** describes `NAME_VALUE_INVALID` as "exceeds 520 bytes, violates strict link / m member grammar, or violates SL-IDEN-003". It does not mention `nostr`.
- **name-value.schema.json:62** types `names.*` as `XOnlyPubkey64`, which is just the pattern `^[0-9a-f]{64}$`. `"00"*32` passes; "Valid BIP-340 …" is only a non-validating description.
- **Curve checks** are a SPEC-01 Step 9b.3 pass over wire objects, and name values never go through §7.
- **No line in the corpus** states a curve check for `names.<k>`.
- **CHANGELOG.md:22** says D24-FIX-13 "added secp256k1 x-only curve validation across all `nostr.names.<k>`". Only `seallink_verifier.py:3268-3272` changed.

**Failure scenario**
- The name value is `{"link":{"grant":G},"nostr":{"names":{"_":N,"bob":"00…00"}}}`. x = 0 is not on secp256k1.
- A clean-room that follows SPEC-02:138 and SPEC-03:23/:43 checks the schema (passes), checks disjointness on `_` (passes), checks the relays, and ADMITs.
- The canonical row expects `REFUSE NAME_VALUE_INVALID`. The draft.23 Go clean-room ADMITs.
- The Tier-2 path has the same unstated rule (`:14599`, mapped to `TICKET_PROOF_INVALID`, against PROFILE-artifact:71). No vector covers that path.

**PoC:** `poc_nostr_names_other_curve_unstated.py`
- The reference matches the canonical row (`REFUSE NAME_VALUE_INVALID`).
- Schema validation returns no error.
- All four text anchors are present, and no corpus line states the rule.
- With only the `names.<other>` loop removed, the result is `('ADMIT', None)`.
- Output ends `RESULT: CONFIRMED`.

**Fix:** Either:
- state the curve check in SPEC-03 §1.1 and SPEC-02:138 (and PROFILE-artifact:71), change "Only `_` is read" to "only `_` carries SL-IDEN-003 semantics", and extend the registry description; or
- drop the rule and re-expect the row as ADMIT.

#### H-02 (HIGH): SPEC-03 auth/owner precedence does not follow the text, and the sibling entry points disagree

**What the text says**
- **RUNNERS.md:170:** "every domain entrypoint MUST evaluate stages in this fixed order … the owning `spec/SPEC-*.md` … sections are authoritative".
- **SPEC-03:179 (named auth):** "resolves `name` …, runs the universal origin/rebind/end gate (… `WARD_AUTONOMOUS_FORBIDDEN`), verifies `manifest/1` …, and verifies the presented `AuthEntryProof` … `entry.presence` … (`WIRE_SIGNATURE` otherwise), and strictly **after** caller signature and entry-key authentication succeed, `entry.seal` MUST be verified unspent".
- **SPEC-03:190 (owner-command)** says the same: gate, then manifest, then `DeviceEntryProof`, then ceiling, then presence, and "strictly **after** … authentication succeed … whose `seal` is unspent".
- **RUNNERS:176/:177** state the same sequence with arrows; :176 puts expiry before key/signature authentication.
- **SPEC-03:178** verifies "the signature under `(auth_alg, auth_pubkey, rp_id?)`" after the nonce and expiry checks. **SPEC-01:246** (Step 9b.4) binds only `payload.rp_id == policy.rp_id` at the wire level.
- **CHANGELOG.md:24** claims "`SPEC-03` … exact error-precedence parity".

**Observed (`poc_spec03_auth_precedence.py`).** Each probe starts from a canonical single-fault row and adds one fault.

| Probe | Reference | Text / RUNNERS |
|---|---|---|
| P1 auth-challenge: ward subject + no `auth_proof` | `AUTH_KEY_UNPINNED` | `WARD_AUTONOMOUS_FORBIDDEN` |
| P2 auth-upgrade, same pair | `WARD_AUTONOMOUS_FORBIDDEN` | same as text |
| P3 owner-command: ward owner + no `device_proof` | `DEVICE_UNAUTHORIZED` | `WARD_AUTONOMOUS_FORBIDDEN` |
| P4 owner-command: level > ceiling + spent device seal | `SEAL_SPENT` | `DEVICE_UNAUTHORIZED` |
| P5 auth-upgrade: UV unmet + spent auth seal | `SEAL_SPENT` | `WIRE_SIGNATURE` |
| P6 auth-challenge, same pair | `WIRE_SIGNATURE` | same as text |
| P7 auth-upgrade: provisional key mismatch + expired | `AUTH_KEY_UNPINNED` | RUNNERS:176 gives `AUTH_CHALLENGE_EXPIRED`; the SPEC-03:181 sentence lists the key check first, so the text conflicts with itself |
| P8 auth-challenge: `policy.pks ≠ [auth_pubkey]` + unknown nonce | `WIRE_SIGNATURE` (at wire) | `AUTH_CHALLENGE_INVALID` |
| P9 auth-challenge: same + expired | `WIRE_SIGNATURE` | `AUTH_CHALLENGE_EXPIRED` |

**Why the reference differs**
- auth-challenge runs the origin/ward gate after authentication (`seallink_verifier.py:4906`).
- owner-command does the same (`:5350-5351`); device-signed statements share that shape (`:15769`).
- auth-upgrade runs the gate read-only *before* returning authentication errors (`:5107-5141`).
- `verify_wire_bytes` binds m, alg and pks for auth objects at the wire level (`:2265-2277`), which Step 9b.4 does not state.

**Failure scenario**
- Conforming implementations return different refusal codes for the same request.
- P1 vs P2 and P5 vs P6 show the reference cannot satisfy the single RUNNERS row that covers both entry points.
- Every base row reproduces. I found no canonical row that depends on these orders, but that scan was not exhaustive.

**PoC:** `poc_spec03_auth_precedence.py` ends `RESULT: CONFIRMED -- 7 SPEC-03 precedence divergences`.

**Fix:**
- State one order in SPEC-03 §5/§6 and RUNNERS:176-178, and make all three entry points follow it. "Authenticate first, then gate" fits SPEC-06:204 (no journal writes before authentication).
- List the provisional-key check explicitly (P7).
- Either put the auth policy binding (m, alg, pks) into Step 9b.4, or move it to the domain step.
- Add two-fault vectors for these probes.

#### H-03 (MEDIUM): the NameStr branch captures bare-host `service_id`s

**What the text says (SPEC-03:178)**
- `service_id` may be "the verified HTTPS origin host `host[:<1..65535>]`".
- The derivation is: "if `service_id` parses as a valid web origin matching `sig_rp_id` or … a strict subdomain …, derive `{service_origin}`; else if `expected_rp_id` is configured AND `service_id` is a valid `NameStr`…, derive `{expected_rp_id}`; otherwise … **MUST fail closed**".
- `NameStr` is `^[a-z0-9][a-z0-9./_-]{0,254}$`, which matches every lowercase dotted hostname.
- SPEC-01:93's "NEVER silently falling back" covers only URI `service_id`s.

**Failure scenario**
- Inputs: `service_id = "login.example.com"`, `expected_rp_id = rp_id = "example.org"`, origin `https://example.org`.
- Text: the bare host does not match rp_id, so the NameStr branch gives `{example.org}`, and the assertion is admitted.
- Reference: the parse succeeds, so it never reaches the NameStr branch (`seallink_verifier.py:4844-4853`), and refuses `AUTH_CHALLENGE_INVALID`.
- `host:port` and `https://` forms agree, because they are not NameStrs.
- auth-upgrade inherits the same rule (`:5070`).

**PoC:** `poc_fido2_bare_host_namestr_fallback.py`. One probe diverges and all 4 controls agree; output `RESULT: CONFIRMED`.

**Fix:** Only `service_id`s that do not parse as a web origin may reach the NameStr branch.

#### H-04 (HIGH): draft.24 removed the expected-host source used by non-auth FIDO2 entry points

**Text before and after**
- **draft.23 SPEC-01** (`git show 945e99c`): expected hosts are "derived from `executor_cfg.expected_hosts`, `expected_rp_id`, or parsed `service_id` host".
- **draft.24 SPEC-01:93:** expected hosts are derived from "`executor_cfg.expected_hosts`, parsed `service_id` origin …, or `expected_rp_id` strictly when `service_id` is a `NameStr`". The stated goal is "preventing sibling-subdomain, apex-domain, and cross-port WebAuthn origin replay".
- **SPEC-03:190 and SPEC-06:24/:25/:145/:146/:184** say only "explicit local FIDO2 `expected_rp_id` + exact `expected_hosts`". These objects have no `service_id`.
- That phrase cannot mean expected_hosts must be configured, because three canonical ADMIT rows supply none: `d15-hw-owner-command-fido2-uv-admit`, `d15-hw-statement-fido2-up-admit` and `d15-hw-grant-recipient-fido2-uv-invocation-admit`.

**Reference:** it defaults to `{eff_rp}` at `seallink_verifier.py:5317`, `:15585`, `:15736`, `:16281`, `:16541` and `:18488`. This default is unchanged since draft.23.

**Failure scenario**
- I re-signed the canonical L2 `keyholder-halt` owner-command and a config-section statement with the vector keys. The assertions come from `https://evil.seallink.local` (an attacker-held sibling subdomain) or `https://seallink.local:8443`.
- Reference: `REFUSE WIRE_SIGNATURE`.
- A text-literal verifier, applying only rule 3(b) because no host source exists: ADMIT.
- The reverse is a liveness problem: the reference refuses an honest console on a subdomain or non-default port, and the text does not say that `expected_hosts` is needed.

**PoC:** `poc_fido2_nonauth_implicit_hosts.py`
- The baseline rows ADMIT.
- 4 of 4 subdomain and port probes diverge: the reference returns `WIRE_SIGNATURE`, the text-literal verifier ADMITs.
- The script confirms the draft.23 text listed `expected_rp_id` as a host source.
- Output `RESULT: CONFIRMED`.

**Fix:**
- Restore `{expected_rp_id}` on the default port as the host source for FIDO2 objects that have no `service_id`. Keep "never fall back" for URI `service_id`s.
- Add a subdomain-origin REFUSE vector per entry point.

#### H-05 (LOW): `ipfs://` "valid CIDv1" is checked only by regex

- **Text (SPEC-01:237):** an `ipfs://` LocatorUri "MUST carry a valid CIDv1 multibase identifier".
- **Reference:** the check at `seallink_ref.py:5126` / `:5423` is an alphabet-and-length regex. `ipfs://b` + `a`×50 decodes to CID version 0, yet passes Step 9b.2 and full card wire validation.
- **Status:**
  - This is R23-3 F-09 item 7, which is claimed closed.
  - Every `ipfs://` URI in the vectors is a real CIDv1 or a CIDv0 negative (`scratch/scan_ipfs.py`), so no row depends on it.
  - Content is hash-verified before use, so the impact is low.
- **PoC:** `poc_ipfs_cidv1_regex_only.py` shows 3 non-CIDv1 locators admitted; `RESULT: CONFIRMED`.
- **Fix:** Decode the multibase and require version 1, a codec, and a complete multihash. Alternatively, weaken the text and add a vector.

#### H-06 (LOW, editorial): rp_id wording contradictions

- **SPEC-01:74 vs three ADMIT rows.** SPEC-01:74 says "An unconfigured or mismatched `expected_rp_id` MUST fail closed **`AUTH_CHALLENGE_INVALID`** on `seallink-auth-challenge/1`…". Yet 3 canonical auth-challenge rows ADMIT with no `expected_rp_id`, via the service-host path: `d17-mut-fido2-service-host-port-1-admit`, `…-65535-admit` and `d19-mc1-svc-origin-port-65535-exact-admit`. This wording is unchanged since draft.23.
- **Private helper in normative text.** SPEC-03:181 writes the auth-upgrade rule as "… OR `_rp_id_matches_service`". That private Python helper, and the harness key `expected_provisional_rp_id`, are not defined anywhere else in the corpus.
- **PoC:** `poc_fido2_rp_text_editorial.py`; `RESULT: CONFIRMED`.
- **Fix:**
  - Reword SPEC-01:74 as "mismatched, or (when unconfigured) `sig_rp_id` ≠ the parsed `service_id` host".
  - Replace the helper name with the SPEC-03:178 rule.

#### H-07 (LOW): SPEC-07 export denylist casing

- **Text (SPEC-07:30):** both the media type and the path segments are normalised by "ASCII-lowercasing".
- **Reference:** it uses `.lower()` at `seallink_verifier.py:103` and `:124`.
- **Divergences:** U+212A KELVIN SIGN lowercases to ASCII `k`. These three items are refused by the reference but allowed under the text's ASCII rule:
  - `application/p\u212acs8`
  - `mail/id.\u212aey`
  - `\u212aeys/wallet.bin`
- **Status:** no vector depends on this, and the impact is parity only. Prior L-14 is only partly fixed.
- **PoC:** `poc_spec07_unicode_lowercase.py`; `RESULT: CONFIRMED -- 3 export items diverge`.
- **Fix:** Lowercase ASCII only in the reference, or refuse non-ASCII letters in the text.

#### H-08 (LOW): transport endpoint rules the text does not state

- **Text (SPEC-01:235):** other transports need only "a non-forbidden scheme and validated public host", and "`ssh://` [is] permitted … with a validated public host".
- **Reference** (`seallink_verifier.py:345-372`):
  - applies the full HttpsUri/RelayUri grammar to any lowercase `https://` or `wss://` value, on any transport;
  - refuses `@`, `#` and `\` in every `://` value.
- **Signed transport-binding statements (full wire validation):**

  | Endpoint | Transport | Reference | Text |
  |---|---|---|---|
  | `ssh://git@example.org/repo` (honest form) | ssh | `WIRE_STRING` | ADMIT |
  | `https://…/_matrix#x` | matrix | `WIRE_STRING` | ADMIT |
  | `https://…/a{b}` | matrix | `WIRE_STRING` | ADMIT |
  | `HTTPS://…/a{b}` | matrix | ADMIT | ADMIT |

  The last two rows show the reference's result depends on scheme case.
- **PoC:** `poc_transport_endpoint_unstated_rules.py`; `RESULT: CONFIRMED`.
- **Fix:**
  - Specify the endpoint grammar, including whether userinfo is allowed on `ssh`.
  - Lowercase the scheme before branching.
  - Add a positive `ssh://` vector.

#### H-09 (LOW, coverage): the localhost FIDO2 admit path has no positive vector

- **The gap:** the two removed `d19-mc2-*-sub-localhost-admit` rows were the only ADMITs with `rp_id = "localhost"`. All 4 remaining localhost rows REFUSE.
- **Untested flag:** the local-dev flag in SPEC-01:93 is neither a RUNNERS input nor a runner-contract input.
- **Consequence:** an implementation that refuses every localhost flow, or never honours the flag, still reproduces every canonical row.
- **PoC:** `poc_localhost_positive_coverage.py`; `RESULT: CONFIRMED`.
- **Fix:**
  - Add ADMIT vectors for `https://localhost` and `https://localhost:8443`.
  - Add an `allow_http_localhost` runner input with one ADMIT and one REFUSE vector.

### 4. Prior-finding regression

| Prior ID | Status | Evidence |
|---|---|---|
| R23-6 H-6 (signature-entry pk typing) | **FIXED** | SPEC-01:243 now types `DeviceSignatureEntry.pk` by `policy.alg`; row 2066 returns `WIRE_KEY` |
| R23-6 M-18 | **FIXED** | V7 (10/10 isolating vectors) |
| R23-6 M-19 | **FIXED** | V8 (34/34); the registry now has `max_host_length: 253` |
| R23-6 L-16 (07e traceability) | **FIXED** | The 3 vectors are tagged SL-WIRE-018 with no "§6.4"; the off-curve row is tagged SL-WIRE-012/013 |
| R23-6 L-18 | **FIXED** | SPEC-01:34-35 (AvatarRef.bytes carve-out), :47 (0x01/0x02), registry commitments, :203-204 plus the new vector |
| R23-6 H-7 (policy-apply order) | **FIXED** | V14 |
| R23-6 M-12 (the `#` ban part) | **FIXED** | `d24-locator-https-fragment-ban` is isolated |
| R23-6 L-14 | **PARTLY** | See H-07 |
| draft.23 slice H-04 (RUNNERS §5.1 drift) | **PARTLY** | Parts (a) and (c) are fixed. Part (b) is not: the module tag on 3 `negative_signaturesets` entries (including the new `sigset-fido2-eddsa-origin-outside-rpid`) is still undocumented at RUNNERS:282 |
| R23-3 F-08 | **FIXED in the reference**, with text residue | 17/17 (V10); the text residue is H-03, and the rewrite itself caused H-04 |
| R23-3 F-09 | **PARTLY** | 17/17 original bypasses are refused (V11); item 7 is not fixed (H-05) |
| R23-3 F-10 | **PARTLY** | The reference is fixed (V12), but the normative text is unchanged (H-01) |
| R23-3 F-39 | **FIXED** (10 of 11 sub-items; H1-05 is deferred at CHANGELOG.md:32) | V13 |

### 5. Notes (unconfirmed or informational)

- **N-1: scheme-less transport endpoints.** Values such as `169.254.169.254:80`, `[::1]:22`, `127.0.0.1` and `localhost:5222` pass wire validation. The text limits SSRF checks to `<scheme>://` forms, so text and reference agree; this matters only for clients that connect automatically.
- **N-2: `ios:bundle-id:` origins.** No platform emits this form; Apple native passkeys use `https://` associated domains. Accepting it is an operator opting in to a string the client asserts. That adds no attack surface under WebAuthn's model, where the client asserts the origin anyway, but the text presents it as a platform format.
- **N-3: `service_id` case.** The reference lowercases parsed `service_id` hosts (`seallink_verifier.py:310`). SPEC-03:178 says "exact parsed ASCII hostname" and does not say whether to normalise case.
- **N-4: Step 7b on envelope-shaped unsigned types.** A `{"payload":{"type":"seallink-journal-entry/1","kind":"session-state",…}}` or an envelope-shaped cert-entry with `migration-accept`, on a core-only verifier:
  - the reference returns `WIRE_MEMBER`, because the sub-kind check is an `elif` skipped when `payload` is present (`:2216-2225`);
  - a SPEC-01:215 reader would return `ACTION_UNSUPPORTED`;
  - these objects are malformed either way.
- **N-5: executor-level allowed origins.** Invalid entries in `executor_cfg.allowed_fido2_origins` are silently dropped (`:4684-4686`) rather than failing closed. The text requires fail-closed only at verifier initialisation, and dropping is fail-safe.
- **N-6: CBOR text strings.** The reference rejects invalid UTF-8 in CBOR text strings; SPEC-01:81-84 does not say so. No vector depends on it.

### 6. Files created

All files are in `audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/`; nothing else in the repo was touched.

- **PoCs** (each ends `RESULT: CONFIRMED` and exits 0):
  - `poc_nostr_names_other_curve_unstated.py` (H-01)
  - `poc_spec03_auth_precedence.py` (H-02)
  - `poc_fido2_bare_host_namestr_fallback.py` (H-03)
  - `poc_fido2_nonauth_implicit_hosts.py` (H-04)
  - `poc_ipfs_cidv1_regex_only.py` (H-05)
  - `poc_fido2_rp_text_editorial.py` (H-06)
  - `poc_spec07_unicode_lowercase.py` (H-07)
  - `poc_transport_endpoint_unstated_rules.py` (H-08)
  - `poc_localhost_positive_coverage.py` (H-09)
- **Verified-clean checks:** `check_wire_precedence.py`, `check_m18_m19_isolation.py`, `check_cbor_rules.py`, `check_ssrf_hosts.py`, `check_sshsig_keygen.py`, `check_xonly_validation.py`, `check_constraints_uint53.py`
- **Regression scripts:** `regress_f08.py`, `regress_f09.py`, `regress_f10_f39.py`, `regress_r23_6.py`
- **Helpers:** `hharness.py`, `extract_cases.py`, `scan_fido_origins.py`, `scan_runner_codes.py`, `show_fido_case.py`
- **Prior PoCs:** `prior_r23_3/poc_{08,09,10,39}_*.py`, with only `REPO_ROOT` repointed
- **Runner:** `run_all_H.sh`
- **Logs:** `logs/*.log`, including `logs/run_all_H.log`
- **Scratch:** `scratch/`, which holds the working probes, `selected_cases.json`, `fido_origin_scan.json` and `r23-3-REPORT.md`
