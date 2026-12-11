# Surface W (+ X-01..X-04): Phase-2 results, SealLink `v1.0.0-draft.27` @ `bff3788`

Sub-reviewer W's results, saved and condensed by the lead auditor (the harness blocks subagent report files). All verdicts come from the unmodified `tools/` reference, driven through `../_harness.py` with strict jsonschema 4.23.0. A script's exit code is 0 iff its claim reproduces.

| ID | Class | Severity | Script |
| --- | --- | --- | --- |
| W-01 / X-01 | II | LOW (+ SL-ARCH-010 defect) | `poc_W-01_registry-narrowing-type-guard.py` |
| W-02 | III (signer-side spec contradiction) | LOW | `check_W-02.py` |
| W-03, W-09, W-10 | out of gate scope (`profiles/drafts/`, non-normative per SPEC-00:114) | n/a | — |
| W-04 | I | MEDIUM | `poc_W-04_notin-denylist-alias-bypass.py` |
| W-05 / X-04 | III | n/a | `check_W-05.py` |
| W-06 | III | n/a | `check_W-06.py` |
| W-07 | III | n/a | `check_W-07.py` |
| W-08 | I | LOW | `poc_W-08_statement-head-role-rollback.py` |
| W-11 | III (wallet obligation, SPEC-03:43) | n/a | inspection |
| W-12 | III (outside verifier scope) | LOW advisory | inspection |
| W-13, W-16 | III (W-16: LOW hardening) | n/a | `check_W-13_W-16.py` |
| W-14 | III | n/a | `check_W-14.py` |
| W-15 | III | LOW residual | `check_W-15.py` |
| W-17 | I | LOW | `poc_W-17_opaque-transport-private-ip.py` |
| W-18 | III | LOW residual | `check_W-18.py` |
| W-19, W-20 | III (spec consistency; all fail closed) | LOW | inspection |
| X-02 | III | n/a | `check_X-02.py` |
| X-03 | III | n/a | `check_X-03.py` |
| W-NEW-1 | reference-only defect | LOW | `poc_W-NEW-1_local-args-schema-unenforced.py` |

## Class I / II

**W-01 / X-01 — Class II — LOW, plus a release-consistency defect.**
- The prose (SPEC-01:180-185, D27-FORK-2) lets `prefix`/`suffix` narrow to `eq`/`in` only for arguments whose declared type is `"string"`.
- The machine-readable `registry/constraints.json:36,44` `narrowing_rule` omits that guard.
- The reference refuses every variant with `GRANT_CHILD_WIDER` (`tools/seallink_ref.py:3430,:3440`; `tools/seallink_verifier.py:18980-19004`). A model that evaluates the registry rule strings verbatim admits a child wider than its parent.
- Existing `uint53` vectors would catch a registry-literal port. Untyped arguments have no vector, and `vectors/RUNNERS.md:333` defaults `arg_type` to `"string"`.
- The library default `capability_narrows(arg_types=None) → "string"` (`seallink_ref.py:3472`) is latent: no verifier caller passes `None`.
- **Fix:** add the guard to the registry rule; fail closed on untyped arguments; add vectors.

**W-04 — Class I — MEDIUM.** `not_in` denylists compare exact code points, but the identifiers on the effect side have several spellings.
- `mail/send.to not_in ["ceo@example.com"]` admits `CEO@example.com` and `ceo+x@example.com`.
- `mail/list.folder not_in ["INBOX"]` admits `inbox`.
- Allowlists fail closed, and `mail/read` is protected by its server-observed folder binding.
- **Evidence:** SPEC-01:21,:179; `registry/actions.json:32,:63,:101`; `tools/seallink_ref.py:3380-3385`.
- **Fix:** forbid `not_in` on identifier-valued arguments, or define canonical forms and evaluate predicates on the canonical effect target.

**W-08 — Class I — LOW.**
- A local verifier that has not yet seen an older owner (`role`) statement accepts it, because the only lower bound is `prev_role`. This rolls back a newer device-signed host-key statement, which is then refused with `MANIFEST_ROLLBACK`.
- Bare `host:22` and `host` endpoints each get their own anti-rollback scope.
- **Evidence:** SPEC-03:93,:95,:102; `tools/seallink_verifier.py:18910-18934`.
- **Fix:** a role statement must exceed the cross-class head unless the device entry is closed; canonicalise bare endpoints before computing `subject_scope_key`.

**W-17 — Class I — LOW.**
- Opaque transport addresses such as `xmpp:127.0.0.1`, `sip:10.0.0.1` and `irc:169.254.169.254/x` pass the SSRF check. The same hosts written in `host:port` form are refused.
- **Evidence:** SPEC-01:235 rule (4); `tools/seallink_verifier.py:371-461`.
- **Fix:** host-check the opaque part of host-addressed schemes.

**W-NEW-1 — LOW (reference ≠ spec).**
- On the signed-invocation path the reference validates only the registry `args_schema` (`tools/seallink_verifier.py:2815-2823`). An executor-local action profile's `args_schema` and `allowed_where_predicates` are ignored, so wrong-typed and undeclared arguments are admitted.
- On the bearer path, an inline object schema raises `TypeError` instead of refusing (`:194-201`).
- **Fix:** validate registry and local profiles through one helper on both paths.

## Class III (defended)

- **W-02:** OpenSSH `ssh-keygen -Y sign` and agent signatures over a raw digest are valid, so a blind-signing envelope that verifies is correctly admitted.
  - Spec contradiction: SPEC-01:64 and `registry/key-roles.json:90` advertise these workflows, while SPEC-01:262 forbids blind signing.
  - Fix: reword the SPEC-01:64 text as format compatibility only; require confirm-on-use agent keys; cap agent-held keys at L1.
- **W-05 / X-04:** an omitted `presence` ranks 0.
  - `min_presence` with a non-FIDO2 auth key gives `WIRE_SIGNATURE`.
  - A child that omits `min_presence` gives `GRANT_CHILD_WIDER` (`tools/seallink_verifier.py:269-275,:19410-19412,:21118-21129`).
  - Editorial: add "omitted (0)" to SPEC-01:105 and SPEC-06:115-116.
- **W-06:** these aliases are all rejected (`tools/seallink_ref.py:739-746,:936-938,:1034-1052,:1167-1172,:1247-1262`): P-256 `x+p`, secp256k1 `x+p`, Ed25519 mixed-order `A+T8`, `R=O`, and high-S.
- **W-07:** JCS keys sort by UTF-16 code unit, and vector `jcs-utf16-key-order` already rejects code-point sorters.
- **W-13:** name values never take the LF exception (`allow_typed_lf=False`, `tools/seallink_verifier.py:4191`).
- **W-14:** every malformed CBOR/clientDataJSON variant tested returns `WIRE_SIGNATURE`.
- **W-15:** cost is linear (about 64 µs per key; the 64×64 narrowing worst case takes about 0.39 s).
- **W-16:** the hardening gap is the missing `lınk`/`lİnk` aliases. Exact-key binding prevents impact.
- **W-18:** dormant-pin reuse is detected at first reveal (`:4676-4700`).
- **W-19:** ES256 verifies over the correct digest (`seallink_ref.py:1805`).
- **W-20:** editorial cross-reference drift; every outcome fails closed.
- **X-02:** booleans never coerce to integers for any operator (`seallink_ref.py:3364-3399`).
- **X-03:** an apex `rp_id` with no `expected_rp_id` gives `AUTH_CHALLENGE_INVALID` (`tools/seallink_verifier.py:5845-5857,:6071-6081`).
