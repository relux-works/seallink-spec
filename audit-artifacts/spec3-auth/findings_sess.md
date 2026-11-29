# Area `sess` — Bearer Sessions, Federated Screening / PII Disclosure, Service Migration

**Scope:** Bearer Sessions (`SPEC-06 §5`, `SL-GRNT-013`), Service Migration (`SPEC-07 §2`), Federated Screening /
PII Disclosure (`SPEC-07 §3`), module gating, refusal-code determinism. Code: `tools/seallink_verifier.py` at
commit `5a33f31`.

**Run a PoC:** `.temp/venv/bin/python audit-artifacts/spec3-auth/poc_sess_<nn>_<slug>.py` from the repo root.
Exit `0` = reproduced, `1` = not reproduced, `2` = a control failed. Captured outputs: `repro/poc_sess_*.txt`.

**Fix validation.** The candidate fixes for SESS-01, -03, -04, -05, -06, -07 (rows A/B/D2), -08 and the migration
half of -09 were applied to an in-memory copy of the verifier and the 206 relevant vector cases re-run: 0
expectations changed, and each of those PoCs / rows stopped reproducing (SESS-03 item 3 and the federation half
of SESS-09 remain). The SESS-02 fix is a sketch only, not validated.

**Owner decisions.** SESS-07 rows C1–C4 and D1 cannot be fixed code-side alone, because existing vectors pin
the current codes; either the spec text or the vectors must change.

| ID | Sev (auditor) | Title | Key citations | PoC | One-line fix |
| --- | --- | --- | --- | --- | --- |
| SESS-01 | HIGH | Bearer session survives provider cut-over: `mailbox:` provider-binding recheck skipped when `manifests` is omitted | `spec/SPEC-06-grants-and-delegation.md:180`, `:30`; `tools/seallink_verifier.py:10967-10976` | `poc_sess_01_bearer_cutover_manifest_omission.py` | Drop the `presented_manifests is not None` guard; pass `presented_manifests or {}` |
| SESS-02 | MEDIUM | Federation admits contract-bound grants without Step-8 verification | `spec/SPEC-07-services-and-portability.md:53,57,58`; `spec/SPEC-06-grants-and-delegation.md:149,18`; `tools/seallink_verifier.py:11489-11494`, `:10487-10517` | `poc_sess_02_federation_contract_terms_unchecked.py` | Call the shared Step-8 contract check from `verify_federation_disclosure` |
| SESS-03 | MEDIUM | Phase-1 screening does not enforce the Data & Tool Boundary | `spec/SPEC-07-services-and-portability.md:57`, `:53`; `registry/actions.json:58-66`; `tools/seallink_verifier.py:11585-11594` | `poc_sess_03_federation_screening_tool_boundary.py` | Require `all` capabilities quota-bounded and `external_mutation == false` |
| SESS-04 | LOW | Phase 2: `target_executor == grant.executor.name` not enforced once `expected_target_executor` is configured | `spec/SPEC-07-services-and-portability.md:58`; `CONFORMANCE.md:32`; `tools/seallink_verifier.py:11626`, `:11485-11488` | `poc_sess_04_federation_target_executor_binding.py` | Always compare against `gp["executor"]["name"]`; separately require it to equal `local_executor_name` |
| SESS-05 | LOW | Migration export blocklist bypass via `./`, `\`, trailing `.` or `/` | `spec/SPEC-07-services-and-portability.md:30`; `tools/seallink_verifier.py:143-144`; `schemas/invocation.schema.json:918` | `poc_sess_05_migration_export_filter_bypass.py` | Canonicalise path segments before matching; tighten the `path` schema |
| SESS-06 | LOW | Export blocklist refuses documents the spec says MUST NOT be refused | `spec/SPEC-07-services-and-portability.md:30`; `tools/seallink_verifier.py:105-123,126-135,146-148` | `poc_sess_06_migration_export_filter_false_refusal.py` | Make code and spec the same closed set |
| SESS-07 | LOW | Eight inputs return a different first refusal code than the spec prescribes | `CONFORMANCE.md:40,64`; `spec/SPEC-06-grants-and-delegation.md:179`; `spec/SPEC-07-services-and-portability.md:39,53`; `tools/seallink_verifier.py:11016-11047,10580-10587,11582-11583,11489-11494,11213-11220,11160-11175` | `poc_sess_07_refusal_code_divergence.py` | A/B/D2 code-side; C1–C4 and D1 need a spec-or-vector decision |
| SESS-08 | LOW | Bearer use skips `config_sha256` and clause-disclosure checks when `contract_env` is raw wire bytes | `spec/SPEC-06-grants-and-delegation.md:179`; `CONFORMANCE.md:55`; `tools/seallink_verifier.py:11012`, `:1465-1483` | `poc_sess_08_bearer_contract_bytes_skip.py` | Re-parse `contract_env` via `_verify_object_wire` instead of gating on `isinstance(dict)` |
| SESS-09 | LOW | `verify_migration` and `verify_federation_disclosure` raise instead of refusing on schema-valid input | `spec/SPEC-07-services-and-portability.md:36,39,53`; `CONFORMANCE.md:40-41`; `tools/seallink_verifier.py:11242,11606,11612-11613`; `schemas/invocation.schema.json:918,921` | `poc_sess_09_uncaught_exceptions.py` | Catch `ValueError` around `jcs_encode(inventory)`; shape-check `peer_ctx` |
| SESS-10 | LOW | `vectors/RUNNERS.md` names migration mode `"fence"`; spec, verifier and vectors use `"stage"` | `vectors/RUNNERS.md:54,8`; `spec/SPEC-07-services-and-portability.md:34,36`; `tools/seallink_verifier.py:11155-11156` | `poc_sess_10_runners_migration_mode_contradiction.py` | Change the `RUNNERS.md` row to `"stage" \| "activate"` |
| SESS-11 | LOW | Session `open` / `use` ignore the closing-bracket decision clock (added after cross-check with the parallel audit) | `spec/SPEC-06-grants-and-delegation.md:164`, `:173`, `:176-178`; `tools/seallink_verifier.py:9094-9103`, `:10258`, `:10590`, `:10853` | `poc_sess_11_session_paths_ignore_rebracket_clock.py` | Use one `decision_now` helper on all three session paths |

---

## SESS-01 — Bearer session survives provider cut-over when `manifests` is omitted

**Spec.** `spec/SPEC-06-grants-and-delegation.md:180` requires on every use: "Re-verify `executor_ref` (including
holder's confirmed `manifest.providers[]` for provider cut-over!) and `mailbox:` provider binding against
`executor_cfg`". `:30` adds that a concrete `executor` "does NOT waive holder provider binding on `mailbox:`
targets … refusing `SERVICE_PROVIDER_UNBOUND`". `manifests` is part of the untrusted presentation bundle
(SPEC-06 §2.1) and an optional `bearer_session` input (`vectors/RUNNERS.md:175-176`).

**Code.** `tools/seallink_verifier.py:10967-10976`:
```python
elif isinstance(executor_cfg, dict) and "executor" in gp:
    ...
    if presented_manifests is not None and root_nrec is not None and act_meta.get("target_authority") == "mailbox_owner":
        t_err_bs = self._check_target_authority(..., {"manifests": presented_manifests}, ...)
```
With `manifests` omitted the recheck is skipped, even when the verifier's own store already holds the holder's
new manifest. The `executor_ref` branch, `verify_session_open` and `verify_invocation` all fail closed in the
same state.

**Attack.** Alice grants `mail/read` or `mail/send` on `mailbox:id/alice:work` with concrete executor
`id/mail-host-a`. The recipient opens a session; Alice then re-pins to `id/mail-host-b`. The session holder keeps
sending bearer requests to host A without `manifests`, and every one is admitted until the session expires
(confirmed for `mail/send` as well: a `session-use` debit is written). `extend` is correctly refused after
cut-over, so exposure is the remaining lifetime (up to 3600 s). The gap is invisible to the suite: 15
`session_lifecycle` steps admit a concrete-executor `mailbox:` use with no `manifests`, and no vector exercises
this recheck.

```text
[positive control] use before cut-over (manifests)  : ('ADMIT', None)
[negative control] signed invocation after cut-over : ('REFUSE', 'SERVICE_PROVIDER_UNBOUND')
[negative control] bearer use, new manifest shown   : ('REFUSE', 'SERVICE_PROVIDER_UNBOUND')
[negative control] bearer use, manifests = {}       : ('REFUSE', 'SERVICE_PROVIDER_UNBOUND')
[ATTACK] bearer use after cut-over, manifests omitted: ('ADMIT', None)
```

**Fix** (validated):
```diff
@@ tools/seallink_verifier.py  verify_bearer_session
-            if presented_manifests is not None and root_nrec is not None and act_meta.get("target_authority") == "mailbox_owner":
+            if root_nrec is not None and act_meta.get("target_authority") == "mailbox_owner":
                 root_iss_pin = (parent_gp or gp)["issuer"]
                 t_err_bs = self._check_target_authority(
-                    target, act_meta, root_iss_pin, root_nrec, gp, {"manifests": presented_manifests}, chain, journal, executor_cfg
+                    target, act_meta, root_iss_pin, root_nrec, gp, {"manifests": presented_manifests or {}}, chain, journal, executor_cfg
                 )
```
Hardening in the same block: with `executor_cfg=None` the concrete-executor identity check is also skipped;
refuse `GRANT_EXECUTOR_MISMATCH` instead. Add a vector: open, re-pin, use with `manifests: null`, expect
`SERVICE_PROVIDER_UNBOUND`.

---

## SESS-02 — Federation admits contract-bound grants without Step-8 verification (MEDIUM)

**Spec.** `spec/SPEC-07-services-and-portability.md:53` requires "full `contract_id` / `framework_id` verification
whenever the grant carries `contract_id` (matching `SPEC-06 §4` Step 8: live contract/framework seal, contract
window & `not_after_unix`, disclosed `machine_clause_indices` -> `CONTRACT_NOT_PRESENTED` /
`CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`) in BOTH phases".

**Code.** `tools/seallink_verifier.py:11489-11494` calls only `_validate_session_contract_env` (`:10487-10517`):
wire validity, id equality, live seal, tip inside the window. There is no input for `disclosed_clauses` or
assents, and no check of assents, party binding, machine-term narrowing or `config_sha256`.

**Attack.** With a contract whose machine clause caps `agent/session` at 5 starts, the issuer (or any holder of
`link.grant`) issues a contract-bound grant 100 times wider, or binds a grant to a contract nobody assented to.
`verify_invocation` refuses both (`CONTRACT_TERMS_MISMATCH`, `CONTRACT_ASSENT_INVALID`); federation admits both
in screening, and the same code path serves Phase 2.

**Fix** (sketch, not validated; needs new `peer_ctx` inputs). Factor the Step-8 block
(`tools/seallink_verifier.py:9466-9637`) into a helper and call it here:
```diff
@@ verify_federation_disclosure
         if "contract_id" in gp:
-            rc_f = self._validate_session_contract_env(peer_ctx.get("contract"), gp["contract_id"], chain, journal)
-            if rc_f is None: return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
+            c_err = self._verify_contract_step8(leaf_gp=gp, iss_pin=gp["issuer"], rcpt_spec=gp["recipient"],
+                bundle={k: peer_ctx.get(k) for k in ("contract", "framework_contract", "contract_assents", "assent_anchors",
+                        "contract_anchor_txid", "disclosed_clauses", "origin_bundle", "origin_bundles_by_oid")},
+                chain=chain, journal=journal, executor_cfg=policy.get("local_executor") or {})
+            if c_err is not None:
+                return VerifierResult("REFUSE", c_err)
```

---

## SESS-03 — Phase-1 screening does not enforce the Data & Tool Boundary (MEDIUM)

**Spec.** `spec/SPEC-07-services-and-portability.md:57`: "Zero PII and zero external mutation tools inside the
screening context. Explicit per-peer quotas required (`FEDERATION_POLICY_DENIED` if missing)." Phase 1 is
autonomous; PII needs Phase 2 with an L2 approval (`:58`). `registry/actions.json` marks `mail/send`
`external_mutation: true`.

**Code.** `tools/seallink_verifier.py:11585-11594`:
```python
scr_ok = (rcpt_ok
          and any(bool(c.get("quotas")) for c in gp.get("capabilities", []))
          and peer_id in set(policy.get("trusted_peers", [])))
```
No action property is inspected, and one quota-bearing capability is enough.

**Attack.** (1) a screening grant whose only capability is `mail/send` is admitted; (2) a grant with one bounded
and one unbounded capability is admitted as bounded; (3) the grant that Phase 2 refuses without an L2 approval
(named recipient, `mail/read` on the holder's mailbox) is admitted when the request is labelled
`phase = "screening"`.

**Caveat.** The spec does not name the refusal code for a tool-boundary violation and does not define "PII" in
terms of `discloses_data`; the repo's own positive screening vector uses `mail/read`, so item 3 rests on the
registry property. Items 1 and 2 alone decide the PoC exit code.

**Fix** (validated for items 1 and 2):
```diff
@@ verify_federation_disclosure, phase == "screening"
+            scr_caps = gp.get("capabilities", [])
             scr_ok = (
                 rcpt_ok
-                and any(bool(c.get("quotas")) for c in gp.get("capabilities", []))
+                and bool(scr_caps)
+                and all(bool(c.get("quotas")) for c in scr_caps)
+                and all((ACTION_PROFILES.get(c["action"]) or {"external_mutation": True}).get("external_mutation") is False
+                        for c in scr_caps)
                 and peer_id in set(policy.get("trusted_peers", []))
             )
```

---

## SESS-04 — Phase 2: `target_executor == grant.executor.name` not enforced once `expected_target_executor` is configured (LOW)

**Spec.** `spec/SPEC-07-services-and-portability.md:58`: the grant has a "concrete isolated vault `executor`
(matching `expected_target_executor` when configured)" and the command requires "`target_executor ==
grant.executor.name` [and `expected_target_executor`]".

**Code.** `tools/seallink_verifier.py:11626`:
`expected_target_executor=policy.get("local_executor_name") or gp["executor"]["name"]`. The `or` replaces the
grant comparison instead of adding to it, and the grant's executor is never compared with
`local_executor_name`.

**Impact.** A vault configured with its own name honours a PII grant pinned to a different executor when the
approval names the vault. Both objects are owner-signed, so an outsider cannot reach this; hence LOW.

**Fix** (validated):
```diff
@@ verify_federation_disclosure, Phase 2
+            if policy.get("local_executor_name") is not None and gp["executor"]["name"] != policy["local_executor_name"]:
+                return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
-                expected_target_executor=policy.get("local_executor_name") or gp["executor"]["name"],
+                expected_target_executor=gp["executor"]["name"],
```

---

## SESS-05 — Migration export blocklist bypass via path spelling (LOW)

**Spec.** `spec/SPEC-07-services-and-portability.md:30`: "`dest_executor` MUST refuse any export item carrying … a
reserved secret path prefix (`.seallink/`, `seallink-secrets/`, `secrets/`, `keys/`), or a secret key-file
extension (…) (`SERVICE_MIGRATION_INVALID`)".

**Code and schema.** `tools/seallink_verifier.py:143-144` normalises case, whitespace and a leading `/`, but not
dot segments, backslashes or a trailing `.` or `/`. `schemas/invocation.schema.json:918` forbids only `..`
segments and LF.

**Impact.** `./secrets/dkim-private-key`, `.//keys/wallet.dat`, `./.seallink/bearer-tokens.db`,
`secrets\smtp-relay-password`, `mail/dkim.pem.`, `mail/dkim.pem/` all pass `stage`, and the first also a full
4-proof `activate`. LOW because a malicious source can always rename a credential; the control is a structural
tripwire, but it is defeated by spellings that resolve to the names it reserves.

**Fix** (code part validated together with SESS-06):
```diff
@@ tools/seallink_verifier.py  _is_forbidden_export_item
-    p = str(item.get("path", "")).strip().lstrip("/").lower()
-    if p.startswith(_FORBIDDEN_EXPORT_DIR_PREFIXES) or p.endswith(_FORBIDDEN_EXPORT_EXTENSIONS):
-        return True
+    raw_p = str(item.get("path", "")).strip().lower().replace("\\", "/")
+    segs = [s.rstrip(". ") for s in raw_p.split("/")]
+    p = "/".join(s for s in segs if s not in ("", "."))
+    return (p + "/").startswith(_FORBIDDEN_EXPORT_DIR_PREFIXES) or p.endswith(_FORBIDDEN_EXPORT_EXTENSIONS)
```
Also state a canonical path grammar in `SPEC-07 §2.1` and enforce it in the schema (relative, `/`-separated, no
empty, `.` or `..` segments, no backslash, no trailing dot or space).

---

## SESS-06 — Export blocklist refuses documents the spec says MUST NOT be refused (LOW)

**Spec.** `spec/SPEC-07-services-and-portability.md:30` gives closed lists (5 media types, 4 prefixes, 9
extensions) and ends: "Ordinary holder documents outside reserved prefixes and secret media types/extensions
(e.g., `notes/history-of-private-keys.md` with `text/markdown`) MUST NOT be falsely refused."

**Code.** `tools/seallink_verifier.py:105-123` has 12 media-type entries beyond the spec's 5. `:126-135` and
`:146-148` refuse any file whose basename or basename stem is `private_key`, `private-key`,
`execution_credential`, `bearer_token`, `dkim_key`, `tls_private_key` or `active_grant`, whatever its directory,
extension or media type.

**Impact.** One benign note `notes/private-key.md` makes the destination refuse the whole migration (7 such rows
in the PoC). No vector pins the extra rules.

**Fix.** Make code and spec the same closed set, in either direction. Code-side (validated): remove the non-spec
media types and the basename/stem rule (`:146-148`). If the extras are wanted, add them to `SPEC-07 §2.1` with
vectors for each side.

---

## SESS-07 — Refusal-code determinism: observed first code differs from the prescribed code (LOW)

**Spec.** `CONFORMANCE.md:40`: "MUST emit the exact first refusal code prescribed". `:64`: dual implementations
must agree on refusal codes.

| # | Input | Spec sentence | Prescribed | Observed | Code |
| --- | --- | --- | --- | --- | --- |
| A | Bearer use, machine clauses not disclosed | `SPEC-06:179` | `SESSION_INVALID` or `CONTRACT_TERMS_MISMATCH` | `CONTRACT_CONFIG_MISMATCH` | `:11016-11031,11046-11047` |
| B | Federation, `not_after_height > issuer_name_expiry_at_issuance` | `SPEC-07:53` | `GRANT_WINDOW_CLOSED` | `CHAIN_FRAME_INVALID` | `:10580-10587`, `:11582-11583` |
| C1 | Federation, contract omitted | `SPEC-07:53` | `CONTRACT_NOT_PRESENTED` | `FEDERATION_POLICY_DENIED` | `:11489-11494` |
| C2 | Federation, different contract | `SPEC-07:53` | `CONTRACT_ID_MISMATCH` | `FEDERATION_POLICY_DENIED` | same |
| C3 | Federation, contract seal spent | `SPEC-07:53` | `SEAL_SPENT` | `FEDERATION_POLICY_DENIED` | same |
| C4 | Federation, contract `not_after_unix` reached | `SPEC-07:53` | `GRANT_WINDOW_CLOSED` | `FEDERATION_POLICY_DENIED` | same |
| D1 | Migration activate, not signed by source `receipt_key` | `SPEC-07:39` | `SERVICE_MIGRATION_INVALID` | `WIRE_SIGNATURE` | `:11213-11220` |
| D2 | Migration activate, wrong pin and non-object `export_bundle` | `SPEC-07:39` (pin "FIRST") | `GRANT_EXECUTOR_MISMATCH` | `SERVICE_MIGRATION_INVALID` | `:11160-11161` before `:11171-11175` |

C1, C4 and D1 are pinned by vectors to the observed code (`d16-mut-federation-missing-contract-refuse`,
`d16-bnd-federation-contract-not-after-unix-exact-eq-refuse`, `stranger-signed-migration-rejected`), so spec text
and vectors disagree there. A, B and D2 have no vector either way.

**Fix.** A, B and D2 code-side (validated):
```diff
@@ verify_bearer_session (A)
             cfg_ok = True
+            terms_ok = True
             if contract_env.get("machine_clause_indices"):
                 if not isinstance(disclosed_clauses, dict):
-                    cfg_ok = False
+                    terms_ok = False
 ...             (same substitution for the two per-clause failures)
+            if not terms_ok:
+                return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
@@ verify_federation_disclosure (B) - before the anchor helper
+        fed_itx = chain.get_tx(peer_ctx["issuance_txid"])
+        fed_a_h = fed_itx.get("confirmed_height") if isinstance(fed_itx, dict) else None
+        if fed_a_h is not None:
+            fed_upd = [u["confirmed_height"] for u in h_nrec.get("updates", []) if u.get("confirmed_height") is not None and u["confirmed_height"] <= fed_a_h]
+            if fed_upd and gp["not_after_height"] > max(fed_upd) + self._name_expiry_blocks(chain):
+                return VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED")
@@ verify_migration (D2) - pin check above the bundle/chain shape check
+        if (mode == "activate" and local_executor_pin is None) or (
+            local_executor_pin is not None and not _name_pin_equal(local_executor_pin, mp["dest_executor"])):
+            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
         if chain is None or not isinstance(export_bundle, dict):
```
C1–C4: either return the Step-8 codes (falls out of the SESS-02 fix) and regenerate the two `d16-*` vectors, or
rewrite `SPEC-07:53` to say `FEDERATION_POLICY_DENIED`. D1: either map every activation-proof failure to
`SERVICE_MIGRATION_INVALID` and regenerate about 7 vectors, or amend `SPEC-07:39` to allow the first failing
sub-check's own code.

---

## SESS-08 — Bearer use skips contract checks when `contract_env` is raw wire bytes (LOW, integration-dependent)

**Spec.** `spec/SPEC-06-grants-and-delegation.md:179`: on every use "fail closed … if
`contract.machine_clause_indices` is non-empty without valid `disclosed_clauses`, verify `runtime_config_sha256
== contract.config_sha256`". `CONFORMANCE.md:55` requires raw wire byte ingress in production.

**Code.** `tools/seallink_verifier.py:11012`: `if "contract_id" in gp and isinstance(contract_env, dict):`.
`_verify_object_wire` (`:1465-1483`) accepts bytes, so a bytes `contract_env` passes the liveness checks, and
the enforcement block is then skipped.

**Boundary.** The Python type is chosen by the integrating executor, not the presenter, and the conformance
runners pass dicts; hence LOW. It is the only silent fail-open of this kind in the three entry points. The PoC
also shows that an `executor_cfg` without `runtime_config_sha256` is admitted on the bearer path
(`:11039-11043`) — the same pattern as ADM-01 in `REPORT.md`.

**Fix** (validated):
```diff
@@ verify_bearer_session
-        if "contract_id" in gp and isinstance(contract_env, dict):
+        if "contract_id" in gp:
+            ok_ce, contract_env = self._verify_object_wire(contract_env, expected_type="seallink-contract/1")
+            if not ok_ce:
+                return VerifierResult("REFUSE", "SESSION_INVALID")
             req_cfg = contract_env.get("config_sha256")
```

---

## SESS-09 — Uncaught exceptions instead of refusals on schema-valid presenter input (LOW)

**Code.**
- `tools/seallink_verifier.py:11242`: `sl.jcs_encode(inv_dict)` raises `ValueError("WIRE_STRING")` for code points
  below `0x20` or in `0x7F..0x9F` (`tools/seallink_ref.py:217-229`). `schemas/invocation.schema.json:918,921`
  forbid only LF, and the export bundle never passes `jcs_validate`. Anyone who can replay a genuine
  source-signed migration can trigger this at the destination.
- `:11606`: an unhashable `route_hops[0].role` raises `TypeError`. `:11612-11613`: a non-object
  `peer_ctx.manifests` raises `AttributeError`. `peer_ctx` is not shape-checked.

**Fix** (migration part validated):
```diff
@@ verify_migration
+        try:
+            inv_sha = sl.sha256(sl.jcs_encode(inv_dict)).hex()
+        except ValueError:
+            inv_sha = None
-            and sl.sha256(sl.jcs_encode(inv_dict)).hex() == mp["inventory_sha256"]
+            and inv_sha == mp["inventory_sha256"]
@@ verify_federation_disclosure
+        if not isinstance(peer_ctx, dict) or not isinstance(policy, dict) or not isinstance(peer_ctx.get("manifests", {}), dict):
+            return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
-                or hops[0].get("role") in forbidden_roles
+                or not isinstance(hops[0].get("role", ""), str) or hops[0].get("role") in forbidden_roles
```
Also forbid C0/C1 controls in the two schema strings.

---

## SESS-10 — `vectors/RUNNERS.md` names migration mode `"fence"` (LOW)

`vectors/RUNNERS.md:54` lists `"fence" | "activate"`. `spec/SPEC-07-services-and-portability.md:34,36`,
`tools/seallink_verifier.py:11155-11156` and the vector cases use `"stage"`; the verifier refuses `mode="fence"`
with `SERVICE_MIGRATION_INVALID`. A clean-room runner built from `RUNNERS.md` (`:8`) cannot satisfy both.

**Fix:**
```diff
-| Migration verification mode | `mode` | `"activate"` (`"fence"` \| `"activate"`) |
+| Migration verification mode | `mode` | `"activate"` (`"stage"` \| `"activate"`; any other value -> `SERVICE_MIGRATION_INVALID`) |
```

---

## SESS-11 — Session `open` / `use` ignore the closing-bracket decision clock (LOW)

Added by the lead auditor after cross-checking against the parallel audit on
`origin/audit/draft16-spec3-auth` @ `c7d3cad`, which reported it first (its AUTH-12, rated HIGH there).
Independent PoC: `poc_sess_11_session_paths_ignore_rebracket_clock.py`.

`spec/SPEC-06-grants-and-delegation.md:164` makes Step 12 re-check `INVOKE_TIME_INVALID` and `GRANT_WINDOW_CLOSED`
against `decision_now`; `:173` requires the complete §4 admission on `open`, `:176-178` the live re-check on every
`use`. `rebracket_tip["now"]` is read only in `admit_and_reserve` (`tools/seallink_verifier.py:9094-9103`);
`verify_session_open` (`:10258`), `_validate_session_backing_grant` (`:10590`) and `verify_bearer_session`
(`:10853`) compare against the opening `chain.now`.

```text
grant.not_after_unix = session.exp = now+30; closing-bracket decision clock = now+60
  control: signed invocation, decision clock = now+60    -> GRANT_WINDOW_CLOSED   (Step 12 pre_effect_recheck)
  ATTACK : session OPEN,     decision clock = now+60    -> ADMIT
  ATTACK : session USE,      decision clock = now+60    -> ADMIT
  control: session USE,      opening clock itself now+60 -> SESSION_INVALID
```

Exposure is one observation bracket (seconds), hence LOW.

**Fix (sketch, untested):** derive `decision_now` in one helper (`rebracket_tip["now"]` when present, else
`chain.now`) and use it for every `exp` / `not_after_unix` / `iat` comparison on the three session paths.

---

## VERIFIED — NO EXPLOIT FOUND

Each line was probed against the real verifier (scratch harness) or is pinned by a re-executed vector.

**Sessions: open, extend, close**
- `exp > now + 3600` on open and extend is refused; `exp` above leaf, root, contract or framework
  `not_after_unix` is refused; extend chains cannot ratchet past it.
- Extend after close, of an unknown session, with another slot, by a stranger or by the issuer is refused. Extend
  with a different backing grant is impossible (persisted `grant_id`).
- Extend widening a quota or dropping a required one is refused; adding a quota entry only narrows.
- Session quota above the grant's, a quota key not on the grant, or a missing required quota is refused.
- Close by a stranger is refused; close by recipient or by the issuer's `link.grant` works and kills the token.
- Replaying the signed open gives `INVOKE_REPLAY`; cross-executor replay gives `GRANT_EXECUTOR_MISMATCH`;
  cross-grant replay is impossible.
- `single_use`, `window_only`, non-bearer actions, `terms_text`, child-as-root and forged backing grants are
  refused.
- Substituting `recipient_auth_proof` or `recipient_manifest` fails: the manifest must match the on-chain `m` pin
  and owner, the proof must match the pinned `sets.auth` head and signing key, and the entry seal must be
  unspent.

**Sessions: use**
- Only 64 lowercase hex tokens are accepted; the token is stored hashed and compared in constant time; reuse
  after close, wrong slot and `now >= exp` are refused.
- A token cannot be used against another grant or another executor's journal.
- Live rechecks after open all refuse: grant seal spent (confirmed and mempool, closure persisted), anchor
  reorged out, tip at `not_after_height`, `not_after_unix`, `link.grant` rotation, `0x0b`, missing parent or
  spent stop-coin, missing contract or spent contract seal, `executor_ref` re-resolution. The one gap is SESS-01.
- Action outside the grant, another target, `where` violations and bad argument schemas are refused.
- Debits go session, own, row for the matched capability only; two parallel sessions share the `own` account;
  close refunds nothing.

**Federation**
- Missing chain or journal, `executor_ref`, `window_only`, `single_use`, child grants, closed window, spent seal,
  forged signature, rotated role, `0x0b` and a missing or bad anchor are refused in both phases.
- Phase 2 refuses a missing approval, a missing or non-pinned device proof, ceiling 1, level 1, a non-enrolled
  key, a `link.grant` key instead of a device, a revoked device, a missing holder manifest and an expired command.
- An approval for another `grant_id`, recipient, `fields_sha256` or route mode is refused. An approval naming
  another owner gives `MANIFEST_MISMATCH`. Replay in the same journal gives `INVOKE_REPLAY`.
- Zero hops, two hops, a hop actor other than the recipient, forbidden roles and key or group recipients are
  refused.
- Phase 1 refuses an untrusted or missing `peer_id`, a named recipient that is not the peer, and a grant without
  any quota.

**Migration**
- Activate without or with a wrong pin, without fence, assent or accept, with the holder manifest still pinning
  the source, or a second time for the same `migration_id` is refused.
- A fence signed by a stranger, the destination key or the source owner key, or for another migration,
  destination or journal position, is refused. A partially spent, wrongly spent, mempool-only or too-shallow
  predecessor seal is refused.
- An assent or accept signed by the wrong key or bound to another migration, target, party or inventory is
  refused. No proof replays across migrations.
- Stage writes nothing to the journal.
- The blocklist handles `..`, NUL, case, whitespace, a leading `/` and media-type parameters.

**Module gating**
- All four entry points, both migration modes, both federation phases, `migration-fence` and `migration-accept`
  statements, `assent(target_type = seallink-migration/1)` and a stand-alone `approve-pii-disclosure` command
  return `ACTION_UNSUPPORTED` with zero journal writes under `{core}` and under every "all but this module" set.

---

## UNCONFIRMED / design observations (not counted)

1. **Session over-quota code.** `spec/SPEC-06-grants-and-delegation.md:173` can be read as "session quota above the
   grant's gives `QUOTA_EXCEEDED`"; verifier and vector return `SESSION_INVALID`. The grammar is ambiguous.
2. **Extend revives an expired session.** `state_ok` (`tools/seallink_verifier.py:10423-10432`) ignores `exp`, so
   the recipient can extend an expired, unclosed session and the old token works again. The spec arguably allows
   it (`spec/SPEC-06-grants-and-delegation.md:174` asks for an existing `"open"` session, and the `extend` is
   recipient-signed). The parallel audit counts this as a finding (its AUTH-13).
3. **No federation executor binding by default.** Without `policy.local_executor`, as in every Phase-2 admit
   vector, a grant and approval for vault X are admitted by vault Y. The spec says "when configured";
   `CONFORMANCE.md:32` reads as mandatory.
4. **Federation trust policy.** Phase 2 never reads `trusted_peers`; `peer_policies.*.allow_pii` and
   `require_contour_a` from vector inputs are ignored; Phase-1 `peer_id` is caller-asserted; the recipient
   `NamePin` is never resolved. The spec is silent.
5. **Screening does no accounting.** It writes nothing to the journal, and a quota of `"0"` or `2^53-1` counts as
   bounded.
6. **Federation anchor failures collapse to `CHAIN_FRAME_INVALID`.** `SPEC-07:53` lists two codes without saying
   which applies; one vector pins `CHAIN_FRAME_INVALID` for a recency failure.
7. **Stage needs no holder involvement.** Any registered service with a `receipt_key` can make a destination
   stage up to 4096 items for any holder. By spec.
8. **Empty predecessor list activates.** A fence with `predecessor_grant_seals: []` is admitted; the destination
   cannot check completeness and the holder's assent does not cover the list.
9. **Hop-role matching is exact and case-sensitive.** `"Relay"` and `"hub "` pass; this only matters if a peer can
   influence `route_hops[].role`.
