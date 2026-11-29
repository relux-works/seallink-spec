# SealLink `v1.0.0-draft.16` — Authorization & Protocol-Composition Security Audit (`spec3-auth`)

- **Repository:** `https://github.com/relux-works/seallink-spec`
- **Base ref:** `draft16-audit-unsigned` @ `5a33f315939b85a7c750747fd039f48c3cbe2cb9`
- **Audit branch:** local `audit/draft16-spec3-auth`, published as `audit/draft16-spec3-auth-claude` (adds only
  `audit-artifacts/spec3-auth/`; no existing file modified). The remote name `audit/draft16-spec3-auth` was already
  taken by another, independent audit (`c7d3cad`) when this one was pushed; it is not overwritten — see §3.
- **Domain:** Authorization, Grants & Delegation, Sessions, Quotas, Federation, Contracts, Statements/Sets,
  Origin & Guardianship (`0x0c`–`0x13`), Service Migration, Wire pipeline (`Step 8 / 9a / 9b`)
- **Code under test:** `tools/seallink_verifier.py`, `tools/seallink_ref.py`, `schemas/*.schema.json`, `registry/*.json`
- **Normative sources:** `spec/SPEC-01…07`, `profiles/PROFILE-{mail,agent}-v1.md`, `CONFORMANCE.md`, `vectors/RUNNERS.md`

## 0. How to read and reproduce

Every finding below is **confirmed by a runnable PoC** that drives the real reference verifier and
contains positive / negative controls. A PoC exits `0` **iff the defect reproduces**.

```bash
python3 -m venv .temp/venv && .temp/venv/bin/python -m pip install --quiet "jsonschema>=4.23"
.temp/venv/bin/python audit-artifacts/spec3-auth/poc_nr_01_named_recipient_skips_origin_end_gate.py   # one PoC
sh audit-artifacts/spec3-auth/run_all.sh .temp/venv/bin/python                                      # all PoCs + batteries
```

Captured outputs of the run this report was written from are in `audit-artifacts/spec3-auth/repro/`.
`jsonschema` is mandatory (the verifier refuses to run closed-schema enforcement without it, exactly as CI does).

**Severity scale.** `BLOCKER` — unauthorized admit / authority escalation reachable by an outsider in the
default configuration. `HIGH` — authorization outlives or exceeds what the issuer / protocol state permits,
or an outsider can permanently destroy a legitimate authorization. `MEDIUM` — fail-open on a missing
verifier-local input, or a bypass with significant preconditions. `LOW` — spec↔schema↔code mismatch or
refusal-code non-determinism without a direct false admit.

**Attacker model.** The attacker controls everything a presenter supplies (wire bytes, presentation bundle,
proofs), may own names / keys / coins of their own, and may be an outsider, a (former) recipient, a
malicious relying party, a malicious service or a below-quorum guardian. The attacker does not control the
verifier's chain view, journal, clock or operator configuration.

**Finding IDs** are stable per area: `NR` named recipients / seals, `ADM` admission pipeline,
`WIRE` wire pipeline & locators, `QUOTA` expiry / quotas / journal, `SESS` sessions / federation / migration,
`STMT` statements / sets / contracts, `ORIG` origin & guardianship.

---

## 1. Summary

**53 confirmed findings: 0 BLOCKER · 9 HIGH · 15 MEDIUM · 29 LOW.** No finding lets an outsider with no prior
authority obtain an admit in the default configuration (hence no BLOCKER); the HIGH findings are authority that
outlives protocol state or issuer limits, and outsider-triggered permanent denial of a legitimate authorization.
Three of the 53 (ORIG-08, SESS-11, ADM-05) were added after cross-checking this report against the independent
audit already published on `origin/audit/draft16-spec3-auth` @ `c7d3cad`; each was reproduced here with a PoC of
this audit's own, and ORIG-08 corrects a "VERIFIED" statement this audit had got wrong (§3, cross-check table).
The published vector suites (90/90 matrix, 1399/1399 security cases) pass on the audited tree — none of the
findings is visible to them, and several are pinned *against* the normative text by shipped vectors
(STMT-01, STMT-06, WIRE-05, WIRE-08, ORIG-06, SESS-07, QUOTA-02).

| ID | Sev | Title | PoC |
| --- | --- | --- | --- |
| NR-01 | HIGH | Named-recipient authentication skips the origin / ward / end gate (ward and `SUBJECT_ENDED` subject keep invoking; also `session-open`) | `poc_nr_01_named_recipient_skips_origin_end_gate.py` |
| NR-02 | HIGH¹ | Named FIDO2 recipients: `rp_id` never bound to the executor — the passkey's relying party can sign invocations for any executor | `poc_nr_02_fido2_named_recipient_cross_rp_relay.py` |
| NR-03 | HIGH | Third-party `seal`-subject closure poisoning permanently kills a correctly consumed `single_use` grant | `poc_nr_03_single_use_seal_closure_poisoning.py` |
| QUOTA-01 | HIGH | Depth-2: the delegate chooses its own ceiling for a mandatory quota (root cap / pools / R8.5 / row account vacuous) | `poc_quota_01_template_missing_required_quota_child_unbounded.py` |
| STMT-01 | HIGH | Ward assent backdated through an attacker-controlled `assent_output` | `poc_stmt_01_ward_assent_backdating_via_assent_output.py` |
| ORIG-01 | HIGH | Confirmed `0x0c` ward / ended subject admitted as an autonomous actor (registrar-funded `link.origin` ignored) | `poc_orig_01_ward_bypass_registrar_funded_link_origin.py` |
| ORIG-02 | HIGH² | Old-key holder permanently bricks the origin (recovery griefing via lineage corruption) | `poc_orig_02_recovery_bricked_by_lineage_corruption.py` |
| ORIG-03 | HIGH | `SUBJECT_ENDED` / superseded binding not enforced for role issuers and approving guardians | `poc_orig_03_end_gate_skipped_for_issuers_and_guardians.py` |
| ORIG-08 | HIGH | `0x0c` recovery automaton loses the recovery-seal chain: superseded binding stays admitted, matured recovery ignored | `poc_orig_08_recovery_seal_tracking_lost.py` |
| ADM-01 | MEDIUM | Contract `config_sha256` enforcement fails open when the launcher supplies no runtime hash | `poc_adm_01_contract_config_sha256_fail_open.py` |
| ADM-03 | MEDIUM | `window_only`: `recent_block` never validated → `link.grant` continuity and epoch closure bypass | `poc_adm_03_window_only_unknown_recent_block.py` |
| WIRE-01 | MEDIUM | Schema-valid `where` / `avatars` key crashes the wire pipeline (`TypeError`, pre-auth) | `poc_wire_01_where_argname_typeerror_crash.py` |
| WIRE-03 | MEDIUM | `https://` loopback / link-local / private literals pass Step 9b.2 | `poc_wire_03_locator_https_loopback_linklocal.py` |
| WIRE-04 | MEDIUM | `magnet:` tracker / web-seed parameter ban bypass | `poc_wire_04_locator_magnet_param_filter_bypass.py` |
| QUOTA-02 | MEDIUM | `seallink/bytes` / `seallink/duration` quota bypass via the optional bound argument | `poc_quota_02_mail_read_bytes_quota_bypass.py` |
| QUOTA-03 | MEDIUM | `compute_quota_debit` deviates from the registry formula (count unit) | `poc_quota_03_count_zero_debit_ignores_unit.py` |
| SESS-01 | MEDIUM | Bearer session survives provider cut-over when `manifests` is omitted | `poc_sess_01_bearer_cutover_manifest_omission.py` |
| SESS-02 | MEDIUM | Federation admits contract-bound grants without Step-8 verification | `poc_sess_02_federation_contract_terms_unchecked.py` |
| SESS-03 | MEDIUM | Phase-1 screening ignores the Data & Tool Boundary | `poc_sess_03_federation_screening_tool_boundary.py` |
| STMT-02 | MEDIUM | Migration statement signer matrix contradictory (spec vs two entry points) | `poc_stmt_02_migration_statement_signer_matrix.py` |
| STMT-03 | MEDIUM | Duplicate party identities concluded and admitted | `poc_stmt_03_duplicate_party_identities_admitted.py` |
| STMT-04 | MEDIUM | Termination evidence not bound to the contract seal | `poc_stmt_04_termination_evidence_unbound_from_seal.py` |
| STMT-05 | MEDIUM | Owner command: no trust-root pin; target / replay checks fail open | `poc_stmt_05_owner_command_no_trust_root_pin.py` |
| STMT-06 | MEDIUM | Assent freshness falls back to wall clock; presenter selects the anchor | `poc_stmt_06_assent_freshness_wallclock_fallback.py` |
| NR-04 | LOW | Row stop coin ignores `operator_min_depth` | `poc_nr_04_stop_coin_ignores_operator_min_depth.py` |
| ADM-02 | LOW | Admission first-refusal order (Step 3a, `CONTRACT_SEAL_MISSING`) | `poc_adm_02_admission_refusal_order_determinism.py` |
| ADM-04 | LOW | `mail/send.to` `not_in` deny-list bypass by local-part case | `poc_adm_04_mail_send_to_denylist_case_bypass.py` |
| ADM-05 | LOW | Profile `where`-predicate tables vs `registry/actions.json` (`hash_eq` on five arguments) | `poc_adm_05_profile_vs_registry_where_predicates.py` |
| WIRE-02 | LOW | False `WIRE_KEY` for user-map keys `m` + `pks` | `poc_wire_02_where_m_pks_false_wire_key.py` |
| WIRE-05 | LOW | Shallow `ipfs://` / `nostr:` / `seallink://` syntax | `poc_wire_05_locator_per_scheme_syntax_shallow.py` |
| WIRE-06 | LOW | Guardian quorum `WIRE_INTEGER` emitted after `WIRE_KEY` / `WIRE_SIGNATURE` | `poc_wire_06_guardian_quorum_wire_integer_order.py` |
| WIRE-07 | LOW | Malformed number masks `null` (`WIRE_NUMBER` vs `WIRE_VALUE`) | `poc_wire_07_malformed_number_masks_null.py` |
| WIRE-08 | LOW | Step 6 `type` extraction: wrong codes, two precedence rules | `poc_wire_08_type_extraction_payload_precedence.py` |
| WIRE-09 | LOW | `sigs[].pk` skipped by the `WIRE_KEY` pass | `poc_wire_09_sig_entry_pk_skips_wire_key_pass.py` |
| WIRE-10 | LOW | Step 9a scan scope undefined (spec vs reference) | `poc_wire_10_step9a_scan_scope_undefined.py` |
| QUOTA-04 | LOW | Named recipient + `single_use`: identical retry refused as replay | `poc_quota_04_named_single_use_replay_refused.py` |
| QUOTA-05 | LOW | Root `terms_text` ignored at depth 2 | `poc_quota_05_depth2_root_terms_text_ignored.py` |
| QUOTA-06 | LOW | Step 12 refusal depends on `quotas[]` order | `poc_quota_06_step12_refusal_precedence_order_dependent.py` |
| QUOTA-07 | LOW | Fenced-journal conformance gaps | `poc_quota_07_journal_layer_conformance_gaps.py` |
| SESS-04 | LOW | Phase 2 `target_executor` vs `grant.executor.name` | `poc_sess_04_federation_target_executor_binding.py` |
| SESS-05 | LOW | Migration export blocklist bypass by path spelling | `poc_sess_05_migration_export_filter_bypass.py` |
| SESS-06 | LOW | Export blocklist false refusals | `poc_sess_06_migration_export_filter_false_refusal.py` |
| SESS-07 | LOW | Session / federation / migration refusal-code divergence | `poc_sess_07_refusal_code_divergence.py` |
| SESS-08 | LOW | Bearer contract checks skipped for raw-bytes `contract_env` | `poc_sess_08_bearer_contract_bytes_skip.py` |
| SESS-09 | LOW | Uncaught exceptions in migration / federation | `poc_sess_09_uncaught_exceptions.py` |
| SESS-10 | LOW | `RUNNERS.md` migration mode `"fence"` vs `"stage"` | `poc_sess_10_runners_migration_mode_contradiction.py` |
| SESS-11 | LOW | Session `open` / `use` ignore the closing-bracket decision clock (`rebracket_tip.now`) | `poc_sess_11_session_paths_ignore_rebracket_clock.py` |
| STMT-07 | LOW | FIDO2 `expected_rp_id` ANDed with hostname rule | `poc_stmt_07_fido2_expected_rp_id_and_hostname.py` |
| STMT-08 | LOW | `SL-IDEN-008` manifest rollback never armed | `poc_stmt_08_manifest_rollback_never_journaled.py` |
| ORIG-04 | LOW | `0x10` cancel without chain of custody | `poc_orig_04_recovery_cancel_0x10_without_chain_of_custody.py` |
| ORIG-05 | LOW | Ward approvals: signer disjointness in Pass 2 | `poc_orig_05_ward_approval_pass1_signer_key_order.py` |
| ORIG-06 | LOW | `0x0c` validation vs SPEC-04 §2.2 / §6 | `poc_orig_06_0x0c_binding_validation_vs_spec.py` |
| ORIG-07 | LOW | Origin-status refusal order vs Step 7b | `poc_orig_07_origin_status_refusal_order.py` |

¹ within optional module `webauthn-fido2`. ² availability (permanent), no unauthorized admit.

**Recommended fix order.** (1) One change closes NR-01 and ORIG-03: make `_verify_rebound_pin` enforce the
origin gate at every name-resolving call site; ORIG-01 then needs history-only detectability of `0x0c`
bindings. (2) NR-03 (two-line change) and QUOTA-01 / QUOTA-02 / QUOTA-03 (validated diff shipped). (3) STMT-01
(drop path (a) for wards) and NR-02 (bind `rp_id` to the executor). (4) ORIG-02 and ORIG-08 (both in the `0x0c` automaton). (5) the MEDIUM fail-open
defaults (ADM-01, ADM-03, STMT-05, STMT-06, SESS-01…03) and the locator filter (WIRE-01 / 03 / 04). (6) decide,
per LOW determinism item, whether the text or the code / vector is authoritative, and add the missing vectors.

---

## 2. Findings

### Target 1 — Named recipients (`manifest.sets.auth`), `min_presence`, `seallink-set-head/1`, seals

#### NR-01 · HIGH · Named-recipient authentication skips the universal origin / ward / end gate

**Where**
- `tools/seallink_verifier.py:8809-8826` — `_verify_named_recipient_auth` resolves the recipient name and calls
  `_verify_rebound_pin` **only** when the name carries a `0x13` voluntary rebind, and without
  `enforce_origin_if_bound` / `forbid_ward`.
- Contrast: `tools/seallink_verifier.py:2812-2821` (`verify_set_entry`, `enforce_origin_if_bound=True`),
  `:3041-3051` (`verify_auth_challenge`, `enforce_origin_if_bound=True, forbid_ward=True`),
  `:3195-3204` (`verify_auth_upgrade`), `:3302-3311` (`verify_owner_command`); the gate itself is `:2516-2552`.
- Same helper authenticates `seallink-session-open/1` (`tools/seallink_verifier.py:10397`).

**Normative text violated**
- `spec/SPEC-04-origin-and-guardianship.md:189` (`SL-ORIG-012`): a confirmed `seallink-end/1` "permanently closes
  all guardianship slots and **refuses all future admission (`SUBJECT_ENDED`)**".
- `spec/SPEC-03-identity-and-custody.md:163` (`SL-IDEN-010`): non-emancipated wards "are forbidden from autonomous
  foreign authentication and MUST refuse `WARD_AUTONOMOUS_FORBIDDEN`"; `:166` — named mode "runs the universal
  origin/rebind/end gate".
- `spec/SPEC-03-identity-and-custody.md:83`: "Every set-entry proof (`AuthEntryProof`, …) MUST be verified" by the
  unified chain-anchored `verify_set_entry`; `vectors/RUNNERS.md:95` — there "`SUBJECT_ENDED` and active binding
  [are] still checked"; `vectors/RUNNERS.md:91` — on `verify_invocation` "ward acting autonomously refused".
- The admission order itself (`spec/SPEC-06-grants-and-delegation.md:159`, Step 11a, and `:24`) never mentions
  the gate, and Step 6d (`:145`, "closed … origin") is applied to the issuer only — so this is a spec-level
  cross-feature gap that the code faithfully reproduces.

**Attack.** `id/child-leo` is origin-certified (a non-emancipated ward in the stock fixture). Any issuer
addresses a sealed grant to it by name. The subject's own `sets.auth` key signs `seallink-invocation/1`:

| Same key + same `AuthEntryProof` presented to… | ward | after confirmed `seallink-end/1` |
| --- | --- | --- |
| `verify_auth_challenge` (named mode) | `WARD_AUTONOMOUS_FORBIDDEN` | `SUBJECT_ENDED` |
| `verify_set_entry("auth")` | `ORIGIN_UNVERIFIED` without bundle | `SUBJECT_ENDED` |
| **`verify_invocation` (Step 11a)** | **`ADMIT`** | **`ADMIT`** — even with the ended bundle presented, and even after the same journal durably recorded the `SUBJECT_ENDED` origin closure |

Impact: `seallink-end/1` (death, dissolution, or the institutional kill switch for a materialized agent) does not
terminate the subject's ability to exercise every grant addressed to it by name, at every executor, for the
whole grant window (including opening bearer sessions). A ward exercises named grants with no guardian quorum,
through the exact key class that is refused on `auth-challenge`.

**PoC.** `poc_nr_01_named_recipient_skips_origin_end_gate.py` (10 controls / attack rows; exit 0).

**Minimal fix**
```diff
--- tools/seallink_verifier.py  (_verify_named_recipient_auth)
-        if r_nrec.get("_voluntary_rebinds"):
-            rb_err_r = self._verify_rebound_pin(
-                r_nrec, rcpt_spec, r_ob, chain, journal, origin_bundles_by_oid=r_obs
-            )
-            if rb_err_r:
-                return False, rb_err_r
+        # Universal origin / rebind / end / ward gate — same call shape as verify_auth_challenge
+        rb_err_r = self._verify_rebound_pin(
+            r_nrec, rcpt_spec, r_ob, chain, journal,
+            origin_bundles_by_oid=r_obs, enforce_origin_if_bound=True, forbid_ward=True,
+        )
+        if rb_err_r:
+            return False, rb_err_r
```
Spec: add the gate and its codes (`ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`,
`SUBJECT_ENDED`, `WARD_AUTONOMOUS_FORBIDDEN`) to `SPEC-06 §1.2` item 2 and `§4` Step 11a, and a recipient row to
`vectors/RUNNERS.md §3.2`. If wards are *meant* to exercise grants addressed to them, keep `forbid_ward=False`
but still enforce `SUBJECT_ENDED` / active binding and state that decision normatively.

---

#### NR-02 · HIGH (optional module `webauthn-fido2`) · Named FIDO2 recipients: `rp_id` is never bound to the executor (cross-RP relay)

**Where**
- `tools/seallink_verifier.py:8834-8872` — the only FIDO2 binding is `signatures.policy == (entry.alg, entry.key,
  entry.rp_id)`; nothing relates `entry.rp_id` to this executor. Same path for `seallink-session-open/1` (`:10397`).
- Contrast: `tools/seallink_verifier.py:3010-3019` (`verify_auth_challenge`) and `:3160-3167`
  (`verify_auth_upgrade`) require `rp_id == expected_rp_id` or `_rp_id_matches_service(rp_id, service_id)`.

**Normative text**
- `spec/SPEC-03-identity-and-custody.md:165`: for auth challenges the `rp_id` is verified "strictly against explicit
  `expected_rp_id` if configured, or strictly matching the parsed ASCII hostname of `service_id`" — stated
  purpose: "to prevent relay phishing". Hence every FIDO2 `AuthEntry` is by construction scoped to one RP.
- `spec/SPEC-06-grants-and-delegation.md:24` and `:159` (named recipients) and `spec/SPEC-01-wire-and-crypto.md:123`
  define **no** RP binding for `seallink-invocation/1` / `seallink-session-open/1`; for `mode="key"|"group"` the
  issuer pins `rp_id` in the signed grant, for `mode="name"` nobody does.

**Attack.** In WebAuthn the RP page chooses the challenge; SealLink sets `challenge = base64url(H_tag(type,
JCS(payload)))`, and the assertion does not reveal the object type to the user. The relying party `R` of an
enrolled passkey (its own origin, any `*.R` sub-origin, or script injected there) requests a routine sign-in
assertion with `challenge = signing_digest(seallink-invocation/1)` for a grant the victim holds by name at an
unrelated executor. The result is a valid `DeviceSignatureSet`; `R` invokes the grant — including grants issued
with `min_presence = "uv"`, the highest assurance level the protocol offers — or opens a bearer session and
receives the bearer token.

PoC output: auth-challenge at the passkey's RP → `ADMIT`; the same assertion style relayed to the executor's
service → `AUTH_CHALLENGE_INVALID`; invocation at `id/mail-host-a` signed under `rp_id="partner-sso.example"` →
**`ADMIT`**.

**PoC.** `poc_nr_02_fido2_named_recipient_cross_rp_relay.py` (exit 0).

**Minimal fix** (mirror the auth-challenge rule; fail closed when the executor has no RP identity configured):
```diff
--- tools/seallink_verifier.py  (_verify_named_recipient_auth, after `matched` is established)
+        if matched.get("alg") in sl.FIDO2_ALGS:
+            exp_rp = executor_cfg.get("expected_rp_id")            # new verifier-local input
+            svc_id = executor_cfg.get("service_id")                # executor's authenticated HTTPS identity
+            if not (
+                (exp_rp is not None and matched["rp_id"] == exp_rp)
+                or (exp_rp is None and isinstance(svc_id, str) and _rp_id_matches_service(matched["rp_id"], svc_id))
+            ):
+                return False, "WIRE_SIGNATURE"
```
Spec alternative: add optional `rp_id` to `recipient(mode="name")` / `RecipientRule(exact_name|member_class)`,
REQUIRED whenever `min_presence` is present, so the issuer pins the RP exactly as in `mode="key"`.

---

#### NR-03 · HIGH · Third-party `seal`-subject closure poisoning permanently kills a correctly consumed `single_use` grant

**Where**
- `tools/seallink_verifier.py:2759-2766` and `:2851-2863` — every salted set-entry seal is evaluated with the
  *revocable* `evaluate_seal(entry.seal, closure_subject={"subject_kind":"seal", outpoint})` on a presenter-chosen
  outpoint + `ScriptPolicy`; `:1940-1951` durably journals `SEAL_SPENT` for that raw outpoint once it is spent.
- `tools/seallink_verifier.py:9341-9350` — Step 6 refuses `SEAL_SPENT` for any grant in `proof_path` whose
  `revocation.seal` outpoint has a `seal`-subject closure, regardless of `revocation.kind`.
- The single-use machine (`:1958-2014`) treats that same spend as the success path and deliberately writes no
  closure for foreign presentations.

**Normative text violated**
- `spec/SPEC-02-ledger-and-names.md:257` — the revocable table applies to "standard revocable seal[s]";
  `:267` — "For `single_use_1_of_2` grant seals, a spend … **MUST NOT be folded blindly into `SEAL_SPENT`**";
  `:273` — "anti-DoS: a mismatched invocation presentation MUST NOT poison the legitimate `0x11` spend".
- The poisoning path is itself mandated text: `spec/SPEC-03-identity-and-custody.md:166` ("`SEAL_SPENT` with durable
  closure if spent") combined with `spec/SPEC-06-grants-and-delegation.md:145` (Step 6d "closed … seal").

**Attack** (needs only an attacker-owned name; no victim, issuer or executor key):
1. The victim broadcasts `T_use` (branch 0 + `0x11`). Its witness script reveals both seal keys, so the
   `single_use_1_of_2` policy is public on chain (it is also in the grant).
2. The victim must wait for `T_use` to reach `max(min_depth, operator_min_depth)` confirmations — at least one
   block. In that window the attacker answers an ordinary auth challenge at the executor in named mode with an
   `AuthEntry` from the attacker's own `sets.auth` whose `seal` is the victim's outpoint + policy. The login is
   refused `SEAL_SPENT` — and the executor journal now holds `closure(seal:<victim outpoint>, SEAL_SPENT)`.
3. The victim's valid invocation is refused `SEAL_SPENT` permanently (durable, restart-replayed closure), although
   `T_use` commits exactly that invocation. The seal is irreversibly spent, so the grant cannot be re-consumed.

The same primitive lets any client append one durable closure entry (and one external-witness advance) per spent
UTXO on chain — an unauthenticated journal-growth vector (up to 65 536 entries per attacker manifest revision).

**PoC.** `poc_nr_03_single_use_seal_closure_poisoning.py` (control `ADMIT` → attacker auth `SEAL_SPENT` → victim
`SEAL_SPENT`; exit 0).

**Minimal fix**
```diff
--- tools/seallink_verifier.py  (evaluate_seal — the §6.1 revocable table)
         try:
+            if seal["script_policy"].get("template") == "single_use_1_of_2":
+                return "unavailable", "CHAIN_SCRIPT_UNSUPPORTED", None      # §6.2: never fold into SEAL_SPENT, no closure
             exp_spk, _ = sl.compile_script_policy(seal["script_policy"])
--- tools/seallink_verifier.py  (_verify_backing_grant_chain, Step 6)
         for g in (root_grant, leaf_grant):
             rev = g["payload"]["revocation"]
-            if rev["mode"] == "seal":
+            if rev["mode"] == "seal" and rev.get("kind") != "single_use":
```
Schema hardening: give `AuthEntry` / `DeviceEntry` / `MemberEntry` / statement `seal` a `RevocableSeal` definition
that excludes `template = "single_use_1_of_2"`. Spec: say in `SPEC-06 §4` Step 6d that `seal`-subject closures
apply to `revocation.kind = "revocable"` only.

---

#### NR-04 · LOW · `operator_min_depth` is not universal: row `stop_outpoint` accepted at any depth ≥ 1

**Where.** `tools/seallink_verifier.py:9694-9709` (Step 9) and the mirrored block at `:10692-10709`
(`_validate_session_backing_grant`) hand-roll the stop-coin check (unknown / unconfirmed / script mismatch /
spent) instead of using `evaluate_seal`; the creation depth is never compared with `operator_min_depth`.

**Normative text.** `spec/SPEC-02-ledger-and-names.md:257`: the state table covers "… auth seal, **row stop coin**"
"with `effective_depth = max(required_depth, operator_min_depth)` enforced unconditionally"; depth
`< effective_depth` → `SEAL_UNAVAILABLE`.

**PoC.** `poc_nr_04_stop_coin_ignores_operator_min_depth.py` — stop coin at depth 2 under
`operator_min_depth = 3`: invocation `ADMIT`, while `evaluate_seal` on the very same outpoint / view returns
`unavailable / SEAL_UNAVAILABLE`. No direct unauthorized admit (reorg-safety only), hence LOW.

**Minimal fix.** Replace both hand-rolled blocks with
`state, serr, _ = self.evaluate_seal(stop_outpoint, chain, required_depth=self.operator_min_depth)` and map
`revoked` → row closure + `GRANT_ROW_STOPPED`, `unavailable` → `SEAL_UNAVAILABLE`.

---

#### Target 1 — VERIFIED — NO EXPLOIT FOUND

Backed by `checks_nr_named_recipient_negative_battery.py` (51 rows, all as expected; exit 0) plus code review of
`tools/seallink_verifier.py:2659-2767`, `:2871-2957`, `:8799-8872`, `:9750-9821` and
`tools/seallink_ref.py:1363-1446`, `:1535-1643`, `:2232-2301`.

- **Auth-entry substitution / cross-owner replay — VERIFIED — NO EXPLOIT FOUND.** Attacker's own-name
  `AuthEntryProof` against the victim's manifest, a forged entry (owner rewritten) grafted onto the victim's real
  head, and attacker manifest + proof substituted for the recipient's → `MANIFEST_MISMATCH` (entry/head `owner`,
  `network`, manifest `content_addr` vs on-chain `m.h`, leaf digest and root are all bound).
- **Cross-`set_kind` confusion (`auth` vs `devices`, both depth 16) — VERIFIED — NO EXPLOIT FOUND.**
  `DeviceEntryProof` as `recipient_auth_proof` → `WIRE_TYPE`; devices head pinned under `sets.auth` → `WIRE_TYPE`;
  auth leaves under `head.set_kind="devices"` → `MANIFEST_MISMATCH`. Leaf digests are `H_tag(<entry type>, …)`,
  leaves and nodes are separately tagged, step count is exact.
- **Stale `sets.auth` head / stale manifest replay after key removal — VERIFIED — NO EXPLOIT FOUND**
  (`MANIFEST_MISMATCH`): the presented manifest must hash to the confirmed on-chain `m.h`, the head to the
  manifest's `SetPin`. This covers replay against the current on-chain pin only; the journal-side rollback memory
  (`SL-IDEN-008`) is never armed — STMT-08.
- **Residual `nostr` / role-key authority (`SL-IDEN-003`) — VERIFIED — NO EXPLOIT FOUND.** `nostr` key signing
  without an entry → `WIRE_SIGNATURE`; `nostr` (string and NIP-05 form), `link.grant`, dormant `{"p": H}` 1-of-1
  and the cold `owner_policy` x-coordinate enrolled as `bip340` `AuthEntry` → `NAME_VALUE_INVALID`.
- **`min_presence` / `presence` / `UP`/`UV` enforcement on named recipients — VERIFIED — NO EXPLOIT FOUND.**
  `entry.presence < min_presence`, UV-required entry with `UP`-only assertion (with and without `min_presence`),
  `UP = 0`, `ssh-ed25519` against `min_presence`, `rp_id` A-vs-B on one passkey, foreign web origin,
  `ssh-ed25519`↔`ed25519` alg confusion on one key → `WIRE_SIGNATURE`; core-only executor → `ACTION_UNSUPPORTED`.
- **Depth-2 `RecipientRule` narrowing (`exact_key | exact_name | member_class`) — VERIFIED — NO EXPLOIT FOUND.**
  `min_presence` / `presence` downgrade or omission, different actor, same name string with another
  `registration`, `mode="key"` under an `exact_name` rule, different `rp_id`, `member_class` without
  `MemberEntryProof` → `GRANT_CHILD_WIDER`; `up → uv` narrowing admitted.
- **`DeviceKeySpec` / `DeviceEntryKeySpec` single encoding — VERIFIED — NO EXPLOIT FOUND** by schema review
  (`schemas/common.schema.json` `DeviceKeyCore` / `DeviceKeySpec` / `DeviceEntryKeySpec`,
  `schemas/manifest.schema.json` `DeviceEntry`: `presence="none"` ⇒ `ceiling ∈ {0,1}`; `presence` forbidden on
  non-FIDO2 `AuthEntry`, required on FIDO2; explicit `alg="bip340"` unrepresentable).
- **Entry-seal liveness and depth — VERIFIED — NO EXPLOIT FOUND** for `sets.auth` entries (spent /
  `absent_from_utxo` → `SEAL_SPENT`; depth 3 under floor 4, unconfirmed, script mismatch → `SEAL_UNAVAILABLE`);
  `evaluate_seal` / `evaluate_single_use_seal` floor every caller with `max(required_depth, operator_min_depth)`
  (`tools/seallink_verifier.py:1952-1955`, `:2010-2013`). The one exception is NR-04.
- **Issuer `link.grant` continuity on sealed grants (`SL-IDEN-004`) — VERIFIED — NO EXPLOIT FOUND** by review of
  `resolve_role_policy` (`tools/seallink_verifier.py:2305-2403`): baseline at `recent_block`, later confirmed or
  owner-authored mempool change → `NAME_ROLE_CHANGED`; closures are written only after the grant is authenticated
  against the historical policy. The `window_only` exception is ADM-03.

---

### Admission pipeline (`SPEC-06 §4`, cross-cutting)

#### ADM-01 · MEDIUM · Contract `config_sha256` enforcement fails open when the launcher supplies no runtime hash

**Where.** `tools/seallink_verifier.py:9621-9636`:
```python
if req_cfg is not None:
    if (rt_cfg is not None and rt_cfg != req_cfg) or (arg_cfg is not None and arg_cfg != req_cfg):
        cfg_ok = False
```
The runtime hash is compared only when `executor_cfg.runtime_config_sha256` happens to be present; a clause-level
`machine_terms.config_sha256` replaces a missing `contract.config_sha256` (`:9625-9629`).

**Normative text**
- `spec/SPEC-05-contracts-and-credentials.md:70` (`SL-CONT-006`): "A runtime launcher that cannot reproduce
  `config_sha256` … MUST refuse to start (`CONTRACT_CONFIG_MISMATCH`)."
- `profiles/PROFILE-agent-v1.md:103`: the bound contract "MUST carry `config_sha256`"; the host "MUST compute the
  hash … and require exact equality with both `contract.config_sha256` and `arguments.config_sha256`".
- `spec/SPEC-05-contracts-and-credentials.md:36`: "(b) any declared `machine_terms.config_sha256` equals
  `contract.config_sha256`" → `CONTRACT_TERMS_MISMATCH`.

**PoC.** `poc_adm_01_contract_config_sha256_fail_open.py`:
- A — `agent/session` `start`, config-pinned contract, executor without `runtime_config_sha256` → **`ADMIT`**
  (spec `CONTRACT_CONFIG_MISMATCH`);
- B — contract without `config_sha256`, clause config `X`, args `X`, no runtime hash → **`ADMIT`**
  (spec `CONTRACT_TERMS_MISMATCH`);
- C — clause config ≠ contract config → `CONTRACT_CONFIG_MISMATCH` (spec `CONTRACT_TERMS_MISMATCH`).

**Minimal fix**
```diff
             if clause_cfg_hashes:
                 cl_cfg = next(iter(clause_cfg_hashes))
-                if len(clause_cfg_hashes) != 1 or (req_cfg is not None and req_cfg != cl_cfg):
-                    cfg_ok = False
-                req_cfg = cl_cfg
+                if len(clause_cfg_hashes) != 1 or req_cfg != cl_cfg:
+                    return False, VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH"), {}
             if req_cfg is not None:
-                if (rt_cfg is not None and rt_cfg != req_cfg) or (arg_cfg is not None and arg_cfg != req_cfg):
+                if rt_cfg != req_cfg or (arg_cfg is not None and arg_cfg != req_cfg):
                     cfg_ok = False
```

---

#### ADM-03 · MEDIUM · `window_only` grants: `recent_block` is never validated, disabling `link.grant` continuity and the epoch-scoped role closure

**Where**
- `tools/seallink_verifier.py:9870-9873` — the only "unknown `recent_block`" refusal lives inside the
  `revocation.mode == "seal"` branch; the `window_only` branch (`:9839-9841`) has no recency check.
- `:9364` / `:9426` — `root_recent_h = None` turns `resolve_role_policy(..., recent_block_height=None)`
  (`:2320`) into a tip-only check; `:9332` — the Step 6c test `root_recent_h is not None and root_recent_h <
  ex_rbh` is false, so the durable `NAME_ROLE_CHANGED` closure is skipped.
- No code path compares the `recent_block` height with `not_before_height` (any revocation mode).

**Normative text**
- `spec/SPEC-02-ledger-and-names.md:172`: "Grant `recent_block` `R` MUST lie on the active chain … else
  `CHAIN_RECENCY_INVALID`."
- `spec/SPEC-06-grants-and-delegation.md:37` (`SL-GRNT-004`): `recent_block_height <= not_before_height <
  not_after_height`.
- `spec/SPEC-03-identity-and-custody.md:44` (`SL-IDEN-004`): `link.grant` "MUST remain unchanged across every step
  from the grant's `recent_block` through the tip (detecting even `K1 -> K2 -> K1` rotations …)"; "grants with
  `recent_block < retired_before_height` remain closed permanently".

**Attack.** Executor opted in to `window_only` (registry: `agent/brief`, `require_seal = false`). Grant key K1 was
exposed; the owner rotated `K1 → K2` and later returned to K1 — the A→B→A case the spec designs for. A
`window_only` grant pre-signed under K1 for a future 12-block window:

| `recent_block` in the K1-signed grant | Result |
| --- | --- |
| real pre-rotation block | `NAME_ROLE_CHANGED` (correct; closure journaled) |
| **hash not on the active chain** | **`ADMIT`** — on a fresh journal and on the journal that already holds the closure |

Related LOW: a sealed grant with `not_before_height = recent_block_height − 500` is admitted.

**PoC.** `poc_adm_03_window_only_unknown_recent_block.py` (exit 0).

**Minimal fix**
```diff
--- tools/seallink_verifier.py  (_verify_backing_grant_chain, before Step 6c uses root_recent_h)
         root_recent_h = chain.raw.get("blocks", {}).get(root_gp["recent_block"])
+        if root_recent_h is None:
+            return False, VerifierResult("REFUSE", "CHAIN_RECENCY_INVALID"), {}
+        if root_gp["not_before_height"] < root_recent_h:
+            return False, VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED"), {}
```
(and the same two checks for a depth-2 leaf). If strict Step 10c ordering must be preserved, keep the refusal
there but treat `None` as "older than every `retired_before_height`" in Step 6c and as "walk the full history"
in `resolve_role_policy`.

---

#### ADM-02 · LOW · `admit_and_reserve` deviates from the normative first-refusal order

**Where / text**
- (a) `spec/SPEC-06-grants-and-delegation.md:130` — Step 3a wire-checks "presented grant(s), optional contract(s),
  and optional manifest(s)" **pre-chain**; `:123` — "this exact 12-step order, returning the first failure";
  `CONFORMANCE.md:40`. Code: only `bundle.grants[]` is wire-checked at Step 3
  (`tools/seallink_verifier.py:8906-8914`); the contract at Step 8 (`:9475`), manifests lazily (`:2889`).
- (b) `spec/SPEC-05-contracts-and-credentials.md:56` — "`CONTRACT_SEAL_MISSING` on conclusive absence/mismatch;
  `SEAL_UNAVAILABLE` on inconclusive read"; `registry/refusal-codes.json:63` vs `:31`. Code
  (`tools/seallink_verifier.py:9503-9509`, `:9559-9565`, `:1938-1939`) returns retryable `SEAL_UNAVAILABLE` for
  every conclusive mismatch and `CONTRACT_SEAL_MISSING` only when the contract object lacks a `seal` member.

**PoC.** `poc_adm_02_admission_refusal_order_determinism.py` — wire-invalid contract + stale tip →
`CHAIN_TIP_STALE`; + torn bracket → `CHAIN_OBSERVATION_VOID`; + unknown issuer → `NAME_NOT_FOUND` (spec:
`WIRE_MEMBER` in all three); wire-invalid manifest + unknown issuer → `NAME_NOT_FOUND`; contract seal with
different script / missing vout / unknown tx → `SEAL_UNAVAILABLE` (spec `CONTRACT_SEAL_MISSING`).

Consequence: two implementations following the text and the reference respectively disagree on refusal codes
for doubly-defective presentations (dual-impl byte-for-byte bar, `CONFORMANCE.md §4`), and chain RPCs / closure
writes run for wire-invalid bundles, weakening the stated pre-chain anti-DoS ordering.

**Minimal fix.** In Step 3 also run `_verify_object_wire` over `bundle.contract`, `bundle.framework_contract`,
`bundle.recipient_manifest` and every `bundle.manifests[*]`; in Step 8 map a confirmed-but-mismatching or
conclusively absent contract/framework seal to `CONTRACT_SEAL_MISSING`.

#### ADM-04 · LOW · PROFILE-mail: `not_in` deny-list on `mail/send.to` is bypassed by local-part case

**Where.** `registry/actions.json` (`mail/send` → `allowed_where_predicates.to` includes `not_in`) and
`profiles/PROFILE-mail-v1.md:78`; `schemas/profile-mail.schema.json#/$defs/SingleAddrSpec` canonicalises
(lower-cases) only the domain and allows `[A-Za-z0-9…]+` in the local part; `match_predicate`
(`tools/seallink_ref.py:2447-2448`) is exact string comparison (correct per "zero silent repair"), and the profile
defines no server-side recipient check (unlike `mail/read`, `profiles/PROFILE-mail-v1.md:83`).

**PoC.** `poc_adm_04_mail_send_to_denylist_case_bypass.py` — grant `where: {"to": {"not_in":
["ceo@corp.example"]}}`: `ceo@corp.example` → `INVOKE_CONSTRAINT_FAILED`, `ceo@Corp.example` → `WIRE_MEMBER`,
**`CEO@corp.example` → `ADMIT`**. Allow-list predicates (`eq`, `in`, `suffix`) fail closed and are unaffected.

**Minimal fix.** Give `SingleAddrSpec` one canonical encoding (`^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@…`), or remove
`not_in` from `allowed_where_predicates.to` in `registry/actions.json` and the PROFILE-mail §4.1 table.

#### ADM-05 · LOW · Profile "Supported `where` Predicates" tables disagree with `registry/actions.json`

**Where.** The registry allows `hash_eq` on five arguments whose profile rows do not list it:
`registry/actions.json:26`, `:52` (`mail/list`, `mail/read` → `sender_domain`), `:51` (`mail/read` →
`message_id`), `:117` (`agent/brief` → `artifact_channel`), `:181` (`agent/session` → `session_slot`) versus
`profiles/PROFILE-mail-v1.md:75`, `:76` and `profiles/PROFILE-agent-v1.md:66`, `:74`. The verifier follows the
registry.

**Impact.** A profile-faithful issuer tool or second implementation refuses `WIRE_CONSTRAINT` where the reference
admits — accept / refuse divergence on the same signed grant (`CONFORMANCE.md` dual-implementation bar). No
false admit against the registry, hence LOW. (Also listed by the parallel audit as its AUTH-26.)

**PoC.** `poc_adm_05_profile_vs_registry_where_predicates.py` — parses both tables and prints the five differing
`(action, argument)` pairs; a grant with `where.message_id = {"hash_eq": …}` → `ADMIT`; control `{"prefix": …}`
(in neither list) → `WIRE_CONSTRAINT`.

**Minimal fix.** Decide which is authoritative and align the other: either add `hash_eq` to the five profile rows
or delete it from the five registry entries; add a lint that derives the profile tables from the registry.

---

### Target 2 — Wire pipeline determinism (`Step 8 → 9a → 9b`) and `LocatorUri` SSRF

Full narratives, captured outputs and diff-style fixes: [`findings_wire.md`](findings_wire.md). The fix hunks
were validated on an in-memory copy of the tools (90/90 matrix, 1397/1399 security vectors — the two changed
expectations are the ones WIRE-05 / WIRE-08 intend).

| ID | Sev | Finding | Normative text | Code | PoC | Minimal fix |
| --- | --- | --- | --- | --- | --- | --- |
| WIRE-01 | MEDIUM | Schema-valid grant / card with a user-map key named `alg` / `auth_alg` / `key_alg` makes the wire pipeline raise `TypeError` instead of returning ADMIT or a refusal code — pre-signature, reachable by any presenter through `bundle.grants[]`; the same grant is `ADMIT` once `webauthn-fido2` is enabled | `spec/SPEC-01-wire-and-crypto.md:161`, `:193`, `:227`; `schemas/common.schema.json:824`; `schemas/card.schema.json:17`; `CONFORMANCE.md:40` | `tools/seallink_verifier.py:354`, `:456-463`, `:333-345`, `:8907-8910` | `poc_wire_01_where_argname_typeerror_crash.py` | Treat `Capability.where` and `Card.avatars` as opaque user maps in `_is_opaque_user_map`; guard the three lookups with `isinstance(..., str)` |
| WIRE-03 | MEDIUM | Step 9b.2 admits `https://` locators with loopback / link-local / private IP literals (and malformed authorities) in `card.avatar` / `avatars` / `links` and `profile-section.locators` | `spec/SPEC-01-wire-and-crypto.md:225` ("no userinfo/loopback/link-local literal … `WIRE_STRING`"); `registry/locator-schemes.json:16-19` | `tools/seallink_verifier.py:78-84` (host never parsed) | `poc_wire_03_locator_https_loopback_linklocal.py` | Parse the authority; refuse non-global IP literals, `localhost`, numeric `inet_aton` spellings (`_https_authority_is_public`) |
| WIRE-04 | MEDIUM | `magnet:` ban on `tr=`/`ws=`/`xs=`/`as=`/`x.pe=` is a raw prefix test: `%74r=`, `tr.1=`, `dn=x;tr=` pass | `spec/SPEC-01-wire-and-crypto.md:225`; `registry/locator-schemes.json:34`, `:59`; `schemas/common.schema.json:217` | `tools/seallink_verifier.py:67`, `:93-99` | `poc_wire_04_locator_magnet_param_filter_bypass.py` | Replace the denylist with an allowlist of literal un-encoded names `{xt, dn, xl}`; refuse `;` and `%` in names |
| WIRE-02 | LOW | Schema-valid grant / card refused `WIRE_KEY` only because two user-map keys are named `m` and `pks` | `spec/SPEC-01-wire-and-crypto.md:227`; `registry/refusal-codes.json:16` | `tools/seallink_verifier.py:434-446`, `:1443-1445` | `poc_wire_02_where_m_pks_false_wire_key.py` | Same `_is_opaque_user_map` hunk as WIRE-01 |
| WIRE-05 | LOW | `ipfs://` accepts hostnames / IPv4 as "CID", `nostr:` never checks the bech32 checksum (the shipped positive vector `d13-c2-card-avatar-and-links-admit` is itself not valid NIP-19), `seallink://` authority is not a `NameStr` | `spec/SPEC-01-wire-and-crypto.md:225`; `registry/locator-schemes.json:53`, `:65`, `:77` | `tools/seallink_verifier.py:63`, `:64`, `:78-84` | `poc_wire_05_locator_per_scheme_syntax_shallow.py` | CIDv1-multibase regex, BIP-173 checksum, `NameStr` authority; regenerate the vector |
| WIRE-06 | LOW *(area auditor: MEDIUM)* | Guardian quorum / slot `WIRE_INTEGER` is emitted after `WIRE_KEY` / `WIRE_SIGNATURE`; SPEC-01, the registry and the schema give three different answers on where it belongs. No admission impact | `CONFORMANCE.md:40`; `registry/refusal-codes.json:11`; `schemas/common.schema.json:702`, `:708`; `spec/SPEC-01-wire-and-crypto.md:217-223` | `tools/seallink_verifier.py:1653-1660` | `poc_wire_06_guardian_quorum_wire_integer_order.py` | Hoist the `WIRE_INTEGER` result of `check_guardian_policy_consistency` into pass 9b.1 and list it in SPEC-01 Step 9b.1 |
| WIRE-07 | LOW | A lexically malformed number masks a `null` / duplicate key elsewhere (`WIRE_NUMBER` instead of the mandated `WIRE_VALUE`) | `spec/SPEC-01-wire-and-crypto.md:196`, `:200` | `tools/seallink_ref.py:451-464` | `poc_wire_07_malformed_number_masks_null.py` | String-aware `null` scan before returning `WIRE_NUMBER` |
| WIRE-08 | LOW | Step 6 `type` extraction: `WIRE_MEMBER` for a document with no `type`, `WIRE_TYPE` for a typed card with an unknown member named `payload`; Step 4d and Step 6 use different precedence rules | `spec/SPEC-01-wire-and-crypto.md:42`, `:46`, `:202`, `:204` | `tools/seallink_verifier.py:1384-1389`; `tools/seallink_ref.py:191-200` | `poc_wire_08_type_extraction_payload_precedence.py` | Use `sl._extract_root_type(obj)` in `verify_wire_bytes`; flip vector `branch-wire-payload-not-dict` to `WIRE_TYPE` |
| WIRE-09 | LOW | `sigs[].pk` is never visited by the `WIRE_KEY` pass: `WIRE_SIGNATURE` instead of `WIRE_KEY` on envelopes, and wire-level ADMIT for off-curve `pk` in envelopes embedded in `seallink-ticket/1` / `seallink-log-fraud/1` | `spec/SPEC-01-wire-and-crypto.md:227`; `schemas/common.schema.json:564-572` | `tools/seallink_verifier.py:384-484` | `poc_wire_09_sig_entry_pk_skips_wire_key_pass.py` | Add a `sigs[]` rule to `_collect_curve_key_errors` keyed by `policy.alg` |
| WIRE-10 | LOW | Step 9a scan scope is undefined: the reference skips opaque maps (plus any member named `extensions`), the text says "any object"; a clean-room implementation returns `ACTION_UNSUPPORTED` where the reference admits | `spec/SPEC-01-wire-and-crypto.md:72`, `:215`, `:227` | `tools/seallink_verifier.py:335-336`, `:360-362` | `poc_wire_10_step9a_scan_scope_undefined.py` | State one shared opaque-map list for 9a and 9b.3 in SPEC-01 (adding `Capability.where`, `Card.avatars`); drop the blanket `extensions` skip |

#### Target 2 — VERIFIED — NO EXPLOIT FOUND

(Details and method in [`findings_wire.md`](findings_wire.md); corpus = wire-valid objects of all 39 types.)

- **Raw ingress, Steps 1–5 — VERIFIED — NO EXPLOIT FOUND**: BOM, stray whitespace / NUL, non-object roots,
  invalid / overlong / CESU-8 UTF-8, surrogates, control characters, duplicate keys (incl. after escape decoding),
  `-0`, floats, exponents, `2^53`, 17- and 20-digit integers, `NaN`, non-ASCII digits, non-canonical escapes and key
  order, depth 16 vs 17 — every case returns the prescribed code (sole exception: WIRE-07).
- **`validate_against_schema` / Step 8 (`WIRE_MEMBER`) — VERIFIED — NO EXPLOIT FOUND**: an unknown member injected
  at each of 504 object nodes over 39 types is refused everywhere except the intended open maps; envelope shape
  mutations are refused; all 48 schema / registry regexes are anchored; `Uint64Str` matches the exact `2^64−1`
  bound.
- **Step 7b / 9a module gating (`ACTION_UNSUPPORTED`) — VERIFIED — NO EXPLOIT FOUND**: every optional-module
  type / sub-kind and every real FIDO2 construct is refused under `{"core"}`; no closed-schema position lets a
  FIDO2 construct hide under a skipped key (`_is_opaque_user_map`); core objects are not wrongly gated.
- **Step 9b pairwise order — VERIFIED — NO EXPLOIT FOUND** on double-defect grants / statements
  (`WIRE_INTEGER → WIRE_STRING → WIRE_KEY → WIRE_SIGNATURE → WIRE_CONSTRAINT → CHAIN_SCRIPT_UNSUPPORTED`), sole
  exception WIRE-06.
- **`_collect_curve_key_errors` coverage — VERIFIED — NO EXPLOIT FOUND**: an off-curve value substituted at every
  64/66-hex leaf of the corpus gives `WIRE_KEY` at every schema key path (sole exception WIRE-09); Ed25519 /
  X25519 non-canonical and low-order encodings are rejected.
- **`LocatorUri`, remaining vectors — VERIFIED — NO EXPLOIT FOUND**: scheme-case tricks, forbidden schemes,
  userinfo, `https:host` / `https:/host`, `blossom://` port 0 / 65536 / upper-case / extra path, magnet upper-case
  names / missing `xt` / fragment, `nostr://`, `nsec1`. Every `LocatorUri` schema position is visited by Step 9b.2;
  no verifier call site dereferences a locator, and nothing in the verifier follows redirects
  (`well_known_max_redirects: 0` is a fetch-time rule outside the reference core).
- **FIDO2 parser robustness — VERIFIED — NO EXPLOIT FOUND**: 4 000 mutations of `authenticator_data_hex` /
  `client_data_hex` produced no unhandled exception.

---

### Target 3 — Expiry, quotas, dual-account atomicity, sessions, federation, migration

Full narratives, outputs and fixes: [`findings_quota.md`](findings_quota.md) (validated patch:
[`findings_quota_validated_fixes.diff`](findings_quota_validated_fixes.diff), 1489/1489 vectors still pass) and
[`findings_sess.md`](findings_sess.md).

#### QUOTA-01 · HIGH · Depth-2: the delegate chooses its own ceiling for a mandatory quota (root cap, `delegate.pools`, R8.5 and the `row` account are all vacuous)

**Where.** `tools/seallink_verifier.py:9105-9116` (`required_quotas` checked on the leaf capability only), `:9161`
(`row_max = parent_row_caps.get(pk_t, int(q["max"]))` — falls back to the **child's** signed `max`; same fallback
at `:11085` on the bearer path), `:8676-8678` (`_capability_narrows` iterates only the parent's quota keys),
`tools/seallink_ref.py:2538-2553` (R8.5 sums only template keys).

**Normative text.** `spec/SPEC-06-grants-and-delegation.md:100` ("MUST check BOTH the whole parent allocation AND
the individual child"), `:109` ("every child quota `<=` the template's row cap"), `:69` (own **and** row
accounts); `profiles/PROFILE-agent-v1.md:107`; `profiles/PROFILE-mail-v1.md:84`; `spec/SPEC-00-architecture.md:50`
(`SL-ARCH-005`, delegation only narrows).

**Attack.** Precondition: a row template names a quota-consuming action without repeating the mandatory quota
(it relies on the root quota + pools; at depth 1 the same omission fails closed `QUOTA_EXCEEDED`). The holder of
`delegate.key` — the very compromise R8.5 and `child_seal_key` separation are meant to bound — signs a child
that supplies the missing quota with `max = 2^64−1`. PoC: root cap 10, pool 10 → **25/25 child calls admitted on
one row** (`agent/tool` and `mail/send` variants).

**PoC.** `poc_quota_01_template_missing_required_quota_child_unbounded.py`.

**Minimal fix.** At depth 2 refuse (`QUOTA_EXCEEDED`, or `GRANT_CHILD_WIDER` at Step 9) when the matched template
capability does not itself carry every `required_quotas` key of the action; never default `row_max` to the
child's value (hunk in `findings_quota_validated_fixes.diff`).

| ID | Sev | Finding | Normative text | Code | PoC | Minimal fix |
| --- | --- | --- | --- | --- | --- | --- |
| QUOTA-02 | MEDIUM | `seallink/bytes` / `seallink/duration` quota bypass: omitting (or zeroing) the optional bound argument reserves 1 (or 0) unit; `where.max_bytes` on `mail/read` is never evaluated against the argument. 8 × 1024 B read against a 2048 B quota; the honest settlement is then refused | `spec/SPEC-01-wire-and-crypto.md:167`; `spec/SPEC-06-grants-and-delegation.md:65`, `:69`, `:163`; `registry/constraints.json:81-82`, `:87-88` | `tools/seallink_verifier.py:647-652`, `:9243-9256`, `:10111-10119` | `poc_quota_02_mail_read_bytes_quota_bypass.py` | Fail closed when no bound argument is present (as for tokens / cost / coins); require a present `max_bytes` to satisfy the predicate and cover the actual size |
| QUOTA-03 | MEDIUM | `compute_quota_debit` is a hand transcription of `registry/constraints.json` and deviates: the zero debit for `agent/session` `checkpoint` / `halt` applies to every `seallink/count` unit, not only `starts` → other count budgets are never debited | `registry/constraints.json:75`; `profiles/PROFILE-agent-v1.md:105`; `spec/SPEC-06-grants-and-delegation.md:69` | `tools/seallink_verifier.py:644-646` (also `:631-634`, `:648`) | `poc_quota_03_count_zero_debit_ignores_unit.py` | Add `and quota.get("unit") == "starts"`; make `_parse_quota_uint` canonical; ideally evaluate the registry formulas |
| QUOTA-04 | LOW | Named recipient + `single_use`: an identical retry of the consuming invocation is refused `INVOKE_REPLAY` instead of returning the cached receipt / `UNCERTAIN` (key-mode recipients get the specified answer) | `spec/SPEC-06-grants-and-delegation.md:142`, `:132`, `:159`, `:75-80`; `spec/SPEC-02-ledger-and-names.md:276` | `tools/seallink_verifier.py:9293-9299`, `:9020-9028` | `poc_quota_04_named_single_use_replay_refused.py` | Pass `inv_id` into `_verify_backing_grant_chain`; skip the Step 6a short-circuit when the closure belongs to that invocation |
| QUOTA-05 | LOW | Text-vs-effect ban checked on the leaf only: root grant with `terms_text` → child without → mechanical `agent/tool` admitted | `spec/SPEC-06-grants-and-delegation.md:50`, `:161` | `tools/seallink_verifier.py:9035-9037` | `poc_quota_05_depth2_root_terms_text_ignored.py` | Check every grant in `proof_path` |
| QUOTA-06 | LOW | Step 12 first refusal depends on the order of `capability.quotas[]` (`QUOTA_EXCEEDED` vs `QUOTA_CLOCK_REGRESSION`) | `spec/SPEC-06-grants-and-delegation.md:123`, `:164`; `CONFORMANCE.md:40` | `tools/seallink_verifier.py:9132-9178` | `poc_quota_06_step12_refusal_precedence_order_dependent.py` | Run the clock-watermark check over the whole batch first |
| QUOTA-07 | LOW | Fenced journal: partition binding lost by restart replay; `recovery` / `boundary` gate not implemented; concurrent head advance gives `JOURNAL_LOST` (spec `JOURNAL_FENCED`, pinned by a vector); closure-write failure escapes as an exception | `spec/SPEC-06-grants-and-delegation.md:190`, `:191`, `:194`, `:202` | `tools/seallink_verifier.py:720-726`, `:819`, `:930`, `:951-1140`, `:995-996` | `poc_quota_07_journal_layer_conformance_gaps.py` | Carry `chain_scope` through replay; implement the gate in `check_continuity`; route closure writes through `_append_journal_checked`; align code or text for the CAS code |
| SESS-01 | MEDIUM *(area auditor: HIGH)* | Bearer session survives provider cut-over: on `use`, the `mailbox:` provider-binding recheck is skipped when the presenter simply omits `manifests`. Exposure is bounded by the session lifetime (≤ 3600 s; `extend` is refused after cut-over) and a seal revocation still takes effect immediately, hence MEDIUM | `spec/SPEC-06-grants-and-delegation.md:180`, `:30` | `tools/seallink_verifier.py:10967-10976` | `poc_sess_01_bearer_cutover_manifest_omission.py` | Drop the `presented_manifests is not None` guard and pass `presented_manifests or {}` (validated) |
| SESS-02 | MEDIUM | Federation (both phases) admits contract-bound grants without Step-8 verification: a grant 100× wider than the contract's machine clause, or bound to an un-assented contract, is admitted | `spec/SPEC-07-services-and-portability.md:53`; `spec/SPEC-06-grants-and-delegation.md:149` | `tools/seallink_verifier.py:11489-11494`, `:10487-10517` | `poc_sess_02_federation_contract_terms_unchecked.py` | Factor Step 8 into a helper and call it from `verify_federation_disclosure` (sketch) |
| SESS-03 | MEDIUM | Phase-1 screening ignores the Data & Tool Boundary: a `mail/send`-only grant, and a grant with one bounded + one unbounded capability, are admitted (`any` instead of `all`, no action property inspected) | `spec/SPEC-07-services-and-portability.md:57`; `registry/actions.json` (`external_mutation`) | `tools/seallink_verifier.py:11585-11594` | `poc_sess_03_federation_screening_tool_boundary.py` | Require every capability quota-bounded and `external_mutation == false` (validated) |
| SESS-04 | LOW | Phase 2: `target_executor == grant.executor.name` is not enforced once `expected_target_executor` is configured (`or` replaces the comparison) | `spec/SPEC-07-services-and-portability.md:58` | `tools/seallink_verifier.py:11626` | `poc_sess_04_federation_target_executor_binding.py` | Always compare with `gp["executor"]["name"]`; separately require it to equal `local_executor_name` |
| SESS-05 | LOW | Migration export blocklist bypass via `./secrets/…`, backslash, trailing `.` / `/` | `spec/SPEC-07-services-and-portability.md:30` | `tools/seallink_verifier.py:143-144`; `schemas/invocation.schema.json:918` | `poc_sess_05_migration_export_filter_bypass.py` | Canonicalise path segments before matching; tighten the `path` schema |
| SESS-06 | LOW | Export blocklist refuses documents the spec says "MUST NOT be falsely refused" (basename / stem rule and 12 extra media types not in the closed lists) | `spec/SPEC-07-services-and-portability.md:30` | `tools/seallink_verifier.py:105-123`, `:126-135`, `:146-148` | `poc_sess_06_migration_export_filter_false_refusal.py` | Make code and spec the same closed set |
| SESS-07 | LOW | Eight single-defect inputs on the session / federation / migration paths return a different first refusal code than the cited spec sentence (three of them pinned by vectors against the text) | `CONFORMANCE.md:40`; `spec/SPEC-06-grants-and-delegation.md:179`; `spec/SPEC-07-services-and-portability.md:39`, `:53` | `tools/seallink_verifier.py:11016-11047`, `:10580-10587`, `:11489-11494`, `:11213-11220`, `:11160-11175` | `poc_sess_07_refusal_code_divergence.py` | Rows A / B / D2 code-side (validated); C1–C4 and D1 need a spec-or-vector decision |
| SESS-08 | LOW | Bearer `use` skips the contract `config_sha256` and clause-disclosure enforcement when `contract_env` is handed over as raw wire bytes (`isinstance(contract_env, dict)` guard); integration-dependent | `spec/SPEC-06-grants-and-delegation.md:179`; `CONFORMANCE.md:55` | `tools/seallink_verifier.py:11012` | `poc_sess_08_bearer_contract_bytes_skip.py` | Re-parse through `_verify_object_wire` and enforce unconditionally |
| SESS-09 | LOW | `verify_migration` / `verify_federation_disclosure` raise (`ValueError`, `TypeError`, `AttributeError`) instead of refusing on schema-valid presenter input | `spec/SPEC-07-services-and-portability.md:36`, `:39`, `:53`; `CONFORMANCE.md:40-41` | `tools/seallink_verifier.py:11242`, `:11606`, `:11612-11613` | `poc_sess_09_uncaught_exceptions.py` | Catch `ValueError` around `jcs_encode(inventory)`; shape-check `peer_ctx` |
| SESS-10 | LOW | `vectors/RUNNERS.md` names migration mode `"fence"`; SPEC-07, the verifier and the vectors use `"stage"` (the verifier refuses `"fence"`) | `vectors/RUNNERS.md:54`; `spec/SPEC-07-services-and-portability.md:34`, `:36` | `tools/seallink_verifier.py:11155-11156` | `poc_sess_10_runners_migration_mode_contradiction.py` | Fix the `RUNNERS.md` row to `"stage" \| "activate"` |
| SESS-11 | LOW | Session `open` and in-session `use` ignore the closing-bracket decision clock: with `rebracket_tip.now` already past `grant.not_after_unix` / `session.exp`, the signed invocation is refused `GRANT_WINDOW_CLOSED` but session `open` and `use` are admitted. Exposure is one observation bracket (seconds). First reported by the parallel audit (its AUTH-12); reproduced here | `spec/SPEC-06-grants-and-delegation.md:164`, `:173`, `:176-178`; `spec/SPEC-02-ledger-and-names.md:173` | `tools/seallink_verifier.py:9094-9103` (the only reader of `rebracket_tip["now"]`); `:10258`, `:10590`, `:10853` (session paths use `chain.now`) | `poc_sess_11_session_paths_ignore_rebracket_clock.py` | Compute `decision_now` once in a helper and use it for `exp`, `not_after_unix` and `iat` in `verify_session_open`, `_validate_session_backing_grant` and `verify_bearer_session` |

Cross-reference: the bearer path has the same fail-open on a missing `runtime_config_sha256` as ADM-01
(`tools/seallink_verifier.py:11039-11043`, shown as an observation in `poc_sess_08…`), and NR-01 / NR-02 apply to
`seallink-session-open/1` unchanged.

#### Target 3 — VERIFIED — NO EXPLOIT FOUND

- **Outliving `not_after_unix` / height windows — VERIFIED — NO EXPLOIT FOUND**: `tip == not_after_height`,
  `now == not_after_unix`, `exp == now`, `iat == now+1` refuse; root and leaf are both checked at depth 2; contract
  and framework `not_after_unix` reach the Step 12 `rebracket_tip` decision-clock re-check; session `open` /
  `extend` cannot exceed `now + 3600` or any active `not_after_unix`, and extend chains cannot ratchet past it;
  bearer `use` re-checks seal, window, anchor, role rotation, `0x0b`, parent / stop coin and contract seal on every
  request. Gaps: SESS-01 (provider cut-over) and SESS-11 (the session paths compare against the opening clock, not
  the `rebracket_tip` decision clock — a bracket-wide overrun). `extend` of an expired but unclosed session revives
  the old token; this audit treats that as a design question (`findings_sess.md`, observation 2), the parallel
  audit counts it as a finding (its AUTH-13). The `window_only` `recent_block` gap is ADM-03.
- **`_parse_quota_uint` / `compute_quota_debit` on registered actions — VERIFIED — NO EXPLOIT FOUND** for
  `count`, `tokens`, `cost`, `coins` (Unicode digits, sign, whitespace, empty and huge values; tokens / cost / coins
  fail closed on a missing argument; `max` of `0` and `2^64−1`; resource mismatch; duplicate tuples; `blocks:1`,
  `seconds:1`). Exceptions for `bytes` / `duration` and the `count` unit rule are QUOTA-02 / QUOTA-03.
- **Constraint algebra (`match_predicate`, `narrows_predicate`, `hash_eq`) — VERIFIED — NO EXPLOIT FOUND**:
  1 125 721 predicate pairs (164 203 narrowing) × 36 arguments with zero soundness violations; independently
  re-read at `tools/seallink_ref.py:2413-2517`.
- **R8.5 / R8.6 and child narrowing — VERIFIED — NO EXPLOIT FOUND** for templates that carry the quota (exact fit
  vs +1, multi-group sums, missing pool, overflow, pool above root cap, overlapping ranges, row = parent seal /
  linkage, `2^32` bounds; wider window, later `not_after_unix`, lower `min_depth`, dropped `where`, superset `in`,
  extra capability, other executor / recipient / `contract_id`, wrong signer → refused). The uncovered case is
  QUOTA-01.
- **Dual-account atomicity and `commit_result` — VERIFIED — NO EXPLOIT FOUND**: 22 receipt mutations refused with
  zero journal writes; identical retry idempotent; nonce reuse and a new invocation on a consumed single-use grant
  → `INVOKE_REPLAY`; crash-restart `UNCERTAIN` retained (key-mode); debits `session → own → row`, parallel sessions
  share `own`, `close` refunds nothing.
- **`verify_bearer_session` (`executor_ref`, `required_quotas`, token handling) — VERIFIED — NO EXPLOIT FOUND**:
  64-lowercase-hex only, hashed constant-time compare, reuse after close / wrong slot / expiry refused, no
  cross-grant or cross-executor use, `executor_ref` re-resolution enforced.
- **`verify_federation_disclosure` Phase 2 — VERIFIED — NO EXPLOIT FOUND** for approval binding (other `grant_id` /
  recipient / `fields_sha256` / route mode, replay, wrong owner, revoked / unenrolled device, ceiling, level, hop
  count and actor, key / group recipients). Phase-1 gaps are SESS-02 / SESS-03.
- **`verify_migration` — VERIFIED — NO EXPLOIT FOUND** for the four activation proofs (missing / wrong pin, fence,
  assent, accept; stranger / destination-signed fence; partial, mempool-only or shallow predecessor seal spend;
  cross-migration replay; double activation; stage writes nothing).
- **Module gating — VERIFIED — NO EXPLOIT FOUND**: all session / migration / federation entry points and sub-kinds
  return `ACTION_UNSUPPORTED` with zero journal writes when their module is disabled.

---

### Target 4 — Statements, contracts / terminations, origin & guardianship (`0x0c`–`0x13`)

Full narratives, outputs and fixes: [`findings_stmt.md`](findings_stmt.md) and
[`findings_orig.md`](findings_orig.md).

#### STMT-01 · HIGH · Ward assent backdated through an attacker-controlled `assent_output`

**Where.** `tools/seallink_verifier.py:5753-5767` — path (a) of the mandatory on-chain ward-assent binding accepts
**any** `contract.assent_output` whose script matches and which was spent by the `0x07` anchor tx; no N-of-N /
P2WSH shape, no relation between its keys and the parties or guardians, no `SIGHASH_ALL`.
`schemas/contract.schema.json:114` types `assent_output` as a plain `Seal`.

**Normative text.** `spec/SPEC-05-contracts-and-credentials.md:52`: a ward assent MUST be bound on chain at or
before `h_anchor` via "(a) spending the contract's `N-of-N` `P2WSH` `assent_output` inside the confirmed `0x07`
`contract_anchor_txid` transaction, OR (b) … `0x01`/`0x02` anchor committing `content_addr(assent/1)`" —
"preventing former guardians from backdating a forged ward assent".

**Attack.** `0x07` commits only `contract_id`, so a counter-party pre-anchors "sleeper" contracts naming a ward,
each spending its own single-key UTXO as `assent_output`. Later, guardian keys that were valid at that height
(resigned guardian, rotated or leaked keys, emancipated ward) sign an assent with a backdated `issued_at`; it
verifies "at `h_anchor`". The shipped vector `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` itself
uses a single unrelated key.

**PoC.** `poc_stmt_01_ward_assent_backdating_via_assent_output.py` (honest `0x01`-anchored assent `ADMIT`; no
binding → `CONTRACT_ASSENT_INVALID`; retired keys live → `WIRE_SIGNATURE`; **backdated assent + own UTXO →
`ADMIT`**).

**Minimal fix.** For ward parties accept only path (b); keeping (a) requires binding each `assent_output` key to a
party plus exact multisig shape and `SIGHASH_ALL` (diff in `findings_stmt.md`).

#### ORIG-01 · HIGH · A confirmed `0x0c` ward — or an ended subject — is admitted as an autonomous actor

**Where.** `tools/seallink_verifier.py:2209-2218` (`resolve_name` ignores `link.origin` on a registrar-funded
`FIRSTUPDATE`); the only other detector is the verifier-local index `chain.raw["registered_bindings"]`
(`:2534`, `:5820-5825`, `:9368-9372`), which cannot be derived from chain data (`0x0c` commits only
`id(name-binding)`, `registry/opreturn-actions.json:178`) and is never emitted by `tools/nc_rpc_adapter.py`;
`verify_origin_and_status` (`:4007-4015`) accepts the same binding as valid.

**Normative text.** `spec/SPEC-04-origin-and-guardianship.md:60`: `FIRSTUPDATE` of every `0x0c`-bound registration
MUST commit `link.origin` "so cold observers inspecting `name_history` immediately discover ward status from
block 0 … without any blind window"; removing it later "MUST NOT allow a ward to bypass guardianship"; `:189`
(`SUBJECT_ENDED`); `spec/SPEC-05-contracts-and-credentials.md:27`.

**Attack.** The holders of the ward name's `owner_policy` (former guardians after majority / roster removal /
`end/1`, or an agent-ward operator) never repeat `link.origin` in an owner-authored update, publish
`link.grant = K` and sign with `K` as an ordinary name. A ward `identity-link` statement and a ward assent as an
autonomous contract party are **admitted — even when the bundle proving ward status is supplied**; after a
confirmed `seallink-end/1` the statement is still admitted.

**PoC.** `poc_orig_01_ward_bypass_registrar_funded_link_origin.py` (controls: owner-preserved `link.origin` or a
pre-seeded index → `ORIGIN_UNVERIFIED` / `WARD_AUTONOMOUS_FORBIDDEN` / `SUBJECT_ENDED`).

**Minimal fix.** Require, in `verify_origin_and_status`, that a valid binding is detectable from history alone
(self-funded `FIRSTUPDATE` or an owner-authored update carrying `link.origin == origin_id`, else
`ORIGIN_BINDING_INVALID`), and let `_verify_rebound_pin` derive the origin from a supplied verified bundle (diff
in `findings_orig.md`).

#### ORIG-02 · HIGH (availability, permanent) · An old-key holder bricks the origin by corrupting a superseded lineage

**Where.** `tools/seallink_verifier.py:4656-4660` (while a `0x0c` is pending, a truncated `B_k` lineage returns
`ORIGIN_STATUS_INCOMPLETE` although State-3 lockout `:4416-4437` already voids every `0x10` the gap could hide;
the automaton replays from `h_bind`, so the refusal is permanent) and `:4338-4345` (`history_truncated` on the
recovery target tested without `first_error_height` scoping).

**Normative text.** `spec/SPEC-04-origin-and-guardianship.md:185` ("a hostile former guardian cannot block
handover recovery"), `:215`, `:234` ("post-rebind corruption of `B_1` NEVER poisons completed `B_2`");
`registry/refusal-codes.json:51` marks the code retryable.

**Attack.** One consensus-valid non-SegWit `OP_NAME_UPDATE` of a name whose key the attacker already holds:
(A) a former guardian in State 3 corrupts the old lineage inside the recovery window — the adult's recovery is
`ORIGIN_STATUS_INCOMPLETE` 10 000 blocks later and after a second `0x0c` retry; (B) after `B_1 → B_2 → B_3`
promoted, the holder of superseded `B_2`'s keys poisons `B_3`.

**PoC.** `poc_orig_02_recovery_bricked_by_lineage_corruption.py`.

**Minimal fix.** Scope both truncation tests with `_binding_history_ok_until(…)` / `first_error_height` and skip
the pending-window refusal when State-3 cancel lockout already holds (diff in `findings_orig.md`).

#### ORIG-03 · HIGH *(area auditor: MEDIUM)* · `SUBJECT_ENDED` / superseded binding not enforced for role issuers and approving guardians

Same root cause as NR-01 (the gate `_verify_rebound_pin`, `tools/seallink_verifier.py:2531-2536`, is a no-op unless
the caller passes `enforce_origin_if_bound`), different entry points — rated like NR-01 for that reason.

**Where.** `tools/seallink_verifier.py:2581` (`verify_issuer_role_at_height`, serving `cred` / `notary` /
`release`), `:5991` (credential name-subject gate), `:5585-5590` (`verify_ward_approvals` runs the gate only for
names with voluntary rebinds).

**Normative text.** `spec/SPEC-04-origin-and-guardianship.md:189`, `:215` ("`B_k` permanently superseded
(`ORIGIN_BINDING_INVALID`)"), `:84` ("Only an `autonomous` actor MAY hold a guardianship slot");
`vectors/RUNNERS.md:95`.

**PoC.** `poc_orig_03_end_gate_skipped_for_issuers_and_guardians.py` — (A) revocable and eternal credentials
anchored **after** the issuer's confirmed `end/1` → `ADMIT` (with or without the end bundle); (B) credentials by
the old pin after a promoted `0x0c` recovery → `ADMIT`; (C) a ward assent approved with an **ended guardian's**
key counts towards quorum → `ADMIT`.

**Minimal fix.** Pass `enforce_origin_if_bound=True` at `:2581` and `:5991`; in `verify_ward_approvals` drop the
`_voluntary_rebinds` guard and pass `enforce_origin_if_bound=True, forbid_ward=True`.

#### ORIG-08 · HIGH · The `0x0c` automaton loses the recovery-seal chain: a superseded binding stays admitted and later recoveries are ignored

First reported by the parallel audit on `origin/audit/draft16-spec3-auth` @ `c7d3cad` (its AUTH-01 and AUTH-02,
rated BLOCKER there). Reproduced here with an independent PoC; it replaces this audit's earlier, wrong "VERIFIED"
statement for the unknown-preimage `0x0c` path. Rated HIGH on this report's scale: the actor already holds the old
binding's name keys, and each variant needs a specific (ordinary) transaction shape from the institution.

**Where.** `tools/seallink_verifier.py`, `verify_origin_and_status`:
(A) `:4614-4617` — the live recovery seal is inspected only while no recovery is pending, and `_add_cand`
(`:4621-4623`) schedules only heights `>= cur_h`. A second `0x0c` that spends the continuation seal *inside* a
pending window is therefore never seen once that window is resolved by a `0x10`.
(B) `:4297-4307` — for an unknown-preimage `0x0c`, the continuation seal is taken only if exactly one output
pays the recovery script; otherwise it becomes `None` with no error and no burn.

**Normative text.** `spec/SPEC-04-origin-and-guardianship.md:210` (a recovery seal that is spent without a known
valid spender is `ORIGIN_STATUS_INCOMPLETE`), `:211` (a withheld preimage "NEVER silently reverts to `B_k`"),
`:213`-`:215` (a confirmed valid `0x0c` opens `pending_recovery`; with no valid `0x10` it promotes and `B_k` is
permanently superseded), `spec/SPEC-00-architecture.md:47` (`SL-ARCH-002`: unavailable evidence never degrades to
Admit). For (B) the text itself is incomplete: `:212` defines the successor seal only "if unique `both_of_2`
output exists" and says nothing about the non-unique case.

**Attack.** The holder of the old binding's name keys — the party governed recovery exists to evict:
(A) the institution issues a recovery and, before the window closes, a second one (e.g. correcting the first);
the old-key holder sends one ordinary owner-authored `0x10` against the first. Result `ward:id/child-leo` (old
binding), `err = None`, and `active_recovery_seal` pointing at an outpoint that is already spent on chain. The
second recovery never matures, and neither does a third issued 480 blocks later, because the verifier keeps
watching the dead outpoint: governed recovery is lost for good.
(B) a recovery transaction has two outputs paying the recovery script, is cancelled, and a later recovery
matures. Presenting the same chain *without* `recovery_bindings` returns the old binding with
`active_recovery_seal = None`; presenting the full bundle returns the recovered binding. The verdict is chosen by
what the presenter withholds.

**PoC.** `poc_orig_08_recovery_seal_tracking_lost.py` — controls: sequential recoveries → `ward:id/leo-3`; one
continuation output with withheld preimages → `ORIGIN_STATUS_INCOMPLETE`; full bundle → `ward:id/leo-3`.
Attack rows: (A) → `ward:id/child-leo` with `spent_on_chain=True` (also with the third recovery), (B) →
`ward:id/child-leo`, `active_recovery_seal=None`.

**Minimal fix.** (A) When a pending recovery is resolved (cancel or promotion), re-inspect the resulting live seal
from the height it was created, not from `cur_h`; a confirmed spend found there opens the next proposal or
returns `ORIGIN_STATUS_INCOMPLETE`. (B) When the preimage is unknown and the continuation output is not unique,
return `ORIGIN_STATUS_INCOMPLETE` instead of clearing the seal, and state that rule in `SPEC-04 §6` (`:212`).

| ID | Sev | Finding | Normative text | Code | PoC | Minimal fix |
| --- | --- | --- | --- | --- | --- | --- |
| STMT-02 | MEDIUM | `migration-accept` / `migration-fence` signer matrix: SPEC-03, `verify_statement` and `verify_migration` disagree — the hot `service.receipt_key` accepts a migration SPEC-03 reserves for `link.grant`, and the spec-conformant signer is refused; one signed statement gets opposite verdicts from two entry points | `spec/SPEC-03-identity-and-custody.md:103-104`; `spec/SPEC-07-services-and-portability.md:43` | `tools/seallink_verifier.py:8530-8539`, `:8625-8638`, `:11262`, `:11404` | `poc_stmt_02_migration_statement_signer_matrix.py` | Verify proof (d) without `expected_policy` (→ `link.grant`); derive the receipt key from the confirmed manifest for `migration-fence`; or change the SPEC-03 table |
| STMT-03 | MEDIUM | "Distinct party identities" is enforced only between the grant issuer and recipient: a contract with 3–4 `party_id`s over 2 identities is concluded and drives a contract-bound admission | `spec/SPEC-05-contracts-and-credentials.md:28`; `spec/SPEC-06-grants-and-delegation.md:149` | `tools/seallink_verifier.py:8715`, `:9580-9585`, `:5855-5909`, `:1493-1498` | `poc_stmt_03_duplicate_party_identities_admitted.py` | In `verify_contract_assents`, refuse `CONTRACT_TERMS_MISMATCH` when `_party_identity_key` values are not pairwise distinct |
| STMT-04 | MEDIUM | `verify_termination` never binds `seallink-termination/1` to the contract seal: `0x08` accepted in an unrelated unconfirmed tx with the seal unspent; self-declared `termination_branch` not compared with the script-derived type; arbiter separation collapses when the arbiter policy equals a party policy. Forged evidence, not an authority bypass (the seal spend still decides closure) | `spec/SPEC-05-contracts-and-credentials.md:57-64`; `registry/opreturn-actions.json:136-143` | `tools/seallink_verifier.py:8342-8345`, `:8349-8360`, `:8370-8373` | `poc_stmt_04_termination_evidence_unbound_from_seal.py` | Require `_tx_spends_outpoint(stx, contract.seal)` + Profile W; compare the branch with the script-derived type; drop arbiter policies equal to a party policy |
| STMT-05 | MEDIUM | `verify_owner_command` has no trust-root pin (`owner` is a bare name string — a re-registered name is obeyed) and the two per-command MUST checks (`target_executor`, nonce replay) switch off when their optional arguments are omitted | `spec/SPEC-03-identity-and-custody.md:177`, `:183`, `:90`; `schemas/invocation.schema.json:279` | `tools/seallink_verifier.py:3272`, `:3277`, `:3292-3298`, `:3360` | `poc_stmt_05_owner_command_no_trust_root_pin.py` | Make `expected_target_executor` and a `trust_root_pin: NamePin` required; refuse `journal is None` unless `record_nonce=False` |
| STMT-06 | MEDIUM | Assent freshness / historical key evaluation silently falls back to the wall clock and tip when the `0x01` anchor carries no `block_time`; the presenter chooses the anchor by omitting `contract_anchor_txid`. All 7 shipped contract-bound ADMIT vectors rely on the fallback | `spec/SPEC-05-contracts-and-credentials.md:45-46` | `tools/seallink_verifier.py:9527-9544`, `:5708`, `:5753` | `poc_stmt_06_assent_freshness_wallclock_fallback.py` | Missing `block_time` → `CHAIN_FRAME_INVALID`; add `block_time` to the fixtures; specify which anchor wins |
| STMT-07 | LOW | FIDO2 `expected_rp_id` is ANDed with the `service_id` hostname rule (spec: OR) — a name-identified service can never admit a FIDO2 login (fail-closed) | `spec/SPEC-03-identity-and-custody.md:165` | `tools/seallink_verifier.py:3013-3018`, `:3162-3167`, `:270-296` | `poc_stmt_07_fido2_expected_rp_id_and_hostname.py` | Use the hostname rule only when `expected_rp_id` is not configured |
| STMT-08 | LOW | `SL-IDEN-008` manifest / per-set rollback protection is never armed: no entry point calls `resolve_manifest(record_head=True)` | `spec/SPEC-03-identity-and-custody.md:134-136`, `:83` | `tools/seallink_verifier.py:2879`, `:2931`, `:2784` | `poc_stmt_08_manifest_rollback_never_journaled.py` | Default `record_head=True`; read-only sub-validations pass `False` explicitly |
| ORIG-04 | LOW | `0x10` recovery cancel honoured without chain of custody from `B_k.owner_policy` (custody pin passed for `0x13` cancels but not for `0x0c` cancels); needs a prior non-`SIGHASH_ALL` owner update | `spec/SPEC-04-origin-and-guardianship.md:202`; `spec/SPEC-02-ledger-and-names.md:135-137` | `tools/seallink_verifier.py:4398-4409`, `:4569`, `:4585-4590` | `poc_orig_04_recovery_cancel_0x10_without_chain_of_custody.py` | Require an unbroken owner-authored chain from the binding's anchor update to the `0x10` |
| ORIG-05 | LOW | `verify_ward_approvals` evaluates signer-key disjointness in Pass 2 (wrong first refusal: `WIRE_SIGNATURE` / `CRED_ISSUER_CLOSED` instead of `GUARDIAN_INACTIVE`) | `spec/SPEC-04-origin-and-guardianship.md:102-103`; `spec/SPEC-06-grants-and-delegation.md:148` | `tools/seallink_verifier.py:5556-5596`, `:5631-5633` | `poc_orig_05_ward_approval_pass1_signer_key_order.py` | Move the `seen_signer_pks` check into the Pass 1 loop |
| ORIG-06 | LOW | `0x0c` validation contradicts SPEC-04 §2.2 / §6: initial binding with a foreign-owned `FIRSTUPDATE` is `ADMIT_WARD`; recovery-target / Profile-W violations "burn" the recovery and keep admitting the old binding (pinned by two `d14-b10-*` vectors against the text) | `spec/SPEC-04-origin-and-guardianship.md:59`, `:200`, `:216` | `tools/seallink_verifier.py:4007-4015`, `:4280-4288`, `:4353-4364`, `:3995-4003` | `poc_orig_06_0x0c_binding_validation_vs_spec.py` | Add the initial-binding owner-script / op check; implement `:200` or rewrite `:200` / `:216` |
| ORIG-07 | LOW | `verify_origin_and_status` first-refusal order deviates from SPEC-06 §4 Step 7b (three double-defect combinations return the later code) | `spec/SPEC-06-grants-and-delegation.md:148`; `CONFORMANCE.md:40` | `tools/seallink_verifier.py:4026-4165`, `:4606-4975`, `:5363-5421` | `poc_orig_07_origin_status_refusal_order.py` | Verify the majority opening first; defer `GUARDIAN_TIME_BOUNDARY`; or relax the text to the implemented order |

#### Target 4 — VERIFIED — NO EXPLOIT FOUND

- **`verify_statement` — VERIFIED — NO EXPLOIT FOUND** (battery `checks_stmt_negative_battery.py`, 123/123):
  the `is_foreign_service` device block for every `statement_kind` with and without the proof; privileged kinds
  signed by device keys; the ceiling / presence matrix; `AuthEntryProof` offered as `device_proof`; the
  `(transport, key_alg)` matrix incl. case and pseudo-custom transports; the salted private `profile-section`
  (wrong body / salt, unsalted commitment, `locators` on private); time-window boundaries; rotated-out
  `link.grant`; `subject_scope_key` (canonical `SHA256(JCS(subject))`, no delimiter surface, no collision found).
  The only signer-matrix defect is STMT-02.
- **Unified `verify_set_entry` across all four `set_kind`s — VERIFIED — NO EXPLOIT FOUND**: cross-`set_kind` in
  both directions, relabelled `head.set_kind` / `entry.type`, step counts 15 / 17, tampered sibling, flipped side,
  salt change, replaced root, bumped `seq`, internal node offered as leaf, stale head / manifest, foreign owner,
  spent / unconfirmed seals.
- **`verify_assent` / `verify_contract_assents` — VERIFIED — NO EXPLOIT FOUND** for non-party signers, party A
  signing as `party_id` B (incl. ward co-tenant `party_id`s), unknown `party_id`, wrong role, other `contract_id`,
  TTL > 72 h, expired / post-dated at anchor, duplicate or missing assents, threshold downgrade, framework nesting
  / window / seal. Exceptions: STMT-01 (ward backdating), STMT-03 (duplicate identities), STMT-06 (anchor choice).
- **`verify_termination` signer separation — VERIFIED — NO EXPLOIT FOUND** for a stranger, a party on the arbiter
  branch with an independent arbiter, the arbiter on a party branch, the arbiter branch without arbiter /
  moderator, replay against another contract. The seal-binding gap is STMT-04.
- **Owner command / auth challenge / auth upgrade — VERIFIED — NO EXPLOIT FOUND** for level vs ceiling, `auth`-set
  vs `devices`-set key confusion, foreign service, revoked device, unissued / relayed / replayed nonces,
  client-extended expiry, audience and channel-binding mismatch, `p256` entry claimed as `fido2-es256`.
  Exceptions: STMT-05, STMT-07.
- **Single `0x0c` recovery with one continuation output: pending window and `0x10` rescue — VERIFIED — NO EXPLOIT
  FOUND**: only disposer + arbiter can plant a `0x0c` (the seal is a `both_of_2` output); a withheld preimage
  gives `ORIGIN_STATUS_INCOMPLETE` inside and after the window; owner `0x10(H)` restores `B_k`; window boundaries
  are exact (`h_rec − 1`, `h_rec`, `h_rec + D − 1`, `h_rec + D`); a wrong commitment or non-`SIGHASH_ALL` carrier is
  inert; State-3 lockout of an explicit `0x10` holds. **This statement does not extend to overlapping recoveries
  or to recovery transactions with more than one matching output — those are ORIG-08**, which an earlier version
  of this bullet wrongly covered. Further griefing paths: ORIG-02 (lineage corruption), ORIG-04 under its
  precondition.
- **`0x0d` / `0x0e` / `0x0f` guardian transitions — VERIFIED — NO EXPLOIT FOUND**: Stage-2 `0x0e` CSV branch
  (14 mutations refused `GUARDIAN_INACTIVE`), quorum (duplicate slots / registrations, stale revisions, approval
  domain separation by payload + slot + name, no `event_class` downgrade), roster `0x0f` (roster-seal spend,
  issuer signature at anchor, `prev_revision + 1`, delay floor). Not covered by this battery: the content checks on
  the incoming guardian's `seallink-assent/1` (`_verify_guardian_incoming_assent`), `0x0f` output aliasing and the
  confirmation depth of slot transitions — see the cross-check table in §3 (parallel audit AUTH-05, AUTH-23).
- **`0x13` voluntary rebind automaton — VERIFIED — NO EXPLOIT FOUND**: consent spend required, withheld preimage →
  `ORIGIN_STATUS_INCOMPLETE`, exact window, autonomy + full owner-authored chain required, cancels custody-pinned.
- **Emancipation / `end/1` on the subject's own issuer path — VERIFIED — NO EXPLOIT FOUND**: majority alone or
  `capacity/1` without handover → `GUARDIAN_TRANSFER_PENDING`; forged / early / unauthorised `end/1` refused;
  trust anchoring and cross-origin bundle substitution refused. Where `SUBJECT_ENDED` is *not* enforced: NR-01
  (named recipients), ORIG-03 (issuers, guardians), ORIG-01 (stripped history).

---

## 3. Method, coverage and limitations

**How the audit was run.** One lead auditor plus five parallel area auditors (wire; quotas / expiry / journal;
sessions / federation / migration; statements / sets / contracts; origin / guardianship), all working read-only
against tree `5a33f31` and writing only under `audit-artifacts/spec3-auth/`. Each area auditor returned findings
with PoCs; the lead re-ran every PoC, re-read the cited code and spec lines for the HIGH / MEDIUM items, adjusted
three severities to one common scale (SESS-01 ↓, WIRE-06 ↓, ORIG-03 ↑ — noted inline) and wrote the per-area
`findings_*.md` files from the auditors' reports. Two area auditors validated their fixes on scratch copies of
`tools/` against the full vector suites (see `findings_wire.md`, `findings_quota.md`, `findings_sess.md`);
all other fix snippets are unvalidated sketches.

**Cross-check against the parallel audit.** When this branch was first pushed, the remote already had a branch of
the same name, `origin/audit/draft16-spec3-auth` @ `c7d3cad`, holding another, independent audit of the same
domain (26 findings, `AUTH-01`…`AUTH-26`). The push was rejected (`! [rejected] … (fetch first)`); nothing was
forced, and this audit is published as `audit/draft16-spec3-auth-claude` instead. Before publishing, the other
report's finding list was read and compared with this one. Its scripts were not executed and its report is not
merged here. Outcome:

| Parallel audit | This audit | Status |
| --- | --- | --- |
| AUTH-01, AUTH-02 | ORIG-08 | **Missed here, and wrongly marked VERIFIED.** Reproduced with a PoC of this audit's own; the VERIFIED bullet is corrected |
| AUTH-12 | SESS-11 | Missed here. Reproduced with a PoC of this audit's own |
| AUTH-26 | ADM-05 | Missed here. Reproduced with a PoC of this audit's own |
| AUTH-03 | NR-01 | Found independently by both |
| AUTH-04 | ORIG-03 | Found independently by both |
| AUTH-06 | STMT-08 | Found independently by both |
| AUTH-08 | SESS-02 | Found independently by both |
| AUTH-09 | SESS-03; `findings_sess.md` observations 3, 4 | Overlap (screening boundary; executor / peer binding is listed here as an open design point) |
| AUTH-10 | STMT-04 | Found independently by both |
| AUTH-11 | STMT-01 | Found independently by both |
| AUTH-14 | SESS-01 | Found independently by both |
| AUTH-15 | SESS-08 | Found independently by both |
| AUTH-16 | NR-04 | Found independently by both |
| AUTH-17 | WIRE-03, WIRE-04 | Found independently by both |
| AUTH-18 | QUOTA-03 | Found independently by both |
| AUTH-19 | STMT-02 | Found independently by both |
| AUTH-20 | SESS-05 | Found independently by both |
| AUTH-21 | NR-02 | Found independently by both |
| AUTH-13 | `findings_sess.md` observation 2 | Same behaviour observed; classified here as a design question (the `extend` is recipient-signed, and `SPEC-06 §5` asks only for an existing `"open"` session), not counted |
| AUTH-24 | WIRE-02, WIRE-06…10 | Same area (Step 9a / 9b determinism); item-level equivalence not checked |
| AUTH-22 | QUOTA-04, QUOTA-07 (partly) | Its remaining items — duplicate `delegate.pools[]` tuples, key-mode cached receipt returned before the journal health check, bearer `parent_row_caps` aggregation — were **not examined here** |
| AUTH-05 | — | **Not reproduced here.** The code fact holds by reading: `_verify_guardian_incoming_assent` (`tools/seallink_verifier.py:3367-3412`) checks binding, signer and `expires_at > issued_at` only — no freshness window, no `0x0b` check, no origin gate. Whether freshness is normative for guardian assents is unclear: `spec/SPEC-04-origin-and-guardianship.md:114`, `:118` state none, and `spec/SPEC-05-contracts-and-credentials.md:48` is written for contract assents |
| AUTH-07 | — | **Not reproduced here.** Consistent with the code by reading (`tools/seallink_verifier.py:2919-2942`: the removal-mark check and its carry-over both sit under `prev_active`) and contrary to `spec/SPEC-03-identity-and-custody.md:137`; latent while STMT-08 holds, since no entry point records manifest heads |
| AUTH-23 | — | **Not examined here** (`0x0c` cycling back to a superseded registration, `0x0f` output aliasing, slot-transition depth, origin gate on `executor_ref` providers — the last shares the root cause of NR-01 / ORIG-03) |
| AUTH-25 | — | **Not examined here** (optional `visibility` gives two `subject_scope_key`s for one profile section); the statement battery of this audit tested collisions, not this split |

Severity labels differ between the two reports because the scales differ: the parallel audit rates AUTH-01…03
BLOCKER, this report keeps BLOCKER for an outsider with no prior authority in the default configuration.
Judged by titles only, the parallel report has no counterpart for NR-03, QUOTA-01, QUOTA-02, ORIG-01, ORIG-02,
ADM-01…04, WIRE-01, STMT-03, STMT-05 and STMT-06.

**Artifacts** (all under `audit-artifacts/spec3-auth/`)

| File | Purpose |
| --- | --- |
| `REPORT.md` | This report |
| `findings_wire.md`, `findings_quota.md`, `findings_sess.md`, `findings_stmt.md`, `findings_orig.md` | Per-area detail: narrative, captured output, diff-style fix, VERIFIED lists, unconfirmed observations |
| `findings_quota_validated_fixes.diff` | Validated patch for QUOTA-01…06 (not applied) |
| `poc_*.py` (53 files) | One runnable PoC per finding; exit `0` iff the defect reproduces |
| `checks_nr_named_recipient_negative_battery.py`, `checks_stmt_negative_battery.py` | 51 + 123 attack rows that must be (and are) refused — evidence for the VERIFIED sections |
| `run_all.sh`, `repro/` | Runner and the captured stdout of every script (`repro/SUMMARY.txt` lists exit codes) |

**Limitations.**
- The reference verifier works on a declarative `ChainView`; nothing was run against a live Namecoin node, and
  node-adapter behaviour (`tools/nc_rpc_adapter.py`) was read, not executed, except where a PoC says otherwise.
- "VERIFIED — NO EXPLOIT FOUND" means the listed attacks were executed (or the code was read where stated) and
  refused; it is not a proof of absence. ORIG-08 is a concrete example: the single-recovery attacks were refused,
  the overlapping-recovery ones had not been tried.
- Credentials (`SPEC-05 §4–§6`), `0x14` logs and `PROFILE-artifact-v1` were out of scope and touched only where
  the audited paths call into them.
- Observations that could not be turned into a concrete PoC, or that are design questions rather than
  contradictions, are listed as UNCONFIRMED at the end of each `findings_*.md` and are not counted above. The
  ones most worth an owner decision: wards as role issuers (`findings_orig.md` U2); autonomous-party assent
  backdating and class-based party identity (`findings_stmt.md` 2, 4); `blossom://` and `HttpsUri` literals
  (`findings_wire.md` U2, U3); presenter-supplied notary policy and missing operator ceilings
  (`findings_quota.md` U1, U6); federation executor binding and trust policy (`findings_sess.md` 3, 4).
