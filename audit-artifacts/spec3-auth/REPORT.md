# SealLink `v1.0.0-draft.16` Adversarial Security Audit Report — Authorization, Grants & Delegation, Sessions, Quotas, Federation, Contracts, Statements/Sets, Origin & Guardianship (`0x0c`–`0x13`), Migration & Wire Pipeline

- **Protocol / Version:** SealLink `v1.0.0-draft.16`
- **Repository:** `https://github.com/relux-works/seallink-spec`
- **Base Ref / Commit:** `draft16-audit-unsigned` (`5a33f315939b85a7c750747fd039f48c3cbe2cb9`)
- **Audit Branch:** `audit/draft16-spec3-auth`
- **Runtime / Schema Enforcement:** Python `3.11` with `jsonschema 4.26.0` (Draft 2020-12 strict closed schema enforcement enabled on every PoC)
- **Artifacts Directory:** `audit-artifacts/spec3-auth/` (`REPORT.md`, `poc_01_*.py`–`poc_10_*.py`, `repro_output.txt`)

---

## Executive Summary

An adversarial end-to-end protocol-composition and verifier audit of the entire authorization, delegation, bearer-session, quota, federation, contract/termination/assent, statement/salted-set, origin/guardianship (`0x0c`–`0x13`), service-migration, and wire-pipeline (`Step 8 -> Step 9a -> Step 9b`) domain identified **26 confirmed, PoC-reproduced findings** (**3 BLOCKER**, **13 HIGH**, **8 MEDIUM**, **2 LOW**) and explicitly verified **9 security-critical surfaces** with no exploit found.

All 26 findings are backed by standalone runnable Python PoC scripts under `audit-artifacts/spec3-auth/poc_01_*.py` through `poc_09_*.py` (plus clean-control harness `poc_10_verified_clean_controls.py`) captured verbatim in `audit-artifacts/spec3-auth/repro_output.txt`.

### Quick Reproduction Command

```bash
for f in audit-artifacts/spec3-auth/poc_*.py; do
  echo "=== $f ===" && python3.11 "$f"
done
```

### Summary Findings Table

| ID | Severity | Area | Title | PoC Script |
| --- | --- | --- | --- | --- |
| **AUTH-01** | **BLOCKER** | Origin (`0x0c`) | Recovery automaton blind-spot silently drops confirmed `active_recovery_seal` spends (both burns and matured `0x0c` recoveries) during a pending `0x0c` window | `poc_01_origin_recovery_automaton_blindspot.py` (`1A`) |
| **AUTH-02** | **BLOCKER** | Origin (`0x0c`) | Unknown-preimage `0x0c` with `>= 2` `both_of_2` outputs erases `active_recovery_seal`, allowing an attacker holding stolen `B_1` to suppress subsequent valid recoveries `rtx2 -> B_2` | `poc_01_origin_recovery_automaton_blindspot.py` (`1B`) |
| **AUTH-03** | **BLOCKER** | Named Recipients (`sets.auth`) | `_verify_named_recipient_auth` skips the universal origin gate — `SUBJECT_ENDED` (dead), non-emancipated `ward`, and `0x0c`-recovered compromised recipients still invoke grants and open bearer sessions | `poc_02_named_recipient_and_guardian_origin_bypass.py` (`2A`) |
| **AUTH-04** | **HIGH** | Guardianship (`verify_ward_approvals`) | `verify_ward_approvals` skips the universal origin gate — dead (`SUBJECT_ENDED`), ward, and `0x0c`-superseded guardians still sign valid `guardian_approvals[]` | `poc_02_named_recipient_and_guardian_origin_bypass.py` (`2B`) |
| **AUTH-05** | **HIGH** | Guardianship (`0x0d` appointment) | `_verify_guardian_incoming_assent` omits `0x0b` compromise cutoff, assent freshness/72h expiry, and origin/`SUBJECT_ENDED`/`ward` checks | `poc_02_named_recipient_and_guardian_origin_bypass.py` (`2C`) |
| **AUTH-06** | **HIGH** | Manifests (`SL-IDEN-008`) | `MANIFEST_ROLLBACK` enforcement is dead across all 14 domain entrypoints (`record_head=False` everywhere), allowing stale manifest/key replay | `poc_03_manifest_rollback_dead_and_reorg_wipe.py` (`3A`) |
| **AUTH-07** | **HIGH** | Manifests (`SL-IDEN-008`) | Chain reorg in `resolve_manifest(..., record_head=True)` wipes permanent `removed_sets` marks, violating `SPEC-03 §3.2` | `poc_03_manifest_rollback_dead_and_reorg_wipe.py` (`3B`) |
| **AUTH-08** | **HIGH** | Federation (`SPEC-07 §3`) | `verify_federation_disclosure` bypasses contract assents, `machine_clause_indices`, `config_sha256`, window nesting, and party binding (and collapses refusal codes) | `poc_04_federation_contract_and_screening_bypass.py` (`4A`) |
| **AUTH-09** | **HIGH** | Federation (`SPEC-07 §3`) | `verify_federation_disclosure(phase="screening")` lets any `trusted_peer` reuse unrelated `mode="key"`/`"group"` grants and ignores `policy.local_executor_name` | `poc_04_federation_contract_and_screening_bypass.py` (`4B`) |
| **AUTH-10** | **HIGH** | Contracts (`verify_termination`) | `verify_termination` omits seal-spend binding (`stx` never needs to spend `contract.seal`), `termination_branch` vs `script_policy` validation, autonomous `name_pin`/`0x0b`/`SUBJECT_ENDED` checks, and `contract_obj` chain-pin check | `poc_05_termination_and_ward_assent_backdating.py` (`5A`) |
| **AUTH-11** | **HIGH** | Contracts (`verify_assent`) | Historical ward assent anti-backdating bypassed via attacker-controlled 1-of-1 `assent_output` without N-of-N P2WSH or `0x07` verification | `poc_05_termination_and_ward_assent_backdating.py` (`5B`) |
| **AUTH-12** | **HIGH** | Bearer Sessions | `verify_session_open` and `verify_bearer_session` ignore `rebracket_tip["now"]` (`decision_now`), allowing session open/extend/use past `not_after_unix` and `session.exp` | `poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py` (`6A`) |
| **AUTH-13** | **HIGH** | Bearer Sessions | `verify_session_open(op="extend")` never checks `now < existing["exp"]`, allowing resurrection of already-expired bearer sessions | `poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py` (`6B`) |
| **AUTH-14** | **HIGH** | Bearer Sessions | `verify_bearer_session` skips mailbox provider revocation (`_check_target_authority`) whenever `presented_manifests is None` (the default) | `poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py` (`6C`) |
| **AUTH-15** | **HIGH** | Bearer Sessions | `verify_bearer_session` checks `isinstance(contract_env, dict)`, completely skipping `machine_clause_indices` and `config_sha256` when `contract_env` is wire `bytes` | `poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py` (`6D`) |
| **AUTH-16** | **HIGH** | Delegation / Seals / Wire | Row `stop_outpoint` ignores `max(root_gp.min_depth, operator_min_depth)` in both invocation and bearer-session paths (`SPEC-02 §6.1` violation) | `poc_07_stop_coin_depth_and_quota_delegation_bugs.py` (`7A`) |
| **AUTH-17** | **HIGH** | Wire Pipeline (`LocatorUri` SSRF) | `_validate_locator_uri_step9b` admits `https://` and `blossom://` loopback/link-local/IMDS/RFC1918/localhost/invalid-port literals AND `magnet:` BEP-9 indexed/semicolon/encoded tracker SSRF params (`tr.0=`, `ws.0=`, `;tr=`, `%74r=`) | `poc_08_locator_uri_ssrf_and_wire_pipeline_determinism.py` (`8A`) |
| **AUTH-18** | **MEDIUM** | Quotas (`SPEC-06`) | `compute_quota_debit` omits `quota["unit"] == "starts"` (`registry/constraints.json:75`), granting unlimited free `agent/session` `checkpoint`/`halt` invocations against all non-`starts` `seallink/count` quotas | `poc_07_stop_coin_depth_and_quota_delegation_bugs.py` (`7B`) |
| **AUTH-19** | **MEDIUM** | Migration / Statements | Spec↔Code signing-key contradiction on `migration-accept` (`SPEC-03:103` `link.grant` vs `verify_migration` `receipt_key`) and `migration-fence` (`SPEC-03:104` `receipt_key` vs standalone `verify_statement` `link.grant`) | `poc_09_migration_secret_bypass_and_statement_signer_mismatch.py` (`9A`) |
| **AUTH-20** | **MEDIUM** | Migration (`SPEC-07 §2.1`) | `_is_forbidden_export_item` root-prefix & dotfile-stem bypass lets `./.seallink/secret.json`, `backup/.seallink/secret.json`, `export/secrets/dkim.json`, `export/keys/tls-private.json`, and `config/.env.local` pass `verify_migration` | `poc_09_migration_secret_bypass_and_statement_signer_mismatch.py` (`9B`) |
| **AUTH-21** | **MEDIUM** | Named Recipients / FIDO2 | `_verify_named_recipient_auth` never binds FIDO2 `rp_id` to executor/service (unlike `verify_auth_challenge`), accepting arbitrary unrelated `rp_id` assertions | `poc_09_migration_secret_bypass_and_statement_signer_mismatch.py` (`9C`) |
| **AUTH-22** | **MEDIUM** | Delegation / Invocation Pipeline | Multiple pipeline/delegation flaws: (a) duplicate tuples in `delegate.pools[]` silent last-wins overwrite, (b) `admit_and_reserve` Step 3c before Step 5 `_check_journal` (fenced journal serves cached `ADMIT`) and Step 11a after Step 10 (crashed named-recipient returns `REFUSE` instead of `UNCERTAIN`), (c) `_validate_session_backing_grant` `parent_row_caps` over-aggregation across unrelated template actions | `poc_06` (`6E`), `poc_07` (`7C`, `7D`) |
| **AUTH-23** | **MEDIUM** | Origin / Guardianship | Origin/guardian edge-case gaps: (a) `0x0c` lacks `seen_binding_regs` check (cycles back to superseded `B_1`), (b) `0x0f` roster lacks pairwise distinctness of `new_vacant_vout` / `next_roster_vout`, (c) `trace_slot` `active->vacant`/`pending->vacant` skips `operator_min_depth`, (d) `executor_ref` provider & `verify_migration` `src`/`dest` skip `enforce_origin_if_bound=True` | `poc_01` (`1C`), `poc_02` (`2D`), `poc_07` (`7E`, `7F`) |
| **AUTH-24** | **MEDIUM** | Wire Pipeline (`Step 9a` / `Step 9b`) | (a) Step 9b determinism violation: `QuorumMap` `WIRE_INTEGER` runs after `WIRE_KEY` / `WIRE_SIGNATURE` / `CHAIN_SCRIPT_UNSUPPORTED` on `origin/1` and `guardian-roster/1`; (b) Step 9a `_uses_webauthn_fido2` false-positive `ACTION_UNSUPPORTED` on valid non-FIDO2 `card.avatars` and `grant.where` maps containing key `"client_data_hex"` | `poc_08_locator_uri_ssrf_and_wire_pipeline_determinism.py` (`8B`, `8C`) |
| **AUTH-25** | **LOW** | Statements (`SPEC-03 §3.1`) | `profile-section` omitted `visibility` vs explicit `visibility="public"` produces different `subject_scope_key` hashes (sequence rollback split-brain) | `poc_09_migration_secret_bypass_and_statement_signer_mismatch.py` (`9D`) |
| **AUTH-26** | **LOW** | Profiles vs Registry | `PROFILE-mail-v1.md:75–76` and `PROFILE-agent-v1.md:66,74` omit `hash_eq` on 4 fields permitted in `registry/actions.json` | `poc_09_migration_secret_bypass_and_statement_signer_mismatch.py` (`9E`) |

---

## Detailed Findings

---

### [AUTH-01] BLOCKER — Origin `0x0c` Recovery Automaton Blind-Spot Drops Confirmed `active_recovery_seal` Spends During Pending Window

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:4307, 4375, 4614–4623, 4676, 4732, 4781, 4812, 4919–4926` (`verify_origin_and_status`)
  - `spec/SPEC-04-origin-and-guardianship.md` §5 (Name Recovery Automaton)
- **Root Cause & Impact:**
  When `rtx1` (`0x0c`) opens `pending_rec` at height `H_1`, `_try_open_0x0c` immediately updates `active_recovery_seal = rtx1:next_recovery_vout` (`4307`/`4375`). However, the main event loop skips calling `_inspect_active_rec_seal()` whenever `pending_rec is not None` (`4614`). If `rtx1:next_recovery_vout` is spent at height `H_2` while `pending_rec` is still open (`H_1 < H_2 < deadline`), and `pending_rec` subsequently resolves at height `H_3 > H_2` (via `0x10` cancellation or maturity at `deadline`), `cur_h` advances to `H_3 + 1 > H_2`. On the next iteration, `_inspect_active_rec_seal()` returns `rec_spend_h = H_2`, which `_add_cand(rec_spend_h)` (`4621–4623`) **silently drops because `H_2 < cur_h`**. The automaton terminates cleanly (`err = None`) reporting the **already-spent** `rtx1:next_recovery_vout` as an unspent `active_recovery_seal`, completely ignoring:
  1. A valid, matured second `0x0c` recovery `rtx2 -> B_2` (leaving the stolen pre-recovery binding `B_1` admitted as active!), and
  2. A confirmed burn spend of `active_recovery_seal` (falsely reporting `recovery_burned = False`).
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_01_origin_recovery_automaton_blindspot.py`):**
  ```text
  [CONFIRMED 1A-i BLOCKER] Confirmed 0x0c recovery rtx2 -> id/cand-two (H=749210) silently dropped while rtx1 pending:
    Returned binding       = id/child-leo (expected id/cand-two or burn)
    active_recovery_seal   = {'txid': '99371a12...', 'vout': 0, ...} (ALREADY SPENT by rtx2=1e7eef81...)
  [CONFIRMED 1A-ii BLOCKER] Confirmed recovery seal BURN at H=749210 silently dropped -> recovery_burned=False!
  ```
- **Minimal Surgical Fix:**
  Inspect `active_recovery_seal` unconditionally (even when `pending_rec is not None`) so any spend of `active_recovery_seal` while a `0x0c` transition is pending is processed at its exact height `H_2` (per `SPEC-04 §5`, a spend of the successor seal while a prior `0x0c` is still pending either invalidates/burns recovery or queues at `H_2`, NEVER silently dropped). Additionally, never drop `rec_spend_h < cur_h`: assert/process at `H_2` or treat out-of-order spend of an active recovery seal during a pending window as `recovery_burned = True` / `ORIGIN_STATUS_INCOMPLETE` deterministically:
  ```python
  # tools/seallink_verifier.py:4614-4623
  if active_recovery_seal is not None and not recovery_burned:
      rec_spend_h, rec_stxid, rec_stx, rec_err = _inspect_active_rec_seal()
      if rec_err is not None:
          return None, rec_err
      if rec_spend_h is not None:
          if pending_rec is not None and rec_spend_h < pending_rec["deadline"]:
              # Spending successor recovery seal before prior pending_rec resolves is illegal/burn (or queue at rec_spend_h)
              _add_cand(rec_spend_h)
          elif rec_spend_h < cur_h:
              # Must never drop a confirmed spend of active_recovery_seal!
              recovery_burned = True
              active_recovery_seal = None
          else:
              _add_cand(rec_spend_h)
  ```

---

### [AUTH-02] BLOCKER — Unknown-Preimage `0x0c` With `>= 2` Matching Outputs Erases `active_recovery_seal`, Enabling Recovery Suppression

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:4296–4316` (`_try_open_0x0c`)
  - `spec/SPEC-04-origin-and-guardianship.md:202, 212`
- **Root Cause & Impact:**
  When a `0x0c` recovery transaction `rtx1` lacks its off-chain `seallink-name-binding/1` preimage (`cand is None`), lines `4299–4307` count outputs in `rtx1` matching `exp_rec_spk`:
  ```python
  next_unk_seal = matching_outs[0] if len(matching_outs) == 1 else None
  ...
  active_recovery_seal = next_unk_seal
  ```
  If `rtx1` has **2 or more** outputs paying to `exp_rec_spk` (e.g., `next_recovery_vout = 0` plus a change output `vout = 1` returning to the same `both_of_2` script), `len(matching_outs) == 2` sets `active_recovery_seal = None` **without** setting `recovery_burned = True` or returning `ORIGIN_STATUS_INCOMPLETE`. If `rtx1` was cancelled via `0x10` and a later real recovery `rtx2` spent `rtx1:0` and matured to `B_2`, an attacker holding stolen `B_1` simply **omits `cand_1` (and `B_2`) from `origin_bundle["recovery_bindings"]`**. After `0x10` cancels `pending_rec`, the automaton exits cleanly because `active_recovery_seal is None` — admitting stolen `B_1` as active and completely suppressing `rtx2 -> B_2`!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_01_origin_recovery_automaton_blindspot.py`):**
  ```text
  [CONFIRMED 1B BLOCKER] Omitting cancelled 0x0c preimage with 2 matching outputs erases active_recovery_seal:
    Honest verifier resolves active binding  = id/recovered-leo
    Attacker-pruned bundle resolves binding  = id/child-leo (err=None, active_recovery_seal=None)
  ```
- **Minimal Surgical Fix:**
  When `cand is None` and `len(matching_outs) >= 2`, the successor `next_recovery_vout` cannot be uniquely identified without the preimage, so the verifier **MUST fail closed with `ORIGIN_STATUS_INCOMPLETE`** (never silently set `active_recovery_seal = None` and admit `B_1`):
  ```python
  # tools/seallink_verifier.py:4302-4307
  if len(matching_outs) > 1:
      return "ORIGIN_STATUS_INCOMPLETE"
  next_unk_seal = matching_outs[0] if len(matching_outs) == 1 else None
  if next_unk_seal is None:
      recovery_burned = True
  ```

---

### [AUTH-03] BLOCKER — `_verify_named_recipient_auth` Skips Universal Origin Gate (Dead, Ward, and `0x0c`-Recovered Named Recipients Admit)

- **Severity:** `BLOCKER`
- **Citations:**
  - `tools/seallink_verifier.py:8821–8826` (`_verify_named_recipient_auth`)
  - Contrast: `verify_auth_challenge:3044–3054`, `verify_owner_command:3302`, `verify_statement:8570`, `verify_set_entry:2812`
  - `spec/SPEC-04-origin-and-guardianship.md` (`SL-ORIG-003`, `SUBJECT_ENDED`, `WARD_AUTONOMOUS_FORBIDDEN`), `spec/SPEC-06-grants-and-delegation.md:24, 159`
- **Root Cause & Impact:**
  `_verify_named_recipient_auth` ONLY calls `_verify_rebound_pin` inside `if r_nrec.get("_voluntary_rebinds"):`, and omits `enforce_origin_if_bound=True, forbid_ward=True`. Consequently, in **both** `admit_and_reserve` (`verify_invocation`) and `verify_session_open`:
  1. A **dead/ended subject** with confirmed `seallink-end/1` (`SUBJECT_ENDED`) still authenticates as a named recipient and executes grants / opens bearer sessions;
  2. An attacker holding a **`0x0c`-superseded compromised registration `B_1`** still authenticates even when the victim's recovery `origin_bundle` (already migrated to `B_2`) is supplied;
  3. A **non-emancipated ward** (`WARD_AUTONOMOUS_FORBIDDEN`) still authenticates autonomously via `sets.auth` as a named recipient.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_02_named_recipient_and_guardian_origin_bypass.py`):**
  ```text
  [CONFIRMED 2A-i BLOCKER/HIGH] SUBJECT_ENDED named recipient (id/bob-dead) ADMITTED in both admit_and_reserve AND verify_session_open!
  [CONFIRMED 2A-ii BLOCKER/HIGH] 0x0c-superseded compromised recipient (id/bob-stolen) ADMITTED after recovery migrated origin to id/recovered-bobrec!
  [CONFIRMED 2A-iii HIGH] Non-emancipated ward (id/child-leo) ADMITTED autonomously as named recipient (missing forbid_ward=True)!
  ```
- **Minimal Surgical Fix:**
  Unconditionally enforce `_verify_rebound_pin(..., enforce_origin_if_bound=True, forbid_ward=True)` in `_verify_named_recipient_auth`:
  ```python
  # tools/seallink_verifier.py:8821-8826
  rb_err_r = self._verify_rebound_pin(
      r_nrec,
      rcpt_spec,
      r_ob,
      chain,
      journal,
      origin_bundles_by_oid=r_obs,
      enforce_origin_if_bound=True,
      forbid_ward=True,
  )
  if rb_err_r:
      return False, rb_err_r
  ```

---

### [AUTH-04] HIGH — `verify_ward_approvals` Skips Universal Origin Gate (Dead, Ward, and `0x0c`-Recovered Guardians Approve Ward Actions)

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:5585–5596` (`verify_ward_approvals`)
  - `spec/SPEC-04-origin-and-guardianship.md:84` (wards forbidden from acting as guardians; `SUBJECT_ENDED` & `0x0c` enforcement)
- **Root Cause & Impact:**
  Line `5585` gates `_verify_rebound_pin` on `if gnrec.get("_voluntary_rebinds"):` and omits `enforce_origin_if_bound=True, forbid_ward=True`. A dead guardian (`SUBJECT_ENDED`), a non-emancipated ward acting as guardian, or an attacker holding a `0x0c`-superseded guardian registration `B_1` can still sign valid `guardian_approvals[]` authorizing ward grants, statements, assents, and terminations.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_02_named_recipient_and_guardian_origin_bypass.py`):**
  ```text
  [CONFIRMED 2B HIGH] SUBJECT_ENDED guardian (id/parent-a) ADMITTED in verify_ward_approvals!
    verified_guardians = ['id/parent-a'] (despite guardian origin status == SUBJECT_ENDED)
  ```
- **Minimal Surgical Fix:**
  Call `_verify_rebound_pin(..., enforce_origin_if_bound=True, forbid_ward=True)` unconditionally on every guardian in `verify_ward_approvals` (mapping origin/ward/end errors to `GUARDIAN_INACTIVE` or propagating `SUBJECT_ENDED` per `SL-ORIG-006`).

---

### [AUTH-05] HIGH — `_verify_guardian_incoming_assent` Omits `0x0b` Compromise Check, Assent Freshness/72h Expiry, and Origin Gate

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:3367–3412` (`_verify_guardian_incoming_assent`)
  - `spec/SPEC-04-origin-and-guardianship.md` §3–§4, `spec/SPEC-05-contracts-and-credentials.md:48, 99`
- **Root Cause & Impact:**
  When verifying a `seallink-assent/1` (`target_type == "seallink-guardian/1"`) for a `0x12` or `0x0d` guardian appointment, `_verify_guardian_incoming_assent` never checks:
  1. Confirmed `0x0b` `CredentialBreak` on the incoming guardian's `link.grant` (`_is_policy_compromised_at`);
  2. Assent freshness and `<= 72h` window (`issued_at <= t < expires_at` and `expires_at - issued_at <= 259200`);
  3. Universal origin gate (`SUBJECT_ENDED`, `ward`, `0x0c`-superseded binding).
  Thus an attacker with a compromised/revoked guardian key, a decade-old expired assent, or a dead subject can transition a ward's guardian slot into `pending_delay` (and `active` after `0x0e`).
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_02_named_recipient_and_guardian_origin_bypass.py`):**
  ```text
  [CONFIRMED 2C HIGH] _verify_guardian_incoming_assent ADMITTED 0x0d guardian appointment despite:
    1) 0x0b CredentialBreak on incoming guardian link.grant (h_c=749010 <= h_0x0d=749100)
    2) Assent expired in 2017 with 100-day span (> 72h limit)
    3) Incoming guardian confirmed SUBJECT_ENDED!
    Slot 2 transitioned to: pending_delay
  ```
- **Minimal Surgical Fix:**
  Inside `_verify_guardian_incoming_assent`: (1) enforce `ap["expires_at"] - ap["issued_at"] <= 259200` and `ap["issued_at"] <= ref_t < ap["expires_at"]` (using `tx["block_time"]` at `at_height`, failing closed if missing); (2) call `_is_policy_compromised_at(gnrec, gpin, "grant", gpol, at_height or chain.tip_height, chain)` and return `False` if compromised; (3) call `_verify_rebound_pin(..., enforce_origin_if_bound=True, forbid_ward=True)`.

---

### [AUTH-06] HIGH — Dead `SL-IDEN-008` `MANIFEST_ROLLBACK` Enforcement Across All 14 Domain Entrypoints

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:2879` (`resolve_manifest(..., record_head: bool = False)`)
  - All 14 domain callers omitting `record_head=True`: lines `2827` (default `False`), `3057`, `3207`, `3317`, `8593`, `8762`, `8830`, `9789`, `9956`, `9984`, `10935`, `10961`, `11206`, `11369`, `11398`, `11613`
  - `spec/SPEC-03-identity-and-custody.md` §3.2 (`SL-IDEN-008`)
- **Root Cause & Impact:**
  `resolve_manifest` defaults to `record_head=False`, and **zero** domain entrypoints (`verify_auth_challenge`, `admit_and_reserve`, `verify_session_open`, `verify_bearer_session`, `verify_owner_command`, `verify_statement`, `verify_migration`, `verify_federation_disclosure`, etc.) pass `record_head=True`. Because `journal.manifest_heads` is never written during protocol operations, `SL-IDEN-008` `MANIFEST_ROLLBACK` is unreachable dead code: a verifier that authenticated `manifest.seq = 2` (rotating away retired key `k1`) will subsequently **ADMIT** a replayed/reorged `manifest.seq = 1` still containing `k1` on the very same `FencedJournal`!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_03_manifest_rollback_dead_and_reorg_wipe.py`):**
  ```text
  [CONFIRMED 3A HIGH] SL-IDEN-008 MANIFEST_ROLLBACK is dead across domain entrypoints:
    After seq=2 verify_auth_challenge: len(journal.manifest_heads) = 0
    Subsequent rollback to seq=1 (retired k1): verdict = ADMIT (expected REFUSE MANIFEST_ROLLBACK)
  ```
- **Minimal Surgical Fix:**
  Default `record_head=True` whenever `journal is not None` (or pass `record_head=(journal is not None)` from all stateful domain entrypoints once manifest validation succeeds and chain observation is consistent).

---

### [AUTH-07] HIGH — Chain Reorg Wipes Permanent `removed_sets` Marks in `resolve_manifest`

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:2919–2956` (`resolve_manifest`)
  - `spec/SPEC-03-identity-and-custody.md:137` (`SL-IDEN-008`: on reorg, *"retaining all recorded removal marks and seal closures"*)
- **Root Cause & Impact:**
  Even when `resolve_manifest(..., record_head=True)` IS called, when a chain reorg drops the previously recorded anchoring transaction (`prev_active == False`), line `2932` sets `prev_h = None` and line `2936` resets `new_removed = {}` (while the `removed_sets` check at lines `2928–2930` is nested inside `if prev_active:`). A set that was permanently removed at `seq = 2` (`removed_sets = {"auth": 1}`) can be silently resurrected at `seq = 3` with `sets.auth.seq = 1` after a reorg, directly violating `SPEC-03 §3.2`.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_03_manifest_rollback_dead_and_reorg_wipe.py`):**
  ```text
  [CONFIRMED 3B HIGH] Chain reorg wipes permanent removed_sets marks in resolve_manifest (lines 2928-2936):
    Before reorg: removed_sets = {'auth': 1}
    After reorg with resurrected sets.auth (seq=1 <= 1): err = None, new removed_sets = {}
  ```
- **Minimal Surgical Fix:**
  Hoist `prev_removed = prev_h.get("removed_sets", {})` OUTSIDE `if prev_active:`, ALWAYS enforce `int(sv_new["seq"]) <= int(prev_removed[sk]) -> MANIFEST_ROLLBACK` regardless of `prev_active`, and initialize `new_removed = dict(prev_removed)` even when `prev_active` is `False`.

---

### [AUTH-08] HIGH — `verify_federation_disclosure` Bypasses Contract Assents, `machine_clause_indices`, `config_sha256`, Window Nesting, & Party Binding

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:11489–11494` (`verify_federation_disclosure`)
  - `spec/SPEC-07-services-and-portability.md:53` (`SL-SERV-004`)
- **Root Cause & Impact:**
  `SPEC-07 §3` line `53` mandates *"full `contract_id` / `framework_id` verification whenever the grant carries `contract_id` (matching `SPEC-06 §4` Step 8: live contract/framework seal, contract window & `not_after_unix`, disclosed `machine_clause_indices` -> `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`)"*. Instead, `verify_federation_disclosure` calls only `_validate_session_contract_env` (which assumes prior `verify_session_open`, whereas federation has NO prior admission step!), thereby:
  1. Admitting **completely unassented contracts** (zero `seallink-assent/1` signatures);
  2. Ignoring `machine_clause_indices` / `disclosed_clauses` and `config_sha256`;
  3. Ignoring grant-vs-contract and contract-vs-framework window nesting;
  4. Ignoring `contract.parties[]` identity matching (neither issuer nor recipient need be a party to the contract!);
  5. Collapsing all contract refusal codes to `FEDERATION_POLICY_DENIED`.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_04_federation_contract_and_screening_bypass.py`):**
  ```text
  [CONFIRMED 4A-i HIGH] verify_federation_disclosure ADMITTED contract-bound grant despite:
    1) ZERO seallink-assent/1 signatures from any party
    2) Undisclosed machine_clause_indices=[0] restricting capabilities & config_sha256
    3) Grant window [749000, 760000) wider than contract window [750000, 750200)
    4) Neither issuer nor recipient is a party in contract.parties[]!
  [CONFIRMED 4A-ii MEDIUM] Missing contract returns FEDERATION_POLICY_DENIED instead of SPEC-07:53 CONTRACT_NOT_PRESENTED!
  ```
- **Minimal Surgical Fix:**
  Replace lines `11489–11494` with the shared `SPEC-06 §4` Step 8 contract/framework verification helper (including `verify_contract_assents`, `machine_clause_indices` disclosure & narrowing, `config_sha256`, window nesting, distinct party binding, and exact `CONTRACT_*` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` refusal codes).

---

### [AUTH-09] HIGH — `verify_federation_disclosure(phase="screening")` Allows Any Trusted Peer to Reuse Unrelated Key/Group Grants & Ignores `local_executor_name`

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:11485–11488, 11587–11590`
  - `spec/SPEC-07-services-and-portability.md:57`
- **Root Cause & Impact:**
  1. Line `11587` checks `rcpt_ok = gp["recipient"].get("mode") != "name" or peer_id == gp["recipient"].get("name")`. When `recipient.mode` is `"key"` or `"group"`, `rcpt_ok` is unconditionally `True`, letting any `trusted_peer` pass screening using a grant issued to an unrelated third-party key/group with zero proof of possession.
  2. When a caller configures `policy["local_executor_name"]` (without the full `policy["local_executor"]` dict), `phase == "screening"` never compares `gp["executor"]["name"]` against `policy["local_executor_name"]`, admitting grants bound to a different concrete executor!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_04_federation_contract_and_screening_bypass.py`):**
  ```text
  [CONFIRMED 4B HIGH] phase='screening' ADMITTED:
    1) Grant with recipient.mode='key' issued to unrelated third-party key presented by peer_id='id/peer-trusted'
    2) Grant executor='id/other-mail-host' despite policy.local_executor_name='id/my-local-host'!
  ```
- **Minimal Surgical Fix:**
  1. Enforce `if isinstance(policy.get("local_executor_name"), str) and gp["executor"]["name"] != policy["local_executor_name"]: return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")` for **both** phases.
  2. In `phase == "screening"`, either require `gp["recipient"]["mode"] == "name" and peer_id == gp["recipient"]["name"]` OR require a matching `policy["trusted_peer_keys"][peer_id]` binding for `mode == "key"`/`"group"`.

---

### [AUTH-10] HIGH — `verify_termination` Omits Seal-Spend Verification, `termination_branch` vs `script_policy` Validation, Autonomous Party `0x0b`/`SUBJECT_ENDED` Checks, & Contract Chain Pin

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:8293–8374` (`verify_termination`)
  - `spec/SPEC-05-contracts-and-credentials.md:57–66` (`SL-CONT-005`)
- **Root Cause & Impact:**
  1. **Unbound `spend_txid` (`8342–8345, 8370–8373`):** Only checks that `stx` has an `OP_RETURN 0x08` matching `signing_digest(tp)` — NEVER checks that `stx` actually spends `contract.seal`, NEVER checks `stx` satisfies Witness Profile W, and NEVER checks `contract.seal` exists! Any unrelated transaction carrying `0x08` admits while `contract.seal` stays unspent.
  2. **Unchecked `termination_branch` (`8350–8365`):** Never validates `tp["termination_branch"]` against the script-derived termination type of `contract.seal.script_policy` (`SPEC-05:57–62`). On a `both_of_2` contract, a single party signs `termination_branch="either_party"` or `"both_together"` or `"issuer_only"` and gets `ADMIT`.
  3. **Unchecked autonomous party `name_pin` (`8358–8360`):** Never resolves autonomous party `name_pin` on chain — a party whose `link.grant` has a confirmed `0x0b` `CredentialBreak` (`CRED_ISSUER_CLOSED`) or `SUBJECT_ENDED` still produces an `ADMIT` termination statement.
  4. **Missing contract chain pin (`8312`) & ward binding equality (`8327`):** Never verifies `c_res["network"] == self.pinned_network and c_res["genesis"] == self.pinned_genesis` (same omission in `verify_assent:5703`), and in the ward path never verifies `_name_pin_equal(wstate["effective_binding"], ward_pt["name_pin"])`.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_05_termination_and_ward_assent_backdating.py`):**
  ```text
  [CONFIRMED 5A HIGH] verify_termination ADMITTED forged termination despite:
    1) spend_txid NEVER spends contract.seal (seal remains UNSPENT on chain) and lacks Witness W
    2) termination_branch='either_party' contradicts contract.seal.script_policy='both_of_2'
    3) Signer key p1_gr has confirmed 0x0b CredentialBreak (CRED_ISSUER_CLOSED) on id/party-one!
  ```
- **Minimal Surgical Fix:**
  In `verify_termination`: (1) enforce `c_res["network"] == self.pinned_network and c_res["genesis"] == self.pinned_genesis`; (2) derive the allowed `termination_branch` strictly from `c_res["seal"]["script_policy"]` (`key`/`multisig` -> `issuer_only`, `either_of_2` -> `either_party`, `both_of_2` -> `both_together`, `arbiter_or_both` -> `arbiter` or `both_together`); (3) when `spend_txid` is supplied, require `"seal" in c_res`, `self._tx_spends_outpoint(stx, c_res["seal"])`, and `self._tx_satisfies_witness_w(stx)`; (4) for autonomous parties with `name_pin`, resolve `name_pin` and enforce `0x0b` (`CRED_ISSUER_CLOSED`), `NAME_ROLE_CHANGED`, and `_verify_rebound_pin(..., enforce_origin_if_bound=True, forbid_ward=True)`; (5) for `both_together`, require signatures covering both parties (or combined threshold).

---

### [AUTH-11] HIGH — Historical Ward Assent Backdating via Attacker-Controlled 1-of-1 `assent_output`

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:5753–5767` (`verify_assent`)
  - `spec/SPEC-05-contracts-and-credentials.md:52` (`SL-CONT-004` clause 3)
  - `schemas/contract.schema.json:114–117`
- **Root Cause & Impact:**
  `SPEC-05 §2.2` line `52` requires that historical ward assent binding via `assent_output` spends *"the contract's `N-of-N` `P2WSH` `assent_output` inside the confirmed `0x07` `contract_anchor_txid` transaction"*. Yet `verify_assent:5755–5767` checks ONLY that `ao_out` matches `ao["script_policy"]` and is spent by `catx` at `anchor_height`:
  - It NEVER checks that `catx` actually carries `OP_RETURN 0x07` committing `contract_id`;
  - It NEVER checks that `ao["script_policy"]` is an `N-of-N` `multisig` (`kind == "multisig"`, `m == len(pks) == N`) including keys from the ward's active guardians / `owner_policy`;
  - It NEVER checks Witness Profile W on `catx`.
  An adversarial counterparty can create a 1-of-1 P2WPKH `assent_output` controlled solely by themselves, spend it in any ordinary tx at `H_old` (while the ward was a minor), and **years later after emancipation / guardian resignation**, draft a brand-new contract referencing that old output and have colluding former guardians backdate a forged ward `seallink-assent/1` (`issued_at <= t_old < expires_at`) — which `verify_assent` **ADMITS**!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_05_termination_and_ward_assent_backdating.py`):**
  ```text
  [CONFIRMED 5B HIGH] Post-emancipation backdated ward seallink-assent/1 ADMITTED via attacker's 1-of-1 assent_output:
    1) assent_output.script_policy is 1-of-1 P2WPKH controlled solely by attacker (not N-of-N P2WSH)
    2) contract_anchor_txid carries NO 0x07 commitment to contract_id
    3) Former guardians backdated ward assent to H=749050 after ward already reached majority!
  ```
- **Minimal Surgical Fix:**
  In `verify_assent:5755–5767`: require (1) `self._decode_opreturn_tx(catx, expected_action="0x07", expected_commitment=sl.object_id(contract_obj)) is not None` and `self._tx_satisfies_witness_w(catx)`; (2) `ao["script_policy"]["kind"] == "multisig"` with `m == len(pks) >= len(contract_obj["parties"])` and at least one key bound to the ward's `owner_policy` or active guardian seals at `anchor_height` (or require explicit `0x01`/`0x02` `assent_anchor_txid` when `assent_output` does not cryptographically include the ward's key).

---

### [AUTH-12] HIGH — `verify_session_open` & `verify_bearer_session` Ignore `rebracket_tip["now"]` (`decision_now`)

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:10285–10290, 10334` (`verify_session_open`), `10514, 10617, 10660` (`_validate_session_backing_grant`), `10900, 11052, 11072` (`verify_bearer_session`)
  - Contrast: `admit_and_reserve:9097–9103` (correctly uses `decision_now`)
  - `spec/SPEC-06-grants-and-delegation.md:164, 173–179`
- **Root Cause & Impact:**
  Whereas `admit_and_reserve` enforces `decision_now = int(rb_tip["now"])` across `not_after_unix` (grant/parent/contract/framework) and quota watermarks, neither `verify_session_open` nor `verify_bearer_session` checks `rebracket_tip["now"]`. When the closing observation bracket crosses `grant.not_after_unix`, `contract.not_after_unix`, `framework.not_after_unix`, or `session.exp`, both `verify_session_open` and `verify_bearer_session` still **ADMIT** (and compute `seconds:*` buckets/watermarks using stale `chain.now`)!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py`):**
  ```text
  [CONFIRMED 6A HIGH] rebracket_tip['now'] completely ignored in BOTH verify_session_open AND verify_bearer_session:
    grant.not_after_unix = 1795220040, session.exp = 1795220040, rebracket_tip.now = 1795220070
    verify_session_open = ADMIT, verify_bearer_session = ADMIT (admit_and_reserve refuses GRANT_WINDOW_CLOSED)
  ```
- **Minimal Surgical Fix:**
  Compute `decision_now = int(rb_tip["now"]) if isinstance(rb_tip, dict) and "now" in rb_tip else chain.now` after `check_rebracket` in both `verify_session_open` and `verify_bearer_session` (and pass `decision_now` into `_validate_session_backing_grant` and `_validate_session_contract_env`), enforcing `decision_now < exp`, `decision_now < not_after_unix`, and `decision_now >= quota_watermarks[qkey]`.

---

### [AUTH-13] HIGH — `verify_session_open(op="extend")` Resurrects Already-Expired Bearer Sessions

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:10423–10432` (`verify_session_open`)
  - `spec/SPEC-06-grants-and-delegation.md:174`
- **Root Cause & Impact:**
  For `op == "extend"`, `state_ok` checks only `existing is not None and not existing.get("closed") and existing.get("grant_id") == grant_id and existing.get("slot_binding") == sp["slot_binding"]` — it **never checks `decision_now < existing["exp"]`**. An already-expired bearer session (whose token has been rejected with `SESSION_INVALID` for hours/days) can be resurrected with the exact same stolen/leaked bearer token via `op == "extend"`.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py`):**
  ```text
  [CONFIRMED 6B HIGH] verify_session_open(op='extend') resurrected an already-expired bearer session:
    Session expired at 1795220070; at t=1795221010 bearer use refused (SESSION_INVALID)
    op='extend' ADMITTED -> same bearer token resurrected and ADMITTED at t=1795221010!
  ```
- **Minimal Surgical Fix:**
  Add `and (op != "extend" or decision_now < existing.get("exp", 0))` to `state_ok` at `tools/seallink_verifier.py:10427–10431`.

---

### [AUTH-14] HIGH — `verify_bearer_session` Skips Mailbox Provider Revocation When `presented_manifests is None` (Default)

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:10866, 10970–10976` (`verify_bearer_session`)
  - `spec/SPEC-06-grants-and-delegation.md:180`
- **Root Cause & Impact:**
  Line `10970` guards the mailbox provider revocation check (`_check_target_authority`) with `if presented_manifests is not None ...`. Since `presented_manifests` defaults to `None`, any executor calling `verify_bearer_session` with default arguments completely skips provider revocation verification — even when `chain.raw["manifests"]` already contains the holder's updated confirmed manifest removing this host from `providers[]`!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py`):**
  ```text
  [CONFIRMED 6C HIGH] verify_bearer_session skips mailbox provider revocation when presented_manifests=None (default):
    With presented_manifests={}: REFUSE (SERVICE_PROVIDER_UNBOUND)
    With presented_manifests=None (default): ADMIT (revoked provider bypassed!)
  ```
- **Minimal Surgical Fix:**
  Remove `presented_manifests is not None and` from line `10970` and pass `{"manifests": presented_manifests or {}}` unconditionally so `_check_target_authority` resolves from `presented_manifests` or `chain.raw["manifests"]` and fails closed (`MANIFEST_UNAVAILABLE` / `SERVICE_PROVIDER_UNBOUND`) on revocation.

---

### [AUTH-15] HIGH — `verify_bearer_session` Skips `machine_clause_indices` & `config_sha256` When `contract_env` Is Wire `bytes`

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:10500, 10623, 11012–11047` (`verify_bearer_session`)
  - `spec/SPEC-06-grants-and-delegation.md:179`
- **Root Cause & Impact:**
  `_validate_session_contract_env` accepts raw canonical wire `bytes` (decoding via `_verify_object_wire` at line `10500` and returning parsed dict `rc`), but `_validate_session_backing_grant` does NOT return `rc` to `verify_bearer_session`. Line `11012` then checks `if "contract_id" in gp and isinstance(contract_env, dict):` — which evaluates to **`False`** when the caller supplies `contract_env` as canonical wire `bytes`! Consequently, both `machine_clause_indices`/`disclosed_clauses` verification and `config_sha256` enforcement (`runtime_config_sha256` / `arguments.config_sha256`) are completely skipped!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_06_session_rebracket_expiry_resurrection_and_provider_bypass.py`):**
  ```text
  [CONFIRMED 6D HIGH] verify_bearer_session skips machine_clause_indices & config_sha256 when contract_env is wire bytes:
    With contract_env=dict  (wrong runtime_config_sha256, no disclosed_clauses): REFUSE (CONTRACT_CONFIG_MISMATCH)
    With contract_env=bytes (wrong runtime_config_sha256, no disclosed_clauses): ADMIT!
  ```
- **Minimal Surgical Fix:**
  Return the validated parsed contract dict `rc` from `_validate_session_backing_grant` (or decode `contract_env` via `_verify_object_wire` before line `11012`) and remove the `isinstance(contract_env, dict)` bypass so `"contract_id" in gp` ALWAYS runs `machine_clause_indices` and `config_sha256` verification on the parsed `rc`.

---

### [AUTH-16] HIGH — Row `stop_outpoint` Ignores `max(root_gp.min_depth, operator_min_depth)`

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:9695–9709` (`_verify_backing_grant_chain`), `10692–10709` (`_validate_session_backing_grant`)
  - `spec/SPEC-02-ledger-and-names.md:257` (`SL-LDGR-011`: *"Every standard revocable seal (... row stop coin) follows this deterministic state table (with `effective_depth = max(required_depth, operator_min_depth)` enforced unconditionally)"*)
- **Root Cause & Impact:**
  Instead of calling `self.evaluate_seal(stop_outpoint, chain, required_depth=max(root_gp.get("min_depth", 1), self.operator_min_depth), ...)`, both depth-2 paths inline a raw `chain.get_output` check that tests only `s_tx.get("confirmed_height") is None`. A shallow depth-1 unspent stop coin is accepted even when `operator_min_depth = 6` (or `root_gp["min_depth"] = 6`), directly violating `SPEC-02 §6.1` and permitting reorg-vulnerable stop-coin admissions.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_07_stop_coin_depth_and_quota_delegation_bugs.py`):**
  ```text
  [CONFIRMED 7A HIGH] Row stop_outpoint at depth=1 ADMITTED with operator_min_depth=6 (violates SPEC-02 §6.1)!
  ```
- **Minimal Surgical Fix:**
  Evaluate `stop_outpoint` via `self.evaluate_seal(stop_outpoint, chain, required_depth=max(root_gp.get("min_depth", 1), self.operator_min_depth), journal=journal, closure_subject={"grant_id": root_gid, "ordinal": ordinal, "subject_kind": "row"})` (mapping `SEAL_SPENT` to `GRANT_ROW_STOPPED` and recording cause `"GRANT_ROW_STOPPED"`).

---

### [AUTH-17] HIGH — `_validate_locator_uri_step9b` SSRF Bypass (`https://`/`blossom://` Private/Loopback/IMDS Literals & `magnet:` Indexed/Encoded Trackers)

- **Severity:** `HIGH`
- **Citations:**
  - `tools/seallink_verifier.py:66–103` (`_validate_locator_uri_step9b`)
  - `spec/SPEC-01-wire-and-crypto.md:225` (Step 9b explicitly mandates rejecting `https://` loopback/link-local literals -> `WIRE_STRING`)
  - `registry/locator-schemes.json`
- **Root Cause & Impact:**
  1. For `https://` (`78–84`), `_validate_locator_uri_step9b` checks only authority characters and rejects nothing for IP literals, `localhost`, or port bounds — admitting `https://127.0.0.1/admin`, `https://[::1]/admin`, `https://169.254.169.254/latest/meta-data/iam/security-credentials/`, `https://[fe80::1]/secret`, `https://[::ffff:127.0.0.1]/admin`, `https://localhost/internal`, `https://10.0.0.1/internal`, and invalid ports like `https://example.com:999999/badport`.
  2. For `blossom://` (`85–88`), identical host omission admits `blossom://127.0.0.1/<64hex>`, `blossom://169.254.169.254/<64hex>`, and `blossom://localhost/<64hex>`.
  3. For `magnet:` (`67, 93–99`), prefix matching `("tr=", "ws=", "xs=", "as=", "x.pe=")` after `split("&")` misses BEP-9 indexed tracker/webseed parameters (`tr.0=`, `ws.0=`, `xs.0=`, `as.0=`, `x.pe.0=`), semicolon-delimited parameters (`&dn=file;tr=...`), and percent-encoded parameter keys (`&%74r=...`)!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_08_locator_uri_ssrf_and_wire_pipeline_determinism.py`):**
  ```text
  [CONFIRMED 8A HIGH] ALL 18 SSRF LocatorUri payloads bypassed Step 9b (verify_wire_bytes returned ADMIT):
    ADMITTED: https://127.0.0.1/admin
    ADMITTED: https://[::1]/admin
    ADMITTED: https://169.254.169.254/latest/meta-data/iam/security-credentials/
    ADMITTED: https://[fe80::1]/secret
    ADMITTED: https://[::ffff:127.0.0.1]/admin
    ADMITTED: https://localhost/internal
    ... plus 12 more (blossom:// loopback/IMDS, magnet: tr.0=/ws.0=/;tr=/%74r=)
  ```
- **Minimal Surgical Fix:**
  - Parse `https://` and `blossom://` authority into `(host, optional_port)`: require `1 <= port <= 65535` if present; reject `localhost`, `*.localhost`, `*.local`, `*.internal`, and any IP literal (`ipaddress.ip_address(host.strip("[]"))`, including IPv4-mapped IPv6 `ip.ipv4_mapped`) where `is_loopback or is_link_local or is_private or is_multicast or is_reserved or is_unspecified`.
  - For `magnet:`, reject `;` anywhere in the query, percent-decode each `&`-delimited parameter name (`urllib.parse.unquote(name).lower()`), and reject any name matching `^(tr|ws|xs|as|x\.pe)(\.[0-9]+)?$` (or restrict `magnet:` strictly to allowlisted safe keys `xt`, `dn`, `xl`).

---

### [AUTH-18] MEDIUM — `compute_quota_debit` Omits `quota["unit"] == "starts"` (Unlimited `agent/session` `checkpoint`/`halt` Bypass)

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:644–646` (`compute_quota_debit`)
  - `registry/constraints.json:75` (`reserve_formula`: `"0 if (action == 'agent/session' and unit == 'starts' and arguments.get('op') in ('checkpoint', 'halt')) else 1"`)
- **Root Cause & Impact:**
  Line `646` omits `and quota.get("unit") == "starts"`. Consequently, `agent/session` with `op="checkpoint"` or `op="halt"` is charged **`0`** against *every* `seallink/count` quota (including `unit="operations"`, `"requests"`, `"calls"`), enabling unlimited checkpoint/halt invocations past hard per-window count quotas. *(Also note a minor field-precedence divergence on `seallink/bytes` line `648`: verifier reads `max_output_bytes` before `size_bytes`, whereas `registry/constraints.json:81` specifies `size_bytes` before `max_output_bytes`.)*
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_07_stop_coin_depth_and_quota_delegation_bugs.py`):**
  ```text
  [CONFIRMED 7B HIGH/MEDIUM] compute_quota_debit ignores quota['unit']=='starts' (registry/constraints.json:75):
    agent/session op='checkpoint' against unit='operations' (max=1) charged: 0 (expected 1 -> unlimited bypass!)
    agent/session op='halt'       against unit='operations' (max=1) charged: 0 (expected 1 -> unlimited bypass!)
  ```
- **Minimal Surgical Fix:**
  ```python
  # tools/seallink_verifier.py:646
  reserve = 0 if (action == "agent/session" and quota.get("unit") == "starts" and arguments.get("op") in ("checkpoint", "halt")) else 1
  ```

---

### [AUTH-19] MEDIUM — Spec↔Code Signing-Key Contradiction on `migration-accept` and `migration-fence`

- **Severity:** `MEDIUM`
- **Citations:**
  - `spec/SPEC-03-identity-and-custody.md:103–104` vs `spec/SPEC-07-services-and-portability.md:37, 43`
  - `tools/seallink_verifier.py:8625–8638` (`verify_statement`) vs `tools/seallink_verifier.py:11402–11406` (`verify_migration`)
- **Root Cause & Impact:**
  1. `SPEC-03:103` mandates `"migration-accept"` is signed strictly by `link.grant` (`bip340`), yet `verify_migration:11404` verifies it strictly against `dest.manifest.service.receipt_key` — **refusing** spec-compliant `link.grant`-signed `migration-accept` statements with `SERVICE_MIGRATION_INVALID`!
  2. `SPEC-03:104` and `SPEC-07:37` mandate `"migration-fence"` is signed strictly by outgoing source `service.receipt_key`, yet standalone `verify_statement:8628` (and `verify_cert_entry_proof`) verifies it strictly against `link.grant` — **refusing** valid `receipt_key`-signed `migration-fence` statements (`WIRE_SIGNATURE`) while **admitting** forged `link.grant`-signed `migration-fence` statements!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_09_migration_secret_bypass_and_statement_signer_mismatch.py`):**
  ```text
  [CONFIRMED 9A HIGH/MEDIUM] Spec↔Code signer-key contradiction on migration-accept and migration-fence:
    SPEC-03:103 link.grant-signed migration-accept: verify_statement=ADMIT, verify_migration=REFUSE(SERVICE_MIGRATION_INVALID)
    SPEC-03:104 receipt_key-signed migration-fence: verify_statement=REFUSE(WIRE_SIGNATURE)
    Forbidden   link.grant-signed  migration-fence: verify_statement=ADMIT!
  ```
- **Minimal Surgical Fix:**
  Align both spec and verifier on one unambiguous key per kind:
  - For `"migration-fence"`, teach `verify_statement` (when `expected_policy is None`) to resolve `issuer`'s confirmed manifest and verify against `service.receipt_key` (never `link.grant`).
  - For `"migration-accept"`, either update `verify_migration:11404` to verify against `dest`'s `link.grant` (matching `SPEC-03:103`), OR update `SPEC-03:103` to `dest_executor service.receipt_key` AND teach `verify_statement` to enforce `service.receipt_key` for `migration-accept` as well.

---

### [AUTH-20] MEDIUM — `_is_forbidden_export_item` Secret-Path Blocklist Bypass in `verify_migration`

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:124–148` (`_is_forbidden_export_item`)
  - `spec/SPEC-07-services-and-portability.md:30`
- **Root Cause & Impact:**
  `_is_forbidden_export_item` checks `p.startswith(_FORBIDDEN_EXPORT_DIR_PREFIXES)` only at the root prefix and skips dotfile stem extraction (`if base.startswith(".")`). Consequently, `./.seallink/secret.json`, `backup/.seallink/secret.json`, `export/secrets/dkim.json`, `export/keys/tls-private.json`, `export/seallink-secrets/bearer.json`, and `config/.env.local` all bypass the secret exclusion filter and **ADMIT** in `verify_migration` (`stage` and `activate`).
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_09_migration_secret_bypass_and_statement_signer_mismatch.py`):**
  ```text
  [CONFIRMED 9B MEDIUM] _is_forbidden_export_item bypassed by ALL 6 secret paths in verify_migration(mode='activate'):
    ADMITTED: ./.seallink/secret.json (application/json)
    ADMITTED: backup/.seallink/secret.json (application/json)
    ADMITTED: export/secrets/dkim.json (application/json)
    ADMITTED: export/keys/tls-private.json (application/json)
    ADMITTED: config/.env.local (text/plain)
    ADMITTED: export/seallink-secrets/bearer.json (application/json)
  ```
- **Minimal Surgical Fix:**
  Normalize path segments (reject `.` / `..` / `\` / leading `/`) and inspect **every** directory component (`any(seg in {".seallink", "seallink-secrets", "secrets", "keys"} for seg in parts[:-1])`) plus dotfile prefix check (`base == ".env" or base.startswith(".env.")`).

---

### [AUTH-21] MEDIUM — `_verify_named_recipient_auth` Does Not Bind FIDO2 `rp_id` to Executor/Service

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:8799–8872` (`_verify_named_recipient_auth`)
  - Contrast: `verify_auth_challenge:3013–3019` (`_rp_id_matches_service` + `expected_rp_id`)
- **Root Cause & Impact:**
  Unlike `verify_auth_challenge` and `verify_auth_upgrade` (which strictly verify `rp_id` against `service_id` / `expected_rp_id`), `_verify_named_recipient_auth` accepts ANY FIDO2 `AuthEntry` in `sets.auth` as long as `entry.rp_id == signatures.policy.rp_id`, without verifying `rp_id` against `executor_cfg` (e.g., an executor's configured `rp_id` or `service.endpoint` domain). A FIDO2 assertion minted against an unrelated or phishing `rp_id` (e.g., `evil-phish.example`) authorizes invocations and bearer sessions at `id/mail-host-a`, enabling cross-service assertion phishing if a user enrolls a shared FIDO2 key under a permissive `rp_id`.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_09_migration_secret_bypass_and_statement_signer_mismatch.py`):**
  ```text
  [CONFIRMED 9C MEDIUM] _verify_named_recipient_auth ADMITTED FIDO2 assertion with arbitrary unrelated rp_id='evil-phish.example' at executor 'id/mail-host-a'!
  ```
- **Minimal Surgical Fix:**
  Pass `executor_cfg` into `_verify_named_recipient_auth` and, when `matched.get("alg") in sl.FIDO2_ALGS`, enforce `expected_rp_id` (from `executor_cfg.get("rp_id")`) and/or `_rp_id_matches_service(matched["rp_id"], executor_cfg["endpoint"])` when configured (and document executor `rp_id` policy in `SPEC-06 §1.2`).

---

### [AUTH-22] MEDIUM — Delegation & Invocation Pipeline Gaps (Duplicate `delegate.pools[]`, `admit_and_reserve` Replay/Journal Ordering, Bearer `parent_row_caps` Over-Aggregation)

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:1584–1606`, `tools/seallink_ref.py:2525–2528` (duplicate `delegate.pools[]`)
  - `tools/seallink_verifier.py:8973–9029` (`admit_and_reserve` Step 3c vs Step 5 & Step 11a vs Step 10)
  - `tools/seallink_verifier.py:10710–10713` (`_validate_session_backing_grant` `parent_row_caps`)
- **Root Cause & Impact:**
  1. **Duplicate `delegate.pools[]` (`7C`):** Step 9b deduplicates `cap.quotas[]` and `session-open.quotas[]` (`WIRE_CONSTRAINT`), but omits `delegate.pools[]`. `check_whole_parent_budget_r85` uses a dict comprehension where a later duplicate silently overwrites an earlier smaller pool cap (creating cross-implementation R8.5 split-brain between first-wins and last-wins verifiers).
  2. **`admit_and_reserve` Step 3c / Step 5 / Step 11a ordering (`7D`):**
     - For `key`/`group` recipients, Step 3c runs **before** Step 5 `self._check_journal(journal)`, so a **fenced** (`JOURNAL_FENCED`), lost (`JOURNAL_LOST`), or wrong-chain (`CHAIN_MISMATCH`) journal still returns cached `ADMIT` instead of failing closed!
     - For `name` recipients, Step 11a crash/replay lookup runs **after** Step 6a/10, so if an invocation crashed after reservation (`unsettled_reservations`) and the grant subsequently expired or closed, retrying returns `REFUSE(GRANT_WINDOW_CLOSED / SEAL_SPENT)` instead of `outcome="uncertain"` (misleading the client into retrying elsewhere and double-executing!). Similarly, a settled single-use named-recipient invocation hits Step 6a `INVOKE_REPLAY` before Step 11a can return its cached receipt.
  3. **Bearer-session `parent_row_caps` over-aggregation (`6E`):** `_validate_session_backing_grant:10710–10713` computes `max()` across **all** capabilities in `matched_group["template"]["capabilities"]` without filtering by `(action, target)` (diverging from `admit_and_reserve:9122`). If `agent/brief` has `max=10` and `agent/tool` has `max=2` on the same `(kind, resource, unit, window)`, `_validate_session_backing_grant` returns `parent_row_caps = 10` for `agent/tool`.
- **PoC & Observed Output (`poc_06` `6E`, `poc_07` `7C`, `7D`):**
  ```text
  [CONFIRMED 6E MEDIUM] _validate_session_backing_grant (lines 10710-10713) over-aggregates parent_row_caps across unrelated actions:
    agent/tool template row cap = 2, agent/brief template row cap = 10 -> computed parent_row_caps = 10 (diverges from admit_and_reserve:9122)!
  [CONFIRMED 7C MEDIUM] Duplicate quota tuples in delegate.pools[] bypass Step 9b (WIRE_CONSTRAINT):
    delegate.pools = [max='1', max='1000'] -> verify_wire_bytes=OK, R8.5=OK (last-wins overwrite!)
  [CONFIRMED 7D-i MEDIUM] Key-mode Step 3c runs before Step 5 _check_journal:
    Journal state = JOURNAL_FENCED, yet admit_and_reserve returned ADMIT (cached receipt)!
  [CONFIRMED 7D-ii MEDIUM] Named-recipient Step 11a runs after Step 10 -> crashed UNCERTAIN invocation reports REFUSE:
    Unsettled reservation exists, grant expired -> returned REFUSE(GRANT_WINDOW_CLOSED) instead of outcome='uncertain'!
  ```
- **Minimal Surgical Fix:**
  1. Add duplicate-tuple check on `payload["delegate"]["pools"]` in `_check_wire_semantics_post_key:1586` (`WIRE_CONSTRAINT`).
  2. Run `self._check_journal(journal)` before Step 3c's replay/cache lookup, and for `recipient.mode == "name"`, authenticate the recipient (`_verify_named_recipient_auth`) and check `unsettled_reservations` / cached `receipts` before refusing on post-reservation grant expiry / single-use closure.
  3. Filter `parent_row_caps` by `pcap["action"] == action and pcap["target"] == target` inside `verify_bearer_session` (matching `admit_and_reserve:9122`).

---

### [AUTH-23] MEDIUM — Origin, Guardianship & Provider Edge-Case Gaps (`0x0c` Cycling, `0x0f` Outpoint Aliasing, `trace_slot` Depth, `executor_ref` Origin Gate)

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:4317–4375` (`_try_open_0x0c` missing `seen_binding_regs` check)
  - `tools/seallink_ref.py:2666–2713` (`check_guardian_policy_consistency` missing `new_vacant_vout` / `next_roster_vout` distinctness on `0x0f`)
  - `tools/seallink_verifier.py:5311, 5341` (`trace_slot` `active->vacant` and `pending_delay->vacant` missing `operator_min_depth`)
  - `tools/seallink_verifier.py:9978, 10955, 11200, 11391` (`executor_ref` provider & `verify_migration` `src`/`dest` missing `enforce_origin_if_bound=True`)
- **Root Cause & Impact:**
  1. **`0x0c` superseded-registration cycling (`1C`):** Unlike `0x13` (`_validate_voluntary_rebind_tx:3783`), `_try_open_0x0c` never checks `(cand["name"], _outpoint_key(cand["registration"])) in seen_binding_regs`, allowing a `0x0c` recovery to cycle back to an already-superseded registration `B_1`.
  2. **`0x0f` aliased outpoints (`7E`):** `check_guardian_policy_consistency` validates outpoint uniqueness on `seallink-origin/1`, but never checks pairwise distinctness of `new_vacant_vout` across `slots[]` or distinctness from `next_roster_vout` on `seallink-guardian-roster/1` (`0x0f`), letting `next_roster_vout == slot[1].new_vacant_vout == slot[2].new_vacant_vout == 0` pass wire validation!
  3. **`trace_slot` depth bypass (`7F`):** `active -> vacant` (`5341`) and `pending_delay -> vacant` (`5311`) transitions ignore `self.operator_min_depth` (accepting depth-1 transitions even when `operator_min_depth = 6`), diverging from `0x12`/`0x0d`/`0x0e`/`0x0f`.
  4. **`executor_ref` & `verify_migration` provider origin gate (`2D`):** Lines `9978`, `10955`, `11200`, `11391` call `_verify_rebound_pin` only if `_voluntary_rebinds` is non-empty and omit `enforce_origin_if_bound=True`, admitting `SUBJECT_ENDED` (dissolved/dead) service providers.
- **PoC & Observed Output (`poc_01` `1C`, `poc_02` `2D`, `poc_07` `7E`, `7F`):**
  ```text
  [CONFIRMED 1C MEDIUM] 0x0c recovery cycled back to already-superseded registration B_1:
    Returned binding = id/child-leo (seq=3, same reg as superseded B_1)
  [CONFIRMED 2D MEDIUM] SUBJECT_ENDED executor_ref provider (id/mail-host-a) ADMITTED in admit_and_reserve (line 9978)!
  [CONFIRMED 7E MEDIUM] seallink-guardian-roster/1 allows next_roster_vout == slot[1].new_vacant_vout == slot[2].new_vacant_vout == 0:
    verify_wire_bytes = True, check_guardian_policy_consistency = True!
  [CONFIRMED 7F MEDIUM] trace_slot active->vacant transition accepted at depth=1 with operator_min_depth=6!
  ```
- **Minimal Surgical Fix:**
  1. Add `if (cand["name"], _outpoint_key(cand["registration"])) in seen_binding_regs: return None` (reject/burn) in `_try_open_0x0c`.
  2. In `check_guardian_policy_consistency`, enforce pairwise distinctness across `[gp["next_roster_vout"]] + [s["new_vacant_vout"] for s in gp["slots"] if s.get("action") == "new_vacant"]` (`GUARDIAN_POLICY_INVALID`).
  3. Require `chain.tip_height - stx["confirmed_height"] + 1 >= self.operator_min_depth` before finalizing `active -> vacant` and `pending_delay -> vacant` in `trace_slot` (returning current/halted state if shallower).
  4. Unconditionally call `_verify_rebound_pin(..., enforce_origin_if_bound=True)` on `executor_ref` providers and `verify_migration` `src`/`dest`.

---

### [AUTH-24] MEDIUM — Wire Pipeline Determinism Violation (`Step 9b`) & False-Positive FIDO2 Refusal (`Step 9a`)

- **Severity:** `MEDIUM`
- **Citations:**
  - `tools/seallink_verifier.py:1443–1462, 1653–1660`, `tools/seallink_ref.py:2623–2652` (Step 9b ordering)
  - `tools/seallink_verifier.py:333–365` (`_is_opaque_user_map`, `_uses_webauthn_fido2`)
  - `spec/SPEC-01-wire-and-crypto.md:72, 216–237`
- **Root Cause & Impact:**
  1. **Step 9b precedence violation (`8B`):** `SPEC-01 §7` mandates strict Step 9b order `WIRE_INTEGER -> WIRE_STRING -> WIRE_KEY -> WIRE_SIGNATURE -> WIRE_CONSTRAINT -> CHAIN_SCRIPT_UNSUPPORTED`. Because `check_guardian_policy_consistency` (which emits `WIRE_INTEGER` for `QuorumMap` `num > den` and slot-bound errors) runs inside `_check_wire_semantics_post_key` (`1653–1660`) AFTER `WIRE_KEY` (`1444`), `WIRE_SIGNATURE` (`1446/1456`), and `CHAIN_SCRIPT_UNSUPPORTED` (`1613`), a `seallink-origin/1` or `seallink-guardian-roster/1` with both a `QuorumMap` `WIRE_INTEGER` error and a `WIRE_KEY`/`WIRE_SIGNATURE` error returns the later code instead of `WIRE_INTEGER`!
  2. **Step 9a false-positive `ACTION_UNSUPPORTED` (`8C`):** `_is_opaque_user_map` omits `card.avatars` (`schemas/card.schema.json:17–23`, keys match `^[a-z0-9][a-z0-9._-]{0,31}$`) and `grant.capabilities[].where`. When `webauthn-fido2` is disabled, a schema-valid non-FIDO2 `seallink-card/1` with `avatars["client_data_hex"]` or a custom SLIP `seallink-grant/1` with `where={"client_data_hex": {"eq": "abc"}}` triggers `_uses_webauthn_fido2` line `358` (`"client_data_hex" in obj`) and falsely refuses `ACTION_UNSUPPORTED`!
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_08_locator_uri_ssrf_and_wire_pipeline_determinism.py`):**
  ```text
  [CONFIRMED 8B MEDIUM] Step 9b error-precedence determinism violated on seallink-origin/1 (and roster/1):
    QuorumMap num>den alone:                 WIRE_INTEGER
    QuorumMap num>den + bad sig:             WIRE_SIGNATURE (violates SPEC-01 §7: WIRE_INTEGER must precede WIRE_SIGNATURE)
    QuorumMap num>den + invalid curve key:   WIRE_KEY (violates SPEC-01 §7: WIRE_INTEGER must precede WIRE_KEY)
  [CONFIRMED 8C MEDIUM] Step 9a _uses_webauthn_fido2 falsely refuses valid non-FIDO2 documents (ACTION_UNSUPPORTED):
    seallink-card/1  with avatars['client_data_hex']:              ACTION_UNSUPPORTED (core-only) vs ADMIT (with webauthn-fido2)
    seallink-grant/1 with custom where['client_data_hex']={eq:..}: ACTION_UNSUPPORTED (core-only) vs ADMIT (with webauthn-fido2)
  ```
- **Minimal Surgical Fix:**
  1. Move the `QuorumMap` / integer-bound checks (`WIRE_INTEGER`) from `check_guardian_policy_consistency` into `_check_wire_semantics_pre_key` (Step 9b.1), keeping only structural/key/script checks in `_check_wire_semantics_post_key`.
  2. In `_is_opaque_user_map`, add `(root_type == "seallink-card/1" and key == "avatars")` and `(root_type == "seallink-grant/1" and key == "where")`, and restrict `_uses_webauthn_fido2`'s `"authenticator_data_hex" in obj or "client_data_hex" in obj` check strictly to `parent_key == "sigs"`.

---

### [AUTH-25] LOW — `verify_statement` `subject_scope_key` Split-Brain on `profile-section` Optional `visibility`

- **Severity:** `LOW`
- **Citations:**
  - `tools/seallink_verifier.py:8659` (`verify_statement`)
  - `spec/SPEC-03-identity-and-custody.md:89, 100`
- **Root Cause & Impact:**
  For `statement_kind == "profile-section"`, `subject.visibility` is optional and defaults to `"public"`. Because `subject_scope_key = SHA256(JCS(sp["subject"]))` hashes the raw subject without normalizing omitted `visibility`, `{"section_kind": "org.example/bio"}` and `{"section_kind": "org.example/bio", "visibility": "public"}` map to **different** scope keys, allowing an attacker/stale mirror to present an older `seq = 1` statement under one form after a newer `seq = 5` statement was cached under the other.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_09_migration_secret_bypass_and_statement_signer_mismatch.py`):**
  ```text
  [CONFIRMED 9D LOW] profile-section omitted visibility vs visibility='public' yields DIFFERENT subject_scope_key:
    omitted visibility  -> 81dd5f4c6e41b72bcb8df3bc...
    visibility='public' -> 982cb44347b613b1541bd4a9...
  ```
- **Minimal Surgical Fix:**
  Either make `visibility` required on `ProfileSectionSubject` in `schemas/manifest.schema.json` (single canonical encoding, matching `DeviceKeySpec`), or normalize `{"section_kind": subj["section_kind"], "visibility": subj.get("visibility", "public")}` in `SPEC-03:89` and `verify_statement:8659`.

---

### [AUTH-26] LOW — Profile Docs vs `registry/actions.json` `hash_eq` Predicate Discrepancy

- **Severity:** `LOW`
- **Citations:**
  - `profiles/PROFILE-mail-v1.md:75–76` vs `registry/actions.json:26, 51, 52`
  - `profiles/PROFILE-agent-v1.md:66, 74` vs `registry/actions.json:117, 181`
- **Root Cause & Impact:**
  `PROFILE-mail-v1.md` omits `hash_eq` from the documented predicate lists for `sender_domain` (`mail/list`, `mail/read`) and `message_id` (`mail/read`), and `PROFILE-agent-v1.md` omits `hash_eq` from `artifact_channel` (`agent/brief`) and `session_slot` (`agent/session`), whereas `registry/actions.json` (the SSOT enforced by `tools/seallink_verifier.py`) permits `hash_eq` on all four. Independent implementations written from the profile prose would reject valid grants accepted by the reference verifier.
- **PoC & Observed Output (`audit-artifacts/spec3-auth/poc_09_migration_secret_bypass_and_statement_signer_mismatch.py`):**
  ```text
  [CONFIRMED 9E LOW] Profile docs omit `hash_eq` on 4 fields permitted in registry/actions.json (mail/list+read sender_domain, mail/read message_id, agent/brief artifact_channel, agent/session session_slot).
  ```
- **Minimal Surgical Fix:**
  Add `hash_eq` to those four field rows in `profiles/PROFILE-mail-v1.md` and `profiles/PROFILE-agent-v1.md` so prose matches `registry/actions.json`.

---

## Audited Surfaces — VERIFIED — NO EXPLOIT FOUND

The following high-priority attack surfaces were probed adversarially via code/schema review and executable tests in `audit-artifacts/spec3-auth/poc_10_verified_clean_controls.py` and held up cleanly:

1. **`DeviceKeySpec` & `DeviceEntryKeySpec` Canonical Single-Encoding & `presence="none"` `ceiling <= 1` (`schemas/common.schema.json:99–179`, `schemas/manifest.schema.json:193–251`) — VERIFIED — NO EXPLOIT FOUND:**
   Explicit `alg: "bip340"` is rejected (`WIRE_MEMBER`); `presence` on non-FIDO2 `DeviceKeySpec` is rejected; `DeviceEntry` with `presence: "none"` and `ceiling: 2` is strictly rejected (`poc_10` C1).
2. **Cross-`set_kind` Isolation (`sets.auth` vs `sets.devices`, both depth 16, `tools/seallink_verifier.py:2680–2767`) — VERIFIED — NO EXPLOIT FOUND:**
   Unified `seallink-set-head/1` binds `set_kind`, `owner`, `network`, and `seq`, and leaf hashing uses distinct domain tags (`H_tag("seallink-auth-entry/1", ...)` vs `H_tag("seallink-device-entry/1", ...)`). Swapping proofs or pinning a `devices` head under `sets.auth` is strictly rejected (`poc_10` C2).
3. **Depth-2 `RecipientRule` `min_presence` / `presence` / `min_depth` Monotonic Narrowing (`tools/seallink_verifier.py:9741–9821`) — VERIFIED — NO EXPLOIT FOUND:**
   All three modes (`exact_key`, `exact_name`, `member_class`) enforce monotonic non-weakening presence under `_PRESENCE_RANK` (`None/none:0 < declared:1 < up:2 < uv:3`) and `leaf.min_depth >= root.min_depth`, refusing `GRANT_CHILD_WIDER` on downgrade (`poc_10` C3).
4. **Residual `nostr` Zero-Authority & `SL-IDEN-003` Key Disjointness (`tools/seallink_verifier.py:2042–2072, 2381–2396, 2625–2645, 2752–2758`) — VERIFIED — NO EXPLOIT FOUND:**
   `nostr` confers zero signing or authentication authority anywhere in the verifier, and reusing `nostr` pubkeys with `owner_policy`, `link.*`, dormant `{"p": H}` pins, or `sets.auth`/`sets.devices` keys refuses `NAME_VALUE_INVALID` (`poc_10` C4).
5. **7-Predicate Constraint Algebra & `UINT64_STR_RE` Bounds (`tools/seallink_ref.py:2405–2518`) — VERIFIED — NO EXPLOIT FOUND:**
   20-digit overflows `> 2^64 - 1` fail `validate_predicate`, `match_predicate`, and `narrows_predicate`; `hash_eq` strictly verifies raw UTF-8 preimages and forbids literal hex pass-through (`poc_10` C5).
6. **`_parse_quota_uint` & 6 Standard Quota Kinds (`tools/seallink_verifier.py:631–661`, excluding AUTH-18 `unit=="starts"`) — VERIFIED — NO EXPLOIT FOUND:**
   Negative, non-string, boolean, empty, and missing quota arguments fail closed with `QUOTA_EXCEEDED`, and all 6 standard kinds (`count`, `bytes`, `duration`, `tokens`, `cost`, `coins`) reserve exact arbitrary-precision integers cleanly (`poc_10` C6).
7. **`FencedJournal` CAS Writer Fencing, `(network, genesis)` Partition, & `commit_result` 1-to-1 Receipt Reconciliation (`tools/seallink_verifier.py:674–1155, 10008–10250`, excluding AUTH-22 Step 3c ordering) — VERIFIED — NO EXPLOIT FOUND:**
   Cross-chain journal reuse fails closed (`CHAIN_MISMATCH`), external CAS witness `write_token` advancement atomically fences writes (`JOURNAL_FENCED`), and `commit_result` reconciles receipt settlements 1-to-1 against reservations without double-recording `single_use_consumed` (`poc_10` C7).
8. **`verify_statement` Foreign-Service Device Ban, Salted Private `profile-section`, `(transport, key_alg)` Matrix, & Cross-`statement_kind` `subject` Disjointness (`tools/seallink_verifier.py:8515–8624`, `schemas/manifest.schema.json`) — VERIFIED — NO EXPLOIT FOUND:**
   `is_foreign_service=True` blocks every device-signed statement (`DEVICE_UNAUTHORIZED`); private `profile-section` forbids `locators` (`WIRE_MEMBER`) and verifies salted `seallink-clause/1` hashes; all built-in `(transport, key_alg)` pairs are schema-enforced; and all 8 `statement_kind` `subject` schemas have pairwise-disjoint required key sets preventing cross-kind `subject_scope_key` collisions (`poc_10` C8).
9. **`verify_termination` Strict Arbiter vs Ordinary-Party & ECDSA-Key-Slicing Separation (`tools/seallink_verifier.py:8324–8325, 8348–8364`) — VERIFIED — NO EXPLOIT FOUND:**
   On `termination_branch == "arbiter"`, ordinary party `signing_policy`, ward `guardian_approvals[]`, and sliced `seal.script_policy.keys.arbiter` ECDSA keys are strictly refused with `WIRE_SIGNATURE`; only explicit BIP-340 `arbiter_signing_policy` or `moderation.moderator_key` is accepted (`poc_10` C9).
