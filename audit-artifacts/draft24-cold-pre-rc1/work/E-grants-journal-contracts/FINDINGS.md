# Slice E: grants, delegation, two-phase execution, sessions, FencedJournal, agent/tool, contracts and quotas — SealLink `v1.0.0-draft.24` (`58ab5b5`), white-box

The harness blocked writing `FINDINGS.md`, so this message is the complete report; please save it verbatim.

**Result: 1 BLOCKER, 2 HIGH, 4 MEDIUM, 2 LOW.** All three lead requests are covered: E-01 is request 2, E-05 is request 1, E-03 is the F-27 request.

- **E-01 (BLOCKER).** SPEC-06 §2.2 still carries the draft.23 `agent/session` quota rules (zero starts for checkpoint, no zero-duration exception for halt), while the draft.24 registry and PROFILE-agent-v1 changed them.
  - Canonical row 3189 is ADMIT only under the registry/profile reading; under SPEC-06:69 it is REFUSE. The row cannot be derived uniquely from the corpus.
  - Both draft.24 clean-room peers flagged the same conflict and chose the registry/profile reading, which the corpus never states as the rule.
- **E-02 (HIGH).** The red-team F-31(b) multi-capability `session.quotas` bypass still reproduces exactly, although D24-FIX-12 claims it fixed. The published F-31 vector also passes on the draft.23 (pre-fix) reference, so it cannot detect the fix.
- **E-03 (HIGH).** The F-27 rule "no closure written before the grant is authenticated" (Step 5.5, named recipient) exists in the reference, but no vector pins it. CHANGELOG claims "non-vacuous 8-entrypoint zero-write vectors (`F-27`, `M-7`)".
- **MEDIUM:**
  - E-04: `halt` remains an unbounded zero-debit journal-write path (sibling of F-42).
  - E-05: the migration watermark key has 4 components in RUNNERS but 6 in SPEC-06/07, the schema and the reference. The parallel audit's M2 holds.
  - E-06: three D24-FIX-11 verdict/termination rules are not pinned by any vector.
  - E-07: an unstated `ceiling == 0` rule in the reference refuses a 0-debit emergency halt.
- **LOW:**
  - E-08: journal continuity at Step 5 returns `JOURNAL_LOST` where SPEC-06 §6(4)(6) says `JOURNAL_FENCED`.
  - E-09: the session-close +3600 exemption is still unvectored, and the vector named for it does not exercise it.
- **Regression:**
  - FIXED: draft.23 BLK-1 and prior E-02, E-03, E-05, E-09, E-10, E-11, E-13; red-team F-06, F-07, F-25, F-26, F-28, F-29, F-30, F-33, F-34, F-35, F-38.
  - PARTLY: F-24, F-27, F-31, F-32, F-42; prior E-04, E-06, E-07, E-08.
- **Reproduce** from the repo root: `<venv> -P -s -B audit-artifacts/draft24-cold-pre-rc1/work/E-grants-journal-contracts/run_all.py` (about 50 s).
  - It runs 9 slice scripts, all exiting as expected, plus 3 draft.23 slice-E PoCs and 16 R23-3 red-team PoCs.
  - `poc_run.log` sha256 is `899372dffb3572776e35613b4ff7d3f7f5a9a92423197fc0d4bc3cf36b183981`, byte-identical across three runs.
  - No tracked file was modified.

## 1. Scope and method

**White-box reading:**
- `tools/seallink_verifier.py`:
  - admission and bearer paths: `admit_and_reserve`, `_verify_backing_grant_chain`, `verify_bearer_session`, `verify_session_open`, `_verify_named_recipient_auth`, `_backing_grant_preauth_ok`, `compute_quota_debit`;
  - journal: `FencedJournal` (`from_dict`, `replay_persisted_entries`, `check_continuity`, `append`);
  - contract and migration entry points: `verify_verdict`, `verify_termination`, `verify_migration`, `verify_issuer_role_at_height`.
- `tools/seallink_ref.py`: `check_whole_parent_budget_r85`, `check_disjoint_ranges_r86`.
- The suite builders.

**Normative text read:**
- SPEC-06 in full plus its draft.24 diff; SPEC-05 §2–§6 plus its diff; PROFILE-agent-v1 plus its diff.
- `registry/constraints.json` and `registry/actions.json`.
- Schema diffs; runner-contract `JournalSeed`, `MigrationAppliedSeed` and the step ABIs.
- RUNNERS §2.0, §2.2, §3.3, §4, §6.1, §6.3; SPEC-07:30/:36/:43/:70; SPEC-03:193/:196.

**Method for each fix (D24-FIX-01, -11, -12, -15):**
1. Compare the text with the reference.
2. Try siblings: other entry points, capabilities, ceilings and journal states.
3. Check liveness.
4. Drive the reference through `execute_security_case`, on published cases and on one-field mutated copies.
   - Fresh fixtures reuse the published builders and go through the same `rm.normalize_chain_fixture` pass as the suite's `add()`.
   - Neutralization tests disable reference checks in memory only.

**Prior findings re-checked:**
- the 13 draft.23 slice-E items and BLK-1;
- 16 R23-3 PoCs, copied from `origin/audit/draft23-cold-redteam` and run with soft assertions. Each red-team `assert` encodes draft.23 behaviour, so a failed assert marks a change.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| D24-FIX-01: no ADMIT without matching raw payload; omission fails closed | `check_d24fix01_raw_payload.py`:<br>• 29/29 positive `agent/tool`, `agent/brief` and `mail/send` units (security suite plus trace-03) carry bytes whose SHA-256, size and path match.<br>• Dropping `raw_input_hex`, `raw_brief_hex` or `raw_body_hex` from a positive case gives `INVOKE_CONSTRAINT_FAILED` (3/3).<br>• The draft.23 BLK-1 rows (`d10-b2…`, `d23-fix14-l3…`) now carry the payload and ADMIT.<br>• Text: PROFILE-agent-v1:50, RUNNERS:81, SPEC-06:194. | Clean |
| D24-FIX-01, bearer path | • Raw-payload binding is unconditional (`verify_bearer_session` :19452-19477).<br>• NDJSON rows 3128/3129 pass.<br>• `agent/guardian-message` cannot be used in a bearer session, so the missing `raw_message_bytes` parameter is unreachable. | Clean |
| Lead-hint rows: derivable from draft.24 text | • 3125/3126: PROFILE:50.<br>• 3166: SPEC-05:28, :43.<br>• 3173: SPEC-05:46 (root-first anchor).<br>• 3174: SPEC-05:85 and RUNNERS:52 (Risk Class 2). This text was unchanged since draft.23, so the draft.23 reference was the one in error.<br>• 3180-3182: SPEC-07:43, :30.<br>• 3185: SPEC-07:70.<br>• 3187: SPEC-06:161.<br>• 3191: SPEC-06:170. | Derivable, except 3189 (E-01) and 3195 (Note 1) |
| D24-FIX-15 policy-apply order | • SPEC-03:193 order: (1) issuer, (2) `statement_kind` → `MANIFEST_MISMATCH`, (3) `host_id` → `DEVICE_UNAUTHORIZED`, (4) `statement_id`.<br>• RUNNERS:176 and :225 are identical.<br>• Rows `d23-fix14-m21…` and 3198 pass. | Clean |
| F-29 Pending completion and recovery | poc_29 rerun:<br>• After a crash following a local `recovery` entry, the witness is completed (ew.pos=1).<br>• The `boundary` append clears the fence.<br>• Cutoffs take the maximum.<br>• A refund after the burn gives `INVOKE_REPLAY`.<br>Text: SPEC-06:215 (4)(4)–(5), :216, :219. | Clean |
| F-28 seal-keyed closures, all entry points | • poc_28 rerun: sibling grant G2 is refused `SEAL_SPENT`.<br>• `subject_kind="seal"` is used at :17997, :18982, :19300, :20313 and :20516; `single_use` stays grant-keyed (SPEC-06:163/:164).<br>• trace-03 child-2 is consistent with this. | Clean |
| F-25 root-first anchor | `redteam_r23_3/poc_25_rawfix.py` (adds raw input):<br>• no brick on a depth-2 child older than 72 h;<br>• 0x0b outcomes aligned between root and child;<br>• framework falls back to `proof_path[0]`.<br>Row 3173. | Clean |
| F-06 / F-07 | Reruns:<br>• window mismatch → `GRANT_CHILD_WIDER`;<br>• contract pool overrun → `CONTRACT_TERMS_MISMATCH`;<br>• `vout` 0xFFFFFFFF rejected;<br>• duplicate clause quota keys, bad operators and inverted windows refused.<br>R8.5 code matches SPEC-06:105 (i)–(iii); pool dedup is at SPEC-01:249. | Clean |
| F-26, F-30, F-33, F-34, F-35, F-38 | Reruns:<br>• F-30: `MANIFEST_ROLLBACK`.<br>• F-33 (with the real executor key): phase 1/2 → `FEDERATION_POLICY_DENIED`; role closure persisted; reorg resurrection refused.<br>• F-34: root-cancel with the rotated key ADMITs; `window_only` K/expiry refused; rows 3186/3187.<br>• F-35: text and reference agree.<br>• F-38: 0x81 → `NAME_OWNER_MISMATCH`; `max(retired_before_height)` is in the text.<br>• F-26: veto honoured; `..` → `WIRE_MEMBER`; duplicates refused. | Clean |
| F-42 12b/12c/12d; F-31(a) | • Folder forgery is refused.<br>• uint53 `eq`/`in` vs `range` behave consistently.<br>• Backtracking does not depend on capability order.<br>• session-terminate now writes `session-state` before `nonce`: a fenced call gives `JOURNAL_FENCED`, the retry ADMITs, and the session is closed. | Clean |
| trace-03 | • Raw input is supplied.<br>• The single_use issuer revocation uses a grant-keyed closure, then `GRANT_CLOSED`.<br>• The diff only renames `mempool` → `in_mempool`, with a merge-patch `null`. | Clean |
| GONE row `d7-b08-agent-session-checkpoint-zero-debit-admit` | • Draft.23 input: a checkpoint at `starts` 5/5 ADMITted with 0 debit.<br>• Registry:75 and PROFILE:106 now charge a checkpoint 1 start, so the row would REFUSE. It was deleted and replaced by halt row 636, which is derivable.<br>• Liveness: an honest start followed by a checkpoint under `starts` max 1 is now `QUOTA_EXCEEDED` (E-01 part C). This is by design per PROFILE, but SPEC-06:69 still says 0. | Explained (E-01) |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| E-01 | BLOCKER | SPEC-06 §2.2 has stale agent/session quota rules; canonical row 3189 holds only under the conflicting registry/profile | SPEC-06:69; registry/constraints.json:75, :87; PROFILE-agent-v1:106; SPEC-00:113 |
| E-02 | HIGH | F-31(b) multi-capability `session.quotas` bypass not fixed; the F-31 vector cannot detect it | SPEC-06:195; CHANGELOG:21; seallink_verifier.py:19593-19615 |
| E-03 | HIGH | F-27 Step 5.5 no-closure-before-auth rule is unpinned by vectors, against a "non-vacuous zero-write vectors" claim | SPEC-06:146, :204; CHANGELOG:21; seallink_verifier.py:16141, :16565, :18520 |
| E-04 | MEDIUM | `op="halt"` is an unbounded zero-debit reservation path (sibling of F-42) | PROFILE-agent-v1:106; registry/constraints.json:75, :87 |
| E-05 | MEDIUM | Migration high-water key: 4 components in RUNNERS vs 6 in SPEC/schema/reference; the reference also applies seeds without registrations to every registration (not in the corpus) | RUNNERS:107, :181, :267; SPEC-06:212; SPEC-07:43; MigrationAppliedSeed; ADR-032:33 |
| E-06 | MEDIUM | D24-FIX-11 verdict/termination rules are not pinned by vectors | SPEC-05:71, :72, :85 |
| E-07 | MEDIUM | Unstated `ceiling == 0` rule refuses a 0-amount halt | SPEC-06:69; PROFILE:106; verifier :16860, :19648, :19681 |
| E-08 | LOW | `check_continuity()` gives `JOURNAL_LOST` for an external witness that is ahead; the text says `JOURNAL_FENCED` | SPEC-06:215 (4)(6); verifier :1261-1294, :1470 |
| E-09 | LOW | Close +3600 exemption still unvectored; the vector named for it does not exercise it | SPEC-06:182, :189 |

### E-01 (BLOCKER): SPEC-06 §2.2 contradicts the registry and profile on agent/session debits

**Anchors:**
- **SPEC-06:69** says:
  - "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == "starts"`, else `1`"
  - "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent"
- **registry/constraints.json:**
  - :75: `0 if (… unit == 'starts' and arguments.get('op') == 'halt') else 1`
  - :87: `0 if (action == 'agent/session' and arguments.get('op') == 'halt') else parse_uint64_str(…)`
- **PROFILE-agent-v1:106:**
  - "`agent/session` (`op = "start"` and `op = "checkpoint"`) reserve `1` unit"
  - "`op = "halt"` reserves **`0`** units on BOTH `seallink/count` … AND `seallink/duration`"
- **SPEC-00:113:** "If prose, schemas, registries, and test vectors disagree, the specification release is defective."

**Scenario:**
- NDJSON row 3189 is `d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered` (security-conformance.json:2884). The grant allows 100 s duration and 2 starts.
  - Step `halt-omitted-wall` is a halt without `max_wall_sec`.
  - Under SPEC-06:69 that step is `QUOTA_EXCEEDED`, so the row is REFUSE.
  - Under the registry/profile it is ADMIT, matching canonical.
- Step `checkpoint-metered-quota-exceeded` also omits `max_wall_sec`, so it refuses under both readings and does not test checkpoint metering. No other vector contains an agent/session checkpoint.
- A discriminating copy (grant `starts` max 1; a start, then a checkpoint with `max_wall_sec:"0"`):
  - the reference returns `QUOTA_EXCEEDED`;
  - SPEC-06:69 gives ADMIT.
- Both draft.24 peers report this conflict (Go REPORT :78, Rust REPORT :63) and followed the registry/profile.

**PoC:** `poc_spec06_quota_binding_stale.py`

```
A. canonical row 3189: reference ('ADMIT', None)
   SPEC-06:69 literal per-step: ['ADMIT','QUOTA_EXCEEDED','QUOTA_EXCEEDED']
   registry/PROFILE per-step:   ['ADMIT','ADMIT','QUOTA_EXCEEDED']
C. copy: reference REFUSE MSJ_MISMATCH:checkpoint-wall0:('REFUSE','QUOTA_EXCEEDED'); control passes
RESULT: CONFIRMED …
```

**Fix:**
- Restate SPEC-06:69 as the registry formulas, or point to the registry without restating it.
- Add a discriminating checkpoint vector.
- State in PROFILE-agent-v1 that the `starts` unit now also counts checkpoints.

### E-02 (HIGH): F-31(b) multi-capability `session.quotas` bypass persists

**Anchors:**
- SPEC-06:195: "plus `session` whenever mirrored in `session.quotas` **AND any additional applicable `session.quotas` entry matching `target` … even when the matched capability itself declares no quotas (`D24-FIX-12` / `F-31`)**".
- CHANGELOG:21 claims this is enforced.
- The reference (:19593-19615) skips any session quota whose `(kind, resource, unit)` also appears on another capability.

**Scenario:**
- Fixture: the published F-31 builder, with the grant given two `mail/read` capabilities on `mailbox:id/alice:work`:
  - cap[0]: `where folder eq "Vault"`, count/reads quota on the target, max 5;
  - cap[1]: `where folder eq "Invoices"`, no quota.
- The session opens with `session.quotas = [count/reads on the target, max 1]`. Three bearer uses read folder "Invoices".
- **Text:** the second and third uses are `QUOTA_EXCEEDED`.
- **Reference:** three ADMITs and zero `session-use` journal entries, the same result as the red-team PoC.
- The published vector `d24-fix12-f31-session-quotas-cap-enforced-refuse` (row 3179) has a single capability. It also passes on the draft.23 reference (read-only run against the prior audit clone).
- **Impact:** a leaked bearer token exceeds the session's self-declared cap without limit. The grant's own authority (cap[1] has no quota) is not exceeded.

**PoC:** `poc_session_quota_multicap_bypass.py`

```
(2) two-capability copy wanting the SPEC-06:195 outcome -> ('REFUSE',"SESSION_STEP_MISMATCH:use-2:('ADMIT', None)")
    direct run: uses=[('ADMIT',None,0)]*3, session-use entries=0
    diagnostic: published F-31 vector on the draft.23 reference -> ('ADMIT', None)
RESULT: CONFIRMED …
```

**Fix:**
- Debit every applicable session quota regardless of which capability matched: drop the `other_cap_3tuples` exclusion.
- Define what "applicable" means for count quotas on resources other than the target.
- Add a two-capability vector.

### E-03 (HIGH): the F-27 Step 5.5 no-closure-before-auth rule is unpinned by vectors

This extends the lead's PoC (`lead/poc_d24_hardening_unpinned_by_vectors.py`, patch 1: with the check disabled the portable NDJSON stays byte-identical at `7e6c63f7…`).

**Anchors:**
- SPEC-06:146: "strictly **after** caller signature/key authentication succeeds … (recording durable `SEAL_SPENT` closure only post-auth …)".
- SPEC-06:204: no request-triggered journal write before authentication, at any entry point.
- CHANGELOG:21: "non-vacuous 8-entrypoint zero-write vectors (`F-27`, `M-7`)".
- Reference: the check `_backing_grant_preauth_ok` is passed as the `allow_persist_closures` callback at :16565 (invocation) and :18520 (session open).

**Scenario:**
- Base: `d16-q5-name-recipient-spent-auth-seal-refuse` (row 1596), the only invocation row with a named recipient whose auth seal is spent. It returns `SEAL_SPENT` and writes one `closure:seal`.
- Copy: the same case with the root grant re-signed by an unauthorized key (payload and grant_id unchanged, wire-valid), plus `expect_zero_closures` / `expect_zero_writes`.
  - With the check intact: `SEAL_SPENT`, zero journal appends.
  - With the check disabled: `UNEXPECTED_CLOSURES:1`. A closure is written and the CAS advances for an unauthenticated grant.
- None of the 34 published named-recipient units uses a forged or foreign-executor grant, and none asserts `expect_zero_*`.
- A Go/Rust build that reintroduces the F-27 pre-auth CAS-exhaustion exploit therefore still qualifies at 100%.
- Sibling: the prior draft.23 PoC still finds no discriminating zero-write vector for `verify_termination`.

**PoC:** `poc_f27_named_recipient_gate_unpinned.py` → `RESULT: CONFIRMED …`

**Fix:**
- Publish this copy and its `verify_session_open` twin with `expect_zero_*` set.
- Add a foreign-executor variant and a `verify_termination` zero-write vector.
- Correct the CHANGELOG claim.

### E-04 (MEDIUM): zero-debit `halt` still floods the journal (sibling of F-42)

**Anchors:**
- PROFILE-agent-v1:106: "(metering `checkpoint` to prevent zero-debit journal flooding …); emergency … `halt` reserves **`0`** units …".
- registry/constraints.json:75, :87.

**Scenario (12a fixture):**
- A start and a checkpoint use up `starts` 2/2; a second checkpoint is refused `QUOTA_EXCEEDED`.
- Then 40 halts with fresh nonces all ADMIT, and each appends exactly one `reservation` entry, with a CAS advance each time.
- Nothing bounds halts. The draft.24 change closed the exact F-42 checkpoint PoC but not this path. Only an authorized grantee can do this.

**PoC:** `poc_halt_zero_debit_flood.py` → `RESULT: CONFIRMED … 40/40 zero-debit halts are admitted, each appending a reservation entry`

**Fix:** bound halts by one of:
- making halt idempotent per (grant, target, slot);
- adding a separate halts count;
- rate-limiting halts;
- or dropping the flooding rationale from PROFILE-agent-v1:106.

### E-05 (MEDIUM): migration watermark key arity split (lead request 1)

**Anchors:**
- **6 components:** SPEC-06:212 and SPEC-07:43 ("per-`(holder_name, holder_registration, service_type, label, source_name, source_registration)`"), the `MigrationAppliedSeed` schema description, the `migration-applied` body schema, and the reference key (:19920-19925).
- **4 components:**
  - RUNNERS:181 "per-`(holder, service_type, label, source_name)`";
  - RUNNERS:267 "per-`(holder_name, service_type, label, source_name)`";
  - RUNNERS:107's seed field list (no registrations);
  - ADR-032:33 (informative).

**Scenario:**
- Base: the positive `d21-fix28-migration-activate-full-admit` (row 2882, live source position 20). The journal seed gets a watermark at position 1000 for the same holder name, service, label and source, but under a different holder registration (a re-registered name).
  - Reference and SPEC: ADMIT.
  - RUNNERS 4-component key: `SERVICE_MIGRATION_INVALID`.
- Control: the same seed with matching registrations gives `SERVICE_MIGRATION_INVALID`.
- A seed shaped as RUNNERS:107 describes (no registrations) is applied to every registration through an undocumented "legacy seed" fallback (:19926-19928).
- No vector covers re-registration.

**PoC:** `poc_migration_watermark_key_arity.py` → `RESULT: CONFIRMED …`

**Fix:**
- Use the 6-component key everywhere.
- Either define seeds without registrations or forbid them.
- Add a re-registration vector and a same-registration repeated-position vector.

### E-06 (MEDIUM): D24-FIX-11 verdict and termination rules are not pinned by vectors

**Anchors:**
- SPEC-05:71: arbiter keys must be disjoint from ward parties' guardian `link.grant` keys.
- SPEC-05:72: a named party may terminate with its live rotated `link.grant`; retired keys are refused.
- SPEC-05:85: the moderator key must be disjoint from every party's signing keys (`WIRE_SIGNATURE`).

**Scenario:** each of three reference checks was disabled in memory, one at a time:
- V1: moderator key must not be a party key (verdict);
- V2: termination under a live rotated key;
- V3: ward-guardian keys excluded from the arbiter role.

With each one disabled:
- all 54 published `verdict` and `termination` cases still pass (those runners are the only callers of these functions);
- the R23-3 poc_24 probe flips:
  - V1: a verdict with a party as moderator goes from REFUSE `WIRE_SIGNATURE` to ADMIT;
  - V2: termination with the live key goes from ADMIT to REFUSE (a liveness rule).

V3 is shown unpinned only by disabling the code. The red-team ward fixture now stops earlier at `ORIGIN_UNVERIFIED`.

**PoC:** `poc_f24_contract_hardening_unpinned.py` → `RESULT: CONFIRMED …`

**Fix:** add three vectors:
- a party key used as moderator → `WIRE_SIGNATURE`;
- termination with the rotated live key → ADMIT, and with the retired key → `WIRE_SIGNATURE`;
- a ward-guardian key as arbiter, with the origin bundle supplied → `WIRE_SIGNATURE`.

### E-07 (MEDIUM): an unstated `ceiling == 0` rule refuses a 0-debit halt

**Anchors:**
- Reference: `if ceiling == 0 or used + reserve_amt > ceiling:` (:16860; bearer path :19648, :19681).
- SPEC-06:69 uses `used + reserve <= ceiling` and `max(0, root_cap - pool_max)`.
- PROFILE:106 says halt "is never bricked when … start quotas are already exhausted".
- The schema allows a quota `max` of "0".

**Scenario:**
- 12a fixture with grant quotas `seconds` max "0" and `starts` max "0" (a halt-only grant):
  - the reference refuses the halt with `QUOTA_EXCEEDED`;
  - text and registry give 0 + 0 ≤ 0, i.e. ADMIT;
  - control with max 100/1 ADMITs.
- Derived from the code, not run: a direct halt by a delegating root whose `delegate.pools` absorb the whole cap (own ceiling 0) is refused the same way.
- No vector covers this either way.

**PoC:** `poc_zero_ceiling_halt_refused.py` → `RESULT: CONFIRMED …`

**Fix:** drop `ceiling == 0`, or make it normative with a halt exception; add a vector.

### E-08 (LOW): journal continuity code when the external witness is ahead

**Anchors:**
- SPEC-06:215 (4)(6): a witness `pos` strictly ahead of the local store → `JOURNAL_FENCED`.
- The reference's `check_continuity()` (:1261-1294) has no such branch and returns `JOURNAL_LOST`; only `append()` (:1470) returns `JOURNAL_FENCED`.

**Scenario:**
- Positive case `d24-fix01-agent-tool-no-resource-path-admit`, plus a seeded `external_witness` one position ahead (same journal id, scope and token):
  - reference: `JOURNAL_LOST`;
  - text: `JOURNAL_FENCED`.
- The append-path row `d19-mc1-cas-ew-pos-ahead` correctly gives `JOURNAL_FENCED`.

**PoC:** `poc_continuity_witness_ahead_code.py` → CONFIRMED

**Fix:** add the witness-ahead branch to `check_continuity()`, or limit (4)(6) to `append()`; add a vector.

### E-09 (LOW): session-close +3600 exemption still unvectored (residual of prior E-06)

**Anchors:** SPEC-06:182 ("`op == "close"` exempt from the `exp <= decision_now + 3600` ceiling"); SPEC-06:189.

**Scenario:**
- `d24-fix12-m10-session-close-after-expiry-plus3600-admit` (row 3176) closes an expired session with `exp = now + 300`, so it never tests the exemption its name refers to.
- The prior draft.23 PoC still reports no vector for `close_exempt`.

**PoC:** `prior_d23_E/poc_session_close_clock_unvectored.py` → CONFIRMED

**Fix:** add a close with `exp = now + 3601` expecting ADMIT; rename the existing vector.

## 4. Prior-finding regression

| Draft.23 ID | Status | Evidence |
|---|---|---|
| R23-6 BLK-1 = prior E-01 | FIXED | `check_d24fix01_raw_payload.py`; PROFILE:50; RUNNERS:81 |
| Prior E-02 (null-scope append) | FIXED | SPEC-06:204/:213 "direct `append()` … MUST refuse `JOURNAL_LOST`"; RUNNERS:96 |
| Prior E-03 (policy-apply precedence) | FIXED | SPEC-03:193; RUNNERS:176/:225 |
| Prior E-04 (zero-write vectors) | PARTLY | 5 discriminating M-7 vectors added. `verify_termination` still has none; the Step 5.5 path is unpinned (E-03) |
| Prior E-05 (WIRE_MEMBER vs JOURNAL_LOST) | FIXED | SPEC-06:212 |
| Prior E-06 (session clock) | PARTLY | Clock-skew and extend +3601 vectors added; close +3600 still missing (E-09) |
| Prior E-07 (M-16 quotas) | PARTLY | Duration, `blocks:10` rollover and halt are now vectored. Still missing: a `sec:` bucket and an ADMIT of a direct delegating root |
| Prior E-08 (M-17) | PARTLY | Watermark label pinned (row 3183). T_ref fallback and the `#` ban were not re-verified |
| Prior E-09 / E-10 / E-11 / E-13 | FIXED | SPEC-07:30; SPEC-06:187-189; RUNNERS:96; SPEC-06:216 |
| Prior E-12 | N/A | Draft.23 CHANGELOG wording kept by design (L-7 deferral) |
| F-06, F-07, F-25, F-26, F-28, F-29, F-30, F-33, F-34, F-35, F-38 | FIXED | Reruns in `poc_run.log` (F-07: all 23 draft.23 exploit asserts flipped); rows cited above |
| F-24 | PARTLY | Reference fixed; row 3166 pins the one-key self-contract case. The rest is unpinned (E-06) |
| F-27 | PARTLY | Reference writes 0 pre-auth closures; no vector (E-03) |
| F-31 | PARTLY | (a) fixed by reordering writes; (c) fixed in text (SPEC-06:190); **(b) NOT FIXED (E-02)** |
| F-32 | PARTLY | 7a/7b/7c fixed (rows 3180-3182, SPEC-07). 7d: key arity split (E-05) |
| F-42 | PARTLY | 12b/12c/12d fixed. 12a: SPEC-06:69 stale (E-01) and halt still floods (E-04) |

## 5. Notes (unconfirmed)

1. **Row 3195 (`m7-preauth-zero-write-issuer-role`: `CRED_ISSUER_CLOSED` before `WIRE_SIGNATURE`).**
   - Only SPEC-06:156 (Step 7c, role `grant`) supports this order.
   - RUNNERS §3.3 has no `verify_issuer_role_at_height` row, and SPEC-05:142 lists `WIRE_SIGNATURE` before "+ 0x0b compromise check".
   - The draft.23 Go peer diverged; both draft.24 peers matched canonical.
2. **trace-01 / RUNNERS:342.** It still persists a grant-keyed `SEAL_SPENT` closure for a revocable seal, while SPEC-06:163 now keys these by seal. The data is consistent with RUNNERS and harmless for this trace.
3. **`executor_ref` closure deferral.** The reference defers the Step 10c closure for `executor_ref` grants behind a provider-name-only check (:18001-18021); the text writes at 10c. This only changes the write count, and no vector covers it.
4. **Parallel M4 (schema check only).** RUNNERS:81 omits `multi_step_journal`. `MultiStepJournalStep` has no `raw_message_hex`, and `SiblingRowStep` has only the input/path fields.
5. **Semantic shift for old grants.** Since the `starts` unit now counts checkpoints, a draft.23-era grant with `starts` max 1 refuses its first checkpoint.

## 6. Files created

All under `audit-artifacts/draft24-cold-pre-rc1/work/E-grants-journal-contracts/`:

- **Helper:** `e24common.py`
- **Finding PoCs:** `poc_spec06_quota_binding_stale.py` (E-01), `poc_session_quota_multicap_bypass.py` (E-02), `poc_f27_named_recipient_gate_unpinned.py` (E-03), `poc_halt_zero_debit_flood.py` (E-04), `poc_migration_watermark_key_arity.py` (E-05), `poc_f24_contract_hardening_unpinned.py` (E-06), `poc_zero_ceiling_halt_refused.py` (E-07), `poc_continuity_witness_ahead_code.py` (E-08)
- **Clean check:** `check_d24fix01_raw_payload.py`
- **Copied draft.23 slice-E PoCs:** `prior_d23_E/` (E-09 uses `poc_session_close_clock_unvectored.py`)
- **R23-3 red-team PoCs:** `redteam_r23_3/` (16 files, `REPO_ROOT` set to cwd; `poc_25_rawfix.py` and `poc_33_realkey.py` adapted) and `redteam_r23_3/softrun.py`
- **Runner and log:** `run_all.py`, `poc_run.log`

`poc_session_quota_multicap_bypass.py` also runs an optional, read-only diagnostic against the draft.23 audit clone at `/home/agent/seallink-spec-d23-cold-cc2b6a85`; its result does not affect the CONFIRMED line.
