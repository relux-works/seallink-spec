# Slice P1 — disputed wire/auth rows (SealLink `v1.0.0-draft.25` @ `93eb597`, tree `a974ab2e`)

Scope: the peer-disputed rows S1:1212, S1:1216 (Rust fails) and S1:1235 (Go and Rust fail), the two mechanisms behind them (`JournalSeed.nonces` keying; the `raw_wire` `allow_untyped` / untyped-clause path), and a sweep of every other row that depends on either mechanism. Method: text first (41-file corpus), then the reference (`tools/seallink_verifier.py`, `build_security_suite.execute_security_case`). Single-field probes go through the unmodified reference; mutants are patched in memory only (`p1common.load_patched_reference`). The checkout was never modified. Python 3.12.16 venv, `-P -s`.

**Result: 2 BLOCKER, 1 HIGH, 3 MEDIUM.** All three disputed rows are text/reference contradictions. The peers are right under the text: Rust on 1212/1216, Go and Rust on 1235. The fixtures encode rules that only the reference applies.

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| **P1-01** | BLOCKER (a) | `JournalSeed.nonces`: RUNNERS says `{scope: nonce}`, but the reference reads the key as a bare, scope-less nonce. S1:1212/S1:1216 refuse only under the reference's reading. | RUNNERS.md:103; SPEC-03:183, :190; runner-contract.schema.json:266; seallink_verifier.py:1144-1145, :4952-4953, :5190-5191, :5404, :17229-17231, :19105 | `poc_nonce_seed_key_semantics.py` |
| **P1-02** | BLOCKER (a) | S1:1235 ADMIT rests on an unstated `allow_untyped` bypass of Steps 6/7/7b/8 that admits any root without a `type`. The text requires `WIRE_TYPE`. | RUNNERS.md:206; SPEC-01:21, :213; contract.schema.json:9, :31; seallink_verifier.py:2302-2304, :27954 | `poc_untyped_clause_step6_bypass.py` |
| **P1-03** | HIGH | Durable auth-nonce consumption is unpinned. The scoped `("auth", nonce)` journal check (both entry points) and the `used` check (auth_upgrade) can be removed with 0 canonical rows changing. D25-FIX-16's 1212/1216 pin only the legacy seed fallback. | SPEC-03:183, :190; CHANGELOG.md:25; seallink_verifier.py:4950, :4952 (challenge), :5178, :5190 (upgrade) | `poc_auth_scoped_nonce_unpinned.py` |
| P1-04 | MEDIUM | S3:617 (session-open: missing leaf before nonce) isolates the check order only under the reference's bare-key reading. Under RUNNERS:103 its seed is inert, so the order mutant survives. | SPEC-06:179; RUNNERS.md:103; seallink_verifier.py:19102-19106 | `poc_session_nonce_order_row_text_inert.py` |
| P1-05 | MEDIUM | The untyped-ClauseObject LF exception is gated by object shape in SPEC-01:21 but by a flag in RUNNERS:206 and the reference. S1:1237 gives `WIRE_STRING` only under RUNNERS (SPEC-01 alone gives `WIRE_TYPE`). | SPEC-01:21, :211; RUNNERS.md:206, :282 | `poc_clause_lf_exception_flag_vs_shape.py` |
| P1-06 | MEDIUM | The `kind:"nonce"` scopes `invocation`/`assent`/`session-open` have no stated semantics. The reference applies `("invocation", n)` to every grant and never consults `assent`/`session-open`. | invocation.schema.json:693; SPEC-06:84, :69, :179; seallink_verifier.py:1604, :17230 | `poc_nonce_entry_scope_semantics_unstated.py` |

---

## P1-01 (BLOCKER a) — `JournalSeed.nonces` key/value semantics: text ≠ reference; S1:1212 and S1:1216 encode the reference's reading

**Text**
- RUNNERS.md:103: "`nonces`: map `{ "<scope>": Hex64 }` (for invocations, `<scope>` is `leaf_grant_id`; for non-invocation scopes, `"auth"` / `"owner-command"`)". RUNNERS.md:104 contrasts this with `auth_nonces`, which is "keyed strictly by **bare `Hex64` nonce**".
- SPEC-03:183, Step (5): "stored nonce exists and unused with exact `purpose` …, not in `journal.nonces`".
- SPEC-03:190, Step (12): "append the auth `nonce` entry (`scope: "auth"`)". SPEC-03:178 makes nonces purpose-scoped. SPEC-06:84 scopes invocation nonces "per **`(leaf_grant_id, nonce)`** so one grant's nonce cannot brick an unrelated grant".
- runner-contract.schema.json:266: `nonces = {"type":"object","additionalProperties":Hex64}` with no `propertyNames`. Both encodings validate (`check_journalseed_schema.log`: `{"auth": <hex64>}` valid, `{<hex64>: <hex64>}` valid). All 1286 JournalSeeds in the vectors validate.

**Reference**
- Loader (seallink_verifier.py:1144-1145): `for k, v in cfg.get("nonces", {}).items(): j.nonces[k] = v`. Seed keys are stored as bare strings.
- Live entries (seallink_verifier.py:1603-1605) are stored as `(scope, nonce)` tuples.
- Consumers look the request nonce up as a bare key:
  - `verify_auth_challenge` :4952-4953 and `verify_auth_upgrade` :5190-5191: `("auth", nonce) in journal.nonces or nonce in journal.nonces`;
  - owner_command :5404;
  - invocation :17229-17231 (bare key, value compared with `invocation_id`);
  - session-open :19105.
- So the reference looks up by key, not value, and the bare key is scope-less: a seeded nonce counts as consumed in every scope. The value is ignored, except as the invocation idempotency comparator. A RUNNERS-literal key such as `"auth"` is never matched.
- Peers:
  - Rust follows the text: `rust-runner/src/journal.rs:296-305` stores `(scope = key, nonce = value)`.
  - Go invented a third reading. `go-runner/journal_seed.go:166-175` marks an issued auth nonce used if it appears as a key of `nonces`. Any string-valued entry sets `unscopedNonceSeed` (`:88-108`), which makes invocation and session-open refuse `JOURNAL_LOST` (`journal_commit.go:253`, `modules_session.go:380`). This is from code reading; Go was not run.

**Fixtures**
- S1:1212: `journal.nonces = {a5d79cc4…(request nonce): a34ec237…}` and `auth_nonces[a5d7…].used = false`.
- S1:1216: likewise, `{e437d06e…: b8a106b6…}`.
- Under RUNNERS:103 each seed records nonce `a34e…` (or `b8a1…`) as consumed in a 64-hex scope `a5d7…` (the leaf_grant_id position). Nothing is recorded for scope `"auth"`.

**PoC (`poc_nonce_seed_key_semantics.log`)**: single-field probes through the reference. 1212 and 1216 give identical results:
```
published {nonce: digest}                                   -> ('REFUSE', 'AUTH_CHALLENGE_INVALID')
{"auth": nonce}   [RUNNERS:103 literal = Rust fix]          -> ('ADMIT', None)        <- verdict flips
nonces removed    [text-literal view of published seed]     -> ('ADMIT', None)
{<other 64-hex scope>: nonce}  [nonce as value]             -> ('ADMIT', None)
{"owner-command": nonce}                                    -> ('ADMIT', None)
auth_nonces[n].used=true, nonces removed                    -> ('REFUSE', 'AUTH_CHALLENGE_INVALID')
initial_entries [nonce{scope:"auth"}], nonces removed       -> ('REFUSE', 'AUTH_CHALLENGE_INVALID')
initial_entries [nonce{scope:"invocation"}]                 -> ('ADMIT', None)
owner_command S1:15 + {"owner-command": nonce} [RUNNERS]    -> ('ADMIT', None)   ({nonce: x} -> INVOKE_REPLAY)
invocation  S3:90  + {leaf_grant_id: nonce}    [RUNNERS]    -> ('ADMIT', None)   ({nonce: other_inv} -> INVOKE_REPLAY)
RESULT: CONFIRMED
```

**Adjudication**
- A text-literal verifier must output **ADMIT** for both rows. The `auth_nonces` record exists, is unused and has the right purpose. No consumption is recorded for scope `"auth"`. With `nonces` removed, the reference itself ADMITs.
- Rust's output is correct under the text. Rust's proposed fix (`{"auth": nonce}`) is ignored by the reference, which then ADMITs.
- Classification: the text and the reference contradict each other (RUNNERS:103 vs. the loader at :1144-1145 plus the bare-key lookups), and the fixtures are written to the reference's unstated reading. This is a BLOCKER (a): an independent implementation fails 2 canonical rows.
- Only 3 rows in all 11 suites seed `nonces`: S1:1212, S1:1216 and S3:617 (P1-04). Traces, the matrix and the direct suites seed none.

**Security consequence, in both directions**
- **Text → reference.** Replay state written per RUNNERS is silently ignored, so the reference ADMITs replays: auth_challenge, auth_upgrade, owner_command and invocation (PoC). This is limited to the harness, since JournalSeed is the runner ABI. It does mean the reference cannot be checked against text-conformant replay fixtures.
- **Reference reading.** A bare seeded nonce blocks every scope. This is cross-scope blocking that fails closed (availability only, seed-only). It contradicts the purpose- and grant-scoping in SPEC-03:178 and SPEC-06:84.
- **Live path.** Tuple-keyed, with no cross-scope effect: a nonce consumed under `invocation` or `owner-command` does not block auth, and vice versa (probes `ie_inv` and the P1-06 `scope=auth` probe both ADMIT). However, the scoped auth check itself is unpinned (P1-03).

**Minimal fix.** (A) is preferred; it also closes P1-03 for the tuple path and P1-04.
- **(A) Fixture fix.** In S1:1212/S1:1216, replace `journal.nonces` with the schema-typed `initial_entries:[{"kind":"nonce","body":{"scope":"auth","nonce":<request nonce>,"invocation_id":<hex64>,"expires_at":<payload.expires_at>}}]`. The reference still REFUSEs `AUTH_CHALLENGE_INVALID` (PoC), and every reading agrees. Give S3:617 a grant-scoped entry for the `proof_path` leaf (e.g. a `reservation`). Then either delete `JournalSeed.nonces` or rewrite RUNNERS:103 to match the loader.
- **(B) Text-only fix (0 NDJSON bytes change).** Rewrite RUNNERS:103 as "`nonces`: legacy scope-less index `{ "<nonce Hex64>": "<invocation_id Hex64>" }`; a listed nonce is consumed in every scope (`auth`, `owner-command`, `session-open`; invocation unless value == `invocation_id`)". Add `propertyNames: Hex64` to the schema. Rust must then change its loader, and P1-03 stays open.

## P1-02 (BLOCKER a) — S1:1235 `d25m-g-wire-untyped-clause-exact3-admit`: ADMIT relies on an unstated Step-6/7/8 bypass

**Text**
- RUNNERS.md:206 (`raw_wire`): "full `SPEC-01 §7` Steps 1–10 (passing `allow_untyped` [default `false`] to enable standalone untyped `ClauseObject` LF-in-`text` handling)". The flag scopes only the Step 4d LF exception.
- SPEC-01:21 (SL-WIRE-005) defines that LF exception.
- SPEC-01:213, Step 6: "Any missing, non-string, unregistered, or unexpected `type` refuses **`WIRE_TYPE`**", with no exception.
- Even a "validate as ClauseObject" reading refuses the fixture. `machine_terms: {}` violates contract.schema.json:9 (`"required": ["capabilities"]`) via :31; jsonschema reports `'capabilities' is a required property`.
- Corpus search: "untyped" occurs only at SPEC-01:21 and RUNNERS:206. No file states that `allow_untyped` skips Step 6.

**Reference**
- `verify_wire_bytes` (seallink_verifier.py:2302-2304): `if obj_type is None: if not allow_untyped: return False, "WIRE_TYPE"`. When the flag is set, a root without a `type` skips Steps 6, 7, 7b and 8 (no registry, size, module or schema checks) and goes straight to 9a/9b.
- The self-test at :27954 asserts this with a schema-invalid `machine_terms: {"kind":"x"}`.
- No production caller passes `allow_untyped=True`. The only callers are the `build_security_suite.py:398-410` `raw_wire` runner and that self-test. Production disclosed-clause validation applies the `ClauseObject` schema (:17960), so there is no production bypass.

**PoC (`poc_untyped_clause_step6_bypass.log`)**
```
S1:1235 {"machine_terms":{},"text":"a\nb","title":"T"} allow_untyped=true   -> ('ADMIT', None)
S1:1236 (unsorted control)                                                  -> ('REFUSE', 'WIRE_NOT_CANONICAL')
allow_untyped=false                                                         -> ('REFUSE', 'WIRE_STRING')
text 'a\nb' -> 'ab' (no LF: the LF exception is not exercised)              -> ('ADMIT', None)
root {"foo":"bar"}                                                          -> ('ADMIT', None)
root {"machine_terms":{"x":1},"text":"ab"}                                  -> ('ADMIT', None)
root {"evil":"a\nb"}                                                        -> ('REFUSE', 'WIRE_STRING')
ClauseObject schema on fixture object: ["'capabilities' is a required property"]
patched reference (bypass removed): 228 raw_wire rows; only S1:1235 changes -> REFUSE/WIRE_TYPE (= Go and Rust)
RESULT: CONFIRMED
```

**Adjudication**
- A text-literal verifier must output **REFUSE/WIRE_TYPE**: Step 4d passes under the flag, Step 5 is canonical, and Step 6 finds no type. This is what Go and Rust emit.
- The row is a fixture defect resting on an unstated reference rule. That rule is broader than any reading of the text: it admits `{"foo":"bar"}`.
- Classification: BLOCKER (a); 2/2 independent implementations fail.
- The adjacent control S1:1236 and the other `allow_untyped` rows (S1:1156, S1:1277) refuse at Step 4d or Step 5, before Step 6. They match the text, and the peers pass them legitimately.

**Minimal fix**
- **(A) Preferred.** Set S1:1235 to REFUSE/WIRE_TYPE and rename it. In the reference, change :2302-2304 to `if obj_type is None: return False, "WIRE_TYPE"` and update the self-test at :27954. The PoC shows no other row changes.
- **(B) To keep a positive syntax-only check.** RUNNERS:206 must state that `allow_untyped=true` validates a root without a type against `contract.schema.json#/$defs/ClauseObject` in place of Steps 6–8. The reference must restrict the bypass to that case. The fixture needs a valid `machine_terms` or none.

## P1-03 (HIGH) — durable auth-nonce consumption is unpinned; D25-FIX-16's 1212/1216 pin only the scope-less seed fallback

**Text**
- SPEC-03:183 requires the nonce to be "unused" and "not in `journal.nonces`".
- SPEC-03:190 appends `nonce{scope:"auth"}`; the reference writes it as `("auth", n)` (:5108-5116, materialised at :1605).
- The CHANGELOG.md:25 D25-FIX-16 note for S1:1212 reads "auth_challenge rejects nonce already recorded in journal.nonces".

**PoC (`poc_auth_scoped_nonce_unpinned.log`)**: in-memory mutants over all 137 canonical rows that drive `verify_auth_challenge` / `verify_auth_upgrade`, across 3 shards, including multi_step and the matrix.
```
M_tuple (drop ("auth", nonce) check in both)              killed 0
M_upg   (M_tuple + drop rec.used in auth_upgrade)          killed 0
M_bare  (drop the bare seed fallback)                      killed 2: S1:1212, S1:1216
S1:1212/1216 rewritten with initial_entries[nonce{scope:"auth"}]: reference REFUSE; M_tuple ADMIT (killed)
S3:349 d14-b11 auth-upgrade replay WITHOUT its replay_restart step: reference ADMIT(row passes); M_upg -> MSJ_MISMATCH (same-process replay ADMITted)
```
- In the published S3:349, the replay after `replay_restart` refuses only because the rebuilt journal has an empty `auth_nonces` store. It refuses as an unknown nonce, never as a consumed one, even though SPEC-03:178 says the issuance record is stored "durably".
- `used` is pinned for auth_challenge alone, by matrix `AUTH_CHALLENGE_INVALID` (`used: true`).
- Consequently, an implementation with no live consumption check on auth_upgrade, and no scoped journal check on auth_challenge, passes every canonical row.
- Fix: rewrite per P1-01(A); that pins the tuple check. Add a same-process auth_upgrade double-submit (S3:349 minus `replay_restart`) and a `used: true` auth_upgrade row.

## P1-04 (MEDIUM) — S3:617 `d19-mc6-so-missing-leaf-grant-before-nonce-refuse` is non-isolating under the text

- SPEC-06:179 orders the checks: "`proof_path` lookup (missing … -> `SESSION_INVALID`), per-grant `(grant_id, nonce)` replay".
- Seed `{c301…(request nonce): f14e…}`: the key is not the leaf grant (`0487…`), and the value is not the request nonce.
- PoC: mutant M (nonce check moved before the grant lookup):
  - published seed: REFUSE `SESSION_STEP_MISMATCH:…INVOKE_REPLAY` (killed);
  - seed removed, i.e. the RUNNERS:103 meaning: ADMIT (survives);
  - `{leaf: nonce}`: ADMIT (survives).
- Rust passes this row whatever its check order. Go (by code reading) would catch a reordering only through its own unstated `JOURNAL_LOST` poison (`modules_session.go:380`).
- Fix: part of P1-01(A), a grant-scoped entry for the leaf.

## P1-05 (MEDIUM) — untyped-ClauseObject LF exception: shape-gated (SPEC-01:21) vs flag-gated (RUNNERS:206, reference)

- SPEC-01:21 grants the exception to any root with no `type`, no `payload`, and keys ⊆ {text, title, machine_terms}. It sets no caller or context condition, and Step 4d (:211) applies it unconditionally.
- RUNNERS:206 and the reference enable it only when `allow_untyped=true`. The reference's Steps 1–5 (`jcs_validate`, the `jcs_positive` path at RUNNERS:282) never grant it.
- PoC on S1:1237 `{"text":"a\nb"}` with `allow_untyped=false` (expected WIRE_STRING):
  - reference: WIRE_STRING;
  - SPEC-01-only reading: WIRE_TYPE;
  - Steps 1–5: reference refuses, SPEC-01:21 says PASS.
- Both peers follow RUNNERS, so no row fails today. Outside the harness, the refusal code depends on which document a verifier reads.
- Fix: SPEC-01:21 should say the exception applies only where the caller validates a standalone ClauseObject (commitment preimage, disclosed clause, `raw_wire` with `allow_untyped=true`), otherwise WIRE_STRING. Rename S1:1237: it says "typed", but the object is untyped.

## P1-06 (MEDIUM) — `kind:"nonce"` scope values without semantics

- invocation.schema.json:693 lists the scope enum {invocation, auth, assent, owner-command, session-open}. The body has no `grant_id`.
- The corpus gives semantics only to `auth` (SPEC-03:190) and `owner-command` (SPEC-03:202, SPEC-07:75).
- SPEC-06:69 puts invocation nonces in `reservation` (grant_id, nonce), and SPEC-06:179 says session-open writes no `nonce` entry.
- The reference keys schema-valid `nonce{scope:"invocation"}` entries as `("invocation", n)` (:1604) and refuses that nonce on every grant (:17230). It never reads `assent`/`session-open` nonce entries.
- PoC on S3:90:
  - plus a persisted `nonce{scope:"invocation"}` for another invocation_id: INVOKE_REPLAY;
  - the same entry with scope `"auth"`: ADMIT.
- This contradicts the per-grant intent of SPEC-06:84. It fails closed, and no flow in the text writes such entries.
- Fix: state the matching rule per scope, or drop `invocation`/`assent`/`session-open` from the enum.

---

## Verified clean
- **Raw wire.** All 228 `raw_wire` rows in S1–S3 match the reference. The `allow_untyped` rows are S1:1156, 1235, 1236, 1277 (true) and S1:1237 (false). Only S1:1235 depends on the Step-6 bypass; removing it changes 1/228. S1:1156, 1236 and 1277 are consistent with the text (refusals at Step 4d or 5, before Step 6), and Go and Rust pass them.
- **Direct suites.** wire-jcs-and-hashes `jcs_positive` (5) and `jcs_negative` (38) contain no untyped-clause LF item. `neg-lf-in-untyped-terms-text` → WIRE_STRING is consistent, since `terms_text` is not a clause key. The `clause_commitment` golden has no LF. constraints-and-schemas and the trace/ledger suites have 0 `allow_untyped`/`nonces` fields.
- **`d25m-d-*` auth rows.** S1:1208–1211, 1213–1215 and 1217–1221 (and the oc/st/na/verdict d25m-d rows) do not seed `nonces`. The auth rows seed `auth_nonces` with `used:false`, and their refusals (FENCED, stale, NAME_NOT_FOUND, MANIFEST_UNAVAILABLE, account mismatch, SEAL_SPENT, bare host) come from other steps. None depends on the keying dispute.
- **Auth row census.** 134 auth rows in the shards; 0 use `used:true`. Matrix `AUTH_CHALLENGE_INVALID` (`used:true`) pins the challenge `used` check.
- **Live journal nonce scoping is tuple-keyed.** Probes: a nonce in `invocation` scope does not block auth, and an `auth` entry does not block invocation. Owner-command durable replay across restart (S3 `d14-b11-owner-command-durable-nonce-replay-across-restart`) passes via `("owner-command", n)`.
- **JournalSeed schema.** 1286/1286 JournalSeeds in S1–S3 and the matrix validate against the closed JournalSeed schema (`check_journalseed_schema.log`).
- **No production `allow_untyped=True` caller.** Production disclosed clauses are schema-validated as `ClauseObject` (:17960).
- **Wire precedence.** 19/19 two-fault probes still match the text's first failing step (draft.24 H check re-run).

## Draft.24 carry-over (this area)
- **H `check_wire_precedence.py` (verified-clean).** Still clean: 19/19 (`d24_carryover/check_wire_precedence.log`).
- **H-6 / H-02 `poc_spec03_auth_precedence.py`: fixed.**
  - The d24 PoC's draft.24 text anchors no longer exist, and its "text" column is stale.
  - `d24_carryover/reeval_H6_draft25_order.py` re-scores the 9 two-fault probes against the draft.25 numbered order (SPEC-03:179-190 and :202): 0/9 diverge, NOT-CONFIRMED. P8/P9 now resolve at Step 1 (9b.4), P7 at Step 6, and P1–P3 at auth before the ward gate.
- **E3-03 JournalSeed contract (prior_d23_E `poc_r21_journalseed_contract`).** Schema conformance still holds (1286/1286). The `nonces` format line it quoted (RUNNERS:103) is now contradicted by the new D25-FIX-16 vectors → P1-01 (new in draft.25).
- **Draft.24 had no rows exercising the disputed mechanisms.** S1:1212/1216/1235/1236 and S1:1156 are new in draft.25. Only S3:617 seeded `nonces` in draft.24.

## Reproduction
```
P=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python
W=/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/P1-disputed-wire-auth
bash $W/run_all.sh /home/agent/seallink-spec-d25-cold-1fd89b-p1 $P      # all PoCs + checks, sequential, ~70 s
$P -P -s $W/poc_nonce_seed_key_semantics.py [checkout]                  # P1-01
$P -P -s $W/poc_untyped_clause_step6_bypass.py [checkout]               # P1-02
$P -P -s $W/poc_auth_scoped_nonce_unpinned.py [checkout]                # P1-03
$P -P -s $W/poc_session_nonce_order_row_text_inert.py [checkout]        # P1-04
$P -P -s $W/poc_clause_lf_exception_flag_vs_shape.py [checkout]         # P1-05
$P -P -s $W/poc_nonce_entry_scope_semantics_unstated.py [checkout]      # P1-06
```
Each PoC prints `RESULT: CONFIRMED …` (exit 0), `NOT-CONFIRMED` (exit 1) or `ERROR` (exit 2). Mutants are applied in memory, and the checkout is never written.
