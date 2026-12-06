<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice E (grants, sessions, journal): SealLink `v1.0.0-draft.23` (`945e99c`), clean-room

**Result: 2 BLOCKER, 1 HIGH, 5 MEDIUM, 5 LOW.**

- **Both BLOCKERs are canonical rows the 41-file corpus does not support.** E-01 covers two `agent/tool` ADMIT rows that skip a mandatory digest binding; the independent Rust draft.23 transcript diverges on exactly those two rows. E-02 is a journal row that contradicts the draft.23 rewrite of the `chain_scope` rule (the BLK-4 fix).
- **The HIGH (E-03) is a new D23-FIX-14 vector with two defects.** The text's listed order gives a different refusal code than the vector pins. The Go peer flagged the same problem independently.
- **Regression:**
  - Fixed: BLK-4 (its own rows), H-5, H-9, M-13, M-15, M-23, L-6 and L-10.
  - Partly fixed: H-6 and M-14.
  - Not fixed, although the CHANGELOG claims them closed: M-16 and M-17 (the watermark `label` component, the T_ref fallback and the `#` ban).
- **Run:** `<venv-python> -P -s audit-artifacts/draft23-cold-pre-rc1/work/E-grants-sessions-journal/run_all.py` takes about 100 s.
  - 29 scripts: 14 print CONFIRMED (13 finding PoCs plus the clean checks), 15 print NOT-CONFIRMED (regressions that are now fixed), 0 errors. All match their expected status.
  - `poc_run.log` sha256 is `25c4fb29fa03981fde0bfc8f31213485795e2535dfcdd54be69ad49573f8c30b`, byte-identical across two runs.

## 1. Scope and method

**Clean-room.** I read no `tools/*.py`, no trace or peer runner code, and no Go or Rust sources.

**Normative text read:**
- SPEC-06 in full, SPEC-07 §1–§4, and the SPEC-06 and SPEC-07 diffs against draft.22.
- SPEC-03 §3.1, §5, §6 and :196.
- SPEC-01 §4.1 (:122), §6.2 and §7 (9b.4), plus SL-WIRE-005.
- PROFILE-agent §4.
- RUNNERS §2.2, §3.2, §3.3 and §4.2–§4.6, plus the RUNNERS diff.
- Schemas:
  - runner-contract: JournalSeed, ExternalWitness, ChainScope, PendingOverride, SessionLifecycleStep, MultiStepJournalStep, replay_journal_tamper inputs;
  - invocation: JournalEntry, SessionOpen, MigrationInventory;
  - common: DeviceSignature*, RpIdStr, ConstraintPredicate;
  - profile-agent: AgentToolArgs.
- Registry: key-roles, object-types.

**Data:**
- `security-conformance.json` (2,813 cases; parsed once per script). My runners cover 747 cases.
- Draft.22 → draft.23 diff: 99 new cases, 1 removed, 0 changed expectations; 649 slice cases changed their inputs (mostly `chain`).

**Helpers** (pure Python): JCS, H_tag, object_id, BIP-340 verify, and jsonschema 4.23 validation.

**Diagnostics only, used after my own derivation:**
- the canonical NDJSON (`214c7a03…`, 3,261 rows);
- the draft.23 peer transcripts and REPORT.md files (`origin/audit/draft23-cleanroom-{go,rust}`; no code read).
  - Go equals canonical byte for byte.
  - Rust differs on 2 rows. That diff pointed me to E-01, which I then verified from the text.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| L-10: FIDO2 `session-open/1` signer capacity (SPEC-01:122, SPEC-06:179) | `poc_fido2_session_open_capacity.py` measures schema-validated JCS envelopes against 16,384 B. At a 680 B payload: minimal 25, Chrome `crossOrigin:false` (11-char host) 23, Chrome with the injected member 17. At the 454 B minimal payload: 26. | Figures hold |
| D23-FIX-07c token uniqueness: vectors :2761–2764 and :2815 | `poc_bearer_token_uniqueness_scope.py` part 1. A token-state model built from SPEC-06:187/:188 reproduces every step of all 5 vectors. | Derivable (residual: E-10) |
| D23-FIX-07d denylist: vectors :2765–2769 | `poc_migration_denylist_normalization.py` part 1. Each vector isolates the rule (valid source signature, `inventory_sha256` and the 4 bindings) and derives SERVICE_MIGRATION_INVALID. | Derivable (residual: E-09) |
| BLK-4 rows :1863/:1864 | `poc_r22_journalseed_chain_scope_default.py`: all 5 draft.22 probes reproduce. | Fixed |
| D23-FIX-09 `bind_chain` optional witness scope | `poc_cas_null_chain_scope_append.py`, literal model: 43/44 journal-scope rows reproduce. This includes the `d8-mk-*` rows whose external witness omits network/genesis (e.g. :588 reaches WIRE_SIZE after continuity passes). | Holds, except E-02 |
| H-5: recovery fence clearing | `poc_r22_recovery_boundary_clearing.py`: the rule at SPEC-06:215(3)/:216 reproduces 17/17 recovery vectors. | Fixed |
| H-6: `session_token_map` rows :2370/:2371 | `poc_replay_wire_failure_code_conflict.py`: hash chain intact under the pins, head equals witness, entries schema-valid, so SPEC-06:220 gives JOURNAL_LOST. | Derivable |
| H-9: per-use foreign `contract_env` / `parent_grant_env` | `poc_r22_bearer_chain_mismatch_collapse.py`: the 3 rows derive from the D23-B08 clause at SPEC-06:190. | Fixed |
| L-6 (prior E-10): RUNNERS `verify_statement` row vs SPEC-03:102 | `poc_r22_statement_order.py` | Fixed |
| L-6 (prior E-11): open-time token adoption | `poc_r22_open_token_adoption.py`: SPEC-06:187 and RUNNERS:260 define it; 16 ADMIT steps in 13 cases rely on it. | Fixed |
| M-15: durable per-use SEAL_SPENT closure | `verify_clean_checks.py` C7. In :2788 the opener seal is unspent, then spent, then unspent; the step-1 to step-2 chain diff is only the evicted spend, and both steps expect SESSION_INVALID. | Fixed |
| M-23: fail-closed paths | C8: 7 `d23-fix14-m23` vectors, each carrying exactly the named defect (structural check). | Fixed |
| M-13: `pending_override` | C9: closed PendingOverride (runner-contract:8711) and the SPEC-03:196 default; the two rows that rely on the default derive. | Fixed |
| policy-apply | C1: the single-defect rows (d22-fix19 ×3) plus the new `expected_config_bytes` admit/mismatch pair derive from SHA256(UTF8(bytes)). | Clean (third new row: E-03) |
| Other draft.22 clean checks | C2 (D22-FIX-05 auth-challenge vector), C3 (session-open order), C4 (`commit_edge` single-use = 3 entries), C5 (watermark `source_name`), C6 (trace-03 step 4: 5.5 before 5.6) | Clean |
| Draft.23 seal-after-authentication reordering (SPEC-06:146, SPEC-03:179, :190) | C10: all 7 units whose proof carries a spent seal are consistent; no row was generated under the old seal-first order. | Clean |
| Stop-coin row :631, open step | `poc_stopcoin_notary_control.py`: D23-FIX-12 text (SPEC-06:120) is liveness-only and the fixture's stop coin is unspent. | Derivable |
| Draft.21 regressions | 8 `poc_r21_*.py` re-runs: BLK-3 rotation, root-cancel context, auth-nonce order, witness ahead, `trust_root_pin` code, extend opener-seal order, `source_name` watermark, JournalSeed contract (1068/1068 seeds valid). | Still fixed |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| E-01 | BLOCKER | Two canonical ADMIT rows run `agent/tool` without the raw input bytes whose digest binding is mandatory | PROFILE-agent-v1:50; SPEC-06:194; profile-agent.schema:71; RUNNERS:248, :259, :348 |
| E-02 | BLOCKER | `d19-mc1-cas-null-chain-scope-lost` contradicts the draft.23 `chain_scope` rule | SPEC-06:204, :213, :215(4)(1); RUNNERS:91, :257 |
| E-03 | HIGH | New policy-apply vector has two defects; the listed order gives DEVICE_UNAUTHORIZED, the vector pins MANIFEST_MISMATCH | SPEC-03:193; RUNNERS:171 |
| E-04 | MEDIUM | D23-FIX-06 zero-write vectors refuse at wire Step 9b.4 and cannot detect pre-auth writes; 4 of 8 claimed entrypoints have no discriminating vector | SPEC-06:204; SPEC-01:243; RUNNERS:207; CHANGELOG:13, :27 |
| E-05 | MEDIUM | A replayed entry failing wire validation has two codes: WIRE_MEMBER (:212) and JOURNAL_LOST (:220) | SPEC-06:212, :220 |
| E-06 | MEDIUM | The close +3600 exemption, close clock bounds and extend +3600 ceiling have no vector | SPEC-06:182, :188, :189; CHANGELOG:21, :22 |
| E-07 | MEDIUM | M-16 persists: four SPEC-06 §2.2 quota MUSTs still unvectored, though claimed closed | SPEC-06:69, :72, :73; CHANGELOG:7, :21 |
| E-08 | MEDIUM | M-17 residual persists: watermark `label`, T_ref fallback and `#` ban still undiscriminated | SPEC-07:43; SPEC-05:46, :53; SPEC-01:233 |
| E-09 | LOW | Denylist normalization is defined by a Python expression that contradicts its own "ASCII whitespace" prose | SPEC-07:30; SPEC-01:21 |
| E-10 | LOW | The uniqueness enumeration omits expired-but-unclosed sessions | SPEC-06:187, :188, :220; CHANGELOG:17 |
| E-11 | LOW | RUNNERS:91 "ALWAYS defaults unconditionally" contradicts the seed's `network`/`genesis` scope encoding | RUNNERS:91 |
| E-12 | LOW | The D23-FIX-08 "SPEC-06 §1.2 hash_eq/range" item has no counterpart in the corpus | CHANGELOG:21; SPEC-06:20–26; SPEC-01:179–180 |
| E-13 | LOW | SPEC-06:216 names seed fields that the closed JournalSeed schema lacks | SPEC-06:216; runner-contract:216 |

### E-01 (BLOCKER): `agent/tool` ADMIT without the raw input bytes

**Anchors:**
- PROFILE-agent-v1:50: "**Mandatory host payload-to-digest & resource-path enforcement (`MUST`, `D20-FIX-23`):** … before executing `agent/tool`, the host MUST verify that supplied raw tool input bytes satisfy **`SHA256(raw_input_bytes) == arguments.input_sha256`** AND that the actual executed canonical path equals **`arguments.resource_path`** (`INVOKE_CONSTRAINT_FAILED` on mismatch)".
- SPEC-06:194 (bearer per-use): "**mandatory raw-payload digest/size bindings** (… `agent/tool` `raw_input_bytes` vs `input_sha256` and `executed_resource_path` vs `arguments.resource_path` … -> `INVOKE_CONSTRAINT_FAILED`)".
- profile-agent.schema:71: AgentToolArgs `required` includes `input_sha256`.
- RUNNERS:248/:259 list `raw_input_hex` and `executed_resource_path` as optional, with no default and no rule for omission.
- RUNNERS:348: "Supply real raw tool input bytes … per `PROFILE-agent-v1 §4`".

**Scenario:**
- :631 `d10-b2-bearer-depth2-stop-coin-spent-refuse`, step `unspent-stop-admit`: an `agent/tool` bearer use with `input_sha256 = 55a68663…` and no `raw_input_hex` is expected to ADMIT (NDJSON 883).
- :2799 `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit` (new): an `agent/tool` invocation with `input_sha256 = 26f9a6d6…` and `resource_path = /workspace/tests`, with neither raw bytes nor an executed path, is expected to ADMIT (NDJSON 3051).
- All 15 other `agent/tool` ADMIT units supply the raw bytes. A verifier that applies the mandatory binding fail-closed refuses INVOKE_CONSTRAINT_FAILED. The ADMIT holds only under an unstated "omitted means skip" default.
- **Diagnostic.** The Rust draft.23 transcript (3,259/3,261) diverges on exactly these 2 rows:
  - d10-b2 → REFUSE INVOKE_CONSTRAINT_FAILED;
  - l3 → REFUSE CHAIN_FRAME_INVALID. Rust's first refusal here is a TEA-walk question for slice C; its report also shows the missing host fields refuse on their own.
- Go matches canonical. As it stands, the rc1 dual-implementation gate cannot pass on these rows.
- In draft.22, d10-b2 was masked by the stop-coin divergence, which D23-FIX-12 resolved.

**PoC:** `poc_agent_tool_raw_input_absent_admit.py`:
```
RESULT: CONFIRMED 2 canonical ADMIT units run agent/tool without raw input bytes (['d10-b2-bearer-depth2-stop-coin-spent-refuse', 'd23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit']); all 15 other agent/tool ADMITs supply them; the mandatory digest binding cannot be verified, so a fail-closed implementation refuses INVOKE_CONSTRAINT_FAILED; Rust draft.23 transcript (diagnostic): … -> REFUSE/INVOKE_CONSTRAINT_FAILED, … -> REFUSE/CHAIN_FRAME_INVALID
```

**Fix:**
- Add `raw_input_hex` (bytes that hash to the signed digest) and, where `resource_path` is bound, `executed_resource_path` to both fixtures.
- State in RUNNERS §4.6 that an omitted raw payload or executed path for a digest-bound action refuses INVOKE_CONSTRAINT_FAILED.

### E-02 (BLOCKER): null-scope append row contradicts the draft.23 `chain_scope` text

**Anchors:**
- SPEC-06:204: "a persisted non-empty journal (`pos > 0` or `witness_pos > 0` or `witness_commitment` set) lacking `chain_scope` fails closed `JOURNAL_LOST` on restart/continuity, whereas an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below".
- SPEC-06:215 (4)(1): "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches … -> else **`CHAIN_MISMATCH`**".
- SPEC-06:213: "Every `append` MUST execute `check_continuity()` unconditionally".
- RUNNERS:91: "only an explicit `"chain_scope": null` creates an unbound journal tested under `SPEC-06 §6(4)(1)`".

**Scenario:**
- :1860 `d19-mc1-cas-null-chain-scope-lost` (`journal_cas_fence`): explicit null scope, no entries, and an external witness with the same `journal_id`, pos 0, token 1, commitment equal to c(0) under the pins and no network/genesis.
- Under the text: binding succeeds, steps (2)–(4) pass, and the append is ADMIT.
- The vector expects REFUSE JOURNAL_LOST (NDJSON 2112). Its note ("FencedJournal.append with chain_scope=None MUST refuse JOURNAL_LOST") matches only the draft.22 wording that D23 replaced.
- The same draft.23 change gave rows :1863/:1864 an explicit null so that they reach CHAIN_MISMATCH through (4)(1). Treating null as "missing" would break those rows.
- **Diagnostic.** Both draft.23 peers emit the canonical JOURNAL_LOST, presumably from the note. If the lead calibrates by peer divergence, as for R22-5 H-5/H-6, this grades HIGH; by the brief's definition it is a BLOCKER.

**PoC:** `poc_cas_null_chain_scope_append.py`. The literal model reproduces 43/44 rows, and none of 24 readings of the four open points reproduces all 44:
```
RESULT: CONFIRMED no reading of SPEC-06 §6(1)/(4)(1) reproduces every journal-scope row; under the literal draft.23 text the only miss is d19-mc1-cas-null-chain-scope-lost (explicit null scope, empty journal, scope-less external witness: text -> ADMIT, vector/NDJSON -> REFUSE JOURNAL_LOST)
```

**Fix:** either of these:
- Re-expect the row as ADMIT, or give its witness a foreign network so it refuses CHAIN_MISMATCH.
- State in SPEC-06 §6(2)/(4)(1) that `append` never binds and refuses JOURNAL_LOST while the scope is null.

### E-03 (HIGH): policy-apply kind vs host precedence (cross-slice: SPEC-03, slice F)

**Anchors:**
- SPEC-03:193: "(1) `config_stmt.payload.issuer == trust_root_pin` [`NAME_OWNER_MISMATCH`], (2) `config_stmt.payload.subject.host_id == cmd.payload.target_executor` [`DEVICE_UNAUTHORIZED`], and (3) `config_stmt.payload.statement_kind == "config-section"` … **`MANIFEST_MISMATCH`**", plus "omitting the paired `config-section` statement MUST refuse fail-closed [`MANIFEST_UNAVAILABLE`]".
- RUNNERS:171 (the fixed-order row) lists issuer → host_id → kind in the same order.

**Scenario:**
- :2791 `d23-fix14-m21-policy-apply-wrong-statement-kind-refuse` pairs a validly signed `profile-section` whose subject is `{"section_kind": …}`. It has no `host_id`, so it violates both (2) and (3).
- The listed order gives DEVICE_UNAUTHORIZED. A third reading ("no config-section statement was paired") gives MANIFEST_UNAVAILABLE. The vector pins MANIFEST_MISMATCH (NDJSON 3043).
- The three d22-fix19 policy-apply negatives each carry exactly one defect.
- The Go draft.23 report raised the same point independently, and both peers emit canonical.
- This meets the BLOCKER wording for one row. I rate it HIGH because only the refusal code differs, as the draft.22 E-04/H-9 precedent did.

**PoC:** `poc_policy_apply_kind_vs_host_precedence.py`:
```
RESULT: CONFIRMED … violates 2 equalities; the listed order gives DEVICE_UNAUTHORIZED, the vector pins MANIFEST_MISMATCH (a third reading gives MANIFEST_UNAVAILABLE)
```

**Fix:** either check `statement_kind` first (SPEC-03:193 and RUNNERS:171), or regenerate the vector so that only the kind differs (a subject that carries a matching `host_id`).

### E-04 (MEDIUM): D23-FIX-06 vectors are not discriminating

**Anchors:**
- SPEC-06:204 now makes the rule core: "Across **ALL** SealLink verifier entrypoints without exception … MUST defer **ALL request-triggered durable `FencedJournal` / CAS writes** … strictly until **AFTER** cryptographic authentication". This part of draft.22 M-14 is fixed.
- SPEC-01:243 (Step 9b.4): signature self-consistency "runs inside the wire pipeline before any domain checks".
- CHANGELOG:13 claims the hardening "across `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_issuer_role_at_height`, …".

**Scenario:**
- 8 of the 9 `d23-fix06-preauth-*` vectors (:2746–2753) carry a top-level signature that fails BIP-340 against its own embedded policy.
- They are refused at wire level before any chain or journal stage, so a verifier that writes closures or manifest heads before authentication still passes them.
- Only `set-entry` (:2745) discriminates: the manifest resolves, then the forged Merkle path fails.
- Discriminating zero-write vectors per claimed entrypoint (generous count; any post-wire zero-write row counts):

| Entrypoint | Discriminating vectors |
|---|---|
| `verify_assent` | 0 |
| `verify_contract_assents` | 0 |
| `verify_termination` | 0 |
| `verify_issuer_role_at_height` | 0 (not in the SPEC-06:204 list; RUNNERS:207 `issuer_role` offers no `expect_zero_*`; no `multi_step_journal` step kind for it) |
| `verify_auth_upgrade` | 1 |
| `verify_owner_command` | 2 |
| `verify_statement` | 2 |
| `verify_set_entry` | 1 |

**PoC:** `poc_preauth_vectors_nondiscriminating.py`:
```
RESULT: CONFIRMED 4/8 D23-FIX-06-claimed entrypoints have no discriminating zero-write vector: ['verify_assent', 'verify_contract_assents', 'verify_termination', 'verify_issuer_role_at_height']
```

**Fix:** regenerate each vector with a wire-valid signature by an unauthorized key plus closure-worthy state (spent seal or 0x0b); add `expect_zero_*` to `issuer_role`, or drop it from the claim.

### E-05 (MEDIUM): two codes for a replayed entry that fails wire validation

**Anchors:**
- SPEC-06:212: "Every `entry_n` MUST pass full `SPEC-01 §7` wire validation **BOTH before appending/mutating state AND on every replayed entry** (… -> `WIRE_MEMBER`, `D20-FIX-24`)".
- SPEC-06:220: "**any persisted entry failing wire, schema, hash-chain, or semantic-replay invariants during restart reconstruction MUST fail closed with `JOURNAL_LOST`**".

**Scenario:**
- :678 `d10-l9-replay-tampered-uncertain-nonzero-released-refuse` was regenerated in draft.23 with an intact chain and head equal to the witness.
- Its settlement entry still fails the closed JournalEntry schema in three ways:
  - extra top-level `genesis`/`network`;
  - a `reserved` member;
  - `released` other than `"0"` on an uncertain line.
- Line :212 gives WIRE_MEMBER; line :220 and the vector give JOURNAL_LOST (NDJSON 930). The row also does not isolate the uncertain/released rule it is named after.

**PoC:** `poc_replay_wire_failure_code_conflict.py` → `RESULT: CONFIRMED 1 canonical replay row(s) pin JOURNAL_LOST … while SPEC-06:212 maps the same failure to WIRE_MEMBER …; session_token_map rows derivable: 2/2`.

**Fix:** scope :212's WIRE_MEMBER to append; regenerate d10-l9 with a single defect.

### E-06 (MEDIUM): session close and extend clock rules have no vector

**Anchors:**
- SPEC-06:182: "`iat <= decision_now < exp <= decision_now + 3600` (`SESSION_INVALID`, with `op == "close"` exempt from the `exp <= decision_now + 3600` ceiling!)".
- SPEC-06:189: close is "exempt from the `exp <= decision_now + 3600` upper bound".
- SPEC-06:188: extend enforces "`iat <= decision_now < new_exp <= decision_now + 3600`".
- CHANGELOG:21/:22 claim the close exemption and close clock bounds (D23-FIX-08/09).

**Evidence:** there are only 4 close steps in the corpus, all in-window with `exp − now` ≤ 1200. There is no close with `exp > now + 3600`, no close outside the window, and no extend with `new_exp > now + 3600`.

**PoC:** `poc_session_close_clock_unvectored.py` → `RESULT: CONFIRMED no vector for ['close_exempt', 'close_out_of_window', 'extend_over_3600']`.

**Fix:** add three vectors:
- close at `now + 3601` → ADMIT;
- close with `exp <= now` or `iat > now` → SESSION_INVALID;
- extend at `now + 3601` → SESSION_INVALID.

### E-07 (MEDIUM): M-16 persists

**Anchors:** SPEC-06:69, :72–73 are unchanged since draft.22. CHANGELOG:21 lists "M-16..M-20" under D23-FIX-08, and :7 claims 100% closure.

**Evidence:**
- Quota kinds across all vectors: count 1582, bytes 86, cost 2, tokens 1, coins 1. There is no `seallink/duration` quota.
- Windows: `term` 1497, `blocks:N` 69, `seconds:N` 106. The only `bucket_id` value seeded or asserted anywhere is `"term"` (105 times).
- The single direct invocation of a delegating root (:1651) is refused at R8.5.
- `agent/session` calls: `start` 43, `checkpoint` 1 (unit `starts`). There is no `halt`.

**PoC:** `poc_r22_quota_rules_coverage.py` → `RESULT: CONFIRMED (1) no seallink/duration quota; (2) no blk:/sec: bucket_id …; (3) 1 direct delegating-root invocation(s), all refused at R8.5; (4) no agent/session halt …`.

**Fix:** add positive and negative vectors for each rule, including a bucket rollover and a row bucket anchored at the parent.

### E-08 (MEDIUM): M-17 residual persists

**Anchors:** SPEC-07:43 (4-tuple including `label`), SPEC-05:46/:53 (framework T_ref fallback), SPEC-01:233 (`#` ban). M-17 is claimed under D23-FIX-08.

**Evidence:**
- **Watermark `label`.** Neither d20-dec9 vector (:2466/:2467) reaches proof (d): one runs in stage mode, the other is refused at (a) with the same code.
- **T_ref fallback.** d21-fix25 admits under both readings.
- **`#` ban.** d21-fix31 fails the schema on unrelated members with or without the `#`.

**PoC:** `poc_r22_undiscriminated_rules.py` → `RESULT: CONFIRMED still undiscriminated on draft.23: ['a', 'c', 'd']`.

**Fix:** add one discriminating vector per rule.

### E-09 (LOW): denylist normalization (D23-FIX-07d)

**Anchor:** SPEC-07:30: "stripping any RFC 2045 `;...` parameters and ASCII whitespace before lowercasing via `media_type.split(";", 1)[0].strip().lower()`" and "`rstrip(". \t").strip().lower()` on every path segment".

**Scenario:**
- Python `str.strip()` and `str.lower()` use Unicode whitespace and Unicode case mapping, whereas the prose says ASCII.
- Five strings that are valid under SL-WIRE-005 and the schema get different verdicts under the two readings: trailing NBSP on `application/x-pem-file`; `application/pKcs8` (Kelvin sign); a `Keys/` segment; `secrets　/`; `id_rsa `.
- No vector pins any of them; the 5 new vectors are lowercase ASCII.
- Impact is interoperability only, since the labels are self-declared.

**PoC:** `poc_migration_denylist_normalization.py` → CONFIRMED (5 divergent inputs).

**Fix:** define the normalization as ASCII (or Unicode) explicitly, without a Python expression, and add uppercase and non-ASCII vectors.

### E-10 (LOW): token-uniqueness scope (D23-FIX-07c)

**Anchors:**
- SPEC-06:187: "has NEVER been used by any closed, superseded, or currently active session".
- SPEC-06:188: the same enumeration at extend.
- SPEC-06:220: replay forbids rebinding any "already-seen" token.
- CHANGELOG:17: "immutable historical bearer-token uniqueness".

**Scenario:**
- A token from a session that expired without being closed is in none of the three categories, so the open-time text admits reusing it, while the replay rule treats it as seen.
- No vector covers it.
- The 5 new vectors derive correctly.

**PoC:** `poc_bearer_token_uniqueness_scope.py` → CONFIRMED.

**Fix:** add "expired" (or "any previously seen") to both enumerations, plus one vector.

### E-11 (LOW): RUNNERS:91 wording

**Anchor:** RUNNERS:91: "optional `network` & `genesis` or `chain_scope` (… **when `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults unconditionally to the verifier's `(pinned_network, pinned_genesis)`**".

**Scenario:** :1305 `d16-b09` and :1435 `d17-b11` carry a foreign `network`/`genesis` with no `chain_scope` and expect CHAIN_MISMATCH (NDJSON 1557/1687). Read literally ("unconditionally pins"), they give JOURNAL_LOST or pass instead.

**PoC:** `poc_runners91_netgen_scope_wording.py` → CONFIRMED.

**Fix:** say "when neither `chain_scope` nor `network`/`genesis` is given".

### E-12 (LOW): `hash_eq`/`range` claim is mis-anchored

**Anchors:**
- CHANGELOG:21: "`SPEC-06 §1.2` `hash_eq` non-empty hex & `range` integer bounds".
- SPEC-06 §1.2 (lines 20–26) covers recipient modes and has no such text.
- SPEC-01 §6.2, the ConstraintPredicate schema, `registry/constraints.json` and the predicate vectors are identical to draft.22 apart from version labels.

**PoC:** `poc_hash_eq_range_claim.py` (read-only `git show`) → CONFIRMED.

**Fix:** correct the claim, or make the intended change and add a vector for it.

### E-13 (LOW): dangling seed fields

**Anchor:** SPEC-06:216: "on deserialization from a seed carrying `recovery_fenced_at` without an explicit `recovery_boundary_cleared: true` flag …".

**Scenario:**
- The closed JournalSeed schema (additionalProperties false) has neither field.
- Its `recovery_epoch_cutoff` field has no stated effect on the (4)(3) wait, and 0 vectors use it.

**PoC:** `poc_recovery_seed_fields_dangling.py` → CONFIRMED.

**Fix:** refer to `recovery_epoch_cutoff` and state its effect on (4)(3).

## 4. Prior-finding regression

| draft.22 ID | Status at draft.23 | Evidence |
|---|---|---|
| BLK-4 (E-01) | FIXED for its rows | Explicit null at :1863/:1864; RUNNERS:91 and SPEC-06:204. The same rewrite contradicts :1860 (E-02) and has wording issues (E-11). |
| H-5 (E-02) | FIXED | SPEC-06:215(3)/:216; 17/17 vectors. Residual: E-13. |
| H-6 (E-03) | PARTLY | Rows derive through SPEC-06:220 and the `session_token_map` definition. SPEC-06:212 still says WIRE_MEMBER (E-05); d10-l9 has 3 schema defects. |
| H-9 (E-04) | FIXED | D23-B08 clause at SPEC-06:190; RUNNERS:259. |
| M-13 (E-05) | FIXED | C9 |
| M-14 (E-06) | PARTLY | Rule is now core and names `verify_contract_assents`; SPEC-03:102/:179/:190 aligned; vectors are not discriminating (E-04). |
| M-15 (E-07) | FIXED | :2788; C7 |
| M-16 (E-08) | NOT FIXED | E-07 |
| M-17 (E-09: label, T_ref, `#`) | NOT FIXED | E-08 |
| M-23 | FIXED | 7 vectors; C8 |
| L-6 (E-10, E-11) | FIXED | The two `poc_r22_*` PoCs for statement order and token adoption |
| L-10 | FIXED | Measured (`poc_fido2_session_open_capacity.py`) |
| M-21 (slice B, policy-apply) | PARTLY | `expected_config_bytes` pair added; the `statement_kind` vector has two defects (E-03); the `statement_id`↔`object_id` binding still has no isolated negative. |
| Prior E N1 (stop-coin wording) | FIXED | SPEC-06:120 |
| Prior E N2 (closure-key grammar) | FIXED | RUNNERS:93 colon-delimited key |
| Prior E N3 (`commit_edge` keys) | PARTLY | Named at RUNNERS:250, semantics still thin |
| Prior E N4 (Pending catch-up timing) | FIXED | SPEC-06:204 carve-out |
| Prior E N5 (RUNNERS auth seal order) | NOT FIXED (summary table only) | RUNNERS:170/171 still list the seal before the signature; C10 shows no row is affected. |
| Prior E N6 (implementation references in notes) | PARTLY | 0 `L\d+` references remain; 165 notes cite private function names. |
| Prior E N7 (owner-command seal order) | FIXED | SPEC-03:190 |

## 5. Notes (unconfirmed)

1. **Per-use foreign `grant_env` / `framework_contract_env`.** A foreign-chain backing grant or framework contract at per-use is in neither SPEC-06:190 list; 0 vectors.
2. **Tokenless extend.** An `op="extend"` without `bearer_token` "optionally rotates": retain vs. mint is not stated, and no vector re-checks the old token afterwards.
3. **Unknown session in `session-terminate` (R22-2 residual).** SPEC-03:192 gives no outcome for an unknown `session_id`, and the `session-state` close entry requires `grant_id` and `slot_binding`.
4. **Multi-step bearer steps (R22-1 residual).** MultiStepJournalStep has no `slot_binding`, although it allows `bearer_session` steps; 0 vectors use them.
5. **Statement stage (5).** The order of the read-only 0x0b check against the signer match is still unstated; no discriminating vector.
6. **`replay_journal_tamper` default scope.** RUNNERS:256 does not state the default for an omitted `chain_scope`. Under SPEC-06:220's "missing scope → JOURNAL_LOST", the 5 omitted-scope rows refuse regardless of their named defect.
7. **Undocumented step field.** RUNNERS:260 does not list the step-level `expect_zero_writes` used by the 07c vectors.
8. **TEA question (slice C).** On d23-fix14-l3, Rust refuses CHAIN_FRAME_INVALID before reaching the raw-input check.
9. **Denylist coverage.** The denylist omits `id_dsa`, `.ssh/` and `id_*_sk` (hardening).

## 6. Files created

All in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/E-grants-sessions-journal/`:

- **Helpers:** `ecommon.py`, `slcrypto.py`, `slschema.py`.
- **Finding PoCs:**
  - `poc_agent_tool_raw_input_absent_admit.py`, `poc_cas_null_chain_scope_append.py`, `poc_policy_apply_kind_vs_host_precedence.py`;
  - `poc_preauth_vectors_nondiscriminating.py`, `poc_replay_wire_failure_code_conflict.py`, `poc_session_close_clock_unvectored.py`;
  - `poc_r22_quota_rules_coverage.py`, `poc_r22_undiscriminated_rules.py`, `poc_migration_denylist_normalization.py`;
  - `poc_bearer_token_uniqueness_scope.py`, `poc_runners91_netgen_scope_wording.py`, `poc_hash_eq_range_claim.py`, `poc_recovery_seed_fields_dangling.py`.
- **Draft.22 regression PoCs:**
  - `poc_r22_journalseed_chain_scope_default.py`, `poc_r22_recovery_boundary_clearing.py`, `poc_r22_bearer_chain_mismatch_collapse.py`;
  - `poc_r22_statement_order.py`, `poc_r22_open_token_adoption.py`, `poc_fido2_session_open_capacity.py`.
- **Draft.21 re-runs, adapted to draft.23:**
  - `poc_r21_extend_token_rotation.py`, `poc_r21_root_cancel_local_context.py`, `poc_r21_auth_nonce_replay_order.py`;
  - `poc_r21_witness_ahead_code.py`, `poc_r21_statement_trust_root_pin_code.py`, `poc_r21_extend_opener_seal_order.py`;
  - `poc_r21_migration_watermark.py`, `poc_r21_journalseed_contract.py`, `poc_stopcoin_notary_control.py`.
- **Clean checks:** `verify_clean_checks.py` (C1–C10).
- **Runner and log:** `run_all.py`, `poc_run.log`.

Exploration extracts are in `/tmp/claude-1001/s/276296953222/scratchpad/E/`.
