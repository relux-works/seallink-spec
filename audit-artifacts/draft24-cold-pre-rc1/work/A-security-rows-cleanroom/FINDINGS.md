I couldn't save `FINDINGS.md` because the harness blocks `.md` writes, so the full report is below. The 19 PoCs and checks, plus all scan scripts and logs, are in `audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom/`.

# Slice A (clean-room): can the draft.24 NEW/CHANGED `security-conformance.json` rows be derived from the text?

Target: `58ab5b5` (`v1.0.0-draft.24`), compared against `945e99c` (draft.23).

## 1. Scope & method

**Clean-room boundary**
- Inputs used: the 41-file corpus, `vectors/*.json`, `conformance/floor.json`, and `git show` / `git diff 945e99c`.
- The canonical NDJSON was used only to compare results and check row order.
- I did not read `tools/`, `conformance/**/*.py`, or any peer implementation.
- The lead's Go-peer diff was used only as a list of rows to look at.

**Who derived what** (two forks of this slice; all output is in the one work dir)
- Me: grants, sessions, contracts, migration, federation, auth and init rows (38).
- Fork L1: `0x14` / TEA / log rows (23).
- Fork L2: names, origin, Tier-2 and Gatekeeper rows (22).

**Method**
1. Extracted the 81 NEW, 2 CHANGED and 3 GONE cases.
2. For each row:
   - diffed it against its nearest sibling;
   - derived the verdict and code from the governing SPEC or PROFILE section plus RUNNERS §2, §2.0, §2.2, §3.3 and §4;
   - checked precedence when a fixture has more than one defect;
   - checked whether the draft.23 rule would produce the same row.
3. Word-diffed the normative corpus to tie each verdict flip to a text change.
4. Ran corpus-wide scans: host payload (119 points), mail/read folder (256 points), session quotas and clocks, `agent/session` ops, the 343 old fixtures that changed in draft.24, contract party key overlap, and per-step `executor_cfg: null`.
5. Checked the lead's two requests (parallel-audit M3 and M4). They became A-04 and A-10.

**Result for the 83 NEW/CHANGED rows**

| Class | Rows | Notes |
|---|---|---|
| DERIVABLE | 78 | 17 of these do not exercise the rule they are named for (A-06) |
| AMBIGUOUS | 2 | 3165, 3195 |
| UNSTATED | 3 | 3141, 3142, 3201 |
| CONTRADICTED | 0 | |

Five OLD rows with unchanged fixtures now conflict with draft.24 text:
- 932 is contradicted under the literal reading (A-03).
- 1080, 1245, 1687 and 1967 are ambiguous (A-09, A-04).

Row ordering and the D24-FIX-01 vector data are clean.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| RUNNERS §7.2 row ordering | `check_row_order.py` | Pass. All 2891 security rows follow `cases[]` order with matching tuples. The 83 NEW/CHANGED rows sit at line 312 + array index. Suite order matches `floor.json`. No duplicate ids. |
| D24-FIX-01 zero-default contract against every vector | `check_host_payload_zero_default.py` | Pass. 119 digest/path-bound points. The 44 with omitted or mismatched bytes or path all expect REFUSE, either `INVOKE_CONSTRAINT_FAILED` or a code from an earlier stage; none expects ADMIT, UNCERTAIN or a Step-12 code. All 28 ADMIT points carry matching SHA-256, size and path. |
| Omitted payload masked by R8.5 | `scan_fido2_origins_and_r85.log` | Pass. All 10 omitted-payload points that expect `GRANT_CHILD_WIDER` are depth-2 (Step 9). |
| Prior BLK-1 rows | host-payload scan | Pass. NDJSON 936 and 3104 now carry matching payloads. |
| CHANGED and GONE rows backed by text changes (tasks 2, 3) | `check_changed_and_gone_rows.py` | Pass for all four (details below). |
| `allowed_fido2_origins` | scan, fixture diffs | Pass. 10 fixtures had `https://` entries removed. 3 entries remain in the suite; the only non-native one is in negative 3199. |
| Non-mechanical old fixture edits in my domain | `fixture_change_paths.json`, spot diffs | Pass. Details below the table. |
| L-6 vector 3198 isolation | `object_id` recomputed with clean-room JCS | Pass. Only `statement_id` differs (one nibble). |
| L-3 journal ids | SHA-256 of `au-j` and `sl-j` | Pass. Both equal RUNNERS:70 and :71. |
| Contract party key overlap | `scan_contract_party_key_overlap.log` | Pass. No two named parties share a key. Key-only overlaps occur only in intended negatives and in 2 assent rows (A-09). |
| L1 log rows | `l1_*` | Pass. Clean-room log_id, RFC 9162 and BIP-340 goldens; all signatures, commitments and log_ids in the 23 rows; 196 JournalSeeds and 74 TEAs are schema-valid. |
| L2 names and Tier-2 rows | `l2_*` | Pass. No other vector still encodes "0x10 missing block_time ⇒ locked out". H-5 metadata vs witness has 0 conflicts. Tier-2 cursor invariants hold (1 intended spoof negative). The 6 re-tuned chainwork pages recompute to their expected outcomes. |
| All PoCs and checks | `run_all.log` | 19 of 19 exit 0 with `RESULT: CONFIRMED`. |

**Non-mechanical old fixture edits checked**
- `d17-mut-fed-pii-nondict` now isolates RUNNERS:118.
- `d10-l9` had its 3 schema defects removed (prior M-9).
- `d16-mut-quota` now uses `target_pattern` (prior L-4).
- `d23-fix07f-f08` now has a fresh assent (prior L-17).
- 72 migration fixtures gained `fencing_statement_id` and/or registrations.

**CHANGED and GONE rows**
- **2190, ADMIT → REFUSE `AUTH_CHALLENGE_INVALID`.**
  - SPEC-03:178 dropped draft.23's "otherwise falling back to `{expected_rp_id}`" and now says "MUST fail closed `AUTH_CHALLENGE_INVALID` with NO silent fallback".
  - The fixture's `https://bad..example.org` is neither a valid DNS host (SPEC-01:93) nor a `NameStr`.
- **918, ADMIT_WARD → REFUSE `ORIGIN_STATUS_INCOMPLETE`.**
  - SPEC-04:217 changed "locked out" to "failing closed **`ORIGIN_STATUS_INCOMPLETE`** if omitted".
  - L2 confirmed the fixture reaches that rule first.
- **GONE `d19-mc2-{ac,au}-fido2-sub-localhost-admit`.**
  - The replacement `-refuse` rows have byte-identical inputs.
  - SPEC-03:178 now names `https://sub.localhost`.
- **GONE `d7-b08-…-checkpoint-zero-debit-admit`.**
  - The text now forbids it: PROFILE-agent-v1:106 and `constraints.json:75` charge `checkpoint` one start.
  - No negative vector pins this rule (A-06b).

### Row derivation table (task 1)

D = derivable; D* = derivable, but the vector does not exercise its rule; AMB = ambiguous; U = unstated; ICF = `INVOKE_CONSTRAINT_FAILED`. Line numbers are draft.24.

| NDJSON | case | runner | expected | class | anchor / remark |
|---|---|---|---|---|---|
| 636 | d7-b08 halt zero-debit | invocation | ADMIT | D | PROFILE-agent:106; constraints.json:75 |
| 918 | d9-m5 | origin_status | REFUSE `ORIGIN_STATUS_INCOMPLETE` | D | SPEC-04:217 (L2) |
| 2190 | d19-mc1 bad-rp-host | auth_challenge | REFUSE `AUTH_CHALLENGE_INVALID` | D | SPEC-03:178; SPEC-01:93 |
| 2254 | ac sub.localhost | auth_challenge | REFUSE `AUTH_CHALLENGE_INVALID` | D | SPEC-03:178 |
| 2257 | au sub.localhost | auth_upgrade | REFUSE `AUTH_CHALLENGE_INVALID` | D | SPEC-03:181 plus SPEC-01:93; relies on `_rp_id_matches_service` (A-12) |
| 3125–3127 | d24-fix01 direct agent/tool | invocation | ICF ×2, then ADMIT | D | RUNNERS:81; PROFILE-agent:50 (path required only "whenever `arguments.resource_path` is present") |
| 3128–3129 | d24-fix01 bearer | session_lifecycle | ADMIT (the step refuses ICF) | D | SPEC-06:194; RUNNERS:81, :191 |
| 3130–3152 | log rows | log_*, credential, release, artifact_ticket, multi_step | various | 20 D, 2 U | See L1 summary below |
| 3153–3163, 3165, 3168–3172, 3201–3202 | names, origin, Tier-2, Gatekeeper | various | various | 19 D, 1 AMB, 1 U | See L2 summary below |
| 3164 | future `tip_first_sight` | invocation | REFUSE `CHAIN_CLOCK_ERROR` | D | SPEC-02:64; 601 > 600 |
| 3166 | f06 self-contract | contract_assents | REFUSE `CONTRACT_TERMS_MISMATCH` | D | SPEC-05:28; SPEC-05:42 step (i) |
| 3167 | f24 `anchor_time` without height | contract_assents | REFUSE `CHAIN_FRAME_INVALID` | D | SPEC-05:46; SPEC-05:42 step (ii), which passes `CHAIN_*` through verbatim |
| 3173 | f25 root-first anchor | invocation | ADMIT | D | SPEC-05:46; root block_time 1795219983 < `expires_at` 1795219984, which equals the child block_time |
| 3174 | verdict at 4000 s tip age | verdict | ADMIT | D | SPEC-05:85 (Risk Class 2); RUNNERS:52 |
| 3175 | f27 child drops `where` | invocation | REFUSE `GRANT_CHILD_WIDER` | D | SPEC-01:189; Step 9 runs before the payload check |
| 3176 | m10 close after expiry | session_lifecycle | ADMIT | D* | SPEC-06:182, :189; exp − now = 300 (A-06c) |
| 3177 | m10 close with future `iat` | session_lifecycle | ADMIT (step: `SESSION_INVALID`) | D | SPEC-06:182; isolated |
| 3178 | m10 extend +3601 | session_lifecycle | ADMIT (step: `SESSION_INVALID`) | D* | Also drops a prior quota (SPEC-06:188) (A-06c) |
| 3179 | f31 session cap | session_lifecycle | ADMIT (step: `QUOTA_EXCEEDED`) | D* | Uses the pre-existing "mirrored" clause (A-03) |
| 3180–3182 | f32 migration | migration | REFUSE `SERVICE_MIGRATION_INVALID` | D | SPEC-07:43, :30 |
| 3183 | m12 watermark label | multi_step | ADMIT | D | SPEC-07:43 six-tuple |
| 3184–3185 | f33 federation | federation | REFUSE `GRANT_EXECUTOR_MISMATCH` / `FEDERATION_POLICY_DENIED` | D | SPEC-07:70; one defect each |
| 3186–3187 | f34 window_only | invocation | REFUSE `CHAIN_RECENCY_INVALID` / `GRANT_WINDOW_CLOSED` | D | SPEC-06:161: 434 > 432, and 750020 > 750015 |
| 3188 | f38 mempool 0x81 transfer | invocation | REFUSE `NAME_OWNER_MISMATCH` | D | SPEC-02:154 (new text) |
| 3189 | f42-12a | multi_step | ADMIT | D* | A-06b |
| 3190 | f42-12b | invocation | REFUSE ICF | D* | PROFILE-mail:86 (A-06a) |
| 3191 | f42-12d multi-cap backtrack | multi_step | ADMIT | D | SPEC-06:170 |
| 3192 | m11 blocks:10 rollover | multi_step | ADMIT | D* | SPEC-06:72 (A-06d) |
| 3193 | m7 assent | assent | REFUSE `WIRE_SIGNATURE` | D* | SPEC-01:128 (A-06e) |
| 3194 | m7 contract_assents | contract_assents | REFUSE `CONTRACT_ASSENT_INVALID` | D* | SPEC-05:42 step (ii) (A-06e) |
| 3195 | m7 issuer_role | issuer_role | REFUSE `CRED_ISSUER_CLOSED` | AMB | A-05 |
| 3196–3197 | m7 credential / notary | credential, notary_act | REFUSE `WIRE_SIGNATURE` | D | SPEC-05:121 runs before :123; SPEC-05:142 runs before :143 |
| 3198 | l6 policy-apply | owner_command | REFUSE `MANIFEST_MISMATCH` | D | SPEC-03:193 check (4) |
| 3199–3200 | init_verifier | init_verifier | REFUSE `ORIGIN_UNVERIFIED` / ADMIT | D | RUNNERS:48, :208 |

**L1 summary (log rows)**
- Derivable: 3131–3135, 3137–3139, 3146, 3148–3152.
- Derivable, but not exercising their rule: 3130, 3140, 3143, 3144, 3145, 3147.
- 3136: derivable; precedence between its two defects is implicit (A-11).
- Unstated: 3141, 3142 (A-01).
- Lead-requested old rows 3104, 3105, 2732, 2966, 1267, 3106 and 3107: all derive.

**L2 summary**
- Derivable: 918, 3153, 3154, 3156, 3157, 3159–3163, 3168–3171, 3202.
- Derivable, but not exercising their rule: 3155, 3158, 3172.
- Ambiguous: 3165 (A-08).
- Unstated: 3201 (A-02).
- Lead-requested 1613 and 1922: derive (PROFILE-artifact:57, `headers[1:]`) and exercise the draft.24 change.

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| A-01 | BLOCKER | Warm-handover rows 3141/3142 need predecessor heads that no stated rule persists | SPEC-05:186, :189; SPEC-06:212; RUNNERS:180 |
| A-02 | BLOCKER | Row 3201 (off-curve `nostr.names.<other>` → `NAME_VALUE_INVALID`) is not derivable; the D24-FIX-13 claim is missing from the text | SPEC-03:23, :43; SPEC-02:138; `XOnlyPubkey64`; CHANGELOG:22 |
| A-03 | HIGH | The D24-FIX-12/F-31 debit sentence contradicts unchanged row 932 under its literal reading; the case it was written for has 0 vectors | SPEC-06:195 (draft.23 vs draft.24) |
| A-04 | HIGH | RUNNERS:84 (new) and :266 give opposite meanings to a per-step `executor_cfg: null`; rows 1967 and 1687 depend on :266 | RUNNERS:84, :266; SPEC-06:190 |
| A-05 | HIGH | Row 3195: nothing orders `WIRE_SIGNATURE` against `CRED_ISSUER_CLOSED` for `verify_issuer_role_at_height` | RUNNERS:213; SPEC-05:121, :142; SPEC-06:156; SPEC-01:128 |
| A-06 | MEDIUM | 17 draft.24 "closure" vectors do not exercise the rule they are named for | see block |
| A-07 | MEDIUM | `ancestor_log_ids` appears in RUNNERS' LogHeadSeed and persisted log-head, but both closed schemas reject it | RUNNERS:105, :180; SPEC-06:212 |
| A-08 | MEDIUM | `H_policy(owner_policy)` is undefined; row 3165 holds only under an unstated mapping | SPEC-02:138; SPEC-03:36, :43 |
| A-09 | MEDIUM | New contract key-disjointness rule vs `verify_assent` scope; unchanged rows 1080/1245 assent to a one-key self-contract | SPEC-05:43 vs :28 |
| A-10 | LOW | The RUNNERS:81 host-payload contract cannot be expressed in the closed ABI for 11 runner × action pairs (lead's M4) | RUNNERS:81, :256; runner-contract step definitions |
| A-11 | LOW | Row 3136 has two defects; Profile W has no stated position in `verify_log_fraud` | SPEC-05:221; RUNNERS §3.3 |
| A-12 | LOW | Editorial residue: implementation identifiers, a phantom "Step 11e", incomplete journal=None classification | SPEC-04:265; SPEC-03:181; PROFILE-mail:110; RUNNERS:95 |

### A-01 (BLOCKER): rows 3141/3142 depend on an unstated persistence rule (fork L1)

**Text**
- SPEC-05:186 (warm path): walk `journal.log_heads` "recursively via `predecessor_log_id` … failing closed **`CHAIN_FRAME_INVALID`** if ANY interior persisted terminal head is absent".
- The only write rules cover the verified head itself:
  - SPEC-05:189: "Verifiers persist confirmed heads…"
  - SPEC-06:212: "Confirmed `0x14` log heads are persisted…"
  - RUNNERS:180: "-> persist `log-head`"

**Scenario (3141)**
1. The journal seed is empty.
2. Step 0 cold-verifies L2 cp1 with `predecessor_chain` [L1, L0] and gets ADMIT.
3. Step 1 re-verifies L2 cp1 with no chain and no TEA. It wants `CRED_ISSUER_CLOSED`, because `0x0b(log_seal)` on L1 has h_c 749820 ≤ 749830.
4. Under the literal text, L1's head was never persisted, so the result is `CHAIN_FRAME_INVALID`.

3142 is the same with a `LOG_COMPROMISED` closure on L1. No sentence in the corpus says predecessor checkpoints are persisted.

**PoC:** `poc_l1_warm_pred_head_persistence_unstated.py` → CONFIRMED.

**Fix:** Persist each authenticated terminal predecessor as a log-head after a cold or TEA-terminated walk. Alternatively, seed those heads in the two vectors.

### A-02 (BLOCKER): row 3201 cannot be derived (fork L2)

**Text**
- SPEC-03:23 says of `nostr`: "Only `"_"` is read."
- SPEC-03:43 limits SL-IDEN-003 to "`names._` strictly — never arbitrary `names.<other>`".
- SPEC-02:138 returns `NAME_VALUE_INVALID` only for schema or disjointness violations.
- `XOnlyPubkey64` is pattern-only.
- CHANGELOG:22 claims "secp256k1 x-only curve validation across all `nostr.names.<k>`", but the normative diff adds no such rule.

**Scenario:** the value `{"nostr":{"names":{"_":<on-curve>,"bob":"00…00"}}}` has 0 schema errors. A literal reader returns ADMIT; the canonical row is REFUSE. The draft.23 Go peer also admits (pointer only).

**PoC:** `poc_l2_nostr_other_offcurve_unstated.py` → CONFIRMED.

**Fix:** Require every `XOnlyPubkey64` member of an owner-authored value, including `nostr.names.*`, to be a valid BIP-340 x-coordinate (`NAME_VALUE_INVALID`). Otherwise flip the vector to ADMIT.

### A-03 (HIGH): the F-31 debit rule contradicts row 932

**Text**
- SPEC-06:195 in draft.23: "plus `session` whenever mirrored in `session.quotas`".
- Draft.24 adds: "**AND any additional applicable `session.quotas` entry matching `target` … even when the matched capability itself declares no quotas**".
- "applicable" is not defined anywhere else.

**Scenario:** `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` (NDJSON 932; fixture unchanged).
- Session quotas: `(count, mailbox:id/alice:work, reads)` and `(…, lists)`.
- A `mail/read` use matches the capability whose only quota is `reads`.
- Read literally, `lists` matches the target, so it is also debited. That gives `lists` = 1 and 3 reservation lines.
- The vector pins `lists` = 0 and `expect_debit_count` = 2.

The new F-31 vector (3179) uses a session quota that the capability mirrors, so the draft.23 rule already refuses it. There are 0 vectors with a quota-free capability plus an applicable session quota, which is the red-team F-31(2) exploit.

**PoC:** `poc_f31_session_quota_debit_contradiction.py` → CONFIRMED.

**Fix:** Define "applicable" precisely, or keep the literal rule and update row 932. Add a vector with a quota-free capability.

**Severity:** HIGH, matching the R23-6 H-4 calibration. It meets the BLOCKER criterion if the narrow reading is rejected.

### A-04 (HIGH): RUNNERS:84 vs :266 (lead's M3, verified)

**Text**
- RUNNERS:84 is new in draft.24 (absent at `945e99c`): "…or per-step `executor_cfg` / `grant_env` / `contract_env` — an explicit `null` value is identical to omitting that key".
- RUNNERS:266: "explicit per-step `executor_cfg` or `manifests` overrides top-level defaults, including `null`".
- SPEC-06:190: "mandatory `executor_cfg` (`SESSION_INVALID` if absent)".

**Scenario:** `d17-mut-bearer-session-missing-executor-cfg-refuse` (NDJSON 1967), which has a non-empty top-level config.
- Step 1 sets `executor_cfg: null` and wants `SESSION_INVALID`.
- Step 2 omits the key and differs only in `size_bytes` (500 → `true`). It wants ICF, so it passes every session and grant check.
- Under :84, step 1 is step 2's valid twin and would be admitted. Only :266 reproduces the row.
- NDJSON 1687 (`d16-mut-session-executor-ref-all-refusal-paths`, step 2) depends on :266 the same way.

**PoC:** `poc_runners84_vs_266_step_executor_cfg_null.py` → CONFIRMED.

**Fix:** Exempt session_lifecycle per-step `executor_cfg` and `manifests` from the :84 rule, or list them in §2.0.

### A-05 (HIGH): issuer_role precedence (row 3195)

**Text**
- RUNNERS:213 only names `verify_issuer_role_at_height`. No SPEC or PROFILE defines it.
- The nearest stated orders disagree:
  - SPEC-05:121 (credential step 6) and SPEC-05:142 (notary step 3) check the role or signature policy (`WIRE_SIGNATURE`) before the 0x0b break (`CRED_ISSUER_CLOSED`).
  - SPEC-06:156 (invocation 7c) checks 0x0b "BEFORE" the policy and signature.
- SPEC-01:128: "Any mismatch refuses with `WIRE_SIGNATURE`".

**Scenario:** the fixture has two defects.
- The envelope is signed by `bd854f…`, but link.grant is `ff3dd5…`.
- A confirmed 0x0b(grant) at height 749600 has h_c 749500 ≤ the anchor height 749900.

The canonical row is `CRED_ISSUER_CLOSED`. The credential/notary order gives `WIRE_SIGNATURE`, which is what the draft.23 Go peer returned (pointer only).

**PoC:** `poc_issuer_role_m7_precedence.py` → CONFIRMED.

**Fix:** Give `verify_issuer_role_at_height` a numbered order, or isolate the vector to one defect.

### A-06 (MEDIUM): 17 new vectors do not exercise their rule

Each vector below would still pass on a verifier that lacks the rule it is named for.

- **(a) 3190 (F-42 12b, PROFILE-mail:86).** Both folder-mismatch vectors also fail the grant's folder predicate against the actual folder, which the draft.23 rule already caught. 0 of 256 mail/read points isolate the new rule.
- **(b) Checkpoint metering (PROFILE-agent:106, constraints.json:75).**
  - The suite's only checkpoint is 3189 step 2. It refuses through the duration formula (no `max_wall_sec`). Starts would be 1 + 1 ≤ 2, so the starts quota never decides it.
  - Draft.24 rules with and without metering give the same rows.
  - The GONE positive was replaced by a halt row, not by a negative.
- **(c) M-10 session clocks.**
  - No admitted `close` has exp − now > 3600; the "plus3600" vector uses +300.
  - The extend +3601 vector (3178) also omits a prior quota (SPEC-06:188), which gives the same code.
- **(d) M-11 blocks:N buckets (3192).** The anchor 750010 is ≡ 0 mod 10, so grant-anchored and epoch-aligned buckets coincide. There is no row-account bucket vector.
- **(e) M-7 zero writes (3193/3194).** The only spent seal is `contract.seal`, which assent and contract_assents never evaluate (SPEC-05:42 steps 1–7). The zero-closure checks cannot fail.
- **(f) Fork L1 rows.**
  - 3140: cp_next is lawful, so strict stop is never needed.
  - 3143: the frozen log is the direct predecessor.
  - 3144, 3145 and 3147: h_cp < h_c.
  - 3130: masked by the superseded-head rule.
- **(g) Fork L2 rows.**
  - 3158: the target also lacks `link.origin`.
  - 3155: the draft.23 count already admits.
  - 3172: tests writer suspension, not `custody_broken`.

**PoCs:** `poc_d24_fix12_vectors_nondiscriminating.py`, `poc_l1_d24_log_vectors_nondiscriminating.py`, `poc_l2_d24_vectors_not_discriminating.py` → all CONFIRMED.

**Fix:** Add one isolating vector per rule.

### A-07 (MEDIUM): `ancestor_log_ids` in prose but not in the schemas (fork L1)

- RUNNERS:105 and :180 put `ancestor_log_ids` in LogHeadSeed and in the persisted log-head.
- The closed LogHeadSeed and log-head JournalEntry schemas reject it, and SPEC-06:212 omits it.
- A verifier that follows RUNNERS would write entries that fail `WIRE_MEMBER`. No row is affected today.

**PoC:** `poc_l1_ancestor_log_ids_prose_vs_schema.py` → CONFIRMED.

**Fix:** Add the member to both schemas and SPEC-06:212, or delete it from RUNNERS.

### A-08 (MEDIUM): `H_policy` undefined; row 3165 ambiguous (fork L2)

- "H_policy" appears only at SPEC-02:138.
- The fixture pin equals `SHA256(JCS({"m":2,"pks":[x-only]}))`.
- The literal `SHA256(JCS(owner_policy))` and the compressed-key form both give ADMIT.

**PoC:** `poc_l2_mofn_hpolicy_undefined.py` → CONFIRMED.

**Fix:** Define H_policy in SPEC-03 §1.2.

### A-09 (MEDIUM): key-disjointness scope vs `verify_assent`

**Text**
- SPEC-05:43 is new in draft.24 (0 occurrences in draft.23). Inside the verify_assent bullet it says: "all `signing_policy.pks` sets … MUST be pairwise disjoint (`CONTRACT_TERMS_MISMATCH`, blocking 1-key named+key-only self-contracts)".
- SPEC-05:28 limits that refusal to "both `verify_contract_assents` and grant execution".
- The numbered per-assent order (steps 1–7) omits the check.

**Rows affected:** unchanged NDJSON 1080 (ADMIT) and 1245 (`CONTRACT_ASSENT_INVALID`). Both verify assents on such a contract (`id/alice-v2` and key-only `p2` share `16adaf…`). They derive only under the :28 scope; under :43 both become `CONTRACT_TERMS_MISMATCH`.

**PoC:** `poc_assent_selfcontract_disjointness_scope.py` → CONFIRMED.

**Fix:** State whether `verify_assent` enforces disjointness, and rebuild these two fixtures if it does.

### A-10 (LOW): RUNNERS:81 vs the closed ABI (lead's M4, verified)

The pairs that cannot be expressed:
- commit_edge has no `raw_message_hex`.
- `SiblingRowStep` carries only input bytes and path.
- Bearer and session_lifecycle have no `raw_message_hex`. This is moot, since guardian messages cannot use bearer sessions.
- multi_step_journal, restart_recovery and single_use_anti_dos all run invocations but are not listed in RUNNERS:81, and each lacks some payload keys.

No vector uses any of these pairs.

**PoC:** `poc_runners81_host_payload_abi_gaps.py` → CONFIRMED.

**Fix:** List every runner that runs invocations, and either add the keys or declare those pairs out of scope.

### A-11 (LOW): row 3136 precedence (fork L1)

- The permanent end-of-life `cp_prev` gives `CHAIN_FRAME_INVALID` (SPEC-05:221).
- The P2A spend fails Profile W, which gives `CHAIN_TX_CONSTRUCTION`.
- Only SPEC-05:221's "FIRST … then" orders them, and RUNNERS §3.3 has no `verify_log_fraud` row. The Go peer returned `CHAIN_TX_CONSTRUCTION`.

**PoC:** `poc_l1_mode4_eol_p2a_vs_profile_w.py` → CONFIRMED.

**Fix:** Add a `verify_log_fraud` row to §3.3.

### A-12 (LOW): editorial residue

- **(1) Implementation identifiers.** SPEC-04:265 is new in draft.24 and uses `_party_matches_actor`. This is the same class as L-9, which D24-FIX-16 claims to have fixed. SPEC-03:181 (auth-upgrade, used by 2257) still uses `_rp_id_matches_service`.
- **(2) Phantom step.** PROFILE-mail:110 cites "Step 11e"; SPEC-06 §4 stops at 11d.
- **(3) journal=None classification.** RUNNERS:95 classifies 16 entrypoints. 12 security runners appear in neither list. 314 of their 330 rows omit `journal`, so their behaviour can be derived only by exclusion.

**PoCs:** `poc_editorial_residue_d24.py`, `poc_l2_impl_identifiers_in_text.py` → CONFIRMED.

## 4. Prior-finding regression

| draft.23 ID | Status | Evidence |
|---|---|---|
| BLK-1 | FIXED | RUNNERS:81, :254, :265; PROFILE-agent:50; SPEC-06:194. 119 of 119 points consistent; 936 and 3104 carry payloads. |
| BLK-2 (row derivability) | FIXED | SPEC-05:155; 3104 derives; pair 3134/3135 added (L1). |
| BLK-3 | PARTLY | False ADMIT closed by SPEC-05:186, but the new vectors are unstated (A-01) and A-07 is open. |
| H-3 | FIXED | SPEC-04:62; NDJSON 2948 and 2949 (L2). |
| H-4 | FIXED | SPEC-06:213 and RUNNERS:80 now state the `JOURNAL_LOST` rule (NDJSON 2165). |
| H-5 | FIXED | RUNNERS:130; 0 conflicts (L2). |
| H-6 | FIXED | SPEC-01:243 types `DeviceSignatureEntry.pk` by algorithm (NDJSON 2119). |
| H-7 | FIXED | SPEC-03:193 and RUNNERS:177/:225 give the exact order; 3096 derives; 3198 isolates check (4). |
| H-8 | FIXED | SPEC-04:130, :157, :161 (L2). |
| H-9 | FIXED | PROFILE-artifact:75; 3163 (L2). |
| H-10 | FIXED in text | h_cp1 defined; vector residue in A-06f. |
| M-4 | FIXED | RUNNERS:80, :96, :262, :263. |
| M-5 | PARTLY | Table completed; the new :84 contradicts :266 (A-04). |
| M-6 | FIXED | SPEC-05:42 steps (i)–(iii). |
| M-7 | PARTLY | Credential and notary vectors exercise the rule; assent vectors are vacuous (A-06e); issuer_role is ambiguous (A-05). |
| M-8 | PARTLY | m8-b is masked (A-06g). |
| M-9 | FIXED | SPEC-06:212; d10-l9 cleaned. |
| M-10 | PARTLY | A-06c. |
| M-11 | PARTLY | Duration and halt are now vectored; anchor and row bucket are not (A-06d). |
| M-12 | PARTLY | `label` pinned by 3183; T_ref and `#` not re-checked. |
| M-13 | PARTLY | Direct site pinned (3149–3152); `reorg_prev_*` untested at 4 sites (L1). |
| M-14 | PARTLY | (a) and (b) FIXED; (d) and (e) NOT FIXED (3140, 3143). |
| M-20 | FIXED in text | SPEC-02:153, :268; 3148. |
| M-21 | PARTLY | The text uses streaming h_seg, but the CHANGELOG and the 3147 note say "earliest" (L2). |
| M-22 | FIXED | 3171. |
| M-23 | PARTLY | Outcome is now stated, but 3172 does not test it. |
| L-1 | FIXED | "Step 11e" residue remains (A-12). |
| L-2 | FIXED | RUNNERS:79. |
| L-3 | FIXED | Digests verified. |
| L-8 | PARTLY | 0 vectors (L1). |
| L-9 | PARTLY | New `_party_matches_actor` (A-12). |

## 5. Notes (unconfirmed, no row impact found)

- **Depth-1 R8.5 stage.** SPEC-06:158 (Step 9) and :171 (Step 12) both place the check. Draft.24 added matching payloads to the 3 depth-1 R8.5 fixtures, so both orders give the same rows.
- **Disjointness wording.** SPEC-05:28 restricts sharing for key-only parties only; :43 applies to all parties. No vector has two named parties sharing a key.
- **Unregistered unit.** Row 932 uses the unit `lists`, which is not a registered `seallink/count` unit, and nothing refuses it.
- **Note text drift.** The f27 vector's note says "where.folder", but the fixture drops `tool_name`. The m10 "plus3600" vector's name does not match its +300 expiry.
- **RUNNERS:176 vs SPEC-03:178.** RUNNERS:176 maps `expected_hosts` failures to `WIRE_SIGNATURE`, while SPEC-03:178 gives `AUTH_CHALLENGE_INVALID`. The SPEC is authoritative (RUNNERS:170), and rows 2190, 2254 and 2257 follow it.
- **Fork notes:**
  - The RUNNERS:98 key grammar has no `mrh=` part (affects the 3106/3107 closure keys).
  - `seen_binding_regs` membership is not defined.
  - The arity of `sighash_bytes` is not defined.

## 6. Files created

All in `audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom/`:
- **PoCs** (each with a `.log`): `poc_f31_session_quota_debit_contradiction.py`, `poc_runners84_vs_266_step_executor_cfg_null.py`, `poc_issuer_role_m7_precedence.py`, `poc_d24_fix12_vectors_nondiscriminating.py`, `poc_assent_selfcontract_disjointness_scope.py`, `poc_runners81_host_payload_abi_gaps.py`, `poc_editorial_residue_d24.py`, `poc_l1_*.py` (4), `poc_l2_*.py` (4).
- **Checks:** `check_row_order.py`, `check_host_payload_zero_default.py`, `check_changed_and_gone_rows.py`, `scan_mail_read_folder.py`.
- **Runner:** `run_all.py`, writing `run_all.log` (19 of 19 exit 0).
- **Scans and data:** `extract_cases.py` (writes `cases_d24.json`, `cases_d23.json` and `all_ids_*.json`), `census.py`, `scan_host_payload.py`, `a_siblings.py`, `a_migration_fed_diff.py`, `fixture_change_scan.py`, `fixture_change_paths.py`, `fixture_changed_cases.json`, `scan_session_quota_rules.py`, `scan_agent_session_ops.py`, `scan_step_executor_cfg_null.py`, `scan_fido2_origins_and_r85.py`, `scan_contract_party_key_overlap.py`, `jdiff.py`, `wdiff_fragments.py`, `d23_d24_fragments.txt`, `d23_d24_normative.{diff,wdiff}`, and fork helpers `l1_*` and `l2_*`.
