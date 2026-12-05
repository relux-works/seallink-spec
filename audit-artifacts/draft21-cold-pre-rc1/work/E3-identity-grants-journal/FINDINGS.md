# Slice E3 — Identity, grants, journal, sessions, migration, federation (`v1.0.0-draft.21`, `bd4e015`)

*Saved by the lead from the slice-E3 clean-room auditor's report; the sub-agent could not write `.md` files. The lead re-checked E3-01 and E3-02 against the raw files (end of file). To reproduce everything, run `bash audit-artifacts/draft21-cold-pre-rc1/work/E3-identity-grants-journal/run_all.sh` from the repo root (~55 s). The log is `poc_run.log`, byte-identical across two runs, sha256 `6238359a…`.*

**Result.** From the text alone, a clean-room implementation cannot reproduce two vectors:
- E3-01: extend-time token rotation;
- E3-02: a root-cancel admitted without local host context.

RUNNERS §2.2's JournalSeed contract contradicts the schema and 168 cases (E3-03). Most other draft.21 items are consistently specified, but four lack a discriminating vector. Totals: 2 BLOCKER, 1 HIGH, 7 MEDIUM, 2 LOW.

## 1. Method and Task 1 (normative anchors)
- **Read, clean-room** (no `tools/`):
  - in full: SPEC-03, SPEC-06, SPEC-07, RUNNERS.md;
  - in part: SPEC-05 §1–§4.2, SPEC-01 §7, SPEC-02 §4 and §6;
  - schemas: invocation, grant, manifest, common, runner-contract;
  - registries: object-types, refusal-codes, actions, key-roles;
  - PROFILE-mail-v1 and PROFILE-agent-v1 (skim).
- **Tooling:** pure-Python JCS, H_tag, object_id and BIP-340 (self-tested); jsonschema 4.23.
- **Runs:** 15 PoCs plus `verify_clean_checks.py`.

| Item | Anchors | Consistent across corpus | Vector outcome derivable from text |
|---|---|---|---|
| D21-FIX-23 `signer_class` | SPEC-03:102; SPEC-06:212; RUNNERS:163 | yes | yes |
| D21-FIX-23 4-tuple migration watermark | SPEC-07:43, :45; SPEC-06:212; RUNNERS:166, :251 | yes | yes, but no vector discriminates (E3-04a) |
| D21-FIX-24 zero pre-auth journal mutation | scattered markers, see below | partial | partial (E3-07, E3-11) |
| D21-FIX-24 extend opener-seal pre-check | SPEC-06:185, :188 | yes | order untested (E3-04b) |
| D21-FIX-24 rotated `token_sha256` supersession | SPEC-06:188–190; rotation never defined | **no** | **no** (E3-01) |
| D21-FIX-25 framework `0x07` fallback | SPEC-05:46 | gap for grant-anchored child contracts | not discriminated (E3-04d) |
| D21-FIX-25 `anchor_time` without height | SPEC-05:43, :46 | yes | yes |
| D21-FIX-25 credential Risk Class 1 | SPEC-05:118; SPEC-02:183/186; RUNNERS:52, :75 | yes | yes |
| D21-FIX-16 `single_use`+`delegate` ban | SPEC-06:45, :94; grant schema allOf[4] | yes | yes |
| D21-DEC-10 `SEAL_SPENT` closing vs non-closing | SPEC-02:308, :313; SPEC-06:164; registry | yes | yes |
| D21-DEC-10 `.e5`/`+e5`; `payload.type`; member-entry 8192 cap | SPEC-01:202, :210, :17, :211 | yes | yes |
| D21-DEC-10 `#` ban | SPEC-01:233; HttpsUri/RelayUri patterns | yes | not discriminated (E3-04c) |

**The "5 sites" of zero pre-auth journal mutation are never enumerated by the corpus.**
- Every "5-site" occurrence instead refers to the 0x14 catch-up: SPEC-05:195; RUNNERS:165, :229, :231; PROFILE-artifact:31, :35, :38.
- The explicit pre-auth markers are spread across the corpus:
  - SPEC-03:87: cert-entry-proof;
  - SPEC-03:147: manifest-head in 10 entrypoints;
  - SPEC-03:179: auth named mode;
  - SPEC-07:70 and RUNNERS:252: federation;
  - RUNNERS:162: owner_command;
  - RUNNERS:163: statement;
  - RUNNERS:166/:251: migration.

## 2. Verified clean
All 18 checks pass (`verify_clean_checks.py`):
- **C1:** D21-FIX-16 vector fails Step 8 and is schema-valid without `delegate`.
- **C2:** member-entry cap is 8192.
- **C3:** `.e5`/`+e5` → Step 2c → `WIRE_NUMBER`.
- **C4:** `payload.type` has no root fallback.
- **C5:** `SEAL_SPENT` non-closing anti-DoS is consistent across sources.
- **C6:** credential `tip_age` 3600 admits, 3601 refuses.
- **C7:** `anchor_time` without height → `CHAIN_FRAME_INVALID`.
- **C8:** `signer_class` partition works.
- **C9:** migration-applied has 8 fields.
- **C10:** root-rotate with `device_proof={}` → `DEVICE_UNAUTHORIZED`.
- **C11:** foreign service with device-signed statement → `DEVICE_UNAUTHORIZED`.
- **C12:** the 6 override-cancel vectors hold, given a `pending_override`.
- **C13:** policy-apply without a paired statement → `MANIFEST_UNAVAILABLE`.
- **C14:** forged federation grant fails at Step 9b.4 with zero writes.
- **C15:** bearer `mail/send` raw-body mismatch → `INVOKE_CONSTRAINT_FAILED`.
- **C16:** same `source_name` with pos 20 ≤ 20 → `SERVICE_MIGRATION_INVALID`.
- **C17:** owner-command nonce replay after restart → `INVOKE_REPLAY`, Δe 0.
- **C18:** statement-head idempotent.

Two further checks also hold:
- The verify_owner_command stage order in SPEC-03:190 equals RUNNERS:162.
- The `actions.json` risk classes equal RUNNERS §2.

**Task 2 spot-check (33 cases):**
- 20 match the text.
- 2 credential pairs and 3 wire singles match.
- 6 match but do not discriminate the draft.21 rule.
- Gaps: E3-01, E3-02, E3-05, E3-06, E3-08, E3-09.

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| E3-01 | BLOCKER | `op="extend"` token rotation is unspecified, but a vector requires it | SPEC-06:182, :188 |
| E3-02 | BLOCKER | A root-cancel ADMITs without `local_host_id` or `pending_override`; the text fails closed | SPEC-03:196; RUNNERS:201 |
| E3-03 | HIGH | RUNNERS §2.2 JournalSeed contract contradicts the closed schema and 168 vector cases (duplicates slice-A A-03) | RUNNERS:8, :89, :92–98; runner-contract JournalSeed |
| E3-04 | MEDIUM | Four draft.21 rules have no discriminating vector: (a) 4-tuple watermark, (b) extend opener-seal order, (c) `#` ban, (d) framework fallback | SPEC-07:36, :39–40, :43; SPEC-06:184–185; SPEC-01:233; SPEC-05:46 |
| E3-05 | MEDIUM | Replayed auth nonce: RUNNERS gives `INVOKE_REPLAY` after expiry, SPEC-03 gives `AUTH_CHALLENGE_INVALID` | SPEC-03:178, :181; RUNNERS:155, :161 |
| E3-06 | MEDIUM | External CAS witness ahead of the store: the vector says `JOURNAL_FENCED`, SPEC-06 §6(4) and RUNNERS `drift` say `JOURNAL_LOST` | SPEC-06:213–215; RUNNERS:110 |
| E3-07 | MEDIUM | verify_statement order is undetermined (0x0b vs signer auth; foreign own-host kinds) | SPEC-03:102–103; RUNNERS:163 |
| E3-08 | MEDIUM | verify_statement has no refusal code for a missing `trust_root_pin` when `device_proof` is present | SPEC-03:102, :190; RUNNERS:162–163 |
| E3-09 | MEDIUM | RUNNERS §4 input tables drift from the closed schema; one vector flips verdict (duplicates slice-A A-04) | RUNNERS:201, :207–209, :244, :249, :252 |
| E3-10 | MEDIUM | policy-apply equalities: RUNNERS describes a different triple; no negatives (duplicates slice-A A-05) | SPEC-03:193; RUNNERS:162, :209 |
| E3-11 | LOW | The 5 sites are not enumerated; Step 5.5 orders a durable seal closure before the signer-key check | SPEC-06:146; SPEC-02:297; SPEC-03:190 |
| E3-12 | LOW | Misleading draft.21 vector notes/ids; 21 notes cite implementation line numbers | SPEC-01:212–213, :241 |

### E3-01 (BLOCKER)
- **Anchors:**
  - SPEC-06:182: "Optional caller-supplied `bearer_token` format (`op == "open"` …)".
  - SPEC-06:187: `open` "mints a 32-byte CSPRNG bearer token".
  - SPEC-06:188: `extend` "appends an updated `session-state` entry (`op = "extend"`, `request_id`, `nonce`) … Any superseded `token_sha256` MUST be permanently rejected".
  - Nothing mints, accepts or records a new token on extend, or defines "superseded".
- **Scenario** (`d21-fix24-session-extend-rotated-token-superseded-refuse`):
  1. `open` with T1 = `6e821a9f…`.
  2. `extend` with step `bearer_token` T2 = `f94bd5fa…`.
  3. Use T1. Vector: REFUSE/`SESSION_INVALID`. Text: ADMIT.
  4. Use T2. Vector: ADMIT. Text: `SESSION_INVALID`.
- **PoC:** `poc_extend_token_rotation.py` → `RESULT: CONFIRMED … text-derived steps 3-4 = [('ADMIT', None), ('REFUSE', 'SESSION_INVALID')] vs vector [('REFUSE', 'SESSION_INVALID'), ('ADMIT', None)]`.
- **Fix:**
  - Specify that `extend` accepts or mints a `bearer_token`, records its `token_sha256` in the extend `session-state` entry, returns it, and supersedes all earlier tokens.
  - Document the step field in RUNNERS §4.6.

### E3-02 (BLOCKER)
- **Anchors:**
  - SPEC-03:196: "`subject.host_id == local_host_id`, and `subject.override_id == pending_override.override_id`, failing closed **`DEVICE_UNAUTHORIZED`** … or `subject.host_id != local_host_id`; … **`MANIFEST_MISMATCH`** on `pending_override` mismatch".
  - RUNNERS:201 lists `local_host_id`, not `expected_host_id`.
- **Scenario** (`d21-fix19-root-cancel-admit`):
  - Subject host `id/station-a`, link.grant-signed.
  - Inputs carry only `chain`, `statement` and `trust_root_pin`: no `local_host_id`, `expected_host_id` or `pending_override`.
  - Text: fail closed. Vector: ADMIT.
  - The six override-cancel vectors carry the host as the undocumented `expected_host_id`. `local_host_id` is used by 0 vectors.
- **PoC:** `poc_root_cancel_without_local_context.py` → CONFIRMED.
- **Fix:**
  - Keep the fail-closed text.
  - Give the vector `local_host_id` plus a `pending_override` (or expect a refusal).
  - Rename `expected_host_id` → `local_host_id`, or document the alias.

### E3-03 (HIGH)
- **Divergence in the vectors:**

  | Seed | Count | How vectors encode it |
  |---|---|---|
  | `auth_nonces` | 104 | keyed by bare nonce |
  | `sessions` | 32 | keyed by SHA256(token) |
  | `closures` | 23 | keys outside the RUNNERS grammar; 5 lack `subject` |
  | `manifest_heads` | 6 | list with `reg_key`/`sha256` |
  | `quotas_used` | 3 | list, scope `own:<gid>` |
  | `nonces` | 1 | map |

- **Undefined semantics:** 15 seeds rely on meanings defined nowhere, e.g. closure key `71b39974…:1` → `{"cause":"GRANT_ROW_STOPPED"}`.
- **PoC:** `poc_journalseed_contract_drift.py` → `RESULT: CONFIRMED 168 vector cases … (7 distinct contradictions)`.
- **Fix:** regenerate §2.2 from the schema, and define the closure-key, scope and `reg_key` grammars.

### E3-04 … E3-12
Summarized in the table above. Each has its own PoC in this directory, and all print `RESULT: CONFIRMED`:

| ID | PoC(s) |
|---|---|
| E3-04 | `poc_migration_watermark_nondiscriminating.py`, `poc_extend_opener_seal_nondiscriminating.py`, `poc_fragment_ban_vector.py`, `poc_framework_fallback_nondiscriminating.py` |
| E3-05 | `poc_auth_nonce_replay_order.py` |
| E3-06 | `poc_witness_ahead_code.py` |
| E3-07 | `poc_statement_order_underdetermined.py` |
| E3-08 | `poc_statement_trust_root_pin_code.py` |
| E3-09 | `poc_runner_input_drift.py` |
| E3-10 | `poc_policy_apply_equalities.py` |
| E3-11 | `poc_preauth_sites_enumeration.py` |
| E3-12 | `poc_misleading_vector_notes.py` |

Fixes as in the auditor's report:
- E3-04: add 4 discriminating vectors; specify the grant-anchored framework fallback.
- E3-05: merge nonce reuse into the RUNNERS:161 `AUTH_CHALLENGE_INVALID` stage before the expiry check.
- E3-06: define "external witness ahead with the same `write_token` → `JOURNAL_FENCED`".
- E3-07: order the stages explicitly (foreign refusals after wire; signer authentication before 0x0b/role-closure; closures only after authentication).
- E3-08: state the code and add a valid-proof / wrong-pin vector.
- E3-09: generate the RUNNERS §4 columns from the schema.
- E3-10: align RUNNERS with SPEC-03:193 and add 3 negatives.
- E3-11: enumerate the sites normatively and order the key match before the seal closure, or exempt it.
- E3-12: fix the notes; cite SL-* rule ids.

## 4. Notes (unconfirmed)
- `owner_manifest: null` behaves as absent, which falls back to the chain and gives `DEVICE_UNAUTHORIZED`. SPEC-03:190 says missing gives `MANIFEST_UNAVAILABLE`.
- RUNNERS:89 does not classify `assent`/`contract_assents`.
- Auth-upgrade-only checks are unplaced in RUNNERS:161.
- The `"session-open"` nonce scope is unused.
- SessionSeed `opener_auth_seal` has type RevocableSeal but the journal entry uses Seal.
- MigrationAppliedSeed requires only `migration_id`.

## 5. Files
- Helpers: `e3common.py`, `slcrypto.py`, `slschema.py`, `extract_cases.py`.
- Checks and PoCs: `verify_clean_checks.py`, 15 `poc_*.py`.
- Runner: `run_all.sh`, `poc_run.log`.
- Exploration: `explore/` (non-essential).

## Lead re-check (raw files)
- **E3-01:**
  - SPEC-06:182 documents `bearer_token` only for `op == "open"`.
  - SPEC-06:188 says "Any superseded `token_sha256` MUST be permanently rejected (`SESSION_INVALID`)" without defining rotation; `grep rotat` finds no token rotation rule.
  - The vector's steps: (1) open with `bearer_token` `6e821a9f…`; (2) extend with `bearer_token` `f94bd5fa…`; (3) old token → `REFUSE SESSION_INVALID`; (4) new token → ADMIT.
  - CONFIRMED.
- **E3-02:**
  - `d21-fix19-root-cancel-admit` has input keys `['chain', 'statement', 'trust_root_pin']`, statement_kind `root-cancel`, subject `{host_id: id/station-a, override_id: dffc322f…}`, expected `ADMIT`.
  - SPEC-03:196 mandates fail-closed `DEVICE_UNAUTHORIZED` / `MANIFEST_MISMATCH` without a matching `local_host_id` / `pending_override`.
  - CONFIRMED. The canonical behaviour is fail-open relative to the normative text.
