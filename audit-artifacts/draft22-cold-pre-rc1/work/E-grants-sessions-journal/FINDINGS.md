<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

## Slice E (grants, sessions, journal): SealLink `v1.0.0-draft.22` (`20750ef`), clean-room

I could not write `FINDINGS.md` or `FINDINGS.txt`: the harness refuses report files from subagents, so this message is the full report.

**Result: 3 BLOCKER, 1 HIGH, 5 MEDIUM, 2 LOW.**
- All three BLOCKERs are canonical rows that cannot be reproduced from the corpus. They sit in the SPEC-06 §6 journal machinery, which draft.22 itself touched (D22-FIX-10/11).
- None is a security bypass.

**Draft.21 re-checks.** I re-adapted all eight PoCs that errored on draft.22.
- Seven of the eight items are fixed: BLK-3, BLK-4, M-13, M-14, the M-15 pin code, the M-10 extend order, and E3-03.
- The eighth (M-15 statement order) is fixed in SPEC-03, but `RUNNERS.md` still diverges from it; that residual is E-10.
- Separately, three M-10 items are still undiscriminated by any vector (E-09).

**Your stop-coin request.** The canonical row `d10-b2-bearer-depth2-stop-coin-spent-refuse` is derivable from the text; the Rust team's hypothesis is not supported (details under Verified clean).

**Run.** `bash audit-artifacts/draft22-cold-pre-rc1/work/E-grants-sessions-journal/run_all.sh` takes about 80 s.
- 21 scripts: 12 print CONFIRMED (exit 0), 9 print NOT-CONFIRMED (exit 1), 0 errors.
- `poc_run.log` sha256 is `8f50d2d0749a78cd19306070633b610a9833c76121680fdbd7175b8e0a506e96`, byte-identical across two runs.

### 1. Scope and method
- **Clean-room.** I read no `tools/*.py` and no other implementation code.
- **Normative text read in full:**
  - SPEC-06 and SPEC-07;
  - SPEC-03 §3.1 (statement and set-entry parts), §3.2, §5 and §6;
  - SPEC-02 §6 and SPEC-05 §2.2;
  - RUNNERS §2, §3.3, §4.2, §4.3, §4.6, §6 and §7.
- **Read in part:** PROFILE-agent §6 and PROFILE-mail.
- **Schemas:** runner-contract (JournalSeed, step definitions, runner inputs), invocation (JournalEntry), grant (delegate ranges), and `registry/key-roles.json`.
- **Vector data:** `security-conformance.json` (parsed once per script), the refusal matrix, and trace-01, trace-03 and trace-04.
- **Helpers:** pure-Python JCS, H_tag, object_id and BIP-340, plus jsonschema 4.23 validation against `schemas/`.
- **Task 1 was targeted, not exhaustive.** I derived the outcome from text only for these vector families:
  - root-cancel and statement ordering;
  - session extend, token rotation and opener seal;
  - bearer per-use refusal codes;
  - journal seeds, attended recovery and replay tamper;
  - policy-apply, auth nonce and migration watermark;
  - commit_edge single-use;
  - the D22-FIX-05 vectors and your stop-coin row.
- **Corpus-wide scans:** quota kinds, windows and bucket ids; journal post-condition assertions; recovery and boundary entries.

### 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| BLK-3: extend-time token rotation | `poc_r21_extend_token_rotation.py`. SPEC-06:182, :188 and :190 now define it. The derived bearer steps (old token REFUSE SESSION_INVALID, new token ADMIT) match the vector under both readings of the open step. | Fixed |
| BLK-4: root-cancel local context | `poc_r21_root_cancel_local_context.py`. All 9 root-cancel vectors carry `local_host_id` and `pending_override`; 0 vectors use `expected_host_id`; RUNNERS:205 documents both inputs. | Fixed |
| M-13: replayed auth nonce code | `poc_r21_auth_nonce_replay_order.py`. SPEC-03:178/:181 and RUNNERS:164 agree on AUTH_CHALLENGE_INVALID before expiry. 0 auth vectors expect INVOKE_REPLAY. | Fixed |
| M-14: external CAS witness ahead of store | `poc_r21_witness_ahead_code.py`. SPEC-06:213/:215(4) and RUNNERS:111/:112 give FENCED for `d19-mc1-cas-ew-pos-ahead` and LOST for `d19-mc1-jcf-noew-pos-mismatch`. | Fixed |
| M-15b: code for an omitted `trust_root_pin` | `poc_r21_statement_trust_root_pin_code.py`. SPEC-03:102 stage (4) now says DEVICE_UNAUTHORIZED. | Fixed |
| M-10a: extend checks the opener seal before the grant | `poc_r21_extend_opener_seal_order.py`. The d21-fix24 before-grant vector has a different extender seal, a spent opener seal and a closed grant window, so it discriminates. Closure durability is shown on the extend path. | Fixed |
| M-10b: watermark `source_name` component | `poc_r21_migration_watermark.py`. 65 migrations reach proof (d); `d22-fix19-migration-aba-activate-return-admit` discriminates the 4-tuple from the 3-tuple. | Fixed (`label` part: see E-09) |
| E3-03: JournalSeed contract | `poc_r21_journalseed_contract.py`. 1024/1024 seeds validate against the closed schema. | Fixed |
| Task 4: policy-apply | `verify_clean_checks.py` C1. RUNNERS:165 codes equal SPEC-03:193. Each of the 3 d22-fix19 negatives has exactly one defect, valid signatures and a bound `statement_id`. | Clean |
| D22-FIX-05 auth-challenge vector | C2. The signature is valid and the entry key differs from `auth_pubkey`. AUTH_KEY_UNPINNED precedes the seal check (SPEC-03:179, RUNNERS:164), so 0/0 writes derive. | Clean |
| Session-open order samples | C3. A missing grant gives SESSION_INVALID before the nonce check. At now == `not_after_unix`, GRANT_WINDOW_CLOSED (step 6) beats SESSION_INVALID (step 6a). | Clean |
| commit_edge single-use `expect_total_entries = 3` | C4. One `manifest-head` (provider binding, SPEC-06:30 with SPEC-03:147), one reservation and one settlement. | Clean |
| d22 migration ABA vectors | C5. Source `id/host-b` at pos 5 passes; same source at pos 19 against watermark 20 is refused. | Clean |
| trace-03 step-4 | C6. Same payload, wire-valid signature by a non-recipient key: Step 5.5 WIRE_SIGNATURE comes before the Step 5.6 cached receipt. | Clean |
| Your request: stop-coin row, step `open-d2` | `poc_stopcoin_notary_control.py` (NOT-CONFIRMED, i.e. hypothesis rejected). See the detail below the table. | Canonical outcome derivable |
| `use_txid` auto-derive (D22-FIX-17) | `d9-m3-single-use-auto-derived-use-txid-admit` derives from SPEC-06:64. | Clean |

**Stop-coin detail.**
- No corpus rule binds a stop key to the notary. SPEC-06:120 describes custody ("controlled by a pinned notary"); Step 9 (SPEC-06:158) and the per-use check (:192) test liveness only, using the SPEC-02:292/:296 state table.
- The fixture's stop coin at `open-d2` passes that table: confirmed at height 749990 (depth 21), P2WPKH script equal to `0014||HASH160(stop pk)`, unspent. At step `stop-spent` it is revoked, giving SESSION_INVALID.
- A "stop key equals the notary's key" check would contradict `registry/key-roles.json`. The `link.notary` key is x-only BIP-340 and its role forbids chain transactions. The notary owner key's role (`name_owner`) does not allow stop-coin spends.

### 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| E-01 | BLOCKER | JournalSeed with omitted `chain_scope` is treated as bound by some vectors and unbound by others | RUNNERS:91; SPEC-06:204, :215, :143 |
| E-02 | BLOCKER | The text's rules for clearing an attended-recovery fence contradict canonical rows | SPEC-06:216, :215(3); invocation.schema.json:878 |
| E-03 | BLOCKER | Three replay_journal_tamper rows expect JOURNAL_LOST where the text gives WIRE_TYPE/WIRE_MEMBER, or depends on an undefined input | SPEC-06:212, :220; SPEC-01:46; RUNNERS:250; runner-contract:5646 |
| E-04 | HIGH | Bearer per-use: a presented object from another chain gives SESSION_INVALID, but the text passes CHAIN_MISMATCH through unchanged | SPEC-06:190, :135, :183, :193 |
| E-05 | MEDIUM | `pending_override` has no defined shape; 2 rows need an unstated default | SPEC-03:196; runner-contract:1681, :6191; RUNNERS:205 |
| E-06 | MEDIUM | D22-FIX-05: the rule is normative only inside an optional module, one entrypoint is unnamed, and 1 of 6 claimed entrypoints has a vector | SPEC-07:54, :70; SPEC-06:146; SPEC-03:179, :190; RUNNERS:202, :220–222 |
| E-07 | MEDIUM | No vector asserts the per-use "durable SEAL_SPENT closure" on a spent opener seal | SPEC-06:190; RUNNERS:253 |
| E-08 | MEDIUM | Four SPEC-06 §2.2 quota MUSTs have no vector | SPEC-06:69, :72, :73 |
| E-09 | MEDIUM | Draft.21 residuals: watermark `label`, framework T_ref fallback and the `#` ban are still undiscriminated | SPEC-07:43; SPEC-05:46, :53; SPEC-01:233 |
| E-10 | LOW | RUNNERS `verify_statement` row diverges from SPEC-03 in 3 points; the 0x0b check's stage is unstated | SPEC-03:102; RUNNERS:166, :158 |
| E-11 | LOW | Adopting a caller-supplied `bearer_token` at `op = "open"` is only implied | SPEC-06:182, :187; RUNNERS:254 |

#### E-01 (BLOCKER): the JournalSeed `chain_scope` default contradicts itself

**Anchors:**
- RUNNERS:91: optional `network`/`genesis`/`chain_scope` "defaults to verifier `(pinned_network, pinned_genesis)`".
- SPEC-06:215(1): "if `chain_scope` is unbound (`null`), binding succeeds ONLY when `pos == 0`, `witness_pos == 0`, no explicit `witness_commitment` is set, and any `external_witness.{network, genesis}` matches … -> else **`CHAIN_MISMATCH`**".
- SPEC-06:215(2): "…matching `journal_id` & `(network, genesis)` -> else `JOURNAL_LOST`".
- SPEC-06:204: "omitting `chain_scope` fails closed `JOURNAL_LOST`".

**Scenario:**
- Two invocation vectors, `d19-mc1-inv-unbound-journal-ew-wrong-net` and `-ew-wrong-gen`, use a seed with no scope plus an external witness on a regtest network or a foreign genesis. The invocation itself is on the pinned chain, and both expect CHAIN_MISMATCH.
- Under the RUNNERS default (bound to main), rule (2) gives JOURNAL_LOST. Same-shaped continuity and journal_cas_fence vectors (`d19-mc1-cont-ew-wrong-net`/`-gen`, `d19-mc1-cas-ew-wrong-net`) do expect JOURNAL_LOST.
- Under the opposite reading ("omitted means unbound"):
  - `d19-mc1-cont-unbound-witness-commitment-defaults-main` would refuse CHAIN_MISMATCH, but it expects ADMIT;
  - 42 more omitted-scope seeds with entries would refuse CHAIN_MISMATCH at bind time.

**PoC:** `poc_journalseed_chain_scope_default.py`:
```
RESULT: CONFIRMED no reading of the omitted-chain_scope default reproduces the vectors: "bound" fails ['d19-mc1-inv-unbound-journal-ew-wrong-net', 'd19-mc1-inv-unbound-journal-ew-wrong-gen'], "unbound" fails ['d19-mc1-cont-unbound-witness-commitment-defaults-main'] and 42 other seeds
```

**Fix:**
- Make "omitted means bound to the pins" absolute in RUNNERS §2.2.
- Give the two invocation vectors an explicit `"chain_scope": null`, or have them expect JOURNAL_LOST.
- Reword SPEC-06:204 so that a persisted journal with no scope (JOURNAL_LOST) is distinct from `null` (the bind rule).

#### E-02 (BLOCKER): the attended-recovery fence-clearing rule cannot be derived

**Anchors:**
- SPEC-06:216: "`boundary_header_time` (the confirmed ledger block satisfying `boundary_header_time > fenced_at + 7200s`, cleared once confirmed via `JournalEntry(kind = "boundary")` — defaulting `recovery_boundary_cleared = false` on deserialization … -> `JOURNAL_FENCED` until cleared!)".
- SPEC-06:215(3): "attended-recovery `boundary` wait (`header_time > fenced_at + 7200s`) satisfied if a `recovery` entry is active". It does not say which header time.

**Scenario.** 16 vectors carry a recovery entry. I tested four readings:

| Reading | Rule | Rows contradicted |
|---|---|---|
| T1 (literal) | Clears only via a `boundary` entry | 11/16, e.g. `d19-mc1-cas-rec-boundary-7201-cleared-admit` (recovery entry only, expects ADMIT), `d19-dec8a-recovery-cutoff-iat-exact-admit`, `d19-mc6-so-recovery-cutoff-eq-admit`, `d19-mc2-oc-recovery-boundary-eq-admit` |
| T2 | Header time is the ChainView tip header time | 4/16 (dec8a: tip − fenced_at = 7191; journal_cas_fence has no ChainView) |
| T2b | Header time is `decision_now` | 2/16 |
| T3 | Clears if `recovery.boundary_header_time > fenced_at + 7200`, or a boundary entry's `header_time` is past that | 0/16 |

T3 is undocumented; it appears only in vector notes, e.g. "Recovery entry with boundary_header_time == fenced_at + 7201 clears fencing".

**PoC:** `poc_recovery_boundary_clearing.py`:
```
RESULT: CONFIRMED every text reading fails canonical rows (literal §6(5) boundary entry: 11/16; header_time = tip header: 4/16; = decision_now: 2/16); only an undocumented rule (recovery.boundary_header_time clears without a boundary entry) reproduces all 16
```

**Fix:** state one clearing rule in SPEC-06 §6(4)(3) and §6(5):
- which header time is compared;
- whether the recovery entry's own `boundary_header_time` clears the fence;
- when a `boundary` entry is required.

Then remove or align the "default false until a boundary entry" clause.

#### E-03 (BLOCKER): three replay_journal_tamper rows cannot be derived

**Anchors:**
- SPEC-06:212: "Every `entry_n` MUST pass full `SPEC-01 §7` wire validation **BOTH before appending/mutating state AND on every replayed entry** (… -> `WIRE_MEMBER`)".
- SPEC-01:46: "Unknown, missing, or unregistered `type` values MUST refuse immediately (`WIRE_TYPE`)".
- SPEC-06:220: JOURNAL_LOST is reserved for a missing scope or witness head and for divergence.
- RUNNERS:250 lists `session_token_map` but gives it no semantics.

**Scenario:**
- `d10-l9-replay-tampered-uncertain-nonzero-released-refuse`:
  - the hash chain is intact and equals the witness head;
  - entry 2 has no `type` and no `journal_id`, carries `receipt_content_addr` instead of `receipt_sha256`, and has `released: "1"` on an uncertain line;
  - the text gives WIRE_TYPE; the vector expects JOURNAL_LOST.
- `d19-mc6-replay-session-token-map-closed-refuse` and `-seen-tok-refuse`: the chain is intact and every entry is schema-valid. JOURNAL_LOST can only come from the undefined `session_token_map` input.

**PoC:** `poc_replay_tamper_codes.py`:
```
RESULT: CONFIRMED 3 replay_journal_tamper rows not derivable: ['d10-l9-replay-tampered-uncertain-nonzero-released-refuse', 'd19-mc6-replay-session-token-map-closed-refuse', 'd19-mc6-replay-session-token-map-seen-tok-refuse']
```

**Fix:**
- Define the refusal code for a persisted entry that fails validation on replay.
- Regenerate d10-l9 with a well-formed envelope.
- Define `session_token_map` in RUNNERS §4.6 and SPEC-06 §6(6).

#### E-04 (HIGH): bearer per-use code for a foreign-chain contract or parent grant

**Anchors:**
- SPEC-06:190: the failures that "collapse to **`SESSION_INVALID`**" are listed (liveness, closure, window, seal, stop-coin, anchor, 0x0b, role rotation, origin, missing contract); the list of codes that "propagate verbatim" includes `CHAIN_MISMATCH`.
- SPEC-06:135: Step 3a enforces "(network, genesis) match on every presented object (`CHAIN_MISMATCH`)".
- SPEC-06:183: session open gives CHAIN_MISMATCH for the same defect.
- SPEC-06:193: a `contract_env` that is "omitted/invalid" gives SESSION_INVALID.

**Scenario:**
- `d19-mc6-bs-contract-network-mismatch-refuse` (contract on regtest) and `d19-mc6-bs-contract-genesis-mismatch-refuse`: the contract id still binds to the leaf grant and the chain is on the pins.
- `d19-mc6-bs-parent-genesis-mismatch-refuse`: the parent grant has a valid signature and a bound id but a foreign genesis.
- All three expect SESSION_INVALID. The session-open analogue (`d8-mk-2a-session-open-wrong-net-grant`, step `wnet`) expects CHAIN_MISMATCH.
- The parent row fits no collapse category, so it meets the BLOCKER wording for one row. I rated the finding HIGH because the impact is a narrow code mapping.

**PoC:** `poc_bearer_chain_mismatch_collapse.py`:
```
RESULT: CONFIRMED 3 per-use vectors whose sole defect is a foreign-chain contract/parent grant expect SESSION_INVALID, while SPEC-06 §5.2 lists CHAIN_MISMATCH as propagating verbatim and §4/§5.1 map the same defect to CHAIN_MISMATCH
```

**Fix:** either add a chain-pin mismatch of a presented contract or parent to the collapse list (and limit verbatim CHAIN_MISMATCH to chain observation), or change the three vectors to CHAIN_MISMATCH.

#### E-05 (MEDIUM): `pending_override` shape is undefined

**Anchors:**
- SPEC-03:196 defines the persisted record `{override_id, host_id, proposed_trust_root, started_height, effective_height, state}`.
- It gives "**`MANIFEST_MISMATCH`** on omitted or mismatched `pending_override` [… or `effective_height != started_height + 1008`]".
- The runner contract types `pending_override` as a bare `{"type":"object"}`.

**Scenario:**
- `d21-fix28-stmt-override-cancel-ok-before-eff` (ADMIT) and `-exact-eff-h` (INVOKE_TIME_INVALID) omit `effective_height`.
- The literal check gives MANIFEST_MISMATCH for both. Only an unstated default of `started_height + 1008` reproduces them.
- `d22-fix08-root-cancel-wrong-local-host-refuse` uses a field, `subject_host`, that the text never defines.

**PoC:** `poc_pending_override_shape.py`:
```
RESULT: CONFIRMED 2 root-cancel vectors (d21-fix28-stmt-override-cancel-ok-before-eff, d21-fix28-stmt-override-cancel-exact-eff-h) need an unstated pending_override.effective_height default; the input is typed as a bare object with no defined shape
```

**Fix:** add a closed PendingOverride schema (or document the default), and regenerate the vectors with full records.

#### E-06 (MEDIUM): D22-FIX-05 rule scope, enumeration and coverage

**Anchors:**
- **Where the rule lives.** It is stated only at SPEC-07:70: "Across ALL verifier entrypoints (including federation disclosure, `verify_set_entry`, `verify_auth_challenge`, `verify_assent`, `verify_termination`, `admit_and_reserve`, and `verify_session_open`), verifiers MUST defer **ALL request-triggered durable `FencedJournal` / CAS writes**".
  - That line is inside the MUST-list that SPEC-07:54 scopes to services declaring the optional Federated Screening module.
  - SPEC-06 §4–§5, SPEC-05 and SPEC-03 do not restate it.
- **Enumeration.** `verify_contract_assents`, claimed in the CHANGELOG, is not named.
- **Site texts.** They still tie a "durable" closure to a seal check that comes before, or is unordered against, the signer-key match:
  - SPEC-06:146: the seal check comes before the "enrolled AuthEntry key" check;
  - SPEC-03:179: "`SEAL_SPENT` with durable closure if spent";
  - SPEC-03:190: the owner-command device seal is unordered against the key match.

**Scenario.** Only `verify_auth_challenge` has a vector asserting zero writes after an unauthenticated request.
- The set_entry, assent, contract_assents and termination runners offer no post-condition key (RUNNERS:202, :220–222), and `MultiStepJournalStep.kind` has no such kinds. The rule cannot be tested there at all.
- There is no named-recipient zero-write vector for invocation or session open.
- All 11 federation zero-write vectors are wire-invalid or policy denials.
- This is the draft.21 E3-11 core, which your re-run still showed as CONFIRMED.

**PoC:** `poc_preauth_rule_scope_and_coverage.py`:
```
RESULT: CONFIRMED the zero-pre-auth rule is normative only in the optional Federated Screening section (spec/SPEC-07-services-and-portability.md:70); 1 claimed entrypoint(s) unnamed there (verify_contract_assents); only 1/6 claimed entrypoints have a zero-write vector, 4 cannot express one (runner contract)
```

**Fix:**
- Move the rule into core text with an explicit entrypoint list and a defined authentication point per site.
- Order the key match before any seal check that writes a closure.
- Add closure-delta assertions to the four runners, plus one wire-valid, unauthenticated, spent-seal vector per site.

#### E-07 (MEDIUM): per-use opener-seal closure durability is never asserted

**Anchor:** SPEC-06:190: "(any mempool/confirmed spend or persisted closure MUST immediately persist a durable `SEAL_SPENT` closure and refuse `SESSION_INVALID`!)".

**Scenario:**
- The only per-use vector, `d19-dec8c-bearer-session-opener-auth-seal-spent-refuse`, stops at the refusal. No later step runs on a chain where the spend has been evicted, no reopen is attempted, and nothing counts writes.
- An implementation that never persists the closure passes every vector.

**PoC:** `poc_peruse_opener_closure_durability.py`:
```
RESULT: CONFIRMED 1 per-use opener-seal refusal(s), 0 vectors assert the MUST-persist SEAL_SPENT closure (no later unspent-chain step, no reopen, no write-count assertion)
```

**Fix:** add an evicted-spend step that still refuses SESSION_INVALID, and a reopen step that refuses SEAL_SPENT.

#### E-08 (MEDIUM): SPEC-06 §2.2 quota rules with no vector

**Anchors:** SPEC-06:69 and :72–73.

**Evidence:**
- No vector contains a `seallink/duration` quota.
- 175 `blocks:`/`seconds:` quotas exist, but every bucket id seeded or asserted anywhere is `"term"`. The `blk:`/`sec:` grammar and the row anchor at `parent.not_before_height` are therefore never pinned.
- The single direct invocation of a delegating root is refused at R8.5, so `max(0, root_cap - pool_max)` is never exercised.
- agent/session vectors cover only `start` and a `checkpoint` under unit `starts`; there is no `halt`.

**PoC:** `poc_quota_rules_coverage.py`:
```
RESULT: CONFIRMED (1) no seallink/duration quota; (2) no blk:/sec: bucket_id seeded or asserted; (3) 1 direct delegating-root invocation(s), all refused at R8.5; (4) no agent/session halt, no checkpoint under a non-"starts" unit
```

**Fix:** add positive and negative vectors for each rule, including a bucket rollover and a row bucket anchored at the parent.

#### E-09 (MEDIUM): draft.21 E3-04 gaps that remain

**Anchors:** SPEC-07:43 (the 4-tuple includes `label`), SPEC-05:46 and :53 (framework T_ref fallback), SPEC-01:233 (`#` ban on HttpsUri/RelayUri).

**Evidence:**
- **Migration watermark `label`.** Neither d20-dec9 label vector reaches proof (d). One runs in stage mode; the other lacks its fence and is refused at proof (a) with the same code.
- **Framework T_ref fallback.** d21-fix25 admits under both the fallback T_ref and the plain live-unanchored rule, so it does not pin the fallback.
- **`#` ban.** d21-fix31 fails schema validation on unknown members whether or not the `#` is present, and no other vector carries a URI with a `#`.

**PoC:** `poc_r21_undiscriminated_rules.py`:
```
RESULT: CONFIRMED still undiscriminated on draft.22: ['a', 'c', 'd']
```

**Fix:** add one discriminating vector for each rule.

#### E-10 (LOW): `verify_statement` order in RUNNERS vs SPEC-03

**Anchors:** SPEC-03:102 stages (1)–(5); RUNNERS:166; RUNNERS:158 makes SPEC authoritative.

**Divergences (no vector discriminates any of them):**
- RUNNERS puts the foreign-verifier refusal before network/genesis; SPEC puts it at stage 3.
- RUNNERS puts the `local_host_id` check after branch authentication; SPEC puts it at stage 3.
- For a mismatched pin with `device_proof`, RUNNERS gives DEVICE_UNAUTHORIZED; SPEC gives NAME_OWNER_MISMATCH.

Also, the stage of the live 0x0b check relative to branch authentication is still unstated; only the closure's persistence is ordered. The one stranger-signed statement vector has a wire-invalid signature, so it never reaches that check.

**PoC:** `poc_r21_statement_order.py` prints CONFIRMED.

**Fix:** regenerate the RUNNERS row from SPEC-03, and place the 0x0b check explicitly.

#### E-11 (LOW): open-time `bearer_token` adoption is only implied

**Anchors:**
- SPEC-06:187: `op = "open"` "mints a **32-byte CSPRNG bearer token**".
- SPEC-06:182: a caller-supplied token is only format-checked.
- RUNNERS:254 omits the step field, which exists in the schema at line 1191.

**Scenario:** 14 ADMIT bearer steps across 11 cases use the literal token supplied at open.

**PoC:** `poc_open_token_adoption_implicit.py` prints CONFIRMED.

**Fix:** add one sentence saying a supplied token is used instead of minting, and document the step field.

### 4. Notes (unconfirmed or informational)
- **N1. Stop-coin wording.** "controlled by a pinned notary" (SPEC-06:120) reads like a verifier duty. An editorial fix would state that verifiers check liveness only and that custody follows the `stop_coin` key role.
- **N2. Closure seed shorthands.** RUNNERS:93 gives `"<txid>:<vout>"` and `"<grant_id>:<row_ord>"` the same syntax, and the canonical closure-key grammar and `_closure_subject_key` are undefined. Only 2 seeds without a `subject` use the shorthand, and their `cause` disambiguates them.
- **N3. commit_edge input keys.** These are named in RUNNERS but have no defined semantics; this is slice B's area:
  - `post_restart_new_invocation`, `self_contained_restart`;
  - `extra_commits[].restart_before`;
  - `override_grant_id`, `admit_replay_after_p2`, `skip_phase1`.
- **N4. Pending catch-up.** SPEC-06:215 does not say when the catch-up CAS write for a Pending entry happens; SPEC-07:70 says startup/maintenance only. No vector pins it.
- **N5. Auth-challenge order.** RUNNERS:164 places the seal check before signature and presence, unlike SPEC-03 §5. The only vector with a spent seal has a single defect, so nothing is affected.
- **N6. Implementation references in notes.** 614 vector notes, 243 of them in this slice's runners, cite implementation line numbers or function names.
- **N7. Owner-command order.** SPEC-03:190 leaves the device-seal check unordered against the signing-key match.

### 5. Files created
All are in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/E-grants-sessions-journal/`:
- **Helpers:** `ecommon.py`, `slcrypto.py` and `slschema.py` (the last two adapted from the draft.21 E3 slice).
- **Finding PoCs:**
  - `poc_journalseed_chain_scope_default.py`, `poc_recovery_boundary_clearing.py`, `poc_replay_tamper_codes.py`;
  - `poc_bearer_chain_mismatch_collapse.py`, `poc_pending_override_shape.py`, `poc_preauth_rule_scope_and_coverage.py`;
  - `poc_peruse_opener_closure_durability.py`, `poc_quota_rules_coverage.py`, `poc_r21_undiscriminated_rules.py`;
  - `poc_r21_statement_order.py`, `poc_open_token_adoption_implicit.py`.
- **Draft.21 re-check PoCs:**
  - `poc_r21_extend_token_rotation.py`, `poc_r21_root_cancel_local_context.py`, `poc_r21_auth_nonce_replay_order.py`;
  - `poc_r21_witness_ahead_code.py`, `poc_r21_statement_trust_root_pin_code.py`, `poc_r21_extend_opener_seal_order.py`;
  - `poc_r21_migration_watermark.py`, `poc_r21_journalseed_contract.py`.
- **Your stop-coin request:** `poc_stopcoin_notary_control.py`.
- **Clean checks:** `verify_clean_checks.py` (C1–C6).
- **Runner and log:** `run_all.sh`, `poc_run.log`.

Exploration extracts are outside the repo in `/tmp/claude-1001/s/461165892664/scratchpad/E/`.
