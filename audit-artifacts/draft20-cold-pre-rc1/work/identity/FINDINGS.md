# identity slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (e28f381)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

The 8 PoCs and their output logs (in `logs/`) are in this directory. No tracked file was modified. The predecessor's cold candidate list (`/tmp/claude-1001/s/391411962084/scratchpad/d20/identity/COLD-CANDIDATES.md`), plus additions, was written before any draft.19 seed was opened; all its probes were re-run, and every PoC below was written and run on the tag by the reviewer.

## 1. Verdict for the slice

**0 BLOCKER, 4 HIGH, 2 MEDIUM, 2 LOW.** Nothing touches a consensus or wire rule; every fix can be made without changing frozen wire formats. Draft.19 H-5 and H-6 are fixed.

The slice is still not freeze-ready, for two reasons:
- **The conformance contract contradicts itself.**
  - 9 published vectors pin a refusal code that the prose rules out (IDENTITY-01, -05).
  - 2 vectors only work through runner keys that RUNNERS.md does not document (IDENTITY-02, -05).
  - The RUNNERS.md §3.3 "fixed order" rows for auth and statements are still wrong (IDENTITY-02).
  - A Go or Rust team working only from prose + RUNNERS cannot pass these vectors, which is what the rc1 gate needs.
- **Two draft.20 additions are defective.**
  - The `signer_class` partition (D20-DEC-9) lets whoever presents a statement bypass the rollback guard (IDENTITY-03, reference bug).
  - The per-label `source_journal_pos` watermark compares positions from different providers' journals (IDENTITY-04, prose bug).

All are cheap to fix now and become verdict or contract changes after the freeze.

## 2. Findings

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| IDENTITY-01 | HIGH | 8 published vectors pin codes the prose rules out; the reference contradicts D20-FIX-18 and D20-FIX-16 on paths no vector reaches | SPEC-03:87, :166, :179, :190; SPEC-06:24; SPEC-07:44, :75; verifier :4045-4046, :13362, :16913-16918, :17087-17112 | `poc_refusal_code_mapping_drift.py` |
| IDENTITY-02 | MEDIUM | RUNNERS §3.3 auth and statement order rows still wrong (13/13 probes); undocumented runner key `account_upgraded` | RUNNERS.md:117, :123, :124, :161, :167; SPEC-03:102, :178; SPEC-02:178; verifier :4425-4428, :13199-13205 | `poc_runners_validation_order_drift.py` |
| IDENTITY-03 | HIGH | `signer_class` comes from the mere presence of `device_proof`; a junk `{}` bypasses MANIFEST_ROLLBACK on root-rotate and ward statements | SPEC-03:102, :112, :114-115, :196; verifier :13248, :13283, :13493-13514 | `poc_statement_signer_class_partition_bypass.py` |
| IDENTITY-04 | HIGH | SPEC-07:43 migration watermark compares unrelated source journals: honest return refused, cross-source stale admitted, no vector depends on it | SPEC-07:23, :43, :45; `schemas/invocation.schema.json:844ff`; verifier :16903-16911 | `poc_migration_label_pos_cross_source.py` |
| IDENTITY-05 | HIGH | D20-FIX-22 own-host control plane: vector pins MANIFEST_MISMATCH against SPEC-03:193; undocumented `paired_statement` key; pairing optional; field the schema forbids; root-cancel field-name drift, 0 vectors | SPEC-03:193, :196; RUNNERS.md:169; `build_security_suite.py:225-227`; verifier :4861-4891, :13474-13490 | `poc_own_host_control_plane_drift.py` |
| IDENTITY-06 | MEDIUM | 5 negative vectors refuse at an earlier gate; three device-path rules have no covering vector | verifier :13232, :13340, :13342, :13371, :4748 | `poc_masked_negative_vectors.py` |
| IDENTITY-07 | LOW | `#` ban: SPEC-01 Step 9b.2 and the registry say WIRE_STRING; the schema refuses at Step 8 → WIRE_MEMBER; 0 vectors | SPEC-01:231-233; registry notes; `common.schema.json` HttpsUri/RelayUri | inline probe |
| IDENTITY-08 | LOW | `migration-applied`: prose lists 5 fields, schema requires 8. SPEC-03:95's transport-binding branch for a missing `endpoint` is dead (schema requires `endpoint`) | SPEC-07:45; SPEC-03:95; schemas | asserted in IDENTITY-04 PoC |

## 3. Finding details

### IDENTITY-01 (HIGH)

SPEC-03:87 maps head, pin, step-count and Merkle failures per set: auth → AUTH_KEY_UNPINNED, devices → DEVICE_UNAUTHORIZED. SPEC-03:179 and SPEC-06:24 say the same for auth. The reference uses MANIFEST_MISMATCH in `verify_set_entry` and on the device path.

The PoC wraps the set-proof core so it returns the code the prose requires, then re-runs every vector (2,463 security + 90 matrix):
- **(i) Vectors that flip:**
  - auth set: `d19-mc2-set-head-{sha,seq,net}-mismatch`, `d19-mc2-set-proof-{leaf,root}-mismatch`;
  - devices set: `d13-c2-device-head-owner-mismatch-refuse`, `d13-mk-statement-device-list-manifest-mismatch-refuse`;
  - migration: `d17-mut-mig-missing-dest-manifest-refuse` pins SERVICE_MIGRATION_INVALID, although the destination manifest is absent on every channel and SPEC-07:44 says MANIFEST_UNAVAILABLE must "propagate verbatim — NEVER swallowed";
  - ambiguous (entry.owner mismatch, not named in :87): `d7-oc-wrong-device-list-owner-refuse`, `d7-stmt-device-list-unregistered-refuse`.
- **(ii) Prose contradicts prose:** for an unavailable owner manifest, SPEC-03:190 says DEVICE_UNAUTHORIZED, while SPEC-03:166 and SPEC-07:75 say MANIFEST_UNAVAILABLE. The reference returns MANIFEST_UNAVAILABLE, and no vector decides it.
- **(iii) Reference only, no vector reaches it:**
  - An explicitly presented `{}` or schema-invalid manifest gives WIRE_TYPE / WIRE_MEMBER, where D20-FIX-18 (SPEC-03:166) requires MANIFEST_MISMATCH; 0 vectors present one.
  - An unavailable holder manifest becomes SERVICE_PROVIDER_UNBOUND.
  - A destination manifest failing its hash pin becomes SERVICE_MIGRATION_INVALID (`_is_mig_propagate_err` only passes JOURNAL_*/CHAIN_*/MANIFEST_ROLLBACK/CRED_ISSUER_CLOSED/SUBJECT_ENDED).

Fix: one code per failure. Simplest is to write what the vectors pin into SPEC-03:87 and SPEC-07:44, then settle SPEC-03:190 versus :166 and the D20-FIX-18 sentence.

```
[security] d19-mc2-set-head-sha-mismatch set=auth defect=head sha256!=pin vector/ref=MANIFEST_MISMATCH SPEC-03:87 => AUTH_KEY_UNPINNED (+6)
owner_command owner_manifest={}  reference => WIRE_TYPE   SPEC-03:166 => MANIFEST_MISMATCH
dest manifest unavailable        reference => SERVICE_MIGRATION_INVALID  SPEC-07:44 => MANIFEST_UNAVAILABLE
CONFIRMED: 7 published vectors (5 auth-set, 2 devices-set) pin MANIFEST_MISMATCH where SPEC-03:87 mandates the per-set code, d17-mut-mig-missing-dest-manifest-refuse pins SERVICE_MIGRATION_INVALID against SPEC-07:44, ...
```

### IDENTITY-02 (MEDIUM)

Re-derived against the draft.20 rows. The draft.19 PoC's CONFIRMED is partly stale: the owner-command row now matches SPEC-03:190 and the reference.

**Auth row (RUNNERS.md:123):**
- It runs `check_chain_observation` unconditionally, before the journal; SPEC-03:178-180 never mention it for auth, and the reference runs it only in named mode, after the signature, at Class 2.
- It gives a replayed nonce INVOKE_REPLAY; SPEC-03:178 and two vectors (matrix AUTH_CHALLENGE_INVALID, `d14-b11-…-nonce-replay` step 3) pin AUTH_CHALLENGE_INVALID.
- It checks expiry before replay.
- RUNNERS.md:52 and SPEC-02:178 say Class 1, but a named challenge with `tip_age` = 4000 s is ADMITTED.

**Statement row (RUNNERS.md:124):**
- It puts `is_foreign_service` first; the reference checks the time window first.
- It says "mandatory `_check_journal` (JOURNAL_LOST)", but 17 statement ADMIT vectors carry no journal, and SPEC-03:102 and RUNNERS.md:161 make the journal optional.
- It gives a missing `trust_root_pin` on a device-signed statement NAME_OWNER_MISMATCH; SPEC-03 states no code here, and 4 vectors pin DEVICE_UNAUTHORIZED: `d13-c2-statement-device-multisig-refuse`, `d14-b06-statement-privileged-root-rotate-device-refuse`, `d14-b06-statement-config-section-l1-ceiling-refuse`, `d19-mc6-stmt-device-1of2-multisig-refuse`.

**Runner key:** `d20-fix23-account-upgraded-nameless-challenge-refuse` uses the undocumented key `account_upgraded` (RUNNERS.md:167 documents `upgraded_accounts`); a harness reading only documented keys ADMITs it.

MEDIUM because RUNNERS.md:117 says the spec wins over this table. Fix: regenerate rows :123 and :124 from SPEC-03 §5/§6, state the missing-pin code and the auth/federation risk class, and document or rename the key.

```
CONFIRMED: on draft.20, 13/13 probes contradict the RUNNERS.md:123/:124 'fixed normative validation order'; 6 of them are published vectors (...) plus 17 journal-less statement ADMIT vectors
```

### IDENTITY-03 (HIGH, new in draft.20)

SPEC-03:102 says that if `device_proof` is supplied, the statement takes the "device" signer path; on that path root-rotate and root-cancel are DEVICE_UNAUTHORIZED (:114-115, :196), and wards may sign only via `guardian_approvals[]` (:112).

The reference instead:
- takes the `expected_policy` branch (:13283) or the `guardian_approvals` branch (:13248) without looking at `device_proof`;
- then sets `signer_class="device"` anyway (:13496-13507).

Reproduced:
- **Root-rotate replay:** the host pins P0, admits S1 (P0→P1, seq 1), then S2 (P1→P0, seq 2). Replaying S1 gives MANIFEST_ROLLBACK, as `d19-fix16-statement-head-rollback-refuse` expects. Replaying S1 with `device_proof={}` is ADMITTED and re-installs P1.
- **Ward replay:** the ward identity-link `d13-c2-stmt-ward-identity-link-guardian-quorum-admit` at a lower seq is refused, then ADMITTED once `device_proof={}` is added.

No vector covers either combination. Fix: refuse DEVICE_UNAUTHORIZED, or derive `signer_class` from the branch actually taken, and add two negative vectors.

```
direct API replay S1 + device_proof={}  -> ADMIT None signer_class=device
CONFIRMED: a junk presenter-supplied device_proof moves a role-signed root-rotate / guardian-approved statement into the empty 'device' statement-head partition ...
```

### IDENTITY-04 (HIGH, new in draft.20)

SPEC-07:43 enforces a monotonic `source_journal_pos` per `(holder, service_type, label)`. Each source provider numbers its own journal, so the comparison is between unrelated counters.

Effects at destination B:
- After an earlier migration in from C at position 1,000,000, an honest return migration from A at position 5 is refused SERVICE_MIGRATION_INVALID.
- After an earlier migration from C at position 4, a stale signed migration from A at position 5 is admitted; the draft.19 M-24 stale-activation case is closed only for the same source.
- With the rule disabled, 84/84 migration vectors still pass: nothing tests it.
- A source signing `journal_pos = 2^53-1` permanently ends cooperative migration of that label into that destination.

This breaks SPEC-07:23 ("MUST be able to switch") for providers a holder returns to. Fix: key the watermark by `source_name` as well (the schema already requires it) and add a return-migration vector and a stale-replay vector.

```
earlier migration from id/provider-c (C's pos 1000000) -> SERVICE_MIGRATION_INVALID (honest return)
earlier migration from id/provider-c (C's pos 4)       -> ADMIT
rule DISABLED: 84 migration vectors run, 0 fail
```

### IDENTITY-05 (HIGH)

Five problems in the own-host control plane:
- **(a)** In `d20-fix22-own-host-policy-apply-ca-mismatch-refuse` only `config_sha256` differs, which is equality (3); SPEC-03:193 requires DEVICE_UNAUTHORIZED, the vector pins MANIFEST_MISMATCH.
- **(b)** Both D20-FIX-22 vectors pass the statement under `paired_statement`, which appears nowhere in RUNNERS.md. RUNNERS.md:169 documents `l2_statement`, which goes down a different runner path that checks no equalities; fed under the documented key, the ADMIT vector becomes REFUSE DEVICE_UNAUTHORIZED.
- **(c)** Pairing is optional in the reference: policy-apply with no statement is ADMITTED.
- **(d)** SPEC-03:193 reads `payload.subject.body_sha256`, but the schema closes `subject` to `{host_id, section}`; `body_sha256` is a payload member.
- **(e)** For root-cancel, the prose stores `start_height` but the reference reads `started_height`. An override written as the prose says makes a valid root-cancel REFUSE with MANIFEST_MISMATCH, a code the prose never gives. 0 vectors contain root-cancel or `pending_override`.

### IDENTITY-06 (MEDIUM)

These vectors refuse at an earlier gate than the check they are named for:
- The 4 no-pin device statements refuse at the new missing-pin gate (:13232).
- `d13-h6-owner-command-missing-owner-manifest-refuse` refuses at the `target_executor` gate (:4748).

Tracing every vector shows none reaches :13340 (privileged kind signed by a device), :13342 (1-of-1 device policy) or :13371 (config-section ceiling 2). A verifier that lets a device key rotate the trust root passes every vector. Fix: add the missing local inputs to the 5 vectors; their expected outcomes don't change.

### IDENTITY-07 and -08 (LOW)

- **-07:** `https://mail.example.com/x#frag` gives WIRE_MEMBER while `https://localhost/x` gives WIRE_STRING. The pipeline order makes this deterministic, so the stale text is the only problem.
- **-08:** the two field-list mismatches in the table; following the prose for `migration-applied` writes schema-invalid journal entries.

## 4. Verified clean

- **Device statements need a pin:** with `device_proof` and no `trust_root_pin`, every path refuses (:13231). The 4 former ADMIT vectors now carry the pin; without it they give DEVICE_UNAUTHORIZED, and with another actor's pin NAME_OWNER_MISMATCH (`poc_regress_h5_h6.py`).
- **0x0b and durable closure** are enforced on the role path and on the bip340 `expected_policy` path: both published CRED_ISSUER_CLOSED statement vectors stay refused when `expected_policy` is added.
- **Owner-command order** matches SPEC-03:190 and RUNNERS.md:124.
- **Auth-challenge head mismatch** gives AUTH_KEY_UNPINNED, as SPEC-03:179 says.
- **Empty `manifest-head.sets` / `removed_sets`** are omitted (:4143-4146).
- **Locator host classification** equals the registry tables: 45,194 addresses tested, 0 differences, all registry DNS names and suffixes blocked (`poc_regress_locator_registry_ssot.py`).
- **Federation Phase-2 binding:** 6 mutations of `federation-contour-a-p256-l2-admit` all give FEDERATION_POLICY_DENIED.
- **Re-runs of draft.19 PoCs:** M-22 (auth-upgrade account binding) and the `statement_id` field both print NOT REPRODUCED.

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| H-5 device statement with no trust-root pin | **FIXED** (prose D20-FIX-12, reference :13231, the 4 vectors now carry the pin, 6 no-pin negative vectors) | `poc_regress_h5_h6.py` → NOT REPRODUCED |
| H-6 `expected_policy` skips 0x0b / closure | **FIXED** in the reference for bip340; no vector pins it (all 3 `expected_policy` vectors stop at WIRE_SIGNATURE); the adjacent D20-DEC-9 change introduces IDENTITY-03 | `poc_regress_h5_h6.py` → NOT REPRODUCED |
| M-12 RUNNERS order (identity rows) | PARTIALLY FIXED: owner-command row fixed, auth and statement rows still wrong | IDENTITY-02 |
| M-17 refusal-code mapping | STILL OPEN | IDENTITY-01 |
| M-20 masked vectors (identity part) | STILL OPEN, now 5 | IDENTITY-06 |
| M-21 statement seq high-water shared across signer classes | FIX INTRODUCES NEW DEFECT | IDENTITY-03 |
| M-22 auth-upgrade account_id | FIXED; its D20-FIX-23 vector uses an undocumented runner key | IDENTITY-02 |
| M-23 federation Phase-2 binding | FIXED | 6-mutation probe |
| M-24 stale migration activation | PARTIALLY FIXED / FIX INTRODUCES NEW DEFECT | IDENTITY-04 |
| M-25 own-host control plane | PARTIALLY FIXED | IDENTITY-05 |
| M-31 (identity part) locator host classification | FIXED; the draft.19 PoC crashes on the new DNS-name entries, so it was ported | `poc_regress_locator_registry_ssot.py` → NOT REPRODUCED |

## 6. Dropped hypotheses

- **0x0b skipped for a FIDO2 or non-bip340 `expected_policy`:** that value is the host's local pinned grant policy, which SPEC-03:114/:196 require to be bip340; someone presenting a statement can't reach it.
- **One L1 device at seq 2^53-1 blocks all of the owner's statements:** since the draft.20 partition it blocks only the device partition; `link.grant` statements still go through.
- **Migration duplicate check hoisted before the (a)–(c) proofs:** only changes the code when two faults coincide; folded into IDENTITY-01 (iii).

## 7. Not covered

- Identity rules in PROFILE-mail-v1.
- Field-level parity for `card.schema.json`, `registry/service-types.json` and `registry/key-roles.json`.
- ADR-007/012/016/018/022/032/033/036 against the tag.
- SPEC-07 §4 checklists.
- `LocatorUri` / `HttpsUri` regexes against the registry ABNF (`https://host?query`, ipfs base16, magnet `mt=`).
- Validation order of `cert_entry_proof` and `member_entry_proof`, beyond the per-set simulation.
