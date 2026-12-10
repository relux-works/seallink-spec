# Slice X2 (`X2-grants-auth-origin`): SealLink `v1.0.0-draft.25` (`93eb597`), white-box red team

**Scope**
- D25-FIX-07, -08, -09, -13 and -14, against SPEC-01/03/05/06/07, PROFILE-agent-v1, PROFILE-mail-v1, RUNNERS.md and `registry/constraints.json`.
- Re-run of the draft.24 PoCs of slices E, H, A and W.
- The disputed rows S3:79/883, S1:1002/1212/1216/1235 and S3:833–836 belong to P1 and P2 and were not adjudicated here.

**Method**
- Checkout `/home/agent/seallink-spec-d25-cold-1fd89b-x2` was never modified (`git status` is clean). Every neutralization runs on a temporary copy of `tools/`.
- Python is venv3.12 with `-P -s`. Every PoC takes the checkout path as `argv[1]`.

**Result: 0 BLOCKER, 5 HIGH, 2 MEDIUM, 1 LOW** (8 PoCs, all `RESULT: CONFIRMED`).
- **Security behaviour reachable under both the text and the reference:**
  - X2-01: the halt-flood cap is bypassed through bearer sessions.
  - X2-03: the R8.5 pool can reach 2x the root budget. This is a draft.25 regression; draft.24 refused it.
  - X2-06: a residual of F-31(b).
- **Draft.25 fixes not pinned by any portable vector:** X2-02 (D25-FIX-07 pre-auth fixes) and X2-04 (FIX-08/09/13 hardening). In total, **8 of 24** neutralized X2-scope fixes flip 0 security verdicts.
- **Error-precedence contradictions:**
  - X2-05: SPEC-06 §4 step 7c disagrees with the reference.
  - X2-07: the `verify_migration` order is left open by the text.
- **Code-only rule:** X2-08 (CIDv1 minimum length).
- **Draft.24 carry-over** (39 PoCs from slices E/H/A/W plus 2 draft.25 re-derivations): **34 FIXED, 2 PARTIAL, 3 STILL-OPEN** per PoC (§4).

## 1. Summary

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| X2-01 | HIGH | The FORK #4 zero-debit `agent/session` `halt` anti-flood cap applies only on the invocation path. Through a bearer session every halt is admitted and writes one zero-debit `session-use` entry, with no limit (text and reference). | SPEC-06:69, :191; PROFILE-agent-v1:107; registry/actions.json:166; CHANGELOG:17 | `poc_bearer_halt_flood_uncapped.py` |
| X2-02 | HIGH | Most D25-FIX-07 pre-auth zero-write fixes are not pinned. The universal `_journal_read_only_closures` context, F-16A, F-16C, M01d and the carried-over F-27 Step 5.5 gate can each be deleted without flipping one security verdict. | SPEC-06:200; SPEC-07:70; CHANGELOG:16, :25 | `poc_d25_fixes_unpinned.py`; `carryover_d24/E/poc_f27_named_recipient_gate_unpinned.py` |
| X2-03 | HIGH | **Regression.** D25-FIX-08 / H01 R8.5 "per-parent-capability" conservation adds up the ceilings of parent capabilities that share one quota 4-tuple. Those capabilities draw on one shared `own` account, so a pool of twice the root's real budget passes. The text formula admits it too; draft.24 refused it. | SPEC-06:69, :105; CHANGELOG:17 | `poc_r85_shared_quota_key_amplification.py` |
| X2-04 | HIGH | Other D25-FIX-08/09/13 hardening is unpinned or pinned only by non-isolating vectors: the H01 per-capability rule (its only vector has `pools = []`), the legacy 4-tuple `MigrationAppliedSeed` rejection, binary CIDv1 validation, and the `.ssh` segment. | SPEC-06:105; SPEC-01:237; SPEC-07:30; RUNNERS:111; CHANGELOG:25 | `poc_d25_fixes_unpinned.py`; `poc_r85_h01_vector_nonisolating.py` |
| X2-05 | HIGH | SPEC-06:152 step 7c puts the live `0x0b` check (`CRED_ISSUER_CLOSED`, which creates a closure) before the grant signature-policy check (`WIRE_SIGNATURE`). Two-fault probe: the text gives `CRED_ISSUER_CLOSED` plus a pre-auth closure; the reference gives `WIRE_SIGNATURE` with 0 writes. | SPEC-06:147, :152, :200; SPEC-05:121; refusal-codes.json:67 | `poc_spec06_7c_0x0b_before_signature.py` |
| X2-06 | MEDIUM | F-31(b) residual. `session.quotas` caps are not applied to uses matched by a quota-free capability when the sibling quota is on another action (V1) or on a non-target resource (V5). A session capped at 1 admits 5 uses. | SPEC-06:191; CHANGELOG:17 | `poc_session_quota_applicability_bypass.py` |
| X2-07 | MEDIUM | `verify_migration` precedence is not fixed by the text. A dest-gate fault plus an inventory fault gives `SERVICE_MIGRATION_INVALID` in the reference, but `NAME_NOT_FOUND` under the RUNNERS:187 listing. | RUNNERS:174, :187; SPEC-07:36 | `poc_migration_two_fault_precedence.py` |
| X2-08 | LOW | The `ipfs://` CIDv1 validity check carries an unstated minimum length (`b` ≥ 50, `z` ≥ 46, `f` ≥ 64 chars). Text-valid CIDv1s with short digests (git-raw+sha1, identity, truncated) are refused. | SPEC-01:237; locator-schemes.json:65; seallink_ref.py:5215 | `poc_cidv1_min_length_code_only.py` |

## 2. Findings

### X2-01 (HIGH): the FORK #4 halt anti-flood cap is bypassed through bearer sessions

**Text**
- SPEC-06:69 (Phase 1 `admit_and_reserve`) caps "total zero-debit `agent/session` `op == "halt"` reservations per `(account, grant_id, [row_ordinal], resource, window, bucket_id)` — counted directly from existing `FencedJournal` `reservation` entries … at **`max(1, starts_ceiling)`** …".
- PROFILE-agent-v1:107 says the same: "counted directly from `FencedJournal` `reservation` entries".
- The bearer path, SPEC-06:191, debits "by appending ONE durable **`session-use`** `JournalEntry` (`QUOTA_EXCEEDED` on overrun …)". It has no halt cap.
- `registry/actions.json:166` sets `agent/session` `allows_bearer_session: true`.
- CHANGELOG:17 claims "added deterministic zero-debit `halt` anti-flood caps" (E-04).

**Reference**
- The cap exists only in `admit_and_reserve` (`seallink_verifier.py:17474-17499`), counted from `zero_debit_halt_counts`, which `FencedJournal.append` updates only for `reservation` entries (`:1630-1640`).
- `verify_bearer_session` (`:20278-20375`) builds the debit lines with zero amounts for a halt, so `debit_lines` is non-empty and every halt appends a `session-use` entry.

**PoC output** (both paths use the same capability, starts max 2 and duration 86400):
```
(1) invocation path, starts max=2: halts 1,2 ADMIT, halt 3 REFUSE QUOTA_EXCEEDED -> runner ('ADMIT', None)
(2) bearer path, same capability, 12 halts all wanting ADMIT -> runner ('ADMIT', None); journal appends: {'session-state': 1, 'session-use': 12}
RESULT: CONFIRMED FORK #4 halt cap = 2 on the invocation path, but 12/12 zero-debit bearer-session halts ADMIT with 12 session-use writes (uncapped)
```

**Notes**
- With a wrong `config_sha256`, a bearer halt is still refused `CONTRACT_CONFIG_MISMATCH`, so H14 holds on this path.
- **Rating.** This is the exact E-04 / F-42 journal-flood class that FORK #4 claims to close, through the sibling entry point, under both the text and the reference. It is rated HIGH like draft.24 H-2 because the flooder must hold the grant. If the lead treats an authorized-grantee journal-exhaustion DoS as a bypass under calibration (b), it becomes a BLOCKER candidate.

**Fix**
- Apply the same cap to `verify_bearer_session`, counting zero-amount `agent/session` halt lines in `reservation` and `session-use` entries alike.
- Or refuse zero-debit halts through bearer sessions.
- State the rule in SPEC-06:191 and PROFILE-agent-v1:107, and add a bearer-halt-flood vector.

### X2-02 (HIGH): D25-FIX-07's pre-auth zero-write fixes are mostly unpinned by the portable vectors

**Claims**
- CHANGELOG:16 (D25-FIX-07): "Enforced universal pre-auth zero-journal-mutation across all verifier entrypoints via `_journal_read_only_closures` … deferred post-auth recipient origin closure checks … in `verify_federation_disclosure` and `verify_migration`".
- CHANGELOG:25 (D25-FIX-16): "416 new discriminating portable security cases … covering every `D25-FIX-01..15` fix".

**Method**
- `poc_d25_fixes_unpinned.py` neutralizes one fix at a time in a temporary copy of `tools/`.
- It re-runs every security case of the affected runners and diffs the result against `expected_verdict`/`expected_refusal`. **0 flips** means the fix can be removed without changing any canonical security verdict, so a Go/Rust implementation that omits it still matches.

**Unpinned D25-FIX-07 parts (0 flips each):**
| Neutralization | Cases run |
|---|---|
| `_journal_read_only_closures` made a no-op, disabling all 5 call sites (`seallink_verifier.py:1861`; sites :4636, :4662, :16275, :16433, :21350) | 3,307 (all) |
| F-16C: gossip revocation role check run with `journal=journal` (:14061) | 258 |
| F-16A: `verify_log_fraud` `0x0b(log_seal)` freeze with `persist_to_journal=True` (:12759) | 212 |
| M01d: federation owner-command never read-only (:21350) | 120 |

In addition, carry-over **E-03 / F-27** (Step 5.5 named-recipient pre-auth gate `_backing_grant_preauth_ok`) is still unpinned:
- On a forged-root-grant copy, the gate removed writes `closure:seal`.
- 0 of 3,422 trace, matrix and security rows flip (`carryover_d24/E/poc_f27_named_recipient_gate_unpinned.log`).

**Pinned (for contrast)**
- B02 depth-2 delegate pre-auth: 9 flips.
- F-16B entry pin before closures: 5 flips.
- B02-B migration holder closure gate: 1 flip (`d25m-e-mig-holder-0x0b-unauth-dest-zero-closure-refuse`).
- M04a `JOURNAL_FENCED`: 1 flip.

**What still holds dynamically (§3)**
- With every signature forced invalid, no verifier entry point writes anything.
- With any single signed type forced invalid, no unexpected writes occur.
- So the property holds on today's vector paths. It is the portable oracle that does not test it.

**Fix**
- For each neutralized site, add a vector that sets `expect_zero_closures`/`expect_zero_writes`, drives the closure-triggering condition (ended/rebound origin, spent seal, `0x0b`) and carries an unauthenticated object.
- The PoC gives the exact neutralization each vector must kill.

### X2-03 (HIGH, regression): R8.5 per-parent-capability conservation lets a delegation reach 2x the root's budget

**Text**
- SPEC-06:105 (D25-FIX-08 / H01) requires "for every `q` in `delegate.pools[]`, `pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)`".
- SPEC-06:69 says direct root usage is capped at `max(0, root_cap - pool_max)` "so `direct + delegated_rows <= root_cap` holds".
- The `own` account is keyed by `(account, grant_id, quota_kind, resource, unit, window, bucket_id)`, with no capability index. So two parent capabilities that declare the same 4-tuple K draw on one shared account.

**PoC**
- (1) The root has P0 (mail/read Work, K max 2) and P1 (mail/read Inbox, K max 2). Work and Work are admitted, then Inbox is refused `QUOTA_EXCEEDED`. The root's real budget for K is 2.
- (2) `delegate` = 2 groups × 1 row, templates narrowing P0 and P1 with K max 2, pool K = 4.
```
(2) R8.5 pool K=4 over rows 2+2: reference -> (True, {...: 4}); literal SPEC-06 §3 formula -> True; control pool K=5 -> False
    draft.24 check_whole_parent_budget_r85 (root_cap = max over caps sharing K = 2) on the same delegate -> False  => regression introduced by D25-FIX-08 / H01
RESULT: CONFIRMED R8.5 admits a delegated pool (4) twice the root's shared-account budget (2) for one quota key (reference and text formula; draft.24 refused it)
```
- Consequence: the root's direct own ceiling becomes max(0, 2−4) = 0, and the two rows each spend 2 on their row accounts, so 4 is delegated against a root budget of 2.
- With a bound contract, the same formula runs against `machine_terms.capabilities[]`. The grant can then exceed the contract's effective budget, and `CONTRACT_TERMS_MISMATCH` is not raised.

**Rating.** HIGH: a normative rule admits a widening it is meant to refuse, under both the text and the reference. It is not a BLOCKER because only the root issuer's own signed grant can create the over-budget pool.

**Fix**
- Aggregate parent and contract ceilings per quota 4-tuple the way run-time accounting does: shared accounts mean `root_cap(q) = max` over capabilities carrying q, not the sum.
- Or give the run-time `own` account a capability index. Then add the two-capability shared-key vector.

### X2-04 (HIGH): further draft.25 hardening is not pinned, or is pinned only by non-isolating vectors

All results come from `poc_d25_fixes_unpinned.py` except the H01 item.

**D25-FIX-08 / H01 per-parent-capability narrowing**
- `check_whole_parent_budget_r85` was replaced with the verbatim draft.24 function (`max()` across capabilities, taken from `git show v1.0.0-draft.24:tools/seallink_ref.py`): **0 flips over 706 grant, session and journal cases**.
- The only named vector, `d25-fix08-h01-r85-per-parent-cap-budget-widening-refuse`, declares `delegate.pools = []`. It is refused at R8.5 (i) ("a matching pool entry exists") before rule (ii) is ever evaluated.
- Rebuilt with the one field the rule needs (`pools = [K: 1000]` = 2 rows × 500): the fixed reference gives `GRANT_CHILD_WIDER`, while draft.24 R8.5 passes and refuses later at an unrelated check (`GRANT_TARGET_UNAUTHORIZED`). See `poc_r85_h01_vector_nonisolating.log`.
- The 4 rows that flip when the whole per-capability block is deleted (`d17-mut-admit-depth1-…`, `d19-mc6-{so,bs}-depth1-r85…`, `d19-mc6-bs-depth2-parent-r85…`) pin the draft.24 `pool <= root_cap` rule, not H01.

**D25-FIX-08/09 / E-05: rejecting a legacy 4-tuple `MigrationAppliedSeed`** (`seallink_verifier.py:1202`, RUNNERS:111): 0 flips over 205 migration and journal cases.

**D25-FIX-13 / L11 binary CIDv1 validation** (`seallink_ref.py:5485`): replaced by regex-only, 0 flips over 1,442 cases. The carry-over H-05 PoC only shows that the reference refuses undecodable CIDs; no vector checks it.

**D25-FIX-09 / M13 `.ssh` segment**: removing `.ssh` alone (keeping `.gnupg`) gives **0 flips over 128 migration cases**. Removing both flips only `d25-fix08-m13-export-dotgnupg-segment-refuse`.
- `d25-fix08-m13-export-dotssh-segment-refuse` uses `.ssh/id_ed25519`, which the draft.24 filename rule (`id_ed25519`) already refuses, so the vector is non-isolating.
- Only the `.gnupg` vector discriminates.

**Fix**
- Give the H01 vector a non-empty pool (rows × template).
- Add a legacy-seed `JOURNAL_LOST` vector, one undecodable-CID `WIRE_STRING` vector (for example `f` + 64 hex with a version byte of 2), and `.ssh/config`.

### X2-05 (HIGH): SPEC-06 §4 step 7c orders `0x0b` before signature-policy authentication

**Text**
- SPEC-06:152: "7c. For autonomous issuers: verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`) BEFORE checking canonical `link.grant` policy hash continuity (`NAME_ROLE_CHANGED`; an unauthenticated grant citing a retired role refuses `WIRE_SIGNATURE` with ZERO closures written), and verify `issuer.role_policy` matches `link.grant` and equals `root_grant.signatures.policy` (`WIRE_SIGNATURE`)."
- Nothing earlier in §4 binds a root grant's `signatures.policy` to `issuer.role_policy`.
- `CRED_ISSUER_CLOSED` has `creates_closure: true` (refusal-codes.json:67).
- SPEC-05:121 (D25-FIX-14 / H20, 6f before 6g) and SPEC-06:200 (zero pre-auth writes) require the opposite order.

**Probe** on `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed` (S3), with the root grant re-signed by an unrelated key while the issuer's `link.grant` is `0x0b`-compromised:
```
single fault (genuine grant, issuer 0x0b-compromised): ('REFUSE', 'CRED_ISSUER_CLOSED'); journal appends ['closure']
two-fault (...): reference ('REFUSE', 'WIRE_SIGNATURE'), appends []
```

**Effect.** A text-literal implementation answers `CRED_ISSUER_CLOSED` and writes the role closure for an unauthenticated grant. The two clauses of the text contradict each other and the first refusal differs from the reference. The carry-over fork flagged it; confirmed here.

**Fix.** Reorder 7c to: signature-policy equality (`WIRE_SIGNATURE`) → live `0x0b` → `NAME_ROLE_CHANGED`, matching SPEC-05:121. Add the two-fault vector.

### X2-06 (MEDIUM): F-31(b) residual — `session.quotas` caps are not applied to quota-free capabilities

**Text.** SPEC-06:191 defines an "applicable" session quota as one that is not exclusively on a different-action capability AND satisfies (i) its 3-tuple is on the matched capability, or (ii) `resource == target`, or (iii) it is a non-target-scoped cost/tokens/bytes/duration quota.

**PoC** (bearer session opened with `quotas = [<the grant's only quota key>, max 1]`):
```
control (F-31(b) vector shape): use 1 ADMIT, use 2 QUOTA_EXCEEDED -> ('ADMIT', None)
V1 session quotas=[count on target, max 1]; caps = [mail/read quota-free, mail/list quota on target]: 5 mail/read uses all ADMIT
V5 session quotas=[count on mailbox:id/alice:all, max 1]; same-action sibling quotes it: 1 Work + 4 Inbox uses all ADMIT (2nd Work use QUOTA_EXCEEDED)
```

**Rating.** The text and the reference agree, and the published F-31(b) shape is fixed (1 flip when reverted). The residual is a design gap: a session can never cap uses of a quota-free capability unless the quota resource equals the target and no other action quotes it. The draft.24 E-02 impact still applies ("a leaked bearer token exceeds the session's self-declared cap without limit"). It is rated MEDIUM because no stated invariant is violated. If `session.quotas` is meant as a hard per-session cap, it becomes HIGH.

**Fix.** Either debit every session quota whose `(kind, resource, unit)` the grant's matched-or-sibling capabilities can reach, or state explicitly that session quotas bind only capabilities that quote them.

### X2-07 (MEDIUM): `verify_migration` two-fault precedence is undetermined

**Text**
- RUNNERS:174: "every domain entrypoint MUST evaluate stages in this fixed order (returning the first refusal)".
- RUNNERS:187 puts "source & dest `forbid_ward=true` + source `service.receipt_key` sig … + `MigrationInventory` allowlist … + `inventory_sha256`" in one `->` stage joined by `+`.
- SPEC-07:36 lists the signature and gates "BEFORE returning", then the inventory.

**Probe** on `d8-2a-migration-stage-zero-writes-admit`:
- dest name absent → `NAME_NOT_FOUND`.
- tampered inventory item → `SERVICE_MIGRATION_INVALID`.
- both → reference `SERVICE_MIGRATION_INVALID`, because the dest gate runs after the inventory (`seallink_verifier.py:20533`).
- A reader of the RUNNERS listing answers `NAME_NOT_FOUND`.

**Notes**
- The network-plus-pin pair is not discriminating, because changing the network breaks the source signature, which is checked at wire level first.

**Fix.** Split the RUNNERS:187 stage into ordered `->` steps that match the code, or move the dest gate before the inventory checks. Add the two-fault vector.

### X2-08 (LOW): `ipfs://` CIDv1 has an unstated minimum length

**Text**
- SPEC-01:237 and `registry/locator-schemes.json:65` define validity as multibase `b`/`z`/`f`, minimal uvarints with version 1, `multihash_length >= 1`, and exactly that many digest bytes. There is no length floor.
- The reference applies `_IPFS_CIDV1_RE` (`seallink_ref.py:5215`, `b[a-z2-7]{50,}|z…{46,}|f[0-9a-f]{64,}`) first.

**PoC output.** These are refused `WIRE_STRING` although text-valid (6 of 6 encodings):
- git-raw + sha1, the CIDs IPFS uses for git objects;
- an identity-multihash CID;
- a 16-byte truncated sha2-256 CID.
The 36-byte sha2-256 controls pass.

**Fix.** Drop the length floors (the binary parse already bounds the input) or state them in SPEC-01:237.

## 3. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Universal zero-pre-auth invariant (SPEC-06:200) on vector paths, all signatures invalid | `scan_preauth_writes_sigfail.py`: all 3,307 cases run with `sl.verify_signature_set` and `verify_envelope_signatures` forced to fail. **0 appends by verifier entry points.** The 55 cases that do append are harness-direct `journal_cas_fence`/`journal_entry_wire`/`multi_step_journal` writes, plus `resolve_manifest` `manifest-head` commits authenticated by the chain. | Clean |
| Same, one signed type at a time | `scan_preauth_writes_typed.py`: 4,133 runs, each failing one `obj_type`. With a grant, statement, owner-command, session-open, auth-challenge/upgrade, invocation or verdict signature invalid: **0 writes.** The remaining hits are legitimate: earlier steps of multi-step traces; Phase-1 reservations before a Phase-2 receipt; `verify_log_fraud` convicting on a forged `rec_b` committed in an authenticated batch (by design); `log-head` from verified checkpoints. | Clean |
| FORK #4 on the invocation path; M-9; H14 | Starts ceiling 2: the 3rd halt is refused `QUOTA_EXCEEDED` (X2-01 control). Halt at `max "0"` is admitted. A halt with a wrong `config_sha256` is refused `CONTRACT_CONFIG_MISMATCH` on both the invocation and the bearer path. Cap, M-9 and F-17A max_bytes/sender_domain are pinned by 4, 3, 5 and 2 vectors respectively. | Clean |
| D25-FIX-07 B02 depth-2 pre-auth, F-16B, B02-B, M04a | Pinned by 9, 5, 1 and 1 vectors (`poc_d25_fixes_unpinned.log`). | Clean |
| D25-FIX-09 ASCII-only lowercasing, `.gnupg`, verdict `0x03` Witness W | Pinned by the Kelvin, `.gnupg` and `d25m-d-verdict-anchor-bad-witness-w` vectors. The `0x03` anchor stays optional per SPEC-05:85, as the reference implements it. | Clean |
| SPEC-07:30 export denylist, text vs reference | `check_x2_clean.py` (1): the reference was compared with a literal re-implementation of SPEC-07:30 over 56 path and media-type variants, with **0 divergences**. The variants cover fullwidth `．ｓｓｈ`, Kelvin `\u212a`, combining marks, `.SSH`, trailing dots and spaces, `\\` separators, `::$DATA`, `C:`, traversal, ZWSP, NBSP, bidi, tab, and `%2e`, which per the text is not decoded. | Clean |
| D25-FIX-13 binary CIDv1 parse (apart from X2-08) | `check_x2_clean.py` (2): 36 encodings, **0 divergences**: overlong version/codec/mh_len uvarints, trailing byte, truncated digest, version 0, `mh_len` 0 with trailing bytes, and uppercase `B`/`F` multibase. | Clean |
| D25-FIX-13 B05 / H04 / L12 FIDO2 | Every non-auth FIDO2 site defaults `expected_hosts = {expected_rp_id}` (`seallink_verifier.py:5479`, 16214, 16366, 16899, 17159, 19131). B05 is pinned by 2 vectors, H04 + L12 by 3. `check_x2_clean.py` (3): 12 origins against the default `{rp_id}`. Sibling subdomain, `:8443`, trailing dot, userinfo, path, `http`, uppercase, `:0443` and empty port are all refused; `https://rp` and `https://rp:443` are accepted. Carry-over H-04 (BLK-5), H-03 and H-09 are fixed. | Clean |
| FORK #7 on-curve `nostr.names.*` | Text SPEC-02:138, SPEC-03:23/:43, PROFILE-artifact:71. Pinned by `d24-fix13-f10-nostr-other-offcurve-refuse`. Disjointness stays on `names._` only, in both text and code (`seallink_verifier.py:3389-3397`). | Clean |
| D25-FIX-14 H20 (`WIRE_SIGNATURE` before `0x0b` in `verify_issuer_role_at_height`) | Pinned by 15 vectors. The SPEC-03 auth/owner order (H18): 0/9 two-fault probes diverge (carry-over H-02). | Clean |

Other observations, not counted as findings:
- `_check_neutral_policy_disjoint_from_parties._check_name_pin_actor` (`seallink_verifier.py:15384`) returns "disjoint" when a party's name fails to resolve; the text is silent.
- The halt-cap key in the code includes `(kind, unit)` while the text key does not, and `starts_ceiling` is the per-account effective ceiling (`q.max - pool` on a delegating root). Neither changes any current vector.

## 4. Draft.24 carry-over

Source: slices E, H, A and W, re-run in `carryover_d24/` (`run_carryover.py`, `run_carryover.log`, one `.log` per PoC).
- Adapters were fixed only for paths, shards, line numbers and needles, each marked `# X2 d25 adapter`. No PoC was changed to make it confirm.
- Where a draft.24 PoC encoded draft.24 wording, the expected outcome was re-derived from the draft.25 text. `H/poc_spec03_auth_precedence_d25order.py` and `E/poc_f24_residual_v2_live_rotated_termination.py` are those re-derivations.
- The draft.24 F-27 PoC relied on the draft.24 lead's NDJSON run. It now uses `carryover_d24/d25sweep.py`: 3,422 trace, matrix and security rows run in process; 0 flip with the reference unmodified.

**Tally per draft.24 PoC (39): 34 FIXED, 2 PARTIAL, 3 STILL-OPEN.** The fork's interim count (30/4/6) counted the A-06/E-06 sub-items separately.

| Slice | PoC | d24 ID (REPORT) | d25 result | Status | Evidence |
|---|---|---|---|---|---|
| E | poc_spec06_quota_binding_stale | E-01 (H-2) | NOT-CONF | FIXED | SPEC-06:69 now has checkpoint = 1 start, halt = 0 starts / 0 duration, matching constraints.json:75/:87 and PROFILE-agent:107. |
| E | poc_session_quota_multicap_bypass | E-02 (H-5) | NOT-CONF | FIXED | The draft.24 two-capability shape gives [ADMIT, QUOTA_EXCEEDED, QUOTA_EXCEEDED] with 1 session-use. Residual: X2-06. |
| E | poc_f27_named_recipient_gate_unpinned | E-03 (H-4) | CONF | **STILL-OPEN** | Gate neutralized: the forged-grant copy writes `closure:seal`, and 0 of 3,422 rows flip. Folded into X2-02. |
| E | poc_halt_zero_debit_flood | E-04 (H-2) | NOT-CONF | FIXED (invocation path) | Starts ceiling 2: the 3rd halt is refused `QUOTA_EXCEEDED`. Bearer-path residual: X2-01. |
| E | poc_migration_watermark_key_arity | E-05 (M-5) | NOT-CONF | FIXED | RUNNERS:111 uses the 6-tuple; a partial seed gives `JOURNAL_LOST`. The legacy-seed rule itself is unpinned (X2-04). |
| E | poc_f24_contract_hardening_unpinned (+ re-derived poc_f24_residual_v2_live_rotated_termination: CONF) | E-06 (H-4) | NOT-CONF / CONF | **PARTIAL** | V1, V3 and V3T are now pinned. V2 (NEW-S4-03, live-rotated `link.grant` termination, `seallink_verifier.py:~15783`) is still unpinned: 0 of 79 verdict and termination cases flip. It is a liveness rule. |
| E | poc_zero_ceiling_halt_refused | E-07 (M-9) | NOT-CONF | FIXED | Halt at ceiling "0" is admitted, per SPEC-06:69. |
| E | poc_continuity_witness_ahead_code | E-08 (L-15) | NOT-CONF | FIXED | Witness ahead of the store gives `JOURNAL_FENCED` (pinned by `d25-fix07-m04a-…`). |
| E | prior_d23_E/poc_session_close_clock_unvectored | E-09 (L-16) | NOT-CONF | FIXED | The +3600 close vector now has exp − now = 7,200. |
| H | poc_nostr_names_other_curve_unstated | H-01 (H-1) | NOT-CONF | FIXED | The curve rule is now in SPEC-02:138, SPEC-03:23/:43 and PROFILE-artifact:71. |
| H | poc_spec03_auth_precedence (+ poc_spec03_auth_precedence_d25order) | H-02 (H-6) | NOT-CONF | FIXED | Draft.25 numbered order (SPEC-03:178–190): 0 of 9 two-fault probes diverge; challenge and upgrade agree. |
| H | poc_fido2_bare_host_namestr_fallback | H-03 (M-8) | NOT-CONF | FIXED | SPEC-03:186 is namespace-only (`^(?:id\|d\|p)/…`); a bare host parses as an origin. |
| H | poc_fido2_nonauth_implicit_hosts | H-04 (**BLK-5**) | NOT-CONF | FIXED | SPEC-01:93(iii) defaults to `{expected_rp_id}`; pinned by 2 B05 vectors. |
| H | poc_ipfs_cidv1_regex_only | H-05 (L-11) | NOT-CONF | FIXED | 3 of 3 undecodable CIDs are refused. The binary check is unpinned (X2-04) and has an unstated length floor (X2-08). |
| H | poc_fido2_rp_text_editorial | H-06 (L-9) | NOT-CONF | FIXED | SPEC-01:74 covers the unconfigured-rp_id path; the helper name is gone. |
| H | poc_spec07_unicode_lowercase | H-07 (L-12) | NOT-CONF | FIXED | Lowercasing is ASCII-only (Kelvin vector pins it). |
| H | poc_transport_endpoint_unstated_rules | H-08 (L-13) | NOT-CONF | FIXED | SPEC-01:235 now states the endpoint grammar. |
| H | poc_localhost_positive_coverage | H-09 (L-14) | NOT-CONF | FIXED | Positive localhost vectors exist; `allow_localhost_fido2` is documented at RUNNERS:86/:229. |
| A | poc_l1_warm_pred_head_persistence_unstated | A-01 (H-3) | NOT-CONF | FIXED | SPEC-05:186, SPEC-06:208 and RUNNERS:185 state bottom-up persistence of predecessor heads. |
| A | poc_l2_nostr_other_offcurve_unstated | A-02 (H-1) | NOT-CONF | FIXED | Same as H-01. |
| A | poc_f31_session_quota_debit_contradiction | A-03 (H-5) | NOT-CONF | FIXED | SPEC-06:191 defines "applicable"; row d10-m10 is derivable. |
| A | poc_runners84_vs_266_step_executor_cfg_null | A-04 (H-7) | NOT-CONF | FIXED | RUNNERS:84/:88 carve out `session_lifecycle` (`null` overrides). |
| A | poc_issuer_role_m7_precedence | A-05 (H-8) | NOT-CONF | FIXED | SPEC-05:121 orders 6f before 6g; the row is now `WIRE_SIGNATURE`. Sibling contradiction at SPEC-06:152: X2-05. |
| A | poc_d24_fix12_vectors_nondiscriminating | A-06 (H-4) | NOT-CONF | **PARTIAL** | (a), (b) and (c) are now pinned. (d) the M-11 `blocks:10` rollover and (e) the M-7 assent/contract_assents zero-write vectors still do not discriminate. |
| A | poc_l1_d24_log_vectors_nondiscriminating | A-06 (H-4) | CONF | **STILL-OPEN** | d24 rows 3140, 3143–3145, 3147 and 3130 still pass without their named rule (X1/D area). |
| A | poc_l2_d24_vectors_not_discriminating | A-06 (H-4) | CONF | **STILL-OPEN** | m8-b, 3155, 3147 and 3172 still do not exercise their rule (X1/F area). |
| A | poc_l1_ancestor_log_ids_prose_vs_schema | A-07 (H-3) | NOT-CONF | FIXED | `ancestor_log_ids` is removed from RUNNERS. |
| A | poc_l2_mofn_hpolicy_undefined | A-08 (M-6) | NOT-CONF | FIXED | SPEC-03:36 defines `H_policy(owner_policy, m')`. |
| A | poc_assent_selfcontract_disjointness_scope | A-09 (M-7) | NOT-CONF | FIXED | SPEC-05:28/:43 exempt single-assent `verify_assent`. |
| A | poc_runners81_host_payload_abi_gaps | A-10 (L-7) | NOT-CONF | FIXED | RUNNERS:83 has an explicit (runner, action, field) matrix. |
| A | poc_l1_mode4_eol_p2a_vs_profile_w | A-11 (L-8) | NOT-CONF | FIXED | A RUNNERS §3.3 `verify_log_fraud` row exists. |
| A | poc_editorial_residue_d24 | A-12 (L-9) | NOT-CONF | FIXED | Helper names and "Step 11e" are gone; RUNNERS:99 classifies `journal=None` for all 43 entry points. |
| A | poc_l2_impl_identifiers_in_text | A-12 (L-9) | NOT-CONF | FIXED | Only `ignore_role_break` remains, explained at SPEC-05:121. |
| W | poc_opreturn_criticality_scope_value | W-01 (M-1) | NOT-CONF | FIXED | RUNNERS:319 says `forward_only`, matching opreturn-actions.json:18. |
| W | poc_fido2_wire_refusal_code_source | W-02 (M-2) | NOT-CONF | FIXED | RUNNERS:291 states `WIRE_SIGNATURE` explicitly. |
| W | poc_predicate_invalid_operand_match | W-03 (M-3) | NOT-CONF | FIXED | The Operand Form pre-check is stated (registry, SPEC-01:177, RUNNERS:332). |
| W | poc_sigset_module_gating | W-04 (L-10) | NOT-CONF | FIXED | RUNNERS:288/:92 cover module-tagged entries. |
| W | poc_new_closed_field_coverage | W-05 (H-4) | NOT-CONF | FIXED | Refusing vectors exist for (a)–(d). Existence only; discrimination was not checked. |
| W | poc_runner_contract_parity_d24 | W-06 (H-3/M-5) | NOT-CONF | FIXED | No `ancestor_log_ids` left; the MigrationAppliedSeed prose matches the schema. |

Side note from the carry-over run: `OriginBundle.initial_guardian_disclosures` is still a bare `{"type":"object"}` in runner-contract.schema.json, although RUNNERS:154 names its members (LOW, unrated).

## 5. Reproduction

```
PY=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python
X2=/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/X2-grants-auth-origin
CK=/home/agent/seallink-spec-d25-cold-1fd89b-x2            # any draft.25 checkout (tag v1.0.0-draft.24 must exist for X2-03/X2-04)
$PY -P -s $X2/run_all_x2.py $CK                            # all poc_*.py sequentially, writes poc_*.log (~12 min; poc_d25_fixes_unpinned ~10 min)
$PY -P -s $X2/check_x2_clean.py $CK                        # verified-clean checks (§3)
$PY -P -s $X2/scan_preauth_writes_sigfail.py $CK           # §3 all-signatures-invalid scan (~25 s)
$PY -P -s $X2/scan_preauth_writes_typed.py $CK             # §3 per-type scan (~3.5 min)
$PY -P -s -B $X2/carryover_d24/run_carryover.py $CK        # draft.24 E/H/A/W carry-over (~5 min; builds a temp compat dir with merged shards)
```

Helpers:
- `x2lib.py`: shard loader, `execute_security_case` wrapper, append tap.
- `x2build.py`: fixture builders that mirror `build_security_suite.add()` normalization and the draft.25 builder helpers.
- `x2neutralize.py`: temporary-copy patch harness, plus the verbatim draft.24 R8.5 revert.

The checkout was never modified (`git status --short` is empty). Temporary roots (`tempfile.mkdtemp`) are removed after each run.
