# grants slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (tag e28f381)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification of each finding is recorded in the top-level REPORT.md.)*

Cold candidate list (written before any draft.19 seed was opened): `/tmp/claude-1001/s/391411962084/scratchpad/d20/grants/b/COLD-CANDIDATES.md` (scratch, not committed). No tracked file was modified.

## 1. Verdict for the slice

**1 BLOCKER, 0 HIGH, 3 MEDIUM, 2 LOW.**

The BLOCKER (GRANTS-01) is in the new D20-FIX-13 single-use protection. A schema-legal `single_use` root grant carrying `delegate` executes twice across a 1-block reorg when used through two of its children, whether the first invocation is still reserved or already settled. The reference tracks single-use state only for the leaf grant, and the closed journal schema has no field to record which proof-path grant is single-use. A correct fix therefore needs a wire-schema change before the freeze.

The three MEDIUMs are conformance-contract gaps:
- **GRANTS-03:** 8 published vectors require behaviour the prose does not state.
- **GRANTS-02:** the new D20-DEC-6 `window_only` ban is written, implemented and tested three different ways, with zero vectors.
- **GRANTS-04:** several check-order differences are not pinned by any vector.

Draft.19 regression: **H-8 FIXED**; **H-7 PARTIALLY FIXED** (depth-1 fixed, depth-2 = GRANTS-01).

## 2. Findings table

| ID | Severity | Title | Key citations | PoC |
|---|---|---|---|---|
| GRANTS-01 | **BLOCKER** | `single_use` root with `delegate` executes twice across a 1-block reorg via two children | `SPEC-06:146`, `:69`, `:82`, `:212`; `SPEC-02:302-303`; `schemas/grant.schema.json` (no single_use+delegate ban); `schemas/invocation.schema.json` reservation/settlement bodies; `tools/seallink_verifier.py:13985-13989`, `:14289-14291`, `:15454-15457`, `:1439-1447` | `poc_single_use_root_depth2_double_effect.py` |
| GRANTS-02 | MEDIUM | `window_only` ban: prose = `proof_path[0].issuance_txid` at Step 10b; reference = `issuance_txid` OR `batch_proof`, before Step 6; 0 vectors | `SPEC-06:46`, `:160`; `CHANGELOG.md:15`; `seallink_verifier.py:14695-14699`, `:22453` | `poc_window_only_issuance_ban_drift.py` |
| GRANTS-03 | MEDIUM | 8 published vectors expect results the prose does not state | `SPEC-06:180`, `:157`, `:69`, `:30`, `:46`; `PROFILE-mail-v1.md:64`; `SPEC-07:93`; `RUNNERS.md:77` | `poc_vectors_pin_unstated_rules.py` |
| GRANTS-04 | MEDIUM | 5 order differences not pinned by any vector; Step 12 recheck MUSTs not implementable | `SPEC-06:129-142`, `:159-161`, `:170`, `:179`, `:210`; verifier `:13845`, `:15584-15613`, `:14138-14144` | lead's draft.19 `poc_admission_order_drift.py`, `poc_step12_recheck_untestable.py` (re-run on draft.20) |
| GRANTS-05 | LOW | Leftover prose ↔ schema mismatches | `SPEC-06:182-183`, `:205`, `:179`, `:183` | lead's draft.19 `poc_prose_schema_field_drift.py` (items B, D, F) |
| GRANTS-06 | LOW | Strict funding rule: a reorg can permanently invalidate an admitted grant (accepted by design, undocumented) | `SPEC-02:201`; `SPEC-06:161` | lead's draft.19 `poc_strict_funding_rule_reorg_brick.py` |

## 3. Finding details

### GRANTS-01 (BLOCKER) — a single-use root reached through a child is never recorded as used

**What is wrong**
- **Schema allows the combination.** `revocation.kind = "single_use"` with `delegate` is not forbidden (`SPEC-06:30-31` lists both, never bans the pair). For a child invocation, Step 10c checks the root's single-use seal against that invocation's T_use (`:15168-15175`), so the first child invocation consumes the root.
- **Prose says "ANY grant".** Step 5.6 requires INVOKE_REPLAY when "ANY grant in `proof_path` using `single_use` already has an unsettled `reservation` under a different `invocation_id`" (`SPEC-06:146`).
- **The reference checks the leaf only.** Its guard (`:13986`) uses the reservation's `grant_id` and `single_use` flag, both of which describe the leaf (`:14283`, `:14289`).
- **Settlement and recovery also use the leaf.** `closes_grant_id = grant_id` (the leaf, `:15457`); the `SINGLE_USE_CONSUMED` closure is created only from `closes_grant_id` (`:1439-1447`).
- **The prose has the same gap.** It speaks only of "the backing grant" (`SPEC-06:69`, `:82`) and "this single_use grant" (`SPEC-02:302`).
- **Result.** The single-use root is never marked in-flight or consumed, and the §6.5 recovery burn (`SPEC-06:212`) misses it too.

**Why it matters at the freeze**
- **Who can trigger it.** The root grantee (holder of seal branch 0), by racing a conflicting T_use for the second invocation into a competing block. That is exactly the "1-block reorg double-execution" D20-FIX-13 was meant to stop.
- **The current schemas cannot express the fix.** The closed reservation body has no field naming the single-use grant. For quota-less templates the root id appears nowhere in the reservation, so the prose rule cannot be evaluated after a restart.
- **Any real fix changes the wire.** Either the grant schema or the journal-entry schema has to change.
- **Coverage.** The new vector `d20-fix13-single-use-unsettled-reservation-diff-inv-refuse` covers depth 1 only.

**Evidence (PoC tail)**
```
[depth2] I1 on chain A : ADMIT outcome=reserved reservation.grant_id=child reservation.single_use=None
[depth2] (a) I2 after reorg, I1 UNSETTLED: ADMIT None
[depth2] commit I1 : ADMIT outcome=executed single_use_consumed=None closes_grant_id=None
[depth2] (b) I2 after reorg, I1 SETTLED : ADMIT None outcome=executed; executed receipts in journal = 2
[direct] (a) ... REFUSE INVOKE_REPLAY   [direct] (b) ... REFUSE INVOKE_REPLAY
CONFIRMED: a single_use root grant with delegate is admitted and executed TWICE ... the same grant invoked directly is refused INVOKE_REPLAY.
```

**Fix (preferred):** in `GrantPayload`, add `if delegate then revocation.kind != "single_use"` (WIRE_MEMBER). Add one sentence each to SPEC-06 §1.4 and §3, and a negative vector.

**Alternative, if the combination must stay legal:** add `single_use_grant_id` to the reservation and settlement bodies, key Step 5.6, Step 6a, `closes_grant_id` and the recovery burn on every single-use proof-path grant, and add depth-2 reorg vectors.

### GRANTS-02 (MEDIUM) — the `window_only` ban exists in three versions

**The three versions**
- **Prose:** only `proof_path[0].issuance_txid`, checked at Step 10b (`SPEC-06:46`, `:160`).
- **CHANGELOG (D20-DEC-6):** `issuance_txid` and `batch_proof`.
- **Reference:** either field on any `window_only` proof-path entry, before Step 6 (`:14698`).

**Coverage:** no published case presents either field for a `window_only` root. Only `self_test()` exercises the refusal (`:22453`), and that is excluded from the vectors-only mutation audit.

**Evidence**
```
V1 + batch_proof only                 ref=('REFUSE','WIRE_MEMBER')  prose -> ('ADMIT', None)
V2 + issuance_txid, tip == not_after  ref=('REFUSE','WIRE_MEMBER')  prose (10a first) -> GRANT_WINDOW_CLOSED
V3 + issuance_txid, grant closure     ref=('REFUSE','WIRE_MEMBER')  prose (6a first) -> GRANT_CLOSED
published cases presenting issuance_txid/batch_proof for a window_only ROOT grant: 0
CONFIRMED: ... 3/3 probes give a different (verdict, code) - and no published vector pins any of it.
```

**Fix:**
- Name both fields, on any `window_only` proof-path entry.
- Pick one position; Step 3a matches the reference.
- Add three negative vectors.

### GRANTS-03 (MEDIUM) — published vectors that require unstated rules

Every case reproduces on the reference; in each one the conflicting condition was checked on the published input.

1. **`d16-bnd-session-open-{grant,contract,framework}-not-after-unix-exact-eq-refuse`** expect GRANT_WINDOW_CLOSED.
   - The same inputs necessarily violate "`exp <= not_after_unix` → SESSION_INVALID".
   - `SPEC-06:180` lists that rule, and the quota rule, *before* "run the complete §4 chain", with no stated order.
   - The "(not SESSION_INVALID)" decision lives only in the vector notes.
2. **`d13-mk-session-open-agent-session-missing-config-sha256-refuse`** expects CONTRACT_CONFIG_MISMATCH. But `session.quotas = []` also violates the required-`starts` rule (QUOTA_EXCEEDED), which the prose lists first.
3. **`d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse`** and **`d19-mc6-so-depth1-r85-pool-exceeds-cap-refuse`** expect GRANT_CHILD_WIDER on a depth-1 path.
   - R8.5 appears only in Step 9, headed "(depth 2, §3)" (`:157`).
   - §2.2 gives a direct ceiling of `max(0, 5 - 10) = 0` → QUOTA_EXCEEDED (`:69`).
4. **`d19-mc6-target-auth-self-hosted-no-manifest-admit`** expects ADMIT with no manifest.
   - `PROFILE-mail-v1.md:64` requires the provider manifest binding for concrete executors too (SERVICE_PROVIDER_UNBOUND).
   - Only `SPEC-06:30` says "non-self-hosted".
   - The reference also requires an `executor_cfg.self_hosted` flag (`:13640-13662`) that no prose defines.
5. **`bnd-window-only-forbidden-on-require-seal-action-even-when-allowed`** expects GRANT_SEAL_REQUIRED despite executor opt-in. SPEC-06 never mentions `require_seal`, and SPEC-07:93 lists it without semantics.

PoC tail: `CONFIRMED: 8 published vectors (...) require a first refusal / verdict that SPEC-06 + PROFILE-mail do not state ...`

**Fix (prose only, no vector changes):**
- State the order for session open: §4 chain → `exp <= not_after_unix` → per-capability → R8.5 → quota ceilings.
- Apply R8.5 / `pool <= root` whenever a root carrying `delegate` is invoked.
- Reconcile PROFILE-mail §4.2 with SPEC-06 §1.3 and define "self-hosted".
- Define `require_seal`.

### GRANTS-04 (MEDIUM) — check-order differences no vector pins

The lead's `poc_admission_order_drift.py` was re-run on draft.20. Probe (b′) is now fixed: proof-path lookup moved before the replay check (`SPEC-06:179`), and vector `d19-mc6-so-missing-leaf-grant-before-nonce-refuse` matches the prose. The PoC's (b′) line still quotes draft.19 wording, so its CONFIRMED summary overstates.

Still diverging, all unpinned:
- **(a) Invocation (network, genesis).** Checked before Steps 2a/2b (`:13845`); the prose has no such early check.
- **(b) Session-open order.** Time window and recovery cutoff are checked before grant lookup and nonce replay (`:15585-15613`); the `SessionOpen.executor` check (`:15595`) is not in the prose at all.
- **(c) Step 10a vs 10c.** The 10a expiry bound needs `h_anchor`, which only 10c establishes, so the prose order cannot be followed literally.
- **(d) Step 10 granularity.** The reference runs Step 10 per grant; the prose reads per sub-step across grants. The resulting journal commitment differs.
- **(e) Recovery cutoff vs cached receipt.** A cached receipt is returned (`:13990`) before the recovery cutoff is applied (`:14003`), against `SPEC-06:210`.

Step 12 (`SPEC-06:170`) still requires SEAL_SPENT / NAME_ROLE_CHANGED rechecks. The reference does not implement them, and the ChainView `rebracket_tip` cannot carry that state (`poc_step12_recheck_untestable.py` still CONFIRMED).

**Fix:** one ordering sentence per item, and either drop the Step 12 recheck MUSTs or extend the ABI.

### GRANTS-05 (LOW) — prose ↔ schema leftovers

- **Session-state field:** `SPEC-06:182-183` uses `state = "closed"` / `state == "open"`, but the closed session-state body has `op` and no `state` field.
- **Unreachable values:** settlement lines with `account: "session"` can never reconcile, and the nonce scopes `invocation`, `assent` and `session-open` are never written.
- **Vector tags:** 32 journal cases are tagged `SL-GRNT-008` (receipts) instead of `SL-GRNT-014`.
- **Monotonicity wording:** `SPEC-06:205` says "strictly monotonic" but the rule is `seq >= prev_seq`.
- **Reference names in normative text:** `_check_journal` and `check_chain_observation` appear in the prose.

### GRANTS-06 (LOW) — strict funding rule after a reorg, an accepted property

**What happens:** the lead's PoC still confirms it on draft.20. Funding, seal and anchor transactions at 749996/749997/749998 are admitted. After a 3-block reorg re-mines all three into one block, the grant is refused CHAIN_TX_CONSTRUCTION, which is non-retryable.

**Decision:** accepted by design, not a freeze defect; fix by documentation.
- **What it takes to trigger:** a reorg deep enough to disconnect the *funding coin's* block (about 3 blocks for an issuer funding from a 1-confirmation coin).
- **Deliberate cost:** majority merged-mining hashpower for that depth; there is no cheap third-party route.
- **Damage:** the issuer re-issues; for a delegating root, row coins already spent by child anchors are lost.
- **What to document:** `SPEC-02:201` only hints ("already-buried funding coins"). State the consequence and a minimum burial depth.

## 4. Verified clean (and how)

- **Depth-1 single-use:** refused INVOKE_REPLAY before and after settlement across a reorg (PoC control arm; lead's draft.19 PoC now NOT REPRODUCED; new vector).
- **Direct delegating-root ceiling:** `max(0, root_cap - pool_max)` (reference `:14227`) matches `SPEC-06:69`; the PoC control was admitted against 8 − 4.
- **`notary_mode == "none"` with stop coins:** refused WIRE_MEMBER, for the full stop triple and for a lone `stop_txid` (`/tmp/claude-1001/s/391411962084/scratchpad/d20/grants/b/t_notary_none.py`).
- **Sessions reject `single_use`/`window_only`** on every proof-path grant (`:15147`).
- **D20-FIX-23 raw-bytes binding:** mismatch vectors refuse, match vectors admit; `RUNNERS.md:198` places the checks inside admission; the lead's mail/send PoC is NOT REPRODUCED.
- **Member revocation:** halts the session when `member_entry_seal` is recorded; otherwise the ≤ 3600 s bound is documented.
- **Schema → prose field scan:** the only schema fields never named in prose are internal bookkeeping plus `Receipt.executor_name`.
- **Published invocation vectors:** a collect-all-failures replay found no invocation case with a prose-vs-reference order conflict; the session-open conflicts are in GRANTS-03.

## 5. Draft.19 regression status

| Seed | Status | Basis |
|---|---|---|
| **H-7** | **PARTIALLY FIXED** | Depth-1 fixed (prose `:146`, reference `:13983-13989`, new vector; lead's PoC NOT REPRODUCED). Depth-2 still double-executes → GRANTS-01 (CONFIRMED). |
| **H-8** | **FIXED** | Prose `:181`; reference `:1500`, `:15825-15839`, `:15872`; vector `d20-fix13-session-extend-revoked-opener-auth-seal-refuse`. Lead's PoC NOT REPRODUCED: after revocation, device A's token and device B's extend both get SESSION_INVALID. |
| `poc_admission_order_drift` | PARTIALLY FIXED | (b′) fixed; (a)–(e) open, unpinned → GRANTS-04 |
| `poc_prose_schema_field_drift` | PARTIALLY FIXED | A, C, H, I fixed. B, D, F open → GRANTS-05. E: ADR-029:31 says "per-group stop coin" but stop coins are per row. G: → GRANTS-03 (4). |
| `poc_session_open_risk_class` | FIXED (documented) | `SPEC-06:179` now says Class 2 / 5400 s; still no vector in the 3600–5400 s band |
| `poc_step12_recheck_untestable` | STILL OPEN | GRANTS-04 |
| `poc_strict_funding_rule_reorg_brick` | STILL OPEN (accept + document) | GRANTS-06 |
| `poc_closure_cause_enum` | FIXED (documented) | `SPEC-06:205` now names the internal `SINGLE_USE_CONSUMED`; the PoC's CONFIRMED line is stale |
| `poc_r85_direct_root_and_root_cap` | STILL OPEN | Part 1 → GRANTS-03 (3); part 2: the reference uses MAX to validate but a per-capability ceiling (conservative, LOW) |
| `poc_risk_class_unspecified` | PARTIALLY FIXED (this slice) | `SPEC-06:121` now forwards the action's `risk_class` to notary verification; the credential/auth part belongs to other slices |
| `poc_mailread_maxbytes_vector_only` | FIXED | `PROFILE-mail-v1.md:85` now specifies it |

## 6. Dropped hypotheses

- **R8.5 sum vs row-ceiling max:** conservative; no overrun possible.
- **Extend by a second auth key:** no new revocation-bypass path; the extender never receives a token.
- **`agent/tool` raw-input check optional in the reference:** matches the profile's "supplied" wording; the mandatory `agent/brief` bytes check is unpinned but harmless.
- **Which closure subject Step 10c writes (grant vs seal):** implied by PROFILE-mail §5.3/§6 and trace-01; not pursued further.

## 7. Not covered

- Constraint-algebra narrowing rules checked against vectors.
- `member_class` and `required_act` deep paths.
- Phase-2 three-pass precedence and `blocks:`/`seconds:` bucket boundaries.
- External-witness CAS and restart replay beyond the lead's PoCs.
- Re-deriving trace-01/03 step by step from the prose; they were only run through the reference.
