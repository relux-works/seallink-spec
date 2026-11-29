# Area `quota` — Expiry, quotas, dual-account atomicity, constraint algebra, depth-2 narrowing, journal

Audited commit `5a33f31`. Run each PoC from the repo root as
`.temp/venv/bin/python audit-artifacts/spec3-auth/<file>` (exit `0` = reproduced; identical output under two
hash seeds). Captured outputs: `repro/poc_quota_*.txt`.

Line numbers refer to `tools/seallink_verifier.py` unless another file is named; "SPEC-06" is
`spec/SPEC-06-grants-and-delegation.md`.

**Fix validation.** The stock tools pass 90/90 refusal-matrix and 1399/1399 security-conformance cases, so none
of these findings is visible to the published vectors. With `findings_quota_validated_fixes.diff` applied to a
scratch copy of `tools/`, all 1489 vectors still pass and PoCs 01–06 stop reproducing. The QUOTA-07 fixes are
sketches only, not validated.

| ID | Sev | Title | PoC |
| --- | --- | --- | --- |
| QUOTA-01 | HIGH | Depth-2: the delegate picks its own ceiling for a mandatory quota | `poc_quota_01_template_missing_required_quota_child_unbounded.py` |
| QUOTA-02 | MEDIUM | `seallink/bytes` / `seallink/duration` bypass via the optional bound argument | `poc_quota_02_mail_read_bytes_quota_bypass.py` |
| QUOTA-03 | MEDIUM | `compute_quota_debit` deviates from the registry formula | `poc_quota_03_count_zero_debit_ignores_unit.py` |
| QUOTA-04 | LOW | Named recipient + `single_use`: the consuming invocation is refused as a replay | `poc_quota_04_named_single_use_replay_refused.py` |
| QUOTA-05 | LOW | Root `terms_text` is ignored at depth 2 | `poc_quota_05_depth2_root_terms_text_ignored.py` |
| QUOTA-06 | LOW | Step 12 first refusal depends on `quotas[]` order | `poc_quota_06_step12_refusal_precedence_order_dependent.py` |
| QUOTA-07 | LOW | Fenced-journal conformance gaps (verifier-local state only) | `poc_quota_07_journal_layer_conformance_gaps.py` |

## QUOTA-01 — HIGH — depth-2: the delegate picks its own ceiling for a mandatory quota

- **Precondition:** the issuer's row template names a quota-consuming action without repeating the mandatory
  quota. No published vector has such a template (70 delegate grants scanned).
- **Spec:**
  - SPEC-06:100 — "MUST check BOTH the whole parent allocation AND the individual child".
  - SPEC-06:109 — "every child quota `<=` the template's row cap".
  - SPEC-06:69 — every quota is checked against `own` and `row` accounts.
  - `profiles/PROFILE-agent-v1.md:107` — "bounded across all sibling rows by R8.5".
  - `profiles/PROFILE-mail-v1.md:84` — "Every `mail/send` capability MUST carry…".
  - `spec/SPEC-00-architecture.md:50` (`SL-ARCH-005`); `registry/actions.json:74,106,138,172`.
- **Code:**
  - 9105-9116: `required_quotas` is checked on the leaf capability only.
  - 9161: `row_max = parent_row_caps.get(pk_t, int(q["max"]))` falls back to the child's own `max` (same fallback
    at 11085 in the bearer path).
  - 8676-8678: `_capability_narrows` iterates only parent quota keys.
  - `tools/seallink_ref.py:2538-2553`: R8.5 sums only template keys.
- **Attack:** the holder of `delegate.key` signs a child that supplies the missing quota with `max = 2^64-1`.
  R8.5 has nothing to sum, and the `row` account inherits the child's number.
- **Observed:**
  ```text
  positive control (row cap 2)                      -> ['ADMIT', 'ADMIT', 'QUOTA_EXCEEDED']
  control A: template cap 2, child 2^64-1           -> ['GRANT_CHILD_WIDER']
  control B: same omission at depth 1               -> ['QUOTA_EXCEEDED']
  control C: template none, child none              -> ['QUOTA_EXCEEDED']
  ATTACK: root cap 10, delegate.pools ['10'], R8.5 True totals = {}
     25 child invocations -> 25 ADMIT; journal own = 25, row = 25
  variant B (mail/send, root cap 10, pool 10)       -> 25/25 sends ADMITTED
  ```
- **Fix:** in `admit_and_reserve`, after `parent_row_caps` is built, refuse `QUOTA_EXCEEDED` at depth 2 when no
  template capability for the same action and target carries each `required_quotas` key. Apply the same test at
  11085.

## QUOTA-02 — MEDIUM — `seallink/bytes` / `seallink/duration` bypass via the optional bound argument

- **Spec:**
  - `spec/SPEC-01-wire-and-crypto.md:167` — "a missing constrained argument ALWAYS fails with
    `INVOKE_CONSTRAINT_FAILED`".
  - SPEC-06:65 and :163 — `where` is evaluated against `payload.arguments`.
  - SPEC-06:69 — Phase 1 computes the "maximum debit".
  - `registry/constraints.json:81,87` — the `… or '1'` default; :82,88 — "actual > reserve refuses
    QUOTA_EXCEEDED".
  - `schemas/profile-mail.schema.json:63,68` and `schemas/profile-agent.schema.json:95,100` — `max_bytes` and
    `max_wall_sec` are optional.
- **Code:**
  - 9243-9256: for `mail/read`, `max_bytes` and `sender_domain` predicates are matched only against
    `actual_message_meta`; the argument is neither required nor compared.
  - 647-652: an absent bound reserves `1`, a declared `"0"` reserves `0`.
  - 10111-10119: the honest settlement is then refused.
- **Contradicting vector:** `d10-h15-mail-read-exact-max-bytes-admit` (`tools/build_draft10_suite.py:1867`) admits
  with the constrained argument missing, which conflicts with SPEC-01:167.
- **Observed** (grant: `where.max_bytes ∈ [1,1024]`, quota 2048 B term, every message 1024 B):
  ```text
  control max_bytes=1024      -> ADMIT 1024, ADMIT 1024, QUOTA_EXCEEDED, QUOTA_EXCEEDED
  control actual size 1025    -> INVOKE_CONSTRAINT_FAILED
  ATTACK A (omit max_bytes)   -> 8x ('ADMIT', '1'); journal used = 8 / 2048 after 8192 B
  ATTACK B (max_bytes = "0")  -> 8x ('ADMIT', '0')
  Phase 2 honest settlement of 1024 B -> QUOTA_EXCEEDED
  info: agent/session + seallink/duration 3600 s: max_wall_sec omitted -> 4x ('ADMIT', '1')
  ```
- **Fix:** fail closed (`QUOTA_EXCEEDED`) when no bound argument is present, as already done for
  tokens/cost/coins. For `mail/read`, also match a present `max_bytes` against the predicate and require it to
  cover the actual size. Drop `or '1'` from the registry, and reconcile SPEC-01:167 with PROFILE-mail §4.1.

## QUOTA-03 — MEDIUM — `compute_quota_debit` deviates from the registry formula

- **Spec:** `registry/constraints.json:75` — the zero-debit applies only when `unit == 'starts'`;
  `profiles/PROFILE-agent-v1.md:105`.
- **Code:** 644-646 has no `unit` test.
- **Secondary, custom actions only:** argument precedence differs from the registry (648), and non-canonical
  values such as `"0000512"` are accepted (631-634).
- **Observed** (quotas `[count/operations max 2, count/starts max 5]`):
  ```text
  agent/session op=checkpoint unit=operations registry=1 code=0 <-- MISMATCH  (also halt, unit=calls)
  control: start, start, start -> ADMIT, ADMIT, QUOTA_EXCEEDED
  ATTACK: start, start, then checkpoint/halt x6 -> all ADMIT with {'operations': '0', 'starts': '0'}
  ```
- **Fix:** add `and quota.get("unit") == "starts"`, and make `_parse_quota_uint` canonical. Better: load the
  formulas from the registry, which the verifier currently never reads.

## QUOTA-04 — LOW — named recipient + `single_use`: the consuming invocation is refused as a replay

- **Spec:** SPEC-06:142 — `INVOKE_REPLAY` only "for a new `invocation_id`"; SPEC-06:132,159,75,79,80;
  `spec/SPEC-02-ledger-and-names.md:276`; `profiles/PROFILE-mail-v1.md:68` — `mail/send` "MUST return the
  original stored signed receipt (including `outcome = "uncertain"`)".
- **Code:** 9293-9299 never compares the closure with the presented invocation; the named-recipient replay lookup
  is at 9020-9028, after Steps 6–10.
- **Observed** (`mail/send`, after a committed settlement):
  ```text
  mode=key  executed : identical retry -> ADMIT/executed+cached_receipt
  mode=key  uncertain: identical retry -> UNCERTAIN/uncertain
  mode=name executed : identical retry -> REFUSE/INVOKE_REPLAY   (spec: cached receipt)
  mode=name uncertain: identical retry -> REFUSE/INVOKE_REPLAY   (spec: UNCERTAIN)
  new invocation, all four cases       -> REFUSE/INVOKE_REPLAY
  ```
- **Impact:** fail-closed, no second effect; the caller can never retrieve its receipt or `uncertain` status.
- **Fix:** pass `inv_id` into `_verify_backing_grant_chain` and skip the Step 6 short-circuit when the closure
  belongs to that invocation.

## QUOTA-05 — LOW — root `terms_text` is ignored at depth 2

- **Spec:** SPEC-06:50 — a mechanical executor "MUST refuse any grant containing `terms_text`"; Step 11c at
  SPEC-06:161.
- **Code:** 9035-9037 checks `leaf_gp` only.
- **Observed:** root with text invoked directly → `GRANT_TEXT_FORBIDDEN`; child with text → `GRANT_TEXT_FORBIDDEN`;
  root with text → child without → `ADMIT`.
- **Caveat:** this relies on reading "any grant" as "any grant in the proof path".
- **Fix:** check every grant in `ppath`.

## QUOTA-06 — LOW — Step 12 first refusal depends on `quotas[]` order

- **Spec:** SPEC-06:123 ("exact 12-step order, returning the first failure") and SPEC-06:164 (clock check listed
  before the reservation's `QUOTA_EXCEEDED`); `CONFORMANCE.md:40`.
- **Code:** 9132-9178 interleaves clock, debit and ceiling per quota.
- **Observed:** with both faults present, order `[seconds, term]` → `QUOTA_CLOCK_REGRESSION`; order `[term,
  seconds]` → `QUOTA_EXCEEDED`.
- **Fix:** run the clock-watermark check over the whole batch first. Distinct from ADM-02 in `REPORT.md`.

## QUOTA-07 — LOW — fenced-journal conformance gaps (verifier-local state only)

| # | Spec | Code | Observed |
| --- | --- | --- | --- |
| A | SPEC-06:190 — cross-chain reuse MUST refuse | 819, 720-726: `replay_persisted_entries` leaves `chain_scope = None` | after restart replay a regtest verifier is accepted, then the mainnet verifier gets `CHAIN_MISMATCH` |
| B | SPEC-06:194 — wait for a `boundary` more than 7200 s after `fenced_at` | `schemas/invocation.schema.json:806,828` define the kinds; 951-1140 has no transition | `ADMIT` plus `reservation` 5 s after a `recovery` entry |
| C | SPEC-06:191 — `JOURNAL_FENCED` if the head advanced concurrently | 995-996 raises `JOURNAL_LOST`; vector `d8-mk-write-race-cas-lost` (`tools/build_draft8_suite.py:2489`) pins it | spec and code/vector disagree |
| D | SPEC-06:202 — closure-write failure MUST refuse | 930: `record_closure` calls `append` directly | `PermissionError(JOURNAL_FENCED)` escapes `verify_invocation` |

Fix sketches: pass `chain_scope` through replay; implement the `recovery`/`boundary` gate in `check_continuity`;
align the code or the spec sentence for C; route closure writes through `_append_journal_checked`.

## VERIFIED — NO EXPLOIT FOUND

1. **Expiry boundaries:** `tip == not_after_height`, `now == not_after_unix`, `exp == now`, `iat == now+1`, and the
   rebracket decision-clock re-check all refuse correctly; root and leaf are both checked at depth 2; contract
   and framework `not_after_unix` reach Step 12.
2. **Child window narrowing:** wider window either side, missing or later `not_after_unix`, lower `min_depth` →
   `GRANT_CHILD_WIDER`.
3. **Child capability narrowing:** `max` above row cap, other-window-only quota, dropped quota or `where`,
   superset `in`, extra capability, other executor or recipient, added `contract_id`, wrong signer → refused.
4. **Row and proof path:** wrong or out-of-range ordinal, reversed path, child-only, child twice, missing parent
   anchor or `issuance_txid`, depth 3 (schema `maxItems: 2`) → refused.
5. **Parent revocation:** spent, absent or unconfirmed parent seal refuses; the closure survives a simulated
   reorg as `GRANT_CLOSED`.
6. **R8.5 / R8.6 primitives:** exact fit vs +1, multi-group and shared-key sums, missing pool, window mismatch,
   overflow, pool above root cap; overlaps within and across groups, row equal to parent seal or linkage, stop
   overlapping row, the `2^32` bounds.
7. **Constraint algebra:** 1,125,721 predicate pairs (164,203 narrowing) × 36 arguments gave zero soundness
   violations; type confusion, leading zeros, trailing newline, full-width digits, literal-digest `hash_eq`,
   list/None arguments and malformed operands are rejected.
8. **Quota arithmetic on registered actions:** Unicode digits, sign, whitespace, empty and huge values;
   tokens/cost/coins fail closed; `max` of `0` and `2^64-1`; resource mismatch; duplicate tuple; `blocks:1` and
   `seconds:1`.
9. **`commit_result`:** 22 receipt mutations are refused with zero journal writes; identical retry is idempotent.
10. **Replay:** a new invocation on a consumed single-use grant and nonce reuse both give `INVOKE_REPLAY`;
    key-mode identical retry returns the cached receipt or `UNCERTAIN`.
11. **Bundle binding:** grants by id plus anchored `content_addr`, contract and framework by id, clauses by
    commitment, manifests by on-chain pin, bearer `grant_env` / `parent_grant_env` by id; cross-executor,
    cross-grant and cross-network replay are bound by the payload.
12. **Journal continuity:** rollback, pending completion, stale token and replay re-validation behave per §6.4,
    apart from QUOTA-07.
13. **Guardian quorum via delegation:** a grant with `delegate` derives `custody_change`; no downgrade.
14. **`window_only`:** default refuse, more than 12 blocks → `WIRE_INTEGER`. The unknown-`recent_block` and
    `recent_block_height <= not_before_height` gaps are reported as ADM-03 in `REPORT.md`.

## UNCONFIRMED / observations (not counted as findings)

- **U1 — presenter-supplied notary policy:** 9723-9724 takes `heartbeat_max_blocks` and `expected_log_id` for a
  `required_act` notary act from the bundle; omitting them disables both checks.
  `spec/SPEC-03-identity-and-custody.md:129` calls `expected_log_id` verifier policy. Not reproduced end-to-end;
  head liveness is still chain-enforced.
- **U2 — registry `units` and unknown kinds:** `units` is enforced nowhere, and the vectors themselves use
  unregistered units (`reads` ×98, `lists` ×28, `u`, `microusd`, `tokens`, `satoshis`). Unregistered kinds are
  debited `1` (659-660) rather than refused.
- **U3 — root `own` vs pools:** children never debit the root's own account, so total authority is root cap plus
  pools (10 root calls plus full rows observed).
- **U4 — duplicate `delegate.pools`:** not deduplicated; the reference is last-wins.
- **U5 — single-use between Phase 1 and Phase 2:** consumption is journaled only at settlement; a `T_use`
  replaced by a reorg deeper than `min_depth` would admit a second invocation. Out of model.
- **U6 — operator ceilings:** SPEC-06 §2.2(1) and §7 have no implementation or runner input; with
  `allow_window_only=true`, five fresh `window_only` grants were each admitted on a fresh account (signed `max =
  2^64-1`).
- **U7 — custom-action arguments:** `""`, `0`, `false`, `[]`, `{}` are treated as absent (debit 1) while
  `"not-a-number"` refuses; removed by the QUOTA-02 fix.
- **U8 — global nonce table:** spec-conformant, but allows nonce burning by a party who sees it before delivery.
- **U9 — first-match capability selection:** unspecified when several capabilities match.
- **U10 — row stop coin depth:** not checked against `effective_depth` (9695-9700) — confirmed as NR-04 in
  `REPORT.md`.
- **U11 — SL-WIRE-017(3):** the "incompatible window counting mode" clause is undefined and unimplemented; no
  widening results.
- **U12 — `range` matching:** accepts ints above `2^53-1`; unreachable through the wire pipeline.
