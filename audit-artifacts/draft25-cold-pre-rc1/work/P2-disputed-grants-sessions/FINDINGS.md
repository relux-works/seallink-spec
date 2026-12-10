# P2: disputed grant, quota and session rows (draft.25 @ 93eb597)

Slice: `P2-disputed-grants-sessions`. Checkout: `/home/agent/seallink-spec-d25-cold-1fd89b-p2` (detached at `v1.0.0-draft.25`).
The rows under dispute are S3:79 (Go and Rust), S3:883 (Go) and S1:1002 plus S3:833–836 (Rust). Every PoC runs the case through the reference as published, and again with the peer's single-field correction.

## Summary

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| **P2-01** | BLOCKER (a) | S3:79 is ADMIT only because of a rule that exists in the reference and nowhere in the text: if no parent capability carries a quota with the pool's (kind, resource, unit), the pool is unbounded. Read literally, SPEC-06:105 sums over an empty set, so the bound is 0 and the row refuses `GRANT_CHILD_WIDER`, as Go and Rust both do. This is a **text gap**. Neither peer has a bug, and the reference rule is sound: no budget amplification is possible. | SPEC-06:105; SPEC-01:191; seallink_ref.py:3458-3489 (`return True` at :3479) | `poc_r85_unquoted_parent_pool.py` |
| **P2-02** | BLOCKER (a) | S1:1002 and S3:833–836 are tagged `module:"core"`, but each seeds a `session-state` journal entry, which belongs to `bearer-sessions`. Under the text the seed replay fails with `JOURNAL_LOST` (the Rust result). The reference passes only because its journal seed replay never applies the module gate, although its own `journal_entry_wire` runner does gate these entries. This is a **fixture defect** caused by the generator's runner-based default module, plus a **reference bug**. | RUNNERS.md:94, :100; SPEC-01:215; SPEC-06:216; build_security_suite.py:1611-1618 | `poc_core_tag_session_seed.py`, `check_seed_wire_all.py` |
| **P2-03** | BLOCKER (a) | S3:883 seeds an `op:"open"` session-state entry with `request_id ≠ session_id`. SPEC-06:183 makes both equal to `object_id(open.payload)`, so no conforming executor can persist this entry. The reference never checks the equality; Go does and refuses. This is a **fixture defect**, plus a **text gap**: the "semantic-replay invariants" of SPEC-06:216 are never listed. It has no security impact. | SPEC-06:183, :216; RUNNERS.md:100; build_draft25_mut_pack.py:2782 | `poc_seed_open_request_id.py` |
| P2-04 | MEDIUM | Six more rows carry the same impossible open entry: S3:401, S3:663 and S3:833–836 (the S3:833/834 live `append_body` entries are mismatched too). Under Go's reading the id check fires first and happens to return the expected code, so these negatives do not isolate the rule they name. | SPEC-06:183; build_draft25_mut_pack.py:1279-1285; build_draft16_suite.py:2325; build_d19_mut_c6.py:3468 | `poc_seed_open_request_id.py`, `check_seed_chain_and_open_ids.py` |
| P2-05 | MEDIUM | The rest of the reference pool check is also unstated: the other-window branch, the widening of scope to all parent capabilities, and the requirement for pools on sibling windows. The only text is "(with any unmatched/orphan pool entry bounded by covering parent/contract capabilities and their windows)". No canonical row pins 3 of the 5 branches. No security impact was found. | SPEC-06:105; seallink_ref.py:3464-3486 | `poc_r85_branch_pinning.py` |

---

## P2-01 (BLOCKER (a)): S3:79 relies on an unstated rule for parents without quotas

**Row.** S3:79 `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit`, module `core`, runner `invocation`, expected `ADMIT`.
- Root `capabilities = [{"action":"mail/read","target":"mailbox:id/alice:work","where":{"folder":{"in":["Invoices"]}}}]`. It has **no quotas**.
- `delegate.groups[0]`: 2 rows, template quota `count/mail/read/calls/term max 5`. `delegate.pools = [count/mail/read/calls/term max "10"]`.

**Text.** SPEC-06:105, rule (ii):
> "…for EVERY `pcap` and EVERY quota key `q` declared on `pcap`, `q` appears in `delegate.pools[]`, `sum_{(g, tcap) assigned to pcap} (rows(g) * int(tcap.q.max)) <= int(pcap.q.max)`, AND for every `q` in `delegate.pools[]`, `pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)` (with any unmatched/orphan pool entry bounded by covering parent/contract capabilities and their windows). Failure refuses `GRANT_CHILD_WIDER`…"

Here the pool entry is "matched", because rule (i) consumed it, but no matched parent capability carries `q`. The empty sum is 0, and 10 > 0, so the row refuses. Neither "orphan" nor "covering" is defined anywhere. PROFILE-agent, `registry/constraints.json`, SPEC-05:36 and RUNNERS add nothing about pools.

**Reference.** `tools/seallink_ref.py` `check_whole_parent_budget_r85` calls `_pool_ok_against` (:3458) with three branches:
1. Some in-scope parent capability carries exactly `q`: the pool must be ≤ the sum of those maxima, and every window of those capabilities must have a pool entry.
2. Some in-scope parent capability carries the same (kind, resource, unit) under other windows only: there must exist one such capability whose windows all have pool entries ≤ its maxima.
3. Otherwise, **`return True`** (:3479): the pool is unbounded.

The scope (:3486) is the parent capabilities matched by the assignment if any of them carries (kind, resource, unit); otherwise it widens to *all* parent capabilities. S3:79 is admitted through branch 3.

**PoC (`poc_r85_unquoted_parent_pool.log`).** The probes rebuild the row with the generator's own code (build_boundary_suite.py §3n plus the `add()` chain normalisation). The rebuild with pool 10 and an unquoted parent is byte-identical to the published inputs. Each probe changes only the pool or the parent quota, then re-signs and re-anchors.

```
reference                      -> ('ADMIT', None)
text-literal R8.5 (empty sum=0) -> ('REFUSE', 'GRANT_CHILD_WIDER')  (= Go/Rust peers)
generator rebuild (pool=10, parent unquoted) byte-identical to published inputs: True
pool_max=                  10 parent_quota=None  reference=('ADMIT', None)  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
pool_max=                1000 parent_quota=None  reference=('ADMIT', None)  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
pool_max=    9007199254740991 parent_quota=None  reference=('ADMIT', None)  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
pool_max=18446744073709551615 parent_quota=None  reference=('ADMIT', None)  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
pool_max=                  10 parent_quota=   9  reference=('REFUSE', 'GRANT_CHILD_WIDER')  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
pool_max=                  10 parent_quota=  10  reference=('ADMIT', None)  text-literal=('ADMIT', None)      <- peers' fix
pool_max=                1000 parent_quota=  10  reference=('REFUSE', 'GRANT_CHILD_WIDER')  text-literal=('REFUSE', 'GRANT_CHILD_WIDER')
rows with a delegating grant executed: 89; rows whose outcome differs under text-literal R8.5: 1  (S3:79 only)
RESULT: CONFIRMED
```

**Security: no budget amplification.**
- The delegate cannot write pools. `delegate.pools` sits inside the root grant, which the issuer signs. The delegate key only signs child grants, and those are bounded by the template.
- `delegate.pools` is used at run time in only two places:
  - the static R8.5 check;
  - the depth-1 direct-use cap `max(0, root_cap − pool_max)` (seallink_verifier.py:17372-17383, :19312-19320, :20161-20173). This cap only lowers the root's own budget, and only when the root carries the quota.
- Each child is debited against its per-row `row` account, capped at the template maximum: 5 per row, 10 in total. That holds whatever the pool size.
- A pool of 2⁶⁴−1 under an unquoted parent therefore grants nothing beyond 10 calls. The parent can already make unlimited `mail/read` calls (`registry/actions.json` `mail/read`: `quota_consuming:false`, `required_quotas:[]`).
- Once the parent declares a quota, the reference enforces it (9 refuses, 10 admits, pool 1000 against 10 refuses).

**Is "a parent without a quota is unbounded, so any child pool is narrower" a legitimate reading?** Yes. It matches SL-WIRE-017 (SPEC-01:191): the child must carry every quota the parent declares, and "any additional quota introduced by `C.quotas`" is allowed as narrowing. It also matches the non-normative ADR-029:25, where an omitted quota means a ceiling of 2⁶⁴−1. **But no normative text states it for R8.5**, and the literal formula forbids it. Both independent implementations follow the formula, so the row fails BLOCKER (a).

**Minimal fix (text; preferred).** Add to SPEC-06:105, rule (ii):
> "If no parent capability in scope declares any quota with `q`'s `(kind, resource, unit)`, the parent is unbounded on `q` and `pool_max(q)` is constrained only by (i). If such capabilities declare it only under other windows, there MUST exist one of them whose every window for that `(kind, resource, unit)` has a pool entry `<=` its max. Scope = parent capabilities that received ≥ 1 template capability in the assignment when any of them declares that `(kind, resource, unit)`, else all parent capabilities."

Keep S3:79, which is the only row pinning branch 3, and add sibling rows for parent quota 9 (REFUSE) and 10 (ADMIT).

**Alternative.** Fund the parent with `max 10`, the peers' fix (PoC: both readings ADMIT). On its own this leaves branch 3 pinned by no row, so the reference branch must then either be deleted (`return pval <= 0`) or be vectored separately.

## P2-02 (BLOCKER (a)): `module:"core"` rows that seed bearer-sessions journal state (S1:1002, S3:833–836)

**Text.**
- RUNNERS.md:94: "Else if `case.module == "core"`, configure the verifier strictly with **`enabled_modules = ["core"]`** (… any optional construct MUST fail closed with `ACTION_UNSUPPORTED`!)".
- RUNNERS.md:99-100: `JournalSeed` is "the initial persisted state"; `initial_entries[]` is "replayed sequentially starting at `pos = 1`".
- SPEC-01:215, Step 7b: "`seallink-journal-entry/1` with `kind ∈ {"session-state", "session-use"}` … -> `bearer-sessions` … refuse uniformly with **`ACTION_UNSUPPORTED`** and zero journal writes".
- SPEC-06:216: "Every replayed entry is wire- and schema-validated before mutating reconstructed state — **any persisted entry failing wire, schema, hash-chain, or semantic-replay invariants during restart reconstruction MUST fail closed with `JOURNAL_LOST`**".
- For `journal_cas_fence`, RUNNERS.md:269 does not list `enabled_modules` as an input, so `case.module` is the only selector.

**Reference module selection.**
- `build_security_suite.execute_security_case` (:82-100) uses `inputs.enabled_modules`; otherwise `["core", module]` for an optional module; otherwise `None`, which `Tier1Verifier` turns into `{"core"}` (seallink_verifier.py:2195-2196). This is RUNNERS-conformant.
- Seeds are **never module-gated**. `FencedJournal.from_dict` (:1104-1125) replays `initial_entries` through `FencedJournal.append` (:1424-1520). That validates JCS, size, schema and session invariants, but `FencedJournal` has no module state. The `journal_cas_fence` runner (build_security_suite.py:1512-1584) builds `FencedJournal` directly. `verify_owner_command` writes the `session-state(op:"close")` through `_append_journal_checked` (:5574-5591), again with no gate.
- Only `journal_entry_wire` (:1585-1597) calls the module-gated `verify_wire_bytes` (:2312-2333). There, the same S3:833 body gives `REFUSE APPEND_MUTATED_INVALID:ACTION_UNSUPPORTED` under `core` and `ADMIT` under `bearer-sessions`.
- **Root cause in the generator.** `_default_module(runner)` (build_security_suite.py:1611-1618) maps `owner_command` and `journal_cas_fence` to `core` regardless of what they seed. The S3:662/663 `replay_journal_tamper` session rows are tagged `bearer-sessions` explicitly, so the omission here is accidental.

**PoC (`poc_core_tag_session_seed.log`).** For each row the "text-faithful" runner first wire-validates every seed entry under the case's modules (Step 7b), mapping a failure to `JOURNAL_LOST` per SPEC-06:216.

```
S1:1002 reference=('ADMIT', None); Step-7b on seed entries under ['core']=['ACTION_UNSUPPORTED'], with bearer-sessions=['OK']
        text-faithful=('REFUSE', 'JOURNAL_LOST');  Rust fix module:="bearer-sessions": reference=('ADMIT', None); text-faithful=('ADMIT', None)
S3:833  reference=('REFUSE','SESSION_INVALID'); text-faithful=('REFUSE','JOURNAL_LOST'); fix: both ('REFUSE','SESSION_INVALID')
S3:834  … same pattern;  S3:835 (2 seed entries) … same;  S3:836 … same
journal_entry_wire on the S3:833 body: core -> ('REFUSE', 'APPEND_MUTATED_INVALID:ACTION_UNSUPPORTED'); bearer-sessions -> ('ADMIT', None)
total rows scanned=3397; mismatched=14; intended core-only negatives=9; unintended=5
RESULT: CONFIRMED
```

**Is the Rust reading forced?** For the expected outcomes, yes. With `["core"]` enabled, a text-faithful implementation either rejects the seeded entry during replay (SPEC-06:216 → `JOURNAL_LOST`), or, if seeds were treated as live appends, rejects it with `ACTION_UNSUPPORTED` (SPEC-01:215). Neither path gives `ADMIT` or `SESSION_INVALID`. A core-only host also cannot reach this state: session open is `bearer-sessions`.

**Sweep** (all 3 shards plus `refusal-coverage-matrix`; 3,397 rows; gated types and sub-kinds from SPEC-01:215, `SessionSeed` and `migrations_applied` snapshots, live appends, FIDO2 constructs):
- **14 rows** lack a module their inputs need. **9** are deliberate core-only `ACTION_UNSUPPORTED` negatives: S1:305/306/307, S2:113/150/163/321, S3:237/239. All 9 still give their expected result under the text-faithful runner.
- **5 are unintended**: exactly S1:1002 and S3:833–836. **No other row passes by luck on module grounds.**
- Of the 167 rows with journal seeds, only these 5 fail seed wire validation for a module reason. The one other failure, S3:276, is a deliberately tampered entry that expects `JOURNAL_LOST` (`check_seed_wire_all.log`).

**Minimal fix.**
- Set `"module": "bearer-sessions"` on the 5 rows: pass `module=` at build_draft20_suite.py:1561 and build_draft25_mut_pack.py:1282-1285, or make `_default_module` inspect journal seeds and appends.
- Make the reference gate seed replay and appends (`FencedJournal` needs the verifier's module set) so this mismatch cannot recur silently.
- Add a core-only negative row (core + `session-state` seed → `JOURNAL_LOST`).
- Optionally state in RUNNERS §2.1 that `JournalSeed` entries are subject to Step 7b under the case's modules.

## P2-03 (BLOCKER (a)): S3:883 seeds a session-open entry that cannot exist

**Row.** S3:883 `d25m-l-bearer-extra-count-other-max0-admit`, module `bearer-sessions`, runner `session_lifecycle`, expected `ADMIT`.
- Seed `initial_entries[0]`: `kind:"session-state"`, `op:"open"`, `request_id = 7b68b63c…`, `session_id = dbdf6621…`.
- Generator: build_draft25_mut_pack.py:2782-2783, `_h32("d25ml-l9-r0")` vs `_h32("d25ml-l9-s0")`.

**Text.**
- SPEC-06:183: "derives deterministic **`session_id = object_id(open.payload)`** … persists ONE atomic `session-state` `JournalEntry` (`op = "open"`, REQUIRED `request_id = object_id(open.payload)` …)". Every conforming `op:"open"` entry therefore has `request_id == session_id`.
- SPEC-06:216 fails replay on "semantic-replay invariants" but never lists them.
- No schema can express field equality.

**Reference.** It does not validate this anywhere. `FencedJournal.append` checks only duplicate open and token reuse (seallink_verifier.py:1464-1487). The stored `request_id` is written (:1745) and never read by any admission path; session-open replay (:19105) checks only `(grant_id, nonce)` membership.

**PoC (`poc_seed_open_request_id.log`).**
```
reference -> ('ADMIT', None); strict-replay (Go reading) -> ('REFUSE', 'SESSION_INVALID')
Go single-field correction (request_id := session_id): reference -> ('ADMIT', None); strict-replay -> ('ADMIT', None)
forged seed request_id == session_id == a60c6cc2… (object_id of no open payload): reference -> ('ADMIT', None); strict-replay -> ('ADMIT', None)
RESULT: CONFIRMED
```

**Security.** A seeded entry with mismatched ids does create a session that the live protocol could never have produced. It grants nothing, however:
- Bearer use re-verifies the backing grant and quotas on every use.
- The equality check is not an authentication control: no open payload is persisted to bind it to. A forged entry with equal ids admits under both readings.
- The journal is trusted, witness-anchored storage.

**Verdict.** This is a **fixture defect**. Go's reading is legitimate (the code it uses, `SESSION_INVALID`, should be `JOURNAL_LOST` per SPEC-06:216, but that does not matter on an `ADMIT` row). The reference's leniency is also allowed by the text, so the expected outcome is not uniquely derivable: BLOCKER (a). The fix is trivial.
- **Fixture:** set `request_id = session_id` in the seed. The reference still gives `ADMIT`, and Go reports the whole lifecycle then admits.
- **Text:** either list "`op:"open"` ⇒ `request_id == session_id`" among the SPEC-06:216 replay invariants (→ `JOURNAL_LOST`) and enforce it in the reference after fixing P2-04, or state that replay does not check it.

## P2-04 (MEDIUM): the same impossible open entry in six negative rows

`check_seed_chain_and_open_ids.log` finds 9 `op:"open"` entries with `request_id ≠ session_id`, spread over 7 rows: S3:401, S3:663, S3:833 (seed and append), S3:834 (seed and append), S3:835, S3:836 and S3:883. S1:1002's seed is consistent.

Under the strict reading, every one of these except S3:883 still "passes" only because the id check fires first with the same code:
```
S3:401 bearer_session  exp SESSION_INVALID  strict -> SESSION_INVALID (id check fired first)
S3:663 replay_journal_tamper exp JOURNAL_LOST strict -> JOURNAL_LOST (id check fired first)
S3:833..836 journal_cas_fence exp SESSION_INVALID strict -> SESSION_INVALID (id check fired first)
rows: 7; flip: 1 (S3:883); pass by coincidence: 6
```
This explains Go's results exactly: it passes all six and fails only S3:883. For an implementation that enforces the invariant, the dup-open, token-reuse and extend-closed guards (D21-FIX-24, D23-FIX-07c) are therefore not isolated by S3:833–836.

**Fix.** Seed `request_id = session_id` in all seven rows, including the S3:833/834 `append_body` entries (build_draft25_mut_pack.py:1279-1285; build_draft16_suite.py:2325; build_d19_mut_c6.py:3468).

## P2-05 (MEDIUM): the rest of the reference pool check is unstated and mostly unpinned

`poc_r85_branch_pinning.log` builds source-level variants of `check_whole_parent_budget_r85` and runs all 89 canonical rows (shards plus matrix) that carry a delegating grant:
```
V1 no-cover->empty-sum          : changed = 1   (S3:79 — P2-01)
V2 other-window->empty-sum      : changed = 0
V3 no-scope-widening            : changed = 0
V4 drop-sibling-window-pools    : changed = 0
V5 drop-branch1-sum             : changed = 4   (S3:454, S3:622, S3:642, S3:643)
RESULT: CONFIRMED 3 of 5 R8.5 pool-check branches are pinned by no canonical row
```
- V2–V4 correspond only to the undefined parenthetical "(with any unmatched/orphan pool entry bounded by covering parent/contract capabilities and their windows)".
- None has security impact:
  - V2 relaxes the bound only on a window the parent leaves unbounded, while the per-capability check `rows·tcap ≤ pcap` still holds on the parent's windows.
  - V3 and V4 only make the check stricter.
  - V4 is redundant when the scope is the matched capabilities: by narrowing plus (i), every quota key of a matched parent capability already has a pool entry.

**Fix.** Write the branch semantics into SPEC-06:105 (as in the P2-01 fix) and add one row each for the other-window branch and for the scope widening.

---

## Verified clean
- The reference reproduces the published outcome on all 7 rows examined (S3:79, S3:883, S1:1002, S3:833–836).
- The generator rebuild of S3:79 is byte-identical to the published inputs, so the probes in P2-01 are faithful.
- R8.5 rule (i) and the branch-1 sum are pinned by 4 rows. Of the 89 delegation rows, only 4 have a pool not covered by any parent (kind, resource, unit), and only S3:79 changes outcome on that account.
- The bound "parent quota 9 refuses, 10 admits" holds in the reference. A pool larger than the parent's declared quota refuses (pool 1000 against parent 10 → `GRANT_CHILD_WIDER`).
- `delegate.pools` has no run-time path that increases authority (P2-01, Security).
- The F-31(b) semantics of S3:883 can be derived from SPEC-06:191 (draft.25): the `count/other/calls max 0` session quota is not "applicable". Its resource is not the target and `seallink/count` is not in the non-target set. So the row is correct once the seed is fixed; Go confirms the corrected seed admits the whole lifecycle.
- Module tagging: of 3,397 shard and matrix rows, 14 mismatch and 9 of those are deliberate. Beyond the 5 rows Rust flags there are no hidden module mismatches. Of 167 rows with journal seeds, the full-form entries' `journal_id`/`pos`/`prev_commitment` match replay everywhere except the deliberately tampered S3:110.
- The draft.24 A-01 vector `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` is consistent with the draft.25 SPEC-06:191 definition of an additional applicable quota (`carryover_d24/A01_d25_reeval.log`).

## Draft.24 carry-over (PoCs in this area, adapted to the 3 shards; `carryover_d24/`)

| d24 ID | PoC | draft.25 result |
|---|---|---|
| H-5 / E-02 | `E/poc_session_quota_multicap_bypass.py` | NOT-CONFIRMED (**fixed**): use 2 now refuses `QUOTA_EXCEEDED`, with 1 `session-use` entry |
| H-5 / A-03 | `A/poc_f31_session_quota_debit_contradiction.py` | Asserts on the replaced draft.24 clause. Re-evaluated against SPEC-06:191 (`A01_d25_reeval.log`): NOT-CONFIRMED (**fixed**) |
| H-2 / E-01 | `E/poc_spec06_quota_binding_stale.py` | NOT-CONFIRMED (**fixed**) |
| M-9 / E-07 | `E/poc_zero_ceiling_halt_refused.py` | NOT-CONFIRMED (**fixed**): a zero-ceiling `halt` admits |
| E-04 | `E/poc_halt_zero_debit_flood.py` | NOT-CONFIRMED (**fixed**): the halt anti-flood cap refuses `halt-2` with `QUOTA_EXCEEDED` |

The remaining draft.24 E/A PoCs are carried by the X2 slice.

## Reproduction
```
PY=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python
CK=/home/agent/seallink-spec-d25-cold-1fd89b-p2
W=/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/P2-disputed-grants-sessions
$PY -P -s $W/poc_r85_unquoted_parent_pool.py $CK     # P2-01 (~10 s)
$PY -P -s $W/poc_r85_branch_pinning.py $CK           # P2-05 (~60 s)
$PY -P -s $W/poc_core_tag_session_seed.py $CK        # P2-02 (+ module sweep)
$PY -P -s $W/check_seed_wire_all.py $CK              # P2-02 seed sweep
$PY -P -s $W/poc_seed_open_request_id.py $CK         # P2-03 / P2-04
$PY -P -s $W/check_seed_chain_and_open_ids.py $CK    # P2-04 sweep
cd $CK && $PY -P -s -B $W/carryover_d24/E/poc_session_quota_multicap_bypass.py   # carry-over (run from checkout root)
```
