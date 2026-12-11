# Surface G (+ X-10, X-12): Phase-2 results, SealLink `v1.0.0-draft.27` @ `bff3788`

Sub-reviewer G's results, saved and condensed by the lead auditor (the harness blocks subagent report files).

**Method.**
- Each fixture is a deep copy of a published vector.
- It is extended only with on-chain events the stated parties could actually produce, then re-normalised with the repository's own `normalize_chain_fixture`.
- Runs go through `../_harness.py` (strict jsonschema) or a direct `verify_origin_and_status` call with the runner's arguments.
- Anchors: `SPEC-04:N` is a line of `spec/SPEC-04-origin-and-guardianship.md`; `V:N` is a line of `tools/seallink_verifier.py`.

| ID | Class | Severity | Script |
| --- | --- | --- | --- |
| G-01 | I | HIGH | `poc_G-01_prematurity_0x0c_custodian_capture.py` |
| G-02 | II | MEDIUM | `poc_G-02_same_height_phase_order_split.py` |
| G-03 | II | MEDIUM | `poc_G-03_post_emancipation_roster_kill_switch.py` |
| G-04, G-05, G-07, G-08, G-13, X-10, X-12 | III | n/a | `check_G_class3_probes.py` |
| G-06 | II | MEDIUM | `poc_G-06_path2_exemption_only_b1.py` |
| G-09 | I | MEDIUM | `poc_G-09_awaiting_activation_veto_gap.py` |
| G-10 | II | LOW | `poc_G-10_guardian_assent_target_binding.py` |
| G-11 | I | LOW | `poc_G-11_withheld_childhood_binding_disjointness.py` |
| G-12 | II | LOW | `poc_G-12_intercept_same_block_0x10.py` |
| G-14, G-17, G-18, G-19 | III | n/a | inspection |
| G-15 | I | MEDIUM | `poc_G-15_lifetime_automaton_budget_burn.py` (≈3 min) |
| G-16 | I (inspection-level) | LOW | `check_G_class3_probes.py` |
| G-NEW-1 | I (function-level) | LOW | reproduced inside `poc_G-03_…` |

## Class I / II

### G-01 — Class I — HIGH
A custodian-change `0x0c` that the court confirms **before** majority but that matures **after** the majority trigger is promoted as a Path-2 emancipation, and it emancipates the custodians' own fresh key.
- **Why it is permanent:**
  - State 4 is sticky.
  - The captors hold the adult's `0x10` veto, so a corrective court `0x0c` is cancelled.
- **Controls:**
  - Maturity one second before T → `GUARDIAN_TRANSFER_PENDING`.
  - Without the captors' `0x10`, the correction promotes the real adult.
- **Root cause:**
  - SPEC-04:193 constrains only the maturity timing, not `h_rec` and not the target owner.
  - Two published vectors pin the current behaviour as correct.
- **Code:** V:8325-8351, V:6742-6789, V:8102.
- **Fix:**
  - A `0x0c` counts as Path-2 only if `T_rec` itself is post-trigger. Otherwise treat it as childhood and forbid its pre-trigger keys.
  - Bind Path-2 to the key approved by `capacity/1` when one exists.
  - Re-pin the vectors.

### G-02 — Class II — MEDIUM
- **Spec gap:** SPEC-04:241/:258 apply some predicates "prior to automaton loop scheduling" (overlapping `0x13`, the 16-cap, a second `T_rec` while one is pending). Those predicates depend on Phase-2/3 outcomes within the same height.
- **Reference:** follows phase order, which is safe.
- **Divergence:** the literal pre-scheduling reading yields a different active binding, or `recovery_burned`, for the same chain.
- **Coverage:** no vector pins the combination.
- **Fix:** define the evaluation point inside the height (after Phase 3) and add same-height vectors.

### G-03 — Class II — MEDIUM
- **Spec gap:** SPEC-04:186/:161 literally require walking the `roster_seal` and slot spines for any action of an origin-certified actor, including emancipated adults. So a post-emancipation disposer+arbiter spend of `roster_seal` with an unpublished record yields `ORIGIN_STATUS_INCOMPLETE` forever.
- **Reference:** returns before the spines once State 4 is reached (V:9617-9618).
- **Fix:** never walk the roster or slot spines past `h_emancipated`.

### G-06 — Class II — MEDIUM
- **Spec gap:** SPEC-04:193 rule (3) and :213 exempt only a superseded `B_1` from the Path-2 anti-brick rule. A spec-literal verifier therefore lets hostile custodians of a later childhood binding `B_c` brick emancipation.
- **Reference:** exempts any superseded binding (V:7656/7672, V:8131, V:9143).
- **Fix:** exempt every superseded binding.

### G-09 — Class I — MEDIUM
- **Defect:** in the gap between `0x13` maturity and Step-3 activation (`awaiting_activation`), a recovery opened by a disposer+arbiter pair cannot be cancelled by the owner of the matured binding (SPEC-04:257/:254 versus :217/:276).
- **Consequence:** the pair can seize a voluntary rebind if the owner's activation is not in the maturity block.
- **Control:** activation inside the maturity block keeps the veto.
- **Fix:** let the owner of the matured binding cancel a recovery opened during `awaiting_activation`.

### G-10 — Class II — LOW
- **Spec gap:** the spec never binds an incoming guardian's `seallink-assent/1` to the specific `seallink-guardian/1` record (`target_id`, SPEC-04:120/:130).
- **Reference:** binds it (V:6488-6502).
- **Second gap:** the anchor map allows two possible keys (`runner-contract.schema.json:425-427`), which splits lookups between implementations.
- **Fix:** bind `target_id` normatively and use a single anchor key.

### G-11 — Class I — LOW
- **Defect:** the childhood-binding disjointness check reads keys from an optional off-chain JSON (SPEC-04:193(2) versus :211/:253).
- **Consequence:** the same chain yields `GUARDIAN_TRANSFER_PENDING` when the JSON is presented and `ADMIT_AUTONOMOUS` when it is withheld.
- **Fix:** make the input mandatory, or define the check purely on chain data.

### G-12 — Class II — LOW
- **Spec gap:** SPEC-04:262 makes an intercept-opened recovery eligible for a same-block `0x10`; :264 restricts Phase 4b to transitions "opened in Phase 4".
- **Reference:** follows :262.
- **Divergence:** the literal :264 reading loses the cancel.
- **Fix:** amend :264 and add a vector.

### G-15 — Class I — MEDIUM
- **Defect:** `MAX_AUTOMATON_STEPS = 1024` is a lifetime budget (SPEC-04:258). A temporary key holder can exhaust it through repeated proposal and cancel cycles (33 cycles). After that, every evaluation returns `ORIGIN_STATUS_INCOMPLETE`, and a rescue `0x0c` cannot recover it.
- **Conflict:** this contradicts SPEC-04:242 ("can NEVER exhaust").
- **Fix:** a per-binding or per-window budget.

### G-16 — Class I (inspection-level) — LOW
- **Defect:** the HASH160 pre-trigger disjointness check hashes only the compressed key encodings (V:6661-6674, as specified).
- **Mitigation:** a fresh key bypasses the check anyway.

### G-NEW-1 — Class I (function-level) — LOW
- **Defect:** contract neutrality checks call `verify_origin_and_status(..., collect_historical_guardians=True)` (V:17737), which bypasses the State-4 early return.
- **Consequence:** a post-emancipation `roster_seal` kill still refuses the adult's later arbiter or moderated contracts.
- **Fix:** stop collecting guardians at `h_emancipated`.

## Class III (defended)

- **G-04:** adults keep their `0x10` veto in every tested lockout variant (V:8102; vector `d10-h6`).
- **G-05:** a confirmed halt converges between warm and cold verifiers (spend-first walk, V:10093-10110). Only an evicted halt diverges, which is documented SL-ARCH-003 behaviour.
- **G-07:** bogus `b2_reg` vouts are inert (V:8514-8553, V:9028-9053).
- **G-08:** the veto held by name-key holders is intentional (SPEC-04:276).
- **G-13:** a `0x13` during a pending `0x0c` is never scheduled.
- **G-14:** `retain_vacant` → `vacant`; `0x12` is accepted only from `initial_vacant` (vector-pinned).
- **G-17:** undefined status transitions fail closed.
- **G-18:** an exact `NamePin` match is deterministic.
- **G-19:** manipulating MTP requires majority hashrate.
- **X-10:** stale revisions → `GUARDIAN_QUORUM_UNMET`, and digests are slot-bound (V:10452-10458, V:10692).
- **X-12:** the owner-key veto is documented (SPEC-04 §7). Separately, a transient compromise can burn the 16-proposal `0x13` cap, which feeds into G-15.
