# contracts slice — cold pre-rc1 review of SealLink v1.0.0-draft.20 (`e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

The six PoCs and their shared helper `_c20.py` are in this directory. Run them with `python3 -B <poc> [--repo PATH]`. Mutants are built in a private copy of `tools/` (`C20_TMPDIR` chooses where) and run against the tag's own vectors. No tracked file was modified. The predecessor left only scripts, so everything relied on here was re-run. The cold candidate list (written before any regression seed was opened) is in scratch: `/tmp/claude-1001/s/391411962084/scratchpad/d20/contracts/me/COLD-CANDIDATES.md`.

## 1. Verdict

**0 BLOCKER, 1 HIGH, 3 MEDIUM, 2 LOW.**

- Draft.19 B-4 (assent back-dating) is really fixed in prose, schema and reference, and the fix holds against the obvious workarounds: a late assent anchor, a fresh `0x07`, and live mode.
- Nothing in the slice is physically infeasible or allows authority forgery.
- One item should be settled before `rc1` (CONTRACTS-03). Draft.20 added a framework-assent rule to `SPEC-05:46` that the reference does not implement. Honest framework flows are refused by the reference after 72 h but admitted by a prose-following verifier, and no vector tells them apart. Fixing it after the freeze changes verdicts for one of the two kinds of verifier.
- The other findings are gaps in what the vectors and prose pin down, fixable after the freeze without touching the wire format.

## 2. Findings

| ID | Sev | Title | Key citations | PoC |
|---|---|---|---|---|
| CONTRACTS-01 | MEDIUM | D20-DEC-6's two new MUSTs (`h_assent <= h_anchor`; anchoring of named autonomous parties) are pinned by no vector | `SPEC-05:59`; `seallink_verifier.py:8222`, `:8339` | `poc_dec6_anchor_bound_unpinned.py` |
| CONTRACTS-02 | MEDIUM | Assent first-refusal order and the `verify_contract_assents` propagation set exist only in the reference; 4 vectors depend on them | `CONFORMANCE.md:40`; `SPEC-05:43`; `:8272`, `:8339`, `:8407-8416` | `poc_assent_precedence_reference_only.py` |
| CONTRACTS-03 | HIGH | Which anchor sets assent freshness for frameworks and grant-anchored contracts: prose and reference disagree, and the prose is incomplete for depth-2 | `SPEC-05:46`, `:59`; `:14449-14477`, `:14531-14541`; `ADR-025:28` | `poc_framework_assent_tref_prose_vs_ref.py` |
| CONTRACTS-04 | MEDIUM | `verify_credential` uses Risk Class 2 (5400 s); the prose requires Class 1 (3600 s); the reference is also inconsistent for `log_tracked` | `SPEC-02:178-179`; `RUNNERS.md:52`; `:8461` | `poc_credential_risk_class.py` |
| CONTRACTS-05 | LOW | Editorial drift around D20-DEC-6/7/9 and the `§4.2` code list | below | — |
| CONTRACTS-06 | LOW | `SPEC-05:59` overstates D20-DEC-6: a counterparty who commits a hidden assent hash in time keeps the choice to reveal it later | `SPEC-05:59` | `poc_b4_regression_assent_backdating.py` (line R) |

## 3. Details

**CONTRACTS-01 (MEDIUM)**
- **Rule.** `SPEC-05:59`: "For ANY anchored contract … **EVERY party's** `seallink-assent/1` … MUST be … bound … at **`h_assent <= h_anchor`** (`CONTRACT_ASSENT_INVALID` if absent or `h_assent > h_anchor`)". The reference implements this at `:8222` and `:8339`.
- **Gap.** No vector has `h_assent > h_anchor`. Only `d20-dec3-contract-unanchored-autonomous-assent-refuse` (`security-conformance.json:1844007`) checks anchoring for autonomous parties at all, and its party is key-only. The case D20-DEC-6 was written for — a named party with a retired or `0x0b`-broken key — has no vector.
- **Consequence.** A Go or Rust implementation can drop either rule and still match the NDJSON byte for byte.
- PoC tail:
  ```
  late_h_assent_gt_h_anchor -> ('REFUSE','CONTRACT_ASSENT_INVALID'); named_party_assent_unanchored -> ('REFUSE','CONTRACT_ASSENT_INVALID')
  M1 (no bound): late anchor -> ('ADMIT', None); speclint vectors-only: PASS
  M2 (named autonomous exempt) -> ('ADMIT', None); speclint vectors-only: PASS
  CONFIRMED: ...neither MUST is pinned by any vector
  ```
- **Fix.** Add three negative vectors: a late anchor; a named party with no assent anchor; a named party with a retired key and a fresh anchor.

**CONTRACTS-02 (MEDIUM)**
- **Gap.** `CONFORMANCE.md:40` makes the first refusal code a MUST but names only `SPEC-01 §7`, `SPEC-05 §4.2` and `SPEC-06 §4` as order sources; `SPEC-05 §2.2` gives no assent order beyond "wire before coverage" (`:43`).
- **Reference placement of the D20-DEC-6 anchor check:**
  - autonomous party: after the name, rebound-pin, `link.grant` and `0x0b` checks, before the signature (`:8290-8342`);
  - ward party: before guardian approvals (`:8272` → `:8275`).
- **Pinning vectors** (four):
  - `d8-mk-assent-autonomous-retroactive-0x0b-refuse` (`:465268`) and `d11-bnd-assent-unresolved-0x13-at-exact-anchor-height-incomplete` (`:780378`): older anchored-mode vectors that now lack the mandatory assent anchor and still expect non-anchor codes;
  - `d19-mc4-assent-ward-0x01-bad-witness-refuse` (`:1615641`) and `d19-mc4-assent-ward-0x02-batch-bad-witness-refuse` (`:1616591`).
- **Propagation set.** `SPEC-05:43` lists the codes `verify_contract_assents` passes through verbatim; the reference (`:8407-8416`) also passes `GUARDIAN_QUORUM_UNMET`, `GUARDIAN_INACTIVE` and `WARD_AUTONOMOUS_FORBIDDEN`, and no vector separates the two.
- PoC tail:
  ```
  E1 (anchor check first) flips both d8 and d11 vectors to CONTRACT_ASSENT_INVALID
  E2 (ward anchor check last) flips both d19 vectors to GUARDIAN_QUORUM_UNMET
  reference -> GUARDIAN_QUORUM_UNMET; prose-literal E5 -> CONTRACT_ASSENT_INVALID; E5 vs all 9 suites: PASS
  CONFIRMED
  ```
- **Fix.** Add a numbered assent check order to `§2.2` and cite it in `CONFORMANCE.md:40`; align the `:43` list with the reference; add one vector.

**CONTRACTS-03 (HIGH)**
- **(a) Frameworks.** `SPEC-05:46` (new in draft.20) says "`framework_anchor_txid` when `0x07`-anchored, else the bound child contract's `contract_anchor_txid`". The reference has no such fallback: without a framework `0x07`, `fw_anchor_height = None` and framework assents are checked in live mode against `decision_now` (`:14449-14477`).
- **(b) Grant-anchored contracts.** In a depth-2 chain, root and child are both contract-bound (`:15028`), so which grant anchors the contract is unspecified.
  - The reference picks the child first (`ppath[-1]…or ppath[0]`, `:14533`), so a child grant issued more than 72 h after the assents is refused where a root-first verifier would admit it.
  - The reference also accepts a `0x02` batch here (`:14537`), while `:46` says "`0x01` grant anchor".
- **(c) Scope.** `ADR-025:5,:28`, `CHANGELOG.md:15` [lead correction: the reviewer wrote :17, which is D20-DEC-8] and the registry descriptions of `0x01`/`0x02`/`0x07` limit D20-DEC-6 to `0x07`-anchored contracts; `SPEC-05:59` and the reference also apply it to grant-anchored contracts.
- **Unpinned.** Mutants E11 (follows the `:46` prose), E10 (root grant first) and E12 (`0x01` only) each give 0 mismatches over 2463 cases; there are no depth-2 contract-bound vectors.
- PoC tail:
  ```
  X framework not 0x07-anchored, child 0x07 when all assents fresh, +55.5 h:
    reference -> ('REFUSE','CONTRACT_ASSENT_INVALID'); SPEC-05:46 evaluation -> ('ADMIT', None)
  C control (framework 0x07-anchored) -> ('ADMIT', None)
  CONFIRMED
  ```
- **Fix before rc1.**
  - Implement the `:46` fallback, with D20-DEC-6 anchors required at or below the child's anchor — or delete the sentence and state that an unanchored framework lapses 72 h after its assents.
  - Specify which grant of a depth-2 chain anchors the contract, and whether `0x02` counts.
  - Align the ADR, CHANGELOG and registry with `:59`.
  - Add three vectors.

**CONTRACTS-04 (MEDIUM)**
- **Contradiction.** `SPEC-02:178` puts "all entrypoints not explicitly listed as Class 2" in Class 1 (3600 s), and `RUNNERS.md:52` repeats it; `verify_credential` calls `check_chain_observation(chain, risk_class=2)` (`:8461`).
- **Unpinned.** A Class-1 mutant passes the whole security suite (E3: 0 mismatches).
- PoC tail:
  ```
  eternal 12/12 ADMIT at tip_age 4000 s (Class-1 check refuses 12/12)
  log_tracked 0/3 ADMIT (inner walk uses Class 1)
  CONFIRMED
  ```
- **Fix.** Use `risk_class=1` (or list credentials as Class 2 in `SPEC-02:179`) and add a `CHAIN_TIP_STALE` credential vector.

**CONTRACTS-05 (LOW)**
1. `ADR-024:5` credits the 16,384 B `seallink-end/1` cap to DEC-7; `CHANGELOG.md:18` says DEC-9. `ADR-024:29` calls the `0x05` withdrawal document "`seallink-end/1`"; it is a `seallink-credential-withdrawal/1`.
2. `SPEC-05:46` cites `D20-FIX-23`; `CHANGELOG.md:28` and `SPEC-06:180` use that ID for unrelated fixes.
3. Vector ID `d20-dec3-…` tests D20-DEC-6, not DEC-3.
4. `§4.2` (`:116-123`), made the normative credential order by `CONFORMANCE.md:40`, omits:
   - the chain-observation step;
   - Profile W `CHAIN_TX_CONSTRUCTION` (`d19-mc4-cred-0x09-anchor-bad-witness-refuse`, `d19-mc4-cred-revocable-0x0a-spend-bad-witness-refuse`);
   - `CHAIN_FRAME_INVALID` for a missing `log_ctx` or `expected_log_id` mismatch (`d15-cred-log-tracked-missing-ctx-refuse`, `d16-h03-expected-log-id-mismatch-credential-refuse`);
   - `WARD_AUTONOMOUS_FORBIDDEN` (`d20-ward-forbid-01-issuer-role-credential-refuse`).

   These codes can be derived from other sections, and their order is unpinned (E14/E15: 0 mismatches).

**CONTRACTS-06 (LOW)**
- A counterparty can `0x01`-commit the hash of its own assent inside the offer window and reveal it 30 days later; the reference admits it (PoC line R: `ADMIT`).
- This is not back-dating; it is inherent to hash-commitment anchoring.
- **Fix.** Reword `:59` and add operator guidance: obtain the counterparty's assent before your own is anchored, or keep a unilateral seal branch to exit.

## 4. Verified clean

- **Back-dating refused.** All 12 B-4 variants are refused in anchored and live modes, with late anchors and with a fresh `0x07`. Honest contracts survive key rotation and `h_c > h_anchor`; `h_c == h_anchor` refuses `CRED_ISSUER_CLOSED` (`poc_b4_regression_assent_backdating.py`; predecessor `exp2` re-run).
- **The `<=` boundary is pinned.** A strict-`<` mutant flips 15 vectors (predecessor log E7).
- **No third-party griefing found.**
  - Anchors are unauthenticated, but the presenter chooses `contract_anchor_txid` and `assent_anchors` (`:8175-8193`, `:8388-8401`), and there is no "earliest contract anchor" rule; early or conflicting anchors published by others are simply not presented.
  - Reusing an honest anchor fails the `content_addr` match.
  - An assent anchor in the same block as the contract anchor is admitted.
- **`assent_output` is gone everywhere.** Removed from the schema; a contract carrying it gets `WIRE_MEMBER` (`:1147174`); the string occurs 0 times in the verifier.
- **The unmodified reference reproduces all 2463 security cases** (0 mismatches), including 38 termination and 56 credential cases.
- **Termination is consistent.** Prose `§2.3`, schema `TerminationStatement`, the registry signer roles and `verify_termination` (`:12875-12969`) agree. The 16,384 B `seallink-end/1` cap fits a 32-of-32 envelope (11,803 B).
- **D20-DEC-7 leaves credential `0x0b` semantics unchanged.** Its isolation code is only in the status, roster and slot walks (`:5760`, `:5799`, `:7441`, `:7533`, `:7823`).

## 5. Draft.19 regression status

| Seed | Status | Evidence |
|---|---|---|
| **B-4** | **FIXED** for attacks 1–2 and uncommitted late acceptance; attack 3 reduced to a hidden pre-commitment (CONTRACTS-06) | Prose `:59` covers all parties; `assent_output` removed from the schema; reference `:8339`; one new key-only vector. `poc_b4_regression_assent_backdating.py` → `NOT REPRODUCED … (B-4 FIXED)`, exit 1. |
| **H-11** | **FIXED** (D20-DEC-7) | The seed returns `ADMIT_AUTONOMOUS` for every `h_c <= h_cap` variant; vector `d20-dec7-spent-status-seal-end-survives-0x0b-cred-refuse`. |
| **M-28** (framework) | **FIX INTRODUCES NEW DEFECT** | Prose now has a fallback the reference does not implement (CONTRACTS-03); the draft.19 PoC prints NOT REPRODUCED only because its fixture lacks D20-DEC-6 anchors. |
| **M-32** (assent wording) | **FIXED** | `:46` reworded. |
| `poc_end_record_cap…` | **FIXED** (D20-DEC-9) | 32-of-32 envelope = 11,803 B against a 16,384 B cap. |

## 6. Dropped hypotheses

- **Front-running `0x07`** to brick a contract: the presenter picks the anchor.
- **`0x01` used both for grant issuance and for assents**: the two commit to different, non-colliding hashes, and the grant path verifies the issuance digest (`:15940`).
- **"Late acceptance plus a fresh `0x07`" admitted**: caused by the fixture normaliser giving blocks 4,805 heights apart the same MTP; with physical block times it is refused.
- **`both_together` termination signed by one party**: the statement is evidentiary only (`:72-73`).
- **Draft.19 session risk-class result applying here**: session-open is Class 2 in draft.20.

## 7. Not covered

- **Notary acts (`§5`).** The reference checks the persisted closure (`:8693`) before the step-2 anchor, against "MUST execute in order" at `SPEC-05:139-143`; vectors don't pin it (E13: 0 mismatches). No PoC.
- **Verdicts (`§3`).** The reference's `CHAIN_MISMATCH` comes before chain observation while `:85` lists observation first. Hypothesis only; the E17 re-run was still running (`/tmp/claude-1001/s/391411962084/scratchpad/d20/contracts/me/batch3.log`).
- **Root-level `window_only` + `issuance_txid` ban.** Implemented (`:14695`), but the only vector found is the child-schema one; not mutation-tested.
- **Also not covered:**
  - a behavioural PoC for depth-2 contract-bound grants (CONTRACTS-03(b) rests on code reading and mutation only);
  - live regtest;
  - `log_tracked` credentials interacting with `§6`.
