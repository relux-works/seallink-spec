# `docs` slice — cold pre-rc1 review of `v1.0.0-draft.20` (`e28f381`)

*(Saved by the lead from the slice reviewer's final message; the reviewer's harness could not write report files. The lead's independent verification is recorded in the top-level REPORT.md.)*

The reviewer took over from the cut-off predecessor, which left scripts but no notes or PoCs; the scripts were re-run and extended. The cold candidate list was written before any regression seed was opened (`COLD-CANDIDATES.md`). PoCs, their outputs and the helper scripts are in this directory.

## 1. Verdict

**0 BLOCKER, 0 HIGH, 2 MEDIUM, 3 LOW.** None of these touches the wire format, consensus or expected vector outcomes; every defect is a sentence fix, so nothing here blocks freezing `rc1` in the brief's sense.

Two of them should still be fixed before the `rc1` tag, because `rc1` freezes the record:
- **DOCS-01:** five ADR *Decision* sentences prescribe admit/refuse behaviour or refusal codes that contradict the spec, the published vectors and the reference. One of them (ADR-021, `0x0c` `awaiting_activation`) was introduced by the draft.20 rewrite for D20-DEC-8.
- **DOCS-02:** the documents don't say consistently what `rc1` freezes, what `v1.0.0` additionally needs, and which open items are post-1.0.

No document claims the Go + Rust gate is already met. All published counts reconcile, except the CHANGELOG/README claim that 100% of draft.19 findings are closed.

## 2. Findings

| ID | Sev | Title | Key citations | PoC |
|---|---|---|---|---|
| DOCS-01 | MEDIUM | Five ADR Decision sentences contradict prose, vectors and reference | ADR-023:32, ADR-021:36, ADR-015:30, ADR-009:32, ADR-007:31 | `poc_adr_contradicts_normative.py` |
| DOCS-02 | MEDIUM | rc1 / v1.0.0 / post-1.0 boundaries inconsistent or undefined | SPEC-00:120-121, CONFORMANCE:64-65, OPEN-QUESTIONS:4,10-25, ADR-036:19, ADR-007:3, ADR-027:3, decisions/README:83, release.yml:100-104 | `poc_maturity_boundaries.py` |
| DOCS-03 | LOW | ADR record: wrong field names, entrypoint and evidence attribution; colliding `D20-*` IDs; wrong index title | ADR-031:5/29, ADR-033:29, ADR-011:37, ADR-005:34, ADR-024/025/026:5, decisions/README:52 | `check_low_doc_drift.py` |
| DOCS-04 | LOW | Overstated closure and assurance claims | CHANGELOG:7, README:5, ADR-038:31/43, release.yml:294/296 | `check_low_doc_drift.py` |
| DOCS-05 | LOW | Editorial errors | CHANGELOG:28, CHANGELOG:13, profiles/README:7-9 | `check_low_doc_drift.py` |

## 3. Details

### DOCS-01 (MEDIUM)

| | ADR says | Normative text, vectors, reference |
|---|---|---|
| A | ADR-023:32: accept `0x0b` only when `registration_height <= h_c <= confirmed_height` "(ignoring out-of-range frames)" | SPEC-02:260: any violation refuses `CHAIN_FRAME_INVALID`. PROFILE-artifact-v1:71: `TICKET_PROOF_INVALID`. Five vectors REFUSE (`d10-l8-…`, `d10-l1-slnk-sighash-all-0x0b-bad-hc-frame-invalid`, `d19-mc2-…`, `d12-mut-tier2-0x0b-hc-gt-uh-refuse`, `d18-dec5-…`). Predates draft.20 and survived D20-FIX-25 ("all 38 ADRs synced"). |
| B | ADR-021:36 (new in draft.20): a valid matured `0x0c` promotes "with `awaiting_activation = True`" | SPEC-04:211/229/259 say `awaiting_activation = false`; `true` applies only on the `0x13` path (SPEC-04:249/256). SPEC-04:256 says that while it is true, live admission refuses `ORIGIN_BINDING_INVALID`. The reference sets `False` (`tools/seallink_verifier.py:6414`), and vector `d20-dec8-…-allows-later-0x0c-admit` admits live. |
| C | ADR-015:30: unknown predicate operators refuse `WIRE_CONSTRAINT` | SPEC-01:214 Step 8 maps any schema error to `WIRE_MEMBER` (`ConstraintPredicate` is a closed `oneOf`). Vector `branch-wire-delegate-template-bad-pred` expects `WIRE_MEMBER`. |
| D | ADR-009:32: "duplicate or Unicode-folded keys (`WIRE_DUPLICATE`)" | SPEC-01:19/21: no Unicode normalization; names compared by exact code point. The reference accepts NFC and NFD keys side by side. No vector covers this. |
| E | ADR-007:31: "closed 7-scheme allowlist" | SPEC-01:238: unknown non-forbidden schemes pass wire validation but are never auto-fetched. Vector `d14-h06-locator-uri-unknown-future-scheme-admit` ADMITs `ar://…`. |

**Why it matters at the freeze:** the ADRs are explicitly non-normative, but they are what Go/Rust teams read for the rationale. A and B are admit-vs-refuse divergences on name resolution and origin custody, and D has no vector to catch an implementer who follows the ADR. ADRs become "immutable historical records" after release (decisions/README:114).

PoC tail:
```
reference 0x0c promotion branch assigns awaiting_activation = False (tools/seallink_verifier.py:6414)
reference verify_wire_bytes(...where.folder={'regex':...}) -> (False, 'WIRE_MEMBER')
reference jcs_validate(b'{"cafe\xcc\x81":2,"caf\xc3\xa9":1}') -> VALID
reference validate_locator_uri('ar://...') -> True; d14-h06-...-admit: ('ADMIT', None)
per-item: {'A': True, 'B': True, 'C': True, 'D': True, 'E': True}
CONFIRMED: ADR-023, ADR-021, ADR-015, ADR-009 and ADR-007 each state admit/refuse behaviour ... that SPEC-01/02/04, PROFILE-artifact-v1, the published vectors and the reference contradict
```

**Fix:** rewrite the five sentences to match the spec:
- A: out-of-range frames on an owner-authored update refuse forward-only (`CHAIN_FRAME_INVALID`; Tier-2 `TICKET_PROOF_INVALID`).
- B: `awaiting_activation = false` after a `0x0c` promotion.
- C: unknown operator → `WIRE_MEMBER`; known operator not allowed for the action → `WIRE_CONSTRAINT`.
- D: delete "Unicode-folded".
- E: "closed for auto-fetch".

### DOCS-02 (MEDIUM)

1. **`chain-tested` is defined twice.** SPEC-00:120 says "end-to-end verified on Namecoin regtest and/or mainnet", which the 9 regtest traces already satisfy (yet every header says `vectors`). CONFORMANCE:65 requires mainnet qualification across both implementations, after `dual-impl`.
2. **"Locked" constants may still move.** OPEN-QUESTIONS:25 says "Decided Numeric Constants (Promoted & Locked for v1.0)". ADR-036:19 says "allowing empirical mainnet calibration before `chain-tested` maturity", which under (1) comes after rc1.
3. **No v1.0.0 gate and no rc1→v1.0.0 change policy.** The bare tag `v1.0.0` appears in none of the 54 spec, ADR and slice documents. SPEC-00:121 says "Once v1.0 freezes" without saying which tag. It is ambiguous whether Go/Rust must run the live traces themselves: CONFORMANCE:64 says "alongside", OPEN-QUESTIONS:21 names the Python harness, and release.yml only hashes the Python `observed-traces.json`.
4. **Open items are not classified by release boundary, and the record disagrees.** OPEN-QUESTIONS §1 has no rc1 / 1.0 / post-1.0 column. OQ-004 is `open` at OPEN-QUESTIONS:15 but "Deferred to v2 / SLIP" at ADR-007:3; OQ-002 is "Open" in decisions/README:83 but "Deferred to v2" at ADR-027:3. What an implementer must fail closed on is covered by the Fallback column.
5. **The rc1 tree pin freezes the wrong set.** `normative_tree_sha256` (release.yml:100-104) hashes 68 files, including 14 non-normative files under `profiles/drafts/`. It does not hash `CONFORMANCE.md` or `OPEN-QUESTIONS.md`. The manifest format exists only in release.yml; RUNNERS.md:300 documents just two of its fields. (CI is the lead's area; flagged because it decides what rc1 freezes.)

**Why it matters:** SPEC-00 is inside the pinned tree, so after rc1 these definitions cannot change without a new rc.

PoC tail:
```
occurrences of the bare release tag `v1.0.0` (final) in 54 docs: NONE
pinned files: 68; of which profiles/drafts/ (non-normative): 14; CONFORMANCE.md pinned: False; OPEN-QUESTIONS.md pinned: False
per-item: {1: True, 2: True, 3: True, 4: True, 5: True}
CONFIRMED: the frozen maturity documents define `chain-tested` two ways, ...
```

**Fix:**
- Add one paragraph to CONFORMANCE §4, mirrored in SPEC-00 §5.1, stating what rc1 requires (including whether Go/Rust run the traces), what may change between rc1 and 1.0.0, and whether `chain-tested` / OQ-006 gates 1.0.0.
- Keep a single `chain-tested` definition.
- Add a "Blocks" column to OPEN-QUESTIONS §1 and align the ADR-007, ADR-027 and index badges with it.
- Drop the calibration clause in ADR-036.
- Pin `CONFORMANCE.md` and `OPEN-QUESTIONS.md` in the tree hash and exclude `profiles/drafts/`; document the manifest schema.

### DOCS-03 (LOW) — ADR record names and IDs

- ADR-031:5/29 writes `ClosureSubject(role="log_seal")`; the schema uses `subject_kind:"log_seal"`, and the `role` enum excludes `log_seal`.
- ADR-031:29 gives the statement-head fields as `subject_scope_key`/`statement_content_addr`; the schema (and ADR-022:5) use `scope_key`/`statement_id`.
- ADR-033:29 uses `hops`; SPEC-07:75, CONFORMANCE:32 and the runner contract use `route_hops`.
- ADR-011:37 lists a non-existent entrypoint `verify_auth_entry` and omits `verify_owner_command`.
- ADR-005:34 credits `conformance/p2a-regtest/` with the 240 / <240-sat controls; its `observed-result.json` has `p2a_value_sat=100000` (a positive control, per README:65).
- **Colliding decision IDs:**
  - ADR-026:5 labels the seq==4096 terminal rule `D20-FIX-12`; CHANGELOG:12 says it is D20-DEC-3.
  - ADR-025:5 labels the `window_only` ban `D20-FIX-22`; it is D20-DEC-6 per CHANGELOG:15 and SPEC-06:160, while FIX-22 is the own-host control plane per SPEC-03:193.
  - ADR-024:5 and ADR-026:5 attribute the 16,384 B ceilings to D20-DEC-7; CHANGELOG:18 and ADR-010:5 say D20-DEC-9.
  - FIX-12 means different things in ADR-011 and ADR-022; FIX-29 means different things in GUIDE-01:56 and ADR-033.
  - No per-ID list for D20-FIX-01..40 exists; CHANGELOG:28 gives ranges only.
- decisions/README:52 says "16–128 KB ceilings"; the registry range is 1,024 B to 4,194,304 B.

### DOCS-04 (LOW) — overstated claims

- CHANGELOG:7 and README:5 claim 100% of confirmed draft.19 findings are closed; several still reproduce on this tag (§5).
- ADR-038:31 says the portable vectors give clean-room implementations "the same killing coverage as the Python reference"; the CHANGELOG's own figures are 82.7% (verifier) and 42.2% (ref) vectors-only, against 100% for the full audit.
- ADR-038:43 says floors "ratchet strictly upward". `floor.json` `vectors_only.verifier.all` went from 99.0 to 82.5, and every per-mode floor dropped, with no CHANGELOG statement that the floors were lowered.
- release.yml:294/296 advertise the 12 draft profiles and `payment-schemes.json` as part of the compiled editions; `tools/build_bundle.py` includes neither.

### DOCS-05 (LOW) — editorial

- CHANGELOG:28 says ADR-021 was renamed "80-byte → 82-byte"; the actual file name carries no byte count.
- CHANGELOG:13 has a garbled CSV expression `0 < (nSequence & 0xFFFF) >= delay_blocks`.
- profiles/README:7-9 show Status `decided`; the profile headers say `draft`.

`check_low_doc_drift.py` tail: `CONFIRMED: all 14 LOW documentation-drift items reproduce on this tree`.

## 4. Verified clean (how checked)

- **Identifiers and references** (`scripts/adr_mech.py`, `secrefs.py`, `links.py`):
  - 0 unknown rule IDs and 0 unregistered refusal codes across 38 ADRs and the slice docs.
  - All 77 distinct `SPEC/PROFILE/CONFORMANCE/RUNNERS §n` references resolve.
  - 0 broken links or anchors.
- **ADR index** (`adrindex.py`): 38 rows match 38 files, numbering is contiguous, statuses match, and there are no supersession links yet.
- **Wire sizes and object-type limits:**
  - Frame sizes (0x0b 50 B, 0x0c 78 B, 0x13 82 B; 19 active action bytes; reserved ranges) match `opreturn-actions.json` and SPEC-02:260-263.
  - `max_bytes` claims (ADR-010:27, README:67, SPEC-01:211) match `object-types.json`.
- **About 60 concrete ADR claims match the spec:**
  - ADR-008 commitment formula = SPEC-01:141.
  - ADR-016 mask/slot PRF and depths 16/16/20/34 = SPEC-03:75-93.
  - ADR-005 Profile-W action list = SPEC-02:195.
  - ADR-006 forward-only / `0x06` codes = SPEC-02:261-263.
  - ADR-025 symmetric assent anchoring = SPEC-05 §2.2(3).
  - ADR-026 `TrustedEpochAnchor` closed fields = `log.schema.json`; unchanged-leaf rule = SPEC-05:211.
  - ADR-020 `zero_authority` and dual time guard = SPEC-04:130/173-180.
  - ADR-021 35,000-block bound = SPEC-04:206/236.
  - ADR-036 key specs = `common.schema.json`.
  - ADR-007 scheme and CIDR lists = the locator registry.
- **Numbers, recomputed:**
  - 2463 cases split 1914 / 193 / 100 / 88 / 84 / 84; refusal matrix split 85 / 2 / 1 / 1 / 1.
  - `floor.json` matches every published floor.
  - Mutation sums 3596 + 1223 + 167 = 4986; vectors-only 2973 (82.7%) and 516 (42.2%), with correct per-mode percentages.
  - "+296" and "+897 sites" reconcile with draft.19.
  - `observed-traces.json`: tip 1320, 1353.94 s, 19 action bytes, 21 artifact pins; README, CHANGELOG, ADR-037 and release.yml agree.
- **Rule inventory** (`ruleinv.py`): 123/123 rule IDs match the spec, and the 5 `open` rows are exactly the OQ-001/002/003/004/006 rules.
- **Maturity labels:** every header says `vectors` (SPEC-00 says `prose`); nothing claims `dual-impl`; `independent-verification.json` is absent. Every section, schema, registry and suite named in the CONFORMANCE §1 role table exists.
- **GUIDE-01** draft.20 changes are consistent with SPEC-05:104, SPEC-05 §6, SPEC-02 §5.1 and the schemas.
- **CHANGELOG D20-DEC-2 holds.** Draft.19's `logs/poc_tea_presenter_supplied.py` now gets `WIRE_MEMBER`, so the "CONFIRMED" in `D19-REGRESSION-ON-D20.md` is a false positive (`seed-reruns/logs_poc_tea_presenter_supplied.out`).

## 5. Draft.19 regression status

| Seed (ID) | Status | Evidence |
|---|---|---|
| poc_rule_state_and_inventory_drift (M-34) | FIXED | rerun not reproduced; OQ-010..015 decided everywhere |
| poc_stale_adr_decisions (M-35) | PARTIALLY FIXED | items 1–7 fixed; 8 (ADR-005 p2a → DOCS-03) and 9 (ADR-007 "closed" → DOCS-01 E) still open |
| regression-d18/poc_adr_wire_contradictions (M-35) | STILL OPEN | seed needs cwd = repo (import error with `--repo`); re-checked by DOCS-01 C/D |
| poc_conformance_role_table_vs_vectors (M-36) | FIXED | CONFORMANCE:16 now SPEC-03 §1–6 plus profile rules; `module` tag (:26) |
| poc_trace06_0x13_layout_docs_stale (L-2) | FIXED | 82-byte layout everywhere; ADR-021 renamed |
| poc_editorial_drift_bundle (L-10) | PARTIALLY FIXED | c (→ DOCS-05), f (rule-inventory:36), h (opreturn-actions.json:11) still open |
| custody/poc_low_custody_doc_drift (L-11), ported | PARTIALLY FIXED | L1/L2/L5 fixed; L3 residual is the undocumented, schema-unreachable `pending_recovery_binding` (verifier:5913); L4 has 4 `origin_status` vector IDs that contradict their expected verdicts |
| poc_recovery_target_defect_burn_vs_promote (B-9), ported | FIXED | `aborted_rec_invalid` agreed across SPEC-04:62/210, ADR-021, vectors and reference |
| poc_guide01_log_handover (M-5), poc_log_seq_cap (M-4), poc_name_history_bound (H-9) | FIXED | rerun not reproduced; SPEC-05:154 documents the intentional schema bound |
| floor_kill_pct, rc1_gate_release_yml, validation_order | not assessed | lead / other slices |

## 6. Dropped hypotheses

- GUIDE-01 `PLACE_CONFLICT`/`PLACE_HELD`: these are local signer states, not refusal codes.
- ADR-013 "WIRE_NUMBER in Step 2": the numeric-token partition does happen at SPEC-01:202; wording, not a contradiction.
- ADR-030 quota codes and step order: match SPEC-06.
- ADR-005 Profile-W list: identical to SPEC-02:195.
- ADR-019's list omits `0x12`: incomplete, not contradictory.
- ADR-028 "Optional Module": its subject is the Gatekeeper, which is in the optional module.
- Historical clean-room counts in ADR-009/013/037: scoped to earlier drafts and unverifiable from the tree; none claims the draft.20 gate is met.
- Rule inventory marks mixed rules `open`: consistent with OPEN-QUESTIONS.
- README:77 omits `hash160` from an example list: trivial.

## 7. Not covered

- Tool-internal names inside ADRs were only spot-checked.
- Historical numbers (278,784 combinations, 423 retargets, etc.) are not verifiable from the tree.
- The rule inventory's coverage column was not checked.
- SPEC-00 outside §5.
- CI behaviour (lead's area) beyond the release-notes text and the tree-hash file set.

## Files

- PoCs and checks, each with its `.out`: `poc_adr_contradicts_normative.py`, `poc_maturity_boundaries.py`, `check_low_doc_drift.py`, `port_poc_low_custody_doc_drift.py`, `port_poc_recovery_target_defect_burn_vs_promote.py`
- `seed-reruns/`, `scripts/` and `COLD-CANDIDATES.md`
