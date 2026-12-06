<!-- Saved by the lead from the slice auditor's final message. -->

# Slice G (`G-adr-guide-links`): SealLink `v1.0.0-draft.22` (`20750ef`): ADRs, GUIDE-01, links and repo-level claims

**Bottom line:** D22-FIX-12's claim that every contradicting ADR *Decision* line was synchronized does not hold.
- 7 Decision-section sentences in 6 ADRs contradict the current corpus. 3 of them were introduced by the D22-FIX-12 rewrites themselves.
- Of the 26 draft.21 items (C-01…C-26), 23 are cleanly fixed.
- No local link is missing, untracked or escapes the repo. One fragment is dead: `GUIDE-01:40` → `#L35`.

Overall: 1 MEDIUM, 5 LOW. The same report is saved in `FINDINGS.txt`. The `.md` write was blocked; the `.txt` write worked.

## 1. Scope & method

**Target and rules**
- Repo `/home/agent/seallink-spec-d22-cold-850ae70a` at `20750efe…`, tag `v1.0.0-draft.22`.
- This slice is not clean-room. I read `tools/` only to check claims about tooling.
- Every finding is anchored in the 41-file normative corpus or in a published claim (CHANGELOG, README, CONFORMANCE).

**Links (`check_links.py`)**
- Covers every `git ls-files '*.md'` file: 75 files.
- Parses GFM inline, reference, HTML and autolinks. Fenced code and code spans are skipped.
- For each local target it checks: the file exists, stays inside the repo, and is tracked.
- Fragments are matched against GitHub heading slugs: lowercased, punctuation stripped except `-` and `_`, spaces turned into `-`, duplicates suffixed `-1`, `-2`. Line anchors (`#Lnn`) and JSON pointers are checked too.

**ADR coherence**
- `adr_xref.py` (adapted from the draft.21 slice-C script) runs checks X1–X9:
  - refusal codes, `SL-*` rules, object types;
  - `$defs` pointers, including across the whole corpus;
  - OP_RETURN action bytes and frame sizes, `§` references, the README index;
  - identifiers that exist nowhere.
- Every concrete claim in all 38 Decision sections (about 80 KB of text) was checked against the corpus.
  - Four parallel sub-reviews covered ADR-001–012, 013–022, 023–030 and 031–038.
  - I also did my own pass over the 30 Decision lines that draft.22 rewrote (in 24 ADRs).
  - I re-verified every reported item against the files myself.
- Counting rule (same as the draft.21 baseline): only definitive ADR statements that conflict with the corpus are counted. Descriptive or non-exhaustive lists, ambiguous wording, and ADR text that mirrors a contradiction inside the corpus itself go to Notes.

**Prior items**
- `recheck_prior_c.py`: C-01…C-26.
- `poc_adr_behavior_d22.py`: re-runs the draft.21 behavioural checks against the current ADR text.
- `poc_outofslice_corpus_d22.py`: X-01…X-03.

**Repo-level claims**
- `repo_counts.py`: 56 count claims.
- `check_conformance_golden.py`: the CONFORMANCE §4.1 golden, including `ssh-keygen -Y verify`.
- `poc_openquestions_rc1_corpus.py`.

**GUIDE-01:** the link at line 40, refusal-code styling, and 20 normative-sounding claims.

**Hygiene:** all scripts are read-only, offline and deterministic. The 7 light scripts give byte-identical output under PYTHONHASHSEED 7 and 99. `git status` shows only `?? audit-artifacts/`.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Local links, all 75 tracked `.md` | `check_links.py` | 425 links (418 local, 7 external). 0 missing targets, 0 escaping the repo, 0 untracked, 0 bad JSON pointers. 7 of 8 fragments resolve; the exception is G-02. |
| `decisions/` and its README | same | 0 broken links, so "`0` broken links" holds for `decisions/`. |
| X1 refusal codes | `adr_xref.py` | 52 distinct codes, 155 occurrences, all registered. `SEAL_SPEND_EVIDENCE` appears only as a rejected alternative in ADR-004. |
| X2 `SL-*` rules | same | 77 distinct, all declared. The 123-rule total holds. |
| X3 object types | same | 107 mentions. Only 3 historical names, all in Context or Alternatives. |
| X4 `$defs` pointers | same | 1 of 1 in `decisions/` resolves. 1,607 of 1,607 in the corpus resolve. |
| X5 action bytes and frame sizes | same | 9 byte pairs and 13 size claims match the registry. |
| X6 `§` references | same | 217 of 217 resolve. |
| X9 identifiers that exist nowhere | same | 0 snake_case or camelCase identifiers. Hyphenated traceability IDs are covered by G-N07. |
| README index structure | `poc_readme_index_timelines.py` | 38 rows in order, 38 links resolve, status badges match the ADR Status lines, "Chapters (38 Decisions)" is correct. Row-summary numbers hold. |
| Prior C-01…C-26 | `recheck_prior_c.py` | 23 of 26 cleanly fixed. C-04, C-18 and C-22 were rewritten into new errors: G-D02, G-D01, G-D03. |
| Prior behavioural PoC | `poc_adr_behavior_d22.py` | See the note below this table. On draft.22, reference behaviour agrees with the current ADR text for C-01, C-11 and C-14. |
| Prior X-01…X-03 | `poc_outofslice_corpus_d22.py` | All three fixed. |
| GUIDE-01 styling (draft.21 L-15) | grep | `PLACE_CONFLICT` and `PLACE_HELD` are gone. All 6 tokens styled as refusal codes are registered. |
| GUIDE-01 claims | manual | 20 checked against the corpus (BranchKeySpec, SSHSIG 103 B, fido2 low-S, `seq==4096`, P2A 240 / fee, ≥6-conf funding, statement-head scope, CAS +1, and others). 0 conflicts. |
| Repo-level counts | `repo_counts.py` | 55 of 56 hold. These include ADR, registry, schema and file counts, 41 files, object types and byte limits, refusal codes and module splits, the 2715 cases and their module split, 67 d22 cases, 3148 NDJSON rows, and trace evidence 110/4/19/78/1374/1447.85. The one mismatch is G-05. |
| CONFORMANCE §4.1 golden | `check_conformance_golden.py` | 11 fields, sorted. The SHA-256 matches. `ssh-keygen` reports a good signature. |
| Version labels; `floor.json` | grep; git diff | Every label is draft.22. No floor was lowered. |
| ADR-035 1 MiB budget text | manual | Identical to SPEC-05:206 and PROFILE-artifact:23. |

**Note on the draft.21 `poc_adr_behavior.py` (your heads-up).** That script never reads `decisions/`; it hard-codes the draft.21 ADR sentences. It still prints CONFIRMED only because the reference keeps behaving per spec. That result is stale. `poc_outofslice_corpus.py` errors on the new schema shape; `poc_outofslice_corpus_d22.py` replaces it and shows X-01…X-03 fixed.

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| G-01 | MEDIUM | D22-FIX-12 "synchronized all contradicting ADR Decision lines" is false: 7 contradictions in 6 ADRs, 3 created by D22-FIX-12 itself | `CHANGELOG.md:27`; G-D01…G-D07 |
| G-02 | LOW | GUIDE-01→ADR-017 link: the path is fixed, but the `#L35` fragment is dead on GitHub's rendered view and on seallink.org, and the reference is circular | `guides/GUIDE-01…:40`; `ADR-017:35`; `CHANGELOG.md:26` |
| G-03 | LOW | `decisions/README.md` Timeline column is stale for 23 of 38 rows | `decisions/README.md:40–106` |
| G-04 | LOW | `OPEN-QUESTIONS.md:21` (normative) still describes a 40-file corpus and a single-digest gate | `OPEN-QUESTIONS.md:21` vs `CONFORMANCE.md:64,66` |
| G-05 | LOW | CHANGELOG says the attestation is "10-field"; the §4.1 payload has 11 | `CHANGELOG.md:29`; `CONFORMANCE.md:74,77` |
| G-06 | LOW | 6 ADR conflicts outside Decision sections, plus 4 dangling Decision-section traceability IDs | see table under G-06 |

### G-01 (MEDIUM)

**Claim:** `CHANGELOG.md:27`: "Synchronized all 25 contradicting ADR *Decision* lines across 21 ADRs (`decisions/ADR-004..038`, `decisions/README.md`) with `0` broken links."

**G-D01: ADR-023 makes `log_id` mandatory** (new: introduced by the C-18 rewrite)
- ADR-023:31: "OR required `log_id` (and FORBIDDEN `compromised_policy`) for `role == "log_seal"`". The same line also writes `log_id?`.
- SPEC-05:107: "optional `log_id` … or is omitted to freeze ALL `0x14` logs". `credential.schema.json:110–111` agrees.
- Effect: a verifier built from the ADR never reconstructs the unscoped break, so an owner's issuer-wide freeze is missed.

**G-D02: ADR-027 limits tip `NAME_EXPIRED` to terminal pages** (new: introduced by the C-04 rewrite)
- ADR-027:31: "Tip `NAME_EXPIRED` is enforced on terminal pages".
- PROFILE-artifact-v1:70: "**Unconditional tip liveness/expiry on every post-registration page**".
- Vector `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse` has `has_more=true` and expects `REFUSE NAME_EXPIRED`; the reference agrees. Following the ADR, this case would not be refused.

**G-D03: ADR-030 says every other unit and kind debits 1** (new: introduced by the C-22 rewrite)
- ADR-030:33: "(all other units/kinds debit `1`)".
- SPEC-06:69 and `registry/constraints.json`: the 5 non-count kinds debit argument amounts (`max_wall_sec`, `max_tokens`, and so on) and fail closed if the argument is absent.
- Effect: under-debiting where the spec reserves the full amount.

**G-D04: ADR-005 extends Witness Profile W to all name-update inputs** (pre-existing)
- ADR-005:32: "and `OP_NAME_UPDATE` authorship MUST have … empty `scriptSig`".
- SPEC-02:203: the Profile W transaction list excludes `0x0b` and `0x10`. SPEC-02:150 and PROFILE-artifact:75 decide authorship from "the spent previous name input" only.
- Effect: a `0x0b` break funded from a legacy fee input would be treated as inert, so the break is missed.

**G-D05: ADR-026's TrustedEpochAnchor "closed fields" list is incomplete** (sentence extended in draft.22)
- ADR-026:35: "carrying closed fields `seq`, `terminal`, `root_log_id`, optional ordered `ancestor_log_ids[]`".
- SPEC-05:155 and `log.schema.json:347–349` require 10 fields, and `:381` makes `predecessor_log_id` mandatory whenever `ancestor_log_ids` is present.
- An anchor shaped as the ADR describes fails the schema with 8 errors.

**G-D06: ADR-030 drops "without `delegate`" from the window_only rule** (pre-existing, same class as draft.21 C-07)
- ADR-030:34: "Strictly root grants only (… `<= 12` blocks)…".
- SPEC-06:46: "ONLY on **root** grants without `delegate`". `grant.schema.json:411` enforces this.
- Effect: a delegating root grant in window_only mode passes the ADR's conditions but gets `WIRE_MEMBER` under the corpus.

**G-D07: ADR-034 lists 5 reserved-open service types instead of 6** (pre-existing)
- ADR-034:32: "`rental`, plus reserved `open` skeletons `xmpp`, `blob`, `wallet`, `names`, `compute`".
- `registry/service-types.json:71–73` gives `rental` status `open`. `OPEN-QUESTIONS.md:40,49` lists 6 types. ADR-034's own Status line (:3) also says 6.

**PoC output**
- `poc_adr_decision_contradictions.py`: `RESULT: CONFIRMED 7/7 ADR contradictions (7 in Decision sections of 6 ADRs: ADR-005, ADR-023, ADR-026, ADR-027, ADR-030, ADR-034); …`
- `poc_adr_behavior_d22.py`: `RESULT: CONFIRMED current ADR text contradicts reference/vector behaviour for ['G-D02']; agrees for ['C-01', 'C-11', 'C-14']`
- `recheck_prior_c.py`: `RESULT: CONFIRMED 3/26 prior ADR items not cleanly fixed (C-04, C-18, C-22…); 23/26 fixed`

**Fix:** rewrite the 7 sentences in the corpus's own terms and re-scope the CHANGELOG claim. Run the quote-pinning PoC in CI so ADR drift fails the build.

### G-02 (LOW): dead fragment and circular reference

**Anchors**
- `GUIDE-01:40` links to `../decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md#L35`.
- ADR-017:35 says "(long-term PQ trade-off documented honestly in `GUIDE-01`)".

**What happens**
- The path now resolves (the draft.21 path did not).
- `#L35` matches none of ADR-017's 7 heading slugs. Line anchors only work in GitHub's `?plain=1` source view.
- The site renders the link as `/decisions/ADR-017-….html#L35`, and that page has no `id="L35"`. `build_site` only checks same-page fragments and fragments inside `/decisions/`, so this is not caught.
- Each document defers to the other for the trade-off discussion.

**PoC:** `poc_guide01_adr017_anchor.py` → `RESULT: CONFIRMED …`. `check_links.py` shows `L5=1`.

**Fix:** use `#consequences-and-trade-offs` (the slug is identical on GitHub and on the site), and document the trade-off in one place.

### G-03 (LOW): stale README timelines
- In draft.21 all 38 Timeline cells matched. Now 23 cells end at draft.16–21 while the ADRs' History lines end at draft.22.
- Affected ADRs: 004, 005, 006, 007, 009, 011, 013, 014, 017, 018, 019, 020, 022, 023, 025, 026, 027, 028, 030, 032, 033, 034, 035.
- PoC: `poc_readme_index_timelines.py` → `RESULT: CONFIRMED 23/38 …`.
- Fix: generate the Timeline cells from the History lines and lint for it.

### G-04 (LOW): two normative descriptions of the rc1 corpus disagree
- `OPEN-QUESTIONS.md:21` lists only `conformance/schemas/chainview.schema.json` and the single-digest gate (no `independent-verification.schema.json`, no `normative_content_sha256`).
- `CONFORMANCE.md:64,66` define 41 files and dual digests.
- No vector outcome is affected.
- PoC: `poc_openquestions_rc1_corpus.py` → `RESULT: CONFIRMED`.
- Fix: have OPEN-QUESTIONS:21 refer to CONFORMANCE §4 instead of restating the list.

### G-05 (LOW): field count
- CHANGELOG.md:29 says "10-field". CONFORMANCE.md:74 says "all **11** fields", and the template and golden both have 11.
- PoC: `check_conformance_golden.py` → `RESULT: CONFIRMED CHANGELOG says 10-field, payload has 11`.
- Fix: change the CHANGELOG to "11-field".

### G-06 (LOW): conflicts outside Decision sections

| Item | ADR text | Conflicts with |
|---|---|---|
| G-N01 | ADR-014:24 (Alternatives, rewritten in draft.22): "normative on-the-wire schema set (Part IV) … companion conformance Part V" | `tools/build_bundle.py:191,196`: Part IV is the registries; Part V holds wire and conformance schemas together |
| G-N02 | ADR-005:43 (Reconsideration): MPC signing needs a future SLIP | OPEN-QUESTIONS:17: MPC is "an independent deployment option outside the v1.0 wire freeze"; SPEC-02:89 |
| G-N03 | ADR-017:13 (Context): 521–1023-byte pushes give `NAME_VALUE_INVALID` | SPEC-02:50: only on owner-authored updates; inert otherwise |
| G-N04 | ADR-018:6 (anchor list): `SL-GRNT-003` | SPEC-06:20: recipient modes are `SL-GRNT-002` |
| G-N05 | ADR-024:39 (Reconsideration): reverse-DNS `act_kind` | `credential.schema.json:143`: `act_kind` is a closed 6-value enum |
| G-N06 | ADR-038:43: floors may be "adjusted downward" | `floor.json:2` and CHANGELOG:37 say "monotonic" |
| G-N07 | Decision-section traceability IDs `D17-H22` (ADR-032:34), `D18-DEC-7A` and `D19-DEC-2D` (ADR-021:34), `D20-FIX-21` (ADR-018:33) | These IDs appear in no other tracked file |

PoC: `poc_adr_nondecision_conflicts.py` → `RESULT: CONFIRMED 7/7`.

## 4. Notes (unconfirmed or borderline)

- **N-1: anchor algorithms differ.** GitHub and the seallink.org renderer produce different heading IDs for 123 of 609 headings; the site collapses whitespace and numbers duplicates `-2` instead of `-1`. This is a latent hazard; no current link breaks.
- **N-2: wording.** ADR-019:29 and ADR-020:33 say "`majority_commitment` is withheld"; what is withheld is the opening.
- **N-3: borderline ADR statements**, not counted (consistent with draft.21 notes N-2/3/5/7/12/17):
  - ADR-001:35: the constants list is incomplete.
  - ADR-008:34: the commitment list omits `initial_guardian_commitment`.
  - ADR-011:37: the ban list is incomplete, but the governing rule is correct.
  - ADR-012:31: `moderator_key` and `receipt_key` are called ThresholdPolicy.
  - ADR-006:30:
    - "comparison-node `LAG`";
    - the missing-`b2_reg` rule is stated without its evaluation order;
    - the `0x0c` field is named `b2_reg_txid`.
  - ADR-020:30: roster "only `disposer + arbiter`".
  - ADR-021:37: the burn-trigger list is incomplete.
  - ADR-026:34: "permanent seal spend keeps `CRED_REVOKED_FOR_CAUSE`".
  - ADR-030:31: the Step 5.6 summary omits branches.
  - ADR-026:35 and ADR-028:30: "≥ 2 missed".
  - ADR-035:31: says `predecessor_logs ≤ 64` applies only to the cold walk.
  - ADR-036:33: "local verifier defaults", and OQ-012 is dated draft.19.
  - ADR-038:34: "Git commits … verified" (workflows only run `git tag -v`).
  - ADR-028:3: the optional-module label also covers the Core `release/1` type.
- **N-4: corpus-internal tensions** the ADRs inherit; out of slice, for your triage:
  - SPEC-04:213 vs SPEC-02:137/69: whether a non-UTF-8 value makes the script `unsupported_script`.
  - SPEC-04:27 vs :117: the `0x12` scope of disposer and arbiter.
  - CONFORMANCE.md:30 vs SPEC-06:182,189: whether `close` is exempt from the 3600 s cap.
  - SPEC-02:238 vs SPEC-04:208,230: a legacy `0x0c` frame gives `CHAIN_FRAME_INVALID` vs burns the recovery seal.
  - SPEC-05:107 vs :160: the scope of the lineage set.
  - SPEC-02:38 vs RUNNERS:40: whether 16,384 is fixed or overridable.
- **N-5: numbers nothing in the repo supports:**
  - ADR-027:17 claims "423/423" retargets and "129/129" AuxPoW blocks; the vectors carry 3 retargets.
  - ADR-009:38 "8 implementations", ADR-037:35 "10+", ADR-019:34 "278,784", ADR-013:37 "1,489/1,489".
- **N-6: mode count.** README.md:5 and :111, and ADR-038's title, describe a "4-mode" audit across `nc_rpc_adapter.py`; the adapter has 3 modes.
- **N-7: floors.** The CHANGELOG says D22-FIX-22 is "strictly raising every … floor". Several ref and all adapter floors are unchanged; none was lowered.
- **N-8: backticked paths.** 29 backticked path references point to paths not in the tree; all are explicable. `conformance/implementer-signers` is absent from the tree (ops domain).
- **N-9: historical IDs.** 15 more traceability IDs that resolve nowhere appear only in History, Context or Alternatives (S13/S14 rounds, L5-M09, R20-3, `SPEC-GAP-CORE-10`, …).
- **N-10: same line-anchor issue elsewhere.** `p2a-regtest/README.md:3` uses a `#L17` line anchor on a Markdown permalink (external URL).

## 5. Files created

Everything is in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/`. Each script has a `.log` next to it.

| Finding | PoC |
|---|---|
| G-01 | `poc_adr_decision_contradictions.py` |
| G-D02 behaviour, plus the C-01/C-11/C-14 re-check | `poc_adr_behavior_d22.py` |
| G-02 | `poc_guide01_adr017_anchor.py` |
| G-03 | `poc_readme_index_timelines.py` |
| G-04 | `poc_openquestions_rc1_corpus.py` |
| G-05 | `check_conformance_golden.py` |
| G-06 | `poc_adr_nondecision_conflicts.py` |

Supporting checks:
- `check_links.py`
- `adr_xref.py`
- `recheck_prior_c.py`
- `repo_counts.py`
- `poc_outofslice_corpus_d22.py`
- `check_path_refs.py`

Report: `FINDINGS.txt`.

Scratch only, not deliverables: `/tmp/claude-1001/s/461165892664/scratchpad/g/` and `…/g-sub1..4/`.
