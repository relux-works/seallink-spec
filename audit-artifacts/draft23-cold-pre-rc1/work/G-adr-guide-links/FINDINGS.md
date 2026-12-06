<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice G (`G-adr-guide-links`): SealLink `v1.0.0-draft.23` (`945e99c`): ADRs, decisions/README, GUIDE-01, links, governance parity, published claims

**Bottom line**
- **ADRs:**
  - All 7 draft.22 Decision-line contradictions (M-24, items G-D01…G-D07) are fixed.
  - 3 new Decision-section contradictions remain, in 2 ADRs: ADR-021:33, ADR-037:30 and ADR-037:31. Draft.23 changed the corpus or evidence underneath each of them, and none of the three lines was edited.
  - The brief's target of zero is not met. 1,034 atomic claims were checked.
- **Your cross-check:** CONFIRMED. ADR-037:31 says "**110**" live verdicts; `observed-traces.json` has 111 (5+10+13+3+10+9+15+21+25). Draft.22's evidence had 110.
  - I swept all 38 ADRs and the index for stale figures (3,148, 5,179, 2,715, 2,805, 83.31%, ref 25.5%, 1374, 1447.85 and 21 more tokens). No other stale figure appears in any Decision section. The only other hit is ADR-037:5, a History line that correctly describes draft.21.
- **Links:** 425 links, 418 of them local, across 75 tracked `.md` files; 0 broken. The GUIDE-01:40 fragment now resolves on GitHub and on the live site.
- **Governance:** M-2 is fixed. One new MEDIUM (G-01): a label-only `rcN → v1.0.0` promotion can't change document `Status`/`Maturity` lines or close OQ-006, which OPEN-QUESTIONS says "Blocks `v1.0.0`".
- **Totals:** 2 MEDIUM, 4 LOW.

## 1. Scope & method

**Target and rules**
- `/home/agent/seallink-spec-d23-cold-cc2b6a85` at `945e99c` (tag `v1.0.0-draft.23`). The draft.22 baseline is `20750ef`.
- Clean-room: no `tools/`, workflow files or `*.py` code was read.
  - Read-only inputs: the 41-file corpus, `vectors/*.json`, `conformance/` data files (`floor.json`, `observed-traces.json`, `SHA256SUMS`), the informative docs, and the lead's canonical NDJSON (diagnostic only).
  - In CI logs I read only the summary-count lines. The survivor list embeds source excerpts, so I did not use it (see M-28).

**ADR Decision review**
- Four parallel clean-room sub-reviews, each splitting every Decision bullet plus the Status/History/Anchors lines into atomic claims:

  | ADRs | Claims checked |
  |---|---|
  | 001–012 | 271 |
  | 013–022 | 281 |
  | 023–030 | 214 |
  | 031–038 | 268 |
  | **Total** | **1,034** |

- I re-verified every reported item myself against both anchors, the draft.22 text (`git show 20750ef:`) and the vectors.
- Counting rule is the same as draft.21/22: only definitive statements count. Non-exhaustive lists, ambiguous wording and corpus-internal tensions go to Notes.

**Scripts**
- Links: `check_links.py`, using GitHub slug rules. A read-only `curl` of seallink.org (`/decisions/ADR-017…`, `/docs/GUIDE-01…`, `/decisions/`).
- Governance:
  - `poc_governance_parity.py`.
  - `poc_promotion_metadata_freeze.py`: my own implementation of the CONFORMANCE §4.1 framing and normalization, written from the text alone.
- Claims:
  - `repo_counts_d23.py` (93 claims).
  - `check_d23_text_claims.py` (39 items).
  - `poc_changelog_r22_traceability.py`, using R22-5 = `origin/audit/draft22-cold-pre-rc1-850ae70a` REPORT.
  - `poc_adr_stale_numbers.py`.
  - `check_conformance_golden.py`, which runs `ssh-keygen -Y verify`.
- Index: `poc_readme_index.py`. GUIDE-01: manual checks plus registry cross-checks.
- Published bundle: downloaded the release asset `seallink-spec-v1.0.0-draft.23.md`; its sha256 `bc187f93…` matches the release API digest.

**Hygiene**
- All 13 scripts are deterministic; output is byte-identical under PYTHONHASHSEED 7 and 99 (`determinism.log`).
- `git status` shows only `?? audit-artifacts/`, and HEAD is unchanged.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Local links (75 tracked `.md`: 74 non-archive, 1 archive) | `check_links.py` | 425 links: 418 local, 7 external. 8 local links carry a fragment. 0 missing, 0 escaping the repo, 0 untracked, 0 bad anchors, 0 line anchors, 0 bad JSON pointers. All links sit in non-archive files. 4 regex texts inside code spans are correctly excluded. |
| GUIDE-01:40 → `ADR-017…md#consequences-and-trade-offs` | slug check; live site | The GitHub slug exists (ADR-017:32 heading). The live GUIDE-01 page has href `/decisions/ADR-017-….html#consequences-and-trade-offs`, and the live ADR-017 page (rendered at draft.23) has `id="consequences-and-trade-offs"`. ADR-017:35 now states the trade-off itself, so the reference is no longer circular. |
| decisions/README chapter anchors (6) and ADR-001 → `SPEC-00#why-seallink` | same | All resolve on GitHub; the 6 chapter ids are identical on the live `/decisions/` page. |
| decisions/README index structure | `poc_readme_index.py` | 38 rows in order, every link resolves to its own ID, each row is under its ADR's chapter, the 6 chapter ranges are correct, the baseline label is draft.23, and "12 `profiles/drafts/`" holds. |
| §4.1 lists, framing and golden (clean-room implementation) | `poc_promotion_metadata_freeze.py` | 41 and 9 files, both ASCII-sorted. The mini-golden reproduces (`667bcef1…`, `0895f8d5…`, `34687cd6…`). The `count==1` label rules hold byte-literally for 40/41 files (RUNNERS: N-1). Digests: `normative_tree` `67e4bef9…`, `normative_content` `ccd82c0e…` (keep-backticks reading), `vectors_tree` `602c1d5c…`, `live_traces` `2d301e2d…` (equal to SHA256SUMS). The 17 regtest JSON artifacts match raw sha256 17/17 and §4.1-normalized sha256 17/17. |
| §4.1 attestation golden | `check_conformance_golden.py` | 11 fields, sorted and compact. SHA-256 `4dda6b71…` matches. `ssh-keygen -Y verify` reports a Good signature. CHANGELOG:30 says "11-field". |
| Published counts | `repo_counts_d23.py` | 91 of 93 hold (2 mismatches → G-02(3), G-06(a)). Holding claims include: 38 ADRs; 10 registries; 15+2 schemas; 41 files; 39 types and the byte limits; 90 codes; 7 actions; 5 schemes; 25 roles; 9 service types; 7 predicates; 7 allowed / 12 forbidden locator schemes; 123 rules; matrix 90 cases (85/2/1/1/1), 15 runners, 90 codes; security 2,813 cases (2158/246/113/109/96/91), 43 runners; 98 `d23-*` cases; 90.43 MiB; NDJSON 3,261 rows, sha `214c7a03…`, all `ok:true`, 9 suites, 2,813 security rows; regtest 111 + 4, 9 traces, 19/19 action bytes, 78 txs, tip 1375, 1436.12 s, 9-method whitelist, 21+21 artifact hashes; floor.json sites 1410/898/423/1050, 504/186/322/249, 39/63/76 (= 5,220); vectors-only floors 83.0 / 25.5; all 20 percentage computations; all vector `version` labels are draft.23. |
| CI vectors-only figures | summary lines of CI run 47698356715 | Verifier: 388/423, 895/1050, 784/898, 1082/1410, with 0 exceptions and 0 timeouts. Ref: 328/1261 with 35 exceptions and 0 timeouts. Both match CHANGELOG:7, which does not claim 0 exceptions for ref. |
| D23-FIX text claims | `check_d23_text_claims.py` | 39/39 claimed text items are present in the named files, e.g. `h_seg`, `min_log_root_height`, `custody_broken`, OP_NOP-only, RFC 2045, `effective_port`, the root-cancel bounds at SPEC-03:196, and the D23-FIX-12 `ORIGIN_BINDING_INVALID` text. |
| Corpus enumerations (prior L-9) | manual | RUNNERS.md:8, OPEN-QUESTIONS.md:21 and CONFORMANCE.md:64/:77–78 all describe the same 41 files plus `vectors/*.json` plus `SHA256SUMS`. |
| SPEC-00 §5.1(5) vs CONFORMANCE §4 core rules (prior M-2) | `poc_governance_parity.py` P2, P3 | The rc(N+1) trigger and the invalidated digests (`normative_content`/`vectors_tree`) are identical. The errata carve-out is equivalent. |
| Gate schema vs §4.1 payload | manual | `independent-verification.schema.json` has 8 implementation fields and 5 manifest fields, which together are exactly the 11 signed fields. |
| CONFORMANCE §1/§1.1 | grep | SL-GRNT-013 (SPEC-06:177), SL-SERV-002/003/004 (SPEC-07) and SL-ARTF-001..006 are all present. All cited § ranges exist. The `close` +3600 exemption at CONFORMANCE:30 matches SPEC-06:182/:189 (draft.22 tension fixed). |
| GUIDE-01 | manual/registry | All 6 refusal-code tokens are registered and all 6 SL-* rules are declared. The custody split matches key-roles.json (cred/notary/release are BIP-340; log_seal and name_owner are ECDSA). Also consistent: `BranchKeySpec` 2≤n≤5, 1≤m≤n; SSHSIG 103 B; `seq==4096` non-terminal is Mode-4 fraud (SPEC-05:154); the 2-tx emergency rotation (SPEC-02:152); "never sell" vs `h_seg` (an owner-authored transfer keeps custody, SPEC-02:153); signer states deferred to the guide by SPEC-06 §3. |
| Release bundle (prior G-N01) | release asset | Part IV is the registries; Part V is the wire and conformance schemas, including `independent-verification`. ADRs are excluded (3 mentions, all cross-references). |
| ADR Decision identifiers | 4 sub-reviews | Every cited refusal code, object type, SL-* ID, `$defs` and § exists. ADR-010:32 byte caps: 15/15 named types match the registry. |
| Lead cross-check sweep | `poc_adr_stale_numbers.py` | 29 stale-token patterns checked across all sections of 38 ADRs plus the README. Only ADR-037:31 (Decision) is stale; ADR-037:5 is History. |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| G-01 | MEDIUM | A label-only `rcN→v1.0.0` promotion freezes release-state metadata: the final release would still declare `Status: draft`, pre-dual-impl maturity, and an `open` OQ-006 that "Blocks `v1.0.0`" | `CONFORMANCE.md:70`, `:86–91`; `spec/SPEC-00-architecture.md:116,:119,:121`; `OPEN-QUESTIONS.md:16` |
| G-02 | MEDIUM | 3 ADR Decision statements contradict the draft.23 corpus or evidence (target is zero) | `decisions/ADR-021-…md:33`; `ADR-037-…md:30`, `:31` |
| G-03 | LOW | decisions/README index and ADR header lines drift: 15/38 Timeline≠History, a badge, non-normative "Normative Anchors", an SL-ARTF range, a dangling Decision ID | `decisions/README.md:41–109`; `ADR-0{05,17,27,31,34,37,38}` header lines |
| G-04 | LOW | The CHANGELOG draft.23 "strict 1-to-1" traceability does not hold | `CHANGELOG.md:7`, `:12–32` |
| G-05 | LOW | Governance texts still diverge in 3 details; the precedence clauses omit 4 categories of the normative corpus | `SPEC-00:114,:119–121`; `CONFORMANCE.md:64,:69,:70`; ADR line 9 ×38; `decisions/README.md:9` |
| G-06 | LOW | README/CHANGELOG wording: the `mti_v1` list omits `hash160`; "4-mode" mutation audits "across" the 3-mode adapter | `README.md:5,:77,:88,:111`; `CHANGELOG.md:7` |

### G-01 (MEDIUM): label-only promotion cannot update release-state metadata

**Anchors**
- `CONFORMANCE.md:70` says promotion "updates **ONLY** the exact release-label metadata fields across the 41 normative files". It "mechanically proves zero diff outside those exact release-label metadata fields". It also says "Any normative change beyond release-label metadata invalidates `normative_content_sha256` / `vectors_tree_sha256` and **MUST** increment to a new release candidate".
- `CONFORMANCE.md:86–91` (§4.1 item 4) defines the label set: the `- **Version:**` line, the RUNNERS line-1 tag, the registry `"version"`, and schema `$id`/`$ref`. Nothing else is in it.
- `SPEC-00:121` states the same rule.
- `SPEC-00:116`: "Each specification document independently tracks its empirical maturity". `:119` makes `dual-impl` the rc1 gate.
- `spec/SPEC-0{0..7}*.md:4` and `CONFORMANCE.md:4`: "- **Status:** `draft`" (9 files).
- `spec/SPEC-0{0..7}*.md:5`, `profiles/PROFILE-{agent,mail}-v1.md:6` and `PROFILE-artifact-v1.md:5`: "- **Evidence / Maturity:** `prose`|`vectors`" (11 files).
- `OPEN-QUESTIONS.md:16`: OQ-006 is `open`, with Blocks "`v1.0.0` (`chain-tested`)". The text says "Independent operator administration, fee competition, and mainnet propagation remain required before `chain-tested` maturity".

**Scenario**
1. rc1 is tagged with the current metadata, and Go and Rust pass the gate (dual-impl).
2. rc1 is promoted per CONFORMANCE:70. The gates pass.
3. The resulting v1.0.0 has:
   - 9 normative documents saying `Status: draft`;
   - 11 documents saying `vectors`/`prose`, although dual-impl evidence exists;
   - OPEN-QUESTIONS still listing OQ-006 as open and blocking v1.0.0.
4. Editing any of those lines changes `normative_content_sha256` (the PoC flips SPEC-02's Status to show this), so it forces rc(N+1).
5. Neither SPEC-00 §5.1(5) nor CONFORMANCE §4 lists OQ-006 or `chain-tested` as a v1.0.0 precondition. Both normative restatements say v1.0.0 is gated by dual-impl plus label-only promotion, while OPEN-QUESTIONS.md says OQ-006 blocks v1.0.0.

**PoC:** `poc_promotion_metadata_freeze.py`
`RESULT: CONFIRMED label-only rcN->v1.0.0 promotion (CONFORMANCE §4/§4.1, SPEC-00 §5.1(5)) must ship 9 normative docs still declaring `Status: draft`, 11 `Evidence / Maturity` headers frozen at pre-dual-impl values, and OQ-006 `open`/Blocks `v1.0.0`; changing any of them alters normative_content_sha256 => rc(N+1)`

**Fix**
- Bring the release-state lines (`Status`, `Evidence / Maturity`, and the OPEN-QUESTIONS `Status`/`Blocks` cells) into the §4.1 label set with a closed value set, or require the RC to carry the final values.
- Either re-scope OQ-006 to `post-1.0`/chain-tested only, or state "OQ-006 closed" as a precondition of the final RC in SPEC-00 §5.1(5) and CONFORMANCE §4.

### G-02 (MEDIUM): 3 Decision-section contradictions left stale by draft.23

**(1) ADR-021:33** (line not edited in draft.23; D23-FIX-13 edited only :34)
- ADR text: "enforcing `link.origin == origin_id` on subsequent post-activation `B_2` owner-authored updates per `D20-FIX-37`".
- `SPEC-04:256` (rewritten by D23-FIX-12): "Subsequent post-activation owner-authored updates on `b2_reg` MAY omit `link.origin` (e.g., `{}` NEVER unbinds `b2_reg` …), whereas writing a conflicting alien `link.origin != origin_id` MUST refuse **`ORIGIN_BINDING_INVALID`**".
- `SPEC-04:62` agrees: "omitting `link.origin` in a later update (such as `{}`) NEVER unbinds".
- The draft.22 SPEC-04:256 said "MUST maintain consistent `link.origin == origin_id`", which is what the ADR still says.
- Vector `security-conformance.json:2780`, `d23-fix12-s3-inert-non-sighash-all-same-block-admit`:
  - Step-3 activation at h=749645 (SIGHASH_ALL, writes `link.origin`);
  - then a clean SIGHASH_ALL `{}` self-update at h=749650;
  - expected `ADMIT_AUTONOMOUS`.
  - `:2781` expects `ORIGIN_BINDING_INVALID` only for an alien value.
- Effect: an implementer following the ADR refuses or flags valid post-activation renewals.

**(2) ADR-037:30** (ADR-037 untouched in draft.23)
- ADR text: "`absent_from_utxo` >255-block spend reporting".
- `SPEC-02:68` at draft.23: "failing closed **`CHAIN_UNHEALTHY`** when an unhinted cold UTXO spend scan exceeds `256` blocks (`SPENDER_SCAN_LIMIT_EXCEEDED`, preventing false `contested_burned` …)".
- The draft.22 SPEC-02:68 said absent_from_utxo is emitted "(including when cold spend scan exceeds 255 blocks …)".
- Effect: an adapter built from the ADR reports spent where the corpus requires a retryable refusal. That leads to permanent closures and false `contested_burned`, which is exactly what draft.23 fixed.

**(3) ADR-037:31**
- ADR text: "(**110** live cold-observed `Tier1Verifier` verdicts + 4 offline checks …)".
- Evidence: 111 in `observed-traces.json`. README.md:66 and CHANGELOG.md:7 also say 111.
- This is your cross-check; CONFIRMED.

Severity is MEDIUM, matching the draft.22 M-24 calibration and the zero-target rule. Go/Rust clean-room implementers are unaffected because ADRs are outside the 41-file corpus.

**PoC:** `poc_adr_decision_d23.py`
`RESULT: CONFIRMED 3 current ADR Decision-section contradiction(s): ADR-021:33 … | ADR-037:31 '110 live verdicts' vs evidence 111 | ADR-037:30 absent_from_utxo >255-block reporting vs SPEC-02:68 (d23) CHAIN_UNHEALTHY beyond 256 blocks; draft.22 G-D01..G-D07: 7/7 fixed`
Also `poc_adr_stale_numbers.py`.

**Fix**
- Rewrite ADR-021:33 to "MAY omit; alien value → `ORIGIN_BINDING_INVALID`".
- Rewrite ADR-037:30 to "> 256-block unhinted scan → `CHAIN_UNHEALTHY`".
- Change ADR-037:31 to 111.
- Add a CI lint that flags ADR lines whose cited SPEC § changed in the same release.

### G-03 (LOW): index and ADR header drift

- **(a) Timeline vs History.** 15 of 38 index Timeline cells end at draft.23, but the ADR's own History line ends at draft.21/22: ADR-005, 007, 014, 017, 018, 021, 024, 026, 027, 030, 032, 033, 034, 035, 038. Of the 16 ADRs edited by D23-FIX-13, only ADR-023:5 gained a draft.23 entry. This is the inverse of draft.22 G-03; those 23 cells are fixed.
- **(b) Badge.** README:69 gives ADR-019 the badge `Hold the Line`, which appears nowhere in ADR-019. Its Status line says "`Deferred to v2 / SLIP`".
- **(c) Non-normative "Normative Anchors".** These header lines cite files outside the 41-file corpus, mirrored in README rows 41/67/105/108/109:
  - ADR-005:6: `conformance/p2a-regtest/`, `traces-regtest/`
  - ADR-017:6: `GUIDE-01`
  - ADR-034:6: `profiles/drafts/README.md`, which SPEC-00:114 calls non-normative
  - ADR-037:6: `traces-regtest/`
  - ADR-038:6: `conformance/floor.json`, `tools/mutation_audit.py`, `ALLOWED_SIGNERS`
- **(d) SL-ARTF range.** ADR-027:6 and README:84 cite `SL-ARTF-004`..`006` for Tier-2 SPV. SL-ARTF-004 is the Gatekeeper verdict/`target:` veto rule (PROFILE-artifact-v1.md:32), which belongs to ADR-028; ADR-028:6 cites only 001..003.
- **(e) Dangling Decision-section ID.** ADR-031:34 cites `D17-H10`, which appears in no other tracked file. CHANGELOG labels that change `D17-H18`.

**PoC:** `poc_readme_index.py`
`RESULT: CONFIRMED 15/38 README Timeline cells disagree with the ADR's own History line (15 ADRs edited in draft.23 without a draft.23 History entry) and 1 badge mismatch(es)`
Items (c)–(e) were checked with `git grep`.

**Fix:** generate Timeline cells from the History lines in CI, restrict Anchors to the corpus, and fix the ranges and the ID.

### G-04 (LOW): CHANGELOG traceability is not 1-to-1

**Claims**
- CHANGELOG.md:7: "100% … `R22-5` … `BLK-1..7`/`H-1..11`/`M-1..28`/`L-1..17`/`OPS-1..7`".
- "strict **1-to-1 `D23-FIX-01`–`D23-FIX-20` traceability**".
- "6 Unanimously Ratified Governance Forks (`#1`–`#6`)".

**What the bullets show**
- 17 of 70 R22-5 IDs are cited by no bullet: H-5, H-6, H-7, H-10, M-6, M-9, M-10, M-13, M-22, M-24, OPS-1…7. M-24 is the ADR finding whose fix is D23-FIX-13.
- 4 citations sit on bullets about other subjects:

  | R22-5 ID (subject) | Cited by | That bullet's subject |
  |---|---|---|
  | BLK-3 (Tier-2 `tip_value_validated`) | D23-FIX-16 | rc1 gate |
  | BLK-4 (JournalSeed `chain_scope`) | D23-FIX-17 | digest framing, which is R22-5 M-1 |
  | BLK-5 (Step-3 same-block veto) | D23-FIX-11 | RUNNERS sync; the BLK-5 change is described in D23-FIX-12 |
  | H-4 (webauthn MUSTs without vectors) | D23-FIX-16 | rc1 gate |

- The bullets trace forks #1–#4 and #5a–f; there is no "#6".
- Out of scope here: whether the uncited issues were actually fixed (other slices).

**PoC:** `poc_changelog_r22_traceability.py`
`RESULT: CONFIRMED … 17 R22-5 IDs uncited (incl. M-24=True), 4 citations on unrelated bullets (BLK-3->D23-FIX-16, BLK-4->D23-FIX-17, BLK-5->D23-FIX-11, H-4->D23-FIX-16), fork #6 untraced=True`

**Fix:** regenerate the mapping from the report's ID table.

### G-05 (LOW): governance-text residue

| Item | SPEC-00 | CONFORMANCE |
|---|---|---|
| P1: identical at promotion | :121 omits `total_cases` | :70 includes it |
| P4: dual-impl | :119 "disjoint crypto stacks" | :64 "disjoint cryptographic **and JSON** stacks" |
| P5: chain-tested | :120 regtest AND "production/mainnet propagation and fee-competition qualification" | :69 all traces (trace-01–09) "against BOTH" regtest "and production/mainnet conditions"; no fee-competition term |

- **P6, precedence clauses.**
  - SPEC-00:114 names `spec/`, `profiles/`, `registry/`, `schemas/`.
  - The ADR boilerplate (line 9 in all 38 ADRs) and decisions/README:9 name only `spec/`, `schemas/`, `registry/`.
  - None of them names `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md` or `conformance/schemas/`.

**PoC:** `poc_governance_parity.py`
`RESULT: CONFIRMED 6 governance-text divergence(s): P1 … | P4 … | P5 … | P6 …`

**Fix:** have SPEC-00 §5.1(4)/(5) cite CONFORMANCE §4 rather than paraphrase it, and define precedence as "the CONFORMANCE §4.1 41-file corpus".

### G-06 (LOW): published wording

- **(a) `hash160`.** README.md:77 lists `mti_v1` as 4 signature schemes plus 5 primitives and omits `hash160`. The registry marks `hash160` as `mti_v1`, and SPEC-00:125 lists it. This predates draft.23.
- **(b) "4-mode across the adapter".**
  - These say "4-mode" audits across all three files including the adapter: README.md:5, :88, :111; CHANGELOG.md:7; the ADR-038 title and :31 heading; decisions/README.md:109.
  - But CONFORMANCE.md:63 says "(and 3-mode over `tools/nc_rpc_adapter.py`)", and floor.json gives the adapter 3 modes.
  - The ADR-038 body and CHANGELOG:7's own breakdown say 3 modes. This is draft.22 note N-6, still present.

**PoC:** `repo_counts_d23.py`
`RESULT: CONFIRMED 2 of 93 published claims mismatch/not found: README mti_v1 list … @ README.md:77; ADR-037 Decision live verdicts …`
Item (b) was checked with `grep`.

**Fix:** list `hash160`, and say "4-mode (verifier, ref) / 3-mode (adapter)".

## 4. Prior-finding regression

| Draft.22 ID | Draft.23 status | Evidence |
|---|---|---|
| M-2 | FIXED | SPEC-00:121 was rewritten in draft.23. The rc(N+1) trigger and the digests it invalidates now match CONFORMANCE:70. Residual wording → G-05. |
| M-24 (= slice-G G-01) | FIXED for G-D01…G-D07 (7/7); new contradictions → G-02 | `poc_adr_decision_d23.py` quote pins; each old needle was verified present in `20750ef`. |
| M-28 | PARTLY (survivor check deferred) | CHANGELOG:7 and CONFORMANCE:63 now say the survivors are "signing/tx-construction helpers and defensive parse/SPV edge branches". CI job 146236422262 shows 328/1261 killed, 35 exceptions and 898 survivors (boundary 209, logic 169, refusal-return 374, wrong-code 146). That job's survivor list embeds source excerpts, so I did not repeat the per-function check (clean-room). **Lead:** re-run `lead/poc_ref_vo_survivors_in_verifiers.py` on that log. |
| L-8 | PARTLY | Link and circularity: FIXED. Old stale timeline cells: fixed; new inverse drift → G-03(a). G-N01…N06: fixed. G-N07: PARTLY. |
| L-9 | FIXED | All three corpus enumerations agree. CHANGELOG:30 says "11-field". |
| L-13 | FIXED (line numbers) | 0 `L\d{3,5}`, 0 `.py:N`, 0 `tools/` in the 9 vector files. `speclint --vectors-only` now prints "verifier meta-mutations skipped". Residual → Note N-3. |
| G-02 (`#L35`) | FIXED | See §2. |
| G-03 (timelines) | PARTLY | → G-03(a). |
| G-04 (OQ:21 corpus) | FIXED | OQ:21 now says 41 files, dual digests, and defers to CONFORMANCE §4. |
| G-05 ("10-field") | FIXED | CHANGELOG:30 says "11-field". |
| G-N01 (ADR-014 Part IV/V) | FIXED | Matches the published bundle. |
| G-N02 (ADR-005:43 MPC) | FIXED | Matches OQ:17. |
| G-N03 (ADR-017:13) | FIXED | Owner-authored scope now matches SPEC-02:50/:138. |
| G-N04 (ADR-018 anchor) | FIXED | Now `SL-GRNT-002`. |
| G-N05 (ADR-024 `act_kind`) | FIXED | Now a closed 6-value enum, matching the schema. |
| G-N06 (ADR-038 floors) | FIXED (residual wording) | Now "monotonic … never lowered without … justification", consistent with CONFORMANCE:63. |
| G-N07 (dangling IDs) | PARTLY | The 4 IDs are gone from Decision sections. New: `D17-H10` at ADR-031:34 → G-03(e). Residue outside Decision sections only: `D18-DEC-7A` (ADR-021:5, :27), `D20-FIX-21` (ADR-018:5), `D17-H22` (ADR-032:5, :13, :25). |
| Draft.22 note N-4(c) (`close` vs 3600 s) | FIXED | CONFORMANCE:30 now matches SPEC-06:182/:189. |
| Draft.22 note N-6 ("4-mode") | NOT FIXED | → G-06(b). |

## 5. Notes (unconfirmed or cross-slice)

- **N-1 (lead-owned, independently reproduced).** The §4.1 RUNNERS line-1 rule `(v<bare>)` matches 0 times byte-literally, because the file has ``(`v1.0.0-draft.23`)``. The keep-backticks reading gives `ccd82c0e…`, which is the gate's value per the lead's log.
- **N-2 (slice D; anchors verified).** The corpus disagrees with itself on `absent_from_utxo`:
  - SPEC-02:297: "`gettxout == null` -> adapter MUST report `absent_from_utxo = true`".
  - CONFORMANCE.md:53: "only after … spend-scan exhaustion with dual `gettxout` null".
  - Both conflict with draft.23 SPEC-02:68 (fail closed beyond 256 blocks); only :68 was changed.
- **N-3.** 166 of 2,813 security-vector notes name private reference helpers (`_verify_backing_grant_chain` 15, `_verify_guardian_incoming_assent` 14, `_verify_contract_and_framework` 14, `_auth_cp` 11, …). 44 notes discuss mutants or kills.
- **N-4 (slice E).** SPEC-06:69 and `constraints.json` state "missing argument → `QUOTA_EXCEEDED`" only for bytes and duration. Vectors `d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse`, `d16-mut-quota-coins-missing-amount-refuse` and `d16-mut-quota-tokens-missing-max-tokens-refuse` expect `QUOTA_EXCEEDED`. ADR-030:33 states the rule for all five kinds. Whether those three outcomes are derivable from the corpus should be checked.
- **N-5.** README.md:88 says "every `core` case executed strictly under `enabled_modules=["core"]`". Two core init-validation cases deliberately pass other values: `d19-mc1-init-mods-missing-core` and `d19-mc1-init-mods-dict`.
- **N-6.** The published single-file `.md` bundle keeps 3 relative links that are dead when the bundle is read on its own:
  - `../decisions/ADR-017…#consequences-and-trade-offs`
  - `../schemas/runner-contract.schema.json`
  - `../conformance/schemas/chainview.schema.json`

  Part VI also places the normative RUNNERS.md under "Informative Implementation Guides & Conformance Runner Contract".
- **N-7 (borderline ADR wording, not counted).**
  - ADR-006:30 "comparison-node `LAG`" could be misread as giving peers a LAG allowance; SPEC-02:67 gives none.
  - ADR-030:31 Step 5.6 summary: a literal reading gives `UNCERTAIN` for single_use branch (ii), where SPEC-06:147 gives `INVOKE_REPLAY`.
  - ADR-026:35 "conditional `next_log_*`" could be read as required; the schema makes them optional.
  - ADR-017:30 "recommend" vs SPEC-03:38 "Do NOT rotate" / "MUST pass `destAddress`".
  - ADR-027:31 lists 7 of the 11 required cursor fields.
  - ADR-019:29 and ADR-020:33 "majority_commitment is withheld" (it is the opening that is withheld).
  - ADR-020:30 "only disposer + arbiter".
  - ADR-021:37 lists 4 of 5 burn triggers.
  - ADR-035:31 scope of `predecessor_logs`.
  - ADR-036:33 dates and "defaults".
  - Decision text uses implementation identifiers (`enforce_origin_if_bound`, `_parse_quota_uint`, `ex_head_orphaned`, …).
- **N-7 corpus-internal tensions that ADRs mirror (for other slices).**
  - SPEC-02:153 / SPEC-05:105 vs SPEC-02:268: a post-break `h_c < reg_h` is inert in one and `CHAIN_FRAME_INVALID` in the other. No vector covers it.
  - invocation.schema.json:879 vs SPEC-06:216 on the recovery `boundary_header_time`; the vectors follow SPEC-06.
  - SPEC-04:238 vs :247 on B_2 `link.origin` before Step 3.
  - SPEC-04:27 vs :117 on whether 0x12 needs disposer+arbiter.
  - SPEC-02:28/:63 (txindex) vs CONFORMANCE:53 (prune+sidecar).
  - invocation.schema.json:851 (3-tuple) vs SPEC-07:43 (4-tuple) migration watermark.
  - runner-contract.schema.json:4558–4569 has 2 unconstrained subschemas despite its own "zero empty `{}`" claim.
- **N-8 (unverifiable figures).** decisions/README.md:7 "72+ … audits" and "14+ … ports"; ADR-027:17 "423/423" and "129/129" (the vectors carry 3 retargets); the other draft.22 N-5 figures are unchanged.
- **N-9.** 1,266 backticked path references; 31 distinct targets are absent from the tree. All are explicable: pre-rc1 `conformance/implementer-signers` and `independent-verification.json`, planned draft schemas, shorthand, JSON-pointer suffixes.
- **N-10.** GitHub and seallink.org use different anchor algorithms (draft.22 N-1). This is still latent; no current link is affected.

## 6. Files created

All files are in `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/G-adr-guide-links/`. Each script has a `.log` next to it.

| Finding | PoC |
|---|---|
| G-01 | `poc_promotion_metadata_freeze.py` |
| G-02 | `poc_adr_decision_d23.py`, `poc_adr_stale_numbers.py` |
| G-03 | `poc_readme_index.py` |
| G-04 | `poc_changelog_r22_traceability.py` |
| G-05 | `poc_governance_parity.py` |
| G-06 | `repo_counts_d23.py` |

Supporting files:
- `check_links.py` (also `.json`)
- `check_conformance_golden.py`
- `check_d23_text_claims.py`
- `check_path_refs.py`
- `extract_decisions.py`, producing `adr_decisions.json`
- `determinism.log`

Scratch only, not deliverables:
- `/tmp/claude-1001/s/276296953222/scratchpad/g-sub1/` … `g-sub4/` (sub-review scripts)
- `/tmp/claude-1001/s/276296953222/scratchpad/dl-G/` (live pages and the release bundle)
