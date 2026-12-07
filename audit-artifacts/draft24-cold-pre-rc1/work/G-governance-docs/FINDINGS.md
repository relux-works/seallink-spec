# Slice G (`G-governance-docs`): SealLink `v1.0.0-draft.24` (`58ab5b5`) — governance freeze readiness and documentary coherence

The harness blocked writing `FINDINGS.md`, so the complete report is below.

**Bottom line**
- **Totals:** 1 HIGH, 2 MEDIUM, 5 LOW. I claim no BLOCKER; see the rating note on G-01.
- **Status headers (D24-FIX-03): done.**
  - 12 of 12 decided documents say `Status: decided`. With RUNNERS.md, that is 13 of the 14 normative Markdown files. OPEN-QUESTIONS.md has no Status line.
  - All 14 files carry `Version 1.0.0-draft.24` exactly once. No prose anywhere still calls a normative document a draft.
  - OQ-006 is `open` and blocks only `chain-tested`. 0 of the 6 open OQ rows block `v1.0.0`.
- **G-05 (LOW):** the 11 `Evidence / Maturity` headers stay at pre-dual-impl values, and label-only promotion cannot change them.
- **G-01 (HIGH):** draft.24 changed the `agent/session` checkpoint/halt quota debits in the registry and in PROFILE-agent, but not in SPEC-06:69.
  - A runner built from SPEC-06 fails the canonical row `d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered` (NDJSON row 3189).
- **G-03 (MEDIUM):** the normative RUNNERS.md was not updated when draft.24 changed two SPEC rules:
  - the statement-head cross-class rule;
  - the 6-tuple migration watermark.
  - No vector discriminates either new rule.
- **G-02 (MEDIUM):** 9 ADR *Decision* statements in 8 ADRs contradict the draft.24 corpus. The target is zero.
  - In each case draft.24 changed the corpus underneath and the ADR line was not edited.
  - The 4 lines that D24-FIX-17 names are fixed.
- **Your requests:**
  - **Parallel-audit L1, L2, L3:** confirmed.
  - **L4:** confirmed, with one correction: only `<bare>` parses as HTML. `<RELEASE_VERSION>` and `<RELEASE_TAG>` contain `_`, which CommonMark tag names forbid, so they stay literal text.
  - **CONFORMANCE as a twelfth decided document, and OQ-006 status:** both confirmed.
  - **Go peer's note that OQ-006 "records chain-tested maturity":** a misreading. The headline wording invites it (G-08(a)).
- **Links:** 0 broken local links or anchors across 75 tracked `.md` files (537 local links).
- **Goldens:** both digests reproduce from the raw text, and only under the intended reading.
  - These are the mini-golden `34687cd6…` and the RUNNERS example `d9c2c214…`.
  - My clean-room §4.1 implementation reproduces your `normative_content_sha256` `0f0a2648…`.
  - It also reproduces draft.23's gate value `ccd82c0e…`, so the digest algorithm did not change.

## 1. Scope & method

**Target and boundary**
- Repository: `/home/agent/seallink-spec-d24-cold-7a6ae2d2` at `58ab5b5` (tag `v1.0.0-draft.24`). The draft.23 baseline is `945e99c`.
- This slice is clean-room for normative content. I opened no `tools/*.py`, no `run_traces_regtest.py`, no `p2a_peer.py`, and no audit-branch code.
- **Inputs I read:**
  - the 41-file normative corpus;
  - `vectors/*.json`;
  - the conformance data files `floor.json`, `observed-traces.json` and `SHA256SUMS`;
  - informative docs: the ADRs, the READMEs, CHANGELOG, GUIDE-01, and the release-notes text in `.github/workflows/release.yml`;
  - your canonical NDJSON and row diff, for diagnosis only;
  - the draft.23 audit reports, read-only;
  - the parallel audit's REPORT on `origin/audit/draft24-cold-pre-rc1` (report only), as you asked.
- **Hygiene disclosure:**
  - One early `git grep -n maturity` ran without a `*.py` exclusion. It printed 12 lines of `conformance/traces-regtest/run_traces_regtest.py`, all comments about Namecoin name maturity.
  - I used none of them for any conclusion, and every later search excluded `*.py`.
- `git status` shows only `?? audit-artifacts/`, and HEAD is unchanged.

**Method**
- Every check is a script in my work dir, with its `.log` alongside.
- **Determinism:** all 16 scripts give byte-identical output under 4 runs each:
  - 2 runs under `python -I`, which ignores `PYTHONHASHSEED`, so each run gets a random hash seed;
  - 1 run each with `PYTHONHASHSEED=7` and `=99` under `-P -s`.
  - `determinism_rerun.log` supersedes two entries in `determinism.log`. `repo_counts_d24.py` had printed unsorted sets, and `check_adr_index.py` had 3 parser false positives; both were fixed and re-run.
- **ADR Decision sweep:** 4 parallel clean-room sub-reviews.
  - Coverage: ADR-001–010; ADR-011–018 + 022 + 036; ADR-019–021 + 023–028; and ADR-029–035 + 037 + 038.
  - Together they checked about 963 atomic claims (177 / 244 / 272 / 270).
  - Each compared every Decision bullet with the HEAD corpus, starting with the areas draft.24 changed. They used `diff_words.py 945e99c 58ab5b5` for word-level diffs.
  - I re-verified every contradiction counted below against both anchors, the draft.23 text and the vectors. Candidates I could not confirm as definitive are in §5.
- **CommonMark checks:**
  - I wrote my own scanner from the spec, `cm_inline.py`, and self-tested it on CommonMark example `` `foo\`bar` ``.
  - I cross-checked it with pandoc 3.7.0.2 (`-f gfm`) and with markdown-it-py 3.0.0 (system Python, CommonMark preset).

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Status and Version headers | `check_status_headers.py` | • `Status: decided` on 13 of 14 normative `.md` files: CONFORMANCE, SPEC-00..07, the 3 decided PROFILEs, RUNNERS. OPEN-QUESTIONS has no Status line. <br>• `Version: 1.0.0-draft.24` on 14/14 files, each exactly once (the §4.1 `count==1` rule). <br>• RUNNERS:1 tag is `` (`v1.0.0-draft.24`) ``. <br>• README suite table: Status and Maturity match the headers for 8/8 SPECs. profiles/README: 3/3. <br>• Each `open` in the 5 SPEC Status parentheticals maps to an open OQ (OQ-001/002/003/004, OPEN-QUESTIONS §3). <br>• All 12 `profiles/drafts` are `exploratory-draft (non-normative)` and target draft.24. <br>• `git grep` finds no leftover "Status: draft" or "pending" prose. |
| D24-FIX-03 flip | `repo_counts_d24.py` | Exactly 9 files changed from `draft` to `decided`: CONFORMANCE and SPEC-00..07. |
| CONFORMANCE as twelfth decided doc | same | • Decided headers: CONFORMANCE + 8 SPECs + 3 PROFILEs = 12; with RUNNERS, 13. <br>• `floor.json` `min_normative_docs: 11` counts only the SPECs and PROFILEs. <br>• This is consistent; not a defect. |
| OPEN-QUESTIONS parse | `check_open_questions.py` | • Open (6): OQ-001/002/003/004/007 → `post-1.0`; OQ-006 → `chain-tested`. <br>• Decided constants (6): OQ-010..015. Closed: OQ-005. <br>• Open rows that block `v1.0.0` or `rc1`: **0**. The only `Blocks: rc1` item is the rc1-gate blockquote at OQ:21, outside the table. <br>• No Evidence/Maturity header claims `chain-tested`. The tree has no mainnet or fee-competition evidence. <br>• SPEC-00:121 gates `v1.0.0` on `dual-impl`. CONFORMANCE:69 and SPEC-00:120 state the same `chain-tested` bar. |
| Governance parity (draft.23 G-05, P1–P6) | `check_governance_parity.py` | All 6 now agree: <br>• which digests must stay identical at promotion; <br>• what forces rc(N+1); <br>• the editorial-errata carve-out; <br>• "crypto and JSON stacks"; <br>• fee competition; <br>• the precedence clauses (SPEC-00:114, decisions/README:9 and the 38 ADR boilerplates), which all name the 41-file corpus. |
| Goldens (item 3) | `poc_conformance41_codespans.py` | • `0895f8d5…`, `667bcef1…`, mini-golden `34687cd6…` and the RUNNERS example `d9c2c214…` all reproduce. <br>• They reproduce only under the raw-intent reading: `\`` is a backtick, `\n` is LF, and there is a trailing LF. <br>• 5 alternative readings all fail: backslashes kept, trailing LF dropped, or `\n` taken literally. |
| §4.1 normalization can be implemented from the text | `poc_maturity_header_freeze.py` (functions), plus an inline re-run at `945e99c` | • My implementation gives draft.24 `normative_content_sha256` = `0f0a264802b6…f167df`, equal to your value. <br>• The same code on draft.23 gives `ccd82c0ef3f9…db7b`, equal to draft.23's gate value. <br>• Raw `normative_tree_sha256` = `0b9d827c…`. <br>• Every normative file has exactly 1 release label (RUNNERS has 2), and none remain after normalization. |
| Local links (item 5) | `check_links.py` (adapted from draft.23) | • 75 tracked `.md` files (74 plus `archive/rule-inventory.md`). <br>• 544 links: 537 local, 7 external; 8 local links carry a fragment. <br>• 0 missing targets, 0 escaping the repo, 0 untracked, 0 bad anchors, 0 line anchors, 0 bad JSON pointers. <br>• The parallel audit counts 536 local links (a counting-method difference); both find 0 broken. |
| ADR index vs headers | `check_adr_index.py` | • 38 index rows ↔ 38 files; each Timeline equals its ADR's History endpoints (38/38). <br>• All 6 chapter ranges are correct, all 38 Status lines are `Accepted (v1.0)`, and every index badge matches its ADR. <br>• 0 "Normative Anchors" lines cite a file outside the 41-file corpus. <br>• SL-ARTF ranges are correct: ADR-027 → 005..006 and ADR-028 → 001..004, matching PROFILE-artifact lines 16/17/21/32/48/86. <br>• `D17-H10` occurs 0 times. No ADR needs a superseded marker. |
| D24-FIX-17's named fixes | inline greps | All 4 hold: <br>• ADR-021:33 = SPEC-04:257. <br>• ADR-021:38 = SPEC-02:69/:137. <br>• ADR-037:31 = SPEC-02:68/:297 and CONFORMANCE:53. <br>• ADR-037:32 says "**111**", matching `observed-traces.json`. |
| Published counts | `repo_counts_d24.py` | **104 of 107** claims hold. Corpus and registry counts: <br>• 38 ADRs; 10 registries; 15+2 schemas. <br>• 41 files, equal to the §4.1 list and ASCII-sorted. <br>• 39 object types, all present as `"type"` in vectors. <br>• 90 refusal codes, 90/90 in both the matrix and the NDJSON. <br>• 7 actions, 5 schemes, 25 roles, 9 service types, 7 predicates. <br>• 7 allowed locator schemes; `mti_v1` includes `hash160`. <br>• 123 SL-* rule IDs, exactly the rule-inventory set. <br><br>Vectors and NDJSON: <br>• matrix: 90 cases (85/2/1/1/1) across 15 runners. <br>• security suite: 2,891 cases (2215/255/119/113/98/91), 43 runners, 2,047 REFUSE, 94.15 MiB. <br>• 78 `d24-*` cases, plus 3 renamed ids. <br>• NDJSON: 3,414 rows, `7e6c63f7…`, all `ok:true`. <br><br>Regtest evidence: <br>• 111+4 verdicts; 9 traces; 19/19 actions; 78 txs. <br>• tip 1375; 1411.45 s; 9-method whitelist; 21+21 hashes; `op_nop_raw_tx_hex` present. <br>• SHA256SUMS 2/2; the p2a tree `2e513a72…` is unchanged. <br><br>`floor.json` and mutation figures: <br>• mutation sites 1493/950/464/1127, 511/186/333/248 and 39/64/77, which sum to 5,492. <br>• floors 79.2 and 26.4; minimum check counts 508/3008/19628. <br>• all 10 vectors-only percentages; per-mode sums 3214 and 344. <br><br>CHANGELOG line references and text spot-checks: <br>• :631, :2799, and :1926/:2024/:2421/:2603/:2645 (all `allow_malformed_chain`). <br>• `5cf112c0`/`f7ae9a83` are in RUNNERS. <br>• SPEC-05:24 has the 29-party note; SPEC-05:139 has `custody_broken`; SPEC-03:43 has `names._`; CONFORMANCE:78 has `floor.json`. <br>• the attestation payload has 11 fields; all vector labels are draft.24. <br><br>The 3 mismatches → G-02 D1, G-08(b) and G-08(c). "85 direct trace checks" is tool-internal and cannot be checked statically (the NDJSON has 25 trace rows). |
| CHANGELOG traceability | `poc_changelog_r23_traceability.py` | • 62 of 63 R23-6 BLK/H/M/L IDs are cited by a D24-FIX or deferred bullet. <br>• All 42 R23-3 F-IDs are cited; F-41 is cited through its sub-IDs NEW-S4-*/H4-*. <br>• D24-FIX-01..22 are all present. <br>• The one missing ID → G-08(d). |
| GUIDE-01 (item 7) | manual read, `poc_guide01_promotion_text.py` | • Header is `1.0.0-draft.24`, "Informative Implementation Guide (non-normative)". <br>• Reading it against the draft.24 changes found no contradiction, except the stale statement-head wording at :101, which echoes G-03. |
| SPEC-05:24 (draft.23 L-10) | inline | The operational sizing note is present: 29 full 32-key parties fit in 65,536 B. |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| G-01 | HIGH | SPEC-06:69's `agent/session` checkpoint/halt debit rules contradict `registry/constraints.json` and PROFILE-agent. Draft.24 (F-42/M-11) changed only the registry and profile. Following SPEC-06 fails a canonical row. | `SPEC-06:69`; `registry/constraints.json:75`, `:87`; `PROFILE-agent-v1.md:106`; `SPEC-00:113`; vec `security-conformance.json:2884` |
| G-02 | MEDIUM | 9 ADR *Decision* statements contradict the draft.24 corpus, so D24-FIX-17's "Fixed all contradicting ADR Decision lines" does not hold. | ADR-007:31 (×2), ADR-011:37, ADR-020:30, ADR-023:32, ADR-025:27, ADR-026:35, ADR-027:31, ADR-032:33 |
| G-03 | MEDIUM | RUNNERS.md (normative) and one schema description keep two draft.23 rules that draft.24 changed in SPEC-03/06/07: statement-head keying and the migration watermark. No vector discriminates. | `SPEC-03:102` vs `RUNNERS:178`, `:217`, `invocation.schema.json:1000`; `SPEC-07:43`/`SPEC-06:212` vs `RUNNERS:267` |
| G-04 | LOW | CONFORMANCE §4.1 puts `\`` inside single-backtick code spans, which CommonMark/GFM break. D24-FIX-19's "Fixed … backticks" only partly holds. Related: two GFM table rows split normative code spans. | `CONFORMANCE.md:87`, `:88`, `:94`, `:97`; `CHANGELOG.md:28`; `SPEC-01:35`, `:47` |
| G-05 | LOW | Left over from draft.23 H-2: the 11 `Evidence / Maturity` headers stay `prose`/`vectors`, and label-only promotion cannot update them. | `SPEC-00:116`, `:119`, `:121`; `CONFORMANCE.md:70`, `:86-91` |
| G-06 | LOW | The promotion gate is published as failing closed on a missing GUIDE-01 bump, but no normative promotion text requires the bump. CONFORMANCE says informative-guide edits MAY land. | `CONFORMANCE.md:70`; `SPEC-00:121`; `CHANGELOG.md:7`, `:28`; `README.md:5` |
| G-07 | LOW | The clean-room reader allowlist is enumerated two different ways again: `floor.json` was added only at CONFORMANCE:78. This regresses draft.23 L-9. | `CONFORMANCE.md:64`, `:78`; `OPEN-QUESTIONS.md:21`; `RUNNERS.md:8` |
| G-08 | LOW | Published wording has drifted from the repo: the OQ-006 headline, "12 forbidden schemes", "23 draft iterations", the uncited R23-6 M-4, and the D24-FIX-13 vector location. | `README.md:4`, `:76`; `CHANGELOG.md:7`, `:22`; `release.yml:406`; `decisions/README.md:7` |

### G-01 (HIGH): SPEC-06:69 debit rules contradict the registry and PROFILE-agent

**Anchors**

| Location | Text | Draft.23 |
|---|---|---|
| `spec/SPEC-06-grants-and-delegation.md:69` | "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == "starts"`, else `1`" and "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent" | Both clauses byte-identical (draft.24 edited other parts of this line, for R8.5) |
| `registry/constraints.json:75` (count) | "0 if (action == 'agent/session' and unit == 'starts' and arguments.get('op') == 'halt') else 1" | Read `in ('checkpoint', 'halt')` |
| `registry/constraints.json:87` (duration) | "0 if (action == 'agent/session' and arguments.get('op') == 'halt') else parse_uint64_str(…) — missing argument on non-halt ops refuses fail-closed QUOTA_EXCEEDED" | Had no halt exception |
| `profiles/PROFILE-agent-v1.md:106` | "(`op = "start"` and `op = "checkpoint"`) reserve `1` unit … emergency `agent/session` with `op = "halt"` reserves **`0`** units on BOTH `seallink/count` (`unit = "starts"`) AND `seallink/duration`" | checkpoint/halt reserved 0 |
| `spec/SPEC-00-architecture.md:113` | "If prose, schemas, registries, and test vectors disagree, the specification release is defective." | — |

`decisions/ADR-030:33` repeats the stale SPEC-06 rule.

**Scenario.** Vector `security-conformance.json:2884`, `d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered` (NDJSON row 3189, ADMIT).

Quotas: `seallink/duration` 100 s and `seallink/count` `starts` 2.

| Step | Vector expects | SPEC-06:69 gives | Registry/PROFILE gives |
|---|---|---|---|
| `start` (`max_wall_sec` 100) | ADMIT | ADMIT | ADMIT |
| `halt` (no `max_wall_sec`) | ADMIT | **REFUSE `QUOTA_EXCEEDED`** ("failing closed if absent") | ADMIT |
| `checkpoint` (no `max_wall_sec`) | REFUSE `QUOTA_EXCEEDED` | REFUSE `QUOTA_EXCEEDED` | REFUSE `QUOTA_EXCEEDED` |

- A runner built from SPEC-06 cannot reproduce this row. The registry/profile reading reproduces all 3 steps.
- No other normative text, in RUNNERS or CONFORMANCE, settles the halt/checkpoint debit.

**Rating note.** I rate this HIGH, following the draft.23 calibration for text-vs-canonical-row conflicts (e.g. H-7).
- A reader who treats the registry's `reserve_formula` as the source of truth reaches the canonical result. SPEC-06:69 itself cites `registry/constraints.json`.
- On a strict reading it meets the brief's BLOCKER wording, so please calibrate.
- Cross-slice: E.

**PoC:** `poc_session_halt_checkpoint_debit.py`

```
RESULT: CONFIRMED SPEC-06:69 (debit clauses unchanged since draft.23) contradicts registry/constraints.json:75/:87 and PROFILE-agent-v1.md:106 (changed in draft.24); following SPEC-06:69 fails canonical vector d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered at step(s) [1] (halt without max_wall_sec -> QUOTA_EXCEEDED instead of ADMIT), while the registry/profile reading reproduces all 3 expected step outcomes
```

**Fix**
- Rewrite the SPEC-06:69 count and duration rules to match the registry:
  - zero debit only for `halt`;
  - a missing duration fails closed only on non-halt ops.
- Update ADR-030:33 to match.
- Add a lint that compares the SPEC-06 binding prose with each `reserve_formula`.

### G-02 (MEDIUM): 9 ADR Decision contradictions (target: zero)

- In every case draft.24 changed the corpus or the vectors underneath, and the ADR line was not edited.
- Severity follows the draft.22/23 M-24 calibration: ADRs are informative, so the corpus prevails.

| # | ADR text (verbatim) | Normative text or data at HEAD | Draft.23 | Credit |
|---|---|---|---|---|
| D1 | ADR-007:31 "12 explicitly forbidden schemes" | `registry/locator-schemes.json` `forbidden_schemes` has **16** (adds `ldaps`, `ssh`, `filesystem`, `view-source`). SPEC-01:235 and SPEC-03:168 list all 16. | 12 | parallel L3 |
| D2 | ADR-007:31 "unrecognized non-forbidden RFC 3986 schemes pass wire validation without auto-fetch" | • SPEC-01:235: "`wss://` appearing in any `LocatorUri` field MUST pass strict `RelayUri` + public-host SSRF validation (NEVER falling through to future-scheme acceptance)". <br>• `wss` is neither allowed nor forbidden. <br>• Vector `constraints-and-schemas.json:3303` `d24-locator-wss-ssrf-private` expects `WIRE_STRING`. | no such rule | — |
| D3 | ADR-023:32 "Verifiers accept `0x0b` strictly when `registration_height <= h_c <= confirmed_height`; out-of-range `0x0b` frames refuse forward-only (`CHAIN_FRAME_INVALID`; Tier-2 `TICKET_PROOF_INVALID`)" | • SPEC-02:153: after a custody break, `h_c < current_h_seg` is "strictly inert evaluated BEFORE `h_c < registration_height` (… NEVER refusing `CHAIN_FRAME_INVALID` / `TICKET_PROOF_INVALID` even when `h_c < registration_height <= current_h_seg`!)". <br>• Vector `security-conformance.json:2843` `d24-fix07-f13-0x0b-hc-lt-regh-post-break-inert-admit` expects ADMIT. | SPEC-02:268 and PROF-A:71 had the ADR's bound | parallel L2 |
| D4 | ADR-027:31 "(so `0x0b` enforces `registration_height <= h_c <= update_height`, …)" | Same as D3; also PROFILE-artifact-v1:71. | same | parallel L2 |
| D5 | ADR-026:35 "carrying the 10 required closed fields (`log_id`, … `denials_root`)" | • `schemas/log.schema.json` `TrustedEpochAnchor.required` has **12** (adds `checkpoints_root`, `log_root_height`). <br>• SPEC-05:156: "(including required `checkpoints_root` and `log_root_height`)". | 10 | parallel L1 |
| D6 | ADR-011:37 "`allowed_origins` restricted exclusively to valid native custom app schemes such as `android:apk-key-hash:...` / `ios:bundle-id:...` and explicitly banning `https://`, `http://`, `file:`, `javascript:`, `data:`, `vbscript:`, and whitespace" | • SPEC-01:92: "strictly matching an allowlisted native prefix (`android:apk-key-hash:<non-empty>` or `ios:bundle-id:<non-empty>` …; **every other scheme** … STRICTLY FORBIDDEN". <br>• Vector `wire-jcs-and-hashes.json:1740` `native-origin-unknown-prefix-refuse` (`myapp:custom-origin`) expects `expected_valid: false`. | open "e.g." list plus a denylist | — |
| D7 | ADR-020:30 "`contested_burned` is reserved strictly for on-chain UTXO/script structural defects" | • SPEC-04:130 adds "(plus ineligible `0x0f retain_active` carry-over at `eff_h(R + 1)` … including when a durable `SEAL_SPENT` closure left by an evicted halt exists …)"; also SPEC-04:161. <br>• Vector `security-conformance.json:2775` expects slot 1 `contested_burned` from a closure that exists only in the journal. | no exception | — |
| D8 | ADR-025:27 "or under the authorizing party's `signing_policy` (or ward `guardian_approvals[]`) for party branches" | SPEC-05:72: "under an autonomous party's live `link.grant` policy (matching `party.signing_policy` or — for a named party whose `link.grant` rotated — its live rotated `link.grant`, … refusing retired keys via `NAME_ROLE_CHANGED`/`WIRE_SIGNATURE` …; or for an emancipated adult party … its live `effective_binding` `link.grant` policy" | "under an autonomous party's `signing_policy`" | — |
| D9 | ADR-032:33 "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos` anti-replay" | SPEC-07:43 and SPEC-06:212 key it per `(holder_name, holder_registration, service_type, label, source_name, source_registration)`. | 4-tuple | parallel M2 (ADR part) |

**Effect on an implementer who follows these ADRs**
- **D2, D6:** admits inputs that the corpus and the vectors refuse.
- **D3, D4:** refuses `CHAIN_FRAME_INVALID` where the canonical result is ADMIT.
- **D5:** builds trust anchors that fail the closed schema.
- **D7–D9:** diverges on contested guardian slots, on who may sign a contract termination, and on migration replay.

All 9 sit in areas draft.24 changed: SSRF (D1, D2), WebAuthn (D6), the trusted epoch anchor (D5), post-break `0x0b` (D3, D4), guardianship (D7), contracts (D8) and migration (D9).

**PoC:** `poc_adr_decision_d24.py` (with `adr_extra_items.py`)

```
RESULT: CONFIRMED 9 ADR Decision-section contradiction(s) with the draft.24 corpus: D1 …ADR-007…:31; D2 …ADR-007…:31; D3 …ADR-023…:32; D4 …ADR-027…:31; D5 …ADR-026…:35; D6 …ADR-011…:37; D7 …ADR-020…:30; D8 …ADR-025…:27; D9 …ADR-032…:33
```

**Fix: rewrite each line to the HEAD rule**
- **D1:** "16 … (registry list)".
- **D2:** add the `wss://` → `RelayUri` carve-out.
- **D3, D4:** add "except a post-custody-break `h_c < current_h_seg`, which is inert".
- **D5:** "12 required".
- **D6:** "closed two-prefix allowlist".
- **D7:** add the `retain_active` carry-over.
- **D8:** "live (possibly rotated) `link.grant` / `effective_binding`".
- **D9:** use the 6-tuple.
- Then add a CI check that flags ADR Decision lines whose cited SPEC section, registry or schema changed in the same release.

### G-03 (MEDIUM): RUNNERS.md and a schema description lag two draft.24 SPEC changes

**(a) statement-head anti-rollback (D24-FIX-12 / F-30)**
- **New rule, `SPEC-03:102` (draft.24):** heads are keyed per `(issuer.name, issuer.registration, statement_kind, scope_key)`. The verifier tracks a head per signer class AND the latest head across both classes.
  - "a **`device`** statement MUST satisfy `seq >= max(prev_device_seq, prev_role_seq)`".
  - A `role` statement at equal `seq` "MUST equal the latest committed head".
- **Old rule:** draft.23 SPEC-03:102 keyed heads per `(…, signer_class, scope_key)`.
- **Still stating the old rule:**
  - `vectors/RUNNERS.md:178`: "`statement-head` monotonic `seq` per `(issuer, statement_kind, signer_class, scope_key)` (`MANIFEST_ROLLBACK`)".
  - `RUNNERS.md:217`: "monotonic `seq` per `signer_class`".
  - `schemas/invocation.schema.json:1000`, description: "per (issuer_name, issuer_registration, statement_kind, signer_class, scope_key)".
- **Informative echoes:** ADR-022:32/:36 and GUIDE-01:101.

**(b) migration watermark (D24-FIX-12 / F-32)**
- `SPEC-07:43` and `SPEC-06:212` use the 6-tuple `(holder_name, holder_registration, service_type, label, source_name, source_registration)`.
- `RUNNERS.md:267` still says "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos`".
- This is the parallel audit's M2; I confirmed it independently.

**Scenarios**

| Case | RUNNERS rule | SPEC rule |
|---|---|---|
| (a) S1: role `seq=10` committed, then device `seq=5` | ADMIT | REFUSE `MANIFEST_ROLLBACK` |
| (a) S2: role 5 (A), then device 7 (B), then role 5 (A) re-presented | ADMIT | REFUSE `MANIFEST_ROLLBACK` |
| (b) holder or source name re-registered, same label | refuses on the old watermark | admits (fresh key) |

**Vector scan**
- 4 cases have 2 or more statement steps; none of them discriminates. No vector seeds a `statement-head` entry.
- 10 migration cases carry registrations; none of them discriminates.
- So neither new MUST has a negative vector, and a runner built from RUNNERS passes every vector.

**PoC:** `poc_statement_head_crossclass.py`

```
RESULT: CONFIRMED SPEC-03:102 (draft.24) imposes a cross-class statement-head rule while RUNNERS.md:178/:217 and the invocation.schema.json statement-head description keep the draft.23 per-signer_class rule; 2/2 scenarios diverge (RUNNERS ADMIT vs SPEC-03 REFUSE MANIFEST_ROLLBACK) and 0 vectors discriminate; sibling: RUNNERS.md:[267] keeps the draft.23 4-tuple migration watermark vs the 6-tuple of SPEC-07:43/SPEC-06:212 (0 discriminating vectors)
```

**Fix**
- Update RUNNERS:178, :217 and :267, and the schema description.
- Add negative vectors for:
  - a device `seq` below the role watermark;
  - a role statement at equal `seq` whose id is not the latest head;
  - a re-registered holder or source.

**Related lag, not counted:** CONFORMANCE.md:30 is unchanged since draft.23.
- It lists only "closed/superseded/active" bearer-token reuse; SPEC-06:187 now adds "expired-but-unclosed".
- It says "plus mirrored `session`"; SPEC-06:195 now also debits session quotas "even when the matched capability itself declares no quotas".

### G-04 (LOW): CONFORMANCE §4.1 code spans break under CommonMark/GFM

This confirms parallel-audit L4, with the correction noted above.

**Anchors**
- `CONFORMANCE.md:87`: "replace the single header line `- **Version:** \`<bare>\`` with `- **Version:** \`<RELEASE_VERSION>\``".
- `:88` uses the same construction; `:94` and `:97` are the worked examples.
- That is 20 `\`` sequences across 4 lines.
- CommonMark §6.1/§6.3 (GFM is identical) says backslash escapes do not work inside code spans. Spec example: `` `foo\`bar` `` renders as `<code>foo\</code>bar\``.

**What a reader sees** (my scanner, confirmed by pandoc `-f gfm`)
- The first span ends at `- **Version:** \`, so a backslash shows.
- On lines 87 and 88, `<bare>` falls outside code and parses as a raw HTML open tag, so readers never see the placeholder.
- "with" and "->" render as code, and `**Version:**` renders as bold.
- On :94 and :97, the digests `0895f8d5…` and `d9c2c214…` render outside code.
- **Correction:** `<RELEASE_VERSION>` and `<RELEASE_TAG>` contain `_`, which CommonMark tag names do not allow, so they render as literal text. Only `<bare>`, where it falls outside a code span, parses as HTML.

**Claim check**
- `CHANGELOG.md:28` (D24-FIX-19) says "Fixed `CONFORMANCE.md §4.1` backticks/spacing".
- Only the RUNNERS line-1 rule was converted to a double-backtick span (`` (`v<bare>`) ``).
- Line :97 is new in draft.24 and repeats the broken pattern; so does CHANGELOG:12.

**Related defect (table pipes):** GFM splits table cells before parsing inline code, so an unescaped `|` inside a code span breaks the cell.
- `SPEC-01:35`: the `uint64_str` regex `^(0|[1-9][0-9]{0,19})$` (SL-WIRE-008).
- `SPEC-01:47`: `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)`.

**Backslashes that are intended (not stray)**
- 7 code spans that deliberately show `\` or `\\`.
- 8 LaTeX math backslashes (`$…\le…$`): SPEC-01:193 ×6, SPEC-03:71, SPEC-05:161.
- No `\|` appears in a code span outside a table.

**Impact.** The raw bytes are unambiguous, and the goldens reproduce uniquely under the raw-intent reading (§2). The normative text as rendered on GitHub, or by any CommonMark renderer, is garbled.

**PoC:** `poc_conformance41_codespans.py`

```
RESULT: CONFIRMED 4 CONFORMANCE.md §4.1 lines (87, 88, 94, 97) put \` inside single-backtick code spans; CommonMark/GFM end the span at the first \` (visible backslash, '<bare>' parsed as raw HTML on lines [87, 88], digests rendered outside code); raw-intent text still yields 34687cd6.../d9c2c214... uniquely
```

**Fix**
- Use double-backtick spans (``` `` - **Version:** `<bare>` `` ```) or fenced byte examples.
- Escape `|` as `\|` in the two SPEC-01 table cells.
- These are byte changes to the 41 normative files, so they must land before rc1.

### G-05 (LOW): Evidence/Maturity headers frozen at pre-dual-impl values

This is what remains of draft.23 H-2.

**Anchors**
- The 11 headers: SPEC-00 says `prose`; SPEC-01..07 and the 3 PROFILEs say `vectors`.
- `SPEC-00:116`: "Each specification document independently tracks its empirical maturity".
- `SPEC-00:119`: `dual-impl` is "required by the `v1.0.0-rc1` release gate".
- `CONFORMANCE.md:70` and `:86-91`: promotion changes only the label set — the Version lines, the RUNNERS tag, the registry `version` and the schema `$id`/`$ref`. The set includes no Evidence/Maturity or Status line.

**Scenario**
1. rc1 is cut from this text, and Go and Rust pass the gate, which certifies dual-impl.
2. `v1.0.0` is promoted from rc1. It still says `vectors`/`prose`.
3. Editing any maturity header changes `normative_content_sha256`. Under my §4.1 implementation, flipping SPEC-01 to `dual-impl` turns `0f0a2648…` into `de87614d…`. That forces rc(N+1).

D24-FIX-03 fixed the Status and OQ-006 parts of H-2, but not this part.

**PoC:** `poc_maturity_header_freeze.py`

```
RESULT: CONFIRMED 11/11 Evidence/Maturity headers are pre-dual-impl (`prose`/`vectors`), are outside the §4.1 label set, and changing one changes normative_content_sha256 (forces rc(N+1)); …
```

**Fix:** either have the RC declare the maturity its gate certifies (`dual-impl`) before rc1, or add the Evidence/Maturity line to the §4.1 label set with a closed set of values.

### G-06 (LOW): The GUIDE-01 promotion requirement exists only in published claims

**Anchors**
- **The claims.** These say the promotion gate fails closed on a missing GUIDE-01 bump:
  - `CHANGELOG.md:7`: "while rejecting … missing `GUIDE-01` bump".
  - `CHANGELOG.md:28`: "… promotion self-test verifying `GUIDE-01` bump".
  - `README.md:5`: "dry-run covering … `GUIDE-01`".
- **The normative text.** Neither promotion clause mentions GUIDE-01 or `guides/`:
  - `CONFORMANCE.md:70` lists what the gate proves byte-identical: the label fields of the 41 files, `vectors/*.json`, `SHA256SUMS` plus the files it lists, tracked `tools/*.py`, and five digests. GUIDE-01 is not in the list.
  - `SPEC-00:121`.
- `CONFORMANCE.md:70` also says "Strictly non-normative editorial errata (informative guides, …) MAY land before `v1.0.0`".

**Scenario**
- A release manager follows CONFORMANCE §4 and changes only the label fields in the 41 files.
- Per the published claims, the gate rejects the promotion because GUIDE-01 was not bumped.
- The text makes the edit optional (MAY); the gate makes it mandatory.
- I did not read the gate code (clean-room), so the rejection is the published claim, not something I observed. You or a white-box slice can confirm it with `verify_rc1_gate.py --self-test`.

**PoC:** `poc_guide01_promotion_text.py`

```
RESULT: CONFIRMED the promotion gate is published as failing closed on a missing GUIDE-01 bump (CHANGELOG.md:7, CHANGELOG.md:28, README.md:5) but no normative promotion text requires it; CONFORMANCE.md:70 lists the compared inputs without GUIDE-01 and makes informative-guide edits optional (MAY)
```

**Fix:** either state the GUIDE-01 label rule in CONFORMANCE §4/§4.1, or remove the rule from the gate and the claims.

### G-07 (LOW): The clean-room reader allowlist is enumerated two ways again

**Anchors**
- Only CONFORMANCE.md:78 names `conformance/floor.json`; draft.24 added it there.
- `CONFORMANCE.md:64`, `OPEN-QUESTIONS.md:21` and `RUNNERS.md:8` still name only `vectors/*.json` and `SHA256SUMS`.
- At draft.23 all four places agreed (L-9 was FIXED).

**PoC:** `poc_cleanroom_allowlist.py`

```
RESULT: CONFIRMED 2 different clean-room allowlist enumerations; `conformance/floor.json` appears only at ['CONFORMANCE.md:78 (§4.1 reader allowlist)']
```

**Fix:** define the allowlist once, in §4.1 item 1, and have the other three places cite it.

### G-08 (LOW): Published wording has drifted from the repo

**(a) OQ-006 headline**
- The headlines say "`OQ-006 -> chain-tested`" (`README.md:4`, `CHANGELOG.md:7`, and the release notes at `release.yml:406`) and "`OQ-006: chain-tested`" (`CHANGELOG.md:7`).
- The table row (`OPEN-QUESTIONS.md:16`) says Status `open` and Blocks `chain-tested`, and that mainnet propagation is still required "before `chain-tested` maturity".
- The Blocks column mixes release horizons (`post-1.0`, 5 rows) with a maturity stage (`chain-tested`, 1 row).
- The draft.24 Go peer read this as "records chain-tested maturity". No text records that; the wording invites the misreading.

**(b) Forbidden-scheme count:** `README.md:76` says "12 forbidden schemes"; the registry has 16.

**(c) Iteration count:** `decisions/README.md:7` says "**23 draft iterations**". The baseline is `1.0.0-draft.24` (`decisions/README.md:3`), and README.md:24 says "`draft.1`–`draft.24`".

**(d) Traceability**
- CHANGELOG:7 claims "strict 1-to-1 `D24-FIX-01`–`D24-FIX-22` traceability" and 100% closure of R23-6.
- R23-6 **M-4** (the default for an omitted top-level `chain_scope`) is cited by no draft.24 bullet. Its fix is present (RUNNERS:80/:96).

**(e) Vector location**
- `CHANGELOG.md:22` (D24-FIX-13) says it "added all wire/CBOR/FIDO2/SSRF vectors to `vectors/wire-jcs-and-hashes.json`".
- The 34 `d24-locator-*`, `transport-binding` and `card-transport` SSRF vectors are in `constraints-and-schemas.json`; none are in `wire-jcs-and-hashes.json`.

**PoCs**
- `poc_published_claims_d24.py`: `RESULT: CONFIRMED 5/5 published-wording drifts hold: a, b, c, d, e`
- Supporting: `check_open_questions.py`, `repo_counts_d24.py`, `poc_changelog_r23_traceability.py`.

**Fix:**
- Rephrase the headline as "OQ-006 re-scoped: Blocks `chain-tested` (not `v1.0.0`)".
- Use the registry count, say "24 draft iterations", cite M-4, and correct the vector location.

## 4. Prior-finding regression

| Draft.23 ID | Status at draft.24 | Evidence |
|---|---|---|
| G-01 / REPORT **H-2** (label-only promotion metadata) | **PARTLY** | Status is `decided` on 13/14, and OQ-006 Blocks `chain-tested` (0 OQ rows block `v1.0.0`). The `Evidence / Maturity` part is not addressed → G-05. |
| G-02 / REPORT **M-24** (3 ADR lines) | **FIXED** for those 3 lines | • ADR-021:33 now matches SPEC-04:257. <br>• The draft.23 ADR-037:30 claim (now :31) matches SPEC-02:68/:297. <br>• The draft.23 ADR-037:31 claim (now :32) says 111. <br>• **9 new contradictions** → G-02. |
| G-03(a) / L-20: Timeline ≠ History (15/38) | **FIXED** | 38/38 consistent. |
| G-03(b): ADR-019 badge | **FIXED** | README:69 now says `Deferred to v2 / SLIP`. |
| G-03(c): non-normative files in "Normative Anchors" | **FIXED** | 0 outside the corpus. They moved to "Informative / Evidence Refs" in ADR-005/017/034/037/038. |
| G-03(d): SL-ARTF range | **FIXED** | ADR-027 now cites 005..006 and ADR-028 cites 001..004. |
| G-03(e): `D17-H10` | **FIXED** | 0 occurrences; now `D17-H18`. |
| G-04 / REPORT **L-7** (traceability) | **N/A (deferred by design)** | The draft.23 wording was kept verbatim. Draft.24's own claim nearly holds (62/63 R23-6 IDs and 42/42 R23-3 IDs cited) → G-08(d). |
| G-05 / L-20: governance residue P1–P6 | **FIXED** | 6/6 (`check_governance_parity.py`). |
| G-06(a): `mti_v1` list omits `hash160` | **FIXED** | README:77 now lists it. |
| G-06(b): "4-mode across the adapter" | **FIXED** | README:5/:88/:111, the ADR-038 title and line :32, and decisions/README:109 now say 4-mode (verifier, ref) / 3-mode (adapter). |
| REPORT **L-10** (32-party contract cap) | **FIXED (documented limit)** | SPEC-05:24 sizing note: 29 full 32-key parties. |
| REPORT **L-20** (umbrella) | **FIXED** except where noted above | — |
| REPORT **M-1** (§4.1 text vs gate) | **FIXED** in the text; rendering residue → G-04 | • The RUNNERS rule now keeps the backticks. <br>• The schema rule covers both compact and pretty-printed JSON. <br>• A clean-room implementation reproduces `0f0a2648…`, and `ccd82c0e…` at 945e99c. |
| Earlier **L-9** (corpus enumerations) | **REGRESSED** → G-07 | `floor.json` was added at only 1 of the 4 places. |
| Draft.23 G notes N-1, N-2 | **FIXED** | • N-1: same as M-1. <br>• N-2: SPEC-02:68/:297, CONFORMANCE:53 and ADR-037:31 now agree on `absent_from_utxo` vs `CHAIN_UNHEALTHY`. |
| Draft.23 G notes N-6, N-8, N-9, N-10 | not re-checked | N-6 concerns the published bundle, which I did not download; N-10 concerns site anchors (lead ops). |

**Your requests (parallel audit on `origin/audit/draft24-cold-pre-rc1`)**
- **L1:** CONFIRMED → G-02 D5.
- **L2:** CONFIRMED → G-02 D3, D4.
- **L3:** CONFIRMED → G-02 D1; README:76 → G-08(b).
- **L4:** CONFIRMED with a correction → G-04.
- **CONFORMANCE as twelfth decided document:** verified (§2).
- **OQ-006 open and blocking only `chain-tested`:** verified.
- **Go peer note:** a misreading → G-08(a).

## 5. Notes (unconfirmed or borderline; not counted)

**N-1. Floor monotonicity**
- `conformance/floor.json` calls its values "Minimum monotonic conformance floors", and ADR-038:44 says floors are "never lowered without an explicit breaking-cleanup justification documented in `CHANGELOG.md`".
- Draft.24 lowered several values:

  | `floor.json` key | draft.23 | draft.24 |
  |---|---|---|
  | vectors-only verifier `all` | 83.0 | 79.2 |
  | vectors-only verifier `boundary` | 91.0 | 83.8 |
  | vectors-only verifier `logic` | 85.2 | 80.9 |
  | vectors-only verifier `wrong-code` | 87.0 | 83.8 |
  | vectors-only verifier `refusal-return` | 76.2 | 73.5 |
  | vectors-only ref `boundary` | 30.5 | 29.5 |
  | `mutation_min_sites.ref.logic` | 249 | 248 |

- CHANGELOG:7 records only the overall "calibrated floor `>= 79.2%`" and "+253 new hardening sites".
- Not counted, because CONFORMANCE:63 only requires that calibration changes be recorded.

**N-2. `chain-tested` cannot be reached clean-room**
- CONFORMANCE:69 and SPEC-00:120 require Go and Rust to run `trace-01`–`trace-09`.
- Traces 05–09 are defined only in implementation code (`run_traces_regtest.py`) and an informative README; no normative file specifies them.
- This matters after v1.0, not for the v1.0 gate.

**N-3. rc1 gate unmet at the tag**
- The OQ:21 rc1 gate (`Blocks: rc1`) is not yet met: no `conformance/independent-verification.json` is tracked. That is expected before rc1.
- The "Unanimous Go+Rust Parity" headline refers to the draft.23 tracks (3,261 rows). The tree holds no draft.24 Go/Rust evidence (3,414 rows).

**N-4. Case names vs expected verdicts (cross-slice A/C/E)**
- Several new `d24-*` ids end in `-refuse` but expect ADMIT at case level (they are multi-step cases):
  - `d24-fix01-bearer-agent-tool-omit-raw-input-refuse`
  - `d24-fix05-warm-ho-interior-ancestor-0x0b-freeze-refuse`
  - `d24-fix12-m10-session-close-clock-skew-refuse`
  - `d24-fix12-m10-session-extend-plus3601-ceiling-refuse`
  - `d24-fix12-f31-session-quotas-cap-enforced-refuse`
- Their per-step expectations should be checked against the text.

**N-5. Borderline ADR items from the sub-reviews**
- Folded into findings: ADR-022:32/:36 (signer-class-partitioned statement-head) → G-03; ADR-030:33 → G-01.
- Not counted:
  - ADR-021:32 says "alien `link.origin`"; SPEC-04:248 says "no `link.origin` at all".
  - ADR-026:35 and ADR-035:31 say warm handovers are "O(1)"; SPEC-05:186 now requires a recursive journal walk (SPEC-05:162 still says O(1) ledger work).
  - ADR-033:28's session-quota and token-reuse lists (the same lag as CONFORMANCE:30).
  - ADR-036:3 dates OQ-012 to draft.19; OPEN-QUESTIONS:31 says "draft.7".
  - ADR-009:31 gives `WIRE_JSON` for trailing bytes; vector `neg-trailing-depth-17-wire-size` expects `WIRE_SIZE`.
  - ADR-007:31 describes an SSRF blocklist; the registry now also has `require_ipv6_global_unicast_cidr: 2000::/3`.
  - ADR-006:29 says `critical_forward_only`; the vector says `forward_only`. The corpus-internal mismatch is the parallel audit's M1.
  - ADR-037:30 says runner schemas are "strictly typed"; there are 241 bare `{"type":"object"}` subschemas.
  - ADR-031:29 on how strict the recovery boundary time is.
  - Implementation identifiers in Decision text (`enforce_origin_if_bound`, `_parse_quota_uint`, `max_hint_txids`).

**N-6. History lines**
- ADR-017/027/028/034 (anchor lines) and ADR-031 (an ID correction) were edited in draft.24 without a draft.24 History entry.
- The index Timeline still equals each History line, so this is not counted.

## 6. Files created

All files are in `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/G-governance-docs/`. Each script has a `.log` next to it.

| Finding | PoC |
|---|---|
| G-01 | `poc_session_halt_checkpoint_debit.py` |
| G-02 | `poc_adr_decision_d24.py` + `adr_extra_items.py` |
| G-03 | `poc_statement_head_crossclass.py` |
| G-04 | `poc_conformance41_codespans.py` (uses `cm_inline.py`) |
| G-05 | `poc_maturity_header_freeze.py` (also holds the clean-room §4.1 digest implementation) |
| G-06 | `poc_guide01_promotion_text.py` |
| G-07 | `poc_cleanroom_allowlist.py` |
| G-08 | `poc_published_claims_d24.py` |

**Check scripts**
- `check_status_headers.py`
- `check_open_questions.py` (also a PoC for G-08(a))
- `check_backslashes.py` (+ `.json`)
- `check_links.py` (+ `.json`)
- `check_adr_index.py` (+ `adr_index.json`)
- `check_governance_parity.py`
- `repo_counts_d24.py`
- `poc_changelog_r23_traceability.py`

**Determinism:** `run_determinism.sh`, `determinism.log`, `determinism_rerun.log`.

**Helper:** `diff_words.py`, a compact word diff built on `git show`.

**Scratch** (`scratch/`)
- word-diff dumps;
- `backslashes_informative.json`;
- `adr-sub1/` … `adr-sub4/`: the clean-room sub-reviews' claim ledgers and scripts.
