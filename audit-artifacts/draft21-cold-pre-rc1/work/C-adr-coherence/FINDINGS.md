# Slice C — ADR coherence vs normative corpus (SealLink `v1.0.0-draft.21`, `bd4e015`)

*(Report from the slice-C auditor, saved by the lead. The sub-agent environment could not write `.md` files. Every item reproduces with `check_adr_claims.py --only C-xx`.)*

**Verdict: the draft.21 claim "synchronized all contradicting ADR *Decision* lines" does NOT hold.**
- 26 contradictions are confirmed: 25 in Decision sections of 21 ADRs, plus 1 in a Consequences section.
- Of the 8 priority ADRs, ADR-005 (1), ADR-027 (2) and ADR-033 (1) contradict in their Decision sections, and ADR-011 has 1 in Consequences.
- ADR-021, ADR-010, ADR-024 and ADR-031 are clean.
- `decisions/` was last touched in `cad57cd` (draft.21 Wave 0). `git log cad57cd..HEAD -- decisions/` is empty, so the Wave 5 live evidence and the Wave 6 D21-FIX-30 builder change were never synced. The D21-FIX-23 keying and the D21-DEC-2 fifth catch-up site landed in spec/ in that same commit without ADR updates.

## 1. Method
- **Corpus:** all 38 ADRs + README read line-by-line. The 8 priority ADRs were reviewed by the slice lead; three sub-reviews covered the other 30, and every reported item was re-verified against the files (quotes, corpus facts, vector/schema evidence).
- **Checks:** each Decision claim was checked against `spec/SPEC-00..07`, `schemas/`, `registry/`, decided `profiles/PROFILE-{agent,artifact,mail}-v1.md`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`, `conformance/schemas/chainview.schema.json` and the `vectors/*.json` data. Published-evidence claims were checked against `CHANGELOG.md` and `observed-traces.json`.
- **Severity policy:** ADRs are explicitly non-normative (`decisions/README.md:4`, `:9`; the disclaimer line 9 of each ADR), and they sit outside the clean-room corpus and `normative_tree_sha256`. Each ADR contradiction is therefore LOW, even where following the ADR would flip a pinned vector or fail open. The false published sync claim is MEDIUM.
- **Scripts:**
  - `xref_check.py`: mechanical cross-references X1–X9, ~1 s.
  - `check_adr_claims.py`: 26 assertions, each verifying both quotes on their cited lines plus a mechanical predicate (registry, schema, vector, byte arithmetic or census), ~6 s.
  - `poc_adr_behavior.py`: behavioural checks for C-01, C-11/12 and C-14 through `tools/build_security_suite.execute_security_case`.
  - `poc_outofslice_corpus.py`: X-01..X-03.
  - All are deterministic, give byte-identical output under `PYTHONHASHSEED=7` and the default seed, and leave no changes outside the work dir.

## 2. Per-ADR status (★ = priority)
| ADR | status | ADR | status | ADR | status |
|---|---|---|---|---|---|
| 001 | clean | 014 | clean (note) | 027★ | C-03, C-04 |
| 002 | clean | 015 | clean | 028 | clean |
| 003 | clean | 016 | clean | 029 | clean |
| 004 | C-07 | 017 | C-17 | 030 | C-21, C-22 |
| 005★ | C-02 | 018 | C-16 | 031★ | clean |
| 006 | C-09 | 019 | C-11 | 032 | C-23 |
| 007 | C-10 | 020 | C-12, C-13 | 033★ | C-01 |
| 008 | clean | 021★ | clean | 034 | C-24 |
| 009 | C-08 | 022 | C-14 | 035 | clean |
| 010★ | clean | 023 | C-18 | 036 | clean |
| 011★ | Decision clean; C-05 (Consequences) | 024★ | clean | 037 | C-25 |
| 012 | clean (note) | 025 | C-15 | 038 | C-26 |
| 013 | C-06 | 026 | C-19, C-20 | README | clean (editorial N-9) |

## 3. Verified clean
| Check | Evidence | Result |
|---|---|---|
| X1 refusal codes in `decisions/` | `xref_check.py` | 51 distinct (146 occurrences), all registered. The only non-registry token, `SEAL_SPEND_EVIDENCE` (ADR-004:3/:13/:23), names a rejected alternative |
| X2 `SL-*` rule IDs (compound forms expanded) | same | 77 distinct, all declared in spec/ or decided profiles and in the inventory. The 123-rule claim holds (106 spec + 17 profiles) |
| X3 `seallink-*/N` object types | same | 105 mentions, all registered except 3 historical names in Context/Alternatives |
| X4 `$defs` pointers | same | the 1 in `decisions/` resolves. Corpus-wide, 1 of 1,479 occurrences dangles (X-01). All `$ref`s in the 16 schemas resolve |
| X5 OP_RETURN action bytes / sizes / ranges | same | 9 name/byte pairs + 11 frame-size claims match the registry: 78/82/50 B frames, 70/74/42 B payloads, legacy 42/74, `0x15..0x1f`, `0x20..0x2f` |
| X6 `§` section references | same | 216/216 resolve |
| X8 README index | same | 38 rows, 001..038 in order, links resolve, badges and timelines match (38/38), "Chapters (38 Decisions)" correct |
| ADR-021★ | manual vs SPEC-02:226–246, SPEC-04:200–275, registry | clean (frame layouts, 0x13 inertness, D20-FIX-01 ordering, delay/0x10 rules, outcomes, burn, backup, ward 0x10, 35000 < 36000) |
| ADR-010★ | manual vs SPEC-01:17/:46–47/:126, registry | clean (three hashes; all 13 `max_bytes` figures 1,024–4,194,304 B; 128 KB ward envelopes; 4 MiB tier-2; schema closedness walk) |
| ADR-024★ | manual vs SPEC-05 §3–5, SPEC-00:103 | clean |
| ADR-031★ | manual vs SPEC-06:204–220, SPEC-03:147, schema | clean (c(0)/c(n) verbatim, recovery rules, CAS triple, 8 entry kinds, post-auth record_head) |
| ADR-011★ Decision | manual vs SPEC-01:57–103, registry | clean |
| ADR-005★ / ADR-027★ / ADR-033★ (claims other than the findings) | manual | match |

## 4. Findings
| ID | Sev | Title | ADR anchor | Corpus anchor |
|---|---|---|---|---|
| C-00 | MEDIUM | Published claim "synchronized all contradicting ADR Decision lines" is false (25 Decision contradictions remain in 21 ADRs) | `decisions/` | `CHANGELOG.md:17` |
| C-01 | LOW | ADR-033: executor_ref binding "fail-closed if `presented_manifests is None`" | ADR-033:28 | SPEC-06:190; SPEC-03:166; RUNNERS.md:117 |
| C-02 | LOW | ADR-005: Profile-W template list omits `both_of_2`, `single_use_1_of_2` | ADR-005:32 | SPEC-02:205, :98, :100 |
| C-03 | LOW | ADR-027: LegacyFirstUpdateProof "verifying legacy input `scriptSig`" | ADR-027:31 | PROFILE-artifact:75, :81 |
| C-04 | LOW | ADR-027: `max_tip_age_seconds` "enforced unconditionally" | ADR-027:31 | PROFILE-artifact:70 |
| C-05 | LOW | ADR-011 (Consequences): sk-* "slots already reserved" | ADR-011:42 | SPEC-01:105; crypto-algorithms.json |
| C-06 | LOW | ADR-013: "`WIRE_NUMBER` checked deterministically in Step 2" | ADR-013:30 | SPEC-01:202, :207 |
| C-07 | LOW | ADR-004: `window_only` opt-in drops the `require_seal` override | ADR-004:30 | SPEC-06:46 |
| C-08 | LOW | ADR-009: forbidden code-point set omits DEL/C1/unpaired surrogates | ADR-009:32 | SPEC-01:21, :208 |
| C-09 | LOW | ADR-006: reserved-range fail-closed drops the owner-authored precondition | ADR-006:29 | SPEC-02:266, :151 |
| C-10 | LOW | ADR-007: `sftp`/`seallink` placed in an auto-fetch allowlist | ADR-007:31 | SPEC-03:168; locator-schemes.json:83, :90 |
| C-11 | LOW | ADR-019: State-4 adults never need the `majority_unix` opening | ADR-019:29 | SPEC-04:40, :177, :193 |
| C-12 | LOW | ADR-020: same opt-out restated | ADR-020:33 | SPEC-04:40, :177 |
| C-13 | LOW | ADR-020: signer-key disjointness placed in Pass 2 | ADR-020:31 | SPEC-04:104, :105 |
| C-14 | LOW | ADR-022: foreign verifiers accept any `link.grant`-signed statement | ADR-022:30 | SPEC-03:103 |
| C-15 | LOW | ADR-025: every `0x08` termination with `spend_txid` must be arbiter/moderator-signed | ADR-025:27 | SPEC-05:71, :72 |
| C-16 | LOW | ADR-018: nonexistent field path `link.nostr` | ADR-018:31 (+:1, :17) | SPEC-03:21, :23 |
| C-17 | LOW | ADR-017: "saving ~14 B/role"; the exact saving is 6 B | ADR-017:29 | SPEC-03:21, :40 |
| C-18 | LOW | ADR-023: break tuple carries `compromised_policy` for `log_seal` | ADR-023:31 | SPEC-05:107; credential schema |
| C-19 | LOW | ADR-026: catch-up across "all 4 stateful sites"; the spec has 5 | ADR-026:35 | SPEC-05:195; PROFILE-artifact:38 |
| C-20 | LOW | ADR-026: nonexistent field `entry_key` | ADR-026:33 | SPEC-05:201 |
| C-21 | LOW | ADR-030: nonexistent `check_local_replay_or_crash()` | ADR-030:31 | SPEC-06:147 |
| C-22 | LOW | ADR-030: zero-debit checkpoint/halt drops `unit == "starts"` | ADR-030:33 | SPEC-06:69; constraints.json:75 |
| C-23 | LOW | ADR-032: `source_journal_pos` keyed per `(service_type, label)` | ADR-032:33 | SPEC-07:43; SPEC-06:212 |
| C-24 | LOW | ADR-034: "every vector case … carries an explicit `module` tag" | ADR-034:29 | CONFORMANCE.md:26, :63 |
| C-25 | LOW | ADR-037: stale live-trace numbers 108 / 75 (draft.21 evidence: 110 / 78) | ADR-037:31 | CHANGELOG.md:7; observed-traces.json |
| C-26 | LOW | ADR-038: historical bundles built "via each SSH-verified tag's own builder" | ADR-038:34 | CHANGELOG.md:16; build_site.py:864 |
| X-01 | LOW | (normative corpus) SPEC-06 cites nonexistent `$defs/ClosureCause` | — | SPEC-06:212 |
| X-02 | LOW | (normative corpus) SPEC-00 says "4-site" catch-up; SPEC-05/PROFILE say 5 | — | SPEC-00:103 vs SPEC-05:195 |
| X-03 | LOW | (evidence) traces README still describes the draft.20 run (108 verdicts, 75 txs, tip 1320, 1353.94 s) | — | traces-regtest/README.md:3 |

**Consequences if an implementer follows the ADR instead of the spec.** 9 items would flip a published or derived vector outcome, or fail open:
- C-06: wrong code on `d17-wire07-malformed-number-*`;
- C-07: fail-open on `require_seal`;
- C-08: DEL/C1 accepted;
- C-11/12: 4 calendar-majority ADMIT vectors flip to `ORIGIN_STATUS_INCOMPLETE` when the opening is withheld; per the ADR they would still admit;
- C-14: `d17-mut-stmt-foreign-own-host-kind-refuse`;
- C-15: 3 party-signed `0x08` ADMIT vectors;
- C-18: schema-invalid break, freeze missed;
- C-19: fifth site skipped;
- C-23: `d21-fix23-migration-return-a-to-b-to-a-admit` would be refused stale.

**Fixes:**
- Correct the 26 sentences.
- Re-scope the CHANGELOG claim.
- Add quote-pinning plus the X9 "identifier exists" check to speclint so ADR drift fails CI.
- X-01: repoint the `$def`. X-02: change SPEC-00 to "5-site". X-03: regenerate the README header from the evidence file.

**PoC outputs:**
- `check_adr_claims.py` → `RESULT: CONFIRMED 26/26 ADR contradictions (25 in Decision sections of 21 ADRs); 'synchronized all contradicting ADR Decision lines' does not hold`
- `xref_check.py` → `RESULT: CONFIRMED 2 dangling reference(s) inside Decision sections / README index`
- `poc_adr_behavior.py` → `RESULT: CONFIRMED …`
- `poc_outofslice_corpus.py` → `RESULT: CONFIRMED 3/3`

## 5. Notes (unconfirmed)
- N-1: ADR-033 `member_class` ≤ 1 h vs SPEC-06:187 (only when `member_entry_seal` is omitted).
- N-2: ADR-012 lists `moderator_key`/`receipt_key` as ThresholdPolicy; they are single keys.
- N-3: ADR-006 "comparison-node LAG" vs SPEC-02:67 (reading node).
- N-4: ADR-026 requires an authentic `rec_a` signature; the spec mandates only `rec_b`.
- N-5: ADR-026 says a permanent seal spend gives `CRED_REVOKED_FOR_CAUSE`; a plain spend gives `SEAL_SPENT`.
- N-6: ADR-030 "2 total journal writes" ignores the `manifest-head` write.
- N-7: ADR-020 roster "only disposer + arbiter" vs SPEC-04:155 (+`link.cred`).
- N-8: about 45 implementation-only identifiers appear in Decision lines (list in the X7 section of the `xref_check.py` output).
- N-9: README badges undefined for ADR-005/020/027/031/036.
- N-10: ADR-007 redirects vs registry `max_redirects: 3`.
- N-11: ADR-035 "default" 16,384 vs SPEC-02:38 "fixed consensus parameter" vs RUNNERS.md:196 override.
- N-12: ADR-036 classification of K/1008/144.
- N-13: SPEC-04:27 vs :117 disposer+arbiter scope.
- N-14: lower-priority sections ADR-017:13 and ADR-020:26.
- N-15: ADR-014:24 vs :30.
- N-16: ADR-027 anchors cite `SL-ARTF-004`.
- N-17: ADR-001:35 / ADR-008:34 give non-exhaustive lists.

## 6. Files
`xref_check.py`, `check_adr_claims.py`, `poc_adr_behavior.py`, `poc_outofslice_corpus.py`, `poc_adr033_manifests_none.py` (earlier draft of the C-01 check). Scratch is in `/tmp/claude-1001/s/447856876254/scratchpad/slice-c/` (not a deliverable).
