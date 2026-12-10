# Slice G (`G-governance-docs`) — SealLink `v1.0.0-draft.25` (`93eb597`): governance, rendering, schema pins, ADRs, published claims

Checkout `/home/agent/seallink-spec-d25-cold-1fd89b-g` (detached at the tag; left clean). Every check is a script in this
directory with its `.log` beside it; all 11 draft.25 scripts give byte-identical output on two runs under random hash seeds
(`run_determinism_d25.log`). Network: `gh api POST /markdown` (GFM) and GETs to `https://seallink.org/` only (`fetch_renderings.py`,
cached under `render/` with `render/manifest.json`).

**Totals: 0 BLOCKER, 1 HIGH, 2 MEDIUM, 5 LOW.** Items 1, 2, 3, 6, 7 are clean; items 4, 5, 8 produced findings.

## 1. Summary

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| P1-01 | HIGH | D25-FIX-04 (FORK #1 / B01) pre-TEA `predecessor_terminal_denials_root` rule is pinned only on the credential `LogCtx` path; 0 vectors for 3 of its 4 carriers and 0 vectors reaching the pre-TEA branch from notary acts, releases or artifact tickets (the draft.24 BLK-4 shadow-epoch surface) | SPEC-05:155; RUNNERS.md:113; log.schema.json `StateRecordInclusion`; profile-artifact.schema.json `NotarizationTicketEntry`, `ArtifactTicket`; S2:999–1003, :1067, :1100, :1126 | `poc_pretea_ptdr_carriers_d25.py` |
| P1-02 | MEDIUM | 11 ADR *Decision* statements in 7 ADRs contradict the draft.25 corpus; D25-FIX-17 "Corrected all 9" holds for 8/9, and the draft.25 ADR edits introduced new errors (ADR-007:31 wrong 16-scheme list, `wss` "forbidden in LocatorUri") | ADR-007:31 (×3), ADR-020:30, ADR-026:34, ADR-031:29, ADR-033:28 (×2), ADR-037:30, ADR-038:34, ADR-038:35; CHANGELOG.md:26 | `poc_adr_decision_d25.py` (+ `adr_extra_items_d25.py`) |
| P1-03 | MEDIUM | rcN→v1.0.0 promotion text is self-contradictory: CONFORMANCE:70 freezes all of `vectors/**` while §4.1 forces `vectors/RUNNERS.md` labels to change; SPEC-00:121 keeps the draft.24 errata carve-out that the new whole-tree allowlist forbids; GUIDE-01 bump listed as allowed but required by the gate | CONFORMANCE.md:70, :88; SPEC-00:121; RUNNERS.md:1, :3 | `poc_promotion_text_d25.py` |
| P1-04 | LOW | `Evidence / Maturity` → `dual-impl` transition rule (D25-FIX-02/L03) exists only in CONFORMANCE:70; SPEC-00 §5.1(4) unchanged; no tool checks it (d24 G-05 partly fixed) | CONFORMANCE.md:70; SPEC-00:116–118 | `poc_promotion_text_d25.py` (d) |
| P1-05 | LOW | `SealVout <= 4294967294` is schema-only: no prose states the general bound, no boundary-positive vector, schema cites D25-FIX-08 while CHANGELOG files it under D25-FIX-09 | common.schema.json:67–71; SPEC-06:101; CHANGELOG.md:18 | `poc_minor_text_d25.py` (L1) |
| P1-06 | LOW | SPEC-05:220 names an alternative outcome "`CHAIN_FRAME_INVALID` if schema validation is disabled" although Step 8 is mandatory | SPEC-05:220; SPEC-01:46 | `poc_minor_text_d25.py` (L2) |
| P1-07 | LOW | Release-scoped `FORK #N` labels collide across releases inside normative text (SPEC-05:205 `FORK #5` = draft.22; log.schema.json:385 `FORK #2` = draft.23) | SPEC-05:205; log.schema.json:385; CHANGELOG.md:11, :19; ADR-027:24 | `poc_minor_text_d25.py` (L3) |
| P1-08 | LOW | ADR index regression: decisions/README.md:96 Timeline `draft.7 -> draft.22` vs ADR-032 History ending `draft.25`; 9 other ADRs edited in draft.25 carry no draft.25 History entry; ADR-026:35 cites a non-existent type `LogInclusionProof` | decisions/README.md:96; ADR-032:5; ADR-026:35 | `check_adr_index_d25.py` |

## 2. Findings

### P1-01 (HIGH) — FORK #1 pre-TEA rule unpinned on notary acts, releases, artifact tickets and state-record inclusions

- **Text.** SPEC-05:155: "require optional `predecessor_terminal_denials_root: Hex64` on `LogCtx` / `StateRecordInclusion` / `NotarizationTicketEntry` / `ArtifactTicket.release_predecessor_terminal_denials_root` **strictly iff** `cp_item` is in a pre-TEA non-root (`predecessor_log_id` present) epoch at `seq >= 2` (strictly forbidden otherwise …)" and then "**unconditionally recompute** `log_id` …". RUNNERS.md:113 repeats it for `LogCtx`. All four schema carriers exist and are closed (`check_closed_schemas_d25.py` B1).
- **Vectors.** Field carried on `LogCtx` in 8 cases (2 ADMIT / 6 REFUSE); on `StateRecordInclusion`, `NotarizationTicketEntry`, `ArtifactTicket`: **0 / 0 / 0**.
- **White-box probe** (temp copy of `tools/`, 2 counters, 153 TEA/inclusion cases, 0 verdict mismatches):
  ```
  ('LogCtx', 'verify_credential', pre_tea=True, …): 7      <- the only pre-TEA executions (S2:999,1000,1001,1003,1067,1100,1126)
  ('LogCtx', 'verify_notary_act', pre_tea=False): 14 ; ('LogCtx', 'verify_release', False): 3 ; ('LogCtx', 'verify_artifact_ticket', False): 4
  ('StateRecordInclusion', pre_tea=False): 28              <- is_pre_tea_sri never True; field never present
  RESULT: CONFIRMED … pinned only via LogCtx/['verify_credential'] … ['verify_notary_act', 'verify_release', 'verify_artifact_ticket'] never reach the pre-TEA branch
  ```
- **Why HIGH (brief calibration "security fix no portable vector pins").** Draft.24 BLK-4 (d24 REPORT:54) was "a TEA-pinned verifier ADMITs a forged shadow epoch (**notary act / release** in no public log)". Draft.25 pins the defense only through `verify_credential`. Any reference mutation confined to the `StateRecordInclusion` pre-TEA branch, or to the ticket/release/notary → `LogCtx` plumbing (`seallink_verifier.py` ~11009–11016, ~14220, ~14319), changes zero canonical NDJSON bytes; a clean-room implementation that applies the recompute only on credentials passes all 3,845 rows. Exploitability on a peer was not tested here (cross-slice C/E); the lead may downgrade to MEDIUM if it judges the shared reference path sufficient.
- **Fix.** Add pre-TEA non-root `seq >= 2` vectors (valid / omitted / wrong / forbidden-present `predecessor_terminal_denials_root`, plus the shadow-0x14 forgery) for a notary act, a release (`release_predecessor_terminal_denials_root`), an artifact-ticket notarization, and a `StateRecordInclusion` (`rec_b_inclusion` / `act_state_inclusion`).

### P1-02 (MEDIUM) — ADR Decision contradictions (target: zero)

ADRs are informative (decisions/README.md:9, SPEC-00:114), so per the draft.22–24 calibration this is MEDIUM. 8 of the 11 were introduced or induced by draft.25 (A1, A3, A4, A7–A11); A2 is draft.24 D2 carried over in a new form; A5 and A6 pre-date draft.25 and were not counted before.

| # | ADR text (verbatim) | Normative side at HEAD | Pinning vector / probe | Origin |
|---|---|---|---|---|
| A1 | ADR-007:31 "**16 explicitly forbidden schemes** (`file`, `ftp`, `ftps`, `gopher`, `ldap`, `ldaps`, `smb`, `javascript`, `data`, `vbscript`, `blob`, `about`, `ws`, `wss`, `http`, `telnet`)" | registry/locator-schemes.json:97–114 and SPEC-01:235: ADR-only `about`,`ftps`,`telnet`,`wss`; registry-only `dict`,`ssh`,`filesystem`,`view-source` | `d24-locator-scheme-{dict,ssh-forbidden-in-locator,filesystem,view-source}` → `WIRE_STRING` (4 canonical rows an ADR-reader fails); reference probe: `ftps://`, `telnet://`, `about:` pass Step 9b | new in the D25-FIX-17 edit |
| A2 | ADR-007:31 "`wss://` is carved out strictly for `RelayUri` / `transport-binding` endpoints and remains forbidden in `LocatorUri`" | SPEC-01:235 "`wss://` appearing in any `LocatorUri` field MUST pass strict `RelayUri` + public-host SSRF validation"; registry notes :41 | reference: `wss://relay.example.org/relay` passes Step 9b (reaches `WIRE_SIGNATURE`), `wss://127.0.0.1/relay` → `WIRE_STRING`; **no positive vector** pins acceptance | d24 D2 not fixed (now wrong the other way); Go peer REPORT:88 lead confirmed |
| A3 | ADR-007:31 "ban on URI credentials (`user@`) … uniform across … `transport-binding` `endpoint`s — enforcing strict `ssh://` / `https://` / `wss://` / `host:port` grammar" | SPEC-01:235 rule (5) "`<local>@<public-host>`" permitted for email/openpgp/xmpp; rule (4) opaque `<scheme>:<opaque>` (e.g. `signal:alice.42`) | S1:511 `d15-transport-openpgp-sha256-fingerprint-admit` (endpoint `alice@example.org`), S1:1191/1193/1194/1195 `d25m-a-tb-ok-{mls,opaque-signal,email,bare-age}` ADMIT | new in D25-FIX-17 edit |
| A4 | ADR-020:30 "plus the `0x0f` `retain_active` carry-over exception when a carried-over guardian resigns / spends its active seal during the `0x0f` transition window" | SPEC-04:130 "plus **ineligible** `0x0f retain_active` carry-over at `eff_h(R + 1)`"; SPEC-04:156 "MAY be referenced at most once" | S1:965 `d19-mc3-roster-duplicate-retain-active-slot2-burned` `{1: active, 2: contested_burned}`; S1:966 `…wrong-guardian-id-present-burned` | d24 D7 only partly fixed |
| A5 | ADR-026:34 "permanent seal spend keeps **`CRED_REVOKED_FOR_CAUSE`**" | SPEC-05:101 "Spending the seal closes the credential (`SEAL_SPENT`); spending with `OP_RETURN 0x0a` … `CRED_REVOKED_FOR_CAUSE`"; SPEC-05:123 "plain spend -> `SEAL_SPENT`" | S2:512 `d18-neg-revocable-credential-seal-spent-refuse` → `SEAL_SPENT`; S2:54 `d7-obj-credential-withdrawal-0x0a-refuse` | pre-dates draft.25 |
| A6 | ADR-031:29 "`recovery` entries … require `boundary_height` and `boundary_header_time` (`> fenced_at + 7200s`)" | SPEC-06:212 "otherwise (`recovery.boundary_header_time <= recovery.fenced_at + 7200`), `recovery_boundary_cleared` remains `false`" (entry valid) | S3:538 `d19-mc1-cas-rec-boundary-7200-still-fenced` | pre-dates (d24 N-5 borderline) |
| A7 | ADR-033:28 "MUST debit **every** quota of the matched capability on `own`/`row` (plus mirrored `session.quotas`)" | SPEC-06:191 "plus `session` whenever mirrored … **AND every additional applicable `session.quotas` entry**"; CONFORMANCE.md:30 | S3:789 `d25-fix08-h17-f31b-quotafree-cap-debits-session-quota-refuse` step `use-2-quota-exceeded` → `QUOTA_EXCEEDED` (the F-31(b) bypass an ADR-reader re-opens) | induced by D25-FIX-08; RUNNERS.md:271 keeps the same narrower "mirrored `session` debit" summary |
| A8 | ADR-033:28 "keeps `member_class` sessions without `member_entry_seal` bounded to `<= 1 h`" | SPEC-06:183 "**MANDATORY `member_entry_seal`** whenever … `MemberEntry` carries `seal`"; `MemberEntry.required` contains `seal`; draft.24's "≤ 3600s when omitted" fallback deleted | none | induced by draft.25 (C2-04b) |
| A9 | ADR-037:30 "across all 9 `vectors/*.json` suites" | CONFORMANCE.md:64 "all 11 `vectors/*.json` suites"; floor.json (11); `VectorSuiteDigests` (11 required) | schema | induced by D25-FIX-15 |
| A10 | ADR-038:34 "produces 0-byte diff across all 9 `vectors/*.json` suites" | same | — | induced by D25-FIX-15 |
| A11 | ADR-038:35 "staging `tools/*`, `ALLOWED_SIGNERS`, and `conformance/implementer-signers` strictly from `origin/main`" (also "`origin/main:ALLOWED_SIGNERS`", "`git show origin/main:tools/...`") | CONFORMANCE.md:68 "`refs/heads/main` trust root … `+refs/heads/main:refs/seallink/trusted-main` … NEVER short `origin/main`!" | — | induced by D25-FIX-01 (B11) |

PoC: `RESULT: CONFIRMED 11 ADR Decision contradiction(s) with the draft.25 corpus: A1 … A11`. The d24 PoC re-run confirms 8/9 draft.24 items fixed (D1, D3–D9) and D2 still holding.
Borderline (not counted; details in the sub-review notes): ADR-007:31 `ipfs` "`bafy…`/`bafk…`" narrower than multibase b/z/f; ADR-012:33 unscoped "disjoint from … `nostr`" vs `names._`-only (S1:1131 `d24-fix13-f10-nostr-other-shares-role-key-admit`); ADR-012:31 `moderator_key`/`receipt_key` "ThresholdPolicy" vs single `XOnlyPubkey64`; ADR-005:33 Profile-W list omits `0x03` (inherited from SPEC-02:203); ADR-022:32 and RUNNERS.md:182/:223 key the statement head by `(issuer_name, issuer_registration, scope_key)` vs SPEC-03:102's tuple with `statement_kind` (equivalent, since `scope_key` hashes `statement_kind`); ADR-026:35 `cp.log_id in TEA.ancestor_log_ids` vs SPEC-05:155's `{root, predecessor} ∪ ancestor_log_ids`; ADR-028:30 "`>= 2` missed checkpoints" vs `seq >= max_seq + 2`; ADR-034:30 cites removed `vectors/security-conformance.json`; implementation identifiers in Decision text (`_same_actor_reg`, `seen_policy_pks`, `_verify_state_record_inclusion_height`, `max_hint_txids`, …).
**Fix.** Rewrite A1–A11 to the HEAD rule (registry list verbatim; `wss` → "validated as `RelayUri`"; transport endpoint grammar by reference to SPEC-01:235; "ineligible carry-over"; `SEAL_SPENT` vs `0x0a`; recovery wait vs validity; "every applicable `session.quotas`"; mandatory `member_entry_seal`; 11 suites; `refs/seallink/trusted-main`), and update RUNNERS.md:271. Add a CI check that diffs ADR Decision lines against the files their anchors cite whenever those files change.

### P1-03 (MEDIUM) — promotion policy text conflicts (Rust-peer lead confirmed)

- CONFORMANCE.md:70 exception "(1) exact release-label metadata-only diffs across the 41 pinned normative files" includes `vectors/RUNNERS.md` (§4.1 item 1), but the same paragraph: "Zero changes are permitted anywhere under `vectors/**`". §4.1 item 4 (CONFORMANCE.md:88) makes RUNNERS.md:1 `(`v<bare>`)` and :3 `- **Version:**` mandatory labels: applying it to an unchanged rc1 RUNNERS.md at tag `v1.0.0` gives label counts `(0, 0)` (count==1 fails closed), so promotion **must** modify a file under `vectors/**`. The gate (`verify_rc1_gate.py`, white-box) follows exception (1): RUNNERS.md is in `PINNED_NORMATIVE_FILES` and skipped by the whole-tree loop — text conflict only.
- SPEC-00:121 still says "strictly non-normative editorial errata outside the 41 normative files and `vectors/` may land only if all hashes and live regtest evidence remain byte-identical". CONFORMANCE.md:70 now allows only README/CHANGELOG, the GUIDE-01 header and the manifest, and forbids `decisions/**`, `tools/**`, `.github/**`, `ALLOWED_SIGNERS`. An ADR erratum between rc1 and v1.0.0: SPEC-00 → promotable; CONFORMANCE/gate → rc2. Draft.24 CONFORMANCE:70 had the matching "MAY land" clause (governance parity P3 was clean at d24; regressed).
- GUIDE-01: CONFORMANCE.md:70 lists "(2) exact single `` - **Version:** `<bare>` `` header-line bump on GUIDE-01" as an allowed exception, never as REQUIRED; the gate's `_normalize_guide01_version` raises on an un-bumped GUIDE-01 (d24 G-06 partly fixed).
- PoC: `RESULT: CONFIRMED promotion text conflicts: a, b, c, d`.
- **Fix.** "Zero changes … under `vectors/*.json`" (or "except `vectors/RUNNERS.md` labels per (1)"); replace SPEC-00:121's carve-out by a reference to CONFORMANCE §4's allowlist; say "MUST bump" for GUIDE-01.

### P1-04 (LOW) — maturity transition rule stated once, unenforced

CONFORMANCE.md:70: "`Evidence / Maturity` headers across `SPEC-00..07` and decided `PROFILE-*` documents MUST be set to `dual-impl` at `v1.0.0-rc1`". SPEC-00:116 still "Each specification document independently tracks its empirical maturity" and does not state the rule; 11/11 headers are `prose`/`vectors`; `verify_rc1_gate.py` and `speclint.py` check only header presence. An rc1 cut without the flip passes every gate and then cannot be fixed by label-only promotion (the d24 G-05 scenario). The rule is also silent on the parenthetical evidence lists in each header. Fix: state it in SPEC-00 §5.1(4) and make the rc gate refuse non-`dual-impl` headers on `-rc` tags.

### P1-05 (LOW) — `SealVout` schema-only rule

`common.schema.json` `SealVout` max `4294967294` on `Seal`/`RevocableSeal`/`P2wpkhSeal` (Step 8 `WIRE_MEMBER`); only negative vector `d25-seal-vout-0xffffffff-refuse`; no case with `vout == 4294967294`; prose states the bound only for a delegating parent's seal (SPEC-06:101 "`0 <= seal.vout < 0xFFFFFFFF` REQUIRED"). Schema description says "D25-FIX-08 / C2-04a", CHANGELOG.md:18 puts it in D25-FIX-09. Fix: one SPEC-01/SPEC-02 sentence, a boundary-admit vector, align the label.

### P1-06 (LOW) — SPEC-05:220 dual outcome

"`schemas/log.schema.json` `allOf` -> **`WIRE_MEMBER`** at Step 8, or `CHAIN_FRAME_INVALID` if schema validation is disabled" — the only such clause in the corpus; SPEC-01:46 maps any Step 8 schema error to `WIRE_MEMBER` and Step 8 is not optional. Fix: delete the alternative.

### P1-07 (LOW) — `FORK #N` label collisions

SPEC-05:205 "(`D22-FIX-09`, FORK #5)" and log.schema.json:385 "(FORK #2 Option A, D23-FIX-05)" use release-scoped labels that draft.25 reassigns (CHANGELOG.md:11 FORK #5 = `ssh-rsa` drop; :19 FORK #2 = `B_1` cutoff); ADR-027:24 "`Fork #5` Variant B" is a fourth meaning; CHANGELOG uses `FORK #5`, `#5a`, `#5d`, `#5e`, `#5f`. (Go peer REPORT:83 lead confirmed.) Fix: qualify as `D22-FORK-5` etc. or drop labels from normative text.

### P1-08 (LOW) — ADR index/header hygiene

decisions/README.md:96 Timeline `draft.7 -> draft.22` vs ADR-032:5 History now ending "`draft.24`–`draft.25` (`D24-FIX-12` / `D25-FIX-08` 6-tuple …)" (d24 had 38/38 consistent). ADR-007/011/020/022/023/025/026/027/030 were edited in draft.25 without a draft.25 History entry. ADR-026:35 "`LogInclusionProof` / `LogCtx`": no schema defines `LogInclusionProof` (carriers are SRI/LogCtx/NotarizationTicketEntry/ArtifactTicket).

## 3. Verified clean

| Item | Result (script) |
|---|---|
| 1 Status headers | `check_status_headers_d25.py`: 44/44. `Status: decided` on 12/12 decided docs + RUNNERS.md; `Version 1.0.0-draft.25` exactly once on 14/14; RUNNERS:1 `(`v1.0.0-draft.25`)`; README/profiles-README tables = headers (11/11); 12 drafts exploratory targeting draft.25. OPEN-QUESTIONS: 6 open (OQ-001/002/003/004/007 `post-1.0`, OQ-006 `chain-tested`), 6 decided constants, **0 open rows block v1.0.0/rc1**; only the rc1 gate blockquote (OQ:21) says `Blocks: rc1`; no header claims `chain-tested`. |
| 2 Rendering | `poc_render_codespans_d25.py` on GitHub GFM (`gh api /markdown`), seallink.org `/docs/CONFORMANCE` and the draft.25 bundle: §4.1 = 119 code spans, sequence identical to the CommonMark parse of the raw bytes in all 3 renderings; 25/25 intended literals present; placeholders `<bare>` 7, `<RELEASE_VERSION>` 5, `<RELEASE_TAG>` 5, `<path>` 2 — 0 swallowed; 0 stray `\` outside code; 0 spans ending in `\`. Whole corpus: 19,607 code spans across 14 docs, 0 content differences GFM vs site page vs bundle, 0 swallowed placeholders, 0 `\|` leaks. SPEC-01: 8 table rows use `\|` (lines 35, 47, 62–66, 177), 0 unescaped `|` in table code spans, 0 non-table `\|`; GFM renders `^(0|[1-9][0-9]{0,19})$` and `r || s` correctly. D25-FIX-17's §4.1 rendering claim holds. |
| 3 Goldens | `poc_goldens41_d25.py`: inputs taken from the text, rules applied as written → `667bcef1…`, `0895f8d5…`, manifest bytes = stated, **`34687cd6…`** and **`d9c2c214…`** reproduce; 0/15 alternative readings (literal `\n`, no/CRLF terminator, padding space, unquoted/heading-only/RELEASE_VERSION RUNNERS variants, manifest without final LF, uppercase hex, `': '`, reversed order) match. Same code gives draft.24 `0f0a2648…f167df` (algorithm unchanged). HEAD: `normative_content_sha256` **`bad465b9…3094`** (= `verify_rc1_gate.py`, Go and Rust peers), `normative_tree_sha256` `a7f6e365…c155`, `vectors_tree_sha256` `9a24a295…965d` (= Go peer). |
| 4 Closed schemas | `check_closed_schemas_d25.py` 33/38 (5 gaps → P1-01, P1-05): 11-suite pin identical in `VectorSuiteDigests` (closed, 11 required = 11 properties), runner-contract `CanonicalNdjsonRow.suite` (closed), floor.json, CONFORMANCE §4.1 item 2 and disk; shard enum = 3 stems; every suite file `suite`/version/`total_cases` consistent. `cp_prev` omitted ⇒ `cp_next` required + `seq` const 1 (oneOf[2], closed; SPEC-05:220, RUNNERS:186; 5 ADMIT at seq 1, `d25-fix06-h12-mode4-omit-cp-prev-seq2-wire-member-refuse` + `d11-mut-fraud-chain-seq2-missing-prev-frame-invalid` → `WIRE_MEMBER`). `NameHistoryCursor.last_block_hash` required Hex64, closed (PROFILE-artifact:68; 24 ADMIT; `d25-fix12-b03-t2-same-height-last-block-hash-mismatch-refuse`, `d25m-b-t2-next-cursor-bad-last-block-hash-refuse`). `at_height_snapshot` closed; tier2 `at_height` 10 ADMIT / 15 REFUSE; stop-at-`h_seg` asserted by `d25-fix12-b03-t2-at-height-stop-at-hseg-admit` (`expect_stopped_at_h_seg` 103; `stopped_at_h_seg` is a verifier output, schematized only in runner-contract, PROFILE-artifact:71). |
| 6 Links | `check_links_d25.py`: **75** tracked `.md`, 544 links (537 local, 7 external), 8 with fragment — 0 broken paths/anchors/untracked/escapes. CHANGELOG "0 broken local/anchor links across all 75 .md files" holds. |
| 7 Published claims | `repo_counts_d25.py`: **89/89** hold — shard cases 1,272/1,158/877 = 3,307 (unique ids), MiB 34.50/38.08/31.93 (max ≤ 45), 11 suites, modules 2532/297/131/124/120/103 (CHANGELOG and release.yml), 2,375 REFUSE, 416 new ids vs draft.24 (0 removed), +9/+2,136/+416 floor deltas, 90 codes/90 matrix, 39 types, 123 rules = inventory, 10+15+2 schemas, 41 files, 16 forbidden schemes (README:76, D25-FIX-18), 19 action bytes; mutation sites 4,197/1,303/180 = 5,680 = floor.json; 11 percentage claims arithmetically exact and ≥ floors (84.4, 88.9, 85.3, 88.5, 79.7, 84.0, 27.3, 30.4, 33.1, 24.5, 22.0); floor.json monotonic vs draft.24 (0 lowered); 111+4 verdicts, 9 traces, 78 txs, tip 1375, 1413.89 s, 21+21 digests, SHA256SUMS 2/2, p2a tree `2e513a72…` unchanged; D25-FIX-01..18 1-to-1; B01–B12 and H01–H20 all cited; all informative labels draft.25; "25 draft iterations". Not checkable: "19 MEDIUM / 16 LOW" (consolidated R24 list not in repo; cited M01–M16, 15 distinct L-IDs up to L23). |
| 8 Promotion | text conflicts → P1-03/P1-04; the gate itself is the strict reading (RUNNERS labels accepted, GUIDE-01 bump required, everything else frozen). |
| Other | G-01 (d24) fixed: SPEC-06:69, registry constraints.json:75/:87 and PROFILE-agent:106–107 agree (checkpoint = 1 start + duration, halt = 0/0 with anti-flood cap). RUNNERS statement-head and 6-tuple migration wording fixed; 2 vector groups now discriminate the cross-class rule. Clean-room allowlist identical at CONFORMANCE:64, :78, OQ:21, RUNNERS:8. |

## 4. draft.24 carry-over (`run_d24_carryover.py`, logs in `d24_rerun/`)

| d24 ID / PoC | Status | Note |
|---|---|---|
| G-01 `poc_session_halt_checkpoint_debit` | **fixed** (NOT-CONFIRMED) | three sources aligned |
| G-02 `poc_adr_decision_d24` | **8/9 fixed**; D2 still CONFIRMED | ADR-007:31 now wrong in a new way → P1-02 A1–A3; D7 only partly fixed → A4 |
| G-03 `poc_statement_head_crossclass` | **fixed** | RUNNERS/schema updated; 2 discriminating vector groups |
| G-04 `poc_conformance41_codespans` | **fixed** | double-backtick spans; verified on GFM + site (item 2) |
| G-05 `poc_maturity_header_freeze` | **partly fixed** (still CONFIRMED) | rule added in CONFORMANCE:70 only → P1-04 |
| G-06 `poc_guide01_promotion_text` | **partly fixed** (d24 PoC errors: text rewritten) | GUIDE-01 bump now named, still not "required" → P1-03(c) |
| G-07 `poc_cleanroom_allowlist` | **fixed** | 4/4 enumerations agree |
| G-08 `poc_published_claims_d24` | **fixed in live docs** | (a)/(d) now hit only the historical draft.24 CHANGELOG entry (:31); (b) 16, (c) 25, (e) n/a |
| `poc_changelog_r23_traceability` | n/a | targets the draft.24 entry window; superseded by `repo_counts_d25.py` traceability rows |

## 5. Notes (not counted)

- seallink.org renderer (`tools/build_site.py`) places 8 docs' lazy-continuation lines in a different order than GFM (same code-span multiset; e.g. SPEC-01:233 note attached to the parent list item); it does not render `$…$` math (6 expressions show raw `\le`, `\cdot`).
- RUNNERS.md has no per-document site page (`/vectors/RUNNERS` 404); it is in the bundle.
- The `+57` nit (CHANGELOG.md:31) and lead-verified counts (3,845 rows, 517/3,424/21,764) were skipped as instructed.

## 6. Reproduction

```
P=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python; G=<this dir>; C=/home/agent/seallink-spec-d25-cold-1fd89b-g
$P -I $G/fetch_renderings.py $C $G            # network: gh api /markdown + seallink.org (writes render/)
$P -I $G/check_status_headers_d25.py $C       # item 1
$P -I $G/poc_render_codespans_d25.py $C $G     # item 2
$P -I $G/poc_goldens41_d25.py $C               # item 3
$P -I $G/check_closed_schemas_d25.py $C        # item 4
$P -P -s $G/poc_pretea_ptdr_carriers_d25.py $C # P1-01 (temp copy of tools/, checkout untouched)
$P -P -s $G/poc_adr_decision_d25.py $C         # item 5 / P1-02 (+ adr_extra_items_d25.py; --no-probe skips the reference probe)
$P -I $G/check_adr_index_d25.py $C             # P1-08
$P -I $G/check_links_d25.py $C                 # item 6
$P -I $G/repo_counts_d25.py $C                 # item 7
$P -I $G/poc_promotion_text_d25.py $C          # item 8 / P1-03, P1-04
$P -I $G/poc_minor_text_d25.py $C              # P1-05..P1-07
$P -P -s $G/run_d24_carryover.py $C <d24 G work dir> $G
sh $G/run_determinism_d25.sh $C
```
ADR sweep coverage: 38/38 ADRs, ~750 atomic Decision claims (3 parallel sub-reviews, every counted item re-verified against both anchors by the PoC).
