# Lead log — SealLink v1.0.0-draft.24 cold pre-rc1 qualification (session 7a6ae2d2)

All times UTC, 2026-12-07. Python = CPython 3.12.16 venv built with `pip install --require-hashes -r tools/requirements-ci.txt`
(jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0, jsonschema-specifications 2024.10.1).

## 0. Target identity (19:41)
- Fresh `git clone https://github.com/relux-works/seallink-spec` -> `/home/agent/seallink-spec-d24-cold-7a6ae2d2`.
- `v1.0.0-draft.24` tag object `d54911cd6e383e234950fcc8861bf9f5e1da5620` -> commit `58ab5b5af4d1a8c1994647e9202e23e1111e4b3e` -> tree `487552175261ab2c8d2a81c6b785d1ef597ac5d5` (all = brief). `origin/main` = same commit.
- `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS verify-tag` -> Good "git" signature for ivan@relux.works, ED25519 SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs.
- Commit signature: ED25519 SHA256:63rp3DJz29F8BZCMoD8HbG+fgPaIat2wBRse0vRp34E, "No principal matched" (commit key is not in ALLOWED_SIGNERS; the policy covers tags only — informational).
- Twin sessions: two `agy` sessions in the shared checkout + one antigravity session ran the same brief; a parallel audit pushed `audit/draft24-cold-pre-rc1@b06051c` at 20:03 (PR CI 47906879321). Delivery therefore on `audit/draft24-cold-pre-rc1-7a6ae2d2`.

## 1. speclint (19:42-19:46)
- `PYTHONHASHSEED=1 python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` -> `PASS: 0 errors.`, 1:43.70 wall, 587 MB RSS.
- `PYTHONHASHSEED=42 ... --vectors-only --emit-ndjson` -> `PASS: 0 errors.`, 1:36.45 wall.
- Both NDJSON: 3,414 rows, 510,217 B, sha256 `7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff`, `cmp` byte-identical (runs/canonical_full_seed1.ndjson).
- Row census: REFUSE 2380, ADMIT 638, PASS 166, ADMIT_AUTONOMOUS 135, ADMIT_WARD 78, FAIL 15, UNCERTAIN 2; all `ok:true`; 0 verdict/refusal invariant violations.
- 2,981 security+matrix cases vs vector `expected_verdict`/`expected_refusal`: 0 missing rows, 0 contradictions (runs/ndjson_vs_expected.log). 43 security runners, 15 matrix runners, 90/90 codes.
- Row diff vs draft.23 canonical (`214c7a03…`, 3,261 rows): 156 NEW, 3 GONE, 2 CHANGED (runs/ndjson_d23_vs_d24_rowdiff.txt).

## 2. Attestation digests from the CONFORMANCE §4.1 text alone (digests_from_text_d24.py, no tools/ import)
- Worked examples: mini-golden `34687cd6…` OK; RUNNERS line-1 example `d9c2c214…` OK (keep-backticks reading now explicit in the text).
- normative_tree_sha256 `0b9d827c47466ead1d98220c9e24626ce3186156684b9a7f836e18c11d5793ce`
- normative_content_sha256 `0f0a264802b61644853257fdb64af826cea7eaee9d8c1fd43c82f879d6f167df` (0 residual label occurrences after normalization)
- vectors_tree_sha256 `a1a0c9351fc693a3db30e7772eab186e2753bbf607def4e2bf750838ec8346d7`
- live_traces_sha256 `3d6570d21d0e82653a978674de54ac13d66b5156c505f6d0e6dd01ba41b88a05` (= SHA256SUMS entry)
- All 4 equal `tools/verify_rc1_gate.py` compute_* functions (digests_tool.log) AND both draft.24 peers' independently computed values (Go efbdf6e, Rust c53d242) AND the parallel audit's blind values.

## 3. floor.json (probe_floor_json.py)
- mutation_audit.py `--list-sites`: 17/17 malformed variants fail closed (`[]`, `[floor]`, `null`, string, `{}`, unknown top key, unknown nested target/op/bucket/mode, missing key, bool/string/negative/float site floor, kill% >100, "NaN").
- speclint: `[]` -> "must be a JSON object" rc=1; unknown key `min_foo` -> rc=1.
- **FAIL-OPEN in both**: a duplicate `"mutation_min_sites"` key appended with all-zero floors -> mutation_audit rc=0, speclint "PASS: 0 errors." (Python json.loads last-wins; no duplicate-key rejection). -> finding.
- floor.json values draft.23 -> draft.24: vectors_only verifier floors LOWERED (all 83.0->79.2, boundary 91.0->83.8, logic 85.2->80.9, wrong-code 87.0->83.8, refusal-return 76.2->73.5), ref.boundary 30.5->29.5, `mutation_min_sites.ref.logic` 249->248; file description still says "monotonic".

## 4. Regtest evidence (check_traces_evidence_d24.py, independent parser; traces_self_check.log)
- `run_traces_regtest.py --self-check` PASS (1.4 s). `sha256sum -c SHA256SUMS` OK for traces-regtest (2 files) and p2a-regtest (3 files).
- artifact_sha256 21/21; artifact_content_sha256 21/21 (clean-room §4.1 normalizer, tag v1.0.0-draft.24; 4 .py raw, 17 schemas/registries normalized).
- 19/19 raw-tx SLNK OP_RETURN decode, action byte == key, value 0, txid recomputed; action set == 19 non-reserved registry actions.
- final_tip_height 1375; elapsed 1411.45 s; node /Satoshi:28.0.0/; 78 action txs (counts); README mentions all.
- Trace 09 `op_nop_raw_tx_hex` persisted (478 B, version 0x7100, segwit); recomputed txid == recorded `d02ce7f7…cb619`; name script = OP_3 <name> <value> OP_NOP <P2WPKH> (OP_NOP replaces 2DROP/DROP). 17/19 provenance raw txs differ from draft.23 (fresh run); op_nop tx identical to draft.23 (deterministic inputs).
- p2a-regtest tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`, last changed 4ff84e2 (draft.2).

## 5. Triangulation
- draft.23 Go peer (21e0bb1, version pin + 3 harness asserts relaxed) over draft.24 vectors: 92 differing rows (45 NEW ids); mostly WIRE_MEMBER from new closed fields (peer_go23_on_d24_rowdiff.txt). Used only to route rows to slices.
- **draft.24 peers** (published during the audit): Go `audit/draft24-cleanroom-go@efbdf6e` 3,411/3,414 (`cc393a80…`, status fail); Rust `audit/draft24-cleanroom-rust@c53d242` 3,410/3,414 (`2e23af3d…`, status fail). 5 disputed rows (peer_draft24_triangulation.txt):
  - 1075 `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` canonical ADMIT_AUTONOMOUS; Go+Rust REFUSE ORIGIN_STATUS_INCOMPLETE.
  - 2295 `d19-mc3-b2inv-idx0-authorship-guard-rejected` canonical ADMIT_AUTONOMOUS; Rust REFUSE ORIGIN_STATUS_INCOMPLETE.
  - 2477 `d19-mc5-sri-cross-handover-tea-admit` canonical ADMIT; Go REFUSE CHAIN_FRAME_INVALID.
  - 2516 `d19-mc5-fraud-authcp-exf-eq-seq-admit` canonical ADMIT; Rust REFUSE LOG_COMPROMISED.
  - 2524 `d19-mc5-fraud-target-sid-journal-head-admit` canonical ADMIT; Go+Rust REFUSE CHAIN_FRAME_INVALID.
- Lead reference probes (peer/):
  - row 1075 CONFIRMED: SPEC-04:265 (changed by D24-FIX-09/F-19 from "complete strictly `< cutoff`" to "strict `first_error_height > cutoff`"), cutoff = 749600+144 = 749744 = fixture first error; reference ADMITs at 749744, REFUSEs ORIGIN_STATUS_INCOMPLETE at 749743 (reference uses `win_end_r = min(deadline - 1, eval_h)` + `>` = `>= cutoff`, seallink_verifier.py:7648-7653, :5786-5806).
  - row 2524 CONFIRMED: reference ADMITs with interior head log_root_height 749220 (tagged), 749200 (corrected), 1 (absurd), and with the root head lying (749999): persisted-head log_root_height is never checked, contrary to SPEC-05:157/186/189.
  - row 2477: reference ADMITs regardless of TEA.log_root_height (749980 tagged / 749200 / 1); text says TEA is trusted policy but log_root_height "defined strictly and uniquely as h_cp1" — ambiguity, slice C to rule.
  - rows 2516, 2295: reference ADMITs as canonical; slices C/F to rule from text.

## 6. Mutation accounting
- CI PR run 47811570039 (head 58ab5b5, success): portable verifier reports downloaded (ops/ci_pr_47811570039_vo_reports): logic 917/1127, boundary 391/464, wrong-code 801/950, refusal-return 1,105/1,493 = 3,214/4,034 (79.67%), 0 exc, 0 tmo.
- **D24-touched vs unchanged verifier lines (vo_survivors_vs_d24_diff.py):** D24 lines 283/508 = 55.7% killed; unchanged lines 2,931/3,526 = 83.1%. Per mode D24 vs OLD: boundary 51.1/92.2, logic 66.2/84.9, refusal-return 42.4/76.9, wrong-code 53.8/87.1. Fully unpinned D24 functions: `_cp_vout1_lawful` 8/8, `_backing_grant_preauth_ok` 8/8, `_verify_0x08_spend` 10/10, `_validate_transport_endpoint` 10/11, `_verify_active_binding_custody_and_owner` 3/3, `verify_verdict` 2/2.
- Combined "always True" neutralization of 3 predicates IS detected by vectors (10 errors) — per-patch run pending (poc_d24_hardening_unpinned_by_vectors.individual.log).
- Local runs: full (`-run`, 5 workers) and vectors-only (`-vo`, 3 workers) started 19:43 — pending.

## 7. Release / site (19:53)
- `gh api …/releases/tags/v1.0.0-draft.24` -> 404. Release run 47893749775 (tag push 18:42) still in_progress (2 verifier mutation jobs); CI main 47893730641 in_progress.
- seallink.org root 200 but advertises draft.23; `/releases/v1.0.0-draft.24/schemas/common.schema.json` 404; draft.23 schema 200.
- GitHub log/artifact blob storage intermittently 503 "Egress is over the account limit".

## 8. Unpinned draft.24 security fixes (lead PoCs, scratch worktree `-unpin`, portable oracle = `speclint --strict --require-jsonschema --vectors-only`, PYTHONHASHSEED=42)
- poc_d24_hardening_unpinned_by_vectors.py (whole-predicate neutralization, one at a time; .individual.log):
  - P0 D24-FIX-04 `_cp_vout1_lawful` -> True: DETECTED (6 vector errors).
  - **P1 D24-FIX-12 `_backing_grant_preauth_ok` -> True (F-27 pre-auth closure gate): NOT detected — PASS 0 errors, NDJSON byte-identical `7e6c63f7…`; reference self_test fails (asserts :27809-27814).** Text: SPEC-06:162 ("strictly BEFORE persisting any Step 10c closure, D24-FIX-12 / F-27"), SPEC-06:204 ("universal zero-pre-auth journal mutation"). 14 `*zero-write*` vectors exist, none on the invocation named-recipient path.
  - P2 D24-FIX-13 `_validate_transport_endpoint` -> True: DETECTED (NDJSON `d2d8cae8…`).
  - Combined P0+P1+P2: DETECTED (10 errors).
- poc_mode4_bindings_unpinned.py: deleting ONE binding line of the D24-FIX-04 raw Mode-4 continuation test (seallink_verifier.py:12975 role, :12978 prev_log_outpoint, :12979 seq increase = the "NEVER a replay" guard, comment :12968-12970) -> **all three: PASS 0 errors, NDJSON byte-identical** (20:22).
- Real HTTP clients built: Go net/http (`goprobe`), Rust reqwest 0.12 rustls (`rsprobe`); both 200 on https://seallink.org/ with identical body sha `527d040c…` (draft.23 homepage).

## 9. Release publication & live site (20:33-20:45)
- Release run 47893749775 completed success (tag push 18:42 -> publish 20:33:57Z, ~1h52m; the two full-mode verifier mutation jobs refusal-return/logic were the long pole). CI main 47893730641 completed success.
- `gh api …/releases/tags/v1.0.0-draft.24`: immutable=true, published 2026-12-07T20:33:57Z, 4 assets:
  `.md` 1,688,321 B `3be9777b9e07c8f098eb6e11f211e9ff8052f39d24dd96d15ea595ea751000d5`; `.html` 2,303,421 B `c338aeb368cf22e0bea290c252daf714c3e98c80b01972e7c77046a36b8eec68`; sidecars 99 B / 101 B.
- Before publication (19:53, 20:25) the brief's live claims were unverifiable: API 404, site on draft.23, draft.24 schemas 404 (also observed by the parallel audit at 19:47/20:00).
- Real clients at 20:42:17Z (live/real_clients_draft24.log): Go net/http, Rust reqwest 0.12 (rustls), curl 8.18.0 -> 200 on root, live .md/.html (byte-identical to Release assets), draft.24 common.schema.json (`f0fbdc8c…` = tag file), GitHub tag page and asset download. Python stdlib urllib (UA Python-urllib/3.12) -> 403 on seallink.org (Cloudflare UA rule; same as draft.23), 200 on GitHub.
- Full parity checker (live/live_parity_check.py) started 20:42.
- live/live_parity_check.py (20:42-20:50, 155 requests; live_parity_draft24.{json,log}):
  - Release v1.0.0-draft.24: immutable=true, prerelease=true; 4/4 asset downloads == API `digest`; local `tools/build_bundle.py` rebuild of `.md` from the tag == `3be9777b…` (1,688,321 B).
  - Live `.md` (200, text/markdown) and `.html` (308 -> 200, text/html) byte-identical to the Release assets; both `.sha256` sidecars identical.
  - 17/17 schemas under `/releases/v1.0.0-draft.24/` = tag bytes, and the 17 `/schemas/` latest aliases identical; 10/10 registries; 39/39 decision pages (38 ADRs + index) 200.
  - 0 Cloudflare injection markers in every fetched HTML body.
  - UA matrix (curl UA spoofing): curl, Chrome/131, python-requests/2.32.3, Go-http-client/1.1, reqwest/0.12 -> 200; real Python-urllib -> 403 (platform-layer, unchanged since draft.23).
  - Archives draft.2–draft.23: .md parity True for all with a Release (draft.17 has no Release; draft.2 has no HTML asset); .html parity True draft.3–draft.23.
  - Out of brief scope: GitHub Release `v1.0.0-draft.1` (2026-11-22, .md asset) is not archived on the site (404) — informational.

## 10. Slice reports (saved verbatim from each agent's final message by `extract_report.py`; agents could not write .md)
| Slice | Mode | Slice rating | Lead mapping |
|---|---|---|---|
| A security rows | clean-room | 2B/3H/4M/3L | A-01→H-3, A-02→H-1, A-03→H-5, A-04→H-7, A-05→H-8, A-06→H-4, A-07→H-3, A-08→M-6, A-09→M-7, A-10→L-7, A-11→L-8, A-12→L-9 |
| W direct suites | clean-room | 0B/0H/4M/2L | W-01→M-1, W-02→M-2, W-03→M-3, W-04→L-10, W-05→H-4, W-06→H-3 |
| D ChainView | clean-room | 0B/0H/6M/3L | D-01→M-13, D-02..05→H-4 (D-04 also M-12), D-06→M-14, D-07..09→L-18 |
| C logs/TEA | white-box | 2B/1H/2M/4L | C-01→BLK-4, C-02→BLK-2, C-03→H-4, C-04→M-15, C-05→H-3, C-06→L-19, C-07/C-08→L-20, C-09→L-9 |
| E grants/journal | white-box | 1B/2H/4M/2L | E-01→H-2 (lowered: both peers reproduce row 3189 via the registry), E-02→H-5, E-03→H-4, E-04→H-2, E-05→M-5, E-06→H-4, E-07→M-9, E-08→L-15, E-09→L-16 |
| F names/origin | white-box | 2B/2H/4M/2L | F-01→BLK-1, F-02→BLK-3, F-03→BLK-6 (raised), F-04→BLK-7 (raised), F-05→M-10, F-06→H-4, F-07→M-11, F-08→M-12, F-09→L-9/M-6, F-10→L-17 |
| G governance | clean-room | 0B/1H/2M/5L | G-01→H-2, G-02→M-4, G-03→M-5, G-04→L-2, G-05→L-3, G-06→L-4, G-07→L-5, G-08→L-6 |
| H wire/auth | white-box | 0B/3H/1M/5L | H-01→H-1, H-02→H-6, H-03→M-8, H-04→BLK-5 (raised), H-05→L-11, H-06→L-9, H-07→L-12, H-08→L-13, H-09→L-14 |
| R rc1 gate | white-box | 2B/0H/0M/4L | R-01→BLK-8, R-02→BLK-9, R-03→L-21, R-04→L-22, R-05→L-4, R-06→L-23 |
- Calibration rule (REPORT §0): BLOCKER = row a peer actually fails due to text contradiction/omission, OR security bypass reachable under the text or the reference (incl. fixes only in code), OR fail-open gate. HIGH = rows both peers reproduce only by inferring unstated rules; materially false closure claims.
- Lead re-verification of BLOCKERs: BLK-1 (lead PoC), BLK-2 (lead probe), BLK-4 (lead re-run of C-01 PoC, 20:47), BLK-5 (text diff 945e99c:SPEC-01:90 vs 58ab5b5:SPEC-01:93), BLK-6 (read F-03 PoC + d23 regression logs), BLK-8 (rulesets via gh API: tag ruleset only refs/tags/v*; production env only v* policy, 0 reviewers; no non-v tag on remote; nothing pushed), BLK-9 (PoC log), BLK-3/BLK-7 (slice PoC logs; Rust peer fails 2295).
- Parallel audit b06051c (0B/0H/5M/4L) and both draft.24 peer REPORTs read (reports only) — all of their items confirmed and mapped (REPORT §6).

## 11. Post-report lead re-runs (21:21-21:30)
- `lead_rerun_blocker_pocs.log`: BLK-3 (`F/poc_b2inv_idx0_unresolved_prev.py`), BLK-6 (`F/poc_history_cap_bricks_0x0c.py`), BLK-7 (`F/poc_unknown_pretrigger_spk_textgap.py`), BLK-5 (`H/poc_fido2_nonauth_implicit_hosts.py`), BLK-9 (`R/poc_key_material_alias.py`, 6 s), BLK-8 (`R/poc_origin_main_tag_shadow.py`, 38 s): all exit 0, `RESULT: CONFIRMED`. With BLK-1/BLK-2 (lead PoCs) and BLK-4 (`lead_rerun_C01_shadow_epoch.log`), every BLOCKER is reproduced by the lead.
- `run_all_pocs.py --only G` smoke run: 9/9 CONFIRMED (`run_all_pocs.G-smoke.log`); runner fixed to skip the `poc_common.py` library and include `E/prior_d23_E/poc_session_close_clock_unvectored.py` (85 PoCs total).

## 12. Local mutation results (independent of CI)
- Vectors-only (`-vo`, 3 workers, `--baseline-timeout 2400`): exit 0, 1:38:31 wall (5,807.1 s), 3,557/5,312 (67.0%): verifier 3,213/4,034 (79.6%, 1 exception), ref 344/1,278 (26.9%, 37 exceptions), 0 timeouts. Same site set as CI; 1 outcome differs (`refusal-return` @ seallink_verifier.py:10267 `_verify_0x14_tx_layout_and_spend`: local exception AssertionError(verify_log_fraud) vs CI semantic_fail) — strict-semantic classification is scheduling-dependent by ±1 (no floor impact). Files: runs/mut_vo.{stderr,stdout.gz,json.gz}, mut_vo_summary.log, mut_vo_local_vs_ci.log.
- Full (`-run`, 5 workers): exit 0, 2:12:39 wall (7,832.6 s): 5,492/5,492 (100.0%), semantic_fail 5,492, exception 0, timeout 0; adapter 180, ref 1,278, verifier 4,034; per-cell counts (adapter b/l/rr 64/77/39; ref b/l/rr/wc 333/248/511/186; verifier b/l/rr/wc 464/1127/1493/950) == floor.json `mutation_min_sites`. Files: runs/mut_full.{stderr,stdout.gz,json.gz}, mut_full_summary.log.

## 13. One-shot PoC re-run (21:57-22:07, idle host)
- `python -I audit-artifacts/draft24-cold-pre-rc1/run_all_pocs.py --scratch-worktree /home/agent/seallink-spec-d24-cold-7a6ae2d2-unpin` → `run_all_pocs.log`: **85/85 exit 0 with `RESULT: CONFIRMED`**, 10:07 wall (lead worktree PoCs: F-27 patch 93 s, Mode-4 bindings 227 s; R PoCs ≤ 22 s; others ≤ 2 s except F/poc_d24_fixes_unpinned 82 s). Scratch worktree clean afterwards.
