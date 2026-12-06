# Lead log: draft.23 cold pre-rc1 qualification (session cc2b6a85)

All times are UTC on 2026-12-06 unless noted.

**Python.** CPython 3.12.16 venv, built with `pip install --require-hashes -r tools/requirements-ci.txt`: jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0, jsonschema-specifications 2024.10.1. System CPython 3.14.4 is not used for any gate run.

## Setup and identity
- **Clone.** A fresh clone from GitHub went into `/home/agent/seallink-spec-d23-cold-cc2b6a85`, with branch `audit/draft23-cold-pre-rc1-cc2b6a85` created at the tag.
  - The plain brief branch name was already checked out locally in the shared checkout `/home/agent/seallink-spec`.
  - Two non-Claude `agy` sessions (pids 597422 and 597610) started the same brief there 2–3 minutes before this session, and a `codex --yolo` session joined later.
  - Twin sessions ran their own mutation audits: one in `/home/agent/seallink-spec/.temp/draft23-review/` and one with `/tmp/venv-d23-audit`. That pushed the load average above 38 on 12 cores.
- **Identity.**
  - `v1.0.0-draft.23` → tag object `d750960bd4acf0d7b05a84d4cec09d95024faff6` → commit `945e99c2f0dc4c0b10bc331a743aeabff2cf267f` → tree `5aa98fec19359ed4784e03819babb7cd29c42ca1`. All three match the brief.
  - `origin/main` is the same commit.
  - `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v v1.0.0-draft.23` → `Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`.
- **Commit signature.** Commit 945e99c is signed by the bot key `SHA256:63rp3DJz29F8BZCMoD8HbG+fgPaIat2wBRse0vRp34E` (GitHub `verified: true`, `reason: valid`), which is not in `ALLOWED_SIGNERS` ("No principal matched").
  - `ALLOWED_SIGNERS:1` now scopes the file to "signed annotated release tags (v*)", so the draft.22 OPS-7 wording conflict is gone. D23-FIX-13 delivered that change.
- **Worktrees** (detached at the tag, never modified): `-run` (full speclint + full mutation), `-vo` (vectors-only speclint + vectors-only mutation), `-probe` (reference probes, floor probe and live check). Mutation temp copies go to `/home/agent/seallink-spec-d23-cold-cc2b6a85-tmp/` on disk, so they do not fill the tmpfs `/tmp`.

## Scope 2: local execution
| Check | Result | Evidence |
|---|---|---|
| hash-seed probe | `PYTHONHASHSEED=1` → `hash("seallink")=297174756250552625`; `=42` → `-1413514254437344078` (distinct) | `runs/seed_probe.txt` |
| `PYTHONHASHSEED=1 python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` | exit 0, `PASS: 0 errors.`, 3,261 rows, sha256 `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`, 1:32.50 wall, 560 MB RSS | `runs/speclint_full_seed1.*` |
| `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson` | exit 0, `PASS: 0 errors.`, byte-identical (`cmp`), 1:15.34 wall; banner now says "verifier meta-mutations skipped (--vectors-only)" (draft.22 "0/10" cosmetic fixed) | `runs/speclint_vo_seed42.*`, `runs/ndjson.sha256` |
| NDJSON row invariants | 3,261/3,261 `ok:true`; every line canonical sorted-key compact JSON; 5 members exactly; 0 REFUSE⇔code violations; 0 duplicate (suite,id); suite blocks sorted; verdicts REFUSE 2276 / ADMIT 613 / PASS 156 / ADMIT_AUTONOMOUS 127 / ADMIT_WARD 79 / FAIL 8 / UNCERTAIN 2 | inline; `runs/canonical_full_seed1.ndjson.gz` |
| "0 contradictory `ok=true` rows" | 2,903 security + matrix cases: row (verdict, code) == vector `expected_verdict`/`expected_refusal` for all; 0 contradictions | `runs/ndjson_vs_expected_security_matrix.log` |
| traces-regtest `sha256sum -c SHA256SUMS` | OK ×2 | `check_traces_evidence_d23.log` |
| p2a-regtest | `sha256sum -c` OK ×3; tree `2e513a722d7f0cd900a13aece0f31289349f2a5b` at draft.18–23, last touched in draft.2 (`4ff84e2`) | inline |
| traces evidence (clean-room, no `tools/` import) | 21/21 `artifact_sha256` match the on-disk bytes. 21/21 `artifact_content_sha256` reproduced with the CONFORMANCE §4.1 label normalization (tag `v1.0.0-draft.23`; the 4 `.py` files raw). 19/19 raw-tx single SLNK OP_RETURN, with the action byte equal to the key and the txid recomputed; the set equals the 19 non-reserved registry actions. 78 txs; `final_tip_height` 1375; `elapsed_seconds` 1436.12; node `/Satoshi:28.0.0/`. README "111 live + 4 offline" = number of entries in each trace's `verdicts` map (5+10+13+3+10+9+15+21+25 = 111) + the 4 `offline_supplementary_checks` | `check_traces_evidence_d23.py`, `.log` |
| Trace 09 §9.6 `OP_NOP`-only `CNameScript` | Recorded only as `{op_nop_txid: d02ce7f7…, testmempoolaccept_allowed: true, history_truncated: false, updates_count: 5, verdict: ADMIT}`. The raw tx is NOT persisted, unlike the 19 OP_RETURN txs, so the script shape cannot be re-verified from `observed-traces.json`. `run_traces_regtest.py:6155-6160` builds `0x53 <name> <val> 0x61 <P2WPKH>` and asserts it byte-for-byte (`:6191`) | `check_traces_evidence_d23.log` |

## Scope 1: the 4 attestation digests from text only
`work/lead/digests_from_text.py` implements CONFORMANCE §4.1 literally and imports nothing from `tools/`.
- **Mini-golden.** `667bcef1…`, `0895f8d5…` and the 2-line manifest → `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. Reproduced; no backslashes in either normalized byte string.
- **`normative_tree_sha256`** = `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5`, the same as the tool and both peers.
- **`vectors_tree_sha256`** = `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d`, the same as the tool and both peers. Manifest rel paths are `vectors/<name>`.
- **`live_traces_sha256`** = `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4`, the same as `SHA256SUMS:1`.
- **`normative_content_sha256`** (tag `v1.0.0-draft.23`) cannot be derived from the text as written:
  - CONFORMANCE.md:88 tells the implementer to replace `(v<bare>)` → `(<RELEASE_TAG>)` on RUNNERS line 1, without backticks. The same line escapes literal backticks for the Markdown rule.
  - The real RUNNERS.md:1 ends with ``(`v1.0.0-draft.23`)``, so the literal rule matches 0 times and fails closed.
  - Keeping the backticks gives `ccd82c0e…`, which equals the tool and both peers. Dropping them gives `d2bb0a87…`.
  - Both clean-rooms chose keep-backticks. The Rust REPORT flags the same defect as an editorial finding.
  - PoC: `poc_runners_title_normalization.py`.

## Peer clean-room triangulation
The remote branches appeared around 22:10Z: `origin/audit/draft23-cleanroom-go@21e0bb1` and `origin/audit/draft23-cleanroom-rust@b4a67f4`.
- **Go:** status `pass`, NDJSON `214c7a03…`, 3,261/3,261, byte-identical to the canonical file; all 4 digests match.
- **Rust:** status `fail`, NDJSON `88c4ad04…`, 3,259/3,261; all 4 digests match. Two rows differ:
  - NDJSON 883 `d10-b2-bearer-depth2-stop-coin-spent-refuse`: canonical ADMIT, Rust REFUSE `INVOKE_CONSTRAINT_FAILED`.
  - NDJSON 3051 `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit`: canonical ADMIT, Rust REFUSE `CHAIN_FRAME_INVALID`.
- **Lead verification of both Rust rows** (`peer/poc_peer_raw_input_omission.py`): **CONFIRMED**.
  - RUNNERS §2/§2.0 "Zero Hidden Implicit Behavior" gives no omission default for `raw_input_hex` / `executed_resource_path` / `raw_body_hex` / `raw_brief_hex` / `raw_message_hex`.
  - SPEC-06:194 calls these bindings "mandatory raw-payload digest/size bindings … -> `INVOKE_CONSTRAINT_FAILED`", and PROFILE-agent-v1:50 says the host "MUST verify".
  - 6 of the 7 ADMIT-expecting `agent/tool` invocation cases supply `raw_input_hex`; only the new draft.23 case omits it.
  - The reference skips the binding when the bytes are omitted: `if raw_input_bytes is not None:` (2 guards). Supplying ANY bytes flips both rows to `INVOKE_CONSTRAINT_FAILED`.
  - For 3051, the correct preimage (`7b22636d…`, sha256 `26f9a6d6…`) plus `/workspace/tests` → ADMIT; a wrong path → `INVOKE_CONSTRAINT_FAILED`.
  - For 883, no preimage of `55a68663…` exists anywhere in the corpus.
  - The TEA-scope half of 3051 (which walks a configured TEA governs) was sent to slice C for a text ruling.
- **Go's other notes**, forwarded to the slices:
  - B1, post-custody-break `0x0b` cutoff precedence vs the registration lower bound → slice T;
  - RUNNERS:277 `*_bad_sig` location (Rust reports it too) → slice H;
  - RUNNERS:307 `expected_*` vs `decoded` → slice A;
  - policy-apply kind/host order → slice F;
  - 5 non-exempt negatives without block mappings → slice D.

## Regression: draft.22 lead PoCs re-run on draft.23 (`regression_d22/*.d23.log`)
| draft.22 ID | draft.23 result |
|---|---|
| BLK-1 (`d17-mut-state3-…`, tip stale) | Fixed. The fixture's observation is now fresh, and a header-stale variant → `CHAIN_TIP_STALE` (the reference now checks the observation). |
| BLK-2 (self-funded flag) | Fixed in the reference/fixture. The published row now has a genuine NAME_NEW prevout. Slice D re-checks the physical side. |
| BLK-3 (tip_value_validated after transfer) | Fixed. The expected cursor now has `tip_value_validated=false`; the reference ADMITs with the text-derived cursor. |
| BLK-4 (`chain_scope` default) | Fixed. Both rows now carry an explicit `chain_scope: null`. An omitted `chain_scope` now behaves exactly like the RUNNERS:91 default (`probe_chain_scope_omitted.py`). The old PoC's CONFIRMED is stale: it assumed the published fixture omits the key. |
| BLK-5 (same-block inert update veto) | Fixed. Dropping the inert update no longer changes the outcome; slice F re-checks the text. |
| BLK-6 (compact TEA false ADMIT) | Fixed in the reference: a compact TEA now → `CHAIN_FRAME_INVALID`. Slice C re-checks the text and schema. |
| H-1 (RFC 9162 rule (v)) | Fixed. The draft.23 text, implemented literally, matches 16/16 consistency vectors (`poc_spec05_rfc9162_init_d23_text.py`). The old PoC's CONFIRMED is stale because it hard-codes the draft.22 sentence. |

## CI / Release (ops)
- **CI main @945e99c** (run 47698356715) and **Release v1.0.0-draft.23** (run 47698397703) were both all green, including `Deploy seallink.org to Cloudflare Pages`. The draft.22 OPS-1 secret pass-through failure is fixed (`release.yml:421 secrets: inherit`).
- **Full mode in both runs:** verifier 1410/1410, 898/898, 423/423, 1050/1050 = 3,781; ref 504/504, 186/186, 322/322, 249/249 = 1,261; adapter 39/39, 63/63, 76/76 = 178. Total **5,220/5,220**, with 0 exceptions and 0 timeouts in every job.
- **Vectors-only in both runs:**
  - verifier 784/898, 895/1050, 388/423, 1082/1410 = **3,149/3,781 = 83.28%**, 0 exceptions;
  - ref **328/1,261 = 26.0%** with **35 exceptions** (`semantic_fail=328, exception=35, timeout=0`). The CHANGELOG claims "0 timeouts" for ref, which is accurate, and does not claim 0 exceptions for ref.
- **Release:** `immutable: true`, published 21:32:09Z, prerelease. Assets:
  - `.md` 1,628,898 B `bc187f93ad610705a3bfa7ddee2d6b90c588f6d546d5b938ff2fa01d6da22b34` (= brief);
  - `.html` 2,226,390 B `83e963fa95f91efcfbf1b7b0e289cebd311fa48362b7b29849225016dc114361`;
  - two `.sha256` files.
  - A local `build_bundle.py --version v1.0.0-draft.23` rebuild is byte-identical.
- **Live site** (22:21:04Z, 153 requests; `live/live_parity_draft23.{json,log}`):
  - The current `.md`, `.html` and both `.sha256` files are byte-identical to the Release assets.
  - 17/17 schemas under `/releases/v1.0.0-draft.23/` and the `/schemas/` aliases are byte-identical to the tag; 10/10 registries; 38 ADR pages.
  - 0 Cloudflare Web Analytics / Email Obfuscation / Rocket Loader / `/cdn-cgi/` markers in 64 HTML bodies.
  - `.md` parity holds for draft.2; `.md` + `.html` parity holds for draft.3–draft.22. draft.17 has no Release to compare. draft.1 returns 404; it was never archived and is outside the brief.
  - UA matrix: curl, Chrome/131, python-requests, Go-http-client and reqwest → 200. stdlib Python-urllib → 403 (platform layer).
  - Headers: CSP + nosniff present, no HSTS.
- **OP-01 posture** (`ops/rulesets.json`, `ops/environments.json`), unchanged from draft.22 apart from the required-check rename:
  - "Protect immutable release tags" (`refs/tags/v*`): creation, update, deletion, non-FF, required signatures, linear history.
  - "Protect main": signed commits, PR with 0 approvals, and the required checks `Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check` + `Portable Verifier Aggregate Floor Gate` (renamed per D23-OPS-02; it matches the CI job name). Full-mode mutation jobs are not required checks.
  - Environment `production`: `v*` tag policy only, no reviewers, `can_admins_bypass: true`.
- **Slice C early verdict on NDJSON 3051** (agent message; PoC `work/C-logs-tea-budgets/poc_tea_inclusion_checkpoint_scope.py`, RESULT CONFIRMED): the TEA-scope half is ALSO not determined by the text.
  - **R1, ADMIT (reference):** the TEA governs only the head/handover ancestor chain (SPEC-05:141, PROFILE-artifact:35).
  - **R2, CHAIN_FRAME_INVALID (Rust):** the TEA governs every checkpoint walk (SPEC-05:155 "whenever a cold or warm checkpoint walk … validates against a pinned TEA"; :157 "MUST actually encounter"; :158 "reject any non-exact checkpoint … `p.seq <= anchor.seq`").
  - No text says how `LogCtx.checkpoint` (the inclusion checkpoint) is authenticated relative to `head_checkpoint`/`checkpoints_proof`.
  - Of 5 TEA × inclusion-checkpoint pairs in the corpus, only this vector discriminates.
  - Row 3051 therefore has two independent text gaps (host raw-input omission + TEA scope).

## Triangulation with the parallel non-Claude audit (`origin/audit/draft23-cold-pre-rc1@f5edc0e`, pushed 22:30:56Z)
That audit is NO-GO. B1 is the same pair of Rust-divergent rows. Its other items were routed to the slices for independent verification:
- M1, SHA256SUMS not compared by `--promoted-from` → R;
- L3, signer `splitlines` → R + lead;
- L2, ADR-037 "110 live verdicts" → G;
- M2, RUNNERS:126/307/308/338 field paths → B;
- H1, post-break cutoff precedence → T (same as Go's B1);
- M3, 5 negatives without block mappings → D (same as Go's scan).

Lead verified the `splitlines` item at unit level (`poc_signers_splitlines_differential.py`, RESULT CONFIRMED):
- `parse_ssh_allowed_signers` uses `str.splitlines()`, which also breaks on VT/FF/FS/GS/RS/CR, and only afterwards checks each line for control characters.
- A `# … retired<VT>rust-impl ssh-ed25519 KEY2` line therefore authorizes KEY2 for `rust-impl` in the gate, while `ssh-keygen -Y find-principals` reports "No principal matched" (one comment line).
- The §4.1 grammar forbids control characters. R is testing the end-to-end attestation.

## Lead reference verification of slice BLOCKER/HIGH candidates
- **`floor.json` closed top level:** `speclint --strict --require-jsonschema` with an injected unknown key `min_foo` → `ERROR: conformance/floor.json: unknown top-level keys ['min_foo']`, exit 1 (`probe_floor_unknown_key_speclint.log`). `mutation_audit.py`: 72/72 variants fail closed (`probe_floor_json.log`; NOT-CONFIRMED = claim holds).
- **D-01** (`peer/probe_reference_d01_t03.py`): the reference outcome IS driven by lineage `prev_input.sighash_bytes`.
  - Setting `sighash_bytes := [1]`, as the witness says, flips `d12-h1-non-sighash-all-0x13-inert-admit` ADMIT_AUTONOMOUS → REFUSE ORIGIN_BINDING_INVALID.
  - The same change flips `d19-mc3-v13-t-offer-non-owner-authored-rejected` → `REBIND_OUTCOME_MISMATCH:promoted`.
  - Both peers match the canonical rows, so the rating is HIGH under the draft.22 calibration.
- **T-03:** the reference REFUSES the witness-stripped page with `TICKET_PROOF_INVALID`; the honest page gives `ORIGIN_STATUS_INCOMPLETE`. The reference therefore carries a check PROFILE:75 does not state, so this is a text-level false-ADMIT gap and the reference is not exploitable.
- **T-01:** the reference → REFUSE `TICKET_PROOF_INVALID`, i.e. the PROFILE:71 reading.
- **C-02** (`peer/probe_reference_c02_warm_interior.py` + code reading):
  - The reference warm walk does NOT stop at the persisted predecessor terminal head. It continues through `ex_pred.predecessor_log_id` and requires every ancestor's persisted terminal head, or a TEA at that log id (`seallink_verifier.py:9935-10060`). If one is missing it refuses `CHAIN_FRAME_INVALID`.
  - Accordingly, the warm variant with only L4's head persisted refuses `CHAIN_FRAME_INVALID`, both with and without the L1 closure.
  - The text says the opposite. SPEC-05:186 has the walk "stopping at … persisted `terminal == true` `journal.log_heads[predecessor_log_id]` in O(1)". SPEC-05:107 gives `known_lineage_lids = {log_id} | valid_pred_lids | {root_log_id}`, and SPEC-05:189 has the persisted head record only `root_log_id`/`predecessor_log_id`.
  - Conclusion: the safe rule exists only in the reference. A text-literal implementation ADMITs the frozen or closed descendant, and no vector covers the warm interior case.
- **B-01, by code reading:**
  - The reference `FencedJournal.append()` (`seallink_verifier.py:1264-1273`) raises `JOURNAL_LOST` whenever `chain_scope is None`. Binding happens only in `bind_chain()` (`:934-955`), which the verifier entrypoints call before appending.
  - So the canonical `JOURNAL_LOST` for `d19-mc1-cas-null-chain-scope-lost` (NDJSON 2112) comes from that unstated rule (slice B reading R4). SPEC-06:213 ("Every `append` MUST execute `check_continuity()` unconditionally") and :215 (binding inside `check_continuity`) say otherwise.
  - Both peers reproduce the row, so it is HIGH.
- **H-01:** canonical row 2066 (`WIRE_KEY`) needs `DeviceSignatureEntry.pk` typed by `policy.alg`, which the text never states. Both peers reproduce it, so it is HIGH under the draft.22 calibration (slice H rated it MEDIUM and flagged it as HIGH under that calibration).
- **F-01:** the lead read SPEC-04:62 and confirmed the alien `link.origin` on an owner-authored B_1 update gives `ORIGIN_UNVERIFIED` there, while the canonical rows 2895/2896 say `ORIGIN_BINDING_INVALID`. Both peers reproduce them, so it is HIGH.
- **M-28 re-run** (`poc_ref_vo_survivors_in_verifiers.py` on CI job 146236422262): 933 not-killed ref vectors-only mutants across 125 functions, 566 of them in verify/parse/check/decode/validate/jcs routines.
  - Largest: `verify_segwit_name_update_proof` 77, `verify_legacy_firstupdate_proof` 53, `check_guardian_policy_consistency` 33, `parse_bip66_der_sig` 25, `verify_signature_set` 20, `verify_envelope_signatures` 19.
  - The draft.23 wording (CONFORMANCE:63, CHANGELOG:7) now says "signing/transaction-construction helpers and additional defensive parse/SPV edge branches", so the claim is mostly honest now; it remains a residue for signature-set / guardian-policy survivors. PARTLY fixed → LOW.
- **Gate sk-alias (slice R `poc_sk_alias_one_key.py`)**, independently re-run by the lead with a separate `POC_WORK` and freshly generated keys: CONFIRMED (`lead_rerun_poc_sk_alias_one_key.log`).
  - The honest attestation passes.
  - The plain one-key control (C1) and the plain release-key control (C2) fail closed.
  - A1 (`ssh-ed25519` + `sk-ssh-ed25519@openssh.com` of ONE key), A2 (two sk application strings) and A3 (the release key's sk encoding signing rust) all exit 0 through the real `verify_rc1_gate.py`.
  - `ssh-keygen -Y verify` reports Good for the software-made ED25519-SK signature.
  - This is the draft.22 BLK-7 class: the gate fails open on implementer key separation.

## Local mutation runs (this host)
- **Vectors-only** (`-vo` worktree; `python -I tools/mutation_audit.py --target all --mode all --strict-semantic --vectors-only --workers 4`): exit 0, 1:14:37 wall.
  - 3,477/5,042 overall.
  - Verifier 3,149/3,781 = 83.28%, 0 exceptions: boundary 388/423, logic 895/1050, refusal-return 1082/1410, wrong-code 784/898.
  - Ref 328/1,261 = 26.0%, 35 exceptions, 0 timeouts: boundary 100/322, logic 75/249, refusal-return 113/504, wrong-code 40/186.
  - The not-killed (survived + exception) tuple set is identical to CI main run 47698356715's five vectors-only jobs: 1,495 = 1,495, 0 differences (`runs/mut_vo_vs_ci_survivors.log`).
- **Full mode** (`-run` worktree; `--target all --mode all --strict-semantic --min-kill-pct 100 --workers 6`): still running at the first commit. Its baseline guard took about 21 min under the load from the twin sessions' parallel audits; the result follows in a later commit.
- **Full mode, local** (`-run` worktree, 6 workers): exit 0, 1:33:17 wall (`complete in 5494.3s`).
  - **5,220/5,220 (100.0%)**: `semantic_fail=5220, exception=0, timeout=0, not_killed=0`.
  - Per file: adapter 178/178, ref 1261/1261, verifier 3781/3781.
  - Per operator: boundary 808, logic 1375, refusal-return 1953, wrong-code 1084.
  - All 11 target × operator cells equal CI and the `floor.json` `mutation_min_sites` (`runs/mut_full_summary.log`, `runs/mut_full.{json,stdout}.gz`).
