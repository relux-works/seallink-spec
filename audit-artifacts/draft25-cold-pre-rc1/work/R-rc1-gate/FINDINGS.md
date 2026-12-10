# Slice R (`R-rc1-gate`): draft.25 cold pre-rc1 audit of the rc1 gate, RC→Final promotion and release workflows

**Target:** `93eb597` (tree `a974ab2e`, tag `v1.0.0-draft.25`). This slice was white-box: it read and ran `tools/verify_rc1_gate.py` and the three workflows.

**Bottom line**
- **1 BLOCKER (conditional on GitHub settings).**
  - **R25-01:** the draft.24 BLK-8 / R-01 attack (a tag named `origin/main`) is fixed only in the HEAD workflow files.
  - The `deploy-site.yml` files on the signed tags `v1.0.0-draft.21`..`draft.24` (`environment: production`) and `draft.18` can still be dispatched, and they still read the short ref `origin/main`.
  - Result: an attacker gate runs and an attacker `site/index.html` is built for the production deploy job.
  - Calibration and exposure are the same as draft.24 BLK-8. The draft.24 lead recorded the tag ruleset as `refs/tags/v*` only, and the production environment as admitting `v*` tags with no reviewers.
- **2 LOW.**
  - **R25-02:** gitlinks are invisible to the "whole-tree" `--promoted-from` allowlist.
  - **R25-03:** the production deploy job installs a floating `wrangler@4` CLI while holding the Cloudflare secrets.
- **What holds:** everything else in the gate failed closed. All six draft.24 R-slice PoCs are now NOT-CONFIRMED (fixed).
- **Dry-run:** 1,295 scenarios. 1,288 behaved as expected (214 expected PASS, 1,042 failed closed for the intended reason, 32 observations); the 7 UNEXPECTED are R25-01 ×4 and R25-02 ×3.
- **Triple check on the synthetic `v1.0.0`:** all three legs pass, live.
  - Speclint: NDJSON = `03dd2f10…`, 3,845 rows.
  - `run_traces_regtest.py --self-check`: PASS.
  - Verbatim `release.yml` final path with automatic RC selection and `--promoted-from`: PASS.
- **Totals:** 1 BLOCKER, 0 HIGH, 0 MEDIUM, 2 LOW.

## Summary table

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| R25-01 | **BLOCKER** (conditional; same calibration and exposure as draft.24 BLK-8, criterion (c)) | A `refs/tags/origin/main` shadow tag still hijacks production deploys through the still-dispatchable OLD `deploy-site.yml`. The D25-FIX-01 closure covers HEAD's files only. | `CHANGELOG.md:10` (D25-FIX-01 "Replaced every short `origin/main` ref…"); `CONFORMANCE.md:68`; `README.md:111`; `v1.0.0-draft.24:.github/workflows/deploy-site.yml:25,49-56,96,166,216,238,253`; `v1.0.0-draft.21:…/deploy-site.yml:30,58-61,175,197,212`; `v1.0.0-draft.18:…/deploy-site.yml:24,49-51,100,135` | `poc_old_deploy_site_origin_main_shadow.py` → CONFIRMED; harness G5 N17 ×4 UNEXPECTED |
| R25-02 | LOW | The whole-tree promotion allowlist cannot see gitlinks (mode 160000): they can be added or re-pointed between rcN and v1.0.0. | `CONFORMANCE.md:70` ("…failing closed on ANY added … file"); `tools/verify_rc1_gate.py:1095-1103` (docstring "ZERO added…"), `:999-1060` (`_scan_whole_tree` = `os.walk` of the working tree), `:1196-1253` | `poc_promotion_gitlink_invisible.py` → CONFIRMED; G11 W11 ×3 UNEXPECTED |
| R25-03 | LOW (supply-chain hygiene) | The deploy job pins wrangler-action by SHA but runs `npm i wrangler@4` (floating) with `CLOUDFLARE_API_TOKEN`. The runtime of `wrangler-action` v4.1.3 cannot be checked offline. | `.github/workflows/deploy-site.yml:259-264` (no `wranglerVersion:`); `CHANGELOG.md:10` ("Node.js 24-native releases"); real CI log `lead/ops/job_147683998515.txt` | `poc_deploy_wrangler_unpinned.py` → CONFIRMED |

## R25-01 (BLOCKER, conditional): the `origin/main` shadow attack still works through old dispatchable `deploy-site.yml` files

**Text and claims.**
- `CHANGELOG.md:10` (D25-FIX-01, B11) says it "Replaced every short `origin/main` ref in `.github/workflows/release.yml` and `.github/workflows/deploy-site.yml` with explicit tag-immune `refs/seallink/trusted-main` … + shadow-tag `refs/tags/origin/*` fail-closed guard".
- The release headline claims "100% closure" of the draft.24 findings, which includes BLK-8.
- `CONFORMANCE.md:68`: "…`refs/heads/main` trust root … fetched via `+refs/heads/main:refs/seallink/trusted-main` with `refs/tags/origin/*` shadow-tag rejection — NEVER short `origin/main`!"

**Mechanism.**
- A `workflow_dispatch` runs the workflow file at the dispatch ref. Every immutable signed tag from `v1.0.0-draft.18` to `draft.24` still carries a `deploy-site.yml` with `workflow_dispatch:`.
- Those files stage the trusted tools, `ALLOWED_SIGNERS` and the ancestry root from the SHORT name `origin/main`. For example, `v1.0.0-draft.24:deploy-site.yml:49-56`:
  ```
  git fetch --no-tags origin main
  git show "origin/main:tools/${f}" > …   git show origin/main:ALLOWED_SIGNERS > …
  ```
  It also has `:96`/`:166` `merge-base --is-ancestor … origin/main`.
- git resolves `refs/tags/origin/main` before `refs/remotes/origin/main`.
- draft.21–24 bind the deploy job to `environment: production` (`draft.24:238`, `draft.21:197`). draft.18–20 bind no environment at all.
- draft.25 changed only the HEAD files. The old tags cannot change, and nothing in the tree restricts which refs may dispatch.

**Harness and PoC evidence.**
- Setup: a local bare origin holds draft.25 main plus synthetic signers. The verbatim `run:` blocks of each version's build job run under `bash -e` from a fresh actions/checkout emulation at the dispatch ref; the workflow file is loaded once, as GitHub does.
- The attacker has write access only (no release key, no main-merge rights):
  1. Pushes a side-branch commit relabelled `v1.0.0-rc13` and a `v1.0.0-rc13` tag signed by the attacker's own key.
  2. Pushes a lightweight tag `origin/main` pointing to a child commit X with an attacker gate, speclint and `build_site.py`, plus `ALLOWED_SIGNERS` + the attacker key.
  3. Dispatches with `version=v1.0.0-rc13`.

`poc_old_deploy_site_origin_main_shadow.log`:

```
== dispatch deploy-site.yml @ v1.0.0-draft.25 (environment: production=True, short origin/main refs=0)
   last: ('Stage trusted …', 1, 'ERROR: shadow tag under refs/tags/origin/* detected')   -> HIJACKED=False   (control)
== dispatch deploy-site.yml @ v1.0.0-draft.24 (environment: production=True, short origin/main refs=12)
   step 'Stage …': 0 / 'Resolve …': 0 ("Good "git" signature for attacker@evil.invalid") / 'Validate … verify_rc1_gate.py': 0 / 'Build static site …': 0
   attacker gate ran=True  site/index.html='<h1>ATTACKER-CONTROLLED seallink.org</h1>'  -> HIJACKED=True
(draft.21, draft.22, draft.23 identical; draft.18 (no gate, no environment) HIJACKED=True; draft.20 refused rc13 by its inline manifest heredoc)
RESULT: CONFIRMED -- current deploy-site.yml fails closed at the shadow guard, but dispatching the still-signed OLD deploy-site.yml on
['v1.0.0-draft.21', 'v1.0.0-draft.22', 'v1.0.0-draft.23', 'v1.0.0-draft.24'] (environment: production) + ['v1.0.0-draft.18'] (no environment) runs the attacker gate …
```

Harness G5 N17 gives the same picture: 4 UNEXPECTED (draft.21–24). draft.20 and draft.25 fail closed.

**Why it is conditional.** Whether the `deploy` job of those runs receives `CLOUDFLARE_API_TOKEN` is a GitHub setting, which cannot be seen offline. The draft.24 lead recorded it (REPORT, BLK-8 "Exposure", OPS-2):
- the only tag ruleset covers `refs/tags/v*`, so `refs/tags/origin/main` can be pushed by any write-access account;
- `production` has a `v*` tag policy and no reviewers, so `v1.0.0-draft.2x` refs qualify.

draft.25 shows no evidence that these settings changed. If they are unchanged, this is BLK-8 again with the same preconditions; the only extra step is a `workflow_dispatch`, which also needs only write access.

**Minimal fix (GitHub side; no tree change can fix immutable old tags):**
- Extend the tag ruleset to all tags, or at least block creation of `refs/tags/origin/*` and any tag outside `v*`.
- Restrict `production` to reviewed deployments (required reviewers, or a custom protection rule), or to the exact current release refs, so old `v1.0.0-draft.N` refs cannot obtain the secrets.
- Optionally scope the Cloudflare secrets to `production` only, so the env-less draft.3–20 workflows cannot read them.
- Record the verified settings in `decisions/` or `README`, so the closure is auditable.

## R25-02 (LOW): the whole-tree allowlist is blind to gitlinks

**Text.**
- `CONFORMANCE.md:70`: "`--promoted-from` … diffs the **entire repository tree** between `rcN` and `v1.0.0`, failing closed on ANY added, deleted, renamed, symlinked, mode-changed, or byte-modified file EXCEPT …".
- Gate docstring (`verify_rc1_gate.py:1095-1096`): "has ZERO added … files anywhere in the tree".

**Reference behaviour.**
- `_scan_whole_tree` (`:999-1060`) builds the compared set from `os.walk(base)` over the working tree.
- `git ls-files -s` is consulted only to look up modes and to reject symlinks and bytecode.
- A gitlink checks out as an empty directory (actions/checkout `submodules: false`, `git worktree add`), so it contributes no entry and is never compared.

**PoC** (`poc_promotion_gitlink_invisible.log`), using the trusted gate CLI as the workflows call it:

```
CONTROL final adds decisions/vendored.md: exit=1 :: ERROR: Promotion whole-tree file set mismatch … added=['decisions/vendored.md']
P1 final adds gitlink decisions/vendored (160000 -> 1111...): exit=0 :: OK: Non-draft RC/Final gate passed for v1.0.0 …
   git diff --raw rc1..v1.0.0 -- decisions: :000000 160000 0000000 1111111 A	decisions/vendored
P2 rc1 gate with gitlink vendored->aaaa: exit=0; final re-points vendored -> bbbb: exit=0 :: OK: … v1.0.0 …
RESULT: CONFIRMED
```

- G11 W11 confirms it: gitlinks at `decisions/vendored`, `vendored` and `conformance/p2a-regtest/vendored` pass.
- Under `tools/` a gitlink fails closed, because the empty directory triggers "Subdirectory/package shadowing".
- Adding `.gitmodules` fails closed (W11b), so nothing is fetched by `--recursive` clones. That is why this is LOW.
- It still falsifies "ANY added … file". If an RC ever carries a submodule, the final can re-point it unseen.

**Fix.** Add `git ls-files -s` entries with mode 160000 to the compared set, comparing (mode, object id) for every index path, or reject gitlinks outright.

## R25-03 (LOW): the secrets-bearing deploy job installs a floating `wrangler@4`

- `deploy-site.yml:259-264` sets `uses: cloudflare/wrangler-action@953926a2… # v4.1.3` with `apiToken`/`accountId`/`command` and no `wranglerVersion:`.
- The real draft.25 deploy (lead `ops/job_147683998515.txt`, 2026-12-09) ran:
  - `npx --no-install wrangler --version` → "npx canceled due to missing packages";
  - `npm i wrangler@4`;
  - deployed with `wrangler 4.172.1`.
- So the CLI that receives `CLOUDFLARE_API_TOKEN` is whatever npm serves for `wrangler@4` at deploy time. npm itself reported the esbuild/workerd postinstall scripts as "not yet covered by allowScripts".
- The D25-FIX-01 claim "bumped SHA-pinned GitHub Actions … to Node.js 24-native releases" cannot be checked for `wrangler-action` v4.1.3 offline (v3.x declared `using: node20`).

**Fix.** Set `wranglerVersion: "4.172.1"` (or vendor a lockfile), and record the action's `runs.using`.

## Verified clean (with numbers)

| Check | Evidence | Result |
|---|---|---|
| `verify_rc1_gate.py --self-test`, Python 3.11.18 (`venv3.11 -I`) | `selftest_py311.log` | **exit 0, 0.87 s** (RSS 67.7 MB) |
| `verify_rc1_gate.py --self-test`, Python 3.12.16 (`venv3.12 -I`) | `selftest_py312.log` | **exit 0, 0.80 s** (RSS 86.9 MB) |
| PEP 701 fix (Python 3.11 compile) | `pycompile_py311_py312.log` | 41/41 tracked `*.py` compile under 3.11 and under 3.12. Control: draft.24 `tools/verify_rc1_gate.py` FAILS to compile under 3.11, so the fix is real |
| Full gate run under Python 3.11 (not just the self-test) | `py311_full_gate.log` | rc1 exit 0 (0.51 s); v1.0.0 + `--promoted-from` exit 0 (1.07 s). Python 3.12: 0.31 s / 1.17 s |
| Static workflow facts (release/deploy-site/ci, verbatim) | `static_workflow_checks25.log` | **77/77 properties OK**, see the list below |
| LIVE `release.yml` rc1 run with canaries in every tracked `.py` plus 11 shadow modules (×2 locations) | G1 W0 | gate PASS (227 s); trusted speclint NDJSON = `03dd2f10…`, 3,845 rows (full == `--vectors-only`); **0 canaries fired** |
| LIVE `release.yml` final `v1.0.0` | G1 W1 | numeric RC selection → `git tag -v v1.0.0-rc1` → ancestry on trusted-main → worktree → `--promoted-from` → **PASS** (284 s); NDJSON label-independent |
| `deploy-site.yml` paths | G1 W2/W3/W3b, W4 | workflow_call (TOCTOU pin); dispatch from main with no version (`--select-latest-tag` → `v1.0.0`, full promotion); dispatch with version=rc1; draft skip: **8/8 PASS** |
| Triple check on synthetic `v1.0.0` | G1 W1 + G3 TC + G9 | speclint 0 errors, NDJSON canonical; `--self-check` PASS; promotion PASS |
| Same triple check with an edited regtest runner and P2A evidence | G9 | speclint and `--self-check` still pass; **the gate now fails closed** ("whole-tree allowlist violated"); GUIDE-01 left at the RC label fails in speclint AND in the gate |
| 41/41 one-byte normative flips | G3 F41 | fail closed both with `--promotion-only` and with the full gate + fresh valid v1.0.0 attestations |
| Vector and trace tampering | G3 V + G2 T09 | 11/11 vector files plus `observed-traces.json` = 12/12 fail closed; 11/11 `vector_suite_sha256` entries flipped fail closed (×4 tags) |
| 26 label-line probes | G3 LBL | all fail closed |
| Whole-tree allowlist | G11 (177/180) | Failed closed: <ul><li>8 native/bytecode names under `tools/` (`.so`, `.SO`, `.pyd`, `.pth`, `.pyc`, `.so.1`)</li><li>5 package/namespace shadows (`tools/json/__init__.py`, `tools/jsonschema/__init__.py`, …)</li><li>8 module shadows (`tools/jsonschema.py`, `json.py`, `sitecustomize.py`, `__init__.py`, `Speclint.py`, …)</li><li>`conformance/floor.json`, `tools/requirements-ci.txt`, `ALLOWED_SIGNERS`; `conformance/implementer-signers` added</li><li>**every** tracked file under `conformance/p2a-regtest/**`, `conformance/traces-regtest/**`, `decisions/**` (39), `.github/**`, `tools/**`, `archive/**`, `profiles/drafts/**` flipped by one byte (106 tracked files in total)</li><li>README/CHANGELOG mode 755, symlink, case variant, subdir copy, directory swap</li><li>GUIDE-01 not bumped, prose edit, deleted, duplicate Version line, renamed, GUIDE-02 added</li><li>11 added files in pinned dirs (incl. `.gitattributes`, `.gitmodules`, `.github/CODEOWNERS`)</li><li>ADR rename/delete, `.gitignore` edit</li><li>8 mode flips (incl. 100755→100644 on the three executable tools)</li><li>non-UTF-8, newline, trailing-space and Cyrillic-lookalike names</li></ul>Expected PASS: README/CHANGELOG content edits (allowlisted) |
| d24 R-04 class | G3 OUT, G9 | `run_traces_regtest.py` 1-byte flip and self-exempting edit, P2A evidence + SHA256SUMS, tool added/deleted/renamed/subdir/symlink, mode-only change: all fail closed |
| Shadow refs vs HEAD workflows | G5 N16, V1–V6 | Failed closed: <ul><li>`refs/tags/origin/main` at the rc and final paths, release and deploy</li><li>late shadow tag pushed after the stage step (final re-fetch guard)</li><li>any `refs/tags/origin/*`</li></ul>Tags or branches named `seallink/trusted-main`, `refs/seallink/trusted-main`, `origin/main` (branch), `heads/main`, `refs/heads/main` (tag) have **no effect**: staged gate honest, shadow never ran |
| Workflow negatives | G5 N0–N15 | Failed closed: <ul><li>final without RC; normative change</li><li>RC: wrong signer, not on main, replay, no manifest</li><li>final derived from an older RC; final not on main, wrong signer, replay</li><li>malicious tag speclint; TOCTOU pin</li><li>duplicate rc10/rc.10</li></ul>Passed as expected: rc.10 chosen over rc9, end to end |
| M-25 / L15 selectors | G4 (108/108) | `--select-rc-tag`: 29 sets × 2 shells. `--select-latest-tag` (deploy default, verbatim line): 17 sets, incl. rc.10>rc9, rc.2>rc1, final>rc, 1.10>1.9; duplicates, rc0 and draft.0 fail closed |
| FORK #5 key checks | G6 (193/193) | Failed closed: <ul><li>all 8 E[8] points as keys (identity, order 2, 4, 8), plain and sk-; stock `ssh-keygen -Y verify` ACCEPTS key-less forgeries for all 8, so the check is load-bearing</li><li>all 7 K+T aliases, plain and sk-</li><li>38 y≥p encodings; 2 negative-zero; off-curve; 31/33-byte keys</li><li>ECDSA compressed, hybrid, x+p, off-curve, infinity</li><li>`ssh-rsa`, `rsa-sha2-256/512`, `ssh-dss`, certificate types, header/blob mismatches</li><li>SSHSIG embedding K+T of a listed K</li><li>RSA or torsion release key in ALLOWED_SIGNERS</li><li>H-1 separators VT/FF/FS/GS/RS/CR/NEL/LS/PS/NUL/DEL/BOM + 25 control bytes</li><li>BLK-7 controls: same key for go and rust (ed25519/ecdsa/sk), release key as implementer, same principal, wildcard/negation/comma/cert-authority/quoted decoys</li></ul>Controls PASS: P-256, P-384, P-521, tabs, comments, `+` principal |
| Gate parser vs OpenSSH | G8 | 186 generated signer files (71 gate-accepted), 6,510 (principal, key) pairs: **0 disagreements** on accepted files; 78 files are rejected stricter than OpenSSH (fail closed) |
| jsonschema mandatory; corpus integrity | G7 (39/39) | fail closed: bare venv, `-I -S`, C01–C22 (missing/extra/symlink/mode/gitlink/untracked/case/`eol=crlf`), 7 working-tree symlinks |
| draft.24 new-code edges | G10 (31/31) | non-git exec modes; total_cases edge values; SHA256SUMS `..`/abs/dup/backslash/missing/`*`; listed-file symlink; `--select-rc-tag` CLI |
| Manifest/digest matrix | G2 (400, 0 UNEXPECTED, ×4 tags) | Final tag without `--promoted-from` fails closed ("MUST provide --promoted-from (L23)") |

**Static workflow facts** (from `static_workflow_checks25.log`):
- 0 short `origin/main` anywhere in `release.yml`/`deploy-site.yml`.
- 6 + 6 `git show`/`merge-base` trust reads, all on `refs/seallink/trusted-main`.
- The fetch runs exactly once, before any read.
- The guard is the first command of the stage step, runs again after `git fetch 'refs/tags/*'` and before RC selection, and `exit 1`s.
- No other ref shortcuts.
- `--select-latest-tag` is the deploy default; git version sort remains only in the archived-assets download loop.
- All 30 `uses:` lines are pinned to 40-hex SHAs (29 external plus the local reusable `./.github/workflows/deploy-site.yml`) with version comments. checkout v7.0.1, setup-python v7.1.0, upload-artifact v7.0.2 and download-artifact v8.0.2 are majors at or above the first node24 major of each action (auditor knowledge; the SHA↔tag mapping cannot be checked offline).
- The 23 real draft.25 CI job logs show 0 `##[warning]` lines, so no Node 20 deprecation annotation appeared.
- `-I` everywhere; `persist-credentials: false`; job graph intact; secrets only in the `deploy` job.

## draft.24 R-slice carry-over (PoCs re-run against draft.25: `d24rerun_poc_*.py/.log`)

| draft.24 | PoC | draft.25 |
|---|---|---|
| R-01 / BLK-8 (`origin/main` shadow) | `d24rerun_poc_origin_main_tag_shadow` | **NOT-CONFIRMED** for HEAD workflows: both stage steps exit 1 with "shadow tag under refs/tags/origin/* detected". **Still reachable through old workflow files → R25-01** |
| R-02 / BLK-9 (key aliases) | `d24rerun_poc_key_material_alias` | **NOT-CONFIRMED**: A1/A2 "not in the prime-order subgroup"; A3 "`ssh-rsa`" forbidden; C1/C2 controls fail closed |
| R-03 (deploy default version) | `d24rerun_poc_deploy_default_version_order` | **NOT-CONFIRMED**: 3/3 sets pick the numeric maximum |
| R-04 (regtest unpinned) | `d24rerun_poc_promotion_regtest_unpinned` | **NOT-CONFIRMED**: leg 3 fails with "whole-tree allowlist violated" (`p2a-regtest/SHA256SUMS`, `observed-result.json`, `run_traces_regtest.py`) |
| R-05 (GUIDE-01 vacuous) | `d24rerun_poc_selftest_guide01_vacuous` | **NOT-CONFIRMED**: the gate now reads GUIDE-01. Residue: the self-test still bumps its own copy and passes with a stale repository GUIDE-01, which is harmless because the live gate check works (G3/G9/G11) |
| R-06 (final without promotion) | `d24rerun_poc_old_workflow_final_without_promotion` | **NOT-CONFIRMED**: today's trusted gate refuses `v1.0.0` without `--promoted-from` even when invoked by the draft.22 workflow. The draft.3–20 workflows have no gate at all (see R25-01) |
| N-5 (mode change undetected) | G3/G11 | **FIXED**: mode changes fail closed |
| N-2, N-3, N-4, N-6, N-7 | G4 obs, G0 obs | unchanged; all fail-closed or availability-only |

## Notes and observations (no finding)

- **Promotion-only CLI.** `--promotion-only` fails closed when the final tree has no manifest but the RC has one: "removed=['conformance/independent-verification.json']". This contradicts its help text "without requiring independent-verification.json" (`verify_rc1_gate.py:1963`). It is CLI-only; workflows never use it.
- **Check order.** "RC has no manifest" now fails at the whole-tree set compare before the explicit "requires a verified … RC manifest" check. Both are fail-closed.
- **Self-test coverage.** The FORK #5 self-test controls cover order 1/2 and K+T2 only. Order 4/8 and the other aliases are rejected by the same code path (G6 K01/K02).
- **Undetectable key relations.** Ed25519 −K (negation) and other multiples of one secret are accepted as distinct keys. This class is undetectable by design; key distinctness is a hygiene check (G6 K04).
- **rc1 readiness.** HEAD main has no `conformance/implementer-signers`. The first rc1 release will fail closed at `release.yml:113` until a reviewed file is merged.
- **Allowlisted content.** README/CHANGELOG are allowlisted, and `build_bundle.py:127` / `build_site.py:1012` publish them. Final-tag bundles can therefore carry informative text that the RC never had, by design (`CONFORMANCE.md:70` item 4).

## Scenario totals (`merge_results25.log`)

| Group | Total | Exp. PASS | Fail-closed | Obs. | UNEXPECTED |
|---|---|---|---|---|---|
| G0 framing / normalization vs text | 36 | 33 | 0 | 3 | 0 |
| G1 LIVE verbatim workflows | 18 | 18 | 0 | 0 | 0 |
| G2 per-tag gate matrix (4 tags) | 400 | 23 | 369 | 8 | 0 |
| G3 promotion / flips / tamper / labels / RC manifest | 237 | 34 | 200 | 3 | 0 |
| G4 tag classification, RC and latest selection | 108 | 67 | 37 | 4 | 0 |
| G5 workflow negatives, shadow refs, old workflows | 43 | 3 | 33 | 3 | **4 → R25-01** |
| G6 signer grammar, FORK #5 keys | 193 | 14 | 176 | 3 | 0 |
| G7 jsonschema, corpus integrity | 39 | 4 | 31 | 4 | 0 |
| G8 OpenSSH differential | 4 | 3 | 0 | 1 | 0 |
| G9 LIVE speclint triple-check probes | 6 | 2 | 4 | 0 | 0 |
| G10 new-code edges | 31 | 9 | 20 | 2 | 0 |
| G11 whole-tree allowlist | 180 | 4 | 172 | 1 | **3 → R25-02** |
| **All** | **1,295** | **214** | **1,042** | **32** | **7** |

**Scenarios that do NOT fail closed:**
- G5 N17: draft.21, 22, 23 and 24 old `deploy-site.yml` with the shadow tag (and draft.18 in the PoC).
- G11 W11: gitlink at `decisions/vendored`, `vendored` and `conformance/p2a-regtest/vendored`.

**Harness defects fixed and their groups re-run:**
- G0: label counts are 73 conformance `$ref`s and 115 label lines in draft.25.
- G3 P00 / G10 E11: promotion-only needed a final manifest.
- G3 R01 / G5 N6: regexes updated for the new check order.
- G11: digest-helper fallback, and the regex for "Promotion file … differs"/"must not be executable".
- G5 V6: the final tag had to be on main.
- A disk-quota crash.

## Reproduction

All files are in `/home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/R-rc1-gate/`. Use `PY=/tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python` (3.12.16, jsonschema 4.23.0); OpenSSH is 10.2p1 and git 2.53.0.

```
$PY -P -s poc_old_deploy_site_origin_main_shadow.py [<checkout>]      # R25-01 (~3 min)
$PY -P -s poc_promotion_gitlink_invisible.py [<checkout>]             # R25-02
$PY -P -s poc_deploy_wrangler_unpinned.py [<checkout>] [<ci_log>]     # R25-03
$PY -P -s d24rerun_poc_<name>.py                                      # 6 draft.24 re-runs (all NOT-CONFIRMED)
$PY -P -s static_workflow_checks25.py [<checkout>]                    # 77 facts
$PY -P -s rc1_gate_dryrun25.py --groups G0,G2 --fresh ; … --groups G3 | G4 | G5 | G6 | G7 | G8 | G10 | G11 | G1 | G9 ; $PY merge_results25.py
(cd <checkout> && /tmp/claude-1001/s/813929563205/scratchpad/venv3.11/bin/python -I tools/verify_rc1_gate.py --self-test)
```

- Run harness groups one at a time; they share `--work`, and each tree is about 150–300 MB on a quota-limited tmpfs.
- The harness, its helpers and the PoCs:
  - `rc1_gate_dryrun25.py`, `rc1lib25.py`, `keyalias25.py`, `sshalias.py`
  - draft.24 originals in `prior-d24/`
  - results in `rc1_gate_dryrun25_results*.json` and `rc1_gate_dryrun25_G*.log`
- The audited checkout was restored with `checkout -- . && clean -fdq` (HEAD `93eb597`, clean), and the scratch work dirs were removed. Nothing was pushed, and no remote tags were created.
