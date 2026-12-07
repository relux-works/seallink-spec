# Slice R (`R-rc1-gate`): draft.24 cold pre-rc1 audit of the rc1 gate, RC→Final promotion and release workflows

**Target:** `58ab5b5` (tree `48755217`, tag `v1.0.0-draft.24`). This slice was white-box, not clean-room.

The harness blocked writing `FINDINGS.md` ("Subagents should return findings as text"), so this message is the complete report.

**Bottom line**
- **Two BLOCKERs.**
  - **R-01:** both workflows read their trust root by the short name `origin/main`. A tag literally named `origin/main` takes priority over the real branch. Anyone who can push a non-`v*` tag can therefore replace the trusted gate, speclint, the site builder, `ALLOWED_SIGNERS` and `implementer-signers`.
  - **R-02:** BLK-4 is closed only for `sk-` wrappers. One private key can still attest both Go and Rust through an Ed25519 torsion alias or an RSA exponent alias. The release key can attest one language the same way.
- **Four LOWs:** R-03, R-04, R-05 and R-06 (listed in section 3).
- **What holds:**
  - **Fixed:** H-1 (signer-file line splitting), the `sk-` aliases, M-25 (RC ordering, in both promotion pipelines), M-26 (SHA256SUMS + listed files) and M-27 (every tracked `tools/*.py`).
  - **Fail closed:** 41/41 single-byte normative flips and 26 label-line probes.
  - **Tag isolation, live:** 0 of 61 canaries fired.
  - **Triple check:** speclint, `--self-check` and `--promoted-from` all pass on a verbatim label-only `v1.0.0`; speclint and the gate ran live through the workflows.
- **Totals:** 2 BLOCKER, 0 HIGH, 0 MEDIUM, 4 LOW.

**Dry-run scenario table** (`merge_results24.py`, final run of each group)

| Group | Total | Expected PASS | Expected FAIL, closed for the intended reason | Obs. | UNEXPECTED |
|---|---|---|---|---|---|
| G0 §4.1 framing and normalization vs text | 36 | 33 | 0 | 3 | 0 |
| G1 live verbatim workflows (rc1 with canaries; v1.0.0 promotion; deploy-site) | 18 | 18 | 0 | 0 | 0 |
| G2 per-tag gate matrix (4 tags) | 359 | 24 | 327 | 8 | 0 |
| G3 promotion: flips, tamper, tools set, label lines, RC manifest | 232 | 40 | 188 | 2 | 2 → R-04 |
| G4 tag classification; numeric RC selection (`bash -e` and pipefail) | 90 | 56 | 30 | 4 | 0 |
| G5 workflow negatives + `origin/main` shadow | 27 | 3 | 20 | 2 | 2 → R-01 |
| G6 signer grammar / key independence | 96 | 9 | 79 | 2 | 6 → R-02 |
| G7 jsonschema, corpus integrity | 39 | 4 | 31 | 4 | 0 |
| G8 differential vs real `ssh-keygen` | 4 | 3 | 0 | 1 | 0 |
| G9 live speclint probes | 6 | 3 | 1 | 1 | 1 → R-04 |
| G10 draft.24 new-code edges | 31 | 9 | 20 | 2 | 0 |
| **All** | **938** | **202** | **696** | **29** | **11** (R-01 ×2, R-02 ×6, R-04 ×3) |

Every UNEXPECTED maps to a finding; none is a harness artifact.

Eight harness defects were fixed and their groups re-run before the final table:
1. G2 regexes for the new draft.24 error messages.
2. G6 S28/S33 regexes.
3. G7 C10/C11 regexes.
4. The G3 runner-neutering edit, which first patched only one of its two digests.
5. A G4 crash: `str.strip()` removed a tag's trailing NBSP, so the tag-cleanup step could not delete it.
6. The G10 non-UTF-8 stdin case is locale-dependent (either ignored or fail-closed, both safe), so it is now an observation.
7. The G8 generator first produced too few gate-accepted files.
8. The G4 `rc1/x` + `rc1` set moved to an observation, because git refuses that ref pair.

## 1. Scope & method

- **What I read:**
  - `tools/verify_rc1_gate.py` (all 1,600 lines, plus the 422-line draft.24 diff);
  - `release.yml`, `deploy-site.yml` and `ci.yml`, including their `deploy-site.yml` history on draft.3–draft.24;
  - `CONFORMANCE.md` §4/§4.1 and `independent-verification.schema.json`;
  - the self-check code in `run_traces_regtest.py` (`:140-184`, `:6642-6739`) and the stale-version lint in `speclint.py:2121-2144`.
- **Isolation:**
  - All mutable state lives under `/tmp/claude-1001/s/511564478008/scratchpad/R/`: `git clone --no-hardlinks` of the audited checkout, with HEAD and tree asserted.
  - "origin" is a local bare repo. The runner reproduces actions/checkout v4 with `fetch-depth: 0`: `+refs/heads/*:refs/remotes/origin/*` plus `+refs/tags/*:refs/tags/*`, then a forced checkout.
  - The verbatim `run:` blocks run under `bash -e`, which is GitHub's default when no `shell:` key is set (no pipefail). A `python3` shim points to venv 3.12.16 with jsonschema 4.23.0.
  - Only synthetic keys are used: ssh-keygen ed25519, ecdsa-p256 and rsa-3072, plus pure-Python Ed25519, P-256 and RSA signers (`keyalias24.py`).
  - Tool versions: OpenSSH 10.2p1, OpenSSL 3.5.5, git 2.53.0.
  - Nothing was pushed. `git status` in the audited checkout shows only `audit-artifacts/`.
- **Trees:**
  - `v1.0.0-rc1` and `v1.0.0-rc.1`: label bump of the 41 files plus GUIDE-01, the vectors' `version`, the tool `VERSION` constants, and an emulated fresh regtest record.
  - `v1.0.0`: label-only promotion of rc1. An independent line diff shows exactly 113 label lines in 41 files, and everything else is byte-identical.
- **Live speclint:** 6 runs, one at a time. Other scenarios stub the trusted speclint with the lead's canonical NDJSON, which is byte-identical to every live output (`7e6c63f7…`, 3,414 rows).

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| `python -I tools/verify_rc1_gate.py --self-test` (venv) | direct run (0.8 s); G0 `tool-self-test` | PASS |
| Live `release.yml` `rc1_gate` for `v1.0.0-rc1` with canaries in all 39 tracked `.py` plus 22 shadow modules | G1 W0 | PASS in 339 s; NDJSON == `7e6c63f7…`, 3,414 rows; **0 canaries fired** |
| Live `v1.0.0`: numeric RC selection → `git tag -v v1.0.0-rc1` → ancestry → worktree → `--promoted-from` | G1 W1 (log: speclint `PASS: 0 errors`, `Good "git" signature`, OK line) | PASS (325 s); NDJSON is label-independent |
| `deploy-site.yml`: workflow_call; dispatch without version; dispatch with version=rc1; draft skip | G1 W2/W3/W3b/W4 | 8/8 PASS |
| Triple check on a verbatim promotion | G1 W1 (speclint + gate) + G3 `TC-self-check-final` | all pass |
| §4.1 text implemented literally (draft.24 wording) == tool bytes | G0 | 41/41 files × 4 tags; `normative_content` `0f0a2648…` identical under 4 tags |
| Goldens computed independently | G0 | mini-golden `667bcef1`/`0895f8d5`/`34687cd6`, RUNNERS example `d9c2c214`, SSHSIG payload `4dda6b71`, 11-field JCS payload all match |
| 41/41 single-byte normative flips | G3 F41 | fail closed, both promotion-only and full gate with fresh attestations |
| 26 label-line probes | G3 LBL | all fail closed: value, extra space, tab, newline, trailing space, moved line, CRLF, duplicate, `Status:` change, compact `$id`, RUNNERS title, registry spacing, vectors/traces relabel |
| M-26: SHA256SUMS T1–T6, fixture-only edit, listed-file symlink, `..`, absolute, duplicate, backslash, `*name` | G3 SUMS, G10 E09–E10 | fail closed |
| M-27: 1-byte flip in 12 `tools/*.py`; tool added, deleted, renamed, in a subdirectory, or a symlink | G3 PY/OUT | fail closed |
| M-25: 29 tag sets × 2 shells | G4 | 14 select the highest N; 15 fail closed (duplicates, rc0/rc00, none). Cases: rc.10>rc9, rc.2>rc1, rc1+rc01, rc1+rc.1, rc.0, rc-1, rc1.1, RC2, trailing garbage, Arabic-Indic digit, other core |
| M-25 end to end | G5 N15a/b/c | rc.10 chosen over rc9 in both workflows; duplicate rc10/rc.10 fails closed |
| H-1: raw-byte allowlist | G6 S26 ×6, S26b ×6, S26c/d, S07, S25 ×25, A3/A4 | every injection fails closed with `Forbidden byte`: VT/FF/FS/GS/RS/CR, NEL/LS/PS, NUL, DEL, FS+CR, lone CR at EOF, BOM, 25 control bytes, CRLF, hidden key in ALLOWED_SIGNERS |
| Gate parser vs real `ssh-keygen -Y verify` | G8 | 426 generated files (366 gate-accepted), 14,910 calls. On accepted files: 12,810 (principal, key) pairs, 658 both authorize, 12,152 both refuse, **0 disagreements**. 26 files the gate rejects where OpenSSH would authorize something (stricter only) |
| `sk-` aliases (draft.23 BLK-4 PoC class) | G6 S36–S38, S46, S47, S49 | fail closed, incl. real P-256 ecdsa-sk and an ECDSA release key |
| BLK-7 controls | G2 T36–T42c, T69; G6 S27–S29, S39 | fail closed: distinct principals, plain-key reuse, release-key reuse (synthetic and real), RSA non-minimal mpint |
| Signer-source pinning | G2 T69/T70; static checks | workflows always pass origin/main signers with `--require-explicit-signers`; the tag tree's file is never used (except via R-01) |
| Workflow negatives | G5 N1–N13 | 20/20 fail closed: final without RC, normative change, RC with wrong signer / not on main / replay / no manifest, final not on main / wrong signer / replay, malicious tag speclint, deploy TOCTOU |
| Static workflow facts | `static_workflow_checks24.log` | 59/59 hold: SHA-pinned actions, `persist-credentials: false`, `-I` everywhere, origin/main staging, `needs:` graph (deploy only after gate + lint + mutation), `secrets: inherit`, secrets only in the deploy job, no tag code before the verdict |
| jsonschema mandatory; corpus integrity | G7 | fail closed: bare venv; `-I -S`; C01–C22; 7 working-tree symlinks |
| draft.24 new code | G10 | fail closed: non-git exec mode (0755/0744); `total_cases` 0 / −1 / 2^53 / 10^30 / `3414e0` / `03414` / `+3414`; lone-surrogate toolchain. U+2028, CR, NFD and emoji toolchains pass when signed consistently |
| Exception handling | code review | no success return on an error path: broad `except`s map to exit 1, no `assert` in gate logic |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| R-01 | BLOCKER | A tag named `origin/main` replaces the workflows' trust root (gate, speclint, site builder, signer files) | `release.yml:21,29,31,32,53,109,125`; `deploy-site.yml:7-10,45,53,55,56,96,150,166,216-226,238-255`; `CONFORMANCE.md:68` |
| R-02 | BLOCKER (same calibration as draft.23 BLK-4) | "Canonical key material" still admits Ed25519 torsion aliases and RSA exponent aliases: one key attests both languages, the release key attests one | `CONFORMANCE.md:68,107`; `CHANGELOG.md:27`; `verify_rc1_gate.py:483-536,1079-1084,1154-1174` |
| R-03 | LOW | `deploy-site.yml` default-version resolution still uses git version sort (M-25 sibling) | `deploy-site.yml:64-70`; `CHANGELOG.md:28` |
| R-04 | LOW | Promotion leaves the P2A regtest evidence and the regtest runner unpinned; "complete byte identity" is overstated | `CONFORMANCE.md:70`; `CHANGELOG.md:7`; `release.yml:407`; `verify_rc1_gate.py:871-941` |
| R-05 | LOW | The self-test's "triple-check verifying GUIDE-01 bump" asserts a copy it bumped itself; the gate never reads `guides/` | `CHANGELOG.md:7,28`; `verify_rc1_gate.py:1387-1418`; `speclint.py:2137-2144` |
| R-06 | LOW | Promotion is enforced only by current workflow code; the gate accepts a final tag without `--promoted-from`, and the still-dispatchable draft.21/22 `deploy-site.yml` omit it | `CONFORMANCE.md:70`; `verify_rc1_gate.py:1176-1189`; `v1.0.0-draft.22:.github/workflows/deploy-site.yml:25,144-161,206` |

### R-01 (BLOCKER): a tag named `origin/main` replaces the trust root

**Anchors.**
- `release.yml:24`: "Stage trusted gate/linter scripts, signers, and hash-pinned deps strictly from origin/main".
  - `:29` `git show "origin/main:tools/${f}"`, `:31` `git show origin/main:ALLOWED_SIGNERS`, `:32` requirements;
  - `:53`, `:125` `git merge-base --is-ancestor … origin/main`;
  - `:109` `git show origin/main:conformance/implementer-signers`;
  - `:21` `fetch-depth: 0`.
- `deploy-site.yml:7-10`: "…extracted strictly via `git show origin/main:...` … (complete tag isolation; ZERO historical-tag code execution)".
  - The same six reads are at `:53/55/56/96/150/166`.
  - `:216-226` runs the staged `build_site.py`.
  - The deploy job (`:238` `environment: production`, `:253` `secrets.CLOUDFLARE_API_TOKEN`) publishes that artifact.
- `CONFORMANCE.md:68`: "verified against `origin/main:conformance/implementer-signers`".
- gitrevisions(7): "a `<refname>` is disambiguated by taking the first match … 2. `refs/<refname>` … 3. otherwise, `refs/tags/<refname>`". The remote-tracking ref `refs/remotes/<refname>` comes later in that list. actions/checkout with `fetch-depth: 0` fetches `+refs/tags/*:refs/tags/*`.

**Failure scenario.**
1. Anyone who can push a tag whose name does not start with `v` pushes a lightweight, unsigned tag `origin/main`. Per draft.23 OPS-3 (lead to re-confirm), the only tag ruleset covers `refs/tags/v*`.
2. The tag points to commit X: a child of the release commit, never on any branch, carrying attacker versions of `tools/verify_rc1_gate.py`, `speclint.py` and `build_site.py`, and optionally of `ALLOWED_SIGNERS`, `implementer-signers` and the requirements.
3. On the next release push, or on a `workflow_dispatch` of `deploy-site.yml` on any `v*` ref (which satisfies the `production` environment's `v*` policy), every `origin/main` read resolves to X.
4. Git only prints `warning: refname 'origin/main' is ambiguous.` The ancestry checks hold because X descends from the tagged commit.
5. Result: the rc1 verdict, both trust anchors and the production site build are attacker code. This bypasses main's signed-commit and PR rules and the release key.

**PoC.** `poc_origin_main_tag_shadow.py` prints `RESULT: CONFIRMED`.
- Control without the shadow tag: the `release.yml` gate exits 1 ("Non-draft tag v1.0.0-rc1 requires …independent-verification.json").
- With the shadow tag, `release.yml` stage/verify/gate exit 0 with nothing stubbed: the staged gate is attacker code and its marker file is written.
- With the shadow tag, `deploy-site.yml` (dispatch on `refs/tags/v1.0.0-rc1`) stage/resolve/gate/build exit 0, and `site/index.html` is the attacker page.
- Harness G5 N16 ×2 is UNEXPECTED. An observation also shows an attacker-signed tag passing `git tag -v` through the shadow `ALLOWED_SIGNERS`.
- The pattern dates from draft.18 (`deploy-site.yml`) and draft.22 (`release.yml`).

**Fix.**
- Fetch main into a private, fully-qualified ref, e.g. `git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main`, and use only that ref for every `git show` and `merge-base` call.
- Fail the job if any `refs/tags/origin/*` exists.
- Extend the tag ruleset to all tags.

### R-02 (BLOCKER, calibrated to draft.23 BLK-4): key-material aliases beyond `sk-`

**Anchors.**
- `CONFORMANCE.md:68`: "distinct extracted signing SSH public keys (`go_signing_pubkey != rust_signing_pubkey`, neither appearing in `ALLOWED_SIGNERS`)".
- `CONFORMANCE.md:107`: "…cross-key-type aliases … sharing identical underlying cryptographic key material!"
- `CHANGELOG.md:27`: "extract canonical underlying cryptographic keys across all 7 allowed SSH key types … closing `BLK-4`".
- `verify_rc1_gate.py:484-487`: "…so one private key cannot attest both Go & Rust or reuse an ALLOWED_SIGNERS key".
- The identity used for comparison:
  - Ed25519 = the raw 32-byte encoding (`:497-501`);
  - RSA = `(e, n)` (`:526-535`).

**Failure scenario.** origin/main `implementer-signers` lists go → `ssh-ed25519 K` and rust → `ssh-ed25519 K+T`, with T = (0, −1) of order 2. These are two different base64 keys from one private key. OpenSSH verifies Ed25519 cofactorless and does not check the subgroup, so K's private scalar can sign for K+T: retry nonces until h is even (two tries on average). The same works with:
- two order-8 offsets;
- the release key R (rust → R+T);
- RSA go → (n, e), rust → (n, e+λ(n)). The rust signature is ssh-keygen's own signature, byte for byte, with only the embedded public key swapped.
- RSA (n, 65539), signed with a d₂ derived from the same p and q.

Expected: FAIL. Observed: exit 0 ("OK: Non-draft RC/Final gate passed") in all 6 cases, while the plain-key and `sk-` controls fail closed. Also accepted: an Ed25519 identity-point key, for which a valid attestation (R = enc(O), S = 0) exists without any private key (G6 S45). The threat model is the same as draft.23 BLK-4: the lines must be merged into main's signer file.

**PoC.** `poc_key_material_alias.py` prints `RESULT: CONFIRMED`.
- Controls C1 (same plain key twice) and C2 (the draft.23 `sk-` alias) exit 1.
- A1 (torsion alias), A2 (release-key torsion alias) and A3 (RSA e+λ, identical signature bytes) exit 0.
- Harness G6 S40–S44 and S48 are UNEXPECTED.

**Fix.**
- Ed25519 and Ed25519-sk: decode the point, reject non-canonical encodings and points outside the prime-order subgroup (`[L]A ≠ O`, which also catches small-order points), then compare the canonical encoding.
- RSA: identify by modulus n and reject reuse of n across principals and against `ALLOWED_SIGNERS`, or drop `ssh-rsa`.
- Add self-test controls for these cases.

### R-03 (LOW): `deploy-site.yml` default version still uses git version sort

**Anchors.**
- `deploy-site.yml:69`: `TAG=$(git -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname | head -n 1 || true)`.
- `CHANGELOG.md:28`: "replaced `git --sort=-v:refname` with strict numeric RC tag ranking (`rc.10 > rc9`, …) across `release.yml`, `deploy-site.yml`, and `verify_rc1_gate.py`".

**Scenario.** With tags {rc9, rc.10} or {rc1, rc.2}, a dispatch from main without a version deploys the superseded rc9 (or rc1) as the current site. The deployed tag still passes the gate, so no unverified content is published.

**PoC.** `poc_deploy_default_version_order.py` prints `RESULT: CONFIRMED` (2 of 3 sets).

**Fix.** Rank by the same numeric selector, or require an explicit `version` input.

### R-04 (LOW): P2A regtest evidence and the regtest runner are not pinned at promotion

**Anchors.**
- `CONFORMANCE.md:70`: errata outside the 41 files "MAY land … only if … live regtest evidence remain byte-identical"; also "`run_traces_regtest.py --self-check` verifies raw `artifact_sha256` on all 4 Python scripts".
- `CHANGELOG.md:7`: "Complete `--promoted-from` Byte Identity", "`conformance/p2a-regtest/` untouched".
- `release.yml:407` (release notes): "(`conformance/p2a-regtest/`, untouched)".
- `verify_rc1_gate.py:871-941` pins only `traces-regtest/SHA256SUMS` with its listed files, and tracked `tools/*.py`.

**Scenario.** `v1.0.0` is a verbatim promotion plus two edits:
- an edited `p2a-regtest/observed-result.json`, with its `SHA256SUMS` line updated;
- an edited `run_traces_regtest.py` whose `--self-check` no longer pins the runner itself.

All three legs pass (G9, live): speclint 0 errors with canonical NDJSON, `--self-check` PASS, and the gate's `--promoted-from` PASS. A 1-byte flip of the runner alone is still caught by its own self-check, and a flip in `tools/*.py` is caught by the gate.

**PoC.** `poc_promotion_regtest_unpinned.py` prints `RESULT: CONFIRMED`. Harness G3 has 2 UNEXPECTED and G9 has 1.

**Fix.** In `--promoted-from`, byte-compare all of `conformance/` except `independent-verification.json`, and check the runner's `artifact_sha256` from the trusted gate.

### R-05 (LOW, claim accuracy): the GUIDE-01 "bump verification" is vacuous

**Anchors.**
- `CHANGELOG.md:28`: "…synthetic … triple-check promotion self-test verifying `GUIDE-01` bump".
- `CHANGELOG.md:7`: "…while rejecting … missing `GUIDE-01` bump".
- `verify_rc1_gate.py:1387-1393` writes its own bumped copy of GUIDE-01, and `:1416-1418` asserts that copy.
- All four self-test promotion calls (`:1414,1429,1441,1452`) use `require_rc_manifest=False`, and the self-test runs neither speclint nor `--self-check`.
- There is no `guides/` reference outside `run_self_test`.

**What holds.** A real `v1.0.0` with GUIDE-01 left at the RC label fails closed in CI through speclint's stale-version lint. G9 confirms this live with the error "guides/GUIDE-01…: stale protocol version '1.0.0-rc1' (expected '1.0.0')". The §4 text does not require the bump, since guides are informative.

**Observed.** `--self-test` passes when the repository's GUIDE-01 reads `0.0.1-stale`. The gate's `--promoted-from` passes an un-bumped GUIDE-01 (G3 OUT-guide01, G9 observation).

**PoC.** `poc_selftest_guide01_vacuous.py` prints `RESULT: CONFIRMED`.

**Fix.** Reword the claim (the bump is a speclint lint), or check GUIDE-01's label in `verify_promoted_from`.

### R-06 (LOW): old dispatchable `deploy-site.yml` versions skip promotion

**Anchors.**
- `CONFORMANCE.md:70`: "`--promoted-from` (enforced automatically by BOTH … workflows on every final semver tag …)" and "Any normative change … MUST increment to a new release candidate".
- `verify_rc1_gate.py:1176-1189` runs the promotion check only `if promoted_from is not None`, so the gate accepts a final tag on its own (G2 T00 for `v1.0.0`).
- `v1.0.0-draft.22:.github/workflows/deploy-site.yml` has `:25 workflow_dispatch`, `:144-161` (the gate is called without `--promoted-from`) and `:206 environment: production`.
- `draft.21` is the same and also omits `--implementer-signers`, so the gate falls back to the tag tree's signer file.

**Scenario.** `v1.0.0` = rc1 + labels + MUST→SHOULD in SPEC-02, with fresh valid attestations. The current `deploy-site.yml` refuses it ("Promotion diff … SPEC-02"). A dispatch on ref `v1.0.0-draft.22` with `version: v1.0.0` runs today's trusted gate without promotion and passes. Whether the production deploy then receives its secrets is a GitHub-side question; draft.23 OPS-4 reports a `v*` tag policy and no reviewers. `release.yml` still refuses to publish a GitHub Release.

**PoC.** `poc_old_workflow_final_without_promotion.py` prints `RESULT: CONFIRMED`.

**Fix.**
- Make the gate refuse final tags unless `--promoted-from` and `--promoted-from-tag` are given.
- Protect the `production` environment (reviewers, or a policy that excludes old refs).

## 4. Prior-finding regression (draft.23 R-slice items)

| draft.23 ID | Status at draft.24 | Evidence |
|---|---|---|
| BLK-4 (R-03, `sk-` alias) | **PARTLY** | `sk-ed25519` ×3 and `sk-ecdsa` ×2 fail closed (G6), and the self-test has controls; torsion and RSA siblings fail open → R-02 |
| H-1 (R-01, splitlines hidden line) | **FIXED** | allowlist at `:621-630` with split on 0x0a: 41 byte probes fail closed; G8 0/12,810 disagreements |
| M-1 (R-02, normalization text vs tool) | **FIXED** for the corpus; latent residue | 41/41 × 4 tags; RUNNERS rule matches; `d9c2c214` reproduced. Three unused-input divergences remain (N-3) |
| M-25 (R-05, RC ordering) | **FIXED** in both promotion pipelines | G4 (58 scenarios); G5 N15a/b/c; sibling remains → R-03 |
| M-26 (R-04, SHA256SUMS) | **FIXED** | G3 SUMS T1–T6; G10 E09/E10; p2a residue → R-04 |
| M-27 (R-06, tools pinned) | **FIXED** for `tools/` | 12 tools plus 5 set/symlink probes; residue in the runner outside `tools/` → R-04 |
| L-22 (a) archived assets | **NOT FIXED** (deferred, `CHANGELOG.md:32`) | `build_site.py` diff is only the default label |
| L-22 (b) non-git mode check | **FIXED** | G10 E02/E03 |
| L-22 (c) in-repo dry-run / self-test controls | **PARTLY** | H-1 and `sk-` controls added; the triple-check claim is vacuous → R-05 |
| L-22 (d) misleading draft message | **FIXED** | G2 T03 on the draft tag |
| H-2 / N-5 (promotion coherence; `VERSION` constants) | **FIXED** / by design | the label-only `v1.0.0` passes live speclint (G1 W1); vectors and tools keep the RC label (G3 LBL) |
| N-1 (workflow-file provenance) | **UNCHANGED** (GitHub-side) | see also R-01 and R-06 |
| N-4 (CLI relaxations) | **UNCHANGED** | G2 T70 ×4, G3 R13 |
| N-6 (gate stricter than OpenSSH) | **UNCHANGED** | G8: 26 files; S08–S13, S15 |

## 5. Notes (unconfirmed / out of slice)

- **N-1.** Old `deploy-site.yml` files (draft.3–draft.22) remain dispatchable on their tag refs, and draft.21/22 bind `environment: production`. Secret scoping is GitHub-side, which I did not check. This is the basis of R-06.
- **N-2.** `--select-rc-tag` applies `strip()` and `splitlines()`, which treat Unicode whitespace and separators specially. A tag `v1.0.0-rc1<NBSP>`, `v1.0.0-rc3<NEL>` or `v1.0.0-rc2<U+2028>v1.0.0-rc9` therefore prints a name with no matching ref, and the following `git tag -v` fails closed (G4 obs). This affects availability only and needs `v*` push rights.
- **N-3.** M-1 residue (fail-closed only, on inputs absent from the corpus):
  - a two-space Version line, or a mid-line Version mention: the text-literal rule errors while the tool normalizes;
  - a conformance-schema `$comment` URL without a leading quote: the text-literal rule passes while the tool rejects.
- **N-4.** The workflows set no `shell:` key, so GitHub runs `bash -e` without pipefail. The new `RC_TAG=$(git tag … | python3 …)` returns python's status, so results are identical in both shells (G4).
- **N-5.** A mode change of a tool (100644→100755) is not detected by `--promoted-from`; this is harmless. Duplicate manifest JSON keys are last-wins (G2 T63, G10 E08).
- **N-6.** The manifest is schema-validated against the tag tree's own (attested) schema files. Python repeats the critical checks: `3414e0` passes the schema as an integer and is rejected by Python.
- **N-7.** OpenSSH on GitHub's runners (Ubuntu 24.04, 9.6p1) was not tested. Its Ed25519 verification is assumed cofactorless as in 10.2p1.

## 6. Files created

All in `/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/R-rc1-gate/`:
- **Harness:** `rc1_gate_dryrun24.py`, `rc1lib24.py`, `keyalias24.py`, `sshalias.py`, `static_workflow_checks24.py`, `merge_results24.py`. The draft.23 originals are kept in `prior-d23/`.
- **Results:**
  - merged: `rc1_gate_dryrun24_results.json` and `merge_results24.log`;
  - per run: `rc1_gate_dryrun24_results_{G0,G2_G3_G5_G7,G4_G6,G8,final_A,final_A2_G4_G10,final_B_live}.json`;
  - logs: `rc1_gate_dryrun24_*.log` and `static_workflow_checks24.log`.
- **PoCs** (each with a `.log`, each `RESULT: CONFIRMED`):
  - `poc_origin_main_tag_shadow.py`
  - `poc_key_material_alias.py`
  - `poc_deploy_default_version_order.py`
  - `poc_promotion_regtest_unpinned.py`
  - `poc_selftest_guide01_vacuous.py`
  - `poc_old_workflow_final_without_promotion.py`
- **Re-run** from the repo root: `…/venv312/bin/python -P -s audit-artifacts/draft24-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun24.py --groups G0,…,G10 [--force-live]`, then `merge_results24.py`. Scratch workflow logs are kept in `/tmp/claude-1001/s/511564478008/scratchpad/R/rc1gate{,-live}/h/`.
