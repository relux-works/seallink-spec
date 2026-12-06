<!-- Saved by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice R (`R-rc1-gate`): dry-run of `tools/verify_rc1_gate.py` and its workflow wiring at `v1.0.0-draft.22` (`20750ef`)

The environment blocks report files, so this message is the complete report. Harness, JSON results, logs and PoCs are in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/R-rc1-gate/`.

**Bottom line:**
- **The gate's own checks hold.** Every required scenario fails closed for the intended reason, under all 4 tags.
- **The live end-to-end path passes for rc1 and v1.0.0.** NDJSON is byte-identical to `d4f6c325…f35dc` (3148 rows).
- **Promotion catches every non-label edit.** 41/41 single-byte normative flips and 10/10 vectors/traces flips are caught by `--promoted-from`.
- **But the gate can be bypassed or under-enforced:** 2 HIGH, 3 MEDIUM, 4 LOW (table in §3).

**Harness result:** `RESULT: 527/552 scenarios as expected; UNEXPECTED=25 {"R-01": 7, "R-02": 2, "R-03": 6, "R-04": 3, "R-05": 5, "R-06": 2}`. Every UNEXPECTED line maps to a finding and none is a harness bug. The harness exits 1 by design whenever anything is UNEXPECTED.

## 1. Scope & method

- **Not clean-room.** I read the four scripts and two workflows named in the brief, plus `ci.yml`, `tools/speclint.py` (version lint only) and `tools/build_site.py` (loader only).
- **Isolation.**
  - Everything ran in the fresh clone `/tmp/claude-1001/s/461165892664/scratchpad/rc1gate/clone`, detached at `20750efe…`, and in throw-away copies under that directory.
  - The audited checkout was only read. Its `git status` shows only the untracked `audit-artifacts/`. Nothing was pushed.
- **Environment.** venv CPython 3.12.16 with jsonschema 4.23.0, OpenSSH 10.2p1, git 2.53.0, go 1.26.8 (used only for R-09).
- **What the harness does** (`rc1_gate_dryrun.py` + `rc1lib.py`):
  - **Integrity (G0).**
    - Builds one tree per tag: `v1.0.0-draft.22`, `v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0`.
    - Rewrites only the 113 label lines the tool normalizes (14 Version lines, RUNNERS.md line 1, 10 registry versions, 17 `$id`, 71 `$ref`), plus GUIDE-01's Version line, which speclint's version lint needs. An independent line diff proves nothing else changed.
    - Computes digests with the tool's own functions, cross-checked against an independent re-implementation.
    - Validates the manifest against `independent-verification.schema.json` and signs §4.1 payloads with `ssh-keygen -Y sign -n seallink-rc-attestation-v1`.
  - **Live end-to-end (G1).**
    - Runs the workflow `run:` blocks verbatim, extracted from the YAML.
    - Uses a local bare `origin`: its `main` holds a test release key and the reviewed `implementer-signers`, and the tags are SSH-signed.
    - Covers `release.yml:29-74`, `:86-89` and `:95-111` on `v1.0.0-rc1`. The speclint step was live: full + `--vectors-only` + `cmp`, 530 s.
    - Covers `deploy-site.yml:50-56`, `:64-130` and `:144-161` on `v1.0.0`, with live origin/main speclint (360 s).
    - The live NDJSON is cached by git tree id; `--force-live` recomputes it.
  - **Groups G2–G7.**
    - G2 tag matrix: about 80 scenarios per tag.
    - G3 promotion.
    - G4 draft branching.
    - G5 tag code before the gate.
    - G6 allowed_signers parsing.
    - G7 schema-less mode, corpus shape, symlinks.
  - **How expectations are judged.** "Expected" means what CONFORMANCE.md §4, CHANGELOG D22-FIX-14/15 and the tool docstring promise. A FAIL only counts if the error proves the intended check fired.

**Re-run** (from the repo root; about 5 min with the cache, about 20 min with `--force-live`):
```
/tmp/claude-1001/s/461165892664/scratchpad/venv312/bin/python audit-artifacts/draft22-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun.py | tee audit-artifacts/draft22-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun.log
```
Options: `--force-live`, `--fresh`, `--groups G0,…,G7`, `--work DIR`, `--out JSON`.

**Per group:**

| Group | As expected | UNEXPECTED |
|---|---|---|
| G0 | 19/19 | 0 |
| G1 | 8/8 | 0 |
| G2 | 329/329 | 0 |
| G3 | 131/136 | 5 (R-05) |
| G4 | 15/21 | 6 (R-03) |
| G5 | 11/13 | 2 (R-02) |
| G6 | 2/9 | 7 (R-01) |
| G7 | 12/17 | 3 (R-04) + 2 (R-06) |

The original live G1 run is saved separately as `rc1_gate_dryrun_G1_live.{log,json}`.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Collector returns exactly 41 files incl. the 17th schema, under 4 tags, in git and non-git mode | G0 `collector-41:*`, `non-git-collector` | holds |
| Tool digests equal an independent re-implementation | G0 `indep-digests:*` | equal, 4 tags |
| `normative_content_sha256` is the same under all 4 tags; raw `normative_tree_sha256` differs per tag | G0 `content-sha-invariant`, G3 `rc1-final-content-equal` | `c69cebab…` everywhere |
| rc1 and v1.0.0 roots are byte-identical outside the 113 label lines (+ GUIDE-01 Version) | G0 `rc1-vs-final-only-labels` | holds |
| CONFORMANCE.md §4.1 golden example (sha `4dda6b71…`) verifies; my 11-field payload equals the tool's | G0 `golden-4.1`, `payload-11-fields` | holds |
| **Live end-to-end PASS** via verbatim `release.yml` steps on signed `v1.0.0-rc1`, and via `deploy-site.yml` steps on `v1.0.0` | G1 `W0-*`, `W0b-*`; `rc1_gate_dryrun_G1_live.log` | PASS, NDJSON `d4f6c325…`, 3148 rows |
| Valid distinct Go+Rust attestations pass under all 4 tags; `--skip-if-draft` skips only `v1.0.0-draft.22` | G2 `T00–T02` | holds |
| All required fail-closed cases, each separately, under all 4 tags (list below) | G2 `T03…T68` | 311/311 FAIL, intended reason |
| repo_commit format is enforced by code even without jsonschema (8 variants under `python -I -S`) | G2 `T24-*-noschema` | fails closed; draft.21 L-13(c) fixed |
| Promotion: `--promotion-only`, full gate + `--promoted-from`, explicit rc tag, rc.1 root all PASS; wrong rc tag FAILs | G3 `P00–P04` | holds |
| **41/41** single-byte flips outside the labels fail closed, both promotion-only and full gate with fresh valid attestations; the error names the flipped file | G3 `F41-*`, `F41-summary` | 41/41 + 41/41 |
| 9 vectors files + observed-traces flips fail closed, both modes | G3 `V-*` | 10/10 |
| Invalid edits inside labels fail closed (13 probes, list below) | G3 `LBL-*` | all FAIL |
| RC-manifest checks work when the RC manifest is a regular JSON object (normative_content / go ndjson / rust total_cases mismatch) | G3 `R05–R07` | FAIL closed |
| Working-tree symlinks fail closed (file, registry file, `spec/`, `vectors/`, vector file, observed-traces, `conformance/`, non-git `spec` link) | G7 `M08–M14` | FAIL closed |
| Tag-signature check is real: a tag signed by a key outside origin/main `ALLOWED_SIGNERS` is rejected | G5 `W3-control-wrong-signer` | "No principal matched", FAIL |
| Today's origin/main has no `conformance/implementer-signers`, so any non-draft tag fails at the staging step even with a valid manifest | ad-hoc run with the same helpers | `git show` exit 128 at `release.yml:96` |
| `deploy-site.yml` build job runs no tag code before its gate, so it fails closed for the malicious-tag cases | G5 `*:deploy-site-gate` | FAIL closed |
| draft.21 L-13(b) "one key may attest both" | G2 `T36–T39` | plain configs now rejected (but see R-01) |
| draft.21 L-13(d) "NDJSON rows not inspected" | G7 `M15` | unchanged by design; speclint exits 1 first |

**Fail-closed cases covered by G2 (`T03…T68`):**
- Manifest presence and tag:
  - no manifest, including `--skip-if-draft` on a non-draft tag;
  - manifest tag of the other spelling;
  - CLI tag that disagrees with the tree labels.
- Digests: normative_tree, normative_content, vectors_tree, suite and live_traces mismatch.
- NDJSON: sha mismatch in an entry; NDJSON changed by 1 byte.
- total_cases: ±1, `"3148"`, `3148.0`, `true`, `NaN`.
- status: `fail`, `PASS`, missing.
- Entries: go or rust missing; duplicate go entry.
- repo_commit: 39 hex, 41 hex, upper-case, non-hex, 64 hex, empty, trailing LF, leading space.
- Namespaces: `git`, `seallink-v1`, `-v2`.
- Signature over a different payload:
  - stale ndjson, other tag, other language, other commit;
  - 12-field payload; the draft.21 10-field payload;
  - no LF, CRLF, pretty-printed, unsorted, extra spaces.
- Signer independence:
  - one key for both languages;
  - one principal for both;
  - a key shared among several;
  - a single `go,rust` line.
- Release-key separation: go or rust key present in ALLOWED_SIGNERS; maintainer key appended.
- implementer-signers file: missing, empty, malformed.
- Signature/principal faults:
  - undeclared principal; unlisted key;
  - corrupted SSHSIG; swapped signature; unarmored signature;
  - principal containing whitespace; key restricted to `namespaces="git"`.
- NDJSON input: empty or missing file.
- Manifest format:
  - JSON array, invalid JSON, BOM;
  - extra properties; bad language; 17 entries; toolchain containing LF.
- Symlinked manifest, implementer-signers, ALLOWED_SIGNERS or NDJSON.

**Invalid label edits covered by G3 (`LBL-*`, 13 probes):**
- Version value `1.0.0x`.
- rc1 label kept in one SPEC or one registry (mixed labels).
- Registry version `1.0.1`.
- `$id` kept at rc1; `$id` path changed.
- One `$ref` kept at rc1; RUNNERS.md line 1 kept at rc1.
- Extra space inside a Version line or `$id` line.
- Duplicated Version line.
- Extra member holding the bare version.
- Mixed labels on the rc side.

**Workflow answers (brief item 6):**
- **Staging.**
  - `release.yml:33-36` stages `ALLOWED_SIGNERS` and `verify_rc1_gate.py` from origin/main; `:96` stages `implementer-signers`, but only on the non-draft branch.
  - `deploy-site.yml:50-56` stages the tools, `ALLOWED_SIGNERS` and requirements from origin/main; `:146` stages `implementer-signers` on the non-draft branch.
- **Odd tag names.**
  - `v1.0.0-draft.22-rc1` and `v1.0.0-rc1-draft.1` are rejected by the tag regex (`release.yml:29`, `deploy-site.yml:71`), so nothing is published.
  - `v1.0.0-draft.22.1` takes the workflow's draft branch, but the tool treats it as non-draft (R-03). speclint's stale-version lint would fail its labels first.
  - `-draft.rc1`, `-draft.final` and `-draft.` reach the gate with tag-tree signers (R-03). A live speclint run on `v1.0.0-draft.rc1` passed, so the lint job really does reach the gate.
  - No non-draft tag is ever *skipped* by `--skip-if-draft`.
- **Fail-open paths for rc/final.**
  - With honest tag content: none.
  - With tag-controlled code: yes, in `release.yml` (R-02).

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| R-01 | HIGH | The gate re-parses `implementer-signers` differently from OpenSSH, so the D22-FIX-15 key-independence and release-key-separation checks can be bypassed while `ssh-keygen -Y verify` still accepts the signatures | `verify_rc1_gate.py:25-28,395-426,604-610,671-680`; `CONFORMANCE.md:68`; `CHANGELOG.md:30`; `ssh-keygen(1)` ALLOWED SIGNERS |
| R-02 | HIGH | `release.yml` runs tag-controlled code in the same job before the "origin/main" gate. That code can neutralize the gate, and `publish` then creates the GitHub Release | `release.yml:3-6,33-36,82,86-87,95-102,265-267,344-353`; `CHANGELOG.md:30`; `deploy-site.yml:7-10` |
| R-03 | MEDIUM | Draft detection differs: workflows use the glob `*-draft.*`, the tool uses `-draft\.[0-9]+$`. A tag like `v1.0.0-draft.rc1` is gated against the **tag tree's** signers, which allows self-attestation | `release.yml:95,103-109`; `deploy-site.yml:145,153-159`; `verify_rc1_gate.py:5-6,47,541,773`; `CONFORMANCE.md:68`; `CHANGELOG.md:30` |
| R-04 | MEDIUM | The claimed "exact 41-file" corpus is never pinned. A committed `spec/` directory symlink drops all 8 SPEC files from both digests and the gate passes; removing a file also passes | `verify_rc1_gate.py:11-14,96-163,59-73`; `CONFORMANCE.md:64,66`; `CHANGELOG.md:29` |
| R-05 | MEDIUM | `--promoted-from` silently skips its RC-manifest checks in several cases and accepts a draft root; CI never runs it, so the "MUST cut a new RC" rule is unenforced | `verify_rc1_gate.py:278-291,348-363`; `CONFORMANCE.md:70`; `SPEC-00:121`; `release.yml:97-102`; `deploy-site.yml:147-152` |
| R-06 | LOW | Manifest schema validation is silently skipped if jsonschema is missing or the schema file is absent | `verify_rc1_gate.py:8-9,459-469`; `CONFORMANCE.md:64` |
| R-07 | LOW | Gate documentation drift and gaps (5 items) | `OPEN-QUESTIONS.md:21`; `SPEC-00:121`; `CHANGELOG.md:29`; `CONFORMANCE.md:66,70,74`; `RUNNERS.md:403`; `verify_rc1_gate.py:173,269,389,545-548` |
| R-08 | LOW | Promotion ignores the release labels inside `vectors/*.json` and observed-traces, so v1.0.0 must ship rc-labelled vectors and evidence | `CONFORMANCE.md:70`; `security-conformance.json:5`, `wire-jcs-and-hashes.json:3113`; `observed-traces.json:245`; `gen_vectors.py:35`; `run_traces_regtest.py:6581`; `release.yml:121-134` |
| R-09 | LOW | §4.1 doesn't specify how JSON strings are escaped; stock Go `encoding/json` produces different bytes for a toolchain containing `<`, `>` or `&` | `CONFORMANCE.md:74,77`; `independent-verification.schema.json:22-27`; `verify_rc1_gate.py:456` |

### R-01 (HIGH): the signer-file parser differs from OpenSSH and defeats the D22-FIX-15 key checks

**Anchors.**
- The claims:
  - tool docstring `:25-28`: "strictly enforcing: key separation from release tag signers in ALLOWED_SIGNERS; distinct principals …; AND disjoint SSH public-key sets";
  - `CONFORMANCE.md:68` and `CHANGELOG.md:30` say the same.
- How the tool reads the file (`:402-423`):
  - it splits each line on Python Unicode whitespace;
  - it takes the first token starting with `ssh-`/`ecdsa-sha2-`/`sk-` as the key;
  - it treats principals as literal comma-separated strings.
- Which checks use that reading: the reuse check (`:604-610`) and the disjointness check (`:677`).
- How the signature is verified: `ssh-keygen -Y verify -f … -I <principal>` (`:501-517`), which uses OpenSSH's grammar.
- `ssh-keygen(1)` ALLOWED SIGNERS (OpenSSH 10.2) documents that grammar:
  - "The principals field is a pattern-list … USER@DOMAIN identity patterns";
  - options allow "No spaces … except within double quotes";
  - `cert-authority` means "certificates signed by this CA may be accepted";
  - the man page's own example line is `*@example.com cert-authority ssh-ed25519 AAAB4...`.

**Failure scenario.** Real gate, `v1.0.0-rc1` tree, valid digests. One key signs both the go and rust payloads (ssh-keygen reports the same fingerprint for both). Expected: FAIL. Observed: **exit 0** in each case:
- (A) a wildcard line `*@seallink.invalid … <key>` added next to the honest go/rust lines;
- (B) each principal's real key hidden behind decoy tokens inside a quoted `namespaces="seallink-rc-attestation-v1,x ssh-ed25519 AAAAdecoy…"` option;
- (B′) the same decoy trick using U+00A0 or U+001F, which Python treats as whitespace and OpenSSH does not;
- (C) two `cert-authority` lines whose two CAs both certify the same user key;
- (D) a key listed in `--release-signers` signing the rust attestation, hidden by a decoy or certified by a CA.

Controls with the same keys listed plainly are rejected ("share an SSH public key" / "MUST NOT reuse"). Configurations (A) and (C) are ordinary, documented OpenSSH setups, so a maintainer could switch the check off without noticing.

**PoC.** `poc_signers_parser_differential.py` → `RESULT: CONFIRMED -- gate exits 0 when ONE ssh key attests go+rust (wildcard / quoted-option decoy / cert-authority) and when a release key attests rust (decoy); plain-listed controls are rejected`. Harness G6: D01, D02, D03×2, D04, D06, D07 UNEXPECTED.

**Fix.**
- Check independence on the key that actually signed:
  - decode each SSHSIG and take its `publickey` (for a certificate, the certified key);
  - require the go and rust keys to differ, and neither to appear in ALLOWED_SIGNERS.
- Accept only a canonical signer-file form:
  - ASCII only, laid out as `principal namespaces="seallink-rc-attestation-v1" <type> <b64>`;
  - no `* ? ! ,` in principals, no `cert-authority`.

### R-02 (HIGH): the release-path gate is not isolated from tag-controlled code

**Anchors.**
- `release.yml:33-36` stages origin/main's `ALLOWED_SIGNERS` and `verify_rc1_gate.py` into `${RUNNER_TEMP}`.
- In the same `lint` job, tag code then runs before the gate:
  - `:82` installs packages from the tag's own `tools/requirements-ci.txt`;
  - `:86-87` runs the **tag's** `tools/speclint.py`.
- Only after that does `:96-97` read `git show origin/main:conformance/implementer-signers` (from the local ref) and run the staged gate.
- `publish` (`:265-267`, `contents: write`) depends on `lint` and creates the GitHub Release. `deploy_site` (`:344-353`) runs only after `publish`.
- Nothing checks that the tag commit is an ancestor of `origin/main`.
- The project claims isolation in three places:
  - `CHANGELOG.md:30`: "staged `origin/main:tools/verify_rc1_gate.py` in `release.yml`";
  - `deploy-site.yml:7-10`: "complete tag isolation";
  - `build_site.py:62`: calls the checkout "the untrusted checked-out tag".

**Failure scenario.** Verbatim `release.yml:29-74`, `:86-89` and `:95-111` on an SSH-signed `v1.0.0-rc1` tag whose tree carries a modified `tools/speclint.py`. Expected: FAIL. Observed:
- (W3a) The tag has **no** manifest. The tagged speclint overwrites `${RUNNER_TEMP}/verify_rc1_gate.py`, and the gate step exits **0**.
- (W3b) The tag has a manifest signed by two fresh attacker keys. The tagged speclint re-points `refs/remotes/origin/main` at a forged commit listing those keys. The **genuine** origin/main gate exits **0**.
- (W3c, control) Same as W3b with a harmless speclint: the gate exits 1.

The `deploy-site.yml` gate still fails closed for W3a/W3b, but only after the release has been published.

Separately, `on: push: tags` and `uses: ./.github/workflows/deploy-site.yml` take their workflow files from the tagged commit, so a signed tag could drop the gate step entirely. That is GitHub behaviour and was not executed offline (see N-1).

**Severity.** HIGH: it needs someone who can push a signed `v*` tag. Escalate to BLOCKER if the threat model includes the release signer, which is what D22-FIX-15's origin/main staging implies.

**PoC.** `poc_release_yml_tag_code_before_gate.py` → `RESULT: CONFIRMED -- release.yml:95-111 exits 0 for a signed v1.0.0-rc1 tag with no/attacker attestations once tagged tools/speclint.py (release.yml:86) rewrites ${RUNNER_TEMP}/verify_rc1_gate.py or refs/remotes/origin/main; control fails`. Harness G5: W3a, W3b UNEXPECTED.

**Fix.**
- Run the non-draft gate in its own job that `publish` depends on and that runs **only** origin/main scripts, as the deploy-site build job does:
  - compute the NDJSON with origin/main speclint;
  - re-fetch the signers inside that job.
- Require `git merge-base --is-ancestor <tag_commit> origin/main`.
- Restrict `v*` tag creation with a ruleset, or publish from a workflow triggered on the default branch.

### R-03 (MEDIUM): `*-draft.*` glob vs `-draft\.[0-9]+$` lets a non-draft tag use tag-tree signers

**Anchors.**
- What the workflows do, at `release.yml:95` and `deploy-site.yml:145`:
  - they test `[[ "${TAG}" != *-draft.* ]]`;
  - only the non-draft branch stages origin/main signers and passes `--implementer-signers`.
- What the tool does:
  - `:47` and `:773` skip only `^v…-draft\.[0-9]+$`;
  - `:541` otherwise defaults to the tag tree's `conformance/implementer-signers`.
- The tool docstring `:5-6` defines non-draft the same way.
- The claims:
  - `CONFORMANCE.md:68`: signers are verified "against `origin/main:conformance/implementer-signers`";
  - `CHANGELOG.md:30`: "strictly on non-draft tags".

**Failure scenario.**
- Four tags pass the tag regex but are classified as draft by the workflow and non-draft by the tool: `v1.0.0-draft.22.1`, `v1.0.0-draft.rc1`, `v1.0.0-draft.final`, `v1.0.0-draft.`.
- For `v1.0.0-draft.rc1`, the tag tree carries its own signers (attacker keys) plus a manifest signed by them. Live speclint passes, and both `release.yml:95-111` and `deploy-site.yml:144-161` exit **0**.
- Control: identical content under `v1.0.0-rc9` exits 1 in both.
- Impact is limited to such odd prerelease names.

**PoC.** `poc_draft_glob_signer_pinning.py` (also run with `--with-speclint`) → `RESULT: CONFIRMED -- 4 valid tags (...) take the workflow draft branch but are non-draft for the tool; v1.0.0-draft.rc1 passes both workflow gate steps with attestations signed by keys present only in the tag tree (v1.0.0-rc9 control fails)`. Harness G4: 6 UNEXPECTED.

**Fix.** Use one regex for both, and always pass origin/main `--implementer-signers`.

### R-04 (MEDIUM): the 41-file corpus is not pinned

**Anchors.**
- The claim:
  - docstring `:11-14`: "exact 41-file … corpus … rejecting symlinks";
  - `CONFORMANCE.md:66`: digests "over all **41** normative files".
- What the code does (`:100-128`): it hashes whatever `git ls-files` returns, with no expected set and no count check.
- `:64-73`: symlinks are only checked on paths that were enumerated.

**Failure scenario.** Each corpus change below gets a manifest rebuilt with the tool's own digests and fresh valid attestations. Expected: FAIL. Observed: **PASS** in all three:
- (S) Committing `spec` as a symlink to `spec-real` makes `git ls-files spec/` return nothing. The corpus shrinks to **33** files, so no SPEC file is covered by either digest, while readers still see `spec/` through the link.
- (O) Running `git rm OPEN-QUESTIONS.md` leaves a 40-file corpus.
- (I) Running `git rm` on the 17th schema leaves 40 files. Schema validation is also skipped, so a forbidden extra property is accepted.

`build_bundle._assert_no_repo_symlinks` (`build_bundle.py:104-133`) does block (S) later, in the publish job. Nothing I found in the gate, `release.yml`, `build_bundle.py` or `build_site.py` blocks (O) or (I).

**PoC.** `poc_corpus_not_pinned.py` → `RESULT: CONFIRMED -- the gate PASSES with a 33-file corpus (committed spec/ dir symlink: SPEC files unpinned) and with 40-file corpora (OPEN-QUESTIONS.md / 17th schema removed; the latter also skips schema validation)`. Harness G7: M04, M05, M06 UNEXPECTED.

**Fix.**
- Pin the exact list of 41 paths and fail on any difference.
- Require git mode `100644` for every corpus file.
- Check the corpus root directories for symlinks independently of the file enumeration.

### R-05 (MEDIUM): `--promoted-from` proves less than claimed, and CI never runs it

**Anchors.**
- `CONFORMANCE.md:70`: `--promoted-from` "mechanically proves zero diff … plus identical `normative_content_sha256`, `vectors_tree_sha256`, `canonical_ndjson_sha256`, and `live_traces_sha256` … Any normative change … **MUST** increment to a new release candidate".
- `SPEC-00:121` states the same MUST.
- `:348-363`: the RC-manifest comparison runs only if the RC manifest is a regular file (not a symlink), and only if it is a JSON object with a list of entries. RC attestations are never re-verified.
- `:278-291`: any semver tag is accepted as the promotion source.
- Neither workflow passes `--promoted-from` (`release.yml:97-102`, `deploy-site.yml:147-152`).

**Failure scenario.**
- Control: an RC manifest whose go NDJSON digest is wrong → FAIL. Expected FAIL, observed **PASS**, in each of:
  - (a) the same wrong manifest supplied as a symlink;
  - (b) no RC manifest at all;
  - (c) the never-qualified `v1.0.0-draft.22` root used as the promotion source.
- (d) CI-style run (no `--promoted-from`) on a v1.0.0 tree with `MUST`→`SHOULD` changed in SPEC-02, plus fresh attestations: **PASS**. Adding `--promoted-from` makes it fail with `Promotion diff detected … ['spec/SPEC-02-ledger-and-names.md']`.

**PoC.** `poc_promotion_rc_manifest_skipped.py` → `RESULT: CONFIRMED -- RC-manifest parity checks are skipped for a symlinked/absent RC manifest and for a draft root; neither workflow invokes --promoted-from, so a v1.0.0 with a normative change vs rc1 passes the CI gate`. Harness G3: R01, R02, R03, R04, R10 UNEXPECTED.

**Fix.**
- Make the RC manifest mandatory: a regular file that passes the schema, with its attestations re-verified.
- Require the source tag to match `^v1\.0\.0-rc[0-9]+$` and differ from the final tag.
- For final tags, have both workflows pass `--promoted-from <latest rcN tree>` automatically.

### R-06 (LOW): schema validation is silently skipped

**Anchors.**
- docstring `:8-9`: "Enforces fail-closed verification … against … independent-verification.schema.json".
- `:462-463`: `if not iv_schema_p.is_file(): return`.
- `:468-469`: `except ImportError: return`.

**Failure scenario.** Two schema-invalid manifests (an extra top-level property; a junk third entry) are rejected under `python -I` and **accepted with exit 0** under `python -I -S` (no jsonschema). It is LOW because both workflows install the pinned jsonschema before the gate, and the code-level checks still hold (G2 `T24-*-noschema`).

**PoC.** `poc_schema_validation_silent_skip.py` → `RESULT: CONFIRMED -- schema-invalid manifests are rejected with jsonschema but accepted (exit 0) when jsonschema is not importable`. Harness G7: M01, M02.

**Fix.** Import jsonschema unconditionally and fail closed if it or the schema file is missing.

### R-07 (LOW): gate documentation drift and gaps

1. `OPEN-QUESTIONS.md:21`, a normative file, still lists only `conformance/schemas/chainview.schema.json` and omits `normative_content_sha256`. `CONFORMANCE.md:64,66` list 41 files.
2. `SPEC-00:121` says any change "invalidates `normative_tree_sha256` … and MUST cut a new release candidate". The D22-FIX-14 promotion changes `normative_tree_sha256` by design (`CONFORMANCE.md:70`).
3. `CHANGELOG.md:29` says "10-field OpenSSH signing spec"; `CONFORMANCE.md:74` says **11** fields.
4. None of the 41 files says how `normative_tree_sha256`, `normative_content_sha256` or `vectors_tree_sha256` are computed. The `<rel>:<sha256>\n` serialization and the placeholder strings exist only in the tool (`verify_rc1_gate.py:173,269,389` and `:199-251`).
   - Implementers must nonetheless sign these values (`CONFORMANCE.md:74`).
   - `RUNNERS.md:403` requires `vectors_tree_sha256` to "match identically across Python, Go, and Rust".
   - This is the leftover part of draft.21 L-13(a).
5. Without `--skip-if-draft`, the tool's error reads "Non-draft tag v1.0.0-draft.22 requires …" (`:545-548`).

**PoC.** `poc_gate_doc_drift.py` → `RESULT: CONFIRMED -- OQ:21 stale 40-file corpus, SPEC-00:121 contradicts label-only promotion, CHANGELOG '10-field' vs 11, digest algorithms absent from the 41-file corpus, draft tag called 'Non-draft' in the tool message`.

**Fix.**
- Update OQ:21 and SPEC-00:121.
- Correct the CHANGELOG field count.
- Add a normative "§4.2 digest algorithms" section to CONFORMANCE.md.
- Reword the tool's error message.

### R-08 (LOW): vectors and traces labels are outside promotion normalization

**Anchors.**
- All 9 `vectors/*.json` carry `"version": "1.0.0-draft.22"`, e.g. `security-conformance.json:5`. The value comes from `gen_vectors.py:35`, and `release.yml:121-127` regenerates the vectors with a zero-diff check.
- `observed-traces.json:245` has `"spec_version"`, which `run_traces_regtest.py:6581` asserts via `--self-check` (`release.yml:134`).
- `CONFORMANCE.md:70` requires identical vectors and traces digests across promotion.

**Failure scenario.** Relabel one suite's `"version"` to `1.0.0` and `--promotion-only` fails with `Promotion vectors_tree_sha256 mismatch`. A promotable v1.0.0 must therefore ship rc-labelled vectors and evidence, and nothing documents this.

**PoC.** `poc_promotion_vectors_version_label.py` → `RESULT: CONFIRMED -- vectors/traces carry un-normalized release labels; relabelling them for v1.0.0 breaks --promoted-from, so a promotable v1.0.0 must ship rc-labelled vectors/evidence`. Harness G3: `LBL-vectors-version-final`.

**Fix.** Document the rc labels, or drop or normalize those `"version"`/`"spec_version"` fields.

### R-09 (LOW): §4.1 does not specify string escaping

**Anchors.**
- `CONFORMANCE.md:74` only says "lexicographically sorted compact JSON".
- The schema's `toolchain` (SingleLineText, `independent-verification.schema.json:22-27`) allows `<`, `>`, `&`.
- The tool uses `json.dumps(…, ensure_ascii=False)` (`verify_rc1_gate.py:456`).

**Failure scenario.** For toolchain `go1.24.0 <devel> & experiments`, Go's `json.Marshal` emits `\u003c…\u0026`, so a correct Go attestation would fail verification. This fails closed and only affects availability. Ordinary toolchain strings produce identical bytes.

**PoC.** `poc_attestation_payload_escaping.py` (needs `go`) → `RESULT: CONFIRMED -- stock Go encoding/json yields different §4.1 payload bytes for a schema-valid toolchain containing <, > or &`.

**Fix.** Specify the escaping (e.g. RFC 8785 JCS strings), or restrict the toolchain character set.

## 4. Notes (unconfirmed / out of slice)

- **N-1.** Whether R-02's "the tag supplies its own workflow" variant is reachable depends on GitHub-side settings that can't be checked offline: `v*` tag-creation rulesets, required reviewers on environment `production`, and main branch protection. The draft.21 audit reported 0 required approvals and a deployment policy that allows any `v*` tag; the lead's live ops check should confirm. Note also that a `workflow_dispatch` of `deploy-site.yml` from a tag ref runs that tag's own workflow file.
- **N-2.** Nothing in the repository exercises the gate's non-draft path:
  - `ci.yml` never calls it;
  - it is not a mutation-audit target;
  - all CI runs so far used draft tags with `--skip-if-draft`.

  So `CHANGELOG.md:37` "7/7 verify_rc1_gate.py dry-run & synthetic promotion tests" can't be reproduced from the repo. This harness now provides that evidence.
- **N-3.** If ALLOWED_SIGNERS ever used a `cert-authority` entry, the release-key separation check would only compare CA keys (a corollary of R-01).
- **N-4.** Duplicate JSON keys in the manifest are accepted with last-one-wins semantics, consistently (G2 `T63`, observation).
- **N-5.** Promotion from the final root itself, and RC manifests carrying invalid RC signatures, both pass (G3 `R08`, `R09`). R-05's fix covers both.

## 5. Files created

All in `/home/agent/seallink-spec-d22-cold-850ae70a/audit-artifacts/draft22-cold-pre-rc1/work/R-rc1-gate/`:
- **Harness:** `rc1_gate_dryrun.py`, `rc1lib.py` (shared helpers).
- **Harness output:**
  - `rc1_gate_dryrun_results.json`: 552 scenarios, the relabel counts, the parser view, and the draft-classification matrix;
  - `rc1_gate_dryrun.log`: full run;
  - `rc1_gate_dryrun_G1_live.log` and `rc1_gate_dryrun_G1_live.json`: the original live run.
- **PoCs**, each with a `.log`:
  - `poc_signers_parser_differential.py`
  - `poc_release_yml_tag_code_before_gate.py`
  - `poc_draft_glob_signer_pinning.py` (+ `.with-speclint.log`)
  - `poc_corpus_not_pinned.py`
  - `poc_promotion_rc_manifest_skipped.py`
  - `poc_schema_validation_silent_skip.py`
  - `poc_gate_doc_drift.py`
  - `poc_promotion_vectors_version_label.py`
  - `poc_attestation_payload_escaping.py`
- **Slice-H cross-check** (`xH-crosscheck/`): `NOTE.txt`, the draft.21 PoCs `wirelib.py`, `poc_fido2_session_open_24.py` and `poc_type_sweep.py`, their draft.22 logs, and measurement JSON.

Scratch state in `/tmp/claude-1001/s/461165892664/scratchpad/rc1gate/` (`clone`, `h/keys`, `h/cache`) is kept for fast re-runs; everything else was cleaned up.

## Appendix: your slice-H heads-up

The message was addressed to slice H but reached me, so I did a time-boxed check:
- **FIDO2 session-open/1 bound (draft.21 B-05).** The draft.22 text now states the correct bounds: `SPEC-01:122` and `SPEC-06:179` say "≤ 23 minimal / ≤ 17 typical Chrome". The measurements match: 23 signers at 600 B per entry, 17 with Chrome's extra member at 818–860 B per entry. The old PoC still prints CONFIRMED only because it tests the obsolete "24" claim. What remains is an editorial nit: the 17 comes from Chrome's `other_keys_can_be_added_here` member, not from `crossOrigin:false`, and "~580–690 B" doesn't cover the 818–860 B entries.
- **Type sweep (draft.21 B-04).** The 5 over-cap rows are a single issue: `seallink-contract/1` with 32 parties holding 32-key policies doesn't fit 65,536 B (max 27 parties, or 16 with maximal name pins). It is unchanged in draft.22 (`contract.schema.json:47`, `object-types.json:220`, `SPEC-05:24`; no D22-FIX entry), so it stays open, LOW, one finding.

Details are in `xH-crosscheck/NOTE.txt`.
