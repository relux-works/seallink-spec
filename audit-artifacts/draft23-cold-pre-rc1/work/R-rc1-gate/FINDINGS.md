<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice R (`R-rc1-gate`): draft.23 cold pre-rc1 audit of the rc1 gate, promotion triple-check and release workflows

**Target:** `945e99c` (tree `5aa98fec`, tag `v1.0.0-draft.23`).

**Bottom line:**
- **What holds:**
  - Tag-controlled code cannot reach the gate verdict, by the claimed design (prior H-11 fixed).
  - Promotion re-verifies the RC (M-27 fixed). The corpus is pinned (M-26 fixed). Draft detection is unified (M-25 fixed). jsonschema is mandatory (L-15 fixed).
  - 41/41 normative flips fail closed.
  - The live end-to-end path passes for rc1 and for v1.0.0 with automatic promotion. Live NDJSON is `214c7a03…`, 3,261 rows.
- **What fails:** BLK-7 is only partly fixed. Two signer-file gaps remain:
  - control-byte line splitting can hide authorizations (R-01, MEDIUM);
  - key-type aliases let one private key attest both languages (R-03, LOW).
- **Other findings:**
  - The §4.1 normalization text does not reproduce the gate's digest for `RUNNERS.md` (R-02, MEDIUM).
  - SHA256SUMS and the trace-07 fixture are not pinned across promotion (R-04).
  - RC auto-selection mis-orders mixed spellings (R-05).
  - The "no Python edits" claim covers only 4 scripts (R-06).
- **Totals:** 2 MEDIUM, 4 LOW. All three lead probes are confirmed (R-03, R-01, R-04).

**Harness result** (`merge_results.py` over the latest run per group):

| Group | Total | Expected PASS | Expected FAIL (closed, intended reason) | Observations | UNEXPECTED |
|---|---|---|---|---|---|
| G0 framing vs §4.1 text | 32 | 27 | 0 | 0 | 5 (R-02) |
| G1 live workflows | 18 | 18 | 0 | 0 | 0 |
| G2 per-tag gate matrix (4 tags) | 359 | 24 | 327 | 8 | 0 |
| G3 promotion / triple-check / tampering | 203 | 34 | 160 | 1 | 8 (R-04 ×3, R-06 ×5) |
| G4 tag classification, RC selection | 38 | 34 | 0 | 2 | 2 (R-05) |
| G5 workflow negatives | 18 | 1 | 16 | 1 | 0 |
| G6 signer grammar / key independence | 77 | 8 | 57 | 3 | 9 (R-01 ×6, R-03 ×3) |
| G7 jsonschema, corpus integrity | 39 | 4 | 31 | 4 | 0 |
| **All** | **784** | **150** | **591** | **19** | **24** |

- Every UNEXPECTED scenario maps to a finding; none is a harness artifact.
- Five harness bugs found during the run were fixed and their groups re-run. The causes were: a P04 expectation, a missing `symlink=True` in R02, `git add -A` re-tracking files in C13/C21, a relabel assertion in G5, and stderr/stdout order in the G1 W1 regex.
- The one documented relabel: G1 W1 gate exited 0. Its log `h/wf/w1-final/logs/w1-gate.log` (lines 14–16) shows the OK line, the RC tag signature and the worktree.

## 1. Scope & method

- **Not clean-room. What I read:**
  - `CONFORMANCE.md` §4/§4.1, all of `tools/verify_rc1_gate.py` (1,222 lines), and `independent-verification.schema.json`;
  - the artifact and self-check code in `run_traces_regtest.py` (`:105-183`, `:6630-6710`);
  - `release.yml`, `deploy-site.yml` and `ci.yml`;
  - the root and import handling of speclint, the archive path in `build_site.py`, and the prior slice R report and REPORT.md.
- **Isolation:**
  - Fresh `git clone file:///home/agent/seallink-spec-d23-cold-cc2b6a85` under `/tmp/claude-1001/s/276296953222/scratchpad/R/rc1gate/`, checked to be HEAD `945e99c` and tree `5aa98fec`.
  - "origin" is simulated by local bare repos.
  - Only synthetic ssh-keygen keys are used. ALLOWED_SIGNERS on simulated origin/main is a synthetic release key.
  - Nothing was pushed. The audited checkout is untouched (`git status` shows only `audit-artifacts/`).
- **Environment:**
  - venv CPython 3.12.16 with jsonschema 4.23.0;
  - system `python3` 3.14.4, which has Debian jsonschema 4.19.2 and referencing 0.36.2 in dist-packages;
  - OpenSSH 10.2p1, git 2.53.0.
- **Trees used:**
  - **v1.0.0-draft.23:** the audited tree.
  - **v1.0.0-rc1 and v1.0.0-rc.1:** label bump of the 41 files plus GUIDE-01, the 9 vectors' `"version"` and the 3 tool `VERSION` constants. They also carry an emulated fresh regtest provenance header (`spec_version`, 21 artifact digests, SHA256SUMS). This is needed because `--self-check` accepts only a current `spec_version` or `<final>-rcN`; verdict bodies are unchanged.
  - **v1.0.0:** label-only bump of the rc1 commit. Vectors, observed-traces, SHA256SUMS and tools are byte-identical.
  - An independent line diff proves rc1→final differs on exactly 113 label lines in 41 files.
- **Live speclint, 6 runs, one at a time:**
  - G1 W0: full + `--vectors-only` + `cmp` in the `release.yml` gate step, 554 s;
  - G1 W1: the same, 674 s;
  - one run inside each of the SHA256SUMS and tools PoCs.
  - Other scenarios stub speclint with the lead's canonical NDJSON, which is byte-identical to both live outputs.
- **Expectations** follow CONFORMANCE §4/§4.1, CHANGELOG D23-FIX-15..18, the tool docstring, and the brief's list of must-fail controls. A FAIL counts only if the intended check fired.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| Live `release.yml` `rc1_gate`, verbatim `run:` blocks, on SSH-signed `v1.0.0-rc1` with origin/main implementer-signers | G1 W0 | PASS; NDJSON == `214c7a03…`, 3,261 rows |
| **Zero tag-controlled code before the verdict** (prior H-11): canary planted in every tracked `.py` of the tag plus 22 shadow modules (json/re/hashlib/base64/subprocess/sitecustomize/usercustomize/jsonschema/referencing/… at the tag root and in `tools/`); origin/main HEAD restores honest tools | G1 W0 | **0 canaries fired** |
| Final path: `v1.0.0` auto-locates `v1.0.0-rc1`, runs `git tag -v` against origin/main ALLOWED_SIGNERS, then embedded-name check, ancestry check, worktree, and `--promoted-from --promoted-from-tag` | G1 W1 (live) | PASS |
| `deploy-site.yml` build job: workflow_call; dispatch from main (no version → latest tag); dispatch with version=rc1; draft-tag skip | G1 W2/W3/W3b/W4 | PASS |
| Static facts for every step up to the verdict (`rc1_gate` and deploy `build`): checkout/setup-python pinned by SHA; no cache; `persist-credentials: false`; pip `--require-hashes` from `${RUNNER_TEMP}` (origin/main); all python `-I`; only staged scripts; ancestry checked before checkout; job graph; `secrets: inherit` (`release.yml:421`); D23-OPS-02 job name | `static_workflow_checks.py` | 37/37 hold |
| Per-tag gate matrix on 4 tags: digests, NDJSON, `total_cases` type/value, status, entries, `repo_commit` (8 forms, also without jsonschema), namespaces, 10 payload encodings, HTML-escaped toolchain, key/principal reuse, signer file missing/empty/malformed, symlinks, SSHSIG trailing bytes/version/two armors/certificate signer, RSA key, hashalg=sha256 | G2 | 351/351 as expected + 8 observations |
| §4.1 framing: 41/9 lists (text == pinned, sorted); categories 13+1/10/15/2; independent `rel:sha256\n` over the text lists == tool on 4 tags | G0 | hold |
| `normative_content_sha256` identical under 4 tags (`ccd82c0e…`) | G0 | hold |
| Mini-golden `667bcef1`/`0895f8d5`/`34687cd6` (independent hashlib and the tool at `v0.0.0-example.1`); golden SSHSIG `4dda6b71…` verifies | G0 | hold |
| "Zero stray backslashes": tool == independent label-position normalizer on 41 files × 4 tags, with unchanged backslash count | G0 | hold |
| Payload: 11 fields == tool == independent RFC 8785 serializer, including a `<>&`/non-ASCII/control toolchain | G0, G2 T33/T34 | hold |
| Promotion paths: promotion-only; full; auto-detected tag; dotted `rc.1`→final (+ `--self-check`); wrong/non-RC/core-mismatch/non-final targets fail | G3 P00–P07 | hold |
| Triple-check on the clean promoted v1.0.0 | G3 TC, G1 W1 | `--self-check` PASS, gate PASS, speclint PASS |
| **41/41** single-byte flips outside labels | G3 F41 | promotion-only 41/41, full gate with fresh valid attestations 41/41; `--self-check` also catches 17/41 |
| 9 vector files + observed-traces flips | G3 V | gate 10/10 (`--self-check` 1/10) |
| 14 label-position probes; vectors `"version"` and traces `spec_version` relabelled at final | G3 LBL | all fail closed |
| RC manifest absent / symlink / array / object / content / NDJSON / total / bad signatures / foreign keys / tag; self or draft root | G3 R01–R12 | all fail closed |
| 4 `artifact_sha256` scripts: 1-byte comment flip | G3, `poc_promotion_tools_unpinned` | caught by `--self-check` 4/4 |
| Workflow negatives: final without RC (both workflows); normative change vs RC (both); RC wrong signer / not on main / replay / no manifest; newer RC with change; final not on main / wrong signer / replay; malicious tag speclint (staged gate untouched); deploy TOCTOU | G5 | 16/16 fail closed; control PASS |
| 25 tag spellings (`RC1`, `rc01`, `rc.1`, `draft.23.1`, `draft.rc1`, `+meta`, `rc1-hotfix`, non-ASCII digits, …) across tool, both workflows, `--self-check` and publish flag, in C and C.UTF-8 | G4 | 25/25 consistent |
| Signer grammar: wildcards, negation, comma lists, quoted decoys, `cert-authority`, `valid-after/before`, extra options, 25 control bytes, non-ASCII/BOM, certificate key types, type/blob mismatch, bad base64, trailing blob bytes, release-key reuse, one key / one principal for both, RSA non-minimal-mpint alias (caught by the fingerprint cross-check, `:689`) | G6 | 57 fail closed |
| jsonschema mandatory: bare venv and `-I -S` refuse a **valid** manifest; system 3.14 `-I` validates | G7 J1–J3 | hold |
| Corpus integrity: missing file / 17th schema; extra spec/schema/conformance-schema/profile; committed file and dir symlinks; 100755 (normative and vector); gitlink 160000; pinned file untracked or git-ignored; case-variant rename and duplicate; `core.symlinks=false`; extra or untracked vector; `.gitattributes eol=crlf`; 7 working-tree symlinks; non-git symlink | G7 | all fail closed |

## 3. Findings

| ID | Sev | Title | Anchors |
|---|---|---|---|
| R-01 | MEDIUM | Signer-file parser splits on VT/FF/FS/GS/RS/CR before its control-character check, so a `#`-comment line can carry a hidden principal→key authorization | `verify_rc1_gate.py:513-515,527-533`; `CONFORMANCE.md:68,105` |
| R-02 | MEDIUM | §4.1 normalization text does not reproduce the tool's `normative_content_sha256`: the RUNNERS line-1 rule matches 0 times; there are legal inputs where both succeed with different digests | `CONFORMANCE.md:86,88,90,91,93`; `vectors/RUNNERS.md:1`; `verify_rc1_gate.py:65,313-329,350,366-374` |
| R-03 | LOW | Key separation compares SSH key encodings, not key material: one Ed25519 key attests go+rust via an `sk-ssh-ed25519` alias; the release key attests rust | `verify_rc1_gate.py:72-80,454-464,471-504,572,897,969-980`; `CONFORMANCE.md:68`; `CHANGELOG.md:29` |
| R-04 | LOW | RC→Final promotion never compares `SHA256SUMS` or `trace-07-tier2-spv-fixture.json` | `CONFORMANCE.md:70`; `verify_rc1_gate.py:696-796`; `run_traces_regtest.py:6634-6643` |
| R-05 | LOW | Automatic RC location ranks `rc1` above `rc.2` and `rc9` above `rc.10` | `release.yml:113`; `deploy-site.yml:154`; `verify_rc1_gate.py:59`; `CONFORMANCE.md:70` |
| R-06 | LOW | The triple-check pins only 4 Python files; edits to speclint, the gate, the suite builders and gen_vectors pass all three checks | `CHANGELOG.md:7,28`; `CONFORMANCE.md:70`; `run_traces_regtest.py:149-158` |

### R-01 (MEDIUM): hidden signer entries via `str.splitlines()` (lead probe 1, confirmed)

**Anchors.**
- Docstring `:513-515`: "forbidding … non-ASCII/control characters".
- `:527`: `for lineno, raw_line in enumerate(text.splitlines(), 1):`, followed by the per-line control check at `:528-530`.
- In Python, `str.splitlines()` treats 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d and 0x1e as line boundaries (verified). So 0x0b/0x0c/0x0d/0x1c/0x1d/0x1e never reach the control check.
- `CONFORMANCE.md:105`: "Every non-blank, non-`#`-comment line … MUST conform … (strictly forbidding … quotes/control/non-ASCII whitespace …)". `:68` says the same: "no control/non-ASCII chars".

**Scenario.** origin/main `implementer-signers` contains:
- line 1: `go-cleanroom@… ns ssh-ed25519 <G>`
- line 2: `# rust signer: pending review (see PR 42)<VT>rust-cleanroom@… ns ssh-ed25519 <X>`

The rust attestation is signed by X.
- **Expected:** FAIL, because the grammar forbids the byte and OpenSSH sees one comment line.
- **Observed:**
  - The gate exits **0** for each of VT, FF, FS, GS, RS and CR.
  - `ssh-keygen -Y verify` on the same file finds no rust principal ("Could not verify signature.", exit 255).
- **Controls:** 0x1f gives "Forbidden control character"; the same key on a visible line verifies with OpenSSH.
- **On ALLOWED_SIGNERS:** the trick only adds release keys for the gate, so it fails closed ("MUST NOT reuse"). `git tag -v` ignores the hidden part.

**Severity.** MEDIUM.
- The gate is now the sole authority over this file, because OpenSSH sees only the sanitized one-key file.
- An authorization can therefore enter the trust anchor looking like a comment, which is the BLK-7 bug class: parser ≠ OpenSSH.
- The independence checks still run on the hidden key, and the attack needs a merged change to main. With the draft.22 OPS-2 ruleset (0 approvals), review is the only control; I have not re-verified that ruleset for draft.23.

**PoC.** `poc_signers_splitlines_hidden_line.py` prints `RESULT: CONFIRMED -- for each of VT/FF/FS/GS/RS/CR the gate accepts … and PASSES a rust attestation signed by that key, while ssh-keygen -Y verify on the same file finds no such principal`. Harness G6 S26 ×6.

**Fix.**
- Validate the raw bytes before splitting: allow only 0x09, 0x0a and 0x20–0x7e (optionally a single trailing `\r`).
- Split only on `b"\n"`.
- Add these 6 separators to the `--self-test` controls.

### R-02 (MEDIUM): §4.1 normalization text ≠ tool (residue of draft.22 M-1)

**Anchors.**
- `CONFORMANCE.md:86`: "perform strictly the rule … (requiring `count == 1` exact replacement …)".
- `:88`: "replace … the line-1 heading tag `(v<bare>)` -> `(<RELEASE_TAG>)`".
- `vectors/RUNNERS.md:1`: "# SealLink Conformance Vector Runner Contract (`` `v1.0.0-draft.23` ``)" (backticks).
- The tool (`:65`, `:313-325`) keeps the backticks.
- `:90`: rule literal `"$id": "https://…` (with a space), while the `:93` golden input is `{"$id":"https://…` (no space).
- `:91`: "every `"$ref"` URL", but the tool (`:366-368`) replaces the prefix in any string.
- Tool-only post-checks at `:326-329`, `:350` and `:373` are not in the text.

**Observed.**
- **Real file:** 40/41 files give literal-text output == tool bytes on all 4 tags.
  - RUNNERS.md: the literal rule has count = 0.
  - The text-output reading `(<RELEASE_TAG>)` gives a file digest of `a02c40af…` vs the tool's `30f14f5e…`. That makes `normative_content_sha256` **`d2bb0a87…` vs the gate's `ccd82c0e…`**.
- **Internal inconsistency:** the schema-rule literal occurs 0× in its own golden input.
- **Latent, both succeed with different digests:**
  - a chainview schema with a `"$comment"` holding the release URL: text `4d967f2b…` vs tool `17404a18…`;
  - Markdown with a two-space header plus an exact mid-line mention, at v1.0.0: text `1eefd0ed…` vs tool `63983dbe…`.
- **Tool-only rejection:** at v1.0.0, any further `"1.0.0"` in a registry fails closed, although the text normalizes it. There is none today (verified by grep).

**Impact.** Clean-room implementers must compute and sign this digest (`:64`, `:99`). If they follow `:88`, they cannot produce the gate's value for the real corpus, so honest attestations fail closed until they reverse-engineer the tool. This fails closed; there is no security bypass.

**PoC.** `poc_normalization_text_vs_tool.py` prints `RESULT: CONFIRMED`. Harness G0 records 5 UNEXPECTED.

**Fix.**
- Make `:88` read `` (`v<bare>`) `` → `` (`<RELEASE_TAG>`) ``.
- Make the whitespace in the literals match the golden, or use JSON-aware rules.
- Either restrict the tool to `"$ref"` values or document its blanket replacement.
- Specify or drop the post-checks.
- Add a full-corpus golden for `normative_content_sha256`.

### R-03 (LOW, hardening): key-type aliases defeat key separation (lead probe, confirmed)

**Anchors.**
- `ALLOWED_SSH_KEY_TYPES` (`:72-80`) admits `ssh-ed25519` + `sk-ssh-ed25519@openssh.com` and `ecdsa-sha2-nistp256` + `sk-ecdsa-sha2-nistp256@openssh.com`.
- Key identity is `(wire_ktype, blob)` at `:572` and in `_extract_sshsig_pubkey` (`:471-504`). That identity is used by the distinctness and ALLOWED_SIGNERS checks at `:897` and `:969-980`.
- `CONFORMANCE.md:68`: "strict cryptographic key separation … distinct extracted signing SSH public keys (…, neither appearing in `ALLOWED_SIGNERS`)".
- The sk blob is `string type ‖ string pk32 ‖ string application`. OpenSSH verifies Ed25519 over `SHA256(app) ‖ flags ‖ counter ‖ SHA256(data)`, so these signatures can be produced in software.

**Observed.** I used pure-Python Ed25519 (`sshalias.py`) with flags 0x01 (user presence). `ssh-keygen -Y verify` accepts the result ("ED25519-SK key"). The gate exits **0** for:
- (A1) go as `ssh-ed25519` K and rust as `sk-ssh-ed25519` K;
- (A2) two sk aliases of K (`ssh:go` / `ssh:rust`);
- (A3) the ALLOWED_SIGNERS release key signing rust via its sk alias.

Controls listing the same key plainly fail ("distinct SSH public keys" / "MUST NOT reuse").

**Severity.** LOW, as the lead suggested. Anyone who can add lines to origin/main's signers can also mint a fresh key, and no honest workflow produces such an alias. However, this is the one BLK-7 control from the brief ("a single key for both"; "a key reused from ALLOWED_SIGNERS") that still fails open. The ECDSA pair uses the same code path; I did not demonstrate it.

**PoC.** `poc_sk_alias_one_key.py` prints `RESULT: CONFIRMED`. Harness G6 S36–S38.

**Fix.**
- Compare identities on key material: sk-ed25519 → the Ed25519 public key; sk-ecdsa → (curve, Q), with the application dropped. Apply this to distinctness and to the ALLOWED_SIGNERS checks.
- Alternatively, drop the sk-* types from implementer-signers.
- Add a self-test control.

### R-04 (LOW): SHA256SUMS and the trace-07 fixture are not pinned across promotion (lead probe 2, confirmed)

**Anchors.**
- `CONFORMANCE.md:70`: vectors and observed-traces "(plus `conformance/traces-regtest/SHA256SUMS`) MUST carry over verbatim byte-identical". Errata "only if … live regtest evidence remain byte-identical".
- `verify_promoted_from` (`:696-796`) compares the 41 normalized files, the 9 vector files, observed-traces and the RC manifest. It never reads SHA256SUMS.
- `--self-check` (`:6634-6643`) only checks that each listed file matches its own SHA256SUMS line.
- speclint never reads `conformance/traces-regtest/`.

**Observed** on the promoted v1.0.0:

| Variant | `--promoted-from` | `--self-check` | speclint |
|---|---|---|---|
| T1: trace-07 SPV fixture edited and its SHA256SUMS line updated | exit 0 | exit 0 | `PASS: 0 errors` (T1+T3 tree) |
| T2: SHA256SUMS lines reordered | exit 0 | exit 0 | not read by speclint |
| T3: SHA256SUMS + valid extra line (README.md) | exit 0 | exit 0 | `PASS: 0 errors` (T1+T3 tree) |
| T4: SHA256SUMS + `# comment` line | exit 0 | **caught** | — |
| T5 (control): fixture edited, SHA256SUMS untouched | exit 0 | **caught** | — |

**Severity.** LOW. The MUST is unenforced, but the fixture is supplementary evidence that implementers never attest; only observed-traces is attested, via `live_traces_sha256`.

**PoC.** `poc_promotion_sha256sums_unpinned.py --with-speclint` prints `RESULT: CONFIRMED`. Harness G3 SUMS-T1..T3.

**Fix.** In `--promoted-from`, require raw byte equality of SHA256SUMS and of every file it lists, or add a `traces_tree_sha256` to the manifest and payload.

### R-05 (LOW): automatic RC location mis-orders mixed spellings

**Anchors.**
- The pipeline at `release.yml:113` and `deploy-site.yml:154` is `git -c versionsort.suffix=- tag --list "${TAG}-rc*" --sort=-v:refname | grep -E "…-rc\.?[0-9]+$" | head -n 1`.
- Both spellings are legal: the tool's `RC_TAG_RE` `rc\.?N` (`:59`), the grep, and `--self-check` (`:6662-6666`).
- `CONFORMANCE.md:70`: "MUST increment to a new release candidate".

**Observed.**
- {rc1, rc.2} → rc1. {rc9, rc.10} → rc9.
- End-to-end with rc1 plus rc.2 (where rc.2 carries a normative fix), through the verbatim release.yml:
  - a v1.0.0 that is a label bump of the **superseded rc1** exits **0**;
  - a label bump of the latest rc.2 fails with "Promotion diff … (v1.0.0-rc1 -> v1.0.0)".
- The gate also accepts tags with duplicate numbers (rc1 / rc01 / rc.1).

**PoC.** `poc_rc_selection_mixed_spelling.py` prints `RESULT: CONFIRMED`. Harness G4 rc-select ×2.

**Fix.** Select by the parsed N and reject duplicate N, or allow a single spelling in all three regexes.

### R-06 (LOW): promotion pins only 4 Python files; the CHANGELOG claim is broader

**Anchors.**
- `CHANGELOG.md:28` (D23-FIX-15): "…pass all 3 release gates simultaneously while strictly forbidding Python script edits". `:7` is the triple-check claim.
- `CONFORMANCE.md:70` scopes this to "raw `artifact_sha256` on all 4 Python scripts" and allows "CI maintenance".
- `_artifact_targets` (`run_traces_regtest.py:149-158`).

**Observed.** I made a 1-byte comment flip in each of `tools/speclint.py`, `verify_rc1_gate.py`, `build_security_suite.py`, `build_refusal_matrix.py` and `gen_vectors.py` in the promoted tree:
- each flip passes the tree's own `--promoted-from` and `--self-check`;
- `speclint` with all 5 flips gives `PASS: 0 errors`;
- control: the 4 artifact scripts are caught by `--self-check`.

These are the files that compute or judge `canonical_ndjson_sha256`. At release time the workflow uses origin/main's copies, so these files are not covered by the RC qualification.

**PoC.** `poc_promotion_tools_unpinned.py --with-speclint` prints `RESULT: CONFIRMED`.

**Fix.** Either reword the CHANGELOG, or add these 5 files to `artifact_sha256` / the RC manifest and require them unchanged at promotion.

## 4. Prior-finding regression

| draft.22 ID | Status | Evidence |
|---|---|---|
| BLK-7 (= R-01 prior) | **PARTLY** | Wildcards, quoted decoys, U+00A0/U+001F, `cert-authority` and comma lists are now rejected, and verification uses a sanitized single-key file plus a fingerprint cross-check (G6). Two gaps remain: R-01 (separators) and R-03 (sk aliases). |
| H-11 (= R-02 prior) | FIXED (gate verdict) | Isolated `rc1_gate`; W0 canaries 0/all; G5 N12 (malicious tag speclint never runs; staged gate untouched); ancestry; static 37/37. Workflow-file provenance remains, see N-1. |
| M-1 | PARTLY | §4.1 framing added and 40/41 files match; RUNNERS rule wrong → R-02. The `py_total`-vs-schema part is N/A (code-internal now). |
| M-2 | FIXED | `SPEC-00:121` now describes the label-only promotion. |
| M-25 (= R-03 prior) | FIXED | Unified regex; 25/25 spellings consistent (G4); `-draft.rc1` etc. are non-draft everywhere. |
| M-26 (= R-04 prior) | FIXED | Pinned 41/9 with mode 100644; G7 C01–C22 fail closed. |
| M-27 (= R-05 prior) | FIXED | Mandatory, re-verified RC manifest; RC-tag regex; automatic `--promoted-from` in both workflows (G3 R01–R12, G5). New ordering issue: R-05. |
| L-11 | FIXED | `language` enum; `uniqueItems` + `contains` go/rust; `PrincipalStr` without `\s`; JCS with no HTML escaping (`:99`; T33/T34). |
| L-15 (= R-06 prior) | FIXED | G7 J2/J3 refuse a valid manifest without jsonschema. |
| L-16 (= R-08 prior) | FIXED (documented) | `CONFORMANCE.md:70` requires the RC labels verbatim, and the gate enforces it (LBL-vectors/traces). See N-5. |
| R-07 prior items 1/2/3/4/5 | FIXED / FIXED / N/A / PARTLY / NOT FIXED | OQ:21 now lists 41 files and `normative_content`; SPEC-00:121 fixed; the 10-field text is historical only (D23 says 11); item 4 → R-02; item 5: a draft tag without `--skip-if-draft` still prints "Non-draft tag v1.0.0-draft.23 requires …" (cosmetic). |
| R-09 prior (escaping) | FIXED | `CONFORMANCE.md:99` (RFC 8785, no HTML escaping); G0 JCS equivalence. |
| Prior notes N-3 / N-5 | FIXED | `cert-authority` rejected in ALLOWED_SIGNERS (A1); self or bad-signature RC promotion fails (R08/R09). |
| Prior notes N-1 / N-2 / N-4 | UNCHANGED | See N-1, N-7, N-6 below. |

## 5. Notes (unconfirmed / out of slice)

- **N-1. Workflow-file provenance.** `on: push: tags` and `uses: ./…/deploy-site.yml` run the **tagged commit's** workflow files, and a tag-ref `workflow_dispatch` runs the tag's `deploy-site.yml` (G5 N14 shows such a dispatch resolves `TAG=rc1`). The isolation of `rc1_gate` and its ancestry check live in that same file. They are trustworthy only if v* tag creation is ruleset-restricted (GitHub-side; the lead's OPS data).
- **N-2. Archived Release assets.** `deploy-site.yml:195-210` downloads them, and `build_site.py:832-846` publishes `seallink-spec-<T>.{md,html}` verbatim when it matches the `.sha256` from the **same** Release, with no comparison to the signed tag. `poc_archived_assets_unanchored.py` (offline, real draft.22 tag) prints `CONFIRMED`. Exploitability depends on which Releases are mutable; the draft.22 OPS-5 data listed draft.1–20 as `immutable: false`.
- **N-3. Non-git mode.** It does not enforce mode `0o100644`: an export with a 0755 normative file is digested. CLI only; the workflows run in git mode.
- **N-4. CLI-only relaxations; both workflows avoid them.** By default the CLI uses the tag tree's `implementer-signers` (T70); `--promotion-only` skips RC-manifest re-verification (R13).
- **N-5. Availability trap for v1.0.0.** The lint job regenerates vectors and requires a zero diff. So the `VERSION` constants in `gen_vectors.py`, `build_security_suite.py` and `build_refusal_matrix.py` must stay at the RC label in v1.0.0. CONFORMANCE documents only the vectors' labels. Inferred from code; I did not run `gen_vectors`.
- **N-6. Gate stricter than OpenSSH (availability).** It rejects trailing comments, upper-case option names, `namespaces="git,file"` and `cert-authority` in ALLOWED_SIGNERS, and principals containing "cert-authority". Duplicate JSON keys are accepted, last wins (T63).
- **N-7. No in-repo evidence for the release claims.** No script reproduces the CHANGELOG's "synthetic … triple-check promotion dry-run". `ci.yml` runs only `--self-test`, whose 9 grammar controls include neither R-01 separators nor R-03 aliases.
- **N-8. Trusted speclint reads some tag files as text.** It reads the tag's `tools/seallink_*.py`, `nc_rpc_adapter.py`, `decisions/`, `guides/`, `archive/` and `floor.json` (`speclint.py:1811-1857`, `:2137`, `:2996`). This is lint only, never executed, so it can only add errors.

## 6. Files created

In `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/R-rc1-gate/`:

- **Harness:**
  - `rc1_gate_dryrun.py`, `rc1lib23.py` and `sshalias.py` (pure-Python Ed25519 and SSHSIG sk aliases);
  - `merge_results.py` and `static_workflow_checks.py`.
- **Results:**
  - `rc1_gate_dryrun_results.json`: merged, 784 scenarios;
  - per-group JSON: `_G0`, `_G1`, `_G2`, `_G3_G5_G7`, `_G5`, and `_G3_G4_G5_G6_G7` (G4/G6 from this file);
  - logs: `rc1_gate_dryrun_G0.log`, `_G1.log`, `_G2.log`, `_G3-G7.log` (first batch; its G3/G5/G7 parts are superseded), `_G3-G5-G7_rerun.log`, `_G5_rerun.log`;
  - `merge_results.log` and `static_workflow_checks.log`.
- **PoCs** (each has a `.log`):
  - `poc_signers_splitlines_hidden_line.py`
  - `poc_normalization_text_vs_tool.py`
  - `poc_sk_alias_one_key.py`
  - `poc_promotion_sha256sums_unpinned.py` (+ `.with-speclint.log`)
  - `poc_rc_selection_mixed_spelling.py`
  - `poc_promotion_tools_unpinned.py` (+ `.with-speclint.log`)
  - `poc_archived_assets_unanchored.py`
- **Re-run** from the repo root with the venv python: `…/rc1_gate_dryrun.py --groups G0,G2,…` (G1 is live; about 25 min under load), then `merge_results.py`. Scratch state (clone, keys, live NDJSON cache) is kept in `/tmp/claude-1001/s/276296953222/scratchpad/R/rc1gate/`.
