# Release gate and GitHub operations

## Workflow trust boundary

The signed revision defines a separate read-only `rc1_gate` job. It stages the linter, verifier, their five repository-local Python dependencies, the SSH release allowlist and the hash-pinned requirements using `git show origin/main:…`. It checks the release signature, the embedded tag name and commit ancestry on `origin/main`. Both lint invocations use isolated Python and the staged tool directory. The tagged tree supplies data. The gate compares the full and vectors-only NDJSON. Tagged code runs in the subsequent `lint` job, which depends on `rc1_gate`. The isolation claim applies to the gate's execution of repository programs. GitHub's workflow definition, runner, pinned actions and protected main remain trust inputs. [Release workflow at the audited commit](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/.github/workflows/release.yml#L12-L182)

Both release and site build select the highest version-sorted matching RC for a final release, require it to exist, verify its SSH signature, embedded name and ancestry, and create a detached worktree. Both pass `--promoted-from` and `--promoted-from-tag`, plus explicit main-derived release and implementer allowlists. The draft branch alone uses `--skip-if-draft`. [Release gate](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/.github/workflows/release.yml#L100-L150) · [Site gate](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/.github/workflows/deploy-site.yml#L144-L193)

Publishing depends on lint and both mutation audits including the aggregate floor. The release workflow calls `deploy-site.yml` with `secrets: inherit` and the verified tag commit. The reusable workflow gives the build job read access, transfers its site artifact to a separate production-environment deployment job, and references Cloudflare credentials in that deployment job. [Release dependencies and deploy call](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/.github/workflows/release.yml#L335-L424) · [Deployment job](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/.github/workflows/deploy-site.yml#L226-L253)

## OP-01 operational snapshot

Anonymous and authenticated read-only GitHub REST calls on 2026-12-06 UTC returned the following settings. These observations describe hosting and release operations. [Timestamped responses](github-posture.json)

| Surface | Observed |
|---|---|
| Main ruleset 28805365 | Active on the default branch. Requires signed commits, PRs, linear history and two status checks. Prohibits deletion and non-fast-forward updates. PR approval count is **0** and strict up-to-date status checks are disabled. |
| Required checks | `Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check` and `Portable Verifier Aggregate Floor Gate`. |
| Release-tag ruleset 28805408 | Active on `refs/tags/v*`. Restricts creation, update, deletion and non-fast-forward changes and requires signed commits and linear history. The release workflow separately verifies SSH tag signatures. |
| Production environment | Branch policy shown with one allowed tag pattern, `v*`. The public response lists no required reviewer. |
| Administrative bypass | The authenticated main ruleset lists `OrganizationAdmin` and `RepositoryRole` ID 5 with `always` bypass. The tag ruleset lists `RepositoryRole` ID 5 with `always` bypass. |
| Actions settings | Default workflow token permissions are read-only and workflow approval of pull requests is disabled. Actions are enabled, all actions are allowed, and repository-wide SHA pinning is disabled. The audited release and site workflows pin external action revisions. |
| Release and repository settings | Repository immutable releases are enabled, with `enforced_by_owner: false`. The vulnerability-alerts endpoint returned HTTP 204 (enabled). Private vulnerability reporting is disabled. |
| Release operations | All 22 jobs in release run 47698397703 succeeded at the exact requested commit. This release exercised the draft branch of the gate. |

[Main ruleset](https://github.com/relux-works/seallink-spec/rules/28805365) · [Tag ruleset](https://github.com/relux-works/seallink-spec/rules/28805408) · [Release run](https://github.com/relux-works/seallink-spec/actions/runs/47698397703)

## Local gate controls

The pinned `verify_rc1_gate.py --self-test` exited 0 for the mini-golden, SSHSIG extraction, nine signer-file inputs and pinned corpus inventory. A separate driver created a new clone at the pinned tag, relabelled the normative inputs for a synthetic RC, generated three disposable ED25519 identities, and passed the canonical 3,261-row NDJSON to the actual gate CLI. Both passing runs used distinct Go and Rust signing keys. The driver signed the 11-field payload with OpenSSH. All test data and private keys lived in the temporary fixture directory. [Driver](check_gate_controls.py) · [Per-run diagnostics](gate-controls.tsv)

| CLI control | Result |
|---|---|
| Valid distinct principals and keys, before and after all controls | 2/2 passed |
| Positive signer files and manifest, isolated Python with site packages disabled | 1/1 rejected with explicit mandatory `jsonschema/referencing` diagnostic |
| Shared principal, same actual signing key, Go signing with release key, overlapping authorized key sets, unused release key present in implementer allowlist | 5/5 rejected |
| Asterisk, question-mark, negated and comma-separated principals, CA trust, quoted extra option text, non-ASCII separator, control character, trailing comment | 9/9 rejected |
| Remove each normative file individually, retaining its index entry | 41/41 rejected |
| Symlink each normative file individually to its original intact bytes | 41/41 rejected |
| Give each normative file Git index mode `100755` individually | 41/41 rejected |

All 140 CLI outcomes matched their expected exit status. Every mutated file was restored before the next control. The trusted implementer allowlist and signed dual-implementation manifest are absent from the target main commit. The Go audit at `21e0bb1` supplies an unsigned Go payload. Rust at `b4a67f4` records two mismatched rows. [Replayed implementations](ports.md) The local SSH signatures exercise software behavior and provide no implementer attestations for a release. [Reference conformance policy](https://github.com/relux-works/seallink-spec/blob/945e99c2f0dc4c0b10bc331a743aeabff2cf267f/CONFORMANCE.md#L59-L71) · [Go audit](https://github.com/relux-works/seallink-spec/blob/21e0bb17810e81f057c44554df5f128ac4e06f13/audit-artifacts/draft23-cleanroom-go/REPORT.md)

Reproduce from the repository root with the hash-pinned validator environment after generating the requested NDJSON.

```sh
python -I tools/verify_rc1_gate.py --self-test
python -I audit-artifacts/draft23-cold-pre-rc1/check_gate_controls.py /tmp/full.ndjson
```
