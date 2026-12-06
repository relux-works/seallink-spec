# Local RC1 to final promotion

The target commit is `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`. On this tree, invoking the non-draft gate as `v1.0.0-rc1` exits 1 because `conformance/independent-verification.json` is absent. The tag also lacks the implementer signer registry. The workflow's draft exemption exits 0 and explicitly prints that it skipped the gate.

## Experiment

[promotion_dry_run.py](promotion_dry_run.py) creates a disposable Git clone at the exact base, generates separate ephemeral Ed25519 keys for release, Go and Rust, and verifies SSH-signed local tags with the temporary release trust file. All detached Go and Rust attestations explicitly identify their toolchains as synthetic gate fixtures. These signatures establish the behavior of the verifier. Actual independent runs, signers and implementation commit identities are a separate release input.

The simulated RCs reuse the draft's recorded transactions. Setup changes the nine top-level vector version labels and updates the trace envelope's specification version, raw artifact hashes and checksum entry to create a consistent synthetic RC. The final checkout descends from the locally signed RC1 and retains its evidence bytes. It changes the allowed metadata fields of the 41 normative files, updates the informative GUIDE-01 version header checked by `tools/speclint.py:2137`, and carries a freshly signed final manifest.

Strict lint produced the draft reference NDJSON. Both the RC1 and final signed trees rerun strict lint and emit their own NDJSON. The harness checks each stream against the pinned digest and compares RC1 and final bytes directly. The separate dotted-RC gate test reuses the validated draft NDJSON. The full final gate uses `--require-explicit-signers --promoted-from <rc1-worktree> --promoted-from-tag v1.0.0-rc1` and requires both signed manifests. The normative negative controls use the focused `--promotion-only` entry point to isolate the normalized RC-to-final comparison from independent final manifest validation. Each test replaces the final LF with a single tab, preserving file length and JSON validity. Each Python integrity control changes one ASCII letter in a module docstring and executes the trace self-check. The running script is restored after each control.

Reproduce with Git, OpenSSH, Python 3.11 or newer, and a virtual environment installed with `python -m pip install --require-hashes -r tools/requirements-ci.txt`. From a checkout containing the audit branch, run

```sh
python -I audit-artifacts/draft23-cold-pre-rc1/promotion_dry_run.py .
```

## Observed results

The final signed tree passed all three commands. Strict lint returned 0 errors and 3,261 rows with SHA-256 `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`. The trace self-check verified all 19 raw transaction provenance entries. The full promotion gate verified the final Go and Rust signatures and reverified the RC manifest. Direct comparisons matched all nine vector files, the trace envelope, and its checksum manifest. The comparator rejected all 41 individual normative changes, reporting the specific changed file each time. The trace self-check rejected changes to each of its four recorded Python artifacts. The command output uses $PROMOTION_TMP for the disposable directory. The per-file controls are in [promotion.log](promotion.log).

## RC1 and final evidence identity

| Value | Signed synthetic RC1 | Signed synthetic final |
|---|---|---|
| Raw 41-file tree | `0b81ae14bac42d2c8b3575df1d29600275ed255eddaf76a4c025ad46abec3444` | `83b3824470c3f5ecf9483f00e7e57d0122011d728c2dfe1826c5bda53197b844` |
| Normalized 41-file tree | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` | Same |
| Raw nine-vector tree | `ffa6934ffdf44fffe702425a929aeacbeedc826e5ed6760f055104a447cd4ff5` | Same |
| Recorded trace envelope | `84179c3dec38c40e0fead9807fd3701531baf09ed0231342475a4b5d3d03a76e` | Same |

## Release workflow preparation

The three checks apply to one locally signed final tree. The full non-draft GitHub Actions release and deployment workflows were outside this simulation. In particular, `.github/workflows/release.yml:183` also regenerates all vectors under two hash seeds and compares generated files with Git. At the pinned commit, the `VERSION` constants in `tools/gen_vectors.py:35`, `tools/build_refusal_matrix.py:24` and `tools/build_security_suite.py:23` all read `1.0.0-draft.23`. Real release preparation must update those generators when creating the RC and retain the RC vector provenance during final promotion. The fixture relabels the vectors directly and exercises the three requested checkers.

## Checksum manifest coverage

`CONFORMANCE.md §4` requires the complete `conformance/traces-regtest/SHA256SUMS` file to carry over verbatim. The promotion verifier compares the nine vector files and observed JSON at `tools/verify_rc1_gate.py:751–765`. The trace self-check verifies the checksums listed in the current tree at `conformance/traces-regtest/run_traces_regtest.py:6635–6647`. Neither operation compares the RC and final checksum-manifest bytes. This audit adds that independent byte comparison. A direct raw-file equality check in the promotion verifier would enforce the published requirement.
