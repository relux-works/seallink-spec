# SealLink draft.21 Rust audit runner

Build from this directory with Rust, Cargo, and a C toolchain. The tested versions are in ../evidence/toolchain.txt. The first build may download locked crates. Verification runs locally, without Python, Go, RPC access, or a reference verifier.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson --details ../checks.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
```

The runner reads the nine suites from the tagged checkout's vectors directory. Use `--vectors DIR` to point a separately copied crate at another copy of the exact pinned corpus. The schemas and registries in contract/ are pinned inputs; tests/data contains unit-test fixtures, including subsets of the two dispatched suites. The scoring path does not use tests/data.

The CLI exits 0 for qualification, 1 for a completed run with mismatches, and 2 for an execution or inventory error. Read ../REPORT.md for the actual score. The artifact called out.ndjson is the observed result, including false comparisons. The auxiliary checks.ndjson retains observed and expected values, postcondition failures, and any missing protocol result. `--suite STEM` selects a suite; `--eval RUNNER` reads one runner input from stdin.

The audit_abi example checks the two dispatched suites against their published Draft 2020-12 case schemas. It does not certify their chain snapshots. From the repository root, `python3 audit-artifacts/draft21-cleanroom-rust/evidence/expected_digest.py` reproduces the separate ideal-transcript digest from the published manifest and expectations. It does not execute a verifier or emit conformance rows. Use `sha256sum -c out.ndjson.sha256` in the parent directory to verify the observed output.
