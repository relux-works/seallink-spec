# SealLink draft.16 blind conformance audit (Rust)

Pinned input: `5a33f315939b85a7c750747fd039f48c3cbe2cb9`. This is a conformance experiment. See [SPEC-GAPS.md](SPEC-GAPS.md) for the measured results and the limits of the implementation.

Run all suites from the repository root:

```sh
cargo test --locked --release --no-fail-fast --manifest-path cleanroom-impl/rust/Cargo.toml -- --nocapture
```

To export the result for every fixture, including individual failure diagnostics:

```sh
cargo run --locked --release --manifest-path cleanroom-impl/rust/Cargo.toml -- --json /tmp/seallink-draft16-results.json
```

The runner looks for the specification two directories above the package. Use `--root PATH` to read an exported normative-input tree and `--suite NAME` to run one suite by file stem. Cargo resolves dependencies from the checked-in lockfile. If they are already present, add `--offline` to Cargo. The verifier uses local schemas and in-memory fixtures. No node or reference interpreter is required. Both commands exit unsuccessfully when conformance checks fail.

The published audit used Rust/Cargo 1.100.0. To check that the input files on disk are the audited ones, run `sha256sum -c cleanroom-impl/rust/AUDIT-INPUTS.sha256` from the repository root. To run just the independent implementation controls without the deliberately failing conformance comparison, add `--lib` to the Cargo test command. The checked-in [RESULTS.json](RESULTS.json) records the full comparison, not only the passing controls.
