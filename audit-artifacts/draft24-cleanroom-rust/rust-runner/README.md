# SealLink draft.24 Rust conformance runner

Run these commands in this directory of the audit branch. The locked build was tested with Rust 1.91.0 on aarch64-apple-darwin. The initial build needs a C compiler and access to the dependencies in Cargo.lock.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
```

The default input is the tagged checkout’s nine suites in `../../../vectors`. The crate embeds its schema and registry dependencies. Its tests include reduced copies of selected release cases. The full qualification always loads the corpus specified by `--vectors DIR` or the default input directory.

The canonical file contains the actual protocol verdict and refusal code for each row. Its `ok` bit covers the fixture’s assertions as well as its verdict. A completed full run exits 0 only when every check passes and the observed row count and SHA-256 equal the qualification target. Exit 1 records a mismatch. Exit 2 indicates a runner or input error. On the pinned draft.24 checkout the expected exit is 1. The discrepancies and their independently tested repairs are described in `../REPORT.md`.

```sh
./run.sh --out /tmp/seallink-rust.ndjson --details /tmp/seallink-rust-details.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
cargo run --release --locked --example attestation -- ../../.. v1.0.0-draft.24
```

`--suite STEM` selects one suite. `--eval RUNNER` reads a JSON input object from standard input. The `attestation` example computes the four release hashes and, when given canonical NDJSON and an implementation commit, validates the rows before generating a payload. The report includes the precise diagnostic command for this run.
