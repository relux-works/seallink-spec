# SealLink draft.22 Rust conformance runner

From this directory, use a Rust toolchain and C compiler to run the locked build against the tagged checkout.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
./run.sh --out /tmp/rust.ndjson --details /tmp/rust-checks.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
```

The first build may download dependencies. The runner evaluates the nine suites in the pinned floor. The verifier uses Rust crates and local fixtures. The adjudication path takes the corpus from the checkout's `vectors/` directory. A standalone copy can point to the same inputs with `--vectors DIR`. The crate includes its schema and registry dependencies. Unit tests use small fixture copies in `tests/data/`.

Each output row contains the observed verdict and the result of comparing it with the case expectations. A protocol outcome that cannot be computed appears in the diagnostic stream, and the program exits unsuccessfully. Exit 0 on the full run requires all rows to match and the observed stream to reproduce the pinned SHA-256. Exit 1 records a completed run with a mismatch. Exit 2 indicates an input, inventory or execution error.

`--suite STEM` selects a single suite. `--eval RUNNER` accepts one explicit runner input on standard input. The `audit_abi` example validates both dispatched suites against their published case schemas. The parent directory contains the measured outcome and the freeze assessment.
