# SealLink draft.19 independent Rust audit

This crate executes the immutable draft.19 vectors against Rust code. The audit verdict is **NO-GO**. The conformance driver is a test program for declarative chain and journal inputs. See [SPEC-GAPS.md](SPEC-GAPS.md) for the freeze decision, input contradictions and incomplete paths.

From the repository root:

```sh
cd cleanroom-impl/rust
cargo test --locked --release
cargo run --locked --release -- --json > cases.ndjson
cargo run --locked --release -- --suite ledger-scripts-and-opreturn
cargo run --locked --release --example physical_inventory
cargo run --locked --release --example name_input_census
```

The default suite directory is the tagged checkout’s `vectors/`. Set `--vectors DIR` to run independent copies. The full CLI exits 0 for a complete match, 1 for any disagreement or incomplete path, and 2 for input or I/O errors. `--eval RUNNER` reads a single runner input object on stdin. Supply the effective module list when evaluating a case outside its suite.

Each NDJSON row includes the suite, case ID, computed result, expected result, and status. Matrix IDs are refusal code strings. Direct suite rows carry computed primitives or compound assertions. Each trace occupies one row and reports failed checks and pending steps. A driver diagnostic with `UNIMPLEMENTED` identifies an incomplete path. It is distinct from a registered protocol refusal. The security and matrix dispatchers pass only inputs and the module selection to verifier routines. Case IDs, rule IDs, descriptive notes and top-level expected outcomes are reserved for scoring and reporting.

`record.sh OUTPUT_DIR` records all nine suite hashes, compiler versions, the checked-out commit, NDJSON and per-runner scores. For the original attestation run, check out the implementation commit recorded in `evidence/independent-verification.json`. Subsequent commits on this branch carry the measurements and report. The original tag, schemas, vectors and release metadata are unchanged.
