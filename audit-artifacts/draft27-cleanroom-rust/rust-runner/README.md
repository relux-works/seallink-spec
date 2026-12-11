# SealLink draft.27 Rust conformance runner

Run the following commands from this directory in the audit branch. The measured toolchain was Rust 1.96.1 on aarch64-apple-darwin. Building the dependencies requires a C compiler.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
```

The runner loads the 11 suites named by the pinned floor from `../../../vectors` and embeds the release's schema and registry inputs. Tests use selected release fixtures and independently varied inputs. The qualification command executes each full suite. It writes actual protocol outcomes in §7 order, including any rows with `ok: false`.

Exit 0 requires all assertions, the exact row count, and the canonical checkpoint hash to match. Exit 1 means the run completed with a discrepancy. Exit 2 means a runner or input error. See [the audit report](../REPORT.md) for the measured result.

```sh
./run.sh --suite security-conformance-02-logs-contracts-spv --details target/shard-details.ndjson
cargo run --release --locked --example audit_abi -- ../../../vectors
cargo run --release --locked --example attestation -- ../../.. v1.0.0-draft.27
```

`--vectors DIR` changes the suite directory. `--eval RUNNER` accepts a runner input object on standard input, with enabled modules specified explicitly when required. The digest command hashes the pinned normative and vector files and reads the published live-trace checksum. With access to the tagged trace blob, `--live-stdin` hashes its raw bytes and checks the value against that checksum. The report includes the command that reproduces the unsigned payload.
