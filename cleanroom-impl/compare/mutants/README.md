# Frozen Go and Rust fixture mutations

**Both implementations detected all 15 input changes.** Five input mutations produced the same exact protocol verdict and refusal in Go and Rust. Six direct-vector mutations changed the targeted assertion from pass to fail in both CLIs. Four trace input mutations introduced the same new wrapper diagnostic in both CLIs. The direct-vector comparison establishes assertion-level agreement because the Go scorer does not consistently emit the underlying computed value.

Six further pairs changed an expected assertion while preserving the protocol input. Five produced comparable results. The remaining pair exposed a difference in how the CLIs validate the matrix inventory.

| Suite | Input pairs | Expected-assertion pairs | Observed comparison |
| --- | ---: | ---: | --- |
| Wire | 2 | 0 | Both detected a trailing space in canonical JSON and a changed fs-verity input byte. |
| Ledger | 2 | 0 | Both detected a changed frame action and relative-lock delay. |
| Constraints | 2 | 0 | Both equality results reversed when the argument changed. |
| Refusal matrix | 2 | 1 | Input edits changed the agreed decisions to `REFUSE/WIRE_TYPE` and `ADMIT`. The expectation-only pair reached different CLI outcomes. |
| Security conformance | 3 | 1 | Both refused the shortened 82-byte frame with `CHAIN_FRAME_INVALID`, the changed disclosure field with `FEDERATION_POLICY_DENIED`, and the disabled federation module with `ACTION_UNSUPPORTED`. The oracle edit preserved the original `CHAIN_FRAME_INVALID` refusal in both engines. |
| Trace 01 | 1 | 1 | Both reported the changed grant serialization and the changed expected grant content address in separate runs. |
| Trace 02 | 1 | 1 | Both identified the origin wrapper in each run. Rust already failed the pristine trace. |
| Trace 03 | 1 | 1 | Both identified the parent grant wrapper in each run. |
| Trace 04 | 1 | 1 | Both identified the ward grant wrapper in each run. Rust reported the pristine trace as unimplemented. |

The matrix control changed the published expected refusal for case `WIRE_TYPE` to `WIRE_JSON`. Rust emitted all 90 rows, kept its computed `REFUSE/WIRE_TYPE` and marked that row failed. Go emitted zero rows, exited with code 2 and printed `refusal-coverage-matrix: uncovered refusal at index 88`. This pair has no observed Go protocol verdict. Across the other runs, no untargeted row present in both halves changed.

## Reproduction

The campaign used Rust `a19f3e96286994c7d11bd5d6e0ec7e0ccdb87b6b`, Go `d219b555a47cf21409fae096068132c18b7c9586` and draft.19 vectors at `fe8cc226fa1f4105bb15206e7299936c70227b0c`. Building requires the package dependencies in the respective frozen Cargo and Go manifests. The comparison driver uses Python 3.9 or later and its standard library.

Set the two paths to worktrees containing the frozen code. The following commands run from the directory containing this README.

```sh
rust_repo=/absolute/path/to/rust-worktree
go_repo=/absolute/path/to/go-worktree
build_dir=$(mktemp -d)
cargo build --release --locked --manifest-path "$rust_repo/cleanroom-impl/rust/Cargo.toml" --target-dir "$build_dir/cargo"
(cd "$go_repo/cleanroom-impl/go" && go build -mod=readonly -o "$build_dir/seallink-go" ./cmd/seallink)
python3 run.py --rust-repo "$rust_repo" --go-repo "$go_repo" \
  --rust-bin "$build_dir/cargo/release/seallink-cleanroom" \
  --go-bin "$build_dir/seallink-go" --out "$build_dir/results"
```

The driver verifies the pristine fixture bytes against Git and reproduces their exact serialization before applying edits. It groups independent case IDs within one suite, runs input and expected-assertion variants separately, and passes identical fixture bytes to both CLIs. It retains the complete suite inventory for every invocation. For trace comparisons, it requires a new diagnostic for the specific wrapper and field. A trace failure already present in the pristine output contributes no evidence of detection.

## Evidence

| File | Contents |
| --- | --- |
| `manifest.json` | Case ID, JSON Pointer, original value, replacement value, mutation category and trace assertion where applicable. |
| `results.ndjson` | One row per targeted pair with actual protocol transitions, named assertion status, or a scoped trace diagnostic comparison. |
| `raw-targeted.ndjson.gz` | Complete native Rust and Go records before and after each targeted change. A missing row is JSON null. Decompress with `gzip -dc`. |
| `runs.json` | Frozen commit IDs, executable hashes, manifest hash, fixture and stdout hashes, CLI exit codes, stderr, row counts and all omitted or additional IDs. |
| `collateral.ndjson` | Any changed untargeted records emitted in both halves, including native records. The recorded file is empty. |
| `run.py` | Reproducible mutation, execution and comparison driver. |

The campaign covers selected input and expectation changes in all nine suites. Pristine-suite divergences and broader conformance counts are recorded in the sibling baseline comparison.
