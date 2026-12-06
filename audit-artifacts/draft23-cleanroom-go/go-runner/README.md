# SealLink draft.23 Go conformance runner

Build and run from this directory inside a checkout of the pinned specification.

```sh
CGO_ENABLED=0 go test ./...
./run.sh --out ../out.ndjson
```

The second command executes all nine suites and writes the observed verdicts, including disagreements. Exit status 0 requires every assertion and the requested digest to match. A completed run with a disagreement exits 1 and retains the transcript. For diagnostic rows, run `./run.sh --json`. Use `--suite security-conformance` to select a suite or `--root /path/to/checkout` to select the data directory.

The module uses Go's standard library for Ed25519, P-256 and hashes, local BIP340 verification, and the pinned packages in `go.mod` and `go.sum`. The restricted JSON parser checks duplicate keys and the serializer implements the required JCS escaping. The runner validates dispatched case inputs and emitted release rows against the closed runner schema. Direct suites compare computed bytes, predicates, signatures and hashes with their goldens. Each stateful trace checks the verifier's resulting journal as well as the operational verdict.

The optional physical-fixture audit checks the published chain observations independently of the canonical stream. See [REPORT.md](../REPORT.md) for the commands, findings and qualification result.
