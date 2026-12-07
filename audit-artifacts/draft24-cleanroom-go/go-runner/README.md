# SealLink draft.24 Go conformance runner

Build and run from this directory inside a checkout of the pinned specification.

```sh
CGO_ENABLED=0 go test ./...
./run.sh --out ../out.ndjson
```

The second command executes all nine suites and writes the observed verdicts, including disagreements. Exit status 0 requires every assertion and the requested digest to match. A completed run with a disagreement exits 1 and retains the transcript. For diagnostic rows, run `./run.sh --json`. Use `--suite security-conformance` to select a suite or `--root /path/to/checkout` to select the data directory.

The module uses Go's standard library for Ed25519, P-256 and hashes, local BIP340 verification, and the pinned packages in `go.mod` and `go.sum`. The restricted JSON parser checks duplicate keys and the serializer implements the required JCS escaping. The runner validates dispatched case inputs and emitted release rows against the closed runner schema. Direct suites compare computed bytes, predicates, signatures and hashes with their goldens. Each stateful trace checks the verifier's resulting journal as well as the operational verdict.

Run `go run ./cmd/attest --digests` to recompute the four release digests. The standard attestation command requires a fresh passing replay. For this draft's three disagreements, `--observation` writes unsigned diagnostic metadata with the observed digest and `status: "fail"`. It cannot be used as a release attestation.

The optional physical-fixture audit checks published chain observations separately. The [audit report](../REPORT.md) gives the reproduction commands, the three disputed rows and their one-field controls.
