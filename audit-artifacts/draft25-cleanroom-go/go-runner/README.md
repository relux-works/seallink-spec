# SealLink draft.25 Go conformance runner

Run these commands from this directory inside a checkout of the pinned release.

```sh
CGO_ENABLED=0 go test ./...
./run.sh --out ../out.ndjson
```

The runner executes the eleven suites listed in `conformance/floor.json`. A complete run retains its transcript and returns 0 when every check and the release digest match, or 1 on a disagreement. Errors that prevent a complete transcript return 2. With file output, the runner replaces the destination only after all suites have completed. Use `--out -` for streaming, `--json` for diagnostic verdicts and call sites, or `--summary` for row counts and input hashes. Use the suite filename without its `.json` extension with `--suite`.

Direct suites compare computed primitives with the published golden values. Dispatched cases pass inputs and enabled modules to the verifier. The harness compares the observed verdict, refusal and postconditions with the fixture. Each release row is checked against the closed runner schema before canonical encoding.

Run `go run ./cmd/attest --digests` to reproduce the four corpus measurements. The attestation command reruns the verifier and checks the bytes of the saved transcript. On a failed release comparison, `--observation` produces the unsigned eleven-field diagnostic record described in [REPORT.md](../REPORT.md). A qualifying pass uses the same command without that flag.

The optional ChainView audit runs separately with `CGO_ENABLED=0 go test -tags fixtureaudit -run '^TestPhysicalFixtures$' -v .`.
