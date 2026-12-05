This module executes the nine SealLink draft.21 vector suites from a checkout of
the pinned specification. From this directory:

```sh
go test ./...
./run.sh --out ../out.ndjson
```

The runner writes protocol observations, including mismatches. Exit 0 means every
observation matched (and for a full canonical run, the target digest matched); exit 1 means a qualification check failed; an input, output,
or harness error is fatal. For the exact command exit code without the Go driver,
build with `go build -o /tmp/seallink-audit ./cmd/seallink` and invoke that binary.
Use `--json` for diagnostic rows (including actual/expected values and assertion
details) or `--suite security-conformance --summary` for one suite.
`--root /path/to/checkout` overrides upward discovery of the fixture directory.

The crypto stack uses Go's standard library for Ed25519, P-256, hashes and
encoding, local BIP340 public signature verification and low-order checks, and
`x/crypto` where needed. A restricted JSON parser and serializer implement the
wire rules, including duplicate detection and JCS escaping. Closed schemas are
compiled with jsonschema/v6. Go dependency versions and checksums are pinned
in `go.mod` and `go.sum`. No Python implementation or running Namecoin node is
required. Inputs are the tag's JSON files, including its registry and schemas;
the verifier does not read a stored NDJSON transcript. Only after serialization does the full canonical-output command compare its hash with the requested digest.

Verifier entry points receive protocol inputs, enabled modules and policy.
Suite-level expected verdicts stay in the comparison harness. Direct vectors
compare computed bytes, cryptographic results, or predicates to their goldens.
A postcondition can fail even when the protocol verdict matches; the row then
retains that verdict with `ok:false`. The row identifiers and stable order follow RUNNERS §§5–7. See [the audit report](../REPORT.md) for the observed results and unresolved specification conflicts.
