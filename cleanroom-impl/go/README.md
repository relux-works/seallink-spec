# SealLink v1.0.0-draft.16 — clean-room Go conformance implementation

An independent verifier for SealLink `v1.0.0-draft.16`. It is built only from the normative inputs: `CONFORMANCE.md`, `spec/SPEC-00..07`, the three `profiles/PROFILE-*-v1.md` files, `registry/*.json`, `schemas/*.schema.json`, `conformance/schemas/chainview.schema.json`, `vectors/RUNNERS.md` and `vectors/*.json`. No reference tooling was read or run. The air-gap statement, results and specification gaps are in [`SPEC-GAPS.md`](SPEC-GAPS.md).

## Run

From this directory (`cleanroom-impl/go`), with Go ≥ 1.25:

```sh
# full suite: unit tests + the 100%-gated conformance test over every vectors/*.json
GOTOOLCHAIN=local go test ./...

# human-readable pass/fail table (exit status 1 on any failure)
GOTOOLCHAIN=local go run ./cmd/slconform                 # per-suite totals + failures
GOTOOLCHAIN=local go run ./cmd/slconform -runners -fails 1   # per-runner / per-section breakdown
GOTOOLCHAIN=local go run ./cmd/slconform -suite security -runner origin_status
```

The harness locates the repository root by walking up to `vectors/RUNNERS.md`. You can override it with `SEALLINK_SPEC_ROOT=/path/to/seallink-spec`.

`internal/runner/conformance_test.go` fails unless every suite is 100%. For the runner-dispatched suites it also checks that the number of executed cases equals `len(cases)`, so there are zero skipped cases. An unregistered runner or a panic counts as a failure.

`PROBE=1 go test ./internal/runner -run Probe -v` runs an opt-in robustness probe. It tampers one signature in every ADMIT security case and reports which cases still admit (see SPEC-GAPS.md §2.3).

## Layout

| Package | Scope |
| --- | --- |
| `internal/jcs` | Restricted RFC 8785 JCS parser/canonicaliser (SPEC-01 §7 Steps 1–5). |
| `internal/schema`, `internal/registry` | Closed Draft 2020-12 schema loading/walking; the 10 normative registries. |
| `internal/wire` | SPEC-01 §7 wire pipeline Steps 6–9b (types, sizes, module gate, closed schemas, FIDO2 gate, integer/locator/key/signature/constraint/script passes). |
| `internal/slcrypto`, `internal/hashes` | BIP-340, low-S P-256, strict Ed25519, SSHSIG, WebAuthn/FIDO2, X25519, secp256k1 strict DER. |
| `internal/ledger` | Namecoin name scripts, `ScriptPolicy` compilation, CScriptNum/CSV, SLNK `OP_RETURN`, Merkle batch, headers/retarget/AuxPoW, BIP-143. |
| `internal/merkle`, `internal/tier2` | Salted sets, RFC 9162 checkpoints, SMT-256; Tier-2 SPV name history. |
| `internal/chain` | ChainView ABI, observation/freshness checks (SPEC-02), seal state. |
| `internal/names`, `internal/authz` | Name resolution, roles, manifests, `0x0b` compromise breaks, issuer role verification. |
| `internal/journal` | FencedJournal: hash chain, continuity, CAS fencing, replay, closures, quotas (SPEC-06). |
| `internal/origin` | SPEC-04 origin automaton: status spine, roster/slots, guardian approvals, recovery + `0x13` rebind automaton, emancipation. |
| `internal/exec` | SPEC-06 §4 12-step invocation admission, delegation, two-phase reserve/commit. |
| `internal/contracts`, `internal/logs`, `internal/identity`, `internal/services`, `internal/sessions` | SPEC-05 contracts/credentials/notary/releases/`0x14` logs; SPEC-03 identity; SPEC-07 federation/migration; bearer sessions. |
| `internal/runner`, `cmd/slconform` | RUNNERS.md runner contracts (every runner the vectors dispatch: 42 security + 3 matrix-only), direct Phase-A executors, trace executors. |

Nine package directories also have a `SPEC-GAPS-notes.md` with the working notes made during implementation. These are merged, verified and ranked in `SPEC-GAPS.md`.
