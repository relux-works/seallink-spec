# SealLink draft.21 independent Go audit

**NO-GO for v1.0.0-rc1.** The Go verifier executed all **3,050** rows across Core and the five optional modules. **2,904 passed (95.2%), 146 failed, 0 skipped.** The observed canonical NDJSON SHA-256 is `a86e3113aa3848a6d70cefc956248c600a772bfb90d04dfe2b6bd3d832d0b981`. It **does not match** the requested `a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738`. A matching refusal *code*, not merely the decision to refuse, is required. Nine failed comparisons went in the other direction: Go admitted an operation the fixture expected to refuse. Those decisions are in the ledger as well.

| Suite | Passed / executed | Failed |
|---|---:|---:|
| constraints-and-schemas.json | 68 / 68 | 0 |
| ledger-scripts-and-opreturn.json | 88 / 88 | 0 |
| refusal-coverage-matrix.json | 86 / 90 | 4 |
| security-conformance.json | 2,506 / 2,648 | 142 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 |
| wire-jcs-and-hashes.json | 131 / 131 | 0 |

## Findings, in release priority order

1. **B — The required digest is not explained by the published row definitions.** An independent calculation assigned each of the 3,050 defined positions its successful, fixture-expected outcome and hashed the bytes in memory. It yielded `610942f9fe6dc4ca0295410b286f332cd81fe8c82fbe955f78270594a7af99a0`, also different from the target. No synthetic transcript was written or used as verifier output. The digest alone cannot identify the differing row. Specify that `input_content_addr` is an input, not a row, in `log_entry_digests`; publish an inspectable per-suite/row manifest and reconcile it with the target before issuing a new pin. See [layout diagnostic](evidence/layout-findings.md).
2. **B — A specified refusal contradicts its golden.** [The empty terminal Tier-2 vector](../../vectors/security-conformance.json#L2498) carries `writer_verified=true` with `tip_value_validated=false`. [The profile](../../profiles/PROFILE-artifact-v1.md#L68) prescribes `TICKET_PROOF_INVALID`; the vector expects `NAME_VALUE_INVALID`. This single row suffices to block qualification on this pin. Correct the expected refusal, or revise the normative precedence, then regenerate the release digest.
3. **B — Some prerequisites cannot describe the claimed chain.** Several fixtures have competing active spends, an output pointing to a different spender, or a required indexed anchor output missing. For example, [the warm log fraud vector](../../vectors/security-conformance.json#L2219) expects admission, but the terminal predecessor materializes only output 1: the verifier cannot establish its zero-sat `0x14` output. [Log findings](evidence/log-findings.md) give the missing frame and minimal fixture repair. [Ledger witnesses](evidence/ledger-snapshot-evidence.tsv) identify individual outpoints and conflicting transactions. [ADR-037](../../decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md#L29) explicitly describes the consistency requirements for positive snapshots. Where an impossible input has no specified precedence, the report distinguishes the input defect from Go’s choice of refusal.
4. **B — Assertions rely on authority that the fixture has not established.** Several contracts fund their seal *after* an assent is signed. [SPEC-05](../../spec/SPEC-05-contracts-and-credentials.md#L63) requires confirmation before signing, so later config, clause or quota checks cannot be isolated with those fixtures. The two contract cases in the refusal matrix hit this failure. The other two failed matrix cases name a spender without providing the spender or affirmative UTXO-absence evidence. [Ledger findings](evidence/ledger-findings.md) and [control findings](evidence/control-findings.md) identify the inputs and repairs.
5. **B — Origin transitions and bearer-session refusals.** An invalid or unconfirmed transition does not establish a new active registration merely because a candidate binding is presented. [Origin findings](evidence/origin-findings.md) identify which on-chain prerequisite fails in each disputed walk. Separately, [SPEC-06](../../spec/SPEC-06-grants-and-delegation.md#L188) requires a compromised opener seal to produce `SESSION_INVALID` while persisting a `SEAL_SPENT` closure. Two extend steps instead expect `SEAL_SPENT` as the operational refusal. Correct the return-code expectation and assert the closure separately.
6. **B — The declarative seed ABI has incompatible descriptions.** The schema and prose disagree on representation and keying of nonces, quota balances, manifest heads and sessions. In particular a session ID and a token digest are not interchangeable. [Contract findings](CONTRACT-FINDINGS.md) show schema locations, actual fixtures and proposed changes. A passing row that uses only one representation does not resolve the ambiguity.

The [disagreement ledger](DISAGREEMENTS.md) lists all 146 final failures, expected and observed verdicts, and either a specific repair or a link to the case evidence. B denotes a demonstrated corpus conflict, omission or defective premise under this reading; it does not mean every refusal for a multiply invalid input is uniquely specified. The maintainer should decide the ambiguous cases, repair prerequisites before changing goldens, and requalify both implementations.

**A — Go defects fixed during the audit** included matrix IDs and direct-suite row granularity; non-match vs failed assertion; bypassed wire checks on decoded inputs; the Tier-2 byte ceiling and cursor validation; binary-safe name parsing and writer checks; log consistency, lineage and budget accounting; origin and signer authority; action freshness and journal defaults; external CAS handling; token rotation across replay; migration source scoping; and trace-03 raw-input binding. These corrections were made in the runner, not in the published vectors. The remaining mismatches have B evidence; results against this finite corpus do not certify a production implementation.

## Reproduction and limits

The audited tag is `v1.0.0-draft.21`, commit `bd4e015af0be5502baa41aeaeeb1e22023d1cf54`, tree `f532327945baa88afa4cada3e96d314078ddaffc`. Runner source commit: `1b5c5f80cb1eb154379a1d38c945481e79c0fb09`. The starting implementation was the Go module from `audit/draft20-cleanroom-go` (branch snapshot `cb14889824953d3abbd44f746e1dc28723cdaa33`). Its only source input from that branch was the prior Go module. The draft.21 worktree contained the allowlisted reader corpus and audit artifacts; no reference tool or Rust implementation was read, imported or executed. The Go verifier does not read the recorded output. Expected values are compared to observations in the harness; the target digest is compared only after the row stream has been emitted.

From the delivered branch:

```sh
cd audit-artifacts/draft21-cleanroom-go/go-runner
CGO_ENABLED=0 go test ./...
./run.sh --out ../out.ndjson
# Exit 1 is the measured qualification failure. Verify the retained file:
(cd .. && sha256sum -c out.ndjson.sha256 && wc -l out.ndjson)
```

Toolchain: **go1.26.8 linux/amd64, CGO_ENABLED=0**. [Go tests](evidence/go-test.log) passed. Every emitted line was checked against the pinned row schema, registered refusals, suite-specific verdict class, and the refusal invariant. A second execution using the diagnostic interface agreed row for row. An independent byte check verified the five fields, sorted compact JSON, LF termination, no duplicate (suite, ID), 3,050 rows and the output digest. The [canonical run log](evidence/canonical-run.log) records the qualification failure separately from the unit tests. Use `./run.sh --json` for actual/expected diagnostics, including failed step postconditions.

[Unsigned attestation metadata](attestation-metadata.json) binds these **negative** results to the specification and runner commits. [Vector](evidence/vector-inputs.sha256) and [normative input](evidence/normative-inputs.sha256) manifests provide per-file checksums, relative to the repository root. No authorized independent implementer key was established and no detached release attestation was made; a signed Git commit authenticates branch delivery only. The Go audit does not attest Rust parity, Python execution, or live Namecoin regtest traces. Those are separate obligations under [CONFORMANCE §4](../../CONFORMANCE.md#4-interoperability-bar-for-advancing-specification-maturity).
