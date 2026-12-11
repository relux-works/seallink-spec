# SealLink draft 27 documentation conformance

**HOLD declaring Unit 1 Core CLOSED and opening Unit 2 on the strength of this review.** All six new documentation checks passed, as did all 11 published Python conformance suites. No tier-1 or tier-2 finding was demonstrated. The requested independent search for cross-actor verification failures was not completed; the number of such findings across the requested scope is **unknown**, not established to be zero. HOLD is an evidence decision, not a finding that the protocol is defective.

Target: [`v1.0.0-draft.27`](https://github.com/relux-works/seallink-spec/tree/bff37882bcfdc0c13a3f72920d9c4699480a575b), tree `d42d7b36c3cc271510377954d7864dadacdca163`. Round 1: [hypotheses](HYPOTHESES.md), signed commit `4076d91f7e249feaac875de56474c0ffe5c30e5c`, direct child of the target. No reference tool, previous audit content or historical patch informed those hypotheses. Process note: just before committing, a path-limited `git diff --cached --name-only` staging check returned only the name of HYPOTHESES.md. This was an exception to the literal no-`git diff` command rule; it exposed no file content.

## Findings and inventory

**Badge I / II:** No confirmed finding in the tested sample, at any tier. No clean-room Go or Rust verifier was implemented or run here. The following is the complete **Badge III** inventory for the six bounded comparisons, not a certification of the sectors containing them.

| ID | VERIFIED — NO GAP FOUND for this assertion | Limit |
| --- | --- | --- |
| D1 | A clause with literal UTF-8 and an escaped LF in its text and the same clause with a space both produce the predicted bytes and pass the reference wire reader. An LF in the title fails its schema. | Two text examples and one title control; no claim about hardware authentication or key checks. |
| D2 | The reference P2A constant is exactly `51024e73` (4 bytes). A public P2WPKH fixture compiles to the expected 22-byte output. | Output encodings only. Nothing was broadcast or mined. |
| D3 | All three documented origin classes also validate as card kinds. The schema accepts `service` only as a card kind and refuses `unverified` as an origin class. | Member vocabulary only, not origin verification, guardianship or emancipation. |
| D4 | For each of `notary`, `release` and `cred`, the reference log ID matches an independently assembled tagged SHA-256 digest. The three IDs differ. | Initial log naming only. This test does not verify a checkpoint, handover or chain of authority. |
| D5 | The registry resolves `mail/list` to the documented argument and result schemas. Page 0 without a snapshot and page 1 with a snapshot pass; removing the page-1 snapshot gives `WIRE_MEMBER`. An empty result serializes and hashes to the predicted bytes and digest. | Schema and digest only. No provider, receipt, journal or effect was exercised by this example. |
| D6 | All three release-normalization examples and the two-entry manifest reproduce their printed digests. Omitting the manifest’s final LF changes its digest. The corpus contains ten registries and 15 + 2 valid Draft 2020-12 schemas. | Golden bytes and inventory, not release promotion or attestation verification. |

## Published evidence and remaining scope

On Linux x86_64 with Python 3.12.16 and the five hash-pinned CI dependencies, the repository’s strict vector-only runner passed with zero errors. It executed all 90 registered refusal codes and **25,737 Draft 2020-12 schema checks**. All **4,584** canonical result rows across **11** suites have `ok: true`, including cases whose expected outcome was refusal. Canonical NDJSON SHA-256: `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194`. The [run log](repro.log) gives the per-suite counts. These are existing fixtures, not 4,584 new challenges.

| Sector | Cross-actor properties not independently established by this review |
| --- | --- |
| Wire, crypto and identity | Constraint narrowing, hardware authentication, key and point identity, transport binding, dormant pins and signer-class monotonicity. |
| Namecoin and continuity | Witness and parent causality, consensus/SPV history and time, and continuity of custody across name operations. |
| Origin and guardianship | Historical guardian assent, quorum and slot succession, recovery/cancellation ordering and emancipation. |
| Contracts, credentials and logs | Formation neutrality, notary cutoffs, checkpoint provenance and succession, fraud proofs and gatekeeper decisions. |
| Grants, journal, modules and release | Delegation accounting, bearer authority, crash/replay fencing, provider migration, federation and release provenance. |

Untested properties have no badge or tier. Separately, [CONFORMANCE.md §4](../../CONFORMANCE.md) requires independent Go and Rust evidence for RC/final maturity. The pinned draft does not contain `conformance/independent-verification.json`. Its absence in a draft is not scored as a defect. This run did not execute live Namecoin regtest, the mutation suite, the RC gate, or independent implementations.

## Reproduce

From the repository checkout, run:

```sh
bash audit-artifacts/draft27-cold-redteam/run_all.sh
```

The [runner](run_all.sh) exports the pinned commit into a fresh `.temp/draft27-repro.*/` directory, creates an isolated Python environment, and installs the pinned wheels with `--require-hashes`. It runs the [six unittest/pytest-compatible examples](test_doc_examples.py), then the unmodified repository vector runner. Use `examples` or `vectors` to run a single part. To choose the interpreter, set `D27_PYTHON` to a Python 3.11 or 3.12 executable; for offline installation, set `D27_WHEELHOUSE` to an absolute directory containing the pinned wheels. Full vector output remains in the scratch directory as `results.ndjson`. No running node or signing key is needed to reproduce these checks.
