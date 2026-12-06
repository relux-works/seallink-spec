# SealLink draft.22 independent Rust qualification

**NO-GO for v1.0.0-rc1.** The verifier matched **3,144 / 3,148** rows (99.873%). It emitted all 3,148 rows, with four failed comparisons and zero skipped or unavailable results. Eight suites matched in full. All 67 security cases whose IDs begin with `d22-` matched. The four remaining disagreements are identified below. No waiver was applied.

| SHA-256 of canonical NDJSON | Digest |
| --- | --- |
| Observed Rust output | `227b16ea5822db7c40fca395d54d9b8baf86a110423261000f235bcd17c148ce` |
| Required by the release | `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc` |
| Fixture expectations alone | `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc` |

## Measured results

| Suite | Passed | Failed | Skipped | Emitted |
| --- | ---: | ---: | ---: | ---: |
| `constraints-and-schemas.json` | 68 | 0 | 0 | 68 |
| `ledger-scripts-and-opreturn.json` | 100 | 0 | 0 | 100 |
| `refusal-coverage-matrix.json` | 90 | 0 | 0 | 90 |
| `security-conformance.json` | 2,711 | 4 | 0 | 2,715 |
| `trace-01-mail-offline-revoke.json` | 4 | 0 | 0 | 4 |
| `trace-02-guardian-succession-assent.json` | 8 | 0 | 0 | 8 |
| `trace-03-delegation-pool-single-use.json` | 9 | 0 | 0 | 9 |
| `trace-04-agent-guardian-intake.json` | 4 | 0 | 0 | 4 |
| `wire-jcs-and-hashes.json` | 150 | 0 | 0 | 150 |
| **Total** | **3,144** | **4** | **0** | **3,148** |

The locked release build passed **63 Rust tests**. Independent Draft 2020-12 checks accepted all **90/90** refusal-matrix and **2,715/2,715** security cases at their published runner schema boundaries. The emitted file was checked for LF termination, compact sorted-key JSON, unique (suite, ID) pairs, the closed verdict enum and registered refusal codes exactly when the verdict is REFUSE.

| Security-suite module tag | Passed / total |
| --- | ---: |
| `artifact-notarization` | 237 / 237 |
| `bearer-sessions` | 105 / 106 |
| `core` | 2,078 / 2,081 |
| `federated-screening` | 96 / 96 |
| `service-migration` | 104 / 104 |
| `webauthn-fido2` | 91 / 91 |

## The four unmatched rows

All four are in `vectors/security-conformance.json`. The suite-level verdict for a successful multi-step case is ADMIT. The runner records the observed step verdict if a step comparison fails.

| Source line and ID | Expected | Rust | Diagnosis and smallest clarifying change |
| --- | --- | --- | --- |
| 631 · `d10-b2-bearer-depth2-stop-coin-spent-refuse` | ADMIT | REFUSE / SEAL_UNAVAILABLE | The opening step cannot establish notary control of the designated unspent output. Define the key binding and supply the corresponding proof. |
| 1592 · `d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse` | REFUSE / ORIGIN_STATUS_INCOMPLETE | REFUSE / CHAIN_TIP_STALE | `now=2000000200`, `tip_first_sight=1795220005`. The resulting 204,780,195-second age fails the earlier freshness check in `spec/SPEC-02-ledger-and-names.md:183–188`. Setting only the fixture's first sight to its decision time produces the intended refusal. |
| 2050 · `d19-mc3-cand-fin-bad-owner-policy-refuse` | REFUSE / ORIGIN_BINDING_INVALID | ADMIT_AUTONOMOUS | Under `spec/SPEC-04-origin-and-guardianship.md:244` the offer lacks qualifying consent. B1 stays active, so the candidate owner-policy check is unreachable. The Rust admission is for B1. Repair the funding prevout to exercise the intended candidate. |
| 2051 · `d19-mc3-awaiting-activation-unresolved-in-automaton-refuse` | REFUSE / ORIGIN_BINDING_INVALID | REFUSE / ORIGIN_UNVERIFIED | A qualifying write at 749645 clears the activation flag. The later non-ALL update is inert. An authored empty object at 749650 removes the required origin field. Rust preserves the existing origin binding and refuses that post-activation violation. `spec/SPEC-04-origin-and-guardianship.md:251,256,260` specifies the activation and consistency checks but gives a code explicitly for an alien origin. Remove the qualifying write in the still-awaiting test and give signed erasure its own refusal fixture. |

## What determines the freeze decision

1. **The checkpoint consistency-proof text gives the wrong initialization for a power-of-two prefix.** `spec/SPEC-05-contracts-and-credentials.md:195` and the two positive cases `pow2-2-in-5-pass` and `non-pow2-3-in-5-pass` in `vectors/wire-jcs-and-hashes.json:1758` and `:1772` prescribe incompatible seed choices. For strictly growing nonempty trees, initialize both accumulators from the old root when the prefix length is a power of two. Otherwise consume the first proof node. Rust uses the rule that verifies both published roots. A separate Rust test generates 210 tree-prefix pairs, checks their proofs and rejects an extra trailing node for each. Swap the two alternatives in the prose. This finding matters even on runs with a matching wire-suite hash.
2. **Several supplied snapshots violate the corpus's physical-coherence contract.** `vectors/RUNNERS.md:122` specifies that unmarked negative, positive and uncertain fixtures obey the global invariants. The accompanying scan checked 2,527 stored full-snapshot occurrences, with ten case-level exemptions. It found 109 concrete contradictions, including 76 self-funding declarations contradicted by the complete set of materialized funding scripts, 25 named spenders whose listed inputs do not spend the indicated outpoint, and two contract-seal MTP/assent ordering violations. These are observations, so reuse of a snapshot can cause the same underlying defect to appear more than once. The scan also lists 22 incomplete reverse links separately. An omitted input list in sparse evidence does not establish a contradictory spend. Examples and repairs follow.
   - `vectors/security-conformance.json:2050`, `d19-mc3-cand-fin-bad-owner-policy-refuse`. The purported self-funded registration spends an ordinary witness output. Supply a qualifying `NAME_NEW` with the registration's trailing script and coherent funding witness if the case intends to reach the candidate owner-policy test.
   - `vectors/security-conformance.json:2274`, `d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse`. The child confirms at 749000, its funding transaction at 749400. Move the funding transaction to the active block at 748990 and preserve the witness fault.
   - `vectors/security-conformance.json:606`, `d9-m3-single-use-self-contained-restart-commit-admit`. An output's recorded spender has a materialized input list that does not consume it. Correct the bidirectional linkage while preserving the intended replay scenario.
   - `vectors/security-conformance.json:1721`, `d18-dec7b-historical-assent-within-block-time-slack-admit`. The contract seal has MTP 1795218989, after its assent's `issued_at` of 1795217200. Move seal creation earlier while preserving the intended boundary at the contract anchor. `vectors/security-conformance.json:263` instead tests a deliberately broken observation bracket. Mark that negative case exempt. At `:2022` a case expecting `ADMIT_AUTONOMOUS` already carries the exception, despite the restriction to negative cases. Repair the irrelevant fixture inconsistency or explicitly document a supported test for inert malformed input.
3. **An unspent stop coin lacks a verifiable binding to the named notary.** `spec/SPEC-06-grants-and-delegation.md:120` requires notary control. The admission procedure at `:158` requires a live stop coin but gives no algorithm for establishing control of a separately nominated key. In `vectors/security-conformance.json:631`, `d10-b2-bearer-depth2-stop-coin-spent-refuse`, the coin matches the issuer-signed range's key (`0385f36f…c82b3b`). The resolved notary owner key is `02455b61…39af5`, its `link.notary` differs from the role commitment for the nominated key, and the bundle contains no notary authorization of that key. The Rust implementation treats the live proof as insufficient and returns `SEAL_UNAVAILABLE` at `open-d2`. That refusal is an explicitly chosen fail-closed interpretation. Specify what authenticates the stop key and provide it in the fixture, or explicitly specify the trust placed in the issuer's designation. The named coin's observed spend already suffices for this runner to stop the row.
4. **Two authorities give different statement refusal order and pin-mismatch errors.** `spec/SPEC-03-identity-and-custody.md:102` places network, observation, journal and time before foreign-host rejection and assigns `NAME_OWNER_MISMATCH` to a supplied mismatched trust-root pin. `vectors/RUNNERS.md:166` puts foreign-host rejection first and uses `DEVICE_UNAUTHORIZED` for the mismatched pin. Rust follows SPEC-03. Align the table and add a case exercising both faults together. The isolated existing cases do not settle their relative order.

## Additional contract and documentation findings

- **Attestation digests cannot be reconstructed unambiguously from the signing contract.** `CONFORMANCE.md:66` identifies the input set and fields subject to release-label normalization. Section 4.1 at `CONFORMANCE.md:72–77` defines the signed JSON bytes but omits the exact byte framing for `normative_tree_sha256`, `normative_content_sha256` and `vectors_tree_sha256`. Publish path ordering, path encoding, separators or length prefixes, hash/byte representation, normalization replacement and a small worked golden. `conformance/traces-regtest/SHA256SUMS` was outside the authorized reader list. The four release digests in the metadata are the values supplied by the release owner for the pinned commit. No live trace file or release tool was used to validate them.
- **The same RFC 9162 primitive section appears in two locations in the manifest prose.** `vectors/RUNNERS.md:269` gives the actual top-level path and `:287` lists it again under `artifact_and_log_primitives`. Delete the nested bullet. Treating that bullet as an extra section gives the wrong row inventory.
- **The explicit ancestor list is variable-size.** `spec/SPEC-05-contracts-and-credentials.md:155` describes explicit ancestor enumeration as constant wire space. Describe the list as linear in the number of retained IDs, subject to the specified bound. Distinguish this cost from avoiding chain lookups.
- **Timing of the commit-edge assertion matters.** In `vectors/security-conformance.json:596`, `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile`, `expect_total_entries=2` describes the state after the main commit. A later reconciliation in `extra_commits` advances it. Specify the checkpoint in `vectors/RUNNERS.md:244`. Rust checks the requested state before executing the additional commits.
- **The federation fixture checks a second source of disclosure fields.** `spec/SPEC-07-services-and-portability.md:56` and `:69` require locally bound fields and permit a peer digest. The case at `vectors/security-conformance.json:1770` also expects rejection of an inconsistent supplied peer field map. Rust authenticates the local digest and checks equality when a peer map is supplied. State that comparison explicitly or exercise the mismatch using the local fields.
- **Quota selection for overlapping capabilities has no deterministic tie rule.** `schemas/grant.schema.json:146` permits distinct capabilities with the same action and target. `spec/SPEC-06-grants-and-delegation.md:69` describes debiting the matched capability. Two satisfied predicates with different quota debits require a selection rule, a uniqueness constraint, or an explicit ambiguity refusal. No published vector settles this combination. Rust evaluates disjoint alternatives and reports an ambiguity if two matching alternatives prescribe different debits.

## Scope and reproducibility

The checkout pinned the annotated tag object `ff9ed4b92d6afa929c0629064a3082c93f57ca84`, commit `20750efe02d677e7ec7922bb781577bebe9f4c81` and tree `8beb5f0692f5962cecd31346692140f923200ea3`. The starting implementation was the permitted Rust crate from `37eddc0697ee1639a2f7514229f8028da9ec3624`. Its embedded contract copies match the allowed draft.22 inputs. The sparse reader checkout excluded reference implementation files and independent Go work. Verification used Rust 1.91.0 and Cargo 1.91.0 on `aarch64-apple-darwin`, with locked Rust cryptographic, JSON, and schema implementations.

From `rust-runner/`:

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson --details /tmp/seallink-d22-observed.jsonl
cargo run --release --locked --example audit_abi -- ../../../vectors
```

The middle command returns 1 on the qualifying gate mismatch and still writes every measured row. From the report directory, reproduce the file checks and the two independent corpus checks:

```sh
shasum -a 256 -c out.ndjson.sha256
wc -l out.ndjson
python3 evidence/check_fixture_digest.py
python3 evidence/check_chainviews.py | cmp - evidence/chainview-observations.json
```

The expected-digest script hashes only the fixture declarations to check the published target. It cannot qualify an implementation. The ChainView inventory records the case ID, source line, snapshot path and compared values. Its scope is restricted to stored full snapshots and the checks described in the inventory. Wire schema compliance and physical consistency are separate measurements.

## Upgrade evidence and release boundary

| Draft.22 surface | Evidence and limits |
| --- | --- |
| D22-FIX-01–04, 06–09 and 19 | Positive and negative execution covered all five consistency-proof propagation sites, compact and full six-epoch prefixes, ancestor freezes, candidate-height fraud checks, Mode 4 handover and end-of-log outputs, predecessor binding and the reorg walk stop, Tier-2 empty-tail rejection, name push parsing, registrar-funded inert reads and fee-UTXO filtering. The named D22 cases pass. The older stop and origin disagreements still count. |
| D22-FIX-05, 08 and 11 | Instrumented tests observe committed journal appends and witness advances, including writes in local journal clones. They exercise set entry, auth challenge, assent, termination, invocation and session opening as well as federation and checkpoint paths. A positive authenticated set-entry control commits a manifest head. Published cases cover root-cancel host binding and policy-apply issuer, host and digest; expired sessions, superseded tokens and opener-seal closure are exercised. |
| D22-FIX-10, 17–19 | Closed JournalSeed entry bodies and full entry pos ≥ 1 have passing boundary controls. The executor-local epoch anchor, closed LogCtx, nested null removal in trace merge patches and A→B→A ACTIVATE are exercised. The migration cases preserve per-source and per-label high-water checks. The physical-coherence scan found the residual corpus defects above. |
| D22-FIX-12–16, 20–22 | Schema and document parity, fixture counts and the 41-file release-digest contract were reviewed within the reader boundary. The four release digests were supplied by the owner. Release-promotion workflow enforcement, mutation statistics and the archived live two-node execution were not rerun in this independent Rust qualification. The allowed materials do not give separate executable Rust case mappings for every editorial, release or CI fix number. No independent pass is claimed for those operations. |

Two further unspecified edge cases remain outside the row calculation. `spec/SPEC-03-identity-and-custody.md:192` requires a durable session close. The successful case `d20-fix22-own-host-session-terminate-admit` at security-suite line 2424 seeds the session. No prescribed refusal is given for a previously unseen session ID, for which the verifier lacks the authenticated grant and slot. The runner reports an unavailable operation without inventing durable metadata. Also, at security-suite line 1660, `d17-mut-session-extend-exp-minus1-admit` presents the current token on extension. Clarify in `spec/SPEC-06-grants-and-delegation.md:188` that permanent retirement applies to replacement by a different token. Rust retains the active token for that idempotent case and rejects reuse of a superseded token.

## Attestation disposition

`attestation-metadata.json` contains the eleven fields and sorted compact LF-terminated encoding of §4.1. Its `repo_commit` identifies the independently buildable Rust implementation commit. The observed result requires `status="fail"`. `conformance/schemas/independent-verification.schema.json:88–90` permits only `"pass"` for release attestation. This file records the failed qualification and is ineligible for release signing. A conforming pass payload and detached implementer signature require a successful run. The branch makes no independent Go qualification or production Tier 1 operational claim.
