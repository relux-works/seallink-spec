# SealLink draft.22 independent Go qualification

**NO-GO for freezing v1.0.0-rc1.** Go executed 3,148 cases and trace steps, matched 3,143 (99.84%), disagreed on five and skipped zero. The five disagreements are reproducible fixture defects. A separate physical-coherence audit also found impossible ledger observations in fixtures, including cases with passing operational verdicts. The release needs a corrected corpus and a fresh qualification run.

| Measurement | Result |
|---|---|
| Specification | `v1.0.0-draft.22` at `20750efe02d677e7ec7922bb781577bebe9f4c81` |
| Tree / annotated tag object | `8beb5f0692f5962cecd31346692140f923200ea3` / `ff9ed4b92d6afa929c0629064a3082c93f57ca84` |
| Implementer commit | `fbd517306663d0a9139da0449927c02003335a5f` on `audit/draft22-cleanroom-go` |
| Observed NDJSON SHA-256 | `979809292c8e626b2bb659c23ddf10b29566313e4a98f7b6e6b8b61aec24d423` |
| Required NDJSON SHA-256 | `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc` |
| Repeatability | Two independent process runs produced the same 468,947 bytes. All rows use compact canonical JSON with a final LF. |
| Toolchain | Go 1.25.14, darwin/arm64, `CGO_ENABLED=0`. Go tests, dependency verification and `go vet` passed. |

## Nine-suite qualification

| Suite | Matched | Failed | Skipped |
|---|---:|---:|---:|
| constraints-and-schemas.json | 68 / 68 | 0 | 0 |
| ledger-scripts-and-opreturn.json | 100 / 100 | 0 | 0 |
| refusal-coverage-matrix.json | 90 / 90 | 0 | 0 |
| security-conformance.json | 2,710 / 2,715 | 5 | 0 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 | 0 |
| trace-02-guardian-succession-assent.json | 8 / 8 | 0 | 0 |
| trace-03-delegation-pool-single-use.json | 9 / 9 | 0 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 | 0 |
| wire-jcs-and-hashes.json | 150 / 150 | 0 | 0 |
| **Total** | **3,143 / 3,148** | **5** | **0** |

The runner uses Core and the five optional modules under the selection rules for each case. The floor sets suite membership. Each release row is validated against `CanonicalNdjsonRow` and the refusal registry. A separate read-back verified the canonical serialization and final line endings. As a downstream diagnostic, replacing only the five disagreeing outcomes and their `ok` flags with the published expectations **in memory** reproduced the required SHA-256. This isolates the entire byte mismatch to those five rows. The committed transcript contains the actual Go observations.

## Ranked findings

### 1. Five vector expectations or inputs block the byte-parity gate

All five are class **B**. Each line reference below is in `vectors/security-conformance.json` at the pinned release. The Go tests reproduce the published input, then change the identified premise in memory and check the intended verdict through a verifier entry point.

| Vector and line | Published expectation | Go result | Normative reason and minimal repair |
|---|---|---|---|
| `d19-mc3-cand-fin-bad-owner-policy-refuse`, line 2050 | `REFUSE ORIGIN_BINDING_INVALID` | `ADMIT_AUTONOMOUS` | The proposed second name’s FIRSTUPDATE spends ordinary P2WPKH output `5364939b…:0`. Its script ends in a different owner program from the reveal. The indexed inputs provide no self-funded NAME_NEW consent. The offer is inert and the original binding to `id/alice-v1` survives. Supply a NAME_NEW prevout committing the revealed salt and name, with the correct trailing owner program and corresponding funding witness. The same owner-policy check then refuses. See `SPEC-02:149` and `SPEC-04:238–244`. |
| `d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit`, line 999 | `ADMIT` | `REFUSE TICKET_PROOF_INVALID` | A transfer leaves the latest update non-owner-authored. The presented next cursor says `writer_verified=false` and `tip_value_validated=true`. Set `page.next_cursor.tip_value_validated=false` and the same proof admits with the new P2WSH owner. See `profiles/PROFILE-artifact-v1.md:68–71`. |
| `d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse`, line 1592 | `REFUSE ORIGIN_STATUS_INCOMPLETE` | `REFUSE CHAIN_TIP_STALE` | The clock is 2000000200 and first sight is 1795220005. Their difference of 204,780,195 seconds fails the chain observation prerequisite. Set `chain.tip_first_sight` to the fresh observation time and the intended truncated-history refusal follows. See `SPEC-02:183–188` and `vectors/RUNNERS.md:167`. |
| `d19-mc1-inv-unbound-journal-ew-wrong-net`, line 1863 | `REFUSE CHAIN_MISMATCH` | `REFUSE JOURNAL_LOST` | The fixture omits `journal.chain_scope`. Under the runner default the journal is bound to the verifier scope. Its foreign external-witness network fails continuity step 2. Add explicit `journal.chain_scope=null` to exercise the unbound-journal refusal in step 1. See `vectors/RUNNERS.md:91` and `SPEC-06:215`. |
| `d19-mc1-inv-unbound-journal-ew-wrong-gen`, line 1864 | `REFUSE CHAIN_MISMATCH` | `REFUSE JOURNAL_LOST` | Here the foreign field is the witness genesis. Both the omitted-scope default and the minimal repair are identical to line 1863. |

The counterfactual checks are in [ledger_draft22_test.go](go-runner/ledger_draft22_test.go) and [disputed_fixtures_test.go](go-runner/disputed_fixtures_test.go). The name-rebind test rebuilds the funding premise and reaches `ORIGIN_BINDING_INVALID`. The original observed admission concerns the already active identity.

### 2. The consistency-proof instructions select the wrong starting hash

`spec/SPEC-05-contracts-and-credentials.md:195` requires the RFC 9162 algorithm and also gives a reversed conditional in clause (v). It instructs the implementer to seed both accumulators from the first proof hash for a power-of-two first size. A tree of that size already has its complete prefix root. Seeding from the supplied first root leaves the first proof hash available for folding. For a non-power-of-two first size the algorithm instead consumes the first proof hash to initialize the accumulators. The four nontrivial positive vectors at `vectors/wire-jcs-and-hashes.json:1758,1772,1786,1800` distinguish these readings. The literal reversed instruction rejects valid proofs. Swap the two initializers in clause (v).

Go uses the named algorithm and all 15 standalone cases pass. The 13 stateful cases across five sites pass as well. This class B prose conflict can split independent implementations even after the five fixture repairs.

### 3. The published ChainView corpus still contains physically inconsistent observations

The independent fixture audit examined 2,534 snapshots, including nested operations and materialized trace patches. It honored nine explicitly exempt negative cases. It found **486 contradictions in 299 distinct cases**, including 15 cases with a non-refusal expected verdict. Another 25 observations across 21 cases lack sufficient spend corroboration. Some cases occur in both groups. Counts represent one recorded witness per check and snapshot. They are separate from canonical row failures. The contract and chain invariants are at `vectors/RUNNERS.md:117–122` and `spec/SPEC-02-ledger-and-names.md:68`.

| Contradiction | Recorded observations |
|---|---:|
| MTP decreases between active heights | 177 |
| Two MTP values for the same active height | 173 |
| Self-funded FIRSTUPDATE has no NAME_NEW among known funding inputs | 75 |
| MTP exceeds the tip median | 26 |
| Named spender’s indexed inputs conflict with the claimed spend | 25 |
| Confirmed record outside the active chain | 4 |
| Tip observation bracket mismatch | 3 |
| Funding parent confirmed after its spender | 1 |
| Name history and transaction disagree on height or block hash | 1 |
| Positive fixture sets the negative-only exemption | 1 |

For example, `security-conformance.json:152` gives height 749000 both MTP 1795218980 and 1795219995. At line 2274 an output funded at height 749400 is spent at 749000. Line 2022 uses `allow_malformed_chain=true` on a published `ADMIT_AUTONOMOUS` case. Rebuild affected snapshots from a consistent block/time and prevout map. Apply the malformed-chain exemption only to an intentional negative test whose malformed evidence is part of its stated premise. The machine-readable evidence records each vector, source line, fact, requirement and repair. [physical-findings.ndjson](physical-findings.ndjson)

### 4. Runner and attestation contract errata

| Source | Consequence and repair |
|---|---|
| `schemas/runner-contract.schema.json:1328–1707` and `vectors/RUNNERS.md:248,253` | The closed multi-step input permits `kind="bearer_session"` but omits the required caller `slot_binding`. A valid bearer use admits with the binding and refuses `SESSION_INVALID` with zero writes when it is absent. Add the typed member to the multi-step schema. The published multi-step cases have no bearer-use step. |
| `vectors/RUNNERS.md:79`, `schemas/runner-contract.schema.json:622–625` | Prose gives `executor_cfg.actions=null` the omitted-field default. The schema permits only an array when present. Specify omission alone or admit null in the runner input schema. |
| `vectors/RUNNERS.md:166`, `spec/SPEC-03-identity-and-custody.md:102` | The statement summary and owning specification disagree about refusal ordering and a present but mismatched device trust-root pin. Update the summary to put network/time first and use `NAME_OWNER_MISMATCH` for that pin error. The owning rule takes precedence under RUNNERS line 158. |
| `vectors/RUNNERS.md:269,287` | The proof family is listed both at top level and under `artifact_and_log_primitives`. Only the top-level array exists. Remove the nested listing. |
| `vectors/security-conformance.json:2673`, `SPEC-05:218` | The vector note refers to checkpoint height for an omitted proof. The rule uses the candidate introduction height. Fix the note. A separate Go test distinguishes the heights. |
| `CONFORMANCE.md:64–77` (§4 and §4.1) | The contract names the 41-file corpus, the normalization fields and the 11-field signing payload, but §4.1 omits the exact byte-framing algorithm for **all three tree hashes**. Publish the ordered path manifest, path and digest encoding, separators, normalization substitutions and a worked test vector. The payload framing itself is specified. |
| `conformance/traces-regtest/README.md` | The README refers to `conformance/traces-regtest/SHA256SUMS`, which was **outside the reader allowlist**. The four official digest values in the metadata were supplied by the release owner for the pinned commit. Independent clean-room derivation of these four values remains unverified. Publish the digest pins or an authorized, self-contained checksum manifest alongside the reader contract. |

## Go implementation evidence

The authorized starting point was the Go module at `2b5a5c0dc791a30af10af455f36e666978fd70cf`. A separate baseline run used that verifier unchanged on the draft.22 security suite, adapting only its input-version and suite-length guards. It disagreed on 44 of 2,715 security rows. Forty of those now agree after class A Go fixes. The other four and the newly exposed Tier-2 cursor defect are the five class B rows above. All 81 security cases explicitly labeled with draft.22 fixes agree. This establishes the current results without assuming that all 146 historical disagreements were resolved. [security-baseline-delta.tsv](security-baseline-delta.tsv) · [UPGRADE-COVERAGE.md](UPGRADE-COVERAGE.md)

The fixes include proof validation and reorg binding, full ancestor-prefix retention, pre-authentication journal checks, invocation and grant control flow, consensus name-script parsing and registrar handling, and journal scope and closure semantics. Trace 03 now applies the confirmation patch to station A alone. Station B’s independently observed closure matches its original snapshot. Supplemental Go tests cover the exact six-entrypoint no-mutation checks, nested RFC 7396 null handling, proof bounds, and the six-epoch prefix with an interior freeze. The coverage inventory identifies which numbered release changes are traceable in the permitted corpus. FIX-13, FIX-20, FIX-21 and FIX-22 have no identifiable requirements under those numbers there.

## Attestation and reproduction

`attestation-metadata.json` contains the 11 sorted §4.1 fields and a trailing LF. It records `status="fail"`, the implementation commit, the actual NDJSON hash, and the four owner-supplied digest pins. The closed aggregate schema at `conformance/schemas/independent-verification.schema.json:88–89` requires `status="pass"` for a signed implementation. This failed-run record is unsigned and ineligible for the RC gate. A passing payload and implementer signature require requalification. The Git commits are unsigned.

Isolation used a sparse checkout of the permitted reader corpus. Only prior Go module files were carried forward. The runner consumed the pinned schema, registry and vector data. No reference implementation, release-gate code, Rust implementation or live trace JSON was inspected or executed. These results cover the Go fixture runner. The Rust attestation and live-node qualification are separate release evidence.

From the delivery directory, reproduce the transcript and compare its bytes with the committed artifact. The executable returns 1 on the five reported differences. Build and schema errors are fatal.

```sh
cd go-runner
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -o /tmp/seallink-d22 ./cmd/seallink
/tmp/seallink-d22 --out /tmp/seallink-d22.ndjson
cmp /tmp/seallink-d22.ndjson ../out.ndjson
cd ..
shasum -a 256 -c out.ndjson.sha256
wc -l out.ndjson
```

To regenerate the physical evidence, run the tagged audit from `go-runner/`. It exits 1 when it records findings. To verify the exact individual input bytes, run the checksum command from the repository root.

```sh
SEALLINK_PHYSICAL_FINDINGS=/tmp/seallink-d22-physical.ndjson CGO_ENABLED=0 \
  go test -tags fixtureaudit -run '^TestPhysicalFixtures$' -count=1 -v
cmp /tmp/seallink-d22-physical.ndjson ../physical-findings.ndjson
```

```sh
shasum -a 256 -c audit-artifacts/draft22-cleanroom-go/input-checksums.sha256
```
