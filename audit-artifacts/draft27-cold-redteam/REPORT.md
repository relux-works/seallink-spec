# SealLink draft 27 — core closure evidence

**HOLD on declaring Unit 1 Core CLOSED and opening Unit 2 `sl-pqc` on that basis.** The Python reference matched the published conformance vectors. That answers a useful question about this commit, but it does not establish zero BLOCKER, CRITICAL or HIGH findings across the requested review. No such finding is asserted here. This HOLD is for insufficient assurance, not a confirmed protocol defect. An RC qualification is a separate decision.

| Target | Git object |
|---|---|
| Annotated tag `v1.0.0-draft.27` | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` |
| Commit | `bff37882bcfdc0c13a3f72920d9c4699480a575b` |
| Tree | `d42d7b36c3cc271510377954d7864dadacdca163` |
| Signed expectations checkpoint | `22ab5f9e953ab36c0a5b095b66255ee06184bed1` — only [HYPOTHESES.md](HYPOTHESES.md) |

## What was measured

The expectations checkpoint preceded the first read of `tools/`. Selection used normative text and schemas; no historical patch, pre-existing audit report, or verifier source was read to select the rows. One procedural qualification: the first commit's staged **filename** was checked with `git diff --cached --name-only`. No patch content was displayed, but this was an invocation of `git diff` and does not meet a literal ban on the command.

[run_all.sh](run_all.sh) verifies the three target object IDs and exports the target commit, so the suite never runs against modified protocol code. It creates a fresh virtual environment, installs the wheel dependencies with `--require-hashes`, and runs the published suite with `--strict --require-jsonschema --vectors-only`. From this directory use:

```sh
PYTHON_BIN=python3.12 ./run_all.sh
```

[repro.log](repro.log) records the run. [results.ndjson](results.ndjson) contains the observed outcome of **every published vector row**, including expected refusals. [checked-examples.tsv](checked-examples.tsv) connects 49 specific rows to the expectations frozen in round one, giving the suite, case ID, decision and refusal code. An `ok: true` means the fixture received its expected outcome; it does not mean the underlying operation was admitted. A multi-step fixture can report ADMIT when all its internal checks, including expected refusals, pass.

The final Python 3.12.16 run exited 0: **4,584/4,584 matching rows in 11 suites**, 90/90 registered refusal codes exercised, and 25,737 Draft 2020-12 schema checks. The canonical NDJSON SHA-256 is `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194`. The Python 3.11.18 verifier produced byte-identical rows; its preliminary wrapper exited 2 *after* verification because the wrapper was edited while running. Only the final driver run is reported as an end-to-end pass.

## Findings and coverage

**Badge I — no confirmed finding reported. Badge II — no confirmed finding reported.** There is no ranked defect or associated PoC. No new bypass reproductions were developed, and no independent clean-room reading was adjudicated. These statements do not assign a zero severity count to the unexamined space.

**Badge III — VERIFIED — NO GAP FOUND, limited to the following four checks.** Each has a normative requirement, a corresponding implementation decision, and observations on both sides of that decision.

| ID | Verified decision | Implementation and observed controls |
|---|---|---|
| W1 | SPEC-05 §2.1 sets an inclusive 65,536-byte canonical limit for a disclosed clause. | The untyped clause branch in `tools/seallink_verifier.py` tests `len(raw) > 65536`. The two published boundary cases admitted 65,536 and refused 65,537 with `WIRE_SIZE`. |
| W2 | SPEC-01 §6.2 permits narrowing a string prefix with a matching `eq`, while the same narrowing is forbidden for a `uint53` argument. | `narrows_predicate` in `tools/seallink_ref.py` checks the argument type. The string and uint53 invocation cases respectively returned ADMIT and `GRANT_CHILD_WIDER`. This does not certify every path that supplies the type. |
| O1 | SPEC-04 §3.3 scopes a durable slot closure to the historical cutoff. A later closure does not invalidate already anchored assent. | The historical slot lookup compares the recorded height with `limit_h`. The published cases on either side of the anchor returned `GUARDIAN_INACTIVE` and ADMIT respectively. This is a historical lookup result, not a conclusion about every roster transition. |
| R1 | CONFORMANCE §4 requires all eleven maturity declarations at the RC gate; a draft is allowed to skip that gate. | The unmodified `_verify_maturity_headers` accepted an isolated 11/11 metadata fixture. Changing one declaration to `vectors` gave the expected 10/11 refusal naming that document. The actual draft CLI explicitly reported a skip. The fixture did not qualify an RC. |

**Other sampled cross-checks.** These rows identify what the passing suite exercised without assigning a sector-wide Badge III. All 15 frozen IDs appear here or in the table above.

| Frozen IDs | Evidence from the tag's published examples |
|---|---|
| W3, W4 | Attached hardware-auth cases exercise required user verification and the expected relying party. Statement cases preserve a device watermark across changes of signer class; the Nostr role-key case checks a separate disjointness rule. |
| L1, L2 | Name script fixtures parse NEW, FIRSTUPDATE and UPDATE. Other fixtures exercise custody signatures, historical segment stopping, a cursor's block hash and the median-time check. These use supplied histories and headers. |
| O2 | Trace 02 checks which binding can be asserted after cancellation and after recovery matures. A separate bounded-rebind example returns the autonomous state for its supplied history. |
| C1, C2 | Formation cases distinguish the two authority histories. Revocable-notary cases separate a live act from a spent seal. The log fixtures exercise an exact epoch anchor, a mismatched anchor, re-anchoring and handover. |
| G1, G2 | The examples cover a pool permutation and quota rollback, a halt lifecycle, and refusals for absent or empty bearer proof paths. No complexity or worst-case resource bound was measured. |
| G3, G4 | The examples cover restart with a cached receipt, journal replay, provider-side mail execution, federation admission and a migration watermark refusal. No production storage crash, live federation, or host migration was performed. |

## Release evidence still needed

For the requested **Unit 1** decision, the missing evidence is an assessment of the remaining cross-actor paths and independent readings sufficient to classify the remaining risks. Python agreeing with expected values written for Python conformance cannot settle a spec-only divergence. The 49 indexed examples can serve as follow-up checkpoints; they are not 49 independent reviews.

For a **future RC/final**, the tag has ten `vectors` maturity declarations and one `prose` declaration. It has no `conformance/independent-verification.json`. CONFORMANCE §4 requires independent Go and Rust evidence and the non-draft gate; neither was executed here. The whole-tree promotion check requires a real RC/final pair. Skipping those checks on a draft is expected and is not a Badge I or II finding.

The archived trace and P2A checksum manifests were checked. No new live Namecoin regtest was run; archive integrity and Python execution against fixtures do not establish current two-node behavior, production relay, durable storage behavior or operational Tier 1 conformance.
