# SealLink draft.20 independent Go audit

**NO-GO for v1.0.0-rc1.** On the unmodified pinned vectors, Go matched **2,172 / 2,857 observations (76.02%)**. There were **685 failures, zero skipped**, and no unimplemented entry points encountered. All direct suites and all four sequential traces passed. The two dispatched suites account for every failure. Two failures have the right protocol verdict but the wrong asserted rebind outcome; their canonical rows correctly have `ok:false`.

| Suite | Passed / executed | Failed |
|---|---:|---:|
| constraints-and-schemas.json | 68 / 68 | 0 |
| ledger-scripts-and-opreturn.json | 76 / 76 | 0 |
| refusal-coverage-matrix.json | 85 / 90 | 5 |
| security-conformance.json | 1,783 / 2,463 | 680 |
| trace-01-mail-offline-revoke.json | 4 / 4 | 0 |
| trace-02-guardian-succession-assent.json | 10 / 10 | 0 |
| trace-03-delegation-pool-single-use.json | 12 / 12 | 0 |
| trace-04-agent-guardian-intake.json | 4 / 4 | 0 |
| wire-jcs-and-hashes.json | 130 / 130 | 0 |
| **Total** | **2,172 / 2,857** | **685** |

| Qualification evidence | Value |
|---|---|
| Specification tag | `v1.0.0-draft.20` |
| Specification commit | `e28f381ac290cb6ac3a0d2368449585fa0393f85` |
| Specification Git tree | `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64` |
| Signed Go implementation commit | `2f980a8edf34bf571ebc04a207b62cb00eb660eb` |
| Git tree of go-runner/ | `c3c732921dfb71f666a2cc512b44772425ef2d6d` |
| Toolchain | `go1.26.8 linux/amd64` |
| Observed canonical_ndjson_sha256 | `a42b3cef47c66db461354f373e4812145427567b8688af56f1f06b67d4169739` |
| Required canonical_ndjson_sha256 | `82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87` |
| Byte parity | **No match** |
| Verification scope | Go, Core + artifact-notarization, bearer-sessions, webauthn-fido2, federated-screening, service-migration; nine vector suites |

This is a failed qualification result, not a passing entry for the independent-verification registry. It does not attest Rust parity, live-chain operation or a release. [out.ndjson](out.ndjson) is the observed output; [out.ndjson.sha256](out.ndjson.sha256) records its digest and row count.

## Ranked release blockers (B)

[discrepancies.jsonl](discrepancies.jsonl) is the register of **every failed row**, in suite order. Each record identifies its vector by ID and pinned file:line, the expected and actual decisions, the governing rule, the evidence and the proposed repair. **B** means the unmodified fixture, schema or contract prevents or underdetermines the expected result under the cited reading. Classifying the *first* such discrepancy does not imply fixing it will make every later assertion pass. For input-only repairs that were actually rerun, see the [checkpoint and artifact evidence](log-evidence.md).

1. **Missing monetary evidence for valid anchors.** 535 failed rows have an indexed-frame or bare-frame finding. A script in `opreturn_hex` does not establish a unique zero-valued output. The schema reserves that shortcut for malformed-frame tests; SPEC-02 requires a unique zero-valued output ([schema](../../conformance/schemas/chainview.schema.json), lines 220, 227; [SPEC-02](../../spec/SPEC-02-ledger-and-names.md), lines 206, 259). For example, `d20-fix16-notary-0x05-withdrawal-doc-valid-revoked-for-cause` (security:1854792) expects the withdrawal refusal, but verification fails earlier with `CHAIN_FRAME_INVALID`. Materializing the two actual outputs in a disposable copy reaches the expected result. The repair belongs in the fixture; assigning zero to an unknown amount in the verifier would accept insufficient evidence.
2. **Contradictory or missing chain, assent and journal prerequisites.** The register names the conflicting spenders, outpoints, times, head fields or missing authority. For example, `branch-inv-contract-seal-spent` (security:132429) expects `SEAL_SPENT`, but the supplied parent and child disagree about the spender: `CHAIN_OBSERVATION_VOID`. In `rc-contract-config-mismatch` (matrix:10036) the earlier seal-time condition prevents the intended configuration check. The single-use lifecycle fixture `d10-l11-single-use-uncertain-then-executed-single-closure` (security:596764) omits its transport `use_txid`; adding that field alone reaches the expected admission and one closure. Fix the earliest missing prerequisite, then re-run the original intended check.
3. **Rule, schema and expected-refusal disagreements.** Examples include the set-specific head mismatch codes in SPEC-03:87 versus generic `MANIFEST_MISMATCH`; the location of `body_sha256` for policy-apply in SPEC-03:193 versus the closed statement schema; and stale `rejected` rebind postconditions where SPEC-04:247–248 specifies `aborted_b2_invalid`. For Mode 3, `d14-b13-fraud-cross-handover-illegal-reversion-seq2-admit` (security:999280) expects fraud, although the signed sequence is within the allowed transition bound and the historical signature verifies. The [case analysis](log-evidence.md) distinguishes deficient anchor evidence from the separate lack of fraud **after** those anchors are repaired. Resolve the specific rule/fixture conflict, then regenerate any affected signatures, chain anchors and commitments.
4. **The canonical byte contract is underspecified independently of the verdict failures.** [RUNNERS §7.2](../../vectors/RUNNERS.md), line 291, mandates `id=case["id"]` for both dispatched suites. The 90 matrix cases have `code` and no `id`; the [closed MatrixCase schema](../../schemas/runner-contract.schema.json), lines 1711–1723, prohibits adding one. Example: matrix:58080 has code `WIRE_MEMBER`; RUNNERS:297 shows `rc-wire-member`. Minimal fix: specify `"rc-" + lower(code).replace("_", "-")` for the matrix, or publish an explicit required ID and update its schema and fixtures together.
5. **Direct group and trace step identities are not fully enumerable from §7.2.** RUNNERS:290–292 defines array order but not the split/order of composite objects (e.g. wire:2,1675; ledger:302), the base for anonymous direct indexes, or the step map for traces 02/03 (no `steps[]` or `trace_id`; e.g. trace-03:232). §5 also omits direct sections including constraints:3, ledger:123 and wire:915,1184,1426. A target hash can reject an encoding but does not disambiguate these cases. Publish an ordered mapping of source pointers, IDs, operation and verdict/refusal semantics per composite section and trace. Add the missing sections to §5. This would let implementers distinguish an output-format defect from a protocol disagreement without reading another implementation.

For this run, direct groups are visited by sorted member name, array vectors preserve fixture order, and anonymous checks use their zero-based index within the section. A predicate returning an expected `false` is a successfully computed predicate; an independently rejected wire object emits `REFUSE` and its actual code. Matrix IDs follow the published example. Trace 02 emits the initial origin/binding, guardian transitions, three assents, co-tenant coverage, and the active/obsolete decisions for both recovery branches. Trace 03 emits the three budget decisions, child A–F, atomic rollback, and both revocation decisions. The companion assertions are checked, not counted as independent successes.

## Go defects corrected during the audit (A)

Implementation failures were fixed in Go rather than relabelled as fixture problems. Examples:

- Replaced draft.19 binding-frame layout with the 78-byte `0x0c` frame, including uint32 registration vout. The recovery walk handles `aborted_rec_invalid`, independently resolves the active binding, and accepts a valid later binding without demanding the original B1 JSON. SegWit conditionals use consensus `CastToBool` while the multisig dummy retains its own empty-item requirement.
- Separated general witness provenance from the stricter grant-funding height inequalities; applied name-history prefix limits at evaluation height, enforced writer checks in both tiers and verified witnessless legacy first-update proofs. Integrated zero-authority tenure and immutable guardian closure subjects.
- Closed the trusted-epoch policy interface and checked its sequence, terminal and handover fields. Implemented the #4096 terminal rule, unchanged denial states, raw malformed continuation attribution and predecessor/ticket catch-up. Verified issuer registration pins, withdrawal documents and log-seal closures.
- Corrected scope and signer-class journal keys, per-label migration watermarks, pending single-use replay and phase-two settlement. The runner checks wire size limits from the pinned registry, verifies primitive signatures and hashes independently, and separately compares postconditions. A failing postcondition cannot turn an observation into a fabricated protocol refusal.

## Reproduction and isolation

From this directory, in a checkout of the delivery branch:

```sh
(cd go-runner && go test ./...)
(cd go-runner && ./run.sh --out ../out.ndjson)  # expected exit 1: nonconforming observations
sha256sum --check out.ndjson.sha256
wc -l out.ndjson
```

The implementation starts from the permitted draft.19 Go sources at `d219b555a47cf21409fae096068132c18b7c9586`. The target worktree was sparse: only the allowlisted materials and new artifacts were present. No file in the repository's `tools/` directory, other reference implementation or prior audit report was consulted; no reference runner was executed. Go dependencies are pinned by the module. All builds/tests used an absolute task-owned cwd and isolated home, caches and temporary directories.

Go tests pass. Mutation controls included a wrong digest and script, a changed expected verdict, corrupted trace bytes and a changed journal commitment. A separate parser validated every emitted row against `CanonicalNdjsonRow`, re-encoded it, checked the LF, suite order, unique IDs and trace indices, and compared its verdict/refusal/status with a separate diagnostic run. A second full canonical run produced identical bytes. The target digest is compared only after serialization. Scratch fixtures with repaired evidence were never used to generate the published transcript.
