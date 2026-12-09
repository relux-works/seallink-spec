# SealLink draft.25: cold-start Unit 1 audit

**HOLD — do not clear Unit 1 Core for Unit 2 on this checkpoint.** Two independently maintained implementations executed every published row, in the specified order. Go matched **3,842/3,845** and Rust **3,836/3,845**. Two positive fixtures failed in *both* implementations for reasons supported by the normative text. The Python reference passed all rows. Its reproducibility is established; cross-implementation agreement is not.

This verdict concerns the requested zero-blocker checkpoint before `sl-pqc` and `rolling_owner`. Draft.25 is not an RC. No real implementer attestation was issued and no release, deployment, or protocol change was made by this audit.

| Identity | Verified at review, 2026-12-09 UTC |
|---|---|
| Annotated [release](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.25) | `v1.0.0-draft.25`; tag object `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548` |
| [Commit](https://github.com/relux-works/seallink-spec/tree/93eb5971579f5acc0088fda1f06384f96fe53363) / tree | `93eb5971579f5acc0088fda1f06384f96fe53363` / `a974ab2ebef14acd141e7d84697e9a1edb97a81c` |
| Trust and isolation | Remote peeled tag and default-branch head matched the commit at intake. Tag signature verified against release signers; commit signature verified against host Git trust. Isolated worktree; no pre-existing local audit files were inputs. |

## Ranked findings

Severity reflects impact on this checkpoint. A discrepancy in one runner is evidence of an interoperability question; it is not by itself evidence that a deployed implementation is vulnerable.

| Rank | Finding | Evidence and correction |
|---|---|---|
| **BLOCKER B1** | An untyped clause is expected to pass a wire operation that requires a registered type. | Security shard 01:1235, `d25m-g-wire-untyped-clause-exact3-admit`: Python `ADMIT`; Go and Rust `WIRE_TYPE`. [RUNNERS:206](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/vectors/RUNNERS.md?plain=1#L206) calls for Steps 1–10; `allow_untyped` describes an LF exception, whereas [SPEC-01:213](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-01-wire-and-crypto.md?plain=1#L213) rejects a missing type. Even explicit dispatch to `ClauseObject` would reject the supplied `machine_terms: {}`: `capabilities` is required. [Independent schema control](evidence/adjudicate.json). Specify a separate lexical-only operation if intended, or correct the fixture and verdict to exercise the published pipeline. |
| **BLOCKER B2** | A ten-call delegation pool has no matching parent quota to fund it. | Security shard 03:79, `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit`: Python `ADMIT`; Go and Rust `GRANT_CHILD_WIDER`. Two rows of five calls fit the ten-call pool, but the matched parent capability carries no such quota and there is no bound contract. The R8.5 upper bound in [SPEC-06:105](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-06-grants-and-delegation.md?plain=1#L105) is the sum over parents carrying that quota: zero here. The ordinary attenuation rule permitting an extra, narrower child quota does not waive pool conservation. Fund the positive fixture and regenerate dependent bindings, or change its expectation. |
| **HIGH H1** | Two negative auth cases encode the request nonce in the scope position. | Shard 01:1212 and :1216. The published `JournalSeed.nonces` map is `scope → nonce`; both have a hex nonce as the key, a different value, no `auth` scope and an unused issuance record. Rust admits; Go/Python report `AUTH_CHALLENGE_INVALID`. Resolve the map semantics and encode a previously consumed `auth` nonce in the declared format. [RUNNERS:103](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/vectors/RUNNERS.md?plain=1#L103), [SPEC-03:183](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-03-identity-and-custody.md?plain=1#L183). |
| **HIGH H2** | Five Core-only cases seed journal records assigned to the optional bearer module. | Shard 01:1002 and shard 03:833–836 have `module=core`, no explicit module override, and `session-state` records. Rust reports `JOURNAL_LOST` on reconstruction in all five; Python/Go instead reach the later expected result. The module selection, Step 7b, and restart rules are [RUNNERS:94](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/vectors/RUNNERS.md?plain=1#L94), [SPEC-01:215](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-01-wire-and-crypto.md?plain=1#L215) and [SPEC-06:216](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-06-grants-and-delegation.md?plain=1#L216). Declare the bearer module where the later operation is being tested; keep a distinct Core-only control. |
| **HIGH H3** | A positive bearer lifecycle seeds a state an honest open could not have written. | Shard 03:883, `d25m-l-bearer-extra-count-other-max0-admit`. For `open`, `request_id` and `session_id` both derive from `object_id(open.payload)` but the fixture supplies different values. Go refuses `SESSION_INVALID`; Python/Rust admit. [SPEC-06:179–183](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/spec/SPEC-06-grants-and-delegation.md?plain=1#L179). Repair the seed so the quota scenario begins in a reachable state; specify any intended synthetic shortcut separately. |
| **MEDIUM M1** | All three promotion checks accept stale maturity headers. | Draft.25 adds an explicit `dual-impl` MUST for all 11 SPEC and decided PROFILE headers **before** the RC freeze. Strict lint, offline trace verification and signed promotion all passed with **0/11** headers set, as well as with **11/11** set. Identical RC/final normalized content proves preservation, not correctness at freeze. Check all 11 at the RC boundary, and keep the paired [maturity controls](evidence/maturity-evidence.json). |
| **LOW L1** | The unqualified physical-realizability claim is stronger than the fixture evidence. | There are 18 non-exempt refusal snapshots with impossible median-time plateaus; none changes a positive outcome. All pass the enumerated Tier 1 structural relationships tested below. Seventeen were already non-exempt in draft.24; the eighteenth previously carried an exemption. Repair their timestamps or narrow the release claim to the specific Tier 1 properties. |
| **LOW L2** | At least five current ADR Decision lines describe the wrong corpus, schema name or trust ref. | ADR-026:35 calls the proof `LogInclusionProof`; the schema defines `StateRecordInclusion`. ADR-034:30 names the removed monolith, ADR-037:30 and ADR-038:34 say nine suites, and ADR-038:35 still uses short `origin/main`. Update the Decision text or label the superseded wording explicitly. [38-section inventory](evidence/docs.json). |

The two shared failures are sufficient for HOLD. The remaining eight distinct discrepancies are all accounted for in H1–H3. The known draft.24 `+57` editorial nit was excluded. A [comparison of the full case objects](evidence/discrepancy-history.json) against the draft.24 monolith found eight new IDs, one changed case (B2), and one unchanged case (shard 01:1002). B2’s lack of a parent quota predates the changed inputs.

## What was independently executed

The blind reader used only the **41 normative files, 11 vector files, checksum manifest and floor**. It did not consult `tools/*.py` or other implementations. It recomputed three tree digests, reproduced both worked examples and implemented a bounded semantic checker that matched **213/213** executed rows across five suites. Separately, it projected all published expectations into 3,845 canonical rows. That projection checks the reporting contract; expected labels are not observed decisions and do not qualify for an attestation. [Digest and suite manifests](evidence/digests.json) · [semantic subset](evidence/partial-summary.json) · [projection](evidence/expected-summary.json).

For full execution I rebuilt the published [Go runner at `5693896`](https://github.com/relux-works/seallink-spec/tree/569389621d4316befe53bc5541793b8b43180cd6/audit-artifacts/draft25-cleanroom-go/go-runner) and [Rust runner at `96ee3dd`](https://github.com/relux-works/seallink-spec/tree/96ee3dde439fb315e7fd27949d8434614bae5f08/audit-artifacts/draft25-cleanroom-rust/rust-runner). These are independent existing implementations, not two new implementations written during this review. Their authors' build history is distinct from this audit's independent replay. Each executable ran a second time without network, Python reference, oracle output, repository history or prior audit files, with exactly the 54 tagged protocol input files mounted read-only. Rust's 27 embedded contract-input files matched the tag. Each language reproduced its own first transcript byte for byte. Go 1.26.8, `CGO_ENABLED=0`; Rust/Cargo 1.100.0, `--release --locked`; Linux x86-64.

| Observed stream | Rows | Matched | SHA-256 |
|---|---:|---:|---|
| Python, full and vectors-only | 3,845 | 3,845 | `03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9` |
| Go, exit 1 after complete stream | 3,845 | 3,842 | `f3386199a9590b1815c0e52efa647284684e964acddc31d87fa8cc61724d8539` |
| Rust, exit 1 after complete stream | 3,845 | 3,836 | `f3e261b6ea7d538a844211bef8c90c266b4f929b85687a39c8b84fb81f7b5ca0` |

Every row ID, suite and position agreed. The disagreements were confined to security shards 01 and 03. All four sequential trace suites matched in both languages. [All suite totals and the ten differing rows, including expected and observed refusals](evidence/implementations.json) · [Go log](evidence/go.log) · [Rust log](evidence/rust.log).

## Normative inputs and editorial checks

| Attestation field | Value | How obtained |
|---|---|---|
| `normative_tree_sha256` | `a7f6e3658912cc9986f8bac73fc3e75563cbc76b057d2e4eabf2908e0764c155` | 41 regular Git blobs; sorted `path:lowercase-digest` records with final LF |
| `normative_content_sha256` | `bad465b92752a7a39d982e747e56816a0d6061346f13be23869372456af23094` | Same framing after only the §4.1 metadata substitutions |
| `vectors_tree_sha256` | `9a24a29550f56699044978f04ca9876d7a09e71cee6e438f55f536d4e549965d` | Eleven raw files, in agreement with the floor and per-suite inventory |
| `live_traces_sha256` | `c02af398fbd201afb7ced3bf0fc88a754c3bcfe7f81169cb02d6c15cc56251f6` | Read from the allowed `SHA256SUMS` entry; independently rehashed from the observed JSON in the separate trace audit |

It is impossible to independently hash the fourth preimage *inside* the stated allowlist: `observed-traces.json` is not on it. [CONFORMANCE §4.1](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/CONFORMANCE.md?plain=1#L78) explicitly permits reading its checksum. That is sufficient to construct the field, but reading a checksum and verifying its preimage are different operations. We also built and ran the two language-specific digest programs inside the read-only, network-isolated 54-file environment; [Go and Rust each produced the four values above](evidence/implementation-digests.json).

- All 12 requested normative documents plus `vectors/RUNNERS.md` have `Status: decided`. OQ-006 is **open**, with **chain-tested** evidence. All 38 ADR Decision sections were inspected. [Documentation ledger](evidence/docs.json).
- Both GitHub's actual rendered GFM and the deployed conformance page preserved **10/10** double-backtick spans in the digest contract, including literal placeholders and intended LF escapes; no raw placeholder elements. Independently computed examples: `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` and `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`.
- All **75 tracked Markdown files** at the target, **697 local links/images**, **169 local fragments**: zero unresolved paths or fragments. [Link ledger](evidence/links.json). This count is for the target, before adding this report.
- All 17 schemas passed Draft 2020-12 metaschema checks and all 23 positive/negative data probes produced the intended result. Both contracts pin 11 suites. Checked the predecessor denials root on the actual closed proof type; `LogFraudProof`'s no-previous-checkpoint sequence-1 condition; `NameHistoryCursor.last_block_hash`; Tier 2 `at_height`, `expect_stopped_at_h_seg` (input) and `stopped_at_h_seg` (result); and `Seal.vout` at 4,294,967,294 and its forbidden successor. [Schema controls](evidence/schema-probe.json).

## Reference execution and mutation accounting

In a fresh CPython 3.12.16 environment, `pip install --require-hashes -r tools/requirements-ci.txt` installed the pinned dependencies (`jsonschema==4.23.0`). Each test ran in a task-owned checkout, HOME, cache and temp directory. The filenames below were private equivalents of the requested `/tmp` paths, where unrelated transcripts already existed.

```sh
PYTHONHASHSEED=1  python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson "$scratch/full.ndjson"
PYTHONHASHSEED=42 python3 -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$scratch/vo.ndjson"
cmp "$scratch/full.ndjson" "$scratch/vo.ndjson"
```

Both commands exited 0 with **zero errors**, 517 crypto/logic checks, 3,424 verifier checks and 21,764 Draft 2020-12 validations. Both produced exactly 654,135 bytes and 3,845 LF-terminated rows. Hash probes differed with environment isolation off. Independent checks of order, uniqueness, verdict and refusal against the published expectations found **zero contradictory `ok:true` labels**; a deliberately wrong verdict was detected. These checks do not establish that the published expectation is correct. [Full log](evidence/lint-full.log) · [vectors-only log](evidence/lint-vo.log) · [seed probes](evidence/seed-probes.jsonl) · [row checks](evidence/ndjson-evidence.json).

| Population | Semantic kills / sites | Exceptions / timeouts | Evidence |
|---|---:|---:|---|
| Full verifier / reference primitives / adapter | 4,197/4,197; 1,303/1,303; 180/180 | 0 / 0 | All 5,680 sites independently enumerated locally. Exact-commit CI **and** release jobs each reported 5,680/5,680. Adapter rerun locally, 180/180. |
| Portable verifier, split by operator | 3,542/4,197 = **84.39%** | 0 / 0 | Both hosted executions; floor 83.8%. Counts: 1,238/1,553 refusal-return, 877/991 wrong-code, 423/476 boundary, 1,004/1,177 logic. |
| Portable reference primitives, unified | 356/1,303 = **27.32%** | **38 / 0** | Both hosted executions; floor 26.9%. Exceptions were excluded from kills. The zero-exception claim for the **verifier** must not be extended to this population. |
| Portable verifier, touched lines | 258/307 = **84.04%** | See per-site ledger | Git diff from peeled draft.24 to draft.25 intersected with verified downloadable per-site artifacts; above the 80% target. The denominator is mutant **sites on changed lines**, not distinct lines. |
| Portable verifier, unified `--mode all` | 3,542/4,197 = **84.39%** | **0 / 0** | Fresh CPython 3.12.16 run, four workers, exit 0. All **4,197 site identities and dispositions** matched hosted split CI, with 655 survivors and zero differences. [Local log summary](evidence/unified.log) · [independent site comparison](evidence/unified-evidence.json). |

[Exact-head CI](https://github.com/relux-works/seallink-spec/actions/runs/48108029223) and [Release](https://github.com/relux-works/seallink-spec/actions/runs/48108040867) ran separately. Job URLs, exit summaries, artifact SHA-256s and touched-line counts are in [mutation evidence](evidence/mutation-evidence.json) and the [site ledger](evidence/touched-sites.tsv). Of 655 portable verifier survivors, 245 were executed but survived and 410 were uncovered; all remained in the denominator. The local unified command was `python3 -P -s tools/mutation_audit.py --target verifier --mode all --strict-semantic --vectors-only --workers 4 --json-out "$scratch/unified-portable.json"` (1,785.9 seconds reported for the mutation phase). The full verifier/reference populations above were verified from hosted job evidence; the adapter had an additional [local exhaustive run](evidence/local-adapter.log).

The valid floor passed in both CLIs. Rejected controls used duplicate top-level and nested keys, unknown top-level and nested keys, and a non-object `[]` in isolated copies. Duplicate detection used `object_pairs_hook`, before ordinary dict construction. The [per-CLI outcomes](evidence/floor-cases.json) record the named diagnostic; an additional [map-depth probe](evidence/floor-map-depths.json) exercised all ten maps in the genuine floor.

## Physical coherence and archived chain evidence

The independent [snapshot scanner](checks/physical.py) opened all 11 JSON suites, inventoried 17 deliberately schema-invalid ABI specimens separately, traversed nested step chains, and materialized the six trace patches using JSON Merge Patch. It examined **3,002 snapshots + 6 patched states**, 78,526 transaction observations. All **47** case-level opt-outs were negative (none positive or `UNCERTAIN`). The three shards are **36,179,778 / 39,930,038 / 33,482,613 bytes**, each below 47,185,920 (45 MiB).

No confirmed double spend, contradictory materialized spender backlink, future-funded spend, name/output collision, active-block or lineage confirmation conflict, self-funded name-script mismatch, bad tip bracket or contract/framework seal-after-assent was found under the tested Tier 1 relationships. The separate [Go physical audit](evidence/go-physical.log) also counted 3,008 observations, 47 exempt negative cases and zero findings under its structural rules. The independent scanner’s [instrument controls](evidence/physical-controls.json) accepted a consistent observation and separately detected duplicate active heights, a competing confirmed spend, and a mismatched bracket. Missing unrelated facts in negative fixtures were not treated as contradictions. For `log_root_height`, the scan reconciled 127 root groups with an independent height observation and compared 116 declaration-only groups. All 14 flagged disagreements occurred in refusal cases expecting `CHAIN_FRAME_INVALID`; none was an admitted or `UNCERTAIN` case. A height supported only by a declaration is not independently authenticated. [Results with denominators and case IDs](evidence/physical.json).

For the broader question of physical realizability, 18 non-exempt `REFUSE` snapshots fail a distinct consensus time constraint. Example: the `CHAIN_CLOCK_ERROR` matrix case assigns MTP **1795219966** to confirmed heights **749971 and 749981**. Each new header must exceed the preceding median; six newer timestamps form a majority of an eleven-header window. The median must therefore increase at least once over ten blocks. [Namecoin median](https://github.com/namecoin/namecoin-core/blob/nc28.0/src/chain.h#L284-L299) · [header rule](https://github.com/namecoin/namecoin-core/blob/nc28.0/src/validation.cpp#L4304-L4305). This refutes a blanket “physically possible” reading, not the narrower UTXO/script/ordering assertions or real regtest evidence. [RUNNERS §2.3](https://github.com/relux-works/seallink-spec/blob/93eb5971579f5acc0088fda1f06384f96fe53363/vectors/RUNNERS.md?plain=1#L138) expressly reserves full consensus block rules for Tier 2 and live testing.

`conformance/traces-regtest/run_traces_regtest.py --self-check` passed. A separate [independent decoder](checks/check_trace.py) verified both `SHA256SUMS` entries, both 21/21 artifact maps (raw and normalized), recomputed the non-witness txid and decoded the indexed zero-value SLNK output for each of the **19/19** non-reserved action bytes. The captured report counts **78** occurrences; it persists one provenance representative per action, so this is not a claim that 78 separately supplied raw transactions were all re-decoded. Trace 09's persisted `op_nop_raw_tx_hex` yielded txid `d02ce7f7aa155a4251ba0f29d06ed27f6899a2bd3b5172e4463dc95014cbb619`, with the OP_NOP separator and native P2WPKH trailing script in output 0. The evidence covers nine traces and reports **final tip 1375**. No new Namecoin network was mined by this audit. `git rev-parse HEAD:conformance/p2a-regtest` returned unchanged tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`. [Trace ledger](evidence/traces.json).

## RC1 → final: three independent checks of the synthetic transition

Two fresh local release snapshots retained all eleven original vector files verbatim. Before freezing RC1, the positive fixture set **all eight SPEC and three decided PROFILE maturity headers to `dual-impl`**. The RC trace metadata was relabeled and its bindings recomputed for the simulation, then carried unchanged to final. For both tags, two distinct disposable SSH identities signed separate Go- and Rust-labelled payloads. These are valid **test signatures**, not statements by the maintainers of the implementations that disagreed above.

| Check on the complete synthetic snapshots | `v1.0.0-rc1` | `v1.0.0` |
|---|---|---|
| 1. Full strict schema/vector execution | PASS, pinned 3,845-row digest | PASS, same bytes |
| 2. Offline trace self-check | PASS | PASS, frozen RC evidence |
| 3. Signed manifest and gate | PASS, both distinct principals and keys | PASS, fresh signatures; `--promoted-from` recursively reverified RC |

The positive RC and final raw normative-tree hashes differ (`e57368d4…` → `993e68c5…`); normalized normative content is identical (`db9da7382a316c75e0f42e788c6e70480eecc6b8849f2f7fedef7ae8c755b8c1`). Separate stale-header controls also passed; see M1. [Exact commands, phase outputs, 11 headers and full hashes](evidence/maturity-evidence.json).

- `verify_rc1_gate.py --self-test` passed on actual **Python 3.11.18 and 3.12.16**. Covered `ssh-rsa` rejection, canonical point encoding (including `y=p`), identity, torsion, mixed-order `K+T` and security-key alias handling, plus all 15 BLK-7/H-1 grammar controls. Separate data-only subgroup probes rejected all eight pure torsion points of orders 1/2/4/8 and accepted an in-group positive control. The general mixed-order property is also a source-level check; example coverage is not exhaustive enumeration.
- Both verbatim workflow staging blocks accepted a clean ref and rejected the local shadow tag before staging any file. Both postfetch guard fragments also rejected it. No operational short `origin/main` references were found in the three workflows; trusted main is fetched into `refs/seallink/trusted-main`. All **29** action references across them resolve to **five** SHA-pinned upstream actions whose manifests specify Node 24.
- The allowlist test checked the intended diagnostic for changes to **41/41** normative files, **11/11** vectors, **38/38** ADRs plus the decisions index, all **4** P2A and **5** trace files, floor, requirements and release signers. Inert native-file and package additions, a missing GUIDE-01 bump and a final without `--promoted-from` were rejected. Both unchanged controls passed. All four wrong-tag Go/Rust signature substitutions were rejected, including RC-only substitutions under an otherwise valid final. [Full 109-case promotion-only and workflow ledger](evidence/promotion-evidence.json). Its metadata-only positive controls test change containment; the maturity-correct end-to-end positive is the separate paired run above.

## Live supply chain and archive

The public release API returned `immutable: true` for draft.25. Independent GETs of the [site](https://seallink.org/) and [GitHub assets](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.25) produced byte-for-byte identical bundles, including the HTML body. The [local rebuild from the tagged source](evidence/current-build.json), using the Release workflow’s Markdown and standalone HTML build commands, produced those same lengths and hashes. No edge injection was observed in the sampled responses.

| Current bundle | Size | SHA-256 on both origins |
|---|---:|---|
| Markdown | 1,736,007 B | `175d23f08d31c5d9dee812e3b550d092b2e53c92f77f9f9c33a6a5af0fc81e16` |
| HTML | 2,367,520 B | `71bfd2916cbdf2a79e434c04f227145f26dd96e05b5457b26423f40e393f3557` |

All **17/17** live schemas, at their own canonical versioned URLs, and all ten registries matched the tagged files. Actual **curl, headless Chrome for Testing, Python requests, Go net/http and Rust reqwest** returned HTTP 200 on the homepage, each bundle and the GitHub release page. Chrome used its network service with credentials disabled in a separate OS sandbox; no user-agent spoofing. [Client versions, status, sizes and hashes](evidence/http-clients.json).

For **draft.2–draft.24**, all 23 archive indexes, all 46 site bundle bodies and their sidecars were present. **43/46** bodies matched actual GitHub Release assets. The other three had no upstream asset comparator: draft.2 published Markdown only; the draft.17 tag exists, but its release API returned 404. The documented archive fallback, run afresh over historical inputs, reproduced the live draft.2 HTML and both draft.17 formats **byte for byte**. Across historical tags, **520/520** schema and registry files (325 schemas) matched Git blobs. [Per-tag HTTP/byte ledger](evidence/site-archive.json) · [fallback receipts](evidence/historical-fallback-01.tsv).

## Replaying the independent checks

Use a clean checkout of the tagged commit as the working directory. Let `audit` point to an absolute copy of this audit directory and `scratch` to an empty writable directory; use the pinned Python environment for schema validation. These commands produce measurements without running repository Python:

```sh
python "$audit/checks/reconstruct.py" "$PWD"
python "$audit/checks/schema_probe.py" "$PWD"
python "$audit/checks/adjudicate.py" "$PWD"
python "$audit/checks/semantic.py" "$PWD" "$scratch/blind-subset.ndjson"
python "$audit/checks/physical.py"
python "$audit/checks/check_trace.py"
```

The last command reads the raw trace and bound artifacts, so it belongs to the systems audit, outside the blind reader's input set.

## Requalification

Resolve B1/B2 and the three seed/module inconsistencies with paired positive and negative controls. Check the 11 maturity values before accepting an RC, then repeat the exact-head Go, Rust and Python runs. Unit 1 can be reconsidered when the three complete transcripts agree on the **observed** verdicts and refusal codes and the final tag preserves the corrected, authenticated RC. No change to a published tag or a fixture solely to force a target digest is required by this report.
