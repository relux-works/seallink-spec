# SealLink v1.0.0-draft.22 pre-RC1 qualification

**NO-GO for freezing v1.0.0-rc1.** A literal implementation of the normative consistency-proof algorithm rejects four valid checkpoint advances. Separately, the specified promotion procedure cannot preserve the RC trace digest and verify the final release's schema provenance at the same time. The published Go and Rust candidates both miss the mandatory 100% gate. Each requires resolution before this candidate can support its advertised freeze contract.

Both reference runs passed. All 3,148 full and portable rows matched the fixture-derived expected stream byte for byte. Every one-byte, one-file promotion control failed closed. These results establish determinism and change detection. The findings below concern what those tests actually certify.

## Target and method

| Item | Verified value |
|---|---|
| Tag | `v1.0.0-draft.22`, signed annotated tag object `ff9ed4b92d6afa929c0629064a3082c93f57ca84` |
| Peeled commit | `20750efe02d677e7ec7922bb781577bebe9f4c81` |
| Tree | `8beb5f0692f5962cecd31346692140f923200ea3` |
| Tag signer | `ivan@relux.works`, ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`, verified against the checkout's ALLOWED_SIGNERS. origin/main pointed to the same exact commit at intake. |
| Delivery | Fresh clone on `audit/draft22-cold-pre-rc1-astra`. Another delivery took the unsuffixed remote name before push. All audit additions are under `audit-artifacts/draft22-cold-pre-rc1/`. |
| Reader corpus | 8 specifications, 3 decided profiles, 3 other Markdown files (CONFORMANCE, OPEN-QUESTIONS, RUNNERS), 10 registries, 15 schemas and 2 conformance schemas = **41**. Nine vector JSON files are separately hashed. ADRs and GUIDE-01 were reviewed as supporting documents. |

The independent reader review used the specification, profiles, registries, schemas, runner contract, published fixture inputs and referenced RFC. It had no reference code or observed NDJSON stream. A separate track executed the Python implementation, inspected the release and mutation machinery and compared the outputs. Synthetic attestation tests used temporary OpenSSH keys. This qualification produced no Go or Rust implementer signatures.

## Ranked findings

| Severity | Finding | Consequence and acceptance condition |
|---|---|---|
| **BLOCKER** | **B1 · SPEC-05 §6 line 195(v) reverses the RFC 9162 initializer.** A power-of-two old tree size uses the trusted old root and folds the full path. Other sizes start with the first supplied proof hash. The draft prescribes the reverse. | Literal implementation matches 11/15 public consistency fixtures. It rejects valid 2→5, 3→5, 5→7 and 6→9 transitions. Correct the sentence and require all 15 primitive checks plus the positive/missing/forged proof cases at all five sites. [Independent computation](reader-review.md) · [RFC 9162 §2.1.4.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4.2) |
| **BLOCKER** | **B2 · The RC-to-final trace commitments conflict.** Schema IDs must change with the release tag. The observation pins the raw bytes of 16 such schemas and of the versioned OP_RETURN registry. The final release self-check verifies those pins. Promotion requires the identical observation file. | With RC evidence preserved, final trace verification exits 1. Refreshing the pins makes verification pass and changes the evidence SHA. Define how an authenticated, immutable observation is bound to both versions. Require one end-to-end promotion to pass both release self-checks and lineage verification. [Controlled replay](reference-run.md#controlled-promotion-experiment) |
| **BLOCKER — release evidence** | **B3 · The signed target lacks the required independent Go and Rust attestations and implementer roster.** The newly published candidates matched 3,143/3,148 (Go) and 3,144/3,148 (Rust). We compared their committed result files independently. Both non-draft RC spellings rejected missing evidence. | After correcting the normative corpus, obtain actual 100% independent runs from the agreed toolchains, bind all 11 fields and verify both signatures against authorized distinct principals and keys. Synthetic signatures cannot satisfy this release condition. [Gate results](gate.md) |
| **HIGH** | **H1 · Some portable ChainViews contradict their documented physical invariants.** The positive historical-assent fixture places funding MTP 1,789 s after the signed assent's `issued_at`. Non-exempt fixtures also contain contradictions between confirmed spend records and input records. | RUNNERS §2.3 promises physical coherence for every positive and every non-exempt negative case. Repair the fixtures and make the global check cover all authoritative representations. Recompute the fixture and execution digests. [Counts and examples](chainviews.md) |
| **HIGH** | **H2 · The normalized digest is not independently specified down to the byte.** The helper introduces an extra backslash at the end of the root schema ID in each of 17 normalized schemas. With the same framing and placeholders, metadata-only substitution computes a different digest. | An independent signer can follow the stated normalization yet sign a value the gate rejects. Specify byte framing, paths, placeholder bytes and substitutions. Pin an externally reproducible digest golden. [Two full digests and affected paths](gate.md#findings-from-the-promotion-path) |
| **HIGH — final promotion** | **H3 · Release and deployment do not require comparison to an authenticated prior RC.** Their final-tag calls verify current signatures without passing `--promoted-from`. Even explicit comparison only checks RC NDJSON fields conditionally on a prior manifest. | Resolve and verify the authorized RC and its passing manifest, then enforce the same lineage comparison in both publication paths. GitHub can publish a final while this distinct promotion requirement remains unproven. [Workflow anchors](gate.md#findings-from-the-promotion-path) |
| **HIGH** | **H4 · Two journal fixtures encode the wrong local scope for the expected refusal.** Security cases at lines 1863–1864 omit the journal's local scope; only the external witness is foreign. | RUNNERS:91 defaults an omitted local scope to the verifier's pins. Under SPEC-06:215, that passes the first binding check and the witness mismatch gives JOURNAL_LOST, as observed by Go. Set `journal.chain_scope` explicitly to null to exercise the intended CHAIN_MISMATCH branch, or change the expectation to match the current inputs. Both results are refusals. |
| **MEDIUM** | **M1 · Closed runner inputs and prose differ by suite.** Twelve §4 rows marked “Both” describe 66 unqualified optional Matrix/field combinations the Matrix schema forbids. §2.0 permits explicit `ExecutorCfg.actions: null` where the schema permits only an array. | Publish suite-specific optional input lists and settle the null convention. The 2,805 actual runner cases have all required input keys and no forbidden top-level input keys. [Runner inventory](reader-review.md) |
| **MEDIUM** | **M2 · ADR-023 incorrectly requires a log ID for an issuer-wide log-seal break.** The same Decision later marks the ID optional. | Correct the Decision to match SPEC-05, the schema and the action registry. ADRs are informative under their index. [ADR review](adr-and-budgets.md) |
| **LOW** | **L1 · Reader references contain smaller inconsistencies.** §5.1 also lists RFC fixtures under a nonexistent nested member, the external-witness prose and schema disagree, and OPEN-QUESTIONS omits the second conformance schema and normalized digest from its description of the gate. | Align the member location, witness field list and reader inventory. The single correct top-level RFC fixture section emits all 15 expected rows under its documented prefix. [Reader review](reader-review.md) · [Gate inventory](gate.md) |
| **LOW** | **L2 · Other ADR and sizing statements overstate their scope.** ADR-007, ADR-033 and ADR-038 omit conditions on signatures, opener modes or release checks. FIDO2's 17/23 counts depend on the encoding. | Qualify the statements and publish the input dimensions alongside capacity examples. [Per-decision review and budgets](adr-and-budgets.md) |
| **LOW** | **L3 · The two mutation subtrees in floor.json are closed, but its top-level object accepts an unknown property.** Both mutation enumeration and strict speclint accepted the isolated control. | Narrow the ADR-038 closure claim or enforce a closed top-level schema. This had no effect on the canonical site counts. [Floor controls](mutation.md) |

## Execution and independent implementability

| Check | Result at the pinned commit |
|---|---|
| Full strict reference, hash seed 1 | Exit 0, zero errors, 3,148 rows. Portable strict vectors-only, seed 42, also exited 0 with zero errors. The interpreters demonstrably used different salted hashes. |
| Independent expected-output comparison | All three streams were identical across **468,946 bytes**. SHA-256 `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc`. Zero contradictory `ok=true` rows and zero duplicate (suite,id) pairs. |
| Emission details | Five sorted `owner_command_*` device members, three sorted `entry_*` log digests excluding `input_content_addr`, one `claim_obj_golden#0`. Trace-02 steps 5 and 7 both expect ADMIT_WARD with pinned binding identifiers and indexed recovery seals. |
| Runner and seed shapes | 43 Security and 15 Matrix runner schemas. All 12 full/shorthand journal body variants agree, full journal entries require `pos >= 1`, and a zero-position header represents the empty journal. The ChainView schema has 25 fields (17 required). All 22 LogCtx and 19 ExecutorCfg fields appear in §2.2, including the local-policy TrustedEpochAnchor. Exceptions are listed above. |
| Policy and proof semantics | `policy-apply` agrees with SPEC-03:193 on its paired statement and checks. Thirteen Security cases explicitly exercise the five checkpoint consistency sites, in addition to the 15 primitive fixtures. |
| Attestation contract | Independently serialized 11-field, LF-terminated golden hashes to `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`. Stock OpenSSH verified the published signature. The manifest schema and its separate signature/principal fields were checked. |
| Nine-trace evidence and P2A | Offline self-check and checksum lists passed, 21/21 artifact hashes matched and independent raw transaction decoding matched all 19/19 txids, indexed SLNK outputs and action bytes. README totals match 110 live verdicts, 4 offline supplementary checks and 78 observed action occurrences. P2A tree `2e513a722d7f0cd900a13aece0f31289349f2a5b` is unchanged back to draft.2. |

The expected-output reconstruction projects the vector authors' expectations. The reference executions compute the protocol operations. B1 is a concrete case where the reference can match every byte while an independent team implementing the literal prose must diverge. The [reader review](reader-review.md) and [execution log and commands](reference-run.md) identify which claims each experiment establishes.

## Published Go and Rust candidate results

After the blind reader analysis was complete, both same-base candidate branches became public. We downloaded their committed `out.ndjson` files at the immutable report revisions below and compared them with our full reference stream. All 3,148 (suite,id) pairs were present and in identical order. Five Go rows and four Rust rows differed, all in the Security suite. Two cases differed in both implementations, giving seven distinct disputed rows. Both implementer metadata records declare `status: "fail"`. The counts below are independently checked output-file comparisons. The Go and Rust binaries were run by the respective implementers.

| Candidate | Observed SHA-256 | Matched, skipped | Sources |
|---|---|---|---|
| Go | `979809292c8e626b2bb659c23ddf10b29566313e4a98f7b6e6b8b61aec24d423` | 3,143/3,148, 0 skipped | [Report](https://github.com/relux-works/seallink-spec/blob/949913481e5c6a9a26150bad1b11a790d13c6ff5/audit-artifacts/draft22-cleanroom-go/REPORT.md) · [Output](https://github.com/relux-works/seallink-spec/blob/949913481e5c6a9a26150bad1b11a790d13c6ff5/audit-artifacts/draft22-cleanroom-go/out.ndjson) |
| Rust | `227b16ea5822db7c40fca395d54d9b8baf86a110423261000f235bcd17c148ce` | 3,144/3,148, 0 skipped | [Report](https://github.com/relux-works/seallink-spec/blob/1a46521e2cccc5789190a61984713e49530e44f3/audit-artifacts/draft22-cleanroom-rust/REPORT.md) · [Output](https://github.com/relux-works/seallink-spec/blob/1a46521e2cccc5789190a61984713e49530e44f3/audit-artifacts/draft22-cleanroom-rust/out.ndjson) |

| Security case | Published expectation | Go difference | Rust difference |
|---|---|---|---|
| `d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit` | ADMIT | TICKET_PROOF_INVALID | Matched |
| `d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse` | ORIGIN_STATUS_INCOMPLETE | CHAIN_TIP_STALE | CHAIN_TIP_STALE |
| `d19-mc1-inv-unbound-journal-ew-wrong-net` | CHAIN_MISMATCH | JOURNAL_LOST | Matched |
| `d19-mc1-inv-unbound-journal-ew-wrong-gen` | CHAIN_MISMATCH | JOURNAL_LOST | Matched |
| `d19-mc3-cand-fin-bad-owner-policy-refuse` | ORIGIN_BINDING_INVALID | ADMIT_AUTONOMOUS | ADMIT_AUTONOMOUS |
| `d10-b2-bearer-depth2-stop-coin-spent-refuse` | ADMIT | Matched | SEAL_UNAVAILABLE |
| `d19-mc3-awaiting-activation-unresolved-in-automaton-refuse` | ORIGIN_BINDING_INVALID | Matched | ORIGIN_UNVERIFIED |

An uppercase refusal code in the table represents a REFUSE verdict with that code. The gate fails on the bytes regardless of whether a particular disagreement is eventually attributed to fixture, prose or implementation.

One shared disagreement can be resolved directly from the clock fields. At `security-conformance.json:1592`, `now` and `tip_header_time` are 2,000,000,200, while `tip_first_sight` is 1,795,220,005. The resulting dual tip age is **204,780,195 s**. With a consistent bracket and healthy peer, SPEC-02:177–188 requires CHAIN_TIP_STALE before the pending-recovery truncation that the vector expects. Advance the observation clock consistently to reach the intended recovery check. The omitted-scope journal discrepancies are explained in H4.

The second shared disagreement at line 2050 illustrates H1. The candidate's offer is marked self-funded yet its only indexed and inline funding script is ordinary P2WPKH, with no NAME_NEW. Evaluating the observed prevout leaves the rebind inert and B1 active. Trusting the conflicting derived flag reaches B2 and its invalid owner policy. Supply a matching NAME_NEW prevout before using this row to test the B2 policy refusal (SPEC-02:148–149, SPEC-04:238–244, RUNNERS:117–122).

## Gate dry run

All **99/99** expected CLI outcomes occurred in fresh synthetic tag trees with the real canonical NDJSON. Draft.22 passed the explicit skip path and failed under explicit enforcement with no manifest. Both RC spellings and final accepted distinct, valid Go/Rust test signatures. The gate rejected same principal/same key, same principal/two keys, two principals/same key, a key also authorized by the release signer list, and both short and non-hex 40-character commit values.

A synthetic RC1→final promotion passed with fresh final signatures and identical observations. For **each of 41 tracked normative paths**, appending one LF caused signed raw-tree verification to fail and a separate normalized comparison to identify precisely the changed path. The paths include `conformance/schemas/independent-verification.schema.json`. Restoring the inputs returned the test to green. This samples one ordinary content byte per file. It does not prove every possible byte edit or the authenticity of a prior production RC. [Commands and proof](gate.md) · [Per-path CLI log](gate-results.log)

## Portable ChainViews

The independent data-only audit reconstructed all six trace patches and inspected 2,543 snapshots containing 49,400 transaction appearances. Counts below exclude declared negative opt-outs. Where a fixture omits an input or prevout, the corresponding property is unknown. The funding comparison uses the contract ID computed from canonical bytes and the assent's signed `issued_at`. In the positive example, the funding block **does** precede the assent anchor in block order. Its MTP still violates the separate fixture rule in RUNNERS §2.3.

| Invariant | Observed result |
|---|---|
| Competing confirmed spends | 0 considering `txs[].inputs[]` alone. Including the authoritative confirmed name-history prevouts gives **7** non-exempt cases, with both spenders on the snapshot's active chain. |
| Reverse spender pointers | **25** of 36,122 checkable pointers disagree with materialized inputs. Including name-history spends gives **3** disagreements with the confirmed-spender set. These are separate measurements. |
| Vout and block limits | 0 identified name/OP_RETURN vout collisions in 18,268 name updates. 0 active block heights above tip outside the opt-outs. |
| Parent and spender height | **1** inversion across transaction inputs and **1** across name prevouts. |
| Self-funded FIRSTUPDATE | 2,927 available NAME_NEW scripts have matching owner-script suffixes. **76** declarations have fully disclosed inputs with no NAME_NEW. For 5,903 assertions the fixture lacks sufficient prevout evidence. |
| Bare legacy OP_RETURN | 0 legacy transaction fields without indexed output 0. Both legacy fields have an indexed zero-value output, but both legacy script texts differ from the indexed bytes. RUNNERS gives the indexed script precedence. |
| Funding time | **2/199** comparable assents predate funding MTP, one expected ADMIT and one expected REFUSE. A further 113 matched assents omit funding MTP and 26 lack the corresponding contract in that context. |
| Observation | 4 stale start/end observations in three deliberate observation-refusal cases, and 4 mismatching rebracket tips. No incidental stale bracket in a positive case. |
| Other temporal coherence | 187 views report multiple MTPs at a height. In 199, MTP decreases across observed heights. These overlap and occur on refusal cases or refusal substeps. |

One of ten `allow_malformed_chain=true` cases has an overall ADMIT_AUTONOMOUS outcome after a candidate is rejected, although the opt-out text refers exclusively to negative cases. Source lines, exemptions, populations and the two confirmed spenders for each disputed outpoint are in the [physical-coherence review](chainviews.md) and [machine-readable observations](chainviews.json).

## ADR decisions and wire budgets

All 38 Decision sections were compared with controlling specifications and the index. All **338/338** local inline links resolved, including the eight fragments and GUIDE-01:40. The zero-contradiction requirement failed. ADR-023 makes `log_id` mandatory for a log-seal break whose issuer-wide form omits it. ADR-007 requires signature checking for unsigned manifests. ADR-033 makes a named opener's auth seal sound unconditional for key recipients. ADR-038 says both the commit and the tag are verified against the release signer list. The workflows verify the signed tag and check out its peeled commit. The base commit's own signature is by a different key and verification against this list exits 1. ADR-038's floor-closure wording is addressed in the mutation section.

| Wire item | Measured or specified constraint |
|---|---|
| Member entry | Closed-schema maximal compact ASCII serialization **4,179 B** within the **8,192 B** registered cap. |
| Log fraud | Cap **1,048,576 B**. A representative expanded 64-hop 32-of-32 P2WPKH Mode 2 shape occupied **840,906 B**. SPEC-05:205–206 explains when the verifier's trusted epoch anchor must shorten history. |
| Artifact ticket | Cap **1,048,576 B**. A zero-hop release with 24 expanded notary entries occupied **605,134 B**. PROFILE-artifact:23 makes the total budget constrain the number of notaries and hops. These two synthetic sizing examples measure serialization only. |
| Tier-2 name history | Wire cap **4,194,304 B**, with the transaction and branch transport limits of **2,000,070 hex characters** and **1,024 hashes**. Oversized cases require Tier-1 fallback under PROFILE-artifact:50. |
| Session open | Cap **16,384 B**. On a published 679 B payload, signed EdDSA assertion samples fit **25** for a short RP, **23** for example.org with `crossOrigin:false`, and **17** with the modeled Chromium-sized optional field. Use the serialized byte limit. The count depends on the client data and payload. |

The [ADR-by-ADR comparison and sizing experiment](adr-and-budgets.md) records the maxima, sample shapes, actual signatures and measurement limits.

## Mutation calibration and floor validation

The 11 full target/operator denominators independently enumerate to **5,179** sites. In the unmodified fork-worker configuration the guard runs four traces, three negative semantic fixtures, 90 matrix cases and 2,715 security cases for each applicable target (**2,812 units**). Both targets passed. A control changing the final security case's expected outcome caused the guard to fail on that case before it could be credited as a mutant kill.

The missing floor and nine malformed nested mutation settings were rejected. An additional unknown top-level floor property was accepted by both enumeration and strict vectors-only speclint (L3). Thus the check closes the mutation target/operator maps more tightly than it closes the entire JSON file.

| Local replay and exact-SHA successful CI | Semantic kills | Exceptions | Timeouts | Floor |
|---|---:|---:|---:|---:|
| Full verifier | 3,745/3,745 | 0 | 0 | 100% |
| Full reference | 1,257/1,257 | 0 | 0 | 100% |
| Full adapter | 177/177 | 0 | 0 | 100% |
| **Full total** | **5,179/5,179** | **0** | **0** | **100%** |
| Portable verifier | 3,120/3,745 (83.31%) | 0 | 0 | 83.0% |
| Portable reference | 321/1,257 (25.54%) | **34** | 0 | 25.0% |

The local full replay finished at 00:54:04 UTC and the portable replay at 00:37:40 UTC. Their 10,181 recorded mutant outcomes independently reproduce the hosted job counts above. Both commands wrote their complete JSON reports before the outer zsh wrapper tried to assign its read-only `status` variable. The Python process exit codes were not retained. An independent calculation from the raw rows verified all target/operator floors and the zero-timeout condition. The matching GitHub jobs recorded success. [Local measurements, arguments and raw-output hashes](mutation-local.json)

The 34 portable reference exceptions are among the 936 non-kills. Strict semantics excludes them from the numerator. The adapter has no portable vector population. [Exact-SHA CI job evidence](mutation-ci.json) · [Floor and worker guard controls](mutation-controls.txt) · [Mutation procedure](mutation.md)

## Live release, archives and operations

**GitHub published draft.22 as immutable. The production site continued serving draft.21 at the last check, December 6, 2026 at 02:28 UTC.** The tag's release workflow published the assets at 00:54:48 UTC on December 6, 2026. The Cloudflare deployment then failed. Wrangler reported that its non-interactive environment lacked a usable `CLOUDFLARE_API_TOKEN`. The site-build job succeeded. The terminal deployment failure and the published GitHub Release are separate outcomes of the same run. [Immutable Release](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.22) · [Failed deployment job](https://github.com/relux-works/seallink-spec/actions/runs/47582875345/job/145895814960)

| Release asset | GitHub and independent local build | Versioned production site |
|---|---|---|
| Markdown | 1,575,966 B. SHA-256 `9a70e9d86fbda97c4ad141b1b9e4b4118b4342f0fd1c508649a285f376039774` | HTTP 404 |
| HTML | 2,157,130 B. SHA-256 `99b698c45c840c8649f1d4a0af45a3d98efe84de341316a466f86268a3d2d1ef` | HTTP 404 |
| 17 schema URLs | 15 protocol/runner schemas and 2 conformance schemas use the expected versioned root IDs in the checkout | **0/17 served** at those URLs |
| Homepage and decisions index | Both HTTP 200. The decisions index links all 38 ADRs | Both pages carry the draft.21 badge |

The local Markdown bundle passed its two-build determinism check and matched the independent site build. The downloaded release assets matched the GitHub size/digest metadata and those built files. There were zero detected Cloudflare Web Analytics or Email Obfuscation markers on the served homepage, decisions index and scanned archival HTML. The current draft's website HTML could not be inspected because it returned 404.

**Historical parity.** For draft.3 through draft.21, 36/38 requested individual site-to-release asset comparisons matched byte for byte, covering all 18 versions with published comparison assets. Draft.17 has a signed tag and both files on the site. GitHub supplied no Release or downloadable assets for that tag, so the two hashes cannot be qualified against a GitHub Release. Draft.2 Markdown exists on both hosts but differs: production has **441,471 B**, SHA-256 `7828b3198a6d66869f57af6a9aecf403b4c832bb72dbe2ffc5eb14b26c9eb59c`; the GitHub asset has **441,383 B**, SHA-256 `1521cfe55d68b60c010bbe510ab38c1fb3fb92681216183d3902a7d80345361f`. Total historical comparisons as requested: **36 equal, 1 unequal, 2 unavailable**. Each URL, status, byte count, digest and asset metadata value is in [the HTTP capture](publication.json). Reproduce it from the audit checkout with `python3 audit-artifacts/draft22-cold-pre-rc1/check_publication.py`.

| HTTP GET client | Homepage | Decisions | Draft.22 Markdown |
|---|---:|---:|---:|
| curl 8.7.1 | 200 | 200 | 404 |
| Go 1.25.14 net/http | 200 | 200 | 404 |
| Python requests 2.34.2 | 200 | 200 | 404 |
| reqwest 0.12.28, reqwest user agent | 200 | 200 | 404 |
| Chrome user-agent header over curl | 200 | 200 | 404 |
| Python 3.13 urllib, default user agent | 403 / 1010 | 403 / 1010 | 403 / 1010 |

The Chrome row measures server response to a Chrome user-agent string. The native Chrome launch did not yield an HTTP observation, so this qualification makes no browser-engine claim for Chrome. The urllib response was a Cloudflare edge restriction and occurred on both existing and missing resources.

**OP-01 is operations status.** GitHub repository settings show immutable releases enabled, an active default-branch ruleset with required signatures, pull requests, linear history and two required status checks, and a separate active ruleset for `v*` tags. Main requires zero general approving reviews and no mandatory code-owner approval. Both rulesets list always-bypass roles. The production environment permits `v*` tags and reports a branch-policy protection rule. The default Actions token is read-only and cannot approve pull requests. Repository-level Actions settings allow all actions and do not require global SHA pinning. These observations describe repository administration at capture time. They contribute no protocol refusal or wire-format finding. [Rulesets and API settings](publication.json)

## Freeze disposition

Correct the consistency algorithm and the conformance inputs that assert contradictory facts, define the exact signed digest transformation, and resolve the immutable-trace promotion conflict. On the resulting normative revision, re-run both clean-room implementations to 100%, obtain distinct Go/Rust attestations, and exercise promotion together with the real release self-check. Restore the public release and historical archive parity as a separately tracked operations task.
