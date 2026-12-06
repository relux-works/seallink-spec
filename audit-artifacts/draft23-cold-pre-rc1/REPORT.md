# SealLink draft.23 pre-RC1 qualification

**NO-GO for freezing `v1.0.0-rc1`.** Go reproduced all 3,261 rows. Rust emitted all 3,261 and disagreed on two expected admissions. Rebuilding and running the two published ports reproduced both results. The release policy requires both implementations to pass on identical inputs. The candidate evidence lacks a passing Rust transcript and the two authorized implementer attestations. The Python reference and the worked digest examples pass.

This judgment applies to annotated tag `v1.0.0-draft.23`, tag object `d750960bd4acf0d7b05a84d4cec09d95024faff6`, commit `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`, tree `5aa98fec19359ed4784e03819babb7cd29c42ca1`. A fresh clone matched all three values. The tag's SSH signature verified against the release allowlist. The remote main tip at the time of the audit was the same commit. Observations were made on 7 December 2026, Tbilisi time. Evidence files use UTC. [Signed draft](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.23)

## Findings in release order

| Rank | Finding | Evidence and disposition |
| --- | --- | --- |
| BLOCKER | Mandatory Go and Rust agreement and signed release evidence are missing | Go passed 3,261/3,261. Rust passed 3,259/3,261. Go supplies unsigned pass metadata and Rust supplies failure metadata. The pinned main tree lacks both the signer file and combined manifest. Close on the actual candidate with a 3,261-row byte comparison, a qualifying signature from each implementer and a passing non-draft gate. [Port replay](ports.md) · [Gate](gate.md) |
| HIGH | Two expected tool admissions lack the host evidence specified in the agent profile | Both cases use `agent/tool`. A bearer use lacks raw input. The notary-backed invocation lacks both input bytes and the executed path. The latter also raises a separate question about applying a trusted epoch anchor to a historical checkpoint. Specify the admission boundary, supply positive evidence at the intended stage and split the historical-anchor check from the host-input check. [Port replay](ports.md) |
| HIGH | A post-break compromise cutoff has competing normative outcomes | For an owner-authored self-update after a custody break, a cutoff earlier than the registration is both out of bounds and below the start of the current custody segment. One rule requires refusal and another declares the frame inert. Tier 1 and Tier 2 need a shared precedence rule or an explicit difference, plus a paired fixture. [Normative comparison](normative.md) |
| MEDIUM | The physical-coherence and universal mineability claims exceed the fixture evidence | Five non-exempt refusal cases contain inconsistent active-block facts. An admitted Trace 01 issuance contains a witness that cannot satisfy ECDSA for any transaction digest. The requested relational checks on comparable data pass. Align negative annotations and state precisely which structural facts a synthetic snapshot proves. [Independent inventory and witness calculation](fixtures.md) |
| MEDIUM | RC-to-final promotion omits the raw checksum-manifest comparison | CONFORMANCE §4 requires the checksum file to carry over byte-for-byte. The gate compares observed JSON and vectors. The trace self-check checks the current checksums. Neither compares the two checksum files themselves. Add the cross-tree equality check. [Promotion proof](promotion.md) |
| MEDIUM | Two default journal ID examples disagree with the prescribed hash calculation | Three session-lifecycle cases omit their journal. Their row outcomes do not distinguish the two interpretations. Publish the full correct constants and assert an initial commitment. [Calculated values](normative.md) |
| MEDIUM | The portable mutation worker omits 85 direct checks from the trace documents | Both entry points execute the trace steps. Only the regular vector runner checks all the record digests and ancillary assertions. The observed percentages apply to the mutation worker's actual oracle. [Coverage comparison](mutation.md) |
| LOW | Runner descriptions and ADR Decision lines contain additional discrepancies | Examples include the location of signature-equation negatives, raw-wire size-limit precedence, non-UTF-8 name-value classification and ADR-037's obsolete count of 110. The trace README correctly reports 111. [Runner review](normative.md) · [All 38 ADRs](decisions.md) |
| LOW | Standalone strict lint accepts a non-object floor document | Both CLIs reject an unknown member of a floor object. Only the mutation CLI rejects an array at the root. The checked-in floor is a valid object. [Negative controls](mutation.md) |
| LOW · ops | The draft.17 archive has no matching GitHub Release assets | The public tag and site archive exist. The release and asset endpoints return 404. Current draft.23 distribution and GitHub OP-01 posture are reported separately. [Distribution audit](live.md) · [OP-01](gate.md) |

The first row alone prevents the freeze. The next two identify decisions and evidence needed for interoperable implementations. A simulated release ceremony establishes the verifier's behavior with distinct keys. It cannot provide an independent implementer's missing result.

## Clean-room evidence

| Execution or reconstruction | Rows matched | NDJSON SHA-256 |
| --- | ---: | --- |
| Full Python reference, seed 1 | 3,261 / 3,261 | `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2` |
| Vectors-only Python, seed 42 | 3,261 / 3,261 | Same, byte-for-byte |
| Corpus-only reconstruction of expected rows | 3,261 / 3,261 | Same, byte-for-byte |
| Independent Go, submitted and replayed | 3,261 / 3,261 | Same, byte-for-byte |
| Independent Rust, submitted and replayed | 3,259 / 3,261 | `88c4ad043ea0d00625479b9d39902dcc97471315e74a199a49490ea63d91f080` |

Rows 883 and 3,051 differ. Row 883 belongs to `d10-b2-bearer-depth2-stop-coin-spent-refuse`. Its overall expected verdict is ADMIT after each substep produces its prescribed outcome. Row 3,051 belongs to `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit`. Rust first reports a checkpoint-walk refusal there. The absent host bytes/path are independently visible in the input and governed by PROFILE-agent §4 and SPEC-06 §§4–5. The reference and Go conditionally compare the observations when present. The public Rust report also describes a pass after repairing the two inputs in a private working copy. That result is outside the pinned corpus. [Detailed comparison](ports.md)

| Attestation field | Independently recovered value |
| --- | --- |
| `normative_tree_sha256` | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` |
| `normative_content_sha256` | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` |
| `vectors_tree_sha256` | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` |
| `live_traces_sha256` | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` |

The corpus-only check read the 41 listed files, nine vector files and the trace checksum entry. That last entry gives a blind team the published trace digest. The independent trace audit also rehashed the underlying artifact. The two-file normalization example reproduced `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` with literal quote, slash and LF bytes. The normalization description for the RUNNERS title omits the literal backticks around the tag. The checked bytes and the applied normalization are given in [normative.md](normative.md).

SPEC-05's corrected RFC 9162 initialization passed 16/16 independently evaluated cases. The schema and prose agree on required and allowed keys across 15 matrix and 43 security runner branches. JournalSeed, ChainViewSnapshot, LogCtx and NameHistoryCursor are closed, including the required boolean custody_broken. Six signature-equation negatives and the separately validly signed wrong challenge establish distinct failure conditions. SPEC-00 §5.1(5), CONFORMANCE §4 and OPEN-QUESTIONS line 21 identify the same promotion and implementer obligations. The 75 Markdown files contain 417 local links and eight fragments. All resolve, including GUIDE-01 line 40. [Normative evidence](normative.md) · [Decision ledger and link audit](decisions.md)

## Local execution log

The verifier ran on macOS arm64 with CPython 3.11.17, safe-path mode and user-site disabled. Pip verified package hashes from `tools/requirements-ci.txt`, installing jsonschema 4.23.0, jsonschema-specifications 2024.10.1, referencing 0.35.1, rpds-py 0.20.1 and attrs 24.2.0. Existing files occupied the requested /tmp basenames. The runs used fresh output paths in the audit workspace to preserve them. The following commands reproduce the checks with unique temporary paths.

```sh
work=$(mktemp -d)
python3.11 -m venv "$work/venv"
py="$work/venv/bin/python3"
"$py" -m pip install --require-hashes -r tools/requirements-ci.txt
PYTHONHASHSEED=1 "$py" -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson "$work/full.ndjson"
PYTHONHASHSEED=42 "$py" -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson "$work/vo.ndjson"
cmp "$work/full.ndjson" "$work/vo.ndjson"
"$py" audit-artifacts/draft23-cold-pre-rc1/expected_rows.py > "$work/expected.ndjson"
cmp "$work/expected.ndjson" "$work/full.ndjson"
```

Both lint invocations exited 0 with zero errors. They reported 432 direct checks, 2,930 verifier checks and 18,968 schema checks. Full lint also killed all ten embedded verifier meta-mutations. The byte comparisons covered 486,575 bytes. All reference rows agreed with their published expected verdict and refusal code, including rows with a negative predicate result. Whether each expected admission is semantically justified requires the independent port review above. Using the same string, `hash("SealLink draft.23")` returned `-434348103279995182` for seed 1 and `-2489756071648452586` for seed 42. Both processes had `ignore_environment=0`. [Run output](local-execution.log)

The fixture checker walked all nine files and 2,624 non-exempt snapshot occurrences, applying trace patches in order and auditing observed positive and negative states. There were 21 explicit negative exemptions and no positive exemptions. No competing confirmed claims were found in 55,087 comparisons. All 48,917 spend-hint/input, 81,467 output-index, 55,061 parent/spender height, 38,582 block/tip, 8,989 self-funding script, 334 OP_RETURN alias, 215 contract/assent time and 2,624 initial bracket observations agreed where counterparts existed. Gaps in partial views and the five malformed negatives are itemized in [fixtures.md](fixtures.md).

## Release gate and promotion dry-run

The verifier accepted distinct Go and Rust test identities for each of the four requested tag spellings. A plain draft invocation with the workflow's exemption skipped the independent-manifest requirement. A non-draft RC invocation on the unmodified draft tree failed because the manifest was missing. The 140 external CLI control outcomes comprised two passing baselines and 138 expected rejections. They included the signer-separation, wildcard, negation, quoted-option, CA, shared-principal, shared-key, release-key reuse and missing-validator cases. For each of the 41 files, absence, a symlink to intact original bytes and Git index mode 100755 were individually rejected. The built-in signer/payload tests also passed. [Gate evidence](gate.md) · [Individual controls](gate-controls.tsv)

On one locally signed final tree descended from one locally signed RC1, strict speclint, the trace self-check and the full non-draft `verify_rc1_gate.py --promoted-from` all exited 0. Strict lint emitted the original 3,261-row canonical digest. The gate verified the fresh final signatures and reverified the RC manifest. A separate raw comparison matched all nine vector files, the observed trace and SHA256SUMS, 11/11. The two normalized normative hashes were equal, while their raw trees differed as expected for relabeling. Independent single-byte edits in each of the 41 normative files were rejected by the promotion comparator. Each of the four trace-pinned Python programs was rejected after a one-byte edit. These are four identified programs, with the trace self-check providing that part of the integrity coverage. [Promotion and digest table](promotion.md) · [Per-file proof](promotion.log)

The ceremony used locally generated keys and synthetic implementer payloads. The draft-to-simulated-RC setup updated vector and trace labels and their dependent hashes. The RC-to-final step preserved those evidence bytes. No production tag was created. GitHub's successful draft run used the draft exemption. The recorded workflows stage gate programs from main, bind subsequent jobs to the verified tag commit, automatically pass `--promoted-from` on final semver tags, and pass `secrets: inherit` to the deployment workflow. Read-only build and deployment jobs have separate permissions. OP-01 records review rules, bypass actors, environment approval and token policy as operational status. [Workflow and authenticated settings review](gate.md)

## Published artifacts

GitHub release 471555220 reported `immutable: true`. The current Markdown was 1,628,898 bytes with SHA-256 `bc187f93ad610705a3bfa7ddee2d6b90c588f6d546d5b938ff2fa01d6da22b34`. The HTML was 2,226,390 bytes with SHA-256 `83e963fa95f91efcfbf1b7b0e289cebd311fa48362b7b29849225016dc114361`. The served release bundles and GitHub assets were byte-identical. No Cloudflare analytics or email-obfuscation insertion appeared in the compared HTML. All 17 release-qualified schema URLs returned their pinned bytes. Of 41 requested historical files, 39 matched GitHub assets byte for byte. The two draft.17 Release-asset URLs returned 404. The site served both files with HTTP 200. Rebuilding them from the SSH-verified draft.17 tag as data with the pinned draft.23 builder reproduced the hosted Markdown (1,157,165 bytes, SHA-256 `30e81a23cba7a1a86d938e5212e6abb5511f5a8f3e1b09f66b5416e432b0ac55`) and HTML (1,602,942 bytes, SHA-256 `1cb21d6d11abcb6c4b8a182191d88999fe77b96c36805fe8ccd0ff54ea03445f`). All five named clients reached HTTP 200 on the site, GitHub release, Markdown and HTML. Native Chrome recorded a 308 redirect to the extensionless HTML URL and a final 200. [HTTP observations](live-results.json) · [Native clients](http-clients.json) · [Distribution comparison](live.md)

## Mutation and regtest evidence

The immutable draft's GitHub release run completed all eleven full mutation jobs, all five portable mutation jobs, and the portable verifier aggregate check. Reading the actual logs and verifying the four exported portable verifier result archives gives the following counts. An exception receives no semantic kill credit. Detailed per-mode logs and the independent local execution are in [mutation.md](mutation.md) and [mutation-ci.log](mutation-ci.log).

| Target and oracle | Semantic kills / sites | Exceptions | Timeouts |
| --- | ---: | ---: | ---: |
| Full verifier | 3,781 / 3,781 | 0 | 0 |
| Full reference primitives | 1,261 / 1,261 | 0 | 0 |
| Full RPC adapter | 178 / 178 | 0 | 0 |
| **Full total** | **5,220 / 5,220** | **0** | **0** |
| Portable verifier | 3,149 / 3,781 (83.28%, floor 83.0%) | 0 | 0 |
| Portable reference primitives | 328 / 1,261 (26.01%, floor 25.5%) | 35 | 0 |

The independent local full run reproduced all 5,220 semantic kills in 4,720 seconds. The local seven-worker portable run produced 3,148/3,781 verifier kills (83.26%, one exception) and 328/1,261 reference-core kills (26.01%, 35 exceptions), with zero timeouts. The affected verifier operator repeated with the release configuration of four workers matched all 1,410 per-site CI classifications. Combined with the other matching operators, that reproduces 3,149/3,781. The one-site difference changes no floor result. [Local per-operator counts](mutation-local.json)

The trace self-check passed, both SHA256SUMS entries matched, and an independent byte reader reproduced 21/21 raw and 21/21 content hashes. It decoded and rehashed each of the 19 retained raw transactions, checked its txid, output position, SLNK action and frame length, and totaled the 78 observations in the per-action counts. The trace document retains one raw provenance record per action. The nine verdict counts are 5, 10, 13, 3, 10, 9, 15, 21 and 25, plus four separately labeled offline checks. Trace 09 §9.6 constructs an OP_NOP-only separator and verifies that the standard-policy node accepts it, the peer sees it, it is mined, the five-update lineage stays complete, and resolution admits. The checked-in record identifies transaction `d02ce7f7aa155a4251ba0f29d06ed27f6899a2bd3b5172e4463dc95014cbb619`. The README's counts, height 1375 and 1436.12-second time agree with the archived bytes. The P2A evidence subtree is exactly `2e513a722d7f0cd900a13aece0f31289349f2a5b`, and its three checksum entries matched. [Trace reader](check_traces.py) · [Local execution log](local-execution.log)

**Fresh two-node execution.** We ran the pinned trace driver on two fresh loopback-only Namecoin Core v28.0.0 daemons. The first launch of the unsigned macOS arm64 distribution binary exited before RPC startup. We applied local ad-hoc signatures to the extracted binaries and reran the driver. The source archive's SHA-256 was `73fc7596a344d50dd0cea6d6d6eaa097de5926c74a93b3964ae9d5614e3e47a0`, matching the upstream Guix manifest. The run exited 0 after 1747.82 seconds, stopped both nodes and reached height 1375. All 111 verdict records matched their archived counterparts, including the OP_NOP-only result. The four offline checks and the 19 action-specific raw transaction decodes passed. The new trace SHA-256 is `ad320e8e6124aa5092a1d3241079127c561e1ba0f6ff845fa3d1f0053a0eaa33`. The attestation value continues to identify the signed draft's original evidence. [Fresh trace](regtest/observed-traces.json) · [Independent comparisons](regtest/verification.json) · [Run checksums](regtest/SHA256SUMS) · [Upstream archive checksum](https://github.com/namecoin/guix.sigs/blob/master/28.0/mjgill89/noncodesigned.SHA256SUMS)

## Freeze conditions

Resolve the two host-evidence cases and state how a pre-anchor historical inclusion is authenticated. Specify which custody cutoff check takes precedence in both tiers. Requalify the changed files on one pinned candidate, compare fresh Go, Rust and reference transcripts, and run the non-draft gate with two authorized, distinct implementer signatures. Correct the fixture and decision-record claims before advertising global physical coherence or universal mineability. The production settings and historical archive exception are tracked separately as operations.
