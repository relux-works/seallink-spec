# SealLink draft.20: cold pre-RC1 qualification

**NO-GO for freezing `v1.0.0-rc1`.** The Python output is reproducible and both RC spellings enforce the digest comparison. But the published runner contract cannot generate that output as written, many positive observations cannot result from a valid chain, and the pinned tree does not contain the two independent implementation results required by its own freeze policy. A green draft release is consistent with all three findings.

Reviewed 2026-12-04 UTC: [signed tag](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.20), commit `e28f381ac290cb6ac3a0d2368449585fa0393f85`, Git tree `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64`. Both tag and commit verified against the tagged `ALLOWED_SIGNERS`. The review used a clean detached clone, with separate disposable clones for generation and RC controls. The [verification transcript](verification.txt) contains the observations, hashes, return codes, and counterexamples behind this report.

## Findings, in release order

| ID | Rank | Evidence and consequence | Close when |
|---|---|---|---|
| 1 | BLOCKER | **The clean-room NDJSON contract is internally impossible.** [RUNNERS §7.2–7.3](../../vectors/RUNNERS.md#72-exact-deterministic-suite--row-ordering) requires `case["id"]` for both dispatched suites. All **90/90** refusal-matrix cases lack that member; closed `MatrixCase` does not permit it. The sample says `rc-wire-member`; Python emits `WIRE_MEMBER`. Direct-suite IDs also depend on undocumented flattening and omissions. A team can implement correct verdicts and still fail the mandatory byte comparison. | Specify the matrix key and every direct/trace row's ID, source, inclusion and order in a portable manifest or equivalent unambiguous rules. Verify the mapping against both blind implementations. |
| 2 | BLOCKER | **The RC1 evidence is absent at this ref.** [CONFORMANCE §4](../../CONFORMANCE.md#4-interoperability-bar-for-advancing-specification-maturity) and [OPEN-QUESTIONS §1](../../OPEN-QUESTIONS.md) require independent Go **and** Rust, disjoint stacks, 100% of nine suites and matching NDJSON alongside two-node trace evidence. There is no tracked `conformance/independent-verification.json`. Both RC spellings refused missing evidence. | Present the real runner revisions, toolchains and independently emitted files for the exact release candidate; compare their bytes with fresh Python output, refresh the live-trace evidence and record the verified manifest before signing. |
| 3 | HIGH | **The positive synthetic clocks are nondecreasing but physically impossible.** 623/624 snapshot occurrences classified by an admitting case/step, all six trace base/branch snapshots and all six post-patch snapshots violate a necessary Namecoin MTP(11) bound. This invalidates the claim that these positives are physically realizable; it does not invalidate the independently recorded regtest observations. | Generate physically possible MTPs and assert the sparse-height bound across all included time sources. Recheck the time-sensitive verdicts and regenerate parity evidence. |
| 4 | MEDIUM | **Conflicting journal defaults.** RUNNERS §2.2 explicitly allows stateless `statement`; §3.3 groups it with `owner_command` under mandatory journal checking and persistence. [SPEC-03](../../spec/SPEC-03-identity-and-custody.md) conditions statement-head persistence on a supplied journal. The core case `d7-obj-statement-transport-binding-admit` admits with only `chain` and `statement`. | Give each entrypoint its own row or make the journal stages conditional. A missing journal must not turn that positive into `JOURNAL_LOST`. |
| 5 | MEDIUM | **Manual deployment validates less provenance than release.** Both RC parity predicates refuse either language's wrong hash/count. Only release also requires nonempty `repo_commit` and `toolchain`. On both spellings the release predicate rejected a missing Go revision and the deploy predicate accepted it. The automatic deploy is downstream of publish; manual dispatch also uses the weaker predicate. | Share one manifest validator and test the same missing-field controls on both paths. Describe the signer’s responsibility for the truth of the declarations. |
| 6 | MEDIUM | **Proof of the two named hash seeds is missing from CI.** [CI](../../.github/workflows/ci.yml) and [release](../../.github/workflows/release.yml) set `PYTHONHASHSEED=1/42` on `python3 -I`; isolated Python ignores those variables. These are two runs, not demonstrably those seeds. Actual explicit-seed runs in this audit did produce identical tagged vectors. | Keep dependency isolation and run the generator in a mode that honors the intended seeds; assert the launch mode. Align ADR-038's evidence claim. |
| 7 | MEDIUM | **The maturity ladder has two different last rungs.** [SPEC-00 §5.1](../../spec/SPEC-00-architecture.md) permits regtest “and/or mainnet”; CONFORMANCE §4 requires regtest **and** production/mainnet conditions across both implementations. OQ-006 agrees with the stricter reading. The non-draft release predicate does not distinguish an RC from final on this criterion. | Use one definition and state explicitly whether `v1.0.0` requires `chain-tested`, with the required operator evidence. Avoid inferring production maturity from the RC gate. |
| 8 | LOW | **ADR index byte range is stale.** [ADR-010's index row](../../decisions/README.md) says “16–128 KB”; the registry spans 1,024–4,194,304 B. ADR-010 itself includes the 4 MiB exception. | Link to per-type registry caps or correct the range before the historical freeze. |
| 9 | LOW | **Mutation thresholds are enforced when present; their configuration is not itself closed.** Missing site entries in `_load_min_sites_floor`/the per-mode loop are skipped; a missing target/bucket in `_floor_kill_pct` yields no target-specific threshold. The tagged configuration supplies the required entries. | Validate that each required target/mode has an entry of the expected type; retain the explicit adapter wrong-code exception. |

## Standards and physical feasibility

Scope included all eight core specifications, three decided profiles, the boundary around the twelve exploratory profiles, sixteen schemas, ten registries, both conformance documents, and ADR-001–038 with the index. The schemas are **fourteen wire/schema-family documents plus two harness documents**, not sixteen interchangeable wire envelopes. Draft 2020-12 metaschema checks and local resolution of **1,760** `$ref` occurrences passed with versioned IDs. The outer Namecoin name-value object is intentionally open for coexistence; typed maps and composition/conditional fragments also must not be mistaken for open signed envelopes.

The ten registries separate object types, refusal codes, actions, constraints, key roles, crypto algorithms, OP_RETURN actions, service types, locator schemes and artifact schemes. The tooling counts 123 rule IDs, 39 object types and 90 refusal codes. Both dispatch inventories have a named contract row for every runner (43 distinct security runners; 15 matrix runners). These are useful implementation surfaces. They do not determine missing row IDs: `three_hashes_and_signatureset.negative_signaturesets[]` yields nine rows starting `negative_signaturesets#` even though there is no such top-level section. `namecoin_prefix_scripts` yields dotted `.positive` and `.negative` sections. The described `cpfp_anchor` object yields no direct row. The schema also cannot decide which internal assertions constitute a sequential trace step. A counterexample to the promised 100% clean-room contract is conclusive; this review did not implement a third verifier or assert that every other domain rule is ambiguous.

**Wire widths.** [Independent probe](wire_evidence.py): load published payload specimens, substitute full-width policy/key/signature fields, validate each envelope against its registered schema and count its compact UTF-8 bytes. The placeholders measure structure and size, not post-substitution signature validity. A complete 32-of-32 `SignatureSet` (including keys both in the policy and in signature entries) is **8,932 B**.

| Envelope | Bytes with maximum signer count | Registered cap | Bytes left in this specimen |
|---|---:|---:|---:|
| end | 9,737 | 16,384 | 6,647 |
| log-revocation | 9,665 | 16,384 | 6,719 |
| log-reinstatement | 9,762 | 16,384 | 6,622 |
| ward grant, 8 × 32 | 73,419 | 131,072 | 57,653 |
| ward assent, 8 × 32 | 72,597 | 131,072 | 58,475 |
| ward termination, 8 × 32 | 72,485 | 131,072 | 58,587 |
| ward identity-link statement, 8 × 32 | 73,050 | 131,072 | 58,022 |

The ward path uses eight slot-bound approval entries and no top-level signature set. These measurements establish that full signer populations fit, not that every optional payload member can simultaneously use its own maximum.

**Ledger and SPV.** The raw scripts for `0x0c` and `0x13` are respectively 8 B framing + 70/74 B payload = **78/82 B**, leaving 5/1 B under 83. For Tier-2, the expected-type parse ceiling and registered page ceiling are **4,194,304 B**; other inputs do not inherit that pre-parse exemption. The recorded full Trace 07 page was 20,013 B in compact JSON. The schema limits are hex **characters**: 2,000,000 for the AuxPoW parent coinbase (1,000,000 raw B), 800,000 each for update tx, prevout tx and coinbase tx (400,000 raw B apiece; both proof forms). Boundary checks accepted an exact-length field and rejected one extra byte. The four maxima alone total 4,400,000 serialized ASCII bytes, already **205,696 B over** the page cap. A producer must budget whole pages; splitting headers or updates helps where separable, but cannot split one indivisible proof into valid pieces. The maxima are independent ceilings, not a promise of universal representability.

**Decision records and scope.** The 38 numbered records are contiguous, indexed, and all 326 relative link occurrences resolve to local targets. The ledger/transport decisions (001–008) distinguish consensus observations from fetch hints; wire/crypto (009–015) separates object ID, signing digest and signed-byte address; identity/custody (016–023) distinguishes guardian approval keys from on-chain branch keys and specifies 78/82-byte recovery; contracts/logs/SPV (024–028) retains Modes 2/3/4 and the terminal 4,096 cap; grants/services (029–033) distinguishes reservation, settlement and the witness; modularity/operations (034–038) separates opt-ins from core, and depicts the evidence ladder. Findings 3, 6, 7 and 8 qualify the historical/evidence summaries. A resolved link is not proof of semantic equivalence.

The supported claim at the tag is vector-tested reference behavior with recorded two-node regtest evidence. OQ-001–004 concern profiles/transports or operators, OQ-005 is closed, OQ-006 leaves production propagation open, OQ-007 is optional MPC qualification; OQ-010–015 are decided constants. Optional v1 modules are opt-in, not unfinished v2 features. General light verification is distinct from the artifact profile’s Tier-2 proof. Cross-chain bridges, reversible capacity, unlinkable presentations, and recovery beyond the specified authority spine remain post-v1/SLIP scope. An RC parity pass alone does not close these questions or establish final/mainnet readiness.

## Execution record

Local tools: Linux, Python 3.14.4, system `jsonschema` 4.19.2, Git 2.53.0, curl 8.18.0. This is an independent local run, not the hosted Python 3.12/hash-pinned environment. At the exact SHA the real [Release job](https://github.com/relux-works/seallink-spec/actions/runs/47369125601) and [CI job](https://github.com/relux-works/seallink-spec/actions/runs/47369115134) both succeeded. The release API returned 20/20 successful jobs, including 11 full-mode and five portable mutation jobs. Local commands below run from the detached target unless noted; `$PROBES` denotes this report's directory on the audit branch.

```sh
git rev-parse v1.0.0-draft.20^{commit} v1.0.0-draft.20^{tree}
git -c gpg.ssh.allowedSignersFile="$PWD/ALLOWED_SIGNERS" verify-tag v1.0.0-draft.20
git -c gpg.ssh.allowedSignersFile="$PWD/ALLOWED_SIGNERS" verify-commit HEAD
python3 tools/speclint.py --require-jsonschema --emit-ndjson /tmp/full.ndjson
python3 tools/speclint.py --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
cmp /tmp/full.ndjson /tmp/vo.ndjson
wc -l /tmp/{full,vo}.ndjson
sha256sum /tmp/{full,vo}.ndjson
python3 "$PROBES/oracle_calls.py" --require-jsonschema
python3 "$PROBES/oracle_calls.py" --require-jsonschema --vectors-only
```

All commands passed. Both runs: **0 errors; 2,857 LF-terminated rows; SHA-256 `82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87`**. Every row had `ok:true`; all suite/ID pairs were unique. In suite order, row counts were **68, 81, 90, 2,463, 4, 8, 9, 4, 130**. The 367 primitive checks, 2,580 verifier checks and 16,826 schema checks count assertions, not output lines. Full mode killed 10/10 Python meta-tests; portable mode printed 0/10. Independent instrumentation of the actual function code objects observed three self-test entries plus one meta-suite invocation in full mode, zero of either in portable mode.

In a separate clean checkout, for each of seeds 1 and 42 we ran `PYTHONHASHSEED="$seed" python3 tools/gen_vectors.py`, saved `sha256sum vectors/*.json`, checked `git diff --exit-code -- vectors/`, and compared the two manifests. Both matched each other **and** the tagged files. The nine hashes are in the transcript. `sys.flags.ignore_environment` was 0 on these launches and 1 under the workflow's `-I` launches.

**Independent ChainView audit.** `python3 "$PROBES/observations.py"` imports no reference code. It recursively finds runner snapshot inputs, visits both recovery branches, applies trace patches, validates with offline schema references, joins concrete inputs and indexed outputs, and compares height-indexed MTP from the tip, transactions, name history and `block_times`. It distinguishes an absent counterparty in a sparse view from an in-view contradiction.

| Snapshot context (occurrences; repeats count) | Count | Result |
|---|---:|---|
| Admitting runner case/step | 624 | All passed ABI; no bracket mismatch, MTP decrease/same-height conflict, future funding, confirmed spend of mempool parent, or contradictory in-view spend links. Two referenced spenders were outside the supplied transaction map. **623** failed the stronger MTP feasibility bound. |
| Trace initial/branch states; post-patch states | 6 + 6 | All passed those ordinary checks; all twelve failed MTP feasibility. |
| Uncertain runner case/step | 1 | ABI valid; failed MTP feasibility. |
| Refusing runner case/step | 1,680 | ABI valid, but not a corpus of physically valid observations: 6 bracket mismatches, 4 height inversions, 1 confirmed spend of a mempool parent, 48 forward-confirmed and 27 reverse link discrepancies among other diagnostics. Some are deliberate rejection inputs. Do not waive conditions on positive cases or infer a new defect from every negative. |
| Explicitly malformed ABI controls | 17 | All 17 rejected by the independent Draft 2020-12 validator. |

There were 1,575 distinct snapshot contents before separately checking the 17 malformed controls. Example: `trace-01-mail-offline-revoke.json → initial_chain_state.names["id/alice"].updates[0..1]` gives MTP **1,795,220,000 at both heights 748,000 and 749,000**. In [Namecoin nc28.0 validation](https://github.com/namecoin/namecoin-core/blob/nc28.0/src/validation.cpp#L3953-L3955), each new header time must exceed its parent's MTP. The [median window](https://github.com/namecoin/namecoin-core/blob/nc28.0/src/chain.h#L257-L269) is eleven. After six new headers, six values strictly exceed the earlier median, so the new median is at least one second greater. For full windows, `MTP(b) - MTP(a) >= floor((b-a)/6)` is necessary; here the minimum advance is **166 s**, but the fixture shows zero. No assumption about average block interval is needed. The current linter enforces only nondecrease across heights.

**Recorded network evidence.** The following passed on draft.20:

```sh
python3 conformance/traces-regtest/run_traces_regtest.py --self-check
(cd conformance/traces-regtest && sha256sum -c SHA256SUMS)
(cd conformance/p2a-regtest && sha256sum -c SHA256SUMS)
python3 "$PROBES/wire_evidence.py"
```

Trace checksums 2/2; P2A checksums 3/3; embedded trace artifact hashes **21/21**. Observed traces SHA-256 `11bd8975dbfee98e1a60858a22ec3ae7e13cedf21af73957de26d3ec8d84eb0c`; SPV fixture `f809ee91032f6608dd1c44bed630c5953aba1f4487dfdfe313e710278734c5f9`; P2A result `0a69b978ec299bdb56b4f4b3f48dbb2777025e6b1eb84065adb94b57a3c160b7`. Independent parsing reconstructed each non-witness txid, selected its declared vout, and checked value zero, OP_RETURN, both pushes, magic, action and length: **19/19**, exactly `01..14` excluding `06`. The artifact records 75 action occurrences, with **19 representative raw transactions** in the provenance map; the independent 19/19 result is not 75 separate decodes. Nine recorded traces contain 108 verdicts and four separately labeled offline checks; final tip 1,320. Standalone P2A records parent-alone rejection, package acceptance, both txs seen at the peer before mining and confirmed there. Its 100,000-sat positive output is not the 240/239-sat boundary experiment in the trace suite. These were artifact verifications, not a new two-node mining run.

**Mutation audit.** `python3 tools/mutation_audit.py --target all --mode all --list-sites` found **4,986** sites: verifier 3,596, reference 1,223, adapter 167; per-operator counts match the floor. [Policy controls](mutation_controls.py), run as `python3 "$PROBES/mutation_controls.py"`, found the assignment connective at adapter line 2321, both alternative code literals at verifier line 3048, and a dynamic refusal return at verifier line 4003. The BoolOp selector handles boolean-valued `Assign`/`AnnAssign` heuristically; the claim is not coverage of every Python boolean expression. The portable worker path guards both reference self-tests and verifier meta-tests; the adapter has no portable suite and is excluded.

The controls exercised the audit driver's **actual exit policy** using one synthetic worker result (not a rerun of 4,986 mutants). A green result passed; an elevated site floor refused before dispatch; zero kills refused against the actual 66% portable ref/boundary floor. A timeout followed by a semantic kill on the serial retry passed; a persistent timeout returned 1 with the hard infrastructure error, even with no aggregate CLI percentage set. Local enumeration and those controls are independent of the hosted result. The [signed draft release record](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.20) reports 4,986/4,986 full kills, portable verifier 2,973/3,596 and reference 516/1,223, with zero timeouts. We verified the corresponding completed hosted jobs, not each mutant's execution locally.

## RC tag and supply-chain dry-run

Two **local-only signed tags**, one in each temporary clone, matched all eight SPEC version headers and sixteen schema IDs. For each spelling we updated the cloned normative version strings and URLs, committed, calculated the tree digest, then added **only** the synthetic manifest in a second commit. We verified both local signatures with the host's public signer list. The machine is not the authorized release signer; production `ALLOWED_SIGNERS` was unchanged. No RC tag, synthetic manifest, release, or site was published.

| Local tag | Git commit before manifest | Tagged commit after manifest | Normative SHA-256, identical before and after |
|---|---|---|---|
| `v1.0.0-rc1` | `7f32e319cace5d0b10c9274ea33670dbad2a0b33` | `fe9576eb9b5d350aa9737b585c836030f5fd3ab2` | `040c56f6edf8626f75ed3f4e2ad1bd5ad01c6ab52d119740bd858bbce37878cc` |
| `v1.0.0-rc.1` | `bc75273d0f0d4be8479ecb66c26ca259c912b747` | `86c3399d5b4fd3b3cea5f5f3c8783812507d0644` | `9b0a5cfd98c39c5800d93dc03bc6312395f950ddbe5ca063e0b479a7433c538f` |

In the unmodified draft the same calculation covers 68 tracked paths and yields `e54126a4971dd90d70254e125cd8b5ec2e1379c244c20f29782a1103ff5e77fe`. This is a digest of a specified **subset**, not the Git tree ID. The scope includes `spec/`, `profiles/`, `schemas/`, `registry/`, `conformance/schemas/`, `conformance/traces-regtest/`, `conformance/floor.json` and `vectors/`. It excludes the manifest and top-level `CONFORMANCE.md`, among other files. Versioning the normative files changes the digest; committing the manifest does not. No self-referential Git SHA-1 is needed.

Procedure: `git clone --local` of the pinned checkout; `git checkout --detach e28f381`; version the fixture, `git commit -S`; enumerate via `git ls-files -z` with the above pathspecs, then SHA-256 the UTF-8 concatenation of sorted `path:sha256(file)\n` records. Stage only the fixture manifest, `git commit -S`, `git tag -s <spelling>`, and recompute. Run fresh full and vectors-only `python3 -I tools/speclint.py --require-jsonschema --emit-ndjson <file>`; run the deploy linter from the eight trusted scripts extracted from the fetched main commit, with `SEALLINK_ROOT` pointing to the tagged clone. All six outputs had the same draft digest and row count. The version and parity shell bodies came from the pinned YAML `run:` steps, executed with `bash -euo pipefail`; only the absolute temporary NDJSON pathname was redirected into private scratch. Each negative changed a single control field relative to the matching manifest. See the exact per-tag diagnostics in [the transcript](verification.txt).

| Control on manifest vs freshly emitted Python | Release, rc1 / rc.1 | Deploy, rc1 / rc.1 |
|---|---|---|
| Exact hash/count for both declared implementations | 0 / 0 | 0 / 0 |
| Manifest absent | 1 / 1 | 1 / 1 |
| Wrong normative tree digest | 1 / 1 | 1 / 1 |
| Go digest wrong; Rust unchanged | 1 / 1 | 1 / 1 |
| Rust digest wrong; Go unchanged | 1 / 1 | 1 / 1 |
| Go count 2,856; Rust unchanged | 1 / 1 | 1 / 1 |
| Rust count 2,856; Go unchanged | 1 / 1 | 1 / 1 |
| Go `repo_commit` omitted | 1 / 1 | **0 / 0** |

Exit 0 means accepted; 1 means refused. Both predicates also check the suite digest map and observed-traces file digest. The tested RC spellings both take the non-draft path. The comparison is between a **declared** Go/Rust result and fresh Python, not between three programs executed by these workflows. It therefore fails closed on a declared mismatch but cannot independently detect a false declaration about an implementation's real output. The positive controls establish the predicate is satisfiable, not that dual-implementation qualification happened.

This was a gate simulation, not a green release rehearsal of every job. Indeed the version-only `rc1` clone's unchanged historical trace artifact **failed** the workflow's subsequent offline `--self-check` because its embedded artifact hashes still point at draft schemas/registry. A real cut needs genuine regenerated evidence after versioning and before the independent manifest, not relabeled draft hashes. The draft's own self-check passed.

## Public archive checks

Public GETs from this host on 2026-12-04 starting at 17:21:48 UTC. For the site the URL pattern was `https://seallink.org/releases/<tag>/seallink-spec-<tag>.<ext>`; for GitHub it was `https://github.com/relux-works/seallink-spec/releases/download/<tag>/seallink-spec-<tag>.<ext>`. Hashes below are SHA-256 of the response **body**, after redirects, without HTML normalization.

| File | Body bytes | Site and GitHub SHA-256 | curl site/GitHub | urllib site/GitHub |
|---|---:|---|---|---|
| draft.20 Markdown | 1,425,974 | `91a5ad385e17183cf82d1fef684407c5bbfea63fb23ad7fa2386da83743b553a` | 200/200, equal | 200/200, equal* |
| draft.20 HTML | 1,958,056 | `e4fc912fcd766b5cb844c053a27aaeb1046c3dbaef87d46984c2febd221fd311` | 200/200, equal | 200/200, equal* |
| draft.19 Markdown | 1,325,925 | `fbd4d8a018cae8069f424a44129866ed76628060569207e076be37b3e75a4aed` | 200/200, equal | 200/200, equal* |
| draft.19 HTML | 1,825,689 | `193c00a2cc646bb2706ded154c84ec05e58750b9562935ae09792831c8d87a99` | 200/200, equal | 200/200, equal* |

\* Default `urllib.request.urlopen` received **403** for site URLs, although it received the GitHub assets with 200. A second public GET using an identifying `SealLink-Standards-Audit/1.0 (Python urllib; public release verification)` User-Agent returned 200 and the same bytes from the site. No authentication was used. This is a client-dependent availability observation, not an HTML hash mismatch. No CDN injection appeared in the successful HTML samples. The draft.19 Markdown hash matches the supplied historical pin, and each archived format matches its corresponding GitHub asset today. These observations cannot establish immutability for all past times, future deployments, or other CDN edges.

For each URL, the measurement used the equivalent of:

```sh
curl -fsSL --retry 2 --max-time 50 -o body -w '%{http_code} %{content_type}\n' "$url"
sha256sum body
```

```python
from hashlib import sha256
from urllib.request import Request, urlopen
# First request used urlopen(url) directly; repeat site GET with an explicit identity.
request = Request(url, headers={"User-Agent": "SealLink-Standards-Audit/1.0 (Python urllib; public release verification)"})
with urlopen(request, timeout=50) as response:
    body = response.read()
    print(response.status, response.headers["Content-Type"], len(body), sha256(body).hexdigest())
```

The [site root](https://seallink.org/) and [GitHub release page](https://github.com/relux-works/seallink-spec/releases/tag/v1.0.0-draft.20) returned 200 with curl. The [decisions index](https://seallink.org/decisions/) returned 200, contained a visible `v1.0.0-draft.20` badge and linked the exact [ADR-021 HTML](https://seallink.org/decisions/ADR-021-self-describing-0x13-and-0x0c-recovery.html); the target returned 200 with the 82/78-byte recovery title. The [versioned ChainView ABI](https://seallink.org/releases/v1.0.0-draft.20/conformance/schemas/chainview.schema.json) returned **200**, `application/schema+json; charset=utf-8`, valid JSON with its exact versioned `$id`, and SHA-256 `b15f22b54d26fc01b9e82d4b864ce83ef438e58afd89cad1f48ea4bb0232a057`, identical to the tagged file.

**Next freeze review:** settle the portable row contract and repair the physical positive fixtures first. Freeze those inputs, run the real Go/Rust and version-bound regtest qualification, and compare the retained outputs. The passing wire, archive and cycle-free gate results need not be redesigned.
