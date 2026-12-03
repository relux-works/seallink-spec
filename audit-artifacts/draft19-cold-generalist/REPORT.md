# SealLink v1.0.0-draft.19 pre-freeze audit

**NO-GO for `v1.0.0-rc1`, even with two fully conformant implementations.** The wire limits prevent a supported authority from revoking records. The prose and a vector disagree on permanent log closure. Tier-2 cannot express a permitted registration history. A self-referential release check independently blocks RC publication.

| Severity | Count | Effect |
| --- | ---: | --- |
| BLOCKER | 4 | Three protocol defects and one RC release workflow defect |
| HIGH | 7 | Backup retention, gossip lineage, contradictory positive fixtures, deployment provenance, historical and current downloads, and hosted gate reliability |
| MEDIUM | 2 | Portability of the mutation oracle and enforcement of its recorded floors |
| LOW | 0 | No additional finding meets the pre-freeze scope |

**Audited object.** Signed tag `v1.0.0-draft.19`, tag object `2ae07f086491f7561988b8301bedc9840c2656a4`, commit `fe8cc226fa1f4105bb15206e7299936c70227b0c`, tree `efbe61b3b3217a58894163782efe01b04629dc6e`. The signed tag and its target commit both verified as `ivan@relux.works`. File and line references below use this commit. No earlier audit report or independent implementation supplied an oracle for this review. The tagged records serve as evidence and the prescribed Go/Rust gate remains a separate obligation. [Tag verification](logs/base.log) · [Tagged source](https://github.com/relux-works/seallink-spec/tree/fe8cc226fa1f4105bb15206e7299936c70227b0c)

## BLOCKER

### B1. A valid 32-of-32 authority cannot end a subject or revoke a log entry

A role can publish a compact hash of a BIP-340 policy with up to 32 keys. A 32-of-32 envelope must repeat 32 public keys in its signing policy and in its signature entries, alongside 32 signatures. The hex text alone occupies `32 × (64 + 64 + 128) = 8,192` bytes. Every permissible JSON encoding also needs field names, delimiters and a payload. Exactly three signed object types cap the *whole* envelope at 8,192 bytes. `spec/SPEC-01-wire-and-crypto.md:113`, `spec/SPEC-01-wire-and-crypto.md:122`, `spec/SPEC-01-wire-and-crypto.md:124`, `spec/SPEC-01-wire-and-crypto.md:125`, `spec/SPEC-03-identity-and-custody.md:35`, `schemas/common.schema.json:568`, `schemas/common.schema.json:640`, `schemas/common.schema.json:667`.

| Ordinary object | 1-of-1 | 32-of-32 | Registry cap | Reference wire verdict at 32 |
| --- | ---: | ---: | ---: | --- |
| Subject end | 1,118 B | 11,815 B | 8,192 B | `WIRE_SIZE` |
| Log revocation | 1,046 B | 11,743 B | 8,192 B | `WIRE_SIZE` |
| Log reinstatement | 1,143 B | 11,840 B | 8,192 B | `WIRE_SIZE` |
| Log checkpoint | 1,551 B | 12,248 B | 16,384 B | Accept |

Every row passed schema validation and BIP-340 verification against its expected policy. The role can publish a checkpoint but cannot serialize its targeted denial or reinstatement. A subject's designated end authority faces the same constraint on its terminal status record. An owner-authorized role rotation is a separate custody operation. `registry/object-types.json:209`, `registry/object-types.json:396`, `registry/object-types.json:407`, `registry/object-types.json:418`, `spec/SPEC-04-origin-and-guardianship.md:45`, `spec/SPEC-04-origin-and-guardianship.md:47`, `spec/SPEC-05-contracts-and-credentials.md:194`, `tools/seallink_verifier.py:1856`.

**Fix.** Raise the three registered limits to accommodate a full ordinary 32-of-32 envelope with its legal role pin. Derive the limit against the largest mandatory payload and test the exact boundary. Keep a genuinely signed case for each record and a same-authority checkpoint control. [Runnable measurement](poc_threshold_budget.py) · [Measured sizes](logs/poc_threshold_budget.log)

### B2. Mode 3 gives two durable answers for an unchanged denial record

SPEC-05 permits zero state transitions for a key in a checkpoint. For two adjacent checkpoints, its Mode 3 clause (3c) nevertheless says to close the log if the newer state sequence differs from `old + 1` or the previous-record pointer differs from the old record address. Clause (3b) explicitly distinguishes identical from substituted content at equal sequence. The change-of-content condition appears in (3d), but is absent from (3c). Successful fraud verification durably closes the entire log, including its acts, releases and credentials. `spec/SPEC-05-contracts-and-credentials.md:160`, `spec/SPEC-05-contracts-and-credentials.md:203`, `spec/SPEC-05-contracts-and-credentials.md:208`.

The published rotation case supplies valid included SMT proofs at checkpoints **4 and 5**. Both authenticate the same canonical record, with `state_seq = 2`. Literal (3c) is true. The vector requires `REFUSE / CHAIN_FRAME_INVALID`, and the verifier only applies the arithmetic when the content addresses differ. Fresh live Trace 07 also exercises this unchanged-record case. Two implementations can follow different normative artifacts and permanently disagree. `vectors/security-conformance.json:761093`, `tools/seallink_verifier.py:9879`, `tools/seallink_verifier.py:9897`, `tools/seallink_verifier.py:9908`, `spec/SPEC-00-architecture.md:113`.

**Fix.** Specify that an unchanged included record performs zero transitions and cannot establish Mode 3 fraud. Apply sequence and predecessor requirements to a changed record, retain ancestry and proof verification, and assert the journal remains unmodified in the unchanged case. [Published-proof check](poc_log_state.py) · [Observed record and sequences](logs/poc_log_state.log)

### B3. Tier-2 cannot represent part of the legacy registration history it promises to accept

The artifact profile permits a foreign registrar's consensus-valid legacy `NAME_NEW` spend to produce a native SegWit `NAME_FIRSTUPDATE` output. The registration is non-authorizing. In the same profile, every update proof must carry a transaction with marker `00 01` and authenticate the coinbase witness commitment. The closed schema requires both witness-tree branches. The reference permits a witnessless registrar transaction but rejects every coinbase without the commitment. `profiles/PROFILE-artifact-v1.md:67`, `profiles/PROFILE-artifact-v1.md:73`, `profiles/PROFILE-artifact-v1.md:75`, `profiles/PROFILE-artifact-v1.md:78`, `profiles/PROFILE-artifact-v1.md:81`, `schemas/profile-artifact.schema.json:58`, `schemas/profile-artifact.schema.json:137`, `tools/seallink_ref.py:4007`, `tools/seallink_ref.py:4078`, `tools/seallink_ref.py:4167`.

The tagged positive legacy self-test confirms the disagreement about the marker. Its transaction has no witness. Its fixture builder always supplies a coinbase witness commitment here. At consensus level an all-witnessless block may omit that commitment entirely. Ordinary legacy inputs can create a native SegWit output. For such a registration block, a presenter cannot supply the committed witness root the verifier demands. Subsequent clean owner updates cannot fill the missing first page. This is a proof-format result. The live run separately verified the supported mined SegWit path. `tools/seallink_ref.py:5838`, `tools/seallink_ref.py:5843`, `tools/seallink_ref.py:6765`. [Namecoin nc28.0 validation.cpp, lines 4059–4104](https://github.com/namecoin/namecoin-core/blob/a08218ef2d44b81c53d25c399898e59271f4b642/src/validation.cpp#L4059-L4104) · [BIP 141 commitment structure](https://bips.dev/141/#commitment-structure)

**Fix.** Define a closed proof alternative for a witnessless, non-self-funded legacy first registration. Authenticate the txid Merkle inclusion, exact spent registration commitment and native destination script. Keep the registration non-authorizing and keep witness authentication mandatory wherever authority is derived from a witness. Align the marker rule and add both commitment-present and commitment-absent registration cases. [Existing reference self-test observation](poc_tier2_witness.py) · [Result](logs/poc_tier2_witness.log)

### B4. The RC evidence manifest must contain the Git ID of the commit that contains it

Release checks out the peeled tag commit, reads tracked `conformance/independent-verification.json` in that checkout and requires its `commit` field to equal the peeled commit. A Git commit contains the ID of its root tree. Editing the manifest changes its blob, its tree and the commit ID. Writing the previously computed ID back into the file produces a new commit. The audit check independently hashes the Git objects and verifies the resulting commit IDs with `git hash-object`. Satisfying this by finding a cryptographic fixed point is impractical. Draft tags skip this branch. `.github/workflows/release.yml:42`, `.github/workflows/release.yml:68`, `.github/workflows/release.yml:73`, `.github/workflows/release.yml:77`. [Git object model](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects)

The check also accepts two status strings and hashes of the nine **inputs** as the implementation evidence. The signed tag authenticates the release signer's statement. The workflow does not verify independent implementation signatures, implementation revisions, output digests, counts, or live trace artifacts. The normative gate asks for byte-identical NDJSON, but the listed clean-room sources specify input runners and outcomes without defining a common NDJSON record projection and ordering for all nine suites. The existing runner schema covers two input documents. `.github/workflows/release.yml:79`, `.github/workflows/release.yml:83`, `CONFORMANCE.md:64`, `OPEN-QUESTIONS.md:21`, `schemas/runner-contract.schema.json:5`, `vectors/RUNNERS.md:247`, `vectors/RUNNERS.md:254`.

**Fix.** First identify the immutable candidate commit. Each implementation can then sign a detached attestation over that commit, its own source revision, input hashes, case counts, canonical output digest and live trace-evidence digest. Have the release job verify both attestations and equal output digests. Specify suite order, record fields and serialization, including final newline, and publish a small golden output. Exercise the non-draft gate on a disposable candidate. [Git and workflow check](poc_release_contract.py) · [Observed commit sequence](logs/poc_release_contract.log)

## HIGH

### H1. The documented minimum backup omits the genesis binding required by cold recovery

SPEC-04 says a subject at `B3` needs only its origin and current binding JSON. The runner contract also requires `name_binding`, the initial `B1` preimage, and its anchor txid. The verifier unconditionally validates a sequence-1 object and compares its hash with the original `0x0c`. The positive `B3` fixture silently retains `B1` while dropping `B2`. On the same chain, origin, txids and current `B3`, omitting just the `B1` JSON changes `ADMIT_AUTONOMOUS` to `REFUSE / ORIGIN_BINDING_INVALID`. The `0x0c` commitment itself carries a digest. A custodian relying on the shorter inventory must obtain or reconstruct the exact preimage to use this verifier. `spec/SPEC-04-origin-and-guardianship.md:61`, `spec/SPEC-04-origin-and-guardianship.md:248`, `vectors/RUNNERS.md:89`, `vectors/RUNNERS.md:91`, `tools/seallink_verifier.py:5215`, `tools/seallink_verifier.py:5232`, `tools/build_draft19_suite.py:655`, `vectors/security-conformance.json:1325368`.

**Fix.** Specify a permanent backup containing the origin with its anchor, initial binding with its anchor, and the active binding with the required chain evidence. Intermediate voluntary bindings remain discardable. If two JSON bodies are a protocol requirement, specify and test an authenticated reconstruction of `B1` first. [Backup inventory replay](poc_binding_retention.py) · [Both outcomes](logs/poc_binding_retention.log)

### H2. Gatekeeper compares gossip sequence numbers across unauthenticated log lineages

A signed provisional revocation names a specific `log_id`. The ID commits to its genesis outpoint and any predecessor. Two roots can share an actor, role and denial key yet have independent state sequences. SPEC-05 explicitly requires log pinning for this situation. The artifact profile allows a fresh, strictly newer state to supersede a provisional veto. Its comparison omits the relationship between the originating log and the head. `schemas/log.schema.json:260`, `spec/SPEC-05-contracts-and-credentials.md:153`, `spec/SPEC-05-contracts-and-credentials.md:158`, `spec/SPEC-05-contracts-and-credentials.md:195`, `profiles/PROFILE-artifact-v1.md:30`.

With reinstatement enabled, the reference discards the signed `log_id` when deferring the veto. It indexes verified heads and looks them up by only role, actor and denial key, even though authenticated lineage IDs are available during SMT verification. A higher integer from a separate root therefore qualifies as supersession without establishing a newer record in the originating history. The published equal-sequence case verifies the numeric boundary within its example. The field-flow check inspects all four head writes and the final lookup. `tools/seallink_verifier.py:10479`, `tools/seallink_verifier.py:10547`, `tools/seallink_verifier.py:10636`, `tools/seallink_verifier.py:10655`, `tools/seallink_verifier.py:10671`, `tools/seallink_verifier.py:10792`, `tools/seallink_verifier.py:10796`, `vectors/security-conformance.json:1593323`.

**Fix.** Retain the signed log identifier with each pending veto. Permit a head to supersede it only when the head's authenticated current or predecessor lineage includes that log and the state is strictly newer. Specify how policy handles out-of-lineage gossip and cover both independent roots and a real handover. [Field-flow check](poc_gossip_scope.py) · [Evidence](logs/poc_gossip_scope.log)

### H3. Five positive ChainViews contain contradictory confirmed spends

Among **473** top-level positive security cases with a chain, five contain **six** outputs whose `spent_by_txid` names a present, confirmed transaction with a nonempty input list that does not consume the output. The physical-consistency gate enforces chronology and double spending on forward inputs. It accepts these incompatible reverse edges. `conformance/schemas/chainview.schema.json:199`, `tools/speclint.py:1919`, `tools/speclint.py:1928`, `tools/speclint.py:2037`, `tools/nc_rpc_adapter.py:1161`, `decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md:29`.

| Positive fixture | Source in `vectors/security-conformance.json` | Conflicting edges |
| --- | ---: | ---: |
| Contract-arbiter termination | 829057 | 2 |
| Confirmed height zero | 1128450 | 1 |
| Unconsented voluntary rebind | 1305942 | 1 |
| Guardian activation missing pending input | 1409397 | 1 |
| Guardian cancellation with wrong input | 1483791 | 1 |

In the height-zero case an output at height **749,981** claims a spender at height **1**. Independently, that spender's actual listed input spends a synthetic mainnet-genesis coinbase output. Namecoin skips connection of genesis transactions, making its coinbase unspendable. This positive observation cannot come from the specified node. Independent implementations can match it only as a synthetic runner case or by tolerating contradictions in their input adapter. `tools/build_draft17_suite.py:1583`, `tools/build_draft17_suite.py:1587`, `tools/build_draft17_suite.py:1589`. [Namecoin nc28.0 genesis connection](https://github.com/namecoin/namecoin-core/blob/a08218ef2d44b81c53d25c399898e59271f4b642/src/validation.cpp#L2562-L2567)

**Fix.** When both ends are present and the spender has its complete input list, reconcile the edge in both directions and check heights. Repair the producers and regenerate the five cases. Exercise height-zero handling with an observable genesis fact that requires no genesis spend. [Read-only corpus scan](poc_chainview.py) · [Exact outpoints and heights](logs/poc_chainview.log)

### H4. Site deployment drops the commit pinned by the release gate

The publish job checks out `needs.lint.outputs.tag_commit` and declares `lint` as a direct dependency. The subsequent `deploy_site` job reads the same expression but declares only `publish` as a dependency. GitHub's `needs` context includes only direct job dependencies. The reusable site workflow fetches the tag again and tests commit equality only when its input is nonempty. Signature and embedded-tag-name checks still run. They do not establish that the resolved commit is the exact object used to publish the release. The second Release attempt completed deployment. Its build log records the correct version name and an empty `INPUT_TAG_COMMIT`, confirming that this comparison was skipped in production. `.github/workflows/release.yml:186`, `.github/workflows/release.yml:194`, `.github/workflows/release.yml:264`, `.github/workflows/release.yml:271`, `.github/workflows/deploy-site.yml:79`, `.github/workflows/deploy-site.yml:85`, `.github/workflows/deploy-site.yml:90`, `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:34`. [GitHub job dependency context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#needs-context)

**Fix.** Declare `needs: [lint, publish]` or forward the verified SHA through a declared `publish` output. Require a nonempty commit on the reusable release-to-deploy call and compare it to the peeled tag before building. [Workflow dependency check](poc_release_contract.py) · [Extracted dependency](logs/poc_release_contract.log) · [Actual deploy inputs](logs/deployment-input.log)

### H5. A successful archive build replaces historical Markdown and omits historical HTML

Using the signed draft.18 archive and the draft.19 site builder, the public build entry point exited successfully with 185 files and one archived version. Its historical Markdown SHA-256 was `ec636a2d13a834e09a456f7f98e1e389dc8c822d94b31267b967f49e77f01fb0`. The actual published draft.18 asset has `4650ef1987c6efc1362dd91e29d99c67ae6d97d16d29998a803cf6c80b8f275a`. The archive also omitted the HTML and its checksum. The archiver invokes the current Markdown builder on historical input, then calls `_page` outside its defining scope. Its broad exception handler swallows the resulting `NameError`. The archive is counted as successful if schemas were extracted. These paths receive a one-year immutable cache directive. `tools/build_site.py:840`, `tools/build_site.py:854`, `tools/build_site.py:867`, `tools/build_site.py:931`, `tools/build_site.py:1003`, `tools/build_site.py:1664`, `.github/workflows/deploy-site.yml:139`.

After the successful draft.19 deployment, the public draft.18 Markdown endpoint served the rebuilt digest and its HTML endpoint returned HTTP 404. [Public observations](logs/public-site-observation.json)

**Fix.** Copy the original standalone bytes and verify them against release-authenticated digests before publishing. Make every required asset and checksum a build postcondition. An HTML render exception must fail the build. [Reproduction](poc_archive.py) · [Computed and published digests](logs/poc_archive.log) · [GitHub asset metadata](logs/published-draft18-assets.json) · [Public build result](logs/archived-site-build.log)

### H6. The hosted vectors-only gate produced different timeout failures on identical source

The first attempts of both hosted workflows ran against the audited commit. The full three-file gate killed **3,955/3,955** on each run. The four vectors-only modes totaled **2,672/2,699** in each run, with different failing modes. Per-mode floors control publication.

| Pinned run, attempt 1 | Failing vectors-only mode | Observed | Required | Failure evidence |
| --- | --- | ---: | ---: | --- |
| CI `47115690853` | Logic | 633/641 (98.8%) | 99.3% | 8 timeouts, 0 exceptions |
| Release `47115707636` | Boundary | 351/357 (98.3%) | 99.5% | 6 timeouts, 0 exceptions. Publish and deploy skipped |

The companion mode passed in the other run. A timeout leaves an unknown semantic result. The recorded jobs establish a failed qualification, without establishing that each timed-out mutant survives a completed oracle. ADR-038's quoted `2677/2699` is a different measurement. The local full-suite pass does not supersede these job results. `.github/workflows/ci.yml:96`, `.github/workflows/release.yml:163`, `.github/workflows/release.yml:181`, `.github/workflows/release.yml:186`, `tools/mutation_audit.py:1142`, `tools/mutation_audit.py:1272`, `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:31`. [CI job](https://github.com/relux-works/seallink-spec/actions/runs/47115690853/job/144285950465) · [Release job](https://github.com/relux-works/seallink-spec/actions/runs/47115707636/job/144289531586)

On attempt 2, CI logic again failed, at **632/641 (98.6%)** with nine timeouts. Its effective four-mode total was **2,671/2,699**. The Release boundary retry passed at **356/357 (99.7%)** with zero timeouts, giving **2,677/2,699** for the release. The publish and deployment jobs then succeeded. Both workflows ran on the same signed commit. The successful draft release skipped the RC-only manifest check in B4. [Second-attempt job logs and conclusions](logs/hosted-latest.json) · [CI retry](https://github.com/relux-works/seallink-spec/actions/runs/47115690853/job/144314315865) · [Release retry](https://github.com/relux-works/seallink-spec/actions/runs/47115707636/job/144314334963)

**Fix.** Give inconclusive sites a bounded serial retry with enough wall time or reduce worker contention. Keep the existing floors and retain initial and retried per-site results alongside the release. [Offline evidence checker and optional hosted refresh](poc_hosted_gates.py) · [Per-mode totals](logs/poc_hosted_gates.log) · [Exact job IDs and result lines](logs/hosted-gates.json)

### H7. The live draft.19 HTML download fails its published checksum for one of two clients

After the successful release deployment, Python urllib and curl fetched the same versioned HTML URL with the same user-agent string. Curl received the published **1,825,689** bytes and SHA-256 `193c00a2cc646bb2706ded154c84ec05e58750b9562935ae09792831c8d87a99`. Urllib received **1,826,056** bytes with SHA-256 `dd8494dbdc9b5a35fa2a58f91547d2508986de5518a97f5fe156de365bde9f3c`. The live checksum sidecar identifies the former. Removing a single **367-byte Cloudflare Insights script line** from the latter reproduces the exact published digest. Both clients retrieved release content from the public site. The local HTML and GitHub Release asset match each other. `tools/build_site.py:1217`, `tools/build_site.py:1219`, `tools/build_site.py:1534`, `tools/build_site.py:1664`, `.github/workflows/release.yml:210`, `.github/workflows/deploy-site.yml:175`.

**Fix.** Serve archive downloads from a route or host that returns the original bytes without HTML injection. Verify the digest from the public URL and its sidecar after deployment. Make this check cover both release formats and previous versions before assigning immutable caching. [HTTP comparison](poc_published_assets.py) · [Measured responses](logs/public-site-observation.json) · [Digest verification](logs/poc_published_assets.log) · [Cloudflare Pages Web Analytics](https://developers.cloudflare.com/pages/how-to/web-analytics/)

## MEDIUM

### M1. The vectors-only mutation score includes a Python-specific test oracle

The verifier vectors-only path skips `sv.self_test()` but still calls `execute_traces_and_matrix`. That function invokes `run_verifier_mutation_tests` and propagates its errors to the outer mutation score. The helper temporarily replaces Python reference methods and tests expectations about the altered implementation. The normal vectors-only log explicitly reports **10/10** built-in mutations. Independent implementations can replay the JSON cases, but these additional Python assertions are absent from the portable input contract. The contribution of these assertions to the final kill count is unmeasured. `tools/mutation_audit.py:1073`, `tools/mutation_audit.py:1077`, `tools/mutation_audit.py:1079`, `tools/speclint.py:650`, `tools/build_security_suite.py:2207`, `tools/build_security_suite.py:2229`, `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:31`.

**Fix.** Pass an explicit oracle mode through the shared runner and omit the monkeypatch tests in the vectors-only subprocess and its baseline. Rerun the four modes and report the portable count produced by that configuration. [Oracle inspection](poc_mutation_contract.py) · [Vectors-only baseline](logs/vectors-only.log)

### M2. Recorded kill-rate floors are disconnected from the enforcing tool

The floor file carries per-file full rates, per-mode vectors-only rates, a verifier aggregate and a reference aggregate. The mutator reads `mutation_min_sites`, but its final acceptance compares the measured percentage only with the CLI `--min-kill-pct` value. CI and Release duplicate today's verifier thresholds in YAML. Editing a recorded percentage alone has no effect on those jobs, and current CI has no vectors-only reference job for the recorded 24% reference floor. Current full and per-mode checks do run. `conformance/floor.json:44`, `conformance/floor.json:50`, `conformance/floor.json:58`, `tools/mutation_audit.py:154`, `tools/mutation_audit.py:1323`, `tools/mutation_audit.py:1494`, `.github/workflows/ci.yml:95`, `.github/workflows/ci.yml:117`, `.github/workflows/release.yml:157`, `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:32`.

**Fix.** Resolve the effective rate from the floor file for each mode and target and enforce the applicable aggregate on the combined results. Give observational thresholds an explicit status, or execute their jobs. Test that raising a configured floor changes gate behavior. [Configuration inspection](poc_mutation_contract.py) · [Result](logs/poc_mutation_contract.log)

## Clean and verified domains

The following results passed for the tagged inputs and the fresh regtest observations. The relevant exceptions appear alongside them.

| Domain | Result and evidence |
| --- | --- |
| Governance and wire inventory | 8 core specifications and 3 normative profiles, 123 rule IDs, 39 registered types, 90/90 refusal codes exercised, 10 normative registries, 15 top-level schemas plus ChainView. The runner schema has 15 matrix branches and 43 security branches, each with closed typed inputs. They share some names, yielding 45 distinct labels. All 38 ADR numbers are present, all 281 relative link paths in them resolve, and all 62 rule IDs named in them occur in the normative documents. `OQ-010` through `OQ-015` record the decisions on LAG, S, K, tip-age, override delay and recovery delay. `spec/SPEC-00-architecture.md:111`, `OPEN-QUESTIONS.md:29`, `OPEN-QUESTIONS.md:34`, `tools/speclint.py:1630`. |
| Namecoin, Profile W and grant funding | Fresh traces exercised cold observation, re-registration, transfer authorship, a mid-read tip change, P2WSH branch/CSV custody, single-use spends and a `0x02` batch. The sibling-linkage vectors refuse same-height funding and accept funding one block earlier. The standalone two-node P2A check also passed. Node B saw both package transactions before mining and both in the block. `spec/SPEC-02-ledger-and-names.md:109`, `spec/SPEC-02-ledger-and-names.md:199`, `spec/SPEC-02-ledger-and-names.md:201`, `tools/build_draft17_mut_suite.py:1405`. H3 concerns the synthetic evidence. |
| Origin, rebind and guardians | The 82-byte `0x13` layout, a registration vout above 65,535, explicit missing-registration evidence, `0x0c` recovery with `0x10` cancellation, State 4 persistence, and durable `halted` to `vacant` to reappointment have executable coverage. A separately constructed eight-slot ward grant with 32 distinct test keys per slot verified all **256** signatures and occupied **73,483/131,072 bytes**. That result measures wire and signature capacity. The live guardian trace exercised the custody transition. `spec/SPEC-02-ledger-and-names.md:224`, `spec/SPEC-04-origin-and-guardianship.md:71`, `spec/SPEC-04-origin-and-guardianship.md:128`, `spec/SPEC-04-origin-and-guardianship.md:177`, `vectors/RUNNERS.md:255`, `vectors/security-conformance.json:1326945`. B1 and H1 concern other custody operations. |
| Log checkpoints and compromises | Vectors cover `seq = 4096/4097`, correct and incorrect `TrustedEpochAnchor`, non-adjacent Mode 2/3 proof windows, and Mode 4 raw successor bytes and post-terminal `L1_zombie`. Trace 08 exercised a `0x0b` content-key break preserving the `0x14` spine and a `role="log_seal"` break freezing the eligible head. Trace 09 exercised authenticated log handover. `spec/SPEC-05-contracts-and-credentials.md:155`, `spec/SPEC-05-contracts-and-credentials.md:199`, `spec/SPEC-05-contracts-and-credentials.md:205`, `vectors/security-conformance.json:1314303`, `vectors/security-conformance.json:1318963`, `vectors/security-conformance.json:1320559`, `vectors/security-conformance.json:1321167`. B2 and H2 cover the outstanding state semantics. |
| Authentication and hardware | The pinned `sets.auth` path, dormant-policy collisions, native-client origin allowlist present/absent, WebAuthn UP/UV and canonical CBOR nesting at 16 versus 17 are exercised. Crypto/logic and verifier checks include BIP-340, Ed25519, P-256, SSHSIG, FIDO2, sparse Merkle proofs and Restricted JCS. Fresh Trace 08 also exercised positive UV and missing presence. `spec/SPEC-01-wire-and-crypto.md:88`, `spec/SPEC-03-identity-and-custody.md:179`, `vectors/security-conformance.json:998930`, `vectors/security-conformance.json:999570`, `vectors/security-conformance.json:1024890`, `vectors/security-conformance.json:1095042`, `vectors/security-conformance.json:1096248`. |
| Sessions, journals, mail and agent profiles | Attended recovery burns unsettled single-use state. Cutoff equality and the earlier-time refusal are exercised. Session replay, separate-process cached retries, quota rollback, the mail MIME binding and refusal to downgrade ward agent quorum are represented in the suites. Live Traces 01–04 exercised the corresponding stateful flows. `spec/SPEC-06-grants-and-delegation.md:179`, `spec/SPEC-06-grants-and-delegation.md:209`, `spec/SPEC-06-grants-and-delegation.md:213`, `profiles/PROFILE-mail-v1.md:72`, `profiles/PROFILE-agent-v1.md:86`, `vectors/security-conformance.json:384526`, `vectors/security-conformance.json:1359199`. |
| Federation and migration | The tested disclosure paths bind the local `policy.trust_root_pin`, executor and exact `seallink-pii-disclosure/1` field digest. The corpus exercises matching and mismatching disclosure fields and a foreign self-issued grant. Cooperative migration stages and activates the source/destination label, and fresh Trace 09 refused the wrong label. `spec/SPEC-07-services-and-portability.md:36`, `spec/SPEC-07-services-and-portability.md:40`, `spec/SPEC-07-services-and-portability.md:57`, `spec/SPEC-07-services-and-portability.md:75`, `vectors/security-conformance.json:1294356`, `vectors/security-conformance.json:1335788`, `vectors/security-conformance.json:1336549`. |
| Tier-2 and artifact profile | Fresh Trace 07 validated **11** mined headers, **4** chained name steps, two-page pagination, AuxPoW and cold P2WSH rotation. The default tip-age boundary and stale `5,401 s` case are covered. The post-activation retarget ancestor, parent AuxPoW flag prohibition and strict parent chain-ID exclusion agree with the inspected upstream code. `profiles/PROFILE-artifact-v1.md:70`, `profiles/PROFILE-artifact-v1.md:97`, `profiles/PROFILE-artifact-v1.md:101`, `tools/seallink_ref.py:4217`, `tools/seallink_ref.py:4395`, `vectors/security-conformance.json:1343677`. B3 addresses the unrepresentable legacy path. |
| Determinism and signed artifacts | Restricted-JCS/schema lint and the adapter self-test passed. Regeneration under `PYTHONHASHSEED=1` and `42` reproduced all nine tagged vector files. Two current Markdown builds produced identical **1,325,925** bytes, SHA-256 `fbd4d8a018cae8069f424a44129866ed76628060569207e076be37b3e75a4aed`. The current-only site built 144 files. The published Markdown, HTML and their two checksum sidecars all matched the local bytes. The two committed regtest checksum manifests verified. H4, H5 and H7 cover deployment, historical files and public HTML delivery. |

[Lint counts](logs/speclint.log) · [Adapter self-test](logs/adapter.log) · [Regeneration](logs/vector-regeneration.log) · [Bundle](logs/bundle.log) · [Published draft.19 asset comparison](logs/published-current-check.log) · [Site](logs/site-build.log) · [Publisher-staged lint](logs/staged-publisher-lint.log) · [Regtest checksums](logs/evidence-checksums.log) · [Namecoin source and binary hashes](logs/upstream.log)

### Live evidence and boundaries of the verdict

The fresh run used two new, loopback-only Namecoin 28.0 nodes. Node B was read-only with its RPC whitelist enforced. All nine traces passed with **94 recorded scenario results** in **1,295.65 s**, reaching height **1,147**. The runner counted **67 matching outputs**. Seventeen of the nineteen representative transaction IDs differ from those in the tagged report. Both the tagged and fresh reports contain one confirmed raw transaction example for each of the **19 non-reserved action bytes**. An independent standard-library parser stripped the witnesses, recomputed the transaction IDs, located the recorded vouts and read all 19 action bytes from the actual scripts. The downloaded Namecoin archive digest matched two Guix builder manifests before macOS ad-hoc signing of the extracted binaries. `conformance/traces-regtest/run_traces_regtest.py:6095`, `conformance/traces-regtest/run_traces_regtest.py:6128`, `conformance/traces-regtest/run_traces_regtest.py:6160`, `conformance/traces-regtest/run_traces_regtest.py:6222`. [Live report](logs/live-traces.json) · [Mined SPV fixture](logs/trace-07-tier2-spv-fixture.json) · [Independent byte check](poc_regtest_evidence.py) · [Results](logs/poc_regtest_evidence.log) · [P2A peer control](logs/live-package.json)

Local fixture execution reported 329 crypto/logic checks, 2,522 verifier evaluations and 15,852 JSON Schema checks. The hosted mutation results above come from their original job logs. Local work also enumerated all 3,955 mutation sites. Mainnet operational qualification and independent Go/Rust outputs were outside this reference audit. [Local mutation inventory](logs/mutation-sites.log) · [Hosted results](logs/hosted-gates.json) · [Namecoin retarget implementation](https://github.com/namecoin/namecoin-core/blob/a08218ef2d44b81c53d25c399898e59271f4b642/src/pow.cpp#L47-L59) · [Namecoin parent checks](https://github.com/namecoin/namecoin-core/blob/a08218ef2d44b81c53d25c399898e59271f4b642/src/validation.cpp#L1994-L2006)

## Reproduce

The scripts locate the repository from their own paths. The published-asset checker reads preserved measurements by default and takes fresh HTTPS measurements with `--fetch`. From the audit branch root, use Python 3.12 with the tagged hash-pinned dependencies. The archive check needs the signed historical `v1.0.0-draft.18` tag in the clone. The default hosted checker reads the preserved data. Its `--fetch` and `--fetch-retries` options retrieve the pinned first and second GitHub attempts using an authenticated `gh` client.

```sh
python3.12 -m venv /tmp/seallink-d19-audit-venv
. /tmp/seallink-d19-audit-venv/bin/activate
python -m pip install --require-hashes -r tools/requirements-ci.txt
audit_dir=audit-artifacts/draft19-cold-generalist
for check in "$audit_dir"/poc_*.py; do
    python "$check" || exit 1
done
python tools/speclint.py --require-jsonschema
python tools/nc_rpc_adapter.py
python conformance/traces-regtest/run_traces_regtest.py --self-check
```

To repeat the complete live run, supply a local nc28.0 binary directory containing `namecoind` and `namecoin-cli`. The runner creates and stops its own two private regtest processes. The independent evidence checker reads the preserved audit report. A fresh output directory keeps each new run available for comparison.

```sh
run_dir=$(mktemp -d)
python conformance/traces-regtest/run_traces_regtest.py \
    --bin-dir "$NAMECOIN_BIN_DIR" --output-json "$run_dir/live-traces.json"
```

## Executive verdict

**NO-GO for v1.0.0-rc1.** Change the three wire budgets, reconcile the unchanged-leaf closure rule, define the Tier-2 legacy registration proof, and replace the circular RC attestation requirement. Correct the backup and log-lineage rules and the contradictory conformance inputs before asking independent teams to attest to the resulting bytes. Evaluate the mandatory Go/Rust gate against that same immutable candidate and verify the bytes that its public download endpoints actually serve.
