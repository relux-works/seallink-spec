# SealLink draft.18 pre-freeze audit

**NO-GO for `v1.0.0-rc1`.** The pinned release workflow can publish an RC without verifying independent interoperability. The published protocol also permits a ward quorum too large to encode, leaves the signed-request identity for session replay unresolved, and gives incompatible rules for bootstrapping long-lived logs. These require decisions before a format freeze.

| Review target | Verified identity |
| --- | --- |
| Commit | `4522c4baa63ca309034258e32f49db1fb4e2ef15` |
| Tree | `7260dc8dedfaf51be26ec0f0271694d54d74f7ee` |
| Source and branch | `relux-works/seallink-spec`, isolated local branch `audit/draft18-cold-generalist` |
| Assessment | 1 BLOCKER, 9 HIGH, 9 MEDIUM, 1 LOW |
| Evidence | Published fixtures, independent calculations, source and schema comparisons, execution of the supplied tools. Paths and line numbers below refer to the pinned tree. |

BLOCKER identifies a mandatory release condition this candidate fails to establish. HIGH identifies an unrepresentable operation, differing consequential decisions, or an unreliable interoperability or release guarantee. MEDIUM identifies a narrower divergence or gap in evidence. LOW identifies a localized signed-interface documentation conflict. Under `SL-ARCH-010`, the reference implementation cannot settle a disagreement between normative artifacts. See `spec/SPEC-00-architecture.md:113`.

## BLOCKER

### B01 · RC publication has no independent implementation gate

The tree declares `vectors` maturity. Its RC rule expressly requires a blind Rust **or** Go implementation to pass every suite alongside live regtest. The interoperability bar requires two independent stacks with byte-identical results. Informative ADR-037 describes the stronger Rust **and** Go target. The workflow accepts RC tags and requires only Python lint and mutation jobs before publication. Neither job consumes independent results. No current independent result bound to this commit, suite hashes, and implementation revisions was available in the reviewed release inputs. A result maintained elsewhere could satisfy the human gate once authenticated.

**Evidence.** `README.md:5`, `OPEN-QUESTIONS.md:21`, `CONFORMANCE.md:64`, `spec/SPEC-00-architecture.md:119`, `decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md:29`, `.github/workflows/release.yml:6`, `:52–62`, `:90–95`. Run `poc_release_publication.py gates`. See `base.log` and `release-publication.log`.

**Fix.** State which implementations qualify for RC1 in one normative place. Require a passing RC-specific job that verifies implementation revisions, independent stack provenance, suite hashes, module coverage, and exact per-case outputs against the tagged source. Bind the required live capture to the same candidate. Keep ordinary draft publication available. Update the trace inventory in `CONFORMANCE.md:65` and `OPEN-QUESTIONS.md:21` to account for Trace 09.

## HIGH

### H01 · A permitted ward quorum cannot approve a single operation

Eight required guardian slots can each use a valid 32-of-32 BIP-340 `link.grant` policy, including through the compact on-chain policy pin. Every guardian must reproduce the full policy plus its signatures inside the ward envelope. Its unavoidable hexadecimal fields alone take `8 × 32 × (64 + 64 + 128) = 65,536` bytes. JSON framing and the signed payload are extra. The grant cap is 65,536 bytes, assent and statement caps are 32,768, and termination is 16,384. All four operations are unrepresentable under this configuration. Institutional recovery or a policy change may restore service.

**Evidence.** `spec/SPEC-03-identity-and-custody.md:36–40`, `spec/SPEC-04-origin-and-guardianship.md:71`, `:82–92`, `:105`, `schemas/common.schema.json:508–514`, `:575–582`, `:607–618`, `:670–686`, `registry/object-types.json:109`, `:230`, `:241`, `:307`. Run `poc_ledger_quorum_capacity.py`.

**Fix.** Decide the supported quorum capacity. Either size the wire budgets to fit the promised maximum with a realizable payload or impose a cross-field feasibility rule at configuration and rotation. Include boundary cases for each ward-envelope kind.

### H02 · Bearer-session replay loses the signed extend and close request IDs

The common lifecycle check in SPEC-06 binds the nonce to `SHA256(JCS(open.payload))`. Open, extend and close are all signed `seallink-session-open/1` messages with distinct payloads. Reading that formula on the message under verification gives three different request IDs. The text leaves room to read “open” as the original request, while its separate rule for non-invocation `nonce` entries names the current payload. The closed `session-state` body can carry the session ID but has no field for the current request digest, and makes `nonce` optional. The stock lifecycle and witness-verified restart both indexed the extend and close nonces under the opening ID. The published sequence produced opening ID `2eff78…38a2`, extend ID `dca27b…f831` and close ID `dc6640…1a5a`. Correcting persisted entries after freeze changes canonical bytes and journal heads.

**Evidence.** `spec/SPEC-06-grants-and-delegation.md:179–182`, `:199–205`, `schemas/invocation.schema.json:731–749`, `tools/seallink_verifier.py:1260–1263`, `:12660`, `:12689–12708`, `vectors/security-conformance.json:194963`. Run `poc_auth_contracts.py` and `poc_auth_session_replay.py`.

**Fix.** Choose whether a nonce identifies the signed operation or the original session. For the operation interpretation, require its digest and nonce in the one atomic lifecycle entry. For the session interpretation, say explicitly that extend and close bind to the opening ID. Publish exact entries, replay-index values and commitments for all three operations.

### H03 · A recent epoch pin fails to bound a cold log walk

SPEC-05 offers cold clients a recent `expected_log_id` after a log exceeds 64 handovers. The reference authenticates predecessor ancestry before it tests that pin. The predecessor walker receives no pin to stop at. A new client with only the recent pin and an empty journal still needs ancestry beyond the permitted presentation. The stateful path accepts the official 65th rollover, but performs 65 persisted ancestor lookups for that one operation. This also contradicts the constant-work stateful promise.

**Evidence.** `spec/SPEC-05-contracts-and-credentials.md:148–151`, `decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md:31`, `:37`, `tools/seallink_verifier.py:7482–7497`, `:7538–7609`, `:8001–8029`, `schemas/log.schema.json:228–233`. Run `poc_logs_handover.py`. Its measured stateful result is separate from the cold-path source finding.

**Fix.** Specify the trusted epoch state needed to stop, including how the predecessor's terminal denial root is authenticated. Stop at that boundary. Define how persisted lineage and ancestor closures propagate, then bound or accurately specify the stateful work. Exercise a fresh client past 64 handovers and a warm client at two different history lengths.

### H04 · The specified sequence-discontinuity fraud decision is unreachable on an unambiguous seal chain

SPEC-05 Mode 4b requires a durable `LOG_COMPROMISED` decision for a physically adjacent pair with discontinuous signed sequence numbers when the successor claims sequence 2 or higher. The reference first uses those claimed sequence numbers as exact physical distances in authenticating the endpoints. On an unambiguous chain that precondition excludes the discontinuity. The eventual adjacent-pair predicate tests other fraud conditions and explicitly records removal of the sequence comparison. Implementers following the two definitions can disagree about whether to write an irrevocable log closure.

**Evidence.** `spec/SPEC-05-contracts-and-credentials.md:194–195`, `tools/seallink_verifier.py:7827`, `:7880–7895`, `:8462–8473`, `:8847–8849`, `:8870–8893`. `poc_logs_contracts.py` inspects the predicate and the normative rule.

**Fix.** Authenticate the predecessor back to the trusted seal anchor. Verify the issuer, the two checkpoint commitments and the successor’s physical spend independently of its claimed sequence. Apply the sequence condition to that authenticated pair. Specify inconclusive evidence and the exact durable outcome separately.

### H05 · The hardened artifact profile both requires and forbids a veto proof

For a trusted notary with a pinned log, a present, valid eternal or revocable `0x04` act leaves the log's target-veto check outstanding. Hardened mode therefore requires the same actor's companion absence proof. The actor-deduplication rule forbids that actor from occurring in both arrays. Neither omitting nor supplying the proof satisfies both instructions. The reference permits the companion when the present act did not discharge the veto.

**Evidence.** `profiles/PROFILE-artifact-v1.md:31`, `:35–37`, `tools/seallink_verifier.py:9470–9475`, `:9501–9519`. Run `poc_logs_contracts.py` for the two-row truth table.

**Fix.** Scope the cross-array exclusion to an actor whose verified `log_tracked` evidence already discharged the veto. Preserve distinct-actor quorum counting and reject repeated proofs for the same obligation.

### H06 · Migration activation uses the wrong time and first-refusal order

The activation contract requires the local destination pin first and a holder assent valid at `decision_now`. The reference checks chain observation and journal continuity ahead of the pin and evaluates both assent boundaries against `chain.now`. The opening and closing clocks are separately represented. A holder assent can expire between those observations, so this affects the decision for an actual migration. The discrepancy is visible in the verifier's time operands and the documented order.

**Evidence.** `spec/SPEC-07-services-and-portability.md:39–41`, `vectors/RUNNERS.md:123`, `tools/seallink_verifier.py:2130–2135`, `:13495–13508`, `:13692–13700`. Run `poc_auth_contracts.py`. `auth-session-replay.log` includes an unchanged positive label-scoped activation control.

**Fix.** Apply the local destination check at the specified activation stage and evaluate holder freshness using the unified decision clock. Pin the first refusal and a closing-clock expiry boundary in the suite.

### H07 · 235 positive chain fixtures cannot describe one active UTXO chain

Of 374 cases expecting exactly `ADMIT`, 241 supply a direct `inputs.chain` with block and transaction maps. In **235 of those 241**, at least two distinct confirmed transactions spend one confirmed, present parent output. In 127 a child also predates its confirmed funding transaction. In three the recorded median time past decreases with height. Categories overlap. In one owner-command fixture three transactions at heights 749981, 749990 and 749991 all spend output zero of the same parent. The fixture builder reuses a default funding outpoint across transactions.

A node cannot observe these states on one active chain. SPEC-02 defines the adapter’s active-chain facts. It prescribes no whole-snapshot double-spend scan or specific refusal for unrelated fixture rows. These are 235 unmineable positive fixtures, not 235 required verdict differences. Their scope matters because the release claims zero-waiver Witness Profile W coverage across positive fixtures.

**Evidence.** `README.md:5`, `spec/SPEC-02-ledger-and-names.md:56`, `:62–68`, `:194–197`, `tools/build_refusal_matrix.py:322–334`, `:363–365`, `vectors/security-conformance.json:13966–13970`, `:13999–14003`, `:14021–14025`, `:141794`, `:553004`. Run `poc_positive_snapshots.py` for the census and actual outpoints. [UTXO spending rule](https://developer.bitcoin.org/devguide/block_chain.html) · [BIP 113 and monotonic median time past](https://bips.dev/113/)

**Fix.** Allocate independent funding outputs per spend, place parents before spenders, and generate MTP from coherent header histories. Gate positive snapshots on those invariants before testing protocol verdicts. Retain deliberately inconsistent snapshots as explicitly negative tests.

### H08 · The CAS fence test hides the operation it claims to specify

The only CAS-fencing fixture provides a journal ID and expects `JOURNAL_FENCED`. The companion schema describes optional tokens, external witness state and a replica advance. The runner reads none of those eight inputs. It creates two writers, changes the token and executes fixed recovery appends internally. Two continuity fixtures also omit chain scope. Their runner bypasses the documented default, so both can report the expected `JOURNAL_LOST` before comparing the witness facts named by the cases.

**Evidence.** `vectors/RUNNERS.md:70`, `:204`, `schemas/runner-contract.schema.json:3869–3875`, `:3892–3908`, `vectors/security-conformance.json:20019`, `:20036`, `:304533–304544`, `tools/build_security_suite.py:318–321`, `:1269–1289`, `tools/seallink_verifier.py:1010–1011`. Run `poc_contract_surfaces.py`.

**Fix.** Publish and interpret both writers' initial state and operation sequence. Bind the default scope before continuity checks. Include a successful same-token append and assert each failure occurs at its intended witness comparison.

### H09 · The publisher accepts an RC label for draft schema identities

Running the regular site builder locally with `v1.0.0-rc1` on the unchanged source succeeded. The generated Markdown title said RC1, while **16 of 16** schema files in the RC subtree declared draft.18 canonical IDs. The release validates the tag spelling and signature and lints the checked-out schema set. It never compares that tag to the internal protocol version and every emitted canonical URL. The deployment also receives only the version label. It independently resolves and verifies that tag without comparing the resolved commit to the one approved for publication. The experiment was an offline build. Remote tag movement was not observed.

**Evidence.** `.github/workflows/release.yml:28–37`, `:52–53`, `:110–119`, `:171–179`, `.github/workflows/deploy-site.yml:69–83`, `tools/speclint.py:1704–1713`, `tools/build_site.py:837`, `:858–864`. Run `poc_release_publication.py publication`.

**Fix.** Before release and deployment, require equality between the tag, protocol version, release-directory path and each absolute schema ID. Test the published asset tree, including `conformance/schemas/chainview.schema.json`. Pass the approved commit or artifact digest through deployment. Keep arbitrary preview labels confined to local and CI preview mode.

## MEDIUM

### M01 · A same-state RBF re-anchor erases known Merkle peaks

For an already tracked sequence 4, the three prior leaves have two stored peaks. Honest replacement at the same sequence and state ID does not compute next peaks. The persistence branch then writes an empty list because three is not a power of two. The following advance loses the incremental root check those known peaks enabled. Ordinary advancement and the published same-state RBF controls pass.

**Evidence.** `spec/SPEC-05-contracts-and-credentials.md:170–179`, `tools/seallink_verifier.py:8181–8190`, `:8272–8298`. Run `poc_logs_contracts.py` and `poc_logs_controls.py`.

**Fix.** Carry existing authenticated peaks forward for an identical tree size, root and state. Assert the full persisted peak array and its use on the next append after an honest re-anchor at sequence 4.

### M02 · The positive unseeded SPV bridge returns an unusable checkpoint

The published Page-1 pre-registration case returns `ADMIT` and a checkpoint at height 2 containing two timestamps. The continuation rule requires the caller to supply that checkpoint. The very same verifier requires three timestamps at height 2. The fixture starts at height 1 and supplies no checkpoint containing the genesis timestamp. This specific defect concerns unseeded regtest pages. A seeded rotation from the archived mined fixture successfully carried registration height 651 across both pages.

**Evidence.** `profiles/PROFILE-artifact-v1.md:53–54`, `:58`, `tools/build_draft18_suite.py:198–215`, `tools/seallink_verifier.py:9659–9669`, `vectors/security-conformance.json:1143026`. Run `poc_ledger_contracts.py`. See `regtest-spv-replay.log`.

**Fix.** Require sufficient history before emitting a reusable checkpoint. Seed the vector from genesis or from a valid authenticated prior checkpoint and consume the returned value unchanged in a second call.

### M03 · Custom ledger profiles cannot reliably set their advertised consensus parameters

The closed runner schema permits `supports_namecoin_tier2_spv` and `max_name_history_entries`. The runner passes the public fields directly to a constructor with different parameters. A schema-valid input raised `TypeError`. Separately, a registered profile specifying recency `K=144` left the verifier's effective value at 432. The built-in Namecoin profiles already specify 432, which masks the second issue in their default configuration.

**Evidence.** `spec/SPEC-02-ledger-and-names.md:38`, `:48–49`, `decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md:32`, `schemas/runner-contract.schema.json:852–855`, `tools/build_security_suite.py:43–60`, `tools/seallink_verifier.py:1356–1364`, `:1545–1557`, `:1588`, `:12798`. Run `poc_ledger_contracts.py`.

**Fix.** Define one field mapping, apply registered defaults consistently, and specify precedence for explicit operator limits. Test a full valid profile and the boundary of its nondefault recency window.

### M04 · WebAuthn prose omits effective-port binding

The prose permits a service origin with a port and then requires its ASCII hostname to belong to the expected hosts. The reference distinguishes scheme, hostname and effective port. A shipped fixture expects `WIRE_SIGNATURE` for equal hostnames on different ports. Positive fixtures with matching ports 1 and 65535 pass. An implementation needs the comparison rule to make the same authorization decision.

**Evidence.** `spec/SPEC-01-wire-and-crypto.md:88`, `spec/SPEC-03-identity-and-custody.md:178`, `tools/seallink_ref.py:1511–1529`, `:1554–1559`, `tools/seallink_verifier.py:3647–3654`, `vectors/security-conformance.json:1154038`. Run `poc_auth_contracts.py` and `poc_auth_session_replay.py`.

**Fix.** Specify the exact expected-origin tuple, default ports, bare hostname handling, and the localhost exception. Keep the existing port vectors as acceptance criteria.

### M05 · Runner field tables, output assertions and closure checks disagree

All five positive and 27 negative direct JCS cases lack the input selectors prescribed for them. The data uses `input_utf8` or `input_hex`. Three constructor cases omit a field documented as required and supply a profile absent from the row. At the output boundary the log and SPV runners ignore declared peak-count, cumulative-entry-count and registration-bridge assertions, which no published case sets. The general closure scanner skips conditional branches, while the special runner check visits zero definitions named `*Inputs`. Direct inspection found all 15 matrix and 43 security runner declarations closed at the top level today.

**Evidence.** `vectors/RUNNERS.md:149`, `:186`, `:189`, `:217–218`, `vectors/wire-jcs-and-hashes.json:931`, `:1095`, `vectors/security-conformance.json:984891`, `schemas/runner-contract.schema.json:3630–3638`, `:4010`, `:4019`, `:5559`, `tools/build_security_suite.py:588–608`, `:664–682`, `tools/speclint.py:666–672`, `:1575–1592`. Run `poc_contract_surfaces.py`.

**Fix.** Generate field tables from the resolved guarded schemas, document direct-suite selectors exactly, compare every declared expected output on receipt, and enumerate the actual 58 typed runner definitions in the closure gate.

### M06 · Release rollover drops published audit inputs and standalone bundles

The current release tree contains versioned `vectors/RUNNERS.md` and standalone Markdown, HTML and their checksums. Building the archive of the same source via a temporary Git ref retained the ChainView schema but omitted all five files. A subsequent site deployment can therefore remove a previously published URL needed to reproduce the older independent run.

**Evidence.** `tools/build_site.py:734–758`, `:858–867`, `:881`, `:1409–1415`, `:1533`. Run `poc_release_publication.py publication`. The experiment uses temporary local directories.

**Fix.** Preserve the exact versioned files or immutable redirects to the tagged release assets. Test the previous URL inventory after building a second release, including the runner manual and checksums.

### M07 · The 19-action total is declared, and the raw evidence independently covers ten

The trace runner compares a literal set of 19 action bytes with the registry. It does not derive that set from observed outputs. The archive has 25 raw transactions containing ten distinct action codes. For `02,03,04,05,07,08,0a,0b,14`, the main capture provides no raw transaction to decode, although the trace source and records supply other evidence, including transaction IDs. The embedded capture fingerprint omits the trace harness and the action registry. This establishes an evidence gap. It does not establish that the other nine actions failed to execute.

**Evidence.** `conformance/traces-regtest/README.md:3`, `:40`, `conformance/traces-regtest/run_traces_regtest.py:135–146`, `:5651–5675`, `:6005–6019`, `.github/workflows/release.yml:164`. Run `poc_regtest_evidence.py`.

**Fix.** Record a Node B raw transaction, txid, vout and block or mempool observation per action. Decode the captured scripts to derive coverage, compare it with the registry, and fingerprint the harness and registries used for the capture.

### M08 · The mutation denominator excludes independent boolean decisions

The enumerator treats every bare left-hand variable as a potential short-circuit crash guard and skips the connective. A comparison with simple two-flag conditionals identified 15 in the verifier and four in the adapter. None of those 19 connectives was enumerated. An independent local-clock/network flag pair in the adapter illustrates the distinction. A 100% kill rate can be accurate for selected sites while an entire class of decisions remains outside its denominator.

**Evidence.** `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:17`, `:31`, `tools/mutation_audit.py:125–130`, `:192–196`, `tools/nc_rpc_adapter.py:482`. Run `poc_release_mutation_scope.py`.

**Fix.** Restrict exclusions to demonstrated operand dependencies, add a site-enumeration check on independent flags, and publish the operator denominator and exclusions alongside the kill rate.

### M09 · Two-seed vector regeneration is not a required release check

ADR-038 credits CI with a two-seed regeneration guarantee. CI and release validate the committed vectors. Neither job regenerates and byte-compares the corpus. Independently regenerating with seeds 1 and 42 reproduced all nine files byte-for-byte at this commit.

**Evidence.** `decisions/ADR-038-triple-file-ast-mutation-audit-and-conformance-floor.md:33`, `.github/workflows/ci.yml:28–45`, `.github/workflows/release.yml:52–62`, `tools/speclint.py:1723–1727`. Run `poc_release_seeds.py`. See `release-seeds.log` for the three-way hash comparison.

**Fix.** Gate release on fresh generation under both seeds and equality with the committed bytes.

## LOW

### L01 · The agent profile advertises a local endpoint the signed manifest cannot encode

The agent profile permits a mutually authenticated local Unix/TLS endpoint in `service.endpoint`. The core manifest grammar requires an HTTPS locator. A client cannot publish a Unix socket locator under that field. This is a localized prose fix if Unix routing is a private deployment setting. Making it portable later would require a signed grammar decision.

**Evidence.** `profiles/PROFILE-agent-v1.md:29–30`, `spec/SPEC-03-identity-and-custody.md:119`, `schemas/manifest.schema.json:39`, `schemas/common.schema.json:209–215`. Run `poc_auth_contracts.py`.

**Fix.** Describe local socket routing as operator configuration, or define and test the intended wire representation before freeze.

## Clean and verified domains

The following controls passed within the stated boundary. Several exercise normal paths adjacent to a finding.

| Domain | Result on the pinned tree | Evidence |
| --- | --- | --- |
| Normative inventory and schema baseline | Spec lint reported zero errors across 11 normative documents, 123 rule IDs, 39 object types, 90/90 exercised refusal codes, 15 main schemas, 9 suites, 309 primitive checks, 1,879 verifier checks, 10/10 embedded verifier mutations and 12,143 schema checks. | `spec.log` |
| Registry, runner and ADR inventory | The ten normative registries passed the allowlist check. All 38 ADRs' named rule IDs resolve. All published security and matrix runner names have dispatch rows. The five optional modules have tagged cases. | `contract-surfaces.log`, `spec.log` |
| Name lifecycle, guardianship and anchored time | An additional grouped run checked all 533 cases in five relevant runners. Name resolution 75, origin status 244, individual assent 102, contract assents 9, Tier-2 history 103. Controls include consent for the 80-byte `0x13`, same-height activation, withheld binding, delayed recovery, shallow guardian transition, `0x0b` history and anchored assent on either side of the MTP slack boundary. | `ledger-published-cases.log`, `regtest-spv-replay.log` |
| Log commitments, RBF and ordinary handover | Ten unchanged positive controls passed, including persisted sequence 1, end-of-life, two cold handovers, honest transitive RBF through sequence 3, normal peaks advancement, reinstatement and hardened artifact quorum. | `logcheck-controls.log` |
| Authorization, profiles and durable state | Independent computations matched the golden journal init and both step hashes, the mail receipt commitment and the guardian-message receipt commitment. The stock verifier admitted the named `sets.auth` contract/FIDO2 UV case, matching nondefault ports, matching migration label and the federation screening boundary. The bearer lifecycle itself passed before its replay index was examined. | `auth-contracts.log`, `auth-session-replay.log` |
| RPC and archived live evidence | The cold-observer adapter and trace offline self-check passed. Both checksum manifests and all 19 embedded hashes matched. The capture has 89 named verdicts and four separate offline entries. The raw parent contains a 240-sat P2A output spent by the raw v3 child. The capture records peer relay, confirmation and the 239-sat dust rejection. The raw 80-byte Trace 06 rebind spends the recorded offer and encodes a 144-block delay, giving maturity height 618. Replaying the mined SPV fixture in one and two pages produced identical ownership results and carried registration height 651. | `rpc.log`, `regtest-evidence.log`, `regtest-selfcheck.log`, `regtest-spv-replay.log` |
| Artifacts and determinism | All nine regenerated suite files matched the tracked bytes under hash seeds 1 and 42. The Markdown bundle was 1,042,171 bytes with SHA-256 `4650ef1987c6efc1362dd91e29d99c67ae6d97d16d29998a803cf6c80b8f275a`. The same-version site produced 144 files and the identical Markdown bundle hash. | `release-seeds.log`, `bundle.log`, `site.log` |
| Release controls inspected | Release verifies the signed tag against the signer list obtained from main, pins the resulting commit for downstream jobs and requires the per-target strict-semantic matrix. Deployment separates the artifact build from the credential-bearing upload job. These are workflow source checks. | `.github/workflows/release.yml:23–42`, `:76–95`, `.github/workflows/deploy-site.yml:46–51`, `:75–83`, `:108–137` |
| Full four-mode strict-semantic mutation run | **3,499/3,499 semantic kills** in 3,225.7 seconds with 12 workers. Zero exceptions, timeouts or survivors. Verifier 2,383, primitives 1,008, adapter 108. By operator, 644 boundary, 618 logic, 1,390 refusal-return and 847 wrong-code. The enumerator limitation is M08. | `mutation-sites.log`, `mutation-strict.log` |

### Reproduction

Run from the repository root with Python and JSON Schema dependencies installed. CI specifies Python 3.12 and `tools/requirements-ci.txt`. The audit used Python 3.11.17 with jsonschema 4.26.0 for the offline controls and Python 3.12.13 with jsonschema 4.26.0 for the full mutation rerun. This differs from the CI jsonschema pin of 4.23.0. An earlier Python 3.11 mutation pass was interrupted to use the monitoring support available in 3.12. Its partial log is `mutation.log`. The reported totals come solely from the completed 3.12 run in `mutation-strict.log`. The audit scripts read existing fixtures or work in temporary output directories. Twelve checks reproduced their recorded output byte-for-byte on a second invocation, and the thirteenth independently regenerated the nine suites under both seeds. See `verification.log` and `release-seeds.log`.

```sh
audit_dir=audit-artifacts/draft18-cold-generalist
python3 tools/speclint.py --require-jsonschema
python3 tools/nc_rpc_adapter.py
python3 conformance/traces-regtest/run_traces_regtest.py --self-check
python3 tools/build_bundle.py --version v1.0.0-draft.18 --check
python3 tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100
for audit_check in "$audit_dir"/poc_*.py; do
    python3 "$audit_check" || exit 1
done
python3 "$audit_dir/poc_ledger_contracts.py" --published
```

### Evidence boundaries and delivery

The working directory initially held draft.17 and pre-existing untracked audit work. A separate local clone provided the exact requested commit and tree. A neighboring Go report labelled draft.17 was excluded from the draft.18 evidence. The current remote main, tag signature, hosted Actions results and deployed CDN content could not be independently retrieved. The historical trace capture and actual code paths are distinguished throughout.

Both local binaries reported Namecoin Core v28.0.0. A fresh two-node run stopped before daemon startup when the operating environment denied the harness's first loopback socket bind with `PermissionError: [Errno 1] Operation not permitted`. See `regtest-live-attempt.log`. This is an independent rerun limitation. The archived two-node evidence and its offline controls remain individually verifiable. Production mainnet qualification remains open in `OPEN-QUESTIONS.md:16`.

The audit branch was committed locally without a signature after the configured 1Password SSH signer reported `Could not connect to socket`. The normal push to `origin` failed during GitHub name resolution. The complete Git error is preserved in `push.log`. The branch contains only new files in the requested audit directory.

## Executive verdict

**NO-GO for `v1.0.0-rc1`.** Resolve the quorum capacity and journal format, define the cold log trust boundary and incompatible verifier decisions, repair the positive ledger corpus and declarative runner contracts, then require reproducible independent results for the exact release before publication. The current Python pass, deterministic generation and archived regtest capture each establish narrower properties than the freeze requires.
