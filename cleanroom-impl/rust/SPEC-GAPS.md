# SealLink draft.18 independent Rust conformance report

**RC1 decision — NO-GO.** The independent Rust run matched 1,348 of 2,068 reported checks. It executed all nine suite documents. The refusal matrix matched 52 of 90 codes, security conformance matched 1,083 of 1,762 cases, and one of four sequential traces completed. Three trace snapshots contain confirmed double spends. On the published data, the zero-waiver target and 100% agreement cannot both be achieved.

| Provenance | Git object |
|---|---|
| Base commit | `4522c4baa63ca309034258e32f49db1fb4e2ef15` |
| Base tree | `7260dc8dedfaf51be26ec0f0271694d54d74f7ee` |
| Frozen independent Rust source, lockfile and tests | `8ac6a994fcb80c86fe3d823f310aa01658bb151a` |
| Delivery branch | `audit/draft18-cleanroom-rust` |

The base contained no Rust workspace. This implementation used the permitted specification, profiles, registries, schemas, runner contract and published JSON vectors. No repository Python, prior implementation or other audit branch was consulted before freezing. The local 1Password SSH signing agent was unavailable, so the audit commits are unsigned. The optional Go differential was not run. After the freeze, the remote branch query failed to resolve github.com.

## Measured suite outcomes

| Suite | Matched | Exercised | Result |
|---|---:|---:|---|
| Wire | 100 | 100 | PASS |
| Ledger | 70 | 70 | PASS |
| Constraints and schemas | 42 | 42 | PASS |
| Refusal coverage matrix | 52 | 90 | FAIL |
| Security conformance | 1,083 | 1,762 | FAIL |
| Trace 01, mail offline revoke | 1 | 1 | PASS |
| Trace 02, guardian succession and assent | 0 | 1 | FAIL |
| Trace 03, delegation pool and single use | 0 | 1 | FAIL |
| Trace 04, agent guardian intake | 0 | 1 | FAIL |
| **Total** | **1,348** | **2,068** | **FAIL** |

The CLI emits one row per direct check, matrix or security case, and sequential trace. Every published security and matrix case had a named dispatch path. Across their 45 distinct runner names, 1,135 rows matched, 685 returned a different protocol verdict or refusal, and 32 failed an assertion or could not complete the requested sequence. There were zero skipped cases and zero unknown runner labels. No row expecting `REFUSE` produced an admission in these two suites. Dispatch coverage and a matching first refusal do not establish complete domain implementation.

Trace 01 verified authenticated manifest heads, reservation, signed receipt, settlement and mempool revocation. Traces 02–04 fail their starting chain evidence check. Their downstream transitions cannot be credited as end-to-end passes. Trace 03 separately exercised aggregate-budget and row-disjointness controls.

## Reproduction

From the repository root on the delivery branch, run the following commands. The runner's expected exit code on these vectors is **1**. Per-case NDJSON goes to stdout and suite totals go to stderr.

```sh
cd cleanroom-impl/rust
cargo test --locked
cargo run --locked --bin seallink-conformance -- --json > /tmp/seallink-draft18.ndjson
cargo run --locked --bin seallink-conformance -- --suite security-conformance --json
cargo run --locked --example fixture_evidence > /tmp/seallink-draft18-evidence.ndjson
```

The measured build used rustc 1.91.0 and Cargo 1.91.0 with cached, locked dependencies and offline resolution. All 27 library tests and six planted-corruption integration tests passed. The latter change a golden predicate result through the normal CLI, change a cryptographic oracle, inject duplicate raw members, introduce a second block hash at one height, remove or corrupt witness evidence, move funding to the height boundary, and change or remove an indexed anchor output. Their mutated data live in memory or a temporary directory.

The complete outputs are [case-results.ndjson](results/case-results.ndjson) and [fixture-evidence.ndjson](results/fixture-evidence.ndjson). Each failed case retains its expected and observed result or a diagnostic. Case-result SHA-256 is `96684f4680e252d6e2f37bb38227358412ec7de34ad76a3c1535f613ea521062`. Evidence SHA-256 is `37448939532679cbab1ded7292df753d7f58c03f468c8f156b4dfd2bb1e8d138`.

## Census of observer evidence

The standalone Rust evidence reader walks complete ChainView objects in direct and nested inputs. It reports each pair of conflicting observations with the suite name, case identifier and JSON pointers. Counts below are distinct cases per condition. A single case can appear in several rows. An admission expectation on a multi-step case applies to the sequence as a whole. Some negative fixtures intentionally violate an invariant, and a conflict in an unrelated transaction need not determine the first refusal in the tested operation.

| Necessary property or missing evidence | Security cases | Of these, top-level admission expected | Matrix cases |
|---|---:|---:|---:|
| One confirmed spender per outpoint | 1,448 | 413 | 74 |
| Funding exists by the time an input spends it | 579 | 151 | 10 |
| One median time past per active height | 110 | 66 | 0 |
| One confirming block per txid | 100 | 56 | 0 |
| One script per outpoint | 104 | 60 | 0 |
| Confirmed tx is present in the active block map | 2 | 0 | 0 |
| Supplied SLNK shortcut has a matching zero-valued indexed output | 1,078 | 0 | 75 |

Across the first six conditions, 1,449 security cases contain at least one inconsistency. A concrete impossible positive is sufficient for the NO-GO decision. The counts alone do not attribute every Rust disagreement to a fixture defect.

## Ranked specification and fixture findings

Locations below refer to the pinned base. The line numbers in the fourth column identify the reproducing case or normative text. The evidence file also gives machine-readable JSON pointers into the original vector documents.

| Severity | Finding | Consequence and proposed correction | Pinned evidence |
|---|---|---|---|
| BLOCKER | Multiple confirmed spenders for one outpoint | Three of the four sequential traces start from states a single active Namecoin chain could never produce. Allocate separate funding outputs or use separate snapshots for mutually exclusive histories. Regenerate affected txids, signed references and journal goldens. | SPEC-02 §2.2, line 67. Trace 02 lines 449, 536, 587, 610, 633, 707, 730. Trace 03 lines 1219 and 1442. Trace 04 lines 492, 515, 537, 645, 703, 725 and 770. Trace 04 lines 588 and 611 also spend the same grant linkage output. |
| BLOCKER | Confirmed funding first appears after the transaction that spends it | The seal in `d17-mut-confirmed-height-zero-admit` confirms at 0 and spends funding confirmed at 749981. Several otherwise-positive auth, notary, release and termination cases have the same defect. Keep the strict funding check. Move funding before its first use and supply the corresponding active-chain proof. | SPEC-02 §§2.2, 5.1, 6.1, lines 67, 190–197 and 276. Security lines 997610, 997854–997935. Further examples at 199930, 750141, 837373, 899361 and 962446. |
| BLOCKER | A single height or txid has incompatible observer records | The same block cannot have two median times past. The same confirmed txid cannot have two active block identities, and an outpoint cannot have different scripts in the transaction and name indexes. Validate a common transaction and block store before projecting each ChainView field. | SPEC-02 §2.2, lines 67–68. Security `d18-dec2-0x13-same-height-phase2b-activation-admit`, line 1155047, and `d17-dec6d-termination-0x08-seal-spend-profile-w-admit`, lines 962446, 962541 and 962816. |
| BLOCKER | The positive same-height voluntary handover does not prove the candidate name's consent | The indexed transaction supplied as the candidate's `T_offer` lacks evidence of the claimed name output and the corresponding predecessor name spend. A matching payment script cannot establish an owner-authored name update. Supply the actual indexed consent transaction and its history. An independent Rust control exercises the same-height Phase 2b transition with consistent evidence. | SPEC-04 §6.1, lines 223–235. Security lines 1154483 and 1155047. |
| BLOCKER | Negative fixtures remove evidence needed before the behavior their oracle is testing | A bare `opreturn_hex` omits both output index and amount. It cannot authenticate a zero-valued anchor. Several refusal fixtures therefore encounter an earlier failure. Among these are accumulator and predecessor-equivocation cases expecting a durable log closure. Start with a fully evidenced valid checkpoint, and mutate only the accumulator, predecessor state or other intended input. | SPEC-02 §§2.2 and 5.2, lines 67, 202 and 247. SPEC-05 §6. Security lines 48441, 175286, 963516 (especially 963914–963915), 1126999 (1127514–1127515), 1146272, 1146875 and 1152025. Positive stateful controls at 1145657 and 1147478. |
| BLOCKER | A batch sibling's same-height funding exception is unauthenticated | A Merkle sibling digest does not identify the sibling grant's seal and linkage outpoint. The case supplies one grant and expects an additional same-height input to qualify as a different grant's linkage. Specify and provide the evidence needed to identify every exempt outpoint, or provide ordinary earlier funding. | SPEC-02 §§5.1 and 5.3, lines 196–197 and 260–264. RUNNERS §2.2, lines 71–74. Security `d17-mut-iss-anchor-0x02-sibling-linkage-same-h-admit`, lines 1105658, 1106171, 1106196, 1106209 and 1106361. |
| HIGH | The `0x13` rules describe different consent checks and interval starts | The `T_offer` rule requires spending an output from an owner-authored name update. The inertness test talks about the prevout script matching the owner. The candidate's invariant interval starts at `h_offer` in one passage and at `h13` in another. Specify one outpoint test and an inclusive interval for each phase. | SPEC-04 §6.1, lines 225–226, 233 and 235. |
| HIGH | The first pre-registration SPV page can produce an unusable next header checkpoint | The unseeded positive regtest bridge starts at height 1 and ends at 2. Only two timestamps are available. On the next call the checkpoint at height 2 requires three. Establish genesis time for the unseeded bridge or supply a trusted initial checkpoint, and exercise the next call with the first page's actual output. The bridge establishes no owner authority. | PROFILE-artifact-v1 §3, lines 54–58. Security `d18-dec5-tier2-page1-pre-registration-bridge-admit`, line 1143026. |
| HIGH | Effective origin port is not fully specified for service-bound WebAuthn | Matching the hostname alone accepts a different HTTPS port. A vector requires rejection of port 8443 against an implicit port 443. Specify the origin tuple, default ports and how local expected hosts carry port information. | SPEC-01 §4.1, line 88. SPEC-03 §5, line 178. Security `d18-h01-fido2-port-mismatch-refuse`, line 1154038. |
| HIGH | A missing service receipt key has conflicting refusal codes | The migration statement rule specifies `SERVICE_MIGRATION_INVALID` for the absent service key. The corresponding vector requires `WIRE_SIGNATURE`. Pick a stage and one first refusal for both acceptance and fencing statements. | SPEC-03 §3.1, lines 116–117. Security `d17-mut-stmt-mig-accept-no-receipt-key-refuse`, line 1059765. |
| HIGH | Missing bearer executor configuration has conflicting refusal codes | An explicit null step override removes the local executor configuration. The use rule requires `SESSION_INVALID`, while that lifecycle sub-step expects `GRANT_EXECUTOR_MISMATCH`. Align the sub-step with the chosen missing-versus-mismatched rule. | SPEC-06 §5 item 2, line 185. RUNNERS §4.6, session_lifecycle. Security `d17-mut-bearer-session-missing-executor-cfg-refuse`, line 1109830. |
| HIGH | Hardened gatekeeper proof obligations conflict for a trusted notary's non-log act | An eternal or revocable notarization cannot discharge the target-denial proof for a pinned log. Supplying both that trusted notary and its absence proof is also prohibited. Specify whether this presentation must always be rejected or define an admissible combination that covers both obligations. | PROFILE-artifact-v1 §2, lines 30–37. |
| HIGH | Some domain refusals require passing an earlier missing-input or schema check | The auth-upgrade audience fixture omits its journal. A migration fixture encodes a mempool transaction's `confirmed_height` as null. The former cannot prove prior journal continuity, and the latter violates the closed ChainView schema. Supply a valid journal and omit the height field for unconfirmed transactions. | RUNNERS §§2.2, 3.3 and 4.3. SPEC-02 §2.2, line 67. ChainView schema lines 181 and 205. Security lines 758428 and 516192. |
| MEDIUM | The stop-coin requirement for a `required_act` delegation row is ambiguous | The prose says this policy “additionally” requires a notary act. The schema requires a stop coin for `optional_stop`, and the positive `required_act` fixture has none. State explicitly which notary policies require the stop coin. | SPEC-06 §3, lines 119–121. Grant schema lines 299–316. Security lines 163678, 163706 and 163744. |
| MEDIUM | The termination name-pin test cannot establish its requested branch | The fixture supplies `either_party` without a contract seal policy from which that branch can be derived. Supply a matching seal, then vary the ward pin. | SPEC-05 §2.3, lines 64–69. Security lines 1055466, 1055883 and 1056290. |
| MEDIUM | The IPFS subpath syntax is underspecified | The grammar leaves the subpath opaque. Fixtures reject square brackets and a parent segment. Specify allowed segments, escaping, percent-encoding and normalization so independent implementations agree on other paths. | SPEC-01, locator rules, line 228. Locator registry lines 57–58. Security lines 980607 and 980639. |
| MEDIUM | Quota fixture keys use two representations | The trace uses a pipe-joined lookup key in `actual_quota_usage`, while durable accounting is explicitly indexed by a structured four-tuple. Specify the adapter between external usage evidence and internal quota keys, including handling of delimiter-containing components. | SPEC-06 §2.2. RUNNERS §2.2. Trace 03 line 233. |
| MEDIUM | The runner contract promises direct controls absent from the respective fixture section | The ledger retarget section supplies three ordinary archived retargets. It contains no standalone AuxPoW/GetExpectedIndex goldens. The four sparse-set construction examples have zero or one row each, so none exercises collision tie-breaking. Other SPV fixtures and Rust unit tests supply different evidence. Add independent direct preimage/output examples. | RUNNERS §§5.1–5.2, lines 215–233. Ledger vector lines 255–283. Wire vector lines 201–546. |
| LOW | The runner document carries stale version and inventory labels | Its heading and version still say draft.17. Its suite table says 42 security runners. The draft.18 security JSON contains 43 distinct runner names. Publish the document and counts from the same build. | RUNNERS lines 1–3, 23–24 and 128. CONFORMANCE §1.1. |
| LOW | Terminal SPV cursor output is underspecified | The page schema restricts the presenter's terminal cursor. A fixture makes an assertion on a verifier-local next cursor even when `has_more` is false. The implementation returns the verified last outpoint/owner tuple when available. Spell out the terminal return object independently of the input page schema. | PROFILE-artifact-v1 §3, line 67. Security case `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit`. |
| LOW | Trace 01 uses a different MIME evidence field | The runner describes `raw_message_hex`. The actual message bytes in this trace live in `ledger_state.mime_bytes_hex`. Document that location. Rust verified the byte hash and signed settlement through this field. | RUNNERS §6.1. Trace 01 JSON pointer `/ledger_state/mime_bytes_hex`. |

## Unresolved implementation and evidence limits

| Severity | Area | Remaining work or verification limit |
|---|---|---|
| BLOCKER | Dual implementation | Rust misses the §4 agreement threshold. There is no measured Rust-versus-Go differential at this freeze. This report makes no claim of a second independent stack passing. |
| HIGH | Stateful sequences | Fourteen multi-step journal cases and ten session-lifecycle cases ended with an assertion or execution error. There were also two restart errors, one sibling-row error, three checkpoint postcondition errors and two origin slot-state assertion errors. The NDJSON identifies every affected case. |
| HIGH | Grant and identity authorization | The general invocation path still has explicit incomplete branches for an origin-bound mailbox, an origin-certified mail executor and remaining mail actions. Recursive authorization of an origin-certified origin issuer is also incomplete. The recorded verdicts do not establish full behavior on independently supplied valid inputs. |
| HIGH | Custody and recovery | The published `pending -> vacant` depth assertions disagree with the computed slot state in two cases. Many other origin-status runs fail earlier on transaction, anchor or time evidence. Consistent examples are needed for a complete end-to-end appraisal of the six-phase rebind and all custody transitions. |
| HIGH | Resume and quota accounting | Focused tests cover atomic reservation, settlement, replay, structured four-part quotas, zero-write failures and removal watermarks. The canonical two-phase, commit-edge, restart and sibling-row runners still have discrepancies. No durable storage or operational CAS backend is claimed. |
| HIGH | Checkpoint/fraud and ticket composition | Positive stateful accumulator and 65th-handover cases pass. The checkpoint and fraud runner rows below remain incomplete as conformance evidence. No durable closure is credited without authenticating its anchor. |
| MEDIUM | Tier-1 clock and observation | This is a declarative ChainView implementation. It checks block mappings and consistency of provided MTP data. It cannot independently reconstruct all Tier-1 medians without the historical headers. The Tier-2 header verifier, optional Go differential and live Namecoin observation are separate qualification steps. |

The preserved results include every observed mismatch. Findings above identify specific fixture and specification defects where a causal link was checked. Other mismatches remain implementation or diagnosis work. In particular, a clean wire suite, all SPV fixture matches and zero observed false admissions do not qualify this binary for production authorization.

## Security runner inventory

| Runner | Matched | Exercised | Assertion or execution errors |
|---|---:|---:|---:|
| `artifact_ticket` | 27 | 44 | 0 |
| `assent` | 33 | 102 | 0 |
| `auth_challenge` | 47 | 66 | 0 |
| `auth_upgrade` | 13 | 20 | 0 |
| `bearer_session` | 12 | 17 | 0 |
| `cert_entry_proof` | 12 | 12 | 0 |
| `chain_obs` | 37 | 37 | 0 |
| `commit_edge` | 2 | 26 | 0 |
| `continuity` | 2 | 2 | 0 |
| `contract_assents` | 4 | 9 | 0 |
| `credential` | 20 | 46 | 0 |
| `federation` | 62 | 64 | 0 |
| `historical_rereg` | 1 | 1 | 0 |
| `init_verifier` | 4 | 4 | 0 |
| `invocation` | 87 | 234 | 0 |
| `issuer_role` | 7 | 7 | 0 |
| `journal_cas_fence` | 1 | 1 | 0 |
| `journal_entry_wire` | 4 | 4 | 0 |
| `log_checkpoint` | 61 | 85 | 3 |
| `log_fraud` | 34 | 58 | 0 |
| `member_entry_proof` | 7 | 10 | 0 |
| `migration` | 66 | 67 | 0 |
| `multi_step_journal` | 7 | 21 | 14 |
| `name_resolve` | 72 | 75 | 0 |
| `notary_act` | 12 | 31 | 0 |
| `opreturn_decode` | 3 | 3 | 0 |
| `origin_status` | 42 | 244 | 2 |
| `owner_command` | 23 | 29 | 0 |
| `raw_wire` | 140 | 140 | 0 |
| `release` | 7 | 15 | 0 |
| `replay_journal_tamper` | 4 | 4 | 0 |
| `restart_recovery` | 1 | 3 | 2 |
| `seal` | 4 | 5 | 0 |
| `session_lifecycle` | 44 | 54 | 10 |
| `set_entry` | 7 | 10 | 0 |
| `sibling_rows_replay` | 1 | 2 | 1 |
| `single_use_anti_dos` | 1 | 1 | 0 |
| `single_use_seal` | 7 | 7 | 0 |
| `statement` | 35 | 54 | 0 |
| `termination` | 16 | 26 | 0 |
| `tier2_name_history` | 103 | 103 | 0 |
| `two_phase_commit` | 3 | 11 | 0 |
| `verdict` | 8 | 8 | 0 |

The refusal matrix, trace verdicts and 212 direct checks are reported separately above.
