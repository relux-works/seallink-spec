# SealLink draft.17 Go clean-room freeze audit

Base commit `42cffe8ab9d2e207ffaab8b6b9e406068df43995` has tree `d722b48f95dd769fd5709e415096d4db0de29c70`. This implementation started at that commit. It uses no draft.16 implementation. Protocol inputs were the eight specified core documents, the three specified profiles, conformance requirements, registries, schemas, runner contract and published JSON vectors. Protocol decisions are implemented in Go. The fixture harness supplies declared defaults, compares actual decisions with expected decisions and runs each dispatched case with fresh state.

## BLOCKER

1. **Three incompatible genesis commitments for the same journal.** `spec/SPEC-06-grants-and-delegation.md:197–202` specifies the double-tagged hash with the preimage `jid || network || 00 || genesis`. The definition of the tagged hash is in `spec/SPEC-01-wire-and-crypto.md:47`. `vectors/RUNNERS.md:70,210` instead specifies plain SHA-256 over a literal prefix and `jid || network || genesis`. `vectors/wire-jcs-and-hashes.json:1127–1131,1146–1149` publishes a third value for `c0` and makes it the predecessor of `step-1-closure`. The three actual digests for that vector are below. `step-2-nonce` then inherits the difference. The fixture digest is reproducible using the same double tag as the specification with the bytes ordered `jid || genesis || network`. The Go journal follows SPEC-06 on append and restart. The same difference binds `step_b_crash_in_effect_window`, `step_c_confirmed_execute` and `child_2_issuer_revocation` in `vectors/trace-03-delegation-pool-single-use.json:359,446,768` and step 4 in `vectors/trace-04-agent-guardian-intake.json:1151`. Picking one formula and regenerating all dependent commitments is necessary for cross-language replay.

   | Source | Initial commitment |
   | --- | --- |
   | SPEC-06 | `5fed19ca5416a177b6557ae0eb83b523013c8c349b45f15d5e83b13ea92b1bca` |
   | RUNNERS | `07d0ad0c105bb88f1be1a0118996ce9228dda44c535b54df62ee0d09c53d2b1e` |
   | Published vector | `9131232c0207b0251e77333313d80a3d6c5cb76b17c966c5455e74b3dc31018d` |

2. **Positive anchors and seal creations lack the inputs needed to enforce Witness Profile W.** `spec/SPEC-02-ledger-and-names.md:190–193` expressly requires one or more inputs and prevout binding on each. A confirmed height proves neither construction nor the witness program. A census of top-level security runner inputs found missing anchor inputs in all **95/95** positive `origin_status` cases, all **12/12** directly anchored positive credential cases, **5/5** notary cases and **2/2** release cases. All **15/15** positive auth challenges presenting an entry seal and **5/5** positive owner commands omit its creation inputs. Examples are `accept-0x0b-retired-key-a-before-cutoff-admit` at `vectors/security-conformance.json:14185`, `bnd-seal-depth-exact-required-admit` at line 111260 (transaction at 111553), `d7-obj-notary-standalone-admit` at 149748 and `d11-release-eternal-0x09-admit` at 503615. In `d17-dec2-0x13-forged-b2-rescued-by-0x0c-shown-admit` and its hidden counterpart, see lines 847105, 847377–847383, 847697 and 847969–847975. Checking these fixtures as supplied must reach a refusal if no earlier rule fires. Supply funding prevouts and complete witness stacks for every transaction subject to W.

3. **An unindexed script string cannot establish the amount, position or uniqueness of a commitment.** `spec/SPEC-02-ledger-and-names.md:202,247` requires a unique SLNK commitment of value zero. `spec/SPEC-05-contracts-and-credentials.md:147` additionally requires checkpoint vout 0. `conformance/schemas/chainview.schema.json:44–51,108–109,164–187` permits a scalar `opreturn_hex` and sparse or empty `outputs`. No approved input defines that scalar as an attestation of amount or uniqueness. All **34/34** positive invocation cases have only this evidence for their first issuance frame, and all **14/14** positive log-checkpoint cases lack indexed zero-value frame evidence. `d11-0x14-checkpoint-seq2-chained-admit` has only vout 1 alongside the scalar at `vectors/security-conformance.json:493612,493925,493941–493946`. Other examples include `d10-f3-name-history-0x20-advisory-ignorable-admit` at 404070 and `d17-dec6d-termination-0x08-seal-spend-profile-w-admit` at 855769. The implementation requires output evidence even when the script bytes decode correctly.

4. **Different checkpoint identities enter the predecessor pointer and log tree.** `spec/SPEC-05-contracts-and-credentials.md:156–164` uses a hash of the payload with `prev_log_outpoint` removed, both for the predecessor pointer and the RFC 9162 leaves. `vectors/RUNNERS.md:172` directs verifiers to use the full payload object ID for those fields. Those values diverge after a fee bump. The direct vector actually supplies `checkpoint_state_ids` at `vectors/wire-jcs-and-hashes.json:171–172`, while RUNNERS lines 16 and 209 specify `checkpoint_object_ids`. The Go state-transition controls follow SPEC-05 and check both honest three-hop replacements and a changed batch root at the same sequence. Relevant dispatched IDs include `d11-0x14-checkpoint-seq2-chained-admit` and `d17-mut-log-reorg-same-state-id-admit` at `vectors/security-conformance.json:493612,956838`.

## HIGH

1. **The deep checkpoint walk lacks authenticated predecessor openings.** `spec/SPEC-05-contracts-and-credentials.md:158–162` requires both predecessor-state and cumulative-root checks. In `d13-blk2-deep-20-hop-0x14-chain-admit` at `vectors/security-conformance.json:628343`, the signed sequence-20 checkpoint and transaction links do not disclose the nineteen signed historical payloads or an authenticated equivalent. A content address cannot reveal the state ID or cumulative counts. `conformance/schemas/chainview.schema.json:174–187` has no preimage channel, and the persisted log head at `schemas/invocation.schema.json:874–899` omits the frontier and cumulative count needed for such an append. Specify the required openings or authenticated incremental proof.

2. **Voluntary rebind maturity and admission have conflicting vector outcomes.** `spec/SPEC-04-origin-and-guardianship.md:227–237` unconditionally advances the active tuple when the on-chain proposal passes its filter and matures. A hidden or subsequently malformed B₂ can block admission but cannot restore B₁. `d11-0x13-b2-owner-changed-in-delay-restores-b1` and `d17-mut-b2-owner-rotated-at-exact-h13-refuse` at `vectors/security-conformance.json:484751,928610` expect the old binding in cases that pass the on-chain filter. `d13-mk-unknown-preimage-0x13-before-deadline-incomplete` at 653088 expects `ORIGIN_STATUS_INCOMPLETE` during the window that SPEC-04:233 assigns `RECOVERY_FORBIDDEN`. In addition, SPEC-04:234 permits activation at exact maturity while lines 235–237 schedule activation before maturity. `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit` at 478332 requires the exact-height success. Specify the same-height transition order and the disposition of failed admission checks. The implementation tests withheld and disclosed malformed B₂ against the same chained recovery.

3. **The positive rescue snapshots disagree with themselves about their tip.** In `vectors/security-conformance.json:847121,847371–847373`, the active tip hash maps to 749700 while the observation assigns that hash height 749900. The hidden counterpart has the same conflict at 847963–847965. The affected IDs start at 847105 and 847697. Another positive is `d14-b09-dual-party-0x0c-rescues-unknown-rebind-stalled` at 707328. `spec/SPEC-02-ledger-and-names.md:61–67,166–167` requires one consistent active-chain observation. The published cases are left intact. A separately controlled chain tests rescue semantics.

4. **Persisted scope and witness data disappear from replay inputs.** `spec/SPEC-06-grants-and-delegation.md:197,205,207` makes missing persisted scope a `JOURNAL_LOST` check before fencing. `d7-h08-replay-fenced-write-token-refuses-journal-fenced` at `vectors/security-conformance.json:158214–158237` omits both network and genesis yet expects `JOURNAL_FENCED`. `vectors/RUNNERS.md:70,189` allows omitted replay fields and documents verifier defaults for a *new seed*. Also, a seed can pre-populate indexes without any corresponding authenticated entry prefix. Those indexes cannot be reconstructed from empty entries after restart. See `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` at 693344. Publish scope and witnessed entries or a specified authenticated snapshot format.

5. **Flat quota key encodings lose tuple boundaries.** `spec/SPEC-06-grants-and-delegation.md:69` defines a four-tuple. The fixture names its fields with unescaped vertical bars in `d7-b08-agent-session-checkpoint-zero-debit-admit` at `vectors/security-conformance.json:185158,185933` and in the trace-03 meter map at `vectors/trace-03-delegation-pool-single-use.json:232`. With identical kind and window, the pairs `("book|volume","pages")` and `("book","volume|pages")` serialize identically. A restart or meter cannot recover which balance the writer meant. Use structured fields for seeded balances, actual usage and expected balance assertions. The Go journal indexes by comparable structs.

6. **Manifest seeds omit the prior anchoring transaction.** `spec/SPEC-03-identity-and-custody.md:147–150` makes both idempotency and reorg recovery depend on that transaction. The seeds in `bnd-manifest-seq-eq-prev-same-sha-admit` and `d17-mut-manifest-readd-removed-set-eq-seq-refuse` at `vectors/security-conformance.json:113431,892018` omit it. The same seed can represent a live or orphaned head, with different rules for the replacement. Include `anchoring_txid` in each simulated durable head. The journal round-trip tests retain removal marks when the prior anchor is independently known to be orphaned.

7. **Checkpoint refusal ordering conflicts on a missing block hash.** `spec/SPEC-05-contracts-and-credentials.md:162` specifies `CHAIN_UNHEALTHY`. `d12-mut-cp-missing-block-hash-chain-unhealthy` at `vectors/security-conformance.json:616482` expects `CRED_ANCHOR_MISSING`. For the broader case, `spec/SPEC-02-ledger-and-names.md:67,167` mandates validation of every confirmed record without fixing one refusal for a global mismatch. `d17-bs4-orphan-issuance-block-hash-refuse` at 863137 expects `CHAIN_DEPTH_INSUFFICIENT`. Specify domain-specific priority relative to snapshot validation.

8. **The journal fault runner lacks executable operations.** `vectors/RUNNERS.md:190` defines the two-writer CAS fence operation. Nineteen other cases supply `journal_id` and an opaque `mode` string with no initial records, call sequence, operands or witness transition. See `schemas/runner-contract.schema.json:1351–1365` and `vectors/security-conformance.json:875892–876180`, from `d17-mut-journal-normalize_qkey_bad` through the recovery, closure and quota-normalization modes. The fixture's expected code does not supply the missing test. The CLI marks such cases unimplemented and the independent tests exercise explicit state transitions.

9. **Historical ward assent requires an independently authenticated anchor.** `spec/SPEC-05-contracts-and-credentials.md:45–46,51–52` couples the assent window to a verified contract or grant anchor and separately requires the ward assent's commitment. `vectors/RUNNERS.md:159` allows detached `anchor_height` and `anchor_time`. `d8-r1-1-historical-ward-contract-survives-0x0f-and-guardian-key-rot-admit` at `vectors/security-conformance.json:262451` presents a ward assent transaction at 749500 with no verified grant or contract transaction binding the same agreement. Specify the authenticated source of the historical evaluation time.

10. **Three positive Tier-2 pages begin with no name proof or expected cursor.** `profiles/PROFILE-artifact-v1.md:57,62,65` permits a header-only bridge only after a verified name cursor and requires page one to start with registration. `d14-b08-tier2-height0-matching-pinned-genesis-admit`, `d14-b08-tier2-bridging-next-header-checkpoint-admit`, and `d17-dec5-tier2-short-mtp-nc28-gt-median-admit` have empty updates and no expected cursor at `vectors/security-conformance.json:737604,737809,853227`. Header validity and name history validity therefore need distinct runner operations or complete cursor inputs. Also, `profiles/PROFILE-artifact-v1.md:86–89` sets the regtest legacy cutoff to zero and prescribes genesis version 1 alongside a chain-ID-one rule from height zero. State the genesis exception explicitly.

11. **Role and target bindings are missing from positive service fixtures.** Device-signed statements on local hosts require a configured trust root under `spec/SPEC-03-identity-and-custody.md:190`. Positive `d7-stmt-device-list-p256-admit` and `d14-b06-statement-config-section-l2-presence-admit` at `vectors/security-conformance.json:221322,699543` omit that pin. For migration staging, `spec/SPEC-07-services-and-portability.md:36` requires both executor identity/origin gates. `d9-m8-migration-stage-before-fencing-admit` at 378945 expects admission with `id/mail-host-b` absent from the destination name history. Add authoritative fixture inputs.

12. **A signed subcontract is the only agreement attested in a positive framework case.** `spec/SPEC-05-contracts-and-credentials.md:41` binds each party assent to its exact agreement ID. In `d7-bnd-framework-exact-window-and-unix-admit` at `vectors/security-conformance.json:226925,226937,226985`, both presented assents name the subcontract ID; the referenced framework has a different ID. `vectors/RUNNERS.md:71` also supplies a single clause-index map for both agreements. Specify whether the framework requires separate assents and how disclosures for the same index on two contracts are keyed.

13. **The regtest binding profile violates the generic registration cap.** `spec/SPEC-02-ledger-and-names.md:38` caps the voluntary delay at `D - 1000`. Line 49 fixes regtest `D = 30` and delay 35000. A validator applying both cannot register the specified profile. `d17-mut-binding-profile-zero-name_expiry_blocks-refuse` at `vectors/security-conformance.json:876378` uses these regtest defaults as the surrounding configuration. State the intended regtest exception and its validation order.

## MEDIUM

- **Delegation duplicate pools have two enforcement stages.** `spec/SPEC-01-wire-and-crypto.md:231–234` applies wire duplicate detection to capability and session quotas. `spec/SPEC-06-grants-and-delegation.md:105,157` assigns duplicate delegation pools to R8.5 with `GRANT_CHILD_WIDER`. `d17-mut-wire-duplicate-delegate-pool-key-refuse` at `vectors/security-conformance.json:876231` asks the wire-only runner for `WIRE_CONSTRAINT`. Specify which layer owns the check. A wire-valid document has no grant authority by itself.
- **Locator grammar conflicts.** `spec/SPEC-01-wire-and-crypto.md:225` permits IPFS CIDv0; `registry/locator-schemes.json:57–58` forbids it. `d17-mut-uri-ipfs-cidv0-qm` at `vectors/security-conformance.json:872100` follows the registry. The `seallink://` grammar in `registry/locator-schemes.json:86` uses `NameStr`, for which `schemas/common.schema.json:180–185` accepts a single segment. `d17-mut-uri-seallink-single-seg` at 871876 expects a refusal. The Go wire parser follows the published registry grammars.
- **Some optional service refusals lack a deterministic priority.** `d8-mk-2a-federation-wrong-network` at `vectors/security-conformance.json:345871` omits the journal mandatory under `spec/SPEC-07-services-and-portability.md:54` but expects `CHAIN_MISMATCH`. `d10-l1-bearer-class1-action-4000s-tip-stale` at 455794 omits mandatory `executor_cfg` under `spec/SPEC-06-grants-and-delegation.md:183` but expects the freshness verdict. `d17-mut-mig-missing-dest-manifest-refuse` at 993743 expects `SERVICE_MIGRATION_INVALID` where `spec/SPEC-07-services-and-portability.md:43–44` distinguishes missing receipt key from unresolved manifest. For comparison, `d17-mut-stmt-mig-accept-no-receipt-key-refuse` at 942069 expects `WIRE_SIGNATURE`; `spec/SPEC-03-identity-and-custody.md:116–117` assigns missing service receipt authority to the migration domain.
- **Some auth-upgrade inputs cannot establish nonce or RP continuity.** `spec/SPEC-03-identity-and-custody.md:178–181` requires a service-issued purpose-scoped nonce and the provisional RP binding. `vectors/RUNNERS.md:151` lists the journal and provisional RP as optional. In `d13-c2-auth-upgrade-audience-mismatch-refuse` at `vectors/security-conformance.json:674053` there is no journal to check, while `d17-mut-auth-upgrade-clock-eq-watermark-admit` at 895930 supplies a current RP without the previously enrolled RP. State how to authenticate the historical values or supply them.
- **Runner argument names and postconditions are incomplete.** The following inputs occur in the security suite outside the corresponding required/optional column. A schema field typed as an unconstrained object does not define what operation its value triggers. `d16-mut-federation-local-executor-mismatch-refuse` also uses a `policy.local_executor` object at `vectors/security-conformance.json:841077` where `spec/SPEC-07-services-and-portability.md:54` and `vectors/RUNNERS.md:195` name `local_executor_name`.

| Runner contract line in `vectors/RUNNERS.md` | Undocumented or alternative input | Example case in `vectors/security-conformance.json` |
| --- | --- | --- |
| 129, `opreturn_decode` | `script_pubkey_hex` for `script_hex` | 846111, `d17-dec2-0x13-80b-frame-valid-decode-admit` |
| 135, `init_verifier` | `binding_profile` | 876378, `d17-mut-binding-profile-zero-name_expiry_blocks-refuse` |
| 140, `issuer_role` | `require_custody_chain` | 893088, `d17-mut-issuer-role-custody-chain-unknown-spk-refuse` |
| 144, `statement` | `expected_rp_id`, `allowed_fido2_origins` | 744763, `d15-hw-statement-fido2-up-admit`; 940873, `d17-mut-stmt-fido2-exppol-no-rp-refuse` |
| 158, `origin_status` | `expect_slot_states` | 915261, `d17-mut-ga-guardian-name-missing-refuse` |
| 172, `log_checkpoint` | `expected_log_id`, `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, `reorg_prev_checkpoints_proof` | 952159, `d17-mut-log-cp-expected-log-id-mismatch-refuse`; 954066, `d17-mut-log-reorg-bad-wire-prev-refuse` |
| 190, `journal_cas_fence` | `mode` | 875892, `d17-mut-journal-normalize_qkey_bad` |

## LOW

- **Literal field names and direct suite coverage differ from the inventory.** `vectors/RUNNERS.md:203–204` names `raw_utf8` and `raw_hex`; see actual `input_utf8` in `jcs-utf16-key-order` at `vectors/wire-jcs-and-hashes.json:1094–1095` and the `input_hex` cases in the same file. Line 209 promises sparse-tree collision coverage; each of the four trees at lines 205, 230, 320 and 439 contains at most one real entry. Line 219 promises standalone AuxPoW/GetExpectedIndex checks under `namecoin_consensus_retargets`; `vectors/ledger-scripts-and-opreturn.json:255–282` contains three retarget heights. AuxPoW is exercised separately through the SPV runner. `vectors/RUNNERS.md:24` describes 42 security runners; the cases have 43 distinct runner names.
- **Trace fields described in prose live elsewhere in the JSON.** `vectors/RUNNERS.md:237` describes per-step `raw_message_hex` and `expected_journal_commitment`. Trace 01 provides `ledger_state.mime_bytes_hex` at `vectors/trace-01-mail-offline-revoke.json:528` and embeds commitments in journal write records in the steps starting at line 646. Line 942 is a separate seal-observation operation. `vectors/RUNNERS.md:239` describes `child_1_trace[]`, while `vectors/trace-03-delegation-pool-single-use.json:232,293,373` contains a keyed object. The runner reads the checked-in structure.

## Reproduce

From `cleanroom-impl/go/`, use Go 1.25 or later.

```sh
go test -race ./...
go vet ./...
go build -o /tmp/seallink-go ./cmd/seallink
/tmp/seallink-go --root ../.. --json > /tmp/seallink-go.ndjson
```

Standard output in JSON mode is NDJSON with one case per line, deterministic suite and case identifiers, actual and expected verdicts, refusal codes and comparison status. Summaries go to standard error. Exit 0 means all compared cases passed, 1 means a mismatch or incomplete operation, and 2 indicates a harness or input error. Add `--suite security-conformance` to run one suite. Direct counts use the harness's individual named assertions; the four sequential suites each have one end-to-end outcome. A trace stops at its first divergent operation to preserve state continuity.

## Audit result

The CLI emitted one record for every published dispatched case, every direct assertion identified by this harness and all four traces. The following totals come from the tested source in this commit. A mismatch can reflect incomplete implementation, a different first refusal or a fixture defect. The ranked findings above identify cases where the published materials themselves disagree.

| Suite | Passed | Mismatched | Unimplemented | Total |
| --- | ---: | ---: | ---: | ---: |
| `wire-jcs-and-hashes` | 89 | 3 | 0 | 92 |
| `ledger-scripts-and-opreturn` | 62 | 0 | 0 | 62 |
| `constraints-and-schemas` | 42 | 0 | 0 | 42 |
| `refusal-coverage-matrix` | 49 | 41 | 0 | 90 |
| `security-conformance` | 852 | 875 | 19 | 1746 |
| `trace-01-mail-offline-revoke` | 0 | 1 | 0 | 1 |
| `trace-02-guardian-succession-assent` | 0 | 1 | 0 | 1 |
| `trace-03-delegation-pool-single-use` | 0 | 1 | 0 | 1 |
| `trace-04-agent-guardian-intake` | 0 | 1 | 0 | 1 |
| **Total** | **1094** | **923** | **19** | **2036** |

Two complete executions produced identical NDJSON. Its SHA-256 is `3fca464a13739ae24669930fc808b4ea3d7754226dddd5d386ff0d171237675f`. `go test -race ./...`, `go vet ./...` and `go mod verify` passed.

### State-continuity controls

| Control | Observed strict behavior |
| --- | --- |
| Quota keys | Both embedded-pipe resource/unit pairs retain distinct balances through reservation and restart. |
| Fenced journal | Changing or omitting persisted chain scope prevents replay. The disk-backed restart control also recovers a pending local write through the external CAS witness. |
| Manifest reorg | A replacement confirmed manifest emits a manifest-head entry, carries the removed-set watermark through replay and refuses stale resurrection. |
| Three-hop log reorg | Two separately signed and witnessed three-hop checkpoint chains with different transaction IDs produce identical semantic state IDs and roots. A signed same-sequence batch-root mutation writes a durable LOG_COMPROMISED closure. |
| 80-byte voluntary rebind | Before maturity, admission remains pending. At maturity, malformed disclosed B₂ and withheld B₂ give different admission refusals but the same active tuple. Both recover through the same 0x0c successor at sequence 3. |
| Wire and snapshot boundaries | Dedicated tests exercise CBOR and I-JSON depths, numeric-key equality, active-block membership and every Profile-W input, including Namecoin-prefixed prevouts. |

### Remaining implementation limits

The Go module is a partial verifier and harness. A refusal reached before a later protocol stage contributes evidence only for that prefix. In particular, published positive origin fixtures stop before a full guardian quorum or capacity succession could run. Some fully witnessed paths still return an explicit incomplete result, including guardian roster and emancipation transitions, some recursive origin authority and historical credential checks, historical log-fraud and target-denial proofs, and custom binding-profile registration. Other limits include parts of local policy-apply, statement-cache continuity and origin-only mailbox authority. There was no live node run or independent Rust binary comparison in this audit.

### First divergence of each sequential trace

- `trace-01-mail-offline-revoke` — offline_issuer_admit_mail_read: expected ADMIT , observed REFUSE CHAIN_TX_CONSTRUCTION.
- `trace-02-guardian-succession-assent` — initial origin and guardian spines: expected ADMIT_WARD , observed REFUSE CHAIN_TX_CONSTRUCTION.
- `trace-03-delegation-pool-single-use` — child 1 mempool: expected REFUSE CHAIN_DEPTH_INSUFFICIENT, observed REFUSE CHAIN_FRAME_INVALID.
- `trace-04-agent-guardian-intake` — inactive_slot_2_refused: expected REFUSE GUARDIAN_INACTIVE, observed REFUSE CHAIN_TX_CONSTRUCTION.

### Index of divergent dispatched cases

Every dispatched mismatch and incomplete result is indexed below by exact file line and vector ID. Expand a runner to see its cases. The CLI reproduces the corresponding expected and actual outcomes. Individual entries in this index are observations; a source-level diagnosis appears in the ranked findings where established.

#### `vectors/refusal-coverage-matrix.json`

<details><summary>artifact_ticket (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 313 | `ARTIFACT_POLICY_DENIED` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |

</details>

<details><summary>assent (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 22353 | `GUARDIAN_INACTIVE` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 23106 | `GUARDIAN_QUORUM_UNMET` | `GUARDIAN_QUORUM_UNMET` | `CONTRACT_SEAL_MISSING` |
| 44789 | `WARD_AUTONOMOUS_FORBIDDEN` | `WARD_AUTONOMOUS_FORBIDDEN` | `CONTRACT_SEAL_MISSING` |

</details>

<details><summary>credential (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 12429 | `CRED_ISSUER_CLOSED` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 12624 | `CRED_REVOKED_FOR_CAUSE` | `CRED_REVOKED_FOR_CAUSE` | `CHAIN_TX_CONSTRUCTION` |
| 12810 | `CRED_WINDOW_CLOSED` | `CRED_WINDOW_CLOSED` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>invocation (25)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 2686 | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_FRAME_INVALID` |
| 5202 | `CHAIN_RECENCY_INVALID` | `CHAIN_RECENCY_INVALID` | `CHAIN_FRAME_INVALID` |
| 6462 | `CHAIN_TX_CONSTRUCTION` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 7712 | `CONTRACT_ASSENT_INVALID` | `CONTRACT_ASSENT_INVALID` | `CHAIN_FRAME_INVALID` |
| 8460 | `CONTRACT_CONFIG_MISMATCH` | `CONTRACT_CONFIG_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 10736 | `CONTRACT_SEAL_MISSING` | `CONTRACT_SEAL_MISSING` | `CHAIN_FRAME_INVALID` |
| 11500 | `CONTRACT_TERMS_MISMATCH` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 13960 | `GRANT_CHILD_WIDER` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 16696 | `GRANT_EXECUTOR_REF_FORBIDDEN` | `GRANT_EXECUTOR_REF_FORBIDDEN` | `CHAIN_FRAME_INVALID` |
| 18948 | `GRANT_ROW_STOPPED` | `GRANT_ROW_STOPPED` | `CHAIN_FRAME_INVALID` |
| 20431 | `GRANT_TARGET_UNAUTHORIZED` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 21102 | `GRANT_TEXT_FORBIDDEN` | `GRANT_TEXT_FORBIDDEN` | `CHAIN_FRAME_INVALID` |
| 25135 | `INVOKE_ACTION_DENIED` | `INVOKE_ACTION_DENIED` | `CHAIN_FRAME_INVALID` |
| 25760 | `INVOKE_CONSTRAINT_FAILED` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 26385 | `INVOKE_REPLAY` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 29999 | `MANIFEST_MISMATCH` | `MANIFEST_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 30543 | `MANIFEST_ROLLBACK` | `MANIFEST_ROLLBACK` | `CHAIN_FRAME_INVALID` |
| 31178 | `MANIFEST_UNAVAILABLE` | `MANIFEST_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 34155 | `NAME_ROLE_CHANGED` | `NAME_ROLE_CHANGED` | `WIRE_SIGNATURE` |
| 36029 | `NOTARY_REQUIRED` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 38817 | `QUOTA_CLOCK_REGRESSION` | `QUOTA_CLOCK_REGRESSION` | `JOURNAL_LOST` |
| 39454 | `QUOTA_EXCEEDED` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 40881 | `SEAL_SPENT` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` |
| 41507 | `SEAL_UNAVAILABLE` | `SEAL_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 42582 | `SERVICE_PROVIDER_UNBOUND` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>log_checkpoint (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 28890 | `LOG_COMPROMISED` | `LOG_COMPROMISED` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>migration (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 42129 | `SERVICE_MIGRATION_INVALID` | `SERVICE_MIGRATION_INVALID` | `NAME_NOT_FOUND` |

</details>

<details><summary>notary_act (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 29348 | `LOG_ENTRY_REVOKED` | `LOG_ENTRY_REVOKED` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>origin_status (6)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 23859 | `GUARDIAN_TIME_BOUNDARY` | `GUARDIAN_TIME_BOUNDARY` | `CHAIN_TX_CONSTRUCTION` |
| 24497 | `GUARDIAN_TRANSFER_PENDING` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 36894 | `ORIGIN_BINDING_INVALID` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 37532 | `ORIGIN_STATUS_INCOMPLETE` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 40096 | `RECOVERY_FORBIDDEN` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 43536 | `SUBJECT_ENDED` | `SUBJECT_ENDED` | `CHAIN_TX_CONSTRUCTION` |

</details>

#### `vectors/security-conformance.json`

<details><summary>artifact_ticket (18)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 510620 | `d11-artf-hardened-2of3-fsverity-and-release-floor-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 513584 | `d11-artf-absent-notary-target-veto-refuse` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 515144 | `d11-artf-verdict-inconclusive-abstains-quorum1-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 516577 | `d11-artf-verdict-inconclusive-not-pass-quorum2-refuse` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 518010 | `d11-artf-verdict-fail-veto-refuse` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 520958 | `d11-artf-release-only-ticket-bootstrap-valid-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 551491 | `d11-mut-ticket-release-revoked-policy-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 559864 | `d11-mut-ticket-revocable-notary-0x05-policy-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 562210 | `d11-mut-ticket-absent-notary-log-compromised` | `LOG_COMPROMISED` | `TICKET_PROOF_INVALID` |
| 566774 | `d11-mut-ticket-absent-notary-stale-heartbeat-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 568299 | `d11-mut-ticket-absent-notary-exact-heartbeat-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 569824 | `d11-mut-ticket-empty-req-claims-quorum-unmet-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 597325 | `d12-h3-untrusted-notary-wrong-target-ignored-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 598743 | `d12-h3-empty-required-claims-inconclusive-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 601524 | `d12-h3-0x0b-cred-issuer-closed-propagated` | `CRED_ISSUER_CLOSED` | `TICKET_PROOF_INVALID` |
| 617621 | `d12-mut-ticket-notary-wrong-genesis-chain-mismatch` | `CHAIN_MISMATCH` | `TICKET_PROOF_INVALID` |
| 619136 | `d12-mut-ticket-notary-act-journal-closed-denied` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |
| 645113 | `d13-m5-gatekeeper-fail-deny-wins-after-quorum-refuse` | `ARTIFACT_POLICY_DENIED` | `TICKET_PROOF_INVALID` |

</details>

<details><summary>assent (93)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 1279 | `stranger-signed-guardian-initial-rejected` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 2038 | `missing-guardian-assent-blocks-activation` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 52366 | `branch-ward-gc-wrong-ward-name` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 53123 | `branch-ward-old-revision-halted-after-roster-transition` | `GUARDIAN_QUORUM_UNMET` | `CONTRACT_SEAL_MISSING` |
| 54937 | `branch-ward-approval-item-revision-mismatch` | `GUARDIAN_QUORUM_UNMET` | `CONTRACT_SEAL_MISSING` |
| 55694 | `branch-ward-guardian-term-exceeds-majority` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 56451 | `branch-ward-guardian-term-expired` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 57208 | `branch-ward-duplicate-guardian-registration` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 58157 | `branch-ward-guardian-history-unavailable` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 58915 | `branch-ward-guardian-wrong-grant-key` | `WIRE_SIGNATURE` | `CONTRACT_SEAL_MISSING` |
| 59673 | `branch-ward-event-class-downgrade-with-full-quorum` | `GUARDIAN_QUORUM_UNMET` | `CONTRACT_SEAL_MISSING` |
| 60622 | `branch-assent-wrong-target-id` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 61003 | `branch-assent-expired` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 61384 | `branch-assent-wrong-party-role` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 61765 | `branch-assent-ward-missing-origin-bundle` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 62211 | `branch-assent-ward-bad-origin-bundle` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 62657 | `branch-assent-ward-origin-id-mismatch` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 98462 | `branch-ward-approval-item-revision-mismatch-1of2` | `GUARDIAN_QUORUM_UNMET` | `CONTRACT_SEAL_MISSING` |
| 99219 | `branch-ward-approval-guardian-owner-changed-at-tip` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 100002 | `branch-assent-adult-missing-signing-policy` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 119456 | `bnd-guardian-incoming-assent-exp-eq-iat-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 120213 | `bnd-guardian-calendar-term-exact-ceil-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 120970 | `bnd-guardian-calendar-term-exact-unix-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 121727 | `bnd-guardian-pending-exact-csv-delay-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 122747 | `bnd-roster-exact-effective-delay-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 183135 | `d7-b15-pre-effective-0x0d-on-new-vacant-burns-slot` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 184140 | `d7-r3h4-0x0e-without-bip68-csv-sequence-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 206032 | `d7-bnd-b15-exact-min-appoint-height-and-slot-depth-2-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 207054 | `d7-bnd-slot-0x0e-depth-1-lt-2-inactive` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 209570 | `d7-bnd-assent-exp-eq-iat-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 210314 | `d7-assent-ward-party-name-pin-mismatch-refuse` | `ORIGIN_BINDING_INVALID` | `CONTRACT_SEAL_MISSING` |
| 211091 | `d7-h32-autonomous-party-ward-missing-origin-bundle-refuse` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 211529 | `d7-h32-autonomous-party-masquerading-as-ward-refuse` | `WARD_AUTONOMOUS_FORBIDDEN` | `CONTRACT_SEAL_MISSING` |
| 212279 | `d7-h32-autonomous-party-signing-policy-mismatch-refuse` | `CONTRACT_ASSENT_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 257108 | `d7-bnd-slot-0x12-depth-eq-2-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 257868 | `d7-bnd-slot-0x12-depth-1-lt-2-inactive` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 262451 | `d8-r1-1-historical-ward-contract-survives-0x0f-and-guardian-key-rot-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 263351 | `d8-r1-1-historical-ward-contract-retroactive-0x0b-at-anchor-refuse` | `CRED_ISSUER_CLOSED` | `CONTRACT_SEAL_MISSING` |
| 264252 | `d8-r1-1-historical-ward-contract-0x0b-after-anchor-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 265153 | `d8-h32-ward-contract-assent-wrong-party-name-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 279825 | `d8-r2l02-0x0e-spoofed-truthy-selector-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 313954 | `d8-mk-assent-hist-slot-0x12-at-exact-eval-h-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 320549 | `d8-mk-ward-approvals-persisted-slot-closure` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 321333 | `d8-mk-ward-approvals-guardian-missing-grant-role` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 322123 | `d8-mk-slot-spend-at-exact-eval-h` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 322903 | `d8-mk-assent-autonomous-party-name-mismatch` | `CONTRACT_ASSENT_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 323311 | `d8-mk-assent-autonomous-retroactive-0x0b-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 350242 | `d9-b1-ward-assent-0x0b-grant-hc-minus-1-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 351038 | `d9-b1-ward-assent-0x0b-grant-hc-exact-refuse` | `CRED_ISSUER_CLOSED` | `CONTRACT_SEAL_MISSING` |
| 351834 | `d9-b1-ward-assent-0x0b-grant-hc-plus-1-refuse` | `CRED_ISSUER_CLOSED` | `CONTRACT_SEAL_MISSING` |
| 352630 | `d9-b1-ward-assent-0x0b-grant-successor-key-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 418826 | `d10-m6-ward-approvals-pass1-inactive-beats-pass2-0x0b` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 419629 | `d10-a17-live-ward-assent-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `CONTRACT_SEAL_MISSING` |
| 491956 | `d11-p01-verify-assent-superseded-b1-refuse-binding-invalid` | `ORIGIN_BINDING_INVALID` | `CONTRACT_SEAL_MISSING` |
| 492553 | `d11-p01-verify-assent-active-b2-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 530326 | `d11-mut-assent-unresolved-0x13-without-origin-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CONTRACT_SEAL_MISSING` |
| 576789 | `d11-bnd-assent-unresolved-0x13-at-exact-anchor-height-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CONTRACT_SEAL_MISSING` |
| 605164 | `d12-h5-assent-mempool-role-rotation-without-rbh-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 637612 | `d13-h2-0x0f-roster-revision-carried-over-slot-mutated-after-eff-h-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 640531 | `d13-h5-live-assent-anchor-height-none-0x0b-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 708896 | `d14-h08-ward-guardian-persisted-closure-exact-cutoff-refuse` | `CRED_ISSUER_CLOSED` | `CONTRACT_SEAL_MISSING` |
| 709877 | `d14-h08-ward-guardian-persisted-closure-before-cutoff-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 710858 | `d14-b10-assent-origin-party-name-mismatch-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 711482 | `d14-b10-ward-assent-party-name-mismatch-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 712439 | `d14-h08-historical-ward-assent-unanchored-backdating-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 713398 | `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 818286 | `d16-mut-ward-duplicate-guardian-signer-pk-across-slots-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 854361 | `d17-dec6b-ward-historical-assent-0x02-batch-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 899003 | `d17-mut-0x0e-csv-nonlist-inputs-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 900010 | `d17-mut-0x0e-csv-nonempty-scriptsig-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 901031 | `d17-mut-0x0e-csv-missing-sequence-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 902051 | `d17-mut-0x0e-csv-bad-sequence-str-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 903072 | `d17-mut-0x0e-csv-short-wit-len3-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 904092 | `d17-mut-0x0e-csv-odd-der-sig-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 905113 | `d17-mut-0x0e-csv-nonhex-der-sig-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 906134 | `d17-mut-0x0e-csv-nonhex-selector-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 907155 | `d17-mut-0x0e-csv-wrong-prevout-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 908176 | `d17-mut-ga-missing-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 909167 | `d17-mut-ga-bad-wire-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 910163 | `d17-mut-ga-wrong-party-role-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 911183 | `d17-mut-ga-expired-at-act-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 912203 | `d17-mut-ga-expires-eq-issued-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 913221 | `d17-mut-ga-ttl-259200-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 914241 | `d17-mut-ga-ttl-259201-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 917939 | `d17-mut-ga-journal-closure-eq-hc-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 918980 | `d17-mut-ga-journal-closure-gt-hc-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 920021 | `d17-mut-ga-0x0b-compromised-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 921074 | `d17-mut-trace-slot-0x0e-depth-5-of-6-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 922095 | `d17-mut-trace-slot-0x0e-depth-6-of-6-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 923116 | `d17-mut-trace-slot-active-to-vacant-depth-5-stays-active` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 924149 | `d17-mut-trace-slot-active-to-vacant-depth-6-vacated` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 945565 | `d17-mut-ward-approvals-guardian-rebound-unverified-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |
| 946322 | `d17-mut-ward-approvals-guardian-no-grant-role-refuse` | `GUARDIAN_INACTIVE` | `CONTRACT_SEAL_MISSING` |

</details>

<details><summary>auth_challenge (20)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 114809 | `bnd-auth-named-wrong-key-with-valid-seal-refuse` | `AUTH_KEY_UNPINNED` | `CHAIN_TX_CONSTRUCTION` |
| 666790 | `d13-c2-auth-salted-bip340-audience-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 667310 | `d13-c2-auth-salted-p256-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 667832 | `d13-c2-auth-salted-ed25519-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 672421 | `d13-c2-auth-proof-spent-seal-refuse` | `SEAL_SPENT` | `CHAIN_TX_CONSTRUCTION` |
| 738640 | `d15-hw-auth-challenge-ssh-ed25519-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 739140 | `d15-hw-auth-challenge-fido2-es256-uv-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 739650 | `d15-hw-auth-challenge-fido2-uv-unmet-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 740670 | `d15-hw-auth-challenge-fido2-entry-rpid-mismatch-refuse` | `AUTH_KEY_UNPINNED` | `CHAIN_TX_CONSTRUCTION` |
| 741180 | `d15-hw-auth-challenge-fido2-eddsa-up-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 774616 | `d16-b02-fido2-ed1-valid-cbor-map-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 782191 | `d16-b02-fido2-native-origin-with-allowlist-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 810402 | `d16-bnd-rpid-service-port-65535-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 857768 | `d17-bs3-fido2-namepin-service-id-expected-rp-id-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 858257 | `d17-bs3-fido2-subdomain-origin-phish-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 859233 | `d17-h12-fido2-cbor-depth-16-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 859721 | `d17-h12-fido2-cbor-empty-depth-16-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 874429 | `d17-mut-fido2-service-host-port-1-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 874917 | `d17-mut-fido2-service-host-port-65535-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 894959 | `d17-mut-auth-challenge-clock-eq-watermark-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>auth_upgrade (8)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 171719 | `d7-obj-auth-upgrade-valid-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 190623 | `d7-bnd-auth-upgrade-exact-120s-now-eq-iat-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 673014 | `d13-c2-auth-upgrade-p256-audience-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 674053 | `d13-c2-auth-upgrade-audience-mismatch-refuse` | `AUTH_CHALLENGE_INVALID` | `JOURNAL_LOST` |
| 741690 | `d15-hw-auth-upgrade-fido2-es256-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 742205 | `d15-hw-auth-upgrade-fido2-bad-rpid-refuse` | `AUTH_CHALLENGE_INVALID` | `AUTH_KEY_UNPINNED` |
| 742719 | `d15-hw-auth-upgrade-fido2-uv-unmet-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 895930 | `d17-mut-auth-upgrade-clock-eq-watermark-admit` | `ADMIT` | `AUTH_KEY_UNPINNED` |

</details>

<details><summary>bearer_session (6)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 455794 | `d10-l1-bearer-class1-action-4000s-tip-stale` | `CHAIN_TIP_STALE` | `SESSION_INVALID` |
| 665463 | `d13-mk-bearer-session-executor-mismatch-refuse` | `GRANT_EXECUTOR_MISMATCH` | `SESSION_INVALID` |
| 665904 | `d13-mk-bearer-session-missing-required-quota-refuse` | `QUOTA_EXCEEDED` | `SESSION_INVALID` |
| 990865 | `d17-mut-bearer-session-nbh-eq-recent-admit` | `ADMIT` | `SESSION_INVALID` |
| 991314 | `d17-mut-bearer-session-mechanical-terms-text-refuse` | `GRANT_TEXT_FORBIDDEN` | `SESSION_INVALID` |
| 991765 | `d17-mut-bearer-session-depth2-parent-missing-req-quota-refuse` | `QUOTA_EXCEEDED` | `SESSION_INVALID` |

</details>

<details><summary>commit_edge (25)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 266051 | `d8-r1-2-commit-result-idempotent-same-receipt-zero-writes-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 266772 | `d8-r1-2-commit-result-conflicting-receipt-refuse` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 267880 | `d8-r1-2-commit-result-receipt-reserved-mismatch-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 268559 | `d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 328036 | `d8-mk-commit-wrong-network` | `CHAIN_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 328714 | `d8-mk-commit-wrong-executor` | `GRANT_EXECUTOR_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 329392 | `d8-mk-commit-wrong-action` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 330070 | `d8-mk-commit-wrong-grant-id` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 330749 | `d8-mk-commit-wrong-settlement-len` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 331416 | `d8-mk-commit-unknown-settlement-key` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 332094 | `d8-mk-commit-reserved-mismatch-settled-eq-res` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 332772 | `d8-mk-commit-actual-usage-mismatch` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 353425 | `d9-b2-crossed-order-settlements-golden-order-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 354401 | `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 355633 | `d9-b2-uncertain-refund-forbidden-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 364289 | `d9-m3-single-use-self-contained-restart-commit-admit` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 365042 | `d9-m3-commit-action-mismatch-from-reservation-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 365752 | `d9-m3-single-use-auto-derived-use-txid-admit` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 366504 | `d9-m3-commit-mismatched-grant-id-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 423610 | `d10-m2-mixed-defect-receipt-overrun-beats-wire-member` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 424581 | `d10-l12-extra-actual-quota-usage-key-wire-member` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 425551 | `d10-l12-own-vs-row-different-settled-wire-member` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 426518 | `d10-m5-settlement-recorded-at-equals-receipt-recorded-at` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 427487 | `d10-m4-uncertain-admit-replay-returns-uncertain-then-reconciles` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 428540 | `d10-l11-single-use-uncertain-then-executed-single-closure` | `ADMIT` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>contract_assents (7)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 63414 | `branch-contract-assents-invalid-member` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 63825 | `branch-contract-assents-duplicate-party` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 64264 | `branch-contract-assents-missing-party` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 160780 | `d7-r1c-multi-ward-contract-assents-admit` | `ADMIT` | `CONTRACT_SEAL_MISSING` |
| 162070 | `d7-r1c-multi-ward-missing-second-bundle-refuse` | `ORIGIN_UNVERIFIED` | `CONTRACT_SEAL_MISSING` |
| 163049 | `d7-b10-assent-freshness-past-72h-at-anchor-time-refuse` | `CONTRACT_ASSENT_INVALID` | `CONTRACT_SEAL_MISSING` |
| 935044 | `d17-mut-contract-assents-dup-party-identity-refuse` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>credential (36)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 14185 | `accept-0x0b-retired-key-a-before-cutoff-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 14371 | `accept-0x0b-retired-key-a-at-cutoff-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 14557 | `accept-0x0b-successor-key-b-survives-break-a` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 65206 | `branch-cred-before-not-before-height` | `CRED_WINDOW_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 123610 | `bnd-cred-exact-min-depth-and-not-before-eq-tip-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 169093 | `d7-d6-eternal-credential-subject-name-pin-at-h-anchor-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 169562 | `d7-d6-credential-subject-origin-mode-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 170263 | `d7-r3h8-credential-not-after-unix-expired-refuse` | `CRED_WINDOW_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 170971 | `d7-obj-credential-withdrawal-0x0a-refuse` | `CRED_REVOKED_FOR_CAUSE` | `CHAIN_TX_CONSTRUCTION` |
| 212687 | `d7-d6-credential-subject-origin-mismatch-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 213387 | `d7-bnd-credential-not-after-unix-eq-now-refuse` | `CRED_WINDOW_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 214095 | `d7-r3h8-credential-withdrawal-mismatched-doc-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 289027 | `d8-r2-03-credential-origin-mode-missing-bundle-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 289463 | `d8-d6-eternal-origin-credential-survives-subject-end-and-open-claims-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 323748 | `d8-mk-credential-persisted-closure` | `CRED_REVOKED_FOR_CAUSE` | `CHAIN_TX_CONSTRUCTION` |
| 367163 | `d9-m5-eternal-origin-cred-between-h-origin-and-h-binding-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 367874 | `d9-m5-eternal-origin-cred-before-h-origin-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 444667 | `d10-l1-slnk-0x13-forward-only-before-hframe-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 445110 | `d10-l1-slnk-0x13-forward-only-at-hframe-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 445553 | `d10-l1-slnk-0x1b-forward-only-before-hframe-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 445996 | `d10-l1-slnk-0x13-malformed-outer-frame-invalid` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 446438 | `d10-l1-slnk-non-sighash-all-0x1b-inert-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 446880 | `d10-l1-slnk-non-sighash-all-0x0b-bad-hc-inert-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 447322 | `d10-l1-slnk-sighash-all-0x0b-bad-hc-frame-invalid` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 606708 | `d12-mut-rebound-pin-superseded-b1-cred-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 632891 | `d13-blk6-0x0b-after-cold-rotation-p1-to-p2-refuse-cred-issuer-closed` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 650164 | `d13-mk-rebound-pin-at-exact-h13-boundary-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 687506 | `d14-b09-frame-bad-forward-only-before-h-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 687982 | `d14-b09-frame-bad-forward-only-at-exact-h-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 749679 | `d15-cred-log-tracked-valid-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 750771 | `d15-cred-log-tracked-revoked-refuse` | `LOG_ENTRY_REVOKED` | `CHAIN_FRAME_INVALID` |
| 751460 | `d15-cred-log-tracked-reinstated-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 752168 | `d15-cred-log-tracked-reinstated-disallowed-refuse` | `LOG_ENTRY_REVOKED` | `CHAIN_FRAME_INVALID` |
| 789637 | `d16-b05-log-tracked-cred-historical-subject-expired-after-hcp-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 794964 | `d16-h03-heartbeat-max-blocks-credential-refuse` | `CRED_WINDOW_CLOSED` | `CHAIN_FRAME_INVALID` |
| 893870 | `d17-mut-rebound-pin-hist-oid-mismatch-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>federation (27)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 13494 | `federation-contour-a-p256-l2-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 299172 | `d8-2a-federation-missing-holder-manifest-refuse` | `MANIFEST_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 300406 | `d8-2a-federation-direct-hop-with-manifest-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 301036 | `d8-2a-federation-manifest-missing-devices-set-refuse` | `DEVICE_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 345871 | `d8-mk-2a-federation-wrong-network` | `CHAIN_MISMATCH` | `FEDERATION_POLICY_DENIED` |
| 346681 | `d8-mk-2a-federation-screening-exact-nb-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 431316 | `d10-h12-federation-pii-spent-seal-refuse` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` |
| 431987 | `d10-m13-federation-pii-missing-device-list-device-unauthorized` | `DEVICE_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 463884 | `d10-l1-federation-screening-rotated-role-refuse` | `NAME_ROLE_CHANGED` | `FEDERATION_POLICY_DENIED` |
| 464389 | `d10-l1-federation-screening-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `FEDERATION_POLICY_DENIED` |
| 464895 | `d10-l1-federation-screening-bad-issuance-anchor-refuse` | `CHAIN_FRAME_INVALID` | `FEDERATION_POLICY_DENIED` |
| 466677 | `d10-l1-federation-ward-screening-admit` | `ADMIT` | `NAME_ROLE_CHANGED` |
| 467717 | `d10-l1-federation-ward-pii-deferred-refuse` | `WARD_AUTONOMOUS_FORBIDDEN` | `FEDERATION_POLICY_DENIED` |
| 468762 | `d10-l1-federation-ward-missing-origin-bundle-refuse` | `ORIGIN_UNVERIFIED` | `NAME_ROLE_CHANGED` |
| 476759 | `d10-l1-federation-unrelated-origin-bundle-refuse` | `ORIGIN_BINDING_INVALID` | `FEDERATION_POLICY_DENIED` |
| 477826 | `d10-l1-federation-0x0b-exact-tip-height-refuse` | `CRED_ISSUER_CLOSED` | `FEDERATION_POLICY_DENIED` |
| 622993 | `d12-mut-fed-role-cred-issuer-closed-above-tip-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 623429 | `d12-mut-fed-role-changed-below-rbh-refuse` | `NAME_ROLE_CHANGED` | `CHAIN_FRAME_INVALID` |
| 623865 | `d12-mut-fed-role-changed-exact-rbh-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 666345 | `d13-mk-federation-grant-issuer-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `FEDERATION_POLICY_DENIED` |
| 715303 | `d14-h08-federation-missing-issuance-txid-refuse` | `CHAIN_FRAME_INVALID` | `FEDERATION_POLICY_DENIED` |
| 841604 | `d16-mut-federation-missing-contract-refuse` | `CONTRACT_NOT_PRESENTED` | `FEDERATION_POLICY_DENIED` |
| 842031 | `d16-mut-federation-missing-framework-contract-refuse` | `CONTRACT_NOT_PRESENTED` | `FEDERATION_POLICY_DENIED` |
| 842512 | `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` | `GRANT_WINDOW_CLOSED` | `FEDERATION_POLICY_DENIED` |
| 843181 | `d16-bnd-federation-recent-block-eq-anchor-height-refuse` | `CHAIN_RECENCY_INVALID` | `FEDERATION_POLICY_DENIED` |
| 996682 | `d17-mut-fed-nbh-lt-recent-refuse` | `GRANT_WINDOW_CLOSED` | `CHAIN_RECENCY_INVALID` |
| 997139 | `d17-mut-fed-nbh-eq-recent-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>historical_rereg (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 102334 | `accept-historical-eternal-credential-survives-expiry-and-reregistration` | `ADMIT` | `NAME_EXPIRED` |

</details>

<details><summary>invocation (165)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 11425 | `mail-send-under-mail-read-executor-ref-returns-invoke-action-denied` | `INVOKE_ACTION_DENIED` | `CHAIN_FRAME_INVALID` |
| 66020 | `branch-inv-step10d-grant-executor-mismatch` | `GRANT_EXECUTOR_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 67772 | `branch-inv-journal-role-changed-closure` | `NAME_ROLE_CHANGED` | `CHAIN_FRAME_INVALID` |
| 72700 | `branch-fw-contract-missing-seal` | `CONTRACT_SEAL_MISSING` | `CONTRACT_ASSENT_INVALID` |
| 73503 | `branch-fw-contract-spent-seal` | `SEAL_SPENT` | `CONTRACT_ASSENT_INVALID` |
| 74315 | `branch-contract-grant-window-outside` | `CONTRACT_TERMS_MISMATCH` | `CONTRACT_ASSENT_INVALID` |
| 77391 | `branch-delegation-win_wide` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 78509 | `branch-delegation-p2wpkh_cseal` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 79073 | `branch-delegation-su_cseal` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 79641 | `branch-issuance-missing-tx` | `CHAIN_FRAME_INVALID` | `CHAIN_DEPTH_INSUFFICIENT` |
| 83424 | `branch-exec-ref-missing-holder-name` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 84055 | `branch-exec-ref-missing-provider-name` | `NAME_NOT_FOUND` | `CHAIN_FRAME_INVALID` |
| 84640 | `branch-exec-ref-missing-provider-manifest` | `MANIFEST_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 85201 | `branch-exec-ref-provider-key-mismatch` | `GRANT_EXECUTOR_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 87186 | `branch-executor-unsupported-action` | `INVOKE_ACTION_DENIED` | `CHAIN_FRAME_INVALID` |
| 87809 | `branch-agm-wrong-ward-target` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_TX_CONSTRUCTION` |
| 88634 | `branch-agm-wrong-args-revision` | `GUARDIAN_QUORUM_UNMET` | `CHAIN_TX_CONSTRUCTION` |
| 89459 | `branch-agm-raw-message-hash-mismatch` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_TX_CONSTRUCTION` |
| 100867 | `branch-inv-contract-seal-spent` | `SEAL_SPENT` | `CHAIN_FRAME_INVALID` |
| 124021 | `bnd-inv-now-eq-iat-and-settle-eq-0-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 125280 | `bnd-grant-exact-window-recency-rk-depth-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 126047 | `bnd-grant-recency-a-eq-r-refuse` | `CHAIN_RECENCY_INVALID` | `CHAIN_FRAME_INVALID` |
| 127452 | `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 128291 | `bnd-delegation-same-action-wrong-target-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 135003 | `bnd-delegation-child-not-before-earlier-than-root-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 135860 | `bnd-direct-grant-same-executor-name-wrong-key-refuse` | `GRANT_EXECUTOR_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 139149 | `d7-b01-control-owner-mailbox-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 139779 | `d7-b01-foreign-issuer-concrete-executor-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 140455 | `d7-b01-foreign-issuer-executor-ref-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 141132 | `d7-b01-foreign-station-host-target-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 143223 | `d7-b03-ward-plain-grant-no-guardian-context-refuse` | `WARD_AUTONOMOUS_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 144044 | `d7-b03-guardians-of-ward-x-into-pinned-ward-y-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_TX_CONSTRUCTION` |
| 144891 | `d7-b04-valid-notary-act-child-within-parent-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 145880 | `d7-b04-required-act-junk-object-refuse` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 146813 | `d7-b04-required-act-string-refuse` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 147744 | `d7-b04-required-act-wrong-child-refuse` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 148733 | `d7-b04-revoked-notary-act-0x05-refuse` | `CRED_REVOKED_FOR_CAUSE` | `CHAIN_FRAME_INVALID` |
| 151530 | `d7-b06-exact-key-mismatch-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 152400 | `d7-b06-member-class-valid-members-list-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 153605 | `d7-b06-member-class-absent-member-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_TX_CONSTRUCTION` |
| 158246 | `d7-b08-quota-consuming-action-missing-required-quota-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 159211 | `d7-b10-issuance-prep-without-assent-addrs-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 159996 | `d7-r3b5-grant-wider-than-machine-clause-terms-refuse` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 180961 | `d7-r1b-closed-bracket-unified-clock-advances-past-exp-refuse` | `INVOKE_TIME_INVALID` | `CHAIN_FRAME_INVALID` |
| 185158 | `d7-b08-agent-session-checkpoint-zero-debit-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 222938 | `d7-bnd-inv-iat-eq-now-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 224924 | `d7-b02-issuer-origin-binding-name-mismatch-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 226925 | `d7-bnd-framework-exact-window-and-unix-admit` | `ADMIT` | `CONTRACT_ASSENT_INVALID` |
| 230300 | `d7-bnd-fw-not-after-unix-eq-now-refuse` | `GRANT_WINDOW_CLOSED` | `CONTRACT_ASSENT_INVALID` |
| 231144 | `d7-bnd-contract-not-after-unix-eq-now-refuse` | `GRANT_WINDOW_CLOSED` | `CONTRACT_ASSENT_INVALID` |
| 232773 | `d7-grant-window-wider-than-contract-refuse` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 233557 | `d7-d05-grant-recipient-not-contract-party-refuse` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 234342 | `d7-bnd-r3b5-machine-clause-exact-window-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 235128 | `d7-agent-session-start-missing-contract-config-refuse` | `CONTRACT_CONFIG_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 235912 | `d7-bnd-delegation-row-created-eq-recent-block-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 237644 | `d7-b04-required-act-missing-notary-act-refuse` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 238529 | `d7-bnd-b09-grant-not-after-eq-issuer-expiry-at-issuance-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 239787 | `d7-b01-concrete-executor-unbound-in-manifest-refuse` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |
| 240431 | `d7-b03-guardian-msg-missing-pinned-ward-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_FRAME_INVALID` |
| 241358 | `d7-b03-guardian-msg-autonomous-issuer-refuse` | `WARD_AUTONOMOUS_FORBIDDEN` | `CHAIN_FRAME_INVALID` |
| 242286 | `d7-b03-guardian-msg-args-origin-mismatch-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_TX_CONSTRUCTION` |
| 273391 | `d8-1b-state4-emancipated-subject-e2e-grant-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 274791 | `d8-1b-state4-emancipated-subject-routine-owner-rotation-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 281488 | `d8-g7-01-station-default-fail-closed-foreign-issuer-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 282258 | `d8-g7-01-station-owner-self-issuer-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 283085 | `d8-g7-02-required-quota-wrong-resource-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 285359 | `d8-g7-08-concrete-mail-missing-holder-manifest-refuse` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |
| 285913 | `d8-m3-missing-stop-coin-tx-fails-closed-refuse` | `SEAL_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 286803 | `d8-r3-b1-child-0x01-missing-seal-linkage-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 287450 | `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` | `CONTRACT_TERMS_MISMATCH` | `CHAIN_FRAME_INVALID` |
| 301660 | `d8-mk-append-journal-fenced` | `JOURNAL_FENCED` | `CHAIN_FRAME_INVALID` |
| 302296 | `d8-mk-append-journal-lost` | `JOURNAL_LOST` | `CHAIN_FRAME_INVALID` |
| 324702 | `d8-mk-target-regex-mismatch-unauthorized` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 326127 | `d8-mk-h6-linkage-same-block-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 326756 | `d8-mk-h6-linkage-future-block-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 327386 | `d8-mk-h6-non-linkage-same-block-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 347669 | `d8-mk-write-race-cas-fenced` | `JOURNAL_FENCED` | `CHAIN_FRAME_INVALID` |
| 348306 | `d8-mk-write-race-cas-lost` | `JOURNAL_LOST` | `CHAIN_FRAME_INVALID` |
| 348943 | `d8-mk-write-race-value-error-wire-size` | `WIRE_SIZE` | `CHAIN_FRAME_INVALID` |
| 422991 | `d10-m7-mailbox-missing-executor-pin-refuse` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |
| 440825 | `d10-h15-mail-read-missing-meta-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 441459 | `d10-h15-mail-read-wrong-folder-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 442098 | `d10-h15-mail-read-wrong-domain-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 442737 | `d10-h15-mail-read-over-max-bytes-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 443376 | `d10-h15-mail-read-exact-max-bytes-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 529674 | `d11-mut-grant-unresolved-0x13-without-origin-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_FRAME_INVALID` |
| 596238 | `d12-h1-invocation-after-cancelled-0x13-with-origin-bundle-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 646829 | `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 650807 | `d13-mk-rebound-pin-missing-bundle-in-oid-map-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_FRAME_INVALID` |
| 745773 | `d15-hw-grant-recipient-p256-invocation-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 746405 | `d15-hw-grant-recipient-ssh-ed25519-invocation-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 747037 | `d15-hw-grant-recipient-fido2-uv-invocation-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 748313 | `d15-hw-grant-recipient-group-ed25519-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 763702 | `d15-grant-not-after-unix-before-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 764962 | `d15-child-not-after-unix-equal-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 765834 | `d15-child-not-after-unix-wider-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 766706 | `d15-child-not-after-unix-omitted-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 783747 | `d16-q5-contract-bound-name-recipient-fido2-uv-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 785321 | `d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 786988 | `d16-q5-name-recipient-spent-auth-seal-refuse` | `SEAL_SPENT` | `CHAIN_TX_CONSTRUCTION` |
| 787844 | `d16-q8-child-min-presence-wider-than-parent-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_TX_CONSTRUCTION` |
| 788765 | `d16-q8-child-min-depth-lower-than-parent-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 798601 | `d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse` | `GRANT_WINDOW_CLOSED` | `CHAIN_FRAME_INVALID` |
| 803329 | `d16-h09-role-key-64hex-to-hashpin-same-policy-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 803983 | `d16-h10-seallink-cost-uses-max-cost-not-max-tokens-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 804622 | `d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 809065 | `d16-h13-rebracket-clock-watermark-regression-refuse` | `CHAIN_CLOCK_ERROR` | `CHAIN_FRAME_INVALID` |
| 809702 | `d16-h13-rebracket-future-bound-exceeded-refuse` | `CHAIN_CLOCK_ERROR` | `CHAIN_FRAME_INVALID` |
| 811412 | `d16-mut-quota-tokens-missing-max-tokens-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 812049 | `d16-mut-quota-coins-missing-amount-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 812686 | `d16-mut-quota-non-integer-arg-fail-closed-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 813868 | `d16-bnd-rebracket-future-bound-exact-600-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 826276 | `d16-bnd-framework-not-after-unix-exact-eq-refuse` | `GRANT_WINDOW_CLOSED` | `CONTRACT_ASSENT_INVALID` |
| 827119 | `d16-bnd-contract-not-after-unix-exact-eq-refuse` | `GRANT_WINDOW_CLOSED` | `CHAIN_FRAME_INVALID` |
| 830815 | `d16-bnd-d2-exact-name-min-presence-equal-up-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 857139 | `d17-bs1-prevout-witness-pk-mismatch-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 863137 | `d17-bs4-orphan-issuance-block-hash-refuse` | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_OBSERVATION_VOID` |
| 865935 | `d17-h07-mailbox-bindings-missing-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 866551 | `d17-h07-mailbox-bindings-wrong-registration-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 867811 | `d17-l322-mail-send-underdeclared-size-bytes-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 878542 | `d17-mut-witness-w-empty-inputs-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 879160 | `d17-mut-witness-w-non-dict-input-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 879780 | `d17-mut-witness-w-short-witness-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 880407 | `d17-mut-witness-w-odd-last-wit-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 881035 | `d17-mut-witness-w-nonhex-last-wit-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 881663 | `d17-mut-witness-w-missing-prev-spk-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 882291 | `d17-mut-witness-w-nonhex-prev-spk-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 882920 | `d17-mut-witness-w-non-segwit-v0-spk-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 883549 | `d17-mut-witness-w-p2wsh-sha256-mismatch-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 884178 | `d17-mut-witness-w-odd-sig-wit-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 884807 | `d17-mut-witness-w-nonhex-sig-wit-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 885436 | `d17-mut-witness-w-bad-der-0x30-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 886065 | `d17-mut-witness-w-no-sig-in-wit-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 969247 | `d17-mut-target-auth-exec-ref-label-mismatch-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 969747 | `d17-mut-target-auth-missing-mailbox-bindings-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 970361 | `d17-mut-target-auth-mailbox-origin-mismatch-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 970979 | `d17-mut-target-auth-mailbox-entry-missing-refuse` | `GRANT_TARGET_UNAUTHORIZED` | `CHAIN_FRAME_INVALID` |
| 971601 | `d17-mut-admit-bundle-manifests-nondict-refuse` | `WIRE_JSON` | `CHAIN_FRAME_INVALID` |
| 972651 | `d17-mut-admit-fido2-name-recipient-no-rp-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 973795 | `d17-mut-admit-not-after-unix-minus1-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 974263 | `d17-mut-where-maxbytes-arg-fails-pred` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 974732 | `d17-mut-where-maxbytes-arg-lt-actual-refuse` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 975201 | `d17-mut-where-maxbytes-arg-eq-actual-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 975670 | `d17-mut-where-sender-domain-meta-fail` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 976135 | `d17-mut-where-nonmeta-arg-missing` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 976597 | `d17-mut-where-nonmeta-arg-pred-fail` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 977062 | `d17-mut-where-nonmailread-actual-meta-fail` | `INVOKE_CONSTRAINT_FAILED` | `CHAIN_FRAME_INVALID` |
| 977527 | `d17-mut-admit-nbh-lt-recent-refuse` | `GRANT_WINDOW_CLOSED` | `CHAIN_RECENCY_INVALID` |
| 977994 | `d17-mut-admit-nbh-eq-recent-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 979093 | `d17-mut-admit-depth2-parent-template-missing-req-quota-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 979790 | `d17-mut-contract-seal-depth-insufficient-unavailable-refuse` | `SEAL_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 980573 | `d17-mut-contract-seal-missing-tx-refuse` | `CONTRACT_SEAL_MISSING` | `CHAIN_FRAME_INVALID` |
| 982905 | `d17-mut-iss-anchor-fee-input-same-height-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 983554 | `d17-mut-iss-anchor-0x02-sibling-linkage-same-h-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 984239 | `d17-mut-delegation-child-wider-not-after-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 998518 | `d17-logic-witness-w-p2wpkh-bad-prefix-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 999147 | `d17-logic-witness-w-p2wsh-bad-prefix-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 999776 | `d17-logic-0x02-sib-vout0-same-h-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 1000458 | `d17-logic-0x02-sib-missing-seal-same-h-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 1001140 | `d17-logic-0x02-sib-bad-witw-same-h-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 1001825 | `d17-logic-target-auth-wrong-label-refuse` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |
| 1002477 | `d17-logic-target-auth-wrong-provider-pin-refuse` | `SERVICE_PROVIDER_UNBOUND` | `CHAIN_FRAME_INVALID` |
| 1003129 | `d17-logic-delegation-child-drops-quota-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 1003825 | `d17-logic-delegation-member-class-mode-key-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_FRAME_INVALID` |
| 1004973 | `d17-logic-delegation-member-class-weak-presence-refuse` | `GRANT_CHILD_WIDER` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>issuer_role (4)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 14743 | `accept-0x0b-other-role-notary-unaffected` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 112513 | `bnd-0b-hc-eq-inclusion-and-anchor-eq-min-hc-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 112985 | `bnd-0b-single-hc-eq-inclusion-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 892690 | `d17-mut-0x0b-hc-eq-reg-height-compromised-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>journal_cas_fence (19)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 875892 | `d17-mut-journal-normalize_qkey_bad` | `WIRE_MEMBER` | `UNIMPLEMENTED` |
| 875908 | `d17-mut-journal-bind_nonempty` | `CHAIN_MISMATCH` | `UNIMPLEMENTED` |
| 875924 | `d17-mut-journal-bind_ew_mismatch` | `CHAIN_MISMATCH` | `UNIMPLEMENTED` |
| 875940 | `d17-mut-journal-cont_unbound` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 875956 | `d17-mut-journal-cont_ew_net` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 875972 | `d17-mut-journal-cont_wrong_jid` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 875988 | `d17-mut-journal-cont_recovery_fenced` | `JOURNAL_FENCED` | `UNIMPLEMENTED` |
| 876004 | `d17-mut-journal-cont_recovery_eq_fenced` | `JOURNAL_FENCED` | `UNIMPLEMENTED` |
| 876020 | `d17-mut-journal-cont_recovery_gt_admit` | `ADMIT` | `UNIMPLEMENTED` |
| 876036 | `d17-mut-journal-unbound_append` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 876052 | `d17-mut-journal-uncertain_nonzero_released` | `WIRE_MEMBER` | `UNIMPLEMENTED` |
| 876068 | `d17-mut-journal-closure_fenced` | `JOURNAL_FENCED` | `UNIMPLEMENTED` |
| 876084 | `d17-mut-journal-closure_lost` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 876100 | `d17-mut-journal-closure_wire_val` | `WIRE_SIZE` | `UNIMPLEMENTED` |
| 876116 | `d17-mut-journal-wrong_jid` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 876132 | `d17-mut-journal-pos_ahead` | `JOURNAL_FENCED` | `UNIMPLEMENTED` |
| 876148 | `d17-mut-journal-wrong_commit` | `JOURNAL_LOST` | `UNIMPLEMENTED` |
| 876164 | `d17-mut-journal-commit_non_str_qkey` | `WIRE_MEMBER` | `UNIMPLEMENTED` |
| 876180 | `d17-mut-journal-commit_dup_norm_qkey` | `WIRE_MEMBER` | `UNIMPLEMENTED` |

</details>

<details><summary>log_checkpoint (35)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 493150 | `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 493612 | `d11-0x14-checkpoint-seq2-chained-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 494148 | `d11-0x14-checkpoint-seq4-terminal-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 494726 | `d11-0x14-o1-handover-seq1-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 495341 | `d11-0x14-o1-handover-seq1-mismatch-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 532632 | `d11-mut-cp-depth-exact-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 580991 | `d11-bnd-cp-idempotent-same-seq-log-head-zero-writes` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 583473 | `d12-b1-cross-issuer-log-id-forgery-cp-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 584577 | `d12-b1-same-seq-equivocation-journal-compromised` | `LOG_COMPROMISED` | `CHAIN_FRAME_INVALID` |
| 585087 | `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 586884 | `d12-b2-forged-cp2-spending-random-utxo-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 587370 | `d12-b2-unauthenticated-o1-handover-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 587921 | `d12-b2-compromised-predecessor-o1-handover-refuse` | `LOG_COMPROMISED` | `CHAIN_TX_CONSTRUCTION` |
| 613151 | `d12-mut-cp-handover-unanchored-pred-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 613761 | `d12-mut-cp-handover-persisted-pred-compromised` | `LOG_COMPROMISED` | `CHAIN_TX_CONSTRUCTION` |
| 614920 | `d12-mut-cp-terminal-journal-same-seq-equivocation` | `LOG_COMPROMISED` | `CHAIN_FRAME_INVALID` |
| 616482 | `d12-mut-cp-missing-block-hash-chain-unhealthy` | `CRED_ANCHOR_MISSING` | `CHAIN_UNHEALTHY` |
| 628343 | `d13-blk2-deep-20-hop-0x14-chain-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 631700 | `d13-blk5-handover-log-id-omitting-predecessor-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 632292 | `d13-blk5-log-head-cross-issuer-hijack-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 641899 | `d13-h7a-log-head-equivocation-writes-durable-closure` | `LOG_COMPROMISED` | `FAIL` |
| 642410 | `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head` | `ADMIT` | `FAIL` |
| 644111 | `d13-m4-maturing-0x14-successor-allows-prev-head-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 656245 | `d13-mk-handover-closed-predecessor-log-refuse` | `LOG_COMPROMISED` | `CHAIN_TX_CONSTRUCTION` |
| 656855 | `d13-mk-handover-predecessor-cycle-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 657409 | `d13-mk-handover-malformed-predecessor-item-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 657940 | `d13-mk-handover-non-terminal-predecessor-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 717953 | `d14-b07-log-handover-2hop-iterative-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 718660 | `d14-b07-pred-chain-257-hops-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 725641 | `d14-b07-handover-from-non-terminal-checkpoint-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 726851 | `d14-b07-journal-grandparent-closed-refuse` | `LOG_COMPROMISED` | `CHAIN_FRAME_INVALID` |
| 731751 | `d14-b12-eol-terminal-p2a-plus-change-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 790327 | `d16-h02-honest-rbf-same-checkpoint-state-id-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 956277 | `d17-mut-log-reorg-equivocation-log-compromised-refuse` | `LOG_COMPROMISED` | `FAIL` |
| 956838 | `d17-mut-log-reorg-same-state-id-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>log_fraud (23)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 496457 | `d11-fraud-mode2-unified-100pct-close` | `LOG_COMPROMISED` | `CHAIN_FRAME_INVALID` |
| 497288 | `d11-fraud-mode2-revocation-omission-same-seq-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 497942 | `d11-fraud-mode2-revocation-omission-descendant-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 498598 | `d11-fraud-mode3a-illegal-deletion-to-empty-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 499257 | `d11-fraud-mode3b-state-seq-rollback-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 499958 | `d11-fraud-mode3c-adjacent-broken-prev-record-id-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 501362 | `d11-fraud-mode4-seq1-bad-checkpoints-root-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 502426 | `d11-fraud-mode4-seq4-peaks-bad-append-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 537912 | `d11-mut-fraud-omission-unanchored-cp-anchor-missing` | `CRED_ANCHOR_MISSING` | `CHAIN_FRAME_INVALID` |
| 581502 | `d11-bnd-fraud-auth-cp-exact-depth-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 603066 | `d12-h4-revocation-omission-stale-rec-b-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 625835 | `d13-blk1-adjacent-forged-rec-b-admit-fraud` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 626540 | `d13-blk1-non-adjacent-forged-rec-b-with-valid-inclusion-admit-fraud` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 659008 | `d13-mk-fraud-rec-b-inclusion-seq-eq-seq-b-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 735947 | `d14-b13-fraud-cross-handover-illegal-reversion-seq2-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 736907 | `d14-b13-fraud-mode-3d-history-unavailable-zero-closures` | `NAME_HISTORY_UNAVAILABLE` | `CHAIN_FRAME_INVALID` |
| 752876 | `d15-cred-log-fraud-revocation-omission-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 790983 | `d16-h03-mode2-forged-rec-b-higher-seq-admit-fraud` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 791685 | `d16-h03-mode3-absent-slot-illegal-seq2-admit-fraud` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 821237 | `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 822025 | `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-b-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 957398 | `d17-mut-fraud-rec-b-same-state-seq-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 965852 | `d17-mut-fraud-genesis-rec-b-h0g-eq-hb-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>member_entry_proof (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 756696 | `d15-member-entry-proof-depth34-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 760574 | `d15-member-entry-proof-wrong-member-refuse` | `MANIFEST_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 761131 | `d15-member-entry-proof-seal-spent-refuse` | `SEAL_SPENT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>migration (10)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 93150 | `branch-mig-inventory-sha-mismatch` | `SERVICE_MIGRATION_INVALID` | `NAME_NOT_FOUND` |
| 93668 | `branch-mig-source-journal-unfenced` | `SERVICE_MIGRATION_INVALID` | `NAME_NOT_FOUND` |
| 378945 | `d9-m8-migration-stage-before-fencing-admit` | `ADMIT` | `NAME_NOT_FOUND` |
| 436291 | `d10-h14-migration-spent-predecessor-seal-and-fence-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 437718 | `d10-h14-migration-duplicate-migration-id-refuse` | `SERVICE_MIGRATION_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 459018 | `d10-l1-migration-mempool-only-predecessor-spend-refuse` | `SERVICE_MIGRATION_INVALID` | `CHAIN_OBSERVATION_VOID` |
| 460442 | `d10-l1-migration-unrelated-origin-bundle-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 461743 | `d10-l1-migration-dest-accept-wrong-issuer-refuse` | `SERVICE_MIGRATION_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 476045 | `d10-l1-migration-exact-depth-predecessor-spend-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 993743 | `d17-mut-mig-missing-dest-manifest-refuse` | `SERVICE_MIGRATION_INVALID` | `MANIFEST_UNAVAILABLE` |

</details>

<details><summary>multi_step_journal (15)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 405416 | `d10-h4-auth-before-close-and-policy-scoped-successor-survival` | `ADMIT` | `FAIL` |
| 409711 | `d10-m1-two-anchor-cred-cutoff-scoped-and-idempotent-closure` | `ADMIT` | `FAIL` |
| 411863 | `d10-m1-grant-0x0b-exact-hc-live-and-persisted-refuse` | `ADMIT` | `FAIL` |
| 429359 | `d10-h8-window-blk-and-sec-golden-bucket-commitments` | `ADMIT` | `FAIL` |
| 447764 | `d10-l1-aba-rotation-epoch-and-cause-keyed-role-closures` | `ADMIT` | `FAIL` |
| 465375 | `d10-l1-federation-pii-nonce-replay-refuse` | `ADMIT` | `FAIL` |
| 469509 | `d10-l1-role-change-baseline-at-exact-recent-block` | `ADMIT` | `FAIL` |
| 470867 | `d10-l1-aba-same-block-restore-exact-rbh-admit` | `ADMIT` | `FAIL` |
| 691674 | `d14-b11-salted-device-seal-closure-survives-eviction` | `ADMIT` | `FAIL` |
| 693344 | `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` | `ADMIT` | `FAIL` |
| 696121 | `d14-b11-owner-command-durable-nonce-replay-across-restart` | `ADMIT` | `FAIL` |
| 701615 | `d14-b11-statement-seal-closure-survives-eviction` | `ADMIT` | `FAIL` |
| 715790 | `d14-h05-journaled-guardian-slot-reappointment-admit` | `ADMIT` | `FAIL` |
| 843708 | `d17-dec1-0x14-3step-parent-swap-rbf-admit` | `ADMIT` | `FAIL` |
| 845155 | `d17-dec1-0x14-reorg-mutated-batch-root-compromised` | `ADMIT` | `FAIL` |

</details>

<details><summary>name_resolve (5)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 113431 | `bnd-manifest-seq-eq-prev-same-sha-admit` | `ADMIT` | `MANIFEST_ROLLBACK` |
| 403404 | `d10-f3-name-history-0x13-critical-reserved-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_FRAME_INVALID` |
| 403737 | `d10-f3-name-history-0x15-critical-reserved-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_FRAME_INVALID` |
| 404070 | `d10-f3-name-history-0x20-advisory-ignorable-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 491593 | `d11-0x13-resolve-name-at-h13-without-origin-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>notary_act (16)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 149748 | `d7-obj-notary-standalone-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 215661 | `d7-bnd-na-depth-eq-2-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 216483 | `d7-na-wrong-expected-name-refuse` | `NOTARY_REQUIRED` | `CHAIN_TX_CONSTRUCTION` |
| 216893 | `d7-na-disallowed-notary-refuse` | `NOTARY_REQUIRED` | `CHAIN_TX_CONSTRUCTION` |
| 262037 | `d7-na-standalone-wrong-child-binding-refuse` | `NOTARY_REQUIRED` | `CHAIN_TX_CONSTRUCTION` |
| 324225 | `d8-mk-notary-persisted-closure` | `CRED_REVOKED_FOR_CAUSE` | `CHAIN_TX_CONSTRUCTION` |
| 413149 | `d10-m1-notary-0x0b-before-hc-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 413592 | `d10-m1-notary-0x0b-at-hc-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 508487 | `d11-notary-act-artifact-log-tracked-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 582242 | `d11-bnd-log-ancestor-cp1-admits-when-journal-at-cp2` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 590995 | `d12-b8-routine-role-and-owner-rotation-state-inclusion-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 606089 | `d12-m4-notary-act-log-tracked-expected-child-binding-refuse` | `NOTARY_REQUIRED` | `CHAIN_FRAME_INVALID` |
| 611844 | `d12-mut-state-rec-0x0b-issuer-closed-propagated` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 630854 | `d13-blk5-handover-inherited-smt-revocation-refuse` | `LOG_ENTRY_REVOKED` | `CHAIN_FRAME_INVALID` |
| 635319 | `d13-h1a-canceled-0x13-eternal-notary-act-with-origin-bundle-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 762280 | `d15-notary-contract-ruling-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>origin_status (233)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 6 | `stranger-signed-origin-rejected` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 2765 | `stranger-signed-roster-transition-rejected` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 3522 | `disposer-rotation-forbids-retain-active` | `CHAIN_SCRIPT_UNSUPPORTED` | `CHAIN_TX_CONSTRUCTION` |
| 4271 | `disposer-rotation-with-new-vacant-admits` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 5027 | `stranger-signed-capacity-rejected` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 5742 | `emancipation-handover-completed-admits-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 6511 | `stranger-signed-end-record-rejected` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 34008 | `branch-origin-card-kind-mismatch` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 34663 | `branch-origin-bad-0x09-anchor` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 35305 | `branch-origin-missing-issuer-name` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 35901 | `branch-origin-missing-binding` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 36521 | `branch-origin-initial-binding-seq-not-1` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 37173 | `branch-origin-binding-before-origin` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 37815 | `branch-recovery-forbidden-under-mode-none` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 38284 | `branch-recovery-seal-script-mismatch` | `CHAIN_SCRIPT_UNSUPPORTED` | `CHAIN_TX_CONSTRUCTION` |
| 38922 | `branch-recovery-missing-outpoint` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 39554 | `branch-recovery-bad-0x0c-tx` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 40322 | `branch-recovery-bad-candidate-seq` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 41090 | `branch-recovery-missing-next-seal` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 41854 | `branch-recovery-delay-not-elapsed` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 42620 | `branch-status-missing-seal-out` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 43252 | `branch-status-bad-0x09-spend` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 43949 | `branch-status-end-wrong-origin-id` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 44646 | `branch-status-cap-wrong-origin-id` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 45356 | `branch-status-cap-wrong-authority` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 46066 | `branch-status-cap-missing-next-seal` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 46776 | `branch-origin-bad-majority-salt` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 47418 | `branch-origin-missing-utc-oracle` | `GUARDIAN_TIME_BOUNDARY` | `CHAIN_TX_CONSTRUCTION` |
| 48056 | `branch-roster-missing-outpoint` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 48688 | `branch-roster-bad-0x0f-tx` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 49443 | `branch-roster-missing-record` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 50101 | `branch-roster-bad-prev-revision` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 50856 | `branch-roster-missing-issuer-name` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 51611 | `branch-roster-missing-next-seal` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 97200 | `branch-origin-missing-name-binding` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 97820 | `branch-origin-binding-wrong-origin-id` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 117368 | `bnd-majority-interval-t-high-eq-T-refuse` | `GUARDIAN_TIME_BOUNDARY` | `CHAIN_TX_CONSTRUCTION` |
| 118010 | `bnd-majority-interval-t-low-eq-T-autonomous` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 118653 | `bnd-recovery-cancel-at-exact-deadline-not-cancelled-and-tip-eq-deadline-promotes` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 130487 | `bnd-origin-end-record-issuer-0x0b-closed-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 131211 | `bnd-origin-capacity-record-issuer-0x0b-closed-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 133633 | `bnd-emancipation-exact-3-updates-handover-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 150246 | `d7-b05-unspent-binding-seal-forged-0x0c-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 150887 | `d7-r3b3-firstupdate-before-origin-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 165203 | `d7-b13-unsalted-opened-majority-on-agent-ignored-stays-ward` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 166003 | `d7-b14-end-record-by-unrelated-issuer-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 166757 | `d7-b15-roster-effective-delay-below-appointment-delay-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 168381 | `d7-6a-branch-key-spec-native-p2wsh-2of3-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 181599 | `d7-b13-path-b-capacity-handover-exact-policy-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 182367 | `d7-b13-path-b-capacity-handover-wrong-policy-pending` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 194041 | `d7-bnd-origin-min-depth-1-lt-2-refuse` | `CHAIN_DEPTH_INSUFFICIENT` | `ORIGIN_UNVERIFIED` |
| 194686 | `d7-bnd-binding-min-depth-1-lt-2-refuse` | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_TX_CONSTRUCTION` |
| 195331 | `d7-bnd-binding-exact-min-depth-2-and-eq-h-fu-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 195977 | `d7-bnd-origin-depth-eq-2-then-bind-eq-origin-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 196560 | `d7-bnd-firstupdate-eq-origin-height-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 197202 | `d7-bnd-status-spend-depth-1-lt-2-refuse` | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_TX_CONSTRUCTION` |
| 197901 | `d7-bnd-status-spend-depth-eq-2-subject-ended` | `SUBJECT_ENDED` | `CHAIN_TX_CONSTRUCTION` |
| 198600 | `d7-end-record-chain-mismatch-refuse` | `CHAIN_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 199297 | `d7-capacity-record-chain-mismatch-refuse` | `CHAIN_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 200010 | `d7-binding-chain-mismatch-refuse` | `CHAIN_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 200652 | `d7-status-seal-absent-from-utxo-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 201295 | `d7-roster-seal-absent-from-utxo-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 201938 | `d7-b13-majority-commitment-omitted-disclosure-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 202579 | `d7-bnd-majority-mtp-eq-t-refuse` | `GUARDIAN_TIME_BOUNDARY` | `CHAIN_TX_CONSTRUCTION` |
| 203221 | `d7-bnd-majority-mtp-lt-t-admit-ward` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 203863 | `d7-d01-recovery-burned-assert-wrong-binding-refuse` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 204518 | `d7-bnd-roster-spend-depth-1-lt-2-refuse` | `CHAIN_DEPTH_INSUFFICIENT` | `CHAIN_TX_CONSTRUCTION` |
| 205275 | `d7-bnd-roster-spend-depth-eq-2-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 208076 | `d7-bnd-emancipation-handover-seq2-2-updates-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 255814 | `d7-status-seal-unknown-0x09-commitment-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 256465 | `d7-bnd-majority-tlow-eq-t-with-mtp-eq-t-emancipates` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 258628 | `d7-roster-0x0f-wrong-next-roster-script-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 261255 | `d7-roster-0x0f-issuer-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 270029 | `d8-r2g01-unconfirmed-recovery-spend-incomplete-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 270680 | `d8-r2g01-confirmed-0x0c-withheld-candidate-incomplete-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 271349 | `d8-r2g01-confirmed-malformed-recovery-spend-burns-b1-survives` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 272004 | `d8-r2g01-confirmed-0x0c-invalid-preimage-seq-burns-b1-survives` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 272694 | `d8-1b-person-majority-custodian-transfer-without-capacity-refuse` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 276257 | `d8-r2g03-majority-commitment-mismatched-opening-origin-unverified` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 276899 | `d8-r2g05-non-retroactive-0x10-before-t-stays-cancelled-after-t` | `RECOVERY_FORBIDDEN` | `CHAIN_OBSERVATION_VOID` |
| 277668 | `d8-h29-full-history-0x10-survives-later-update-admit-ward` | `ADMIT_WARD` | `CHAIN_OBSERVATION_VOID` |
| 278471 | `d8-r2g06-missing-tip-mtp-fails-closed-refuse` | `GUARDIAN_TIME_BOUNDARY` | `CHAIN_TX_CONSTRUCTION` |
| 279112 | `d8-h31-capacity-wrong-status-prev-outpoint-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 304265 | `d8-mk-origin-card-non-dict` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 304908 | `d8-mk-origin-card-name-mismatch` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 306206 | `d8-mk-origin-binding-after-eval-h` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 306849 | `d8-mk-origin-persisted-closure` | `SUBJECT_ENDED` | `CHAIN_TX_CONSTRUCTION` |
| 307505 | `d8-mk-origin-binding-name-missing` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 308086 | `d8-mk-origin-recovery-bindings-non-list` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 308729 | `d8-mk-origin-recovery-seal-absent-from-utxo` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 309372 | `d8-mk-origin-roster-records-non-list` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 310014 | `d8-mk-origin-point-interval-and-mtp-zero-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 310656 | `d8-mk-origin-at-time-eq-majority-pending` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 311300 | `d8-mk-origin-hist-seals-created-at-exact-eval-h-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 311945 | `d8-mk-origin-hist-end-at-exact-eval-h-refuse` | `SUBJECT_ENDED` | `CHAIN_TX_CONSTRUCTION` |
| 312643 | `d8-mk-origin-hist-recovery-burn-at-exact-eval-h` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 313299 | `d8-mk-origin-hist-roster-spend-at-exact-eval-h` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 314723 | `d8-mk-emancipation-handover-at-exact-eval-h-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 315492 | `d8-mk-0x10-truncated-old-name-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 316275 | `d8-mk-0x10-exact-h-cancel-eq-h-rec-and-eval-h` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 317058 | `d8-mk-0x10-exact-h-cancel-eq-cap-h-locked-out` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 317961 | `d8-mk-0x10-exact-cancel-bt-eq-majority-locked-out` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 318744 | `d8-mk-slot-walk-exhausted-initial` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 319521 | `d8-mk-slot-walk-exhausted-post-0x0f` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 368585 | `d9-m5-historical-pending-delay-refuses-recovery-forbidden` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 369332 | `d9-m5-0x10-missing-block-time-locked-out-promotes` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 370115 | `d9-m5-0x10-at-exact-deadline-with-block-time-too-late-promotes` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 370898 | `d9-m5-capacity-prior-0x0c-before-cap-height-stays-pending` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 371724 | `d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 414035 | `d10-h5-childhood-0x0c-before-majority-no-auto-emancipation` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 414785 | `d10-h5-post-majority-0x0c-handover-admits-autonomous` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 415565 | `d10-m9-emancipation-same-block-capacity-handover-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 416344 | `d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 417151 | `d10-h6-state4-adult-can-cancel-rogue-0x0c` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 418061 | `d10-m9-emancipation-0x0c-overlapping-guardian-pubkey-refuse` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 420413 | `d10-m8-historical-existence-exact-eval-height-seals-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 421057 | `d10-m8-historical-existence-unconfirmed-binding-seal-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 421702 | `d10-m8-historical-existence-bad-name-binding-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 422346 | `d10-m8-historical-existence-unconfirmed-status-seal-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 452071 | `d10-l1-emancipation-negated-xcoord-pubkey-refuse` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 452852 | `d10-l1-emancipation-missing-block-time-fail-closed` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_TX_CONSTRUCTION` |
| 478332 | `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 478821 | `d11-0x13-voluntary-rebind-rotated-eff-pol-1-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 479385 | `d11-0x13-delay-window-exact-minus1-refuse` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 479873 | `d11-0x13-awaiting-activation-refuse-binding-invalid` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 480360 | `d11-0x13-assert-superseded-b1-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 480848 | `d11-0x13-phase4b-same-block-0x10-cancel-on-b1-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 481362 | `d11-0x13-phase4b-same-block-0x10-cancel-on-b2-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 481876 | `d11-0x13-phase3-0x10-cancel-assert-b2-refuse` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 482390 | `d11-0x13-0x0c-same-block-phase4-wins-no-burn` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 482982 | `d11-0x13-0x0c-intercept-phase3-wins-no-burn` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 483575 | `d11-0x13-awaiting-activation-allows-emergency-0x0c-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 484167 | `d11-0x13-awaiting-activation-forbids-second-0x13` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 484751 | `d11-0x13-b2-owner-changed-in-delay-restores-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 485266 | `d11-0x13-b2-premature-origin-in-delay-restores-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 485781 | `d11-0x13-t-rebind-changes-b1-owner-policy-restores-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 486271 | `d11-0x13-t-rebind-non-empty-value-restores-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 486761 | `d11-0x13-t-rebind-bad-nversion-restores-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 487251 | `d11-0x13-b2-owner-changed-before-h13-restores-b1` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 487763 | `d11-0x13-t-offer-bad-nversion-restores-b1` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 488250 | `d11-0x13-preimage-withheld-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 488713 | `d11-0x13-invalid-preimage-rejected-b1-survives` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 489236 | `d11-0x13-phase1-h-self-gt-h-promo-emancipates-and-rebinds-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 490224 | `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 490740 | `d11-0x13-first-error-height-inside-window-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 528269 | `d11-mut-pending-rec-truncated-b1-history-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 528972 | `d11-mut-pending-rec-same-block-truncated-b1-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 572318 | `d11-bnd-b2-corrupt-at-exact-h13-rejected` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 572829 | `d11-bnd-b2-firstupdate-at-exact-h13-rejected` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 573314 | `d11-bnd-b2-t-offer-at-exact-h13-rejected` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 573800 | `d11-bnd-b2-update-exact-expiry-gap-rejected` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 574289 | `d11-bnd-b2-t-offer-changes-policy-rejected` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 574776 | `d11-bnd-b2-expired-at-exact-h13-rejected` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 575265 | `d11-bnd-0x13-delay-exact-max-35000-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 575814 | `d11-bnd-b2-step3-exact-expiry-gap-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 576301 | `d11-bnd-0x13-at-exact-eval-h-pending-recovery-forbidden` | `RECOVERY_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 577206 | `d11-bnd-p2cap-exact-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 578203 | `d11-bnd-p2maj-exact-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 579122 | `d11-bnd-p1cap-exact-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 580071 | `d11-bnd-p1maj-exact-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 592630 | `d12-h1-pre-offer-b2-owner-rotation-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 593143 | `d12-h1-non-sighash-all-0x13-inert-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 593607 | `d12-h1-unknown-preimage-0x13-rescued-by-0x10-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 594072 | `d12-h1-unknown-preimage-0x13-ignored-on-ward-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 594751 | `d12-h1-post-emancipation-0x13-0x10-cancel-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 595726 | `d12-h1-post-step3-b2-corrupted-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 607355 | `d12-mut-0x13-collect-malformed-slnk-frame-invalid` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 607818 | `d12-mut-0x13-automaton-step-cap-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 608306 | `d12-mut-0x13-unknown-preimage-past-35000-stalled-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 608744 | `d12-mut-active-binding-truncated-history-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 609233 | `d12-mut-b2-step3-post-activation-exact-expiry-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 609720 | `d12-mut-b2-step3-post-activation-exact-expiry-minus1-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 629778 | `d13-blk3-unknown-preimage-late-0x10-at-h13-plus-mind-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 630264 | `d13-blk3-unknown-preimage-timely-0x10-before-mind-cancels` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 633160 | `d13-blk7-0x0c-ward-missing-firstupdate-link-origin-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 633802 | `d13-blk7-0x0c-ward-wrong-firstupdate-link-origin-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 635924 | `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 636637 | `d13-h1c-b2-history-truncated-at-exact-deadline-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 637125 | `d13-mk-b2-history-truncated-at-h13-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 651648 | `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 652577 | `d13-mk-automaton-steps-exact-budget-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 653088 | `d13-mk-unknown-preimage-0x13-before-deadline-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 653551 | `d13-mk-pre-0x0f-slot-walk-exhausted-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 702504 | `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 703043 | `d14-b10-0x0c-candidate-firstupdate-exact-hr-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 703582 | `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 704122 | `d14-b10-0x0c-candidate-name-history-missing-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 704613 | `d14-b10-emancipation-cap-exact-height-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 705495 | `d14-b10-emancipation-majority-exact-time-boundary-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TIP_STALE` |
| 706376 | `d14-b09-indexed-events-excludes-exact-first-error-height` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 706840 | `d14-b09-second-0x13-during-unknown-preimage-stalls-immediately` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 707328 | `d14-b09-dual-party-0x0c-rescues-unknown-rebind-stalled` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 707921 | `d14-m05-unknown-preimage-delay-exact-35000-stalls` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 708408 | `d14-m05-unknown-preimage-delay-over-35000-rejected` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 796977 | `d16-h12-voluntary-rebind-delay-35001-namecoin-profile-refuse` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 805260 | `d16-h13-unknown-0x0c-rescued-by-0x10-cancel-admit` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 816948 | `d16-mut-origin-unrescued-unknown-0x0c-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 817617 | `d16-mut-origin-still-pending-unknown-0x0c-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 846156 | `d17-dec2-0x13-forged-b2-shown-refuses-no-rollback` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 846643 | `d17-dec2-0x13-forged-b2-hidden-refuses-no-rollback` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 847105 | `d17-dec2-0x13-forged-b2-rescued-by-0x0c-shown-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 847697 | `d17-dec2-0x13-forged-b2-rescued-by-0x0c-hidden-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 848264 | `d17-dec2-0x13-unregistered-b2-reg-inert-b1-survives` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 863766 | `d17-b03-concurrent-0x0c-while-pending-burns-recovery` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 864540 | `d17-b03-unknown-0x0c-two-continuation-outputs-incomplete` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 865212 | `d17-b02-recovery-firstupdate-non-self-funded-burns` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 915261 | `d17-mut-ga-guardian-name-missing-refuse` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 916123 | `d17-mut-ga-guardian-rebound-unverified-refuse` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 917031 | `d17-mut-ga-guardian-no-grant-role-refuse` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 925182 | `d17-mut-trace-slot-pending-to-vacant-depth-5-stays-pending` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 926102 | `d17-mut-trace-slot-pending-to-vacant-depth-6-returns-vacant` | `ADMIT_WARD` | `CHAIN_TX_CONSTRUCTION` |
| 927022 | `d17-mut-0x13-delay-min-144-promotes` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 927535 | `d17-mut-0x13-delay-max-35000-promotes` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 928099 | `d17-mut-b2-offer-at-exact-h13-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 928610 | `d17-mut-b2-owner-rotated-at-exact-h13-refuse` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 929172 | `d17-mut-b2-unknown-spk-incomplete-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 929684 | `d17-mut-b2-exact-expiry-gap-refuse` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 930198 | `d17-mut-b2-exact-tail-expiry-at-promo-refuse` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 930712 | `d17-mut-b2-bad-origin-at-exact-promo-height-refuse` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 931226 | `d17-mut-b2-offer-idx-owner-mismatch-refuse` | `ORIGIN_BINDING_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 931763 | `d17-mut-0x13-max-bindings-cap-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 932383 | `d17-mut-automaton-steps-exhausted-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 932896 | `d17-mut-automaton-max-total-iters-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 933680 | `d17-mut-0x10-cancel-rebind-rec-spent-before-b1` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 934178 | `d17-mut-0x10-cancel-rebind-rec-spent-at-exact-b1` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 944151 | `d17-mut-origin-status-end-foreign-net-refuse` | `CHAIN_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 944852 | `d17-mut-origin-status-cap-foreign-net-refuse` | `CHAIN_MISMATCH` | `CHAIN_TX_CONSTRUCTION` |
| 947079 | `d17-mut-0x0c-unknown-two-cont-outputs-refuse` | `ORIGIN_STATUS_INCOMPLETE` | `CHAIN_TX_CONSTRUCTION` |
| 947628 | `d17-mut-0x10-state3-cancel-at-exact-cap-h-locked-out` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 948591 | `d17-mut-0x10-state3-cancel-before-cap-h-cancels` | `ADMIT_AUTONOMOUS` | `CHAIN_TX_CONSTRUCTION` |
| 949555 | `d17-mut-0x10-same-block-as-emancipation-locked-out` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 950460 | `d17-mut-state3-truncated-tail-cap-eq-eff-start-lock-admit` | `ADMIT_AUTONOMOUS` | `CHAIN_OBSERVATION_VOID` |
| 951336 | `d17-mut-state3-truncated-tail-maj-eq-bt-lock-admit` | `GUARDIAN_TRANSFER_PENDING` | `CHAIN_OBSERVATION_VOID` |

</details>

<details><summary>owner_command (14)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 12058 | `owner-command-ed25519-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 12546 | `owner-command-p256-low-s-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 31090 | `branch-oc-multisig-disallowed` | `DEVICE_UNAUTHORIZED` | `CHAIN_TX_CONSTRUCTION` |
| 31580 | `branch-oc-unknown-device` | `DEVICE_UNAUTHORIZED` | `CHAIN_TX_CONSTRUCTION` |
| 32065 | `branch-oc-level-exceeds-ceiling` | `DEVICE_UNAUTHORIZED` | `CHAIN_TX_CONSTRUCTION` |
| 115288 | `bnd-owner-cmd-now-eq-iat-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 193044 | `d7-oc-wrong-device-list-owner-refuse` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` |
| 675610 | `d13-c2-device-head-owner-mismatch-refuse` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` |
| 743234 | `d15-hw-owner-command-ssh-ed25519-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 743741 | `d15-hw-owner-command-fido2-uv-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 744252 | `d15-hw-owner-command-fido2-uv-unmet-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 897453 | `d17-mut-owner-cmd-fido2-no-expected-rp-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 897969 | `d17-mut-owner-cmd-fido2-rp-mismatch-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 898486 | `d17-mut-owner-cmd-fido2-uv-missing-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>raw_wire (2)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 871876 | `d17-mut-uri-seallink-single-seg` | `WIRE_STRING` | `ADMIT` |
| 876231 | `d17-mut-wire-duplicate-delegate-pool-key-refuse` | `WIRE_CONSTRAINT` | `ADMIT` |

</details>

<details><summary>release (8)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 503615 | `d11-release-eternal-0x09-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 504131 | `d11-release-0x0b-break-exact-hc-closed` | `CRED_ISSUER_CLOSED` | `CHAIN_TX_CONSTRUCTION` |
| 504674 | `d11-release-log-tracked-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 505885 | `d11-release-reinstated-allowed-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 506581 | `d11-release-reinstated-disallowed-refuse` | `LOG_ENTRY_REVOKED` | `CHAIN_FRAME_INVALID` |
| 507277 | `d11-release-heartbeat-stale-refuse` | `CRED_WINDOW_CLOSED` | `CHAIN_FRAME_INVALID` |
| 507882 | `d11-release-heartbeat-exact-boundary-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 545877 | `d11-mut-release-eternal-depth-exact-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>replay_journal_tamper (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 158214 | `d7-h08-replay-fenced-write-token-refuses-journal-fenced` | `JOURNAL_FENCED` | `JOURNAL_LOST` |

</details>

<details><summary>restart_recovery (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 102671 | `accept-restart-recovery-restores-watermarks-and-cached-receipts` | `ADMIT` | `FAIL` |
| 131951 | `bnd-quota-settle-zero-releases-full-reservation-admit` | `ADMIT` | `FAIL` |
| 136505 | `accept-restart-recovery-quota-free-guardian-message-receipt` | `ADMIT` | `FAIL` |

</details>

<details><summary>seal (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 111260 | `bnd-seal-depth-exact-required-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>session_lifecycle (40)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 172683 | `d7-obj-session-open-full-lifecycle-admit` | `ADMIT` | `FAIL` |
| 245593 | `d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` | `ADMIT` | `FAIL` |
| 292790 | `d8-2a-session-use-durable-restart-and-non-widening-extend` | `ADMIT` | `FAIL` |
| 335307 | `d8-mk-2a-session-open-child-at-root` | `ADMIT` | `FAIL` |
| 336570 | `d8-mk-2a-session-open-non-bearer-action` | `ADMIT` | `FAIL` |
| 337845 | `d8-mk-2a-session-open-requires-contract` | `ADMIT` | `FAIL` |
| 338479 | `d8-mk-2a-bearer-session-boundaries-and-clock` | `ADMIT` | `FAIL` |
| 341093 | `d8-mk-2a-bearer-session-depth2-parent-boundaries` | `ADMIT` | `FAIL` |
| 358453 | `d9-b4-session-use-32-quotas-96-debits-admit` | `ADMIT` | `FAIL` |
| 372550 | `d9-m7-bearer-session-close-by-issuer-and-auto-token-admit` | `ADMIT` | `FAIL` |
| 374537 | `d9-m7-bearer-session-depth2-missing-parent-refuse` | `ADMIT` | `FAIL` |
| 377184 | `d9-m7-bearer-session-contract-seal-live-then-spent` | `ADMIT` | `FAIL` |
| 383616 | `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` | `ADMIT` | `FAIL` |
| 384735 | `d10-h9-bearer-mail-read-missing-and-bad-meta-refuse` | `ADMIT` | `FAIL` |
| 386644 | `d10-b2-bearer-after-grant-rotation-refuse` | `ADMIT` | `FAIL` |
| 387756 | `d10-b2-bearer-0x0b-exact-hc-live-and-persisted-refuse` | `ADMIT` | `FAIL` |
| 389280 | `d10-b2-bearer-depth2-stop-coin-spent-refuse` | `ADMIT` | `FAIL` |
| 391477 | `d10-h10-bearer-missing-contract-and-expired-window-refuse` | `ADMIT` | `FAIL` |
| 394089 | `d10-h9-bearer-args-schema-and-seconds-clock-regression-refuse` | `ADMIT` | `FAIL` |
| 454026 | `d10-l1-bearer-reorged-anchor-and-missing-target-refuse` | `ADMIT` | `FAIL` |
| 456112 | `d10-l1-bearer-0x02-batch-anchor-recheck` | `ADMIT` | `FAIL` |
| 472315 | `d10-l1-bearer-same-block-aba-exact-rbh-admit` | `ADMIT` | `FAIL` |
| 473539 | `d10-l1-bearer-anchor-exact-boundaries` | `ADMIT` | `FAIL` |
| 603753 | `d12-h5-bearer-session-recent-block-reorg-refuse` | `ADMIT` | `FAIL` |
| 639283 | `d13-h3-bearer-session-config-sha256-mismatch-refuse` | `ADMIT` | `FAIL` |
| 664721 | `d13-mk-session-open-agent-session-missing-config-sha256-refuse` | `ADMIT` | `FAIL` |
| 749045 | `d15-hw-session-open-ed25519-admit` | `ADMIT` | `FAIL` |
| 767577 | `d15-session-use-leaf-not-after-unix-refuse` | `ADMIT` | `FAIL` |
| 768591 | `d15-session-use-parent-not-after-unix-refuse` | `ADMIT` | `FAIL` |
| 828534 | `d16-bnd-session-open-framework-not-after-unix-exact-eq-refuse` | `ADMIT` | `FAIL` |
| 829387 | `d16-bnd-session-open-contract-not-after-unix-exact-eq-refuse` | `ADMIT` | `FAIL` |
| 831736 | `d16-bnd-session-grant-not-after-unix-exact-eq-refuse` | `ADMIT` | `FAIL` |
| 833245 | `d16-bnd-session-contract-not-after-unix-exact-eq-refuse` | `ADMIT` | `FAIL` |
| 834563 | `d16-bnd-session-issuance-anchor-live-exact-boundaries` | `ADMIT` | `FAIL` |
| 836691 | `d16-mut-session-executor-ref-all-refusal-paths` | `ADMIT` | `FAIL` |
| 868445 | `d17-b102-bearer-empty-open-quotas-still-enforces-own-cap` | `ADMIT` | `FAIL` |
| 984944 | `d17-mut-session-extend-exp-minus1-admit` | `ADMIT` | `FAIL` |
| 986157 | `d17-mut-session-extend-exp-exact-refuse` | `ADMIT` | `FAIL` |
| 987370 | `d17-mut-bearer-session-missing-executor-cfg-refuse` | `ADMIT` | `FAIL` |
| 988614 | `d17-mut-bearer-session-contract-env-boundaries` | `ADMIT` | `FAIL` |

</details>

<details><summary>set_entry (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 799238 | `d16-h07-verify-set-entry-auth-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 799728 | `d16-h07-verify-set-entry-devices-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 800719 | `d16-h07-verify-set-entry-members-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |

</details>

<details><summary>sibling_rows_replay (2)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 14946 | `accept-sibling-rows-isolated-accounting-and-replay` | `ADMIT` | `FAIL` |
| 157239 | `d7-b07-nonce-reuse-on-quota-path-refuse` | `ADMIT` | `FAIL` |

</details>

<details><summary>single_use_anti_dos (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 283870 | `d8-g7-05-foreign-0x11-does-not-close-single-use-grant` | `ADMIT` | `FAIL` |

</details>

<details><summary>statement (25)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 221322 | `d7-stmt-device-list-p256-admit` | `ADMIT` | `DEVICE_UNAUTHORIZED` |
| 221816 | `d7-stmt-device-list-unregistered-refuse` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` |
| 401688 | `d10-m1-statement-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 641417 | `d13-h6-statement-device-tampered-manifest-refuse` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` |
| 663757 | `d13-mk-statement-device-list-manifest-mismatch-refuse` | `MANIFEST_MISMATCH` | `DEVICE_UNAUTHORIZED` |
| 676858 | `d13-c2-stmt-transport-binding-signal-x25519-seal-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 677270 | `d13-c2-stmt-optional-seal-spent-refuse` | `SEAL_SPENT` | `CHAIN_TX_CONSTRUCTION` |
| 677683 | `d13-c2-stmt-identity-link-member-of-roles-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 678181 | `d13-c2-stmt-profile-section-public-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 679064 | `d13-c2-stmt-ward-identity-link-guardian-quorum-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 680070 | `d13-c2-stmt-ward-identity-link-quorum-unmet-refuse` | `GUARDIAN_QUORUM_UNMET` | `CHAIN_TX_CONSTRUCTION` |
| 680783 | `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 682266 | `d13-c2-stmt-ward-autonomous-identity-link-forbidden` | `WARD_AUTONOMOUS_FORBIDDEN` | `CHAIN_TX_CONSTRUCTION` |
| 683757 | `d13-c2-stmt-adult-origin-autonomous-identity-link-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 684579 | `d13-c2-stmt-adult-origin-guardian-approvals-refuse` | `GUARDIAN_QUORUM_UNMET` | `CHAIN_TX_CONSTRUCTION` |
| 687065 | `d14-m03-firstupdate-origin-detected-nonauth-ignored` | `ORIGIN_UNVERIFIED` | `NAME_HISTORY_UNAVAILABLE` |
| 699543 | `d14-b06-statement-config-section-l2-presence-admit` | `ADMIT` | `DEVICE_UNAUTHORIZED` |
| 700636 | `d14-b06-statement-profile-l1-exact-ceiling-admit` | `ADMIT` | `DEVICE_UNAUTHORIZED` |
| 744763 | `d15-hw-statement-fido2-up-admit` | `ADMIT` | `DEVICE_UNAUTHORIZED` |
| 825120 | `d16-mut-statement-fido2-device-uv-missing-refuse` | `WIRE_SIGNATURE` | `DEVICE_UNAUTHORIZED` |
| 939396 | `d17-mut-stmt-ward-with-expected-policy-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 940112 | `d17-mut-stmt-ward-name-mismatch-refuse` | `ORIGIN_UNVERIFIED` | `CHAIN_TX_CONSTRUCTION` |
| 940873 | `d17-mut-stmt-fido2-exppol-no-rp-refuse` | `WIRE_SIGNATURE` | `DEVICE_UNAUTHORIZED` |
| 941234 | `d17-mut-stmt-fido2-dev-no-rp-refuse` | `WIRE_SIGNATURE` | `DEVICE_UNAUTHORIZED` |
| 942069 | `d17-mut-stmt-mig-accept-no-receipt-key-refuse` | `WIRE_SIGNATURE` | `SERVICE_MIGRATION_INVALID` |

</details>

<details><summary>termination (10)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 177106 | `d7-obj-termination-party-signed-0x08-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 648009 | `d13-m10-termination-by-ward-stranger-guardian-sig-refuse` | `WIRE_SIGNATURE` | `CHAIN_TX_CONSTRUCTION` |
| 649055 | `d13-m10-termination-by-ward-with-guardian-approvals-admit` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 654619 | `d13-mk-ward-approval-guardian-unresolved-0x13-refuse` | `GUARDIAN_INACTIVE` | `CHAIN_TX_CONSTRUCTION` |
| 662054 | `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse` | `GUARDIAN_QUORUM_UNMET` | `ORIGIN_UNVERIFIED` |
| 662711 | `d13-mk-termination-ward-bad-spend-txid-refuse` | `CHAIN_FRAME_INVALID` | `CHAIN_TX_CONSTRUCTION` |
| 855769 | `d17-dec6d-termination-0x08-seal-spend-profile-w-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 856682 | `d17-dec6d-termination-0x08-bad-profile-w-refuse` | `CHAIN_TX_CONSTRUCTION` | `CHAIN_FRAME_INVALID` |
| 937870 | `d17-mut-term-party-0x0b-compromised-refuse` | `CRED_ISSUER_CLOSED` | `CHAIN_FRAME_INVALID` |
| 938307 | `d17-mut-term-ward-namepin-mismatch-refuse` | `ORIGIN_BINDING_INVALID` | `CONTRACT_TERMS_MISMATCH` |

</details>

<details><summary>tier2_name_history (3)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 737604 | `d14-b08-tier2-height0-matching-pinned-genesis-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 737809 | `d14-b08-tier2-bridging-next-header-checkpoint-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |
| 853227 | `d17-dec5-tier2-short-mtp-nc28-gt-median-admit` | `ADMIT` | `TICKET_PROOF_INVALID` |

</details>

<details><summary>two_phase_commit (11)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 154634 | `d7-r1a-two-phase-late-receipt-restart-idempotent-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 155293 | `d7-r1a-retry-while-unsettled-returns-uncertain` | `UNCERTAIN` | `CHAIN_FRAME_INVALID` |
| 155922 | `d7-b07-missing-receipt-blob-on-restart-refuses-replay` | `INVOKE_REPLAY` | `CHAIN_FRAME_INVALID` |
| 156581 | `d7-r1a-commit-result-wrong-receipt-key-refuse` | `WIRE_SIGNATURE` | `CHAIN_FRAME_INVALID` |
| 243551 | `d7-r1a-commit-result-wrong-grant-id-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 244229 | `d7-bnd-commit-result-actual-eq-reserve-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 244911 | `d7-bnd-commit-result-actual-gt-reserve-refuse` | `QUOTA_EXCEEDED` | `CHAIN_FRAME_INVALID` |
| 870703 | `d17-bs2-single-use-named-recipient-retry-cached-receipt` | `ADMIT` | `CHAIN_TX_CONSTRUCTION` |
| 876447 | `d17-mut-quota-debit-zero-bytes-eq-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |
| 877144 | `d17-mut-commit-result-ambiguous-pipe-collision-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |
| 877842 | `d17-mut-commit-result-bad-4tuple-key-refuse` | `WIRE_MEMBER` | `CHAIN_FRAME_INVALID` |

</details>

<details><summary>verdict (1)</summary>

| Line | Case ID | Expected | Actual |
| ---: | --- | --- | --- |
| 175815 | `d7-obj-verdict-ordinal1-0x03-admit` | `ADMIT` | `CHAIN_FRAME_INVALID` |

</details>

## Freeze verdict

**No. SealLink v1.0.0-draft.17 is not 100% clean-room implementable without guessing and is not ready for v1.0.0-rc1.** Even a complete verifier enforcing every security requirement would disagree with the published journal genesis, and the supplied positive anchors do not contain the evidence needed to establish Witness Profile W. The 100% interoperability condition in `CONFORMANCE.md:64` remains unmet.
