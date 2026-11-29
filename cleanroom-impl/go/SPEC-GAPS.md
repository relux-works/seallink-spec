# Independent Go implementation audit — SealLink v1.0.0-draft.16

**Disposition: the three direct suites pass; the Go implementation is not fully conformant.** The driver evaluated every published suite and emitted one result for every matrix and security case. No test or fixture was skipped. A matched primitive, a matched refusal, and a successful end-to-end trace are different claims.

**Revision and separation.** Base `5a33f315939b85a7c750747fd039f48c3cbe2cb9`; dedicated delivery branch `audit/draft16-cleanroom-go-codex`. The original shorter Go branch name was already checked out by another lane and was left untouched. The pinned base SHA was retained even though the upstream branch name had advanced. The protocol authors worked in fresh contexts, using [these 48 allowed artifacts](AUDIT-INPUTS.sha256) and new Go code and generic Go dependencies. They did not inspect the Rust branch, another Go implementation, the Python reference, history/diffs, archive, changelog, or regtest scripts. The coordinator had conducted earlier audits and provided administrative, fixture-comparison and packaging support. No earlier implementation was used as the oracle. The final run compiled a fresh input/source export without a Git checkout or reference implementation, with the module proxy disabled and dependencies pinned and verified.

## Results

| Published vector suite | Unit | Pass | Fail | Total |
|---|---|---:|---:|---:|
| `wire-jcs-and-hashes.json` | direct fixture check | 102 | 0 | 102 |
| `ledger-scripts-and-opreturn.json` | direct fixture check | 68 | 0 | 68 |
| `constraints-and-schemas.json` | direct fixture check | 42 | 0 | 42 |
| `refusal-coverage-matrix.json` | published case | 43 | 47 | 90 |
| `security-conformance.json` | published case | 528 | 871 | 1399 |
| `trace-01-mail-offline-revoke.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-02-guardian-succession-assent.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-03-delegation-pool-single-use.json` | end-to-end trace | 0 | 1 | 1 |
| `trace-04-agent-guardian-intake.json` | end-to-end trace | 0 | 1 | 1 |

[RESULTS.json](RESULTS.json) includes all case identifiers, status, runner and module when applicable, and per-failure diagnostics. Direct suites group related sub-assertions by fixture/check ID. Sequential traces are counted once per file: a valid opening, a verified hash, or an expected intermediate refusal cannot substitute for the final stateful result. `mismatch` means a concrete verdict/refusal or postcondition disagreed with the fixture. `unresolved` means the necessary outer decision or postcondition was not established; that may reflect a missing normative input, a failed substep, or unfinished code. Both are failures.

**Direct ledger suite:** 68/68, without an unresolved convention needed for the supplied inputs. This is byte/logic evidence, not a live Namecoin run. The other direct suites also match their checks, but the journal vector shape, checkpoint leaf naming and mechanical executor test scope need the distinctions documented below.

**Reproduction:** see [README.md](README.md). With Go 1.26.8 (linux/amd64), the published-suite comparison makes both `go test -count=1 ./...` and the CLI exit 1. The isolated package passed `go vet ./...`; journal controls also passed with the race detector enabled. The 7 failed Go test notifications consist of the matrix, security suite, four trace subtests, and their common parent; they do not mean only seven vector cases failed.

## Limits and diagnostic evidence

- `trace-01-mail-offline-revoke`: 61/68 assertions matched.
- `trace-02-guardian-succession-assent`: 66/87 assertions matched.
- `trace-03-delegation-pool-single-use`: 65/78 assertions matched.
- `trace-04-agent-guardian-intake`: 61/70 assertions matched.

- For all 205 `origin_status` security cases, the target origin transaction is supplied without `block_hash` in 204 and absent in one. In the broader snapshot census, 6,840 of 8,181 confirmed transaction appearances lack that field (316 of 321 in the refusal matrix). These are occurrences, **not** counts of cases that would otherwise have passed. A prior wire, custody, or journal refusal may still be independently justified.
- The strict Tier-2 runner matches 57/78 published cases. Twenty require a choice of JSON Merkle hash byte order and one requires the omitted algorithm for a non-singleton AuxPoW slot. No outcome that requires either guess is credited.
- The separately constructed positive controls include actual signatures, a writer-authenticated name, a root grant with bounded quota, one reservation, uncertain retry, signed receipt settlement and no-write cached retry. Other controls exercise witness fencing/restart, migration stage admission, cutoff/depth boundaries, and historical contract authority. These use synthetic trusted local snapshots, not new live-chain observations. See [domain implementation limits](internal/domain/AUDIT.md).

The Go verifier reports incomplete where it lacks live ward custody quorum synthesis, the depth-two session parent/row path, or verified batched issuance. Many supplied optional-service positives stop earlier because they do not furnish the independently confirmed transaction, script and block evidence needed to authenticate a referenced name history under SPEC-02 §§2,4; a claimed height alone is insufficient. The staged migration control separately constructs that evidence, then removes only the block match and observes rejection. This is not used to grade the published vectors.

Complex delegated/single-use execution, guardian quorum and recovery, framework and mail/provider checks, compound journal recovery, and optional-module paths remain partial. Supplying adequate ledger evidence will enable testing those suffixes; it will not automatically make them implemented or correct. No production trust, physical persistence, or complete conformance claim is made.

## Dispatched results by runner

| Runner | Security matched / total | Refusal matched / total |
|---|---:|---:|
| `artifact_ticket` | 22/42 | 1/2 |
| `assent` | 19/73 | 1/3 |
| `auth_challenge` | 33/48 | 3/3 |
| `auth_upgrade` | 9/18 | — |
| `bearer_session` | 8/13 | 1/2 |
| `cert_entry_proof` | 8/12 | — |
| `chain_obs` | 32/32 | — |
| `commit_edge` | 1/26 | — |
| `continuity` | 2/2 | — |
| `contract_assents` | 3/6 | — |
| `credential` | 5/42 | 1/4 |
| `federation` | 27/53 | 1/1 |
| `historical_rereg` | 0/1 | — |
| `init_verifier` | 1/1 | — |
| `invocation` | 25/176 | 17/49 |
| `issuer_role` | 1/4 | — |
| `journal_cas_fence` | 1/1 | — |
| `journal_entry_wire` | 4/4 | — |
| `log_checkpoint` | 24/67 | 0/1 |
| `log_fraud` | 5/46 | — |
| `member_entry_proof` | 5/10 | — |
| `migration` | 14/44 | 1/1 |
| `multi_step_journal` | 1/16 | — |
| `name_resolve` | 44/61 | — |
| `notary_act` | 4/27 | 0/1 |
| `opreturn_decode` | — | 1/1 |
| `origin_status` | 14/205 | 1/7 |
| `owner_command` | 13/24 | 1/1 |
| `raw_wire` | 94/100 | — |
| `release` | 2/14 | — |
| `replay_journal_tamper` | 4/4 | — |
| `restart_recovery` | 0/3 | — |
| `script_parse` | — | 1/1 |
| `seal` | 2/4 | — |
| `session_lifecycle` | 8/48 | — |
| `set_entry` | 6/10 | — |
| `sibling_rows_replay` | 0/2 | — |
| `single_use_anti_dos` | 0/1 | — |
| `single_use_seal` | 6/7 | — |
| `statement` | 16/47 | — |
| `termination` | 3/14 | — |
| `tier2_name_history` | 57/78 | — |
| `two_phase_commit` | 0/7 | — |
| `verdict` | 5/6 | — |
| `wire_raw` | — | 13/13 |

| Security module | Pass | Fail | Total |
|---|---:|---:|---:|
| artifact-notarization | 78 | 42 | 120 |
| bearer-sessions | 14 | 46 | 60 |
| core | 377 | 704 | 1081 |
| federated-screening | 26 | 27 | 53 |
| service-migration | 13 | 30 | 43 |
| webauthn-fido2 | 20 | 22 | 42 |

## Ranked SPEC-GAPs

BLOCKER denotes a missing algorithm or trusted fact essential to a mandated decision. HIGH changes a verdict, authorization or durable outcome; MEDIUM affects a narrower input convention or fixture; LOW clarifies labeling or selection. Implementation incompleteness is not itself a specification gap.

### BLOCKER · LEDGER-01 — Positive fixtures lack active-chain membership evidence

SPEC-02 §§2.2 and 4.2 (SL-LDGR-008/015) require matching each confirmed transaction's block hash and height against the active-chain block index. In security-conformance.json `bnd-seal-depth-exact-required-admit`, the seal-creation tx has only `confirmed_height` and `outputs`; `branch-su-seal-wrong-use-txid-or-commit` also omits `block_hash` on the creation tx. The closed ABI's `ChainViewNameUpdate` does not permit `block_hash`; resolved names generally lack matching entries in `txs` too. Correct by including the authoritative block hash on every confirmed tx/name update, populating `blocks[hash]`, and defining which code a verifier returns when membership evidence is missing. Never treat a bare height as active-chain inclusion.

SPEC-02 §2.2 (SL-LDGR-015, txs/blocks) requires blocks[tx.block_hash] == tx.confirmed_height for every confirmed transaction. In security-conformance.json#d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit, the target block hash 802ccbf51899fb0e3ef929bd7c1b46af178633ca5d2dedbecdc37d7ee8b50b8d at height 749200 has no blocks entry. Census of target txids (not every auxiliary transaction): 63 of 67 log_checkpoint targets explicitly lack the block map entry; 2 match; 1 target tx missing, 1 lacks block hash. All 46 log_fraud cp_b/cp_next targets lack the binding. For log_tracked release/notary/credential items, none of the 7/10/9 item checkpoint targets have the binding. Add the verified height/hash mappings to each fixture that relies on successful authentication; keep intentionally invalid target anchors in negative controls. Do not replace this check with trust in confirmed_height alone.

### BLOCKER · SPV-02 — The merged-mining slot calculation is not defined

PROFILE-artifact-v1 §3.1, AuxPoW bullet, requires “expected slot GetExpectedIndex(merkle_nonce, chain_id, merkle_size)”; neither that bullet nor schemas/profile-artifact.schema.json#/$defs/AuxPowProof defines its recurrence, integer width, overflow, or modulo semantics. The positive security case d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit supplies a four-hash branch, but one example cannot define the general function. Specify the complete fixed-width index computation and examples with overflow. This implementation verifies singleton trees and independently determinable failures, and explicitly reports non-singleton decisions depending on that function as unresolved.

### HIGH · CONTRACT-01 — A signed termination document and an observed termination spend are different facts

SPEC-05 §2.3 item 3 says that the seal spend terminates the contract and the spend SHOULD carry the 0x08 notice. vectors/RUNNERS.md §4 (termination) makes spend_txid optional without specifying whether no supplied spend requests detached signer authentication or proof of the on-chain event. Security case d13-m10-termination-by-contract-arbiter-admit provides a signed document without a spend_txid. Define detached document validity independently of current terminated state; require a confirmed or explicitly observed mempool spend for any closure. Case d7-obj-termination-party-signed-0x08-admit does supply a spend_txid but its target transaction lacks inputs and block_hash, so neither active-chain confirmation nor spending the named seal is provable; populate these fields on the fixture and supply the explicit zero-value frame.

### HIGH · LEDGER-02 — An unindexed OP_RETURN script cannot prove a zero-valued checkpoint at vout 0

SPEC-05 §6 item 2 requires a zero-value SLNK at vout 0. conformance/schemas/chainview.schema.json#/$defs/ChainViewTx permits opreturn_hex with neither output index nor amount; ChainViewOpReturn does carry value_sat and permits vout, but the index is optional. security-conformance case d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit provides only opreturn_hex and outputs["1"]. Exactly that snapshot represents both a valid vout-0/zero anchor and an invalid nonzero or differently positioned data output. Supply every anchor's actual indexed output with integer value_sat, or define the legacy field as an explicit authenticated shorthand in the test ABI (not a production inference). Independently demonstrated structural violations can still be refused.

SPEC-02 §5.2 (SL-LDGR-010) requires exactly one SLNK output with value zero; the ChainViewTx ABI also allows bare `opreturn_hex`, which cannot encode the output amount or distinguish several outputs. For example `stranger-signed-origin-rejected` supplies an origin anchor with only the height, a bare `opreturn_hex`, and `outputs: {}`. Require an authoritative, complete `opreturns` list or actual output records with `value_sat` on every data carrier; specify whether bare shorthand can only be a redundant hint. An uncorroborated string cannot justify an admission or permanent closure.

### HIGH · RUN-01 — Nested snapshot patches have no specified merge operation

RUNNERS.md §1 labels the four traces sequential, but provides no operation for applying nested `chain_patch` fields. In trace 01 step 3 one updated transaction contains only its outputs; an implementation replacing the entire transaction loses its former height and inputs. In trace 04 step 3 the `txs` map contains only two entries out of a larger snapshot. Specify field merge, replacement, array handling and deletion in the runner contract, or publish complete post-step snapshots. The trace driver records its recursive object-overlay interpretation; agreement after that convention is not evidence that the convention itself was specified.

### HIGH · RUN-02 — Composite test result versus terminal operation verdict

RUNNERS.md §4 states that multi-step runners including `commit_edge` and `two_phase_commit` return ADMIT iff all substeps/postconditions pass. An expected conflicting second receipt is a successful test of rejection, yet `d8-r1-2-commit-result-conflicting-receipt-refuse` requires the outer REFUSE/INVOKE_REPLAY. A successful precommit retry test (`d7-r1a-retry-while-unsettled-returns-uncertain`) instead requires outer UNCERTAIN. Specify for each runner whether it returns a terminal operation's result or a composite assertion result, and define failed prerequisites separately. This driver never credits an earlier failure as the expected later operation.

### HIGH · SERVICE-01 — Screening peer authority and the per-peer quota are not established

SPEC-07 §3 phase 1 requires verified peer identity and “explicit per-peer quotas.” RUNNERS §4.6 federation supplies plain peer_ctx.peer_id and policy; security-conformance#d8-mk-2a-federation-screening-exact-nb-admit provides no peer-signed transcript or enrolled peer proof, and the grant quota is scoped to a mailbox target rather than the peer ID. Minimal patch: specify which fields are trusted pre-authenticated adapter assertions, the quota-to-peer binding/key, and its accounting boundary; add a mismatched peer-proof negative.

### HIGH · SESSION-01 — A later signed extension cannot know the randomly generated open ID

SPEC-06 §5.1 requires fresh entropy for session open, while RUNNERS §4.6 documents token substitution only for __FROM_OPEN__. security-conformance#d7-obj-session-open-full-lifecycle-admit supplies an extra bearer_token on the open step and later literal token/session IDs, with no entropy transcript, session ID derivation or override semantics. A conforming randomized implementation cannot replay literal values by coincidence. Minimal patch: use named token and session-ID captures/substitutions consistently, including in subsequently signed payloads via a specified signing fixture, or publish a fully specified deterministic test entropy provider and input ordering.

### HIGH · SESSION-02 — Token grammar and first refusal conflict in legacy fixtures

SPEC-06 §5.1–2 requires a 32-byte token encoded as exactly 64 lowercase hex characters, checked before session authority. security-conformance#branch-bearer-session-grant-closed instead supplies an older token spelling and expects a downstream grant-closure verdict. Multiple early pre-seeded session fixtures also lack the stored token_sha256 needed for constant-time verification. Minimal patch: issue each fixture a valid synthetic token and provide its SHA256(UTF8(token)) in a separate validated session-state entry. Put legacy token encodings in separate SESSION_INVALID cases.

### HIGH · SPV-01 — Pagination lacks an authenticated cursor owner policy in the disputed case

PROFILE-artifact-v1 §3, “On continuation pages”, says to start from cursor_owner_policy “when provided, else expected_owner_policy”. It never states that the wire-supplied cursor policy must equal the locally trusted one. security-conformance.json case d13-mk-tier2-cursor-owner-policy-mismatch-refuse requires that equality even with no updates. Add: “On continuation, the verifier MUST compare cursor_owner_policy with the operator's previously verified expected_owner_policy by canonical JCS equality and refuse TICKET_PROOF_INVALID on mismatch.” Without this condition a header-only page could echo an unverified policy.

### HIGH · SPV-03 — JSON proof siblings have two viable byte interpretations

PROFILE-artifact-v1 §3 checks 2–5 and §3.1 require folding 32-byte siblings into a serialized header root; schemas/profile-artifact.schema.json#/$defs/SegWitNameUpdateProof uses Hex64 without naming RPC display or hash-internal order. d11-tier2-spv-p2wpkh-low-s-admit distinguishes them: decoding sibling text in display order, reversing it to internal bytes, then hashing yields the header root. Add a sentence specifying reversal of every hex branch element before concatenation, the byte order of the merged-mining commitment, and conversion of block IDs at the textual boundary.

### HIGH · WIRE-01 — Step 8 accepts a settlement that the raw-wire fixture rejects

In `security-conformance.json` case `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse`, the published expected Step 8 result is WIRE_MEMBER. An independent Draft 2020-12 validation of that exact object against the registered `schemas/invocation.schema.json#/$defs/JournalEntry` succeeds. SPEC-01 §7 Step 8 adds four explicit structural checks, none for this settlement. A raw verifier that enforces the written pipeline differs from one that imports journal semantics from SPEC-06 §6. Minimal fix: add a conditional to the settlement schema enforcing released="0" on every settlement line when outcome="uncertain"; alternatively assert this only in the domain runner with its prescribed refusal.

### HIGH · WIRE-02 — No type can be recovered at the stage prescribing WIRE_TYPE

SPEC-01 §7 steps 6 and 8 (SL-WIRE-010, SL-WIRE-018) classify a missing registered type as WIRE_TYPE before validating the per-type envelope. In security-conformance#branch-wire-payload-not-dict the entire input is {"payload":1,"signatures":{}}: no type is recoverable, yet WIRE_MEMBER is expected. Minimal patch: change the expected refusal to WIRE_TYPE, or specify a shape precheck before step 6, including precedence with malformed top-level type.

### HIGH · WIRE-03 — Raw wire and domain-origin checks disagree on the verification stage

RUNNERS §4.1 raw_wire invokes SPEC-01 §7, whose step 9b lists the entire semantic sequence and assigns origin/guardian consistency to domain verifiers. SPEC-04 §1 (SL-ORIG-002) and §3.1 (SL-ORIG-013) separately require distinct seal outpoints and particular derived script policies. security-conformance#d7-g09-origin-duplicate-seal-outpoint-refuse and #d7-g09-origin-recovery-seal-script-mismatch-refuse expect those checks from standalone raw_wire. Minimal patch: move these cases to origin_status with the required context, or add exact chain-independent origin checks and their priority to SPEC-01 §7.

### MEDIUM · LOCATOR-01 — A positive NIP-19 fixture has a nonvalidating checksum

SPEC-01 §7 step 9b.2 and registry/locator-schemes.json#allowed_schemes/nostr require a NIP-19 Bech32 locator. security-conformance#d13-c2-card-avatar-and-links-admit includes an npub whose Bech32 polymod is 0x2c29c9ce instead of 1. Minimal patch: generate a valid NIP-19 checksum for the same payload and retain the original input as a negative WIRE_STRING test.

### MEDIUM · WIRE-04 — Duplicate-constraint rule does not clearly cover session-level quotas

SPEC-01 §6.1 and §7 step 9b.5 prohibit duplicate tuples in Capability.quotas. The top-level SessionOpen payload is not a Capability and schemas/invocation.schema.json#/$defs/SessionOpen/properties/payload/properties/quotas has no uniqueness constraint. security-conformance#d8-mk-session-open-dup-quota-wire-constraint expects WIRE_CONSTRAINT there. Minimal patch: explicitly extend step 9b.5 to SessionOpen.payload.quotas; add a positive adjacent case with equal resources but distinct windows.

### LOW · ALG-01 — Mechanical-grant classification follows wire checking

vectors/RUNNERS.md §1 calls constraints-and-schemas a Step 8 / Step 9a/9b suite; grant-terms-text-on-mechanical-mail expects GRANT_TEXT_FORBIDDEN from the mechanical executor rule in SPEC-06 §1.5. The wire object itself is valid. Specify that this direct fixture runs the mechanical capability check after wire validation, using registry/actions.json's mechanical flags.

### LOW · JOURNAL-01 — The journal hash primitive and a replayable journal entry have different inputs

SPEC-06 §6 (SL-GRANT journal hash-chain rule, paragraph beginning “Hash chain”) requires every hashed entry to pass SPEC-01 §7 and bind its predecessor. In vectors/wire-jcs-and-hashes.json#journal_commit_vectors/steps, step-1-closure and step-2-nonce provide only body, kind and pos. Neither supplied entry is a registered wire object. Minimal patch: provide complete wire entries and recomputed commitments, or explicitly label these vectors as hash-function-only examples and supply separate full-entry vectors. The primitive runner can recompute the supplied byte hashes without asserting that the entries are admissible.

### LOW · LOG-01 — Checkpoint leaf input is labeled as a signed address

SPEC-05 §6 item 2, “Acyclic payload-based ... checkpoints_root”, requires the signature-independent object_id of the checkpoint payload. vectors/wire-jcs-and-hashes.json#artifact_and_log_primitives/rfc9162_checkpoints_tree names its 32-byte input array checkpoint_content_addrs (SPEC-01 SL-WIRE-011 distinguishes content_addr from object_id). The hashes can exercise the Merkle transform but cannot validate which upstream identifier was used. Rename the array checkpoint_object_ids and add a signed checkpoint whose two identifiers differ.

### LOW · ORIGIN-01 — Voluntary rebind uses two container keys

SPEC-04 §2.1 item 1 lists `voluntary_rebinds?`; RUNNERS §3.1 mandates `voluntary_rebind_bindings[]`, the spelling used in `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit`. Correct the §2.1 example to use the canonical RUNNERS key.
