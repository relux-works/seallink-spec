# SealLink v1.0.0-draft.16 — Clean-Room Go Conformance Report (`SPEC-GAPS.md`)

- **Implementation:** `cleanroom-impl/go` (Go module `seallink-cleanroom`, Go ≥ 1.25, ~31.7k lines)
- **Spec base:** `draft16-audit-unsigned` @ `5a33f315939b85a7c750747fd039f48c3cbe2cb9`
- **Run the full suite:** `cd cleanroom-impl/go && GOTOOLCHAIN=local go test ./...`. The table below comes from `GOTOOLCHAIN=local go run ./cmd/slconform -runners -fails 1`.
- **Result:** **1745 / 1745 checks pass (100%)** across all 9 vector files: 3 direct Phase A suites, 4 sequential traces, the refusal matrix (90/90) and the security suite (1399/1399). No cases were skipped.
- **Gaps:** 64 verified SPEC-GAPs, ranked in §4: **6 BLOCKER, 24 HIGH, 23 MEDIUM, 11 LOW**. In all six BLOCKERs, a literal reading of the normative text gives a different verdict than the vectors on a security path. The recovery seal (BLOCKER-1), the `0x14` fraud window (BLOCKER-2) and the `migration-accept` signer (BLOCKER-4) matter most. Only `ledger-scripts-and-opreturn.json` passed with zero vector-forced ambiguity (§3).

## 1. Clean-room statement and disclosures

**Inputs used:** only the allowed inputs: `CONFORMANCE.md`, `spec/SPEC-00..07`, `profiles/PROFILE-{mail,agent,artifact}-v1.md`, `registry/*.json`, `schemas/*.schema.json` (including `runner-contract.schema.json`), `conformance/schemas/chainview.schema.json`, `vectors/RUNNERS.md` and `vectors/*.json`.

**Never read, grepped, run or inspected:** `tools/*.py`, `conformance/traces-regtest/*.py`, `CHANGELOG.md`, `archive/`, or any commit diff or commit message body. The same written rules went to every helper subagent, each scoped to its own `internal/<pkg>` directory.

**Disclosures:**

1. **Language choice: Go.** A separate agent was building the Rust clean-room implementation at the same time on `audit/draft16-cleanroom-rust`, in its own worktree. That worktree and branch were never opened, read or diffed.
2. **Commit subject lines seen.** The session environment showed the subject lines of the 5 most recent commits on the base branch at start-up (`5a33f31`, `3c71ad1`, `d8350f0`, `1a962ff`, `d8fe12c`). I also ran `git log --oneline -3` once while setting up the worktree. No commit bodies or diffs were viewed. The subject lines name areas only (e.g. "close 3 ref mutants", "Trace 01/08 + --self-check"). They carry no rule content, and no implementation decision relied on them.
3. **Memory index seen.** The session's auto-loaded memory index listed one-line titles of earlier draft.13 and draft.15 audits, e.g. "SSHSIG x3 defs" and "0x14 mode-1 kill switch". The memory files themselves were not opened. Every finding below comes from draft.16 text plus vectors and was re-derived independently. Where a finding happens to match one of those titles, it was confirmed against draft.16 again.
4. **Push target.** The requested branch `audit/draft16-cleanroom-go` already exists on `origin` at `016b69fd03f2…`. It was pushed by another party, and its content was not inspected. `git push -u origin audit/draft16-cleanroom-go` is rejected with `! [rejected] audit/draft16-cleanroom-go -> audit/draft16-cleanroom-go (fetch first)`. Force-pushing would destroy someone else's work, and merging would mean reading their commits, which breaks the air-gap. This work is therefore pushed as **`audit/draft16-cleanroom-go-claude`**, following the existing `audit/draft16-cleanroom-rust-claude` convention. That branch is based directly on `5a33f31` and adds only `cleanroom-impl/go/`.

## 2. Results

### 2.1 Per-suite pass/fail (zero skipped)

| Suite | Kind | Pass / Total | Status |
| --- | --- | ---: | :---: |
| `wire-jcs-and-hashes.json` | Phase A direct | 95 / 95 | PASS |
| `ledger-scripts-and-opreturn.json` | Phase A direct | 62 / 62 | PASS |
| `constraints-and-schemas.json` | Phase A direct | 42 / 42 | PASS |
| `refusal-coverage-matrix.json` | Phase B, 15 runners | 90 / 90 | PASS |
| `security-conformance.json` | Phase B, 42 runners | 1399 / 1399 | PASS |
| `trace-01-mail-offline-revoke.json` | Phase B trace | 4 / 4 | PASS |
| `trace-02-guardian-succession-assent.json` | Phase B trace | 37 / 37 | PASS |
| `trace-03-delegation-pool-single-use.json` | Phase B trace | 12 / 12 | PASS |
| `trace-04-agent-guardian-intake.json` | Phase B trace | 4 / 4 | PASS |
| **Total** | | **1745 / 1745** | **PASS** |

**How the counts are formed:**

- **Matrix and security suites:** one check per `cases[]` entry. `conformance_test.go` confirms that the executed count equals `len(cases)`, and both the verdict and the refusal must match exactly.
- **Phase A suites:** one check per vector item in every section of the file (enumerated in §2.2).
- **Traces:** `trace-01` and `trace-04` give one check per step. Each step compares the verdict and refusal, and requires the journal-write entry, `c_before` and `c_after` to be byte-exact, along with the receipt/settlement and `result_sha256`/`mime_sha256` where present. `trace-03` has 12 checks: delegation, child 1, child 2 issuer revocation, and atomic rollback, including the dual-account balances. `trace-02` has 37 checks: 17 fixture-integrity checks (canonical JCS, object id, content address, signing digest, wire pipeline), 6 SLNK anchor frames, 5 slot-lineage links, a post-succession origin status (ward, revision 2, successor active on the derived outpoint), 3 assent verdicts with the verified guardian/slot/revision sets, co-tenant `party_id` coverage, and 4 `name_recovery` branch checks (active binding id, active recovery seal, cancelled-B2 refusal, superseded-B1 refusal).

### 2.2 Per-section / per-runner breakdown

**`wire-jcs-and-hashes.json` (95):**

| Section | Pass |
| --- | ---: |
| `jcs_negative` | 27/27 |
| `jcs_positive` | 5/5 |
| `negative_signaturesets` | 9/9 |
| `x25519_low_order_rejects` | 9/9 |
| `loc_type_frames` | 6/6 |
| `device_signature_algorithms` | 5/5 |
| `ed25519_speccheck` | 4/4 |
| `fsverity_sha256_linux` | 4/4 |
| `rfc9162_checkpoints_tree` | 4/4 |
| `salted_set_merkle_construction` | 4/4 |
| `journal_commit_vectors` | 3/3 |
| `log_entry_digests` | 3/3 |
| `artifact_target_ids` | 2/2 |
| `log_ids` | 2/2 |
| `three_hashes_and_signatureset` | 2/2 |
| `auxpow_parent_is_auxpow_reject` | 1/1 |
| `clause_commitment` | 1/1 |
| `ed25519_mixed_order_R_reject` | 1/1 |
| `smt256_fixed_depth` | 1/1 |
| `smt256_multi_leaf` | 1/1 |
| `sshsig_real_keygen` | 1/1 |

**`ledger-scripts-and-opreturn.json` (62):**

| Section | Pass |
| --- | ---: |
| `opreturn_frames` | 19/19 |
| `script_policies` | 11/11 |
| `bip68_csv_golden` | 7/7 |
| `opreturn_criticality` | 7/7 |
| `opreturn_negative` | 6/6 |
| `namecoin_prefix_scripts` (positive 4 + negative 2) | 6/6 |
| `namecoin_consensus_retargets` | 3/3 |
| `cpfp_anchor` | 1/1 |
| `merkle_batch_0x02` | 1/1 |
| `opreturn_ignored` | 1/1 |

**`constraints-and-schemas.json` (42):**

| Section | Pass |
| --- | ---: |
| `predicate_matches` | 15/15 |
| `predicate_narrowing` | 12/12 |
| `negative_guardian_consistency_fixtures` | 8/8 |
| `negative_schema_fixtures` | 4/4 |
| `negative_semantic_fixtures` | 3/3 |

**`refusal-coverage-matrix.json` (90):**

| Runner | Pass |
| --- | ---: |
| `invocation` | 49/49 |
| `wire_raw` | 13/13 |
| `origin_status` | 7/7 |
| `credential` | 4/4 |
| `assent` | 3/3 |
| `auth_challenge` | 3/3 |
| `artifact_ticket` | 2/2 |
| `bearer_session` | 2/2 |
| `federation` | 1/1 |
| `log_checkpoint` | 1/1 |
| `migration` | 1/1 |
| `notary_act` | 1/1 |
| `opreturn_decode` | 1/1 |
| `owner_command` | 1/1 |
| `script_parse` | 1/1 |

**`security-conformance.json` (1399), all 42 runners at 100%:**

| Runner | Pass |
| --- | ---: |
| `origin_status` | 205/205 |
| `invocation` | 176/176 |
| `raw_wire` | 100/100 |
| `tier2_name_history` | 78/78 |
| `assent` | 73/73 |
| `log_checkpoint` | 67/67 |
| `name_resolve` | 61/61 |
| `federation` | 53/53 |
| `auth_challenge` | 48/48 |
| `session_lifecycle` | 48/48 |
| `statement` | 47/47 |
| `log_fraud` | 46/46 |
| `migration` | 44/44 |
| `artifact_ticket` | 42/42 |
| `credential` | 42/42 |
| `chain_obs` | 32/32 |
| `notary_act` | 27/27 |
| `commit_edge` | 26/26 |
| `owner_command` | 24/24 |
| `auth_upgrade` | 18/18 |
| `multi_step_journal` | 16/16 |
| `release` | 14/14 |
| `termination` | 14/14 |
| `bearer_session` | 13/13 |
| `cert_entry_proof` | 12/12 |
| `member_entry_proof` | 10/10 |
| `set_entry` | 10/10 |
| `single_use_seal` | 7/7 |
| `two_phase_commit` | 7/7 |
| `contract_assents` | 6/6 |
| `verdict` | 6/6 |
| `issuer_role` | 4/4 |
| `journal_entry_wire` | 4/4 |
| `replay_journal_tamper` | 4/4 |
| `seal` | 4/4 |
| `restart_recovery` | 3/3 |
| `continuity` | 2/2 |
| `sibling_rows_replay` | 2/2 |
| `historical_rereg` | 1/1 |
| `init_verifier` | 1/1 |
| `journal_cas_fence` | 1/1 |
| `single_use_anti_dos` | 1/1 |

### 2.3 Robustness probe (not a vector suite)

A 100% vector score can hide overfitting, so I ran one extra probe: `PROBE=1 go test ./internal/runner -run Probe`.

**What it did:** it flipped one hex digit of the first signature found in every ADMIT case of the security suite.

**Result:** 329 cases were tampered and 288 of them flipped to REFUSE. I grouped the remaining 41 by the path that was tampered and spot-checked each group:

- **34 cases: the tampered signature is a guardian assent.** 31 are `origin_status`, plus 1 each in `termination`, `statement` and `multi_step_journal`. A separate check tampered all 61 assents: 52 changed the derived slot state, so assents are verified. The other 9 belong to decoy or superseded initial records. An `origin_status` verdict (ward or autonomous) doesn't depend on whether one slot activation is valid. For the ward `termination`/`statement` cases, the approving guardian sits in a different slot.
- **5 cases: step 0 is already an expected refusal.** Four are `session_lifecycle` and one is `multi_step_journal`. Tampering an already-refused step changes nothing.
- **1 case: stage-mode `migration`.** The fencing statement is checked only in `activate`.
- **1 case: untrusted third-party notarization in `artifact_ticket`.** It is skipped by rule.

**Not covered:** this probe adds evidence but proves nothing. It does not cover non-signature mutations.

## 3. Suite-by-suite ambiguity statement

The task asks me to say explicitly when a suite passed 100% with zero ambiguities.

- **`ledger-scripts-and-opreturn.json` (62/62).** This is the only suite that passed with **zero** vector-forced ambiguities: every case decides from the normative text alone. Latent ledger ambiguities that no vector exercises are listed separately in Appendix B and are not counted here.
- **Every other suite** passed 100%, but at least one of its cases required an interpretation that is logged in §4:

| Suite | Gaps |
| --- | --- |
| `wire-jcs-and-hashes.json` | HIGH-10, MEDIUM-13, MEDIUM-23, LOW-8, LOW-11 |
| `constraints-and-schemas.json` | LOW-1 |
| `refusal-coverage-matrix.json` | LOW-2. Every runner case depends on the undocumented `journal` / `executor_cfg` / `bundle` / `origin_bundle` input formats; no matrix case forced a semantic choice beyond the security-suite gaps of the same runner. |
| `security-conformance.json` | BLOCKER-1…6, HIGH-1…24, MEDIUM-1…12 and 14…22, LOW-1, LOW-2, LOW-5, LOW-6, LOW-7, LOW-9, LOW-10 |
| `trace-01-mail-offline-revoke.json` | LOW-2 and LOW-3 (`ledger_state` → invocation bundle mapping) |
| `trace-02-guardian-succession-assent.json` | LOW-3 (no stage/check contract; all 37 checks derived from fixture keys) |
| `trace-03-delegation-pool-single-use.json` | LOW-3 and LOW-4 |
| `trace-04-agent-guardian-intake.json` | LOW-3 (nested `chain_patch` merge; `origin_bundle` assembly) |

## 4. Ranked SPEC-GAP list

**Sources.** The gaps come from implementation notes made at the moment each guess was forced: nine per-package `SPEC-GAPS-notes.md` files, the orchestrator's notes, and the inline `SPEC-GAP` comments in the code.

**How the list was built.**

- Duplicates were merged.
- Every entry was re-checked against the cited normative text; quotes are verbatim and at most 25 words.
- Every cited vector id was confirmed to exist.
- Candidates that the spec actually answers are in Appendix A.
- Ambiguities that no vector discriminates are in Appendix B.

**Line references.** `file:line` references point into `cleanroom-impl/go/` at the reported HEAD.

**Rubric.**

| Severity | Meaning |
| --- | --- |
| BLOCKER | Read literally, the normative text gives a different ADMIT/REFUSE verdict than the vectors on a security-relevant path, or the spec contradicts itself on such a verdict. |
| HIGH | The spec is silent or ambiguous on a choice that decides ADMIT vs REFUSE, or a security property rests on an unstated rule. |
| MEDIUM | The verdict is fixed, but the refusal code or check order is unspecified or contradicted. |
| LOW | Harness, ABI or fixture-format documentation gaps that do not change semantics. |

### 4.1 Summary

| Severity | Count |
| --- | ---: |
| BLOCKER | 6 |
| HIGH | 24 |
| MEDIUM | 23 |
| LOW | 11 |
| **Total** | **64** |

| Area | BLOCKER | HIGH | MEDIUM | LOW | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| wire/JCS | – | 2 | 1 | – | 3 |
| crypto | – | – | 1 | 1 | 2 |
| ledger/names (incl. ChainView) | 1 | 1 | 2 | – | 4 |
| journal | – | – | 1 | – | 1 |
| origin/guardianship | 1 | 4 | – | – | 5 |
| invocation/exec | – | – | 1 | – | 1 |
| contracts | 1 | 3 | 4 | – | 8 |
| logs/credentials | 1 | 5 | 5 | – | 11 |
| identity/services | 1 | 3 | 6 | – | 10 |
| sessions | – | 4 | 2 | – | 6 |
| tier2 | 1 | 2 | – | 1 | 4 |
| harness | – | – | – | 9 | 9 |

---

### 4.2 BLOCKER

#### BLOCKER-1: Defective `recovery_seal` 0x0c spends: §6 prose refuses, vectors burn recovery (G15 + G21)
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6 item 2` — "Any `binding_seal` or `recovery_seal` spend violating Witness Profile `W` refuses `CHAIN_TX_CONSTRUCTION`". The same item requires "`h_firstupdate <= h_rec`" with "(`ORIGIN_BINDING_INVALID` on violation)". The §6 table limits `recovery_burned` to a spend that is "provably malformed on chain (no valid `0x0c` or missing valid `next_recovery_policy` continuation output)" or that violates seq/origin_id/supersedes.
- **Gap:** Both vectors expect `ADMIT_AUTONOMOUS` with `expect_recovery_burned = true` and the old binding B_k still active. The first is a non-`SIGHASH_ALL` (Profile-W-violating) spend. The second has a candidate FIRSTUPDATE confirmed after `h_rec`. A literal §6 reader refuses `CHAIN_TX_CONSTRUCTION` or `ORIGIN_BINDING_INVALID` instead, and the state table does not list either condition as a burn cause.
- **Vectors:** `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery`, `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` (security-conformance.json).
- **Implementation choice:** Both conditions burn the recovery seal and B_k continues; truncated or missing target history stays `ORIGIN_STATUS_INCOMPLETE`.
  - A Profile-W violation burns recovery: `cleanroom-impl/go/internal/origin/governance.go:436-443`.
  - A conclusive `ORIGIN_BINDING_INVALID` target-lineage failure also burns: `governance.go:497-499`, via `internal/origin/bindings.go:12-49`.
- **Minimal patch (SPEC-04 §6):**
  - Replace the item 2 sentence with: "A confirmed `recovery_seal` spend that violates Witness Profile `W`, or whose committed `0x0c` target fails a conclusive lineage precondition (`h_firstupdate > h_rec`, trailing-script or `link.origin` mismatch), transitions to `recovery_burned`; `B_k` continues admitting. Missing or truncated target history remains `ORIGIN_STATUS_INCOMPLETE`."
  - Add the same conditions to the burn row of the state table.

#### BLOCKER-2: Fraud signature window `(h_a, h_intro]` excludes the policy active at `h_a`, which falsely closes honest logs (L-07)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4`:
  - Mode 3 (iii): "against **EVERY** `(owner_policy, link.<role>)` policy active across `(h_a, h_intro]`".
  - Mode 2 (2c): "active during `(h_a, h_b]`".
- **Gap:** In the vector, a queued record signed by K1 (active at `h_a`) is followed by a routine K1→K2 rotation confirmed at `h_a + 1`. The literal half-open window never tries K1, so the record is judged conclusively invalid and the verifier writes `LOG_COMPROMISED`. That is exactly the kill switch rule (iii) exists to prevent. The vector expects `REFUSE CHAIN_FRAME_INVALID`, and its note says K1 is "active within `[h_a, h_hi]`".
- **Vectors:** `d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse` (security-conformance.json).
- **Implementation choice:** Closed window `[h_a, h_intro]`; at genesis, every policy up to `h_b`. `0x0b` is evaluated at `h_intro`. See `internal/logs/fraud.go:125-142`.
- **Minimal patch:** In Mode 3 (iii) and Mode 2 (2c), replace `(h_a, h_intro]` / `(h_a, h_b]` with `[h_a, h_intro]` / `[h_a, h_b]`. Add: "the policy active at `h_a` itself MUST be tried."

#### BLOCKER-3: Assent freshness reference forbids `now`, yet vectors use `now` or accept a missing `block_time` (contracts G-3)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 1` ("Assent freshness anchored at conclusion/issuance") — "missing anchor `block_time` MUST fail closed with `CHAIN_FRAME_INVALID` — NEVER silently falling back to local wall-clock `now`".
- **Gap:** The spec gives only two references: the `0x07` `block_time`, or the `0x01` grant-anchor `block_time` for unanchored contracts.
  - Live assents with no anchor at all are evaluated against `now`, and their boundary verdicts depend on it.
  - `d7-b10-…` admits a contract grant whose confirmed `0x01` anchor has no `block_time`. The literal text refuses `CHAIN_FRAME_INVALID` there.
  - This sits on the contract-authorization path.
- **Vectors:** `d7-b10-issuance-prep-without-assent-addrs-admit`, `bnd-assent-exact-72h-ttl-admit`, `bnd-assent-now-eq-exp-refuse`, `branch-assent-expired`. Contrast `d8-r2-02-contract-anchor-missing-block-time-refuse`, which refuses only when a `0x07` anchor is presented (security-conformance.json).
- **Implementation choice:** An explicit `anchor_time` wins. Without `anchor_height` (live), the decision clock `now` is used. When anchored, the `0x07` `block_time` is mandatory (`CHAIN_FRAME_INVALID`). The `0x01` path is optional through `BundleOpts.AnchorTime`. See `internal/contracts/assent.go:24-56` and `internal/contracts/bundle.go:45`.
- **Minimal patch (§2.2 item 1):** "Live verification of a not-yet-anchored contract (`anchor_height = None`) evaluates freshness against the decision clock `now`. When a `0x07` anchor is presented, its `block_time` is mandatory (`CHAIN_FRAME_INVALID`)." If the strict `0x01` rule is preferred instead, add `block_time` to the `0x01` anchors in the invocation vectors.

#### BLOCKER-4: `migration-accept` signer: SPEC-03 says `link.grant` only, every vector signs with `service.receipt_key` (G-MIG-ACCEPT-SIGNER)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1` statement_kind matrix — "`"migration-accept"` | **`link.grant` (`bip340` `SignatureSet`) ONLY** — NEVER device key". SPEC-07 §2.2(d) says only "`dest_executor`-signed".
- **Gap:** All 20 migration cases carrying `dest_accept_stmt` (5 ADMIT, 15 REFUSE) sign it with the destination's confirmed manifest `service.receipt_key`. Two cases show this:
  - In `d7-obj-…-admit` the destination has no `link.grant` at all.
  - In `d8-2a-…-admit` the destination has a different `link.grant`.

  A SPEC-03-literal verifier refuses every honest cut-over. The choice decides whether a hot service key can accept a holder's migration.
- **Vectors:** `d7-obj-migration-4step-cutover-admit`, `d8-2a-migration-activate-full-proofs-admit`, `d10-h14-migration-spent-predecessor-seal-and-fence-admit` (security-conformance.json).
- **Implementation choice:** `migration-accept` and `migration-fence` are both verified against the issuer's confirmed manifest `service.receipt_key`. See `internal/identity/statement.go:114-118`.
- **Minimal patch:** Change the SPEC-03 §3.1 row to "**Destination `service.receipt_key` (`bip340` `SignatureSet`) ONLY** — NEVER device key", and state the same in SPEC-07 §2.2(d). Alternatively, re-sign the vectors under `link.grant`.

#### BLOCKER-5: ChainView `blocks[block_hash]` contract is violated by 48 non-REFUSE vectors (L-01)
- **Spec:** `spec/SPEC-02-ledger-and-names.md §2.2` table row `txs, blocks, block_times` — "verify `confirmations >= 1` and `blocks[block_hash] == confirmed_height` (adapters MUST populate `blocks[block_hash] = confirmed_height` for **ALL** confirmed transactions".
- **Gap:** 48 ADMIT/UNCERTAIN security cases carry confirmed transactions whose `block_hash` is missing from `chain.blocks`. These are mostly `0x14` checkpoint transactions, for example `a5e88d3f…` with block `802ccbf5…`. A literal reorg check refuses all of them. `d13-h7b-…` additionally relies on a missing hash or transaction meaning "orphaned".
- **Vectors:** `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit`, `d11-0x14-checkpoint-seq2-chained-admit`, `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head` (security-conformance.json).
- **Implementation choice:** A transaction counts as confirmed when `confirmed_height <= tip`. `block_hash` disqualifies it only when `blocks` has that hash at a different height. See `internal/logs/util.go:148-153`.
- **Minimal patch:** Preferred: regenerate the vectors so that `blocks` covers every confirmed transaction. Otherwise, amend SPEC-02 §2.2 to say: "An absent `blocks[block_hash]` entry asserts no reorg check for that tx; a present entry with a different height means orphaned."

#### BLOCKER-6: Tier-2 `cursor_owner_policy` overrides the caller's `expected_owner_policy` (T-2)
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` (continuation pages) — "starting policy verification from `cursor_owner_policy` (when provided, else `expected_owner_policy`)".
- **Gap:** `cursor_owner_policy` is a member of the page, so it is attacker-supplied. Read literally, a page-supplied policy takes precedence over the caller's trust anchor.
  - In the refuse vector, the page is header-only (`updates: []`) with a 2-of-n multisig cursor policy, while the caller expects a single key.
  - A literal verifier has nothing to falsify, so it admits and carries the substituted policy forward.
  - The vector expects `TICKET_PROOF_INVALID`.
- **Vectors:** `d13-mk-tier2-cursor-owner-policy-mismatch-refuse`; for the equal case, `d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit` (security-conformance.json).
- **Implementation choice:** When `cursor_owner_policy` is present, it must canonically (JCS) equal `expected_owner_policy`, else `TICKET_PROOF_INVALID`. See `internal/tier2/tier2.go:207-209`.
- **Minimal patch (§3):** "When present, `cursor_owner_policy` MUST equal (canonical JCS) the caller's `expected_owner_policy` (`TICKET_PROOF_INVALID` otherwise); verification starts from `expected_owner_policy`."

---

### 4.3 HIGH

#### HIGH-1: The unit of `MAX_AUTOMATON_STEPS` is undefined (G16)
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6.1 item 3` — "Verifiers schedule ONLY relevant state-transition heights … enforce a fail-closed upper bound of `MAX_AUTOMATON_STEPS = 1024`".
- **Gap:** The spec never says what increments the counter: an event height, an event, or a phase action. It also does not say whether `h_bind` counts. In the vectors, a 0x0c binding is followed by one 0x13 proposal and its maturity. Budget 1 must give INCOMPLETE and budget 2 must ADMIT. Only "one step per distinct scheduled event height after `h_bind`" satisfies both.
- **Vectors:** `d12-mut-0x13-automaton-step-cap-incomplete` (budget 1 → `ORIGIN_STATUS_INCOMPLETE`), `d13-mk-automaton-steps-exact-budget-admit` (budget 2 → `ADMIT_AUTONOMOUS`) (security-conformance.json).
- **Implementation choice:** `steps[H] = true` for each distinct event height processed in the loop. The run fails once `len(steps) > budget`. See `internal/origin/governance.go:144-146, 225-233`.
- **Minimal patch (§6.1 item 3):** "One automaton step is consumed per distinct scheduled event height `H > h_bind` processed (all phases at that height count once). `steps_used == MAX_AUTOMATON_STEPS` admits."

#### HIGH-2: `first_error_height` isolation uses an undefined `cutoff` (G20)
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6.1 item 4` — "`first_error_height` bounds history walks for superseded `B_1` at `H > cutoff`". The same item adds "(while NEVER masking `history_truncated` during name resolution)".
- **Gap:** `cutoff` is never defined. B_1 has `history_truncated = true` in both vectors, so a reader who takes "never mask truncation" broadly refuses both. The vectors fix the boundary at `h_13 + D`:
  - `first_error_height == h_13 + D` admits;
  - `first_error_height == h_13 + D − 1` is INCOMPLETE, because the corruption falls inside the cancel window.
- **Vectors:** `d11-0x13-first-error-height-at-exact-deadline-isolated-admit`, `d11-0x13-first-error-height-inside-window-incomplete` (security-conformance.json).
- **Implementation choice:** A truncated lineage stays usable for heights `< first_error_height` when `updates[0]` precedes it. Later heights are checked by the automaton. See `internal/origin/bindings.go:22-31` and `internal/origin/governance.go:27-38`.
- **Minimal patch:** "For a superseded `B_1`, `cutoff = h_13 + D_13` (or the promotion height of the superseding binding); `B_1`'s history MUST be complete for every height `< cutoff`; corruption at `first_error_height >= cutoff` is ignored for origin status."

#### HIGH-3: Does State-4 emancipation persist across voluntary rebinds? (G25)
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §5.1` State 4 — "confirmed `NAME_UPDATE` at `u_xfer >= h_capacity_anchor` transferring the active binding to `subject_new_owner_policy`". §6.1 adds that an "**autonomous (`State 4`)** origin-certified subject" MAY rebind.
- **Gap:** After `0x13`, the active binding is B_2, whose `owner_policy` (`030f0a…`) differs from `subject_new_owner_policy` (`03d441…`). Re-evaluating State 4 literally on B_2 fails, which drops the subject back to State 3 (`GUARDIAN_TRANSFER_PENDING`). The vector expects `ADMIT_AUTONOMOUS` with B_2 active. The spec never says that emancipation is a sticky origin-level fact. It also does not say whether B_2 needs the pubkey-disjointness check.
- **Vectors:** `d11-bnd-p1cap-exact-boundary-admit` (security-conformance.json).
- **Implementation choice:** `emancipatedBy(h)` is true if any binding the origin has held completed emancipation at or before `h`. See `internal/origin/governance.go:92-100` and `internal/origin/roster.go:658`.
- **Minimal patch (§5.1):** "Once State 4 is reached, it is a property of `origin_id` and persists across subsequent `0x13` voluntary rebinds and autonomous `0x0c` recoveries; only `seallink-end/1` leaves State 4."

#### HIGH-4: Guardian distinctness is keyed on `(name, registration)`, but the vector requires keying on the registration outpoint (contracts G-9)
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.1 item 4` — "Two slots MAY NOT simultaneously be held by the same `(name, registration)`." §3.3 says the same: "pairwise-distinct `(name, registration)` guardians".
- **Gap:** In the vector, slots hold `id/parent-a` and `id/parent-b`, and the ChainView gives both names the same registration outpoint. That state cannot occur on a real chain. The pairs are distinct, so the literal rule passes; the vector expects `GUARDIAN_INACTIVE`.
- **Vectors:** `branch-ward-duplicate-guardian-registration` (security-conformance.json).
- **Implementation choice:** Distinctness is keyed on the registration outpoint, in `origin.VerifyApprovals` (`internal/origin/approvals.go`).
- **Minimal patch:** "…pairwise-distinct registration outpoints (and hence `(name, registration)`)". Alternatively, regenerate the vector with distinct registrations.

#### HIGH-5: The ChainView ABI permits self-contradictory transaction descriptions (G17 + L-13)
- **Spec:** `conformance/schemas/chainview.schema.json` `ChainViewOutput.spent_by_txid` (Hex64, no semantics) and `ChainViewTx.opreturn_hex` (no vout). `spec/SPEC-02-ledger-and-names.md §2.2` — "verify presenter-supplied `spend_txid` hints directly against `getrawtransaction` + active-chain confirmation".
- **Gap:**
  - **Conflicting spenders.** Output `90ba9f98:0` has `spent_by_txid = 9305f04e` (confirmed 749060, which lists no inputs). Meanwhile `a6562cf6` (confirmed 749941) lists that same outpoint as an input. The verdict depends on which spender wins. Only "earliest confirmed spender" produces the expected INCOMPLETE (a cycle leads to an exhausted slot walk), even though only `a6562cf6` actually proves the spend.
  - **`opreturn_hex` vs outputs.** `opreturn_hex` can coexist with a non-OP_RETURN `outputs["0"]` or with `opreturns[{vout:1}]`.
- **Vectors:** `d13-mk-pre-0x0f-slot-walk-exhausted-incomplete`, `d14-b12-0x14-vout0-non-opreturn-refuse`, `d14-b12-0x14-opreturn-at-vout1-refuse` (security-conformance.json).
- **Implementation choice:** Prefer a confirmed spender, then the lowest confirmation height (`internal/chain/chain.go:182-186`). `opreturns[].vout` overrides `opreturn_hex`, which otherwise means vout 0. A conflicting `outputs["0"]` refuses `CHAIN_FRAME_INVALID`.
- **Minimal patch (chainview schema + SPEC-02 §2.2):**
  - "A snapshot MUST be spend-consistent: at most one tx in `txs` may spend an outpoint, and `spent_by_txid`, when present, MUST name a tx whose `inputs[]` contains it; violations fail closed (`CHAIN_UNHEALTHY`)."
  - "`opreturn_hex` is the OP_RETURN at vout 0 and MUST agree with `outputs["0"]`; `opreturns[].vout` is authoritative."

#### HIGH-6: `0x08` termination and `0x03` verdict frames are not bound to the seal-spending tx (contracts G-5)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md`:
  - §2.3 item 3 — "The spending transaction SHOULD carry `OP_RETURN` action `0x08` committing `typed_digest(seallink-termination/1)`".
  - §3 item 3 — "A grant-seal revocation spend MAY include `OP_RETURN` action `0x03`".
- **Gap:** The verifier rule is not stated. A reader who takes "the spending transaction" as normative checks that `spend_txid` / `anchor_txid` spends the seal, and refuses. Both admit vectors use anchor transactions with zero inputs, so evidence frames can be anchored in unrelated transactions. Termination itself still follows the seal spend alone.
- **Vectors:** `d7-obj-termination-party-signed-0x08-admit`, `d7-obj-verdict-ordinal1-0x03-admit` (security-conformance.json).
- **Implementation choice:** The frame must be confirmed, unique, a valid SLNK frame, and carry the right action and `typed_digest`; the spend relationship is not checked (`internal/contracts/termination.go`, `internal/contracts/verdict.go`).
- **Minimal patch:** Either "`spend_txid` / `anchor_txid` MUST spend `contract.seal` / the bound grant's revocation seal (`CHAIN_FRAME_INVALID`)" and regenerate the two vectors, or state "frames are evidentiary and MAY be anchored in any confirmed tx".

#### HIGH-7: `termination_branch` need not match the script-derived termination type (contracts G-6)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.3`:
  - item 2 — "MUST derive the contract's termination type strictly from `seal.script_policy`";
  - item 3 — "allowed signing policy is strictly segregated by `termination_branch`".
- **Gap:** Nothing ties the claimed branch to the derived type. The vector admits `termination_branch = "either_party"` under an `arbiter_or_both` seal (derived type `arbiter`). A reader who applies "never prose" refuses it.
- **Vectors:** `d13-m10-termination-by-ward-with-guardian-approvals-admit` (security-conformance.json).
- **Implementation choice:** The branch only selects the signer class; there is no consistency check (`internal/contracts/termination.go:90`).
- **Minimal patch:** Either "`termination_branch` selects the authorized signer class only and is not required to equal the derived type", or require `termination_branch ∈ allowed(TerminationType(seal))` (`arbiter_or_both` → {`arbiter`, `both_together`}) and fix the vector.

#### HIGH-8: The "N-of-N P2WSH" `assent_output` shape is not enforced (contracts G-11)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 3` — "(a) spending the contract's `N-of-N` `P2WSH` `assent_output` inside the confirmed `0x07` `contract_anchor_txid` transaction".
- **Gap:** The ward-assent anti-backdating proof admits a `{"kind":"key"}` (P2WPKH) `assent_output`. A verifier that enforces the stated N-of-N P2WSH shape refuses it.
- **Vectors:** `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` (security-conformance.json).
- **Implementation choice:** The output must exist with the compiled `script_policy` and be spent by the confirmed `0x07` tx (`h <= h_anchor`); the shape is not checked (`internal/contracts/assent.go:406-412`).
- **Minimal patch:** Either drop "N-of-N P2WSH" from the normative text ("any `ScriptPolicy`"), or require `script_policy = multisig(N, parties' keys)` (`CONTRACT_ASSENT_INVALID`) and regenerate the vector.

#### HIGH-9: Mode 2 `rec_b_inclusion` sequence bound is unstated (L-08)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4`:
  - Mode 2 (2c) — "evaluated using `rec_b_inclusion` when supplied";
  - only Mode 3 (ii) states "`seq_a < seq_intro <= seq_b` within `log_id`".
- **Gap:** If the Mode 3 strict lower bound is applied to Mode 2, the `seq_intro == seq_a` fraud proof is refused, but the vector admits it and closes the log. The vectors need non-strict bounds for Mode 2 and strict bounds for Mode 3.
- **Vectors:** `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit`, `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-b-admit`, `d16-bnd-log-fraud-m3-rec-b-inc-seq-eq-seq-a-refuse` (security-conformance.json).
- **Implementation choice:** Mode 2 uses `seq_a <= seq_intro <= seq_b` (`1 <= seq_intro` across a handover); Mode 3 keeps the strict lower bound (`internal/logs/fraud.go`).
- **Minimal patch (2c):** "A supplied `rec_b_inclusion` MUST satisfy `seq_a <= seq_intro <= seq_b` within `log_id` (or `1 <= seq_intro <= seq_b` when `cp_a` is in a predecessor log), else `CHAIN_FRAME_INVALID`."

#### HIGH-10: Log commitment constructions are under-defined: SMT leaf value, bitmap mapping, `batch_root` leaves, peaks, `log_id` preimage (L-11, G-03, G-05, G-07, G-06)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6`:
  - "leaf `L(k, v) = H_tag("seallink-smt-leaf/1", k || v_32B)`" (`v` undefined);
  - "MSB-first `bitmap_hex` (32 B) and bottom-up `siblings[]` (`h = 1..256`";
  - "`batch_root`: constructed via `SPEC-02 §5.3` over tagged leaves";
  - "`append_rfc9162_leaf(peaks, k - 2, C_{k-2})`" (undefined);
  - the `log_id` template lists `"issuer_registration"` with no shape.
- **Gap:** Each item decides an inclusion, absence or revocation verdict:
  - `v` could be `content_addr` or `object_id`.
  - The bitmap bit ↔ depth mapping and the left/right convention are unstated.
  - `batch_root` leaves could replace `L_i`, or be item digests that are deduplicated, sorted and then wrapped.
  - The peak order and fold are unstated, including the zero-peak root.
- **Vectors:**
  - security-conformance.json: `d15-cred-log-tracked-revoked-refuse`, `d15-cred-log-tracked-reinstated-admit`, `d11-fraud-mode2-unified-100pct-close`;
  - wire-jcs-and-hashes.json keys: `smt256_fixed_depth`, `smt256_multi_leaf`, `rfc9162_checkpoints_tree` (`peaks_3`), `log_id_golden`.
- **Implementation choice:**
  - SMT leaf value `v = content_addr(state_record)`.
  - Bitmap bit `d` (MSB of byte 0 is `d = 0`) is set iff the sibling at depth `d` is non-default. Siblings are listed for `d = 255 → 0`, and key bit 0 means left.
  - `batch_root` uses the item-digest reading (`internal/merkle/batch.go:268`).
  - Peaks run left to right, largest subtree first; zero peaks give `ckpt-empty`.
  - `issuer_registration` is the `{txid, vout}` Outpoint (`internal/merkle/smt.go`, `rfc9162.go`, `logid.go`).
- **Minimal patch (SPEC-05 §6):**
  - "`v = content_addr(state_record)`."
  - "Bit `d` of `bitmap_hex` is bit `7-(d mod 8)` of byte `floor(d/8)`; `siblings[]` lists set bits in decreasing `d`; key bit 0 descends left."
  - "`batch_root` = SPEC-02 §5.3 root with `item_digest_32B = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`."
  - "`peaks[]` are ordered left-to-right (largest first); root = `M(p_0, M(p_1, … p_last))`; zero peaks → `H_tag("seallink-log-ckpt-empty/1")`."
  - "`issuer_registration` = `issuer.registration` Outpoint `{txid, vout}`."

#### HIGH-11: `predecessor_chain` order, and the issuer used to recompute a fraud proof's `log_id`, are undefined (L-12 + L-09)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 2` — "iteratively authenticate every predecessor log in the handover chain bottom-up ONCE (`predecessor_chain` `maxItems: 64`, rejecting trailing unused hops". Item 1 requires "`expected_log_id == log_id` on EVERY checkpoint and fraud proof".
- **Gap:**
  - "Bottom-up" does not say which end of the array is the nearest hop, or how presented entries and `journal.log_heads` interleave.
  - `LogFraudProof` has no issuer member, so the source of `issuer_name` / `issuer_registration` for recomputing `log_id` is unstated.
  - The admit vector needs `[0]` to be the immediate predecessor.
- **Vectors:** `d14-b07-log-handover-2hop-iterative-admit`, `d14-b07-pred-chain-257-hops-refuse`, `d16-b06-trailing-unused-predecessor-chain-refuse`, `d11-mut-fraud-auth-cp-log-id-mismatch`, `d14-b13-fraud-forged-predecessor-issuer-refuse` (security-conformance.json).
- **Implementation choice:** `[0]` is the terminal checkpoint of `cp.predecessor_log_id`. Presented entries are consumed first, then terminal journal heads.
  - Refusals: cycle or leftover entry → `CHAIN_FRAME_INVALID`; closed predecessor → `LOG_COMPROMISED`.
  - Per hop: `(issuer.name, registration)` must match, and the successor's `genesis_seal_outpoint` must equal `(T_pred, 1)`.
  - A fraud proof's `log_id` is recomputed from `cp_b.issuer` (`cp_next` in Mode 4).
  - Code: `internal/logs/checkpoint.go:21`, `internal/logs/fraud.go:230`.
- **Minimal patch:** "`predecessor_chain[0]` is the terminal checkpoint of `cp.predecessor_log_id` and `[i+1]` that of `[i].predecessor_log_id`; persisted terminal `journal.log_heads` may substitute for remaining hops. A fraud proof's `log_id` is recomputed from `cp_b.issuer` (`cp_next.issuer` in Mode 4)."

#### HIGH-12: A persisted `log-head` contradicts the `log_id` it is keyed by (vector defect; L-03)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 1` — "Cross-height log consistency matches issuer identity strictly on **`(issuer.name, issuer.registration)`**". Item 2 lists the persisted `log-head` fields.
- **Gap:** The journal `log-head` for `log_id 8cea38e0…` records `issuer_name = "id/nlog1-op"`, while the `log_id` derives from `id/d12-ms-notary`. It also records a `checkpoint_id` that differs from the anchored commitment. A verifier that applies cross-height issuer consistency to the persisted head refuses; the vector admits. The spec never says when `ex_head.issuer_*` is re-checked; a sibling vector requires the check for predecessors.
- **Vectors:** `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit`; contrast `d13-blk5-log-head-cross-issuer-hijack-refuse` (security-conformance.json).
- **Implementation choice:** `ex_head.issuer_*` of the same log is not re-compared, because the recomputed `log_id` already binds the issuer. It is compared for handover predecessors (`internal/logs/pred.go:181`).
- **Minimal patch:** Regenerate the vector's `log-head` from the anchored checkpoint. Add to §6 item 2: "persisted `ex_head.issuer_*` MUST equal the checkpoint issuer (`CHAIN_FRAME_INVALID`)".

#### HIGH-13: The credential height window `H` is undefined (L-14)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §4.2 step 7` — "Height window (`not_before_height <= H < not_after_height`)".
- **Gap:** `H` could be `tip_height` or `h_anchor`. Eternal and log-tracked credentials are otherwise verified "at `h_anchor`". In the vector the anchor sits at depth 6 (`h_anchor = tip − 5`) with `not_before_height == tip`, so `H = h_anchor` refuses and `H = tip` admits.
- **Vectors:** `bnd-cred-exact-min-depth-and-not-before-eq-tip-admit`, `branch-cred-before-not-before-height` (security-conformance.json).
- **Implementation choice:** `H = tip_height`; the calendar bound is `chain.now < not_after_unix` (`internal/logs/credential.go:293-296`).
- **Minimal patch (§4.2 step 7):** "…where `H` is the observed chain `tip_height`."

#### HIGH-14: The `service_id` host grammar for FIDO2 `rp_id` binding is unspecified (G-SERVICE-ID-HOST)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §5 item 1` — "strictly matching the parsed ASCII hostname of `service_id` (rejecting bare TLDs, `?`, `#`, `@`, and mismatched suffixes".
- **Gap:** `service_id` appears both as a bare host (`sso.example.org`) and as a URL (`https://sso.example.org:65535`). No grammar says how to parse either, or whether the port is validated. A lenient parser takes the host from `…:65536` and admits; the vector refuses `AUTH_CHALLENGE_INVALID`.
- **Vectors:** `d16-bnd-rpid-service-port-65535-admit`, `d16-bnd-rpid-service-port-65536-refuse`, `d15-hw-auth-challenge-fido2-es256-uv-admit` (security-conformance.json).
- **Implementation choice:** `host[:port]` or `https://host[:port][/path]` (`http://` only for localhost). The port must be canonical and in 1..65535. The host must satisfy `RpIdStr`, and `?`, `#`, `@`, `\` or whitespace refuse (`internal/identity/auth.go:31`).
- **Minimal patch (§5 item 1):** "`service_id` = `host [":" port]` or `"https://" host [":" port] [path]`; `port` canonical decimal `1..65535`; `host` MUST satisfy `RpIdStr`; any other form refuses `AUTH_CHALLENGE_INVALID`."

#### HIGH-15: The owner-command time window is not stated in SPEC-03 §6 (G-OWNER-CMD-WINDOW)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §6 item 1` — "Every `seallink-owner-command/1` MUST check fenced journal continuity, verify `target_executor` matches the local executor's own identity". No `iat` / `exp` rule follows. Only SPEC-07 Phase 2 states `iat <= now < exp`, and only for `approve-pii-disclosure`.
- **Gap:** A literal verifier never checks `exp` and admits an expired privileged command (keyholder-halt, policy-apply, and so on). The vectors refuse `INVOKE_TIME_INVALID`. No maximum TTL is given either, so the nonce journal may have to retain entries indefinitely.
- **Vectors:** `bnd-owner-cmd-now-eq-exp-refuse`, `branch-oc-expired`, `bnd-owner-cmd-now-eq-iat-admit` (security-conformance.json).
- **Implementation choice:** `iat < exp` and `iat <= now < exp`, else `INVOKE_TIME_INVALID`; no TTL cap (`internal/identity/owner.go:43`).
- **Minimal patch (§6 item 1):** "…and verify `iat <= now < exp` (`INVOKE_TIME_INVALID`)", optionally with `exp - iat <= <cap>`.

#### HIGH-16: A presented `origin_bundle` for a non-origin subject has no rule (G-UNRELATED-ORIGIN-BUNDLE)
- **Spec:** `spec/SPEC-07-services-and-portability.md §2.2(b)` — "if `holder` is origin-certified, `origin_bundle` MUST verify the exact matching `origin_id`". SPEC-07 §3 is analogous for the federation issuer.
- **Gap:** For a subject that is not origin-certified, the text gives no reason to look at a presented bundle. Ignoring it does not produce the vectors' `ORIGIN_BINDING_INVALID`; the bundle's binding is for `id/child-leo`, while the holder is `id/alice`.
- **Vectors:** `d10-l1-migration-unrelated-origin-bundle-refuse`, `d10-l1-federation-unrelated-origin-bundle-refuse` (security-conformance.json).
- **Implementation choice:** Any presented bundle is verified, and its `effective_binding` must equal the subject `NamePin` (`internal/services/federation.go:172-182`, `internal/services/migration.go:335`).
- **Minimal patch:** "A presented `origin_bundle` MUST verify and its `effective_binding` MUST equal the subject `NamePin` (`ORIGIN_BINDING_INVALID`), whether or not the subject is origin-certified."

#### HIGH-17: Duplicate `SessionOpen.quotas` tuples have no rule (G10)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.5` — "No `Capability.quotas[]` contains duplicate `(kind, resource, unit, window)` tuples (`WIRE_CONSTRAINT`)." `schemas/invocation.schema.json` `SessionOpen.payload.quotas` has no `uniqueItems`.
- **Gap:** The rule covers only `Capability.quotas`, and SPEC-06 §5 says nothing about duplicates. A literal wire verifier accepts two identical session quota tuples, which leaves the debit semantics undefined. The vector refuses `WIRE_CONSTRAINT`.
- **Vectors:** `d8-mk-session-open-dup-quota-wire-constraint` (security-conformance.json, `raw_wire`).
- **Implementation choice:** Tuple uniqueness is enforced on every `quotas[]` array (`internal/wire/semantic.go:378`).
- **Minimal patch (Step 9b.5):** "No `Capability.quotas[]` **or `seallink-session-open/1` `payload.quotas[]`** contains duplicate `(kind, resource, unit, window)` tuples (`WIRE_CONSTRAINT`)."

#### HIGH-18: Per-scheme `LocatorUri` grammars are not defined (G7)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.2` — "every scheme in `allowed_schemes` MUST satisfy its strict per-scheme syntax (… `blossom://<host>/<64hex>`, `ipfs://<cid>`, `nostr:<nip19>`". `registry/locator-schemes.json` gives invariants but no grammar.
- **Gap:** The spec does not define:
  - whether `<host>` may carry a port, and the port range;
  - the CID versions or bases accepted;
  - whether the NIP-19 checksum is validated.

  A reader of `blossom://<host>/<64hex>` who disallows ports refuses the `:65535` admit vector.
- **Vectors:** `d16-bnd-locator-blossom-port-65535-admit`, `d16-bnd-locator-blossom-port-65536-wire-string`, `d13-c2-card-avatar-and-links-admit` (security-conformance.json).
- **Implementation choice:** Ports 1..65535 are allowed on authority-form schemes. Path grammars are per scheme (`internal/wire/locator.go:46-89`).
- **Minimal patch:** Add an ABNF per scheme to `registry/locator-schemes.json` (`authority = host [":" port]`, `port = 1..65535`, `blossom-path = "/" 64HEXDIG`, CID and NIP-19 forms), and reference it from Step 9b.2.

#### HIGH-19: Bearer uses can bypass the backing grant's `own` and `row` quota ceilings (S-1)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 2` — "atomically debits **ONLY the `session.quotas` entries belonging to the matched capability**". Item 1 only bounds the ceilings that are present.
- **Gap:** A session-open may omit a capability's quota, as `quotas: []` against a `reads` quota does in the vector. That quota is then never debited on any account. Repeated sessions of up to 3600 s each can exceed the grant's `own` ceiling and, for depth-2 grants, the parent `row` pool (R8.5). The spec and the vectors agree; the security property rests on an unstated rule.
- **Vectors:** `d10-l1-bearer-reorged-anchor-and-missing-target-refuse` (opens with `quotas: []`, then admits uses), `d10-m10-bearer-multi-cap-debits-only-matched-cap-admit` (security-conformance.json).
- **Implementation choice:** The literal text: only mirrored session quotas are debited, each on its `session`, `own` and `[row]` lines (`internal/sessions/use.go:206-220`).
- **Minimal patch (§5 item 1):** "Every quota of every backing capability MUST be mirrored in `session.quotas` (same `kind/resource/unit/window`) → `SESSION_INVALID`." Alternatively, in item 2: "unmirrored capability quotas are still debited on `own` (and `row`)".

#### HIGH-20: Single-use of the session-open `nonce` is unstated (S-6)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §2.2 item 5` — "A reused `nonce` with a different payload MUST refuse `INVOKE_REPLAY`." This covers invocations only; §5 item 1 has no nonce rule for `op = "open"`.
- **Gap:** Read literally, a replayed signed session-open is admitted again and mints a new bearer token for whoever replays it. The vector's `replay-open` step expects `INVOKE_REPLAY`.
- **Vectors:** `d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` (step `replay-open`) (security-conformance.json).
- **Implementation choice:** The nonce is single-use across `session-state` entries and invocation nonces (`internal/sessions/open.go:203-227`).
- **Minimal patch (§5 item 1):** "A `seallink-session-open/1` `nonce` is single-use per journal; any reuse refuses `INVOKE_REPLAY` with zero writes."

#### HIGH-21: `session_id` derivation is unspecified (S-3)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 1` — "mint a fresh `session_id` and a **32-byte CSPRNG bearer token". Extend and close must carry `session_id`; open returns only `bearer_token`.
- **Gap:** "Fresh" reads as random, but the signed extend and close objects in the vectors embed `session_id = object_id(open)`. A random id refuses those admit steps.
- **Vectors:** `d7-obj-session-open-full-lifecycle-admit`, `d8-2a-session-use-durable-restart-and-non-widening-extend`, `d9-m7-bearer-session-close-by-issuer-and-auto-token-admit` (security-conformance.json).
- **Implementation choice:** `session_id = object_id(seallink-session-open/1, op="open")` (`internal/sessions/open.go:225`).
- **Minimal patch:** "`session_id` = `object_id` of the `op = "open"` `seallink-session-open/1` (SPEC-01 §3)."

#### HIGH-22: The scope of per-use contract re-verification (Step 8 assents) is ambiguous (S-5)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 2` — "**MUST re-run live `§4` backing-grant verification** against the current `grant_env`". §4 Step 8 includes "party assents (`CONTRACT_ASSENT_INVALID`)". The §5 contract bullet lists no assents, and the `bearer_session` runner has no assent input.
- **Gap:** With a full Step 8 re-run, every admit step that involves a contract fails `CONTRACT_ASSENT_INVALID` / `CONTRACT_NOT_PRESENTED`. The vectors require the §5 bullet list to be exhaustive.
- **Vectors:** `d9-m7-bearer-session-contract-seal-live-then-spent`, `d13-h3-bearer-session-config-sha256-mismatch-refuse`, `d10-h10-bearer-missing-contract-and-expired-window-refuse` (security-conformance.json).
- **Implementation choice:** Open runs the full Step 8, with assents from the bundle; each use runs exactly the §5 item 2 contract list (`internal/sessions/contract.go`).
- **Minimal patch (§5 item 2):** "Party assents are verified at `open` / `extend`; per-use contract verification is limited to the checks listed in this bullet."

#### HIGH-23: The Tier-2 liveness rule for header-only continuation pages is unstated (T-1)
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` — "if `updates[]` is non-empty, `updates[0]` MUST spend exact `(cursor_txid, cursor_vout)` at `block_height >= cursor_height` and `< cursor_height + name_expiry_blocks`".
- **Gap:** The expiry bound is scoped to non-empty `updates[]`. Read literally, a header-only bridging page that has reached expiry is admitted, so an expired (re-registrable) name keeps its old owner. The rule appears only in the vector notes.
- **Vectors:** `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse`, `d14-b08-tier2-post-fu-bridging-before-expiry-admit` (security-conformance.json).
- **Implementation choice:** On every page, the verified tip must be `< h_last + name_expiry_blocks`, where `h_last` is the last verified update or `cursor_height` (`internal/tier2/tier2.go:277-278`).
- **Minimal patch (§3):** "On every page, `headers[-1].height` MUST be `< h_last + name_expiry_blocks` (`h_last` = last verified update `block_height`, or `cursor_height` on header-only pages), else `TICKET_PROOF_INVALID`."

#### HIGH-24: The byte order of Hex64 Merkle-branch entries is unspecified (ledger G-2)
- **Spec:** `profiles/PROFILE-artifact-v1.md §3 check 2` — "`coinbase_merkle_branch` folds `txid(coinbase_tx)` at `index == 0` into `block_header.hashMerkleRoot`". Neither this text nor `schemas/profile-artifact.schema.json` states the byte order of the branch entries.
- **Gap:** In the admit vector, `chain_branch` / `coinbase_branch` verify only when byte-reversed (RPC display order). The same holds for every admit `SegWitNameUpdateProof`. An implementation that uses internal order refuses honest proofs.
- **Vectors:** `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit` (security-conformance.json).
- **Implementation choice:** Every Hex64 branch entry and `block_hash` is in display order and is reversed before `SHA256d` folding (`internal/ledger` AuxPoW / branch folding).
- **Minimal patch (§3):** "All Hex64 hashes (`block_hash`, every `*_branch[]` entry, checkpoint `block_hash`) use Bitcoin RPC display order (byte-reversed `uint256`) and are reversed to internal order before Merkle folding."

---

### 4.4 MEDIUM

#### MEDIUM-1: A non-object `payload` refuses `WIRE_MEMBER`, not `WIRE_TYPE` (G1)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §3 SL-WIRE-010` — "Unknown, missing, or unregistered `type` values MUST refuse immediately (`WIRE_TYPE`)."
- **Gap:** In `{"payload":1,"signatures":{}}` the `payload.type` is missing, so Step 6 literally gives `WIRE_TYPE`; the vector pins `WIRE_MEMBER`.
- **Vectors:** `branch-wire-payload-not-dict` (security-conformance.json).
- **Implementation choice:** A non-object `payload` refuses `WIRE_MEMBER` (`internal/wire/wire.go:117`).
- **Minimal patch (§7 Step 6):** "If the root is an envelope whose `payload` is not a JSON object, refuse `WIRE_MEMBER`."

#### MEDIUM-2: The `uncertain` settlement with `released != 0` invariant sits at wire Step 8 but is not listed there (G9)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 8`: "enforce cross-field structural membership invariants". The list covers only receipt, contract, notary and manifest. `spec/SPEC-06-grants-and-delegation.md §2.2 item 4` — "the full reservation MUST be retained".
- **Gap:** The semantics are fixed by SPEC-06. A standalone `verify_wire_bytes` that follows the Step 8 list accepts the entry; the vector requires `WIRE_MEMBER` at the wire level.
- **Vectors:** `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` (security-conformance.json).
- **Implementation choice:** A Step 8 cross-field check on `seallink-journal-entry/1` `kind = "settlement"` (`internal/wire/wire.go:238-242`).
- **Minimal patch (Step 8 list):** "`seallink-journal-entry/1` (`settlement`, `outcome = "uncertain"`): every `settlements[].released` MUST be `"0"` (`WIRE_MEMBER`)."

#### MEDIUM-3: A name value push of 521..1023 bytes has no fixed code: `CHAIN_SCRIPT_UNSUPPORTED` vs `NAME_VALUE_INVALID` (G12 + ledger G-11)
- **Spec:** `spec/SPEC-02-ledger-and-names.md §3.2 item 1`:
  - "`OP_PUSHDATA2` (`0x4d` for 256..520B)";
  - "MUST refuse (`CHAIN_SCRIPT_UNSUPPORTED` or `NAME_HISTORY_UNAVAILABLE`)".

  §2.1 notes that nc28.0 consensus allows 1023 B.
- **Gap:** A consensus-valid push over 520 B breaks the prefix grammar, which gives `CHAIN_SCRIPT_UNSUPPORTED`. The resolution vector pins `NAME_VALUE_INVALID`.
- **Vectors:** `branch-name-value-over-520b` (security-conformance.json, `name_resolve`).
- **Implementation choice:** `name_resolve` returns `NAME_VALUE_INVALID` for an otherwise well-formed push over 520 B (`internal/names/resolve.go:147-151`). The `script_parse` primitive keeps `CHAIN_SCRIPT_UNSUPPORTED`.
- **Minimal patch (§3.2):** "A well-formed name-prefix value push of 521..1023 bytes (consensus-valid) MUST refuse `NAME_VALUE_INVALID` during name resolution."

#### MEDIUM-4: Unparseable target vs historical name scripts: two codes, no rule (G14)
- **Spec:** `spec/SPEC-02-ledger-and-names.md §3.2 item 1` — "any unparseable/unfetched name operation encountered during history traversal, MUST refuse (`CHAIN_SCRIPT_UNSUPPORTED` or `NAME_HISTORY_UNAVAILABLE`)".
- **Gap:** The spec does not say which code applies when. The vectors split by position: a corrupt historical update gives `NAME_HISTORY_UNAVAILABLE`, and the target or current update gives `CHAIN_SCRIPT_UNSUPPORTED`.
- **Vectors:** `d8-mk-resolve-name-corrupt-hist-script`, `d7-resolve-name-target-update-unsupported-script-refuse`, `d7-a05-mempool-bad-script-refuse` (security-conformance.json).
- **Implementation choice:** That split (`internal/names`).
- **Minimal patch:** "An unparseable script on a historical update (not the evaluated target) refuses `NAME_HISTORY_UNAVAILABLE`; on the target/current or owner-authored mempool update it refuses `CHAIN_SCRIPT_UNSUPPORTED`."

#### MEDIUM-5: Autonomous assent signed under a non-party policy refuses `CONTRACT_ASSENT_INVALID`, not `WIRE_SIGNATURE` (contracts G-1)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 1` — "`signatures.policy` MUST strictly equal `party.signing_policy` (`SL-WIRE-013`)". SPEC-01 §4.2 maps a policy mismatch to `WIRE_SIGNATURE`.
- **Gap:** The vector carries a valid signature under another party's policy and pins `CONTRACT_ASSENT_INVALID`.
- **Vectors:** `branch-contract-assents-invalid-member` (security-conformance.json).
- **Implementation choice:** A policy that is not the party's refuses `CONTRACT_ASSENT_INVALID`. A signature that is invalid under its own policy still refuses `WIRE_SIGNATURE` at Step 9b (`internal/contracts/assent.go:187-190`).
- **Minimal patch:** "…MUST strictly equal `party.signing_policy` (`CONTRACT_ASSENT_INVALID` on mismatch)."

#### MEDIUM-6: Ward-mode party whose origin is not (or no longer) a ward: codes and order (contracts G-2)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 1` — "For a **ward party** (`ward_origin_id` present, `SPEC-04`), `seallink-assent/1` MUST carry `payload.guardian_context`". There is no rule for a `ward_origin_id` party that is autonomous.
- **Gap:** The vectors pin the codes:
  - `guardian_approvals` from an autonomous origin → `GUARDIAN_QUORUM_UNMET`, and this check runs before the `name_pin` ↔ binding check;
  - a self-signed envelope → `CONTRACT_ASSENT_INVALID`.
- **Vectors:** `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse`, `branch-assent-adult-missing-signing-policy`, `d14-b10-assent-origin-party-name-mismatch-refuse` (security-conformance.json).
- **Implementation choice:** Order: verify the bundle → check `origin_id` → branch on ward status (codes above) → `name_pin` binding (`ORIGIN_BINDING_INVALID`) → SL-ORIG-006 (`internal/contracts/assent.go`).
- **Minimal patch:** "If the verified origin of a `ward_origin_id` party is not `ward` at evaluation height, `guardian_approvals[]` refuse `GUARDIAN_QUORUM_UNMET` and self-signed envelopes `CONTRACT_ASSENT_INVALID`, before the `name_pin` check."

#### MEDIUM-7: `machine_terms.config_sha256` mismatch code (contracts G-4)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.1 item 3` — "(b) any declared `machine_terms.config_sha256` equals `contract.config_sha256`" … "(`CONTRACT_TERMS_MISMATCH` on missing disclosure or mismatch)".
- **Gap:** The vector pins `CONTRACT_CONFIG_MISMATCH`, which §2.4 and PROFILE-agent §6 use for runtime config.
- **Vectors:** `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` (security-conformance.json).
- **Implementation choice:** `CONTRACT_CONFIG_MISMATCH` (`internal/contracts/bundle.go:343`).
- **Minimal patch:** "(b) … equals `contract.config_sha256` (`CONTRACT_CONFIG_MISMATCH`)".

#### MEDIUM-8: Termination codes for a ward on the arbiter branch or a non-party ward origin: RUNNERS.md vs vectors (contracts G-7)
- **Spec:** `vectors/RUNNERS.md §3.2` `verify_termination` row — "ward `arbiter` branch refused | `WARD_AUTONOMOUS_FORBIDDEN`". SPEC-05 §2.3 item 3 says `WIRE_SIGNATURE` on signer mismatch.
- **Gap:** Both vectors pin `WIRE_SIGNATURE`.
- **Vectors:** `d14-h08-termination-ward-arbiter-branch-refuse`, `d13-mk-termination-ward-nonparty-origin-refuse` (security-conformance.json).
- **Implementation choice:** `WIRE_SIGNATURE` for both (`internal/contracts/termination.go`).
- **Minimal patch (RUNNERS §3.2):** "ward `arbiter` branch / non-party ward origin → `WIRE_SIGNATURE`; `WARD_AUTONOMOUS_FORBIDDEN` only for a ward-context termination without `guardian_approvals[]`."

#### MEDIUM-9: `contract-ruling` clause index out of range: spec says `CONTRACT_TERMS_MISMATCH`, vector says `WIRE_INTEGER` (L-05)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §5 item 1` (`contract-ruling`) — "`idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)".
- **Gap:** The vector pins `WIRE_INTEGER`, which matches the analogous `machine_clause_indices` rule.
- **Vectors:** `d16-h13-contract-ruling-clause-index-oob-refuse` (security-conformance.json).
- **Implementation choice:** `WIRE_INTEGER` (`internal/logs/notary.go:37`).
- **Minimal patch:** "(`CONTRACT_ID_MISMATCH` / `WIRE_INTEGER`)".

#### MEDIUM-10: `artifact-notarization` and release `target_sha256` binding has no code (L-06)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §5 item 1` — "requiring `target_sha256 == H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` strictly excluding `params`" (no code). §7 item 2 also has none, and the cross-field list in SPEC-01 Step 8 omits it.
- **Gap:** The vectors pin `WIRE_MEMBER`.
- **Vectors:** `d11-mut-notary-act-artifact-target-mismatch-wire-member`, `d11-mut-release-target-mismatch-wire-member` (security-conformance.json).
- **Implementation choice:** `WIRE_MEMBER`, checked right after the wire pipeline (`internal/logs/notary.go`).
- **Minimal patch:** Add "`target_sha256 != artifact_target_id(artifact_identity)` → `WIRE_MEMBER`" to SPEC-01 §7 Step 8, SPEC-05 §5 item 1 and §7 item 2.

#### MEDIUM-11: Gatekeeper mapping of nested notary and release refusals is incomplete (L-10)
- **Spec:** `profiles/PROFILE-artifact-v1.md §2 items 3–4` — "propagating `LOG_COMPROMISED` and `CRED_ISSUER_CLOSED` unconditionally"; "`LOG_ENTRY_REVOKED` -> Gatekeeper refuses `ARTIFACT_POLICY_DENIED`".
- **Gap:** The spec is silent on `CRED_WINDOW_CLOSED`, `CRED_REVOKED_FOR_CAUSE` / `SEAL_SPENT`, `CRED_ANCHOR_MISSING`, `CHAIN_MISMATCH` and `JOURNAL_*`. The vectors pin a mapping.
- **Vectors:** `d11-mut-ticket-absent-notary-stale-heartbeat-denied`, `d11-mut-ticket-revocable-notary-0x05-policy-denied`, `d12-mut-ticket-notary-act-journal-closed-denied`, `d11-mut-ticket-release-eternal-unanchored-proof-invalid`, `d12-mut-ticket-notary-wrong-genesis-chain-mismatch` (security-conformance.json).
- **Implementation choice:**
  - Propagated unchanged: `LOG_COMPROMISED`, `CRED_ISSUER_CLOSED`, `CHAIN_MISMATCH`, `JOURNAL_*`.
  - Mapped to `ARTIFACT_POLICY_DENIED`: `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT`, `CRED_WINDOW_CLOSED`.
  - Everything else: `TICKET_PROOF_INVALID`.
  - Code: `internal/logs/ticket.go`.
- **Minimal patch:** Add this table to PROFILE-artifact §2.

#### MEDIUM-12: Codes for a missing `log_ctx` and a mismatched withdrawal document are unstated (L-15)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §4.1 item 3` — "verifiers validate its closed schema and exact `credential_id` / `typed_digest` match against the `0x0a` frame" (no code). §4.2 step 4 gives no code for an absent `log_tracked` proof bundle.
- **Gap:** The vectors pin `CHAIN_FRAME_INVALID`, and a persisted `LOG_COMPROMISED` precedes the `log_ctx` presence check.
- **Vectors:** `d7-r3h8-credential-withdrawal-mismatched-doc-refuse`, `d15-cred-log-tracked-missing-ctx-refuse`, `d11-mut-release-compromised-log-without-log-ctx` (security-conformance.json).
- **Implementation choice:** As the vectors (`internal/logs/credential.go`).
- **Minimal patch:** Add "(`CHAIN_FRAME_INVALID`)" to both sentences, and "persisted `LOG_COMPROMISED` is checked before `log_ctx` presence".

#### MEDIUM-13: `CheckpointsInclusionProof` schema description contradicts SPEC-05 `C_i` (merkle G-02)
- **Spec:** `schemas/log.schema.json` `CheckpointsInclusionProof.description` — "where each leaf C_i = object_id(cp_i.payload)". `spec/SPEC-05-contracts-and-credentials.md §6 item 2` — "`C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || object_id_32B(cp_{i+1}.payload))`".
- **Gap:** The schema form is untagged, has no sequence prefix, and indexes `i` instead of `i+1`. The vectors pass only with the SPEC-05 form.
- **Vectors:** `rfc9162_checkpoints_tree` (`mth_3/4/5`, `peaks_3`, `inclusion_idx2_in_5`) (wire-jcs-and-hashes.json).
- **Implementation choice:** The SPEC-05 formula (`internal/merkle/rfc9162.go`).
- **Minimal patch:** Change the schema description to the SPEC-05 formula.

#### MEDIUM-14: `verify_set_entry` wrapper layering and code table are unspecified, and the per-kind `$defs` contradict the vectors (G-SETPROOF-SCHEMA + G-SETENTRY-CODES)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1` — "exact step count `D`". `schemas/manifest.schema.json` `AuthEntryProof` pins `head.set_kind` const and `steps` `minItems: 16, maxItems: 16` (Member: 34).
- **Gap:**
  - Validating against the per-kind `$def` gives `WIRE_MEMBER`, but the vectors pin per-kind semantic codes for a wrong step count or head:
    - 17 steps → `AUTH_KEY_UNPINNED`;
    - 33 steps → `MANIFEST_MISMATCH`;
    - a cross-set head → `AUTH_KEY_UNPINNED` / `MANIFEST_MISMATCH`.
  - Fewer than 16 steps or a wrong entry type stay `WIRE_MEMBER` / `WIRE_TYPE`.
  - Missing-pin codes differ by kind: `AUTH_KEY_UNPINNED` / `DEVICE_UNAUTHORIZED` / `MANIFEST_MISMATCH`.
- **Vectors:** `d13-c2-auth-proof-steps-over-16-refuse`, `d13-c2-auth-proof-wrong-head-type-refuse`, `d15-member-entry-proof-33-steps-refuse`, `d16-h07-set-entry-15-steps-wire-member`, `d13-h6-owner-command-missing-owner-manifest-refuse`, `d7-csh-missing-manifest-pin-refuse` (security-conformance.json).
- **Implementation choice:**
  - Closed `{head, entry, proof}` wrapper.
  - `head` and `entry` each go through SPEC-01 §7 under their own type.
  - `proof` is checked against the generic `SetEntryMerkleProof` (16..34 steps).
  - `set_kind`, exact `D`, inclusion and pins are semantic checks with per-kind codes (`internal/identity/setentry.go:100-104`).
- **Minimal patch:** Specify that layering in §3.1, add a {binding, missing pin, set_kind/D/Merkle/pin} × {auth, devices, certs, members} code table, and mark the per-kind `$defs` constraints informative (or drop them).

#### MEDIUM-15: Statement signer class and hash-pinned role-policy preimage are not specified (G-STMT-ROLE-PREIMAGE + G-STMT-SIGNER-CLASS)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §1.2` — "the presenter supplies the full `ThresholdPolicy` (inside the signed object's `issuer.role_policy` and/or `manifest.role_policies.<role>`)". A statement's `issuer` is a closed `NamePin` with no `role_policy`, and the §3.1 matrix says "`link.grant` OR `sets.devices`".
- **Gap:**
  - With `link.grant = {"p":H}` and no manifest, the literal text gives no preimage (`WIRE_SIGNATURE`); the vector reaches the SL-IDEN-003 collision `NAME_VALUE_INVALID`.
  - A non-device statement whose policy carries `alg: "p256"` pins `DEVICE_UNAUTHORIZED`, not `WIRE_SIGNATURE`.
- **Vectors:** `d14-h04-hash-pin-role-policy-collides-nostr-refuse`, `d14-b06-statement-non-device-p256-alg-bypass-refuse` (security-conformance.json).
- **Implementation choice:** `signatures.policy` is the presented preimage, and is authoritative iff its hash equals `H`. Signer class is chosen as: `guardian_approvals` → ward path; `device_proof` → device path; else a policy carrying `alg` → `DEVICE_UNAUTHORIZED`; else `link.grant` (`internal/identity/statement.go`).
- **Minimal patch (§1.2 and §3.1):** "…or, for objects whose issuer is a closed `NamePin`, `signatures.policy` itself (authoritative only if its hash equals `h`)." Also: "Signer class is determined by the envelope; a `DeviceThresholdPolicy` with `alg` and no `DeviceEntryProof` refuses `DEVICE_UNAUTHORIZED`."

#### MEDIUM-16: `auth-challenge` / `auth-upgrade` refusal codes: TTL, provisional cell, FIRSTUPDATE (G-AUTH-TTL + G-UPGRADE-CODES)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §5`:
  - item 1 — "`issued_at < expires_at <= issued_at + 120`" (no code);
  - item 4 — "`TTL <= 120` refusing `AUTH_CHALLENGE_EXPIRED`" and "under the exact same provisional `(auth_alg, auth_pubkey, rp_id?)`" (no code).
- **Gap:**
  - `now = iat = exp` gives `AUTH_CHALLENGE_EXPIRED` for a challenge but `AUTH_CHALLENGE_INVALID` for an upgrade.
  - A provisional-key or `rp_id` mismatch gives `AUTH_KEY_UNPINNED`.
  - A wrong `firstupdate_txid` gives `NAME_OWNER_MISMATCH`.
- **Vectors:** `d7-bnd-auth-challenge-exp-eq-iat-refuse`, `d7-bnd-auth-upgrade-exp-eq-iat-refuse`, `d7-obj-auth-upgrade-wrong-provisional-key-refuse`, `d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse`, `d7-obj-auth-upgrade-wrong-firstupdate-refuse` (security-conformance.json).
- **Implementation choice:** As the vectors (`internal/identity/auth.go:168-171`).
- **Minimal patch:**
  - State the item 1 invariant code per entry point, or unify it and fix `d7-bnd-auth-upgrade-exp-eq-iat-refuse`.
  - Add to item 4: "provisional-cell mismatch → `AUTH_KEY_UNPINNED`; `firstupdate_txid != registration.txid` → `NAME_OWNER_MISMATCH`".

#### MEDIUM-17: Ward `identity-link` edge codes (G-WARD-STMT-CODES)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §4.2 item 5` — "the payload cryptographically binds `(origin_id, ward_name, revision, event_class)`" (no code for a wrong `ward_name`).
- **Gap:** The vectors pin `GUARDIAN_QUORUM_UNMET` for `guardian_context.ward_name != issuer.name`, and for an autonomous origin that carries `guardian_approvals`.
- **Vectors:** `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse`, `d13-c2-stmt-adult-origin-guardian-approvals-refuse` (security-conformance.json).
- **Implementation choice:** As the vectors (`internal/identity/statement.go`).
- **Minimal patch:** "`guardian_context.ward_name` MUST equal the issuer name; a non-ward issuer presenting `guardian_approvals[]` refuses `GUARDIAN_QUORUM_UNMET`."

#### MEDIUM-18: Migration activation-proof codes and proof order (G-MIG-CODES)
- **Spec:** `spec/SPEC-07-services-and-portability.md §2.2 step 4` — "(`SERVICE_PROVIDER_UNBOUND` if holder's manifest does not pin `dest_executor`, `SERVICE_MIGRATION_INVALID` otherwise)".
- **Gap:** The vectors expect `ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID` and `MANIFEST_ROLLBACK` to propagate, not "`SERVICE_MIGRATION_INVALID` otherwise". Proofs (b) and (c) must also be checked before (d).
- **Vectors:** `d7-6b-migration-origin-holder-missing-bundle-refuse`, `d8-mk-2a-migration-holder-manifest-rollback`, `d7-6b-migration-holder-manifest-unbound-dest-refuse` (security-conformance.json).
- **Implementation choice:** Order (a) fence → (b) holder assent and origin → (c) provider pin → (d) accept. Origin-gate, name and manifest codes propagate (`internal/services/migration.go`).
- **Minimal patch:** State the (a)→(d) order and the propagation exceptions in §2.2 step 4.

#### MEDIUM-19: Federation contract-check codes, recency code and precedence contradict SPEC-07 §3 (G-FED-CONTRACT + G-FED-RECENCY-CODE + G-FED-ORDER)
- **Spec:**
  - `spec/SPEC-07-services-and-portability.md §3` — "(matching `SPEC-06 §4` Step 8 … -> `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED`".
  - `spec/SPEC-02-ledger-and-names.md §4 item 4` — "`R < A <= R + K` (… else `CHAIN_RECENCY_INVALID`)".
- **Gap:**
  - A missing contract or framework, or `now == not_after_unix`, gives `FEDERATION_POLICY_DENIED`.
  - `A == R` gives `CHAIN_FRAME_INVALID` in federation, but `CHAIN_RECENCY_INVALID` for invocations.
  - Contracts must pass with no assents.
  - No order is given, and several vectors pin one.
- **Vectors:** `d16-mut-federation-missing-contract-refuse`, `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse`, `d16-bnd-federation-recent-block-eq-anchor-height-refuse` vs `bnd-grant-recency-a-eq-r-refuse`, `d8-mk-2a-federation-wrong-network`, `d10-l1-federation-ward-pii-deferred-refuse` (security-conformance.json).
- **Implementation choice:** A federation-specific Step 8 (no assents, `FEDERATION_POLICY_DENIED` for presence and window), `A <= R` → `CHAIN_FRAME_INVALID`, and a pinned order (`internal/services/federation.go:116-137`).
- **Minimal patch:** Enumerate the federation contract checks and codes, and the refusal order, in SPEC-07 §3. Use one `A <= R` code across all live re-checks, preferably `CHAIN_RECENCY_INVALID`, and fix the vector.

#### MEDIUM-20: Per-use bearer refusal codes after the live §4 re-run are unspecified (S-2)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 2` — "**MUST re-run live `§4` backing-grant verification**". `SESSION_INVALID` is named only for the token format, `state`/`exp`, a missing `contract_env` and machine clauses.
- **Gap:**
  - Mapped to `SESSION_INVALID`: `NAME_ROLE_CHANGED`, `CRED_ISSUER_CLOSED`, `GRANT_ROW_STOPPED`, `GRANT_WINDOW_CLOSED`, anchor `CHAIN_*`, contract `SEAL_SPENT`, and missing or non-object `action`/`target`/`arguments`.
  - Kept as-is: executor binding, `CONTRACT_CONFIG_MISMATCH`, `QUOTA_*`, `CHAIN_TIP_STALE`.
- **Vectors:** `d10-b2-bearer-after-grant-rotation-refuse`, `d10-b2-bearer-depth2-stop-coin-spent-refuse`, `d16-mut-session-executor-ref-all-refusal-paths`, `d10-h9-bearer-args-schema-and-seconds-clock-regression-refuse` (security-conformance.json).
- **Implementation choice:** §4 Steps 3a–10b → `SESSION_INVALID`, except `JOURNAL_*` and `CONTRACT_CONFIG/TERMS_MISMATCH`. Observation, Step 10c and later checks keep their codes (`internal/sessions/use.go`).
- **Minimal patch:** Add that mapping sentence to §5 item 2.

#### MEDIUM-21: Session-open quota and `exp` codes and their order (S-4)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 1` — "every quota ceiling MUST be `<=` the backing grant's matching quota, AND every `required_quotas` entry … -> `QUOTA_EXCEEDED`)". The `exp <= not_after_unix` rule is listed before the §4 run.
- **Gap:**
  - A ceiling above the grant quota gives `SESSION_INVALID`, while a missing `required_quotas` entry gives `QUOTA_EXCEEDED`.
  - `now == not_after_unix` gives `GRANT_WINDOW_CLOSED` (the §4 Step 12 recheck runs first), while `exp > not_after_unix` gives `SESSION_INVALID`.
- **Vectors:** `d7-obj-session-open-full-lifecycle-admit` (over-quota step), `d13-h3-session-open-mail-send-missing-required-quota-refuse`, `d16-bnd-session-open-grant-not-after-unix-exact-eq-refuse`, `d16-h04-session-open-exp-exceeds-grant-not-after-unix-refuse` (security-conformance.json).
- **Implementation choice:** As the vectors (`internal/sessions/open.go`).
- **Minimal patch:** Split the parenthetical: "ceiling > grant quota → `SESSION_INVALID`; missing `required_quotas` → `QUOTA_EXCEEDED`; `exp` bounds are checked after the §4 admission including the Step 12 calendar recheck."

#### MEDIUM-22: Step 11a order: the signature/policy check must precede the auth-entry seal check
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 11a` — "unspent `entry.seal` at `>= operator_min_depth` -> … `SEAL_SPENT` / `SEAL_UNAVAILABLE`), verify `invocation.signatures.policy` equals the enrolled `AuthEntry` key".
- **Gap:** The listing puts the seal check first. The vector requires `WIRE_SIGNATURE` for a 2-of-2 `SignatureSet` before the auth-entry seal check.
- **Vectors:** `d16-mut-named-recipient-2of2-sig-policy-refuse` (security-conformance.json).
- **Implementation choice:** Policy and signature verification first, then `AuthSealCheck` (`internal/exec/steps.go:446-448`).
- **Minimal patch (Step 11a):** Move "verify `invocation.signatures.policy` equals the enrolled `AuthEntry` key … (`WIRE_SIGNATURE`)" before the `entry.seal` check.

#### MEDIUM-23: Sparse-set internal node, tree positions and proof-step semantics are missing from SPEC-03 (merkle G-01)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1` defines only "`L = H_tag("seallink-merkle-leaf/1", leaf_digest)`". The node tag `seallink-merkle-node/1` appears only in the `SetEntryMerkleProof` schema description.
- **Gap:** The spec does not define:
  - the child numbering of `(level, prefix)`;
  - which slot bit chooses left or right;
  - that `steps[]` runs bottom-up.

  The construction vectors pin all three.
- **Vectors:** `sparse-set-d16-auth`, `sparse-set-d20-certs`, `sparse-set-d34-members-gt-2pow32` (wire-jcs-and-hashes.json `salted_set_merkle_construction`).
- **Implementation choice:**
  - `node(l, r) = H_tag("seallink-merkle-node/1", l || r)`.
  - The children of `(level, p)` are `(level-1, 2p)` and `(level-1, 2p+1)`.
  - `steps[l]` has `side = "L"` iff bit `l` of the slot is 1 (`internal/merkle/sparseset.go`).
- **Minimal patch:** Add those three sentences to §3.1 after the mask bullet.

---

### 4.5 LOW

#### LOW-1: Direct suites and the `raw_wire` `object` mode have no runner contract (G4 + G5)
- **Spec:** `vectors/RUNNERS.md §1` (`wire-jcs-and-hashes.json` | "Direct crypto & wire primitives"). §4.1 `raw_wire` — "If `object`: `_verify_object_wire(object, expected_type=...)`".
- **Gap:**
  - §4 covers only the matrix and security runners. `negative_semantic_fixtures` expects `GRANT_TEXT_FORBIDDEN`, which implies the mechanical text ban runs after the wire pipeline.
  - `_verify_object_wire` is an undefined private name. Through it the vectors expect origin-consistency codes (`ORIGIN_UNVERIFIED`, `CHAIN_SCRIPT_UNSUPPORTED`) that are not wire steps, even though SPEC-04 §2.1 specifies the semantics.
- **Vectors:** `grant-terms-text-on-mechanical-mail` (constraints-and-schemas.json); `d7-g09-origin-duplicate-seal-outpoint-refuse`, `d7-g09-origin-recovery-seal-script-mismatch-refuse` (security-conformance.json).
- **Implementation choice:** `PostWire` runs `origin.OriginConsistency` for `seallink-origin/1` (`internal/runner/basic.go:86-90`).
- **Minimal patch:** Add a §4.0 "Direct suites" table (fixture key → entry point → expected field). Define `raw_wire` `object` as "SPEC-01 §7 Steps 6–9b, then the type's structural consistency checks (SPEC-04 §2.1/§3.2 for `seallink-origin/1`; SL-GRNT-005 text ban for grants)".

#### LOW-2: Input dict formats are undocumented (G11 + G13 + executor_cfg / bundle / journal / peer_ctx)
- **Spec:** `schemas/runner-contract.schema.json` `SecurityCase` declares every input key as an untyped `{}` (for example `"executor_cfg": {}`). RUNNERS.md §2 and §4 name the keys only.
- **Gap:** These formats are undocumented:
  - `journal` (FencedJournal dict, absent or id-less journal), `executor_cfg` (`actions` omitted = all supported?), `bundle.grants` matching, `journal.sessions`;
  - federation `policy` / `peer_ctx` keys, `log_ctx`;
  - `manifests`, keyed by content hash in 231 cases but by name in one case.
- **Vectors:** `branch-manifest-hash-mismatch-only`, `d7-grant-chain-mismatch-refuse`, `d13-c2-auth-upgrade-chain-mismatch-refuse`, `d16-h13-auth-upgrade-unissued-nonce-refuse` (security-conformance.json).
- **Implementation choice:**
  - Omitted `actions` = all registered actions (`internal/exec/steps.go:554`, `internal/sessions/open.go:296`).
  - Bundle grants are matched by id, with a positional fallback (`internal/exec/invoke.go:262-268`).
  - An absent journal is a fresh FencedJournal with a default id.
  - `manifests` lookup by hash, then by name.
- **Minimal patch:** Add `$defs` to `runner-contract.schema.json` for `FencedJournalDict`, `ExecutorCfg`, `InvocationBundle`, `FederationPolicy`, `PeerCtx`, `LogCtx` and `ManifestMap` (keyed by `content_addr` hex), with stated defaults.

#### LOW-3: The sequential trace execution contract is missing (G18 + trace-03 ordering + `chain_patch` semantics)
- **Spec:** `vectors/RUNNERS.md §1` trace-02 row: a one-line scope only ("Origin `0x09` + binding `0x0c`, `0x12` initial activation, `0x0d`->`0x0e` succession…"). There is no step list or check contract for traces 01–04.
- **Gap:** The files contain no `steps` list, only ad-hoc stages (`stage_0_initial_activation`, `roster_transition`, `name_recovery_positive_traces`, `step_a..f`, `confirm_use_tx_patch`). The deep-merge semantics of `chain_patch` are undefined.
- **Vectors:** `trace-02-guardian-succession-assent.json`, `trace-03-delegation-pool-single-use.json` (top-level keys); `trace-04-agent-guardian-intake.json` step `downgraded_routine_read_event_class_refused` (`chain_patch` adds nested `txs` entries; a shallow replace drops the existing transactions); `trace-01`/`trace-04` (mapping `ledger_state` / top-level fixtures onto the invocation `bundle` / `origin_bundle` keys).
- **Implementation choice:** Checks and order are derived from the fixture keys (`internal/runner/trace02.go:19`, `trace03.go:15`). Patches deep-merge objects (`internal/runner/traces.go:33`). Bundles are assembled from the trace fixtures under the RUNNERS.md §3.1 key names (`traces.go`).
- **Minimal patch:** Add a RUNNERS.md §5 "Trace contracts": per trace, the ordered stages, the entry point per stage, the asserted fields, and "`chain_patch` = RFC 7396 JSON Merge Patch applied to the current ChainView".

#### LOW-4: trace-03 balance keys differ from the security suite's `check_balances` (G19)
- **Spec:** `vectors/RUNNERS.md §4.6` `sibling_rows_replay` — "verifies exact `(scope, qkey, bucket_id)` balances".
- **Gap:** trace-03 `expected_settled_balances` uses flat keys `own:<grant>|<kind>|<resource>|<unit>|<window>`, with the bucket implied as `term`.
- **Vectors:** trace-03 `step_c_confirmed_execute.expected_settled_balances`; contrast `accept-sibling-rows-isolated-accounting-and-replay` (security-conformance.json).
- **Implementation choice:** Look up `k`, falling back to `k|term` (`internal/runner/trace03.go:117-121`).
- **Minimal patch:** Regenerate trace-03 with `{scope, qkey, bucket_id, expected}` records, or document the flat key grammar.

#### LOW-5: `origin_status` post-condition vocabulary is undefined (G22)
- **Spec:** `vectors/RUNNERS.md §4.4` `origin_status` — "checking optional post-condition assertions". `runner-contract.schema.json` gives `expect_rebind_outcome: {}`.
- **Gap:** Undefined values and semantics:
  - `expect_rebind_outcome` ∈ {`rejected`, `promoted`, `cancelled_restored`, `aborted_b2_invalid`, `intercepted_by_0x0c`};
  - `expect_recovery_outcome`, `expect_recovery_burned`, `expect_active_name`, `assert_binding_id`;
  - which 0x13 the outcome refers to when there are several.
- **Vectors:** `d11-0x13-awaiting-activation-forbids-second-0x13` (needs the *last* 0x13's outcome), 25 `expect_rebind_outcome` cases in total (security-conformance.json).
- **Implementation choice:** The outcome of the last processed `0x13` (`internal/origin/governance.go` `RebindOutcome`).
- **Minimal patch:** Add enums and definitions to the `origin_status` branch of `runner-contract.schema.json`, and to RUNNERS §4.4 ("outcome of the last `0x13` processed at or before `eval_h`").

#### LOW-6: RUNNERS.md defaults and wording contradict the vectors or SPEC-07 (L-02, G-MIG-MODE, contracts G-10, T-6)
- **Spec:** `vectors/RUNNERS.md`:
  - §2 — "`mode` | `"activate"` (`"fence"` \| `"activate"`)", whereas SPEC-07 §2.2 uses `stage`;
  - §4.5 `is_head` is optional with no default;
  - §4.4 `historical_rereg` — "old holder live `NAME_OWNER_MISMATCH`";
  - the §4.5 `tier2_name_history` result fields are undefined.
- **Gap:**
  - `stage` is the mode actually used.
  - `is_head` must default to `true`.
  - The "old holder live" check is a current-lineage lookup with `expected_owner_policy = old_owner_policy`; the pinned expired registration would give `NAME_EXPIRED`.
  - `next_cursor_owner_policy` / `final_owner_policy` are undefined.
- **Vectors:** `d8-2a-migration-stage-zero-writes-admit`, `d8-mk-2a-migration-unknown-mode-refuse`, `d12-b2-fresh-verifier-stale-cp2-head-rejected`, `accept-historical-eternal-credential-survives-expiry-and-reregistration`, `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit` (security-conformance.json).
- **Implementation choice:** As the vectors.
- **Minimal patch:**
  - §2: `mode` = `"stage"` \| `"activate"`; `is_head` default `true`.
  - §4.4: "old holder live: `resolve_name(name, expected_owner_policy=old_owner_policy)` on the current lineage → `NAME_OWNER_MISMATCH`".
  - §4.5: define both tier-2 result fields.

#### LOW-7: The `ChainViewTipRef` schema forbids `rebracket_tip.header_time` / `first_sight`, which SPEC-02 uses
- **Spec:** `spec/SPEC-02-ledger-and-names.md §2.2` — "`rebracket_tip` MUST enforce `now >= clock_watermark` and `header_time - now <= S`". `conformance/schemas/chainview.schema.json` `ChainViewTipRef` is `additionalProperties: false` over `{hash, height, now}`.
- **Gap:** Nine vectors carry `header_time` / `first_sight` on `rebracket_tip`, and these decide tip age. A schema-validating harness rejects those fixtures.
- **Vectors:** `bnd-rebracket-rc1-tip-age-exact-3600-admit`, `bnd-rebracket-rc2-tip-age-exact-5400-admit` (security-conformance.json).
- **Implementation choice:** Read the fields when present (`internal/chain/observe.go:226-230`).
- **Minimal patch:** Add `header_time` and `first_sight` (`Uint53`) to `ChainViewTipRef`.

#### LOW-8: Direct-suite fixture defects (merkle G-04, G-10, G-02 key naming, G-06 key naming)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §6 item 1` — "Every `entry_n` MUST pass full `SPEC-01 §7` wire validation".
- **Gap:**
  - `journal_commit_vectors.steps[].entry` is a partial `{kind, pos, body}` object, so a validate-before-hash implementation cannot consume it. The raw-32-byte encoding of `journal_id` / `c(n-1)` is pinned only by the vector.
  - `fsverity_sha256_linux[2]` describes its data as free text (`"4096*0x41 || 100*0x42"`).
  - `rfc9162_checkpoints_tree` uses the key `checkpoint_content_addrs` for what are `object_id`s.
  - `log_id_golden` uses `name` / `registration` rather than the preimage names.
- **Vectors:** `journal_commit_vectors`, `fsverity_sha256_linux`, `rfc9162_checkpoints_tree`, `log_id_golden` (wire-jcs-and-hashes.json).
- **Implementation choice:** Hash exactly the given object; parse the pattern; treat the values as `object_id`s.
- **Minimal patch:**
  - Regenerate the journal steps as full `seallink-journal-entry/1` objects, and add "`journal_id` and `c(n-1)` enter the hash as raw 32 bytes" to SPEC-06 §6.
  - Use structured `data_pattern`.
  - Rename the keys to `checkpoint_object_ids`, `issuer_name` and `issuer_registration`.

#### LOW-9: Some vectors cannot reach the property their note claims (S-7)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 2` — "`token` (strictly 64 lowercase hex ASCII characters, else `SESSION_INVALID`)".
- **Gap:** Several cases are refused earlier, for an unrelated reason, with the same expected code:
  - `sl_tok_*` tokens fail the 64-hex gate first;
  - children are signed by a non-delegate key (Step 9 `WIRE_SIGNATURE`), or omit `not_after_unix` (`GRANT_CHILD_WIDER`), before the Step 10 window check they claim to test.
- **Vectors:** `bnd-bearer-session-now-eq-exp-refuse`, `branch-bearer-session-grant-closed`, `d8-mk-2a-bearer-session-parent-na-exact-boundary`, `d15-bearer-session-parent-not-after-unix-exact-boundary` (security-conformance.json).
- **Implementation choice:** None; these pass for the earlier reason.
- **Minimal patch:** Regenerate with 64-hex tokens and delegation-valid children, so that each case isolates its stated property.

#### LOW-10: The Tier-2 `next_header_checkpoint` comparison contract (`recent_11_times`) is undefined (ledger G-5)
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` — "`next_header_checkpoint: TrustedHeaderCheckpoint` carrying verified header state across pages". `recent_11_times` is optional.
- **Gap:** Two otherwise identical one-header genesis pages disagree: one includes `recent_11_times: [t0]` and the other omits it. A third case checks the full 11-entry window exactly. Exact equality with a verifier-computed checkpoint therefore fails one of the cases.
- **Vectors:** `d14-b08-tier2-height0-matching-pinned-genesis-admit`, `d16-b09-tier2-mainnet-height0-exact-work-admit`, `d14-b08-tier2-bridging-next-header-checkpoint-admit` (security-conformance.json).
- **Implementation choice:** Compare `height`, `block_hash`, `nbits_hex` and `epoch_start_time` exactly; compare `recent_11_times` only when it is present or expected (`internal/tier2/tier2.go:316`).
- **Minimal patch:** "`recent_11_times`, when present in `next_header_checkpoint`, MUST equal the last `min(11, known)` verified timestamps; when absent it is not compared." Alternatively, make it mandatory and fix `d16-b09-*`.

#### LOW-11: The "12 [RFC7748] low-order u-coordinates" are not listed in RFC 7748 (G6)
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §4.1` `x25519` row — "MUST NOT equal any of the 12 [RFC7748] low-order u-coordinates (`WIRE_KEY`)". `registry/crypto-algorithms.json` says the same.
- **Gap:** RFC 7748 enumerates none of these points; the 12-entry list comes from cr.yp.to/ecdh.html. Only 5 entries are canonical, and the other 7 are already excluded by the bit-255 and `u < p` checks. The vector pins the set.
- **Vectors:** `x25519_low_order_rejects` (wire-jcs-and-hashes.json `artifact_and_log_primitives`).
- **Implementation choice:** Canonicality checks, then the 12-value list, which leaves an effective set of 5 (`internal/slcrypto/keys.go:192`).
- **Minimal patch:** List the 5 canonical little-endian values in the row: `00…00`, `01 00…00`, `e0eb7a7c…b800`, `5f9c95bc…1157`, `ecff…ff7f`. Cite cr.yp.to, and note that the remaining 7 fail canonicality.

---


## Appendix A: Candidate gaps dropped because the spec answers them or they could not be verified
- **G2** (raw control characters: Step 2 vs Step 4d): RFC 8259 forbids raw control characters in strings, so Step 2 gives `WIRE_JSON`. No vector exposes it.
- **G3** (Step 2 precedence between depth and syntax): Step 2 already says the depth scan runs "before recursive decoding". No vector exposes it.
- **G8** (wire-level FIDO2 presence and which nested envelopes are verified at 9b.4): no exposing vector was identified.
- **G23** (`seq` of a stalled-rescue `0x0c`): the cited `d14-b09-dual-party-0x0c-rescues-unknown-rebind-stalled` uses `supersedes = id(B_1)` with `seq 2`, which §6 covers. No vector supersedes `stalled_cid_13`. The implementation accepts `seq = prev + 2` there (`governance.go` `recProposal`), but this is untested.
- **G24** (persisting the `CRED_ISSUER_CLOSED` role closure): SPEC-05 §4.1 item 4 mandates it ("durably refuse"; closures "keyed by `(cause, name, registration, role, policy_sha256)`", `cutoff_height = h_c`).
- **G26** (reverse uniqueness via `registered_bindings`): SL-ORIG-003 item 4 specifies reverse uniqueness, SPEC-04 §2.1 defines the `registered_bindings` index, and `chainview.schema.json` includes it. The only nit is that the SPEC-02 §2.2 field table omits it.
- **T-3** (`name_vout` not carried in the proof): nc28.0 allows at most one name output per tx, so the index is unique and implementations cannot diverge.
- **T-7** (`minimum_chainwork` scope): "cumulative chainwork" (upstream `nChainWork`, genesis included) answers it.
- **ledger G-3 sub-point** (`GetExpectedIndex(…, merkle_size)`): `% merkle_size` equals `% (1<<h)`, so this is editorial. The substantive nonce/size point is listed below.

## Appendix B: Latent ambiguities with no discriminating vector (unranked; vectors recommended)

These suites passed, but in the areas below the spec admits more than one reading and no vector tells the readings apart. They are not ranked, because no vector forced a choice. Three are security-relevant and are flagged as such.
- **G-ED-MIXED:** mixed-order Ed25519 keys pass `WIRE_KEY`, and cofactorless verification lets verifiers split. This is security-relevant.
- **L-04:** the `0x14` seal-chain walk does not bind the hop count to `seq`. This is security-relevant.
- **ledger G-3:** `chain_merkle_nonce` / `chain_merkle_size` are not tied to the coinbase-embedded `nNonce` / `nSize`, so an attacker could pick the AuxPoW slot. This is security-relevant.
- **ledger G-4:** what counts as an SLNK output for the at-most-one rule (non-minimal magic pushes).
- **G-CBOR:** ED=1 CBOR strictness and depth bound (duplicates, indefinite lengths, non-preferred encodings).
- **G-IJSON-1/2:** clientDataJSON whitespace, unknown members and I-JSON details. Only refusal vectors carry whitespace.
- **G-ORIGIN:** FIDO2 `origin` host and port grammar (empty labels, trailing dot, `:443`, leading zeros).
- **G-RPID-IP:** the `RpIdStr` regex accepts IPv4 literals, unlike the RFC-1035 prose.
- **G-FIDO2-FLAGS:** treatment of the RFU, BE and BS flags.
- **G-ECDSA-HIGHS:** whether Tier-1 "strict DER" accepts high-S.
- **ledger G-1:** which block `epoch_start_time` refers to (`H−2017` vs `H−2016`). The vectors sit at genesis or inside one epoch.
- **ledger G-6:** MTP with fewer than 11 predecessors.
- **ledger G-7:** chain-ID rule below `nLegacyBlocksBefore`.
- **ledger G-8:** serialization of `parent_coinbase_hex`. The vector is refused earlier anyway.
- **ledger G-9:** the "odd-position duplicate sibling" guard.
- **ledger G-10:** locator rules for advisory actions `0x20–0x2f`.
- **ledger G-12:** 1-of-1 `multisig` `ScriptPolicy`.
- **merkle G-08:** sparse-set collision order; no N ≥ 2 vector.
- **merkle G-09:** `proof.root` / `proof.leaf_digest` equality is not mandated.
- **merkle G-11:** `content_addr` of unsigned set heads.
- **L-16:** the `0x0b` cutoff height for `revocable` credentials.
- **contracts G-8:** SL-ORIG-006 Pass 1 vs SPEC-01 Step 9b ordering.
- **contracts G-12:** the boundary between `CONTRACT_SEAL_MISSING` and `SEAL_UNAVAILABLE`.
- **T-4:** which updates have SLNK frames activated and values checked. All vectors are owner-authored.
- **T-5:** precedence of `ORIGIN_STATUS_INCOMPLETE` vs `TICKET_PROOF_INVALID`. The vectors are single-fault.
- **T-8:** refusal code for a non-canonical rotated witnessScript.
- **S-6 minor items:** the `blocks:N` anchor for the `session` account, the open-time risk class, the scope of `close`, a non-persisted `proof_path`, and a session quota with no matching grant quota.

## 5. Reproduction

```sh
git clone git@github.com:relux-works/seallink-spec.git && cd seallink-spec
git checkout <branch from the hand-off>   # spec files are untouched; only cleanroom-impl/go is added
cd cleanroom-impl/go
GOTOOLCHAIN=local go test ./...                          # 100% gate over all 9 vector files + unit tests
GOTOOLCHAIN=local go run ./cmd/slconform -runners -fails 1   # the tables in §2
PROBE=1 GOTOOLCHAIN=local go test ./internal/runner -run Probe -v   # §2.3 tamper probe (opt-in)
```
