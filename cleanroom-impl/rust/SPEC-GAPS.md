# SealLink v1.0.0-draft.16: Clean-Room Rust Conformance Report (`SPEC-GAPS.md`)

| | |
| --- | --- |
| **Implementation** | `cleanroom-impl/rust`: a Cargo workspace of 15 crates, about 48.4k lines of Rust including tests, built on rustc 1.100.0. |
| **Spec base** | `draft16-audit-unsigned` @ `5a33f315939b85a7c750747fd039f48c3cbe2cb9`. |
| **Run the full suite** | `cd cleanroom-impl/rust && cargo test --workspace`. The tables below come from `cargo run -p sl-conform --bin slconform -- --runners`. |
| **Result** | **2446 / 2446 checks pass (100%)** across all 9 vector files. The refusal matrix runs 90 of 90 cases and the security suite 1399 of 1399; none are skipped. |
| **Independent-result freeze** | `RUST_INDEPENDENT_SHA = a568cefc72cd0a7dd525ee5fdb212cd3bbf46d08`, recorded before any comparison with another implementation. No Rust source changed after this commit; the commits after it add only `cleanroom-impl/compare/` and this report. |
| **Cross-implementation comparison** | Against the separately built Go implementation (`audit/draft16-cleanroom-go-claude` @ `16b84d7`): the two agree on 100% of real vector cases. A differential over 7,469 mutated cases exposes 223 divergences, 28 of them at verdict level. See §5. |

## 1. Clean-room statement, independence protocol and disclosures

**Allowed inputs (the only ones used):**
- `CONFORMANCE.md`
- `spec/SPEC-00..07`
- `profiles/PROFILE-{mail,agent,artifact}-v1.md`
- `registry/*.json`
- `schemas/*.schema.json` (incl. `runner-contract.schema.json`)
- `conformance/schemas/chainview.schema.json`
- `vectors/RUNNERS.md`
- `vectors/*.json`

**Never read, grepped, run or inspected by any implementer:**
- `tools/`, `conformance/traces-regtest/`, `CHANGELOG.md`, `archive/`, `guides/`
- any git history or diff
- any other implementation

**Independence protocol.** The user asked that the Rust build not look at other implementations. The orchestrating session had itself built the Go implementation earlier, so it did not write Rust code:

1. **Fresh implementers.** All Rust code was written by 14 fresh implementer subagents. Each owned specific crates, plus its own runner file in `sl-conform`.
2. **Shared brief only.** Each agent was briefed only with a shared brief: the task statement, the air-gap list, crate ownership, build hygiene and the gap-logging rule. A Phase-3 note gave the crate dependency DAG and the finished crates' public APIs. Implementers passed notes to each other only through the orchestrator, and only within the Rust implementation.
3. **Nothing from Go.** No Go code, Go gap note, Go report or Go interpretation was given to any Rust agent. Rust agents were forbidden to read:
   - `.temp/d16-go` (Go)
   - `.temp/d16-blind` (a third, unrelated implementation)
   - the main checkout, remote branches, `~/.claude`
   - every scratchpad file outside the Rust brief folder
4. **Facts-only routing.** Two residual failures surfaced in the integration runner. The orchestrator routed them to the owning implementer as facts only: case id, step, expected vs got, and the diagnostic.
5. **Orchestrator's own artifacts.** The orchestrator wrote only the empty workspace skeleton (15 stub crates), the brief, and, after the freeze, the comparison tooling and this report.
6. **Comparison only after the freeze.** Comparison with Go began only after the independent result was frozen at `a568cef`. No Rust semantics changed afterwards. The divergences the comparison found are reported in §5, not fixed.

**Disclosures:**
- The orchestrating session wrote the Go implementation (`audit/draft16-cleanroom-go-claude`). Its knowledge of that work shaped the orchestration: the crate split and the order of phases. It did not shape any Rust rule, because the agents never saw it.
- At start-up the session environment showed subject lines of recent base-branch commits and one-line titles of earlier draft.13/15 audits from memory. Neither was opened further or passed to any agent.
- Implementers kept a few vector-decoding helper scripts in the Rust scratch folder. They were analysis-only and are not part of the deliverable.

## 2. Results

### 2.1 Per-suite pass/fail (zero skipped)

| Suite | Kind | Pass / Total | Status |
| --- | --- | ---: | :---: |
| `wire-jcs-and-hashes.json` | Phase A direct | 123 / 123 | PASS |
| `ledger-scripts-and-opreturn.json` | Phase A direct | 80 / 80 | PASS |
| `constraints-and-schemas.json` | Phase A direct | 42 / 42 | PASS |
| `refusal-coverage-matrix.json` | Phase B, 15 runners | 90 / 90 (90/90 executed) | PASS |
| `security-conformance.json` | Phase B, 42 runners | 1399 / 1399 (1399/1399 executed) | PASS |
| `trace-01-mail-offline-revoke.json` | Phase B trace | 191 / 191 | PASS |
| `trace-02-guardian-succession-assent.json` | Phase B trace | 197 / 197 | PASS |
| `trace-03-delegation-pool-single-use.json` | Phase B trace | 158 / 158 | PASS |
| `trace-04-agent-guardian-intake.json` | Phase B trace | 166 / 166 | PASS |
| **Total** | | **2446 / 2446** | **PASS** |

**How the counts are formed:**
- **Dispatched suites:** one check per `cases[]` entry. The executed count is asserted equal to `len(cases)`. Verdict and refusal must match exactly. An unregistered runner, or a panic caught with `catch_unwind`, counts as a failure.
- **Direct suites:** one check per item. Each item may have several sub-assertions; for example `cpfp_anchor` has 8. The harness also requires every top-level section to contribute at least one check.
- **Traces:** fine-grained checks over every asserted field:
  - fixture JCS, ids and digests, and schemas;
  - anchors and frames;
  - per-step verdicts and refusals;
  - exact journal entries with `c_before`/`c_after`;
  - receipts and their signatures;
  - balances, slot phases and recovery branches.
- **Why Rust and Go totals differ:** the two harnesses count at different granularity (Rust 2446, Go 1745). The 1489 dispatched cases are identical in both.

### 2.2 Per-runner / per-section breakdown

All dispatched runners pass 100%: the 42 security runners and the 15 matrix runners. Each table lists runners by case count, highest first.

**Security runners (42):**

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
| `continuity` | 2/2 |
| `issuer_role` | 4/4 |
| `journal_entry_wire` | 4/4 |
| `replay_journal_tamper` | 4/4 |
| `seal` | 4/4 |
| `restart_recovery` | 3/3 |
| `sibling_rows_replay` | 2/2 |
| `historical_rereg` | 1/1 |
| `init_verifier` | 1/1 |
| `journal_cas_fence` | 1/1 |
| `single_use_anti_dos` | 1/1 |

**Matrix runners (15):**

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

**Phase A sections:**

| Suite | Section | Pass |
| --- | --- | ---: |
| wire (123) | `artifact_and_log_primitives` | 59 |
| | `three_hashes_and_signatureset` | 13 |
| | `jcs_negative` | 27 |
| | `jcs_positive` | 5 |
| | `clause_commitment` | 5 |
| | `device_signature_algorithms` | 6 |
| | `ed25519_speccheck` | 4 |
| | `journal_commit_vectors` | 4 |
| ledger (80) | `opreturn_frames` | 19 |
| | `script_policies` | 11 |
| | `merkle_batch_0x02` | 11 |
| | `cpfp_anchor` | 8 |
| | `bip68_csv_golden` | 7 |
| | `opreturn_criticality` | 7 |
| | `namecoin_prefix_scripts` | 6 |
| | `opreturn_negative` | 6 |
| | `namecoin_consensus_retargets` | 4 |
| | `opreturn_ignored` | 1 |
| constraints (42) | `predicate_matches` | 15 |
| | `predicate_narrowing` | 12 |
| | `negative_guardian_consistency_fixtures` | 8 |
| | `negative_schema_fixtures` | 4 |
| | `negative_semantic_fixtures` | 3 |

**Traces:**

| Trace | Total | Sections |
| --- | ---: | --- |
| trace-01 | 191 | fixtures 79, ledger 30, step1 29, step2 19, step3 11, step4 19, header 2, final 2 |
| trace-02 | 197 | fixtures 80, anchors 25, roster 16, stage0 16, stage1 11, stage2 10, disclosures 11, assent_verdicts 9, branch_a 7, branch_b 7, co_tenant 3, header 2 |
| trace-03 | 158 | fixtures 75, child1 a–f + use 56, child2 12, r85_r86 9, plus delegation and rollback sections |
| trace-04 | 166 | fixture, anchor, disclosure, step and AuthorityFrame checks |

### 2.3 Workspace tests and robustness

- **Workspace tests.** `cargo test --workspace` gives 199 passed, 0 failed. The 15 ignored tests are opt-in diagnostic dumps and censuses, which an environment filter enables. The nine conformance gate tests are not ignored.
- **Signature-tamper probe (same mutants for both implementations).** Of the 329 ADMIT security cases with a signature, after flipping one hex digit of the first signature:
  - Rust refuses 289 and Go refuses 288.
  - The same 39 cases still admit in both.
  - In every one of those 39, the tampered signature is off the decision path: superseded or decoy guardian records whose slot validity does not affect the verdict, steps already expected to refuse, stage-mode migration, and untrusted notarizations skipped by rule.

## 3. Suite-by-suite ambiguity statement

The task asks me to say explicitly when a suite passed 100% with zero ambiguities.

**No suite reached that in the Rust build.** Every suite has at least one Rust gap entry that cites one of its vectors. Most of the citations for the three Phase A suites and the four traces are harness and fixture-format items (LOW), not semantic choices.

| Suite | Rust ranked gaps citing it |
| --- | --- |
| `wire-jcs-and-hashes.json` | HIGH-8, HIGH-9, HIGH-11, HIGH-12 (Merkle/SMT/journal constructions); LOW-5 |
| `ledger-scripts-and-opreturn.json` | HIGH-3; HIGH-36 (`namecoin_consensus_retargets` and `epoch_start_time`); LOW-5, LOW-7 |
| `constraints-and-schemas.json` | HIGH-13, MEDIUM-15, LOW-4 |
| `refusal-coverage-matrix.json` | BLOCKER-2, HIGH-4, MEDIUM-7, MEDIUM-14, LOW-1, LOW-2, LOW-3, LOW-5, LOW-6 |
| `security-conformance.json` | 98 of the 111 ranked entries, including all 10 BLOCKERs |
| `trace-01` | MEDIUM-7, LOW-11, LOW-12 |
| `trace-02` | LOW-11, LOW-14 |
| `trace-03` | LOW-2, LOW-11, LOW-12, LOW-13 |
| `trace-04` | LOW-11, LOW-12 |

**Correction from the cross-check (§5.7).** The `ledger-scripts-and-opreturn.json` vectors that HIGH-3 cites (`non-minimal-op-pushdata1`, `op5-instead-of-direct-len-prefix`) do not actually force the SLNK-identification choice: the magic is pushed minimally in both, and SPEC-02 already decides the payload-push question. The Go report independently found `ledger-scripts-and-opreturn.json` to be the one suite with zero vector-forced ambiguity. Discounting the miscited HIGH-3, the only remaining semantic Rust citation of that suite is HIGH-36, which the Go report classifies as latent (its ledger G-1).

## 4. Ranked SPEC-GAP list (Rust, independent)

**How it was built.** The 223 raw implementer notes from the 15 crates were consolidated by an agent that never saw the Go report:

- every quote checked verbatim, at 25 words or fewer;
- every vector id resolved;
- duplicates merged;
- items the spec answers moved to Appendix A, and items with no discriminating vector to Appendix B.

`file:line` references point into `cleanroom-impl/rust/` at the frozen SHA.

**Rubric.**

| Severity | Meaning |
| --- | --- |
| BLOCKER | A literal reading of the normative text gives a different ADMIT/REFUSE verdict than the vectors on a security-relevant path, or the spec contradicts itself on such a verdict. |
| HIGH | The spec is silent or ambiguous on an ADMIT/REFUSE-deciding choice, or a security property rests on an unstated rule. |
| MEDIUM | The code or precedence is unspecified or contradicted. |
| LOW | Harness, ABI or fixture documentation. |

**Post-consolidation corrections, verified against the normative files:**

- **HIGH-3:** the cited ledger vectors do not discriminate (see above). The gap remains valid only as the security-suite `opreturn_hex` / `value_sat` question.
- **LOW-17:** `conformance/schemas/chainview.schema.json` `ChainViewTipRef` is closed (`additionalProperties: false`) over `{hash, height, now}`. The `rebracket_tip.header_time` / `first_sight` members used by vectors are therefore schema-invalid; the Go report's LOW-7 is the accurate statement.

### 4.1 Summary

#### Severity counts

| Severity | Entries | Raw notes merged in |
| --- | ---: | ---: |
| BLOCKER | 10 | 12 |
| HIGH | 37 | 48 |
| MEDIUM | 41 | 57 |
| LOW | 23 | 51 |
| **Ranked total** | **111** | **168** |
| Appendix A: dropped (spec answers) | 8 | 8 |
| Appendix B: latent (no discriminating vector) | 47 | 47 (26 flagged security-relevant) |
| **All raw notes** | | **223** |

#### Per-area counts (ranked entries)

| Area | BLOCKER | HIGH | MEDIUM | LOW | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| wire/JCS | 0 | 2 | 3 | 0 | 5 |
| crypto | 0 | 4 | 0 | 0 | 4 |
| ledger/names | 0 | 5 | 4 | 0 | 9 |
| journal | 0 | 3 | 2 | 0 | 5 |
| origin/guardianship | 3 | 5 | 4 | 0 | 12 |
| invocation/exec | 1 | 1 | 9 | 0 | 11 |
| sessions | 0 | 2 | 1 | 0 | 3 |
| contracts | 1 | 3 | 5 | 0 | 9 |
| logs/credentials | 3 | 2 | 5 | 0 | 10 |
| identity | 0 | 3 | 5 | 0 | 8 |
| services | 1 | 1 | 3 | 0 | 5 |
| tier2 | 1 | 6 | 0 | 0 | 7 |
| harness | 0 | 0 | 0 | 23 | 23 |
| **Total** | **10** | **37** | **41** | **23** | **111** |

#### BLOCKERs at a glance

1. `migration-accept` signer: the text says `link.grant` only, but the vectors admit `service.receipt_key` signatures.
2. `mail/read`: the vectors admit server-side `where` keys that are absent from `arguments`, although "a missing constrained argument ALWAYS fails".
3. Assent freshness: the text says "NEVER fall back to `now`", but live and migration assents are evaluated at `now`.
4. Distinct guardians: the text keys distinctness on `(name, registration)` pairs, but the vector refuses two names that share one registration.
5. Tier-2: the text lets the page-supplied `cursor_owner_policy` override the operator `expected_owner_policy`, but the vector refuses the mismatch.
6. Log fraud rule (iii): the half-open interval `(h_a, h_intro]` makes an honest queued record provably fraudulent and closes the log, but the vector refuses the fraud proof.
7. A Profile-W violation on a `recovery_seal` spend refuses in §6 item 2 but only burns the recovery in the §6 table, so SPEC-04 contradicts itself.
8. `0x0c` target-lineage violation: the text gives `ORIGIN_BINDING_INVALID`, but the vector burns the recovery and admits.
9. Persisted `log-head` of the same `log_id` under a different issuer: the text refuses, the vector admits.
10. `blocks[block_hash] == confirmed_height` is a normative verifier check that 48 ADMIT log, credential and ticket vectors violate.

### 4.2 BLOCKER

#### BLOCKER-1: `migration-accept` signer is `link.grant` in the text but `service.receipt_key` in the vectors
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1` (statement_kind matrix) — "`"migration-accept"` | `link.grant` (`bip340` `SignatureSet`) ONLY — NEVER device key". SPEC-07 §2.2 (d) adds only "`dest_executor`-signed".
- **Gap:** In every admitting migration vector, the acceptance statement is signed by the destination's manifest `service.receipt_key`. Where the destination has a `link.grant`, it is a different key. A verifier following SPEC-03 refuses these vectors with `WIRE_SIGNATURE`. This is the authorization gate of an exclusive provider cut-over.
- **Vectors:** `d8-2a-migration-activate-full-proofs-admit` (dest `link.grant` `47d031…` ≠ signer `f3a21b…`), `d7-obj-migration-4step-cutover-admit` (no `link.grant`), `d8-mk-2a-migration-assent-exact-iat-admit`, `d10-h14-migration-spent-predecessor-seal-and-fence-admit`, `d10-l1-migration-exact-depth-predecessor-spend-admit` (security-conformance.json)
- **Rust notes:** SERV-G1
- **Implementation choice:** Follows the vectors. `migration-accept` is verified like `migration-fence`, against the confirmed `service.receipt_key` (`cleanroom-impl/rust/crates/sl-services/src/statement.rs:59`).
- **Minimal patch:** In the SPEC-03 §3.1 row `migration-accept`, replace the signer with "Incoming destination's confirmed manifest `service.receipt_key` (`bip340` `SignatureSet`) ONLY — NEVER device key". Alternatively, regenerate the five vectors with `link.grant` signatures.

#### BLOCKER-2: Server-side `mail/read` keys may be omitted from `arguments`, contradicting "missing constrained argument ALWAYS fails"
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §6.2` — "a missing constrained argument ALWAYS fails with `INVOKE_CONSTRAINT_FAILED`". SPEC-06 §4 11e: "7-predicate `where` evaluation against `invocation.arguments`".
- **Gap:** The grant constrains `max_bytes` and `sender_domain`, and the invocation omits both. PROFILE-mail §4.1 only adds a server-side check against `actual_message_meta`. It never exempts these keys from the arguments rule, yet the vector admits. The literal text refuses. This decides constraint enforcement, an authorization path.
- **Vectors:** `d10-h15-mail-read-exact-max-bytes-admit` (args `{folder, message_id}`). `INVOKE_CONSTRAINT_FAILED` (refusal-coverage-matrix.json) is a control case where the supplied `arguments.folder` violates `where`.
- **Rust notes:** EXEC-G20
- **Implementation choice:** `folder`, `sender_domain` and `max_bytes` are always checked against `actual_message_meta`. They are checked against `arguments` only when supplied (`cleanroom-impl/rust/crates/sl-exec/src/backing.rs:379`).
- **Minimal patch:** In PROFILE-mail §4.1, add: "For `mail/list` / `mail/read`, `where` keys `folder`, `sender_domain`, `max_bytes` are server-observed: they MUST be evaluated against `actual_message_meta`, and against `arguments` only when the argument is present (SPEC-01 §6.2's missing-argument rule does not apply to them)."

#### BLOCKER-3: Assent freshness says "NEVER fall back to `now`", yet live, unanchored and migration assents are evaluated at `now`
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 1` — "missing anchor `block_time` MUST fail closed with `CHAIN_FRAME_INVALID` — NEVER silently falling back to local wall-clock `now`". The same item also defines "live unanchored assent verification (`anchor_height = None`)".
- **Gap:** The text admits live unanchored assents but defines freshness only against an anchor `block_time`, and forbids `now`. The vectors evaluate such assents at `chain.now`. In `d7-b10-…` the contract-bound invocation's only anchor is a `0x01` with no `block_time` and no `block_times`. That is exactly the case the text says MUST fail closed, yet the vector expects ADMIT. Migration holder assents have no anchor at all. A literal verifier refuses `CHAIN_FRAME_INVALID` where the vectors ADMIT. This is the replay window of assents.
- **Vectors:** `bnd-assent-exact-72h-ttl-admit` and `d7-b10-issuance-prep-without-assent-addrs-admit` (no anchor, ADMIT); `bnd-assent-now-eq-exp-refuse` and `branch-assent-expired` (judged at `now`); `d8-mk-2a-migration-assent-exact-iat-admit` and `d8-mk-2a-migration-assent-exact-exp-refuse` (migration). `d8-r2-02-contract-anchor-missing-block-time-refuse` is the control: a presented anchor without `block_time` refuses (security-conformance.json).
- **Rust notes:** CONT-G1, SERV-G4
- **Implementation choice:** Unanchored assents (`anchor_height = None`) use the decision clock `now`. `CHAIN_FRAME_INVALID` applies only to a presented anchor that lacks `block_time`. Migration assents need `issued_at <= now < expires_at` and a TTL of at most 72 h (`cleanroom-impl/rust/crates/sl-contracts/src/anchor.rs:37`, `cleanroom-impl/rust/crates/sl-services/src/migration.rs:321`).
- **Minimal patch:** Replace the parenthetical with: "(for live verification with `anchor_height = None`, and for `seallink-migration/1` assents, against the verifier's decision clock `now` with the same bounds; a *presented* anchor whose `block_time` is missing MUST fail closed with `CHAIN_FRAME_INVALID`)".

#### BLOCKER-4: Distinct approving guardians are keyed on `(name, registration)` pairs, but the vector requires distinct registrations
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.3 item 4` (Pass 1) — "all approving slots resolve to pairwise-distinct `(name, registration)` guardians". SPEC-04 §3.1 item 4 and SPEC-01 §4.2 use the same pair wording.
- **Gap:** Slots 1 and 2 are held by `id/parent-a` and `id/parent-b` with distinct signing keys and the same registration outpoint `22b81e6f…:0`. The pairs are distinct, so the literal rule satisfies the quorum, yet the vector refuses `GUARDIAN_INACTIVE`. This is ward quorum authorization. Note that such a ChainView is physically impossible, so the real fix is to state registration uniqueness.
- **Vectors:** `branch-ward-duplicate-guardian-registration` (security-conformance.json)
- **Rust notes:** ORIG-G15, CONT-G16
- **Implementation choice:** Pass 1 requires pairwise-distinct names AND pairwise-distinct registrations (`cleanroom-impl/rust/crates/sl-origin/src/approvals_impl.rs:81`).
- **Minimal patch:** In SPEC-04 §3.1 item 4, §3.3 Pass 1 and SPEC-01 §4.2, use: "pairwise-distinct `name`s AND pairwise-distinct `registration` outpoints (`GUARDIAN_INACTIVE`)".

#### BLOCKER-5: A page-supplied `cursor_owner_policy` overrides the operator's `expected_owner_policy`
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` (continuation pages) — "starting policy verification from `cursor_owner_policy` (when provided, else `expected_owner_policy`)", and only "if `updates[]` is non-empty".
- **Gap:** Taken literally, the untrusted page chooses the policy used to verify ownership, and with `updates: []` the policy is never consulted. The vector supplies a mismatching `cursor_owner_policy` with no updates and expects REFUSE. A literal verifier admits it. This is the custody binding of SPV name history.
- **Vectors:** `d13-mk-tier2-cursor-owner-policy-mismatch-refuse` (multisig cursor vs key `expected_owner_policy`, `updates: []`); controls `d13-blk8-tier2-p2wsh-cold-rotation-page2-cursor-admit` and `d12-b4-tier2-cursor-pagination-admit` (security-conformance.json)
- **Rust notes:** T2-G2
- **Implementation choice:** A present `cursor_owner_policy` must equal `expected_owner_policy` canonically, or the page refuses `TICKET_PROOF_INVALID`. Verification starts from that policy, and multi-page sync chains `next_cursor.owner_policy` (`cleanroom-impl/rust/crates/sl-tier2/src/page.rs:213`).
- **Minimal patch:** "...starting policy verification from `expected_owner_policy` (the caller's pin for the cursor output, i.e. the previous page's verified `next_cursor.owner_policy`); a supplied `cursor_owner_policy` MUST equal it whether or not `updates[]` is empty (`TICKET_PROOF_INVALID`)."

#### BLOCKER-6: Fraud rule (iii) uses the half-open interval `(h_a, h_intro]`, which turns an honest queued record into a kill switch
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4` rule (iii) — "fails conclusively ... against EVERY `(owner_policy, link.<role>)` policy active across `(h_a, h_intro]`". Mode 2 (2c) has the same shape: "active during `(h_a, h_b]`".
- **Gap:** In the vector, `cp_a` is at 749994 and `cp_b` at 749998, with adjacent seqs 3→4 so rule (ii) holds, and no `rec_b_inclusion`. `link.notary` rotates K1→K2 at 749995, and `rec_b` is signed by K1. K1 is active only at `h_a`, which the open interval excludes. So the literal rule proves fraud and writes a `LOG_COMPROMISED` closure, while the vector expects REFUSE with zero closures. This is a replay/kill-switch path.
- **Vectors:** `d16-h03-mode3-queued-rotation-window-honest-not-fraud-refuse` (security-conformance.json)
- **Rust notes:** LOGS-G6
- **Implementation choice:** Closed intervals: `[h_a, h_intro]` for Mode 3 and `[h_a, h_b]` for Mode 2 (`cleanroom-impl/rust/crates/sl-logs/src/fraud.rs:381`, `:448`).
- **Minimal patch:** In §6 item 4, replace `(h_a, h_intro]` with `[h_a, h_intro]` and `(h_a, h_b]` with `[h_a, h_b]`. Add: "a record valid under the policy active at `cp_a`'s height is never conclusive fraud."

#### BLOCKER-7: A Profile-W violation on a `recovery_seal` spend both refuses and burns in SPEC-04 §6
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6 item 2` — "Any `binding_seal` or `recovery_seal` spend violating Witness Profile `W` refuses `CHAIN_TX_CONSTRUCTION`." The §6 Recovery Seal table says: "Confirmed spend of `recovery_seal` that is provably malformed on chain ... | `recovery_burned` ... `B_k` continues admitting normally".
- **Gap:** The two passages give opposite verdicts for one event: REFUSE versus ADMIT with the recovery line burned. The vector, a P2WPKH `0x0c` spend with a `0x81` sighash, expects `ADMIT_AUTONOMOUS` with `recovery_burned`. This is custody and recovery.
- **Vectors:** `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery` (security-conformance.json)
- **Rust notes:** ORIG-G9
- **Implementation choice:** A confirmed `recovery_seal` spend that violates W burns the recovery line, following the vector. A `binding_seal` violation still refuses `CHAIN_TX_CONSTRUCTION`, following the text; no vector covers that case (`cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:651`).
- **Minimal patch:** In §6 item 2: "...a `binding_seal` spend violating Profile `W` refuses `CHAIN_TX_CONSTRUCTION`; a *confirmed* `recovery_seal` spend violating Profile `W` is provably malformed (`recovery_burned`, `B_k` keeps admitting)."

#### BLOCKER-8: A `0x0c` target-lineage violation refuses `ORIGIN_BINDING_INVALID` in the text, but the vector burns the recovery and admits
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6 item 2` — "that `updates[0].op == "NAME_FIRSTUPDATE"` confirmed at `h_firstupdate <= h_rec`, ... (`ORIGIN_BINDING_INVALID` on violation)".
- **Gap:** For a candidate registered at `h_rec + 1`, the text refuses. The vector expects `ADMIT_AUTONOMOUS` with the recovery burned. The burn row of the recovery table lists only `seq` / `origin_id` / `supersedes_binding_id` violations, so neither passage covers lineage timing consistently. This is the custody/recovery verdict.
- **Vectors:** `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` (ADMIT_AUTONOMOUS), `d14-b10-0x0c-candidate-firstupdate-exact-hr-admit`, `d14-b10-0x0c-candidate-name-history-missing-incomplete` (ORIGIN_STATUS_INCOMPLETE) (security-conformance.json)
- **Rust notes:** ORIG-G10
- **Implementation choice:** A missing or truncated target history refuses `ORIGIN_STATUS_INCOMPLETE`. A violation inside an existing lineage invalidates the preimage and sets `recovery_burned` (`cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:713`).
- **Minimal patch:** Replace "(`ORIGIN_BINDING_INVALID` on violation)" with "(a violation makes the verified preimage invalid: `recovery_burned`; `B_k` keeps admitting)". Add "target-lineage violation" to the burn row of the table.

#### BLOCKER-9: A persisted `log-head` with the same `log_id` but a different issuer is admitted, contrary to issuer-identity matching
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 1` — "Cross-height log consistency matches issuer identity strictly on `(issuer.name, issuer.registration)`".
- **Gap:** The persisted head carries `issuer_name = id/nlog1-op` and registration `649e36…:0`. The checkpoint is signed by `id/d12-ms-notary` with registration `ac3e9a…:0`, under the same `log_id`. Strict issuer matching refuses, but the vector expects ADMIT. The fixture is internally inconsistent, because `log_id` commits to the issuer. However, the spec also never says which persisted members are authoritative. This is log binding.
- **Vectors:** `d12-b1-multisig-different-subset-same-payload-not-equivocation-admit` (ADMIT); contrast `d13-blk5-log-head-cross-issuer-hijack-refuse` (predecessor head, CHAIN_FRAME_INVALID) (security-conformance.json)
- **Rust notes:** LOGS-G16
- **Implementation choice:** For the checkpoint's own `log_id`, persisted issuer fields are not re-compared, because the recomputed `log_id` binds the issuer. Persisted predecessor heads used in a handover must match the successor's issuer (`cleanroom-impl/rust/crates/sl-logs/src/head.rs:165`).
- **Minimal patch:** Fix the vector's persisted head issuer. Add to SPEC-05 §6 item 2: "A persisted `log-head` whose `(issuer_name, issuer_registration)` disagrees with the issuer bound by its `log_id` is corrupt (`JOURNAL_LOST`); predecessor heads MUST match the successor's issuer (`CHAIN_FRAME_INVALID`)."

#### BLOCKER-10: `blocks[block_hash] == confirmed_height` is a verifier check that 48 ADMIT vectors fail
- **Spec:** `spec/SPEC-02-ledger-and-names.md §2.2` (`txs`, `blocks` row) — "verify `confirmations >= 1` and `blocks[block_hash] == confirmed_height` (adapters MUST populate `blocks[block_hash] = confirmed_height` for ALL confirmed transactions".
- **Gap:** In 48 ADMIT security cases, a confirmed `0x14` or anchor transaction has a `block_hash` that `blocks` does not map, or no `block_hash` at all: log_checkpoint 13, log_fraud 18, release 5, notary_act 4, artifact_ticket 5, credential 3. A verifier applying the normative check treats these anchors as unconfirmed and refuses, for example with `CRED_ANCHOR_MISSING`. This is anchor binding.
- **Vectors:** `d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit` (`block_hash 802ccb…`, `blocks = {543a75…: 749990}`), `d11-0x14-checkpoint-seq2-chained-admit`, `d15-cred-log-tracked-valid-admit`, `d11-release-log-tracked-admit`; only `d13-h7b-log-head-reorg-same-payload-new-txid-updates-head` and `d16-h02-honest-rbf-same-checkpoint-state-id-admit` populate `blocks` (security-conformance.json)
- **Rust notes:** LOGS-G1
- **Implementation choice:** A log anchor is confirmed iff `confirmed_height <= tip_height`, and a `block_hash` mapped to a *different* height marks it orphaned. An absent mapping is not held against it. The stricter `sl_chain::ChainView::is_confirmed` is not used for log anchors (`cleanroom-impl/rust/crates/sl-logs/src/env.rs:104`).
- **Minimal patch:** Regenerate the 48 vectors with `blocks[block_hash]` populated (preferred). Alternatively, amend SPEC-02 §2.2: "a `block_hash` absent from `blocks` is unverified, not disconfirming; only a mapping to a different height marks the tx orphaned."

### 4.3 HIGH

#### HIGH-1: A presented manifest that fails its pin: "ANY channel" fallback, plus missing-pin and missing-manifest codes
- **Spec:** `spec/SPEC-03-identity-and-custody.md §4` — "Bytes from ANY channel are accepted if and only if `SHA256(bytes)` equals the confirmed ledger/manifest pin". §6 item 1: "(`MANIFEST_MISMATCH` if missing or mismatched)".
- **Gap:** When an inline manifest fails the pin but a cached copy matches, "any channel" allows proceeding on the cached copy, yet the vectors refuse `MANIFEST_MISMATCH`. "Missing" is never defined: not presented, absent from every channel, or no `m` pin.
- **Vectors:** `branch-manifest-hash-mismatch-only` (name_resolve, MANIFEST_MISMATCH with a genuine cached copy), `d16-h07-cert-entry-proof-unanchored-manifest-refuse`, `d13-h6-statement-device-tampered-manifest-refuse`, `d7-oc-unpinned-owner-manifest-refuse`, `d13-h6-owner-command-missing-owner-manifest-refuse` (DEVICE_UNAUTHORIZED, not MANIFEST_MISMATCH), `branch-inv-recipient-name-no-nostr` (MANIFEST_UNAVAILABLE) (security-conformance.json)
- **Rust notes:** CHAIN-G5, IDEN-G3, EXEC-G26
- **Implementation choice:** A presented manifest is decisive: no fallback, and `MANIFEST_MISMATCH` on a hash miss. With nothing presented, the other channels are consulted (`MANIFEST_UNAVAILABLE` if none). A name without `m` refuses `MANIFEST_UNAVAILABLE` at Step 11a (`cleanroom-impl/rust/crates/sl-chain/src/manifest.rs:41`, `cleanroom-impl/rust/crates/sl-identity/src/sets.rs:138`, `cleanroom-impl/rust/crates/sl-exec/src/backing.rs:305`).
- **Minimal patch:** In SPEC-03 §4, add: "A presented (inline) manifest whose hash differs from the pin MUST refuse `MANIFEST_MISMATCH`; verifiers MUST NOT substitute another channel. A name without a confirmed `m` pin, or a manifest unavailable from every channel, refuses `MANIFEST_UNAVAILABLE`." Align §6 item 1.

#### HIGH-2: Which flows journal `manifest-head` entries is unstated
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.2` — "Verifiers journal `(seq, manifest_sha256, anchoring_txid)` for the manifest and `(seq, sha256)` plus removal marks for each set".
- **Gap:** Read literally, every verifier that checks a manifest appends a head. The vectors require admission, authentication and owner commands to append only their `nonce` or reservation entries. They also fix golden head commitments and entry counts. Anti-rollback across restarts therefore depends on a separate manifest-refresh flow that the spec never names.
- **Vectors:** `d14-b11-owner-command-durable-nonce-replay-across-restart` (step `oc-first-admit`, `expect_entries_delta: 1`), `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay` (`au-exact-depth-6-admit`), `d9-b2-crossed-order-settlements-golden-order-admit` (`expect_total_entries = 2`), `d8-r3-b2-single-use-unified-one-entry-terminal-and-restart-replay`, `d14-b11-manifest-per-set-rollback-and-removed-sets-replay` (security-conformance.json)
- **Rust notes:** IDEN-G14, EXEC-G9, CONF-MS-G3
- **Implementation choice:** All entry points enforce journaled heads (`MANIFEST_ROLLBACK`) but append none. Only the `manifest` operation, or a caller that sets `record_manifest_head`, records heads (`cleanroom-impl/rust/crates/sl-identity/src/sets.rs:116`, `cleanroom-impl/rust/crates/sl-exec/src/binding.rs:17`, `cleanroom-impl/rust/crates/sl-conform/src/runners/multistep.rs:280`).
- **Minimal patch:** In SPEC-03 §3.2, add: "Heads are recorded only by the manifest-refresh flow (`resolve_manifest(..., record = true)`); authentication, owner-command, statement and invocation verification enforce recorded heads but append none."

#### HIGH-3: Identifying an `SLNK` output, and the `value_sat` of `opreturn_hex`
- **Spec:** `spec/SPEC-02-ledger-and-names.md §5.2` — "exactly one zero-value (`value == 0`) `SLNK` `OP_RETURN` output per anchoring transaction". §2.2: "`ChainViewOpReturn` requires `value_sat: uint53`".
- **Gap:** The spec does not say whether an `OP_RETURN` whose magic is pushed non-minimally (`OP_PUSHDATA1`, `OP_5`) is a malformed SLNK frame, which refuses, or a foreign output, which is ignored. The vectors refuse. ChainView also carries a legacy `opreturn_hex` with no value, and `opreturns[]` entries sometimes appear as bare strings or as objects without `value_sat`. The spec says nothing on precedence. Under fail-closed value checking, every `opreturn_hex` frame would refuse.
- **Vectors:** `non-minimal-op-pushdata1`, `op5-instead-of-direct-len-prefix`, `sibling-prefix-SLSC-ignored-by-SLNK-parser` (ledger-scripts-and-opreturn.json `opreturn_negative` / `opreturn_ignored`); `d8-cov-duplicate-opreturn-outputs-refuse`, `d10-l8-name-history-opreturns-two-slnk-frame-invalid`, `d10-f3-name-history-0x20-advisory-ignorable-admit` (`opreturn_hex` only), `d14-b12-0x14-opreturn-at-vout1-refuse` (security-conformance.json)
- **Rust notes:** SL-LEDGER-G6, CHAIN-G1
- **Implementation choice:** An output is SLNK iff its first push, under any push opcode, begins with `SLNK`. Such outputs are counted and strictly decoded, and other magics are ignored. `opreturns[]` is authoritative when present, with string entries treated as zero-value. `opreturn_hex` denotes a single zero-value output. An unreported `value_sat` on an object entry fails closed (`cleanroom-impl/rust/crates/sl-ledger/src/opreturn.rs:439`, `cleanroom-impl/rust/crates/sl-chain/src/view.rs:144`).
- **Minimal patch:** In SPEC-02 §5.2: "An `OP_RETURN` output is an `SLNK` output iff the data of its first push begins with `534c4e4b` (any push opcode); such outputs are counted and validated strictly; other magics are ignored." In the ChainView schema: "`opreturn_hex` is the script of the single zero-value `OP_RETURN`; MUST NOT be combined with `opreturns`."

#### HIGH-4: Witness Profile W is ambiguous or unverifiable on the data the ChainView carries
- **Spec:** `spec/SPEC-02-ledger-and-names.md §5.1` — "every signature item in the witness stack (strictly excluding `witnessScript` on `P2WSH` inputs) MUST be valid strict ASN.1 DER ending with `SIGHASH_ALL`".
- **Gap:** P2WSH witnesses also carry NULLDUMMY `""` and branch selectors (`""`, `01`), which are not signatures. The text does not say whether "non-empty" applies to the input list or the witness. It is also silent on seal-creation transactions `T` that report no inputs, and on a `T` whose linkage output `seal_vout + 1` is not reported. The vectors admit all of these, which makes the anti-malleability property rest on unstated rules.
- **Vectors:** `d8-mk-h6-non-linkage-same-block-refuse`, `d8-mk-h6-linkage-future-block-refuse` (placeholder witnesses), `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` (child `T` reports no inputs), `d10-l1-federation-ward-screening-admit` (`T` reports only vout 0), `SEAL_UNAVAILABLE` (refusal-coverage-matrix.json: unconfirmed `T` refuses SEAL_UNAVAILABLE, not CHAIN_TX_CONSTRUCTION)
- **Rust notes:** SL-LEDGER-G4, EXEC-G7, SERV-G11
- **Implementation choice:** Signature items exclude the trailing `witnessScript`, the P2WPKH pubkey, empty items and an exact `0x01` selector. `A` must report at least one input, while unreported `T` inputs mean nothing to check. An unreported linkage output is reconstructed from `A`'s spending witness. An unknown or unconfirmed `T` skips W and refuses `SEAL_UNAVAILABLE` (`cleanroom-impl/rust/crates/sl-ledger/src/witness.rs:74`, `cleanroom-impl/rust/crates/sl-exec/src/revocation.rs:83`, `cleanroom-impl/rust/crates/sl-services/src/anchor.rs:50`).
- **Minimal patch:** In SPEC-02 §5.1, enumerate the signature items. State "`T` and `A` each have >= 1 input with a non-empty witness". In the ChainView ABI: "adapters MUST report every input of `T`/`A` and every output of `T` that `A` spends; missing data fails closed `CHAIN_TX_CONSTRUCTION`". Alternatively, state the witness-inference rule explicitly.

#### HIGH-5: Writer verification after a transfer
- **Spec:** `spec/SPEC-02-ledger-and-names.md §3.3` — "To prove a name value or ownership transfer was authored by `owner_policy`: 1. The spent previous name input's trailing `scriptPubKey` MUST equal `compile(owner_policy)`".
- **Gap:** A transfer from P1 to P2 is authored by P1, but the text does not say whether the transfer's value is `writer_verified` for the P2 lineage. The vector refuses `NAME_WRITER_UNVERIFIED` until P2 self-updates. A literal reader would admit the value, because the transfer was authored by the owner of record.
- **Vectors:** `d7-b09-transfer-written-value-refuses-writer-unverified`, `d13-h10-clean-sighash-all-restores-writer-verified-admit`, `d13-h11-self-funded-firstupdate-admit` (security-conformance.json)
- **Rust notes:** CHAIN-G8
- **Implementation choice:** `writer_verified` after a step is true only for a self-funded `FIRSTUPDATE` or an owner-authored self-update with an unchanged policy. `SLNK` frames in updates that are not owner-authored are inert (`cleanroom-impl/rust/crates/sl-chain/src/names.rs:328`).
- **Minimal patch:** In SPEC-02 §3.3, add: "A value written in a transfer is authored by the outgoing owner; `writer_verified` for the incoming `owner_policy` requires its own clean `SIGHASH_ALL` self-update."

#### HIGH-6: Two distinct `link.origin` values in one registration history, with no origin bundle presented
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §2.1 item 3` — "Two conflicting trusted origin certificates for one registration MUST refuse (`ORIGIN_UNVERIFIED`)."
- **Gap:** The rule speaks of certificates. Plain name resolution sees only `link.origin` values in history, with no bundle and no trust pins. The vector still refuses `ORIGIN_UNVERIFIED`. Ward-bypass detection therefore rests on an unstated history rule.
- **Vectors:** `d7-b12-multiple-distinct-origins-in-history-refuse` (name_resolve) (security-conformance.json)
- **Rust notes:** CHAIN-G9
- **Implementation choice:** `resolve_name` collects the effective `link.origin` ids, meaning those from owner-authored updates, a self-funded `FIRSTUPDATE`, and `registered_bindings`. Two distinct ids refuse `ORIGIN_UNVERIFIED` (`cleanroom-impl/rust/crates/sl-chain/src/names.rs:379`).
- **Minimal patch:** In SPEC-04 §2.2, add: "A registration whose effective history (§2.2 item 3) carries two distinct `link.origin` ids refuses `ORIGIN_UNVERIFIED` at name resolution."

#### HIGH-7: Empty (`OP_0`) name values
- **Spec:** `spec/SPEC-03-identity-and-custody.md §1` — "carries a compact Restricted JCS JSON object (`SPEC-01`, `schemas/name-value.schema.json`) of at most `520` bytes". §1.2: "unparseable historical updates fail closed with `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_VALUE_INVALID`".
- **Gap:** An empty value is not a JSON object, so a literal history walk refuses `NAME_VALUE_INVALID`. Two ADMIT_AUTONOMOUS vectors carry historical `OP_NAME_UPDATE`s with `OP_0` values on v3 lineages.
- **Vectors:** `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit` (`id/d13-h1b-v3` at 749750), `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit` (`id/child-leo-maj-v3` at 749830) (security-conformance.json)
- **Rust notes:** CHAIN-G6
- **Implementation choice:** An empty value reads as `{}` (`cleanroom-impl/rust/crates/sl-chain/src/value.rs:118`).
- **Minimal patch:** In SPEC-03 §1, add: "An empty name value (`OP_0`) is equivalent to `{}`." Alternatively, regenerate the two vectors with `{}`.

#### HIGH-8: The journal commitment preimage in the direct vector is a 3-member projection, not the schema `JournalEntry`
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §6 item 1` — "`c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n))`. Every `entry_n` MUST pass full `SPEC-01 §7` wire validation".
- **Gap:** `journal_commit_vectors.steps[].entry` holds only `{body, kind, pos}`, and `c_after` reproduces only over that projection. It is not a schema-valid `JournalEntry`, which requires `type`, `journal_id` and `prev_commitment`. A spec-literal FencedJournal builds the full entry and gets a different `c_after`. The security golden heads, by contrast, match full entries. So the suite contradicts itself on the replay chain.
- **Vectors:** `journal_commit_vectors.steps[step-1-closure]`, `journal_commit_vectors.steps[step-2-nonce]` (wire-jcs-and-hashes.json); `d9-b2-crossed-order-settlements-golden-order-admit`, `d10-h8-window-blk-and-sec-golden-bucket-commitments` (`expect_head_commitment`, security-conformance.json)
- **Rust notes:** MERKLE-G1
- **Implementation choice:** `sl-merkle` hashes exactly the bytes it is given, so the direct vector passes. `sl-journal` builds and wire-validates the full schema entry before hashing (`cleanroom-impl/rust/crates/sl-merkle/src/journal.rs:5`, `cleanroom-impl/rust/crates/sl-journal/src/journal.rs:385`).
- **Minimal patch:** Regenerate `journal_commit_vectors` with full schema-valid entries (`type`, `journal_id`, `prev_commitment = c(n-1)`). Do not change the SPEC-06 formula.

#### HIGH-9: Sparse-set Merkle internal nodes, child order and proof-step order are undefined
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1 item 1` defines only the leaf, slot PRF and mask: "`M(level, prefix) = H_tag("seallink-set-mask/1", mask_seed_32B || uint8(level) || uint64_be(prefix))`". The node tag appears only in `common.schema.json` (`SetEntryMerkleProof` description, "under seallink-merkle-leaf/1 and seallink-merkle-node/1").
- **Gap:** The spec never states the internal node hash, which child of `(level, prefix)` is on the left, or the order and `side` meaning of `steps[]`. Every auth, device, cert and member proof depends on them. The golden roots are the only definition.
- **Vectors:** `artifact_and_log_primitives.salted_set_merkle_construction` (`sparse-set-d16-empty`, `sparse-set-d16-auth`, `sparse-set-d20-certs`, `sparse-set-d34-members-gt-2pow32`) (wire-jcs-and-hashes.json)
- **Rust notes:** MERKLE-G2
- **Implementation choice:** `node(l,p) = H_tag("seallink-merkle-node/1", N(l-1,2p) || N(l-1,2p+1))`. `steps[i]` is the level-`i` sibling bottom-up, with `side = "R"` iff bit `i` of the slot is 0, folded per SPEC-02 §5.3 step 5 (`cleanroom-impl/rust/crates/sl-merkle/src/sparse_set.rs:224`).
- **Minimal patch:** Append those two sentences to SPEC-03 §3.1 item 1.

#### HIGH-10: Log `batch_root` "over tagged leaves" has two readings
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 2` — "`batch_root`: constructed via `SPEC-02 §5.3` over tagged leaves `H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)`".
- **Gap:** Either the log-entry digest is the SPEC-02 item digest `d_i`, so that `L_i = H_tag("seallink-merkle-leaf/1", d_i)`, or it replaces `L_i`. All 31 distinct roots in the vectors match the first reading only.
- **Vectors:** `d11-release-log-tracked-admit`, `d11-release-reinstated-allowed-admit`, `d12-b8-routine-role-and-owner-rotation-state-inclusion-admit`, `d15-cred-log-tracked-valid-admit` (security-conformance.json)
- **Rust notes:** MERKLE-G3
- **Implementation choice:** The first reading. `BatchMerkleProof.leaf_digest = d_i` (`cleanroom-impl/rust/crates/sl-merkle/src/log.rs:46`).
- **Minimal patch:** "`batch_root` is the SPEC-02 §5.3 tree over item digests `d_i = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)` (so `L_i = H_tag("seallink-merkle-leaf/1", d_i)`)."

#### HIGH-11: RFC 9162 checkpoints tree: `peaks[]` and `append_rfc9162_leaf` undefined, and the leaf formula is inconsistent
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4` (Mode 4) — "`peaks[]` of length `popcount(k - 2)` matching `cp_prev.checkpoints_root`) violates `append_rfc9162_leaf(peaks, k - 2, C_{k-2}) == cp_next.checkpoints_root`".
- **Gap:** Peak order, how peaks bag into a root, the zero-peak case (`k == 2`) and the append algorithm are all undefined. In addition, the `log.schema.json` `CheckpointsInclusionProof` description says `C_i = object_id(cp_i.payload)`, with no tag, no `uint64_be` prefix and an off-by-one index. That contradicts SPEC-05's `C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i+1) || object_id(cp_{i+1}.payload))`.
- **Vectors:** `rfc9162_checkpoints_tree.peaks_3`, `rfc9162_checkpoints_tree.mth_3` / `mth_4` / `mth_5`, `rfc9162_checkpoints_tree.checkpoint_content_addrs` (wire-jcs-and-hashes.json)
- **Rust notes:** MERKLE-G4, MERKLE-G7
- **Implementation choice:** Peaks are the left-to-right perfect subtrees of `n`. "Matching" means the right fold equals the MTH, and zero peaks match only `H_tag("seallink-log-ckpt-empty/1", b"")`. Append merges once per trailing 1-bit. The code follows the SPEC-05 leaf formula (`cleanroom-impl/rust/crates/sl-merkle/src/rfc9162.rs:225`, `:17`).
- **Minimal patch:** Add these four definitions to SPEC-05 §6 item 4. Fix the schema description to the SPEC-05 formula, and rename the vector key to `checkpoint_object_ids`.

#### HIGH-12: SMT child order, bitmap-to-sibling mapping and the leaf value `v` are implicit
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 3` — "leaf `L(k, v) = H_tag("seallink-smt-leaf/1", k || v_32B)`" and "MSB-first bit order (`d = 0` at root, `d = 255` at leaf)".
- **Gap:** The spec never says that key bit 0 selects the left child, which bitmap bit governs the sibling consumed at height `h`, or what `v` is. In all 54 `"included"` proofs in the vectors, `v` is `content_addr(state_record)`.
- **Vectors:** `smt256_fixed_depth.absence_proof`, `smt256_fixed_depth.inclusion_proof`, `smt256_multi_leaf.proofs` (wire-jcs-and-hashes.json); `d11-fraud-mode3a-illegal-deletion-to-empty-admit`, `d11-fraud-mode3b-state-seq-rollback-admit` (security-conformance.json)
- **Rust notes:** MERKLE-G5, MERKLE-G6
- **Implementation choice:** Bit `d = 0` goes left. Bitmap bit `d` is set iff the depth-`d+1` sibling is non-default, and siblings are consumed for `d = 255..0`. `v = content_addr(state_record)` (`cleanroom-impl/rust/crates/sl-merkle/src/smt.rs:120`, `:48`).
- **Minimal patch:** Append to §6 item 3: "descend left iff bit `d` of `k` is 0; bitmap bit `d` is set iff the sibling at height `256 - d - 1` is not `D[h]`; `siblings[]` lists set bits from `d = 255` down; `v = content_addr(state_record)` of the current revocation/reinstatement for `k`."

#### HIGH-13: Origin and roster invariants are assigned to domain verifiers in SPEC-01 but to the wire pipeline by the schemas and vectors
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7` Step 9b.1 note — "`guardian_policy` / `guardian-roster` consistency, ... are enforced in their respective domain verifiers". SPEC-04 §3.2: "Every verifier validating `seallink-origin/1`, `seallink-guardian-roster/1`, or `seallink-guardian/1` MUST enforce these mechanical invariants". The `common.schema.json` `QuorumMap` / `RationalQuorum` descriptions say "Step 9b enforces".
- **Gap:** Under SPEC-01, `verify_wire_bytes` admits an `origin/1` that reuses a seal outpoint. The `raw_wire` vectors instead expect `ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`, and `WIRE_KEY` ahead of them. The checks have no position in the step order.
- **Vectors:** `d7-g09-origin-duplicate-seal-outpoint-refuse`, `d7-g09-origin-recovery-seal-script-mismatch-refuse`, `d14-b03-origin-off-curve-disposer-pk-wire-key` (security-conformance.json); `negative_guardian_consistency_fixtures` (constraints-and-schemas.json)
- **Rust notes:** WIRE-G4
- **Implementation choice:** SL-ORIG-016 integer rules run in 9b.1 (`WIRE_INTEGER`). A new Step 9c after 9b.6 checks distinct outpoints and disposer ≠ arbiter (`ORIGIN_UNVERIFIED`) and `both_of_2` script binding (`CHAIN_SCRIPT_UNSUPPORTED`). Rules that need the previous revision stay in the domain verifier (`cleanroom-impl/rust/crates/sl-wire/src/passes.rs:255`, `:479`).
- **Minimal patch:** In SPEC-01 §7, add "9c. Origin/roster structural invariants (SPEC-04 §2.1 item 4, §3.2 items 1–3) -> `WIRE_INTEGER` / `ORIGIN_UNVERIFIED` / `CHAIN_SCRIPT_UNSUPPORTED`". Narrow the 9b.1 note to the transition-only rules.

#### HIGH-14: The rule "uncertain settlement releases nothing" is enforced at the wire level, but no wire rule states it
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §2.2 item 4` — "the full reservation MUST be retained; replay MUST return `outcome = "uncertain"` and MUST NOT refund". SPEC-01 §7 Step 8 lists only four cross-field invariants.
- **Gap:** The vectors require standalone `verify_wire_bytes` to refuse a `settlement` journal entry with `outcome = "uncertain"` and `released != "0"` (`WIRE_MEMBER`), and replay to refuse such an entry. No schema or Step 8 rule encodes this, so the no-refund property rests on an unstated wire rule.
- **Vectors:** `d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse` (raw_wire, WIRE_MEMBER), `d10-l9-replay-tampered-uncertain-nonzero-released-refuse` (replay_journal_tamper) (security-conformance.json)
- **Rust notes:** WIRE-G8
- **Implementation choice:** A Step 8 cross-field rule for `seallink-journal-entry/1` with `kind = "settlement"` and `body.outcome = "uncertain"` requires every `settlements[].released == "0"` (`cleanroom-impl/rust/crates/sl-wire/src/passes.rs:89`).
- **Minimal patch:** Add this invariant to the SPEC-01 §7 Step 8 list, or encode it in `invocation.schema.json` as `if outcome == "uncertain" then settlements.items.released const "0"`.

#### HIGH-15: FIDO2 `rp_id` vs `service_id`: "strictly matching" vs suffix matching, and an undefined `service_id` grammar
- **Spec:** `spec/SPEC-03-identity-and-custody.md §5 item 1` — "or strictly matching the parsed ASCII hostname of `service_id` (rejecting bare TLDs, `?`, `#`, `@`, and mismatched suffixes with `AUTH_CHALLENGE_INVALID`)".
- **Gap:** "Strictly matching" reads as equality, yet the vectors admit `rp_id = example.org` for `service_id = sso.example.org`. The accepted `service_id` forms (host, `host:port`, URL) and port bounds are undefined, and the vectors fix them. This is relying-party binding against phishing.
- **Vectors:** `d15-hw-auth-challenge-fido2-es256-uv-admit`, `d16-bnd-rpid-service-port-65535-admit`, `d16-bnd-rpid-service-port-65536-refuse`, `d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse`, `d15-hw-auth-upgrade-fido2-bad-rpid-refuse`, `d16-b04-fido2-expected-rp-id-mismatch-refuse` (security-conformance.json)
- **Rust notes:** IDEN-G9
- **Implementation choice:** `service_id` is `host`, `host:port` or `https://host[:port]`, with port `1..65535` and no leading zero. `rp_id` must equal the host or be a dot-suffix of it, and a bare TLD never matches. With `expected_rp_id` configured, only exact equality counts (`cleanroom-impl/rust/crates/sl-identity/src/util.rs:104`).
- **Minimal patch:** Define the `service_id` grammar in SPEC-03 §5, and replace "strictly matching" with "`host == rp_id` or `host` ends with `"." + rp_id` (registrable-suffix rule)".

#### HIGH-16: The binding of `auth-upgrade/1` `firstupdate_txid` to the registration is never stated
- **Spec:** `spec/SPEC-03-identity-and-custody.md §5 item 4` — "client signs `seallink-auth-upgrade/1` (... `firstupdate_txid`, `nonce`, `issued_at`, `expires_at`)" and "to atomically bind the confirmed registration to the provisional cell".
- **Gap:** `firstupdate_txid` is a signed member, but no rule requires it to equal the resolved registration's `OP_NAME_FIRSTUPDATE` txid, and no code is given. The vector refuses `NAME_OWNER_MISMATCH`. Binding the cell to the right registration rests on an unstated check.
- **Vectors:** `d7-obj-auth-upgrade-wrong-firstupdate-refuse` (NAME_OWNER_MISMATCH), `d14-b11-auth-upgrade-firstupdate-depth-insufficient-refuse` (CHAIN_DEPTH_INSUFFICIENT) (security-conformance.json)
- **Rust notes:** IDEN-G8
- **Implementation choice:** `firstupdate_txid` must equal the txid of `updates[0]` of the resolved registration (`NAME_OWNER_MISMATCH`), with depth `>= max(1, operator_min_depth)`. Both checks run after the signature and before the `AuthEntryProof` (`cleanroom-impl/rust/crates/sl-identity/src/auth.rs:303`).
- **Minimal patch:** In §5 item 4, add: "`firstupdate_txid` MUST equal the confirmed registration's `OP_NAME_FIRSTUPDATE` txid (`NAME_OWNER_MISMATCH`)."

#### HIGH-17: Matching a named grant issuer to a key-only contract party
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.1 item 1` (grant participant binding) — "by exact `(name, registration, canonical owner_policy)` for named actors (`recipient.mode = "name"`, ...), or exact BIP-340 `signing_policy` match for key/group recipients".
- **Gap:** Both matching modes are keyed on recipient mode. A root issuer is always named, and the text gives it no rule. In every contract-bound invocation vector, issuer `id/alice` matches a key-only party only through `signing_policy == issuer.role_policy`. Under the "named actor" rule, the vectors would refuse `CONTRACT_TERMS_MISMATCH`.
- **Vectors:** `d7-bnd-framework-exact-window-and-unix-admit` (party `client-1` without `name_pin`), `bnd-grant-exact-window-recency-rk-depth-admit` (party `p1`) (security-conformance.json)
- **Rust notes:** CONT-G13
- **Implementation choice:** An issuer matches a `name_pin` party by exact `NamePin`, or a key-only party by `signing_policy == issuer.role_policy`. A ward issuer matches by `ward_origin_id == guardian_context.origin_id` plus the `NamePin` (`cleanroom-impl/rust/crates/sl-contracts/src/binding.rs:274`).
- **Minimal patch:** Add: "The grant `issuer` matches a party by exact `NamePin` when the party declares `name_pin`, else by `party.signing_policy == issuer.role_policy`."

#### HIGH-18: `termination_branch` versus the script-derived termination type
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.3 item 2` — "MUST derive the contract's termination type strictly from `seal.script_policy`". Item 3: "allowed signing policy is strictly segregated by `termination_branch`".
- **Gap:** The text never says whether `termination_branch` must equal the script-derived type. The vector admits an `either_party` termination under an `arbiter_or_both` seal, whose derived type is `arbiter`. A reader enforcing equality refuses it. This is the authorization of termination statements.
- **Vectors:** `d13-m10-termination-by-ward-with-guardian-approvals-admit` (security-conformance.json)
- **Rust notes:** CONT-G8
- **Implementation choice:** `termination_branch` only selects the signer class. It is not cross-checked against the script type, which is reported separately (`cleanroom-impl/rust/crates/sl-contracts/src/termination.rs:71`).
- **Minimal patch:** State one rule. Either "`termination_branch` selects the authorized signer class only and need not equal the script-derived type", or "MUST equal it (`CONTRACT_TERMS_MISMATCH`)" and fix the vector.

#### HIGH-19: Linkage of the `0x08` termination evidence transaction
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.3 item 3` — "The spending transaction SHOULD carry `OP_RETURN` action `0x08` committing `typed_digest(seallink-termination/1)`".
- **Gap:** The text puts the `0x08` in the seal-spending transaction. In the vector, `spend_txid` has no inputs at all, so it does not spend the seal, yet the vector admits. Unknown txids refuse. Whether `verify_termination` must check the seal spend is undefined.
- **Vectors:** `d7-obj-termination-party-signed-0x08-admit`, `d7-tm-bad-0x08-spend-refuse`, `d13-mk-termination-ward-bad-spend-txid-refuse` (CHAIN_FRAME_INVALID) (security-conformance.json)
- **Rust notes:** CONT-G9
- **Implementation choice:** `spend_txid` must be a confirmed transaction carrying exactly one well-formed `0x08` that commits the termination digest. Spending the seal is not required (`cleanroom-impl/rust/crates/sl-contracts/src/termination.rs:75`).
- **Minimal patch:** Add to RUNNERS.md §4.4 and SPEC-05 §2.3: "`spend_txid` is verified as a confirmed `0x08` evidence anchor; seal-spend linkage is {not checked | REQUIRED (`CHAIN_FRAME_INVALID`)}", and align the vector.

#### HIGH-20: The evaluation height `H` of the credential height window is undefined
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §4.2 step 7` — "Height window (`not_before_height <= H < not_after_height`) AND calendar window (`now < not_after_unix` when present)".
- **Gap:** `H` could be `h_anchor` (natural for `eternal` and `log_tracked`, which are otherwise evaluated at `h_anchor`) or the tip. The boundary vectors force the tip and `chain.now`.
- **Vectors:** `branch-cred-before-not-before-height`, `bnd-cred-exact-min-depth-and-not-before-eq-tip-admit`, `d7-bnd-credential-not-after-unix-eq-now-refuse` (security-conformance.json)
- **Rust notes:** LOGS-G13
- **Implementation choice:** `H = tip_height` and `now = chain.now` for every lifecycle (`cleanroom-impl/rust/crates/sl-logs/src/record.rs:182`).
- **Minimal patch:** In step 7, add: "`H` is the verifier's tip height for every lifecycle."

#### HIGH-21: `rec_b_inclusion` bounds in fraud Mode 2 (2c)
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4` — rule (ii) is stated "for `(3d)` / absent-slot signature checks" as "`seq_a < seq_intro <= seq_b` within `log_id`". Mode 2 (2c) says only "evaluated using `rec_b_inclusion` when supplied".
- **Gap:** The text does not say whether rule (ii)'s strict lower bound applies in Mode 2. The vectors prove fraud in Mode 2 with `seq_intro == seq_a`, but refuse the same shape in Mode 3. Whether a log gets killed hangs on an unstated scope.
- **Vectors:** `d16-bnd-log-fraud-m2-rec-b-inc-seq-eq-seq-a-admit` vs `d16-bnd-log-fraud-m3-rec-b-inc-seq-eq-seq-a-refuse`, `d13-mk-fraud-rec-b-inclusion-seq-eq-seq-a-refuse` (security-conformance.json)
- **Rust notes:** LOGS-G8
- **Implementation choice:** Mode 2 uses `seq_a <= seq_intro <= seq_b`, with the lower bound only when `cp_a` is in `log_id`, and evaluates `rec_b` at `h_intro`. Mode 3 applies rule (ii) as written. A supplied inclusion is always verified (`cleanroom-impl/rust/crates/sl-logs/src/fraud.rs:358`).
- **Minimal patch:** In (2c): "... using `rec_b_inclusion` (`seq_a <= seq_intro <= seq_b`, signature evaluated at `h_intro`) when supplied".

#### HIGH-22: "Pre-trigger guardian update" in the emancipation disjointness rule is undefined
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §5.1` (State 4) — "MUST share zero secp256k1 32-byte x-coordinates ... with `intended_owner_policy` or any pre-trigger guardian update".
- **Gap:** The text does not say which bindings' updates count, whether the post-trigger `B_rec`'s own self-update counts, or the exact boundary at `h_cap` / `T`. The vectors fix all three, and they decide emancipation.
- **Vectors:** `d7-bnd-emancipation-handover-seq2-2-updates-autonomous`, `d10-h5-post-majority-0x0c-handover-admits-autonomous`, `d14-b10-emancipation-cap-exact-height-boundary-admit`, `d14-b10-emancipation-majority-exact-time-boundary-admit`, `d10-l1-emancipation-missing-block-time-fail-closed` (security-conformance.json)
- **Rust notes:** ORIG-G6
- **Implementation choice:** The set is the owner policy of every update, on every binding the ward held, confirmed at `h < h_cap`, or with a missing or `< T` `block_time`. Childhood recovery-binding policies are added. In Path 2 the post-trigger `B_rec` is excluded (`cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:387`).
- **Minimal patch:** Define "pre-trigger guardian update" in §5.1 exactly as above.

#### HIGH-23: Timing of the Path-2 subject self-update
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §5.1` (State 4 item 2) — "Confirmed `dual_party_delayed` `0x0c` recovery ... + confirmed subject-authored `SIGHASH_ALL` self-update, satisfying strict post-trigger promotion timing".
- **Gap:** The text does not say whether a self-update confirmed before `h_rec` or `h_promo` counts, or when State 4 begins. The vectors count an earlier self-update and start emancipation at `max(h_promo, H_self)`.
- **Vectors:** `d7-bnd-emancipation-handover-seq2-2-updates-autonomous`, `d9-m5-capacity-followed-by-0x0c-k1-to-k2-recovery-autonomous`, `d11-bnd-p2cap-exact-boundary-admit`, `d11-0x13-phase1-h-self-gt-h-promo-emancipates-and-rebinds-admit` (security-conformance.json)
- **Rust notes:** ORIG-G19
- **Implementation choice:** Any confirmed self-update under `B_rec.owner_policy` counts. State 4 starts at `max(h_promo, H_self)` (`cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:350`).
- **Minimal patch:** "... self-update confirmed at any height; State 4 starts at `max(h_rec + delay_blocks, H_self)`."

#### HIGH-24: Which liveness checks apply to the effective binding at `eval_h`
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §5.1` (State 1) — "confirmed name binding matches current `owner_policy`". §6.1 Step 3: "(and continuing writer-verified / non-expired through `eval_h`".
- **Gap:** For autonomous origins the text does not say whether the effective binding must still match its owner policy, whether the name value is re-validated, or which failures map to which codes. The vectors admit B_1 after an authored transfer and with a schema-invalid value, but refuse a corrupted Step-3 B_2.
- **Vectors:** `d11-0x13-t-rebind-changes-b1-owner-policy-restores-b1`, `d11-0x13-t-rebind-non-empty-value-restores-b1` (ADMIT_AUTONOMOUS), `d12-h1-post-step3-b2-corrupted-refuse`, `d12-mut-active-binding-truncated-history-incomplete`, `d12-mut-b2-step3-post-activation-exact-expiry-refuse`, `d12-mut-0x13-collect-malformed-slnk-frame-invalid` (security-conformance.json)
- **Rust notes:** ORIG-G12
- **Implementation choice:** Lineage-level checks: complete history, in-effect frames well formed, no foreign owner-authored `link.origin`, and not expired. The value is not re-validated. Wards also require the current policy to equal `binding.owner_policy`, and writer verification applies only to Step-3 bindings (`cleanroom-impl/rust/crates/sl-origin/src/status.rs:199`).
- **Minimal patch:** In §5.1 and §6.1 item 4, enumerate these checks with their codes, and state that origin status neither re-validates name values nor re-checks owner policy for autonomous origins.

#### HIGH-25: Incomplete `B_2` history at `0x13` proposal: "rejected" or fail-closed?
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6.1 item 2` — "Any invalid presented `0x13` preimage or failed precondition is deterministically rejected without setting `recovery_burned`."
- **Gap:** The three-valued `incomplete → ORIGIN_STATUS_INCOMPLETE` rule is stated only at maturity. When the precondition cannot be evaluated at `h_13` because `B_2` history is truncated, "rejected" would restore `B_1` and admit. The vector fails closed.
- **Vectors:** `d13-mk-b2-history-truncated-at-h13-incomplete` (ORIGIN_STATUS_INCOMPLETE) (security-conformance.json)
- **Rust notes:** ORIG-G22
- **Implementation choice:** The proposal-time `B_2` invariance check is also three-valued, and an unavailable history refuses `ORIGIN_STATUS_INCOMPLETE` (`cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:781`).
- **Minimal patch:** In §6.1 item 2, add: "(a precondition that cannot be evaluated because `B_2` history is truncated or unavailable fails closed `ORIGIN_STATUS_INCOMPLETE`)".

#### HIGH-26: The clock for calendar guardian terms
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.3 item 4` (Pass 1) — "calendar/ceiling term is unexpired at evaluation time/height".
- **Gap:** "Evaluation time" could be the snapshot `now`, the BIP-113 MTP, the §4 credible interval, or an anchor time. At `now == not_after_unix` these readings disagree, because MTP lags. The vectors force `now`.
- **Vectors:** `bnd-guardian-calendar-term-exact-unix-refuse`, `bnd-guardian-calendar-term-exact-ceil-refuse` (security-conformance.json)
- **Rust notes:** ORIG-G14
- **Implementation choice:** A term is expired iff `now >= not_after_unix` or `eval_h >= ceiling_height`. `now` is the snapshot `now` or the caller's anchor time, and an unknown clock fails closed (`cleanroom-impl/rust/crates/sl-origin/src/approvals_impl.rs:148`).
- **Minimal patch:** "... unexpired: `now < not_after_unix` and `eval_h < ceiling_height` (`now` = verifier decision clock, or the anchor block time for anchored records)".

#### HIGH-27: `issuer_name_expiry_at_issuance` is undefined
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §1.4` — "`not_after_height <= issuer_name_expiry_at_issuance` for sealed grants (`GRANT_WINDOW_CLOSED` if exceeded)". SPEC-07 §3 reuses it.
- **Gap:** The text defines neither the reference update nor the height. The eq/gt boundary vectors decide ADMIT vs REFUSE, and the rule bounds a grant's life against name re-registration.
- **Vectors:** `d7-bnd-b09-grant-not-after-eq-issuer-expiry-at-issuance-admit`, `d7-bnd-b09-grant-not-after-gt-issuer-expiry-at-issuance-refuse` (security-conformance.json)
- **Rust notes:** EXEC-G6
- **Implementation choice:** The value is `h(last root-issuer update <= h_anchor) + D` with `D = 36000`, applied through the root issuer to every sealed grant in the chain (`cleanroom-impl/rust/crates/sl-exec/src/revocation.rs:34`).
- **Minimal patch:** In §1.4, add: "`issuer_name_expiry_at_issuance = h_u + D`, where `h_u` is the height of the root issuer's latest confirmed name update at `<= anchor_height`."

#### HIGH-28: The session-open `exp` has no lower bound
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 1` — "`exp <= now + 3600` AND `exp <= not_after_unix` for any active `not_after_unix` ... (`SESSION_INVALID`)".
- **Gap:** Only upper bounds are given, so a literal open with `exp == now` admits. The vector refuses it.
- **Vectors:** `d7-bnd-6b-session-open-and-bearer-all-boundaries-admit` (steps `exp-eq-now`, `exp-3601`) (security-conformance.json)
- **Rust notes:** EXEC-G22
- **Implementation choice:** Requires `now < exp <= now + 3600` (`SESSION_INVALID`), after the §4 calendar checks (`cleanroom-impl/rust/crates/sl-exec/src/session.rs:203`).
- **Minimal patch:** Replace the bound with "`now < exp <= now + 3600`".

#### HIGH-29: Derivation of the minted `session_id`
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5 item 1` — "mint a fresh `session_id` and a 32-byte CSPRNG bearer token".
- **Gap:** "Fresh" does not define how the id is derived. The extend and close steps in the vectors carry literal `session_id`s (e.g. `2eff78…`) that only a deterministic derivation reproduces. A randomly minted id refuses them.
- **Vectors:** `d7-obj-session-open-full-lifecycle-admit` (step `extend`), every other `session_lifecycle` extend/close step (security-conformance.json)
- **Rust notes:** EXEC-G21
- **Implementation choice:** `session_id = id(seallink-session-open/1)` of the `open` request (`cleanroom-impl/rust/crates/sl-exec/src/session.rs:160`).
- **Minimal patch:** "`session_id = SHA256(canonical_JCS(open.payload))`."

#### HIGH-30: An origin bundle presented for a subject that is not origin-certified
- **Spec:** `spec/SPEC-07-services-and-portability.md §2.2 (b)` — "if `holder` is origin-certified, `origin_bundle` MUST verify the exact matching `origin_id`". SPEC-06 §4 7b: "If origin-certified: verify `origin_bundle`'s active `NameBinding`".
- **Gap:** The text is silent when an unrelated bundle is presented for a subject with no `link.origin`. A literal verifier ignores the bundle and admits. The vectors refuse `ORIGIN_BINDING_INVALID`.
- **Vectors:** `d10-l1-migration-unrelated-origin-bundle-refuse`, `d10-l1-federation-unrelated-origin-bundle-refuse` (security-conformance.json)
- **Rust notes:** SERV-G5
- **Implementation choice:** A presented bundle is always verified, and its effective binding must equal the subject. On-chain detection still decides ward or autonomous status (`cleanroom-impl/rust/crates/sl-services/src/migration.rs:330`, `cleanroom-impl/rust/crates/sl-services/src/federation.rs:257`).
- **Minimal patch:** "A presented `origin_bundle` MUST verify and bind to the subject (`ORIGIN_BINDING_INVALID`) whether or not the subject is origin-certified."

#### HIGH-31: Journaling a tightened role closure
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §4.1 item 4` — "Multiple breaks matching the same policy narrow by `min(h_c)`. Durable `role` closures in `FencedJournal` MUST be keyed by `(cause, name, registration, role, policy_sha256)`".
- **Gap:** The key excludes the bound, and the text does not say whether a narrower bound is journaled or whether an equal one is idempotent. If tightening is not persisted, a restart reverts to the looser cutoff and re-admits objects between the two cutoffs. An earlier sl-journal defect showed exactly this.
- **Vectors:** `d10-l1-role-closure-idempotency-and-monotonic-tightening` (multi_step_journal: equal bound writes 0, tighter `cutoff_height` / `retired_before_height` writes 1) (security-conformance.json)
- **Rust notes:** JOURNAL-G5
- **Implementation choice:** A repeated key is idempotent unless strictly tighter, in which case one new `closure` entry carries the merged bound. The derived index keeps `min(cutoff_height)` and `max(retired_before_height)`, both live and on replay (`cleanroom-impl/rust/crates/sl-journal/src/closure.rs:265`).
- **Minimal patch:** In SPEC-06 §6 item 1, add: "Re-recording a closure key writes nothing unless it tightens the bound (lower `cutoff_height` / higher `retired_before_height`), in which case one new `closure` entry is appended; replay keeps the tightest bound."

#### HIGH-32: Tier-2 liveness when a header-only page runs past name expiry
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` — "`updates[0]` MUST spend exact `(cursor_txid, cursor_vout)` at `block_height >= cursor_height` and `< cursor_height + name_expiry_blocks`".
- **Gap:** Only the next update's height is bounded. The text is silent on a bridging page (`updates: []`) whose headers pass `h_last + D`. The vectors refuse at exact expiry.
- **Vectors:** `d14-b08-tier2-post-fu-bridging-before-expiry-admit`, `d14-b08-tier2-post-fu-bridging-exact-expiry-refuse` (security-conformance.json)
- **Rust notes:** T2-G1
- **Implementation choice:** Requires `height(headers[-1]) < h_last + name_expiry_blocks`, where `h_last` is `updates[-1].block_height`, else `cursor_height` (`TICKET_PROOF_INVALID`) (`cleanroom-impl/rust/crates/sl-tier2/src/page.rs:254`).
- **Minimal patch:** "Every page MUST satisfy `height(headers[-1]) < h_last + name_expiry_blocks` ... else `TICKET_PROOF_INVALID`."

#### HIGH-33: Scope of Tier-2 `minimum_chainwork`
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` — "Never waive `trusted_checkpoint` at `height == 0` without verifying cumulative chainwork `>= minimum_chainwork`".
- **Gap:** The text does not say whether the genesis header's own work counts, whether a non-zero threshold also applies with a checkpoint, or how work accumulates across pages. The vectors decide the exact-work boundary.
- **Vectors:** `d16-b09-tier2-mainnet-height0-exact-work-admit`, `d16-b09-tier2-mainnet-height0-insufficient-work-refuse`, `d16-b09-tier2-mainnet-height0-no-checkpoint-or-work-refuse` (security-conformance.json)
- **Rust notes:** T2-G3
- **Implementation choice:** Every verified header counts, including `headers[0]`. Any `minimum_chainwork > 0` is enforced with or without a checkpoint, once, across pages (`cleanroom-impl/rust/crates/sl-tier2/src/page.rs:317`).
- **Minimal patch:** "Cumulative chainwork is `Σ GetBlockProof(nBits)` over every verified header from the anchor (genesis included); when `minimum_chainwork > 0` it is enforced at the end of the verified sync regardless of the anchor."

#### HIGH-34: An update's `block_hash` is never bound to the page's verified headers
- **Spec:** `profiles/PROFILE-artifact-v1.md §3` — "Every `seallink-tier2-name-history/1` page MUST enforce unbroken registration-to-tip chain continuity". Checks 1–7 verify `block_header_hex` against `block_hash` only.
- **Gap:** Nothing requires the update's block to be the verified `headers[]` entry at `block_height`. Without that requirement, an update in an off-chain block that is internally consistent passes. The vectors refuse.
- **Vectors:** `d11-mut-tier2-header-hash-mismatch-refuse`, `d12-mut-tier2-same-height-diff-block-refuse` (security-conformance.json)
- **Rust notes:** T2-G10
- **Implementation choice:** `block_height` must lie inside `headers[]`, and `block_hash` must equal the verified hash at that height (`cleanroom-impl/rust/crates/sl-tier2/src/updates.rs:179`).
- **Minimal patch:** "Each update's `block_hash` MUST equal the hash of the page's verified `headers[]` entry at `block_height` (`TICKET_PROOF_INVALID`)."

#### HIGH-35: Tier-2 `limit` has no semantics
- **Spec:** `schemas/profile-artifact.schema.json` (`Tier2NameHistoryPage`) — `"limit": { "type": "integer", "minimum": 1, "maximum": 64 }`. No prose defines it.
- **Gap:** A verifier ignoring `limit` admits a page with more updates than `limit`. The vector refuses.
- **Vectors:** `d11-mut-tier2-over-limit-refuse`, `d11-bnd-tier2-exact-limit-and-same-height-admit` (security-conformance.json)
- **Rust notes:** T2-G11
- **Implementation choice:** Enforces `len(updates) <= limit` before any proof check, else `TICKET_PROOF_INVALID` (`cleanroom-impl/rust/crates/sl-tier2/src/page.rs:204`).
- **Minimal patch:** In PROFILE-artifact §3, add: "`limit` is the page size; `len(updates) > limit` refuses `TICKET_PROOF_INVALID`."

#### HIGH-36: `TrustedHeaderCheckpoint` semantics: `epoch_start_time`, comparison and `nbits_hex`
- **Spec:** `profiles/PROFILE-artifact-v1.md §3.1` — "Clamp `actual_timespan = block[H - 1].nTime - block[nHeightFirst].nTime` strictly to `[302400, 4838400]`". §3: "`next_header_checkpoint: TrustedHeaderCheckpoint` carrying verified header state across pages".
- **Gap:** The text does not say which block's `nTime` `epoch_start_time` holds relative to the checkpoint height, how it advances, or what an unanchored regtest start yields. It also does not say how a page-supplied `next_header_checkpoint` is compared, including an omitted or partial `recent_11_times`, or the byte order of `nbits_hex`. The vectors decide checkpoint admission.
- **Vectors:** `d16-b09-tier2-mainnet-height0-exact-work-admit` (claim omits `recent_11_times`), `d14-b08-tier2-bridging-next-header-checkpoint-admit`, `d14-b08-tier2-bridging-next-header-checkpoint-tampered-refuse`, `d14-b08-tier2-height0-matching-pinned-genesis-admit` (security-conformance.json); `namecoin_consensus_retargets` (ledger-scripts-and-opreturn.json)
- **Rust notes:** SL-LEDGER-G8, T2-G4, T2-G5
- **Implementation choice:** `epoch_start_time = nTime(nHeightFirst(next boundary))`, or the genesis `nTime` at height 0. The emitted checkpoint carries the full window. A claim must match `height`, `block_hash`, `nbits_hex` and `epoch_start_time`, with `recent_11_times` equal to the same-length suffix when present. `nbits_hex` is `%08x` (`cleanroom-impl/rust/crates/sl-ledger/src/header.rs:481`, `cleanroom-impl/rust/crates/sl-tier2/src/checkpoint.rs:101`, `cleanroom-impl/rust/crates/sl-tier2/src/headers.rs:76`).
- **Minimal patch:** Define these three rules in §3 and §3.1. Add: "without a `trusted_checkpoint` (regtest only) a non-genesis start emits no usable `epoch_start_time`."

#### HIGH-37: AuxPoW `merkle_size` / `merkle_nonce`: proof fields vs coinbase bytes
- **Spec:** `profiles/PROFILE-artifact-v1.md §3.1` — "`merkle_size == (1 << len(chain_branch))`, `merkle_nonce`, expected slot `GetExpectedIndex(merkle_nonce, chain_id, merkle_size)`". `AuxPowProof` also carries `chain_merkle_size` and `chain_merkle_nonce`.
- **Gap:** nc28.0 reads size and nonce from the coinbase, while the proof carries its own copies, and the text names neither as authoritative or requires them to agree. In the vector, `chain_branch` is empty (size 1), so the slot is 0 under either nonce. The only discriminator is proof nonce 12345 against coinbase nonce 0, and the vector refuses.
- **Vectors:** `d11-mut-tier2-auxpow-invalid-refuse`, `d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit` (security-conformance.json)
- **Rust notes:** SL-LEDGER-G1
- **Implementation choice:** Reads both words from the coinbase, then requires `size == 1 << len(chain_branch)` and that both proof fields equal the coinbase values. Fewer than 8 bytes after the root refuses (`cleanroom-impl/rust/crates/sl-ledger/src/auxpow.rs:192`).
- **Minimal patch:** "`merkle_size` / `merkle_nonce` are the two LE `uint32` words after `aux_merkle_root` in `parent_coinbase.vin[0].scriptSig`; `AuxPowProof.chain_merkle_size` / `chain_merkle_nonce` MUST equal them."

### 4.4 MEDIUM

#### MEDIUM-1: SPEC-06 Step 7 internal order: signature-policy binding, `0x0b`, continuity, and origin classification
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 7a` — "check canonical `link.grant` policy hash continuity (`NAME_ROLE_CHANGED`, ...), verify live `0x0b` compromise status (`CRED_ISSUER_CLOSED`), and verify `issuer.role_policy` matches `link.grant`".
- **Gap:** The text lists continuity, then `0x0b`, then policy binding. The vectors put `0x0b` before continuity, as in 6c. They also put `signatures.policy == issuer.role_policy` first, so a forged grant writes no closure. "For autonomous issuers" depends on the 7b classification, which runs later.
- **Vectors:** `d13-m8-role-a-to-b-to-a-plus-0x0b-refuses-cred-issuer-closed`, `d10-l1-mempool-role-rotation-refuse`, `d10-h4-auth-before-close-and-policy-scoped-successor-survival` (steps `forged-zero-closures` → WIRE_SIGNATURE, `authentic-old-closes-policy-a`), `d7-b03-ward-plain-grant-no-guardian-context-refuse` (WARD_AUTONOMOUS_FORBIDDEN, not NAME_ROLE_CHANGED), `d11-mut-grant-unresolved-0x13-without-origin-incomplete` (security-conformance.json)
- **Rust notes:** EXEC-G3, EXEC-G27, EXEC-G19
- **Implementation choice:** For origin-certified issuers, 7b runs first. The order is then policy equality (`WIRE_SIGNATURE`), `0x0b`, continuity, and `link.grant` match. A closure is written only when the signing policy was the `link.grant` pin in effect at `recent_block` (`cleanroom-impl/rust/crates/sl-exec/src/issuer.rs:90`, `:77`, `cleanroom-impl/rust/crates/sl-exec/src/backing.rs:212`).
- **Minimal patch:** Rewrite 7a/7b as: "7b classification first for origin-certified issuers; then for autonomous issuers: (i) `root.signatures.policy == issuer.role_policy` (`WIRE_SIGNATURE`), (ii) `0x0b`, (iii) continuity (closure only if (i) held and the policy was the pin at `recent_block`), (iv) `issuer.role_policy` vs `link.grant`."

#### MEDIUM-2: The Step-9 child linkage check vs Step 10c Profile W
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 9` — "R8.6 disjointness & ordinal row coin spend on `0x01` alongside child's own `(child_seal_txid, child_seal_vout + 1)` (`GRANT_ROW_INVALID` / `CHAIN_TX_CONSTRUCTION`)". Step 10c repeats the linkage check.
- **Gap:** The linkage check appears in both steps. The vectors require narrowing (`GRANT_CHILD_WIDER`) to win over a missing child linkage, so the linkage check must sit at 10c.
- **Vectors:** `bnd-delegation-same-action-wrong-target-refuse`, `bnd-delegation-child-not-before-earlier-than-root-refuse` (GRANT_CHILD_WIDER), `d8-r3-b1-child-0x01-missing-seal-linkage-refuse` (CHAIN_TX_CONSTRUCTION) (security-conformance.json)
- **Rust notes:** EXEC-G5
- **Implementation choice:** Step 9 checks only the row-coin spend (`GRANT_ROW_INVALID`). The child linkage is checked under W at 10c (`cleanroom-impl/rust/crates/sl-exec/src/delegation.rs:206`).
- **Minimal patch:** Move "alongside child's own `(child_seal_txid, child_seal_vout + 1)`" from Step 9 to Step 10c.

#### MEDIUM-3: The step and code of `(network, genesis)` pins on the invocation and on presented objects
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4` Step 4b — "Registered `LedgerBindingProfile` & chain/genesis pin -> `CHAIN_MISMATCH`". Step 3a: "Wire pipeline on presented grant(s), optional contract(s), and optional manifest(s)". Step 8 lists no `CHAIN_MISMATCH`.
- **Gap:** The text does not say whether the invocation's own fields and each presented grant, contract and framework are pinned, or at which step. The vectors require `CHAIN_MISMATCH` before `proof_path` resolution, which is otherwise `WIRE_MEMBER`, and before contract closures.
- **Vectors:** `d7-inv-chain-mismatch-refuse`, `d7-grant-chain-mismatch-refuse`, `d7-contract-chain-mismatch-refuse`, `d7-fw-chain-mismatch-refuse`, `branch-inv-missing-grant-in-bundle` (security-conformance.json)
- **Rust notes:** EXEC-G12, EXEC-G18, CONT-G14
- **Implementation choice:** 3a runs wire checks and `(network, genesis)` checks on every presented grant, contract and framework before resolving `proof_path`, and 4b also pins the invocation (`cleanroom-impl/rust/crates/sl-exec/src/invoke.rs:136`, `cleanroom-impl/rust/crates/sl-exec/src/chain.rs:96`, `cleanroom-impl/rust/crates/sl-contracts/src/binding.rs:149`).
- **Minimal patch:** In 3a, add: "...and each presented object's `(network, genesis)` (`CHAIN_MISMATCH`), before resolving `proof_path`". In 4b, add: "including `invocation.payload.(network, genesis)`".

#### MEDIUM-4: Journal partition mismatch: `JOURNAL_LOST` (Step 5) or `CHAIN_MISMATCH` (§6)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 5` — "`(network, genesis)` partition & `journal_id` match (`JOURNAL_LOST`)". §6 item 1: "MUST refuse cross-chain reuse with `CHAIN_MISMATCH` / `JOURNAL_LOST`".
- **Gap:** The two passages give different codes for the same condition, and the vector expects `CHAIN_MISMATCH`.
- **Vectors:** `d16-b09-journal-cross-chain-genesis-mismatch` (security-conformance.json)
- **Rust notes:** EXEC-G13, JOURNAL-G2
- **Implementation choice:** A partition mismatch refuses `CHAIN_MISMATCH`. `journal_id` and witness defects refuse `JOURNAL_LOST` (`cleanroom-impl/rust/crates/sl-journal/src/journal.rs:292`, `cleanroom-impl/rust/crates/sl-exec/src/invoke.rs:155`).
- **Minimal patch:** Step 5: "`(network, genesis)` partition (`CHAIN_MISMATCH`), then `journal_id` (`JOURNAL_LOST`)".

#### MEDIUM-5: Replay failure codes and precedence
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §6 item 6` — "missing witness head MUST fail closed with `JOURNAL_LOST`, and any divergence MUST return `JOURNAL_FENCED` or `JOURNAL_LOST`".
- **Gap:** "Or" leaves the code open. The order of per-entry validation, the missing witness and the token/head checks is unstated.
- **Vectors:** `d7-h08-replay-tampered-journal-refuses-journal-lost`, `d7-h08-replay-fenced-write-token-refuses-journal-fenced`, `d8-g7-11-replay-without-witness-fails-closed-journal-lost`, `d10-l9-replay-tampered-uncertain-nonzero-released-refuse` (security-conformance.json)
- **Rust notes:** JOURNAL-G3
- **Implementation choice:** Any per-entry defect refuses `JOURNAL_LOST`. Next comes a missing witness under `require_witness` (`JOURNAL_LOST`), then the §6 item 4 order: inactive token `JOURNAL_FENCED`, divergent head `JOURNAL_LOST` (`cleanroom-impl/rust/crates/sl-journal/src/journal.rs:405`).
- **Minimal patch:** "A replayed entry failing validation or chaining refuses `JOURNAL_LOST`; witness checks then follow §6 item 4 precedence."

#### MEDIUM-6: A non-root grant at `proof_path[0]`
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 9` — "parent delegation rights & depth `<= 2` (`GRANT_NOT_DELEGABLE`)". Step 7a already needs `root_grant.issuer`.
- **Gap:** When `proof_path[0]` has no `issuer`, Step 7 fails before Step 9 can refuse, and the code depends on that order.
- **Vectors:** `d7-root-grant-missing-issuer-refuse`, `d8-mk-2a-session-open-child-at-root` (security-conformance.json)
- **Rust notes:** EXEC-G2
- **Implementation choice:** Right after 3a, a `proof_path[0]` without `issuer` refuses `GRANT_NOT_DELEGABLE` (`cleanroom-impl/rust/crates/sl-exec/src/chain.rs:144`).
- **Minimal patch:** In 3a, add: "`proof_path[0]` MUST be a root grant (`GRANT_NOT_DELEGABLE`)".

#### MEDIUM-7: The closure subject of a spent grant seal (`GRANT_CLOSED` vs `SEAL_SPENT`)
- **Spec:** `spec/SPEC-02-ledger-and-names.md §6.1` — "Durably write permanent `closure` entry to fenced journal ... BEFORE returning refusal". SPEC-06 6a: `GRANT_CLOSED`; 6d: `SEAL_SPENT`.
- **Gap:** The text does not say whether the closure keys the seal or the grant, which decides `GRANT_CLOSED` vs `SEAL_SPENT` on the next admission.
- **Vectors:** `GRANT_CLOSED` (refusal-coverage-matrix.json: closure `{subject_kind: grant}`, cause `SEAL_SPENT`); `trace-01-mail-offline-revoke` (trace)
- **Rust notes:** EXEC-G8
- **Implementation choice:** A revoked grant seal writes `ClosureSubject{subject_kind: "grant", subject_id: grant_id}` with cause `SEAL_SPENT`. A single-use evaluation without an invocation context refuses `SEAL_UNAVAILABLE` (`cleanroom-impl/rust/crates/sl-exec/src/revocation.rs:189`).
- **Minimal patch:** "The closure subject of a spent grant seal is the grant (`subject_kind = "grant"`); later admissions refuse `GRANT_CLOSED`."

#### MEDIUM-8: An unavailable holder manifest at Step 11d
- **Spec:** `profiles/PROFILE-mail-v1.md §4` — "binds this provider's exact `NamePin` for `("mail", <label>)` (`SERVICE_PROVIDER_UNBOUND` if missing or mismatched)". SPEC-06 Step 10d lists `MANIFEST_UNAVAILABLE` for `executor_ref`.
- **Gap:** For a concrete mail executor whose holder manifest is unavailable, the code could be `MANIFEST_UNAVAILABLE` or `SERVICE_PROVIDER_UNBOUND`.
- **Vectors:** `d8-g7-08-concrete-mail-missing-holder-manifest-refuse`, `d10-m7-mailbox-missing-executor-pin-refuse` (security-conformance.json)
- **Rust notes:** EXEC-G10
- **Implementation choice:** At 11d, `MANIFEST_UNAVAILABLE` maps to `SERVICE_PROVIDER_UNBOUND`, while `MANIFEST_MISMATCH` and `MANIFEST_ROLLBACK` keep their codes (`cleanroom-impl/rust/crates/sl-exec/src/binding.rs:155`).
- **Minimal patch:** "At Step 11d an unavailable holder manifest refuses `SERVICE_PROVIDER_UNBOUND`."

#### MEDIUM-9: Quota debit arguments that are non-integer, or kinds without a reserve formula
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §2.2 item 1` — "failing closed with `QUOTA_EXCEEDED` if the required argument is absent".
- **Gap:** Only an absent argument is covered. A malformed argument and a kind with no `registry/constraints.json` formula have no code.
- **Vectors:** `d16-mut-quota-non-integer-arg-fail-closed-refuse`, `d16-h10-seallink-cost-missing-max-cost-fail-closed-refuse`, `d16-mut-quota-tokens-missing-max-tokens-refuse`, `d16-mut-quota-coins-missing-amount-refuse` (security-conformance.json)
- **Rust notes:** EXEC-G11
- **Implementation choice:** A debit argument must be a canonical `uint64_str` or a `uint53`. Anything else, or a kind with no formula, refuses `QUOTA_EXCEEDED` (`cleanroom-impl/rust/crates/sl-exec/src/quota.rs:102`).
- **Minimal patch:** "...absent, non-integer, or bound to a quota kind without a registered reserve formula (`QUOTA_EXCEEDED`)."

#### MEDIUM-10: Session refusal-code mapping for open and per-use re-verification
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §5` — "Executor MUST run the complete `§4` backing-grant chain admission" (open). Item 2: "MUST re-run live `§4` backing-grant verification".
- **Gap:** §4 codes such as `WIRE_MEMBER` for a missing grant, or closures, seals and windows, conflict with the session-level `SESSION_INVALID`. The text does not say which propagate.
- **Vectors:** `d8-mk-2a-session-open-missing-grant` (SESSION_INVALID), `branch-bearer-session-grant-closed`, `d8-mk-2a-bearer-session-parent-na-exact-boundary`, `d15-bearer-session-parent-not-after-unix-exact-boundary`, `d16-mut-session-executor-ref-all-refusal-paths`, `d10-l1-bearer-class1-action-4000s-tip-stale` (security-conformance.json)
- **Rust notes:** EXEC-G16, EXEC-G17
- **Implementation choice:** Liveness failures in Steps 6–10c, and a missing backing grant or env, map to `SESSION_INVALID`. Observation, 10d binding, argument schema, constraints, config and quota keep their codes (`cleanroom-impl/rust/crates/sl-exec/src/session.rs:144`, `:416`).
- **Minimal patch:** Add a code-mapping table to §5 items 1–2.

#### MEDIUM-11: Unknown `actual_quota_usage` keys: Pass 0 or Pass 1
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §2.2 item 3` — "Pass 0 (structural 1-to-1 key pairing -> `WIRE_MEMBER`), Pass 1 (... out-of-range `actual_quota_usage`)".
- **Gap:** An unreserved metered key could be treated as structural (Pass 0) or as out of range (Pass 1).
- **Vectors:** `d10-l12-extra-actual-quota-usage-key-wire-member`, `d10-m2-mixed-defect-receipt-overrun-beats-wire-member` (security-conformance.json)
- **Rust notes:** EXEC-G24
- **Implementation choice:** Treated as structural, so Pass 0 refuses `WIRE_MEMBER`. Meter mismatch and own/row disagreement are Pass 2 (`cleanroom-impl/rust/crates/sl-exec/src/commit.rs:129`).
- **Minimal patch:** List "`actual_quota_usage` keys without a matching reservation" under Pass 0.

#### MEDIUM-12: The refusal code for an unusable `required_act` notary act
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 9` — "optional notary act (propagating `notary_log_ctx` -> `NOTARY_REQUIRED` / `LOG_COMPROMISED` / `LOG_ENTRY_REVOKED`)".
- **Gap:** The act's own wire, anchor and signer codes (SPEC-05 §5 item 3) compete with `NOTARY_REQUIRED`.
- **Vectors:** `d7-b04-required-act-junk-object-refuse`, `d7-b04-required-act-string-refuse`, `d7-b04-required-act-wrong-child-refuse`, `d7-b04-required-act-missing-notary-act-refuse` (NOTARY_REQUIRED), `d7-b04-revoked-notary-act-0x05-refuse` (CRED_REVOKED_FOR_CAUSE) (security-conformance.json)
- **Rust notes:** EXEC-G25
- **Implementation choice:** Under `required_act`, any failure of the act refuses `NOTARY_REQUIRED`, except that `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED` and `LOG_ENTRY_REVOKED` propagate (`cleanroom-impl/rust/crates/sl-exec/src/deps.rs:198`).
- **Minimal patch:** "Any failure of the presented act other than revocation or log status refuses `NOTARY_REQUIRED`."

#### MEDIUM-13: Step 6 type location, and the code for an expected-type mismatch
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 6` — "Registered `type` check (`SL-WIRE-010`, `registry/object-types.json`) -> `WIRE_TYPE`."
- **Gap:** A non-object `payload` has no locatable type. Literally that is `WIRE_TYPE`, but the vector expects `WIRE_MEMBER`. The step and code of a caller-expected type (RUNNERS `expected_type`) are not specified.
- **Vectors:** `branch-wire-payload-not-dict` (WIRE_MEMBER), `branch-wire-missing-type-with-signatures`, `branch-wire-bare-signatures-no-payload`, `branch-wire-expected-type-mismatch`, `d8-1b-agent-majority-commitment-forbidden-refuse` (WIRE_TYPE) (security-conformance.json)
- **Rust notes:** WIRE-G1, WIRE-G2
- **Implementation choice:** A root `type` wins. Otherwise a present non-object `payload` refuses `WIRE_MEMBER`, and otherwise `payload.type` is used. An expected-type mismatch refuses `WIRE_TYPE` right after the registered-type check (`cleanroom-impl/rust/crates/sl-wire/src/pipeline.rs:61`, `:115`).
- **Minimal patch:** Step 6: "Locate `type` at root, else at `payload.type`; a present non-object `payload` refuses `WIRE_MEMBER`; a missing, non-string, unregistered, or caller-unexpected `type` refuses `WIRE_TYPE`."

#### MEDIUM-14: Guardian approval signatures at wire Step 9b.4 vs SPEC-04 Pass 1
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.4` — "For any signed envelope (`signatures` or `guardian_approvals`), ... verify cryptographic signatures". SPEC-04 §3.3 item 4: "Pass 1 — All slot states before any signature or `0x0b` checks".
- **Gap:** If the wire step verifies approval signatures, an inactive slot that also has a bad signature refuses `WIRE_SIGNATURE` instead of `GUARDIAN_INACTIVE`. The scope "any signed envelope" (root only, or nested envelopes too) is unstated.
- **Vectors:** `branch-ward-unsorted-guardian-approvals` (WIRE_SIGNATURE from slot order), `WIRE_SIGNATURE` (refusal-coverage-matrix.json), `d16-mut-wire-fido2-payload-vs-policy-rpid-mismatch-refuse` (security-conformance.json)
- **Rust notes:** WIRE-G10
- **Implementation choice:** The wire step verifies only the root `signatures`, and for `guardian_approvals[]` it checks only slot order. Approval signatures are verified in Pass 2, and nested envelopes by their domain verifiers (`cleanroom-impl/rust/crates/sl-wire/src/passes.rs:336`).
- **Minimal patch:** 9b.4: "Verify the root `signatures`; for `guardian_approvals[]` check only ascending `slot` (signatures are SPEC-04 §3.3 Pass 2)."

#### MEDIUM-15: Precedence among SL-ORIG-016 violations in one object
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.2` items 1–3 give `WIRE_INTEGER`, `ORIGIN_UNVERIFIED` and `CHAIN_SCRIPT_UNSUPPORTED` with no order. SPEC-02 §3.1 also refuses `both_of_2` with `a == b`. §3.5 item 3 maps all invariants to "`CHAIN_SCRIPT_UNSUPPORTED`".
- **Gap:** With `disposer_pk == arbiter_pk`, both `ORIGIN_UNVERIFIED` and the 9b.6 `CHAIN_SCRIPT_UNSUPPORTED` apply. The fixture expects `ORIGIN_UNVERIFIED`.
- **Vectors:** `negative_guardian_consistency_fixtures` (`orig-disposer-equals-arbiter`, constraints-and-schemas.json)
- **Rust notes:** WIRE-G13
- **Implementation choice:** `check_guardian_consistency` runs in item order 1→2→3. On the full wire path, 9b.6 still runs first (`cleanroom-impl/rust/crates/sl-wire/src/guardian.rs:159`).
- **Minimal patch:** In §3.2, add: "Checks run in item order; the first failure wins (and before SPEC-01 9b.6 on the wire path)." Fix §3.5 item 3's blanket code.

#### MEDIUM-16: Failure codes of status-spine and roster records
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.5 item 4` — "While `roster_seal` is spent and `seallink-guardian-roster/1` is not presented (or fails verification ...), verifiers fail closed with `ORIGIN_STATUS_INCOMPLETE`." For the §2.1 item 6 spine table, `incomplete` covers "unauthorized issuer".
- **Gap:** A stranger-signed roster refuses `WIRE_SIGNATURE` in the vectors, contradicting "fails verification". Stranger-signed capacity and end records refuse `ORIGIN_STATUS_INCOMPLETE`, while `0x0b` and chain mismatches keep their own codes. The asymmetry is unstated.
- **Vectors:** `stranger-signed-roster-transition-rejected` (WIRE_SIGNATURE), `branch-roster-bad-prev-revision`, `d7-roster-0x0f-wrong-next-roster-script-refuse`, `stranger-signed-capacity-rejected`, `stranger-signed-end-record-rejected` (ORIGIN_STATUS_INCOMPLETE), `bnd-origin-capacity-record-issuer-0x0b-closed-refuse`, `d7-roster-0x0f-issuer-0x0b-compromised-refuse` (CRED_ISSUER_CLOSED), `d7-capacity-record-chain-mismatch-refuse` (CHAIN_MISMATCH), `disposer-rotation-forbids-retain-active` (CHAIN_SCRIPT_UNSUPPORTED) (security-conformance.json)
- **Rust notes:** ORIG-G2, ORIG-G3
- **Implementation choice:** Status records refuse `ORIGIN_STATUS_INCOMPLETE` except `CHAIN_MISMATCH` and `CRED_ISSUER_CLOSED`. Roster records keep wire, `CHAIN_MISMATCH`, SL-ORIG-016, `WIRE_SIGNATURE` and `CRED_ISSUER_CLOSED`, and refuse `ORIGIN_STATUS_INCOMPLETE` otherwise (`cleanroom-impl/rust/crates/sl-origin/src/engine.rs:461`, `cleanroom-impl/rust/crates/sl-origin/src/roster.rs:170`).
- **Minimal patch:** In §2.1 item 6 and §3.5 item 4, add a per-record code table, and replace "or fails verification" with "or fails a structural/chain check (signature failures refuse `WIRE_SIGNATURE`)".

#### MEDIUM-17: The code for an origin issuer that cannot be resolved
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §2.1 item 7` — "Verified against `issuer.role_policy` (`link.cred`) at `h_origin` ... (`CRED_ISSUER_CLOSED`)".
- **Gap:** No code is given for an issuer `NamePin` that does not resolve at `h_origin`.
- **Vectors:** `branch-origin-missing-issuer-name` (ORIGIN_UNVERIFIED), `stranger-signed-origin-rejected` (WIRE_SIGNATURE) (security-conformance.json)
- **Rust notes:** ORIG-G1
- **Implementation choice:** A resolution failure refuses `ORIGIN_UNVERIFIED`. A signature not made under `link.cred` refuses `WIRE_SIGNATURE`, and a `0x0b` break refuses `CRED_ISSUER_CLOSED` (`cleanroom-impl/rust/crates/sl-origin/src/engine.rs:195`).
- **Minimal patch:** In §2.1 item 7, add: "an issuer `NamePin` unresolvable at `h_origin` refuses `ORIGIN_UNVERIFIED`."

#### MEDIUM-18: `assert_binding_id` codes, and where `RECOVERY_FORBIDDEN` sits in Step 7b
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 7b` — "check in strict order: `ORIGIN_UNVERIFIED`, `ORIGIN_BINDING_INVALID`, `ORIGIN_STATUS_INCOMPLETE`, `SUBJECT_ENDED`, `GUARDIAN_TRANSFER_PENDING`, `GUARDIAN_TIME_BOUNDARY`". RUNNERS §4.4 lists `assert_binding_id` with no semantics.
- **Gap:** `RECOVERY_FORBIDDEN` does not appear in the 7b order. The vectors require it to win over `GUARDIAN_TRANSFER_PENDING`, and they assign distinct codes to superseded vs pending/cancelled assertions.
- **Vectors:** `d7-d01-recovery-burned-assert-wrong-binding-refuse`, `d8-r2g05-non-retroactive-0x10-before-t-stays-cancelled-after-t`, `d11-0x13-phase3-0x10-cancel-assert-b2-refuse` (RECOVERY_FORBIDDEN), `d11-0x13-assert-superseded-b1-refuse` (ORIGIN_BINDING_INVALID), `bnd-recovery-cancel-at-exact-deadline-not-cancelled-and-tip-eq-deadline-promotes` (security-conformance.json)
- **Rust notes:** ORIG-G20
- **Implementation choice:** A superseded id refuses `ORIGIN_BINDING_INVALID`. A pending or cancelled candidate, or any id while recovery is burned, refuses `RECOVERY_FORBIDDEN`. The check runs after the automaton and before admission state (`cleanroom-impl/rust/crates/sl-origin/src/status.rs:166`).
- **Minimal patch:** Insert `RECOVERY_FORBIDDEN` after `ORIGIN_BINDING_INVALID` in the 7b order, and define `assert_binding_id` in RUNNERS §4.4.

#### MEDIUM-19: `guardian_context.ward_name` mismatch: `ORIGIN_UNVERIFIED` or `GUARDIAN_QUORUM_UNMET`
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.3 item 2` — "`payload.guardian_context.origin_id` or `ward_name` mismatch -> `ORIGIN_UNVERIFIED`".
- **Gap:** The assent vector follows the text, but the statement vector expects `GUARDIAN_QUORUM_UNMET` for the same defect.
- **Vectors:** `branch-ward-gc-wrong-ward-name` (assent, ORIGIN_UNVERIFIED), `d13-c2-stmt-ward-identity-link-wrong-ward-name-refuse` (statement, GUARDIAN_QUORUM_UNMET) (security-conformance.json)
- **Rust notes:** ORIG-G29, IDEN-G12
- **Implementation choice:** `sl-origin` follows the text. `sl-identity` checks `ward_name == issuer.name` first, for statements only (`cleanroom-impl/rust/crates/sl-origin/src/approvals_impl.rs:30`, `cleanroom-impl/rust/crates/sl-identity/src/origin.rs:96`).
- **Minimal patch:** Change the statement vector to `ORIGIN_UNVERIFIED`, or add the statement exception to §3.3.

#### MEDIUM-20: Set-entry proof failures: schema `WIRE_MEMBER` vs per-kind semantic codes
- **Spec:** `spec/SPEC-01-wire-and-crypto.md §7 Step 8` — "ANY JSON Schema validation error ... maps unconditionally to `WIRE_MEMBER`". The per-kind `*EntryProof` schemas pin `head.set_kind` (`const`) and the exact step counts. SPEC-03 §5 item 2 gives `AUTH_KEY_UNPINNED` for auth only.
- **Gap:** Validating against the per-kind schemas refuses a wrong `set_kind` or an off-by-one depth with `WIRE_MEMBER`, but the vectors expect `MANIFEST_MISMATCH` or `AUTH_KEY_UNPINNED`. The mismatch and missing-pin codes for devices, certs and members are not stated.
- **Vectors:** `d15-cert-entry-proof-bad-head-refuse`, `d15-member-entry-proof-bad-head-refuse`, `d15-cert-entry-proof-19-steps-refuse`, `d15-member-entry-proof-33-steps-refuse` (MANIFEST_MISMATCH), `d13-c2-auth-proof-wrong-head-type-refuse`, `d13-c2-auth-proof-steps-over-16-refuse` (AUTH_KEY_UNPINNED), `d16-h07-set-entry-15-steps-wire-member`, `d13-c2-auth-proof-cross-set-device-entry-refuse` (WIRE_TYPE), `d13-h6-owner-command-missing-owner-manifest-refuse`, `d15-member-entry-proof-missing-pin-refuse` (security-conformance.json)
- **Rust notes:** IDEN-G1, IDEN-G2
- **Implementation choice:** The wrapper is closed. The head and entry go through the wire pipeline with expected types, and the proof is checked against the unified `SetEntryMerkleProof` (16..34 steps). `set_kind` and depth are semantic checks: `AUTH_KEY_UNPINNED` for auth, `MANIFEST_MISMATCH` for the others, and `DEVICE_UNAUTHORIZED` for a missing devices pin (`cleanroom-impl/rust/crates/sl-identity/src/sets.rs:86`, `:51`).
- **Minimal patch:** Drop `const` and the per-kind `minItems`/`maxItems` from the `*EntryProof` schemas, and add the per-kind code table to SPEC-03 §3.1.

#### MEDIUM-21: The position of the consistent observation in SPEC-03 verifiers
- **Spec:** `spec/SPEC-02-ledger-and-names.md §4` — "Every chain-dependent decision executes inside one consistent observation". SPEC-03 §5 and §6 never place it.
- **Gap:** The order of observation relative to wire, continuity, `network`/`genesis` and the time checks is unstated.
- **Vectors:** `d10-h2-statement-node-unreachable-chain-unhealthy`, `d10-h2-owner-command-node-unreachable-chain-unhealthy`, `owner-command-p256-high-s-refused` (WIRE_SIGNATURE first) (security-conformance.json)
- **Rust notes:** IDEN-G4
- **Implementation choice:** Wire first, then continuity (for auth and owner commands), then observation, then `network`/`genesis`, then time (`cleanroom-impl/rust/crates/sl-identity/src/util.rs:15`).
- **Minimal patch:** In SPEC-03 §5 item 1 and §6 item 1, add: "run the SPEC-02 §4 observation after wire validation and journal continuity, before `network`/`genesis`."

#### MEDIUM-22: Determining a statement's signer class (device vs `link.grant`)
- **Spec:** `spec/SPEC-03-identity-and-custody.md §3.1` (signer matrix) — "`link.grant` OR `sets.devices` (local own host ONLY)".
- **Gap:** A `bip340` device key looks like a 1-of-1 grant policy, and the text does not say how the claimed class is determined. The vectors fix `DEVICE_UNAUTHORIZED` in several shapes.
- **Vectors:** `d14-b06-statement-non-device-p256-alg-bypass-refuse`, `d14-b06-statement-privileged-root-rotate-device-refuse`, `d13-c2-statement-device-multisig-refuse` (security-conformance.json)
- **Rust notes:** IDEN-G5
- **Implementation choice:** A statement is device-signed iff a `device_proof` is presented or `signatures.policy.alg` is present. Otherwise the signer is `link.grant`, matched by exact policy (`WIRE_SIGNATURE`) (`cleanroom-impl/rust/crates/sl-identity/src/statement.rs:132`).
- **Minimal patch:** Add that sentence to SPEC-03 §3.1.

#### MEDIUM-23: `expires_at == issued_at` gives different codes for auth-challenge and auth-upgrade
- **Spec:** `spec/SPEC-03-identity-and-custody.md §5` — item 1: "verifies `issued_at <= now < expires_at` (`AUTH_CHALLENGE_EXPIRED`)"; item 4: "`TTL <= 120` refusing `AUTH_CHALLENGE_EXPIRED`".
- **Gap:** The two cases have the same structure, but the vectors expect `AUTH_CHALLENGE_EXPIRED` for the challenge and `AUTH_CHALLENGE_INVALID` for the upgrade.
- **Vectors:** `d7-bnd-auth-challenge-exp-eq-iat-refuse`, `bnd-auth-challenge-exp-eq-iat-refuse` (EXPIRED), `d7-bnd-auth-upgrade-exp-eq-iat-refuse` (INVALID), `d14-b11-auth-upgrade-ttl-over-120s-refuse` (security-conformance.json)
- **Rust notes:** IDEN-G6
- **Implementation choice:** Each object gets the code its vector expects. For the upgrade, the inverted window is refused first as a malformed issued-nonce window (`cleanroom-impl/rust/crates/sl-identity/src/auth.rs:285`).
- **Minimal patch:** "`expires_at <= issued_at` refuses `AUTH_CHALLENGE_INVALID` for both objects", and fix the challenge vectors (or the reverse).

#### MEDIUM-24: The preimage source for a hash-pinned `link.grant` that signs a statement
- **Spec:** `spec/SPEC-03-identity-and-custody.md §1.2` — "the presenter supplies the full `ThresholdPolicy` (inside the signed object's `issuer.role_policy` and/or `manifest.role_policies.<role>`)".
- **Gap:** A statement's `issuer` is a bare `NamePin`, so it has no `role_policy`. Where the preimage comes from, and therefore the code, is unstated.
- **Vectors:** `d14-h04-hash-pin-role-policy-collides-nostr-refuse` (NAME_VALUE_INVALID) (security-conformance.json)
- **Rust notes:** IDEN-G11
- **Implementation choice:** The preimage is the presented `signatures.policy` if its hash matches, else `owner_manifest.role_policies.grant`. The expanded keys enter SL-IDEN-003 disjointness before policy binding (`cleanroom-impl/rust/crates/sl-identity/src/statement.rs:230`).
- **Minimal patch:** In §1.2, add: "...or the presented `signatures.policy` itself, for signed objects whose issuer pin carries no `role_policy`."

#### MEDIUM-25: Contract assent policy and role mismatch codes
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.2 item 1` — "`signatures.policy` MUST strictly equal `party.signing_policy` (`SL-WIRE-013`)". §2.1 item 1: "verify `party.signing_policy` matches that name's `link.grant` policy" (no code given).
- **Gap:** SL-WIRE-013 implies `WIRE_SIGNATURE`, while the vectors expect `CONTRACT_ASSENT_INVALID`. The code for a `name_pin` / `link.grant` disagreement, including a mempool role rotation, is unstated.
- **Vectors:** `branch-contract-assents-invalid-member`, `d7-h32-autonomous-party-signing-policy-mismatch-refuse`, `d12-h5-assent-mempool-role-rotation-without-rbh-refuse` (security-conformance.json)
- **Rust notes:** CONT-G3, CONT-G7
- **Implementation choice:** A valid signature under the wrong policy, and any role-resolution or equality failure, refuse `CONTRACT_ASSENT_INVALID`. Self-inconsistent signatures refuse `WIRE_SIGNATURE`. `NAME_*`, `ORIGIN_*` and `CRED_ISSUER_CLOSED` propagate (`cleanroom-impl/rust/crates/sl-contracts/src/assent.rs:160`, `:185`).
- **Minimal patch:** Append "(`CONTRACT_ASSENT_INVALID` on mismatch or role-continuity failure)" to both sentences.

#### MEDIUM-26: Guardian approvals on a non-ward origin, and an emancipated ward party using an ordinary envelope
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §3.3` applies "While a subject is in `ward` status". SPEC-05 §2.1 item 1: ward parties omit "static `signing_policy`".
- **Gap:** The text is silent on approvals presented for an autonomous origin, and on a ward-mode party that has emancipated and signs an ordinary envelope. The vectors fix the codes and the precedence over the `name_pin` binding check.
- **Vectors:** `d13-mk-termination-guardian-approvals-for-autonomous-origin-refuse` (GUARDIAN_QUORUM_UNMET), `branch-assent-adult-missing-signing-policy`, `d14-b10-assent-origin-party-name-mismatch-refuse` (security-conformance.json)
- **Rust notes:** CONT-G4, CONT-G5
- **Implementation choice:** Approvals on a non-ward origin refuse `GUARDIAN_QUORUM_UNMET` before `ORIGIN_BINDING_INVALID`. An emancipated ward-mode party with an ordinary envelope refuses `CONTRACT_ASSENT_INVALID`, and while still a ward, `WARD_AUTONOMOUS_FORBIDDEN` (`cleanroom-impl/rust/crates/sl-contracts/src/assent.rs:105`, `:111`, `cleanroom-impl/rust/crates/sl-contracts/src/termination.rs:114`).
- **Minimal patch:** Add both rules, with their codes and order, to SPEC-04 §3.3 and SPEC-05 §2.2.

#### MEDIUM-27: Verdict chain link check
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §3 item 1` — "moderator-signed `seallink-verdict/1` chained via `ordinal` and `prev_verdict_id`".
- **Gap:** The text gives no code for a broken link and does not say whether an ordinal ≥ 2 verdict without a presented predecessor is verified.
- **Vectors:** `d7-obj-verdict-ordinal2-chained-admit`, `d7-obj-verdict-ordinal2-broken-chain-refuse` (security-conformance.json)
- **Rust notes:** CONT-G10
- **Implementation choice:** When `prev_verdict` is presented, the code checks `prev_verdict_id == id(prev)`, `ordinal + 1`, and the same contract, rules and moderator, else `CONTRACT_TERMS_MISMATCH`. Otherwise the verdict is verified standalone (`cleanroom-impl/rust/crates/sl-contracts/src/verdict.rs:41`).
- **Minimal patch:** "Verifiers presented with the predecessor MUST check the link (`CONTRACT_TERMS_MISMATCH`)."

#### MEDIUM-28: The code for a `machine_terms.config_sha256` mismatch
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §2.1 item 3` — "(b) any declared `machine_terms.config_sha256` equals `contract.config_sha256`, ... (`CONTRACT_TERMS_MISMATCH` on missing disclosure or mismatch)".
- **Gap:** The text gives `CONTRACT_TERMS_MISMATCH`, but the vector expects `CONTRACT_CONFIG_MISMATCH`.
- **Vectors:** `d8-r2-01-machine-clause-config-sha256-mismatch-refuse` (security-conformance.json)
- **Rust notes:** CONT-G11
- **Implementation choice:** Follows the vector: (b) refuses `CONTRACT_CONFIG_MISMATCH`, while (a) and (c) refuse `CONTRACT_TERMS_MISMATCH` (`cleanroom-impl/rust/crates/sl-contracts/src/clauses.rs:75`).
- **Minimal patch:** "(`CONTRACT_CONFIG_MISMATCH` for (b), `CONTRACT_TERMS_MISMATCH` otherwise)".

#### MEDIUM-29: A persisted framework closure takes precedence over framework presentation
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 8` — "presentation (`CONTRACT_NOT_PRESENTED`), ID recomputation (`CONTRACT_ID_MISMATCH`), persisted `contract`/`framework` closure (`SEAL_SPENT`)".
- **Gap:** When the journal closes `contract:<framework_id>` and the bundle omits the framework, the vector expects `SEAL_SPENT`, not `CONTRACT_NOT_PRESENTED`. That matches the Step 6d semantics, not the Step 8 order.
- **Vectors:** `d8-mk-framework-persisted-closure` (security-conformance.json)
- **Rust notes:** CONT-G15
- **Implementation choice:** Persisted closures keyed by the declared ids are checked as soon as those ids are known, before presentation (`cleanroom-impl/rust/crates/sl-contracts/src/binding.rs:117`).
- **Minimal patch:** In Step 8: "persisted closures of `grant.contract_id` and `contract.framework_id` (`SEAL_SPENT`) precede presentation of the framework".

#### MEDIUM-30: The code for an out-of-range `contract-ruling` clause index
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §5 item 1` — "every `idx` in `disclosed_clause_indices` satisfies `idx < len(contract_obj.clause_commitments)` (`CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`)".
- **Gap:** The text implies `CONTRACT_TERMS_MISMATCH`, but the vector expects `WIRE_INTEGER`.
- **Vectors:** `d16-h13-contract-ruling-clause-index-oob-refuse` (WIRE_INTEGER), `d16-h13-contract-ruling-contract-obj-mismatch-refuse` (CONTRACT_ID_MISMATCH) (security-conformance.json)
- **Rust notes:** LOGS-G4
- **Implementation choice:** Follows the vector (`cleanroom-impl/rust/crates/sl-logs/src/notary.rs:79`).
- **Minimal patch:** "(`CONTRACT_ID_MISMATCH` / `WIRE_INTEGER`)".

#### MEDIUM-31: Fraud-proof checkpoint binding vs the anchor code
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 4` — "failing closed `CRED_ANCHOR_MISSING` whenever a supplied `cp_*_txid` fails `0x14` anchor verification".
- **Gap:** A mutated checkpoint payload no longer matches its on-chain `0x14` commitment, which is literally an anchor failure. The vectors nevertheless expect `CHAIN_FRAME_INVALID`, from the static binding check.
- **Vectors:** `d16-mut-log-fraud-cp-genesis-outpoint-mismatch-refuse`, `d14-b13-fraud-cp-role-mismatch-refuse`, `d11-mut-fraud-auth-cp-log-id-mismatch` (CHAIN_FRAME_INVALID), `d11-mut-fraud-omission-unanchored-cp-anchor-missing` (CRED_ANCHOR_MISSING) (security-conformance.json)
- **Rust notes:** LOGS-G7
- **Implementation choice:** Static binding first (`CHAIN_FRAME_INVALID`), covering `log_id`, genesis outpoint, role, issuer, lineage and `log_id` recomputation. Anchors come after (`CRED_ANCHOR_MISSING`) (`cleanroom-impl/rust/crates/sl-logs/src/fraud.rs:95`).
- **Minimal patch:** "Checkpoints are first bound statically to `(log_id, genesis_seal_outpoint, role)` (`CHAIN_FRAME_INVALID`), then anchored (`CRED_ANCHOR_MISSING`)."

#### MEDIUM-32: `prev_checkpoint_id` at `seq == max_seq + 1` against the persisted head
- **Spec:** `spec/SPEC-05-contracts-and-credentials.md §6 item 2` — "until reaching `ex_head` [checking `!ex_head.terminal`, exact `ex_head.next_log_outpoint`, `ex_head.checkpoint_id`, and `compile(ex_head.next_log_policy)`]".
- **Gap:** `prev_checkpoint_id = object_id(cp_{seq-1}.payload)` is normative. The `ex_head` check list omits the comparison with the persisted `checkpoint_object_id`, and no code is given for it.
- **Vectors:** `d12-mut-cp-seq-plus1-mismatched-ex-head-refuse` (security-conformance.json)
- **Rust notes:** LOGS-G3
- **Implementation choice:** At `seq == max_seq + 1`, requires `prev_checkpoint_id == ex_head.checkpoint_object_id` and a walk length of `seq - max_seq - 1` (`CHAIN_FRAME_INVALID`) (`cleanroom-impl/rust/crates/sl-logs/src/checkpoint.rs:331`).
- **Minimal patch:** Add "`ex_head.checkpoint_object_id == prev_checkpoint_id` when `seq == max_seq + 1`" to the bracket list.

#### MEDIUM-33: Gatekeeper mapping of nested refusals
- **Spec:** `profiles/PROFILE-artifact-v1.md §2 item 3` — "propagating `LOG_COMPROMISED` and `CRED_ISSUER_CLOSED` unconditionally, and refusing `ARTIFACT_POLICY_DENIED` on active `LOG_ENTRY_REVOKED`".
- **Gap:** The mapping of every other nested code is unstated, for example a stale heartbeat, `0x05`, a closed notary act, `CHAIN_MISMATCH`, or an unanchored proof.
- **Vectors:** `d11-mut-ticket-absent-notary-stale-heartbeat-denied`, `d11-mut-ticket-revocable-notary-0x05-policy-denied`, `d12-mut-ticket-notary-act-journal-closed-denied`, `d11-mut-ticket-release-revoked-policy-denied`, `d12-mut-ticket-notary-wrong-genesis-chain-mismatch` (security-conformance.json)
- **Rust notes:** LOGS-G9
- **Implementation choice:** `LOG_COMPROMISED`, `CRED_ISSUER_CLOSED`, `CHAIN_MISMATCH` and `JOURNAL_*` propagate. `LOG_ENTRY_REVOKED`, `CRED_REVOKED_FOR_CAUSE`, `SEAL_SPENT` and `CRED_WINDOW_CLOSED` map to `ARTIFACT_POLICY_DENIED`, and everything else to `TICKET_PROOF_INVALID` (`cleanroom-impl/rust/crates/sl-logs/src/ticket.rs:43`).
- **Minimal patch:** Add this mapping table to PROFILE-artifact §2.

#### MEDIUM-34: The rebound-pin rule for `name`-mode credential subjects
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6.1 item 4` — "Every entrypoint resolving a name that carries a cancelled or resolved `0x13` ... MUST pass the subject's `origin_bundle` ... (`ORIGIN_BINDING_INVALID` if superseded)".
- **Gap:** The verdict is fixed: a superseded pin must refuse. But SPEC-05 §4.2 step 5 never routes `name` subjects through that gate. At `h_anchor == h_13`, the §6.1 delay window would yield `RECOVERY_FORBIDDEN`, and the vector's `ORIGIN_BINDING_INVALID` arises only because its bundle lacks `name_binding`.
- **Vectors:** `d12-mut-rebound-pin-superseded-b1-cred-refuse`, `d13-mk-rebound-pin-at-exact-h13-boundary-refuse` (security-conformance.json)
- **Rust notes:** LOGS-G12
- **Implementation choice:** A `name` subject is resolved at `h_anchor` (the tip for `revocable`) and passed, with any bundle, to the full origin gate (`cleanroom-impl/rust/crates/sl-logs/src/record.rs:164`).
- **Minimal patch:** In SPEC-05 §4.2 step 5, add: "a `name_pin` whose registration carries an owner-authored `0x13` at `h_13 <= h_anchor` refuses `ORIGIN_BINDING_INVALID`". Fix the bundle in the boundary vector.

#### MEDIUM-35: Federation disclosure: first-failure order and contract-check codes
- **Spec:** `spec/SPEC-07-services-and-portability.md §3` — "full `contract_id` / `framework_id` verification ... -> `CONTRACT_NOT_PRESENTED` / `CONTRACT_ID_MISMATCH` / `SEAL_SPENT` / `GRANT_WINDOW_CLOSED` / `CONTRACT_TERMS_MISMATCH`". The section lists requirements but gives no order.
- **Gap:** The vectors fix a total order: pins before the journal requirement, window before peer trust, anchor before quotas. They also expect `FEDERATION_POLICY_DENIED` for a missing contract and for a closed contract window, contradicting the listed codes.
- **Vectors:** `d8-mk-2a-federation-wrong-network`, `d9-b3-core-only-federation-action-unsupported`, `d15-federation-grant-not-after-unix-refuse`, `d14-h08-federation-missing-issuance-txid-refuse`, `d13-mk-federation-grant-issuer-0x0b-compromised-refuse`, `d10-l1-federation-ward-pii-deferred-refuse`, `d16-mut-federation-missing-contract-refuse`, `d16-mut-federation-missing-framework-contract-refuse`, `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` (security-conformance.json)
- **Rust notes:** SERV-G2, SERV-G9
- **Implementation choice:** A fixed order from the module gate through to the nonce entry. The contract check runs after the anchor and seal, with missing or closed-window cases refusing `FEDERATION_POLICY_DENIED` (`cleanroom-impl/rust/crates/sl-services/src/federation.rs:45`, `:273`).
- **Minimal patch:** Add a numbered first-failure order to SPEC-07 §3, as SPEC-06 §4 has, and align the contract codes with the vectors (or the reverse).

#### MEDIUM-36: Issuance anchor at `A == R`: `CHAIN_RECENCY_INVALID` or `CHAIN_FRAME_INVALID`
- **Spec:** `spec/SPEC-02-ledger-and-names.md §4 item 4` — "anchor height `A` MUST satisfy `R < A <= R + K` (... else `CHAIN_RECENCY_INVALID`)".
- **Gap:** The invocation vector follows the text, but the federation vector expects `CHAIN_FRAME_INVALID` for the same condition.
- **Vectors:** `bnd-grant-recency-a-eq-r-refuse` (CHAIN_RECENCY_INVALID), `d16-bnd-federation-recent-block-eq-anchor-height-refuse` (CHAIN_FRAME_INVALID), `d12-mut-fed-missing-recent-block-recency-invalid` (security-conformance.json)
- **Rust notes:** SERV-G10
- **Implementation choice:** Only the federation path uses `CHAIN_FRAME_INVALID` for `A <= R` (`cleanroom-impl/rust/crates/sl-services/src/anchor.rs:90`).
- **Minimal patch:** Use `CHAIN_RECENCY_INVALID` everywhere and fix the federation vector.

#### MEDIUM-37: Migration refusal-code mapping
- **Spec:** `spec/SPEC-07-services-and-portability.md §2.2 step 4` — "fail closed (`SERVICE_PROVIDER_UNBOUND` if holder's manifest does not pin `dest_executor`, `SERVICE_MIGRATION_INVALID` otherwise)".
- **Gap:** Taken literally, everything else collapses into `SERVICE_MIGRATION_INVALID`, but the vectors let many inner codes propagate.
- **Vectors:** `stranger-signed-migration-rejected` (WIRE_SIGNATURE), `branch-mig-chain-mismatch`, `branch-mig-missing-source-name`, `branch-mig-missing-source-manifest`, `d7-6b-migration-origin-holder-missing-bundle-refuse`, `d8-mk-2a-migration-holder-manifest-rollback` (propagate), `branch-mig-source-no-receipt-key`, `d7-6b-migration-bad-holder-assent-refuse`, `d10-l1-migration-bad-predecessor-script-policy-refuse` (SERVICE_MIGRATION_INVALID) (security-conformance.json)
- **Rust notes:** SERV-G12
- **Implementation choice:** Observation, resolution, manifest, origin, journal and source-signature refusals propagate. Failures inside the four proofs, and a missing `service.receipt_key`, collapse to `SERVICE_MIGRATION_INVALID` (`cleanroom-impl/rust/crates/sl-services/src/migration.rs:164`).
- **Minimal patch:** List in §2.2 which codes propagate and which collapse.

#### MEDIUM-38: Seal evaluator check order: node health, and spend vs creation depth
- **Spec:** `spec/SPEC-02-ledger-and-names.md §6.1` (row 3) — "Creation tx unknown, unconfirmed, depth `< effective_depth`, script mismatches `ScriptPolicy`, or node read inconclusive. | `unavailable` | ... | `SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_SCRIPT_UNSUPPORTED`)".
- **Gap:** An unreachable node is literally "inconclusive" (`SEAL_UNAVAILABLE`), but the vectors expect `CHAIN_UNHEALTHY` before the seal is parsed. A depth shortfall has three possible codes. The text does not say whether a witnessed spend beats a shallow creation depth.
- **Vectors:** `d10-h2-evaluate-seal-node-unreachable-chain-unhealthy`, `d10-h2-evaluate-single-use-seal-node-unreachable-chain-unhealthy`, `branch-seal-depth-insufficient` (SEAL_UNAVAILABLE), `bnd-seal-depth-exact-required-admit` (security-conformance.json)
- **Rust notes:** CHAIN-G3, CHAIN-G12
- **Implementation choice:** Node health first (`CHAIN_UNHEALTHY`). A depth shortfall refuses `SEAL_UNAVAILABLE`. A witnessed spend of a confirmed, script-matching output is `revoked` regardless of depth (`cleanroom-impl/rust/crates/sl-chain/src/observe.rs:113`, `cleanroom-impl/rust/crates/sl-chain/src/seal.rs:123`).
- **Minimal patch:** In §6.1, add: "Seal evaluation first requires a healthy reading node (`CHAIN_UNHEALTHY`); a spend is evaluated before creation depth; a depth shortfall refuses `SEAL_UNAVAILABLE`."

#### MEDIUM-39: Codes for name-script and value defects by position (target, historical, mempool, over 520 B)
- **Spec:** `spec/SPEC-02-ledger-and-names.md §3.2 item 1` — "MUST refuse (`CHAIN_SCRIPT_UNSUPPORTED` or `NAME_HISTORY_UNAVAILABLE`)". SPEC-03 §1.2: "unparseable historical updates fail closed with `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_VALUE_INVALID`".
- **Gap:** The two specs give different codes for historical defects. A consensus-valid 521..1023-byte value is a SealLink value defect but fails the push grammar. A malformed owner-authored mempool update has no code beyond `unparseable: true`.
- **Vectors:** `d7-resolve-name-target-update-unsupported-script-refuse`, `branch-name-bad-hex-script` (CHAIN_SCRIPT_UNSUPPORTED), `d8-mk-resolve-name-corrupt-hist-script` (NAME_HISTORY_UNAVAILABLE), `branch-name-value-over-520b` (NAME_VALUE_INVALID), `d7-a05-mempool-bad-script-refuse`, `d7-a05-mempool-bad-value-refuse` (security-conformance.json)
- **Rust notes:** CHAIN-G4, CHAIN-G7, CHAIN-G11
- **Implementation choice:** A defect in the target update refuses `CHAIN_SCRIPT_UNSUPPORTED`, and one in a historical update refuses `NAME_HISTORY_UNAVAILABLE`. A 521..1023-byte `OP_PUSHDATA2` value refuses `NAME_VALUE_INVALID`. Owner-authored mempool updates are parsed as targets (`cleanroom-impl/rust/crates/sl-chain/src/names.rs:183`, `:323`, `cleanroom-impl/rust/crates/sl-chain/src/role.rs:56`).
- **Minimal patch:** In SPEC-02 §3.2, add a position-to-code table and align SPEC-03 §1.2.

#### MEDIUM-40: The code for an absent `link.<role>`
- **Spec:** `spec/SPEC-03-identity-and-custody.md §1.2` — "Rotating or removing `link.grant` closes active grants (`NAME_ROLE_CHANGED`)".
- **Gap:** A role that was never present is neither rotated nor removed, so it has no code. The vector expects `NAME_ROLE_CHANGED`.
- **Vectors:** `branch-role-missing-entry` (security-conformance.json)
- **Rust notes:** CHAIN-G10
- **Implementation choice:** An absent role refuses `NAME_ROLE_CHANGED` (`cleanroom-impl/rust/crates/sl-chain/src/role.rs:131`).
- **Minimal patch:** "Resolving a role absent from the current value refuses `NAME_ROLE_CHANGED`."

#### MEDIUM-41: Malformed key strings in a `ScriptPolicy` that has not passed Step 8
- **Spec:** `spec/SPEC-02-ledger-and-names.md §3.1` — "All compressed secp256k1 keys MUST be valid points on the curve (`WIRE_KEY` otherwise)". §3.2 item 2: "Mismatch or unknown template MUST refuse with `CHAIN_SCRIPT_UNSUPPORTED`".
- **Gap:** Policies supplied through ChainView or runner inputs skip schema patterns. A key such as `"00"` could therefore be refused `WIRE_KEY` or `CHAIN_SCRIPT_UNSUPPORTED`.
- **Vectors:** `branch-name-bad-expected-owner-policy`, `branch-seal-unsupported-script`, `d14-b03-origin-off-curve-disposer-pk-wire-key` (security-conformance.json)
- **Rust notes:** SL-LEDGER-G7
- **Implementation choice:** Structure checks, including the `^0[23][0-9a-f]{64}$` pattern, refuse `CHAIN_SCRIPT_UNSUPPORTED`. Then the on-curve check refuses `WIRE_KEY`, then order, threshold and x-coordinate rules refuse `CHAIN_SCRIPT_UNSUPPORTED` (`cleanroom-impl/rust/crates/sl-ledger/src/keys.rs:19`).
- **Minimal patch:** State this three-stage order in SPEC-02 §3.1.

### 4.5 LOW

#### LOW-1: The runner `journal` snapshot object is unspecified
- **Spec:** `vectors/RUNNERS.md §4.6` (`continuity`) — "Calls `FencedJournal.from_dict(journal).check_continuity()`". No document defines the members.
- **Gap:** About 520 `journal` inputs use `pos`, `witness_pos`, `witness_journal_id`, `witness_readable`, `write_token_active`, seeded indices, `initial_entries`, and five closure-key spellings with `cause` or `reason`.
- **Vectors:** `branch-continuity-witness-journal-id-mismatch`, `branch-continuity-pos-gap`, `d10-m15-federation-corrupt-journal-lost` (security-conformance.json); `JOURNAL_FENCED` (refusal-coverage-matrix.json)
- **Rust notes:** JOURNAL-G1
- **Implementation choice:** `FencedJournal::from_value` reads these members with documented defaults and infers closure subjects from the key form (`cleanroom-impl/rust/crates/sl-journal/src/journal.rs:141`).
- **Minimal patch:** Add a `JournalSnapshot` `$defs` entry to `schemas/runner-contract.schema.json`.

#### LOW-2: The string encoding of quota accounts and balances
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §2.2 item 1` — "`own` account keyed by `(account="own", grant_id=child_grant_id, quota_kind, resource, unit, window, bucket_id)`".
- **Gap:** The tuple is specified, but the exported or persisted string keys used by `quotas_used`, `quota_watermarks`, `check_balances` and trace-03 `expected_settled_balances` are not. Trace-03 also omits `bucket_id`.
- **Vectors:** `accept-sibling-rows-isolated-accounting-and-replay` (security-conformance.json); `QUOTA_EXCEEDED`, `QUOTA_CLOCK_REGRESSION` (refusal-coverage-matrix.json); `trace-03-delegation-pool-single-use` `step_c_confirmed_execute.expected_settled_balances` (trace)
- **Rust notes:** JOURNAL-G4, CONF-TR-G7
- **Implementation choice:** Balances use `(scope, qkey, bucket_id)` with scope `own:<g>`, `row:<g>:<ord>` or `session:<id>` and `qkey = kind|resource|unit|window`. Trace keys are summed over buckets (`cleanroom-impl/rust/crates/sl-journal/src/state.rs:153`, `cleanroom-impl/rust/crates/sl-conform/src/traces/trace03.rs:82`).
- **Minimal patch:** Define the canonical string keys in SPEC-06 §6 item 6, and include `bucket_id` in trace-03.

#### LOW-3: `wire_raw` / `raw_wire` size overrides and the object-input path
- **Spec:** `vectors/RUNNERS.md §4.1` — "Calls `verify_wire_bytes(bytes.fromhex(raw_hex), max_bytes_override=max_bytes)`", and "If `object`: `_verify_object_wire(object, expected_type=...)`".
- **Gap:** The contract does not say whether `max_bytes` replaces the Step 1 or the Step 7 ceiling. Only Step 1 yields the matrix's `WIRE_SIZE` for a typeless input. `_verify_object_wire` is also undefined.
- **Vectors:** `WIRE_SIZE` (refusal-coverage-matrix.json, `max_bytes: 16`); `branch-wire-non-dict-object` (security-conformance.json)
- **Rust notes:** CORE-G5, CORE-G6
- **Implementation choice:** The override sets the Step 1 ceiling. An object input runs `check_value`: non-object → `WIRE_JSON`, depth → `WIRE_SIZE`, `null` → `WIRE_VALUE`, number → `WIRE_NUMBER`, string → `WIRE_STRING`, and then JCS bytes go through Steps 6+ (`cleanroom-impl/rust/crates/sl-core/src/json.rs:82`, `cleanroom-impl/rust/crates/sl-wire/src/pipeline.rs:95`).
- **Minimal patch:** In RUNNERS §4.1, add: "`max_bytes` replaces the Step 1 ceiling; `_verify_object_wire(o)` = `verify_wire_bytes(JCS(o))` with a non-object `o` refusing `WIRE_JSON`."

#### LOW-4: The context of the `GRANT_TEXT_FORBIDDEN` semantic fixture
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §1.5` — "Any mechanical effect executor (`mail/*`, `agent/tool`, `agent/session`, wallets, locks, name updaters, blob stores) MUST refuse any grant containing `terms_text`".
- **Gap:** The rule is per executor, at Step 11c, but the fixture is a bare grant with no executor or invocation.
- **Vectors:** `negative_semantic_fixtures` (`grant-terms-text-on-mechanical-mail`, constraints-and-schemas.json)
- **Rust notes:** WIRE-G12
- **Implementation choice:** The fixture runs the wire pipeline, then `check_text_ban` against the grant's own capability actions (`cleanroom-impl/rust/crates/sl-wire/src/grant.rs:15`).
- **Minimal patch:** State in the fixture file: "semantic fixtures run wire + SPEC-06 Step 11c against the grant's capability actions".

#### LOW-5: Pass/return conventions for matrix cases, direct suites and primitive runners
- **Spec:** `vectors/RUNNERS.md §4` (return convention) defines outcomes only for the matrix and security suites. §4.1 says "error string is refusal code" for `script_parse` / `opreturn_decode`.
- **Gap:** Matrix cases have no `id`. The spec does not say what passing a direct suite means, which metadata members of direct suites are assertions, what `jcs_positive` "VALID" means (it holds only for Steps 1–5, since the inputs are untyped), or what verdict a successful parse returns.
- **Vectors:** all 90 cases of refusal-coverage-matrix.json; `jcs_positive`, `artifact_and_log_primitives.rules`, `clause_commitment.rule` (wire-jcs-and-hashes.json); `cpfp_anchor.rule` (ledger-scripts-and-opreturn.json); `CHAIN_SCRIPT_UNSUPPORTED`, `CHAIN_FRAME_INVALID` (refusal-coverage-matrix.json)
- **Rust notes:** CONF-G1, CONF-G3, CONF-W2, CONF-W3, CONF-W4
- **Implementation choice:** A matrix case is identified by its `code`. A direct suite passes iff every top-level section reports at least one check and all checks pass. Rule ids must be cited in the spec text. `VALID` means Steps 1–5 plus a round-trip. A successful parse returns `ADMIT` (`cleanroom-impl/rust/crates/sl-conform/src/case.rs:51`, `cleanroom-impl/rust/crates/sl-conform/src/direct/mod.rs:4`, `cleanroom-impl/rust/crates/sl-conform/src/direct/wire_suite.rs:52`, `:133`, `cleanroom-impl/rust/crates/sl-conform/src/runners/ledger.rs:23`).
- **Minimal patch:** In RUNNERS §1 and §4, add a per-suite assertion map, plus "A matrix case is identified by its `code`" and "primitive runners return `ADMIT` on success".

#### LOW-6: Whether `inputs.chain` must be a valid `ChainViewSnapshot`
- **Spec:** `vectors/RUNNERS.md` header — "ChainView ABI Schema: `conformance/schemas/chainview.schema.json`". The runner tables list `chain` as required without saying it must validate.
- **Gap:** 30 REFUSE cases carry a schema-invalid `chain` and expect a domain code. A harness that validates up front would refuse them with a different code.
- **Vectors:** `CRED_ANCHOR_MISSING`, `SEAL_UNAVAILABLE` (refusal-coverage-matrix.json); `d10-h1-omitted-txindex-refuse`, `d10-h1-omitted-observation-bracket-refuse`, `branch-mig-no-chain` (security-conformance.json)
- **Rust notes:** CONF-G5
- **Implementation choice:** Inputs pass through verbatim, and each consumer refuses with its own code (`cleanroom-impl/rust/crates/sl-conform/src/case.rs:58`).
- **Minimal patch:** In RUNNERS §2, add: "`chain` is not schema-validated by the harness; malformed members are refused by the consuming check with its own code."

#### LOW-7: `cpfp_anchor.regtest_evidence_dir` points into a tree that is not a normative input
- **Spec:** `vectors/RUNNERS.md` names `conformance/schemas/chainview.schema.json` as the only `conformance/` input.
- **Gap:** The member points to out-of-band evidence and cannot be checked by a vector-only verifier.
- **Vectors:** `cpfp_anchor.regtest_evidence_dir` (ledger-scripts-and-opreturn.json)
- **Rust notes:** CONF-W1
- **Implementation choice:** Only the path's form is checked: relative, non-empty and free of `..` (`cleanroom-impl/rust/crates/sl-conform/src/direct/ledger_suite.rs:175`).
- **Minimal patch:** Move the member under a `$comment`, or mark it informative in RUNNERS §1.

#### LOW-8: Migration `mode` values in RUNNERS differ from SPEC-07
- **Spec:** `vectors/RUNNERS.md §2` — "`mode` | `"activate"` (`"fence"` \| `"activate"`)". SPEC-07 §2: "staging (`mode = "stage"`) from activation (`mode = "activate"`, normative default)".
- **Gap:** A harness that validates against RUNNERS rejects `"stage"`, which six cases use.
- **Vectors:** `d8-2a-migration-stage-zero-writes-admit`, `d8-mk-2a-migration-unknown-mode-refuse` (security-conformance.json)
- **Rust notes:** CONF-G2, SERV-G8
- **Implementation choice:** The harness passes `mode` verbatim. The runner accepts `stage` and `activate`, and any other value refuses `SERVICE_MIGRATION_INVALID` (`cleanroom-impl/rust/crates/sl-conform/src/config.rs:61`, `cleanroom-impl/rust/crates/sl-services/src/migration.rs:77`).
- **Minimal patch:** In RUNNERS §2, replace the values with `"stage"` \| `"activate"`.

#### LOW-9: Journal runner simulations: `journal_cas_fence`, partial witness heads, and `name_resolve` journal effects
- **Spec:** `vectors/RUNNERS.md §4.6` (`journal_cas_fence`) — "Simulates two replicas sharing an external CAS witness where Replica B bumps `active_write_token = 2`". `replay_journal_tamper` lists `witness_commitment` and `witness_pos` as independent inputs.
- **Gap:** The contract does not specify the entries appended before and after fencing, whether a single witness member is supplied alone, or which durable writes `name_resolve` makes when it is given a `journal`.
- **Vectors:** `d8-g7-11-concurrent-writer-cas-fenced-journal-fenced`, `d8-g7-11-replay-without-witness-fails-closed-journal-lost`, `bnd-manifest-seq-eq-prev-same-sha-admit` (security-conformance.json)
- **Rust notes:** CONF-CJ-G1, CONF-CJ-G3, CONF-CJ-G4
- **Implementation choice:** A appends a `nonce` entry, B fences with `recovery`, and A's next append is the outcome. A witness head exists only when both members are present. `name_resolve` journals role retirements and new manifest heads (`cleanroom-impl/rust/crates/sl-conform/src/runners/journal.rs:87`, `:73`, `cleanroom-impl/rust/crates/sl-conform/src/runners/chain.rs:140`).
- **Minimal patch:** Specify these three behaviours in RUNNERS §4.2 and §4.6.

#### LOW-10: `multi_step_journal` step configuration, deltas and `replay_restart`
- **Spec:** `vectors/RUNNERS.md §4.6` (`multi_step_journal`) — "asserting per-step `(want_verdict, want_refusal)` and entry/closure deltas".
- **Gap:** The contract does not define step members, how case-level overrides apply, what each delta counts, or what `replay_restart` must reproduce. The snapshot-seeded `auth_nonces` are not carried by any entry.
- **Vectors:** `d14-b11-auth-upgrade-firstupdate-exact-depth-and-nonce-replay`, `d10-m1-two-anchor-cred-cutoff-scoped-and-idempotent-closure`, `d14-h05-journaled-guardian-slot-reappointment-admit` (security-conformance.json)
- **Rust notes:** CONF-MS-G1, CONF-MS-G2, CONF-MS-G4
- **Implementation choice:** Defaults apply first, then case-level inputs, then the step's own inputs. `entries_delta` is the change in `pos`. `closures_delta` counts new keys only, so in-place tightening counts 0. Replay must reproduce pos, commitment, quotas, receipts and reservations (`cleanroom-impl/rust/crates/sl-conform/src/runners/multistep.rs:24`, `:25`, `:322`).
- **Minimal patch:** Define these rules in RUNNERS §4.6.

#### LOW-11: Trace executor contract: assertions, bundles, sub-trace scope, refused receipts and stage heights
- **Spec:** `vectors/RUNNERS.md §1` gives one line of scope per trace. No trace format is specified.
- **Gap:** The traces mix fixtures, journal writes, receipts and `expected_*` blocks. They never name presentation or origin bundles, the chain state or journal of each sub-trace, the step-3 entry point in trace-01, or the evaluation height of each stage in trace-02.
- **Vectors:** `trace-01-mail-offline-revoke`, `trace-02-guardian-succession-assent`, `trace-03-delegation-pool-single-use`, `trace-04-agent-guardian-intake` (traces)
- **Rust notes:** CONF-TR-G1, CONF-TR-G3, CONF-TR-G4, CONF-TR-G8, CONF-TR-G9
- **Implementation choice:** One check per asserted field, with bundles assembled from fixtures and each sub-trace starting fresh. Refused receipts are verified standalone and never journaled. Each stage is evaluated at its tx height (`cleanroom-impl/rust/crates/sl-conform/src/traces/util.rs:4`, `cleanroom-impl/rust/crates/sl-conform/src/traces/trace02.rs:11`, `cleanroom-impl/rust/crates/sl-conform/src/traces/trace03.rs:7`, `cleanroom-impl/rust/crates/sl-conform/src/traces/trace01.rs:158`, `cleanroom-impl/rust/crates/sl-conform/src/traces/trace02.rs:203`).
- **Minimal patch:** Add a per-trace stage table to RUNNERS §1 naming the entry point, bundle, chain state, journal and asserted members of each block.

#### LOW-12: `chain_patch` semantics
- **Spec:** None. `chain_patch` and `confirm_use_tx_patch` are partial `ChainViewSnapshot` objects in the traces.
- **Gap:** The merge semantics and the scope of a patch (cumulative or per step) are undefined.
- **Vectors:** `trace-01-mail-offline-revoke` (steps 2–4), `trace-03-delegation-pool-single-use` (`step_f_new_nonce_replay`), `trace-04-agent-guardian-intake` (step 3) (traces)
- **Rust notes:** CONF-TR-G2
- **Implementation choice:** An RFC 7396 merge patch, applied cumulatively (`cleanroom-impl/rust/crates/sl-conform/src/traces/util.rs:103`).
- **Minimal patch:** In RUNNERS §1, add: "`chain_patch` is an RFC 7396 merge patch applied to the current chain state before the step."

#### LOW-13: The members of trace-03 `r85_aggregate_budget`
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §3 item 3` defines a pass/fail R8.5 check. trace-03 asserts `computed_totals`, `pool_max_*` and `passed`.
- **Gap:** These members are not defined, and the spec exposes no R8.5 demand map.
- **Vectors:** `trace-03-delegation-pool-single-use` `r85_aggregate_budget` (trace)
- **Rust notes:** CONF-TR-G5
- **Implementation choice:** The harness computes `Σ rows·cap` from `delegate.groups`. `passed` equals `check_pool_budget(parent).is_ok()` (`cleanroom-impl/rust/crates/sl-conform/src/traces/trace03.rs:64`).
- **Minimal patch:** Define the members in trace-03.

#### LOW-14: `expected_active_recovery_seal` has no counterpart in the status result
- **Spec:** `spec/SPEC-04-origin-and-guardianship.md §6` — "preserves the continued `recovery_seal` at `(T_rec, next_recovery_vout)`". `OriginStatus` does not report it.
- **Gap:** Trace-02 asserts a value that the verifier has no defined way to output.
- **Vectors:** `trace-02-guardian-succession-assent` `name_recovery_positive_traces.branch_a` / `branch_b` (trace)
- **Rust notes:** CONF-TR-G6
- **Implementation choice:** The harness walks confirmed `0x0c` spends from `origin.name_recovery.recovery_seal` and checks the compiled `next_recovery_policy` (`cleanroom-impl/rust/crates/sl-conform/src/traces/trace02.rs:382`).
- **Minimal patch:** Add the continued recovery seal to the SPEC-04 status result.

#### LOW-15: Executor runner inputs: witness, token and race injection, 2PC/commit-edge verdicts, session journal default, bearer tokens
- **Spec:** `vectors/RUNNERS.md §4` — "each sub-step asserts its own `(want_verdict, want_refusal)` and the top-level verdict is `"ADMIT"` iff all sub-steps and post-conditions pass".
- **Gap:** The shapes of `external_witness`, `write_token` and `write_race` are undefined, and so is the code of an injected host error. The `two_phase_commit` / `commit_edge` vectors expect the first non-ADMIT outcome (for example `UNCERTAIN`), which contradicts the "ADMIT iff" rule. The `commit_edge` order, the absent session `journal`, and step-supplied `bearer_token`s are also unspecified.
- **Vectors:** `d8-mk-append-journal-fenced`, `d8-mk-write-race-value-error-wire-size`, `d7-r1a-retry-while-unsettled-returns-uncertain`, `d9-b2-uncertain-idempotent-retry-conflict-and-reconcile`, `d13-h3-session-open-mail-send-missing-required-quota-refuse`, `d10-m16-bearer-non-64hex-token-refuse` (security-conformance.json)
- **Rust notes:** CONF-EX-G1, CONF-EX-G2, CONF-EX-G3, CONF-EX-G4, CONF-EX-G5, EXEC-G14
- **Implementation choice:** `external_witness = {journal_id, pos, commitment, active_write_token}`. A host error maps to `WIRE_SIZE`. The verdict is the first non-ADMIT outcome. A documented `commit_edge` order is used. An absent journal means a fresh one. A step's `bearer_token` replaces the CSPRNG token and must be 64 hex characters (`cleanroom-impl/rust/crates/sl-conform/src/runners/exec.rs:61`, `:250`, `:317`, `cleanroom-impl/rust/crates/sl-conform/src/runners/sessions.rs:73`, `:98`, `cleanroom-impl/rust/crates/sl-exec/src/invoke.rs:177`).
- **Minimal patch:** Document these shapes and defaults in RUNNERS §4.6. Correct the top-level verdict rule for `two_phase_commit` / `commit_edge`.

#### LOW-16: The shape and precedence of local action profiles (`executor_cfg.action_profiles`)
- **Spec:** `spec/SPEC-06-grants-and-delegation.md §4 Step 11b` — "Action registered in `registry/actions.json` (or explicit local extension config)".
- **Gap:** The config shape is undefined, and so is precedence over a registry entry. The vectors use only custom `com.example/*` actions, so precedence is untested.
- **Vectors:** `d8-mk-2a-session-open-non-bearer-action`, `d8-mk-2a-session-open-requires-contract`, `d16-mut-quota-non-integer-arg-fail-closed-refuse`, `d8-mk-2a-bearer-session-depth2-parent-boundaries` (security-conformance.json)
- **Rust notes:** EXEC-G1
- **Implementation choice:** Local profiles have the registry entry's shape and take precedence over the registry. A local `target_regex` is accepted (`cleanroom-impl/rust/crates/sl-exec/src/action.rs:21`).
- **Minimal patch:** "A local extension profile uses the `registry/actions.json` entry shape and takes precedence over the registry entry for the same action."

#### LOW-17: Pre-effect recheck on a static snapshot, and `rebracket_tip` member defaults
- **Spec:** `spec/SPEC-02-ledger-and-names.md §2.2` — "`observation_bracket` (+ optional `rebracket_tip`)". §4 item 5 requires a live re-read. The ChainView schema `rebracket_tip` has `{hash, height, now?, header_time?, first_sight?}`.
- **Gap:** The ABI does not say what a snapshot without `rebracket_tip` means for Step 12. `chain_obs` with `rebracket` refuses `CHAIN_OBSERVATION_VOID`, while invocations without it admit. Defaults for the optional members are also unspecified.
- **Vectors:** `d7-r1b-rebracket-missing-with-require-bracket-refuse`, `branch-rebracket-tip-stale`, `bnd-rebracket-rc1-tip-age-exact-3600-admit`, `d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse`, `d16-bnd-rebracket-future-bound-exact-600-admit` (security-conformance.json)
- **Rust notes:** EXEC-G15, CHAIN-G14
- **Implementation choice:** Without `rebracket_tip`, the recheck is treated as identical to the initial observation (`decision_now = now`). With it, `check_rebracket` runs. Optional members default to the tip fields, and `now` is never earlier than the initial `now` (`cleanroom-impl/rust/crates/sl-exec/src/backing.rs:470`, `cleanroom-impl/rust/crates/sl-chain/src/observe.rs:209`).
- **Minimal patch:** In the ChainView ABI, state: "a snapshot without `rebracket_tip` represents a recheck identical to the initial observation; absent `rebracket_tip` members default to the tip fields."

#### LOW-18: Identity runner defaults: an absent `journal`, and an absent `expected_target_executor`
- **Spec:** `spec/SPEC-03-identity-and-custody.md §6 item 1` — "verify `target_executor` matches the local executor's own identity (`DEVICE_UNAUTHORIZED` on mismatch)". RUNNERS §4.3 makes both inputs optional for `owner_command`.
- **Gap:** Most `owner_command` cases supply neither input and expect ADMIT.
- **Vectors:** `owner-command-ed25519-admit`, `d14-b11-owner-command-wrong-target-executor-refuse` (security-conformance.json)
- **Rust notes:** IDEN-G10, IDEN-G13
- **Implementation choice:** An absent journal means a fresh one with `journal_id = 0^32`, and the nonce is still persisted. An absent `expected_target_executor` means the check is skipped (`cleanroom-impl/rust/crates/sl-identity/src/owner.rs:68`, `cleanroom-impl/rust/crates/sl-conform/src/runners/identity.rs:69`).
- **Minimal patch:** Document both defaults in RUNNERS §4.3, noting that production executors always have an identity.

#### LOW-19: Log runner inputs: `log_ctx`, `predecessor_terminal_checkpoint`, the `is_head` default, and the `historical_rereg` sub-checks
- **Spec:** `vectors/RUNNERS.md §4.5` lists `log_ctx`, `predecessor_terminal_checkpoint` and `is_head` without members or defaults. `historical_rereg`: "old holder live `NAME_OWNER_MISMATCH`".
- **Gap:** The shapes, the default of `is_head`, and which pins each `historical_rereg` sub-check uses are all undefined.
- **Vectors:** `d15-cred-log-tracked-valid-admit`, `d11-0x14-o1-handover-seq1-admit`, `d12-b2-fresh-verifier-stale-cp2-head-rejected`, `accept-historical-eternal-credential-survives-expiry-and-reregistration` (security-conformance.json)
- **Rust notes:** LOGS-G2, LOGS-G5, LOGS-G14, LOGS-G15
- **Implementation choice:** `log_ctx` takes the `NotarizationTicketEntry` members plus SMT and state-record fields. `predecessor_terminal_checkpoint` is a one-element `predecessor_chain`. `is_head` defaults to `true`. The old holder is pinned only to `old_owner_policy` (`cleanroom-impl/rust/crates/sl-logs/src/item.rs:32`, `cleanroom-impl/rust/crates/sl-conform/src/runners/logs.rs:81`, `:89`, `:348`).
- **Minimal patch:** Add a `LogTrackedContext` `$defs` entry, and add these defaults to RUNNERS §2 and §4.5.

#### LOW-20: The federation `policy` / `peer_ctx` input shapes
- **Spec:** `spec/SPEC-07-services-and-portability.md §3` — "`peer_id` in `policy.trusted_peers`", "(matching `expected_target_executor` when configured)". No schema defines `policy` or `peer_ctx`.
- **Gap:** The vectors use `local_executor`, `peer_min_tier`, `peer_policies`, `pii_contour`, `route_hops[].role`, `issuance_txid` and bundle members, none of which are specified.
- **Vectors:** `d16-mut-federation-local-executor-mismatch-refuse`, `federation-contour-a-p256-l2-admit`, `d8-2a-federation-multi-hop-relay-refuse` (security-conformance.json)
- **Rust notes:** SERV-G3
- **Implementation choice:** The members are interpreted as listed, and all policy failures refuse `FEDERATION_POLICY_DENIED` (`cleanroom-impl/rust/crates/sl-services/src/federation.rs:224`).
- **Minimal patch:** Add `FederationPolicy` / `FederationPeerContext` `$defs` to `runner-contract.schema.json`.

#### LOW-21: Origin runner inputs: `at_time` and rebind outcome names
- **Spec:** `vectors/RUNNERS.md §4.4` (`origin_status`) lists `at_time` and `expect_rebind_outcome` without semantics.
- **Gap:** The mapping of `at_time` onto `t_low`/`t_high`/MTP is undefined. The outcome names (`promoted`, `rejected`, `intercepted_by_0x0c`) are undefined, including for a same-block `0x0c`, an ignored unknown preimage, and an awaiting-activation second `0x13`.
- **Vectors:** `d8-mk-origin-at-time-eq-majority-pending`, `d11-0x13-awaiting-activation-forbids-second-0x13`, `d11-0x13-0x0c-same-block-phase4-wins-no-burn`, `d11-0x13-0x0c-intercept-phase3-wins-no-burn`, `d14-m05-unknown-preimage-delay-over-35000-rejected` (security-conformance.json)
- **Rust notes:** ORIG-G11, ORIG-G13, ORIG-G18, ORIG-G21
- **Implementation choice:** `at_time` stands for `t_low = t_high = MTP`. A same-block `0x13` is `rejected`, an earlier intercepted one is `intercepted_by_0x0c`, and an ignored unknown preimage is `rejected` (`cleanroom-impl/rust/crates/sl-origin/src/status.rs:124`, `cleanroom-impl/rust/crates/sl-origin/src/automaton.rs:442`, `:738`, `:763`).
- **Minimal patch:** Define both inputs and the outcome enum in RUNNERS §4.4. Which binding a later `0x0c` addresses is already answered by SPEC-04 §6.1 Step 3 ("`B_2` supersedes `B_1`").

#### LOW-22: The Tier-2 page result fields asserted by the runner
- **Spec:** `vectors/RUNNERS.md §4.5` lists `expect_final_owner_policy_is_none`, `expect_next_cursor_owner_policy`, `expect_next_header_checkpoint` and `expect_owner_authored` without defining the output.
- **Gap:** There is no normative result object, in particular for terminal pages and a trailing rotation.
- **Vectors:** `d14-b08-tier2-terminal-trailing-rotation-final-policy-admit`, `d14-b08-tier2-terminal-trailing-rotation-omitted-final-policy-none` (security-conformance.json)
- **Rust notes:** T2-G9
- **Implementation choice:** On a terminal page, `next_cursor_owner_policy` is the resulting `final_owner_policy`, which is `None` after an unrevealed rotation. One `owner_authored` flag is kept per update (`cleanroom-impl/rust/crates/sl-tier2/src/page.rs:269`).
- **Minimal patch:** Add a normative `Tier2PageResult` definition.

#### LOW-23: Attribution in `single_use_seal` when the optional `use_txid` is absent
- **Spec:** `spec/SPEC-02-ledger-and-names.md §6.2` — "with a valid `0x11` frame whose `txid` or committed `content_addr` belongs to a *different* invocation". RUNNERS §4.2: `use_txid` is optional.
- **Gap:** Without `use_txid`, the txid half of the attribution cannot be evaluated. That decides closing vs non-closing `SEAL_SPENT`.
- **Vectors:** `branch-su-seal-wrong-use-txid-or-commit` (security-conformance.json)
- **Rust notes:** CHAIN-G13
- **Implementation choice:** Without `use_txid`, only the commitment is compared. Non-strict-DER, a missing `0x11`, or an unattributable witness counts as `revoked` and closes (`cleanroom-impl/rust/crates/sl-chain/src/seal.rs:237`).
- **Minimal patch:** In SPEC-02 §6.2, add: "Without a presented `use_txid` the observed spend is attributed by its `0x11` commitment alone."

## 5. Cross-implementation comparison: Rust vs Go

### 5.1 Setup

| | Rust (this branch) | Go |
| --- | --- | --- |
| Branch | `audit/draft16-cleanroom-rust-claude2` | `audit/draft16-cleanroom-go-claude` |
| Semantics frozen at | `a568cefc72cd` | `4a13d4e` |
| Revision used | `a568cefc72cd` | `16b84d7` (adds only an output-only `-json` dump) |
| Built by | 14 fresh subagents with no Go exposure (§1) | earlier, by the orchestrating session |
| Result on the vectors | 100% | 100% |

- **Ordering.** The comparison ran after the Rust freeze, and nothing found in it was fed back into either implementation.
- **Tooling and raw results.** Both are in `cleanroom-impl/compare/` (see §6):
  - `mutate.py`, `diff.py`, `classify.py`;
  - `results/mutation-disagreements.json` (all 223 classified disagreements);
  - `results/verdict-level-details.txt` (both CLIs' diagnostics);
  - `results/divergence-clusters.md`;
  - `results/gap-crossmap.md` (the full gap-list cross-map).

### 5.2 Real vectors: identical outcomes

- **Dispatched cases:** both CLIs dumped per-case `(verdict, refusal)`, and they agree on **1489 / 1489**: 90/90 matrix and 1399/1399 security.
- **Direct suites and traces:** both pass 100%, but their checks are counted at different granularity, so they are compared only at suite level.

### 5.3 Mutation differential

**What was mutated.** Every security case was mutated six ways, giving 7,469 mutants that changed a case. Each mutant edits the first eligible site in a key-sorted walk of `case.inputs`:

| Operator | Edit |
| --- | --- |
| `sig` | flip a hex digit of the first `sig` |
| `hplus` / `hminus` | ±1 on the first `*height` / `*_h` |
| `tplus` / `tminus` | ±1 on the first `now` / `expires_at` / `issued_at` / `not_after_unix` / `not_before_unix` / `block_time` |
| `dropopt` | delete the first member from a fixed optional-member list |

Mutants have no ground truth, so only the two implementations' actual outcomes are compared.

**Label normalisation.** Harness expectation-failure labels are normalised: Go's `STEP_MISMATCH`, `POSTCONDITION` and `EXPECTATION_FAILED`, and Rust's `HARNESS_ERROR`, all mean "a sub-step no longer meets its recorded expectation".

| Operator | Mutated | Raw disagreements | After normalisation | Verdict-level | Code-only |
| --- | ---: | ---: | ---: | ---: | ---: |
| `sig` | 1115 | 149 | 88 | 4 | 84 |
| `hplus` | 1309 | 61 | 9 | 3 | 6 |
| `hminus` | 1309 | 62 | 9 | 2 | 7 |
| `tplus` | 1222 | 57 | 41 | 3 | 38 |
| `tminus` | 1222 | 69 | 50 | 11 | 39 |
| `dropopt` | 1292 | 91 | 26 | 5 | 21 |
| **Total** | **7469** | **489** | **223 (3.0%)** | **28** | **195** |

The same signature-tamper mutants double as a robustness probe (§2.3). Go refuses 288 and Rust 289 of the 329 tampered ADMIT cases, and the 39 that still admit are the same cases in both.

### 5.4 Verdict-level divergences (one implementation admits, or keeps every step expectation, while the other refuses)

Each cluster is adjudicated against the normative text. The adjudications were re-verified by reading the cited clauses.

| Cluster (cases) | Divergence | What the spec says | Classification |
| --- | --- | --- | --- |
| **V3** pre-effect clock (3): `chain.now + 1` in `bnd-rebracket-rc1/rc2-*`, `d16-bnd-rebracket-future-bound-exact-600-admit` | Rust refuses `CHAIN_CLOCK_ERROR` ("recheck clock precedes the initial decision clock"); Go admits | SPEC-02 §4 item 5: `pre_effect_recheck` "advances to one unified decision clock `now_recheck >= now_initial`" | **Go defect**: it misses the monotonic recheck clock. No vector catches it. |
| **V5** federation machine clauses (1): `now − 1` in `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse` | Rust refuses `CONTRACT_TERMS_MISMATCH` (machine clause not disclosed); Go admits | SPEC-07 §3: "matching SPEC-06 §4 Step 8: … disclosed `machine_clause_indices` -> … `CONTRACT_TERMS_MISMATCH`) in BOTH phases" | **Go defect**: its federation-specific Step 8 is too light. No vector catches it. |
| **V7** cached retry vs approvals (1): tampered `guardian_approvals` signature on a retried invocation | Go refuses; Rust returns the cached receipt | SPEC-01 §7 9b.4: for any signed envelope (`signatures` or `guardian_approvals`) "verify cryptographic signatures"; SPEC-06 §4 Step 3a (wire on presented grants) precedes the Step 3c cached-receipt return | **Rust deviation from the literal text.** Rust deliberately defers approval signatures to SL-ORIG-006 Pass 2 (WIRE-G10) to keep `GUARDIAN_INACTIVE` precedence; see C1 for the underlying conflict. |
| **V2** session-open `iat` (10): `now − 1` on step 0 of `session_lifecycle` cases | Go refuses `SESSION_INVALID` (`iat > now`); Rust admits a future-dated open | `SessionOpen.payload` requires `iat`, but SPEC-06 §5 item 1 states only `exp <= now + 3600`; §4 Step 2a `iat <= now < exp` is written for invocations | **New gap (HIGH): spec undecided.** Neither report had logged it. |
| **V4** `anchor_height` vs `0x07` height (1 + 1 code-level): `anchor_height ± 1` in `d14-h08-historical-ward-assent-output-spent-by-0x07-admit` | Rust refuses `CHAIN_FRAME_INVALID` (0x07 at 749999 ≠ 750000); Go admits | SPEC-05 §2.2 item 1: "anchored on chain at confirmed height `h_anchor` (via `0x07` or `0x01`)"; RUNNERS gives the `anchor_height` input no contract | **Leans Rust.** Rust had it only as latent (App. B CONT-G2); should be HIGH. |
| **V6** missing writer evidence (3 + ~15 code-level): `prev_input.sighash_bytes` (schema-required) deleted | Emancipation: Go `ADMIT_AUTONOMOUS`, Rust `GUARDIAN_TRANSFER_PENDING`. Rebound-pin credentials: Go `ADMIT`, Rust `ORIGIN_BINDING_INVALID` | SPEC-04 §5.1 Path 1 asks only for a "confirmed `NAME_UPDATE` … transferring" (Go's reading), but "requires cryptographically authenticated subject key ownership" leans Rust. No rule says what a schema-invalid ChainView means, and about 30 REFUSE vectors already carry schema-invalid chains | **Spec undecided, HIGH.** It covers ChainView schema conformance and the semantics of missing evidence. Rust LOW-6 should be raised to HIGH. |
| **V1** session-open checks vs grant wire validation (6) | Both refuse, with different codes. It shows as verdict-level because a multi-step step code no longer matches | SPEC-06 §5 item 1 runs "the complete §4", in which Step 3a (wire on presented grants) precedes 4b (`CHAIN_MISMATCH`); the `single_use` forbid has no position | **New gap (MEDIUM)**; partly favours Rust. |

**Net result of §5.4:**
- **Implementation defects** exposed only by the differential, with no vector catching them: Go ×2 (V3, V5) and Rust ×1 (V7).
- **Spec gaps** exposed only by the differential: V2 (HIGH) and V1 (MEDIUM). V4 and V6 were already logged but under-ranked.

### 5.5 Code-only divergences (both refuse, with different codes)

All of these concern check order, which the spec leaves unstated:

- **C1: signature validity vs origin, guardian and compromise checks.** About 104 `assent`, 11 `contract_assents`, and a few statement and federation cases.
  - Go reports `WIRE_SIGNATURE` first. Rust reports the domain code first: `GUARDIAN_INACTIVE`, `CRED_ISSUER_CLOSED`, `ORIGIN_UNVERIFIED`, `GUARDIAN_QUORUM_UNMET`.
  - For ward envelopes this is a genuine cross-spec conflict. SPEC-01 9b.4 verifies `guardian_approvals` signatures inside the wire pipeline, while SL-ORIG-006 orders Pass 1 (slot states → `GUARDIAN_INACTIVE`) before Pass 2 (policies, `0x0b`, signatures).
  - Logged by both: Rust MEDIUM-14 and Go latent contracts G-8. The differential shows that it decides verdicts (V7), so it should be HIGH. Rust's MEDIUM-14 patch also needs "presented grants' `guardian_approvals` are verified before Step 3c".
- **C2: fraud-proof checkpoint failures** (40 `log_fraud` cases). A tampered `cp_a` or `cp_next` signature gives Go `CHAIN_FRAME_INVALID` / `WIRE_SIGNATURE`. Rust gives `CRED_ANCHOR_MISSING`, because `content_addr` covers the signatures and the `0x14` commitment then no longer matches. The code and order are unspecified (Rust MEDIUM-31, partial).
- **C3: matching bundle grants to `proof_path`** (12 invocation cases). A changed grant payload changes its `grant_id`. Go falls back to matching by position and then fails the signature (`WIRE_SIGNATURE`); Rust requires an id match (`WIRE_MEMBER`). Rust passes every vector without the positional fallback, so Go's fallback (Go LOW-2) is not vector-forced.
- **C4: name-value grammar vs writer verification** (`name_resolve`, statement, migration, federation). This is a **new gap (MEDIUM)**: only SPEC-06 §4 Step 7a gives an order, and only for invocations.
- **C5: assent coverage and duplicate-party checks vs per-assent wire validation.** This is a **new gap (MEDIUM)**: SPEC-05 §2.2 item 1 gives no order.
- **C6: owner-command time window vs device authorization.** Already logged by both; SPEC-03 §6 states no window rule at all (Go HIGH-15).
- **C7: single cases.**
  - `end_record` signature: `ORIGIN_STATUS_INCOMPLETE` vs `CHAIN_DEPTH_INSUFFICIENT`.
  - artifact head checkpoint: `LOG_COMPROMISED` vs `TICKET_PROOF_INVALID`.
  - notary checkpoint: `WIRE_SIGNATURE` vs `CHAIN_FRAME_INVALID`.
  - migration signature: `GRANT_EXECUTOR_MISMATCH` vs `WIRE_SIGNATURE`.

  Each maps to an existing MEDIUM in one or both lists.

**Not real divergences:**
- `log_checkpoint` `d13-h7b…#sig`: both implementations refuse the forged checkpoint. Go's runner reports the journal-write postcondition before the code.
- 266 raw disagreements were label-only.

### 5.6 Gap lists: independently rediscovered findings

| Metric | Value |
| --- | --- |
| Go's 64 ranked gaps rediscovered by Rust's independent 111 | **46 / 64**: 35 same + 11 partial. 2 more appear only in Rust's latent appendix. |
| Go BLOCKER + HIGH rediscovered | **18 / 30**: 15 same + 3 partial |
| BLOCKERs found by both | **all 6 Go BLOCKERs are Rust BLOCKERs** (Go's recovery-seal BLOCKER is two Rust BLOCKERs) |
| Rust's 10 BLOCKERs with a Go counterpart | 9 of 10. Go ranks two of them only HIGH: guardian distinctness and the persisted log-head. Only Rust BLOCKER-2 (`mail/read` server-side `where` keys) is Rust-only. |
| Severity agreement on the 46 matches | 36 same, 10 ranked higher by Rust, 0 ranked higher by Go |
| Rust-only ranked gaps | 47 (1 BLOCKER, 18 HIGH, 23 MEDIUM, 5 LOW) |
| Go-only ranked gaps | 16 (11 HIGH, 4 MEDIUM, 1 LOW) |
| Differential clusters that neither list had logged | 4: V2 HIGH, V1 / C4 / C5 MEDIUM |

**Independently confirmed BLOCKERs.** Both implementations reached these on their own; they are the highest-confidence findings:

1. `migration-accept` signer (SPEC-03 §3.1 `link.grant` only vs `service.receipt_key` in every vector).
2. Assent freshness: the "NEVER fall back to `now`" rule contradicts the live, unanchored and migration assent vectors.
3. Tier-2 `cursor_owner_policy` overriding the caller's `expected_owner_policy`.
4. `0x14` fraud rule (iii): the half-open `(h_a, h_intro]` window would close honest logs.
5. Defective `recovery_seal` spends: SPEC-04 §6 item 2 refuses, but the vectors burn the recovery. This covers both the Profile-W case and the target-lineage case.
6. `blocks[block_hash] == confirmed_height` is violated by 48 non-REFUSE vectors.

**New gaps exposed only by the differential.** Proposed patches:

- **V2 (HIGH), SPEC-06 §5 item 1:** "For `op = "open"` and `"extend"`: `iat <= now < exp <= now + 3600`, else `SESSION_INVALID`."
- **V1 (MEDIUM), SPEC-06 §5 item 1:** "`open`/`extend` run §4 Steps 1–3a (wire on the session-open and every presented grant) before the session-level forbids, the quota ceilings, the `exp` bounds, and Step 4."
- **C4 (MEDIUM), SPEC-02 §3.3:** "Every name-resolving entry point checks, in strict order, `NAME_NOT_FOUND`, `NAME_EXPIRED`, `NAME_HISTORY_UNAVAILABLE`, `NAME_WRITER_UNVERIFIED`, `NAME_OWNER_MISMATCH`, `NAME_VALUE_INVALID`, before any domain check."
- **C5 (MEDIUM), SPEC-05 §2.2 item 1:** "`verify_contract_assents` first runs SPEC-01 §7 on every presented assent, then checks 1-to-1 `party_id` coverage (`CONTRACT_ASSENT_INVALID`), then per-party verification."

**Recommended vector additions.** Each case below is currently unexercised, and two clean-room implementations already diverge on it:

- V3, V5, V7: one vector each.
- V2, V4, V6.
- A multi-fault C1 case (inactive slot plus a bad approval signature).

### 5.7 Corrections made while cross-checking (against the normative files)

- **Rust HIGH-3:** the cited `ledger-scripts-and-opreturn.json` vectors do not discriminate (§3).
- **Rust LOW-17 vs Go LOW-7:** `ChainViewTipRef` is closed over `{hash, height, now}`, so Go's statement is accurate.
- **Go HIGH-18 (locator grammars):** half answered. SPEC-03 §4 and `registry/locator-schemes.json` do give `blossom://<host>[:<port>]/<64hex>`, but SPEC-01 9b.2 omits the port, and no source bounds the port to 1..65535 (which `d16-bnd-locator-blossom-port-65536-wire-string` enforces).
- **Rust HIGH-37 vs Go latent ledger G-3 (AuxPoW nonce/size): not settled.** The vector's note doesn't decide it.

## 6. Reproduction

```sh
git clone git@github.com:relux-works/seallink-spec.git && cd seallink-spec
git checkout audit/draft16-cleanroom-rust-claude2      # spec files untouched; adds cleanroom-impl/{rust,compare}
cd cleanroom-impl/rust
cargo test --workspace                                 # 199 tests incl. the 9 100%-gated suite tests
cargo run -p sl-conform --bin slconform -- --runners   # tables in §2
cargo run -p sl-conform --bin slconform -- --json /tmp/rust-base.jsonl

# cross-implementation comparison (needs the Go branch in a second worktree)
git worktree add ../../go-wt audit/draft16-cleanroom-go-claude
( cd ../../go-wt/cleanroom-impl/go && GOTOOLCHAIN=local go build -o /tmp/slconform-go ./cmd/slconform )
cd .. && /tmp/slconform-go -fails 0 -json /tmp/go-base.jsonl
python3 compare/diff.py /tmp/go-base.jsonl /tmp/rust-base.jsonl --suite security-conformance.json
for op in sig hplus hminus tplus tminus dropopt; do
  python3 compare/mutate.py "$PWD/.." /tmp/roots/$op $op
  SEALLINK_SPEC_ROOT=/tmp/roots/$op /tmp/slconform-go -suite security -fails 0 -json /tmp/go-$op.jsonl
  SEALLINK_SPEC_ROOT=/tmp/roots/$op rust/target/debug/slconform --suite security --json /tmp/rust-$op.jsonl
done
python3 compare/classify.py /tmp /tmp/roots /tmp/mutation-disagreements.json
```

## Appendix A: Candidate gaps dropped because the spec answers them

| Note | Reason |
| --- | --- |
| WIRE-G6 (argument-schema step and code) | SPEC-06 §4 Step 1 orders the "profile argument schema" after the 9a gate and before keys. SL-WIRE-010 makes it a closed-schema check, so `WIRE_MEMBER`. |
| ORIG-G17 (`recovery_bindings` under `mode = "none"`) | SPEC-04 §6 item 1: "Attempting recovery refuses `RECOVERY_FORBIDDEN`". Presenting recovery candidates is the only possible attempt. |
| ORIG-G23 (`historical_existence_only` scope) | SPEC-05 §4.1 item 3 (eternal) lists the checks: `h_origin <= h_anchor`, confirmed `binding_seal`/`status_seal` at `<= h_anchor`, a valid `name_binding` if supplied, and `h_origin < h_c`. |
| ORIG-G24 (what one automaton step is) | SPEC-04 §6.1 item 3: verifiers "schedule ONLY relevant state-transition heights" and bound them by `MAX_AUTOMATON_STEPS`, so one step is one scheduled height. |
| CHAIN-G15 (`init_verifier` pin validation) | SPEC-04 §2.1 item 1 requires `list[NamePin]`, and `NamePin` is a closed schema. RUNNERS maps non-`NamePin` entries to `ORIGIN_UNVERIFIED`. |
| SL-LEDGER-G2 (`GetExpectedIndex` formula) | PROFILE-artifact §3.1 normatively delegates to "Namecoin Core `nc28.0` ... `src/auxpow.cpp`". |
| SL-LEDGER-G5 (advisory `0x20..0x2f` framing) | SPEC-02 §5.2 defines the standard v1 payload: version `0x01`, `N = 34` for `loc_type = 0x00` and `66` for `0x01..0x05`. |
| CONF-G4 (runner count 44 vs 45) | Cosmetic: the heading count is wrong but the §4 tables list all 45 runners. |

## Appendix B: Latent ambiguities with no discriminating vector (unranked)

Items marked **[SEC]** are security-relevant and should be fixed before the vectors start exercising them. Where a note's vector-covered part is answered by the spec, the remainder is listed here.

| Note | Area | Latent ambiguity (Rust choice) |
| --- | --- | --- |
| CORE-G1 | wire/JCS | Precedence of `WIRE_JSON` vs depth `WIRE_SIZE` inside Step 2 (BOM → UTF-8 → depth scan → syntax). |
| CORE-G2 | wire/JCS | Numeric-token grammar beyond the listed examples (`--1`, `1e5e5`, a bare `-`). The token is the maximal `[0-9+\-.eE]` run, and a non-delimiter after it is `WIRE_JSON`. |
| CORE-G3 | wire/JCS | The LF allowlist for a typeless `ClauseObject` (caller-selected context). |
| CORE-G4 | wire/JCS | A raw `< 0x20` byte inside a string: `WIRE_JSON` (RFC 8259) or `WIRE_STRING` (4d). Rust uses `WIRE_JSON`. |
| CORE-G7 | wire/JCS | Duplicate names containing unpaired surrogates (compared as exact code units). |
| WIRE-G3 | wire/JCS | Whether `raw_wire` `max_wire_bytes` is a Step 1 ceiling or a post-pipeline bound. |
| WIRE-G5 | wire/JCS | Whether the 9a FIDO2 scan should skip opaque user-keyed maps, as 9b.3 does. |
| WIRE-G7 | wire/JCS | **[SEC]** Per-scheme `LocatorUri` syntax: loopback and link-local literals, `localhost`, the CID alphabet, nostr HRPs, indexed magnet keys (`tr.1=`). The blossom port is answered by SPEC-03 §4 (`blossom://<host>[:<port>]/<64hex>`). |
| WIRE-G9 | wire/JCS | **[SEC]** SL-WIRE-017 "incompatible `window` counting mode" is undefined (Rust: a child quota on the same triple must use a window the parent declares). |
| WIRE-G11 | wire/JCS | **[SEC]** `allowed_where_predicates` for an argument key absent from the registry map (Rust: no operator allowed). |
| SLCRYPTO-G1 | crypto | Whether `DeviceSignatureEntry.pk` is a typed key field for the `WIRE_KEY` pass. |
| SLCRYPTO-G2 | crypto | **[SEC]** Strict FIDO2 web-origin grammar: empty labels, `%`-escapes, leading-zero ports, `*.localhost`, a trailing `/`. |
| SLCRYPTO-G3 | crypto | The `ED = 1` CBOR map rules: depth bound, indefinite lengths, duplicate keys, canonical encoding. |
| SLCRYPTO-G4 | crypto | I-JSON edge rules: depth bound, non-boolean `crossOrigin`, extra members. The vector cases (`topOrigin`, BOM, duplicates) are answered by SPEC-01 §4.1. |
| SLCRYPTO-G5 | crypto | **[SEC]** RFU flag bits, `BS` without `BE`, and the presence requirement when no authoritative presence is known. The `AT` vector case is answered. |
| SLCRYPTO-G6 | crypto | **[SEC]** The "12 RFC 7748 low-order u-coordinates" are never listed. All 9 vector entries refuse under the canonical checks either way. |
| SLCRYPTO-G7 | crypto | Duplicate `policy.pks`: `WIRE_MEMBER` (`uniqueItems`) or `WIRE_SIGNATURE` (rule 1). |
| SLCRYPTO-G8 | crypto | Invalid `rp_id` syntax: Step 8 `WIRE_MEMBER` vs FIDO2 rule 1 `WIRE_SIGNATURE`. |
| SL-LEDGER-G3 | ledger/names | **[SEC]** AuxPoW root offset exactly 20 without magic (consensus accepts it; "within the first 20 bytes" excludes it). |
| SL-LEDGER-G9 | ledger/names | **[SEC]** Which "odd-position duplicate siblings" are rejected, and `tx_index < 2^D_tree` (high bits would let a forged index pass same-block ordering). |
| SL-LEDGER-G10 | ledger/names | Whether the depth-2 parent `row_coin` may confirm in `A`'s block. |
| CHAIN-G2 | ledger/names | **[SEC]** Tip-age cutoff for risk classes other than 1 and 2 (Rust: Class 1). |
| ORIG-G4 | origin | **[SEC]** An ineligible or repeated `retain_active` / `retain_vacant` carry-over (Rust: that slot has no authority, `GUARDIAN_INACTIVE`). |
| ORIG-G5 | origin | **[SEC]** Anchor time and freshness of the incoming guardian's `seallink-assent/1`. `expires_at > issued_at` is answered by the SPEC-01 §7 9b.1 note. See also BLOCKER-3. |
| ORIG-G7 | origin | `registered_bindings` naming another origin: `ORIGIN_UNVERIFIED` (§2.1 item 3) or `ORIGIN_BINDING_INVALID` (§2.2 item 4). |
| ORIG-G8 | origin | **[SEC]** A spend of the continued recovery seal during `pending_recovery` has no table row (Rust: `recovery_burned`, pending unaffected). |
| ORIG-G16 | origin | **[SEC]** The risk class for "tip is fresh" at the majority boundary (Rust: always Class 1). |
| ORIG-G25 | origin | **[SEC]** An unknown or unconfirmed `vacant_utxo`. The text says MUST be confirmed and refuses; Rust deviates and leaves only that slot inactive. |
| ORIG-G26 | origin | **[SEC]** The `0x0a` for-cause re-appointment bar is unenforceable, because no ruling object exists (Rust: not enforced). |
| ORIG-G27 | origin | **[SEC]** A guardian record violating SL-ORIG-016 script/key rules. The text says `CHAIN_SCRIPT_UNSUPPORTED`; Rust deviates and treats it as `contested_burned`. |
| ORIG-G28 | origin | **[SEC]** An unconfirmed (mempool) `roster_seal` spend (Rust: `ORIGIN_STATUS_INCOMPLETE`). |
| CONT-G2 | contracts | **[SEC]** Whether the `0x07` tx height must equal runner `anchor_height`, and the `assent_output` spend being checked by outpoint only (the witness is not re-verified). |
| CONT-G6 | contracts | An autonomous party assenting via `guardian_approvals[]` (Rust: `CONTRACT_ASSENT_INVALID`). |
| CONT-G12 | contracts | The boundary between "conclusive absence" (`CONTRACT_SEAL_MISSING`) and "inconclusive read" (`SEAL_UNAVAILABLE`). |
| LOGS-G10 | logs/credentials | **[SEC]** Whether the Gatekeeper's `check_chain_observation` runs without a journal (Rust: always). |
| LOGS-G11 | logs/credentials | **[SEC]** Same `seq` and same `checkpoint_state_id` with a different txid while the persisted tx is still active (Rust: head unchanged, no refusal). |
| SERV-G6 | services | **[SEC]** Binding of `inventory.{migration_id, holder_name, service_type}` and the export journal coordinates to the signed migration. |
| SERV-G7 | services | **[SEC]** Normalization for the execution-secret blocklist: case and leading `/`/`./` for prefixes, media-type essence. |
| T2-G6 | tier2 | Whether the 520 B, JCS and schema checks apply to values that are not owner-authored (Rust: always; disjointness only when owner-authored). |
| T2-G7 | tier2 | Canonical form of revealed owner `witnessScript`s, and accepted registrar funding scripts. |
| T2-G8 | tier2 | **[SEC]** `SLNK` frames on an owner-signed transfer: PROFILE `owner_authored = false` vs SL-LDGR-007 authorship (Rust: frames evaluated). |
| T2-G12 | tier2 | Refusal precedence inside `verify_tier2_name_history_page`; the existing vectors are each single-defect. |
| T2-G13 | tier2 | Semantics of `allow_unresolved_voluntary_rebind` (no vector sets it). |
| CONF-CJ-G2 | harness | The type of `journal_entry_wire` `expect_exact_bytes` (unused). |
| IDEN-G7 | identity | **[SEC]** An `auth-upgrade/1` without the service journal cannot prove nonce issuance (Rust: `AUTH_CHALLENGE_INVALID`). |
| EXEC-G4 | invocation/exec | **[SEC]** R8.5 `root_cap(q)` is undefined, and so are duplicate `pools` tuples. `branch-delegation-r85` overflows the pool sum, not the root cap. |
| EXEC-G23 | sessions | **[SEC]** The risk class of a session-open (Rust: the strictest class among the backing grant's actions). |
