# SealLink v1.0.0-draft.27 — Round-1 Blind Rulebook Audit Hypotheses (`HYPOTHESES.md`)

## Audit Header & Blind-Lock Attestation

- **Repository:** `/home/agent/seallink-spec`
- **Target Specification Ref:** `v1.0.0-draft.27`
- **Base Commit SHA:** `bff37882bcfdc0c13a3f72920d9c4699480a575b`
- **Base Tree SHA:** `d42d7b36c3cc271510377954d7864dadacdca163`
- **Delivery Branch:** `audit/draft27-cold-redteam-swarm`
- **Delivery Artifact:** `audit-artifacts/draft27-cold-redteam-swarm/HYPOTHESES.md` (Commit #1 — Round 1 Blind Rulebook Audit)
- **Audit Architecture:** Multi-agent cold two-round swarm audit (`sec1-wire`, `sec2-ledger`, `sec3-origin`, `sec4-contracts`, `sec5-grants`, `verifier`, `scribe`).
- **Round-1 Totals:** **`64` surviving deduplicated hypotheses** (**`27` `tier-1`**, **`33` `tier-2`**, **`4` `tier-3`**) distilled from `70` raw candidate challenges via `6` independent multi-auditor convergence merges and `3` sub-item scope refinements (`0` hallucinated or refuted drops); **`34/34` mandatory sector coverage topics** plus global mechanical SSOT checks verified complete.
- **Round-1 Anti-Anchoring Blind-Lock Attestation:** All Round-1 auditing, cross-sector verification, and `HYPOTHESES.md` compilation were performed **strictly blind** against the open normative corpus ONLY (`spec/`, `profiles/PROFILE-*.md`, `profiles/drafts/`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`). Zero locked files (`tools/`, `CHANGELOG.md`, `decisions/`, `audit-artifacts/draft27-cold-redteam/`, `cleanroom-impl/`, `run_*.json`, `vectors/`, `git log`, `git diff`, or any other `audit/*` branch) were read, listed, grepped, or inspected prior to committing this file. Forward-looking references to `tools/` appear solely inside `Exact Round-2 Check` test plans or verbatim quotes from `CONFORMANCE.md`.

### Per-Sector Verification Summary

Every scratch file (`r1-sec1.md` .. `r1-sec5.md`) was read in full and independently spot-checked against the normative specs, Draft 2020-12 schemas, and JSON registries. Verification confirmed for all **64 surviving hypotheses**:
- **(a) Exact verifiable normative citations:** 64/64 verified against exact line numbers and schema/registry paths (zero hallucinated citations or fabricated rules).
- **(b) Concrete positive counterexample sketch AND close correct negative control sketch:** 64/64 present and coherent.
- **(c) Clear predicted backlog tier (`tier-1`/`tier-2`/`tier-3`):** 64/64 explicitly classified (`27` `tier-1`, `33` `tier-2`, `4` `tier-3`).
- **(d) Anti-anchoring lock compliance:** 100% clean across all 6 auditors (zero locked files touched; `tools/` mentioned solely in forward-looking `Exact Round-2 Check` plans or verbatim quotes from `CONFORMANCE.md`).

| Sector / Auditor | Source Scratch File | Raw | Merged Out | Surviving | Tier Breakdown (`T1 / T2 / T3`) | Mandatory Checklist | Anti-Anchoring |
| --- | --- | :-: | :-: | :-: | :-: | :-: | :-: |
| Cross-Sector (`verifier`) | `r1-cross-and-review.md` | 6 | 2 (`H-X-02`, `H-X-04`) | **4** | `2 / 2 / 0` | Mechanical SSOT Complete | Clean |
| Sector 1 (`sec1-wire`) | `r1-sec1.md` | 11 | 2 (`H-S1-03`, `H-S1-04`) | **9** | `2 / 5 / 2` | **9/9 Complete** | Clean |
| Sector 2 (`sec2-ledger`) | `r1-sec2.md` | 9 | 1 (`H-S2-01`) | **8** | `4 / 4 / 0` | **7/7 Complete** | Clean |
| Sector 3 (`sec3-origin`) | `r1-sec3.md` | 15 | 0 | **15** | `6 / 9 / 0` | **6/6 Complete** | Clean |
| Sector 4 (`sec4-contracts`) | `r1-sec4.md` | 14 | 0 | **14** | `7 / 6 / 1` | **5/5 Complete** | Clean |
| Sector 5 (`sec5-grants`) | `r1-sec5.md` | 15 | 1 (`H-S5-12`) | **14** | `6 / 7 / 1` | **7/7 Complete** | Clean |
| **TOTAL** | **6 scratch files** | **70** | **6** | **64** | **`27 / 33 / 4`** | **34/34 Sector + Global** | **100% Clean** |

---

## 1. Master Summary Table (64 Surviving Hypotheses)

| # | ID | Sector | Title | Gap Class | Predicted Tier | Primary Citations |
| :-: | --- | --- | --- | --- | :-: | --- |
| 1 | **`H-X-01`** | Cross-Sector | `seallink-owner-command/1` (`session-terminate`) Cross-Spec Contradiction with Disabled `bearer-sessions` Module, Pre-Refusal `manifest-head` Commit Risk, & Underspecified `session-state(op="close")` Journal Entry | Internal cross-spec contradiction + clean-room ambiguity (journal commitment divergence & pre-refusal write hazard) | `tier-1` | `SPEC-01 §7 Step 7b`, `CONFORMANCE.md §1.1`, `SPEC-03 §6`, `SPEC-06 §5–§6`, `invocation.schema.json` |
| 2 | **`H-X-03`** | Cross-Sector | Four-Way `SL-IDEN-003` Normative Contradiction (`SPEC-03` vs `SPEC-02` vs `PROFILE-artifact-v1` vs `refusal-codes.json`) on `nostr.names.*`, `nostr.relays` Keys, Dormant `{"p": H}` Subsets/`BranchKeySpec`, & Superseded Case-Fold Aliases | Direct normative cross-spec & registry contradiction (Tier-1 vs Tier-2 parity break) | `tier-1` | `SPEC-03 §1.1–§1.2`, `SPEC-02 §3.2`, `PROFILE-artifact-v1 §3`, `registry/refusal-codes.json` |
| 3 | **`H-X-05`** | Cross-Sector | Cross-Spec Contract Continuity Contradiction (Emancipated Wards) & Autonomous `0x13` Voluntary-Rebind Contract Lockout | Cross-spec prose contradiction + unresolved cross-actor lifecycle seam | `tier-2` | `SPEC-04 §5.1/§6.1`, `SPEC-05 §2.1/§2.3`, `SPEC-06 §4 Step 8`, `contract.schema.json` |
| 4 | **`H-X-06`** | Cross-Sector | Closed `schemas/runner-contract.schema.json` ABI Omissions Blocking Normative Own-Host `cert_entry_proof`, `ExecutorCfg.host_id`, and `contract_assents` `operator_min_depth` Inputs | Schema-vs-prose ABI contradiction | `tier-2` | `schemas/runner-contract.schema.json`, `SPEC-03 §3.1`, `SPEC-05 §2.2` |
| 5 | **`H-S1-01`** | Sector 1 (Wire/Crypto) | `registry/constraints.json` Directly Contradicts `SPEC-01 §6.2` (`D27-FORK-2`) on Schema-Type-Aware `prefix`/`suffix` Narrowing (+ Standalone Narrowing Operand-Form & `ActionProfileOverride` `"boolean"` Gaps) | Schema/registry-vs-prose mismatch (direct normative contradiction) + clean-room ambiguity | `tier-1` | `registry/constraints.json`, `SPEC-01 §6.2`, `runner-contract.schema.json` |
| 6 | **`H-S1-02`** | Sector 1 (Wire/Crypto) | Standalone `ClauseObject` & `allow_untyped` Wire-Validation Trilemma / Unknown-Member Bypass (`SPEC-01 §7` vs `SPEC-05 §2.1(2)` vs `runner-contract.schema.json`) | Internal contradiction / clean-room ambiguity / closed-schema bypass | `tier-2` | `SPEC-01 §7`, `SPEC-05 §2.1(2)`, `schemas/contract.schema.json`, `runner-contract.schema.json` |
| 7 | **`H-S1-05`** | Sector 1 (Wire/Crypto) | `SL-IDEN-003` Pre-Reveal Dormant `{"p": H}` Check Does Not Test Cross-Role Unions of Observed Single-Key Roles | Unconstrained edge case (bounded pre-reveal defense-in-depth gap) | `tier-3` | `SPEC-03 §1.2` (`SL-IDEN-003`) |
| 8 | **`H-S1-06`** | Sector 1 (Wire/Crypto) | `webauthn-fido2` Explicit Empty `expected_hosts: []` Truthiness Fallback Bypass + Core Wire Step 1 (`SPEC-01 §7 Step 9b.4`) vs Domain-Verifier `(allowed_origins, allow_localhost_fido2)` Layering Ambiguity | Bypass / clean-room ambiguity | `tier-2` | `SPEC-01 §4/§7 Step 9b.4`, `SPEC-03 §2–§3`, `SPEC-06 §4 Step 5.5` |
| 9 | **`H-S1-07`** | Sector 1 (Wire/Crypto) | Transport Endpoint Clause (4) Uppercase-Scheme `forbidden_schemes` Bypass (`JAVASCRIPT:`, `DATA:`, `HTTP:`) & Non-Numeric-Port Host Fallthrough (`localhost:ssh`, `localhost:80?a=1`), Plus Clause (1)/(3) `HTTPS://` & Non-`ssh` `ssh://` Contradictions | Bypass + internal contradiction + clean-room ambiguity | `tier-1` | `SPEC-01 §7 Step 9b.2` (`SL-WIRE-007`) |
| 10 | **`H-S1-08`** | Sector 1 (Wire/Crypto) | Under-Specified `canonicalize_endpoint(s.endpoint)` Hash Preimage for `transport-binding` `statement-head` `subject_scope_key` (`SPEC-03 §3.1`) | Clean-room ambiguity (under-specified cryptographic hash preimage) | `tier-2` | `SPEC-03 §3.1` (`SL-IDEN-007`), `SPEC-01 §7 Step 9b.2` |
| 11 | **`H-S1-09`** | Sector 1 (Wire/Crypto) | Per-`signer_class` `statement-head` Monotonicity Ambiguities (`role` Equal-`seq` Anchor, Cross-Class Equal-`seq` Replay Overwrite Under `D27-FIX-03`, and Obsolete `runner-contract.schema.json` / Seed `latest` Ordering) | Internal contradiction / clean-room ambiguity / schema-vs-prose mismatch | `tier-2` | `SPEC-03 §3.1`, `schemas/invocation.schema.json`, `schemas/runner-contract.schema.json` |
| 12 | **`H-S1-10`** | Sector 1 (Wire/Crypto) | Under-Specified Wire Validation Bounds for `nostr:<nip19>`, `magnet:`, and `transport == "age"` (`age1...`) in `SPEC-01 §7 Step 9b.2` | Clean-room ambiguity / unconstrained edge case | `tier-2` | `SPEC-01 §7 Step 9b.2`, `schemas/manifest.schema.json` |
| 13 | **`H-S1-11`** | Sector 1 (Wire/Crypto) | Broken Schema Pointer (`schemas/migration.schema.json`) in `SPEC-01 §7 Step 9b.4` | Schema-vs-prose mismatch (dangling schema file pointer) | `tier-3` | `SPEC-01 §7 Step 9b.4` vs `schemas/invocation.schema.json` |
| 14 | **`H-S2-02`** | Sector 2 (Ledger/Custody) | `ChainView` `OP_RETURN` Extraction Contradiction (Schema Shadowing Precedence vs Prose Union Merge) and `(vout, script_pubkey_hex, value_sat)` Deduplication Failure When Optional `vout` Is Omitted | Schema-vs-prose mismatch + unconstrained edge case (both false refusal AND duplicate-`SLNK` bypass) | `tier-2` | `SPEC-02 §2.2/§5.2`, `conformance/schemas/chainview.schema.json` |
| 15 | **`H-S2-03`** | Sector 2 (Ledger/Custody) | Custody-Break Definition Contradiction & Tier-1/Tier-2 Divergence on `SIGHASH_ALL` SegWit-to-`unsupported_script` (e.g., `P2PKH`/`P2TR`) Transfers Under Post-`at_height` `stop-at-h_seg` | Internal contradiction + Tier-1/Tier-2 parity break + availability/DoS bricking of historical Tier-2 SPV proofs | `tier-1` | `SPEC-02 §3.3`, `PROFILE-artifact-v1 §3`, `schemas/profile-artifact.schema.json` |
| 16 | **`H-S2-04`** | Sector 2 (Ledger/Custody) | Off-by-One `retired_before_height = h_remove` in `NAME_ROLE_CHANGED` Durable Closure Enables 1-Block Reorg Key Resurrection and Creates Same-Block `A -> B -> A` Return Ambiguity | State-machine / boundary bypass (1-block reorg resurrection of revoked `link.grant`) + clean-room ambiguity | `tier-1` | `SPEC-03 §1.2` (`SL-IDEN-004`), `SPEC-06 §4 Steps 6c/7c` |
| 17 | **`H-S2-05`** | Sector 2 (Ledger/Custody) | `require_custody_chain` Default-`False` Loophole on `SPEC-04` Origin, Capacity, End, Guardian, and Roster Authorities (`ActorRegistrationPin`) and Unspecified Tier-2 SPV Default | Security invariant bypass / incomplete default coverage + clean-room ambiguity | `tier-1` | `SPEC-05 §4.2 Step 6b`, `SPEC-04 §2.1`, `PROFILE-artifact-v1 §3` |
| 18 | **`H-S2-06`** | Sector 2 (Ledger/Custody) | Unconstrained `history_truncated == true` with Explicit `first_error_height` on Unbroken Historical `at_height` Queries and Exact `first_error_height == h_seg` Boundary (Silent `0x0b` Compromise-Break Hiding) | Unconstrained edge case / security bypass (silent `0x0b` compromise-break hiding) + clean-room ambiguity | `tier-1` | `SPEC-02 §2.2/§3.3(5)`, `SPEC-05 §4.1(4)`, `chainview.schema.json` |
| 19 | **`H-S2-07`** | Sector 2 (Ledger/Custody) | BIP-113 `MTP(11)` Chronology & `ChainView` Clock Consistency Gaps (`tip_median_time_past > now + S`, `block_times` Bounds/Keys/Refusal-Code Precedence, Unvalidated `tx.block_time`/`update.block_time`, and Unchecked `rebracket_tip.clock_watermark`) | Unconstrained edge cases + schema-vs-prose gap + clean-room refusal-code ambiguity | `tier-2` | `SPEC-02 §2.2/§4`, `conformance/schemas/chainview.schema.json` |
| 20 | **`H-S2-08`** | Sector 2 (Ledger/Custody) | Tier-2 SPV Pagination & Schema Contradictions (`at_height < registration_height` `entries_seen = 0` vs Schema `minimum: 1`, Mid-Pagination `has_more == true` `stop-at-h_seg`, and Undefined Unseeded Regtest `epoch_start_time`) | Schema-vs-prose contradiction + clean-room ambiguity | `tier-2` | `PROFILE-artifact-v1 §3`, `schemas/profile-artifact.schema.json` |
| 21 | **`H-S2-09`** | Sector 2 (Ledger/Custody) | `ColdNamecoinObserver` Continuation & `0x13` Discovery Gaps (Withheld `0x0c` Preimage at `next_recovery_vout != 0`, Post-Maturity Over-Cap Superseded `B_1` Skipping `0x13`) and Witness Profile `W` `prevout_script_pubkey_hex` / `absent_txids` Fallback | Clean-room ambiguity / cold-observer active-binding split-brain & DoS + Profile `W` unconstrained edge case | `tier-2` | `SPEC-02 §2.2/§5.1`, `CONFORMANCE.md §3`, `SPEC-04 §6`, `chainview.schema.json` |
| 22 | **`H-S3-01`** | Sector 3 (Origin/Guardianship) | `D26-FORK-1` Rules (2)–(3) Contradict `D20-DEC-8` & `D20-DEC-5` — Superseded Childhood `0x0c` P2WSH & Non-P2PKH `unsupported_script` Brick/Bypass State-4 Emancipation | Internal contradiction / state-machine bypass & permanent emancipation DoS | `tier-1` | `SPEC-04 §5.1` (`SL-ORIG-011`) vs `§6` (`D20-DEC-8`) & `SPEC-02 §3.3` |
| 23 | **`H-S3-02`** | Sector 3 (Origin/Guardianship) | `D26-FORK-1` Rule (1) Legacy `P2PKH` Disjointness Check Omits Uncompressed 65-Byte Public Keys (`HASH160(04\|\|x\|\|y)`) | Unconstrained cryptographic edge case / state-machine bypass | `tier-2` | `SPEC-04 §5.1` (`SL-ORIG-011`, `D26-FORK-1`) |
| 24 | **`H-S3-03`** | Sector 3 (Origin/Guardianship) | Phase-1 `0x13` Step-3 Activation Black Hole After `aborted_rec_invalid` Clears a `pending_rec` Opened During `awaiting_activation` | Clean-room ambiguity / state-machine phase-order gap | `tier-1` | `SPEC-04 §6.1` (`SL-ORIG-017`) |
| 25 | **`H-S3-04`** | Sector 3 (Origin/Guardianship) | Same-Block Pre-Activation Alien `link.origin` Bypasses `H-S3-06` (`(h_13 + D, h_act)` Open Interval) & Enables Single-Block Chained-`0x13` Taint Laundering + Ambiguous Multi-Update `step3_u_idx` | State-machine bypass / clean-room ambiguity | `tier-1` | `SPEC-04 §6.1` (`SL-ORIG-017`, `H-S3-06`) |
| 26 | **`H-S3-05`** | Sector 3 (Origin/Guardianship) | Same-Height `0x0c` Chaining (`T_rec_1 -> T_rec_2` in Block `H`) & Phase-3 `0x10`-on-`pending_rec` vs. Second `0x0c` Tie Ambiguity | Clean-room ambiguity / state-machine divergence | `tier-1` | `SPEC-04 §6` (`SL-ORIG-013`) & `§6.1` |
| 27 | **`H-S3-06`** | Sector 3 (Origin/Guardianship) | `0x0f retain_active` Carrying Forward a `zero_authority` Slot Lacks Normative State-Preservation Rule (Assent-Bypass Laundering Risk) + Live-Tip Mempool Halt Handling When `tip > eff_h(R + 1)` | State-machine bypass / clean-room ambiguity | `tier-1` | `SPEC-04 §3.3–§3.4` (`SL-ORIG-005`/`SL-ORIG-006`) |
| 28 | **`H-S3-07`** | Sector 3 (Origin/Guardianship) | Historical `at_height` / `h_anchor` `guardian_slot` Durable Closure Lacks `F-37` Confirmed-Height Superseding Exception (Stateful vs. Cold Verifier Split-Brain) | Internal contradiction / stateful-vs-cold verifier divergence | `tier-2` | `SPEC-04 §3.4`, `SPEC-05 §2.2`, `SPEC-06 §6` |
| 29 | **`H-S3-08`** | Sector 3 (Origin/Guardianship) | Early `seallink-capacity/1` Emancipation (`h_cap < h_T`) Self-Collision on Pre-Trigger Disjointness When `opened_majority_unix` Is Present | Unconstrained edge case / clean-room ambiguity | `tier-2` | `SPEC-04 §5.1` (`SL-ORIG-011`) |
| 30 | **`H-S3-09`** | Sector 3 (Origin/Guardianship) | Post-Emancipation (`State 4`) Guardian Residue — Unspecified Whether Obsolete `roster_seal` / `vacant_utxo` Spends or Omitted Childhood Records Brick Emancipated Adults | Clean-room ambiguity / state-machine liveness & privacy defect | `tier-1` | `SPEC-04 §3.3–§3.4`, `§5.1` |
| 31 | **`H-S3-10`** | Sector 3 (Origin/Guardianship) | `0x13` Inertness Check Ordering Contradiction — `(iv)` `T_offer` Pre-Offer `b2_reg` Truncation Check Runs Before `(v)` `NameStr` & Native SegWit-v0 Target Check | Internal contradiction (header guarantee vs. numbered normative order `(iv)` -> `(v)`) | `tier-2` | `SPEC-04 §6.1` (`SL-ORIG-017`) |
| 32 | **`H-S3-11`** | Sector 3 (Origin/Guardianship) | `0x0c` Pre-Maturity `target_reg` Defect & `owner_policy` Height Ambiguities + Path-2 Pre-`h_promo` `u_self` Re-Transfer to Guardian Key & Missing Path-2 `establishing_u_idx` | Unconstrained edge case / clean-room ambiguity / state-machine bypass | `tier-2` | `SPEC-04 §5.1`, `§6` (`SL-ORIG-013`) |
| 33 | **`H-S3-12`** | Sector 3 (Origin/Guardianship) | Missing Normative Refusal Codes & Table Holes for `operator_min_depth` / Mempool `status_seal` Spends & Profile-`W` Failures Across `SPEC-04` | Clean-room ambiguity / specification table hole / cross-spec refusal-code mismatch | `tier-2` | `SPEC-04 §2–§7`, `SPEC-02 §5.1` |
| 34 | **`H-S3-13`** | Sector 3 (Origin/Guardianship) | `schemas/guardian.schema.json` `active_policy` Permits `m-of-n` `guardian_seal_pk` When `disposer_pk` Is Single-Key + Compiled-SPK vs. Template-Identity Ambiguity (`both_of_2` / `either_of_2` vs. `multisig`) | Schema-vs-prose mismatch / clean-room ambiguity | `tier-2` | `schemas/guardian.schema.json`, `SPEC-04 §3.2`, `SPEC-02 §5.1` |
| 35 | **`H-S3-14`** | Sector 3 (Origin/Guardianship) | Internal Prose Contradictions on Authority Cold-Rotation Matching (`(name, registration)` vs. `NamePin`), Guardian-less `person`/`agent` `capacity/1`, Missing `0x0d` `revision`/`slot` Binding, and Late Duplicate `0x09` Shifting `h_origin` | Internal contradiction / clean-room ambiguity / state-machine edge case | `tier-2` | `SPEC-04 §2.1`, `§3.3–§3.4`, `§5.1` |
| 36 | **`H-S3-15`** | Sector 3 (Origin/Guardianship) | Two-Pass Authenticated Write-Through Gap — Pre-Auth `SUBJECT_ENDED` Closure on Forged Ward Envelopes (`SL-ORIG-006`) | Internal contradiction / pre-auth journal mutation violation | `tier-2` | `SPEC-04 §3.4` (`SL-ORIG-006`), `SPEC-06 §6(1)` |
| 37 | **`H-S4-01`** | Sector 4 (Contracts/Logs) | Pre-TEA `predecessor_chain` Self-Deadlock Between Branch (ii) Pre-TEA Terminal Binding and Item 2 ("Strict Stop-at-TEA") | Internal contradiction / schema-vs-prose mismatch / clean-room ambiguity | `tier-1` | `SPEC-05 §6(1)` Branch (ii) vs Item 2, `log.schema.json`, `runner-contract.schema.json` |
| 38 | **`H-S4-02`** | Sector 4 (Contracts/Logs) | Mode-1 Equivocation & Revocation-Erasure Bypass via Reorged `terminal == true` Predecessor at `seq < prev_head.max_seq` (`is_head = false`) | State-machine bypass | `tier-1` | `SPEC-05 §6(1)–(2)` (`SL-CONT-010`) |
| 39 | **`H-S4-03`** | Sector 4 (Contracts/Logs) | Warm Handover Persisted-Ancestor Walk Bypasses `TrustedEpochAnchor` (`tea_verified_at` and Exact Anchor Identity Checks Omitted) | State-machine bypass / internal contradiction | `tier-1` | `SPEC-05 §6(1)(2)–(3)` vs `§6(2)` L193, `invocation.schema.json` |
| 40 | **`H-S4-04`** | Sector 4 (Contracts/Logs) | `h_formation` 4-Step Cascade Cross-Entrypoint Divergence (`SPEC-04`/`05`/`06` Pre-Funded Seal Bypass & Split-Brain) & `not_before_height == 0` Tip Fallback Enabling Colluding-Guardian Neutrality Bypass AND Breaching-Party `H-XM-01` DoS | State-machine bypass / internal contradiction / clean-room ambiguity | `tier-1` | `SPEC-05 §2.3(3)/§3(1)`, `SPEC-06 §4 Step 8`, `contract.schema.json`, `runner-contract.schema.json` |
| 41 | **`H-S4-05`** | Sector 4 (Contracts/Logs) | Revocable Credential / Notary Act `resolve_height = tip` + `0x0b` `cutoff_height = h_anchor` Lacks `h_firstupdate <= h_anchor` Guard (Permanent `0x0b`-Immune Forgeries) AND `Step 6e` (`NAME_ROLE_CHANGED`) Masks `Step 6f` (`WIRE_SIGNATURE`) & `Step 6g` (`CRED_ISSUER_CLOSED`) | State-machine bypass / internal contradiction | `tier-1` | `SPEC-05 §4.1–§4.2/§5(3)`, `SPEC-02 §5.2`, `SPEC-06 §1.4/§4 Step 7c`, `PROFILE-artifact-v1 §2(5)` |
| 42 | **`H-S4-06`** | Sector 4 (Contracts/Logs) | Mode 2c / Mode 3 `rec_b_inclusion` Direct Prose Contradiction (`[h_a, h_intro]` vs Single-Point `h_intro`) AND Cross-Epoch `cp_intro.log_id == cp_b.log_id` Fraud-Proof Deadlock | Internal contradiction / soundness & completeness gap | `tier-1` | `SPEC-05 §6(4)` L219/L222/L230 |
| 43 | **`H-S4-07`** | Sector 4 (Contracts/Logs) | Provisional Gossip Handover Asymmetry: Release Gossip Vetoes Silently Bypassed During Maturing Handover Window (`terminal == false`), While Reorged/RBF'd Notary Gossip Vetoes Are Permanently Un-Overridable | State-machine bypass / unconstrained edge case | `tier-1` | `PROFILE-artifact-v1 §2(2)`, `SPEC-05 §6(2)` L183 |
| 44 | **`H-S4-08`** | Sector 4 (Contracts/Logs) | Non-Monotonic `operator_min_depth` Bypass on Mempool `0x08` `verify_termination` Spends (0-Conf Mempool Admitted While 1-Conf Confirmed Refused `CHAIN_DEPTH_INSUFFICIENT`) + Missing `verify_verdict` Journal Continuity & `prev_verdict` Pin Rules | Internal contradiction / state-machine bypass / clean-room ambiguity | `tier-2` | `SPEC-05 §2.3(3)` L80 & `§3(1)` L92, `runner-contract.schema.json` |
| 45 | **`H-S4-09`** | Sector 4 (Contracts/Logs) | `D26-FORK-2` Unbounded `2^32` Dormant `{"p": H}` Subset Enumeration (Algorithmic DoS / Divergence vs `SL-IDEN-003`) & `party.signing_policy` Preimage Omission | Clean-room ambiguity / unconstrained edge case / internal contradiction | `tier-2` | `SPEC-05 §2.3(3)` L76 vs `SPEC-03 §1.2`, `contract.schema.json` |
| 46 | **`H-S4-10`** | Sector 4 (Contracts/Logs) | `SPEC-05 §6(1)` Branch (i) `anchor_target_cp` Undefined for Non-Terminal Predecessor `TEA` After Handover AND `sp_cands` Unconditionally Includes `prev_head` Above `cp.seq` on `is_head = false` | Clean-room ambiguity / unconstrained edge case | `tier-2` | `SPEC-05 §6(1)` L162/L166 & `§6(2)` L202 |
| 47 | **`H-S4-11`** | Sector 4 (Contracts/Logs) | `SPEC-05 §5` (`verify_notary_act`) & `§7` (`verify_release`) Omit Mandatory `SPEC-02 §5.1` Witness Profile `W` (`0x04`/`0x05`/`0x09`/Seals) & Chain/Journal Checks, AND `SPEC-01 §7 Step 8` Omits `artifact-notarization` Unique `claim_id` & `target_sha256` Refusal Code | Internal contradiction / schema-vs-prose mismatch / clean-room ambiguity | `tier-2` | `SPEC-05 §5/§7`, `SPEC-02 §5.1`, `SPEC-01 §7 Step 8`, `credential.schema.json` |
| 48 | **`H-S4-12`** | Sector 4 (Contracts/Logs) | `verify_assent` Step 7 Key-Only `0x01`/`0x02` Pre-Auth Ordering Inversion, Unspecified Ward Assent-Anchor Precedence, `party_name` Contradiction, and `contract_anchor_txid` vs `anchor_height` Conflict | Internal contradiction / clean-room ambiguity | `tier-2` | `SPEC-05 §2.2(1)/(3)`, `contract.schema.json`, `runner-contract.schema.json` |
| 49 | **`H-S4-13`** | Sector 4 (Contracts/Logs) | `SPEC-05` Pre-Write `verify_log_checkpoint(..., journal=journal)` Contradicts `SPEC-06 §6(1)` Universal Pre-Auth `ReadOnlyJournalOverlay` on Forged `log_tracked` Items, Plus Unpinned-`log_id` Trusted Notary & Absent-Notary Masking Ambiguities in `GatekeeperPolicy` | Internal contradiction / clean-room ambiguity | `tier-2` | `SPEC-05 §4.2/§5/§7`, `SPEC-06 §6(1)`, `PROFILE-artifact-v1 §2(3)–(4)` |
| 50 | **`H-S4-14`** | Sector 4 (Contracts/Logs) | `JournalEntry(log-head)` / `LogHeadSeed` Schema-vs-Prose Mismatches (`vout: 0..1` / Unbounded `Vout` vs `const 1`), `0x0b` Rollback Ratchet Replay / Closure Ambiguity, and `:mrh=` Seed-Key Consistency | Schema-vs-prose mismatch / clean-room ambiguity | `tier-3` | `invocation.schema.json`, `runner-contract.schema.json`, `log.schema.json`, `SPEC-05 §4.1(4)/§6(2)` |
| 51 | **`H-S5-01`** | Sector 5 (Grants/Journal/Gate) | R8.5 Step 2 DP -> Step 3 `matched_js` Non-Uniqueness, Non-Confluence, and Residual-Bucket Collapse Coupling Ambiguity | Clean-room ambiguity / non-confluent state-machine specification | `tier-1` | `SPEC-06 §3` (`SL-GRNT-010`, `D26-FORK-3`) |
| 52 | **`H-S5-02`** | Sector 5 (Grants/Journal/Gate) | `agent/session` `zero_debit_halt_counts` Keying, Same-Window Double-Counting, Cross-Window `starts_ceiling` Scope, and Optional `body.op` Commitment Drift | Clean-room ambiguity / schema-vs-prose mismatch | `tier-2` | `SPEC-06 §2.2/§4/§5`, `PROFILE-agent-v1 §6`, `invocation.schema.json` |
| 53 | **`H-S5-03`** | Sector 5 (Grants/Journal/Gate) | `verify_session_open` Schema-vs-Prose Clash on `op = "close"` `quotas`, Missing `session-state` Persistence of `proof_path`/`root_recent_height`, `op = "close"` Ordering, and Risk-Class-2 vs Inner Risk-Class-1 Conflict | Schema-vs-prose mismatch & clean-room ambiguity | `tier-2` | `SPEC-06 §5/§6`, `invocation.schema.json`, `SPEC-02 §4`, `SPEC-05 §2.2` |
| 54 | **`H-S5-04`** | Sector 5 (Grants/Journal/Gate) | `verify_bearer_session` Refusal-Propagation Contradiction, `root_recent_height` Precedence Before `notary_act`, and Depth-2 `parent_row_caps` `(action, target)`-Only Filtering Bypass | Internal contradiction / state-machine bypass / clean-room ambiguity | `tier-2` | `SPEC-06 §5(2)/§2.2/§3` |
| 55 | **`H-S5-05`** | Sector 5 (Grants/Journal/Gate) | Pre-Grant-Authentication Journal/CAS Mutation at `SPEC-06 §4` Step 5.5 (`recipient.mode = "name"`) Contradicts Universal Zero-Pre-Auth `ReadOnlyJournalOverlay` (`SPEC-06 §6`) | Internal contradiction / state-machine bypass (pre-auth CAS/journal exhaustion) | `tier-1` | `SPEC-06 §4 Step 5.5` vs `§6(1)`, `SPEC-03 §3.2` |
| 56 | **`H-S5-06`** | Sector 5 (Grants/Journal/Gate) | `executor_ref` (and Concrete `executor`) Target-Resolution Ordering Paradox at Steps 7b/7c/8/10c vs Steps 9/10d (`ReadOnlyJournalOverlay` vs `SPEC-03 §3.2` Revocation Independence) | Internal contradiction / state-machine ordering paradox | `tier-1` | `SPEC-06 §4 Steps 7b–10d`, `§6(1)`, `SPEC-03 §3.2`, `SPEC-00 §2` |
| 57 | **`H-S5-07`** | Sector 5 (Grants/Journal/Gate) | Missing Normative `1-to-1` `reservation <-> settlement` Replay Reconciliation Rules (`JOURNAL_LOST`) in `SPEC-06 §6` | Clean-room ambiguity / unconstrained edge case (persisted-journal tamper bypass) | `tier-1` | `SPEC-06 §6(1)/(6)` vs `§2.2(3)`, `invocation.schema.json` |
| 58 | **`H-S5-08`** | Sector 5 (Grants/Journal/Gate) | Live `recovery` / `boundary` Chain-Header Authentication Contradicts `recovery.body` Schema (No `block_hash`) and `ChainView` Schema (No Non-Tip `header_time`, Only `MTP(11)` `block_times`) | Schema-vs-prose mismatch & clean-room ambiguity | `tier-2` | `SPEC-06 §6(5)`, `invocation.schema.json`, `chainview.schema.json`, `SPEC-02 §2.2` |
| 59 | **`H-S5-09`** | Sector 5 (Grants/Journal/Gate) | Non-Closing `SEAL_SPENT` on `recovery_boundary_height` Confirmed `0x11` Spends (`SPEC-06 §4/§6`) & Pre-Auth `entry.seal` (`SPEC-03 §3.1`) Directly Contradicts `SPEC-02 §6.2` and `registry/refusal-codes.json` | Internal contradiction (spec-vs-spec & spec-vs-registry) | `tier-2` | `SPEC-06 §4 Step 10c/§6(5)`, `SPEC-03 §3.1`, `SPEC-02 §6.2`, `registry/refusal-codes.json` |
| 60 | **`H-S5-10`** | Sector 5 (Grants/Journal/Gate) | `mail/read` `actual_message_meta` Conditional Trigger (`PROFILE-mail-v1 §4.1`) Contradicts Unconditional `"folder" in actual_message_meta` (`SPEC-06 §5`) | Internal contradiction / clean-room ambiguity | `tier-2` | `PROFILE-mail-v1 §4.1`, `SPEC-06 §4 Step 11d/§5(2)`, `profile-mail.schema.json` |
| 61 | **`H-S5-11`** | Sector 5 (Grants/Journal/Gate) | Phase-1 Federated Screening `FencedJournal` `reservation` Entry Omits All Required Wire Fields and Multi-Capability / Non-Count Debit Semantics | Schema-vs-prose mismatch / clean-room ambiguity (under-specified wire serialization) | `tier-1` | `SPEC-07 §3`, `SPEC-06 §6(1)`, `invocation.schema.json`, `runner-contract.schema.json` |
| 62 | **`H-S5-13`** | Sector 5 (Grants/Journal/Gate) | `service-migration` `absent_from_utxo` Fallback Checks Seal Creation Age `(tip_height - p_cre_h)` Instead of Spend Confirmation Depth (1-Block Reorg Bypass) + `256` vs `64` Spend-Hints Schema Capacity Clash | State-machine bypass (reorg-depth bypass) & schema-vs-schema capacity contradiction | `tier-1` | `SPEC-07 §2.2(4a)`, `SPEC-02 §2.2/§6.1`, `manifest.schema.json`, `invocation.schema.json` |
| 63 | **`H-S5-14`** | Sector 5 (Grants/Journal/Gate) | `schemas/manifest.schema.json` `release.allowed_product_prefixes` Omits `.`/`..` Path-Traversal Ban Enforced by `GatekeeperPolicy` and `ReleaseRecord` | Schema-vs-prose / schema-vs-schema mismatch | `tier-2` | `schemas/manifest.schema.json`, `schemas/profile-artifact.schema.json`, `schemas/log.schema.json`, `PROFILE-artifact-v1 §2` |
| 64 | **`H-S5-15`** | Sector 5 (Grants/Journal/Gate) | Release-Gate Rigidity & Unenumerated Allowlist in `CONFORMANCE.md §4` (`11/11` Literal `dual-impl` Header Rule Blocking `chain-tested` Progression, Unenumerated "6 Strong SSH Key Types", & Directory-vs-Git-Tree `160000` Gitlink Check) | Internal contradiction / unconstrained edge case in release-gate specification | `tier-3` | `CONFORMANCE.md §4/§4.1`, `SPEC-00 §5.1` |

---

## 2. Deduplication, Convergence Merge & Scope-Refinement Log

**Zero hypotheses were rejected as hallucinated or refuted.** All 6 removals from the raw 70-item count are clean deduplication merges of independent multi-auditor convergences, plus 3 sub-item scope refinements so no defect is counted twice:

| Original ID / Sub-Item | Disposition | Target Canonical ID | Brief Reason & Preserved Details |
| --- | --- | --- | --- |
| `H-S1-03` (`r1-sec1.md`) | **Merged** | `H-X-01` | 3-way convergence on `session-terminate` vs Step 7b `bearer-sessions` module gate & `session-state(op="close")`. Preserved `H-S1-03`'s pre-refusal `manifest-head` commit risk inside `H-X-01`. |
| `H-S5-12` (`r1-sec5.md`) | **Merged** | `H-X-01` | 3-way convergence on `session-terminate` disabled-module, unknown/closed-session, and required-field divergence (`tier-1` retained from `H-X-01`/`H-S1-03`). |
| `H-S1-04` (`r1-sec1.md`) | **Merged** | `H-X-03` | 3-way convergence on `SL-IDEN-003` (`SPEC-03` vs `SPEC-02` vs `PROFILE-artifact-v1` vs `registry/refusal-codes.json`). Preserved `refusal-codes.json` `NAME_VALUE_INVALID` citation in `H-X-03`. |
| `H-S2-01` (`r1-sec2.md`) | **Merged** | `H-X-03` | 3-way convergence on `SL-IDEN-003` + Tier-2 SPV parity (`TICKET_PROOF_INVALID` vs `WIRE_DUPLICATE` on superseded `{"Link":1}`). All 4 probes preserved in `H-X-03` (`tier-1`). |
| `H-X-02` (draft Part A) | **Merged** | `H-S4-04` | 2-way convergence on `D26-FORK-2` `h_formation` 4-step cascade. `H-S4-04` additionally covers `not_before_height == 0` tip fallback (`H-XM-01` DoS) and invalid `contract_anchor_txid` ambiguity; folded `H-X-02`'s explicit `SPEC-06 §4 Step 8` unanchored + grant-anchored split-brain phrasing into `H-S4-04`. |
| `H-X-04` (draft Part A) | **Merged** | `H-S5-11` | 2-way convergence on Phase-1 federated screening `JournalEntry(kind="reservation")` missing wire fields. `H-S5-11` (`tier-1`) additionally covers `maxItems: 64` cap, `blocks:N` anchor, and permanent unsettled-reservation accumulation. |
| `H-X-06` sub-items (B), (C), (D) | **Scoped / Merged** | `H-S2-02`, `H-S5-09`, `H-S1-11` | `H-X-06` narrowed strictly to `runner-contract.schema.json` closed ABI omissions (`ExecutorCfg.host_id`, `cert_entry_proof`, `contract_assents.operator_min_depth`). Sub-item (B) merged into `H-S2-02` (which adds the optional-`vout` dedup failure); (C) merged into `H-S5-09` (preserving `SPEC-03 §3.1` L102 pre-auth `entry.seal` read-only check); (D) merged into `H-S1-11`. |
| `H-S3-15` sub-item (2) (`r1-sec3.md`) | **Scoped / Merged** | `H-S5-06` | Foreign-executor Step-7b `guardian_slot`/`SUBJECT_ENDED` closure write overlaps `H-S5-06`'s full Steps 7b/7c/8/10c vs 9/10d paradox; `H-S3-15` retained cleanly for sub-item (1) (`SL-ORIG-006` pre-auth `SUBJECT_ENDED` closure on forged ward envelopes). |
| `H-S5-14` secondary note (`r1-sec5.md`) | **Scoped / Merged** | `H-S1-11` | Secondary note on broken `schemas/migration.schema.json` pointer merged into canonical `H-S1-11`; `H-S5-14` (`tier-2`) retained strictly for `manifest.schema.json` `release.allowed_product_prefixes` missing `.`/`..` path-traversal ban. |

*(Cross-references for Round-2 testers: `H-S1-05` is distinct from `H-X-03` [cross-role single-key union within `SPEC-03 §1.2`]; `H-S2-05` and `H-S3-14` are complementary [`require_custody_chain` vs `NamePin`/cold-rotation prose]; `H-S1-02` and `H-S4-11` are distinct [`allow_untyped`/`ClauseObject` vs `verify_notary_act`/`verify_release` Profile `W` + Step 8 `claim_id`]; `H-S4-12` notes `contract_assents.operator_min_depth` cross-tracked in `H-X-06`.)*

---

## 3. Complete Detailed Hypothesis Specifications (64 Surviving Challenges)

### 3.1 Cross-Sector Seam Hypotheses (`H-X-01`, `H-X-03`, `H-X-05`, `H-X-06`)

*(Draft Part A items `H-X-02` and `H-X-04` independently converged with `H-S4-04` and `H-S5-11` and are merged into those canonical sector IDs below; `H-X-01` merges `H-S1-03` + `H-S5-12`; `H-X-03` merges `H-S1-04` + `H-S2-01`; `H-X-06` is scoped to `schemas/runner-contract.schema.json` ABI contradictions while sub-items `(B)`/`(C)`/`(D)` are merged into `H-S2-02`/`H-S5-09`/`H-S1-11`.)*

#### `H-X-01`: `seallink-owner-command/1` (`command = "session-terminate"`) Cross-Spec Contradiction with Disabled `bearer-sessions` Module, Pre-Refusal `manifest-head` Commit Risk, & Underspecified `session-state(op="close")` Journal Entry

*(3-way independent convergence: merges `H-S1-03` (`r1-sec1.md`) and `H-S5-12` (`r1-sec5.md`) into canonical `H-X-01`.)*

- **Actor / Seam:** Host Control Plane (`SPEC-03 §6`) <-> Wire Module Gate (`SPEC-01 §7 Step 7b`, `CONFORMANCE.md §1.1`, `registry/object-types.json`) <-> `FencedJournal` (`SPEC-06 §5–§6`, `schemas/invocation.schema.json`)
- **Exact Normative Citations:**
  - `CONFORMANCE.md §1.1` (L25): fail-closed `enabled_modules = {"core"}` default; discriminated sub-kind table gates `seallink-owner-command/1` (`command == "approve-pii-disclosure"`) under `federated-screening`, omitting `command == "session-terminate"`.
  - `registry/object-types.json` (L118): registers `seallink-owner-command/1` under `"module": "core"`.
  - `spec/SPEC-01-wire-and-crypto.md §7` Step 7b (L215): gates `seallink-journal-entry/1` (`kind ∈ {"session-state", "session-use"}`) under `bearer-sessions` (`ACTION_UNSUPPORTED` with zero journal writes), while gating ONLY `command == "approve-pii-disclosure"` on `seallink-owner-command/1` (NOT `session-terminate`).
  - `spec/SPEC-03-identity-and-custody.md §6` (`SL-IDEN-011`, L202–L204): *"Upon admitting `session-terminate` (`level >= 1`), the host MUST close `arguments.session_id` durably in `FencedJournal` (appending `session-state` with `op = "close"` strictly **before** appending the `owner-command` `nonce`, so a CAS fencing split between writes can never burn the command nonce while leaving the terminated session open, matching `SPEC-06 §5`)."*
  - `spec/SPEC-06-grants-and-delegation.md §5` (L188) & `§6(1)` (L211): every `entry_n` MUST pass full `SPEC-01 §7` wire validation on append and replay; `session-state` `op == "close"` MUST reference an existing live non-closed session (`SESSION_INVALID` on live append, `JOURNAL_LOST` on replay); `FencedJournal` MUST enforce `enabled_modules` on `session-state` (`ACTION_UNSUPPORTED` live, `JOURNAL_LOST` on replay).
  - `schemas/invocation.schema.json#/$defs/OwnerCommand` (`command = "session-terminate"`, `arguments` carries ONLY `{session_id, reason}`) vs. `#/$defs/JournalEntry` (`kind = "session-state"`, `body.required = ["session_id", "grant_id", "slot_binding", "op", "request_id", "nonce", "expires_at", "recorded_at"]`).
- **Gap Class:** Internal cross-spec contradiction + clean-room ambiguity (journal commitment divergence & pre-refusal write hazard)
- **Predicted Backlog Tier:** `tier-1` (release-blocking: breaks `core`-only host zero-write `ACTION_UNSUPPORTED` invariants and makes `FencedJournal` hash-chain commitments `c(n)` non-deterministic across clean-room Go/Rust/Python implementations)
- **Deep Rules-Lawyer Analysis:**
  1. **Disabled-module self-contradiction & pre-refusal `manifest-head` write hazard under default `enabled_modules = {"core"}`:** A valid L1/L2 `seallink-owner-command/1` with `command = "session-terminate"` passes `SPEC-01 §7` Step 7b on a `core`-only host, authenticates the caller (committing `manifest-head` in `verify_owner_command` if `manifest.seq` advanced!), and then hits `SPEC-03 §6` L204 requiring `append("session-state", op="close")`. Under `SPEC-06 §6(1)` L211, `FencedJournal` MUST refuse `ACTION_UNSUPPORTED` when `"bearer-sessions"` is disabled (leaving an already-committed `manifest-head` violating `CL-4` zero-write `ACTION_UNSUPPORTED`!), or if `append` bypassed Step 7b it writes an entry that bricks restart replay with `JOURNAL_LOST`!
  2. **Unknown / already-closed `session_id` contradiction:** `SPEC-03 §6` never specifies behavior when `arguments.session_id` does not name an active open bearer session (e.g., unknown ID, already-closed bearer session, or an `agent/session` runtime ID). `SPEC-06 §5/§6` forbids orphan or duplicate `session-state(op="close")` (`SESSION_INVALID` live, `JOURNAL_LOST` on replay) AND `session-state.body` requires `grant_id` and `slot_binding` which do not exist for an unknown session — yet `SPEC-03 §6` neither authorizes a no-op (writing only `nonce`) nor mandates refusing `SESSION_INVALID`.
  3. **Underspecified `session-state(op="close")` wire fields causing `c(n)` divergence:** Even when `arguments.session_id` IS an open bearer session with `bearer-sessions` enabled, `SPEC-03 §6` never specifies the exact values for required `request_id`, `nonce`, `expires_at`, and `recorded_at` in `session-state.body` (and whether reusing `cmd.payload.nonce` collides with an earlier `(grant_id, nonce)` entry in `journal.nonces`). Because `c(n)` commits to exact canonical JCS bytes of `entry_n`, independent implementations cannot produce matching journal commitments.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Probe A (Core-only module clash):* Default verifier (`enabled_modules = {"core"}`) evaluates a valid L1 `seallink-owner-command/1` (`command = "session-terminate"`, `arguments = {"session_id": S_live_or_unknown, "reason": "halt"}`, with bumped `manifest.seq`) -> Step 7b permits it, Step 14 collides with `FencedJournal` `enabled_modules` (`ACTION_UNSUPPORTED` after `manifest-head` write, or `JOURNAL_LOST` on restart replay).
  - *Probe B (Unknown/closed session & field derivation):* With `enabled_modules = {"core", "bearer-sessions"}`, evaluate valid `session-terminate` targeting (i) unknown `S_unknown`, (ii) already-closed `S_closed`, and (iii) live open bearer session `S_live` (inspecting exact emitted `session-state` fields `request_id`, `nonce`, `expires_at`, `recorded_at`, `c(n)`, and `replay_persisted_entries` round-trip).
- **Close Correct Variant (Negative Control):**
  - L1 `seallink-owner-command/1` (`command = "agent-dispatch"` or L2 `command = "keyholder-halt"`) on `enabled_modules = {"core"}` writes only `manifest-head` (if bumped) + `nonce(scope="owner-command")` and replays cleanly.
- **Merged Convergence Notes (from `H-S1-03` & `H-S5-12`):**
  - *CAS witness mutation on `core`-only (`H-S1-03`, `SL-IDEN-011` / `CL-4`):* In `SPEC-03 §6` Step (14), committing `manifest-head` before `FencedJournal.append("session-state", op="close")` fails `ACTION_UNSUPPORTED` on `enabled_modules = {"core"}` leaves both the `manifest-head` entry persisted AND `external_witness` advanced (`pos + 1`), breaking `CONFORMANCE.md §1.1`'s zero-journal-write `ACTION_UNSUPPORTED` invariant.
  - *Non-bearer / already-closed `session_id` (`H-S5-12`, `P2-S5-01`):* `OwnerCommand(session-terminate).arguments` carries only `{session_id, reason}` and can target an `agent/session` runtime ID, an unknown ID, or an already-closed bearer session; `SPEC-03 §6` neither authorizes a nonce-only no-op nor specifies `SESSION_INVALID` vs `ACTION_UNSUPPORTED`, and omits exact derivation rules for `session-state.body.{request_id, nonce, expires_at, recorded_at}` (including whether reusing `cmd.payload.nonce` collides in `journal.nonces`).
- **Exact Round-2 Check:** Inspect `verify_owner_command`, `validate_wire` Step 7b, and `FencedJournal.append` / `replay_persisted_entries` in `tools/seallink_verifier.py` across Probes A and B (including `manifest-head` pre-refusal write count and `replay_restart_check=True`).

---

#### `H-X-03`: Four-Way `SL-IDEN-003` Normative Contradiction (`SPEC-03` vs `SPEC-02` vs `PROFILE-artifact-v1` vs `registry/refusal-codes.json`) on `nostr.names.*`, `nostr.relays` Keys, Dormant `{"p": H}` Subsets/`BranchKeySpec`, & Superseded Case-Fold Aliases

*(3-way independent convergence: merges `H-S1-04` (`r1-sec1.md`) and `H-S2-01` (`r1-sec2.md`) into canonical `H-X-03`.)*

- **Actor / Seam:** Identity Name-Value Validation (`SPEC-03 §1.1–§1.2`) <-> Tier-1 Ledger Name Parsing (`SPEC-02 §3.2`) <-> Tier-2 SPV Name History (`PROFILE-artifact-v1.md §3`) <-> Refusal Registry (`registry/refusal-codes.json`)
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §1.1` (`SL-IDEN-002`, L23) & `§1.2` (`SL-IDEN-003`, L43; `SL-IDEN-004`, L44; `D26-FIX-04`, `D26-FIX-11`): mandates on-curve BIP-340 secp256k1 validation on direct `nostr`, EVERY `nostr.names.<k>` value, **AND EVERY `nostr.relays` map key**; mandates `SL-IDEN-003` key-disjointness across the **combined `nostr` key set (`nostr` string, ALL `nostr.names.*` values, AND ALL `nostr.relays` map keys)** against `owner_policy` and `link.*`; mandates dormant `{"p": H}` checks against `(i)` full `owner_policy`, `(ii)` nested `BranchKeySpec` `m`-of-`n` sub-clauses, `(iii)` revealed `manifest.role_policies.<role>` / `signatures.policy` / combined `nostr` key set, and `(iv)` proper subsets `S ⊂ R` (all size `2..|R|-1` when `|R| <= 8`; size `2` and `|R|-1` when `|R| >= 9`); and mandates duplicate-key / case-fold reserved-alias rejection (`{"Link":1}` -> `WIRE_DUPLICATE`) on superseded historical owner-authored updates across `resolve_name`, role-policy walks, AND **Tier-2 SPV**.
  - `spec/SPEC-02-ledger-and-names.md §3.2(3)` (`SL-LDGR-005`, L138): mandates on-curve validation ONLY for `"EVERY direct link.* key AND EVERY nostr / nostr.names.* entry"` (omitting `nostr.relays` map keys), explicitly restricts key-disjointness to **`"nostr/nostr.names._ strictly"`**, and limits dormant `{"p": H}` checks to single keys and full `op_xs`.
  - `profiles/PROFILE-artifact-v1.md §3` (`SL-ARTF-005`, L52, L71): repeats the narrower pre-`D26` rule for Tier-2 SPV — omitting `nostr.relays` keys from on-curve validation, explicitly restricting **`"NIP-05 disjointness strictly on names._"`**, omitting proper-subset / `BranchKeySpec` / combined-`nostr` dormant `{"p": H}` checks, omitting superseded case-fold reserved-alias rejection (`"strictly <= 520 B + valid Restricted JCS (strict no-LF)"`), and mapping value failures to `TICKET_PROOF_INVALID` rather than `WIRE_DUPLICATE`.
  - `registry/refusal-codes.json` (L39, `NAME_VALUE_INVALID`): explicitly narrows off-curve rejection to `"in link.* or nostr.names.*"` (omitting `nostr.relays` keys).
- **Gap Class:** Direct normative cross-spec & registry contradiction (Tier-1 vs Tier-2 parity break)
- **Predicted Backlog Tier:** `tier-1` (release-blocking: causes clean-room Tier-1 vs Tier-2 verifiers — and two Tier-1 verifiers reading `SPEC-02` vs `SPEC-03` — to return opposite `ADMIT` vs `REFUSE` verdicts on identical on-chain name values)
- **Deep Rules-Lawyer Analysis:**
  When `D26-FIX-04` and `D26-FIX-11` hardened `SPEC-03 §1.1–§1.2`, the parallel normative specifications in `SPEC-02 §3.2` L138, `PROFILE-artifact-v1.md §3` L71, and `registry/refusal-codes.json` L39 were left with explicit contradictory wording (`"strictly on names._"`, omitting `nostr.relays` map keys, omitting proper-subset & `BranchKeySpec` dormant `{"p": H}` pins, and omitting superseded-update case-fold alias enforcement in Tier-2 SPV).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Probe A (non-`_` `nostr.names` collision):* `{"link":{"notary":"<K_not>"},"nostr":{"names":{"_":"<K_n1>","alt":"<K_not>"}}}` -> `SPEC-03` refuses `NAME_VALUE_INVALID`/`TICKET_PROOF_INVALID`; `SPEC-02`/`PROFILE-artifact-v1` `ADMIT`.
  - *Probe B (`nostr.relays` map-key collision & off-curve):* `{"link":{"grant":"<K_g>"},"nostr":{"names":{"_":"<K_n1>"},"relays":{"<K_own_or_offcurve>":["wss://relay.example.com"]}}}` -> `SPEC-03` refuses; `SPEC-02`/`PROFILE-artifact-v1`/`refusal-codes.json` `ADMIT`.
  - *Probe C (proper-subset dormant `{"p": H}`):* 3-of-3 `owner_policy` `[02<xA>, 02<xB>, 02<xC>]` with `{"link":{"grant":{"p":"<SHA256(JCS({'m':2,'pks':[xA,xB]}))>"}}}` -> `SPEC-03` refuses; `SPEC-02`/`PROFILE-artifact-v1` `ADMIT`.
  - *Probe D (Tier-2 superseded case-fold alias):* Historical superseded owner-authored update `{"Link":1}` inside `seallink-tier2-name-history/1` -> `SPEC-03 §1.2` requires `WIRE_DUPLICATE`; `PROFILE-artifact-v1 §3` omits check (or maps to `TICKET_PROOF_INVALID`).
- **Close Correct Variant (Negative Control):**
  - `{"link":{"grant":"<K_g>"},"nostr":{"names":{"_":"<K_n1>","alt":"<K_n2>"},"relays":{"<K_n1>":["wss://relay.example.com"]}}}` where all keys are valid on-curve secp256k1 x-only pubkeys and `{K_n1, K_n2}` is disjoint from `{K_own, K_g}` -> both Tier-1 and Tier-2 `ADMIT`.
- **Merged Convergence Notes (from `H-S1-04` & `H-S2-01`):**
  - *Schema typing (`H-S1-04`):* `schemas/name-value.schema.json#/properties/nostr/oneOf/1/properties/relays/propertyNames` (L66) explicitly types every `nostr.relays` map key as `XOnlyPubkey64`, reinforcing `SPEC-03 §1.1` L23 against `SPEC-02 §3.2` L138 (`nostr/nostr.names._ strictly`) and `registry/refusal-codes.json` L39 (`in link.* or nostr.names.*`). Note also the edge case of an off-curve `nostr.relays` map key with an empty relay list (`{"<off_curve_64hex>": []}`).
  - *Tier-2 SPV refusal-code parity (`H-S2-01`):* `PROFILE-artifact-v1.md §3` L52/L71 maps Tier-2 name-value errors to `TICKET_PROOF_INVALID` while `SPEC-03 §1.2` L44 explicitly requires `WIRE_DUPLICATE` for superseded historical case-fold aliases (`{"Link":1}`) across `resolve_name`, role-policy walks, AND Tier-2 SPV.
- **Exact Round-2 Check:** Execute Probes A, B, C, and D against BOTH Tier-1 `resolve_name` (`tools/seallink_verifier.py`) AND Tier-2 SPV `verify_tier2_name_history_page` (`tools/seallink_ref.py`) to classify Badge I (code misses any probe in Tier-1 or Tier-2) vs Badge II/III (code enforces `SPEC-03` while `SPEC-02`, `PROFILE-artifact-v1`, and `registry/refusal-codes.json` contradict it).

---

#### `H-X-05`: Cross-Spec Contract Continuity Contradiction (Emancipated Wards) & Autonomous `0x13` Voluntary-Rebind Contract Lockout

- **Actor / Seam:** Emancipation & `0x13` Voluntary Rebind (`SPEC-04 §5.1, §6.1`) <-> Contract Participant Binding & Termination (`SPEC-05 §2.1, §2.3`, `schemas/contract.schema.json`) <-> Contract-Bound Grants (`SPEC-06 §4 Step 8`)
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(4)` (L265, `D24-FIX-09` / `F-21`): *"Emancipated-adult contract continuity: once a ward origin emancipates to `capacity == "autonomous"`, the emancipated adult MAY exercise and terminate pre-emancipation contracts identifying them by `ward_origin_id` using their live `effective_binding`'s `link.grant` policy (matching both grant issuer and recipient against `ward_origin_id` via the verified live `effective_binding`)."*
  - `spec/SPEC-05-contracts-and-credentials.md §2.1(1)` (L29): *"For any grant bound to `contract_id`, BOTH the grant's `issuer` and its `recipient` MUST correspond to distinct parties listed in `contract.parties[]` (`CONTRACT_TERMS_MISMATCH` otherwise): by exact `(name, registration, compiled scriptPubKey)` for named actors (`recipient.mode = "name"` ...), or exact BIP-340 `signing_policy` match..."* (omits `ward_origin_id` / `effective_binding`).
  - `spec/SPEC-05-contracts-and-credentials.md §2.3(3)` (L79): specifies live `effective_binding` `link.grant` resolution ONLY `"for an emancipated adult party named via ward_origin_id"`, not for an autonomous origin-certified party whose `party.name_pin` (`B_1`) underwent `0x13 VOLUNTARY_REBIND` (overwriting `B_1` with `"{}"` and making `B_1` permanently refuse `ORIGIN_BINDING_INVALID` per `SPEC-04 §6.1` L257).
  - `schemas/contract.schema.json#/$defs/Contract/properties/parties`: autonomous party branch forbids `ward_origin_id` and has no `origin_id` property.
- **Gap Class:** Cross-spec prose contradiction + unresolved cross-actor lifecycle seam
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **Direct contradiction (`SPEC-04 §6.1` vs `SPEC-05 §2.1`):** Under `SPEC-04 §5.1` (`SL-ORIG-011`, `D26-FORK-1`), an emancipated ward's new `owner_policy` MUST share zero x-coordinates with its pre-emancipation guardian `owner_policy`, and a ward party in `contract.parties[]` has no `signing_policy` or `name_pin`. Any clean-room implementer following `SPEC-05 §2.1` L29's exact `(name, registration, compiled scriptPubKey)` / `signing_policy` rule refuses EVERY grant issued by or to an emancipated adult under a pre-emancipation contract (`CONTRACT_TERMS_MISMATCH`), directly contradicting `SPEC-04 §6.1` L265.
  2. **Autonomous `0x13` voluntary-rebind contract lockout (`SPEC-04 §6.1` -> `SPEC-05 §2.1, §2.3`):** When an autonomous origin-certified actor (`id/alice`, `origin_id = O`, `B_1`) concludes a multi-year contract `C` (listing `name_pin = B_1`, `signing_policy = G_1`) and later performs a lawful `0x13 VOLUNTARY_REBIND` to `(id/alice2, B_2, P_2)`, `B_1` is cleared to `"{}"` and permanently refuses `ORIGIN_BINDING_INVALID` on live resolution. Neither `SPEC-05 §2.1` nor `SPEC-05 §2.3` specifies following `B_1`'s historical `link.origin` -> `origin_bundle` -> live `effective_binding` (`B_2`) for autonomous parties — locking a lawfully rebound autonomous actor out of terminating `C` (`seallink-termination/1`) and issuing/receiving fresh grants under `C`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Probe A (Emancipated ward grant):* Ward `id/alice` concludes contract `C` (`ward_origin_id = O`), emancipates to State 4 (`P_adult != P_guardian`), and issues an autonomous grant bound to `C`: `SPEC-05 §2.1` says `CONTRACT_TERMS_MISMATCH`, while `SPEC-04 §6.1` says `ADMIT`.
  - *Probe B (Post-`0x13` autonomous termination/grant):* Autonomous origin-certified `id/alice` (`B_1`) concludes contract `C` (`either_of_2` seal), performs `0x13 VOLUNTARY_REBIND` to `B_2` (`link.grant = G_2`), and signs `seallink-termination/1` (`either_party`) under `G_2` supplying `origin_bundle`: `verify_termination` fails `ORIGIN_BINDING_INVALID` / `WIRE_SIGNATURE` on `B_1`.
- **Close Correct Variant (Negative Control):**
  - Autonomous party `id/alice` rotates `link.grant` `G_1 -> G_2` in-place on `B_1` (without `0x13` rebind) and signs `seallink-termination/1`: `SPEC-05 §2.3` L79 resolves `B_1`'s rotated live `link.grant` and `ADMIT`s.
- **Exact Round-2 Check:** Inspect `verify_termination` and Step 8 contract-participant binding in `tools/seallink_verifier.py` for both Probe A (emancipated ward grants) and Probe B (post-`0x13` autonomous party termination / contract-bound grants).

---

#### `H-X-06`: Closed `schemas/runner-contract.schema.json` ABI Omissions Blocking Normative Own-Host `cert_entry_proof`, `ExecutorCfg.host_id`, and `contract_assents` `operator_min_depth` Inputs

*(Scoped cleanly to `runner-contract.schema.json` ABI contradictions; draft sub-items (B) `chainview.schema.json` `OP_RETURN`, (C) `SEAL_SPENT` sole-exception, and (D) broken `migration.schema.json` pointer are merged into canonical `H-S2-02`, `H-S5-09`, and `H-S1-11` respectively.)*

- **Actor / Seam:** Normative Conformance Runner Schema (`schemas/runner-contract.schema.json`) <-> Host Identity / Auth Statements (`SPEC-03 §3.1`) <-> Contract Assents (`SPEC-05 §2.2`)
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §3.1` (L102, `D26-FIX-16` / `H-XM-13`): own-host statements (`config-section`, `root-rotate`, `root-cancel`) require verifying `local_host_id / expected_host_id / executor_cfg.host_id` (`DEVICE_UNAUTHORIZED` if omitted).
  - `schemas/runner-contract.schema.json#/$defs/ExecutorCfg`: enforces `"additionalProperties": false` and omits `host_id`.
  - `schemas/runner-contract.schema.json#/$defs/SecurityCase` (`runner = "cert_entry_proof"`): enforces `"additionalProperties": false` on `inputs` and omits `local_host_id`, `expected_host_id`, `pending_override`, `trusted_origin_issuer_pins`, and `allow_localhost_fido2`.
  - `spec/SPEC-05-contracts-and-credentials.md §2.2(1)` (L43, `H-S4-16`): `verify_contract_assents` invokes `verify_assent` Steps 2–7 enforcing `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`).
  - `schemas/runner-contract.schema.json#/$defs/SecurityCase` (`runner = "contract_assents"`): enforces `"additionalProperties": false` on `inputs` and omits `operator_min_depth` (also cross-noted in `H-S4-12`).
- **Gap Class:** Schema-vs-prose ABI contradiction
- **Predicted Backlog Tier:** `tier-2` (fix before rc — prevents schema-valid conformance vectors from exercising normative `ExecutorCfg.host_id`, own-host `cert_entry_proof`, and `contract_assents` `operator_min_depth` paths across Go/Rust/Python runners)
- **Deep Rules-Lawyer Analysis:**
  Because `schemas/runner-contract.schema.json` is part of the 41-file normative corpus (`CONFORMANCE.md §4.1`) and enforces `"additionalProperties": false` on `ExecutorCfg` and every `SecurityCase.inputs` variant:
  1. No schema-valid vector can pass `executor_cfg.host_id` (explicitly named in `SPEC-03 §3.1` L102) or test own-host `config-section`/`root-rotate`/`root-cancel` statements inside `cert_entry_proof` (missing `local_host_id`, `expected_host_id`, `pending_override`, `trusted_origin_issuer_pins`, `allow_localhost_fido2`).
  2. No schema-valid `contract_assents` vector can supply a non-default `operator_min_depth` to test `SPEC-05 §2.2` L43's `0x01`/`0x02` assent-anchor depth check (`CHAIN_DEPTH_INSUFFICIENT`) inside `verify_contract_assents`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Probe A:* `SecurityCase(runner="cert_entry_proof")` certifying a valid `config-section` statement passing `local_host_id: "host-a"` (or any runner passing `executor_cfg: {..., "host_id": "host-a"}`) -> rejected by Draft 2020-12 validation against `schemas/runner-contract.schema.json`.
  - *Probe B:* `SecurityCase(runner="contract_assents")` passing `operator_min_depth: 6` -> rejected by `schemas/runner-contract.schema.json`.
- **Close Correct Variant (Negative Control):**
  - `SecurityCase(runner="statement")` passing `local_host_id: "host-a"` (without `executor_cfg.host_id`) and `SecurityCase(runner="assent")` passing `operator_min_depth: 6` both validate cleanly against `schemas/runner-contract.schema.json`.
- **Exact Round-2 Check:** Inspect `tools/run_vectors.py` (`cert_entry_proof`, `contract_assents`, `ExecutorCfg` parsing) and `tools/seallink_verifier.py` (`verify_cert_entry_proof`, `verify_contract_assents`, `verify_statement`) to check how `executor_cfg.host_id`, own-host `cert_entry_proof`, and `contract_assents` `operator_min_depth` are wired.

---

### 3.2 Sector 1 — Wire, Crypto, Constraint Algebra & Hardware Auth (`H-S1-01`, `H-S1-02`, `H-S1-05`–`H-S1-11`)

*(Sector 1 raw items `H-S1-03` and `H-S1-04` converged with Cross-Sector/Sector-2/Sector-5 findings and are canonically presented in `H-X-01` and `H-X-03` above.)*

#### `H-S1-01`: `registry/constraints.json` Directly Contradicts `SPEC-01 §6.2` (`D27-FORK-2`) on Schema-Type-Aware `prefix`/`suffix` Narrowing (+ Standalone Narrowing Operand-Form & `ActionProfileOverride` `"boolean"` Gaps)

- **Actor / Seam:** Delegator -> Delegate / Executor capability attenuation (`SL-WIRE-016`, `SL-WIRE-017`, `SL-GRNT-010`) and standalone constraint algebra evaluation.
- **Exact Normative Citations:**
  - `spec/SPEC-00-architecture.md §5.1` (`SL-ARCH-010`, line 113): *"Prose defines normative behavior; the 10 normative `registry/*.json` files ... define exact identifiers, grammars, and required outcomes. If prose, schemas, registries, and test vectors disagree, the specification release is defective."*
  - `spec/SPEC-01-wire-and-crypto.md §6.2` (`SL-WIRE-016`, lines 173, 180–181, 185)
  - `registry/constraints.json`: `/predicates/0/arg_types` (line 10), `/predicates/3/narrowing_rule` (`prefix`, line 36), `/predicates/4/narrowing_rule` (`suffix`, line 44), `/predicates/5/narrowing_rule` (`range`, line 52), and `/predicates/{1,2,3,4,5,6}/match_rule` (lines 19, 27, 35, 43, 51, 59)
  - `schemas/runner-contract.schema.json`: `#/$defs/ActionProfileOverride/properties/arg_types` (lines 9234–9243)
- **Gap Class:** Schema/registry-vs-prose mismatch (direct normative contradiction) + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking — direct contradiction inside a frozen 41-file normative SSOT registry enabling privilege widening on `uint53` / untyped arguments if a clean-room implementation encodes `registry/constraints.json`).
- **Deep Rules-Lawyer Analysis:**
  1. `SPEC-01 §6.2` (lines 180–181, 185) normatively restricts `eq`/`in` narrowing of a parent `prefix` or `suffix` predicate via `D27-FORK-2` (`SBUG-001`):
     > *"narrowing a parent `prefix`/`suffix` predicate with a child `eq`/`in` predicate is **schema-type-aware**: it is permitted ONLY when the constrained argument `k` has declared schema type `"string"` (in `registry/actions.json` `arg_types` or local action profile `arg_types`...), and MUST fail closed (`false` / **`GRANT_CHILD_WIDER`**) on `"uint53"` arguments (such as `mail/list.page` and `agent/guardian-message.revision`) or on unknown/unregistered argument types."*
  2. However, the normative machine-readable registry `registry/constraints.json` still encodes the **pre-`D27-FORK-2` type-blind narrowing rules** on lines 36 and 44:
     - `prefix.narrowing_rule`: `"(child.op == 'prefix' and child.operand.startswith(parent.operand)) or (child.op == 'eq' and isinstance(child.operand, str) and child.operand.startswith(parent.operand)) or (child.op == 'in' and all(v.startswith(parent.operand) for v in child.operand))"`
     - `suffix.narrowing_rule`: `"(child.op == 'suffix' and child.operand.endswith(parent.operand)) or (child.op == 'eq' and isinstance(child.operand, str) and child.operand.endswith(parent.operand)) or (child.op == 'in' and all(v.endswith(parent.operand) for v in child.operand))"`
     Neither rule mentions `arg_type == "string"` at all. Because `eq("10")` matches JSON integer `10` (`uint53`) while `prefix("1")` matches JSON strings ONLY, following `registry/constraints.json` violates attenuation soundness ($M(\text{child}) \not\subseteq M(\text{parent})$) on any `uint53` or untyped custom-action field.
  3. **Secondary narrowing/schema gaps on the same seam:**
     - `SPEC-01 §6.2` line 173 mandates operand-form validation *"strictly BEFORE match evaluation (`D25-FIX-14` / `M11`)"* but does not explicitly state that standalone `predicate_narrows(child, parent)` ALSO runs operand-form validation on both `child` and `parent` before checking narrowing. Correspondingly, `registry/constraints.json` line 52 (`range.narrowing_rule`) writes `int(parent.min) <= int(child.min) <= int(child.max) <= int(parent.max)` without `is_canonical_uint64_str(...)` (so malformed `{"range": ["05", "10"]}` passes naive `int()`), and `not_in.narrowing_rule` (line 28) accepts empty `{"in": []}` via `set([]).isdisjoint(...)` if operand form is not checked first.
     - `schemas/runner-contract.schema.json#/$defs/ActionProfileOverride/properties/arg_types` (lines 9234–9243) restricts declared argument types to `"enum": ["string", "uint53"]`, omitting `"boolean"` even though `registry/constraints.json` line 10 explicitly declares `"arg_types": ["string", "boolean", "uint53"]` (and `eq` accepts boolean operands).
- **Concrete Counterexample Input Sketch:**
  - *Positive control (invalid narrowing that `registry/constraints.json` wrongly permits):* Custom action `com.example/query` with `arg_types: {"page": "uint53"}` (or omitted `arg_types`), parent `where: {"page": {"prefix": "1"}}`, child `where: {"page": {"eq": "10"}}` (or `{"in": ["10", "11"]}`). Under `SPEC-01 §6.2` this MUST refuse `GRANT_CHILD_WIDER` (`false`); under `registry/constraints.json` line 36 it evaluates `true`, after which invocation argument `{"page": 10}` (integer `uint53`) satisfies child `eq("10")` even though it violates parent `prefix("1")`. Similarly, standalone `predicate_narrows({"range": ["05", "10"]}, {"range": ["0", "20"]})` or `predicate_narrows({"in": []}, {"not_in": ["a"]})` violates operand form.
  - *Close correct variant (negative control):* Same `parent: {"prefix": "1"}` and `child: {"eq": "10"}` on an argument with declared `arg_type == "string"` (e.g., `mail/read` `folder` or `agent/brief` `task_id` or `mail/list` `max_bytes`), which MUST pass (`true`) because `arg_type == "string"` guarantees `v` is a JSON string.
- **Exact Round-2 Check:**
  1. Inspect `tools/seallink_verifier.py` (or constraint helper) to verify whether the reference verifier enforces `arg_type == "string"` in `predicate_narrows` (expected: yes -> **Badge I** spec/registry contradiction in `registry/constraints.json`, or **Badge II** if any call site such as contract `machine_terms` / R8.5 / standalone narrows omits `arg_types`!).
  2. Test standalone `predicate_narrows` in `tools/` with malformed operands (`{"range": ["05", "10"]}`, `{"in": []}`, `{"in": ["b", "a"]}`, `{"prefix": ""}`) and check `tools/speclint.py` for whether it lints `registry/constraints.json` against `D27-FORK-2`.

---

#### `H-S1-02`: Standalone `ClauseObject` & `allow_untyped` Wire-Validation Trilemma / Unknown-Member Bypass (`SPEC-01 §7` vs `SPEC-05 §2.1(2)` vs `runner-contract.schema.json`)

- **Actor / Seam:** Core Wire Library / Conformance Runner (`raw_wire` with `allow_untyped: true`) and Contract Clause Discloser -> Executor (`SL-WIRE-005`, `SL-WIRE-010`, `SL-WIRE-018`, `SL-CONT-002`).
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md §1` (`SL-WIRE-005`, line 21): *"and standalone untyped `ClauseObject` (`text` ONLY, when neither `"type"` nor `"payload"` is present and keys are a subset of `{"text", "title", "machine_terms"}`; `ClauseObject` carries no `terms_text` member). All other untyped objects (including `name-value` objects, which lack a root `type`) have **NO** `\n` exception."*
  - `spec/SPEC-01-wire-and-crypto.md §7` (`SL-WIRE-018`, Steps 6–9b, lines 213–250): Step 6 unconditionally requires `type` -> `WIRE_TYPE`; `allow_untyped` and `ClauseObject` are never mentioned in `SPEC-01 §7` (and Step 9b.1 omits `MachineClauseTerms.not_before_height < not_after_height`).
  - `spec/SPEC-05-contracts-and-credentials.md §2.1(2)` (line 30): *"Standalone `ClauseObject` wire validation (`raw_wire` with `allow_untyped: true` in `vectors/RUNNERS.md`) executes `SPEC-01 §7` Steps 1–5 with `CLAUSE_LF_PATHS` (`text` LF allowed strictly when neither `type` nor `payload` is present and keys are a subset of `{"text", "title", "machine_terms"}`), enforces `<= 65536` bytes (`WIRE_SIZE`), validates closed `schemas/contract.schema.json#/$defs/ClauseObject` (`WIRE_MEMBER`), and runs Step 9b.1 (`not_before_height < not_after_height` -> `WIRE_INTEGER`) and Step 9b.5 (predicates, `allowed_where_predicates`, and unique quota tuples -> `WIRE_CONSTRAINT`), bypassing envelope Steps 6–7."*
  - `schemas/contract.schema.json`: `#/$defs/ClauseObject` (lines 23–33, `minProperties: 1`, `additionalProperties: false`) & `#/$defs/MachineClauseTerms` (lines 6–22).
  - `schemas/runner-contract.schema.json`: `raw_wire` `inputs` (lines 6073–6109 — offers ONLY `allow_untyped: boolean` and `expected_type: string`, with NO `clause_object` or `expected_schema` flag).
- **Gap Class:** Internal contradiction / clean-room ambiguity / closed-schema bypass
- **Predicted Backlog Tier:** `tier-2` (fix before rc — forces clean-room `raw_wire` implementations into a three-way divergence on `allow_untyped: true`).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-01 §7` and `SPEC-05 §2.1(2)` assign conflicting meanings to untyped wire validation (`raw_wire` with `allow_untyped: true`), and `schemas/runner-contract.schema.json` provides no discriminator between a generic untyped JCS object (e.g., `{"a":1}` or `{}` or `ClaimObject`) and a standalone `ClauseObject`:
  1. **If a clean-room runner applies `SPEC-05 §2.1(2)` to ALL `allow_untyped: true` inputs:** every generic untyped JCS vector (e.g., `{"a":1,"b":2}`, `{}`, or `ClaimObject` `{"key":"dob","value":"2000-01-01"}`) fails closed `ClauseObject` schema validation with `WIRE_MEMBER` instead of passing!
  2. **If a clean-room runner triggers `ClauseObject` validation ONLY via the `SL-WIRE-005` key-subset heuristic (`keys != ∅` and `keys ⊆ {"text","title","machine_terms"}`):** then an adversarial/malformed `ClauseObject` carrying an unknown extra member — e.g., `{"machine_terms":{"capabilities":[{"action":"mail/read","target":"mailbox:id/alice:work","where":{"folder":{"in":["b","a"]}}}]},"extra":1}` or `{"text":"hello","extra":1}` — fails the subset test, **bypasses** `ClauseObject` closed-schema validation (`additionalProperties: false`), `<= 65536` B `WIRE_SIZE`, Step 9b.1 `WIRE_INTEGER`, and Step 9b.5 `WIRE_CONSTRAINT`, and returns `PASS` instead of `WIRE_MEMBER`! Likewise, `{}` (`minProperties: 1` violation) bypasses `ClauseObject`.
  3. **If a clean-room runner follows `SPEC-01 §7` literally (stopping after Step 5 whenever `allow_untyped: true`):** standalone `ClauseObject` inputs violating `<= 65536` B, closed `ClauseObject` schema, Step 9b.1, or Step 9b.5 wrongly return `PASS`.
  4. **Additional ambiguity on `"type"` presence:** Neither `SPEC-01` nor `SPEC-05` specifies what `raw_wire(allow_untyped=true)` MUST do when the input DOES carry an unregistered `"type": "seallink-unknown/1"` (bypass Step 6 vs refuse `WIRE_TYPE`), nor does `SPEC-01 §7` document the `ClauseObject` `65536` B ceiling or `MachineClauseTerms` Step 9b.1 check.
- **Concrete Counterexample Input Sketch:**
  - *Positive control (ambiguous / bypass input under `raw_wire(allow_untyped=true)`):*
    - (a) `{"text":"valid text","unknown_field":1}` (extra member on a `ClauseObject`: `PASS` under subset heuristic / Step-5-only, `WIRE_MEMBER` under unconditional `ClauseObject`);
    - (b) `{"a":1,"b":2}` or `{}` (generic untyped JCS: `WIRE_MEMBER` under unconditional `ClauseObject`, `PASS` under generic untyped JCS);
    - (c) `{"machine_terms":{"capabilities":[{"action":"mail/read","target":"mailbox:id/alice:work","where":{"folder":{"in":["b","a"]}}}]},"extra":1}` (unsorted `in` + extra field — `PASS` under subset heuristic!).
    - (d) `{"text":"line1\nline2","extra":1}` (Step 4d `WIRE_STRING` before Step 8 `WIRE_MEMBER`, asymmetric with `seallink-card/1` `{"type":"seallink-card/1","role":"line1\nline2","extra":1}`).
  - *Close correct variant (negative control):* `{"text":"line1\nline2","title":"Clause 1"}` with `allow_untyped: true` (valid `ClauseObject`, `<= 65536` B, keys subset of `{"text","title","machine_terms"}`), which MUST pass under every `ClauseObject`-aware implementation.
- **Exact Round-2 Check:**
  Inspect `tools/seallink_verifier.py` (`verify_wire` / `allow_untyped`) and `vectors/RUNNERS.md` + `vectors/wire-jcs-and-hashes.json` / `vectors/constraints-and-schemas.json` to determine which of Interpretations 1/2/3 the reference implementation actually uses, and test counterexamples (a)–(d) directly against `tools/` to classify **Badge I** vs **Badge II**.

---

#### `H-S1-05`: `SL-IDEN-003` Pre-Reveal Dormant `{"p": H}` Check Does Not Test Cross-Role Unions of Observed Single-Key Roles

- **Actor / Seam:** Name Owner -> Verifier (`resolve_name`, `SL-IDEN-003`).
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §1.2` (`SL-IDEN-003`, line 43): *"NOR may any dormant (unrevealed) `{"p": H}` pin ... equal `SHA256(JCS({"m": m', "pks": S}))` for ANY threshold `1 <= m' <= len(S)` over the lexicographically re-sorted x-only key list `S` of: (i) full `owner_policy` (`op_xs`), (ii) any nested `BranchKeySpec` `m-of-n` sub-clause of `owner_policy` (`kind == "branch"`), (iii) any revealed `manifest.role_policies.<role>`, `signatures.policy`, or combined `nostr` key set, or (iv) any proper subset `S ⊂ R` of each such key set `R`"*
- **Gap Class:** Unconstrained edge case (bounded pre-reveal defense-in-depth gap)
- **Predicted Backlog Tier:** `tier-3` (track — post-reveal verification when `link.grant` is actually disclosed via `issuer.role_policy` / `signatures.policy` still enforces full pairwise key disjointness; this gap affects ONLY pre-reveal `resolve_name` rejection of dormant pins).
- **Deep Rules-Lawyer Analysis:**
  Clauses (i)–(iv) of `SPEC-03 §1.2` test `H_policy(m', S)` over subsets `S` drawn strictly from **individual** key sets `R` (each role separately). When an actor has a single-key `owner_policy` (`K_owner`), a direct single-key `link.cred` (`K_cred`), and/or a direct `nostr` key (`K_nostr`), EVERY individual key set `R` has cardinality `|R| == 1`. Consequently, a dormant pin `link.grant = {"p": SHA256(JCS({"m": 1, "pks": sorted([K_owner, K_cred])}))}` (combining two keys BOTH publicly visible on chain in the exact same name output!) is NOT generated by any of (i)–(iv) and passes `resolve_name` undetected until `link.grant` is later revealed. (Checking size-2 pairs across the union of all observable on-chain/context keys would close this in $O(K^2)$ where $K$ is tiny on a 520-byte name value; conversely, if this is intentionally out-of-scope, `SPEC-03` should state that dormant pin probing is per-role-set only.)
- **Concrete Counterexample Input Sketch:**
  - *Positive control:* `owner_policy = {"kind": "key", "pk": "02" + K_owner}`, `name_value = {"link": {"cred": K_cred, "grant": {"p": SHA256(JCS({"m": 1, "pks": sorted([K_owner, K_cred])}))}}}`. Every individual role set has size 1, so none of (i)–(iv) checks `sorted([K_owner, K_cred])`.
  - *Close correct variant (negative control):* `owner_policy = {"kind": "multisig", "m": 2, "pks": sorted(["02" + K1, "02" + K2])}`, `name_value = {"link": {"grant": {"p": SHA256(JCS({"m": 1, "pks": sorted([K1, K2])}))}}}` — caught by (i) -> `NAME_VALUE_INVALID`.
- **Exact Round-2 Check:**
  Test the positive control against `tools/seallink_verifier.py` (`resolve_name`) to confirm whether `tools/` checks only per-set `(i)–(iv)` (**Badge I** / intentional design boundary) or also tests cross-role union pairs (**Badge II** if spec and code differ).

---

#### `H-S1-06`: `webauthn-fido2` Explicit Empty `expected_hosts: []` Truthiness Fallback Bypass + Core Wire Step 1 (`SPEC-01 §7 Step 9b.4`) vs Domain-Verifier `(allowed_origins, allow_localhost_fido2)` Layering Ambiguity

- **Actor / Seam:** WebAuthn/FIDO2 Signer -> Core Wire Library / Domain Verifiers (`verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `admit_and_reserve`, `verify_session_open`).
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md §4.1` (`SL-WIRE-012`, lines 74, 91–93):
    - Line 74: *"derive `eff_rp = expected_rp_id or executor_cfg.expected_rp_id or verifier.expected_rp_id` uniformly"*
    - Line 92: *"an exact entry in an explicitly configured native-client `allowed_origins` list strictly matching an allowlisted native prefix (`android:apk-key-hash:<non-empty>` or `ios:bundle-id:<non-empty>`, empty by default ...), and verifier initialization MUST fail closed when configured with any invalid `allowed_origins` entry"*
    - Line 93: *"(i) if `expected_hosts` / `executor_cfg.expected_hosts` is explicitly configured, use that exact set; ... (iii) otherwise, for ALL FIDO2 objects **without `service_id`** (`seallink-owner-command/1`, `seallink-statement/1`, `seallink-invocation/1`, `seallink-session-open/1`), **`expected_hosts` MUST default mandatorily to `{expected_rp_id}`**"*
  - `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.4` (line 246): *"verify cryptographic self-consistency of every signature (including `SSHSIG`, `webauthn-fido2` cryptographic/authenticatorData/clientDataJSON self-consistency — with domain verifiers authoritatively enforcing `expected_rp_id`, `expected_hosts`, and `required_presence` per `§4.1` and `SPEC-03 §5–§6`)"*
  - `spec/SPEC-03-identity-and-custody.md §5` Step (1) (line 179) & Step (8) (line 186); `§6` Step (1) (line 202); `spec/SPEC-06-grants-and-delegation.md §4 Step 1` (line 128) vs `§5` Step 1 (line 180: *"(SPEC-01 §7, including local FIDO2 allowed origins)"*).
  - `schemas/runner-contract.schema.json`: `expected_hosts` / `expected_origin_hosts` (lines 669, 903, 1565, 2190, 3295, 3727, 3838 — `type: "array"` with NO `minItems: 1`, so `[]` is schema-valid) and `raw_wire.inputs` (lines 6073–6109 — omits `allow_localhost_fido2` and `allowed_fido2_origins`).
- **Gap Class:** Bypass / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc — subtle security bypass for native-only deployments + clean-room layering break between Core Wire Library and Tier-1 Verifier).
- **Deep Rules-Lawyer Analysis:**
  1. **Explicit empty `expected_hosts = []` vs omitted `expected_hosts = None` (Native-Only Bypass):** A native-only mobile deployment configures `allowed_origins = ["ios:bundle-id:com.example.app"]` and explicitly sets `expected_hosts = []` (valid under `runner-contract.schema.json`) to allow ZERO web origins. Because `SPEC-01 §4.1` line 74 models fallback with Python truthiness (`expected_rp_id or executor_cfg.expected_rp_id or verifier.expected_rp_id`) and line 93 says *"if `expected_hosts` / `executor_cfg.expected_hosts` is explicitly configured, use that exact set ... otherwise ... default mandatorily to `{expected_rp_id}`"* without warning against truthiness coercion (`[]` vs `None`), an implementation writing `expected_hosts or executor_cfg.expected_hosts or [eff_rp]` **silently treats `expected_hosts = []` as omitted and falls back to `{expected_rp_id}` (or parsed `service_id`)**, admitting web origin `https://<rp_id>` despite the explicit empty web-origin set! (Likewise, neither `SPEC-01` nor `SPEC-03` specifies whether malformed entries inside `expected_hosts` — e.g., `["https://example.com/path"]`, `["http://evil.com"]`, `["https://127.0.0.1"]` — fail closed globally at initialization/entry like `allowed_origins` on line 92, or merely fail to match.)
  2. **Step 1 (`SPEC-01 §7 Step 9b.4`) vs Domain-Verifier `(allowed_origins, allow_localhost_fido2)` Layering Gap:** `CONFORMANCE.md §1` defines **Core Wire Library** (`SPEC-00`, `SPEC-01`) as an independent layer called at Step 1 of every domain verifier. In `SPEC-01 §7 Step 9b.4` (line 246), Step 9b.4 checks `webauthn-fido2` `clientDataJSON` self-consistency (which rejects `http://localhost` unless `allow_localhost_fido2 = true` and rejects `android:`/`ios:` unless `allowed_origins` contains the exact origin!). While `SPEC-06 §5` line 180 mentions passing local FIDO2 allowed origins into Step 1, `SPEC-01 §7 Step 9b.4`, `SPEC-03 §5` Step (1), `SPEC-03 §6` Step (1), and `SPEC-06 §4` Step 1 do NOT state that `verify_wire` accepts `(allowed_origins, allow_localhost_fido2)` or that all 6 FIDO2 domain verifiers MUST forward BOTH flags into Step 1. A clean-room implementation whose Step 1 calls unparameterized `verify_wire(raw_bytes, enabled_modules)` will **reject EVERY valid `http://localhost[:port]` (`allow_localhost_fido2 = true`) and EVERY valid native (`android:`/`ios:`) assertion at Step 1 with `WIRE_SIGNATURE`** before Step 8 / Step 11 / Step 5.5 can ever execute (and will also flip refusal precedence on expired/invalid-nonce native or localhost `auth-challenge` messages from `AUTH_CHALLENGE_INVALID` / `AUTH_CHALLENGE_EXPIRED` to `WIRE_SIGNATURE`!).
- **Concrete Counterexample Input Sketch:**
  - *Positive control 1 (native-only `expected_hosts = []` bypass):* Valid `fido2-es256` `seallink-owner-command/1` (or `seallink-auth-challenge/1`) with `rp_id = "example.com"`, `clientData.origin = "https://example.com"`, verifier configured with `expected_rp_id = "example.com"`, `allowed_fido2_origins = ["ios:bundle-id:com.example.app"]`, and **`expected_hosts = []`** (or `expected_origin_hosts = []`). MUST refuse `WIRE_SIGNATURE`; truthiness fallback wrongly admits!
  - *Positive control 2 (Step 1 layering break):* Valid `fido2-es256` `seallink-auth-challenge/1` with `rp_id = "localhost"`, `service_id = "http://localhost:3000/login"`, `clientData.origin = "http://localhost:3000"`, `allow_localhost_fido2 = true` (or native `android:apk-key-hash:abc` with `allowed_fido2_origins = ["android:apk-key-hash:abc"]`), AND an expired `expires_at` (Step 7). MUST refuse `AUTH_CHALLENGE_EXPIRED` (or ADMIT when unexpired) — an unparameterized Step 1 refuses `WIRE_SIGNATURE`!
  - *Close correct variant (negative control):* Same `seallink-owner-command/1` with `expected_hosts` omitted (`None`), `expected_rp_id = "example.com"`, `clientData.origin = "https://example.com"` -> MUST ADMIT (defaults to `{"example.com"}` over `https://:443`).
- **Exact Round-2 Check:**
  Inspect `tools/seallink_verifier.py` across all 6 FIDO2 domain verifiers (`verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, `admit_and_reserve`, `verify_session_open`) and `verify_wire` to check: (a) whether `expected_hosts = []` / `expected_origin_hosts = []` uses `is not None` vs truthiness `or`, (b) whether all 6 verifiers forward BOTH `allowed_fido2_origins` AND `allow_localhost_fido2` into Step 1 `verify_wire`, and (c) how malformed `expected_hosts` entries behave.

---

#### `H-S1-07`: Transport Endpoint Clause (4) Uppercase-Scheme `forbidden_schemes` Bypass (`JAVASCRIPT:`, `DATA:`, `HTTP:`) & Non-Numeric-Port Host Fallthrough (`localhost:ssh`, `localhost:80?a=1`), Plus Clause (1)/(3) `HTTPS://` & Non-`ssh` `ssh://` Contradictions

- **Actor / Seam:** Untrusted Entity Card (`seallink-card/1` `transports[].address`) or `seallink-statement/1` (`transport-binding` `subject.endpoint`) -> Verifier (`SPEC-01 §7 Step 9b.2`, `registry/locator-schemes.json`).
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.2` (lines 235–241):
    - Lead-in sentence (line 235): *"any scheme in `forbidden_schemes` (`http`, `ws`, `javascript`, `data`, `file`, ... `ssh`, ... — with `ssh://` permitted strictly on `transport == "ssh"` transport-binding / card transport entries ...)"*
    - Clause (1) (line 235): *"`transport ∈ {"https", "https-tls-spki"}` MUST carry scheme `https://` (case-normalized before dispatch) passing strict `HttpsUri`..."*
    - Clause (2) (line 235): *"`transport == "nostr"` MUST carry either `nostr:<nip19>` passing `LocatorUri` validation OR `wss://` (case-normalized) passing strict `RelayUri`..."*
    - Clause (3) (line 235): *"any other authority-bearing `<scheme>://` endpoint normalizes `scheme` to lowercase FIRST, requires `^[a-z][a-z0-9+.-]{1,15}$`, enforces `ssh://` rules when `scheme == "ssh"`, delegates `https`/`wss`/`blossom`/`sftp`/`ipfs`/`seallink` and all `forbidden_schemes` directly to the strict `LocatorUri` rules below"*
    - Clause (4) (line 235): *"any colon-bearing endpoint without `://` rejects all `forbidden_schemes` and authority-requiring schemes (`https`, `wss`, `blossom`, `sftp`, `ipfs`, `seallink` — forbidding opaque `https:127.0.0.1` / `wss:127.0.0.1`), delegates `magnet:` and `nostr:` directly to `LocatorUri` validation, extracts the authority candidate preceding `/` or `?` and rejects any `%` / `%25` zone-ID in that authority candidate, any unbracketed `::`, and any bare or uncompressed IPv6 literal (`ipaddress.ip_address(auth_cand)`...), enforces `split_authority_host_port` + `<public-host>` + safe `%XX` / no-`//` / no-percent-decoded-dot-segment path hygiene on bare `[ipv6]:port[/path]` and `<host>:<digits>[/path]` ... and otherwise requires strict RFC 3986 opaque `<scheme>:<opaque>` syntax without `@` and with valid `%[0-9A-Fa-f]{2}` (e.g. `signal:alice.42`)"*
    - Unknown-scheme `LocatorUri` (line 241): *"for non-authority `<scheme>:<opaque>` reject bare/compressed/uncompressed IPv6 literals and zone-IDs ... as well as non-public `<host>:<digits>` authorities (`localhost:80/admin`, `meta.internal:80/v1`)"*
  - `schemas/card.schema.json` (line 46): `transports[].address` has no scheme regex at Step 8; `schemas/manifest.schema.json` (line 347): `TransportBindingSubject.endpoint` has no scheme regex at Step 8; `schemas/common.schema.json` (lines 219, 227, 242): `HttpsUri`, `LocatorUri`, `RelayUri` require lowercase schemes.
- **Gap Class:** Bypass + internal contradiction + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking for the Clause (4) `JAVASCRIPT:`/`DATA:`/`FILE:`/`HTTP:` uppercase-scheme `forbidden_schemes` bypass and `localhost:ssh` / `localhost:80?a=1` SSRF/XSS fallthrough; `tier-2` for Clause (1)/(3) `HTTPS://` and Clause (3) non-`ssh` `ssh://` contradictions).
- **Deep Rules-Lawyer Analysis:**
  Four concrete defects sit in `SPEC-01 §7 Step 9b.2` line 235:
  1. **Clause (4) missing scheme lowercasing & lowercase-only scheme restriction -> `forbidden_schemes` bypass:** Unlike Clause (3) (which explicitly mandates *"normalizes `scheme` to lowercase FIRST, requires `^[a-z][a-z0-9+.-]{1,15}$`"*), Clause (4) neither lowercases `scheme` before testing `forbidden_schemes` / authority-requiring schemes NOR restricts the fallback opaque `<scheme>:<opaque>` to lowercase `^[a-z][a-z0-9+.-]{1,15}$` (RFC 3986 §3.1 defines `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, which allows uppercase `A-Z`!). Because `Card.transports[].address` and `TransportBindingSubject.endpoint` have NO lowercase-scheme regex at Step 8, a clean-room verifier following Clause (4) literally accepts **`JAVASCRIPT:alert(1)`**, **`DATA:text/html,<script>`**, **`FILE:/etc/passwd`**, **`HTTP:127.0.0.1`**, and **`HTTPS:127.0.0.1`**!
  2. **Clause (4) & line 241 non-numeric port / `?query` SSRF-host fallthrough (`localhost:ssh`, `meta.internal:admin`, `localhost:80?a=1`):** Both Clause (4) (line 235) and unknown-scheme `LocatorUri` (line 241) guard non-public hosts ONLY for `<host>:<digits>[/path]` (numeric ports) and IPv6 literals. Because `"localhost"`, `"home.arpa"`, `"localdomain"`, and `"meta.internal"` (lengths `9..13 <= 15`; `.` is a legal RFC 3986 scheme character!) all match `^[a-z][a-z0-9+.-]{1,15}$`, **`localhost:ssh`**, **`localhost:http`**, **`meta.internal:admin`**, **`home.arpa:v1`** skip `<host>:<digits>` and **pass as valid opaque `<scheme>:<opaque>` URIs**! Moreover, if `[/path]` in `<host>:<digits>[/path]` splits strictly on `/` (not `?`), then **`localhost:80?a=1`** and **`meta.internal:80?x=1`** have `"80?a=1"` (non-digits!) after `:`, bypassing `<host>:<digits>` and passing as valid opaque URIs!
  3. **Clause (1)/(2)/(3) uppercase-scheme acceptance contradiction (`HTTPS://example.com`, `WSS://relay.example.com`, `SSH://prod.example.com:22`):** Clauses (1)–(3) say *"case-normalized before dispatch"* / *"normalizes `scheme` to lowercase FIRST ... delegates `https`/`wss`/... directly to the strict `LocatorUri` rules"* (and `SPEC-03 §3.1` line 95 says `canonicalize_endpoint` lowercases scheme). Implementer A lowercases the full string's scheme prefix (`"https://example.com"`) before calling `HttpsUri`/`LocatorUri` and **accepts** `HTTPS://example.com`; Implementer B lowercases `scheme` only for dispatch and passes the raw `"HTTPS://example.com"` to `HttpsUri` (`^https://`) / `LocatorUri` (`^[a-z]...`) and **refuses `WIRE_STRING`**!
  4. **Clause (3) omits the `transport == "ssh"` guard for `ssh://`:** The lead-in sentence of line 235 explicitly rules *"with `ssh://` permitted strictly on `transport == "ssh"` transport-binding / card transport entries"*, yet Clause (3) four lines later states *"enforces `ssh://` rules when `scheme == "ssh"`"* without requiring `transport == "ssh"`. Thus `{"transport": "matrix", "endpoint": "ssh://example.com:22", ...}` or `{"transport": "custom", "address": "ssh://example.com:22"}` is forbidden by the lead-in sentence and allowed by Clause (3).
- **Concrete Counterexample Input Sketch:**
  - *Positive controls (invalid endpoints that bypass literal Clause (4) / diverge across Clause (1)/(3)):*
    - (a) `seallink-card/1` `transports: [{"transport": "custom", "address": "JAVASCRIPT:alert(1)"}]` or `"DATA:text/html,x"` or `"HTTP:127.0.0.1"` -> MUST refuse `WIRE_STRING`;
    - (b) `seallink-card/1` `transports: [{"transport": "ssh", "address": "localhost:ssh"}]` or `"localhost:80?a=1"` or `"meta.internal:admin"` -> MUST refuse `WIRE_STRING`;
    - (c) `seallink-card/1` `transports: [{"transport": "https", "address": "HTTPS://example.com/api"}]` (uppercase scheme ambiguity: `PASS` vs `WIRE_STRING`);
    - (d) `seallink-card/1` `transports: [{"transport": "matrix", "address": "ssh://example.com:22"}]` (`ssh://` on non-`ssh` transport: lead-in says `WIRE_STRING`, Clause (3) allows).
  - *Close correct variant (negative control):* `seallink-card/1` `transports: [{"transport": "ssh", "address": "ssh://prod.example.com:22"}, {"transport": "signal", "address": "signal:alice.42"}, {"transport": "https", "address": "https://example.com/api"}]` -> MUST pass Step 9b.2.
- **Exact Round-2 Check:**
  Run counterexamples (a)–(d) (and `seallink-statement/1` `transport-binding` equivalents, plus `LocatorUri` `"localhost:ssh"` / `"localhost:80?a=1"`) through `tools/seallink_verifier.py` (`validate_transport_endpoint`, `validate_locator_uri`) to classify **Badge I** vs **Badge II**.

---

#### `H-S1-08`: Under-Specified `canonicalize_endpoint(s.endpoint)` Hash Preimage for `transport-binding` `statement-head` `subject_scope_key` (`SPEC-03 §3.1`)

- **Actor / Seam:** Statement Signer / Verifier -> `FencedJournal` `statement-head` Anti-Rollback Watermark (`SPEC-03 §3.1`, `SPEC-06 §6`).
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §3.1` (lines 93–95):
    - `subject_scope_key = SHA256(canonical_JCS({"scope": scope_obj, "statement_kind": statement_kind}))`
    - Line 95: *"`"transport-binding"` -> `scope_obj = {"endpoint": canonicalize_endpoint(s.endpoint), "transport": lowercase(s.transport)}` (`endpoint` is REQUIRED by `schemas/manifest.schema.json#/$defs/TransportBindingSubject` and MUST be canonicalized per RFC 3986 / RFC 5952 before hashing `subject_scope_key` — lowercasing scheme and DNS/IPv6 host, compressing IPv6 literals to canonical RFC 5952 form, stripping scheme default ports **such as** `:443` for `https`/`wss`/`blossom` and `:22` for `ssh`/`sftp`, and normalizing a bare trailing root `/` path with no query to empty path — so equivalent endpoint spellings share one anti-rollback `statement-head` watermark, `D26-FIX-03` / `H-S1-08`)"*
  - `schemas/invocation.schema.json`: `#/$defs/JournalEntry` (`statement-head`, lines 1013–1031: `scope_key` is stored verbatim in the journal entry and hashed into `c(n) = H_tag("seallink-journal-step/1", c(n-1) || JCS(entry_n))`).
- **Gap Class:** Clean-room ambiguity (under-specified cryptographic hash preimage)
- **Predicted Backlog Tier:** `tier-2` (fix before rc — any clean-room divergence in `canonicalize_endpoint` produces a DIFFERENT `scope_key` SHA-256, breaking BOTH cross-spelling anti-rollback protection AND `dual-impl` byte-identical `FencedJournal` hash-chain commitments!).
- **Deep Rules-Lawyer Analysis:**
  Because `canonicalize_endpoint(s.endpoint)` is directly hashed into `scope_key`, which is written into `FencedJournal` and chained into `c(n)`, it requires a **closed, byte-deterministic algorithm**, not an illustrative list. `SPEC-03 §3.1` line 95 leaves four exact behaviors unspecified:
  1. **Open-ended default-port table (`"such as"`):** Saying *"stripping scheme default ports **such as** `:443` for `https`/`wss`/`blossom` and `:22` for `ssh`/`sftp`"* does not close the port map. One implementation strips ONLY `{https: 443, wss: 443, blossom: 443, ssh: 22, sftp: 22}`; another also strips RFC standard ports for built-in transports in `TransportKind` (`xmpp://:5222`, `xmpps://:5223`, `matrix://:8448`, `smtps://:465`, `imaps://:993`, `sips://:5061`).
  2. **RFC 3986 §6.2.2.1–6.2.2.2 percent-encoding normalization:** Saying *"canonicalized per RFC 3986 / RFC 5952"* leaves ambiguous whether lowercase hex escapes in paths/queries MUST be uppercased (`%2f` -> `%2F`, `%c3%a9` -> `%C3%A9` per RFC 3986 §6.2.2.1) and/or unreserved percent-encodings decoded (`%41` -> `A`, `%7e` -> `~` per RFC 3986 §6.2.2.2), or whether paths/queries are kept byte-verbatim!
  3. **Non-`://` endpoints (`SPEC-01 §7 Step 9b.2` Clauses 4 & 5):**
     - Bare `[ipv6]:port[/path]` (e.g., `[2606:4700:4700:0000::0001]:22/` vs `[2606:4700:4700::1]:22`): does `canonicalize_endpoint` apply RFC 5952 compression, lowercase IPv6 hex, strip trailing `/`, and/or strip `:22` when `transport == "ssh"`?
     - Bare `host/` vs `host` (Clause 5, e.g., `matrix.example.org/` vs `matrix.example.org`): is trailing root `/` stripped?
     - Bare `host:22` vs `host` (Clause 4 vs Clause 5 for `transport == "ssh"`): is `:22` stripped based on `s.transport` or ONLY for `<scheme>://`?
  4. **Empty query edge case:** Does `https://example.com/?` (empty query after `?`) count as *"no query"* or preserve `/`?
- **Concrete Counterexample Input Sketch:**
  - *Positive control (divergence pair):* Statement 1 (`seq=2`) with `transport: "com.example/xmpp"`, `endpoint: "xmpps://chat.example.com:5223/"` (or `transport: "https-tls-spki"`, `endpoint: "https://example.com/a%7eb"` or `transport: "ssh"`, `endpoint: "[2606:4700:4700:0000::000A]:22/"`), followed by Statement 2 (`seq=1`) with `endpoint: "xmpps://chat.example.com"` / `"https://example.com/a~b"` / `"[2606:4700:4700::a]:22"`. Two clean-room implementations compute different `scope_key` digests — one refuses `MANIFEST_ROLLBACK` while the other emits `ADMIT` with a second `statement-head` entry!
  - *Close correct variant (negative control):* Statement 1 (`seq=2`) with `endpoint: "https://example.com:443/"` followed by Statement 2 (`seq=1`) with `endpoint: "https://example.com"` — unambiguously shares `canonicalize_endpoint == "https://example.com"` and MUST refuse `MANIFEST_ROLLBACK`.
- **Exact Round-2 Check:**
  Inspect `canonicalize_endpoint` (or `_statement_scope_key`) in `tools/seallink_verifier.py` to record its exact closed default-port map, whether it normalizes `%xx` / unreserved octets, and how it handles bare `[ipv6]:port[/path]` / `host/` / `/?`, then verify whether `SPEC-03 §3.1` matches it (**Badge I** under-specification vs **Badge II** if non-`://` IPv6 compression fails anti-rollback).

---

#### `H-S1-09`: Per-`signer_class` `statement-head` Monotonicity Ambiguities (`role` Equal-`seq` Anchor, Cross-Class Equal-`seq` Replay Overwrite Under `D27-FIX-03`, and Obsolete `runner-contract.schema.json` / Seed `latest` Ordering)

- **Actor / Seam:** Owner (`link.grant` `signer_class = "role"`) & Local Device (`sets.devices` `signer_class = "device"`) -> Local Verifier `FencedJournal` (`SL-IDEN-006`, `SL-GRNT-014`).
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §3.1` (line 102): *"a **`device`** statement MUST satisfy `seq >= max(prev_device_seq, prev_role_seq)` (refusing `MANIFEST_ROLLBACK` on any `seq` below either class's watermark, or at equal `seq` unless `statement_id` equals the latest committed head, preventing an L2 device from rolling back an owner `link.grant` statement); an owner **`role`** (`link.grant`) statement MUST satisfy `seq >= prev_role_seq` (and at equal `seq`, `statement_id` MUST equal the latest committed head so old `role` statements cannot roll back a newer `device` statement, while a fresh owner `role` statement with `prev_role` absent or `seq > prev_role_seq` ALWAYS supersedes any compromised device even if that device published `seq = 2^53 - 1`!) as **`JournalEntry(kind = "statement-head")`** strictly **after** full statement verification succeeds (evaluating the idempotent write-skip strictly against the **same `signer_class`'s own persisted head `prev_own`** — skipping a write ONLY when `prev_own` is already persisted with `prev_own.seq == seq` AND `prev_own.statement_id == statement_id`, NEVER skipping a `device` `statement-head` write solely because the cross-class rollback floor `max(prev_device_seq, prev_role_seq)` was satisfied by `prev_role`, `D27-FIX-03` / `SBUG-004`)."*
  - `spec/SPEC-06-grants-and-delegation.md §6` (lines 211, 219)
  - `schemas/invocation.schema.json`: `#/$defs/JournalEntry` (`statement-head`, line 1018)
  - `schemas/runner-contract.schema.json`: `#/$defs/StatementHeadSeed` (lines 8058–8091) & `statement-head` description (line 9131: *"Monotonic anti-rollback statement sequence watermark per `(issuer_name, issuer_registration, statement_kind, signer_class, scope_key)` ... (D20-DEC-9)"*)
- **Gap Class:** Internal contradiction / clean-room ambiguity / schema-vs-prose mismatch
- **Predicted Backlog Tier:** `tier-2` (fix before rc — clean-room divergence on cross-class equal-`seq` recovery & journal restart replay).
- **Deep Rules-Lawyer Analysis:**
  Three concrete ambiguities/contradictions exist in the cross-class `statement-head` state machine:
  1. **Ambiguous `"equal seq"` anchor for `signer_class == "role"` (`seq == prev_role_seq` vs `seq == latest.seq`):**
     Suppose `device` commits `(device, seq=5, ID_D5)` while `prev_role` is absent (or `prev_role = (1, ID_R1)`), so `latest = (5, ID_D5)`. Now the owner publishes a fresh `link.grant` (`role`) recovery statement `(role, seq=5, ID_R5)` (`ID_R5 != ID_D5`):
     - Under Clause 2 of `SPEC-03 §3.1` line 102 (*"a fresh owner `role` statement with `prev_role` absent or `seq > prev_role_seq` ALWAYS supersedes any compromised device"*), `R5` MUST **ADMIT** (anchoring `"equal seq"` strictly to `prev_role is not None and seq == prev_role.seq`).
     - Yet under a literal reading of `SPEC-06 §6` line 211 (*"`role` bounded below by `prev_role` + latest-head check on equal `seq`"*), a clean-room implementer who tests `if latest and seq == latest.seq and statement_id != latest.statement_id: refuse MANIFEST_ROLLBACK` **REFUSES `R5` with `MANIFEST_ROLLBACK`** whenever the owner's fresh recovery `seq` happens to equal the compromised device's `seq`!
  2. **Same-class equal-`seq` `statement_id` overwrite on `FencedJournal` `append` / `replay_persisted_entries` under `D27-FIX-03`:**
     Trace this 3-step sequence under `SPEC-03 §3.1` line 102:
     - Step 1: `device` publishes `D5` `(device, seq=5, ID_D5)` -> `prev_device = (5, ID_D5)`, `prev_role = None`, `latest = (5, ID_D5)`.
     - Step 2: `role` supersedes with `R5` `(role, seq=5, ID_R5)` -> `prev_device = (5, ID_D5)`, `prev_role = (5, ID_R5)`, `latest = (5, ID_R5)`.
     - Step 3: `device` re-signs the exact payload `R5` `(device, seq=5, ID_R5)`:
       - Cross-class check: `floor = max(5, 5) = 5`; `seq == floor` and `ID_R5 == latest.statement_id (ID_R5)` -> **ADMIT!**
       - `D27-FIX-03` write-skip: `prev_own` (`prev_device`) is `(5, ID_D5) != (5, ID_R5)` -> **MUST append `JournalEntry(kind="statement-head", signer_class="device", seq=5, statement_id=ID_R5)`!**
     - The persisted journal now legitimately contains `(device, 5, ID_D5)`, `(role, 5, ID_R5)`, `(device, 5, ID_R5)` — **two `signer_class = "device"` entries at equal `seq = 5` with DIFFERENT `statement_id`s**! Neither `SPEC-03 §3.1` nor `SPEC-06 §6` specifies the exact `FencedJournal.append` / `replay_persisted_entries` semantic-replay check for `statement-head` entries; any clean-room implementation enforcing per-class immutability (`prev_own.seq == seq => prev_own.statement_id == statement_id`) inside `FencedJournal` will either fail Step 3 live OR fail restart reconstruction with **`JOURNAL_LOST`**!
  3. **Stale `runner-contract.schema.json` description & `StatementHeadSeed` `latest` initialization ambiguity:**
     - `schemas/runner-contract.schema.json` line 9131 still documents the obsolete `D20-DEC-9` purely per-`signer_class` tuple (`(issuer_name, issuer_registration, statement_kind, signer_class, scope_key)`), contradicting `schemas/invocation.schema.json` line 1018 and `SPEC-03 §3.1`.
     - When `JournalSeed.statement_heads[]` contains BOTH a `"device"` seed `(seq=10, ID_D10)` and a `"role"` seed `(seq=2, ID_R2)` for the same scope, the spec never states whether `latest` is initialized from array order (last seed entry) or `max(seq)` — flipping `ADMIT` vs `MANIFEST_ROLLBACK` on replays of `R2` or `D10`.
- **Concrete Counterexample Input Sketch:**
  - *Positive control 1:* `device` commits `(seq=5, ID_D5)`, then `role` submits `(seq=5, ID_R5 != ID_D5)` -> MUST ADMIT (Clause 2), NOT `MANIFEST_ROLLBACK`.
  - *Positive control 2:* `device` commits `(seq=5, ID_D5)` -> `role` commits `(seq=5, ID_R5)` -> `device` commits `(seq=5, ID_R5)` -> restart `replay_persisted_entries()` -> MUST NOT fail `JOURNAL_LOST` (and `prev_device` MUST update to `(5, ID_R5)`).
  - *Positive control 3:* `role` commits `(seq=5, ID_R5)` -> `device` commits `(seq=6, ID_D6)` -> attacker replays old `role` `(seq=5, ID_R5)` -> MUST refuse `MANIFEST_ROLLBACK` (idempotent write-skip `prev_own == (5, ID_R5)` MUST NOT run before the `latest` head check!).
  - *Close correct variant (negative control):* `role` commits `(seq=5, ID_R5)` -> `device` re-signs exact payload `(seq=5, ID_R5)` -> ADMITs and persists `(device, seq=5, ID_R5)` (`D27-FIX-03`), then a second submission of `(device, seq=5, ID_R5)` ADMITs with 0 journal writes.
- **Exact Round-2 Check:**
  Inspect `verify_statement` and `FencedJournal` (`append` / `replay_persisted_entries` / `from_seed`) in `tools/seallink_verifier.py` and execute Positive Controls 1–3 + Negative Control to classify **Badge I** vs **Badge II**.

---

#### `H-S1-10`: Under-Specified Wire Validation Bounds for `nostr:<nip19>`, `magnet:`, and `transport == "age"` (`age1...`) in `SPEC-01 §7 Step 9b.2`

- **Actor / Seam:** Untrusted Entity Card / `profile-section` / `transport-binding` -> Core Wire Validator (`SPEC-01 §7 Step 9b.2`, `registry/locator-schemes.json`).
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.2` (lines 235 Clause 2b, 238, 239)
  - `registry/locator-schemes.json`: `allowed_schemes` (`magnet` lines 68–73, `nostr` lines 75–80)
- **Gap Class:** Clean-room ambiguity / unconstrained edge case
- **Predicted Backlog Tier:** `tier-2` (fix before rc — direct clean-room divergence risk between Go/Rust/Python validators on wire inputs).
- **Deep Rules-Lawyer Analysis:**
  Three specific wire syntax checks in `SPEC-01 §7 Step 9b.2` leave decisive edge cases unspecified:
  1. **`nostr:<nip19>` (`SPEC-01` line 238):** States *"valid NIP-19 prefix (`nevent1`, `naddr1`, `note1`, `npub1`, `nprofile1`) with real BIP-173 Bech32 polymod checksum == `1` ..., strict TLV payload lengths & UTF-8 (`nprofile` 32B Type 0; `nevent` 32B Type 0/2 & 4B Type 3; `naddr` valid UTF-8 Type 0 + mandatory 32B Type 2 + 4B Type 3)"*. It omits:
     - Whether bare `npub1` and `note1` MUST decode to exact `32` bytes (rejecting 0B / 31B / 33B payloads with valid Bech32 checksums), and whether `npub1` / TLV-pubkey bytes must be on-curve secp256k1 or arbitrary 32 bytes;
     - Whether Type `0` is **mandatory** in `nprofile` and `nevent` (and Type `0` and Type `3` are mandatory in `naddr`, noting that line 238 explicitly writes *"mandatory"* ONLY before `32B Type 2` in `naddr`!);
     - Whether duplicate singleton TLV types (two Type 0s in `nprofile`/`nevent`/`naddr`, or two Type 2/3s) are rejected (`WIRE_STRING`) or accepted;
     - Whether BIP-173 5-to-8-bit trailing pad bits MUST be `<= 4` bits and all-zero (standard BIP-173, vs lenient decoding).
  2. **`magnet:` (`SPEC-01` line 239 & `registry/locator-schemes.json` line 71):**
     - `SPEC-01` line 239 says *"requires at least one valid `xt` parameter, validates every `xt` and `xt.*` parameter (case-insensitive parameter keys) against the exact `btmh`/`btih` grammar"*, while `registry/locator-schemes.json` line 71 ABNF writes `magnet:?xt=urn:...` with `xt=` first. Ambiguous whether: (a) `magnet:?xt.0=urn:btmh:1220<64hex>` (indexed `xt.0=` with no bare `xt=`) is valid; (b) `magnet:?dn=foo&xt=urn:btmh:1220<64hex>` (`dn=` before `xt=`) is valid; (c) `btih:<40-hex-or-32-base32>` allows uppercase hex (`[0-9A-Fa-f]{40}`) and/or lowercase base32 (`[A-Za-z2-7]{32}`); and (d) malformed `%ZZ` percent-encoding inside non-key parameter values (e.g., `&dn=foo%ZZ`) is rejected or accepted!
  3. **`transport == "age"` (`SPEC-01` line 235 Clause 2b):** Says *"MUST carry a Bech32 `age1[a-z0-9]{1,256}` recipient key"*. Unclear whether clean-room verifiers enforce ONLY the regex `^age1[a-z0-9]{1,256}$` (which admits non-Bech32 chars `b, i, o, 1` and bogus checksums like `age1biox`) OR real BIP-173 Bech32 checksum + 32-byte X25519 key length (62 chars, `age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}`).
- **Concrete Counterexample Input Sketch:**
  - *Positive controls (clean-room divergence vectors):*
    - `nostr:npub1qqqqqqqqqq<valid_bech32_checksum_for_16_bytes>` (16-byte `npub1` with valid BIP-173 checksum);
    - `nostr:nprofile1<valid_bech32_for_empty_tlv_or_relay_only>` (omits Type 0 pubkey);
    - `magnet:?xt.0=urn:btmh:1220<64hex>` and `magnet:?xt=urn:btih:<40_UPPER_HEX>&dn=bad%ZZ`;
    - `Card.transports: [{"transport": "age", "address": "age1biox1234"}]` (matches `age1[a-z0-9]{1,256}`, fails Bech32 alphabet & checksum).
  - *Close correct variant (negative control):* Valid 32-byte `nostr:npub1...` (63 chars), valid `nprofile1` with 32B Type 0 + `wss://relay.example.com` Type 1, `magnet:?xt=urn:btmh:1220<64lowerhex>&dn=file`, and a valid 62-char Bech32 `age1...` recipient key -> MUST pass across all implementations.
- **Exact Round-2 Check:**
  Inspect `validate_locator_uri` (`nostr`, `magnet`) and `validate_transport_endpoint` (`age`) in `tools/seallink_verifier.py` against all four positive controls to record exact reference behavior and classify **Badge I** vs **Badge II**.

---

#### `H-S1-11`: Broken Schema Pointer (`schemas/migration.schema.json`) in `SPEC-01 §7 Step 9b.4`

*(Absorbs `H-X-06(D)` and the secondary broken-pointer note from `r1-sec5.md#H-S5-14`.)*

- **Actor / Seam:** Core Wire Pipeline implementer (`SPEC-01 §7 Step 9b.4`).
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md §7 Step 9b.4` (line 246): *"Composite bare objects carrying embedded envelopes — specifically `seallink-ticket/1`, `seallink-log-fraud/1` ..., and `MigrationExportBundle` (`schemas/migration.schema.json#/$defs/MigrationExportBundle`) — MUST NOT run cryptographic signature verification on embedded envelopes inside Step 9b.4"*
  - `CONFORMANCE.md §4.1` (line 77) & `spec/SPEC-07-services-and-portability.md §2.2` (line 36): the actual schema file is `schemas/invocation.schema.json#/$defs/MigrationExportBundle`; `schemas/migration.schema.json` does not exist.
- **Gap Class:** Schema-vs-prose mismatch (dangling schema file pointer)
- **Predicted Backlog Tier:** `tier-3` (track / fix pointer before rc; note also that `MigrationExportBundle` has no `type` field and is not in `registry/object-types.json`, so it is validated via `verify_migration` rather than typed Step 6 dispatch).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-01 §7 Step 9b.4` points clean-room implementers to a non-existent file `schemas/migration.schema.json#/$defs/MigrationExportBundle`. Fixing the pointer to `schemas/invocation.schema.json#/$defs/MigrationExportBundle` (and noting it is an untyped carrier object validated inside `verify_migration`) restores `SL-ARCH-010` corpus consistency.
- **Concrete Counterexample Input Sketch:**
  - *Positive control:* Resolving `$ref: "schemas/migration.schema.json#/$defs/MigrationExportBundle"` fails with `FileNotFoundError`.
  - *Close correct variant:* `schemas/invocation.schema.json#/$defs/MigrationExportBundle` resolves cleanly (lines 1071–1091 of `schemas/invocation.schema.json`).
- **Exact Round-2 Check:**
  Check whether `tools/speclint.py` scans `SPEC-*.md` schema pointers (expected: misses prose `schemas/*.schema.json` refs -> **Badge I** doc defect in `SPEC-01 §7 Step 9b.4`).

---

### 3.3 Sector 2 — Namecoin Consensus, Scripts & Ownership Continuity (`H-S2-02`–`H-S2-09`)

*(Sector 2 raw item `H-S2-01` converged with `H-X-03` and `H-S1-04` and is canonically presented in `H-X-03` above.)*

#### `H-S2-02`: `ChainView` `OP_RETURN` Extraction Contradiction (Schema Shadowing Precedence vs Prose Union Merge) and `(vout, script_pubkey_hex, value_sat)` Deduplication Failure When Optional `vout` Is Omitted

*(Absorbs `H-X-06(B)` from `r1-cross-and-review.md`.)*

- **Actor / Seam:** `ChainView` `OP_RETURN` extractor shared across anchor/frame verification (`0x01`–`0x14`, `0x15`–`0x2f`) and `ChainViewSnapshot` schema (`conformance/schemas/chainview.schema.json`).
- **Exact Normative Citations:**
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewOpReturn` (L44–L53: `required: ["script_pubkey_hex", "value_sat"]`, `vout` optional)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewTx/properties/outputs` (L225) & `#/$defs/ChainViewTx/properties/opreturns` (L238)
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (`SL-LDGR-015`, L68) & §5.2 item 1 (`SL-LDGR-010`, L270)
- **Gap Class:** Schema-vs-prose mismatch + unconstrained edge case (both false refusal AND duplicate-`SLNK` bypass)
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **Direct schema-vs-prose contradiction:**
     - `conformance/schemas/chainview.schema.json` L225 (`ChainViewTx.outputs.description`) explicitly states:
       > `"Extraction precedence for OP_RETURN frames is strictly opreturns[] > 6a outputs{} > deprecated opreturn_hex (forbidden for valid/prerequisite transactions; see RUNNERS.md §2.3)."`
     - L238 (`ChainViewTx.opreturns.description`) repeats: `"Explicit OP_RETURN output list (highest extraction precedence over 6a outputs{} and deprecated opreturn_hex)."`
     - Directly contradicting this, `SPEC-02 §2.2` (L68) and `SPEC-02 §5.2` item 1 (L270) mandate **union merging**:
       > "`OP_RETURN` extraction **merges ALL materialized sources** (`opreturns[]`, `outputs{}`, `opreturn_hex`, AND `chain.txs[txid].outputs{}` with exact `(vout, script_pubkey_hex, value_sat)` deduplication so an empty `opreturns: []` can NEVER shadow `outputs{}` or `chain.txs[txid]`, requiring explicit integer `value_sat == 0` on every `SLNK` `OP_RETURN` output in `outputs{}` — NEVER defaulting omitted `value_sat` to `0`, `D26-FIX-11` / `H-S2-10`)."
  2. **Mathematical failure of `(vout, script_pubkey_hex, value_sat)` deduplication when optional `ChainViewOpReturn.vout` is omitted:**
     - `ChainViewOpReturn` (`chainview.schema.json` L47–L51) leaves `vout` **optional**.
     - **Failure Mode A (False Refusal on single valid `SLNK` output):** A valid name update or transaction carries `opreturns: [{"script_pubkey_hex": S, "value_sat": 0}]` (valid per schema, `vout` omitted -> `None`) AND `chain.txs[txid].outputs["0"] = {"script_pubkey_hex": S, "value_sat": 0}` (`vout = 0`). Merging with exact key `(vout, script_pubkey_hex, value_sat)` produces TWO distinct tuples `(None, S, 0)` and `(0, S, 0)` -> spuriously triggers duplicate `SLNK` **`CHAIN_FRAME_INVALID`** on a transaction with only ONE `SLNK` output!
     - **Failure Mode B (Duplicate-`SLNK` Bypass — False Admit):** A hostile transaction carrying TWO identical `SLNK` `OP_RETURN` outputs (at `vout 0` and `vout 1`) represented in `opreturns: [{"script_pubkey_hex": S, "value_sat": 0}, {"script_pubkey_hex": S, "value_sat": 0}]` (schema-valid with `vout` omitted on both) maps BOTH outputs to the exact same dedup key `(None, S, 0)`, collapsing 2 `SLNK` outputs into 1 and **bypassing** `SL-LDGR-010`'s "at most ONE `SLNK` `OP_RETURN` output per transaction" invariant!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Positive Control A (Bypass):** `ChainViewTx` with `opreturns: [{"script_pubkey_hex": "<valid_42B_0x01>", "value_sat": 0}, {"script_pubkey_hex": "<identical_42B_0x01>", "value_sat": 0}]` (omitting `vout`) and no `6a` entries in `outputs{}`. Must refuse `CHAIN_FRAME_INVALID` (2 `SLNK` outputs), but `(vout, spk, val)` dedup collapses them to 1 and **ADMITS**.
  - **Positive Control B (False Refusal):** `ChainViewConfirmedNameUpdate` carrying `opreturns: [{"script_pubkey_hex": "<valid_50B_0x0b>", "value_sat": 0}]` (omitting `vout`) AND `chain.txs[txid].outputs["0"] = {"script_pubkey_hex": "<valid_50B_0x0b>", "value_sat": 0}`. Represents 1 on-chain output, but `(None, S, 0) != (0, S, 0)` produces 2 entries -> spurious `CHAIN_FRAME_INVALID`.
- **Close Correct Variant (Negative Control):**
  - Same single valid `SLNK` output with explicit `"vout": 0` in `opreturns: [{"vout": 0, "script_pubkey_hex": S, "value_sat": 0}]` matching `outputs["0"]` -> deduplicates cleanly to 1 entry `(0, S, 0)` and **ADMITS**; two identical `SLNK` outputs with explicit `"vout": 0` and `"vout": 1` produce 2 entries -> refuses **`CHAIN_FRAME_INVALID`**.
- **Exact Round-2 Check:**
  - Inspect `OP_RETURN` extraction in `tools/seallink_verifier.py` and test Positive Controls A and B against it. Also check whether `ChainViewOpReturn` requires `vout` or whether unindexed `opreturns[]` entries preserve multiplicity without collapsing identical entries. Classify Badge I if either A (bypass) or B (false refusal) reproduces in `tools/seallink_verifier.py`; Badge II/III if `chainview.schema.json` prose alone is stale.

---

#### `H-S2-03`: Custody-Break Definition Contradiction & Tier-1/Tier-2 Divergence on `SIGHASH_ALL` SegWit-to-`unsupported_script` (e.g., `P2PKH`/`P2TR`) Transfers Under Post-`at_height` `stop-at-h_seg`

- **Actor / Seam:** Historical name-resolution & custody-continuity engine across Tier-1 (`SPEC-02 §3.3`) and Tier-2 SPV (`PROFILE-artifact-v1.md §3`, `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor`).
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §3.3 item 2 (L153) & item 5 (`SL-LDGR-007`, L156)
  - `profiles/PROFILE-artifact-v1.md` §3 (`SL-ARTF-005`, L50, L68, L71 item iv)
  - `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor/properties/owner_policy` (L141–L158)
- **Gap Class:** Internal contradiction + Tier-1/Tier-2 parity break + availability/DoS bricking of historical Tier-2 SPV proofs
- **Predicted Backlog Tier:** `tier-1` (release-blocking: a thief who stole `P1`'s private key signs `P1 -> P2PKH` using normal `SIGHASH_ALL` `0x01`, exposing either a direct Tier-1/Tier-2 `custody_broken`/`h_seg` contradiction or permanent bricking of pre-theft Tier-2 SPV `at_height` proofs!)
- **Deep Rules-Lawyer Analysis:**
  `SPEC-02 §3.3` and `PROFILE-artifact-v1.md §3` contain a sharp contradiction on the exact transition that breaks custody when moving from a supported SegWit script (`P1`) into an `unsupported_script` (e.g., legacy `P2PKH` or `P2TR`):
  1. **`SPEC-02 §3.3` item 2 (L153) & item 5 (L156) — "prior `unsupported_script` hop" rule:**
     > "a **prior** `unsupported_script` marks `owner_authored = false` and `custody_broken = true`" (L153)
     > "Custody continuity of a registration breaks **ONLY** at a non-previous-owner-authorized change of `owner_policy` (a transfer `new_spk != prev_spk` whose `prev_input` failed `SIGHASH_ALL` or witness validation, or a **prior** `unsupported_script` hop). A **previous-owner-authorized** `SIGHASH_ALL` transfer (`P1 -> P2`: spending witness satisfies `P1` with strict `SIGHASH_ALL` while `new_spk != prev_spk`, which is NOT `owner_authored` per `(2)` above) preserves continuous custody across planned cold rotations" (L156)
     - Likewise, `PROFILE-artifact-v1.md §3` (L68) defines custody break strictly as:
       > "latches `custody_broken = true` monotonically AND advances `h_seg = block_height` whenever an ownership transfer (`owner_rotated == true`) fails `SIGHASH_ALL` (`prev_owner_sighash_all == false`) — matching Tier-1 `SPEC-02 §3.3` identically"
  2. **`SPEC-02 §3.3` (L156 later) & `PROFILE-artifact-v1.md §3` (L71 item iv) — "SegWit-to-`unsupported_script`" stop-at-`h_seg` rule:**
     > "stopping strictly once a verified custody break occurs at `current_h_seg > at_height` — **including a theft transfer into an `unsupported_script` such as legacy `P2PKH`**" (`SPEC-02 §3.3` L156)
     > "and (iv) once a verified custody break — **including a post-`at_height` SegWit-to-`unsupported_script` (e.g., legacy P2PKH / P2TR) update (`D26-FIX-12` / `F-11` & `H-S2-06`)** — occurs at `h_seg > at_height`, the verifier MUST stop scanning immediately at `h_seg` (returning `ADMIT` with `stopped_at_h_seg = h_seg` strictly BEFORE terminal tip-age freshness once the `at_height` snapshot invariants pass) so post-theft `16,385`-update spam, junk values, or P2PKH/P2TR theft can NEVER brick pre-theft eternal records!" (`PROFILE-artifact-v1.md §3` L71)
  3. **Why both horns fail on a `SIGHASH_ALL` `P1 (SegWit) -> P2PKH` transfer at `h = 200 > at_height = 150`:**
     - **Horn A (follow L153/L156/L68 literally: `u_1` with `prev_owner_sighash_all == true` does NOT break custody until a subsequent `u_2` spends `P2PKH`):**
       - In Tier-2 SPV, `u_1` (`P1 -> P2PKH`, `SIGHASH_ALL`) does NOT trigger `custody_broken = true` or `stopped_at_h_seg = 200`. Yet `u_1`'s new trailing script is legacy `P2PKH` (`76a914...88ac`), which CANNOT be carried in `NameHistoryCursor.owner_policy` (`schemas/profile-artifact.schema.json` L153 restricts `spk_hex` strictly to `^(0014[0-9a-f]{40}|0020[0-9a-f]{64})$`) and whose subsequent spend `u_2` CANNOT be encoded in `SegWitNameUpdateProof` (legacy non-SegWit input!). Thus a thief holding stolen `P1` who transfers `P1 -> P2PKH` using normal `SIGHASH_ALL` (`0x01`) **permanently bricks Tier-2 SPV `at_height = 150`** (`TICKET_PROOF_INVALID` / `CHAIN_SCRIPT_UNSUPPORTED`)! And in Tier-1, post-`200` history truncation at `h = 210` bricks `at_height = 150` (`NAME_HISTORY_UNAVAILABLE`) because `h_seg` never latched at `h = 200`!
     - **Horn B (follow L71(iv) literally: ANY `SegWit -> unsupported_script` transfer immediately breaks custody at `h = 200` even with `SIGHASH_ALL`):**
       - Directly contradicts `SPEC-02 §3.3` L153/L156 ("breaks ONLY at ... failed `SIGHASH_ALL` ... or a **prior** `unsupported_script` hop") and `PROFILE-artifact-v1.md §3` L68, causing clean-room Tier-1 vs Tier-2 divergence on `custody_broken` (when `u_1` is at tip) and on `stopped_at_h_seg` (`200` vs `None`/`300`)!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `u_0` (`h = 100`): self-funded `OP_NAME_FIRSTUPDATE`, `P1` (`P2WPKH`), `{"link":{"cred":"<K1>"}}`.
  - Eternal credential anchored at `at_height = 150`.
  - `u_1` (`h = 200`): `OP_NAME_UPDATE` spending `P1` with **strict `SIGHASH_ALL` (`0x01`)**, transferring trailing script to legacy `P2PKH` (`76a914<20B>88ac`). (Followed optionally by `u_2` at `h = 210` spending `P2PKH`, or `history_truncated = true, first_error_height = 210` in Tier-1.)
  - Query: `resolve_name(..., at_height = 150)` (Tier-1) and `verify_tier2_name_history_page(page=[u_0, u_1], at_height = 150, has_more = false)` (Tier-2).
- **Close Correct Variant (Negative Control):**
  - Identical history EXCEPT `u_1` (`h = 200`, `P1 -> P2PKH`) is signed with **non-`SIGHASH_ALL` (`0x81`, `SIGHASH_ALL | ANYONECANPAY`)**: `prev_owner_sighash_all == false` unambiguously breaks custody at `h_seg = 200 > at_height = 150`, and both Tier-1 and Tier-2 stop cleanly at `stopped_at_h_seg = 200` and **ADMIT**.
- **Exact Round-2 Check:**
  - Execute the exact Positive Control (`SIGHASH_ALL` `P1 -> P2PKH` at `h = 200`, `at_height = 150`) in BOTH `tools/seallink_verifier.py` (`resolve_name`) and `tools/seallink_ref.py` (`verify_tier2_name_history_page`). Check whether Tier-1 and Tier-2 agree on `custody_broken` and `stopped_at_h_seg = 200`, and whether Tier-2 refuses `TICKET_PROOF_INVALID` / `CHAIN_SCRIPT_UNSUPPORTED` on `SIGHASH_ALL` `P1 -> P2PKH`. Badge I if Tier-1 and Tier-2 diverge or Tier-2 bricks; Badge II/III if both implement the same rule while prose contradicts it.

---

#### `H-S2-04`: Off-by-One `retired_before_height = h_remove` in `NAME_ROLE_CHANGED` Durable Closure Enables 1-Block Reorg Key Resurrection and Creates Same-Block `A -> B -> A` Return Ambiguity

- **Actor / Seam:** Role-history continuity (`resolve_role_policy`) and durable `FencedJournal` `NAME_ROLE_CHANGED` closure enforcement (`SPEC-03 §1.2` + `SPEC-06 §4` Steps 6c & 7c).
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §1.2 (`SL-IDEN-004`, L44)
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 6c (L150) & Step 7c (L155)
- **Gap Class:** State-machine / boundary bypass (1-block reorg resurrection of revoked `link.grant`) + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking: a 1-block reorg resurrects a confirmed-revoked compromised `link.grant` key despite a persisted durable `NAME_ROLE_CHANGED` closure!)
- **Deep Rules-Lawyer Analysis:**
  `SPEC-03 §1.2` (L44) specifies TWO interacting rules for `NAME_ROLE_CHANGED`:
  1. **Cold walk rule (`D26-FIX-11` / `H-S2-09`):**
     > "`owner_policy` and the canonical policy hash of `link.grant` MUST remain unchanged across every step from the grant's `recent_block` through the tip (detecting even `K1 -> K2 -> K1` rotations for grants issued before OR **within the same block `uh == recent_block_height`** as the rotation: **any intermediate policy change at `uh == recent_block_height` latches `role_changed = true` permanently**)"
  2. **Durable closure rule (same paragraph, L44):**
     > "An owner-signed (`SIGHASH_ALL`) change or removal of `link.grant` (in mempool or block — ALWAYS inspecting `mempool_updates[]` regardless of whether `recent_block_height` was supplied) writes a durable cause- and epoch-scoped `NAME_ROLE_CHANGED` closure pinned by **`retired_before_height` (the height of the update removing that policy, or `tip_height + 1` for a mempool update)** — so grants with **`recent_block < retired_before_height`** remain closed permanently, while for confirmed `A -> B -> A` returns both stateful and freshly started verifiers yield identical verdicts for new grants whose `recent_block >= retired_before_height`."

  This off-by-one (`retired_before_height = h_remove` instead of `h_remove + 1`, compared with strict `<`) creates **three concrete defects**:
  - **Defect 1 (1-block reorg key resurrection bypass):**
    1. At block `109`, `id/alice` publishes `link.grant = K1`. Attacker Mallory steals `K1`.
    2. At block `110` (Fork A), Alice broadcasts `u_1` (`K1 -> K2`) to revoke `K1`; `u_1` confirms at `h_remove = 110`.
    3. The verifier witnesses `u_1` confirmed at `h = 110` and persists a durable `NAME_ROLE_CHANGED` closure with **`retired_before_height = 110`** (ironically *weaker* than if `u_1` had still been in the mempool at `tip = 110`, which persists `retired_before_height = 111`!).
    4. A 1-block reorg replaces block `110` (Fork A) with block `110'` (Fork B) omitting `u_1`.
    5. Mallory signs a grant `G_evil` under stolen `K1` with **`recent_block = hash(110')` (`recent_block_height = 110`)**, anchored in block `111'`.
    6. At Step 6c, the durable closure tests `recent_block (110) < retired_before_height (110)` -> **`false`**! Step 7c walks Fork B (where `u_1` disappeared) and **ADMITS `G_evil`**!
    *(Note: setting `retired_before_height = h_remove + 1 = 111` matches the cold walk's `uh == recent_block_height` rejection of `recent_block <= 110`, closes the 1-block reorg at `110'`, AND still allows legitimate `A -> B -> A` grants at `recent_block >= 111`!)*
  - **Defect 2 (Step 6c vs Step 7c refusal-precedence drift):** Even without a reorg, for a same-block `A -> B -> A` rotation at height `110` and a grant with `recent_block = 110`, Step 6c fails to fire (`110 < 110` is `false`), falling through to Step 7a/7b (e.g., `NAME_EXPIRED`, `ORIGIN_*`, `SUBJECT_ENDED`) before Step 7c returns `NAME_ROLE_CHANGED`, whereas a `recent_block = 109` grant short-circuits at Step 6c with `NAME_ROLE_CHANGED`.
  - **Defect 3 (Same-block `K2 -> K1` return ambiguity at `uh == recent_block_height`):** Suppose `u_1 (K1 -> K2)` confirms at `110` and `u_2 (K2 -> K1)` confirms at `111`, and Alice issues a legitimate new grant `G_new` with `recent_block = 111` (`>= retired_before_height = 110` and `>= 111`). Because `u_2` changes `K2 -> K1` at `uh == 111 == recent_block_height`, a literal reading of *"any intermediate policy change at `uh == recent_block_height` latches `role_changed = true` permanently"* rejects `G_new` (`NAME_ROLE_CHANGED`), directly contradicting *"for confirmed `A -> B -> A` returns both stateful and freshly started verifiers yield identical verdicts for new grants whose `recent_block >= retired_before_height`"* unless transitions *into* the target policy (`!= K1` -> `K1`) at `uh == recent_block_height` are explicitly distinguished from removals (`K1` -> `!= K1`)!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Positive Control A (1-block reorg bypass):**
    - Observation 1 (`tip = 110`, Fork A): `u_0 (h=100, K1)`, `u_1 (h=110, K1 -> K2)`. Verify a `K1` grant with `recent_block = 109` -> refuses `NAME_ROLE_CHANGED`, persists closure with `retired_before_height = 110`.
    - Observation 2 (`tip = 111`, Fork B reorging block `110 -> 110'` without `u_1`): Verify `G_evil` signed by `K1` with `recent_block = hash(110')` (`height = 110`), anchored at `111'`. Closure check `110 < 110` is `false` -> **FALSE ADMIT**!
  - **Positive Control B (`K2 -> K1` at `uh == recent_block_height`):**
    - `u_0 (h=100, K1)`, `u_1 (h=110, K1 -> K2)`, `u_2 (h=111, K2 -> K1)`. Verify legitimate grant `G_new` signed by `K1` with `recent_block = 111` at `tip = 112`.
- **Close Correct Variant (Negative Control):**
  - Same Observation 1 (`u_1` confirmed at `110`), reorg to Fork B, Mallory signs grant with `recent_block = hash(109)` (`height = 109 < 110`) -> Step 6c durable closure fires and refuses **`NAME_ROLE_CHANGED`**.
  - Same `u_1 (110)` / `u_2 (111)` with `G_new` using `recent_block = 112` -> **ADMITS** cleanly on both stateful and cold verifiers.
- **Exact Round-2 Check:**
  - Inspect `retired_before_height` persistence and lookup in `tools/seallink_verifier.py` (`resolve_role_policy` and Step 6c closure lookup), and run Positive Controls A and B. Badge I if Positive Control A falsely admits `G_evil` (or Positive Control B diverges between stateful and cold verifiers); Badge II/III if `tools/seallink_verifier.py` already uses `h_remove + 1` or `<=` contrary to `SPEC-03 §1.2` L44.

---

#### `H-S2-05`: `require_custody_chain` Default-`False` Loophole on `SPEC-04` Origin, Capacity, End, Guardian, and Roster Authorities (`ActorRegistrationPin`) and Unspecified Tier-2 SPV Default

- **Actor / Seam:** `verify_issuer_role_at_height` shared across `SPEC-04` origin/status/guardian/roster verification and `SPEC-05` credentials/notary/releases/logs, plus `PROFILE-artifact-v1.md §3` Tier-2 SPV default flags.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Step 6b (`SL-CONT-010`, L128) & §6 (`SL-CONT-012`, L170)
  - `spec/SPEC-04-origin-and-guardianship.md` §2.1 item 1 (`SL-ORIG-002`, L35) & item 6 (L43–L46)
  - `profiles/PROFILE-artifact-v1.md` §3 (`SL-ARTF-005`, L52, L68, L70)
  - `schemas/runner-contract.schema.json` (`issuer_role`, `tier2_name_history`)
- **Gap Class:** Security invariant bypass / incomplete default coverage + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking: `trusted_origin_issuer_pins` and `capacity_authority`/`end_authority`/`guardian`/`roster` match strictly on `ActorRegistrationPin` `(name, registration)` WITHOUT pinning `owner_policy`, so omitting `require_custody_chain = true` permits a post-custody-break hijacker of a trusted CA to forge origins, emancipations, subject-end kills, and roster transitions!)
- **Deep Rules-Lawyer Analysis:**
  1. **Origin / status / guardian / roster issuer loophole:**
     - `SPEC-04 §2.1` item 1 (L35) strictly forbids pinning `owner_policy` in `trusted_origin_issuer_pins`:
       > "`trusted_origin_issuer_pins: list[TrustedOriginIssuerPin]`, where EVERY entry is a closed object `{name: NameStr, registration: Outpoint, valid_from_height?: Uint53}` — bare name-string shorthands and unused `owner_policy` fields are **FORBIDDEN**"
     - `SPEC-04 §2.1` item 6 (L43) likewise matches `seallink-capacity/1`, `seallink-end/1`, `seallink-guardian/1`, and `seallink-guardian-roster/1` authorities strictly by `(name, registration)` so they survive planned cold `owner_policy` rotations (`P1 -> P2` via `SIGHASH_ALL`).
     - Because `owner_policy` is NOT pinned, the **sole cryptographic barrier** distinguishing a legitimate cold rotation (`P1 -> P2`, `SIGHASH_ALL`, `custody_broken == false`) from a custody-breaking hijack (`P1 -> P_thief`, non-`SIGHASH_ALL` or `unsupported_script`, `custody_broken == true`) followed by a thief self-update (`P_thief -> P_thief`, `writer_verified == true`) is **`require_custody_chain = true`**!
     - Yet `SPEC-05 §4.2` Step 6b (L128) explicitly lists the `require_custody_chain = true` callers as ONLY four non-origin entrypoints and defaults direct callers to **`false`**:
       > "6. **Issuer role verification at height (`verify_issuer_role_at_height`, shared across credentials, notary acts, releases, log checkpoints, and origin records, `D25-FIX-14` / `H20`):** ... (6b) ... plus `require_custody_chain` (**defaulting to `true` on `verify_credential`, `verify_notary_act`, `verify_release`, and `verify_log_checkpoint`**, enforced unconditionally on all `0x14` transparency-log endpoints whenever `log_root_height < h_seg` or a pre-`h_seg` `TrustedEpochAnchor` / `expected_log_id` is supplied, **while remaining optional default `false` on direct non-log `verify_issuer_role_at_height` callers**, `D26-FIX-05` / `D26-FORK-8(2)` -> `NAME_HISTORY_UNAVAILABLE` / `NAME_WRITER_UNVERIFIED`)"
     - Across the entire 285-line `SPEC-04-origin-and-guardianship.md`, `require_custody_chain`, `custody_broken`, and `h_seg` appear **zero times**! A clean-room implementation (or reference verifier) calling `verify_issuer_role_at_height` with default `require_custody_chain = false` inside `verify_origin_and_status` (for `origin/1`, `capacity/1`, `end/1`, `guardian/1`, `guardian-roster/1`) will **ADMIT** records forged by a post-custody-break hijacker of a pinned origin/capacity/end authority!
  2. **Unspecified defaults on Tier-2 SPV (`verify_tier2_name_history_page`):**
     - `PROFILE-artifact-v1.md §3` (L52, L68, L70) states `(require_writer => writer_verified == true) AND (require_custody_chain => custody_broken == false)` (`NAME_WRITER_UNVERIFIED` otherwise), and `schemas/runner-contract.schema.json` makes both `require_writer` and `require_custody_chain` optional booleans on `tier2_name_history` — yet `PROFILE-artifact-v1.md §3` NEVER defines their default values when omitted (`false` vs `true`), creating guaranteed clean-room divergence on any Tier-2 page with `custody_broken == true` or `writer_verified == false` when the flags are omitted!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Trusted civil registry CA `id/ca` (`trusted_origin_issuer_pins = [{name: "id/ca", registration: reg_ca}]`):
    - `u_0 (h=100)`: self-funded `P1`, `{"link":{"cred":"<K_honest>"}}`.
    - `u_1 (h=200)`: non-`SIGHASH_ALL` (`0x81`) transfer `P1 -> P_thief` (`custody_broken = true`, `h_seg = 200`).
    - `u_2 (h=210)`: `SIGHASH_ALL` self-update `P_thief -> P_thief` publishing `{"link":{"cred":"<K_thief>"}}` (`writer_verified = true`, `custody_broken = true`).
  - Thief anchors a forged `seallink-origin/1` (or `seallink-end/1` / `seallink-capacity/1` / `seallink-guardian-roster/1`) at `h = 220` signed by `K_thief` with `issuer = {name: "id/ca", registration: reg_ca, owner_policy: P_thief, role_policy: K_thief}`.
  - Call `verify_origin_and_status` at `tip = 225`: MUST refuse (`ORIGIN_UNVERIFIED` / `NAME_WRITER_UNVERIFIED` / `ORIGIN_STATUS_INCOMPLETE`), NOT **ADMIT**!
- **Close Correct Variant (Negative Control):**
  - Identical history EXCEPT `u_1 (h=200)` is a clean `SIGHASH_ALL` (`0x01`) planned cold rotation `P1 -> P2` (`custody_broken = false`), followed by `u_2 (h=210)` self-update `P2 -> P2` (`writer_verified = true`) setting `K2`. Origin/capacity/end record anchored at `h = 220` signed by `K2` MUST **ADMIT**.
- **Exact Round-2 Check:**
  - Inspect every `verify_issuer_role_at_height` call site inside `verify_origin_and_status` (`origin/1`, `capacity/1`, `end/1`, `guardian/1`, `guardian-roster/1`) in `tools/seallink_verifier.py` AND default values of `require_custody_chain` / `require_writer` in `tools/seallink_ref.py` (`verify_tier2_name_history_page`). Run the Positive Control above. Badge I if `verify_origin_and_status` admits the post-custody-break forged origin/capacity/end/roster record; Badge II/III if `tools/seallink_verifier.py` already passes `require_custody_chain=True` while `SPEC-04` and `SPEC-05 §4.2` Step 6b omitted it.

---

#### `H-S2-06`: Unconstrained `history_truncated == true` with Explicit `first_error_height` on Unbroken Historical `at_height` Queries and Exact `first_error_height == h_seg` Boundary (Silent `0x0b` Compromise-Break Hiding)

- **Actor / Seam:** Historical name resolution (`resolve_name(..., at_height)`) and confirmed `0x0b` compromise-break scanner (`SPEC-02 §3.3` item 5, `SPEC-05 §4.1` item 4).
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (L69), §3.3 item 5 (`SL-LDGR-007`, L156)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 4 (`SL-CONT-009`, L112)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewLineage` (L164–L165)
- **Gap Class:** Unconstrained edge case / security bypass (silent `0x0b` compromise-break hiding) + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking if unbroken `history_truncated == true` with `first_error_height > at_height` skips `NAME_HISTORY_UNAVAILABLE` during `0x0b` scans, allowing a truncated tail to hide a valid post-`at_height` `0x0b` break!)
- **Deep Rules-Lawyer Analysis:**
  `SPEC-02 §3.3` item 5 (L156) specifies:
  > "Whenever `history_truncated == true` and `first_error_height` is omitted (`None`), verifiers MUST unconditionally fail closed **`NAME_HISTORY_UNAVAILABLE`** (`ORIGIN_STATUS_INCOMPLETE` inside origin walks) regardless of `at_height`. When resolving a historical state or scanning `0x0b` compromise breaks (including `0x0b(role="log_seal")` log freezes!) for `at_height < current_h_seg` ... stopping strictly once a verified custody break occurs at `current_h_seg > at_height` ... so post-theft `16,385`-update spam or post-`h_seg` truncation can NEVER brick pre-theft eternal credentials, logs, or records!"

  However, `SPEC-02` never defines the exact predicate governing `history_truncated == true` when **`first_error_height` IS present (`!= None`)**, leaving two severe edge cases unconstrained:
  1. **Unbroken lineage (`custody_broken == false`) with `history_truncated == true` and `first_error_height > at_height`:**
     - Suppose `u_0 (h=100, P1, link.cred=K1)`, eternal credential `C` anchored at `h_anchor = 150`, NO custody break occurs in `[100, 299]`, and `history_truncated = true, first_error_height = 300`.
     - Because custody NEVER broke prior to `300`, the legitimate owner `P1` MAY have broadcast a valid `0x0b(role="cred", K1, h_c = 140)` at height `300` inside the truncated tail!
     - Yet `SPEC-02 §3.3` L156 mandates unconditional refusal ONLY when `first_error_height` is omitted (`None`), while `SPEC-04 §6.1` L265 uses `first_error_height >= cutoff` for superseded `B_1`. Any clean-room (or reference!) verifier that applies `if history_truncated and (first_error_height is None or first_error_height <= at_height)` on `resolve_name(at_height)` or confirmed-`0x0b` scans will **ADMIT `C` despite a truncated tail that can hide a valid `0x0b` break**!
  2. **Exact boundary `first_error_height == h_seg` (same block as the custody break):**
     - Suppose `at_height = 150`, custody breaks at `h_seg = 200`, and `history_truncated = true, first_error_height = 200`.
     - Block `200` can contain BOTH an owner-authored pre-break `0x0b(h_c = 140)` at `tx_index = 1` AND the custody-breaking transfer at `tx_index = 2`. Truncation starting at `first_error_height = 200` could have dropped the pre-break `0x0b` in block `200`!
     - Therefore, tolerating `history_truncated == true` on an `at_height` lookup / `0x0b` scan is sound **ONLY** when a verified custody break occurred at `at_height < h_seg` AND strictly **`first_error_height > h_seg`** (NEVER `first_error_height == h_seg`, and NEVER when no custody break occurred!).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Positive Control A (Unbroken truncated tail hiding `0x0b`):** `ChainViewLineage` for `id/ca` with `updates = [u_0 (h=100, P1, link.cred=K1)]`, `history_truncated: true`, `first_error_height: 300`, `tip_height: 350`. Eternal credential `C` anchored at `h_anchor = 150` (`at_height = 150`). MUST refuse **`NAME_HISTORY_UNAVAILABLE`** (cannot prove absence of `0x0b` at `h >= 300`).
  - **Positive Control B (`first_error_height == h_seg` boundary):** `updates = [u_0 (h=100, P1, link.cred=K1), u_1 (h=200, non-SIGHASH_ALL P1 -> P2)]`, `history_truncated: true`, `first_error_height: 200`, `tip_height: 250`. Verify `C` at `h_anchor = 150`. MUST refuse **`NAME_HISTORY_UNAVAILABLE`** because block `200` truncation could hide a pre-break `0x0b` at `(h=200, tx_index < u_1)`.
- **Close Correct Variant (Negative Control):**
  - Same as Positive Control B EXCEPT `first_error_height: 201` (`201 > h_seg = 200 > at_height = 150`): all updates through block `200` (including the custody break at `h_seg = 200`) are complete, so post-`200` truncation cannot hide any pre-break `0x0b` -> stops at `h_seg = 200` and **ADMITS `C`**!
- **Exact Round-2 Check:**
  - Test Positive Controls A (`first_error_height = 300`, unbroken) and B (`first_error_height == h_seg = 200`) and the Negative Control (`first_error_height = 201`) against BOTH `resolve_name(at_height=150)` AND `verify_credential(eternal, h_anchor=150)` / `verify_issuer_role_at_height` in `tools/seallink_verifier.py`. Badge I if either Positive Control A or B admits; Badge II/III if `tools/seallink_verifier.py` enforces strict `stopped_at_h_seg < first_error_height` while `SPEC-02 §3.3` leaves the exact boundary unstated.

---

#### `H-S2-07`: BIP-113 `MTP(11)` Chronology & `ChainView` Clock Consistency Gaps (`tip_median_time_past > now + S`, `block_times` Bounds/Keys/Refusal-Code Precedence, Unvalidated `tx.block_time` / `update.block_time`, and Unchecked `rebracket_tip.clock_watermark`)

- **Actor / Seam:** `check_chain_observation` & `ChainViewSnapshot` BIP-113 `MTP(11)` / clock validation (`SPEC-02 §2.2`, `§4`, `conformance/schemas/chainview.schema.json`).
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (`SL-LDGR-015`, L62, L64, L66, L68) & §4 (`SL-LDGR-008`, L184, L195)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot` (L278 `tip_median_time_past`, L308–L320 `rebracket_tip.clock_watermark`, L329–L332 `block_times`)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewTx` (L216–L219 `block_time`) & `#/$defs/ChainViewConfirmedNameUpdate` (L103–L106 `block_time`)
  - `spec/SPEC-04-origin-and-guardianship.md` §4–§6 & `spec/SPEC-05-contracts-and-credentials.md` §2.2 (consumers of `block_times`, `update.block_time`, `tx.block_time`)
- **Gap Class:** Unconstrained edge cases + schema-vs-prose gap + clean-room refusal-code ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  `SPEC-02 §2.2` L68 declares a *"BIP-113 `MTP(11)` lock everywhere"*:
  > "`block_times` maps `height_str -> uint53` monotonically non-decreasing BIP-113 `mediantime` (`MTP(11)`, rejecting non-integer, negative, non-monotonic, `> tip_median_time_past`, or `> now + S` entries -> `CHAIN_OBSERVATION_VOID`/`CHAIN_CLOCK_ERROR`) ... **BIP-113 `MTP(11)` lock everywhere:** `ChainViewTx.block_time`, `ChainViewNameUpdate.block_time`, and `block_times[height_str]` MUST ALL record strictly non-decreasing verified BIP-113 `mediantime` (`MTP(11)`, `MTP(h_1) <= MTP(h_2)` for all `h_1 < h_2`, `MTP(h) <= tip_median_time_past` for `h <= tip_height`)."

  Five concrete verification gaps remain between `SPEC-02 §2.2` and `chainview.schema.json`:
  1. **`tip_median_time_past > now + S` unchecked when `block_times` is absent:** L64 checks `tip_header_time - now > S` and `tip_first_sight - now > S` (`CHAIN_CLOCK_ERROR`), but NEVER checks `tip_median_time_past - now > S`! In Bitcoin/Namecoin consensus, `MTP(11)` CAN exceed `tip_header_time` (e.g., if the prior 6 blocks had timestamps `now + 1000` while the tip has `tip_header_time = now + 500 <= now + S`). Thus `block_times["500"] = now + S + 100` refuses `CHAIN_CLOCK_ERROR`, while `tip_median_time_past = now + S + 100` (with `block_times` omitted) passes!
  2. **`block_times` missing canonical key syntax, height ceiling (`h <= tip_height`), and tip-equality check:** `chainview.schema.json` L329–L332 puts NO `propertyNames` pattern on `block_times` (permitting duplicate logical heights like `{"0100": 1000, "100": 2000}` or `"+100"` / `" 100 "` where Python `int()` diverges from Go `strconv.ParseUint` / Rust `str::parse::<u64>`!), L68 omits `h <= tip_height` (unlike `blocks`, which explicitly enforces `0 <= h <= tip_height`), and L68 omits `block_times[str(tip_height)] == tip_median_time_past` (allowing `block_times["500"] = 1000` while `tip_median_time_past = 2000`).
  3. **No cross-validation of `ChainViewTx.block_time` and `ChainViewNameUpdate.block_time`:** `SPEC-05 §2.2` reads `tx.block_time` for assent freshness, `SPEC-04 §6` reads `update.block_time` for `0x10` lockout, and `SPEC-04 §5.1` reads `block_times[str(h)]` for `0x0c` emancipation. L68 specifies verifier rejection rules ONLY for `block_times`, NOT enforcing that `tx.block_time` and `update.block_time` match `block_times[str(confirmed_height)]`, agree across distinct txs/updates at the same `confirmed_height`, remain monotonically non-decreasing across heights, and satisfy `<= tip_median_time_past` and `<= now + S`.
  4. **Ambiguous refusal code & precedence (`CHAIN_OBSERVATION_VOID` vs `CHAIN_CLOCK_ERROR`):** L68 writes `-> CHAIN_OBSERVATION_VOID/CHAIN_CLOCK_ERROR` for 5 conditions (`non-integer, negative, non-monotonic, > tip_median_time_past, or > now + S`) without mapping each condition to its exact code or specifying precedence when two occur simultaneously (e.g. `{"100": now + S + 500, "200": now + S + 100}` is BOTH non-monotonic AND `> now + S`). Clean-room Go/Rust/Python verifiers can return different codes.
  5. **Unchecked `rebracket_tip.clock_watermark`:** `chainview.schema.json` L318 defines optional `rebracket_tip.clock_watermark`, yet `SPEC-02 §2.2` L66 checks only `rebracket_tip.now >= clock_watermark` (and `>= chain.now`) without specifying that `rebracket_tip.clock_watermark` (when present) MUST satisfy `rebracket_tip.clock_watermark >= chain.clock_watermark` AND `rebracket_tip.now >= rebracket_tip.clock_watermark` (`CHAIN_CLOCK_ERROR`).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Control A:** `ChainViewSnapshot` with `tip_height = 500`, `now = 1700000000`, `tip_header_time = 1700000000`, `tip_first_sight = 1700000000`, `tip_median_time_past = 1700010000` (`> now + 600`!), `block_times` omitted.
  - **Control B:** `ChainViewSnapshot` with `tip_height = 500`, `block_times: {"500": 1700000000, "600": 1700000000}` (future height `600 > tip_height`) OR `block_times: {"0100": 1700000000, "100": 1699999000}` (non-canonical key colliding on height `100`!).
  - **Control C:** `ChainViewSnapshot` with `block_times: {"200": 1700000000}` and confirmed `txs[txid]` at `confirmed_height = 200` carrying `block_time: 1699000000` (`!= block_times["200"]`).
  - **Control D:** `ChainViewSnapshot` with `now = 1000, clock_watermark = 1000`, `rebracket_tip = {hash: tip_hash, height: 500, now: 1010, clock_watermark: 1050}` (`rebracket_tip.now < rebracket_tip.clock_watermark`).
- **Close Correct Variant (Negative Control):**
  - `tip_height = 500`, `now = 1700000000`, `tip_median_time_past = 1699999500 <= now + 600`, `block_times: {"200": 1699990000, "500": 1699999500}`, confirmed `tx` at height `200` carrying `block_time = 1699990000`, `rebracket_tip = {hash: tip_hash, height: 500, now: 1700000010, clock_watermark: 1700000005}` -> **ADMITS**.
- **Exact Round-2 Check:**
  - Run Controls A, B, C, and D against `check_chain_observation` in `tools/seallink_verifier.py` (and inspect `rebracket_tip` and `block_times` validation logic). Badge I for each control that falsely admits or returns an unexpected code; Badge II/III where `tools/seallink_verifier.py` enforces stricter checks not written in `SPEC-02 §2.2` / `chainview.schema.json`.

---

#### `H-S2-08`: Tier-2 SPV Pagination & Schema Contradictions (`at_height < registration_height` `entries_seen = 0` vs Schema `minimum: 1`, Mid-Pagination `has_more == true` `stop-at-h_seg`, and Undefined Unseeded Regtest `epoch_start_time`)

- **Actor / Seam:** Paginated Tier-2 SPV verifier (`verify_tier2_name_history_page`) and `schemas/profile-artifact.schema.json`.
- **Exact Normative Citations:**
  - `profiles/PROFILE-artifact-v1.md` §3 (`SL-ARTF-005`, L53, L56, L58, L67, L70, L71 items i & iv)
  - `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` (L173 `entries_seen`, L177–L190 `at_height_snapshot`)
  - `schemas/profile-artifact.schema.json#/$defs/Tier2NameHistoryPage` (L296–L305 `allOf` requiring `next_cursor` when `has_more == true` and `len(updates) >= 1`)
- **Gap Class:** Schema-vs-prose contradiction + clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  Three sharp pagination edge cases in `PROFILE-artifact-v1.md §3` contradict each other or `schemas/profile-artifact.schema.json`:
  1. **`at_height < registration_height` on multi-page Page 1 (`has_more == true`):**
     - L53 (`D26-FIX-12` / `H-S2-07`) mandates:
       > "Cumulative `entries_seen` carried across pages in `NameHistoryCursor` counts **strictly confirmed updates with `confirmed_height <= at_height` when `at_height` is supplied** ... and MUST satisfy `1 <= entries_seen <= 16,384` (**post-`at_height` updates MUST NOT increment `entries_seen`** or brick historical proofs!)."
     - L67 simultaneously states:
       > "`updates[0]` MUST strictly be the registration's own `OP_NAME_FIRSTUPDATE` ..., establishing `registration_height = updates[0].block_height`, ..., **`entries_seen = 1`**"
     - `schemas/profile-artifact.schema.json` L173 requires `"entries_seen": {"type": "integer", "minimum": 1, "maximum": 16384}`, and L296–L305 require `page.next_cursor` whenever `has_more == true` and `len(updates) >= 1`.
     - L71(i) evaluates `at_height >= registration_height` (`NAME_HISTORY_UNAVAILABLE`) only *"on every terminal page (`has_more == false`) AND on every `stopped_at_h_seg` return"*.
     - Consequently, on a Page 1 with `updates = [u_0 (h=250)]`, `has_more = true`, and `at_height = 200`:
       - Clean-room Impl A obeys L53 (`entries_seen = 0`), which can never equal any schema-valid `page.next_cursor.entries_seen >= 1` -> returns **`TICKET_PROOF_INVALID`**!
       - Clean-room Impl B obeys L67 (`entries_seen = 1`), accepts Page 1, and returns `NAME_HISTORY_UNAVAILABLE` only on Page 2 (note: `at_height_snapshot` also cannot be populated because no update `<= 200` existed, yet `cursor.height = 250 > at_height = 200`!).
       - Clean-room Impl C checks `at_height < registration_height` eagerly on Page 1 -> returns **`NAME_HISTORY_UNAVAILABLE`** immediately on Page 1!
  2. **Mid-pagination `stop-at-h_seg` on `has_more == true`:**
     - L70 scopes `stopped_at_h_seg` to *"On terminal pages (`has_more == false`), evaluate any `stopped_at_h_seg` return strictly BEFORE tip-age freshness"*, whereas L71(iv) states *"once a verified custody break — including a post-`at_height` SegWit-to-`unsupported_script` (e.g., legacy P2PKH / P2TR) update — occurs at `h_seg > at_height`, the verifier MUST stop scanning immediately at `h_seg` (returning `ADMIT` with `stopped_at_h_seg = h_seg` strictly BEFORE terminal tip-age freshness once the `at_height` snapshot invariants pass)"*.
     - When a multi-page history hits a custody break at `u_k` (`h_seg > at_height`) on a page with **`has_more == true`**, it is contradictory whether the verifier immediately terminates and returns `ADMIT(stopped_at_h_seg = h_seg)` (skipping `updates[k+1:]` and `page.next_cursor` validation) OR enforces `page.next_cursor` equality (which is even impossible if `u_k` transferred into P2PKH, forbidden in `NameHistoryCursor.owner_policy`!).
  3. **Undefined `next_header_checkpoint.epoch_start_time` on unseeded regtest pages (`trusted_checkpoint == null`):**
     - L58 requires exact equality on all 5 fields of `page.next_header_checkpoint` (including `epoch_start_time`) whenever present on the wire, yet specifies `pinned_epoch_start_time` initialization ONLY from `trusted_checkpoint.epoch_start_time` and updates ONLY when crossing a *"mainnet retarget boundary `B % 2016 == 0`"*. When `trusted_checkpoint == null` (permitted on regtest, `headers[0].height == 0`) and `page.next_header_checkpoint` is present (mandatory on pre-registration bridge pages!), the spec never states whether `pinned_epoch_start_time` initializes to `headers[0].nTime` (genesis `nTime`) or `0`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Control A:** Page 1 (`regtest`), `at_height = 200`, `updates = [u_0 at h=250]`, `has_more = true`, `next_cursor.entries_seen = 1` (minimum schema-legal value).
  - **Control B:** Page 1 (`regtest`), `at_height = 150`, `updates = [u_0 (h=100, P1), u_1 (h=200, non-SIGHASH_ALL P1 -> P2)]`, `has_more = true`, with `next_cursor` carrying `h_seg = 200` (or `u_1` transferring `P1 -> P2PKH` where no schema-valid `next_cursor` can exist).
  - **Control C:** Pre-registration bridge Page 1 on `regtest` (`trusted_checkpoint = null`, `headers = [genesis(h=0, nTime=1296688602), h=1..11]`, `updates = []`, `has_more = true`, `next_header_checkpoint.epoch_start_time = 0` vs `1296688602`).
- **Close Correct Variant (Negative Control):**
  - Control A with `has_more = false` (terminal Page 1) -> unambiguously refuses **`NAME_HISTORY_UNAVAILABLE`** per L71(i).
  - Control B with `has_more = false` -> unambiguously returns **`ADMIT(stopped_at_h_seg = 200)`** per L70 & L71(iv).
  - Control C with explicit `trusted_checkpoint` (e.g. `height = 0, epoch_start_time = 1296688602`) -> `pinned_epoch_start_time` is unambiguous.
- **Exact Round-2 Check:**
  - Run Controls A, B, and C against `verify_tier2_name_history_page` in `tools/seallink_ref.py` and inspect `entries_seen`, `stopped_at_h_seg`, and `pinned_epoch_start_time` initialization. Classify Badge I if Control A or B produces a broken/inconsistent refusal or crash; Badge II/III if `tools/seallink_ref.py` picks a clean convention not documented in `PROFILE-artifact-v1.md §3`.

---

#### `H-S2-09`: `ColdNamecoinObserver` Continuation & `0x13` Discovery Gaps (Withheld `0x0c` Preimage at `next_recovery_vout != 0`, Post-Maturity Over-Cap Superseded `B_1` Skipping `0x13`) and Witness Profile `W` `prevout_script_pubkey_hex` / `absent_txids` Fallback

- **Actor / Seam:** Cold read-only Namecoin RPC observer (`ColdNamecoinObserver`, Step 4b / forward spend & `0x13` discovery) and Witness Profile `W` prevout resolution (`SPEC-02 §2.2`, `§5.1`, `CONFORMANCE.md §3`, `SPEC-04 §6`).
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (`SL-LDGR-015`, L68) & §5.1 (`SL-LDGR-009`, L206)
  - `CONFORMANCE.md` §3 (L53)
  - `spec/SPEC-04-origin-and-guardianship.md` §6 (`SL-ORIG-013`, L208, L211, L217) & §6.1 (`SL-ORIG-017`, L243, L248, L253)
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewInput/properties/prevout_script_pubkey_hex` (L183–L189)
- **Gap Class:** Clean-room ambiguity / cold-observer active-binding split-brain & DoS + Profile `W` unconstrained edge case
- **Predicted Backlog Tier:** `tier-2` (escalates to `tier-1` if Round-2 inspection of `tools/nc_rpc_adapter.py` confirms either `0x0c` `vout != 0` continuation drop on withheld `B_rec1` or `0x13` discovery skip on post-maturity over-cap superseded `B_1`)
- **Deep Rules-Lawyer Analysis:**
  Three concrete cold-observer / prevout-resolution seams lack tight normative constraints:
  1. **Withheld `0x0c` recovery preimage (`B_rec1`) with `next_recovery_vout != 0`:**
     - `SPEC-04 §6` (L208, L211, L217) guarantees `{origin/1, active B_k}` minimal lifetime backup and unknown-preimage `0x0c` rescue: superseded, `0x10`-cancelled, or `aborted_rec_invalid` intermediate `B_rec1` JSONs MAY be withheld, and `next_recovery_vout` is an arbitrary `Vout` (commonly `1` or `2` when `vout 0` carries `OP_RETURN 0x0c`).
     - Yet `SPEC-02 §2.2` (L68) specifies only *"follow **frameless `vout 0`** ONLY for known seal policies in `policies_by_spk`"*, and `CONFORMANCE.md` §3 (L53) specifies only *"schema-driven signed continuation `*_vout` outputs (including 78-byte `0x0c` `target_reg` and 82-byte `0x13` `b2_reg_txid` discovery)"*.
     - Because `T_rec1` is NOT frameless (it carries `OP_RETURN 0x0c`), its continuation output is at `vout != 0`, and `B_rec1` JSON is withheld (so no schema-driven `next_recovery_vout` exists in the bundle!), a cold observer following only L68 + `CONFORMANCE.md` L53 **stops tracking `recovery_seal` at `T_rec1`**, completely missing a subsequent `T_rec2` (or burn spend) of `(T_rec1, next_recovery_vout)` — causing **active-binding split-brain** between cold observers and verifiers possessing `B_rec1`! A cold observer MUST scan **all outputs `0..len(vout)-1`** of any confirmed 78-byte `0x0c` spend of a tracked `recovery_seal` for the unique `compile(both_of_2(disposer_pk, arbiter_pk))` continuation output even when `B_rec1` JSON is absent.
  2. **Post-maturity spam on superseded `B_1` triggering `over-cap` skip of `0x13` discovery:**
     - `SPEC-02 §2.2` (L68) directs cold adapters: *"never scan arbitrary mempool txs or dead/superseded/unemancipated/**over-cap bindings** for `0x13` (`D26-FIX-09` / `P2-S3-03`)"* — without qualifying *"over-cap at `h_13` / beyond `updates[:16384]`"*.
     - Per `SPEC-04 §6.1` (L243, L248), if `B_1` validly rebinds `B_1 -> B_2` at `u_99` (`u_idx < 16384`) and matures at `h = 344` while `len(updates <= 344) <= 16384`, post-maturity spam pushing superseded `B_1` to `16,500` updates at tip MUST NOT invalidate `B_2`!
     - If a cold observer gates `0x13` discovery on `len(B_1.updates) > 16384` (tip length) rather than scanning `B_1.updates[:16384]`, spamming superseded `B_1` past `16,384` updates causes the cold observer to omit `b2_reg` and `T_offer` from `ChainView` — **bricking live `B_2` with `ORIGIN_STATUS_INCOMPLETE`**!
  3. **Witness Profile `W` `prevout_script_pubkey_hex` fallback vs materialized `chain.txs[prev_txid]` and `chain.absent_txids`:**
     - `SPEC-02 §5.1` (L206) specifies: *"resolved from `chain.txs[prev_txid].outputs[prev_vout]` or explicit `input.prevout_script_pubkey_hex`"*, whereas `conformance/schemas/chainview.schema.json` (L188) restricts `prevout_script_pubkey_hex` strictly to *"when the prevout transaction itself is not materialized inside `ChainView.txs`"*.
     - If `chain.txs[prev_txid]` IS materialized with `outputs = {"1": ...}` (missing `prev_vout = 0`, or carrying a different script at `"0"`), OR if `prev_txid` is listed in `chain.absent_txids` (positively proven non-existent by `txindex=1`), falling back to `input.prevout_script_pubkey_hex` lets a **phantom `prev_vout` or positively non-existent `prev_txid`** pass Witness Profile `W`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Control A (`0x0c` withheld `B_rec1` at `vout = 1`):** `origin/1` with `recovery_seal`. `T_rec1` spends `recovery_seal` with `vout 0 = OP_RETURN 0x0c` and `vout 1 = both_of_2(disposer_pk, arbiter_pk)`, cancelled by `0x10` (or superseded by `T_rec2` spending `(T_rec1, 1)`). Presenter supplies `{origin/1, B_rec2}` (omitting `B_rec1` per `D20-DEC-8`). Cold observer runs `build_chain_view` -> verify whether `(T_rec1, 1)` is tracked and `T_rec2` is materialized!
  - **Control B (Post-maturity spam on superseded `B_1`):** `B_1` executes valid `0x13` (`B_1 -> B_2`) at `u_idx = 5`, `B_2` matures and activates; later `B_1` receives `16,400` updates (total `> 16,384` at tip). Cold observer runs `build_chain_view` for `origin/1` -> verify whether `0x13` at `u_idx = 5` is still scanned and `b2_reg` + `T_offer` are fetched!
  - **Control C (Profile `W` phantom `prev_vout` / `absent_txids`):** Confirmed `0x09` anchor tx `A` whose input `0` references `(prev_txid = P, prev_vout = 0)` with matching `input.prevout_script_pubkey_hex`, while `chain.txs[P]` exists with `outputs = {"1": ...}` (no `"0"`!) OR `P in chain.absent_txids`. MUST refuse **`CHAIN_TX_CONSTRUCTION`**.
- **Close Correct Variant (Negative Control):**
  - Control A with `next_recovery_vout = 0` (or with `B_rec1` supplied in `recovery_bindings[]`) -> tracked cleanly.
  - Control B with `B_1` having `<= 16,384` total updates -> `0x13` scanned cleanly.
  - Control C with `P` absent from BOTH `chain.txs` and `chain.absent_txids` (unmaterialized funding tx for non-grant anchor `0x09`) -> `input.prevout_script_pubkey_hex` resolves cleanly.
- **Exact Round-2 Check:**
  - Inspect `tools/nc_rpc_adapter.py` (`ColdNamecoinObserver`, especially Step 4b continuation discovery and `0x13` scanning) against Controls A and B, and inspect Witness Profile `W` prevout resolution in `tools/seallink_verifier.py` against Control C. Classify Badge I for each control that reproduces in `tools/`; Badge II/III if `tools/` already handles it while `SPEC-02 §2.2`/`§5.1` and `CONFORMANCE.md` omit the rule.

---

### 3.4 Sector 3 — Origin & Guardianship State Machine (`H-S3-01`–`H-S3-15`)

*(All 15 Sector 3 hypotheses survive; `H-S3-15` is cleanly scoped to pre-auth `SUBJECT_ENDED` closures on forged ward envelopes while its foreign-executor Step-7b sub-item is consolidated into `H-S5-06`.)*

#### `H-S3-01`: `D26-FORK-1` Rules (2)–(3) Contradict `D20-DEC-8` & `D20-DEC-5` — Superseded Childhood `0x0c` P2WSH & Non-P2PKH `unsupported_script` Brick/Bypass State-4 Emancipation

- **Actor / Seam:** Ward emancipation verifier (`verify_origin_and_status`), Path-1 (`capacity/1` handover) & Path-2 (`0x0c` governed emancipation) vs. malicious pre-trigger guardian and minimal-backup `{origin/1, active B_k}` presenter.
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 State 4 (line 193, `D26-FORK-1` Rules (2) & (3))
  - `spec/SPEC-04-origin-and-guardianship.md` §6(2) (lines 209, 211 `D20-DEC-8`, 213 `D20-DEC-5`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2) (line 253 `D20-DEC-8`)
  - `spec/SPEC-02-ledger-and-names.md` §5.2 Exception 2 (lines 235–241, 78-byte `0x0c` frame)
  - `schemas/guardian.schema.json#/$defs/NameBinding` (lines 25–45)
- **Gap Class:** Internal contradiction / state-machine bypass & permanent emancipation DoS.
- **Predicted Backlog Tier:** `tier-1` (release-blocking).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-04 §5.1` line 193 defines two interlocking rules under `D26-FORK-1` that directly contradict `D20-DEC-8` and `D20-DEC-5` and leave a concrete emancipation-bricking vector open:

  1. **Rule (2) contradicts `D20-DEC-8` (`{origin/1, active B_k}` minimal lifetime backup):**
     Rule (2) states:
     > *(2) All paths — Unspent childhood `0x0c` (`D21-FIX-13`):* Extract pre-trigger keys directly from the childhood `0x0c` `NameBinding.owner_policy` (**already committed on chain**) instead of latching `unknown_pre_trigger_p2wsh = true`

     That premise is **factually false** on chain. Under `SPEC-02 §5.2` (line 238), the 78-byte `0x0c` frame is strictly `version(0x01) || binding_id(32B) || target_reg_txid(32B) || target_reg_vout_le32(4B) || loc_type(0x00)`. It commits only the SHA-256 hash `binding_id` — **never** `NameBinding.owner_policy`. Meanwhile, `SPEC-04 §6(2)` line 211 and `§6.1(2)` line 253 (`D20-DEC-8`) normatively guarantee:
     > "Off-chain `seallink-name-binding/1` JSON is required **ONLY for the final active binding `B_k`** ... superseded intermediate `0x0c` recovery bindings are NEVER required (`D20-DEC-8`)."

     When a ward undergoes two childhood `0x0c` recoveries (`B_1 -> B_2` where `B_2` is an unspent P2WSH `unknown_unspent_spk`, then `B_2 -> B_3` before majority `T`), `B_2` is a superseded intermediate `0x0c` binding whose JSON may be omitted under `D20-DEC-8`. When `B_3` later emancipates via Path-1 (`capacity/1` handover), a verifier CANNOT extract keys from `B_2`'s omitted `NameBinding.owner_policy`:
     - If it latches `unknown_pre_trigger_p2wsh = true` -> refuses `ORIGIN_STATUS_INCOMPLETE`, **breaking `D20-DEC-8`'s `{origin/1, active B_k}` guarantee**;
     - If it silently skips `B_2` (assuming Rule (2) handled it) -> **pubkey disjointness bypass**, allowing `B_3`'s emancipated `subject_new_owner_policy` to reuse `B_2`'s hidden childhood P2WSH key!

  2. **Rule (3) contradicts `SPEC-04 §6(2)` line 213 (`D20-DEC-5`) and still allows permanent Path-2 emancipation bricking:**
     Rule (3) states:
     > **Path-1** (unilateral guardian handover without `0x0c`) MUST remain strictly fail-closed **`ORIGIN_STATUS_INCOMPLETE`** on any unspent pre-trigger P2WSH `unknown_unspent_spk` (**or non-P2PKH `unsupported_script`**); **Path-2** (`0x0c` governed recovery backed by `disposer_pk + arbiter_pk`) is explicitly **exempt** from failing closed on **unspent pre-trigger P2WSH `unknown_unspent_spk` on superseded `B_1`** (so a malicious guardian cannot permanently brick court-ordered `0x0c` emancipation by locking `B_1` to a burn P2WSH!).

     Compare with `SPEC-04 §6(2)` line 213 (`D20-DEC-5`):
     > "A `first_error_height` (`0x15..0x1f`, malformed `SLNK` frame, or **observed `unsupported_script` with `history_truncated == false` from non-UTF-8 / legacy P2PKH / non-template `P2WSH(OP_TRUE)`**) on complete (non-truncated) `B_1` history ... MUST **NEVER** block maturation/promotion of a valid `0x0c` recovery (**or State-4 emancipation via `0x0c`**) onto a clean successor `B_2`!"

     Rule (3)'s Path-2 exemption suffers TWO lethal omissions:
     - **(a) Non-P2PKH `unsupported_script` on superseded `B_1`:** A malicious guardian transfers `B_1` pre-trigger to a burn legacy **`P2SH` (`a914<20B>87`)**, **`OP_TRUE` (`51`)**, Taproot (`5120<32B>`), or empty tail (`""`) — all `non-P2PKH unsupported_script` with `history_truncated == false`. Because Rule (3) exempts Path-2 ONLY on `unspent pre-trigger P2WSH unknown_unspent_spk`, **the guardian permanently bricks court-ordered Path-2 `0x0c` emancipation with `ORIGIN_STATUS_INCOMPLETE`**, directly contradicting line 213!
     - **(b) Superseded childhood `0x0c` `B_2` (not `B_1`):** If a ward already had one childhood `0x0c` (`B_1 -> B_2` before `T`) and a malicious guardian locks `B_2` to a burn P2WSH (or burn P2SH) before `T`, `B_2` is NOT `B_1` — literal adherence to *"on superseded `B_1`"* lets the `B_2` guardian brick Path-2 emancipation onto `B_3`!

- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (Path-2 non-P2PKH burn on `B_1`):** Minor `person` origin with `B_1` (`intended_owner_policy = P_guard`). At `h = 120 < h_T`, guardian updates `B_1` to trailing script `a914<20B_burn>87` (`owner_policy = {"kind": "unsupported_script", "spk_hex": "a914...87"}`, `history_truncated = false`). After `T`, `disposer + arbiter` execute valid Path-2 `0x0c` onto `B_2` (`P_adult` disjoint from `P_guard`, with `u_self` at `j = 1`). Under literal Rule (3), Path-2 fails closed `ORIGIN_STATUS_INCOMPLETE` despite `§6(2)` line 213 requiring `ADMIT` (`State 4`).
  - **Positive Control B (Superseded childhood `0x0c` unspent P2WSH):** `B_1 -> B_2` (childhood `0x0c` at `h_promo = 150 < h_T`, `B_2.updates[0]` is `unknown_unspent_spk` 34B P2WSH, `B_2` JSON omitted from `origin_bundle.recovery_bindings` per `D20-DEC-8`) -> `B_3` (Path-2 post-`T` `0x0c` or childhood `0x0c` + Path-1 `capacity/1` handover on `B_3`). Verifier either fails `ORIGIN_STATUS_INCOMPLETE` (breaking `D20-DEC-8` / bricking Path-2 on `B_2`) or admits without checking `B_2`'s P2WSH keys.
  - **Negative Control:** Same setup as Positive Control A, except guardian locks `B_1` to a burn 34-byte P2WSH `0020<32B_burn>` (`unknown_unspent_spk`). Under Rule (3), Path-2 succeeds (`ADMIT`, `State 4`).
- **Exact Round-2 Check:**
  In `tools/seallink_verifier.py` (inside `verify_origin_and_status` / State-4 pre-trigger key extraction):
  1. Check whether Path-2 exemption checks `reg == b1_reg` only or ALL superseded pre-trigger bindings (`B_1`, childhood `B_2`, ...), and whether it exempts non-P2PKH `unsupported_script` (e.g., `P2SH` `a914...87`, `OP_TRUE` `51`, empty tail `""`) in addition to `unknown_unspent_spk` P2WSH.
  2. Check what happens in Path-1 when a superseded childhood `0x0c` `B_2` has `owner_policy.kind == "unknown_unspent_spk"` (34B P2WSH) and `B_2` is omitted from `origin_bundle.recovery_bindings` (does it crash/fail `ORIGIN_STATUS_INCOMPLETE`, or skip `B_2` allowing key reuse?).

---

#### `H-S3-02`: `D26-FORK-1` Rule (1) Legacy `P2PKH` Disjointness Check Omits Uncompressed 65-Byte Public Keys (`HASH160(04||x||y)`)

- **Actor / Seam:** Malicious pre-trigger guardian vs. State-4 emancipation pubkey disjointness verifier (`verify_origin_and_status`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 State 4 (line 193, `D26-FORK-1` Rule (1))
  - `spec/SPEC-02-ledger-and-names.md` §3.2(1) (lines 127, 136–137, legacy `P2PKH` parsed as `unsupported_script`)
- **Gap Class:** Unconstrained cryptographic edge case / state-machine bypass.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-04 §5.1` line 193 Rule (1) explicitly exempts legacy `P2PKH` (`76a914<h20>88ac`) from `ORIGIN_STATUS_INCOMPLETE` across **ALL** paths (both Path-1 and Path-2):
  > *(1) All paths — P2WPKH (`0014<h20>`) & legacy P2PKH (`76a914<h20>88ac`, including `unsupported_script` trailing SPKs):* Directly verify `HASH160(02||x) != h20 && HASH160(03||x) != h20` for every x-coordinate `x` in the emancipated `owner_policy` (**mathematically proving disjointness without spending any burn UTXO**; refusing `GUARDIAN_TRANSFER_PENDING` on any match)

  The parenthetical claim (*"mathematically proving disjointness"*) is **false for legacy `P2PKH`**. In Bitcoin and Namecoin consensus (`nc28.0`), a legacy `P2PKH` output `OP_DUP OP_HASH160 <h20> OP_EQUALVERIFY OP_CHECKSIG` accepts BOTH 33-byte compressed pubkeys (`02||x`, `03||x`) AND **65-byte uncompressed pubkeys** (`04||x||y_even`, `04||x||y_odd`, where `y^2 ≡ x^3 + 7 (mod p)`). Because `HASH160(04||x||y)` is cryptographically distinct from both `HASH160(02||x)` and `HASH160(03||x)`, the exact same secp256k1 private key `d` (x-coordinate `x`) can spend BOTH:
  - an unspent pre-trigger legacy `P2PKH` output `76a914 || HASH160(04||x||y) || 88ac` (never spending it, so the uncompressed pubkey stays unrevealed on chain!), AND
  - an emancipated native SegWit `P2WPKH` (or `P2WSH` multisig) output containing compressed `02||x` / `03||x`!

  Even on **Path-1** (where the ward undergoes a childhood `0x0c` `B_1 -> B_2` after `B_1` was left at an unspent legacy `P2PKH(HASH160(04||x||y))`, and then `B_2` executes a unilateral Path-1 `capacity/1` handover to `P2WPKH(02||x)` — keeping `B_2`'s own custody 100% unbroken!), Rule (1) admits the exact pre-trigger guardian private key `d` into State 4! Checking all four SEC1 encodings (`02||x`, `03||x`, `04||x||y_even`, `04||x||y_odd`) restores the mathematical disjointness proof in ~4 lines of modular-sqrt code.
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Let private key `d` have secp256k1 point `(x, y)` (even `y`), compressed `02||x`, uncompressed `04||x||y`, `h20_uncomp = HASH160(04||x||y)`. On `B_1` (pre-trigger, `h < h_T`), guardian updates `B_1` to legacy `P2PKH` `76a914<h20_uncomp>88ac` (`unsupported_script`, unspent). Either (a) Path-2 `0x0c` binds `B_2` with `owner_policy = P2WPKH(02||x)` + `u_self`, OR (b) childhood `0x0c` binds `B_2` (`P_guard2`), followed by Path-1 `capacity/1` naming `subject_new_owner_policy = P2WPKH(02||x)` + `u_xfer` + `u_self` on `B_2`. Spec Rule (1) checks only `HASH160(02||x)` and `HASH160(03||x)` -> both `!= h20_uncomp` -> wrongly admits `State 4` despite private-key reuse!
  - **Negative Control:** Same setup except `B_1` uses `h20_comp = HASH160(02||x)` (or `HASH160(03||x)`). Rule (1) catches the match and refuses `GUARDIAN_TRANSFER_PENDING`.
- **Exact Round-2 Check:**
  Inspect `D26-FORK-1` `HASH160` check in `tools/seallink_verifier.py` on `76a914<h20>88ac` (and `0014<h20>`): test whether `HASH160(04||x||y_even)` and `HASH160(04||x||y_odd)` are checked or omitted.

---

#### `H-S3-03`: Phase-1 `0x13` Step-3 Activation Black Hole After `aborted_rec_invalid` Clears a `pending_rec` Opened During `awaiting_activation`

- **Actor / Seam:** `0x13 VOLUNTARY_REBIND` + `0x0c` recovery 6-subphase automaton (`verify_origin_and_status`, `SPEC-04 §6.1(3)`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2) (lines 252, 257 `D26-FIX-10 / H-S3-05`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(3) Phases 1, 2, 2b (lines 258–261)
- **Gap Class:** Clean-room ambiguity / state-machine phase-order gap.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — direct Go/Rust/Python state divergence).
- **Deep Rules-Lawyer Analysis:**
  Trace the exact 6-subphase per-height order (`1 -> 2 -> 2b -> 3 -> 4 -> 4b`) in `SPEC-04 §6.1(3)`:
  - **Phase 1** (line 259): *"Step-3 `B_2` activation for already-matured `0x13` bindings (`h_act > h_13 + D`, **gated strictly on `pending_rec is None`**...)"*
  - **Phase 2** (line 260): *"Mature pending `0x0c` (`H == h_rec + D_rec`: evaluate purely on-chain `target_reg` invariant ... if violated -> `aborted_rec_invalid` preserving `B_k`...)"*
  - **Phase 2b** (line 261): *"Apply **same-height Step-3 `B_2` activation (`h_act == h_13 + D_13`**, gated identically on `pending_rec is None`) immediately after Phase 2 maturation..."*

  Now consider this legal on-chain sequence:
  1. Autonomous `B_1` executes valid `0x13` (`B_1 -> B_2`, `h_13 = 56`, `D_13 = 144`) maturing at `H = 200` -> `active_reg = B_2`, `awaiting_activation = true`.
  2. At `h_rec = 205`, a `0x0c` `T_rec` (`D_rec = 144`, `deadline = 349`) targeting an invalid `target_reg` (e.g., `firstupdate_self_funded == false` or `target_reg == B_1`) confirms -> `pending_rec` opens while `awaiting_activation == true` (`0x10` permanently barred per `H-S3-05`).
  3. At `H = 210` (while `pending_rec` is open) **OR** at `H = 349` (exact abort block of `T_rec`), `B_2` confirms a completely valid owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE` writing `{"link": {"origin": "<origin_id>"}}`.
  4. At `H = 349` (with `tip_height = 355`, no later updates on `B_2`):
     - **Phase 1 (`H = 349`):** `pending_rec` is NOT `None` yet -> Step-3 activation is **skipped**!
     - **Phase 2 (`H = 349`):** `T_rec` fails target invariant -> **`aborted_rec_invalid`**, clearing `pending_rec = None` and preserving `active_reg = B_2, awaiting_activation = true`!
     - **Phase 2b (`H = 349`):** Scoped strictly to `h_act == h_13 + D_13` (`200 != 349`) -> **skipped**!
     - Loop ends (no further event heights in `(349, 355]`)!

  Now observe how three clean-room implementations diverge completely:
  - **Impl A (Phase 1 checks strictly `u.h == H`):** `B_2`'s confirmed `link.origin == origin_id` update at `H = 210` or `H = 349` is **permanently lost**; `B_2` stays stuck in `awaiting_activation = true` -> refuses `ORIGIN_BINDING_INVALID` forever unless `B_2` broadcasts a duplicate update at `H > 349` (contradicting `§6.1(2)` line 252: *"cleared ONLY by a confirmed owner-authored `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + delay_blocks`"*).
  - **Impl B (Phase 1 scans `h_13 + D <= u.h <= H`):** Produces a **non-monotonic Heisenbug**: at `eval_h = 355` with no later events, `B_2` refuses `ORIGIN_BINDING_INVALID`; add ANY unrelated event at `H = 355` (e.g., a new `0x0c` at `H = 355`!), Phase 1 runs at `355` with `pending_rec is None`, sees the `H = 210`/`349` update, clears `awaiting_activation = false`, and lets `B_2` `0x10`-cancel the `H = 355` `0x0c`!
  - **Impl C (Phase 2b runs whenever `awaiting_activation and pending_rec is None`):** Clears `awaiting_activation` immediately at `H = 349` after `aborted_rec_invalid` -> `ADMIT B_2` at `eval_h = 355`!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Autonomous `B_1` -> `0x13` (`h_13 = 56`, `D = 144`, matures `H = 200`) -> `B_2`. At `h_rec = 205`, `0x0c` (`D_rec = 144`, `deadline = 349`) targets `B_1` (self-ref -> `aborted_rec_invalid`). At `H = 210` (variant 1) or `H = 349` (variant 2), `B_2` confirms `OP_NAME_UPDATE` with `{"link": {"origin": origin_id}}`. Evaluate at `tip_height = 355` (and also with a second valid `0x0c` + `0x10` at `H = 355`).
  - **Negative Control:** Same setup except `B_2`'s `link.origin = origin_id` `OP_NAME_UPDATE` confirms at `H = 350 > 349`. Phase 1 at `H = 350` runs with `pending_rec is None` and cleanly activates `B_2` (`ADMIT`).
- **Exact Round-2 Check:**
  Inspect Phase 1 and Phase 2b Step-3 activation in `tools/seallink_verifier.py`: run Positive Control variants 1 (`H = 210`) and 2 (`H = 349`), both with and without an extra scheduled event at `H = 355`, to classify whether the reference verifier strands `B_2` (`ORIGIN_BINDING_INVALID`), exhibits the Phase-1 non-monotonic Heisenbug, or activates in Phase 2b.

---

#### `H-S3-04`: Same-Block Pre-Activation Alien `link.origin` Bypasses `H-S3-06` (`(h_13 + D, h_act)` Open Interval) & Enables Single-Block Chained-`0x13` Taint Laundering + Ambiguous Multi-Update `step3_u_idx`

- **Actor / Seam:** `0x13 VOLUNTARY_REBIND` Step-3 activation & `step3_u_idx` barrier (`verify_origin_and_status`, `SPEC-04 §6.1(2)-(3)`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2) (lines 248, 257 `D26-FIX-10 / H-S3-06`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(3) Phases 1, 2b, 4, 4b (lines 259, 261, 263, 264 `D27-FIX-05 / SBUG-011`)
- **Gap Class:** State-machine bypass / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — direct bypass of `H-S3-06` anti-taint-laundering invariant).
- **Deep Rules-Lawyer Analysis:**
  1. **Same-block alien `link.origin` bypass of `H-S3-06`:**
     `SPEC-04 §6.1(2)` line 257 states:
     > "Any owner-authored update on `b2_reg` writing a conflicting alien `link.origin != origin_id` in the post-maturity open gap **`(h_13 + D, h_act)`** keeps `awaiting_activation == true` in Phase 1 (preventing chained `0x13` taint laundering and barring `0x10` while allowing emergency `0x0c` rescue onto a clean `B_3`, `D26-FIX-10` / `H-S3-06`)"

     The open height interval `(h_13 + D, h_act)` (`h_13 + D < u.h < h_act`) is **EMPTY** when both the alien `link.origin` update AND the `link.origin == origin_id` update confirm in the **same block `H = h_act > h_13 + D`**!
     Suppose two origins `origin_A` and `origin_B` both mature `0x13` onto `b2_reg` at `H = 200` (or `b2_reg` simply writes an alien `link.origin` first). In block `H = 205`, `b2_reg` confirms a 3-tx same-block chain:
     - `u_1` (`u_idx = 3`, `H = 205`): `{"link": {"origin": "<alien_origin_id>"}}`
     - `u_2` (`u_idx = 4`, `H = 205`, spending `u_1`): `{"link": {"origin": "<origin_id>"}}`
     - `u_3` (`u_idx = 5`, `H = 205`, spending `u_2`): `0x13 VOLUNTARY_REBIND` (`b2_reg -> B_3`) (or `0x10` cancelling a `0x0c` opened at `H = 205`).
     If Phase 1 checks strictly `u.confirmed_height < h_act` (matching literal `(h_13 + D, h_act)`!), `u_1` is missed, `u_2` clears `awaiting_activation = false` with `step3_u_idx = 4`, and `u_3` (`u_idx = 5 > 4`) **launches a chained `0x13` onto clean `B_3` — laundering `b2_reg`'s alien-`link.origin` taint completely!** The invariant MUST check chronological `updates[]` order: any owner-authored alien `link.origin != origin_id` with `(h_13 + D < u.h < h_act) OR (u.h == h_act and u.idx < step3_u_idx)` MUST keep `awaiting_activation == true`!

  2. **First-vs-last `step3_u_idx` ambiguity in a multi-update activation block:**
     Lines 259 & 261 state *"recording exact `step3_u_idx` in block `H` uniformly with Phase 2b so any Phase-4 `0x13` or Phase-4b `0x10` on a Phase-4 `0x0c` at `u_idx <= step3_u_idx` in block `H` is ignored as preceding activation"*, without specifying whether `step3_u_idx` is the **FIRST** valid Step-3 update in block `H` (breaking out of the loop once `awaiting_activation` clears) or the **LAST**. If `b2_reg` confirms `u_1` (`u_idx = 3`, `{"link":{"origin": origin_id}}`) and `u_2` (`u_idx = 4`, `{"link":{"origin": origin_id}}` + `0x10(H_rec)` cancelling a Phase-4 `0x0c` at `H`), or `u_1` (`link.origin`), `u_2` (`0x13`), `u_3` (`link.origin`), an implementation that does not `break` on the first qualifying update overwrites `step3_u_idx = 4` (or `5`) and **wrongly discards the legitimate post-activation `0x10` or `0x13`**!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (Same-block taint laundering):** `B_1 -> B_2` (`0x13`, matures `H = 200`). At `H = 205`, `B_2` confirms `u_1` (`{"link":{"origin": alien_oid}}`), `u_2` (`{"link":{"origin": origin_id}}`), and `u_3` (`0x13` -> clean `B_3`, `D = 144`, activating at `H = 349`). Evaluate at `tip = 360`: MUST keep `B_2` in `awaiting_activation = true` (`u_3` inert, refusing `ORIGIN_BINDING_INVALID`), NOT promote & admit `B_3`!
  - **Positive Control B (Two `link.origin` updates in activation block):** `B_1 -> B_2` (`0x13`, matures `H = 200`). At `H = 205`, `0x0c` opens `pending_rec(H_rec)` in Phase 4, and `B_2` confirms `u_1` (`u_idx = 3`, `{"link":{"origin": origin_id}}`) followed by `u_2` (`u_idx = 4`, `{"link":{"origin": origin_id}}` + `0x10(H_rec)`). `step3_u_idx` MUST be `3` (first update), so `u_2` (`4 > 3`) cancels `pending_rec` cleanly!
  - **Negative Control:** In Positive Control A, move `u_1` (`alien_oid`) to `H = 204` (`200 < 204 < 205`). `H-S3-06` blocks activation and keeps `u_3` inert.
- **Exact Round-2 Check:**
  Inspect Phase 1 & Phase 2b Step-3 activation loops in `tools/seallink_verifier.py` for: (1) whether alien `link.origin` check uses `< h_act` (height only) vs `u_idx < step3_u_idx` within block `H`, and (2) whether `step3_u_idx` breaks on the FIRST matching activation update or keeps scanning to the last.

---

#### `H-S3-05`: Same-Height `0x0c` Chaining (`T_rec_1 -> T_rec_2` in Block `H`) & Phase-3 `0x10`-on-`pending_rec` vs. Second `0x0c` Tie Ambiguity

- **Actor / Seam:** `0x0c` recovery automaton & Phase 3 / Phase 4 / Phase 4b tie-breaking (`verify_origin_and_status`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §6(2) (lines 208, 215, 230 `D26-FORK-8(4) / H-S3-04`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(3) Phases 3, 4, 4b (lines 262–264 `D27-FIX-05 / SBUG-009`)
- **Gap Class:** Clean-room ambiguity / state-machine divergence.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — opposite `ADMIT` vs `RECOVERY_FORBIDDEN` vs `ORIGIN_STATUS_INCOMPLETE` verdicts across clean-room implementations).
- **Deep Rules-Lawyer Analysis:**
  Two legal same-block `0x0c` concurrency patterns are completely unspecified in `SPEC-04 §6.1(3)`:

  1. **Same-block chained `0x0c` spends (`T_rec_1` and child `T_rec_2` both confirmed at `H`):**
     `T_rec_1` spends `recovery_seal_1` at `H = 100` creating continuation `recovery_seal_2 = (T_rec_1, next_vout)`, and child tx `T_rec_2` spends `recovery_seal_2` in the **same block `H = 100`** (valid in Bitcoin/Namecoin consensus).
     - `SPEC-04 §6(2)` line 208 rule (4) says a second `T_rec` while a `0x0c` is pending sets `recovery_burned = true` (while `T_rec_1` matures normally per `D26-FORK-8(4)`).
     - `SPEC-04 §6(2)` line 215 says: *"a confirmed `recovery_seal` spend occurring strictly before `h_bind` — **or strictly before the automaton's current height** — MUST refuse **`ORIGIN_STATUS_INCOMPLETE`**"*.
     - If Phase 4 inspects `recovery_seal` only ONCE at `H = 100` (advancing `recovery_seal` to `recovery_seal_2` without looping at `H = 100`), then at the next scheduled height `H' = 244` (maturity of `T_rec_1`), the automaton inspects `recovery_seal_2`, sees `T_rec_2` confirmed at `h_rec_2 = 100 < cur_h = 244`, and **falsely refuses `ORIGIN_STATUS_INCOMPLETE` instead of setting `recovery_burned = true` and maturing `T_rec_1`!**
     - Furthermore, if a same-block `0x10(H_1)` also confirms at `H = 100` (Phase 4b): looping `recovery_seal` inside Phase 4 burns recovery (`recovery_burned = true`, then Phase 4b cancels `T_rec_1` -> `ADMIT B_1` with `recovery_burned = true`), whereas inspecting `recovery_seal_2` after Phase 4b sees `pending_rec == None` and opens `T_rec_2` (`RECOVERY_FORBIDDEN`, `recovery_burned = false`)!

  2. **Phase-3 tie rule missing for `0x10` on `pending_rec` vs. second `0x0c` `T_rec_2` at `H < deadline_1`:**
     Suppose `T_rec_1` opened `pending_rec_1` at `H = 100` (`deadline = 244`). At `H = 110 < 244`, BOTH a valid `0x10(H_1)` cancellation on `B_1` AND a valid `T_rec_2` spending `recovery_seal_2` confirm in block `110`!
     - `SPEC-04 §6.1(3)` Phase 3 (line 262, `SBUG-009`) defines a tie rule ONLY when `pending_reb` is open (`0x0c` intercept runs before `0x10` on `pending_reb`). It says NOTHING about `pending_rec`!
     - **Clean-room Impl A** (checks `0x10` on `pending_rec` in Phase 3; processes `T_rec_2` in Phase 4): Phase 3 cancels `pending_rec_1` (`pending_rec = None`), then Phase 4 opens `pending_rec_2` cleanly -> **`RECOVERY_FORBIDDEN`, `recovery_burned = false`**!
     - **Clean-room Impl B** (checks `recovery_seal` unconditionally in Phase 3 before `0x10`, mirroring `SBUG-009` and line 215's *"never suppressing inspection while a `pending_rec` is open"*): Phase 3 sees `T_rec_2` while `pending_rec_1` is still open -> sets **`recovery_burned = true`**, then `0x10` cancels `pending_rec_1` -> **`ADMIT B_1`, `recovery_burned = true`**!
     Direct opposite verdicts (`ADMIT` vs `RECOVERY_FORBIDDEN`) from the exact same spec prose!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (Same-block `T_rec_1 -> T_rec_2`):** `B_1` bound at `h_bind = 50`. At `H = 100`, `T_rec_1` (`0x0c`, `D = 144`) spends `recovery_seal_1` creating `recovery_seal_2`, AND `T_rec_2` (`0x0c`) spends `recovery_seal_2` at `H = 100`. Evaluate at `tip = 250`: MUST set `recovery_burned = true` and promote `T_rec_1` (`ADMIT B_2`), NOT refuse `ORIGIN_STATUS_INCOMPLETE`!
  - **Positive Control B (Same-height `0x10` on `pending_rec_1` + `T_rec_2`):** `T_rec_1` opens at `H = 100` (`D = 144`). At `H = 110`, `B_1` confirms `0x10(H_1)` AND `T_rec_2` spends `recovery_seal_2`. Evaluate at `tip = 115`: Impl A returns `RECOVERY_FORBIDDEN` (`recovery_burned = false`); Impl B returns `ADMIT B_1` (`recovery_burned = true`).
  - **Negative Control:** In Positive Control B, move `T_rec_2` to `H = 111` (1 block after `0x10` at `H = 110`). Both implementations cleanly cancel `T_rec_1` at `110` and open `T_rec_2` at `111`.
- **Exact Round-2 Check:**
  Run Positive Controls A and B against `tools/seallink_verifier.py` and inspect whether Phase 4 loops on `recovery_seal` at height `H` and whether Phase 3 evaluates `recovery_seal` before or after `0x10` on `pending_rec`.

---

#### `H-S3-06`: `0x0f retain_active` Carrying Forward a `zero_authority` Slot Lacks Normative State-Preservation Rule (Assent-Bypass Laundering Risk) + Live-Tip Mempool Halt Handling When `tip > eff_h(R + 1)`

- **Actor / Seam:** `0x0f` roster transition slot carry-over (`verify_origin_and_status`, `SPEC-04 §3.5`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4(4) (line 130 `D20-DEC-7`)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.5(2) (line 157 `D23-FIX-07f`, `D24-FIX-09 / F-37`)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.5(4) (line 161)
  - `schemas/guardian.schema.json#/$defs/GuardianRoster` (lines 246–255)
- **Gap Class:** State-machine bypass / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-1` (release-blocking if `retain_active` upgrades `zero_authority` -> `active`, bypassing `D26-FORK-5` incoming guardian assent!).
- **Deep Rules-Lawyer Analysis:**
  1. **`zero_authority` preservation across `retain_active`:**
     `SPEC-04 §3.5(2)` line 157 states:
     > **`retain_active`:** Carries forward an unspent `active` OR `zero_authority` slot outpoint `(active_outpoint, guardian_id)` that existed in state `active` or `zero_authority` in the immediately preceding revision

     Notice `schemas/guardian.schema.json` `retain_active` carries ONLY `{slot, action: "retain_active", active_outpoint, guardian_id}` (no state flag). While `§3.5(2)` allows carrying forward a `zero_authority` slot (so a failed-assent slot can continue walking `zero_authority -> vacant -> 0x0d -> 0x0e -> active` in Revision `R + 1` without being burned to `contested_burned`), **the spec NEVER states that Revision `R + 1` MUST initialize the carried-forward slot to `zero_authority` (inheriting the predecessor slot's exact state) rather than `active`!**
     If a clean-room implementation initializes every eligible `retain_active` entry to state `active` in Revision `R + 1`, then `disposer + arbiter + issuer` (or an attacker whose incoming guardian assent failed `D26-FORK-5` `0x01`/`0x02` anchoring or `0x0b` compromise!) can **launder a `zero_authority` guardian into a full `active` guardian simply by emitting a no-op `0x0f retain_active` transition**, completely bypassing mutual guardian assent!

  2. **Live-tip unconfirmed mempool halt when `tip_height > eff_h(R + 1)`:**
     When evaluating on live tip (`at_height` omitted) at `tip_height = 120` with `eff_h(2) = 110`, suppose a carried-forward `active_outpoint` `A_1` is unspent in confirmed blocks (`<= 120`) AND currently has an **unconfirmed mempool halt spend** observed at `tip_height = 120 > eff_h(2) = 110`.
     - `§3.5(2)` line 157 explicitly scopes durable closures with `observed_height > eff_h(R + 1)` to Revision `R + 1` (not Revision `R`'s `eff_h(R + 1)` snapshot) so the slot is `halted` in Revision `R + 1` rather than misclassified as `contested_burned`.
     - However, if Revision `R`'s predecessor trace up to `limit_h = eff_h(2) = 110` inspects live mempool spends on `A_1` during the Revision `R` carry-over trace (instead of ignoring mempool spends when `limit_h < tip_height` or deferring mempool evaluation to the final active revision!), it marks `A_1` `halted` at `eff_h(2) = 110`, causing `retain_active` to **falsely mark Slot 1 `contested_burned` in Revision 2** (which cannot recover via spend-first when the mempool halt confirms at block 121!).
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (`zero_authority` laundering via `0x0f`):** Rev 1 Slot 1 activates via `0x12` at `h = 100` with a missing/invalid `0x01`/`0x02` incoming guardian assent anchor -> Slot 1 is `zero_authority` at `A_1`. At `h = 105`, `0x0f` (`Rev 2`, `effective_delay_blocks = 5`, `eff_h(2) = 110`) uses `retain_active(A_1, guardian_id)`. At `tip = 120`, present a ward grant/assent citing Rev 2 Slot 1. MUST remain `zero_authority` and refuse **`GUARDIAN_INACTIVE`** (while still allowing a subsequent confirmed halt `A_1 -> vacant -> 0x0d -> 0x0e` in Rev 2 to activate a lawful successor!).
  - **Positive Control B (Live-tip mempool halt with `tip > eff_h(2)`):** Rev 1 Slot 1 is `active` at `A_1`. Rev 2 `0x0f` confirms at `h = 100`, `eff_h(2) = 110`, `retain_active(A_1)`. At `tip = 120`, `A_1` has an unconfirmed mempool clean halt spend (`in_mempool = true`, `confirmed_height` omitted). Expected Rev 2 Slot 1 state: **`halted`** (NOT `contested_burned`), with durable `SEAL_SPENT` recorded at `observed_height = 120`.
  - **Negative Control:** In Positive Control A, Rev 1 Slot 1 has a valid `0x01`-anchored incoming guardian assent -> `active` in Rev 1 -> `active` in Rev 2 (`ADMIT`).
- **Exact Round-2 Check:**
  Inspect `retain_active` handling in `tools/seallink_verifier.py` for: (1) whether `prev_slot.state == "zero_authority"` is preserved into Revision `R + 1` (and rejected for `guardian_approvals[]`), and (2) whether predecessor slot tracing at `limit_h = eff_h(R + 1) < tip_height` suppresses live mempool halt spends until the final active revision.

---

#### `H-S3-07`: Historical `at_height` / `h_anchor` `guardian_slot` Durable Closure Lacks `F-37` Confirmed-Height Superseding Exception (Stateful vs. Cold Verifier Split-Brain)

- **Actor / Seam:** Historical anchored ward contract verification (`verify_assent` / `verify_contract_assents` / `verify_origin_and_status(at_height=h_anchor)`) with stateful `FencedJournal` vs. cold verifier.
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §3.3(4) (line 104, `D27-FIX-04.5 / SBUG-013`)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.5(2) (line 157, `D24-FIX-09 / F-37`)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2(1) (line 45)
- **Gap Class:** Internal contradiction / stateful-vs-cold verifier divergence.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  Compare how `SPEC-04` treats a durable `guardian_slot` `SEAL_SPENT` closure with `observed_height <= limit_h` in two places:
  - In **`SPEC-04 §3.5(2)` line 157** (`0x0f` `retain_active` carry-over at `limit_h = eff_h(R + 1)`):
    > "when a durable closure left by an evicted halt exists with `observed_height <= eff_h(R + 1)`, the slot is `halted` at `eff_h(R + 1)` ... **EXCEPT** when the spending transaction itself later confirms at height `h_confirmed > eff_h(R + 1)` (the confirmed ledger height `h_confirmed > eff_h(R + 1)` supersedes the earlier mempool `observed_height <= eff_h(R + 1)` closure so stateful and cold verifiers converge identically on `vacant`, `D24-FIX-09` / `F-37`)"
  - In **`SPEC-04 §3.3(4)` line 104** (historical `at_height` / `h_anchor` evaluation at `limit_h = h_anchor`, `SBUG-013`):
    > "on historical `at_height` / `h_anchor` or `0x0f` snapshot evaluation with cutoff `limit_h`, **ONLY a durable `guardian_slot` closure with `observed_height <= limit_h` halts the slot** so post-`h_anchor` guardian halts never invalidate already-anchored historical contracts per `SPEC-05 §2.2`, `D27-FIX-04.5` / `SBUG-013`"

  Notice that `§3.3(4)` omits the `F-37` confirmed-height superseding clause! Consider this exact scenario:
  1. At `tip = 100`, ward contract `C` (with Slot 1 guardian assent anchored at `h_assent = 99 <= 100`) confirms via `0x07` at `h_anchor = 100`.
  2. While `tip == 100`, a clean halt spend `T_halt` of Slot 1's `active_outpoint` enters the mempool; Stateful Verifier A witnesses it and persists `guardian_slot` `SEAL_SPENT` with `observed_height = 100`.
  3. At block `102`, `T_halt` **confirms on chain at `h_confirmed = 102 > 100`**.
  4. At `tip = 105`, both Stateful Verifier A and Cold Verifier B verify contract `C` at `at_height = h_anchor = 100`:
     - **Cold Verifier B** sees `T_halt` confirmed at `102 > 100` -> `active_outpoint` was unspent at `100` -> Slot 1 is **`active`** -> **ADMITS contract `C`!**
     - **Stateful Verifier A** sees `observed_height (100) <= limit_h (100)` without checking whether `active_outpoint`'s confirmed spend occurred strictly at `h_confirmed = 102 > 100` -> Slot 1 is **`halted`** -> **REFUSES `GUARDIAN_INACTIVE`!**
  Because the blockchain itself cryptographically proves `T_halt` confirmed strictly after `h_anchor = 100`, the `F-37` superseding rule (`h_confirmed > limit_h` supersedes an earlier mempool `observed_height <= limit_h` closure) MUST apply symmetrically to ALL bounded historical snapshots (`at_height` / `h_anchor` as well as `0x0f` `eff_h(R + 1)`)!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Ward contract anchored via `0x07` at `h_anchor = 100` (assent anchored at `h_assent = 99`). Slot 1's `active_outpoint` has a confirmed clean halt spend `T_halt` at `confirmed_height = 102`. `tip_height = 105`. Seed `FencedJournal` with `guardian_slot` `SEAL_SPENT` closure on `(origin_id, active_outpoint)` with `observed_height = 100` and `spend_txid = T_halt`. Evaluate `verify_assent(..., anchor_height=100, journal=journal)` vs. `journal=fresh_journal`. Both MUST converge on `ADMIT`!
  - **Negative Control:** Same setup except `T_halt` was evicted (NOT confirmed on chain; `active_outpoint` unspent at `105`). Stateful verifier preserves `observed_height = 100 <= 100` -> `GUARDIAN_INACTIVE`.
- **Exact Round-2 Check:**
  Inspect `guardian_slot` durable closure lookup in `tools/seallink_verifier.py` (`_trace_slot` / `verify_ward_approvals`): verify whether `h_confirmed > limit_h` supersedes `observed_height <= limit_h` on `at_height` / `h_anchor` queries or ONLY on `0x0f` carry-over snapshots.

---

#### `H-S3-08`: Early `seallink-capacity/1` Emancipation (`h_cap < h_T`) Self-Collision on Pre-Trigger Disjointness When `opened_majority_unix` Is Present

- **Actor / Seam:** Human ward (`origin_class = "person"`, `claims.majority_commitment` present) undergoing early court emancipation via `seallink-capacity/1` Path-1 handover prior to calendar majority `T`.
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 State 4 (line 193, `D26-FORK-1`)
  - `spec/SPEC-04-origin-and-guardianship.md` §4 (lines 176–177)
- **Gap Class:** Unconstrained edge case / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  Under `SPEC-04 §5.1`, a human minor (`origin_class = "person"`, `claims.majority_commitment` committed to `T = age 18`) may be emancipated early by a court/authority issuing `seallink-capacity/1` at `h_capacity_anchor = 200` (when `block_time = 900000 < T = 1000000`) naming `subject_new_owner_policy = P_adult`. Under Path-1 cooperative handover, `B_1` executes:
  - `u_xfer` at `h = 201` (`block_time = 900600 < T`): transfers `P_guard -> P_adult`;
  - `u_self` at `h = 202` (`block_time = 901200 < T`): `SIGHASH_ALL` self-update under `P_adult`.

  Now read `SPEC-04 §5.1` line 193's pubkey disjointness rule:
  > "In BOTH paths, the emancipated `owner_policy` MUST share **zero** secp256k1 **32-byte x-coordinates** ... with `intended_owner_policy`, **any pre-trigger guardian update (excluding post-trigger `B_rec` and treating missing `block_time` on pre-trigger updates fail-closed as pre-majority)**, or any childhood `0x0c` owner policy (`GUARDIAN_TRANSFER_PENDING` on any overlap)"

  Notice the asymmetric exclusion: the prose explicitly excludes `post-trigger B_rec` (for Path-2!), but **never defines the exact pre-trigger cutoff predicate for Path-1 on `B_1` when BOTH `capacity/1` and `opened_majority_unix = T` are present** (or when `block_time` is omitted on `u_xfer`/`u_self`)!
  - If a verifier defines pre-trigger updates on `B_1` as `(h < h_cap) OR (T is not None and (u.block_time is None or u.block_time < T))` without excluding `u_idx >= u_xfer_idx`, then **`u_xfer` (`h = 201`, `block_time < T`) and `u_self` (`h = 202`, `block_time < T`) are classified as pre-trigger guardian updates** — causing `P_adult` to **self-collide with itself** and permanently refuse `GUARDIAN_TRANSFER_PENDING` whenever `opened_majority_unix` is supplied!
  - Even when `opened_majority_unix` is omitted (adult privacy!), if a verifier forgets to bound pre-trigger updates on `B_1` strictly to `u_idx < u_xfer_idx` (e.g., checks `u.confirmed_height <= h_cap` when `u_xfer` confirms at exact `h == h_cap`!), `u_xfer` at `h == h_cap` STILL self-collides!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Human `person` ward with `majority_commitment` opened to `T = 1000000` (supplied in `origin_bundle`). `seallink-capacity/1` confirms at `h_cap = 200` (`block_time = 900000 < T`), naming `subject_new_owner_policy = P_adult` (disjoint from `P_guard`). On `B_1`, `u_xfer` (`P_guard -> P_adult`) confirms at `h = 200` (variant 1: same block as `capacity/1`) or `h = 201` (variant 2: `block_time = 900600 < T`), and `u_self` (`P_adult -> P_adult`) confirms at `h = 202` (`block_time = 901200 < T`). Evaluate at `tip = 210` (`credible_utc_interval = [905000, 906000] < T`). MUST complete State-4 emancipation (`ADMIT`, `capacity == "autonomous"`), NOT self-collide (`GUARDIAN_TRANSFER_PENDING`)!
  - **Negative Control:** Same setup except `B_1` rotated to `P_adult` at `h = 199 < h_cap = 200` (prior to `capacity/1`). MUST refuse `GUARDIAN_TRANSFER_PENDING` (pre-trigger key reuse + `u_xfer < h_cap`).
- **Exact Round-2 Check:**
  Inspect pre-trigger guardian key collection in `tools/seallink_verifier.py` for Path-1 when `h_cap < h_T` with `opened_majority_unix` present (and when `u_xfer` is in block `h_cap`, and when `u_xfer`/`u_self` omit `block_time`).

---

#### `H-S3-09`: Post-Emancipation (`State 4`) Guardian Residue — Unspecified Whether Obsolete `roster_seal` / `vacant_utxo` Spends or Omitted Childhood Records Brick Emancipated Adults

- **Actor / Seam:** Emancipated autonomous adult (`State 4`) vs. former guardianship authorities (`disposer_pk + arbiter_pk`) and childhood backup pruning.
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4 Complete Slot State Transition Table (line 149)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.5(4) (line 161)
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 (lines 186, 193)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2) (line 253 `D20-DEC-8`)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(3) (line 76 `D26-FORK-2`, contrast for historical contract formation neutrality only)
- **Gap Class:** Clean-room ambiguity / state-machine liveness & privacy defect.
- **Predicted Backlog Tier:** `tier-1` (release-blocking if post-emancipation `roster_seal` spends brick an emancipated adult!).
- **Deep Rules-Lawyer Analysis:**
  Compare three statements in `SPEC-04`:
  1. `§3.4` Table (line 149): *"Any | `seallink-capacity/1` transfer completed OR `seallink-end/1` verified. | `closed` | **Ended** | Terminal."*
  2. `§5.1` State 4 (line 193): *"Full autonomous protocol admission; guardianship slots permanently `closed`."*
  3. `§5.1` (line 186) & `§3.5(4)` (line 161): *"A verifier evaluating any action for an origin-certified actor walks `origin/1`, `status_seal`, `roster_seal`, `binding_seal`, and active slot seals"* and *"While `roster_seal` is spent and `seallink-guardian-roster/1` is not presented (or fails verification, or spending tx / `blocks[block_hash]` is missing, or walk depth exceeds `256`), verifiers fail closed with `ORIGIN_STATUS_INCOMPLETE`."*

  `SPEC-04` **never specifies** whether `verify_origin_and_status` MUST skip walking `roster_seal` and childhood guardian slot UTXOs (`vacant_utxo` / `active_outpoint`) once sticky State-4 emancipation is established (returning all slots `closed` immediately), OR whether `roster_seal` and slot walks still run unconditionally!
  If `roster_seal` / slot walks run unconditionally in State 4:
  - **Permanent liveness attack by former custodians:** 10 years after a ward emancipates to State 4, the former guardianship institution (`disposer_pk + arbiter_pk`) sweeps the obsolete `roster_seal` dust UTXO without publishing a `0x0f` record (or spends an old `vacant_utxo` to a missing tx) -> **permanently bricks the autonomous adult with `ORIGIN_STATUS_INCOMPLETE`!**
  - **Privacy & backup bloat:** Emancipated adults can never omit childhood `roster_records`, `guardian_records`, or `initial_guardian_disclosures` from `origin_bundle` (leaking childhood guardians for life, violating `SL-ORIG-002` privacy and `D20-DEC-8` minimal backup!).
  - **Clean-room divergence:** Implementer A skips `roster_seal` / slot walks once `state == 4` (per Table line 149 `closed | Terminal`) -> `ADMIT`; Implementer B walks `roster_seal` unconditionally (per `§3.5(4)` line 161) -> `ORIGIN_STATUS_INCOMPLETE`!
  *(Note: `SPEC-05 §2.3(3)` `D26-FORK-2` historical neutrality checks at `h_formation` for a `ward_origin_id` contract party are a separate historical path; live autonomous State-4 admission MUST be completely independent of post-emancipation `roster_seal` / childhood slot UTXOs!)*
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Human ward completes sticky State-4 emancipation at `h_emancipated = 202` via Path-1 (`capacity/1` + handover) or Path-2 (post-`T` `0x0c` + `u_self`). At `h = 250` (after emancipation!), `disposer + arbiter` spend the obsolete `roster_seal` to an ordinary wallet address (no `0x0f` record), OR `origin_bundle` omits childhood `roster_records` for a pre-emancipation `0x0f`. Evaluate `verify_origin_and_status` at `tip = 260`. MUST return `ADMIT` (`capacity = "autonomous"`, all slots `closed`), NOT `ORIGIN_STATUS_INCOMPLETE`!
  - **Negative Control:** Same `roster_seal` spend occurs while the subject is still a non-emancipated ward in State 1 (`capacity/1` unspent, `t_high < T`). MUST fail closed `ORIGIN_STATUS_INCOMPLETE`.
- **Exact Round-2 Check:**
  Inspect `verify_origin_and_status` in `tools/seallink_verifier.py`: test whether `roster_seal` and guardian slot walking execute before or after State-4 detection, and whether spending `roster_seal` post-emancipation (or omitting childhood `roster_records`/`guardian_records` in State 4) causes `ORIGIN_STATUS_INCOMPLETE`.

---

#### `H-S3-10`: `0x13` Inertness Check Ordering Contradiction — `(iv)` `T_offer` Pre-Offer `b2_reg` Truncation Check Runs Before `(v)` `NameStr` & Native SegWit-v0 Target Check

- **Actor / Seam:** `0x13 VOLUNTARY_REBIND` pre-`b2_reg` inertness filter (`SPEC-04 §6.1(2)(1)`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2)(1) header (line 241, `D20-FIX-01`, `D20-FIX-02`, `D21-FIX-12`, `D27-FIX-04.3 / SBUG-010`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2)(1) items `(iv)` and `(v)` (lines 245–246, `D26-FIX-09 / F-02`, `D24-FIX-09 / F-19`)
- **Gap Class:** Internal contradiction (header guarantee vs. numbered normative order `(iv)` -> `(v)`).
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  The normative header of `SPEC-04 §6.1(2)(1)` (line 241) explicitly guarantees:
  > "Verifiers MUST evaluate the **per-binding `>= 16` DoS cap**, **`B_1`-only checks**, the **delay-range check**, the **`T_offer` consent input check**, and the **valid UTF-8 target name check** **strictly BEFORE** any `b2_reg` truncation or lineage-health fail-closed check (**guaranteeing that a capped `17th+` `0x13`, an unconsented `0x13`, or a `0x13` with out-of-range delay, non-UTF-8 target name, or malformed `B_1` tx is ALWAYS inert and NEVER triggers `ORIGIN_STATUS_INCOMPLETE` from `b2_reg` history truncation!**)"

  Yet item **`(iv)`** (line 245) runs **BEFORE** item **`(v)`** (line 246), AND item `(iv)` explicitly mandates a `b2_reg` truncation fail-closed check inside `(iv)`:
  > - *(iv) `T_offer` consent input check (BEFORE `b2_reg` truncation checks!):* ... **if `txs[T_offer]` exists and references `b2_reg` whose history is truncated before `h_offer`, verifying pre-offer custody fails closed `ORIGIN_STATUS_INCOMPLETE`!**
  > - *(v) Valid `NameStr` target name & native SegWit v0 trailing script check (`D26-FIX-09` / `F-02`):* `b2_reg`'s target name is not valid UTF-8 or does not conform to `NameStr` (`D24-FIX-09` / `F-19`), OR `b2_reg`'s `OP_NAME_FIRSTUPDATE` trailing `scriptPubKey` is NOT a valid native SegWit v0 script (`P2WPKH` 22B `0014<20B>` or `P2WSH` 34B `0020<32B>`) — immediately inert so legacy P2PKH / Taproot / garbage `b2_reg` targets can NEVER brick `B_1` (`F-02`)

  If `tx13` spends a `T_offer` on a `b2_reg` whose target name is invalid UTF-8 / non-`NameStr` (e.g., `id/INVALID_UPPER`) OR whose `FIRSTUPDATE` trailing script is non-SegWit-v0 (legacy `P2PKH` / Taproot), AND `b2_reg` has `history_truncated == true` before `h_offer`:
  - Executing `(iv)` before `(v)` **triggers `ORIGIN_STATUS_INCOMPLETE` inside `(iv)`**, directly violating BOTH line 241 (*"a `0x13` with ... non-UTF-8 target name ... is ALWAYS inert and NEVER triggers `ORIGIN_STATUS_INCOMPLETE` from `b2_reg` history truncation!"*) AND `F-02` (*"legacy P2PKH / Taproot / garbage `b2_reg` targets can NEVER brick `B_1`"*).
  - Reordering the pure target-tx checks in `(v)` (`NameStr` + native SegWit-v0 trailing script on `b2_reg`'s `OP_NAME_FIRSTUPDATE` output) **before** `(iv)`'s pre-offer `b2_reg` history-truncation walk resolves the contradiction cleanly.
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control:** Autonomous `B_1` broadcasts `tx13` spending a `T_offer` (`h_offer < h_13`) on `b2_reg` where `b2_reg`'s `OP_NAME_FIRSTUPDATE` has name `"id/BAD_UPPER"` (or raw non-UTF-8 `fffe`, or legacy `P2PKH` trailing script `76a914...88ac`) AND `b2_reg`'s `ChainViewLineage` has `history_truncated = true, first_error_height < h_offer`. Under line 241, `tx13` MUST be **inert** (`ADMIT B_1`); under literal `(iv)`-before-`(v)`, it refuses **`ORIGIN_STATUS_INCOMPLETE`**!
  - **Negative Control:** Same setup except `b2_reg` has a valid `NameStr` `"id/clean-b2"` and valid native SegWit-v0 `P2WPKH` trailing script with `history_truncated = true, first_error_height < h_offer`. MUST fail closed `ORIGIN_STATUS_INCOMPLETE`.
- **Exact Round-2 Check:**
  Inspect `_is_0x13_inert` / `verify_origin_and_status` in `tools/seallink_verifier.py`: test whether `NameStr` and native SegWit-v0 checks on `b2_reg` run before or after `T_offer` pre-offer `b2_reg` truncation checks.

---

#### `H-S3-11`: `0x0c` Pre-Maturity `target_reg` Defect & `owner_policy` Height Ambiguities + Path-2 Pre-`h_promo` `u_self` Re-Transfer to Guardian Key & Missing Path-2 `establishing_u_idx`

- **Actor / Seam:** `0x0c` emergency recovery maturation (`SPEC-04 §6(2)`) and Path-2 State-4 emancipation (`SPEC-04 §5.1`, `§6.1(3)`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §6(2) (lines 209–211, 215)
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 State 4 Path 2 (line 193)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(2) (lines 248, 257 `H-S3-08`, `H-S3-17`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6.1(3) Phases 1, 2, 4 (lines 259–260, 263)
- **Gap Class:** Unconstrained edge case / clean-room ambiguity / state-machine bypass.
- **Predicted Backlog Tier:** `tier-2` (or `tier-1` if Path-2 re-transfer to `P_guard` or `0x13`-as-`u_self` succeeds in Round 2).
- **Deep Rules-Lawyer Analysis:**
  Four closely coupled gaps exist in `0x0c` target-lineage and Path-2 emancipation semantics (each already solved explicitly for `0x13` or Path-1, but omitted for `0x0c` / Path-2):

  1. **Pre-maturity `target_reg` defects in `(h_firstupdate, h_promo]`:**
     For `0x13`, `§6.1(2)` line 248 explicitly mandates checking unbroken custody, no alien `link.origin`, invariant `owner_policy`, and no owner-authored `0x15..0x1f` frame (`ORIGIN_STATUS_INCOMPLETE`, `H-S3-08`) across `[h_offer, h_13 + D]`. For `0x0c`, `§6(2)` line 209 omits ALL four for `target_reg` across `(h_firstupdate, h_promo]`. If `target_reg` confirms a valid `updates[0]` (`link.origin == origin_id`) at `h = 100`, `T_rec` confirms at `h = 110` (`h_promo = 254`), and at `h = 150 < 254` `target_reg` suffers a **custody break**, writes an **alien `link.origin != origin_id`**, transfers to **`unsupported_script`**, or writes a **critical `0x15..0x1f` frame**: clean-room implementations diverge between aborting `aborted_rec_invalid` (preserving healthy `B_1`), failing closed `ORIGIN_STATUS_INCOMPLETE` (on `0x15..0x1f`), or blindly promoting `target_reg` and bricking the origin!

  2. **Off-chain `B_k.owner_policy` matching height for `0x0c` (`seq >= 2`):**
     For `0x13`, `§6.1(2)` line 257 (`H-S3-17`) explicitly specifies that off-chain `B_2.owner_policy` matches the pre-maturity invariant policy while `effective_binding.owner_policy` advances to post-maturity rotations. For `0x0c` (`seq >= 2`), `§6(2)` line 215 says only *"ORIGIN_BINDING_INVALID if the presented active `B_k` JSON violates ... `owner_policy`"*, never stating whether `B_k.owner_policy` matches `updates[0].owner_policy`, the policy at `h_rec`, the policy at `h_promo`, or the live policy at `eval_h`! If a clean-room implementation checks `B_k.owner_policy == live_owner_policy_at_eval_h`, routine post-recovery cold key rotation `P_1 -> P_2` breaks `ORIGIN_BINDING_INVALID`.

  3. **Path-2 pre-`h_promo` `u_self` followed by pre-`h_promo` transfer back to guardian key `P_guard`:**
     `§5.1` line 193 explicitly permits Path-2 `u_self` (`j >= 1`) to occur BEFORE `h_promo`, taking effect at `h_emancipated = max(h_promo, H_self)`. Suppose `B_rec` registers at `h = 201` with `P_fresh` (disjoint from `P_guard`), confirms `u_self` (`updates[1]`) at `h = 202` under `P_fresh`, `T_rec` confirms at `h = 205` (`h_promo = 349`), and at **`h = 210 < 349`** `B_rec` transfers `P_fresh -> P_guard` (`updates[2]`) and self-updates under `P_guard` (`updates[3]`)! At `h_emancipated = 349`, `P_guard` ACTUALLY owns `B_rec` — yet if a verifier evaluates pubkey disjointness strictly against the first `u_self` (`updates[1]`, `P_fresh`) or `updates[0]` (`P_fresh`), **sticky State-4 emancipation succeeds while `P_guard` controls the emancipated ward!**

  4. **Missing `establishing_u_idx` barrier for Path-2 same-block `0x13` (`H_self >= H_promo`):**
     `§6.1(3)` Phase 1 (line 259) and Phase 4 (line 263) specify recording `establishing_u_idx` *"in a handover block"* (Path-1) so `T_rebind` (`0x13`) cannot self-enable on the State-4-establishing update (`D20-FIX-01`), but do NOT specify recording `establishing_u_idx` for **Path-2 delayed `H_self > H_promo` emancipation in Phase 1** (or `H_self == H_promo` in Phase 2). If `B_rec` promoted at `H_promo = 250` without prior `u_self` (still State 3), and at `H = 260` `B_rec`'s FIRST `OP_NAME_UPDATE` (`j = 1`, `SIGHASH_ALL`, `value = "{}"`) carries `0x13 VOLUNTARY_REBIND`: without `establishing_u_idx` on Path-2, `u_1` simultaneously emancipates the ward in Phase 1 AND opens `0x13` in Phase 4 at `u_idx == establishing_u_idx`!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (Path-2 pre-`h_promo` re-transfer to `P_guard`):** `B_1` has `P_guard`. Post-`T` `B_rec` (`h_fu = 201`, `P_fresh`), `u_self` (`updates[1]`, `h = 202`, `P_fresh`), `T_rec` (`h_rec = 205`, `h_promo = 349`), then at `h = 210` `updates[2]` transfers `P_fresh -> P_guard` and `updates[3]` self-updates `P_guard`. At `tip = 360`, MUST NOT grant State-4 autonomy under `P_guard` (`GUARDIAN_TRANSFER_PENDING`).
  - **Positive Control B (Path-2 `0x13` self-enabling as `u_self`):** Post-`T` `B_rec` (`updates[0]` only) promotes at `H_promo = 250` (remains State 3). At `H = 260`, `B_rec`'s `updates[1]` (`j = 1`) is a `0x13` (`value = "{}"`, valid `T_offer`). MUST either keep `0x13` inert (requiring a strictly prior `u_self` before `0x13`) rather than allowing `updates[1]` to both emancipate and open `0x13`.
  - **Negative Control:** In Positive Control B, `B_rec` confirms plain `u_self` (`updates[1]`) at `H = 260`, followed by `0x13` (`updates[2]`) at `H = 260` (`u_idx = 2 > 1`). Cleanly emancipates and opens `0x13`.
- **Exact Round-2 Check:**
  In `tools/seallink_verifier.py`: (1) test `0x0c` target custody break / alien `link.origin` / `0x15..0x1f` inside `(h_firstupdate, h_promo]`; (2) test `0x0c` `B_k` with post-recovery cold `owner_policy` rotation; (3) run Positive Controls A and B on Path-2 emancipation.

---

#### `H-S3-12`: Missing Normative Refusal Codes & Table Holes for `operator_min_depth` / Mempool `status_seal` Spends & Profile-`W` Failures Across `SPEC-04`

- **Actor / Seam:** Cross-language conformance (Python / Go / Rust `CONFORMANCE.md §2(1)`) across `status_seal` (`0x09`), `binding_seal` (`0x0c`), `0x0f` deferred depth, State-4 `u_self` depth, and locked-out shallow `0x10`.
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §2.1(6) Table (lines 49–54)
  - `spec/SPEC-04-origin-and-guardianship.md` §2.2(2) (line 61)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.5(4) (line 161 `H-S3-15`)
  - `spec/SPEC-04-origin-and-guardianship.md` §5.1 State 4 (line 193 `H-S3-15`)
  - `spec/SPEC-04-origin-and-guardianship.md` §6(2) (line 213 `H-S3-15`) vs. §6.1(2) (line 257 `H-S3-15`)
  - `spec/SPEC-02-ledger-and-names.md` §5.1 (line 206)
- **Gap Class:** Clean-room ambiguity / specification table hole / cross-spec refusal-code mismatch.
- **Predicted Backlog Tier:** `tier-2` (fix before rc — blocks byte-identical Go/Rust/Python NDJSON conformance).
- **Deep Rules-Lawyer Analysis:**
  While `SPEC-04` pins exact refusal code `CHAIN_DEPTH_INSUFFICIENT` for shallow `0x10` cancellations (`§6(2)` line 213) and shallow Step-3 `0x13` activations (`§6.1(2)` line 257), five other Sector-3 depth/mempool/Profile-`W` seams omit or conflict on the exact refusal code:
  1. **`status_seal` spent in mempool or shallow block (`depth < operator_min_depth`) WITH a valid matching presented `seallink-capacity/1` or `seallink-end/1` (`§2.1(6)` Table lines 51–54):**
     - Row 1 requires *"Unspent at tip and no valid spend in mempool"*.
     - Rows 2–3 require *"Confirmed `0x09` (`>= required_depth`) matching presented `seallink-capacity/1` / `seallink-end/1`"*.
     - Row 4 matches *"Spent in mempool or block ... **without matching presented `capacity/1` or `end/1`**"* -> `ORIGIN_STATUS_INCOMPLETE`.
     - A valid matching `capacity/1` or `end/1` in mempool or at `depth < operator_min_depth` falls into a **literal table hole**: clean-room implementers diverge between `ORIGIN_STATUS_INCOMPLETE`, `CHAIN_DEPTH_INSUFFICIENT`, and prematurely writing a permanent terminal `SUBJECT_ENDED` closure (dangerous on a mempool/shallow tx!).
  2. **Deferred `0x0f` `operator_min_depth` (`§3.5(4)` line 161):** When `effective_delay_blocks = 1`, `operator_min_depth = 6`, and `eval_h = h_roster + 1` (`eval_h >= eff_h(R + 1)` holds, while `depth = 2 < 6`), line 161 says *"enforce `operator_min_depth` on the `0x0f` transaction strictly AFTER `eval_h >= eff_h(R + 1)`"* without stating whether refusal is `CHAIN_DEPTH_INSUFFICIENT` or `ORIGIN_STATUS_INCOMPLETE`.
  3. **State-4 Path-1 & Path-2 `u_self` at `depth < operator_min_depth` (`§5.1` line 193):** No refusal code is specified — clean-room implementers diverge between `CHAIN_DEPTH_INSUFFICIENT` and ignoring shallow `u_self` -> `GUARDIAN_TRANSFER_PENDING`.
  4. **Initial `binding_seal` `0x0c` (`§2.2(2)` line 61) & `origin_anchor_txid` `0x09` at `depth < operator_min_depth`:** `§2.2(2)` requires `>= required_depth` without specifying `CHAIN_DEPTH_INSUFFICIENT` vs `ORIGIN_BINDING_INVALID`; `§2.1` never states whether `origin_anchor_txid` checks `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT` vs `ORIGIN_UNVERIFIED`).
  5. **State-3 locked-out shallow `0x10` vs. `operator_min_depth` (`§6(2)` line 213) & Profile `W` on `0x09`/`0x0f`/`0x12`/`0x0d`/`0x0e` (`SPEC-02 §5.1`):**
     - If a former guardian in State 3 broadcasts a locked-out `0x10` at `h_cancel = deadline - 1` and `tip == deadline` (`depth = 2 < operator_min_depth = 6`), checking `operator_min_depth` before State-3 lockout lets the locked-out guardian stall emancipation with `CHAIN_DEPTH_INSUFFICIENT`!
     - `SPEC-02 §5.1` mandates Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`) on `0x09`, `0x0d`, `0x0e`, `0x0f`, `0x12`, while `SPEC-04` never specifies whether Profile `W` failure on `0x09` (`origin`, `capacity/1`, `end/1`) or `0x0f` returns `CHAIN_TX_CONSTRUCTION` vs `ORIGIN_UNVERIFIED` / `ORIGIN_STATUS_INCOMPLETE`, nor whether Profile `W` failure on `0x12`/`0x0d`/`0x0e` burns the slot (`contested_burned`) vs fails `CHAIN_TX_CONSTRUCTION`.
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A:** `status_seal` spent by a valid presented `seallink-end/1` confirmed at `tip_height = 200` with `operator_min_depth = 6` (depth = 1 < 6) — or `in_mempool = true`.
  - **Positive Control B:** `0x0f` confirmed at `h_roster = 100` with `effective_delay_blocks = 1` (`eff_h(2) = 101`), `tip_height = 101`, `operator_min_depth = 6` (`depth = 2 < 6`).
  - **Positive Control C:** Path-1 `u_self` confirmed at `tip_height = 205`, `operator_min_depth = 6` (`depth = 1 < 6`).
  - **Negative Control:** Same three setups with `tip_height` advanced by `+5` blocks so `depth == 6 == operator_min_depth`. All three reach their expected terminal states (`SUBJECT_ENDED`, `Rev 2`, `State 4`).
- **Exact Round-2 Check:**
  Test Positive Controls A, B, C, shallow `binding_seal`/`origin_anchor_txid`, shallow State-3 locked-out `0x10`, and Profile-`W` failures on `0x09`/`0x0f`/`0x12`/`0x0d`/`0x0e` against `tools/seallink_verifier.py` to verify exact implemented refusal codes and align `SPEC-04` prose deterministically.

---

#### `H-S3-13`: `schemas/guardian.schema.json` `active_policy` Permits `m-of-n` `guardian_seal_pk` When `disposer_pk` Is Single-Key + Compiled-SPK vs. Template-Identity Ambiguity (`both_of_2` / `either_of_2` vs. `multisig`)

- **Actor / Seam:** Wire pipeline (`SPEC-01 §7` Steps 8 & 10) and `0x12`/`0x0d`/`0x0f` `ScriptPolicy` validation (`SPEC-04 §3.2`).
- **Exact Normative Citations:**
  - `schemas/guardian.schema.json#/$defs/GuardianRecord` (lines 124–145, 172–197, `H-S3-20`)
  - `schemas/origin.schema.json#/properties/payload/properties/guardian_policy/properties/roster_seal` (lines 74–77)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.2 (lines 90, 94 `D26-FIX-10 / H-S3-20`)
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 10 (lines 254–256)
  - `spec/SPEC-02-ledger-and-names.md` §3.1 (lines 81, 84, 97–98)
- **Gap Class:** Schema-vs-prose mismatch / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  1. **Schema gap on `H-S3-20` (`guardian_seal_pk` single `CompressedPubkey66`):**
     `SPEC-04 §3.2` lines 90 & 94 mandate: *"guardian_seal_pk MUST strictly be a single `CompressedPubkey66`, NOT a `BranchKeySpec` `m-of-n` object (`schemas/guardian.schema.json`, `D26-FIX-10` / `H-S3-20`)"*.
     In `schemas/guardian.schema.json` lines 134–143 (and 186–195), the schema ONLY checks `keys.a: CompressedPubkey66` when `template == "either_of_2"`. Under `SPEC-02 §3.1` canonical JCS ordering (`"` = `0x22` < `{` = `0x7b`), whenever `disposer_pk` is a single `CompressedPubkey66` string (e.g., `"0211..."`) and a `seallink-guardian/1` supplies a **forbidden `m-of-n` `BranchKeySpec` object** for `guardian_seal_pk` (`{"m": 2, "pks": [...]}`):
     - `keys.a` = `disposer_pk` (`"0211..."`, passes `CompressedPubkey66`!)
     - `keys.b` = `guardian_seal_pk` (`{"m": 2, "pks": [...]}`, passes `BranchKeySpec`!)
     - Passes Step 8 (`WIRE_MEMBER`), passes Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED` — `a` is single key, `b` is 2-of-3, `a < b`), and **`seallink-guardian/1` is NOT checked in Step 10!**
     - Consequently: (i) standalone wire validation (`raw_wire`) **ADMITS** the forbidden `m-of-n` `guardian_seal_pk` (as well as `active_policy` with `kind: "key"` or `pending_policy` with `kind: "key"`!); (ii) on `0x12` (`activation_mode = "initial"`, which has NO `pending_policy` to cross-check `guardian_seal_pk` against!), any domain verifier that only verifies `disposer_pk in (keys.a, keys.b)` without explicitly rejecting `isinstance(other_side, dict)` **ADMITS a forbidden `m-of-n` `guardian_seal_pk`**; and (iii) even if the domain verifier rejects it, `SPEC-04 §3.2` specifies no refusal code (`CHAIN_SCRIPT_UNSUPPORTED` vs `ORIGIN_STATUS_INCOMPLETE` vs `contested_burned`)!

  2. **Compiled-`scriptPubKey` vs. structured-template ambiguity (`both_of_2` vs. `2-of-2 multisig`; `either_of_2` vs. `1-of-2 multisig`):**
     Under `SPEC-02 §3.1` lines 84 & 97–98, single-key `both_of_2(a, b)` compiles byte-for-byte identically to `{"kind": "multisig", "m": 2, "pks": [a, b]}`, and single-key `either_of_2(a, b)` compiles byte-for-byte identically to `{"kind": "multisig", "m": 1, "pks": [a, b]}`. Yet:
     - `SPEC-01 §7` Step 10 (lines 255–256) and `SPEC-04 §3.2(3)` (line 94) say `recovery_seal.script_policy`, `roster_seal.script_policy`, `next_roster_policy`, `new_vacant_policy`, and `active_policy` *"MUST **compile to** `both_of_2(disposer_pk, arbiter_pk)`"* / *"MUST **compile to** `either_of_2(...)`"*,
     - Whereas `schemas/origin.schema.json` line 76 and `schemas/guardian.schema.json` lines 144 & 196 say *"MUST **be** `both_of_2` / `either_of_2`"*.
     A clean-room implementer comparing `compile(pol) == compile(both_of_2(d, a))` ACCEPTS `2-of-2 multisig`, while one checking `pol["template"] == "both_of_2"` REJECTS it with `CHAIN_SCRIPT_UNSUPPORTED`!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (`0x12` `m-of-n` `guardian_seal_pk` with single-key `disposer_pk`):** Origin has single-key `disposer_pk = "0211...11"`. `seallink-guardian/1` (`activation_mode = "initial"`) sets `active_policy = {"kind": "branch", "template": "either_of_2", "keys": {"a": "0211...11", "b": {"m": 2, "pks": ["0222...", "0233..."]}}}`. Passes `schemas/guardian.schema.json` Step 8 and Step 9b.6!
  - **Positive Control B (`2-of-2 multisig` in `roster_seal` / `recovery_seal` / `new_vacant_policy`):** Origin has single-key `disposer_pk < arbiter_pk` and sets `roster_seal.script_policy = {"kind": "multisig", "m": 2, "pks": [disposer_pk, arbiter_pk]}` (identical 34-byte compiled P2WSH to `both_of_2`).
  - **Negative Control:** In Positive Control A, `disposer_pk` is `{"m": 2, "pks": [...]}` and `guardian_seal_pk` is `"0222..."` -> `keys.a = "0222..."` (`CompressedPubkey66`), `keys.b = disposer_pk` (`BranchKeySpec`) -> valid!
- **Exact Round-2 Check:**
  Test Positive Controls A and B against `tools/seallink_verifier.py` (`validate_wire` and `verify_origin_and_status`): check whether `0x12` rejects `m-of-n` `guardian_seal_pk` (and with what refusal code) and whether Step 10 checks `compile_script_policy` equality or strict `template == "both_of_2"` / `"either_of_2"`.

---

#### `H-S3-14`: Internal Prose Contradictions on Authority Cold-Rotation Matching (`(name, registration)` vs. `NamePin`), Guardian-less `person`/`agent` `capacity/1`, Missing `0x0d` `revision`/`slot` Binding, and Late Duplicate `0x09` Shifting `h_origin`

- **Actor / Seam:** Certifying authorities (`origin.issuer`, `capacity_authority`, `end_authority`), `0x09` origin anchor, `0x0d` appointments, and incoming guardian assents (`SPEC-04 §2.1`, `§3.4`, `§4`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §2.1(1) (line 35), §2.1(6) (lines 43–47 vs. Table lines 52–53)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4(2) (lines 120–122)
  - `spec/SPEC-04-origin-and-guardianship.md` §4 Table (line 170)
  - `schemas/contract.schema.json#/$defs/AssentPayload` (lines 127–154)
- **Gap Class:** Internal contradiction / clean-room ambiguity / state-machine edge case.
- **Predicted Backlog Tier:** `tier-2` (for authority `NamePin`, guardian-less `person`/`agent` `capacity/1`, `0x0d` `revision`/`slot`) / `tier-3` (for late `0x09` & `§2.1(1)` `guardian_assent_anchors` omission).
- **Deep Rules-Lawyer Analysis:**
  Four concrete rulebook precision defects in `SPEC-04` §2.1, §3.4, and §4:
  1. **Direct contradiction on authority cold-rotation matching (`§2.1(6)` line 43 vs. Table lines 52–53 & `§3.4(2)` line 121):**
     Line 43 normatively mandates: *"Every status-spine and guardianship record MUST match its authorized actor identity by **`(name, registration)`** (surviving routine cold `owner_policy` rotation of the certifying authority...)"*. Yet the status-spine Table immediately below (lines 52–53) says **"(exact authority `NamePin` verified at anchor height)"**, and `§3.4(2)` line 121 says **"with exact authority `NamePin` match"**! Because `NamePin` commits `owner_policy`, a clean-room implementer matching `record.issuer == origin.capacity_authority` (`NamePin` equality) breaks valid status-spine and guardian records after routine authority cold rotation.
  2. **Guardian-less `person` / `agent` `seallink-capacity/1` (`§4` Table line 170):**
     Line 170 says `seallink-capacity/1` is *"permitted strictly on origins declaring `guardian_policy`; presenting `seallink-capacity/1` on a guardian-less `organization` origin MUST fail closed `ORIGIN_STATUS_INCOMPLETE`"*. Because `schemas/origin.schema.json` permits omitting `guardian_policy` on `person` and `agent` origins as well as `organization`, checking `origin_class == "organization"` instead of `"guardian_policy" not in origin.payload` would improperly allow `seallink-capacity/1` on a guardian-less `person` or `agent` origin.
  3. **Missing normative `revision`/`slot` checks on `0x0d` (`§3.4(2)`) & `party_id`/`party_role` on guardian `seallink-assent/1`:**
     `§3.4(1)` line 116 explicitly binds `revision = 1` for `0x12`, whereas `§3.4(2)` line 121 never explicitly mandates `guardian_record.payload.revision == active_roster.revision` and `guardian_record.payload.slot == current_slot` (allowing slot/revision misattribution after `0x0f` slot renumbering if unverified!). Likewise, `schemas/contract.schema.json#/$defs/AssentPayload` requires `party_id` and `party_role` on `target_type = "seallink-guardian/1"`, yet `SPEC-04` never specifies whether `party_id`/`party_role` are constrained or arbitrary schema-valid strings (and `§2.1(1)` line 35 omits `guardian_assent_anchors?` from the `origin_bundle` field list despite `§3.4(4)` and `runner-contract.schema.json`).
  4. **Late duplicate `0x09` `origin_anchor_txid` shifting `h_origin` into `(h_1, h_firstupdate)`:**
     Because `seallink-origin/1`'s `0x09` anchor does not spend any single-use UTXO, any party observing `origin/1` can broadcast a second `0x09` `tx_2` at `h_2 ∈ (h_1, h_firstupdate)`. If `status_seal` was terminally spent by `seallink-end/1` at `h_end ∈ [h_1, h_2)` (e.g., aborted materialization prior to name registration), presenting `origin_anchor_txid = tx_2` causes `h_end < h_origin`, flipping terminal **`SUBJECT_ENDED`** (with durable closure) into retryable **`ORIGIN_STATUS_INCOMPLETE`** (zero closure) under `§2.1(6)`'s `h_spend >= h_origin` rule!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control A (Authority cold rotation):** `origin.capacity_authority` has `owner_policy = P_auth_1`. At `h = 150`, authority cold-rotates `P_auth_1 -> P_auth_2` (`SIGHASH_ALL` + self-update). At `h = 160`, authority issues `seallink-capacity/1` with `issuer.owner_policy = P_auth_2` (same `(name, registration)`). MUST succeed under line 43 (`ADMIT` after handover), NOT fail `ORIGIN_STATUS_INCOMPLETE`.
  - **Positive Control B (Guardian-less `agent` `capacity/1`):** `origin_class = "agent"`, `guardian_policy` omitted; `status_seal` spent with valid `seallink-capacity/1`. MUST refuse `ORIGIN_STATUS_INCOMPLETE`.
  - **Positive Control C (`0x0d` wrong `slot`/`revision`):** In Rev 2 (`0x0f`), Slot 1 spends `new_vacant` with `0x0d` carrying `seallink-guardian/1` with `revision = 1` or `slot = 2`. MUST NOT activate (`contested_burned` -> `GUARDIAN_INACTIVE`).
  - **Positive Control D (Late `0x09` masking pre-registration `end/1`):** `origin/1` anchored at `h_1 = 100`; `seallink-end/1` spends `status_seal` at `h_end = 102`; `B_1` registers at `h_fu = 110`, binds at `111`; presenter anchors duplicate `0x09` at `h_2 = 105` and submits `origin_anchor_txid = tx_2`. Flips `SUBJECT_ENDED` -> `ORIGIN_STATUS_INCOMPLETE`.
  - **Negative Control:** Same as Positive Control B with `guardian_policy` present -> `capacity/1` validly enters State 3 (`GUARDIAN_TRANSFER_PENDING`).
- **Exact Round-2 Check:**
  Inspect `tools/seallink_verifier.py` for: (1) whether authority matching compares `(name, registration)` only or full `NamePin`; (2) whether `capacity/1` checks `"guardian_policy" not in origin_payload` or `origin_class == "organization"`; (3) whether `0x0d` checks `rec.revision == active_rev` and `rec.slot == slot_idx`; (4) whether `guardian_assent` constrains `party_id`/`party_role`.

---

#### `H-S3-15`: Two-Pass Authenticated Write-Through Gap — Pre-Auth `SUBJECT_ENDED` Closure on Forged Ward Envelopes (`SL-ORIG-006`)

*(Scoped cleanly to sub-item (1) per Round-1 verification; draft sub-item (2) on foreign-executor Step-7b `guardian_slot`/`SUBJECT_ENDED` closure writes is merged into canonical `H-S5-06`.)*

- **Actor / Seam:** `ReadOnlyJournalOverlay` two-pass authenticated write-through (`SPEC-04 §3.3(4)` & `§5` vs. `SPEC-06 §6(1)`).
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §3.3(4) (line 104, `D26-FIX-15 / H-S3-07 / H-S3-14`)
  - `spec/SPEC-04-origin-and-guardianship.md` §5 (line 196 `D27-FIX-05 / SBUG-014`)
  - `spec/SPEC-06-grants-and-delegation.md` §6(1) (line 203 `D26-FIX-15 / F-06`)
- **Gap Class:** Internal contradiction / pre-auth journal mutation violation.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §6(1)` line 203 establishes the universal zero-pre-auth journal mutation invariant:
  > "verifiers MUST execute pre-authentication Pass-1 checks against a read-only/transactional overlay (`ReadOnlyJournalOverlay`), buffering ALL request-triggered durable `FencedJournal` / CAS writes (including origin/guardian-slot closures ...) and flushing/committing them strictly **AFTER** cryptographic authentication of the presented caller credential, signature, role/device/auth policy, backing grant & **local executor target (`executor` or full `executor_ref` + depth-2 delegate signature)** ... **on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations to `FencedJournal` or `external_witness`**."

  Under `SPEC-04 §5` / `SPEC-06 §4 Step 7b`, `SUBJECT_ENDED` (from `verify_origin_and_status`) is evaluated strictly **BEFORE** `SL-ORIG-006` Pass 1 / Pass 2 verifies `guardian_approvals[]`. Notice `SPEC-04 §3.3(4)` line 104 specifies two-pass cryptographic authentication strictly for *"when a cited slot is observed `halted` via an unpersisted mempool/shallow spend OR when a guardian's live `link.grant` rotation returns `NAME_ROLE_CHANGED`"* — NOT for `SUBJECT_ENDED`! If an attacker submits a forged ward `seallink-assent/1`, `seallink-statement/1`, or `seallink-grant/1` (signed with attacker's self-consistent `K_evil != K_guardian`) referencing a public `origin_bundle` carrying a confirmed `seallink-end/1`:
  - Flushing the overlay on `SUBJECT_ENDED` writes a durable `origin` `SUBJECT_ENDED` closure to `FencedJournal` from an **unauthenticated forged request** (violating `SPEC-06 §6(1)` and allowing unauthenticated journal/CAS write amplification);
  - Discarding the overlay unconditionally on `SUBJECT_ENDED` without checking `guardian_approvals[]` means even an **authentic** ward request never persists `SUBJECT_ENDED`!
- **Concrete Counterexample Input Sketch (Positive Control) + Close Correct Variant (Negative Control):**
  - **Positive Control (Forged ward envelope on ended origin):** `origin_bundle` has confirmed `seallink-end/1` on chain; fresh `FencedJournal` (`pos = 0`). Submit a ward `seallink-assent/1` (or `seallink-statement/1`) with `guardian_approvals[0]` signed by random self-consistent `K_evil` (NOT matching Slot 1 guardian's `link.grant`). Check `journal.pos`: MUST remain `0` (`expect_zero_writes = true`, `expect_zero_closures = true`)!
  - **Negative Control:** Same ended `origin_bundle` submitted with a genuinely guardian-authenticated ward `seallink-assent/1` or `seallink-statement/1` (matching Slot 1 guardian's live `link.grant`) -> refuses `SUBJECT_ENDED` and durably persists the `origin` `SUBJECT_ENDED` closure (`journal.pos == 1`).
- **Exact Round-2 Check:**
  Run the Positive and Negative Controls against `tools/seallink_verifier.py` (`verify_assent`, `verify_statement`, `admit_and_reserve`) and assert `journal.pos == 0` on the forged ward envelope while verifying authentic ward `SUBJECT_ENDED` closure persistence.

---

### 3.5 Sector 4 — Contracts, Credentials & `0x14` Transparency Logs (`H-S4-01`–`H-S4-14`)

*(All 14 Sector 4 hypotheses survive; `H-S4-04` incorporates the 2-way convergence from draft `H-X-02`.)*

#### `H-S4-01`: Pre-TEA `predecessor_chain` Self-Deadlock Between Branch (ii) Pre-TEA Terminal Binding and Item 2 ("Strict Stop-at-TEA")

- **Actor / Seam:** Cold verifier (empty `FencedJournal`) + policy-pinned `TrustedEpochAnchor` (`TEA`) verifying a historical `log_tracked` credential / notary act / release or `StateRecordInclusion` anchored in a pre-TEA epoch `L_pre` (`L_pre != TEA.log_id`).
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1) line 162 (Branch (ii), `Earlier pre-TEA epoch`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1)(2) line 164 (`Strict stop-at-TEA`)
  - `schemas/runner-contract.schema.json#/$defs/LogCtx/properties/predecessor_chain` (line 758)
  - `schemas/profile-artifact.schema.json#/$defs/NotarizationTicketEntry/properties/predecessor_chain` (line 327) & `#/$defs/ArtifactTicket/properties/release_predecessor_chain` (line 420)
  - `schemas/log.schema.json#/$defs/StateRecordInclusion` (lines 450–462 — carries NO `predecessor_chain` field)
- **Gap Class:** Internal contradiction / schema-vs-prose mismatch / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  1. `SPEC-05 §6(1)` Branch (ii) (line 162) mandates binding every historical pre-TEA checkpoint `cp_item` (`cp_item.log_id != anchor.log_id`) to `L_pre`'s authenticated terminal checkpoint `pred_terminal`:
     > `"either by direct terminal match when cp_item.log_id == anchor.predecessor_log_id and cp_item_txid == anchor.genesis_seal_outpoint.txid [...], OR by resolving pred_terminal from an active-chain persisted terminal journal.log_heads[L_pre] / authenticated pre-TEA predecessor_chain suffix walking backwards from (anchor.predecessor_log_id, anchor.genesis_seal_outpoint.txid, anchor.predecessor_terminal_denials_root) down to L_pre with zero trailing entries"`
  2. Immediately below, `SPEC-05 §6(1)(2)` (line 164) mandates **Strict stop-at-TEA**:
     > `"Pass 1 of predecessor_chain verification ALWAYS terminates immediately after consuming the entry matching cur_pred_lid == anchor.log_id (or stopping directly on a terminal anchor when predecessor_chain ends above it) — any trailing entries in predecessor_chain strictly below TrustedEpochAnchor MUST fail closed CHAIN_FRAME_INVALID (guaranteeing zero work below TrustedEpochAnchor ever escapes the 64-hop / 16,384-step cold-walk budgets);"`
  3. Every presentation schema (`LogCtx`, `NotarizationTicketEntry`, `ArtifactTicket`) defines only **one** `predecessor_chain` array (`StateRecordInclusion` defines none at all).
  4. When a cold verifier (no persisted `journal.log_heads[L_0]`) with `TEA` in `L_1` (or `L_2`) verifies `head_checkpoint` (in `L_1` or `L_2`) alongside a pre-TEA non-terminal item `cp_item` in `L_0` (`seq = 1`, where `L_0` terminated at `seq = 2`), OR a 2-hop pre-TEA item (`L_0` when `TEA` is in `L_2`), OR a pre-TEA `StateRecordInclusion`:
     - If the presenter includes `L_0_term` in `predecessor_chain`, passing `predecessor_chain` into `verify_log_checkpoint(head_checkpoint, trusted_epoch_anchor=TEA)` triggers Item 2's fail-closed `CHAIN_FRAME_INVALID` (trailing entry below `TEA`).
     - If the presenter omits `L_0_term` so `head_checkpoint` passes Item 2, Branch (ii) has no `pred_terminal` on a cold verifier and fails closed `CHAIN_FRAME_INVALID`.
     - Nowhere does `SPEC-05 §6` specify splitting `predecessor_chain` around `TEA` before authenticating `head_checkpoint` (nor specify that trailing entries below `TEA` remain forbidden when `cp_item` and `state_record_inclusion` are NOT pre-TEA, nor specify whether the pre-TEA suffix walk must also walk each intermediate pre-TEA epoch's full UTXO spine!).
     - Clean-room implementations (Go/Rust vs Python) will diverge directly on whether cold pre-TEA non-terminal / multi-hop historical verification admits or fails `CHAIN_FRAME_INVALID`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Handover lineage `L_0 (seq=1 item_cp -> seq=2 terminal) -> L_1 (seq=1 = TEA, seq=2 = head_checkpoint)`.
  - Cold verifier (`journal = None` or empty `log_heads`) with policy `trusted_epoch_anchor = TEA(L_1, seq=1)`.
  - `verify_credential` (or `verify_notary_act` / `verify_release` / `verify_artifact_ticket`) with `LogCtx`: `checkpoint = L_0 seq=1` (non-terminal), `head_checkpoint = L_1 seq=2`, `checkpoints_proof` into `L_0_term.checkpoints_root`, and `predecessor_chain = [L_0_term]`.
  - Under literal Item 2, `verify_log_checkpoint(L_1 seq=2, predecessor_chain=[L_0_term], trusted_epoch_anchor=TEA_L1)` sees `L_0_term` below `TEA_L1` and refuses `CHAIN_FRAME_INVALID`; omitting `[L_0_term]` refuses `CHAIN_FRAME_INVALID` in Branch (ii).
- **Close Correct Variant (Negative Control):**
  - Same lineage where `cp_item` is `L_0 seq=2` (`cp_item == L_0_term`, direct terminal match against `TEA_L1.genesis_seal_outpoint.txid`) and `predecessor_chain` is omitted -> succeeds without any pre-TEA suffix.
  - Or `cp_item` is in `L_1 seq=2` (post-TEA) while `predecessor_chain = [L_0_term]` -> MUST still fail closed `CHAIN_FRAME_INVALID` under Item 2.
- **Exact Round-2 Check:**
  - Inspect `tools/seallink_verifier.py` in `_verify_log_tracked_item` / `verify_credential` / `verify_notary_act` / `verify_release` / `verify_artifact_ticket` and `verify_log_checkpoint` to check whether `predecessor_chain` is pre-split at `TEA` (and whether `StateRecordInclusion` can consume a pre-TEA `predecessor_chain` suffix). Execute the exact positive & negative controls above to classify Badge I (spec prose contradicts working code's split logic), Badge II (reference verifier itself deadlocks), or Badge III (working with undocumented split rule).

---

#### `H-S4-02`: Mode-1 Equivocation & Revocation-Erasure Bypass via Reorged `terminal == true` Predecessor at `seq < prev_head.max_seq` (`is_head = false`)

- **Actor / Seam:** Dishonest `0x14` log operator executing a shallow reorg + handover (`L_0 -> L_1`) against a stateful `FencedJournal` verifier (Mode 1 inline equivocation defense).
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1) line 169 (`Every authenticated predecessor checkpoint MUST also be checked against FencedJournal for equivocation (even when is_head = false)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 193 (`checking FencedJournal equivocation on every predecessor checkpoint ... persisting every authenticated cold predecessor terminal log-head bottom-up into FencedJournal`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 196 (`same-seq equivocation (seq == prev_head.max_seq with checkpoint_state_id != prev_head.checkpoint_state_id -> LOG_COMPROMISED) is mandatory for BOTH is_head = true and is_head = false ... stale rollback seq < prev_head.max_seq is gated strictly on is_head == true (D24-FIX-06, F-36)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 206 (`Stale seq < prev_head.max_seq (evaluated strictly when is_head == true ...) refuses non-closing CHAIN_FRAME_INVALID`)
- **Gap Class:** State-machine bypass
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  1. Suppose a stateful verifier observed and persisted `journal.log_heads[L_0]` at `max_seq = M` (e.g., `M = 2` on Fork A, where `cp_2_forkA` revoked a compromised artifact/credential `rev_X`).
  2. For `L_0` to have legally reached `seq = M`, every earlier checkpoint `cp_s` (`1 <= s < M`) on Fork A **must** have carried `terminal == false` (since `terminal == true` forbids same-log continuations).
  3. Suppose a shallow reorg replaces `cp_1..cp_M` on Fork B, and the **equivocating operator** signs a `terminal == true` handover checkpoint `cp_s_forkB` for `L_0` at `s < M` (e.g. `s = 1`, `terminal = true`, `handover_next_policy = P_h`, omitting `rev_X`), and immediately mines successor `L_1_forkB seq = 1` (`predecessor_log_id = L_0, denials_root = empty`).
  4. **Mathematical Equivocation Proof:** Because `cp_s_forkA` necessarily had `terminal == false` while `cp_s_forkB` has `terminal == true`, and `terminal` is covered by `checkpoint_state_id`, **`checkpoint_state_id(cp_s_forkB) != checkpoint_state_id(cp_s_forkA)` holds with 100% certainty** — proving Mode-1 same-`seq` equivocation at `s` (`LOG_COMPROMISED`).
  5. **State-Machine Bypass:** When the attacker presents `L_1_forkB seq = 1` (`is_head = true`) with `predecessor_chain = [PredecessorTerminalCheckpoint(checkpoint = cp_s_forkB)]`:
     - `L_1_forkB` has NO existing `prev_head` in `FencedJournal`, so `L_1_forkB` checks pass.
     - `predecessor_chain[0]` (`cp_s_forkB`, `L_0`, `seq = s < M`, `terminal = true`) is authenticated with **`is_head = false`**.
     - Against `prev_head = journal.log_heads[L_0]` (`max_seq = M`):
       - `seq == prev_head.max_seq` (`s == M`) is **FALSE** -> same-seq equivocation check skipped.
       - `seq > prev_head.max_seq` (`s > M`) is **FALSE** -> `reorg_prev_*` check skipped.
       - `seq < prev_head.max_seq` (`s < M`) is **gated strictly on `is_head == true`** (lines 196 & 206) -> skipped!
     - `SPEC-05 §6` contains NO rule forbidding a confirmed `terminal == true` checkpoint at `seq < prev_head.max_seq` (nor treating it as `LOG_COMPROMISED`!).
     - Consequently, `cp_s_forkB` is admitted, `L_1_forkB` is admitted with `rev_X` erased, and line 193 even persists `cp_s_forkB` bottom-up, overwriting `journal.log_heads[L_0]` downward from `max_seq = M` to `max_seq = s`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `JournalSeed.log_heads[L_0] = {max_seq: 2, terminal: false, block_hash: B_forkA_101, confirmed_height: 101, denials_root: D_revX, ...}` (Fork A orphaned in `ChainView.blocks`).
  - Active Fork B contains `L_0 seq = 1` (`cp_1_forkB`, `terminal = true`, `handover_next_vout = 1`, `handover_next_policy = P_h`, `denials_root = SMT_EMPTY_ROOT`) at block 100, and `L_1_forkB seq = 1` (`predecessor_log_id = L_0`, `predecessor_terminal_denials_root = SMT_EMPTY_ROOT`, `denials_root = SMT_EMPTY_ROOT`) at block 101.
  - Call `verify_log_checkpoint(L_1_forkB seq=1, is_head=true, predecessor_chain=[cp_1_forkB], journal=journal)`.
  - Expected secure outcome: persist & refuse **`LOG_COMPROMISED`** on `L_0` (because a confirmed `terminal == true` checkpoint at `seq < prev_head.max_seq` proves operator equivocation at `seq = 1`).
- **Close Correct Variant (Negative Control):**
  - Same `JournalSeed.log_heads[L_0]` (`max_seq = 2`), verifying a historical **non-terminal** item checkpoint `cp_1` (`seq = 1`, `terminal = false`, `is_head = false`) on the SAME active chain -> MUST still admit (historical `is_head = false` non-terminal verification is legitimate).
  - Or `cp_2_forkB` (`seq = 2 == prev_head.max_seq`, `terminal = true`, different `checkpoint_state_id`) -> already caught by same-seq equivocation (`LOG_COMPROMISED`).
- **Exact Round-2 Check:**
  - Inspect `verify_log_checkpoint` and `predecessor_chain` authentication in `tools/seallink_verifier.py` for how `is_head = false` + `terminal == true` + `seq < prev_head.max_seq` behaves, and run the exact Fork-A -> Fork-B handover test vector to confirm whether `verify_log_checkpoint` falsely returns `ADMIT` (Badge II/I) or catches `LOG_COMPROMISED` (Badge III).

---

#### `H-S4-03`: Warm Handover Persisted-Ancestor Walk Bypasses `TrustedEpochAnchor` (`tea_verified_at` and Exact Anchor Identity Checks Omitted)

- **Actor / Seam:** Stateful verifier upgrading policy to a `TrustedEpochAnchor` (`TEA`) on epoch `L_0` after having previously cold-verified `L_0` (`tea_verified_at = None`), then verifying a handover successor `L_1` via the warm `journal.log_heads` path.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1)(2)–(3) lines 164–165 (`Mandatory encounter`, `prev_head.tea_verified_at == anchor.checkpoint_state_id`, `D26-FIX-05 / H-S4-04`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 193 (`warm FencedJournal path — walking journal.log_heads recursively via predecessor_log_id all the way back to root_log_id (or a pinned TrustedEpochAnchor) in zero ledger/RPC queries ... failing closed CHAIN_FRAME_INVALID if ANY interior persisted terminal head is absent or mismatched (defined normatively as: wrong role, terminal != true, mismatched (issuer_name, issuer_registration), handover_next_outpoint != child.genesis_seal_outpoint on the immediate predecessor, OR conflicting log_root_height ...)`)
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`log-head`, lines 975–978 `tea_verified_at`)
- **Gap Class:** State-machine bypass / internal contradiction
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  1. `SPEC-05 §6(1)(3)` (line 165) introduced `tea_verified_at` specifically because a persisted `journal.log_heads[log_id]` created via cold start at `max_seq > anchor.seq` never verified `anchor.checkpoint_txid`, `anchor.checkpoint_state_id`, `anchor.checkpoints_root`, or RFC 9162 consistency against `anchor`:
     > `"whenever anchor is supplied and prev_head.max_seq >= anchor.seq without prev_head.tea_verified_at == anchor.checkpoint_state_id (unless prev_head.max_seq == anchor.seq and prev_head's exact (checkpoint_state_id, checkpoint_txid, denials_root, checkpoints_root) match anchor, D26-FIX-05 / H-S4-04), the verifier MUST NOT short-circuit UTXO or RFC 9162 continuity at prev_head"`
  2. However, `SPEC-05 §6(2)` (line 193) specifies the warm persisted-ancestor handover walk stopping at `anchor.log_id` (`L_1 -> journal.log_heads[L_0]`) and explicitly enumerates the exhaustive normative mismatch list:
     > `"defined normatively as: wrong role, terminal != true, mismatched (issuer_name, issuer_registration), handover_next_outpoint != child.genesis_seal_outpoint on the immediate predecessor, OR conflicting log_root_height across persisted heads in the lineage, against TrustedEpochAnchor.log_root_height, or against confirmed_height on a root seq == 1 head"`
  3. This warm-walk check **completely omits**:
     - requiring `entry.tea_verified_at == anchor.checkpoint_state_id` when `entry.max_seq > anchor.seq` (for a non-terminal `TEA` on `L_0`),
     - requiring exact 6-field match `(checkpoint_state_id, checkpoint_txid, denials_root, checkpoints_root, seq, terminal)` when `entry.max_seq == anchor.seq` (for a terminal `TEA` on `L_0`), and
     - rejecting `entry.max_seq < anchor.seq` when `entry.log_id == anchor.log_id`!
  4. **Exploit:** A verifier cold-verifies `L_0` at `seq = 4 (terminal = true)` (`tea_verified_at = None`, `checkpoints_peaks = []`) — where a dishonest `L_0` forged `checkpoints_root` to omit `seq = 2`, OR where `L_0` later has a conflicting policy-pinned `TEA` at `seq = 2` (or conflicting terminal `TEA` at `seq = 4`). Policy then pins `TEA = (L_0, seq = 2, terminal = false, checkpoint_state_id = X)` (or terminal `TEA` at `seq = 4` with different `checkpoint_state_id`). When verifying `L_1 seq = 1` (or `L_1 seq = 2`), the warm walk finds active-chain `journal.log_heads[L_0]` with `log_id == anchor.log_id`, passes every criterion listed in line 193, and **admits `L_1` without ever checking `TEA`'s `checkpoint_txid`, `checkpoint_state_id`, `denials_root`, `checkpoints_root`, or RFC 9162 continuity**!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `JournalSeed.log_heads[L_0] = {log_id: L_0, max_seq: 4, terminal: true, handover_next_outpoint: (T_L0_4, 1), checkpoints_peaks: [], tea_verified_at: omitted, block_hash: active_B104, confirmed_height: 104, log_root_height: 100, ...}` where `L_0`'s `cp_4.checkpoints_root` does NOT contain `TEA(L_0, seq=2)` (or `TEA(L_0, seq=4, terminal=true)` carries a different `checkpoint_state_id` / `checkpoint_txid`).
  - Call `verify_log_checkpoint(L_1 seq=1, journal=journal, trusted_epoch_anchor=TEA_L0)` with NO `predecessor_chain`.
  - Under literal line 193, warm walk stops at `journal.log_heads[L_0]` and returns `ADMIT` instead of failing closed `CHAIN_FRAME_INVALID` (forcing active `predecessor_chain` with `head_inclusion_proof` + `head_consistency_proof` from `TEA_L0` to `L_0 seq=4`, or rejecting the conflicting terminal `TEA`).
- **Close Correct Variant (Negative Control):**
  - Same setup where `JournalSeed.log_heads[L_0]` carries `tea_verified_at == TEA_L0.checkpoint_state_id` (when `TEA` is at `seq=2 < 4`), OR matches all 6 fields of terminal `TEA` at `seq=4` -> warm walk legitimately short-circuits and returns `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect the warm `journal.log_heads` handover loop in `tools/seallink_verifier.py` (`verify_log_checkpoint`) when `cur_pred_lid == anchor.log_id`, and run both the non-terminal `tea_verified_at=None` and conflicting-terminal `TEA` positive controls to determine Badge I vs II vs III.

---

#### `H-S4-04`: `h_formation` 4-Step Cascade Cross-Entrypoint Divergence (`SPEC-04`/`05`/`06` Pre-Funded Seal Bypass & Split-Brain) & `not_before_height == 0` Tip Fallback Enabling Colluding-Guardian Neutrality Bypass AND Breaching-Party `H-XM-01` DoS

*(2-way independent convergence: merges draft `H-X-02` (`r1-cross-and-review.md`) into canonical `H-S4-04`.)*

- **Actor / Seam:** Contract parties, ward guardians, arbiters, and moderators across `verify_contract_assents`, `verify_verdict`, and `verify_termination`.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(1) line 63 (`contract.seal` created before parties sign assent)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(3) lines 71–76 (`Deterministic contract formation height h_formation` 4-step cascade & `D26-FORK-2` neutrality slice)
  - `spec/SPEC-05-contracts-and-credentials.md` §3(1) line 92 (`verify_verdict` `D26-FORK-2` neutrality check at `h_formation`)
  - `schemas/contract.schema.json#/$defs/Contract/properties/window/properties/not_before_height` (line 81: `Uint53`, allowing `0`) & `#/$defs/Contract/properties/seal` (optional)
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 8 (line 156: contract-bound grant verification invoking contract assent / neutrality checks on grant-anchored and unanchored contracts)
  - `schemas/runner-contract.schema.json` lines 6922 (`termination.inputs.contract_anchor_txid` optional, NO `anchor_height`) & 7231 (`verdict.inputs.contract_anchor_txid` optional, NO `anchor_height`)
- **Gap Class:** State-machine bypass / internal contradiction / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  `SPEC-05 §2.3(3)` (lines 71–75) mandates evaluating the `D26-FORK-2` neutrality slice strictly at `h_formation`:
  > `"(NEVER at live tip / h_verdict, preventing both post-formation rotation/expiry bypasses AND unilateral breaching-party H-XM-01 DoS updates!), computed via the exact deterministic 4-step cascade:"`
  > `1. confirmed_height(contract_anchor_txid) (verified confirmed 0x07 contract anchor when supplied & confirmed on the active chain), else`
  > `2. anchor_height (when explicitly supplied to verify_contract_assents), else`
  > `3. confirmed_height(contract.seal.txid) (when contract.seal is present & confirmed on the active chain), else`
  > `4. min(contract.window.not_before_height, chain.tip_height) if contract.window.not_before_height > 0, else chain.tip_height.`

  Three compounding failures break this invariant:
  1. **Soundness Bypass & Completeness Breakage via Optional Step 1 / Missing Step 2 -> Step 3 (`h_seal`) Downgrade:**
     - `SPEC-05 §2.3(1)` requires `contract.seal` to be confirmed *before* signing, NOT after all ward guardian activations or party `owner_policy` rotations.
     - On a `0x07`-anchored contract (at `h_07 = 100`) with a pre-funded `contract.seal` (at `h_seal = 50`), `contract_anchor_txid` is **optional** on `verify_verdict` and `verify_termination`; on a grant-anchored contract (`0x01`/`0x02` at `h = 100`, no `0x07`), Step 2 (`anchor_height`) exists ONLY on `verify_contract_assents`, NOT on `verify_verdict` or `verify_termination`.
     - **Soundness Bypass (Colluding Guardian Becomes Arbiter/Moderator):** Ward `W` has guardian `G1` at block `10`; `contract.seal` confirms at block `50`; guardian `G2` (whose `link.grant == contract.arbiter_signing_policy` or `moderation.moderator_key`) activates (`0x12`/`0x0e`) at block `80`; contract concludes and anchors at block `100`. At `h_formation = 100`, `D26-FORK-2` rejects `G2` (`WIRE_SIGNATURE`). Yet when `G2` presents a `seallink-verdict/1` or arbiter `seallink-termination/1` omitting optional `contract_anchor_txid` (or on any grant-anchored contract), `h_formation` silently drops to Step 3 (`h_seal = 50`), where `G2` was not yet activated (`80 > 50`), **admitting** the colluding guardian's verdict/termination!
     - **Completeness Breakage (Bricked Honest Contracts):** Conversely, if honest party Alice rotates `owner_policy` `P1 -> P2` (or registers `id/alice`) at block `80` (`h_seal = 50 < 80 <= 100`) and concludes a grant-anchored (or live unanchored) contract at block `100` pinning `P2`, `verify_contract_assents` (grant-anchored) succeeds at Step 2 (`h_formation = 100`), whereas `verify_verdict` and `verify_termination` drop to Step 3 (`h_seal = 50`) and fail closed `NAME_OWNER_MISMATCH` / `NAME_NOT_FOUND` (and live unanchored `verify_contract_assents` itself fails at Step 3 even though `verify_assent` resolves Alice at `tip = 100`!).
  2. **Direct Resurrection of `H-XM-01` Breaching-Party DoS via Step 4 `not_before_height == 0` -> `chain.tip_height` (and Pre-Window Drift):**
     - `Contract.window.not_before_height` is `Uint53` (`>= 0`, allowing `0`) and `Contract.seal` is optional (`SPEC-05 §2.1`).
     - Whenever a seal-less contract sets `not_before_height == 0` (and `contract_anchor_txid` is absent or omitted), Step 4 explicitly evaluates `h_formation = chain.tip_height` — directly contradicting line 71 (`"NEVER at live tip / h_verdict"`). Breaching party Alice simply updates `id/alice` at tip setting `link.grant = contract.moderation.moderator_key` (or `arbiter_signing_policy`), rotates `owner_policy`, or lets `id/alice` expire -> permanently DoS'ing all `verify_verdict` and arbiter `verify_termination` calls (`WIRE_SIGNATURE` / `NAME_OWNER_MISMATCH` / `NAME_EXPIRED`)!
     - Similarly, for `not_before_height > tip` at formation (e.g., `not_before_height = 120`, formed at `tip = 100`), `h_formation = min(120, tip)` drifts forward across blocks `100..120`, giving a breaching party a 20-block window to poison `link.grant` before `tip` reaches `120`.
  3. **Step 1 Invalid `contract_anchor_txid` Ambiguity:** Line 72's wording `"(verified confirmed 0x07 contract anchor when supplied & confirmed on the active chain), else"` does not state whether supplying an unconfirmed, orphaned, wrong-`contract_id`, non-Profile-W, or shallow `contract_anchor_txid` to `verify_termination` or `verify_verdict` fails closed (`CHAIN_FRAME_INVALID` / `CHAIN_TX_CONSTRUCTION` / `CHAIN_DEPTH_INSUFFICIENT`, matching `verify_assent` Step 4) or silently falls through the `else` to Step 3/4.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Bypass control:* Ward `W` (origin at `h = 10`, Slot 1 = `G1`), `contract.seal` confirmed at `h = 50`, Slot 2 = `G2` (`link.grant = K_mod`) activated at `h = 80`, contract `C` with `moderation.moderator_key = K_mod`, anchored by `0x07` at `h = 100` (or grant `0x01` at `h = 100`). Call `verify_verdict(verdict_signed_by_K_mod, C, chain)` omitting `contract_anchor_txid`. Step 3 yields `h_formation = 50 < 80` -> `ADMIT` despite `G2` being an active guardian of `W` at formation `h = 100`.
  - *`not_before_height == 0` DoS control:* Seal-less unanchored contract `C` with `window: {not_before_height: 0}`, `parties: [Alice(name_pin), Bob]`, neutral `moderation.moderator_key = K_mod` at `tip = 100`. At `tip = 110`, Alice updates `id/alice` setting `link.grant = K_mod`. Call `verify_verdict(..., tip=110)` -> Step 4 yields `h_formation = 110` -> `REFUSE WIRE_SIGNATURE`!
- **Close Correct Variant (Negative Control):**
  - Same bypass control WITH `contract_anchor_txid` supplied -> Step 1 yields `h_formation = 100`, sees `G2`, refuses `WIRE_SIGNATURE`.
  - Same seal-less contract WITH `not_before_height = 100` (and Alice poisoning `link.grant = K_mod` at `h = 110`) -> Step 4 yields `h_formation = 100`, ignores `h = 110`, returns `ADMIT`.
- **Merged Cross-Sector Note (from `H-X-02`):** In `SPEC-06 §4 Step 8` (contract-bound grant admission), `verify_contract_assents` on an unanchored or grant-anchored contract (lacking `0x07` `contract_anchor_txid`) passes `anchor_height = h_grant` (Step 2) when grant-anchored, whereas `verify_verdict` and `verify_termination` lack an `anchor_height` parameter altogether — causing systematic cross-entrypoint split-brain between `SPEC-06 §4 Step 8` (`h_formation = h_grant`) and `SPEC-05 §2.3/§3` (`h_formation = h_seal` or Step 4 `tip_height`), AND on live unanchored grants (`anchor_height = None`), Step 3 (`h_seal`) diverges from `verify_assent`'s own `tip` resolution height.
- **Exact Round-2 Check:**
  - Inspect `_contract_formation_height` (or equivalent helper) and `_verify_arbiter_moderator_neutrality` in `tools/seallink_verifier.py` across `verify_contract_assents`, `verify_verdict`, and `verify_termination`. Test: (a) omitting `contract_anchor_txid` on `G2` activated between `h_seal` and `h_07`, (b) `not_before_height == 0` post-formation `link.grant` poisoning at `tip = 110`, and (c) invalid/wrong-commitment `contract_anchor_txid` passed to `verify_verdict` / `verify_termination`.

---

#### `H-S4-05`: Revocable Credential / Notary Act `resolve_height = tip` + `0x0b` `cutoff_height = h_anchor` Lacks `h_firstupdate <= h_anchor` Guard (Permanent `0x0b`-Immune Forgeries) AND `Step 6e` (`NAME_ROLE_CHANGED`) Masks `Step 6f` (`WIRE_SIGNATURE`) & `Step 6g` (`CRED_ISSUER_CLOSED`)

- **Actor / Seam:** Compromised `link.cred` / `link.notary` key holder vs. revocable credential / notary-act verifier (`verify_credential`, `verify_notary_act`, `Gatekeeper`, `admit_and_reserve` `required_act`).
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1(3) line 108 (`revocable`: `resolve_height = tip`, `0x0b` `cutoff_height = h_anchor`, `D27-FORK-3 / SBUG-017`)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Step 6 line 128 (`verify_issuer_role_at_height` numbered order `6a`–`6g`: `6e` role mismatch -> `6f` `WIRE_SIGNATURE` -> `6g` `0x0b` `CRED_ISSUER_CLOSED`)
  - `spec/SPEC-05-contracts-and-credentials.md` §5(3.3) line 149 & §5(3.5) line 151 (`required_act` refusal propagation: `CRED_ISSUER_CLOSED` propagates verbatim; `NAME_ROLE_CHANGED` collapses to `NOTARY_REQUIRED`)
  - `profiles/PROFILE-artifact-v1.md` §2(5) lines 42–44 (`CRED_ISSUER_CLOSED` propagates verbatim; `NAME_ROLE_CHANGED` collapses to `TICKET_PROOF_INVALID`)
  - `spec/SPEC-02-ledger-and-names.md` §5.2(2) line 271 (`reg_h <= h_c` strictly enforced; `h_c < reg_h` refuses `CHAIN_FRAME_INVALID`)
  - Compare `spec/SPEC-06-grants-and-delegation.md` §1.4 line 37 (`h_firstupdate <= h_anchor`) & §4 Step 7c line 155 (`0x0b` `CRED_ISSUER_CLOSED` strictly BEFORE `NAME_ROLE_CHANGED`; unauthenticated retired role refuses `WIRE_SIGNATURE`)
- **Gap Class:** State-machine bypass / internal contradiction
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  1. **Permanent `0x0b`-Immune Revocable Forgeries (`h_anchor < h_firstupdate` & Pre-Activation Anchor):**
     - Under `D27-FORK-3` (`SPEC-05 §4.1` line 108, `§4.2 Step 6` line 128, `§5(3.3)` line 149), `revocable` credentials and notary acts resolve issuer `name`, `link.<role>`, and origin at `resolve_height = tip`, while checking `0x0b` `CredentialBreak` strictly at `cutoff_height = h_anchor` (`h_anchor < h_c` survives).
     - Unlike `SPEC-06 §1.4` (`h_firstupdate <= h_anchor` for grants) and unlike `eternal`/`log_tracked` (where `resolve_name(..., at_height=h_anchor)` automatically fails `NAME_NOT_FOUND` for `h_anchor < h_firstupdate`), neither `SPEC-05 §4.2` nor `SPEC-05 §5` enforces `h_firstupdate <= h_anchor` (or that `issuer.role_policy` was bound at `h_anchor`) for `revocable` objects!
     - Because `OP_NAME_FIRSTUPDATE` is a SegWit v0 transaction (`nVersion = 0x7100`), its `txid` is fixed and visible in the mempool prior to confirmation. An attacker with a compromised key broadcasts a higher-fee `0x04`/`0x09` transaction committing a `revocable` notary act / credential (referencing that exact `registration` outpoint and an attacker-controlled `notary_seal` / `revocation_seal`), confirming at **`h_anchor = h_firstupdate - 1`** (one block before `OP_NAME_FIRSTUPDATE` confirms at `h_firstupdate`).
     - By `SPEC-02 §5.2(2)` (line 271), any `0x0b` frame with `h_c < reg_h` is **invalid (`CHAIN_FRAME_INVALID`)**; the lowest legal `0x0b` cutoff the owner can ever broadcast is `h_c = h_firstupdate`.
     - At verification (`tip >= h_firstupdate`): `resolve_name(..., at_height=tip)` succeeds, and `cutoff_height = h_anchor = h_firstupdate - 1 < h_c = h_firstupdate` **survives every legal `0x0b` break forever** (as long as the key remains active)! Likewise, if key `K2` is pre-generated and compromised prior to activation at block `100` (on an existing registration `h_reg = 10`), anchoring `0x04`/`0x09` at `h_anchor = 50` survives an honest `0x0b(K2, h_c = 100)`.
  2. **`Step 6e` (`NAME_ROLE_CHANGED`) Precedence Inversion Masks Both `Step 6f` (`WIRE_SIGNATURE`) AND `Step 6g` (`CRED_ISSUER_CLOSED`):**
     - `SPEC-05 §4.2 Step 6` (line 128) fixes the order:
       > `"(6e) fail on role-policy resolution mismatch (NAME_OWNER_MISMATCH / NAME_ROLE_CHANGED / WIRE_SIGNATURE); (6f) fail on envelope signature/policy mismatch (WIRE_SIGNATURE, strictly BEFORE 0x0b checks so unauthenticated callers NEVER trigger or persist CRED_ISSUER_CLOSED closures!); (6g) ... check policy- & cutoff-scoped durable CRED_ISSUER_CLOSED role closure AND live on-chain 0x0b compromise cutoff strictly at cutoff_height = h_anchor"`
     - In the **standard emergency compromise response**, the compromised notary/issuer BOTH broadcasts `0x0b(role="notary", K1, h_c=120)` AND rotates `link.notary` from `K1 -> K2` at block `150`.
     - When verifying a forged `revocable` notary act anchored at `h_anchor = 130 >= h_c = 120`:
       - Because `resolve_height = tip = 160` sees live `link.notary == K2 != K1`, **Step 6e fires `NAME_ROLE_CHANGED` before Step 6g (`0x0b` `CRED_ISSUER_CLOSED`)** — even if a durable `CRED_ISSUER_CLOSED` role closure is already persisted in `FencedJournal`!
       - Thus ZERO `CRED_ISSUER_CLOSED` closure is written, AND the refusal code degrades in `admit_and_reserve` (`required_act`: `NAME_ROLE_CHANGED` collapses to `NOTARY_REQUIRED` instead of propagating `CRED_ISSUER_CLOSED`) and in `Gatekeeper` (`NAME_ROLE_CHANGED` collapses to non-veto `TICKET_PROOF_INVALID` instead of propagating `CRED_ISSUER_CLOSED` verbatim!), directly contradicting `SPEC-06 §4 Step 7c` (`CRED_ISSUER_CLOSED` before `NAME_ROLE_CHANGED`).
     - Additionally, an **unauthenticated** caller presenting a forged signature (`signatures.policy != issuer.role_policy`) citing retired `K1` hits Step 6e (`NAME_ROLE_CHANGED`) before Step 6f (`WIRE_SIGNATURE`), contradicting `SPEC-06 §4 Step 7c` (`"an unauthenticated grant citing a retired role refuses WIRE_SIGNATURE"`).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Pre-registration `0x0b` immunity:* `OP_NAME_FIRSTUPDATE` for `id/notary` confirms at `h_reg = 100` (`link.notary = K1`). Forged `revocable` `seallink-notary/1` signed by `K1` (with attacker-owned `notary_seal`) anchors via `0x04` at `h_anchor = 99`. Owner publishes `0x0b(role="notary", K1, h_c=100)` at block `105`. At `tip = 110`, call `verify_notary_act`: `resolve_height = 110` finds `K1`, `cutoff_height = 99 < 100` -> `ADMIT`!
  - *`6e` masking `6g`:* `id/notary` active with `K1` at `h = 100`; forged `revocable` act anchored at `h_anchor = 130`; at `h = 150` owner broadcasts `0x0b(role="notary", K1, h_c=120)` AND rotates `link.notary` to `K2`. Call `verify_notary_act` at `tip = 160` -> returns `NAME_ROLE_CHANGED` instead of `CRED_ISSUER_CLOSED` (and `Gatekeeper` returns `TICKET_PROOF_INVALID` instead of `CRED_ISSUER_CLOSED`)!
- **Close Correct Variant (Negative Control):**
  - Same `h_anchor = 99` on an **`eternal`** notary act -> `resolve_name(..., at_height=99)` immediately refuses `NAME_NOT_FOUND`.
  - Same `h_anchor = 130` with `0x0b(K1, h_c=120)` when `K1` is NOT yet rotated to `K2` -> Step 6e passes and Step 6g returns `CRED_ISSUER_CLOSED`.
- **Exact Round-2 Check:**
  - Inspect `verify_credential`, `verify_notary_act`, and `verify_issuer_role_at_height` in `tools/seallink_verifier.py` for: (a) whether `h_firstupdate <= h_anchor` is checked for `revocable` lifecycles, and (b) exact ordering of `NAME_ROLE_CHANGED` (6e), `WIRE_SIGNATURE` (6f), and `0x0b` `CRED_ISSUER_CLOSED` (6g).

---

#### `H-S4-06`: Mode 2c / Mode 3 `rec_b_inclusion` Direct Prose Contradiction (`[h_a, h_intro]` vs Single-Point `h_intro`) AND Cross-Epoch `cp_intro.log_id == cp_b.log_id` Fraud-Proof Deadlock

- **Actor / Seam:** `LogFraudProof` challenger vs. `verify_log_fraud` (Modes 2c & 3) on honest key-rotating log operators and cross-handover fraud proofs.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6(4)(1) line 219 (Mode 2c: `with (epoch_idx(cp_a), seq_a) <= (epoch_idx(cp_intro), seq_intro) <= (epoch_idx(cp_b), seq_b) and cp_intro.log_id == cp_b.log_id [D26-FIX-06 / H-S4-03], or across every (owner_policy, link.<role>) policy active during the closed interval [h_a, h_intro] / [h_a, h_b]`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(4)(2) line 222 (Mode 3 absent-slot: `with (epoch_idx(cp_a), seq_a) < (epoch_idx(cp_intro), seq_intro) <= (epoch_idx(cp_b), seq_b), cp_intro.log_id == cp_b.log_id, and delta(cp_a, cp_intro) == 1`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(4)(2) line 230 clauses (i), (ii), (iv) (`rec_b_inclusion.checkpoint.payload.log_id MUST equal log_id`; `strictly at the proven introduction height h_intro when rec_b_inclusion is present`; `to ensure honest operators rotating link.<role> or owner_policy with already-signed queued records never trigger false LOG_COMPROMISED`)
- **Gap Class:** Internal contradiction / soundness & completeness gap
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  1. **Direct Internal Contradiction (`[h_a, h_intro]` vs Single-Point `h_intro`) Causing Clean-Room Divergence & Honest-Log False Conviction:**
     - Line 219 explicitly writes:
       > `"evaluated using rec_b_inclusion when supplied with ... or across every (owner_policy, link.<role>) policy active during the closed interval [h_a, h_intro] / [h_a, h_b]"`
     - Line 230 clause (ii) explicitly writes the **opposite**:
       > `"rec_b's signature/policy MUST be verified unconditionally — strictly at the proven introduction height h_intro when rec_b_inclusion is present (closing retired+0x0b-broken key smuggling in Mode 2c/3!), or across issuer role policies active over [h_a, h_b] when rec_b_inclusion is omitted"`
     - Meanwhile, Line 230 clause (iv) explains that evaluating across the closed interval exists specifically `"to ensure honest operators rotating link.<role> or owner_policy with already-signed queued records never trigger false LOG_COMPROMISED"`.
     - If an honest operator signs queued `rec_b` under `K1` at block `101`, performs a routine rotation `K1 -> K2` at block `102` (NO `0x0b` break), and confirms `cp_intro = cp_b` (signed by `K2`, committing `rec_b` in `batch_root` and `denials_root`) at `h_intro = 105` (after `cp_a` at `h_a = 100`):
       - A clean-room verifier implementing Line 219 (`[h_a, h_intro] = [100, 105]`) sees `K1` active at `h = 100` and refuses `CHAIN_FRAME_INVALID` (sparing the honest log).
       - A clean-room verifier implementing Line 230(ii) (strictly single-point `h_intro = 105`) sees `K2 != K1` -> `NAME_ROLE_CHANGED` (in the 9-code conclusive set!) -> **falsely convicts the honest log `LOG_COMPROMISED`**, permanently destroying 100% of its historical acts/credentials/releases!
       - *(Note: even if `rec_b` is required to be signed under `K2` at `h_intro = 105` so `StateRecordInclusion` succeeds on normal reads, Line 219's `[h_a, h_intro]` and Line 230(ii)'s single-point `h_intro` remain a direct normative contradiction that MUST be resolved to ONE unambiguous rule.)*
  2. **Cross-Epoch `rec_b_inclusion` Self-Contradiction & Fraud-Proof Blind Spot:**
     - Lines 219 and 222 write BOTH `(epoch_idx(cp_a), seq_a) <= (epoch_idx(cp_intro), seq_intro) <= (epoch_idx(cp_b), seq_b)` (whose only purpose for comparing `epoch_idx(cp_intro)` against `epoch_idx(cp_b)` is allowing `cp_intro` in an ancestor epoch) **AND** `cp_intro.log_id == cp_b.log_id` (and line 230(i): `rec_b_inclusion.checkpoint.payload.log_id MUST equal log_id`), which forces `epoch_idx(cp_intro) == epoch_idx(cp_b)`!
     - Consequently, when a dishonest operator introduces a retired+`0x0b`-broken `rec_b` in `L_0 seq = 2 (terminal, h_intro = 110)` (where `0x0b(K1, h_c = 105)` confirmed at `108 < 110`, while `K1` was valid at `cp_a = L_0 seq = 1, h_a = 100`) and hands over to `L_1 seq = 1 (h_b = 120)`:
       - Filing Mode 2c/3 against `L_1` WITHOUT `rec_b_inclusion` checks `[100, 120]`, sees `K1` valid at `100`, and refuses `CHAIN_FRAME_INVALID`.
       - Filing Mode 2c/3 against `L_1` WITH `rec_b_inclusion(L_0 seq = 2)` fails `cp_intro.log_id (L_0) != cp_b.log_id (L_1)` -> `CHAIN_FRAME_INVALID`.
       - Filing against `L_0` directly is **impossible** for any verifier pinned to a `TrustedEpochAnchor` at `L_1` (Item 2 mandatory TEA encounter -> `CHAIN_FRAME_INVALID`)!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Line 219 vs 230(ii):* `h_a = 100 (K1)`, `h = 102` routine rotation `K1 -> K2`, `h_intro = h_b = 105` (`cp_b` signed by `K2` includes `K1`-signed `rec_b` in `batch_root` and `denials_root`). Submit Mode 3 (`cp_a`, `cp_b`, `rec_b`, `rec_b_inclusion(cp_b)`). Line 219 -> `CHAIN_FRAME_INVALID`; Line 230(ii) -> `LOG_COMPROMISED`.
  - *Cross-epoch `rec_b_inclusion`:* `L_0 seq=1 (h=100, K1, rev_1 in batch_root)`, `0x0b(K1, h_c=105)` at `h=108` + rotate `K1->K2`, `L_0 seq=2 (terminal, h=110, K2)` introduces `K1`-signed `rec_b (state_seq=2)` into `batch_root` and `denials_root`, hands over to `L_1 seq=1 (h=120)`. Submit Mode 2c against `L_1` (`cp_a=L_0 seq=1`, `cp_b=L_1 seq=1`, `rec_b_inclusion=L_0 seq=2`) -> rejected because `cp_intro.log_id != L_1`, while omitting `rec_b_inclusion` fails to convict because `K1` was valid at `h=100`!
- **Close Correct Variant (Negative Control):**
  - Same `0x0b(K1, h_c=105)` smuggling within a single epoch `L_0` (`cp_a = L_0 seq=1`, `cp_intro = cp_b = L_0 seq=2`, `cp_intro.log_id == L_0`) -> `LOG_COMPROMISED` under Line 230(ii).
- **Exact Round-2 Check:**
  - Inspect `verify_log_fraud` Mode 2c and Mode 3 `rec_b_inclusion` logic in `tools/seallink_verifier.py` to determine whether it evaluates `[h_a, h_intro]` or strictly single-point `h_intro`, and whether `cp_intro.log_id != log_id` is rejected.

---

#### `H-S4-07`: Provisional Gossip Handover Asymmetry: Release Gossip Vetoes Silently Bypassed During Maturing Handover Window (`terminal == false`), While Reorged/RBF'd Notary Gossip Vetoes Are Permanently Un-Overridable

- **Actor / Seam:** Gatekeeper (`verify_artifact_ticket`) evaluating `provisional_revocations` during a release-log handover maturation window OR after an honest notary handover RBF/reorg.
- **Exact Normative Citations:**
  - `profiles/PROFILE-artifact-v1.md` §2(2) line 30 (`Provisional gossip deny-wins (trusted notary handover survival & zero pre-refusal log-head write, D20-FIX-15, D24-FIX-11, D26-FIX-07 / H-S4-15)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 183 (`maturing-successor grace`: `If (cp_txid, 1) is spent strictly by a live mempool or maturing (depth < required_depth) 0x14 successor transaction, the previous confirmed head MUST continue to be accepted during the maturation window`)
- **Gap Class:** State-machine bypass / unconstrained edge case
- **Predicted Backlog Tier:** `tier-1` (release-blocking)
- **Deep Rules-Lawyer Analysis:**
  `PROFILE-artifact-v1.md §2(2)` (line 30) defines asymmetric gossip matching and override rules:
  > `"for trusted notaries (role == 'notary'), provisional gossip malware vetoes (target:<target_id>|* or act:<trusted_act_id>|*) MUST be matched by verified trusted notary (issuer.name, issuer.registration) + link.notary signature + role == 'notary' across ANY mempool or maturing handover successor epoch L1_new [...], while release gossip vetoes remain scoped to pinned log_id lineages, authenticated handover valid_log_ids, AND the deterministic immediate handover successor compute_log_id(...) of any verified terminal handover head_checkpoint or terminal handover trusted_epoch_anchor — [...] — EXCEPT when that notary/issuer's verified fresh head_checkpoint belongs to the same authenticated handover lineage (gossip.log_id in valid_log_ids) AND proves via SMT a strictly newer record for the same denial_key with head_state_seq > gossip.state_seq"`

  Two concrete failures emerge:
  1. **Release Malware Gossip Bypass During Maturing Handover Window (Safety Bypass):**
     - Suppose a trusted release issuer (`id/vendor`, pinned `log_id = L_0`) has a matured non-terminal head `cp_4095` (`terminal == false`, depth `>= required_depth = 6`), while `cp_4096` (`terminal == true`, `handover_next_policy = P_h`) is maturing at depth `1 < 6` and `L_1 seq = 1` (carrying emergency revocation `rel:<release_id>|*`) is in mempool / depth `1`.
     - Vendor broadcasts a valid `link.release`-signed provisional gossip revocation for exact `rel:<release_id>|*` carrying `gossip.log_id = L_1`.
     - An attacker presents an `ArtifactTicket` anchored at the still-valid matured `release_head_checkpoint = cp_4095` (`terminal == false`, which MUST be accepted under `SPEC-05 §6(2)` line 183 maturing-successor grace!).
     - Evaluating the release gossip scope against `gossip.log_id = L_1`:
       - `L_1 != pinned log_id (L_0)`,
       - `L_1 not in valid_log_ids ({L_0})`,
       - `release_head_checkpoint` (`cp_4095`) has **`terminal == false`**, so it has NO deterministic immediate handover successor `compute_log_id(...)` (and `TEA`, if any, is non-terminal or absent)!
     - Result: the vendor's authentic `link.release`-signed emergency revocation for exact `rel:<release_id>|*` is **silently ignored**, and Gatekeeper **ADMITS the compromised release** throughout the maturation window (and identically across any 2-hop maturing handover `L_0 -> L_1 -> L_2`)! Note that `rel:<release_id>|*` uniquely identifies one exact release object, so matching by verified `(issuer.name, issuer.registration)` + live `link.release` + `role == "release"` has zero cross-log false-positive risk!
  2. **Permanent Un-Overridable Ghost Veto After Honest Notary Handover RBF/Reorg (Liveness/Completeness Bug):**
     - Conversely, for trusted notaries (`role == "notary"`), gossip vetoes match across ANY `gossip.log_id` (even an unconfirmed/abandoned epoch `L1_old`), YET the reinstatement override clause strictly requires **`gossip.log_id in valid_log_ids`**.
     - Suppose `L_0` broadcasts terminal handover `T_handover_old`, notary signs provisional revocation `G` (`log_id = L1_old = compute_log_id(..., (T_handover_old, 1))`, `denial_key = target:<T>|*`, `state_seq = 1`), and `T_handover_old` is RBF fee-bumped or reorged into `T_handover_new` (same `checkpoint_state_id`, different `txid`), producing confirmed successor `L1_new != L1_old`.
     - Later, the notary publishes a valid on-chain `seallink-log-reinstatement/1` (`state_seq = 2 > 1`) in `L1_new` (`allow_reinstatement = true`).
     - Because `G` matches by `(issuer.name, issuer.registration)` regardless of `gossip.log_id`, while the override requires `L1_old in valid_log_ids` (`{L_0, L1_new}`), **`L1_old` is NOT in `valid_log_ids`**, so stale gossip `G` permanently vetoes `<T>` forever and can NEVER be overridden by `L1_new`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Release bypass:* `GatekeeperPolicy` (`require_release: true`, `quorum_m: 0`, `trusted_release_issuers: [{issuer_pin: vendor, allowed_product_prefixes: ["vendor/"], log_id: L_0}]`, `required_depth = 6`). `L_0` has matured `cp_4095 (terminal=false, depth=6)`, maturing `cp_4096 (terminal=true, depth=1)`, and mempool `L_1 seq=1` with `rel:<release_id>|*`. `provisional_revocations` contains `link.release`-signed `LogRevocation(log_id=L_1, denial_key="rel:<release_id>|*", state_seq=1)`. `ArtifactTicket` uses `release_head_checkpoint = cp_4095`. Result: `ADMIT` instead of `ARTIFACT_POLICY_DENIED`!
  - *Notary ghost veto:* `GatekeeperPolicy` (`allow_reinstatement: true`, `trusted_notaries: [{notary_pin: N1, log_id: L_0}]`). `ArtifactTicket` has fresh `head_checkpoint` in `L1_new` (`valid_log_ids = {L_0, L1_new}`) proving `LogReinstatement(denial_key="target:<T>|*", state_seq=2)`. `provisional_revocations` has `LogRevocation(log_id=L1_old, denial_key="target:<T>|*", state_seq=1)`. Result: `ARTIFACT_POLICY_DENIED` instead of `ADMIT`!
- **Close Correct Variant (Negative Control):**
  - Release gossip with `gossip.log_id = L_1` when `release_head_checkpoint = cp_4096` (`terminal == true`, `handover_next_vout = 1`, matured!) -> immediate successor `compute_log_id(...) == L_1` matches and refuses `ARTIFACT_POLICY_DENIED`.
  - Notary gossip with `gossip.log_id = L_0` (`in valid_log_ids`) when `L1_new` has `LogReinstatement(state_seq=2 > 1)` -> properly overridden and returns `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect provisional gossip matching and override logic inside `verify_artifact_ticket` in `tools/seallink_verifier.py` and run both positive controls above.

---

#### `H-S4-08`: Non-Monotonic `operator_min_depth` Bypass on Mempool `0x08` `verify_termination` Spends (0-Conf Mempool Admitted While 1-Conf Confirmed Refused `CHAIN_DEPTH_INSUFFICIENT`) + Missing `verify_verdict` Journal Continuity & `prev_verdict` Pin Rules

- **Actor / Seam:** Verifier checking on-chain `0x08` contract termination evidence (`verify_termination`) under `operator_min_depth >= 2`, and verifier checking chained moderation verdicts (`verify_verdict`).
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(3) line 80 (`On-chain 0x08 seal-spend binding`: `spend_txid is EITHER confirmed on the active chain ... OR a genuine mempool transaction (in_mempool == true ...) ... AND — whenever spend_txid is confirmed on the active chain — satisfies confirmation depth >= operator_min_depth (CHAIN_DEPTH_INSUFFICIENT if shallow)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(1) line 63 (`contract.seal` shallow depth `< operator_min_depth` -> `SEAL_UNAVAILABLE`)
  - `spec/SPEC-05-contracts-and-credentials.md` §3(1) line 92 (`verify_verdict`: omits `journal.check_continuity()`, `prev_verdict_env.{network, genesis, rules_sha256}`, and `prev_verdict_env` omission when `ordinal > 1`)
  - `schemas/runner-contract.schema.json` lines 6898–6939 (`termination` runner accepts `journal`, `operator_min_depth`) & lines 7207–7229 (`verdict` runner accepts `journal`, `prev_verdict`, `operator_min_depth`)
- **Gap Class:** Internal contradiction / state-machine bypass / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **Non-Monotonic Confirmation Depth on `verify_termination` (`0-conf ADMIT` -> `1-conf REFUSE` -> `k-conf ADMIT`):**
     - `SPEC-05 §2.3(3)` line 80 explicitly gates `operator_min_depth` strictly on confirmed transactions:
       > `"that spend_txid is EITHER confirmed on the active chain (blocks[block_hash] == confirmed_height) OR a genuine mempool transaction (in_mempool == true; orphaned non-mempool spends MUST refuse CHAIN_FRAME_INVALID!) ... AND — whenever spend_txid is confirmed on the active chain — satisfies confirmation depth >= operator_min_depth (CHAIN_DEPTH_INSUFFICIENT if shallow)"`
     - While mempool-speed revocation is conservative when **refusing** admission (`SEAL_SPENT` in `SPEC-02 §6.1`), `verify_termination` **admits** authenticated termination evidence (including `termination_branch == "both_together"` — which is strictly forbidden detached! — and `"arbiter"`).
     - When `operator_min_depth = 6`, an unconfirmed `in_mempool == true` `spend_txid` (`0` confirmations, trivial to double-spend/evict!) **returns `ADMIT`**, then upon mining into a block (`1` confirmation `< 6`) **reverts to `REFUSE CHAIN_DEPTH_INSUFFICIENT`**, and at `6` confirmations returns `ADMIT` again!
     - Furthermore, line 80 never checks `operator_min_depth` on the `contract.seal` creation transaction itself (unlike `§2.3(1)`), nor does it specify whether verifying an on-chain `spend_txid` writes a durable `contract` closure to `journal` upon `ADMIT` (clean-room divergence on `expect_zero_writes` / `expect_zero_closures`).
  2. **`verify_verdict` Normative Omissions (`SPEC-05 §3(1)` line 92):**
     - Unlike `verify_assent` (§2.2 Step 2) and `verify_credential` (§4.2 Step 3), `SPEC-05 §3(1)` completely omits `journal.check_continuity()` (`JOURNAL_LOST` / `JOURNAL_FENCED`) despite `runner-contract.schema.json` accepting `journal` on `verdict`.
     - For `prev_verdict_env` when `ordinal > 1`, line 92 specifies checking `contract_id`, `grant_id`, `ordinal == prev.ordinal + 1`, and `prev_verdict_id == object_id(prev.payload)` — without stating whether omitting `prev_verdict_env` when `ordinal > 1` is allowed or refuses `CONTRACT_TERMS_MISMATCH`, nor requiring `prev_verdict_env.payload.{network, genesis, rules_sha256}` equality with `verdict`/`contract` or `prev_verdict_env.signatures.policy == moderator_policy`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Contract `C` (`seal.script_policy = both_of_2(A, B)` confirmed at depth 1) + `seallink-termination/1` (`termination_branch = "both_together"`). `spend_txid` is a valid `0x08` spend with `in_mempool: true` (0 confirmations), `operator_min_depth = 6`.
  - Under literal line 80: `verify_termination` returns `ADMIT` at 0 confs, then `CHAIN_DEPTH_INSUFFICIENT` at 1 conf!
- **Close Correct Variant (Negative Control):**
  - Same `spend_txid` confirmed at depth `6 >= operator_min_depth = 6` -> `ADMIT`.
  - Same `spend_txid` confirmed at depth `5 < operator_min_depth = 6` -> `CHAIN_DEPTH_INSUFFICIENT`.
- **Exact Round-2 Check:**
  - Inspect `verify_termination` and `verify_verdict` in `tools/seallink_verifier.py` for: (a) `in_mempool` vs `operator_min_depth` behavior, (b) journal closure write on `verify_termination(..., spend_txid=...)`, (c) `CastToBool` vs literal witness branch matching on `0x08`, and (d) `journal.check_continuity()` and `prev_verdict_env` pin checks in `verify_verdict`.

---

#### `H-S4-09`: `D26-FORK-2` Unbounded `2^32` Dormant `{"p": H}` Subset Enumeration (Algorithmic DoS / Divergence vs `SL-IDEN-003`) & `party.signing_policy` Preimage Omission

- **Actor / Seam:** Verifier running `D26-FORK-2` arbiter/moderator neutrality checks in `verify_contract_assents`, `verify_verdict`, and `verify_termination` when a contract carries a multi-key `arbiter_signing_policy` (`ThresholdPolicy`, up to 32 keys) and any `name_pin` party (or historical ward guardian) publishes a dormant `{"p": H}` `link.grant`.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3(3) line 76 (`cleartext OR dormant {"p": H} tested against H(cand_pol), all H({"m":1,"pks":[pk]}), all 1..len(pks) thresholds & non-empty subsets of cand_pol.pks, requiring cleartext manifest.role_policies.grant disclosure matching H`)
  - `schemas/contract.schema.json#/$defs/Contract/properties/arbiter_signing_policy` (line 111 -> `common.schema.json#/$defs/ThresholdPolicy`, `maxItems: 32`)
  - Compare `spec/SPEC-03-identity-and-custody.md` §1.2 line 43 (`SL-IDEN-003`: `all subsets of size 2..|R|-1 when |R| <= 8, and all size-2 and size-(|R|-1) subsets for all |R| >= 9, up to ThresholdPolicy max 32`)
- **Gap Class:** Clean-room ambiguity / unconstrained edge case / internal contradiction
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **Unbounded Exponential Enumeration (`2^32` CPU DoS):**
     - `arbiter_signing_policy` is a `ThresholdPolicy` permitting up to `32` x-only public keys.
     - While `SPEC-03 §1.2` (`SL-IDEN-003`, line 43) explicitly caps exhaustive subset enumeration at `|R| <= 8` and checks only size-`2` and size-`(|R|-1)` subsets for `|R| >= 9`, `SPEC-05 §2.3(3)` (line 76) omits any cardinality cap and mandates testing **`"all 1..len(pks) thresholds & non-empty subsets of cand_pol.pks"`**.
     - For `len(cand_pol.pks) == 32`, $\sum_{k=1}^{32} k \binom{32}{k} = 32 \cdot 2^{31} \approx 6.87 \times 10^{10}$ SHA-256 evaluations! A literal clean-room implementation hangs/OOMs immediately on any 24–32 key `arbiter_signing_policy` when a party carries a dormant `{"p": H}` `link.grant`, whereas an implementation silently bounding `|pks| <= 8` diverges on undisclosed `3`-of-`9` dormant collisions.
  2. **Missing Cleartext Preimage Acceptance for `party.signing_policy` & Unspecified `manifest` Pin Check:**
     - For an autonomous `name_pin` party whose `link.grant` on chain is a `ThresholdPolicy` pin `{"p": H}`, `contract.parties[i].signing_policy` **already supplies the exact cleartext preimage** satisfying `SHA256(JCS(party.signing_policy)) == H` (validated by `verify_assent` without needing `manifests`).
     - Yet line 76 literally says `"requiring cleartext manifest.role_policies.grant disclosure matching H"` without stating whether `party.signing_policy` satisfies cleartext disclosure when `manifests` is omitted (which would falsely refuse valid multi-key `name_pin` contracts with `WIRE_SIGNATURE`!), AND without stating whether `manifests[name]` must match `name_val["m"]` at `h_formation` (which breaks after any post-formation manifest update if only the live manifest is supplied) or only `SHA256(JCS(manifest.role_policies.grant)) == H`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Valid contract `C` with `arbiter_signing_policy` having `m = 1, len(pks) = 25` (valid `ThresholdPolicy <= 32`) and Party A (`name_pin` with `link.grant = {"p": H}`, where `H = SHA256(JCS(party_A.signing_policy))`), `manifests = {}`.
  - Literal line 76 triggers `25 * 2^24 ≈ 4.19e8` SHA-256 hashes (or `6.87e10` at 32 keys) AND refuses `WIRE_SIGNATURE` despite `party_A.signing_policy` being a valid preimage of `H`!
- **Close Correct Variant (Negative Control):**
  - Same contract with `len(arbiter_signing_policy.pks) = 2`, Party A publishing `link.grant = {"p": H}` AND disclosing matching `manifests["id/alice"].role_policies.grant` disjoint from `arbiter_signing_policy` -> `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect `_verify_arbiter_moderator_neutrality` / dormant `{"p": H}` helper in `tools/seallink_verifier.py` for: (a) subset-size cap on `cand_pol.pks` (e.g., `<= 8` vs unbounded `itertools.combinations`), (b) whether `party.signing_policy` is accepted as a preimage of `H` without `manifests`, and (c) whether `manifests[name]` is checked against `name_val["m"]` at `h_formation`.

---

#### `H-S4-10`: `SPEC-05 §6(1)` Branch (i) `anchor_target_cp` Undefined for Non-Terminal Predecessor `TEA` After Handover AND `sp_cands` Unconditionally Includes `prev_head` Above `cp.seq` on `is_head = false`

- **Actor / Seam:** Verifier checking historical `LogCtx.checkpoint` / `StateRecordInclusion` at `cp_item.seq <= anchor.seq` after a non-terminal `TEA` epoch hands over to `L_1`, AND verifier evaluating superfluous `head_*` proofs on `is_head = false` checkpoints when `anchor.seq < cp.seq < prev_head.max_seq`.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1) line 162 (Branch (i): `where anchor_target_cp is head_checkpoint when on the same epoch, or anchor when anchor is a terminal predecessor`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1)(4) line 166 (`supporting both non-terminal anchor(L0, seq=1) -> L0(seq=2, terminal) -> L1(seq=1) AND terminal anchor(...)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(2) line 202 (`where a matching non-terminal TrustedEpochAnchor enters sp_cands strictly when cp.seq > anchor.seq ..., and prev_head enters sp_cands whenever present`)
- **Gap Class:** Clean-room ambiguity / unconstrained edge case
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **`anchor_target_cp` Undefined When `head_checkpoint` Is in `L_1` and `TEA` Is Non-Terminal in `L_0`:**
     - `SPEC-05 §6(1)(4)` (line 166) explicitly supports pinning a **non-terminal** `TEA` in `L_0` (`anchor.seq = 2, anchor.terminal = false`) while `L_0` subsequently terminates at `pred_term` (`L_0, seq = 4, terminal = true`) and hands over to `L_1` (`head_checkpoint` in `L_1`).
     - Now consider verifying a historical item `cp_item` in `L_0` with `cp_item.seq <= anchor.seq` (either `cp_item.seq = 1 < anchor.seq = 2` OR `cp_item.seq = 2 == anchor.seq`).
     - Branch (i) (line 162) defines `anchor_target_cp` strictly as:
       > `"(where anchor_target_cp is head_checkpoint when on the same epoch, or anchor when anchor is a terminal predecessor)"`
     - **Neither condition holds!** `head_checkpoint` is in `L_1` (NOT on the same epoch as `cp_item`), AND `anchor` is non-terminal (`anchor.terminal == false`, NOT a terminal predecessor).
     - Clean-room implementations must guess between:
       - Option A: `anchor_target_cp = anchor` (`tree_size = anchor.seq - 1 = 1`; NO `checkpoints_proof` required when `cp_item.seq == anchor.seq = 2`), vs.
       - Option B: `anchor_target_cp = pred_term` (`L_0 seq = 4`, `tree_size = pred_term.seq - 1 = 3`; REQUIRES `checkpoints_proof` even when `cp_item.seq == anchor.seq = 2`!).
     - These two options reject each other's valid `checkpoints_proof` (`tree_size = 1` vs `tree_size = 3`) with `CHAIN_FRAME_INVALID`!
  2. **`prev_head` Unconditionally Entering `sp_cands` Breaks `is_head = false` Superfluous Proof Validation When `anchor.seq < cp.seq < prev_head.max_seq`:**
     - `SPEC-05 §6(2)` (line 202) specifies that unconsumed `head_*` proofs select `"the highest-seq eligible base candidate from sp_cands — where a matching non-terminal TrustedEpochAnchor enters sp_cands strictly when cp.seq > anchor.seq ..., and prev_head enters sp_cands whenever present"`, refusing `CHAIN_FRAME_INVALID` when `sp_new_sz <= sp_prev_sz`.
     - Suppose `FencedJournal` holds `prev_head = (L_0, max_seq = 5, tea_verified_at = TEA_2)` and policy pins `TEA = (L_0, seq = 2, terminal = false)`. A caller verifies a historical checkpoint `cp_4` (`seq = 4`, `is_head = false`) supplying a valid `head_inclusion_proof` + `head_consistency_proof` from `TEA (seq = 2)` to `cp_4 (seq = 4)`.
     - Because `prev_head` enters `sp_cands` `"whenever present"` (without filtering `prev_head.max_seq < cp.seq`!), `prev_head (max_seq = 5)` outranks `TEA (seq = 2)` as `"highest-seq"`, giving `sp_new_sz = 3 <= sp_prev_sz = 4` -> **spurious `CHAIN_FRAME_INVALID`** even though `cp_4` validly descends from `TEA (seq = 2)`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Non-terminal predecessor `TEA`:* `L_0`: `seq=1` (item), `seq=2` (`TEA`, `terminal=false`), `seq=3`, `seq=4` (`pred_term`, `terminal=true`, handover to `L_1`). `head_checkpoint = L_1 seq=1`. Verify `LogCtx` with `cp_item = L_0 seq=1` (and `cp_item = L_0 seq=2`) and `checkpoints_proof` targeting `pred_term` (`tree_size=3`) vs `TEA` (`tree_size=1`).
  - *`sp_cands` on `is_head = false`:* `JournalSeed.log_heads[L_0]` at `max_seq = 5` (`tea_verified_at == TEA_2.checkpoint_state_id`), `TEA` at `seq = 2`, call `verify_log_checkpoint(cp_4, is_head=false, trusted_epoch_anchor=TEA_2, head_inclusion_proof=inc_2_in_4, head_consistency_proof=cons_2_to_4, journal=journal)`.
- **Close Correct Variant (Negative Control):**
  - Same `L_0 -> L_1` handover where `TEA` IS terminal (`L_0 seq=4, terminal=true`) -> `anchor_target_cp = anchor` unambiguously.
  - Same `cp_4` (`is_head = false`) on an empty journal (no `prev_head`) -> `sp_cands = [TEA_2]` -> `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect Branch (i) `anchor_target_cp` resolution and `sp_cands` construction in `tools/seallink_verifier.py` and run both positive controls above.

---

#### `H-S4-11`: `SPEC-05 §5` (`verify_notary_act`) & `§7` (`verify_release`) Omit Mandatory `SPEC-02 §5.1` Witness Profile `W` (`0x04`/`0x05`/`0x09`/Seals) & Chain/Journal Checks, AND `SPEC-01 §7 Step 8` Omits `artifact-notarization` Unique `claim_id` & `target_sha256` Refusal Code

- **Actor / Seam:** Clean-room implementer building `verify_notary_act`, `verify_release`, and `SPEC-01 §7 Step 8` wire validation from `SPEC-01`/`SPEC-02`/`SPEC-05`.
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §5.1 line 206 (`Witness Profile W is enforced uniformly with zero waivers on ALL seal-creation and anchoring transactions (0x01, 0x02, 0x04, 0x05, ..., 0x09, ...)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Steps 3, 4, 8 lines 125–130 (explicitly lists chain observation, journal continuity, and Witness Profile `W` on `0x09`, `revocation_seal`, and `0x0a`)
  - `spec/SPEC-05-contracts-and-credentials.md` §5(1) line 143 & §5(3) Steps 1–5 lines 146–151 (`verify_notary_act`: omits chain observation, journal continuity, Profile `W` on `0x04`/`notary_seal`/`0x05`, `contract_obj` step position, and `target_sha256` refusal code)
  - `spec/SPEC-05-contracts-and-credentials.md` §7(1)–(2) lines 246–247 (`verify_release`: omits numbered pipeline, Profile `W` on `0x09`, depth, and `target_sha256` refusal code)
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 8 lines 218–222 (lists ONLY 4 cross-field `WIRE_MEMBER` checks; omits `seallink-notary/1` `artifact-notarization` `details.claims[].claim_id` uniqueness!) & Step 9b.1 lines 226–232 (omits standalone `ClauseObject` `machine_terms` window ordering from `SPEC-05 §2.1(2)` line 30)
  - `schemas/credential.schema.json#/$defs/NotaryAct` lines 210–211 (`uniqueItems: true` + prose note requiring Step 8 `WIRE_MEMBER` on duplicate `claim_id`)
- **Gap Class:** Internal contradiction / schema-vs-prose mismatch / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **`verify_notary_act` & `verify_release` Pipeline Omissions vs `SPEC-02 §5.1`:**
     - `SPEC-02 §5.1` line 206 mandates Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`) with zero waivers on `0x04`, `0x05`, `0x09`, and all seal-creation transactions.
     - `SPEC-05 §4.2` (`verify_credential`) faithfully encodes chain observation (Step 3), journal continuity (Step 3), `0x09` Profile `W` (Step 4), and `revocation_seal`/`0x0a` Profile `W` (Step 8).
     - By contrast, `SPEC-05 §5(3)` (`verify_notary_act`, lines 147–151) omits `check_chain_observation()` (and its risk class), omits `journal.check_continuity()`, omits Profile `W` on `0x04` (Step 2), and omits Profile `W` on `notary_seal` creation and `0x05` withdrawal spend (Step 4) — AND `SPEC-05 §7(2)` (`verify_release`) omits a deterministic numbered pipeline entirely (no Profile `W` on `0x09`, no `operator_min_depth`, no chain observation risk class, no journal continuity position).
     - Clean-room implementations following `SPEC-05 §5(3)` literally will either accept non-SegWit/non-SIGHASH_ALL `0x04`/`0x05` transactions (security bypass against `SPEC-02 §5.1`!) or emit different refusal-code precedence when `CHAIN_TX_CONSTRUCTION`, `CHAIN_DEPTH_INSUFFICIENT`, `JOURNAL_FENCED`, and `CRED_ANCHOR_MISSING` co-occur.
  2. **`SPEC-01 §7 Step 8` Missing `artifact-notarization` Duplicate `claim_id` Check & Missing `target_sha256` Refusal Code:**
     - JSON Schema `uniqueItems: true` on `NotaryAct.details.claims[]` (`schemas/credential.schema.json` line 210) rejects ONLY verbatim-identical claim objects — NOT two entries sharing `claim_id` with different `verdict` or `summary` (e.g., `{"claim_id":"a/b","verdict":"pass"}` and `{"claim_id":"a/b","verdict":"fail"}`).
     - While `schemas/credential.schema.json` line 211 and `SPEC-05 §5(1)` line 143 mandate failing closed at Step 8 with `WIRE_MEMBER`, `SPEC-01 §7 Step 8` (lines 218–222) — the authoritative wire pipeline specification — lists ONLY 4 cross-field checks and **omits** `artifact-notarization` `details.claims[].claim_id` uniqueness! (Similarly, `SPEC-01 §7 Step 9b.1` omits standalone `ClauseObject` `machine_terms.not_before_height < not_after_height`, which is only stated in `SPEC-05 §2.1(2)`.)
     - Furthermore, neither `SPEC-05 §5(1)` line 143 nor `SPEC-05 §7(1)` line 246 specifies the exact refusal code (`WIRE_MEMBER` vs `CHAIN_FRAME_INVALID` vs `TICKET_PROOF_INVALID`) when `target_sha256 != H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` on standalone `seallink-notary/1` (`artifact-notarization`) or `seallink-release/1` outside `verify_artifact_ticket`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Profile W on `0x04`:* Valid eternal `seallink-notary/1` anchored in a confirmed `0x04` transaction whose input has a non-empty `script_sig_hex` (non-SegWit, violating Witness Profile `W`) at depth `1 < operator_min_depth = 6` -> `SPEC-02 §5.1` requires `CHAIN_TX_CONSTRUCTION` before depth, whereas `SPEC-05 §5(3)` Step 2 omits Profile `W` and emits `CHAIN_DEPTH_INSUFFICIENT` (or `ADMIT` at depth `>= 6`).
  - *Duplicate `claim_id`:* `seallink-notary/1` (`artifact-notarization`) with `claims: [{"claim_id":"sec/scan","verdict":"fail"},{"claim_id":"sec/scan","verdict":"pass"}]` submitted to `raw_wire` -> passes JSON Schema `uniqueItems: true` and `SPEC-01 §7 Step 8`'s 4-item list unless the implementer also discovered the note in `SPEC-05 §5(1)`.
  - *Mismatched `target_sha256`:* `seallink-release/1` with valid `artifact_identity` and wrong `target_sha256` submitted to `verify_release` -> refusal code unspecified in `SPEC-05 §7`.
- **Close Correct Variant (Negative Control):**
  - `seallink-notary/1` (`artifact-notarization`) with distinct `claim_id`s `["sec/scan", "sec/build"]`, exact `target_sha256`, and Profile-W `0x04` anchor at depth `>= operator_min_depth` -> `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect `verify_notary_act`, `verify_release`, and `validate_wire` in `tools/seallink_verifier.py` to check: (a) Profile `W` on `0x04`, `notary_seal`, `0x05`, and `0x09` (release), (b) chain observation & journal continuity order in `verify_notary_act` and `verify_release`, (c) Step 8 duplicate `claim_id` enforcement, and (d) exact refusal code for mismatched `target_sha256` on `verify_notary_act` and `verify_release`.

---

#### `H-S4-12`: `verify_assent` Step 7 Key-Only `0x01`/`0x02` Pre-Auth Ordering Inversion, Unspecified Ward Assent-Anchor Precedence, `party_name` Contradiction, and `contract_anchor_txid` vs `anchor_height` Conflict

- **Actor / Seam:** Verifier executing `verify_assent` / `verify_contract_assents` on anchored contracts (`0x07` or `0x01`/`0x02` grant anchor).
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2(1) line 41 (`optional party_name (REQUIRED when target_type ∈ {"seallink-guardian/1", "seallink-migration/1"}, and verified against party.name_pin.name when present on contracts)`)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2(1) line 43 (`verify_assent` Steps (4) & (7), `verify_contract_assents` Step (ii))
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2(3) line 59 (`Symmetric on-chain 0x01/0x02 assent anchoring for ALL anchored-contract parties`)
  - `schemas/contract.schema.json#/$defs/AssentPayload` lines 142, 148–153 (`party_name` optional for `seallink-contract/1`)
  - `schemas/runner-contract.schema.json` lines 3593–3616 (`assent` accepts `anchor_height`, `anchor_time`, AND `contract_anchor_txid` simultaneously) & lines 4367–4429 (`contract_assents` omits `operator_min_depth`)
- **Gap Class:** Internal contradiction / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  Four concrete rule contradictions/ambiguities sit in `SPEC-05 §2.2(1)` (lines 41–43):
  1. **Key-Only Autonomous Party Checks `0x01`/`0x02` Anchor BEFORE `WIRE_SIGNATURE`:**
     - Line 43 Step (7) specifies for autonomous parties:
       > `"evaluate verify_signature_set against party.signing_policy read-only first (ok_s, scode), then (when name_pin is present) ... -> if not ok_s (WIRE_SIGNATURE, strictly BEFORE 0x0b checks!) -> durable CRED_ISSUER_CLOSED & live 0x0b break check (CRED_ISSUER_CLOSED), then anchored 0x01/0x02 assent check (when anchored, enforcing Witness Profile W -> CHAIN_TX_CONSTRUCTION AND confirmation depth >= operator_min_depth -> CHAIN_DEPTH_INSUFFICIENT, H-S4-16), and finally if not ok_s (WIRE_SIGNATURE, for key-only parties without name_pin)"`
     - When an attacker signs a key-only party's `seallink-assent/1` with their own valid keypair `K_evil != party.signing_policy` (passing Step 9b.4 self-consistency, so `ok_s == False`), Step (7) executes the `0x01`/`0x02` anchor check **before** `if not ok_s`! Thus an unauthenticated policy-mismatch assent emits `CONTRACT_ASSENT_INVALID` / `CHAIN_TX_CONSTRUCTION` / `CHAIN_DEPTH_INSUFFICIENT` (and in `verify_contract_assents`, `CHAIN_*` propagates verbatim!) instead of `WIRE_SIGNATURE` — opposite to `name_pin` parties!
  2. **Ward Party `0x01`/`0x02` Anchor Precedence Omitted:**
     - Line 43 Step (7) describes the `0x01`/`0x02` anchor check ONLY inside the autonomous-party branch and ends with `"; for ward parties, evaluate guardian_approvals[] read-only via two-pass SL-ORIG-006 before committing buffered closures to FencedJournal (D26-FIX-15 / H-S4-08)."`
     - It never specifies whether for ward parties the mandatory `0x01`/`0x02` assent anchor check (§2.2(3) line 59) executes BEFORE `SL-ORIG-006`, AFTER `SL-ORIG-006` before flushing closures, or AFTER flushing closures! If a ward assent has BOTH an inactive guardian (`GUARDIAN_INACTIVE`) and a non-Profile-W `0x01` anchor (`CHAIN_TX_CONSTRUCTION`), clean-room verifiers emit different refusal codes (both of which propagate verbatim in `verify_contract_assents`!), and checking after flush risks persisting closures on an unanchored assent.
  3. **`party_name` Optional-vs-Required Prose Contradiction:**
     - Line 41 says `party_name` is `"optional ... verified against party.name_pin.name when present on contracts"` (matching `AssentPayload` schema where `party_name` is optional on `seallink-contract/1`), whereas Line 43 says `"(when name_pin is present) verify party_name == name_pin.name (CONTRACT_ASSENT_INVALID)"` (which unconditionally rejects omitted `party_name` on autonomous `name_pin` parties, while ignoring a spoofed `party_name` on key-only parties!).
  4. **Simultaneous `contract_anchor_txid` + `(anchor_height, anchor_time)` Conflict Unspecified:**
     - Neither `SPEC-05 §2.2` Step (4) nor `runner-contract.schema.json` forbids supplying `contract_anchor_txid` together with explicit `(anchor_height, anchor_time)`. If `anchor_height != tx_0x07.confirmed_height` or `anchor_time != tx_0x07.block_time`, `SPEC-05 §2.2` does not specify whether to refuse `CHAIN_FRAME_INVALID` or silently overwrite with `tx_0x07`'s values. (Cross-reference: the closed `schemas/runner-contract.schema.json` ABI omission of `operator_min_depth` on `contract_assents` is canonically tracked in `H-X-06`.)
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Key-only ordering:* Anchored contract (`0x07` at `h = 100`) with key-only Party B (`signing_policy = K_B`). Attacker signs `seallink-assent/1` with `K_evil != K_B` and supplies a non-Profile-W `assent_anchor_txid` (or omits it). Literal line 43 returns `CHAIN_TX_CONSTRUCTION` (or `CONTRACT_ASSENT_INVALID`) instead of `WIRE_SIGNATURE`.
  - *`party_name` omitted:* Autonomous `name_pin` Party A signs valid `seallink-assent/1` omitting optional `party_name`. Line 41 permits it; Line 43 refuses `CONTRACT_ASSENT_INVALID`.
- **Close Correct Variant (Negative Control):**
  - Same key-only Party B assent signed by `K_B` with valid Profile-W `0x01` anchor at `h_assent <= 100` -> `ADMIT`.
  - Same `name_pin` Party A assent carrying `party_name == name_pin.name` -> `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect `verify_assent` and `verify_contract_assents` in `tools/seallink_verifier.py` for: (a) key-only `if not ok_s` vs `0x01`/`0x02` order, (b) ward `0x01`/`0x02` anchor placement relative to `SL-ORIG-006` and journal flush, (c) `party_name` omitted on `name_pin` and present on key-only, and (d) `contract_anchor_txid` + conflicting `(anchor_height, anchor_time)` handling.

---

#### `H-S4-13`: `SPEC-05` Pre-Write `verify_log_checkpoint(..., journal=journal)` Contradicts `SPEC-06 §6(1)` Universal Pre-Auth `ReadOnlyJournalOverlay` on Forged `log_tracked` Items, Plus Unpinned-`log_id` Trusted Notary & Absent-Notary Masking Ambiguities in `GatekeeperPolicy`

- **Actor / Seam:** Unauthenticated caller presenting a forged `log_tracked` credential / notary act / release matching an honest issuer's `(name, registration, log_id)` to `verify_credential` / `verify_notary_act` / `verify_release`; and Gatekeeper evaluating unpinned-`log_id` trusted notaries or mixed `notarizations[]` / `absent_notary_proofs[]` errors.
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Step 4 line 126, §5(3.2) line 148, §7(2) line 247 (`strictly BEFORE invoking verify_log_checkpoint(..., journal=journal) or executing any FencedJournal write (D26-FIX-08 / H-S4-09)`)
  - `spec/SPEC-06-grants-and-delegation.md` §6(1) line 203 (`buffering ALL request-triggered durable FencedJournal / CAS writes (including ... log-head commits ...) and flushing/committing them strictly AFTER cryptographic authentication of the presented ... batch_proof + item signature (in log_tracked credential/notary/release)`)
  - `profiles/PROFILE-artifact-v1.md` §2(3) line 31 (`Release issuers without a pinned log_id authorize eternal 0x09 releases only`) vs §2(4) line 33 (omits symmetric restriction for `trusted_notaries[]` without pinned `log_id`)
  - `profiles/PROFILE-artifact-v1.md` §2(4) line 36 (`global deny-wins MUST NEVER mask "fail", LOG_COMPROMISED ... behind earlier non-veto errors`)
- **Gap Class:** Internal contradiction / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-2` (fix before rc)
- **Deep Rules-Lawyer Analysis:**
  1. **Cross-Spec Contradiction (`SPEC-05` Direct `journal=journal` vs `SPEC-06 §6(1)` `ReadOnlyJournalOverlay`):**
     - `SPEC-05 §4.2 Step 4` (line 126), `§5(3.2)` (line 148), and `§7(2)` (line 247) all place `verify_log_checkpoint(..., journal=journal)` BEFORE `batch_proof` verification and BEFORE item signature verification (Step 6 / Step 3), specifying only a pre-write `(cp.issuer.name, cp.issuer.registration, cp.role, cp.log_id)` equality check before writing to `journal`.
     - `SPEC-06 §6(1)` (line 203) explicitly mandates **buffering `log-head` commits inside `ReadOnlyJournalOverlay`** and flushing strictly AFTER **both `batch_proof` AND `item signature`** authenticate!
     - If an unauthenticated attacker takes an honest issuer's genuine on-chain `0x14` `head_checkpoint` and pairs it with a forged `log_tracked` credential/notary/release (matching `(issuer.name, issuer.registration, log_id)` but failing `batch_proof` or signed by `K_evil != link.<role>`): a verifier following `SPEC-05` literally mutates `FencedJournal.log_heads` before refusing `CHAIN_FRAME_INVALID` / `WIRE_SIGNATURE`, violating `SPEC-06 §6(1)`!
  2. **Unpinned-`log_id` Trusted Notary Shadow-Log Ambiguity (`PROFILE-artifact-v1.md §2(4)`):**
     - `PROFILE-artifact-v1.md §2(3)` (line 31) explicitly states: `"Release issuers without a pinned log_id authorize eternal 0x09 releases only"`.
     - `PROFILE-artifact-v1.md §2(4)` (line 33) states only that pinned-`log_id` notaries require `log_tracked`, leaving completely unspecified whether a `trusted_notaries[]` entry **without** a pinned `log_id` permits `log_tracked` notarizations (with `expected_log_id = None`, enabling unannounced shadow `0x14` logs!) or restricts to `eternal`/`revocable` `0x04` notarizations.
  3. **`notarizations[]` Non-Veto Error Masking `absent_notary_proofs[]` `LOG_COMPROMISED` / `target:` Veto:**
     - `PROFILE-artifact-v1.md §2(4)` (line 36) mandates global deny-wins across `notarizations[]` so an earlier non-veto error (`CHAIN_DEPTH_INSUFFICIENT -> TICKET_PROOF_INVALID`) never masks `"fail"` or `LOG_COMPROMISED`, yet does not specify whether `absent_notary_proofs[]` must also be scanned before returning a non-veto `TICKET_PROOF_INVALID` from `notarizations[]` (e.g., when `absent_notary_proofs[0]` proves `LOG_COMPROMISED` or a `target:` malware revocation `ARTIFACT_POLICY_DENIED`).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - *Pre-auth `log-head` write:* Valid on-chain `0x14` `head_checkpoint` for honest issuer `id/acme` (`log_id = L_0`, not yet in `journal.log_heads`) paired with a forged `log_tracked` `seallink-credential/1` claiming `(issuer = id/acme, log_id = L_0)` signed by `K_evil != link.cred` (or failing `batch_proof`), `expect_zero_writes: true`.
  - *Unpinned-`log_id` notary:* `GatekeeperPolicy` with `trusted_notaries: [{notary_pin: N1}]` (no `log_id`) presented with a `log_tracked` notarization from `N1`.
- **Close Correct Variant (Negative Control):**
  - Same `id/acme` `head_checkpoint` paired with an authentic `batch_proof`-verified, `link.cred`-signed credential -> `ADMIT` + `log-head` persisted.
  - Same `trusted_notaries: [{notary_pin: N1}]` (no `log_id`) presented with an `eternal` `0x04` notarization -> `ADMIT`.
- **Exact Round-2 Check:**
  - Inspect `verify_credential`, `verify_notary_act`, `verify_release`, and `verify_artifact_ticket` in `tools/seallink_verifier.py` to check: (a) whether `ReadOnlyJournalOverlay` buffers `log-head` commits until after `batch_proof` and item signature pass, (b) whether unpinned-`log_id` trusted notaries accept or reject `log_tracked` acts, and (c) whether `absent_notary_proofs[]` is scanned before returning non-veto `TICKET_PROOF_INVALID` from `notarizations[]`.

---

#### `H-S4-14`: `JournalEntry(log-head)` / `LogHeadSeed` Schema-vs-Prose Mismatches (`vout: 0..1` / Unbounded `Vout` vs `const 1`), `0x0b` Rollback Ratchet Replay / Closure Ambiguity, and `:mrh=` Seed-Key Consistency

- **Actor / Seam:** `FencedJournal` persistence, restart replay (`replay_persisted_entries`), and harness seeding (`JournalSeed`) for `0x14` log heads and `log_seal` closures.
- **Exact Normative Citations:**
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`log-head`, lines 963–974: `next_log_outpoint.vout` `minimum: 0, maximum: 1`; `handover_next_outpoint` `$ref: Outpoint`) & `schemas/runner-contract.schema.json#/$defs/JournalEntryShorthand` (lines 8985–9011)
  - `schemas/runner-contract.schema.json#/$defs/LogHeadSeed` (lines 7845–7917: `max_seq: PositiveUint53` without `<= 4096` or `4096 => terminal`; `confirmed_height: Uint53` allowing `0`; `next_log_outpoint` `$ref: Outpoint`)
  - Compare `spec/SPEC-05-contracts-and-credentials.md` §6(2) lines 180–181 & `schemas/log.schema.json#/$defs/LogCheckpoint` lines 209, 212 (`next_log_vout: const 1`, `handover_next_vout: const 1`)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1(4) lines 117–118 & §6(2) line 206 (`0x0b` rollback ratchet & `log_seal` `:mrh=` serialization) vs `spec/SPEC-06-grants-and-delegation.md` §6(6) line 219 (`replay_persisted_entries`)
  - `schemas/invocation.schema.json#/$defs/ClosureSubject` lines 478–490 (`min_log_root_height: Uint53`) vs `schemas/runner-contract.schema.json#/$defs/ClosureSeed` lines 7680–7721 (`subject` optional, no top-level `cutoff_height`/`min_log_root_height`)
- **Gap Class:** Schema-vs-prose mismatch / clean-room ambiguity
- **Predicted Backlog Tier:** `tier-3` (track — or `tier-2` if Round 2 reveals `replay_persisted_entries` rejects ratcheted `log-head` entries or fails `:mrh=` parsing!)
- **Deep Rules-Lawyer Analysis:**
  1. **Schema-vs-Prose `vout` & `max_seq` / `confirmed_height` Drift:**
     - `SPEC-05 §6(2)` lines 180–181 and `schemas/log.schema.json` strictly lock `vout 0` to `OP_RETURN 0x14` and `vout 1` (`const: 1`) to `next_log_vout` and `handover_next_vout`.
     - Yet `schemas/invocation.schema.json` (`JournalEntry` `log-head`, lines 969 & 973) permits `next_log_outpoint.vout == 0` (`minimum: 0, maximum: 1`) and arbitrary `handover_next_outpoint.vout` (`0..4294967295` via `Outpoint`)!
     - `LogHeadSeed` (`runner-contract.schema.json` lines 7845–7917) additionally permits `max_seq > 4096` (and `max_seq == 4096` with `terminal == false`), `confirmed_height == 0` (vs `PositiveUint53` in `JournalEntry`), and `next_log_outpoint.vout` up to `2^32 - 1`.
  2. **`0x0b` Rollback Ratchet Journal Replay & Persistence Ambiguity:**
     - When `0x0b(role="log_seal", h_c)` ratchets `journal.log_heads[log_id]` down from `max_seq = 5 (h = 150 >= h_c)` to `seq = 3 (h = 120 < h_c)` (`SPEC-05 §4.1(4)(c)` line 117, `§6(2)` line 206):
       - `§4.1(4)(a)` specifies persisting a `log_seal` closure only when refusing a checkpoint at `h_cp >= h_c`, NOT when admitting the ratcheted `< h_c` head.
       - Neither `SPEC-05` nor `SPEC-06 §6(6)` states (i) whether `verify_log_checkpoint` must persist the `log_seal` closure alongside the ratcheted `log-head` (if not, a reorg of `0x0b` loses the freeze mark while leaving `Entry 1: max_seq=5` -> `Entry 2: max_seq=3` unexplained in the journal!), (ii) whether `FencedJournal.append`/`replay_persisted_entries` enforces monotonic `max_seq` on `log-head` (which would fail `JOURNAL_LOST` on restart after a valid ratchet!), or (iii) how `checkpoints_peaks` and `tea_verified_at` are recomputed/cleared on ratchet (e.g., ratcheting to `seq = 4` where `popcount(3) == 2` must write `checkpoints_peaks = []`, NOT copy `prev_head.checkpoints_peaks`!).
  3. **`log_seal` `:mrh=` Seed-Key / `ClosureSubject` Boundary:**
     - `ClosureSubject(log_seal).min_log_root_height` uses `Uint53` (allowing `0`), whereas `log_root_height` is `PositiveUint53` (`>= 1`). Thus `min_log_root_height = 0` (`:mrh=0`) matches the exact same logs as omitted `min_log_root_height` (no `:mrh=`), yet hashes/keys under a distinct map key in `JournalSeed.closures`.
     - Furthermore, `SPEC-05 §4.1(4)` line 118 does not specify validation/precedence when a `JournalSeed.closures` key carries `:mrh=<N>` while `ClosureSeed.subject` is omitted or carries a different `min_log_root_height`, nor malformed `:mrh=` suffix handling (`:mrh=abc`, `:mrh=-1`, `:mrh=01`).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `JournalEntry(kind="log-head")` with `next_log_outpoint: {"txid": "...", "vout": 0}` passes `schemas/invocation.schema.json` despite `vout 0` always being `OP_RETURN 0x14`.
  - Stateful journal with `log-head(L_0, max_seq=5, h=150)` -> live `0x0b(log_seal, h_c=130)` -> `verify_log_checkpoint(cp_4, h=120, is_head=true, journal=journal)` -> run `replay_persisted_entries(journal.entries)` checking whether restart replay succeeds and whether `checkpoints_peaks` on `cp_4` (`popcount(3) == 2`) is `[]` and passes `rfc9162_bag_peaks`.
  - `JournalSeed.closures` with `"log_seal:CRED_ISSUER_CLOSED:id/notary:<txid>:0:*:mrh=200"` and `subject` omitting `min_log_root_height` (or malformed `:mrh=abc`).
- **Close Correct Variant (Negative Control):**
  - `JournalEntry(kind="log-head")` with `next_log_outpoint.vout == 1` and `handover_next_outpoint.vout == 1`.
  - `JournalSeed.closures` with matching `:mrh=200` key and `subject.min_log_root_height == 200`.
- **Exact Round-2 Check:**
  - Inspect `FencedJournal.append("log-head", ...)`, `replay_persisted_entries`, `FencedJournal.from_dict` (`:mrh=` parsing), and `verify_log_checkpoint` `0x0b` ratchet path in `tools/seallink_verifier.py` (including `replay_restart_check=True` after ratchet to `seq = 4`), plus schema validation of `next_log_outpoint.vout == 0` against `schemas/invocation.schema.json`.

---

### 3.6 Sector 5 — Grants, Delegation, `FencedJournal`, Optional Modules & Release Gate (`H-S5-01`–`H-S5-11`, `H-S5-13`–`H-S5-15`)

*(Sector 5 raw item `H-S5-12` converged into canonical `H-X-01`; `H-S5-11` incorporates draft `H-X-04`; `H-S5-06` absorbs `H-S3-15(2)`; `H-S5-09` absorbs `H-X-06(C)`; `H-S5-14` is scoped strictly to `manifest.schema.json` with its secondary broken pointer consolidated into `H-S1-11`.)*

#### `H-S5-01`: R8.5 Step 2 DP -> Step 3 `matched_js` Non-Uniqueness, Non-Confluence, and Residual-Bucket Collapse Coupling Ambiguity

- **Actor / Seam:** Verifier / Effect Executor (`admit_and_reserve`, `verify_session_open`, `verify_bearer_session`, contract `machine_terms` delegation check) evaluating R8.5 whole-parent aggregate budget conservation on depth-1 delegating roots and depth-2 delegated child grants.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §3 item 3, sub-rules (2)–(3), lines 107–108 (`SL-GRNT-010`, `D26-FORK-3`).
  - `spec/SPEC-05-contracts-and-credentials.md` §2.1 item 3(b), line 36 (`SL-CONT-002`).
  - `schemas/grant.schema.json#/$defs/GrantPayload/properties/delegate` (lines 213–366).
- **Gap Class:** Clean-room ambiguity / non-confluent state-machine specification.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — causes clean-room Go vs Rust NDJSON verdict divergence on valid schema-conforming grants).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §3` item 3(2) (line 107) defines the deterministic R8.5 assignment step as:
  > *"Sort the remaining ambiguous classes (`|feas_cands| >= 2`) canonically by `(len(feas_cands), feas_cands, qmap_tuple, total_rows)` and enforce a normative structural cap of `<= 8` distinct multi-candidate equivalence classes (`GRANT_CHILD_WIDER` if `> 8`), then run deterministic canonical-sorted state-memoized DP collapsing identical residual `pcap` buckets to verify existence of an assignment where every `pcap_j` satisfies `sum assigned (total_rows * int(tcap.q.max)) <= int(pcap_j.q.max)` for every `q` declared on `pcap_j`."*

  Immediately after, sub-rule (3) (line 108) defines the `K×` anti-amplification and unbounded-axis (`CL-2`) check over `matched_js`:
  > *"Let `matched_js` be the set of parent/contract capabilities assigned at least one class. For every `q = (kind, resource, unit, window)` in `delegate.pools[]`: (a) if one or more `j in matched_js` declares `q`, require `pool_max(q) <= max_{j in matched_js carrying q} int(pcap_j[q])` ... (c) else (every matched `pcap_j` declares NO quota on `(kind, resource, unit)`), the matched parent imposes no upper bound on that axis (`CL-2`, passing cleanly since `q` is already non-orphan in `totals`)."*

  This breaks confluence and determinism in three compounding ways:
  1. **Non-uniqueness of `matched_js` across valid Step 2 assignments:** Step 2 only asks to *"verify existence of an assignment"*, yet Step 3 depends on `matched_js`, which varies across valid Step 2 assignments. Suppose `parent.capabilities` has `pcap_0` (`q1.max = "10"`) and `pcap_1` (`q1.max = "20"` — or `pcap_1` declares NO quota on `q1`, unbounded under `CL-2`), and one group (`rows = 1`) has `tcap_0` (`q1.max = "5"`) narrowing both `pcap_0` and `pcap_1`, with `delegate.pools = [{q1, max: "15"}]`. Assignment `tcap_0 -> pcap_0` yields `matched_js = {0}` and **REFUSES `GRANT_CHILD_WIDER`** (`15 > 10`), whereas assignment `tcap_0 -> pcap_1` yields `matched_js = {1}` and **ADMITS** (`15 <= 20`, or unbounded `CL-2`)!
  2. **Unspecified traversal order & permutation sensitivity over `parent.capabilities[]`:** Step 2 never specifies candidate branch iteration order (`j` ascending vs descending residual capacity) nor whether Step 3 is evaluated *inside* the DP (searching for an assignment satisfying Steps 2 AND 3 jointly) versus *after* Step 2 on one arbitrarily chosen first witness `matched_js` versus taking `matched_js = union(cands)`. Under first-match ascending `j`, swapping `[pcap_0, pcap_1]` to `[pcap_1, pcap_0]` flips the verdict from `REFUSE (GRANT_CHILD_WIDER)` to `ADMIT`.
  3. **Conflict with residual-bucket collapsing:** Step 2 mandates *"collapsing identical residual `pcap` buckets"* in the DP memoization state. Once Pass 1 deducts `10` from `pcap_1` (`orig=20 -> rem=10`) while `pcap_0` has (`orig=10 -> rem=10`), the two buckets have identical residual `rem = {q1: 10}` yet different original `pcap_j[q1]` values (`10` vs `20`) needed by Step 3(a), and a pure boolean existence DP over collapsed residual buckets does not even produce a canonical `matched_js` set!
- **Concrete Counterexample Input Sketch (Positive Control — Exposes Divergence):**
  - Root `seallink-grant/1` with concrete `executor`, valid `seal` + `0x01` anchor:
    - `parent.capabilities`:
      - `[0]`: `action: "agent/tool"`, `target: "station:id/s:slot"`, `where: {"tool_name": {"in": ["a", "b"]}}`, `quotas: [{"kind": "seallink/count", "resource": "station:id/s:slot", "unit": "calls", "window": "term", "max": "10"}]`
      - `[1]`: `action: "agent/tool"`, `target: "station:id/s:slot"`, `where: {"tool_name": {"in": ["a", "c"]}}`, `quotas: [{"kind": "seallink/count", "resource": "station:id/s:slot", "unit": "calls", "window": "term", "max": "20"}]`
    - `parent.delegate`:
      - `pools`: `[{"kind": "seallink/count", "resource": "station:id/s:slot", "unit": "calls", "window": "term", "max": "15"}]`
      - `groups[0]`: `ranges: [{count: 1, ...}]`, `template.capabilities[0]`: `action: "agent/tool"`, `target: "station:id/s:slot"`, `where: {"tool_name": {"eq": "a"}}`, `quotas: [{"kind": "seallink/count", "resource": "station:id/s:slot", "unit": "calls", "window": "term", "max": "5"}]`
  - **Divergence:** A clean-room implementation returning the first ascending-`j` DP assignment sets `matched_js = {0}` -> Step 3(a) sees `15 > 10` -> `REFUSE (GRANT_CHILD_WIDER)`. An implementation coupling Step 3 into DP search (or sorting candidates by descending capacity, or taking `union(cands)`) sets `matched_js = {1}` (or `{0, 1}`) -> `15 <= 20` -> `ADMIT`.
  - **Variant B (`CL-2` unbounded axis):** Same structure with `mail/read` where `pcap_0` declares `reads: max="10"`, `pcap_1` omits `quotas` (unbounded), `tcap_0` declares `reads: max="5"`, and `delegate.pools` sets `reads: max="15"`. `matched_js = {0}` -> `GRANT_CHILD_WIDER`; `matched_js = {1}` -> `CL-2` `ADMIT`; `matched_js = {0, 1}` -> `GRANT_CHILD_WIDER` (all three interpretations diverge!).
- **Close Correct Variant (Negative Control):**
  - Same grant with `delegate.pools[0].max = "10"` (or `tcap_0.where = {"tool_name": {"eq": "c"}}` so `|cands| == 1` unambiguously binds `matched_js = {1}`). Every conforming implementation agrees on `ADMIT`.
- **Exact Round-2 Check:**
  Inspect R8.5 DP in `tools/seallink_verifier.py` (`_check_r85` / `_check_delegate_pools` or equivalent) to see how `matched_js` is computed (first DFS match? joint DP? union of all `cands`? Does residual-bucket collapsing discard original `pcap_j[q]`?) and execute both Counterexample Variant A and Variant B (and their `[pcap_1, pcap_0]` swap) against `Tier1Verifier`.

---

#### `H-S5-02`: `agent/session` `zero_debit_halt_counts` Keying, Same-Window Double-Counting, Cross-Window `starts_ceiling` Scope, and Optional `body.op` Commitment Drift

- **Actor / Seam:** Effect Executor (`admit_and_reserve`, `commit_result`, `verify_bearer_session`, `FencedJournal` replay) enforcing zero-debit `agent/session` `op = "halt"` caps.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §2.2 item 1 (line 69, `SL-GRNT-007`, `D26-FIX-16` / `F-04` / `H-S5-02`), §5 item 2 (line 194).
  - `profiles/PROFILE-agent-v1.md` §6 item 2 (line 107, `SL-AGNT-005`).
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`reservation` lines 601–615; `session-use` lines 821–834).
  - `schemas/runner-contract.schema.json#/$defs/QuotaUsedEntry` (line 97).
- **Gap Class:** Clean-room ambiguity / schema-vs-prose mismatch.
- **Predicted Backlog Tier:** `tier-2` (fix before rc — causes quota-verdict and `FencedJournal` hash-chain commitment divergence across clean-room implementations).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §2.2` (line 69) and `PROFILE-agent-v1.md §6` (line 107) specify:
  > *"while capping total zero-debit `agent/session` `op == "halt"` executions per `(account, grant_id, [row_ordinal], resource, window, bucket_id)` — counted uniformly across **BOTH** `FencedJournal` `reservation` entries AND `session-use` entries carrying explicit `action == "agent/session"` and `op == "halt"` with matching zero-amount line, decrementing cleanly when `commit_result` settles a `halt` reservation with `outcome == "refused"`, and NEVER miscounting `op == "start"` with `max_wall_sec == "0"` — at **`max(1, starts_ceiling)`** when `seallink/count` (`unit = "starts"`) is declared on the capability and strictly **`1`** when only `seallink/duration` without `starts` is declared, refusing excess halts with **`QUOTA_EXCEEDED`**!"*

  Four distinct specification defects sit in this rule:
  1. **Same-window `starts` + `duration` double-counting:** The stated counter key `(account, grant_id, [row_ordinal], resource, window, bucket_id)` omits `quota_kind`/`unit`. When an `agent/session` capability declares BOTH `seallink/count` (`unit = "starts"`) AND `seallink/duration` (`unit = "seconds"`) on the same `(resource, window)` (e.g., both `"term"`), a single `op = "halt"` entry emits **two** zero-amount `JournalReservationLine`s matching that exact 6-tuple. An implementation incrementing per matching zero-amount line (without deduplicating per journal entry or keying by `quota_kind`) increments the counter by `+2` for one halt — falsely refusing halt #2 on a `starts_ceiling = 2` grant with `QUOTA_EXCEEDED`!
  2. **`account == "session"` scope mismatch (`grant_id` vs `session_id`):** The key uses `grant_id` (matching `JournalReservationLine.grant_id`), whereas `quotas_used` scopes `session` accounts per `session_id` (`session:<session_id>`, `runner-contract.schema.json` line 97). If two bearer sessions `sid_1` and `sid_2` opened under the same grant `gid` each declare an extra narrowing `session.quotas` window (e.g., `seconds:60`, `max = "1"`), keying `session` halts by `grant_id` causes `sid_1`'s halt to block `sid_2`'s halt (`QUOTA_EXCEEDED`), whereas keying by `session_id` admits `sid_2`.
  3. **Cross-window `starts_ceiling` ambiguity:** When `seallink/count(starts)` is declared on `"term"` (`max = "5"`) and `seallink/duration` is declared on `"seconds:60"` (`max = "3600"`), prose states *"at `max(1, starts_ceiling)` when `seallink/count` (`unit = "starts"`) is declared on the capability and strictly `1` when only `seallink/duration` without `starts` is declared"*. It fails to specify whether `duration`'s `"seconds:60"` bucket gets cap `5` (capability-wide `starts_ceiling`) or `1` (no `starts` on window `"seconds:60"`), and is undefined if a capability declares two `starts` windows (`term: 5` and `seconds:60: 2`) alongside `duration` on `blocks:10`.
  4. **Optional `body.op` emission causes `FencedJournal` commitment drift:** `schemas/invocation.schema.json` lines 615 and 827 define `"op": {"type": "string", "enum": ["start", "checkpoint", "halt"]}` as optional on `reservation` and `session-use`. `SPEC-06 §2.2` line 69 does not list `op` among emitted `reservation` fields (mentioning only entries carrying `op == "halt"`), and `SPEC-06 §5` line 194 says *"recording `JournalReservationLine.grant_id = gid` alongside `body.session_id = sid` and `body.op = "halt"` for zero-debit `agent/session` halts"*. If Go emits `body.op` for all `agent/session` ops (`start`/`checkpoint`/`halt`) and Rust emits `body.op` only when `op == "halt"`, their `c(n) = H_tag("seallink-journal-step/1", c(n-1) || canonical_JCS(entry_n))` journal commitments diverge on every `start` and `checkpoint`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Contract-bound `agent/session` grant (`config_sha256` valid) declaring two quotas on the same target and window `"term"`:
    - `{"kind": "seallink/count", "resource": "station:id/s:slot", "unit": "starts", "window": "term", "max": "2"}`
    - `{"kind": "seallink/duration", "resource": "station:id/s:slot", "unit": "seconds", "window": "term", "max": "3600"}`
  - Step 1: Admit `agent/session` `op = "halt"` (`nonce_1`) -> succeeds, appending `reservation` with 2 zero-amount lines (`count` + `duration`).
  - Step 2: Admit a second `agent/session` `op = "halt"` (`nonce_2`). Under per-line counting on the 6-tuple without `quota_kind`, count is `2 >= max(1, 2)` -> `REFUSE (QUOTA_EXCEEDED)`; under per-entry counting (or `quota_kind`-keyed counting), count is `1 < 2` -> `ADMIT`.
  - Variant B (cross-window): `starts` on `"term"` (`max = "5"`), `duration` on `"seconds:60"` (`max = "3600"`), submit 2 halts in the same 60s bucket.
  - Variant C (`body.op` drift): Admit `agent/session` `op = "start"`; compare `entry.body` for presence vs absence of `"op": "start"`.
- **Close Correct Variant (Negative Control):**
  - `agent/session` grant declaring ONLY `seallink/count(starts, window="term", max="2")` (no `seallink/duration`). Two `op = "halt"` invocations both `ADMIT`, third `op = "halt"` refuses `QUOTA_EXCEEDED`.
- **Exact Round-2 Check:**
  Inspect `zero_debit_halt_counts` calculation and `reservation` / `session-use` entry construction in `tools/seallink_verifier.py` across `admit_and_reserve`, `commit_result`, `verify_bearer_session`, and `replay_persisted_entries`, testing all four sub-cases above.

---

#### `H-S5-03`: `verify_session_open` Schema-vs-Prose Clash on `op = "close"` `quotas`, Missing `session-state` Persistence of `proof_path`/`root_recent_height`, and Risk-Class-2 vs Inner Risk-Class-1 Conflict

- **Actor / Seam:** Effect Executor (`verify_session_open`, optional module `bearer-sessions`) handling `seallink-session-open/1` (`open`/`extend`/`close`) and `FencedJournal` `session-state` persistence/replay.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5 item 1 (lines 180–188, `SL-GRNT-013`, `D27-FIX-07` / `SBUG-033`, `D27-FORK-4` / `SBUG-028`), §6 item 6 (line 219).
  - `schemas/invocation.schema.json#/$defs/SessionOpen` (line 132) and `#/$defs/JournalEntry` (`session-state`, lines 764–804).
  - `spec/SPEC-02-ledger-and-names.md` §4 item 3 (lines 189–190).
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2 item 1 (line 43); `spec/SPEC-06-grants-and-delegation.md` §3 item 4 (line 120).
- **Gap Class:** Schema-vs-prose mismatch & clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  Four concrete mismatches exist in `verify_session_open` and `session-state`:
  1. **`op = "close"` `quotas` omitted vs required:** `SPEC-06 §5` line 185(d) explicitly states *"vacuously satisfied when `op == "close"` omits `quotas`"*, directly contradicting `schemas/invocation.schema.json#/$defs/SessionOpen` line 132 where `"required": ["type", "network", "genesis", "executor", "proof_path", "op", "slot_binding", "quotas", "nonce", "iat", "exp"]` unconditionally requires `"quotas"` on ALL three operations (an `op = "close"` envelope omitting `"quotas"` fails Step 8 with `WIRE_MEMBER`; only `"quotas": []` is schema-valid).
  2. **`session-state` schema & prose gaps for `proof_path` and `root_recent_height`:**
     - `SPEC-06 §5` line 185 forbids `window_only` and `single_use`, so EVERY valid bearer-session backing grant uses `revocation.mode = "seal"`, and line 186 requires persisting *"MANDATORY non-empty `proof_path`"* on `op = "open"`. Yet `schemas/invocation.schema.json` lines 795–804 (`session-state`) only require `token_sha256` on `op = "open"`, NOT `proof_path`.
     - `schemas/invocation.schema.json` line 792 defines `root_recent_height` on `session-state`, and `verify_bearer_session` (line 190) relies on *"exact `root_recent_height`"*, yet `SPEC-06 §5` line 186 (`open`), line 187 (`extend`), and `§6(6)` line 219 (restart replay) NEVER mention persisting, validating, or preserving `root_recent_height` (nor preserving/matching `proof_path` across `op = "extend"` and restart replay!). A clean-room implementation following prose omits `root_recent_height` from `session-state` (diverging in `FencedJournal` `c(n)` commitment from one that writes it!), and an `op = "extend"` entry omitting `proof_path`/`root_recent_height` can overwrite them on replay if not explicitly preserved like `opener_auth_seal`/`member_entry_seal`.
  3. **Unspecified ordering of `op = "close"` live-session check:** `SPEC-06 §5` Step 5 (line 184) explicitly orders existing-session verification before Step 6 backing-grant verification ONLY *"For `op == "extend"`"*, leaving `op = "close"`'s live-session check (`line 188`) unordered relative to Step 6. An orphan `close` (unknown `session_id`) citing a grant with a spent seal refuses `SESSION_INVALID` (0 writes) if checked at Step 5, versus `SEAL_SPENT` (writing a closure) if checked after Step 6.
  4. **Risk Class 2 (`5400s`) vs inner Class 1 (`3600s`) mismatch:** `verify_session_open` Step 1 (line 180) and `SPEC-02 §4` (line 190) mandate **Risk Class 2 (`5400s`)**. However, Step 6 runs full `§4` backing-grant verification, which invokes `verify_contract_assents` (mandated at **Risk Class 1 `3600s`** in `SPEC-05 §2.2` line 43) and for `required_act` invokes `verify_notary_act` (`SPEC-06 §3` line 120: *"forwarding the invoking action's `risk_class`"*, yet `session-open` has no single invoking action and the grant may span mixed Class-1/Class-2 capabilities!). Unlike `PROFILE-artifact-v1 §2(1)` (which explicitly mandates forwarding ONE consistent risk class to all inner calls), `SPEC-06 §5` is silent — causing divergence whenever `3600s < tip_age <= 5400s`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - (a) Valid `seallink-session-open/1` with `op = "close"` omitting `"quotas"` -> fails Step 8 `WIRE_MEMBER` despite `SPEC-06 §5` line 185 prose.
  - (b) Valid `seallink-session-open/1` (`op = "open"`) over a contract-bound `agent/session` grant (or depth-2 `required_act` grant) evaluated on a `ChainView` with `tip_age = 4000s` (`3600 < 4000 <= 5400`): Step 1 passes Class 2, while inner `verify_contract_assents` / `verify_notary_act` either fails `CHAIN_TIP_STALE` (Class 1) or passes (`ADMIT`, forwarded Class 2).
- **Close Correct Variant (Negative Control):**
  - `op = "close"` including `"quotas": []` on a fresh `ChainView` with `tip_age = 100s` (`<= 3600s`) referencing an existing live session -> `ADMIT`.
- **Exact Round-2 Check:**
  Inspect `verify_session_open` and `replay_persisted_entries` in `tools/seallink_verifier.py` for: (1) `op == "close"` existing-session check position relative to Step 6, (2) `proof_path`/`root_recent_height` persistence on `open`/`extend`/replay, and (3) `risk_class` forwarded into `verify_contract_assents` and `verify_notary_act` inside `verify_session_open` at `tip_age = 4000s`.

---

#### `H-S5-04`: `verify_bearer_session` Refusal-Propagation Contradiction, `root_recent_height` Precedence Before `notary_act`, and Depth-2 `parent_row_caps` `(action, target)`-Only Filtering Bypass

- **Actor / Seam:** Effect Executor (`verify_bearer_session`, optional module `bearer-sessions`) executing unsigned in-session requests on depth-1 and depth-2 backing grants.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5 item 2 (lines 189–193, `SL-GRNT-013`, `D26-FIX-16` / `H-XM-03` / `P2-S5-02`, `D27-FORK-4` / `SBUG-028`).
  - `spec/SPEC-06-grants-and-delegation.md` §2.2 item 1 (line 69, `SL-GRNT-007`).
  - `spec/SPEC-06-grants-and-delegation.md` §3 item 3 (line 112, `SL-GRNT-010`).
- **Gap Class:** Internal contradiction / state-machine bypass / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc — refusal-code divergence and depth-2 `required_quotas` / row-cap misattribution).
- **Deep Rules-Lawyer Analysis:**
  Three concrete defects appear in `SPEC-06 §5` item 2 (lines 189–193):
  1. **Direct refusal-mapping contradiction (line 189 vs lines 191–192):** Line 189 states an exhaustive split: backing-grant failures collapse to `SESSION_INVALID`, *"while session-level chain-observation and journal-scope `CHAIN_MISMATCH`, `CHAIN_TIP_STALE`, `CHAIN_OBSERVATION_VOID`, `CHAIN_UNHEALTHY`, `CHAIN_NODE_DISAGREEMENT`, `CHAIN_CLOCK_ERROR`, `JOURNAL_*`, `GRANT_EXECUTOR_MISMATCH`, `GRANT_CHILD_WIDER`, `SERVICE_PROVIDER_UNBOUND`, `GRANT_TARGET_UNAUTHORIZED`, `CONTRACT_CONFIG_MISMATCH`, `WIRE_MEMBER`, `INVOKE_ACTION_DENIED`, `INVOKE_CONSTRAINT_FAILED`, `QUOTA_CLOCK_REGRESSION`, and `QUOTA_EXCEEDED` propagate verbatim"*. That list **omits** `NOTARY_REQUIRED`, `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`, `GRANT_CONTRACT_REQUIRED`, and `CONTRACT_TERMS_MISMATCH` — yet line 191 explicitly returns `NOTARY_REQUIRED` / `CRED_REVOKED_FOR_CAUSE` / `LOG_COMPROMISED` / `LOG_ENTRY_REVOKED` for `notary_act`, and line 192 explicitly returns `GRANT_CONTRACT_REQUIRED` and ambiguous `SESSION_INVALID / CONTRACT_TERMS_MISMATCH` for missing/invalid `disclosed_clauses` (without saying which code fires on omission vs mismatch!).
  2. **`root_recent_height` sourcing, reorg validation, and depth-2 ordering before `notary_act`:** Line 190 says *"Re-resolve root issuer `link.grant` using exact `root_recent_height`"*, while line 191 only introduces `parent_grant_env` (which IS `root_grant` for depth-2!) AFTER leaf seal and `proof_path` checks. Furthermore, if `session.root_recent_height` is omitted (e.g., from a `SessionSeed` or an `open`/`extend` entry per `H-S5-03`) or disagrees with live `chain.blocks.get(root_grant.payload.recent_block)` after a chain reorg (e.g., `root_grant.recent_block` is no longer in `chain.blocks`), the spec never explicitly states whether `verify_bearer_session` must validate `root_grant.recent_block` on the active chain (`SESSION_INVALID`) **strictly before** calling `resolve_role_policy` and **strictly before** evaluating `notary_act` (which returns `NOTARY_REQUIRED` instead of `SESSION_INVALID`!). Passing `root_recent_height = None` into `resolve_role_policy` silently skips the `recent_block..tip` `A -> B -> A` role-rotation history check.
  3. **Depth-2 `parent_row_caps` `(action, target)`-only filtering contradicts `SPEC-06 §2.2`:** Line 191 instructs: *"and filter `parent_row_caps` strictly by `(action, target)`"*. Compare with `SPEC-06 §2.2` line 69: *"present on the parent row template's matched capability caps with ZERO fallback to child `max`"*. When `parent.delegate.groups[g].template.capabilities[]` contains two capabilities sharing the same `(action, target)` with disjoint `where` predicates and different `quotas` — e.g., `tcap_0` (`tool_name == "a"`, omitting required quota `calls`) and `tcap_1` (`tool_name == "b"`, declaring `calls: max="5"`), OR `tcap_0` (`tool_name == "a"`, `calls: max="1"`) and `tcap_1` (`tool_name == "b"`, `calls: max="10"`) — filtering `parent_row_caps` strictly by `(action, target)` (ignoring `tcap.where` and ignoring which `tcap` `matched_cap` narrowed!) causes:
     - If merged by union/max: a child capability narrowing `tcap_0` (`tool_name == "a"`, lacking parent `required_quotas`!) falsely borrows `calls` from unrelated `tcap_1` (`tool_name == "b"`), bypassing the mandatory parent-template `required_quotas` invariant!
     - If merged by first-match or min: a child capability narrowing `tcap_1` (`tool_name == "b"`, `calls: max="10"`) is falsely capped at `tcap_0`'s `calls: max="1"` (`QUOTA_EXCEEDED` on call #2)!
     *(Note: `SPEC-06 §2.2` also leaves how multiple matching `template.capabilities[]` are selected/merged unspecified for signed invocations.)*
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Depth-2 `agent/tool` bearer session where `template.capabilities` has:
    - `tcap_0`: `action: "agent/tool"`, `target: "station:id/s:slot"`, `where: {"tool_name": {"eq": "read"}}`, `quotas: [{calls, max: "1"}]`
    - `tcap_1`: `action: "agent/tool"`, `target: "station:id/s:slot"`, `where: {"tool_name": {"eq": "write"}}`, `quotas: [{calls, max: "5"}]`
  - Child `C` narrows `tcap_1` (`tool_name == "write"`, `calls: max="5"`). Two consecutive `verify_bearer_session` calls with `tool_name = "write"` either falsely refuse `QUOTA_EXCEEDED` on call #2 (if `parent_row_caps` takes first/min across `(action, target)`) or `ADMIT` (if narrowed/matched properly).
  - Variant B (precedence): Depth-2 `required_act` bearer session where `root_grant.recent_block` is absent from `chain.blocks` (and `session.root_recent_height` is omitted) AND `notary_act` is omitted -> `SESSION_INVALID` vs `NOTARY_REQUIRED`.
- **Close Correct Variant (Negative Control):**
  - Single template capability per `(action, target)` on `parent.delegate.groups[0].template.capabilities`, valid on-chain `root_grant.recent_block`, valid `notary_act` -> `ADMIT`.
- **Exact Round-2 Check:**
  Inspect `verify_bearer_session` in `tools/seallink_verifier.py` for: (1) exact refusal propagation set vs line 189, (2) `root_recent_height` derivation and check order relative to `resolve_role_policy` and `notary_act`, and (3) how `parent_row_caps` is constructed and applied in both `admit_and_reserve` and `verify_bearer_session`.

---

#### `H-S5-05`: Pre-Grant-Authentication Journal/CAS Mutation at `SPEC-06 §4` Step 5.5 (`recipient.mode = "name"`) Contradicts Universal Zero-Pre-Auth `ReadOnlyJournalOverlay` (`SPEC-06 §6`)

- **Actor / Seam:** Unauthenticated External Attacker -> Effect Executor (`admit_and_reserve`, `SPEC-06 §4` Step 5.5 vs `SPEC-06 §6`).
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 5.5 (line 145, `SL-GRNT-012`), Steps 7c/8/9 (lines 155–157).
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (line 203, `SL-GRNT-014`, `D23-FIX-06` / `D26-FIX-15` / `F-06`).
  - `spec/SPEC-03-identity-and-custody.md` §3.2 (line 147, `SL-IDEN-008`).
- **Gap Class:** Internal contradiction / state-machine bypass (pre-auth CAS/journal exhaustion).
- **Predicted Backlog Tier:** `tier-1` (release-blocking — direct violation of the Core universal zero-pre-auth journal mutation invariant enabling unauthenticated journal/CAS flooding on any executor).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §6` item 1 (line 203) establishes a universal, zero-exception Core invariant:
  > *"Across **ALL** SealLink verifier entrypoints without exception — including ... `admit_and_reserve`, `verify_session_open` ... — verifiers MUST execute pre-authentication Pass-1 checks against a read-only/transactional overlay (`ReadOnlyJournalOverlay`), buffering ALL request-triggered durable `FencedJournal` / CAS writes (including origin/guardian-slot closures, `0x0b`/role closures, `log_seal` closures, seal closures, **`manifest-head` commits**, ... and `nonce` writes) and flushing/committing them strictly **AFTER** cryptographic authentication of the presented caller credential, signature, role/device/auth policy, **backing grant & local executor target (`executor` or full `executor_ref` + depth-2 delegate signature)** ... succeeds ... **on any unauthenticated/forged/foreign-executor request, the overlay is discarded with ZERO mutations to `FencedJournal` or `external_witness`**."*

  Directly contradicting this, `SPEC-06 §4` Step 5.5 (line 145) executes **BEFORE** Step 7c (backing-grant issuer `link.grant` authentication), **BEFORE** Step 8 (depth-2 delegate signature authentication), and **BEFORE** Step 9 / Step 10d (`leaf_grant.executor` / `executor_ref` local-executor target check), yet explicitly commands durable journal writes inside Step 5.5:
  > *"For `recipient.mode = "name"`: ... verify `invocation.signatures.policy` equals the enrolled `AuthEntry` key ... and strictly **after** caller signature/key authentication succeeds, verify `entry.seal` is unspent at `>= operator_min_depth` evaluated with `FencedJournal` (**recording durable `SEAL_SPENT` closure** only post-auth -> `SEAL_SPENT` / `SEAL_UNAVAILABLE`) and **commit `manifest-head`**."*

  At Step 5.5, `grant` is **completely unauthenticated** (only Step 3a self-consistent wire parsing has run)! Any external attacker controlling a single cheap Namecoin name `id/attacker` can:
  1. Construct a completely forged `seallink-grant/1` naming any victim issuer `id/alice` (with a fake `issuer.role_policy` controlled by the attacker so Step 3a passes), naming either the victim executor OR a foreign `grant.executor = id/other`, and setting `recipient = {mode: "name", name: "id/attacker", ...}`.
  2. Sign `seallink-invocation/1` (setting `invocation.executor = victim_executor` so Step 2b passes) using `id/attacker`'s real `sets.auth` key, paired with `id/attacker`'s real `recipient_manifest` and `recipient_auth_proof` (either with a newly bumped `manifest.seq`, or with a freshly spent `entry.seal`).
  3. Submit the forged bundle to ANY victim executor. Step 5.5 verifies `invocation.signatures` against `forged_grant.recipient` (`id/attacker`) — which **succeeds** — and immediately commits durable `manifest-head` and/or `SEAL_SPENT` closures to the victim executor's `FencedJournal` and external CAS witness **before** Step 7c rejects the forged grant (`WIRE_SIGNATURE`) or Step 9 rejects the foreign `grant.executor` (`GRANT_EXECUTOR_MISMATCH`)!
  4. Moreover, if Step 5.5 hits a spent `entry.seal` and buffers the closure in `ReadOnlyJournalOverlay` while returning `SEAL_SPENT` immediately at Step 5.5, the executor cannot tell whether the backing grant is genuine or forged without deferring Step 5.5's `entry.seal` flush until after Steps 7c/8/9/10d!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Attacker owns `id/attacker` with confirmed manifest `seq = 1` and enrolled `sets.auth` key `K_att` + `entry.seal` (either unspent for `manifest-head` write, or spent in mempool for `SEAL_SPENT` closure write).
  - Forged root `seallink-grant/1`: `issuer = {name: "id/alice", ..., role_policy: {m:1, pks:[K_fake]}}` signed by `K_fake` (`K_fake != id/alice`'s on-chain `link.grant`), `recipient = {mode: "name", name: "id/attacker", ...}`, `executor = {name: "id/victim-host", key: K_victim}` (or even `executor = {name: "id/unrelated-host", key: K_other}`).
  - Valid `seallink-invocation/1` signed by `K_att` with `invocation.executor = {name: "id/victim-host", key: K_victim}`.
  - **Expected under `SPEC-06 §6` line 203:** Refusal (`WIRE_SIGNATURE` or `SEAL_SPENT`) with **ZERO** `FencedJournal` / CAS writes (`journal.pos` unchanged).
  - **Actual under `SPEC-06 §4` Step 5.5 line 145:** Writes `manifest-head` for `id/attacker` (and/or `closure(SEAL_SPENT)` for `entry.seal`), advancing `journal.pos` by `+1` on a 100% forged grant!
- **Close Correct Variant (Negative Control):**
  - Authentic `seallink-grant/1` genuinely signed by `id/alice`'s confirmed `link.grant` targeting `id/victim-host`, invoked by `id/attacker` (`recipient.mode = "name"`) -> authenticates both recipient AND backing grant/executor before committing `manifest-head` (or `entry.seal` `SEAL_SPENT` closure).
- **Exact Round-2 Check:**
  Run the forged-grant + `id/attacker` `recipient.mode = "name"` invocation (both unspent `entry.seal` testing `manifest-head` commit AND spent `entry.seal` testing `SEAL_SPENT` closure commit) against `Tier1Verifier.admit_and_reserve()` and `verify_session_open()` in `tools/seallink_verifier.py` and assert `journal.pos` delta == 0.

---

#### `H-S5-06`: `executor_ref` (and Concrete `executor`) Target-Resolution Ordering Paradox at Steps 7b/7c/8/10c vs Steps 9/10d (`ReadOnlyJournalOverlay` vs `SPEC-03 §3.2` Revocation Independence)

*(Absorbs sub-item (2) of `r1-sec3.md#H-S3-15` covering foreign-executor ward grant Step-7b `guardian_slot` / `SUBJECT_ENDED` closure writes.)*

- **Actor / Seam:** Malicious Recipient / Relay presenting a foreign-executor grant -> Effect Executor (`admit_and_reserve`, `SPEC-06 §4` Steps 7b/7c/8/9/10c/10d vs `SPEC-06 §6` vs `SPEC-03 §3.2`).
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Steps 7b, 7c, 8, 9, 10c, 10d (lines 154–164, `SL-GRNT-012`, `D27-FIX-07` / `SBUG-025`).
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (line 203, `SL-GRNT-014`).
  - `spec/SPEC-03-identity-and-custody.md` §3.2 (line 151, `SL-IDEN-008`).
  - `spec/SPEC-00-architecture.md` §2 (`SL-ARCH-002`, line 50).
  - `profiles/PROFILE-mail-v1.md` §6 (lines 106–112).
  - `spec/SPEC-04-origin-and-guardianship.md` §3.3(4) (line 104) & §5 (line 196, ward `verify_origin_and_status` / `verify_ward_approvals` called at `SPEC-06 §4` Step 7b).
- **Gap Class:** Internal contradiction / state-machine ordering paradox.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — irreconcilable conflict between deterministic refusal ordering, zero-foreign-closure isolation, and mempool-eviction revocation durability).
- **Deep Rules-Lawyer Analysis:**
  Four normative requirements cannot simultaneously hold under `SPEC-06 §4`'s current step ordering:
  1. `SPEC-06 §6` (line 203) & `SPEC-06 §4` Step 10c (lines 161–162) mandate that closures (origin `SUBJECT_ENDED`, `0x0b`/`NAME_ROLE_CHANGED` role closures, contract `SEAL_SPENT`, and grant `SEAL_SPENT`) MUST be buffered in `ReadOnlyJournalOverlay` and *"committed strictly when the grant targets this executor via verified concrete `executor` or verified `executor_ref`"*, discarding the overlay with **ZERO** writes on any foreign-executor request.
  2. Yet in `SPEC-06 §4`:
     - Concrete `leaf_grant.executor` is checked at **Step 9** (line 157: *"Strictly AFTER Step 8 and strictly BEFORE Step 9 R8.5"*) — **AFTER** Step 7b (`SUBJECT_ENDED` closure), Step 7c (`CRED_ISSUER_CLOSED` / `NAME_ROLE_CHANGED` closure), and Step 8 (`contract` `SEAL_SPENT` closure)!
     - Dynamic `leaf_grant.executor_ref` is resolved at **Step 10d** (line 164) — **AFTER** Step 7b, Step 7c, Step 8, AND **Step 10c** (`grant` `SEAL_SPENT` closure)!
  3. Suppose a legitimate issuer-signed `executor_ref` grant targets **Provider A** (`id/mail-host-a`, exactly like `PROFILE-mail-v1.md §6` / `trace-01` lines 106–112!) and Alice spends the grant's revocable seal in mempool. Step 10c hits `SEAL_SPENT` and short-circuits **BEFORE Step 10d runs**:
     - **Horn A (flush overlay at Step 7b/7c/8/10c without checking Step 9/10d):** Then a foreign `executor_ref` grant targeting **Provider B** (or a foreign concrete-`executor` grant at Step 7b/7c/8) commits closures to Provider A's `FencedJournal` / CAS witness — directly violating `SPEC-06 §4` line 161–162 & `SPEC-06 §6` line 203!
     - **Horn B (discard overlay on Step 7b/7c/8/10c refusal because Step 9/10d hasn't run):** Then a legitimate local `executor_ref` grant whose seal was spent in mempool NEVER writes a durable `SEAL_SPENT` closure — directly violating `SL-ARCH-002`, `SPEC-06 §6` line 203 (*"so mempool eviction cannot resurrect revoked authority"*), and `PROFILE-mail-v1.md §6` lines 111–112 (`c(0) -> c(1)`)!
     - **Horn C (secretly probe Step 10d `executor_ref` inside Step 10c/7b/7c/8 refusal handlers to decide whether to flush):** Undocumented in `SPEC-06 §4`, leaves refusal precedence unspecified if Step 10d fails (e.g., `GRANT_EXECUTOR_MISMATCH` vs `SEAL_SPENT`), AND **directly collides with `SPEC-03 §3.2` line 151** (*"Revocation independence: Validated seal spends MUST be processed and journaled even if `seallink-manifest/1` is unavailable"*): an attacker presenting a mempool-revoked local `executor_ref` grant while omitting Alice's `seallink-manifest/1` blocks Step 10d from confirming local target ownership, suppressing the durable `SEAL_SPENT` closure and letting mempool eviction resurrect the grant!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - **Probe A0 (Foreign concrete-`executor` ward grant at Step 7b — merged from `H-S3-15(2)`):** Authentic ward `seallink-grant/1` targets concrete `executor = id/host-b` while Slot 1 has an unpersisted mempool halt (or the ward has confirmed `seallink-end/1`). Legitimate recipient signs `seallink-invocation/1` targeting `invocation.executor = id/host-a` and submits to `id/host-a` (`fresh journal`, `pos = 0`). Step 2b and Step 5.5 pass, then Step 7b executes BEFORE Step 9 verifies `leaf_grant.executor` — `id/host-a` MUST write `0` journal entries (`guardian_slot` / `SUBJECT_ENDED` closures MUST NOT flush for a foreign executor)!
  - **Probe A (Foreign concrete-`executor` at Step 7c/8):** Real Alice-signed contract-bound grant naming concrete `executor = id/host-b`, whose contract seal is spent in mempool (`Step 8 SEAL_SPENT`) or whose `link.grant` rotated in mempool (`Step 7c NAME_ROLE_CHANGED`), wrapped in a recipient-signed invocation naming `invocation.executor = id/host-a` and sent to `id/host-a`.
  - **Probe B (Foreign `executor_ref` at Step 10c):** Real Alice-signed `mail/read` `executor_ref` grant where Alice's manifest binds `id/mail-host-b`, whose grant seal is spent in mempool (`Step 10c SEAL_SPENT`), sent to `id/mail-host-a`.
  - **Probe C (Local `executor_ref` + omitted manifest at Step 10c):** Real Alice-signed `mail/read` `executor_ref` grant targeting `id/mail-host-a`, seal spent in mempool, presented to `id/mail-host-a` with `bundle.manifests` omitting Alice's manifest -> tests Horn B vs Horn C vs `SPEC-03 §3.2` revocation independence!
- **Close Correct Variant (Negative Control):**
  - Local concrete-`executor` grant (`leaf_grant.executor == id/host-a`) whose seal is spent in mempool at Step 10c (after Step 9 verified `leaf_grant.executor`) -> cleanly writes `closure(SEAL_SPENT)` and refuses `SEAL_SPENT`.
- **Exact Round-2 Check:**
  Inspect `admit_and_reserve` in `tools/seallink_verifier.py` around `ReadOnlyJournalOverlay` and Steps 7b, 7c, 8, 9, 10c, 10d, and execute Probes A0, A, B, and C measuring both refusal code and `journal.pos` delta.

---

#### `H-S5-07`: Missing Normative `1-to-1` `reservation <-> settlement` Replay Reconciliation Rules (`JOURNAL_LOST`) in `SPEC-06 §6`

- **Actor / Seam:** Effect Executor (`FencedJournal.replay_persisted_entries`) reconstructing state after restart from durable storage + external CAS witness.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (line 211), item 6 (line 219, `SL-GRNT-014`).
  - Compare with live `commit_result` reconciliation in `spec/SPEC-06-grants-and-delegation.md` §2.2 item 3 (lines 75–82, `SL-GRNT-007`).
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`reservation` lines 597–623, `settlement` lines 635–676).
- **Gap Class:** Clean-room ambiguity / unconstrained edge case (persisted-journal tamper bypass).
- **Predicted Backlog Tier:** `tier-1` (release-blocking — clean-room Go/Rust implementations can silently accept tampered/corrupted persisted `settlement` entries that inflate/resurrect spent quotas, or diverge on `JOURNAL_LOST` verdicts).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §6` item 6 (line 219) mandates:
  > *"Every replayed entry is wire- and schema-validated before mutating reconstructed state — **any persisted entry failing wire, schema, hash-chain, or semantic-replay invariants during restart reconstruction MUST fail closed with `JOURNAL_LOST`**"*

  While `SPEC-06 §6` explicitly enumerates semantic-replay invariants for `session-state` (`op="open" => request_id == session_id`; `op in {"extend","close"}` requires existing live non-closed session; `session_token_map`), `enabled_modules`, `log-head` (`checkpoints_peaks`), and `recovery` (monotonic `fenced_at`, unsettled-reservation burn), **`SPEC-06 §6` NEVER specifies ANY `reservation <-> settlement` semantic-replay reconciliation invariant**!

  Specifically, `SPEC-06 §6` leaves completely unspecified whether `replay_persisted_entries` MUST reject with `JOURNAL_LOST`:
  1. An orphan `settlement` whose `invocation_id` has no preceding unsettled `reservation` in the journal (or whose `grant_id != reservation.grant_id`, or a second terminal `settlement` for an already-settled or `recovery`-burned `invocation_id`, or a duplicate `reservation` for the same `invocation_id` or same `(grant_id, nonce)`);
  2. A `settlement.settlements[]` array that fails strict `1-to-1` bijection against its matching `reservation.reservations[]` (wrong length, duplicate `(account, row_ordinal?, grant_id, quota_kind, resource, unit, window, bucket_id)` keys, missing/extra lines, mismatched `grant_id`, or mismatched `bucket_id` allowing a settlement to refund a different bucket!);
  3. Meter conservation failures (`int(settled) + int(released) != int(res.amount)`, `int(released) > int(res.amount)` underflowing/resurrecting `quotas_used`, or paired `own`/`row` accounts settling unequal amounts);
  4. `single_use` mismatches (`single_use` reservation settled with wrong `use_txid` or `closes_grant_id != grant_id`, or `single_use_consumed: true` duplicated across `uncertain -> executed`).

  Note also a subtlety with `receipt_store`: `SPEC-06 §2.2` item 5 (line 84) requires that if a terminal `settlement` exists while the receipt blob is missing from `receipt_store`, retries refuse `INVOKE_REPLAY` (NOT `JOURNAL_LOST` on replay), whereas if the blob IS present with a mismatched SHA-256, `§6(6)` doesn't state whether replay refuses `JOURNAL_LOST` or defers `INVOKE_REPLAY` to retry.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Persisted hash-chained journal (valid `c(0) -> c(1) -> c(2)` and matching external witness `(pos=2, commitment=c(2))`):
    - Entry 1 (`reservation`): `invocation_id = X`, `grant_id = G`, `reservations = [{account: "own", grant_id: G, quota_kind: "seallink/count", resource: "mailbox:id/a:work", unit: "messages", window: "term", bucket_id: "term", amount: "1"}]`.
    - Entry 2 (`settlement`): `invocation_id = X`, `grant_id = G`, `outcome = "executed"`, `settlements = [{..., bucket_id: "term", settled: "0", released: "5"}]` (or orphan `settlement` with `invocation_id = Y`, or duplicate key, or wrong `bucket_id`).
  - **Divergence:** Every field is 100% schema-valid (`schemas/invocation.schema.json` does NOT have a `reserved` field on `JournalSettlementLine` so Step 8 cannot check `settled + released == reserved`!). A clean-room implementation without explicit `1-to-1` replay reconciliation accepts the journal and subtracts `5` (resurrecting spent quota!), whereas a strict verifier refuses `JOURNAL_LOST`.
- **Close Correct Variant (Negative Control):**
  - Same Entry 1 + Entry 2 with `settled: "1", released: "0"` matching Entry 1's exact `(account, grant_id, quota_kind, resource, unit, window, bucket_id)` -> replays cleanly (`ADMIT`).
- **Exact Round-2 Check:**
  Inspect `replay_persisted_entries` (and `apply_entry` / `_apply_settlement`) in `tools/seallink_verifier.py` and test all four tamper variants (orphan settlement, `settled + released != reserved`, mismatched `bucket_id`, duplicate key, duplicate `single_use_consumed`) to classify Badge I vs Badge II vs Badge III.

---

#### `H-S5-08`: Live `recovery` / `boundary` Chain-Header Authentication Contradicts `recovery.body` Schema (No `block_hash`) and `ChainView` Schema (No Non-Tip `header_time`, Only `MTP(11)` `block_times`)

- **Actor / Seam:** Effect Executor / Operator (`FencedJournal.append("recovery" | "boundary", ...)` during attended start-anew recovery).
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 5 (line 215, `SL-GRNT-014`, `H-S5-08`).
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`recovery` lines 877–891; `boundary` lines 894–914).
  - `conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot` (lines 274–278, 325–332) and `#/$defs/ChainViewTx` (lines 216–218).
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (line 68, `SL-LDGR-015`).
- **Gap Class:** Schema-vs-prose mismatch & clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc — clean-room implementations diverge on authenticating `recovery` and non-tip `boundary` entries against `ChainView`).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §6` item 5 (line 215) states:
  > *"Whenever a live `append("recovery", ...)` (`boundary_header_time > fenced_at + 7200`) or live `append("boundary", ...)` (`header_time > recovery_fenced_at + 7200`) attempts to clear `recovery_boundary_cleared`, the verifier MUST authenticate `(block_height, block_hash, header_time)` against a confirmed active-chain `ChainView` block header (`CHAIN_FRAME_INVALID` if `chain` is absent or header mismatches, `H-S5-08`)."*

  Two hard schema contradictions block clean-room implementation:
  1. **`recovery.body` has NO `block_hash` field:** `schemas/invocation.schema.json` lines 878–890 define `recovery.body` with `"additionalProperties": false` and only `["fenced_at", "prev_write_token", "new_write_token", "boundary_height", "boundary_header_time"]`. There is NO `block_hash` to authenticate on `append("recovery", ...)`!
  2. **`ChainViewSnapshot` has NO historical `header_time` map:** `conformance/schemas/chainview.schema.json` provides `tip_header_time` strictly for `tip_height`, while `block_times[height_str]` is normatively locked to **BIP-113 `MTP(11)`** (`SPEC-02 §2.2` line 68; `chainview.schema.json` lines 105 & 218 explicitly note: *"BIP-113 median time past MTP(11) of the confirming block (never single-block header.time)"*). On every real Bitcoin/Namecoin block, consensus guarantees `header_time > MTP(11)`, so `tip_header_time != block_times[str(tip_height)]`!
  3. Consequently, for (a) live `append("recovery", ...)` clearing the fence without `block_hash`, or (b) live `append("boundary", ...)` referencing a confirmed non-tip block `block_height < tip_height`, or (c) live `append("boundary", ...)` at `tip_height` where `tip_header_time != block_times[str(tip_height)]`, clean-room implementations cannot agree on which `ChainView` field (`tip_header_time` vs `block_times[str(h)]`) is compared and whether non-tip blocks are accepted or refused `CHAIN_FRAME_INVALID`!
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `ChainView` with `tip_height = 200`, `tip_hash = H200`, `tip_header_time = 1700010000`, `tip_median_time_past = 1700008000`, `blocks = {H199: 199, H200: 200}`, `block_times = {"199": 1700007500, "200": 1700008000}`.
  - Case A: `append("recovery", {fenced_at: 1700000000, prev_write_token: 1, new_write_token: 2, boundary_height: 200, boundary_header_time: 1700010000}, chain=chain)` — no `block_hash` exists on `recovery.body`!
  - Case B: `append("boundary", {block_height: 199, block_hash: H199, header_time: 1700007500}, chain=chain)` after `recovery(fenced_at=1700000000, boundary_header_time=1700000100)` — `199 < tip_height` has no `header_time` in `ChainView`, only `block_times["199"]` (`MTP(11)`).
- **Close Correct Variant (Negative Control):**
  - `append("boundary", {block_height: 200, block_hash: H200, header_time: 1700010000}, chain=chain)` matching `tip_height`, `tip_hash`, and `tip_header_time` directly.
- **Exact Round-2 Check:**
  Inspect `FencedJournal.append` in `tools/seallink_verifier.py` for `kind in ("recovery", "boundary")` to see exactly how `chain` is authenticated when `block_hash` is absent (`recovery`) or `block_height < tip_height` (`boundary`).

---

#### `H-S5-09`: Non-Closing `SEAL_SPENT` on `recovery_boundary_height` Confirmed `0x11` Spends (`SPEC-06 §4/§6`) & Pre-Auth `entry.seal` (`SPEC-03 §3.1`) Directly Contradicts `SPEC-02 §6.2` and `registry/refusal-codes.json`

*(Absorbs `H-X-06(C)` from `r1-cross-and-review.md`, adding the `SPEC-03 §3.1` L102 pre-auth `entry.seal` non-closing `SEAL_SPENT` case.)*

- **Actor / Seam:** Effect Executor (`admit_and_reserve`) verifying a `single_use` grant whose `0x11` spend confirmed at `spend_h <= recovery_boundary_height` after attended recovery.
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 10c (line 163) and §6 item 5 (line 217) (`D19-DEC-8A` / `D27-FORK-1`).
  - `spec/SPEC-02-ledger-and-names.md` §6.2 (line 317, `SL-LDGR-012`).
  - `registry/refusal-codes.json` (line 32, `SEAL_SPENT`).
  - `spec/SPEC-00-architecture.md` §2 (`SL-ARCH-002`, line 50).
  - `spec/SPEC-03-identity-and-custody.md` §3.1 (line 102: pre-authentication `entry.seal` read-only `SEAL_SPENT` check without writing a closure).
- **Gap Class:** Internal contradiction (spec-vs-spec & spec-vs-registry).
- **Predicted Backlog Tier:** `tier-2` (fix before rc — causes journal write-count divergence and second-attempt refusal-code divergence `SEAL_SPENT` vs `GRANT_CLOSED`).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-06 §4` Step 10c (line 163) and `SPEC-06 §6` item 5 (line 217) mandate:
  > *"whenever an attended-recovery boundary `recovery_boundary_height` is active (`§6(5)`), any confirmed `0x11` spend at **`spend_h <= recovery_boundary_height`** MUST be treated as already consumed (refusing **`SEAL_SPENT`** with **zero closure written**, `D19-DEC-8A` / `D27-FORK-1`)."*

  Yet `SPEC-02 §6.2` (line 317) explicitly asserts:
  > *"The **sole** non-closing `SEAL_SPENT` case in SealLink v1.0 is the single-use branch `0` mismatching-`0x11` anti-DoS row above (explicitly noted under `SEAL_SPENT` in `registry/refusal-codes.json`)"*

  And `registry/refusal-codes.json` (line 32) asserts:
  > `{"code": "SEAL_SPENT", ..., "creates_closure": true, "description": "Validated revocation spend of a live seal UTXO (mempool or block); recorded as permanent closure EXCEPT on the anti-DoS mismatching-presentation branch of single-use grantee consumption (SPEC-02 §6.2)."}`

  Note that `SPEC-06 §4 Step 5.6(iv)` does NOT mask this case: whenever the invocation has `iat >= boundary_header_time` (possible whenever a block's header timestamp precedes the signer's wall-clock `iat` within normal skew `<= S = 600s` or `7200s`), Step 5.6(iv) passes and Step 10c executes. A clean-room implementer honoring `SPEC-02 §6.2` + `registry/refusal-codes.json` + `SL-ARCH-002` commits a durable `grant` closure (`pos += 1`), causing a second submission to fail at Step 6a with `GRANT_CLOSED`, whereas an implementer honoring `SPEC-06 §4 Step 10c` writes `0` closures and returns `SEAL_SPENT` on every attempt!
  Additionally (merged from `H-X-06(C)`), `SPEC-03 §3.1` (line 102) creates a **second** unacknowledged non-closing `SEAL_SPENT` refusal path (read-only pre-auth `entry.seal` checks under `ReadOnlyJournalOverlay`), further contradicting `SPEC-02 §6.2`'s claim of a *"sole"* non-closing `SEAL_SPENT` case and `registry/refusal-codes.json`'s single-exception description.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `FencedJournal` with active cleared attended-recovery cutoff `boundary_height = 150`, `boundary_header_time = 1700007500`.
  - Valid `single_use` grant + `seallink-invocation/1` with `iat = 1700007600 >= boundary_header_time` (passes Step 5.6(iv)) whose matching branch-`0` `0x11` spend confirmed at `spend_h = 150 <= boundary_height`.
  - First call: `SPEC-06` -> `REFUSE (SEAL_SPENT)` with `0` journal writes; `SPEC-02`/`refusal-codes.json` -> `REFUSE (SEAL_SPENT)` with `1` `grant` closure write (`pos += 1`).
  - Second call (new/same invocation): `SPEC-06` -> `REFUSE (SEAL_SPENT)`; `SPEC-02` -> `REFUSE (GRANT_CLOSED)` at Step 6a.
- **Close Correct Variant (Negative Control):**
  - Same setup with `spend_h = 151 > boundary_height` -> `ADMIT`.
- **Exact Round-2 Check:**
  Verify `tools/seallink_verifier.py` Step 10c `single_use` `recovery_boundary_height` branch (`0` writes vs closure write) and check whether `SPEC-02 §6.2` and `registry/refusal-codes.json` simply forgot to update the exception list when `D27-FORK-1` landed.

---

#### `H-S5-10`: `mail/read` `actual_message_meta` Conditional Trigger (`PROFILE-mail-v1 §4.1`) Contradicts Unconditional `"folder" in actual_message_meta` (`SPEC-06 §5`)

- **Actor / Seam:** Mail Executor (`admit_and_reserve`, `verify_bearer_session`) evaluating `mail/read` when `cap.where` does not constrain `folder`/`sender_domain`/`max_bytes` and the client omits optional `sender_domain`/`max_bytes`.
- **Exact Normative Citations:**
  - `profiles/PROFILE-mail-v1.md` §4.1 (line 86, `SL-MAIL-004`, `D25-FIX-08` / `F-17A`, `D26-FIX-16` / `H-S5-12`).
  - `spec/SPEC-06-grants-and-delegation.md` §4 Step 11d (line 169) and §5 item 2 (line 193, `H-S5-12`).
  - `schemas/profile-mail.schema.json#/$defs/MailReadArgs` (lines 60–70).
- **Gap Class:** Internal contradiction / clean-room ambiguity.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  `MailReadArgs` (`schemas/profile-mail.schema.json` line 63) ALWAYS requires `arguments.folder` and `arguments.message_id`, while `sender_domain` and `max_bytes` are optional.
  - `PROFILE-mail-v1.md §4.1` (line 86) gates `actual_message_meta` loading and `arguments.folder == actual_message_meta.folder` behind a conditional trigger:
    > *"**whenever the grant constrains `folder`, `sender_domain`, or `max_bytes` (OR unconditionally whenever `arguments.sender_domain` or `arguments.max_bytes` is supplied by the client, even when `cap.where == {}`, `D25-FIX-08` / `F-17A`)**, the provider MUST load `actual_message_meta` from its own message store, unconditionally require `"folder" in actual_message_meta` and enforce `arguments.folder == actual_message_meta.folder` (`INVOKE_CONSTRAINT_FAILED`...)"*
  - Meanwhile, `SPEC-06 §5` (line 193) and `§4 Step 11d` (line 169) state unconditionally:
    > *"enforce ALL `where` predicates including server-observed `mail/read` `actual_message_meta` (**requiring `"folder" in actual_message_meta` unconditionally**, `H-S5-12`)"*
    > *"profile-specific server-side checks (`mail/read` `actual_message_meta` enforcing `arguments.folder == actual_message_meta.folder` + `max_bytes >= size_bytes`)"*

  When a `mail/read` grant has `where: {}` (or `where: {"message_id": {"eq": "msg-1"}}`) and the client sends `arguments: {"folder": "FakeFolder", "message_id": "msg-1"}` (omitting optional `sender_domain` and `max_bytes`):
  - An implementation following `PROFILE-mail-v1 §4.1`'s conditional trigger skips `actual_message_meta` validation and **ADMITS** even when `actual_message_meta` is absent, lacks `"folder"`, or has `actual_message_meta.folder == "Personal" != "FakeFolder"` (producing a receipt over a forged `arguments.folder`!).
  - An implementation following `SPEC-06 §5` line 193 / `§4` Step 11d enforces `actual_message_meta` + `"folder" in actual_message_meta` + `arguments.folder == actual_message_meta.folder` unconditionally and **REFUSES `INVOKE_CONSTRAINT_FAILED`**.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Valid `mail/read` grant with `capabilities: [{"action": "mail/read", "target": "mailbox:id/alice:work"}]` (`where` omitted).
  - Signed `mail/read` invocation (or bearer use) with `arguments: {"folder": "Invoices", "message_id": "msg-1"}` (no `sender_domain`, no `max_bytes`).
  - Provider passes `actual_message_meta = {"folder": "Personal", "sender_domain": "bank.example", "size_bytes": "120"}` (or `actual_message_meta = {"size_bytes": "120"}` missing `"folder"`, or `actual_message_meta = None`).
- **Close Correct Variant (Negative Control):**
  - Same grant with `where: {"folder": {"eq": "Invoices"}}` and `actual_message_meta = {"folder": "Invoices", "sender_domain": "bank.example", "size_bytes": "120"}` -> `ADMIT`.
- **Exact Round-2 Check:**
  Inspect the exact `mail/read` `actual_message_meta` branch in BOTH `admit_and_reserve` and `verify_bearer_session` in `tools/seallink_verifier.py` for `cap.where == {}` with `actual_message_meta = None`, `{"size_bytes": "120"}`, and `{"folder": "Personal"}`.

---

#### `H-S5-11`: Phase-1 Federated Screening `FencedJournal` `reservation` Entry Omits All Required Wire Fields and Multi-Capability / Non-Count Debit Semantics

*(2-way independent convergence: merges draft `H-X-04` (`r1-cross-and-review.md`) into canonical `H-S5-11`.)*

- **Actor / Seam:** Vault / Screening Executor (`verify_federation_disclosure`, optional module `federated-screening`) metering Phase-1 screening admissions into `FencedJournal`.
- **Exact Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md` §3 (lines 70, 74, `SL-SERV-004`, `D26-FIX-16` / `H-S5-14`).
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (line 211, mandatory wire/schema validation on every appended and replayed `JournalEntry`).
  - `schemas/invocation.schema.json#/$defs/JournalEntry` (`reservation`, lines 597–623).
  - `schemas/runner-contract.schema.json#/$defs/FederationPeerCtx` (lines 941–1060).
- **Gap Class:** Schema-vs-prose mismatch / clean-room ambiguity (under-specified wire serialization).
- **Predicted Backlog Tier:** `tier-1` (release-blocking — clean-room Go/Rust implementations cannot construct schema-valid, hash-chain-matching Phase-1 screening `reservation` entries from the specification).
- **Deep Rules-Lawyer Analysis:**
  `SPEC-07 §3` (line 70) requires:
  > *"AND durably meter every Phase-1 screening admission in `FencedJournal` (checking `seconds:*` watermarks -> `QUOTA_CLOCK_REGRESSION`, enforcing `used + 1 <= min(int(q.max), policy.max_screening_cap)` -> `QUOTA_EXCEEDED`, and appending ONE durable `reservation` journal entry advancing `journal.pos` by `+1` so repeated screening calls cannot bypass `max_screening_cap`, `D26-FIX-16` / `H-S5-14`)"*

  However, `verify_federation_disclosure` Phase 1 takes `(grant, policy, peer_ctx)` — there is **NO `seallink-invocation/1`**, while `schemas/invocation.schema.json` lines 597–623 enforce `additionalProperties: false` and `required: ["invocation_id", "grant_id", "action", "nonce", "expires_at", "recorded_at", "reservations"]` on every `JournalEntry(kind="reservation")` (and `SPEC-06 §6` line 211 mandates full `SPEC-01 §7` wire/schema validation on every append and replay!). Four normative gaps make clean-room interoperability impossible:
  1. **Undefined required fields (`invocation_id`, `nonce`, `action`, `expires_at`):** The spec never specifies how `invocation_id` (`Hex64`), `nonce` (`Hex64`), `action` (`ActionStr`, especially when `len(grant.capabilities) >= 2`), and `expires_at` (`Uint53`) are derived. If an implementation uses a fixed/deterministic `nonce` (e.g., `grant_id`), call #2 collides on `(grant_id, nonce)` (`INVOKE_REPLAY`); if implementations pick different synthetic hashes or timestamps, their `FencedJournal` `c(n)` hash chains diverge!
  2. **Multi-capability & `maxItems: 64` ambiguity:** When `grant.capabilities[]` contains `>= 2` capabilities (or two capabilities sharing a quota 4-tuple, or `> 64` total quota entries across up to 64 capabilities × 32 quotas), the spec never states whether every capability's quotas are debited (`+2` on a shared 4-tuple?) or deduplicated (`+1`), in what order `reservations[]` are emitted, or what happens if total lines exceed `reservations.maxItems = 64`.
  3. **Non-count quota kinds (`seallink/bytes`, `seallink/duration`, `seallink/cost`):** Line 70 hardcodes `used + 1 <= min(int(q.max), policy.max_screening_cap)` without clarifying whether non-count quotas on a screening grant debit `1` unit (without any request arguments!) or are forbidden/skipped.
  4. **Window/bucket anchor & unsettled-reservation accumulation:** Line 70 omits the `blocks:N` anchor height (`grant.not_before_height`), and because Phase-1 screening has no `commit_result` `settlement`, every screening call leaves a permanent `unsettled_reservation` in `FencedJournal`.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Valid Phase-1 `federated-screening` grant with two read-only capabilities (`mail/list` with `seallink/count(reads, max="5")` and `mail/read` with `seallink/count(reads, max="5")` + `seallink/bytes(bytes, max="1000")`), `policy.max_screening_cap = 1000`.
  - Invoke `verify_federation_disclosure(phase="screening")` twice in sequence on the same `FencedJournal` and inspect the two appended `reservation` entries' `invocation_id`, `nonce`, `action`, `expires_at`, `reservations[]`, and `journal.commitment`.
- **Close Correct Variant (Negative Control):**
  - Single-capability `mail/read` screening grant with one `seallink/count(reads, window="term", max="2")` quota, `policy.max_screening_cap = 2` -> call 1 `ADMIT` (`pos += 1`), call 2 `ADMIT` (`pos += 1`), call 3 `REFUSE (QUOTA_EXCEEDED)`.
- **Exact Round-2 Check:**
  Inspect `verify_federation_disclosure` Phase-1 metering in `tools/seallink_verifier.py` to see how `invocation_id`, `nonce`, `action`, `expires_at`, and `reservations[]` are constructed, how multiple capabilities / duplicate 4-tuples / non-count kinds are handled, and whether `replay_persisted_entries` replays those entries cleanly.

---

#### `H-S5-13`: `service-migration` `absent_from_utxo` Fallback Checks Seal Creation Age `(tip_height - p_cre_h)` Instead of Spend Confirmation Depth (1-Block Reorg Bypass) + `256` vs `64` Spend-Hints Schema Capacity Clash

- **Actor / Seam:** Destination Provider (`verify_migration`, `mode = "activate"`, optional module `service-migration`) verifying on-chain revocation of `fencing_statement.subject.predecessor_grant_seals[]`.
- **Exact Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md` §2.2 step 4(a) (line 40, `SL-SERV-003`, `D26-FORK-8(3)` / `H-XM-07`).
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (line 68) and §6.1 (line 301, `SL-LDGR-011`).
  - `schemas/manifest.schema.json#/$defs/Statement` (`migration-fence.subject.predecessor_grant_seals`, lines 653–657, `maxItems: 256`, items `Seal`).
  - `schemas/invocation.schema.json#/$defs/MigrationExportBundle` (`predecessor_seal_spend_hints`, lines 1083–1089, `maxProperties: 64`).
  - `schemas/runner-contract.schema.json` (`migration.inputs.predecessor_seal_spend_hints`, `maxProperties: 64`).
- **Gap Class:** State-machine bypass (reorg-depth bypass) & schema-vs-schema capacity contradiction.
- **Predicted Backlog Tier:** `tier-1` (release-blocking — defeats `operator_min_depth` reorg protection during exclusive service cut-over, enabling cross-provider double-execution after a 1-block reorg; plus structural schema deadlock for `65..256` older `single_use_1_of_2` predecessor seals).
- **Deep Rules-Lawyer Analysis:**
  1. **1-block reorg bypass of `operator_min_depth` via `absent_from_utxo`:** `SPEC-07 §2.2` step 4(a) (line 40) specifies:
     > *"AND every seal attested in `fencing_statement.subject.predecessor_grant_seals[]` is verified **confirmed spent on the active chain** (`p_cre` confirmed at `p_cre_h`, matching `compile(seal.script_policy)` and Witness `W`, and EITHER a confirmed spending tx on the active chain via `spent_by_txid` or verified active-chain `predecessor_seal_spend_hints` at depth `>= operator_min_depth` **OR confirmed `absent_from_utxo == true` (`SL-LDGR-011`) when `(tip_height - p_cre_h) >= operator_min_depth`** ... -> `SERVICE_MIGRATION_INVALID` otherwise)."*

     `(tip_height - p_cre_h)` measures the age of **seal creation (`p_cre_h`)**, NOT the confirmation depth of the **revocation spend (`spend_h`)**!
     - Consider a realistic active grant whose revocable seal was created at `p_cre_h = 100` (e.g., 6 days ago, `tip_height = 1000`) and revoked in the **very latest block `spend_h = 1000` (depth `1` confirmation)** while `dest_executor` requires `operator_min_depth = 6`.
     - Per `SPEC-02 §2.2` (line 68), a cold observer scanning forward at most `256` blocks from `p_cre_h` (`[100..356]`) misses the spend in block `1000`, observes `gettxout(include_mempool=False/True) == null`, and emits `absent_from_utxo = true`!
     - `SPEC-07 §2.2` line 40 evaluates `(tip_height - p_cre_h) = 900 >= 6 = operator_min_depth` -> **TRUE**, so `dest_executor` activates `migration-applied` immediately despite the spend having only **1 confirmation** (`< 6`)! Even for a brand-new seal (`p_cre_h = 100`, `tip_height = 106`, `spend_h = 106`, `operator_min_depth = 6`), `106 - 100 = 6 >= 6` passes at depth `1`!
     - A 1-block reorg at height `1000` reverts the predecessor seal spend, resurrecting the predecessor grant while `dest_executor` is already irreversibly activated! (Without the spending txid, `absent_from_utxo == true` only proves `spend_h <= tip_height`, NOT `tip_height - spend_h + 1 >= operator_min_depth`; to prove depth `>= operator_min_depth` without a spend hint, the adapter must also prove no spend occurred in the trailing `operator_min_depth - 1` blocks `[tip_height - operator_min_depth + 2 .. tip_height]`.)
  2. **Schema capacity clash (`256` vs `64`) deadlocking `> 64` `single_use_1_of_2` seals:** `migration-fence.subject.predecessor_grant_seals` allows up to **`256`** `Seal` items (including `single_use_1_of_2` seals, `schemas/manifest.schema.json` line 655–656), whereas `MigrationExportBundle.predecessor_seal_spend_hints` caps at **`64`** properties (`schemas/invocation.schema.json` line 1085). Per `SPEC-02 §2.2` (line 68), an unhinted `single_use_1_of_2` spend scan exceeding `256` blocks MUST fail closed `CHAIN_UNHEALTHY` (never emitting `absent_from_utxo = true`). Thus a valid `migration-fence` attesting `65..256` old `single_use_1_of_2` predecessor grant seals CANNOT be activated without violating either `maxProperties: 64` (`WIRE_MEMBER`/`SERVICE_MIGRATION_INVALID`) or the 256-block scan cap (`CHAIN_UNHEALTHY`)!
  3. **Hint verification check (Round-2 hygiene):** Line 40 says *"verified active-chain `predecessor_seal_spend_hints`"* without explicitly spelling out that the verifier MUST confirm `tx.inputs[]` of `hint_txid` actually spends exact `(seal.txid, seal.vout)` (blocking an attacker from hinting an unrelated old confirmed txid for an unspent seal).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - `ChainView` with `tip_height = 1000`, `operator_min_depth = 6`.
  - Predecessor revocable seal `p_cre` confirmed at `p_cre_h = 100` with `outputs[0].absent_from_utxo = true` (representing a cold-node scan `[100..356]` missing an actual depth-1 spend at block `1000`, or even `p_cre_h = 100, tip_height = 106, absent_from_utxo = true`).
  - `verify_migration(mode="activate", operator_min_depth=6)` **ADMITS** and commits `migration-applied`, even though `absent_from_utxo = true` never proves `spend_depth >= 6`!
  - Schema clash counterexample: `migration-fence` with `65` valid `predecessor_grant_seals` + `MigrationExportBundle.predecessor_seal_spend_hints` containing `65` valid `<txid>:<vout> -> spend_txid` entries -> fails `MigrationExportBundle` schema validation (`maxProperties: 64`).
- **Close Correct Variant (Negative Control):**
  - Predecessor seal with confirmed `spent_by_txid` (or verified `predecessor_seal_spend_hints` entry whose `inputs[]` spends `(seal.txid, seal.vout)`) confirmed at `spend_h = 995` (`depth = 1000 - 995 + 1 = 6 >= operator_min_depth = 6`) -> `ADMIT`.
- **Exact Round-2 Check:**
  Inspect `verify_migration` predecessor-seal verification in `tools/seallink_verifier.py` (testing both `absent_from_utxo = true` with `operator_min_depth = 6` AND an unrelated confirmed `predecessor_seal_spend_hints` txid that does NOT spend `(seal.txid, seal.vout)`!), and inspect `tools/nc_rpc_adapter.py` to see whether cold spend scanning checks trailing `operator_min_depth - 1` blocks before setting `absent_from_utxo = true`.

---

#### `H-S5-14`: `schemas/manifest.schema.json` `release.allowed_product_prefixes` Omits `.`/`..` Path-Traversal Ban Enforced by `GatekeeperPolicy` and `ReleaseRecord`

*(Scoped strictly to `schemas/manifest.schema.json` `release.allowed_product_prefixes`; secondary note on the broken `schemas/migration.schema.json` pointer in `SPEC-01 §7` is merged into canonical `H-S1-11`.)*

- **Actor / Seam:** Wire Validator / Release Publisher (`seallink-manifest/1` Step 8 schema validation vs `PROFILE-artifact-v1.md` / `schemas/profile-artifact.schema.json` / `schemas/log.schema.json`).
- **Exact Normative Citations:**
  - `schemas/manifest.schema.json#/properties/release/properties/allowed_product_prefixes/items` (lines 118–124).
  - Compare with `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy/properties/trusted_release_issuers/items/properties/allowed_product_prefixes/items` (lines 518–532) and `schemas/log.schema.json#/$defs/ReleaseRecord/properties/payload/properties/product_id` (lines 25–42).
  - `profiles/PROFILE-artifact-v1.md` §2 item 1 (line 29, `D27-FIX-08`).
- **Gap Class:** Schema-vs-prose / schema-vs-schema mismatch.
- **Predicted Backlog Tier:** `tier-2` (fix before rc).
- **Deep Rules-Lawyer Analysis:**
  `PROFILE-artifact-v1.md` §2 item 1 (line 29) enforces a uniform Step-8 ban against `.` and `..` path segments in product prefixes and IDs (`D27-FIX-08`):
  > *"and neither `allowed_product_prefixes[]` nor `release_floor` keys may contain `.` or `..` path segments (rejected at closed `GatekeeperPolicy` schema validation in `schemas/profile-artifact.schema.json` -> `WIRE_MEMBER`, matching `ReleaseRecord.payload.product_id` Step 8 schema validation -> `WIRE_MEMBER`, `D27-FIX-08`)."*

  Both `GatekeeperPolicy.trusted_release_issuers[].allowed_product_prefixes.items` (`schemas/profile-artifact.schema.json` lines 528–530) and `ReleaseRecord.payload.product_id` (`schemas/log.schema.json`) carry `"not": {"pattern": "(^|/)\\.\\.?(/|$)"}`. However, **`schemas/manifest.schema.json` line 123** (`manifest.release.allowed_product_prefixes.items`) carries only:
  ```json
  "items": { "type": "string", "minLength": 2, "maxLength": 128, "pattern": "^[a-z0-9._-]+(/[a-z0-9._-]+)*/$", "not": { "pattern": "\n" } }
  ```
  It **omits** `"allOf": [{"not": {"pattern": "(^|/)\\.\\.?(/|$)"}}]`, allowing traversal prefixes like `"./"`, `"../"`, `"org/../evil/"` to pass Step 8 `seallink-manifest/1` validation (`ADMIT` instead of `WIRE_MEMBER`).
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Canonical `seallink-manifest/1` with `"release": {"allowed_product_prefixes": ["../", "org/./app/"]}` -> passes Draft 2020-12 validation against `schemas/manifest.schema.json`, whereas identical prefixes fail `GatekeeperPolicy` (`WIRE_MEMBER`) in `schemas/profile-artifact.schema.json`.
- **Close Correct Variant (Negative Control):**
  - Canonical `seallink-manifest/1` with `"release": {"allowed_product_prefixes": ["org/app/"]}` -> passes both schemas cleanly.
- **Exact Round-2 Check:**
  Validate the `["../"]` `seallink-manifest/1` fixture through `tools/seallink_verifier.py` wire validation to confirm whether Step 8 rejects `../` / `./` on `seallink-manifest/1` (see `H-S1-11` for the broken `schemas/migration.schema.json` pointer check).

---

#### `H-S5-15`: Release-Gate Rigidity & Unenumerated Allowlist in `CONFORMANCE.md §4` (`11/11` Literal `dual-impl` Header Rule Blocking `chain-tested` Progression, Unenumerated "6 Strong SSH Key Types", & Directory-vs-Git-Tree `160000` Gitlink Check)

- **Actor / Seam:** Release Engineer / CI Release & Deploy Gate (`CONFORMANCE.md §4`, `tools/verify_rc1_gate.py --promoted-from`, `.github/workflows/{release,deploy-site}.yml`).
- **Exact Normative Citations:**
  - `CONFORMANCE.md` §4 (lines 64–70, `D26-FORK-7`, `D26-FIX-17` / `H-S5-10`, `F-20`), §4.1 (line 107).
  - `spec/SPEC-00-architecture.md` §5.1 item 4 (lines 116–120).
- **Gap Class:** Internal contradiction / unconstrained edge case in release-gate specification.
- **Predicted Backlog Tier:** `tier-3` (track — post-`rc1` lifecycle friction & release-gate precision hardening).
- **Deep Rules-Lawyer Analysis:**
  Three subtle precision gaps appear in `CONFORMANCE.md §4`:
  1. **`11/11` literal `dual-impl` blocks `dual-impl -> chain-tested` progression:** `SPEC-00 §5.1` (line 120) and `CONFORMANCE.md §4` (line 69) define `chain-tested` as the highest maturity level advancing strictly after `dual-impl`. Yet `CONFORMANCE.md §4` (line 70) states: *"`tools/verify_rc1_gate.py` mechanically enforces `11/11` `dual-impl` headers on every non-draft (`rc` and final) tag while skipping draft (`-draft.N`) tags."* Enforcing strictly `` `dual-impl` `` instead of `` `dual-impl` | `chain-tested` `` prevents any future non-draft release (`v1.0.1` / `v1.1.0-rc1`) from legally advancing its headers to `chain-tested`!
  2. **Unenumerated "6 strong Ed25519/ECDSA key types":** `CONFORMANCE.md §4` (line 68) mandates *"only the 6 strong Ed25519/ECDSA key types allowed"* without normatively listing the exact 6 OpenSSH key-type identifiers in `CONFORMANCE.md` (presumably `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `sk-ecdsa-sha2-nistp256@openssh.com`). A clean-room verifier of `implementer-signers` / `ALLOWED_SIGNERS` must guess the exact 6 strings.
  3. **Filesystem directory vs Git tree `160000` gitlink inspection in `--promoted-from <rc_root>`:** `CONFORMANCE.md §4` (line 70) specifies `tools/verify_rc1_gate.py --promoted-from <rc_root>` failing closed on `160000` gitlinks / `120000` symlinks / mode changes across the entire repository tree. On a filesystem checkout or `git archive` extracted to `<rc_root>` (as opposed to reading `git ls-tree -r` directly), a `160000` submodule gitlink materializes as an **empty directory** rather than a mode-`160000` entry — so unless `--promoted-from` inspects git tree objects (`git ls-tree`) or rejects empty/untracked directories, a directory-walk implementation could miss a `160000` gitlink or mode-only (`100644` -> `100755`) diff on non-executable platforms.
- **Concrete Counterexample Input Sketch (Positive Control):**
  - Tag `v1.1.0-rc1` (non-draft) where all 11 decided specs have legitimately advanced to `- **Evidence / Maturity:** \`chain-tested\`` -> rejected if the gate requires literally `dual-impl`.
  - Promotion test with an added `160000` gitlink entry in a `git archive`-extracted `--promoted-from` directory -> tests whether empty directories / git tree modes are caught.
- **Close Correct Variant (Negative Control):**
  - Tag `v1.0.0-rc1` with `11/11` `dual-impl` headers and regular `100644` files promoted to `v1.0.0` via exact label-only diffs -> passes release gate.
- **Exact Round-2 Check:**
  Inspect `tools/verify_rc1_gate.py`, `.github/workflows/release.yml`, and `.github/workflows/deploy-site.yml` to verify: (1) whether `chain-tested` is accepted alongside `dual-impl`, (2) the exact 6 SSH key types enforced, (3) how `refs/seallink/trusted-main` and `refs/tags/origin/*` shadow-tag rejection are implemented, and (4) whether `--promoted-from` inspects git tree entries (`160000`/`120000`) directly or relies on filesystem walks.

---

## 4. Consolidated Round-1 Clean-Coverage Checklist (34/34 Mandatory Topics + Global SSOT)

### 4.1 Cross-Sector Mechanical Consistency Clean-Coverage Checklist

Mechanically verified across all 40 allowed normative files (`10` registries, `17` Draft 2020-12 schemas, `SPEC-00..07`, `PROFILE-{agent,artifact,mail}-v1`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`) with **ZERO** defects found:

1. **Draft 2020-12 Schema Validity & `$ref` Closure:** All `17/17` schemas (`15` in `schemas/`, `2` in `conformance/schemas/`) pass `Draft202012Validator.check_schema`, 100% of local and external `$ref` pointers resolve, and all non-freeform object definitions are closed (`additionalProperties: false` or caller `unevaluatedProperties: false` around `DeviceKeySpec` / `DeviceEntryKeySpec` mixins).
2. **Release-Label Metadata Normalization (`CONFORMANCE.md §4.1`):** All 5 worked mini-goldens hash-match bit-for-bit; all 40 allowed normative files satisfy the exact single-occurrence version/URL substitution rules (`chainview.schema.json` = `56` `$ref`s, `independent-verification.schema.json` = `17` `$ref`s; 41 corpus paths ASCII-sorted).
3. **Registry <-> Schema Enum Parity:**
   - `registry/refusal-codes.json` (`90` codes) matches `runner-contract.schema.json#/$defs/CanonicalNdjsonRow` (`90` codes + `""`), every registered code appears in normative prose, and all `8` `creates_closure: true` codes appear in `invocation.schema.json#/$defs/ClosureCause` (plus internal `SINGLE_USE_CONSUMED`).
   - `registry/key-roles.json` (`25` roles) and `registry/object-types.json` (`39` types, `19` reserved internal domains) have zero bidirectional `signer_roles` <-> `allowed_operations`/`forbidden_operations` conflicts; all `39` object-type schema JSON pointers resolve; `max_bytes` values match prose across all specs.
   - `registry/actions.json` (`7` actions) matches `schemas/profile-mail.schema.json`, `schemas/profile-agent.schema.json`, `PROFILE-mail-v1.md`, and `PROFILE-agent-v1.md`.
   - `registry/service-types.json` (`9` standard types) matches `common.schema.json#/$defs/ServiceTypeStr` and `OPEN-QUESTIONS.md §3` (`6` open, `3` decided).
   - `schemas/invocation.schema.json#/$defs/JournalEntry` (`12` kinds) matches `runner-contract.schema.json` `JournalEntryShorthand` and `JournalCasFenceReplicaOp.append_kind` 1-to-1 with zero body property drift.
   - `common.schema.json#/$defs/Uint64Str` regex passes exhaustive boundary testing across every digit position of `0 .. 2^64 - 1`.
   - `x-seallink-allow-lf` appears at the exact `4` schema paths specified by `SPEC-01 §2` (`SL-WIRE-005`).

### 4.2 Sector 1–5 Mandatory Coverage Overview (34/34 Topics)

All 34 mandatory sector coverage areas across Sectors 1–5 (plus global cross-sector mechanical consistency in Part A) are **100% audited and documented with clean-coverage checklists**:

1. **Sector 1 (`r1-sec1.md`, 9/9 topics complete):**
   - (1) Restricted JCS / integer bounds / UTF-8 / `x-seallink-allow-lf` — *verified tight*.
   - (2) Tagged SHA-256 / BIP-340 / BIP-327 MuSig2 / `SignatureSet` — *verified tight*.
   - (3) `webauthn-fido2` — *gap in `H-S1-06`*.
   - (4) 11-step wire pipeline (`SPEC-01 §7`) & `enabled_modules` — *gaps in `H-X-01`, `H-S1-02`, `H-S1-06`, `H-S1-07`, `H-S1-10`, `H-S1-11`*.
   - (5) `where` constraint engine (`D27-FORK-2` `prefix`/`suffix`) — *gap in `H-S1-01`*.
   - (6) Transport endpoints (`Step 9b.2`) & `RelayUri` SSRF — *gaps in `H-S1-07`, `H-S1-08`, `H-S1-10`*.
   - (7) `SL-IDEN-003` key disjointness & dormant `{"p": H}` — *gaps in `H-X-03`, `H-S1-05`*.
   - (8) `statement-head` per-`signer_class` monotonicity (`D27-FIX-03`) — *gaps in `H-S1-08`, `H-S1-09`*.
   - (9) Auth challenges / upgrades / `root-rotate` / `root-cancel` — *verified tight* (ABI runner gap in `H-X-06`).
2. **Sector 2 (`r1-sec2.md`, 7/7 topics complete):**
   - (1) `OP_NAME_*`, expiry/re-reg, 87/87 Unicode case-fold aliases, non-standard scripts — *gaps in `H-X-03`, `H-S2-03`, `H-S2-06`*.
   - (2) Witness Profile `W` & parent causality — *gap in `H-S2-09(3)`*.
   - (3) `BranchKeySpec` & `P2A` script templates — *verified 100% tight (zero gaps)*.
   - (4) `SLNK` `0x01`–`0x14` `OP_RETURN` framing & registry parity — *gap in `H-S2-02`*.
   - (5) Custody continuity (`require_custody_chain`, pre-`h_seg`) & `stop-at-h_seg` — *gaps in `H-S2-03`, `H-S2-04`, `H-S2-05`, `H-S2-06`*.
   - (6) `ColdNamecoinObserver` Step 4b & observation bracket — *gaps in `H-S2-07`, `H-S2-09`*.
   - (7) Tier-2 SPV (`at_height`, `last_block_hash`, `compact_to_target`, `B >= 18144`, `MTP(11)`) — *gaps in `H-X-03`, `H-S2-03`, `H-S2-05`, `H-S2-07`, `H-S2-08`*.
3. **Sector 3 (`r1-sec3.md`, 6/6 topics complete):**
   - (1) Origin creation / history-based classification / authority pins — *gaps in `H-S3-12`, `H-S3-14`, `H-S2-05`*.
   - (2) Guardianship roster, slots, `0x0d`/`0x0e`/`0x0f`/`0x12`, `guardian.schema.json` — *gaps in `H-S3-06`, `H-S3-07`, `H-S3-13`, `H-S3-14`, `H-S3-15`*.
   - (3) Two-pass `SL-ORIG-006` ward representation — *gaps in `H-S3-06`, `H-S3-07`, `H-S3-15`*.
   - (4) Emancipation (`State 4`), `D26-FORK-1` Rules (1)–(3) — *gaps in `H-S3-01`, `H-S3-02`, `H-S3-08`, `H-S3-09`, `H-S3-11`, `H-X-05`*.
   - (5) `0x0c` recovery & `0x10` lockout (`D20-DEC-8`) — *gaps in `H-S3-01`, `H-S3-03`, `H-S3-05`, `H-S3-11`*.
   - (6) `0x13` voluntary rebind (`SL-ORIG-017`, `H-S3-06`, `Step 3`) — *gaps in `H-S3-03`, `H-S3-04`, `H-S3-10`, `H-X-05`*.
4. **Sector 4 (`r1-sec4.md`, 5/5 topics complete):**
   - (1) Assent anchoring (`0x01`/`0x02`) & `h_formation` neutrality cascade — *gaps in `H-S4-04`, `H-S4-09`, `H-S4-12`*.
   - (2) `0x03` Profile-`W` anchor & `0x08` termination — *gaps in `H-S4-04`, `H-S4-08`*.
   - (3) Revocable notary/credential (`resolve_height=tip` + `0x0b` `cutoff_height=h_anchor`) — *gaps in `H-S4-05`, `H-S4-11`*.
   - (4) `0x14` transparency logs, handovers, `TEA`, `tea_verified_at`, `0x0b` ratchet, `:mrh=`, same-state re-anchor, gossip handover veto — *gaps in `H-S4-01`, `H-S4-02`, `H-S4-03`, `H-S4-07`, `H-S4-10`, `H-S4-13`, `H-S4-14`*.
   - (5) Mode 1–4 fraud proofs & `GatekeeperPolicy` — *gaps in `H-S4-02`, `H-S4-06`, `H-S4-07`, `H-S4-13`*.
5. **Sector 5 (`r1-sec5.md`, 7/7 topics complete):**
   - (1) Confluent deterministic polynomial R8.5 DP — *gap in `H-S5-01`*.
   - (2) `agent/session` `checkpoint` / `halt` — *gap in `H-S5-02`*.
   - (3) `verify_session_open` & `verify_bearer_session` — *gaps in `H-S5-03`, `H-S5-04`*.
   - (4) `FencedJournal` (`ReadOnlyJournalOverlay`, CAS/witness, `recovery`/`boundary`, `replay`) — *gaps in `H-S5-05`, `H-S5-06`, `H-S5-07`, `H-S5-08`, `H-S5-09`*.
   - (5) `mail/read`, Federation (`SPEC-07 §3`), & Host-Ops (`SPEC-03 §6`) — *gaps in `H-S5-10`, `H-S5-11`, `H-X-01`*.
   - (6) `service-migration` 6-tuple watermark + `predecessor_grant_seals[]` spend hints — *gap in `H-S5-13`*.
   - (7) Supply-Chain & Release Gate (`CONFORMANCE.md §4`, `PROFILE-artifact-v1.md`, `manifest.schema.json`, `OPEN-QUESTIONS.md`) — *gaps in `H-S5-14`, `H-S5-15`, `H-S1-11`*.

### 4.3 Sector 1 Clean-Coverage Checklist — Wire, Crypto, Constraint Algebra & Hardware Auth (9/9 Topics)

All 9 mandatory Sector 1 coverage areas were audited end-to-end. Below are the exact rules and invariants verified tight (zero spec-level defects found), plus targeted sanity checks recommended for Round 2:

1. **Restricted JCS Canonicalization (`SPEC-01 §1–§2, §7 Steps 1–5`, `SL-WIRE-001`..`SL-WIRE-009`):**
   - **Verified tight:** Global pre-parse byte cap (`1 MiB`, `4 MiB` strictly for expected `seallink-tier2-name-history/1`), iterative lexical container depth scan (`<= 16`) strictly before JSON syntax parse with explicit closer-underflow halt (`SL-WIRE-001`, Step 2b), BOM/UTF-8/leading-trailing-whitespace refusal (`WIRE_JSON`, Step 2a), exact formal raw-token numeric classification (`[0-9+\-.eE]+` with `>= 1` ASCII digit, rejecting `-0`, `1.0`, `1e0`, `1e9999`, `> 16`-digit integers before bigint conversion -> `WIRE_NUMBER`, Step 2c/4c), surrogate-preserving escape decoding for strict whole-tree precedence (`WIRE_DUPLICATE` -> `WIRE_SIZE` -> `WIRE_VALUE` -> `WIRE_NUMBER` -> `WIRE_STRING`, Step 2c/3/4), exact 4-path `x-seallink-allow-lf` partitioning strictly by envelope vs bare shape (`SL-WIRE-005`, verified 100% consistent with `grep x-seallink-allow-lf schemas/`), UTF-16 code-unit key sorting + minimal escaping round-trip (`WIRE_NOT_CANONICAL`, Step 5), and `Uint64Str` schema regex (`schemas/common.schema.json` line 75 exhaustively verified exact for `[0, 2^64 - 1]` with zero false positives/negatives across all 20 digit boundaries).
   - *Round-2 sanity check:* Test `{"a":e1}` (starts with `e`, matches `[0-9+\-.eE]+` with digit `1` -> Step 2c specifies `WIRE_NUMBER`), UTF-16 supplementary-plane key sort (`U+1F600` before `U+E000`), surrogate-pair noncharacter (`\uD83F\uDFFE` -> `U+1FFFE` -> `WIRE_STRING`), and `{}{[[[[...17...]]]]}` (Step 2b `WIRE_SIZE` vs `WIRE_JSON`).

2. **`ClauseObject` & 7-Predicate Constraint Algebra (`SPEC-01 §6`, `schemas/common.schema.json`, `registry/constraints.json`, `registry/actions.json`):**
   - **Verified tight (outside `H-S1-01` & `H-S1-02`):** Closed 7-predicate schema (`ConstraintPredicate` lines 813–876), `extensions` fail-closed `not: {}` (`WIRE_MEMBER`), conservative pairwise attenuation soundness across all non-`prefix`/`suffix` pairs (`eq`, `in`, `not_in`, `range`, `hash_eq` verified mathematically sound on `String ∪ Bool ∪ Uint53`, including `eq(bool)` blocked from narrowing `in`/`not_in`/`range`), UTF-16 code-unit sort check on `in`/`not_in` (`WIRE_CONSTRAINT`), `min <= max` on `range`, `allowed_where_predicates` enforcement on registered actions, duplicate capability/pool/session quota 4-tuple ban, and `first + count <= 2^32` / `stop_first + count <= 2^32` wrap guard (`Step 9b.5`).

3. **Domain Separation (`SPEC-01 §3–§5`, `registry/object-types.json`, `registry/key-roles.json`):**
   - **Verified tight:** All 39 registered object types and all 19 `reserved_internal_domains` are 100% pairwise disjoint (`H_tag` 64-byte doubled-tag prefix prevents length extension/prefix collisions); every `signed: true` `signer_roles` entry in `registry/object-types.json` is 100% bidirectionally coherent with `registry/key-roles.json` `allowed_operations`, and all 39 `schema` JSON pointers resolve cleanly; every concatenated `H_tag` preimage (`seallink-guardian-approval/1`, `seallink-set-slot/1`, `seallink-set-mask/1`, `seallink-log-ckpt-leaf/1`, `seallink-log-entry/1`, `seallink-journal-step/1`, `seallink-clause/1`) places fixed-length binary fields strictly ahead of variable-length fields; `ssh-ed25519` (`103` B `SSHSIG` with `"seallink-v1"` vs RC attestation `"seallink-rc-attestation-v1"`), `ed25519` (`32` B), `fido2-eddsa` (`>= 69` B), `p256` (raw `digest`), and `fido2-es256` (`SHA256(authData || SHA256(clientDataJSON))`) are non-replayable across algorithms; shared `"seallink-clause/1"` tag across `ClauseObject`, `ClaimObject`, `majority_commitment`, and `initial_guardian_commitment` is isolated by disjoint closed schemas and mandatory fresh 32B CSPRNG salts. *(Note: `subject_scope_key` endpoint preimage canonicalization is tracked in `H-S1-08`.)*

4. **BIP-340, Ed25519, `DeviceThresholdPolicy` Deduplication, Low-S P-256, `ssh-ed25519`, X25519, & `webauthn-fido2` (`SPEC-01 §4`, `schemas/common.schema.json`, `registry/crypto-algorithms.json`):**
   - **Verified tight (outside `H-S1-06`):**
     - `ed25519`/`ssh-ed25519`/`fido2-eddsa`: strict prime-order subgroup `y < p && P != O && [L]P == O` on both `A` and `R`, `0 <= S < L`, cofactorless `[S]B == R + [k]A`, canonical 103B `SSHSIG` preimage verified byte-exact (`6 + 15 + 4 + 10 + 68 = 103` B).
     - `p256`/`fido2-es256`: strict compressed SEC 1 points, strict low-S `1 <= s <= n/2`, pre-hashed `digest` for `p256` vs WebAuthn hash for `fido2-es256`.
     - `x25519`: `(raw[31] & 0x80) == 0`, `u < 2^255 - 19`, and all 5 canonical low-order u-coordinates mathematically verified `[8]u == O mod (2^255 - 19)`.
     - `DeviceThresholdPolicy.pks[]`: recursive Step 9b.4 canonical point deduplication blocking `+A`/`-A` (`y`-coord) on Ed25519 and `02X`/`03X` (`x`-coord) on P-256; single canonical `alg` encoding (omitted for `bip340`) and single canonical `presence` encoding verified across `DeviceKeyCore`, `DeviceKeySpec`, `DeviceEntryKeySpec`, `DeviceSignatureSet`, `AuthEntry`, `DeviceEntry`, `Grant`, `RecipientRule`, `AuthChallenge`, `AuthUpgrade`.
     - `webauthn-fido2` CBOR & I-JSON: RFC 8949 §4.2.1 bytewise key order, depth `<= 16` counting containers + MT 6 tags, shortest floats + exact `f9 7e 00` NaN, Tag 2/3 bignums strictly outside `[-2^64, 2^64-1]` (`>= 9` B, no leading `0x00`), cross-major numeric duplicate-key ban (`+0.0 == -0.0 == 0`, int == float == bignum, duplicate NaN); I-JSON depth `<= 16`, exact-decimal `[-(2^53-1), 2^53-1]` pre-float64 check, non-zero underflow ban, `crossOrigin` strict boolean `false`, `topOrigin` forbidden; `RpIdStr` regex verified exact (`<= 253` chars, 1..63-char labels, alphabetic-leading final label or `localhost`, zero lookarounds); scheme-less `expected_hosts` HTTPS-only even when `allow_localhost_fido2 = true`; `service_id` namespace-only `{expected_rp_id}` fallback (`^(?:id|d|p)/...`).
     - Byte budgets verified exact: worst-case 32-of-32 BIP-340 `SignatureSet` = `8932` B (`<= 16384` B).
   - *Round-2 sanity check:* Test CBOR `Tag2(2^64)` vs `f32(2^64)` (`fa 5f 80 00 00`) duplicate map key, CBOR `f8 18` invalid simple value, CBOR invalid UTF-8 in MT 3, and `clientData.crossOrigin = 0` (integer `0` vs Python `False`).

5. **Step 7b & Step 9b.4 Top-Level Verification Rules (`SPEC-01 §7`):**
   - **Verified tight (outside `H-X-01` (merged from `H-S1-03`) & `H-S1-11`):** Step 7b envelope-only `payload.<field>` inspection (no fallback to root fields), Step 8 before Step 9a ordering, Step 9a skip list covering all 7 user-keyed opaque maps across all 14 core schemas, Step 9b.3 `WIRE_KEY` schema-path-driven validation (including `DeviceSignatureEntry.pk` typed by `signatures.policy.alg`) strictly before Step 9b.4, Step 9b.4 top-level-only cryptographic verification preserving `seallink-log-fraud/1` Mode 2c/3 forged `rec_b` evidence while keeping `ThresholdPolicy`/`DeviceThresholdPolicy` structural bounds recursive, and Step 9b.4 `auth-challenge`/`auth-upgrade` payload-to-envelope self-consistency.
   - *Round-2 sanity check:* Test Step 7b with malformed non-array `payload.settlements: "bad"` or `body: 123` (must not crash; must fall through to Step 8 `WIRE_MEMBER`).

6. **RFC 3986 Transport Endpoints & Locator Handling (`SPEC-01 §7 Step 9b.2`, `SPEC-03 §4`, `registry/locator-schemes.json`, `schemas/common.schema.json`):**
   - **Verified tight (outside `H-S1-07`, `H-S1-08`, `H-S1-10`):** Sole-SSOT IPv4 & IPv6 (`2000::/3` minus explicit blocked CIDRs) SSRF CIDR tables covering all IANA special-purpose blocks; canonical `<public-host>` regex blocking trailing dots, uppercase DNS, and octal/hex/shorthand/decimal IPv4; `HttpsUri`/`RelayUri` `#`-fragment Step 8 (`WIRE_MEMBER`) vs `LocatorUri` Step 9b.2 (`WIRE_STRING`) split; `ipfs://` CIDv1 multibase (`b` canonical zero-pad-bit base32lower, `z` base58btc, `f` lowercase base16), `<= 9`-byte (`<= 63`-bit) minimal uvarints, `version == 1`, `multihash_length >= 1` exact digest length, CIDv0 ban; `seallink://<ns>/<name>` grammar; `sftp://` non-empty path + no `%`/`?`/`#`/`.`/`..`; `blossom://` strict 64-hex path; `well_known_max_redirects = 0`.
   - *Round-2 sanity check:* Test `https://example.com/..%2fsecret` (percent-encoded slash inside dot-segment), `ipfs://<cidv1>/` (trailing slash), and `ipfs://<cidv1>/a%ZZ` (malformed percent-encoding in `ipfs://` path).

7. **`nostr.names.*` / `nostr.relays` (`SPEC-03 §1.1–§1.2`, `schemas/name-value.schema.json`):**
   - **Verified tight (outside `H-X-03` (merged from `H-S1-04`)):** Exhaustive Python check confirmed ALL **87/87** Unicode full case-fold & ligature aliases (`U+017F`, `U+212A`, `U+FB05`, `U+FB06`) of `link`, `m`, and `nostr` in `schemas/name-value.schema.json` (`0` missing, `0` extra); `nostr` strictly zero protocol authority across `registry/key-roles.json` and `SPEC-03`; worst-case 4-role-pin + `origin` + `m` JCS size verified exact at `510 / 520` bytes.

8. **`SL-IDEN-003` Dormant `{"p": H}` Pins (`SPEC-03 §1.2`):**
   - **Verified tight (outside `H-X-03` (merged from `H-S1-04`) & `H-S1-05`):** Lexicographical re-sorting of stripped `op_xs` (`02`/`03` prefix stripped before sorting), `64-hex <-> {"p": H}` canonical policy hash equivalence (`NAME_ROLE_CHANGED` immunity on repacking), `D27-FIX-05` / `SBUG-002` own-role-slot pin exclusion preserving cross-role disjointness, distinct on-chain canonical policy hash across all 4 roles, `unknown_unspent_spk` fail-closed boundary (`ORIGIN_STATUS_INCOMPLETE`), and `SL-IDEN-003` evaluation ordering across `auth-challenge`, `auth-upgrade`, and `owner-command`.

9. **Per-`signer_class` `statement-head` Monotonicity (`SPEC-03 §3.1`, `SPEC-06 §6`, `schemas/invocation.schema.json`):**
   - **Verified tight (outside `H-S1-09`):** Immutable per-`statement_kind` `scope_key` excluding mutable payload fields (`key_hex`, `body_sha256`, `new_role_policy`, `roles`, `locators`), `statement_id = object_id(statement.payload)` re-signing idempotency, strict `signer_class` derivation from verified branch actually taken (never from raw `device_proof` presence or `expected_policy.alg`), unconditional `device_proof` ban on privileged/ward/`expected_policy` statements (`DEVICE_UNAUTHORIZED`), and `D27-FIX-03` / `SBUG-004` same-class `prev_own` write-skip rule preventing skipped `device` head writes when `prev_role` supplied the rollback floor.

### 4.4 Sector 2 Clean-Coverage Checklist — Namecoin Consensus, Scripts & Ownership Continuity (7/7 Topics)

All 7 mandatory Sector 2 coverage topics were audited in full across `SPEC-02`, `SPEC-03`, `SPEC-01 §7`, `SPEC-04 §2–§6`, `SPEC-05 §2–§6`, `SPEC-06 §1–§4`, `PROFILE-artifact-v1.md §2–§3`, `schemas/{name-value,common,profile-artifact,credential,guardian,origin,contract,grant,log,runner-contract}.schema.json`, `conformance/schemas/{chainview,independent-verification}.schema.json`, `registry/{opreturn-actions,refusal-codes,object-types,key-roles}.json`, `CONFORMANCE.md`, and `OPEN-QUESTIONS.md`.

| # | Mandatory Coverage Topic | Verified-Tight Invariants (Zero Gap Found) | Open Sector 2 Hypotheses |
| :-: | --- | --- | --- |
| **1** | **`OP_NAME_NEW` / `FIRSTUPDATE` / `UPDATE`, expiry/re-reg, encoding, size limits, non-standard scripts** | • `520`-byte protocol limit vs consensus-unspendable `521..1023` handling (`SPEC-02 §2.1`, `§3.2`)<br>• Universal `OP_0` (`""`) == `{}` equivalence across Tier-1 and Tier-2 (`SPEC-02 §3.3`)<br>• Mechanically verified exact **87/87** Unicode full case-fold + ligature (`U+FB05`/`U+FB06`) aliases of `link`, `m`, `nostr` in `schemas/name-value.schema.json` (0 missing, 0 extra)<br>• `CNameScript` consensus grammar `<OP_NAME_*> <push>{N} (OP_DROP \| OP_2DROP \| OP_NOP)+ <tail>` cleanly excludes `P2A` (`51024e73`), `P2TR`, and bare multisig, and never misclassifies observed hostile scripts as `history_truncated = true`<br>• Per-registration outpoint isolation (`name_registrations[]`) prevents expired-name re-registration hijacking and cross-registration `0x0b` attacks; confirmed `0x0b` survives subsequent `NAME_EXPIRED`<br>• `HASH160(rand \|\| name)` matches Namecoin Core `nc28.0` `src/names/main.cpp` | `H-X-03` (merged from `H-S2-01`), `H-S2-03`, `H-S2-06` |
| **2** | **Witness Profile `W` & parent causality** | • Zero-waiver Profile `W` across all `0x01`–`0x14` anchors/spends (`SPEC-02 §5.1`)<br>• Strict `ph_T < h_T` AND `ph_A < h_A` funding prevout bounds (closing same-block funding malleability and `A == T` self-cycles)<br>• Exact full-script equality on ALL non-name seals (`OP_NAME_*` stripping strictly forbidden on non-name seals -> `SEAL_UNAVAILABLE` / `CONTRACT_SEAL_MISSING`, `SPEC-02 §3.2(2)`)<br>• `P2WSH` canonical template parsing, exact `len(sigs) == m`, mandatory `NULLDUMMY ""`, consensus `CastToBool` (including negative zero `0x80` / `0080` and `MINIMALIF` malleation), and consensus-valid high-S ECDSA acceptance with strict BIP-66 DER + `0x01` | `H-S2-09` (item 3) |
| **3** | **`BranchKeySpec` & `P2A` rules & script templates** | • **Zero gaps found (tight):** `BranchKeySpec` forbids `1-of-1` object form (`2 <= n <= 5, 1 <= m <= n`), enforces canonical JCS ordering (`single_key` `0x22` `<` `object` `0x7b`, matching `guardian.schema.json` `keys.a: CompressedPubkey66`), distinct 32B x-coordinates, and forbids `2-of-2` on `either_of_2.keys.a` (eliminating `witnessScript` collision with `arbiter_or_both`; `single_use_1_of_2` and `both_of_2` `BranchKeySpec` also pairwise collision-free)<br>• `both_of_2` `BranchKeySpec` `<clause_verify(a)> <clause(b)>` witness stack `[...sigs_of(b), ...sigs_of(a), witnessScript]` and `guardian_slot_pending` 3-branch stacks verified exact under Bitcoin Script stack semantics<br>• `guardian_slot_pending` minimal `CScriptNum` `1..65535`, `2 <= nVersion <= 0xFFFFFFFF` (verified exact against Bitcoin/Namecoin Core `static_cast<uint32_t>(tx.nVersion) >= 2`), and BIP-68 sequence bits 31 & 22 cleared + `(seq & 0xffff) >= D`<br>• `P2A` (`51024e73`), `nVersion = 3` TRUC 1p1c package, `240`-sat dust floor, `0x14` continuation ban, and `CNameScript` non-collision verified consistent (`OQ-006` tracks mainnet propagation) | *None (Clean)* |
| **4** | **`SLNK` `0x01`–`0x14` `OP_RETURN` framing, tag uniqueness, payload parsing, dust/vout, registry parity** | • 1-to-1 parity verified across all 20 action codes (`0x01`–`0x14`, `0x06` reserved) and 6 locator types (`0x00`–`0x05`, `0x02 bt_v2` restricted strictly to `0x02 BATCH_ANCHOR`) between `registry/opreturn-actions.json` and `SPEC-02 §5.2`<br>• Exact script byte sizes verified (`42B`/`74B` standard; `50B` `0x0b`; `78B` `0x0c`; `82B` `0x13` `<= 83B` relay limit; `9..83B` `0x15..0x1f` critical forward-only; `42B`/`74B` `0x20..0x2f` advisory)<br>• Explicit `value_sat == 0`, non-minimal `6a 4c/4d/4e 05 534c4e4b` detection, `SLSC` sibling ignore, display-order `txid` in `0x0c`/`0x13`, `0x14` `vout 0`/`vout 1` and `0x0e` `vout 0` layout, and `SPEC-02 §5.3` odd-promotion Merkle batching verified tight | `H-S2-02` |
| **5** | **Custody continuity (`require_custody_chain`, unconditional pre-`h_seg`) & `stop-at-h_seg`** | • Streaming per-segment `current_h_seg` prevents a 2nd custody break from retroactively erasing segment-#1 `0x0b` breaks<br>• Exact `0x0b` precedence (`50B` + `h_c <= confirmed_height` first; `had_custody_break => h_c < current_h_seg` inert BEFORE `h_c < reg_h`)<br>• Post-`16,384` `0x0b` / custody scanning prevents spam erasure of `0x0b(log_seal)` freezes<br>• Unforgeable `log_root_height = h_cp1` + unconditional `require_custody_chain` on `0x14` logs when `log_root_height < h_seg`<br>• `single_use_1_of_2` branch attribution (`SPEC-02 §6.2`) & anti-DoS non-closing foreign-`0x11` exception verified tight | `H-S2-03`, `H-S2-04`, `H-S2-05`, `H-S2-06` |
| **6** | **`ColdNamecoinObserver` Step 4b & surrounding observation steps** | • Opening/closing observation bracket non-resurrection (`prev_consistent && (recheck_start == recheck_end)`), `getindexinfo` `best_block_height >= tip_h`, structured RPC `-5` for `absent_txids`, single-peer comparison veto<br>• Dual `gettxout` + `256`-block scan split: `absent_from_utxo -> SEAL_SPENT` on simple seals vs fail-closed `CHAIN_UNHEALTHY` (`SPENDER_SCAN_LIMIT_EXCEEDED`) on state-carrying continuation/log/single-use seals, `max_spend_hops = 257` | `H-S2-07`, `H-S2-09` |
| **7** | **`Tier-2 SPV`: `at_height`, `last_block_hash`, `compact_to_target`, `B >= 18144`, `MTP(11)` chronology** | • `compact_to_target` (`PROFILE-artifact-v1.md §3.2(5)`) verified bit-for-bit identical to Bitcoin/Namecoin Core `arith_uint256::SetCompact` across zero mantissa, negative `0x00800000`, `size <= 3` underflow -> `target >= 1`, and 256-bit overflow boundaries (`size > 34`, `mant > 0xff && size > 33`, `mant > 0xffff && size > 32`); `target_to_compact` sign-bit shift exact<br>• Mainnet retarget `H >= 20160` (`nBlocksBack = 2016`, `nHeightFirst = H - 2017`), `B >= 18144` `next_anc_h == B - 1` `epoch_start_time` handoff, signed `int64` `actual_timespan` `[302400, 4838400]` clamping, and `CAuxPow::check` (`!parentBlock.IsAuxpow()`, `chain_id != 1`, `len(chain_branch) <= 30`, `GetExpectedIndex` LCG, `fabe6d6d`/`pc <= 20`, 91B min `parent_coinbase` immune to 64B forgery) verified exact<br>• `MTP(min(11, H))` exact match to `CBlockIndex::GetMedianTimePast()` on `< 11` and `>= 11` heights, `recent_11_times` exact length `min(headers[0].height + 1, 11)` & `[-1] == headers[0].nTime`, BIP94 regtest timewarp, `NameHistoryCursor.last_block_hash` & same-block `tx_index > last_tx_index` binding, and 7-check `SegWitNameUpdateProof` / `LegacyFirstUpdateProof` verified tight | `H-X-03` (merged from `H-S2-01`), `H-S2-03`, `H-S2-05`, `H-S2-07`, `H-S2-08` |

### 4.5 Sector 3 Clean-Coverage Checklist — Origin & Guardianship State Machine (6/6 Topics)

Across the 6 mandatory Sector 3 coverage topics, the following normative mechanics and invariants were audited and verified internally consistent across prose, JSON schemas, and registries (no gap found):

1. **`0x09` Origin Declaration, `capacity`, `end`, and Initial State:**
   - `schemas/origin.schema.json` `allOf` matrix cleanly enforces all 5 valid combinations of `(origin_class, guardian_policy, claims.majority_commitment, name_recovery.mode)`: `organization` forbids `guardian_policy`; `guardian_policy` requires `name_recovery.mode == "dual_party_delayed"`; `person` + `guardian_policy` requires `majority_commitment`; `agent`, `organization`, and guardian-less `person` forbid `majority_commitment`.
   - `TrustedOriginIssuerPin` closed-object requirement (`{name, registration, valid_from_height?}`), `h_origin >= valid_from_height`, `h_origin < h_c` (`0x0b` compromise cutoff on `origin/1`), `card.kind == origin_class` & `card.name == bound_name`, pairwise-distinct seal outpoints (`SPEC-01 §7` Step 10), `h_origin < h_firstupdate <= h_bind`, self-funded `OP_NAME_FIRSTUPDATE` with `link.origin == origin_id`, and reverse uniqueness (`updates[0]` commits at most one `origin_id`) are tightly coupled.
   - `D20-DEC-7` UTXO-spine isolation from content-key `0x0b(role="cred")` on `status_seal`, `roster_seal`, and guardian-slot UTXOs (while keeping `0x0b` active on `seallink-origin/1` and incoming/approving guardian `link.grant`) is consistent across `SPEC-04` and `SPEC-05`.
   - `SUBJECT_ENDED` precedence over in-flight `RECOVERY_FORBIDDEN` (`D27-FIX-05 / SBUG-014`) is explicitly and consistently specified across `SPEC-04 §5` and `SPEC-06 §4` Step 7b.
   - Anti-registrar-taint guard (`firstupdate_self_funded != true` ignores registrar-injected `link.origin`) and sticky `link.origin` (later `{}` updates never unbind a bound registration) are tightly aligned with `SPEC-02 §3.3`.

2. **`0x0c` Emergency Recovery:**
   - 78-byte self-describing `0x0c` frame (`SPEC-02 §5.2`, `registry/opreturn-actions.json`) eliminates historical binding preimage dependencies (`D20-DEC-8`), and `D27-FORK-5 / SBUG-015` cleanly pins exact refusal codes for missing/invalid/wrong-chain `B_1` vs. `B_k` (`recovery` vs. `voluntary`) JSONs.
   - `ValidNameStr` check on `0x0c` `target_reg` (`SBUG-012`), `seen_binding_regs` cycle prevention (decoupled from `MAX_AUTOMATON_STEPS` with `<= 256` cap), expired-target rejection through `h_promo`, `257`-hop `recovery_seal` cap (`recovery_burned = true` preserving `B_k`), and `D26-FORK-8(4) / H-S3-04` (second `0x0c` while `pending_rec` open burns recovery while first continues maturing) are consistent.
   - Index-based `0x10` cap (`u_idx < 16384`) prevents retroactive erasure of pre-cap `#16,384` cancellations when `#16,385` spam lands later (`D26-FIX-09 / F-01 / H-S3-03`); `>= 16` aborted-rebind short-circuit (`SBUG-010`) is explicitly ordered first in `§6.1(2)(1)(i)` before any `T_offer` or `b2_reg` lookup.
   - `unknown_unspent_spk` self-funded SegWit `OP_NAME_FIRSTUPDATE` targets with no role/`nostr` keys survive `0x0c` promotion while failing closed `ORIGIN_STATUS_INCOMPLETE` if they publish role/`nostr` keys (`D23-FIX-14`).

3. **`0x12` / `0x0d` / `0x0e` / `0x0f` Guardian Activation, Roster Management, Incoming Assent Anchors, and Quorums:**
   - Revision-denominated threshold `required(E) = max(min, ceil(num * revision_size / den))`, `1 <= num <= den <= 8`, `1 <= min <= revision_size <= 8`, monotonic 4-class `QuorumMap`, verifier-derived `event_class` failing closed to `contract_assent` (or `custody_change` when `delegate` present) for unknown actions, and `SL-ORIG-006` Pass-1 / Pass-2 refusal precedence (including distinct guardian names, registrations, verifying signer keys, and resolved `link.grant` `gpol.pks`) are cleanly aligned across `SPEC-01`, `SPEC-04`, `SPEC-05`, `SPEC-06`, `PROFILE-agent-v1`, `registry/actions.json`, and `schemas/common.schema.json`.
   - `0x0e` Stage 2 CSV activation cryptographically prevents disposer/challenger veto masquerading via exact 4-item witness `[sig_guardian, "", "", witnessScript]` with both `OP_IF` selectors evaluating FALSE under Bitcoin Script `CastToBool`, `2 <= nVersion <= 0xFFFFFFFF`, BIP-68 sequence bits 31 & 22 cleared and `(sequence & 0xffff) >= delay_blocks`, and `vout = 0` `active_policy`.
   - Spend-first slot walk + pre-advance durable `SEAL_SPENT` persistence keyed strictly by immutable `(origin_id, outpoint)` (`schemas/invocation.schema.json#/$defs/ClosureSubject` omits mutable `slot`) prevents both 1-block reorg resurrection and `0x0f` slot-renumbering resurrection.
   - Incoming guardian `0x01`/`0x02` assent anchoring (`D26-FORK-5 / H-XM-08`) with dual `block_time` freshness, `link.grant` resolved at `eval_h_g`, `0x0b` through `eval_h_g`, `forbid_ward = true`, and `zero_authority` tenure isolation (`D20-DEC-7`) prevents ex-guardian retroactive slot-burning.
   - `0x0f` roster transitions require `disposer + arbiter` only (zero old-roster deadlock), forbid `retain_active`/`retain_vacant` on `disposer_pk`/`arbiter_pk` change, enforce strictly monotonic `eff_h(R + 1) = max(eff_h(R), h_roster(R + 1) + effective_delay_blocks(R + 1))`, and isolate per-slot carry-over defects to `contested_burned` on only the affected slot.
   - Live calendar-term bracketing (`credible_utc_interval` + `tip_median_time_past`, `H-S3-19`) and `term.not_after_unix <= T` on human wards are tight.
   - Per-branch `frozenset` origin nesting cap (`<= 8` distinct `origin_id`s along any path, `H-S3-18`) cleanly permits diamond DAGs while rejecting cycles and depth `> 8` chains.

4. **`0x10` Cancellation & Phase-3 Tie Rules:**
   - Phase-3 `0x0c` intercept vs. `0x10` on `pending_reb` tie rule (`SBUG-009`) cleanly prevents `aborted_rebind_count` double-increment when `0x0c` opens `pending_rec`, and cleanly preserves `0x10` execution when a malformed `recovery_seal` spend burns recovery instead.
   - Per-window `0x10` scoping (`H-S3-13`) prevents permanently blacklisting commitment `H` against later distinct recovery windows.
   - Non-retroactive State-3 lockout on `0x10` (`h_emancipated < h_cancel`, `cancel_block_time < T`, `h_cancel < h_capacity_anchor`, `D21-FIX-15` fail-closed `ORIGIN_STATUS_INCOMPLETE` when `opened_majority_unix` is withheld and State-4 autonomy prior to `h_cancel` cannot be proved without `T`) closes same-block bypasses and adult-privacy split-brain.
   - Zero-guardian ward sovereignty (`0x10` remains active at 0 active guardians while `State 2` blocks all protocol actions) is preserved.

5. **`0x13` Voluntary Rebind & `step3_u_idx` Barriers:**
   - 82-byte self-describing `0x13` frame (`SPEC-02 §5.2`), `voluntary_rebind_max_delay_blocks = 35000` (disabling `0x13` when `nr.delay_blocks > 35000`), `h_offer < h_13` strict inequality, single qualifying `consent_utxo` requirement (`0` or `>= 2` inert), `B_2` owner-script invariance across `[h_offer, h_13 + D]`, post-maturity rotation allowance strictly after `h_13 + D`, `<= 16383` updates cap leaving room for Step-3 activation `#16,384`, and `0x10` / chained-`0x13` denial during `awaiting_activation == true` (plus permanent `0x10` denial on any `pending_rec` opened during `awaiting_activation == true`, `H-S3-05`) are consistent.
   - Zero truncation waivers (`history_truncated == true` with `first_error_height` omitted or `<= cutoff` always fails closed `ORIGIN_STATUS_INCOMPLETE`, including while `awaiting_activation == true`, `D25-FIX-10 / B04`), and `first_error_height >= cutoff` isolation on superseded `B_1` (`H-S3-08 / F-05`) are tight.
   - `MAX_AUTOMATON_STEPS = 1024` counting strictly `step_changed_state == true` with `32,768` outer loop guard prevents hot-key inert-`0x13` DoS against `0x0c` recovery.

6. **State-4 Emancipation:**
   - Calendar majority `T` alone triggers State 3 (`GUARDIAN_TRANSFER_PENDING`, revoking former-guardian `0x10` veto) and NEVER grants State 4 without authenticated subject key handover (`capacity/1` + `u_xfer >= h_cap` + `u_self`) or post-trigger `0x0c` + explicit `j >= 1` `OP_NAME_UPDATE` `u_self` (`H-S3-17`).
   - Childhood `0x0c` promoted at `block_times[h_promo] < T` never auto-emancipates when `T` arrives.
   - Sticky State-4 adult privacy (skipping `credible_utc_interval` and `opened_majority_unix` after `capacity/1` + handover or post-`capacity/1` `0x0c`, subject to `D21-FIX-15`), non-ward `guardian_approvals[]` refusal (`GUARDIAN_QUORUM_UNMET` strictly before Pass 1), and emancipated-adult continuity on pre-emancipation `ward_origin_id` contracts (`F-21`) are tightly specified.

### 4.6 Sector 4 Clean-Coverage Checklist — Contracts, Credentials & `0x14` Transparency Logs (5/5 Topics)

Summary of all 5 mandatory Sector 4 areas audited, distinguishing gaps found (`H-S4-01`..`H-S4-14`) from rules/invariants verified tight:

1. **Assent anchoring (`0x01`/`0x02`) & `h_formation` neutrality cascade (`SPEC-05 §2.1–§2.3`)**
   - **Gaps identified:** `H-S4-04` (`h_formation` Step 1/2->3 downgrade bypass & completeness breakage, Step 4 `not_before_height == 0` tip fallback / drift, invalid `contract_anchor_txid` fallback ambiguity), `H-S4-09` (`2^32` dormant `{"p": H}` subset DoS & `party.signing_policy` preimage omission), `H-S4-12` (key-only `0x01`/`0x02` pre-auth ordering, ward anchor precedence, `party_name` contradiction, `contract_anchor_txid` vs `anchor_height` conflict).
   - **Verified tight:**
     - Symmetric `0x01`/`0x02` assent anchoring (`h_assent <= h_anchor`) applies to BOTH autonomous and ward parties on anchored contracts (`§2.2(3)`), blocking retired/`0x0b`-broken/former-guardian backdating.
     - `verify_assent` rejects `anchor_height` without `anchor_time` and `anchor_time` without `anchor_height` (`CHAIN_FRAME_INVALID`), never falling back to local wall-clock `now` when `block_time` is absent (`§2.2(1)`).
     - Assent freshness bounds (`expires_at > issued_at`, `<= 259200s`, `7200s` MTP lag slack anchored vs `0` unanchored) and root-first depth-2 grant anchor precedence (`proof_path[0].issuance_txid`, never `window_only`) are tightly specified.
     - Pairwise distinct `party_id` (`WIRE_MEMBER`), universal distinct party identities across autonomous & ward parties (`"name:"` + `"ward:"` + canonical `signing_policy`), autonomous-vs-ward-approving-guardian disjointness (`CONTRACT_TERMS_MISMATCH`), and `WARD_AUTONOMOUS_FORBIDDEN` check on autonomous `name_pin` parties (`§2.1(1)`).
     - Historical ward representation at `h_anchor` with `guardian_slot` closures scoped to `observed_height <= h_anchor` (`§2.2(1)`, `D27-FIX-04.5`).
     - `ClauseObject` closed schema, `65536` B cap, `machine_clause_indices` completeness, per-clause window containment, delegate R8.5 conservation against `machine_terms`, and `config_sha256` fail-closed matching (`§2.1(2)–(4)`). *(Minor note for Round 2: verify `machine_clause_indices` omitted/empty `[]` behavior against `§2.1(3)(a)`.)*

2. **`0x03` active-chain / Profile-W anchor & `0x08` termination (`SPEC-05 §2.3, §3`)**
   - **Gaps identified:** `H-S4-08` (mempool `0x08` `spend_txid` bypassing `operator_min_depth`, `contract.seal` depth omission, `verify_termination` closure-write ambiguity, and `verify_verdict` journal continuity / `prev_verdict` pin omissions), `H-S4-04` (`h_formation` in `verify_termination` & `verify_verdict`).
   - **Verified tight:**
     - Script-derived termination types (`key`/`multisig` -> `issuer_only`, `either_of_2` -> `either_party`, `both_of_2` -> `both_together`, `arbiter_or_both` -> `arbiter` + `both_together`); prose never overrides script (`§2.3(2)`).
     - Strict segregation of `termination_branch == "arbiter"` to explicit BIP-340 `arbiter_signing_policy` or `moderator_key` (never ECDSA `seal.keys.arbiter`, never parties/guardians) (`§2.3(3)`).
     - Detached termination (`spend_txid == None`) strictly forbids `both_together` (`WIRE_SIGNATURE`) and restricts `issuer_only` to the designated issuer party (`§2.3(3)`).
     - `verify_verdict` `0x03` detached anchor checks active-chain confirmation (`blocks[block_hash] == confirmed_height` -> `CHAIN_FRAME_INVALID`), Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`), and `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) (`§3(3)`).
     - `seallink-termination/1` on-chain `0x08` verifies both `contract.seal.spent_by_txid == spend_txid` AND `spend_txid`'s input + matching witness branch; seal spend alone terminates regardless of `0x08` validity (`§2.3(3)`).

3. **Revocable notary / credential: `resolve_height = tip` + `0x0b` `cutoff_height = h_anchor` (`SPEC-05 §4, §5`)**
   - **Gaps identified:** `H-S4-05` (missing `h_firstupdate <= h_anchor` guard enabling permanently `0x0b`-immune revocable forgeries, plus `Step 6e` `NAME_ROLE_CHANGED` masking `Step 6f` `WIRE_SIGNATURE` and `Step 6g` `CRED_ISSUER_CLOSED`), `H-S4-11` (`verify_notary_act` & `verify_release` missing Witness Profile `W`, chain observation, journal continuity, Step 8 unique `claim_id`, and `target_sha256` refusal code).
   - **Verified tight:**
     - Uniform `h_anchor >= h_c` refuses `CRED_ISSUER_CLOSED` / `h_anchor < h_c` survives boundary across `eternal`, `revocable`, and `log_tracked` (`§4.1`, `§4.2`, `§5`).
     - Multiple `0x0b` breaks matching the same policy narrow monotonically via `min(h_c)`, separated in `FencedJournal` from `NAME_ROLE_CHANGED` (`retired_before_height`) via `(cause, name, registration, role, policy_sha256)` (`§4.1(4)`, `schemas/invocation.schema.json#/$defs/ClosureSubject`).
     - Non-revocable vs. revocable schema mutual exclusion (`Credential` and `NotaryAct` `allOf`: `eternal` forbids seal & `log_id`; `revocable` requires seal & forbids `log_id`; `log_tracked` requires `log_id` & forbids seal).
     - `0x0a`/`0x05` withdrawal-for-cause verifies seal confirmation and compiled `ScriptPolicy` match strictly before writing durable `CRED_REVOKED_FOR_CAUSE` closure, and rejects mismatched `withdrawal_doc` with `CHAIN_FRAME_INVALID` while still revoking permanently when `withdrawal_doc` is omitted (`§4.1(3)`, `§4.2 Step 8`, `§5(2)`).
     - Post-custody-break `h_seg` isolation (`h_c < h_seg` inert before `h_c < reg_h`), streaming per-segment `h_seg`, and post-`16,384` `0x0b` scanning (`SPEC-02 §3.3`, `SPEC-05 §4.1(4)`).

4. **`0x14` transparency log checkpoints, handovers, and `TrustedEpochAnchor` (`SPEC-05 §6`, `PROFILE-artifact-v1 §2`)**
   - **Gaps identified:** `H-S4-01` (pre-TEA `predecessor_chain` vs strict stop-at-TEA deadlock), `H-S4-02` (reorged `terminal == true` predecessor at `seq < prev_head.max_seq` bypassing Mode 1 via `is_head = false`), `H-S4-03` (warm handover persisted-ancestor walk omitting `tea_verified_at` & exact TEA checks), `H-S4-07` (release gossip bypass during maturing non-terminal handover + un-overridable notary ghost veto on RBF/reorg handover), `H-S4-10` (`anchor_target_cp` undefined on non-terminal predecessor TEA after handover + `sp_cands` including `prev_head` above `cp.seq` on `is_head = false`), `H-S4-13` (`SPEC-05` direct `journal=journal` vs `SPEC-06 §6(1)` `ReadOnlyJournalOverlay`), `H-S4-14` (`log-head` / `LogHeadSeed` schema-vs-prose `vout`/bounds drift, `0x0b` ratchet replay/closure ambiguity, `:mrh=` seed-key consistency).
   - **Verified tight:**
     - `log_id` cryptographically binds `(network, genesis, role, issuer_name, issuer_registration, genesis_seal_outpoint, [predecessor_log_id, predecessor_terminal_denials_root])`, hard `1 <= seq <= 4096` cap with mandatory `#4096 terminal: true`, and `max_total_0x14_steps = 16384` cumulative cold-walk budget (`§6(1)–(2)`).
     - Transitive RBF-invariant `checkpoint_state_id` (excluding `prev_log_outpoint`), exact RFC 9162 §2.1.4.2 consistency-proof edge semantics, mandatory 5-site stateful catch-up propagation, and `reorg_prev_checkpoint` binding-before-state-id order (preventing unauthenticated DoS closures) (`§6(2)`).
     - Same-state re-anchor updates `(checkpoint_txid, block_hash, confirmed_height, checkpoint_id, checkpoint_object_id, next_log_outpoint/handover_next_outpoint)` and recomputes `log_root_height = h_cp` when root `L_0 seq == 1` re-anchors, while `prev_head` active-chain check (`blocks[block_hash] == confirmed_height`) prevents reusing orphaned cached `log_root_height` across warm handovers (`§6(2)` lines 193, 205).
     - `0x0b(role="log_seal")` EOL-equivalent frozen head strictly verifies spender presence (`h >= h_c` or `in_mempool == true`), blocking stale pre-freeze heads (`h_spend < h_c`), and separates `0x0b(role != "log_seal")` issued-object breaks from the `0x14` checkpoint spine (`§4.1(4)`).
     - `cp_item.seq == anchor.seq` exact 6-field matching skips below-TEA UTXO walk while rejecting non-exact matches (`CHAIN_FRAME_INVALID`), and exact-`TEA` exclusion from `sp_cands` (`cp.seq > anchor.seq`) lets consecutive `prev_head` below exact `TEA` validate superfluous `head_inclusion_proof` cleanly (`§6(1)` line 162, `§6(2)` line 202).
     - Canonical Fixed-Depth-256 SMT (`sib != D[h-1]`, role-scoped `DenialKeyStr`, no deletion back to `D[0]`, `batch_count == 0` empty-batch invariance, and `batch_proof` odd-promoted leaf-index bounds) (`§6(2)–(3)`).

5. **Mode 1–4 disagreement scenarios & `LogFraudProof` / `GatekeeperPolicy` (`SPEC-05 §6(4)`, `PROFILE-artifact-v1 §2`, `schemas/log.schema.json`, `schemas/profile-artifact.schema.json`)**
   - **Gaps identified:** `H-S4-02` (Mode 1 handover reorg bypass), `H-S4-06` (Mode 2c/3 `rec_b_inclusion` `[h_a, h_intro]` vs single-point `h_intro` contradiction + cross-epoch `cp_intro.log_id == cp_b.log_id` deadlock), `H-S4-07` (Gatekeeper provisional gossip handover asymmetry), `H-S4-13` (unpinned-`log_id` trusted notary shadow-log ambiguity & `absent_notary_proofs[]` masking).
   - **Verified tight:**
     - `LogFraudProof` schema vs prose structural guards: `rec_b` XOR `rec_b_raw_hex` (`<= 65536` B / `131072` hex) required when `included` and forbidden (alongside `rec_b_inclusion`) when `absent`; Mode 3 genesis forbids `predecessor_log_id` on both fraud proof and `cp_b`; Mode 3 unchanged-leaf guard (`content_addr(rec_b) == content_addr(rec_a)` -> `CHAIN_FRAME_INVALID`); Mode 4 forbids `cp_next_raw_hex` when `cp_prev` is omitted and requires `cp_next.seq == 1` (`schemas/log.schema.json#/$defs/LogFraudProof`, `§6(4)`).
     - Total causal epoch ordering and cross-epoch `delta(cp_a, cp_end)` accounting for handover `seq == 1` zero-transition rule; dual ancestry via `checkpoints_proof` OR confirmed on-chain `0x14` seal-chain descent (`§6(4)`).
     - Mode 4 handover-fields-first precedence (blocking permanent-EOL `P2A` spends before `L1_zombie`), unified 7-check `L1_zombie` binding, `L1_terminal -> L2` attribution on `cp_next_raw_hex`, decoupled `origin_bundle` isolation (preventing forged-bundle false conviction), and exact 8-code / 9-code conclusive allowlists (`§6(4)`).
     - Mode 2/3/4 read-only `0x0b(role="log_seal")` freeze filtering across all authenticated checkpoints (`h_cp >= h_c` -> `CRED_ISSUER_CLOSED`, zero pre-conviction writes). *(Round-2 note: verify Mode 4 `cp_next_raw_hex` handover `L_2` checks ancestor-scoped `0x0b(log_seal)` across `known_lineage_lids | {L_2}` rather than `{L_2}` alone.)*
     - `GatekeeperPolicy` closed schema (`hardened` forbids `bootstrap_expires_at`, `require_release != true` requires `quorum_m >= 1` and forbids `release_floor`, `dependentRequired` binds `trusted_epoch_anchor` and `heartbeat_max_blocks` to `log_id`), global order-independent longest-prefix matching on `trusted_release_issuers[]`, `.`/`..` segment rejection, no lifecycle downgrade on pinned-`log_id` entries, and `hardened` 100% absent-notary `target:` veto coverage (`PROFILE-artifact-v1 §2`, `schemas/profile-artifact.schema.json`).

### 4.7 Sector 5 Clean-Coverage Checklist — Grants, Delegation, `FencedJournal`, Optional Modules & Release Gate (7/7 Topics)

For every mandatory coverage area where specific rules/invariants were audited and verified tight with zero gaps:

1. **Confluent Deterministic Polynomial R8.5 DP (`SPEC-06 §3`, `schemas/grant.schema.json`):**
   - **Verified tight:** `K×` shared-4-tuple anti-amplification (`pool_max(q) <= max_{j in matched_js carrying q} pcap_j[q]` strictly `max`, never `sum`, coupled with `totals[q] <= pool_max(q)`).
   - **Verified tight:** Bidirectional `totals` <-> `delegate.pools[]` equality rejecting all orphan and unmatched-window pool entries (`H-XM-10`), plus `pools: []` allowed when template capabilities carry zero quotas.
   - **Verified tight:** Unbounded parent axis (`CL-2` sub-rule 3(c)) and cross-window coverage rule (sub-rule 3(b)).
   - **Verified tight:** Order-independent Pass 1 (`|cands| == 1`) + simultaneous fixed-point Pass 2 unit propagation + canonical sort + normative `<= 8` structural cap on multi-candidate equivalence classes (zero heuristic node cutoffs).
   - **Verified tight:** Non-negative exact integer arithmetic (`u64` checked overflow maps identically to `totals[q] > pool_max(q)` -> `GRANT_CHILD_WIDER`, since every term is non-negative and `pool_max(q) <= 2^64 - 1`; note minor wording alignment with `SL-WIRE-009`).
   - **Verified tight:** R8.6 pairwise disjointness across row ranges, stop-coin ranges, parent `seal`, and linkage output, plus `0 <= first, first + count <= 2^32` and `0 <= stop_first, stop_first + count <= 2^32` enforced in both Step 9b.5 (`WIRE_CONSTRAINT`) and R8.6 (`GRANT_ROW_INVALID`).
   - *(Gap tracked in `H-S5-01`.)*

2. **`agent/session` `checkpoint` / `halt` (`SPEC-06 §2.2/§4/§5`, `PROFILE-agent-v1.md`, `schemas/profile-agent.schema.json`, `registry/actions.json`, `registry/constraints.json`):**
   - **Verified tight:** Both `start` and `checkpoint` reserve `1` `seallink/count(unit="starts")` unit (`registry/constraints.json` + `SPEC-06 §2.2` + `PROFILE-agent-v1 §6`), blocking zero-debit checkpoint flooding.
   - **Verified tight:** Emergency `halt` reserves `0` on `seallink/count(unit="starts")` and `seallink/duration`, admitted under `used + 0 <= ceiling` even when `max == "0"` or starts/duration budgets are exhausted.
   - **Verified tight:** `config_sha256` unconditionally enforced (`runtime_config_sha256 == contract.config_sha256 == arguments.config_sha256` -> `CONTRACT_CONFIG_MISMATCH`) across all three ops (`start`, `checkpoint`, `halt`) in signed invocations and bearer sessions.
   - **Verified tight:** `op = "start"` with `max_wall_sec == "0"` is never miscounted as a zero-debit halt, and `commit_result(outcome="refused")` decrements the halt counter cleanly.
   - **Verified tight:** `registry/actions.json` `agent/session` (`requires_contract: true`, `require_seal: true`, `risk_class: 1`, `mechanical: true`, `required_quotas: seallink/count/{target}/starts`) matches `PROFILE-agent-v1.md` and `schemas/profile-agent.schema.json`.
   - *(Gap tracked in `H-S5-02`.)*

3. **`verify_session_open` & `verify_bearer_session` (`SPEC-06 §5`, `schemas/invocation.schema.json`):**
   - **Verified tight:** `op = "close"` explicit exemptions from `exp <= decision_now + 3600`, `exp <= not_after_unix`, and `required_quotas` inside `session.quotas` while preserving `iat <= decision_now < exp`.
   - **Verified tight:** Strict 64-lowercase-hex `bearer_token`, permanent retirement of closed/expired-but-unclosed/superseded `token_sha256` (with idempotent non-rotating same-token `extend` allowed), immutable `opener_auth_seal` & `member_entry_seal` across `extend`, and mandatory non-empty `proof_path` anchor re-verification on all `seal`-mode backing grants in `verify_bearer_session`.
   - **Verified tight:** Mandatory raw-payload digest/size and `executed_resource_path` bindings in `verify_bearer_session`, and non-count quota preservation across cross-action exclusion in extra `session.quotas`.
   - *(Gaps tracked in `H-S5-03`, `H-S5-04`.)*

4. **`FencedJournal` (`SPEC-06 §6`, `SPEC-06 §2.2/§4`, `schemas/invocation.schema.json`, `schemas/grant.schema.json`):**
   - **Verified tight:** Unified `JOURNAL_FENCED` unconditionally whenever `witness_pos > store.pos` (both with explicit `external_witness` and cached `witness_pos`), whenever `write_token` is inactive, or whenever attended-recovery `boundary` wait is pending.
   - **Verified tight:** Explicit `committed_pos` + `staged_entry` write-ahead commit order and crash-restart `Pending` 1-entry completion (`store.pos == witness.pos + 1`, verifying `staged_entry.{pos, journal_id, prev_commitment}` and `journal_commit_step(witness.commitment, staged_entry) == store.commitment` strictly BEFORE the attended-recovery `boundary` wait, discarding transient live `staged_entry` on CAS failure).
   - **Verified tight:** `SealVout` (`0..4294967294`) enforced in `schemas/grant.schema.json` on BOTH `revocable` (`RevocableSeal`) AND `single_use` seals (and across `Seal` / `RevocableSeal` / `P2wpkhSeal` in `schemas/common.schema.json`), guaranteeing linkage output `seal.vout + 1` stays within `uint32`.
   - **Verified tight:** `(network, genesis)` partitioning, symmetric BIP-340 tagged hash chain `c(0)` / `c(n)`, direct `append()` refusing `JOURNAL_LOST` on unbound `chain_scope = null`, monotonic `recovery`/`boundary` cutoff advancement via `max(existing, new)`, and mandatory burn of pre-fencing unsettled reservations into `terminal_invocations` on both live `recovery` and replay.
   - *(Gaps tracked in `H-S5-05`, `H-S5-06`, `H-S5-07`, `H-S5-08`, `H-S5-09`.)*

5. **`mail/read` & Federation & Host-Ops (`PROFILE-mail-v1.md`, `SPEC-07 §3`, `SPEC-03 §6`, `schemas/profile-mail.schema.json`):**
   - **Verified tight:** `PROFILE-mail-v1.md` `mailbox_bindings` fail-closed precedence (`origin_id` or `(name, registration)`), self-hosted bypass strictly when `self_hosted == true && root_grant.issuer == executor_cfg.pin`, `mail/send` raw-body SHA-256 + `size_bytes` verification + mandatory `messages` quota, snapshot pagination (`page >= 1 => snapshot_id`), and `SEAL_SPENT` vs `GRANT_CLOSED` closure distinction.
   - **Verified tight:** `SPEC-07 §3` Phase-2 `pii_disclosure` Contour A direct single-hop routing (`route_mode == "direct"`, `len(route_hops) == 1`, `route_hops[0].actor == grant.recipient.name`), canonical `seallink-pii-disclosure/1` `fields_sha256` preimage computed from verifier-local `policy.disclosure_fields`, mandatory `policy.trust_root_pin` / `local_executor_name` / `local_executor_key`, separate `issuer_origin_bundle` vs `recipient_origin_bundle`, unconditional `require_runtime_config = true` on contract `config_sha256`, and `verify_owner_command` L2 `sets.devices` binding.
   - **Verified tight:** `SPEC-03 §6` `policy-apply` paired `config-section` ordering `(1)->(4)`, `root-rotate`/`root-cancel` 1008-block delayed override with `0x0b(grant)` live-rotated fallback and unconditional foreign-verifier / `device_proof` rejection.
   - *(Gaps tracked in `H-S5-10`, `H-S5-11`, `H-X-01` (merged from `H-S5-12`).)*

6. **`service-migration` 6-Tuple Watermark + `predecessor_grant_seals[]` Spend Hints (`SPEC-07 §2`, `schemas/invocation.schema.json`, `schemas/manifest.schema.json`):**
   - **Verified tight:** 6-tuple `(holder_name, holder_registration, service_type, label, source_name, source_registration)` monotonic `source_journal_pos` watermark across `SPEC-07 §2.2`, `schemas/invocation.schema.json` (`migration-applied` all 10 required fields), and `schemas/runner-contract.schema.json` (`MigrationAppliedSeed`).
   - **Verified tight:** Execution-credential exclusion (`SPEC-07 §2.1`): ASCII-only lowercasing (blocking Kelvin `U+212A`), colon/ADS ban, Unicode `Cc`/`Cf`/`Zl`/`Zp`/non-ASCII `Zs` ban, iterative trailing dot/space stripping, and `len(segments) == 0` fail-closed rejection.
   - **Verified tight:** `stage` (0 writes) vs `activate` 4-proof order `(a)->(b)->(c)->(d)`, `local_executor_pin` checked first, `migration-accept` strictly signed by `dest_executor.service.receipt_key` binding `fencing_statement_id == object_id(fencing_statement.payload)`, and refusal propagation table.
   - *(Gap tracked in `H-S5-13`.)*

7. **Supply-Chain & Release Gate (`PROFILE-artifact-v1.md`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `schemas/manifest.schema.json`, `schemas/runner-contract.schema.json`, `conformance/schemas/independent-verification.schema.json`):**
   - **Verified tight:** `refs/seallink/trusted-main` ref pinning (`+refs/heads/main:refs/seallink/trusted-main`, rejecting `refs/tags/origin/*` shadow tags, pinning `ALLOWED_SIGNERS`, `implementer-signers`, `requirements-ci.txt`, and gate scripts before executing tag-resident Python).
   - **Verified tight:** Ed25519 prime-order subgroup check (`y < p && P != O && l * P == O`) + strict canonical ASCII signer-file grammar (`0x09`/`0x0a`/`0x20..0x7e`, split strictly on `\n`, no wildcards/`cert-authority`/`ssh-rsa`/certs, cross-key-type alias ban, distinct Go vs Rust principals and extracted `PROTOCOL.sshsig` keys disjoint from `ALLOWED_SIGNERS`).
   - **Verified tight:** All 5 worked mini-golden and attestation payload SHA-256 digests in `CONFORMANCE.md §4.1`, exact `$ref` counts (`56` in `chainview.schema.json`, `17` in `independent-verification.schema.json`), `90/90` refusal codes in `CanonicalNdjsonRow`, `39/39` object-type schema resolutions, and `registry/actions.json` / `service-types.json` / `artifact-schemes.json` schema parity verified mechanically.
   - **Verified tight:** `OPEN-QUESTIONS.md` unresolved normative dependencies cleanly bounded: `OQ-001`..`OQ-004`, `OQ-007` are `post-1.0` with fail-closed fallbacks; `OQ-006` blocks `chain-tested` only; `OQ-010`..`OQ-015` are `decided`; pre-`v1.0.0-rc1` dual-impl gate explicitly tracked (`Blocks: rc1`).
   - **Verified tight:** `PROFILE-artifact-v1.md` Gatekeeper rules (`ActorRegistrationPin`, global longest-prefix matching, `log_tracked`-only absent-notary discharge, global deny-wins, zero pre-refusal `log-head` writes) and Tier-2 SPV (`nc28.0` `CAuxPow::check`, `MTP(min(11, h))`, BIP94 regtest timewarp, signed `int64` `H - 2017` retarget, `compact_to_target` overflow/sign-bit guard, `LegacyFirstUpdateProof` SegWit witness-strip guard).
   - *(Gaps tracked in `H-S5-14`, `H-S5-15`.)*
