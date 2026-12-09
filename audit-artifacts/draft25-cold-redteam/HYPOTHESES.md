# SealLink v1.0.0-draft.25 — Phase-1 Cold Red-Team Hypotheses (Pre-Tools Blind Audit)

## 1. Audit Metadata & Phase-1 Blind-Audit Attestation

- **Target Repository:** `/home/agent/seallink-spec`
- **Target Ref:** `v1.0.0-draft.25`
- **Target Commit:** `93eb5971579f5acc0088fda1f06384f96fe53363`
- **Target Tree:** `a974ab2ebef14acd141e7d84697e9a1edb97a81c`
- **Target Tag Object:** `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548`
- **Audit Branch:** `audit/draft25-cold-redteam-agy`
- **Consolidation Role:** `verifier` (consolidating 6 independent blind Phase-1 reports: `surf1-wire`, `surf2-chain`, `surf3-origin`, `surf4-logs`, `surf5-grants`, `verifier`)
- **Phase-1 Blind-Audit Attestation (Commit #1 — Pre-Tools):** Every hypothesis recorded in this document was derived strictly from the normative specification corpus (`spec/SPEC-00..07`, `profiles/PROFILE-{agent,mail,artifact}-v1.md`, `schemas/*.schema.json`, `registry/*.json`, `conformance/schemas/*.schema.json`, `CONFORMANCE.md`, and `OPEN-QUESTIONS.md`). Zero reference or clean-room code (`tools/`, `cleanroom-impl/`, `conformance/*.py`), zero history/changelogs/decision records (`CHANGELOG.md`, `decisions/`, `git log`, `git diff`, `git show`), zero prior audit branches (`audit/*`), and zero run results (`run_*.json`) were inspected prior to recording Commit #1.

## 2. Consolidation Metrics & Deduplication Map

- **Raw Phase-1 Hypotheses Produced:** 91 (`surf1-wire`: 11, `surf2-chain`: 14, `surf3-origin`: 20, `surf4-logs`: 16, `surf5-grants`: 15, `verifier`: 15)
- **Pure Cross-Surface Overlaps Merged:** 9 raw IDs absorbed into canonical primary IDs (all unique sub-vectors preserved verbatim in `Cross-Surface Convergence & Merged Sub-Vectors` blocks)
- **Canonical Hypotheses Committed:** **82**
  - **BLOCKER:** 8 (`H-S2-01`, `H-S2-02`, `H-S3-01`, `H-S3-02`, `H-S3-03`, `H-S4-01`, `H-S4-02`, `H-S4-03`)
  - **HIGH:** 44
  - **MEDIUM:** 29
  - **LOW:** 1 (`H-S3-20`)

### Merged-Overlap Mapping (9 Absorbed Raw IDs -> Canonical Primary IDs)

| Absorbed Raw ID | Canonical Primary ID | Convergence Basis & Preserved Unique Sub-Vectors |
| :--- | :--- | :--- |
| `H-S1-03` | `H-S5-01` | 4-way convergence on `grant.schema.json:196` `single_use` `seal.vout` (`Vout` vs `SealVout`) |
| `H-S2-04` | `H-S5-01` | 4-way convergence on `single_use` `seal.vout`; preserved `contract.schema.json:106` `Vout` note |
| `H-XM-04` | `H-S5-01` + `H-S5-11` | Part 1 (`single_use` `SealVout` + `migration-fence`) -> `H-S5-01`; Part 2 (`stop_first + count <= 2^32`) -> `H-S5-11` |
| `H-XM-01` | `H-S4-05` | Converged on arbiter/moderator `link.grant` DoS; preserved zero-PoP `link.grant = K_mod/K_arb` & post-emancipation ex-guardian DoS |
| `H-XM-02` | `H-S5-03` + `H-S4-08` | Seams A–B (`admit_and_reserve` Step 5.5 & late Step 10c `leaf.executor`) -> `H-S5-03`; Seam C (`verify_credential` Step 5) -> `H-S4-08` |
| `H-XM-05` | `H-S4-07` | Exact 1-to-1 convergence on `GatekeeperPolicy` `trusted_epoch_anchor` without `log_id` |
| `H-XM-11` | `H-S1-11` | Converged on Step 7b `statement-head` & bare-vs-envelope; preserved open schema enum & `account == "session"` omissions |
| `H-XM-12` | `H-S2-05` | Exact convergence on `SPEC-01 §7 Step 9b.6` omitting `next_cursor.at_height_snapshot.owner_policy` |
| `H-XM-14` | `H-S4-16` | Converged on `SPEC-02 §5.1` vs `SPEC-05` Profile `W` / `operator_min_depth` gaps; preserved `0x03` list omission & depth gap |

### Phase-2 Ownership Matrix (Exact Canonical ID Assignments)

| Phase-2 Owner | Count | Canonical Hypothesis IDs |
| :--- | :-: | :--- |
| `surf1-wire` | 10 | `H-S1-01`, `H-S1-02`, `H-S1-04`, `H-S1-05`, `H-S1-06`, `H-S1-07`, `H-S1-08`, `H-S1-09`, `H-S1-10`, `H-S1-11` |
| `surf2-chain` | 13 | `H-S2-01`, `H-S2-02`, `H-S2-03`, `H-S2-05`, `H-S2-06`, `H-S2-07`, `H-S2-08`, `H-S2-09`, `H-S2-10`, `H-S2-11`, `H-S2-12`, `H-S2-13`, `H-S2-14` |
| `surf3-origin` | 20 | `H-S3-01`, `H-S3-02`, `H-S3-03`, `H-S3-04`, `H-S3-05`, `H-S3-06`, `H-S3-07`, `H-S3-08`, `H-S3-09`, `H-S3-10`, `H-S3-11`, `H-S3-12`, `H-S3-13`, `H-S3-14`, `H-S3-15`, `H-S3-16`, `H-S3-17`, `H-S3-18`, `H-S3-19`, `H-S3-20` |
| `surf4-logs` | 16 | `H-S4-01`, `H-S4-02`, `H-S4-03`, `H-S4-04`, `H-S4-05`, `H-S4-06`, `H-S4-07`, `H-S4-08`, `H-S4-09`, `H-S4-10`, `H-S4-11`, `H-S4-12`, `H-S4-13`, `H-S4-14`, `H-S4-15`, `H-S4-16` |
| `surf5-grants` | 15 | `H-S5-01`, `H-S5-02`, `H-S5-03`, `H-S5-04`, `H-S5-05`, `H-S5-06`, `H-S5-07`, `H-S5-08`, `H-S5-09`, `H-S5-10`, `H-S5-11`, `H-S5-12`, `H-S5-13`, `H-S5-14`, `H-S5-15` |
| `verifier` | 8 | `H-XM-03`, `H-XM-06`, `H-XM-07`, `H-XM-08`, `H-XM-09`, `H-XM-10`, `H-XM-13`, `H-XM-15` |

## 3. Master Summary Table (All 82 Canonical Hypotheses)

| Canonical ID | Surface | Severity | Cross-Referenced / Merged IDs | Phase-2 Owner | 1-Line Summary |
| :--- | :--- | :-: | :--- | :--- | :--- |
| `H-S1-01` | Surface 1 | **HIGH** | — | `surf1-wire` | DeviceThresholdPolicy 16-for-1 Ed25519 (mixed-order+negation) & 2-for-1 P-256 cloning; SPEC-01 vs CONFORMANCE Ed25519 subgroup split |
| `H-S1-02` | Surface 1 | **HIGH** | — | `surf1-wire` | Step 9b.2 Branches (4)/(5) & Card.transports[].transport SSRF/zone-ID bypass (fe80::/fc00::/fd00::, %eth0, localhost:80/path, single-label internal hosts) |
| `H-S1-04` | Surface 1 | **HIGH** | — | `surf1-wire` | SL-WIRE-005 ClauseObject vs name-value (`{"text":"a\nb"}`) syntactic split; ClauseObject ingress & refusal mapping underspecified |
| `H-S1-05` | Surface 1 | **HIGH** | x-ref H-S2-14 (subset dormant pin) | `surf1-wire` | SL-IDEN-003 dormant H_policy misses branch sub-policies/subsets; prose omits signatures.policy & service.receipt_key; nostr.names.<other> loophole |
| `H-S1-06` | Surface 1 | **HIGH** | — | `surf1-wire` | Step 9b.4 top-level vs recursive SignatureSet ambiguity breaks Mode 2c/3 log-fraud rec_b proofs or leaves embedded ticket sigs unchecked |
| `H-S1-07` | Surface 1 | **HIGH** | — | `surf1-wire` | webauthn-fido2 bare expected_hosts http:// downgrade & port split under allow_localhost_fido2; Step 9b.4 vs domain RP/origin/UV ordering trap |
| `H-S1-08` | Surface 1 | **MEDIUM** | — | `surf1-wire` | TransportBindingSubject subject_scope_key lacks URI canonicalization (:443, /, IPv6, scheme case), splitting statement-head anti-rollback |
| `H-S1-09` | Surface 1 | **MEDIUM** | — | `surf1-wire` | clientDataJSON 9007199254740991.5 decimal-vs-float64 split; CBOR -2^64/2^64/Tag3 cross-type duplicates & Tag-6 depth bypass std decoders |
| `H-S1-10` | Surface 1 | **MEDIUM** | — | `surf1-wire` | ipfs:// CIDv1 unbounded LEB128 varint & base32 pad-bit split; bare % Go vs Rust/Py split; LocatorUri denylist/opaque @/# & https?q clash |
| `H-S1-11` | Surface 1 | **MEDIUM** | merged H-XM-11 | `surf1-wire` | Step 7b omits statement-head migration kinds (open schema enum) & session account on receipts/reservations/settlements; bare-vs-envelope precedence gap |
| `H-S2-01` | Surface 2 | **BLOCKER** | — | `surf2-chain` | Non-name seal OP_NAME_* prefix-stripping enables consensus-unspendable / unrevocable seals via CNameScript aliasing |
| `H-S2-02` | Surface 2 | **BLOCKER** | — | `surf2-chain` | Tier-2 SPV unconditional tip-expiry & final_owner_policy checks deadlock historical at_height verification of expired/rotated eternal issuers |
| `H-S2-03` | Surface 2 | **HIGH** | — | `surf2-chain` | Tier-2 SPV missing terminal headers[-1].height >= at_height check allows malicious SPV server to truncate history before at_height |
| `H-S2-05` | Surface 2 | **HIGH** | merged H-XM-12; x-ref H-S5-14 (Part 3) | `surf2-chain` | Tier-2 SPV NameHistoryCursor.at_height_snapshot omitted from page.next_cursor equality contract & SPEC-01 §7 Step 9b.6 branch ban |
| `H-S2-06` | Surface 2 | **HIGH** | — | `surf2-chain` | SIGHASH_ALL transfer into unsupported_script (P2PKH) custody-break timing ambiguity (u_k vs u_{k+1}) + Tier-2 missing unsupported_script breaks stop-at-h_seg |
| `H-S2-07` | Surface 2 | **HIGH** | — | `surf2-chain` | Non-retroactive 16,384 at_height bound causes unbounded post-at_height 0x0b scan DoS in Tier-1 while Tier-2 entries_seen <= 16384 bricks history |
| `H-S2-08` | Surface 2 | **HIGH** | — | `surf2-chain` | 256-block cold spend-scan window omits single_use_1_of_2, turning legitimate >256-block consumptions into irreversible SEAL_SPENT closures |
| `H-S2-09` | Surface 2 | **HIGH** | — | `surf2-chain` | SL-IDEN-004 recent_block_height continuity & retired_before_height gaps (has_baseline==false, same-block K1->K2->K1, non-SIGHASH_ALL {}, P1->P2->P1) |
| `H-S2-10` | Surface 2 | **HIGH** | — | `surf2-chain` | SLNK OP_RETURN & ChainView ambiguities (truncated/non-canonical SLNK, third-party OP_RETURN, 0x20..0x2f loc_type, optional value_sat, empty opreturns, update vs txs) |
| `H-S2-11` | Surface 2 | **MEDIUM** | x-ref H-XM-15 (chainview schema) | `surf2-chain` | ChainView schema-vs-prose gaps (sighash_bytes: [] vacuous all(), confirmed_height+in_mempool, best_header_height<tip_height signedness, expired override, rebracket_tip) |
| `H-S2-12` | Surface 2 | **MEDIUM** | — | `surf2-chain` | Tier-2 SPV consensus/boundary gaps (unseeded regtest headers[0].height>0 fork bypass, unsigned actual_timespan underflow 16x shift, multi-CNameScript, registrar P2WSH) |
| `H-S2-13` | Surface 2 | **MEDIUM** | — | `surf2-chain` | 0x0b on self-funded OP_NAME_FIRSTUPDATE (updates[0]) Tier-1 vs Tier-2 name_input reconstruction split + h_c_le64 signedness pitfall |
| `H-S2-14` | Surface 2 | **MEDIUM** | x-ref H-S1-05, H-S3-20, H-S4-16 | `surf2-chain` | Cross-spec contradictions on superseded historical name values, Witness Profile W (0x03, external P2WSH funding, h_row == h_A), and SL-IDEN-003 subset / either_of_2(2-of-2) |
| `H-S3-01` | Surface 3 | **BLOCKER** | — | `surf3-origin` | Pre-trigger unknown_unspent_spk burn output on B_1 (or unspent childhood 0x0c) permanently bricks State-4 ward emancipation (F-16 vs SL-ORIG-002 / D20-DEC-8) |
| `H-S3-02` | Surface 3 | **BLOCKER** | — | `surf3-origin` | Hostile B_1 exhausts MAX_AUTOMATON_STEPS = 1024 via stray/State-3-locked-out 0x10 flood or overlapping 0x13 flood bypassing F-18, bricking 0x0c recovery/emancipation |
| `H-S3-03` | Surface 3 | **BLOCKER** | — | `surf3-origin` | 16,384-entry (FORK #3) gaps: over-cap B_1 silences 0x10 on rogue 0x13 or escapes cliff, update #16,385 erases valid #16,384 0x10, over-cap target_reg / Step-3 #16,385 self-bricks |
| `H-S3-04` | Surface 3 | **HIGH** | — | `surf3-origin` | Direct prose-vs-table contradiction on pending_recovery + recovery_burned causes permanent active-binding consensus split-brain (B_k vs B_{k+1}) |
| `H-S3-05` | Surface 3 | **HIGH** | — | `surf3-origin` | 1-block bypass of D20-FIX-05 (awaiting_activation 0x10 ban) via Phase-1 Step-3 activation during open pending_rec + missing step3_u_idx in Phase 1 & Phase 4b |
| `H-S3-06` | Surface 3 | **HIGH** | — | `surf3-origin` | Unspecified open-gap (h_13 + D, h_act) alien link.origin automaton semantics enable taint laundering via chained 0x13 (B_2->B_3), unauthorized 0x10 veto traps, or 0x0c bricking |
| `H-S3-07` | Surface 3 | **HIGH** | x-ref H-S5-03, H-S4-08 (pre-auth journal) | `surf3-origin` | Catch-22 between SPEC-06 §6 zero-pre-auth journal mutation and SPEC-04 §3.3–§3.4 Pass-1 guardian_slot SEAL_SPENT / SUBJECT_ENDED persistence |
| `H-S3-08` | Surface 3 | **HIGH** | — | `surf3-origin` | Direct normative contradiction on superseded B_1 first_error_height >= cutoff (SPEC-04 §6.1(4) vs §6(2)) + unspecified 0x15..0x1f handling on b2_reg |
| `H-S3-09` | Surface 3 | **HIGH** | — | `surf3-origin` | Premature Revision-1 0x0d->0x0e (h_app < h_origin) bypasses post-origin challenger delay & valid_from_height; pre-h_bind capacity/1 dropped by [h_bind, eval_h] loop |
| `H-S3-10` | Surface 3 | **HIGH** | — | `surf3-origin` | gpol.pks guardian key-disjointness (D25-FIX-10) omitted in 3 specs (SPEC-01, SPEC-06, PROFILE-agent-v1) & Pass-1/Pass-2 circularity on hashed link.grant = {"p": H} |
| `H-S3-11` | Surface 3 | **HIGH** | — | `surf3-origin` | 0x13 Check (iii) omits [h_offer, h_13] script invariance on B_2, letting retired B_2 keys pass consent checks, trigger b2_reg truncation DoS, & cause 35,000-block split-brain |
| `H-S3-12` | Surface 3 | **HIGH** | — | `surf3-origin` | Durable closure defects: invocation.schema allows mutable guardian_slot.slot & omits required observed_height; F-37 RBF spend_txid split-brain; missing at_height closure scoping |
| `H-S3-13` | Surface 3 | **MEDIUM** | — | `surf3-origin` | 0x0c binding_id (lacking prev_recovery_outpoint/nonce) & 0x13 cand_id replay after 0x10 cancel cause prose-vs-table split-brain (permanent H blacklist vs [h_start, h_start+D)) |
| `H-S3-14` | Surface 3 | **MEDIUM** | — | `surf3-origin` | Guardian link.grant rotation / A->B->A rollback prescribes 3 conflicting refusal codes (GUARDIAN_INACTIVE, WIRE_SIGNATURE, NAME_ROLE_CHANGED) & omits durable closure |
| `H-S3-15` | Surface 3 | **MEDIUM** | — | `surf3-origin` | Missing operator_min_depth reorg guards on 0x10 cancel, 0x0f roster effectiveness, 0x13 Step-3 activation, and State-4 handover enable 1-block reorg double-state admission |
| `H-S3-16` | Surface 3 | **MEDIUM** | x-ref H-XM-08 (incoming guardian assent) | `surf3-origin` | Slot/roster gaps: unspecified 0x0f retain_vacant pre-eff_h spend, missing seallink-guardian/1 / initial_guardian_disclosures preimage classification, & assent eval height |
| `H-S3-17` | Surface 3 | **MEDIUM** | — | `surf3-origin` | 0x0c Path-2 emancipation H_self ambiguity (firstupdate_self_funded FIRSTUPDATE vs explicit NAME_UPDATE) & post-maturity 0x13 B_2.owner_policy binding trap |
| `H-S3-18` | Surface 3 | **MEDIUM** | — | `surf3-origin` | Recursive origin nesting limit (<= 8 distinct origin_ids) conflates per-branch stack with global set, risking false cycle refusal on diamond DAGs & 8-guardian wards |
| `H-S3-19` | Surface 3 | **MEDIUM** | x-ref H-XM-15 (adult majority_commitment) | `surf3-origin` | Undefined live-tip eval_t for calendar-term guardians on agent wards & sub-majority human terms, underspecified untrusted-certifier mode, & adult majority_commitment schema gap |
| `H-S3-20` | Surface 3 | **LOW** | x-ref H-S2-14 (either_of_2 2-of-2) | `surf3-origin` | Unencodable either_of_2(guardian_seal_pk, disposer_pk) under Step 9b.6 when disposer_pk is 2-of-2 BranchKeySpec & guardian_seal_pk is BranchKeySpec + missing revision == prev+1 |
| `H-S4-01` | Surface 4 | **BLOCKER** | — | `surf4-logs` | Dust 0x14 re-anchoring of same-epoch pre-TEA checkpoints (SPEC-05 §6 Branch i) shifts h_intro/h_anchor, causing unauthenticated false LOG_COMPROMISED & h_origin<=h_anchor bypass |
| `H-S4-02` | Surface 4 | **BLOCKER** | — | `surf4-logs` | Pre-TEA historical epoch Branch (ii) checks only h_item <= h_head without h_item <= h_TEA or TEA-txid walk exclusion, allowing post-TEA L_pre zombie checkpoints |
| `H-S4-03` | Surface 4 | **BLOCKER** | — | `surf4-logs` | Cross-epoch seq reset makes literal seq_intro == seq_a + 1 in Mode 3 absent-slot falsely convict honest handover logs (LOG_COMPROMISED) + rec_b.log_id handover defects |
| `H-S4-04` | Surface 4 | **HIGH** | — | `surf4-logs` | Cold-started poisoned prev_head (max_seq > TEA.seq) bypasses a subsequently-pinned TrustedEpochAnchor (SPEC-05 §6 L158/L177 waives UTXO encounter & RFC 9162 binding) |
| `H-S4-05` | Surface 4 | **HIGH** | merged H-XM-01 | `surf4-logs` | Ward guardian arbiter/moderator disjointness bypass (origin_bundle omission, key rotation, seal-key reuse) + unilateral post-signing verdict/termination DoS via live/ex-guardian link.grant poisoning |
| `H-S4-06` | Surface 4 | **HIGH** | — | `surf4-logs` | Missing 0x0b(role="log_seal") freeze & lineage log_root_height propagation in Mode 2, Mode 3, & Mode 4 genesis enables post-freeze LOG_COMPROMISED destruction of honest pre-h_c logs |
| `H-S4-07` | Surface 4 | **HIGH** | merged H-XM-05 | `surf4-logs` | GatekeeperPolicy schema lacks dependentRequired forcing log_id when trusted_epoch_anchor / heartbeat_max_blocks is set, enabling 0x04/0x09 downgrade & hardened veto bypass |
| `H-S4-08` | Surface 4 | **HIGH** | merged H-XM-02 (Seam C); x-ref H-S3-07, H-S5-03 | `surf4-logs` | Pre-auth FencedJournal mutation & refusal-order inversion in verify_assent Step 7, verify_credential Steps 4–5 (incl. subject live origin), & verify_notary_act Step 2 |
| `H-S4-09` | Surface 4 | **HIGH** | — | `surf4-logs` | Missing (checkpoint.issuer == item.issuer) & checkpoint.role check on log_tracked items enables cross-issuer log hijacking & log_seal HSM / 0x0b(log_seal) bypass |
| `H-S4-10` | Surface 4 | **HIGH** | — | `surf4-logs` | Root L_0 seq == 1 reorg contradicts log_root_height == confirmed_height (SPEC-05 §6 L198 vs L186/L189), causing permanent self-brick or stateful-vs-cold 0x0b split-brain |
| `H-S4-11` | Surface 4 | **HIGH** | — | `surf4-logs` | Unprovable empty-batch (batch_count==0) denials_root tampering & batch_count undercounting; Mode 4 prev_log_outpoint/predecessor parity & multi-hop handover ambiguities |
| `H-S4-12` | Surface 4 | **HIGH** | — | `surf4-logs` | Mode 2/3 rec_b_raw_hex omits lawful-record & raw-hash unchanged-leaf rejection rules enabling false LOG_COMPROMISED + log.schema omits predecessor_log_id/smt_proof conditionals |
| `H-S4-13` | Surface 4 | **MEDIUM** | — | `surf4-logs` | Warm non-terminal predecessor-head persistence trap, non-terminal TEA superfluous-proof target bug, exact-anchor terminal TEA Branch (i) deadlock, & 0x0b rollback persistence ambiguity |
| `H-S4-14` | Surface 4 | **MEDIUM** | — | `surf4-logs` | Single-party detached "both_together"/"issuer_only" termination forgery (SPEC-05 §2.3 L72) & guardian–ward 1-key self-contract loophole (§2.1 L28 static signing_policy scope) |
| `H-S4-15` | Surface 4 | **MEDIUM** | — | `surf4-logs` | Duplicate claim_id in NotaryAct.details.claims[] deny-wins overwrite & single-notary quorum inflation trap + standard-mode post-handover provisional gossip veto blind spot |
| `H-S4-16` | Surface 4 | **MEDIUM** | merged H-XM-14; x-ref H-S2-14 (0x03 Profile W) | `surf4-logs` | Cross-spec Witness Profile W / active-chain / operator_min_depth contradictions (0x01/0x02, 0x03, 0x04/0x05, 0x07, 0x08, 0x09), verify_verdict rules_sha256/journal, & artifact_target_id code |
| `H-S5-01` | Surface 5 | **HIGH** | merged H-S1-03, H-S2-04, H-XM-04 (Part 1) | `surf5-grants` | single_use grant seal (grant.schema.json:196) uses Vout (0xFFFFFFFF) instead of SealVout (0xFFFFFFFE), causing uint32 linkage wrap/panic & migration-fence incompatibility |
| `H-S5-02` | Surface 5 | **HIGH** | x-ref H-XM-03 (Seam C: halt flooding) | `surf5-grants` | Unbounded zero-debit agent/session(op="halt") journal/CAS flooding in verify_bearer_session (session-use uncapped) + reservation-only halt counting flaws |
| `H-S5-03` | Surface 5 | **HIGH** | merged H-XM-02 (Seams A–B); x-ref H-S3-07 (Exploit C) | `surf5-grants` | Pre-grant-auth & pre-leaf.executor journal writes in admit_and_reserve (Step 5.5 before Step 7 issuer auth, Step 7b before 7c, Steps 8–9 closures before Step 10c leaf.executor) |
| `H-S5-04` | Surface 5 | **HIGH** | — | `surf5-grants` | Unauthenticated pre-dest_accept_stmt journal pollution in verify_migration(mode="activate") (Proofs (a)–(c) commit manifest-head/statement-head before Proof (d) auth) |
| `H-S5-05` | Surface 5 | **HIGH** | x-ref H-XM-10 (R8.5 orphan-pool window) | `surf5-grants` | R8.5 per-parent-cap conservation is strongly NP-complete vector bin-packing reachable pre-target-auth at Step 9 (DoS/divergence) & amplifies shared-quota budgets K× over depth-1 |
| `H-S5-06` | Surface 5 | **HIGH** | — | `surf5-grants` | F-31(b) multi-capability bearer-session quota filter silently suppresses cross-action shared budgets, station:/mailbox:/ward: hierarchical scopes, and seallink/count/custom quotas |
| `H-S5-07` | Surface 5 | **HIGH** | — | `surf5-grants` | verify_bearer_session (SPEC-06 §5) omits arguments.config_sha256 == contract.config_sha256 on agent/session, contradicting PROFILE-agent-v1 §6 (F-15B) |
| `H-S5-08` | Surface 5 | **HIGH** | — | `surf5-grants` | FencedJournal continuity & recovery flaws: unverified Pending 1-entry catch-up poisons CAS witness; external_witness.pos > store.pos refusal clash; unchecked boundary; Step 10c single_use cutoff |
| `H-S5-09` | Surface 5 | **HIGH** | x-ref H-XM-15 (opener_auth_seal Seal vs RevocableSeal) | `surf5-grants` | session-state.member_entry_seal omitted from SPEC-06 §6 restart replay & SessionSeed schema (post-restart revocation bypass on member_class sessions) + op="close" spam |
| `H-S5-10` | Surface 5 | **HIGH** | — | `surf5-grants` | Release gate (CONFORMANCE.md §4/§4.1) omits pinning ALLOWED_SIGNERS & verify_rc1_gate.py to refs/seallink/trusted-main on RC tags, leaves repo_commit unanchored, & count==1 contradiction |
| `H-S5-11` | Surface 5 | **MEDIUM** | merged H-XM-04 (Part 2) | `surf5-grants` | delegate.groups[].ranges[].stop_first + count lacks explicit <= 2^32 bound (SPEC-06 §3), enabling uint32 wraparound to vout 0 in R8.6 disjointness & stop-coin lookup |
| `H-S5-12` | Surface 5 | **MEDIUM** | — | `surf5-grants` | mail/read refusal-code clash (INVOKE_CONSTRAINT_FAILED vs QUOTA_EXCEEDED), ambiguous where.max_bytes & missing-folder bypass, + NormalizedResourcePath trailing-slash/backslash not_in bypass |
| `H-S5-13` | Surface 5 | **MEDIUM** | — | `surf5-grants` | service-migration export denylist path normalizer yields empty segments = [] on schema-valid ".", "/", and "   " (out-of-bounds panic or root-path acceptance) |
| `H-S5-14` | Surface 5 | **MEDIUM** | x-ref H-S2-05 (at_height_snapshot), H-XM-09 (federation) | `surf5-grants` | verify_member_entry_proof default record_head=true pre-Merkle write trap; verify_federation_disclosure optional Phase-2 executor.key & static Phase-1 max_screening_cap |
| `H-S5-15` | Surface 5 | **MEDIUM** | — | `surf5-grants` | Clean-room cross-spec divergences: journaled revocable seal SEAL_SPENT vs GRANT_CLOSED, commit_result duplicate-key double-release, depth-2 contract_id/participant, & session-open nonce clash |
| `H-XM-03` | Cross-Surface | **HIGH** | x-ref H-S5-02 (Seam C halt flooding) | `verifier` | Bearer-session fast-to-halt bypasses: verify_bearer_session omits depth-2 notary_mode="required_act" revocation checks & recipient SUBJECT_ENDED / name-transfer re-resolution |
| `H-XM-06` | Cross-Surface | **HIGH** | — | `verifier` | Post-custody-break 0x14 log hijack seam: require_custody_chain optional outside Gatekeeper while 0x14 matches (name, registration) only, undermining D24-FIX-07 h_seg isolation |
| `H-XM-07` | Cross-Surface | **HIGH** | — | `verifier` | migration-fence.predecessor_grant_seals[] lacks spend_txid hints vs SPEC-02 §2.2 256-block cold scan (absent_from_utxo), causing permanent migration lockout or fail-open unconfirmed spend admission |
| `H-XM-08` | Cross-Surface | **MEDIUM** | x-ref H-S3-16 (Gap C eval height) | `verifier` | Unanchored incoming guardian seallink-assent/1 lacks D20-DEC-6 0x01/0x02 anchor & explicit link.grant eval height (retired-key backdating by disposer+arbiter vs routine rotation breakage) |
| `H-XM-09` | Cross-Surface | **MEDIUM** | x-ref H-S5-14 (Part 2 executor.key) | `verifier` | Cross-service grant replay in Phase-1 federated screening (policy.local_executor_name optional in Phase 1; local_executor.key optional in both phases, SPEC-07 §3) |
| `H-XM-10` | Cross-Surface | **MEDIUM** | x-ref H-S5-05 (R8.5 conservation) | `verifier` | Optional-argument quota bypass (seallink/tokens, seallink/cost, seallink/coins, custom quotas omit fail-closed rule when max_tokens/max_cost absent in AgentToolArgs) + R8.5 stricter-window orphan-pool gap |
| `H-XM-13` | Cross-Surface | **MEDIUM** | — | `verifier` | Own-host root-rotate custody deadlock after emergency 0x0b(grant) rotation (F-34 fallback on root-cancel only) + omitted local_host_id fail-open cross-host replay seam (SPEC-03 §3.1, §6(3)) |
| `H-XM-15` | Cross-Surface | **MEDIUM** | x-ref H-S2-11, H-S3-19, H-S5-09 | `verifier` | Global Draft 2020-12 cross-schema hardening gaps (BucketIdStr leading zeros/unbounded, log-head 4096/vout==1/root_log_id, unbounded SingleLine, allowed_product_prefixes/release_floor, chainview, independent-verification) |

---

## 4. Detailed Canonical Hypotheses

## 4.1 Surface 1: Wire, Crypto & Hardware Auth (`surf1-wire` — 10 Canonical Hypotheses)

### `H-S1-01` — Cryptographic Threshold & Key-Uniqueness Collapse in `DeviceThresholdPolicy` via Ed25519 Mixed-Order + Sign-Negation (16-for-1 Key Cloning) and P-256 Negated-Point Pairs (2-for-1 Key Cloning), Plus `SPEC-01` vs `CONFORMANCE.md` Ed25519 Subgroup Divergence

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §4.1 (`SL-WIRE-012`, table rows `p256`, `ed25519`, `ssh-ed25519`, `fido2-es256`, `fido2-eddsa`)
  - `spec/SPEC-01-wire-and-crypto.md` §4.2 (`SL-WIRE-013`, items 1–3) and §7 Steps 9b.3–9b.4 (`WIRE_KEY`, `WIRE_SIGNATURE`)
  - `schemas/common.schema.json` `$defs/P256Pubkey66`, `$defs/Ed25519Pubkey64`, `$defs/DeviceThresholdPolicy`
  - `registry/crypto-algorithms.json` entries `p256`, `ed25519`, `ssh-ed25519`, `fido2-es256`, `fido2-eddsa`
  - Contrast: `spec/SPEC-02-ledger-and-names.md` §3.1 (`SL-LDGR-004`) & `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED` banning `02X`/`03X` negated pairs in secp256k1 `ScriptPolicy`)
  - Cross-spec conflict: `CONFORMANCE.md` §4.1 (line 107, requiring `y < p && P != O && l * P == O` prime-order subgroup for Ed25519 keys)
- **Security Invariant Violated:**
  - `m-of-n` threshold accountability (`SL-WIRE-013`): `m` verifying signatures in `DeviceThresholdPolicy` (`Grant.recipient(mode="group")`) must require `m` cryptographically independent private keys; and deterministic cross-implementation key acceptance (`CONFORMANCE.md §2`).
- **Adversary Preconditions:**
  - For threshold collapse: an adversary participating in an `m-of-n` `Grant.recipient(mode="group")` ceremony (`alg ∈ {"p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa"}`) contributes derived alias public keys alongside a single held private scalar (or tricks a key-collection ceremony that checks only PoP and `uniqueItems` without checking negation/torsion equivalence).
  - For cross-implementation divergence: any valid wire object carrying a mixed-order Ed25519 public key (order `2L`, `4L`, or `8L`) verified by two clean-room implementations.
- **Step-by-Step Exploit Construction:**
  1. **Part A — Ed25519 / `ssh-ed25519` / `fido2-eddsa` 16-for-1 Key Cloning:**
     - Let $a \in [1, L-1]$ be one Ed25519 private scalar with prime-order public key $Q = [a]B$ (`ord(Q) = L`), and let $-Q = [L-a]B$ (identical $y$-coordinate, flipped sign bit `raw[31] ^ 0x80`).
     - Let $\{T_0, \dots, T_7\}$ be the 8 Edwards25519 torsion points ($[8]T_i = O$, orders $1, 2, 4, 8$).
     - Compute the 16 public keys $A_{s, i} = s \cdot Q + T_i$ for $s \in \{+1, -1\}, i \in \{0..7\}$.
     - Every $A_{s, i}$ has order in $\{L, 2L, 4L, 8L\}$: $[8]A_{s, i} = [8](s Q) \neq O$, so **none** is one of the 8 small-order points, and all 16 have distinct canonical compressed 32-byte encodings ($y < 2^{255}-19$, $x \neq 0$).
     - Place up to 16 of these keys (sorted ascending hex) in `Grant.recipient(mode="group").threshold = {"alg": "ed25519", "m": 16, "pks": [...]}` (or `ssh-ed25519` / `fido2-eddsa`). All 16 pass Step 8 (`uniqueItems`) and Step 9b.3 (`WIRE_KEY`).
     - To sign any `seallink-invocation/1` (message $M = \text{digest}$, or 103B `SSHSIG` preimage, or `authenticatorData || SHA256(clientDataJSON)`) for key $A_{s, i}$ using the single scalar $a$:
       1. Sample $r \in [1, L-1]$, compute prime-order $R = [r]B$ (non-small-order, canonical), and $k = \text{SHA512}(R \parallel A_{s,i} \parallel M) \bmod L$.
       2. Repeat (~8 SHA-512 evaluations in expectation; 2 for order-2 torsion, 4 for order-4, 8 for order-8) until $k \equiv 0 \pmod 8$, which forces $[k]T_i = O$.
       3. Compute $S = (r + k \cdot (s \cdot a \bmod L)) \bmod L \in [0, L-1]$.
       4. Exact strict cofactorless verification holds: $[S]B = [r]B + [k](s Q) = R + [k](s Q + T_i) = R + [k]A_{s,i}$, with non-small-order $R$ and $0 \le S < L$.
     - A single private scalar satisfies an entire `16-of-16` threshold! (Even if mixed-order points are banned via `[L]A == O`, $+Q$ and $-Q$ both satisfy `[L](±Q) == O`, leaving 2-for-1 cloning intact unless `y`-coordinates are required pairwise distinct.)
  2. **Part B — P-256 / `fido2-es256` 2-for-1 Negated-Point Cloning:**
     - Let $d \in [1, n-1]$ be one NIST P-256 private scalar with $P = [d]G = (X, Y)$ (`02||X` or `03||X`), and $-P = [n-d]G = (X, p - Y)$ (opposite `02`/`03` prefix, identical 32-byte `X`).
     - Construct `DeviceThresholdPolicy` `{"alg": "p256", "m": 2, "pks": ["02" + X, "03" + X]}`. Both keys are valid compressed NIST P-256 curve points in strictly ascending hex order (`"02..." < "03..."`).
     - Using $d$ for $P$ and $n - d$ for $-P$, sign `digest` with two independent ECDSA nonces, normalizing each $s \le \lfloor n/2 \rfloor$. Both strict low-S signatures verify, collapsing a `2-of-2` threshold (or any `m-of-n` to `ceil(m/2)`-of-`n`) to half the keys.
  3. **Part C — Cross-Spec Subgroup Split:**
     - Submit any wire object containing a mixed-order Ed25519 key $A = Q + T_1$ (order $2L$). An implementation following `SPEC-01 §4.1` (`!is_small_order(A)`) accepts `WIRE_KEY`; an implementation reusing `CONFORMANCE.md §4.1`'s prime-order subgroup check (`P != O && l * P == O`) refuses `WIRE_KEY`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §3.1` & `SPEC-01 §7` Step 9b.6 explicitly ban `02X`/`03X` negated-point pairs in secp256k1 `ScriptPolicy` (`pairwise distinct 32-byte x-coordinates`), proving the spec already considers negated-point aliasing in threshold policies a vulnerability — yet `SPEC-01 §4.2` & Step 9b.4 omit the corresponding checks on `DeviceThresholdPolicy` (`p256`/`fido2-es256` distinct 32-byte x-coordinates; `ed25519`/`ssh-ed25519`/`fido2-eddsa` prime-order subgroup `[L]A == O` AND pairwise-distinct 255-bit y-coordinates).
  - `SPEC-01 §4.1` explicitly requires only non-small-order (`[8]P != O`), diverging from `CONFORMANCE.md §4.1` (`[L]P == O`).
- **Expected Negative Control:**
  - On `bip340` (`ThresholdPolicy`), x-only encoding uniquely pins even-Y so negated-point pairs are syntactically impossible, and secp256k1 has cofactor 1.
  - On secp256k1 `ScriptPolicy`, `{"kind": "multisig", "m": 2, "pks": ["02"+X, "03"+X]}` MUST refuse `CHAIN_SCRIPT_UNSUPPORTED` at Step 9b.6.
  - Once fixed, mixed-order Ed25519 keys should refuse `WIRE_KEY`, and `DeviceThresholdPolicy` containing negated pairs (`02X`/`03X` on P-256; same 255-bit `y` on Ed25519) should refuse `WIRE_SIGNATURE` (or `WIRE_KEY`).

---

### `H-S1-02` — SSRF & IPv6 Zone-ID Bypass in `Card.transports[].address` and `TransportBindingSubject.endpoint` via Branch (4) Opaque `<scheme>:<opaque>` Misclassification, Branch (5) Colon-Free Loopholes, and Unconstrained `Card.transports[].transport` Case

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (line 235, Branches (1)–(5))
  - `registry/locator-schemes.json` `ssrf_protection_rules` (`forbid_ipv6_zone_ids`, `require_ipv6_global_unicast_cidr`, `block_nonpublic_dns_names`, `block_nonpublic_dns_suffixes`, `public_dns_hostname_pattern`)
  - `schemas/card.schema.json` lines 37–49 (`transports[].transport`, `transports[].address`)
  - `schemas/manifest.schema.json` lines 340–350 (`TransportBindingSubject.endpoint`)
- **Security Invariant Violated:**
  - Authoritative sole-SSOT SSRF and IPv6 zone-ID protection (`registry/locator-schemes.json` `apply_ssrf_rules_to_relay_service_and_embedded_urls = true`, `forbid_ipv6_zone_ids = true`, `SPEC-01 §7` Step 9b.2).
- **Adversary Preconditions:**
  - Adversary authors an untrusted `seallink-card/1` (with `transports[]`) or `seallink-statement/1` (`statement_kind = "transport-binding"` with `subject.endpoint`) ingested by a verifier or client that resolves advertised transport endpoints.
- **Step-by-Step Exploit Construction:**
  1. **Vector A — Branch (4) Bare Non-Public IPv6 & IPv6 Zone-ID Bypass (`fe80::`/`fc00::`/`fd00::`/`fec0::`/`ff00::`):**
     - Every ULA (`fc00::/7`), link-local (`fe80::/10`), site-local (`fec0::/10`), and multicast (`ff00::/8`) IPv6 address starts with hex letters `fc`/`fd`/`fe`/`ff`, which satisfy RFC 3986 lowercase scheme syntax `^[a-z][a-z0-9+.-]{1,15}$`!
     - Construct `seallink-statement/1` (`transport-binding`) with `transport = "ssh"` (or `"xmpp"`, `"matrix"`, `"com.example/rpc"`) and:
       - `endpoint = "fe80::dead:beef"` (link-local IPv6, trailing group non-digits), OR
       - `endpoint = "fc00::a"` / `"fd00::1a"` (ULA IPv6), OR
       - `endpoint = "fe80::1%eth0"` / `"fe80::1%25eth0"` (link-local IPv6 with RFC 6874/raw zone ID!).
     - Trace `SPEC-01 §7` Step 9b.2 line 235:
       - Passes printable ASCII `0x21..0x7E`, no `\` or `#`.
       - Skips Branches (1), (2), (3) (no `://`).
       - Enters Branch (4) (colon-bearing without `://`): prefix before first `:` is `"fe80"`/`"fc00"`/`"fd00"` (not in `forbidden_schemes` or authority-requiring schemes); not `magnet:`/`nostr:`; does NOT match `[ipv6]:port` (no brackets); does NOT match `<host>:<digits>` (trailing segment is `beef`/`a`/`1a`/`1%eth0`/`1%25eth0`, NOT `<digits>`!).
       - Falls into `"and otherwise requires strict RFC 3986 opaque <scheme>:<opaque> syntax without @"`: `<scheme> = "fe80"`, `<opaque> = ":dead:beef"` / `":1%25eth0"` (valid RFC 3986 characters, zero `@`) -> **ADMITTED!**
  2. **Vector B — Branch (4) Path/Service-Qualified Internal `host:port/path` & `host:service` Bypass:**
     - Construct `endpoint = "localhost:80/latest/meta-data"`, `"meta.internal:443/v1"`, or `"localhost:ssh"` on `transport = "ssh"` / `"xmpp"` / custom.
     - Fails `[ipv6]:port` and `<host>:<digits>` because `80/latest/meta-data` and `ssh` are not pure `<digits>`.
     - Falls into Branch (4) opaque `<scheme>:<opaque>`: `<scheme> = "localhost"` or `"meta.internal"` (`.` is legal in RFC 3986 scheme `^[a-z][a-z0-9+.-]{1,15}$`!), `<opaque> = "80/latest/meta-data"` -> **ADMITTED!**
  3. **Vector C — Branch (5) Colon-Free/At-Free Single-Label Internal Hosts, Path-Suffixed Private IPs, and Trailing-Dot/Uppercase FQDNs:**
     - Construct `transport = "ssh"` / `"xmpp"` / custom with:
       - `endpoint = "metadata"` (GCP/container metadata shorthand) or `"redis"` / `"kubernetes"` / `"vault"` (single-label internal DNS names — not IP literals, not in `block_nonpublic_dns_names`, no blocked suffix);
       - `endpoint = "169.254.169.254/latest/meta-data"` or `"localhost/admin"` (contains `/`, so fails "bare IP literal" / exact-name match while remaining colon-free, `@`-free, valid RFC 3986 chars);
       - `endpoint = "localhost."`, `"LOCALHOST"`, `"metadata.google.internal."` (trailing dot or uppercase bypasses literal membership/suffix checks unless Branch (5) explicitly normalizes case and strips trailing dots before checking denylists).
  4. **Vector D — `Card.transports[].transport` Uppercase Dispatch Bypass:**
     - In `schemas/card.schema.json:45`, `transports[].transport` is unconstrained `string` (`1..64`, no lowercase pattern). Setting `{"transport": "HTTPS", "address": "fe80::dead:beef"}` or `{"transport": "NOSTR", "address": "localhost:80/ws"}` skips Branches (1) and (2) (which match lowercase `"https"`, `"https-tls-spki"`, `"nostr"`) and lands in Branch (4)/(5).
  5. **Vector E — Branch (3) `ssh://` and Custom `<scheme>://` Percent-Encoded Traversal:**
     - Construct `transport = "ssh"`, `endpoint = "ssh://example.com/%2e%2e/%2e%2e/etc/passwd"`. Unlike `sftp://` and `seallink://` (which forbid `%`) and `ipfs://` (which forbids percent-encoded traversal), Branch (3) permits `%` and only checks literal `.`/`..` segments.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - Branch (4) uses an open RFC 3986 `<scheme>:<opaque>` catch-all for any colon-bearing endpoint that is neither `[ipv6]:port` nor `<host>:<digits>`, overlooking that RFC 3986 schemes match both IPv6 hex prefixes (`fc..ff`) and multi-label hostnames (`meta.internal`, `localhost`) followed by `:port/path` or `:service`.
  - Branch (5) does not enforce `<public-host>` or reject `/` or normalize trailing `.`/uppercase on colon-free/at-free endpoints, and `schemas/card.schema.json` does not restrict `transports[].transport` to lowercase.
- **Expected Negative Control:**
  - `endpoint = "127.0.0.1:22"`, `"[::1]:22"`, `"localhost:5222"`, `"https:127.0.0.1"`, `"https://fe80::1"` (invalid), `"https://[fe80::1]"` MUST all refuse `WIRE_STRING` at Step 9b.2.

---

### `H-S1-04` — `SL-WIRE-005` Syntactic Ambiguity Between Untyped `ClauseObject` and `name-value` (`{"text":"a\nb"}`) Causes Clean-Room JCS Consensus Split; `ClauseObject` Wire-Ingress & Refusal Mapping Underspecified

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §1 (`SL-WIRE-005`, line 21) and §7 Steps 1–6 (lines 201–213)
  - `schemas/name-value.schema.json` lines 7 & 25–76 (`"additionalProperties": true`)
  - `schemas/contract.schema.json` lines 23–33 (`ClauseObject`)
  - `spec/SPEC-03-identity-and-custody.md` §1.1–§1.2 (`SL-IDEN-002`, `SL-IDEN-004` superseded historical owner-authored values `D20-DEC-5`)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.1(3) (line 36, `disclosed_clauses` validation)
  - `registry/object-types.json` (`ClauseObject` unregistered)
- **Security Invariant Violated:**
  - Single unambiguous Restricted JCS wire grammar (`SL-WIRE-005`, `SL-WIRE-006`) and deterministic cross-implementation consensus (`CONFORMANCE.md §2`).
- **Adversary Preconditions:**
  - An actor writes an owner-authored (`SIGHASH_ALL`) Namecoin `OP_NAME_UPDATE` with a `<= 520`-byte JSON value such as `{"text":"line1\nline2"}` (either as the current tip update or as a superseded historical update).
  - Separately, a contract author commits a malformed or non-canonical `ClauseObject` into `contract.clause_commitments[i]` for `i ∈ machine_clause_indices[]`.
- **Step-by-Step Exploit Construction:**
  1. **Part A — `name-value` vs `ClauseObject` Split:**
     - `SL-WIRE-005` states two rules back-to-back:
       - Rule A: `standalone untyped ClauseObject (text ONLY, when neither "type" nor "payload" is present and keys are a subset of {"text", "title", "machine_terms"}; ClauseObject carries no terms_text member)` permits `\n` in `text`.
       - Rule B: `All other untyped objects (including name-value objects, which lack a root type) have NO \n exception.`
     - Construct an owner-authored Namecoin name value: `{"text":"hello\nworld"}` (22 bytes `<= 520` B) or `{"text":"a\nb","title":"bio"}`.
     - Notice:
       1. It has neither `"type"` nor `"payload"`, AND its keys are a subset of `{"text", "title", "machine_terms"}`.
       2. `schemas/name-value.schema.json` has `"additionalProperties": true` with **no** `\n` prohibition on unknown top-level members!
       3. Superseded historical owner-authored values (`SPEC-03 §1.2`, `D20-DEC-5`) run ONLY `<= 520` B + Restricted JCS Steps 1–5 (skipping `name-value.schema.json` entirely!).
     - A clean-room Go/Rust implementation with a single context-free `parse_jcs(raw_bytes)` implementing `SPEC-01 §7` Steps 1–5 classifies `{"text":"hello\nworld"}` via Rule A and **ACCEPTS** it as a valid empty-authority name value (and valid historical update!). An implementation passing an undocumented `allow_clause_lf = false` flag inside `resolve_name` **REFUSES** `NAME_VALUE_INVALID` (poisoning live resolution and every grant/credential/manifest under that name!).
  2. **Part B — `ClauseObject` Ingress Pipeline & Refusal Code Ambiguity in `SPEC-05 §2.1(3)`:**
     - `ClauseObject` is untyped (cannot enter `SPEC-01 §7` Step 6 without failing `WIRE_TYPE`) and is omitted from `registry/object-types.json` (no per-type `max_bytes`, inheriting the `1 MiB` global ceiling even though `seallink-contract/1` is `64 KiB`, and `ConstraintPredicate.in`/`not_in` uses unbounded `SingleLine`).
     - If a contract commits `clause_commitments[0] = H_tag("seallink-clause/1", salt || raw_bytes)` where `raw_bytes` has non-canonical whitespace, duplicate keys (`{"machine_terms":{...},"machine_terms":{...}}`), unsorted `where.in` array `["b","a"]`, or duplicate capability quota tuples:
       - `SPEC-05 §2.1(3)` does not explicitly mandate running Steps 1–5 JCS validation on disclosed raw bytes (a clean-room parser deserializing JSON without Steps 1–5 could accept duplicate keys with Go/Rust/Python first-vs-last-key divergence!).
       - Even when validated, `SPEC-05 §2.1(3)` specifies `CONTRACT_TERMS_MISMATCH` for duplicate quota tuples in `ClauseObject.machine_terms`, conflicting with `SPEC-01 §7` Step 9b.5 (`WIRE_CONSTRAINT`), and leaves the refusal code for invalid `ClauseObject` schema/predicates unspecified (`WIRE_MEMBER`/`WIRE_CONSTRAINT` vs `CONTRACT_TERMS_MISMATCH`).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SL-WIRE-005` uses a purely syntactic key-subset heuristic to recognize untyped `ClauseObject`, which overlaps with `name-value.schema.json`'s `"additionalProperties": true`, while `SPEC-01 §7` defines no context flag separating `ClauseObject` parsing from `name-value` parsing.
- **Expected Negative Control:**
  - A `name-value` `{"link":{"grant":"<64hex>"},"text":"a\nb"}` has key `"link"` outside `{"text","title","machine_terms"}`, so both implementations deterministically refuse `WIRE_STRING` / `NAME_VALUE_INVALID`.
  - A standalone `ClauseObject` `{"text":"line1\nline2","title":"Clause 1"}` MUST pass JCS Steps 1–5.

---

### `H-S1-05` — `SL-IDEN-003` Key-Role Disjointness Gaps: Dormant `H_policy(owner_policy, m')` Bypassed by Branch Sub-Policies & Proper Subsets, `signatures.policy` Expansion Omitted in Prose, `nostr.names.<other>` Explicit Key-Reuse Loophole, and Unchecked `manifest.service.receipt_key`

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-00-architecture.md` §2 (`SL-ARCH-006`: Strict Key-Role Separation)
  - `spec/SPEC-03-identity-and-custody.md` §1.1 (`SL-IDEN-002`, line 23) & §1.2 (`SL-IDEN-003`, lines 36 & 43)
  - `spec/SPEC-02-ledger-and-names.md` §3.2 (line 138)
  - `schemas/name-value.schema.json` lines 47–75 (`nostr.names`, `nostr.relays`)
  - `schemas/manifest.schema.json` lines 24–42 (`service.receipt_key`) & lines 422–697 (`Statement.payload.issuer: NamePin`, omitting `role_policy`)
  - `registry/key-roles.json` lines 228–237 (`role = "receipt"`, `forbidden_operations: ["seallink-grant/1", "wallet_spends"]`)
- **Security Invariant Violated:**
  - Strict Key-Role Separation (`SL-ARCH-006`) and on-chain/manifest key-disjointness (`SL-IDEN-003`).
- **Adversary Preconditions:**
  - A misconfigured wallet, compromised signer, or malicious actor publishes a Namecoin name value and/or `seallink-manifest/1` that aliases cold on-chain `owner_policy` keys or authoritative `link.*` role keys across forbidden roles.
- **Step-by-Step Exploit Construction:**
  1. **Gap A — Dormant `H_policy(owner_policy, m')` Bypass via Proper Subsets & Branch Sub-Policies:**
     - Let `owner_policy` be EITHER a `2-of-3` multisig `[P1, P2, P3]` (x-coords `[x1, x2, x3]`) OR a branch policy `arbiter_or_both(a=P1, b=P2, arbiter={m:2, pks:[P3, P4, P5]})`.
     - Publish dormant `link.cred = {"p": H}` where `H = SHA256(JCS({"m": 2, "pks": sorted([x1, x2])}))` (2 of the 3 multisig keys, or literally the `a+b` branch of `arbiter_or_both`!) — OR on a single-key `owner_policy = key(P1)` with `link.grant = K_G`, publish dormant `link.cred = {"p": SHA256(JCS({"m": 1, "pks": sorted([x(P1), K_G])}))}`.
     - `SL-IDEN-003` checks ONLY `SHA256(JCS({"m": 1, "pks": [k]}))` (size 1) and `H_policy(owner_policy, m') = SHA256(JCS({"m": m', "pks": op_xs}))` (exact full list `len(op_xs)`). Neither matches the branch sub-policy `[x1, x2]` nor `[x(P1), K_G]` -> `resolve_name` **ADMITS**!
  2. **Gap B — `signatures.policy` Preimage Expansion Omitted from `SL-IDEN-003` Prose:**
     - Let `owner_policy = {"kind": "key", "pk": "02" + X}`, and publish `link.grant = {"p": H}` where `H = SHA256(JCS({"m": 1, "pks": sorted([X, K_dummy])}))`, omitting `manifest.role_policies`.
     - `resolve_name` passes (dormant check does not match a 2-key policy).
     - Now sign a `seallink-statement/1` (e.g., `transport-binding`, `root-rotate`, `root-cancel`), `seallink-assent/1`, or `seallink-termination/1` with `signatures.policy = {"m": 1, "pks": sorted([X, K_dummy])}` and `sigs = [{"pk": X, "sig": <BIP-340 sig by cold owner_policy key X>}]`.
     - Because those objects carry `issuer: NamePin` (NOT `RoleIssuerPin` with `issuer.role_policy`) and `SPEC-03 §1.2` line 43 only specifies expanding `{"p":...}` via `role_policies` or `issuer.role_policy` (omitting `signatures.policy` and `contract.parties[].signing_policy`), a clean-room verifier checking `SHA256(JCS(signatures.policy)) == H` without feeding `signatures.policy` back into `SL-IDEN-003` **ACCEPTS** an off-chain BIP-340 signature produced by the cold on-chain ECDSA `owner_policy` key!
  3. **Gap C — `nostr.names.<other>` Explicit Key-Reuse Loophole:**
     - Publish `{"link":{"grant": K_G},"nostr":{"names":{"_": K_N, "alice": K_G, "owner": X_OWNER}}}` where `K_G` is `link.grant` and `X_OWNER` is the x-coordinate of `owner_policy`.
     - Both `K_G` and `X_OWNER` are valid on-curve secp256k1 x-only keys, satisfying `FORK #7`. Because `SPEC-03 §1.2` line 43 explicitly instructs verifiers to check `nostr` disjointness on `names._ strictly — never arbitrary names.<other>!`, verifiers **MUST ADMIT** this name value even though `alice@` / `owner@` in NIP-05 directly aliases authoritative `link.grant` and `owner_policy` keys into the Nostr messaging namespace (violating `SL-ARCH-006`).
  4. **Gap D — `manifest.service.receipt_key` Omitted from `SL-IDEN-003`:**
     - Publish a service's `seallink-manifest/1` with `service.receipt_key == X_OWNER` (or `== link.grant` / `link.cred`). Even though `service.receipt_key` is unhidden in the manifest and `registry/key-roles.json` forbids `receipt` keys from `seallink-grant/1` and `wallet_spends`, `SL-IDEN-003` never checks `service.receipt_key` (or `providers[].transport_key`) for disjointness against `owner_policy` / `link.*` / `nostr` / `AuthEntry` / `DeviceEntry`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SL-IDEN-003` enumerated only full-`op_xs` `H_policy` (missing branch sub-policies of `either_of_2`/`both_of_2`/`arbiter_or_both`), enumerated only `role_policies`/`issuer.role_policy` for preimage expansion (missing `signatures.policy` / `signing_policy`), explicitly excluded `nostr.names.<other>`, and omitted `manifest.service.receipt_key`.
- **Expected Negative Control:**
  - `{"link":{"grant":{"p": SHA256(JCS({"m":2,"pks":sorted([x1,x2])}))}}}` under a 2-key `owner_policy` `[P1, P2]` MUST refuse `NAME_VALUE_INVALID`.
  - `{"link":{"grant": K_G},"nostr":{"names":{"_": K_G}}}` MUST refuse `NAME_VALUE_INVALID`.
  - `seallink-grant/1` carrying `issuer.role_policy = {"m":1,"pks":sorted([X, K_dummy])}` MUST refuse `NAME_VALUE_INVALID`.

---

### `H-S1-06` — `SPEC-01 §7` Step 9b.4 Embedded vs Top-Level `SignatureSet` Verification Ambiguity Breaks Mode 2c/3 `seallink-log-fraud/1` Proofs (or Leaves Embedded `seallink-ticket/1` Signatures Unchecked at Wire Ingress)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.4 (lines 244–246)
  - `spec/SPEC-05-contracts-and-credentials.md` §6(4) Modes 2c & 3 (lines 209, 211, 217–218)
  - `schemas/log.schema.json` `$defs/LogFraudProof` (embedding signed `cp_a`, `cp_b`, `revocation`, `rec_a`, `rec_b`, `cp_prev`, `cp_next`, `predecessor_chain[].checkpoint`)
  - `schemas/profile-artifact.schema.json` `$defs/ArtifactTicket` (embedding signed `release`, `notary_act`, `checkpoint`, `head_checkpoint`)
- **Security Invariant Violated:**
  - Public verifiability of transparency-log fraud proofs (`SL-CONT-012`) and deterministic wire-pipeline refusal behavior (`SL-WIRE-018`, `CONFORMANCE.md §2`).
- **Adversary Preconditions:**
  - **Scenario 1 (Fraud-Proof Immunity):** A dishonest `0x14` log operator commits a schema-valid `LogStateRecord` (`rec_b`) into `cp_b.denials_root` with either (a) a forged/invalid BIP-340 signature in `rec_b.signatures.sigs[0].sig`, OR (b) an unsorted `rec_b.signatures.policy.pks[]` / `m > len(pks)` (note: `rec_b` still passes Step 8 closed JSON Schema!). An honest watcher submits a `seallink-log-fraud/1` Mode 2c or Mode 3 proof embedding `rec_b` (as structured JSON, explicitly permitted by `SPEC-05 §6(4)` alongside `rec_b_raw_hex`).
  - **Scenario 2 (Wire-Ingress Bypass):** An adversary submits a `seallink-ticket/1` with a tampered signature on an embedded `release` or `notary_act` to a standalone Core Wire Library (`CONFORMANCE.md §1`).
- **Step-by-Step Exploit Construction:**
  1. Read `SPEC-01 §7` Step 9b.4 verbatim:
     - Bullet 1: `"Every embedded ThresholdPolicy and DeviceThresholdPolicy across the document MUST satisfy 1 <= m <= len(pks) <= 32 and strictly ascending pks[] (WIRE_SIGNATURE)."`
     - Bullet 2: `"For any signed envelope (signatures or guardian_approvals), enforce strictly ascending sigs[].pk / guardian_approvals[].slot, ... and verify cryptographic self-consistency of every signature ... (SL-WIRE-013 -> WIRE_SIGNATURE)."`
  2. Construct a valid Mode 3 `seallink-log-fraud/1` proof where `cp_b` (`seq == 1`) commits in `denials_root` to a structured `rec_b` (`LogRevocation`) whose BIP-340 signature `rec_b.signatures.sigs[0].sig` is forged (`00..00`), OR whose `rec_b.signatures.policy` has `m = 2, len(pks) = 1`.
  3. Run `verify_log_fraud`, which invokes `SPEC-01 §7` wire validation on the `seallink-log-fraud/1` document:
     - **Bullet 1 unconditionally fails `WIRE_SIGNATURE`** if `rec_b` has `m > len(pks)` or unsorted `pks[]` — blocking structured `rec_b` fraud conviction (forcing reliance on `rec_b_raw_hex`).
     - **Bullet 2 Catch-22:** If a clean-room Go/Rust wire library interprets `"For any signed envelope"` recursively across nested objects inside `seallink-log-fraud/1` and `seallink-ticket/1`, then **EVERY Mode 2c/3 fraud proof proving a forged `rec_b` signature refuses `WIRE_SIGNATURE` instead of persisting `LOG_COMPROMISED`!**
     - Conversely, if a clean-room library interprets Bullet 2 as **top-level only** (only when the root object has `"signatures"` or `"guardian_approvals"`), then standalone Core Wire validation of `seallink-ticket/1` silently **ACCEPTS** invalid signatures on embedded `release`, `notary_act`, and `checkpoint` envelopes!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-01 §7` Step 9b.4 explicitly specifies whole-document recursion for `ThresholdPolicy` (Bullet 1) without specifying whether Bullet 2 (`signatures` / `guardian_approvals` verification) is top-level only, recursive on `seallink-ticket/1` only, or exempt on `seallink-log-fraud/1`'s accused fields (`rec_b`, `cp_next`).
- **Expected Negative Control:**
  - A top-level `seallink-grant/1` or `seallink-log-revocation/1` with tampered `signatures.sigs[0].sig` MUST ALWAYS refuse `WIRE_SIGNATURE` at Step 9b.4.
  - A Mode 3 `seallink-log-fraud/1` using `rec_b_raw_hex` containing the hex bytes of a forged `rec_b` bypasses Step 9b.4 (it is an opaque hex string) and MUST convict `LOG_COMPROMISED`.

---

### `H-S1-07` — `webauthn-fido2` Origin/Port/Scheme Binding Ambiguities: Bare `expected_hosts` (`localhost` / `localhost:port`) Cross-Scheme HTTP Downgrade & Default-Port Split Under `allow_localhost_fido2`, Plus Step 9b.4 vs Domain Verification Ordering Trap

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §4.1 (`webauthn-fido2` Rules 1 & 3(b), lines 74 & 93)
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.4 (line 246)
  - `spec/SPEC-03-identity-and-custody.md` §5 Steps (1)–(8) (lines 179–186) & §6 Steps (1)–(11) & `policy-apply` (lines 202–205)
- **Security Invariant Violated:**
  - Strict WebAuthn origin/scheme/port binding preventing cross-origin/cross-scheme assertion replay (`SL-WIRE-012`, `D25-FIX-13 / B05`), and deterministic refusal-code ordering (`SL-WIRE-018`).
- **Adversary Preconditions:**
  - `webauthn-fido2` optional module enabled.
  - For Sub-exploit A: `allow_localhost_fido2 = true` with bare `expected_hosts` (`["localhost:8443"]` or default `{"localhost"}`) or bare `service_id = "localhost:8443"` / `"localhost"`.
  - For Sub-exploit B: Clean-room Go/Rust implementation integrating `SPEC-01 §7` Step 9b.4 with domain verifiers (`verify_owner_command`, `verify_statement`, `admit_and_reserve`, `verify_session_open`, `verify_auth_challenge`).
- **Step-by-Step Exploit Construction:**
  1. **Sub-exploit A — Bare `expected_hosts` / `service_id` Cross-Scheme `http://` Downgrade & Static-Tuple Port Split:**
     - Configure a local-dev or hybrid verifier with `allow_localhost_fido2 = true`, `expected_rp_id = "localhost"`, and `expected_hosts = ["localhost:8443"]` (or `service_id = "localhost:8443"` on `auth-challenge`).
     - Per `SPEC-01 §4.1` Rule 3(b): `"(scheme, <ascii-host>, effective_port) MUST match at least one expected_hosts entry on exact (host, effective_port) — and exact scheme whenever the entry carries a scheme"`.
     - Because `"localhost:8443"` carries **no scheme**, an assertion signed from cleartext **`http://localhost:8443`** matches `(host="localhost", effective_port=8443)` identically to `https://localhost:8443` — allowing cleartext HTTP origin downgrade!
     - Now omit `expected_hosts` so Rule 3(b)(iii) defaults it to `{"localhost"}` (bare host, no scheme, no port). A clean-room implementation that normalizes `expected_hosts` entries into static `(scheme_opt, host, port)` tuples at initialization parses bare `"localhost"` as `(None, "localhost", 443)` and **REFUSES** `http://localhost` (effective port `80 != 443`), while an implementation resolving default port dynamically from `clientData.origin.scheme` **ACCEPTS** `http://localhost` (port `80 == 80`) — direct clean-room divergence!
     - Additionally, when `allow_localhost_fido2 = false` (production!), `SPEC-01 §4.1` Rule 3(b) still permits **`https://localhost[:port]`** (only gating `http://localhost`, not `https://localhost`) whenever `rp_id == "localhost"` (e.g., `auth-challenge` with unconfigured `expected_rp_id` and `service_id = "https://localhost"` or `"localhost"`).
  2. **Sub-exploit B — Wire Step 9b.4 vs Domain `expected_rp_id` / `expected_hosts` / `UV` Ordering Trap:**
     - `SPEC-01 §7` Step 9b.4 mandates verifying `webauthn-fido2` signatures inside the wire pipeline, which executes at **Step (1)** of every domain verifier (`verify_auth_challenge`, `verify_auth_upgrade`, `verify_owner_command`, `admit_and_reserve`, `verify_session_open`, `verify_statement`).
     - Yet `SPEC-01 §4.1` Rules 1 & 3(b) mandate that `expected_rp_id` MUST NOT be unconfigured (defaulting `expected_hosts = {expected_rp_id}` and refusing `WIRE_SIGNATURE` if unconfigured) on `owner-command`/`statement`/`invocation`/`session-open`, while `SPEC-03 §5` Step (8) derives `expected_hosts` from `service_id` and checks `expected_rp_id` **AFTER** Steps (2)–(7) (`CHAIN_MISMATCH`, `CHAIN_CLOCK_ERROR`, `JOURNAL_LOST`, `AUTH_CHALLENGE_INVALID`, `AUTH_KEY_UNPINNED`, `AUTH_CHALLENGE_EXPIRED`)!
     - A clean-room implementer faces a dangerous split:
       - Enforcing `expected_rp_id` / `expected_hosts` inside Step 9b.4 violates Steps (2)–(7) refusal precedence on `auth-challenge`, `auth-upgrade`, `owner-command`, and `invocation` (returning `WIRE_SIGNATURE` instead of `CHAIN_MISMATCH` / `AUTH_CHALLENGE_INVALID` / `AUTH_CHALLENGE_EXPIRED` / `DEVICE_UNAUTHORIZED`).
       - Conversely, omitting `expected_rp_id` / `expected_hosts` / `UV` inside Step 9b.4 and assuming Step (1) already authenticated `signatures` (without explicitly re-running FIDO2 `rp_id`, `expected_hosts`, and `entry.presence == "uv"` verification in the domain layer!) yields a **complete WebAuthn sibling-subdomain, cross-port, cross-RP, and UV-downgrade bypass**!
  3. **Sub-exploit C — `policy-apply` Paired `config-section` FIDO2 Parameter Propagation:**
     - In `SPEC-03 §6` (line 205), `verify_owner_command(command="policy-apply")` invokes nested verification of a paired L2 `seallink-statement/1` (`config-section`), which may itself be `fido2-es256`/`fido2-eddsa` signed. The spec does not explicitly state that `expected_rp_id`, `expected_hosts`, `allowed_origins`, and `allow_localhost_fido2` passed to `verify_owner_command` MUST be forwarded verbatim to the nested `verify_statement(config_stmt)` call.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-01 §4.1` Rule 3(b) allows scheme-less `host` / `host:port` entries in `expected_hosts` alongside conditional `http://localhost`, and neither `SPEC-01 §4.1` nor `SPEC-01 §7` explicitly partitions "Step 9b.4 wire self-consistency (syntax, `rpIdHash == SHA256(policy.rp_id)`, `UP=1`, `AT=0`, CBOR, I-JSON, `origin` matches `policy.rp_id`, raw crypto)" from "Domain binding (`expected_rp_id`, `expected_hosts`, `UV` against enrolled `entry.presence`)".
- **Expected Negative Control:**
  - `clientData.origin = "http://example.com"` or `"http://evil.localhost"` MUST ALWAYS refuse `WIRE_SIGNATURE` regardless of `allow_localhost_fido2`.
  - `service_id = "evil.other.com/login"` or `"app.example.com/login"` with `expected_hosts = None` MUST ALWAYS refuse `AUTH_CHALLENGE_INVALID`.

---

### `H-S1-08` — `TransportBindingSubject` `subject_scope_key` Lacks Endpoint Canonicalization (Default Port `:443`, Trailing `/`, IPv6 Compression, Scheme Case), Enabling `statement-head` Anti-Rollback Partition Splitting

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §3.1 (lines 93–95 & 102–111: `subject_scope_key`, `statement-head` anti-rollback, `transport-binding` device ceiling `>= 1`)
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (lines 235–236: `HttpsUri`, `RelayUri`, Branch (1)/(2)/(3) scheme case-normalization)
  - `schemas/manifest.schema.json` `$defs/TransportBindingSubject` (lines 340–421)
- **Security Invariant Violated:**
  - Monotonic `statement-head` anti-rollback and cross-class (`role` > `device`) overwrite protection (`SPEC-03 §3.1`, `D20-DEC-9`, `D24-FIX-12 / F-30`).
- **Adversary Preconditions:**
  - An actor has published a `transport-binding` `seallink-statement/1` at `seq = 10` (e.g., `transport = "https-tls-spki"`, `endpoint = "https://mail.example.com"`, pinning legitimate `key_hex = H_good`), recorded in the verifier's `FencedJournal` `statement-head`.
  - Adversary controls either (a) a compromised local `ceiling = 1` device key (for local/own verifier), OR (b) an older/stale unexpired `link.grant`-signed `transport-binding` statement issued under an equivalent URI spelling before key rotation (for any foreign verifier).
- **Step-by-Step Exploit Construction:**
  1. The legitimate statement computes:
     `scope_key_1 = SHA256(JCS({"scope":{"endpoint":"https://mail.example.com","transport":"https-tls-spki"},"statement_kind":"transport-binding"}))` -> watermark `seq = 10`.
  2. The adversary signs (or replays) a `transport-binding` statement at `seq = 1` binding a rogue `key_hex = H_evil` using any syntactically distinct, network-equivalent `endpoint` accepted by `SPEC-01 §7` Step 9b.2:
     - Default port explicit: `"https://mail.example.com:443"`
     - Trailing slash: `"https://mail.example.com/"` or `"https://mail.example.com:443/"`
     - IPv6 uncompressed/uppercase form: `"https://[2606:4700:4700:0:0:0:0:1111]"` vs `"https://[2606:4700:4700::1111]"` vs `"https://[2606:4700:4700::1111]:443"`
     - Uppercase scheme (if Branch (1)/(3)'s `"case-normalized before dispatch"` normalizes before `HttpsUri` regex matching): `"HTTPS://mail.example.com"`
  3. Because `SPEC-03 §3.1` hashes `s.endpoint` verbatim into `subject_scope_key`, `scope_key_2 != scope_key_1`.
  4. The verifier finds NO prior `statement-head` for `scope_key_2`, so `seq = 1` **bypasses `MANIFEST_ROLLBACK`** completely and is admitted as a fresh authoritative binding for the exact same TLS host:port!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-01 §7` Step 9b.2 validates `HttpsUri`/`RelayUri`/transport endpoints without enforcing canonical URI normalization (forbidding redundant `:443`, trailing `/` on empty path, non-RFC-5952 IPv6 forms, or clearly rejecting uppercase schemes prior to dispatch), and `SPEC-03 §3.1` feeds raw `s.endpoint` directly into `subject_scope_key`.
- **Expected Negative Control:**
  - Replaying or signing a `transport-binding` with the exact same `endpoint = "https://mail.example.com"` at `seq <= 10` with a different `key_hex` MUST refuse `MANIFEST_ROLLBACK`.

---

### `H-S1-09` — `webauthn-fido2` CBOR RFC 8949 & I-JSON Clean-Room Divergences: `clientDataJSON` `9007199254740991.5` Decimal-vs-Float64 Split, and CBOR Cross-Type Numeric Duplicates Exceeding `int64`/`uint64` (`-2^64`, `2^64`, `-2^64 - 4096`) + Tag-6 Depth Bypassing Standard Decoders

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §4.1 (`webauthn-fido2` Rule 2 CBOR extensions lines 81–84, and Rule 3 `clientDataJSON` I-JSON line 87)
- **Security Invariant Violated:**
  - Byte-identical deterministic cross-language verification across Go, Rust, and Python (`CONFORMANCE.md §2`, `§4`), and strict CBOR canonicality preventing map-key confusion in `authenticatorData` extensions.
- **Adversary Preconditions:**
  - `webauthn-fido2` module enabled. Adversary (or malicious browser/authenticator) crafts a valid FIDO2 signature over a `clientDataJSON` containing an extra numeric member or an `authenticatorData` with `ED = 1` carrying valid RFC 8949 §4.2.1 CBOR extension maps.
- **Step-by-Step Exploit Construction:**
  1. **Part A — `clientDataJSON` Safe-Range Boundary Divergence at `2^53 - 0.5` (`9007199254740991.5`) and `2^53 + 0.1` (`9007199254740992.1`):**
     - `SPEC-01 §4.1` Rule 3 rejects `"integer values OR integral floating-point values (e.g., 9007199254740992.0, 1e20) outside the I-JSON safe range [-(2^53 - 1), 2^53 - 1]"`.
     - Include `"ext": 9007199254740991.5` (or `9007199254740992.1`) in `clientDataJSON` (recall WebAuthn `clientDataJSON` is open JSON allowing extra browser members).
     - In IEEE 754 `float64` (Python `float`, Go `float64`, Rust `f64`), `9007199254740991.5` rounds-to-even to **`9007199254740992.0`**, which satisfies `f.is_integer() == True` AND `f > 2^53 - 1` -> **REFUSES `WIRE_SIGNATURE`**!
     - In exact decimal / raw-token checking (e.g., `decimal.Decimal` or rational arithmetic per `CONFORMANCE.md §2(4)` `"No Floating-Point Arithmetic"`), `9007199254740991.5` is NOT an integer AND is strictly `< 2^53` -> **ADMITS**!
     - Because `SPEC-01 §4.1` Rule 3 does not specify whether `integral floating-point value` is evaluated on the IEEE 754 `float64` rounded value or exact decimal value, Go/Rust/Python verifiers diverge.
  2. **Part B — CBOR Cross-Type Numeric Key Collisions Beyond `int64`/`uint64`:**
     - Craft `authenticatorData[37:]` as a 2-entry CBOR map (`0xa2`) with any of these strictly bytewise-sorted, shortest-lossless-float, minimal-bignum key pairs:
       1. **`-2^64` (MT 1 vs `f32`):** `a2 3b ff ff ff ff ff ff ff ff 01 fa df 80 00 00 02`
          - Key 1: `3b ff ff ff ff ff ff ff ff` = MT 1 `(-1 - (2^64 - 1)) = -2^64` (overflows signed `int64`!).
          - Key 2: `fa df 80 00 00` = `float32(-2^64)` (exact power of 2; does not fit `f16`, so `f32` is shortest lossless).
          - Bytewise order: `0x3b < 0xfa` (VALID RFC 8949 §4.2.1!). Numerically identical: `-2^64 == -2^64`!
       2. **`+2^64` (MT 6 Tag 2 vs `f32`):** `a2 c2 49 01 00 00 00 00 00 00 00 00 01 fa 5f 80 00 00 02`
          - Key 1: Tag 2 minimal 9-byte bignum `2^64` (`>= 9` B, no leading `0x00`).
          - Key 2: `float32(2^64)` (shortest lossless).
          - Bytewise order: `0xc2 < 0xfa` (VALID!). Numerically identical: `2^64 == 2^64`!
       3. **`-2^64 - 4096` (MT 6 Tag 3 vs `f64`):** `a2 c3 49 01 00 00 00 00 00 00 0f ff 01 fb c3 f0 00 00 00 00 00 01 02`
          - Key 1: Tag 3 `-1 - (2^64 + 4095) = -2^64 - 4096` (minimal 9B).
          - Key 2: `float64(-2^64 - 4096.0)` (cannot fit losslessly in `f32`, so `f64` is shortest lossless).
          - Bytewise order: `0xc3 < 0xfb` (VALID!). Numerically identical!
     - Any clean-room Go (`fxamacker/cbor`) or Rust (`ciborium`) decoder that compares map keys via native `uint64`/`int64`/`float64`/raw-bytes fails to detect these collisions (or panics/truncates on `-2^64` in `int64`) and **ADMITS** the forbidden duplicate-key CBOR extension!
     - Similarly, nesting 16 Major Type 6 tags inside the root map (`a1 61 61 c0 c0 ... c0 00`, depth 17 counting tags) bypasses `fxamacker/cbor`'s `MaxNestedLevels = 16`, which counts only arrays/maps and excludes tags!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-01 §4.1` Rule 3 leaves exact-decimal vs `float64`-rounded integrality unspecified for `clientDataJSON` numbers near `±2^53`.
  - While `SPEC-01 §4.1` Rule 2 normatively forbids cross-type duplicates and tag depth `> 16`, off-the-shelf Go/Rust RFC 8949 §4.2.1 libraries violate both requirements unless replaced with a custom big-int/exact-float CBOR validator.
- **Expected Negative Control:**
  - `clientDataJSON` with `"ext": 9007199254740992` (integer `2^53`) or `"ext": 9007199254740992.0` MUST refuse `WIRE_SIGNATURE`.
  - CBOR map `a2 00 01 f9 00 00 02` (`{0: 1, 0.0: 2}`) MUST refuse `WIRE_SIGNATURE`.

---

### `H-S1-10` — `ipfs://` CIDv1 Unbounded LEB128 Varint Width & Base32 Trailing-Bit Malleability, Malformed `%`-Escape Divergence, `LocatorUri` Denylist & Opaque `@`/`#` Gaps, and `https://host?query` Schema-vs-Registry Contradiction

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.2 (lines 236–241: `https://`, `ipfs://`, `nostr:`, `magnet:`, unrecognized schemes)
  - `schemas/common.schema.json` lines 215–245 (`HttpsUri`, `LocatorUri`, `RelayUri`)
  - `registry/locator-schemes.json` lines 8, 13, 49, 64, 71, 78, 97–114
  - Contrast: `spec/SPEC-01-wire-and-crypto.md` §4.1 line 92 (banning `about:` and `chrome-extension:` in FIDO2 `allowed_origins`)
- **Security Invariant Violated:**
  - Cross-language wire determinism (`CONFORMANCE.md §2`) and safe-by-design locator URI hygiene (`registry/locator-schemes.json`, `SPEC-03 §4`).
- **Adversary Preconditions:**
  - Adversary places crafted `LocatorUri` / `HttpsUri` values inside `seallink-card/1` (`links[]`, `avatar.locators[]`), `seallink-manifest/1` (`service.endpoint`, `mirror_endpoints[]`), or `seallink-statement/1` (`profile-section.locators[]`).
- **Step-by-Step Exploit Construction:**
  1. **Part A — `ipfs://` CIDv1 Unbounded LEB128 Varints & RFC 4648 Base32 Trailing Bits:**
     - Construct `ipfs://f0180808080808080808080011201aa` (38 chars `<= 512`, multibase `f`, minimal unsigned-LEB128 `version = 1`, 11-byte minimal `multicodec = 2^70`, `multihash_code = 0x12`, `multihash_length = 1`, 1-byte digest `0xaa`).
     - `SPEC-01 §7` line 237 places **zero bit-width ceiling** on `multicodec` or `multihash_code`! Python (`int`) decodes `2^70` -> **ADMITS**; Go (`encoding/binary.Uvarint`, max 64-bit / 10 bytes) -> **REFUSES `WIRE_STRING`**; Rust (`unsigned-varint` crate, Multiformats 63-bit / 9-byte limit) -> **REFUSES `WIRE_STRING`** even on a 10-byte `2^63` varint!
     - Additionally, a standard 36-byte SHA-256 CIDv1 (`01 55 12 20 || 32B`) encoded in multibase `b` (`base32lower`) has `58 * 5 - 288 = 2` unused trailing bits in its 58th character; flipping those 2 bits yields 4 distinct `ipfs://b...` strings decoding to the same 36 bytes under Python `base64.b32decode` and non-strict Go `encoding/base32`, while strict RFC 4648 §3.5 decoders refuse `WIRE_STRING`.
  2. **Part B — Malformed Percent-Encoding (`%ZZ`, trailing `%`) Go vs Rust/Python Split:**
     - Construct `https://example.com/%ZZ` or `https://example.com/100%` in `manifest.service.endpoint` or `card.links[].url`.
     - Passes Step 8 (`HttpsUri` / `LocatorUri` character class includes bare `%` without requiring `%[0-9A-Fa-f]{2}`).
     - In Step 9b.2, Go clean-room implementations calling `net/url.Parse` **REFUSE `WIRE_STRING`** (`invalid URL escape "%ZZ"`), whereas Python `urllib.parse.urlsplit` and Rust `url::Url::parse` **ACCEPT**!
  3. **Part C — `LocatorUri` Denylist Omissions & Opaque `@`/`#` Leakage:**
     - Construct `seallink-card/1` `links[]` carrying `"about:blank"`, `"chrome-extension://abcdefghijklmnop/index.html"`, `"ms-msdt:id"`, `"search-ms:query=foo"`, `"intent://scan/#Intent;end"`, or `"custom:user:pass@127.0.0.1/secret#frag"`.
     - All pass Step 8 (`LocatorUri` opaque branch explicitly permits `@` after the first char and `#` everywhere!) and Step 9b.2 (`registry/locator-schemes.json` omits `about`, `chrome-extension`, `intent`, `ms-msdt`, `search-ms`, `jar`, `telnet`, `vnc`, `rdp` from `forbidden_schemes`, and Step 9b.2 does not forbid `@` or `#` on unrecognized non-forbidden schemes — contradicting `schemas/common.schema.json:229`'s description `"forbids userinfo '@'"` and putting dangerous click-through URI schemes into human-clicked `Card.links[]`!).
  4. **Part D — Schema-vs-Registry ABNF Contradictions (`https://host?query`, `magnet:?`, `nostr:<nip19>`):**
     - `registry/locator-schemes.json:49` defines `https://<public-host>[:<port>][/<path-abempty>][?<query>]` (permitting `https://example.com?a=1`), contradicting `schemas/common.schema.json:219` (`HttpsUri`) and `SPEC-01 §7` line 236 (which reject `https://example.com?a=1` at Step 8 `WIRE_MEMBER`).
     - `SPEC-01 §7` line 238 (`nostr:<nip19>`) omits explicit 32-byte decoded payload length checks for `npub1`/`note1` and mandatory Type-0 presence checks for `nprofile`/`nevent`/`naddr`, and `magnet:` (line 239) ABNF puts `xt=` first while prose allows arbitrary parameter order (also note naive `key.split('.')[0]` misses `x.pe` and `x.pe.0`!).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-01 §7` Step 9b.2 lacks explicit varint bit-width bounds (`<= 63` bits per Multiformats), explicit RFC 3986 `% HEXDIG HEXDIG` rules, and a closed/hardened scheme policy for human-clicked `Card.links[]`.
- **Expected Negative Control:**
  - `ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG` (CIDv0) MUST refuse `WIRE_STRING`.
  - `javascript:alert(1)`, `file:///etc/passwd`, `http://example.com` MUST refuse `WIRE_STRING`.
  - `https://example.com/#frag` MUST refuse `WIRE_MEMBER` on `HttpsUri` and `WIRE_STRING` on `LocatorUri`.

---

### `H-S1-11` — `SPEC-01 §7` Step 7b Optional-Module Gate Omits `seallink-journal-entry/1` (`kind = "statement-head"`, `body.statement_kind ∈ {"migration-accept", "migration-fence"}`) and Leaves Bare-vs-Envelope Sub-Kind Lookup Ambiguous

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-01-wire-and-crypto.md` §7 Steps 6, 7b, 8 (lines 213–218)
  - `CONFORMANCE.md` §1.1 (line 25) & §2(1) (line 40: Deterministic Refusal Ordering)
  - `schemas/invocation.schema.json` `$defs/JournalEntry` (lines 987–1012: `kind = "statement-head"`, `body.statement_kind`)
- **Security Invariant Violated:**
  - Fail-closed `core`-only optional-module isolation (`CONFORMANCE.md §1.1`: zero disabled-module artifacts admitted with `enabled_modules = {"core"}`) and library-independent deterministic refusal ordering (`SL-WIRE-018`).
- **Adversary Preconditions:**
  - Verifier runs with default `enabled_modules = {"core"}` (`service-migration` and `federated-screening` disabled).
- **Step-by-Step Exploit Construction:**
  1. **Part A — `service-migration` Bypass via `statement-head` Journal Entry:**
     - Construct a canonical `seallink-journal-entry/1` with `kind = "statement-head"` and `body.statement_kind = "migration-accept"` (or `"migration-fence"`).
     - Step 7b explicitly gates `seallink-migration/1`, `seallink-statement/1` (`migration-accept`/`migration-fence`), `seallink-assent/1` (`target_type = "seallink-migration/1"`), `seallink-journal-entry/1` (`kind == "migration-applied"`), and `seallink-cert-entry/1` (`statement_kind ∈ {"migration-accept", "migration-fence"}`) — **completely omitting `seallink-journal-entry/1` (`kind == "statement-head"`, `body.statement_kind ∈ {"migration-accept", "migration-fence"}`)**!
     - Step 8 (`schemas/invocation.schema.json:1004`) validates `body.statement_kind` as any `string` (`1..64`), so the disabled-module migration journal entry **PASSES** wire validation instead of refusing `ACTION_UNSUPPORTED`!
  2. **Part B — Step 7b Bare-vs-Envelope Sub-Kind Precedence Divergence:**
     - Submit a malformed bare (unsigned) object `{"command":"approve-pii-disclosure","type":"seallink-owner-command/1"}` (or `{"statement_kind":"migration-accept","type":"seallink-statement/1"}`) to a `core`-only verifier.
     - Step 6 resolves `type = "seallink-owner-command/1"` from root (since `"payload"` is absent).
     - At Step 7b, the spec says `"seallink-owner-command/1 with command = 'approve-pii-disclosure' -> federated-screening"` without clarifying whether Step 7b inspects ONLY `obj["payload"]["command"]` for signed envelope types (falling through to Step 8 -> **`WIRE_MEMBER`**) OR falls back to root `obj["command"]` (refusing at Step 7b -> **`ACTION_UNSUPPORTED`**). Two clean-room implementations emit different refusal codes on the exact same wire input.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `seallink-cert-entry/1` was added to Step 7b for `statement_kind ∈ {"migration-accept", "migration-fence"}` (`D24-FIX-11`), while `seallink-journal-entry/1` (`kind = "statement-head"`) was overlooked; and Step 7b did not mirror Step 6's explicit envelope-vs-bare path partitioning rule.
- **Expected Negative Control:**
  - `seallink-cert-entry/1` with `statement_kind = "migration-accept"` and `seallink-journal-entry/1` with `kind = "migration-applied"` MUST refuse `ACTION_UNSUPPORTED` at Step 7b when `service-migration` is disabled.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-11`):**
- **Open `statement-head.body.statement_kind` schema enum (`schemas/invocation.schema.json` L1004):** `JournalEntry(kind="statement-head")` types `body.statement_kind` as open `{"type": "string", "minLength": 1, "maxLength": 64}` rather than the closed 8-value `statement_kind` enum, allowing both disabled migration kinds AND arbitrary unregistered strings to pass Step 8.
- **Missing `account == "session"` gate when `bearer-sessions` is disabled (`schemas/invocation.schema.json` L77, L520, L539):** `SPEC-01 §7 Step 7b` also omits `seallink-receipt/1` (`settlements[].account == "session"`) and `seallink-journal-entry/1` (`reservation` / `settlement` lines carrying `account == "session"`), admitting disabled `bearer-sessions` accounting artifacts on Core-only verifiers.

---

## 4.2 Surface 2: Namecoin Consensus, Scripts & Ownership Continuity (`surf2-chain` — 13 Canonical Hypotheses)

### H-S2-01: Non-Name Seal `OP_NAME_*` Prefix-Stripping Enables Consensus-Unspendable / Unrevocable Seals via `CNameScript` Aliasing

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §2.1` (`SL-LDGR-003`, lines 50–51): Namecoin Core `nc28.0` `CheckNameTransaction` permits mining name outputs with values up to `MAX_VALUE_LENGTH = 1023` bytes, while spending evaluates the full `scriptPubKey` through `EvalScript` (`MAX_SCRIPT_ELEMENT_SIZE = 520` -> `SCRIPT_ERR_PUSH_SIZE`), rendering `521..1023`-byte name values consensus-unspendable until expiry (`36,000` blocks); `OP_NAME_*` transactions require `nVersion = 0x7100` and cannot use TRUC v3 (`nVersion = 3`).
  - `spec/SPEC-02-ledger-and-names.md §3.2` item 2 (`SL-LDGR-005`, line 140): *"The verifier compiles `ScriptPolicy` to the exact trailing `scriptPubKey` (`22` bytes for `key`, `34` bytes for `multisig` and `branch`) and requires byte-for-byte equality with the **trailing `scriptPubKey` extracted from the on-chain output**."*
  - `spec/SPEC-02-ledger-and-names.md §5.1` (`SL-LDGR-009`, line 203): *"stripping any consensus `OP_NAME_*` prefix before matching the trailing native SegWit v0 script"*
  - `spec/SPEC-02-ledger-and-names.md §6.1` (`SL-LDGR-011`, line 296): *"Creation tx confirmed at `>= effective_depth`, **trailing script matches compiled `ScriptPolicy`**, UTXO unspent at tip and no valid spend in mempool."*
  - `spec/SPEC-05-contracts-and-credentials.md §2.3` (`SL-CONT-005`, line 63) & `spec/SPEC-06-grants-and-delegation.md §3` (`SL-GRNT-011`, line 116).
- **Security Invariant Violated:**
  - `SL-CONT-005` (contract termination seals are spendable by the script-derived party/arbiter), `SL-GRNT-011` (notary `stop_coin` can halt a delegation row), `SL-ORIG-007` (guardian/disposer/challenger can spend pending/active/vacant/status/recovery seals), `SL-LDGR-011` / `SL-LDGR-013` (live UTXO seals are spendable under their compiled `ScriptPolicy` and TRUC v3 / `P2A` rules).
- **Adversary Preconditions:**
  - Adversary controls the transaction creating any UTXO seal presented to a counterparty or verifier (e.g., Party A creating the `either_party` or `arbiter_or_both` contract seal before Party B signs `seallink-assent/1`, a parent-grant issuer creating `stop_coin` UTXOs for a notary, a malicious custodian creating `guardian_slot_pending` / `active_policy` / `status_seal` / `recovery_seal`, or a holder creating a disposable `sets.auth`/`sets.devices` seal).
  - Ability to broadcast a consensus-valid `nVersion = 0x7100` Namecoin `OP_NAME_UPDATE` (or `OP_NAME_FIRSTUPDATE`) transaction on Namecoin (including mined directly or via a non-standard miner for `521..1023`-byte values or `OP_2DROP OP_2DROP` prefixes; even standard wallet-relayed `< 520`-byte `OP_NAME_UPDATE` works for TRUC v3 lockout and expiry lockout).
- **Step-by-Step Exploit Construction:**
  1. Suppose Party A and Party B negotiate a `seallink-contract/1` with `seal.script_policy = {"kind":"branch","template":"arbiter_or_both","keys":{"a":pk_A,"b":pk_B,"arbiter":pk_Arb}}`, compiling to 34-byte `P2WSH` `spk_seal = 00 20 <sha256(ws)>`.
  2. Instead of creating a plain 34-byte `P2WSH` output `spk_seal`, Party A mines a confirmed `nVersion = 0x7100` Namecoin `OP_NAME_UPDATE` for a throwaway name `d/junk-seal-1` whose output `scriptPubKey` is:
     - **Variant A (Immediate consensus-unspendable 521B value):** `53 <push("d/junk-seal-1")> 4d 09 02 <521 bytes> 6d 75 00 20 <sha256(ws)>`. Namecoin Core `nc28.0` `CheckNameTransaction` accepts up to `1023` bytes, so the block is consensus-valid.
     - **Variant B (Immediate consensus-unspendable stack underflow):** `53 <push("d/junk-seal-1")> 00 6d 6d 00 20 <sha256(ws)>` (`OP_NAME_UPDATE <name> OP_0 OP_2DROP OP_2DROP <P2WSH>`). Pushing 3 items (`OP_3`, `<name>`, `""`) followed by `OP_2DROP OP_2DROP` (dropping 4 items) is a valid `CNameScript` matching `(OP_DROP | OP_2DROP | OP_NOP)+`, yet ANY attempt to spend it fails `EvalScript` with `SCRIPT_ERR_INVALID_STACK_OPERATION`.
     - **Variant C (Standard-relay `< 520` B value -> TRUC v3 / expiry lockout):** `53 <push("d/junk-seal-1")> 00 6d 75 00 20 <sha256(ws)>` (passes default Namecoin Core relay policy). Spending requires `nVersion = 0x7100` (breaking `nVersion = 3` TRUC/P2A pre-signed `tx_revoke` per `SPEC-02 §6.3`), requires carrying a valid `OP_NAME_UPDATE` output (breaking plain seal-spend wallet workflows), AND once `d/junk-seal-1` expires after `D = 36,000` blocks (`~250` days), Namecoin consensus permanently forbids spending the expired name UTXO!
  3. Party A sets `contract.seal = {"txid": txid(T_junk), "vout": 0, "script_policy": arbiter_or_both(...)}`.
  4. Party B's signing service and all relying verifiers run `SPEC-02 §3.2(2)` / `§6.1`: they extract the **trailing** `scriptPubKey` by stripping the `OP_NAME_UPDATE` prefix, observe `trailing_spk == 00 20 <sha256(ws)> == compile(seal.script_policy)` byte-for-byte, observe the UTXO is confirmed and unspent, and **ADMIT the contract/grant/stop-coin as live and revocable**.
  5. When Party B or the independent Arbiter later attempts to terminate the contract (or a notary attempts to spend `stop_coin` to halt a rogue delegation row), Namecoin consensus rejects the spend (`SCRIPT_ERR_PUSH_SIZE` in Variant A, `SCRIPT_ERR_INVALID_STACK_OPERATION` in Variant B, or `tx-name-update-expired` / non-`0x7100` rejection in Variant C). The seal is permanently unrevocable!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §3.2(2)`, `§5.1`, and `§6.1` uniformly prescribe comparing `compile(script_policy)` against the **trailing `scriptPubKey`** (after stripping any consensus `OP_NAME_*` prefix) without restricting `OP_NAME_*` prefix stripping strictly to Namecoin **name** outputs (`OP_NAME_FIRSTUPDATE`/`OP_NAME_UPDATE` in name-history resolution). Neither `SPEC-02 §6.1` nor `SPEC-05 §2.3` nor `SPEC-06 §3` forbids `OP_NAME_*` prefixes on non-name UTXO seals, linkage outputs, stop coins, row coins, or `0x14` `log_seal` outputs!
- **Expected Negative Control:**
  - All non-name UTXO outputs (every grant/contract/credential/notary/set-entry/guardian/status/roster/binding/recovery/log seal, linkage output `seal_vout + 1`, `row_coin`, `stop_coin`, and `0x13` `consent_utxo`) MUST require exact full-byte equality `output.script_pubkey == compile(script_policy)` (exact 22 bytes `00 14 <20B>` or 34 bytes `00 20 <32B>`, ZERO `OP_NAME_*` prefix), refusing `SEAL_UNAVAILABLE` / `CONTRACT_SEAL_MISSING` / `CHAIN_TX_CONSTRUCTION` if any `CNameScript` prefix is present. `OP_NAME_*` stripping MUST be confined strictly to Namecoin name outputs.

---

### H-S2-02: Tier-2 SPV Unconditional Tip-Expiry & `final_owner_policy` Checks Deadlock Historical `at_height` Verification of Expired or Rotated Eternal Issuers

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `profiles/PROFILE-artifact-v1.md §3` (line 70 — **Unconditional tip liveness/expiry on every post-registration page**): *"After evaluating `updates[]` on **every** page where a registration has been observed (either `len(updates) >= 1` or `expected_cursor != null`), let `prev_h = headers[-1].height` and `prev_h_u` be the height of the latest verified update (or `expected_cursor.height` on a header-only continuation page): require `prev_h >= prev_h_u` (`TICKET_PROOF_INVALID` otherwise) AND **`prev_h < prev_h_u + name_expiry_blocks`** (**`NAME_EXPIRED`** otherwise). On terminal pages (`has_more == false`), whenever `current_time` is supplied (mandatory on non-`regtest`), enforce **`current_time - headers[-1].nTime <= max_tip_age_seconds`** (default `5400` seconds ... refusing **`CHAIN_TIP_STALE`** when exceeded), enforce **`final_owner_policy == expected_owner_policy`** (when the optional `page.final_owner_policy` field is present, it MUST compile to the terminal output's trailing `scriptPubKey` AND equal `expected_owner_policy`; when omitted, the terminal output's trailing `scriptPubKey` MUST directly match `compile(expected_owner_policy)`; `TICKET_PROOF_INVALID` on mismatch)"*
  - Contradicts `profiles/PROFILE-artifact-v1.md §3` (line 71): *"When resolving historical state at an explicit `at_height`: (i) on every terminal page (`has_more == false`) AND on every `stopped_at_h_seg` return, verifiers MUST evaluate ... non-expiry at `at_height` (`at_height < at_height_h + name_expiry_blocks`, else `NAME_EXPIRED`), `expected_owner_policy` match ... strictly against the **`at_height` snapshot** (NEVER falling through to a future tip owner or future `writer_verified`!)"*
  - Contradicts `spec/SPEC-05-contracts-and-credentials.md §4.1` (line 100) & `§5` (line 138): eternal credentials, notary acts, and releases MUST survive both issuer name expiry and routine owner key rotation.
- **Security Invariant Violated:**
  - `SL-CONT-008` / `SL-CONT-011` / `SL-ARTF-005` (Tier-1/Tier-2 parity; eternal historical verifiability surviving issuer name expiry and planned cold `owner_policy` rotation).
- **Adversary Preconditions:**
  - None (liveness/availability failure triggered automatically on any expired eternal issuer or any issuer that performs a planned cold `SIGHASH_ALL` `owner_policy` rotation `P1 -> P2` after `at_height`; also weaponizable as a griefing DoS by an issuer or successor rotating keys or letting an old registration expire).
- **Step-by-Step Exploit Construction:**
  1. **Part A (Post-Expiry Mainnet Deadlock):** Issuer `id/certifier` registers at `h = 500,000` (`D = 36,000`), anchors an eternal release/notary/credential at `at_height = 500,100`, and later stops renewing so the registration expires at `h = 536,000`. Current mainnet tip is `H = 550,000` (`current_time = nTime(550,000)`).
  2. A Tier-2 SPV client attempts to verify `id/certifier` at `at_height = 500,100` (proving `id/certifier` was live at `500,100` and emitted no `0x0b` before expiring at `536,000`):
     - **Attempt 1 (Truncate headers at `535,999 < 536,000` to avoid `NAME_EXPIRED`):** `headers[-1].nTime` is `~14,000` blocks (~97 days) old -> Line 70's mandatory non-regtest `current_time - headers[-1].nTime <= 5400s` refuses **`CHAIN_TIP_STALE`**.
     - **Attempt 2 (Extend headers to `550,000` to pass `CHAIN_TIP_STALE`):** `prev_h = 550,000 >= prev_h_u + D = 536,000` -> Line 70's unconditional per-page check `prev_h < prev_h_u + name_expiry_blocks` refuses **`NAME_EXPIRED`**!
     - Result: **100% mathematical deadlock** — no valid `seallink-tier2-name-history/1` sequence exists to verify an expired issuer's eternal record at `at_height` on mainnet!
  3. **Part B (Post-`at_height` Cold Rotation Rejection):** Issuer `id/certifier` registers with `P1` at `h = 500,000`, anchors an eternal record at `at_height = 500,100` (`expected_owner_policy = P1`), and at `h = 505,000` performs a lawful `SIGHASH_ALL` cold rotation `P1 -> P2` (no custody break).
  4. On the terminal page (`has_more == false`), Line 70 mandates `final_owner_policy == expected_owner_policy` (or `terminal_output.trailing_spk == compile(expected_owner_policy)` when `final_owner_policy` is omitted). Since `terminal_output` is `P2 != P1`, any clean-room Go/Rust implementation enforcing Line 70 rejects the valid historical proof with **`TICKET_PROOF_INVALID`**!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `PROFILE-artifact-v1.md §3` line 70 states *"on **every** page where a registration has been observed ... require `prev_h < prev_h_u + name_expiry_blocks` (`NAME_EXPIRED` otherwise)"* and *"enforce `final_owner_policy == expected_owner_policy`"* without scoping those two checks to `at_height is None` (unlike line 68 for empty terminal continuation pages, which says `headers[-1].height or at_height`). Line 71 adds `at_height` snapshot rules without repealing Line 70's unconditional tip-expiry / tip-owner assertions, leaving a direct intra-section contradiction.
- **Expected Negative Control:**
  - When `at_height` is supplied: (1) tip-expiry (`prev_h < prev_h_u + D`) MUST NOT refuse `NAME_EXPIRED` when `prev_h_u + D <= prev_h` — instead, once `headers[-1].height >= prev_h_u + D` (name expired after `at_height`, so no further `OP_NAME_UPDATE` / `0x0b` is consensus-possible on that registration), the verifier MAY stop cleanly (waiving `CHAIN_TIP_STALE` once expiry is proven, or allowing headers through tip without failing `NAME_EXPIRED`), checking expiry strictly at `at_height < at_height_h + D`; (2) `final_owner_policy` (if present) MUST match the terminal output's `trailing_spk` (when `at_height` is set) without requiring equality with `expected_owner_policy`, while `expected_owner_policy` is checked strictly against `at_height_snapshot.owner_policy`.

---

### H-S2-03: Tier-2 SPV Missing Terminal `headers[-1].height >= at_height` Bound Allows Malicious SPV Server to Truncate History Before `at_height`

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `profiles/PROFILE-artifact-v1.md §3` (lines 68, 70, 71):
    - Line 70: requires `prev_h >= prev_h_u` (`TICKET_PROOF_INVALID`), `prev_h < prev_h_u + name_expiry_blocks` (`NAME_EXPIRED`), and on terminal pages (`has_more == false`), `current_time - headers[-1].nTime <= max_tip_age_seconds` (default `5400s`, caller-configurable for offline OS grace; optional on regtest).
    - Line 71: on terminal `has_more == false` with `at_height`, requires `at_height >= registration_height`, `at_height < at_height_h + name_expiry_blocks`, and `at_height` snapshot invariants.
    - **Omission:** Nowhere in `PROFILE-artifact-v1.md §3` is `headers[-1].height >= at_height` required on a terminal page (`has_more == false`)!
- **Security Invariant Violated:**
  - `SL-ARTF-005` / `SL-LDGR-007` (unbroken registration-to-evaluation-height history completeness; no withholding of updates confirmed at `<= at_height`).
- **Adversary Preconditions:**
  - Malicious or colluding Tier-2 SPV proof server responding to a Gatekeeper verifying a historical `at_height` (e.g., an eternal credential/notary act/release anchored at `at_height = H_a`), under any of:
    1. Offline OS grace mode with relaxed `max_tip_age_seconds` (explicitly supported by `PROFILE-artifact-v1.md §3` line 70);
    2. Mainnet within the default `5400s` (90-minute) `max_tip_age_seconds` window when `H_a - H_trunc` blocks were mined within `< 90` minutes (e.g., a natural 9–20 block hash burst, or `1..6` blocks right after a key rotation or `0x0b` break!);
    3. Any `regtest` deployment (where `current_time` is optional).
- **Step-by-Step Exploit Construction:**
  1. Honest issuer `id/issuer` registers at `h = 500,000` (`owner_policy = P1`, `link.cred = C1`).
  2. At `h = 500,105`, `id/issuer` rotates `link.cred` from compromised `C1` to `C2` (or transfers the name, or publishes a `0x0b(role="cred", C1, h_c = 500,100)` compromise break!).
  3. An attacker who stole `C1` anchors a forged credential at `at_height = 500,108` (`3` blocks after `h = 500,105` — only `~30` minutes later, well inside the default `5400s` `max_tip_age_seconds`!).
  4. When the Tier-2 Gatekeeper requests `verify_tier2_name_history_page(..., at_height = 500,108, expected_owner_policy = P1)`, the colluding SPV server builds a **truncated terminal page** (`has_more = false`) with:
     - `headers[]` spanning `[500,000 .. 500,104]` (`headers[-1].height = 500,104 < at_height = 500,108` — stopping 1 block BEFORE the rotation/`0x0b` at `500,105`!),
     - `updates[] = [u_0 (h = 500,000)]`.
  5. Evaluate every stated check in `PROFILE-artifact-v1.md §3` lines 70–71:
     - `headers[]` PoW/AuxPoW/MTP/retarget: PASSES (real mainnet blocks `500,000..500,104`).
     - `prev_h (500,104) >= prev_h_u (500,000)`: PASSES.
     - `prev_h (500,104) < 500,000 + 36,000`: PASSES.
     - `current_time - headers[500,104].nTime <= 5400s`: PASSES (`~40` min `<= 90` min!).
     - `at_height (500,108) >= registration_height (500,000)`: PASSES.
     - `at_height (500,108) < 500,000 + 36,000`: PASSES.
     - `at_height` snapshot (taken at `u_0`, `h = 500,000`): `owner_policy == P1`, `link.cred == C1`, `writer_verified == true`, `tip_value_validated == true`, ZERO `0x0b` breaks observed!
  6. The Tier-2 verifier **ADMITS** the forged credential anchored at `at_height = 500,108` under the rotated/compromised key `C1`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `PROFILE-artifact-v1.md §3` lines 70–71 verify `prev_h >= prev_h_u` and `at_height >= registration_height`, but NEVER require `headers[-1].height >= at_height` on terminal pages (nor `headers[-1].height >= h_seg` when stopped at `h_seg > at_height`, which already implies `headers[-1].height >= h_seg > at_height`). A clean-room Go/Rust implementation faithfully coding every stated check admits truncated `headers[-1].height < at_height` proofs!
- **Expected Negative Control:**
  - Every terminal (`has_more == false`) `verify_tier2_name_history_page` call with an explicit `at_height` MUST require `headers[-1].height >= at_height` (`TICKET_PROOF_INVALID` otherwise), even when `updates` is empty (empty terminal continuation page) or `current_time` is omitted / within `max_tip_age_seconds`.

---

### H-S2-05: Tier-2 SPV `NameHistoryCursor.at_height_snapshot` Omitted from `page.next_cursor` Equality Contract & `SPEC-01 §7` Step 9b.6 `branch` Ban

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `schemas/profile-artifact.schema.json:130-174`: `NameHistoryCursor` defines optional `at_height_snapshot` containing `required: ["at_height", "height", "owner_policy", "writer_verified", "tip_value_validated", "custody_broken"]`, where `owner_policy` references `common.schema.json#/$defs/OwnerScriptPolicy` (which permits `kind == "branch"` templates `either_of_2`, `both_of_2`, `arbiter_or_both`!).
  - `spec/SPEC-01-wire-and-crypto.md §7` Step 9b.6 (line 252): *"Inside `seallink-tier2-name-history/1`, `cursor_owner_policy`, `next_cursor.owner_policy`, and `final_owner_policy` MUST have `kind ∈ {"key", "multisig"}` (`kind == "branch"` refuses `CHAIN_SCRIPT_UNSUPPORTED`)."* — **OMITS `next_cursor.at_height_snapshot.owner_policy`!**
  - `profiles/PROFILE-artifact-v1.md §3` (line 68): *"independently verifies exact equality against `page.next_cursor.{h_seg, last_block_hash, last_tx_index, tip_value_validated, custody_broken}` (`TICKET_PROOF_INVALID` on mismatch)"* — **OMITS `at_height_snapshot`!**
  - `profiles/PROFILE-artifact-v1.md §3` (line 70): *"Whenever `has_more == true` on a post-registration page, `page.next_cursor` MUST be present and match the latest verified `{name, registration, txid, vout, height, owner_policy, registration_height, h_seg, last_tx_index, entries_seen, writer_verified, tip_value_validated, custody_broken}` (`TICKET_PROOF_INVALID`)"* — **OMITS BOTH `last_block_hash` AND `at_height_snapshot`!**
- **Security Invariant Violated:**
  - `SL-ARTF-005` (zero presenter-forged cursor handoff; Tier-2 `key | multisig` script scope enforcement; authentic historical `at_height` resolution across pages).
- **Adversary Preconditions:**
  - Malicious Tier-2 SPV proof server returning a multi-page `seallink-tier2-name-history/1` response to a clean-room Go/Rust Gatekeeper implementation built strictly from `SPEC-01` + `PROFILE-artifact-v1.md` + `schemas/`.
- **Step-by-Step Exploit Construction:**
  1. **Vector A (Step 9b.6 `branch` template bypass):** Construct a `seallink-tier2-name-history/1` page (`has_more = true`) whose `next_cursor.owner_policy` is `{"kind":"key","pk":"..."}` while `next_cursor.at_height_snapshot.owner_policy` is `{"kind":"branch","template":"either_of_2","keys":{...}}`.
     - Step 8 (`profile-artifact.schema.json`) PASSES because `at_height_snapshot.owner_policy` references `OwnerScriptPolicy`.
     - Step 9b.6 (`SPEC-01 §7` line 252) checks ONLY `cursor_owner_policy`, `next_cursor.owner_policy`, and `final_owner_policy`, so Step 9b.6 **PASSES** instead of refusing `CHAIN_SCRIPT_UNSUPPORTED`!
  2. **Vector B (`at_height_snapshot` cursor spoofing across pages):** Suppose at `at_height = 500,150`, `id/issuer` was actually unverified (`writer_verified = false`, or had an invalid `SL-IDEN-003` key-reusing value with `tip_value_validated = false`, or was owned by `P_other != expected_owner_policy`, or had `custody_broken = true`).
     - On Page 1 (`headers = [500,100..500,200]`, `has_more = true`, `updates` spanning `500,100` and `500,180`), the malicious server populates `page.next_cursor` with honest tip cursor fields (`txid`, `height = 500,180`, `h_seg`, `last_block_hash`, etc.), EXCEPT it injects a forged `page.next_cursor.at_height_snapshot = {"at_height": 500150, "height": 500100, "owner_policy": P_expected, "writer_verified": true, "tip_value_validated": true, "custody_broken": false}`!
     - A clean-room Go/Rust verifier that checks the exact field list enumerated in `PROFILE-artifact-v1.md §3` line 68/70 (which omits `at_height_snapshot`!) and either accepts `page.next_cursor` or fails to verify `page.next_cursor.at_height_snapshot == computed_snapshot` passes Page 1 — and if it returns `page.next_cursor` as `next_cursor` for Page 2, Page 2 restores the forged `at_height_snapshot` and **ADMITS** the fraudulent historical state!
  3. **Vector C (Cross-query `expected_cursor.at_height_snapshot` mismatch):** `PROFILE-artifact-v1.md §3` line 68 never specifies validating `expected_cursor.at_height_snapshot` invariants on continuation pages: specifically `snap.at_height == at_height`, `expected_cursor.registration_height <= snap.height <= snap.at_height < expected_cursor.height`, `snap.owner_policy.kind ∈ {"key", "multisig"}`, and forbidding `at_height_snapshot` when `at_height` is omitted!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `at_height_snapshot` was added to `NameHistoryCursor` in `schemas/profile-artifact.schema.json` (`D25-FIX-12`), but the normative field checklists in `SPEC-01 §7` Step 9b.6 (line 252) and `PROFILE-artifact-v1.md §3` (lines 68, 70) were not updated to cover `at_height_snapshot` (nor does line 70 include `last_block_hash`).
- **Expected Negative Control:**
  - `SPEC-01 §7` Step 9b.6 MUST also enforce `kind ∈ {"key", "multisig"}` on `next_cursor.at_height_snapshot.owner_policy` (`CHAIN_SCRIPT_UNSUPPORTED`). `PROFILE-artifact-v1.md §3` MUST mandate exact verifier equality of `page.next_cursor.at_height_snapshot` (including exact presence/absence) AND `page.next_cursor.last_block_hash` against verifier-computed values, and MUST reject malformed/mismatched `expected_cursor.at_height_snapshot` (`snap.at_height != at_height`, `snap.height > snap.at_height`, `snap.height < registration_height`, or `at_height_snapshot` present when `at_height` is omitted) with `TICKET_PROOF_INVALID`.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-12` & `H-S5-14` Part 3):**
- Independently converged across Surface 2 (`H-S2-05`), Surface 5 (`H-S5-14` Part 3), and Cross-Surface (`H-XM-12`): both `SPEC-01 §7 Step 9b.6` (L252) and `PROFILE-artifact-v1.md §3` (L50, L68, L70) omit `next_cursor.at_height_snapshot.owner_policy` (and `expected_cursor.at_height_snapshot.owner_policy`) from the Tier-2 SPV `branch`-template `CHAIN_SCRIPT_UNSUPPORTED` ban and omit `at_height_snapshot` (plus `last_block_hash` on L70) from `page.next_cursor` anti-spoofing equality verification.

---

### H-S2-06: `SIGHASH_ALL` Transfer into `unsupported_script` (`P2PKH`) Custody-Break Timing Ambiguity (`u_k` vs `u_{k+1}`) + Tier-2 SPV Missing `unsupported_script` Handling Breaks `stop-at-h_seg`

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §3.3` item 2 (`SL-LDGR-007`, line 150): *"a **prior** `unsupported_script` marks `owner_authored = false` and `custody_broken = true`"*
  - `spec/SPEC-02-ledger-and-names.md §3.3` item 5 (line 153): *"Custody continuity of a registration breaks **ONLY** at a non-owner-authored change of `owner_policy` (a transfer whose `prev_input` failed `SIGHASH_ALL` or witness validation, or a **prior** `unsupported_script` hop)."* ... *"once a verified custody break occurs at `current_h_seg > at_height` within the verified non-truncated `<= 16384` prefix — **including a theft transfer into an `unsupported_script` such as legacy `P2PKH`** — verifiers MUST stop scanning immediately at `current_h_seg` so post-theft `16,385`-update spam or post-`h_seg` truncation can NEVER brick pre-theft eternal credentials, logs, or records!"*
  - `profiles/PROFILE-artifact-v1.md §3` (lines 50, 68, 71, 82) & `schemas/profile-artifact.schema.json` (`NameHistoryCursor.owner_policy`: `OwnerScriptPolicy`, NO `unsupported_script` variant!).
- **Security Invariant Violated:**
  - `SL-LDGR-007` (deterministic custody-segment boundary `h_seg` and anti-bricking `stop-at-h_seg` for pre-theft eternal credentials/logs), Tier-1 vs Tier-2 SPV parity (`SL-ARTF-005`).
- **Adversary Preconditions:**
  - Thief or attacker compromises a name's `owner_policy` (or causes a transfer into legacy `P2PKH` / `P2TR` / non-template `P2WSH` / empty tail `unsupported_script`), followed by either history truncation, `16,385`-update spam, or a subsequent `0x0b` break.
- **Step-by-Step Exploit Construction:**
  1. **Part A (Tier-1 `SIGHASH_ALL` transfer `K1 -> P2PKH` timing split):**
     - Honest issuer `id/uni` (`P2WPKH(K1)`) registers at `h = 100` (`u_0`) and anchors an eternal diploma at `at_height = 120`.
     - At `h = 200` (`u_1`), `K1` signs a **`SIGHASH_ALL` (`0x01`)** `OP_NAME_UPDATE` transferring `id/uni` to legacy `P2PKH` (`owner_policy = {"kind": "unsupported_script", "spk_hex": "76a914...88ac"}`).
     - Notice: on `u_1`, `prev_owner_policy` is `P2WPKH(K1)` (supported) and `prev_input` IS `SIGHASH_ALL` (`0x01`).
     - **Implementer A** follows `SPEC-02 §3.3` line 150/153 literally (*"a **prior** `unsupported_script` marks `custody_broken = true`"*): `u_1` leaves `had_custody_break = false` (`current_h_seg = 100`), waiting until `u_2` (spending `P2PKH`) to break custody.
     - **Implementer B** marks `had_custody_break = true`, `current_h_seg = 200` immediately on `u_1` (since no future update after `P2PKH` can ever remain in Segment 1!).
     - **Exploit 1 (Pre-theft eternal credential bricking):** If `ChainView` has `history_truncated = true` with `first_error_height = 201` right after `u_1` (e.g., sidecar/RPC cannot index subsequent legacy `P2PKH` spam), Implementer A never triggers `stop-at-h_seg` at `200`, hits truncation at `201`, and **bricks the pre-transfer eternal diploma (`NAME_HISTORY_UNAVAILABLE`)** — whereas Implementer B stops at `h_seg = 200` and **ADMITS**!
     - **Exploit 2 (`0x0b` consensus split):** If `u_2` (`P2PKH -> P2WPKH(K2)`) occurs at `h = 500` and `u_3` (`K2 -> K2`, `SIGHASH_ALL`) emits `0x0b(h_c = 250)` at `h = 501`: Implementer A sets `h_seg = 500`, making `h_c = 250 < 500` **INERT**; Implementer B sets `h_seg = 200`, making `h_c = 250 >= 200` **ACTIVE**!
  2. **Part B (Tier-2 SPV `unsupported_script` theft transfer fails `stop-at-h_seg`):**
     - Suppose at `h = 200` (`u_1`), a thief executes a **non-`SIGHASH_ALL`** (`0x81`) theft transfer of `K1` into legacy `P2PKH` (`unsupported_script`), followed by `16,385` updates.
     - `u_1` IS a SegWit spend (`SegWitNameUpdateProof`: spends `K1`'s `P2WPKH` output with a SegWit witness!), creating a `P2PKH` output.
     - `SPEC-02 §3.3` line 153 explicitly claims **both Tier-1 and Tier-2 `verify_tier2_name_history_page`** stop scanning immediately at `h_seg` on *"a theft transfer into an `unsupported_script` such as legacy `P2PKH`"*.
     - However, `PROFILE-artifact-v1.md §3` (lines 50, 68, 71, 82) NEVER defines `unsupported_script` output handling on `SegWitNameUpdateProof` `OP_NAME_UPDATE` (requiring `owner_policy.kind ∈ {"key", "multisig"}` everywhere, and omitting any `unsupported_script` variant from `NameHistoryCursor` / `final_owner_policy`). A clean-room Tier-2 implementation therefore refuses `u_1` with `TICKET_PROOF_INVALID` / `CHAIN_SCRIPT_UNSUPPORTED` instead of stopping cleanly with `stopped_at_h_seg = 200`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §3.3` line 150/153 defines custody break on `unsupported_script` via *"prior `unsupported_script`"* rather than specifying whether *entering* `unsupported_script` via `SIGHASH_ALL` also breaks custody at `u_k.confirmed_height`; and `PROFILE-artifact-v1.md §3` never wired `unsupported_script` trailing scripts on `OP_NAME_UPDATE` into Tier-2's `stop-at-h_seg` rule.
- **Expected Negative Control:**
  - `SPEC-02 §3.3` MUST unambiguously specify whether `new_owner_policy.kind == "unsupported_script"` breaks custody immediately at `u_k.confirmed_height` (even on `SIGHASH_ALL`, since `unsupported_script` permanently exits SealLink-supported custody and can never author another Segment-1 update!) OR strictly on `u_{k+1}` (`prev_owner_policy == "unsupported_script"`). `PROFILE-artifact-v1.md §3` MUST explicitly specify whether a SegWit `OP_NAME_UPDATE` creating an `unsupported_script` trailing script triggers `stopped_at_h_seg` on `at_height < block_height` (when `prev_owner_sighash_all == false` or unconditionally) or strictly requires Tier-1 fallback.

---

### H-S2-07: Non-Retroactive `16,384` `at_height` Entry Bound Creates Unbounded Post-`at_height` `0x0b` Scan DoS in Tier-1 While Tier-2 `NameHistoryCursor.entries_seen <= 16384` Retroactively Bricks Historical Queries

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §1.2` (line 38): `max_name_history_entries = 16384` is *"counted **non-retroactively** over strictly confirmed entries of the target registration with `confirmed_height <= at_height`, or full lineage when `at_height` is omitted ... so eternal origins and historical credentials at earlier heights never hit a retroactive cliff"*.
  - `spec/SPEC-02-ledger-and-names.md §3.3` (line 153) & `§7` (line 330): *"On historical `at_height` queries, the `16,384`-entry cap counts strictly confirmed updates with `confirmed_height <= at_height` (never bricking an unbroken historical query at `at_height` because of later lifetime renewals)."*
  - `spec/SPEC-05-contracts-and-credentials.md §4.1` (line 105): verifiers scan confirmed owner-authored `0x0b` frames across the registration's full confirmed `updates[]` history.
  - `profiles/PROFILE-artifact-v1.md §3` (line 53): *"Cumulative `entries_seen` carried across pages in `NameHistoryCursor` MUST satisfy `1 <= entries_seen <= 16,384` (strictly **`entries_seen > 16,384`** refuses **`NAME_HISTORY_UNAVAILABLE`**, 100% Tier-1 parity!)."*
  - `schemas/profile-artifact.schema.json:155`: `"entries_seen": { "type": "integer", "minimum": 1, "maximum": 16384 }`.
- **Security Invariant Violated:**
  - `SPEC-02 §7` (bounded-work DoS protection on history walks) vs `SPEC-02 §1.2` / `SPEC-05 §4.1` (non-retroactive eternal credential survival) and `SL-ARTF-005` (Tier-1/Tier-2 parity).
- **Adversary Preconditions:**
  - **DoS side (Tier-1):** Any attacker controlling a Namecoin name registration who anchors an eternal credential/notary act at entry `#1` (`h = 100`), then broadcasts `N >> 16,384` (e.g. `100,000+`) cheap `SIGHASH_ALL` self-updates on that registration (keeping continuous custody so `stop-at-h_seg` never triggers!), and presents that credential to victim Tier-1 verifiers.
  - **Retroactive bricking side (Tier-2):** Any honest long-lived issuer (or post-`0x13` retired registration) that accumulates `> 16,384` total unbroken updates across its lifetime while having `<= 16,384` updates at `at_height`.
- **Step-by-Step Exploit Construction:**
  1. **Attack 1 — Tier-1 Unbounded `0x0b` Walk DoS:**
     - Adversary registers `id/spam`, publishes `link.cred = C`, anchors an eternal credential at `h = 100` (update `#1`), and then mines `200,000` `SIGHASH_ALL` self-updates (`OP_0` or `{}`) over subsequent blocks (zero custody break!).
     - Victim Tier-1 verifier verifies the credential at `at_height = 100`:
       - Because `entries(confirmed_height <= 100) == 1 <= 16,384`, `resolve_name(at_height=100)` does NOT trigger `NAME_HISTORY_UNAVAILABLE`.
       - Because custody never broke, `stop-at-h_seg` NEVER fires!
       - To verify absence of `0x0b` breaks (`SPEC-05 §4.1`), the verifier MUST parse and validate `prev_input`, `SIGHASH_ALL`, and `OP_RETURN` on **all `200,000` post-`at_height` updates** with zero protocol bound!
     - Conversely, if a clean-room Tier-1 verifier caps the `0x0b` scan at `16,384` total updates, it **diverges** and retroactively bricks honest eternal credentials whenever an issuer exceeds `16,384` total updates!
  2. **Attack 2 — Tier-2 SPV Retroactive Historical Cliff:**
     - An issuer with `50` updates at `at_height = 100` and `16,385` cumulative unbroken updates at tip cannot be verified at `at_height = 100` via `seallink-tier2-name-history/1`:
     - When pagination reaches update `#16,385`, `NameHistoryCursor.entries_seen` exceeds `"maximum": 16384` (`schemas/profile-artifact.schema.json:155`) -> refuses **`WIRE_MEMBER` / `NAME_HISTORY_UNAVAILABLE`**, directly breaking Tier-1 parity and violating `SPEC-02 §1.2` / `§7`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §1.2` made the `16,384` cap non-retroactive (`confirmed_height <= at_height`) for `resolve_name`, without resolving the fundamental tension that `0x0b` compromise breaks are **retroactive** across the unbroken segment (requiring scanning `confirmed_height > at_height` up to tip or `h_seg`) and without updating `NameHistoryCursor.entries_seen` (`maximum: 16384`) to distinguish `entries_le_at_height` from total scanned updates.
- **Expected Negative Control:**
  - Spec MUST reconcile Tier-1 `0x0b` scan bounds and Tier-2 `entries_seen` consistently: either (a) explicitly enforce a fixed upper bound on unbroken post-`at_height` updates scanned for `0x0b` (documenting the exact bound across both Tier-1 and Tier-2, e.g., requiring `0x13` voluntary rebind strictly before `16,384` updates as `SPEC-02 §7` already warns — and matching `entries_seen <= 16384` on Tier-2!), OR (b) split `NameHistoryCursor.entries_seen_at_height` (`<= 16384`) from total pagination count while bounding post-`at_height` `0x0b` scans to a defined constant (e.g., `max_post_at_height_0x0b_entries`) so neither unbounded DoS nor silent Tier-1/Tier-2 divergence occurs.

---

### H-S2-08: `256`-Block Cold Spend-Scan Window Misclassifies Legitimate `single_use_1_of_2` Consumption (`> 256` Blocks After Creation) as `absent_from_utxo = true` -> Permanent Irreversible `SEAL_SPENT` Closure

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §2.2` (line 68): *"emitting `absent_from_utxo = true` when both `gettxout` modes return `null` and either bounded cold spend scanning (`<= 256` blocks) finds no spending tx OR an unhinted **simple revocable seal** (`revocation_seal`, `stop_seal`, grant/credential revocation) was spent `> 256` blocks after creation (`SL-LDGR-011 -> SEAL_SPENT`, `D24-FIX-09`), while failing closed **`CHAIN_UNHEALTHY`** when an unhinted **state-carrying continuation/log seal** (`0x0f`/`0x0c`/`0x14`, `binding_seal`/`status_seal`/`recovery_seal`/`roster_seal`/`guardian_slot`) spend scan exceeds `256` blocks (`SPENDER_SCAN_LIMIT_EXCEEDED`)"*
  - `spec/SPEC-02-ledger-and-names.md §6.2` (`SL-LDGR-012`, line 307): *"Spent via branch `1` (`issuer`), OR spent without valid `0x11` frame, OR **absent from UTXO with unknown branch** -> `revoked` -> **Write permanent `closure(cause="SEAL_SPENT", subject={"subject_id": grant_id, "subject_kind": "grant"})` to journal** -> `SEAL_SPENT`."*
  - `spec/SPEC-06-grants-and-delegation.md §2.1` (`SL-GRNT-006`, line 64): *"If transport omits `use_txid` while the `single_use` seal's `outputs[vout].spent_by_txid` on the active chain resolves to a confirmed branch-`0` `0x11` spend committing `invocation_content_addr`, the verifier MUST auto-derive `use_txid = spent_by_txid`"*
- **Security Invariant Violated:**
  - `SL-LDGR-012` (branch-aware single-use attribution; legitimate grantee `0x11` consumption MUST NOT be misclassified as issuer revocation and MUST NOT be permanently bricked).
- **Adversary Preconditions:**
  - Any legitimate `single_use` grant whose seal was created at height `h_create` and whose validity window spans `> 256` blocks (e.g., 7 days = `1,008` blocks, completely standard), when the grantee spends branch `0` + `0x11` at `h_use > h_create + 256` (`~42` hours after creation) and either (a) transport omits `use_txid` relying on `SPEC-06 §2.1` auto-derivation, OR (b) an attacker replays an unrelated/earlier invocation signed by the grantee (or triggers an unhinted cold seal check) without supplying `use_txid`!
- **Step-by-Step Exploit Construction:**
  1. Issuer creates a `single_use_1_of_2` seal `S` at `h = 500,000` for a 7-day grant `G` (`[500,000, 501,008)`).
  2. At `h = 500,300` (`300 > 256` blocks after `h = 500,000`), Grantee signs `seallink-invocation/1` (`Inv`) and confirms `T_use` spending `S` via branch `0` with `OP_RETURN 0x11(content_addr(Inv))`.
  3. Grantee (or a network relay omitting optional transport `use_txid` per `SPEC-06 §2.1`) delivers `Inv` to the Effect Executor without `use_txid`.
  4. The Executor's cold Tier-1 adapter runs `SPEC-02 §2.2` line 68 for `S`:
     - Both `gettxout` calls return `null` (because `T_use` spent `S`).
     - Bounded cold spend scan searches `[500,000 .. 500,256]` (256 blocks) and does NOT find `T_use` at `500,300`.
     - Because `single_use_1_of_2` is NOT listed among the `CHAIN_UNHEALTHY`-failing state-carrying seals (`0x0f`/`0x0c`/`0x14`, `binding_seal`/`status_seal`/`recovery_seal`/`roster_seal`/`guardian_slot`), the adapter emits `absent_from_utxo = true` with `spent_by_txid` omitted!
  5. At `SPEC-06 §4` Step 10c -> `SPEC-02 §6.2` line 307: seeing `absent_from_utxo = true` with unknown branch, the verifier **writes a permanent durable `closure(cause="SEAL_SPENT", subject={"subject_id": grant_id, "subject_kind": "grant"})` into `FencedJournal`** and refuses `SEAL_SPENT`!
  6. Even if Grantee immediately retries WITH explicit `use_txid = txid(T_use)`, `SPEC-06 §4` Step 6a reads the permanent `grant` closure in `FencedJournal` and permanently refuses **`GRANT_CLOSED`** — the grantee's paid-for single-use grant is irreversibly destroyed!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §2.2` line 68 enumerated the `CHAIN_UNHEALTHY` (`SPENDER_SCAN_LIMIT_EXCEEDED`) protection for continuation/origin/log seals, overlooking that `single_use_1_of_2` seals are ALSO branch-semantic (where an unfound spend CANNOT distinguish legitimate grantee consumption from issuer revocation!). Treating an exhausted `256`-block scan as `absent_from_utxo = true` collides catastrophically with `SPEC-02 §6.2`'s permanent closure write! (And for `0x0a`/`0x05` revocable credentials/notary acts, an unhinted spend `> 256` blocks after creation loses `CRED_REVOKED_FOR_CAUSE` cause attribution and emits `SEAL_SPENT` instead.)
- **Expected Negative Control:**
  - `SPEC-02 §2.2` MUST classify `single_use_1_of_2` grant seals alongside state-carrying seals: an unhinted spend scan exceeding `256` blocks (where `gettxout == null` and no spender was located) MUST fail closed with retryable **`CHAIN_UNHEALTHY`** (or non-closing `SEAL_UNAVAILABLE`, requiring the presenter to supply `use_txid`), and MUST NEVER emit `absent_from_utxo = true` triggering a permanent `SEAL_SPENT` closure!

---

### H-S2-09: `SL-IDEN-004` `recent_block_height` Continuity Walk & `retired_before_height` Ambiguities (`has_baseline == false`, Same-Block `K1->K2->K1` Split-Brain, Non-`SIGHASH_ALL` Inert `{}` Handling, and `P1->P2->P1` Refusal Code)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §1.2` (`SL-IDEN-004`, line 44): *"`owner_policy` and the canonical policy hash of `link.grant` MUST remain unchanged across every step from the grant's `recent_block` through the tip (detecting even `K1 -> K2 -> K1` rotations for grants issued before the rotation ...) ... An owner-signed (`SIGHASH_ALL`) change or removal of `link.grant` ... writes a durable cause- and epoch-scoped `NAME_ROLE_CHANGED` closure pinned by `retired_before_height` (the height of the update removing that policy, or `tip_height + 1` for a mempool update) — so grants with `recent_block < retired_before_height` remain closed permanently, while for confirmed `A -> B -> A` returns both stateful and freshly started verifiers yield identical verdicts for new grants whose `recent_block >= retired_before_height`."*
  - `spec/SPEC-02-ledger-and-names.md §3.3` items 3–4 (`SL-LDGR-007`, lines 151–152).
  - `spec/SPEC-06-grants-and-delegation.md §1.4` (`SL-GRNT-004`, line 37) & `§4` Steps 6c, 7c, 10a, 10b, 10c (lines 147, 152, 156–158).
- **Security Invariant Violated:**
  - `SL-IDEN-004` (deterministic role continuity across `K1 -> K2 -> K1` rotations; stateful vs freshly-started verifier convergence).
- **Adversary Preconditions:**
  - Adversary holds a grant `G` signed by a rotated/compromised `link.grant` key `K1`, OR exploits a same-block `K1 -> K2 -> K1` / pre-registration `recent_block` / intermediate non-`SIGHASH_ALL` renewal / intermediate `P1 -> P2 -> P1` rotation against clean-room Go/Rust verifiers.
- **Step-by-Step Exploit Construction:**
  1. **Gap A (`has_baseline == false`: `recent_block_height < h_firstupdate` or prior to first owner-authored `link.grant`):**
     - Suppose `id/alice` registers at `h = 100` (`K1`), rotates `K1 -> K2` at `h = 105`, and rotates `K2 -> K1` at `h = 110`.
     - Notice `SPEC-06 §1.4` / `§4` Step 10 only requires `h_firstupdate <= h_anchor` (for sealed grants) and `recent_block_height <= not_before_height` — it NEVER requires `recent_block_height >= h_firstupdate`!
     - Attacker constructs grant `G` signed by compromised `K1` with `recent_block = block_hash(95)` (`95 < h_firstupdate = 100`!) and either `window_only` (`[115, 125)`, `115 - 95 = 20 <= 432`) or sealed anchor at `h_anchor = 111` (`100 <= 111`, `95 < 111 <= 95 + 432`)!
     - During `resolve_role_policy(..., recent_block_height = 95)`: zero updates exist at `confirmed_height <= 95` (`has_baseline == false`!).
     - `SPEC-03 §1.2` NEVER specifies what `has_baseline == false` means:
       - A clean-room verifier that skips continuity scanning when `has_baseline == false` (or sets baseline only at the latest update `110`) **completely misses the `K1 -> K2 -> K1` rotation at `h = 105` and ADMITS the revoked grant `G`!**
       - Conversely, if `id/alice` NEVER rotated (`h = 100: K1`), one clean-room implementation refusing `has_baseline == false` with `NAME_ROLE_CHANGED` (writing a permanent closure!) diverges from one refusing `CHAIN_RECENCY_INVALID` or admitting!
  2. **Gap B (Same-block `K1 -> K2 -> K1` stateful vs freshly-started split-brain on `retired_before_height`):**
     - Suppose at block `h = 150`: `u_1 (h = 150, tx_idx = 1)` rotates `K1 -> K2` (`retired_before_height = 150`), and `u_2 (h = 150, tx_idx = 2)` rotates `K2 -> K1`.
     - A new grant `G_new` is issued with `recent_block = block_hash(150)` (`recent_block_height = 150`) and anchored at `151`.
     - Durable closure rule (`SPEC-03 §1.2`): `recent_block (150) < retired_before_height (150)` is **FALSE** (does NOT close `G_new`).
     - History walk: an implementer iterating `confirmed_height >= recent_block_height` (`150 >= 150`) encounters `u_1 (K2 != K1)` and **REFUSES `NAME_ROLE_CHANGED`**, whereas an implementer computing baseline at `<= 150` (yielding `u_2 = K1`) and iterating strictly `confirmed_height > 150` **ADMITS `G_new`**!
     - Conversely, if `u_1 (h = 150)` rotates `K1 -> K2` and `u_2 (h = 160)` restores `K2 -> K1`, a grant signed during the revoked window `[150, 159]` with `recent_block = 155` bypasses the durable `retired_before_height = 150` closure (`155 < 150` is FALSE — the closure should track `retired_before_height = 160` or the end of the non-`K1` span, though the cold walk catches baseline `K2` at `<= 155`!).
  3. **Gap C (Same-policy non-`SIGHASH_ALL` self-update inside `(recent_block, tip]`):**
     - `u_0 (h = 100, P1, SIGHASH_ALL, link.grant = K1)` -> grant `G` issued at `recent_block = 105` -> `u_1 (h = 110, P1, non-SIGHASH_ALL 0x81, inert effective value = {})` -> `u_2 (h = 115, P1, SIGHASH_ALL, link.grant = K1)`.
     - `SPEC-02 §3.3(4)` says `u_1` suspends `writer_verified` only until `u_2` recovers it, while `SPEC-02 §3.3(3)` says `u_1` produces effective value `{}` (which lacks `link.grant`). Clean-room implementers diverge on whether `u_1`'s inert `{}` trips `link.grant != K1` and permanently writes a `NAME_ROLE_CHANGED` closure closing `G`!
  4. **Gap D (Intermediate `owner_policy` rotation `P1 -> P2 -> P1` keeping `link.grant = K1`):**
     - `SPEC-03 §1.2` requires `owner_policy` unchanged across `[recent_block, tip]`, without specifying whether an intermediate `P1 -> P2 -> P1` rotation (where tip `owner_policy == P1` and `link.grant` stayed `K1`) emits closing `NAME_ROLE_CHANGED` or non-closing `NAME_OWNER_MISMATCH`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-03 §1.2` describes `SL-IDEN-004` in high-level prose (*"unchanged across every step from `recent_block` through the tip"*) without specifying the exact boundary semantics for `has_baseline == false`, `confirmed_height == recent_block_height`, inert non-`SIGHASH_ALL` steps, and intermediate `owner_policy` round-trips.
- **Expected Negative Control:**
  - Specify the exact algorithm in `SPEC-03 §1.2`: (1) compute baseline strictly from all confirmed updates with `confirmed_height <= recent_block_height`; if `has_baseline == false` OR baseline `owner_policy != expected_owner_policy` OR baseline `link.grant != expected_role_hash`, fail deterministically (specifying exact refusal code and non-closing vs closing semantics, and scanning `confirmed_height > recent_block_height` uniformly); (2) skip non-`SIGHASH_ALL` same-policy updates (`owner_authored == false && new_spk == prev_spk`) for `link.grant` closure while refusing `owner_policy` changes (`new_spk != prev_spk`) with one explicit refusal code (`NAME_OWNER_MISMATCH` vs `NAME_ROLE_CHANGED`); (3) define `retired_before_height` as the restoration height (or `u_remove.confirmed_height + 1` when `u_remove` was the final state of its block) so stateful closures and fresh walks match on every `recent_block_height`.

---

### H-S2-10: `SLNK` `OP_RETURN` Framing & `ChainView` Extraction Ambiguities (Malformed `"SLNK"` Boundary, Third-Party Multi-`OP_RETURN`, `0x20..0x2f` `loc_type`, Optional `ChainViewOutput.value_sat`, Empty `opreturns: []`, and `update` vs `txs` Precedence)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §5.2` (`SL-LDGR-010`, lines 214, 264, 266–271) & `registry/opreturn-actions.json`.
  - `spec/SPEC-02-ledger-and-names.md §2.2` (`SL-LDGR-015`, lines 68–69).
  - `conformance/schemas/chainview.schema.json`: `ChainViewOpReturn` (lines 44–53, `value_sat` required), `ChainViewConfirmedNameUpdate` (lines 112–113: `opreturn_hex` & `opreturns[]`), `ChainViewOutput` (lines 192–202: **`value_sat` optional**!), `ChainViewTx` (lines 216–233: `outputs{}`, `opreturn_hex`, `opreturns[]`).
- **Security Invariant Violated:**
  - `SL-LDGR-010` (deterministic, unambiguous `SLNK` `OP_RETURN` frame extraction across Tier-1 adapters, Tier-2 SPV, and clean-room Go/Rust/Python verifiers).
- **Adversary Preconditions:**
  - Adversary mines a Namecoin transaction carrying non-standard/multiple `OP_RETURN` outputs (consensus-valid in Namecoin blocks; `-datacarrier` is relay policy only) or supplies a schema-valid `ChainView` snapshot exploiting omitted `value_sat` / empty `opreturns: []` / `update` vs `txs` divergence.
- **Step-by-Step Exploit Construction:**
  1. **Non-canonical / truncated `"SLNK"` detection boundary:** Mine an owner-authored `OP_NAME_UPDATE` (or anchor tx) carrying `6a 04 534c4e4b` (`OP_RETURN PUSH4 "SLNK"`, 6 bytes), `6a 05 534c4e4b 0b` (7 bytes), or `6a 4c 05 534c4e4b 0b 2a 01 <32B> <8B> 00` (`OP_PUSHDATA1` header push) — alone OR paired with a valid 50B `SLNK` output!
     - `SPEC-02 §5.2` line 267 specifies *"At most ONE `SLNK` `OP_RETURN` output per transaction, strictly `value_sat == 0`, total script `9 <= len <= 83` bytes starting with `6a 05 534c4e4b <action:1B>`"*.
     - Parser A identifies `SLNK` candidates by `script.startswith(6a 05 534c4e4b)` -> ignores `6a 04 534c4e4b` and `6a 4c 05 534c4e4b ...` as foreign `OP_RETURN`s!
     - Parser B identifies `SLNK` candidates by decoding the first push after `0x6a` and checking `push1.startswith(b"SLNK")` -> rejects both with `CHAIN_FRAME_INVALID` (and treats them as duplicate `SLNK` outputs when paired with a valid `SLNK` frame)!
  2. **Arbitrary non-`SLNK`, non-`SLSC` `OP_RETURN` outputs:** Mine an anchor tx (e.g., `0x01`, `0x09`, `0x14`) or `OP_NAME_UPDATE` carrying `vout 0 = valid SLNK` + `vout 2 = 6a 04 4f4d4e49` (arbitrary non-`SLNK`, non-`SLSC` `OP_RETURN`). `SPEC-02 §5.2` line 264 explicitly mandates ignoring `SLSC` (without even fixing whether `SLSC` is `6a 04 534c5343` or `6a 05 534c5343 <act>`), leaving arbitrary third-party `0x6a` outputs unspecified (ignore vs `CHAIN_FRAME_INVALID`!).
  3. **Advisory range `0x20..0x2f` `loc_type` & `version` ambiguity:** Mine an owner-authored `OP_NAME_UPDATE` with `action = 0x20`, `version = 0x01`, `loc_type = 0x02` (`bt_v2`, 74B) or `loc_type = 0x06` (74B). `SPEC-02 §5.2` line 270 says *"verifies standard 42B/74B `SLNK` v1 framing (`CHAIN_FRAME_INVALID` if malformed) and then safely ignores well-formed frames"*, while `registry/opreturn-actions.json` omits `0x20..0x2f` from `actions[]` (so `allowed_locators` is undefined, and `SPEC-02 §5.2` line 259 says `0x02` is *"allowed on `0x02 BATCH_ANCHOR` only"*!). Go/Rust verifiers diverge between accepting `0x00..0x05` vs `0x00,0x01,0x03..0x05`!
  4. **Optional `ChainViewOutput.value_sat` bypass in Go/Rust:** In `conformance/schemas/chainview.schema.json:195`, `ChainViewOutput` only requires `["script_pubkey_hex"]` (`value_sat` is optional!). A Go/Rust implementation deserializing `ChainViewOutput` into a struct with `ValueSat uint64` silently defaults omitted `value_sat` to `0`, **accepting a `6a` output whose zero-value invariant was never provided**, whereas an `Option<u64>` implementation fails closed `CHAIN_FRAME_INVALID`!
  5. **Empty `opreturns: []` vs `outputs{}` & `ChainViewConfirmedNameUpdate` vs `chain.txs[u.txid]` precedence:**
     - If `ChainViewTx` contains `"opreturns": []` (explicit empty list!) alongside a `6a` entry in `outputs{}`, key-presence precedence (`opreturns[] > 6a outputs{}`) returns 0 frames while truthiness precedence (`if tx.opreturns:`) falls through to `outputs{}`!
     - On a name update `u`, `ChainViewConfirmedNameUpdate` carries non-deprecated `opreturn_hex` (no `value_sat`!) and `opreturns[]`, while `chain.txs[u.txid]` may ALSO carry `outputs{}` / `opreturns[]`; `SPEC-02 §2.2` never defines precedence between `update.{opreturns,opreturn_hex}` and `chain.txs[u.txid]`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §5.2` defines the valid `SLNK` grammar but does not give a crisp byte-level predicate partitioning `0x6a` outputs into `{SLNK_candidate, SLSC_ignored, foreign_ignored_or_rejected}`, leaves `0x20..0x2f` `allowed_locators` unregistered, and `chainview.schema.json` makes `ChainViewOutput.value_sat` optional and leaves `update` vs `txs` precedence unstated.
- **Expected Negative Control:**
  - Normatively define the exact `0x6a` classifier: e.g., any `0x6a` output whose bytes match `6a 05 534c5343` (or `6a 04 534c5343`?) is `SLSC` (ignored); specify exact `SLNK` candidate trigger (e.g., `6a 05 534c4e4b` vs any push-1 containing `"SLNK"` prefix) AND whether non-`SLNK`/non-`SLSC` `0x6a` outputs are ignored; register explicit `allowed_locators` for `0x20..0x2f` (`["0x00","0x01","0x03","0x04","0x05"]`); require `value_sat` on every `6a` `ChainViewOutput` (failing closed if omitted); and specify exact key-presence vs non-empty semantics for `opreturns[]` and `update` vs `chain.txs[u.txid]` precedence.

---

### H-S2-11: `ChainView` Schema-vs-Prose & Clean-Room Type-Safety Gaps (`sighash_bytes: []` Vacuous `all()`, `confirmed_height`+`in_mempool`, `best_header_height < tip_height` Signed/Unsigned Split, `expired`/`expires_at_height` Override, `names` vs `name_registrations`, and `rebracket_tip` Clock Bounds)

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `conformance/schemas/chainview.schema.json`:
    - Lines 54–76 (`ChainViewOwnerPolicy` references full `ScriptPolicy`, not `OwnerScriptPolicy`);
    - Lines 77–91 (`ChainViewPrevInput.sighash_bytes` has NO `minItems: 1`);
    - Lines 92–115 (`ChainViewConfirmedNameUpdate` makes `prev_input` optional even when `op == "NAME_UPDATE"`);
    - Lines 116–140 (`ChainViewNameUpdate`, reused in `ChainViewMempoolUpdate`, permits `confirmed_height` + `block_hash` on a mempool update);
    - Lines 155–168 (`ChainViewLineage` has undocumented `expired`, `expires_at_height`, and `updates` has NO `minItems: 1`);
    - Lines 203–237 (`ChainViewTx` permits `confirmed_height` AND `in_mempool: true` simultaneously, and `block_hash` without `confirmed_height`);
    - Lines 295–345 (`comparison_peers` has NO `minItems: 1`; `blocks`/`block_times`/`txs`/`outputs` lack `propertyNames`; `rebracket_tip` makes `now`/`header_time`/`first_sight`/`clock_watermark` optional; `clock_source` optional).
  - `spec/SPEC-02-ledger-and-names.md §1.2` (line 38), `§2.2` (lines 63–69), `§3.3` (line 150), `§4` (lines 180–195).
- **Security Invariant Violated:**
  - `SL-LDGR-015` / `SL-LDGR-008` / `SL-LDGR-007` (fail-closed `ChainView` snapshot validation and cross-language determinism between Python, Go, and Rust).
- **Adversary Preconditions:**
  - Faulty/compromised RPC adapter or conformance/clean-room test fixture producing a schema-valid `ChainViewSnapshot` hitting any of these 6 schema-vs-prose gaps.
- **Step-by-Step Exploit Construction:**
  1. **`sighash_bytes: []` vacuous-truth bypass:** Set `prev_input = {"txid": ..., "vout": 0, "sighash_bytes": [], "witness_policy": P1}` on an `OP_NAME_UPDATE` (valid under `chainview.schema.json:84-88`!). Any Go/Rust/Python verifier computing `all(b == 0x01 for b in sighash_bytes)` without checking `len(sighash_bytes) >= 1` (and matching `prev_owner_policy`'s threshold `m`) vacuously evaluates `SIGHASH_ALL == true` and promotes a witnessless/malformed update to `owner_authored = true`!
  2. **`best_header_height < tip_height` signed vs unsigned split:** Set `best_header_height = 99`, `tip_height = 100` (`LAG = 1`). `SPEC-02 §2.2` line 63 checks `best_header_height - tip_height <= LAG` without requiring `best_header_height >= tip_height`: Python signed int computes `-1 <= 1` (**ADMITS corrupted node state!**), while Go/Rust `uint64` wraps to `u64::MAX > 1` (refuses `CHAIN_UNHEALTHY`) or panics!
  3. **`ChainViewLineage.expired` / `expires_at_height` override trap:** `chainview.schema.json:162-163` exposes `expired` and `expires_at_height` while `SPEC-02 §2.2` line 69 never mentions them and `SPEC-02 §1.2` forbids `ChainView` from overriding `name_expiry_blocks`. A clean-room verifier honoring `expired: true` on a historical `at_height` query falsely refuses `NAME_EXPIRED` on eternal credentials; one honoring `expired: false` / inflated `expires_at_height` resurrects expired names!
  4. **Simultaneous `confirmed_height` + `in_mempool: true` & `blocks` non-1-to-1 fork collision:** `ChainViewTx` allows both `confirmed_height: 100` and `in_mempool: true` (causing divergence between `is_confirmed` vs `is_mempool` precedence), and `SPEC-02 §2.2` defines `blocks` as 1-to-1 unique active-chain heights `<= tip_height` and `block_times` as monotonic `<= tip_median_time_past` without assigning a refusal code if violated (allowing two conflicting fork hashes mapped to height `100` to both pass `blocks[tx.block_hash] == tx.confirmed_height` if uniqueness isn't checked!).
  5. **`rebracket_tip` missing `first_sight` / `clock_watermark` bounds & omitted `clock_source`:** `SPEC-02 §2.2` line 66 checks `rebracket_tip.now >= clock_watermark`, `rebracket_tip.now >= chain.now`, and `header_time - rebracket_tip.now <= S`, omitting `rebracket_tip.first_sight - rebracket_tip.now <= S`, `rebracket_tip.now >= rebracket_tip.clock_watermark`, and failing closed when `rebracket_tip.now` is omitted (or when `clock_source` is omitted on non-`regtest`).
  6. **`names` vs `name_registrations` lookup precedence:** `SPEC-02 §2.2` never documents lookup precedence or conflict handling when a pinned `(name, registration)` exists in `name_registrations[name][]` alongside a newer registration (or duplicate entry) in `names[name]`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `conformance/schemas/chainview.schema.json` lacks tight constraints (`minItems: 1`, mutual exclusion of `confirmed_height` and `in_mempool`, `OwnerScriptPolicy` vs `ScriptPolicy`, `propertyNames`), and `SPEC-02 §2.2` omits explicit refusal codes and precedence rules for these adapter edge cases.
- **Expected Negative Control:**
  - Tighten `chainview.schema.json` (`sighash_bytes` `minItems: 1` when `witness_policy` is a supported `OwnerScriptPolicy`, mutual exclusion of `confirmed_height` and `in_mempool: true`, `comparison_peers` `minItems: 1`, `propertyNames` on `blocks`/`block_times`/`txs`/`outputs`, remove or explicitly mark `expired`/`expires_at_height` as ignored advisory metadata), require `best_header_height >= tip_height` (`CHAIN_UNHEALTHY`), require `blocks` height uniqueness & `blocks[tip_hash] == tip_height` (`CHAIN_UNHEALTHY`), enforce `rebracket_tip.first_sight - rebracket_tip.now <= S` & `rebracket_tip.now >= rebracket_tip.clock_watermark` (`CHAIN_CLOCK_ERROR`), and explicitly document `names` vs `name_registrations` lookup semantics in `SPEC-02 §2.2`.

---

### H-S2-12: Tier-2 SPV Consensus & Boundary Gaps (Unseeded Regtest `headers[0].height > 0` Genesis/Cursor-Fork Bypass, Unsigned `actual_timespan` Underflow, Multi-`CNameScript` `tx` / Multi-`OP_NAME_NEW` `prevout_tx` Mis-Indexing, and Non-SealLink Registrar `P2WSH` BIP-143 Deadlock)

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `profiles/PROFILE-artifact-v1.md §3` (lines 55–56, 68, 80–82) & `§3.1` (lines 93, 101).
- **Security Invariant Violated:**
  - `SL-ARTF-005` / `SL-ARTF-006` (consensus-exact Namecoin SPV header validation, PoW retarget integrity, and binary-safe `CNameScript` transaction parsing).
- **Adversary Preconditions:**
  - Malicious Tier-2 SPV server serving crafted `seallink-tier2-name-history/1` pages (on regtest for Gap 1; on mainnet or synthetic retarget boundaries for Gaps 2–4).
- **Step-by-Step Exploit Construction:**
  1. **Gap 1 — Unseeded regtest `headers[0].height > 0` genesis & cross-page fork bypass:**
     - On `network == "regtest"` with `trusted_checkpoint == null`, `PROFILE-artifact-v1.md §3.1` line 93 checks genesis hash ONLY *"On `height == 0`"* — it NEVER mandates `headers[0].height == 0` when `trusted_checkpoint == null`!
     - Server sends Page 1 with `headers = [0..10]` (Fork A, `u_0` at `h = 1`, `last_block_hash = H_1_A`), then Page 2 (`trusted_checkpoint == null`) with `headers = [50..60]` (an unanchored synthetic Fork B starting at `height = 50`!).
     - Because `height == 0` is never encountered, genesis hash is never checked; because `expected_cursor.height == 1` is absent from `headers[50..60]`, `headers[height].block_hash == last_block_hash` is skipped! A completely disconnected fake fork passes Page 2!
  2. **Gap 2 — Unsigned `actual_timespan` subtraction underflow (`16×` difficulty forgery):**
     - `PROFILE-artifact-v1.md §3.1` line 101 writes: *"Clamp `actual_timespan = block[H - 1].nTime - block[nHeightFirst].nTime` strictly to `[302400, 4838400]`"* without warning that `nTime` subtraction MUST be **signed**!
     - Because Namecoin `nTime` is a `uint32` and only needs `nTime > MTP(11)` (not strict per-block monotonicity), a synthetic/reorged retarget epoch with `nTime(H - 1) < nTime(nHeightFirst)` underflows `uint32`/`uint64` subtraction in Go/Rust to `~2^32`, clamping to **`4838400`** (4× easier target!) instead of **`302400`** (4× harder target!) — a **16× difficulty relaxation**!
  3. **Gap 3 — Multi-`CNameScript` `tx` (`OP_NAME_NEW` + `OP_NAME_UPDATE`) & multi-`OP_NAME_NEW` `prevout_tx` locator ambiguity:**
     - Namecoin consensus (`CheckNameTransaction`) allows a single `nVersion = 0x7100` transaction to contain `vout 0 = OP_NAME_NEW` alongside `vout 1 = OP_NAME_UPDATE` (and allows `prevout_tx` to contain multiple `OP_NAME_NEW` outputs or an `OP_NAME_NEW` + change output both spent by `tx`).
     - `PROFILE-artifact-v1.md §3` item 6 (line 80) states *"Locate Namecoin outputs in `tx.vout[]` and `prevout_tx.vout[]` strictly via binary-safe consensus `CNameScript` parsing"*, without specifying that: (a) on `tx`, the target output MUST be filtered strictly to `OP_NAME_FIRSTUPDATE | OP_NAME_UPDATE` (ignoring co-occurring `OP_NAME_NEW` outputs), and (b) on `prevout_tx`, `prev_output` MUST be selected strictly by `prevout_tx.vout[vin[name_in_idx].prev_vout]` matching the exact input spending the `OP_NAME_*` output (never scanning for the first `CNameScript` in `prevout_tx.vout[]`, and never matching a co-spent non-name change output of `prevout_tx`!).
  4. **Gap 4 — Non-self-funded registrar `P2WSH` `OP_NAME_NEW` BIP-143 verification deadlock:**
     - `PROFILE-artifact-v1.md §3` item 6 (line 81) mandates: *"otherwise (non-self-funded registrar `OP_NAME_NEW`), allow any consensus-valid registrar script (**verifying BIP-143 when native SegWit** and always marking `owner_authored = false`)"*.
     - If a commercial Namecoin registrar funds `OP_NAME_NEW` with a custom native SegWit `P2WSH` script (e.g., an `OP_CSV` vault or non-SealLink template), Tier-2's `key | multisig` BIP-143 verifier CANNOT verify the registrar's `P2WSH` witness and rejects the valid registration as `TICKET_PROOF_INVALID` — even though `tx` is already PoW-mined and `owner_authored` is unconditionally `false`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - Each of these 4 consensus/implementation edge cases is either unstated (`headers[0].height == 0` when unseeded; signed subtraction for `actual_timespan`; multi-`CNameScript` disambiguation) or over-constrained (mandating BIP-143 verification of arbitrary non-self-funded registrar `P2WSH` scripts).
- **Expected Negative Control:**
  - Require `headers[0].height == 0` whenever `trusted_checkpoint == null`; specify signed integer arithmetic for `actual_timespan`; specify exact `OP_NAME_FIRSTUPDATE | OP_NAME_UPDATE` filtering on `tx.vout[]` and exact `(vin[k].prev_txid == txid(prevout_tx) && is_expected_name_op(prevout_tx.vout[vin[k].prev_vout]))` input binding; and waive BIP-143 witness verification for non-self-funded registrar `P2WSH` inputs whose `trailing_script_pubkey != new_output.trailing_script_pubkey` (relying on PoW block inclusion + `H-9`, while still marking `owner_authored = false`).

---

### H-S2-13: `0x0b KEY_COMPROMISE_BREAK` on Self-Funded `OP_NAME_FIRSTUPDATE` (`updates[0]`) Tier-1 vs. Tier-2 `name_input` Reconstruction Split + `h_c_le64` Signedness Pitfall

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §5.2` (line 229: `h_c_le64:8B`, without explicit `uint64_le` qualifier; line 266: *"covering **EVERY confirmed entry from `updates[0]` `OP_NAME_FIRSTUPDATE` through the tip** ... All semantic `SLNK` effects on name history — including `0x0b`, `0x10`, `0x13`, and ... `0x15`–`0x1f` — require an owner-authored `SIGHASH_ALL` update"*).
  - `spec/SPEC-05-contracts-and-credentials.md §4.1` item 4 (lines 104–105): *"broadcasts an owner-authored non-transfer **`OP_NAME_UPDATE`** (`new_spk == prev_spk`, `SIGHASH_ALL`) containing the 50-byte `0x0b` frame ... using the confirmed spent previous name output `name_input`"*.
  - `conformance/schemas/chainview.schema.json:92-115`: `ChainViewConfirmedNameUpdate` omits `prev_input` on `OP_NAME_FIRSTUPDATE` (`updates[0]`) and does not require `chain.txs[updates[0].txid]`.
  - `schemas/credential.schema.json:113-135`: `CredentialBreak.name_input` (`Outpoint`, required), `CredentialBreak.h_c` (`Uint53`).
- **Security Invariant Violated:**
  - `SL-CONT-009` / `SL-LDGR-010` / `SL-ARTF-005` (deterministic `0x0b` compromise-break recognition and Tier-1/Tier-2 parity).
- **Adversary Preconditions:**
  - Actor (or compromised key) mines a self-funded `OP_NAME_FIRSTUPDATE` (`updates[0]`, `owner_authored == true`) carrying a 50B `0x0b` frame with `h_c == reg_h` (e.g., revoking a same-block `h_anchor == reg_h` credential or `log_seal`), OR mines an owner-authored `OP_NAME_UPDATE` carrying a 50B `0x0b` frame with `h_c_le64 = 0xFFFFFFFFFFFFFFFF` (high bit set).
- **Step-by-Step Exploit Construction:**
  1. **Part A (`0x0b` on `updates[0]` Tier-1 vs Tier-2 split):**
     - Actor broadcasts a self-funded `OP_NAME_FIRSTUPDATE` (`updates[0]`) spending `OP_NAME_NEW` outpoint `(tx_new, 0)` with `SIGHASH_ALL` and carrying a 50B `0x0b` frame (`h_c = reg_h`, `typed_digest = H_tag("seallink-credential-break/1", JCS({... "name_input": {"txid": tx_new, "vout": 0}, "h_c": reg_h}))`).
     - In **Tier-2 SPV**, `updates[0]` (`SegWitNameUpdateProof`) includes `prevout_tx_hex` (`tx_new`), so a Tier-2 verifier reading `SPEC-02 §5.2` line 266 HAS `name_input = (tx_new, 0)` and evaluates the `0x0b` break as **ACTIVE**!
     - In **Tier-1 (`ChainView`)**, `updates[0]` (`NAME_FIRSTUPDATE`) carries `firstupdate_self_funded: true` with NO `prev_input` (`i == 0` has no `updates[i - 1]`), so a Tier-1 verifier reading `SPEC-05 §4.1` line 104 either **silently ignores `0x0b` on `NAME_FIRSTUPDATE`** (admitting the broken credential!) or fails closed with missing `prev_input`!
  2. **Part B (`h_c_le64` signed `int64` decoding pitfall):**
     - Actor broadcasts an owner-authored `OP_NAME_UPDATE` in a post-custody-break segment (`had_custody_break == true`, `current_h_seg = 200`) carrying a 50B `0x0b` frame with `h_c_le64 = ff ff ff ff ff ff ff ff` (`2^64 - 1` unsigned, `-1` signed `int64`).
     - Unsigned `uint64` decoding sees `2^64 - 1 > confirmed_height` -> refuses **`CHAIN_FRAME_INVALID`** (checked FIRST per `SPEC-02 §3.3` line 153!).
     - A clean-room Go/Rust implementation decoding `h_c_le64` as signed `int64` (since `SPEC-02 §5.2` line 229 omits `uint64_le`, unlike `0x0c`/`0x13` which write `uint32_le`!) sees `-1 <= confirmed_height` (PASS!) and then `-1 < current_h_seg (200)` -> **silently treats the malformed frame as INERT instead of refusing `CHAIN_FRAME_INVALID`!**
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-02 §5.2` line 266 evaluates `0x0b` on `updates[0]` (`OP_NAME_FIRSTUPDATE`), conflicting with `SPEC-05 §4.1` line 104 (`OP_NAME_UPDATE`) and `ChainViewConfirmedNameUpdate`'s lack of `prev_input` on `updates[0]`; and `SPEC-02 §5.2` line 229 writes `h_c_le64` without specifying unsigned `uint64_le` + `h_c <= 2^53 - 1`.
- **Expected Negative Control:**
  - Explicitly specify in `SPEC-02 §5.2` and `SPEC-05 §4.1` whether `0x0b` on `OP_NAME_FIRSTUPDATE` (`updates[0]`) is forbidden (`CHAIN_FRAME_INVALID` / ignored) or requires `prev_input` uniformly in Tier-1 and Tier-2; and explicitly specify unsigned `uint64_le` (`<Q`) decoding for `h_c_le64` rejecting any value `> confirmed_height` (and `> 2^53 - 1`).

---

### H-S2-14: Cross-Spec Contradictions on Superseded Historical Name Values, Witness Profile `W` (`0x03`, External `P2WSH` Funding Keys, `parent row_coin` `h_row == h_A`), and `SL-IDEN-003` Multi-Key Subset Dormant Pins / `either_of_2(2-of-2, BranchKeySpec)`

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - **Superseded historical owner-authored values:** `spec/SPEC-02-ledger-and-names.md §3.2` (line 138: *"superseded historical owner-authored values enforce `<= 520` B + valid UTF-8/Restricted JCS + **duplicate-key / case-fold alias checks** ... `CHAIN_SCRIPT_UNSUPPORTED` on non-minimal pushes"*) vs. `spec/SPEC-03-identity-and-custody.md §1.2` (line 44, `D20-DEC-5`: *"superseded historical owner-authored values enforce **ONLY `<= 520` B + valid Restricted JCS**; full `schemas/name-value.schema.json` ... applies strictly to the evaluated target update"*) and `profiles/PROFILE-artifact-v1.md §3` (line 71: *"strictly `<= 520` B + valid Restricted JCS"*).
  - **Witness Profile `W` contradictions:**
    - `spec/SPEC-02-ledger-and-names.md §5.1` (line 203): enumerates all Profile-`W` actions `0x01, 0x02, 0x04, 0x05, 0x07, 0x08, 0x09, 0x0a, 0x0c, 0x0d, 0x0e, 0x0f, 0x11, 0x12, 0x13, 0x14` — **OMITTING `0x03`** (contradicting `SPEC-05 §3` line 87 requiring Profile `W` on `0x03`).
    - `spec/SPEC-02-ledger-and-names.md §5.1` (line 205): does not specify whether external `P2WSH` `m-of-n` fee-funding inputs require `§3.1` sorted `pks`, distinct x-coordinates, and on-curve validation of **unused** keys in `witnessScript` (e.g., BIP-45 unsorted wallet multisigs or off-curve unused keys).
    - `spec/SPEC-02-ledger-and-names.md §5.1` (line 209): exempts `parent row_coin` from `prevout_confirmed_height < h_A` (permitting `h_row == h_A_child`), contradicting `spec/SPEC-06-grants-and-delegation.md §3` (line 100: row coins MUST be *"confirmed `<= parent.recent_block`"*, where `parent.recent_block < h_A_parent`, enabling a child grant anchor `h_A_child == h_row <= parent.recent_block` to confirm **before** its own parent grant is anchored!).
  - **`SL-IDEN-003` & `either_of_2`:**
    - `spec/SPEC-03-identity-and-custody.md §1.2` (lines 36, 43): checks dormant `{"p": H}` pins ONLY against singletons `{"m":1,"pks":[k]}` and full `op_xs` (`H_policy(owner_policy, m')`), missing strict multi-key subsets of `op_xs` (e.g., 2-of-2 over `[A, B]` when `owner_policy` is 2-of-3 `[A, B, C]` or `arbiter_or_both(A, B, arbiter)`).
    - `spec/SPEC-02-ledger-and-names.md §3.1` (lines 81, 97, 99) & `spec/SPEC-05-contracts-and-credentials.md §2.3` (lines 66–68): `either_of_2` forbids `a` from being a `2-of-2` `BranchKeySpec` while forcing `canonical_JCS(a) < canonical_JCS(b)`, making it impossible for a `2-of-2` institutional `BranchKeySpec` and a `2-of-3` / `3-of-3` `BranchKeySpec` to form an `either_party` contract seal (since `arbiter_or_both` changes contract semantics from `either_party` to `arbiter`!).
- **Security Invariant Violated:**
  - `SL-ARCH-010` (single source of truth; zero cross-spec contradiction), `SL-LDGR-009` (Profile `W` determinism), `SL-IDEN-003` (owner/role key isolation), `SL-LDGR-004` (ScriptPolicy expressiveness).
- **Adversary Preconditions:**
  - Any actor with a superseded historical `OP_NAME_UPDATE` carrying `{"Link":1}` (case-fold alias) or `{"link":"bad"}` or non-minimal push; an attacker verifying a `0x03` verdict anchor lacking Profile `W`; a child grant anchored at `h_A_child == h_row <= parent.recent_block < h_A_parent`; or a 3-key `owner_policy` publishing a dormant 2-key subset `{"p": H}` pin.
- **Step-by-Step Exploit Construction:**
  1. **Superseded historical `{"Link":1}` split:** `u_0 (h=100, SIGHASH_ALL)` publishes `{"Link":1}` (valid `<= 520` B Restricted JCS); `u_1 (h=105, SIGHASH_ALL)` publishes `{"link":{"grant":"<K>"}}`. A clean-room verifier following `SPEC-02 §3.2` line 138 refuses **`WIRE_DUPLICATE`** permanently; one following `SPEC-03 §1.2` (`D20-DEC-5`) / `PROFILE-artifact-v1.md §3` **ADMITS**! (Similarly, `u_0 = {"link":"not-an-object"}` passes `D20-DEC-5` and forces undefined behavior in `resolve_role_policy`.)
  2. **Child-before-parent anchor via `h_row == h_A`:** Parent `P` has `recent_block = 100`, row coin confirmed at `h_row = 100`, and `P` anchored at `h_A_parent = 105`. Child `C` sets `recent_block = 99` and anchors `0x01` spending `row_coin` at `h_A_child = 100 == h_row` (permitted by `SPEC-02 §5.1` line 209!). `C` confirms 5 blocks *before* `P` is anchored on chain, bypassing `h_A_child >= h_A_parent` causal ordering!
  3. **Dormant 2-key subset `{"p": H}` pin on `2-of-3` cold `owner_policy`:** Cold `owner_policy = {"kind":"multisig","m":2,"pks":[02_A,02_B,02_C]}` publishes dormant `link.cred = {"p": SHA256(JCS({"m":2,"pks":[A,B]}))}`. Neither singleton `H({"m":1,"pks":[k]})` nor full-set `H({"m":m',"pks":[A,B,C]})` catches it; `resolve_name` and Tier-2 SPV **ADMIT** the name value despite reusing two cold `owner_policy` keys!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - Independent edits across `SPEC-02`, `SPEC-03`, `SPEC-05`, `SPEC-06`, and `PROFILE-artifact-v1` left conflicting normative rules.
- **Expected Negative Control:**
  - Align `SPEC-02 §3.2`, `SPEC-03 §1.2`, and `PROFILE-artifact-v1.md §3` to ONE exact superseded-value rule (explicitly stating whether 87 case-fold aliases and non-minimal pushes apply to superseded updates, and treating invalid `link` sub-structures in superseded updates deterministically); add `0x03` to `SPEC-02 §5.1` line 203; clarify whether external `P2WSH` funding inputs require `§3.1` key sorting/on-curve checks; require `h_row < h_A_child` (or `h_A_child >= h_A_parent` alongside `h_row <= parent.recent_block`); and check sub-branch / subset hashes (or document the exact subset boundary) in `SPEC-03 §1.2`.

---

## 4.3 Surface 3: Origin & Guardianship State Machine (`surf3-origin` — 20 Canonical Hypotheses)

### `H-S3-01`: Permanent Unrecoverable Ward Emancipation Bricking via Pre-Trigger `unknown_unspent_spk` Burn Output or Unspent Childhood `0x0c` (`F-16` vs `SL-ORIG-002` / `D20-DEC-8`)

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §2.1(3)` (`SL-ORIG-002`, line 37): *"Whenever `guardian_policy` is present, `name_recovery.mode` MUST be `"dual_party_delayed"` (`WIRE_MEMBER`), ensuring guardian key loss or refusal at majority can never permanently lock a ward's identity."*
  - `spec/SPEC-04-origin-and-guardianship.md §5.1` (`SL-ORIG-011`, State 4, line 193): *"In BOTH paths, the emancipated `owner_policy` MUST share zero secp256k1 32-byte x-coordinates ... with `intended_owner_policy` or any pre-trigger guardian update (excluding post-trigger `B_rec` and treating missing `block_time` on pre-trigger updates fail-closed as pre-majority) or childhood `0x0c` owner policy (`GUARDIAN_TRANSFER_PENDING` if any x-coordinate overlaps; if any pre-trigger guardian update or childhood `0x0c` owner policy is an unresolved `unknown_unspent_spk` whose script/keys are hidden on chain, disjointness is undecidable and verifiers MUST fail closed `ORIGIN_STATUS_INCOMPLETE` until the policy is revealed, `D24-FIX-09` / `F-16`, `D25-FIX-10`)."*
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (`SL-ORIG-013`, lines 209, 211, 213): `D21-FIX-13` / `D22-FIX-11` (unspent self-funded `OP_NAME_FIRSTUPDATE` `unknown_unspent_spk` MUST promote cleanly), `D20-DEC-8` (superseded intermediate `0x0c` JSONs NEVER required), `D20-DEC-5` (`unsupported_script` on `B_1` MUST NEVER block State-4 emancipation via `0x0c`).
- **Security Invariant Violated:** `SL-ORIG-002` / `SL-ORIG-013` anti-lockout guarantee that hostile guardian refusal or catastrophic guardian key loss can NEVER permanently lock a ward's eternal `origin_id`, plus `D20-DEC-8` O(1) minimal backup guarantee (`{origin/1, active B_k}`).
- **Adversary Preconditions:**
  - *Variant A (Hostile Guardian):* Control of the ward's active `B_1` `owner_policy` prior to majority `T` or `seallink-capacity/1` confirmation (`h_cap`). No collusion with `disposer_pk`, `arbiter_pk`, `capacity_authority`, or `origin.issuer` is needed.
  - *Variant B (Accidental Key Loss — Zero Adversary):* Honest guardian rotates `B_1` to a cold SegWit `P2WPKH`/`P2WSH` output (or performs a childhood `0x0c` recovery onto `B_2_child` with an unspent `OP_NAME_FIRSTUPDATE` per `D21-FIX-13`) and loses the key before spending that output.
- **Step-by-Step Exploit Construction:**
  1. **Variant A (Irreversible Provably-Unspendable Burn):** Prior to majority `T` (or `h_cap`), the hostile guardian broadcasts ONE consensus-valid `OP_NAME_UPDATE` on `B_1` transferring `B_1` to a synthetic native SegWit burn scriptPubKey `OP_0 PUSH20 <20 arbitrary bytes>` (22-byte P2WPKH) or `OP_0 PUSH32 <32 arbitrary bytes>` (34-byte P2WSH) for which NO private key / witnessScript preimage exists.
  2. Every cold Tier-1 observer (`SPEC-02 §2.2, §3.2`) sees a valid unspent native SegWit v0 trailing `scriptPubKey` whose witness has never appeared on chain, so it MUST emit `owner_policy = {"kind": "unknown_unspent_spk", "spk_hex": "..."}` with `history_truncated = false`.
  3. Majority `T` arrives (and/or `capacity_authority` confirms `seallink-capacity/1` naming `subject_new_owner_policy = K_adult`).
  4. Because the hostile guardian burned `B_1`, `disposer_pk + arbiter_pk` invoke the sanctioned anti-lockout rescue path: a `dual_party_delayed` `0x0c` recovery onto a fresh registration `B_rec` owned by `K_adult` (cryptographically disjoint from all real guardian keys), maturing at `h_promo >= h_cap` (or `block_times[h_promo] >= T`), followed by `K_adult`'s confirmed `SIGHASH_ALL` self-update.
  5. Every conforming verifier evaluating State-4 emancipation checks `SPEC-04 §5.1` (`F-16`), inspects `B_1`'s pre-trigger updates, encounters the unspent burn output `unknown_unspent_spk`, and MUST fail closed **`ORIGIN_STATUS_INCOMPLETE`** forever — even with unanimous cooperation of `disposer_pk`, `arbiter_pk`, `capacity_authority`, `origin.issuer`, and the adult! Subsequent `0x0c` recoveries (`B_rec_2`, `B_rec_3`, ...) NEVER clear the brick because `B_1`'s pre-trigger history remains permanently on chain.
  6. **Variant B (Honest `D21-FIX-13` / `D20-DEC-8` Collision):** A ward completes a childhood `0x0c` recovery onto `B_2_child` (`h_promo < T`) whose `OP_NAME_FIRSTUPDATE` is unspent (`unknown_unspent_spk`, publishing only `{"link":{"origin":"<origin_id>"}}`, explicitly permitted to promote by `D21-FIX-13`). The guardian loses `B_2_child`'s key before any `OP_NAME_UPDATE`. At majority `T`, `disposer + arbiter` recover to `B_3_adult` (presenting `{origin/1, B_3_adult}` per `D20-DEC-8`). `F-16` sees unspent `unknown_unspent_spk` on childhood `B_2_child` and permanently refuses **`ORIGIN_STATUS_INCOMPLETE`**.
  7. **Variant C (Asymmetry vs `unsupported_script`):** If instead the hostile guardian transfers `B_1` pre-trigger to an unspent legacy `P2PKH` (`76 a9 14 <HASH160(K_x)> 88 ac`), `SPEC-02 §3.2` classifies it as `unsupported_script` (not `unknown_unspent_spk`), which `D20-DEC-5` (`§6` line 213) exempts from blocking `0x0c` State-4 emancipation — meaning an unspent legacy `P2PKH` key `K_x` escapes pubkey-disjointness checking while a SegWit `P2WPKH` permanently bricks the identity!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §5.1` applies `F-16` (`unknown_unspent_spk -> ORIGIN_STATUS_INCOMPLETE`) unconditionally to **both** Path 1 (cooperative handover) and Path 2 (governed `0x0c` recovery), without allowing `disposer + arbiter` (or `capacity_authority`) to overcome an unspent/burned pre-trigger `B_1` output or recognizing that an unspendable `P2WPKH`/`P2WSH` hash can NEVER be revealed on chain.
- **Expected Negative Control:** A verifier implementing `SPEC-04 §5.1` verbatim will refuse `ORIGIN_STATUS_INCOMPLETE` on a fully valid post-majority `0x0c` emancipation onto `B_rec` whenever `B_1` contains one pre-trigger unspent `unknown_unspent_spk` update (or an unspent childhood `0x0c` `B_2_child`), whereas a properly patched spec/verifier should bound `F-16` (e.g., for `P2WPKH` `unknown_unspent_spk` directly check `HASH160(pk) != spk[2:22]` against `B_rec`'s revealed keys, and for `capacity/1`-backed or governed `0x0c` emancipation distinguish unspent burn outputs from live custodian reuse, or require off-chain `B_2_child` disclosure only when unspent).

---

### `H-S3-02`: `MAX_AUTOMATON_STEPS = 1024` Budget Exhaustion by Hostile `B_1` via Valid-Syntax `0x10` Flood or Overlapping `0x13` Flood Bypassing `F-18` — Permanently Bricking `0x0c` Emergency Recovery and Emancipation

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(1)(vi)` (`D24-FIX-09` / `F-18`, line 247): *"Each active binding `B_k` allows at most `16` cancelled, intercepted, or aborted (`0x10`, `0x0c` intercept, or `aborted_b2_invalid`) `0x13` proposals ... Once `16` aborted/cancelled `0x13` proposals have occurred on `active_binding`, every subsequent `0x13` on that same `active_binding` is strictly inert (skipped prior to automaton loop scheduling, consuming `0` `MAX_AUTOMATON_STEPS` budget so a compromised hot `B_1` key can NEVER exhaust `MAX_AUTOMATON_STEPS = 1024` or brick `0x0c` emergency recovery!)."*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(3)` (line 258): *"Verifiers pre-index events cleanly (`O(N log N)`) and schedule ONLY relevant state-transition heights (status/emancipation, active `0x0c`/`0x13` proposals and deadlines, `0x10` cancels, and Step-3 activation — NEVER ordinary ward renewals, frameless State-3 renewals, routine updates, or ignored/inert `0x13` and discarded/malformed frames, all of which are skipped prior to automaton loop scheduling with zero loop-budget consumption ...), enforce a fail-closed upper bound of `MAX_AUTOMATON_STEPS = 1024` distinct non-inert scheduled event heights `H > h_bind` (refusing `ORIGIN_STATUS_INCOMPLETE` if exceeded)"*
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (`SL-ORIG-013`, line 206): `name_recovery.delay_blocks ∈ [144, 525600]`.
- **Security Invariant Violated:** `SL-ORIG-013` / `SL-ORIG-017` (`D20-DEC-5`, `F-18`): a compromised hot `B_1` key or hostile former guardian MUST NOT be able to exhaust `MAX_AUTOMATON_STEPS = 1024` or brick `0x0c` emergency recovery / State-4 emancipation while staying within `max_name_history_entries = 16,384`.
- **Adversary Preconditions:** Control of `B_1`'s `owner_policy` (the exact threat model of compromised `B_1` or hostile former guardian in State 3). Total updates sent (`~1,025`) stay far below the `16,384`-entry anti-brick cap (`FORK #3`).
- **Step-by-Step Exploit Construction:**
  1. **Vector 1 (Stray Valid-Syntax `0x10` Flood — Works for ALL `delay_blocks`, Even `144`):** At `1,025` distinct confirmed block heights `H_1 < H_2 < ... < H_1025` (all `> h_bind`, e.g., during childhood or before `0x0c` begins), the hostile guardian or compromised `B_1` owner broadcasts owner-authored `SIGHASH_ALL` `OP_NAME_UPDATE`s on `B_1` carrying syntactically valid 42-byte `OP_RETURN 0x10(<32B_dummy_hash>)` frames. None are malformed frames, none are frameless renewals, and none are `0x13` proposals (`F-18` does not apply). If pre-indexing schedules every valid owner-authored `0x10` height on `B_1`, the automaton sees `1,025 > 1024` distinct scheduled heights and refuses **`ORIGIN_STATUS_INCOMPLETE`**, permanently bricking `0x0c` recovery.
  2. **Vector 2 (Commitment-Matching `0x10(H_rec)` Flood in State 3 or Post-Cancel Replay — Defeats Target-Filtered Pre-Indexers):** Even if a verifier pre-filters `0x10` frames to only those whose 32-byte commitment matches an actual on-chain `0x0c` commitment `H_rec`:
     - *(a) State-3 Emancipation Lockout:* For any ward origin with `name_recovery.delay_blocks >= 1025` (e.g. `2000` or `4320` blocks, strictly within `[144, 525600]`), after `T_rec` (`H_rec`) confirms at `h_rec` in State 3, the hostile former guardian broadcasts `1,025` owner-authored `OP_NAME_UPDATE`s at `1,025` distinct heights inside `[h_rec, h_rec + delay_blocks)`, ALL carrying `0x10(H_rec)`. Every single `0x10(H_rec)` matches the active `pending_rec` commitment `H_rec` and is locked out (so `pending_rec` remains open for all `1,025` blocks!), scheduling `1,025` distinct non-inert event heights -> **`ORIGIN_STATUS_INCOMPLETE`**, permanently bricking emancipation!
     - *(b) Post-Cancel `0x10(H_rec)` Replay (Works Even at `delay_blocks = 144`):* If any earlier `0x0c(H_rec)` was ever cancelled (or matured), compromised `B_1` broadcasts `1,025` replays of `0x10(H_rec)` at `1,025` distinct heights matching real on-chain `H_rec` -> if pre-indexed by matching `H_rec` without dynamic active-window filtering, `1,025 > 1024` -> **`ORIGIN_STATUS_INCOMPLETE`**!
  3. **Vector 3 (Overlapping Valid `0x13` Flood Inside Open `pending_reb` / `pending_rec` — Direct `F-18` Bypass):** Compromised autonomous `B_1` opens ONE valid `0x13` (`T_rebind_0`, `delay_blocks = 35000`, `aborted_0x13_count == 0 < 16`!). During `[h_13 + 1, h_13 + 1025]` (before `T_rebind_0` aborts, so `aborted_0x13_count` stays `0 < 16` throughout!), compromised `B_1` broadcasts `1,025` valid `0x13` transactions (each spending a tiny `T_offer` UTXO created on attacker's `B_2`!). Alternatively, during a `pending_rec` window with `delay_blocks >= 1025`, compromised `B_1` broadcasts `1,025` valid `0x13` transactions. Because `aborted_0x13_count == 0 < 16`, `F-18` NEVER triggers! If pre-indexing schedules all `1,025` valid `0x13` heights before the automaton loop (or if the automaton steps through each overlapping `0x13` height), `1,025 > 1024` -> **`ORIGIN_STATUS_INCOMPLETE`**, permanently bricking `0x0c` emergency recovery!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6.1(3)` caps the automaton at `MAX_AUTOMATON_STEPS = 1024` distinct scheduled heights and explicitly counts "`0x10` cancels" and "active `0x0c`/`0x13` proposals", while `F-18` caps ONLY `aborted/cancelled` `0x13` transitions (`16`) and imposes NO cap or pre-scheduling drop on locked-out/stray/duplicate `0x10` frames or overlapping `0x13` proposals confirmed while `pending_reb` or `pending_rec` is already open.
- **Expected Negative Control:** A verifier enforcing `MAX_AUTOMATON_STEPS = 1024` over pre-indexed `0x10` / valid `0x13` heights refuses `ORIGIN_STATUS_INCOMPLETE` on `1,025` State-3-locked-out `0x10(H_rec)` updates (or `1,025` overlapping `0x13` updates during a 35,000-block `pending_reb`), whereas `0x0c` recovery MUST mature cleanly onto `B_2` (e.g., by dropping `0x10` frames that cannot cancel the active pending transition, charging `MAX_AUTOMATON_STEPS` strictly to actual state transitions rather than no-op heights, and treating any `0x13` confirmed while `pending_reb` or `pending_rec` is open as strictly inert with zero step budget).

---

### `H-S3-03`: Over-Cap `16,384`-Entry (`FORK #3`) Gaps — `B_1` Over-Cap Silencing `0x10` on Rogue `0x13` / Escaping Cliff, Post-`0x10` Update `#16,385` Retroactively Erasing Valid `#16,384` `0x10` Veto, and Over-Cap `0x0c` `target_reg` / Step-3 `#16,385` Self-Bricking

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md §1.2(2)` (line 38) & `§7` (line 330): *"up to `<= 16,384` confirmed updates are allowed, and strictly `> 16,384` [the `16,385`th entry] refuses `NAME_HISTORY_UNAVAILABLE` ... exceeding `16,384` updates is permanent for live resolution on that registration — high-volume actors MUST complete any voluntary `0x13 VOLUNTARY_REBIND` strictly before reaching `16,384` updates."*
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (`D25-FIX-10` / `FORK #3`, lines 209, 213): *"Specifically, if `B_1` exceeds `max_name_history_entries` (while `history_truncated == false`) during a `pending_rec` window, `B_1` forfeits its `0x10` cancellation veto rather than failing closed `ORIGIN_STATUS_INCOMPLETE`, allowing the `0x0c` recovery to mature cleanly onto clean `B_2`."*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(1)(v)` & `(2)` (lines 246, 248): over-cap `b2_reg` at `h_13` is inert; over-cap non-truncated `B_2` during `pending_reb` forfeits `B_2`'s `0x10` veto and aborts as `aborted_b2_invalid`.
- **Security Invariant Violated:** `SL-ORIG-014` (confirmed valid `0x10` veto MUST permanently abort pending recovery/rebind), `SL-ORIG-017` (a compromised `B_1` key MUST NOT defeat `B_1`'s own cold/owner `0x10` veto on a rogue `0x13`), `SL-LDGR-003` (permanent `16,384` cap), and `SL-ARCH-010` (deterministic clean-room consensus).
- **Adversary Preconditions:**
  - *Facet A:* Compromised `owner_policy` key (e.g. `1-of-2` / stolen hot `P_1`, exact threat model of `SPEC-04 §6.1` line 254) attempting a rogue `0x13` against a victim who also holds `P_1` and tries to cancel via `0x10`.
  - *Facet B:* Rogue `disposer + arbiter` launching an unauthorized `0x0c` against a high-volume `B_1` near update `#16,384`, OR `B_1` confirming routine update `#16,385` after a valid `#16,384` `0x10` cancel.
  - *Facet C:* `0x0c` targeting a registration `target_reg` with `16,385` updates at `h_promo`, OR `0x13` targeting a `b2_reg` with exactly `16,384` updates at `h_13`.
- **Step-by-Step Exploit Construction:**
  1. **Facet A — Over-Cap `B_1` During `0x13` Voluntary Rebind (Silencing Victim's `0x10` Veto OR Escaping `16,384` Cliff):**
     - Thief compromises `P_1` on `B_1` (say `name_recovery.mode = "none"` or `dual_party_delayed`) and broadcasts rogue `0x13` (`B_1 -> B_evil`, `delay_blocks = 1008`) at `h_13 = 1000`.
     - Immediately at `1001..1010`, thief spams `B_1` past `16,384` confirmed updates (`16,385` updates, `history_truncated == false`).
     - At `1020` (`< 2008`), victim discovers the rogue `0x13` and broadcasts a valid `0x10(cand_id)` on `B_1` (update `#16,386`).
     - Because `SPEC-04 §6.1` specifies over-cap rules ONLY for `b2_reg` (and `§6` specifies over-cap `B_1` ONLY for `pending_rec` `0x0c`), clean-room implementations diverge catastrophically:
       - *Impl 1* (generalizes `FORK #3` "over-cap `B_1` forfeits `0x10`" to `pending_reb` too): **ignores victim's `0x10` at `#16,386` and promotes thief's `B_evil` at `2008`** -> **permanent identity theft!**
       - *Impl 2* (fails closed `ORIGIN_STATUS_INCOMPLETE` when `B_1` is over-cap during `pending_reb`): permanently bricks `B_1` under `mode = "none"`.
       - *Impl 3* (scans raw `B_1.updates` without capping `B_1` at `h_13` in inertness check `(i)`): allows an ALREADY-dead `16,385`-update `B_1` to launch a fresh `0x13` at update `#16,386` and **escape its permanent `NAME_HISTORY_UNAVAILABLE` cliff**, violating `SPEC-02 §1.2(2)` & `§7`!
  2. **Facet B — Update `#16,385` Retroactively Erasing a Valid Confirmed `#16,384` `0x10` Veto on `0x0c`:**
     - Rogue `disposer + arbiter` broadcast `0x0c` (`T_rec`, `h_rec = 1000`, `delay = 1008`, maturity `2008`) targeting `B_evil`.
     - At `h_cancel = 1010` (`< 2008`), Alice confirms a 100% valid `0x10(H_rec)` on `B_1` as update **`#16,384`** (`<= 16,384`). At height `1011`, every verifier confirms `T_rec` is cancelled and `B_1` is restored.
     - Later, at `h = 1020` (`< 2008`) or at `h = 2500` (`> 2008`, e.g., routine renewal), update **`#16,385`** confirms on `B_1`.
     - If a verifier checks `count(B_1.updates <= min(deadline - 1, eval_h)) > 16384` (or `len(B_1.updates) > 16384`) BEFORE scanning `B_1` for `0x10` cancels (literally applying "`if B_1 exceeds max_name_history_entries during a pending_rec window, B_1 forfeits its 0x10 cancellation veto`"), update `#16,385` **retroactively erases Alice's valid `#16,384` `0x10` veto**, causing the already-cancelled rogue `0x0c` to mature at `2008` and **hijack Alice's `origin_id` to `B_evil`**!
     - *(The exact same retroactive erasure happens to `B_2`'s valid `#16,384` `0x10` cancel at `1010` during a `0x13` window if `B_2` confirms update `#16,385` at `1020 < deadline` and the verifier checks `count(B_2.updates < deadline) > 16384` instead of per-index `<= 16384` at `h_cancel`!)*
  3. **Facet C — Over-Cap `0x0c` `target_reg` (`16,385` Updates) 3-Way Split-Brain & `16,384`-Update `0x13` `B_2` Self-Brick:**
     - `SPEC-04 §6(2)` (line 209) omits `max_name_history_entries` from the `0x0c` purely on-chain `target_reg` invariant. If `target_reg` has `16,385` updates at `h_promo` (`history_truncated == false`): Impl A promotes dead `target_reg` (killing `B_1` permanently), Impl B fails closed `ORIGIN_STATUS_INCOMPLETE` (bricking the origin), and Impl C triggers `aborted_rec_invalid` (preserving `B_1`).
     - On `0x13`, if `b2_reg` has **exact `16,384`** updates at `h_13` and `h_promo = h_13 + D`: `16,384 <= 16,384` passes BOTH `h_13` and `h_promo`, **unconditionally promoting `B_2` (`awaiting_activation = true`) and permanently superseding `B_1`** — yet Step-3 activation (`h_act = h_promo + 1`) requires update **`#16,385`**, which permanently fails `NAME_HISTORY_UNAVAILABLE` (`> 16,384`), permanently self-bricking any `name_recovery.mode = "none"` origin!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6` and `§6.1` state `FORK #3` as prose patches for `B_1`-in-`0x0c` and `B_2`-in-`0x13` without defining: (1) `B_1` over-cap rules at `h_13` and during `pending_reb` (should be inert at `h_13` and abort `0x13` if exceeded during `pending_reb`!); (2) whether `0x10` veto forfeiture checks entry ordinal `<= 16,384` at `h_cancel` vs total count across `[h_start, deadline)` vs `<= eval_h`; (3) over-cap `0x0c` `target_reg` (`aborted_rec_invalid` vs promote vs `ORIGIN_STATUS_INCOMPLETE`); and (4) requiring `count(b2_reg.updates <= h_promo) <= 16383` (or `<= 16384` only with same-height activation) so Step 3 remains executable.
- **Expected Negative Control:** Test vectors at `max_history_steps` boundaries `N-1`, `N`, `N+1` (corresponding to `16,383 / 16,384 / 16,385`): (a) `0x10` at update `#N` followed by update `#(N+1)` inside `[h_rec, h_promo)` MUST preserve the `#N` `0x10` cancel; (b) `B_1` exceeding `N` updates before `h_13` MUST render `0x13` inert, and exceeding `N` during `[h_13, h_13 + D)` MUST abort `0x13` rather than silencing `B_1`'s `0x10`; (c) `0x0c` `target_reg` at `N+1` updates MUST deterministically yield `aborted_rec_invalid`.

---

### `H-S3-04`: Direct Prose-vs-Table Contradiction on `pending_recovery` + `recovery_burned` Causing Permanent Active-Binding Consensus Split-Brain (`B_k` vs `B_{k+1}`)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6` Recovery Seal State Transition Table (line 230):
    `| active_binding(B_k) or pending_recovery | Confirmed spend of recovery_seal that fails on-chain T_rec validity (... second valid T_rec while 0x0c is already pending, OR 257-hop recovery_seal cap exhaustion). | recovery_burned (active binding B_k preserved; no future recovery possible) | B_k continues admitting normally; any future recovery attempt refuses RECOVERY_FORBIDDEN. |`
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (line 208): *"On-chain state `(active_id, active_seq, active_reg, awaiting_activation, recovery_seal, recovery_burned)` MUST be a 100% pure function of blockchain data alone... `recovery_burned` triggers strictly from confirmed on-chain `T_rec` defects: ... (4) a second valid `T_rec` spending the continuation seal while a `0x0c` recovery is already pending"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(3)` Phase 2 & Phase 4 (lines 260, 263).
- **Security Invariant Violated:** `SL-ORIG-013` / `SL-ARCH-010`: every verifier observing the same blockchain MUST derive the exact same active binding `(active_id, active_seq, active_reg)` with zero split-brain.
- **Adversary Preconditions:** `disposer_pk` + `arbiter_pk` spend `(T_rec_1, next_recovery_vout)` while `T_rec_1` is still in `pending_recovery` (`h_rec_1 <= h_burn < h_rec_1 + delay_blocks`) — either by broadcasting a second `0x0c` `T_rec_2` (e.g., attempting to replace a mistaken recovery target) or by spending the continuation seal to a malformed/non-`0x0c` output.
- **Step-by-Step Exploit Construction:**
  1. Origin `O_1` is active on `B_1` (`seq = 1`).
  2. At `h_rec_1 = 100`, `disposer + arbiter` confirm a valid `0x0c` `T_rec_1` (`delay_blocks = 144`, maturity `H = 244`) targeting clean `B_2` (`seq = 2`), advancing `recovery_seal` to `S_1 = (T_rec_1, next_vout)`.
  3. At `h_burn = 150` (`100 <= 150 < 244`, while `T_rec_1` is still `pending_recovery` and no `0x10` has occurred), `disposer + arbiter` confirm a spend of `S_1` that either carries a second valid `0x0c` `T_rec_2` OR lacks a valid `0x0c` frame / fails Witness Profile `W`.
  4. **Verifier A (implements Recovery Seal State Transition Table line 230 literally):** Transitions state from `pending_recovery` -> `recovery_burned` (`pending_rec = None`), immediately restoring **`B_1`** at `H = 150` (`B_1 continues admitting normally`) and NEVER promoting `B_2` at `H = 244`.
  5. **Verifier B (implements 6-tuple automaton line 208 + Phase 2/Phase 4):** Sets `recovery_burned = true` at `H = 150` while keeping `pending_rec = T_rec_1` active. During `[150, 244)`, Verifier B refuses `RECOVERY_FORBIDDEN` on `B_1`; at `H = 244`, Phase 2 **promotes `B_2`** (`active_seq = 2, active_reg = B_2, recovery_burned = true`)!
  6. From `H = 244` onward forever, Verifier A admits **`B_1`** and rejects `B_2`, while Verifier B admits **`B_2`** and rejects `B_1` — permanent, unrecoverable active-binding split-brain (even more severe because `recovery_burned = true` prevents any future `0x0c` from reconciling them!).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** Line 230 explicitly places `pending_recovery` in the `Current State` column mapping directly to `recovery_burned (active binding B_k preserved)` with `Admitted Binding = B_k continues admitting normally`, whereas lines 208 and 260–263 model `recovery_burned` as an orthogonal boolean without stating whether setting `recovery_burned = true` clears an already-open `pending_rec`.
- **Expected Negative Control:** A clean-room test vector confirming `T_rec_1` at `h = 100` (`delay = 144`) followed by a malformed spend or second `T_rec_2` at `h = 150` MUST have one explicitly specified normative verdict at `eval_h = 160` and `eval_h = 250` (and prose + table MUST agree on whether `pending_rec` is cleared or preserved).

---

### `H-S3-05`: 1-Block Bypass of `D20-FIX-05` (`awaiting_activation` `0x10` Ban) via Phase-1 Step-3 Activation During Active `pending_rec`, Plus Missing `step3_u_idx` Enforcement in Phase 1 and Phase 4b

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)` (lines 254, 257): *"`0x10` on `b2_reg` is STRICTLY DENIED while `awaiting_activation == true` (`D20-FIX-05`). (Operational security boundary: once Step-3 activation clears `awaiting_activation`, `b2_reg`'s active owner key MAY issue `0x10` against a **later** `0x0c`...)"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(3)` Phase 1, Phase 2b, Phase 3, Phase 4, Phase 4b (lines 259–264):
    - Phase 1: *"Apply `status_seal` / emancipation handover (... recording exact establishing update index in handover block for Phase 4 `0x13` ordering ...) and Step-3 `B_2` activation for already-matured `0x13` bindings (`h_act > h_13 + D`)."*
    - Phase 2b: *"Apply same-height Step-3 `B_2` activation (`h_act == h_13 + D_13`) immediately after Phase 2 maturation, clearing on-chain `awaiting_activation` ... (and recording its exact update index `step3_u_idx` in block `H` so any `0x10` in Phase 3 or `0x13` in Phase 4 at `u_idx <= step3_u_idx` in block `H` is ignored as preceding activation, `D24-FIX-09` / `F-19`)."*
    - Phase 4b: *"Process same-block `0x10` cancellations confirmed at `H == h_rec` or `H == h_13` against transitions opened in Phase 4"*
- **Security Invariant Violated:** `SL-ORIG-017` (`D20-FIX-05`: an unactivated `0x13` binding `B_2` MUST NOT cancel an emergency `0x0c` rescue opened while `awaiting_activation == true`; `F-19`: any `0x10` or `0x13` at or before the Step-3 activation update index `u_idx <= step3_u_idx` in the activation block MUST be ignored).
- **Adversary Preconditions:** Attacker holds `B_2`'s `owner_policy` after a rogue `0x13` (`B_1 -> B_2`) matured at `H = h_13 + D = 200` (`awaiting_activation = true`).
- **Step-by-Step Exploit Construction:**
  1. **Bypass 1 (Defeating `D20-FIX-05` Against an Already-Pending `0x0c`):**
     - At `H = 200`, rogue `0x13` matures onto `B_2` (`awaiting_activation = true`).
     - At `h_rec = 202`, `disposer + arbiter` confirm an emergency `0x0c` (`T_rec`, `H_rec`, `delay = 144`, maturity `346`) superseding `B_2` while `B_2` is STILL unactivated (`awaiting_activation == true`, where `D20-FIX-05` denies `B_2` any `0x10` veto).
     - At `H = 205` (`> 200`, during open `pending_rec` `[202, 346)`!), attacker confirms `u_0` on `B_2` writing `{"link":{"origin":"<origin_id>"}}`, and `u_1` (at `H = 205` or `206`) carrying `0x10(H_rec)`.
     - Because Phase 1 (`§6.1(3)` line 259) clears `awaiting_activation` unconditionally at `H = 205` without checking `pending_rec is None`, `awaiting_activation` becomes `false` in Phase 1, and Phase 3 immediately accepts `u_1`'s `0x10(H_rec)` — **cancelling an `0x0c` that was opened BEFORE Step-3 activation**, violating the spec's stated boundary (`"against a later 0x0c"`) and allowing ANY `B_2` owner to bypass `D20-FIX-05` in 1 block!
  2. **Bypass 2 (Missing `step3_u_idx` in Phase 1 at `h_act > h_13 + D`):**
     - At `H = 205` (`> h_13 + D = 200`), attacker confirms `u_0` carrying `0x10(H_rec)` (or `0x13(B_2 -> B_3)`) BEFORE `u_1` carrying `{"link":{"origin":"<origin_id>"}}` — OR combines BOTH `{"link":{"origin":"<origin_id>"}}` and `0x10(H_rec)` in a single transaction `u_0` (`u_idx == step3_u_idx`).
     - Because `SPEC-04 §6.1(3)` specifies recording `step3_u_idx` ONLY in **Phase 2b** (`h_act == h_13 + D`) and NOT in **Phase 1** (`h_act > h_13 + D`), a clean-room verifier implementing lines 259 and 261 literally clears `awaiting_activation` in Phase 1 with no `step3_u_idx` guard, accepting the pre-activation `u_0` in Phase 3 / Phase 4!
  3. **Bypass 3 (Missing `step3_u_idx` in Phase 4b at `H == h_13 + D`):**
     - At exact maturity `H = 200`, `0x13` matures (Phase 2), `B_2` confirms `u_0` carrying `0x10(H_rec)` (`u_idx = 0`) followed by `u_1` carrying `{"link":{"origin":"<origin_id>"}}` (`step3_u_idx = 1`, Phase 2b) — OR single tx `u_0` carrying both — AND `disposer + arbiter` open `0x0c(H_rec)` at `H = 200` (Phase 4).
     - Phase 2b (`§6.1(3)` line 261) restricts `u_idx <= step3_u_idx` filtering strictly to **Phase 3 (`0x10`) and Phase 4 (`0x13`)**, omitting **Phase 4b (`0x10`)**! A clean-room verifier omits the `step3_u_idx` check in Phase 4b, allowing `u_0` (which preceded Step-3 activation!) to cancel `0x0c(H_rec)` in Phase 4b!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6.1(3)` (1) does not forbid Step-3 activation while `pending_rec` is open (nor freeze `0x10` eligibility for a `pending_rec` opened while `awaiting_activation == true`); (2) documents `step3_u_idx` exclusively inside Phase 2b, omitting Phase 1; and (3) lists only Phase 3 and Phase 4 (omitting Phase 4b) as consumers of `step3_u_idx`.
- **Expected Negative Control:** (a) A `0x10(H_rec)` sent after activating `B_2` during an already-open `pending_rec` (opened while `awaiting_activation == true`) MUST NOT cancel that `pending_rec`; (b) a `0x10` or `0x13` at `u_idx <= step3_u_idx` in block `h_act > h_13 + D` (Phase 1) OR in Phase 4b at `h_act == h_13 + D` MUST be ignored as preceding activation.

---

### `H-S3-06`: Open-Gap `(h_13 + D, h_act)` Alien `link.origin` Unspecified Automaton Semantics — Taint Laundering via Chained `0x13` (`B_2 -> B_3`), Unauthorized `0x10` Veto Trap, or `0x0c` Bricking

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(2)` (line 248): *"no conflicting alien `link.origin != origin_id` is permitted during the open gap `(h_13 + delay_blocks, h_act)` before Step-3 activation either, `D25-FIX-10`"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)` Step 3 (line 257): *"Any owner-authored update on `b2_reg` writing a conflicting alien `link.origin != origin_id` — whether in the post-maturity open gap `(h_13 + D, h_act)` prior to Step-3 activation OR in any subsequent post-activation update — MUST refuse `ORIGIN_BINDING_INVALID` (`D20-FIX-37`, `D23-FIX-12`, `D25-FIX-10`)"*
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (`D20-DEC-5`, line 213): corrupted active binding MUST NOT brick `0x0c` emergency recovery onto a clean successor.
- **Security Invariant Violated:** `SL-ORIG-017` (`D25-FIX-10` open-gap alien `link.origin` prohibition) and `SL-ORIG-013` (`D20-DEC-5` anti-bricking of `0x0c` recovery).
- **Adversary Preconditions:** Control of `B_2` after `0x13` (`B_1 -> B_2`) matures at `H = h_13 + D = 200` (`awaiting_activation = true`).
- **Step-by-Step Exploit Construction:**
  1. At `H = 200`, `0x13` matures onto `B_2` (`active_reg = B_2, awaiting_activation = true`).
  2. At `H = 210` (inside open gap `(200, h_act)`), `B_2` confirms an owner-authored `OP_NAME_UPDATE` writing **alien `{"link":{"origin":"<O_evil>"}}`** (`O_evil != O_1`).
  3. At `H = 220`, `B_2` confirms an owner-authored `OP_NAME_UPDATE` writing **`{"link":{"origin":"<O_1>"}}`**.
  4. **Failure Mode A (Taint Laundering & `0x0c` Veto Trap — if alien `link.origin` is checked ONLY on final live admission of `active_reg`, NOT blocking Phase-1 Step-3 clearance):**
     - At `H = 220`, Phase 1 sees `link.origin == O_1` and clears `awaiting_activation = false`!
     - **Exploit A1 (Taint Laundering):** At `H = 225`, `B_2` (now `awaiting_activation == false`) broadcasts a **chained `0x13` (`B_2 -> B_3`)** to clean `B_3`, which matures at `369` and activates at `370`. Final live admission inspects ONLY `active_reg = B_3` (which has no alien `link.origin`), **completely laundering away `B_2`'s open-gap alien `link.origin` violation**!
     - **Exploit A2 (`0x0c` Veto Trap):** At `H = 225`, `disposer + arbiter` launch emergency `0x0c` recovery to rescue `O_1` off tainted `B_2`. Because `awaiting_activation` cleared at `220`, `B_2` issues `0x10(H_rec)` at `226` and **cancels the rescue**, trapping `O_1` on `B_2` (which refuses `ORIGIN_BINDING_INVALID` on every live action)!
  5. **Failure Mode B (`0x0c` Bricking — if alien `link.origin` in `(200, h_act)` aborts the automaton immediately with `ORIGIN_BINDING_INVALID`):**
     - Suppose `B_2` writes alien `link.origin = O_evil` at `210` and NEVER writes `O_1`. At `225`, `disposer + arbiter` launch emergency `0x0c` recovery onto clean `B_3` (`seq = 3`).
     - If the automaton aborts immediately upon seeing alien `link.origin` on `B_2` at `210`, **`0x0c` recovery onto clean `B_3` is permanently bricked with `ORIGIN_BINDING_INVALID`**, violating `D20-DEC-5`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6.1` states only the final refusal (`ORIGIN_BINDING_INVALID`) for open-gap alien `link.origin`, without specifying the exact automaton state transition: namely, that an open-gap alien `link.origin` MUST permanently block Step-3 clearance (`awaiting_activation` stays `true`, blocking both chained `0x13` and `0x10` veto) while leaving the automaton alive so `0x0c` emergency recovery onto clean `B_3` can rescue `O_1`!
- **Expected Negative Control:** (a) After `B_2` writes alien `link.origin` at `210` and `O_1` at `220`, `awaiting_activation` MUST remain `true` so both chained `B_2 -> B_3` `0x13` (inert) and `B_2` `0x10` (denied) fail; (b) an emergency `0x0c` onto clean `B_3` at `225` MUST still mature cleanly and admit `B_3`.

---

### `H-S3-07`: Pre-Auth `FencedJournal` / CAS Mutation Catch-22 Between `SPEC-06 §6` and `SPEC-04 §3.3`–`§3.4` (`guardian_slot` `SEAL_SPENT`, `SUBJECT_ENDED`, and `SPEC-06 §4` Step 5.5 Pre-Auth Origin Gate)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §6(1)` (`D23-FIX-06`, line 200): *"Across ALL SealLink verifier entrypoints without exception — including ... `admit_and_reserve`, `verify_session_open`, `verify_assent`, `verify_termination`, `verify_statement` ... — verifiers MUST defer ALL request-triggered durable `FencedJournal` / CAS writes (including origin/guardian-slot closures, `0x0b`/role closures, `log_seal` closures, seal closures ...) strictly until AFTER cryptographic authentication of the presented caller credential, signature, role/device/auth policy, or confirmed on-chain proof succeeds"*
  - `spec/SPEC-04-origin-and-guardianship.md §3.3` (lines 104–105): Pass 1 (`GUARDIAN_INACTIVE`, slot states) runs strictly BEFORE Pass 2 (`entry.signatures.policy == guardian.link.grant` -> `WIRE_SIGNATURE`).
  - `spec/SPEC-04-origin-and-guardianship.md §3.4(4)` (`D20-FIX-06`, line 128) & `§2.1(6)` (line 53): *"Verifiers MUST immediately persist a durable `SEAL_SPENT` closure on `(origin_id, active_outpoint)` whenever ANY clean `active -> vacant` spend is observed — BOTH on mempool/shallow ... AND strictly BEFORE advancing `cur` to `vacant` on confirmed spends"* and `seallink-end/1`: *"Durably close all guardianship slots and refuse `SUBJECT_ENDED`."*
  - `spec/SPEC-06-grants-and-delegation.md §4` Step 5.5 (line 142) vs `spec/SPEC-03-identity-and-custody.md §5` Steps 9–10 (lines 187–188) & `§6` Steps 10–12 (line 202).
- **Security Invariant Violated:** `SPEC-06 §6` universal zero-pre-auth journal mutation invariant (anti-DoS against external CAS witness exhaustion) vs `SL-ARCH-002` / `D20-FIX-06` durable fast-halt closure persistence.
- **Adversary Preconditions:** Zero victim or guardian keys required; unauthenticated network attacker able to submit requests to `admit_and_reserve`, `verify_session_open`, `verify_assent`, `verify_termination`, or `verify_statement` referencing any publicly visible Namecoin origin that has an ended `status_seal` or a spent/mempool-halted guardian slot.
- **Step-by-Step Exploit Construction:**
  1. **Exploit A (Pre-Auth CAS Witness Exhaustion via Forged Ward Grant):** Attacker creates a syntactically valid `seallink-grant/1` naming a victim ward origin as `issuer`, attacker's own key as `recipient.mode = "key"`, and attacker's own fake BIP-340 keypair in `guardian_approvals[]` (passing `SPEC-01 §7` Step 9b.4 self-consistency!). Attacker signs `seallink-invocation/1` with attacker's own key (passing `SPEC-06 §4` Step 5.5!).
  2. In Step 7b, BEFORE Pass 2 verifies `guardian_approvals[i].signatures.policy == guardian.link.grant` (i.e., with ZERO authentication from the ward or any real guardian!), `verify_origin` walks `status_seal` and all guardian slots.
  3. If `verify_origin` follows `SPEC-04 §3.4(4)` / `§2.1(6)` and persists durable `guardian_slot` `SEAL_SPENT` or `origin` `SUBJECT_ENDED` closures during Step 7b, the unauthenticated attacker can replay distinct victim origins/slots across requests to force unbounded `FencedJournal` + external CAS witness writes pre-auth, violating `SPEC-06 §6`!
  4. **Exploit B (Catch-22 Revoked-Guardian Resurrection):** Conversely, if the verifier enforces `SPEC-06 §6` strictly by passing `journal = None` into `verify_origin` until Pass-2 guardian `link.grant` authentication succeeds: when a real guardian's slot IS halted in mempool and a valid (or forged) grant citing that slot arrives, Pass 1 immediately refuses **`GUARDIAN_INACTIVE`** BEFORE Pass 2 ever runs! Consequently, the durable `guardian_slot` `SEAL_SPENT` closure is **NEVER PERSISTED**; if the mempool halt is evicted or 1-block reorged, the revoked guardian **RESURRECTS** on the next request!
  5. **Exploit C (`SPEC-06 §4` Step 5.5 Pre-Auth Origin Gate Ordering Bug):** Unlike `SPEC-03 §5` (authenticates `AuthEntryProof` at Step 9 BEFORE origin gate at Step 10) and `SPEC-03 §6` (authenticates `DeviceEntryProof` at Steps 10–11 BEFORE origin gate at Step 12), `SPEC-06 §4` Step 5.5 (`recipient.mode = "name"`) explicitly orders the universal origin/rebind/end/ward gate **BEFORE** `recipient_manifest` / `recipient_auth_proof` / `invocation.signatures` authentication — letting an unauthenticated attacker supplying an invalid `invocation` claiming any ended `recipient.mode = "name"` trigger pre-auth origin closure writes!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §3.3`–`§3.4` mandates Pass-1 slot-halt closure persistence strictly before Pass-2 signature/policy authentication, while `SPEC-06 §6` bans ALL request-triggered durable closures before cryptographic caller authentication, without defining a read-only Pass-2 pre-auth gate for `eff_j` (analogous to `SPEC-05 §4.2` Step 6c `verify_issuer_role_at_height`) or fixing `SPEC-06 §4` Step 5.5 order.
- **Expected Negative Control:** (a) Submitting a forged ward grant (wrong `guardian_approvals[].signatures.policy`) referencing an ended origin or mempool-halted slot MUST perform **0** journal/CAS writes; (b) submitting an **authentic** ward grant (signed by the real guardian's `link.grant` policy) whose slot is mempool-halted MUST refuse `GUARDIAN_INACTIVE` AND persist the durable `guardian_slot` `SEAL_SPENT` closure (requiring Pass-2 auth check for write-gating even when Pass 1 refuses `GUARDIAN_INACTIVE`).

---

### `H-S3-08`: Direct Normative Contradiction on Superseded `B_1` `first_error_height >= cutoff` (`SPEC-04 §6.1(4)` vs `SPEC-04 §6(2)`) & Unspecified `0x15..0x1f` Handling on `b2_reg`

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (`D20-DEC-5`, line 213): *"A `first_error_height` (`0x15..0x1f`, malformed `SLNK` frame, or observed `unsupported_script` with `history_truncated == false` ...) on complete (non-truncated) `B_1` history ... blocks live admission under `B_1`, but MUST NEVER block maturation/promotion of a valid `0x0c` recovery (or State-4 emancipation via `0x0c`) onto a clean successor `B_2`!"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(4)` (`D24-FIX-09`, `D25-FIX-10` / `FORK #2`, line 265): *"`first_error_height` bounds history walks for superseded `B_1` at `H >= cutoff` (`cutoff = h_13 + D` or `h_rec + D_rec`, requiring superseded `B_1` to satisfy `first_error_height >= cutoff` [complete strictly `< cutoff`, matching half-open `[h_start, h_start + D)`])"*
  - `spec/SPEC-02-ledger-and-names.md §5.2(3)` (line 269): `0x15..0x1f` critical forward-only frames MUST fail closed `ORIGIN_STATUS_INCOMPLETE` at `at_height >= confirmed_height`.
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(2)` (lines 248–249): *"complete non-truncated (`history_truncated == false`) `b2_reg` history through `min(H, deadline - 1)` ... If the purely on-chain `B_2` invariant fails (including any on-chain `B_2` corruption prior to maturity) -> abort (`aborted_b2_invalid`)"*.
- **Security Invariant Violated:** `SL-ORIG-013` (`D20-DEC-5` anti-bricking vs hostile `B_1`), `SL-LDGR-010` (`0x15..0x1f` critical forward-only fail-closed), and `SL-ARCH-010` (cross-impl consensus).
- **Adversary Preconditions:** Control of compromised `B_1` during a pending `0x0c` recovery `[h_rec, h_rec + D_rec)` (Part A), OR an owner-authored `0x15..0x1f` future critical frame confirmed on `b2_reg` during `[h_13, h_13 + D)` (Part B).
- **Step-by-Step Exploit Construction:**
  1. **Part A (Hostile `B_1` Bricking `0x0c` / Splitting Clean-Room Verifiers):** During a pending `0x0c` recovery `[100, 244)` (`cutoff = 244`), compromised `B_1` confirms an owner-authored `OP_NAME_UPDATE` at `h_err = 150 < 244` carrying a malformed `SLNK` frame or reserved critical `0x15` frame (setting `first_error_height = 150 < 244` with `history_truncated == false`).
     - A clean-room verifier following `SPEC-04 §6(2)` (line 213) ignores non-truncated `first_error_height` on `B_1` during `0x0c` -> **promotes `B_2` at `244` (`ADMIT B_2`)**.
     - A clean-room verifier following `SPEC-04 §6.1(4)` (line 265) enforces `first_error_height >= cutoff` (`150 >= 244` is FALSE) for `cutoff = h_rec + D_rec` -> **refuses `ORIGIN_STATUS_INCOMPLETE`**, letting hostile `B_1` brick `0x0c` recovery!
  2. **Part B (Critical `0x15..0x1f` Frame on `b2_reg` Prior to `0x13` Maturity):** Suppose `b2_reg` confirms an owner-authored future v1.1 critical forward-only `0x15` frame at `h = 150` inside `[h_13 = 100, h_13 + D = 244)` (`history_truncated == false, first_error_height = 150`).
     - Under `SPEC-02 §5.2(3)`, a v1.0 verifier MUST NOT guess the semantics of `0x15` (which could be a v1.1 rebind-modifying/freezing opcode!) and MUST fail closed **`ORIGIN_STATUS_INCOMPLETE`**.
     - Under `SPEC-04 §6.1(2)(2)` (lines 248–249), because `history_truncated == false`, a clean-room verifier checking `history_truncated == true` only for `ORIGIN_STATUS_INCOMPLETE` either ignores `0x15` and **promotes `B_2`**, or classifies it as `aborted_b2_invalid` (**restoring `B_1`**) — diverging from v1.1 verifiers and from v1.0 verifiers that fail closed `ORIGIN_STATUS_INCOMPLETE`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6.1(4)` conflated genuine `history_truncated == true` (which MUST satisfy `first_error_height >= cutoff` for BOTH `0x13` and `0x0c`) with non-truncated `history_truncated == false` `first_error_height` (`0x15..0x1f` / malformed `SLNK` / `unsupported_script`, which `§6(2)` explicitly waives for `0x0c` anti-bricking!), and `§6.1(2)` did not explicitly separate `0x15..0x1f` on `b2_reg` from malformed-frame `aborted_b2_invalid`.
- **Expected Negative Control:** (a) Non-truncated `B_1` with `0x15` or malformed `SLNK` at `150 < 244` MUST allow `0x0c` to mature cleanly onto `B_2`, whereas `history_truncated == true` with `first_error_height = 150 < 244` MUST fail closed `ORIGIN_STATUS_INCOMPLETE`; (b) `0x15..0x1f` on `b2_reg` at `<= h_13 + D` MUST have one explicit normative outcome (`ORIGIN_STATUS_INCOMPLETE` vs `aborted_b2_invalid`).

---

### `H-S3-09`: Premature Revision-1 `0x0d -> 0x0e` (`h_app < h_origin`) Bypassing Post-Origin Challenger Delay & Pre-`h_bind`/`h_origin` `capacity/1` Events Dropped by `[h_bind, eval_h]` Loop

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.2(3)` (line 94) & `§3.4(2)` (line 122): *"If `prev_outpoint` originated as a `new_vacant` output of a `0x0f` roster transition `R`, `h_app >= eff_h(R)` (where `eff_h(R) = max(eff_h(R - 1), h_roster(R) + effective_delay_blocks(R))` per `§3.5`, and `eff_h(1) = h_origin`) MUST hold (`GUARDIAN_INACTIVE` if premature)."*
  - `spec/SPEC-04-origin-and-guardianship.md §2.1(1), (6)` (lines 35, 43–54): `TrustedOriginIssuerPin.valid_from_height` checks `h_origin < valid_from_height -> ORIGIN_UNVERIFIED`; status-spine table imposes NO `h_cap >= h_origin` / `h_cap >= h_bind` / `h_end >= h_origin` check.
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(3)` (lines 258–259): *"For every ascending event height `H` in `[h_bind, eval_h]`: Phase 1: Apply `status_seal` / emancipation handover..."*
  - Contrast with `spec/SPEC-04-origin-and-guardianship.md §6(2)` (line 215): *"a confirmed `recovery_seal` spend occurring strictly before `h_bind` — or strictly before the automaton's current height — MUST refuse `ORIGIN_STATUS_INCOMPLETE`"*.
- **Security Invariant Violated:** `SL-ORIG-007` (public post-origin challenger delay window before successor activation), `SL-ORIG-002` (`valid_from_height` pre-acquisition seller forgery closure), and `SL-ORIG-011` / `SL-ARCH-010` (deterministic State-4 handover evaluation).
- **Adversary Preconditions:**
  - *Part A:* Colluding `disposer_pk + arbiter_pk + issuer` with pre-created `vacant_utxo` and finalized off-chain `seallink-origin/1` payload (`origin_id` known before `0x09` anchoring), attempting to install an arbitrary guardian without exposing `0x0d` to `challenger_pk` after `origin/1` anchors.
  - *Part B:* `capacity_authority` confirming `seallink-capacity/1` at `h_cap < h_bind` (or `h_cap < h_origin`).
- **Step-by-Step Exploit Construction:**
  1. **Part A (Pre-Origin `0x0d -> 0x0e` Challenger Delay Bypass):**
     - `vacant_utxo` is confirmed at height `50`. `seallink-origin/1` (`appointment_delay_blocks = 144`, `initial_guardian_commitment = C_honest`) is constructed off-chain (`origin_id` fixed), NOT yet anchored on chain.
     - At `h_app = 55`, colluding `disposer + arbiter + issuer` spend `vacant_utxo` via `0x0d` (`activation_mode = "appointed"`, appointing arbitrary `G_evil` bypassing `C_honest`!). Because `origin/1` is unpublished, `challenger_pk` monitoring public origins has no knowledge of the origin's `vacant_utxo`!
     - At `h_act = 199` (`55 + 144`), `G_evil` activates via `0x0e`, permanently stripping `challenger_pk` from `active_policy`!
     - At `h_origin = 200`, `seallink-origin/1` is anchored via `0x09` (followed by `h_firstupdate = 210, h_bind = 220`).
     - Because `SPEC-04 §3.4(2)` applies `h_app >= eff_h(R)` ONLY when `prev_outpoint` came from a `0x0f` `new_vacant` output (NOT Revision-1 `initial_vacant`!), `G_evil` is immediately active at `h_origin = 200` with zero post-origin challenger window! (And if `origin.issuer` was acquired at `valid_from_height = 200`, `h_app = 55 < 200` also escapes `valid_from_height`!)
  2. **Part B (Pre-`h_bind` `capacity/1` Dropped by `[h_bind, eval_h]` Automaton Loop):**
     - `origin/1` anchors at `h_origin = 100`, `B_1` registers at `h_firstupdate = 110`, `capacity/1` spends `status_seal` at `h_cap = 112 < h_bind = 120`, `B_1` transfers to `subject_new_owner_policy` at `u_xfer = 114` and self-updates at `u_self = 115`, and `binding_seal` confirms `B_1` at `h_bind = 120`.
     - Clean-room Impl A strictly iterates `H in [h_bind, eval_h]` (`120..eval_h`) per `§6.1(3)`, completely skipping `h_cap = 112`, `u_xfer = 114`, and `u_self = 115` -> remains stuck in State 1 or State 3 (`GUARDIAN_TRANSFER_PENDING`).
     - Clean-room Impl B processes `status_seal` and `u_xfer >= h_cap` outside `[h_bind, eval_h]` -> admits State 4 (`autonomous`).
     - Furthermore, `SPEC-04 §2.1(6)` does not even reject `h_cap < h_origin` or `h_end < h_origin` (spending `status_seal` BEFORE `origin/1` is anchored!).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04` explicitly enforces `h_rec >= h_bind` for `recovery_seal` (`§6` line 215) and `h_app >= eff_h(R)` for `0x0f new_vacant` (`§3.4(2)`), yet omits `h_app >= h_origin` / `h_init >= h_origin` for Revision-1 slots and omits `h_cap >= h_origin` / `h_end >= h_origin` (and pre-`h_bind` `capacity/1` semantics) for `status_seal`.
- **Expected Negative Control:** Any `0x0d`/`0x12` on Revision-1 `initial_vacant` with `confirmed_height < h_origin` MUST fail (`GUARDIAN_INACTIVE` / `contested_burned`), and any `capacity/1` or `end/1` with `confirmed_height < h_origin` (or `< h_bind`) MUST have an explicit fail-closed rule (`ORIGIN_STATUS_INCOMPLETE`, matching premature `recovery_seal` spend).

---

### `H-S3-10`: Multi-Spec Omission & Pass-1/Pass-2 Circularity on Approving Guardians' `link.grant` Policy Pubkey Disjointness (`gpol.pks`) for Hashed `{"p": H}` Policies (`D25-FIX-10`)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.1(4)` (line 86) & `§3.3(4)` (line 104, `D25-FIX-10`): *"verify **before testing any entry's authoritative policy binding or `0x0b` break status** that: ... AND BOTH all verifying signing public keys (`entry.signatures.sigs[].pk`) AND **all resolved `link.grant` policy pubkeys (`gpol.pks`)** are pairwise disjoint across approving slots -> `GUARDIAN_INACTIVE`."*
  - `spec/SPEC-01-wire-and-crypto.md §4.2(5)` (line 134): *"All approving slots MUST resolve to pairwise-distinct guardian `name`s AND pairwise-distinct `registration` outpoints AND all verifying signer public keys (`entry.signatures.sigs[].pk`) MUST be pairwise disjoint across approving slots (`GUARDIAN_INACTIVE`...)"* *(OMITS `gpol.pks`!)*
  - `profiles/PROFILE-agent-v1.md §5(3)` (line 95) & `spec/SPEC-06-grants-and-delegation.md §4` Step 7b (line 151): *(BOTH OMIT `gpol.pks`!)*
  - `spec/SPEC-03-identity-and-custody.md §3.1(4)` (line 136): `manifest.role_policies` is strictly an *optional* availability hint.
- **Security Invariant Violated:** `SL-ORIG-005` / `SL-ORIG-006` (`D25-FIX-10` quorum independence against shared-policy multi-slot collusion) and `SL-ARCH-010` (cross-spec SSOT consistency & deterministic Pass-1 vs Pass-2 refusal ordering).
- **Adversary Preconditions:** Two guardian slots (`Slot 1 = G_A`, `Slot 2 = G_B`) whose `link.grant` policies are hashed `{"p": H_A}` (`{"m":1,"pks":[K_1, K_shared]}`) and `{"p": H_B}` (`{"m":1,"pks":[K_2, K_shared]}`), omitting optional `manifest.role_policies.grant`, signing a 2-of-2 ward grant with disjoint signing keys `sigs = [K_1]` and `sigs = [K_2]`.
- **Step-by-Step Exploit Construction:**
  1. **Exploit A (Cross-Spec Omission Bypass):** A clean-room Go/Rust implementer building `verify_guardian_approvals` from `SPEC-01 §4.2(5)`, `SPEC-06 §4 Step 7b`, and `PROFILE-agent-v1 §5(3)` checks ONLY `sigs[].pk` disjointness (`K_1 != K_2`) and **ADMITS** the ward grant despite `K_shared ∈ gpol_A.pks ∩ gpol_B.pks`!
  2. **Exploit B (Pass-1 / Pass-2 Ordering Impossibility on Hashed `{"p": H}`):** Even an implementer reading `SPEC-04 §3.3(4)` faces a logical impossibility when `G_A` and `G_B` use hashed on-chain `link.grant = {"p": H}` without `manifest.role_policies`:
     - On chain, `link.grant` contains ONLY the 32-byte hash `H` — `gpol.pks` is NOT visible on chain!
     - *Path 1 (blindly read `entry.signatures.policy.pks` in Pass 1 without checking `SHA256(JCS(policy)) == H`):* Attacker presents Slot 1 (`G_A`, genuine `policy = [K_1, K_shared]`) + Slot 2 (`G_B`, **forged/wrong `policy = [K_2, K_shared]`** not matching `H_B` on chain!). Pass 1 emits **`GUARDIAN_INACTIVE`** instead of Pass-2 **`WIRE_SIGNATURE`**!
     - *Path 2 (skip `{"p": H}` in Pass 1 and check `gpol.pks` only in Pass 2 after `SHA256(JCS(policy)) == H`):* Suppose `G_A` ALSO has a `0x0b(role="grant")` compromise break (`CRED_ISSUER_CLOSED`), while `G_A` and `G_B` have overlapping `gpol.pks` (`K_shared`). Pass 2 hits `CRED_ISSUER_CLOSED` on Slot 1 BEFORE checking `gpol.pks` overlap with Slot 2 -> emits **`CRED_ISSUER_CLOSED`** instead of Pass-1 **`GUARDIAN_INACTIVE`**, violating `SPEC-04 §3.3(5)` (*"Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2 `CRED_ISSUER_CLOSED`"*).
     - *Path 3 (require `manifest.role_policies.grant` for `{"p": H}` guardians):* Breaks private `{"p": H}` guardians that lawfully omit `manifest.role_policies` per `SPEC-03 §1.2, §3.1(4)`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** Three normative documents were not updated with `D25-FIX-10`'s `gpol.pks` rule, and `SPEC-04 §3.3(4)` mandates resolving `gpol.pks` in Pass 1 "before testing any entry's authoritative policy binding", which is impossible for `{"p": H}` pins without inspecting `SHA256(JCS(entry.signatures.policy)) == H` (Pass-2 policy binding).
- **Expected Negative Control:** Update `SPEC-01 §4.2(5)`, `SPEC-06 §4 Step 7b`, and `PROFILE-agent-v1 §5(3)` to mandate `gpol.pks` disjointness, and explicitly specify in `SPEC-04 §3.3` that for hashed `link.grant = {"p": H}`, `gpol.pks` is extracted strictly from `entry.signatures.policy` **only when `SHA256(JCS(entry.signatures.policy)) == H`** (with mismatches deferring cleanly to Pass-2 `WIRE_SIGNATURE`, and confirmed hash-matched `gpol.pks` checked in Pass 1 strictly before Pass-2 `0x0b` checks).

---

### `H-S3-11`: `0x13` Check `(iii)` Stale Pre-Rotation `T_offer` Consent Gap — Retired `B_2` Owner Key Passing Consent Check, Triggering `b2_reg` Truncation DoS and 35,000-Block Clean-Room Split-Brain

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)` Step 1 (line 238): *"creating a non-name native SegWit `consent_utxo = (T_offer, consent_vout)` locked strictly to `compile(B_2.owner_policy)`. `B_2` MUST have unbroken custody through `h_offer` ... and invariant in `B_2.owner_policy` across `[h_offer, h_13 + D]`"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(1)` (lines 241, 244, 246): *"Verifiers MUST evaluate `B_1`-only checks, the delay-range check, the `T_offer` consent input check, and the valid UTF-8 target name check strictly BEFORE any `b2_reg` truncation or lineage-health fail-closed check (guaranteeing that an unconsented `0x13` ... is ALWAYS inert and NEVER triggers `ORIGIN_STATUS_INCOMPLETE` from `b2_reg` history truncation!) ... (iii) `T_offer` consent input check: `tx13` does NOT spend EXACTLY ONE qualifying non-name `consent_utxo` (under Profile `W` / `SIGHASH_ALL`) created by a confirmed `nVersion == 0x7100` Witness Profile `W` owner-authored `OP_NAME_UPDATE` (or self-funded `OP_NAME_FIRSTUPDATE`) on `b2_reg` confirmed strictly at `h_offer < h_13` with unbroken pre-offer custody"*
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)(2)` (line 248): script invariance over `[h_offer, h_13 + delay_blocks]` is listed under maturity evaluation at `H == h_13 + delay_blocks`.
- **Security Invariant Violated:** `SL-ORIG-017` (`D20-FIX-01`, `D20-FIX-02`, `D21-FIX-12`): an unconsented `0x13` (not authorized by `B_2`'s current owner at `h_13`) MUST be strictly inert at `h_13` without entering `pending_reb`, consuming the 16-abort cap, or failing closed on `b2_reg` truncation; plus `SL-ARCH-010` clean-room consensus.
- **Adversary Preconditions:** Attacker holds `B_1`'s `owner_policy` (or compromised `B_1`) AND a **retired** former `owner_policy` key `P_old` of `B_2` that left an unspent change output `U_old` in an earlier `OP_NAME_UPDATE` (`T_50`) before `B_2` rotated/sold to `P_new` at `h = 60` (`h_offer = 50 < 60 < h_13 = 100`).
- **Step-by-Step Exploit Construction:**
  1. At `h_offer = 50`, `B_2` (owned by `P_old`) executes a routine `OP_NAME_UPDATE` (`T_50`, `nVersion = 0x7100`, Profile `W`, `SIGHASH_ALL`) sending change `U_old = (T_50, 1)` back to `compile(P_old)`. `B_2` has unbroken custody through `h = 50`.
  2. At `h = 60`, `B_2` rotates/transfers `owner_policy` `P_old -> P_new` (or suffers a custody break at `h = 60`), retiring `P_old` completely. `P_new` NEVER consents to any rebind.
  3. At `h_13 = 100`, attacker holding `B_1` + retired `P_old` broadcasts `T_rebind` (`0x13`, `delay_blocks = 35000`) spending `B_1` + stale `U_old`, targeting `B_2`.
  4. **Exploit 1 (Split-Brain Between `ADMIT` and `RECOVERY_FORBIDDEN` for 35,000 Blocks):**
     - *Impl A (follows line 244 literally — defers `[h_offer, h_13 + D]` script invariance to maturity at `H = 35100`):* `T_50` satisfies Check `(iii)` (`h_offer = 50 < 100`, unbroken custody through `50`, `U_old` locked to `T_50`'s `owner_policy`). `T_rebind` **ENTERS `pending_reb`**, freezing `B_1` in **`RECOVERY_FORBIDDEN` for 35,000 blocks (~8 months!)**, consuming 1 of `B_1`'s 16-abort cap, and exposing `B_1` to **`ORIGIN_STATUS_INCOMPLETE`** if `B_2` has `history_truncated == true` after `h = 60`!
     - *Impl B (follows line 238 — checks `compile(B_2.owner_policy_at_h_13) == consent_utxo.spk` and unbroken custody through `h_13` inside Check `(iii)`):* Sees `P_old != P_new` at `h_13 = 100`, declares `T_rebind` **strictly INERT**, and **ADMITS `B_1` immediately at `H = 100`**!
  5. *(Same split-brain occurs if `B_2` ALREADY wrote `link.origin = O_other` at `h = 40 < h_13 = 100`, which Check `(v)` omits and only maturity at `35100` checks!)*
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §6.1(2)(1)(iii)` checks custody only "through `h_offer`" and fails to require `B_2` script invariance over `[h_offer, h_13]` (and absence of `link.origin` through `h_13`) inside the `h_13` inertness filter.
- **Expected Negative Control:** A `T_rebind` spending a stale `T_offer` from `h_offer = 50` after `B_2` rotated `P_old -> P_new` at `h = 60 < h_13 = 100` MUST be deterministically classified as **inert** at `h_13 = 100` (never entering `pending_reb`, never consuming the 16-abort cap, and never triggering `ORIGIN_STATUS_INCOMPLETE` from post-`60` truncation).

---

### `H-S3-12`: `guardian_slot` & `origin` Durable Closure Defects — Schema-Permitted Mutable `"slot"`, Optional `observed_height`, RBF `spend_txid` Split-Brain in `F-37`, and Missing `at_height` Historical Closure Scoping

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.4(4)` (`D20-FIX-06`, line 128) & `spec/SPEC-06-grants-and-delegation.md §6(1)` (line 208): *"Every durable `guardian_slot` `SEAL_SPENT` closure in `FencedJournal` MUST be keyed strictly by immutable `(origin_id, outpoint)` (omitting mutable `slot` index so `0x0f retain_active` slot renumbering NEVER resurrects a halted guardian!)."*
  - `schemas/invocation.schema.json#/$defs/ClosureSubject` (lines 438–441, 491–502) & `#/$defs/JournalEntry` (`kind = "closure"`, lines 576–586):
    - Line 499: `"slot": { "type": "integer", "minimum": 1, "maximum": 8 }` is STILL allowed on `subject_kind = "guardian_slot"`!
    - Line 578: `"required": ["subject", "cause", "observed_at"]` — `observed_height` is **OPTIONAL**!
    - Line 439: `subject_kind = "origin"` carries ONLY `subject_id` (no `end_height` field).
  - `spec/SPEC-04-origin-and-guardianship.md §3.5(2)` (`D23-FIX-07f`, `D24-FIX-09` / `F-37`, line 157): *"enforce durable `SEAL_SPENT` closures on unspent/evicted active seals whose `observed_height <= eff_h(R + 1)` ... EXCEPT when the spending transaction itself later confirms at height `h_confirmed > eff_h(R + 1)`"*.
  - `spec/SPEC-05-contracts-and-credentials.md §2.2` (line 45) & `§4.1(3)` (line 100): historical contract assents and eternal credentials evaluate at `h_anchor`, independent of subsequent slot halts or `seallink-end/1`.
- **Security Invariant Violated:** `D20-FIX-06` (slot-renumbering non-resurrection), `F-37` (stateful-vs-cold convergence), `SL-GRNT-014` (byte-identical `FencedJournal` hash-chain commitments), and `SL-CONT-004`/`SL-CONT-008` (historical contract/credential immutability).
- **Adversary Preconditions:**
  - *Defect 1 (Schema Divergence):* Clean-room Go/Rust implementer generating `guardian_slot` closures from `schemas/invocation.schema.json` or replaying a crafted journal seed containing `"slot"`.
  - *Defect 2 (Optional `observed_height`):* Persisted/seeded `guardian_slot` closure omitting optional `observed_height` evaluated across a `0x0f retain_active` transition.
  - *Defect 3 (RBF `T_halt_1 -> T_halt_2`):* Guardian or `disposer_pk` fee-bumps a mempool halt `T_halt_1` (observed at `140 <= eff_h(2) = 150`) via RBF to `T_halt_2` (different txid, same `O_1 -> vacant` clean spend!) confirming at `151 > 150`.
  - *Defect 4 (Historical `at_height` Bleed):* Warm verifier previously persisted `guardian_slot` `SEAL_SPENT` (mempool halt at tip `500`) or `origin` `SUBJECT_ENDED` (confirmed `end/1` at `500`), then verifies a historical contract anchored at `h_anchor = 100` (or eternal credential anchored at `100`).
- **Step-by-Step Exploit Construction:**
  1. **Defect 1:** `schemas/invocation.schema.json` line 499 permits `"slot"` on `guardian_slot` closures, directly contradicting `SPEC-04 §3.4(4)` and `SPEC-06 §6(1)` ("omit mutable `slot`"). Including `"slot"` changes `canonical_JCS(entry_n)`, causing **immediate `journal_commitment` divergence** across clean-room implementations; if `"slot"` is used in closure lookup keys, `0x0f retain_active` renumbering Slot 2 -> Slot 1 **resurrects a halted guardian**; and on restart replay, tampered entries carrying `"slot"` bypass Step 8 `WIRE_MEMBER` / `JOURNAL_LOST`!
  2. **Defect 2:** Because `observed_height` is optional on `JournalEntry(kind = "closure")`, a seeded/replayed `guardian_slot` closure with `observed_height = None` has undefined ordering against `eff_h(R + 1)` (some verifiers treat `None <= eff_h` -> `contested_burned`, others skip -> `halted`, causing split-brain!).
  3. **Defect 3:** Verifier V1 observes mempool `T_halt_1` (`O_1 -> vacant`) at tip `140 <= eff_h(2) = 150` and persists `guardian_slot` `SEAL_SPENT(origin_id, O_1, spend_txid = T_halt_1, observed_height = 140)`. Before mining, `disposer_pk` RBF-replaces `T_halt_1` with higher-fee `T_halt_2` (`txid != T_halt_1`, identical clean `O_1 -> vacant` spend!) which confirms at `151 > 150`. If V1 follows `"when the spending transaction itself later confirms"` literally by checking `confirmed_txid == closure.spend_txid`, V1 fails the check and marks Slot 1 **`contested_burned`** (rejecting successor `0x0d -> 0x0e` on `(T_halt_2, 0)`!), whereas a cold verifier V2 sees `T_halt_2` at `151 > 150` and advances Slot 1 to **`vacant`** -> permanent warm-vs-cold split-brain!
  4. **Defect 4:** Verifier V1 persists durable `guardian_slot` `SEAL_SPENT(origin_id, O_1, observed_height = 500)` (or `origin` `SUBJECT_ENDED(origin_id, observed_height = 500)`). Later, V1 verifies a historical ward contract anchored at `h_anchor = 100` (`at_height = 100`). Because `SPEC-04 §3.4(4)` and `SPEC-06 §4 Step 6d` do not scope durable `guardian_slot` and `origin` closures away from `at_height` queries (and `origin` closure lacks `end_height`), V1 refuses `GUARDIAN_INACTIVE` / `SUBJECT_ENDED` while a cold verifier V2 sees `O_1` active and `status_seal` unspent at `100` and **ADMITS**!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `schemas/invocation.schema.json` still allows `"slot"` and omits required `observed_height` on `guardian_slot` closures; `SPEC-04 §3.5(2)` uses ambiguous `"the spending transaction itself"` wording for `F-37`; and `SPEC-04 §3.4(4)` / `§2.1(6)` omit historical `at_height` closure-filtering rules.
- **Expected Negative Control:** (a) Remove `"slot"` from `schemas/invocation.schema.json` `guardian_slot` `ClosureSubject` and require `observed_height` on `guardian_slot` closures (or define missing `observed_height` fail-closed); (b) in `F-37`, ANY confirmed clean spend of `O_1` at `h_confirmed > eff_h(R + 1)` (regardless of RBF `txid` change) MUST supersede `observed_height <= eff_h(R + 1)`; (c) historical `at_height` queries MUST NOT apply post-`at_height` live `guardian_slot` or `origin` `SUBJECT_ENDED` closures.

---

### `H-S3-13`: `0x0c` `binding_id` / `0x13` `cand_id` Replay After `0x10` Cancellation — Prose-vs-Table Split-Brain Between Permanent `H` Blacklist and Half-Open `[h_start, h_start + D)` Scoping

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `schemas/guardian.schema.json#/$defs/NameBinding` (`binding_mode = "recovery"`, lines 25–44): required fields are `{type, network, genesis, origin_id, seq, binding_mode, name, registration, owner_policy, supersedes_binding_id, next_recovery_vout, next_recovery_policy}` — **NO `prev_recovery_outpoint` and NO `nonce`!**
  - `spec/SPEC-04-origin-and-guardianship.md §6` Recovery Seal State Transition Table (line 227): *"`B_k` restored immediately; **`H` permanently aborted (`RECOVERY_FORBIDDEN`)**."*
  - `spec/SPEC-04-origin-and-guardianship.md §6(2)` (line 217) & `§6.1(3)` Phase 3 & Phase 4b (lines 262, 264): `0x10(H)` evaluated strictly over the half-open window `[h_start, h_start + D)`.
  - `spec/SPEC-02-ledger-and-names.md §5.2` (lines 235, 243): neither the 78B `0x0c` frame nor the 82B `0x13` frame encodes the spent `recovery_seal` or `consent_outpoint`.
- **Security Invariant Violated:** `SL-ORIG-014` / `SL-ARCH-010`: deterministic active-binding convergence across independent verifiers when `0x0c` or `0x13` retries after a `0x10` cancel.
- **Adversary Preconditions:** `disposer + arbiter` re-attempt `0x0c` recovery to the same `target_reg` (same `NameBinding` JSON -> identical `binding_id = H`) after an earlier `0x10(H)` cancellation; OR `B_1` + `B_2` (with two `consent_utxo`s `U_1`, `U_2`) replay the exact `cand_id = H` of `B_2_json(consent_outpoint = U_2)` in `T_rebind_1` (spending `U_1`, cancelled at `105`) and `T_rebind_2` (spending `U_2`, at `120`).
- **Step-by-Step Exploit Construction:**
  1. At `h_rec_1 = 100`, `disposer + arbiter` broadcast `T_rec_1` carrying `0x0c(H, target_reg)` (`delay = 144`), advancing `recovery_seal` to `S_1`.
  2. At `h_cancel = 105`, `B_1` cancels `T_rec_1` via `0x10(H)` -> `B_1` restored.
  3. At `h_rec_2 = 120`, `disposer + arbiter` spend `S_1` with `T_rec_2` carrying the **exact same `0x0c(H, target_reg)`** (because `NameBinding(recovery)` has no `prev_recovery_outpoint` or `nonce`, re-using the same `NameBinding` deterministically produces the exact same `H`!).
  4. **Impl A (implements Table line 227 `"H permanently aborted"`):** Adds `H` to `aborted_commitments` at `105` and rejects/aborts `T_rec_2` at `120` (or at `264`) -> **`B_1` remains active forever!**
  5. **Impl B (implements Phase 3/4b half-open window `[h_rec_2, h_rec_2 + D)`):** Because `h_cancel = 105 < h_rec_2 = 120`, the `105` `0x10(H)` is outside `[120, 264)`, so `T_rec_2` **promotes `target_reg` at `264`** -> permanent active-binding split-brain!
  6. *(Identical split-brain occurs on `0x13` when `T_rebind_1` commits `cand_id = H` of `B_2_json(consent_outpoint = U_2)` while spending `U_1`, gets cancelled via `0x10(H)` at `105`, and `T_rebind_2` spends `U_2` with the exact same `cand_id = H` at `120`!)*
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `NameBinding(recovery)` lacks a unique per-attempt field (`prev_recovery_outpoint` or `nonce`), and `SPEC-04 §6` Table line 227 says `"H permanently aborted"` while `§6(2)` & `§6.1(3)` evaluate `0x10` strictly within `[h_start, h_start + D)` without specifying whether `H` is globally blacklisted across later spends.
- **Expected Negative Control:** A vector with `T_rec_1(H)` at `100`, `0x10(H)` at `105`, and `T_rec_2(H)` at `120` MUST produce one identical normative verdict across Go, Rust, and Python verifiers (either explicitly scoping `0x10(H)` per-instance to `[h_rec, h_rec + D)` and clarifying Table line 227, or maintaining an explicit `cancelled_commitments` set).

---

### `H-S3-14`: Guardian `link.grant` Rotation / `A -> B -> A` Rollback 3-Way Refusal-Code Divergence & Missing Durable `NAME_ROLE_CHANGED` Closure Enabling Mempool-Eviction Resurrection

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.3(4)` (Pass 1, line 104): *"approving guardian's own `(name, registration, owner_policy)` is live and passes writer-verified history AND the universal origin/end/ward gate (`forbid_ward = true`, including `link.grant` continuity back to `recent_block` for live grants, preventing `A -> B -> A` rotation rollback) ... -> **`GUARDIAN_INACTIVE`**."*
  - `spec/SPEC-04-origin-and-guardianship.md §3.3` (line 108): *"Consequently, any effective `0x0f` roster transition or rotation of an approving guardian's `link.grant` immediately halts prior operational ward grants (**`GUARDIAN_QUORUM_UNMET` or `WIRE_SIGNATURE`**)"*
  - `spec/SPEC-03-identity-and-custody.md §1.2` (`SL-IDEN-004`, line 44): *"An owner-signed (`SIGHASH_ALL`) change or removal of `link.grant` (in mempool or block — ALWAYS inspecting `mempool_updates[]` regardless of whether `recent_block_height` was supplied) writes a durable cause- and epoch-scoped **`NAME_ROLE_CHANGED`** closure pinned by `retired_before_height`"*
  - `spec/SPEC-00-architecture.md §2` (`SL-ARCH-003`): evicted mempool revocations MUST NOT resurrect revoked authority.
- **Security Invariant Violated:** `SL-ARCH-003` (mempool revocation durability against eviction/1-block reorg) and `SL-ORIG-006` / `CONFORMANCE.md §2(1)` (deterministic first refusal code).
- **Adversary Preconditions:** Attacker compromises Guardian `G_1`'s hot `link.grant` key `K_A` and obtains/holds a live ward grant issued at `recent_block = 100`. `G_1` broadcasts an emergency `OP_NAME_UPDATE` in mempool rotating `link.grant` `K_A -> K_B`, which is later evicted from mempool (or 1-block reorged).
- **Step-by-Step Exploit Construction:**
  1. **Refusal-Code Divergence:** When `G_1` rotates `link.grant` `K_A -> K_B` (or `K_A -> K_B -> K_A`) after `recent_block = 100`, three normative statements specify three different refusal codes:
     - `SPEC-04 §3.3(4)` (Pass 1) specifies **`GUARDIAN_INACTIVE`**;
     - `SPEC-04 §3.3` (line 108) specifies **`WIRE_SIGNATURE`** (or `GUARDIAN_QUORUM_UNMET`);
     - `SPEC-03 §1.2` (`resolve_role_policy` with `recent_block`) specifies **`NAME_ROLE_CHANGED`**!
  2. **Mempool-Eviction Resurrection:** Verifier observes `G_1`'s mempool `OP_NAME_UPDATE` rotating `K_A -> K_B` when evaluating the ward grant signed under `K_A`. Because `SPEC-04 §3.3(4)` collapses the guardian's `link.grant` rotation in Pass 1 into non-closing `GUARDIAN_INACTIVE` (or Pass 2 into non-closing `WIRE_SIGNATURE`) — and does NOT mandate persisting a durable `NAME_ROLE_CHANGED` role closure for `G_1`'s `(name, registration, "grant", H(K_A))` — no durable closure is written to `FencedJournal`.
  3. On the next block, `G_1`'s mempool rotation tx is evicted (e.g., fee spike or 1-block reorg). Attacker replays the ward grant signed by stolen `K_A`: with no `NAME_ROLE_CHANGED` closure in `FencedJournal`, the verifier **ADMITS** the revoked ward grant!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §3.3` contradicts itself across lines 104 and 108 and contradicts `SPEC-03 §1.2` on whether guardian `link.grant` rotation/rollback produces closing `NAME_ROLE_CHANGED` vs non-closing `GUARDIAN_INACTIVE` / `WIRE_SIGNATURE`.
- **Expected Negative Control:** Pin ONE canonical refusal code (`GUARDIAN_INACTIVE` vs `NAME_ROLE_CHANGED` vs `WIRE_SIGNATURE`) across `SPEC-04 §3.3` lines 104 & 108, AND mandate persisting a durable `NAME_ROLE_CHANGED` role closure on `G_1`'s `K_A` (strictly post-auth of `K_A`'s signature on `approval_digest`) whenever a mempool/confirmed rotation of `G_1`'s `link.grant` is observed, so mempool eviction NEVER resurrects `K_A`.

---

### `H-S3-15`: Missing `operator_min_depth` Reorg Guards on `0x10` Cancellation, `0x0f` Roster Effectiveness, `0x13` Step-3 Activation, and State-4 Handover Enabling 1-Block Reorg Double-State Admission

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §2.1(6)` (lines 52–53), `§2.2(2)` (line 61), `§3.3(4)` (line 104), `§3.4(1)–(4)` (lines 118, 123, 126, 129): explicitly require `>= required_depth` / `operator_min_depth` on `capacity/1`, `end/1`, `binding_seal` `0x0c`, `0x12`, `0x0d`, `0x0e`, and `active -> vacant` confirms.
  - `spec/SPEC-04-origin-and-guardianship.md §3.5(4)` (line 161), `§5.1` (line 193), `§6(2)` (line 217 & Table line 227), `§6.1(2)` Step 3 (line 257): **OMIT `operator_min_depth` / `required_depth` completely** on `0x0f`, State-4 handover `u_xfer`/`u_self`, `0x10` cancellation, and `0x13` Step-3 activation `h_act`!
- **Security Invariant Violated:** `SL-LDGR-008` / `SL-ARCH-003` (operator confirmation-depth floor `operator_min_depth` MUST prevent shallow 1-block reorgs from triggering irreversible state admissions).
- **Adversary Preconditions:** Executor configures `operator_min_depth = 6` (standard mainnet depth floor for Class-1 irreversible effects); attacker/miner can induce a 1-block reorg (standard threat model against which `operator_min_depth = 6` is configured).
- **Step-by-Step Exploit Construction:**
  1. **Shallow `0x10` at Last Block `h_promo - 1`:** `0x0c` recovery (`h_rec = 100`, `delay = 144`, `h_promo = 244`) is pending against compromised `B_1`. At `tip_height = 243`, compromised `B_1` mines `0x10(H_rec)` at height `243` (`depth = 1 < operator_min_depth = 6`). Because `SPEC-04 §6` Table line 227 says "`B_k` restored immediately" with NO `operator_min_depth` requirement, the executor **immediately admits irreversible Class-1 effects under `B_1`** at tip `243`! A 1-block reorg orphans block `243` (`0x10` disappears) and mines block `244` -> `B_2` promotes at `244`, meaning `B_1` was superseded after irreversible effects executed!
  2. **Shallow `0x10` at Tip `244` (Split-Brain Trap if Implementer Adds Naive Depth Filter):** Conversely, if a clean-room verifier naively ignores `0x10` at `243` when `depth = 2 < 6` at `tip_height = 244`, it **promotes `B_2` at `244`** — only to **un-promote `B_2` and restore `B_1`** 4 blocks later at `tip_height = 248` once `0x10` reaches depth `6`!
  3. **Shallow `0x0f` When `effective_delay_blocks < operator_min_depth`:** Origin sets `appointment_delay_blocks = 2`, executor configures `operator_min_depth = 6`. `0x0f` (`R = 2`) confirms at `h_roster = 100` (`eff_h(2) = 102`). At `tip_height = 102`, `R = 2` has `depth = 3 < 6`, yet `tip_height >= eff_h(2)`. Clean-room verifiers diverge between admitting `R = 2` at depth 3 (vulnerable to 3-block reorg), keeping `R = 1` active, or failing closed `ORIGIN_STATUS_INCOMPLETE` / `CHAIN_DEPTH_INSUFFICIENT`.
  4. **Shallow `0x13` Step-3 `h_act` & State-4 Handover `u_self`:** At `tip_height = h_act = 244` (`depth = 1 < 6`), `B_2` activates Step 3 and immediately executes irreversible effects before `operator_min_depth = 6` is reached; a 1-block reorg drops Step 3 and confirms `0x0c` at `244`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04` explicitly enforces `>= required_depth` / `operator_min_depth` on `0x09`, `binding_seal`, `0x12`, `0x0d`, `0x0e`, and `active -> vacant`, while leaving `operator_min_depth` completely unspecified on `0x0f`, `0x10`, `0x13` Step 3, and State-4 handover `u_xfer`/`u_self`.
- **Expected Negative Control:** Specify deterministic shallow-depth pause behavior (`CHAIN_DEPTH_INSUFFICIENT` / `RECOVERY_FORBIDDEN` / `ORIGIN_STATUS_INCOMPLETE` without prematurely promoting or admitting) whenever a state-enabling `0x0f`, `0x10`, `0x13` Step 3, or State-4 `u_self` sits at `1 <= depth < operator_min_depth`.

---

### `H-S3-16`: Guardian Slot & Roster Carry-Over Gaps — Unspecified `0x0f retain_vacant` Pre-`eff_h` Spend, Missing `seallink-guardian/1` / `initial_guardian_disclosures` Preimage Classification, and Unspecified Incoming Guardian Assent Evaluation Height

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.5(2), (4)` (lines 158, 161): `retain_vacant` carries forward an unspent vacant slot outpoint; line 161 defines single-slot `contested_burned` fallback strictly for *"ONLY that resigned/halted `retain_active` slot"* (omitting `retain_vacant`).
  - `spec/SPEC-04-origin-and-guardianship.md §2.1(5)` (line 41), `§3.4` Table (lines 138–142), `§3.5(4)` (line 161): `roster_seal` spend without presented `seallink-guardian-roster/1` -> `ORIGIN_STATUS_INCOMPLETE`; `initial_guardian_commitment` mismatch -> `ORIGIN_UNVERIFIED` (withheld disclosure omitted); `vacant_utxo` Table row `"Any other confirmed on-chain spend -> contested_burned"`.
  - `spec/SPEC-04-origin-and-guardianship.md §3.4(4)` (line 130): incoming guardian `seallink-assent/1` enforces `link.grant`, `0x0b`, universal origin/end/ward gate, and freshness against `0x12`/`0x0d` `block_time`, without specifying the chain height at which `link.grant` and the origin/ward gate are evaluated (`h_init`/`h_app` vs `h_act` vs live `tip`).
- **Security Invariant Violated:** `SL-ORIG-007` / `SL-ORIG-015` / `SL-ARCH-010`: deterministic cross-impl slot state, refusal code, and `ADMIT` vs `REFUSE` agreement.
- **Adversary Preconditions:**
  - *Gap A:* `0x0f` (`R = 2`) uses `retain_vacant(V_1)` while `V_1` is spent inside `[h_roster(2), eff_h(2)]` (e.g., `0x0d` appointment, vetoed back to `V_2 != V_1`, or activated via `0x0e`).
  - *Gap B:* 2-of-3 ward (`Slots 1, 2, 3` all `active`, `required = 2`). Slots 1 & 2 approve a grant, while presenter deliberately omits Slot 3's `seallink-guardian/1` from `origin_bundle.guardian_records` (or omits `initial_guardian_disclosures["3"]` for a `0x12` slot).
  - *Gap C:* Active guardian `G_1` (appointed at `h_app = 100`, activated at `h_act = 200`) routinely rotates `link.grant` (`K_1 -> K_2`) at height `300`, OR a ward is illegally appointed at `h_app = 100` and emancipates at `150 < h_act = 200`.
- **Step-by-Step Exploit Construction:**
  1. **Gap A (`retain_vacant` Pre-`eff_h` Spend):** `R = 2` (`h_roster = 100`, `eff_h(2) = 150`) declares `retain_vacant(V_1)` for Slot 1 and `retain_active(O_2)` for Slot 2. At `h = 120 < 150`, `V_1` is spent by `0x0d` -> `V_1` is no longer vacant at `eff_h(2) = 150`. Impl A extends `F-37` to `retain_vacant` -> marks ONLY Slot 1 `contested_burned`, keeping Slot 2 active (`ADMIT` on 1-of-2 `routine_read`); Impl B fails the entire `0x0f` transition (`ORIGIN_STATUS_INCOMPLETE` -> refuses Slot 2 too!).
  2. **Gap B (Withheld `guardian_records` / `initial_guardian_disclosures` on Uncited Slot 3):** On a 2-of-3 ward, Slot 3 was lawfully activated via confirmed `0x12` or `0x0d -> 0x0e`. Presenter submits a 2-of-3 grant signed by Slots 1 & 2 while omitting Slot 3's `seallink-guardian/1` JSON (or `initial_guardian_disclosures["3"]`).
     - Impl A follows Table line 140 (`"Any other confirmed on-chain spend -> contested_burned"`): classifies Slot 3 as `contested_burned` (ignored because uncited), verifies Slots 1 & 2 -> **ADMIT**!
     - Impl B follows `roster_seal`/`status_seal` fail-closed preimage rules: sees a confirmed `0x12`/`0x0d` spend with missing preimage -> refuses **`ORIGIN_STATUS_INCOMPLETE`** (or **`ORIGIN_UNVERIFIED`** for missing `initial_guardian_disclosures["3"]`)!
     - *(Also note: if Slot 1 had an earlier `0x12` activation by `G_init`, who later resigned `active -> vacant -> 0x0d -> 0x0e` to successor `G_2`, Impl B permanently forces disclosing `G_init`'s private `(salt_1, NamePin)` forever until a `0x0f new_vacant` resets the slot, even though `G_init` is long gone!)*
  3. **Gap C (Incoming Guardian Assent Evaluation Height):** Because `SPEC-04 §3.4(4)` omits the evaluation height for incoming guardian `seallink-assent/1`:
     - An implementer evaluating incoming assent at live **tip** breaks `G_1`'s active slot into `zero_authority` the moment `G_1` rotates `link.grant` `K_1 -> K_2`!
     - An implementer evaluating incoming assent at `h_act` (instead of `h_app`) admits a ward illegally appointed at `h_app = 100` who emancipated at `150 < h_act = 200`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §3.4` and `§3.5` omit explicit rules for (1) `retain_vacant` spend during `[h_roster, eff_h]`, (2) missing off-chain `seallink-guardian/1` or `initial_guardian_disclosures` on a confirmed `0x12`/`0x0d` spend, (3) `seallink-guardian/1.payload.slot` / `revision` matching rules during `0x0f` slot renumbering (`retain_active` vs `0x0d` on `retain_vacant`), and (4) the exact evaluation height (`h_init`/`h_app`) for incoming guardian `seallink-assent/1`.
- **Expected Negative Control:** Explicitly specify in `SPEC-04 §3.4`–`§3.5`: (a) `retain_vacant` whose outpoint is spent `<= eff_h(R + 1)` transitions ONLY that slot to `contested_burned` (matching `retain_active`); (b) missing `seallink-guardian/1` or `initial_guardian_disclosures` for a confirmed `0x12`/`0x0d` spend has one exact outcome (`contested_burned` vs `ORIGIN_STATUS_INCOMPLETE`); and (c) incoming guardian `seallink-assent/1` evaluates `(name, registration, owner_policy, link.grant, 0x0b, origin/ward/end)` strictly at **`h_init` (`0x12`) / `h_app` (`0x0d`)**.

---

### `H-S3-17`: `0x0c` Path-2 Emancipation `H_self` Ambiguity (`firstupdate_self_funded` `FIRSTUPDATE` vs Explicit `NAME_UPDATE`) & Post-Maturity `0x13` `B_2.owner_policy` Binding Trap

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §5.1` (`SL-ORIG-011`, State 4 Path 1 vs Path 2, line 193):
    - Path 1: *"confirmed `NAME_UPDATE` at `u_xfer >= h_capacity_anchor` ... + confirmed subject-authored `SIGHASH_ALL` **`OP_NAME_UPDATE`** under `subject_new_owner_policy`"*
    - Path 2: *"Confirmed `dual_party_delayed` `0x0c` recovery ... binding `origin_id` to a fresh subject registration + confirmed subject-authored `SIGHASH_ALL` **self-update** (which MAY occur before `h_promo`, taking effect at `h_emancipated = max(h_promo, H_self)`)"*
  - `spec/SPEC-04-origin-and-guardianship.md §2.2(3)` (line 62) & `spec/SPEC-02-ledger-and-names.md §3.3(2)` (line 149): every `0x0c` target MUST have `firstupdate_self_funded == true`, which sets `owner_authored = true` on `updates[0]` (`OP_NAME_FIRSTUPDATE`).
  - `spec/SPEC-04-origin-and-guardianship.md §6.1(2)` (lines 238, 253, 257): `0x13` permits pre-offer (`< h_offer`) AND post-maturity (`> h_13 + D`) key rotations on `B_2`, and requires final active `B_2` JSON validation (`ORIGIN_BINDING_INVALID` if malformed).
- **Security Invariant Violated:** `SL-ORIG-011` / `SL-ORIG-017` / `SL-ARCH-010` (deterministic State-4 admission and `0x13` active binding JSON validation across clean-room Go/Rust verifiers).
- **Adversary Preconditions:**
  - *Part A:* Post-trigger `0x0c` recovery onto `B_rec` (`firstupdate_self_funded == true`, `updates` contains ONLY `updates[0]` `OP_NAME_FIRSTUPDATE`, with ZERO subsequent `OP_NAME_UPDATE`s).
  - *Part B:* `0x13` (`B_1 -> B_2`) where `B_2` performed a pre-offer rotation `P_0 -> P_1` (at `h < h_offer`) AND a post-maturity rotation `P_1 -> P_2` (at `h > h_13 + D`), then activated Step 3 under `P_2`.
- **Step-by-Step Exploit Construction:**
  1. **Part A (Path-2 `H_self` Split-Brain):** Because every `0x0c` recovery target `B_rec` already MUST have `firstupdate_self_funded == true` (which `SPEC-02 §3.3(2)` defines as `owner_authored == true`!), clean-room verifiers split when `B_rec` has ONLY `updates[0]` (`OP_NAME_FIRSTUPDATE`) and zero `OP_NAME_UPDATE`s:
     - *Impl A* treats `updates[0]` (`firstupdate_self_funded == true`) as a confirmed subject-authored `SIGHASH_ALL` self-update (`H_self = h_firstupdate <= h_rec < h_promo`, `h_emancipated = h_promo`) -> **ADMITS State 4 (`autonomous`)**!
     - *Impl B* requires an explicit `op == "NAME_UPDATE"` (`i >= 1`, `new_spk == prev_spk`, `SIGHASH_ALL`, matching Path 1) -> refuses **`GUARDIAN_TRANSFER_PENDING` (State 3)**!
  2. **Part B (`0x13` `B_2.owner_policy` Clean-Room Binding Trap):** Because `B_2` JSON was created before `h_13` (`cand_id = object_id(B_2)` committed in `T_rebind`), `B_2.owner_policy` MUST be `P_1` (matching `compile(P_1) == consent_utxo.scriptPubKey`). Yet after a pre-offer rotation (`P_0 -> P_1`) and a post-maturity rotation (`P_1 -> P_2`), `P_1` matches NEITHER `B_2.updates[0]` (`P_0`) NOR live tip (`P_2`)!
     - A clean-room verifier copying `0x0c` logic (`B_2.owner_policy == B_2.updates[0].owner_policy`) refuses valid pre-offer rotations with `ORIGIN_BINDING_INVALID`;
     - A clean-room verifier checking `B_2.owner_policy == live_owner_policy` refuses valid post-maturity rotations with `ORIGIN_BINDING_INVALID`;
     - A clean-room verifier omitting `compile(B_2.owner_policy) == consent_utxo.scriptPubKey` admits a forged/mismatched `B_2.owner_policy` in the off-chain JSON!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §5.1` Path 2 says `"self-update"` without explicitly including or excluding `firstupdate_self_funded == true` `OP_NAME_FIRSTUPDATE`, and `SPEC-04 §6.1(2)` line 253 says `"matching registration, delay_blocks, consent_outpoint, etc."` without explicitly specifying `compile(B_2.owner_policy) == consent_utxo.scriptPubKey`.
- **Expected Negative Control:** (a) State explicitly whether `updates[0]` (`firstupdate_self_funded == true`) satisfies Path-2 `H_self` or whether an explicit `OP_NAME_UPDATE` (`i >= 1`) is mandatory; (b) state explicitly in `§6.1(2)` that off-chain `B_2.owner_policy` MUST match `compile(B_2.owner_policy) == consent_utxo.scriptPubKey` (the invariant policy over `[h_offer, h_13 + D]`), while `effective_binding.owner_policy` tracks the current writer-verified live policy on `B_2`.

---

### `H-S3-18`: Recursive Origin Nesting Limit (`<= 8` Distinct `origin_id`s) Ambiguity Between Per-Branch Stack and Global Set — False Cycle Refusal on Civil-Registry Diamond DAGs and Valid 8-Guardian Wards

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.4(4)` (line 130): *"Origin-certified actor nesting limit: recursive origin-certified verification across issuer, authority, and guardian links MUST allow at most **8 distinct `origin_id`s including the root**, refusing `ORIGIN_UNVERIFIED` on any cycle or nesting depth `> 8`."*
  - `spec/SPEC-04-origin-and-guardianship.md §3.1(1)` (line 71): `revision_size = N` (`1 <= N <= 8`).
- **Security Invariant Violated:** `SL-ORIG-004` / `SL-ARCH-010`: valid `revision_size = 8` wards and shared-issuer civil-registry origin graphs MUST verify cleanly and identically across implementations.
- **Adversary Preconditions:** Standard non-adversarial real-world deployment (or griefing by appointing origin-certified guardians on an 8-slot ward):
  - *Case A (Civil-Registry Diamond DAG):* One origin-certified civil registry `O_reg` issues BOTH the child's origin `O_child` AND the parent's origin `O_parent` (and `O_parent` is a guardian of `O_child`).
  - *Case B (8-Guardian Origin-Certified Ward):* A `revision_size = 8` ward `O_ward` (e.g., corporate AI agent) has an origin-certified issuer `O_issuer` and 8 origin-certified guardians `O_g1..O_g8` (nesting depth = `2`, total distinct `origin_id`s = `10`).
- **Step-by-Step Exploit Construction:**
  1. **Case A (False Cycle Rejection on Diamond DAG):** Verification starts at `O_child`. Branch 1 verifies `O_child.issuer` -> visits `O_reg`. Branch 2 verifies `O_child`'s Guardian Slot 1 (`O_parent`) -> verifies `O_parent.issuer` -> visits `O_reg` again!
     - Because `SPEC-04 §3.4(4)` writes *"at most 8 distinct `origin_id`s including the root, refusing `ORIGIN_UNVERIFIED` on any cycle or nesting depth `> 8`"*, a clean-room Go/Rust implementation passing a single mutable `visited: map[string]bool` (shared across sibling branches!) sees `O_reg in visited` on Branch 2 and **falsely refuses `ORIGIN_UNVERIFIED` as a cycle**!
  2. **Case B (False Rejection of Valid 8-Guardian Ward):** On `O_ward` (depth = 2: `O_ward -> {O_issuer, O_g1..O_g8}`), a clean-room implementation enforcing a global cap `len(visited) <= 8` refuses **`ORIGIN_UNVERIFIED`** once the 8th distinct origin (`O_g7` or `O_g8`) is reached, whereas a per-branch recursion stack (`len(path_stack) <= 8`, max depth = 2) **ADMITS**!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** The phrase `"allow at most 8 distinct origin_ids including the root, refusing ORIGIN_UNVERIFIED on any cycle or nesting depth > 8"` mixes two incompatible graph-traversal definitions (global visited-set cardinality vs per-call-path recursion stack depth).
- **Expected Negative Control:** Explicitly specify per-branch recursion stack semantics (`oid in path_stack` -> cycle `ORIGIN_UNVERIFIED`; `len(path_stack) > 8` -> nesting depth `ORIGIN_UNVERIFIED`), allowing diamond DAGs (shared civil registry `O_reg`) and `revision_size = 8` origin-certified guardians (depth 2, 10 distinct `origin_id`s) to admit cleanly.

---

### `H-S3-19`: Undefined Live-Tip `eval_t` for Calendar-Term Guardians (`not_after_unix`) on Agent Wards & Sub-Majority Human Guardian Terms, Plus Underspecified Untrusted-Certifier Constraints-Only Mode & Autonomous `person` `majority_commitment` Schema Gap

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md §3.2(4)` (line 95) & `§3.3(4)` (line 104): *"live term validity uses strict upper bounds `eval_t < not_after_unix` and `eval_h < ceiling_height`"*.
  - `spec/SPEC-04-origin-and-guardianship.md §4` (lines 174–178) & `spec/SPEC-02-ledger-and-names.md §2.2` (lines 62, 65): `credible_utc_interval` and `tip_median_time_past` are REQUIRED ONLY for human wards with `majority_commitment` (OPTIONAL for `agent` origins!); `§4` defines `eval_t = chain.block_times[at_height]` ONLY for historical `at_height` queries.
  - `spec/SPEC-04-origin-and-guardianship.md §2.1(1)` (line 35): *"Untrusted-certifier constraints-only mode: when a verifier evaluates an origin-bound name whose `seallink-origin/1` issuer is NOT in `trusted_origin_issuer_pins`, it MUST NOT treat the subject as certified (`ORIGIN_UNVERIFIED` when certified class is required), and MUST still fail closed rather than letting an unverified ward bypass guardianship via a missing or untrusted `origin_bundle`."*
  - `schemas/origin.schema.json` `allOf` (lines 128–152): forbids `majority_commitment` for `agent` and `organization` and requires it for `person + guardian_policy`, **but permits `majority_commitment` on an autonomous `person` origin WITHOUT `guardian_policy`**!
- **Security Invariant Violated:** `SL-ORIG-009` / `SL-ORIG-010` / `SL-ORIG-016` (expired calendar-term guardians MUST NOT admit), `SL-ORIG-002` (unambiguous untrusted-certifier handling and adult privacy), and `SL-ARCH-010` (schema-prose parity).
- **Adversary Preconditions:**
  - *Part A:* An `agent` ward with a fixed-term calendar guardian (`term = {"mode":"calendar", "not_after_unix": T_term, "ceiling_height": H_max}`) where `credible_utc_interval` / `tip_median_time_past` are omitted from `ChainView`; OR a `person` ward with a sub-majority guardian term `T_term < majority_unix` where `tip_median_time_past < chain.now < T_term < t_high < majority_unix`.
  - *Part B:* An origin `O_untrusted` signed by an issuer NOT in `trusted_origin_issuer_pins` presented at an ordinary executor (`mail/send`), OR a name carrying `link.origin` on chain presented with `origin_bundle` omitted.
  - *Part C:* An autonomous `origin_class = "person"` certificate (omitting `guardian_policy`) that includes `claims.majority_commitment`.
- **Step-by-Step Exploit Construction:**
  1. **Part A (Expired/Straddling Calendar-Term Guardian Bypass & Split-Brain):**
     - On a `person` ward with `majority_unix = 2_000_000` and a temporary guardian with `term.not_after_unix = 1_000_000`: at tip, `tip_median_time_past = 999_000`, `chain.now = 999_950`, `credible_utc_interval = [999_900, 1_000_100]` (`t_high >= T_term`, straddling `T_term`!). An implementation using `eval_t = t_high` refuses **`GUARDIAN_INACTIVE`** (fail-closed); an implementation using `eval_t = chain.now` or `tip_median_time_past` **ADMITS** the straddling/expired guardian!
     - On an `agent` ward with `term.mode = "calendar"` (`not_after_unix = 1_000_000`), `credible_utc_interval` and `tip_median_time_past` are OPTIONAL (`SPEC-02 §2.2`). Clean-room verifiers diverge 4 ways: `eval_t = chain.now`, `eval_t = tip_median_time_past` (lags ~1h, admitting expired guardians for ~1 hour!), fail closed `GUARDIAN_TIME_BOUNDARY` (when `credible_utc_interval` omitted), or skip `not_after_unix` completely on `agent` origins!
  2. **Part B (Untrusted-Certifier Constraints-Only Split-Brain):** `id/alice` has `link.origin = <O_untrusted>` (`O_untrusted.issuer` not in `trusted_origin_issuer_pins`) and presents `O_untrusted` to a `mail/send` executor (which does not require certified class):
     - Impl A enforces constraints-only mode (verifies `O_untrusted` signatures/seals/guardianship, sets class = `unverified`, **ADMITS** autonomous `O_untrusted` or guardian-approved ward `O_untrusted`);
     - Impl B enforces `trusted_origin_issuer_pins` unconditionally -> refuses **`ORIGIN_UNVERIFIED`**!
     - And if `origin_bundle` is omitted when `link.origin` exists on chain, `SPEC-04 §2.1(1)` leaves the refusal code ambiguous between `ORIGIN_UNVERIFIED` and `ORIGIN_STATUS_INCOMPLETE`.
  3. **Part C (Schema Gap on Autonomous `person` `majority_commitment`):** `schemas/origin.schema.json` allows `{"origin_class": "person", "claims": {"majority_commitment": "..."}}` with NO `guardian_policy`. A clean-room verifier checking `if "majority_commitment" in origin.claims:` (without guarding on `"guardian_policy" in origin`) fails closed `ORIGIN_STATUS_INCOMPLETE` / `GUARDIAN_TIME_BOUNDARY` on an autonomous adult `person` origin!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** Live-tip `eval_t` for `term.not_after_unix` is never defined in `SPEC-04`; "untrusted-certifier constraints-only mode" is left as one unparameterized sentence in `§2.1(1)`; and `schemas/origin.schema.json` lacks a rule forbidding `majority_commitment` when `guardian_policy` is absent.
- **Expected Negative Control:** (a) Define live-tip `eval_t` explicitly for `term.not_after_unix` (e.g., `max(t_high, chain.now, tip_median_time_past)` when present, requiring `credible_utc_interval` if `majority_commitment` is present and falling back to `max(chain.now, tip_median_time_past)` on `agent` wards); (b) explicitly specify exact refusal/admission behavior for `untrusted_origin_issuer` across core entrypoints and omitted `origin_bundle`; (c) add `if not required ["guardian_policy"] then claims: not required ["majority_commitment"]` to `schemas/origin.schema.json`.

---

### `H-S3-20`: Unencodable `either_of_2(guardian_seal_pk, disposer_pk)` Under Step 9b.6 When `disposer_pk` Is `2-of-2` `BranchKeySpec` and `guardian_seal_pk` Is `BranchKeySpec` (`0x12`), Plus `guardian_slot_pending` Single-Key Mismatch & Missing Step-9b.1 `revision == prev_revision + 1`

- **Hypothesized Severity:** `LOW`
- **Exact Normative Citations:**
  - `schemas/origin.schema.json` (lines 62–65) & `spec/SPEC-04-origin-and-guardianship.md §3.1(1)` (line 71): `disposer_pk` is any `BranchKeySpec` (including `{"m": 2, "pks": [d1, d2]}`).
  - `spec/SPEC-04-origin-and-guardianship.md §3.2` (lines 90, 94): *"`guardian_seal_pk` below is a specification meta-variable denoting the non-disposer **`BranchKeySpec`** key carried inside `active_policy` / `pending_policy` ... Every `active_policy` MUST compile to `either_of_2(guardian_seal_pk, active_roster.disposer_pk)`."*
  - `schemas/common.schema.json#/$defs/ScriptPolicy` (`guardian_slot_pending`, line 480) & `spec/SPEC-02-ledger-and-names.md §3.1` (line 101): `guardian_slot_pending.keys.guardian` is restricted strictly to single `CompressedPubkey66` (NOT `BranchKeySpec`).
  - `spec/SPEC-02-ledger-and-names.md §3.1` (line 97) & `spec/SPEC-01-wire-and-crypto.md §7` Step 9b.6 (line 251): `either_of_2` MUST satisfy canonical `canonical_JCS(a) < canonical_JCS(b)` AND **forbids a `2-of-2` `BranchKeySpec` on branch `a`** (`CHAIN_SCRIPT_UNSUPPORTED`).
  - `spec/SPEC-01-wire-and-crypto.md §7` Step 9b.1 (line 232) vs `spec/SPEC-04-origin-and-guardianship.md §3.5(3)` (line 160): Step 9b.1 omits `revision == prev_revision + 1` on `seallink-guardian-roster/1`.
- **Security Invariant Violated:** `SL-ARCH-010` (spec-to-schema self-consistency) and `SL-ORIG-004` / `SL-LDGR-004` (any valid `BranchKeySpec` accepted on `origin/1` MUST allow encoding valid slot policies).
- **Adversary Preconditions:** Non-adversarial institutional deployment (or DoS misconfiguration) configuring a `2-of-2` `BranchKeySpec` for `disposer_pk` on `origin/1` alongside a `BranchKeySpec` multisig for `guardian_seal_pk` on `0x12`, OR presenting a standalone malformed `seallink-guardian-roster/1` with `prev_revision = 1, revision = 99`.
- **Step-by-Step Exploit Construction:**
  1. Institution anchors a 100%-valid `seallink-origin/1` with `disposer_pk = {"m": 2, "pks": [d1, d2]}` (passes Step 8, Step 9b.6, Step 10!).
  2. For `0x12` initial activation, guardian uses a `BranchKeySpec` multisig `guardian_seal_pk = {"m": 2, "pks": [g1, g2]}` (with `g1 > d1`) or `{"m": 3, "pks": [g1, g2, g3]}` (permitted by `SPEC-04 §3.2` line 90 and `schemas/guardian.schema.json` line 125!).
  3. Canonical JCS ordering requires `a = disposer_pk` (`{"m":2,"pks":[d1,d2]}` < `{"m":2,"pks":[g1,g2]}` or `{"m":3,...}`), which places a **`2-of-2` `BranchKeySpec` on branch `a`** -> Step 9b.6 unconditionally rejects `either_of_2` with **`CHAIN_SCRIPT_UNSUPPORTED`**, while `arbiter_or_both` is forbidden by `SPEC-04 §3.2(3)`! Thus `active_policy` is **mathematically unencodable**!
  4. Additionally: (a) `SPEC-04 §3.2` line 90 erroneously states `guardian_seal_pk` is a `BranchKeySpec` inside `pending_policy` even though `common.schema.json` line 480 restricts `guardian_slot_pending.keys.guardian` to single `CompressedPubkey66`; and (b) `seallink-guardian-roster/1` with `prev_revision = 1, revision = 99` passes `SPEC-01 §7` Steps 1–10 because Step 9b.1 omits `revision == prev_revision + 1`, creating wire-vs-domain refusal-code ambiguity (`WIRE_INTEGER` vs `ORIGIN_STATUS_INCOMPLETE`).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:** `SPEC-04 §3.2` describes `guardian_seal_pk` as `BranchKeySpec` without restricting it to `CompressedPubkey66` (which always sorts strictly `<` object `BranchKeySpec` since `'"' (0x22) < '{' (0x7b)`!) and `SPEC-01 §7 Step 9b.1` omitted `revision == prev_revision + 1`.
- **Expected Negative Control:** Restrict `guardian_seal_pk` in `SPEC-04 §3.2` uniformly to single `CompressedPubkey66` (matching `guardian_slot_pending.keys.guardian` and guaranteeing `'"' < '{'` so `disposer_pk` `2-of-2` always lands on branch `b` of `either_of_2`!), and add `revision == prev_revision + 1` to `SPEC-01 §7 Step 9b.1` (`WIRE_INTEGER`).

---

## 4.4 Surface 4: Contracts, Credentials & 0x14 Transparency Logs (`surf4-logs` — 16 Canonical Hypotheses)

### `H-S4-01` — Unauthenticated False `LOG_COMPROMISED` Conviction & `h_anchor` Shifting via Dust `0x14` Re-Anchoring on Same-Epoch Pre-TEA Items

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 1 (`Exact scope of a configured TrustedEpochAnchor`, Branch (i), line 155)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 4 (`Strict separation between 0x0b issued-object breaks and the 0x14 checkpoint spine`, line 109)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 4 (`Mode 2c / Mode 3 strict 0x0b(role) back-date guard`, line 218)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 3 & §4.2 Step 5 (lines 100, 102, 120)
- **Security Invariant Violated:**
  1. An unauthenticated third party MUST NEVER be able to falsely convict a 100% honest `0x14` transparency log with permanent `LOG_COMPROMISED`.
  2. A `log_tracked` item's confirming height `h_anchor = h_cp` (and `StateRecordInclusion`'s `h_intro`) MUST be immutably bound to the authentic `0x14` checkpoint transaction on the log's single-use-seal UTXO spine, never attacker-shiftable to an arbitrary later block.
- **Adversary Preconditions:**
  - Target verifier has a policy-pinned `TrustedEpochAnchor` (`TEA`) at `(L_0, seq = 10, h_TEA = 140)`.
  - Honest log `L_0` introduced a valid `seallink-log-revocation/1` `rec_b` (signed by `link.<role> = K_1`) in checkpoint `cp_5` (`seq = 5 <= TEA.seq = 10`) confirmed at `h_5 = 100`, and later advanced to `cp_20` (`seq = 20`, `h_20 = 220`).
  - For Impact 1 (false `LOG_COMPROMISED`): at height `150`, `K_1` suffers a compromise and the honest issuer broadcasts `0x0b(role, h_c = 145)` confirmed at `inclusion_height = 150`, while `link.<role>` remains `K_1` for at least 1 block (`h = 151`) before rotating to `K_2` (or later rotates `K_1 -> K_2 -> K_1`). Note `rec_b` was introduced at `h_5 = 100 < 145 < 150`, so `L_0` is 100% honest.
  - Attacker holds **zero** issuer or log keys — only dust NMC to broadcast one ordinary Witness Profile `W` SegWit transaction.
- **Step-by-Step Exploit Construction:**
  1. Attacker reads the public signed bytes of honest `cp_5` (`content_addr(cp_5)`).
  2. At height `h_fake = 151` (`inclusion_height = 150 < h_fake <= h_20 = 220`), attacker broadcasts a Profile-W dust transaction `T_fake` spending attacker's own P2WPKH UTXO with `vout 0 = OP_RETURN SLNK 0x14 || content_addr(cp_5)`. `T_fake` confirms on the active chain at `h_fake = 151`.
  3. Attacker submits a Mode 3 (`illegal_reversion`) or Mode 2c (`revocation_omission`) `seallink-log-fraud/1` proof targeting honest `L_0` with:
     - `cp_a = cp_4` (`h_4 = 90`, `smt_proof_a.state = "absent"`), `cp_b = cp_20` (`h_20 = 220`, `smt_proof_b` proving `rec_b`),
     - `rec_b_inclusion = {checkpoint: cp_5, checkpoint_txid: T_fake, batch_proof: <honest proof of rec_b in cp_5>, checkpoints_proof: <honest RFC 9162 proof of cp_5 in cp_20.checkpoints_root>}`.
  4. The verifier authenticates `rec_b_inclusion.checkpoint` (`cp_5`, `seq = 5 <= TEA.seq = 10`, `log_id == TEA.log_id`) under `SPEC-05 §6` line 155 Branch (i):
     - `checkpoints_proof` proves `C_4 = H_tag("seallink-log-ckpt-leaf/1", 5 || checkpoint_state_id(cp_5))` inside `cp_20.checkpoints_root` (note `checkpoints_root` does NOT commit `txid`!). **PASS.**
     - `T_fake` is a confirmed active-chain Profile-W `0x14` tx committing `content_addr(cp_5)` at `h_fake = 151 <= h_head = 220`. **PASS.**
     - `cp_5`'s `link.<role>` signature verifies against `K_1` at `h_fake = 151` (because per `SPEC-05 §4.1` line 109, `0x0b(role)` does NOT invalidate `0x14` checkpoint spines!). **PASS.**
     - **No UTXO walk is performed on `T_fake`** under Branch (i).
  5. Mode 3 / Mode 2c now evaluates `rec_b` at the forged introduction height `h_intro = h_fake = 151`:
     - `0x0b(role)` break has `h_c = 145 <= h_intro = 151` AND `inclusion_height = 150 < h_intro = 151` — passing the Mode 2c/3 back-date guard (`SPEC-05 §6` line 218(iii))!
     - `verify_issuer_role_at_height` returns `CRED_ISSUER_CLOSED` (in the 9-code conclusive allowlist!).
     - Verifier persists durable `ClosureSubject(subject_kind="log", log_id=L_0)` with **`LOG_COMPROMISED`** and returns `ADMIT`, permanently killing honest `L_0`!
  6. **Secondary exploit (no `0x0b` needed):** Even on `verify_credential`, an unauthenticated attacker re-anchoring `content_addr(cp_5)` via `T_fake` at `h_fake = 200 <= h_head` shifts `h_anchor = h_item` from `100` to `200`, allowing a `log_tracked` credential with `subject.mode = "origin"` (`h_origin = 150 > h_5 = 100`) to falsely satisfy `h_origin <= h_anchor` (`150 <= 200`), or resolving `subject.name_pin` at `200` instead of `100`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` line 155 Branch (i) explicitly defines same-epoch `cp_item.seq <= anchor.seq` authentication as: *"authenticated via valid RFC 9162 `checkpoints_proof` into `head_checkpoint.checkpoints_root` ... PLUS confirmed `0x14` transaction on the active chain at `h_item <= h_head` and valid `link.<role>` signature at `h_item` (without requiring a UTXO chain walk through `anchor`)"*. It neither requires `T_fake` to spend `cp_5.payload.prev_log_outpoint` (nor checks `T_fake` lies on `L_0`'s UTXO chain, nor checks `h_item <= h(TEA.checkpoint_txid)`!). Checking that `cp_item_tx` actually spends `cp_item.payload.prev_log_outpoint` (which is a single-use UTXO already spent by the genuine `cp_5` at `h_5 = 100`!) would immediately block arbitrary dust re-anchoring `T_fake` — because `prev_log_outpoint` IS committed inside `content_addr(cp_5)` and can only be spent ONCE on the active chain!
- **Expected Negative Control:**
  A verifier MUST require `cp_item_tx` to actually spend `cp_item.payload.prev_log_outpoint` (and for `seq < anchor.seq`, `h_item <= h(TEA.checkpoint_txid)`), causing `T_fake` (which spends attacker's dust UTXO instead of `cp_5.payload.prev_log_outpoint`) to fail closed with `CHAIN_FRAME_INVALID` and zero journal writes.

---

### `H-S4-02` — Post-TEA `L_pre` Zombie Checkpoint Injection into Earlier Pre-TEA Epochs via Missing `h_item <= h_TEA` & `TEA`-Exclusion Bounds

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 1 (`Exact scope of a configured TrustedEpochAnchor`, Branch (ii), line 155)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 3 (`Historical key-rotation & cross-handover survival (StateRecordInclusion)`, line 204)
- **Security Invariant Violated:**
  Once a log epoch `L_pre` has terminated and handed over to successor epochs pinned by `TrustedEpochAnchor` (`TEA`), post-TEA checkpoints emitted on a later epoch's UTXO spine MUST NEVER be accepted as valid historical checkpoints of `L_pre` (for either `LogCtx.checkpoint` items or `StateRecordInclusion` records).
- **Adversary Preconditions:**
  - Lineage `L_0 (seq 1..10, terminal) -> L_1 (seq 1..10, terminal) -> L_2 (seq 1..6)`.
  - Verifier has policy-pinned `TEA` at `(L_2, seq = 1, root_log_id = L_0, predecessor_log_id = L_1, ancestor_log_ids = [L_0, L_1])`, with `head_checkpoint` at `L_2 seq = 6` (`h_head = 260`).
  - Compromised or dishonest operator controls `L_2`'s active `log_seal` `(T_L2_4, 1)` and `link.<role>` AFTER `TEA` was pinned at `L_2 seq = 1` (`h_TEA = 210`).
- **Step-by-Step Exploit Construction:**
  1. At `h_item = 250` (`h_TEA = 210 < 250 < h_head = 260`), dishonest operator spends `(T_L2_4, 1)` in `T_L2_5` with `vout 0 = OP_RETURN 0x14 || content_addr(cp_zombie)` and `vout 1 = next_log_policy`, where `cp_zombie` is a signed post-terminal `L1_zombie` checkpoint:
     - `log_id = L_1` (`L_1 ∈ TEA.ancestor_log_ids`, `L_1 != TEA.log_id`),
     - `predecessor_log_id = L_0`,
     - `genesis_seal_outpoint = L_1.genesis_seal_outpoint = (T_L0_10, 1)`,
     - `prev_log_outpoint = (T_L2_4, 1)`,
     - `seq = 10 + 5 = 15` (`<= 4096`),
     - `batch_root` committing a forged `L_1`-scoped credential/notary/release (or forged `StateRecordInclusion` `LogReinstatement`!).
  2. Operator advances `L_2` to `T_L2_6` (`seq = 6`, spending `(T_L2_5, 1)` — note `T_L2_6`'s UTXO walk backwards `5` hops to `TEA = T_L2_1` does NOT inspect `T_L2_5`'s JSON payload!).
  3. Attacker presents the forged item (with `item.payload.log_id = L_1`) and `LogCtx` carrying `checkpoint = cp_zombie`, `checkpoint_txid = T_L2_5`, `predecessor_terminal_denials_root = L0_term.denials_root`, `head_checkpoint = cp_L2_6`, `head_checkpoint_txid = T_L2_6`.
  4. Trace `SPEC-05 §6` line 155 Branch (ii) (`cp_item.log_id = L_1 != TEA.log_id` and `L_1 ∈ ancestor_log_ids`):
     - `(cp_zombie.issuer.name, cp_zombie.issuer.registration, cp_zombie.role) == (TEA.issuer_name, TEA.issuer_registration, expected_role)`: **PASS.**
     - `predecessor_terminal_denials_root` supplied (`seq = 15 >= 2`, `predecessor_log_id = L_0` present): **PASS.**
     - `compute_log_id(..., L_1.genesis_seal_outpoint, L_0, L0_term.denials_root) == L_1 == cp_zombie.log_id`: **PASS.**
     - Walk `cp_zombie`'s active-chain `0x14` `vout 1` spine backwards `seq - 1 = 14` hops:
       `T_L2_5 -> T_L2_4 -> T_L2_3 -> T_L2_2 -> T_L2_1 (TEA) -> T_L1_10 -> ... -> T_L1_1 -> (T_L0_10, 1) == L_1.genesis_seal_outpoint`: **EXACTLY 14 HOPS, ALL CONFIRMED ACTIVE-CHAIN PROFILE-W `0x14` TXS! PASS.**
     - `h_item (250) <= h_head (260)`: **PASS.**
     - Valid `link.<role>` signature on `cp_zombie` at `h_item = 250`: **PASS.**
  5. Result: Forged post-TEA checkpoint `cp_zombie` (mined strictly AFTER `TEA`!) is admitted as a legitimate historical `L_1` checkpoint, bypassing `TEA`'s `checkpoints_root` AND violating `SPEC-05 §6` line 204 (which demands `checkpoints_proof` into `L_1`'s terminal checkpoint for cross-handover `StateRecordInclusion`, impossible to enforce under Branch (ii) because `TEA` does not retain `L_1`'s terminal `checkpoints_root`).
  6. *(Note: Even if `h_item <= h_TEA` and `TEA.checkpoint_txid` exclusion were added, a pre-TEA `L0_zombie` emitted on `L_1`'s spine at `T_L1_5` before `TEA = L_2` still walks cleanly `14` hops back to `L_0.genesis_seal_outpoint` because Branch (ii) lacks `L_0`'s terminal `checkpoints_root` / terminal txid!)*
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` line 155 Branch (ii) specifies ONLY `h_item <= h_head` (NOT `h_item <= h(TEA.checkpoint_txid)` and NOT forbidding the walk from visiting `TEA.checkpoint_txid`) and does not require `cp_item` to prove inclusion in `L_pre`'s terminal `checkpoints_root` (contradicting line 204 for `StateRecordInclusion`).
- **Expected Negative Control:**
  At minimum, Branch (ii) MUST reject any `cp_item` whose `h_item > h(TEA.checkpoint_txid)` OR whose `0x14` UTXO walk encounters `TEA.checkpoint_txid` (or `cp_item_txid == TEA.checkpoint_txid`), refusing `CHAIN_FRAME_INVALID`; and fully closing pre-TEA `L0_zombie` on `L_1`'s spine requires pinning each ancestor epoch's terminal `checkpoints_root` (or `terminal_seq` / `terminal_txid`) alongside `ancestor_log_ids` in `TrustedEpochAnchor`.

---

### `H-S4-03` — Unauthenticated False `LOG_COMPROMISED` Conviction of Honest Handover Logs via Cross-Epoch `seq_intro == seq_a + 1` Collision & `rec_b.log_id` Ambiguity in Mode 3

- **Hypothesized Severity:** `BLOCKER`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 4 (Mode 2 line 209; Mode 3 absent-slot line 212; Mode 3 cross-handover `delta` formula lines 214-216; `rec_b_inclusion` line 218(i))
  - `schemas/log.schema.json#/$defs/LogFraudProof` (Mode 3 `illegal_reversion`, lines 506-585)
- **Security Invariant Violated:**
  A 100% honest `0x14` transparency log performing lawful epoch handovers and `revoke -> reinstate` transitions MUST NEVER be falsely convicted as `LOG_COMPROMISED` by an unauthenticated attacker.
- **Adversary Preconditions:**
  - Honest log `L_0` (`seq = 1..10, terminal = true`) hands over cleanly to honest log `L_1` (`seq = 1..3`).
  - For some `denial_key` `K`:
    - At `L_0 seq = 1`: `K` is `"absent"` in `denials_root`.
    - At `L_0 seq = 5`: `L_0` lawfully revokes `K` (`rec_1`: `seallink-log-revocation/1`, `state_seq = 1`, `log_id = L_0`).
    - At `L_0 seq = 10`: `L_0` terminates with handover to `L_1`; `L_1 seq = 1` inherits `denials_root = L_0_10.denials_root`.
    - At `L_1 seq = 2`: `L_1` lawfully reinstates `K` (`rec_2`: `seallink-log-reinstatement/1`, `state_seq = 2`, `prev_record_id = content_addr(rec_1)`, `log_id = L_1`).
    - At `L_1 seq = 3`: head checkpoint (`denials_root` contains `rec_2`).
  - Attacker holds **zero** private keys (uses strictly public on-chain/log data).
- **Step-by-Step Exploit Construction:**
  1. **Primary Attack (Cross-Epoch `seq_intro == seq_a + 1` False Conviction):**
     Attacker constructs a 100% schema-valid Mode 3 (`illegal_reversion`, absent-slot transition) `seallink-log-fraud/1` targeting honest `L_1`:
     - `log_id = L_1`, `predecessor_log_id = L_0`, `genesis_seal_outpoint = (T_L0_10, 1)`,
     - `cp_a = L_0 seq = 1` (`seq_a = 1`, `smt_proof_a.state = "absent"`),
     - `predecessor_chain = [{checkpoint: L_0_10_term, checkpoint_txid: T_L0_10}]`,
     - `checkpoints_proof` proving `L_0 seq = 1` inside `L_0_10_term.checkpoints_root`,
     - `cp_b = L_1 seq = 3` (`seq_b = 3`, `smt_proof_b.state = "included"` at `rec_2`), `rec_b = rec_2`,
     - `rec_b_inclusion = {checkpoint: L_1 seq = 2, checkpoint_txid: T_L1_2, batch_proof: <honest proof of rec_2 in L_1 seq=2>, checkpoints_proof: <honest proof of L_1 seq=2 in L_1 seq=3>}`.
  2. Check all preconditions:
     - `rec_b_inclusion.checkpoint.payload.log_id == L_1 == fraud.log_id` (satisfies line 218(i)!).
     - `seq_a (1) <= seq_intro (2) <= seq_b (3)` (satisfies line 209!).
     - Both `cp_a` and `cp_b` are authentic active-chain `0x14` checkpoints with valid cross-handover ancestry.
  3. Clean-room verifier evaluates `SPEC-05 §6` line 212(i) literally:
     > `(i) if delta == 1 (or verified rec_b_inclusion at seq_intro == seq_a + 1), initial-entry invariants (type != "seallink-log-revocation/1", state_seq != 1, ...)`
     Because `seq_intro == 2 == seq_a + 1` (`1 + 1`), branch (i) triggers **even though the true cross-handover transition budget between `L_0 seq=1` and `L_1 seq=2` is `(10 - 1) + (2 - 1) = 10` (NOT `1`)!**
  4. `rec_2` has `type == "seallink-log-reinstatement/1" != "seallink-log-revocation/1"` and `state_seq == 2 != 1` -> verifier permanently closes honest `L_1` with **`LOG_COMPROMISED`**!
  5. **Secondary Attack A (Cross-Epoch `rec_b.log_id` False Conviction in Mode 3 Absent-Slot):**
     Even without `rec_2`, attacker sets `cp_a = L_0 seq = 1` (`"absent"`), `cp_b = L_1 seq = 2` (inheriting honest `rec_1` with `rec_1.payload.log_id = L_0 != L_1`, `state_seq = 1`), omitting `rec_b_inclusion`. Line 212(ii) specifies `"wrong log_id/role/issuer/denial_key"` (unlike Mode 2 line 209 which specifies `"log lineage"`). A clean-room verifier checking `rec_b.payload.log_id != fraud.log_id` (`L_0 != L_1`) **falsely convicts honest `L_1` with `LOG_COMPROMISED`**!
  6. **Secondary Attack B (Legitimate Cross-Handover Fraud Blocked):**
     Conversely, when `L_0` terminates at `seq = 100` (`cp_a = L_0 seq = 100`), `L_1` introduces a forged `rec_b` at `L_1 seq = 2` (`seq_intro = 2`), and `cp_b = L_1 seq = 3`, literal enforcement of line 209's `seq_a <= seq_intro <= seq_b` (`100 <= 2 <= 3`) fails `CHAIN_FRAME_INVALID`, blocking legitimate Mode 2c/3d fraud proofs! And line 218(i) (`rec_b_inclusion.checkpoint.log_id == fraud.log_id`) blocks supplying `rec_b_inclusion` for a fraudulent `rec_b` introduced in predecessor `L_0` when verifying against `L_1`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` lines 209 and 212 compare raw per-epoch `seq` integers (`seq_intro == seq_a + 1` and `seq_a <= seq_intro <= seq_b`) instead of cross-handover transition budgets `delta(cp_a -> cp_intro) == 1` and topological epoch/seq ordering `(epoch_idx(cp_a), seq_a) <= (epoch_idx(cp_intro), seq_intro) <= (epoch_idx(cp_b), seq_b)`; and line 212 writes `"wrong log_id"` instead of `"log_id not in valid_log_ids"` (specifically epochs `[cp_a.log_id .. cp_b.log_id]`).
- **Expected Negative Control:**
  Submitting the honest `L_0 (seq=1) -> L_1 (seq=2 reinstate, seq=3)` Mode 3 proof MUST refuse `CHAIN_FRAME_INVALID` with zero journal closures, because `delta(cp_a -> cp_intro) == 10 >= 2` and `1 <= rec_2.state_seq <= 10`.

---

### `H-S4-04` — Cold-Started Poisoned `prev_head` Completely Bypasses Subsequently-Pinned `TrustedEpochAnchor` (`max_seq > anchor.seq` Waives UTXO & RFC 9162 Binding)

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 1 sub-item 2 (`Mandatory encounter`, line 157) & sub-item 3 (`TEA.seq + 2+ RFC 9162 continuity`, line 158)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 2 (`Iterative log_seal single-use-seal chain induction`, line 177; `Authenticated log handover`, line 186; `Cold start`, line 188)
- **Security Invariant Violated:**
  Pinning an operator-independent governance `TrustedEpochAnchor` (`TEA`) at `(L_0, seq = k)` MUST cryptographically guarantee that every admitted head checkpoint at `seq > k` (or descendant epoch `L_1`) descends from `TEA.checkpoint_txid` AND cryptographically includes `TEA.checkpoint_state_id` and `TEA.checkpoints_root` as an immutable prefix.
- **Adversary Preconditions:**
  - Dishonest log `L_0` runs honestly through `seq = 5` (`T_5`, `state_id_5`, `checkpoints_root_5`), which governance/software-release pins as `TEA(L_0, seq = 5)`.
  - At `seq = 6..10`, dishonest `L_0` rewrites `C_4` (leaf for `seq = 5`) inside `checkpoints_root` (replacing honest `state_id_5` with a forged `state_id_5_evil` — valid on-chain UTXO chain `T_5 -> T_6 -> ... -> T_10`, corrupted `checkpoints_root`).
  - Target verifier first cold-starts at `seq = 10` (BEFORE the operator installs the governance `TEA` pin), persisting `prev_head = journal.log_heads[L_0]` with `max_seq = 10`, `checkpoints_peaks = []`, `checkpoints_root = poisoned_root_10` (`SPEC-05 §6` line 188 explicitly allows cold start without checking historical `checkpoints_root` payloads!).
  - Operator subsequently upgrades local verifier policy by configuring `TEA = (L_0, seq = 5, T_5, state_id_5, checkpoints_root_5)`.
- **Step-by-Step Exploit Construction:**
  1. Dishonest `L_0` mines `cp_11` (`seq = 11`, spending `(T_10, 1)`) extending `poisoned_root_10` cleanly (with valid `head_inclusion_proof` and `head_consistency_proof` from `prev_head` at `seq = 10` to `cp_11`).
  2. Presenter calls `verify_log_checkpoint(cp_11, journal=J, trusted_epoch_anchor=TEA)`.
  3. Trace the two contradictory paths in `SPEC-05 §6`:
     - **Path A (follows line 158 & line 177 warm shortcut):**
       - On line 177, `cp_11`'s UTXO walk stops immediately after 1 hop at non-orphaned `prev_head` (`seq = 10`, `(T_10, 1)`), NEVER reaching `TEA.checkpoint_txid` (`T_5`).
       - On line 158, `TEA`'s `head_inclusion_proof` and `head_consistency_proof` checks are **explicitly waived** whenever `"superseded by a strictly newer non-orphaned persisted journal.log_heads[log_id] (max_seq > anchor.seq)"` (`10 > 5` is TRUE!).
       - `cp_11` advances `journal.log_heads[L_0]` to `seq = 11` cleanly — **completely bypassing `TEA(seq = 5)` even though `cp_11.checkpoints_root` does NOT contain `TEA.checkpoint_state_id` or `TEA.checkpoints_root` (and even if `TEA.checkpoint_txid` is on a different fork or nonexistent)!**
       - Identical bypass occurs across a warm handover: if `L_0` (`seq = 10, terminal = true, poisoned_root_10`) was persisted before pinning `TEA(L_0, seq = 5)`, warm handover `L_0 -> L_1` reads `journal.log_heads[L_0]` and never binds `L_0` against `TEA(seq = 5)`!
     - **Path B (follows line 157 "MUST actually encounter `anchor.checkpoint_txid`" strictly):**
       - Because the UTXO walk stops at `prev_head` (`seq = 10`), `TEA.checkpoint_txid` (`T_5`) is NEVER encountered -> **permanently deadlocks honest log advances** with `CHAIN_FRAME_INVALID` whenever an operator pins a `TEA` older than an already-persisted `prev_head`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` line 157 ("MUST actually encounter the configured `TrustedEpochAnchor`") directly contradicts line 158 ("when NOT superseded by a strictly newer non-orphaned persisted `journal.log_heads[log_id]` (`max_seq > anchor.seq`)") and line 177 (UTXO walk stops at non-orphaned `prev_head`). Neither reconciles the case where `prev_head` (`max_seq > anchor.seq`) was persisted *before* `TEA` was configured (or cold-started with `checkpoints_peaks == []`) and was never cryptographically verified to contain `TEA`!
- **Expected Negative Control:**
  A persisted `prev_head` with `max_seq > anchor.seq` MUST ONLY be permitted to supersede `TEA` if the journal itself recorded proof that `prev_head` was verified against `TEA` (e.g., `verified_anchors` / `checkpoints_peaks` anchored at or before `anchor.seq`), OR upon first verification after configuring `TEA`, the verifier MUST require `head_inclusion_proof` + `head_consistency_proof` binding `TEA` into `cp` (refusing `CHAIN_FRAME_INVALID` on the poisoned `cp_11`).

---

### `H-S4-05` — Ward Guardian Arbiter/Moderator Disjointness Bypass via `origin_bundle` Record Omission / Key Rotation, `SL-ARCH-006` Seal-Key Reuse, & Unilateral Dormant-`{"p": H}` DoS

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3 item 3 (`One spend ends all grants & strict arbiter separation`, line 71)
  - `spec/SPEC-05-contracts-and-credentials.md` §3 item 1 (`Violation Verdicts`, line 85)
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4 (line 140), §3.5 (`Roster Revision Transitions`, lines 156-161), §5.1 (`State 4`, line 193)
  - `registry/key-roles.json` (`arbiter` line 244, `contract_seal` line 184)
- **Security Invariant Violated:**
  1. (`SL-ARCH-006`, `D24-FIX-11`, `D25-FIX-09 / H08`): Contract arbiters (`arbiter_signing_policy`) and moderators (`moderation.moderator_key`) MUST be strictly key-disjoint from all contract parties, all active AND historical guardians of every ward party, and all on-chain ECDSA seal keys.
  2. A misbehaving contract party (or removed historical guardian) MUST NOT be able to unilaterally render all `seallink-verdict/1` moderation evidence and `seallink-termination/1` (`branch="arbiter"`) statements permanently unverifiable.
- **Adversary Preconditions:**
  - **Sub-attack A (Guardian-as-Arbiter/Moderator Bypass):** Ward `O` is a party (`{party_id, role, ward_origin_id: O, name_pin}`) to a contract `C` naming `moderation.moderator_key = K_evil` (or `arbiter_signing_policy = {"m": 1, "pks": [K_evil]}`), where `K_evil` was active guardian `G_evil`'s `link.grant` key.
  - **Sub-attack B (Unilateral Permanent DoS):** Any named autonomous party Bob (or any active/historical guardian of a ward party) on a moderated or arbiter-governed contract controls their own Namecoin name (`name_owner`).
  - **Sub-attack C (`SL-ARCH-006` Seal-Key Confusion):** Contract sets `arbiter_signing_policy` or `moderator_key` to the 32-byte x-coordinate `X` of a compressed ECDSA key `02||X` appearing in `contract.seal.script_policy` (`keys.a`, `keys.b`, or `keys.arbiter`).
- **Step-by-Step Exploit Construction:**
  1. **Sub-attack A1 — Untrusted `origin_bundle` Omission of Historical Guardians:**
     - At Revision 1, Ward `O` has `Slot 1 = G_honest`, `Slot 2 = G_evil` (`G_evil.link.grant = K_evil`).
     - Later, a `0x0f` roster transition advances to Revision 2 using `new_vacant` on Slot 2 (or shrinking `revision_size: 2 -> 1`, dropping Slot 2), OR Ward `O` emancipates to `State 4` (closing all guardianship slots permanently per `SPEC-04 §5.1` line 193).
     - `G_evil` signs a fraudulent `seallink-verdict/1` or `seallink-termination/1` (`termination_branch = "arbiter"`) with `K_evil` and submits it with an `origin_bundle` whose `guardian_records[]` **omits `G_evil`'s superseded Revision-1 `seallink-guardian/1` record**.
     - `verify_origin_status` walks Revision 1: Slot 2's unpresented `0x12`/`0x0d` spend classifies as `contested_burned` (per `SPEC-04 §3.4` line 140), which Revision 2's `new_vacant` or dropped-slot transition (or `State 4` slot closure) cleanly supersedes! `verify_origin_status` returns `ADMIT` with **zero record of `G_evil`**.
     - `verify_verdict` / `verify_termination(arbiter)` inspects only the guardians recovered from `origin_bundle`, never sees `G_evil`, and **ADMITS `G_evil`'s `K_evil` signature**!
  2. **Sub-attack A2 — Guardian `link.grant` Rotation / Removal Bypass:**
     - Because a ward party in `contract.parties[]` carries **no** `signing_policy`, `G_evil` (even while STILL an active guardian!) signs the ward's contract assent with `link.grant = K_evil` at `h_anchor = 100`.
     - At `h = 110`, `G_evil` broadcasts ONE `OP_NAME_UPDATE` rotating its `link.grant` from `K_evil` to `K_other` (or removing `link.grant` via `{}`).
     - At `h = 115`, `G_evil` signs `seallink-verdict/1` or `seallink-termination/1` (`branch="arbiter"`) with `K_evil`.
     - Because `SPEC-05 §2.3` line 71 checks each named party's *"live `link.grant` pubkeys"* and never specifies scanning a guardian's full historical `link.grant` updates across all heights (or how to handle an expired/transferred historical guardian name), live resolution of `G_evil` at tip sees only `K_other` (or `{}`), **admitting `K_evil`**!
  3. **Sub-attack B — Unilateral Permanent Verdict/Termination DoS via Undisclosed `{"p": H}`:**
     - Bob violates the contract's moderation rules. Before the honest moderator publishes `seallink-verdict/1` (or honest arbiter publishes `0x08` `seallink-termination/1`), Bob broadcasts one `OP_NAME_UPDATE` setting `link.grant = {"p": <32 random bytes H_garbage>}` (omitting `role_policies.grant` from Bob's manifest — indeed `H_garbage` has no valid `ThresholdPolicy` preimage!).
     - Per `SPEC-05 §2.3` line 71 and `§3` line 85 (*"requiring cleartext `manifest.role_policies.grant` disclosure matching `H` to prove disjointness, failing closed `WIRE_SIGNATURE` on any hash collision, key overlap, or undisclosed dormant hash"*), **EVERY** `verify_verdict` and `verify_termination(branch="arbiter")` call on the contract now fails closed permanently with **`WIRE_SIGNATURE`**, immunizing Bob from auditable verdicts and `0x08` arbiter termination records! (Even worse, a hostile removed historical guardian of a ward party can trigger the exact same permanent DoS by writing `link.grant = {"p": H_garbage}` on their own name!)
  4. **Sub-attack C — `contract.seal.script_policy` ECDSA Key Reuse:**
     - Party A's dedicated `contract_seal` key (`registry/key-roles.json` line 184, distinct from `name_owner`) is `02||X` in `contract.seal.script_policy.keys.a` (or `keys.arbiter`). Contract sets `moderation.moderator_key = X` (or `arbiter_signing_policy = {"m": 1, "pks": [X]}`). Neither `§2.3` line 71 nor `§3` line 85 checks `cand_pol.pks` against `contract.seal.script_policy` x-coordinates -> **ADMITS**, violating `SL-ARCH-006` ECDSA/BIP-340 separation and allowing Party A to double as moderator/arbiter using its seal key!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-04 §3.4`/`§3.5`/`§5.1` allow `origin_bundle` to omit superseded/dropped/closed `seallink-guardian/1` records, making complete historical guardian enumeration impossible from an untrusted `origin_bundle` alone;
  - `SPEC-05 §2.3` line 71 and `§3` line 85 fail to specify: (i) scanning every historical `link.grant` update of every guardian's registration lineage, (ii) behavior when a named party's or historical guardian's name is `NAME_EXPIRED` / `NAME_OWNER_MISMATCH` / `NAME_WRITER_UNVERIFIED` at tip (fail-closed = unilateral DoS by expiring/transferring own name; skip = trivial bypass!), (iii) disjointness against `contract.seal.script_policy` x-coordinates, and (iv) how an honest moderator/arbiter can proceed when an adversarial party deliberately publishes an unopenable dormant `link.grant = {"p": H_garbage}` (since checking `H` against all `H(cand_pol)` / single-key / threshold variants of `cand_pol` ALREADY proves `H` cannot be `cand_pol` alone, while requiring full cleartext `manifest.role_policies.grant` disclosure for multi-key party `link.grant` lets any adversary DoS the verifier at will!).
- **Expected Negative Control:**
  1. Checking `cand_pol.pks` against all x-coordinates extracted from `contract.seal.script_policy` refuses Sub-attack C with `WIRE_SIGNATURE`.
  2. Scanning all confirmed historical `link.grant` values on each guardian's registration lineage refuses Sub-attack A2 with `WIRE_SIGNATURE`.
  3. Requiring `verify_origin_status` in arbiter/verdict disjointness mode to fail closed `ORIGIN_STATUS_INCOMPLETE` whenever ANY confirmed `0x12`/`0x0d` spend on any historical revision slot lacks its matching `seallink-guardian/1` record closes Sub-attack A1.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-01`):**
- **Direct Zero-PoP `link.grant = K_mod / K_arb` Key Poisoning (`SPEC-03 §1.2` ↔ `SPEC-05 §2.3, §3`):** In addition to undisclosed dormant `link.grant = {"p": H_garbage}`, because Namecoin `OP_NAME_UPDATE` requires zero proof-of-possession over `link.grant`, a breaching named party `id/bob` (or a fired historical ex-guardian `id/ex-guard` of a ward party — **even after the ward has emancipated to State 4!**) can simply read public `moderator_key` / `arbiter_signing_policy` from `seallink-contract/1` and publish `link.grant = K_mod` / `K_arb` on their own Namecoin name, permanently invalidating every past and future `seallink-verdict/1` and `seallink-termination/1(branch="arbiter")` with `WIRE_SIGNATURE`.
- **Root-Cause Tension:** Pinning party/guardian key-disjointness strictly at contract conclusion (`h_anchor`) + checking `parties[].signing_policy` and `0x01`/`0x02` assent signers (rather than mutable live tip `link.grant` of adversaries and removed historical ex-guardians) avoids handing every breaching party and fired ex-guardian a unilateral permanent DoS switch.

---

### `H-S4-06` — Missing `0x0b(role="log_seal")` Freeze & Lineage `log_root_height` Propagation in Mode 2, Mode 3, & Mode 4 Genesis Enables Post-Freeze Destruction of Honest Logs

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 4 (`0x0b(role = "log_seal", h_c, log_id?) owner freeze`, lines 105, 107, 110)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 4 (Mode 2 line 209, Mode 3 lines 210-218, Mode 4 genesis line 220 vs Mode 4 continuation line 221 `D25-FIX-06 / F-14`)
- **Security Invariant Violated:**
  1. Once an honest issuer freezes a compromised `log_seal` key at `h_c` via `0x0b(role="log_seal", h_c)`, ALL historical checkpoints/items confirmed strictly `< h_c` MUST survive permanently (`SL-CONT-009`), and post-freeze attacker checkpoints at `h >= h_c` MUST refuse `CRED_ISSUER_CLOSED` rather than being usable to trigger nuclear `LOG_COMPROMISED` destruction of pre-`h_c` items.
  2. On a post-custody-break `0x0b(role="log_seal")` at `h_seg`, EVERY fraud mode on a handover descendant `L_1` MUST scope the freeze using root `L_0`'s `log_root_height = h_cp1(L_0)` (NEVER `L_1`'s local `h_cp1(L_1)`).
- **Adversary Preconditions:**
  - **Scenario A (Post-freeze retroactive destruction):** Honest log `L_0` operated cleanly from `h = 100..149`. At `h = 150`, an attacker compromises `L_0`'s `log_seal` AND `link.<role>` (or compromises `log_seal` alone before `0x0b` propagates). The honest owner immediately recovers via cold `name_owner` and confirms `0x0b(role="log_seal", h_c = 150)` so all historical records `< 150` survive permanently.
  - **Scenario B (Post-theft `L_1` `log_root_height` fraud immunity):** Root `L_0` started at `h_cp1(L_0) = 100`. Custody break occurs at `h_seg = 115`. `L_0` hands over to `L_1` (`h_cp1(L_1) = 120`). Thief confirms post-break `0x0b(role="log_seal", h_c = 118)` at `h = 125`. Dishonest `L_1` commits Mode 2 or Mode 3 fraud at `h = 130`.
- **Step-by-Step Exploit Construction:**
  1. **Scenario A:** At `h_b = 155 >= h_c = 150`, the attacker who stole `log_seal` + `link.<role>` anchors a `0x14` checkpoint `cp_b` (`seq = 11`) committing a trivial Mode 3 illegal reversion (e.g., deleting a previously revoked key from `denials_root`, or inserting a garbage `rec_b_raw_hex`) OR a Mode 2 revocation omission (`cp_a = cp_10` or `cp_11`, `cp_b = cp_11`).
  2. Attacker submits this Mode 2 or Mode 3 `seallink-log-fraud/1` proof to verifiers.
  3. Unlike Mode 4 continuation (`SPEC-05 §6` line 221, which explicitly runs `0x0b(role="log_seal")` at `h_cp_next` and refuses `CRED_ISSUER_CLOSED`), `SPEC-05 §6` lines 209–220 specify **no `0x0b(role="log_seal")` check** on `cp_a`/`cp_b` in Mode 2, Mode 3, or Mode 4 genesis `seq == 1`!
  4. A clean-room verifier implementing lines 209–220 accepts the Mode 2/3 fraud proof at `h_b = 155 >= h_c = 150` and persists durable **`LOG_COMPROMISED`** on `L_0` — **permanently nuking 100% of honest pre-compromise `< 150` credentials, notarizations, and releases despite the owner's `0x0b(role="log_seal", h_c = 150)` freeze!**
  5. **Scenario B:** Conversely, if a clean-room verifier runs `_auth_cp` with `0x0b(role="log_seal")` on Mode 2/3 checkpoints in handover epoch `L_1` WITHOUT propagating `log_root_height = h_cp1(L_0) = 100` across `predecessor_chain` (using `L_1`'s local `h_cp1(L_1) = 120 >= h_seg = 115` instead — note `SPEC-05 §6` line 221 patched `D25-FIX-06 / F-14` strictly for Mode 4, never mentioning Mode 2 or Mode 3!), then the Mode 3 fraud proof against dishonest `L_1` **falsely refuses `CRED_ISSUER_CLOSED`** instead of closing `L_1` with `LOG_COMPROMISED`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` item 4 explicitly mandates `0x0b(role="log_seal")` + lineage root `L_0` `log_root_height` ONLY in Mode 4 continuation (`cp_prev` supplied, lines 221, 224, 225), leaving Mode 2 (`revocation_omission`, line 209), Mode 3 (`illegal_reversion`, lines 210–218), and Mode 4 genesis `seq == 1` (`cp_prev` omitted, line 220) silent on both `0x0b(role="log_seal")` and lineage `log_root_height` propagation.
- **Expected Negative Control:**
  In Scenario A, a Mode 2/3/4-genesis fraud proof whose `cp_b` (or `cp_a`/`cp_next`) confirmed at `h >= h_c` under an applicable `0x0b(role="log_seal")` MUST refuse `CRED_ISSUER_CLOSED` with zero `LOG_COMPROMISED` closure; in Scenario B, Mode 2/3 on `L_1` MUST derive `log_root_height = h_cp1(L_0) = 100 < h_seg = 115`, ignore the post-theft `0x0b`, and convict dishonest `L_1` with `LOG_COMPROMISED`.

---

### `H-S4-07` — Missing `dependentRequired` for `log_id` on `GatekeeperPolicy` `trusted_epoch_anchor` Enables Lifecycle-Downgrade & Hardened-Mode Global-Veto Bypass

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy` (`trusted_notaries` lines 402-419; `trusted_release_issuers` lines 427-450)
  - `profiles/PROFILE-artifact-v1.md` §2 (mode semantics line 27; gossip line 30; release lifecycle-downgrade ban line 31; notary lifecycle-downgrade ban line 33; hardened-mode absent-notary veto lines 37-39)
- **Security Invariant Violated:**
  1. A Gatekeeper policy entry pinning a `0x14` log via `trusted_epoch_anchor` MUST NOT permit downgrading to unlogged `eternal`/`revocable` (`0x04`/`0x09`) records that bypass `0x14` SMT revocations and `target:` vetoes.
  2. In `hardened` mode, EVERY trusted notary whose policy pins a `0x14` log (`log_id` or `trusted_epoch_anchor`) MUST enforce 100% global-veto coverage via `log_tracked` notarization or `absent_notary_proof`.
- **Adversary Preconditions:**
  - An OS/enterprise administrator configures a valid schema-conforming `GatekeeperPolicy` (passing `schemas/profile-artifact.schema.json` Draft 2020-12 validation!) where a `trusted_notaries[i]` (or `trusted_release_issuers[j]`) entry sets `trusted_epoch_anchor` (which already carries `log_id` and `root_log_id` inside `TrustedEpochAnchor`) and omits the top-level sibling `log_id` field (and optionally sets `heartbeat_max_blocks`).
  - Target artifact `X` has been revoked/vetoed (`target:<target_id>|*` in `N_i`'s `0x14` log), OR `N_i` previously issued an `eternal` `0x04` notarization before discovering `X` is malicious.
- **Step-by-Step Exploit Construction:**
  1. Because `schemas/profile-artifact.schema.json` lines 406-418 (`trusted_notaries.items`) and lines 431-449 (`trusted_release_issuers.items`) define NO `dependentRequired` requiring `log_id` whenever `trusted_epoch_anchor` (or `heartbeat_max_blocks`) is present, the policy passes schema validation cleanly.
  2. **Attack 1 (Hardened-Mode Global-Veto Bypass):** In `mode = "hardened"` with `trusted_notaries = [N_1 (log_id=L1), N_2 (trusted_epoch_anchor=TEA_2, log_id omitted)]`, `quorum_m = 1`:
     - `N_2` vetoes malware `X` via `target:<target_id>|*` in `N_2`'s `0x14` log.
     - Attacker constructs `seallink-ticket/1` with ONLY `N_1`'s `"pass"` notarization and `absent_notary_proofs = []` (omitting `N_2` completely!).
     - Clean-room Gatekeeper implements `PROFILE-artifact-v1.md §2` lines 27 & 37 literally: *"For every trusted notary **with a pinned `log_id`** not discharged by a verified `log_tracked` notarization: In `hardened` mode, an `absent_notary_proof` ... is MANDATORY"*.
     - Because `N_2.log_id` is absent, Gatekeeper skips the mandatory `absent_notary_proof` check for `N_2`, sees `N_1` satisfied `quorum_m = 1`, and **ADMITS the vetoed malware `X` in `hardened` mode!**
  3. **Attack 2 (Lifecycle-Downgrade Bypass):** Attacker presents an `eternal` (`0x04`) notarization signed by `N_2` (which cannot be revoked in `N_2`'s `0x14` log). Because `N_2.log_id` is absent, line 33's check (*"whenever a `trusted_notaries[]` policy entry pins `log_id`, it authorizes ONLY `log_tracked` notarizations"*) does NOT fire — **admitting the unlogged `0x04` notarization and bypassing `N_2`'s `trusted_epoch_anchor` and `target:` veto!**
  4. **Attack 3 (Release Policy Breakage / Gossip Drop):** On `trusted_release_issuers[]`, omitting `log_id` while setting `trusted_epoch_anchor` triggers line 31 (*"Release issuers without a pinned `log_id` authorize `eternal` `0x09` releases only"*), breaking `log_tracked` releases or bypassing `trusted_epoch_anchor`, and prevents absent-notary provisional gossip revocations (`PROFILE-artifact-v1.md §2` line 30) from matching `N_2`'s log lineage!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy` lacks `"dependentRequired": {"trusted_epoch_anchor": ["log_id"], "heartbeat_max_blocks": ["log_id"]}` on both `trusted_notaries.items` and `trusted_release_issuers.items`, and `PROFILE-artifact-v1.md §2` never specifies rejecting or auto-deriving `log_id = trusted_epoch_anchor.root_log_id` when `trusted_epoch_anchor` is supplied without `log_id`.
- **Expected Negative Control:**
  Adding `"dependentRequired": {"trusted_epoch_anchor": ["log_id"], "heartbeat_max_blocks": ["log_id"]}` to `GatekeeperPolicy` (refusing `WIRE_MEMBER` / `ARTIFACT_POLICY_DENIED` on missing `log_id`) AND verifying `trusted_epoch_anchor` binds to `log_id` ensures neither lifecycle downgrade nor hardened-mode veto omission is possible.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-05`):**
- Independently converged across Surface 4 (`H-S4-07`) and Cross-Surface (`H-XM-05`): `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy` (L405–418, L430–449) omits `dependentRequired: {"trusted_epoch_anchor": ["log_id"], "heartbeat_max_blocks": ["log_id"]}`, while `PROFILE-artifact-v1.md §2(3)–(4)` (L27, L31, L33, L37–39) gates hardened absent-notary veto coverage and `log_tracked`-only lifecycle-downgrade bans strictly on pinned `entry.log_id`.

---

### `H-S4-08` — Pre-Auth `FencedJournal` State Mutation & Refusal-Order Inversion in `verify_assent` Step 7 and `verify_credential`/`verify_notary_act` Steps 4–5

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2 item 1 Step (7) (line 43)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Steps 4–6 (lines 119-121)
  - `spec/SPEC-05-contracts-and-credentials.md` §5 item 3 Steps 2–3 (lines 141-142)
  - `spec/SPEC-06-grants-and-delegation.md` §6 item 1 (`Universal Core zero-pre-auth journal mutation invariant`, line 200)
  - `spec/SPEC-07-services-and-portability.md` §3 (`Zero pre-auth journal mutation`, line 70)
- **Security Invariant Violated:**
  (`SPEC-06 §6`, `D23-FIX-06`, `D25-FIX-14 / H20`): Across ALL SealLink verifier entrypoints — explicitly including `verify_assent`, `verify_contract_assents`, `verify_credential`, `verify_notary_act`, and `verify_release` — verifiers MUST defer ALL request-triggered durable `FencedJournal` / CAS writes (origin closures, `guardian_slot` closures, `0x0b` role closures, `log_seal` closures, `log-head` commits) strictly until AFTER cryptographic authentication of the presented caller credential/signature succeeds.
- **Adversary Preconditions:**
  - Target verifier runs with an active `FencedJournal` backed by a rate-limited / metered external CAS witness.
  - Victim actor `V` (autonomous or ward) has an observable on-chain `0x0b` break, `seallink-end/1`, spent guardian slot, or an active `0x14` log with a newer unpersisted checkpoint.
  - Attacker holds **zero** keys of `V` (or of any issuer/notary).
- **Step-by-Step Exploit Construction:**
  1. **Path 1 (`verify_assent` / `verify_contract_assents`, `SPEC-05 §2.2` Step (7)):**
     - Attacker synthesizes an unsigned `seallink-contract/1` naming victim `V` as Party 1 (`name_pin: V` or `ward_origin_id: O_V`) and attacker as Party 2.
     - Attacker signs a bogus `seallink-assent/1` for Party 1 using a random throwaway keypair `K_evil` (passing `SPEC-01 §7` Step 9b.4 self-consistency!).
     - Clean-room verifier executes `SPEC-05 §2.2` line 43 Step (7) in its written order:
       > `(7) party identity, universal origin/end/ward gate, link.grant & 0x0b break check, anchored 0x01/0x02 assent check (when anchored), and BIP-340 or guardian_approvals[] signature verification.`
     - Because the universal origin/end/ward gate and `0x0b` break check execute **BEFORE** checking `assent.signatures.policy == party.signing_policy` (or verifying `guardian_approvals[]` against authentic guardians' `link.grant` policies), the verifier:
       - Persists durable `SUBJECT_ENDED`, `guardian_slot` `SEAL_SPENT`, or `CRED_ISSUER_CLOSED` entries to `FencedJournal` / external CAS witness on an **unauthenticated** request!
       - Returns `CRED_ISSUER_CLOSED` / `SUBJECT_ENDED` instead of `WIRE_SIGNATURE` / `CONTRACT_ASSENT_INVALID` (contradicting the fix explicitly applied to `verify_issuer_role_at_height` in `SPEC-05 §4.2` Step 6f!).
  2. **Path 2 (`verify_credential`, `SPEC-05 §4.2` Steps 4–5 before Step 6):**
     - Attacker crafts a forged `revocable` `seallink-credential/1` claiming `issuer = id/real-issuer`, `subject = {"mode": "origin", "origin_id": O_V}`, signed by random throwaway key `K_evil`, and anchors `0x09 || content_addr(fake_cred)` in a cheap dust Profile-W tx `T_dust`.
     - Verifier executes Steps 1–4 (all PASS!), then executes **Step 5 (`Subject verification`) strictly BEFORE Step 6 (`Issuer role & signature verification`)**:
       - Step 5 invokes `verify_origin_status(victim_origin_bundle, journal=journal)` live at tip (for `revocable`), persisting durable `SUBJECT_ENDED` / `guardian_slot` `SEAL_SPENT` closures to `FencedJournal` BEFORE Step 6 ever discovers `K_evil != issuer.link.cred`!
  3. **Path 3 (`verify_credential` Step 4 & `verify_notary_act` Step 2 `log_tracked` before issuer auth):**
     - Attacker crafts a forged `log_tracked` `seallink-credential/1` or `seallink-notary/1` signed by random throwaway key `K_evil` paired with a real `log_ctx.head_checkpoint` advancing `journal.log_heads[log_id]` (or triggering a `0x0b(log_seal)` closure).
     - Because Step 4 (`§4.2`) and Step 2 (`§5`) execute `verify_log_checkpoint(..., is_head=True, journal=journal)` BEFORE `batch_proof` and BEFORE issuer signature verification (`§4.2` Step 6 / `§5` Step 3), the unauthenticated refused request mutates `FencedJournal` (`log-head` / `log_seal` closure write)!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  While `SPEC-05 §4.2` Step 6 (`verify_issuer_role_at_height`) explicitly specifies read-only pre-auth `eff_j` and ordering `WIRE_SIGNATURE` strictly before `0x0b` (`D25-FIX-14 / H20`), `SPEC-05 §2.2` Step (7), `§4.2` Steps 4–5, and `§5` Step 2 still normatively order journal-mutating checks (`origin/end/ward` gate, `0x0b` break, `subject` origin verification, and `0x14` `head_checkpoint` persistence) **before** signature authentication without specifying deferred/staged writes or read-only `journal=None` pre-auth evaluation.
- **Expected Negative Control:**
  All three unauthenticated forged requests MUST execute `expect_zero_writes = true` and `expect_zero_closures = true` on `FencedJournal`, and Path 1 (`verify_assent` with throwaway key) MUST refuse `WIRE_SIGNATURE` / `CONTRACT_ASSENT_INVALID` rather than mutating journal state or returning `CRED_ISSUER_CLOSED`.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-02` Seam C):**
- Independently converged across Surface 4 (`H-S4-08`) and Cross-Surface (`H-XM-02` Seam C): `SPEC-05 §4.2` Step 5 runs live `revocable` subject `origin_bundle` verification strictly before Step 6 authenticates the credential issuer's signature (`Step 6c/6f`), without explicitly mandating read-only `journal=None` on Step 5 (unlike Step 6d which explicitly passes `eff_j` for the issuer origin gate). See also `H-S5-03` (grant `admit_and_reserve` pre-auth writes) and `H-S3-07` (`SPEC-04` Pass-1/Pass-2 closure catch-22).

---

### `H-S4-09` — Missing `(checkpoint.issuer == item.issuer)` & `checkpoint.role` Check on `log_tracked` Items Enables Cross-Issuer Log Hijacking & `log_seal` HSM / `0x0b` Bypass

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 3 (line 102), §4.2 Step 4 (line 119)
  - `spec/SPEC-05-contracts-and-credentials.md` §5 item 2 & item 3 Step 2 (lines 138, 141)
  - `spec/SPEC-05-contracts-and-credentials.md` §7 item 2 (line 235)
  - `registry/key-roles.json` (`log_seal`, lines 250-259)
- **Security Invariant Violated:**
  A `log_tracked` `seallink-credential/1`, `seallink-notary/1`, or `seallink-release/1` MUST be anchored strictly inside a `0x14` transparency log owned by that SAME issuer (`(checkpoint.issuer.name, checkpoint.issuer.registration) == (item.issuer.name, item.issuer.registration)`) with matching `checkpoint.role == expected_role`, so stealing an issuer's hot `link.<role>` key alone cannot bypass the issuer's isolated `log_seal` HSM or its `0x0b(role="log_seal")` emergency freeze!
- **Adversary Preconditions:**
  - Victim issuer `id/uni` follows `registry/key-roles.json` best practice: cold `name_owner`, isolated HSM `log_seal`, and a separate hot `link.cred` (or `link.notary` / `link.release`) signing key.
  - Attacker compromises ONLY `id/uni`'s hot `link.cred` key (NOT `id/uni`'s `log_seal` HSM, NOT `name_owner`).
  - Relying party calls `verify_credential` / `verify_notary_act` / `verify_release` without pinning optional `expected_log_id` (e.g., open federation / `child-within-parent` notary verification where `parent.delegate.notaries[]` pins `NamePin`, NOT `log_id`!).
  - Attacker owns an ordinary unrelated Namecoin name `id/attacker` with its own `link.cred` and `log_seal`.
- **Step-by-Step Exploit Construction:**
  1. Attacker launches a completely valid `role = "cred"` (or `"notary"` / `"release"`) `0x14` log `L_attacker` under **`id/attacker`** (anchored by `id/attacker`'s `log_seal` and signed by `id/attacker`'s `link.cred`).
  2. Using `id/uni`'s stolen hot `link.cred` key, attacker signs a forged `log_tracked` `seallink-credential/1` `C_fake` with:
     - `C_fake.payload.issuer = id/uni` (`NamePin` + `role_policy`),
     - `C_fake.payload.lifecycle = "log_tracked"`,
     - `C_fake.payload.log_id = L_attacker`!
  3. Attacker batches `0x01 || content_addr(C_fake)` into `L_attacker`'s `seq = 1` checkpoint `cp_1` (valid `0x14` tx, valid `id/attacker` signature, valid `batch_proof`, valid `"absent"` `smt_proof` for `cred:<id(C_fake)>|*`).
  4. Attacker presents `(C_fake, log_ctx = {checkpoint: cp_1, head_checkpoint: cp_1, ...})` to a clean-room verifier implementing `SPEC-05 §4.2` (or `§5` / `§7`):
     - `verify_log_checkpoint(cp_1)` validates `cp_1` under `id/attacker`: **PASS.**
     - `C_fake.log_id == cp_1.log_id` (`L_attacker == L_attacker`): **PASS.**
     - `batch_proof` and `smt_proof` against `cp_1`: **PASS.**
     - Step 6 (`verify_issuer_role_at_height`) validates `C_fake`'s signature under `id/uni`'s `link.cred` at `h_cp`: **PASS.**
  5. Even if `id/uni` discovers the compromise and broadcasts an unscoped **`0x0b(role="log_seal", h_c)` on `id/uni`**, `L_attacker`'s `log_seal` freeze scan checks **`id/attacker`'s** name history (NOT `id/uni`'s!) -> **`C_fake` CONTINUES TO ADMIT PERMANENTLY, completely bypassing `id/uni`'s `log_seal` custody boundary AND `0x0b(role="log_seal")` freeze!**
  6. Note that for `child-within-parent` delegation notaries (`SPEC-06 §3` item 4, `SPEC-05 §5` item 3 Step 5), `parent.delegate.notaries[]` pins ONLY `NamePin` (there is NO `expected_log_id` field on `delegate`!), so this attack works against **100% of `required_act` delegated grants** whenever a notary's hot `link.notary` key is stolen!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §4.2` Step 4 (line 119), `§5` item 3 Step 2 (line 141), and `§7` (line 235) never explicitly mandate verifying `(head_checkpoint.issuer.name, head_checkpoint.issuer.registration) == (item.issuer.name, item.issuer.registration)` (and `§5` Step 2 does not even explicitly mandate `head_checkpoint.role == "notary"`, unlike `PROFILE-artifact-v1.md §2` line 39 which explicitly added that pre-check strictly for `absent_notary_proof`!).
- **Expected Negative Control:**
  Enforcing `(cp.issuer.name, cp.issuer.registration) == (item.issuer.name, item.issuer.registration)` AND `cp.role == expected_role` (refusing `CHAIN_FRAME_INVALID` on mismatch, strictly before committing `log-head`) blocks `L_attacker` unconditionally even when `expected_log_id` is omitted.

---

### `H-S4-10` — Root `L_0` `seq == 1` Reorg Contradicts `log_root_height == confirmed_height`, Causing Permanent Self-Bricking or Stateful-vs-Cold `0x0b(log_seal)` Split-Brain

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 2 (`Authenticated log handover`, line 186; `Stateful incremental`, line 189; `Same seq == prev_head.max_seq` reorg update, line 198)
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 4 (`unforgeable log_root_height`, line 105)
- **Security Invariant Violated:**
  1. Honest RBF/reorg re-confirmation of a `0x14` checkpoint with identical `checkpoint_state_id` MUST update the persisted `FencedJournal` `log-head` cleanly without permanently bricking the log lineage.
  2. Stateful (`FencedJournal`) and cold verifiers observing the same active chain MUST agree 100% identically on `log_root_height = h_cp1` and on whether a post-custody-break `0x0b(role="log_seal")` freezes the log (`D24-FIX-07`, `D25-FIX-05`).
- **Adversary Preconditions:**
  - Root log `L_0` confirms `seq == 1` (`tx_1_old`, `block_hash = B_100`) at height `100` (with `operator_min_depth = 1`, the protocol default!). Verifier persists `journal.log_heads[L_0]` with `max_seq = 1`, `confirmed_height = 100`, `log_root_height = 100`, `block_hash = B_100`.
  - A 1-block (or 2-block) chain reorg orphans `B_100`; `L_0` `seq == 1` re-confirms cleanly with identical `checkpoint_state_id` (`tx_1_new`, `block_hash = B_101`) at height **`101`** (on the new active chain, `h_cp1 = 101`).
  - For Split-Brain variant: a custody break occurs at `h_seg = 101` followed by a post-break `0x0b(role="log_seal", h_c = 105)`.
- **Step-by-Step Exploit Construction:**
  1. Verifier receives `cp_1` anchored in `tx_1_new` at `h = 101` (`block_hash = B_101`).
  2. `prev_head.block_hash` (`B_100`) is orphaned, `cp_1.seq == prev_head.max_seq == 1`, and `checkpoint_state_id` is identical.
  3. Trace `SPEC-05 §6` line 198 literally:
     > `atomically update ONLY the physical anchor (txid, block_hash, checkpoint_id, checkpoint_object_id, next_log_outpoint / handover_next_outpoint) while preserving authenticated checkpoints_peaks[], cumulative_entries_count, and log_root_height!`
  4. **Branch A (Clean-room updates `confirmed_height = 101`, preserves `log_root_height = 100` per line 198):**
     - `journal.log_heads[L_0]` now holds `max_seq = 1, confirmed_height = 101, log_root_height = 100`!
     - On the **very next verification or handover** (`L_0 -> L_1` or `L_0 seq = 2`), `SPEC-05 §6` lines 186 & 189 enforce:
       > `failing closed CHAIN_FRAME_INVALID if ... conflicting log_root_height ... against confirmed_height on a root seq == 1 head`
     - `log_root_height (100) != confirmed_height (101)` -> **PERMANENT SELF-BRICK (`CHAIN_FRAME_INVALID`) OF `L_0` AND ALL DESCENDANTS!**
  5. **Branch B (Clean-room preserves BOTH `confirmed_height = 100` and `log_root_height = 100` per line 198's literal list):**
     - Now `journal.log_heads[L_0]` stores `confirmed_height = 100` alongside `block_hash = B_101` (which is at height `101`), corrupting heartbeat freshness and `0x0b` `h_c` comparisons!
     - Furthermore, with a custody break at `h_seg = 101` and post-break `0x0b(role="log_seal", h_c = 105)`: the **stateful** verifier retains `log_root_height = 100 < h_seg = 101` (treats `L_0` as **immune** -> `ADMIT`), whereas any **cold** verifier reads `h_cp1 = 101 >= h_seg = 101` (treats `L_0` as **frozen** -> `CRED_ISSUER_CLOSED`) -> **permanent stateful-vs-cold consensus split!**
     - The exact same stateful-vs-cold split occurs on a 2-block reorg moving `L_0 seq=1` (`100 -> 101`) and `L_0 seq=2` (`101 -> 102`) when `prev_head` was at `seq = 2`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `SPEC-05 §6` line 198 unconditionally demands *"preserving ... `log_root_height`"* (and omits `confirmed_height` from the updated-fields tuple!) on an orphaned `seq == prev_head.max_seq` reorg update, directly contradicting lines 186 & 189 (`log_root_height == confirmed_height` on root `seq == 1`) and `SPEC-05 §4.1` line 105 (`log_root_height` defined as active-chain `h_cp1`).
- **Expected Negative Control:**
  When `prev_head.block_hash` is orphaned in a reorg, `confirmed_height` MUST update to `cp_tx.confirmed_height`, AND `log_root_height` MUST be re-derived from the new active-chain `L_0 seq == 1` height (updating `log_root_height = cp_tx.confirmed_height` on root `seq == 1`, or the newly walked `h_cp1` on `seq >= 2` when the walk reaches `genesis_seal_outpoint`), matching cold verifiers 100% identically.

---

### `H-S4-11` — Unprovable Empty-Batch `denials_root` Tampering, `batch_count` Undercounting, Mode 4 Raw/Structured Parity Gaps, & Multi-Hop Handover `predecessor_chain` Ambiguity

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 1 (lines 161-162), item 2 (`batch_root`, line 179), item 4 (Mode 4, lines 219-227)
  - `spec/SPEC-02-ledger-and-names.md` §5.3 (`Merkle Batch Anchor Construction`, line 281)
  - `schemas/log.schema.json#/$defs/LogFraudProof` (Mode 4 `invalid_checkpoint_chain`, lines 586-646)
- **Security Invariant Violated:**
  Every on-chain structural/state-transition violation committed by a dishonest `0x14` log operator MUST be publicly provable via `seallink-log-fraud/1` (`LOG_COMPROMISED`), and clean-room implementations MUST agree deterministically on Mode 4 fraud proof structure and acceptance.
- **Adversary Preconditions:**
  - Dishonest log operator controls `log_seal` and `link.<role>`.
- **Step-by-Step Exploit Construction:**
  1. **Unprovable Attack 1 — Arbitrary `denials_root` Mutation on Empty Batches (`batch_count == 0`):**
     - **Root genesis (`seq == 1`, no `predecessor_log_id`):** Operator anchors `cp_1` with `batch_count = 0`, `cumulative_entries_count = 0`, `batch_root = EMPTY_BATCH_ROOT`, `checkpoints_root = EMPTY_CHECKPOINTS_ROOT`, valid `vout 1`, and **`denials_root = RANDOM_32B != SMT_EMPTY_ROOT`** (a random 32-byte value with no SMT preimage!).
     - **Continuation (`seq >= 2`):** Operator anchors `cp_next` with `batch_count = 0`, `batch_root = EMPTY_BATCH_ROOT`, `cumulative_entries_count = cp_prev.cumulative_entries_count`, valid `prev_checkpoint_id`/`checkpoints_root`/`vout 1`, and **`cp_next.denials_root = RANDOM_32B != cp_prev.denials_root`**!
     - Try ALL 3 fraud modes:
       - Mode 2 (`revocation_omission`): requires a revocation in `batch_root` (`batch_count == 0` -> impossible!).
       - Mode 3 (`illegal_reversion`): requires an `SmtProof` opening `RANDOM_32B` (cryptographically impossible — no preimage exists!).
       - Mode 4 (`invalid_checkpoint_chain`): check `SPEC-05 §6` lines 220 & 227 — **neither genesis `seq == 1` nor 4a–4d checks `batch_count == 0 => denials_root == SMT_EMPTY_ROOT` (root genesis) or `batch_count == 0 => cp_next.denials_root == cp_prev.denials_root` (`seq >= 2`)!**
     - Result: Dishonest operator corrupts `denials_root` completely while remaining **100% immune to `LOG_COMPROMISED` across all fraud modes!**
  2. **Unprovable Attack 2 — `batch_count` Undercounting:**
     - Dishonest operator commits `16` items into `batch_root` (tree depth `4`) while declaring `batch_count = 1` and `cumulative_entries_count = prev + 1`.
     - Neither `SPEC-05 §6` nor `SPEC-02 §5.3` enforces `len(batch_proof.steps) <= ceil(log2(cp.batch_count))` (specifically `len(steps) == 0` when `batch_count == 1`), so verifiers admit all 16 items from the miscounted batch, AND Mode 4 has no mechanism to convict `batch_count != leaf_count(batch_root)`!
  3. **Mode 4 Raw vs Structured Parity Gaps (`SPEC-05 §6` lines 225-227):**
     - Dishonest operator spends `(cp_prev_txid, 1)` (`cp_prev.terminal == false`) in `cp_next_tx` anchoring a schema-valid `cp_next` whose `cp_next.payload.prev_log_outpoint = (00..00, 1) != (cp_prev_txid, 1)` OR (on handover epoch `L_1`) whose `cp_next.payload.predecessor_log_id` is omitted or mismatched from `cp_prev.payload.predecessor_log_id`. Neither check appears in Mode 4 (4a–4d, line 227), and `prev_log_outpoint != (cp_prev_txid, 1)` is also omitted from the explicit invariant list of `cp_next_raw_hex` on line 226!
     - On `cp_prev.terminal == true` handover `cp_next_raw_hex` (line 225), `SPEC-05` verifies `fraud.log_id == L2` but never explicitly requires `fraud.genesis_seal_outpoint == {"txid": cp_prev_txid, "vout": cp_prev.handover_next_vout}` or `fraud.predecessor_log_id == L1`.
  4. **Clean-Room Contradictions on Mode 4 Handovers:**
     - **Multi-hop raw handover (`L_0 -> L_1 -> L_2`, `cp_prev = L_1_term`, `fraud.log_id = L_2`, `cp_next_raw_hex = malformed_L2_seq1`):** `SPEC-05 §6` line 161 defines `predecessor_chain[0]` as matching `predecessor_log_id`, without specifying whether Mode 4 handover `fraud.predecessor_chain[0]` must be `L_0_term` (predecessor of `cp_prev`) or `L_1_term` (predecessor of `fraud.log_id`). Go and Rust implementations reading only `spec/` + `schemas/` will disagree (one refusing `CHAIN_FRAME_INVALID` on "trailing unused entry" or missing `L_0`)!
     - **Mode 4 Genesis `seq == 1` `predecessor_terminal_denials_root != pred_term.denials_root` paradox (line 220 vs line 162):** When dishonest `L_1` `seq == 1` sets `predecessor_terminal_denials_root = D_FAKE != D_0` and `cp_next.log_id = compute_log_id(..., D_FAKE)`, line 162's rule (*"recomputing `expected_log_id` and verifying `expected_log_id == log_id` on EVERY checkpoint and fraud proof"*) using `pred_term.denials_root = D_0` rejects `_auth_cp(cp_next)` with `CHAIN_FRAME_INVALID` BEFORE line 220 can convict `LOG_COMPROMISED`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  Mode 4 enumerates a closed list of failure predicates (lines 220, 226, 227) that omits empty-batch `denials_root` invariance, `prev_log_outpoint` binding, `predecessor_log_id` continuity, and `predecessor_chain` alignment across `cp_prev.log_id != fraud.log_id`.
- **Expected Negative Control:**
  Adding `batch_count == 0 => denials_root == SMT_EMPTY_ROOT` (root `seq == 1`) and `batch_count == 0 => cp_next.denials_root == cp_prev.denials_root` (`seq >= 2`), plus `cp_next.prev_log_outpoint == (cp_prev_txid, 1)` and `cp_next.predecessor_log_id == cp_prev.predecessor_log_id`, to BOTH raw and structured Mode 4 convicts all three fraud cases cleanly with `LOG_COMPROMISED`.

---

### `H-S4-12` — `rec_b_raw_hex` Missing Lawful-Record & Unchanged-Leaf Rejection Rules in Mode 2/3 Enables False `LOG_COMPROMISED` Conviction in Clean-Room Verifiers

- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 4 (lines 209, 211, 212, 213, 217, 218 — contrast with `cp_next_raw_hex` on line 226)
  - `schemas/log.schema.json#/$defs/LogFraudProof` (Mode 2 lines 487-505; Mode 3 lines 527-584)
- **Security Invariant Violated:**
  An unauthenticated attacker MUST NEVER be able to convict an honest `0x14` transparency log with `LOG_COMPROMISED` merely by submitting a lawful, validly signed `LogStateRecord` in raw hex form (`rec_b_raw_hex`) instead of structured JSON (`rec_b`), or by submitting a Mode 3 proof on an unchanged SMT leaf (`smt_proof_b.value == smt_proof_a.value`) or handover `L_1 seq == 1` with `cp_a` omitted.
- **Adversary Preconditions:**
  - Honest log `L_0` has ever emitted at least one lawful `seallink-log-revocation/1` `rec_honest` (`state_seq = 1`) at `cp_1` (or `cp_2`).
  - Attacker holds **zero** keys (only public bytes of `rec_honest`).
- **Step-by-Step Exploit Construction:**
  1. **Attack 1 (Lawful `rec_honest` Smuggled via `rec_b_raw_hex`):**
     - Attacker computes `raw_hex = canonical_JCS(rec_honest).hex()` (whose `SHA256 == smt_proof_b.value`!).
     - Attacker submits a 100% schema-valid Mode 3 (`illegal_reversion`, genesis `seq == 1` or absent-slot `delta = 1`) `seallink-log-fraud/1` omitting `rec_b` and supplying `rec_b_raw_hex = raw_hex`.
     - Look at `SPEC-05 §6` line 212: `"(ii) for ANY delta >= 0, rec_b.state_seq > delta ..., wrong log_id/role/issuer/denial_key, or malformed rec_b_raw_hex -> proven LOG_COMPROMISED"`, and lines 209/211/217 assume `rec_b_raw_hex` is malformed without stating the dual-branch rule that line 226 explicitly states for `cp_next_raw_hex`!
     - A clean-room Go/Rust implementer treating `rec_b_raw_hex` as a dedicated "malformed preimage" branch without parsing it as a `LogStateRecord` and refusing `CHAIN_FRAME_INVALID` when lawful **permanently closes honest `L_0` with `LOG_COMPROMISED`!**
  2. **Attack 2 (Unchanged-Leaf Guard Bypass via `rec_b_raw_hex`):**
     - In Mode 3 included-slot (`cp_a` has `rec_a`, `cp_b` has unchanged `rec_a`), attacker supplies `rec_a = rec_honest` and `rec_b_raw_hex = canonical_JCS(rec_honest).hex()` (omitting structured `rec_b`).
     - If the clean-room verifier checks `content_addr(rec_b) == content_addr(rec_a)` only when structured `rec_b` is present (rather than checking `smt_proof_b.value == smt_proof_a.value` first!), it bypasses the `D20-DEC-3` unchanged-leaf guard (line 213)!
  3. **Attack 3 (Schema Gaps in `schemas/log.schema.json#/$defs/LogFraudProof`):**
     - Mode 3 lines 555-562 (`not required cp_a`): requires `cp_b.payload.seq == 1` but does **NOT** forbid `predecessor_log_id` on `fraud` or `cp_b.payload`! If a clean-room verifier relies on Step 8 schema validation without re-checking `cp_b.payload.predecessor_log_id is None`, an attacker submits an honest handover `L_1 seq == 1` carrying an inherited `L_0` reinstatement (`state_seq = 2`, `log_id = L_0`) with `cp_a` omitted -> **falsely convicts honest `L_1` with `LOG_COMPROMISED`**!
     - Mode 2 (lines 486-504) and Mode 3 included-slot (lines 564-570) also fail to enforce `if smt_proof.state == "included" then anyOf [rec_b, rec_b_raw_hex]`, `if smt_proof.state == "absent" then not anyOf [rec_b, rec_b_raw_hex, rec_b_inclusion]`, and `rec_b_inclusion -> anyOf [rec_b, rec_b_raw_hex]`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  Unlike `cp_next_raw_hex` (line 226, which explicitly mandates parse-then-validate, 8-code allowlist, and refusing `CHAIN_FRAME_INVALID` if lawful), `SPEC-05 §6` leaves `rec_b_raw_hex`'s lawful-record rejection, 9-code allowlist application, and unchanged-leaf hash comparison underspecified, and `schemas/log.schema.json` omits `not: {required: ["predecessor_log_id"]}` on Mode 3 `not required cp_a` and `smt_proof.state` conditionals.
- **Expected Negative Control:**
  Submitting `rec_b_raw_hex = canonical_JCS(rec_honest).hex()` for an honest `LogRevocation` (or unchanged `rec_a`, or handover `L_1 seq == 1` with `cp_a` omitted) MUST refuse `CHAIN_FRAME_INVALID` (or `WIRE_MEMBER` on schema-forbidden handover `predecessor_log_id`) with zero journal closures.

---

### `H-S4-13` — Warm Predecessor-Head Persistence Trap, Non-Terminal `TEA` Superfluous-Proof Target Bug, Exact-Anchor `TEA` Branch (i) Deadlock, & `0x0b` Rollback Persistence Ambiguity

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1 item 4(c) (line 110)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 1 (`TEA` Branch (i), line 155)
  - `spec/SPEC-05-contracts-and-credentials.md` §6 item 2 (`Authenticated log handover`, line 186; `Superfluous proof rule`, line 195; `reorg_prev`, line 197; `0x0b` rollback grace, line 199)
- **Security Invariant Violated:**
  Stateful `FencedJournal` handovers, policy `TrustedEpochAnchor` upgrades, historical item verification at terminal `TEA` boundaries, and `0x0b(role="log_seal")` rollback grace MUST operate deterministically without self-bricking, rejecting honest proofs, or causing silent state corruption / pre-auth writes across Go/Rust/Python implementations.
- **Adversary Preconditions / Trigger Scenarios:**
  1. **Warm non-terminal predecessor-head persistence:** `FencedJournal` already holds `L_0` at `max_seq = 5, terminal = false` (or orphaned `terminal = true` at `tx_old`). `L_0` terminates at `seq = 10` (`tx_new`) and hands over to `L_1 seq = 1`, verified with `predecessor_chain = [L_0_10_term]`.
  2. **Policy `TEA` upgrade with `cp.seq == TEA.seq` or power-of-two `TEA.seq + 1`:** `prev_head` is at `max_seq = 5`. Policy sets non-terminal `TEA` at `seq = 10` (or `seq = 9`, where `popcount(9 - 1) = 1`). Presenter advances to `cp.seq = 10` with valid `head_inclusion_proof` (`leaf_index = 4, tree_size = 9`) and `head_consistency_proof` (`first = 4, second = 9`) for `prev_head`.
  3. **Exact-anchor terminal `TEA` historical item:** Terminal `TEA` is pinned at `(L_1, seq = 10, terminal = true, handover_next_*)`, `head_checkpoint` is `(L_2, seq = 1)`, and presenter verifies a historical item anchored inside `L_1 seq = 10` itself (`cp_item == TEA`).
  4. **`0x0b(log_seal)` rollback grace:** `prev_head` persisted at `seq = 10, h = 110`, backdated `0x0b(log_seal, h_c = 105)` arrives, presenter submits `cp_5` (`seq = 5, h = 100 < 105`).
- **Step-by-Step Exploit / Failure Construction:**
  1. **Warm predecessor persistence trap (line 186):** Line 186 says *"persisting every authenticated **cold** predecessor terminal `log-head` bottom-up into `FencedJournal` alongside the new head upon head admission"*. If a clean-room implementer persists ONLY predecessors absent from `journal.log_heads` (`if pred_lid not in log_heads`), `journal.log_heads[L_0]` stays stuck at `terminal = false, max_seq = 5` (or stale `handover_next_outpoint = tx_old`), permanently bricking `L_1 seq = 2` and `L_1 -> L_2` with `CHAIN_FRAME_INVALID` on line 186's interior-head check! Conversely, persisting `L_0_10_term` *before* `L_1` (or enclosing `ArtifactTicket` gossip checks) completes violates `SPEC-06 §6` zero-pre-auth writes!
  2. **Superfluous-proof target-selection bug (line 195):** Line 195 states: *"validate every unconsumed `head_*` proof against the exact bound sizes (`TrustedEpochAnchor` when matching non-terminal `anchor.seq > prev_head.max_seq` or no `prev_head`, else `prev_head` when `cp.seq > prev_head.max_seq`)"*.
     - In Trigger 2a (`prev_head.max_seq = 5, TEA.seq = 10, cp.seq = 10`): `TEA` matches exactly and does NOT consume `head_*`, while `prev_head` (`5 -> 10`) DOES require `head_*`. Because `anchor.seq (10) > prev_head.max_seq (5)` is TRUE, line 195 validates `head_*` against `TEA` (`leaf_index = 9, tree_size = 9` — mathematically impossible!) and wrongly refuses `CHAIN_FRAME_INVALID`!
     - In Trigger 2b (`prev_head.max_seq = 5, TEA.seq = 9 [popcount(8)=1], cp.seq = 10`): `TEA` validates directly via `append_rfc9162_leaf` without consuming `head_*`, while `prev_head` (`5 -> 10`) supplies `head_*` (`first = 4, second = 9`). Line 195's formula again selects `TEA` (`first = 8, second = 9`) and rejects the honest advance!
     - Additionally, line 195 fails to forbid superfluous `reorg_prev_*` on cold start (`prev_head == None`) or `cp.seq == prev_head.max_seq`, and fails to state explicitly that `head_*` on `cp.seq == prev_head.max_seq` or terminal `TEA` MUST refuse `CHAIN_FRAME_INVALID`.
  3. **Exact-anchor terminal `TEA` deadlock (line 155 Branch (i)):** For `cp_item` at `(L_1, seq = 10) == TEA` while `head_checkpoint` is `(L_2, seq = 1)`, line 155 Branch (i) requires `checkpoints_proof` into `head_checkpoint.checkpoints_root` (wrong epoch `L_2`!) or `anchor.checkpoints_root` (tree_size `9`, which covers ONLY `seq 1..9` and CANNOT contain `seq = 10`!) — making items anchored in the terminal `TEA` checkpoint itself unverifiable unless an explicit exact-anchor-match exemption (omitting `checkpoints_proof`) is specified!
  4. **`0x0b(log_seal)` rollback persistence paradox (line 110(c)):** If `journal.log_heads[L_0]` overwrites `max_seq` downward `10 -> 5`, restart `replay_persisted_entries` enforcing monotonic `max_seq` fails closed **`JOURNAL_LOST`**; if it leaves `journal.log_heads[L_0]` at `max_seq = 10`, `cp_5` is never stored, leaving `seq = 5` vulnerable to undetected reorg equivocation!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  Each of these four rules contains an explicit boundary oversight in `SPEC-05 §6` (wording "cold predecessor" instead of "every authenticated predecessor not already matching `terminal=true` and current anchor"; testing `anchor.seq > prev_head.max_seq` without guarding `cp.seq > anchor.seq` and `popcount(anchor.seq - 1) > 1`; omitting the `cp_item == terminal TEA` exact-match branch; and omitting `log-head` persistence/replay semantics on `0x0b` rollback).
- **Expected Negative Control:**
  All four honest scenarios MUST succeed deterministically across Go, Rust, and Python with identical `FencedJournal` commitments and replayability, while superfluous `reorg_prev_*` on cold start or `head_*` on `cp.seq == prev_head.max_seq` MUST refuse `CHAIN_FRAME_INVALID`.

---

### `H-S4-14` — Single-Party Detached `"both_together"`/`"issuer_only"` Termination Forgery & Guardian–Ward 1-Key Self-Contract Loophole

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §2.1 item 1 (`Distinct party identities & key-disjointness scope`, line 28)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.3 item 3 (`termination_branch ∈ {"issuer_only", "either_party", "both_together"}`, line 72)
  - `schemas/contract.schema.json#/$defs/Contract` (lines 44-74), `#/$defs/TerminationStatement` (lines 208-239)
- **Security Invariant Violated:**
  1. A `seallink-termination/1` statement attesting `termination_branch == "both_together"` MUST NOT be forgeable unilaterally by a single party without the counterparty's consent (and `"issuer_only"` MUST NOT be forgeable by a non-issuer counterparty).
  2. (`D24-FIX-11`, `D25-FIX-09 / M14`): Closing 1-key self-contracts MUST prevent a single signing key from authenticating two distinct parties in the same `seallink-contract/1`.
- **Adversary Preconditions:**
  - **Sub-attack A (Detached Termination Forgery):** Any single party `P_2` (e.g., a tenant or counterparty who does NOT control the `issuer_only` seal or have Party 1's mutual consent) in a contract `C` with `seal.script_policy = both_of_2` (or `arbiter_or_both`, or `key`/`multisig` `issuer_only`). Relying party calls detached `verify_termination(contract, termination)` (without `spend_txid`, explicitly supported by `SPEC-05 §2.3` line 73!).
  - **Sub-attack B (Guardian–Ward 1-Key Self-Contract):** Actor `G_1` is the sole (`1-of-1`) active guardian of Ward `O` with `G_1.link.grant = {"m": 1, "pks": [K_g1]}`.
- **Step-by-Step Exploit Construction:**
  1. **Sub-attack A:**
     - `P_2` creates a `seallink-termination/1` with `contract_id = id(C)`, `termination_branch = "both_together"` (or `"issuer_only"` on an `issuer_only` contract!), and `reason = "Mutual termination: Party 1 waives all claims"`.
     - `P_2` signs it solely with `P_2`'s own `link.grant` key.
     - Per `SPEC-05 §2.3` line 72 (`"When termination_branch ∈ {'issuer_only', 'either_party', 'both_together'}: signed EITHER under an autonomous party's live link.grant policy ... OR via guardian_context + guardian_approvals[]"`), `verify_termination` without `spend_txid` checks only that the signer is *some* party in `contract.parties[]` and **ADMITS the unilateral forgery as a valid `"both_together"` / `"issuer_only"` termination statement!**
     - *(Note: Even with `spend_txid` on `either_of_2` / `both_of_2` / `arbiter_or_both`, note that `verify_termination` on `termination_branch ∈ {"issuer_only", "either_party", "both_together"}` iterates over `contract.parties[]`; if a clean-room implementation eagerly calls `resolve_name`/`resolve_role_policy`/origin checks on non-signing parties with live `journal` or aborts on a non-signing party's key rotation/expiry/missing `origin_bundle`, a non-signing party can DoS the signing party's termination or cause pre-auth journal writes!)*
  2. **Sub-attack B (1-Key Self-Contract via Ward Party):**
     - `G_1` constructs a 2-party `seallink-contract/1` with:
       - `parties[0] = {party_id: "self", role: "service", signing_policy: {"m": 1, "pks": [K_g1]}}` (or with `name_pin: G_1`),
       - `parties[1] = {party_id: "ward", role: "client", ward_origin_id: O, name_pin: Ward_pin}`.
     - Per `SPEC-05 §2.1` line 28, pairwise key disjointness checks ONLY `"any two parties carrying signing_policy"`. Because `parties[1]` is a ward party (no `signing_policy`), the contract passes pairwise distinctness!
     - `G_1` signs `parties[0]`'s autonomous assent with `K_g1`, AND signs `parties[1]`'s ward `guardian_approvals[0]` with **the exact same single key `K_g1`** -> `verify_contract_assents` **ADMITS a 1-key self-contract!** (Similarly, an emancipated ward listed once via `ward_origin_id` with old pre-rebind `name_pin: B_1` and once as autonomous with post-rebind `name_pin: B_2` or key-only `{signing_policy: [K_emancipated]}` bypasses both `(name, registration)` and `signing_policy` disjointness!)
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  `TerminationStatement` schema permits only a single `SignatureSet` even for `termination_branch == "both_together"`, and `SPEC-05 §2.3` line 72 neither restricts detached `"both_together"` verification (requiring `spend_txid` on-chain co-spend) nor distinguishes `"issuer_only"` signer authority; and `SPEC-05 §2.1` line 28 scopes key disjointness solely to static `parties[].signing_policy.pks` rather than resolved assent signing keys across autonomous and ward parties.
- **Expected Negative Control:**
  1. Detached `verify_termination` with `termination_branch == "both_together"` without `spend_txid` MUST refuse (or require multi-party assents/on-chain `both_of_2` `spend_txid`).
  2. `verify_contract_assents` MUST enforce pairwise disjointness across the actual verifying signer public keys (`signatures.sigs[].pk` / `guardian_approvals[].signatures.sigs[].pk` and resolved `link.grant` policy `pks`) across ALL parties in `contract.parties[]` (`CONTRACT_TERMS_MISMATCH` on overlap).

---

### `H-S4-15` — Duplicate `claim_id` in `NotaryAct.details.claims[]` Deny-Wins/Quorum Trap & Standard-Mode Post-Handover Provisional Gossip Veto Blind Spot

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `schemas/credential.schema.json#/$defs/NotaryAct` (`artifact-notarization` `claims[]`, lines 206-221)
  - `profiles/PROFILE-artifact-v1.md` §2 item 2 (`Provisional gossip deny-wins`, line 30) & item 4 (`verdict` & `Quorum rule`, lines 36, 40)
- **Security Invariant Violated:**
  1. In Gatekeeper admission (`SL-ARTF-004`), `"fail"` MUST be an unconditional global deny-wins veto and `quorum_m` MUST require `>= quorum_m` **distinct** trusted notaries per `claim_id`.
  2. Provisional emergency gossip revocations from a trusted notary MUST NOT be silently dropped simply because the notary performed a mandatory `seq == 4096` epoch handover (`L_0 -> L_1`).
- **Adversary Preconditions:**
  - **Sub-attack A (Duplicate `claim_id`):** One compromised (or buggy) trusted notary `N_1` in a `quorum_m = 2` Gatekeeper policy (or a notary that accidentally emits both `"fail"` and `"pass"` for the same `claim_id` inside one `NotaryAct`).
  - **Sub-attack B (Post-Handover Gossip Veto Drop in `standard` mode):** `GatekeeperPolicy` runs in `mode = "standard"` with `quorum_m = 2`, `trusted_notaries = [N_1(L1), N_2(L2), N_3(L3)]`. `N_3` performed a routine mandatory handover `L3 -> L3_new` on chain (`SPEC-05 §6` `seq == 4096` cap) that this verifier has not yet observed. `N_3` discovers artifact `X` is malware and broadcasts an urgent provisional gossip revocation `seallink-log-revocation/1` with `gossip.log_id = L3_new`, `denial_key = "target:<target_id>|*"` signed by `N_3`'s live `link.notary` key.
- **Step-by-Step Exploit Construction:**
  1. **Sub-attack A:**
     - Compromised `N_1` signs ONE `artifact-notarization` `seallink-notary/1` with:
       ```json
       "claims": [
         {"claim_id": "seallink/malware-scan", "verdict": "pass"},
         {"claim_id": "seallink/malware-scan", "verdict": "pass"}
       ]
       ```
       (or `[{"claim_id": "seallink/malware-scan", "verdict": "fail"}, {"claim_id": "seallink/malware-scan", "verdict": "pass"}]`).
     - Passes `schemas/credential.schema.json` Step 8 validation cleanly because `claims[]` has neither `uniqueItems` nor a Step 9b unique-`claim_id` invariant!
     - A clean-room Gatekeeper indexing per-notary claims into a map `claims_by_id[c.claim_id] = c.verdict` silently overwrites `"fail"` with `"pass"` (breaking global deny-wins!); and a clean-room Gatekeeper incrementing `pass_count[c.claim_id] += 1` across `for c in details.claims` lets **1 single compromised notary `N_1` satisfy `quorum_m = 2` (or any `quorum_m <= 32`) all by itself!**
  2. **Sub-attack B:**
     - Attacker constructs a `standard`-mode `seallink-ticket/1` containing `N_1` and `N_2`'s `"pass"` notarizations while **omitting `N_3`** from both `notarizations[]` and `absent_notary_proofs[]` (permitted in `standard` mode!).
     - Gatekeeper runs `PROFILE-artifact-v1.md §2` item 2 (line 30) on `N_3`'s emergency provisional gossip revocation (`gossip.log_id = L3_new`):
       - Because `N_3` is absent from the ticket and `L3_new` is not yet in `journal.log_heads` (and `L3`'s terminal handover checkpoint was never seen by this Gatekeeper), `N_3`'s known `valid_log_ids` contains ONLY `L3`!
       - `gossip.log_id (L3_new) not in {L3}` -> **`N_3`'s validly `link.notary`-signed emergency `target:<target_id>|*` malware veto is silently dropped**, and Gatekeeper **ADMITS** the malware!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `schemas/credential.schema.json` and `SPEC-01 §7` Step 8/9b fail to forbid duplicate `claim_id` entries within `NotaryAct.details.claims[]`.
  - `PROFILE-artifact-v1.md §2` line 30 restricts provisional gossip `target:<target_id>|*` vetoes to `gossip.log_id in known valid_log_ids` (plus immediate successor of a *verified* terminal head), creating a blind spot whenever an absent notary in `standard` mode has rotated to a successor epoch `L3_new` (even though a `target:<target_id>|*` revocation signed by `N_3`'s live `link.notary` key is already actor-authenticated by `N_3` regardless of epoch!).
- **Expected Negative Control:**
  1. Rejecting duplicate `claim_id` inside `NotaryAct.details.claims[]` at Step 8 (`WIRE_MEMBER`) or Step 9b (`WIRE_DUPLICATE` / `WIRE_CONSTRAINT`) and strictly using distinct notary sets + fail-first scanning eliminates Sub-attack A.
  2. Honoring any live-`link.notary`-signed provisional gossip `target:<target_id>|*` revocation from a trusted notary (ignoring it ONLY when a verified fresh `head_checkpoint` in the same lineage proves `head_state_seq > gossip.state_seq`) closes Sub-attack B.

---

### `H-S4-16` — Clean-Room Divergence & Weak Enforcement on `0x01`/`0x02`/`0x04`/`0x05`/`0x07`/`0x08` Anchor Profile-W / Active-Chain / Depth, `verify_verdict` `rules_sha256`/Journal, & `artifact_target_id` Refusal Code

- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-02-ledger-and-names.md` §5.1 (`Witness Construction Profile (W)`, line 203)
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2 (lines 43, 59), §2.3 (line 73), §3 (lines 85-87), §5 (lines 136, 138, 140-143), §7 (lines 234-235)
  - `schemas/runner-contract.schema.json` (`assent` line 3539, `contract_assents` lines 4269-4317, `verdict` line 7050)
- **Security Invariant Violated:**
  1. (`SL-LDGR-009`): Witness Profile `W` MUST be enforced uniformly with zero waivers on ALL anchoring and seal-spend transactions (`0x01`, `0x02`, `0x04`, `0x05`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x14`), and all confirmed transactions MUST verify active-chain membership (`blocks[block_hash] == confirmed_height`) and `operator_min_depth`.
  2. Clean-room Go and Rust verifiers reading only `spec/` + `schemas/` MUST produce byte-identical `ADMIT`/`REFUSE` decisions and refusal codes (`CONFORMANCE.md §2`).
- **Adversary Preconditions / Clean-Room Failure Construction:**
  1. **Non-Profile-W / Shallow Assent & Notary Anchors:**
     - `SPEC-05 §2.2` line 43 Step (4) mandates Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`) on `0x07` `contract_anchor_txid`, but line 43 Step (7) and line 59 omit Witness Profile `W` (and active-chain `blocks[block_hash] == confirmed_height`) on `0x01`/`0x02` `assent_anchor_txid` AND omit `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) on both `0x07` and `0x01`/`0x02` assent anchors — even though `runner-contract.schema.json` passes `operator_min_depth` to `assent` (line 3539) while omitting it from `contract_assents` (lines 4269-4317)!
     - `SPEC-05 §5` item 3 Steps 1–4 (`verify_notary_act`) omit Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`) on `0x04` anchor tx, `notary_seal` creation tx, and `0x05` withdrawal spend tx, AND omit `check_chain_observation()` (Risk Class 1 / forwarded `risk_class`) and `journal.check_continuity()` from the numbered pipeline!
     - `SPEC-05 §2.3` line 73 (`verify_termination` `spend_txid` `0x08`) omits explicit active-chain confirmation (`blocks[block_hash] == confirmed_height` when confirmed, or `in_mempool == true`), unlike `SPEC-05 §3` line 87 (`0x03`, patched in `D25-FIX-09 / M04b`), allowing an orphaned/off-chain confirmed `spend_txid` to pass if a clean-room implementer skips `blocks[block_hash]` lookup!
     - `SPEC-05 §2.3` line 73 (`0x08` witness branch matching on `arbiter_or_both`) omits an explicit cross-reference to `SPEC-02 §5.1`'s non-minimal `CastToBool` rule (`D20-DEC-4`), inviting naive `wit[-2] == "01"` / `""` equality checks that fail on miner-malleated `"00"`/`"02"` witness selectors.
  2. **`verify_verdict` Missing Explicit Checks (`SPEC-05 §3` line 85):**
     - `SPEC-05 §3` line 85 omits explicit normative statements for: (a) `contract.moderation` presence (`CONTRACT_TERMS_MISMATCH`), (b) `verdict.payload.contract_id == contract_id`, (c) `verdict.payload.rules_sha256 == contract.moderation.rules_sha256` (and `prev_verdict.payload.rules_sha256 == contract.moderation.rules_sha256`!), and (d) `journal.check_continuity()` (despite `runner-contract.schema.json` line 7050 supplying `journal` to `verdict`!). A clean-room implementer omitting (c) admits a verdict signed under a completely different `rules_sha256` than the contract's `moderation.rules_sha256`!
  3. **Standalone `verify_release` & `verify_notary_act` Unspecified `artifact_target_id` Refusal Code (`SPEC-05 §5` L136, `§7` L234-235):**
     - Unlike `contract-ruling` (`target_sha256 == details.contract_id -> WIRE_MEMBER` explicitly placed in `SPEC-01 §7` Step 8, line 221), neither `SPEC-01 §7` Step 8 nor `SPEC-05 §5`/`§7` specifies the refusal code for `target_sha256 != H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` in standalone `verify_notary_act` or `verify_release` (nor a numbered verification pipeline for `verify_release` at all, including `0x09` Witness Profile `W`, `operator_min_depth`, and `CredentialWithdrawal.genesis == chain.genesis` on `0x0a`/`0x05`).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  Each check is mandated globally in `SPEC-02 §5.1` or implied by adjacent sections (`§4.2`, `§3`, `PROFILE-artifact-v1.md`) yet omitted from the local normative verification order of `§2.2`, `§2.3`, `§3`, `§5`, or `§7`, guaranteeing Go/Rust/Python divergence or fail-open acceptance in clean-room builds.
- **Expected Negative Control:**
  - Non-Profile-W `0x01`/`0x02` assent anchor or `0x04`/`0x05` notary tx -> `CHAIN_TX_CONSTRUCTION`.
  - Orphaned `0x08` `spend_txid` (`block_hash` not in `chain.blocks` and not `in_mempool`) -> `CHAIN_FRAME_INVALID`.
  - `verdict.payload.rules_sha256 != contract.moderation.rules_sha256` -> `CONTRACT_TERMS_MISMATCH`.
  - Fenced/lost `journal` passed to `verify_verdict` or `verify_notary_act` -> `JOURNAL_FENCED` / `JOURNAL_LOST`.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-14` & x-ref `H-S2-14`):**
- **`0x03` Omission in `SPEC-02 §5.1` (L203) & Missing `operator_min_depth` on `0x03` (`SPEC-05 §3(3)` L87):** `SPEC-02 §5.1` L203 enumerates all Witness Profile `W` actions `0x01, 0x02, 0x04, 0x05, 0x07, ...` while **omitting `0x03`** (contradicting `SPEC-05 §3(3)` L87 which mandates Profile `W` on `0x03`), and `SPEC-05 §3(3)` L87 omits `operator_min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) on `0x03` verdict anchors (leaving depth-1 reorg exposure under `operator_min_depth = 6`).

---

## 4.5 Surface 5: Grants, Delegation, FencedJournal, Optional Modules & Release Gate (`surf5-grants` — 15 Canonical Hypotheses)

### H-S5-01: `single_use` Grant Seal Still Uses `Vout` (`0xFFFFFFFF`) Instead of `SealVout` (`0xFFFFFFFE`), Enabling `uint32` Wrap-Around in Witness `W` Linkage & `migration-fence` Incompatibility

- **ID:** `H-S5-01`
- **Title:** `single_use` Grant Seal Omitted from `SealVout` Cap (`vout = 0xFFFFFFFF`), Causing `uint32` Linkage Overflow & Schema Divergence
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `schemas/common.schema.json` `#/$defs/Vout` (lines 62–66: `maximum: 4294967295`), `#/$defs/SealVout` (lines 67–72: `maximum: 4294967294`, `D25-FIX-08 / C2-04a`), `#/$defs/Seal` / `#/$defs/RevocableSeal` / `#/$defs/P2wpkhSeal` (lines 519–549, all using `SealVout`).
  - `schemas/grant.schema.json` lines 183–200 (`revocation.kind = "single_use"` inline `seal` object, line 196: `"vout": { "$ref": "common.schema.json#/$defs/Vout" }`).
  - `schemas/manifest.schema.json` line 656 (`migration-fence.subject.predecessor_grant_seals.items` references `common.schema.json#/$defs/Seal`, i.e., `SealVout`).
  - `spec/SPEC-02-ledger-and-names.md §5.1` (`SL-LDGR-009`, lines 206–208: every `0x01`/`0x02` grant anchor MUST spend linkage output `(seal_txid, seal_vout + 1)`).
  - `spec/SPEC-06-grants-and-delegation.md §3` line 101 (`0 <= seal.vout < 0xFFFFFFFF` REQUIRED so linkage output `seal.vout + 1` stays within `uint32`), `§4` Step 10c line 158.
- **Security Invariant Violated:**
  - Witness Profile `W` linkage output index `seal.vout + 1` must remain a valid non-wrapping `uint32` (`0..0xFFFFFFFF`), and all grant seal outpoints must be uniformly rejected at Step 8 (`WIRE_MEMBER`) if `vout == 0xFFFFFFFF`.
- **Adversary Preconditions:**
  - Any issuer (or compromised delegation signer issuing a depth-2 `single_use` child grant) can submit a wire-valid `seallink-grant/1` with `revocation.kind = "single_use"` and `seal.vout = 4294967295` (`0xFFFFFFFF`) to a Tier-1 verifier/executor (especially clean-room Go/Rust implementations storing Bitcoin/Namecoin output indices as `uint32` / `u32`).
- **Step-by-Step Exploit Construction:**
  1. Construct a canonical `seallink-grant/1` with `revocation = {"mode": "seal", "construction": "W", "kind": "single_use", "seal": {"txid": "<T>", "vout": 4294967295, "script_policy": {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": "...", "grantee": "..."}}}}`.
  2. Submit an invocation citing this grant to a verifier implementing `schemas/grant.schema.json` verbatim.
  3. At `SPEC-01 §7` Step 8 (`WIRE_MEMBER`), validation **succeeds** because `grant.schema.json:196` references `Vout` (`<= 4294967295`) rather than `SealVout` (`<= 4294967294`).
  4. At `SPEC-06 §4` Step 10c, the verifier computes linkage output `link_vout = seal.vout + 1`:
     - In a Go verifier using `uint32` for `vout`: `uint32(0xFFFFFFFF) + 1 == 0` (silent wrap-around!), checking whether anchor tx `A` spends `(T, 0)` instead of failing closed.
     - In a Rust verifier built in debug/checked mode with `u32`: `seal.vout + 1` triggers an arithmetic overflow panic (remote DoS crash); in release mode without `checked_add`, it silently wraps to `0`.
     - Even between Python (arbitrary-precision `int` -> `CHAIN_TX_CONSTRUCTION`) and a schema-strict verifier expecting `SealVout` (`WIRE_MEMBER`), refusal codes diverge.
  5. Additionally, if a `service-migration` source provider attempts to list active predecessor grant seals in `migration-fence.subject.predecessor_grant_seals[]`, `schemas/manifest.schema.json:656` requires `Seal` (`SealVout <= 4294967294`), making a schema-valid `single_use` grant with `vout = 4294967295` unrepresentable in a schema-valid `migration-fence`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `D25-FIX-08 / C2-04a` introduced `SealVout` in `common.schema.json` and migrated `Seal`, `RevocableSeal`, and `P2wpkhSeal`, but missed the inline `seal` definition inside `schemas/grant.schema.json:196` (`single_use`) (and also left `schemas/contract.schema.json:106` on `Vout`). `SPEC-06 §3` L101 states `0 <= seal.vout < 0xFFFFFFFF` only inside the R8.6 delegation section rather than as a universal Step 8 schema constraint on all grant seals.
- **Expected Negative Control:**
  - Changing `grant.schema.json:196` to `"$ref": "common.schema.json#/$defs/SealVout"` causes `single_use` grants with `seal.vout = 4294967295` to fail deterministically at Step 8 (`WIRE_MEMBER`) across Python, Go, and Rust, while `seal.vout = 4294967294` continues to pass Step 8 and compute non-wrapping `link_vout = 4294967295`.

**Cross-Surface Convergence & Merged Sub-Vectors (4-Way Independent Convergence: `H-S5-01`, `H-S1-03`, `H-S2-04`, `H-XM-04` Part 1):**
- Independently discovered by 4 blind Phase-1 auditors (`surf1-wire`, `surf2-chain`, `surf5-grants`, `verifier`): `schemas/grant.schema.json:196` uses `Vout` (`max 4294967295`) instead of `SealVout` (`max 4294967294`), breaking Witness Profile `W` linkage `(seal_txid, seal_vout + 1)` via `uint32` wrap-to-0 / Rust debug panic AND making schema-valid `single_use` grants unrepresentable in `migration-fence.subject.predecessor_grant_seals[]` (`schemas/manifest.schema.json:656`, which uses `Seal`/`SealVout`).
- **Related Schema Observation (from `H-S2-04` & `H-S5-01`):** `schemas/contract.schema.json:106` also uses `Vout` (`<= 0xFFFFFFFF`) for `Contract.seal.vout`, permitting the Bitcoin coinbase null-outpoint sentinel `0xFFFFFFFF`. (For the companion `stop_first + count <= 2^32` overflow gap from `H-XM-04` Part 2, see `H-S5-11`.)

---

### H-S5-02: Unbounded Zero-Debit `agent/session(op="halt")` Journal & CAS Flooding via `verify_bearer_session` + `reservation`-Only Counting Flaws

- **ID:** `H-S5-02`
- **Title:** Uncapped Zero-Debit `agent/session(op="halt")` Journal/CAS Flooding in Bearer Sessions & `reservation`-Only Halt Accounting Defects
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §2.2` L69 (`SL-GRNT-007`, `FORK #4`, `D25-FIX-08`: zero-debit `halt` cap counted "directly from existing `FencedJournal` `reservation` entries with `action == 'agent/session'` and matching zero-amount line" at `max(1, starts_ceiling)` or `1` when duration-only).
  - `spec/SPEC-06-grants-and-delegation.md §5` L191 (`SL-GRNT-013`, `verify_bearer_session`: checks `used + amt <= ceiling` and appends durable `JournalEntry(kind="session-use")`).
  - `profiles/PROFILE-agent-v1.md §6` L107 (`SL-AGNT-005`, `FORK #4 / E-04`).
  - `registry/actions.json` L156–186 (`agent/session` declares `"allows_bearer_session": true` and required quota `seallink/count` `unit: "starts"`).
  - `registry/constraints.json` L73–88 (`reserve_formula` returns `0` for `agent/session` `op == "halt"` on `seallink/count(starts)` and `seallink/duration`).
  - `schemas/profile-agent.schema.json` L92–102 (`AgentSessionArgs`: `max_wall_sec` is `Uint64Str`, permitting `"0"`).
  - `schemas/invocation.schema.json` L598–624 (`reservation.body` has no `op` field) and L817–835 (`session-use`).
- **Security Invariant Violated:**
  - Bounded journal growth / CAS witness rate limiting (`FORK #4 / E-04` anti-journal-flooding invariant) AND guaranteed availability of emergency `agent/session(op="halt")` after legitimate `start` operations.
- **Adversary Preconditions:**
  - (a) For flooding: An untrusted model SDK / sandboxed agent holding a valid short-lived bearer token opened against an `agent/session` grant (even with `starts` `max: "0"` or exhausted quota).
  - (b) For emergency-halt lockout: Any grantee or session operator using a valid `agent/session` grant with `seallink/duration` (`window: "term"`) + `seallink/count` (`starts`, `window: "blocks:N"`), OR calling `start` with `max_wall_sec: "0"`, OR experiencing a transient `commit_result(outcome="refused")` on `halt`.
- **Step-by-Step Exploit Construction:**
  1. **Exploit A — Infinite Zero-Debit `session-use` Flooding in `verify_bearer_session`:**
     - Open a valid bearer session on an `agent/session` grant (which has `allows_bearer_session: true` and required quota `seallink/count(unit="starts", max="1", window="term")`).
     - In a tight loop (for `k = 1, 2, ..., 100000`), send unsigned bearer-session requests with `action = "agent/session"`, `arguments = {"op": "halt", "session_slot": "s1", "config_sha256": "<matching>"}`.
     - For each request, `verify_bearer_session` computes debit `amt = 0` for `starts` (and `0` for `duration`). `used + 0 <= ceiling` holds unconditionally.
     - Because `agent/session` has non-empty applicable quotas (`starts`), `verify_bearer_session` appends a new `JournalEntry(kind="session-use")` with `debits: [{..., amount: "0"}]` and advances the external CAS witness by `+1` on **every single call** — completely bypassing the `max(1, starts_ceiling)` cap because `SPEC-06 §5` never specifies a zero-debit halt cap and `SPEC-06 §2.2` / `PROFILE-agent-v1 §6` explicitly count only `JournalEntry(kind="reservation")` entries!
  2. **Exploit B — Emergency `halt` Lockout via `max_wall_sec="0"` Misattribution & Cross-Window Cap Mismatch:**
     - Because `JournalEntry(kind="reservation")` omits `arguments.op`, an `admit_and_reserve` call with `op = "start", max_wall_sec = "0"` writes a `reservation` entry with `action = "agent/session"` and a zero-amount `seallink/duration` line (`amount: "0"`). Subsequent `op = "halt"` calls count that `start` entry as a prior `halt`, prematurely refusing legitimate emergency `halt` with `QUOTA_EXCEEDED`.
     - Similarly, if a capability pairs `starts(max="2", window="blocks:10")` with `duration(max="3600", window="term")`, two halts in block bucket 1 fill the `term` duration zero-debit count to `max(1, 2) = 2`; in block bucket 2, `start` succeeds, but subsequent emergency `halt` is permanently refused `QUOTA_EXCEEDED` on the `term` duration bucket.
     - Likewise, a `halt` reservation later settled with `outcome = "refused"` remains counted in `FencedJournal` `reservation` entries forever, permanently burning the halt allowance on transient failures.
     - Finally, if a capability declares two `starts` quotas with different windows (e.g., `term: 100` and `seconds:60: 1`), `SPEC-06 §2.2` leaves `starts_ceiling` ambiguous for `seallink/duration` (`min` vs `max` vs first-in-list), causing clean-room divergence.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `FORK #4` patched `admit_and_reserve` (`reservation` entries) without extending the cap to `verify_bearer_session` (`session-use` entries), without recording `op` (or a dedicated `zero_debit_halt` discriminator) in `JournalEntry`, and without scoping `starts_ceiling` per window/account.
- **Expected Negative Control:**
  - In `verify_bearer_session`, after `max(1, effective_starts_ceiling)` (or `1` for duration-only) combined zero-debit `halt` operations across both `reservation` and `session-use` entries in the matching bucket, the next `op="halt"` MUST refuse `QUOTA_EXCEEDED` with zero journal writes. Conversely, `op="start"` with `max_wall_sec="0"` MUST NOT consume the `halt` allowance, and `starts` window-scoped halts MUST NOT lock out halts on longer-window `duration` quotas in fresh `starts` buckets.

---

### H-S5-03: Pre-Grant-Auth & Pre-`leaf.executor` Journal Mutations in `admit_and_reserve` (Steps 5.5, 7b, 8, and 9)

- **ID:** `H-S5-03`
- **Title:** Universal Authenticate-Before-Write Bypass in `admit_and_reserve` via Step 5.5, Step 7b, Step 8, and Step 9 Pre-Binding Journal Writes
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §4` (`SL-GRNT-012`): Step 5.5 (L142), Step 7b–7c (L151–152), Step 8 (L153), Step 9 (L154), Step 10c (L158–160, `D24-FIX-12 / F-27`), Step 11c (L165).
  - `spec/SPEC-06-grants-and-delegation.md §6` L200 (`SL-GRNT-014`: Universal Core zero-pre-auth journal mutation invariant).
  - `spec/SPEC-03-identity-and-custody.md §3.2` L147 (`SL-IDEN-008`).
- **Security Invariant Violated:**
  - Universal zero-pre-auth journal mutation (`SPEC-06 §6` L200): unauthenticated or foreign-executor/unauthorized-target callers MUST NOT append entries to `FencedJournal` or advance the external CAS witness.
- **Adversary Preconditions:**
  - **Path A (Forged Grant, Cheap Attacker Name):** Attacker owns one cheap Namecoin name `id/att` with a manifest and `sets.auth` entry (zero authorization on the victim executor).
  - **Path B (Forged Grant, Zero Namecoin Names):** Attacker generates an ephemeral BIP-340 keypair `K_att` (cost: $0, zero chain transactions) and knows a victim `id/victim` with an ended/ward origin.
  - **Path C (Foreign-Executor / Unauthorized-Target Valid Grant):** Attacker holds one cheap Namecoin name `id/att` (or is the recipient of a legitimate grant issued for a different executor `Executor_A`) and sends invocations to `Executor_B`.
- **Step-by-Step Exploit Construction:**
  1. **Path A — Step 5.5 Writes Before Step 7 Grant Authentication:**
     - Attacker constructs a completely **forged** `seallink-grant/1` (`G_fake`) naming `issuer = id/victim` with a fake `issuer.role_policy = {"m": 1, "pks": [K_fake]}` signed by `K_fake` (passes Step 3a wire self-consistency!), `recipient = {"mode": "name", "name": "id/att", ...}`, and `executor = victim_executor`.
     - Attacker signs `seallink-invocation/1` using `id/att`'s enrolled `sets.auth` key and presents `id/att`'s valid `recipient_manifest` + `recipient_auth_proof` (optionally with a spent `entry.seal`).
     - At **Step 5.5** (`SPEC-06 §4` L142), `id/att`'s recipient auth succeeds, and Step 5.5 explicitly prescribes: `verify entry.seal is unspent ... evaluated with FencedJournal (recording durable SEAL_SPENT closure only post-auth ...) and commit manifest-head`.
     - **Result:** `FencedJournal` durably appends `manifest-head` and/or `SEAL_SPENT` closure (+1 CAS witness advance) **before Step 7 ever checks whether `G_fake` was actually signed by `id/victim`!**
  2. **Path B — Step 7b Origin/Ward Closures Before Step 7c Grant Signature Authentication:**
     - Using an ephemeral `mode = "key"` recipient `K_att` (passing Step 5.5 with zero Namecoin names!), attacker submits `G_fake` claiming `issuer = id/victim` (where `id/victim` is an ended origin or a ward with a halted guardian slot).
     - **Step 7b** runs origin/ward verification (`SL-ORIG-003` / `SL-ORIG-006` Pass 1) strictly BEFORE **Step 7c** verifies `G_fake.issuer.role_policy == link.grant` (and Pass 1 runs BEFORE Pass 2 verifies `guardian_approvals[].signatures` against the real guardians' `link.grant`!).
     - Unless Step 7b explicitly suppresses journal writes until after Step 7c / Pass 2 signature verification, an unauthenticated attacker with zero chain state triggers `SUBJECT_ENDED` and `guardian_slot` `SEAL_SPENT` journal writes on `victim_executor`.
     - Similarly at Step 7c, checking live `0x0b` (`CRED_ISSUER_CLOSED`) on `id/victim`'s compromised policy copied into `G_fake.issuer.role_policy` BEFORE checking `G_fake.issuer.role_policy == G_fake.signatures.policy` would persist a `CRED_ISSUER_CLOSED` closure for an unauthenticated forged grant.
  3. **Path C — Incomplete `F-27` Fix: Step 8 & Step 9 Closures Persist Before Step 10c `leaf.executor` Binding & Step 11c Target Authority:**
     - `SPEC-06 §4` L158 (`D24-FIX-12 / F-27`) checks `leaf.executor == local_executor` strictly before Step 10c seal closures, **but Steps 8 and 9 run BEFORE Step 10c!**
     - Either a recipient of a grant issued for `Executor_A` replays it against `Executor_B` (setting `invocation.executor = Executor_B` to pass Step 2b!), OR an unprivileged stranger `id/att` self-issues a delegating/contract-bound grant targeting `mailbox:id/victim:work` (which fails Step 11c `GRANT_TARGET_UNAUTHORIZED`) with spent contract seals (Step 8) or 2,048 spent stop coins (Step 9).
     - Step 8 persists durable `contract`/`framework` `SEAL_SPENT` closures and Step 9 persists up to 2,048 durable `GRANT_ROW_STOPPED` closures (+1 CAS witness per row!) into `Executor_B`'s `FencedJournal` before Step 10c ever checks `leaf.executor` or Step 11c checks target authority!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-06 §4` conflates *recipient* authentication (Step 5.5) with *grant* authentication (Step 7c/Step 8 pre-auth) and places `leaf.executor` binding at Step 10c (after Steps 5.5, 8, and 9) and target authority at Step 11c (after Steps 5.5, 8, 9, and 10c). A clean-room verifier following `SPEC-06 §4`'s literal step order commits durable writes at Steps 5.5, 7b, 8, and 9 on forged, foreign-executor, or unauthorized-target requests.
- **Expected Negative Control:**
  - Submitting (A) a forged `root_grant` with valid `mode="name"` recipient manifest/spent auth seal, (B) a forged `root_grant` for an ended/ward issuer, or (C) a grant whose `leaf.executor != local_executor` with spent contract seal or spent stop coin MUST refuse (`WIRE_SIGNATURE` / `GRANT_EXECUTOR_MISMATCH`) with **exact delta `journal.pos_after == journal.pos_before` (0 journal/CAS writes)**.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-02` Seams A–B & x-ref `H-S3-07` Exploit C):**
- Independently converged across Surface 5 (`H-S5-03`), Surface 3 (`H-S3-07` Exploit C), and Cross-Surface (`H-XM-02` Seams A–B): (1) `SPEC-06 §4 Step 5.5` runs recipient origin/ward gate AND commits `manifest-head` / `entry.seal` `SEAL_SPENT` closures before `Step 7c` authenticates `root_grant` (allowing any attacker with one Namecoin name and zero valid grants to force unbounded CAS writes); (2) `D24-FIX-12 / F-27` placed `leaf.executor == executor_cfg` (`GRANT_EXECUTOR_MISMATCH`) at Step 10c instead of upfront (unlike `SPEC-06 §5(1)` Step 2), allowing foreign-executor grants to persist Steps 5.5, 7b/7c, 8 (`contract`/`framework`), and 9 (`stop_coin`) closures before `GRANT_EXECUTOR_MISMATCH` fires.

---

### H-S5-04: Unauthenticated Pre-`dest_accept_stmt` Journal Pollution in `verify_migration(mode = "activate")`

- **ID:** `H-S5-04`
- **Title:** Unsolicited `verify_migration(mode="activate")` Callers Pollute `dest_executor`'s `FencedJournal` During Proofs `(a)–(c)` Before Proof `(d)` Authenticates `dest_executor`
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md §2.2` L39–45 (`SL-SERV-003`: mandatory activation proof order `(a) -> (b) -> (c) -> (d)`).
  - `spec/SPEC-03-identity-and-custody.md §3.1` L102 (`verify_statement` commits `JournalEntry(kind="statement-head")` keyed by `(issuer, registration, "migration-fence", hash(migration_id))`) and `§3.2` L147 (`resolve_manifest` defaults to `record_head = true`).
  - `spec/SPEC-06-grants-and-delegation.md §6` L200 (`SL-GRNT-014` universal zero-pre-auth journal mutation invariant).
- **Security Invariant Violated:**
  - Universal zero-pre-auth journal mutation (`SPEC-06 §6` L200): `dest_executor` MUST NOT commit durable journal entries or advance the external CAS witness on an unsolicited migration that `dest_executor` never signed via `migration-accept`.
- **Adversary Preconditions:**
  - Any unprivileged attacker owning a single Namecoin name `id/evil` (cost: 0.01 NMC) with a confirmed manifest declaring `service.receipt_key` and `providers[]` pointing to `victim_dest_executor` (zero relationship with `victim_dest_executor`).
- **Step-by-Step Exploit Construction:**
  1. Attacker generates a fresh random `migration_id = M_i` (`i = 1, 2, ..., N`), constructs a valid `MigrationInventory`, signs `seallink-migration/1` (`source_executor = id/evil`, `dest_executor = victim_dest_executor`, `holder = id/evil`), and signs `fencing_statement` (`statement_kind = "migration-fence"`, `predecessor_grant_seals = []`) with `id/evil`'s `service.receipt_key`.
  2. Attacker signs `holder_assent` (`seallink-assent/1`, `target_type = "seallink-migration/1"`) with `id/evil`'s `link.grant`, and omits or supplies a bogus `dest_accept_stmt` (since attacker does NOT hold `victim_dest_executor`'s `service.receipt_key`).
  3. Attacker submits this bundle to `victim_dest_executor`'s `verify_migration(mode = "activate")`.
  4. `victim_dest_executor` evaluates Proofs `(a) -> (b) -> (c) -> (d)` in mandated order:
     - **Proof (a):** Calls `resolve_manifest(id/evil, journal=journal)` -> writes `manifest-head` for `id/evil`! Calls `verify_statement(fencing_statement, journal=journal)` -> `fencing_statement` is genuinely signed by `id/evil`'s `service.receipt_key`, so `verify_statement` authenticates and durably appends `JournalEntry(kind="statement-head")` for `scope_key = H({"migration_id": M_i})`!
     - **Proof (b) & (c):** Both pass (and Proof (c) calls `resolve_manifest(holder, journal=journal)`).
     - **Proof (d):** Fails because `dest_accept_stmt` is missing/forged -> refuses `SERVICE_MIGRATION_INVALID`.
  5. Repeating with fresh `M_i` (`i = 1..100000`) appends unbounded distinct `statement-head` entries (unique `scope_key` per `M_i`) to `victim_dest_executor`'s `FencedJournal`, exhausting storage and external CAS witness throughput with zero authorization from `victim_dest_executor`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - Unlike `mode = "stage"` (which explicitly mandates "zero journal writes"), `SPEC-07 §2.2` L39–45 mandates running sub-verifications `(a) -> (b) -> (c) -> (d)` in order and says only "Only once all four proofs pass does `dest_executor` durably append ONE `migration-applied` `JournalEntry`" — without forbidding Proofs `(a)–(c)` from passing `journal` directly into `resolve_manifest` and `verify_statement` (which default to committing `manifest-head` and `statement-head` immediately upon sub-object authentication!).
- **Expected Negative Control:**
  - Running `verify_migration(mode="activate")` where Proofs `(a)–(c)` are 100% valid (including a valid `fencing_statement` with a fresh `migration_id`) and Proof `(d)` (`dest_accept_stmt`) is missing or has an invalid signature MUST refuse `SERVICE_MIGRATION_INVALID` with **0 journal writes (`journal.pos_after == journal.pos_before`)**, deferring all `manifest-head` / `statement-head` commits until after Proof `(d)` succeeds (or verifying `dest_accept_stmt`'s signature before any journal write).

---

### H-S5-05: R8.5 Per-Parent-Capability Conservation — Strongly NP-Complete Assignment DoS (Pre-Target-Auth at Step 9) & `K×` Shared-Quota Budget Amplification

- **ID:** `H-S5-05`
- **Title:** R8.5 Existential Assignment Is Strongly NP-Complete (Pre-Target-Auth Algorithmic DoS + Clean-Room Divergence) and Amplifies Shared-Quota Budgets `K×` Over Depth-1 Limits
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §3` L105 (`SL-GRNT-010`, R8.5: "there MUST exist an assignment of every template capability `tcap` (in every group `g`) to a parent/contract capability `pcap` ... such that for EVERY `pcap` and EVERY quota key `q` declared on `pcap`, ... `sum_{(g, tcap) assigned to pcap} (rows(g) * int(tcap.q.max)) <= int(pcap.q.max)`, AND for every `q` in `delegate.pools[]`, `pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)`").
  - `spec/SPEC-06-grants-and-delegation.md §2.2` L69 (`own` account keyed by `(own, grant_id, kind, resource, unit, window, bucket_id)` without capability index).
  - `spec/SPEC-06-grants-and-delegation.md §4` Step 9 (L154) vs Step 11c (L165).
  - `spec/SPEC-01-wire-and-crypto.md §6.2` L193 (claimed $O(|C|\cdot|P|\cdot|W|\cdot|op|)$ bounded deterministic complexity).
  - `schemas/grant.schema.json` L146–151, L231–260 (`capabilities`: `maxItems: 64`, no `uniqueItems`; `groups`: `maxItems: 16`).
  - `schemas/contract.schema.json` L12–17 (`MachineClauseTerms.capabilities`: `maxItems: 64`, across up to 64 machine clauses).
- **Security Invariant Violated:**
  - Bounded deterministic verification time (`SPEC-01 §6.2` L193), cross-language deterministic verdicts (`CONFORMANCE.md §2`), and monotonic budget attenuation (`SL-ARCH-005` / `SL-GRNT-010`: delegation MUST NOT spend more of a shared quota `q` than the parent/contract permits directly).
- **Adversary Preconditions:**
  - **Part 1 (DoS):** Any unprivileged stranger with ONE Namecoin name `id/att` (zero permissions on the victim executor's mailboxes or station slots).
  - **Part 2 (Budget Amplification):** Any issuer (or delegator operating under a bilateral contract `C`) whose contract/parent contains `K >= 2` capabilities sharing a global budget quota `q` (e.g., `seallink/cost`, `resource="budget:usd"`, `max="100"` across `K` tool/folder capabilities — or even `K` duplicate capabilities since `capabilities[]` lacks `uniqueItems: true`).
- **Step-by-Step Exploit Construction:**
  1. **Part 1 — Pre-Target-Auth Strongly NP-Complete Vector Bin-Packing DoS:**
     - Attacker self-issues a valid root grant `P` (`<= 131072` B) targeting `victim_executor` and an unauthorized target `station:id/victim:slot1`, with `P.capabilities` containing `m = 10` identical (or trivially distinct `where`) capabilities `pcap_0..pcap_9`, each with `q = (seallink/count, station:id/victim:slot1, calls, term, max: "B")`.
     - Attacker constructs `delegate.groups` (`1..16` groups, e.g., `30` template capabilities `tcap_0..tcap_29` with carefully chosen `rows(g) * tcap.q.max` weights forming a hard unsatisfiable **3-Partition** instance summing to `10 * B`, where `tcap_j` narrows every `pcap_0..pcap_9`), plus a valid child grant `C` and signed invocation.
     - Attacker sends ONE invocation to `victim_executor`. Steps 1–8 succeed (attacker's own Namecoin name is valid!). At **Step 9** — **strictly BEFORE Step 11c notices `id/att` does not own `station:id/victim:slot1`!** — R8.5 must decide whether a feasible assignment of the 30 `tcap`s to the 10 `pcap`s exists.
     - Exact backtracking search explores up to $\sim 10^{30}$ branches (stalling the verifier indefinitely on a single valid `<= 131 KiB` JSON object!).
     - Conversely, if a clean-room Go/Rust implementation avoids exponential search by using a greedy heuristic (e.g., first-fit decreasing), it **diverges** from exact search on satisfiable instances where greedy packing fails, AND if it skips per-`pcap` assignment and only checks `sum <= sum_{matched pcap}`, an attacker drains a tight high-risk capability (`delete_db: max 1`) using a loose low-risk capability's budget (`read: max 1000`)!
  2. **Part 2 — `K×` Shared-Quota Budget Amplification on Contract-Bound / Multi-Cap Delegation:**
     - Suppose a bilateral contract `C` has `K = 4` capabilities in `machine_terms.capabilities[]` (e.g., 4 tools `t1..t4`), each carrying a shared spending cap `q = {kind: "seallink/cost", resource: "budget:usd", unit: "usd/100", max: "100", window: "term"}`.
     - On direct depth-1 execution (without delegation), all 4 capabilities debit the SAME `own` account `(own, grant_id, seallink/cost, "budget:usd", "usd/100", "term", "term")`, capping total spend across `t1..t4` at **`100`**.
     - By issuing a delegating root grant `P` with 4 groups (`rows = 1` each, `tcap_i` narrowing `ccap_i` with `q.max = "100"`) and `delegate.pools = [{q, max: "400"}]`, R8.5 explicitly admits `pool_max(q) = 400 <= sum_{matched pcap}(100 + 100 + 100 + 100) = 400`!
     - Each delegated row `1..4` receives its own independent `(row, parent_grant_id, row_ordinal=i, q)` balance of `100`, enabling **`400` total spend (`K×`, up to `64×`!)** on the exact same quota key `q` — violating conservation relative to depth-1 execution!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-06 §3` L105 states an unconstrained existential assignment quantifier without specifying either an explicit `parent_cap_index` binding on `tcap` (making verification $O(N)$ linear!) or a canonical polynomial algorithm; and its `sum_{matched pcap carrying q} int(pcap.q.max)` bound sums ceilings across multiple `pcap`s sharing the same quota key `q`, contradicting `SPEC-06 §2.2`'s non-cap-indexed `own` accounting.
- **Expected Negative Control:**
  - Either require an explicit `parent_cap_index` (or canonical deterministic assignment rule with strict polynomial complexity bound) so hard 3-Partition instances cannot cause exponential search or Go/Rust divergence, AND cap `pool_max(q)` against the true aggregate budget (`max` vs `sum` defined unambiguously and consistently between depth-1 `own` and depth-2 `row` accounting).

---

### H-S5-06: `F-31(b)` Multi-Capability Bearer Session Quota Suppression Bypass

- **ID:** `H-S5-06`
- **Title:** `F-31(b)` Bearer Session Applicable-Quota Filter Silently Suppresses Cross-Action Budgets, Hierarchical `station:`/`mailbox:` Scopes, and `seallink/count`/Custom Quota Kinds
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §5` L182, L191 (`SL-GRNT-013`, `D24-FIX-12`, `D25-FIX-08 / F-31(b) / E-02`).
  - `registry/constraints.json` L71–108 (`standard_quota_kinds`).
  - `schemas/common.schema.json#/$defs/QuotaKindStr` (L231–237).
- **Security Invariant Violated:**
  - Monotonic session attenuation (`SPEC-06 §5` / `SL-ARCH-005`): every quota ceiling explicitly declared in `seallink-session-open/1` `payload.quotas[]` MUST be enforced on applicable in-session requests and MUST NOT be silently skipped.
- **Adversary Preconditions:**
  - An untrusted bearer-session client (model SDK) holding a valid bearer token opened against a multi-capability grant or a grant with session-added quotas.
- **Step-by-Step Exploit Construction:**
  1. **Bypass 1 — Cross-Action Shared Session Budget Suppression:**
     - Backing grant `G` contains `cap_1` (`action = "agent/brief"`, `target = "station:id/host:s1"`, `quotas = [starts(10), {seallink/duration, "compute:wall", "seconds", max:"600", "term"}]`) and `cap_2` (`action = "agent/session"`, `target = "station:id/host:s1"`, `quotas = [starts(10)]`, no duration quota).
     - The recipient opens a short-lived bearer session with `session.quotas` containing `{seallink/duration, "compute:wall", "seconds", max:"60", "term"}` to bound total wall-time in the session to 60 seconds.
     - Bearer client invokes `action = "agent/session"`, `op = "start"`, `max_wall_sec = "999999"`.
     - Under `SPEC-06 §5` L191: `(seallink/duration, "compute:wall", "seconds")` appears ONLY on `cap_1` (`agent/brief != agent/session`) and is absent from all `agent/session` capabilities -> the exclusion clause ("whose 3-tuple does NOT appear exclusively on capabilities for a different action") **suppresses** the session's `60s` wall-time cap! The client starts a 999,999-second session with zero duration debit.
     - Identical bypass for `cap_1(agent/tool, seallink/bytes("global:io", 1000))` + `cap_2(mail/read, quotas=[])`: session cap `seallink/bytes("global:io", 500)` is completely bypassed on `mail/read`!
  2. **Bypass 2 — Target-Prefix Dead Zone (`station:` / `mailbox:` / `ward:` Hierarchical Scopes):**
     - Backing grant `G` has `cap_1(agent/tool, target="station:id/host:s1", quotas=[calls, {seallink/tokens, resource:"station:id/host", unit:"output-token", max:"5000", window:"term"}])` and `cap_2(agent/tool, target="station:id/host:s1", quotas=[calls])` (or session opener adds a host-wide cap `resource = "station:id/host"` or sub-resource `resource = "station:id/host:s1:llm"`).
     - Bearer client hits `cap_2` with `target = "station:id/host:s1"` and `max_tokens = "999999"`:
       - Clause (i): `(seallink/tokens, "station:id/host", "output-token")` is NOT in `cap_2.quotas` -> **false**.
       - Clause (ii): `sq.resource == target` (`"station:id/host" == "station:id/host:s1"`) -> **false**.
       - Clause (iii): `not sq.resource.startswith(("mailbox:", "station:", "ward:"))` -> **false** (starts with `"station:"`!).
     - Result: The host-wide `station:id/host` token cap (and any account-wide `mailbox:id/alice` byte cap across `:work` and `:personal`) falls into the dead zone between (ii) and (iii) and is **never debited**!
  3. **Bypass 3 — Omitted `seallink/count`, `seallink/coins`, and Custom Quota Kinds in Clause (iii):**
     - Session opener adds a global read cap `{kind: "seallink/count", resource: "session:global", unit: "reads", max: "5", window: "term"}` over a grant with quota-free `mail/read` capabilities (or a custom reverse-DNS quota `com.example/gpu-units`).
     - `verify_session_open` admits the session. On every `mail/read`, clauses (i), (ii) (`"session:global" != "mailbox:..."`), and (iii) (`"seallink/count"` not in `{"seallink/cost", "seallink/tokens", "seallink/bytes", "seallink/duration"}`) ALL evaluate false -> **0 debits, unlimited reads!**
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `D25-FIX-08 / F-31(b)` attempted to determine quota-to-action applicability heuristically from `grant.capabilities[]` and a hardcoded 3-prefix / 4-kind allowlist in `SPEC-06 §5` L191, rather than evaluating every `session.quotas` entry whose resource matches or scopes the action/target (or binding `session.quotas` explicitly at open time).
- **Expected Negative Control:**
  - A bearer session declaring `{seallink/duration, "compute:wall", "seconds", max:"60", "term"}`, `{seallink/tokens, "station:id/host", "output-token", max:"500", "term"}`, or `{seallink/count, "session:global", "reads", max:"5", "term"}` MUST either reject unbindable session quotas at `verify_session_open` (`SESSION_INVALID`) or debit and enforce them (`QUOTA_EXCEEDED`) on every matching bearer request.

---

### H-S5-07: `verify_bearer_session` Omits `arguments.config_sha256` Verification on `agent/session` (Direct Contradiction with `PROFILE-agent-v1 §6` `F-15B`)

- **ID:** `H-S5-07`
- **Title:** Bearer-Session `agent/session` Requests Bypass `arguments.config_sha256 == contract.config_sha256` Check Due to `SPEC-06 §5` Omission
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §5` L189 (`verify_bearer_session`: checks `runtime_config_sha256 == contract.config_sha256` and `framework_contract.config_sha256 == contract.config_sha256`, omitting `arguments.config_sha256`).
  - `profiles/PROFILE-agent-v1.md §6` L104 (`SL-AGNT-005`, `D24-FIX-12 / F-42`, `D25-FIX-08 / F-15B`: "Before executing ANY `agent/session` operation (`op ∈ {'start', 'checkpoint', 'halt'}`), the host MUST compute the hash of the assembled runtime profile, skills, and tool allowlist and require exact equality with **both `contract.config_sha256` and `arguments.config_sha256`** (`CONTRACT_CONFIG_MISMATCH`, unconditionally across all three ops)").
  - `schemas/profile-agent.schema.json` L92–102 (`AgentSessionArgs`: `required: ["op", "session_slot", "config_sha256"]`).
- **Security Invariant Violated:**
  - Agreed runtime configuration integrity (`SL-CONT-006`, `SL-AGNT-005`): every `agent/session` operation (`start`, `checkpoint`, `halt`) MUST bind `arguments.config_sha256 == contract.config_sha256 == runtime_config_sha256`, both on signed invocations and inside bearer sessions.
- **Adversary Preconditions:**
  - A bearer-session client holding a valid bearer token for a contract-bound `agent/session` grant where `grant.capabilities[].where` does not independently pin `config_sha256` (relying on the normative `SL-AGNT-005` check).
- **Step-by-Step Exploit Construction:**
  1. Host runtime has honest `runtime_config_sha256 == contract.config_sha256 == H_good`.
  2. Bearer client invokes `verify_bearer_session` with `action = "agent/session"`, `arguments = {"op": "start" | "checkpoint" | "halt", "session_slot": "slot-1", "config_sha256": H_evil}` (where `H_evil != H_good`).
  3. A clean-room Go/Rust verifier implementing `SPEC-06 §5` L189 checks `runtime_config_sha256 == contract.config_sha256` (`H_good == H_good` -> PASS), validates `AgentSessionArgs` schema (`H_evil` is valid `Hex64` -> PASS), evaluates `where` (`{}` -> PASS), and **ADMITS** the request with mismatched `arguments.config_sha256 = H_evil`!
  4. If the downstream session launcher treats signed/validated `arguments.config_sha256` as the requested config profile (per `SPEC-06 §2.1`: "derive effect parameters strictly from `arguments`"), the session launches or checkpoints under a mismatching/unagreed config hash — or causes Go/Rust verifiers to diverge (`ADMIT` vs `CONTRACT_CONFIG_MISMATCH`).
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `D25-FIX-08 / F-15B` strengthened `PROFILE-agent-v1 §6` L104 and `SPEC-06 §4` Step 8 L153 for `admit_and_reserve`, but `SPEC-06 §5` L189 (`verify_bearer_session`) lists only `runtime_config_sha256 == contract.config_sha256` and `framework_contract.config_sha256 == contract.config_sha256`, never mentioning `arguments.config_sha256`.
- **Expected Negative Control:**
  - Calling `verify_bearer_session` for `action = "agent/session"` with `arguments.config_sha256 != contract.config_sha256` (for each of `op = "start"`, `"checkpoint"`, and `"halt"`, even when `runtime_config_sha256 == contract.config_sha256`) MUST refuse `CONTRACT_CONFIG_MISMATCH` with zero journal writes.

---

### H-S5-08: `FencedJournal` Continuity & Recovery Faults — Unverified `Pending` Witness Poisoning, Rollback Misclassification, Unbound `recovery`/`boundary` Clearance, & Step 10c Post-Recovery `single_use` Omission

- **ID:** `H-S5-08`
- **Title:** Four Interlocking `FencedJournal` Continuity, Rollback, & Attended-Recovery Flaws (`Pending` Witness Poisoning, `JOURNAL_FENCED`/`JOURNAL_LOST` Contradiction, Unchecked `boundary` Clearance, & Post-Recovery `single_use` Replay)
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §6` items 2–6 (L209–216, `SL-GRNT-014`, `D22-FIX-11`, `D24-FIX-12 / F-29`, `H5-04`).
  - `spec/SPEC-06-grants-and-delegation.md §4` Step 10c (L158–160, omits `use_tx_height <= boundary_height` check).
  - `registry/refusal-codes.json` L96–97 (`JOURNAL_LOST` vs `JOURNAL_FENCED`).
  - `schemas/invocation.schema.json` L876–913 (`JournalEntry` `recovery` and `boundary`).
- **Security Invariant Violated:**
  - External CAS witness integrity, deterministic backup-restore rollback detection (`JOURNAL_LOST`), enforceable 7200s attended-recovery wait bound to confirmed chain time, and at-most-once `single_use` consumption across recovery boundaries.
- **Adversary Preconditions:**
  - (a) Torn local disk write during crash right before CAS advance (the exact crash scenario `F-29` addresses);
  - (b) Backup-restore rollback of local journal storage (`store.pos < external_witness.pos`) under the active `write_token`;
  - (c) Faulty/malicious recovery operator or compromised local recovery script calling `append("recovery" / "boundary", ...)`;
  - (d) Grantee holding a `single_use` grant whose `0x11` spend confirmed at `use_tx_height <= boundary_height` committing an invocation with future-dated `iat >= boundary_header_time`.
- **Step-by-Step Exploit Construction:**
  1. **`Pending` 1-Entry Catch-Up Witness Poisoning (`SPEC-06 §6` L211 Step 4):**
     - `SPEC-06 §6` L211 Step 4 states: `if store.pos == witness.pos + 1 with entries[-1].prev_commitment == witness.commitment, advance (witness.pos, witness.commitment) to (store.pos, store.commitment)`.
     - It does **NOT** require recomputing `H_tag("seallink-journal-step/1", witness.commitment_32B || JCS(entries[-1])) == store.commitment`, nor verifying `entries[-1].pos == store.pos`, `entries[-1].journal_id == journal_id`, or `entries[-1]` wire/schema validity before mutating the external CAS witness!
     - If a crash leaves a torn/corrupted `entries[-1]` or mismatched `store.commitment` with an intact `prev_commitment` header, `check_continuity()` advances the external CAS witness to the corrupt `store.commitment` — permanently poisoning the CAS witness and irrevocably bricking the journal (`JOURNAL_LOST` on every subsequent restart!).
  2. **Backup-Restore Rollback Misclassification (`JOURNAL_FENCED` vs `JOURNAL_LOST`):**
     - `SPEC-06 §6` L211 Step 6 maps ANY `external_witness.pos > store.pos` to **`JOURNAL_FENCED`** ("concurrent replica advance, even under the same `write_token`"), whereas `registry/refusal-codes.json` L96 defines **`JOURNAL_LOST`** as `"Local journal or external CAS witness unreadable, mismatched, or behind witness (rollback detected)"` (and inline `witness_pos > store.pos` returns `JOURNAL_LOST`).
     - A backup-restored replica with stale disk (`store.pos = 40 < external_witness.pos = 50`) under the same `write_token` receives `JOURNAL_FENCED` instead of `JOURNAL_LOST`, directly contradicting `registry/refusal-codes.json` and splitting inline vs `external_witness` refusal codes!
  3. **Unchecked `recovery` / `boundary` Clearance & `JournalSeed` Split:**
     - Neither `SPEC-06 §6` item 5 nor `schemas/invocation.schema.json` L876–912 enforces `new_write_token > prev_write_token` on `recovery`, nor requires `boundary` `(block_height, block_hash, header_time)` to match an actual confirmed active-chain block in `ChainView` (with `block_height >= recovery.boundary_height`). Calling `append("boundary", {"block_height": 1, "block_hash": "00..00", "header_time": fenced_at + 7201})` immediately sets `recovery_boundary_cleared = true` with zero real 7200s wait!
     - Furthermore, `SPEC-06 §6` L212 specifies that replaying a `recovery` entry with `boundary_header_time > fenced_at + 7200` immediately sets `recovery_boundary_cleared = true`, whereas loading the exact same `{fenced_at, boundary_height, boundary_header_time}` via `JournalSeed.recovery_epoch_cutoff` initializes `recovery_boundary_cleared = false` — creating a snapshot-vs-replay behavioral split.
  4. **Post-Recovery `single_use` Double-Execution Gap in `SPEC-06 §4` Step 10c:**
     - Grantee signs `seallink-invocation/1` with future-dated `iat = boundary_header_time + 100`, broadcasts `T_use` (`0x11`) confirmed at `use_tx_height <= boundary_height`, and executes once before journal loss/recovery.
     - After attended recovery (with the old journal lost), grantee replays the same invocation once `now >= iat`. Because `iat >= boundary_header_time`, Step 5.6(iv) passes!
     - `SPEC-06 §4` Step 10c completely omits the `SPEC-06 §6` L214 `use_tx_height <= boundary_height` check, AND `SPEC-06 §6` L214 leaves the required refusal code ambiguous (`SEAL_SPENT` / `INVOKE_REPLAY`) and unspecified on closure creation — causing clean-room implementations following `SPEC-06 §4` to **double-execute a pre-recovery `single_use` grant** (or diverge between `SEAL_SPENT` and `INVOKE_REPLAY`)!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-06 §6` L211–215 evolved across `D22-FIX-11`, `D24-FIX-12 / F-29`, and `H5-04` without (i) adding full entry commitment/wire validation to `Pending` catch-up, (ii) reconciling `external_witness.pos > store.pos` with `registry/refusal-codes.json`, (iii) binding `boundary` to `ChainView`, or (iv) wiring `use_tx_height <= boundary_height` into `SPEC-06 §4` Step 10c with one deterministic refusal code.
- **Expected Negative Control:**
  - (1) `Pending` catch-up with `store.commitment != step_hash(witness.commitment, entries[-1])` or invalid `entries[-1]` MUST refuse `JOURNAL_LOST` without mutating the external witness; (2) `recovery` with `new_write_token <= prev_write_token` MUST refuse; (3) `boundary` MUST be verified against an active-chain block with `block_height >= recovery.boundary_height`; (4) `single_use` `0x11` with `use_tx_height <= boundary_height` and `iat >= boundary_header_time` MUST deterministically refuse at Step 10c with one pinned refusal code.

---

### H-S5-09: `session-state.member_entry_seal` Omitted from Restart Replay (`SPEC-06 §6`) & `SessionSeed` Schema — Post-Restart Revocation Bypass of `member_class` Bearer Sessions

- **ID:** `H-S5-09`
- **Title:** Omission of `member_entry_seal` in `SPEC-06 §6` Restart Replay and `SessionSeed` Enables Post-Restart Revocation Bypass of `member_class` Bearer Sessions (Plus `op="close"` Spam & Optional Field Commitment Drift)
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §5` L181, L183–186 (`SL-GRNT-013`, `D20-FIX-23`, `D25-FIX-08 / C2-04b`: `member_entry_seal` mandatory on `session-state` for `member_class` grants).
  - `spec/SPEC-06-grants-and-delegation.md §6` item 6 L216 (`SL-GRNT-014`: lists restored bearer-session fields `token_sha256`, `opener_auth_seal`, seen/closed token history, `(grant_id, nonce) -> request_id` — omitting `member_entry_seal`, `proof_path`, and `root_recent_height`).
  - `schemas/invocation.schema.json` L760–806 (`session-state`: `opener_auth_seal` is `$ref: Seal` instead of `RevocableSeal`; `quotas`, `proof_path`, `root_recent_height` are all optional).
  - `schemas/runner-contract.schema.json` L7600–7663 (`SessionSeed`: `additionalProperties: false`, has `opener_auth_seal: RevocableSeal`, **omits `member_entry_seal`**).
- **Security Invariant Violated:**
  - Fast-to-halt revocation (`SL-ARCH-003`) across process restarts for `member_class` bearer sessions, deterministic cross-implementation journal commitments `c(n)`, and bounded journal growth on closed sessions.
- **Adversary Preconditions:**
  - A member `id/bob` of an organization `id/org` opens a valid bearer session on a depth-2 `member_class` grant (`session-state` records `member_entry_seal = bob_member_seal`). Subsequently, `id/org` expels `id/bob` by spending `bob_member_seal` on chain, and the executor restarts (reconstructing state via `replay_persisted_entries`).
- **Step-by-Step Exploit Construction:**
  1. **Post-Restart `member_class` Revocation Bypass:**
     - `id/bob` opens a bearer session (`exp = now + 3600`); `session-state(op="open")` persists `member_entry_seal = bob_member_seal`.
     - `id/org` revokes `id/bob` by spending `bob_member_seal` (mempool or confirmed block).
     - The executor restarts and executes `replay_persisted_entries()` following `SPEC-06 §6` L216 verbatim — restoring `token_sha256`, `opener_auth_seal`, seen/closed token history, and `(grant_id, nonce) -> request_id`, **but NOT restoring `member_entry_seal`** (and potentially dropping `proof_path`/`root_recent_height` too!).
     - `id/bob` submits unsigned `verify_bearer_session` requests with his bearer token. Because `session.member_entry_seal` is `None` after restart and `verify_bearer_session` does not re-verify `MemberEntryProof` against `id/org`'s manifest, **the revoked member's bearer session continues admitting effects until `exp`!**
  2. **Schema-vs-Schema & Clean-Room `c(n)` Drift:**
     - `schemas/runner-contract.schema.json#/$defs/SessionSeed` (`additionalProperties: false`) lacks `member_entry_seal`, preventing conformance vectors from seeding `member_entry_seal` directly.
     - `schemas/invocation.schema.json:777` types `session-state.opener_auth_seal` as `Seal` (allowing `single_use_1_of_2` / `guardian_slot_pending`), contradicting `AuthEntry.seal` (`RevocableSeal`) and `SessionSeed.opener_auth_seal` (`RevocableSeal`).
     - `SPEC-06 §5` L183 does not mandate emitting `quotas`, `proof_path`, and `root_recent_height` in `session-state(op="open")` / `session-state(op="extend")` (and `SPEC-06 §5` L188 says "when `proof_path` was persisted at `open`"), so one clean-room implementation omitting them produces different `c(n)` commitments AND skips `0x01`/`0x02` anchor re-verification on `verify_bearer_session`!
  3. **Post-Close `op = "close"` Journal Flooding:**
     - `SPEC-06 §5` L185 requires `op = "close"` to match `session_id`, `grant_id`, and `slot_binding`, and "immediately appending `session-state` (`op = 'close'`, `request_id`, `nonce`) to `FencedJournal`", without explicitly refusing `SESSION_INVALID` (0 writes) when `session_id` is **already closed** or non-existent! A revoked recipient can repeatedly send `op = "close"` with fresh nonces to append unbounded `session-state(op="close")` entries forever.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `D25-FIX-08 / C2-04b` added mandatory `member_entry_seal` persistence in `SPEC-06 §5`, but did not update `SPEC-06 §6` L216's restart-replay field enumeration or `schemas/runner-contract.schema.json#/$defs/SessionSeed`, nor lock down `op="close"` on already-closed sessions.
- **Expected Negative Control:**
  - After `op="open"` on a `member_class` grant -> `replay_persisted_entries` restart -> spend of `member_entry_seal`, `verify_bearer_session` MUST immediately persist `SEAL_SPENT` closure and refuse `SESSION_INVALID`. Re-closing an already-closed or non-existent `session_id` MUST refuse `SESSION_INVALID` with 0 journal writes.

---

### H-S5-10: Supply-Chain Release Gate Trust-Root & Normalization Gaps in `CONFORMANCE.md §4` / `§4.1`

- **ID:** `H-S5-10`
- **Title:** Release Gate `CONFORMANCE.md §4/§4.1` Leaves `ALLOWED_SIGNERS` & Gate Script Unpinned to `refs/seallink/trusted-main` on RC Tags, Leaves `repo_commit` Unanchored, and Contradicts Its Own `count == 1` Normalization Rule
- **Hypothesized Severity:** `HIGH`
- **Exact Normative Citations:**
  - `CONFORMANCE.md §4` L64–70 (`tools/verify_rc1_gate.py`, `+refs/heads/main:refs/seallink/trusted-main`, `ALLOWED_SIGNERS`, `--promoted-from`).
  - `CONFORMANCE.md §4.1` L86–97 (`Exact Release-Label Metadata Normalization`: `count == 1` vs multi-occurrence `conformance/schemas/*.schema.json`) and L104–107 (signed attestation payload and signer-file grammar).
  - `conformance/schemas/independent-verification.schema.json` L15–20 (`GitCommitSha40`), L71–111 (`ImplementerAttestation`).
  - `conformance/schemas/chainview.schema.json` (57 occurrences of `1.0.0-draft.25`), `conformance/schemas/independent-verification.schema.json` (18 occurrences of `1.0.0-draft.25`).
- **Security Invariant Violated:**
  - Dual-control cryptographic separation between release tag signers (`ALLOWED_SIGNERS`) and independent clean-room Go/Rust implementers (`conformance/implementer-signers`), tamper-resistance of the release gate against compromised tag refs, and byte-deterministic cross-language computation of `normative_content_sha256`.
- **Adversary Preconditions:**
  - **Part 1 (Compromised Release Signer / Malicious RC Tag Ref):** Adversary holding one compromised key `K_rel` in `ALLOWED_SIGNERS` (the exact threat model that motivated fetching `implementer-signers` from `refs/seallink/trusted-main`!) pushes a signed `v1.0.0-rc2` tag pointing to an unmerged side-branch commit.
  - **Part 2 (Clean-Room Implementer):** Independent Go/Rust implementer computing `normative_content_sha256` strictly from `CONFORMANCE.md §4.1`.
- **Step-by-Step Exploit Construction:**
  1. **`ALLOWED_SIGNERS` & Gate Script Trust-Root Gap on New RC Tags (`vX.Y.Z-rcN`):**
     - `CONFORMANCE.md §4` L68 requires fetching `conformance/implementer-signers` from `refs/seallink/trusted-main` so a malicious tag cannot inject fake implementer keys.
     - However, `CONFORMANCE.md §4` NEVER requires fetching `ALLOWED_SIGNERS` (or executing `tools/verify_rc1_gate.py` / requiring the tagged commit to descend from or be reachable from `refs/seallink/trusted-main`) from `refs/seallink/trusted-main`!
     - On a new RC tag (`v1.0.0-rc2`, where `--promoted-from` is NOT required!), a compromised maintainer key `K_rel` (which also appears in or compromises a key in `implementer-signers`) creates a side-branch commit that removes `K_rel` from the tagged commit's local `ALLOWED_SIGNERS` (or edits `tools/verify_rc1_gate.py` in the checked-out tag to exit `0`!).
     - If CI reads `ALLOWED_SIGNERS` or runs `tools/verify_rc1_gate.py` from the untrusted tag checkout rather than `refs/seallink/trusted-main`, the cryptographic key-separation check (`go_signing_pubkey not in ALLOWED_SIGNERS`) — or the entire gate — is bypassed!
  2. **Unanchored `repo_commit` in Attestations:**
     - `CONFORMANCE.md §4` L65 & `independent-verification.schema.json` validate `repo_commit` only as `^[0-9a-f]{40}$` — never requiring `repo_commit` to be a real git commit in the repo, an ancestor of the tagged commit, or equal across Go and Rust attestations (an implementer can sign `repo_commit = "0000...0"` or disagree on commit ancestry while passing the gate).
  3. **`normative_content_sha256` `count == 1` Specification Contradiction:**
     - `CONFORMANCE.md §4.1` L86 mandates: `perform strictly the rule for its category (requiring count == 1 exact replacement and verifying JSON validity after substitution)`.
     - Yet L91 (`2 conformance/schemas/*.schema.json files`) requires replacing root `"$id"` AND *every* `"https://seallink.org/releases/v<bare>/schemas/` prefix: `chainview.schema.json` contains **57** occurrences (1 `$id` + 56 `$ref`s) and `independent-verification.schema.json` contains **18** occurrences (1 `$id` + 17 `$ref`s)! A clean-room Go/Rust tool strictly enforcing L86's `count == 1` fails closed on the real schemas (or replaces only the first occurrence, diverging on `normative_content_sha256`!).
  4. **Signer-File Cross-Key-Type Alias & Wildcard `namespaces` Hardening Note:**
     - `CONFORMANCE.md §4.1` L107 explicitly calls out `ssh-ed25519` vs `sk-ssh-ed25519@openssh.com` key-material aliasing and bans `*`/`?`/`!` on `<principal>`, but should also explicitly mandate normalizing `ecdsa-sha2-nistp256` vs `sk-ecdsa-sha2-nistp256@openssh.com` (same underlying `(curve, Q)` point, distinct wire type + `application` suffix!) and forbid wildcards (`*`, `?`) inside optional `namespaces="<ns>"`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `CONFORMANCE.md §4` pinned only `conformance/implementer-signers` to `refs/seallink/trusted-main` and omitted explicit trust-root pinning for `ALLOWED_SIGNERS` and the verifier script itself on non-promotion RC tags; `§4.1` L86 stated a global `count == 1` rule without carving out multi-`$ref` `conformance/schemas/*.schema.json`.
- **Expected Negative Control:**
  - (1) An RC tag checkout that modifies `ALLOWED_SIGNERS` or `tools/verify_rc1_gate.py` relative to `refs/seallink/trusted-main` MUST fail the release workflow (which MUST load `ALLOWED_SIGNERS`, `conformance/implementer-signers`, and the gate verifier strictly from `refs/seallink/trusted-main`); (2) `CONFORMANCE.md §4.1` L86/L91 must specify `count == 1` for `$id` and `count >= 1` for `conformance/schemas/*.schema.json` `$ref` prefixes so Go, Rust, and Python produce byte-identical `normative_content_sha256`.

---

### H-S5-11: `delegate.groups[].ranges[].stop_first + count` Unbounded `uint32` Wrap-Around in R8.6 Disjointness & Stop-Coin Resolution

- **ID:** `H-S5-11`
- **Title:** Missing `stop_first + count <= 2^32` Upper Bound Enables `uint32` Wrap-Around Aliasing in R8.6 Disjointness & Stop-Coin Lookup
- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `schemas/grant.schema.json` L285–290 (`first: Vout [0..4294967295]`, `count: 1..2048`, `stop_first: Vout [0..4294967295]`).
  - `spec/SPEC-06-grants-and-delegation.md §3` item 2 L100–101 (`R8.6`: explicitly specifies `0 <= first, first + count <= 2^32` for row coins, but omits `stop_first + count <= 2^32` for stop coins).
- **Security Invariant Violated:**
  - R8.6 pairwise disjointness of all row coins, stop coins, parent seal, and linkage output (`GRANT_ROW_INVALID`), and panic-free `uint32` output-index arithmetic across Go/Rust verifiers.
- **Adversary Preconditions:**
  - Malicious or faulty root-grant issuer constructing a delegating grant with `notary_mode ∈ {"optional_stop", "required_act"}`.
- **Step-by-Step Exploit Construction:**
  1. Construct a root grant with `notary_mode = "optional_stop"` and a range `{txid: T_row, first: 0, count: 2, script_policy: P_row, stop_txid: T_stop, stop_first: 4294967295, stop_script_policy: P_stop}`.
  2. Step 8 schema validation passes (`stop_first = 4294967295` satisfies `Vout`, `count = 2` satisfies `1..2048`).
  3. Row 1's stop coin is `(T_stop, 4294967295)`; Row 2's stop coin is `(T_stop, 4294967295 + 1 = 4294967296)`:
     - In Go using `uint32`: `uint32(4294967295) + 1 == 0`, silently wrapping Row 2's stop coin to `(T_stop, 0)` (which can collide with `T_stop`'s real `vout 0`, or cause a Rust debug build to panic with `attempt to add with overflow`!).
     - Even if `T_stop == T_row` and `first == 0` with `stop_first == 4294967295`, a Python verifier using arbitrary-precision `int` sees disjoint intervals `[0, 1]` and `[4294967295, 4294967296]` and passes R8.6 (failing later at `SEAL_UNAVAILABLE` only if Row 2 is invoked, while **ADMITTING Row 1**!), whereas a `uint32`-wrapping Go verifier detects a collision at `(T_stop, 0)` and refuses Row 1 with `GRANT_ROW_INVALID`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-06 §3` L100 states `0 <= first, first + count <= 2^32` exclusively in the row-coin clause and omits the symmetric `0 <= stop_first, stop_first + count <= 2^32` check for stop coins.
- **Expected Negative Control:**
  - Any delegating grant whose range has `stop_first + count > 2^32` (even when invoking Row 1 where `stop_first = 4294967295` itself fits in `uint32`!) MUST deterministically refuse `GRANT_ROW_INVALID` in Step 9 R8.6 across Python, Go, and Rust.

**Cross-Surface Convergence & Merged Sub-Vectors (from `H-XM-04` Part 2):**
- Independently converged across Surface 5 (`H-S5-11`) and Cross-Surface (`H-XM-04` Part 2): `SPEC-06 §3(2)` L100 enforces `first + count <= 2^32` for row coins (`GRANT_ROW_INVALID`) but omits `stop_first + count <= 2^32` for stop coins (`grant.schema.json:289` `Vout`, `count <= 2048`), causing `uint32` wraparound to `vout 0` and R8.6 stop-coin/row-coin aliasing or Rust debug panic.

---

### H-S5-12: `mail/read` Refusal-Code Contradiction, Ambiguous `where.max_bytes` / Missing-`folder` Binding, & `NormalizedResourcePath` Trailing-Slash / Backslash `not_in` Bypass

- **ID:** `H-S5-12`
- **Title:** `mail/read` `F-17A` Refusal-Code Conflict (`INVOKE_CONSTRAINT_FAILED` vs `QUOTA_EXCEEDED`), Missing-`folder` / `where.max_bytes` Ambiguities, & `agent/tool` `NormalizedResourcePath` Denylist Bypass
- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `profiles/PROFILE-mail-v1.md §4.1` L86 (`SL-MAIL-004`, `D24-FIX-12 / F-42`, `D25-FIX-08 / F-17A`).
  - `spec/SPEC-06-grants-and-delegation.md §2.2` L69 (`SL-GRNT-007`: `seallink/bytes -> ... failing closed QUOTA_EXCEEDED if absent or < actual_message_meta.size_bytes`), `§4` Step 11d vs Step 12.
  - `schemas/profile-mail.schema.json` L60–70 (`MailReadArgs`).
  - `schemas/profile-agent.schema.json` L6–16 (`NormalizedResourcePath`: `pattern: "^(/|(/[^/\\r\\n]+)+/?)$"`).
  - `registry/actions.json` L148 (`agent/tool` `resource_path` predicates include `not_in`, `eq`, `in`, `prefix`).
- **Security Invariant Violated:**
  - Deterministic refusal-code ordering (`CONFORMANCE.md §2`), truthful server-side metadata binding on `mail/read`, and non-bypassable `not_in` path denylists on `agent/tool`.
- **Adversary Preconditions:**
  - Grantee holding a valid `mail/read` grant or an `agent/tool` grant with a `resource_path` `not_in` denylist.
- **Step-by-Step Exploit Construction:**
  1. **`mail/read` Direct Prose-vs-Prose Refusal-Code Contradiction (`F-17A`):**
     - Grant allows `mail/read` with `where: {}` and `quotas: [{kind: "seallink/bytes", resource: "mailbox:id/alice:work", unit: "bytes", max: "10000", window: "term"}]`.
     - Grantee sends `arguments = {"folder": "Inbox", "message_id": "m1", "max_bytes": "500"}` for a message with `actual_message_meta = {"folder": "Inbox", "sender_domain": "a.com", "size_bytes": "1000"}`.
     - `PROFILE-mail-v1 §4.1` L86 (`F-17A`) requires Step 11d to unconditionally enforce `int(actual_message_meta.size_bytes) <= int(arguments.max_bytes)` -> **`INVOKE_CONSTRAINT_FAILED`**.
     - `SPEC-06 §2.2` L69 explicitly prescribes that `seallink/bytes` fails closed **`QUOTA_EXCEEDED`** when `max_bytes < actual_message_meta.size_bytes` (now unreachable if Step 11d fires first, causing clean-room Go/Rust divergence!).
  2. **`mail/read` Ambiguous `where.max_bytes` Evaluation & Omitted `actual_message_meta.folder`:**
     - Under `where: {"max_bytes": {"range": ["100", "1000"]}}`, `PROFILE-mail-v1 §4.1` L86 does not specify whether `where.max_bytes` evaluates against `actual_message_meta.size_bytes`, `arguments.max_bytes`, or both: evaluating only `arguments.max_bytes` when present lets a 10-byte message bypass the lower bound `100` (by passing `arguments.max_bytes = "500"`), while evaluating only `actual_message_meta.size_bytes` admits `arguments.max_bytes = "5000"` violating the upper bound `1000`.
     - Additionally, L86 states `enforce arguments.folder == actual_message_meta.folder whenever actual_message_meta.folder is present`, AND only loads `actual_message_meta` when `where` constrains `{folder, sender_domain, max_bytes}` OR `arguments.{sender_domain, max_bytes}` is supplied — so under `cap.where == {}` with `arguments = {"folder": "FakeFolder", "message_id": "m_secret"}` (omitting optional fields), or when `actual_message_meta` omits `folder`, forged `arguments.folder` is never checked!
  3. **`NormalizedResourcePath` Trailing-Slash & Backslash `not_in` Bypass on `agent/tool`:**
     - Grant constrains `agent/tool` with `where: {"resource_path": {"not_in": ["/workspace/secrets"]}}`.
     - Because `NormalizedResourcePath` (`^(/|(/[^/\r\n]+)+/?)$`) allows optional trailing `/` (`/?`), the grantee passes `arguments.resource_path = "/workspace/secrets/"`.
     - Schema validation passes (`WIRE_MEMBER` clean), `"/workspace/secrets/" not in ["/workspace/secrets"]` passes `SL-WIRE-016`, and on POSIX hosts `executed_resource_path = "/workspace/secrets/"` matches `arguments.resource_path` literally while opening the exact forbidden `/workspace/secrets` directory!
     - Furthermore, `NormalizedResourcePath` does NOT forbid backslash `\`, allowing `"/workspace/public\\..\\..\\etc\\passwd"` to pass both schema validation and `prefix: "/workspace/public"` on Windows/normalizing runtimes!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `F-17A` moved `max_bytes >= size_bytes` into Step 11d without updating `SPEC-06 §2.2` L69; `PROFILE-mail-v1 §4.1` left `where.max_bytes` target and missing-`folder` handling ambiguous; `NormalizedResourcePath` regex permits dual encoding (`"/dir"` vs `"/dir/"`) and backslashes `\`.
- **Expected Negative Control:**
  - (1) Reconcile `SPEC-06 §2.2` L69 with `PROFILE-mail-v1 §4.1` L86 so one refusal code (`INVOKE_CONSTRAINT_FAILED`) is normative; (2) enforce `where.max_bytes` against `actual_message_meta.size_bytes` AND (when supplied) `arguments.max_bytes`, and require `actual_message_meta.folder == arguments.folder` whenever `actual_message_meta` is loaded; (3) forbid trailing `/` (except root `"/"`) and `\` in `NormalizedResourcePath`.

---

### H-S5-13: `service-migration` Export Denylist Normalizer Empty-Segment Crash / Root-Path Acceptance (`"."`, `"/"`, `"   "`)

- **ID:** `H-S5-13`
- **Title:** `SPEC-07 §2.1` Export Path Normalizer Produces Empty `segments = []` on `"."`, `"/"`, and `"   "`, Causing Panic or Root-Directory Export Admission
- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-07-services-and-portability.md §2.1` L30 (`SL-SERV-002`, `D24-FIX-12 / F-32`, `D25-FIX-08 / F-17B`).
  - `schemas/invocation.schema.json` L1028–1039 (`MigrationInventory.items[].path`: `minLength: 1`, `maxLength: 512`, `not: {pattern: "(^|/)\\.\\.(/|$)|\n"}`).
- **Security Invariant Violated:**
  - Every `MigrationInventory.items[].path` must normalize to a non-empty relative file path without panicking verifiers or targeting the destination export root directory.
- **Adversary Preconditions:**
  - A malicious or buggy `source_executor` crafting a `MigrationInventory` for `verify_migration(mode = "stage" | "activate")`.
- **Step-by-Step Exploit Construction:**
  1. `source_executor` places an item in `MigrationInventory.items[]` with `path = "."` or `path = "/"` or `path = "///./."` or `path = "   "` (three ASCII spaces `0x20`), `media_type = "text/plain"`.
  2. Schema validation passes (`minLength: 1`, no `..`, no `\n`). Control/invisible-char check passes (ASCII `0x20`, `.`, `/` are all allowed). Colon check passes.
  3. Execute `SPEC-07 §2.1` L30's exact normalization steps:
     - Trim leading/trailing ASCII space/tab on whole path; replace `\` with `/`; split on `/`; trim leading/trailing ASCII space/tab per segment; **skip empty or `.` segments**.
     - Result: **`segments = []` (empty list)!**
  4. The next rule (`iteratively stripping trailing ASCII dots . ... rejecting any segment that reduces to empty, '.', or '..'`) iterates over 0 segments and passes vacuously!
  5. The final check (`or whose final filename equals wallet.dat, ...`) indexes `segments[-1]`:
     - An unguarded Go/Rust/Python implementation **crashes** (`IndexError` / slice index out of range panic) on a valid `MigrationExportBundle` (even in `mode = "stage"`!).
     - A guarded implementation (`if segments: check(segments[-1])`) **silently admits** `path = "."` / `"/"` / `"   "`, which points directly to the destination import root directory!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-07 §2.1` L30 skips empty and `.` segments before checking post-strip emptiness, and never states `if the resulting normalized segment list is empty, refuse SERVICE_MIGRATION_INVALID`.
- **Expected Negative Control:**
  - Passing `path ∈ {".", "/", "///", "   ", " . / . "}` in `MigrationInventory.items[]` MUST deterministically refuse `SERVICE_MIGRATION_INVALID` in both `stage` and `activate` modes without crashing.

---

### H-S5-14: Pre-Auth & Verification Gaps in `verify_member_entry_proof`, `verify_federation_disclosure`, and Tier-2 SPV `at_height_snapshot`

- **ID:** `H-S5-14`
- **Title:** `verify_member_entry_proof` Default `record_head=true` Trap, `verify_federation_disclosure` Unpinned Phase-2 Receipt Key & Static Phase-1 Cap, and Tier-2 SPV `page.next_cursor.at_height_snapshot` Spoofing
- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-03-identity-and-custody.md §3.1` L87 (`verify_set_entry`), `§3.2` L147 (`SL-IDEN-008`: `record_head = true` default).
  - `spec/SPEC-07-services-and-portability.md §3` L56, L70, L74–75 (`SL-SERV-004`).
  - `profiles/PROFILE-artifact-v1.md §3` L68, L70 (`SL-ARTF-005`), `schemas/profile-artifact.schema.json` L159–172 (`NameHistoryCursor.at_height_snapshot`).
- **Security Invariant Violated:**
  - Zero-pre-auth journal mutation on forged set proofs (`SPEC-06 §6`), cryptographic executor-key pinning in Phase-2 PII disclosure (`SPEC-07 §3`), bounded Phase-1 screening exposure, and server-unforgeable Tier-2 SPV historical cursors (`PROFILE-artifact-v1 §3`).
- **Adversary Preconditions:**
  - (a) Unauthenticated caller invoking standalone `verify_member_entry_proof` / `verify_set_entry` with a public manifest and a forged `SetEntryMerkleProof`;
  - (b) Vault running `verify_federation_disclosure` Phase 2 configured with only mandatory `policy.local_executor_name` (omitting optional `local_executor.key` / `executor_cfg.key`), or Phase 1 relying solely on `verify_federation_disclosure` to enforce `max_screening_cap`;
  - (c) Malicious Tier-2 SPV server serving multi-page `seallink-tier2-name-history/1` responses for a historical `at_height` query.
- **Step-by-Step Exploit Construction:**
  1. **`verify_member_entry_proof` Pre-Proof Journal Mutation Trap:**
     - `SPEC-03 §3.1` L87 orders `verify_set_entry` as `resolve_name -> resolve_manifest -> head/Merkle check -> entry.seal`, while `SPEC-03 §3.2` L147 makes `resolve_manifest(..., record_head = true)` the default.
     - Submitting a public confirmed `seallink-manifest/1` paired with a completely bogus `MemberEntryProof` (invalid Merkle proof) to a clean-room verifier using default `record_head = true` persists `manifest-head` (and, if the operator's origin gate runs before Merkle proof validation, origin closures) BEFORE Merkle inclusion authentication succeeds!
  2. **`verify_federation_disclosure` Phase-2 Unpinned `executor.key` & Phase-1 Unconsumed `max_screening_cap`:**
     - `SPEC-07 §3` L56 makes `policy.local_executor_name` mandatory in Phase 2, but L70 checks `grant.executor.key == (policy.local_executor.key / policy.executor_cfg.key)` only **"whenever configured"**. A clean-room vault configuring only `policy.local_executor_name` admits a Phase-2 grant whose `executor.key` pins a foreign/compromised receipt key!
     - In Phase 1, `max_screening_cap` checks only `int(q.max) <= policy.max_screening_cap` statically on the grant without checking `window` (e.g., `seconds:1` permits `max_screening_cap` calls per second!) or debiting `FencedJournal`, and `external_mutation == false` permits non-disclosure actions (`agent/brief`, `agent/guardian-message`).
  3. **Tier-2 SPV `page.next_cursor.at_height_snapshot` Server Spoofing:**
     - `PROFILE-artifact-v1.md §3` L68 and L70 enumerate the exact fields of untrusted `page.next_cursor` that MUST be cross-checked against verifier-computed state (`{name, registration, txid, vout, height, owner_policy, registration_height, h_seg, last_block_hash, last_tx_index, entries_seen, writer_verified, tip_value_validated, custody_broken}` — L70 even omits `last_block_hash`!), **completely omitting `at_height_snapshot`**, and never specifying `expected_cursor.at_height_snapshot.at_height == at_height`.
     - A malicious Tier-2 SPV server serving Page 1 of a multi-page `at_height` query injects a forged `page.next_cursor.at_height_snapshot` (claiming `custody_broken: false`, `writer_verified: true`, `owner_policy: P_attacker`), which passes L68/L70's explicit field checks if the verifier doesn't independently verify or discard `page.next_cursor.at_height_snapshot`!
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `SPEC-03 §3.1` L87 does not explicitly specify `record_head = false` before Merkle inclusion in `verify_set_entry`; `SPEC-07 §3` L56/L70 omits making `local_executor.key` mandatory in Phase 2; `D25-FIX-12` added `at_height_snapshot` to `NameHistoryCursor` without adding it to `PROFILE-artifact-v1.md §3` L68/L70's anti-spoofing equality list.
- **Expected Negative Control:**
  - (1) Forged `MemberEntryProof` with valid public manifest MUST refuse `MANIFEST_MISMATCH` with 0 journal writes; (2) Phase-2 `verify_federation_disclosure` MUST require pinned `local_executor.key` matching `grant.executor.key`; (3) Tier-2 SPV Page 1 carrying a mismatched or premature `page.next_cursor.at_height_snapshot` MUST refuse `TICKET_PROOF_INVALID`.

---

### H-S5-15: Cross-Spec & Clean-Room Divergences (`SEAL_SPENT` vs `GRANT_CLOSED`, `commit_result` Duplicate-Key Double-Release, Depth-2 `contract_id` / Participant Binding, & `session-open` Nonce Replay)

- **ID:** `H-S5-15`
- **Title:** Four Clean-Room Cross-Spec Divergences (Journaled Revocable Seal Refusal Code, `commit_result` Duplicate-Settlement Double-Release, Depth-2 Contract Binding, & `session-open` Nonce Idempotency)
- **Hypothesized Severity:** `MEDIUM`
- **Exact Normative Citations:**
  - `spec/SPEC-06-grants-and-delegation.md §4` Step 6a/6d (L144–148) & Step 10c (L159, `D24-FIX-12 / F-28`) vs `profiles/PROFILE-mail-v1.md §5` L96 & `§6` L111–112.
  - `spec/SPEC-06-grants-and-delegation.md §2.2` item 3 L77 (`Pass 0`: "Exact 1-to-1 set of ... keys") & `schemas/invocation.schema.json` L69–91 (`Receipt.payload.settlements` lacks `uniqueItems`).
  - `spec/SPEC-06-grants-and-delegation.md §3` L107 (`C.contract_id == P.contract_id (if present)`), `§4` Step 8 L153, and `spec/SPEC-05-contracts-and-credentials.md §2.1` L29 (grant participant binding).
  - `spec/SPEC-06-grants-and-delegation.md §5` L179, L183 vs `schemas/invocation.schema.json` L772 (`request_id`: "for deterministic restart replay idempotency").
- **Security Invariant Violated:**
  - Byte-identical canonical NDJSON refusal codes across clean-room Go/Rust/Python verifiers (`CONFORMANCE.md §2, §4`), non-negative quota balance conservation on settlement, and unambiguous contract-delegation binding.
- **Adversary Preconditions:**
  - Any clean-room Go/Rust implementer building strictly from `spec/` + `profiles/` + `schemas/`, OR a buggy/compromised receipt signer emitting duplicate settlement keys.
- **Step-by-Step Exploit Construction:**
  1. **Journaled Revocable Seal Refusal Code Conflict (`SEAL_SPENT` vs `GRANT_CLOSED`):**
     - A `mail/read` grant's revocable seal is spent; first observation writes `closure(cause="SEAL_SPENT", subject={"subject_kind": "seal", "outpoint": ...})` per `SPEC-06 §4` Step 10c (`F-28`).
     - On a subsequent invocation of the same grant, a Go implementer following `SPEC-06 §4` Step 6d returns **`SEAL_SPENT`**, while a Rust implementer following `PROFILE-mail-v1 §5` L96 & `§6` L111–112 returns **`GRANT_CLOSED`** (Step 6a)!
  2. **`commit_result` Duplicate Settlement Key Double-Release:**
     - `schemas/invocation.schema.json` L69–91 does not enforce unique 6-tuple keys in `Receipt.payload.settlements[]`.
     - If a verifier implements `SPEC-06 §2.2` L77 Pass 0 literally via set equality (`set(receipt_keys) == set(res_keys)`) without enforcing `len(receipt.settlements) == len(reservations)`, a receipt containing two identical lines `[(k1, reserved=10, settled=0, released=10), (k1, reserved=10, settled=0, released=10)]` passes Pass 0, Pass 1, and Pass 2, and subtracts `released = 10` **twice** (`used -= 20`), minting `10` units of unearned quota!
  3. **Depth-2 `contract_id` Addition & Participant Binding Ambiguity:**
     - `SPEC-06 §3` L107 says "`C.contract_id == P.contract_id` (if present)". If a clean-room verifier checks `if P.contract_id is not None: require C.contract_id == P.contract_id` and Step 8 inspects `root_grant.contract_id`, a child grant `C` can attach an arbitrary unverified `contract_id` when `P` is unilateral.
     - Conversely, `SPEC-05 §2.1` L29 requires `grant.issuer` AND `grant.recipient` to be distinct parties in `contract.parties[]`, without specifying whether a depth-2 path `[root, child]` checks `root.recipient` or `child.recipient`: checking `child.recipient` breaks every depth-2 `member_class` grant under a 2-party contract, whereas checking only `root.recipient` allows a compromised delegation key to delegate back to `root.issuer`!
  4. **`session-open` Duplicate `(grant_id, nonce)` with Identical `request_id`:**
     - `SPEC-06 §5` L179 Step 3 refuses any repeated `(grant_id, nonce)` with `INVOKE_REPLAY`, while `schemas/invocation.schema.json:772` describes `request_id` as `"for deterministic restart replay idempotency"`. If a clean-room implementation treats identical `(grant_id, nonce, request_id)` as idempotent `ADMIT`, replaying an old `op = "open"` after `op = "close"` or without storing raw `bearer_token` breaks single-return token semantics or diverges from `INVOKE_REPLAY`.
- **Why Spec/Schema Permits It or Leaves a Clean-Room Gap:**
  - `PROFILE-mail-v1 §5–§6` was not updated after `D24-FIX-12 / F-28`; `SPEC-06 §2.2` L77 omitted an explicit duplicate-key / equal-length requirement; `SPEC-06 §3` L107 and `SPEC-05 §2.1` L29 left depth-2 contract binding under-specified; `invocation.schema.json:772` contradicts `SPEC-06 §5` L179.
- **Expected Negative Control:**
  - (1) Align `PROFILE-mail-v1 §5–§6` with `SPEC-06 §4` Step 6d (`SEAL_SPENT`) or explicitly document when `subject_kind = "grant"` vs `"seal"` is written; (2) `commit_result` MUST reject duplicate settlement keys in `receipt.payload.settlements[]` with `WIRE_MEMBER` before mutating balances; (3) enforce exact `C.get("contract_id") == P.get("contract_id")` (both absent or both equal) and explicitly specify depth-2 contract participant binding; (4) clarify that ALL repeated `(grant_id, nonce)` on `verify_session_open` refuse `INVOKE_REPLAY` (even for identical `request_id`).

---

## 4.6 Cross-Surface: Seams & Global Schema Audit (`verifier` — 8 Canonical Hypotheses)

### H-XM-03: Bearer-Session Fast-to-Halt Bypasses (`required_act` Notary & Recipient `SUBJECT_ENDED`/Transfer) and Unbounded Zero-Debit `agent/session(op="halt")` Flooding

- **ID:** `H-XM-03`
- **Title:** Bearer sessions bypass fast-to-halt on depth-2 `notary_mode = "required_act"` revocations and recipient `SUBJECT_ENDED`/transfer, and omit the zero-debit `agent/session(op="halt")` cap on `session-use` entries
- **Severity:** `HIGH`
- **Exact Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §5(1)–(2) (L183–191): persists only `opener_auth_seal` and `member_entry_seal` on `session-state`; per-use `verify_bearer_session` rechecks `opener_auth_seal`, `member_entry_seal`, root issuer `link.grant`/origin, grant/parent seals, and `stop_outpoint` — **completely omitting** `notary_mode = "required_act"` (`seallink-notary/1`) re-verification and `grant.recipient` live name/origin re-resolution.
  - `schemas/invocation.schema.json` `JournalEntry(kind="session-state")` (L760–806): stores `opener_auth_seal` and `member_entry_seal`, with **no** field for `notary_seal`, `notary_act_id`, or `notary_log_id`.
  - `schemas/grant.schema.json` (L300–345) & `spec/SPEC-06-grants-and-delegation.md` §3(4) (L117): when `notary_mode == "required_act"`, stop coins (`stop_txid`/`stop_first`/`stop_script_policy`) are **optional** (only mandatory for `notary_mode == "optional_stop"`).
  - `registry/actions.json`: `agent/session` has `"allows_bearer_session": true`.
  - `spec/SPEC-06-grants-and-delegation.md` §2.2(1) (L69) & `profiles/PROFILE-agent-v1.md` §6(2) (L107): caps zero-debit `agent/session` `op == "halt"` at `max(1, starts_ceiling)` (or `1` if duration-only) by counting *"existing `FencedJournal` `reservation` entries with `action == "agent/session"` and matching zero-amount line"* — omitting `JournalEntry(kind = "session-use")` written by `verify_bearer_session` (`SPEC-06 §5(2)` L191).
- **Invariant Violated:** Fast-to-halt revocation (`SL-ARCH-003`, `SL-GRNT-011`, `SL-ORIG-003`) and bounded journal/CAS resource consumption on zero-debit `agent/session` halt operations (`SL-GRNT-007`, `D25-FIX-08 / FORK #4`).
- **Preconditions:** Executor enables optional module `bearer-sessions` (`CONFORMANCE.md §1.1`).
  - **Seam A:** Depth-2 delegated grant with `notary_mode = "required_act"` (stop coins omitted) and `allows_bearer_session = true` action (e.g., `mail/read`, `agent/session`, `agent/tool`). Recipient opens a 3600s bearer session via `verify_session_open`.
  - **Seam B:** Grant with `recipient.mode == "name"` (`id/bob`, origin-certified or autonomous) opens a 3600s bearer session. Subsequently `id/bob` emits `seallink-end/1` (`SUBJECT_ENDED`), expires, or transfers `owner_policy` (`NAME_OWNER_MISMATCH`) without spending the disposable `opener_auth_seal` (e.g. lost pre-signed `tx_revoke`).
  - **Seam C:** Recipient opens a bearer session over an `agent/session` grant carrying `seallink/count` (`starts`) and/or `seallink/duration` quotas.
- **Exploit Construction:**
  1. **Seam A (`required_act` notary revocation bypass):**
     - At `t = 0`, recipient opens bearer session `S` (`exp = t + 3600`) presenting a valid `revocable` or `log_tracked` `seallink-notary/1` (`child-within-parent`). `verify_session_open` passes `SPEC-06 §4 Step 9` and persists `session-state` (which stores zero notary state).
     - At `t = 10`, the notary discovers fraud/violation and revokes the notary act — spending `notary_seal` (or `0x05` `CRED_REVOKED_FOR_CAUSE`, or publishing `act:<id>|*` revocation in `0x14`, or `0x0b(role="notary")`).
     - Any direct signed invocation immediately refuses (`SEAL_SPENT` / `CRED_REVOKED_FOR_CAUSE` / `LOG_ENTRY_REVOKED` / `CRED_ISSUER_CLOSED`) at `SPEC-06 §4 Step 9`.
     - Yet the bearer-token holder keeps submitting unsigned requests to `verify_bearer_session` for the next 3,590 seconds — and **every request ADMITS** because `SPEC-06 §5(2)` never checks notary act liveness, `notary_seal`, or `notary_log_ctx`!
  2. **Seam B (Recipient `SUBJECT_ENDED` / name-transfer survival):**
     - `id/bob` opens session `S`. At `t = 10`, `id/bob`'s guardian/disposer or cold owner terminates `id/bob`'s origin via `seallink-end/1` (`SUBJECT_ENDED`) or transfers/rotates `id/bob`'s `owner_policy` (`NAME_OWNER_MISMATCH`), without having access to `bob`'s disposable `opener_auth_seal` `tx_revoke`.
     - Direct invocations refuse immediately at Step 5.5 (`SUBJECT_ENDED` / `NAME_OWNER_MISMATCH`), but `verify_bearer_session` checks ONLY `opener_auth_seal` and never re-resolves `grant.recipient` — admitting requests for up to 3,600s after `SUBJECT_ENDED`!
  3. **Seam C (Unbounded zero-debit `agent/session(op="halt")` `session-use` flooding):**
     - Holder sends `verify_bearer_session(action="agent/session", arguments={"op": "halt", ...})` repeatedly (`10,000+` times within 3600s).
     - Because `agent/session` carries required quotas (`seallink/count` `starts` and/or `seallink/duration`), `matched_cap.quotas` is non-empty, so `verify_bearer_session` (`SPEC-06 §5(2)` L191) computes `amt = 0` for `op == "halt"`, passes `used + 0 <= ceiling`, and appends a brand-new durable `JournalEntry(kind="session-use")` with `amount = "0"` — advancing the external CAS witness on every call!
     - Because the `D25-FIX-08 / FORK #4` halt cap explicitly counts only `JournalEntry(kind="reservation")` entries (and `SPEC-06 §5(2)` omits any halt cap on `session-use`), a single bearer token causes unbounded `FencedJournal` growth and external CAS exhaustion.
- **Spec/Schema Gap:** `SPEC-06 §5(2)` partially duplicates `SPEC-06 §4` live checks without including `notary_mode = "required_act"` revocation checks, live recipient `NamePin`/origin re-resolution, or the `agent/session(op="halt")` cap applied to `session-use` entries.
- **Expected Negative Control:** (a) Spending `notary_seal` / `0x05` / `0x14`-revoking a `required_act` notary act MUST cause the next `verify_bearer_session` call to refuse (`SESSION_INVALID` / `CRED_REVOKED_FOR_CAUSE` / `LOG_COMPROMISED`); (b) confirming `seallink-end/1` or transferring `grant.recipient`'s `owner_policy` MUST refuse the next `verify_bearer_session` call; (c) sending `max(1, starts_ceiling) + 1` (or `2` when duration-only) `agent/session(op="halt")` requests via a bearer session MUST refuse `QUOTA_EXCEEDED` with zero additional `session-use` entries.

**Cross-Surface Reference:** Related surface findings tracked under `x-ref H-S5-02 (Seam C halt flooding)`.

---

### H-XM-06: Post-Custody-Break `0x14` Transparency Log Hijack Seam (`require_custody_chain` Optional Outside Gatekeeper)

- **ID:** `H-XM-06`
- **Title:** `require_custody_chain` is optional outside Gatekeeper while `0x14` logs match strictly on `(name, registration)`, enabling a post-custody-break name thief holding hot `log_seal` to append checkpoints to pre-theft logs
- **Severity:** `HIGH`
- **Exact Citations:**
  - `spec/SPEC-05-contracts-and-credentials.md` §4.2 Step 6b (L121): `verify_issuer_role_at_height` (shared across credentials, notary acts, releases, log checkpoints, and origin records) specifies *"resolve issuer name at `h_anchor` (`eternal`/`log_tracked`) or tip (`revocable`) ... **plus optional `require_custody_chain`** (`NAME_HISTORY_UNAVAILABLE` / `NAME_WRITER_UNVERIFIED`)."*
  - `spec/SPEC-05-contracts-and-credentials.md` §6(1) (L169): *"Cross-height log consistency matches issuer identity strictly on **`(issuer.name, issuer.registration)`** (NOT exact `owner_policy`)."*
  - `spec/SPEC-05-contracts-and-credentials.md` §4.1(4) (L105): explicitly models a custody-breaking name thief at height `h_seg` (`D24-FIX-07`), isolating pre-theft logs (`log_root_height < h_seg`) from post-break `0x0b(role="log_seal")` freezes.
  - `spec/SPEC-02-ledger-and-names.md` §3.3(4)–(5) (L152–153): *"an ownership transfer (`new_spk != prev_spk`) resets `writer_verified = false` for the incoming owner **until the incoming owner signs a subsequent clean `SIGHASH_ALL` self-update (`new_spk == prev_spk`)**."* Custody continuity breaks (`custody_broken = true`), **but `writer_verified` is restored to `true` after one self-update**.
  - `spec/SPEC-05-contracts-and-credentials.md` §5(3) (L139) & `profiles/PROFILE-artifact-v1.md` §2(3) (L31): explicitly mandate `custody_broken == false` **only** on Gatekeeper `ActorRegistrationPin` policy roots.
- **Invariant Violated:** Pre-theft `0x14` log integrity across custody breaks (`SL-LDGR-007`, `SL-CONT-009`, `SL-CONT-012`, `D24-FIX-07`) — an attacker who breaks custody continuity (`custody_broken == true`) at `h_seg` must not gain checkpoint-appending or revocation/reinstatement authority over a pre-theft `0x14` log (`log_root_height < h_seg`).
- **Preconditions:** An honest credential/notary/release issuer `id/issuer` operates a `0x14` log `L_0` started at `log_root_height = h_cp1 < h_seg`. Verifiers rely on standalone `verify_log_checkpoint`, `verify_credential`, `verify_notary_act`, or `verify_release` (even with pinned `expected_log_id = L_0` or `TrustedEpochAnchor`!), outside `GatekeeperPolicy`. Adversary breaks custody of `id/issuer` at `h_seg` (e.g., via a non-`SIGHASH_ALL` / `unsupported_script` theft hop, setting `custody_broken = true`) and compromises the hot operational `log_seal` UTXO key (note: `log_seal` is hot, distinct from offline `link.cred`/`link.notary`/`link.release`).
- **Exploit Construction:**
  1. At `h_seg > log_root_height`, attacker steals `id/issuer` via a custody-breaking hop (`custody_broken = true`). `D24-FIX-07` correctly blocks the thief from freezing `L_0` with `0x0b(role="log_seal")`.
  2. At `h_seg + 1`, attacker performs ONE clean `SIGHASH_ALL` self-update on `id/issuer` setting `link.<role> = K_thief`. Per `SPEC-02 §3.3(4)` (L152), `writer_verified` becomes **`true`** again while `custody_broken` remains `true`.
  3. Using the stolen hot `log_seal` UTXO key and `K_thief`, attacker signs and anchors a new `0x14` checkpoint `cp_{k+1}` on `L_0` (at `h_cp > h_seg`) that either: (a) inserts a fraudulent `seallink-log-revocation/1` or `seallink-log-reinstatement/1` targeting pre-theft credentials/acts/releases, or (b) issues brand-new forged `log_tracked` credentials/notary acts/releases inside the victim verifier's pinned `expected_log_id` / `TrustedEpochAnchor`!
  4. When standalone `verify_log_checkpoint`, `verify_credential`, `verify_notary_act`, or `verify_release` calls `verify_issuer_role_at_height(..., require_custody_chain=False)` (defaulting `optional` to `False`), `resolve_name` succeeds (`writer_verified == true`), `(issuer.name, issuer.registration)` matches `L_0`, and `K_thief` passes `link.<role>` verification — **completely bypassing `D24-FIX-07` pre-theft isolation!**
- **Spec/Schema Gap:** `SPEC-05 §4.1(4)` (`D24-FIX-07`) enforces `log_root_height >= h_seg` custody-break isolation on `0x0b(role="log_seal")` freezes, and `PROFILE-artifact-v1.md §2` enforces `custody_broken == false` on Gatekeeper `ActorRegistrationPin` roots, yet `SPEC-05 §4.2 Step 6b` leaves `require_custody_chain` merely `"optional"` and `SPEC-05 §6` omits a mandatory `custody_broken == false` (or `h_cp < h_seg` for `log_root_height < h_seg`) requirement on `0x14` checkpoint verification and standalone `verify_credential` / `verify_notary_act` / `verify_release` entrypoints.
- **Expected Negative Control:** Any `0x14` checkpoint (or handover successor) confirmed at `h_cp >= h_seg` on a registration with `custody_broken == true` (especially when `log_root_height < h_seg`) MUST refuse `NAME_WRITER_UNVERIFIED` (or `ARTIFACT_POLICY_DENIED` inside Gatekeeper) across all standalone and Gatekeeper verifiers.

---

### H-XM-07: `migration-fence.predecessor_grant_seals[]` Lacks `spend_txid` Hints vs. `256`-Block Cold Scan (`absent_from_utxo`) — Migration Lockout vs. Fail-Open Spend Bypass

- **ID:** `H-XM-07`
- **Title:** `SPEC-07 §2.2(4)(a)` confirmed-spend check on `predecessor_grant_seals[]` collides with `SPEC-02 §2.2` `256`-block unhinted cold scan (`absent_from_utxo = true`), causing permanent migration lockout or fail-open admission of unconfirmed spends
- **Severity:** `HIGH`
- **Exact Citations:**
  - `spec/SPEC-07-services-and-portability.md` §2.2(4)(a) (L40): *"every seal attested in `fencing_statement.subject.predecessor_grant_seals[]` is verified **confirmed spent on the active chain** (`blocks[block_hash] == confirmed_height`, depth `>= operator_min_depth`, matching `compile(seal.script_policy)` -> `SERVICE_MIGRATION_INVALID` otherwise)."*
  - `schemas/manifest.schema.json` `MigrationFenceSubject` (L656–660): `"predecessor_grant_seals": { "type": "array", "maxItems": 256, "items": { "$ref": "common.schema.json#/$defs/Seal" } }` — carries `{txid, vout, script_policy}` ONLY, with **zero `spend_txid` hint field** (and `MigrationExportBundle` in `schemas/invocation.schema.json` L1120–1135 carries no `spend_txid` map either).
  - `spec/SPEC-02-ledger-and-names.md` §2.2 (L68): *"emitting `absent_from_utxo = true` when both `gettxout` modes return `null` and either bounded cold spend scanning (`<= 256` blocks) finds no spending tx OR an unhinted simple revocable seal (`revocation_seal`, `stop_seal`, grant/credential revocation) was spent `> 256` blocks after creation (`SL-LDGR-011 -> SEAL_SPENT`, `D24-FIX-09`)."*
  - `spec/SPEC-02-ledger-and-names.md` §6.1 (L297): maps BOTH mempool spends AND `absent_from_utxo = true` to `revoked` (`SEAL_SPENT`).
- **Invariant Violated:** Exclusive provider migration liveness & double-execution safety (`SL-SERV-002`, `SL-SERV-003`) — valid long-lived predecessor grants must be migratable without lockout, and unconfirmed/shallow predecessor spends must never prematurely activate `dest_executor`.
- **Preconditions:** Holder `id/alice` migrates a long-running service (e.g., `mail`) from `source_executor` to `dest_executor` via `seallink-migration/1`. One active predecessor grant `G_old` had its revocation seal created `> 256` blocks ago (~42 hours on Namecoin — routine for any multi-day/month grant!) and is revoked on chain immediately before migration (`h_spend > h_create + 256`), as required by Step 3 (`SPEC-07 §2.2(3)`). `dest_executor` is a cold/independent node that did not track `source_executor`'s grant seal prior to migration.
- **Exploit Construction:**
  1. **Outcome A (Strict `SPEC-07 §2.2(4)(a)` implementation -> Permanent Migration Lockout / Self-DoS):**
     - `source_executor` attests `G_old`'s seal in `migration-fence.subject.predecessor_grant_seals[]` (which has no `spend_txid` field).
     - `dest_executor`'s production RPC adapter (`SPEC-02 §2.2` L68) queries `G_old`'s seal UTXO with no `spend_txid` hint. Both `gettxout` calls return `null`, and the bounded `<= 256`-block forward scan from `h_create` misses `h_spend > h_create + 256`, so the adapter emits `absent_from_utxo = true` with `spent_by_txid` omitted!
     - `dest_executor` enforces `SPEC-07 §2.2(4)(a)` requiring `blocks[block_hash] == confirmed_height` and `depth >= operator_min_depth` on the spending tx — **refusing `SERVICE_MIGRATION_INVALID` permanently**! Any holder with a predecessor grant older than ~42 hours is permanently locked out of cooperative `seallink-migration/1`!
  2. **Outcome B (Clean-room implementation reuses `evaluate_revocable_seal() == "revoked"` or accepts `absent_from_utxo == true` -> Fail-Open Unconfirmed Spend Bypass):**
     - Because `evaluate_revocable_seal()` (`SPEC-02 §6.1`) returns `"revoked"` for BOTH **mempool spends** and `absent_from_utxo = true` (even if spent in block `tip_height` with `depth = 1 < operator_min_depth` when the adapter hit the 256-block scan bound!), a clean-room implementation treating `absent_from_utxo = true` as satisfying `predecessor_grant_seals[]` **activates `dest_executor` while the predecessor spend is unconfirmed or shallow (`< operator_min_depth`)**!
     - A 1-block reorg or mempool eviction then restores `G_old` as unspent on `source_executor` (or any replica) while `dest_executor` is already live and admitting effects -> violates `SL-SERV-002` exclusive cut-over!
- **Spec/Schema Gap:** `SPEC-02 §6.1`'s `absent_from_utxo = true -> revoked` rule is fail-closed ONLY when "spent" triggers **refusal** (`SEAL_SPENT`), whereas `SPEC-07 §2.2(4)(a)` uses "confirmed spent at `>= operator_min_depth`" as a **positive admission predicate** without providing `spend_txid` hints on `MigrationFenceSubject` / `MigrationExportBundle` or specifying how `absent_from_utxo = true` must be handled.
- **Expected Negative Control:** `MigrationExportBundle` (or `predecessor_grant_seals[]`) carries mandatory `spend_txid` hints resolved via `txindex=1` (`getrawtransaction`), allowing `dest_executor` to prove `spent_by_txid` confirmed on the active chain at `depth >= operator_min_depth` regardless of `h_spend - h_create > 256`, while unconditionally rejecting `absent_from_utxo = true` and mempool/shallow spends with `SERVICE_MIGRATION_INVALID`.

---

### H-XM-08: Unanchored Incoming Guardian `seallink-assent/1` — Retired-Key Backdating vs. Silent Routine-Rotation Breakage Ambiguity

- **ID:** `H-XM-08`
- **Title:** Incoming guardian `seallink-assent/1` (`target_type = "seallink-guardian/1"`) lacks on-chain `0x01`/`0x02` anchoring and fails to specify `link.grant` resolution height (`h_init`/`h_app` vs live `eval_h`)
- **Severity:** `MEDIUM`
- **Exact Citations:**
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4 (L130): *"Incoming guardian `seallink-assent/1` (`target_type = "seallink-guardian/1"`) MUST enforce the incoming guardian's `link.grant` signature, `0x0b` compromise breaks, the universal origin/end/ward gate, AND confirmed freshness against the `0x12`/`0x0d` activation transaction's `block_time` (`MTP(11)`) ... failing closed to `zero_authority` whenever `block_time` (`ref_time`) is missing or any window/TTL invariant fails (`D23-FIX-07f`, `D24-FIX-09`)."*
  - `spec/SPEC-05-contracts-and-credentials.md` §2.2(3) (L59): `D20-DEC-6` mandates symmetric on-chain `0x01`/`0x02` assent anchoring (`h_assent <= h_anchor`) for ALL anchored contracts specifically *"preventing retired keys, `0x0b`-broken keys, or former guardians from backdating a forged assent to an earlier anchor height."*
  - `spec/SPEC-04-origin-and-guardianship.md` §3.4 (L116–125): `0x12` and `0x0d` commit ONLY `content_addr(seallink-guardian/1)` (which contains NO `assent_id` or `assent_sha256` field in `schemas/guardian.schema.json`!).
- **Invariant Violated:** Incoming guardian consent authenticity (`SL-ORIG-008`, `D20-DEC-6`) AND long-lived guardian key-rotation continuity (`SL-IDEN-003`).
- **Preconditions:** Ward origin with guardian `G_1` activated via `0x12` at `h_init` (or `0x0d` at `h_app`).
- **Exploit Construction:**
  - `SPEC-04 §3.4` (L130) checks freshness against `h_init`/`h_app` `block_time`, **but never specifies whether `G_1`'s `link.grant` is resolved at `h_init`/`h_app` OR at `eval_h` (tip)** — and neither `seallink-guardian/1` nor `0x12`/`0x0d` commits to `content_addr(assent)` on chain! Both clean-room interpretations fail a core invariant:
  1. **Interpretation A (`link.grant` resolved historically at `h_init`/`h_app`, no `0x01`/`0x02` anchor):**
     - Colluding `disposer + arbiter` (who co-sign `0x12`/`0x0d` and control `guardian_seal_pk` in `0x0d`/`0x0e`!) appoint unwitting victim `G_1` on chain at `h_app` WITHOUT `G_1`'s consent (initially `zero_authority`).
     - Months later, `G_1` rotates `link.grant` cleanly (`K_old -> K_new`) without publishing `0x0b`; subsequently `K_old` leaks from a retired backup.
     - Attacker uses leaked retired `K_old` to forge a **backdated** `seallink-assent/1` with `issued_at = block_time(h_app)` and `expires_at = issued_at + 3600`! Because `seallink-guardian/1` never commits to `assent` and `SPEC-04 §3.4` omits `D20-DEC-6` `0x01`/`0x02` anchoring, the forged assent passes historical `K_old` verification at `h_app`, retroactively turning the non-consensual slot from `zero_authority` into `active`!
  2. **Interpretation B (`link.grant` resolved live at `eval_h`):**
     - Honest guardian `G_1` legitimately signs `seallink-assent/1` under `K_1` at `h_init`. Six months later, `G_1` performs routine non-compromise key rotation `link.grant: K_1 -> K_2` (no `0x0b`).
     - Because `G_1`'s original assent was signed under `K_1` (and its 72h TTL prevents re-signing against `block_time(h_init)` six months later!), live `link.grant` verification fails `NAME_ROLE_CHANGED` — **silently demoting an active honest guardian into `zero_authority` permanently** upon routine key rotation!
- **Spec/Schema Gap:** `SPEC-04 §3.4` omits both (i) a normative `at_height` specification for resolving the incoming guardian's `link.grant` and (ii) `D20-DEC-6` `0x01`/`0x02` (or in-payload `assent_content_addr`) cryptographic binding of the incoming guardian's `seallink-assent/1` at `h_init`/`h_app`, causing clean-room implementations to diverge between retired-key backdating (A) and routine-rotation breakage (B).
- **Expected Negative Control:** Binding `incoming_assent_content_addr` (or requiring a confirmed `0x01`/`0x02` assent anchor at `h_assent <= h_init`/`h_app` per `D20-DEC-6`) paired with explicit historical `link.grant` resolution at `h_init`/`h_app` (with `0x0b` cutoff `h_init`/`h_app < h_c`) blocks retired-key backdating while preserving active guardian tenures across routine `link.grant` rotations.

**Cross-Surface Reference:** Related surface findings tracked under `x-ref H-S3-16 (Gap C eval height)`.

---

### H-XM-09: Cross-Service Grant Replay in Phase-1 Federated Screening (`policy.local_executor_name` & `key` Optional)

- **ID:** `H-XM-09`
- **Title:** Phase-1 federated screening leaves `policy.local_executor_name` (and `local_executor.key` in both phases) optional, allowing cross-service replay of unrelated grants issued by `trust_root_pin`
- **Severity:** `MEDIUM`
- **Exact Citations:**
  - `spec/SPEC-07-services-and-portability.md` §3 (L56): *"In BOTH Phase 1 (`screening`) and Phase 2 (`pii_disclosure`), `policy.trust_root_pin` ... is MANDATORY (`FEDERATION_POLICY_DENIED` if omitted), and **`policy.local_executor_name` is MANDATORY in Phase 2** (`FEDERATION_POLICY_DENIED` if omitted)."*
  - `spec/SPEC-07-services-and-portability.md` §3 (L70, L74): *"require `grant.executor.name == policy.local_executor_name` **when configured** AND `grant.executor.key == (policy.local_executor.key / policy.executor_cfg.key)` **whenever configured** (`GRANT_EXECUTOR_MISMATCH`)."*
  - `spec/SPEC-06-grants-and-delegation.md` §1.3 (L40) & §4 Step 10c (L158): requires concrete `grant.executor (name, key)` to match the local executor unconditionally (`GRANT_EXECUTOR_MISMATCH`).
- **Invariant Violated:** Concrete executor audience binding (`SL-ARCH-006`, `SL-GRNT-003`, `SL-SERV-004`) — a grant issued for Service A must never be accepted as admission authority by Service B.
- **Preconditions:** A federated screening service `S_screen` implements `verify_federation_disclosure` (Phase 1 `screening`) conforming strictly to `SPEC-07 §3`, configuring mandatory `policy.trust_root_pin = id/alice` and `policy.trusted_peers = [id/bob]` while omitting optional `policy.local_executor_name` (or configuring `local_executor_name` without `local_executor.key` in Phase 1 or Phase 2).
- **Exploit Construction:**
  1. `id/alice` (`policy.trust_root_pin`) previously issued a routine read-only, quota-bounded sealed grant `G_mail` to `id/bob` for an **unrelated concrete executor** `executor = {name: "id/mail-host-a", key: K_mail}` (e.g., `mail/read` with `seallink/bytes` quota, `external_mutation == false`).
  2. `id/bob` replays `G_mail` verbatim to `S_screen` during Phase-1 federated screening (`verify_federation_disclosure`).
  3. Because `policy.local_executor_name` is optional in Phase 1 and `G_mail` satisfies `grant.issuer == policy.trust_root_pin`, `grant.recipient == id/bob`, `external_mutation == false`, non-empty `quotas[]`, concrete `executor`, and valid `0x01`/`0x02` seal/anchor, `S_screen` **admits `G_mail`**, even though `G_mail` was issued strictly for `id/mail-host-a`!
  4. Even in Phase 2 (`pii_disclosure`), because `local_executor.key` is optional (`"whenever configured"`), a grant naming `executor = {name: policy.local_executor_name, key: K_rogue}` (pointing to a deprecated/rogue receipt key of the vault) passes `verify_federation_disclosure` without `GRANT_EXECUTOR_MISMATCH` unless `local_executor.key` is explicitly supplied.
- **Spec/Schema Gap:** `SPEC-07 §3` explicitly made `policy.local_executor_name` mandatory in Phase 2 (`D21-FIX-24`) but left it optional in Phase 1 (and left `local_executor.key` optional in both phases), contradicting `SPEC-06 §1.3`'s unconditional `(name, key)` executor binding.
- **Expected Negative Control:** `verify_federation_disclosure` MUST require `policy.local_executor_name` (and `policy.local_executor_key` / `executor_cfg.key`) in **BOTH** Phase 1 and Phase 2, refusing `FEDERATION_POLICY_DENIED` if omitted and `GRANT_EXECUTOR_MISMATCH` if `grant.executor` does not match `(name, key)`.

**Cross-Surface Reference:** Related surface findings tracked under `x-ref H-S5-14 (Part 2 executor.key)`.

---

### H-XM-10: Optional-Argument Quota Metering Fail-Open Gap (`tokens`/`cost`/`coins`/Custom) & R8.5 Template Stricter-Window Orphan-Pool Ambiguity

- **ID:** `H-XM-10`
- **Title:** Missing fail-closed rule when optional quota-metered arguments (`max_tokens`, `max_cost`, `amount`, custom quotas) are omitted, plus R8.5 child/template stricter-window orphan-pool clean-room ambiguity
- **Severity:** `MEDIUM`
- **Exact Citations:**
  - `spec/SPEC-06-grants-and-delegation.md` §2.2(1) (L69): specifies exact integer bindings: `seallink/bytes -> size_bytes -> max_output_bytes -> max_bytes, failing closed QUOTA_EXCEEDED if absent`; `seallink/duration -> ... failing closed QUOTA_EXCEEDED if absent`; **`seallink/tokens -> max_tokens`; `seallink/cost -> max_cost`; `seallink/coins -> amount`** — **omitting** `"failing closed QUOTA_EXCEEDED if absent"` for `seallink/tokens`, `seallink/cost`, `seallink/coins`, and reverse-DNS custom quota kinds!
  - `schemas/profile-agent.schema.json#/$defs/AgentToolArgs` (L68–80): `required: ["tool", "input_sha256", "max_output_bytes", "max_wall_sec"]` — **`max_tokens` and `max_cost` are OPTIONAL**!
  - `schemas/profile-agent.schema.json#/$defs/AgentBriefArgs` (L19–29): has **neither** `max_tokens` nor `max_cost` (nor `max_bytes`).
  - `spec/SPEC-06-grants-and-delegation.md` §3(3) (L105): R8.5 states: *"for every `q` in `delegate.pools[]`, `pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)` **(with any unmatched/orphan pool entry bounded by covering parent/contract capabilities and their windows)**."*
  - `spec/SPEC-01-wire-and-crypto.md` §6.2 (L175): `SL-WIRE-017` item 3 permits a narrowed capability to introduce **additional stricter quota keys** (e.g., parent carries `term` quota `100`, template introduces both `term` `100` and a stricter `seconds:3600` quota `20`).
- **Invariant Violated:** Deterministic non-overrun quota conservation (`SL-GRNT-007`, `SL-GRNT-010`) and cross-language Go/Rust determinism (`CONFORMANCE.md §2`).
- **Preconditions:**
  - **Seam A:** An issuer restricts an `agent/tool` capability with a `seallink/tokens` (e.g., `max: "10000"`) or `seallink/cost` (`max: "500"`) quota (both standard registered quotas in `registry/constraints.json`). The recipient invokes `agent/tool` omitting optional `arguments.max_tokens` / `arguments.max_cost` (which passes `AgentToolArgs` schema validation!).
  - **Seam B:** A delegating root grant's `parent.capabilities[0]` declares `{seallink/count, term, max: "100"}`, while `delegate.groups[0].template.capabilities[0]` introduces an additional stricter window `{seallink/count, seconds:3600, max: "10"}` alongside `term: "10"` (valid narrowing under `SL-WIRE-017`) and lists both keys in `delegate.pools[]` (required by R8.5 part (i)).
- **Exploit Construction:**
  1. **Seam A (Zero-debit quota bypass on `seallink/tokens` & `seallink/cost`):**
     - Because `SPEC-06 §2.2(1)` explicitly specifies `"failing closed QUOTA_EXCEEDED if absent"` ONLY for `seallink/bytes` and `seallink/duration` — and `AgentToolArgs` makes `max_tokens` and `max_cost` optional — a clean-room implementation that falls back to `0` (or skips debiting) when `arguments.max_tokens` / `arguments.max_cost` is absent lets the recipient execute **unlimited `agent/tool` invocations** without ever decrementing the grant's `seallink/tokens` or `seallink/cost` ceiling!
     - Conversely, another clean-room implementation failing closed `QUOTA_EXCEEDED` diverges across Go/Rust verifiers.
  2. **Seam B (R8.5 orphan-pool stricter-window divergence):**
     - Under R8.5 (L105), `{seallink/count, seconds:3600}` is NOT declared on `pcap` (only `term` is), making it an "unmatched/orphan pool entry".
     - The parenthetical *"(with any unmatched/orphan pool entry bounded by covering parent/contract capabilities and their windows)"* has **no formal mathematical formula** specifying whether `seconds:3600` is bounded by `pcap`'s `term` ceiling (`pool_max <= pcap.term.max`), whether a shorter `seconds:3600` window is bounded by a `blocks:N` parent window (incomparable units!), or whether unmatched pool entries are rejected unconditionally as `GRANT_CHILD_WIDER`.
     - Clean-room Go and Rust implementations will diverge on legitimate stricter-window delegation templates AND on adversarial pool-inflation attempts (e.g., orphan pool entry on `seconds:3600` with `max = 10^18` when parent only has `term = 100`!).
- **Spec/Schema Gap:** `SPEC-06 §2.2(1)` fails to state a universal fail-closed rule (`QUOTA_EXCEEDED` whenever ANY quota declared on a matched capability or `session.quotas` lacks its required metering argument), and `SPEC-06 §3(3)` leaves orphan/additional-window pool bounding underspecified as informal prose.
- **Expected Negative Control:** (a) Omitting `max_tokens` when `matched_cap` (or `session.quotas`) declares `seallink/tokens` (or omitting `max_cost` for `seallink/cost`, `amount` for `seallink/coins`, or the argument for any custom quota) MUST uniformly refuse `QUOTA_EXCEEDED`; (b) `SPEC-06 §3(3)` defines an exact formal bound for template-introduced quotas in `delegate.pools[]` (or bounds them explicitly by matching `(kind, resource, unit)` `term` parent caps and forbids incomparable-window orphan pools with `GRANT_CHILD_WIDER`).

**Cross-Surface Reference:** Related surface findings tracked under `x-ref H-S5-05 (R8.5 conservation)`.

---

### H-XM-13: Own-Host `root-rotate` Custody Deadlock After Emergency `0x0b(role="grant")` Rotation & Omitted `local_host_id` Fail-Open Seam

- **ID:** `H-XM-13`
- **Title:** Emergency `0x0b(role="grant")` rotation permanently deadlocks own-host `root-rotate` (`F-34` fallback applied to `root-cancel` only), and `SPEC-03 §3.1` omits fail-closed `local_host_id` mandate on standalone `root-rotate`/`config-section`
- **Severity:** `MEDIUM`
- **Exact Citations:**
  - `spec/SPEC-03-identity-and-custody.md` §6(3) (L208): *"Routine rotation uses a `root-rotate` statement signed **strictly by the old `pinned_grant_policy`** (`CRED_ISSUER_CLOSED` if the old `pinned_grant_policy` has a `0x0b(role="grant")` compromise break or durable role closure) ... At any height `chain.tip_height < effective_height`, the old `pinned_grant_policy` — **OR, whenever the old `pinned_grant_policy` has been invalidated by a confirmed `0x0b(role="grant")` compromise break (or durable `CRED_ISSUER_CLOSED` role closure), the issuer's live rotated, non-compromised `link.grant` policy (`D24-FIX-12` / `F-34`, eliminating permanent custody deadlock after emergency `0x0b(grant)` rotation!)** — (via a signed `seallink-statement/1` with `statement_kind = "root-cancel"`, ...)."*
  - `spec/SPEC-03-identity-and-custody.md` §3.1 (L102): *"(3) foreign verifier refusal on own-host-only kinds (`is_foreign_service and statement_kind ∈ {"config-section", "root-rotate", "root-cancel"}` -> `DEVICE_UNAUTHORIZED`) and own-host `host_id` binding (**mandatory fail-closed on `root-cancel`**, `DEVICE_UNAUTHORIZED`)."*
- **Invariant Violated:** Sovereign emergency recovery liveness (`SL-IDEN-012`) and own-host command isolation (`SL-ARCH-006`, `SL-IDEN-011`).
- **Preconditions:**
  - **Seam A:** Host `H` has pinned `pinned_grant_policy = K_old`. Owner's `K_old` is compromised; owner rotates `link.grant` on chain to `K_new` and broadcasts `0x0b(role="grant", compromised_policy=K_old)`. Owner now needs to rotate host `H`'s trust-root pin from `K_old` to `K_new` using `root-rotate` (without waiting 7 days / 1008 blocks for an unassisted admin override!).
  - **Seam B:** Host `H_2` calls standalone `verify_statement` on a `root-rotate` or `config-section` statement without explicitly passing `local_host_id` (leaving it `None`).
- **Exploit Construction:**
  1. **Seam A (`root-rotate` permanent custody deadlock):**
     - After confirming `0x0b(role="grant", K_old)` and rotating on-chain `link.grant -> K_new`, the owner can cancel an admin override via `root-cancel` signed by `K_new` (thanks to `D24-FIX-12 / F-34`), **but CANNOT execute `root-rotate`!**
     - Signing `root-rotate` with `K_old` refuses `CRED_ISSUER_CLOSED`; signing `root-rotate` with `K_new` refuses `WIRE_SIGNATURE` (strictly `old pinned_grant_policy`)!
     - Because the host remains pinned to dead `K_old` indefinitely, the legitimate owner is forced into the 7-day / 1008-block unassisted admin override path — **leaving the host unable to rotate off a compromised trust root for a full week**!
  2. **Seam B (Cross-host replay when `local_host_id` is omitted on `root-rotate` / `config-section`):**
     - `SPEC-03 §3.1` (L102) explicitly mandates fail-closed `local_host_id` presence ONLY on `root-cancel` (matching §6(3) L208: `"omitted/mismatched local_host_id"` on `root-cancel` vs only `"subject.host_id != local_host_id"` on `root-rotate`).
     - A clean-room standalone `verify_statement` implementation checking `if local_host_id is not None and subject.host_id != local_host_id:` on `root-rotate` and `config-section` **accepts Host A's `root-rotate` or `config-section` statement on Host B** whenever the caller omits `local_host_id`!
- **Spec/Schema Gap:** `D24-FIX-12 / F-34` added the post-`0x0b(grant)` live-rotated `link.grant` fallback (and fail-closed mandatory `local_host_id`) only to `root-cancel`, forgetting symmetric `root-rotate` (and `config-section` mandatory `local_host_id`).
- **Expected Negative Control:** (a) After `0x0b(role="grant")` closes `pinned_grant_policy`, a `root-rotate` statement signed by the issuer's live non-compromised rotated `link.grant` (matching the pinned `(root_name, registration, owner_policy)`) MUST succeed cleanly; (b) omitting `local_host_id` on `verify_statement` for ANY own-host-only `statement_kind ∈ {"config-section", "root-rotate", "root-cancel"}` MUST fail closed `DEVICE_UNAUTHORIZED`.

---

### H-XM-15: Global JSON Schema Draft 2020-12 Cross-Schema Hardening Gaps

- **ID:** `H-XM-15`
- **Title:** Global JSON Schema Draft 2020-12 audit identifies 8 cross-schema validation & determinism gaps across `schemas/*.schema.json` and `conformance/schemas/*.schema.json`
- **Severity:** `MEDIUM`
- **Exact Citations:**
  1. `schemas/invocation.schema.json#/$defs/BucketIdStr` (L427–431): `pattern: "^(term|(blk|sec):[0-9]+)$"` — **no `maxLength`**, allows leading zeros (`blk:000100`, `sec:0000`) and unbounded digits (`> 2^53 - 1`), contradicting `SPEC-06 §2.2(2)` canonical `decimal(...)`.
  2. `schemas/invocation.schema.json` `JournalEntry(kind="log-head")` (L942–982):
     - Missing `if max_seq == 4096 then terminal == true` (unlike `TrustedEpochAnchor` in `log.schema.json` L549–554);
     - `next_log_outpoint` and `handover_next_outpoint` reference generic `Outpoint` (`Vout` `0..4294967295`) instead of requiring `vout: {"const": 1}` (contradicting `SPEC-05 §6(2)` L173–174);
     - Missing `dependentRequired: {"predecessor_log_id": ["root_log_id"]}` (allows persisted handed-over `log-head` without `root_log_id`, breaking `SPEC-05 §6(1)` L162 $O(1)$ `root_log_id` checks).
  3. `schemas/invocation.schema.json` `JournalEntry(kind="session-state")` (L776): `opener_auth_seal` references `common.schema.json#/$defs/Seal` (`OwnerScriptPolicy`, permitting `multisig`/`branch` scripts) instead of `RevocableSeal` (`P2wpkhScriptPolicy`), mismatching `AuthEntry.seal` (`manifest.schema.json` L253) and `member_entry_seal` (`invocation.schema.json` L779, which uses `RevocableSeal`).
  4. `schemas/common.schema.json#/$defs/SingleLine` (L7–10): `{ "type": "string", "not": { "pattern": "\n" } }` — **no `maxLength`!** Used in `ConstraintPredicate.in` and `.not_in` (L358–367, up to `256` items), whereas `eq`/`prefix`/`suffix` at L347–356 are capped at `maxLength: 512`. Also used in `ClaimObject.key` (L197) without `maxLength`.
  5. `schemas/origin.schema.json` `Origin` `claims` (L134–140): permits `claims.majority_commitment` on a **guardian-less adult `person` origin** (only requires `origin_class == "person"`, NOT `guardian_policy` presence!), creating ambiguity in `SPEC-04 §4/§6` checks keyed on `"origin with majority_commitment"`.
  6. `schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy` (L443, L452–455) & `schemas/manifest.schema.json` `release.allowed_product_prefixes` (L123):
     - `allowed_product_prefixes` pattern `^[a-z0-9._-]+(/[a-z0-9._-]+)*/$` allows `.` and `..` path segments (e.g., `../`, `foo/./`, `a/../`) at Step 8 schema validation (unlike `ReleaseRecord.product_id` in `log.schema.json` L306 which enforces negative lookahead forbidding `.`/`..` at Step 8!);
     - `GatekeeperPolicy.release_floor` (L452–455) has **no `propertyNames`** (allowing arbitrary keys including `.`, `..`, `\n`, or 100KB strings!) and **no `maxProperties`**.
  7. `conformance/schemas/chainview.schema.json`:
     - `ChainViewTx` (L203–237): allows contradictory `in_mempool: true` **simultaneously** with `confirmed_height` + `block_hash`, and lacks `dependentRequired` pairing `confirmed_height <-> block_hash`;
     - `ChainViewTxOutput` (L312–343): allows contradictory `spent_by_txid` simultaneously with `absent_from_utxo: true`;
     - `ChainView` root (L60–116): `blocks`, `block_times`, `txs`, `names`, `name_registrations` have **no `propertyNames`** regexes (e.g., `Hex64` / `Uint53` decimal string keys) and `absent_txids`/`comparison_peers`/`updates`/`inputs`/`outputs` lack `maxItems`.
  8. `conformance/schemas/independent-verification.schema.json` (L12–16, L39–43):
     - `SshArmoredSig` (`pattern: "-----BEGIN SSH SIGNATURE-----[\\s\\S]+-----END SSH SIGNATURE-----"`) is **unanchored** (lacks `^...$`), allowing arbitrary leading/trailing garbage to pass schema validation;
     - `SemverTagStr` (`pattern: "^v[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?$"`) allows leading zeros (`v01.00.00`) and empty/trailing-dot prerelease identifiers (`v1.0.0-..`).
- **Invariant Violated:** Closed-schema strictness (`SL-WIRE-010`, `SPEC-01 §7 Step 8`) and deterministic cross-language state/journal serialization (`CONFORMANCE.md §2`).
- **Preconditions:** Adversarial wire/journal/policy/fixture inputs submitted to clean-room implementations relying on Draft 2020-12 JSON Schema validation at Step 8.
- **Exploit Construction:**
  1. **Journal bucket-key split (`BucketIdStr`):** A tampered or crafted `JournalSeed` / `JournalEntry` using `bucket_id = "blk:000100"` passes `invocation.schema.json` validation cleanly. A Go/Rust implementation indexing buckets by parsed `(kind, uint64)` merges `"blk:000100"` with `"blk:100"`, while a Python/TS string-keyed verifier treats them as separate quota buckets — or a 1000-digit `blk:999...9` overflows `uint64` during restart replay (`JOURNAL_LOST` vs admit divergence!).
  2. **Journal `log-head` non-canonical persistence:** A corrupted/crafted `JournalEntry(kind="log-head")` with `max_seq = 4096, terminal = false`, or `next_log_outpoint.vout = 2`, or `predecessor_log_id` without `root_log_id`, passes Step 8 schema validation during restart replay (`SPEC-06 §6(6)`).
  3. **Adult `person` with `majority_commitment`:** An origin with `origin_class = "person"`, `claims.majority_commitment` present, and **no `guardian_policy`** passes `origin.schema.json`, triggering `SPEC-02 §2.2` L65's `credible_utc_interval` requirement (`GUARDIAN_TIME_BOUNDARY`) on an adult origin that was never a ward!
  4. **Unbounded `SingleLine` & `release_floor`:** Crafting a 256-item `ConstraintPredicate.in` with multi-KB strings (up to wire cap) bypasses the 512-byte string cap intended for `eq`/`prefix`/`suffix`, and crafting `GatekeeperPolicy.release_floor` with `../` or `\n` keys bypasses schema validation.
- **Spec/Schema Gap:** Individual schema `$defs` drifted behind prose constraints added across drafts (especially `D24`/`D25` fixes applied in prose or one schema file without propagating across sibling schemas).
- **Expected Negative Control:** Tighten all 8 schema locations: anchor `BucketIdStr` to canonical non-leading-zero `uint53` (`^(term|(blk|sec):(0|[1-9][0-9]{0,15}))$`, `maxLength: 20`); add `max_seq == 4096 => terminal == true`, `vout: const 1`, and `predecessor_log_id -> root_log_id` on `log-head`; switch `opener_auth_seal` to `RevocableSeal`; bound `SingleLine` (`maxLength: 512` on predicates); require `guardian_policy` whenever `claims.majority_commitment` is present on `Origin`; forbid `.`/`..` segments in `allowed_product_prefixes` and bind `release_floor` `propertyNames` to `ProductIdStr` + `maxProperties: 1024`; add mutual-exclusion `allOf` + `propertyNames` on `chainview.schema.json`; anchor `SshArmoredSig` and tighten `SemverTagStr`.

**Cross-Surface Reference:** Related surface findings tracked under `x-ref H-S2-11, H-S3-19, H-S5-09`.

---

## 5. Probed & Spec-Hardened Invariants (Phase-2 Code-Parity Checkpoints)

The following invariants survived Phase-1 blind specification/schema review as hardened in `v1.0.0-draft.25` prose/schemas, but represent subtle, regression-prone boundaries that MUST be verified directly against `tools/` and clean-room implementations during Phase 2.

### 5.1 Surface 1: Wire, Crypto & Hardware Auth

The following Surface-1 areas were probed thoroughly and appear **cryptographically and normatively airtight in the spec/schemas**, with specific clean-room implementation edge cases flagged for Phase 2 code verification:

1. **BIP-340 Tagged Hash Domain Separation & Preimage Non-Ambiguity (`SPEC-01 §3`, `§4.2`, `§5`; `registry/object-types.json`):**
   - All 39 object `type` strings and all 19 `reserved_internal_domains` in `registry/object-types.json` are pairwise disjoint.
   - All binary `H_tag` concatenations use fixed-length leading fields (`signing_digest_32B || uint32_be(slot) || UTF8(guardian_name)`, `salt_32B || canonical_JCS(obj)`, `mask_seed_32B || uint8(level) || uint64_be(prefix)`, `mask_seed_32B || leaf_digest_32B || uint32_be(ctr)`, `c(n-1)_32B || canonical_JCS(entry_n)`), eliminating boundary/length-extension collisions.
   - `seallink-clause/1` is shared across 5 selective-disclosure contexts, but the 4 JSON shapes have pairwise-disjoint key sets and live in distinct parent object fields; `ClaimObject` binds `claim_obj.key == map_key` preventing cross-key substitution.
2. **X25519 Low-Order & Non-Canonical Rejection (`SPEC-01 §4.1`, line 68):**
   - Verified mathematically: enforcing `(raw[31] & 0x80) == 0`, `u < 2^255 - 19`, and rejecting the exact 5 canonical low-order coordinates (`0`, `1`, two order-8 curve points, and `2^255 - 20` on the twist) exhausts all 12 `cr.yp.to` low-order Curve25519/twist u-coordinates. *Phase 2 check:* verify Go/Rust implementations reject bit-255 set and `u ∈ [2^255 - 19, 2^255 - 1]` BEFORE masking/reducing mod `p`.
3. **OpenSSH `ssh-ed25519` (`PROTOCOL.sshsig`) Framing (`SPEC-01 §4.1`, line 64):**
   - Byte length verified exact: `6 + (4+11) + (4+0) + (4+6) + (4+64) = 103` bytes, matching `ssh-keygen -Y sign -n seallink-v1` over raw 32B `digest`, cleanly domain-separated from raw 32B `ed25519` and `>= 69`B `fido2-eddsa`. *Phase 2 check:* verify `ssh-ed25519` hashes raw 32B `digest` (not 64-char hex ASCII!) inside `SHA512(digest)`.
4. **`Uint64Str` Regex Exactness (`schemas/common.schema.json:75`):**
   - Verified exhaustively across every digit position prefix up to `18446744073709551615` (`2^64 - 1`) and `18446744073709551616` (`2^64`): zero false accepts or false rejects.
5. **All 87 Unicode Full Case-Fold Aliases in `schemas/name-value.schema.json`:**
   - Verified programmatically over all `U+0000..U+10FFFF` via Unicode full `casefold()`: exact set equality (23 for `link`, 1 for `m`, 63 for `nostr` = 87 total, zero missing, zero extra). *Phase 2 check:* ensure Go does not rely on `strings.EqualFold` (which misses the 16 `U+FB05`/`U+FB06` ligatures!).
6. **`registry/locator-schemes.json` IPv4/IPv6 CIDR Tables:**
   - IPv4 table covers every non-globally-reachable RFC 6890 / IANA special-purpose block; IPv6 `require_ipv6_global_unicast_cidr = "2000::/3"` combined with the blocked `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20` CIDRs blocks loopback, ULA, link-local, IPv4-mapped, SIIT, NAT64, Teredo, 6to4, and documentation ranges. *Phase 2 check:* verify Go/Rust implementations evaluate the exact registry CIDR table (including `2001:30::/28` and `3fff::/20`) rather than stdlib `IsGlobalUnicast()` (which in Go accepts `2001:db8::/32`, `3fff::/20`, `2002::/16`, `2001::/32`, and `fc00::/7` in older versions!).
7. **7-Predicate Constraint Algebra Soundness (`SPEC-01 §6.2`, `registry/constraints.json`):**
   - Conservative pairwise attenuation (`child <= parent => match(v, child) => match(v, parent)`) holds across all 7 predicates (`eq`, `in`, `not_in`, `prefix`, `suffix`, `range`, `hash_eq`), including `uint53` / canonical `uint64_str` matching. *Phase 2 check:* verify UTF-16 code-unit sorting (`"\U00010000" < "\uE000"`) in BOTH JCS object keys (Step 5) AND `in`/`not_in` arrays (Step 9b.5) — Go `string <` and Python `str <` both sort by UTF-8/scalar value (`"\uE000" < "\U00010000"`), which is WRONG for astral vs BMP `U+E000..U+FFFF`!
8. **Sparse Masked Salted Merkle Trees (`SPEC-03 §3.1`, `seallink-set-head/1`):**
   - Leaf type tagging (`H_tag("<entry_type>", JCS(entry))`), outer leaf tagging (`seallink-merkle-leaf/1`), internal node tagging (`seallink-merkle-node/1`), positional masks (`seallink-set-mask/1`), and fixed depths `16/16/20/34` prevent cross-set proof replay and second-preimage attacks.
9. **JCS Surrogate-Preserving Step 2c–Step 4 Precedence & `p256` Pre-Hash / Low-S (`SPEC-01 §7`, `§4.1`):**
   - *Phase 2 checks:*
     - Verify Go/Rust JSON parsers preserve unpaired UTF-16 surrogates (`\uD800`) through Steps 3–4 (Go `encoding/json` silently replaces unpaired surrogates with `U+FFFD` — breaking `{"\uD800":1,"\uD801":2}` -> `WIRE_DUPLICATE` instead of `WIRE_STRING`!), reject 5000-digit integers as `WIRE_NUMBER` without DoS, and track backslash parity in Step 2b lexical depth scan (`{"a":"\\"[[...`).
     - Verify `p256` does NOT double-hash `digest`, enforces `1 <= r < n` and `1 <= s <= floor(n/2)`, and `DeviceSignatureSet` verifies EVERY entry in `sigs[]` (including `UP`/`UV` on all FIDO2 entries, never short-circuiting after `m` valid signatures).
     - Verify `registry/key-roles.json` `allowed_operations` matches `registry/object-types.json` `signer_roles` 1-to-1 (verified exact match across all 39 object types).

### 5.2 Surface 2: Namecoin Consensus, Scripts & Ownership Continuity

The following invariants were rigorously probed during Phase 1 and found **correctly hardened in the specification prose/schemas**, but are notoriously error-prone in implementations and MUST be verified byte-for-byte against `tools/` and clean-room implementations in Phase 2:

1. **All 87 Unicode full case-fold & ligature aliases in `schemas/name-value.schema.json`:** Programmatically verified against full Unicode (`U+0000..U+10FFFF`) — all 87 aliases of `link`, `m`, `nostr` (including `U+212A` Kelvin sign, `U+017F` long s, and `U+FB05`/`U+FB06` ligatures) are present with 0 missing and 0 extra. Verify in Phase 2 that `name-value` parsing maps all 87 to `WIRE_DUPLICATE` (NOT `WIRE_MEMBER`) and catches escaped JSON forms (`"\u212a"`).
2. **`CScriptNum` minimal signed push encoding for `guardian_slot_pending` `<D>` (`1 <= D <= 65535`):** `1..16` -> `0x51..0x60`; `17..127` -> `01 <b0>`; `128..32767` -> `02 <b0> <b1>` (critical: `128` MUST be `02 80 00`, NOT `01 80` which is `-0`!); `32768..65535` -> `03 <b0> <b1> 00` (critical: `32768` MUST be `03 00 80 00`, NOT `02 00 80` which is negative!).
3. **`CNameScript` 1-byte minimal push (`0x01 <byte>`) vs. Bitcoin `SCRIPT_VERIFY_MINIMALDATA`:** Namecoin `CNameScript` rejects `OP_1..OP_16` and `OP_1NEGATE` (`opcode > OP_PUSHDATA4`), so 1-byte name/rand/value pushes of `0x01..0x10` or `0x81` MUST use `0x01 <byte>` (`SPEC-02 §3.2` line 127). Verify code does NOT reject `0x01 0x05` or `0x01 0x81` as "non-minimal".
4. **`OP_NAME_UPDATE` consensus-unspendable drop sequences (`OP_2DROP OP_2DROP`):** While `SPEC-02 §3.2` line 138 accepts any `(OP_DROP | OP_2DROP | OP_NOP)+` sequence as valid on `owner_authored == true` updates, `OP_2DROP OP_2DROP` on `OP_NAME_UPDATE` (dropping 4 items from 3) is consensus-unspendable (`SCRIPT_ERR_INVALID_STACK_OPERATION`), permanently locking out `0x0b`/`0x10`/renewals until expiry (same footgun as `521..1023`-byte values). Verify how code handles stack-underflow drop sequences in authoring vs observation mode.
5. **BIP-68 `nVersion` unsigned `2 <= nVersion <= 0xFFFFFFFF` (`SPEC-02 §3.4`):** Confirmed matches Bitcoin Core v28 / Namecoin Core `nc28.0` (`uint32_t version`). Verify Phase-2 code uses unsigned 32-bit comparison (accepting `0x80000000`, rejecting `0`, `1`, and `> 0xFFFFFFFF`).
6. **`CastToBool` non-minimal `OP_IF` branch selectors (`SPEC-02 §5.1`):** Verify `CastToBool` treats `""`, `"00"`, `"0000"`, `"80"`, `"0080"` as FALSE and `"8000"`, `"01"`, `"02"` as TRUE — and enforces `<= 520` bytes on selectors AND strict `""` (0-byte `NULLDUMMY`, rejecting `"00"`/`"80"`) on `OP_CHECKMULTISIG`, across BOTH Witness Profile `W` AND `0x08` / `0x0e` / `0x11` branch attribution!
7. **Tier-2 SPV `compact_to_target` & `target_to_compact` (`PROFILE-artifact-v1.md §3.1, §3.2`):** Verified overflow guards `(size > 34) or (mant > 0xff and size > 33) or (mant > 0xffff and size > 32)` match Bitcoin Core `arith_uint256::SetCompact`, and `B >= 18144` (`H = B + 2016 >= 20160` -> `H - 2017 = B - 1`) matches Namecoin `src/pow.cpp`. Verify Phase-2 code handles `target_to_compact` sign-bit shift (`mant & 0x00800000 != 0` -> `mant >>= 8; size += 1`), small `size < 3` targets, and `nbits = 0x00000001` (`target == 0` -> reject).
8. **Tier-2 SPV `CVE-2012-2459` odd-position duplicate guard & `AuxPowProof` 64-byte leaf impossibility:** Verified multi-level phantom indices (e.g., `tx_index = 6` in a 5-tx block) hit `(idx & 1) == 1 && sib_le == cur` at an upper level; verified `AuxPowProof.parent_coinbase` cannot fit a valid 40-byte AuxPoW commitment inside a 64-byte internal Merkle node (`>= 91` B required). Verify Phase-2 code enforces `sib_le != cur` on EVERY level of `txid_branch`, `wtxid_branch`, and `coinbase_merkle_branch`, and enforces `len(non_witness) != 64` on `coinbase_tx`, `tx`, and `prevout_tx` plus `len(full_tx) != 64` on `tx`.
9. **Tier-2 SPV `H-9` `LegacyFirstUpdateProof` witness-strip guard & `minimum_chainwork` non-double-counting:** Verified `H-9` blocks stripping a native SegWit `OP_NAME_NEW` witness to spoof `owner_authored = false`; verify Phase-2 code checks `prev_output.trailing_script_pubkey` is neither 22B `P2WPKH` nor 34B `P2WSH` in `LegacyFirstUpdateProof` and accumulates `minimum_chainwork` strictly over `headers[1:]`.
10. **Shallow (`depth < effective_depth`) spent seal fast-to-halt order (`SPEC-02 §6.1`):** Verify Phase-2 code checks confirmed + `ScriptPolicy` match -> `spent` (`SEAL_SPENT` with durable closure, even at depth 1 < `effective_depth`!) BEFORE checking `depth < effective_depth` (`CHAIN_DEPTH_INSUFFICIENT`), AND verifies `txs[spent_by_txid]` actually exists on active chain (with `h_spender >= h_output` and valid `blocks[block_hash]`) or `in_mempool == true` and spends `(seal_txid, seal_vout)` before writing a permanent closure!
11. **`0x0c` (78B) and `0x13` (82B) display-order `txid` bytes & `0x0b` post-break `h_c < h_seg` precedence:** Verify Phase-2 code uses display-order `bytes.fromhex(txid_hex)` (NOT reversed Bitcoin internal wire order) for `0x0c`/`0x13` frames, and checks `0x0b` upper bound `h_c <= confirmed_height` FIRST, then `had_custody_break && h_c < current_h_seg` (inert!) BEFORE `h_c < registration_height` (`CHAIN_FRAME_INVALID`).
12. **`conformance/schemas/independent-verification.schema.json`:** Verified `implementations` `contains` forces exact 1 `"go"` + 1 `"rust"`. Note minor regex looseness in `SemverTagStr` (`^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$` permits leading zeros `v01.00.00` and empty dot segments `v1.0.0-..`) and `SshArmoredSig` (lacks `-----END SSH SIGNATURE-----` anchor) — verify `verify_rc1_gate.py` enforces strict checks in Phase 2.

### 5.3 Surface 3: Origin & Guardianship State Machine

The following subtle attack paths were probed during Phase 1 and appear **hardened in the `draft.25` specification prose/schemas**, but are high-value **Phase-2 code-verification targets** because subtle off-by-one or ordering bugs in reference or clean-room Go/Rust implementations can easily regress them:

1. **78B `0x0c` & 82B `0x13` On-Chain Determinism & Non-Retroactive `confirmed_height <= h_promo` Validation (`D20-DEC-8`, `SPEC-04 §2.2(2), §6(2), §6.1(2)`):** Verify code never inspects `target_reg` updates strictly after `h_promo` (or `h_bind`), rejects legacy 42B/74B `0x0c` frames (`CHAIN_FRAME_INVALID`), requires `firstupdate_self_funded == true` even on unspent `unknown_unspent_spk` `0x0c` targets (`D22-FIX-06`), and fails closed `ORIGIN_STATUS_INCOMPLETE` if an unspent `unknown_unspent_spk` `0x0c` target publishes any `link.{grant,cred,notary,release}` or `nostr` key (`D23-FIX-14`).
2. **Zero Truncation Waivers on Unactivated `0x13` `B_2` (`awaiting_activation == true`, `D25-FIX-10` / `B04`):** Verify code enforces `history_truncated == true` with `first_error_height <= min(deadline - 1, eval_h)` (inside pending `0x0c`) and `first_error_height <= eval_h` (at final evaluation) -> `ORIGIN_STATUS_INCOMPLETE`, including when `first_error_height` is omitted (`None`), and NEVER treats `history_truncated == true` on `b2_reg` at `h_13` as inert.
3. **`0x13` Strict Pre-`b2_reg` Inertness Ordering (`(i) -> (ii) -> (iii) -> (iv) -> (v) -> (vi)`, `D20-FIX-01`, `D20-FIX-02`, `D21-FIX-12`, `D23-FIX-02`, `D24-FIX-09` / `F-19`):** Verify code evaluates `B_1` checks, delay range, unique `T_offer` (rejecting `>= 2` qualifying `T_offer` inputs, `h_offer == h_13`, `nVersion != 0x7100`, and excluding `B_1` self-change / foreign-name prevouts when `b2_reg` missing), and `NameStr` UTF-8 target check strictly BEFORE `b2_reg` missing/truncation fail-closed checks; verify `b2_reg` `OP_NAME_FIRSTUPDATE` count `<= 16,384` is evaluated strictly at `confirmed_height <= h_13` (NOT full lineage `<= tip_height`, which would cause split-brain on the 16-abort cap!).
4. **`0x13` Step-3 Activation Full `name-value` + `SL-IDEN-003` + SSRF Validation (`D25-FIX-10`) & Inert Same-Block Non-`SIGHASH_ALL` Non-Veto (`D23-FIX-12`):** Verify code runs full schema/on-curve/SSRF/disjointness validation on the Step-3 activation update even when followed by a later `{}` renewal, and does not let a subsequent same-block non-`SIGHASH_ALL` update veto or re-arm `awaiting_activation`.
5. **Post-Cancel `B_2` Isolation (`D20-FIX-02`) & `0x0c` Intercept `B_2` Truncation Check (`D24-FIX-08`):** Verify code does NOT scan `b2_reg` past `min(deadline - 1, cancel_height)` after cancellation, while STILL verifying `b2_reg` non-truncation through `min(H, deadline - 1)` before resolving a `0x0c` intercept at `H` (and allowing over-cap non-truncated `B_2` to forfeit `0x10` without blocking `0x0c` intercept).
6. **Same-Block State-3 `0x10` Lockout (`h_cancel == h_emancipated`), Missing `cancel_block_time` (`D24-FIX-08`), & Withheld `opened_majority_unix` (`D21-FIX-15`):** Verify code rejects same-block `h_cancel == h_emancipated` (requires strict `h_emancipated < h_cancel`), fails closed `ORIGIN_STATUS_INCOMPLETE` when `opened_majority_unix` is omitted with a historical pre-State-4 `0x10` (with zero unconditional `capacity/1` waiver) or when `cancel_block_time` is omitted, and never lets a childhood guardian rotation `W1 -> W2` bypass State-3 lockout.
7. **State-4 Stickiness, Childhood `0x0c` Non-Auto-Emancipation, & Emancipated-Adult Contract Continuity (`F-21`):** Verify a childhood `0x0c` (`block_times[h_promo] < T`) stays `GUARDIAN_TRANSFER_PENDING` when `T` arrives, verify Path-1 handover rejects `u_xfer < h_capacity_anchor` or transfers on a superseded `B_1` when `active_reg = B_2_child`, verify `emancipated_owner_policy` resets cleanly on post-emancipation `0x0c` recovery, and verify `SPEC-05 §2.1(1)` grant-participant binding recognizes an emancipated adult's live `effective_binding` after `0x0c`/`0x13` rebinding (`F-21`).
8. **`0x0e` CSV Witness, `CastToBool`, `nVersion >= 2`, & `0x0f` `disposer_pk`/`arbiter_pk` Rotation Enforcement:** Verify `0x0e` locates the exact input spending `(T_app, pending_vout)` (never hardcoded `inputs[0]`), rejects omitted/invalid `version` or `sequence` (`< 2`, bit 31/22 set, `(seq & 0xffff) < delay_blocks`), rejects non-4-item or truthy `CastToBool` selectors (disposer/challenger veto masquerading as `0x0e`), verifies `0x0f` forbids `retain_active`/`retain_vacant` whenever `disposer_pk` or `arbiter_pk` changes (`CHAIN_SCRIPT_UNSUPPORTED`), preserves `zero_authority` status across `0x0f retain_active`, and uses `origin.name_recovery.{disposer_pk, arbiter_pk}` (NEVER `active_roster.{disposer_pk, arbiter_pk}`) for `recovery_seal` after a `0x0f` key rotation.
9. **UTXO-Spine Isolation from `0x0b(role = "cred")` (`D20-DEC-7`) & Capacity/End Authority Pinning (`SPEC-04 §2.1(6)`):** Verify `seallink-capacity/1` refuses `origin.issuer` alone whenever `capacity_authority != origin.issuer`, refuses `seallink-capacity/1` on guardian-less origins (`ORIGIN_STATUS_INCOMPLETE`), enforces `require_custody_chain` on authority `(name, registration)` across cold `owner_policy` rotations, and isolates already-spent `status_seal`/`roster_seal`/slot UTXOs from later `0x0b(role = "cred")` while still enforcing `0x0b(role = "cred")` on `seallink-origin/1`.
10. **Non-Ward Envelope Presenting `guardian_approvals[]` (`SPEC-04 §3.3`) & `agent/guardian-message` Cross-Ward Pinning (`PROFILE-agent-v1 §5`):** Verify presenting `guardian_approvals[]` for an `organization` or emancipated State-4 origin refuses `GUARDIAN_QUORUM_UNMET` strictly before Pass 1, and `agent/guardian-message` checks `wstate.origin_id == pinned_ward_origin_id` (`GRANT_TARGET_UNAUTHORIZED`) and forbids `event_class = "routine_read"` (`GUARDIAN_QUORUM_UNMET`).

### 5.4 Surface 4: Contracts, Credentials & 0x14 Transparency Logs

The following high-value attack surfaces were explicitly probed during Phase 1 and appear **hardened in the normative specification**, but are subtle and bug-prone enough that they MUST be directly audited against `tools/seallink_verifier.py` and clean-room implementations in Phase 2:

1. **Contract Assent Freshness & `0x01`/`0x02` Symmetric Anchoring (`SPEC-05 §2.2` L46-59, `D20-DEC-6`, `D21-FIX-25`, `D24-FIX-11`):**
   - `anchor_height` without `anchor_time` OR `anchor_time` without `anchor_height` -> `CHAIN_FRAME_INVALID`; missing `block_time` on confirmed `0x07`/`0x01`/`0x02` -> `CHAIN_FRAME_INVALID` (never wall-clock fallback).
   - `expires_at <= issued_at` -> `CONTRACT_ASSENT_INVALID`; `<= 259200` s TTL; `block_time_lag_slack_seconds` (`7200` s) applied ONLY on anchored contracts, zero slack on unanchored contracts and `seallink-migration/1`.
   - Depth-2 delegated grants deterministically prefer `proof_path[0].issuance_txid` before child `issuance_txid`, never deriving `T_ref` from `window_only`.
   - Verify in Phase 2 that `h_assent <= h_anchor` is enforced symmetrically for BOTH autonomous AND ward parties (and framework assents `h_assent <= h_child_anchor`).
2. **Contract Machine-Clause Completeness & Window Narrowing (`SPEC-05 §2.1` L36-37, `SPEC-06 §4` Step 8 L153):**
   - Disclosed `ClauseObject` enforces closed schema + Step 9b.1 (`not_before_height < not_after_height`) + Step 9b.5 (no duplicate `(kind, resource, unit, window)` quota tuples -> `CONTRACT_TERMS_MISMATCH` rather than dict overwrite!).
   - Unrelated clauses authorizing other actions do NOT narrow this action's window; framework contract with `not_after_height` rejects child contract omitting `not_after_height` (`CONTRACT_TERMS_MISMATCH`); `contract.config_sha256` conflicts with `framework.config_sha256` or `machine_terms.config_sha256` or missing `runtime_config_sha256` -> `CONTRACT_CONFIG_MISMATCH`.
3. **Contract Seal Deterministic Refusal Mapping (`SPEC-05 §2.3` L63, `H-7`, `D23-FIX-14`):**
   - Missing/unconfirmed creation tx, missing `vout`, or `scriptPubKey` mismatch -> `CONTRACT_SEAL_MISSING`; confirmed matching spent/absent -> durable closure + `SEAL_SPENT`; confirmed matching shallow (`< operator_min_depth`) or inconclusive -> non-closing `SEAL_UNAVAILABLE`.
4. **Fixed-Depth-256 SMT Canonicality & Domain Separation (`SPEC-05 §6` L200-202, `schemas/log.schema.json` L69-93):**
   - Distinct BIP-340 tags `seallink-smt-empty/1`, `seallink-smt-leaf/1`, `seallink-smt-node/1`; MSB-first `bitmap_hex` + bottom-up `siblings[]` (`d = 255..0`, `len == popcount`); strict `sib != D[h - 1]` for every `1`-bit; role-scoped `DenialKeyStr` (`release -> rel:`, `cred -> cred:`, `notary -> act:|target:`). Verify in Phase 2 that non-canonical `sib == D[h-1]` and wrong bit ordering are rejected.
5. **RFC 9162 §2.1.3.2 & §2.1.4.2 Edge Cases (`SPEC-05 §6` L195, `D22-FIX-08`):**
   - Verify in Phase 2: `m == 0` ALWAYS invalid; `m > n` ALWAYS invalid; `m == n` valid iff `proof == []` and `first_root == second_root`; `len(proof) > 64` or trailing unconsumed hash ALWAYS invalid; `sn == 0` required at loop termination for BOTH inclusion (`§2.1.3.2`) AND consistency (`§2.1.4.2`); power-of-two `m` prepends `first_root` while non-power-of-two requires `len(proof) >= 1`.
6. **`0x14` `seq <= 4096` Cap, Mandatory `#4096 terminal: true`, & Maturing-Successor Grace (`SPEC-05 §6` L154, L176, `D20-DEC-3`, `D20-FIX-28`):**
   - Verify in Phase 2: `seq > 4096` or `(seq == 4096 and not terminal)` refuses `CHAIN_FRAME_INVALID` on cold and stateful paths while Mode 4b structured fraud closes `LOG_COMPROMISED`; mempool/maturing `0x14` successor preserves prior head during maturation while matured `0x14` or ANY non-`0x14` spend rejects prior head; `0x0b(log_seal)` freeze ignores `(cp_txid, 1)` spend ONLY when spending tx is in `chain.txs` AND (`h >= h_c` or `in_mempool == true`).
7. **`0x14` Stateful `reorg_prev_checkpoint` Binding-Before-State-ID Order & `0x0b(role)` Back-Date Guard (`SPEC-05 §6` L197, L218, `D21-FIX-05`, `D22-FIX-01`, `D24-FIX-06`):**
   - Verify in Phase 2: `reorg_prev_*` runs ALL 4 binding checks strictly BEFORE comparing `checkpoint_state_id != prev_head.checkpoint_state_id` so forged/unbound `reorg_prev_checkpoint` refuses non-closing `CHAIN_FRAME_INVALID` with zero closures; Mode 2c/3 `0x0b(role)` refuses conviction unless `inclusion_height < h_intro` (or `< h_cand` for every `h_cand ∈ [h_a, h_b]`); Mode 4 `cp_next_raw_hex` runs `origin_bundle` validation BEFORE testing `parsed_cp`'s role signature (`D23-FIX-03`) and restricts conviction strictly to the 8-code allowlist (excluding `CRED_ISSUER_CLOSED` and `ORIGIN_*`).
8. **`verify_issuer_role_at_height` 7-Step Precedence (`SPEC-05 §4.2` Step 6 L121, `D25-FIX-14 / H20`):**
   - Verify in Phase 2 that Steps 6a–6g execute in exact order (`eff_j = journal` iff signature authenticates; `WIRE_SIGNATURE` at 6f strictly BEFORE `0x0b` `CRED_ISSUER_CLOSED` at 6g).
9. **Gatekeeper Longest-Prefix & Global Deny-Wins Precedence (`PROFILE-artifact-v1.md §2` L29-45, `D23-FIX-01`, `D21-FIX-26`):**
   - Verify in Phase 2: global longest-prefix matching across ALL `trusted_release_issuers[]` BEFORE filtering by `release.issuer`, rejecting equal-length ties across distinct `issuer_pin`s; `"fail"` and `LOG_COMPROMISED` never masked by earlier `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_TX_CONSTRUCTION` entries; `custody_broken == true` / `NAME_WRITER_UNVERIFIED` mapped to `ARTIFACT_POLICY_DENIED`; zero pre-refusal `log-head` writes when provisional gossip refuses.
10. **Mode 4 Handover-Fields-First Precedence & `L1_zombie` 7-Binding Check (`SPEC-05 §6` L221, L225, L227, `D24-FIX-04`, `D25-FIX-06`):**
    - Verify in Phase 2: when `cp_prev.terminal == true`, `handover_next_vout`/`handover_next_policy` presence is checked BEFORE Witness Profile `W` on `cp_next_tx` (rejecting permanent-EOL `P2A` spends with `CHAIN_FRAME_INVALID`), and ALL seven `L1_zombie` binding checks (including `np.seq > cp_prev.seq`) run identically on BOTH raw and structured Mode 4.

### 5.5 Surface 5: Grants, Delegation, FencedJournal, Optional Modules & Release Gate

The following subtle security invariants are explicitly hardened in the `v1.0.0-draft.25` specification text/schemas and survived Phase-1 blind review at the spec layer — **every one MUST be verified against the reference implementation in Phase 2** to ensure code parity and zero regressions:

1. **R8.5 Whole-Parent Direct Depth-1 Deduction (`SPEC-06 §2.2` L69, `§4` Step 9/12):** When invoking a delegating root grant directly at depth 1 (in `admit_and_reserve`, `verify_session_open`, and `verify_bearer_session`), verify the code enforces whole-parent R8.5 compliance FIRST (`GRANT_CHILD_WIDER`) and caps direct `own` balance at `max(0, root_cap - pool_max)` — and check whether it enforces pairwise-distinct `delegate.pools[]` at Step 9b.5 (`WIRE_CONSTRAINT`).
2. **Depth-2 Delegate Pre-Auth Before Step 8 (`SPEC-06 §4` Step 8 L153, `D25-FIX-07 / B02`):** Verify `admit_and_reserve` checks `root_grant.delegate` presence, `leaf_grant.parent.grant_id == root_grant_id`, and `leaf_grant.signatures` against `root_grant.delegate.key` strictly BEFORE any Step 8 contract or Step 9 stop-coin closure write.
3. **`service-migration` Label & `service_type` Transitive Binding (`SPEC-07 §2.2`, `schemas/manifest.schema.json` L615–658):** Although `migration-fence` and `migration-accept` omit `service_type` and `label` directly, both bind `inventory_sha256`, which commits `MigrationInventory.{migration_id, holder_name, service_type, label, items}`. Verify in Phase 2 that `verify_migration` enforces exact `inventory.{migration_id, holder_name, service_type, label}` equality in BOTH `stage` and `activate` AND checks `export_bundle.source_journal_pos == migration.journal_pos` and `export_bundle.source_journal_commitment == migration.journal_commitment` in BOTH modes, AND verifies `predecessor_grant_seals[]` spending transactions (not just creation transactions!) are confirmed on the active chain at `depth >= operator_min_depth`!
4. **Bearer Session Token Reuse & `opener_auth_seal` Immutability (`SPEC-06 §5` L183–185):** Verify `token_sha256` reuse is blocked across ALL closed, expired-but-unclosed, superseded, and active sessions (except exact idempotent non-rotating `extend` re-presenting the same active token of the same non-closed session), with ZERO `manifest-head` or journal writes on rejection; verify `op="extend"` never overwrites `existing.opener_auth_seal` or `existing.member_entry_seal` and checks BOTH seals strictly BEFORE re-checking the backing grant; verify `verify_bearer_session` re-checks `allows_bearer_session`, `framework_contract.seal`, `framework_contract.window`, and Pass-1 `QUOTA_CLOCK_REGRESSION` across `session`+`own`+`row`.
5. **Single-Use `0x11` Anti-DoS & Auto-Derived `use_txid` (`SPEC-02 §6.2` L308–310, `SPEC-06 §2.1` L64):** Verify a foreign/mismatched `0x11` branch-`0` presentation returns `SEAL_SPENT` with ZERO closure writes; verify `use_txid` auto-derivation from `spent_by_txid` persists in the Phase-1 `reservation` entry; verify `single_use_consumed: true` is written at most once across `uncertain -> executed/refused` reconciliation; and verify `Step 5.6(ii)` blocks a second `invocation_id` while a `single_use` reservation is unsettled.
6. **`verify_artifact_ticket` Provisional Gossip & Global Deny-Wins (`PROFILE-artifact-v1 §2` L30–44):** Verify ALL `log-head` commits are deferred until every provisional gossip veto check passes; verify immediate handover successor `compute_log_id(...)` gossip scoping on terminal handover heads/TEAs; verify `"fail"` and `LOG_COMPROMISED` are never masked by earlier `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_TX_CONSTRUCTION` errors; verify global longest-prefix matching across ALL `trusted_release_issuers[]` rejects ambiguous equal-length ties and lifecycle downgrades on pinned-`log_id` release issuers and notaries.
7. **`verify_log_fraud` Zero-Pre-Proof Mutation & Mode 4 `origin_bundle` Isolation (`SPEC-05 §6` L207, L221–227):** Verify `verify_log_fraud` writes ZERO journal entries on any non-proven/error path (including `_auth_cp` equivocation and presenter-supplied invalid `origin_bundle` in Mode 4 `cp_next_raw_hex`); verify handover-fields-first precedence blocks permanent-EOL `P2A` spends before Witness `W`; verify all 7 `L1_zombie` binding checks run identically on raw and structured Mode 4; verify Mode 2c/3 `0x0b(role)` back-date guard requires strict `inclusion_height < h_intro` / `< h_cand`.
8. **`verify_federation_disclosure` Origin-Bundle Separation & L2 Read-Only Sub-Validation (`SPEC-07 §3` L56, L70, L75; `SPEC-03 §6` L202):** Verify `issuer_origin_bundle` and `recipient_origin_bundle` are strictly separated; verify Phase-2 `verify_owner_command` runs read-only without burning `approval_command.payload.nonce` before `grant`, `fields_sha256`, and Contour A `route_hops` (`len == 1`, `route_hops[0].actor == grant.recipient.name`) ALL pass; verify `require_runtime_config = true` is unconditional whenever `contract.config_sha256` is present.
9. **Release Gate Cryptographic & Whole-Tree Enforcement (`CONFORMANCE.md §4/§4.1`):** In Phase 2, inspect `tools/verify_rc1_gate.py` and `.github/workflows/{release,deploy-site}.yml` directly for `refs/seallink/trusted-main` shadow-tag defense, `ALLOWED_SIGNERS` trust-root loading, Ed25519 `y < p && P != O && l * P == O` decoding, `ssh-rsa` rejection, `sk-ecdsa-sha2-nistp256@openssh.com` alias normalization, numeric RC sorting (`rc.10 > rc9`), and `--promoted-from` whole-tree diffing (including symlinks, file modes, untracked files, and `.so`/package shadowing).
10. **Strict `Uint64Str` & `ConstraintPredicate` Operand-Form Pre-Validation (`SPEC-01 §6.2`, `registry/constraints.json`):** Verified `Uint64Str` regex exhaustively across all boundary prefixes (`0` bugs found). Verify in Phase 2 that standalone predicate evaluation rejects wrong-typed operands (e.g., `{"eq": 100}`) before match evaluation (`M11`) and that `admit_and_reserve` / `verify_bearer_session` reject missing required `raw_body_bytes` / `raw_brief_bytes` / `raw_input_bytes` / `executed_resource_path` / `raw_message_bytes` fail-closed with `INVOKE_CONSTRAINT_FAILED`.

### 5.6 Cross-Surface: Seams & Global Schema Audit

The following cross-surface seams were actively probed during Phase 1 and confirmed **hardened in the draft.25 specification/schemas** (zero spec-level exploit found — keep as regression checks when auditing the reference/cleanroom implementation in Phase 2):

1. **Draft 2020-12 Schema & Registry Integrity:** All 17 schemas (`schemas/*.schema.json` + `conformance/schemas/*.schema.json`) pass strict Draft 2020-12 metaschema validation with zero broken `$ref`s; all 39 object types + 19 `reserved_internal_domains` in `registry/object-types.json`, all 90 refusal codes in `registry/refusal-codes.json`, and all 25 roles in `registry/key-roles.json` are 100% mutually coherent; `Uint64Str` regex accurately bounds `0..2^64-1`; all 87 Unicode full case-fold + ligature aliases in `name-value.schema.json` match the normative list 87/87; `x-seallink-allow-lf` matches the exact 4 allowed paths; `DeviceKeyCore`/`DeviceKeySpec`/`DeviceEntryKeySpec` callers all enforce `unevaluatedProperties: false`.
2. **Cross-Spec Domain Separation & Signing Tags:** All 39 object types use unique `type` strings in `H_tag("seallink-sign/1", type || 0x00 || payload_bytes)` (zero type-confusion replay across signed objects); `seallink-guardian-approval/1` concatenates fixed 32B `signing_digest` + fixed 4B `uint32_be(slot)` + variable `guardian_name` (zero concatenation ambiguity); `seallink-clause/1` is shared across 5 commitments whose 4 JSON object shapes have pairwise disjoint required key sets and whose private `profile-section` `body_sha256` is bound inside a separately signed `seallink-statement/1`.
3. **Bearer Session vs. Attended Recovery Cutoff:** `SPEC-06 §6(5)` requires `recovery.boundary_header_time > fenced_at + 7200` and `SPEC-02 §4(3)` enforces `header_time - now <= 600`, implying `now > fenced_at + 6600 > session.exp <= fenced_at + 3600` — pre-recovery bearer sessions are mathematically expired before the recovery fence clears.
4. **`MigrationFence` / `MigrationAccept` `(service_type, label)` Binding:** Although `MigrationFenceSubject` and `MigrationAcceptSubject` do not repeat `(service_type, label)` top-level fields, both commit to `inventory_sha256 = SHA256(JCS(MigrationInventory))` which explicitly includes `(migration_id, holder_name, service_type, label)`.
5. **AuxPoW `parent_coinbase_hex` 64-Byte Leaf Confusion:** Forging `aux_root_be` inside a 64B internal Merkle node of an honest Bitcoin block requires 256-bit preimage grinding (computationally infeasible).
6. **Delegated Root Direct-Invocation Budget Conservation:** `SPEC-06 §2.2(1)` & `§4 Step 9` enforce whole-parent R8.5 compliance and `max(0, root_cap - pool_max)` on depth-1 direct invocations of delegating roots (including `verify_session_open` and `verify_bearer_session`).
