# SealLink v1.0.0-draft.16: Go vs Rust spec-gap cross-map

**Inputs:**
- Go `SPEC-GAPS.md` §4: 64 ranked gaps, plus App. A and App. B.
- Rust `rust-gaps-draft.md`: 111 ranked gaps, plus App. A and App. B.
- `clusters.md`: V1–V7 and C1–C7.

Disputed claims were checked against `spec/`, `profiles/`, `schemas/`, `registry/`, `vectors/RUNNERS.md` and `vectors/*.json` in the `d16-rust2` worktree.

**Conventions:**
- **Ids:** `G-B1` is Go BLOCKER-1 and `R-H3` is Rust HIGH-3. `App A` / `App B` are a report's dropped and latent appendices.
- **Match quality** is judged from the Go gap's side:
  - `same`: the listed Rust id(s) together cover the whole Go issue.
  - `partial`: Rust covers only some sub-items, or a neighbouring aspect of the same clause and vector.
  - `none`: no Rust ranked entry matches. A pointer to Rust App. A or App. B is given where one exists.
- **Severity agreement** compares Go's rank with the highest rank among the matched Rust ids.

## 1. Overlap table: every Go ranked gap

| Go | Short title | Rust id(s) | Match | Severity | Note |
| --- | --- | --- | --- | --- | --- |
| G-B1 | Defective `recovery_seal` 0x0c spend (Profile-W violation; FIRSTUPDATE > `h_rec`): §6 refuses, vectors burn recovery | R-B7, R-B8 | same | same | Rust splits it in two |
| G-B2 | Fraud window `(h_a, h_intro]` skips the policy at `h_a` (kill switch) | R-B6 | same | same | |
| G-B3 | Assent freshness forbids `now`; vectors use `now` / admit a missing `0x01` `block_time` | R-B3 | same | same | Rust adds migration assents |
| G-B4 | `migration-accept` signer: `link.grant` (SPEC-03) vs `service.receipt_key` (vectors) | R-B1 | same | same | |
| G-B5 | `blocks[block_hash]` check violated by 48 non-REFUSE vectors | R-B10 | same | same | |
| G-B6 | Tier-2 `cursor_owner_policy` overrides `expected_owner_policy` | R-B5 | same | same | |
| G-H1 | Unit of `MAX_AUTOMATON_STEPS` undefined | — (App A ORIG-G24) | none | — | Rust: §6.1 item 3 answers it |
| G-H2 | `first_error_height` isolation uses undefined `cutoff` | — | none | — | |
| G-H3 | State-4 emancipation persistence across voluntary rebinds | — | none | — | |
| G-H4 | Guardian distinctness keyed on `(name, registration)`, vector needs distinct registrations | R-B4 | same | Rust higher | |
| G-H5 | ChainView self-contradictions: conflicting `spent_by_txid`; `opreturn_hex` vs `outputs`/`opreturns` | R-H3 | partial | same | Rust has the `opreturn_hex` precedence only |
| G-H6 | `0x08` / `0x03` frames not bound to the seal-spending tx | R-H19 | partial | same | Rust: `0x08` only |
| G-H7 | `termination_branch` vs script-derived type | R-H18 | same | same | |
| G-H8 | "N-of-N P2WSH" `assent_output` shape not enforced | — | none | — | Rust App B CONT-G2 cites the same vector for `anchor_height` only |
| G-H9 | Mode 2 `rec_b_inclusion` seq bound | R-H21 | same | same | |
| G-H10 | Log constructions: SMT `v`, bitmap, `batch_root`, peaks, `log_id` preimage | R-H10, R-H11, R-H12 | partial | same | `issuer_registration` shape absent in Rust |
| G-H11 | `predecessor_chain` order; issuer for fraud-proof `log_id` | — | none | — | |
| G-H12 | Persisted `log-head` contradicts its `log_id` | R-B9 | same | Rust higher | |
| G-H13 | Credential height window `H` undefined | R-H20 | same | same | |
| G-H14 | `service_id` host grammar for FIDO2 `rp_id` | R-H15 | same | same | Rust adds suffix matching |
| G-H15 | Owner-command `iat <= now < exp` absent from SPEC-03 §6 | — | none | — | |
| G-H16 | `origin_bundle` presented for a non-origin subject | R-H30 | same | same | |
| G-H17 | Duplicate `SessionOpen.quotas` tuples | — | none | — | |
| G-H18 | Per-scheme `LocatorUri` grammars undefined | — (App B WIRE-G7) | none | Go higher (Rust unranked) | See §6 |
| G-H19 | Bearer uses bypass `own`/`row` quota ceilings | — | none | — | |
| G-H20 | Session-open `nonce` single-use unstated | — | none | — | |
| G-H21 | `session_id` derivation | R-H29 | same | same | |
| G-H22 | Scope of per-use Step 8 re-verification (assents) | — | none | — | |
| G-H23 | Tier-2 header-only page past name expiry | R-H32 | same | same | |
| G-H24 | Byte order of Hex64 Merkle-branch entries | — | none | — | |
| G-M1 | Non-object `payload` → `WIRE_MEMBER` | R-M13 | same | same | |
| G-M2 | Uncertain settlement `released != 0` at wire Step 8 | R-H14 | same | Rust higher | |
| G-M3 | 521..1023 B name value: `CHAIN_SCRIPT_UNSUPPORTED` vs `NAME_VALUE_INVALID` | R-M39 | same | same | |
| G-M4 | Unparseable target vs historical script codes | R-M39 | same | same | |
| G-M5 | Assent under non-party policy → `CONTRACT_ASSENT_INVALID` | R-M25 | same | same | |
| G-M6 | `ward_origin_id` party not (or no longer) a ward: codes and order | R-M26 | same | same | |
| G-M7 | `machine_terms.config_sha256` mismatch code | R-M28 | same | same | |
| G-M8 | Termination codes: RUNNERS `WARD_AUTONOMOUS_FORBIDDEN` vs vectors `WIRE_SIGNATURE` | — | none | — | |
| G-M9 | `contract-ruling` clause index out of range code | R-M30 | same | same | |
| G-M10 | Notary/release `target_sha256` binding code | — | none | — | |
| G-M11 | Gatekeeper mapping of nested refusals | R-M33 | same | same | |
| G-M12 | Codes for missing `log_ctx` / mismatched withdrawal doc | — | none | — | |
| G-M13 | `CheckpointsInclusionProof` schema `C_i` contradicts SPEC-05 | R-H11 | same | Rust higher | |
| G-M14 | `verify_set_entry` layering; per-kind `$defs` vs vectors | R-M20 | same | same | |
| G-M15 | Statement signer class + hash-pinned role-policy preimage | R-M22, R-M24 | same | same | |
| G-M16 | auth-challenge/upgrade codes: TTL, provisional cell, FIRSTUPDATE | R-M23, R-H16 | partial | Rust higher | provisional-cell code absent in Rust |
| G-M17 | Ward `identity-link` edge codes | R-M19, R-M26 | partial | same | R-M26 is the contract analogue |
| G-M18 | Migration activation-proof codes and (a)→(d) order | R-M37 | partial | same | order of proofs absent in Rust |
| G-M19 | Federation contract codes, recency code, order | R-M35, R-M36 | partial | same | "no assents in federation Step 8" absent in Rust |
| G-M20 | Per-use bearer refusal codes after the §4 re-run | R-M10 | same | same | |
| G-M21 | Session-open quota / `exp` codes and order | R-M10 | partial | same | |
| G-M22 | Step 11a: signature/policy before the auth-entry seal | — | none | — | |
| G-M23 | Sparse-set internal node, positions, step semantics | R-H9 | same | Rust higher | |
| G-L1 | Direct suites and `raw_wire` object mode lack a runner contract | R-L3, R-L4, R-L5, R-H13 | same | Rust higher | origin-invariant sub-item = R-H13 |
| G-L2 | Runner input dict formats undocumented | R-L1, R-L15, R-L16, R-L18, R-L19, R-L20 | partial | same | `bundle.grants` matching and `manifests` keying absent in Rust |
| G-L3 | Trace execution contract + `chain_patch` | R-L11, R-L12 (+R-L13, R-L14) | same | same | |
| G-L4 | trace-03 balance keys | R-L2 | same | same | |
| G-L5 | `origin_status` post-condition vocabulary | R-L21, R-M18 | same | Rust higher | `assert_binding_id` = R-M18 |
| G-L6 | RUNNERS defaults vs vectors/SPEC-07 (`stage`, `is_head`, `historical_rereg`, tier-2 fields) | R-L8, R-L19, R-L22 | same | same | |
| G-L7 | `ChainViewTipRef` vs `rebracket_tip.header_time`/`first_sight` | R-L17 | partial | same | reports disagree on the schema, see §6 |
| G-L8 | Direct-suite fixture defects | R-H8, R-H11 | partial | Rust higher | `fsverity` pattern and `log_id_golden` keys absent in Rust |
| G-L9 | Vectors that cannot reach their claimed property | — | none | — | |
| G-L10 | Tier-2 `next_header_checkpoint` / `recent_11_times` comparison | R-H36 | same | Rust higher | |
| G-L11 | "12 RFC 7748 low-order u-coordinates" not in RFC 7748 | — (App B SLCRYPTO-G6) | none | Go higher (Rust unranked) | |

## 2. Rust-only ranked gaps (47)

These are absent from Go's ranked list and from Go App. B.

**Reason codes:**
- **(a)** Go reproduced the vector behaviour without recording it as a forced choice or noticing the literal-text conflict.
- **(b)** Go passed by another reading, and no vector discriminates.
- **(c)** Go considered it and dropped it as answered (Go App. A).
- **(d)** Go cites the vector only for a different, harness-level gap.

| Rust | Title | Why Go may have missed it |
| --- | --- | --- |
| R-B2 | `mail/read` `where` keys absent from `arguments` are admitted, against SPEC-01 §6.2 "missing constrained argument ALWAYS fails" | (a) Go evaluated these keys against `actual_message_meta` (SPEC-06 §4 11e, PROFILE-mail §4.1) and did not set that against SPEC-01 §6.2 |
| R-H1 | Presented manifest failing its pin vs "ANY channel" fallback; missing-pin codes | (d) `branch-manifest-hash-mismatch-only` is cited only for map-key format (G-L2) |
| R-H2 | Which flows append `manifest-head` journal entries | (a) entry-count assertions passed, so the SPEC-03 §3.2 "verifiers journal" wording went unnoticed |
| R-H4 | Witness Profile W unverifiable on ChainView data (placeholders, unreported `T` inputs and linkage output) | (b) |
| R-H5 | Writer verification of a value written in a transfer | (a) |
| R-H6 | Two distinct `link.origin` values in one history with no bundle → `ORIGIN_UNVERIFIED` | (a) |
| R-H7 | Empty (`OP_0`) historical name values | (a) |
| R-H17 | Named grant issuer vs key-only contract party | (a) |
| R-H22 | "Pre-trigger guardian update" in emancipation disjointness | (a) Go logged only emancipation persistence (G-H3) |
| R-H23 | Path-2 self-update timing / State-4 start | (a) |
| R-H24 | Liveness checks on the effective binding at `eval_h` | (a) |
| R-H25 | Truncated `B_2` history at the `0x13` proposal: rejected vs INCOMPLETE | (a) |
| R-H26 | Clock for guardian calendar terms | (a) |
| R-H27 | `issuer_name_expiry_at_issuance` undefined | (a) |
| R-H28 | Session-open `exp` has no lower bound | (b) Go enforces `iat <= now < exp` at open (see V2), which already refuses `exp == now` |
| R-H31 | Journaling a tightened role closure | (c) Go App A G24 (role-closure persistence) was dropped; tightening was not considered |
| R-H33 | Tier-2 `minimum_chainwork` scope | (c) Go App A T-7 |
| R-H34 | An update's `block_hash` not bound to the page's verified headers | (a) |
| R-H35 | Tier-2 `limit` has no prose semantics | (a) schema bound enforced, prose gap not logged |
| R-M1 | Step 7a internal order: policy equality, `0x0b`, continuity, 7b classification | (a) |
| R-M2 | Step 9 child linkage vs Step 10c | (a) |
| R-M3 | Step and code of `(network, genesis)` pins on presented objects | (d) `d7-grant-chain-mismatch-refuse` is cited only in G-L2 |
| R-M4 | Partition mismatch: `JOURNAL_LOST` (Step 5) vs `CHAIN_MISMATCH` (§6) | (a) |
| R-M5 | Replay failure codes and precedence | (a) |
| R-M6 | Non-root grant at `proof_path[0]` | (a) |
| R-M7 | Closure subject of a spent grant seal | (a) |
| R-M8 | Unavailable holder manifest at 11d | (a) |
| R-M9 | Non-integer debit argument / kind without a formula | (a) |
| R-M11 | Unknown `actual_quota_usage` keys: Pass 0 vs Pass 1 | (a) |
| R-M12 | Code for an unusable `required_act` | (a) |
| R-M15 | Precedence among SL-ORIG-016 violations | (a) |
| R-M16 | Status-spine and roster record failure codes | (a) |
| R-M17 | Code for an unresolvable origin issuer | (a) |
| R-M21 | Position of the consistent observation in SPEC-03 verifiers | (a) |
| R-M27 | Verdict chain-link check code | (a) |
| R-M29 | Persisted framework closure before presentation | (a) |
| R-M31 | Fraud-proof checkpoint static binding vs anchor code | (a); C2 shows the two implementations still disagree |
| R-M32 | `prev_checkpoint_id` vs persisted `ex_head` at `max_seq + 1` | (a) |
| R-M34 | Rebound-pin rule for `name`-mode credential subjects | (a); V6 shows a verdict split on these vectors |
| R-M38 | Seal evaluator order: node health, spend vs creation depth | (a) |
| R-M40 | Code for an absent `link.<role>` | (a) |
| R-M41 | Malformed key strings in a non-schema-validated `ScriptPolicy` | (a) |
| R-L6 | Whether `inputs.chain` must be a valid `ChainViewSnapshot` | (a); V6 and C4 show it changes verdicts |
| R-L7 | `cpfp_anchor.regtest_evidence_dir` points outside the normative inputs | (b) Go ignores the member |
| R-L9 | Journal runner simulations (CAS fence, partial witness, `name_resolve` writes) | (d) G-L2 covers only the journal dict format |
| R-L10 | `multi_step_journal` step config, deltas, `replay_restart` | (d) same |
| R-L23 | `single_use_seal` attribution without `use_txid` | (a) |

## 3. Go-only ranked gaps (16)

These are absent from Rust's ranked list and from Rust App. B.

**Reason codes:**
- **(a′)** Rust reproduced the vector behaviour without recording it.
- **(c′)** Rust dropped it as answered.
- **(e)** A security-property finding where the spec and the vectors agree, so nothing is vector-forced.
- **(f)** It needs a vector-intent audit, which is outside Rust's method.

| Go | Title | Why Rust may have missed it |
| --- | --- | --- |
| G-H1 | Unit of `MAX_AUTOMATON_STEPS` | (c′) App A ORIG-G24. Both implementations agree at the tested budgets. Go's open question of whether `h_bind` counts remains. |
| G-H2 | `first_error_height` `cutoff` undefined | (a′) |
| G-H3 | State-4 persistence across voluntary rebinds | (a′) R-H24 records that Rust never rechecks owner policy for autonomous origins, which is what makes this vector pass |
| G-H8 | N-of-N P2WSH `assent_output` shape | (a′) Rust App B CONT-G2 looked at the same vector, but for `anchor_height` |
| G-H11 | `predecessor_chain` order; fraud-proof `log_id` issuer | (a′) R-L19 notes only the `predecessor_terminal_checkpoint` shape |
| G-H15 | Owner-command time window | (a′) |
| G-H17 | Duplicate `SessionOpen.quotas` tuples | (a′) |
| G-H19 | Bearer quota-ceiling bypass | (e) |
| G-H20 | Session-open `nonce` single-use | (a′) |
| G-H22 | Per-use Step 8 (assent) scope | (a′) |
| G-H24 | Hex64 branch byte order | (a′) |
| G-M8 | Termination codes: RUNNERS row vs vectors | (a′) |
| G-M10 | `target_sha256` binding code | (a′) |
| G-M12 | Missing `log_ctx` / withdrawal-doc codes | (a′) |
| G-M22 | Step 11a order | (a′) |
| G-L9 | Vectors refused for an unrelated earlier reason | (f) |

G-H18 and G-L11 are not Go-only, because Rust lists them as latent (App B WIRE-G7, SLCRYPTO-G6).

## 4. Differential clusters vs gap lists

| Cluster | Question | Logged in | Entries | Spec supports (V only) |
| --- | --- | --- | --- | --- |
| V1 | Session-open preconditions vs §4 grant wire validation | **neither** | adjacent: G-M21, R-M10 | **Rust, partly.** SPEC-06 §5 item 1 runs "the complete `§4`", and §4 Step 3a wire-validates presented grants before Step 4b `CHAIN_MISMATCH`. The `single_use` → `SESSION_INVALID` forbid has no stated position. |
| V2 | Session-open `iat <= now` | **neither** | adjacent: R-H28 | **Undecided.** `SessionOpen.payload` requires `iat` (`schemas/invocation.schema.json`), but SPEC-06 §5 item 1 states only `exp <= now + 3600`. §4 Step 2a `iat <= now < exp` is written for invocations. |
| V3 | Recheck clock earlier than the initial decision clock | Rust (partial) | R-L17 | **Rust.** SPEC-02 §4 item 5: "advances to one unified decision clock `now_recheck >= now_initial`". Item 3 maps clock regression to `CHAIN_CLOCK_ERROR`. Go is non-conformant. |
| V4 | Input `anchor_height` ≠ `0x07` confirmation height | Rust (App B, latent) | CONT-G2 | **Leans Rust.** SPEC-05 §2.2 item 1 says "anchored on chain at confirmed height `h_anchor` (via `0x07` or `0x01`)". RUNNERS `assent` gives `anchor_height` no contract, and no code is given. |
| V5 | Federation contract: machine-clause disclosure | both (partial, code-level) | G-M19, R-M35 | **Rust.** SPEC-07 §3: "matching `SPEC-06 §4` Step 8: … disclosed `machine_clause_indices` -> … `CONTRACT_TERMS_MISMATCH`) in BOTH phases". Go's federation-specific Step 8 (G-M19) is non-conformant. |
| V6 | Schema-required ChainView evidence (`prev_input.sighash_bytes`) missing | Rust (partial) | R-L6, R-M34 | **Undecided.** SPEC-04 §5.1 State 4 Path 1 needs only a "confirmed `NAME_UPDATE` … transferring" (Go). "Requires cryptographically authenticated emancipation handover" and SPEC-02 §3.3 lean Rust. No rule says whether missing evidence means "not authored" (frame inert, Go) or fail-closed (Rust). |
| V7 | Cached-receipt retry vs re-verifying `guardian_approvals` | both (root cause) | R-M14; Go App B contracts G-8 | **Go.** SPEC-01 §7 9b.4: "For any signed envelope (`signatures` or `guardian_approvals`) … verify cryptographic signatures". SPEC-06 §4 runs Step 3a (wire on presented grants) before the Step 3c cached-receipt return. The case's recipient is `mode = "key"`. |
| C1 | 9b.4 signature pass vs SL-ORIG-006 two-pass order | both | R-M14; Go App B contracts G-8 | — |
| C2 | Fraud-proof checkpoint failure code/order | Rust (partial) | R-M31. The signature-vs-`0x14` commitment order is not placed. The nested-envelope scope is R-M14. | — |
| C3 | Bundle-grant ↔ `proof_path` matching | Go | G-L2 (id match with positional fallback) | — |
| C4 | Name-value grammar vs writer-verification order | **neither** | adjacent: G-M3/G-M4, R-M39, R-L6 | — |
| C5 | 1-to-1 coverage / duplicate party vs per-assent wire validation | **neither** | adjacent: G-M5, R-M25 | — |
| C6 | Owner-command time window vs device authorization | both (partial) | G-H15 (no window rule exists, so no position either), R-M21 | — |
| C7 | Singletons | both (partial) | see the mapping below | — |

**C7 mapping:**
- end-record signature → R-M16;
- artifact head checkpoint → G-M11 / R-M33;
- notary checkpoint → R-M31 (C2 family);
- migration signature → G-M18 / R-M37;
- civil-registry `sighash_bytes` → V6 family (R-L6).

**Spec-decided verdict clusters.** Three verdict clusters (V3, V5, V7) are decided by the spec text, so they are implementation non-conformances, not new spec gaps:
- V3 and V5 are Go defects.
- V7 is a Rust defect against the literal text.

None of the three has a discriminating vector, so each needs one.

**Severity changes the differential justifies:**
- CONT-G2 (V4) and R-L6 (V6) should be ranked HIGH, because each decides a verdict.
- R-M14 should be raised to HIGH. Its patch ("approvals only in Pass 2") would make Rust's V7 behaviour normative and let a key-mode retry return a cached receipt before any approval is checked. The patch therefore also needs: "presented grants' `guardian_approvals` are verified before Step 3c".

### "Neither" clusters: proposed severity and patch

- **V2: HIGH.** The spec is silent on an ADMIT/REFUSE choice: Rust admits a future-dated session-open and Go refuses it.
  - **Spec:** SPEC-06 §5 item 1; `schemas/invocation.schema.json` `SessionOpen.payload.required ∋ "iat"`.
  - **Patch:** In §5 item 1, for `op = "open"` and `"extend"`, require `iat <= now < exp <= now + 3600` (`SESSION_INVALID`). This also closes R-H28.
- **V1: MEDIUM.** Both implementations refuse at the `session_open` call; only the code differs. The cluster appears verdict-level only because the multi-step runner folds a step-code mismatch into the case verdict.
  - **Spec:** SPEC-06 §5 item 1 ("complete `§4` backing-grant chain admission (forbidding `single_use`, … -> `SESSION_INVALID`)"); §4 Steps 3a and 4b.
  - **Patch:** State that `open`/`extend` run §4 Steps 1–3a (wire on the session-open and every presented grant) before the session-level forbids, the quota ceilings and the `exp` bounds, and before Step 4.
- **C4: MEDIUM.** The precedence is unspecified outside invocations.
  - **Spec:** SPEC-06 §4 Step 7a lists the writer check (`NAME_WRITER_UNVERIFIED`) before the 520 B grammar (`NAME_VALUE_INVALID`). That list covers invocations only and is not marked "strict order". SPEC-02 §3.2/§3.3 and SPEC-03 §1.2 give no order for `name_resolve`, statement, migration or federation.
  - **Patch:** Add to SPEC-02 §3.3: "Every name-resolving entry point checks in strict order `NAME_NOT_FOUND`, `NAME_EXPIRED`, `NAME_HISTORY_UNAVAILABLE`, `NAME_WRITER_UNVERIFIED`, `NAME_OWNER_MISMATCH`, `NAME_VALUE_INVALID` before any domain check." This favours Go.
- **C5: MEDIUM.** The precedence is unspecified.
  - **Spec:** SPEC-05 §2.2 item 1 ("covered 1-to-1 by a valid `seallink-assent/1` …; duplicate or missing `party_id` assents refuse `CONTRACT_ASSENT_INVALID`"); RUNNERS §4 `contract_assents`.
  - **Patch:** "`verify_contract_assents` first runs SPEC-01 §7 on every presented assent (first failure wins), then checks 1-to-1 `party_id` coverage (`CONTRACT_ASSENT_INVALID`), then per-party verification." This favours Go and matches the wire-before-domain shape of SPEC-06 §4.

## 5. Headline numbers

| Metric | Value |
| --- | --- |
| Go ranked gaps rediscovered in Rust's ranked list (`same` + `partial`) | **46 / 64** (35 same + 11 partial). 2 more (G-H18, G-L11) appear only in Rust App B, and 16 are Go-only. |
| The same split for BLOCKER + HIGH | **18 / 30** (15 same + 3 partial). 1 more (G-H18) is in Rust App B, and 11 are Go-only. |
| Severity on the 46 matches | 36 same, 10 Rust higher, 0 Go higher |
| BLOCKERs found by both | **6**: every Go BLOCKER is a Rust BLOCKER (R-B1, B3, B5, B6, B7+B8, B10). 9 of Rust's 10 BLOCKER ids have a Go counterpart: R-B4 and R-B9 are Go HIGH-4 and HIGH-12, and only R-B2 is Rust-only. |
| Rust-only ranked gaps | **47 / 111** (1 BLOCKER, 18 HIGH, 23 MEDIUM, 5 LOW) |
| Go-only ranked gaps | **16 / 64** (0 BLOCKER, 11 HIGH, 4 MEDIUM, 1 LOW) |
| "Neither" clusters | **4**: V2 HIGH, V1 MEDIUM, C4 MEDIUM, C5 MEDIUM |

## 6. Verification notes (discrepancies found while checking)

- **V3: the cluster file is wrong.** It calls the rule "unspecified", but SPEC-02 §4 item 5 states `now_recheck >= now_initial`.
- **R-H3: the cited vectors do not force SLNK identification.** R-H3 cites `non-minimal-op-pushdata1` and `op5-instead-of-direct-len-prefix` as forcing the choice. In both scripts the magic is pushed minimally (`6a05534c4e4b…`); the non-minimal push is the payload, and SPEC-02 answers that. Go's App B classification of the magic-push question (ledger G-4) is the accurate one, and Go's "zero ambiguity" claim for `ledger-scripts-and-opreturn.json` holds.
- **G-H18: half answered, half open.**
  - SPEC-03 §4 and `registry/locator-schemes.json` give `blossom://<host>[:<port>]/<64hex>`, but SPEC-01 §7 9b.2 omits `[:<port>]`, so the spec contradicts itself.
  - No source bounds the port to 1..65535, yet `d16-bnd-locator-blossom-port-65536-wire-string` refuses 65536.
  - So Go's gap stands on the port range, and Rust's App B view that the port is "answered" is only half right.
- **G-L7 vs R-L17: not resolved.** Go says `ChainViewTipRef` is closed over `{hash, height, now}`. Rust says it carries optional `header_time` and `first_sight`. `conformance/schemas/chainview.schema.json` was outside the permitted read set, so this needs checking before either report is published.
- **R-H37 vs Go App B ledger G-3: not verified.** Rust says `d11-mut-tier2-auxpow-invalid-refuse` discriminates (proof nonce 12345 vs coinbase nonce 0), while Go lists the issue as latent. The vector note does not settle it.
- **C3: Go's positional fallback is not vector-forced.** Rust passes every vector with id-only matching, so Go could drop the fallback.
