# SealLink `v1.0.0-draft.27` — Cold-Start Clean-Room & Systems Review (Unit 1 Final Core Gate)

**Verdict: HOLD.** Do not declare Unit 1 Core closed, and do not open Unit 2 (`sl-pqc` + `rolling_owner`) on the basis of this tag. The `0 BLOCKER / 0 CRITICAL / 0 HIGH` rule is not met.

| Severity | Count |
|---|---:|
| BLOCKER | **3** |
| CRITICAL | 0 |
| HIGH | **11** |
| MEDIUM | 29 |
| LOW | 25 |

The Python pipeline, the release evidence and the independent Go implementation all reproduce:
- 4,584/4,584 rows with NDJSON `78f0418b…`;
- four digests that agree across three implementations;
- 6,347/6,347 mutants killed in full mode;
- the live `nc28.0` regtest evidence;
- a working `v1.0.0-rc1 → v1.0.0` promotion.

All three BLOCKERs are the same kind of defect. A draft.27 governance fork changed one normative file but not the other normative files that state the same rule. As a result, three pinned rows contradict at least one of the 41 normative files, which `SL-ARCH-010` defines as a defective release. Every BLOCKER is a localized text or registry edit plus a regression row. None needs a redesign.

- **Session:** `ced2a8` (Claude Opus 5.5), 2026-12-11.
- **Branch:** `audit/draft27-cold-pre-rc1-ced2a8`. A twin `agy` session ran the same brief, and three red-team branches appeared during the run, so the branch was suffixed from the start.
- **Deliverables:** only under `audit-artifacts/draft27-cold-pre-rc1/`. No tracked file outside it is modified.

---

## 0. Target identity (verified, not trusted)

| Object | Brief | Observed | Status |
|---|---|---|---|
| Annotated tag `v1.0.0-draft.27` | `bfe237e6…` | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` | ✅ |
| Commit | `bff37882…` | `bff37882bcfdc0c13a3f72920d9c4699480a575b` (= `origin/main`) | ✅ |
| Tree | `d42d7b36…` | `d42d7b36c3cc271510377954d7864dadacdca163` | ✅ |
| Tag signature | — | `Good "git" signature for ivan@relux.works` (ED25519 `SHA256:3swSgS2f…`) against the in-tree `ALLOWED_SIGNERS` | ✅ |
| `conformance/p2a-regtest/` | `2e513a72…` | `2e513a722d7f0cd900a13aece0f31289349f2a5b`; unchanged since draft.2 (`4ff84e2`); `sha256sum -c` OK | ✅ |

Runtimes:
- Python 3.11.18 and 3.12.16 (standalone builds), each with a venv created by `pip install --require-hashes -r tools/requirements-ci.txt` (jsonschema 4.23.0).
- Go 1.26.8.
- Rust 1.100.0.
- OpenSSH 10.2p1.

---

## 1. Ranked findings

Severity rubric:
- **BLOCKER:** a pinned row whose expected result contradicts, or cannot be derived from, the normative files (`SL-ARCH-010`); or a normatively permitted false ADMIT; or a gate bypass that lets a single party satisfy dual-impl or ship modified content under a final tag.
- **HIGH:** a normative contradiction or ambiguity affecting interop or security with no pinned row; a reference bug reachable by an attacker; a fixture incoherence on which a pinned row's meaning depends; a constrained gate bypass.
- **MEDIUM:** limited-impact divergence (refusal code only, with no change to verdict or journal writes), a coverage gap on a ratified rule, or a wrong number in a normative file.
- **LOW:** editorial or non-normative.

Lead calibration: every BLOCKER and HIGH was re-run by the lead from the slice PoCs, and the cited text was re-read. Severity changes are listed in §7.

### 1.1 BLOCKER

| ID | Source | Title | Anchors | PoC (under `work/`) |
|---|---|---|---|---|
| **BLK-1** | B-01 | `registry/constraints.json` still allows `eq`/`in` to narrow `prefix`/`suffix` on **any** argument type. D27-FORK-2 / SBUG-001 was applied to SPEC-01 and the code, but the SSOT registry only had its version bumped. | `registry/constraints.json:36,44` (`narrowing_rule`) vs `spec/SPEC-01-wire-and-crypto.md:180,181,185`. Rows: `constraints-and-schemas.json` `predicate_narrowing#d27-sbug001-uint53-eq-prefix-refuse`, `#d27-sbug001-uint53-in-suffix-refuse`; S3 `d27-sbug001-uint53-eq-prefix-narrowing-refuse` | `B-argtypes/poc_B01_registry_narrowing_rule_contradiction.py` |
| **BLK-2** | D1-01 | D27-FORK-1's new non-closing `SEAL_SPENT` at the recovery boundary contradicts SPEC-02 §6.2, which says the anti-DoS row is "the **sole** non-closing `SEAL_SPENT` case". The registry, the SL-ARCH-002 closure rule and the schema description also contradict it. | `spec/SPEC-06-grants-and-delegation.md:163,217` vs `spec/SPEC-02-ledger-and-names.md:314,315,317`; `registry/refusal-codes.json` (`SEAL_SPENT` `creates_closure: true` with only the anti-DoS exception; `INVOKE_REPLAY` "already-consumed single-use grant"); `SPEC-00:50`; `schemas/invocation.schema.json:882`. Row: S3:573 `d19-mc2-su-recovery-boundary-eq` (expects `SEAL_SPENT`, 0 closures) | `D-prose-forks/D1/poc_fork1_seal_spent_vs_spec02_registry.py` |
| **BLK-3** | A-02 | OP_RETURN extraction is defined two incompatible ways. SPEC-02 says "merges ALL materialized sources"; RUNNERS.md and the chainview schema say "strictly `opreturns[] > 6a outputs{} > deprecated opreturn_hex`". The pinned code of S2:1199 depends on which one is followed. | `spec/SPEC-02-ledger-and-names.md:68` vs `vectors/RUNNERS.md:133`, `conformance/schemas/chainview.schema.json:225,238`. Row: S2:1199 `d26-fix11-hs210-conflicting-outputs-and-opreturn-hex-refuse`: merge gives `CRED_ANCHOR_MISSING` (pinned), precedence gives `NAME_VALUE_INVALID` | `A-coherence/poc_a02_s2_1199_extraction_rule_contradiction.py` |

#### BLK-1: the constraint-algebra registry contradicts SBUG-001

**Normative text.** SPEC-01 §6.2:180–185, rewritten for D27-FORK-2, permits `eq(x)` or `in(S')` under a `prefix` or `suffix` parent "strictly when the target argument's declared schema type is `string` — NEVER on `uint53` or unknown/untyped fields", and requires the narrowing to "fail closed (`false` / `GRANT_CHILD_WIDER`)" on `uint53` and unknown types.

**Registry.** `registry/constraints.json` is one of the 10 SSOT registries, in the 41-file corpus, and required for the Core Wire Library role (`CONFORMANCE.md:15`). For `prefix` (:36) and `suffix` (:44) it still reads:

```
(child.op == 'prefix' and child.operand.startswith(parent.operand)) or
(child.op == 'eq' and isinstance(child.operand, str) and child.operand.startswith(parent.operand)) or
(child.op == 'in' and all(v.startswith(parent.operand) for v in child.operand))
```

There is no argument-type condition. `git diff v1.0.0-draft.26 v1.0.0-draft.27 -- registry/constraints.json` shows only the version line changed.

**Evidence:**
- Executed literally, the registry rules reproduce 47 of 49 `constraints` rows and contradict exactly the two `d27-sbug001` rows (`/predicate_narrowing/21`, `/22`).
- Swapping the registry rule into the real harness flips S3 `/cases/1063` from the pinned `REFUSE GRANT_CHILD_WIDER` to `ADMIT`.
- An implementer who builds from the registry reproduces SBUG-001, a child grant wider than its parent.

**Fix:**
- Add `arg_type == 'string'` to the `eq`/`in` disjuncts of both rules. Also add the type parameter to the rules' signature (e.g. `narrowing_rule(child, parent, arg_type)`).
- Add a speclint check that evaluates the registry's `narrowing_rule`/`match_rule` strings against every `predicate_narrowing`/`predicate_matches` row, so the registry cannot drift from the vectors again.

#### BLK-2: D27-FORK-1 left SPEC-02 §6.2, the registry and SL-ARCH-002 behind

**Normative text.** SPEC-06:163 and :217 now say a confirmed single-use `0x11` spend at `spend_h <= recovery_boundary_height` "MUST be treated as already consumed (refusing **`SEAL_SPENT`** with zero closure written)".

**Passages FORK-1 did not touch:**
- **SPEC-02:317:** "The **sole** non-closing `SEAL_SPENT` case in SealLink v1.0 is the single-use branch `0` mismatching-`0x11` anti-DoS row".
- **SPEC-02:314:** branch 0 with a matching, deep-enough `0x11` gives `ready_once`, i.e. Admit. There is no boundary carve-out, and SPEC-02 never mentions a boundary height.
- **SPEC-02:315:** consumed with a distinct `invocation_id` gives `INVOKE_REPLAY`.
- **`registry/refusal-codes.json`:** `SEAL_SPENT` has `creates_closure: true` and lists only the anti-DoS exception. `INVOKE_REPLAY` covers "already-consumed single-use grant".
- **SL-ARCH-002 (`SPEC-00:50`):** a closing cause commits its closure before returning.

**Evidence:**
- The row S3:573 returns `SEAL_SPENT` with 0 closures and 0 writes.
- The same row without the recovery entry returns `ADMIT`, so it meets every SPEC-02:314 condition.
- Three derivations are available from the corpus: `ADMIT` from SPEC-02 alone, `INVOKE_REPLAY` from the registry plus SPEC-02:315, and `SEAL_SPENT` with zero closure from SPEC-06. A closure would instead be required by SL-ARCH-002 and the registry.
- The draft.26 Go peer derived `INVOKE_REPLAY` for this very row from the earlier text, which is why FORK-1 exists.
- The draft.27 Go peer chose SPEC-06. The row is therefore reproducible, but it contradicts two other normative sources.

**Fix:**
- Add a "pre-boundary consumed → `SEAL_SPENT` (non-closing)" row to the SPEC-02 §6.2 table.
- Make :317 list two non-closing cases.
- Add the exception to the registry `SEAL_SPENT` entry and to SL-ARCH-002.
- Narrow the `INVOKE_REPLAY` description to exclude this case.
- Update `schemas/invocation.schema.json:882`.

#### BLK-3: two normative OP_RETURN extraction rules

**Normative text:**
- **`SPEC-02:68`:** "`OP_RETURN` extraction merges ALL materialized sources (`opreturns[]`, `outputs{}`, `opreturn_hex`, AND `chain.txs[txid].outputs{}` with exact `(vout, script_pubkey_hex, value_sat)` deduplication …)" (D26-FIX-11).
- **`RUNNERS.md:133`:** "`OP_RETURN` extraction precedence on `ChainViewTx` is strictly **`opreturns[] > 6a outputs{} > deprecated opreturn_hex`**".
- **`chainview.schema.json:225`:** "Extraction precedence for OP_RETURN frames is strictly opreturns[] > 6a outputs{} > deprecated opreturn_hex".
- **`chainview.schema.json:238`:** "highest extraction precedence".

**The row.** S2:1199 is an `allow_malformed_chain` negative whose anchor transaction carries SLNK frame A in `outputs["0"]` and a different frame B in `opreturn_hex`. Its note cites the merge rule ("MUST merge and fail <=1 SLNK rule -> CRED_ANCHOR_MISSING").

**Evidence:** run through the reference, merge gives `REFUSE CRED_ANCHOR_MISSING` (pinned) and precedence gives `REFUSE NAME_VALUE_INVALID`. Switching rules changes only this row across the whole suite. The Go peers chose merge.

**Fix:** pick one rule and state it identically in SPEC-02 §2.2, RUNNERS §2.3 and both schema descriptions. Merge is what the row, D26-FIX-11 and the reference implement.

### 1.2 HIGH

| ID | Source | Title | Anchors | PoC |
|---|---|---|---|---|
| **H-1** | F-01 | `SL-IDEN-003` key-disjointness for Nostr keys has two scopes. SPEC-02 §3.2 and PROFILE-artifact (Tier-1 *and* Tier-2) say "strictly `nostr.names._`"; the owning rule in SPEC-03 and the reference cover **all** `nostr.names.*` ∪ `nostr.relays` keys. No vector tests it (0 of 223 Tier-2 vectors). | `spec/SPEC-02-ledger-and-names.md:138`, `profiles/PROFILE-artifact-v1.md:71`, `decisions/ADR-017…md:30` vs `spec/SPEC-03-identity-and-custody.md:23,43` | `F-docs/f01_nostr_disjointness_scope.py` |
| **H-2** | B-02 | The SBUG-001 class of break is still reachable for **locally profiled** actions by type confusion. A JSON integer passed for an argument declared `"string"` is refused under the parent grant and admitted under the child (V3, V4, V5, V8, V9), and invocations violating their local `args_schema` are admitted (V11–V13). | `seallink_verifier.py:2815-2823` (applies `args_schema` only to registry actions; the bearer path applies local ones at `:22780`); `match_predicate` converts integers for `eq`/`in`/`range` regardless of declared type; SPEC-01 never defines "schema-typed", and nothing requires `arg_types` ≡ `args_schema` | `B-argtypes/poc_B02_custom_action_type_confusion.py` |
| **H-3** | C-01 | SBUG-013 historical scope is bypassed when the halt spend is visible. A durable `guardian_slot` closure with `observed_height <= h_anchor` is ignored if the halt tx is in the mempool or confirmed after `h_anchor`, so the reference **ADMITs** approvals the text refuses with `GUARDIAN_INACTIVE`. A revoked guardian counts in the quorum. | `SPEC-04:104,129` ("the halt tx is still in mempool … holds the slot permanently in halted"), `SPEC-05:45`; `seallink_verifier.py:10104-10110` returns before the closure lookup at `:10177` | `C-behavioral/poc_c_sbug013_spend_after_cutoff.py` |
| **H-4** | D1-02 | A non-clearing `recovery` entry never raises `recovery_boundary_height` on append, against SPEC-06:215's `max(existing, new)` rule. The same state gives ADMIT through replayed entries and `SEAL_SPENT` through a JournalSeed, which permits single-use re-execution after replay. | `SPEC-06:215`; `seallink_verifier.py:2100-2110,2128-2134` vs seed path `:1362-1367` | `D1/poc_fork1_nonclearing_recovery_cutoff.py` |
| **H-5** | D1-04 | RUNNERS.md's "Fixed Normative Validation Order" table still lists the **pre-draft.27** orders for four entrypoints that SBUG-014/005/007 reordered. The code follows the new prose, and following RUNNERS gives different codes and journal writes. | `vectors/RUNNERS.md:179,180,182,184` vs `SPEC-04:196`, `SPEC-06:151,154`, `SPEC-03:102,186,189`. :184 changes `SUBJECT_ENDED` (1 durable closure) to `RECOVERY_FORBIDDEN` (0 closures) | `D1/poc_sbug014_status_vs_automaton.py`, `poc_sbug014_step6_closures.py`, `poc_sbug005_challenge_disjointness_order.py`, `poc_sbug007_statement_gate_order.py` |
| **H-6** | D1-05 | D27-FORK-5 scope is not what the code does. The code refuses `CHAIN_MISMATCH` on **any** presented `B_1` at **any** `active_seq`, before every other check. FORK-5 confines it to the `active_seq == 1` final-binding check. SPEC-02:39 conflicts, and "missing vs invalid `B_k`" is undefined. Presenting a superseded `B_1` flips `ADMIT_AUTONOMOUS` to `REFUSE` (S1:197/268/287/315 variants). | `SPEC-04:211,253`, `ADR-021:37`, `SPEC-02:39`; `seallink_verifier.py:7326-7331,9466-9475` | `D1/poc_fork5_b1_scope.py` |
| **H-7** | D1-06 | The SBUG-012 `NameStr` check on a `0x0c` `target_reg` is skipped when the target's name history is missing. That gives `ORIGIN_STATUS_INCOMPLETE` instead of the specified inert `aborted_rec_invalid`, so a hostile `0x0c` can stall the origin. The `0x13` equivalent does enforce it. | `SPEC-04:209-210,247`; `seallink_verifier.py:8188-8227` vs `:8541-8548` | `D1/poc_sbug012_namestr_fallback.py` |
| **H-8** | D2-01 | SBUG-027 residual: replay of a committed `uncertain` settlement with persisted receipt bytes. The profile wording ("once terminal `settlement` is committed with verified persisted receipt bytes, the host returns the stored signed receipt") gives a different answer from the pinned rows. Those rows are derivable only from SPEC-06:75/:83. | `PROFILE-agent-v1:58`, `PROFILE-mail-v1:70`, `SPEC-06:74,82,84,219(d)`, `CONFORMANCE.md:56` vs S3:267 `d10-m4-…` (`UNCERTAIN`) and S3:556 `d19-mc1-inv-uncertain-settlement-not-cached-…` (`INVOKE_REPLAY`) | `D2/poc_s6_sbug027_uncertain_settlement.py` |
| **H-9** | E-01 | The §4.1 label normalization is not one-to-one. A `v1.0.0` that rewrites conformance-schema `$ref`s to the literal `<RELEASE_TAG>` placeholder passes `--promoted-from` **and** the verbatim `release.yml` `rc1_gate` job. A non-label normative change (the schema stops resolving) ships under a final tag. | `CONFORMANCE.md:70,91`; `verify_rc1_gate.py:429-442,1202-1221`. Speclint evaluates only 78 of 109 conformance `$ref`s | `E-rc1-gate/rc1_gate_dryrun27.py sweep --only '^N-final-placeholder'` (lead re-run: 3/3 accepted) |
| **H-10** | A-01 | S3:329 `d12-h5-bearer-session-recent-block-reorg-refuse` gets its refusal only from the code-only `root_recent_height` consistency guard. The fixture is physically impossible: the same block hash sits at height 749990 in step 0 and 749989 in step 1. No normative line states the consistency rule (SPEC-06:190 says only "re-resolve … using exact `root_recent_height`"). | `seallink_verifier.py:22345-22347`; `SPEC-06:190`, `RUNNERS.md:107` | `A-coherence/poc_a01_s3_329_rrh_guard_underivable.py` |
| **H-11** | A-03 | S3:959 `d26m-s7-mig-hint-bad-wit-refuse` has two problems. Its REFUSE depends on a Witness-W check of the *hinted spending* tx, which SPEC-07:40 attaches only to seal creation (`p_cre`) and SPEC-02:206 calls "Profile-W-checked spends" without defining them. The fixture also shows a confirmed, materialized spend with no `spent_by_txid` back-link. Adding the back-link makes the reference ADMIT. | `SPEC-07:40`, `SPEC-02:206`; `seallink_verifier.py:23461`; speclint back-link waiver `speclint.py:2570-2575` | `A-coherence/poc_a03_s3_959_unmarked_spend.py` |

### 1.3 MEDIUM

| ID | Source | Finding | Anchors / evidence | Minimal fix |
|---|---|---|---|---|
| M-1 | A-04 | The reference persists `session-state.root_recent_height`, but SPEC-06:186's closed field list ("guaranteeing identical … commitments across implementations") omits it. A SPEC-compliant port diverges on every bearer `open` commitment. | `SPEC-06:186`; `seallink_verifier.py:22023`; `invocation.schema.json:792` | List it (REQUIRED on `open`) or stop persisting it |
| M-2 | A-05 / C-06 / lead | D27-FIX-01 runtime guards have **zero** pinned-row coverage: (1) `outputs=={}` and (4) 1-to-1 reservation↔settlement reconciliation (the latter only implicit in SPEC-06:77-80,219), plus the `from_dict` change. Removing any of them changes 0 of 4,098 rows. CI vectors-only reports show 3/3 mutants on `FencedJournal.append` L1747–1748 surviving. | `seallink_verifier.py:1714-1748,3269-3270,1273-1278`; `work/lead/vo-survivors/` | Enumerate the replay invariants in SPEC-06 §6 and add 2–3 portable rows (C-06 A–C templates) |
| M-3 | A-06 | Speclint's six invariants are narrower than the CHANGELOG claim. Three single-line escapes pass `--strict`: E1 (positive row, SLNK only in `opreturns[]`), E6 (cached head height ≠ `blocks[bh]`), E4b (settlement with no reservation). | `speclint.py:1611-1791,2527-2575` | Tighten (1)/(5)/(6), cover `initial_entries`, reword the claim |
| M-4 | B-03 | Precedence between registry and local `arg_types` for registered actions is undefined. The reference hard-codes "registry wins"; RUNNERS §2.2 reads as "override wins". | `seallink_verifier.py` `_arg_types_by_action`; `RUNNERS.md` §2.2 | State the precedence |
| M-5 | B-05 | No row pins the D27 fail-closed branches. A fail-open mutant and an over-strict mutant both pass all 49 `constraints` rows and both D27 S3 rows. | `B-argtypes/poc_B05_unpinned_failclosed_branch.py` | Add unknown-type and `in`-on-`uint53` rows |
| M-6 | C-02 | Bearer per-use: the depth-2 `required_act` notary check runs before root `link.grant` closures and before the new `proof_path`/anchor check. The reference gives `NOTARY_REQUIRED`; the SPEC-06:190-191 order gives `SESSION_INVALID`. | `seallink_verifier.py:22346-22441` | Reorder code or text; add a row |
| M-7 | C-03 | The only SBUG-021 row also passes under draft.26 logic. The rewritten `same_as_journal_head` is pinned by nothing. Mutant L13618 `and→or` lets an off-spine same-seq checkpoint persist a durable `LOG_COMPROMISED`, a kill switch for anyone holding only the role key, and it passes all rows. | `seallink_verifier.py:13614-13620`; CI survivor L13618 | Add an off-spine same-seq row |
| M-8 | C-04 | The SBUG-010 row cannot detect removal of the 16-abort cap: its 17th `0x13` has no `T_offer`. | S1 `d27-sbug010-…` | Use a 17th `0x13` with a real `T_offer` from a truncated target |
| M-9 | C-05 | A capped `0x13` with missing `tx13` gives `ADMIT_AUTONOMOUS` in the reference; literal SPEC-04:241 gives `ORIGIN_STATUS_INCOMPLETE`. Only reachable on a degraded chain view. | `SPEC-04:241,242` | State that cap (i) precedes availability checks |
| M-10 | C-07 | SPEC-06:186 says `proof_path` is MANDATORY on `op="open"` `session-state`, but the `JournalEntry` schema leaves it optional and append/replay accept its absence. | `invocation.schema.json#/$defs/JournalEntry` | Add it to `then.required` |
| M-11 | D1-03 | Nothing orders `pending_confirm` (`CHAIN_DEPTH_INSUFFICIENT`, retryable) against the FORK-1 boundary rule (`SEAL_SPENT`, permanent). The code checks depth first. | `SPEC-06:163,217`, `SPEC-02:313`; `seallink_verifier.py:3858-3864` | State the order; add a row |
| M-12 | D1-07 | SPEC-06:154's strict order puts `ORIGIN_UNVERIFIED` first, but two `ORIGIN_UNVERIFIED` sources are checked after `SUBJECT_ENDED`. | `seallink_verifier.py:7254-7276,7570-7584` | Spell out stage boundaries |
| M-13 | D1-08 | SPEC-06:147 and :151 (6d) put framework closures in Step 6; the code checks them in Step 8, after 7a. | `seallink_verifier.py:20266-20272,20697-20756` | Align text or code |
| M-14 | D1-09 | The SPEC-04 Phase 4b bullet ("transitions opened in Phase 4") contradicts the SBUG-009 clause letting a Phase-3 intercept be cancelled in Phase 4b. This changes which binding is active (S1:314 variant). | `SPEC-04:262,264` | Extend the bullet |
| M-15 | D1-10 | SBUG-005 step (11) runs disjointness "alongside" the seal check with no order: `NAME_VALUE_INVALID` with 0 closures vs `SEAL_SPENT` with 1 closure. | `SPEC-03:186,189`; `seallink_verifier.py:5382-5398` | State "disjointness strictly before seal" |
| M-16 | D1-12 | No pinned row exercises any D27-FIX-05 item (SBUG-002/003/005/007/009/011/012/014/015, FORK-5) except the FORK-1 equality row. | `D1/poc_coverage_d27_fix05.py` | Add one row per ordering rule (PoCs are templates) |
| M-17 | D2-02 (↓ from HIGH) | PROFILE-artifact-v1:29 says "`journal.check_continuity()` MUST run FIRST", but the reference validates the ticket and closed `GatekeeperPolicy` schema first (S2:984 + fenced journal gives `WIRE_MEMBER` instead of `JOURNAL_FENCED`). Only the refusal code differs. | `PROFILE-artifact-v1:29`, `RUNNERS.md:188`; `seallink_verifier.py:16085…` | Reword or reorder; add a row |
| M-18 | D2-03 | The SBUG-016 aggregate `verify_contract_assents` order never places the per-assent `(network, genesis)` check. The text allows ADMIT, `CONTRACT_ASSENT_INVALID` or `CHAIN_MISMATCH`. | `SPEC-05:43` | Include step 1's chain match in (ii) |
| M-19 | D2-04 | D27-FORK-3, 7 of 11 SBUG-016 propagation classes and the SBUG-034 cached-before-cutoff branch have no discriminating row. Live mutants pass all 4,584 rows. | `SPEC-05:108,128,149`, `SPEC-06:146,216` | ≤ 7 rows (fixtures ready in D2 PoCs) |
| M-20 | D2-05 | SBUG-030: SPEC-06:213 says "check continuity → validate wire bytes", but `FencedJournal.append` validates first (fenced replica + bad body gives `WIRE_*` instead of `JOURNAL_FENCED`). | `SPEC-06:213` | Align |
| M-21 | D2-06 | Half-specified caller anchors (SPEC-05:43/46 "MUST refuse `CHAIN_FRAME_INVALID`") are admitted by the reference when `contract_anchor_txid` is supplied. Predates draft.27. | `SPEC-05:43,46` | Align code or text |
| M-22 | E-02 | The gate `--self-test` kills only 7 of 18 meaningful one-line deletions of its own checks. Principal/key separation, RC-manifest re-verification, NDJSON/total_cases parity, the schema/tag check, and promotion mode/add/delete rules are unprotected. | `verify_rc1_gate.py:1403-1593`; `E/results/mutant_matrix.json` | End-to-end positive control with ephemeral keys plus paired negatives |
| M-23 | F-02 | Superseded name values: PROFILE-artifact-v1:71 requires only "≤520 B + valid JCS", while SPEC-03:44 and SPEC-02:138 also require case-fold alias rejection on every owner-authored update (Tier-2 included). | `PROFILE-artifact-v1:71`, `ADR-017:30` | Align profile |
| M-24 | F-03 + A-08 | RUNNERS.md:24-26 says each shard is `<= 45 MiB`; S2 is 50,498,614 B = 48.16 MiB. Everywhere else says ≤ 55 MiB. | `vectors/RUNNERS.md:24-26` | `<= 55 MiB` |
| M-25 | F-04 | The release-HTML/site renderer keeps list indentation inside the §4.1 OpenSSH golden blocks. The displayed payload hashes to `7e5894c9…` instead of `4dda6b71…`, `ssh-keygen` cannot parse the displayed signature, and nested lists are flattened. This contradicts CHANGELOG's "CommonMark §4.1" claim. | `tools/build_site.py:203,271`; release asset `seallink-spec-v1.0.0-draft.27.html` | Dedent fenced blocks inside list items |
| M-26 | F-05 | Premature parity claim: the **signed tag subject** reads "Unit 1 Stabilization, **Go+Rust Parity** & Lean 4 Wave 1 Closure". At this commit 0 of 11 maturity headers are `dual-impl`, there is no `independent-verification.json`, and only a Go peer has reported. CHANGELOG and README correctly say "Prior to Independent Go+Rust Clean-Room Re-Qualification". | `git cat-file -p v1.0.0-draft.27` | The tag is immutable; correct it in the Release notes and in future tag subjects |
| M-27 | F-06 | SPEC-00:121 lets non-normative errata land between rcN and v1.0.0; CONFORMANCE:70 allows only README/CHANGELOG (plus the GUIDE-01 header line) and forbids changes under `decisions/**`. The gate enforces CONFORMANCE. | `SPEC-00:121` vs `CONFORMANCE.md:70` | Align SPEC-00 |
| M-28 | F-07 | ADR-025:27 requires the termination seal to be "confirmed spent"; SPEC-05:80 (D26-FIX-13) also accepts a genuine mempool spend. | `decisions/ADR-025…md:27` vs `SPEC-05:80` | Amend the ADR Decision line |
| M-29 | D2-07 + D2-08 (merged) | Two definitions of an "exact" TEA match (6 fields at SPEC-05:162, 4 at :165). RUNNERS.md:185 (the SBUG-032 rewrite) orders "layout & spend" before W/min_depth, unlike SPEC-05:184 and the reference, and omits the post-spine custody stage. Only refusal codes differ, and no pinned row is affected. | `SPEC-05:162,165,184`; `RUNNERS.md:185` | One definition; fix the RUNNERS row |

### 1.4 LOW

| ID | Source | Finding |
|---|---|---|
| L-1 | A-07 | S3:1027's draft.27 "repair" swapped in a fabricated hash, so the cached head is still orphaned. S2:648's note names a branch the fixture cannot reach. 12 multi-step rows reuse a tip hash at different heights (0 verdict impact). |
| L-2 | B-04 | `seallink_ref.capability_narrows`/`check_whole_parent_budget_r85` default every key to `"string"` when no type map is given, which fails open. No verifier caller reaches this today. |
| L-3 | B-06 | The "17 closed schemas" claim is not literal: `runner-contract.schema.json` has 260 open object subschemas (same as draft.26), including the D27-touched `append_body` and `args_schema`. Wire schemas are clean. |
| L-4 | B-07 | `expect_root_log_id` is accepted on every `MultiStepJournalStep` kind but only checked on `log_checkpoint`. A `journal_cas_fence` with both branches is schema-valid, and its precedence is stated only parenthetically. |
| L-5 | C-08 | SBUG-021: a root `seq==1` anchor that moves while its old block is still in `blocks` is refused `CHAIN_FRAME_INVALID`, though SPEC-05:205 says to persist it. Only reachable with an inconsistent view. |
| L-6 | C-09 | The D27-FIX-01(1) `outputs=={}` guard makes a bare `opreturn_hex` invisible, against RUNNERS.md:133's precedence wording (no row affected). |
| L-7 | C-10 | Editorial drift: `refusal-codes.json` (`SESSION_INVALID`, `MANIFEST_ROLLBACK`), RUNNERS.md:184 (no SBUG-010 cap or SBUG-013 scope), and RUNNERS.md:107 `StatementHeadSeed` (cross-class "latest" derivation). |
| L-8 | C-11 | The `MultiStepJournalStep.kind` enum allows `recovery`, `session_open` and `bearer_session`, but the reference runner raises on them (no row uses them). |
| L-9 | D1-11 | SPEC-03:102 says its order matches "SPEC-05 §4.2 Step 6", but Step 6 runs the gate before `WIRE_SIGNATURE`, the opposite order. |
| L-10 | D2-09 | ADR-026 Decision 5 still requires RFC 9162 inclusion for same-epoch items; S2:1404 admits by direct state-id equality. |
| L-11 | D2-10 | RUNNERS.md:269 (`journal_cas_fence`) omits the runner's default two-replica fencing takeover. |
| L-12 | D2-11 | SPEC-06:185 "when `op == close` omits `quotas`" vs a schema that requires `quotas` on every op. |
| L-13 | D2-12 | SBUG-025 leftovers: RUNNERS.md:179 lacks the concrete-executor step; 3 stale vector notes. |
| L-14 | E-03 | A JSON-escaped release label (`v1.0.0-rc1`) slips past the gate's text-based leak check at RC. At final it is caught only by a speclint `Unresolvable` crash. |
| L-15 | E-04 | `--allow-unpromoted-test` disables "final requires `--promoted-from`". No workflow uses it; remove it. |
| L-16 | E-05 | In RC mode the gate never checks `observed-traces.json` against `SHA256SUMS`; only the promotion path and the post-gate lint do, and `deploy-site.yml` never does. |
| L-17 | F-08 | ADR-037:32 says "78 raw txs" (the evidence says 82). ADR-020:30's `contested_burned` trigger list omits two triggers from SPEC-04:41,104,161. |
| L-18 | F-09 | `decisions/README.md:7` "25 draft iterations"; `build_site.py:1506` "21 drafts / 55+ / 10+"; the `speclint.py:16` docstring says "40/40" object types (the registry has 39). |
| L-19 | F-10 | `CONFORMANCE.md:32` "unconditional `require_runtime_config = true`" vs SPEC-07:70,74,75 and SPEC-05:36 (conditional on `config_sha256`). |
| L-20 | lead | `repo_commit` in the attestation payload has no defined meaning (spec commit or implementation commit?). Both Go peers attest their implementation commit (`cf561e5…`, `1192634…`); the gate only regex-checks it (`CONFORMANCE.md:65`, `verify_rc1_gate.py:1513`). Define it. |
| L-21 | lead | `conformance/floor.json` monotonicity across drafts is a review property only. A lowered but well-formed floor passes both `speclint.py` and `mutation_audit.py` (probe `lowered-floor-informational`); it is frozen only for rc→final. |
| L-22 | lead (Go peer) | S2:356 `d14-b07-predecessor-insufficient-depth-refuse` depends on an unstated scope: explicit `required_depth` applies to the presented checkpoint, the operator default to cold predecessors (`RUNNERS:32,38,55,185,251`, `SPEC-05:184,193,196`; `log.schema.json:428-444` has no override). It is derivable, and all peers pass it, but it deserves one sentence. |
| L-23 | E (obs.) | `release.yml`'s `publish` job runs the **tag's** `build_bundle.py`/`build_site.py` after the gate; only `deploy-site.yml` uses trusted-main builders. CONFORMANCE §4's "BOTH … pin … builder scripts" is imprecise. |
| L-24 | E (obs.) | Contract-silent signer-file cases accepted: tabs or double spaces between fields, a maturity header only inside an HTML comment, SSHSIG `sha256`, and sk signatures without the user-presence flag. |
| L-25 | lead (live) | The site archive for `v1.0.0-draft.17` (which has no GitHub Release) is re-rendered by the current builder (`30e81a23…`) and differs from the draft.17-era builder output (`c7378991…`). No signed asset backs it, although the site footer points readers to "the signed GitHub Release asset" (`deploy-site.yml:209-219`, `build_site.py:851-860`). |

---

## 2. Empirical verification log

The lead's raw evidence is in `work/lead/`, and each slice's evidence is in `work/<slice>/`. Every claim from the brief is listed with its outcome.

### 2.1 Scope 1: clean-room implementability and 41-file coherence

| Claim | Result | Evidence |
|---|---|---|
| A blind team can reproduce all 4,584 rows | **Mostly yes; 3 rows contradict another normative file (BLK-1..3) and 2 rest on code-only rules (H-10, H-11).** The official draft.27 Go clean-room (`audit/draft27-cleanroom-go@acc6f25`, impl `1192634`) reports 4,584/4,584, and its `out.ndjson` is **byte-identical** to the local Python NDJSON. Slice B's blind algebra derives all 49/49 constraint rows from prose. | §3; `work/lead/peers/` |
| Draft.26 Go/Rust runners on draft.27 inputs (pins relaxed only) | Go 4,574/4,584, Rust 4,577/4,584. Every diff is a row whose expected outcome draft.27 changed on purpose (SBUG-001 ×3, SBUG-004 ×2, SBUG-028 ×2, FORK-1 ×1 Go-only), plus 2 Go-only peer defects. No pre-existing row is disputed by both peers. | `work/lead/peers/peer_triangulation_d27.out`, `*-pin-relax.patch` |
| 4 digests strictly from text (no `tools/`) | `normative_tree_sha256` `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952`; `normative_content_sha256` `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b`; `vectors_tree_sha256` `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249`; `live_traces_sha256` `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` (= `SHA256SUMS:1`). These are identical in the lead's text-only script, `verify_rc1_gate.py`, the draft.26 Go `attest`, the draft.27 Go report and slice F's independent script. | `work/lead/digests/` |
| Worked examples `34687cd6…`, `d9c2c214…` (+ `667bcef1…`, `0895f8d5…`, payload `4dda6b71…`) | All 5 reproduce. `ssh-keygen -Y verify` on the golden reports a good signature, and 3 negative controls fail. | `work/lead/digests/`, `work/F-docs/check_conformance_examples.py` |
| `CONFORMANCE.md §4/§4.1` CommonMark rendering | Clean under pandoc CommonMark and GFM (identical, 325 code spans, no raw-HTML loss). The site's HTML rendering is broken (M-25). | `work/F-docs` |
| Headers | `Version 1.0.0-draft.27` exactly once in 14/14 Markdown files of the corpus; `Status: decided` on 13/14 (OPEN-QUESTIONS.md has no Status line, and none is required); `Evidence / Maturity` is `vectors` on SPEC-01..07 + 3 PROFILEs and `prose` on SPEC-00; 10/10 registries; 17/17 `$id`; RUNNERS line 1 correct | `work/F-docs/check_headers.py` |
| Closed Draft 2020-12 schemas 17/17 incl. `arg_types`, `expect_root_log_id`, `journal_cas_fence` `anyOf` | 17/17 pass the metaschema, 2,114 `$ref` resolve, and all 4,098 cases validate. The new fields behave as documented in 19/19 probes. "Closed" is literal only for the 16 wire/conformance schemas (L-3). | `work/B-argtypes/schema_closure_audit.py` |
| `registry/actions.json` `arg_types` | 7/7 actions and 31/31 arguments match the argument schemas and the PROFILE-mail/agent §4.1 tables. **`registry/constraints.json` was not updated (BLK-1).** | `work/B-argtypes/check_profiles_vs_registry.py` |
| 38 ADRs, 0 contradicting Decision lines | **Fails:** 4 Decision lines contradict the spec (ADR-017:30 ×2 → H-1/M-23, ADR-025:27 → M-28, ADR-026 D5 → L-10), plus stale numbers (L-17) | `work/F-docs` |
| 0 Unit-2 leakage | Holds. `sl-pqc`, `rolling_owner` and "Unit 2" have 0 hits. `ml-dsa-65` and `bip340+ml-dsa-65` are `reserved_optional_module` slots that predate this draft (since `95cf20a`, 2026-11-27). | `work/F-docs` |
| 0 premature Go/Rust parity claims | **Fails** on the signed tag subject only (M-26). No in-tree file claims parity. | `work/F-docs/f05_tag_parity_subject.py` |
| 0 broken local/anchor links over 75 `.md` | Holds: 543 links (530 local, 8 anchors, 7 external), 0 broken under GitHub slug rules; 944 `§` cross-references with 0 unresolved outside old CHANGELOG entries | `work/F-docs/check_links.py` |

### 2.2 Scope 2: local execution, coherence, floors, mutation, regtest

| Claim | Result | Evidence |
|---|---|---|
| `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` | Holds. PASS with 0 errors on **3.11.18 and 3.12.16**, 4,584 rows, `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194` | `work/lead/ndjson/full_py31{1,2}.log` |
| `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson` | Holds. PASS with 0 errors on 3.11 and 3.12. The 4 NDJSON files are **byte-identical** (`cmp`). Seeds are distinct (`H1=1872304965013072234`, `H42=5549968693502786398`). | `work/lead/ndjson/ndjson.sha256` |
| 0 contradictory `ok=true` rows | Holds. 0 `ok:false` rows, and 0 `ok:true` rows contradict the vector expectation across all 4,098 runner-dispatched rows. All lines are canonical JCS, the verdict enum and refusal invariant hold, and suite order is correct. | `work/lead/ndjson/check_ndjson_vs_vectors_d27.out` |
| Two-seed vector regeneration | Holds. `gen_vectors.py` under seeds 1 and 42 reproduces all 11 suites byte-identical to the tag. | `work/lead/selftests/gen_two_seed_py312.log` |
| 6 `D27-FIX-01` invariants: 0 non-exempt violations | **Reproduced as defined by speclint**: 0 for each invariant over 3,695 snapshots and 98,314 txs. The definitions are narrower than the claim (M-3), and the runtime guards are unpinned (M-2). | `work/A-coherence/check_coherence_d27.py`, `out/` |
| Negative controls (inject one violation per invariant) | 6/6 fail closed with the specific invariant message. C2, C3 and C5 keep their pinned verdict, so the invariant is the only layer that catches them. | `work/A-coherence/run_negative_controls.sh` |
| 0 positive/UNCERTAIN `allow_malformed_chain: true` | Holds. 76 cases (S1 42, S2 26, S3 7, matrix 1), all `REFUSE`. | lead `work/lead/counts/`; slice A |
| 0 10-block BIP-113 MTP plateaus | Holds. No 11-height plateau and no constant-MTP run of 6+ blocks (max span 4). | slice A |
| Shards ≤ 55 MiB (`40.51 / 48.16 / 39.35`) | Holds. 42,478,688 / 50,498,614 / 41,266,251 B with 1,516 / 1,425 / 1,067 cases. RUNNERS' "≤ 45 MiB" is wrong (M-24). | `work/lead/counts/count_claims_d27.json` |
| Inventory | Holds. 4,008 security cases (core 3,085, artifact-notarization 342, federated-screening 167, bearer-sessions 159, service-migration 149, webauthn-fido2 106), 2,869 REFUSE, 43 runners, 90 matrix cases / 15 runners / 90 codes, 39 object types, 123 `SL-*` rules, 10 registries, 15 + 2 schemas, 75 `.md` | same |
| `floor.json` monotonic vs draft.26 | Holds. 12 fields up, 0 down, the rest unchanged (e.g. `min_security_cases` 3998→4008, vectors-only `ref.all` 29.5→29.8). | `work/lead/` |
| `floor.json` fails closed (duplicate keys, unknown nested/top-level keys, `[]`) in **both** tools | Holds. 10/10 malformed variants (dup-top, dup-nested, unknown-top, unknown vo-mode, unknown adapter-op, unknown vo-target, `[]`, `{}`, empty suites) give rc=1 in `mutation_audit.py` **and** `speclint.py`; the control gives rc=0. A lowered floor is accepted (L-21). | `work/lead/floor-probes/floor_probes_d27.out` |
| Full AST mutation 6,347/6,347 | Holds (CI). PR CI run `48725533231` at `bff3788`: verifier 1735+1076+575+1378 = 4,764; ref 570+194+353+273 = 1,390; adapter 39+71+83 = 193; all `semantic_fail`, with 0 exceptions or timeouts. A local full run was not repeated (the host was saturated by a twin 12-worker audit). | `work/lead/ci/run-48725533231/job-*.log` |
| Portable vectors-only: verifier 4,048/4,764 = 84.97% with 0 exceptions | Holds (CI split). Boundary 517/575, logic 1,177/1,378, wrong-code 963/1,076, refusal-return 1,391/1,735; aggregate gate `OK … 84.97% … >= 84.50%, exc=0, timeout=0`. **Unified == split:** a local unified `--mode all` run over the 14 functions draft.27 changed (915 sites) matches CI split site-by-site (812 killed / 103 survived, 0 disagreements, 0 exceptions). | `work/lead/mutation/` |
| Ref vectors-only 426/1,390 = 30.65% ≥ 29.8% | Holds (CI), with **42 exceptions** (not counted as kills under `--strict-semantic`; the release claims 0 exceptions only for the verifier) | job log `149782006337` |
| Honest-coverage probe | Of the 359 verifier lines draft.27 changed, only 19 lie on mutation sites, and 4 of those survive the portable oracle (M-2, M-7). | `work/lead/vo-survivors/vo_survivors_vs_d27_diff.out` |
| `nc_rpc_adapter.py --self-test` | Holds. PASS on 3.11 and 3.12. | `work/lead/selftests/nca_py31*.log` |
| `seallink_ref.py --self-test` | Holds. PASS on 3.11 and 3.12. | `ref_py31*.log` |
| `run_traces_regtest.py --self-check` | Holds. PASS on 3.11 and 3.12 (`… SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified`). | `traces_py31*.log` |
| Traces evidence, recomputed independently without `tools/` | Holds. `SHA256SUMS` 2/2. `artifact_sha256` 21/21 and `artifact_content_sha256` 21/21 match the tag, so the evidence was produced with the tagged tools. 19/19 action bytes (`0x01`–`0x14` without `0x06`): txid recomputed from raw bytes, `SLNK`+action push, version `0x01`, `value 0`, confirmed. Action counts sum to 82. `op_nop_raw_tx_hex` txid matches. 111 live verdicts (5/10/13/3/10/9/15/21/25) + 4 offline. `final_tip_height 1375`, `1448.12 s`, Namecoin `/Satoshi:28.0.0/`. | `work/lead/traces/check_traces_evidence_d27.json` |
| Bundle determinism | Holds. `build_bundle.py` on 3.11 and 3.12 gives `seallink-spec-v1.0.0-draft.27.md` **1,845,140 B**, `a2f8bd668b296160966b884fe43bd29bd5b9a345c6afba803da5430738208986`, and `--check` passes. The site build gives 146 files with py3.11 == py3.12, HTML `8f33ec8dad0f58aa5add00e360c35f0d49931f4c02577dc16061ba1f2f0e0007`, 17 schemas, and max file 3.88 MB. | `work/lead/bundle/` |

### 2.3 Scope 3: rc1 → v1.0.0 promotion dry-run and gate

| Claim | Result |
|---|---|
| `verify_rc1_gate.py --self-test` on 3.11 and 3.12 | PASS (3.03 s and 2.95 s): 68 asserts and 24 negative-control blocks, all tripped. The **6 `D27-FIX-01` controls** are present (`:2161,2168,2171,2179,2211,2215`), but they test speclint and verifier invariants, not gate logic (E-02/M-22). |
| Synthetic `v1.0.0-rc1 → v1.0.0` end to end, no shortcuts (the verbatim `release.yml` `rc1_gate` `run:` blocks against a local bare `origin.git`) | **PASS.** rc1 `d530321` (tag object `16a75db2…`), then final `dfcf29c` (`d07d8069…`). Content digest `06487fc2c8a7903e…` is identical across the promotion; tree digest `c0371325…` → `17c7d8fc…`. Gate output: `OK: Non-draft RC/Final gate passed for v1.0.0-rc1 (cases=4584, ndjson=78f0418ba5b0d1ef…, go=go@test.invalid, rust=rust@test.invalid)` and the same for `v1.0.0` with RC selected and verified. |
| Scenario sweep | **289 scenarios:** 267 fail closed as the contract requires, 16 are contract-silent, and **6 are accepted when they must fail** (E-01 ×4, E-03, E-04). |
| Fail-closed confirmed (each for the right reason) | `D26-FORK-7` 0/11 and 10/11 vs 11/11 `dual-impl` (rc and final); `160000` gitlink and `120000` symlink anywhere; `$ref` count 0 and partial normalization; the `refs/tags/origin/main` shadow tag (release and deploy); `ssh-rsa`; Ed25519 y ≥ p, identity, all 7 small-order points and torsion aliases of order 2, 4 and 8; `sk-ssh-ed25519` and `sk-ecdsa` aliases with valid forged sk signatures; CR/VT/FF/FS/GS/RS/US/NBSP/NEL/U+2028/BOM; comma-separated principals; `namespaces=` and quoting decoys; same principal or key for go and rust; overlap with `ALLOWED_SIGNERS`; every attestation-field mismatch; every whole-tree `--promoted-from` allowlist class (vectors, floor, tools `.py`/requirements/`.so`/`.pth`/package shadow, decisions, `.github`, `ALLOWED_SIGNERS`, implementer-signers, traces, rename, mode change, non-label prose, GUIDE-01); duplicate RC numbers; `rc.10` vs `rc9`; omitted `--promoted-from` |
| Workflows | Holds. Trusted gate, linter, signers and requirements are staged from `refs/seallink/trusted-main` before tag verification. Tag signature, embedded name and main ancestry are checked before checkout. Tag code runs only after the gate (`needs: rc1_gate`). All 5 third-party actions are SHA-pinned to their tags' commits and run on `node24`. |
| Repo settings (read-only `gh api`) | The tag ruleset covers `~ALL` with creation, update, deletion, signatures and linear history. The main ruleset requires PRs (**0 approvals**), signatures and status checks. The `production` environment allows only `v*` tags and requires one named reviewer (admins can bypass). |

### 2.4 Live supply-chain and site parity

See §5. The immutable GitHub Release (published 18:16:24Z) matches the local deterministic builds byte-for-byte (`.md` `a2f8bd66…` / 1,845,140 B; `.html` `8f33ec8d…` / 2,514,862 B). The live seallink.org deploy (18:33:57Z) serves all 42 release-directory files byte-identical to the local build, with 0 edge injection (3 `.html` paths go through one Pages `308`). All 17 schemas are live and identical. Six HTTP clients get 200 and identical bytes. Historical archives match their Release assets 24/24; draft.17 has no Release (L-25).

---

## 3. Independent triangulation

| Source | Result |
|---|---|
| Official **draft.27 Go** clean-room `audit/draft27-cleanroom-go` @ `acc6f25` (impl `1192634`) | 4,584/4,584. Its `out.ndjson` is byte-identical to the local reference, and its digests equal §2.1. It records one non-blocking clarification (L-22). Its attestation metadata uses `repo_commit = 1192634…` (L-20). |
| Draft.26 Go `fa94aef` / Rust `56393ad`, rebuilt on draft.27 vectors (only version pins, row counts and embedded contract files changed; patches in `work/lead/peers/`) | Go 4,574 and Rust 4,577 of 4,584. The 10-row union is 8 intended D27 semantic changes plus 2 Go-only defects (SPEC-06 §5 item 2 lists `GRANT_CHILD_WIDER` among "propagate verbatim" codes). This confirms the 44 rewritten S3 fixtures and the D27-FIX-02 repairs introduce no new disputes. |
| Draft.27 **Rust** clean-room | Not yet published at the time of writing; the dual-impl gate stays open. |
| Parallel red teams (`audit/draft27-cold-redteam@eaf941c`, `…-docs-4076d91@d36e896`, `…-c8904e@7204cfc`) | Both completed reports say HOLD for insufficient assurance, with no confirmed findings; c8904e has committed hypotheses only. None contradicts the findings above. The red-team "O1" check (SBUG-013 published rows) used only pinned rows, so it does not reach H-3. |

The draft.27 Go 100% result does not clear BLK-1..3 or H-10/H-11. A peer that iterates against the published expectations converges on whichever of two contradictory readings the vectors encode. The defect is that the corpus also contains the other reading, as a normative registry entry, table row or schema description. A conforming implementation built from those parts fails the row.

---

## 4. `rc1 → v1.0.0` promotion dry-run proof

Harness: `work/E-rc1-gate/rc1_gate_dryrun27.py` (`setup`, `e2e`, `sweep`), with throwaway repositories in `/home/agent/seallink-spec-d27-cold-ced2a8-env/rc1-dryrun/run/` and state in `state.json`. Nothing was pushed outside the local bare `origin.git`.

1. **Base.** `bff3788` → `c1f7398` adds a synthetic release key to `ALLOWED_SIGNERS` and `conformance/implementer-signers`, with go `SHA256:fvxRJjYOh2ooEyeWxSkqDFwwNEvomF2EHhr+HQIZPcE` and rust `SHA256:KYm/uA5qyRsggxOKIX9ULCslpGu+3lTWsSIp9WNBhNQ`.
2. **`v1.0.0-rc1` (`d530321`).**
   - The tree has 11/11 `dual-impl` headers and labels `1.0.0-rc1`.
   - Digests: tree `c0371325909edd893080e4584b2e2b70818abe8b9a949609326b16d290a9e21f`, content `06487fc2c8a7903e1506a1cead611cc6bc26de37bb15e21d25d3810af08deb39`, vectors `9a9ddc78…` (unchanged), NDJSON `78f0418b…`/4584.
   - Go and Rust each signed their payload with `ssh-keygen -Y sign -n seallink-rc-attestation-v1`.
   - Workflow result (425 s): `Good "git" signature`, then speclint full and `--vectors-only` `PASS: 0 errors` with `cmp` equal, then **`OK: Non-draft RC/Final gate passed for v1.0.0-rc1`**.
3. **`v1.0.0` (`dfcf29c`).**
   - The promotion changes labels only. Tree digest `17c7d8fcaf4730cafd1b2f52d09c42e19ac9901af2e4160816bae1a83bee02a1`; content digest **identical** (`06487fc2…`).
   - Fresh v1.0.0 attestations were made.
   - Workflow result (398 s): numeric RC selection picked `v1.0.0-rc1`, its tag was verified, and the `--promoted-from` worktree was built at `d530321`, then **`OK: Non-draft RC/Final gate passed for v1.0.0`**.
4. **Post-gate steps.** The tag's own gate self-test, `run_traces_regtest.py --self-check` and `sha256sum -c` all PASS on both trees. The direct gate passes under Python 3.11 and 3.12, the `deploy-site.yml` gate steps pass, and rc9 + rc.10 histories select rc.10.
5. **Negative triple-check.** 267/289 scenarios fail closed for the right reason, and the lead re-ran 11 of the critical normalization/promotion scenarios. The holes are E-01 (H-9), E-03 (L-14) and E-04 (L-15).

---

## 5. Live supply-chain and site parity (`seallink.org` vs immutable Release)

Harness: `work/lead/live/live_parity_d27.py` (output in `live_parity_d27.json`) and `multi_client_probe_d27.sh`.

| Check | Result |
|---|---|
| GitHub Release `v1.0.0-draft.27` | **Published 2026-12-11T18:16:24Z**, `immutable: true`, `prerelease: true`, target `bff37882bcfdc0c13a3f72920d9c4699480a575b` |
| `.md` asset vs local deterministic build (py3.11 == py3.12) | **Byte-identical:** 1,845,140 B, `a2f8bd668b296160966b884fe43bd29bd5b9a345c6afba803da5430738208986`. The `.md.sha256` asset agrees, and so does GitHub's server-side `digest` field. |
| `.html` asset vs local build | **Byte-identical:** 2,514,862 B, `8f33ec8dad0f58aa5add00e360c35f0d49931f4c02577dc16061ba1f2f0e0007`. The `.sha256` asset and `digest` agree. (Its §4.1 rendering defect is M-25.) |
| Historical archive (draft.2–draft.26) | **24/24** drafts that have a GitHub Release serve a live `/releases/<tag>/seallink-spec-<tag>.md` byte-identical to the Release asset's recorded SHA-256. `v1.0.0-draft.17` has **no GitHub Release**. The site serves a bundle re-rendered by the current builder from `git archive` (`30e81a23…`, self-consistent `.sha256`), which differs from the draft.17-era builder's own output (`c7378991…`), so no signed asset backs it (L-25). 6 of the 25 historical releases are `immutable: true` (the setting postdates the older drafts). |
| Live `https://seallink.org/` for draft.27 | **Deployed.** Release run `48813133797` finished `success` at 2026-12-11T18:33:57Z, after the `production` reviewer approved the Cloudflare job. Checked at 18:35Z (`live_parity_d27_deployed.json`). |
| Live release directory vs local deterministic build | **42/42 files byte-identical.** 39 are served directly. The 3 `.html` paths (`seallink-spec-v1.0.0-draft.27.html`, `index.html`, `schemas/index.html`) answer with exactly one Cloudflare Pages "pretty URL" `308` to the extension-less path, and the body served there is byte-identical. The live `.md` (`content-type: text/markdown`, `cache-control: public, max-age=31536000, immutable`) and the live `.html` hash to exactly the Release assets (`a2f8bd66…`, `8f33ec8d…`). **Zero edge injection:** no `cdn-cgi`, beacon, Rocket-Loader or email-obfuscation bytes. |
| 17 live schemas under `/releases/v1.0.0-draft.27/` | **17/17** HTTP 200 and byte-identical to the tagged `schemas/*.schema.json` and `conformance/schemas/*.schema.json` |
| HTTP 200 across clients | **6 clients × 4 URLs** (`/`, the `.md`, the `.html`, `schemas/common.schema.json`): `curl`, `curl` with a Chrome 141 UA, Node 22 `fetch`, Python `requests` 2.34.2, Go `net/http`, Rust `reqwest` 0.12 (rustls). All return 200 with identical SHA-256 per URL (`050ddd43…`, `a2f8bd66…`, `8f33ec8d…`, `29d1e3cd…` = the repo file). There is no bot challenge. (`multi_client_probe_d27.out`) |
| Live index | HTTP 200; draft.27 is the current release (49 mentions) |

**L-25 (LOW, added after publication):** the site's archive for `v1.0.0-draft.17` is not backed by any signed GitHub Release asset. `deploy-site.yml:209-219` downloads assets only for tags that have a Release; `build_site.py:851-860` falls back to re-rendering from `git archive` with the current builder. The site footer advises byte-exact verification against "the signed GitHub Release asset", which does not exist for this tag. Fix: publish a release for draft.17, or label re-rendered archives as such.

---

## 6. Scorecard

| Component | Rating | Driver |
|---|---|---|
| SPEC-00 architecture | Minor Issue | M-27 (errata vs promotion allowlist); SL-ARCH-002 exception missing (BLK-2) |
| SPEC-01 wire/crypto + constraint algebra | **Needs Fix** | BLK-1 (registry), H-2 |
| SPEC-02 ledger/names | **Needs Fix** | BLK-2 (§6.2 table/:317), BLK-3 (:68 vs RUNNERS), H-1 (:138) |
| SPEC-03 identity/custody | Minor Issue | M-15, L-9 |
| SPEC-04 origin/guardianship | **Needs Fix** | H-3, H-6, H-7, M-9, M-14 |
| SPEC-05 contracts/credentials/logs | Minor Issue | M-7, M-18, M-21, M-29, L-5, L-10 |
| SPEC-06 grants/delegation/sessions/journal | **Needs Fix** | BLK-2, H-4, H-8, H-10, M-1, M-2, M-6, M-10, M-11, M-20 |
| SPEC-07 services | Minor Issue | H-11 (migration hint W rule) |
| PROFILE-mail / agent / artifact | **Needs Fix** | H-1, H-8, M-17, M-23 |
| Registries (10) | **Needs Fix** | BLK-1 (`constraints.json`), BLK-2 (`refusal-codes.json`) |
| Schemas (15 + 2) | Minor Issue | M-10, L-3, L-4, L-12 |
| `vectors/RUNNERS.md` | **Needs Fix** | BLK-3, H-5, M-24, L-11, L-13 |
| Vectors (11 suites) | Minor Issue | H-10, H-11 (fixture coherence), M-5, M-7, M-8, M-16, M-19 coverage |
| NDJSON / digests / determinism | Verified Clean | §2.1, §2.2 |
| speclint (6 invariants, floors) | Minor Issue | M-3, L-21 |
| Mutation audit | Verified Clean (claims reproduce) / Minor Issue (coverage honesty) | M-2, M-7 |
| `nc_rpc_adapter`, traces-regtest, p2a | Verified Clean | §2.2 |
| `verify_rc1_gate.py` + workflows | **Needs Fix** | H-9, M-22, L-14..L-16, L-23 |
| ADRs / docs / release metadata | Minor Issue | M-25, M-26, M-28, L-17..L-19 |
| GitHub Release assets | Verified Clean | §5 (immutable, byte-identical to local builds) |
| Live seallink.org draft.27 | Verified Clean | §5 (42/42 byte-identical, 17/17 schemas, 6 clients); archive L-25 |

---

## 7. Lead calibration notes

- **A-01 and A-03: BLOCKER → HIGH (H-10, H-11).** The rows' verdicts rest on under-specified rules plus physically incoherent fixtures, not on an explicit contradiction, and three independent implementations reproduce them (the draft.26 Rust report cites SPEC-06:189-192 for S3:329). The fixes are still mandatory: make the fixture coherent and state the rule.
- **D2-02: HIGH → MEDIUM (M-17).** Only the refusal code differs; both paths refuse with zero writes. The rule applied consistently: HIGH when the verdict, active binding or journal writes change; MEDIUM when only the code differs. That rule also keeps C-02, C-05, D1-03, D1-07 and D1-10 at MEDIUM.
- **D2-01 stays HIGH, not BLOCKER (H-8).** SPEC-06:75 explicitly says "re-invoking while `uncertain` returns `UNCERTAIN`", and the profiles' "terminal settlement" can be read as excluding `uncertain`. It is an ambiguity, not a contradiction.
- **BLK-1, BLK-2 and BLK-3 kept as BLOCKER.** Each is an explicit statement in a normative file (an SSOT registry rule, an exclusivity sentence, a "strictly" precedence rule) that yields a different result for a pinned row. `SL-ARCH-010` defines that as a defective release, whatever the peers chose.
- **Merged:** A-08 into M-24 (F-03); D2-07 and D2-08 into M-29; the lead's vo-survivor data into M-2 and M-7.
- **Not counted as a finding:** rebuilt on draft.27 inputs, the draft.26 Go runner disagrees with the reference on 2 rows (`d19-mc6-bs-depth{1,2…}-r85-pool-exceeds-cap-refuse`). Text, Rust and reference agree there, because SPEC-06 §5 item 2 lists `GRANT_CHILD_WIDER` among the "propagate verbatim" codes. That is a peer defect, which the draft.27 Go peer no longer has.

---

## 8. Readiness decision and mandatory fix list

**Unit 1 Core CLOSED? No (HOLD). Open Unit 2 `sl-pqc`/`rolling_owner`? Not on this tag.**

Mandatory before re-qualification (draft.28 or rc1 candidate):
1. **BLK-1:** add a type-aware `narrowing_rule` to `registry/constraints.json` for `prefix` and `suffix`, plus a speclint check that runs registry rules against the predicate rows.
2. **BLK-2:** update SPEC-02 §6.2 (:314/:315/:317), `refusal-codes.json` (`SEAL_SPENT`, `INVOKE_REPLAY`), SL-ARCH-002 and `invocation.schema.json:882` for FORK-1's non-closing boundary case.
3. **BLK-3:** state one OP_RETURN extraction rule (merge, as implemented) in SPEC-02:68, RUNNERS.md:133 and `chainview.schema.json:225,238`.
4. **H-1..H-11:**
   - Nostr disjointness scope (SPEC-02:138, PROFILE-artifact:71, ADR-017).
   - Local-action arg-type enforcement (validate local `args_schema` in `verify_invocation`, and define "schema-typed").
   - SBUG-013 closure precedence over a visible halt spend.
   - Non-clearing recovery `max()`.
   - The four stale RUNNERS order rows.
   - FORK-5 `B_1` scope and SPEC-02:39.
   - `NameStr` on the `0x0c` fallback path.
   - The "terminal" settlement wording.
   - One-to-one §4.1 normalization: reject literal placeholders, and require `final_raw == relabel(rc_raw)`.
   - S3:329 and S3:959 fixtures made coherent, with the rule stated.
5. **One pinned portable row per fix**, so that the 4 surviving mutants on D27-changed lines and the unpinned D27-FIX-01 guards (M-2) become detectable. Keep the targeted-pack spirit: about 20–25 rows.
6. **Re-run Go and Rust clean-room re-qualification** on the fixed tag (the draft.27 Rust result is still outstanding), then fix the Release notes' parity wording (M-26).

The Python core, the evidence pipeline and the promotion machinery are in very good shape. Every BLOCKER is a missed propagation of a ratified fork into a sibling normative file. A dedicated draft.28 doc and registry pass, with one regression row per item, should clear Section 1.1 without behavioural code changes, except H-2, H-3, H-4, H-6, H-7 and H-9, which need small code changes in the verifier or the gate.

---

## 9. Reproduction and artifact index

```sh
# environment (any Python 3.11/3.12 with hash-pinned deps)
python3 -m venv v && v/bin/pip install --require-hashes -r tools/requirements-ci.txt
# lead evidence (from repo root of a checkout at bff3788)
PYTHONHASHSEED=1  v/bin/python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson full.ndjson
PYTHONHASHSEED=42 v/bin/python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson vo.ndjson
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/lead/digests/digests_from_text_d27.py . v1.0.0-draft.27
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/lead/traces/check_traces_evidence_d27.py . v1.0.0-draft.27
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/lead/ndjson/check_ndjson_vs_vectors_d27.py . full.ndjson
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/lead/floor-probes/probe_floor_json_d27.py --src . --work /tmp/fp --py v/bin/python
# slice PoCs (each prints RESULT: CONFIRMED / REFUTED)
bash audit-artifacts/draft27-cold-pre-rc1/work/B-argtypes/run_all.sh
bash audit-artifacts/draft27-cold-pre-rc1/work/C-behavioral/run_all_pocs.sh
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/D-prose-forks/D1/run_all_pocs.py
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/D-prose-forks/D2/run_all_d2_pocs.py
bash audit-artifacts/draft27-cold-pre-rc1/work/F-docs/run_all.sh
v/bin/python -I audit-artifacts/draft27-cold-pre-rc1/work/E-rc1-gate/rc1_gate_dryrun27.py setup && … e2e && … sweep
```

Slice PoCs default to the auditor's worktree paths. Set `SEALLINK_WT=<checkout at bff3788>` where supported, or edit the `WT`/`ROOT` constant at the top of each script.

| Path | Content |
|---|---|
| `work/lead/` | NDJSON logs and hashes, digests-from-text, traces evidence, floor probes, counts, CI logs and artifacts (`ci/run-48725533231/`), vo-survivor diff, unified-vs-split mutation comparison, peer triangulation (patches and row diffs), bundle/site hashes, live-parity harness, ops (rulesets, environments) |
| `work/A-coherence/` | Independent 6-invariant + RUNNERS §2.3 checker, negative controls, A-01..A-08 PoCs, `FINDINGS.txt` |
| `work/B-argtypes/` | Blind prose algebra, schema-closure audit, B-01..B-07 PoCs, `FINDINGS.txt` |
| `work/C-behavioral/` | 12 PoCs (SBUG-004/010/013/021/028, FIX-01), `FINDINGS.txt`, `RUN-OUTPUT.txt` |
| `work/D-prose-forks/D1/` | FORK-1/FORK-5/FIX-05 PoCs, `run_all_pocs.log`, `SLICE-FINAL-REPORT.txt` |
| `work/D-prose-forks/D2/` | FIX-06/07/08 PoCs (22), `FINDINGS.txt` |
| `work/E-rc1-gate/` | rc1 dry-run + 289-scenario sweep harness, `results/`, `logs/`, `SLICE-FINAL-REPORT.txt` |
| `work/F-docs/` | Header/link/§-ref/count/example checkers, F-01..F-10 scripts, `FINDINGS.txt` |
