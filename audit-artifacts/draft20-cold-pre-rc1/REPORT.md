# SealLink `v1.0.0-draft.20`: cold pre-`rc1` readiness review

- **Question:** can `v1.0.0-rc1` be frozen as tagged, i.e. is the normative corpus coherent and implementable without `tools/*.py`, does it hold up empirically, and is the release machinery sound?
- **Answer: NO-GO for freezing `v1.0.0-rc1`.** 8 BLOCKER, 16 HIGH, 33 MEDIUM, 20 LOW. Every BLOCKER and HIGH has a runnable PoC that I re-ran on the tag; every MEDIUM and LOW has a PoC or a mechanical check (§4–§5).
- **Target:**
  - tag `v1.0.0-draft.20` (object `1d191db5…`), commit `e28f381ac290cb6ac3a0d2368449585fa0393f85`, tree `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64`; both match the brief;
  - tag signature good: ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs` from `ALLOWED_SIGNERS`;
  - live endpoints `https://seallink.org/` and the GitHub Release `v1.0.0-draft.20` checked 2026-12-04 ~17:40 UTC.
- **Delivery:**
  - Branch `audit/draft20-cold-pre-rc1-4ada8464`. The requested name `audit/draft20-cold-pre-rc1` already existed on `origin` (another session's delivery branch), so I used a suffixed branch rather than write to someone else's.
  - Everything is under `audit-artifacts/draft20-cold-pre-rc1/`; no tracked file outside it was modified.
- **Layout:**
  - `REPORT.md` (this file);
  - `work/<slice>/FINDINGS.md` + `poc_*.py`: full write-ups and PoCs for 11 review slices;
  - `work/lead/`: my PoCs, the rc1 dry-run harness and the checks;
  - `work/regression-d19/`: four draft.19 PoCs that still reproduce, with a README on which sub-items remain open;
  - `run_all_pocs.py`;
  - `logs/`: baselines, live HTTP, GitHub state, regtest re-run, mutation audits, dry-run, PoC run.
- **Date:** 2026-12-04.

---

## 0. Executive summary

**What holds:**
- Everything the project publishes reproduces bit for bit:
  - `speclint` reports 0 errors in both modes;
  - the 2857-row NDJSON digest `82ca338f…5c87` is identical in both modes;
  - vectors are deterministic across two hash seeds;
  - the bundle digests equal the GitHub assets and seallink.org;
  - the regtest evidence reproduces: 21/21 artifact pins, 19/19 provenance transactions parsed with my own parser, and an independent live two-node nc28.0 re-run gives 209/209 verdict leaves identical;
  - every published mutation-audit number I re-ran matches exactly.
- **The rc1 release gate is now mechanically sound.**
  - It is cycle-free: adding the manifest leaves `normative_tree_sha256` unchanged.
  - Both `v1.0.0-rc1` and `v1.0.0-rc.1` are gated.
  - It fails closed on every single-input corruption I tried: 24/24 scenarios through the tagged `release.yml` and `deploy-site.yml` (§6).
- **The live site matches the GitHub Release:**
  - draft.20 and draft.19 bundles are byte-identical to the GitHub Release assets;
  - draft.19 `.md` = `fbd4d8a0…a4aed`, as in the brief;
  - no CDN HTML injection;
  - all 16 schema endpoints are correct for both releases.
- **Draft.19 regression:** draft.20 fixed 7 of my 9 draft.19 blockers outright and 2 partly; of 18 HIGHs, 8 are fixed, 9 partly fixed and 1 is open (§9).
- **Wire feasibility at the maxima** mostly holds:
  - 32-of-32 envelopes fit 16 KB with 3.2 KB to spare;
  - 8 × 32 ward envelopes fit 128 KB with ~55 KB to spare;
  - the `0x0c` and `0x13` frames are 78 B and 82 B.

**What blocks the freeze.** Each item below changes wire caps, schemas, vector expectations, verdicts on confirmed history, or the NDJSON digest itself:

| | Blocker | Who / cost |
| --- | --- | --- |
| B-1 | After the owner's **prescribed** back-dated `0x0b(role)` compromise response, **any third party** closes the honest `0x14` log for good (`LOG_COMPROMISED`, including pre-`h_c` items the spec says survive) | anyone, from public data |
| B-2 | Consensus-valid Namecoin name scripts (DROP/NOP runs, non-minimal pushes) are outside SealLink's "exact" grammar. The spec contradicts itself and the reference turns them into history truncation. Result: **three Tier-1 verdicts for one chain**, a seller can **permanently brick the buyer's name**, and the hostile `B_1` holder can **block `0x0c` recovery forever** with one tx (live nc28.0) | the name's current key holder, one standard tx |
| B-3 | An **unconsented `0x13`** naming a "truncated" registration fails closed **before** the consent check: a one-transaction **origin kill-switch** for a `P_1` thief (draft.19 B-8(c); contradicts ADR-021) | thief of the hot key, one tx |
| B-4 | A `single_use` root grant with `delegate` (schema-legal) **executes twice** across a 1-block reorg through two children. The D20-FIX-13 guard and the journal track the leaf only, and the closed journal schema cannot record the root | root grantee + a 1-block reorg |
| B-5 | **Withholding the optional majority opening** makes every verifier certify a rogue disposer+arbiter recovery that the adult had **already cancelled** (residual of draft.19 H-10) | colluding disposer + arbiter |
| B-6 | Tier-2 closed-schema caps (800000-hex tx/coinbase, parent `coinbase_branch ≤ 32`) are **relay policy, not consensus**. nc28.0 mined blocks that no schema-valid page can carry, so one merge-miner can make a name, or all earlier names, **permanently unprovable** to Tier-2 | any merge-miner, ~free |
| B-7 | The `seallink-log-fraud/1` byte cap carries only **18 of the 64** predecessor hops SPEC-05 promises (at the 32-of-32 policies draft.20 sized these roles for). An operator can hand over its way past provable fraud | the log operator, 1 tx per hop |
| B-8 | The **rc1 conformance contract**: the canonical NDJSON cannot be reproduced from `vectors/RUNNERS.md`. A literal reading gets 240/2857 rows wrong, the RUNNERS §7.2 `id` rule contradicts the closed schema, and 18 rows report `ok=true` with a code the vector does not expect | blocks honest Go/Rust teams |

None needs a consensus change, and most are a few sentences or a schema clause plus vectors (§11). Three of the HIGHs are release integrity:
- the published vectors still pin **no Merkle-root comparison** (H-1);
- the Go/Rust gate verifies a **self-declaration** (H-2);
- the signed-tag trust root (`ALLOWED_SIGNERS` on an **unprotected `main`**) is writable by anyone with push access (H-3). My dry-run cut a gate-passing rc1 with a stand-in key.

## 1. Findings at a glance

| ID | Sev | Area | Finding | Slice report |
| --- | --- | --- | --- | --- |
| B-1 | BLOCKER | logs | Third-party permanent log closure after the owner's prescribed back-dated `0x0b(role)` | logs LOGS-01 |
| B-2 | BLOCKER | names / custody | Consensus-valid name scripts outside the "exact" grammar: Tier-1 split, buyer-name bricking, recovery deadlock | ledger LEDGER-03, custody CUSTODY-01 |
| B-3 | BLOCKER | custody | Unconsented `0x13` + truncated registration = permanent origin kill-switch | custody CUSTODY-02 |
| B-4 | BLOCKER | grants | `single_use` root with `delegate` double-executes across a 1-block reorg | grants GRANTS-01 |
| B-5 | BLOCKER | guardianship | Withheld majority opening flips the autonomous binding to a cancelled rogue recovery | guardianship GUARD-01 |
| B-6 | BLOCKER | Tier-2 | Tier-2 caps below consensus; miner-induced permanent unprovability | ledger LEDGER-01 |
| B-7 | BLOCKER | logs / wire | `log-fraud/1` cap carries 18 of the 64 promised predecessor hops | wire WIRE-01 |
| B-8 | BLOCKER | conformance | Canonical NDJSON not reproducible from RUNNERS.md; 18 rows contradict the vectors | runners RUNNERS-01/02, vectors-physical VP-04, wire WIRE-02 |
| H-1 | HIGH | conformance | No vector pins a Tier-2 Merkle-root comparison (draft.20 "pins" masked by the depth rule) | lead |
| H-2 | HIGH | release | rc1 Go+Rust gate accepts a self-attested manifest; NDJSON not bound to vectors | lead |
| H-3 | HIGH | supply chain | Tag-gate trust root on unprotected `main`; 0 rulesets, environments; mutable releases | lead |
| H-4 | HIGH | custody | `aborted_rec_invalid` / initial binding depend on later updates (retroactive promotion) | custody CUSTODY-03 |
| H-5 | HIGH | adapter | 64 ignored `0x13` self-updates on a tracked lineage → every cold view `CHAIN_UNHEALTHY` | custody CUSTODY-04 |
| H-6 | HIGH | Tier-2 | Inert updates (non-UTF-8 value, P2PKH hop) brick Tier-2 forever while Tier-1 admits | ledger LEDGER-02 |
| H-7 | HIGH | contracts | Framework / grant-anchored assent freshness: prose vs reference; depth 2 unspecified | contracts CONTRACTS-03 |
| H-8 | HIGH | identity | Junk `device_proof` bypasses `MANIFEST_ROLLBACK` on root-rotate / ward statements | identity IDENTITY-03 |
| H-9 | HIGH | services | Migration watermark compares unrelated source journals | identity IDENTITY-04 |
| H-10 | HIGH | identity | Own-host control plane: vector vs prose, undocumented key, optional pairing, field drift | identity IDENTITY-05 |
| H-11 | HIGH | conformance | 8 vectors pin refusal codes the prose rules out | identity IDENTITY-01 |
| H-12 | HIGH | conformance | Documented runner defaults contradict 12 vectors | runners RUNNERS-04, ledger LEDGER-05 |
| H-13 | HIGH | conformance | 104 verdicts depend on opaque `JournalSeed` formats | runners RUNNERS-05 |
| H-14 | HIGH | vectors | 5 positive vectors decided by un-mineable transactions | vectors-physical VP-01 |
| H-15 | HIGH | vectors | 101 positive vectors' self-funded flag contradicts the tx (47 verdicts depend) | vectors-physical VP-02 |
| H-16 | HIGH | tooling | Physical-Consistency Gate false assurance (139 impossible positives, waiver, 35/53 mutants) | vectors-physical VP-03 |
| M-1 … M-33 | MEDIUM | — | §4: mutation-claim scope, unpinned MUSTs, order tables, ABI semantics, log design gaps, ADR contradictions, maturity boundaries | various |
| L-1 … L-20 | LOW | — | §5: site and tooling polish, editorial drift, overstated claims | various |

## 2. BLOCKER findings

Every blocker below was reproduced by me on the tag with the cited PoC; the PoC tail is quoted. I also re-read the cited prose and code for each. "Slice" names the `work/<slice>/FINDINGS.md` that has the full write-up.

### B-1 — After the owner's own prescribed compromise response, any third party can permanently close an honest `0x14` log

- **The prescribed response.** When a role key leaks, SPEC-05 tells the owner to publish an owner-authored `0x0b(role)` break with a back-dated `h_c` (`reg_h <= h_c <= inclusion_height`) (`spec/SPEC-05-contracts-and-credentials.md:104`).
- **The promise.** Such a break "applies **strictly to issued objects and SMT state records** … anchored at `h_anchor >= h_c` (surviving at `h_anchor < h_c`), and **NEVER retroactively kills the `0x14` checkpoint spine**" (`:109`).
- **What breaks it.** Mode-3 fraud treats `CRED_ISSUER_CLOSED` on `rec_b` as a *conclusive* signature failure (`:210`, `:212`(iii)). The reference evaluates it against today's name history, which includes breaks confirmed after the checkpoint (`tools/seallink_verifier.py:10482-10492`, `:10776-10806`). So every honest revocation the operator signed with the leaked key inside the compromise window becomes "proven fraud".
- **The outcome.** A verified fraud proof records a durable `LOG_COMPROMISED` closure that "unconditionally block[s] **100%** of acts, releases, and credentials" (`:220`), including the pre-`h_c` items `:109` promises survive.
- **Evidence.** PoC `work/logs/poc_role_0x0b_backdate_third_party_log_kill.py` (real `Tier1Verifier`):
  ```
  [2] … 0x0b(notary, K1, h_c=749250) confirmed @749500  old act B (h_anchor=749200 < h_c) -> ADMIT
  [3] same fraud proof after the break -> ADMIT  details={'fraud_proven': True, 'closure_cause': 'LOG_COMPROMISED', 'fraud_mode': 'illegal_reversion'}  new closures=1
  [4] old act B again … -> REFUSE LOG_COMPROMISED ; current head cp4 (signed by the NEW key K2) -> REFUSE LOG_COMPROMISED
  CONFIRMED
  ```
  Removing `CRED_ISSUER_CLOSED` from the conclusive set changes 0 of the 108 `log_fraud` vectors, so only prose pins this behaviour.
- **Who and cost.** Any third party, from public data, once the owner has followed the spec. The owner must choose between voiding the forgeries and losing the log.
- **Why pre-freeze.** Closures are durable, so verifiers that accepted such a proof would disagree forever with patched ones. The fix changes fraud-proof verdicts on confirmed-chain facts.
- **Fix.** In Mode 2c/3, count `rec_b`'s `0x0b` cutoff only against breaks confirmed at or before `h_b` (or `h_intro`). Keep the non-closing `CRED_ISSUER_CLOSED` refusal on the affected items. Add the two vectors in `work/logs/FINDINGS.md` LOGS-01. (Slice: logs.)

### B-2 — Consensus-valid Namecoin name scripts fall outside SealLink's "exact" grammar: three Tier-1 verdicts for one chain, permanent bricking of a buyer's name, and a one-transaction veto on `0x0c` recovery

- **The spec contradicts itself.**
  - A name output "MUST match one of the three exact prefix forms" (`spec/SPEC-02-ledger-and-names.md:123`, `:129`: `… OP_2DROP OP_DROP <spk>`), and adapters must match that grammar "**before** treating an output as a name output" (`:132`).
  - Yet "observed consensus-valid hostile scripts (`unsupported_script`) MUST remain present in `updates[]` with `history_truncated = false`" (`:133`, also `:69`).
  - And `:131` calls minimal pushes "`CNameScript` strictness".
  - Namecoin Core nc28.0's `CNameScript` actually accepts non-minimal pushes and any run of `OP_DROP`/`OP_2DROP`/`OP_NOP`.
- **The reference picks a third reading.** Its parser requires exactly `6d 75` (`tools/seallink_ref.py:2748`), and the adapter turns the parse failure into `history_truncated = true` (`tools/nc_rpc_adapter.py:1500`, `:1521-1551`). Under "zero truncation waivers" (`SPEC-04:214`), that refusal is permanent.
- **Evidence, live on nc28.0 regtest** (`-acceptnonstdtxn=0`; replayed from the committed fixtures):
  - `work/ledger/poc_observed_name_output_classification_split.py`. A transfer whose name script ends `OP_DROP OP_DROP OP_DROP <P2WPKH>` was mined at h=280 and spent normally at h=281:
    ```
    S3  reference adapter          tip 280/281/282 -> NAME_HISTORY_UNAVAILABLE x3 (forever)
        prose: unsupported_script  tip 280/281/282 -> CHAIN_SCRIPT_UNSUPPORTED, CHAIN_SCRIPT_UNSUPPORTED, ADMIT
        alt reading: key(D2)       tip 280/281/282 -> NAME_WRITER_UNVERIFIED, ADMIT, ADMIT
    CONFIRMED
    ```
  - `work/custody/poc_regress_b8a_state3_guardian_one_update.py`, published vector `d10-h6-…-still-locked-out-0x10`. With variants `756d`, `616d75` and `757575` on `B_1`, the valid matured `0x0c` recovery becomes `ORIGIN_STATUS_INCOMPLETE` at every later height. The same update recorded as a complete `unsupported_script` entry ADMITs.
  - `work/custody/poc_noncanonical_drop_blocks_recovery.py`. A poison landing up to the deadline − 1 blocks the recovery forever, ~7 months later included.
- **Who and cost.** One standard transaction by whoever holds the name key:
  - the seller just before a transfer, which bricks the buyer's registration;
  - the hostile `B_1` holder that `0x0c` recovery exists to defeat;
  - a locked-out State-3 guardian.

  This is the draft.19 B-8(a) property surviving through a new encoding.
- **Why pre-freeze.** Conformant Tier-1 verifiers already split on confirmed history, and any fix changes the normative `SPEC-02 §3.2` grammar and verdicts on confirmed chains. No vector pins any of this, because vectors take `ChainView` as given.
- **Fix.**
  - Specify the consensus `CNameScript` grammar: name op, pushes, any DROP/NOP run, then the trailing script.
  - Classify by the trailing script only.
  - Treat value defects (non-UTF-8, non-minimal, > 520 B) as inert or `NAME_VALUE_INVALID` on non-owner-authored updates, never as truncation.
  - Fix the adapter, and add adapter-level regtest traces for these encodings. (Slices: ledger LEDGER-03, custody CUSTODY-01.)

### B-3 — An unconsented `0x13` naming a "truncated" registration is a permanent origin kill-switch for the hot-key holder (draft.19 B-8(c), still open)

- **The ordering.** `SPEC-04:241` (§6.1 item 1) orders the `0x13` checks as: `B_1`-only checks first, then "missing `b2_reg` … or truncated `b2_reg` history MUST **fail closed**", and only then the inertness filter (`:245`). The filter includes the requirement that `tx13` spend exactly one qualifying `consent_utxo` from `b2_reg`.
- **The attack.** Whoever holds the active `B_1` key of an autonomous origin sends one `0x13` with **no** consent input naming any registration whose history the verifier sees as truncated. B-2 makes any registration "truncated" with one standard update, including one the attacker owns. The origin is `ORIGIN_STATUS_INCOMPLETE` from that block on, and the valid disposer + arbiter `0x0c` rescue never takes effect.
- **What ADR-021 says.** ADR-021 rejected the previous design because it "turned theft of hot `P_1` into a permanent origin kill-switch" (`decisions/ADR-021-…:23`), and it claims "zero stolen-`P_1` recovery deadlock" (`:42`).
- **Evidence.** `work/custody/poc_regress_b8bc_0x13_b2_poison_and_unconsented.py`, on vector `d11-0x13-0x0c-intercept-phase3-wins-no-burn` with the consent input removed:
  ```
  at_height 749599 (before the frame)  : ADMIT_AUTONOMOUS active=id/alice-v1
  at_height 749600 (frame block)       : REFUSE ORIGIN_STATUS_INCOMPLETE
  at_height 749764 (0x0c rescue maturity): REFUSE ORIGIN_STATUS_INCOMPLETE
  control: same unconsented frame, lineage complete: ADMIT_AUTONOMOUS active=id/alice-rec … recovery=['promoted']
  CONFIRMED
  ```
- **Who and cost.** One transaction by the thief of `P_1`. Unlike the designed `0x10` veto, it needs no further action and cannot be rescued. Exploitable today through B-2; after B-2 is fixed it remains a latent kill-switch for any other source of truncation.
- **Fix.** Evaluate the consent and delay-range filter before any `b2_reg` lineage-health test: an unconsented frame is inert regardless of `b2_reg`. Add a vector. (Slice: custody CUSTODY-02.)

### B-4 — A `single_use` root grant that carries `delegate` executes twice across a 1-block reorg, via two children

- **The prose.** `SPEC-06:146` (Step 5.6, `D20-FIX-13`) refuses `INVOKE_REPLAY` "if ANY grant in `proof_path` using `revocation.kind = "single_use"` already has an unsettled `reservation` under a **different** `invocation_id` (… preventing 1-block reorg double-execution!)".
- **The schema.** It forbids `single_use` only together with `executor_ref` and forbids `delegate` only with `window_only` or `executor_ref` (`schemas/grant.schema.json:405-425`). A delegating `single_use` root is therefore legal.
- **The reference keys every single-use guard on the leaf grant only:**
  - the Step 5.6 guard (`tools/seallink_verifier.py:13985-13989`);
  - the reservation's `grant_id` / `single_use` flags (`:14283`, `:14289-14291`);
  - `closes_grant_id = grant_id` (`:15454-15457`);
  - the `SINGLE_USE_CONSUMED` closure (`:1439-1447`).
- **The fix needs a schema change.** The closed reservation and settlement bodies have no field naming the single-use proof-path grant, so for quota-less templates the root's in-flight state cannot be rebuilt after a restart. The prose also says only "the backing grant" (`SPEC-06:82`) and "this single_use grant" (`SPEC-02:302`).
- **Evidence.** `work/grants/poc_single_use_root_depth2_double_effect.py`:
  ```
  [depth2] (a) I2 after reorg, I1 UNSETTLED: ADMIT None
  [depth2] (b) I2 after reorg, I1 SETTLED  : ADMIT None outcome=executed; executed receipts in journal = 2
  [direct] (a) … REFUSE INVOKE_REPLAY ; (b) … REFUSE INVOKE_REPLAY
  CONFIRMED
  ```
- **Who and cost.** The root grantee, who holds seal branch 0, races a conflicting `T_use` into a competing block. That is exactly the threat `D20-FIX-13` was written for; its new vector covers depth 1 only. Single use is a core guarantee.
- **Fix (one line of schema).** In `GrantPayload`, add `if delegate then revocation.kind != "single_use"` (`WIRE_MEMBER`), one sentence each in SPEC-06 §1.4/§3, and a negative vector. Alternative: a `single_use_grant_id` journal field keyed through Step 5.6/6a/settlement/recovery, plus depth-2 reorg vectors. (Slice: grants GRANTS-01; draft.19 H-7 residual.)

### B-5 — Withholding the optional majority opening hands the origin to a recovery the adult already cancelled

- **The rule.** `SPEC-04:217` (`D20-FIX-04`) makes the majority opening mandatory for a `0x10` cancel only "when … the origin was neither already locked out by `capacity/1` nor already State-4 autonomous before `h_cancel`".
- **The contradiction.** The same sentence lets "an already-emancipated State-4 adult … cancel a subsequent rogue `0x0c`". On the calendar path that emancipation (`block_times[h_promo] >= T`, `:177`) can only be seen with `T`.
- **What the reference does.** It skips the fail-closed path whenever `capacity/1` lock-out applies (`tools/seallink_verifier.py:6253-6254`), cannot establish the earlier emancipation without `T` (`:6276`), and drops the adult's veto.
- **Evidence.** `work/guardianship/poc_majority_opening_binding_split.py`. The two bundles differ only in `majority_salt_hex` / `opened_majority_unix`:
  ```
  A (opening presented): ADMIT … active_binding=id/leo-adult seq=2 … recovery_events=['promoted', 'cancelled_restored']
  B (opening withheld) : ADMIT … active_binding=id/leo-thief seq=3 … recovery_events=['promoted', 'promoted']
  CONFIRMED
  ```
- **Who and cost.** The scenario:
  1. A colluding disposer + arbiter start a recovery to a thief's key.
  2. The adult cancels it in time with an owner `0x10`.
  3. A late `capacity/1` arrives (it need not be malicious).
  4. Whoever presents the bundle omits the opening, and every verifier then certifies the thief's key as the adult.

  This is authority forgery and a split between conformant verifiers. `SPEC-04:208` calls the automaton a "100% pure function of blockchain data". It is the residual of draft.19 H-10 (HIGH there). I rate it BLOCKER here because the outcome is forged authority and the fix changes automaton verdicts.
- **Fix.** If a majority commitment exists, the opening is withheld, and State 4 before `h_cancel` cannot be established without `T`, return `ORIGIN_STATUS_INCOMPLETE`. Drop the unconditional `capacity/1` exception, and add the scenario as a vector. (Slice: guardianship GUARD-01.)

### B-6 — Tier-2 closed-schema caps are relay-policy numbers, not consensus: one merge-miner can make name histories permanently unprovable to every Tier-2 client (module `artifact-notarization`)

- **The caps.** `profiles/PROFILE-artifact-v1.md:54` caps `tx_hex` / `prevout_tx_hex` / `coinbase_tx_hex` at 800000 hex ("400 KB") and the parent `coinbase_branch` at 32. `:97` lists "`len(coinbase_branch) <= 32`" among the `CAuxPow::check` rules. The closed schema mirrors both (`schemas/profile-artifact.schema.json:13-15`, `:69-71`, `:113-115`), and the reference enforces them (`tools/seallink_ref.py:4903`).
- **The labelling.** ADR-027:31 calls these "consensus-exact"; `CHANGELOG.md:18` calls them "`4 MiB` Tier-2 consensus caps".
- **What consensus actually allows.**
  - 400 kB is the standardness limit; a coinbase is bounded only by the ~1 MB stripped block.
  - `CAuxPow::check` bounds only `chain_branch <= 30`. It does **not** bound the parent coinbase branch.
- **Evidence, live nc28.0 regtest** (`work/ledger/poc_t2_consensus_valid_blocks_exceed_wire_caps.py`, fixture `fixture_t2_caps_live_regtest.json.gz`). nc28.0 accepted into the active chain:
  - block 124, whose 450,181 B coinbase confirms the victim's `NAME_UPDATE`;
  - AuxPoW blocks 130 and 131, with `coinbase_branch` = 33 and 1000.

  The reference refuses the resulting pages `WIRE_MEMBER`. With only the caps lifted it ADMITs.
  ```
  CONFIRMED: nc28.0 accepted blocks (450 kB coinbase; AuxPoW coinbase_branch 33/1000) whose name-update / header proofs no schema-valid Tier-2 page can carry
  ```
- **Who and cost.**
  - Any merge-mining pool can confirm a victim's pending update in a block with a > 400 kB coinbase, at about zero cost on near-empty Namecoin blocks. The registration becomes Tier-2-unprovable forever.
  - One header with a ≥ 33-hash parent branch stops Tier-2 header sync at that height for every name registered earlier. That is a global, permanent effect for the price of one block mined on a fake parent.
- **Why pre-freeze.** These are closed-schema caps, and raising them after rc1 splits old and new Tier-2 verifiers. Draft.19 H-3 is only partly fixed.
- **Fix.**
  - Derive the caps from consensus: `coinbase_tx_hex ≥ 2,000,070`, `coinbase_branch` bounded only by the page budget.
  - Delete the `<= 32` rule from the `CAuxPow::check` list.
  - State the residual limit for name txs over ~2 MB.
  - Correct ADR-027 and the CHANGELOG, and add 33-hash-branch and 401 kB-coinbase vectors. (Slice: ledger LEDGER-01.)

### B-7 — The `seallink-log-fraud/1` byte cap cannot carry the 64-hop predecessor chain SPEC-05 promises (18 hops at the 32-of-32 policies draft.20 sized these roles for)

- **The bound and the cap.** `SPEC-05:205` says fraud proofs support "`predecessor_chain <= 64` above `TrustedEpochAnchor`". Cold verifiers must authenticate each predecessor through it (`:162`, `:185`). Each hop carries a full signed `LogCheckpoint` (`schemas/log.schema.json:455-458`, `:495-498`, `:577`). The object is capped at 262,144 B (`registry/object-types.json:429`).
- **Who can create the depth.** Handover-terminal checkpoints are not tied to `seq == 4096` (`SPEC-05:154`, `:198`), so the operator can add hops at one transaction each.
- **Evidence.** `work/wire/poc_logfraud_predecessor_chain_cap.py`. The checkpoints are real, reference-signed and minimal; each proof is schema-valid and goes through the reference wire pipeline:
  ```
   7-of-7  checkpoint   3739 B | 64-hop proof   253900 B (schema=ok, wire=OK)        | max hops that fit 262144 B: 64
  16-of-16 checkpoint   6846 B | 64-hop proof   458962 B (schema=ok, wire=WIRE_SIZE) | max hops: 35
  32-of-32 checkpoint  12366 B | 64-hop proof   823282 B (schema=ok, wire=WIRE_SIZE) | max hops: 18
  CONFIRMED
  ```
  At the schema maximum, 64 hops need ~2.4 MB, which no cap at or below the 1 MiB global pre-parse ceiling can honour. `seallink-ticket/1` (524,288 B, three 64-hop chains) has the same issue: ~41 hops by arithmetic.
- **Impact.** A dishonest operator can push revocation-omission or reversion fraud beyond provable depth for every verifier without persisted terminal heads or a nearby anchor. Raising the cap after the freeze splits verifiers on a durable `LOG_COMPROMISED` closure.
- **Fix.** One of:
  - (a) a byte-budgeted bound plus a rule against early handovers;
  - (b) slimmed per-hop terminal checkpoints and resized caps;
  - (c) a persisted incremental handover proof.

  Add a 32-of-32 boundary vector. (Slice: wire WIRE-01.)

### B-8 — The rc1 conformance contract itself: the canonical NDJSON cannot be reproduced from `vectors/RUNNERS.md`, and 18 of its rows contradict the vectors

The rc1 gate requires Go and Rust, built only from `spec/`, `schemas/`, `registry/` and `vectors/RUNNERS.md`, to reproduce the Python NDJSON byte for byte (`CONFORMANCE.md:64`, `OPEN-QUESTIONS.md:21`, `release.yml:85-142`). At this tag that is impossible without reading `tools/speclint.py`.

- **A literal reading gets 240 of 2,857 rows wrong.** An echo emitter written only from RUNNERS §5–§7 (`work/runners/ndjson_oracle_echo.py`) differs from the reference at byte 95 of line 1.
  - §7.2 (`RUNNERS.md:291`) says `id = case["id"]`, but the closed `MatrixCase` schema has no `id`; the reference uses `case["code"]` (`tools/speclint.py:680`).
  - Ids for direct-suite sections and object-valued sections are invented in `speclint.py` (`:782`, `:2484-2490`).
  - 2 of the 3 §7.3 "normative sample" rows do not exist.
  - 8 `REFUSE` rows carry an empty code, against `:274`.
  - The trace-02/03 row sets exist only in `speclint.py:404-615`.
- **Eighteen rows report `ok=true` with a code the vector does not expect.**
  - All 17 `negative_chainview_schema_fixtures` (new in draft.20) declare `expected_refusal: "WIRE_MEMBER"`. The NDJSON emits a hard-coded `REFUSE/CHAIN_UNHEALTHY` with `ok=true` and never compares (`speclint.py:1405`). SPEC-02 assigns per-field codes instead (`:63` `CHAIN_UNHEALTHY`, `:64` `CHAIN_CLOCK_ERROR`, `:66` `CHAIN_OBSERVATION_VOID`).
  - The Step 11c text-ban fixture `grant-terms-text-on-mechanical-mail` (expected `GRANT_TEXT_FORBIDDEN`) is emitted `PASS/""` (`:1205`).
  - So a faithful implementation cannot produce the published bytes: it either reports a different code or sets `ok=false`.
- **Evidence.** Each PoC ends CONFIRMED:
  - `work/runners/poc_ndjson_contract_gaps.py`: "a literal reading misses 240/2857 reference rows, §7.2 names an `id` the closed MatrixCase forbids, 2/3 'normative sample' rows are absent, and 8 REFUSE rows carry an empty refusal_code";
  - `work/runners/poc_ndjson_expected_vs_emitted_codes.py`;
  - `work/vectors-physical/poc_chainview_negative_fixture_code_split.py`;
  - `work/wire/poc_ndjson_direct_suites_contract.py`.
- **Why pre-freeze.** RUNNERS.md and `vectors/` are inside `normative_tree_sha256`, and the NDJSON digest is what the Go/Rust gate compares, so every fix re-pins frozen artifacts. No wire or consensus change is needed.
- **Fix.**
  - Make each vector item carry its own `id` and expected class, or publish a complete per-section id/verdict/code table in §7.2.
  - Use matrix id = `code`.
  - Have the emitter emit, and assert, the declared expectations; run Step 11c for the text-ban fixture.
  - Regenerate §7.3 from the real file and list each trace row.
  - Regenerate the digest once. (Slices: runners RUNNERS-01/02, vectors-physical VP-04, wire WIRE-02.)

## 3. HIGH findings

No HIGH needs a consensus change. Most of them still touch frozen artifacts (vectors, NDJSON, RUNNERS, schemas), so they are cheapest to fix before rc1. Each PoC was re-run by me.

### H-1 — No published vector checks a Tier-2 Merkle root; the two draft.20 vectors added for this are rejected by the depth rule instead (draft.19 H-18, partly fixed)

- **Requirement.** `PROFILE-artifact-v1.md:76-77`: `coinbase_merkle_branch` and `txid_branch` must fold into `hashMerkleRoot`.
- **The "pins".** `tools/build_draft20_suite.py:1805-1853` adds `d20-s1-merkle-branch-wrong-root-matching-depth-refuse` and `d20-s2-coinbase-merkle-branch-nonempty-bogus-refuse` as "pins". Both shorten a depth-2 branch to one hash, so both are refused by the equal-length rule (`:77`, `tools/seallink_ref.py:4360`) before any root comparison happens.
- **Evidence.** `work/lead/poc_merkle_root_checks_unpinned_by_vectors.py` runs five sabotaged references:
  - `verify_btc_merkle_branch` never compares the root (`:4208`);
  - the draft.19 `or` variant of the same line;
  - SegWit coinbase-branch root removed (`:4349`);
  - legacy coinbase-branch root removed (`:4630`);
  - SegWit txid-branch root removed (`:4365`).

  All five leave all 9 suites green, while the control sabotage turns them red. The missing vector (same depth, wrong first sibling) is refused by the untouched reference and admitted by the root-blind one.
- **Impact.** A Go or Rust Tier-2 verifier that never compares a branch with its header passes 100 % of conformance yet accepts forged inclusion proofs.
- **Fix.** Add same-depth wrong-sibling negatives for every branch: txid, coinbase, wtxid, wtxid-coinbase, legacy, and the AuxPoW parent-coinbase and chain branches.

### H-2 — The rc1 Go + Rust gate checks a self-declaration, not an execution (draft.19 H-15, partly fixed)

- **What is fixed.** The gate is now cycle-free and gates `-rc.N` tags too (§6).
- **What it checks.** It still only compares `independent-verification.json` with the live Python digests (`.github/workflows/release.yml:127-138`; mirrored in `deploy-site.yml:179-185`).
- **Evidence.** `work/lead/poc_rc_gate_accepts_self_attested_manifest.py` runs the gate's own Python block. A manifest whose Go and Rust entries are placeholders (`repo_commit` "000…0", toolchain "none — nothing was run") with digests copied from Python passes: `OK: Non-draft Go + Rust + Python canonical NDJSON parity verified for v1.0.0-rc1`. A digest mismatch or a missing manifest fails closed.
- **The NDJSON carries no binding to the vector bytes.** NDJSON rows are `{id, ok, refusal_code, suite, verdict}`. The NDJSON of the rc1-bumped tree is byte-identical to draft.20's, so a run on stale vectors is indistinguishable.
- **Where the overstatement is.** `CONFORMANCE.md:64` and `OPEN-QUESTIONS.md:21` describe this as verification of the dual-implementation bar.
- **Fix.** Have CI build and run both implementations at pinned commits, or require signed attestations from the implementers. Bind each run to `vector_suite_sha256`.

### H-3 — The release trust root is writable by anyone with push access (draft.19 H-17, still open, with more evidence)

- **Repository state (2026-12-04).** `branches/main.protected = false`, 0 rulesets, 0 deployment environments, and release `immutable: false` (`logs/github/`). The audit credential is non-admin and has `push: true`.
- **Where the trust root lives.**
  - Tag signatures are checked only inside the workflow carried by the pushed ref (`release.yml:35`, `deploy-site.yml:94`).
  - The signer list comes from `origin/main:ALLOWED_SIGNERS` (`release.yml:34`, `deploy-site.yml:59`).
  - The Cloudflare token is reachable from any run (`deploy-site.yml:213-232`).
- **Consequence.** Anyone with write access can add a key on `main` and cut a "verified" release. My dry-run did exactly this with a stand-in key ("Good "git" signature for dryrun-signer@example.invalid"). They can equally dispatch `deploy-site` from a branch whose workflow skips the checks, or move tags and replace assets.
- **PoC.** `work/lead/poc_release_gate_lives_only_in_tagged_workflow.py` prints CONFIRMED.
- **Fix (settings).**
  - Protect `main` with review.
  - Add a `v*` tag ruleset: maintainers only, no update or delete.
  - Put the Cloudflare secret in a `release` environment with required reviewers.
  - Turn on immutable releases.

### H-4 — `aborted_rec_invalid` and the initial-binding verdict depend on updates confirmed after the evaluated height (draft.19 B-9 fix introduced this)

- **What happens.** At maturity, the reference validates the target's first-update value strictly only if the snapshot holds exactly one update of the target (`tools/seallink_verifier.py:6349-6352`); the same applies to `B_1` (`:5662-5665`). A later ordinary update therefore turns a past abort into "promoted".
  - Acts admitted under `B_k` become `ORIGIN_BINDING_INVALID` after the veto window has closed.
  - This contradicts `SPEC-04:208/210/252`.
- **Unpinned.** Across the 386 `origin_status` vectors, none of three alternative rules changes any verdict.
- **PoC.** `work/custody/poc_aborted_rec_retroactive_promotion.py`: at height 749700 the outcome flips from aborted to promoted after one update at 750200.
- **Fix.** Make the value rule a function of the transition height only, and add two vectors. (Slice: custody CUSTODY-03.)

### H-5 — Cold observer: 64 ignored `0x13` self-updates on any tracked lineage make every cold view `CHAIN_UNHEALTHY` (draft.19 H-14, residual)

- **What happens.** Step 4b follows every well-formed `0x13` on tracked lineages, and its 64-name budget then sets `node_reachable=False` (`tools/nc_rpc_adapter.py:1776`, `:2102-2218`, `:2340-2344`).
- **Who can trigger it.** After a recovery, the hostile ex-holder still owns `B_1`, which every cold verifier must track.
- **Contradiction.** SPEC-04 §6.1 says inert frames cost "zero … no DoS".
- **PoC.** `work/custody/poc_cold_observer_0x13_budget_brick.py`.
- **Fix (reference only).** Follow only frames the automaton could act on. (Slice: custody CUSTODY-04.)

### H-6 — Updates that SPEC-02 §3.3 declares inert permanently brick the registration for Tier-2 only (Tier-1 ADMIT, Tier-2 REFUSE)

- **What happens.** `SPEC-02:145` (also `:139`, `PROFILE:71`) says non-owner-authored values (non-UTF-8, non-minimal) "MUST NEVER permanently brick the name" in either tier. Step 6 of the Tier-2 profile, however, parses every name output with the strict grammar (`PROFILE:80`; `tools/seallink_ref.py:4415`, `:4454`). `PROFILE:50` also excludes non-`key`/`multisig` hops from Tier-2 without saying so.
- **PoC.** `work/ledger/poc_t2_inert_updates_brick_tier2.py`, live fixtures: a seller's non-UTF-8 transfer value, or one P2PKH hop, gives Tier-1 ADMIT and Tier-2 `TICKET_PROOF_INVALID` forever. With a binary-safe parser it is ADMIT.
- **Fix.** Use binary-safe parsing in Step 6, and apply value checks to owner-authored updates only. State plainly which registrations are outside Tier-2. Add vectors. (Slice: ledger LEDGER-02; draft.19 B-5(b) residual.)

### H-7 — Which anchor fixes assent freshness for frameworks and for grant-anchored contracts: prose and reference disagree, and depth 2 is unspecified (draft.19 M-28: the fix introduced a new defect)

- **What happens.** `SPEC-05:46`, new in draft.20, falls back to the child contract's `0x07` when the framework has none. The reference has no such fallback: it judges framework assents against `decision_now` (`tools/seallink_verifier.py:14449-14477`).
- **Impact.** Honest flows REFUSE in the reference after 72 h but ADMIT for a prose-following verifier.
- **Depth 2.** For depth-2 contract-bound grants, the reference anchors on the child grant first and accepts `0x02` (`:14531-14541`); the prose names neither. `ADR-025:28`, `CHANGELOG.md:15` and the registry limit D20-DEC-6 to `0x07`-anchored contracts.
- **Unpinned.** Mutants for every alternative leave 0 mismatches.
- **PoC.** `work/contracts/poc_framework_assent_tref_prose_vs_ref.py`.
- **Fix.** Decide the rule, specify the depth-2 anchor, and add three vectors. (Slice: contracts CONTRACTS-03.)

### H-8 — A junk `device_proof: {}` lets a replayed root-rotate or ward statement bypass `MANIFEST_ROLLBACK` (D20-DEC-9 `signer_class` partition)

- **What happens.**
  - SPEC-03 routes `device_proof` statements to the device path, where root-rotate and root-cancel are `DEVICE_UNAUTHORIZED` (`:102`, `:112`, `:114-115`, `:196`).
  - The reference instead takes the `expected_policy` or `guardian_approvals` branch regardless of `device_proof` (`tools/seallink_verifier.py:13248`, `:13283`). It still files the statement under `signer_class="device"` (`:13496-13507`), whose high-water mark is empty.
- **Impact.** Replaying S1 (P0→P1) after S2 (P1→P0) is refused `MANIFEST_ROLLBACK`; replaying it with `device_proof={}` is ADMITTED and re-installs P1. The same holds for ward statements.
- **PoC.** `work/identity/poc_statement_signer_class_partition_bypass.py`.
- **Fix.** Derive `signer_class` from the branch actually taken (or refuse `DEVICE_UNAUTHORIZED`), and add two vectors. (Slice: identity IDENTITY-03; draft.19 M-21: the fix introduced a new defect.)

### H-9 — The migration watermark compares positions from different providers' journals

- **What happens.** `SPEC-07:43` keeps one monotonic `source_journal_pos` per `(holder, service_type, label)`, but each source provider numbers its own journal.
  - An honest return migration from A at position 5, after an earlier migration from C at position 1,000,000, is refused.
  - A stale signed migration from A at position 5, after one from C at position 4, is admitted.
- **Unpinned.** With the rule disabled, all 84 migration vectors pass. This breaks `SPEC-07:23` ("MUST be able to switch").
- **PoC.** `work/identity/poc_migration_label_pos_cross_source.py`.
- **Fix.** Key the watermark by `source_name` as well, and add return and stale-replay vectors. (Slice: identity IDENTITY-04; draft.19 M-24: the fix introduced a new defect.)

### H-10 — The D20-FIX-22 own-host control plane: the vector contradicts the prose, the runner key is undocumented, pairing is optional, and field names drift

- **The defects.**
  - `d20-fix22-own-host-policy-apply-ca-mismatch-refuse` pins `MANIFEST_MISMATCH` where `SPEC-03:193` requires `DEVICE_UNAUTHORIZED`.
  - Both D20-FIX-22 vectors pass the statement under the undocumented key `paired_statement`. Under the documented `l2_statement` (`RUNNERS.md:169`), the ADMIT vector REFUSEs.
  - Policy-apply without any statement is ADMITTED.
  - `payload.subject.body_sha256` names a field the closed schema forbids.
  - Root-cancel uses `start_height` in prose and `started_height` in the reference, and no vector covers root-cancel.
- **PoC.** `work/identity/poc_own_host_control_plane_drift.py`.
- **Fix.** Align prose, vector and runner key; make pairing mandatory; add root-cancel vectors. (Slice: identity IDENTITY-05.)

### H-11 — Eight published vectors pin refusal codes the prose rules out (identity sets, devices, migration)

- **What happens.**
  - `SPEC-03:87` (with `:179` and `SPEC-06:24`) assigns per-set codes: `AUTH_KEY_UNPINNED` for the auth set, `DEVICE_UNAUTHORIZED` for devices. Seven vectors pin `MANIFEST_MISMATCH` instead (`d19-mc2-set-head-{sha,seq,net}-mismatch`, `d19-mc2-set-proof-{leaf,root}-mismatch`, `d13-c2-device-head-owner-mismatch-refuse`, `d13-mk-statement-device-list-manifest-mismatch-refuse`).
  - `d17-mut-mig-missing-dest-manifest-refuse` pins `SERVICE_MIGRATION_INVALID` against `SPEC-07:44` ("propagate verbatim — NEVER swallowed").
  - `SPEC-03:190` contradicts `:166` / `SPEC-07:75`.
- **Impact.** A prose-only implementation fails these vectors.
- **PoC.** `work/identity/poc_refusal_code_mapping_drift.py`.
- **Fix.** Make one code per failure: either change the prose to the vector codes or regenerate the vectors. (Slice: identity IDENTITY-01; draft.19 M-17, still open.)

### H-12 — The documented runner defaults contradict 12 published vectors

- **The defaults that disagree.**
  - `require_writer`: `RUNNERS.md:54` says `true`, but the `tier2_name_history` runner uses `False` (`build_security_suite.py:738`), so 6 Tier-2 ADMIT vectors flip.
  - Missing journal: "→ `JOURNAL_LOST`" (`:71`), yet `session_lifecycle` silently substitutes a private journal for 3 ADMIT cases.
  - An absent `external_witness` is synthesized.
  - Risk class "1 for all other entrypoints" (`:52`) contradicts the registry-derived class 2 in 2 cases.
- **PoC.** `work/runners/poc_runner_hidden_defaults.py` and `work/ledger/poc_t2_require_writer_default_split.py`.
- **Fix.** Make the defaults table per runner, or put the keys into the vectors. (Slices: runners RUNNERS-04, ledger LEDGER-05.)

### H-13 — 104 verdicts depend on `JournalSeed` snapshot fields whose format exists only in the reference

- **What happens.** `closures`, `auth_nonces`, `sessions`, `log_heads`, `statement_heads` and `receipt_store` are bare `{"type":"object"}` in the closed runner contract; `RUNNERS.md:72` only names them.
  - 182 cases populate them, and removing them changes 104 verdicts (4 matrix, 100 security).
  - The key formats used (`role:CRED_ISSUER_CLOSED:…`, `guardian_slot:…`, `contract:<hex>`) appear in no normative text.
  - This is also why the draft.20 claim "zero empty `{}` subschemas" (`D20-FIX-20`) is only literally true: 117 runner-contract slots are bare `type: object`.
- **PoC.** `work/runners/poc_opaque_journal_seeds.py`.
- **Fix.** Give each seed a closed schema with its key format, or express all seeds as `initial_entries`. (Slice: runners RUNNERS-05; draft.19 M-15, still open.)

### H-14 — Five positive vectors decide their outcome on a confirmed transaction Namecoin cannot mine

- **The cases.**
  - `d11-bnd-b2-update-exact-expiry-gap-rejected` and `d17-mut-b2-exact-expiry-gap-refuse`: an update exactly 36000 blocks after the previous op (`SPEC-02:51`).
  - `d11-0x13-t-{offer,rebind}-bad-nversion-restores-b1`: a version-2 name transaction.
  - `d19-mc3-v13-tx13-bad-witness-w-rejected`: a non-empty scriptSig on native P2WPKH.
- **Impact.** Making only the impossible transaction mineable flips the reference's outcome. A verifier that is correct on every real chain fails these vectors.
- **PoC.** `work/vectors-physical/poc_verdict_pinned_on_unmineable_chain.py`.
- **Fix.** Rewrite the five cases physically. (Slice: vectors-physical VP-01.)

### H-15 — In 101 positive vectors the `firstupdate_self_funded: true` flag contradicts the snapshot's own transaction; 47 verdicts depend on trusting the flag

- **What happens.** The materialized FIRSTUPDATE spends a plain P2WPKH coin and no `OP_NAME_NEW` output, which is consensus-invalid and contradicts the flag's definition (`SPEC-02:143`, `SPEC-04:62`).
- **Impact.** When the flag is derived from the transaction data, 47 reference verdicts change.
- **PoC.** `work/vectors-physical/poc_firstupdate_flag_contradicts_tx.py`.
- **Fix.** Change the generator to emit the `OP_NAME_NEW` input; expected outcomes are unchanged. (Slice: vectors-physical VP-02.)

### H-16 — The Physical-Consistency Gate does not enforce what the release notes credit it with

- **Claim.** `CHANGELOG.md:7` (`D20-FIX-19`), `CHANGELOG.md:33`, `ADR-037:29` and `release.yml:298` all credit the gate.
- **What it misses.** The gate reports 0 errors while 139 positive cases/steps describe chains Namecoin cannot produce. Examples: 33 with tip MTP above the tip's own header time, 104 FIRSTUPDATEs without NAME_NEW, 46 name outputs spent in `names[]` but unspent in `txs`.
- **Waiver.** Every `chain_obs` case, including 13 positive ones, skips the block, bracket and tx-above-tip checks (`tools/speclint.py:2432`).
- **Mutation evidence.** Of 53 single-fault mutants, 35 pass the gate, and in 29 of those the reference still ADMITs.
- **PoCs.** `work/vectors-physical/poc_positive_fixtures_unmineable.py` and `poc_gate_mutation_matrix.py`.
- **Fix.**
  - Add MTP-vs-header-time, name-coin consensus, witness-program and `best_header_height` checks.
  - Drop the waiver.
  - Regenerate the fixtures, or narrow the claim. (Slice: vectors-physical VP-03; draft.19 M-1, partly fixed: MTP monotonicity now holds.)

## 4. MEDIUM findings

Each row names the slice report (`work/<slice>/FINDINGS.md`) holding the evidence, and a PoC that reproduces on the tag. None needs a consensus change. Many of them touch the vectors or RUNNERS, which are frozen with rc1.

| ID | Finding | Key citations | PoC (`work/…`) |
|---|---|---|---|
| M-1 | "100.0 % (4986/4986) … 0 survivors … all 4 AST blind spots closed" holds only for the enumerated site set. The four named blind spots are closed. But 175 verifier and 10 ref code literals outside self-tests, 1421 of 2406 verifier `and`/`or` connectives and every `==`/`!=` are never mutated, and sampled probes survive even the **full** oracle: 18/36 literals and 8/42 connectives | `CHANGELOG.md:7,19`; `release.yml:298`; `tools/mutation_audit.py:55,361-528,742-833` | `lead/mutation_site_census.py`, `lead/check_ast_blind_spots.py` |
| M-2 | The D20-DEC-6 `window_only` ban is stated three ways. Prose bans `proof_path[0].issuance_txid` at Step 10b; the CHANGELOG bans `issuance_txid` and `batch_proof`; the reference bans either field on any entry, before Step 6. No vector covers it | `SPEC-06:46,160`; `CHANGELOG.md:15`; verifier `:14695-14699` | `grants/poc_window_only_issuance_ban_drift.py` |
| M-3 | 8 vectors require rules the prose does not state: session-open order, R8.5 at depth 1, "self-hosted" (`executor_cfg.self_hosted`), and `require_seal` semantics | `SPEC-06:30,69,157,180`; `PROFILE-mail-v1.md:64`; `SPEC-07:93` | `grants/poc_vectors_pin_unstated_rules.py` |
| M-4 | Five admission-order differences between prose and reference that no vector pins; the Step 12 seal/name recheck MUSTs cannot be expressed through the ChainView ABI | `SPEC-06:129-142,159-161,170,179,210`; verifier `:13845,15584-15613` | `regression-d19/poc_admission_order_drift.py`, `regression-d19/poc_step12_recheck_untestable.py` |
| M-5 | The automaton applies no 16384 history bound but does apply an unstated 66,560-iteration ceiling, which ignored `0x13` frames consume, giving a permanent `INCOMPLETE` | `SPEC-04:241,257`; ADR-035; verifier `:6715,6773-6779` | `custody/poc_inert_0x13_hidden_loop_ceiling.py` |
| M-6 | A `recovery_seal` spent before `h_bind` kills the origin with no stated rule, while §7 promises it "burns only future recovery". One vector pins the reference behaviour | `SPEC-04:215,220-230,274`; verifier `:6721-6722` | `custody/poc_recovery_seal_spent_before_bind_kills_origin.py` |
| M-7 | The 16384 name-history bound and its `confirmed_height <= at_height` count are pinned by no vector; the only bound vector uses a knob the prose forbids. Hitting the bound is permanent yet reported with an availability code | `SPEC-02:38`; verifier `:3069-3071,12490` | `ledger/poc_history_bound_16384_unpinned.py` |
| M-8 | An owner-only back-dated `0x0b(log_seal)` rolls back revocations (even with `allow_reinstatement=false`), makes a real Mode-3 fraud unprovable, and splits verifiers by arrival order | `SPEC-05:102,107,110,175` | `logs/poc_log_seal_backdate_unrevokes_and_escapes_fraud.py` |
| M-9 | The stateful catch-up proof is "MAY"/"optional" in prose but required by vector `d19-dec1b-stateful-jump-missing-proof-refuse`; it is keyed to the verifier's private `ex_head.max_seq` | `SPEC-05:194-196`; `PROFILE-artifact:35,38` | `logs/poc_stateful_catchup_needs_verifier_private_state.py` |
| M-10 | Log-tracked items stop being cold-verifiable once more than 16384 walk steps lie above their epoch (~4 epochs, ~114 days at 1 checkpoint/block). Unstated, and ADR-035's remedy does not help | `SPEC-05:102,154-162,176`; `ADR-035:37` | `logs/poc_cold_verifiability_horizon.py` |
| M-11 | The "conclusive" signature-failure set has 7 codes in prose and 9 in the reference; closing ADMIT vector `d19-mc5-fraud-sigwin-unsupported-script-admit` depends on one of the extra two | `SPEC-05:212`; verifier `:10482-10492` | `logs/poc_conclusive_sig_err_set_vector_only.py` |
| M-12 | Nothing says how a verifier obtains or rotates a `TrustedEpochAnchor`; an operator-published anchor launders a handover that drops inherited denials | `SPEC-05:155,159-160`; verifier `:9977,10041` | `logs/poc_regress_b2_tea_policy_only.py` (R1) |
| M-13 | The Mode-4b closure for a non-terminal `seq == 4096` checkpoint has no vector | `SPEC-05:154,219`; verifier `:11258` | `logs/poc_low_log_text_drift.py` (d) |
| M-14 | The draft.20 guardianship fixes (D20-DEC-7, D20-FIX-06, D20-DEC-9) are unpinned: 10/10 single-rule mutants pass every vector while 3/3 controls die. `retain_active` of a `zero_authority` slot is ambiguous in prose | `SPEC-04:35,128-130,146-148,157,161` | `guardianship/poc_d20_guardian_rules_unpinned_by_vectors.py` |
| M-15 | A missing or wrong off-chain item (initial-guardian disclosure, superseded record) burns the slot terminally, even one a lawful successor now holds. Prose says `ORIGIN_UNVERIFIED` and "strictly on-chain defects" | `SPEC-04:41,130,138`; verifier `:7417,7477,7509` | `guardianship/poc_presentation_gap_burns_successor_slot.py` |
| M-16 | The origin nesting limit exists only as `_visited_oids <= 8`; two vectors pin a counting rule the prose never states | `SPEC-04:130`; verifier `:5528` | `guardianship/poc_origin_depth8_guard_reference_only.py` |
| M-17 | Challenger/disposer key overlap: prose says `CHAIN_SCRIPT_UNSUPPORTED`, the reference says `ORIGIN_UNVERIFIED`; no vector (draft.19 L-9) | `SPEC-04:71,94`; `seallink_ref.py:3512-3514` | `guardianship/poc_challenger_overlap_code_drift.py` |
| M-18 | D20-DEC-6's new MUSTs (`h_assent <= h_anchor`; anchoring of named autonomous parties) are pinned by no vector | `SPEC-05:59`; verifier `:8222,8339` | `contracts/poc_dec6_anchor_bound_unpinned.py` |
| M-19 | Assent first-refusal order and the `verify_contract_assents` propagation set exist only in the reference; 4 vectors depend on them | `CONFORMANCE.md:40`; `SPEC-05:43` | `contracts/poc_assent_precedence_reference_only.py` |
| M-20 | `verify_credential` uses Risk Class 2 (5400 s) where prose (`SPEC-02:178`, `RUNNERS.md:52`) requires Class 1 (3600 s); unpinned | verifier `:8461` | `contracts/poc_credential_risk_class.py` |
| M-21 | The RUNNERS.md §3.3 "fixed normative order" rows for auth, statement, artifact ticket and origin status contradict SPEC-03, PROFILE-artifact, the reference and published vectors (13/13 identity probes; auth nonce reuse `INVOKE_REPLAY` vs `AUTH_CHALLENGE_INVALID`); the origin-status stage is missing; the key `account_upgraded` is undocumented | `RUNNERS.md:117,123,124,127`; `SPEC-03:178` | `identity/poc_runners_validation_order_drift.py`, `runners/poc_runners_order_rows_d20.py` |
| M-22 | Five negative vectors refuse at an earlier gate than the one they are named for; the device-path rules at verifier `:13340`, `:13342`, `:13371` are reached by no vector | verifier `:13232,4748` | `identity/poc_masked_negative_vectors.py` |
| M-23 | 17 runner input keys are named in no normative text (12 verdicts depend on 5 of them); 6 are inert yet frozen into the closed schema | `runner-contract` defs; `RUNNERS.md:72` | `runners/poc_runner_undocumented_input_keys.py` |
| M-24 | ChainView ABI fields decide verdicts with no defined meaning: `witness_policy` (1,546 verdicts), `manifests` lookup precedence (25); `expired`/`expires_at_height`/`mempool` are never read, so vector `d20-fix11-…-name-expired-refuse` does not test what it claims | `chainview.schema.json`; `SPEC-02:68,69,144` | `runners/poc_chainview_abi_semantics.py` |
| M-25 | 62 REFUSE fixtures break a SPEC-02:68 MUST unrelated to the code they expect | `SPEC-02:68`; `speclint.py:2162` | `vectors-physical/poc_refuse_fixtures_violate_stated_invariants.py` |
| M-26 | 3 positive `origin_status` snapshots fail the reference's own SPEC-02 §4 observation check | `SPEC-02:169,172`; `RUNNERS.md:175` | `vectors-physical/poc_positive_origin_status_unobservable_chain.py` |
| M-27 | First-refusal order is a MUST (`CONFORMANCE.md:40`), but 8 of 10 adjacent step swaps between Step 7b and Step 10 pass every vector | `SPEC-01:196,212-251` | `wire/poc_first_refusal_order_unpinned.py` |
| M-28 | Numeric tokens `.e5 +e5 +-1 -.e1 ..5 1..2`: prose gives `WIRE_NUMBER`, the reference `WIRE_JSON`; unpinned | `SPEC-01:202`; `seallink_ref.py:439-530` | `wire/poc_numeric_token_partition.py` |
| M-29 | Step 6: a `payload` without `type` falls back to the root `type` (`WIRE_MEMBER`) where prose mandates `WIRE_TYPE`; unpinned | `SPEC-01:210`; verifier `:1983` | `wire/poc_step6_payload_type_fallback.py` |
| M-30 | The 4 MiB Tier-2 page ceiling is dead in the reference: pages over 1 MiB are refused `WIRE_SIZE`, and no vector exceeds 11 KB | `SPEC-01:17,198,211`; verifier `:1973,2087` | `wire/poc_tier2_4mib_ceiling_dead.py` |
| M-31 | The only `claim_obj` golden is not a `ClaimObject`; nothing uses the definition (draft.19 M-10, partly fixed) | `SPEC-01:148`; `common.schema.json:934` | `wire/poc_claim_obj_golden_not_claimobject.py` |
| M-32 | Five ADR *Decision* sentences contradict spec, vectors and reference. ADR-021:36 (`awaiting_activation = True` after `0x0c`, new in draft.20) and ADR-021:42 ("zero stolen-`P_1` recovery deadlock", disproved by B-3); ADR-023:32; ADR-015:30; ADR-009:32; ADR-007:31 | as listed | `docs/poc_adr_contradicts_normative.py` |
| M-33 | rc1 / v1.0.0 / post-1.0 boundaries: `chain-tested` is defined two ways; "locked" constants are open to calibration; there is no v1.0.0 gate; OQ items are not classified by release; `normative_tree_sha256` pins 14 non-normative `profiles/drafts/` files but not `CONFORMANCE.md` or `OPEN-QUESTIONS.md` | `SPEC-00:120-121`; `CONFORMANCE.md:64-65`; `OPEN-QUESTIONS.md:4,25`; `ADR-036:19`; `release.yml:100-104` | `docs/poc_maturity_boundaries.py` |

## 5. LOW findings and pre-rc1 polish

| ID | Finding | Evidence |
|---|---|---|
| L-1 | seallink.org answers **403 (Cloudflare 1010)** to Python's stdlib `urllib` default User-Agent on every path, including the schema `$id` endpoints; 11 other common clients get 200 | `logs/live/live_supply_chain_check_2026-12-04.log` §5 |
| L-2 | Every `…/seallink-spec-<tag>.html` URL answers **308** to the extension-less path (Cloudflare Pages). `curl` without `-L` saves an empty file, and the published `.html.sha256` names a file whose URL redirects. Bytes after the redirect are identical, with no CDN injection | same log §1 |
| L-3 | seallink.org's HTML editions for draft.3–draft.7 differ from the GitHub Release assets: those tags' `build_site.py` lacks `--archive-tags`, so `tools/build_site.py:923-943` re-renders them, and `deploy-site.yml:195-200` never passes `--archived-assets-dir`. `draft.1` is not archived (404). This contradicts "verbatim immutable archive preservation" (`CHANGELOG.md:19`). Draft.19 M-2 (draft.18 bundle) is fixed | same log §4 |
| L-4 | A missing `mutation_min_kill_pct.vectors_only.<target>` sub-key disables that floor (exit 0); a missing whole key falls back to 100 % (`tools/mutation_audit.py:173-193,1931`) | `lead/check_mutation_gate_enforcement.py` T5/T6 |
| L-5 | Prose ↔ schema leftovers in grants/journal (`state` vs `op`, unreachable settlement/nonce values, 32 journal cases tagged `SL-GRNT-008`, "strictly monotonic" vs `>=`) | `grants` GRANTS-05; `regression-d19/poc_prose_schema_field_drift.py` (items B, D, F) |
| L-6 | The strict funding rule makes a reorg of ≥ 3 blocks permanently refuse an admitted grant (`CHAIN_TX_CONSTRUCTION`). Accepted by design, but undocumented: state it and a minimum burial depth | `grants` GRANTS-06; `regression-d19/poc_strict_funding_rule_reorg_brick.py` |
| L-7 | Ledger editorial: `CHANGELOG.md:13` cites a nonexistent "SPEC-02 §2.3" and garbles the CSV rule; duplicate `critical_reserved_range` alias; no positive frame vector for `0x03/0x05/0x08/0x0a`; adapter omits `spk_hex` | `ledger` LEDGER-06 |
| L-8 | Issuer-name expiry silently ends a `0x14` log; an end-of-life checkpoint after expiry supersedes the last good head | `logs/poc_issuer_expiry_kills_log.py` |
| L-9 | Log editorial: the "4-site" rule lists 5 sites; reference-internal names (`_log_seal_freeze_for_issuer`, `cp_a_tail_seq`, …) used as normative terms | `logs/poc_low_log_text_drift.py` |
| L-10 | The reported slot state for an `absent_from_utxo` active seal depends on journal history (`contested_burned` vs `halted`); the verdict is unaffected | `guardianship/poc_absent_from_utxo_state_drift.py` |
| L-11 | Guardianship editorial: RUNNERS.md:152 names `ActorRegistrationPin` where `TrustedOriginIssuerPin` is meant; the closure schema still allows `slot`; PROFILE-agent:95 is weaker than SPEC-04:86 | `guardianship` GUARD-07 |
| L-12 | Contracts editorial: ADR-024 credits DEC-7 for the 16 KB caps (it was DEC-9); `D20-FIX-23` is reused for unrelated fixes; the `d20-dec3-…` id tests DEC-6; §4.2 omits four codes | `contracts` CONTRACTS-05 |
| L-13 | `SPEC-05:59` overstates D20-DEC-6: a counterparty who commits a hidden assent hash in time keeps the option to reveal it later. Inherent to hash anchoring; reword and add guidance | `contracts/poc_b4_regression_assent_backdating.py` (line R) |
| L-14 | The `#` ban on `HttpsUri`/`RelayUri`: SPEC-01 Step 9b.2 and the registry say `WIRE_STRING`, but the schema refuses at Step 8 → `WIRE_MEMBER`; no vector | `identity` IDENTITY-07 |
| L-15 | `migration-applied`: prose lists 5 fields, the schema requires 8; the SPEC-03:95 `endpoint`-absent branch is dead | `identity` IDENTITY-08 |
| L-16 | `RUNNERS.md:40` names `profile.max_name_history_entries`, but the runner reads `max_history_steps`; the reference crashes on a non-object `rebracket_tip` | `runners` RUNNERS-08 |
| L-17 | `member-entry/1` maximum is 4,179 B against a 4,096 B cap; FIDO2 `session-open/1` with ≥ 25 signers exceeds 16 KB; the "~11.8 KB" figure is understated | `wire/poc_wire_limits.py` |
| L-18 | ADR record drift: wrong field names (ADR-031, ADR-033), a non-existent entrypoint (ADR-011), a p2a evidence misattribution (ADR-005), colliding `D20-*` IDs, a wrong index title | `docs/check_low_doc_drift.py` |
| L-19 | Overstated claims. "100 % of confirmed draft.19 findings closed" (`CHANGELOG.md:7`, `README.md:5`) does not hold: of draft.19's 9 BLOCKER + 18 HIGH, 15 are fixed, 11 partly fixed, 1 open (§9). ADR-038 claims floors "ratchet strictly upward" (they were lowered) and the vectors give "the same killing coverage" as the full audit (82.7 % / 42.2 % vs 100 %). The release notes list draft profiles the bundle does not contain | `docs/check_low_doc_drift.py` |
| L-20 | Editorial: ADR-021 "80-byte → 82-byte" rename note; profiles/README shows `decided` where the profile headers say `draft` | `docs/check_low_doc_drift.py` |

## 6. rc1 release-gate dry-run (brief item 3): proof

Harness: `work/lead/rc1_dryrun.py`, local only; nothing was pushed to GitHub. It builds a throw-away bare "origin" whose `main` is `e28f381` and which holds all real tags. Real release keys are not available to an auditor, so a stand-in ed25519 key is appended to `ALLOWED_SIGNERS` on the simulated `main`; the workflows read the signer list from there, which is exactly H-3. For each tag, the `run:` scripts of `release.yml` job `lint` and of `deploy-site.yml` job `build` are extracted from the tagged commit and run in order with `bash -e`, with the GitHub context emulated. Deviations from a real runner are confined to the `uses:` / `pip install` steps; see the harness docstring.

### 6.1 Release preparation for both tag spellings

For both `v1.0.0-rc1` and `v1.0.0-rc.1`, a maintainer has to do the following before tagging. The version check in `release.yml:48-67` requires it.

- **Bump.** Change `1.0.0-draft.20` → `1.0.0-rc1` / `1.0.0-rc.1` in 74 tracked files (everything except `CHANGELOG.md` and the live evidence).
- **Regenerate vectors.** Only the version lines change: 9 suites plus `RUNNERS.md`.
- **Re-run the live two-node nc28.0 regtest.** `observed-traces.json` pins `spec_version` and the hashes of 21 version-bearing files, so the bumped tree needs fresh evidence. Results: **PASS in 1291.9 s** (rc1) and **1416.6 s** (rc.1); `SHA256SUMS` rewritten. This step is mandatory and takes about 25 minutes.
- **Canonical NDJSON** of both bumped trees: **2857 rows, `82ca338f…5c87`, byte-identical to draft.20**, because it carries no version or vector binding (H-2).

### 6.2 No SHA-1 / fixed-point deadlock

`rc1_dryrun.py cycle` adds `conformance/independent-verification.json` and recomputes everything:

| Tag | `normative_tree_sha256` before / after adding the manifest | Manifest recomputed on its own commit | Manifest contains its own commit or parent id |
| --- | --- | --- | --- |
| `v1.0.0-rc1` | `9a3ba342…` / `9a3ba342…` (unchanged) | identical | no |
| `v1.0.0-rc.1` | `4fd5f13f…` / `4fd5f13f…` (unchanged) | identical | no |

The manifest is excluded from the tree digest (`release.yml:107`), and no other gate input depends on the commit, so **no fixed point is required**. The draft.19 self-reference deadlock (draft.19 H-15) is gone.

### 6.3 Gate matrix: 12 scenarios × 2 tag spellings through the tagged workflows

| tag | scenario | expected | release.yml gate | lint job | deploy-site.yml gate | as expected |
| --- | --- | --- | --- | --- | --- | --- |
| `v1.0.0-rc1` | P0-valid-manifest | pass | rc=0 | all steps pass | rc=0 | yes |
| `v1.0.0-rc1` | N1-no-manifest | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc1` | N2-go-ndjson-mismatch | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc1` | N3-rust-ndjson-mismatch | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc1` | N4-go-total-cases-mismatch | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N5-rust-status-fail | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N6-rust-entry-missing | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N7-manifest-tag-mismatch | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N8-stale-normative-tree-digest | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc1` | N9-stale-vector-suite-digest | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N10-stale-live-traces-digest | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc1` | N11-go-toolchain-empty | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | P0-valid-manifest | pass | rc=0 | all steps pass | rc=0 | yes |
| `v1.0.0-rc.1` | N1-no-manifest | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc.1` | N2-go-ndjson-mismatch | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc.1` | N3-rust-ndjson-mismatch | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc.1` | N4-go-total-cases-mismatch | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N5-rust-status-fail | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N6-rust-entry-missing | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N7-manifest-tag-mismatch | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N8-stale-normative-tree-digest | fail closed | rc=1 | stopped | rc=1 | yes |
| `v1.0.0-rc.1` | N9-stale-vector-suite-digest | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N10-stale-live-traces-digest | fail closed | rc=1 | stopped | n/a | yes |
| `v1.0.0-rc.1` | N11-go-toolchain-empty | fail closed | rc=1 | stopped | n/a | yes |

**Result: `RC-DRY-RUN: 24/24 scenarios behaved as expected`** (`logs/rc1-dryrun/rc1_dryrun_matrix.log`; per-step logs of both P0 runs in `logs/rc1-dryrun/scenario-*-P0.log`).

- **P0, valid manifest** (both spellings).
  - Every `lint` step runs and passes: tag signature and replay check, Tag↔Version↔16-`$id` check, speclint full and vectors-only with `cmp` NDJSON parity, the gate (`OK: Non-draft Go + Rust + Python canonical NDJSON parity verified … (2857 cases, ndjson=82ca338f…)`), two-seed determinism, adapter self-test, regtest `--self-check`, `SHA256SUMS`.
  - The `deploy-site` mirror passes too, using `origin/main` speclint: `OK: deploy-site RC/Final Go + Rust parity verified`.
- **N1–N11** each corrupt exactly one gate input, and **every one fails closed at the gate step**. The scenarios that also run the deploy-site mirror (N1, N2, N3, N8) fail there as well. Example (N2): `ERROR: go canonical_ndjson_sha256 (abab…) != live Python (82ca338f…)`.

### 6.4 No dotted-RC (or other) regex bypass

`work/lead/check_tag_regexes.py` evaluates both workflows' own regexes with bash `[[ =~ ]]` over 27 tag names. Only the exact form `vX.Y.Z-draft.N` skips the gate; `release.yml` and `deploy-site.yml` agree on every name.
- **Gated:** `v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0-rc.01`, `v1.0.0`, `v2.0.0`, `-beta.1`, `-final`, `-rc1.draft.1`, `-draft.21.1`, `-draft`, `-draftx.1`.
- **Rejected as invalid tags:** `RC1`, `rc_1`, `+build`, trailing whitespace, newline.

### 6.5 What the dry-run does not prove

- **Evidence value of the gate.** It proves the manifest is current. It does not prove that any independent implementation ran (H-2).
- **Integrity.** It holds only as long as `main` and the tags are not written by someone else (H-3).
- **Not executed:** the GitHub runner itself (Python 3.12, hash-pinned dependencies), the static site build with archives, and the Cloudflare deploy. The live draft.20 deploy did run on GitHub, green on attempt 1, and its output is checked in §7.5.

## 7. Empirical verification log (what I ran, what it printed)

All commands ran on a fresh clone of `https://github.com/relux-works/seallink-spec` at tag `v1.0.0-draft.20`, in throw-away copies, with Python 3.14.4 and jsonschema 4.19.2. CI pins jsonschema 4.23.0 and Python 3.12. Raw logs are under `logs/`.

### 7.1 Target identity

| Check | Result |
| --- | --- |
| `git rev-parse v1.0.0-draft.20^{commit}` / `^{tree}` | `e28f381ac290cb6ac3a0d2368449585fa0393f85` / `a8a424f6f69c564cd4e9e0e4abc1fa869be6ca64` — both equal the brief; `origin/main` is the same commit |
| `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v v1.0.0-draft.20` | `Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`; the release commit is signed with the same key |

### 7.2 Linter, canonical NDJSON, determinism, self-tests (`logs/baseline/`)

| Command | Result |
| --- | --- |
| `python3 tools/speclint.py --require-jsonschema --emit-ndjson full.ndjson` | `PASS: 0 errors.` — 11 normative docs, 123 rule IDs, 39 object types, 90/90 refusal codes executed, 15 schemas (+1), 9 suites, 367 crypto/logic checks, 2580 live verifier checks, **10/10** verifier meta-mutations killed, 16826 schema checks. 76 s |
| `… --vectors-only --emit-ndjson vo.ndjson` | `PASS: 0 errors.` — same counts, **0/10** meta-mutations executed (`self_test()` and `run_verifier_mutation_tests()` skipped). 62 s |
| NDJSON | both files **2857 rows**, byte-identical, `sha256 = 82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87`, as published (`logs/baseline/canonical.ndjson`) |
| `PYTHONHASHSEED=1` then `=42 python3 -I tools/gen_vectors.py` | `git diff --exit-code -- vectors/` clean after both runs; the 9 suite digests are identical across seeds |
| `seallink_ref` / `seallink_verifier` / `nc_rpc_adapter` self-tests | PASS. `seallink_ref` and the adapter pass standalone. `seallink_verifier` passes inside the full speclint run ("22 Wave-2/4/6 regression & mutation-audit suites"); standalone `python3 -I tools/seallink_verifier.py` cannot import `seallink_ref`, because `-I` drops the script directory from the path, so its self-test can only run through speclint |
| `build_bundle.py --check`; bundle build; site build `--archive-tags none` | deterministic; `seallink-spec-v1.0.0-draft.20.md` = `91a5ad38…b553a` and `.html` = `e4fc912f…fd311`, **byte-identical to the GitHub Release assets and to seallink.org** (§7.5) |

### 7.3 Live regtest evidence (`conformance/traces-regtest/`, `conformance/p2a-regtest/`; `logs/regtest-rerun/`)

| Check | Result |
| --- | --- |
| `run_traces_regtest.py --self-check` | PASS ("AST sl/sv/nca + refusal-code registry + 82B 0x13 + … + SHA256SUMS + artifact_sha256 + 19/19 raw-tx provenance verified") |
| `sha256sum -c SHA256SUMS` (traces 2/2, p2a 3/3) | all OK |
| `artifact_sha256` pins | **21/21** match the tree. They cover the verifier, reference, adapter, runner, all 15 schemas, the chainview schema and the opreturn registry. |
| Independent raw-tx parser (`work/lead/traces_evidence_check.py`, imports no repo tool) | **19/19** provenance txs parse and txids recompute. Each named output is a zero-value `SLNK` frame of the claimed action byte and is ≤ 83 B: 42 B (17 actions), 50 B (`0x0b`), **78 B `0x0c`** (version `0x01`, `loc_type 0x00`), **82 B `0x13`**. The published totals hold: 9 traces, 108 live verdicts + 4 offline checks, 75 frames, tip 1320, 1353.94 s. |
| **Independent live re-run** (2 × Namecoin Core `/Satoshi:28.0.0/`, regtest, loopback only) | `PASS … in 1350.74s`, tip **1320**, 108 verdict entries; **209/209 verdict leaves identical** to the committed evidence; identical per-action frame counts |
| `p2a-regtest` | unchanged since `4ff84e2` (draft.2); hashes verified. Not re-executed, because `p2a_peer.py` needs `coincurve` plus the upstream functional-test framework. The same 1-parent/1-child P2A relay (240-sat dust floor, 239-sat rejection) is exercised live inside Trace 03 of the re-run, which passed. |

### 7.4 Mutation audit and floors (`logs/mutation/`)

Reproduced on this machine (strict-semantic; all with **0 timeouts**):

| Target / mode | Published | Reproduced |
| --- | --- | --- |
| verifier `--vectors-only` boundary / logic / wrong-code / refusal-return | 371/401, 835/985, 740/865, 1027/1345 (= 2973/3596, 82.7 %) | **identical** |
| ref `--vectors-only` all | 516/1223 (42.2 %) | **identical** (22 exceptions counted as not killed) |
| ref full all, adapter full all, verifier full boundary | 1223/1223, 167/167, 401/401 | **identical** |
| verifier full wrong-code / refusal-return / logic | 865/865, 1345/1345, 985/985 | 865/865 wrong-code and 1345/1345 refusal-return **identical**; logic: local re-run still in progress at commit time (the GitHub Release and CI jobs for this commit were green) |

Gate behaviour (`work/lead/check_mutation_gate_enforcement.py`, real `mutation_audit.py` on altered copies of `floor.json`):

- **Required behaviour holds.**
  - T1: a site floor raised by one exits 1.
  - T2: a vectors-only kill floor raised to 99 % exits 1 (actual 19.2 %).
  - T3: every mutant timing out exits 1, even with `--min-kill-pct 0` ("33 mutation timeout(s) persisted after serial retry").
  - T4: the control exits 0.
- **Asymmetric fallback.**
  - T5: deleting the sub-key `mutation_min_kill_pct.vectors_only.ref` gives **exit 0**, i.e. no floor (L-4).
  - T6: deleting the whole `mutation_min_kill_pct` key gives exit 1, falling back to 100 %.

`--vectors-only` purity: the forked oracle never calls `self_test()` or `run_verifier_mutation_tests()` in vectors-only mode (`tools/mutation_audit.py:1426-1483`). The only assertions in the vector harness are three null checks (`tools/build_security_suite.py:393, 402, 1335`). Both full and vectors-only NDJSON are byte-identical.

The four AST blind spots `D20-DEC-10` says it closed are closed: a synthetic-target run of the real `enumerate_sites` enumerates multi-code ternaries, dynamic `VerifierResult("REFUSE", var)`, boolean `Assign`/`AnnAssign` `BoolOp`s and trailing clauses after a null guard (`work/lead/check_ast_blind_spots.py`). What the 100 % does not cover is in M-1.

### 7.5 Live endpoints (`logs/live/live_supply_chain_check_2026-12-04.log`, 2026-12-04 ~17:40 UTC)

| URL | `curl` | Python `urllib` | vs GitHub Release asset |
| --- | --- | --- | --- |
| `seallink.org/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.md` | 200, `text/markdown`, `immutable` | 200 with a non-default User-Agent; **403 (Cloudflare 1010) with urllib's default UA** | `91a5ad38…b553a` = asset = `.sha256` asset = GitHub API digest |
| `…/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20.html` | **308** → `/releases/v1.0.0-draft.20/seallink-spec-v1.0.0-draft.20`, then 200 | same (follows) | `e4fc912f…fd311` = asset; **no CDN injection** (byte-identical) |
| `…/v1.0.0-draft.19/seallink-spec-v1.0.0-draft.19.md` | 200 | 200 (custom UA) | **`fbd4d8a018cae8069f424a44129866ed76628060569207e076be37b3e75a4aed`** = draft.19 asset = value in the brief |
| `…/v1.0.0-draft.19/seallink-spec-v1.0.0-draft.19.html` | **308** → extensionless path, then 200 | same | `193c00a2…87a99` = draft.19 asset |
| `seallink.org/decisions/` | 200; renders `1.0.0-draft.20`; links `ADR-021-self-describing-0x13-and-0x0c-recovery.html` (308 → extensionless, 200, describes the 78-byte `0x0c`); old ADR-021 file name gone | | |
| `…/v1.0.0-draft.20/conformance/schemas/chainview.schema.json` | 200, `application/schema+json; charset=utf-8`, `nosniff`, CORS `*`, `immutable`; `$id` == URL | 200 (custom UA) | byte-identical to the tag (`b15f22b5…a057`) |
| all 16 schema endpoints of draft.20 and of draft.19 | 200, JSON content type, `$id` == URL | | byte-identical to `git show <tag>:<path>` |
| Archive sweep, every GitHub release (17 tags) | `.md`: 16/17 identical; **draft.1 → 404**. `.html`: draft.8–draft.19 identical; **draft.3–draft.7 differ** from the release assets (L-3) | | |

UA matrix on a schema `$id` URL: `Python-urllib/3.12` and `/3.14` get **403**. python-requests, Go, reqwest, Wget, curl, node, axios, Java, okhttp, a browser UA and an empty UA all get 200.

### 7.6 GitHub state (`logs/github/`)

- **Runs.** Release run `47369125601` (tag `v1.0.0-draft.20`) and CI run `47369115134` (`main`) were both green on **attempt 1**.
  - Release-run durations: lint 11.6 min; full-mode verifier logic 70.5 min and refusal-return 57.2 min; the vectors-only jobs took 6–22 min.
  - The draft.20 Release was published 17:12:25Z, `prerelease: true`, `immutable: false`.
- **Protections.** `rulesets` = `[]`, `rules/branches/main` = `[]`, environments = 0, `branches/main.protected = false`.
- **Pinned actions.** The five pinned action SHAs are the upstream tags named in the comments: checkout v4.4.0, setup-python v5.6.0, upload-artifact v4.6.2, download-artifact v4.3.0, wrangler-action v3.15.0.

### 7.7 Consolidated PoC run (`python3 audit-artifacts/draft20-cold-pre-rc1/run_all_pocs.py --jobs 4`)

**71/76 PoCs print `CONFIRMED`** on `e28f381`, with **0 errors** (`logs/pocs/SUMMARY.md`, one log per PoC in `logs/pocs/`). This includes the 4 carried-over draft.19 PoCs in `work/regression-d19/`.

The 5 that print `NOT REPRODUCED` are regression PoCs whose purpose is to show a draft.19 defect is **fixed**:
- `logs/poc_regress_b1_mode4_third_party_closure.py` (B-1);
- `contracts/poc_b4_regression_assent_backdating.py` (B-4);
- `guardianship/poc_regress_h4_name_only_issuer_pin.py` (H-4);
- `identity/poc_regress_h5_h6.py` (H-5/H-6);
- `identity/poc_regress_locator_registry_ssot.py` (M-31).

Re-running the same command on a later draft shows which findings were fixed.

## 8. Verified clean: what holds at this tag

Each item names how it was checked. Details are in §7 and in the slice reports.

- **Identity and reproducibility.**
  - Tag, commit and tree equal the brief; the tag and commit signatures are good.
  - `speclint` reports 0 errors in both modes, with 0/10 meta-tests under `--vectors-only`.
  - The NDJSON is byte-identical: 2857 rows, `82ca338f…5c87`.
  - Two-seed vector determinism holds.
  - The bundle and site builds are deterministic and equal the GitHub assets and seallink.org.
- **Live evidence.** I parsed the 19/19 provenance transactions with my own parser and re-ran the live two-node nc28.0 regtest independently: 1350.74 s, tip 1320, **209/209 verdict leaves identical**. `SHA256SUMS` and the 21/21 artifact pins match. The p2a-regtest is unchanged since draft.2 and its hashes match.
- **Mutation audit.**
  - Every published number reproduces exactly: verifier vectors-only 2973/3596, ref vectors-only 516/1223, ref full 1223/1223, adapter 167/167, and verifier full boundary 401/401, wrong-code 865/865 and refusal-return 1345/1345, all with 0 timeouts.
  - The gate's floor and timeout enforcement works (T1–T4).
  - `--vectors-only` is pure: no self-tests or meta-tests run.
  - The four named AST blind spots are closed.
  - *Not* verified: that the 100 % means what the release notes imply (M-1).
- **rc1 gate mechanics.** The gate is cycle-free, has no regex bypass, and fails closed on 11/11 single-input corruptions for both spellings, in both workflows (§6).
- **Live endpoints.**
  - The draft.20 and draft.19 `.md` and `.html` on seallink.org equal the GitHub Release assets and their `.sha256` assets. draft.19 `.md` = `fbd4d8a0…a4aed`, exactly as in the brief.
  - No CDN HTML injection was found.
  - All 16 `$id` schema endpoints of draft.20 and draft.19 return 200 with JSON content types and are byte-identical to the tags.
  - `chainview.schema.json` is served as `application/schema+json` with `nosniff`, CORS `*` and an `immutable` cache header.
  - `/decisions/` renders `1.0.0-draft.20` and the ADR-021 page.
- **CI history and pinned actions.** The draft.20 Release and CI runs were green on attempt 1, so draft.19 H-16 is fixed. The five pinned action SHAs equal the upstream release tags.
- **Wire feasibility at the maxima** (brief item 1):
  - 32-of-32 BIP-340 `end/1`, `log-revocation/1` and `log-reinstatement/1` take 13,118–13,200 B of their 16,384 B (≈ 3.2 KB margin). Prose, registry and reference cap the same canonical bytes.
  - The 8 × 32-of-32 ward `assent/1` is 75,531 B and `termination/1` 83,097 B against 131,072 B (≈ 55 KB payload headroom). Prose, schema and registry state the same numbers.
  - `guardian/1` fits, but with only 50–342 B to spare.
  - `0x0c` is 78 B (`PUSH70`, version 0x01, `loc_type` 0x00) and `0x13` 82 B (`PUSH74`), both ≤ 83 B. Prose, registry, vectors, the reference encoder/decoder and the live chain agree; all 72 allowed (action, `loc_type`) pairs are ≤ 82 B.
  - A maximal 4 MiB Tier-2 page can be built if page boundaries are aligned. `parent_coinbase_hex ≤ 2,000,000` and `chain_branch ≤ 30` match consensus.
  - The exceptions are B-6 (the other Tier-2 caps), B-7 (log-fraud chain) and L-17.
- **Closed schemas.** All 16 documents are Draft 2020-12 and metaschema-valid, and every `$ref` resolves. The wire and profile schemas are closed except two documented extension points: owner-defined name-value members (SL-IDEN-002) and per-action `arguments`, which are validated against the registry `args_schema` (`work/lead/check_schema_closure.py`). The open runner-contract slots are H-13.
- **Draft.20 decisions that hold under attack.**
  - D20-DEC-1: 0/13 third-party Mode-4 closures.
  - D20-DEC-2: the anchor is policy-only and a presenter-supplied anchor is refused `WIRE_MEMBER`.
  - D20-DEC-3: the seq cap is consistent everywhere.
  - D20-DEC-4: 454 consensus-equivalent witness malleations across 17 template branches change no verifier-visible state.
  - D20-DEC-6: all 12 back-dating variants are refused.
  - D20-DEC-7: zero-authority tenures are applied without hurting lawful successors.
  - D20-DEC-8: the 78-byte self-describing `0x0c`, `aborted_rec_invalid` keeping `B_k`, and the minimal `{origin/1, B_k}` backup all work.
  - D20-DEC-9: pins carry registration everywhere; 16 KB envelopes fit.
  - D20-FIX-06: halt closures survive renumbering.
  - D20-FIX-09: strangers' and mempool frames are ignored by the cold observer.
  - D20-FIX-23: raw-bytes binding.
  - H-5/H-6: device trust-root pin and `0x0b` checks on `expected_policy`.
- **Documentation consistency.**
  - No document claims the Go + Rust gate is met; `independent-verification.json` is absent.
  - Every published count reconciles with the tree, except the "100 % closed" claim (L-19).
  - The ADR index is consistent.
  - 0 unknown rule IDs or refusal codes appear in the ADRs, and all 77 section references resolve.

## 9. Draft.19 regression status (my previous audit of `fe8cc22`)

Regression control: all 128 of my draft.19 PoCs were re-run on draft.20 — 19 still CONFIRMED, 83 NOT REPRODUCED, 26 crashed on changed APIs. The slice reviewers ported or re-derived every BLOCKER/HIGH seed; a "fixed" status means fixed in prose + reference, with vector coverage noted where missing.

| draft.19 | Status on draft.20 | Where |
| --- | --- | --- |
| B-1 Mode-4 genesis fraud kills any log | **FIXED** (0/13 third-party closures) | logs |
| B-2 presenter-supplied `TrustedEpochAnchor` | **FIXED**; provenance gap remains (M-12). Its draft.19 PoC's CONFIRMED is a false positive: the code changed to `WIRE_MEMBER` | logs |
| B-3 unsigned `OP_IF` selector malleability | **FIXED** (CastToBool; 454-witness sweep clean) | ledger |
| B-4 assent back-dating | **FIXED** (residual L-13) | contracts |
| B-5 name-history authorship three ways | **PARTIALLY FIXED**: (a) fixed but unpinned; (b) Tier-2 still bricks (H-6); the new classification splits Tier-1 (B-2) | ledger |
| B-6 ex-guardian burns successor slot | **FIXED** but unpinned (M-14) | guardianship |
| B-7 guardian `0x13` in handover block | **FIXED** | custody |
| B-8 one tx blocks `0x0c` recovery | **PARTIALLY FIXED**: (b) fixed; (a) open via non-canonical DROP runs (B-2); (c) open (B-3) | custody |
| B-9 `0x0c` not self-describing | **FIXED** (78 B frame); the fix introduced H-4 | custody |
| H-1 superseded owner-authored values | FIXED | ledger |
| H-2 Tier-2 bare-multisig output refused | FIXED | ledger |
| H-3 Tier-2 caps below consensus | PARTIALLY FIXED → **B-6** | ledger |
| H-4 name-only issuer pins | FIXED (unpinned, M-14) | guardianship |
| H-5 device statements without trust-root pin | FIXED | identity |
| H-6 `expected_policy` skips `0x0b` | FIXED (bip340 path; unpinned) | identity |
| H-7 single-use double execution across reorg | PARTIALLY FIXED: depth 1 fixed; depth 2 → **B-4** | grants |
| H-8 session `extend` overwrites opener seal | FIXED | grants |
| H-9 16384 history cap | PARTIALLY FIXED: non-retroactive count; unpinned (M-7) | ledger |
| H-10 majority opening as hidden input | PARTIALLY FIXED → **B-5** | guardianship |
| H-11 authority `0x0b(cred)` bricks status spine | FIXED | contracts, guardianship |
| H-12 undocumented automaton caps | PARTIALLY FIXED: (b), (c) fixed; (a) raised but unstated (M-5) | custody |
| H-13 thief vetoes rescue after matured `0x13` | PARTIALLY FIXED: window reduced to the maturity block; documented in SPEC-04:253, contradicted by ADR-021:42 | custody |
| H-14 cold adapter mempool `0x13` DoS | FIXED for strangers and the mempool; tracked-lineage residual → H-5 | custody |
| H-15 rc1 gate unsatisfiable / `rc.N` bypass / self-attested | PARTIALLY FIXED: cycle-free and `rc.N` gated (§6); self-attested → **H-2** | lead |
| H-16 vectors-only gate flaky | **FIXED** (timeouts fail closed; green on attempt 1; 0 timeouts locally) | lead |
| H-17 signed-tag gate only in workflow | **STILL OPEN** → **H-3** | lead |
| H-18 vectors don't pin SPV / attenuation / ward checks | PARTIALLY FIXED: AuxPoW slot, `eq` attenuation and ward gate now pinned; Merkle root not → **H-1** | lead |
| M-1 physical gate misses MTP | PARTIALLY FIXED: MTP monotone now; other impossibilities → H-14/H-15/H-16 | vectors-physical |
| M-2 site archive mutates bundles | PARTIALLY FIXED: draft.18 restored; draft.3–7 HTML differ (L-3) | lead |
| L-1 floor.json not enforced | FIXED (sub-key fail-open L-4) | lead |

Draft.19 MEDIUM/LOW items in other slices are tracked in each slice's §5.

## 10. Method, independence and limitations

- **Cold start.** Eleven slice reviewers covered:
  - wire/limits;
  - ledger/Tier-2;
  - the custody automaton;
  - guardianship;
  - `0x14` logs;
  - contracts;
  - grants/journal;
  - identity/services;
  - ADRs/maturity documents;
  - the runner/NDJSON contract;
  - the physical consistency of the vectors.

  I took CI, release, supply chain, live endpoints, the rc1 dry-run and mutation tooling myself. Reviewers worked from the tag's own content and their own experiments, wrote their candidate lists before opening my draft.19 seeds, and were barred from all other audit branches and artefacts. I did not read the other draft.20 audit branches on the remote either (`audit/draft20-cleanroom-{go,rust}`, `audit/draft20-standards-review`, and the pre-existing `audit/draft20-cold-pre-rc1`).
- **Interruption.** The first wave of reviewers (Fable 5.2) was cut off after 30–45 minutes by a usage limit. Fresh reviewers (Opus 5.5) took over the partial work, under an explicit rule to re-run anything they relied on (`work/CONTINUATION.md`).
- **Verification.** I re-ran every PoC cited for a BLOCKER or HIGH, read the cited prose and code for every BLOCKER, merged duplicates (B-2, B-8, H-12, M-21, M-32) and re-rated four items:
  - draft.19 H-3/H-7/H-10 → B-6/B-4/B-5, for the reasons given in each;
  - the vectors-physical VP-04 "BLOCKER" was folded into B-8.

  All PoCs were then executed together with `run_all_pocs.py` (§7.7).
- **PoC convention.** `work/<slice>/poc_*.py` is offline and read-only, drives the real reference or checks artifacts mechanically, and ends with `CONFIRMED: …` (exit 0) or `NOT REPRODUCED` (exit 1). Five regression PoCs intentionally print NOT REPRODUCED because the draft.19 defect they test is fixed (§7.7).py`. Four ledger/custody PoCs replay live nc28.0 regtest transcripts stored as fixtures; re-recording needs a local `namecoind`.
- **Severity scale** (as in draft.19):
  - **BLOCKER:** a defect in the normative artifacts or design whose correction changes verdicts on confirmed-chain facts, the wire format or the conformance contract after the freeze; or an exploitable break of a core guarantee.
  - **HIGH:** a serious security/interop defect or false assurance fixable without consensus changes.
  - **MEDIUM:** ambiguity, or a MUST with no vector.
  - **LOW:** editorial.
- **Limits.**
  - The GitHub runner itself (Python 3.12) and the Cloudflare deploy were not executed locally.
  - The `p2a-regtest` script was not re-run: it needs `coincurve` and the upstream test framework; its behaviour is covered by live Trace 03.
  - Verifier full-mode `logic` (985 sites) was still running locally at commit time; its result is taken from the green GitHub Release and CI runs.
  - Reviewers' "not covered" lists are in their reports.
  - Branch-protection settings beyond what a push-level token can read were not observable.

## 11. What must change before `v1.0.0-rc1` (in order)

1. **Protocol semantics** (prose + schema; each is a few sentences plus vectors):
   - **B-1:** bound `0x0b` cutoffs in Mode 2c/3 to breaks confirmed by `h_b`.
   - **B-2:** specify the consensus `CNameScript` grammar; classify by trailing script; value defects are inert, never truncation.
   - **B-3:** evaluate `0x13` consent before any `b2_reg` health check.
   - **B-4:** forbid `single_use` + `delegate` (one schema clause).
   - **B-5:** fail closed without the majority opening.
   - **B-6:** consensus-derived Tier-2 caps.
   - **B-7:** reconcile the log-fraud hop bound with the byte cap.
2. **Conformance contract (B-8, H-11 – H-16):**
   - Make every vector item carry its own id and expected class, and make the emitter assert them.
   - Fix the 17 ChainView negatives and the Step 11c fixture.
   - Document the runner defaults per runner and give the journal seeds closed schemas.
   - Repair the 5 unmineable and 101 self-funded fixtures and upgrade the physical gate.
   - Add the missing pins: Merkle-root same-depth negatives (H-1), the draft.20 guardianship mutants (M-14), the D20-DEC-6 MUSTs (M-18), and the first-refusal double-faults (M-27).
   - Regenerate the vectors and the NDJSON digest once, **then** run Go and Rust.
3. **Reference-only defects the vectors should pin** (H-4 – H-10): retroactive promotion, the cold-observer `0x13` budget, the Tier-2 binary-safe parser, framework assent anchoring, the `signer_class` bypass, the migration watermark, and the own-host control plane.
4. **Release gate and supply chain (H-2, H-3):**
   - Protect `main` (`ALLOWED_SIGNERS`) and add a `v*` tag ruleset.
   - Put the Cloudflare secret behind a `release` environment and enable immutable releases.
   - Make the Go/Rust gate execute the implementations, or verify signed attestations.
   - Pin `CONFORMANCE.md` / `OPEN-QUESTIONS.md` in the tree digest.
5. **Documents (M-32, M-33, L-18 – L-20):**
   - Correct the five ADR sentences.
   - Write one paragraph defining what rc1 freezes, what v1.0.0 additionally needs, and what is post-1.0.
   - Drop the "100 % closed" claim.

## 12. Executive verdict: **NO-GO for freezing `v1.0.0-rc1`**

Draft.20 is a large step forward. Seven of draft.19's nine blockers are fully fixed; the gate machinery is now sound; every number the project publishes reproduces bit for bit, including an independent live two-node nc28.0 run; and the owner's explicit wire-feasibility questions mostly come back clean. Freezing now would still lock in:

- **Two ways for an outsider or an ex-owner to destroy state permanently:**
  - a third-party kill of honest logs after the owner's prescribed compromise response (B-1);
  - permanent bricking of names and of custody recovery through consensus-valid scripts SealLink's grammar does not admit (B-2).
- **Two custody and authority failures:**
  - a one-transaction origin kill-switch for a key thief (B-3);
  - a forged autonomous binding when an optional opening is withheld (B-5).
- **A broken single-use guarantee** (B-4).
- **Two physically wrong limits** (B-6, B-7).
- **A conformance contract** that an honest Go or Rust team cannot reproduce from the documents (B-8).

None needs a consensus change and most are a few sentences plus vectors. Because they change wire caps, schemas, vector expectations or the NDJSON digest, they must land before the tag, and before the Go/Rust runs that will be measured against it.

**0 BLOCKERs was not the result.** Fix the eight blockers and the H-1/H-11–H-16 contract items, regenerate the vectors and the digest once, close H-3 in the repository settings, and the next draft has a realistic path to GO.
