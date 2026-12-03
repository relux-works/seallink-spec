# SealLink `v1.0.0-draft.19` — Cold-Start Pre-Freeze Audit (cold generalist)

- **Question:** beyond the still-open Go + Rust dual-implementation gate (`D19-DEC-10C`), is there any protocol, security, custody or supply-chain blocker that must be fixed before freezing `v1.0.0-rc1`?
- **Answer:** **Yes. NO-GO for `v1.0.0-rc1`.** **9** confirmed BLOCKERs, **18** HIGH, **36** MEDIUM, **12** LOW (§1.1). Every finding below has a runnable PoC that I re-executed myself on the tag.
- **Audited object:** tag `v1.0.0-draft.19` → commit `fe8cc226fa1f4105bb15206e7299936c70227b0c`, tree `efbe61b3b3217a58894163782efe01b04629dc6e` (both match the brief; tag signature good, ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`).
- **Branch / artifacts:** `audit/draft19-cold-generalist-4ada8464` (the unsuffixed name was taken on the remote by another audit during this session), everything under `audit-artifacts/draft19-cold-generalist/`. No existing repository file was modified.
- **Date:** 2026-12-03.

---

## 0. Method, independence, reproducibility

- **Cold start.** The slice auditors derived everything from the tag's own prose, schemas, registries, vectors, reference code and CI, and were barred from earlier audit reports and other audit branches; I did not read the other draft.19 audit branches that appeared on the remote during the session. Live checks used Namecoin Core `nc28.0` regtest, GitHub Actions and seallink.org.
- **Regression control.** Separately, I re-ran the 68 PoCs of my own draft.18 audit against the new tag: 51 no longer reproduce; 15 still do and are carried, unchanged, in `work/regression-d18/` (cited where they belong in §4–§5); 2 more still print `CONFIRMED` but are superseded here (the history cap → H-9; the cold-lineage lock-out, now answered by `TrustedEpochAnchor` → B-2).
- **How the work was split.** Nine slice auditors (ledger, custody, guardianship, logs, artifact/Tier-2, grants/journal/sessions, identity/services, wire/crypto/registries, ADR/docs) each read their normative text in full and returned findings with PoCs; I did the tooling/CI/release slice myself. I then **re-ran every PoC**, re-read the cited code and prose for every BLOCKER and most HIGHs, added PoCs of my own where a claim needed a stronger demonstration (B-2, H-18), merged duplicates and re-rated several items (ten slice-level BLOCKER candidates became nine: two custody candidates are B-8, and the artifact slice's candidate plus two ledger HIGHs on the same root are B-5; H-11 and H-13 were raised from MEDIUM). A dozen defects were found independently by two or more slices (noted in place). **Not done:** nothing was pushed to `main` or to tags and no GitHub-side exploit was attempted (H-17 is shown from configuration evidence).
- **PoC convention.** `work/<slice>/poc_*.py` is offline and read-only, drives the real reference (`tools/seallink_verifier.py`, `tools/seallink_ref.py`, `tools/nc_rpc_adapter.py`) or checks schemas/prose/vectors mechanically, prints its evidence and ends with `CONFIRMED: …` (exit 0) or `NOT REPRODUCED` (exit 1). `python3 audit-artifacts/draft19-cold-generalist/run_all_pocs.py` runs all of them and writes `logs/pocs/SUMMARY.md` — on a later draft the same command shows which findings were fixed. Two tooling PoCs read captured GitHub evidence from `logs/` (each takes `--online` to re-query), and one supplementary script (`work/ledger/supp_live_nc28_selector_consensus.py`) needs a local `namecoind`.
- **Severity.** BLOCKER = a defect in the normative artifacts (prose, schema, registry, vectors) or in the specified design whose correction changes verdicts on confirmed-chain facts or the conformance contract, or an exploitable break of a core guarantee (third-party bricking, revocation bypass, authority forgery, split-brain between conformant verifiers). HIGH = serious security / interop defect or false assurance that can be fixed without touching frozen wire or consensus rules (typically: reference contradicts clear prose in a security check, or a gate that passes while the guarded property is false). MEDIUM = ambiguity or drift two implementers would plausibly resolve differently, missing negative vectors for a MUST. LOW = editorial.
- **Environment note.** The machine's root disk was 100% full for the whole session; all work ran from a tmpfs clone and was pushed from there.

### 0.1 Baselines I reproduced (what does hold)

| Check | Result |
| --- | --- |
| `tools/speclint.py --require-jsonschema` | PASS, 0 errors: 11 docs, 123 rule IDs, 39 object types, 90/90 refusal codes, 15 schemas, 9 suites, 329 + 2522 + 15852 checks |
| `gen_vectors.py` under `PYTHONHASHSEED=1` and `42` | byte-identical, no diff against the committed vectors |
| `nc_rpc_adapter.py`, `seallink_verifier.py`, `seallink_ref.py` self-tests; `run_traces_regtest.py --self-check`; both `SHA256SUMS` | all PASS |
| `build_bundle.py --check`; site smoke build | PASS; the draft.19 bundle (`fbd4d8a0…a4aed`) is byte-identical across my local build, the GitHub Release asset and seallink.org |
| **Live two-node Namecoin Core `nc28.0` regtest**, `run_traces_regtest.py` | **PASS in 1198.7 s**: 9 traces, final tip 1147, 19/19 action bytes, per-action counts identical to the committed evidence; 168 of 169 verdict/status leaves identical (the one difference is a txid). `logs/regtest-rerun/` |
| Raw-tx provenance of the committed evidence | 19/19 raw transactions parsed with an independent parser; txids recomputed; action bytes match; the `0x13` frame script is 82 bytes |
| `mutation_audit.py --target ref --vectors-only` (45 min) | 266/1102 = 24.1%, as published (but see H-18 for what survives) |
| Pinned GitHub Action SHAs | all five map to the release tags named in the comments |
| `deploy-site` "trusted tools" isolation (local emulation) | speclint run from the staged `origin/main` copies imports nothing from the tag tree |

What does **not** hold at the tag is in H-15…H-18 and M-1, M-2: the Release and CI runs for this very commit were red on first execution, the rc1 gate cannot pass as coded, and the conformance vectors do not pin several core checks.

---

## 1. Executive summary

draft.19 closed most of what the previous round reported and its baseline is solid: the linter is green, vectors are deterministic, the reference agrees with all 2495 runner-dispatched cases, and the live nine-trace `nc28.0` regtest reproduces exactly. The wire layer, the constraint algebra, the grant/journal core and the `8 × 32 / 128 KB` ward capacity held up under independent attack.

It is nevertheless **not ready to freeze**. Most of the nine blockers sit in machinery that draft.19 added or reworked — fraud-proof Mode 4 `cp_next_raw_hex`, `TrustedEpochAnchor`, canonical-template witness checks, the "chain-only" custody automaton, fail-closed truncation, unified name-history authorship:

- **Logs (B-1, B-2).** Anyone can permanently close any honest `0x14` log with a two-transaction fraud proof; and a log operator can wipe every inherited revocation through a hand-over, because the conformance contract makes verifiers accept an epoch anchor supplied by the presenter.
- **Ledger (B-3, B-5).** A single block producer can rewrite an unsigned witness byte and thereby burn a guardian slot, destroy a single-use grant or break a name's custody chain; and the "unified" name-history rule still has three incompatible definitions, so a previous owner can brick a name and Tier-1 and Tier-2 disagree on the same chain.
- **Contracts (B-4).** Assents of autonomous parties are not anchored, so a retired — even formally revoked — key can sign a back-dated assent to any contract hash someone anchored earlier.
- **Guardianship and custody (B-6 … B-9).** An ex-guardian can retroactively burn a successor's slot and void concluded ward contracts; a guardian can capture the ward's origin at emancipation with one same-block transaction; the party recovery is meant to defeat can block it forever with one transaction; and a `0x0c` recovery with a defective target is a permanent dead end that only a wire-format change fixes cleanly.

Each of these is either written into the normative text, schemas or published vectors, or follows from them; fixing any of them after a freeze changes verdicts on immutable history or the wire/conformance contract.

The assurance tooling also overstates what it proves: the rc1 dual-implementation gate cannot pass as coded (and is skipped for `-rc.N` tag names), the "honest vectors-only" mutation gate was red on this very tag and went green on an unchanged retry, the signed-tag gate lives only in the workflow file the tag itself supplies, and core checks (Merkle-root comparison, AuxPoW slot checks, `eq` attenuation, the ward gate at 15 of its 17 call sites) can be removed without failing a single published vector — the vectors being the only oracle the Go and Rust implementations will have.

### 1.1 Findings at a glance

| ID | Sev. | Area | Finding |
| --- | --- | --- | --- |
| B-1 | BLOCKER | logs | Any third party permanently closes any honest `0x14` log (Mode 4 genesis `cp_next_raw_hex` never binds `log_id`) |
| B-2 | BLOCKER | logs | Presenter-supplied `TrustedEpochAnchor`: revocation wipe via dishonest hand-over and `LOG_COMPROMISED` bypass; required by a published ADMIT vector |
| B-3 | BLOCKER | ledger | Unsigned `OP_IF` selector byte (rewritable by a block producer, same txid) burns guardian slots, destroys single-use grants, breaks name custody |
| B-4 | BLOCKER | contracts | Autonomous-party assents are not anchored: back-dating by a retired / `0x0b`-broken key or a late counterparty |
| B-5 | BLOCKER | names | `SPEC-02 §3.3` authorship rule specified three ways: previous owner bricks a name; Tier-1 / Tier-2 split; `0x0b` on a rotation silently ignored |
| B-6 | BLOCKER | guardianship | Ex-guardian retroactively burns the successor's slot and voids anchored ward contracts |
| B-7 | BLOCKER | custody | Guardian captures the ward's origin with a `0x13` in the handover block |
| B-8 | BLOCKER | custody | One transaction by the hostile key holder permanently blocks `0x0c` recovery |
| B-9 | BLOCKER | custody | `0x0c` is not self-describing: defective or late recovery is a permanent dead end (wire-format fix) |
| H-1 | HIGH | names | Checks on superseded owner-authored values differ between `resolve_name`, the grant walk, Tier-2 and prose (one stray NIP-05 name kills all grants) |
| H-2 | HIGH | Tier-2 | Consensus-valid name tx with a bare-multisig output is refused |
| H-3 | HIGH | Tier-2 | Wire caps below consensus limits: valid headers / updates are unrepresentable |
| H-4 | HIGH | origin | Name-only issuer pins follow the name across re-registration |
| H-5 | HIGH | identity | Device-signed statements admitted with no trust-root pin (4 ADMIT vectors) |
| H-6 | HIGH | identity | `expected_policy` path skips `0x0b` / role closure |
| H-7 | HIGH | grants | `single_use` grant executes twice across a reorg while reserved-unsettled |
| H-8 | HIGH | sessions | `extend` overwrites `opener_auth_seal`; opener's token survives revocation |
| H-9 | HIGH | names | 16384 history cap: retroactive cliff for "eternal" facts, absent in Tier-2, 4096 in the harness, unpinned |
| H-10 | HIGH | custody | Majority opening is a hidden input: one chain, two autonomous bindings |
| H-11 | HIGH | origin | Authority's `0x0b(cred)` irrecoverably bricks already-anchored status-spine records |
| H-12 | HIGH | custody | Undocumented walk caps become permanent `ORIGIN_STATUS_INCOMPLETE` |
| H-13 | HIGH | custody | Thief vetoes every rescue after a matured hostile `0x13` ("zero stolen-`P_1` deadlock" is false) |
| H-14 | HIGH | adapter | 64 stranger mempool txs make every cold `ChainView` `CHAIN_UNHEALTHY` |
| H-15 | HIGH | release | rc1 Go + Rust gate: unsatisfiable, fail-open by tag name, self-attested |
| H-16 | HIGH | CI | Vectors-only mutation gate is wall-clock dependent (red on the tag, green on retry) |
| H-17 | HIGH | supply chain | Signed-tag gate only inside the tagged workflow; no ruleset / protected environment |
| H-18 | HIGH | conformance | Published vectors do not pin Merkle-root, AuxPoW, `eq` attenuation or ward-gate checks |
| M-1 … M-36 | MEDIUM | — | §4 (2 tooling, 9 wire, 9 runner-contract / refusal-order, 13 protocol semantics, 3 documents) |
| L-1 … L-12 | LOW | — | §5 |

## 2. BLOCKER findings

### B-1 — Any third party can permanently close any honest `0x14` log (Mode 4 genesis `cp_next_raw_hex` never binds `log_id`)

*(logs slice LOGS-01; code path and schema re-read by me)*

- **Design.** `spec/SPEC-05-contracts-and-credentials.md:205` accepts, for `seq == 1` with `cp_prev` omitted, a fraud proof whose `cp_next_raw_hex` "matches the confirmed `0x14` commitment on a tx spending `genesis_seal_outpoint` and fails `SPEC-01` wire/schema validation". `:197` says the log's issuer identity "is derived from … `cp_next.issuer` in Mode 4" — impossible when `cp_next` is unparseable bytes and there is no `cp_prev`. `schemas/log.schema.json:521-554` allows exactly this shape. `SPEC-05:208` makes every verified proof a durable `LOG_COMPROMISED` closure that blocks "100% of acts, releases, and credentials of `log_id`"; `registry/refusal-codes.json:72` marks it `creates_closure: true, retryable: false`.
- **Reference.** `tools/seallink_verifier.py:9360-9366` takes `log_id`, `role` and `genesis_seal_outpoint` from the proof; with no parsed checkpoint `target_issuer_cp` is `None`. The genesis raw-hex branch (`:9942-9953`) checks only that the *proof's own* `genesis_seal_outpoint` tx satisfies Profile W, that `cp_next_txid` spends it with a `0x14` frame committing `SHA256(cp_next_raw_hex)`, and that the bytes fail wire validation. `compute_log_id` is never reached. `:10016-10023` then closes whatever `log_id` the proof names.
- **Attack.** The attacker funds a throw-away output with their own key, spends it in one transaction carrying `SLNK 0x14` over the hash of `{"not":"a checkpoint"}`, and publishes an (unsigned, per `:197`) fraud proof whose `log_id` is the victim's. Cost: two transaction fees; no victim key, no cooperation. Every verifier that processes the proof durably refuses every credential, notary act and release of the victim's log, forever.
- **PoC.** `work/logs/poc_mode4_genesis_rawhex_unbound_logid.py`:
  ```
  [before] victim credential: ADMIT None
  [attack] verify_log_fraud: ADMIT None closure_cause=LOG_COMPROMISED log_id=3c6846660e…
  [after ] victim credential: REFUSE LOG_COMPROMISED
  ```
  The published suite has only REFUSE cases for this sub-mode (`d19-mc5-fraud-m4raw-gen-bad-witness-refuse`, `d19-mc5-fraud-inv-chain-raw-hex-valid-cp-refuse`), so nothing would have caught it.
- **Why it cannot wait.** The closure is permanent and local: verifiers that saw the proof and verifiers patched later disagree forever, and the fix changes the `seallink-log-fraud/1` schema.
- **Minimal fix.** In the Mode-4 schema variant require `cp_prev` + `cp_prev_txid` whenever `cp_next_raw_hex` is present (a malformed *genesis* checkpoint means the log never validly started — there is nothing honest to protect), and refuse the shape at `seallink_verifier.py:9942`. Alternative: add `issuer {name, registration}` to that variant and require `compute_log_id(…, genesis_seal_outpoint) == log_id` before any closure. Add the attack above as a REFUSE vector with zero journal writes.

### B-2 — A presenter-supplied `TrustedEpochAnchor` lets a log operator wipe every inherited revocation and bypass a `LOG_COMPROMISED` closure — and a published ADMIT vector requires honouring it

*(logs slice LOGS-02, extended by me with the dishonest-handover variant)*

- **Prose.** `SPEC-05:155`: `TrustedEpochAnchor` is "an optional local policy input"; `:158`: verifiers "MUST pin `expected_log_id` (or `TrustedEpochAnchor`) in verifier policy"; `:179`: on handover `cp_1.denials_root` must match the *verified* terminal predecessor payload, "refusing `LOG_COMPROMISED` if any predecessor `log_id` is closed".
- **Conformance contract says otherwise.** `schemas/runner-contract.schema.json:588-644` puts `trusted_epoch_anchor` inside `LogCtx`, described (`:591`) as the "proof context passed alongside `log_tracked` credentials, notary acts, and releases". The `credential` / `notary_act` / `release` runners have no policy input for it (`vectors/RUNNERS.md:185-187`). Published case `d19-mc5-sri-cross-handover-tea-admit` (runner `notary_act`, expected ADMIT) carries the anchor in `log_ctx`; with the anchor removed the reference returns `REFUSE CHAIN_FRAME_INVALID`. A clean-room verifier must therefore accept anchors that arrive with the item.
- **Reference.** `tools/seallink_verifier.py:10072`: `eff_anchor = trusted_epoch_anchor if … else log_ctx.get("trusted_epoch_anchor")`. When the anchor matches the current log and no `predecessor_chain` is supplied, `:8912-8913` takes `predecessor_terminal_denials_root` from the anchor itself and skips `_authenticate_predecessor_chain` — the only place where predecessor closures and the inherited `denials_root` are checked.
- **Consequences (all demonstrated).**
  1. *Revocation wipe.* Log `L1` ends with a non-empty denial SMT. Whoever holds the role and seal keys hands over to `L2` whose signed `seq = 1` checkpoint declares `predecessor_terminal_denials_root = SMT_EMPTY_ROOT`. A self-verifying cold verifier given `predecessor_chain` refuses (`CHAIN_FRAME_INVALID`). The same verifier **ADMITs** when the presenter attaches a self-made anchor for `L2` — stateless, with a journal, and with `expected_log_id` pinned to `L1`.
  2. *Closure bypass.* A verifier holding a durable `LOG_COMPROMISED` closure on `L1` refuses `L2` items via `predecessor_chain` (as vector `d13-mk-handover-closed-predecessor-log-refuse` demands) but ADMITs them with a presenter anchor, again even with `expected_log_id = L1`.
- **PoCs.** `work/logs/poc_tea_presenter_wipes_inherited_denials.py` (mine: variants A0–A5, B0–B3 and the vector dependency), `work/logs/poc_tea_presenter_closure_bypass.py`, `work/logs/poc_tea_presenter_supplied.py`.
  ```
  B0 dishonest handover, pred_chain (self-verifying)     : ('REFUSE', 'CHAIN_FRAME_INVALID')
  B1 dishonest handover, presenter TEA, no journal state : ('ADMIT', None)
  B3 dishonest handover, presenter TEA, expected_log_id=L1: ('ADMIT', None)
  A1 honest handover, pred_chain, L1 closed              : ('REFUSE', 'LOG_COMPROMISED')
  A3 presenter TEA, L1 closed, expected_log_id = L1      : ('ADMIT', None)
  ```
- **Why it cannot wait.** Non-equivocating revocation is the purpose of the `0x14` log; the bypass is written into the closed runner-contract schema and a positive vector that the Go and Rust implementations must pass.
- **Minimal fix.** Remove `trusted_epoch_anchor` from `LogCtx`; add a verifier-policy input to the three item runners (as `GatekeeperPolicy.trusted_notaries[].trusted_epoch_anchor` already does, `profiles/PROFILE-artifact-v1.md:27`); delete the `log_ctx` fallback at `:10072`; make the anchor branch at `:8912` still consult journal closures for `anchor.predecessor_log_id`; move the two `d19-mc5-sri-*tea*` cases to the policy input and add the B1 scenario as a REFUSE vector.

### B-3 — Unsigned `OP_IF` selector bytes decide Profile W, guardian-slot state, single-use seals and name authorship; a block producer can rewrite them without changing the txid

*(ledger slice LEDGER-01; live `nc28.0` check re-run by me)*

- **Consensus fact (verified live).** On P2WSH v0, `MINIMALIF` is relay policy, not consensus. `work/ledger/supp_live_nc28_selector_consensus.py` on a private `nc28.0` regtest node: a spend of the exact SealLink `single_use_1_of_2` script with selector `00` instead of `""` (or `02` instead of `01`) is rejected by `testmempoolaccept` ("OP_IF/NOTIF argument must be minimal") but **mined and confirmed** via `generateblock`; canonical and rewritten transactions have the **same txid** (the witness is not signed over). A block producer can therefore rewrite the selector of anybody's transaction.
- **The spec gives the selector two incompatible meanings.** Script semantics (`CastToBool`): `spec/SPEC-02-ledger-and-names.md:100`, `:117`, `spec/SPEC-04-origin-and-guardianship.md:125`. Exact bytes: `SPEC-02:197` ("exact branch selector item(s) (`"01"` / `""`)"). The reference does both: `tools/seallink_verifier.py:2528`, `:2531`, `:2537`, `:2552`, `:2558` require `in ("01", "")`, while `:2596` and `:4910` use `cast_to_bool`. The cold adapter additionally reads a "sighash byte" from every DER-shaped witness item including the selector (`tools/nc_rpc_adapter.py:151-166`), and `seallink_verifier.py:2752-2755` requires all of them to be `0x01`.
- **Effects of one rewritten byte (all through the reference).**
  - A lawful `0x0e` guardian activation `[sig, "", "", ws]` → `[sig, "", "00", ws]`: the guardian-branch test still passes, Profile W fails, the slot becomes **`contested_burned`** (`:6958-6962`) and needs a `0x0f` roster transition by disposer + arbiter to recover.
  - A lawful `0x11` single-use spend with selector `00`: `CHAIN_TX_CONSTRUCTION` forever; the seal is already spent, so the grant is destroyed without effect.
  - A name owned by an `OP_IF` policy (`arbiter_or_both`, `either_of_2` with a `BranchKeySpec`): a truthy DER-shaped selector ending `0x81` makes an owner-signed `SIGHASH_ALL` update non-owner-authored; on a transfer `custody_broken = True` permanently (`SPEC-02:147`).
  - A signer colluding with a block producer can split prose-following (`CastToBool`) and reference-following (exact bytes) verifiers on demand.
- **PoC.** `work/ledger/poc_witness_selector_malleability.py` (sections A, B, C) and the live transcript `work/ledger/supp_live_nc28_selector_consensus.observed.txt`. Published vectors pin only the truthy `02` case (`d19-mc2-wit-*-bad-sel`).
- **Why it cannot wait.** It is permanent state corruption by a single block producer (a far weaker adversary than a mining majority — censorship is temporary, this is not), the prose contradicts itself, and five published vectors pin the unsafe reading.
- **Minimal fix.** Define selectors by `CastToBool` in `SPEC-02:197` (any consensus-valid encoding selects the branch that consensus executed); change the five `in ("01", "")` tests; derive `sighash_bytes` only from the signature positions of the parsed template; flip the five `*-bad-sel` vectors and add `00` / `80` positives for `0x0e` and `0x11`.

### B-4 — Contract assents of autonomous parties are not anchored: a retired — even `0x0b`-broken — key, or simply a late counterparty, can back-date an assent

*(grants slice GRANTS-01)*

- **Design.** For an anchored contract every assent is evaluated "at `h_anchor`" and "`h_anchor < h_c` survives" (`spec/SPEC-05-contracts-and-credentials.md:45`); freshness is compared only with the anchor's block time (`:46`). The `0x07` anchor commits to `contract_id` — the hash of the *unsigned* contract — and can be broadcast by anyone (`tools/seallink_verifier.py:7459-7477` checks frame + Profile W only). The spec closes the resulting hole **for wards only**: `:59` requires each ward assent to be committed on chain at `h_assent <= h_anchor`, "preventing former guardians from backdating a forged ward assent". For autonomous parties `assent_output` is a MAY (`schemas/contract.schema.json:114`) and the string `assent_output` does not occur in the reference verifier.
- **Attack 1 — retired key.** Mallory `0x07`-anchors a contract naming `id/alice` while Alice's `link.grant` is `K_old`. Alice later rotates to `K_new`. Whoever holds `K_old` afterwards signs "Alice's" assent with `issued_at` just before the anchor time → **ADMIT**.
- **Attack 2 — after a compromise break.** Same, and Alice publishes `0x0b(role = "grant", K_old, h_c = rotation height)`. Still **ADMIT**, because `h_anchor < h_c`. Alice can only stop it with `h_c <= h_anchor` — an anchor she cannot identify (it is an opaque hash on chain) — and that also kills every genuine assent she has made since. The `h_c` cutoff therefore gives no usable protection for contract assents.
- **Attack 3 — no key compromise.** A counterparty anchors Alice's proposal inside her 72 h window, then "accepts" 30 days later by back-dating its own `issued_at` / `expires_at` → **ADMIT**. The assent TTL does not bound when a contract is concluded; the counterparty holds a free, unlimited option.
- **PoC.** `work/grants/poc_assent_backdating_autonomous_party.py` (variants A, B, B2 control, C `assent_output` ignored, D late acceptance).
- **Why it cannot wait.** A sound fix changes which contracts count as concluded, so anything concluded under a frozen v1.0.0 would be re-judged.
- **Minimal fix.** Extend the ward rule at `:59` (and `seallink_verifier.py:7524-7550`) to every party of an anchored contract: a confirmed `0x01`/`0x02` commitment of `content_addr(assent)` at `h_assent <= h_anchor`; or make the `0x07` commitment cover the ordered assent content addresses. Either implement "`0x07` MUST spend `assent_output`" or delete the field.

### B-5 — The "unified" name-history rule (`SPEC-02 §3.3`) is still specified three ways: a previous owner can permanently brick a name, and Tier-1 and Tier-2 disagree on the same confirmed history

*(ledger LEDGER-02 / LEDGER-04 and artifact ARTF-01 / ARTF-17 — the two slices found both halves independently)*

`SPEC-02:139` requires ONE rule in "ALL SealLink layers … Tier-1 verifiers, and Tier-2 SPV verifiers". At the tag there are three.

- **(a) Frames on a `SIGHASH_ALL` owner rotation.** `SPEC-02:145` and `:250`: values and frames on a transfer (`new_spk != prev_spk`) are "completely inert … MUST NEVER permanently brick the name". `profiles/PROFILE-artifact-v1.md:71`: frames "are evaluated when authorized (… `prev_owner_sighash_all` on `OP_NAME_UPDATE`)" — which includes transfers — while claiming "100% Tier-1 parity". Reference: Tier-1 skips them (`tools/seallink_verifier.py:3081-3082`), Tier-2 evaluates them (`:11105`, `:11110-11127`).
  - A malformed or reserved frame placed by the *departing* owner on the transfer: Tier-1 ADMIT, Tier-2 `TICKET_PROOF_INVALID` for every page containing that update, forever.
  - A valid `0x0b` on the rotating update: Tier-2 reports an authorized break, Tier-1 records none. In Core this means an issuer who rotates the owner key and declares the compromise in one update — the natural incident response — gets **no break at all**: published vector `d11-release-0x0b-break-exact-hc-closed` flips from `CRED_ISSUER_CLOSED` to `ADMIT` when the same owner-signed update also rotates `owner_policy`. `SPEC-05:104` does not warn about it.
  - PoCs: `work/artifact/poc_t2_slnk_on_owner_rotation_split.py`, `work/ledger/poc_tier2_transfer_slnk_split.py`.
- **(b) Non-UTF-8 or non-minimally-pushed values on a non-owner-authored update.** `SPEC-02:145` names "invalid JSON" and "non-minimal pushes" as inert; `SPEC-02:131` and `:133` say any non-minimal push or unparseable name operation in history MUST refuse (`CHAIN_SCRIPT_UNSUPPORTED` / `NAME_HISTORY_UNAVAILABLE`). The reference bricks: `tools/seallink_ref.py:2486-2490` fails on `val.decode("utf-8")`, the adapter drops the entry and sets `history_truncated` (`tools/nc_rpc_adapter.py:1418-1437`), `seallink_verifier.py:2963-2965` then refuses live *and historical* lookups, and Tier-2 returns `TICKET_PROOF_INVALID` (`seallink_ref.py:4046-4049`).
  - Scenario: the seller (or the guardians at an emancipation handover, or a registrar) writes the 2-byte value `ff fe` — consensus-valid and standard — in the transfer. The incoming owner's name is dead at every reference-following verifier, including for facts older than the transfer; a prose-`:145`-following verifier treats it as inert. The control value `not json` (UTF-8) is inert everywhere.
  - PoCs: `work/ledger/poc_non_utf8_value_bricks_lineage.py`, `work/artifact/poc_non_utf8_value_bricks_name_both_tiers.py`.
- **Why it cannot wait.** Name history is immutable; whichever reading is frozen decides forever whether such names live, and today two conformant readings disagree. This is the same class as the name-history authorship problem draft.19 set out to close (`D19-DEC-3`).
- **Minimal fix.** (a) In `PROFILE-artifact:71` authorize frames on `OP_NAME_UPDATE` only when `owner_authored` and use `spv_res["owner_authored"]` at `seallink_verifier.py:11105`; decide and state in `SPEC-05 §4.1` whether a `0x0b` on a `SIGHASH_ALL` rotation is honoured or must be carried on a self-update. (b) Parse name pushes as bytes; treat a non-UTF-8 / non-minimal value as a *value-level* defect — inert when non-owner-authored, forward-only `NAME_VALUE_INVALID` otherwise — never as truncation; reconcile `SPEC-02:131`/`:133` with `:145`. Add both-tier vectors for a rotation carrying a valid, a bad-`h_c` and a malformed frame, and for a binary value on a transfer.
- **Related HIGH items** (same root, narrower): H-1, H-2, H-3 below.

### B-6 — A former guardian can retroactively burn the slot of their lawfully appointed successor and void already-anchored ward contracts

*(guardianship slice GUARD-01; slot-walk code re-read by me)*

- **Mechanism.** The slot walk re-verifies the incoming-guardian assent of *every earlier tenure* on every evaluation, and any failure is the terminal state `contested_burned` (`tools/seallink_verifier.py:6813-6822` for `0x12`, `:6886-6895` for `0x0d`). `_verify_guardian_incoming_assent` evaluates `0x0b` breaks on the guardian's own name at the appointment height (`:4696-4703`) — including breaks published years later. `retain_active` carries the burn into later roster revisions (`:7183-7189`). Prose: `spec/SPEC-04-origin-and-guardianship.md:130` (incoming assent "MUST additionally enforce `0x0b` compromise breaks"), `:138`, `:140` (any other spend of the vacant UTXO → `contested_burned`). Published vector `d17-mut-ga-0x0b-compromised-refuse` pins it.
- **Broken promise.** `spec/SPEC-05-contracts-and-credentials.md:45` and `SPEC-04:108`: later roster revisions or guardian key rotations "NEVER break already-concluded contracts".
- **Attack (trigger A).** `id/parent-a` held slot 1 from 749020, was halted at 749100, and `id/guardian-carol` was lawfully appointed to the same slot (`0x0d` @749110, `0x0e` @749260). At 750000 the ex-guardian publishes **one** owner-authored update on *his own* name carrying `0x0b(role = "grant", h_c = 749020)`. Result, live and at every historical height: slot 1 = `contested_burned`; Carol's live ward approvals → `GUARDIAN_INACTIVE`; a ward contract assent anchored at 749500/749510 under Carol's approval flips from `ADMIT` to `REFUSE GUARDIAN_INACTIVE`. Recovery needs `0x0f` + `0x0d` + `0x0e` by disposer and arbiter (two appointment delays), and the voided assents stay voided.
- **No key needed (trigger B).** The same happens once the ex-guardian's name lineage exceeds 16384 entries (see H-9). **No adversary needed (trigger C).** A `0x12`/`0x0d` mined after the 72 h window of the incoming assent spends the vacant UTXO and burns the slot.
- **Who.** The adversary is exactly the party the spec's own motivating example names — "a parent [who] loses parental rights" (`SPEC-04:13`).
- **PoC.** `work/guardianship/poc_exguardian_0x0b_burns_slot.py`.
- **Why it cannot wait.** The fix changes the slot state machine: v1.0.0 verifiers would compute `contested_burned` where fixed ones compute `active`, on immutable history.
- **Minimal fix.** In `SPEC-04 §3.4` and `trace_slot`: a failed incoming-assent predicate yields a *zero-authority tenure* (that guardian's approvals are void) and the UTXO walk continues to the next lawful spend; reserve `contested_burned` for on-chain structural defects. Evaluate each tenure's assent against breaks only for acts of *that* tenure. Replace the vector accordingly and add the successor-survives case.

### B-7 — A former guardian captures the ward's origin at emancipation with a `0x13` placed in the handover block

*(custody slice CUSTODY-01)*

- **Design.** The automaton is height-granular: "6-subphase per-height order (`1 -> 2 -> 2b -> 3 -> 4 -> 4b`, zero `tx_index` dependence)" (`spec/SPEC-04-origin-and-guardianship.md:253`); Phase 1 applies the emancipation handover for height `H` (`:254`), Phase 4 then applies every new `0x13` proposal confirmed at `H` (`:258`). A `0x13` is inert only if "the origin is NOT yet autonomous" (`:239`), and a `0x10` cancel on `B_1` is honoured only "under `eff_pol_1`" — the policy that authored `T_rebind` — or on `b2_reg` (`:251`). Reference: per-height `is_autonomous` (`tools/seallink_verifier.py:6233-6261`), Phase-4 precondition (`:6443-6450`), cancel check with `exp_prev_spk_hex = eff_spk_1_hex` (`:6106-6115`).
- **Attack.** Block `H` contains, in lineage order on the ward's name `B_1`: (1) a guardian self-update carrying `0x13` to the guardian's *own* name `B_2` (the guardian supplies the `T_offer` consent); (2) the guardian's lawful handover transfer to `subject_new_owner_policy`; (3) the subject's first self-update. Phase 1 makes the origin autonomous at `H`, so Phase 4 accepts the frame the guardian authored *before* handing over. Both cancel channels belong to the guardian; the subject's own `0x10` under its new key is ignored. After `D >= 144` blocks the verifier returns `ADMIT_AUTONOMOUS` for the guardian's name under the guardian's key — exactly the impersonation `:195` says State 4 exists to prevent. The guardian risks nothing (if the subject's update lands in a later block the frame is rejected); the only defence is a disposer + arbiter `0x0c` inside the window.
- **PoC.** `work/custody/poc_guardian_0x13_in_handover_block_captures_origin.py`:
  ```
  guardian 0x13 one block BEFORE the handover block : active_binding id/child-leo,   owner subject K_s,   rebind ['rejected']
  guardian 0x13 INSIDE the handover block           : active_binding id/guardian-b2, owner GUARDIAN key, rebind ['promoted']
    + subject's own 0x10(cand_id) under K_s         : active_binding id/guardian-b2, owner GUARDIAN key, rebind ['promoted']
  ```
- **Minimal fix.** A `0x13` is inert unless the State-4-establishing update precedes `T_rebind` in the registration's `updates[]` order (`:239`, verifier `:6443`); accept `0x10(cand_id)` on `B_1` from the current owner-authored successor policy, not only `eff_pol_1` (`:251`, verifier `:6112`); add the negative vector (the only same-block vector, `d12-h1-post-emancipation-0x13-0x10-cancel-admit`, has the subject authoring the frame).

### B-8 — The party recovery is meant to defeat can permanently block it with one transaction

*(custody slice CUSTODY-02 and CUSTODY-03)*

`SPEC-04:37` promises that guardian key loss or refusal "can never permanently lock a ward's identity"; `:192` that a State-3 former guardian "cannot block handover recovery"; `:210` that an unsupported script on `B_1` "MUST NEVER block maturation/promotion of a valid `0x0c` recovery"; `:251` that a `0x10` "immediately aborts `0x13` and restores `B_1`" and a `0x0c` "intercepts `0x13` cleanly". None holds against an active adversary.

- **(a) One unparseable update of `B_1`.** `:211` ("Zero truncation waivers … MUST ALWAYS fail closed") and `spec/SPEC-02-ledger-and-names.md:69`, `:133` ("unparseable history entry sets `history_truncated = true`") override `:210`. Starting from published case `d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10` (State 3, guardian's `0x10` correctly void, recovery ends `ADMIT_AUTONOMOUS`), the locked-out guardian adds **one** update of `B_1` — a non-UTF-8 value, a legacy P2PKH name output, or a hop through a non-template P2WSH. The real adapter marks the lineage truncated (`tools/nc_rpc_adapter.py:1418-1441`, `:1587-1589`) and the verifier returns `ORIGIN_STATUS_INCOMPLETE` forever (`tools/seallink_verifier.py:4933-4942`, `:6187-6195`). An honest custodian using a stock wallet triggers the same. Vectors `d17-mut-state3-truncated-tail-*` mandate it — the fail-closed rule introduced by `D19-DEC-3B` is what an adversary now triggers at will.
- **(b) `B_2`-side poison after the `0x13` was already cancelled or intercepted.** The automaton looks ahead over the `b2_reg` lineage to `min(deadline - 1, eval_h)` before it processes cancels (`seallink_verifier.py:6199-6212` vs Phase 3 at `:6370-6402`). One `0x15…0x1f` frame or unparseable update on `B_2` at any height up to `h_13 + D - 1` — ten blocks *after* the owner's `0x10`, or after a valid `0x0c` intercept, or even before `T_offer` — yields `ORIGIN_STATUS_INCOMPLETE`. Three published vectors mandate it (`d19-mc3-pending-reb-b2-truncated-in-window-incomplete`, `…-fwd-0x15-exact-win-end-incomplete`, `…-unavail-exact-win-end-incomplete`).
- **(c) No consent needed.** `:237` / `:260` are prose-mandated to fail closed when `b2_reg`'s history is truncated, and the test runs before the consent check (`seallink_verifier.py:5946-5947`): whoever can author one update on `B_1` (a thief of the hot key, a State-3 guardian) writes an *unconsented* `0x13` naming any stranger registration with a truncated lineage; a valid `0x0c` rescue ten blocks later still ends `ORIGIN_STATUS_INCOMPLETE`.
- **PoCs.** `work/custody/poc_unparseable_b1_update_blocks_recovery.py`, `work/custody/poc_0x13_window_b2_poison_after_cancel.py` (controls C1–C5 admit, attacks S1–S8 refuse).
- **Why it cannot wait.** The fix changes the normative meaning of `history_truncated` and flips five published vectors (`d17-mut-state3-truncated-tail-*` × 2, `d19-mc3-pending-reb-b2-*` × 3) on immutable histories.
- **Minimal fix.** An update the node returned in full but SealLink cannot parse is a *complete* history entry (`owner_policy.kind = "unsupported_script"` already exists in the schema and the verifier handles it — the PoC's control admits), non-owner-authored and custody-breaking; reserve `history_truncated` for data unavailability and scope `:211` to that. Check `b2_reg` lineage health only up to the height being processed and only while the transition is still pending; count `0x15` frames only inside `[h_offer, H]`; treat on-chain `B_2` corruption as `aborted_b2_invalid`. Flip the vectors. (This is the same root as B-5(b).)

### B-9 — `0x0c` is not self-describing: a matured recovery with an unknown or defective target is a permanent dead end

*(custody slice CUSTODY-04; the contradiction in prose was found independently by the docs slice, DOCS-04)*

- **Design.** `SPEC-04:208` requires custody state to be "a 100% pure function of blockchain data alone" and the table at `:223-225` lets a new `0x0c` supersede `active_binding(H, seq = k + 1)`. But a `0x0c` frame carries only a 32-byte commitment (`SPEC-02:212-216`) — unlike the 82-byte `0x13`, it does not name its target registration — so target invariants (`h_firstupdate <= h_rec`, self-funded, `link.origin`) can only be evaluated from off-chain JSON, *after* promotion. The reference aborts at the first maturity error (`tools/seallink_verifier.py:5723-5766`, `:6282-6285`).
- **Dead ends (all demonstrated).** (A) A matured `0x0c` over a garbage digest that nobody cancelled: a later valid `0x0c` (supersedes `H`, `seq + 2`) is never evaluated → `ORIGIN_STATUS_INCOMPLETE` forever. (B) The target's `FIRSTUPDATE` confirms one block after `T_rec` → `ORIGIN_BINDING_INVALID` forever (or `INCOMPLETE` if the JSON is withheld). (C) An honest rescue of a pending `0x13` that confirms one block late (at `h_13 + D`) → `ORIGIN_BINDING_INVALID` forever. Recovery ceremonies get exactly one shot; in State 3 nobody even holds a veto.
- **Prose contradicts itself on the outcome.** `SPEC-04:62` and `decisions/ADR-021-…:36` say a defective target "burn[s] recovery on `recovery_seal`" and the old binding `B_k` keeps admitting; `ADR-021:25` lists "refusing `ORIGIN_BINDING_INVALID` … (instead of burn recovery)" as a *rejected kill-switch*; `SPEC-04:208`, `:212`, `:225`, the reference and vectors `d17-b02-recovery-firstupdate-non-self-funded-burns` / `d14-b10-0x0c-candidate-firstupdate-after-hr-burned` promote and then refuse `ORIGIN_BINDING_INVALID` with `B_k` superseded.
- **PoCs.** `work/custody/poc_0x0c_unresolvable_preimage_dead_end.py`, `work/docs/poc_recovery_target_defect_burn_vs_promote.py`.
- **Why it cannot wait.** The clean fix is a wire-format change to the `0x0c` frame.
- **Minimal fix.** Make `0x0c` self-describing like `0x13`: `version ‖ commitment ‖ reg_txid(32) ‖ reg_vout_le32 ‖ loc 0x00` (a 78-byte script, within the 83-byte limit); evaluate target invariants on chain at maturity with an `aborted_rec_invalid` outcome that preserves `B_k`; then make `SPEC-04:62` and `:208`/`:225` say the same thing.

## 3. HIGH findings

### H-1 — Which checks apply to *superseded* owner-authored name values is unspecified; `resolve_name`, the grant role walk, Tier-2 and the prose give four answers

*(artifact ARTF-02 + identity IDENTITY-03)*

- **Prose.** `spec/SPEC-03-identity-and-custody.md:44`: historical updates "MUST pass the exact Namecoin prefix grammar and 520-byte JCS rules" (nothing about schema or key disjointness). `:23`, `:43`: of NIP-05 `names` only `"_"` is read and covered by disjointness. `profiles/PROFILE-artifact-v1.md:71`: every non-empty owner-authored value on every page must pass JCS, the closed schema *and* `SL-IDEN-003` disjointness.
- **Reference.** `resolve_name` checks JCS only on history (`tools/seallink_verifier.py:3052-3056`) and the full grammar on the target update (`:3024`); the grant role walk applies the full check, including curve and disjointness checks on *every* `names.*` entry, to every historical owner-authored update (`:3190-3192`, `:2891-2899`, `:3639-3642`); Tier-2 applies the full grammar to the whole history (`:11095-11103`).
- **Effects.**
  - A JCS-valid value that fails schema/disjointness (owner key reused as `link.grant`, `{"link":{}}`, `m.s == 0`, the alias `Link`, …), later superseded by `{}`: Tier-1 `resolve_name` ADMIT, Tier-2 `TICKET_PROOF_INVALID` forever (5/5 histories).
  - An organisation publishes a member's "nostr key" under `names.bob` that equals its own `link.grant` key (or is off-curve) and removes it ten blocks later: the name resolves and statements verify, but **every grant of the registration refuses `NAME_VALUE_INVALID` forever**; a prose-following verifier admits. No vector carries a NIP-05 name other than `_`.
- **PoCs.** `work/artifact/poc_t2_historic_value_validation_split.py`, `work/identity/poc_nostr_names_history_brick.py`.
- **Fix.** State one rule for superseded values (recommended: JCS + size only; full grammar on the latest owner-authored value) and apply it in all three code paths; restrict NIP-05 validation to `names._` or change `:23`/`:43` and the schema; add vectors for a superseded schema-invalid value and for an extra NIP-05 name.

### H-2 — Tier-2 refuses consensus-valid name transactions that carry a bare-multisig output

*(artifact ARTF-03; the ledger slice hit the same line)*

- `tools/seallink_ref.py:4044-4054` counts every non-witness output whose script starts `0x51`/`0x52`/`0x53` as a name output and requires exactly one. A standard bare `1-of-1 … 3-of-3` multisig change output starts with `OP_1..OP_3` = `0x51..0x53`. `profiles/PROFILE-artifact-v1.md:73`, `:84` promise "consensus-exact" verification and never say how to locate the name output; Tier-1 uses the output reported by `name_history` (`tools/nc_rpc_adapter.py:1412`).
- Effect: a transfer (seller-built) with such an output → Tier-1 ADMIT, every Tier-2 page containing it `TICKET_PROOF_INVALID`, permanently (4/4 cases; P2TR and P2A outputs are handled).
- **PoC.** `work/artifact/poc_t2_bare_multisig_output_refused.py`. **Fix.** Specify the locator (opcode + exact push/drop grammar of `SPEC-02 §3.2`), ignore other `0x51..0x53` scripts, add a vector.

### H-3 — Tier-2 wire caps are below Namecoin consensus limits: valid headers and updates cannot be carried by any schema-valid page

*(artifact ARTF-04)*

- `schemas/profile-artifact.schema.json:12` (parent coinbase ≤ 100 000 B), `:15` (`coinbase_branch` ≤ 32), `:69-71` (transactions ≤ 200 000 B), `registry/object-types.json:451` (page ≤ 1 MiB); the profile bounds only `chain_branch <= 30` (`profiles/PROFILE-artifact-v1.md:97`) yet requires contiguous headers and every update (`:54`, `:69`).
- A 101 kB parent coinbase, a 33-hash parent Merkle branch, or a 204 kB standard-weight name transfer all pass the spec's own consensus checks (and Tier-1), but the page is `WIRE_MEMBER`. A miner can make every name update in its block Tier-2-unprovable; a seller can do it with an ordinary relayed transaction.
- **PoC.** `work/artifact/poc_t2_wire_caps_below_consensus.py`. **Fix (wire limits — do it before the freeze).** Raise the caps to consensus maxima and size the page limit accordingly, or define an explicit "unrepresentable" outcome and drop the parity claim.

### H-4 — Name-only `trusted_origin_issuer_pins` follow the name string across expiry and re-registration

*(ledger LEDGER-10 and guardianship GUARD-08 — found independently)*

- `spec/SPEC-04-origin-and-guardianship.md:35` promises a `(name, registration)` pin but keeps `registration?` optional and a bare-name "backwards-compatible shorthand"; `tools/seallink_verifier.py:4913-4930` compares the registration only `if "registration" in pin`.
- If a trusted issuer's name ever lapses (36 000 blocks), whoever re-registers the spelling issues origins that a shorthand-configured verifier admits as certified (`ADMIT_WARD`), although `SPEC-02:28`, `:51` treat lineages as distinct identities and `SL-ARCH-001` requires local pins.
- **PoCs.** `work/ledger/poc_name_only_origin_issuer_pin_follows_reregistration.py`, `work/guardianship/poc_issuer_pin_shorthand_and_ignored_owner_policy.py`. **Fix.** Make `registration` required in prose, schema and constructor; delete the shorthand (there is nothing to be backwards-compatible with before 1.0).

### H-5 — Device-signed statements are admitted with no trust-root pin (four published ADMIT vectors)

*(identity IDENTITY-01)*

- `SPEC-03:103`: only a verifier "explicitly configured to obey `issuer`" is local; everyone else MUST refuse every device-signed statement. `:190`: every local device-signed statement MUST resolve `issuer` against `trust_root_pin`.
- Reference: `verify_statement` / `verify_cert_entry_proof` default `is_foreign_service = False` (`tools/seallink_verifier.py:11702`, `:11580`) and skip the pin check when no pin is given (`:11761`); `verify_owner_command` fails closed (`:4501`). `vectors/RUNNERS.md:51`, `:160` and vectors `d7-stmt-device-list-p256-admit`, `d14-b06-statement-config-section-l2-presence-admit`, `d14-b06-statement-profile-l1-exact-ceiling-admit`, `d15-hw-statement-fido2-up-admit` expect ADMIT without a pin.
- Effect: a host controlled by `id/alice` admits a `config-section` for its own `host_id` issued by unrelated `id/mallory` and signed by Mallory's own device. A clean-room verifier that passes the vectors is fail-open on the foreign-device ban.
- **PoC.** `work/identity/poc_device_statement_no_trust_root.py`. **Fix.** Refuse when `device_proof` is present and `trust_root_pin` is absent; make the pin a required runner input; fix the four vectors; add a negative.

### H-6 — The `expected_policy` path of `verify_statement` skips the `0x0b` break and durable role closure

*(identity IDENTITY-02)*

- `SPEC-03:102`: every live statement verification enforces both live `0x0b` breaks and durable `CRED_ISSUER_CLOSED`; `:196`: `root-rotate` is verified against the old pinned policy. Reference: with `expected_policy` supplied only the signature is checked (`tools/seallink_verifier.py:11811-11836`); the closure/`0x0b` checks (`:11932-11946`) are on the default path only.
- Effect: after the owner has published `0x0b` for a leaked grant key, the thief signs `root-rotate{new_role_policy = attacker}`; a host verifying against its pinned old policy admits it. Two published `CRED_ISSUER_CLOSED` vectors flip to ADMIT when `expected_policy` is added.
- **PoC.** `work/identity/poc_statement_expected_policy_skips_0x0b.py`. **Fix.** Run the closure lookup and `_is_policy_compromised_at` in the `expected_policy` branch; add the vector.

### H-7 — One `single_use` grant yields two admitted effects across a reorg while the first invocation is reserved but unsettled

*(grants GRANTS-11)*

- `SPEC-02:294-295` defines `ready_once` as "NOT yet settled in journal"; `SPEC-06:83` forbids a second execution. Reference: the unsettled lookup is by `invocation_id` only (`tools/seallink_verifier.py:12420`); consumption is derived from `settlement` entries only (`:1338-1346`).
- I1 with spend T1 is admitted at depth 1 and its effect is running (or the executor crashed → `UNCERTAIN`). A 1-block reorg confirms the conflicting T2 (`0x11` → I2): I2 is admitted. Any settlement of I1 or a `recovery` entry would have stopped it. Depth-1 reorgs occur naturally and a grantee can race T1/T2 to raise the odds.
- **PoC.** `work/grants/poc_single_use_double_exec_reorg_unsettled.py`. **Fix (journal-local).** At Step 5.6/6a refuse `INVOKE_REPLAY` when any grant in `proof_path` has an unsettled `single_use` reservation under a different `invocation_id`; change `SPEC-02:294` to "NOT yet reserved or settled".

### H-8 — A bearer-session `extend` by another enrolled auth key overwrites `opener_auth_seal`; the opener's token survives revocation of the opener's key

*(grants GRANTS-02)*

- `SPEC-06:181`, `:183`: `extend` "carries forward `opener_auth_seal`". Reference: `tools/seallink_verifier.py:14227-14231` stores the extender's seal. Device A opens, device B extends; revoking A's auth seal (mempool) no longer halts A's token.
- **PoC.** `work/grants/poc_session_extend_replaces_opener_auth_seal.py`. **Fix.** Keep `existing["opener_auth_seal"]` on `extend` (or track both).

### H-9 — `max_name_history_entries = 16384` is a retroactive cliff, not a consensus rule: it kills "eternal" facts, is absent from Tier-2, is 4096 in the conformance harness and is pinned by no vector

*(tooling T6, docs DOCS-03, ledger LEDGER-03, artifact ARTF-05, guardianship GUARD-06 — five independent PoCs)*

- **Declared.** `spec/SPEC-02-ledger-and-names.md:38`, `:48`, `vectors/RUNNERS.md:40`: consensus value 16384, "NOT an operator-divergent constructor knob". Yet `SPEC-02:312` says "configurable maximum step bound" and `registry/refusal-codes.json:38` "operator step bound".
- **Retroactive.** `tools/seallink_verifier.py:2964` tests the length of the *whole* lineage before selecting the `at_height` entry. An issuer's 16385th update — confirmed long after `h_origin` — turns every origin it ever certified `ORIGIN_UNVERIFIED` at the tip, at historical heights and for `historical_existence_only`, although `spec/SPEC-04-origin-and-guardianship.md:56` promises "eternal validity … at `h_origin`". The same line governs every `verify_issuer_role_at_height` caller (eternal credentials, notary acts, releases) and the guardian lookups in B-6. Name history is immutable, so crossing the line is irreversible; a prose reading that bounds only the walked prefix (`SPEC-03:44`) keeps admitting.
- **Not in Tier-2.** `verify_tier2_name_history_page` (`:10821-11238`) has no cap and `NameHistoryCursor` no counter: Tier-1 `NAME_HISTORY_UNAVAILABLE` vs Tier-2 `ADMIT` on the same lineage.
- **Not what the harness runs.** `tools/build_security_suite.py:76` instantiates the verifier for all 2405 security cases with `max_history_steps = 4096`; a 4097-entry lineage is refused by the harness and admitted under the consensus value. The longest published lineage has 13 updates; the only case touching the bound sets it to 2.
- **PoCs.** `work/guardianship/poc_issuer_history_cap_kills_eternal_origins.py`, `work/ledger/poc_name_history_cap_split.py`, `work/artifact/poc_t2_no_history_cap.py`, `work/tooling/poc_harness_history_cap_default_4096.py`, `work/docs/poc_name_history_bound_4096_vs_16384.py`.
- **Fix.** State the counting rule (entries of the pinned lineage with `confirmed_height <= at_height`; full lineage only for live resolution); carry a cumulative counter through Tier-2 pages (a cursor field — wire) or declare the bound Tier-1-only; use the profile value in the harness; drop "configurable"; add 16384-admit / 16385-refuse vectors and a lineage-16385 / prefix-2 historical ADMIT.

### H-10 — The "100% chain-only" custody automaton takes the optional majority opening as a hidden input: one chain and one origin yield two different autonomous bindings

*(guardianship GUARD-02 and custody CUSTODY-06 — found independently)*

- `SPEC-04:208` and `:246` promise a pure function of blockchain data with "zero split-brain". But the post-majority `0x10` lockout applies only "when `claims.majority_commitment` is opened to `T`" (`:214`; `tools/seallink_verifier.py:5692-5695`), while sticky State 4 forbids *requiring* the opening (`:177`, `:193`; `:5437-5439`, `:6570-6572`).
- On published case `d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10` plus a later `capacity/1` and a handover of the old name: with the opening presented the verifier returns `ADMIT_AUTONOMOUS` for `id/child-leo-rec` (owner key `02c1d5…`, recovery promoted); with it withheld, `ADMIT_AUTONOMOUS` for `id/child-leo` (owner key `02eaab…`, recovery `cancelled_restored`). The presenter chooses which key holder is the certified adult. It needs a late or misdirected `capacity/1` and the ex-guardian's cooperation, so it is not rated BLOCKER — but the fix is a consensus rule and belongs before the freeze.
- **PoCs.** `work/guardianship/poc_majority_opening_forks_binding.py`, `work/custody/poc_majority_opening_withheld_flips_active_binding.py`. **Fix.** In `_check_0x10_at_h` and `SPEC-04 §6`: commitment present + opening absent + origin not yet autonomous → `ORIGIN_STATUS_INCOMPLETE` (no published vector changes). Correct `ADR-019:29` / `ADR-020:33`, which promise State-4 adults never disclose `majority_unix` although on the calendar-majority path they must, for life.

### H-11 — An origin authority's `0x0b(cred)` irrecoverably bricks subjects whose status-spine records it already anchored

*(guardianship GUARD-09; rated MEDIUM by the slice, raised by me because it is a custody dead-end with no exit)*

- `seallink-capacity/1`, roster and guardian records consume single-use seals (`SPEC-04:44`, `:47`, `:162`). A break with `h_c <= h_anchor` voids the record (`tools/seallink_verifier.py:5403-5414` → `CRED_ISSUER_CLOSED`), but the seal is already spent, so nothing can be re-anchored. `D19-DEC-1C` exempted only the `0x14` checkpoint spine from retroactive breaks (`SPEC-05:109`).
- Effect: after an authority's incident response with `h_origin < h_c <= h_cap`, a sticky State-4 adult is `CRED_ISSUER_CLOSED` for good — every legitimate emancipation, roster change or appointment anchored between the (conservatively chosen) `h_c` and the detection is unrecoverable. Vector `bnd-origin-capacity-record-issuer-0x0b-closed-refuse` mandates it; it is a design gap, not a reference bug.
- **PoC.** `work/guardianship/poc_issuer_0x0b_bricks_spent_status_spine.py`. **Fix.** Extend the `D19-DEC-1C` carve-out to records whose anchoring transaction spends `status_seal`, `roster_seal` or a slot UTXO (they are UTXO-authenticated like checkpoints), or define a replacement-record path.

### H-12 — Undocumented walk caps in the custody automaton turn into permanent `ORIGIN_STATUS_INCOMPLETE`

*(custody CUSTODY-05)*

- `SPEC-04:253` documents one budget — "1024 distinct scheduled event heights" — and says it NEVER counts "ordinary ward renewals … or discarded/malformed frames". The reference has more: a hidden `max_automaton_steps * 8` iteration cap (`tools/seallink_verifier.py:6141-6142`), a 257-hop recovery-seal cap (`:5574`, `:5601`; `decisions/ADR-035-…:32` lists 257 for status, roster and slots only), and scheduling of rejected frames and State-3 renewals (`:6157-6175`, `:6214-6216`).
- **(a)** 8190 inert owner-authored `0x13` frames on `B_1` (8189 still admit) make a later valid `0x0c` recovery permanently `INCOMPLETE` — the recovery `:210` says a hostile `B_1` can never block. **(b)** 257 hostile `0x0c` spends by disposer + arbiter, *each correctly vetoed by the owner*, end in permanent `INCOMPLETE` (256: `ADMIT`, `recovery_burned = False`): the veto protects against capture but not against bricking. **(c)** Frame-less State-3 renewals by the former guardian consume the budget and verification time grows super-linearly (×13.5 for ×4 renewals).
- Vectors `d17-mut-automaton-max-total-iters-refuse` and `d19-mc3-rec-seal-257-hops-incomplete` pin the caps, so changing them later flips verdicts.
- **PoCs.** `work/custody/poc_inert_0x13_flood_exhausts_automaton.py`, `work/custody/poc_257_vetoed_recoveries_brick_origin.py`, `work/custody/poc_state3_renewals_consume_automaton_budget.py` (≈16 s each for the first two).
- **Fix.** Never schedule or charge rejected frames; on recovery-seal hop exhaustion return `recovery_burned` with `B_k` still admitting; make the handover check incremental; state every cap in `SPEC-04:253` and ADR-035.

### H-13 — "Cleanly rescuing" a hostile voluntary rebind holds only against a passive thief

*(custody CUSTODY-11; rated MEDIUM by the slice, raised by me because the ADR lists the opposite as a benefit)*

- `SPEC-04:249`: a later `0x0c` "evaluates `0x10` cancellation against `active_reg = b2_reg` 100% deterministically … cleanly rescuing even if a thief withheld or corrupted off-chain `B_2` JSON". `decisions/ADR-021-…:41` lists "zero stolen-`P_1` recovery deadlock" as a benefit and `:23` rejects the alternative design because it "turned theft of hot `P_1` into a permanent origin kill-switch".
- But once a hostile `0x13` has matured, `active_reg` *is the thief's registration*: one owner-authored `0x10(H)` on `B_2` inside the recovery window cancels every rescue `0x0c` (`tools/seallink_verifier.py:6077-6101`; `SPEC-04:214`). Theft of the hot key that goes unnoticed for `D = max(144, delay_blocks)` blocks (about a day) locks the origin away from dual-party recovery for as long as the thief answers with one cheap transaction per attempt — and after 257 attempts the origin is bricked (H-12b). Only `seallink-end/1` remains.
- **PoC.** `work/custody/poc_matured_0x13_gives_thief_recovery_veto.py` (thief passive → recovery promoted; thief writes `0x10` → `cancelled_restored`, origin stays on the thief's name).
- **Fix.** Either state the limit in `SPEC-04:249` and ADR-021 (and recommend `delay_blocks` accordingly), or deny the `b2_reg` veto while `awaiting_activation` / for a fixed number of blocks after a voluntary rebind matures.

### H-14 — The reference cold observer scans every mempool transaction for `0x13` frames: 64 stranger transactions make every `ChainView` `CHAIN_UNHEALTHY`

*(custody CUSTODY-07; reference adapter, not the protocol — but it is the only node→`ChainView` path and the `D19-FIX-04` claim rests on it)*

- `tools/nc_rpc_adapter.py:1779-1790` collects the whole mempool; the `0x13` discovery loop runs over all collected transactions (`:1969-2037`) with a hard 64-pass cap (`:1971`) and sets `node_reachable = false` when exceeded (`:2152-2159`). `spec/SPEC-02-ledger-and-names.md:297` says scanners MUST parse only transactions spending tracked seals.
- 64 unconfirmed stranger transactions, each with one standard 82-byte `SLNK 0x13` `OP_RETURN` naming an existing registration, make every `build_chain_view` return `node_reachable = False` → `CHAIN_UNHEALTHY` for every verification; one such transaction forces foreign `name_history` downloads (×8.5 RPC calls). Lawful rebind chains longer than 64 hops are unbuildable regardless of `max_hint_names`.
- **PoC.** `work/custody/poc_cold_adapter_mempool_0x13_dos.py`. **Fix.** Run the discovery only over confirmed updates of already-discovered lineages; bound it by `max_hint_names`, not a literal 64.

### H-15 — The rc1 "Go + Rust" release gate cannot pass as coded, is skipped for `-rc.N` tag names, and verifies only a self-declaration

*(tooling slice + docs slice DOCS-01; found independently)*

- **Where.** `.github/workflows/release.yml:42-43` checks out `refs/tags/<TAG>^{commit}`; `:69-88` then reads `conformance/independent-verification.json` **from that checked-out tree** and requires `doc["commit"] == TAG_COMMIT` (`:77`).
- **(a) Unsatisfiable.** A commit id hashes the tree, which hashes the manifest. A manifest cannot contain the id of the commit that contains it. `poc_rc1_gate_manifest_self_reference.py` extracts the gate script verbatim and runs it in a scratch repository with a perfectly filled manifest, chasing the fixed point for 8 iterations: every attempt ends `ERROR: independent-verification.json tag/commit mismatch`.
- **(b) Fail-open by name.** The gate only applies to `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$` (`:69`), while the workflow accepts any `^v…(-[a-z0-9.]+)?$` (`:28`). A tag spelled like the project's own drafts — `v1.0.0-rc.1` — is published with **no** dual-implementation gate (`work/docs/poc_rc1_gate_release_yml.py`).
- **(c) Self-attested.** The script reads only `tag`, `commit`, `implementations[].language/status` and `vector_suite_sha256` (`:77`, `:79-85`). `CONFORMANCE.md:64`, `OPEN-QUESTIONS.md:21` and `decisions/ADR-037-…:29` promise "byte-identical NDJSON" plus live Traces 01–09; "NDJSON" is defined nowhere in `vectors/RUNNERS.md`, `schemas/` or `tools/`, the manifest has no schema, and `conformance/traces-regtest/run_traces_regtest.py` has no way to drive a non-Python verifier (its only options are `--self-check`, `--bin-dir`, `--output-json`, `--spv-fixture-out`).
- **Why it matters now.** The workflow that runs for a tag push is the one inside the tagged commit, so this must be right in the very commit that becomes rc1; otherwise the signed public `v1.0.0-rc1` tag is pushed and its release run fails deterministically.
- **Fix.** Bind the manifest to `vector_suite_sha256` + the tree hash of `spec/ schemas/ registry/ vectors/` (not the commit id); gate every tag that is not `-draft.N`; define the NDJSON record format in `RUNNERS.md` and require per-suite NDJSON SHA-256 from both implementations; give the regtest runner a verifier-command plug-in or drop the Traces 01–09 clause from the gate wording.

### H-16 — The "honest `--vectors-only`" mutation gate is wall-clock dependent: red on the tag, green on an unchanged retry

- **Evidence (GitHub Actions, 2026-12-03; `logs/github_actions_draft19_runs_2026-12-03.txt`).**
  - Release run `47115707636` for tag `v1.0.0-draft.19` @ `fe8cc22`, attempt 1: `verifier / boundary` = **351/357 (98.3%) < 99.5%, `timeout=6`** → `Bundle & Publish Release` and `Deploy seallink.org` skipped.
  - CI run `47115690853` on `main` @ `fe8cc22`, attempt 1: `verifier / logic` = **633/641 (98.8%) < 99.3%, `timeout=8`** → failed.
  - Each mode passed in the sibling run on identical code. At 14:10Z both failed jobs were re-run **without any change**; Release attempt 2 scored **356/357, `timeout=0`**, published the release (14:31:36Z) and deployed the site (14:34:40Z).
- **Cause.** `tools/mutation_audit.py:1272` gives every mutant's forked oracle `timeout_s=120.0`; with `--strict-semantic` a timeout is "not killed" (`:1297`). A mutant that no coverage-hinted case kills needs a full pass over the suites; the logs are consistent with that pass taking close to 120 s on a loaded 4-vCPU runner (all misses are `timeout`, none `survived` beyond the one documented survivor). The timed-out sites include the `seq > 4096` cap (`tools/seallink_verifier.py:8267`, `:9421`) and the D19-DEC-5 funding bound (`:14354`).
- **Consequence.** The gate's verdict is a function of runner load, not of the tree: it blocks honest releases at random and is cleared by pressing "re-run". The published figures (`CHANGELOG.md:7`: 356/357, 638/641, "0 timeouts") were not what CI measured on first execution.
- **PoC.** `work/tooling/poc_vectors_only_gate_red_and_flaky_on_ci.py` (parses the captured evidence; `--online` re-fetches attempt 1).
- **Fix.** Make the per-mutant budget relative (e.g. `max(120, 6 × baseline_oracle_seconds)`) and treat `timeout` as an infrastructure error that fails the job *distinctly* from a kill-rate miss; record `timeout=0` as a hard requirement.

### H-17 — The signed-tag gate exists only inside the workflow carried by the pushed ref; no tag ruleset or protected environment backs it

- **Where.** `.github/workflows/release.yml:3-6` triggers on any pushed `v*` tag and GitHub executes the workflow file found at that tag's commit. All signature / embedded-tag-name checks are `run:` steps of that same file (`release.yml:23-47`, `deploy-site.yml:62-101`). `publish` holds `contents: write` (`release.yml:188`); the Cloudflare token is consumed without an `environment:` (`deploy-site.yml:161-180`); `deploy-site.yml:30` is also `workflow_dispatch`-able from any ref's copy of the file.
- **Repository state (captured via API, `logs/github_repo_protections_and_releases_2026-12-03.txt`).** `rulesets = []`, `environments = 0`, no ruleset rules on `main` (classic branch protection could not be read with this token); the automation account used by this audit has `push: true`.
- **Consequence.** Any principal with write access — it does not need the `ALLOWED_SIGNERS` key — can push `refs/tags/v1.0.0` at a commit whose workflow has the verification steps removed (or dispatch `deploy-site` from a branch). That run still gets `contents: write` and the Cloudflare token: it can publish a GitHub Release and replace `https://seallink.org/releases/<tag>/schemas/*`, the canonical `$id` URLs. D19-FIX-19 ("blocked tag-name replay", `CHANGELOG.md:26`) hardened the honest workflow, not this path. **Not exploited** (pushing tags is out of bounds for this audit); demonstrated from the workflow structure plus the repository settings.
- **PoC.** `work/tooling/poc_release_gate_lives_only_in_tagged_workflow.py` (`--online` re-queries GitHub).
- **Fix (configuration only).** A tag ruleset restricting creation/update of `v*` to the release signer(s); move `CLOUDFLARE_*` into a protected `production` environment with required reviewers and restrict it to tag refs; optionally run verification from a reusable workflow pinned on `main`.

### H-18 — Passing 100% of the published vectors does not show that a verifier checks Merkle roots, AuxPoW slots, `eq` attenuation or ward non-autonomy

- **Why it is freeze-relevant.** The rc1 gate (`CONFORMANCE.md:64`, `OPEN-QUESTIONS.md:21`) makes the 9 `vectors/*.json` suites the *only* oracle for the Go and Rust implementations.
- **Measured.** My own run of `tools/mutation_audit.py --target ref --mode all --strict-semantic --vectors-only` (45 min, `logs/mutation_ref_vectors_only.json`): **266/1102 killed (24.1%)**, 28 exceptions, 808 survivors = 520 never executed by any vector + **288 executed but outcome-neutral**. The figure matches `CHANGELOG.md:7`, but the survivors are not just "generator/signer … edge sites": they include verification predicates.
- **Demonstration.** `work/tooling/poc_vectors_do_not_pin_spv_and_attenuation_checks.py` applies five single-token sabotages to `tools/seallink_ref.py` in memory and runs the complete oracle (`speclint.verify_all_vectors`: goldens + 4 traces + 90 matrix + 2405 security cases, schema validation on). All five stay green; the control (`schnorr_verify → True`) goes red.

  | Sabotage | Site | Effect |
  | --- | --- | --- |
  | S1 | `seallink_ref.py:3840` `idx == 0 and cur == root` → `or` | every Merkle inclusion branch of the right depth is accepted |
  | S2 | `:3981` coinbase-branch `or` → `and` | the tree-depth pin (64-byte-tx defence) need not verify |
  | S3 | `:4436` AuxPoW `size and nonce` → `or` | merged-mining slot check gone |
  | S4 | `:4427` AuxPoW magic uniqueness/position `or` → `and` | duplicate / misplaced MM header accepted |
  | S5 | `:2951` `narrows_predicate` `cop == "eq" and …` → `or` | any child `{"eq": X}` "narrows" a parent `{"eq": Y}` (SL-ARCH-005) |

- **Guardianship MUSTs too** *(guardianship GUARD-04)*. With the ward gate (`forbid_ward = True`) removed at 15 of its 17 verifier call sites at once, or with the quorum formula (`max(min, ceil(…))` → floor, `min` ignored), the event-class fail-closure and the overlapping-roster rule all wrong, **0 of 2495 published verdicts change**; only `verify_assent` and `verify_statement` are pinned. `work/guardianship/poc_guardianship_musts_unpinned_by_vectors.py` (≈60 s).
- **Also unenforced.** CI runs `--vectors-only` for `verifier` only (`ci.yml:91-117`); `conformance/floor.json:44-62` advertises kill-rate floors (incl. `ref: 24.0`) that no tool reads (`mutation_audit.py:154-160` loads `mutation_min_sites` only) — `poc_floor_kill_pct_not_enforced.py`.
- **Fix.** Add negative vectors for each surviving verification site (start with the 288 covered survivors: wrong-root branch, failing coinbase branch, wrong `chain_merkle_size/nonce`, duplicated `fabe6d6d`, child `eq ≠` parent `eq`, …), then gate `ref --vectors-only` in CI on the verification functions.

## 4. MEDIUM findings

Each line: what disagrees or is missing → where → PoC (under `work/`) → fix. All PoCs were re-run by me and end `CONFIRMED`.

### 4.1 Tooling, conformance corpus and release process

#### M-1 — The Physical-Consistency Gate passes fixtures that cannot be mined: 584 of 594 "positive" fixtures have MTP(11) going backwards

- **Claim.** `CHANGELOG.md:7`, `:19` and `decisions/ADR-037-…:29`: every positive fixture and trace is "a 100% physically mineable single active Namecoin UTXO chain (enforced mechanically by `tools/speclint.py`)" with "consistent block MTPs".
- **Reality.** `spec/SPEC-02-ledger-and-names.md:68` and `conformance/schemas/chainview.schema.json:103-106` define every `block_time` as BIP-113 MTP(11), which cannot decrease with height. `tools/speclint.py:1887-1893` and `:1981-1986` only reject two *different* MTPs at the *same* height. In `trace-01` every transaction from height 748000 to 749998 carries MTP `1795220000` while the tip at 750010 has `tip_median_time_past = 1795219900`.
- **PoC.** `work/tooling/poc_physical_gate_misses_impossible_fixtures.py`: 584/594 fixtures in the gate's own positive set violate MTP monotonicity (7 are trace states); 3 ADMIT-labelled fixtures contain a `NAME_UPDATE` 36 395–36 485 blocks after the previous one; 1 has a name update that does not spend the previous name output. The ledger auditor independently found 2 ADMIT cases whose `owner_policy` label contradicts the update's own script (`work/ledger/poc_chainview_abi_authority_ambiguity.py`).
- **Fix.** Add monotone-MTP, expiry-gap, name-coin-linearity and label-equals-script checks to `_audit_chainview_integrity`, regenerate the corpus with per-height MTPs (this changes vector bytes — do it before the freeze).

#### M-2 — seallink.org `/releases/<tag>/` is not immutable: the draft.19 deploy replaced the draft.18 bundle and deleted its HTML edition (observed live)

- **Policy.** `.github/workflows/deploy-site.yml:3-6`: deploys "never mutate already-published immutable `/releases/<tag>/` endpoints".
- **Mechanism.** `tools/build_site.py:817-868` re-generates archived bundles from `git archive <tag>` with the *current* `build_bundle.py` and writes a fresh `.sha256`. The archived HTML is never written: `_extract_archived_release` (module level, `:764`) calls `_page(` (`:854`), which exists only as a closure inside `build_site()` (`:931`); the `NameError` is swallowed by `except Exception: pass` (`:867-868`).
- **Predicted, then observed.** `poc_site_archive_mutates_published_bundles.py` (run at ~14:00Z, before any deploy) predicted the draft.18 bundle would change from `4650ef19…f275a` (the GitHub Release asset, then also served by the site) to `ec636a2d…01fb0` and lose its `.html`. After the draft.19 deploy at 14:34:40Z the live site served exactly `ec636a2d…01fb0` with a re-issued sidecar, and `…/seallink-spec-v1.0.0-draft.18.html` returned 404 (`logs/live_site_draft18_bundle_mutation_2026-12-03.txt`). Schemas/registries/vectors are copied verbatim and were unaffected; the draft.19 bundle itself is byte-identical across my local build, the GitHub Release asset and the site (`fbd4d8a0…a4aed`).
- **Fix.** Archive bundles from the tag's own GitHub Release assets (verify against their published `.sha256`), or rebuild with the tag's own `build_bundle.py`; define `_page` at module level and remove the blanket `except`; add a CI check that every archived `<tag>` bundle hash equals its release asset.

### 4.2 Wire limits and wire-level ambiguity

| ID | Finding | Evidence | PoC | Fix |
| --- | --- | --- | --- | --- |
| M-3 | **Three signed types capped at 8192 B cannot carry a schema-legal threshold signature set.** A 32-key role policy can issue a 32-of-32 credential (11 809 B, limit 65 536) but cannot sign a `seallink-end/1`, `seallink-log-revocation/1` or `seallink-log-reinstatement/1` above 14-of-32 or any n-of-n with n ≥ 22 (`WIRE_SIZE`). Fail-closed; workaround is rotating to a smaller policy first. Raising a `max_bytes` after the freeze splits old and new verifiers. | `registry/object-types.json:209`, `:407`, `:418`; `spec/SPEC-01-wire-and-crypto.md:122`, `:207` | `wire/poc_maxbytes_blocks_threshold_revocation.py`; `guardianship/poc_end_record_cap_vs_cred_threshold.py` | set the three limits to 16384; add 32-of-32 boundary vectors |
| M-4 | **`seq <= 4096` is "enforced strictly in `schemas/log.schema.json`" per prose, but the schema has no bound**; a `seq = 4097` checkpoint is schema- and wire-valid and the vector mandates `CHAIN_FRAME_INVALID`, so the prose's `WIRE_MEMBER` path is dead. (found by logs and docs slices) | `SPEC-05:154`; `schemas/log.schema.json:189-192` | `logs/poc_seq_cap_not_in_schema.py`, `docs/poc_log_seq_cap_prose_vs_schema.py` | delete the schema claim and "/ `WIRE_MEMBER`", or add `maximum: 4096` and change the vector |
| M-5 | **A log whose checkpoint #4096 is not terminal is dead-ended.** A non-terminal `seq = 4096` head is admitted, a `terminal` #4097 is refused, and anchoring #4097 is Mode-4 fraud that closes the whole log; no revocation or hand-over can ever be published. The hand-over is only a SHOULD in GUIDE-01 and is not among the operator MUSTs. | `SPEC-05:154`, `:159-161`; `guides/GUIDE-01-custody-and-signers.md:23`, `:35`; vectors `d19-dec1a-log-seq-4096-admit`, `d19-dec1a-log-seq-4097-refuse`, `d19-mc5-fraud-m4b-seq4096-to-4097-admit` | `docs/poc_guide01_log_handover_should_vs_hard_cap.py` | add operator MUST "checkpoint #4096 MUST be `terminal`"; consider refusing a non-terminal #4096 |
| M-6 | **Steps 2 and 6 of the wire pipeline do not determine the refusal code for malformed input**; the reference decides from CPython `json` error positions. A prose-faithful classifier matches all 72 published raw-byte vectors but differs on 9 unpinned inputs (`+.5`, `1e5.5`, depth-vs-syntax precedence, typeless `payload`). Refusal code only — both sides refuse. | `SPEC-01:195`, `:198`, `:206`; `tools/seallink_ref.py:439-469`, `:560-562` | `wire/poc_wire_step2_refusal_code_ambiguity.py`; `regression-d18/poc_wire_refusal_partition.py` | define the numeric token and intra-step precedence; add the rows as vectors |
| M-7 | **Vectors cannot tell a correct serializer from one with Go-default HTML escaping**: no hashed string contains `& < > " \`, U+2028 or a non-ASCII character; a serializer that escapes `&`/`<` passes all 228 raw-byte and golden-hash checks yet yields a different `object_id`. | `SPEC-01:22`, `:24` | `wire/poc_vectors_blind_to_escaping_serializer.py` | add golden hashes over such strings and the listed negatives |
| M-8 | **`webauthn-fido2` CBOR and `clientDataJSON` rules are pinned by no vector** (tag-depth, indefinite lengths, canonical floats, key order; depth, safe integers, surrogates): 4 + 3 mutant validators agree with the reference on all 12 + 61 published blobs. Several accept/reject choices are unspecified. | `SPEC-01:81`, `:84` | `wire/poc_fido2_cbor_ijson_unpinned_rules.py` | admit/refuse pair per rule; state the silent choices |
| M-9 | **Ed25519 "non-small-order R" is unpinned**: a key holder's `R = identity` signature is refused by the reference but accepted by stock cofactorless verification (the Go standard library model); no vector has a small-order `R`. | `SPEC-01:63`; `tools/seallink_ref.py:1007` | `wire/poc_ed25519_small_order_R_unpinned.py` | add `R = identity` / order-8 speccheck cases |
| M-10 | **`claim_obj` is undefined**, so credential `claim_commitments` and origin `identity_commitments` openings are not interoperable; no verifier path, no vector. | `SPEC-01:139-148`; `schemas/credential.schema.json:68`; `schemas/origin.schema.json:51` | `wire/poc_wire_docs_registry_drift_and_unpinned.py` [A] | define `claim_obj`; one golden vector |
| M-11 | **FIDO2 `rp_id` mismatch code**: SPEC-01 and RUNNERS.md say `WIRE_SIGNATURE` on auth-challenge/upgrade; vectors, reference and registry say `AUTH_CHALLENGE_INVALID`. | `SPEC-01:74`; `vectors/RUNNERS.md:122`; `registry/refusal-codes.json:45` | `wire/poc_fido2_rpid_mismatch_refusal_code.py` | fix the two prose rows |

### 4.3 Runner contract and refusal-code order (what the Go/Rust harnesses must reproduce byte-for-byte)

| ID | Finding | Evidence | PoC | Fix |
| --- | --- | --- | --- | --- |
| M-12 | **`RUNNERS.md §3.3` "fixed normative validation order" is wrong for auth-challenge/upgrade, owner-command/statement and artifact-ticket rows** (found by docs, identity and artifact slices; also still reproduces from the previous draft): 8 + 7 + 6 two-fault probes return a different first refusal, incl. `INVOKE_REPLAY` vs `AUTH_CHALLENGE_INVALID`; `CHAIN_VOID` / `CHAIN_DISAGREEMENT` are named but not registered. | `vectors/RUNNERS.md:116`, `:122`, `:123`, `:126`; `SPEC-03:178`, `:190`; `profiles/PROFILE-artifact-v1.md:29`, `:42-44` | `docs/poc_validation_order_runners_vs_specs_vs_reference.py`, `identity/poc_runners_validation_order_drift.py`, `artifact/poc_gk_order_and_mapping_drift.py`, `regression-d18/poc_auth_order_runners_vs_spec.py` | rewrite the rows from the specs; state precedence between RUNNERS.md and `spec/`; add multi-fault vectors |
| M-13 | **Custody rules that exist only in reference + vectors, and `b2_reg` evidence gaps**: a pre-offer custody break on `B_2` voids a `0x13`; a second valid `T_rec` during a pending `0x0c` burns recovery (a fourth trigger beside the three prose lists); `0x13` turns inert at `min(257, max(2, max_automaton_steps))` bindings (coupled to a config knob). The "First, check `b2_reg` …" order of `SPEC-04:237` contradicts two ADMIT vectors, and a `b2_reg_txid` the node holds only unconfirmed is neither absent nor inert → `ORIGIN_STATUS_INCOMPLETE` that also blocks a valid recovery, while a node answering RPC -5 admits. | `SPEC-04:234`, `:237-243`, `:208`, `:253`; `tools/seallink_verifier.py:4966-4984`, `:6406-6418`, `:5916` | `custody/poc_vector_only_custody_rules.py`, `custody/poc_0x13_b2_reg_evidence_order_and_gaps.py` | write the rules into prose; put the `B_1`-only tests first; add "known but unconfirmed at the bracketed tip" as evidence |
| M-14 | **The invocation / session admission order in `SPEC-06` is not what the reference does** in 7/7 doubly-invalid inputs; one is a *published vector* (`d19-mc6-so-missing-leaf-grant-before-nonce-refuse`) that a prose-faithful implementation fails. | `SPEC-06:131-134`, `:146`, `:159-161`, `:179`, `:210` | `grants/poc_admission_order_drift.py` | pick one order per item; one double-fault vector each |
| M-15 | **RUNNERS.md does not describe what the reference runner does**: an absent `journal` becomes a seeded private journal (5 published cases depend on it; explicit `null` gives `JOURNAL_LOST`), 9 undocumented inputs are used by published cases, `raw_wire` object mode runs the whole pipeline before the size/type check, 100 verdicts depend on `JournalSeed` snapshots whose format only the reference defines. | `tools/build_security_suite.py:546`, `:831`; `vectors/RUNNERS.md:143`, `:151`, `:167`, `:209` | `wire/poc_runner_hidden_defaults_and_inputs.py`, `regression-d18/poc_runner_opaque_seeds.py` | document or remove each |
| M-16 | **35 published cases feed a `chain` that violates the ChainView ABI schema** and mandate 12 distinct refusal codes defined only by the reference's `isinstance` branches; `inputs.chain` is typed bare `object` in 40 runner variants. Separately, >1000 cases depend on an undocumented precedence `opreturns[]` > `6a…` outputs > `opreturn_hex` (632 of 1419 change verdict under the reading the schema states). | `conformance/schemas/chainview.schema.json:220`, `:227`, `:248`; `tools/seallink_verifier.py:2165-2181` | `wire/poc_runner_chainview_abi_invalid_fixtures.py`, `ledger/poc_chainview_abi_authority_ambiguity.py`, `regression-d18/poc_chainview_abi_negatives.py` | `$ref` the ABI schema; one precedence sentence; regenerate negatives with indexed outputs |
| M-17 | **Refusal codes for manifest / set-proof failures disagree across prose, reference and vectors** (16 probes); seal-script mismatch is `CHAIN_SCRIPT_UNSUPPORTED` in `SPEC-02:134` but `SEAL_UNAVAILABLE` in the reference and no vector decides; notary-act step order and propagation set differ from `SPEC-05 §5`. | `SPEC-03:87`, `:166`, `:190`; `SPEC-07:44`; `SPEC-02:134`, `:282` | `identity/poc_refusal_code_mapping_drift.py`, `ledger/poc_seal_script_mismatch_code.py`, `regression-d18/poc_notary_order_propagation.py` | per-entrypoint tables; one vector each |
| M-18 | **Risk class (tip-age cutoff) is unstated for session-open, verdicts and artifact tickets**; the reference hard-codes Class 2 for session-open/verdict and standard-mode tickets, Class 1 for hardened, while `SPEC-02` and RUNNERS default to Class 1. No vector sits in the 3600–5400 s band. | `SPEC-02:178-179`; `vectors/RUNNERS.md:52`; `tools/seallink_verifier.py:13941`, `:11272`, `:10377` | `grants/poc_session_open_risk_class.py`, `artifact/poc_gk_risk_class_unspecified.py`, `regression-d18/poc_risk_class_unspecified.py` | state the class per entrypoint; band vectors |
| M-19 | **Normative behaviour that exists only in schema + reference + vectors**: journal kind `boundary` and the two-step recovery cut-off (`SPEC-06:208-212` describes one `recovery` entry); two Tier-2 header rules (regtest BIP94 timewarp at `H % 2016 == 0`; ≥ `min(tip+1, 11)` headers) that refuse published vectors; closure cause `SINGLE_USE_CONSUMED` in the journal schema but not among the 8 closing codes. | `schemas/invocation.schema.json:850`, `:871`; `tools/seallink_verifier.py:1437-1448`, `:10930`, `:10962` | `grants/poc_journal_boundary_kind_undocumented.py`, `artifact/poc_t2_unwritten_header_rules.py`, `regression-d18/poc_closure_cause_enum.py` | write the rules into prose or drop them |
| M-20 | **Coverage holes on decision paths the gate relies on**: 0 of 182 Tier-2/ticket vectors execute the mainnet retarget branch, any mainnet AuxPoW, the gossip-superseded ADMIT or the legacy-registrar branch; `window_only`, `agent/brief`, positive `mail/send`, snapshot pagination have no positive vector; the only D19-DEC-7D collision vector is refused by the ordering rule, not the ban; 4 negative identity vectors keep their refusal after the named defect is removed; `MailReadArgs.max_bytes` and R8.5 `root_cap` behaviour are fixed only by vectors citing undeclared rules. | — | `artifact/poc_vectors_coverage_holes.py`, `grants/poc_vector_gaps_window_only_brief_send_snapshot.py`, `ledger/poc_either_of_2_collision_vector_gap.py`, `identity/poc_masked_negative_vectors.py`, `regression-d18/poc_mailread_maxbytes_vector_only.py`, `regression-d18/poc_r85_direct_root_and_root_cap.py` | add the listed vectors; repair the four masked ones |

### 4.4 Protocol semantics

| ID | Finding | Evidence | PoC | Fix |
| --- | --- | --- | --- | --- |
| M-21 | **Statement `seq` high-water is shared across signer classes**: one `seq = 2^53-1` statement from an unattended L1 device permanently blocks the owner's `link.grant` statements for that scope at stateful verifiers (`MANIFEST_ROLLBACK`), not healed by revoking the device; cold verifiers admit a superseded key binding stateful ones refuse; GUIDE-01's rollover pattern cannot work. Also prose says the head stores `statement_content_addr`, schema and reference store `statement_id`. | `SPEC-03:93`, `:102`, `:113`; `SPEC-06:205`; `schemas/invocation.schema.json:961-973`; `tools/seallink_verifier.py:11966-11987` | `identity/poc_statement_seq_highwater_abuse.py`, `identity/poc_statement_head_content_addr_vs_id.py` | key the head by signer class or let `link.grant` supersede; reset on seal closure; fix the prose field |
| M-22 | **Auth-upgrade trusts the client-signed `account_id`** (check only behind an optional input 5 of 7 ADMIT vectors omit) and a seal-revoked auth key is admitted again by omitting `name`. | `SPEC-03:178-181`; `tools/seallink_verifier.py:4256`, `:4310`, `:4441-4443` | `identity/poc_auth_upgrade_account_id_unbound.py` | make `expected_account_id` mandatory; upgraded cells refuse nameless challenges |
| M-23 | **Federated screening Phase 2**: field binding is compared only with a `peer_ctx` echo unless an optional input is supplied (2 of 3 ADMIT vectors omit it); `peer_id` / `trusted_peers` are evaluated only in Phase 1; the per-field value digest is undefined. | `SPEC-07:54`, `:57-69`, `:74-75`; `tools/seallink_verifier.py:15715-15735`, `:15673-15676` | `identity/poc_federation_phase2_fields_binding.py` | mandatory verifier-local `disclosure_fields`; require `peer_id == grant.recipient.name` in Phase 2 |
| M-24 | **A stale, fully signed migration activates after the current one**: uniqueness is per `migration_id`; the closed `migration-applied` journal body cannot express per-label exclusivity (fixing later is a journal-schema change). Needs an abandoned attempt all three parties had signed, replayed within 72 h. | `SPEC-07:23`, `:43`, `:45`; `schemas/invocation.schema.json:822-830`; `tools/seallink_verifier.py:15209-15214` | `identity/poc_migration_stale_activation.py` | add `service_type`, `label`, `source_journal_pos` to `migration-applied` and refuse lower positions |
| M-25 | **Own-host control plane is under-specified and almost unvectored**: `policy-apply` ↔ `config-section` pairing and `host_id` binding are neither specified nor verified (mismatched pair ADMITs); `override_id`, `effective_height` and the cancel marker of the trust-root override (`OQ-014`, `D = 1008`) are undefined and unimplemented; `root-cancel`, `session-terminate`, positive `root-rotate` / `policy-apply` have no vectors. | `SPEC-03:99`, `:110`, `:115`, `:193`, `:196`; `OPEN-QUESTIONS.md:33` | `identity/poc_own_host_statement_binding_gaps.py` | specify the three equalities and the override elements, or re-open that part of `SL-IDEN-012` |
| M-26 | **Profile actions whose signed digests are not bound to the bytes acted on**: `mail/send` body vs `body_sha256` / `size_bytes` (PROFILE-mail has no MUST; a different 5000-byte body is admitted against a signed 10-byte one); `agent/tool` / `agent/brief` `input_sha256`, `brief_sha256`, `resource_path` (PROFILE-agent has a bytes-to-digest rule only for guardian messages). | `profiles/PROFILE-mail-v1.md:82-86`; `profiles/PROFILE-agent-v1.md:49`, `:64`, `:68-69`, `:95` | `grants/poc_mail_send_body_unbound.py`, `identity/poc_agent_profile_unbound_arguments.py` | add the host MUSTs, a runner input for the bytes, vectors |
| M-27 | **A bearer session outlives `member_class` membership revocation** (per-use verification does not re-check the member entry; bounded by session `exp` ≤ 3600 s). Fix needs a new optional field in the closed `session-state` schema. | `SPEC-06:117`, `:183-187`; `tools/seallink_verifier.py:14382-14674` | `grants/poc_session_outlives_member_revocation.py` | persist and re-check the member-entry seal, or state the ≤ 1 h limit |
| M-28 | **Framework contracts**: which anchor freezes framework-assent freshness is unspecified — a framework without its own `0x07` lapses 72 h after its assents while the bound contract with assents of the same age keeps working. Step 12 seal / name re-verification is neither implemented nor expressible in the ChainView ABI. | `SPEC-05:37`, `:46`, `:57`; `SPEC-06:156`, `:170`; `tools/seallink_verifier.py:12853-12881`, `:12548-12554` | `grants/poc_framework_assent_anchor_ambiguity.py`, `grants/poc_step12_recheck_untestable.py` | one sentence each + vectors / a recheck snapshot in the ABI |
| M-29 | **Gatekeeper policy pins**: the pinned `owner_policy` is ignored, so transferring the notary's name transfers Gatekeeper authority although `SPEC-05:139` says it never does; a pinned `log_id` does not constrain the lifecycle — an eternal `0x09` release or revocable `0x04` act is admitted with no log material, bypassing the pinned log's revocations. | `schemas/profile-artifact.schema.json:306-309`, `:331-334`; `profiles/PROFILE-artifact-v1.md:31-38`; `tools/seallink_verifier.py:10496-10502`, `:10562` | `artifact/poc_gk_pin_owner_policy_ignored.py`, `artifact/poc_gk_lifecycle_downgrade_pinned_log.py` | pin `(name, registration)` and say so, or evaluate `owner_policy`; a pinned `log_id` authorizes only `log_tracked` items |
| M-30 | **Tier-2 name-history pages**: a terminal ADMIT is weaker than a Tier-1 `resolve_name` ADMIT (3 × `NAME_WRITER_UNVERIFIED`, 1 × `ORIGIN_UNVERIFIED` histories are admitted; the cursor carries no authorship state); a previous owner's stale prefix verifies as current next to the honest page for up to 35 999 blocks and the mandatory k ≥ 2 cross-check has no reconciliation rule or confirmation depth; check #1 "tx MUST carry marker/flag" contradicts legacy-registrar support. | `profiles/PROFILE-artifact-v1.md:70-75`, `:81`, `:102`, `:148`; `tools/seallink_verifier.py:11159-11163`, `:11215-11238` | `artifact/poc_t2_admit_weaker_than_resolve_name.py`, `artifact/poc_t2_stale_prefix_and_depth.py`, `artifact/poc_t2_legacy_registrar_marker_flag.py` | define the terminal contract and reconciliation rule; carry `writer_verified` in the cursor (wire) |
| M-31 | **The reference cold observer cannot report a spend more than 255 blocks after creation**: instead of `absent_from_utxo = true` (a `SPEC-02:281` MUST) it sets `node_reachable = false` → `CHAIN_UNHEALTHY` for the whole view, forever; the live evidence (tip 1147) never crosses the bound, and the `origin_bundle` has no carrier for seal-spend txids, so a `recovery_seal` spend 257+ blocks after seal creation is undiscoverable without an out-of-band hint. Host classification for locators comes from Python's `ipaddress.is_global`, not the registry that calls itself the sole SSOT, and decides `NAME_VALUE_INVALID` through `nostr.relays`. | `tools/nc_rpc_adapter.py:917`, `:1039-1055`; `registry/locator-schemes.json:2`; `tools/seallink_ref.py:4556`, `:4567` | `ledger/poc_adapter_spender_scan_limit.py`, `custody/poc_cold_adapter_old_recovery_spend_undiscoverable.py`, `identity/poc_locator_host_classification_not_registry_ssot.py` | emit `absent_from_utxo` when both `gettxout` modes are null; enumerate blocked CIDRs in the registry |
| M-32 | **Assent freshness "never falsely fails" is false for ~0.75% of honest next-block anchors** (MTP(11) lag vs the 7200 s slack); maturing-successor head acceptance is a MAY in prose but a mandated ADMIT in a vector; `0x14` checkpoint tx without `block_hash` is `CHAIN_UNHEALTHY` in `SPEC-05:182` but `CRED_ANCHOR_MISSING` in the vector; registry flags `0x14` `critical_scope = forward_only`, a term prose never defines and the reference ignores. *(all four still reproduce from the previous draft)* | `SPEC-05:46`, `:169`, `:182`; `registry/opreturn-actions.json` | `regression-d18/poc_mtp_slack_assurance.py`, `regression-d18/poc_head_freshness_may_vs_vector.py`, `regression-d18/poc_cp_block_hash_code.py`, `regression-d18/poc_registry_critical_scope.py` | reword the assurance; make the MAY a MUST; pick one code; define or drop `critical_scope` |
| M-33 | **Custody-breaking transfer or expiry of the active bound name gives opposite verdicts by binding mode**: after an identical non-`SIGHASH_ALL` transfer plus the taker's clean self-update, an *initial* binding admits the origin under the stranger while a *voluntary* (`0x13`) binding is permanently `ORIGIN_BINDING_INVALID`; prose says only "writer-verified" for both. Same asymmetry at name expiry. | `SPEC-02:146-147`; `SPEC-04:193`, `:252`; `tools/seallink_verifier.py:5031-5046`, `:6552-6560` vs `:6628-6646` | `custody/poc_custody_break_asymmetry_initial_vs_voluntary.py` | one rule for all binding modes in `SPEC-04 §5.1` / `§6.1`; vectors |

### 4.5 Documents that disagree with the normative text

| ID | Finding | Evidence | PoC | Fix |
| --- | --- | --- | --- | --- |
| M-34 | **Rule states and "decided" status disagree across spec, inventory and OPEN-QUESTIONS** (`SL-LDGR-008` / OQ-010..013 are `decided` in SPEC-02 §4 but `open`/"provisional" in the SPEC-02 header, the rule inventory, README and `decisions/README.md`); the inventory shipped as bundle Appendix A restates superseded facts (grant ≤ 65536 B, "5-subphase" automaton, 71 aliases). | `SPEC-02:4`, `:169`; `archive/rule-inventory.md:58`, `:62`, `:76`, `:108`, `:132`, `:196`; `OPEN-QUESTIONS.md:17` | `docs/poc_rule_state_and_inventory_drift.py` | fix the lines; have speclint compare inventory status to spec state |
| M-35 | **Nine ADR "Decision" statements contradict the tag they were synced to** (e.g. ADR-020: slot halted via `challenger_pk` or `disposer + arbiter`; ADR-028: gossip superseded at `>=` where profile, vector and reference require `>`; ADR-006: unregistered code `CHAIN_DATA_MISSING`; ADR-010: wrong 131072-byte type list), plus two ADRs naming refusal codes the spec never emits. ADRs become immutable after release. | `decisions/` ADR-005:34, ADR-006:30, ADR-007:31, ADR-010:32, ADR-014:30, ADR-020:30, ADR-022:32/37, ADR-028:30, ADR-031:29 | `docs/poc_stale_adr_decisions.py`, `regression-d18/poc_adr_wire_contradictions.py` | correct the sentences |
| M-36 | **`CONFORMANCE.md §1` role table does not match the vectors**: a Tier-1 Verifier must pass "all `vectors/*.json`" while only SPEC-03 §1–4 / SPEC-06 §1–4,§6 are listed (69 core cases exercise SPEC-03 §5–6, 313 exercise mail/agent actions); the advertised `role` selection tag exists on no vector. | `CONFORMANCE.md:11`, `:16`, `:26` | `docs/poc_conformance_role_table_vs_vectors.py` | align sections with what `core` covers, or tag cases |

## 5. LOW findings

| ID | Finding | PoC |
| --- | --- | --- |
| L-1 | `conformance/floor.json:2`, `:44-62` advertises mutation kill-rate floors "enforced by `tools/speclint.py` and `tools/mutation_audit.py`"; no tool or workflow reads `mutation_min_kill_pct` (the real thresholds are YAML literals; there is no `ref --vectors-only` job at all). A missing or non-integer floor key silently disables its check (`tools/speclint.py:2103-2105`). | `tooling/poc_floor_kill_pct_not_enforced.py`, `docs/poc_floor_kill_pct_not_enforced.py` |
| L-2 | The superseded 80-byte `0x13` layout (72 B payload, 2-byte vout) is presented as current in `conformance/traces-regtest/README.md:25` (an evidence file pinned by `SHA256SUMS`) and `guides/GUIDE-01-custody-and-signers.md:56`; the README also mis-states two per-trace verdict counts; ADR-021's file name still says "80-byte". The evidence itself is 82 bytes. | `docs/poc_trace06_0x13_layout_docs_stale.py` |
| L-3 | Ledger drift (8 items): non-dict `rebracket_tip` raises `AttributeError`; string `tip_height` accepted; ChainView schema vs prose vs reference field drift (`opreturn_value_sat`, `rebracket_tip.clock_watermark` read but not in the closed schema); duplicate registry key; a vector id ending `-admit` that expects REFUSE; a `0x02` batch needs one input per leaf yet allows 65 536 leaves; `clock_source = "operational_memory"` accepted on main. | `ledger/poc_low_misc_ledger_drift.py` |
| L-4 | Grants drift (9 items): `first_vout`/`stop_first_vout` vs schema `first`/`stop_first`; `state = "closed"` vs `op`; dead receipt/nonce scopes; ADR-029 per-group vs per-row stop coin; 32 journal vectors tagged `SL-GRNT-008` instead of `SL-GRNT-014`; undocumented `executor_cfg.self_hosted`; quota-free bearer use writes no `session-use` entry; `close` exempt from the `exp` ceiling. | `grants/poc_prose_schema_field_drift.py` |
| L-5 | The strict funding rule turns a shallow reorg that co-mines funding tx, seal tx and anchor into a permanent, non-retryable `CHAIN_TX_CONSTRUCTION` for an already admitted grant (every sibling of a `0x02` batch); no issuer guidance to fund from buried coins. | `grants/poc_strict_funding_rule_reorg_brick.py` |
| L-6 | Identity drift (9 items): manifest `endpoint` absent-branch vs required; migration bundle member list; magnet `mt=`; export-filter blocklist (`..` handling, `backup/id_rsa` and `wallet.dat` pass); stale ADR-018/022; auth-upgrade ADMIT returns no `registration`/`owner_policy`; card members; `origin_bundle.card` missing from RUNNERS; revocation independence with the manifest withheld. | `identity/poc_low_prose_schema_drift.py` |
| L-7 | Wire/registry drift: RUNNERS.md names golden-vector keys that do not exist and promises negatives that are absent; `owning_spec` wrong for two refusal codes; documented `ExecutorCfg` members nobody reads. | `wire/poc_wire_docs_registry_drift_and_unpinned.py` [C]–[F] |
| L-8 | Artifact drift: "SIGHASH_ALL" wording in schema/registry vs profile; `recent_11_times` optional vs required; `optional_params` not enforced; a vector id `…-admit` expecting REFUSE; IsLegacy rule for mainnet heights < 19200 missing from prose. The standard-mode offline grace window is described but cannot be expressed; `GatekeeperPolicy.trusted_checkpoint` is a dead member. | `artifact/poc_low_text_drift.py`, `artifact/poc_gk_policy_offline_grace_and_dead_field.py` |
| L-9 | Guardianship: the durable `halted` closure is keyed by slot number, so a renumbering `retain_active` forgets it; challenger/disposer key overlap is refused with different codes at different layers and by no vector; a structured issuer pin's `owner_policy` is ignored. | `guardianship/poc_halted_closure_lost_on_renumber.py`, `guardianship/poc_challenger_overlap_code_drift.py`, `guardianship/poc_issuer_pin_shorthand_and_ignored_owner_policy.py` |
| L-10 | Editorial / count drift (9 items): "6-operator" vs 4 mutation modes; "dual-file" vs three audited files; profile status `decided` vs `draft`; `hash160` missing from the `mti_v1` lists; renewal cadence stated three ways; schema count 14 / 15 / 16; a draft profile named in a normative registry; `hops` vs `route_hops`; `SPEC-00:119` still "(target: Rust + Go)". Residual from the previous draft: `origin_bundle` field list incomplete, `RECOVERY_FORBIDDEN` mis-flagged, recovery-table gap. | `docs/poc_editorial_drift_bundle.py`, `regression-d18/poc_low_batch.py` |
| L-11 | Custody drift: ADR-021 still says ">= 2 continuation outputs failing closed" (the reference burns recovery and admits); `SPEC-04:35` omits `name_binding_txid` (required by the reference) and `guardian_assents`; `pending_recovery_binding` is undocumented; eight `origin_status` vector ids contradict their expectation. | `custody/poc_low_custody_doc_drift.py` |
| L-12 | `CHANGELOG.md:7` says draft.19 closes "100% of all confirmed findings" of the previous audit round. 15 PoCs from that round still reproduce unchanged on this tag (all MEDIUM/LOW consistency items, cited under M-6, M-12, M-15…M-20, M-32, M-35 and L-10). | `regression-d18/` (15 scripts) |

---

## 6. Verified clean (independently re-derived, not taken from CI)

**Release artefacts and evidence**
- Tag signature, commit and tree as stated; `speclint` green; vectors regenerate byte-identically under two hash seeds; bundle build is deterministic and byte-identical to the GitHub Release asset and the site copy.
- Live `nc28.0` two-node regtest re-run reproduces the committed evidence (9 traces, tip 1147, 19/19 actions, identical verdict leaves).
- Every published case re-executes to its expected verdict on the reference: all 2405 security cases and 90 matrix cases (several slices, independently), the four sequential traces.
- GitHub Action pins are real release SHAs; the `deploy-site` trusted-tools staging does not import code from the tag tree.

**Wire and crypto (SPEC-01)**
- Restricted JCS accept set (~75 probes): nothing forbidden is accepted, nothing permitted is rejected; all differences are refusal-code-only (M-6).
- All 19 internal tagged-hash domains are distinct from each other and from registered types; no cross-type or cross-role signature replay found; all 31 domain call sites of `verify_signature_set` pass the expected policy.
- **Constraint algebra is sound in the reference**: 391 predicates × 33 values, 152 881 pairs, 15 413 narrowing pairs, 0 escalations (the gap is that vectors do not pin it — H-18).
- Schema closure and portability (only `Invocation.arguments` open; anchored patterns; no `format`); 39 types / 90 codes / roles / actions / algorithms / locator and artifact schemes agree across registry, schema, prose and reference; all 58 runner input objects are closed and every published case validates.
- FIDO2 origin logic (50 adversarial origins): the allow-list comes only from verifier configuration, web origins in it are ignored, `rp_id` is validated first.

**Ledger (SPEC-02)**
- `SLNK` framing for every action/locator pair (42/74/50/82 bytes, all ≤ 83); 15 010 candidate `ScriptPolicy` objects compile to 1659 scripts with only the two declared equivalences; 68 000 mutated witness scripts, 20 000 name scripts and 81 000 `OP_RETURN` mutations: nothing non-canonical accepted, no crash.
- CSV / `CScriptNum` goldens; Merkle `0x02` proofs (N = 1…1025, six forgery classes rejected); the D19-DEC-5 funding rule is consistent across prose, reference and 12 vectors and is implementable from adapter output.
- Freshness parameters come only from verifier configuration; expiry formula matches Namecoin; lineages are selected by pinned registration; high-S signatures are not rejected, so third-party S-flips have no effect (the selector is the malleable part — B-3).

**Guardianship (SPEC-04 §1–§5)**
- `8 × 32 / 128 KB`: a real signed ward assent with 8 approvals of 32-of-32 and 255-character names is 75 337 B (55 735 B headroom); all four ward envelopes share the 131 072 cap; no smaller-capped object embeds one.
- Approval binding: nine mutations of an admitted approval (slot, guardian name, payload nonce, revisions, ward name, event class, duplicate slot, approvals moved to `signatures`) are all refused.
- Sticky State 4 is re-derived from chain facts on every evaluation, identically for cold and stateful verifiers; there is no guardian-free path to State 4; guardians cannot change roster or quorum; `0x0f` recovery exists from every slot state.
- Durable `halted` behaves as specified (a local, fail-closed observation; cold and stateful verifiers differ until the outpoint is spent on chain).

**Custody automaton (SPEC-04 §2.2, §5–§6)**
- The 82-byte `0x13` layout agrees across prose, registry, codec and vectors (`<II` little-endian, push `0x4a`, `loc_type` fixed `0x00`; 80-byte, PUSHDATA1 and wrong-version forms refused).
- Withholding sweep: 375 `origin_status` vectors × 1246 single-element withholdings produced no ADMIT turning into a *different* ADMIT (the majority opening in H-10 is the exception found separately).
- Only owner-authored `SIGHASH_ALL` non-transfer updates of the active lineage can carry `0x13` / `0x10`; nobody can bind an origin to another party's `B_2` without that owner's `T_offer` signature; all height boundaries (`h_13`, `h_13 + D`, `h_rec + D`, half-open cancel windows, Phase 2b) agree between prose and reference and are pinned by vectors; a same-spelling re-registration cannot hijack; there is no single-key path over `recovery_seal`.

**Logs and credentials (SPEC-05)**
- Apart from B-1, every fraud-proof path binds `log_id` through `compute_log_id`; honest reinstatement and RBF cannot be framed as fraud; the cross-handover `delta` bound is skipped correctly; SMT denial keys are role-scoped; an `0x0b(log_seal)` freeze can only be authored by the owner; a superseded head with a matured successor is refused; `log_tracked` items survive later subject expiry.
- With warm handovers and a (verifier-local) epoch anchor there is no height after which a current head becomes unverifiable; caps are consistent across prose, schema and ADR-035 (except M-4).

**Grants, journal, sessions (SPEC-06)**
- `FencedJournal` replay with witness detects truncation, body tamper, equal-position fork, missing witness, wrong chain scope, swapped entries, foreign id and stale token; every closure-creating refusal writes its closure before returning; recovery burns pre-fencing reservations and refuses their re-presentation.
- R8.5 / R8.6, ordinal-to-row mapping and child-within-parent: no escalation found; bearer per-use verification re-checks seals, stop coin, contract seal, window, role closures and `0x0b`; termination cannot be forged without the seal spend and the signer's key.

**Identity and services (SPEC-03, SPEC-07)**
- The 520-byte name-value budget fits every promised configuration (worst case 515 B); the 87 key aliases equal a brute-force casefold; sparse masked set goldens reproduce, cross-set replay is refused; a cold verifier's staleness is bounded by the confirmed `m.h`.
- Role separation: registry vs object types 0 mismatches; a statement signed by the `nostr` key, or an auth proof passed as a device proof, is refused.
- Migration label / inventory / holder / destination bindings hold and cross-label replay is impossible; the uncooperative-source limit is stated; federated screening takes `trust_root_pin` and `local_executor_name` only from local policy and the `pii-disclosure/1` golden reproduces by hand.

**Artifact profile**
- AuxPoW: 20 000 randomized cases against an independent transcription of `CAuxPow::check`, 0 disagreements; retarget goldens and epoch bookkeeping; `fsverity` and `artifact_target_id` goldens; the real mined regtest fixture verifies; inclusion-proof fuzz (1500 structured + 3000 bit-flip mutations) found no forgery; expiry gaps and re-registration are handled; gossip supersession behaves as specified (older → superseded, equal/newer → refuse) and needs a notary-signed record.

**Documents**
- Versions, counts, 123 rule IDs (each declared once, no phantoms), 470 cross-document section references, the OQ-010..015 values, the constant census and draft isolation all hold.

---

## 7. Dropped hypotheses (suspected, not confirmed — not findings)

- Presenter anchor forging operator-signed history (blocked by on-chain seal binding; only the skip in B-2 is real). Log longevity brick under caps and handovers. Honest-operator self-compromise at `seq` 4096→4097 as anything other than operator error (M-5).
- Third parties inflating or poisoning someone else's name history; P2A sweeps poisoning spend walks; `absent_txids` abuse by a lagging node; presenter data relaxing freshness; D19-DEC-5 as a third-party grief.
- Cross-algorithm signature replay; related-key threshold bypass; Merkle or set-proof forgery without a hash collision; 520-byte wire deadlock.
- Recovery cut-off as a third-party brick; R8.5 bypass via differently-windowed quota keys; `0x07` anyone-can-anchor as a DoS (the harmful angle is B-4).
- Third-party slot burn or halt without any key; a ward's own key sufficing anywhere in the reference; guardian bypass to State 4.
- Tier-2 header forgery below one full-difficulty block; coinbase / inner-node depth forgery; forged or replayed gossip blocking installs or suppressing a newer revocation.
- Unknown locator schemes passing wire validation (by design, never fetched); a half-done migration as a protocol deadlock (the holder can cut over unilaterally).
- Veto hiding by withholding an intermediate `0x0c` JSON (the reference fails closed); childhood recovery auto-emancipating at `h_promo == tip`; a mempool-pinned `b2_reg` as a *durable* brick (transient only); third parties or transfers injecting `0x13` / `0x10` (only owner-authored non-transfer updates of the active lineage count); binding an origin to another party's `B_2` without that owner's `T_offer` signature.
- Not pursued to a PoC (noted by the custody slice from a withholding sweep): withholding a single `seallink-guardian/1` record turns a slot into `contested_burned` rather than `ORIGIN_STATUS_INCOMPLETE` for three published cases; a previous owner's owner-authored `0x13` / `link.origin` / `0x15` written before a transfer gating the new holder's name.

---

## 8. What must change before `v1.0.0-rc1` (in order)

1. **Close the nine blockers** — each needs a normative decision plus schema / vector changes, not just a reference patch:
   - B-1: forbid (or issuer-bind) genesis `cp_next_raw_hex` fraud proofs.
   - B-2: make `TrustedEpochAnchor` verifier-policy-only in the runner contract and vectors; keep closure checks behind an anchor.
   - B-3: define `OP_IF` selectors by `CastToBool`; take sighash bytes from signature positions only.
   - B-4: anchor every party's assent at or before `h_anchor` (or commit the assent set in `0x07`).
   - B-5 and B-8: one rule for "unparseable but complete" history entries (inert / unsupported, never truncation); align `PROFILE-artifact §3` with `SPEC-02 §3.3`; decide the fate of a `0x0b` carried on a rotation.
   - B-6: a failed incoming-guardian assent voids that tenure, not the slot.
   - B-7: order `0x13` against the State-4-establishing update by lineage position; let the successor policy cancel.
   - B-9: make `0x0c` self-describing (wire) and give defective targets an outcome that preserves `B_k`.
2. **Settle the HIGH items that are consensus-relevant** while the text is still open: H-1, H-2, H-3 (Tier-2 wire caps), H-9 (history-cap counting rule), H-10, H-11, H-12 (caps are pinned by vectors), and require `registration` in issuer pins (H-4).
3. **Fix the reference where it contradicts clear prose in a security check**: H-5, H-6, H-7, H-8, H-14.
4. **Make the gates mean what they say** before any tag that is not `-draft.N`: H-15 (the workflow travels inside the tagged commit, so this must be right in the rc1 commit itself), H-16, H-17 (repository settings, no code), then H-18 — add the negative vectors for the surviving verification sites *before* handing the suites to the Go and Rust teams, otherwise the dual-implementation gate certifies less than it appears to.
5. **Regenerate the corpus once** after 1–4 (per-height MTPs — M-1; the history-cap default; flipped vectors), then freeze.

---

## 9. Executive verdict — **NO-GO for `v1.0.0-rc1`**

The question was whether anything beyond the Go + Rust gate blocks the freeze. **Nine things do.**

- They are not paper cuts: a stranger can kill any transparency log (B-1); a log operator can erase revocations (B-2); one block producer can burn guardianship state and single-use grants (B-3); a revoked key can still conclude contracts (B-4); a seller, an ex-guardian or a thief can permanently brick or capture a name or an origin with a single transaction (B-5 … B-9).
- They are not reference bugs that a patch release absorbs: each is anchored in normative prose, a closed schema or a published vector, and in three cases (B-1, B-2, B-9) the clean fix changes a wire object or the runner contract. Freezing first would mean breaking v1.0.0 to fix them.
- The custody / guardianship automaton (B-6 … B-9, H-10 … H-13) is the least settled part of the protocol. Draft.19 replaced presenter-dependent behaviour with fail-closed rules, and four of the blockers are exactly those rules being triggered at will by the adversary they were meant to exclude. This area needs a design pass, not line edits.
- The dual-implementation gate, as it stands, would not have caught most of this: the vectors are green with core checks removed (H-18), and the gate script itself cannot pass (H-15).

What is ready: the wire and crypto layer, the constraint algebra, the grant / quota / journal core, the `0x14` log mechanics outside the two blockers, the ward-capacity bounds, the live-chain evidence, and the release bundle's reproducibility. I would expect a draft.20 that resolves B-1 … B-9 and H-15 … H-18 to be a credible rc1 candidate; re-running `run_all_pocs.py` on it will show which of the 128 PoCs here have flipped.
