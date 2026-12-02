# Draft.18 cold-start audit — domain: contracts / assent / credentials / notary / 0x0b / 0x14 logs / fraud proofs / releases / Gatekeeper

Audited commit: 4522c4b (branch audit/draft18-cold-generalist). Auditor work dir: audit-artifacts/draft18-cold-generalist/work/logs/
All PoCs: run from repo root as `python3 audit-artifacts/draft18-cold-generalist/work/logs/poc_<name>.py`.

Status: COMPLETE. 8 confirmed findings (2 HIGH, 2 MEDIUM, 4 LOW), all PoCs reproduce (exit 0). `tools/speclint.py --require-jsonschema`: PASS, 0 errors (50 s) at this commit — the suite is green while every finding below holds, i.e. none of them is covered by a vector.

## Confirmed findings

## HIGH

### D18G-LOG-01 [HIGH] 0x14 fraud proofs and cold verification are capped at 16384 cumulative seal-chain steps from the ORIGINAL genesis; a long log escapes every fraud mode while stateful verifiers keep admitting its revoked items, and cold verifiers are locked out (pinned `expected_log_id` does not help)

**Normative text**
- `spec/SPEC-05-contracts-and-credentials.md:187` (§6.4): fraud proofs require "seal-chain-authenticated confirmed on-chain `0x14` checkpoints — every checkpoint `cp_a`, `cp_b`, `cp_prev`, `cp_next` in a fraud proof MUST trace its single-use-seal chain back to `genesis_seal_outpoint`".
- `spec/SPEC-05-contracts-and-credentials.md:160` (§6.2): "per-call thread-safe cumulative cold-walk UTXO budget of **`max_total_0x14_steps = 16384`** (refusing `CHAIN_FRAME_INVALID` if exceeded). Operators SHOULD execute a handover at least every **`<= 4096` checkpoints**" — only a SHOULD; nothing bounds `seq` and nothing makes a stateful verifier refuse a log that has outgrown the fraud-provable range.
- `spec/SPEC-05-contracts-and-credentials.md:150` (§6.1): "Unlimited stateful handovers ... cold verifiers on long-lived logs pin a recent epoch `expected_log_id`" (same claim: `decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md:37`). No normative rule lets a pinned `expected_log_id` shorten the walk: §6.1 still says "the verifier MUST iteratively authenticate every predecessor log in the handover chain" (line 169), and for any handover log at `seq >= 2` the verifier cannot even recompute `log_id` without the predecessor's terminal `denials_root` (it is forbidden in the payload at `seq >= 2`, `schemas/log.schema.json:231-233`), so it must walk every predecessor's seal chain.
- Stateful verifiers verify `seq == max_seq + 1` in O(1) (`SPEC-05:172-176`) and never re-walk; they do not check SMT transitions (Mode 2/3 territory), so fraud proofs are their only protection.

**Reference code** — `tools/seallink_verifier.py:8469-8471` (`verify_log_fraud._auth_cp` always walks with `ex_head=None`, even when the verifier holds a persisted log-head), `:7842` (budget exhaustion -> walk fails -> `CHAIN_FRAME_INVALID`), `:8028` (`expected_log_id` is a pure membership test, no truncation), `:8104-8113` (stateful consecutive advance needs a 1-step walk).

**Counterexample** — a notary/cred/release log operator (the adversary in the transparency-log threat model) simply never hands over. From `seq = 16386` on (≈114 days at one checkpoint per block), any `cp_b` needs ≥ 16385 walk steps, so every Mode 2/3/4 proof refuses `CHAIN_FRAME_INVALID` with zero closures, for cold AND stateful verifiers. The operator now batches a revocation (publicly "revoking" a diploma/release/act) while omitting it from `denials_root`; every stateful verifier keeps admitting the revoked item forever. Separately, any lineage whose cumulative checkpoints exceed 16384 (e.g. five honest 4096-checkpoint epochs, operator obeying the SHOULD) can never again be verified by a fresh cold verifier, even with `expected_log_id` pinned — DoS by longevity; the documented mitigation is non-functional.

**PoC** `poc_log_longevity_fraud_immunity.py` (≈35 s; builds a real 16386-checkpoint chain with correct RFC 9162 roots; control K=4 proves the same fraud object is accepted on a short log; raising the budget to 20000 makes the identical proof ADMIT, isolating the cap as the sole cause):
```
[spec] found: MUST trace its single-use-seal chain back to `genesis_seal_outpoint`
[spec] found: max_total_0x14_steps = 16384
[spec] found: Operators SHOULD execute a handover at least every \*\*`<= 4096` checkpoints\*\*
[spec] found: cold verifiers on long-lived logs pin a recent epoch `expected_log_id`
[verifier] expected_log_id is only a membership check (no walk truncation): True
[1] control K=4 revocation_omission fraud -> ADMIT None LOG_COMPROMISED
    built K=16386 log in 9.2s
[2a] stateful verifier persists head seq=16385 -> ADMIT None
[2b] stateful verifier, act A whose revocation is batched in cp_K (omitted from denials_root) -> ADMIT None
[3] revocation_omission fraud on K=16386 log (default max_total_0x14_steps=16384), submitted to the stateful verifier holding log-head seq=16386 -> REFUSE CHAIN_FRAME_INVALID; new closures=0
[3b] stateful verifier after failed fraud submission still admits act A -> ADMIT None
[4] same fraud object with max_total_0x14_steps=20000 -> ADMIT None (fraud is real; only the budget blocks it)
[5] cold verifier, expected_log_id pinned to this very log_id -> REFUSE CHAIN_FRAME_INVALID
elapsed 34.6s
CONFIRMED: a 0x14 log longer than max_total_0x14_steps+1 checkpoints is immune to all seallink-log-fraud/1 modes (CHAIN_FRAME_INVALID, zero closures) while stateful verifiers keep admitting its revoked items; cold verifiers are locked out even with expected_log_id pinned
```

**Companion PoC** `poc_log_lineage_cold_lockout.py` (≈10 s) — the *honest, SHOULD-compliant* case: four 4096-checkpoint epochs handed over correctly, fifth epoch at seq 10; the budget is shared across all predecessor hops (`tools/seallink_verifier.py:8001-8014`, `:7618-7628`), so the newest epoch is unverifiable cold even with `expected_log_id` pinned to it; the same inputs ADMIT with a 20000-step budget:
```
built lineage L0..L4 (checkpoints per epoch [4096, 4096, 4096, 4096, 10], 16394 0x14 txs, max height 749806) in 5.5s
[1] fresh cold verifier, L4 head (seq 10), full predecessor_chain, expected_log_id pinned to L4 (the recent epoch) -> REFUSE CHAIN_FRAME_INVALID
[2] same without predecessor_chain (log_id of a handover log is not recomputable without it) -> REFUSE CHAIN_FRAME_INVALID
[3] same as [1] with max_total_0x14_steps=20000 -> ADMIT None (lineage is valid; only the shared budget refuses)
elapsed 12.2s
CONFIRMED: an honest lineage that hands over every 4096 checkpoints (the SHOULD) becomes permanently unverifiable for fresh cold verifiers after ~16384 cumulative checkpoints; pinning the recent epoch's expected_log_id does not help
```

**Why freeze-critical** — normative-artifact defect (prose+ADR), not a reference-code bug: the guarantee "fraud is publicly provable" silently expires with log age, and the claimed cold-verifier escape hatch does not exist. Fixing it needs either a wire change (e.g. carry `predecessor_terminal_denials_root`/an epoch anchor in every checkpoint) or new normative bounds, both of which are painful after freeze.

**Minimal fix** — (1) make the handover cadence a MUST with a verifier-enforced ceiling (`seq <= 4096`, refuse `CHAIN_FRAME_INVALID` beyond) so a single log never exceeds the per-call budget; (2) allow fraud proofs (and cold verification) to anchor the walk at a verifier-trusted anchor — the persisted `log-head` (as `verify_log_checkpoint` already does) or a locally pinned epoch tuple `(expected_log_id, predecessor_terminal_denials_root, genesis_seal_outpoint)` — and state normatively that the predecessor walk stops at a pinned epoch; (3) budget fraud proofs per log epoch rather than per lineage.

### D18G-LOG-02 [HIGH] Withholding ONE intermediate checkpoint payload lets a log operator rewrite `checkpoints_root` history and silently delete revocations; no fraud mode can prove it and stateful verifiers accept the (non-reorg) jump

**Normative text**
- Ancestry for Mode 2/3 must come from `cp_b.checkpoints_root`: `spec/SPEC-05-contracts-and-credentials.md:188` ("`cp_b` ... is `cp_a` or a descendant (proven via `checkpoints_proof` or handover `predecessor_chain`)"), `:192` ("`seq_a < seq_b` in `cp_b.checkpoints_root`"); `schemas/log.schema.json:463-466` makes `checkpoints_proof` REQUIRED whenever `cp_a` is present without `predecessor_chain`. The on-chain UTXO spine, which *does* prove `cp_b` descends from `cp_a`, is not admissible ancestry evidence.
- Mode 4 needs the payload of the immediately spent predecessor (`:194` "`cp_next_tx` directly spends `(cp_prev_txid, 1)`"); `:171` relies on Mode 4 to police "skipped historical payload `prev_checkpoint_id` / `checkpoints_root` / `cumulative_entries_count` integrity" — impossible when that payload is never published (also `decisions/ADR-026-...md:35`).
- Stateful verifiers check `ex_head` linkage only on `seq == max_seq + 1` (`:172-176`) and require an inclusion proof of `ex_head` in the new root only "if `ex_head.block_hash` was genuinely orphaned in a reorg" (`:177-179`); a plain jump `seq > max_seq + 1` is admitted through the seal walk alone. Reference: `tools/seallink_verifier.py:8181` (incremental checks only when consecutive), `:8216` (inclusion check only when orphaned), `:8589-8597` / `:8724-8730` (Mode 2/3 ancestry only via `checkpoints_proof`), `:8875` (Mode 4 direct spend).

**Counterexample** — notary log: cp2 batches `rev(X)` and sets SMT `X -> rev`; every verifier now refuses X (`LOG_ENTRY_REVOKED`). The operator anchors cp3 on chain but never publishes its payload, then publishes cp4 with `X` deleted and `checkpoints_root = MTH[C(cp1), C_fake(seq 2), C(cp3)]`. Mode 3 (3a deletion) and Mode 2 need cp2's leaf inside cp4's root — it is not there; Mode 4 needs cp3's payload — withheld (if it were ever revealed, Mode 4 on cp2→cp3 would fire, which is exactly why it is withheld). A stateful verifier holding `max_seq = 2` jumps to 4 and re-admits X; cold verifiers admit X. Control: the identical deletion with honest history is proven by Mode 3 and closes the log.

**PoC** `poc_withheld_checkpoint_history_rewrite.py` (step [6]: even WITHOUT rewriting history, withholding cp3 alone blocks Mode 3, because the RFC 9162 audit path of cp2 inside cp4 is `[C(cp1), C(cp3)]` and `C(cp3)` needs cp3's payload; step [5] shows the same deletion is provable only when the prover has that payload):
```
[spec] found: if `ex_head.block_hash` was genuinely orphaned in a reorg
[spec] found: at `seq > ex_head.max_seq` \(reorg jump\): the presenter MUST supply the checkpoint at `ex_head.max_seq` with its RFC 9162 inclusion proof
[spec] found: skipped historical payload `prev_checkpoint_id` / `checkpoints_root` / `cumulative_entries_count` integrity is publicly policed by \*\*Mode 4
[1] stateful verifier, head cp2 (X revoked) -> REFUSE LOG_ENTRY_REVOKED; journal max_seq=2
[2] same stateful verifier, head cp4 (jump 2->4 over withheld cp3, X deleted, history rewritten) -> ADMIT None; closures=0
[3] cold verifier, head cp4 -> ADMIT None
[4a] Mode 3 (3a deletion) cp_a=cp2 -> cp_b=cp4, honest-history checkpoints_proof -> REFUSE CHAIN_FRAME_INVALID
[4b] Mode 2 (revocation_omission) cp_a=cp2 -> cp_b=cp4 -> REFUSE CHAIN_FRAME_INVALID
[4c] Mode 4 needs cp3's withheld payload; best-effort reconstruction -> REFUSE CRED_ANCHOR_MISSING
[4d] real cp2 leaf provably inside cp4.checkpoints_root: False (the operator replaced it; the UTXO spine cp4->cp3->cp2 is not admissible ancestry evidence)
[5] control: identical deletion but cp4 keeps the real cp2 leaf, prover HAS cp3's payload -> Mode 3 ADMIT None LOG_COMPROMISED
[6] honest history but cp3 payload withheld from the prover (audit path needs C(cp3)) -> Mode 3 REFUSE CHAIN_FRAME_INVALID
CONFIRMED: withholding one intermediate checkpoint payload lets a 0x14 operator rewrite checkpoints_root history and delete a revocation; Modes 2/3/4 cannot prove it and a stateful verifier that saw the revocation accepts the non-reorg jump and re-admits the item
```

**Why freeze-critical** — this defeats the core transparency guarantee of `0x14` (non-equivocating, provable denials) with a trivial data-withholding move by the party the fraud proofs exist to police; closing it changes fraud-proof wire semantics (`log.schema.json` `LogFraudProof` ancestry evidence) and stateful verification rules.

**Minimal fix** — (1) on ANY `seq > ex_head.max_seq + 1` (not only orphaned heads) a stateful verifier MUST require the presenter to supply an RFC 9162 inclusion proof of `C(ex_head)` at `leaf_index = max_seq - 1` in the new head's `checkpoints_root` (missing -> non-closing `CHAIN_FRAME_INVALID`; mismatch -> `LOG_COMPROMISED`), i.e. generalise the existing reorg-jump rule; (2) let Mode 2/3 (at least (2a)/(3a)/(3b), which are never legal transitions) prove ancestry by seal-chain authentication — `cp_b`'s `_verify_0x14_utxo_chain` walk passing through `(cp_a_txid, 1)` at `rem == seq_a` — instead of requiring `checkpoints_proof`.

## MEDIUM

### D18G-GK-01 [MEDIUM] Gatekeeper "provisional gossip deny-wins" accepts superseded revocations forever: replaying an old `seallink-log-revocation/1` defeats the notary's own authenticated reinstatement (`LOG_ENTRY_REVOKED` is no longer reversible inside the artifact module)

**Normative text**
- `profiles/PROFILE-artifact-v1.md:28` (§2 item 2): "Any wire-valid `seallink-log-revocation/1` signed by a trusted notary's or release issuer's live `link.<role>` targeting `target:<target_id>|*`, `act:<trusted_act_id>|*`, or `rel:<release_id>|*` MUST immediately refuse **`ARTIFACT_POLICY_DENIED`**" — no `state_seq`, freshness, `log_id`, or comparison with the authenticated head `denials_root`.
- `spec/SPEC-00-architecture.md:50` (SL-ARCH-002): `Refuse` is "non-closing ... including reversible `LOG_ENTRY_REVOKED`"; `spec/SPEC-05-contracts-and-credentials.md:102`: an `"included"` `seallink-log-reinstatement/1` "admits iff verifier policy sets `allow_reinstatement = true`"; `GatekeeperPolicy.allow_reinstatement` exists precisely for this (`schemas/profile-artifact.schema.json:348`).
- Reference code mirrors the prose: `tools/seallink_verifier.py:9266-9300` checks only wire validity, role/prefix, trust of the issuer and a *live-at-tip* signature.

**Counterexample** — trusted notary N gossips and logs R1 = revoke(`target:T`, state_seq 1), later reinstates with R2 (state_seq 2, `prev_record_id = R1`) — the head SMT says `target:T -> R2`. Any party that ever saw R1 (it is gossiped by design and presented as `state_record` for the cp1 state) attaches it as a provisional revocation to every ticket for T: every Gatekeeper refuses T forever. The only escape is for N to rotate `link.notary`, which also invalidates all of N's `revocable` acts (verified at tip) and forces `state_record_inclusion` for every older SMT record. Same for `rel:`/release issuers.

**PoC** `poc_gossip_replay_defeats_reinstatement.py`:
```
[profile] provisional gossip rule present: True
[profile] gossip rule mentions state_seq/reinstatement/freshness: False
[1] notary's own log head: target:T reinstated (state_seq 2), allow_reinstatement=true -> ADMIT None
[1b] same with allow_reinstatement=false -> REFUSE ARTIFACT_POLICY_DENIED (sanity: reinstatement is what admits)
[2] + provisional_revocations=[R1 (state_seq 1, superseded by R2 in the authenticated head)] -> REFUSE ARTIFACT_POLICY_DENIED
    R1 is distributed by design (gossip; SMT state_record presentations of the cp1 state); anyone holding it can replay it to every Gatekeeper until N rotates link.notary
CONFIRMED: a superseded seallink-log-revocation/1 replayed as provisional gossip permanently vetoes a target that the trusted notary's authenticated log head has reinstated (allow_reinstatement=true) -> ARTIFACT_POLICY_DENIED
```

**Severity rationale** — optional module, no false-admit, but a normative contradiction between the profile's MUST and the reversibility of `LOG_ENTRY_REVOKED`/`allow_reinstatement`, turning one stale record into a permanent third-party-replayable veto; changing Gatekeeper semantics after freeze breaks deployed admission behaviour.

**Minimal fix** — scope provisional gossip to records that are not superseded: a provisional revocation only vetoes if its `log_id` is the notary's pinned/handover `valid_log_ids` AND the presented authenticated head SMT for that key is `absent` or holds a record with `state_seq < R.state_seq` (i.e. gossip can only be *ahead* of the log, never behind it); optionally bound gossip validity by `issued_at` + a policy window.

### D18G-0B-01 [MEDIUM] A retroactive `0x0b` whose `h_c` precedes a handover-terminal checkpoint splits verifiers (stateful ADMIT vs cold `CRED_ISSUER_CLOSED`) and permanently kills the honest successor log; the prose never says whether checkpoint signatures are subject to `0x0b`

**Normative text**
- `spec/SPEC-05-contracts-and-credentials.md:106` (§4.1 item 4): the `0x0b` cutoff list is "(for eternal, revocable, and `log_tracked` credentials, notary acts, release records, AND both historical and live-tip ward `grant` approvals)" — `seallink-log-checkpoint/1` envelopes are not in the list; §6.3 (line 185) extends it only to SMT `state_record`s.
- `spec/SPEC-05-contracts-and-credentials.md:150` / `:169`: with a persisted `terminal == true` log-head the successor handover is authenticated "in **O(1)** directly against that persisted terminal `log-head`"; cold verifiers re-authenticate the predecessor terminal checkpoint through `predecessor_chain`. Nothing says the persisted head must be re-checked against `0x0b` frames that appear later (and `0x0b` is retroactive by design, `SPEC-05:104-106`).
- Reference: `tools/seallink_verifier.py:7979` applies `verify_issuer_role_at_height` (incl. the `0x0b` cutoff, `:3140-3152`) to every checkpoint, including predecessor terminals in Pass 2 (`:7618-7631`), while the journal path (`:7544-7607`) never re-checks.

**Counterexample** — notary N's `link.notary` K1 is stolen at ≈749300; unaware, N hands over L1→L2 at 749400 (terminal signed with K1, published with the `log_seal` key the thief never had). At 749600 N's cold owner key publishes the mandated `0x0b`(K1, `h_c = 749300`) and rotates to K2; L2 and all its items are signed with K2 from 749700. A verifier that persisted L1's terminal head before 749600 admits every L2 item forever; every cold verifier, and every stateful verifier that starts later, refuses `CRED_ISSUER_CLOSED` (and writes a durable role closure). L2's `genesis_seal_outpoint`/`log_id` are irrevocably bound to the closed terminal, so the honest successor lineage can never be revived; an implementation that (reasonably, per the prose list) does not apply `0x0b` to checkpoints admits everywhere — three conformant readings, two verdicts.

**PoC** `poc_0x0b_handover_split.py`:
```
[0] stateful verifier sees L1 terminal-handover head before the 0x0b exists -> ADMIT None; persisted terminal=True
[1] after 749600: L1 terminal checkpoint (K1 @749400, h_c=749300) under the 0x0b -> CRED_ISSUER_CLOSED
[2] STATEFUL verifier, act A2 in successor L2 (all K2-signed) -> ADMIT None
[3] COLD verifier, same act/chain (+ the only possible predecessor_chain) -> REFUSE CRED_ISSUER_CLOSED
[4] fresh STATEFUL verifier (empty journal) -> REFUSE CRED_ISSUER_CLOSED; durable closures written=1
[spec] 0x0b scope list present and omits log checkpoints: True
CONFIRMED: a retroactive 0x0b covering a handover-terminal checkpoint splits verifiers: stateful (persisted terminal head) ADMITs successor-log items while cold verifiers refuse CRED_ISSUER_CLOSED forever (successor genesis is bound to the closed terminal)
```

**Severity rationale** — safety-relevant split-brain on admission between conformant verifiers (stateful vs cold), plus a permanent DoS of an honest log lineage triggered by the owner's correct, mandatory `0x0b`. Needs a normative decision before freeze.

**Minimal fix** — decide and state normatively one of: (a) `0x0b` does NOT apply to `seallink-log-checkpoint/1` envelopes (their on-chain authority is the `log_seal` spend; items and state records remain subject), removing the lineage kill; or (b) it does apply, in which case the persisted-terminal-head O(1) path MUST re-evaluate the predecessor terminal's role policy against current `0x0b` frames (closing the stateful/cold split) and §8 MUST warn that an `h_c` at or below a handover terminal permanently kills the successor lineage.

## LOW

### D18G-DOC-01 [LOW] Projection/ADR contradictions in the 0x14/Gatekeeper domain (SL-ARCH-010)
- `README.md:48` advertises "4-Mode `log-fraud/1`"; normative SPEC-05 (`:143`, `:187` "3 discriminated modes"), `SPEC-00:103`, `schemas/log.schema.json:4` + `fraud_mode` consts (3), `registry/object-types.json` (`seallink-log-fraud/1` "3-mode") and ADR-026 all say 3.
- `profiles/PROFILE-artifact-v1.md:137` maps Curator revocations onto "the closed 3-key universe `act:`, `rel:`, `target:`"; `SPEC-05:182` defines a "closed v1.0 4-key universe" incl. `cred:` and `schemas/log.schema.json:61` accepts `cred:` (the verifier comment at `tools/seallink_verifier.py:9266` repeats "closed 3-key universe").
- `decisions/ADR-028-...md:30`: the Gatekeeper "returns `verdict = "inconclusive"` when quorum is unmet"; `PROFILE-artifact-v1.md:38` and 4 vectors refuse `ARTIFACT_POLICY_DENIED` (`inconclusive` is only a per-claim notary verdict).
Not freeze-critical (projections/ADRs lose to normative text), but they are exactly the documents a clean-room implementer reads first. **PoC** `poc_doc_contradictions.py`:
```
(a) README.md:48 says '4-Mode log-fraud/1': True
    SPEC-05:143/187, SPEC-00:103, schema title + fraud_mode consts ['revocation_omission', 'illegal_reversion', 'invalid_checkpoint_chain'], registry description, ADR-026 all say 3: True
(b) PROFILE-artifact:137 'closed 3-key universe act/rel/target': True
    SPEC-05:182 'closed v1.0 4-key universe' incl. cred: True; schema DenialKeyStr '^(act|rel|cred|target):[0-9a-f]{64}\\|\\*$' accepts cred: True
(c) ADR-028:30 Gatekeeper 'returns verdict = inconclusive when quorum is unmet': True
    PROFILE-artifact:38 quorum unmet -> ARTIFACT_POLICY_DENIED: True; vectors pinning it: ['d11-artf-verdict-inconclusive-not-pass-quorum2-refuse', 'd11-mut-ticket-empty-req-claims-quorum-unmet-denied', 'd12-h3-empty-required-claims-inconclusive-denied', 'd13-m5-gatekeeper-fail-deny-wins-after-quorum-refuse']
CONFIRMED: README (4-Mode log-fraud), PROFILE-artifact §4 (closed 3-key universe) and ADR-028 (inconclusive verdict on unmet quorum) contradict the normative SPEC-05/schema/registry/profile/vectors (SL-ARCH-010)
```
**Fix** — README "3-mode"; PROFILE §4 "the role-scoped `act:`/`target:` (notary) and `rel:` (release) keys of the closed 4-key universe"; ADR-028 "refuses `ARTIFACT_POLICY_DENIED` when quorum is unmet (`inconclusive` claims abstain)".

### D18G-LOG-03 [LOW] Head freshness during successor maturation is a prose MAY but a vector MUST
`spec/SPEC-05-contracts-and-credentials.md:159`: "the previous confirmed head MAY continue to be accepted during the maturation window"; `vectors/security-conformance.json` case `d13-m4-maturing-0x14-successor-allows-prev-head-admit` requires `ADMIT`. A clean-room verifier taking the permitted strict branch returns `CHAIN_FRAME_INVALID` (`TICKET_PROOF_INVALID` in tickets) for identical inputs — a (transient, non-closing) verdict split and a prose↔vector contradiction. **PoC** `poc_head_freshness_may_vs_vector.py`:
```
[spec] SPEC-05 §6.2 (line 159) optional acceptance ('MAY continue to be accepted'): True
[vector] d13-m4-maturing-0x14-successor-allows-prev-head-admit: expected=(ADMIT, None) reference=('ADMIT', None)
[vector] d13-m4-matured-0x14-successor-refuses-stale-head: expected=(REFUSE, CHAIN_FRAME_INVALID) reference=('REFUSE', 'CHAIN_FRAME_INVALID')
CONFIRMED: prose makes maturing-successor head acceptance a MAY while the normative vector mandates ADMIT; a verifier using the permitted refusal branch fails conformance and disagrees with the reference on the same inputs
```
**Fix** — make it a MUST (matching the vector and reference) or mark the vector as one admissible outcome.

### D18G-NOT-01 [LOW] Notary-act verification order and parent-grant error propagation: prose ≠ reference (refusal-code split)
`spec/SPEC-05-contracts-and-credentials.md:134-139` mandates "Verifying any `seallink-notary/1` MUST execute in order" 1 wire → 2 anchor/depth/0x14 → 3 issuer/`0x0b` → 4 journal closure + seal → 5 parent-grant binding, with "`CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`, `CRED_ISSUER_CLOSED`, `SEAL_SPENT`, `CHAIN_*`, and `JOURNAL_*` propagate verbatim". Reference: `tools/seallink_verifier.py:7340-7356` evaluates the step-5 bindings (and the step-4 journal closure) before steps 2-3, and the grant path `:11922` propagates `SEAL_UNAVAILABLE` (absent from the prose list) while collapsing every `CHAIN_*`/`JOURNAL_*` to `NOTARY_REQUIRED`. No vector pins these combinations, so a prose-following clean-room implementation returns different refusal codes (and, for a spent `notary_seal` + wrong notary, a durable `CLOSE` the reference never writes). Separately, `SPEC-05:133` requires a mismatched `0x05` withdrawal document to refuse `CHAIN_FRAME_INVALID` for revocable notary acts, but `verify_notary_act` has no withdrawal-document input at all (unlike `verify_credential`), so the reference always writes `CRED_REVOKED_FOR_CAUSE`. Verdicts stay REFUSE — LOW. **PoC** `poc_notary_order_propagation.py`:
```
[spec] SPEC-05 line 139: prose propagation set incl. CHAIN_* and JOURNAL_*: True
[code] tools/seallink_verifier.py:11922 grant-path propagation set: ['CRED_ISSUER_CLOSED', 'CRED_REVOKED_FOR_CAUSE', 'LOG_COMPROMISED', 'LOG_ENTRY_REVOKED', 'SEAL_SPENT', 'SEAL_UNAVAILABLE']
       code-only: ['SEAL_UNAVAILABLE']; prose families missing from code: CHAIN_*=True, JOURNAL_*=True
[run] anchor depth insufficient ONLY (step 2 defect)                      -> ('REFUSE', 'CHAIN_DEPTH_INSUFFICIENT')
[run] anchor depth insufficient + notary not in allowed_notaries (step 5) -> ('REFUSE', 'NOTARY_REQUIRED')  (prose order + 'CHAIN_* propagate verbatim' => ('REFUSE', 'CHAIN_DEPTH_INSUFFICIENT'))
[spec] SPEC-05 line 133: notary 0x05 'mismatched withdrawal doc refuses CHAIN_FRAME_INVALID': True
[code] verify_notary_act accepts a withdrawal doc: False (verify_credential: True) -> a mismatched 0x05 doc can never refuse CHAIN_FRAME_INVALID; the reference always closes CRED_REVOKED_FOR_CAUSE
CONFIRMED: verify_notary_act checks the step-5 parent binding before steps 2-4, the grant path's propagation set (adds SEAL_UNAVAILABLE, collapses CHAIN_*/JOURNAL_*) contradicts SPEC-05 §5 item 3, and the notary 0x05 withdrawal-doc check is unimplemented
```
**Fix** — align the code with §5 item 3 (bindings last; propagate `CHAIN_*`/`JOURNAL_*`; collapse `SEAL_UNAVAILABLE`; accept and check the `0x05` withdrawal document) or rewrite the prose to match, and add two-defect vectors.

### D18G-GK-02 [LOW] Hardened Gatekeeper `m-of-n` has zero fault tolerance: one trusted notary with a closed or stale log halts every artifact (undocumented trade-off)
`profiles/PROFILE-artifact-v1.md:36` makes an `absent_notary_proof` MANDATORY in `hardened` mode for every trusted notary with a pinned `log_id` that did not present a verified `log_tracked` act, and `:40` propagates `LOG_COMPROMISED` verbatim (reference `tools/seallink_verifier.py:9510-9542`). Hence one trusted notary whose log is fraud-closed (a malicious trusted notary can commit cheap, provable Mode 4 fraud on purpose) or whose head exceeds its `heartbeat_max_blocks` refuses EVERY ticket for EVERY artifact although `quorum_m` is met — a global, single-party kill switch (a trusted notary otherwise has only per-target vetoes) that `m-of-n` wording and ADR-028 do not disclose. Local policy edits recover it, so LOW. **PoC** `poc_hardened_single_notary_halt.py` (normative 2-of-3 vector + a `LOG_COMPROMISED` closure for n3 recorded with the verifier's own `_record_closure_checked`):
```
[profile] absent-notary proof MANDATORY in hardened: True; LOG_COMPROMISED propagated verbatim: True; liveness trade-off documented: False
[1] vector as published (n1+n2 pass, n3 absent-proof) -> ADMIT None
[2] same ticket, verifier holds LOG_COMPROMISED for n3's log only (quorum 2 still met by n1+n2) -> REFUSE LOG_COMPROMISED
[3] ...and without n3's absent proof -> REFUSE TICKET_PROOF_INVALID (hardened: proof mandatory)
[4] standard mode, no n3 proof -> ADMIT None
CONFIRMED: in hardened mode a single trusted notary with a closed (LOG_COMPROMISED) log halts every ticket for every artifact although quorum_m is met by the remaining notaries (zero fault tolerance, undocumented)
```
**Fix** — document it in §2/§5 and ADR-028, or scope `LOG_COMPROMISED` of an *absent* notary to "that notary's veto is unverifiable" and let operators choose (e.g. `absent_notary_failure: "deny" | "ignore_closed"`).

## Verified clean

- **RFC 9162 `checkpoints_root` / `checkpoints_peaks[]` / `append_rfc9162_leaf` / audit paths** — independent implementation written from SPEC-05 §6.2 prose only (`C_i` tag + `uint64_be(i+1)`, `M` tag, split at largest power of two, empty root, peaks left→right largest→smallest, right fold) vs `seallink_ref.rfc9162_*` and the verifier's `_advance_rfc9162_peaks`, sizes 0..69 and 127..300 incl. 0, 1 and powers of two: 0 mismatches (`check_clean_log_primitives.py`). The peak↔root relation in prose is precise enough for a clean room.
- **Fixed-Depth-256 SMT** — independent implementation (SHA-256 key hash, MSB-first, `D[0]`/`D[h]`, distinct leaf/node/empty tags, bitmap + bottom-up siblings, canonical `sib != D[h-1]`) vs `smt_root`/`smt_prove`/`smt_verify_proof`: roots/proofs agree, non-membership forgery for a present key rejected. The `DenialKeyStr` grammar is a closed 4-key universe consistently in SPEC-05 §6.3, `log.schema.json:61`, role-scoped `LogRevocation`/`LogReinstatement` patterns and the verifier (only PROFILE §4 says "3-key" → D18G-DOC-01).
- **`log_id`, `checkpoint_state_id`, `0x14` frame** — prose formulas re-derived (`log_id` with/without the predecessor pair; state id = SHA-256(JCS(payload − `prev_log_outpoint`))); `0x14` frame = standard 42-byte `6a 05 534c4e4b 14 22 01 <32B> 00` identical in SPEC-02 §5.2, `registry/opreturn-actions.json` and `encode_opreturn`/`decode_opreturn`.
- **`0x0b` cutoff semantics** — `h_anchor < h_c` survives / `>= h_c` refuses and `reg_h <= h_c <= inclusion height` are identical in SPEC-02:248, SPEC-04:56/105, SPEC-05:45/106/116/137, PROFILE-artifact:68, registry `0x0b`, ADR-023 and the verifier (`:2704`, `:3141`, `:9838`); breaks are collected only from owner-authored `SIGHASH_ALL` updates (`:2660-2735`), so a non-owner or a rotated-out owner key cannot trip one (buyer-of-name authority is the documented "transfer honesty boundary").
- **Assent freshness** — prose anchored formula (4 clauses, `block_time_lag_slack_seconds`) vs verifier `:6895-6902` (3 clauses): equivalent, the 4th clause is implied by `anchor_block_time < expires_at` and `expires_at - issued_at <= 259200`; live path uses zero slack; `block_time` is BIP-113 MTP(11); a confirmed `0x07`/`0x01` anchor without `block_time` fails `CHAIN_FRAME_INVALID` (`:11455-11473`).
- **Mode 4 sub-case (4b) `cp_prev.seq != k-1`** (listed in prose, dropped from the reference as "unreachable"): confirmed unreachable — genesis outpoint and every `vout 1` are spendable once, so both `_auth_cp` walks pin `cp_prev` at spine position `k-1`; no verdict divergence.
- **Forging fraud against an honest log (kill switch)** — reviewed every closing path of Modes 2/3/4 and of `verify_log_checkpoint` (same-seq different state, consecutive-advance checks, reorg jump): each needs a checkpoint seal-authenticated to `genesis_seal_outpoint`, committed on chain and signed under a non-broken role key, plus a state transition an honest operator (one transition per key per checkpoint, `prev_record_id` chaining, records signed by a key active in `[h_a, h_intro]`) never produces; `rec_b_raw_hex` needs a SHA-256 preimage of the committed leaf. No third-party false-`LOG_COMPROMISED` found (reasoning-based, not exhaustive).
- **Contract termination** — `_seal_allows_termination_branch` matches the SPEC-05 §2.3 script→type table; arbiter policy disjointness and the ban on ward `guardian_approvals` / ECDSA-derived keys on the arbiter branch match prose; the seal spend alone terminates.
- **Fraud-proof mode count** — 3 modes consistently in SPEC-05, SPEC-00, schema `fraud_mode` consts, registry and ADR-026 (only README says 4 → D18G-DOC-01).
- **Baseline** — `python3 tools/speclint.py --require-jsonschema`: PASS, 0 errors (one run, 50 s), no repo files modified.

## Dropped leads
- RBF + transitive state id giving permanent disagreement from different *mempool* versions — only confirmed heads at required depth are persisted; honest RBF keeps the state id; a different-state replacement surfacing after a reorg closes only verifiers that persisted the orphaned version, which is an operator MUST violation (SPEC-05 §8) with no third-party trigger.
- `release_floor` as rollback protection — static operator-maintained floor by documented design.
- `0x0b` tripped by a non-owner or stale key — impossible (owner-authored `SIGHASH_ALL` only).
- Contract `machine_clause_indices` absent → reference skips capability narrowing; prose is literally ambiguous but vectors pin ADMIT and there is no security impact.
- `LOG_COMPROMISED` of a successor log also kills predecessor-log items — consequence of the documented "unified 100% CLOSE".
- Eternal `0x09` releases from an issuer whose policy pins a `log_id` bypass log denials — documented policy semantics; `0x0b` and gossip `rel:` remain as defences.
- `seallink-log-fraud/1` `max_bytes = 262144` vs 64-hop `predecessor_chain` of 16 KiB checkpoints — not demonstrated, dropped.
- Optional `heartbeat_max_blocks` lets a silent operator freeze denials — documented verifier policy.
- Stateful-vs-cold handling of intermediate checkpoint signatures inside one log — both ignore them; no split (the split only exists for handover terminals → D18G-0B-01).
