# SealLink `v1.0.0-draft.18` — cold-start pre-freeze audit: is it ready for `v1.0.0-rc1`?

**Verdict: NO-GO.** The audit confirmed **6 BLOCKERs, 9 HIGH, 8 MEDIUM and 6 LOW** findings. Every one of them is reproduced by a runnable `poc_*.py` against the real reference verifier.

Three themes recur:
1. **Custody automaton.** The `0x13`/`0x0c` state machine is *not* a deterministic function of the chain, despite the decided "zero split-brain" guarantee.
2. **`0x14` logs.** Their lifecycle has several permanent-DoS and split-brain edges that only a protocol change can fix: cold-verifier lockout, a `0x0b`-before-handover split, and a single-key or keyless kill switch.
3. **Conformance evidence is weaker than advertised.** The project's own pre-rc1 blind dual-impl gate is unmet. About 45% of the verifier's logic-mutant behaviour is pinned only by in-file unit tests that implementers never receive.

## 0. Scope, reproducibility, and how to run

| Item | Value |
| --- | --- |
| Base | `main` @ `4522c4baa63ca309034258e32f49db1fb4e2ef15`, tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee` (verified). It is also tag `v1.0.0-draft.18`, whose SSH signature verifies against `ALLOWED_SIGNERS`, identical on `main` and the tag: `Good "git" signature … ED25519 SHA256:3swSgS2f…`. |
| Branch | `audit/draft18-cold-generalist-b02be819` (see §0.3). |
| Artifacts | `audit-artifacts/draft18-cold-generalist/` holds this report, 37 `poc_*.py` (each takes `--repo <checkout of 4522c4b>` and ends with a `RESULT:` line, or a `[poc]` summary for the mutation runner; `poc_wire_sshsig_interop.py` is a clean-check control that prints `NOT CONFIRMED`), `run_all_pocs.sh` (re-runs every PoC; `--with-mutation` adds the slow mutation runs), and `logs/` (captured output of every run quoted here). |
| Re-run | From a checkout of this branch: `python3 audit-artifacts/draft18-cold-generalist/<poc>.py` (`--repo` defaults to the containing repository root, i.e. `4522c4b` plus this directory). The mutation PoCs copy the repo per worker, so give them a clean tree: `git worktree add --detach /tmp/sl 4522c4b && ./run_all_pocs.sh /tmp/sl --with-mutation`. |
| Environment | Python 3.14.4. CI pins 3.12 with `jsonschema==4.23.0`, but the pinned `rpds-py==0.20.1` cannot build on 3.14, so every run used the system `jsonschema` 4.19.2. No `namecoind` was available, so live nc28.0 claims are checked against the frozen evidence and the nc28.0 source tree (tag `nc28.0`, `a08218e`), not re-executed. |

### 0.1 Baseline: all CI gates pass locally (`logs/speclint.log`, `adapter.log`, `bundle.log`)
- `speclint.py --require-jsonschema` → `PASS: 0 errors`. It reports 123 rules, 39 types, 90/90 codes, 15 schemas, 309 crypto checks, 1879 verifier checks and 12143 schema checks.
- `nc_rpc_adapter.py` self-test PASS.
- `run_traces_regtest.py --self-check` PASS.
- Both `SHA256SUMS` files OK.
- `build_bundle.py --check` OK.
- The full mutation gate enumerates exactly the advertised 3499 sites.

**None of the findings below is detected by any existing gate.**

### 0.2 Method
I did a cold read of SPEC-00/02/04 and the CI/release tooling myself. Five parallel, independently briefed deep dives covered custody, `0x14` logs, grants/sessions/migration, wire/consistency, and Tier-2 SPV/time.

**Every candidate finding from a deep dive was re-executed by me from this directory before inclusion.** Where its logic was questionable I re-derived it from the spec text. Two of my own mutation "survivors" turned out to be equivalent mutants and were demoted (§2.2, H-8). Unconfirmed hypotheses were dropped (§5).

### 0.3 Process note (branch suffix)
A second, independent Claude session had been launched with the same brief inside the same checkout `/home/agent/seallink-spec`, two minutes after this one. I had created `audit/draft18-cold-generalist` first (reflog 13:07:39). To avoid two agents sharing one index and working tree, this audit moved to an isolated worktree and the suffixed branch `audit/draft18-cold-generalist-b02be819`, as the brief allows. The other session's files were left untouched, and it was told so.

## 1. Findings at a glance

| ID | Sev. | Domain | One-line summary | PoC |
| --- | --- | --- | --- | --- |
| B-1 | BLOCKER | custody `0x13`/`0x0c` | Origin automaton state depends on optional off-chain preimages. On an identical chain one verifier admits the subject under `B_3` and another refuses forever. | `poc_0x13_presentation_dependent_chain.py`, `poc_custody_offchain_invalid_flag_split.py` |
| B-2 | BLOCKER | custody `0x13` × ChainView | A missing `b2_reg` lineage is read as "not registered", so a matured `0x13` turns inert and the superseded `B_1` is re-admitted. The reference adapter produces such a view silently, and the presenter can force it. | `poc_custody_b2_lineage_failopen.py` |
| B-3 | BLOCKER | `0x14` logs | Every new (cold) verifier permanently refuses every item of a log lineage after more than 64 handovers or 16,384 cumulative checkpoints. The documented "pin a recent epoch" remedy does not exist. | `poc_logs_coldwalk.py` |
| B-4 | BLOCKER | `0x14` × `0x0b` | A `0x0b` break whose `h_c` precedes a routine handover splits stateful from cold verifiers permanently, and kills items anchored *below* `h_c`. | `poc_logs_0x0bsplit.py` |
| B-5 | BLOCKER | `federated-screening` | Phase-2 PII disclosure (and Phase-1 screening) admit a grant issued by *anyone*, approved by that issuer's own L2 device (`trust_root_pin = grant.issuer`). | `poc_grants_fed_selfapprove.py` |
| B-6 | BLOCKER | governance | The project's own pre-rc1 blind dual-impl gate is unmet. All docs are still at `vectors` maturity, and five constants are still "provisional before freeze". | `poc_rc1_gate_unmet.py` |
| H-1 | HIGH | `0x14` | The single `log_seal` key is an irreversible kill switch for 100% of a log's items, and there is no owner recovery. | `poc_logs_sealkill.py` |
| H-2 | HIGH | `0x14` fraud | An honest same-checkpoint revoke→reinstate lets *anyone* write durable `LOG_COMPROMISED`, and Mode 3 is internally inconsistent. | `poc_logs_samebatch.py` |
| H-3 | HIGH | `0x14` fraud | Beyond 16,385 checkpoints in one log no fraud proof is verifiable, while stateful verifiers keep admitting revoked items. | `poc_logs_fraudevade.py` |
| H-4 | HIGH | `FencedJournal` | §6.5 "start anew" recovery re-executes a consumed `single_use` invocation, because invocation lifetime is unbounded. | `poc_grants_recovery_replay.py` |
| H-5 | HIGH | Tier-2 SPV | After an owner rotation or transfer, Tier-1 and Tier-2 give opposite verdicts on the same pin and chain. Page 1 needs the registration-time owner, and no wire field carries it. | `poc_spv_initial_owner.py` |
| H-6 | HIGH | Tier-2 gatekeeper | The "offline" Tier-2 gatekeeper path is incomplete. Page freshness is never bound to `current_time`, so a 10-year-stale page and a transfer-withholding prefix page are ADMITted. | `poc_spv_tier2_gatekeeper_gap.py` |
| H-7 | HIGH | guardianship | Mempool guardian halt: the prose says permanent closure, while code and vector use an undocumented, reversible `halt_pending`. | `poc_custody_halt_pending_contradiction.py` |
| H-8 | HIGH | CI false assurance | The vectors alone kill only 54.9% of verifier and 29.4% of ref logic mutants. CI's "100%" is earned by in-file `self_test()`s and covers 29% of conditional connectives. | `poc_mutation_vector_only_oracle.py`, `poc_mutation_site_exclusions.py` |
| H-9 | HIGH | `webauthn-fido2` | rp_id/origin binding rules contradict each other across SPEC-01 §4.1, SPEC-03 §5, vectors and code (6 vectors). | `poc_wire_rpid_binding.py` |
| M-1 | MEDIUM | conformance contract | RUNNERS §3.3 "fixed" validation order contradicts SPEC-03/07, the reference and the vectors: 5 divergences, one of them a verdict flip. | `poc_grants_refusal_order.py` |
| M-2 | MEDIUM | conformance contract | RUNNERS is not self-sufficient: undocumented inputs flip 5 vectors, asserted fields don't exist, and it is still versioned draft.17. | `poc_consistency_runner_inputs.py`, `poc_runners_trace_contract_fields.py` |
| M-3 | MEDIUM | ChainView | Verdict-deciding fields `clock_source` and `credible_utc_interval` are missing from SPEC-02 §2.2. | `poc_consistency_chainview_fields.py` |
| M-4 | MEDIUM | wire | Several outcomes are undetermined: noncharacters (vs I-JSON), CBOR tag depth, an unwritten challenger≠disposer rule, and some refusal codes. | `poc_wire_noncharacters.py`, `poc_wire_cbor_tag_depth.py`, `poc_wire_origin_challenger_rule.py`, `poc_wire_refusal_order.py` |
| M-5 | MEDIUM | `0x14` | A reorg plus a re-signed same-`seq` checkpoint gives a permanent split (stateful `LOG_COMPROMISED` vs cold ADMIT). | `poc_logs_reorgsplit.py` |
| M-6 | MEDIUM | custody | One historical non-`SIGHASH_ALL` owner update, even after repair, voids the owner's `0x10` veto. | `poc_custody_nonall_strips_0x10_veto.py` |
| M-7 | MEDIUM | Tier-1/Tier-2 | A legacy/P2SH registrar `OP_NAME_NEW` is admitted by Tier-1 and refused by Tier-2 forever. | `poc_spv_legacy_registrar.py` |
| M-8 | MEDIUM | gatekeeper | Inner `CHAIN_TIP_STALE` is rewritten to `TICKET_PROOF_INVALID`, with two different freshness cutoffs. | `poc_spv_gatekeeper_tipage_mapping.py` |
| L-1..L-6 | LOW | various | Bearer session outlives an auth-key revocation; source-chosen migration seals; regtest BIP94; reference fail-open under `-O`; doc and CHANGELOG drift; CI wording. | see §2.4 |

## 2. Findings

### 2.1 BLOCKER

#### B-1 — The origin custody automaton is a function of *presented preimages*, not of the chain (`0x13` `active_binding_invalid`, `0x0c` invalid-preimage burn)

**Normative claim being violated**
- `spec/SPEC-04-origin-and-guardianship.md:236-238`: at `0x13` maturity the origin is promoted "from on-chain data alone … NEVER roll back to `B_1`, regardless of whether off-chain JSON `B_2` is presented, withheld, or malformed! Thus: Every verifier with the same blockchain view agrees 100% on `(active_id, active_seq, active_reg, awaiting_activation)` with zero split-brain".
- The same rule appears in D18-DEC-2 and ADR-021.

**Contradicting rule**
- `SPEC-04:240`: "broken `B_2` JSON -> `ORIGIN_BINDING_INVALID`, setting `active_binding_invalid = true`".
- The "purely on-chain" inertness filter for every *later* `0x13` (`SPEC-04:229-231`, `:244`, `:250`) makes the frame inert when `active_binding_invalid == true`.
- Code: `tools/seallink_verifier.py:5844-5886` sets the flag from the presented JSON; `:5979-5986` applies it in the Phase-4 precondition.
- The same pattern exists on the recovery line. A *presented* invalid `0x0c` preimage sets `recovery_burned` (`:5079-5094`, `:5191-5197`). Withholding it leaves an unknown-preimage pending recovery, which is `ORIGIN_STATUS_INCOMPLETE` per the `SPEC-04:213/218` table.

**PoC.** `poc_0x13_presentation_dependent_chain.py` patches the published passing vector `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit` (`B_1→B_2→B_3`). The subject commits `cand_id = object_id(B_2')`, where `B_2'` differs only in `consent_outpoint.vout`. Every on-chain datum stays valid, and the identical chain is evaluated twice:
```
verifier X  same chain, bundle={B_2', B_3'}:            ('REFUSE', 'ORIGIN_BINDING_INVALID')
verifier Y  same chain, bundle={B_3'} (B_2' withheld):   ('ADMIT_AUTONOMOUS', None)
historical at_height=750000, bundle={B_2', B_3'}:       ('REFUSE', 'ORIGIN_BINDING_INVALID')
historical at_height=750000, bundle={B_3'}:             ('ADMIT_AUTONOMOUS', None)
0x0c part: published d8-r2g01 (invalid 0x0c preimage presented): ('ADMIT_WARD', None); identical chain, preimage withheld: ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
```
- The independent `poc_custody_offchain_invalid_flag_split.py` reproduces the split with a different malformation (`seq=7`).
- Inside the `B_2→B_3` window it also yields `ORIGIN_BINDING_INVALID` versus the mandated `RECOVERY_FORBIDDEN`.
- A realistic honest trigger exists. `SPEC-04:233` accepts *any* consent input whose prevout script matches `B_2`'s owner script, but `SPEC-04:226` and code `_validate_b2_invariant` (`:4443-4452`) require the JSON's `consent_outpoint` to come from a `T_offer` `OP_NAME_UPDATE` on `B_2`. A wallet that consents with an ordinary UTXO of `B_2`'s key therefore produces an on-chain-valid rebind whose JSON is "broken".

**Why it blocks the freeze**
- Two conforming verifiers with byte-identical chain views disagree on which binding is the person's identity, live and historically.
- The subject can **repudiate** everything it later did under `B_3` (assents, contracts, credentials) by disclosing a preimage only it holds.
- On the `0x0c` line, the disposer+arbiter who authored a malformed preimage choose which verifiers see `recovery_burned`.
- The fix changes the custody automaton's verdicts, which is a consensus change once deployed.

**Minimal fix**
- Remove `active_binding_invalid` and `invalid_rec_preimages` from every *automaton* transition (`SPEC-04:231/244/250`, ADR-021, code `:5847/:5886/:5985`, `:5193`).
- Treat a malformed preimage purely as a live-admission refusal (`ORIGIN_BINDING_INVALID` for the presenter), never as stored state.
- Chained `0x13` is then gated only by on-chain `awaiting_activation`, and `0x0c` burn only by on-chain facts.
- Add a vector pair (preimage presented vs. withheld) that must yield identical automaton state.

#### B-2 — `0x13` treats *absence of the `b2_reg` lineage* as proof of non-registration, which resurrects a superseded binding

**Where**
- `SPEC-04:232` makes a `0x13` frame inert when "`b2_reg` … is NOT a confirmed `OP_NAME_FIRSTUPDATE`" but requires no positive evidence.
- The ChainView contract (`SPEC-02:68`, `conformance/schemas/chainview.schema.json`) cannot distinguish "not fetched" from "does not exist".
- Contrast: a `0x0c` target lineage that is missing or truncated fails closed with `ORIGIN_STATUS_INCOMPLETE` (`SPEC-04:202`).
- Code: `seallink_verifier.py:5519-5521` returns "rejected" rather than incomplete.
- Reference adapter:
  - `nc_rpc_adapter.py:1606` defaults `max_hint_names=64`;
  - `:1896` drops further lineages with a silent `break`;
  - `:336-340` harvests any presented `"name"` field as a hint.
- Decided vector #1408 `d17-dec2-0x13-unregistered-b2-reg-inert-b1-survives` *requires* the fail-open verdict, and so freezes it.

**PoC.** `poc_custody_b2_lineage_failopen.py`, base `d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit`. The `B_1` holder presents the bundle without `B_2`:
```
[B' B_1-holder bundle, complete view, assert id(B_1)] -> ('REFUSE', 'ORIGIN_BINDING_INVALID')
[C' same bundle, view WITHOUT b2_reg lineage]        -> ('ADMIT_AUTONOMOUS', None)   effective_binding = id/alice-v1 (superseded B_1)
[default max_hint_names=64, presenter bundle padded with 63 existing-name refs] #lineages=64 id/reb-b present=False … node_reachable=True bracket_consistent=True any_truncated=False
```

**Why it blocks the freeze**
- A superseded custody binding comes back to life (impersonation of an origin-certified subject by whoever holds the old name's keys), and conforming verifiers split on the active binding.
- The reference stack can be steered into it by the presenter.
- A decided vector would have to flip.

**Minimal fix**
- Make the `0x13` frame inert only on positive evidence: the tx is absent from a `txindex`-backed node, or is not a FIRSTUPDATE at or before `h_13`.
- If the `b2_reg` lineage, `tx13`, or a consent prevout is missing, refuse `ORIGIN_STATUS_INCOMPLETE` (code `:5520-5521`).
- Adapters MUST include every `b2_reg` referenced by an included `0x13`, and MUST fail closed (never `break`) when a hint budget is exhausted.
- Re-specify vector #1408 with explicit non-existence evidence.

#### B-3 — A long-lived `0x14` lineage becomes permanently unverifiable for every *new* verifier

**Where**
- `SPEC-05:150`, `:160` and `:169` cap cold verification at `predecessor_chain <= 64` and `max_total_0x14_steps = 16384`.
- They require walking "every predecessor log … bottom-up", and offer only "(cold verifiers on long-lived logs pin a recent epoch `expected_log_id`)".
- But `expected_log_id` is purely a membership test (`SPEC-05:151`). No normative step lets a walk stop at a pinned epoch.
- `log_id` commits to `predecessor_terminal_denials_root` only at `seq == 1`; it is forbidden at `seq >= 2` (`SPEC-05:148-149`, `schemas/log.schema.json` `LogCheckpoint…allOf[0]`).
- ADR-035:36-37 claims "unlimited lifetime" and the epoch pin. GUIDE-01 recommends a handover every 4096 checkpoints.
- `heartbeat_max_blocks ∈ [1, 525600]` (`manifest.schema.json#/$defs/LogBindingSpec`), so an issuer may checkpoint every block. That makes 16,384 checkpoints ≈ 114 days at one per block, and ≈ 45 years at one per day.
- Code: `seallink_verifier.py:1547`, `:7519`, `:8000-8028`.

**PoC** (`poc_logs_coldwalk.py`)
```
[64 predecessor logs] cold verify NEW diploma            -> ('ADMIT', None)
[65 predecessor logs] cold verify NEW diploma            -> ('REFUSE', 'CHAIN_FRAME_INVALID')
[65] + expected_log_id pinned to current epoch           -> ('REFUSE', 'CHAIN_FRAME_INVALID')
[65] cold verify OLD diploma (anchored in L_0)           -> ('REFUSE', 'CHAIN_FRAME_INVALID')
[65] STATEFUL verifier NEW / OLD                          -> ('ADMIT', None) / ('ADMIT', None)
[4 predecessor logs x 4096 checkpoints] 16387 steps       -> ('REFUSE', 'CHAIN_FRAME_INVALID')
```

**Why it blocks the freeze**
- Every new relying party (a new employer, a new OS gatekeeper, or a verifier that lost its journal) is locked out of every credential, notary act and release in the lineage, forever.
- Stateful verifiers keep admitting the same items, so verifiers split by age.
- The remedy needs new committed data or a normative anchor format, which is a wire and verification-rule change.

**Minimal fix**
- Carry `predecessor_terminal_denials_root` and a checkpoint-chain accumulator at every `seq`, *or* standardise a verifier-policy anchor `{log_id, seq, checkpoint_state_id, denials_root}`.
- Let cold walks stop at the pinned anchor and count the budget from there.
- Add vectors for a cold verifier on a lineage longer than 64 hops or 16,384 steps.

#### B-4 — A `0x0b` compromise break with `h_c` before a routine handover splits verifiers forever

**Scenario** (all honest-operator behaviour)
1. `link.cred` key K1 is silently stolen at 750150.
2. The operator performs a routine handover L0→L1 at 750200; the terminal checkpoint is signed with K1.
3. At 750250 the owner rotates to K2 and publishes `0x0b(K1, h_c=750150)`, i.e. `h_c` at the true compromise height, per the `SPEC-05:208` guidance on choosing `h_c`.

**Where**
- The stateful O(1) path never re-checks a persisted head (`SPEC-05:150,169`; code `:7544-7607`).
- The cold path applies `0x0b` to the terminal checkpoint signature (code `:7979`, then `:3140-3153`).
- The spec never says whether `0x0b` applies to checkpoint signatures (an SL-ARCH-010 ambiguity).
- The closed `log-head` journal body (`schemas/invocation.schema.json#/$defs/JournalEntry`) records no signer policy, so a stateful verifier *cannot* re-apply a later break.

**PoC** (`poc_logs_0x0bsplit.py`)
```
Verifier A (stateful) C_old (h_anchor 750100 < h_c 750150) -> ('ADMIT', None)
Verifier B (cold)     C_old                                 -> ('REFUSE', 'CRED_ISSUER_CLOSED')
Verifier B (cold)     C_new (K2, after rotation)            -> ('REFUSE', 'CRED_ISSUER_CLOSED')
Verifier B' (stateful, late) L1 head -> ('REFUSE','CRED_ISSUER_CLOSED'); closures written=1
```

**Why it blocks the freeze**
- The result contradicts "anchors at `h_anchor < h_c` survive" (`SPEC-05:106`) and permanently splits conforming verifiers.
- The issuer cannot repair it: the terminal is immutable, and narrowing via `min(h_c)` forbids raising `h_c`.

**Minimal fix.** Decide normatively, then add a vector for exactly this timeline:
- **Either** the checkpoint spine is authenticated by the `log_seal` chain plus a signature valid at `h_cp`, with `h_c` applying only to items and state records, identically on cold and stateful paths;
- **or** `0x0b` applies uniformly, with `role_policy_sha256` added to the `log-head` body and persisted heads re-checked.

#### B-5 — `federated-screening`: PII disclosure authorised by the grant's own issuer

**Where**
- `SPEC-07:59` (Phase 2) passes `trust_root_pin = grant.issuer` and `expected_target_executor = grant.executor.name` into `verify_owner_command`. Both values come from the *presented* grant.
- `SPEC-03:188-195` requires a **mandatory local** `trust_root_pin` for commanding one's *own* executors, and says device keys "MUST NEVER be accepted by foreign services".
- SL-ARCH-001 (`SPEC-00:49`): "Pins MUST come from local verifier configuration, never from presenter-supplied input".
- `SPEC-07:78` (§4.1(3)) requires a target-authority binding (`GRANT_TARGET_UNAUTHORIZED`), but Phase 2 has none. `fields_sha256` has no defined preimage tying it to a data subject.
- Code: `seallink_verifier.py:14100-14113` (`trust_root_pin=iss_pin`).

**PoC** (`poc_grants_fed_selfapprove.py`). The baseline vector `federation-contour-a-p256-l2-admit` is used with the vault pinned via `policy.local_executor`:
```
baseline (issuer id/alice, alice L2 device)          -> ('ADMIT', None)
attack   (issuer id/mallory, mallory's own L2 device) -> ('ADMIT', None)
  policy.trusted_peers: ['id/peer-b'] (recipient id/mallory-drop not listed); fields_sha256 identical to holder's request
phase-1 screening, peer self-issues 1e9-read screening grant via id/mallory -> ('ADMIT', None)
```

**Why it blocks the freeze.** A decided v1.0 module mandates an authorisation flow in which an unrelated actor's self-signed approval releases PII from someone else's vault. It also violates SL-ARCH-001 and SPEC-03 §6.

**Minimal fix**
- Make `policy.trust_root_pin`, the vault owner's local `NamePin`, mandatory.
- Refuse `FEDERATION_POLICY_DENIED` unless `grant.issuer` equals it, and pass *that* pin to `verify_owner_command`, in both phases.
- Define the `fields_sha256` preimage and bind it to the holder.
- Add negative vectors.

#### B-6 — The project's own pre-rc1 freeze gate is not met

**Where**
- `OPEN-QUESTIONS.md:21`: "Before freezing `v1.0.0-rc1`, an independent clean-room verifier in Rust or Go MUST be implemented strictly from `spec/`, `schemas/`, `registry/`, and `vectors/RUNNERS.md` … and pass 100% of all `vectors/*.json` suites alongside live two-node `nc28.0` regtest execution".
- `decisions/ADR-037:29`: "Freezing `v1.0.0-rc1` explicitly requires blind clean-room verification in Rust and Go".
- Maturity ladder: `CONFORMANCE.md:63-65` and `SPEC-00:116-120`.
- `OPEN-QUESTIONS.md:25` is titled "Provisional Numeric Constants (Subject to Empirical Calibration Before Freeze)".
- `ADR-037:35` cites "8 independent Go and Rust ports" from earlier drafts. None targeted draft.18, and the draft.18 vectors changed (journal tags, Profile W).

**PoC** (`poc_rc1_gate_unmet.py`). It finds 0 of 11 normative docs beyond `vectors` maturity and no non-Python implementation or result at `4522c4b`. Still provisional: `OQ-010` `LAG`, `OQ-011` `S`, `OQ-013` tip-age cutoffs, `OQ-014` admin-override `D`, and `OQ-015` recovery minimum delay. `OQ-015` is validity-relevant: `name_recovery.delay_blocks ∈ [144, 525600]` and the `0x13` `min_d` depend on it.

**Why it blocks the freeze.** Freezing would violate the project's own decided governance. The evidence in H-8 and in M-1, M-6, M-7 and M-8 shows exactly the clean-room divergences the gate exists to catch.

**Fix.** Run the blind Rust/Go implementation against draft.18 (after the fixes above), publish its results in-tree, and settle or explicitly decide the provisional constants.

### 2.2 HIGH

#### H-1 — The `log_seal` key alone is an irreversible kill switch for every item of a log
- **Where:** `SPEC-05:159` (code `:8116-8144`). Spending the head's `vout 1` with any non-`0x14` transaction, or with a garbage `0x14` one, makes the head refuse `CHAIN_FRAME_INVALID` for everyone, and no successor, handover or EOL can ever be created.
- **No recovery:** `0x0b` covers only `cred|notary|grant|release` (`schemas/credential.schema.json#/$defs/CredentialBreak/properties/role`), so the owner has no recovery path.
- **Exposure:** `log_seal` is a single ECDSA key in an HSM/KMS account (`registry/key-roles.json` custody tier `isolated_signer_with_presence`; `GUIDE-01:23`). A single theft, or an accidental wallet spend, is enough.
- **Contradiction:** `decisions/ADR-026:18` promises to "Eliminate every … single-hot-key retroactive kill-switch".
- **PoC:** `poc_logs_sealkill.py` gives healthy: 3× ADMIT. After a plain spend *or* a garbage `0x14`: cold 3× `CHAIN_FRAME_INVALID`, and stateful (log-head already persisted) 3× `CHAIN_FRAME_INVALID`.
- **Fix (must be in v1.0):** add an owner-authenticated freeze, e.g. `CredentialBreak.role += "log_seal"`, so that the last head confirmed before `h_c` becomes an EOL-equivalent final state. A later forward-only action (`0x15..0x1f`) would never be honoured by v1.0 verifiers.

#### H-2 — Keyless `LOG_COMPROMISED`: an honest same-checkpoint revoke→reinstate lets anyone kill the whole log
- **Where:** the only constraint is a parenthetical "honest-log rule of at most one SMT state transition per denial key per checkpoint" inside the *verifier's* fraud text (`SPEC-05:189`). There is no operator MUST.
- **Internal inconsistency:** the Mode-3 included-slot branch (`SPEC-05:192`, code `:8834-8835`) tolerates two transitions per checkpoint, while the absent-slot and genesis branches (`:190-191`, code `:8660`, `:8745-8790`) treat the same thing as fraud.
- **PoC:** `poc_logs_samebatch.py`. The honest log admits C1 (revoked and reinstated in cp2) and C2. An unsigned third-party Mode-3 proof is then ADMITted, and afterwards C1 → `LOG_COMPROMISED` and **unrelated** C2 → `LOG_COMPROMISED`. The included-slot branch on the same behaviour returns `CHAIN_FRAME_INVALID` (tolerated).
- **Fix:** either state the operator MUST and make the included-slot branch flag `state_seq` jumps for adjacent checkpoints, or allow several transitions per batch in the absent-slot and genesis branches. Add vectors either way.

#### H-3 — Fraud proofs become unverifiable for a single log beyond 16,385 checkpoints
- **Where:** fraud-proof checkpoint authentication always walks to genesis within `max_total_0x14_steps` and never uses the journal head (code `_auth_cp` `:8404-8475`; `SPEC-05:187`). Meanwhile stateful verifiers advance in O(1), and the 4096-checkpoint handover cadence is only a SHOULD (`SPEC-05:160`).
- **PoC:** `poc_logs_fraudevade.py`. At N=16000 the Mode-2 proof is ADMITted. At N=16400 the stateful verifier ADMITs the *revoked* diploma, and the Mode-2 proof is refused `CHAIN_FRAME_INVALID` (with a non-conforming 2^20 budget it is ADMITted).
- **Impact:** a dishonest long-log operator becomes un-policeable.
- **Fix:** make a per-log `seq` cap a verifier-enforced MUST, and/or let fraud-proof authentication stop at a persisted head or the B-3 anchor.

#### H-4 — `FencedJournal` "start anew" recovery re-executes a consumed `single_use` invocation
- **Where:** `SPEC-06 §6.5` (line 209) waits only for `header_time > fenced_at + 7200 s` and re-treats only *uncertain* reservations.
- **Unbounded lifetime:** nothing bounds `exp − iat` of `seallink-invocation/1`. `single_use` invocations must outlive `min_depth`, which can be up to 1440 blocks.
- **Chain-only signal:** `ready_once` is derived from the chain alone (code `:2398-2403`), so after journal loss the confirmed `0x11` spend looks like a fresh authorisation.
- **PoC:** `poc_grants_recovery_replay.py`. J1 executes and records `single_use_consumed`. J2 then goes through recovery → boundary at `fenced_at+7201`. The same invocation with the same `use_txid` at now+7300 s returns `ADMIT … reserved`, i.e. a second execution.
- **Fix:** after a start-anew, refuse `INVOKE_REPLAY` for every invocation, session-open or owner command with `iat < fenced_at`. Bound invocation lifetime. Treat any single-use seal already spent at recovery time as consumed. Add a vector.

#### H-5 — Tier-1/Tier-2 owner-policy split after a cold rotation or transfer
- **Where:** `PROFILE-artifact-v1.md:64,78` require Page-1 `OP_NAME_FIRSTUPDATE` output `== compile(expected_owner_policy)`, i.e. the *registration-time* owner (`seallink_ref.py:3984`; `seallink_verifier.py:9754`).
- **Mismatch with Tier-1:** Tier-1 and every signed `NamePin` carry the *current* owner (`seallink_verifier.py:2593-2599`, `3087-3096`).
- **No carrier:** the closed page schema (`profile-artifact.schema.json:111-113`) and the Page-1 cursor ban leave no field to convey the registration-time owner.
- **Live evidence:** the frozen live trace-07 does exactly this rotation (`run_traces_regtest.py:3779-3788`).
- **PoC:** `poc_spv_initial_owner.py` (real nc28.0 trace-07 data). With the current 2-of-2 pin, Tier-1 ADMITs and Tier-2 refuses `TICKET_PROOF_INVALID`. With the initial key, Tier-1 refuses `NAME_OWNER_MISMATCH` and Tier-2 ADMITs. Adding a field yields `WIRE_MEMBER`.
- **Fix:** derive the registration-time policy from the witness that spends the FIRSTUPDATE output (the verifier already does this for later rotations at `:9848-9866`), then require that final owner == caller's pin.

#### H-6 — The "offline / Tier-2 SPV gatekeeper" is not a complete procedure, and stale or withheld pages are admitted
- **Where it is advertised:** `SPEC-02:29`, `PROFILE-artifact-v1:48`, `CONFORMANCE.md:33` ("Tier-2 SPV Gatekeeper") and `registry/object-types.json:442` ("Offline-verifiable").
- **What the code actually does:**
  - `verify_artifact_ticket` requires a live Tier-1 observation (`seallink_verifier.py:9220`).
  - It never calls the Tier-2 verifier.
  - The closed ticket schemas carry bare txids, with no headers or branches.
  - `current_time` is used only for the +2 h future bound (`:9682`), so page *freshness* is presenter-chosen.
- **Provider count:** the k ≥ 2 provider rule is a MUST at `PROFILE:99` and a SHOULD at `:145`.
- **PoC:** `poc_spv_tier2_gatekeeper_gap.py`:
  - a ticket with no txindex or no peer → `CHAIN_UNHEALTHY`;
  - a Tier-2 page whose `current_time` is 10 years past its tip → **ADMIT**;
  - a prefix page withholding the height-659 transfer → **ADMIT**, returning the pre-transfer owner as final;
  - the Tier-1 analogue → `CHAIN_TIP_STALE`.
- **Fix:** either re-scope (gatekeepers are Tier-1; delete the "offline" wording; make a tip-age bound vs `current_time`, an `expected_registration` input and a k ≥ 2 agreement rule normative), or add SPV inclusion members to the ticket schemas (a wire change).

#### H-7 — Guardian fast-halt: prose mandates a permanent closure, code/vectors implement a reversible `halt_pending`
- **Prose:** `SPEC-04:127` says the "First observation in mempool permanently terminates that guardian's authority … (only non-`vacant` burns or unconfirmed mempool halts record permanent outpoint closure)".
- **Code and vector:** `halt_pending` appears in no `spec/*.md`. The slot table (`SPEC-04:129-145`) lacks it. The code `:6479-6490` writes no closure, and vector `d18-b07-guardian-shallow-active-to-vacant-halt-pending` expects it.
- **PoC:** `poc_custody_halt_pending_contradiction.py`. A halt in mempool gives `halt_pending` with 0 closures. If the halt is evicted, the slot is **active** again. Recording the prose closure instead turns the later clean halt into `contested_burned`, whereas a stateless verifier gives `vacant`.
- **Impact:** implementations built from the prose and from the vectors disagree on guardian authority (SL-ARCH-010).
- **Fix:** put `halt_pending` in the normative table and drop "or unconfirmed mempool halts", or keep the closure and specify spend-first ordering. Add journaled evict and re-appoint vectors.

#### H-8 — False assurance: the published vectors do not pin ~45% of the verifier's logic; CI's "100% strict-semantic" comes from non-exported in-file tests
- **Where:** `tools/mutation_audit.py:729-821` (`_run_forked_oracle`; `sv.self_test()` at `:771`, `sl.self_test()` at `:806`, `except AssertionError` → `semantic_fail` at `:819`). For `verifier` and `ref`, the oracle runs the mutated file's own `self_test()` *first* (`seallink_verifier.py:14151-17070`, `seallink_ref.py:4610-6532`, about 4,800 lines that a clean-room implementer never receives). Any `AssertionError` counts as a *semantic* kill, including the 106 production-code `assert`s in the verifier.
- **Logic-mode scope:** `_collect_bool_logic_positions` (`:142-204`) drops every connective whose left operand is a bare name, attribute or subscript, any `in`/`is` comparison, or any `len()` comparison.
- **Measured** (logs in `logs/`):
  - `poc_mutation_vector_only_oracle.py` neutralises *only* `self_test()` via an import hook and keeps the real oracle (every vector suite plus the constraint fixtures):
    - **verifier/logic: 256/466 killed (54.9%), 210 survive**. CI reports 466/466. Survivors include WebAuthn RP binding (`:273`), observation-bracket consistency (`:2039-2048`), `0x0b` `h_c` bounds (`:2971`), set-entry head binding (`:3233-3247`), auth challenge/upgrade field checks (`:3621-3801`), guardian incoming assent (`:4098-4101`), `0x0e` CSV-branch sequence bits (`:4338`), and `B_2` `origin_id`/`network`/`genesis`/`supersedes`/`seq` checks (`:4507-4511`).
    - **verifier/boundary: 298/317 (94.0%), 19 survive.** Boundaries are well pinned; the gap is concentrated in logic.
    - **ref/logic: 37/126 (29.4%), 89 survive**, all of which CI's in-file `self_test()` kills. They include the Ed25519 point and small-order rejection (`seallink_ref.py:988`), the BIP-340, Ed25519 and P-256 input guards (`:798`, `:982`, `:1196`), P-256 DER strictness (`:1217-1230`), CBOR canonical int/float rules (`:1346-1436`) and WebAuthn origin and port parsing (`:1496-1546`). Some of these may be redundant guards; the point is that *the vectors do not pin them*.
  - `poc_mutation_site_exclusions.py`: only **463 of 1,600 (28.9%)** conditional connectives in the verifier are ever logic-mutated (ref 30.1%, adapter 15.0%).
  - `poc_mutation_excluded_sites_survive.py`: of 8 excluded security connectives, 6 are killed by the full CI oracle. The 2 survivors (`:4558`, `:7705`) are equivalent mutants, so this is a *scope* gap, not a proven missed bug.
- **Why HIGH:** the advertised "100.0% (3499/3499)" (release notes, CHANGELOG, ADR-038) reads as "the conformance suite pins the reference's behaviour". For about 45% of logic mutants it does not. A Rust or Go port can omit those checks and still pass every vector, which defeats the B-6 gate this evidence is meant to support.
- **Fix:**
  - run the mutation oracle against `vectors/` only, and report self-test kills separately;
  - export the self-test regressions as vectors (`security-conformance.json` cases);
  - replace production `assert`s with explicit refusals (see L-4);
  - narrow the logic-mode exclusion to operands whose inversion provably raises.

#### H-9 — `webauthn-fido2`: rp_id/origin binding rules contradict each other across SPEC-01, SPEC-03, vectors and code
- **SPEC-01:74** says every FIDO2 verifier, *including* auth-challenge and auth-upgrade, binds `rp_id` to `expected_rp_id` or "the parsed ASCII hostname of `service_id`", and that a mismatch is `WIRE_SIGNATURE`.
- **SPEC-01:88** makes origin a host-membership test with no port.
- **SPEC-03:178** gives OR/registrable-suffix binding with `AUTH_CHALLENGE_INVALID`.
- **Code** follows SPEC-03 (`seallink_verifier.py:3638-3644`, `:3820-3827`) and additionally binds the origin port (`:255-265`, `seallink_ref.py:1511-1529`), which no spec text requires.
- **PoC:** `poc_wire_rpid_binding.py`. On 6 vectors, a SPEC-01-faithful implementation refuses 2 ADMIT vectors (suffix match `example.org` for `sso.example.org`), admits 1 REFUSE vector (`d18-h01-fido2-port-mismatch-refuse`), and returns a different code on 3.
- **Fix:** rewrite SPEC-01 §4.1 rule 1 to defer auth-challenge and auth-upgrade to SPEC-03 §5. Specify `(scheme, host, effective port)` equality for `expected_hosts`. Align `CONFORMANCE.md:34`.

### 2.3 MEDIUM

#### M-1 — `vectors/RUNNERS.md` §3.3 "fixed normative validation order" contradicts SPEC-03, the reference and the vectors (5 divergences, one a verdict flip)
`poc_grants_refusal_order.py` shows five divergences:
1. **Owner command, replayed and expired.** `RUNNERS.md:121` puts the time window first (`INVOKE_TIME_INVALID`). The reference checks the nonce first and returns `INVOKE_REPLAY`.
2. **Foreign-service owner command on the wrong chain.** RUNNERS wants `CHAIN_MISMATCH`; the reference returns `DEVICE_UNAUTHORIZED`.
3. **Auth-challenge/upgrade replay.** `RUNNERS.md:120` says `INVOKE_REPLAY`, while SPEC-03, the reference and the shipped vectors use `AUTH_CHALLENGE_INVALID`.
4. **Provisional (unnamed) auth challenge with the node in IBD and 0 healthy peers.** RUNNERS mandates `check_chain_observation` first (→ `CHAIN_UNHEALTHY`); the reference returns **ADMIT**.
5. **Migration activate.** `RUNNERS.md:123` and `CONFORMANCE.md` §1.1 check `local_executor_pin` first; the reference checks it only after chain observation and journal, returning `CHAIN_UNHEALTHY` instead of `GRANT_EXECUTOR_MISMATCH`.

**Fix:** pick one order per entrypoint, align SPEC-03/07, RUNNERS rows 120/121/123 and the code, and add one vector per divergence.

#### M-2 — The runner contract is not self-sufficient, despite "executable … without reading any reference implementation" (`RUNNERS.md:8`)
- **Undocumented inputs** (`poc_consistency_runner_inputs.py`). `statement.expected_rp_id`, `issuer_role.require_custody_chain` and `init_verifier.binding_profile` are read by `build_security_suite.py` (lines 45, 68-83, 256), but RUNNERS does not document them. Removing any of them flips **5 vectors** (e.g. `d15-hw-statement-fido2-up-admit` → `REFUSE WIRE_SIGNATURE`).
- **Assertions over fields that do not exist** (`poc_runners_trace_contract_fields.py`). §6.1 orders runners to assert `expected_journal_commitment` (`RUNNERS.md:251`) and §6.2 `expected_active_name` (`:252`). Neither key exists in any trace vector, and the oracle (`speclint.py`) never checks them.
- **Stale header and runner count.** RUNNERS still declares `1.0.0-draft.17`, and says "42 runners" although 43 are used.
- **Python-only call.** trace-01 is driven through a Python-only argument (`receipt_env_for_cache`, `speclint.py:300-308`).
- **Fix:** document the three inputs, add or remove the asserted fields, fix the header and runner count, and describe trace replay without Python-API parameters.

#### M-3 — ChainView fields that decide verdicts are absent from the normative SPEC-02 §2.2 table
- `clock_source` and `credible_utc_interval` exist only in `conformance/schemas/chainview.schema.json:238-239` and the code (`seallink_verifier.py:2114`, `:5021`).
- `poc_consistency_chainview_fields.py`: dropping `clock_source` flips `d7-a09` from `CHAIN_CLOCK_ERROR` to ADMIT. Dropping `credible_utc_interval` turns an `ADMIT_WARD` case into `GUARDIAN_TIME_BOUNDARY` (the field appears 411× in vectors).
- **Fix:** add both rows to SPEC-02 §2.2.

#### M-4 — SPEC-01 leaves several accept/reject and refusal-code outcomes undetermined (wire-format decisions that must precede freeze)
- **(a) Unicode noncharacters on the core wire.** The wire is "Restricted RFC 8785" and RUNNERS labels steps 1-4 "UTF-8/I-JSON" (`RUNNERS.md:118`), and I-JSON/RFC 7493 forbids noncharacters. Yet SL-WIRE-005 (`SPEC-01:21`) permits them, and the reference admits signed objects containing U+FFFE/U+FDD0/U+10FFFF while refusing them inside `clientDataJSON` (`SPEC-01:84`). Zero vectors pin it (`poc_wire_noncharacters.py`). Accept-vs-reject of signed objects is irreversible after freeze.
- **(b) FIDO2 CBOR depth.** The prose counts containers ("max container nesting depth 16", `SPEC-01:81`), but the reference also counts tags (`seallink_ref.py:1364-1368`). A depth-16 extension map with an inner tag is accepted by the prose and refused `WIRE_SIGNATURE` by the reference (`poc_wire_cbor_tag_depth.py`).
- **(c) Unwritten origin rule.** `challenger_pk` must not share an x-coordinate with `disposer_pk` (`seallink_ref.py:3097`, reached from wire Step 10 at `seallink_verifier.py:1950`). SPEC-04 §2.1/§3.2 require only `disposer != arbiter`, so a re-signed origin admits at baseline and is refused `ORIGIN_UNVERIFIED` when challenger = disposer (`poc_wire_origin_challenger_rule.py`).
- **(d) Refusal codes not derivable from SPEC-01 §7.** Covers the Step-6 payload-`type` fallback (`seallink_verifier.py:1656`), malformed-number taxonomy (`1.e5`/`--1` → `WIRE_JSON` vs `1.`/`01` → `WIRE_NUMBER`), intra-Step-2 ordering, and whether Step 9b.4 covers embedded envelopes (`poc_wire_refusal_order.py`).
- **Fix:** one normative sentence plus one vector per item.

#### M-5 — Reorg plus a re-signed same-`seq` checkpoint gives a permanent, unreconcilable split
- The reference persists `log-head` at `operator_min_depth=1` (code `:1535`).
- After a 1-block reorg in which the operator re-signs a *different* state for the same `seq`:
  - stateful verifiers that saw the orphan write durable `LOG_COMPROMISED` (`SPEC-05:177`, code `:8170`);
  - everyone else ADMITs forever;
  - no portable proof exists, because the orphan fails `_auth_cp`.
- `poc_logs_reorgsplit.py`: stateful → `LOG_COMPROMISED` (closures=1); cold → ADMIT; late stateful → ADMIT; portable Mode 4 → `CRED_ANCHOR_MISSING`.
- **Fix:** add an operator MUST never to sign two `checkpoint_state_id`s for one `(log_id, seq)` and to re-broadcast the original after a reorg. Raise the persistence depth, or make same-`seq` divergence against an orphaned head non-closing.

#### M-6 — One historical non-`SIGHASH_ALL` owner update permanently disables the owner's `0x10` veto
- `SPEC-02:140` says a later clean `SIGHASH_ALL` self-update restores `writer_verified` "**without** permanently bricking the registration", and `SPEC-04:204` adds no continuity requirement for `0x10`.
- The code requires an unbroken owner-authored chain since the anchor (`seallink_verifier.py:5310`; Step 3 `:4595`, `:4630`, `:6065`).
- `poc_custody_nonall_strips_0x10_veto.py` (base `d10-h6-state4-adult-can-cancel-rogue-0x0c`, with a `0x83` update and a clean repair inserted):
  - the owner's veto is ignored and the rogue `0x0c` promotes (`ORIGIN_BINDING_INVALID` for the owner's binding; `GUARDIAN_TRANSFER_PENDING` at tip);
  - the voluntary-binding variant also fails;
  - the same history still admits before the rogue deadline, so there is no warning.
- **Fix:** apply the SPEC-02 §3.3(2) writer-verified rule to `0x10` and Step 3, or state the stricter rule normatively and warn in GUIDE-01.

#### M-7 — A legacy or P2SH registrar `OP_NAME_NEW` is admitted by Tier-1 and refused by Tier-2 forever
- Tier-2 skips the unparseable legacy `NAME_NEW` output and then refuses (`seallink_ref.py:3976`, `:3995`).
- Tier-1 marks the registration registrar-funded and admits after the owner's first self-update (`nc_rpc_adapter.py:1446-1473`; `seallink_verifier.py:2578-2590`).
- The text is ambiguous (`SPEC-02:142` vs `PROFILE-artifact:72,78`).
- `poc_spv_legacy_registrar.py`: with a P2PKH registrar, Tier-2 returns `TICKET_PROOF_INVALID` while Tier-1 ADMITs; the P2WPKH control is ADMIT on both.
- **Fix:** decide once for both tiers.

#### M-8 — The gatekeeper rewrites inner `CHAIN_TIP_STALE` to `TICKET_PROOF_INVALID` and checks freshness at two cutoffs
- The outer check uses class 2 (5400 s, `seallink_verifier.py:9220`) while inner calls use class 1 (3600 s, `:7955`, `:9139`, `:7318`).
- Chain-observation codes are missing from the propagation sets (`:8958`, `:9353`, `:9477`, `:9536`), contradicting `PROFILE-artifact-v1:40` ("Propagate verbatim … `CHAIN_MISMATCH` (and chain-observation codes)").
- `poc_spv_gatekeeper_tipage_mapping.py`:

  | tip age | result |
  | --- | --- |
  | 3590 s | ADMIT |
  | 3601 s | `TICKET_PROOF_INVALID` |
  | 5401 s | `CHAIN_TIP_STALE` |

- **Fix:** specify the gatekeeper risk class, pass it to inner calls, propagate the codes, and add vectors at 3601 s and 5401 s.

### 2.4 LOW

| ID | Finding | Evidence / PoC | Minimal fix |
| --- | --- | --- | --- |
| L-1 | A bearer session opened by a named recipient keeps working after that recipient's `sets.auth` key is revoked by seal spend, until `exp` (≤ 3600 s). SPEC-06:183-188 omit the opener's AuthEntry from the per-use re-checks, and the closed `session-state` body cannot store it. | `poc_grants_session_authkey.py`: a signed invocation with K returns `SEAL_SPENT`, but bearer use returns **ADMIT** | Persist the opener's auth seal in `session-state` and re-check it on each use. |
| L-2 | Migration's "predecessor grants closed" proof uses a list the *source* chooses (`predecessor_grant_seals` appears only in the source-signed `migration-fence`, SPEC-07:37-40). The holder never signs it. | `poc_grants_migration_predseals.py`: 6 activate-ADMIT vectors pass with `[]` | Move the list into a holder-signed object, or reword it as source attestation. |
| L-3 | Tier-2 lacks nc28.0's regtest BIP94 timewarp rule (nc28.0 `chainparams.cpp:660,664`, `validation.cpp:4309-4316`). Regtest only. | `poc_spv_regtest_bip94.py`: a 601 s back-step is ADMITted where nc28.0 rejects `time-timewarp-attack` | Add the rule to PROFILE §3.1 and the verifier. |
| L-4 | The Reference Verifier Core's Step-8 gate fails **open** under `python -O`. The only guard when `jsonschema` is missing is an `assert` (`seallink_verifier.py:150`), and `Tier1Verifier.__init__` never re-checks. | `poc_ref_verifier_assert_fail_open.py`: **29/38** published `WIRE_MEMBER` vectors are ADMITted | Replace with `raise RuntimeError`, and fail construction when `require_jsonschema` is set and the package is absent. |
| L-5 | Release documentation drift. The CHANGELOG draft.18 entry misstates D18-DEC-1 (stale binary-concat formula with tag `seallink-journal/1`), D18-DEC-5 ("closed NameValue schema"; the schema is open and SPEC-03:17 mandates ignoring unknown members) and D18-DEC-7, contradicting the ADRs, README and release notes. ADR-010:32 says every schema is closed. There is a stale code comment "closed name-value.schema.json" at `seallink_verifier.py:9814`. `CONFORMANCE.md:65` and the `OPEN-QUESTIONS.md:21` gate say "trace-01–08/Traces 01–08" although 9 traces exist. `RUNNERS.md:119` uses non-registry abbreviations `ROW_STOPPED`/`TIP_STALE`. | `poc_consistency_changelog_decisions.py` | Correct the texts. |
| L-6 | CI assurance wording overstates what is checked. `build_bundle.py --check` is documented as verifying "deterministic output" but only asserts `len ≥ 10000` (`build_bundle.py:251-256`). The "89 live verdicts" are stored as bare `{"verdict": …}` labels with no ChainView snapshots or inputs, so they cannot be re-verified offline. `--self-check` re-hashes files that the same runner wrote (it binds code hashes, which is good, but proves no verdict). The release-note figures are static text in `release.yml:163`. | `logs/bundle.log`; observed-traces structure (§3) | Rename or strengthen the checks. Store per-verdict ChainView snapshots so traces can be replayed offline. Derive release-note numbers from the run. |

## 3. Clean / verified domains

**(a) Verified directly by the auditor**
- **Base, tag and signature.** Commit, tree and tag match. The tag signature verifies against `ALLOWED_SIGNERS`, which is byte-identical on `main` and the tag.
- **CI baseline.** All gates are green locally. Both `SHA256SUMS` files verify.
- **Vector determinism.** `PYTHONHASHSEED=7 tools/gen_vectors.py` regenerates all 9 suites byte-identically (empty `git status`/diff in a throwaway worktree).
- **Live-trace provenance binding.** `observed-traces.json.artifact_sha256` matches the current verifier, ref, adapter and all 16 schemas. It covers 19/19 non-reserved action bytes (`0x01`–`0x14` without `0x06`), 89 verdicts plus 4 offline checks, and 240-sat P2A with a 239-sat `dust` rejection. That is consistent with Core-28 dust math (80 B × 3 sat/vB).
- **Release-note figures.** Every advertised number is accurate *at this commit*: 3499 sites per mode/target, 1762 cases by module (1338/148/74/70/68/64), 1879/309/12143 checks, 90/90 codes, 39/39 types, 123 rules.
- **`FencedJournal` tags.** `c(0)` and `c(n)` use `seallink-journal-init/1` / `seallink-journal-step/1` consistently across SPEC-06 §6, RUNNERS §2.2/§5.1, ADR-031, ref and verifier; only the CHANGELOG deviates (L-5).
- **No attended-recovery deadlock.** `append()` does not call `check_continuity()`, so the clearing `boundary` can always be written.
- **`0x13` frame layout.** The 80-byte layout and `b2_reg_txid` byte order (display order, `SPEC-02:226`) are explicitly specified and match the encoder.
- **Namecoin consensus facts versus nc28.0 source.**
  - Expiry is 36000 (main) / 30 (regtest); `MIN_FIRSTUPDATE_DEPTH` is 12; SegWit and CSV activate at 475000; value limits are 520/1023.
  - Expired names keep their `name_history`: only the name coin is spent, the DB entry stays.
  - Profile cap `voluntary_rebind_max_delay_blocks = D − 1000` is enforced (`seallink_verifier.py:1374`).
- **Schemas and rule inventory.**
  - Schemas contain no `format` keywords. All value patterns are anchored ASCII. The two suspicious-looking patterns are correct (`…|\n` under `not`).
  - Closed-schema lint coverage is complete except the deliberate `name-value` root, which is open as SPEC-03 §1.1 requires.
  - 123/123 rule IDs are consistent between the docs and `archive/rule-inventory.md`.
- **`floor.json`.** Floors have only ever increased across their 4 committed versions (not mechanically enforced across releases).
- **Release and deploy workflows.**
  - Tag signatures are verified against `origin/main:ALLOWED_SIGNERS` before any tagged code runs.
  - The build job holds no secrets, and Cloudflare credentials exist only in the separate deploy job.
  - Actions are SHA-pinned and dependencies hash-pinned.
  - Archived tags failing signature verification are skipped (auto) or fatal (explicit).
- **Mutation gate mechanics.** The baseline runs first, sites are enumerated (3499), and boundary mutants are well pinned by the vectors alone (94.0%).

**(b) Verified by the delegated deep dives (all PoCs re-run by the auditor; the clean statements below come from their executed checks)**
- **Wire and crypto.**
  - Hashes, tagged-hash tags, `SignatureSet` and the guardian-approval digest are byte-exact.
  - The 103-byte SSHSIG preimage interoperates with stock OpenSSH 10.2 in both directions (`poc_wire_sshsig_interop.py` → NOT CONFIRMED, i.e. clean).
  - FIDO2 signed data, the P-256 pre-hash, strict Ed25519 and the x25519 low-order set are correct.
  - 88 JCS edge probes, apart from M-4.
  - `Uint64Str` was tested on 182,836 candidates.
  - The 7-predicate algebra matches SPEC-01 §6.2.
  - 90/90 refusal codes and the 8 closure codes agree across prose, registry, code and vectors; 39/39 object types match the schemas; 20/20 OP_RETURN registry entries match the decoder.
- **Custody.**
  - Expiry arithmetic against `0x0c`/`0x13` windows is correct, with no deadlock for delays above 36000. `B_1` stays live through the `0x13` window, and re-registration cannot hijack anything (outpoint pinning).
  - Custody decisions use confirmed data only, and mempool spends fail closed without closure.
  - Vacant, roster and recovery seals all need disposer + arbiter.
  - Constants match across prose, schema, registry and code: 144..525600, 1..65535, `revision_size` 1..32, 256/257 walk bounds, 1024 automaton steps.
- **`0x14` logs.**
  - Mode 1 (offline equivocation) is removed everywhere.
  - Modes 2, 3 and 4 seal-chain-authenticate every checkpoint, so a stolen `link.<role>` key alone cannot trigger `LOG_COMPROMISED`.
  - Stateful peaks are verifier-computed, and RFC 9162 inclusion matches §2.1.3.2.
  - `checkpoint_state_id`-based honest RBF and reorg re-anchoring cause no false closure.
  - SMT canonicity holds.
  - `0x0b` bounds `reg_h ≤ h_c ≤ inclusion` hold, and a thief cannot backdate.
- **Grants, sessions and migration.**
  - Named-recipient revocation by seal spend is honoured at mempool speed, and Step 5.5 precedes 5.6.
  - R8.5 and R8.6, the row and stop coins, and `own`/`row` separation are correct.
  - Foreign `0x11` spends cannot close a grant.
  - Bearer sessions re-check seals, windows, `not_after_unix`, stop coin, role/`0x0b` and anchor on every use (except L-1).
  - Migration cannot be hijacked without the holder's assent, the `providers[]` pin and the destination's accept statement.
- **Tier-2 SPV (versus the nc28.0 source).**
  - `CAuxPow::check`, `getExpectedIndex`, the parent `IsAuxpow` ban, the `H − 2017` retarget with clamp and rounding, version/MTP/+2 h rules, chainwork and name expiry are consensus-exact.
  - Pagination cannot be spliced or skipped inside a PoW-valid chain.
  - `SegWitNameUpdateProof` checks 1–7 match Core DER/BIP-143.
  - fsverity matches the kernel layout.
  - **No forgery-class issue found.**

## 4. Scorecard

| Component | Status | Driving findings |
| --- | --- | --- |
| SPEC-00 governance & SL-ARCH-010 | **Broken** | B-6; prose/vector contradictions H-7, H-9, M-1..M-4 |
| SPEC-01 wire & crypto (incl. `webauthn-fido2`) | Minor Issue | H-9, M-4; core preimages clean |
| SPEC-02 ledger / Namecoin binding / ChainView | Minor Issue | B-2 (ChainView absence semantics), M-3, M-7 |
| SPEC-03 identity & custody (sets, owner commands, auth) | Minor Issue | M-1, L-1 |
| SPEC-04 origin & guardianship (`0x0c`/`0x10`/`0x13`, slots) | **Broken** | B-1, B-2, H-7, M-6 |
| SPEC-05 contracts, credentials, `0x14` logs, `0x0b` | **Broken** | B-3, B-4, H-1, H-2, H-3, M-5 |
| SPEC-06 grants, sessions, `FencedJournal` | Minor Issue | H-4, L-1 |
| SPEC-07 services, migration, federation | **Broken** (federation) | B-5, L-2 |
| PROFILE-mail / PROFILE-agent | No finding (exercised via traces 01/04 and the grants slice; not separately deep-audited) | — |
| PROFILE-artifact (gatekeeper, Tier-2 SPV) | **Broken** | H-5, H-6, M-7, M-8, L-3 |
| Registries (10) | Verified Clean (refusal-codes 90/90, object-types 39/39, opreturn-actions 20/20, crypto-algorithms/SSHSIG and locator parity cross-checked) | — |
| Schemas (15 + chainview) | Minor Issue | B-3/B-4 need new fields; M-3 |
| Vectors (9 suites) + RUNNERS.md + runner-contract | **Broken** | H-8, M-1, M-2; vector #1408 (B-2) |
| ADRs 001-038 | Minor Issue | ADR-021/026/035/037 claims falsified (B-1, H-1, B-3, B-6); ADR-010 (L-5) |
| Reference code (ref/verifier/adapter) | Minor Issue | L-4; adapter silent cap (B-2) |
| CI / release / site tooling | Minor Issue | H-8, L-6; workflows themselves sound |
| Live `nc28.0` regtest evidence | Minor Issue | L-6 (not independently re-verifiable) |

## 5. Dropped or unconfirmed

These were **not** counted as findings:
- **Possible but unrun.** Step-3 activation traps after a post-maturity `B_2` rotation; downstream `0x0c` burn divergence after B-1 (code-derived only); invocation bytes lacking channel binding; an unbounded `receipt.recorded_at` watermark poisoning quotas; fraud-proof size versus a 64-checkpoint `predecessor_chain`; the MTP(11) "including the block" vs "previous 11" reading; the hardened-mode `target:` veto for log-less notaries.
- **Miner time lever.** One block producer can make Tier-1 gatekeepers refuse until the next block (`poc_spv_miner_time_dos.py` CONFIRMED). The constants are provisional (OQ-011/013) and the effect is self-healing, so this is noted rather than ranked.
- **Mutation survivors.** My two mutation "survivors" at `:4558`/`:7705` were equivalent mutants (§2.2 H-8).

## 6. Simplification and core hygiene (what to cut or unify before freeze)
- **Make the origin automaton a pure function of the chain** (B-1, B-2). Off-chain preimages should gate *admission only* and never stored automaton state. Unify the "missing evidence" rule for `0x0c` and `0x13` (fail closed in both).
- **Give `0x14` one authentication rule for cold and stateful paths** (B-3, B-4, H-3, M-5): an anchor or epoch format, `0x0b` semantics for checkpoint signatures, a seal-loss recovery path, and one stated operator transition rule (H-2). Without these, the log subsystem should be moved out of Core v1.0 rather than frozen.
- **Pin the federation module to a local trust root** (B-5), or drop the module from v1.0.
- **Re-scope "Tier-2 gatekeeper" to Tier-1** (H-6), or give tickets real SPV members.
- **Collapse RUNNERS.md and SPEC prose ordering into one source** (M-1, M-2), and export the in-file regression tests as vectors (H-8).

## 7. Executive verdict

**NO-GO for `v1.0.0-rc1`.** This is not a close call. Six BLOCKERs are confirmed with runnable reproductions against the reference verifier.
- Four of them mean that **conforming verifiers looking at the same chain reach different, permanent answers**, or are permanently locked out:
  - the origin automaton depends on presented preimages (B-1) and on ChainView omissions (B-2);
  - long-lived `0x14` lineages are cold-unverifiable (B-3);
  - a `0x0b`-before-handover split (B-4).
- One is an **authorization bypass in a decided module**: anyone's self-approval releases PII from another holder's vault (B-5).
- The project's **own pre-rc1 freeze gate** (blind Rust/Go dual-impl) has not been run against draft.18 (B-6). The mutation evidence (H-8) shows why that gate matters here: about 45% of the verifier's logic is pinned only by tests that implementers never see.

Each BLOCKER requires a change to decided verification rules, the ChainView or journal ABI, or vectors. That is exactly the class of change that becomes a consensus fork once v1.0 is frozen and deployed.

**Minimum to reconsider:**
1. Fix B-1..B-5 normatively, with paired vectors.
2. Resolve H-1..H-9, or explicitly descope the affected modules (`federated-screening`, `artifact-notarization` Tier-2) from v1.0.
3. Re-run the blind dual-impl gate against the fixed tree and publish its results in-tree.
4. Re-tag as draft.19.

