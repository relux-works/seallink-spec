# SealLink `v1.0.0-draft.16` — Adversarial Audit of the `0x14` Log / Fraud-Proof / Credential / Notary / Release / Gatekeeper / `0x15..0x1f` Domain

- **Branch:** `audit/draft16-spec2-logs`. It holds the audit (`audit-artifacts/spec2-logs/`) **and** the fixes for
  every finding (code, spec text, regression vectors), on top of the audited tree. Nothing is applied to `main`.
- **Audited tree:** `98b54a18e3d9f612a8268389e43eb93611cdb230`. The requested base commit
  `5a33f315939b85a7c750747fd039f48c3cbe2cb9` and the current `origin/draft16-audit-unsigned` tip
  `7b5236449cb53394e60ce0643bd79f3cc3486078` are sibling commits with the same parent (`3c71ad1`), the same message
  and this **identical tree**, so line numbers below are valid for both. The branch is cut from `7b52364`, the current
  tip of `draft16-audit-unsigned`, so it fast-forwards from it.
- **Scope:** SPEC-05 §4–§6 (+§7, §8), SPEC-02 §5.2–§5.3, PROFILE-artifact-v1, `registry/{opreturn-actions,refusal-codes,artifact-schemes}.json`,
  `schemas/{log,credential,profile-artifact}.schema.json`, `tools/seallink_ref.py`, `tools/seallink_verifier.py`.
- **Method:** I read the spec and code by hand, then wrote PoCs that drive the reference verifier (`Tier1Verifier`,
  configured like `build_security_suite.execute_security_case`: `enforce_schemas=True`, `require_jsonschema=True`) over
  fixtures built by the repo's own conformance builders (`build_draft11_suite._build_log_ecosystem`,
  `build_draft14_suite._mk_handover_log_chain`). Every PoC has positive and negative controls and runs on two trees:
  - `S2L_TARGET=base` (default): the **audited** tree, materialised read-only from git (`7b52364`, tree hash checked).
    The exploits reproduce here.
  - `S2L_TARGET=fixed`: this branch's fixed `tools/`. Every expectation tagged `exploit=True` must disappear and every
    control must still hold.
- **Line citations** in the findings refer to the **audited** tree. The "Fix" paragraphs cite lines in this branch.
- **Locked design choices were not re-litigated.** The retired Mode 1, the deleted `denials_delta_root`, the split
  `LOG_ENTRY_REVOKED` and the unified `critical_forward_only` are accepted. F-01 and F-03 show the gaps these choices
  left open. They do not argue for undoing them.

## Reproduction

```bash
python3 -m pip install "jsonschema>=4.23"            # same requirement as .github CI
./audit-artifacts/spec2-logs/run_all.sh              # or: PYTHON=/path/to/python3 ./audit-artifacts/spec2-logs/run_all.sh
```

`run_all.sh` needs `git` (to materialise the audited tree into the system temp dir). It runs every PoC with
`S2L_TARGET=base` and again with `S2L_TARGET=fixed`, then the cross-tree conformance regression, and writes the
captured outputs to `outputs/`. Run a single PoC with `python3 audit-artifacts/spec2-logs/poc_0N_*.py`, adding
`S2L_TARGET=fixed` for the fixed tree.

| Check | Result (this run) |
| --- | --- |
| PoCs on the audited tree | 8/8 scripts: **ALL EXPECTATIONS MET** (exploits reproduce) |
| Same PoCs on this branch | 8/8: **FIX VALIDATED** (every `exploit=True` expectation gone, every control holds) |
| `poc_06_fix_regression.py` A: base tools × base corpus | 1399/1399 match |
| B: fixed tools × base corpus | identical outcomes except the one vector the F-08 fix changes on purpose |
| C: fixed tools × fixed corpus | **1416/1416** match (1399 + 17 new `a16s2-*` vectors) |
| D: base tools × fixed corpus | all **12** regression vectors (11 `a16s2-*` + F-08) **fail** on the audited base; the 6 controls pass on both |

The audited tree passes all 1399 published vectors, and the fixes changed only the F-08 vector. So before this
branch the corpus had **no** negative vector for F-01…F-07, which is why the 100% mutation score did not catch them.

## Summary

| ID | Severity | Title | PoC |
| --- | --- | --- | --- |
| F-01 | **BLOCKER** | Fraud proofs accept checkpoints anchored **off** the log's single-use-seal chain. A leaked hot `link.<role>` key alone permanently closes any log (Modes 2, 3 and 4). | `poc_01_hotkey_offchain_anchor_killswitch.py` |
| F-02 | **BLOCKER** | Mode 3 absent-slot does not require `cp_a`/`cp_b` adjacency. **Anyone, with no keys**, can close any honest log that ever reinstated or re-revoked an entry. | `poc_02_keyless_false_fraud_absent_slot.py` |
| F-03 | **BLOCKER** | A dishonest operator can drop a confirmed revocation in a way none of the 3 modes can prove: a forged `prev_checkpoint_id` plus a rewritten `checkpoints_root`. Mode 4 treats `prev_checkpoint_id == object_id(cp_prev)` as a *precondition*. | `poc_03_operator_hides_revocation_evades_all_modes.py` |
| F-04 | **HIGH** | Hardened Gatekeeper: an eternal/revocable act from a log-pinned trusted notary bypasses that notary's own `target:<id>\|*` veto, and blocks the absent-notary proof. | `poc_04_gatekeeper_eternal_act_bypasses_target_veto.py` |
| F-05 | **MEDIUM** | `max_total_0x14_steps` is per walk, not cumulative per call. Each predecessor hop and each `StateRecordInclusion` gets a fresh 16384-step budget. | `poc_05_cold_walk_budget_not_cumulative.py` |
| F-06 | **LOW** | An honest RBF of `T_{k-2}` resurrected by a reorg cascades into new `checkpoint_state_id`s, and a false durable `LOG_COMPROMISED` follows. | `poc_07_rbf_cascade_false_log_compromised.py` |
| F-07 | **LOW** | `expected_log_id` is compared to the head's log only. The spec also allows an authenticated predecessor (fails closed). | `poc_08_low_spec_code_mismatches.py` |
| F-08 | **LOW** | `contract-ruling` with an out-of-range `disclosed_clause_indices` value returns `WIRE_INTEGER`, but the spec says `CONTRACT_TERMS_MISMATCH`. The vector locks in the non-spec code. | `poc_08_low_spec_code_mismatches.py` |


## Fixes in this branch

All findings are fixed in this branch. Nothing is applied to `main`.

| Finding | Code (`tools/seallink_verifier.py`, this branch) | Spec text | Regression vectors (`tools/build_audit_spec2_logs_suite.py`) |
| --- | --- | --- | --- |
| F-01 | `_fraud_cp_on_seal_chain` L6593-6605, called from `_auth_cp` L7020 | SPEC-05 §6 item 4 (L165) | `a16s2-f01-mode4-…`, `a16s2-f01-mode2-…`, `a16s2-f01-mode3-…` (refuse, zero closures); bypass controls `a16s2-f01-mode4-attacker-owned-genesis-seal-refuse` (attacker-owned "genesis" UTXO) and `a16s2-f01-mode2-predecessor-cp-foreign-issuer-refuse` |
| F-02 | absent-slot adjacency L7274-7281 | SPEC-05 §6 item 4.2 (L169) + operator rule | `a16s2-f02-absent-slot-nonadjacent-…-refuse`, control `…-adjacent-…-admit` |
| F-03 | Mode 4 binds `cp_prev` by seal; forged `prev_checkpoint_id` is a violation, L7376-7384 | SPEC-05 §6 item 4.3 (L172) | `a16s2-f03-mode4-forged-prev-checkpoint-id-…-admit` |
| F-04 | L7856 (only `log_tracked` discharges the veto), L7972 | PROFILE-artifact-v1 §2.4 (L31, L35) | `a16s2-f04-…-needs-absent-proof-refuse`, `…-target-veto-refuse`, control `…-clean-absent-proof-admit` |
| F-05 | `_cumulative_0x14_walk_budget` decorator L1274-1291 on the 6 entry points; walk draws from it, L6510 | already normative in SPEC-05 §6 item 2 | `a16s2-f05-cumulative-walk-budget-2-refuse`, control `…-3-admit` |
| F-06 | `reorg_same_state` L6848-6857 | SPEC-05 §6 item 2 (L158), §8 (L189) | `a16s2-f06-reorg-rbf-cascade-…-admit`, control `…-dropping-revocation-log-compromised` |
| F-07 | pin checked against the authenticated lineage, L7550 | already normative in SPEC-05 §6 item 1 | `a16s2-f07-…-predecessor-accepted`, control `…-outside-…-refuse` |
| F-08 | `CONTRACT_TERMS_MISMATCH` L6128 | already normative in SPEC-05 §5 item 1 | updated `d16-h13-contract-ruling-clause-index-oob-refuse` (`build_draft16_suite.py`) |

Other changes: `tools/build_security_suite.py` registers the new builder; `vectors/security-conformance.json` is
regenerated with `tools/gen_vectors.py`, which is deterministic (a base re-run produced an empty diff); README /
`vectors/RUNNERS.md` counts are updated; there is a `CHANGELOG.md` `[Unreleased]` entry. `tools/seallink_ref.py` is unchanged.

Local CI-equivalent gates on this branch (`.github/workflows/ci.yml`; logs not committed):

| Gate | Result |
| --- | --- |
| `python3 tools/speclint.py --require-jsonschema` | PASS, 0 errors (90/90 refusal codes, 1533 live verifier checks, 10/10 verifier mutations, 10045 schema checks) |
| `python3 tools/nc_rpc_adapter.py` | PASS |
| `python3 conformance/traces-regtest/run_traces_regtest.py --self-check` | PASS |
| `python3 tools/build_bundle.py --version <sha> --check` | PASS |
| `python3 tools/build_site.py … --archive-tags none` (smoke) | PASS (102 files) |
| `python3 tools/gen_vectors.py` | deterministic; only `security-conformance.json` changes (F-08 vector + 17 `a16s2-*` cases) |
| `mutation_audit.py --target verifier --mode refusal-return` | **575/575** (100.0%) |
| `mutation_audit.py --target verifier --mode wrong-code` | **575/575** (100.0%, 0 exceptions) |
| `mutation_audit.py --target verifier --mode boundary` | **279/279** (100.0%) |
| `mutation_audit.py --target ref` | not re-run: `tools/seallink_ref.py` is unchanged (`640/640` on the base), and new vectors can only add kills |

The first full refusal-return run on this branch found **2 survivors** in `_auth_cp`: the `genesis_seal_outpoint`/`log_id`
and predecessor-issuer refusals. After the F-01 fix, the earlier vectors no longer told them apart from the new
seal-chain refusal. Two bypass controls now pin them: `a16s2-f01-mode4-attacker-owned-genesis-seal-refuse` (a hot-key
attacker roots a fake chain at its own UTXO, so the genesis check is load-bearing for F-01) and
`a16s2-f01-mode2-predecessor-cp-foreign-issuer-refuse`. The full re-run above is on the final 1416-case corpus.

---

## F-01 — BLOCKER: hot-key-only kill switch; fraud-proof checkpoints are not bound to the seal chain

**Where**
- `tools/seallink_verifier.py:6933-6972`: `verify_log_fraud._auth_cp` is the only authentication applied to `cp_a`, `cp_b`,
  `cp_next` and `cp_prev` (callers at L7041, L7045, L7123, L7162, L7286, L7308). It checks payload `log_id` recomputation,
  then "some confirmed tx carries one SLNK `0x14` frame committing `content_addr(cp)`" (L6964-6966), then depth, then the
  `link.<role>` signature at that height (L6971). It never checks that the tx spends `prev_log_outpoint` and chains back
  to `genesis_seal_outpoint`, which is what `verify_log_checkpoint` enforces at L6625-6634 and L6677-6741.
- Spec: `spec/SPEC-05-contracts-and-credentials.md:165` says fraud proofs require confirmed on-chain `0x14` checkpoints
  "so leaking a hot `link.<role>` key alone can never retroactively kill historical log entries". Anchoring is free for
  anyone with fee money, so this property holds only if "on-chain" means *on this log's seal chain*.

**Exploit.** The attacker holds only the hot `link.cred` key, without the `log_seal` or owner key. They sign a junk
checkpoint with the real `log_id` and `genesis_seal_outpoint` and anchor it in a self-funded `0x14` tx that spends an
unrelated UTXO. Three independent variants pass:
- **A, Mode 4:** `seq = 1` with a non-empty `checkpoints_root`.
- **B, Mode 2:** a self-referential `cp_a == cp_b`, whose batch includes a forged revocation while its SMT is empty.
- **C, Mode 3 genesis:** `seq = 1`, whose SMT holds a `state_seq = 2` record.

`poc_01` output (audited tree, `S2L_TARGET=base`):

```text
[A-mode4] control: forged cp (seq=1) is NOT a valid log checkpoint: got=('REFUSE', 'CHAIN_FRAME_INVALID')
[A-mode4] forged fraud proof accepted:                       got=('ADMIT', None)
[A-mode4] durable LOG_COMPROMISED closure written:           got=True
[A-mode4] after: honest historical credential now refused:   got=('REFUSE', 'LOG_COMPROMISED')
... identical for B-mode2 and C-mode3
```

**Impact.** A durable `ClosureSubject(log)` = `LOG_COMPROMISED` refuses 100% of the log's credentials, notary acts and
releases, historical ones included, on every verifier that processes the proof. The owner's `0x0b` break does not help:
it neither undoes a closure that is already journaled nor invalidates forged checkpoints anchored below `h_c`. Those
remain a replayable kill switch for every future fresh verifier.

**Fix (in this branch, L6593-6605 / L7020).** In `_auth_cp`, after the anchor/depth check, require seal-chain membership:

```diff
             assert tx is not None
+            if not self._fraud_cp_on_seal_chain(cp_p, txid, tx, chain):
+                return None, "CHAIN_FRAME_INVALID"
             h_c = int(tx["confirmed_height"])
```

```python
def _fraud_cp_on_seal_chain(self, cp_p, txid, tx, chain) -> bool:
    prev_op = cp_p["prev_log_outpoint"]
    prev_out = chain.get_output(prev_op["txid"], prev_op["vout"])
    if not prev_out or (prev_out.get("spent_by_txid") and prev_out["spent_by_txid"] != txid):
        return False
    if not (prev_out.get("spent_by_txid") == txid or self._tx_spends_outpoint(tx, prev_op)):
        return False
    if cp_p["seq"] == 1:
        return prev_op == cp_p["genesis_seal_outpoint"]
    return self._verify_0x14_utxo_chain(cp_p["seq"], prev_op, cp_p["prev_checkpoint_id"],
                                        cp_p["genesis_seal_outpoint"], chain, ex_head=None)
```

This checks membership only. It does not re-check the invariants (empty `checkpoints_root` at `seq = 1`, and so on) that
Mode 4 has to be able to prove broken. Spec text for SPEC-05 §6 item 4: "every `cp_*` MUST be authenticated as a member
of its log's single-use-seal chain (spends `prev_log_outpoint`, iterative walk to `genesis_seal_outpoint`) before any
mode-specific check". Vectors to add: forged off-chain `cp_next` / `cp_b` signed by a valid `link.<role>` → `REFUSE CHAIN_FRAME_INVALID`, zero closures.

---

## F-02 — BLOCKER: keyless false `LOG_COMPROMISED` against honest logs (Mode 3 absent-slot, non-adjacent)

**Where**
- `tools/seallink_verifier.py:7190-7229`, specifically `struct_bad_abs` at L7213-L7222. The predicates
  `rbp["type"] != "seallink-log-revocation/1"` (L7220) and `rbp["state_seq"] != 1` (L7221) count as fraud for **any**
  `cp_a` that is linked into `cp_b.checkpoints_root` (`anc_link_ok`, L7170-7176). Adjacency (`seq_b == seq_a + 1`) is
  only consulted in `_resolve_rec_b_height` for the signature-window check (L7030), never for the structural predicates.
- Spec: `SPEC-05:169`. The "initial-entry invariant" is only meaningful when `cp_b` is the direct successor of `cp_a`.

**Exploit.** No keys are needed. Take an honest log with the history `cp2: absent → cp3: revoke(state_seq=1) →
cp4: reinstate(state_seq=2)`. Submit `illegal_reversion` with `cp_a = cp2` (absent), `cp_b = cp4`, `rec_b =` the
honest reinstatement, and the honest `checkpoints_proof`. A later honest re-revocation (`state_seq = 3`) works the same way.

```text
[baseline] cp1..cp4 verify as genuine checkpoints; reinstated credential ADMIT
[control]  adjacent cp2 -> cp3 (legit state_seq=1 revocation): REFUSE (not fraud)
cp_a=cp2(absent), cp_b=cp4(reinst ss=2): honest log 'proven' fraudulent: got=('ADMIT', None)
durable LOG_COMPROMISED written for the honest log: got=True
honest reinstated credential now refused forever:  got=('REFUSE', 'LOG_COMPROMISED')
cp_a=cp2(absent), cp_b=cp5(revocation ss=3): honest log 'proven' fraudulent: got=('ADMIT', None)
```

**Impact.** Any third party can permanently close every log that ever used the reinstatement feature or re-revoked an
entry, from public data only. This defeats the purpose of the split, reversible `LOG_ENTRY_REVOKED`.

**Fix (in this branch, L7274-7281).** Gate the initial-entry predicates on same-log adjacency. The domain predicates
(network, genesis, role, log lineage, `denial_key`, issuer) stay unconditional:

```diff
                             or not _same_actor_reg(rbp["issuer"], cp_a["payload"]["issuer"])
-                            or rbp["type"] != "seallink-log-revocation/1"
-                            or rbp["state_seq"] != 1
+                            or (
+                                cp_a_lid == log_id and seq_b == seq_a + 1
+                                and (rbp["type"] != "seallink-log-revocation/1" or rbp["state_seq"] != 1)
+                            )
```

`poc_02` also keeps a **positive control** that must hold before and after the fix. In that control a dishonest operator
publishes a `state_seq = 2` record directly after an absent slot (adjacent), and the fraud is still proven. Spec change:
the absent-slot invariant requires adjacent checkpoints. The spec should also state the operator rule that this implies
(and that the genesis path already assumes): **at most one state transition per denial key per checkpoint**. Vector to
add: the honest `absent → rev → reinst` history with `cp_a = cp2`, `cp_b = cp4` → `REFUSE CHAIN_FRAME_INVALID`, zero closures.

---

## F-03 — BLOCKER: a dishonest operator conceals a confirmed revocation, and Modes 2/3/4 all fail

**Where**
- `tools/seallink_verifier.py:6474-6566`. `_verify_0x14_utxo_chain` compares the claimed `prev_checkpoint_id` (`exp_oid`)
  only against a journaled `ex_head` (L6507). With no journal, or a journal head older than `seq - 1`, the claimed
  `prev_checkpoint_id`, and with it `checkpoints_root`, is never bound to the real on-chain predecessor. `prev_cp_env`
  is optional (L6692). This is inherent: the chain commits `content_addr`, not `object_id`.
- `tools/seallink_verifier.py:7315-7323`. Mode 4 requires `np_c.prev_checkpoint_id == object_id(cp_prev)` (L7317) as a
  **precondition** of fraud. A lie about the predecessor therefore disables Mode 4, which is the only mode that checks
  `checkpoints_root` continuity.
- Spec: `SPEC-05:156` (C_i built on `object_id`) and `SPEC-05:172` (Mode 4 "with `C_{k-2}` computed on
  `object_id(cp_prev.payload)`"). The spec never lets the accused checkpoint name its own predecessor, but it also does
  not say how `cp_prev` is bound.

**Exploit.** After honest `cp3` (which carries `rev1`), the operator anchors `cp4'` that **correctly spends `(cp3_tx, 1)`** and sets:
- `prev_checkpoint_id = object_id(cp3')`, where `cp3'` is a fake, never-anchored `cp3` without the revocation;
- `checkpoints_root = MTH(C1, C2, C3')`;
- `denials_root = SMT_EMPTY`.

```text
control: credential under honest head cp3:            ('REFUSE', 'LOG_ENTRY_REVOKED')
cp4' verifies as current head (cold verifier):        ('ADMIT', None)
revoked credential ADMITs again under cp4' (cold):    ('ADMIT', None)
stateful verifier (head=cp2) also ADMITs:             ('ADMIT', None)
stateful verifier (head=cp3) rejects cp4':            ('REFUSE', 'CHAIN_FRAME_INVALID')   <- only partial mitigation
Mode 2 (honest-tree proof / fake-tree proof):         ('REFUSE', 'CHAIN_FRAME_INVALID') x2
Mode 3a (rev1 included at cp3 -> absent at cp4'):     ('REFUSE', 'CHAIN_FRAME_INVALID')
Mode 4 (cp_prev=cp3, cp_next=cp4'):                   ('REFUSE', 'CHAIN_FRAME_INVALID')
=> no closure: the omission is unprovable
isolating control: truthful prev_checkpoint_id + rewritten root -> Mode 4 ADMIT (fraud proven)
```

**Impact.** This is exactly the event the transparency log exists to make accountable: an operator silently un-revokes
a credential, act or release. With Mode 1 and `denials_delta_root` gone, no remaining mechanism can prove it. Only
stateful verifiers whose journal head is exactly `seq - 1` notice, and they refuse without closing the log.

**Fix (in this branch, L7376-7384, together with F-01).** Bind `cp_prev` through `prev_log_outpoint`, which F-01 has
authenticated, and turn the `prev_checkpoint_id` mismatch into a violation:

```diff
                     pp_c["seq"] == k - 1
-                    and np_c.get("prev_checkpoint_id") == prev_oid
+                    and np_c["prev_log_outpoint"] == {"txid": f_res["cp_prev_txid"], "vout": 1}
                     and sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]
                     and (
-                        np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(...)
+                        np_c.get("prev_checkpoint_id") != prev_oid
+                        or np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(...)
                         or np_c["cumulative_entries_count"] != pp_c["cumulative_entries_count"] + np_c["batch_count"]
                     )
```

Honest RBF stays safe: re-signing `cp_{k-1}` with the same payload keeps `object_id`, and `cp_prev_txid` is whichever
variant confirmed. Spec change, SPEC-05 §6 item 4.3: "`cp_prev` is the checkpoint anchored at
`cp_next.prev_log_outpoint.txid`. `cp_next.prev_checkpoint_id != object_id(cp_prev.payload)` is a Mode 4 violation."
Vector to add: `poc_03`'s `cp4'` → Mode 4 `ADMIT` and `LOG_COMPROMISED`.

---

## F-04 — HIGH: hardened Gatekeeper bypasses a trusted notary's `target:` veto through that notary's eternal act

**Where** (`tools/seallink_verifier.py`, `verify_artifact_ticket`)
- The `target:<target_id>|*` SMT veto runs only for `log_tracked` notarizations (L7800-7876) and for trusted notaries
  **absent** from `notarizations[]` (L7906-7952).
- An eternal or revocable notarization is checked by `verify_notary_act` alone (L7877-7886), so the notary's pinned log
  is never consulted. It still marks the notary as present: `seen_trusted_notaries` (L7791) and `seen_trusted_log_ids`
  (L7792-7793). As a result the hardened absent-notary veto is skipped (L7909), and an `absent_notary_proofs` entry for
  that log is refused as overlap (L7903).
- Spec: `profiles/PROFILE-artifact-v1.md:33-35`. Notaries emitting `"fail"` MUST publish a companion `target:`
  revocation. Hardened mode makes the absent-notary veto mandatory.

**Exploit.** Notary N (policy: `{notary_pin: N, log_id: L}`, `hardened`, `quorum_m = 1`) once issued an eternal `0x04`
`"pass"` act for artifact T. N later publishes `target:T|*` in L, for example alongside a `"fail"` act. An attacker
presents only the old eternal act:

```text
log_tracked act, pre-veto head cp2          => ADMIT
log_tracked act, vetoing head cp3           => REFUSE ARTIFACT_POLICY_DENIED   (veto works here)
eternal act + gossip of the revocation      => REFUSE ARTIFACT_POLICY_DENIED   (optional, non-durable)
eternal act + honest absent proof (veto)    => REFUSE TICKET_PROOF_INVALID     (veto cannot even be supplied)
hardened mode: eternal 'pass' act alone     => ADMIT                            <- bypass
```

**Impact.** A known-bad artifact is admitted in the profile's strongest mode. A trusted notary's veto counts for less
than its silence: an absent notary's veto is mandatory, but a present notary's veto is ignored.

**Fix (in this branch, L7856 / L7972).** Only a *verified log_tracked* notarization discharges the notary's log veto.
Otherwise the absent-notary proof rules apply:

```diff
-            if tn_match.get("log_id") is not None:
+            if tn_match.get("log_id") is not None and np["lifecycle"] == "log_tracked":
                 seen_trusted_log_ids.add(tn_match["log_id"])
 ...
-            if tn_key in seen_trusted_notaries or tn_lid is None:
+            if tn_lid is None or tn_lid in seen_trusted_log_ids:
                 continue
```

With the fix: eternal act alone → `TICKET_PROOF_INVALID` (hardened requires the proof). Eternal act plus absent proof
showing the veto → `ARTIFACT_POLICY_DENIED`. Spec change, PROFILE §2.4: "for every trusted notary with a pinned `log_id`
that has no verified `log_tracked` notarization in the ticket (including notaries present only through eternal or
revocable acts) …".

---

## F-05 — MEDIUM: the cold-walk budget is not cumulative per verification call

**Where.** `tools/seallink_verifier.py:6485` resets `steps_left = self.max_total_0x14_steps` on **every**
`_verify_0x14_utxo_chain` call. Walks are started per predecessor hop (L6310), for both the head and the item checkpoint
(L7427, L7446), and again for every `StateRecordInclusion`, which also **re-authenticates the whole predecessor chain**
(L6362). This contradicts `SPEC-05:152`: "Across an entire verification call (including any `predecessor_chain` hops),
verifiers MUST enforce a cumulative cold-walk UTXO budget of `max_total_0x14_steps = 16384`".

**PoC** (repo's L0 → L1 → L2 handover fixture):

```text
calibration: longest single walk needs 2 steps (budget 1 refuses)
L2 head + 2-hop predecessor_chain: walks=2 total_steps=3 budget=2  -> ('ADMIT', None)    (spec: CHAIN_FRAME_INVALID)
verify_notary_act (head + hop + inclusion re-walk): walks=3 total_steps=5 budget=2 -> reaches SMT stage
```

**Impact.** The work bound per call becomes (number of walks) × 16384. Every predecessor hop (up to 64) and every
inclusion adds a full budget, and a Gatekeeper ticket repeats this for up to 32 notarizations plus absent proofs. One
fixed set of on-chain transactions therefore drives verifier work, and RPC load against a real node, far past the
normative 16384-step bound on every submission, at no extra on-chain cost.

**Fix (in this branch, L1274-1291 / L6510).** Draw every walk from one budget object created at the outermost public entry point
(`verify_log_checkpoint`, `verify_log_fraud`, `verify_credential`, `verify_notary_act`, `verify_release`,
`verify_artifact_ticket`):

```diff
-        steps_left = self.max_total_0x14_steps
+        budget = self._walk_budget if self._walk_budget is not None else [self.max_total_0x14_steps]
 ...
-                if steps_left <= 0:
+                if budget[0] <= 0:
                     return False
-                steps_left -= 1
+                budget[0] -= 1
```

The branch implements this as a `_cumulative_0x14_walk_budget` decorator on the six public entry points. The outermost
call opens one budget and every nested call draws from it, so a `Tier1Verifier` instance must not be shared across
threads mid-call (it already holds per-call state). A further optimisation is left for later: memoize
`_authenticate_predecessor_chain` per call instead of re-walking it for every `StateRecordInclusion`.

---

## F-06 — LOW: honest RBF of `T_{k-2}` plus a reorg causes a false durable `LOG_COMPROMISED`

**Where.** `tools/seallink_ref.py:148-151`: `checkpoint_state_id` excludes only `prev_log_outpoint`. The payload still
commits `prev_checkpoint_id = object_id(cp_{k-1}.payload)` and `checkpoints_root`, which are history-linkage fields.
`tools/seallink_verifier.py:6806-6814` then closes the log whenever the same `seq` has a different state id, **even when
`ex_head_orphaned_j` is true**. Spec: `SPEC-05:158` promises no false closure only for RBF of `T_{seq-1}`. `SPEC-05:189`
tells operators to RBF "preserving identical `checkpoint_state_id`", which is impossible for descendants of a re-anchored ancestor.

**PoC.** The journal head is `cp3`. The winning fork carries an RBF variant `T1'`; `cp1`'s envelope is unchanged. The
operator must re-sign `cp2'` (new `prev_log_outpoint`) and therefore `cp3'` (new `prev_checkpoint_id` and
`checkpoints_root`). Seq, batch, denials and counts are all identical:

```text
control: RBF of T_{seq-1} only     -> ADMIT, no closure, head moved
RBF of T_{k-2} (T1), reorg         -> ('REFUSE', 'LOG_COMPROMISED'), durable closure for the honest log
control: re-anchor that DROPS rev1 -> LOG_COMPROMISED (before and after the fix)
```

This needs a reorg at least `required_depth` deep that covers `T_{k-2}`. With the conformance default
`operator_min_depth = 1` and chained checkpoint txs in one block, a 1-block reorg is enough.

**Fix (in this branch, L6848-6857; journal format unchanged).**
When the journaled head is **orphaned**, a same-`seq` checkpoint with an unchanged denial state is a re-anchor, not equivocation:

```diff
+            reorg_same_state = (ex_head is not None and ex_head_orphaned_j and p["seq"] == ex_head["max_seq"]
+                                and p["denials_root"] == ex_head["denials_root"] and p["terminal"] == ex_head["terminal"])
             if ex_head is not None:
-                if p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id:
+                if p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id and not reorg_same_state:
 ...
-                    and cp_state_id == ex_state_id
+                    and (cp_state_id == ex_state_id or reorg_same_state)
                     and ex_head_orphaned_j
```

A cleaner alternative, which needs a journal-format migration: define `checkpoint_state_id` over the payload minus
`{prev_log_outpoint, prev_checkpoint_id, checkpoints_root}`.

---

## F-07 — LOW: `expected_log_id` ignores authenticated predecessors (spec ↔ code)

**Where.** `tools/seallink_verifier.py:7381-7384` compares `expected_log_id` with the **head's** `log_id` before any
authentication. `SPEC-05:143` says the head's `log_id` "(or an authenticated predecessor in its handover chain) MUST
match". PoC (handover fixture, an L0 act under head L2): pinning L2 reaches the SMT stage (`LOG_ENTRY_REVOKED`). Pinning
L0, the item's own and authenticated log (`L0 ∈ valid_log_ids`), stops at `CHAIN_FRAME_INVALID`. This fails closed:
after every honest handover, verifiers pinned to the old log lose availability.

**Fix (in this branch, L7550).** The early check is dropped. After head verification the branch requires
`expected_log_id in valid_lids`. Only a log whose terminal handover seal was really spent by the successor can appear in
that set, so shadow logs still fail (probe P6, vector `a16s2-f07-…-outside-…-refuse`).

## F-08 — LOW: `contract-ruling` cross-check refusal code (spec ↔ code ↔ vector)

**Where.** `tools/seallink_verifier.py:6102-6104` returns `WIRE_INTEGER` when an index in `disclosed_clause_indices` is
`>= len(contract_obj.clause_commitments)`. `SPEC-05:125` prescribes `CONTRACT_ID_MISMATCH` / `CONTRACT_TERMS_MISMATCH`.
Vector `d16-h13-contract-ruling-clause-index-oob-refuse` asserts `WIRE_INTEGER`, which locks in the divergence.
**Fix (in this branch, L6128):** return `CONTRACT_TERMS_MISMATCH`, following the spec, and update that vector.

---

## Areas probed — VERIFIED — NO EXPLOIT FOUND

The executable probes are in `poc_09_verified_probes.py`. Each probe pairs an attack with a positive control, and all of
them hold both before and after the fixes. The remaining items were checked by code review against the spec text.

| Area | Verdict | Evidence |
| --- | --- | --- |
| `predecessor_chain` shape: trailing unused entries, skipped hop, reordered hops, `> 64` hops, cycles | VERIFIED — NO EXPLOIT FOUND | P1; `_authenticate_predecessor_chain` L6211-6299 (`len(hops) != len(pred_items)`, `seen_lids`, 64 cap) |
| Handover `predecessor_terminal_denials_root` continuity (cannot launder L0 revocations into L2) | VERIFIED — NO EXPLOIT FOUND | P2; root folded into `log_id` (`seallink_ref.py:2809-2835`) plus `expected_first_denials_root` (L6326) plus `cp1.denials_root == pred_term_dr` (L6688-6690) |
| Closed predecessor log poisons successors; compromised predecessor cannot be skipped | VERIFIED — NO EXPLOIT FOUND | P3; per-hop `lookup_closure` L6214, L6269 |
| Superseded or frozen head replay (matured `0x14` successor, non-`0x14` spend, `absent_from_utxo`), handover-seal replay | VERIFIED — NO EXPLOIT FOUND | P4; `_check_vout1_liveness` L6743-6777 |
| Same-`seq` equivocation on chain / split view across verifiers | VERIFIED — NO EXPLOIT FOUND | P5; spent-by uniqueness L6625-6634; `content_addr` pins the exact envelope (L6604-6609). The remaining concealment path is F-03, which does not need equivocation |
| `FencedJournal` log-head rollback (`seq < max_seq`), mandatory `block_hash` | VERIFIED — NO EXPLOIT FOUND | L6815-6816, L6828-6829 (eclipse of the `ChainView` itself is out of scope, SPEC-02 §4) |
| Dual-hash discipline: signature or `aux_rand` malleability, honest RBF of `T_{seq-1}` | VERIFIED — NO EXPLOIT FOUND | `prev_checkpoint_id`/`C_i` use `object_id`; journal compares `checkpoint_state_id`; PoC 07 control (only the `T_{k-2}` cascade fails, F-06) |
| Shadow logs vs `expected_log_id` pin | VERIFIED — NO EXPLOIT FOUND | P6 (F-07 is only the fail-closed direction) |
| `LOG_ENTRY_REVOKED` is non-closing; `revoke → reinstate → ADMIT` under `allow_reinstatement`; `false` refuses | VERIFIED — NO EXPLOIT FOUND | P7 (zero closures, then ADMIT on the same journal); `_check_smt_denial` L6468-6470 |
| `heartbeat_max_blocks` exact boundary | VERIFIED — NO EXPLOIT FOUND | P8 (`tip - h_head == limit` admits, `limit - 1` refuses) |
| `0x15..0x1f` `critical_forward_only` at `h_frame` <, ==, > checkpoint heights; non-`SIGHASH_ALL` frames inert; `0x20..0x2f` advisory well-formed/malformed; reserved `0x06` | VERIFIED — NO EXPLOIT FOUND | P9; `resolve_name` L2229-2260 (`uh_conf <= at_height` ⇔ `at_height >= h_frame`). Cross-domain effect: `log_tracked` items keep historical validity, but a frame at or below `h_head` fails the head closed, as spec'd |
| SPEC-02 §5.2 outer envelope (9..83 B, direct push only, single SLNK, `SLSC` ignored) and §5.3 batch Merkle (sorted, deduplicated, odd promotion, tagged leaf/node) | VERIFIED — NO EXPLOIT FOUND | `decode_opreturn_with_criticality` `seallink_ref.py:2188-2229`, `build_merkle_tree` L2243-2274 |
| RFC 9162 `rfc9162_verify_inclusion` / `root_from_peaks` / `append_leaf_to_peaks`, `ckpt_leaf` domain tags | VERIFIED — NO EXPLOIT FOUND | `seallink_ref.py:2857-2991` match RFC 9162 §2.1.3.2 and the MTH right-fold |
| Fixed-depth-256 SMT: canonical `sib != D[h-1]`, `value` iff `included`, root/key binding, deletion to `D[0]` not representable as an included value | VERIFIED — NO EXPLOIT FOUND | `smt_verify_proof` `seallink_ref.py:3077-3132`; schema `SmtProof` |
| Role-scoped `DenialKeyStr` (`rel:` / `cred:` / `act:`+`target:`) | VERIFIED — NO EXPLOIT FOUND | `log.schema.json` L278-288, L318-328; `_check_smt_denial` binds `denial_key`, role and lineage (L6442-6452) |
| `_resolve_rec_b_height`: forged or malformed `rec_b_inclusion`, foreign `log_id`, `seq_ib` bounds (same-log `> seq_a`, cross-handover `>= 1`) | VERIFIED — NO EXPLOIT FOUND | L7016-7032 (all refuse `CHAIN_FRAME_INVALID` with zero writes); covered by `d16-mut-log-fraud-rec-b-inc-*` vectors |
| Queued-rotation window (`_check_rec_sig_window`) as a false-positive vector | VERIFIED — NO EXPLOIT FOUND | L6974-7003: any policy valid at `h_a`, at `h_hi`, or at any issuer update height in the window clears; non-conclusive errors refuse with zero closure |
| `seq == 1` genesis against `SMT_EMPTY_ROOT` and with predecessors (Mode 3 genesis restricted to no-predecessor logs; Mode 4 checks `pred_term_dr`) | VERIFIED — NO EXPLOIT FOUND | L7130-7159, L7290-7303 (provided F-01 binds `cp_b`/`cp_next` to the seal chain) |
| Credentials: `log_tracked` historical subject at `h_cp` (`historical_existence_only`), `0x0b` cutoff on item, head and state records, `CRED_ISSUER_CLOSED` propagation | VERIFIED — NO EXPLOIT FOUND | `verify_credential` L5948-6006, `_verify_log_tracked_item` L7409/L7459, `_check_smt_denial` L6465-6467 |
| `contract-ruling`: `target_sha256 == contract_id`, strictly ascending indices, `contract_obj` id cross-check, evidentiary-only (no termination path consumes a ruling) | VERIFIED — NO EXPLOIT FOUND (code-level F-08 only) | wire checks L1499-1502 / L1547-1551; L6096-6104; the only use of `contract-ruling` is in `verify_notary_act` |
| Gatekeeper `allowed_product_prefixes` segment boundary | VERIFIED — NO EXPLOIT FOUND | L7715 `pref.endswith("/") and product_id.startswith(pref)`; schema forbids empty segments and a trailing `/` on `product_id` (`log.schema.json` L148, `profile-artifact.schema.json` `allowed_product_prefixes`) |
| Gatekeeper `release_floor`, `quorum_m` / all-`inconclusive`, global `"fail"` deny-wins regardless of order, duplicate trusted entries, untrusted entries skipped first | VERIFIED — NO EXPLOIT FOUND | L7725-7727, L7887-7894, L7954-7962, L7786-7790, L7771-7773 (F-04 is the only veto gap) |
| `fsverity_sha256_digest` / `artifact_target_id` (`params` excluded) | VERIFIED — NO EXPLOIT FOUND | `seallink_ref.py:2782-2806` match the kernel descriptor layout; the empty-file digest matches the spec constant |

---

## Files

| File | Purpose |
| --- | --- |
| `REPORT.md` | This report |
| `_trees.py` | Picks the tree under test: audited base (materialised from git, tree hash checked) or this branch |
| `_common.py` | Shared harness: verifier config identical to the security runner, `exploit=True` tagging for the fixed tree |
| `poc_01`…`poc_05`, `poc_07`, `poc_08` | Finding PoCs (see the summary table) |
| `poc_06_fix_regression.py` | Cross-tree replay of the security-conformance corpus (combinations A–D) |
| `poc_09_verified_probes.py` | Attack and control probes behind the VERIFIED table |
| `run_all.sh` | Runs everything on both trees and writes `outputs/*.txt` |
| `outputs/` | Captured reproduction outputs of the run reported here |
| `../../tools/build_audit_spec2_logs_suite.py` | The 17 audit vectors (`a16s2-*`) added to `vectors/security-conformance.json` |
