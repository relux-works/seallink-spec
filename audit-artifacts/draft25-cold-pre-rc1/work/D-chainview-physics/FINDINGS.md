# Slice D — ChainView physics, log_root_height and isolation (`v1.0.0-draft.25` @ `93eb597`), session 1fd89b

**Short answer.** The headline claims hold.
- **Physical coherence:** 0 non-exempt violations of the RUNNERS.md:138 invariant list across all 11 suites (3,085 ChainView evaluations). No positive or UNCERTAIN case carries `allow_malformed_chain`.
- **Shard sizes:** every shard is ≤ 45 MiB. The case counts per shard are exactly 1,272 / 1,158 / 877.
- **draft.24 carry-overs:** every slice-D item is fixed except L-18. Fixed: M-13, M-14, D-02/D-03/D-04, the D-05 vectors, and the two L-18 sub-items D-07 and D-08. L-18 is still open in a new form (D-04 and D-05 below).

What remains is fixture- and vector-level. I found **6 findings: 0 BLOCKER, 0 HIGH, 3 MEDIUM, 3 LOW**.
- 6 canonical positives carry a `log_root_height` that contradicts the root seq-1 tx in their own ChainView (the BLK-2 class).
- 2 new D25-FIX-16 negatives do not test the defect they name.
- The exemption flag is now set on 19 fixtures that violate none of the listed invariants.

No finding affects a row that a clean-room peer fails. The peer-failed rows (S1:1002/1212/1216/1235, S3:79/833–836/883) are outside this slice.

Method:
- Clean-room checker (the draft.24 slice-D checker, adapted to 3 shards; invariants implemented from RUNNERS.md:133–138 and SPEC-02/05, no `tools/` logic).
- The reference `tools/build_security_suite.execute_security_case` was used only as an execution oracle for single-field probes and in-process mutants (monkeypatches; the checkout was never modified and is clean at `93eb597`).

## Summary table

| ID | Sev | Title | Anchors | PoC |
|---|---|---|---|---|
| D-01 | MEDIUM | 6 positive log fixtures persist a `log_root_height` that contradicts the confirmed root seq-1 `0x14` tx in their own ChainView. The reference accepts any value (even 1) on the warm path. SPEC-05:198 "preserve" contradicts what the reference actually persists. | SPEC-05:105, :156, :189, :198; S2:528, 624, 665, 542, 395, 477 | `poc_lrh_positive_fixtures_contradict_root_seq1.py` |
| D-02 | MEDIUM | `d25m-f-pred-cold-tea-lrh-mismatch-refuse` (the D25-FIX-05/C-02 cold-predecessor `log_root_height` vector) refuses because of a trailing post-TEA hop, whatever `log_root_height` is | SPEC-05:156–157; CHANGELOG:14; S2:1066 | `poc_d25m_f_pred_cold_tea_lrh_nonisolating.py` |
| D-03 | MEDIUM | `d25m-i-iss-anchor-bad-witness-w-refuse` does not discriminate Witness Profile W: the anchor also skips the linkage output, so it refuses identically with W disabled | SPEC-02:203–206; CHANGELOG:25; S3:857 | `poc_iss_anchor_w_vector_nondiscriminating.py` |
| D-04 | LOW | `allow_malformed_chain` sits on 19 of 47 exempt fixtures that violate none of the listed invariants (18 are new d25m-*; 7 violate nothing at all) | RUNNERS.md:138 | `poc_exempt_flags_without_listed_invariant.py` |
| D-05 | LOW | L-18 residue: new positive `d25m-h-fraud-warm-exhead-cp23-admit` materializes a `0x14` tx whose P2WPKH witness cannot spend its prevout | RUNNERS.md:138; SPEC-02:203–204; S2:1104 | `poc_positive_unbound_witness_d25.py` |
| D-06 | LOW | The "every file ≤ 45 MiB" release property is enforced by no tool, gate or workflow | CHANGELOG:7, :24; RUNNERS.md:24–26; README.md:88 | `poc_shard_size_ceiling_ungated.py` |

`S1/S2/S3:N` = line N of shard 01/02/03. All 6 PoCs print `RESULT: CONFIRMED` (exit 0); see `run_all.log`.

## Findings

### D-01 (MEDIUM) — positive fixtures contradict h_cp1; warm path never cross-checks it; SPEC-05:198 vs reference

**Text**
- SPEC-05:105: `log_root_height` is "defined strictly and uniquely as `h_cp1`, the confirmed block height of the root log `L_0`'s `seq == 1` `0x14` checkpoint transaction".
- SPEC-05:189: the log-head `log_root_height` is "cross-checked against confirmed root `seq == 1`, `TrustedEpochAnchor.log_root_height`, and lineage ancestors whenever `prev_head` is non-orphaned — failing closed `CHAIN_FRAME_INVALID` on conflict, `D24-FIX-07`, `D25-FIX-05`".
- SPEC-05:198: honest same-seq RBF updates "ONLY the physical anchor … while **preserving** authenticated `checkpoints_peaks[]`, `cumulative_entries_count`, and `log_root_height`".
- CHANGELOG:14 (D25-FIX-05): "enforced `log_root_height` cross-checks across `TEA`, predecessor chains, cold UTXO spines, and journal `log-head`s".

**Observed.** h_cp1 is derived clean-room as the confirmed `0x14` tx that spends the log's `genesis_seal_outpoint` (taken from the checkpoint payloads).

| Row | Persisted lrh | Root seq-1 `0x14` tx | Head status |
|---|---|---|---|
| S2:528 `d19-dec1a-log-seq-4096-admit` | 749985 | `85b9a222…` @ **749200** | non-orphaned |
| S2:624 `d19-mc5-pred-hop-seq4096-admit` | 749985 | @ **749200** | non-orphaned |
| S2:665 `d19-mc5-fraud-m4b-seq4096-to-4097-admit` | 749985 | @ **749200** | non-orphaned |
| S2:542 `d19-fix02-honest-same-seq-rbf-preserves-peaks-admit` | 749985 | @ 749200 | replaced |
| S2:395 `d16-h02-honest-rbf-same-checkpoint-state-id-admit` | 749200 | re-confirmed @ 749201 | replaced |
| S2:477 `d17-mut-log-reorg-same-state-id-admit` | — | — | orphaned root seq-1 head with `confirmed_height` 749990 ≠ `log_root_height` 749200 |

**Reference behaviour**
- It ADMITs every row with the declared value, with the physical value, and with **1**. The warm consecutive-from-head path never locates the root seq-1 tx, even though it sits in the snapshot.
- On `d19-dec1a` it then persists the wrong 749985 into the new head. After that, post-break `0x0b(log_seal)` scoping uses 749985: an `h_seg` in (749200, 749985] would wrongly freeze this honest pre-theft log.
- On honest RBF it does **not** preserve the value, contrary to :198. Head lrh before → after: d16-h02 749200 → **749201**, d19-fix02 749985 → **749200**, both recomputed from the UTXO walk. The text and the reference disagree. Under the text, a reorg-replaced root seq-1 would leave a preserved lrh that :189 later rejects.

**Inventory** (`inventory_log_root_height.py --probe`)
- Scope: 235 cases, 334 declarations (122 TEA, 212 log-head). A physical h_cp1 is derivable for 188.
- 29 inconsistent cases:
  - 12 are named-lrh negatives: 11 isolate (single-field repair → ADMIT); 1 is D-02.
  - 6 are the positives above.
  - 11 are negatives where the disagreement is not the named reason. Repairing it gives the same named refusal:
    - `d17-mut-log-reorg-*` ×6 (S2:471–476);
    - `d19-dec1a-log-seq-4097-refuse`, `d19-mc5-peaks-non32-byte-refuse`, `d19-mc5-utxo-exhead-alt-txid-refuse`, `d19-mc5-fraud-m4b-honest-seq4095-to-4096-refuse`;
    - `d21-fix28-tea-root-equals-log-with-predecessor-refuse` (here it is part of the named malformed TEA).
- All 8 draft.24 BLK-2 fixtures are now consistent.

**Impact**
- Under a literal reading of :189, 3 canonical ADMIT rows (S2:528/624/665) must REFUSE `CHAIN_FRAME_INVALID`.
- Neither the reference nor either peer applies that reading, so no row is disputed today. The lead may raise this to HIGH under the "ambiguity changes an outcome" rule.

**PoC output:** `RESULT: CONFIRMED 6 positive log-head declarations contradict the confirmed root seq-1 tx … (3 on a non-orphaned head …); the reference ADMITs with any value`.

**Fix**
- Set the 6 fixtures' persisted `log_root_height` to the physical h_cp1 (749200 / 749201).
- State in SPEC-05:189 whether the warm path must locate the root seq-1 tx (for example via the spender of `genesis_seal_outpoint`).
- Reconcile :198 "preserving `log_root_height`" with the reference's recomputation: recompute when the root seq-1 tx is itself replaced.

### D-02 (MEDIUM) — the cold-predecessor lrh vector is non-isolating

**Vector:** S2:1066 `d25m-f-pred-cold-tea-lrh-mismatch-refuse`. Note: "Cold predecessor_chain whose root height disagrees with TEA.log_root_height refuses CHAIN_FRAME_INVALID".

**Fixture shape**
- The TEA pins L1 (seq 2, terminal, `b7cbe061…`) with `log_root_height` 749001.
- `predecessor_chain[0]` is that L1 checkpoint (it matches the TEA).
- `predecessor_chain[1]` is L0 seq 1 @ 749000, a trailing hop past the TEA.
- SPEC-05:157: strict stop-at-TEA, "rejecting trailing unused hops".

**Probes**

| `predecessor_chain` | TEA `log_root_height` | Verdict |
|---|---|---|
| as shipped | 749001 / 749000 / 1 / 749999 | **REFUSE `CHAIN_FRAME_INVALID`** for all 4 |
| hop [1] dropped | 749001 / 749000 / 1 / 749999 | **ADMIT** for all 4 |

Under :156 ("cross-check … whenever encountered directly") a stop-at-TEA walk never encounters L0. So the named condition is unreachable on this path, and the vector only tests stop-at-TEA.

**Fix:** pin the TEA on L0 (or on a warm journal head), so that the only defect is the mismatching `log_root_height`.

### D-03 (MEDIUM) — the issuance-anchor W vector does not discriminate W

**Vector:** S3:857 `d25m-i-iss-anchor-bad-witness-w-refuse`. The `0x01` anchor spends a P2A prevout `ff5b249b…:0` (`51024e73`) with an empty witness. That is not the linkage output `(13ba8c10…, 1)` required by SPEC-02:206–207.

**W-off mutant** (`_tx_satisfies_witness_w` forced True), run over the 5 new W-named `CHAIN_TX_CONSTRUCTION` negatives:
- 4 flip.
- S3:857 still refuses `CHAIN_TX_CONSTRUCTION`.

A one-change isolated twin (anchor input → `(13ba8c10…, 1)` with an empty witness) behaves correctly: the reference gives `CHAIN_TX_CONSTRUCTION`, and the W-off mutant gives **ADMIT**.

**Context**
- The W rule on anchors is still pinned by older vectors: 51 of 74 `CHAIN_TX_CONSTRUCTION` vectors flip under W-off.
- The issue is the new vector's claimed discrimination (CHANGELOG:25, "discriminating portable security cases").

**Fix:** use the isolated twin.

### D-04 (LOW) — exemption flag on fixtures that violate no listed invariant (draft.24 L-18/D-09, still open and larger)

**Rule.** RUNNERS.md:138: the flag is "reserved strictly for explicit negative defense-in-depth fixtures whose tested defect intentionally violates one of these `ChainView` invariants".

**Exempt fixtures:** 47 (46 security, 1 matrix), all REFUSE, none positive or UNCERTAIN. Of these, 19 violate none of the 9 listed invariants:
- **11 break only unlisted lineage-structure rules:**
  - `prev_input` linearity: `d25m-c/j/k-rn-*broken-prev*`, `d25m-c/g/j-0bscan-*broken-prev*`;
  - registration ≠ `updates[0]`;
  - non-name output script / wrong name bytes;
  - `updates[0]` not FIRSTUPDATE;
  - `witness_policy` mismatch.
- **7 break nothing checked at all:** `d25m-c-rn-empty-truncated-updates-refuse`, `d25m-j-witw-single-use-short-stack-refuse`, `d25m-d-verdict-anchor-bad-witness-w-refuse`, `d25m-j-witw-either-of-2-{short-stack,bad-sel}-refuse`, `d25m-i-iss-anchor-{bad-witness-w,spends-own-seal}-refuse`.
- **1 breaks only I10:** `d19-mc1-tx-outputs-and-opreturn-hex-depth-refuse`.

**Why it matters.** The lint gate (`tools/speclint.py` `_audit_chainview_integrity`) also checks name-coin linearity, which RUNNERS.md:138 does not list. Every flag removes the fixture from all physical-coherence lint checks, which partly explains how "0 non-exempt violations" was reached.

**Fix:** add the lineage-structure rules to the :138 list, or drop the flag from these 19 fixtures.

### D-05 (LOW) — unbound witness in a new positive (L-18 residue)

**Vector:** S2:1104 `d25m-h-fraud-warm-exhead-cp23-admit` (reference ADMIT).
- Confirmed `0x14` tx `a1a9abc6…` @ 749998 spends `4dd0a74d…:1`, whose program is `00140ea08845…`.
- Its witness pubkey has HASH160 `ba55c596…`, the `next_log_policy` key, not the actual output.
- So the tx could never have been mined. This contradicts RUNNERS.md:138 "script coherence" and SPEC-02:204.
- Similar unbound `0x14` spends recur in 11 shard-02 negatives (`d25m-f-fraud-*` ×4, `d25m-h-fraud-*` ×3, `d25m-j-0bscan-fraud-*` ×4; 3 of them exempt); they are outcome-neutral there.

The 5 draft.24 D-08 positives are fixed: `d7-6a`'s `0x12` witnessScript now hashes to its prevout `0020bb69…`.

**Fix:** spend `4dd0…:1` with the key that matches `0ea08845…`, or drop `a1a9…`.

### D-06 (LOW) — the 45 MiB shard ceiling is not gated

**Sizes vs the 45 MiB limit (47,185,920 B):**

| Shard | Bytes | Headroom |
|---|---|---|
| 01 | 36,179,778 | 11,006,142 B |
| 02 | 39,930,038 | 7,255,882 B (15.4 %) |
| 03 | 33,482,613 | 13,703,307 B |

**Not gated.** No ceiling check exists in `tools/speclint.py`, `verify_rc1_gate.py`, `mutation_audit.py`, `gen_vectors.py` (comment only, :4434) or `.github/workflows/*`.

**Fix:** have speclint and the rc1 gate assert `size ≤ 47,185,920` for each shard.

## Verified clean

**Task 1 — ChainView physics** (`check_chainview_physics.py`; self-test `checker_selftest.py` 16/16 injected defects detected with a clean baseline; primitives 35/35 goldens)
- **Evaluations:** 3,085.
  - Per source: S1 1,018; S2 948; S3 1,002 (incl. 333 step snapshots); matrix 75; traces 4/8/9/4 (after RFC 7396 `chain_patch`); 17 ABI-invalid `negative_chainview_schema_fixtures`. The wire, ledger and constraints suites carry no ChainView.
  - Per class: 853 positive, 2 UNCERTAIN, 2,166 non-exempt negative, 47 exempt, 17 schema-negative.
- **Results:**
  - Invariants I1–I9 (the :138 list) and I10–I15 (other stated MUSTs: :133 SLNK materialization, :134 H-5 sighash, :136 `expired`, MTP lock, health, `absent_txids`): **0 non-exempt violations**.
  - draft.24 had 5 non-exempt I10 violations; all are fixed (6 `value_sat` gaps closed; 0 positive lineage-only SLNK frames).
- **Volume checked:**
  - 69,405 spend edges;
  - 57,554 `spent_by_txid` markers (57,527 corroborated);
  - 57,946 witness inputs;
  - 10,489 FIRSTUPDATEs (10,488 `HASH160(rand‖name)` match; 10,485 self-funded flags checked, 0 mismatches);
  - 4,300 sighash-vs-witness comparisons;
  - 11,434 `witness_policy` comparisons;
  - 420 seal/assent MTP pairs.
- **Exemption flags:** all 47 exempt fixtures are REFUSE; 0 positive or UNCERTAIN are flagged (the CHANGELOG claim holds). 28 of the 47 violate a listed invariant: I9 ×7, I8 ×11, I1/I2 ×6, I4 ×3, I3/I5 ×1. The other 19 are D-04.
- **Supplementary:** 142 negative snapshots (144 txs) have outputs exceeding listed inputs (draft.24 N-1). This is now covered by the new RUNNERS.md:138 sentence on "minimal synthetic non-seal fee-input outpoints"; 0 positives are affected.
- **The `either_of_2` vectors** (S2:1127/1128) spend the single-key `either_of_2` form (1-of-2 CHECKMULTISIG per SPEC-02:111) and isolate (witness repair → ADMIT); `probe_either_of_2_mutants.py` is informational only.

**Task 2 — sizes and counts** (`size_and_counts_check.py`)
- 11 suites, each ≤ 45 MiB (exact bytes in D-06).
- Case counts are 1,272 / 1,158 / 877 (= 3,307 = draft.24's 2,891 + 416). They match `total_cases`, the CHANGELOG, and the MiB figures to 2 decimal places.
- 0 duplicate ids across shards; every case line is compact sorted-key JSON.

**Task 3 — `log_root_height`.** The D25-FIX-05 negatives isolate: 11 of 12 named-lrh negatives flip to ADMIT with a single-field repair. The 8 draft.24 BLK-2 fixtures are consistent.

**Task 4 — isolation** (`isolation_probes.py`)
- **Population:** 333 new negatives (S1 121 / S2 134 / S3 78); 119 executed through the reference.
- **Isolating: 102** (S1 58 / S2 30 / S3 14). Repairing the named defect gives ADMIT and/or the defect alone reproduces the named code.
  - 71 by automatic transplant against the nearest positive twin;
  - 31 by manual single-field repair: lrh ×11, `0bscan` ×10, mail/read meta ×6, D-05 grant seal, the D-03 pair, `either_of_2` ×2.
- **Non-isolating: 1** (D-02). **Non-discriminating under the W mutant: 1** (D-03).
- **Shown isolating by the W probes:** S1:1268 (W-off gives `SEAL_SPENT`, the next refusal) and S3:858 (witness bound to the seal program; refuses on the linkage rule alone).
- **Unresolved: 13**, because the twin's chain was rebuilt. `d25m-k-revoc-spent-seal-wrong-exec-key-refuse` is a two-defect precedence test by design.
- **Not auto-probed: 214** rebuilt fixtures.

**Peers.** No finding touches a peer-disputed row.

## draft.24 carry-over status (`d24_reruns/`, the unchanged draft.24 PoC bodies behind a 3-shard shim)

The re-run PoCs print their draft.24 claim text; the verdict is what counts.

| draft.24 | PoC | draft.25 |
|---|---|---|
| M-13 / D-01 (`value_sat`) | `poc_d01` | **FIXED**: all 6 outputs now carry `value_sat`; 0 SLNK outputs lack it corpus-wide |
| H-4 / D-02 (F-05 vector) | `poc_d02` | **FIXED**: `d24-fix10-b05` and new `d25-d02-…` are Merkle-consistent forgeries, admitted by the F-05-vulnerable predicate |
| H-4 / D-03 (same-block `0x0b`) | `poc_d03` + `probe_d03_boundary_pair.py` | **FIXED**: `d25-d03` pair S2:1011/1012; moving the `0x0b` by one block flips both rows through the reference |
| M-12 / D-04 (lrh scoping) | `poc_d04` + `probe_d04_lrh_scoping_mutant.py` | **FIXED**: removing scoping flips 7 vectors (cold `d23-fix07b`, `d25-d04-*-{cold,tea,warm}`, per-segment-latest, `d25-fix04` TEA, `d25-fix06` fraud). "Earliest" was dropped from CHANGELOG and the notes; only the id `d24-fix07-f11-…-earliest-hseg-admit` keeps it. The 4 draft.24 D24-FIX-07 vectors themselves remain non-discriminating (now redundant). |
| H-4 / D-05 (`absent_from_utxo`) | `poc_d05` | **FIXED**: `d25-d05` grant seal (flag→false gives ADMIT) and active slot (gives `SLOT_STATE_MISMATCH:1:active`) both discriminate |
| M-14 / D-06 (shadow-branch W) | `poc_d06` | **FIXED**: every `d13-blk2` hop now has a bound witness |
| L-18 / D-07 (lineage SLNK) | `poc_d07` | **FIXED** (0 positives) |
| L-18 / D-08 (unbound witnesses) | `poc_d08` | the 5 original instances are **FIXED** (incl. `d7-6a`); **1 new** → D-05 |
| L-18 / D-09 (flag without violation) | `poc_d09` | `d23-fix07f-f08` is **FIXED**; **OPEN and larger** at 19 of 47 → D-04 |

## Reproduction

```
bash /home/agent/seallink-spec-d25-cold-1fd89b/audit-artifacts/draft25-cold-pre-rc1/work/D-chainview-physics/run_all.sh \
     /home/agent/seallink-spec-d25-cold-1fd89b-d /tmp/claude-1001/s/813929563205/scratchpad/venv3.12/bin/python
```

- Runtime is about 4 min, with one Python process at a time.
- Logs are written next to each script; the summary is in `run_all.log`.
- Each PoC/probe also takes the checkout as argv[1]; run it with `<venv3.12 python> -P -s`.
- `probe_either_of_2_mutants.py --all` runs over all 2,375 REFUSE vectors (log: `probe_either_of_2_mutants_full2375.log`).
