# Slice B: Wire feasibility at protocol maxima and Namecoin consensus ceilings (`v1.0.0-draft.21` @ `bd4e015`)

*This is the slice-B auditor's report, saved by the lead because the sub-agent could not write `.md` files. Re-run everything with `bash audit-artifacts/draft21-cold-pre-rc1/work/B-wire-maxima/run_all_B.sh` (about 90 s, sequential, venv Python).*

**Summary:** 5 findings (2 MEDIUM, 3 LOW) and 19 clean checks. The 1 MiB caps on `seallink-log-fraud/1` and `seallink-ticket/1` do not hold every spec-required proof at legal maxima.

## 1. Method
- **Normative corpus:** SPEC-01 SL-WIRE-001, §4.2, §7 Steps 1–10; SPEC-04 §3; SPEC-05 §6 (150–227); SPEC-06:179; all 39 `max_bytes` in `registry/object-types.json`; the schemas common, log, profile-artifact, manifest, guardian, contract, credential, invocation, origin, grant; PROFILE-artifact-v1.
- **Claims checked:** ADR-010, ADR-026, ADR-027, ADR-035, README, CHANGELOG draft.21, CONFORMANCE, RUNNERS.
- **Tools read:** `tools/` was read only to confirm that nothing measures maxima. `speclint.py:1991-2002` only cross-checks cap citations.
- **External source:** Namecoin Core `nc28.0` commit `a08218ef2d44b81c53d25c399898e59271f4b642`, kept out of the repo in `/tmp/…/dl-B/nc28.0/` with SHA256SUMS. None of it was executed; the consensus rules used were re-implemented in pure Python.
- **Measurement (`wirelib.py`):**
  - Every instance is validated against its registered closed schema: jsonschema 4.23.0, Draft 2020-12, with a Registry over all schemas.
  - It is serialized as Restricted JCS and its bytes are counted.
  - Keys, signatures and hashes are deterministic dummies of exact length.
- **"Operator-max" / "forced"** means every size-driving field sits at the largest legal value that a party other than the presenter chooses:
  - 255-char NameStr;
  - 15-of-15 owner and seal policies;
  - 32-of-32 thresholds and signature sets;
  - 5-key BranchKeySpec within the SPEC-04 templates;
  - a cold walk of ≤ 64 handovers;
  - ≤ 256 SMT siblings;
  - honest RFC 9162 lengths for seq ≤ 4096 (computed exhaustively): inclusion ≤ 12, consistency ≤ 13, peaks ≤ 12;
  - batch proof ≤ 16.

  Free text is minimal. Schema-maximum padding is measured but ignored, since padded objects are simply refused.

## 2. Verified clean
| # | Check | Result |
|---|---|---|
| V1 | Literal SPEC-05:205: 64 hops × 32-of-32, 11-char issuer, P2WPKH, SMT 32, Mode 2a cold | **845,664 B (825.8 KiB) ≤ 1,048,576** |
| V2 | Operator-max 64×32-of-32: Mode 2a cold / Mode 2c structured + `rec_b_inclusion` / Mode 4 structured / warm walk (catch-up only on the stop hop, SPEC-05:159) | 1,007,493 / 1,037,912 / 975,400 / 1,009,237 B. All fit, with 1–7 % headroom |
| V3 | ADR-035:18 "2-of-3 … full SMT/RFC-9162 proofs", 64 hops, catch-up on every hop | 286,811 B |
| V4 | SPEC-01:122 "32-of-32 SignatureSet alone is 8932 B" | exactly 8,932 B |
| V5 | SPEC-01:122 end/log-revocation/log-reinstatement "13118–13200 B" | 13,044 / 13,115 / 13,118 B ≤ 16,384 |
| V6 | `seallink-log-checkpoint/1` operator-max | 14,651 / 14,660 B ≤ 16,384 |
| V7 | `seallink-member-entry/1` maximum and the "4,179 B" figure | 4,111 B on the Namecoin network; **absolute schema max (64-char qualified network, 10-digit vouts) = 4,179 B**, exactly the brief's figure. Both ≤ 8,192 |
| V8 | Forced maxima, other types | auth-entry 2,020; device-entry 2,034; name-binding 1,695/2,623/1,924; credential-break 2,812; capacity 15,234; guardian (initial) 15,033; roster 22,020; verdict 9,648; origin 24,937 (33,538 with 64 identity commitments); guardian (appointed) 15,998 (386 B left, using the SPEC-04 SL-ORIG-016(3) templates). All fit |
| V9 | Generic schema upper bound already under cap | set-head 881 ≤ 4,096; cert-entry 1,194 ≤ 4,096; credential-withdrawal 477 ≤ 1,024; issuance 610 ≤ 2,048 |
| V10 | SPEC-04:71 "8 × 32-of-32 fits … ~55 KiB payload headroom" | approvals 74,094 B, 55.6 KiB left |
| V11 | SPEC-06:179 "32 BIP-340 signers" session-open | 9,412 B ≤ 16,384 |
| V12 | Cap citations vs registry (58 type→size citations across spec, profiles, CONFORMANCE, RUNNERS, README, ADRs, CHANGELOG d21); ADR-010 "1,024 .. 4,194,304 B"; "every signed type ≥ 16384" | 0 mismatches; 23/23 signed types ≥ 16,384 |
| V13 | Nesting depth of maximal instances | ≤ 8 (fraud), ≤ 10 (ticket); limit is 16 |
| V14 | 2,000,070-hex cap vs consensus maxima | parent coinbase 999,734 B → 1,999,468 hex; Namecoin coinbase 999,829 B → 1,999,658 hex; standard name tx ≤ 399,733 B → 799,466 hex. All under the cap |
| V15 | AuxPoW counts toward Namecoin block weight | Yes, 4 WU/B, including the parent coinbase witness (nc28.0 `block.h:37-50,89-92`, `validation.cpp:4136,4391`, `auxpow.h:100`) |
| V16 | Chain merkle branch ≤ 30; parent header 80 B / 160 hex | exact match (`auxpow.cpp:49`, `pureheader.h:44` vs schema `:20`, `:11`) |
| V17 | Block merkle branch maxItems 32 vs consensus depth | ≤ 16,666 tx/block gives depth ≤ 15 ≤ 32 |
| V18 | SealLink 32-bit `GetExpectedIndex` vs nc28.0 `auxpow.cpp:142-166` | 0 mismatches, h = 0..30 |
| V19 | SealLink §3.1/§3.2 AuxPoW check vs nc28.0 on a regtest merge-mined header | both accept |

## 3. Findings
| ID | Sev | Title | Anchors |
|---|---|---|---|
| B-01 | MEDIUM | 1 MiB `seallink-log-fraud/1` cap does not accommodate every required 64-hop 32-of-32 proof (Mode 3d; raw-hex Mode 2c/4) | SPEC-05:205,217,162,225; object-types.json:424-429; log.schema.json:82,468,476,508,516,580,595; ADR-035:18,36 |
| B-02 | MEDIUM | 1 MiB `seallink-ticket/1` cap cannot carry the proofs the profile requires within the 64-hop cold horizon | PROFILE-artifact:23,27,38; profile-artifact.schema.json:342-351,373,391; SPEC-05:162; object-types.json:435-440 |
| B-03 | LOW | Tier-2 `coinbase_branch ≤ 1024` is below the Namecoin consensus bound (31,238); a merge-miner can make an honest name update permanently Tier-2-unverifiable | profile-artifact.schema.json:13-16; PROFILE-artifact:50,54,97; ADR-027:31; nc28.0 auxpow.cpp:49,61,168-185 |
| B-04 | LOW | A 65,536 B contract cannot hold its schema maximum of 32 parties with legal 32-key policies (max 27; 16 with maximal name pins) | contract.schema.json:44-47; object-types.json:215-220; common.schema.json:544 |
| B-05 | LOW | "16,384 B fits ≤ 24 webauthn-fido2 signers" is false (max 23 with an 11-char origin; 17 with Chrome's extra clientData member) | SPEC-01:122; SPEC-06:179; object-types.json:347-352 |

### B-01 (MEDIUM)

**Anchors.** SPEC-05:205 says "(`<= 1048576` B [`1 MiB`], accommodating `64 × 32-of-32` predecessor hops)". SPEC-05:162 bounds the cold walk at "≤ 64 handover hops", with a trusted epoch anchor (TEA) needed only beyond 64. SPEC-05:217 makes `rec_b_inclusion` required to convict a `rec_b` signed with a key activated after `h_intro`. SPEC-05:225 promises "Zero Mode 4 dead zone". ADR-035:18 says "comfortably fits" and ADR-035:36 says "guaranteed portability … within 1 MiB".

**Scenario.**
1. The operator uses only legal parameters: a 255-char issuer, 15-of-15 owner, 32-of-32 `link.release`, 15-of-15 seals, 64 cold handovers, and 256 non-default SMT siblings.
2. At `cp_b` it commits a correctly sequenced `rec_b` signed with a key activated after `h_intro`.
3. Required: a Mode 3d proof with `rec_b_inclusion` that closes the log.
4. Observed: the smallest schema-valid proof is **1,052,105 B**, 3,529 B over the cap. It is refused at Step 1 with `WIRE_SIZE`, so a cold verifier with no TEA within 63 hops can never convict.

Other variants:
- Mode 2c with a maximal `rec_b_raw_hex` is 1,155,876 B; at most 56 hops fit.
- Mode 4 with a maximal `cp_next_raw_hex` is 1,091,831 B; at most 61 hops fit.

**Size breakdown (operator-max).**

| Element | Size (B) |
|---|---|
| hop | 14,760 |
| of which signature set | 8,932 |
| of which payload | 5,702 |
| of which RoleIssuerPin | 3,631 |
| `cp_a` / `cp_b` | 14,575 / 14,658 |
| revocation | 13,128 |
| `smt_proof` (256 siblings) | 17,432 |
| `rec_b` | 13,126 |
| `rec_b_inclusion` | 17,214 |
| `rec_b_raw_hex` (max) | 131,090 |
| 64 hops | 944,642 |

**PoC.** `poc_logfraud_64x32of32.py` (log in `logs/`):
```
A narrow-literal 64x32-of-32, Mode 2a (cold)           845664  True  64 valid
B operator-max, Mode 2a (cold)                        1007493  True  64 valid
D operator-max, Mode 2c structured + rec_b_inclusion  1037912  True  64 valid
E operator-max, Mode 2c rec_b_raw_hex 131072 hex      1155876 False  56 valid
G-min operator-max, Mode 3d, required fields only     1052105 False  63 valid
H operator-max, Mode 4 cp_next_raw_hex 131072 hex     1091831 False  61 valid
RESULT: CONFIRMED -- … 4 honest-required operator-max variants exceed 1048576 B (E, G, G-min, H)
```

**Fix.** Either raise the cap to 2,097,152 B and extend the SL-WIRE-001 / Step 1 pre-parse exception to it, or cap the cold `predecessor_chain` in fraud proofs at 56 hops. Restate the "64 × 32-of-32" wording with the measured worst case (1,155,876 B), and correct ADR-035:18/:36.

### B-02 (MEDIUM)

**Anchors.**
- PROFILE-artifact:23: ticket ≤ 1,048,576 B, bundling "`notarizations[0..32]`" and `absent_notary_proofs[]`.
- PROFILE-artifact:27: hardened mode means "100% global-veto coverage across ALL `n` trusted notaries".
- PROFILE-artifact:38: the absent-notary proof is "MANDATORY", including a predecessor chain back to the pinned `log_id`.
- Schema: up to 32 trusted notaries (`:373`) and `quorum_m` ≤ 32 (`:391`).
- SPEC-05:162: TEA needed only beyond 64.

**Scenarios.**
- **T5:** hardened mode, 32 notaries with 2-of-3 policies, each 11 handovers past its pin, no TEA or warm heads. The smallest ticket (1 notarization + 31 absent proofs) exceeds 1 MiB at 11 hops; the maximum that fits is 10 hops. **T6** (1-of-1 policies) fits up to 15 hops. Every larger ticket is a `WIRE_SIZE` refusal.
- **T2:** release + notarization, both 32-of-32, with 64-hop lineages: 1,988,917 B; at most 32 hops fit.
- **T3:** 32 notarizations from 32-of-32 notaries, 0 handovers: 1,633,139 B; at most 20 fit.
- **T1:** a single notarization with a 64×32-of-32 lineage fits at 996,173 B (1,025,117 B with 256-sibling SMT proofs).

**PoC.** `poc_ticket_maxima.py` → `RESULT: CONFIRMED -- ticket configurations over 1048576 B: ['T2', 'T3', 'T5', 'T6']`.

**Fix.** Add a normative whole-ticket hop budget, and require a per-notary TEA in hardened mode whenever notaries × hops would exceed it. Alternatively, raise the ticket cap to 4 MiB with the Tier-2 pre-parse exception and bound `quorum_m` × notarization size.

### B-03 (LOW)

**Anchors and consensus facts.**
- Schema `:13-16` caps `coinbase_branch` at ≤ 1024.
- PROFILE-artifact:97 says it "carries no `CAuxPow::check` 32-step cap and uses the schema profile transport ceiling ≤ 1024".
- PROFILE-artifact:54: contiguous headers; "PoW & `CAuxPow::check` MUST pass on every header".
- nc28.0 limits only the chain branch (`auxpow.cpp:49`). The coinbase branch is folded without any length check (`:61`, `:168-185`); its only bound is block weight. The parent block is never validated, so a fake parent is fine.

**Scenario.**
1. A merge-miner mines the block containing a victim's honest `OP_NAME_UPDATE`, with a fake parent block whose coinbase branch has 1,025 entries.
2. The cost to the miner is about 32.8 KB of block space plus one Namecoin block's proof of work on a non-Bitcoin parent.
3. The block is consensus-valid (132,704 WU) and passes both the nc28.0 check and SealLink's algorithm.
4. Yet every Tier-2 page containing that header gets a Step 8 `WIRE_MEMBER` refusal, so the name is Tier-2-unverifiable for the rest of that registration.

This affects availability only; it cannot cause a false admit. The 1024 cap is not even needed: at the consensus maximum of 31,238 entries, a one-header page is 2,094,161 B, which is under 4 MiB.

**PoC.** `poc_tier2_auxpow_ceilings.py`:
```
[1] 1025-entry coinbase_branch AuxPoW: nc28 check=True (ok); SealLink §3.2 algorithm=True (ok); block stripped=33176 B weight=132704 (<= 4000000) consensus_valid=True
    page with that header: schema errors -> [... 'coinbase_branch' ...] => WIRE_MEMBER (Step 8)
[2] consensus max coinbase_branch: 31238 entries; BlockHeaderProof JSON = 2093652 B; 1-header page = 2094161 B (cap 4194304)
RESULT: CONFIRMED
```

**Fix.** Raise maxItems to the consensus bound (31,238 or 31,250), or document that a miner can force a Tier-1 fallback.

### B-04 (LOW)
- **Anchors.** The schema allows 32 parties, each with a required signing policy of up to 32 keys (`common.schema.json:544`). The cap is 65,536 B. A party's signing policy must equal that party's authoritative policy (SPEC-01:125 item 4).
- **Scenario.** 28 parties + an arbiter, each with 32-key policies and minimal other fields, come to 65,769 B, which is `WIRE_SIZE`. At most 27 fit (16 with maximal name pins). 32 parties need 74,601 B, or 123,529 B with pins.
- **PoC.** `poc_type_sweep.py`, contract rows.
- **Fix.** Raise the cap to 131,072 B, or lower the parties maximum to 16 and document why.

### B-05 (LOW)
- **Anchors.** SPEC-01:122 says "16384 B fits ≤ 24 signers"; SPEC-06:179 says "≤ 24 webauthn-fido2 signers due to ~580–650 B per FIDO2 DeviceSignatureEntry".
- **Scenario.** A minimal payload (454 B) plus 24 `fido2-es256` signers (origin `example.com`, authData 37 B, minimal clientDataJSON 132 B, i.e. 600 B per entry) gives an envelope of 16,614 B, over 16,384. The text's arithmetic omitted the policy block. At most 23 signers fit, and 17 with Chrome's documented `other_keys_can_be_added_here` member.
- **PoC.** `poc_fido2_session_open_24.py` → `RESULT: CONFIRMED -- … = 16614 B vs cap 16384 (max 23 signers; Chrome extra key -> 17)`.
- **Fix.** Restate the limits as 23 and 17, or raise the cap to 32,768 B.

## 4. Notes
- **N-1:** "~823 KB" and "4,179 B" do not appear anywhere in the repository at the tag. The closest measurements are 845,664 B (825.8 KiB, fraud) / 848,280 B (ticket) for literal 64×32-of-32, and exactly 4,179 B for the absolute member-entry schema maximum.
- **N-2:** an operator who commits a malformed record or checkpoint larger than 65,536 B can never be convicted through `cp_next_raw_hex`/`rec_b_raw_hex`. This contradicts the literal "Zero Mode 4 dead zone", but withholding the bytes is equivalent anyway.
- **N-3:** a chained Tier-2 page must repeat its first header, so it holds at least 2 headers. Two consensus-max AuxPoW headers take 4,000,428 B, leaving 193,876 B. A large standard update tx in such a block cannot fit unless the page starts at the update block (PROFILE-artifact:63). Unseeded regtest pages need ≥ 11 headers.
- **N-4:** consensus-valid name transactions can reach 3,999,125 B (7,998,250 hex). Anything over 400 kWU is non-standard and needs a cooperating miner, and such a tx never fits the 2,000,070-hex cap. PROFILE-artifact:50 already mandates a full-node fallback for this case.
- **N-5:** catch-up proofs on all 64 hops (1,119,109 B) are unrealistic because a warm walk stops at the first persisted head. The realistic F1 variant is 1,009,237 B.
- **N-6:** the appointed `seallink-guardian/1` has only 386 B of headroom.

## 5. Files
- `wirelib.py`, `schema_ub.py`
- PoCs: `poc_logfraud_64x32of32.py`, `poc_ticket_maxima.py`, `poc_tier2_auxpow_ceilings.py`, `poc_type_sweep.py`, `poc_fido2_session_open_24.py`
- Checks: `poc_cap_citations.py`, `check_expected_index_equiv.py`, `check_guardian_approvals_headroom.py`, `check_schema_ub.py`
- `run_all_B.sh`, `logs/*.log`, `measurements_*.json`
