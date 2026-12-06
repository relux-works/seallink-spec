# Portable ChainView physical consistency

**Qualification failed.** An expected ADMIT at `vectors/security-conformance.json:1721` violates the release's explicit contract funding rule. Non-exempt negative cases also assert incompatible UTXO and name-history facts. These observations concern conformance fixtures and the scope claimed by `vectors/RUNNERS.md:122`. They do not establish an implementation security failure.

## Method and population

From the root of commit `20750efe02d677e7ec7922bb781577bebe9f4c81`, run

```sh
python3 -P -s audit-artifacts/draft22-cold-pre-rc1/check_chainviews.py > /tmp/d22-chainviews.json
cmp /tmp/d22-chainviews.json audit-artifacts/draft22-cold-pre-rc1/chainviews.json
```

The script uses only the Python standard library. It reads the nine portable vector JSON files and compares explicit facts within each view independently, without importing or invoking reference tools. It emits a measurement report and returns success after producing it. A successful process exit establishes completion of the measurement. The `differences` member records the actual mismatches. Paths after case IDs use zero-based JSON list indexes.

The 2,543 snapshots comprise 75 matrix cases, 2,196 top-level security case views, 260 additional nested security step views, and 12 trace views (six supplied states and six states reconstructed with RFC 7396). The 17 deliberately invalid ABI objects in the schema suite form a separate population. The 49,400 transaction appearances include repeated fixture data. Counts below are comparisons or observations within snapshots. They do not count unique on-chain transactions.

## Results

| Invariant or observation | Population | Result outside declared negative opt-outs |
|---|---:|---|
| Competing confirmed spends, transaction inputs alone | 36,109 observed outpoints | 0 |
| Competing confirmed spends after including authoritative name update `prev_input` records | 42,063 observed outpoints | 7, each in a distinct negative case with both spenders on the snapshot's active chain |
| Explicit `spent_by_txid` occurs among its materialized spender's inputs | 36,122 checkable pointers | 25 contradictions. Another 22 of the 36,144 pointers lack visible spender inputs |
| Explicit `spent_by_txid` agrees with the confirmed spender set, including name history | 36,084 comparisons | 3 contradictions |
| Indexed name vout reused by an identified OP_RETURN | 18,268 name-update records | 0 collisions at explicitly identified vouts |
| Parent confirmed height ≤ spender confirmed height | 36,489 known transaction-input pairs and 9,342 name-prevout pairs | 1 transaction inversion and 1 name inversion |
| Active block-map heights ≤ tip height | 32,607 block entries | 0 |
| Self-funded NAME_FIRSTUPDATE spent NAME_NEW with matching trailing script | 8,906 assertions | 2,927 match. 76 contain fully disclosed input scripts with **no NAME_NEW**. The other 5,903 lack sufficient prevout evidence for this comparison |
| Bare transaction `opreturn_hex` missing indexed output 0 | 2 legacy transaction fields | 0. The indexed value is zero in both. The indexed script and deprecated text differ in both. The ABI gives the indexed script precedence |
| Contract/framework funding MTP ≤ matching assent `issued_at` | 199 materialized comparisons, using SHA-256 of the contract's canonical JSON and exact assent `target_id` | 2 violations, including 1 ADMIT. Another 113 matches lack the funding transaction and 26 assents lack a matching contract in the presented context |
| Bracket endpoint agrees with snapshot tip | 5,086 bracket endpoint checks and 14 optional rebracket-tip checks | 4 stale start/end observations in 3 cases, plus 4 mismatching rebracket tips. All are deliberate `CHAIN_OBSERVATION_VOID` negatives. None is incidental to a positive scenario |

**Opt-outs.** All ten `allow_malformed_chain: true` cases were measured. Nine have a top-level REFUSE. These include 86 conflicting transaction-input outpoints, two parent/child height inversions, and one height above tip. The tenth case, `d19-mc3-v13-u13-version2-rejected` at `security-conformance.json:2022`, expects `ADMIT_AUTONOMOUS` after rejection of a candidate update. The case outcome conflicts with a literal negative-case-only opt-out policy. The result JSON lists every case, flag and measured difference. Matrix cases use the refusal code as their identifier.

## Evidence for the freeze decision

1. **Positive assent fixture.** `d18-dec7b-historical-assent-within-block-time-slack-admit` targets contract `5507c40d52ae035d52597a17e9988543312fa8452f7a85f90c71392be0bf4559`. Its seal transaction `5966309e91af3822806aa8fa4d01d42d746ba0b53f9fc99ed340b2a0b8a820d5` is active at height 749000 with MTP 1795218989. The signed assent carries `issued_at = 1795217200`, 1,789 seconds earlier than that funding MTP. The assent anchor is active at height 749990 with MTP 1795219975. Funding therefore precedes the on-chain assent anchor in block order. The fixture separately supplies `anchor_time = 1795210000`. Its `issued_at == anchor_time + 7200` correctly exercises the freshness comparison in SPEC-05 §2.2. RUNNERS §2.3 independently requires funding MTP ≤ signed issuance time. The over-slack negative sibling at line 1722 violates the same fixture rule by 1,779 seconds.
2. **Competing confirmed name spends.** In `branch-ward-duplicate-guardian-registration` (line 127), `id/parent-a` and `id/parent-b` both claim outpoint `22b81e6f5cbfeb60c458c79c70d0bd122263c451ec3f783669880b1237cbebb0:0`. Distinct spenders `44d42334…` and `a7e93dca…` are present at active heights 748600 and 749000. RUNNERS §2.3 makes name history authoritative even when a full transaction record is absent. Limiting comparison to the transaction input arrays misses all seven non-exempt conflicts.
3. **Reverse spend, height and registration provenance.** In `d10-l1-federation-ward-missing-origin-bundle-refuse` (line 737), output `959f7ad1…:0` names `7b12820d…` as spender, whose only input is `881c962f…:0`. In `d19-mc6-term-0x08-seal-tx-bad-witness-w-refuse` (line 2274), a confirmed transaction at 749000 spends a parent at 749400. In `d11-0x13-delay-window-exact-minus1-refuse` (line 749), the declared self-funded first update has one input. Both the indexed prevout and the inline prevout report the ordinary P2WPKH script `0014339643d337f9ead7b2cd3a9ea6c0030cfd2ea2c3`. The NAME_NEW prefix required by SPEC-02 §3.3 is absent.
4. **Additional MTP consistency.** SPEC-02 §2.2 requires a single BIP-113 MTP per active block and nondecreasing MTP across heights. Across 2,543 observations with at least one active MTP, 187 snapshots assign multiple MTPs to the same height, and 199 have a decrease between two successive observed heights. The groups overlap. Each affected view belongs to a REFUSE case or a REFUSE substep within a sequence with an overall ADMIT. For example, `branch-fw-contract-not-presented` at line 152 assigns 1795218980 and 1795219995 at height 749000. The result JSON includes the first discrepant height or adjacent-height pair for each affected view.

A corrected corpus can preserve the intended slack, refusal, and recovery boundary tests while bringing their prerequisite facts into agreement. Malformed-observation test cases need an explicit exception policy with enough precision to distinguish the targeted defect from unrelated impossible facts.
