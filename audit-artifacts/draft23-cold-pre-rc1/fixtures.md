# Independent vector physical-coherence check

At `945e99c2f0dc4c0b10bc331a743aeabff2cf267f`, the requested spend, index, ordering and timing comparisons produced zero contradictions among the materialized facts. The broader claim that all positive fixtures are physically mineable is false. Five negative cases also contain active-block inconsistencies without declaring the malformed-chain exemption.

## Positive issuance witness cannot be mined

ADR-005 Decision 1 says that all positive conformance fixtures are physically mineable. Trace 01 step 1 expects `ADMIT` and supplies an ordinary P2WPKH input for its confirmed grant issuance at height 749998. Follow `steps[0].invocation.object.payload.proof_path[0].issuance_txid` to `initial_chain_state.txs[c98fad2416b02739861c138b9e167cad9ef944143d553ff410905323d9b29018].inputs[0]`. Its public key hashes to the indicated prevout, and its DER signature carries `SIGHASH_ALL`. The 32-byte scalar `r` is the repeated byte `11`, and the 32-byte scalar `s` is the repeated byte `22`.

For ECDSA verification to succeed, a secp256k1 curve point must have an x-coordinate congruent to `r` modulo the group order `n`. Since `r + n >= p`, only `x = r` can be in the field. The checker computes `pow((r**3 + 7) % p, (p-1)//2, p) == p-1`. Euler's criterion therefore excludes any y-coordinate satisfying the curve equation. This signature fails for every public key and every transaction digest. No missing transaction field can change that result. [SEC 1 §4.1.4](https://www.secg.org/sec1-v2.pdf) and [SEC 2 §2.4.1](https://www.secg.org/sec2-v2.pdf).

The same witness occurs on at least one confirmed, ordinary P2WPKH input in 885 of 887 security snapshots belonging to positive cases, and in the single snapshot belonging to an `UNCERTAIN` case. These are snapshot occurrences and include nested steps. Trace 01 supplies the direct link to a transaction actually required for admission. A second direct example is security case `bnd-inv-now-eq-iat-and-settle-eq-0-admit`, issuance `33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193`.

The vectors exercise witness encoding and prevout binding. Consensus validation of mined transactions belongs to the full node. The result establishes a false statement in the decision record and limits the evidence supplied by these synthetic fixtures. Literal mineability requires consensus-valid transaction evidence. If the intended claim is structural Profile W conformance, ADR-005 can state that directly and identify the live regtest traces as mining evidence.

## Fixture inventory

Counts represent snapshot occurrences. `chain_patch` is applied in runner order using recursive JSON Merge Patch. Each alternate recovery branch remains independent. For multi-step security cases the status column uses the outer case verdict.

| Suite | Non-exempt snapshots examined | Other inputs examined |
| --- | ---: | --- |
| constraints-and-schemas | 0 | 17 deliberately invalid ChainView schema probes, separately reported |
| ledger-scripts-and-opreturn | 0 | Direct ledger primitives |
| refusal-coverage-matrix | 74 | 1 explicit REFUSE exemption |
| security-conformance | 2,538 | 20 explicit REFUSE exemptions |
| trace-01 | 4 | Initial and three patched states |
| trace-02 | 3 | Base and two recovery branch states |
| trace-03 | 3 | Initial, use confirmation, nonce replay |
| trace-04 | 2 | Initial and patched state |
| wire-jcs-and-hashes | 0 | Direct wire and cryptographic primitives |
| **Total** | **2,624** | **21 explicit exemptions, all negative** |

The security snapshots comprise 683 `ADMIT`, 127 `ADMIT_AUTONOMOUS`, 77 `ADMIT_WARD`, 1 `UNCERTAIN` and 1,650 `REFUSE`. The two direct primitive files supply no ChainView. Invalid objects in the direct schema-rejection suite include missing and ill-typed observation fields by construction.

| Comparison on non-exempt fixture data | Observations | Contradictions |
| --- | ---: | ---: |
| Competing confirmed claims per outpoint, including name-history prevouts | 55,087 | 0 |
| Spend hint against confirmed claims / materialized spender inputs | 48,906 / 48,917 | 0 / 0 |
| Name-history prevout against materialized transaction inputs | 3,535 | 0 |
| Explicit input prevout script against indexed output | 48,889 | 0 |
| Vout script consistency across indexed, name and OP_RETURN observations | 81,467 | 0 |
| Duplicate explicit OP_RETURN indices / duplicate confirmed inputs | 7 / 48,469 | 0 / 0 |
| Confirmed parent and spender height | 55,061 | 0 |
| Referenced known parent flagged as mempool | 54,668 | 0 |
| Active block entries above tip / duplicate active heights in snapshot | 38,582 / 2,624 | 0 / 0 |
| Self-funded NAME_NEW and FIRSTUPDATE trailing scripts | 8,989 | 0 |
| Bare OP_RETURN aliases without an agreeing explicit or indexed output | 334 | 0 |
| Contract or framework seal MTP against matching assent issue time | 215 | 0 |
| Initial observation bracket / explicit rebracket tip | 2,624 / 11 | 0 / 0 |
| Multiple MTPs for one active height / decreasing MTP across observed heights | 37,047 / 34,423 | 0 / 0 |

The audit joined hash-addressed contract objects to assents before comparing times and compared independently observed inputs and output scripts where present. These denominators exclude unavailable counterparts. Across the fixtures, 223 self-funding declarations in refusals lack materialized input lists. For 26 hints a spender or its input list was absent, including six hints in admitted snapshots. In 115 contract-assent observations there was a matching contract but no seal MTP, and in 26 there was no matching target contract in the same examined input scope. Five OP_RETURN descriptors omitted the optional position. Each is an evidentiary limit on the respective comparison.

## Negative active-block metadata

`SPEC-02 §2.2` and `RUNNERS.md §2.3` require confirmed transactions to belong to their stated active block. The following records deliberately exercise violations, declare no `allow_malformed_chain`, and expect the indicated refusal. The checker finds three name-record and three transaction-record discrepancies across five cases. All occur outside the admitted population.

| Case in security-conformance.json | Observed inconsistency | Expected refusal |
| --- | --- | --- |
| d19-mc2-name-orphan-update-block | Name update at 750000 refers to an absent block | NAME_HISTORY_UNAVAILABLE |
| d19-mc3-v13-tx13-height-mismatch-rejected | A name-history entry names a confirmed 0x13 at 749500, but the corresponding materialized transaction omits confirmation height and hash | ORIGIN_STATUS_INCOMPLETE |
| d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse | Status-seal spender at 749900 refers to an absent block | ORIGIN_STATUS_INCOMPLETE |
| d21-fix28-orig-b1-missing-block-hash-refuse | Name entry and its transaction at 749005 refer to an absent block | ORIGIN_STATUS_INCOMPLETE |
| d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse | Name entry at 749015 refers to an absent block | ORIGIN_STATUS_INCOMPLETE |

An explicit malformed-chain flag or a narrower definition of which incomplete-observation negatives require it would reconcile the fixture metadata with the physical-coherence claim while retaining the refusal tests.

## Reproduction

From the pinned repository root run `python3 audit-artifacts/draft23-cold-pre-rc1/check_fixtures.py`. It reads all nine vector documents, emits the inventory, counts and concrete discrepancies, and returns status 1 on this revision. Diagnostics prefixed `schema_probe/` belong to the direct schema-rejection suite and do not alone produce the nonzero status. The checker uses the Python standard library and does not import the reference implementation.
