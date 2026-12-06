# Independent reader and fixture review

The scoped review used the released Markdown, schemas, registries, nine JSON suites, and the RFC incorporated by SPEC-05. It did not read the reference implementation, earlier audits, independent verifier code, or an observed NDJSON stream. All commands below run from the repository root on the pinned commit.

## Normative findings

| Severity | Location | Observation and consequence |
| --- | --- | --- |
| BLOCKER | SPEC-05 §6, line 195(v) | The two initializer branches in the normative consistency-proof algorithm are reversed. The literal draft refuses **all four published valid strict-growth proofs**. RFC 9162 §2.1.4.2 and the shipped vectors agree on the opposite choice. Correct the initializer before freezing and requalify the changed normative digest. |
| MEDIUM | RUNNERS §4 tables, lines 208–256 | For each runner, the union of inputs across both suites is exact. Twelve rows labeled “Both” show **66 unqualified optional Matrix/field pairs** that the closed Matrix schema rejects. For example, Security accepts `origin_status.at_height`, while Matrix closes the same input shape without that property. Distinguish suite-specific options in the tables. No current case uses an out-of-schema top-level input. |
| MEDIUM | RUNNERS §2.0 line 79 vs. runner-contract `ExecutorCfg.properties.actions` | The runner contract explicitly assigns the same default to `actions: null` and omission. The closed schema accepts an array when the field is present. A loader cannot both pass schema validation and apply the stated null behavior. Specify omission only or admit null in the schema. |
| LOW | RUNNERS §2.2 line 91 vs. runner-contract `ExternalWitness` | The purported verbatim nested snapshot shows six allowed fields and marks only three as optional. Its schema allows eight fields (also `witness_pos` and `witness_commitment`) and has no `required` array. The 19 direct and four nested non-null witnesses in the security suite use the six prose names in aggregate. Clarify the required subset and alias precedence or remove unused fields. |
| LOW | RUNNERS §5.1 lines 269, 275 and 287 | The 15 consistency fixtures live at top-level `rfc9162_consistency_proofs`. The contract also lists them under the composite `artifact_and_log_primitives` prefix. That member does not exist. Deleting the nested bullet preserves the 3,148 intended IDs. |

### Consistency-proof result

Both computations used identical folding and the SealLink tagged internal-node hash. With a power-of-two old tree size, the RFC begins with the trusted old root and folds every supplied node. With a non-power-of-two size, it begins with the first supplied node and folds the rest. The draft gives the reverse instructions. This affects a legitimate checkpoint advance and all consumers of the shared proof algorithm. [RFC 9162 §2.1.4.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4.2)

```sh
python3 audit-artifacts/draft22-cold-pre-rc1/consistency_goldens.py
```

| Initializer | Matches among 15 released fixture expectations | Mismatching valid old→new sizes |
| --- | ---: | --- |
| RFC 9162, with SealLink's tagged node hash | 15 | None |
| Literal SPEC-05 line 195(v) | 11 | 2→5, 3→5, 5→7, 6→9 |

## Complete expected result projection

```sh
python3 audit-artifacts/draft22-cold-pre-rc1/expected_rows.py --output /tmp/reader-expected.ndjson
python3 audit-artifacts/draft22-cold-pre-rc1/reader_contracts.py
```

The first command derives IDs, ordering, verdicts and refusal codes from the nine data files and RUNNERS §§5–7. It assumes every expected assertion succeeds when emitting the `ok` field. Its output independently predicts every byte of a fully successful run. It cannot attest that an implementation executed the signatures, semantic checks, side effects or state transitions.

| Suite | Expected rows |
| --- | ---: |
| constraints-and-schemas | 68 |
| ledger-scripts-and-opreturn | 100 |
| refusal-coverage-matrix | 90 |
| security-conformance | 2,715 |
| trace-01 / 02 / 03 / 04 | 4 / 8 / 9 / 4 |
| wire-jcs-and-hashes | 150 |
| **Total** | **3,148** |

SHA-256 of the derived UTF-8 LF-delimited stream was `d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc`. Each (suite, ID) was unique. Exactly the five sorted `owner_command_*` dictionary members emitted device rows. The three sorted `entry_*` members emitted log-digest rows, skipping `input_content_addr`. The projected stream contains one `claim_obj_golden#0`. Its canonical claim hashes independently to `3440aa0cf000df8e5962b7096b5646513567d7275dd7ee2036a95f7d45519a88`.

## Shape and entrypoint checks

- All 43 Security and 15 Matrix dispatch schemas and all actual runner names were enumerated. After suite-qualified exceptions are applied, §4 has zero missing or extra **required** keys. The 2,805 cases have zero top-level input keys forbidden for their actual runner and zero omissions of schema-required keys. The per-suite optional discrepancies above survive union-only comparisons.
- `JournalSeed` is closed over 27 members. Full and shorthand initial entries have 12 identical kind-discriminated body schemas after relative references are resolved. All 12 full entry variants require a positive position. Header position itself is an unsigned integer, so an empty genuine journal can begin at zero. `branch-continuity-pos-gap` instead specifies position 5 with zero entries and expects `JOURNAL_LOST`.
- The closed `ChainViewSnapshot` has 25 properties, 17 required. The direct suite supplies 17 schema-negative examples expecting `CHAIN_UNHEALTHY`. RUNNERS §2.3 specifies indexed outputs, witness provenance, manifest precedence, registration isolation and active-chain lookup. Physical data coherence is assessed separately; field enumeration alone does not prove it.
- All 22 `LogCtx` fields and 19 `ExecutorCfg` fields are named in §2.2. The schema caps predecessor chains at 64, groups the three reorg checkpoint fields and adds a one-way dependency from the reorg consistency proof. `ExecutorCfg.trusted_epoch_anchor` references the same `TrustedEpochAnchor` type that SPEC-05 §6 describes as local policy.
- The pinned trace-02 step 5 and 7 objects both specify `ADMIT_WARD`. SHA-256 over the canonical B1 and B3 binding objects matches each branch's expected active ID. Both expected recovery seal coordinates exist in confirmed transactions in their respective branch snapshot.
- RUNNERS line 165 and SPEC-03 line 193 agree on the paired statement, issuer pin, host, kind, statement ID, config digest and optional raw bytes for `policy-apply`. Six published cases cover successful pairing, absence, wrong issuer, wrong host and mismatched content/digest. The command consumes the nonce after authentication.
- The 13 `d22-fix19-cons-site*` Security cases cover all five proof-carriage sites. Three acceptance cases cover `LogCtx`, predecessor and a ticket with all three downstream sites. Each site also has missing and forged proof refusals. The ordinary refusal is `CHAIN_FRAME_INVALID` for the first two and `TICKET_PROOF_INVALID` in the three ticket positions. These fixtures improve coverage while leaving the contradictory prose initializer observable.
- CONFORMANCE §4.1's 11 payload keys equal the implementation fields excluding signature/principal, combined with manifest fields excluding the implementations array and per-suite map. The independently serialized golden plus one LF hashes to `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`. Stock `ssh-keygen -Y verify` verified its published signature for `example-go@test.invalid` in namespace `seallink-rc-attestation-v1`, key fingerprint `SHA256:IWZiVf0dwnkNzlgDcWWGEN2jI3ftwvqJrnRuqarAHV0`.

The corpus uniquely determines the **expected output stream** from its data and a consistent reading of its emission rules. Full behavioral clean-room implementability from literally following the published normative instructions fails the consistency-proof check above. Independent implementation attestations require independent execution.

## Independent Draft 2020-12 schema execution

The following command used the qualification environment's hash-pinned `jsonschema 4.23.0` and `referencing 0.35.1`. It registers all 17 released schemas with their own IDs and resolves references locally.

```sh
python3 -P -s audit-artifacts/draft22-cold-pre-rc1/schema_shapes.py
```

| Input | Observed validation |
| --- | --- |
| All 17 direct negative ChainViews, plus two unchanged runner snapshots as controls | 17 rejected, both controls accepted |
| `origin_status.at_height` added to a valid Security case / Matrix case | Security accepted, Matrix rejected by `additionalProperties` |
| `ExecutorCfg.actions` omitted / empty array / null | Accepted / accepted / rejected by `type` |
| Empty `ExternalWitness` / only `witness_pos` and `witness_commitment` | Both accepted |
| Extra `LogCtx` property / isolated reorg proof | Rejected by `additionalProperties` / `dependentRequired` |
| Full first JournalEntry / corresponding two-member shorthand inside a seed | Both accepted. Both rejected an extra body property. The full entry with position zero was rejected. |
| Published `TrustedEpochAnchor` placed in `ExecutorCfg.trusted_epoch_anchor` | Accepted |
