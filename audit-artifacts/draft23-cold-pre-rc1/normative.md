# Normative corpus and clean-room evidence

## What the corpus establishes

A reader using the pinned files can determine the expected byte stream for all nine suites and derive all four attestation values. The three manifest hashes were computed from raw or narrowly normalized UTF-8. The fourth value is the checksum recorded for the captured trace. Reading the trace body to verify that checksum independently is a separate operation outside the blind allowlist.

| Input | SHA-256 |
| --- | --- |
| 41 files, raw | `67e4bef9865f57d67b89286a7a73b0cbd8707918f4384c7bd18c8cddd9d059b5` |
| 41 files, normalized | `ccd82c0ef3f98c925def132bd77fec36fb0ef0337f4761722d0d2ddef390db7b` |
| Nine executable vector files, raw | `602c1d5cc4a9cf18ec75a6ecd0231def00f7bdad0f7d2a217cd90aa36f656e5d` |
| `observed-traces.json` entry in `SHA256SUMS` | `2d301e2d5db537a6ab316165929ebaf8e62ccb698825991c82721efe2a5311c4` |
| Expected canonical NDJSON | `214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2` |

The two-entry example in `CONFORMANCE.md` §4.1 produces `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. The normalized schema example contains ordinary double quotes and a terminating LF. Its digest is `667bcef1c970fd639de40546bf12eea68470b17cf239604f4b6661f4b717d8a0`. Stock OpenSSH accepted the worked SSHSIG example against the published principal and namespace using the LF-terminated 11-field payload with SHA-256 `4dda6b712715e737680d9a0ecb08c3ac8eea88f7554ec05796adad97d817c3b6`.

The independent expectation generator projected cases, trace steps, IDs, verdicts, refusal codes and stable ordering from the fixtures and `RUNNERS.md` §§5–7. Its counts in canonical suite order were 68, 100, 90, 2,813, 4, 8, 9, 4 and 165, totaling **3,261**. Equality with a separately executed reference stream establishes that every row reports the fixture's declared outcome. The JSON generator assigns the expected value of `ok` for a conforming run. Only executing the cryptography, state transitions, and side-effect assertions can establish implementation conformance.

`SPEC-00` §5.1(5) and `CONFORMANCE.md` §4 agree on RC-to-final label-only normalization, fresh final-tagged implementer signatures, and requalification after any substantive normative change. `OPEN-QUESTIONS.md` line 21 describes the same RC1 gate, reader inputs and two-node trace requirement. The 41-file reader corpus plus fixtures gives no proof that two independent implementations executed successfully. That evidence belongs to the signed release gate.

The heading in the actual RUNNERS.md bytes ends in a parenthesized tag enclosed in literal backticks. CONFORMANCE.md line 88 elides those two backticks when it describes the line-1 replacement. Replacing the tag inside the existing delimiters reproduces the normalized digest above. The two-file mini-golden has no runner-title example.

## Evidence from the executable contracts

| Check | Observation |
| --- | --- |
| Matrix runner ABI | All 15 branches, 229 input keys counted across branches. Required and allowed sets match §4 and all 90 fixture inputs. |
| Security runner ABI | All 43 branches, 567 input keys counted across branches. Required and allowed sets match §4 and all 2,813 fixture inputs. |
| Named closed types | `JournalSeed` has 27 properties, `ChainViewSnapshot` 25, `LogCtx` 22, and `NameHistoryCursor` 11. All four reject extra properties. The cursor requires boolean `custody_broken`. `PROFILE-artifact-v1` lines 67–70 initializes, carries, verifies and enforces this monotonic value. |
| RFC 9162 consistency | An independent §2.1.4.2 fold using the SealLink tagged node hash agreed on 16/16 fixtures. `SPEC-05` line 195(v) initializes both accumulators from the old root for a power of two and consumes proof element zero to initialize the non-power-of-two case. |
| Signature negatives | Six `*-tampered-sig` cases each have a corresponding positive with identical payload, policy, key sequence and wrapper inputs. Exactly one signature differs in each pair. Verification using coincurve 21.0.0 and cryptography 46.0.3 accepted every positive equation and rejected the changed signature in all six pairs. Coverage includes BIP-340, Ed25519, P-256, SSH-Ed25519, FIDO2-ES256 and FIDO2-EdDSA. |
| Challenge isolation | In `clientdata-wrong-challenge-refuse`, OpenSSL verified the authenticator signature over the supplied client bytes and the RP hash matched. The signed challenge starts `910prBbS` and the expected digest encodes to `pbbseL9R`. A signature-only checker would miss this case. |

## Qualification findings

**Custody-break cutoff precedence requires a normative decision.** In `SPEC-02` lines 266–268, the known-action decoder validates `reg_h <= h_c <= frame_height` and assigns `CHAIN_FRAME_INVALID` to a violation on a live lookup or a historical lookup at or after the frame. `PROFILE-artifact-v1` line 71 assigns `TICKET_PROOF_INVALID` to the same range defect on every Tier-2 page. In contrast, `SPEC-02` line 153 and `SPEC-05` line 105 call *any* subsequent `0x0b` with `h_c < h_seg` strictly inert and prohibit `CHAIN_FRAME_INVALID`. The overlap requires an owner-authored self-update **after** a custody-breaking transfer, with `h_c < reg_h <= h_seg < frame_height`. An earlier historical lookup is protected by line 266. A frame on the ownership transfer itself is inert under the separate authorship rule.

Reading “frame” as an already validated frame yields a coherent validation-first interpretation. The unconditional inertness wording also admits a reader who tests the segment cutoff first. Specify which outcome applies at the overlap in both tiers and add positive and negative boundary fixtures. The existing Tier-2 below-registration case uses `custody_broken=false`. The draft.23 credential case registers at 748000, breaks custody at 749600, and checks cutoffs 749000 and 749650, both after registration. Neither settles the overlap. This is a specification-level finding. This review did not submit a crafted chain to a verifier.

**Two documented fresh-journal constants disagree with their formulas.** `RUNNERS.md` §2.0, lines 70–71, gives the prefixes `75d8b218` and `022d29a1`. SHA-256 of the specified UTF-8 bytes actually gives the following values.

| Runner | Seed string | Computed journal ID |
| --- | --- | --- |
| `auth_upgrade` | `au-j` | `5cf112c069b3fced97f6aab20af5910dde422a0655a4280859966b66c99c13be` |
| `session_lifecycle` | `sl-j` | `f7ae9a835067740671feabe7b96f8cff0c0be3ebc696cb6ef1ba6f5d950bbcf2` |

The journal ID feeds the initial commitment. Three session-lifecycle cases omit their journal and zero auth-upgrade cases omit theirs. The three cases do not assert either full ID. Publishing the full calculated constants would remove the discrepancy.

**One runner field lacks a dispatch rule.** The `raw_wire` schema allows both `max_bytes_override` and `max_wire_bytes` in the same case. `RUNNERS.md` line 194 lists both but defines the effect of only `max_wire_bytes` for decoded objects. The schema types both and defines no mutual exclusion or precedence. All 175 current `raw_wire` cases omit `max_bytes_override`. Specify the meaning of the second limit or remove it from the runner ABI if unused. This finding affects future schema-legal inputs.

**The signature section inventory names nonexistent keys.** `RUNNERS.md` §5.1 line 277 places `*_bad_sig` negatives under `device_signature_algorithms`. That dictionary contains five positive members and a rule annotation. The six equation negatives are under `three_hashes_and_signatureset.negative_signaturesets` and emit `negative_signaturesets#…` rows. The published fixture arrays and §7 ordering suffice to recover the expected stream.

## Reproduction

Run from the target checkout with Python 3.10+, OpenSSL 3+ and OpenSSH supporting SSHSIG.

```sh
d=audit-artifacts/draft23-cold-pre-rc1
uv run --isolated --with coincurve==21.0.0 --with cryptography==46.0.3 python "$d/normative_checks.py" --verify-signatures
python3 "$d/expected_rows.py" > /tmp/d23-expected.ndjson
wc -l /tmp/d23-expected.ndjson
shasum -a 256 /tmp/d23-expected.ndjson
```

The script also runs with system Python and no Python packages when the optional `--verify-signatures` argument is omitted.
