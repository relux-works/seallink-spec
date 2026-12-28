# Bounded verification and indexed replay

This is non-normative verification evidence for [ADR-039 §5](../../decisions/ADR-039-lean-core-pqc-first-and-controller-continuity.md). TLC checks safety within the finite domains below. A second check sends published requests through the Python implementation and compares their projections with independently calculated transitions. Neither establishes unbounded equivalence, cryptographic soundness, liveness, or acceptance by a consumer.

## Reproduce

Use JDK 21 on `PATH`, Python 3.11 or 3.12 and an isolated checkout with absolute scratch home, cache and temporary directories. Model checking uses only the standard library and Java. The Python verifier uses the existing [hash-pinned dependencies](../../tools/requirements-ci.txt).

```sh
python3 -I tools/verify_tla.py
SEALLINK_PQC_BACKEND=python python3 -I tools/verify_tla_replay.py
```

Both commands accept `--tla2tools-jar /absolute/path/to/tla2tools.jar` for fully offline use. They check the same SHA-256 before starting TLC, whether they read a local file or download the [official 1.8.0 jar](https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar).

```text
660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8
```

This pin identifies [upstream asset 949717512](https://api.github.com/repos/tlaplus/tlaplus/releases/assets/949717512), built from revision [52a6ba2d](https://github.com/tlaplus/tlaplus/commit/52a6ba2d8259ab43c365cc525d4f36e4da2986c9) and published on 27 December 2026 (4,515,185 bytes). The release URL is mutable. CI saves the verified jar as an artifact named `tla2tools-sha256-<digest>`. Retain the extracted file under `sha256/<digest>/tla2tools.jar` in release storage before CI retention expires. If the URL changes again, use the archived file with `--tla2tools-jar`. Both input paths reject any other digest. A change to the trusted bytes requires a new review.

To compare the two signature backends, set `SEALLINK_OPENSSL_LIBCRYPTO` to the absolute path of the OpenSSL 3.5.5 shared library. Run both commands with the same JDK. The projection hashes and the reported checks must agree.

```sh
SEALLINK_PQC_BACKEND=python python3 -I tools/verify_tla_replay.py --tla2tools-jar "$JAR" > "$TMPDIR/python.txt"
SEALLINK_PQC_BACKEND=openssl python3 -I tools/verify_tla_replay.py --tla2tools-jar "$JAR" > "$TMPDIR/openssl.txt"
cmp "$TMPDIR/python.txt" "$TMPDIR/openssl.txt"
```

The runners operate in temporary directories, write summaries to stdout and return nonzero on failure. They never regenerate the input vectors. The [model driver](../../tools/verify_tla.py) uses one-worker breadth-first search, seed 1 and fingerprint polynomial 0. The transition count is generated states minus initial states, including revisits and the final self-loops. Each config lists its required event labels in `COVER` comments. The driver reads the state dump, checks every depth and guard, and requires witnesses for specific outcomes on both sides of key boundaries.

## Explored bounds

| Model and configuration | Max steps | Initial | Distinct states | Transitions | Guards |
| --- | ---: | ---: | ---: | ---: | ---: |
| [ControllerContinuity](ControllerContinuity.tla) · [cfg](ControllerContinuity.cfg) | 4 | 1 | 3,269 | 13,825 | 28 |
| [FencedJournal](FencedJournal.tla) · [cfg](FencedJournal.cfg) | 10 | 7 | 1,401 | 5,206 | 54 |
| [LogHandover](LogHandover.tla) · [cfg](LogHandover.cfg) | 3 | 24 | 5,070 | 18,672 | 33 |
| [GrantAffiliation](GrantAffiliation.tla) · [cfg](GrantAffiliation.cfg) | 4 | 4 | 5,537 | 24,780 | 39 |

- **Controller** — [SPEC-03 §§9–12](../../spec/SPEC-03-identity-and-custody.md). One registration, two alternating adjacent script values, a fixed actor, distinct operational and recovery policies, scoped release and manifest policies. Genesis leaves three opportunities for Rows 2–10, including 7a and 7b. The release cutoff is 102, confirmation is 120 and issuance is 101 or 105. The 115 and 125 horizons test the same retained policy. Reuse suspends reliance. A rolling spend can restore it. Omitting a manifest retains its watermark.
- **Journal** — [SPEC-06 §§6, 11, 13–14](../../spec/SPEC-06-grants-and-delegation.md) and [SPEC-07 §8](../../spec/SPEC-07-services-and-portability.md). An injective sequence represents a hash-chain commitment. Separate bounded searches cover the 1-entry WAL with two write tokens (4 steps), refusal decisions (2), session time and nonce checks (5), one three-unit hold in each of the own, row and session lanes across two buckets (7 each), and two stores with one outstanding invocation, one signed fence and up to one source crash (10). The ledger prefix survives restart. The losing publisher cannot release its privately retained bytes.
- **Logs** — [SPEC-05 §§12–15](../../spec/SPEC-05-contracts-and-credentials.md) and [SPEC-02 §10](../../spec/SPEC-02-ledger-and-names.md). Four lanes run with six packet permutations. The packet lane checks one observation and up to three passes to a fixed point. The other lanes take up to three decisions. History starts at sequence 1 with two entries and no preceding leaves. It can add batches of zero or two, or hand over once. Two independent freeze IDs carry cutoff and confirmation pairs (105, 108) and (104, 109). A repeated publication can improve the first ID. Checks at 104 and 107 distinguish the two IDs across horizons 107, 108, 109 and 110. Seal attribution and reversible status remain separate.
- **Grants** — [SPEC-03 §13](../../spec/SPEC-03-identity-and-custody.md), [SPEC-06 §§3, 9, 12–13](../../spec/SPEC-06-grants-and-delegation.md) and [SPEC-02 §6.2](../../spec/SPEC-02-ledger-and-names.md). Four lanes cover parent and child enrollment, two pool rows with distinct stop coins, six single-use observations with retry and depth boundaries, and management between a subject and two managers. Role sets intersect. A management link never creates an execution grant. An authenticated close survives loss of membership.

Each lane is a separate finite abstraction. The model does not enumerate every product of independent lanes. The concrete traces exercise interactions, including parent revocation with an outstanding reservation, a source crash before activation and two quota rows with the same resource.

## Guard counterexamples

Each of the 21 negative runs changes only the `Fault` selector in a temporary config. The unchanged invariants must fail with TLC exit 12 and a counterexample trace. A syntax error, an unreachable mutant, a timeout, a tool failure or an unexpected invariant fails the command.

| Model | Removed or weakened guard | Required invariant |
| --- | --- | --- |
| Controller | `RecoverEarly` | `RecoveryRequiresControlBreak` |
| Controller | `RetireHot`, `ReplaceCold` | `RecoveryPolicyProtected` |
| Controller | `ForgetBreak` | `ProofGapPreservesClosures` |
| Journal | `ExtendExpired` | `SessionExtensionStrictTime` |
| Journal | `CreditTwice` | `ReserveBeforeEffectAndConservation` |
| Journal | `PublishLostCAS` | `MigrationFenceAndDualStoreSafety` |
| Journal | `SkipModule` | `ModuleGateAppendOnly` |
| Journal | `LeakProvisional` | `AuthorizedRefusalDeltaOnly` |
| Journal | `LoseFence` | `SignedFenceRecoverable` |
| Journal | `AcceptConflict` | `ActivationRetrySemantics` |
| Logs | `MixFreezes`, `FirstMatch`, `FirstPublication` | `IndependentFreezeIDsAndLineageScope` |
| Logs | `MaskVeto` | `IndependentVetoNoMasking` |
| Logs | `FirstPacket` | `CrossPacketOrderInvariance` |
| Logs | `IgnoreActRevocation` | `ActRevocationEnforced` |
| Grants | `Reenroll` | `AffiliationNonRevival` |
| Grants | `OneSided` | `BilateralAffiliationRequired` |
| Grants | `ManagerUnion` | `ManagedByIntersectionOnly` |
| Grants | `TerminalSpent` | `TerminalSingleUseReplay` |

The driver checks the complete shortest counterexamples for five transition faults. A proof gap must preserve a prior release break at step 3. A source crash after the winning CAS must retain the signed fence at step 5. After the destination activates, a conflicting repeat must fail at step 7. An identical retry succeeds with the same two unchanged stores. An isolated act revocation must affect the verdict at step 1. A terminal single-use retry must yield `INVOKE_REPLAY` at step 3.

These are assertions on the explored `Next` transitions. Indexed replay exercises the separate `Predict` operators. A change confined to the exploration transitions can leave the indexed results unchanged.

## Indexed Python replay

[The replay driver](../../tools/verify_tla_replay.py) expands existing content-addressed requests and calls the actual verifier, journal and recovery APIs. It fixes the input schedule separately from the measured results. The [harness template](Replay.tla.in) produces one temporary `_Trace.tla` and `_Trace.cfg` per model. Each model's `Predict` operator takes only the prior predicted prefix and input facts. The observed verdict, refusal code, writes and post-state are never arguments to `Predict`.

| Projection | Source suites | Histories | Calls |
| --- | --- | ---: | ---: |
| ControllerContinuity | 13 | 24 | 28 |
| FencedJournal | 14, 15 | 36 | 133 |
| LogHandover | 16 | 24 | 91 |
| GrantAffiliation | 14, 15 | 40 | 79 |
| Total | 13–16 | 124 | 331 |

A call binds the index, history, local step, canonical input digest, operation, time or horizon, pre-state, verdict, exact refusal code, ordered write projections, WAL lag, witness state, effect count and post-state. The projection treats signature and Merkle checks as boundary predicates. Python recomputes the concrete chain commitments and original account balances. TLC compares the projected prefix and the typed write fields derived by its transition rules. The controller suite uses its existing witness side partition and writes no legacy journal entries. The effect counter measures grants of a new effect at the reserve or protected-use boundary. The harness sends no external effect.

The config checks `INIT TraceInit` and `NEXT TraceNext` directly. While `idx < N`, the only transition consumes the next scheduled call and increments the index. Idle transitions exist only at `idx = N`. A successful dump must contain exactly the sequence 0 through N. Each history starts fresh except for a supplied recovery prefix. Within a history, the two migration stores, held amounts and durable evidence survive reopen.

A separate exhaustive pass over the **published Suite 16 cases** checks all 470 call results and concrete journal deltas. Of the 304 refusals, 66 persist 73 authenticated entries (43 log freezes, 17 controller closures, 12 item withdrawals and one compromised log). None persists a provisional head. The 91 indexed log calls are a selected subset of these 470 calls.

The negative replay controls specify the expected history, step and divergence. The wrong-code control changes only `CHAIN_FRAME_INVALID` to `SEAL_UNAVAILABLE` at `C2-upgrade/mismatch`. The observed store and witness are identical on both sides. The truncation control removes the accepted heartbeat at the end of `B1-batch-2-to-0`, leaving the original terminal index required. The driver prints the precise failing index and reason for each control.

### Negative replay controls

Both indices are zero-based. A model index counts calls from the start of its projection. The step within a named history is stable when another history is added. The first 13 controls must violate `TraceMatches` at the named field. The truncation control must violate `CompletePrefix` while the last input is still due.

| Plant | History and step | Model index | Required divergence |
| --- | --- | ---: | --- |
| Extra epoch increment | `B-ml-dsa-65-7b-transfer[0]` | 17 | `value` |
| Change H without changing the call | `B-ml-dsa-65-6-horizon-125[2]` | 13 | `input` |
| Advance a stale writer | `E-cas-fenced[0]` | 8 | `witness_state` |
| Move the hold to the later bucket | `E-window-final-blocks-ADMIT[6]` | 24 | `post_state` |
| Repeat an effect while uncertain | `E-uncertain-admission[3]` | 17 | `effect_count` |
| Hide a pending WAL tail | `E-replay-pending[0]` | 2 | `wal_state` |
| Lose the retained envelope | `E-migration-source-crash[3]` | 86 | `value` |
| Admit through a proven veto | `B2-local-veto-gap[0]` | 7 | `verdict` |
| Combine B and C across IDs | `D2-retain-cross-height[0]` | 59 | `ordered_writes` |
| Reverse the two records | `D2-retain-cross-height[0]` | 59 | `ordered_writes` |
| Reset the cumulative count | `B1-batch-2-to-0[1]` | 90 | `value` |
| Replace only the refusal code | `C2-upgrade[1]` | 24 | `exact_refusal_code` |
| Revive an old enrollment | `D-reenrollment-closed[2]` | 6 | `verdict` |
| Omit the final heartbeat | `B1-batch-2-to-0[1]` | 90 | `incomplete` |

## Evidence boundary

[Trace 11](../../conformance/traces-regtest/README.md#trace-11) mines a separate set of producer inputs. Its [offline capture](../../conformance/traces-regtest/observed-traces.json) contains real Namecoin data, signed off-chain documents, policy, proof packets and starting journals. The indexed model replay uses the deterministic vector requests instead. Live joint qualification of the seven families, including the independent F7 reader, belongs to PR 5B. Full independent Go and Rust qualification remains an rc1 gate.
