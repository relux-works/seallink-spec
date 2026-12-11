# SealLink draft.27 Rust clean-room conformance audit

**100.00% PARITY PASS** against the pinned draft.27 canonical output. All **4,584 / 4,584** checks passed across **11 suites**. Zero failed, skipped, unimplemented or omitted. The 779,690-byte output has SHA-256 `78f0418ba5b0d1ef59defce246d232b26922639e2399b55ed8aeef655d571194`. A second run reproduced the bytes. The ten prior Rust discrepancies and five prior contract or fixture findings are resolved. Zero blockers remain for the pinned output.

Beyond the checkpoint, RUNNERS.md orders a pinned signature check differently from SPEC-03, one 17th-proposal fixture admits for two independent reasons, and the stated size bound for security shard 2 is stale. The sections below give the affected paths, paired controls and surgical corrections.

| Git identity | Verified value |
| --- | --- |
| Release | `v1.0.0-draft.27` |
| Annotated tag object | `bfe237e62be322fdf6a524f5bbb31b9d22abd28e` |
| Target commit | `bff37882bcfdc0c13a3f72920d9c4699480a575b` |
| Target tree | `d42d7b36c3cc271510377954d7864dadacdca163` |
| Rust implementation commit | `e53083e6595ce0ba47108d9d4248ab52734a8314` |
| Toolchain recorded by the verifier | `rustc 1.96.1 (31fca3adb 2026-06-26) aarch64-apple-darwin` |

The implementation started from the explicitly permitted Rust crate at `56393ad5ef31201c67eb6843eb1a8806aed482d8`. The checkout exposed the named specification, registry, schema, conformance and vector inputs. The reference implementation, repository tools and Go branches were excluded. All verifier and digest calculations ran locally with a private workspace temporary directory. The Rust crate uses `serde_json`, `jsonschema`, `sha2`, `k256`, `p256`, `curve25519-dalek` and `bitcoin`, among the dependencies pinned in Cargo.lock. Every delivered path was added within this audit directory.

## Suite execution

| Pinned suite in emitted order | Passed / executed | Vector file SHA-256 |
| --- | ---: | --- |
| `constraints-and-schemas.json` | 133 / 133 | `b330e9f962de16b0bd73815b81c3d849aa38349cf7dfa7baca8208ac30abe2b1` |
| `ledger-scripts-and-opreturn.json` | 109 / 109 | `7f9d034d09ee8ac00372a4c919fa19bcea2b0de3f843956497cb77e312bb0e87` |
| `refusal-coverage-matrix.json` | 90 / 90 | `2542331e49c5044df08423ff8f550d2d1c6a0c63b639df5e528c348b9ba6703e` |
| `security-conformance-01-wire-identity-origin.json` | 1,516 / 1,516 | `d8a7de802ac3bad40c74954db5cd3dd787f2adb78a66b9a496c2223de5e0f01f` |
| `security-conformance-02-logs-contracts-spv.json` | 1,425 / 1,425 | `e9d90d31e97be7231b9050fac7b0e3762cc65962f643a7cb0545d7ebabb214ef` |
| `security-conformance-03-grants-sessions-modules.json` | 1,067 / 1,067 | `f44a3f1d74e066b35975c8291268c647c304f55bc205596a04bbd8ac096d5e63` |
| `trace-01-mail-offline-revoke.json` | 4 / 4 | `8abd6e159ae9cf21c21515b835885fb4a0f41ee778ae45e5a775cb1c1df13135` |
| `trace-02-guardian-succession-assent.json` | 8 / 8 | `758db721ae955caf4c9aa07bcf8a3dcd096d7c12120b9a26511c8e86ca5fa666` |
| `trace-03-delegation-pool-single-use.json` | 9 / 9 | `2fc03626f1a8f6e948ba4811bf9134ad0bc03af4dfa630ec56d76dde2472258f` |
| `trace-04-agent-guardian-intake.json` | 4 / 4 | `862fe158afc434f6fa6112d404c95485c786bcc35db57be1022344ff797953de` |
| `wire-jcs-and-hashes.json` | 219 / 219 | `38456623b66de97f0b6db41c91568995b56d453be0b3cb2b918a76bc3d4437aa` |
| **Total** | **4,584 / 4,584** | |

All 4,098 matrix and security case envelopes validated against their respective Draft 2020-12 schemas. Their module tags covered core (3,170), artifact notarization (344), federated screening (168), bearer sessions (160), service migration (150), and WebAuthn/FIDO2 (106).

Every emitted row validated against `CanonicalNdjsonRow`. An independent inventory check compared all 4,584 IDs, including direct section ordering and the four trace manifests. Each row was a restricted-JCS object followed by one LF. The observed verdicts were 3,244 `REFUSE`, 888 `ADMIT`, 177 `PASS`, 162 `ADMIT_AUTONOMOUS`, 96 `ADMIT_WARD`, 15 `FAIL` and 2 `UNCERTAIN`. All 15 `FAIL` decisions matched the expected predicate non-match and carried `ok: true`. Only a `REFUSE` carried a nonempty registered refusal code.

## Attestation

The Rust digest example normalized only the metadata specified in CONFORMANCE.md §4.1 and formed the ASCII-sorted path/content-hash manifest with one LF per entry. The tagged tree contained all 52 pinned files with regular-file mode `100644`. The two worked examples reproduced `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a` and `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`.

| Field | Evidence | Independently computed SHA-256 | Release pin |
| --- | --- | --- | --- |
| `normative_tree_sha256` | 41 raw normative files | `ce9c37ab6bc90f597c042d073a2fdc18b2ee594d6ae0c20c7117cc99046e8952` | Match |
| `normative_content_sha256` | 41 files after release-label normalization | `e51e52c2d5f5dd1d3ab6a0409ea3b6b722d01c6487cbaa08128a9bcce4d03c9b` | Match |
| `vectors_tree_sha256` | 11 raw vector suites | `9a9ddc788cf9f140ffa35f174304193366d29dc155d579f0889feba3c08f0249` | Match |
| `live_traces_sha256` | Raw tagged trace streamed directly into SHA-256, checked against SHA256SUMS | `94844fc7c4695f466a0d3a970ae60f012d308ba30c843b76ee847d6b29172ddc` | Match |

`attestation-metadata.json` contains exactly the eleven unsigned payload fields in CONFORMANCE.md:101–104, JCS-encoded and LF-terminated. Its `repo_commit` identifies the Git commit containing the tested Rust source. The closed schema assigns the per-suite digests to the outer dual-implementation manifest. The eleven suite names were cross-checked with that schema and their digests are recorded above. There is no detached signature or dual-implementation manifest in this delivery.

## Ten draft.26 discrepancies

Each line below belongs to `vectors/security-conformance-03-grants-sessions-modules.json`. Replaying the older inputs and the repaired inputs independently reproduced these Rust results. Six executor-reference cases and the fenced writer now include a concrete zero-valued issuance output at vout 0. Removing that output while retaining the shortcut reproduces the earlier frame refusal. The three bearer cases persist the root block's actual height, 749990. Changing only that height back to 749995 reproduces the earlier session refusal. The paired controls are in `rust-runner/tests/journal_d26.rs` and `rust-runner/tests/services_d26.rs`.

| Line | Vector ID | Earlier observation | Draft.27 observation |
| ---: | --- | --- | --- |
| 967 | `d26m-s7-grant-eref-preauth-bad-prov-of-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 968 | `d26m-s7-grant-eref-preauth-miss-hman-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 969 | `d26m-s7-grant-eref-preauth-bad-lbl-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 970 | `d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 972 | `d26m-s7-grant-eref-preauth-miss-prov-name-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 973 | `d26m-s7-grant-eref-preauth-miss-pman-0w` | `CHAIN_FRAME_INVALID` | `SEAL_SPENT` |
| 1002 | `d26m-s10-inv-spent-seal-write-race-fence-refuse` | `CHAIN_FRAME_INVALID` | `JOURNAL_FENCED` |
| 991 | `d26m-s7-bs-req-notary-missing-refuse` | `SESSION_INVALID` | `NOTARY_REQUIRED` |
| 992 | `d26m-s7-bs-req-notary-badsig-refuse` | `SESSION_INVALID` | `NOTARY_REQUIRED` |
| 993 | `d26m-s7-bs-req-notary-shallow-propagates-refuse` | `SESSION_INVALID` | `CHAIN_DEPTH_INSUFFICIENT` |

## Draft.27 change verification

`S1`, `S2`, and `S3` below refer to the files under `vectors/` named `security-conformance-01-wire-identity-origin.json`, `security-conformance-02-logs-contracts-spv.json`, and `security-conformance-03-grants-sessions-modules.json`. References such as `SPEC-06:163` identify a line of that numbered file under `spec/`. The prior-version comparison uses only permitted specification, schema, registry and vector paths at draft.26 commit `5008b12cd9009ea95a45027e8b82189ac7322012`.

| Fork | Ratified behavior and direct evidence |
| --- | --- |
| D27-FORK-1 | An attended recovery consumes a confirmed single-use spend at or below the inclusive recovery height. Both the grant pipeline and journal recovery rule require `SEAL_SPENT` and zero closure writes. `SPEC-06:163,217`. |
| D27-FORK-2 / SBUG-001 | A child `eq` or `in` implies a parent `prefix` or `suffix` only for a declared string argument. Declared uint53 and unknown types fail closed. Uint64Str fields remain strings. The direct runner supplies the explicit string default. `SPEC-01:180,181,185`, `registry/actions.json:24,56,94,132,170,212,244`, `schemas/runner-contract.schema.json:9209,9234`, `vectors/RUNNERS.md:333`. Direct cases at `vectors/constraints-and-schemas.json:4486,4501`. Depth-two refusal and admission at `S3:1070,1071`. |
| D27-FORK-3 / SBUG-017 | Revocable issuer name, role and origin resolution use the tip. The revocation cutoff comparison uses the act's anchor height for all three lifecycles. `SPEC-05:108,128,149`. |
| D27-FORK-4 / SBUG-028 | Seal-mode session creation records the full verified issuance path. Bearer use requires a nonempty path whose length and IDs match, then checks issuance anchors. `SPEC-06:186,191`. Missing and empty paths each refuse `SESSION_INVALID` at `S3:1072,1073`. |
| D27-FORK-5 / SBUG-015 | Missing initial B1 gives `ORIGIN_BINDING_INVALID`. Missing final Bk for k ≥ 2 gives `ORIGIN_STATUS_INCOMPLETE`. An invalid preimage gives `ORIGIN_BINDING_INVALID` subject to the stated wrong-chain distinction for initial/recovery and voluntary binding. The final binding suffices when the earlier ones were superseded. `SPEC-04:211,253`. |

The corpus adds exactly twelve manifest cases. The two direct cases cover SBUG-001. The security suite adds one SBUG-010 case at `S1:1522`, two SBUG-013 cases at `S2:1430,1431`, and seven cases at `S3:1067–1073` for SBUG-004, 021, 001 and 028. Local `capped_rebind_never_reads_truncated_target_of_consented_proposal` additionally supplies actual consent to isolate the SBUG-010 cap. The three security-suite counts changed from 1,515/1,423/1,060 to 1,516/1,425/1,067. The direct constraints count rose from 131 to 133. Revised existing rows remain on their original manifest IDs.

### Wave 1 prose and runner contracts

The table records rules identifiable in the tagged text. A citation is evidence of the normative rule. The Rust results section supplies the separate execution evidence.

| Published fix | Rules in the permitted source and their SBUG references |
| --- | --- |
| D27-FIX-03 | **004**. The statement rollback floor considers both classes, while an idempotent write compares the same signer's class head for both sequence and statement ID. `SPEC-03:102`, `S3:1067,1068`. |
| D27-FIX-04 | **001** and **028** are covered by FORK-2 and FORK-4. **010** makes the 17th proposal inert before the offer or target history check, with zero automaton budget charged (`SPEC-04:241,242`, `S1:1522`). **013** cuts historical Pass‑1 closures off at `observed_height <= limit_h`, including equality (`SPEC-04:104`, `SPEC-05:45`, `S2:1430,1431`). **021** updates the physical anchor on a same-state re-anchor, including `confirmed_height` and `log_root_height` at root seq 1 (`SPEC-05:205`). `S3:1069` exercises two anchor snapshots, four step write deltas (1/0/1/0), and the root log ID. |
| D27-FIX-05 | **002** excludes only a role's own pin when revealing it and retains cross-role key/hash disjointness (`SPEC-03:43`). **003** defines custody across previous-owner-authorized transfers and unknown/unsupported script histories (`SPEC-02:153,156`). **005** specifies provisional RP continuity, configured origin hosts and named challenge/upgrade ordering (`SPEC-03:184,186,187,189`). **007** specifies expected-policy signature authentication and explicit device-proof dispatch (`SPEC-03:102`). |
| D27-FIX-05, continued | **009** prioritizes recovery intercept over a same-height cancellation and charges a single abort (`SPEC-04:262`). **011** tracks the Step‑3 update index for same-height activation, proposal and cancellation ordering (`SPEC-04:259,261,264`). **012** requires valid UTF‑8 and NameStr at recovery maturity (`SPEC-04:209,210,228`). **014** gives a terminal subject end precedence over an in-flight recovery under the live or historical conditions stated in `SPEC-04:196` and `SPEC-06:151,154`. |
| D27-FIX-06 | **016** distinguishes standalone assent policy/signature failures from aggregate collapse and propagation (`SPEC-05:43`). **018** adds the optional `:mrh=<min_log_root_height>` to the durable log-seal key (`SPEC-05:118`, `vectors/RUNNERS.md:102`). **019** defines exact six-field TEA equality versus earlier checkpoints (`SPEC-05:162`). **020** binds pre-anchor items to the terminal and verifies recomputed lineage identity and anchor invariants (`SPEC-05:162,163`). **022** validates surplus proofs against the highest eligible base, excluding the TEA as its own base (`SPEC-05:202`). **023** dispatches fraud mode 3 first on absent/included SMT state, applying the unchanged-leaf guard only in the included branch (`SPEC-05:223–225`). |
| D27-FIX-07 | **025** checks concrete executor binding before R8.5 and buffers writes pending executor-reference resolution (`SPEC-06:157,161,162,164`). **027** specifies zero-write unsettled replay, cached signed receipts and the terminal missing-receipt refusal (`profiles/PROFILE-mail-v1.md:70`, `profiles/PROFILE-agent-v1.md:58`). **030** distinguishes committed and staged cursors and permits verified one-entry catch-up under CAS (`SPEC-06:213,214`). **033** exempts close from open/extend expiry and required session quota checks (`SPEC-06:185`). **034** checks unsettled and cached terminal invocation replay before the fresh invocation cutoff (`SPEC-06:216`). `SPEC-06:203` explicitly scopes post-authentication durability to per-entry CAS. |
| D27-FIX-08 | **032** fixes checkpoint pipeline order (`vectors/RUNNERS.md:185`). The statement pipeline rejects a device proof for any expected policy (`vectors/RUNNERS.md:182`). Remaining fixture/ABI evidence follows below. |

The permitted tag contents do not associate the literal IDs `D27-FIX-01`, `02`, `09`, `10`, or `SBUG-006`, `008`, `024`, `026`, `029`, `031` with named dispositions. This includes the ADR inventory under `decisions/`. The fixture repairs, suite floors and resulting digests can be verified independently. An allowlisted disposition index would be needed to attest an exact mapping for those specific labels. No Lean source or proof execution is included in this clean-room evidence.

### Five earlier contract and fixture findings

| Tagged location and case | Evidence of repair |
| --- | --- |
| `S2:1229` · `d26m-s4-pretea-journal-1hop-h-eq-tea-admit` | The warm terminal journal entry and its chain transaction now agree at 749905 with the same block hash. Draft.26 had chain height 749904. The transaction's block time moved one second with the corrected header. |
| `S3:946` · `d26m-s7-fed-p2-preauth-rcpt-key-mode-0w` | The stale output-zero issuance script was replaced with the intended frame and the shortcut `opreturn_hex` was removed. The case asks for `SEAL_SPENT` with zero writes. |
| `profiles/PROFILE-artifact-v1.md:29` · `d24-fix11-f26-gatekeeper-dot-prefix-refuse` and `d25-w05b-gatekeeper-dot-segment-release-floor-key-refuse` at `S2:991,1029` | A dot segment in policy prefix/floor keys is rejected by the closed schema with `WIRE_MEMBER`. Duplicate issuer/prefix pairs retain the separate `ARTIFACT_POLICY_DENIED` rule. |
| `schemas/runner-contract.schema.json:1541` · `d27-sbug021-root-seq1-honest-reanchor-updates-lrh` at `S3:1069` | The closed `MultiStepJournalStep` admits `expect_root_log_id` as Hex64. This assertion is also listed in `vectors/RUNNERS.md:266`. |
| `schemas/runner-contract.schema.json:4957,4973` · `journal_cas_fence` | The input requires `journal_id` and `append_body`, plus either `append_kind` or `use_closure_helper: true`. A false helper flag cannot satisfy the helper branch. The two branches agree with `vectors/RUNNERS.md:269`. |

Two more revised fixtures cover successful reservation/settlement reconciliation at `S3:989,990`. Live receipt bijection is specified in `SPEC-06:74–79`; invalid persisted semantic replay maps to `JOURNAL_LOST` at `SPEC-06:211`. `S3:996` explicitly changes `d26m-s8-hs509-f19-bs-agent-session-no-contract-refuse` from `SESSION_INVALID` to `GRANT_CONTRACT_REQUIRED`, as required by `SPEC-06:192`; that fixture also corrects the stored recent height.

### Execution evidence for the prose review

Each result below was read from the Rust per-case observations. For ordinary refusals the cell gives the refusal code. A multi-step ADMIT reports that all inner expectations passed. Scope notes identify combinations of conditions that the cited manifest cases do not isolate.

| SBUG | Tagged cases and observed results | Scope |
| --- | --- | --- |
| 002 | `S1:235` `d8-h19-cross-role-duplicate-policy-hash-refuse` → `NAME_VALUE_INVALID`<br>`S1:1512` `d26m-s12f-disjoint-2of2-dormant-unrelated-admit` → `ADMIT` | The local `role_disclosure_tests::revealing_a_role_excludes_only_its_own_pin` compares valid own-role disclosure to another role’s colliding dormant subset. `S3:379` `d16-h09-role-key-64hex-to-hashpin-same-policy-admit` also admits the grant’s own revealed policy matching its current hash pin. |
| 003 | `S1:659` `d17-mut-issuer-role-custody-chain-bad-sighash-refuse` → `NAME_WRITER_UNVERIFIED`<br>`S1:1014` `d21-fix08-t1-unsupported-prev-to-segwit-unknown-unspent-inert-admit` → `ADMIT` | Broken custody and unsupported-to-unknown cases. |
| 009 | `S1:321` `d11-0x13-0x0c-intercept-phase3-wins-no-burn` → `ADMIT_AUTONOMOUS` | Phase-3 interception. Local `recovery_intercepts_a_simultaneous_cancel_only_if_it_opens` additionally exercises coincident cancellation with a valid and a burned recovery. |
| 011 | `S1:707` `d18-dec2-0x13-same-height-phase2b-activation-admit` → `ADMIT_AUTONOMOUS`<br>`S1:1510` `d26m-s12e-rebind-p2b-shallow-d2-custody-brk-refuse` → `CHAIN_DEPTH_INSUFFICIENT` | Same-height Phase-2b activation and depth. Rust also enforces activation index ordering for cancellations in `src/origin/state/recovery.rs` and proposals in `src/origin/state/voluntary.rs`. The cited manifests do not isolate all index ties. |
| 012 | `S1:973` `d19-mc3-0x0c-brec-incomplete-history-refuse` → `ORIGIN_STATUS_INCOMPLETE`<br>`S1:1124` `d24-fix08-m8-f-0x13-non-utf8-b2-name-inert-admit` → `ADMIT_AUTONOMOUS` | Separate history and voluntary UTF-8 controls. Local `recovery_target_name_must_be_valid_for_the_registry`, derived from S1:321, exercises the recovery NameStr condition directly. |
| 014 | `S1:136` `bnd-origin-end-record-issuer-0x0b-isolated-refuse` → `SUBJECT_ENDED`<br>`S3:860` `d25m-i-fed-ended-origin-auth-subject-ended-refuse` → `SUBJECT_ENDED` | Local `ended_subject_precedes_inflight_recovery_at_live_and_historical_heights` also checks end and in-flight recovery together, including the durable preclosed live path. |
| 016 | `S2:28` `branch-contract-assents-invalid-member` → `CONTRACT_ASSENT_INVALID`<br>`S2:37` `branch-assent-adult-missing-signing-policy` → `CONTRACT_ASSENT_INVALID` | Aggregate invalid signature and standalone missing signing policy. |
| 019 | `S2:907` `d22-fix04-tea-same-log-seq-eq-mismatch-refuse` → `CHAIN_FRAME_INVALID`<br>`S2:1239` `d26m-s4-same-epoch-seq-eq-tea-admit` → `ADMIT` | Exact-TEA mismatch and equality in the same epoch. |
| 020 | `S2:1126` `d25m-j-pretea-journal-l0-bad-ctx-pdr-refuse` → `CHAIN_FRAME_INVALID`<br>`S2:1229` `d26m-s4-pretea-journal-1hop-h-eq-tea-admit` → `ADMIT` | Conflicting predecessor root and authenticated warm historical terminal at equality. |
| 022 | `S2:1122` `d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit` → `ADMIT`<br>`S2:1123` `d25m-j-lc-exhead2-at-seq2-superfluous-proof-refuse` → `CHAIN_FRAME_INVALID` | Valid prior-head proof at exact TEA, plus inapplicable proof on same-sequence replay. |
| 023 | `S2:133` `d11-fraud-mode3a-illegal-deletion-to-empty-admit` → `ADMIT`<br>`S2:252` `d12-b8-unchanged-rec-after-rotation-not-fraud-refuse` → `CHAIN_FRAME_INVALID` | Illegal deletion to absent and unchanged included leaf. ADMIT on the first row accepts a fraud proof. |
| 025 | `S3:874` `d25m-k-revoc-spent-seal-wrong-exec-key-refuse` → `GRANT_EXECUTOR_MISMATCH`<br>`S3:888` `d26-fix14-fork3-executor-before-r85-refuse` → `GRANT_EXECUTOR_MISMATCH` | Wrong concrete executor wins over the spent seal and over R8.5. |
| 027 | `S3:106` `d7-r1a-retry-while-unsettled-returns-uncertain` → `UNCERTAIN`<br>`S3:107` `d7-b07-missing-receipt-blob-on-restart-refuses-replay` → `INVOKE_REPLAY`<br>`S3:422` `d17-bs2-single-use-named-recipient-retry-cached-receipt` → `ADMIT` | Unsettled retry, missing terminal receipt blob, and replay with cached terminal receipt. |
| 030 | `S3:549` `d19-mc1-cont-crash-lag1-admit` → `ADMIT`<br>`S3:550` `d19-mc1-cont-crash-lag1-bad-commit` → `JOURNAL_LOST`<br>`S3:526` `d19-dec10b-journal-cas-fence-replica-b-fenced-refuse` → `JOURNAL_FENCED` | One-entry catch-up with correct/incorrect predecessor and stale writer after another CAS. |
| 032 | `S3:734` `d22-fix05-preauth-log-checkpoint-forged-sig-zero-writes-refuse` → `ADMIT` | Forged checkpoint signature under a compromised issuer must leave the journal untouched. The outer ADMIT means its inner refusal/write assertions passed. A second local test, `checkpoint_ingress_observation_journal_and_anchor_order`, applies paired faults to S2:528 `d19-dec1a-log-seq-4096-admit` and S2:746 `d20-dec9-log-seq-4096-nonterminal-refuse`. It verifies wire, network binding, sequence ceiling, observation, journal continuity, direct log closure and TEA precedence. |
| 033 | `S3:764` `d24-fix12-m10-session-close-after-expiry-plus3600-admit` → `ADMIT` | Close succeeds with an empty quota array and extended exp. The paired local test `close_checks_backing_even_with_an_exempt_expiry_and_empty_quotas` also confirms loss of the issuance anchor makes close refuse. |
| 034 | `S3:517` `d19-dec8a-recovery-cutoff-iat-below-refuse` → `INVOKE_REPLAY`<br>`S3:518` `d19-dec8a-recovery-cutoff-iat-exact-admit` → `ADMIT`<br>`S3:106` `d7-r1a-retry-while-unsettled-returns-uncertain` → `UNCERTAIN` | Cutoff-minus-one, exact cutoff, and an unsettled retry separately. The local `advancing_the_recovery_boundary_preserves_pending_and_cached_replay` test places the boundary after the signed iat. Fresh, pending and cached requests yield `INVOKE_REPLAY`, `UNCERTAIN` and the original terminal receipt, respectively. Journal position and head stay unchanged on each replay. |

### Expected-policy signature precedence

The fixed-order table in `vectors/RUNNERS.md:182` places universal origin/ward evaluation before authentication of the exact signing branch. `spec/SPEC-03-identity-and-custody.md:102` explicitly orders the expected-policy signature check before that gate and before compromised-role checks. The difference changes a refusal. With a pinned signature and missing origin evidence, an invalid signature yields `WIRE_SIGNATURE` under SPEC-03. Reading the runner sequence literally instead yields `ORIGIN_UNVERIFIED`.

The local test `rust-runner/tests/draft27_statement_precedence.rs` derives controls from `S1:434` (`d13-c2-stmt-ward-autonomous-hidden-origin-refuse`) and `S1:1037` (`d21-fix28-stmt-expected-policy-onchain-0x0b-exact-refuse`). The untouched signatures with explicit pins reach `ORIGIN_UNVERIFIED` and `CRED_ISSUER_CLOSED`, respectively. Changing only the 64 signature bytes gives `WIRE_SIGNATURE` in both controls. The Rust runner follows the explicit SPEC-03 rule. A surgical fix is to add the expected-policy signature check before the universal origin/ward gate in step 5 of the runner table, referencing the specified rotated-root fallback. No golden vector needs to change.

### Editorial finding independent of verdicts

`vectors/RUNNERS.md:25` describes security shard 2 as at most 45 MiB. The tagged `vectors/security-conformance-02-logs-contracts-spv.json` is 50,498,614 bytes (48.159 MiB), exceeding the stated ceiling by 3,312,694 bytes. This applies to the suite as a whole. A surgical documentation fix is to update this inventory bound to 49 MiB or remove the obsolete size annotation. Row order, outcomes and vector bytes require no change.

## Paired Rust controls beyond the twelve new rows

| Boundary | Observed on independently varied inputs |
| --- | --- |
| Recovery height and consent | A single-use spend one block before or exactly at the recovery boundary refused `SEAL_SPENT` with zero closure writes. A spend one block after the boundary admitted. |
| Declared argument type | `eq` and `in` narrowed a matching prefix or suffix for declared strings. The same operands on uint53 or undeclared arguments failed. A partial local action profile retained the registered action's other fields. |
| Revocable notary | An authenticated break with cutoff equal to the signing anchor refused `CRED_ISSUER_CLOSED`. A cutoff one block later admitted. Rotating the live notary key after the anchor made the same act refuse `WIRE_SIGNATURE`. The control derives from S2:513. |
| Active binding and guardian halt | A missing or malformed initial binding refused `ORIGIN_BINDING_INVALID`; a wire-valid foreign initial binding refused `CHAIN_MISMATCH`. The active-binding backup test also removes later material to check `ORIGIN_STATUS_INCOMPLETE`. A historical guardian halt at or below the anchor refused. A halt one block later admitted the historical assent. A live check honored a durable halt following a tip rollback. |
| Re-anchored journal head | After the four S3:1069 operations, journal positions were 1, 1, 2, 2. Each stored head's block hash and confirmation height matched the physical anchor. Its seq-1 root height also matched. Changing the asserted root log ID failed the assertion. |
| Bearer proof and journal replay | Wrong grant ID and duplicated proof entries both refused `SESSION_INVALID`. Changing the settlement's meter conservation, bucket, key uniqueness, cardinality or order and recomputing a matching journal witness independently produced `JOURNAL_LOST` on replay. Closure records without a log-root floor, with floor zero, and with floor 25 coexisted across restart using distinct keys. |
| Assertion integrity | Altering a Tier-2 entry-count expectation preserved the protocol verdict and set `ok: false`. Independently changing each recovery branch's expected binding, seal or verdict affected only its own score. The verified source origin supplied the trusted issuer pin. Altering the duplicate fixture pin failed its postcondition. |

### Coverage of the 17th voluntary proposal

`vectors/security-conformance-01-wire-identity-origin.json:1522`, case `d27-sbug010-17th-0x13-truncated-b2-reg-inert-admit`, admits for two independent reasons. The cap short-circuits at 16 earlier cancellations (`SPEC-04:242`), and the last proposal also lacks its target consent input (`SPEC-04:245`). The published row can therefore stay green with the cap check misplaced.

The paired local test `capped_rebind_never_reads_truncated_target_of_consented_proposal` supplies a real target consent input and leaves only the last target's history truncated. With 16 previous cancellations the verdict is `ADMIT_AUTONOMOUS`. With 15 it is `ORIGIN_STATUS_INCOMPLETE`. Giving the existing fixture an otherwise eligible 17th proposal and using the 15-cancellation version as its control would isolate the intended rule in the normative suite.

## Reproduction

From `audit-artifacts/draft27-cleanroom-rust/rust-runner/` in this branch, run the commands below. The qualification run executed 162 passing Rust tests with zero ignored.

```sh
cargo test --release --locked
./run.sh --out ../out.ndjson
(cd .. && shasum -a 256 -c out.ndjson.sha256)
cargo run --release --locked --example audit_abi -- ../../../vectors
git cat-file blob v1.0.0-draft.27:conformance/traces-regtest/observed-traces.json | \
  cargo run --release --locked --example attestation -- --live-stdin ../../.. v1.0.0-draft.27 ../out.ndjson e53083e6595ce0ba47108d9d4248ab52734a8314
```

The command above reproduces the raw-byte trace check. The digest-only mode also accepts the published checksum manifest as described in CONFORMANCE.md:78.
