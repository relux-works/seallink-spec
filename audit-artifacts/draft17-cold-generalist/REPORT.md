# SealLink `v1.0.0-draft.17` — Cold-Start Generalist Pre-`rc1` Freeze Audit

| | |
| --- | --- |
| Base | `main` @ `42cffe8ab9d2e207ffaab8b6b9e406068df43995` (tree `d722b48f95dd769fd5709e415096d4db0de29c70`, verified) |
| Branch | `audit/draft17-cold-generalist` (no existing repository file modified) |
| Scope | `SPEC-00`–`SPEC-07`; `PROFILE-{mail,agent,artifact}-v1`; 10 registries; 15 schemas + `chainview.schema.json`; `vectors/*` + `RUNNERS.md`; reference code (`seallink_ref.py`, `seallink_verifier.py`, `nc_rpc_adapter.py`); CI/conformance tooling; the three workflows |
| Environment | Python 3.14.4, jsonschema 4.19.2 (CI pins 3.12 / ≥ 4.23; no finding depends on the version). Baseline `tools/speclint.py --require-jsonschema` → `PASS: 0 errors` (`logs/baseline_speclint.log`). No `namecoind` binary was available, so this audit makes **no new live-chain claims**. |
| Artifacts | This report; 18 `poc_*.py` (each exits **1** when the defect reproduces, **0** otherwise; run from the repo root); `runner_contract_tools/`; `logs/` (one log per PoC run, plus the baseline speclint log) |

**How findings were admitted.**
- Every finding below was reproduced against the unmodified base commit with a runnable script in this directory.
- Hypotheses that could not be demonstrated were dropped; they are listed at the end.
- Three narrowly scoped sub-audits were delegated: prose↔code formula parity, CI false-assurance sabotage, and runner contract vs. vectors. Each of their results was re-executed and spot-checked by the lead auditor before inclusion, and each result is marked "(sub-audit, re-verified)".

**Severity rubric** (the question is "how painful is this after `v1.0.0` freezes?", not "how hard is it to fix today"):
- **BLOCKER** — makes the project's own pre-`rc1` freeze gate unsatisfiable, or freezes a contradiction in a normative byte-level construction that has production consequences. The gate (`OPEN-QUESTIONS.md:21`) is a blind clean-room port, built only from `spec/`, `schemas/`, `registry/` and `RUNNERS.md`, that passes 100 % of the vectors. The project's own draft.16 audits classified parity breaks (B-01) and runner-contract gaps (B-10) as blockers, and this report applies the same calibration.
- **HIGH** — must be fixed before tagging. Either conformant implementations reach different verdicts on a core flow, or a headline assurance is void.
- **MEDIUM** — should be fixed before `v1.0.0`. The scope is bounded or a workaround exists.
- **LOW** — hygiene, edge cases, or overstated claims with no protocol impact.

---

## Summary

| ID | Sev | Title | PoC |
| --- | --- | --- | --- |
| B-1 | **BLOCKER** | Two normative byte formulas contradict the vectors. `FencedJournal` `c(0)` has 3 definitions; `0x14` `prev_checkpoint_id`/`C_i` uses `object_id` in RUNNERS/SPEC-00 but `checkpoint_state_id` in SPEC-05/code/vectors. A contract-following port fails the journal vectors and "proves" fraud against honest logs | `poc_journal_c0_formula.py`, `poc_ckpt_object_id_vs_state_id.py` |
| B-2 | **BLOCKER** | The clean-room runner contract does not describe the vectors: 172/1,836 cases change outcome when run as documented (one becomes a false ADMIT), and `runner-contract.schema.json` validates nothing | `poc_runner_contract_divergence.py`, `runner_contract_tools/` |
| H-1 | HIGH | SL-ORIG-010's "credible UTC interval" is a hidden ChainView input that the reference adapter fabricates from the local clock (`now ± 60 s`). Spec-following stacks refuse every live human-ward action | `poc_hidden_credible_utc_oracle.py` |
| H-2 | HIGH | The `revocable` lifecycle has 0 positive vectors, and CI passes with a verifier that refuses every valid revocable credential or act. Several closed-enum wire members have no vectors; one "re-appointment" vector is vacuous | `poc_revocable_lifecycle_untested.py`, `poc_revocable_cred_dies_on_link_cred_rotation.py`, `poc_0x0e_vector_commits_content_addr.py` |
| H-3 | HIGH | The CI "SL-ARCH-010 parity", "anti-loosening" and live-evidence gates pass on sabotaged trees: registry↔prose contradictions, deleted negative fixtures, an opened closed schema, and forged regtest verdicts | `poc_ci_gates_vacuous.py` |
| M-1 | MEDIUM | Anchored-assent freshness compares against an undefined `ChainViewTx.block_time`. The reference uses MTP, so promptly anchored assents are refused forever, while a header-time adapter admits them | `poc_assent_mtp_anchor_time.py` |
| M-2 | MEDIUM | Custody deadlock: a ward's name-key holders keep a perpetual `0x10` veto over governed `0x0c` recovery, even with zero active guardian slots. For agent wards it never ends | `poc_ward_0x10_hostage.py` |
| M-3 | MEDIUM | The normative 240-unit P2A dust floor is claimed as live-verified, but every committed regtest artifact uses 100,000 sat. Disposable seal keys are destroyed after pre-signing | `poc_p2a_dust_evidence_gap.py` |
| L-1 | LOW | "6-operator mutation audits … pass in CI" is false: 4 operators exist and 3 run. The 4th (`logic`) kills 74 % on the adapter, and exceptions count as kills | `poc_mutation_claims.py` |
| L-2 | LOW | Step-2 `WIRE_JSON` vs `WIRE_SIZE` precedence is unpinned; the reference counts brackets after the root closes as depth | `poc_depth_scan_precedence.py` |
| L-3 | LOW | The normative regtest profile violates SPEC-02's own `voluntary_rebind_max_delay_blocks ≤ D − 1000` cap | `poc_regtest_rebind_cap.py` |
| L-4 | LOW | The deploy-site trust anchor is the tag's own `ALLOWED_SIGNERS`, not main's as claimed; `build_bundle --check` does not check determinism | `poc_release_infra_claims.py` |
| L-5 | LOW | The code's `subject_scope_key` hashes a different object than SPEC-03 specifies, and `root-cancel` scopes collide across `override_id`s | `poc_subject_scope_key.py` |
| L-6 | LOW | Edge-rule drift: the wire-level FIDO2 check accepts an `https://evil.localhost` origin (SPEC-01:88 forbids it); a >1023-byte name push gives `NAME_VALUE_INVALID` instead of `CHAIN_SCRIPT_UNSUPPORTED` | `poc_fido2_localhost_subdomain.py`, `poc_name_push_gt_1023.py` |

No false-ADMIT in the shipped reference verifier, no signature bypass, and no irreversible on-chain wire-format defect was found. The 80-byte `0x13`, the 50-byte `0x0b`, the `0x14` layout and all other SLNK frames are consistent (see *Verified clean*).

---

## BLOCKER

### B-1 — Two normative byte formulas contradict the vectors (`SL-ARCH-010`)

**(a) `FencedJournal` initial commitment `c(0)` has three incompatible definitions.**

| Source | Formula |
| --- | --- |
| `spec/SPEC-06-grants-and-delegation.md:199` (owning normative text) | `H_tag("seallink-journal/1", journal_id ‖ UTF8(network) ‖ 0x00 ‖ genesis)` |
| `vectors/RUNNERS.md:70`, `:210`; `CHANGELOG.md:16` (the clean-room contract) | `SHA256("seallink/journal-init/v1" ‖ journal_id ‖ network ‖ genesis)` |
| `tools/seallink_ref.py:162-171` (generated every vector) | `H_tag("seallink-journal/1", journal_id ‖ genesis ‖ UTF8(network))` |

`poc_journal_c0_formula.py` recomputes `wire-jcs-and-hashes.json → journal_commit_vectors.c0` (`9131232c…`) with all three. Only the code formula matches; the prose gives `5fed19ca…` and RUNNERS gives `07d0ad0c…`. Every `c(n)` chains from it, including the `prev_commitment` values asserted in trace-01, trace-03 and trace-04 and the `expect_head_commitment`/`witness_commitment` values in `security-conformance.json`. Chain-bound `c(0)` is new in draft.17 (D17-B11), so none of the 7 draft.16 clean-room ports exercised it.

**(b) `0x14` `prev_checkpoint_id` and RFC 9162 leaves `C_i` (sub-audit, re-verified).**
- `vectors/RUNNERS.md:172` ("`object_id(payload)` `prev_checkpoint_id`/`C_i`"), `RUNNERS.md:16`/`:209` (`checkpoint_object_ids[]`) and `spec/SPEC-00-architecture.md:100` ("`prev_checkpoint_id`/`C_i` on `object_id(payload)`") all use `object_id`.
- `SPEC-05:158-160`, `schemas/log.schema.json`, the code (`seallink_ref.py:149-152`, `:3234-3241`) and every vector use `checkpoint_state_id`.
- This is stale draft.16 text: `CHANGELOG.md:54` H-02 describes "`object_id(payload)` `prev_checkpoint_id`/`C_i`", and draft.17 change #1 (`CHANGELOG.md:10`) switched the formula without updating RUNNERS.md or SPEC-00.

`poc_ckpt_object_id_vs_state_id.py`:
- `d11-0x14-checkpoint-seq2-chained-admit` has `prev_checkpoint_id = f504831b…`, which equals `checkpoint_state_id(prev)`. `object_id(prev) = 5a1fbb5e…`.
- On `d11-fraud-mode4-seq4-honest-not-fraud-refuse`, the RUNNERS formula makes the honest checkpoint chain fail Mode 4 (4c/4d). A RUNNERS-following verifier therefore "proves fraud" and writes a permanent `LOG_COMPROMISED` closure. `seallink-log-fraud/1` is unsigned and anyone may submit one, so anyone can trigger this against any honest log on such an implementation.

**Impact.** By its own wording (`SPEC-00:110`, "the specification release is defective"), this release fails `SL-ARCH-010`, and the pre-`rc1` blind dual-impl gate cannot be passed. After freeze, the frozen prose, the frozen runner contract and the frozen vectors disagree on byte formulas. Any erratum then breaks either spec-following or vector-following implementations, including persisted journals and CAS witness heads.

**Minimal fix.**
- Adopt the code formulas, which already produced every vector.
- Correct `SPEC-06:199`, `RUNNERS.md:70/:172/:16/:209/:210`, `SPEC-00:100` and the CHANGELOG line.
- Add a speclint check that recomputes `journal_commit_vectors.c0` and one `prev_checkpoint_id` from a single canonical formula string.

### B-2 — The clean-room runner contract does not describe the vectors

**Evidence (sub-audit, re-verified).**

*Schema vacuity.* All **558** per-runner `inputs` property schemas in `schemas/runner-contract.schema.json` are `{}`. The typed `JournalSeed`, `Bundle`, `ExecutorCfg` and `LogCtx` definitions are never `$ref`'d. "Runner-contract Draft 2020-12 schema validation" therefore checks only case envelopes.

*Key-name divergences* (documented names are never used; the verifier reads the undocumented ones):

| Location | `RUNNERS.md` documents | Vectors and verifier use |
| --- | --- | --- |
| `executor_cfg` (`RUNNERS.md:75`) | `executor_pin`, `service_type` (0 uses) | `pin` (324×; read at `seallink_verifier.py:10247`/`10295`); `name`/`key` (386× each; compared at `:10436`) |
| bundle (`RUNNERS.md:73`) | `assents[]` | `contract_assents` (48×; read at `:11004`) |
| bundle | `member_proof` | `member_proofs` |
| bundle | `notary_acts[]` | `notary_act` + `notary_anchor_txid` |
| bundle | — (undocumented) | `contract_anchor_txid` (read at `:10979`) |
| `runtime_config_sha256` | bundle-level | read only from `executor_cfg` (`:11112`) |

*Hidden scenarios.* `journal_cas_fence` is documented as one scenario whose only input is `journal_id` (`RUNNERS.md:190`). In fact it dispatches **19** Python-only scenarios through an undocumented `inputs.mode` (`tools/build_security_suite.py:1272`). Some call private functions or monkey-patch `append`, so no vector data describes them.

*Other undocumented inputs:*
- Journal-seed fields `witness_readable`, `nonces` and `migrations_applied`.
- `external_witness.{pos, commitment}` (documented as `witness_pos`/`witness_commitment`).
- `log_checkpoint.is_head` silently defaults to `true`.
- `log_checkpoint.expected_log_id`, `init_verifier.binding_profile`, `issuer_role.require_custody_chain` and `statement.expected_rp_id`.
- `opreturn_decode` appears with `script_pubkey_hex` in the security suite, while RUNNERS documents it as matrix-only with `script_hex`.
- The security suite uses 43 runners, not the documented 42.
- The direct suites use `input_hex`/`input_utf8`, not the documented `raw_hex`/`raw_utf8` (`RUNNERS.md:203-204`).

*ABI validated only on the happy path.* speclint validates `ChainViewSnapshot` only for ADMIT cases (`tools/speclint.py:1190-1196`). **18** REFUSE cases outside `chain_obs` carry top-level chains that violate `chainview.schema.json`. Examples: `branch-name-non-str-script` (`output_script_hex: 123`) and `d10-l1-migration-mempool-only-predecessor-spend-refuse` (`confirmed_height: null`, which SPEC-02 §2.2 says is never null). Their expected codes hold only for an implementation that does not validate its own declared ABI.

**Reproduction.**
- `poc_runner_contract_divergence.py` prints the schema vacuity, the key census and the 20 `mode` values. It also shows three outcome flips, including the false ADMIT `d7-contract-bad-0x07-anchor-refuse`: `REFUSE CHAIN_FRAME_INVALID` → `ADMIT` when the undocumented `contract_anchor_txid` is not supplied.
- `runner_contract_tools/bulk.py` re-runs every case with only the documented inputs (baseline mismatch 0). **Flips: 172 / 1,836 (9.4 %)**, including 8 of the 90 matrix refusal codes, 65 `invocation`, 32 `session_lifecycle`, 17 `commit_edge`, 15 `journal_cas_fence` and 11/11 `two_phase_commit` cases (`logs/runner_contract_cleanroom_no_namekey.log`).

**Impact.** The `vectors` maturity claim (CONFORMANCE §4) and the rc1 gate both assume the vectors can be executed from the documented contract. Today an implementer must reverse-engineer `tools/build_security_suite.py` to do so, which is exactly what the gate forbids. RUNNERS.md is `Status: decided`, so freezing it in this state locks the contradiction in.

**Minimal fix.**
- Generate the RUNNERS input tables and the runner-contract schema from the runners' actual readers.
- `$ref` the typed definitions with `additionalProperties: false`, and have speclint validate every case's `inputs` and every chain.
- Make the `journal_cas_fence` scenarios data-described, or move them out of `vectors/`.
- Settle on one key spelling.

---

## HIGH

### H-1 — SL-ORIG-010's "credible UTC interval" is a hidden normative input, fabricated by the reference adapter from the local clock

**Evidence.**
- `tools/seallink_verifier.py:4921-4938` refuses every **live** evaluation of a `person` ward with `majority_commitment` (`GUARDIAN_TIME_BOUNDARY`) unless `ChainView.credible_utc_interval` is present.
- The field appears nowhere in normative prose: not in the SPEC-02 §2.2 field table (`:54-68`), SPEC-04, RUNNERS.md, OPEN-QUESTIONS or CONFORMANCE. It exists only as an undescribed schema property (`chainview.schema.json:223`).
- `OPEN-QUESTIONS.md:12` (OQ-001) says the oracle is **open** and implementations must "fail closed … whenever credible UTC bounds cannot be established". `SPEC-04:168` says local time and MTP are "never sufficient alone".
- The reference cold observer nevertheless sets `credible_utc_interval = [decision_now − 60, decision_now + 60]` unconditionally, mainnet included (`tools/nc_rpc_adapter.py:1897`, `:2095`).

**Reproduction.** `poc_hidden_credible_utc_oracle.py` uses the live person-ward vector `disposer-rotation-with-new-vacant-admits`. With the adapter-style interval it returns `ADMIT_WARD`. The same chain without the undocumented field, i.e. from a spec-following adapter, returns `REFUSE GUARDIAN_TIME_BOUNDARY`.

**Impact.** This is the flagship human-guardianship flow. Spec-following stacks refuse every live guardian action for every human minor; the reference stack admits them on local wall-clock alone. Identical chains therefore give different verdicts.

**Fix.** Either make the interval normative (field, source and width, e.g. "verifier-owned local UTC ± 60 s") and mark OQ-001 as resolved for v1.0, or remove the fabrication and document that human-ward admission fails closed until OQ-001 is settled.

### H-2 — Zero positive coverage for the `revocable` lifecycle; CI accepts a verifier that never admits one

**Evidence.**
- Every one of the 9 `revocable` `seallink-credential/1` and `seallink-notary/1` cases across all suites expects REFUSE (SPEC-05 §4.1 `:94`, §5.2 `:126`).
- `poc_revocable_lifecycle_untested.py` patches `Tier1Verifier` in a temp copy so that it refuses every valid revocable credential or act immediately *after* the seal is verified unspent. The exact CI gate still prints `PASS: 0 errors`. No mutation operator targets false-REFUSE.
- `poc_revocable_cred_dies_on_link_cred_rotation.py` shows two things:
  - the unmodified reference *does* admit a valid revocable credential (derived from `d7-obj-credential-withdrawal-0x0a-refuse` by removing the spend: a ready-made missing vector);
  - one routine, owner-authored `link.cred` rotation turns it into `REFUSE WIRE_SIGNATURE`, while an eternal credential from the same issuer on the same chain still admits (control).

  "Rotating the cred key revokes every revocable credential" appears nowhere in the text: `SPEC-03:41` only promises that eternal credentials survive.

*Closed-enum wire members with no vectors at all:*

| Wire member | Vectors |
| --- | --- |
| `seallink-notary/1` `act_kind` ∈ {`contract-notarization`, `certified-copy`} | 0 |
| `seallink-statement/1` `root-cancel` | 0 |
| `seallink-statement/1` `root-rotate` | 1 REFUSE, 0 ADMIT |
| `seallink-owner-command/1` `session-terminate` | 0 |
| `seallink-owner-command/1` `policy-apply` | 1 REFUSE, 0 ADMIT |
| `seallink-termination/1` `termination_branch` ∈ {`issuer_only`, `both_together`} | 0 |

The sub-schemas are satisfiable (checked), so this is a coverage gap rather than a schema bug.

*Vacuous vector (sub-audit, re-verified).* `d14-h05-journaled-guardian-slot-reappointment-admit` claims "0x0d → 0x0e → active re-appointment succeeds". Its `0x0e` frame, however, commits `content_addr` where `SPEC-04:123` and `registry/opreturn-actions.json` require `id`. The reference leaves slot 1 `contested_burned`, and the case still passes as `ADMIT_WARD` (`poc_0x0e_vector_commits_content_addr.py`).

**Impact.** "39/39 object types exercised" holds only at the `type` level. The success-path semantics of a core lifecycle are unpinned: whether the issuer is checked at tip or at `h_anchor`, and the subject's live-origin status. Two 100 %-conformant implementations can therefore disagree on whether a licence is valid.

**Fix.**
- Add positive vectors for revocable credentials and acts (subject modes `key`, `name`, `origin`) and a cred-key rotation vector with the intended outcome.
- Add ADMIT and REFUSE vectors for each enum member listed above, and fix d14-h05.
- Add a speclint census that fails when any closed wire enum has no ADMIT-path case.
- Document the rotation semantics.

### H-3 — The parity, anti-loosening and evidence gates pass on sabotaged trees (sub-audit, re-verified)

**Claims.**
- `README.md:92` "`SL-ARCH-010` prose-vs-registry/schema parity" and `release.yml:147` "automated SL-ARCH-010 … parity".
- `conformance/floor.json:2` "prevents silent suite gutting or schema loosening".
- `tools/speclint.py:1547` "closed-schema … parity across all schemas".
- `release.yml:148` "71 live cold-observed verdicts … with `SHA256SUMS` and `artifact_sha256` verified".

**What runs.**
- The parity check is a few hand-picked substrings (`tools/speclint.py:1480-1606`). No code reads `creates_closure`/`retryable` or compares `max_bytes` against the prose.
- The floors compare totals only (`speclint.py:1736-1753`; `min_schema_checks` is 11950 against an actual 11955).
- The closed-schema audit matches only `type == "object"` (`speclint.py:1548-1567`).
- `--self-check` hashes whatever the unsigned, same-folder `SHA256SUMS` lists and never reads verdicts (`run_traces_regtest.py:5084-5109`).

**Reproduction** (`poc_ci_gates_vacuous.py`, in temp copies):
- **S1:**
  - Invert `creates_closure`/`retryable` on `SEAL_SPENT`, `GRANT_CLOSED` and `LOG_ENTRY_REVOKED` (contradicting `SPEC-06:202`).
  - Change SPEC-01's `seallink-log-fraud/1` limit from 262144 to 2621440 in prose only.
  - Delete all 4 `negative_schema_fixtures`.
  - Open `common.schema.json#/$defs/Outpoint` with `"type": ["object"], "additionalProperties": true`.

  Result: speclint prints `PASS: 0 errors`, and the wire layer now accepts an unknown member inside an Outpoint that the baseline refuses with `WIRE_MEMBER`.
- **S2:** null every recorded `SEAL_SPENT` verdict, delete `trace_08`, set `final_tip_height = 1`, and regenerate `SHA256SUMS`. Result: `--self-check` reports "PASS (… Trace 01/08 gates + SHA256SUMS + artifact_sha256 verified)" and `sha256sum -c` passes.

The sub-audit also ran all three verifier mutation modes on a tree that additionally makes the grant "exactly one of `issuer`/`parent`" rule always-true. They still killed 738/738, 645/645 and 313/313, so the schema loosening passes every release gate except the traces `artifact_sha256` staleness check, which a 2-line hash update clears.

**Impact.** The repository's headline "100 % prose↔schema↔registry↔code↔vector parity" and "live 8-trace proof" are not enforced. Regressions of exactly the kind B-1 and H-2 describe pass CI silently.

**Fix.**
- Diff every registry field that prose restates (closure and retry flags, `max_bytes`, locator lists, action flags) against machine-extracted prose tables.
- Pin per-file floors and per-fixture identities rather than totals.
- Audit closed schemas semantically (no `additionalProperties: true`, and `type` lists covered).
- Sign the evidence and re-assert the recorded verdicts and counts in `--self-check`.

---

## MEDIUM

### M-1 — Anchored-assent freshness uses an undefined `block_time`

**Evidence.**
- SPEC-05 §2.2 (`:46-49`) evaluates `issued_at ≤ ref_time < expires_at` against the "confirmed `block_time` of that anchor transaction": the `0x07` anchor, or the `0x01` grant anchor when there is no `0x07` (`seallink_verifier.py:10975-11001` → `:6698`).
- SPEC-02 §2.2 (`:67`) defines `block_times[h]` and name-update `block_time` as BIP-113 MTP, but never defines `ChainViewTx.block_time` (`chainview.schema.json:102` has no description).
- Namecoin RPC `blocktime` is the header `nTime`. The reference adapter stores `mediantime` (`nc_rpc_adapter.py:756-758`, `:971-976`, `:1030-1031`).

**Reproduction.** `poc_assent_mtp_anchor_time.py` uses the ADMIT vector `d7-r1c-multi-ward-contract-assents-admit` with assents signed at `T` and anchored one block later:
- header-time adapter → `ADMIT`;
- reference MTP adapter (`≈ T + 600 − 5·600`) → `REFUSE CONTRACT_ASSENT_INVALID`.

**Impact.**
- MTP lags wall-clock by about 50 min on Namecoin. Wallets that set `issued_at = now` and anchor within the hour create a contract whose anchor never validates; for grant-anchored contracts the grant must be reissued.
- Conformant adapters split on contract validity.

**Fix.** Define `ChainViewTx.block_time` normatively (MTP is the safer choice). Then either allow `issued_at ≤ ref_time + S_assent`, or require `issued_at ≤` the anchor MTP and add a wallet warning. Add a boundary vector.

### M-2 — Custody deadlock: name-key holders keep a perpetual `0x10` veto over governed recovery of a ward

**Evidence.**
- SL-ORIG-014 (`SPEC-04:202`) lets "the live active registration … with its active `owner_policy`" cancel any `0x0c`. The only exclusion is State 3.
- `_check_0x10_at_h` (`seallink_verifier.py:5182-5246`) has no slot, roster or halt condition. For a ward, the name keys belong to custodians, not to the subject.

**Reproduction.** `poc_ward_0x10_hostage.py`:
1. Start from trace-02 branch A (a person ward whose name is held by a 2-of-3 multisig).
2. Inject a disposer halt of the only active slot at h 750300. The verifier reports slot 1 `vacant`, so no one holds guardianship.
3. The disposer + arbiter `0x0c` at h 750400 is still cancelled by the name-key holders' `0x10` at 750500. B1 is restored, B2 gets `RECOVERY_FORBIDDEN`, and the recovery seal continues, so the veto can be repeated.

**Impact.**
- Custodians removed from guardianship (for example by a court) keep two powers: unilateral control of the ward's name, and a veto over the protocol's only remedy, which is rebinding the identity to a name held by new custodians.
- For person wards this lasts until majority. For **agent** wards (no majority) it lasts indefinitely; the institution's only exits are `capacity/1` (emancipation) or `end/1` (destroying the identity).
- `SPEC-04:248` discusses collusion spending the name, not the disabling of recovery.
- Changing `0x10` eligibility after freeze changes how historical automaton states are evaluated.

**Fix.** Choose one:
- (a) while `guardian_policy` is present and the origin is not autonomous, require that a `0x10` is co-authorised by `required("custody_change")` active slots at `h_cancel`;
- (b) make `0x0c` proposals backed by a newer roster revision non-cancellable by name holders.

In either case, document the residual risk.

### M-3 — The P2A dust floor is claimed as live-verified but never exercised

**Evidence.**
- `SPEC-02:158`, `:298` and `RUNNERS.md:216` fix a 240-unit P2A dust floor.
- `OPEN-QUESTIONS.md:16` (OQ-006) says live Trace 03 is "covering `minrelaytxfee = 0.001 NMC/1000 vB` and `240`-sat `P2A` dust floor".
- Both committed artifacts use **100,000 sat**: `p2a-regtest/observed-result.json` and `run_traces_regtest.py:2187-2190` (decoded from the trace-03 raw parent). The child pays a flat 500,000 sat, so the `minrelaytxfee` boundary is not exercised either (`poc_p2a_dust_evidence_gap.py`).

**Impact.** Disposable fast-revocation seals pre-sign to this floor and then **destroy** the key (SPEC-02 §6.3, SPEC-03 §2.5). If nc28.0's real P2A threshold differs, every such `tx_revoke` is non-standard and the seal cannot be repaired. The slow fallback (removing the entry by a cold-key manifest update) still works. Whether 240 is actually wrong was not testable here, because no binary was available; the confirmed part is the gap between claimed and actual evidence.

**Fix.** Add regtest assertions that a P2A output of exactly 240 is accepted in a 1p1c package and 239 is rejected as `dust`, and that a child fee of exactly `minrelaytxfee` is accepted. Until then, mark the constants as unverified.

---

## LOW

- **L-1 — Mutation claims.**
  - `CONFORMANCE.md:63` and `README.md:5` say "6-operator AST mutation audits … pass in CI".
  - `mutation_audit.py:697` has **4** operators, and `ci.yml:59` and `release.yml:60` run **3**. There is no `logic` floor.
  - Measured with `logic` on the adapter: **145/196 killed (74.0 %), 51 survived**, and 73 of the "kills" are uncaught exceptions. CI counts exceptions as kills (`:676`, no `--strict-semantic`). Survivors include active-chain confirmation (`nc_rpc_adapter.py:1703`) and chained-mempool discovery (`:1169`).
  - Fix: correct the claim; add `logic` with a floor; use `--strict-semantic` or report exceptions separately; add a "force-refuse at ADMIT" operator (`poc_mutation_claims.py`).
- **L-2 — Step-2 precedence.**
  - `SPEC-01:17` defines depth relative to the root, and `:18`/`:196` make trailing bytes `WIRE_JSON`.
  - The reference's pre-parse scan returns `WIRE_SIZE` for `{"a":1}` followed by 20 `[`, and for a syntax error that precedes a depth-17 region.
  - `jcs_negative` pins neither case.
  - Fix: specify the order or switch to root-relative depth, and add two vectors (`poc_depth_scan_precedence.py`).
- **L-3 — Regtest cap.** `SPEC-02:38` caps `voluntary_rebind_max_delay_blocks ≤ D − 1000` for every profile, but `SPEC-02:49` registers regtest with `D = 30` and a cap of 35000. `seallink_verifier.py:1496` silently exempts regtest. Fix: state the exemption, or fix the values (`poc_regtest_rebind_cap.py`).
- **L-4 — Release infrastructure.**
  - `deploy-site.yml:35-38` copies `ALLOWED_SIGNERS` from the workflow-ref checkout (the tag itself, or any ref on `workflow_dispatch`). `:61` claims the check is "against main's ALLOWED_SIGNERS", and there is no `environment:` gate. The sub-audit also emulated an attacker-signed tag that carries its own `ALLOWED_SIGNERS`: it passes the deploy-site sequence and fails release.yml's.
  - `build_site.py:648-656` silently drops archived releases that fail verification, which would also drop the `$id` schema URLs.
  - `build_bundle.py:244` advertises `--check` as "deterministic", but `:251-256` only checks size; a nondeterministic bundle passes twice with different digests.
  - Fix: fetch `ALLOWED_SIGNERS` from `origin/main` in deploy-site and add an environment gate; fail on archive-verification errors; build twice and compare digests (`poc_release_infra_claims.py`).
- **L-5 — `subject_scope_key` (sub-audit, re-verified).**
  - `SPEC-03:94-101` hashes the bare scope object, e.g. `SHA256(JCS({"host_id","section"}))`.
  - `seallink_verifier.py:431-454` hashes `{"scope": obj, "statement_kind": kind}`, and for `root-cancel` drops `override_id`, so two different overrides share one `seq` scope.
  - No vector covers it.
  - Fix: align the code to the prose, or the prose to the code, and add a vector (`poc_subject_scope_key.py`).
- **L-6 — Edge-rule drift (sub-audit, re-verified).**
  - FIDO2 with `rp_id = "localhost"`: the wire-step check (`seallink_ref.py:1445-1484`, called from `seallink_verifier.py:1812` without `expected_hosts`) accepts origin `https://evil.localhost`, which `SPEC-01:88` forbids.
  - A name-value push over 1023 bytes parses and later yields `NAME_VALUE_INVALID`, whereas `SPEC-02:130` requires `CHAIN_SCRIPT_UNSUPPORTED`. Such a script is consensus-invalid, so only adapter or presenter inputs are affected.
  - No vectors cover either (`poc_fido2_localhost_subdomain.py`, `poc_name_push_gt_1023.py`).

---

## Verified clean / consistent domains

- **Hash, commitment and signature constructions** (prose ↔ code ↔ vectors; recomputed from prose with stdlib only by sub-audit A and spot-checked):
  - three hashes and tagged hashing (74 records, 224 BIP-340 signatures);
  - JCS positive vectors;
  - salted commitments, including majority, initial-guardian and machine-clause;
  - guardian slot-bound approval digest;
  - 103-byte SSHSIG, including the real `ssh-keygen` signature;
  - p256 low-S; strict cofactorless ed25519; WebAuthn es256/eddsa messages; x25519 low-order rejection;
  - fsverity, `target_id`, `log_id` (including predecessors), log entry digests, RFC 9162 trees and proofs, SMT256;
  - salted sparse sets at depths 16/20/34, including a slot above 2^32;
  - journal `c(n)` steps;
  - IssuancePrep, `invocation_id`, `session_id`, `bucket_id`;
  - ScriptPolicy and CScriptNum compilation; the `0x02` batch;
  - Tier-2 BIP-143 sighash and Namecoin retarget/AuxPoW golden checks.
- **SLNK framing:** all frames, the 50-byte `0x0b`, the new 80-byte `0x13` (`cand_id ‖ b2_reg_txid ‖ vout_le16 ‖ delay_le32 ‖ 0x00`) and the `0x14` vout layout match `registry/opreturn-actions.json`. The criticality decoder enforces `9 ≤ len ≤ 83` and direct pushes only.
- **Wire precedence** among `WIRE_DUPLICATE`, `WIRE_VALUE`, `WIRE_NUMBER` and `WIRE_STRING` matches SPEC-01 §7 for all 21 edge inputs probed. The only exception is L-2.
- **SL-IDEN-008:** renewals that republish the same `m` cause no `MANIFEST_ROLLBACK`, and manifest resolution is never historical (no stateful/stateless split).
- **Namecoin facts relied on:**
  - expiry `H < h + D`;
  - one name input and one name output, nVersion `0x7100`;
  - `MIN_FIRSTUPDATE_DEPTH = 12`;
  - `H − 2017` retarget;
  - high-S BIP-66 is consensus-valid;
  - Tier-2 MTP window `sorted(w)[len//2]` with a 2-hour future bound.
- **`registry/actions.json` flags** are coherent with SPEC-06 §1.3/§5 and SPEC-04 event-class derivation.
- **Suite counts:** module-tag counts match the README (matrix 85/2/1/1/1; security 1331/146/70/71/64/64). `security-conformance.json` has 1,746 unique ids, 0 unregistered codes and 0 conflicting duplicate inputs (3 benign duplicate pairs).
- **Genuinely enforced CI** (sub-audit B):
  - 90/90 refusal codes executed, with coverage built only from matching results;
  - core cases run with `["core"]`;
  - release.yml verifies tags against `origin/main:ALLOWED_SIGNERS`;
  - metaschema validation;
  - mutation site floors;
  - exact-count floors catch plain deletions (but not swaps; see H-3);
  - vector generation is deterministic under a fixed `PYTHONHASHSEED`.

## Hypotheses examined and dropped (not findings)

- **Renewal-induced `MANIFEST_ROLLBACK`.** Refuted.
- **Unsatisfiable notary `details` sub-schemas.** Refuted: schema-valid; they fail only at the signature.
- **`0x13` B2 expiry inside the window bricking the origin.** Avoidable: renewals of B2 are permitted.
- **Same-`seq` divergent checkpoints causing a log split.** Requires a non-identical RBF, which SPEC-05 §8 forbids.
- **`status_seal` single point of failure.** Real, but explicitly accepted ("Institutional DoS boundary", `SPEC-04:251`). Not filed.
- **Custodian history inflation defeating `0x0c` recovery.** Refuted: with 4 injected policy-alternating updates and `max_history_steps` scaled to 6, B3 is still promoted.
- **Owner-policy rotation by name holders freezing ward status.** Not demonstrated: `verify_origin_and_status` still reports `ward`. M-2 is limited to the demonstrated veto.
- **The reference verifier failing to admit valid revocable credentials.** Refuted: it admits them (H-2 is a vector gap).
- **Python `ChainView.apply_patch` not implementing RFC 7396** (sub-audit C). True, but all 27 trace checks pass under both semantics, so there is no outcome impact. Noted only.
- **Release workflow tag/commit mismatch on a force-moved tag** (sub-audit B). Not reproducible offline. Dropped.

---

## Executive verdict — **NO-GO for `v1.0.0-rc1`**

The protocol core is in better shape than the evidence around it.

**What holds up:**
- No false-ADMIT, no signature bypass and no consensus misreading of Namecoin was found in the shipped reference.
- Every SLNK byte layout, including the new 80-byte `0x13`, is consistent end to end.
- The cryptographic constructions recompute from prose with no other dependency.

**Why `rc1` is still NO-GO:**
- **The freeze gate cannot be met.** The project's own pre-`rc1` gate requires a blind clean-room implementation, built only from `spec/` + `schemas/` + `registry/` + `RUNNERS.md`, to pass 100 % of the vectors. That is currently impossible:
  - the normative text contradicts the vectors on two byte formulas (B-1, both introduced or left stale by draft.17 changes);
  - the documented runner contract does not describe 172 of 1,836 cases, and its schema validates nothing (B-2).
- **Core flows depend on undocumented semantics.**
  - Human-ward guardianship depends on an undocumented, locally fabricated time oracle (H-1).
  - Contract assent validity depends on an undefined `block_time` (M-1).
  - The `revocable` lifecycle has no positive conformance coverage at all (H-2).
- **The headline assurances are mostly self-assertion.** The CI gates behind "100 % parity" and "live 8-trace proof" pass on sabotaged trees (H-3, L-1).

None of these is hard to fix. B-1 is a handful of prose edits. B-2 and H-2 are mechanical regeneration plus new vectors. H-1 and M-1 each need one explicit normative decision. M-2 needs one governance decision.

**Path to GO:** fix B-1, B-2, H-1, H-2 and H-3; decide M-1 and M-2; rerun a blind port of *draft.17*, not draft.16, against the corrected contract; then tag `rc1`.
