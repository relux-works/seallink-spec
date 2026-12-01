# SealLink `v1.0.0-draft.17` — Cold-Start Generalist Pre-`rc1` Freeze Audit

| | |
| --- | --- |
| Base | `main` @ `42cffe8ab9d2e207ffaab8b6b9e406068df43995` (tree `d722b48f95dd769fd5709e415096d4db0de29c70`, verified) |
| Branch | `audit/draft17-cold-generalist` |
| Scope | `SPEC-00`–`SPEC-07`, `PROFILE-{mail,agent,artifact}-v1`, 10 registries, 15 schemas + `chainview.schema.json`, `vectors/*` + `RUNNERS.md`, reference code (`seallink_ref.py`, `seallink_verifier.py`, `nc_rpc_adapter.py`), CI/conformance tooling and workflows |
| Environment | Python 3.14.4, jsonschema 4.19.2 (CI pins 3.12 / ≥4.23). Baseline `tools/speclint.py --require-jsonschema` → `PASS: 0 errors` (27.8 s). No `namecoind` binary was available, so no new live-chain claims are made. |
| Artifacts | This report, `poc_*.py` (each exits **1** when the defect reproduces, **0** otherwise), `logs/` |

**Rules applied.** Every finding below was reproduced against the unmodified base commit with a runnable script in this directory. Hypotheses that could not be demonstrated were dropped (listed at the end as *not findings*). Severity reflects **how painful the issue is to fix after `v1.0.0` freezes**, not how hard it is to fix today. Several fixes are one-line prose edits, and they still have to land before a tag.

---

## Summary

| ID | Severity | Title | PoC |
| --- | --- | --- | --- |
| H-1 | HIGH | `FencedJournal` `c(0)` has three incompatible definitions; only the undocumented code formula matches the golden vectors | `poc_journal_c0_formula.py` |
| H-2 | HIGH | SL-ORIG-010 "credible UTC interval" is a hidden ChainView input that the reference adapter fabricates from the local clock (`now ± 60 s`) | `poc_hidden_credible_utc_oracle.py` |
| H-3 | HIGH | The `revocable` lifecycle (credentials and notary acts) has **zero** positive vectors; CI passes with a verifier that refuses every valid one. Several other closed-enum wire members have no vectors at all | `poc_revocable_lifecycle_untested.py`, `poc_revocable_cred_dies_on_link_cred_rotation.py` |
| H-4 | HIGH | The clean-room runner contract (`RUNNERS.md` + `runner-contract.schema.json`) does not describe the vectors: 172/1,836 cases change outcome when run as documented (one becomes a false ADMIT), and the schema validates nothing | `poc_runner_contract_divergence.py`, `runner_contract_tools/` |
| M-1 | MEDIUM | Anchored-assent freshness is compared against an undefined `ChainViewTx.block_time`. The reference uses BIP-113 MTP, so assents anchored promptly are refused permanently, while a header-time adapter admits them | `poc_assent_mtp_anchor_time.py` |
| M-2 | MEDIUM | Custody deadlock: a ward's **name-key holders** keep a perpetual `0x10` veto over governed `0x0c` recovery, even with zero active guardian slots. For agent wards this never ends | `poc_ward_0x10_hostage.py` |
| M-3 | MEDIUM | The normative 240-unit P2A dust floor is claimed as live-verified, but every committed regtest artifact uses 100,000 sat. Disposable seal keys are destroyed after pre-signing | `poc_p2a_dust_evidence_gap.py` |
| L-1 | LOW | "6-operator AST mutation audits … pass in CI" is false: the tool has 4 operators and CI runs 3. The omitted `logic` operator kills 74 % on the adapter, and exceptions count as kills | `poc_mutation_claims.py` |
| L-2 | LOW | Step-2 `WIRE_JSON` vs `WIRE_SIZE` precedence is unpinned, and the reference counts brackets *after* the root closes as nesting depth | `poc_depth_scan_precedence.py` |
| L-3 | LOW | The normative regtest profile violates SPEC-02's own `voluntary_rebind_max_delay_blocks <= D − 1000` cap, and the code exempts regtest without saying so | `poc_regtest_rebind_cap.py` |

<!-- AGENT-FINDINGS-PLACEHOLDER -->

**BLOCKER count: 0.** No false-ADMIT, signature bypass, or irreversible on-chain wire-format defect was found. The verdict at the end is still **NO-GO** for `rc1`, because H-1 means the project's own pre-`rc1` gate cannot be met, and H-2, H-3 and M-1 leave core verdicts undetermined by the normative text.

---

## HIGH

### H-1 — `FencedJournal` `c(0)` is defined three incompatible ways; only the undocumented code formula reproduces the golden vectors

**Contradiction (`SL-ARCH-010`).**

| Source | Formula |
| --- | --- |
| `spec/SPEC-06-grants-and-delegation.md:199` (normative) | `c(0) = H_tag("seallink-journal/1", journal_id ‖ UTF8(network) ‖ 0x00 ‖ genesis)` |
| `vectors/RUNNERS.md:70`, `:210`; `CHANGELOG.md:16` (the clean-room contract) | `c(0) = SHA256("seallink/journal-init/v1" ‖ journal_id ‖ network ‖ genesis)` |
| `tools/seallink_ref.py:162-171` (generated every vector) | `c(0) = H_tag("seallink-journal/1", journal_id ‖ genesis ‖ UTF8(network))` |

**Reproduction.** `python3 poc_journal_c0_formula.py` recomputes `vectors/wire-jcs-and-hashes.json → journal_commit_vectors.c0` (`9131232c…`) with all three formulas. Only the code formula matches. The prose gives `5fed19ca…` and RUNNERS gives `07d0ad0c…`.

**Impact.**
- Every `c(n)` chains from `c(0)`. That includes the `prev_commitment` values asserted in trace-01, trace-03 and trace-04 journal writes, and the `expect_head_commitment` / `witness_commitment` values in `security-conformance.json`.
- A port written "strictly from `spec/`, `schemas/`, `registry/`, and `vectors/RUNNERS.md`" (`OPEN-QUESTIONS.md:21`, the pre-`rc1` blind dual-impl gate) fails all of these whichever document it trusts. The chain-bound `c(0)` is new in draft.17 (D17-B11), so none of the 7 draft.16 clean-room ports ever exercised it.
- After freeze, the frozen prose, frozen runner contract and frozen vectors would contradict each other on a byte-level formula. Any change would break persisted journals and external CAS witness heads.

**Minimal fix.** Pick one formula, preferably the code's, since it already generated every vector. Update `SPEC-06 §6`, `RUNNERS.md:70/:210` and the CHANGELOG line to match it verbatim. Then add a speclint check that recomputes `journal_commit_vectors.c0` from a formula string kept in a single place.

### H-2 — SL-ORIG-010's "credible UTC interval" is a hidden normative input, fabricated by the reference adapter from the local clock

**Evidence.**
- `tools/seallink_verifier.py:4921-4938` refuses **every live** evaluation of a `person` ward that carries `majority_commitment` with `GUARDIAN_TIME_BOUNDARY` unless `ChainView.credible_utc_interval` is present.
- The field appears nowhere in the normative ChainView field table (`spec/SPEC-02-ledger-and-names.md:54-68`), in `SPEC-04`, `RUNNERS.md`, `OPEN-QUESTIONS.md` or `CONFORMANCE.md`. It is only an undocumented property in `conformance/schemas/chainview.schema.json:223`.
- `OPEN-QUESTIONS.md:12` (OQ-001) says the trusted time-interval oracle is **open** and implementations must "fail closed … whenever credible UTC bounds cannot be established". `SPEC-04:168` says MTP and local time are "never sufficient alone".
- The reference cold observer nevertheless fabricates the interval unconditionally, on mainnet too: `tools/nc_rpc_adapter.py:1897` and `:2095`, `credible_utc_interval = [decision_now − 60, decision_now + 60]`.

**Reproduction.** `python3 poc_hidden_credible_utc_oracle.py` takes the live person-ward vector `disposer-rotation-with-new-vacant-admits`. With the adapter-style interval it returns `ADMIT_WARD`. With the same chain, minus the undocumented field (a spec-following adapter), it returns `REFUSE GUARDIAN_TIME_BOUNDARY`.

**Impact.** This is the flagship human-guardianship flow (SPEC-04 §4–§5):
- Any implementation that follows the prose refuses every live guardian action for every human minor.
- The reference stack admits them on local wall-clock alone.
- Identical chains therefore yield different verdicts in production.

Freezing either behaviour without writing it down locks in a split.

**Minimal fix.** Choose one of the following before the tag:
- (a) Make it normative: add `credible_utc_interval` to the SPEC-02 §2.2 table and define its v1.0 source (for example, "local monotonic UTC ± `S_utc`, `S_utc = 60 s`, verifier-owned"). Mark OQ-001 as resolved for v1.0, and mention it in RUNNERS §2.
- (b) Keep OQ-001 open and remove the fabrication from `nc_rpc_adapter.py`. This makes human-ward admission fail closed, as documented.

### H-3 — The `revocable` lifecycle has zero positive conformance vectors; CI accepts a verifier that never admits one

**Evidence.**
- Across all nine vector suites, every `seallink-credential/1` and `seallink-notary/1` with `lifecycle = "revocable"` (9 cases) expects `REFUSE`. There is no `ADMIT`.
- These are two of the three lifecycles of SPEC-05 §4.1 (`:94`) and §5.2 (`:126`).

**Reproduction 1** (`python3 poc_revocable_lifecycle_untested.py`, about 35 s):
- In a temp copy, `Tier1Verifier` is patched to return `REFUSE SEAL_UNAVAILABLE` immediately after a revocable credential's or revocable notary act's seal has been verified *unspent*. In other words, every valid one is refused.
- The exact CI gate `tools/speclint.py --require-jsonschema` still prints `PASS: 0 errors`.
- The mutation audit cannot catch this either, because none of its operators mutates toward false-REFUSE.

**Reproduction 2** (`python3 poc_revocable_cred_dies_on_link_cred_rotation.py`):
- (a) The unmodified reference does admit a valid revocable credential. It is derived from `d7-obj-credential-withdrawal-0x0a-refuse` by deleting the seal spend, which gives a ready-made missing vector.
- (b) One routine, owner-authored `SIGHASH_ALL` rotation of the issuer's `link.cred` (no compromise, no `0x0b`) turns that credential into `REFUSE WIRE_SIGNATURE`. Meanwhile an `eternal` credential from the same issuer on the same chain still admits (control case).
- So "rotate the cred key" silently means "revoke every outstanding revocable credential". `SPEC-03:41` ("Per-role history isolation") promises survival only for eternal credentials. No text warns issuers about this, and no vector pins it either way.

**Same census, other closed-enum wire members with no vectors at all:**

| Wire member | Cases |
| --- | --- |
| `seallink-notary/1` `act_kind` ∈ {`contract-notarization`, `certified-copy`} | 0 |
| `seallink-statement/1` `root-cancel` | 0 |
| `seallink-statement/1` `root-rotate` | 1 REFUSE, 0 ADMIT |
| `seallink-owner-command/1` `session-terminate` | 0 |
| `seallink-owner-command/1` `policy-apply` | 1 REFUSE, 0 ADMIT |
| `seallink-termination/1` `termination_branch` ∈ {`issuer_only`, `both_together`} | 0 |

Their sub-schemas are satisfiable (checked), so this is a coverage gap, not a schema bug.

**Impact.** The claim "39/39 object types exercised" is true only at the `type` level. The success-path semantics of a core lifecycle are not pinned, for example "issuer verified at tip vs. at `h_anchor`" and the subject's live-origin status. Two conformant implementations can therefore disagree on whether a licence or certificate is valid, and both will still score 100 %. Once deployed, that divergence is a compatibility break to repair.

**Minimal fix.**
- Add positive vectors for revocable credentials and notary acts, covering subject modes `key`, `name` and `origin`, plus a `link.cred`-rotation vector with whichever outcome is intended.
- Add at least one ADMIT and one REFUSE vector for each closed-enum member above.
- Add a speclint census that fails when any closed enum in a wire schema has no ADMIT-path case.
- State the rotation consequence in SPEC-03 §1.2 / SPEC-05 §4.1, or change the semantics.

### H-4 — The clean-room runner contract does not describe the vectors: 172 of 1,836 cases change outcome when run as documented, and the runner-contract schema validates nothing

**Evidence.**

*Schema vacuity.* In `schemas/runner-contract.schema.json`, all **558** per-runner `inputs` property schemas are `{}`. The typed `JournalSeed`, `Bundle`, `ExecutorCfg` and `LogCtx` definitions exist but are never `$ref`'d. So the "runner-contract Draft 2020-12 schema validation enforced by `tools/speclint.py`" (README) only checks case envelopes.

*Key-name divergences* (documented names are never used; the verifier reads the undocumented ones):

| Location | `RUNNERS.md` documents | Vectors and verifier use |
| --- | --- | --- |
| `executor_cfg` (`RUNNERS.md:75`) | `executor_pin`, `service_type` (never used) | `pin` (324×; read at `seallink_verifier.py:10247/10295`); `name`/`key` (386× each; compared at `:10436`) |
| bundle (`RUNNERS.md:73`) | `assents[]` | `contract_assents` (48×; read at `:11004`) |
| bundle | `member_proof` | `member_proofs` (4×) |
| bundle | `notary_acts[]` | `notary_act` + `notary_anchor_txid` |
| bundle | — (undocumented) | `contract_anchor_txid` (read at `:10979`) |
| `runtime_config_sha256` | bundle-level | read only from `executor_cfg` (`:11112`) |

*Hidden scenarios.* `journal_cas_fence` is documented as one scenario whose only input is `journal_id` (`RUNNERS.md:190`). In fact it dispatches **19** undocumented Python-only scenarios through `inputs.mode` (`tools/build_security_suite.py:1272`). Some of them call private functions, monkey-patch `append`, or build fixtures in Python, so no vector data describes them.

*Other undocumented or misnamed inputs:*
- Journal-seed fields that are not documented at all: `witness_readable`, `nonces` (a map), `migrations_applied`, and closures keyed only by an internal key.
- `external_witness` uses `{pos, commitment}`, while the contract documents `{witness_pos, witness_commitment}`.
- `log_checkpoint.is_head` silently defaults to `true`.
- Undocumented runner inputs: `log_checkpoint.expected_log_id`, `init_verifier.binding_profile`, `issuer_role.require_custody_chain` and `statement.expected_rp_id`.
- `opreturn_decode` appears in the security suite with `script_pubkey_hex`, but is documented as matrix-only with `script_hex`.
- The security suite has 43 runners, not the documented 42.
- Direct suites use `input_hex`/`input_utf8`, while `RUNNERS.md:203-204` documents `raw_hex`/`raw_utf8`.

*ABI validated only on the happy path.* speclint validates `ChainViewSnapshot` only for ADMIT cases (`tools/speclint.py:1190-1196`). **18** REFUSE cases (excluding `chain_obs`) carry top-level chains that violate `chainview.schema.json`. Examples:
- `branch-name-non-str-script`: `output_script_hex: 123` → `CHAIN_SCRIPT_UNSUPPORTED`
- `d10-l1-migration-mempool-only-predecessor-spend-refuse`: `confirmed_height: null`, which SPEC-02 §2.2 says is never null
- `d12-mut-cp-missing-block-hash-chain-unhealthy`: a confirmed tx without `block_hash` → `CRED_ANCHOR_MISSING`

Their expected codes are reproducible only by an implementation that does *not* validate its own declared ABI.

**Reproduction.**
- `python3 poc_runner_contract_divergence.py` prints the schema vacuity, the key census, the mode list, and three outcome flips. One flip is a **false ADMIT**: `d7-contract-bad-0x07-anchor-refuse` goes from `REFUSE CHAIN_FRAME_INVALID` to `ADMIT` when the undocumented `contract_anchor_txid` is not supplied.
- `runner_contract_tools/bulk.py` (see its README) re-runs every case after restricting inputs to exactly what RUNNERS.md documents. Baseline mismatches: 0. **Flips: 172 / 1,836 (9.4 %)**, including 8 of the 90 matrix refusal codes, 65 `invocation`, 32 `session_lifecycle`, 17 `commit_edge`, 15 `journal_cas_fence` and all 11 `two_phase_commit` cases. Log: `logs/runner_contract_cleanroom_no_namekey.log`.
- This measurement was first produced by a delegated sub-audit and then re-executed and spot-checked by hand for this report.

**Impact.**
- The `vectors` maturity claim (CONFORMANCE §4) and the pre-`rc1` blind dual-impl gate (`OPEN-QUESTIONS.md:21`) assume an independent implementer can execute the vectors from the documented contract. They cannot. They would have to reverse-engineer `tools/build_security_suite.py`, which is exactly what the gate forbids.
- RUNNERS.md is marked `Status: decided`. Freezing it alongside vectors that contradict it fixes the contradiction in place.

**Minimal fix.**
- Generate the RUNNERS.md input tables and `runner-contract.schema.json` from the runners' actual input readers, so there is one source of truth.
- `$ref` the typed definitions per runner with `additionalProperties: false`, and have speclint validate every case's `inputs`.
- Turn the `journal_cas_fence` modes into data-described cases, or move them out of `vectors/` into a Python unit-test suite.
- Settle on one spelling per key.

---

## MEDIUM

### M-1 — Anchored-assent freshness uses an undefined `block_time`; the reference's MTP choice permanently refuses promptly anchored assents

**Evidence.**
- SPEC-05 §2.2 (`spec/SPEC-05-contracts-and-credentials.md:46-49`) evaluates `issued_at ≤ ref_time < expires_at` against "the confirmed `block_time` of that anchor transaction". The anchor is the `0x07` contract anchor, or the `0x01` grant anchor when no `0x07` exists (`tools/seallink_verifier.py:10975-11001` → `:6698`).
- SPEC-02 §2.2 (`:67`) defines `block_times[height]` and name-update `block_time` as BIP-113 MTP, but never defines `ChainViewTx.block_time`. `chainview.schema.json:102` has no description.
- Namecoin/Bitcoin RPC `getrawtransaction … "blocktime"` is the header `nTime`. The reference adapter instead stores `mediantime` (`tools/nc_rpc_adapter.py:756-758`, `:971-976`, `:1030-1031`).

**Reproduction.** `python3 poc_assent_mtp_anchor_time.py` uses the ADMIT vector `d7-r1c-multi-ward-contract-assents-admit`. Parties sign at `issued_at = T` and anchor one block later:
- A header-time adapter (`T + 600`) gives `ADMIT`.
- The reference MTP adapter (≈ `T + 600 − 5·600`) gives `REFUSE CONTRACT_ASSENT_INVALID`.

**Impact.**
- MTP lags wall-clock by about 5 block intervals (~50 min on Namecoin). Any wallet that sets `issued_at = now` and anchors in the next hour produces a contract whose anchor can **never** validate, because the anchor time is immutable.
- The trap is worse for contract-bound grants without `0x07`: the grant must be reissued with a new seal.
- Two adapters that both follow the spec disagree on contract validity.

**Minimal fix.**
- Define `ChainViewTx.block_time` normatively. MTP is the safer choice because miners can skew it less.
- If MTP is kept, either allow `issued_at ≤ ref_time + S_assent` with a fixed tolerance (e.g. 7200 s), or state explicitly that `issued_at` must be ≤ the anchor block's MTP, with a wallet warning.
- Add a boundary vector.

### M-2 — Custody deadlock: name-key holders keep a perpetual `0x10` veto over governed recovery of a ward

**Evidence.**
- SL-ORIG-014 (`spec/SPEC-04-origin-and-guardianship.md:202`) lets "the live active registration … with its active `owner_policy`" cancel any `0x0c` with `0x10`. The only condition is "PROVIDED the origin was NOT in State 3".
- The implementation (`tools/seallink_verifier.py:5182-5246`, `_check_0x10_at_h`) has no condition on guardian slots, rosters or halts. For a ward, the name keys are held by custodians, not by the subject.

**Reproduction.** `python3 poc_ward_0x10_hostage.py`:
1. Start from trace-02 branch A, a person ward whose name is held by a 2-of-3 multisig.
2. Inject a disposer halt of the ward's only active guardian slot at h 750 300. The verifier reports slot state `vacant`, so nobody holds guardianship.
3. The institution's disposer + arbiter `0x0c` at h 750 400 is still cancelled by the name-key holders' `0x10` at h 750 500. B1 is restored, the B2 candidate gets `RECOVERY_FORBIDDEN`, and the recovery seal continues, so the same veto can be replayed against every later `0x0c`.

**Impact.**
- Custodians who have been removed from guardianship (for example by a court) but still hold the ward's name keys keep two powers:
  - (i) unilateral control of the ward's ledger name (renewal, value updates, transfer), which is inherent to Namecoin;
  - (ii) a veto over every institutional rebinding of the identity to a fresh name controlled by new custodians, which is the protocol's only remedy for (i).
- For a **person** ward this lasts until calendar majority (State 3). For an **agent** ward there is no majority, so it lasts indefinitely. The institution's only exits are `capacity/1` (emancipating the agent) or `end/1` (destroying the identity).
- SPEC-04 §7 (`:248`) acknowledges that 2-party collusion can *spend* the name, but not that it disables the recovery remedy.
- Changing who may sign `0x10` after freeze changes how historical automaton states are evaluated.

**Minimal fix.** Choose one of the following:
- (a) While `guardian_policy` is present and the origin is not autonomous, a `0x10` is valid only if it is also authorised by `required("custody_change")` active guardian slots at `h_cancel`, for example a guardian-approved `seallink-statement/1` whose digest the `0x10` commits to.
- (b) Let `0x0c` proposals from the disposer + arbiter that carry a `0x0f`-anchored roster revision `> r_cancel` be non-cancellable by name holders.

In either case, document the remaining risk in SPEC-04 §7.

### M-3 — The normative 240-unit P2A dust floor is claimed as live-verified but never exercised

**Evidence.**
- `spec/SPEC-02-ledger-and-names.md:158` and `:298` and `RUNNERS.md:216` fix a P2A dust floor of 240 base units.
- `OPEN-QUESTIONS.md:16` (OQ-006) states that the live Trace 03 run is "covering `minrelaytxfee = 0.001 NMC/1000 vB` and `240`-sat `P2A` dust floor".
- Both committed artifacts build the P2A output with **100 000 sat**: `conformance/p2a-regtest/observed-result.json` (`p2a_value_sat: 100000`) and `conformance/traces-regtest/run_traces_regtest.py:2187-2190`. Decoded from `observed-traces.json`, trace-03 has `truc_v3_p2a_parent_raw_hex` with a P2A output of `[100000]`. The child also pays a flat 500 000-sat fee, so the claimed `minrelaytxfee` boundary is not exercised either.

**Reproduction.** `python3 poc_p2a_dust_evidence_gap.py` decodes the committed raw transactions.

**Impact.**
- Disposable fast-revocation seals for `sets.auth`, `sets.devices` and `sets.members` pre-sign `tx_revoke` to this floor and then **destroy** the seal key (SPEC-02 §6.3, SPEC-03 §2.5). If nc28.0's real P2A dust threshold differs (for example, if Namecoin scaled `dustrelayfee` the way it scaled `minrelaytxfee`), every such revocation is non-standard, and no individual seal can be fixed.
- The slow fallback (removing the entry through a cold-key manifest update) still works, which is why this is MEDIUM rather than HIGH.
- Whether 240 is actually wrong could not be tested here, because no binary was available. What is confirmed is the gap between the claimed evidence and the actual evidence.

**Minimal fix.**
- Add a regtest assertion that a TRUC v3 parent with a P2A output of exactly 240 is accepted in a 1p1c package and one with 239 is rejected as `dust`.
- Assert the real `minrelaytxfee` boundary with a child fee of exactly the minimum.
- Until then, change OQ-006 to say these constants are unverified.

---

## LOW

### L-1 — Overstated mutation-audit assurance
- `CONFORMANCE.md:63` (the `prose → vectors` maturity criterion) and `README.md:5` claim "6-operator AST mutation audits … pass in CI".
- `tools/mutation_audit.py:697` has **4** operators. `.github/workflows/ci.yml:59` and `release.yml:60` run **3** (no `logic`), and `conformance/floor.json` has no `logic` floor.
- `python3 poc_mutation_claims.py` runs the omitted operator on the smallest target. Measured result: **145/196 killed (74.0 %), 51 survived**, and 73 of the "kills" are uncaught exceptions. CI also counts exceptions as kills because it does not pass `--strict-semantic` (`mutation_audit.py:676`). Survivors include guards in active-chain confirmation (`L1703`) and chained-mempool discovery (`L1169`) of the cold observer.
- Separately (H-3), no operator targets false-REFUSE.
- **Fix:** correct the claims; add `logic` with a floor (or document it as advisory); run `--strict-semantic` or report exceptions separately; add a "force-refuse at ADMIT sites" operator.

### L-2 — Step-2 `WIRE_JSON` / `WIRE_SIZE` precedence is unpinned and deviates from SL-WIRE-001's depth definition
- `SPEC-01:17` defines depth relative to the root ("each *nested* object/array increments depth"), and `SPEC-01:18`/`:196` make trailing bytes `WIRE_JSON`.
- The reference's pre-parse lexical scan returns `WIRE_SIZE` for `{"a":1}` followed by 20 `[`, which is depth 1 plus trailing garbage. It also returns `WIRE_SIZE` for a syntax error that occurs *before* a depth-17 region.
- `jcs_negative` contains only well-formed deep documents, so no vector pins this ordering. A streaming parser legitimately returns `WIRE_JSON` here, so CONFORMANCE §2.1's "exact first refusal code" is undetermined for such inputs. `poc_depth_scan_precedence.py` shows this.
- **Fix:** state the order explicitly ("BOM/UTF-8 → lexical container depth over the whole byte stream → syntax") or switch to root-relative depth, and add two vectors.

### L-3 — The normative regtest profile violates the normative rebind cap
- `SPEC-02:38` caps `voluntary_rebind_max_delay_blocks ≤ D − 1000` for every registered profile, with no exemption. `SPEC-02:49` registers regtest with `D = 30` and a cap of 35 000.
- `seallink_verifier.py:1496` silently exempts regtest. On regtest, the minimum 144-block `0x13` window always outlives B1's 30-block expiry, which contradicts the stated invariant. `poc_regtest_rebind_cap.py` shows this.
- **Fix:** add "(non-regtest profiles)" to the rule, or set regtest values consistently.

---

## Verified clean / consistent domains

These were checked and found consistent across prose, code and vectors; no finding is filed for them:
- **Hash and structure constructions match prose and code:**
  - three hashes and tagged hashing;
  - `clause_commit`;
  - guardian slot-bound approval digest (`seallink-guardian-approval/1`);
  - sparse-set slot PRF and positional masks (`seallink-set-slot/1`, `seallink-set-mask/1`);
  - `log_id`, `log_entry_digest`, `checkpoint_state_id` (excludes only `prev_log_outpoint`) and `C_i` leaves (`uint64_be(seq) ‖ state_id`);
  - SMT empty, leaf and node tags.
- **SLNK frames:** `0x0b` (50 B) and the new 80-byte `0x13` encode and decode exactly as specified. The layout is `cand_id ‖ b2_reg_txid (display order) ‖ vout_le16 ‖ delay_le32 ‖ 0x00`, and the per-action locator allowlists match `registry/opreturn-actions.json`. The criticality decoder enforces `9 ≤ len ≤ 83` and direct pushes only, and PUSHDATA1 for payloads of 75 bytes or less is rejected as non-minimal.
- **Wire-pipeline precedence** among `WIRE_DUPLICATE`, `WIRE_VALUE`, `WIRE_NUMBER` and `WIRE_STRING` matches SPEC-01 §7 for all 21 edge inputs probed (malformed numerics deferred past duplicates, `null` beating numerics, `-0`, 17-digit integers, escaped duplicate keys, `NaN`, lone surrogates). The only exception is L-2.
- **SL-IDEN-008 manifest monotonicity:**
  - routine Namecoin renewals that republish the same `m` cause no spurious `MANIFEST_ROLLBACK`;
  - manifest resolution is never historical, so stateful and stateless verifiers cannot diverge on it.
- **Namecoin consensus facts relied on by the spec:**
  - name expiry `H < h + D`, i.e. renewal must confirm by `h + D − 1`;
  - one name input and one name output per tx, nVersion `0x7100`;
  - `MIN_FIRSTUPDATE_DEPTH = 12`;
  - `H − 2017` retarget (Art Forz fix);
  - high-S BIP-66 accepted by consensus.
- **`registry/actions.json` flags** are coherent with SPEC-06 §1.3, §5 and the SPEC-04 event-class derivation. `agent/session` (`requires_contract`) correctly derives `contract_assent`.
- **`security-conformance.json` structure:** 1746 unique ids, 0 unregistered expected codes, and 0 conflicting expectations among identical inputs (there are 3 harmless duplicate-input pairs).
- The reference verifier admits a valid revocable credential (H-3 is a vector gap, not a latent reference bug).

## Hypotheses examined and dropped (not findings)
- **Renewal-induced `MANIFEST_ROLLBACK`.** Refuted: an equal `seq` with an equal hash is accepted.
- **Unsatisfiable notary `details` sub-schemas** (`contract-notarization`, `certified-copy`). Refuted: both are schema-valid and fail only at the signature.
- **`0x13` B2 expiry inside the quiet window causing an unrecoverable brick.** Operationally avoidable: B2 renewals are permitted by the invariance rule.
- **Two different confirmed checkpoints at the same `seq` causing a log split.** Requires a non-identical RBF by the operator, which SPEC-05 §8 already forbids.
- **`status_seal` single point of failure.** A malformed or malicious spend permanently bricks the origin, with no recovery path. This is real, but it is explicitly documented as an accepted risk ("Institutional DoS boundary", `SPEC-04:251`), so it is noted here and not filed.
- **Ward-name history inflation by custodians defeating `0x0c` recovery** (pushing B1 past `max_history_steps` or the automaton's iteration bound). Refuted: on trace-02 branch B with 4 injected owner-policy-alternating updates and `max_history_steps` scaled to 6 (below the 7 updates), the recovered binding B3 is still promoted. Superseded-lineage walks are isolated.
- **Owner-policy rotation by name-key holders freezing ward status.** Not demonstrated: `verify_origin_and_status` still reports `ward` after the rotation, so no claim is made (M-2 is limited to the demonstrated veto).
- **Tier-2 SPV MTP window.** Consistent: `sorted(window)[len//2]` matches `GetMedianTimePast`, and the 2-hour future bound and `H − 2017` retarget anchor are present.

<!-- VERDICT-PLACEHOLDER -->
