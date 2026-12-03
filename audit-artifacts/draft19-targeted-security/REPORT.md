# SealLink `v1.0.0-draft.19` Targeted Security Re-Audit Report

- **Target Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Commit / Tag:** `v1.0.0-draft.19` @ `fe8cc226fa1f4105bb15206e7299936c70227b0c` (tree `efbe61b3b3217a58894163782efe01b04629dc6e`)
- **Audit Branch:** `audit/draft19-targeted-security-agy`
- **Verification Runtime:** Python `3.11` with `jsonschema 4.26.0` (strict Draft 2020-12 enabled; zero repository files modified outside `audit-artifacts/draft19-targeted-security/`)
- **Reproducibility:** `bash audit-artifacts/draft19-targeted-security/run_all.sh` — **12/12 PoCs REPRODUCED AND PASSED (`exit 0`)** (full captured transcript in [`repro.log`](./repro.log))

---

## Executive Verdict: **NO-GO for freezing `v1.0.0-rc1`**

`v1.0.0-draft.19` successfully closed **8 of 10** `draft.18` PoC exploit families cleanly — including Witness Profile `W` canonical P2WSH parsing, `0x02` batch-sibling funding elimination (`D19-DEC-5`), 82-byte `0x13` codec widening (`D19-DEC-2`), `0x14` 2-hop dummy revocation erasure (`D19-DEC-1`), `federated-screening` `trust_root_pin` (`D19-DEC-6`), `8 × 32 / 128 KB` ward bounds & CBOR/Unicode/JCS hardening (`D19-DEC-7`), `FencedJournal` `recovery` unsettled-reservation burn (`D19-DEC-8`), Tier-2 Page-1 cold rotation (`D19-DEC-9`), and major `release.yml`/`deploy-site.yml` tag-spoofing defenses (`D19-FIX-19`).

However, deep adversarial hammering of the newly introduced `draft.19` code paths uncovered **35 empirically reproduced vulnerabilities** — including **7 BLOCKERs** and **13 HIGHs** — that make freezing `v1.0.0-rc1` unsafe:

1. **Permissionless zero-cost kill-switch for ANY `0x14` transparency log (`B-01`):** Any unprivileged stranger with 0 victim keys can spend a single dust UTXO committing `SHA256(b"not-valid-json")` via Mode 4 `cp_next_raw_hex` (without `cp_prev`) and permanently close **any** victim `log_id` as `LOG_COMPROMISED`.
2. **Total `0x14` & `0x0b(log_seal)` verification bypass via presenter-controlled `log_ctx["trusted_epoch_anchor"]` (`B-02`):** Any presenter can inject a self-authored `trusted_epoch_anchor` inside `log_ctx`, bypassing `expected_log_id`, `LOG_COMPROMISED`, `0x0b(log_seal)` freeze, and revocations while poisoning `FencedJournal.log_heads[L_fake]["root_log_id"] = victim_L0`.
3. **Stateful `0x14` history rewrite (`B-03`) AND permanent Gatekeeper liveness deadlock on ANY 2-checkpoint skip or reorg (`B-04`):** Residual `draft.18` reorg jump-by-1 plus normal multi-step jumps let a compromised/malicious log erase `cp_1` from `checkpoints_root` and forge `cumulative_entries_count`/`checkpoints_peaks`, while closed wire schemas (`ArtifactTicket`, `PredecessorTerminalCheckpoint`) forbid `reorg_prev_*`, deadlocking stateful Gatekeepers on routine 2-checkpoint skips where cold verifiers ADMIT.
4. **Policy `TrustedEpochAnchor` zombie/handover bypasses (`B-05`) & `0x0b(log_seal)` freeze erasure + split-brain (`B-06`):** `TrustedEpochAnchor` omits `seq`/`terminal` (admitting post-terminal `L0_zombie(seq=500)` and non-terminal handover smuggling); Mode 4 `cp_next_raw_hex` with `cp_prev = L0_term` retroactively kills honest ancestor `L0`; a non-owner-authored (`SIGHASH_NONE`) `b"not-json"` name update erases an active `0x0b(log_seal)` freeze and bricks registrar-funded wards; and scoped `0x0b(log_seal, L0, h_c)` fails to propagate to `L1` launched at `h >= h_c`.
5. **Cryptographically impossible RC/Final release gate Catch-22 + dotted-RC regex bypass (`B-07`):** `.github/workflows/release.yml` requires `conformance/independent-verification.json` committed inside `TAG_COMMIT` to contain `doc["commit"] == TAG_COMMIT` (a SHA-1 fixed-point impossibility permanently blocking `v1.0.0-rc1` and `v1.0.0`), while dotted prerelease tags (`v1.0.0-rc.1`, `v1.0.0-beta.1`, `v1.0.0-final`) pass `L28` and skip the `L69` independent-verification gate entirely.
6. **13 HIGH vulnerabilities** spanning `ColdNamecoinObserver` `trusted_log_heads` >256-block ticket bricking & multi-log genesis suppression (`H-01`), Tier-1/Tier-2 ownership-transfer `SLNK` bricking & `0x0b` split-brain (`H-02`), 3 `0x14` fraud blind spots (`H-03`), `0x0f` slot-renumbering guardian resurrection (`H-04`), `D19-DEC-3C` omitted `majority_disclosure` State-3 split-brain (`H-05`), `0x13` automaton fail-opens (`H-06`), missing `blocks[bh]` live-tip `0x0f` roster & historical `SUBJECT_ENDED` fail-opens (`H-07`), origin `RecursionError` crash + broken origin-certified org authorities (`H-08`), pre-auth unbounded `FencedJournal`/CAS exhaustion in `verify_federation_disclosure` (`H-09`), `opener_auth_seal` substitution on `extend` resurrecting revoked bearer tokens (`H-10`), `verify_bearer_session` ignoring `framework_contract.config_sha256` & machine clauses (`H-11`), `seal_tx` funding checked against `a_h` instead of `h_T` (`H-12`), and unregistered refusal codes + swallowed `JOURNAL_FENCED`/`CHAIN_MISMATCH` & Class-2 deadlock (`H-13`).

### Findings Summary Table

| Severity | Count | Finding IDs | Backing PoCs |
|---|---:|---|---|
| **BLOCKER** | **7** | `B-01`, `B-02`, `B-03`, `B-04`, `B-05`, `B-06`, `B-07` | [`poc_01`](./poc_01_0x14_mode4_killswitch_and_forged_anchor.py)–[`poc_04`](./poc_04_release_yml_rc_gate_catch22_and_bypass.py) |
| **HIGH** | **13** | `H-01`–`H-13` | [`poc_05`](./poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py)–[`poc_10`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py) |
| **MEDIUM** | **11** | `M-01`–`M-11` | [`poc_10`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py)–[`poc_12`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py) |
| **LOW** | **4** | `L-01`–`L-04` | [`poc_12`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py) |
| **Total** | **35** | All 35 backed by runnable positive & negative controls | **12/12 PoCs exit `0`** |

---

## 1. `draft.18` -> `draft.19` Closure Verification Matrix

### 1.1 Live Re-Test of All 10 `draft.18` PoCs (Commit `5ba54cd`) Against Unmodified `v1.0.0-draft.19` (`fe8cc226`)

| `draft.18` PoC | Targeted `draft.18` Findings | Result on `draft.19` | Status & Residual |
|---|---|---|---|
| `d18 poc_01` | `B-01` (FIDO2 origin/RP), `H-01` (CBOR tag depth) | Fails exploit assertions (controls intact) | **CLOSED** |
| `d18 poc_02` | `B-02` (2-hop `0x14` dummy revocation erasure), `H-02` | Fails exploit assertions | **CLOSED** (see new `H-03` for 2-hop forged-sig omission) |
| `d18 poc_03` | `B-03` (`0x13` `b2_reg` missing/inert split-brain), `H-03` | Fails exploit assertions | **PARTIALLY CLOSED** (`absent_txids` added, but see `H-06` `6A`–`6D`) |
| `d18 poc_04` | `B-04` (`state3_locked_tail` waiver), `H-04` (guardian `halt_pending`) | Fails exploit assertions | **PARTIALLY CLOSED** (`state3_locked_tail` deleted; `halted` durable, but see `H-04`, `H-05`) |
| `d18 poc_05` | `B-05` (`0x02` `is_batch_sib_linkage`), `H-05` (P2WSH dead branches) | Fails exploit assertions | **CLOSED** (`H-12` is a distinct `h_T` vs `a_h` bug) |
| `d18 poc_06` | `H-06` (`0x14` reorg jump-by-1 `ex_head_orphaned and seq == max_seq + 1`), `M-06` | **4B STILL REPRODUCES** on `fe8cc226`! | **STILL OPEN** -> escalated to **`B-03`** |
| `d18 poc_07` | `H-07` (`federated-screening` trust_root & PII digest), `H-08` (`FencedJournal` recovery burn) | Fails exploit assertions | **PARTIALLY CLOSED** (`D19-DEC-6` & `D19-DEC-8` landed; see `H-09`, `M-01`) |
| `d18 poc_08` | `H-09` (Tier-2 Page-1 cold rotation & cursor), `H-10` (Gatekeeper gossip) | Fails exploit assertions | **PARTIALLY CLOSED** (see `H-02`, `L-01`) |
| `d18 poc_09` | `H-11` (`ColdNamecoinObserver` P2A & `seq>=259`), `H-12` (CI/release tag replay) | Fails exploit assertions | **PARTIALLY CLOSED** (see `B-07`, `H-01`, `M-08`, `M-09`) |
| `d18 poc_10` | `M-01..M-11` (Unicode nonchars, `JCS` 4.3KB, `either_of_2` collision, `construction="L"`, migration `" ."`) | Fails exploit assertions | **CLOSED** (minor residuals `M-04`, `M-11`, `L-02`, `L-04`) |

### 1.2 Verification of All 10 Ratified Decisions (`D19-DEC-1`–`D19-DEC-10`)

| Decision | Scope | Status | Residual / Regression Findings |
|---|---|---|---|
| **`D19-DEC-1`** | `0x14` `seq <= 4096`, `TrustedEpochAnchor`, non-adjacent Mode 2/3, Mode 4 `cp_next_raw_hex`, `0x0b(log_seal)` | **PARTIALLY CLOSED (SEVERE REGRESSIONS)** | **`B-01`**, **`B-02`**, **`B-03`**, **`B-04`**, **`B-05`**, **`B-06`**, **`H-03`**, **`M-06`**, **`L-03`** |
| **`D19-DEC-2`** | 82-byte `0x13` (`b2_reg_vout_le32`), chain-only automaton, `T_offer` in `_validate_0x13_onchain`, `absent_txids` | **PARTIALLY CLOSED** | **`H-06`** (`6A`–`6D`), **`M-07`** (`7B`), **`L-02`** |
| **`D19-DEC-3`** | Unified `SPEC-02 §3.3`, `0x0c` anti-bricking, `valid_from_height`, sticky State-4, `0x0f` monotonicity, `16384` cap | **PARTIALLY CLOSED** | **`B-06`** (`6B`), **`H-02`**, **`H-05`**, **`H-07`**, **`H-08`**, **`M-05`** (`5A`) |
| **`D19-DEC-4`** | Durable `halted` guardian slot & spend-first slot walk | **PARTIALLY CLOSED** | **`H-04`** (slot-renumbering resurrection via `0x0f` `retain_active`) |
| **`D19-DEC-5`** | Removal of `0x02` `is_batch_sib_linkage` same-height exception | **CLOSED** (separate `h_T` bug) | **`H-12`** (`seal_tx` funding checked vs `a_h` instead of `h_T`) |
| **`D19-DEC-6`** | `federated-screening` local `trust_root_pin` & `seallink-pii-disclosure/1` | **CLOSED** (pre-auth CAS bug) | **`H-09`** (pre-auth `evaluate_seal` CAS exhaustion in `verify_federation_disclosure`) |
| **`D19-DEC-7`** | `8 × 32 / 128 KB` ward bounds, Unicode nonchars, CBOR tag depth `<= 16`, `either_of_2` ban, dead `construction="L"` | **CLOSED** (minor hygiene) | **`L-02`**, **`L-03`** (`ADR-010:32` prose list) |
| **`D19-DEC-8`** | `FencedJournal` recovery cutoff + `unsettled_reservations` burn, `session-state` replay, `opener_auth_seal` fast-halt | **PARTIALLY CLOSED** | **`H-10`** (`opener_auth_seal` overwritten on `extend`), **`M-01`** (`from_dict`/`append` regressions) |
| **`D19-DEC-9`** | Tier-2 SPV cold rotation, `max_tip_age_seconds`, Gatekeeper scope & gossip supersession | **PARTIALLY CLOSED** | **`H-02`** (Tier-2 transfer `SLNK` brick), **`L-01`** (gossip cross-log `log_id`, cursor optional fields) |
| **`D19-DEC-10`** | Physical-Consistency Gate (`speclint.py`), `--vectors-only` mutation oracle, RC1 independent Go+Rust gate | **PARTIALLY CLOSED (BLOCKED)** | **`B-07`** (RC1 SHA-1 fixed-point Catch-22 + dotted-RC bypass), **`M-10`** (`mutation_audit`/`speclint` blind spots) |

### 1.3 Verification of Engineering Bugfixes (`D19-FIX-01`–`D19-FIX-23`) & Cross-Architect Reinforcements

| Fix ID(s) | Summary | Status | Notes / Linked Findings |
|---|---|---|---|
| `D19-FIX-01` | `is_head=False` jump-reorg equivocation | **CLOSED** | `is_head=False` equivocation blocked; however `is_head=True` jump-by-1 & multi-step jump remain open (`B-03`, `B-04`). |
| `D19-FIX-02` | RBF `checkpoints_peaks[]` preservation | **CLOSED** | Verified same-`seq` RBF preserves `peaks[]`; `seq >= max_seq + 2` wipes `peaks = []` (`B-03`). |
| `D19-FIX-03` | `prev_hint_env` ordering | **CLOSED** | Verified clean. |
| `D19-FIX-04` | `ColdNamecoinObserver` 6 fixes (`seq>=259`, P2A BFS, `max_hint_names`, mempool RBF, `funding_prevouts`, 82B `0x13`) | **PARTIALLY CLOSED** | P2A BFS, mempool RBF, 82B `0x13`, `max_hint_names` verified; regressed by **`H-01`** (`trusted_log_heads` >256-block brick & multi-log genesis skip) and **`M-08`**. |
| `D19-FIX-05` | Canonical P2WSH template parser, `len(sigs) == m`, `NULLDUMMY` | **CLOSED** | All P2WSH dead-branch, `OP_RETURN`, `OP_CODESEPARATOR`, `NULLDUMMY`, and signature-count attacks blocked. |
| `D19-FIX-06` | `verify_assent` negative lifetime & `_decision_now` | **PARTIALLY CLOSED** | `verify_assent` fixed; clock regression via `rebracket_tip["now"]` remains (`M-02`). |
| `D19-FIX-07` | Pre-auth journal writes deferred across entrypoints | **PARTIALLY CLOSED** | `admit_and_reserve`/`verify_session_open`/`verify_migration` fixed; `verify_federation_disclosure` missed (**`H-09`**). |
| `D19-FIX-08` | 7 `FencedJournal` edge bugs | **PARTIALLY CLOSED** | `replay_persisted_entries` & 4-tuple `_normalize_qkey` fixed; `from_dict`/`append` regressions remain (**`M-01`**). |
| `D19-FIX-09` | 4.3 KB `jcs_validate` crash & `fromhex` whitespace | **PARTIALLY CLOSED** | `seallink_ref.py` clean; `verify_statement:11750` `private_body_salt_hex` missed (**`M-11`**). |
| `D19-FIX-10` | Origin/guardian edge fixes | **PARTIALLY CLOSED** | See **`H-07`**, **`H-08`**, **`M-07`**. |
| `D19-FIX-11` | FIDO2 `is_valid_rp_id` first & native-only `allowed_origins` | **PARTIALLY CLOSED** | Web-origin ban works; `executor_cfg["expected_rp_id"]` ignored in 4/6 entrypoints (**`M-03`**) & `file://` allowed (**`L-04`**). |
| `D19-FIX-12` | NIP-19 TLV & SSRF gaps (`nostr.relays` dict SSRF) | **PARTIALLY CLOSED** | NIP-19 & `nostr.relays` dict SSRF fixed; `#` fragment & RFC 9374 / SSOT gaps remain (**`M-04`**). |
| `D19-FIX-13` | Pre-registration grant anchor (`a_h < h_firstupdate`) | **CLOSED** | Verified clean. |
| `D19-FIX-14` | `framework_assents` & `framework.config_sha256` | **PARTIALLY CLOSED** | Enforced in `admit_and_reserve` & `verify_session_open`, completely missed in `verify_bearer_session` (**`H-11`**). |
| `D19-FIX-15` | Migration `" ."` export filter & 72h TTL | **CLOSED** | Export filter & 72h TTL verified; refusal swallowing remains (**`M-11`**). |
| `D19-FIX-16` | Monotonic `statement_heads` & durable `CRED_ISSUER_CLOSED` | **PARTIALLY CLOSED** | `verify_statement` checks monotonic `seq`; `FencedJournal.append("statement-head")` still regresses (**`M-01`**) and `verify_migration` swallows codes (**`M-11`**). |
| `D19-FIX-17` | `0x0e` CSV `tx.version >= 2` & `nSequence` | **PARTIALLY CLOSED** | Missing `uint32` upper bound on `version`, uncaught `ValueError`, & `"00"` CastToBool drift (**`M-05`**). |
| `D19-FIX-18` | Tier-2 SPV `next_header_checkpoint` & cursor binding | **PARTIALLY CLOSED** | `recent_11_times` fixed; optional `name`/`registration` in `expected_cursor` & `SLNK` transfer split-brain remain (**`H-02`**, **`L-01`**). |
| `D19-FIX-19` | Supply-chain & site/bundle hardening (`release.yml`, `deploy-site.yml`, `build_site.py`, `build_bundle.py`) | **PARTIALLY CLOSED** | Tag replay, `--target "${TAG_COMMIT}"`, `versionsort.suffix=-`, `origin/main` extraction all verified; broken standalone archives + `/\` link bypass (**`M-09`**) and RC1 gate Catch-22 (**`B-07`**). |
| `D19-FIX-20`–`23` | Tier-2 SPV tests, Wave-6 fixes, 9-trace dynamic provenance, determinism | **PARTIALLY CLOSED** | `94` live verdicts & dynamic `19/19` raw-tx decoding verified; `speclint.py` & `mutation_audit.py` blind spots remain (**`M-10`**). |
| **6 Cross-Architect Reinforcements** | `0x14` `seq <= 4096` + `TrustedEpochAnchor`, `82B` `0x13` + `absent_txids`, `halted` durability, `0x02` `is_batch_sib_linkage` removal, `8×32/128KB` + nonchars + CBOR depth, physical consistency + `--vectors-only` + RC1 Go/Rust gate | **MIXED** | Core crypto/wire reinforcements held strong; `0x14` (`B-01`–`B-06`), `0x13`/`0x0f` (`H-04`–`H-07`), and RC1 gate (`B-07`) require fixes before RC1. |

---

## 2. Detailed Ranked Findings

### BLOCKER Findings (`B-01`–`B-07`)

#### `B-01` — Universal Permissionless Zero-Cost Kill-Switch for ANY `0x14` Log via Mode 4 `cp_next_raw_hex` Without `cp_prev`
- **Locations:** `tools/seallink_verifier.py:9366, 9916-9953, 10016-10023`; `schemas/log.schema.json` (`LogFraudProof` Mode 4)
- **PoC:** [`poc_01_0x14_mode4_killswitch_and_forged_anchor.py`](./poc_01_0x14_mode4_killswitch_and_forged_anchor.py)
- **Root Cause:** In `verify_log_fraud` (`fraud_mode="chain_break"`), when `cp_next_raw_hex` is supplied and `cp_prev` is omitted (`L9366` allows `cp_prev` to be absent), `L9942-9953` verifies ONLY that `cp_next_txid` is confirmed, satisfies Witness Profile `W`, and carries a `0x14` `OP_RETURN` whose commitment equals `SHA256(bytes.fromhex(cp_next_raw_hex))` and fails JSON/schema parsing. It **NEVER verifies that `cp_next_txid` spends `genesis_seal_outpoint` or any UTXO on `victim_log_id`'s `0x14` seal chain!** Execution falls straight through to `L10016-10023`, permanently closing `victim_log_id` as `LOG_COMPROMISED` in `FencedJournal`.
- **Observed Proof (`poc_01`):**
  - Control (malformed `cp_next_raw_hex` with no on-chain `0x14` anchor): `REFUSE/CHAIN_FRAME_INVALID`.
  - Exploit (anonymous stranger spends 1 own dust UTXO committing `SHA256(b"not-valid-json")`, submitting `log_id = victim_log_id` and `cp_prev` omitted): `verify_log_fraud -> ADMIT (closure_cause=LOG_COMPROMISED)`; subsequent honest `verify_log_checkpoint(victim_cp1)` immediately fails `REFUSE/LOG_COMPROMISED`.
- **Minimal Surgical Fix:**
  1. Require `cp_prev` + `cp_prev_txid` (or direct `genesis_seal_outpoint` spend when `cp_next_txid` is the very first `seq == 1` spend of `genesis_seal_outpoint`) unconditionally in Mode 4 (`cp_next_raw_hex` MUST spend either `(cp_prev_txid, 1)` for a verified ancestor checkpoint of `log_id` or `genesis_seal_outpoint` itself).
  2. Never permit `cp_prev` to be omitted unless `self._tx_spends_outpoint(cp_next_tx, gen_op)` holds AND `gen_op` matches `compute_log_id(...) == log_id`.

---

#### `B-02` — Presenter-Controlled `log_ctx["trusted_epoch_anchor"]` Total `0x14` Verification, `expected_log_id`, `LOG_COMPROMISED`, `0x0b(log_seal)`, & Revocation Bypass
- **Locations:** `tools/seallink_verifier.py:10072-10105, 8515-8560, 8990-9055`
- **PoC:** [`poc_01_0x14_mode4_killswitch_and_forged_anchor.py`](./poc_01_0x14_mode4_killswitch_and_forged_anchor.py)
- **Root Cause:** `verify_log_entry_inclusion` (`L10072`) reads `trusted_epoch_anchor` directly from the **untrusted presenter-supplied `log_ctx` dictionary** (`eff_tea = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")`) and forwards it to `verify_log_checkpoint`. An attacker creates a tiny shadow log `L_fake` (using any compromised or attacker-controlled seal) and attaches `log_ctx["trusted_epoch_anchor"] = {"log_id": L_fake, "root_log_id": victim_L0, "checkpoint_txid": fake_tx, ...}`. `verify_log_checkpoint` accepts the forged anchor as a trusted policy root, bypassing `expected_log_id = victim_L0`, `LOG_COMPROMISED` closures on `victim_L0`, `0x0b(role="log_seal")` freezes on `victim_L0`, and all SMT revocations on `victim_L0`, while permanently poisoning `journal.log_heads[L_fake]["root_log_id"] = victim_L0`.
- **Observed Proof (`poc_01`):**
  - Control (shadow log without injected `log_ctx["trusted_epoch_anchor"]`): `REFUSE/LOG_COMPROMISED` (and `CHAIN_FRAME_INVALID` on `expected_log_id` mismatch).
  - Exploit (presenter injects `log_ctx["trusted_epoch_anchor"]` pinning `root_log_id = victim_L0`): `verify_log_entry_inclusion -> ADMIT`, completely bypassing `victim_L0`'s `LOG_COMPROMISED` closure, `expected_log_id`, and revocations, and writing `journal.log_heads[L_fake]["root_log_id"] == victim_L0`.
- **Minimal Surgical Fix:** Never read `trusted_epoch_anchor` from untrusted `log_ctx` (or any wire object). Accept `trusted_epoch_anchor` strictly from trusted local verifier configuration / explicit caller keyword parameter, and assert `isinstance(trusted_epoch_anchor, dict)` against the `TrustedEpochAnchor` schema before use.

---

#### `B-03` — Stateful `0x14` History Rewrite, `cumulative_entries_count` Forgery, & `checkpoints_peaks` Wipe on Reorg Jump-by-1 and Multi-Step Jumps
- **Locations:** `tools/seallink_verifier.py:9066-9153` (residual `draft.18 poc_06 4B` + `seq >= max_seq + 2` jump path)
- **PoC:** [`poc_02_0x14_jump_history_rewrite_and_gatekeeper_deadlock.py`](./poc_02_0x14_jump_history_rewrite_and_gatekeeper_deadlock.py)
- **Root Cause:** Two flaws in stateful `FencedJournal` `log-head` progression (`verify_log_checkpoint`, `is_head=True`):
  1. **Reorg jump-by-1 (`L9081-9106`):** When `ex_head_orphaned` is `True` and `seq == max_seq + 1`, the verifier skips `checkpoints_proof` / `peaks[]` append consistency and accepts a rewritten checkpoint whose `checkpoints_root` drops `cp_1`, forges `prev_checkpoint_id`, and rolls `cumulative_entries_count` arbitrarily (`999999` or `0`), locking the forged `checkpoints_peaks` into `FencedJournal`.
  2. **Normal non-reorg multi-step jump (`seq >= max_seq + 2`, `L9118-9153`):** Even without a reorg, jumping from `seq=1` directly to `seq=3` verifies only a single inclusion proof of `cp_1` inside `cp_3.checkpoints_root`, NEVER verifying `cumulative_entries_count` monotonicity (`cp_3.cumulative_entries_count = 0` or `999999` ADMITTED!) and **unconditionally wiping `checkpoints_peaks = []`** in `FencedJournal` (disabling Mode 4d and future $O(\log N)$ peak verification).
- **Observed Proof (`poc_02`):**
  - Control (non-orphaned `seq=1 -> 2` forging `checkpoints_root` / `cumulative_entries_count`): `REFUSE/CHAIN_FRAME_INVALID`.
  - Exploit 3A (reorg jump-by-1 `ex_head_orphaned=True, seq=2`): `ADMIT`, erasing `cp_1` from `checkpoints_root` and storing `cumulative_entries_count=999999` in `journal.log_heads`.
  - Exploit 3B (non-reorg multi-step jump `seq=1 -> 3` with `cumulative_entries_count=0`): `ADMIT`, resetting `journal.log_heads[lid]["cumulative_entries_count"]=0` and wiping `checkpoints_peaks=[]`.
- **Minimal Surgical Fix:**
  1. On `ex_head_orphaned and seq == max_seq + 1`, require either `prev_checkpoint_id == ex_head.checkpoint_state_id` + exact peak append (`rfc9162_append_leaf_to_peaks`) or a verified `reorg_prev_checkpoint` proving identical `checkpoint_state_id` for `ex_head.seq` (per `D19-DEC-1` operator `MUST`).
  2. On multi-step jumps `seq >= max_seq + 2`, enforce `cp.cumulative_entries_count >= ex_head.cumulative_entries_count + cp.batch_count` AND require either consistency proof / intermediate checkpoints to advance `checkpoints_peaks[]` cleanly rather than wiping `checkpoints_peaks = []`.

---

#### `B-04` — Stateful Gatekeeper & `predecessor_chain` Permanent Liveness Deadlock on ANY 2-Checkpoint Skip (`seq=1 -> 3`) or Reorg
- **Locations:** `tools/seallink_verifier.py:8359-8376, 9095-9106, 10510-10522`; `schemas/log.schema.json` (`ArtifactTicket`, `PredecessorTerminalCheckpoint`)
- **PoC:** [`poc_02_0x14_jump_history_rewrite_and_gatekeeper_deadlock.py`](./poc_02_0x14_jump_history_rewrite_and_gatekeeper_deadlock.py)
- **Root Cause:** `verify_log_checkpoint` requires `checkpoints_proof` whenever `seq > ex_head.max_seq + 1` (e.g., a stateful Gatekeeper that last saw `cp_1` now receives a valid ticket anchored at `cp_3`, or a handover `predecessor_chain` jump), and requires `reorg_prev_checkpoint` on orphaned heads. However:
  1. `verify_artifact_ticket` (`L10510-10522`) never constructs or passes `checkpoints_proof` (or `reorg_prev_*`) to `verify_log_checkpoint` (and `schemas/log.schema.json` `ArtifactTicket` / `PredecessorTerminalCheckpoint` have `"additionalProperties": false`, forbidding `reorg_prev_*` with `WIRE_MEMBER`!).
  2. Result: On ANY routine 2-checkpoint gap (`seq=1 -> 3`) or single-block reorg, a **cold verifier ADMITS** the exact same ticket while **every stateful Gatekeeper permanently deadlocks with `REFUSE/TICKET_PROOF_INVALID`** (and any attempt to pass `reorg_prev_checkpoint` fails schema `WIRE_MEMBER`).
- **Observed Proof (`poc_02`):**
  - Cold `verify_artifact_ticket` at `cp_3` (`seq=3`): **`ADMIT`**.
  - Stateful `verify_artifact_ticket` with `journal` previously at `cp_1` (`seq=1`) on the exact same honest `cp_3` ticket: **`REFUSE/TICKET_PROOF_INVALID`** (permanent deadlock until `cp_2` is manually replayed out-of-band).
  - Adding `reorg_prev_checkpoint` to `PredecessorTerminalCheckpoint` or `ArtifactTicket`: **`REFUSE/WIRE_MEMBER`**.
- **Minimal Surgical Fix:**
  1. Add optional `head_checkpoints_proof` / `reorg_prev_checkpoint` / `reorg_prev_checkpoint_txid` to `ArtifactTicket` (or allow `verify_log_checkpoint` to verify `ex_head` ancestry directly on-chain via `_verify_0x14_utxo_chain` when `seq - ex_head.max_seq` is small / within `4096`, and fetch/verify intermediate on-chain checkpoints or accept an optional RFC 9162 consistency proof).
  2. Add `reorg_prev_*` fields to `PredecessorTerminalCheckpoint` schema if required by `L8359-8376`.

---

#### `B-05` — Policy `TrustedEpochAnchor` Omits `seq`/`terminal` -> Post-Terminal `L0_zombie(seq=500)` Admission, Handover Smuggling, Warm `L1->L2->L3` Deadlock, & Unhandled `AssertionError`
- **Locations:** `tools/seallink_verifier.py:8214-8254, 8314-8346, 8766-8790, 10195`; `schemas/log.schema.json` (`TrustedEpochAnchor`)
- **PoC:** [`poc_03_0x14_anchor_zombie_ancestor_kill_and_log_seal_erasure.py`](./poc_03_0x14_anchor_zombie_ancestor_kill_and_log_seal_erasure.py)
- **Root Cause:** Four coupled defects in `D19-DEC-1B` `TrustedEpochAnchor` & warm handover:
  1. **Omitted `seq`/`terminal` + `_verify_0x14_utxo_chain:8766` short-circuit:** `TrustedEpochAnchor` does not commit `seq` or `terminal`. When `_verify_0x14_utxo_chain` hits `anchor.checkpoint_txid`, it immediately short-circuits without checking `terminal` or `seq` continuity -> a cold verifier bootstrapped with `anchor = L0_term` **ADMITS** an illegal post-terminal zombie `L0_zombie(seq=500)` spending `L0_term:1` (on `L1`'s chain!), whereas a stateful verifier refuses (`CHAIN_FRAME_INVALID`) — direct cold-vs-stateful split-brain.
  2. **Non-terminal `TrustedEpochAnchor` smuggled as handover terminal (`L8214-8254`):** Because `TrustedEpochAnchor` lacks `terminal`, a non-terminal checkpoint `L0_cp1` pinned as a `TrustedEpochAnchor` can be smuggled as `predecessor_terminal` to authorize a fake successor `L1` forked mid-epoch!
  3. **Warm multi-hop handover deadlock `L1 -> L2 -> L3` (`L8314-8346`):** Warm handover only checks `ex_pred["log_id"] == pred_lid` for a single hop, deadlocking a warm verifier that cached `L1` when `L3` arrives with `[L2_term]` unless `L0` is re-walked from genesis.
  4. **Unhandled `AssertionError` (`L10195`):** Passing a `TrustedEpochAnchor` matching `checkpoint` directly inside `verify_log_entry_inclusion` trips `assert` -> unhandled `AssertionError` crash.
- **Observed Proof (`poc_03`):**
  - `5A`: Cold verifier with `trusted_epoch_anchor=L0_term` **ADMITS** post-terminal `L0_zombie(seq=500)` (`ADMIT`), while stateful verifier refuses (`REFUSE/CHAIN_FRAME_INVALID`).
  - `5B`: Non-terminal `L0_cp1` as `TrustedEpochAnchor` **ADMITS** forked successor `L1` (`ADMIT`).
  - `5C`: Unhandled `AssertionError` triggered at `seallink_verifier.py:10195`.
- **Minimal Surgical Fix:** Add mandatory `seq` and `terminal` (and `handover_next_vout`/`handover_next_policy` when `terminal=True`) to `TrustedEpochAnchor`; enforce `anchor.terminal is False` for same-log continuation and `anchor.terminal is True` for handover genesis; verify `cp.seq == anchor.seq + hops` during `_verify_0x14_utxo_chain`; replace the bare `assert` at `L10195` with explicit `VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")`.

---

#### `B-06` — `0x0b(log_seal)` Freeze Erasure via Non-Owner Update, Retroactive Ancestor Kill via Mode 4 `cp_prev = L0_term`, & Scoped `0x0b(log_seal, L0)` Non-Propagation Split-Brain
- **Locations:** `tools/seallink_verifier.py:3024, 3070-3105, 8455-8490, 9916-9953`
- **PoC:** [`poc_03_0x14_anchor_zombie_ancestor_kill_and_log_seal_erasure.py`](./poc_03_0x14_anchor_zombie_ancestor_kill_and_log_seal_erasure.py)
- **Root Cause:** Three high-impact bugs in `0x0b(role="log_seal")` and Mode 4 handover isolation:
  1. **`6A` (Retroactive Ancestor `L0` Kill & Scoped `0x0b(L1)` Bypass):** In Mode 4 (`L9916-9953`), presenting `cp_prev = L0_term` (`terminal: true`, `handover_next_vout: 1`) paired with a malformed `cp_next_raw_hex` spent by `L1`'s compromised hot key closes **honest ancestor `L0`** as `LOG_COMPROMISED` (retroactively invalidating all historical `L0` records!) and completely bypasses an owner's scoped `0x0b(role="log_seal", log_id=L1)` freeze!
  2. **`6B` (Non-Owner `b"not-json"` Update Erases `0x0b(log_seal)` Freeze & Bricks Registrar-Funded Wards):** `resolve_name(require_writer=False)` (`L3024`) still validates untrusted non-owner-authored (`SIGHASH_NONE`) values instead of treating them as inert per `SPEC-02 §3.3`. Consequently, a single non-owner `SIGHASH_NONE` update writing `b"not-json"` makes `resolve_name(require_writer=False)` fail `NAME_VALUE_INVALID`, causing `_log_seal_freeze_for_issuer` to silently return `None` — **erasing an active `0x0b(role="log_seal")` owner freeze** so the frozen log can be killed `LOG_COMPROMISED` — and permanently bricking registrar-funded ward names (`NAME_VALUE_INVALID`)!
  3. **`6C` (Scoped `0x0b(log_seal, L0, h_c)` Fails to Propagate to `L1` Launched at `h >= h_c`):** When the owner publishes `0x0b(role="log_seal", log_id=L0, h_c)` to freeze `L0` at `h_c` and an attacker with `L0`'s compromised seal key launches handover successor `L1` at `h >= h_c`, `verify_log_checkpoint` checks `0x0b` only against `L1`'s own `log_id`, producing a **permanent split-brain fork**: `L0_head -> ADMIT (frozen_by_log_seal=True)` while `L1_head -> ADMIT (frozen_by_log_seal=False)`!
- **Observed Proof (`poc_03`):**
  - `6A`: `verify_log_fraud(mode4, log_id=L0, cp_prev=L0_term, cp_next_raw_hex=bad_l1_hex)` -> **`ADMIT (LOG_COMPROMISED on honest L0)`** despite `0x0b(log_seal, L1)` freeze.
  - `6B`: Control (clean name): frozen `L1` refuses Mode 4 fraud (`REFUSE/CHAIN_FRAME_INVALID`). Exploit (append non-owner `SIGHASH_NONE` `b"not-json"` update): `_log_seal_freeze_for_issuer -> None`, frozen `L1` killed **`ADMIT (LOG_COMPROMISED)`**; registrar-funded ward `resolve_name -> NAME_VALUE_INVALID`.
  - `6C`: With `0x0b(log_seal, L0, h_c)` active, `L0_term` is frozen (`ADMIT, frozen=True`) AND post-`h_c` successor `L1_cp1` **ADMITS unfrozen (`frozen=False`)**!
- **Minimal Surgical Fix:**
  1. In Mode 4 `cp_next_raw_hex` with `cp_prev.terminal is True` and `handover_next_vout == 1`, a malformed child transaction at `(cp_prev_txid, 1)` is the successor log `L1`'s failure — NEVER close honest ancestor `L0` (`log_id == L0`).
  2. In `resolve_name` (`L3024`), unconditionally ignore values on non-owner-authored (`owner_authored=False` / non-`SIGHASH_ALL` / transfer) updates regardless of `require_writer` (per `SPEC-02 §3.3`), and NEVER silently swallow `resolve_name` errors into `None` inside `_log_seal_freeze_for_issuer`.
  3. Propagate `0x0b(role="log_seal", log_id=L_k, h_c)` across handover lineages: any successor `L_{k+1}` whose genesis handover `L_k_term` confirmed at `h >= h_c` (or whose `L_{k+1}` `cp_1` confirmed at `h >= h_c`) MUST be refused (`LOG_COMPROMISED` / frozen).

---

#### `B-07` — `.github/workflows/release.yml` RC/Final Gate (`D19-DEC-10C`) Has a Cryptographically Impossible SHA-1 Fixed-Point Catch-22 AND a Dotted-RC Regex Bypass
- **Locations:** `.github/workflows/release.yml:28, 68-88`
- **PoC:** [`poc_04_release_yml_rc_gate_catch22_and_bypass.py`](./poc_04_release_yml_rc_gate_catch22_and_bypass.py)
- **Root Cause:**
  1. **Impossible SHA-1 Fixed-Point Catch-22 (`L68-88`):** For any `v1.0.0-rc1` or `v1.0.0` release tag, `release.yml` checks out `TAG_COMMIT` (`git rev-parse "${TAG}^{commit}"`), reads `conformance/independent-verification.json` **from inside `TAG_COMMIT`**, and asserts `doc["commit"] == TAG_COMMIT`. Because `TAG_COMMIT` is a SHA-1 hash over the tree containing `conformance/independent-verification.json`, no commit can ever embed its own SHA-1 commit hash inside a tracked file — **permanently blocking `v1.0.0-rc1` and `v1.0.0` releases!**
  2. **Dotted-RC Regex Bypass (`L28` vs `L69`):** `L28` accepts any tag matching `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, whereas `L69` only triggers the independent Go+Rust verification gate on `^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`. Consequently, standard semver prerelease tags **`v1.0.0-rc.1`**, **`v1.0.0-beta.1`**, and **`v1.0.0-final`** pass `L28` and **completely bypass the `D19-DEC-10C` Go+Rust dual-implementation gate!**
- **Observed Proof (`poc_04`):**
  - Fixed-point simulation confirms writing `doc["commit"] = parent_sha` changes `TAG_COMMIT` to a distinct SHA-1 (`doc["commit"] != TAG_COMMIT`), failing `release.yml:80` on 100% of honest commits.
  - Regex execution against exact `release.yml:28` and `release.yml:69` patterns confirms `v1.0.0-rc1` triggers gate (Catch-22 failure), while `v1.0.0-rc.1`, `v1.0.0-beta.1`, and `v1.0.0-final` pass `L28` and **skip `L69` (`gate_triggered=False`)**.
- **Minimal Surgical Fix:**
  1. Fix the Catch-22 by verifying `doc["tree"] == git rev-parse "${TAG_COMMIT}^{tree}"` over a tree excluding `conformance/independent-verification.json` (or pinning `doc["spec_bundle_sha256"]` / `doc["parent_commit"] == git rev-parse "${TAG_COMMIT}^1"` alongside a detached signed attestation / git tag annotation).
  2. Invert the `L69` match so **every** non-`-draft.*` tag (`if [[ ! "${TAG}" =~ -draft\.[0-9]+$ ]]`) unconditionally enforces the Go+Rust independent verification gate (or restrict `L28` to only allow `-draft.N`, `-rcN`, and bare `vX.Y.Z`).

---

### HIGH Findings (`H-01`–`H-13`)

#### `H-01` — `ColdNamecoinObserver` `trusted_log_heads` Bricks All Valid >256-Block-Old Tickets (`CHAIN_UNHEALTHY`) & Globally Suppresses Multi-Log `log_genesis_outpoints`
- **Locations:** `tools/nc_rpc_adapter.py:364-366, 394-402, 1839, 1884-1893, 1942-1955`
- **PoC:** [`poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py`](./poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py)
- **Root Cause:**
  1. **`1A` (`D19-FIX-04 #1` Liveness Brick):** When a production Gatekeeper passes its cached prior head `trusted_log_heads=[t_cp3]` as a new head `cp4` arrives alongside an honest `ArtifactTicket` whose inclusion checkpoint `cp1` is >256 blocks old (e.g., `cp1` at `h=260`, `cp2` at `h=520`, `cp3` at `h=560`, `cp4` at `h=600` — all well within `heartbeat_max_blocks=1008`): `log_back_q:1839` stops at `t_cp3` (never fetching `t_cp2`), while `_collect_wire_hints:399` STILL enqueues historical `(t_cp1, 1)` into `log_outpoints`. Step 4 then runs `_find_spender_cold(t_cp1, 1, created_h=260, tip=605)` with `max_spender_scan_blocks=256`, hits `SPENDER_SCAN_LIMIT_EXCEEDED` (`260 > 256`), sets `utxo_rpc_failed=True`, and returns **`node_reachable=False` (`CHAIN_UNHEALTHY`)** — permanently bricking every honest >42-hour-old ticket on every checkpoint advance!
  2. **`1B` (Multi-Log Global `log_genesis_outpoints` Suppression):** `L1884` checks `if not trusted_log_head_set:` globally across all logs. Passing Notary 1's `trusted_log_heads=[t_n1_head]` suppresses `log_genesis_outpoints` for Notary 2's `TrustedEpochAnchor` / genesis reference, leaving Notary 2's `(t_n2_term, 1) -> t_n2_l3` handover spend completely hidden (`spent_by_txid=None, absent_from_utxo=False, node_reachable=True`).
- **Observed Proof (`poc_05`):**
  - `1A`: Cold start (no `trusted_log_heads`) -> `node_reachable=True, cp4=ADMIT`; with `trusted_log_heads=[t_cp3]` -> **`node_reachable=False, cp4=REFUSE/CHAIN_UNHEALTHY`**.
  - `1B`: Without Notary 1 head -> `t_n2_term:1 spent_by=t_n2_l3` discovered; with `trusted_log_heads=[t_n1_head]` -> **`node_reachable=True, t_n2_term:1 spent_by=None, absent=False`**.
- **Minimal Surgical Fix:** Only enqueue `head_checkpoint`'s continuation outpoint into `log_outpoints` (do not cold-scan spenders of historical non-head `checkpoint` outpoints when a verified `head_checkpoint` / `trusted_log_heads` already supersedes it); key `trusted_log_heads` per `log_id` (or per `genesis_seal_outpoint`) so one log's cached head never suppresses another log's genesis walk; and include `handover_next_vout` (`terminal: true`) in `_collect_wire_hints:394`.

---

#### `H-02` — Tier-1 / Tier-2 `SPEC-02 §3.3` Split-Brain on Ownership-Transfer `SLNK` Frames (Permanent Tier-2 Name Bricking & Tier-1 Dropping Co-Sent `0x0b`)
- **Locations:** `tools/seallink_verifier.py:3081, 11105-11127`; `spec/SPEC-02-namecoin-binding.md §3.3`; `profiles/PROFILE-artifact-v1.md:71`
- **PoC:** [`poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py`](./poc_05_adapter_handover_bypass_and_tier2_transfer_brick.py)
- **Root Cause:** `SPEC-02 §3.3` item 3 mandates that all values and `SLNK` frames on ownership-transfer updates (`owner_rotated=True`) are completely inert and must never brick a name. Tier-1 enforces this (`L3081`), whereas Tier-2 (`L11105`) sets `slnk_authorized = spv_res["prev_owner_sighash_all"]` without guarding `not owner_rotated` before decoding `SLNK` frames (`L11110-11127`):
  - **`2A` (Permanent Tier-2 Bricking):** A malicious seller attaches a malformed `SLNK` `OP_RETURN` (reserved action `0x06`) to the `SIGHASH_ALL` ownership transfer `P1 -> P2`. Tier-1 ignores it cleanly (`ADMIT`), while **every Tier-2 SPV verifier permanently bricks `P2`'s name (`REFUSE/TICKET_PROOF_INVALID`)** even after `P2` performs honest self-updates!
  - **`2B` (`0x0b` Split-Brain):** A valid `0x0b(log_seal)` co-sent on a `SIGHASH_ALL` cold rotation `P1 -> P2` is recorded by Tier-2 (`slnk_frame.action == "0x0b"`, `owner_authored=False`) and silently dropped by Tier-1 (`breaks=0`).
- **Observed Proof (`poc_05`):**
  - Control (clean `P1 -> P2` transfer in Tier-2): `ADMIT`.
  - `2A`: Identical history with reserved `0x06` on transfer: Tier-1 `err=None (ADMIT)` vs Tier-2 **`REFUSE/TICKET_PROOF_INVALID`**.
  - `2B`: Identical history with valid `0x0b` on rotation: Tier-2 `slnk_frame=0x0b (owner_authored=False)` vs Tier-1 **`breaks=0`**.
- **Minimal Surgical Fix:** Change `seallink_verifier.py:11105` to `slnk_authorized = spv_res["owner_authored"] if pu["op"] == "NAME_FIRSTUPDATE" else (spv_res["prev_owner_sighash_all"] and not owner_rotated)` (matching `SPEC-02 §3.3` and Tier-1 `L3081`).

---

#### `H-03` — Three `verify_log_fraud` Blind Spots: 2-Hop Dummy Forged-Sig Immunity, Cross-Handover `state_seq` Over-Jump Immunity, & `WIRE_DUPLICATE` Poisoning
- **Locations:** `tools/seallink_verifier.py:9324-9332, 9565-9608, 9829-9843, 9900`
- **PoC:** [`poc_06_0x14_fraud_blindspots_and_guardian_slot_resurrection.py`](./poc_06_0x14_fraud_blindspots_and_guardian_slot_resurrection.py)
- **Root Cause:**
  1. **`3A` (2-Hop Dummy Forged-Signature Immunity, `L9578-9608`):** A dishonest log can replace a real `LogRevocation(state_seq=1)` in `denials_root` with a `LogReinstatement(state_seq=2)` signed by a **random unauthorized stranger key** and omitted from `batch_root`, simply by inserting one withheld dummy checkpoint (`cp_3_dummy`, `delta = 2`). Because `L9578-9608` checks `rec_b` signatures only when `delta == 1` or when `rec_b` is present in `batch_root`, **both Mode 2 and Mode 3 refuse (`CHAIN_FRAME_INVALID`)**, giving the forged reinstatement 100% fraud immunity!
  2. **`3B` (Cross-Handover `delta = None` Disables `state_seq` Over-Jump, `L9829-9843, 9900`):** When `cp_a.log_id != cp_b.log_id` across a handover (`L0_term -> L1_cp2`), Mode 3 sets `delta_abs = delta_inc = None`, disabling `state_seq > state_seq_a + delta` checks so jumping from `absent` directly to `LogReinstatement(state_seq=999999)` is completely immune to Mode 3 (`REFUSE/CHAIN_FRAME_INVALID`).
  3. **`3C` (Intermediate `WIRE_DUPLICATE` Update Poisons Mode 2/3 Fraud While `cp_b` ADMITS, `L9324-9332, 9565-9576`):** Inserting a single intermediate owner-authored name update `{"Link":1,"link":{...}}` (`WIRE_DUPLICATE`) at `h_a < h < h_b` followed by a clean update at `h_b` causes `cp_b` to `ADMIT`, while `_CONCLUSIVE_FRAUD_SIG_ERRS` omits `WIRE_DUPLICATE`, causing Mode 2/3 fraud proofs against a forged `rec_b` in `[h_a, h_b]` to fail with `REFUSE/WIRE_DUPLICATE`!
- **Observed Proof (`poc_06`):**
  - `3A`: Control (`delta=1`): Mode 3 **`ADMIT`**. Exploit (`delta=2` dummy hop): Mode 2=`CHAIN_FRAME_INVALID`, Mode 3=`CHAIN_FRAME_INVALID`.
  - `3B`: Cross-handover `absent -> state_seq=999999`: Mode 3=`REFUSE/CHAIN_FRAME_INVALID`.
  - `3C`: Intermediate `{"Link":1,"link":{...}}` in `[h_a, h_b]`: `cp_3=ADMIT`, Mode 3=`REFUSE/WIRE_DUPLICATE`.
- **Minimal Surgical Fix:**
  1. In Mode 2/3 (`L9578-9608`), unconditionally verify `rec_b`'s signature against the issuer's active role policies across `[h_a, h_b]` regardless of `delta` (a record committed in `denials_root` with an invalid signature is ALWAYS conclusive fraud!).
  2. Compute cross-handover `delta` as the exact number of checkpoints on the handover spine between `cp_a` and `cp_b` (`(cp_a_tail_seq - cp_a.seq) + cp_b.seq`, or `cp_b.seq` when `cp_a` is terminal).
  3. Ignore malformed/duplicate-key intermediate name updates during `_historical_role_policies_in_window` (skip invalid updates per `SPEC-02 §3.3` rather than aborting with `WIRE_DUPLICATE`).

---

#### `H-04` — Revoked Guardian Resurrection via `0x0f` `retain_active` Slot Renumbering (`D19-DEC-4`)
- **Locations:** `tools/seallink_verifier.py:367-368, 7022-7062, 7146-7217`
- **PoC:** [`poc_06_0x14_fraud_blindspots_and_guardian_slot_resurrection.py`](./poc_06_0x14_fraud_blindspots_and_guardian_slot_resurrection.py)
- **Root Cause:** `D19-DEC-4` persists durable `SEAL_SPENT` closures for mempool-halted guardian slots via `_closure_subject_key:367-368`: `guardian_slot:{oid}:{slot}:{active_outpoint}`. Because `slot` is mutable across `0x0f` `GuardianRoster` transitions (`retain_active` can move `aop1` from Slot 1 in Rev 1 to Slot 2 in Rev 2!), once the mempool halt tx is evicted and Rev 2 reaches `roster_eff_h`, the verifier queries `guardian_slot:{oid}:2:{aop1}`, misses the persisted `slot=1` closure, and **resurrects the revoked guardian to `active`!**
- **Observed Proof (`poc_06`):**
  - Step 1 (mempool halt on Rev 1 Slot 1): `slot1=contested_burned`, closure stored under `guardian_slot:{oid}:1:{aop1}`.
  - Control (after mempool eviction, still Rev 1): `slot1=halted` (durable).
  - Exploit (after mempool eviction + confirmed `0x0f` Rev 2 renumbering `aop1` from Slot 1 -> Slot 2): `rev=2, slot2=active` (**RESURRECTED!**).
- **Minimal Surgical Fix:** Key guardian-slot `SEAL_SPENT` closures purely by immutable `(origin_id, active_outpoint)` — `guardian_slot:{oid}:{active_outpoint}` — removing the mutable `slot` index from the closure key (and lookup both new and legacy keys on replay).

---

#### `H-05` — Split-Brain & State-3 Lockout Bypass via Omitted `majority_disclosure` Under Sticky Adult `State 4` (`D19-DEC-3C`)
- **Locations:** `tools/seallink_verifier.py:5437-5439, 5691-5713, 6569-6572`
- **PoC:** [`poc_07_origin_state4_splitbrain_and_failopen_spines.py`](./poc_07_origin_state4_splitbrain_and_failopen_spines.py)
- **Root Cause:** `D19-DEC-3C` allows autonomous `State 4` subjects to omit `opened_majority_unix`/`majority_salt_hex` for privacy. However, `_check_0x10_at_h:5694` relies on `opened_majority_unix` to enforce the State-3 majority lockout against hostile guardian `0x10` cancellations of post-majority `0x0c` recoveries! When `opened_majority_unix` is omitted, `locked_by_maj` silently defaults to `False` (fail-open). On the **exact same blockchain**, Verifier A (with `majority_disclosure`) rejects the hostile guardian's illegal `0x10` and resolves `(autonomous, id/alice-adult)`, while Verifier B (without `majority_disclosure`) accepts the illegal `0x10` and resolves `(autonomous, id/child-leo)` — permanent consensus split-brain!
- **Observed Proof (`poc_07`):**
  - Verifier A (with `opened_majority_unix`): `err=None, cap=autonomous, active=id/alice-adult`.
  - Verifier B (without `opened_majority_unix`, permitted by `D19-DEC-3C`): `err=None, cap=autonomous, active=id/child-leo`.
- **Minimal Surgical Fix:** Whenever an origin carries `majority_commitment` AND any `0x0c` proposal has a matching `0x10` cancellation on chain (at any height where `majority_unix` could alter the validity of that `0x10`), require `opened_majority_unix` + `majority_salt_hex` (refusing `ORIGIN_STATUS_INCOMPLETE` if omitted) even when the subject has reached sticky `State 4`! Only allow omitting `majority_disclosure` in `State 4` when no `0x10` cancellation exists in the origin's history.

---

#### `H-06` — Four `0x13 VOLUNTARY_REBIND` Automaton Fail-Opens (`D19-DEC-2`)
- **Locations:** `tools/seallink_verifier.py:1681, 5916-5924, 5990-5997, 6026-6045`
- **PoC:** [`poc_07_origin_state4_splitbrain_and_failopen_spines.py`](./poc_07_origin_state4_splitbrain_and_failopen_spines.py)
- **Root Cause:**
  1. **`6A` (Hop-Cap Fail-Open, `L5916-5917`):** When `len(seen_binding_regs) >= min(257, max(2, self.max_automaton_steps))`, `_validate_0x13_onchain` returns `(None, False)` (inert!) instead of `(None, True)` (`ORIGIN_STATUS_INCOMPLETE`), causing verifiers with different `max_automaton_steps` to disagree and admit a superseded binding (`B_2` instead of `B_3`).
  2. **`6B` (Missing `tx13` / `offer_tx` Fail-Open, `L5990-5997, 6026-6045`):** If `tx13` or `T_offer` is missing from `chain.txs` (incomplete `ChainView`), `_validate_0x13_onchain` treats the valid `0x13` as inert (`return None, False`) and **admits superseded `B_1`** instead of failing closed `ORIGIN_STATUS_INCOMPLETE`!
  3. **`6C` (Non-Profile-W `T_offer` Accepted, `L6026-6031`):** `_validate_0x13_onchain` never calls `_tx_satisfies_witness_w(offer_tx, chain)`, accepting a legacy `T_offer` with `script_sig_hex="deadbeef", witness=[]`.
  4. **`6D` (`is_txid_known_absent` Ignores `txindex=False` & Contradicts `chain.txs`, `L1681, 5922`):** `ChainView.is_txid_known_absent(txid)` returns `True` even when `chain.txindex is False` AND even when `txid` is simultaneously present in `chain.txs`, allowing an untrusted `absent_txids` entry to neutralize a valid `0x13` and admit superseded `B_1`.
- **Observed Proof (`poc_07`):**
  - `6A`: `default -> id/alice-v3` vs `max_automaton_steps=2 -> id/alice-v2` (superseded!).
  - `6B`: Missing `tx13` or `offer_tx` -> `err=None, active=id/alice-v1` (superseded `B_1`!).
  - `6C`: Legacy `script_sig_hex="deadbeef", witness=[]` on `T_offer` -> `err=None, active=id/alice-v2`.
  - `6D`: Control (missing `b2_reg` without `absent_txids`) -> `ORIGIN_STATUS_INCOMPLETE`; Exploit (`txindex=False` + `absent_txids=[b2_reg]`) -> `err=None, active=id/alice-v1`; `ChainView` with `b2_reg` in BOTH `txs` and `absent_txids` -> `is_txid_known_absent == True`.
- **Minimal Surgical Fix:** Return `(None, True)` (`ORIGIN_STATUS_INCOMPLETE`) on hop-cap hit and on missing `tx13` / missing `offer_tx` (unless confirmed absent via `is_txid_known_absent`); enforce `self._tx_satisfies_witness_w(offer_tx, chain)`; and in `ChainView.is_txid_known_absent`, require `bool(self.raw.get("txindex")) is True and txid not in self.txs`.

---

#### `H-07` — Missing `blocks[block_hash]` Fail-Open Across All 4 Origin Spines (Historical `SUBJECT_ENDED` Ignored & LIVE-TIP `0x0f` Roster Reverts to Revoked Rev 1!)
- **Locations:** `tools/seallink_verifier.py:5337, 5587, 7005, 7096`
- **PoC:** [`poc_07_origin_state4_splitbrain_and_failopen_spines.py`](./poc_07_origin_state4_splitbrain_and_failopen_spines.py)
- **Root Cause:** Across the status (`L5337`), recovery (`L5587`), slot (`L7005`), and **live-tip** roster (`L7096`) spines, whenever a confirmed spend transaction `tx` exists in `chain.txs` with `spent_by_txid` set, but its `block_hash` is absent from `chain.blocks`, `_tx_confirmed_height(tx, chain)` returns `None` and the spine treats the spend as unconfirmed/non-existent (fail-open!) rather than failing closed `ORIGIN_STATUS_INCOMPLETE`:
  - **`7A` (Historical `at_height`):** Confirmed `SUBJECT_ENDED` (`seallink-end/1`) is silently ignored, returning `capacity="ward"`.
  - **`7B` (LIVE TIP `at_height=None`):** A confirmed `0x0f` Revision 2 roster transition (which removed Slot 2!) is silently ignored at live tip, **keeping the revoked Revision 1 roster (and removed guardian Slot 2) active!**
- **Observed Proof (`poc_07`):**
  - `7A`: Control (`blocks[bh_end]` present) -> `SUBJECT_ENDED`; Exploit (`blocks[bh_end]` omitted) -> **`err=None, capacity=ward`**.
  - `7B`: Control (`blocks[bh_rost]` present, LIVE TIP) -> `rev=2, slots=[1]`; Exploit (`blocks[bh_rost]` omitted, LIVE TIP) -> **`err=None, rev=1, slots=[1, 2]`**.
- **Minimal Surgical Fix:** In all 4 origin spines, when a seal output has `spent_by_txid` pointing to a tx that is not `in_mempool` (or is missing from `chain.txs`, or has `confirmed_height`/`block_hash` with `_tx_confirmed_height == None`), immediately fail closed with `ORIGIN_STATUS_INCOMPLETE` / `CHAIN_UNHEALTHY`.

---

#### `H-08` — Unhandled `RecursionError` Crash on Self/Cyclic Guardian `origin_bundles_by_oid` & Broken Origin-Certified Organization Authorities (`ORIGIN_UNVERIFIED`)
- **Locations:** `tools/seallink_verifier.py:5071, 6817` (recursion) and all 6 call sites of `verify_issuer_role_at_height` (missing `origin_bundles_by_oid`)
- **PoC:** [`poc_08_origin_recursion_org_auth_and_fed_preauth_cas.py`](./poc_08_origin_recursion_org_auth_and_fed_preauth_cas.py)
- **Root Cause:**
  1. **`8A` (DoS Crash via Cyclic `origin_bundles_by_oid`):** `verify_origin_and_status` recursively verifies guardian origins and issuer origins via `origin_bundles_by_oid` without carrying a `visited_oids: frozenset[str]` cycle-detection set. A self-referential or 2-node cyclic `origin_bundles_by_oid` triggers an unhandled Python **`RecursionError`** crashing the verifier process.
  2. **`8B` (Origin-Certified Organization Authorities Permanently Broken):** All 6 callers of `verify_issuer_role_at_height` fail to forward `origin_bundles_by_oid`, so any organization/authority whose name carries `link.origin` (e.g., an origin-certified notary or issuer) permanently fails with **`ORIGIN_UNVERIFIED`** even when its valid `origin_bundle` is supplied in `origin_bundles_by_oid`.
- **Observed Proof (`poc_08`):**
  - `8A`: Self/cyclic `origin_bundles_by_oid` raises unhandled `RecursionError`.
  - `8B`: Valid origin-certified authority passed in `origin_bundles_by_oid` -> `REFUSE/ORIGIN_UNVERIFIED` across `verify_issuer_role_at_height` callers.
- **Minimal Surgical Fix:** Thread `_visited_oids: frozenset[str]` through `verify_origin_and_status` (returning `ORIGIN_UNVERIFIED` on cycle or depth > 8), and forward `origin_bundles_by_oid` through `verify_issuer_role_at_height` and all 6 call sites.

---

#### `H-09` — Pre-Auth Unbounded `FencedJournal` & External CAS Exhaustion in `verify_federation_disclosure` (`D19-FIX-07` Missed Entrypoint)
- **Locations:** `tools/seallink_verifier.py:15523-15615`
- **PoC:** [`poc_08_origin_recursion_org_auth_and_fed_preauth_cas.py`](./poc_08_origin_recursion_org_auth_and_fed_preauth_cas.py)
- **Root Cause:** `D19-FIX-07` deferred pre-auth journal writes across other entrypoints, but missed `verify_federation_disclosure`: `L15523` calls `evaluate_seal(..., journal=journal)` **84 lines BEFORE** authenticating the issuer/grant signature (`L15607`). An unauthenticated attacker can spam requests referencing spent seals with garbage signatures, advancing `journal.pos` and the external CAS witness `ew["pos"]` unboundedly (`0 -> 3+`) on every unauthenticated call!
- **Observed Proof (`poc_08`):**
  - Sending 3 unauthenticated `verify_federation_disclosure` calls with invalid signatures (`REFUSE/SEAL_SPENT` before auth) advances `journal.pos` and `ew["pos"]` `0 -> 1 -> 2 -> 3`!
- **Minimal Surgical Fix:** Authenticate the `grant` and `disclosure` envelopes (and verify `policy.trust_root_pin`) strictly BEFORE calling `evaluate_seal(..., journal=journal)` (or pass `journal=None` during pre-auth checks and record closures only after signature verification).

---

#### `H-10` — `opener_auth_seal` Substitution on `verify_session_open(op="extend")` Resurrects Revoked Bearer Tokens (`D19-DEC-8C`)
- **Locations:** `tools/seallink_verifier.py:1397-1398, 14029-14042, 14180-14231`
- **PoC:** [`poc_09_bearer_opener_seal_framework_and_ht_funding.py`](./poc_09_bearer_opener_seal_framework_and_ht_funding.py)
- **Root Cause:** `D19-DEC-8C` binds a named-recipient bearer session to the opener device's `auth_entry.seal` (`opener_auth_seal`) so spending that seal immediately halts the bearer token. However, on `op="extend"`, `verify_session_open` re-authenticates using the new request's `recipient_auth_proof` (`L14029-14040`) and **unconditionally overwrites `existing["opener_auth_seal"]`** (`L14227-14231`, `FencedJournal:1397-1398`)! If device `D_1` (seal `S_1`) opens session `sid` -> bearer token `tok`, and `sid` is extended using a second `auth_entry` `D_2` (`S_2`), spending `S_1` to revoke compromised `D_1` **no longer kills `D_1`'s stolen bearer token `tok`**!
- **Observed Proof (`poc_09`):**
  - Control (`S_1` spent, no `extend` substitution): `verify_bearer_session(tok)` -> **`REFUSE/SESSION_INVALID`**.
  - Exploit (`S_1` spent after `extend` with `D_2/S_2`): `opener_auth_seal` overwritten (`S_1 -> S_2`), and `verify_bearer_session(tok)` -> **`ADMIT`**!
- **Minimal Surgical Fix:** On `op="extend"`, forbid changing `opener_auth_seal`: require `opener_auth_seal == existing["opener_auth_seal"]` (or track a cumulative set `opener_auth_seals[]` and check ALL seals in the set on every `verify_bearer_session`, refusing if ANY is spent). Also verify `existing["opener_auth_seal"]` is still unspent before admitting `op="extend"`.

---

#### `H-11` — `verify_bearer_session` Completely Ignores `framework_contract.config_sha256` & `machine_clause_indices` (`D19-FIX-14` Gap)
- **Locations:** `tools/seallink_verifier.py:14415-14423, 14920-14933`
- **PoC:** [`poc_09_bearer_opener_seal_framework_and_ht_funding.py`](./poc_09_bearer_opener_seal_framework_and_ht_funding.py)
- **Root Cause:** `D19-FIX-14` wired `framework_contract.config_sha256` and `framework_contract.machine_clause_indices` enforcement into `admit_and_reserve` and `verify_session_open`, but **completely missed `verify_bearer_session`**! In `_validate_session_backing_grant:14415-14423`, `framework_contract_env` is validated only for seal liveness and discarded (never returned!). At `L14923-14931`, `_verify_contract_disclosed_clauses` runs ONLY on `parsed_contract` (the child contract). When an executor's `runtime_config_sha256` drifts away from `framework_contract.config_sha256` (or framework machine clauses are omitted), `admit_and_reserve` refuses `CONTRACT_CONFIG_MISMATCH` while `verify_bearer_session` **ADMITS**!
- **Observed Proof (`poc_09`):**
  - Control (`admit_and_reserve` with drifted `runtime_config_sha256 != cfg_fw`): **`REFUSE/CONTRACT_CONFIG_MISMATCH`**.
  - Exploit (`verify_bearer_session` with exact same drifted `runtime_config_sha256` and omitted framework clauses): **`ADMIT`**.
- **Minimal Surgical Fix:** Return `parsed_framework` from `_validate_session_backing_grant` and enforce `_verify_contract_disclosed_clauses(parsed_framework, framework_disclosed_clauses, ..., require_runtime_config=True)` (and `fw_cfg == child_cfg` consistency) inside `verify_bearer_session`.

---

#### `H-12` — `_verify_issuance_anchor_live` Checks `seal_tx` (`T`) Funding Inputs Against `a_h` Instead of `h_T` (+ Depth-2 `row_coin` Gaps)
- **Locations:** `tools/seallink_verifier.py:14342-14355, 14474-14492, 14561-14581`
- **PoC:** [`poc_09_bearer_opener_seal_framework_and_ht_funding.py`](./poc_09_bearer_opener_seal_framework_and_ht_funding.py)
- **Root Cause:** `SPEC-06 §4` and `D19-DEC-5` require every funding input of `seal_tx` (`T`, confirmed at `h_T`) to be confirmed strictly before `T` (`ph_t < h_T`). At `L14351-14355`, `_verify_issuance_anchor_live` checks `if ph_t is None or ph_t >= a_h:` — comparing against the **later issuance anchor height `a_h`** instead of `h_T`! Whenever `h_T < a_h`:
  - **`12A`:** Same-block funding of `seal_tx` (`ph_t == h_T < a_h`) is **ADMITTED**!
  - **`12B`:** Physically impossible non-causal funding (`h_T < ph_t < a_h`, spending an output confirmed in a FUTURE block!) is **ADMITTED**!
- **Observed Proof (`poc_09`):**
  - Control (`h_T == a_h`, same-block `ph_t == h_T`): `err=CHAIN_TX_CONSTRUCTION`.
  - Exploit `12A` (`h_T = a_h - 5`, same-block `ph_t == h_T`): **`err=None` (ADMITTED)**.
  - Exploit `12B` (`h_T = a_h - 5`, future-block `ph_t = h_T + 3 < a_h`): **`err=None` (ADMITTED)**.
- **Minimal Surgical Fix:** Resolve `h_t = self._tx_confirmed_height(seal_tx, chain)` and enforce `h_t is not None and h_t <= a_h` and `ph_t is not None and ph_t < h_t` for every input of `seal_tx`.

---

#### `H-13` — Unregistered Refusal Codes in `_PROPAGATE_HARD_ERRS`, Swallowed `JOURNAL_*`/`CHAIN_MISMATCH` in `_verify_backing_grant_chain`, & Class-2 Tip-Age Deadlock
- **Locations:** `tools/seallink_verifier.py:10432-10434, 10633, 13380-13396`; `tools/speclint.py:1521-1533`
- **PoC:** [`poc_10_refusal_codes_journal_clock_and_fido2_cfg.py`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py)
- **Root Cause:**
  1. **`13A` (Unregistered Refusal Codes):** `_PROPAGATE_HARD_ERRS` (`L10432-10434`) lists `"CHAIN_VOID"` and `"CHAIN_DISAGREEMENT"`, neither of which exists in `registry/refusal-codes.json` (real codes are `CHAIN_OBSERVATION_VOID` and `CHAIN_PEER_DISAGREEMENT`; missed by `speclint.py:1521-1533`!). As a result, `verify_artifact_ticket` does not propagate real `CHAIN_OBSERVATION_VOID` / `CHAIN_PEER_DISAGREEMENT` cleanly as hard errors, and `L10633` can leak raw inner refusal codes.
  2. **`13B` (Swallowed Hard Errors & Class-2 Deadlock):** `_verify_backing_grant_chain:13380-13396` calls `verify_notary_act(...)` WITHOUT forwarding `risk_class` (defaulting to `risk_class=1`, 3600s cutoff) and maps all refusal codes outside a 6-code allowlist into `NOTARY_REQUIRED`. Thus: (i) valid Class-2 invocations (`mail/read`, allowed up to `5400s` tip age) with a depth-2 `required_act` notary **deadlock at tip age `3601..5400s`** with `NOTARY_REQUIRED`; and (ii) `JOURNAL_FENCED`, `JOURNAL_LOST`, `CHAIN_MISMATCH`, and `CHAIN_UNHEALTHY` from `verify_notary_act` are silently swallowed into `NOTARY_REQUIRED`!
- **Observed Proof (`poc_10`):**
  - `13A`: `["CHAIN_VOID", "CHAIN_DISAGREEMENT"]` verified absent from `registry/refusal-codes.json`.
  - `13B`: Control (`tip_age=100s`, Class-2 depth-2 `required_act`): **`ADMIT`**. Exploit (`tip_age=4000s <= 5400s`, Class-2): **`REFUSE/NOTARY_REQUIRED`**. Exploit (bad genesis -> `CHAIN_MISMATCH`): swallowed into **`NOTARY_REQUIRED`**.
- **Minimal Surgical Fix:** Replace `"CHAIN_VOID"` -> `"CHAIN_OBSERVATION_VOID"` and `"CHAIN_DISAGREEMENT"` -> `"CHAIN_PEER_DISAGREEMENT"` in `_PROPAGATE_HARD_ERRS` (and lint all string literals matching `^[A-Z]+_[A-Z0-9_]+$` against `registry/refusal-codes.json` in `speclint.py`); forward `risk_class` to `verify_notary_act` and propagate all `CHAIN_*` and `JOURNAL_*` codes at `L13396`.

---

### MEDIUM Findings (`M-01`–`M-11`)

#### `M-01` — `FencedJournal` `from_dict` `recovery_boundary_cleared=True` Default & Non-Monotonic `append(...)` Regressions
- **Locations:** `tools/seallink_verifier.py:856, 984-991, 1242, 1270-1274, 1367-1374, 1399-1418, 1437-1448`
- **PoC:** [`poc_10_refusal_codes_journal_clock_and_fido2_cfg.py`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py)
- **Root Cause & Proof (`poc_10`):**
  1. `from_dict({"journal_id": ..., "recovery_fenced_at": 1795220000})` (omitting `"recovery_boundary_cleared"`) leaves `recovery_boundary_cleared=True`, bypassing the 7200s recovery fence (`L984-991`).
  2. `append("recovery", {"fenced_at": 1, "boundary_height": 750000, "boundary_header_time": 7202, ...})` unconditionally overwrites `recovery_fenced_at = 1` (`L1440`) and clears the active 7200s fence immediately (`cleared=True`).
  3. `append("session-state", op="extend")` on an already `closed=True` session unconditionally resets `closed=False`, re-opening a closed session (`L1399-1418`).
  4. `append("statement-head", seq=1)` after `seq=5` regresses `statement_heads[k]["seq"]` from `5 -> 1` (`L1367-1374`).
- **Minimal Surgical Fix:** Default `recovery_boundary_cleared = False` whenever `recovery_fenced_at is not None` in `from_dict`; enforce monotonic `fenced_at >= prev_fenced_at` in `append("recovery")`; forbid `op in ("open", "extend")` over a `closed=True` session; and enforce `seq >= prev_seq` in `append("statement-head")`.

---

#### `M-02` — Clock Regression via Unvalidated `rebracket_tip["now"]` in Provisional `verify_auth_challenge` (DEFAULT Config) & `check_chain_observation(require_observation_bracket=False)`
- **Locations:** `tools/seallink_verifier.py:2326-2338, 4073-4083, 4111-4117, 12296-12298`
- **PoC:** [`poc_10_refusal_codes_journal_clock_and_fido2_cfg.py`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py)
- **Root Cause & Proof (`poc_10`):**
  - `2A`: Under the **default** `Tier1Verifier`, provisional (unnamed) `verify_auth_challenge` checks `chain.now >= clock_watermark` (`L4080`), then evaluates expiration against `self._decision_now(chain)` (`L4111`) without ever calling `check_rebracket`! Setting `rebracket_tip["now"] = 1950` (`<< clock_watermark`) causes DEFAULT `Tier1Verifier` to **`ADMIT`** an ancient expired challenge (`issued_at=1900, expires_at=2000`; control without regressed `rebracket_tip["now"]` refuses `AUTH_CHALLENGE_EXPIRED`).
  - `2B`: `check_chain_observation(require_observation_bracket=False)` skips `check_rebracket` when `observation_bracket` is absent (`err=None`), even though `_decision_now()` still returns the regressed `rebracket_tip["now"] = 1950`!
- **Minimal Surgical Fix:** Validate `rebracket_tip["now"] >= clock_watermark` and `rebracket_tip["now"] >= chain.now` directly inside `_decision_now` / `check_chain_observation` AND in `verify_auth_challenge:4080` regardless of `require_observation_bracket` or provisional mode.

---

#### `M-03` — `executor_cfg["expected_rp_id"]` Ignored in 4 of 6 FIDO2 Entrypoints & Missing FIDO2 Origin Config on `verify_cert_entry_proof`
- **Locations:** `tools/seallink_verifier.py:4131, 4337, 4568, 11569-11630, 11814, 11876`
- **PoC:** [`poc_10_refusal_codes_journal_clock_and_fido2_cfg.py`](./poc_10_refusal_codes_journal_clock_and_fido2_cfg.py)
- **Root Cause & Proof (`poc_10`):** Unlike `admit_and_reserve` and `verify_session_open`, `verify_statement` (`L11814, 11876`), `verify_auth_challenge` (`L4131`), `verify_auth_upgrade` (`L4337`), and `verify_auth_entry` (`L4568`) ignore `executor_cfg["expected_rp_id"]`:
  - `3A`: On a multi-tenant verifier with `self.expected_rp_id="example.org"`, passing `executor_cfg={"expected_rp_id": "sub.example.org"}` is silently ignored and falls back to `"example.org"` — **`ADMIT`**ting an `example.org` signature for the `sub.example.org` tenant (control with kwarg `expected_rp_id="sub.example.org"` refuses `WIRE_SIGNATURE`).
  - `3B`: With `self.expected_rp_id=None`, passing `executor_cfg={"expected_rp_id": "example.org"}` rejects valid `example.org` FIDO2 statements (`REFUSE/WIRE_SIGNATURE`).
  - `3C`: `verify_cert_entry_proof` lacks `expected_hosts` and `executor_cfg` parameters completely.
- **Minimal Surgical Fix:** Use unified helper `eff_rp = expected_rp_id or (executor_cfg.get("expected_rp_id") if isinstance(executor_cfg, dict) else None) or self.expected_rp_id` across all 6 FIDO2 entrypoints and add `expected_hosts` + `executor_cfg` forwarding to `verify_cert_entry_proof`.

---

#### `M-04` — `HttpsUri` / `RelayUri` Permit `#` Fragment (Contradicting `SPEC-01 §7:229`) + Non-Global RFC 9374 `2001:30::/28` & Incomplete `registry/locator-schemes.json` SSOT
- **Locations:** `schemas/common.schema.json:213`, `tools/seallink_ref.py:4601-4610`, `registry/locator-schemes.json`
- **PoC:** [`poc_11_uri_hist_role_csv_logseal_and_raw_origin.py`](./poc_11_uri_hist_role_csv_logseal_and_raw_origin.py)
- **Observed Proof (`poc_11`):**
  - `4A`: Both `sl.validate_https_uri` / `sl.validate_relay_uri` AND Draft 2020-12 schemas accept `https://example.org/manifest.json#frag` and `wss://relay.example.org/ws#frag` (`True` / `None`), directly violating `SPEC-01 §7:229` ("MUST NOT contain `#` fragments").
  - `4B`: RFC 9374 non-global DRIP prefix `https://[2001:30::1]/m.json` is accepted (`True`), and `registry/locator-schemes.json` omits `2001:db8::/32`, `3fff::/20`, and `2001:30::/28` (SSOT drift).
- **Minimal Surgical Fix:** Reject `"#" in uri` in `validate_https_uri`, `validate_relay_uri`, and `HttpsUri`/`RelayUri` schema patterns; add `2001:30::/28` to SSRF denylists and sync `2001:db8::/32`, `3fff::/20`, `2001:30::/28` into `registry/locator-schemes.json`.

---

#### `M-05` — `_resolve_historical_role_policy` Trusts Non-Owner-Authored (`SIGHASH_NONE`) Role Values & `_is_0x0e_guardian_csv_branch` Overflow / Crash / `CastToBool` Bugs
- **Locations:** `tools/seallink_verifier.py:3332-3367, 4886-4910`
- **PoC:** [`poc_11_uri_hist_role_csv_logseal_and_raw_origin.py`](./poc_11_uri_hist_role_csv_logseal_and_raw_origin.py)
- **Observed Proof (`poc_11`):**
  - `5A`: Live `resolve_role_policy` ignores an intermediate `SIGHASH_NONE` update writing attacker key `k_fake`, keeping `k_legit`; `_resolve_historical_role_policy(nrec, "grant", ..., h_no)` skips authorship checks and **returns `k_fake`**!
  - `5B`: `_is_0x0e_guardian_csv_branch` returns `True` for out-of-range `version=0x100000000` (> `uint32` max), returns `True` for non-minimal `CastToBool` false selectors `["00", "80"]` (contradicting Profile `W` strict minimal `""`), and raises an uncaught `ValueError` on non-hex witness items (`"zzzz"`).
- **Minimal Surgical Fix:** Filter `_resolve_historical_role_policy` strictly to updates with `u.get("_owner_authored") is True`; in `_is_0x0e_guardian_csv_branch`, require `2 <= ver <= 0x7FFFFFFF` (or `<= 0xFFFFFFFF`), require exact `wit[-2] == ""` and `wit[-3] == ""`, and guard `bytes.fromhex` inside `try/except ValueError: return False`.

---

#### `M-06` — `0x0b(role="log_seal")` Forbidden by `invocation.schema.json` Closure Schema, Mode 4d `peaks[]` Requirement, & Untrusted `log_ctx` Crashes
- **Locations:** `schemas/invocation.schema.json:462-476`; `tools/seallink_verifier.py:8515, 10002-10011, 10130`
- **PoC:** [`poc_11_uri_hist_role_csv_logseal_and_raw_origin.py`](./poc_11_uri_hist_role_csv_logseal_and_raw_origin.py)
- **Observed Proof (`poc_11`):**
  - `6A`: `JournalEntry(kind="closure")` accepts `role="notary"` (`None`), yet rejects `role="log_seal"` with **`WIRE_MEMBER`**, preventing durable `FencedJournal` persistence of `0x0b(role="log_seal")` freezes.
  - `6B`: Non-dict `trusted_epoch_anchor="not-a-dict"` and `log_ctx={"checkpoint": "not-a-dict", ...}` both raise unhandled **`AttributeError`** crashes.
  - `6C`: Mode 4d (`L10002-10011`) gates `cumulative_entries_count` fraud on `isinstance(peaks, list)` even though `cumulative_entries_count` mismatch is provable from `(cp_prev, cp_next)` alone without `peaks[]`.
- **Minimal Surgical Fix:** Add `"log_seal"` to `invocation.schema.json` closure `role` enum and persist `0x0b(log_seal)` freezes durably; validate dict types on `log_ctx` & `trusted_epoch_anchor` before attribute access; decouple `cp_next.cumulative_entries_count != cp_prev.cumulative_entries_count + cp_next.batch_count` from `peaks` in Mode 4d.

---

#### `M-07` — Raw `bytes` `origin_bundle` `TypeError` Crash & 16 KB Truncation (`seallink-origin/1` Allows 64 KB) + Post-Activation `B_2` Conflicting `link.origin` Ignored
- **Locations:** `tools/seallink_verifier.py:5040-5043, 6598-6643, 7400-7407, 13175-13188, 14585-14598`
- **PoC:** [`poc_11_uri_hist_role_csv_logseal_and_raw_origin.py`](./poc_11_uri_hist_role_csv_logseal_and_raw_origin.py)
- **Observed Proof (`poc_11`):**
  - `7A`: `_pick_origin_bundle_for_oid(oid, b"...")` crashes with **`TypeError`** (`L7400`), and `_pick_origin_bundle_for_oid(oid, {"origin": 18KB_bytes})` truncates/returns `None` at `16384` bytes despite `seallink-origin/1` permitting `65536` bytes.
  - `7B`: After voluntary rebind activation onto `B_2`, a post-activation owner-authored update on `B_2` writing a **conflicting `link.origin = other_oid`** is silently ignored (`err=None, active=id/alice-v2`).
- **Minimal Surgical Fix:** Guard `isinstance(origin_bundle, dict)` in `_pick_origin_bundle_for_oid` and lift raw `origin` bytes decode limit to `65536`; enforce `link.origin == oid` consistency on post-activation `B_2` updates (`L6598-6643`).

---

#### `M-08` — `ColdNamecoinObserver` Frameless Revocation Spend `vout 0` Wallet-Chain DoS (`CHAIN_UNHEALTHY`), `-5:` Substring Misclassification, & Malformed `raw_hist` Crash
- **Locations:** `tools/nc_rpc_adapter.py:206, 808, 1604, 1635-1638, 1902-1918`
- **PoC:** [`poc_12_adapter_site_mutation_speclint_mig_and_lows.py`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py)
- **Observed Proof (`poc_12`):**
  - `8A`: `_is_rpc_not_found(RuntimeError("socket reset at 2026-05-01T12:00:00-5:00 (EOF)"))` returns **`True`** (due to bare `"-5:" in msg`), turning transient timezone-logged RPC socket errors into false `absent_txids`!
  - `8B`: Spending a revoked grant seal with a standard frameless revocation tx whose `vout 0` returns change to an active wallet causes `_continuation_vouts_for_spender:1637` to walk the wallet's entire unrelated UTXO spend chain until `hop > max_spend_hops` -> **`node_reachable=False` (`CHAIN_UNHEALTHY` DoS)**.
  - `8C`: Malformed `raw_hist[0]["vout"] = "not-an-int"` crashes `_discover_name_lineages:1604` with unhandled `ValueError`.
- **Minimal Surgical Fix:** Parse structured JSON-RPC error codes instead of substring `"-5:"`; only follow `vout 0` on frameless spends when `out_by_n[0]` matches a known seal `policies_by_spk` (not arbitrary wallet outputs); guard `int(first_it.get("vout", 0))` against non-integers.

---

#### `M-09` — `tools/build_site.py` Archived Standalone HTML Always Silently Fails (`NameError: _page` + `TypeError: standalone=True`) & Backslash `/\evil.com` Link Bypass
- **Locations:** `tools/build_site.py:139, 854-868`
- **PoC:** [`poc_12_adapter_site_mutation_speclint_mig_and_lows.py`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py)
- **Observed Proof (`poc_12`):**
  - `9A`: `markdown_to_html("[click](//evil.com/phish)", {})` strips the link (control), while `markdown_to_html("[click](/\\evil.com/phish)", {})` emits `<a href="/\evil.com/phish">click</a>` (treated as protocol-relative `//evil.com` by browsers!).
  - `9B`: `build_site.py:854-861` calls undefined `_page(..., standalone=True)` (and `render_page` has no `standalone` parameter), guaranteeing `NameError` silently swallowed by `except Exception: pass` at `L867-868` so archived standalone HTML editions are never generated.
- **Minimal Surgical Fix:** Reject `lower_norm.startswith(("//", "/\\", "\\/", "\\\\"))` at `L139`; replace `_page(..., standalone=True)` with the real `render_page` signature and log/fail instead of bare `except Exception: pass`.

---

#### `M-10` — `tools/mutation_audit.py` & `tools/speclint.py` Physical-Consistency Gate Blind Spots (`D19-DEC-10`)
- **Locations:** `tools/mutation_audit.py:265-277, 503-508`; `tools/speclint.py:1835-1999`
- **PoC:** [`poc_12_adapter_site_mutation_speclint_mig_and_lows.py`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py)
- **Observed Proof (`poc_12`):**
  - `10A`: `_collect_bool_logic_positions:265-277` ignores `ast.Assign` and `ast.AnnAssign`, leaving **`243` production statements (`470` `and`/`or` connectives)** in `tools/seallink_verifier.py` completely unmutated despite the reported `100.0%` logic score; and `L503-508` breaks on the first refusal code in multi-code `return` expressions (e.g., `L13396`).
  - `10B`: `speclint.py` `D19-DEC-10A` Physical-Consistency Gate does not cross-check `spent_by_txid <-> inputs[]` or forbid confirmed transactions from spending `in_mempool` parent outputs.
- **Minimal Surgical Fix:** Include boolean-valued `ast.Assign`/`ast.AnnAssign` nodes (where RHS contains `Compare`/`UnaryOp(Not)`/`BoolOp`) and iterate all refusal code matches in `mutation_audit.py`; add `spent_by_txid <-> inputs[]`, `confirmed spending in_mempool`, and `tx_h <= tip_height` checks to `speclint.py`.

---

#### `M-11` — `verify_migration` Swallows Propagated Refusal Codes (`MANIFEST_ROLLBACK`, `JOURNAL_*`, `CRED_ISSUER_CLOSED`) & `verify_statement` Accepts Dirty `private_body_salt_hex`
- **Locations:** `tools/seallink_verifier.py:11750, 15235-15247, 15382-15384, 15402-15411`
- **PoC:** [`poc_12_adapter_site_mutation_speclint_mig_and_lows.py`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py)
- **Observed Proof (`poc_12`):**
  - `11A`: `verify_statement:11750` passes `private_body_salt_hex` directly to `bytes.fromhex(...)`, **admitting** `"  " + salt.upper() + "\n"` (whitespace + uppercase!).
  - `11B`: `verify_migration:15235-15247, 15382-15384, 15402-15411` converts `d_merr`, `f_res.refusal_code`, and `s_res.refusal_code` (including `MANIFEST_ROLLBACK`, `JOURNAL_FENCED`, `JOURNAL_LOST`, `CRED_ISSUER_CLOSED`) into `SERVICE_MIGRATION_INVALID`.
- **Minimal Surgical Fix:** Require `bool(sl.HEX64_RE.match(private_body_salt_hex))` at `L11750`; propagate `JOURNAL_*`, `CHAIN_*`, `MANIFEST_ROLLBACK`, and `CRED_ISSUER_CLOSED` in `verify_migration`.

---

### LOW Findings (`L-01`–`L-04`)

All 4 verified in [`poc_12_adapter_site_mutation_speclint_mig_and_lows.py`](./poc_12_adapter_site_mutation_speclint_mig_and_lows.py):

- **`L-01` (Gatekeeper Gossip Cross-Log `log_id` & Tier-2 `expected_cursor` Optional Fields):** `seallink_verifier.py:10795-10799` keys `verified_head_state_seq` by `(role, actor_key, denial_key)` without `log_id` (allowing a different log of the same actor to supersede a gossip veto); `L11038-11050` treats `name` and `registration` as optional in `expected_cursor` and omits `int/bool` guards on `vout`/`height`.
- **`L-02` (`either_of_2(a=2-of-2)` Refusal Code Drift & Unchecked `construction="L"` Under `enforce_schemas=False`):** `compile_script_policy` rejects `either_of_2(a=2-of-2)` with `CHAIN_SCRIPT_UNSUPPORTED` while `schemas/common.schema.json` returns `WIRE_MEMBER`; `_verify_issuance_anchor_live` has no runtime check rejecting `revocation.construction == "L"` when `enforce_schemas=False` (`err=None`).
- **`L-03` (`log.schema.json` Missing `maximum: 4096` & `verify_ward_approvals` Missing Direct Chain/Journal Guards):** `schemas/log.schema.json:189-192` documents `seq <= 4096` only in `description` without `"maximum": 4096`; `verify_ward_approvals:7248` omits direct `_check_chain_binding`/`_check_journal` checks for standalone callers; `ADR-010:32` prose lists envelope sizes inconsistently.
- **`L-04` (`allowed_origins` Native-Only Filter Permits `file://` / `javascript:` / Whitespace):** `seallink_ref.py:1570-1573` blocks `http://`/`https://` in `allowed_origins` but accepts `file:///app` and `javascript:alert(1)` (`ok=True, code='OK'`).

---

## 3. Dropped / Unconfirmed Hypotheses

In strict adherence to empirical PoC verification, the following initial hypotheses were tested against unmodified `fe8cc226` and **explicitly dropped or narrowed**:

1. **Hypothesized `0x14` `seq >= 259` `D19-FIX-04 #1` brick via `prev_log_outpoint` alone (`nc_rpc_adapter.py:364, 1880`):** Although `prev_log_outpoint` does leak into `target_outpoints` (`is_log_chain=False`), `L1959` sets `child_is_log = is_log_chain or _is_0x14_tx(spender)`, which flips `is_log_chain` to `True` at hop 1. Thus `prev_log_outpoint` alone does not hit the 257-hop cap; the actual proven `D19-FIX-04` brick is **`H-01` (`1A`)** (`trusted_log_heads` stopping `log_back_q` and triggering `max_spender_scan_blocks=256` on historical ticket checkpoints).
2. **Hypothesized standalone `terminal: true` skip (`nc_rpc_adapter.py:394`) hiding `t_term:1` on schema-valid `LogCheckpoint`s:** Because `schemas/log.schema.json:178` requires `prev_log_outpoint` even on `seq == 1, terminal == true`, `prev_log_outpoint` leaks into `target_outpoints` and walks `prev -> t_term -> t_l3_1`. Narrowed to the actually reproducible multi-log global `log_genesis_outpoints` suppression on `TrustedEpochAnchor` / genesis handoffs (**`H-01 1B`**).
3. **Hypothesized `verify_statement` / `verify_auth_challenge` accepting arbitrary cross-subdomain origins when `expected_rp_id=None`:** Empirical testing confirmed `L11815` fails closed (`WIRE_SIGNATURE`) when `eff_rp` is `None`. Narrowed to the true proven bug (**`M-03`**): `executor_cfg["expected_rp_id"]` is ignored in 4/6 entrypoints, causing both a multi-tenant restriction bypass (when `self.expected_rp_id` is set) and false refusals (when `self.expected_rp_id` is `None`).
4. **Hypothesized `tools/speclint.py` `sys.path.append` exploitation (`L37-39`) & `mutation_audit.py` `self_test_ranges` line-shift bypass:** No shadowing module exists in the repo (latent hygiene only), and `self_test_ranges` line-shift fails safe rather than skipping production lines.

---

## 4. `VERIFIED — NO EXPLOIT FOUND` Inventory

Every hardened control below was actively attacked with adversarial inputs against unmodified `fe8cc226` and held cleanly:

- **Surface 1 (Witness Profile `W` & Script Templates):** Canonical P2WSH `witnessScript` template parser (all dead branches `OP_0 OP_IF..OP_DROP OP_1`, `OP_RETURN`, `OP_CODESEPARATOR`, extra witness items, missing `NULLDUMMY`, `len(sigs) != m`, non-minimal push / CScriptNum, BIP-66 DER malleability, Taproot/P2A rejection); exhaustive 475-combination `either_of_2` vs `arbiter_or_both` P2WSH script collision check; `verify_termination` `0x08` branch-to-`termination_branch` enforcement; `0x02` `is_batch_sib_linkage` removal (`D19-DEC-5`); `Grant.revocation.construction="L"` schema rejection under default `enforce_schemas=True`.
- **Surface 2 (`0x14` Logs & `0x0b` Isolation):** `D19-DEC-1` 2-hop dummy revocation erasure (valid-sig `rec_b` / `absent` SMT caught by non-adjacent Mode 2/3 seal-chain ancestry); `0x0b(role ∈ {"cred","notary","release"})` isolation from `0x14` log spines; `D19-FIX-03` `prev_hint_env` ordering; `D19-FIX-02` same-`seq` RBF `checkpoints_peaks[]` preservation; `seq <= 4096` hard cap; Mode 4a/4b/4c & Mode 4d (when `peaks[]` provided); EOL P2A spend blocked by Profile `W`; `is_head=False` truncation & same-`seq` equivocation (`D19-FIX-01`).
- **Surface 3 (82-Byte `0x13`, Origin Automaton & Guardians):** 82-byte `0x13` codec (`<II`, `b2_reg_vout > 65535`, `0xFFFFFFFF`, 80-byte rejected); `h_offer == h_13` & unconfirmed `T_offer` inertness; post-maturity `B_2` key rotation (`D19-DEC-2B`); self-sufficient `B_k`; complete removal of `active_binding_invalid` & `state3_locked_tail`; `0x15..0x1f` critical frames on `updates[0]`; sticky `State 4` ward anti-forgery; `0x0f` monotonic `eff_h(R+1)`; `valid_from_height` boundary checks; `max_slots=8` (zero residual `32` across code/schemas) & `128 KB` ward envelopes (`D19-DEC-7`).
- **Surface 4 (FIDO2, CBOR, Wire, `federated-screening`, `FencedJournal`, Quotas):** FIDO2 web-origin ban in `allowed_origins`, `is_valid_rp_id`/`_rp_id_matches_service`; CBOR tag depth `<= 16` + Tag 2/3 bignums; `jcs_validate` 4.3 KB DoS guard; Unicode noncharacters (`SL-WIRE-005`/`WIRE_STRING` in keys & values); `clientDataJSON` I-JSON bounds; `fromhex` whitespace rejection in `seallink_ref.py`; NIP-19 TLV lengths/UTF-8/mandatory fields; `NameValue.nostr.relays` dict SSRF; `federated-screening` local `trust_root_pin` & `seallink-pii-disclosure/1`; `FencedJournal` recovery `unsettled_reservations` burn, `boundary_header_time == fenced_at + 7200` fence, `replay_persisted_entries` restart replay, 4-tuple `_normalize_qkey`, & scoped nonces; `verify_assent` inverted lifetime; `verify_migration` 72h TTL & `" ."` export filter; pre-registration grant anchor (`D19-FIX-13`); `framework_assents`/`config_sha256` in `admit_and_reserve`.
- **Surface 5 (Tier-2 SPV, Gatekeeper, Adapter & Supply-Chain CI):** Tier-2 SPV Page-1 cold-rotation derivation; legacy registrar `OP_NAME_NEW` parity; `max_tip_age_seconds` (`5400`s) staleness; AuxPoW/MTP; Gatekeeper `head_state_seq` gossip supersession mechanics & `standard`/`hardened` veto separation; `nc_rpc_adapter.py` P2A BFS exclusion, `max_hint_names` fail-closed, 82B `0x13` cold discovery, `MEMPOOL_RBF_RACE`, `funding_prevouts` full outputs; embedded tag-name replay guard (`git cat-file tag`), Tag<->16 `$id` equality check, `origin/main` extraction into `${RUNNER_TEMP}` in `deploy-site.yml`, `versionsort.suffix=-`, `--target "${TAG_COMMIT}"`, `--vectors-only` oracle & production `AssertionError` classification.

---

## 5. Pre-`v1.0.0-rc1` Go/No-Go Release Criteria

Before tagging **`v1.0.0-rc1`**, the following items MUST be closed and verified by re-running this entire 12-PoC regression suite (expecting all 12 exploits to fail cleanly while all positive controls continue to pass):

1. **All 7 BLOCKERs (`B-01`–`B-07`) resolved:**
   - Lock Mode 4 `cp_next_raw_hex` strictly to verified `log_id` UTXO spends (`B-01`) and ban untrusted `log_ctx["trusted_epoch_anchor"]` (`B-02`).
   - Close stateful `0x14` jump/reorg history rewrite (`B-03`) and unblock stateful Gatekeeper `seq=1 -> 3` / reorg progression (`B-04`).
   - Add `seq`/`terminal` to `TrustedEpochAnchor`, fix `L1->L2->L3` warm handover & `L10195` `AssertionError` (`B-05`).
   - Fix Mode 4 `L0_term` ancestor isolation, `resolve_name(require_writer=False)` non-owner inertness, and `0x0b(log_seal)` handover propagation (`B-06`).
   - Replace the SHA-1 fixed-point Catch-22 in `.github/workflows/release.yml` and close the dotted-RC regex bypass (`B-07`).
2. **All 13 HIGHs (`H-01`–`H-13`) resolved:** Especially `ColdNamecoinObserver` `trusted_log_heads` (`H-01`), Tier-2 transfer `SLNK` parity (`H-02`), Mode 2/3 fraud blind spots (`H-03`), `0x0f` guardian closure keying (`H-04`), `D19-DEC-3C` `0x10` `majority_disclosure` split-brain (`H-05`), `0x13` & `blocks[bh]` fail-opens (`H-06`, `H-07`), origin recursion/org auth (`H-08`), pre-auth federation CAS (`H-09`), bearer `opener_auth_seal` & framework enforcement (`H-10`, `H-11`), `seal_tx` `h_T` funding (`H-12`), and unregistered refusal codes + Class-2 deadlock (`H-13`).
3. **Recommended before RC1 freeze:** Close `M-01`–`M-11` (especially `M-01` `FencedJournal`, `M-02` provisional auth clock regression, `M-03` FIDO2 `expected_rp_id`, `M-05` historical role non-owner trust, `M-06` `log_seal` closure schema, and `M-10` `mutation_audit`/`speclint` coverage).
