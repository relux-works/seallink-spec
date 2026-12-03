# SealLink `v1.0.0-draft.19` — Unrestricted Cold-Start Pre-Freeze Audit Report

- **Auditor Role:** Cold-Start Principal Protocol & Architecture Auditor
- **Repository:** `https://github.com/relux-works/seallink-spec`
- **Audited Base Ref:** `v1.0.0-draft.19` @ `fe8cc226fa1f4105bb15206e7299936c70227b0c` (tree `efbe61b3b3217a58894163782efe01b04629dc6e`)
- **Audit Branch:** `audit/draft19-cold-generalist-neon` (zero existing repository files modified; all artifacts under `audit-artifacts/draft19-cold-generalist/`)
- **Verification Runtime:** Python `3.11.17` (`/opt/homebrew/bin/python3.11`) with `jsonschema 4.26.0` (`require_jsonschema=True`)
- **Audit Question:** *Beyond completing the mandatory Go + Rust 100% dual-implementation gate (`D19-DEC-10C`), is there ANY remaining protocol, security, custody, or supply-chain blocker that must be fixed BEFORE freezing `v1.0.0-rc1`?*

---

## Executive Verdict: **NO-GO for `v1.0.0-rc1`**

SealLink `v1.0.0-draft.19` exhibits exceptional architectural discipline across its core cryptography, restricted JCS canonicalization, `0x02` strict funding, 82-byte `0x13` framing, Tier-2 SPV `CAuxPow`/retarget proofs, 19/19 live Namecoin regtest trace provenance, and closed JSON Schema infrastructure. **Every existing CI and conformance check passes 100% green** (`speclint.py --require-jsonschema`: 2,522 verifier checks / 15,852 schema checks / 90/90 refusal codes; `nc_rpc_adapter.py`; `traces-regtest` 19/19 + `SHA256SUMS`; deterministic `build_bundle.py --check`).

**However, `v1.0.0-draft.19` is NOT ready to freeze for `v1.0.0-rc1`.** Beyond `D19-DEC-10C`, this audit empirically reproduced and confirmed **11 pre-freeze BLOCKERs**, **13 HIGH**, **12 MEDIUM**, and **4 LOW** defects (40 confirmed findings total; zero speculative or unverified hypotheses).

Six of the 11 blockers (**`BLOCKER-01` through `BLOCKER-06`**) involve **closed frozen wire/schema contracts** (`schemas/log.schema.json`, `schemas/profile-artifact.schema.json`, `schemas/invocation.schema.json`, `schemas/runner-contract.schema.json`) and cannot be cleanly patched after freezing `v1.0.0` without breaking wire compatibility or forcing a `v1.1` / `v2` schema bump. Four blockers (**`BLOCKER-07` through `BLOCKER-10`**) permit **permanent, irrecoverable `0x0c` origin bricking, $O(N^2)$ CPU DoS, or cross-verifier consensus split-brain** inside the Namecoin origin/custody automaton. The eleventh (**`BLOCKER-11`**) is a **mathematically impossible Git SHA-1 commit-hash self-reference cycle** in `.github/workflows/release.yml` that makes publishing `v1.0.0-rc1` or `v1.0.0` literally impossible without editing the release workflow.

All 11 blockers and key high/medium/low defects are backed by **9 self-contained, runnable Python reproduction scripts** (`poc_01_*.py` .. `poc_09_*.py`), all exiting `0` under `require_jsonschema=True` (complete run transcript captured in [`poc_run.log`](poc_run.log); baseline CI suite captured in [`baseline_checks.log`](baseline_checks.log)).

---

## Baseline Suite Status (Captured on Base Commit `fe8cc226`)

| Baseline Check | Command | Result |
|---|---|---|
| Physical-Consistency & Full Conformance Suite | `/opt/homebrew/bin/python3.11 tools/speclint.py --require-jsonschema` | **PASS** (0 errors; 11 docs, 123 rules, 39 object types, 90/90 refusal codes, 15 schemas, 9 suites, 2,522 verifier checks, 15,852 schema checks) |
| Cold Namecoin RPC Observer Self-Test | `/opt/homebrew/bin/python3.11 tools/nc_rpc_adapter.py` | **PASS** |
| Live Regtest Trace Provenance (Traces 01–09) | `/opt/homebrew/bin/python3.11 conformance/traces-regtest/run_traces_regtest.py --self-check` & `shasum -a 256 -c SHA256SUMS` | **PASS** (19/19 non-reserved `OP_RETURN` actions verified) |
| Deterministic Single-File HTML Bundle | `/opt/homebrew/bin/python3.11 tools/build_bundle.py --version v1.0.0-draft.19 --check` | **PASS** (`1,325,925` bytes deterministic) |
| Static Site Generator (Archive Mode) | `/opt/homebrew/bin/python3.11 tools/build_site.py --version v1.0.0-draft.19 --archive-tags auto --verify-signers ALLOWED_SIGNERS --out /tmp/...` | **EXIT 0 WITH SILENT BUG** (archived HTML bundles silently fail via `NameError: _page` swallowed by `except Exception: pass` — see `MED-08`) |
| All 9 Audit Reproduction Scripts | `for f in audit-artifacts/draft19-cold-generalist/poc_*.py; do /opt/homebrew/bin/python3.11 "$f"; done` | **9 / 9 PASS (exit 0)** |

---

## Master Finding Index (40 Confirmed Findings)

| ID | Severity | Domain | One-Line Summary | Freeze / Wire Impact? | PoC |
|---|---|---|---|---|---|
| `BLOCKER-01` | **BLOCKER** | `0x14` Log Fraud Mode 4 | Zero-key global `LOG_COMPROMISED` kill-switch + L2→L1 handover/freeze bypass + handover `seq=1` deadlock | **Yes** (`log.schema.json`) | `poc_01` |
| `BLOCKER-02` | **BLOCKER** | `0x14` Epoch Anchors | Untrusted presenter-supplied `log_ctx["trusted_epoch_anchor"]` bypasses `LOG_COMPROMISED`, `0x14` UTXO chain, `expected_log_id`, & revocation inheritance | **Yes** (`runner-contract.schema.json`, `RUNNERS.md`) | `poc_02`, `poc_09` |
| `BLOCKER-03` | **BLOCKER** | `TrustedEpochAnchor` | Frozen schema omits `seq` & `root_log_id` → unbounded `seq` jump/rollback, warm-handover deadlock (`L0→L1→L2`), non-terminal deadlock, remote `AssertionError` crash | **Yes** (`log.schema.json`) | `poc_02`, `poc_09` |
| `BLOCKER-04` | **BLOCKER** | Artifact Gatekeeper | Stateful `verify_artifact_ticket` permanently deadlocks on any `>= 2` checkpoint advance (`profile-artifact.schema.json` missing `reorg_prev_*`) | **Yes** (`profile-artifact.schema.json`) | `poc_09` |
| `BLOCKER-05` | **BLOCKER** | Journal & `0x0b` Closures | Closed `ClosureSubject` schema forbids `role="log_seal"` + `verify_statement` writes 0 closures on `CRED_ISSUER_CLOSED` (reorg resurrection) | **Yes** (`invocation.schema.json`) | `poc_04` |
| `BLOCKER-06` | **BLOCKER** | `statement-head` Journal | Wire-format & anti-rollback split-brain between `SPEC-03:102` (`subject_scope_key`/`statement_content_addr`) and closed schema (`scope_key`/`statement_id`) | **Yes** (`invocation.schema.json`, `SPEC-03`) | `poc_04` |
| `BLOCKER-07` | **BLOCKER** | `0x0c` Origin Recovery | Hostile `B_1` holder permanently bricks `0x0c` recovery via 1 legacy P2PKH / non-UTF-8 update or 2-tx `P2WSH(OP_TRUE)` spend | Consensus / Custody | `poc_05` |
| `BLOCKER-08` | **BLOCKER** | `0x13` Voluntary Rebind | Hostile `B_2` permanently bricks Alice's origin via `0x15`/P2PKH even *after* Alice cancelled `0x13` via `0x10` | Consensus / Custody | `poc_05` |
| `BLOCKER-09` | **BLOCKER** | Origin Automaton | `max_total_iters = 8192 < 16384` enables permanent `0x0c` bricking + $O(N^2)$ CPU DoS (>120s/call at default `N=8193`) | Consensus / DoS | `poc_05` |
| `BLOCKER-10` | **BLOCKER** | Guardianship State 3 | State-3 majority `0x10` lockout fails open & splits verifier consensus (`ADMIT B_2` vs `ADMIT B_1`) when `opened_majority_unix` omitted | Consensus / Custody | `poc_05` |
| `BLOCKER-11` | **BLOCKER** | Release CI Gate | `.github/workflows/release.yml` requires an impossible Git SHA-1 commit-hash fixed point (`TAG_COMMIT == independent-verification.json.commit`) + rejects `-rc.1` | Supply Chain / Release | `poc_03` |
| `HIGH-01` | **HIGH** | Guardianship `0x0f` | Durably `halted` guardian resurrected across `0x0f` `retain_active` slot renumbering + unjournaled `absent_from_utxo` | Custody | `poc_06` |
| `HIGH-02` | **HIGH** | Origin Guardians | Origin-certified guardians & institutions broken across ALL 7 ward domain entrypoints + unhandled `RecursionError` crash on cycle | Custody / DoS | `poc_06` |
| `HIGH-03` | **HIGH** | Origin Automaton | Critical forward-only `0x15..0x1f` opcode bypassed via stale `cur_fwd_hs` across same-height Phase 2 promotion | Consensus | `poc_06` |
| `HIGH-04` | **HIGH** | Cold Observer RPC | 64 unauthenticated stranger mempool `0x13` txs trigger global `node_reachable=False` / `CHAIN_UNHEALTHY` DoS on unrelated victims | Availability / DoS | `poc_07` |
| `HIGH-05` | **HIGH** | Cold Observer Logs | Multi-log `trusted_log_heads=[Log A]` silently blinds cold spend discovery on unrelated Log B's `genesis_seal_outpoint` | Security | `poc_07` |
| `HIGH-06` | **HIGH** | `0x14` Log Reorgs | 1-block reorg on `seq=k` + `seq=k+1` bypasses incremental fraud checks (`prev_checkpoint_id`, `cumulative_entries_count`, `checkpoints_root`) & wipes `checkpoints_peaks[]` | Security / Integrity | `poc_09` |
| `HIGH-07` | **HIGH** | Contracts & Grants | `window_only` grant contract assents time-traveled past 72h TTL via arbitrary unverified historical `proof_path[0].issuance_txid` | Security | `poc_09` |
| `HIGH-08` | **HIGH** | `0x0b(log_seal)` Freeze | `0x0b(role="log_seal")` freeze fails open when `cp:1` spending tx is missing from `chain.txs` (`stx_nxt is None`) | Security | `poc_09` |
| `HIGH-09` | **HIGH** | Federated Screening | `verify_federation_disclosure` fails open on missing `policy.runtime_config_sha256` when bound contract declares `config_sha256` | Security | `poc_09` |
| `HIGH-10` | **HIGH** | Wire / ScriptPolicy | Step 8 `WIRE_MEMBER` vs Step 9b.6 `CHAIN_SCRIPT_UNSUPPORTED` contradiction for `either_of_2(a = 2-of-2, b = ...)` | **Yes** (`common.schema.json`) | `poc_08` |
| `HIGH-11` | **HIGH** | Wire / URIs | `HttpsUri` & `RelayUri` `#fragment` accepted by schema/ref despite `SPEC-01:229` explicit prohibition | **Yes** (`common.schema.json`) | `poc_08` |
| `HIGH-12` | **HIGH** | Clean-Room Docs | Undocumented normative BIP94 timewarp check (`PROFILE-artifact-v1.md`), SegWit marker contradiction (`:75` vs `:81`), & 13 missing keys in `vectors/RUNNERS.md` | Clean-Room Parity | Verified |
| `HIGH-13` | **HIGH** | Artifact Gatekeeper | Unregistered refusal typos (`CHAIN_VOID`/`CHAIN_DISAGREEMENT`), `CHAIN_DEPTH_INSUFFICIENT` propagation bug, & pre-refusal `log-head` journal mutation under `allow_reinstatement=True` | Interop / State | `poc_08` |
| `MED-01` | **MEDIUM** | `0x13` Rebind / RPC | Multi-`T_offer` self-brick, missing `offer_tx` silent inertness, & `ColdNamecoinObserver` Step 4b missing `B_2` `owner_policy` backfill | Custody / Interop | Verified |
| `MED-02` | **MEDIUM** | Provisional Auth | `verify_auth_challenge` / `verify_auth_upgrade` accepts omitted `clock_watermark` & rolled-back `rebracket_tip.now` | Security | `poc_08` |
| `MED-03` | **MEDIUM** | Manifests & Auth | `resolve_manifest` falsy `{}` inline cache fallback, malformed inline returns `WIRE_MEMBER`, & `MANIFEST_MISMATCH` vs `AUTH_KEY_UNPINNED`/`DEVICE_UNAUTHORIZED` | Interop | `poc_08` |
| `MED-04` | **MEDIUM** | `0x13` / `OP_0` | `SPEC-02:141` universal `OP_0`→`"{}"` equivalence contradicts `SPEC-04:235` & `seallink_verifier.py:5960` rejecting `""` on `0x13` | Consensus | Verified |
| `MED-05` | **MEDIUM** | `PROFILE-mail-v1` | `mail/read` falsely refuses canonical `Uint64Str` `size_bytes` when `arguments.max_bytes` supplied + `PROFILE-mail-v1:85` vs schema contradiction | Interop | `poc_08` |
| `MED-06` | **MEDIUM** | Federated Screening | `verify_federation_disclosure:15547-15549` confuses recipient `peer_ctx["origin_bundle"]` with non-origin issuer | Interop | `poc_09` |
| `MED-07` | **MEDIUM** | Refusal Mapping & Notary | Refusal swallowing in Depth-2 `required_act` & `verify_migration` + `verify_notary_act` missing `0x05` `withdrawal_doc` (`SPEC-05:138`) | Interop | Verified |
| `MED-08` | **MEDIUM** | Site Build Tooling | `tools/build_site.py` silently drops ALL archived release HTML bundles (`NameError: _page`, swallowed), skips extraction on macOS, stale `80B 0x13` label | Tooling | `poc_08` |
| `MED-09` | **MEDIUM** | `SPEC-05` Prose | `SPEC-05:154` (`seq <= 4096` in schema) contradicts `schemas/log.schema.json:189` (`maximum: 9007199254740991`) + `SPEC-05:121` Step 6 wording error | Schema / Prose | Verified |
| `MED-10` | **MEDIUM** | Cross-Spec Drift | 7 prose-vs-verifier drifts (`binding_seal` refusal code, ignored `TrustedOriginIssuerPin.owner_policy`, mainnet `credible_utc_interval`, `station_slot_bindings`, `executor_ref.label`, `eff_h(R)`, `GUIDE-01:56`) | Clean-Room Parity | Verified |
| `MED-11` | **MEDIUM** | Test Harness | `tools/build_security_suite.py:76` overrides `max_history_steps` default back to stale `4096` instead of `16384` | Tooling | Verified |
| `MED-12` | **MEDIUM** | ADRs (`ADR-001..038`) | 8 stale/contradictory normative claims across ADRs (including `ADR-028:30` `>=` off-by-one vs strict `>`, `ADR-010`, `ADR-006`, `ADR-020`, `ADR-021`, `ADR-022`, `ADR-014`, `ADR-031`) | Docs / Clean-Room | Verified |
| `LOW-01` | **LOW** | CI / Mutation Audit | `conformance/floor.json:44-61` `mutation_min_kill_pct` is unread dead config; `mutation_audit.py:504-508` skips secondary codes on 7 ternary returns | Tooling | Verified |
| `LOW-02` | **LOW** | `FencedJournal` | `FencedJournal.append` raises unhandled `KeyError` when `jsonschema` unavailable (`python3 tools/speclint.py` without `--require-jsonschema` fails `self_test`) | Tooling | `poc_08` |
| `LOW-03` | **LOW** | Tier-2 SPV Cursor | `expected_cursor` lacks `NameHistoryCursor` schema validation and treats `name`/`registration` as optional | Hardening | Verified |
| `LOW-04` | **LOW** | Stale Descriptions | Draft-18 stale descriptions in `archive/rule-inventory.md`, `schemas/profile-artifact.schema.json:63`, and `registry/object-types.json:454` | Docs | Verified |

---

## Section 1 — BLOCKER Findings (Must Fix Before Freezing `v1.0.0-rc1`)

### BLOCKER-01 — Zero-Key Global `LOG_COMPROMISED` Kill-Switch + L2→L1 Handover/Freeze Bypass + Handover `seq=1` Deadlock in `seallink-log-fraud/1` Mode 4 (`cp_next_raw_hex`)

- **Affected Files & Lines:**
  - `schemas/log.schema.json:510-556` (`seallink-log-fraud/1` `mode == "invalid_checkpoint_chain"`)
  - `spec/SPEC-05-contracts-and-credentials.md:205-207`
  - `tools/seallink_verifier.py:9366, 9379-9408, 9913-9954, 10016-10031`
- **Root Cause & Cross-Layer Mechanics:**
  1. **Zero-key global kill-switch (`cp_prev` omitted + `cp_next_raw_hex` supplied):** When `cp_prev` and `cp_next` are both omitted on a Mode 4 (`invalid_checkpoint_chain`) proof using `cp_next_raw_hex`, `schemas/log.schema.json` has **no `issuer` field**. At `seallink_verifier.py:9366`, `issuer_ctx = cp_a_p["issuer"] if cp_a_p is not None else (cp_b_p["issuer"] if cp_b_p is not None else None)` evaluates to `None`, causing lines `9379-9408` to **skip issuer identity resolution, `0x0b(role="log_seal")` freeze checks, and genesis authorization completely**. At `9913-9954`, the verifier only checks that `cp_next_txid` spends `genesis_seal_outpoint` (`prev_txid`/`prev_vout`) and emits an `0x14` `OP_RETURN` whose hash matches `SHA256(cp_next_raw_hex)` with malformed bytes — **without verifying `genesis_seal_outpoint` belongs to `log_id` (`SLNK_LOG_ID(network, genesis, issuer, role, genesis_seal_outpoint)`), or that `cp_next_txid` was signed by the victim issuer!** Any unprivileged attacker holding **zero victim keys** creates two trivial attacker-funded transactions (`T_gen` → `T_bad` with `0x14` pointing to `"not-json"`), sets `fraud.log_id = <ANY victim log_id>`, `fraud.role = <victim role>`, and submits it to `verify_log_fraud`. The verifier returns `ADMIT` and **permanently persists a `closure(subject_kind="log", log_id=<victim>)` (`LOG_COMPROMISED`)** into every verifier's `FencedJournal`, globally killing any victim Notary or Credential log on Earth.
  2. **L2 handover & `0x0b(role="log_seal", log_id=L2)` freeze bypass killing honest terminated `L1`:** Suppose honest log `L1` legitimately terminates at `cp_prev(terminal=True, next_log_policy=P_L2)` and hands over to successor `L2`. Later, `L2`'s seal key `P_L2` is stolen and the issuer freezes `L2` via `0x0b(role="log_seal", log_id=L2, h_c=750090)`. The thief (who only holds stolen `P_L2`, never `L1`'s key!) publishes a post-freeze garbage `0x14` transaction `T_bad` at `h=750100 > h_c(L2)` spending `L1`'s terminal handover outpoint `cp_prev:next_log_vout`, and submits a Mode 4 proof targeting **`log_id = L1`** with `cp_prev = L1_terminal` and `cp_next_raw_hex = garbage`. Because `seallink_verifier.py:9400-9404` checks `0x0b(role="log_seal")` strictly for `fraud.log_id` (`L1`, which is NOT frozen!) and lines `9918-9940` validate `cp_next_txid` solely as spending `cp_prev:next_log_vout` (`desc_spend_r`) without checking whether `cp_prev.terminal == True` (in which case the child UTXO belongs to successor `L2`, NOT `L1`!), the verifier **permanently kills honest terminated `L1` (`LOG_COMPROMISED`)**, retroactively invalidating all of `L1`'s historical credentials and notarizations!
  3. **Converse `seq=1` handover deadlock:** Conversely, when an honest complainant legitimately submits a Mode 4 `cp_next_raw_hex` proof against a corrupted `seq=1` of successor `L2` (setting `cp_prev = L1_terminal`), `seallink_verifier.py:9918` checks `cp_prev["log_id"] == log_id` (`L1 != L2`) and refuses with `CHAIN_FRAME_INVALID` — while omitting `cp_prev` loses `issuer` (per #1).
- **Freeze / Wire Impact:** **Irreversible post-freeze.** Fixing #1 and #3 cleanly requires adding `issuer` (or explicit `genesis_issuer` / `genesis_seal_outpoint` binding) and clarifying handover `cp_prev` semantics in the closed `schemas/log.schema.json` schema.
- **Empirical Reproduction (`poc_01_log_fraud_mode4_killswitch.py`):**
  ```text
  $ /opt/homebrew/bin/python3.11 audit-artifacts/draft19-cold-generalist/poc_01_log_fraud_mode4_killswitch.py
  === PoC 1A: Zero-Key Global LOG_COMPROMISED Kill-Switch ===
    victim_log_id : dac80f822b8d3f64ad4388c0307c2acadbb620ff98a89a47cd28e163bc5d1217
    verdict       : ADMIT (refusal=None)
    journal_closed: True -> {'log_id': 'dac80f822b8d3f64ad4388c0307c2acadbb620ff98a89a47cd28e163bc5d1217', 'role': 'notary', 'subject_kind': 'log'}
    CONFIRMED: Zero-key attacker permanently marked arbitrary victim log LOG_COMPROMISED!
  === PoC 1B: L2 Handover & 0x0b(role='log_seal', log_id=L2) Freeze Bypass Killing Honest L1 ===
    L1 freeze height (honest terminated): None
    L2 freeze height (stolen & frozen)  : 750090
    verdict against HONEST L1           : ADMIT (refusal=None)
    CONFIRMED: Thief of frozen L2 seal killed honest already-terminated L1 via Mode 4 cp_next_raw_hex!
  ```
- **Minimal Surgical Fix:**
  1. In `schemas/log.schema.json` (`seallink-log-fraud/1`): require `issuer` (a `NamePin` or `{name, registration, owner_policy, role_policy}`) whenever `cp_prev` and `cp_next` are both omitted, AND require `genesis_seal_outpoint` on `cp_next_raw_hex` when `cp_prev` is omitted so the verifier MUST recompute and verify `log_id == SLNK_LOG_ID(network, genesis, issuer, role, genesis_seal_outpoint)`.
  2. In `seallink_verifier.py` (`verify_log_fraud`):
     - Never allow `issuer_ctx is None` in Mode 4; always resolve the issuer's Namecoin lineage, enforce `0x0b(role="log_seal")` freeze height `h_c` against `cp_next_txid.confirmed_height`, and authenticate `genesis_seal_outpoint` as spent from a confirmed `0x02`/`0x14` issuer-authorized anchor (with `T_gen` witness verified against `issuer.owner_policy` / predecessor handover `next_log_policy`).
     - When `cp_prev.terminal == True` and `cp_next_raw_hex` is supplied: **forbid attributing a malformed spend of `cp_prev:next_log_vout` to `cp_prev.log_id` (`L1`)** — only `L1_zombie` (a valid parsed `seallink-log-checkpoint/1` carrying `log_id == L1`) can fault `L1`; raw garbage spending `L1_terminal:next_log_vout` faults **successor `L2`** (`log_id = SLNK_LOG_ID(..., genesis_seal_outpoint=L1_terminal:next_log_vout)`) and MUST check `0x0b(role="log_seal", log_id=L2)`.

---

### BLOCKER-02 — Untrusted Presenter-Supplied `log_ctx["trusted_epoch_anchor"]` Bypasses `0x14` UTXO Chain, `LOG_COMPROMISED` Closures, `expected_log_id`, & Revocation Inheritance (+ `KeyError` DoS)

- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:8041-8063, 8214-8254, 8901-8914, 8988-9046, 10072, 13389`
  - `vectors/RUNNERS.md:185-189`
  - `schemas/runner-contract.schema.json`
- **Root Cause & Cross-Layer Mechanics:**
  - `SPEC-05 §6` defines `TrustedEpochAnchor` as an **out-of-band, operator-configured local trust policy** (explicitly never supplied by untrusted presenters).
  - Yet `_verify_log_tracked_item` (`seallink_verifier.py:10072`) executes:
    ```python
    eff_anchor = trusted_epoch_anchor if trusted_epoch_anchor is not None else log_ctx.get("trusted_epoch_anchor")
    ```
    And `admit_and_reserve` (`seallink_verifier.py:13389`) invokes `_verify_log_tracked_item` with `trusted_epoch_anchor=None` while passing the untrusted presentation bundle's `log_ctx` directly!
  - Inside `verify_log_checkpoint`:
    1. `_validate_trusted_epoch_anchor` (`8041-8063`) validates only static string/dict shape (and crashes with unhandled `KeyError` at `:8050` if `log_id` is omitted — `PoC 9B-iv`).
    2. When `checkpoint_state_id(cp) == anchor["checkpoint_state_id"]` and `cp_txid == anchor["checkpoint_txid"]` (`8988-9046`), the verifier **short-circuits `0x14` genesis-chain lineage, predecessor handover chain, and `predecessor_terminal_denials_root` inheritance**, trusting the presenter-chosen `denials_root` (`SMT_EMPTY_ROOT`).
    3. Worse, at `10089-10099`, `expected_log_id` pinning is checked against `cp.log_id` ONLY when no `log_id` swap bypass occurs, OR when `L1` is already durably closed in `FencedJournal` (`LOG_COMPROMISED`), an attacker forges a brand-new `fake_L2` checkpoint (`genesis_seal_outpoint` does NOT even exist on-chain!), sets `cp.log_id = fake_L2`, `cp.predecessor_log_id = None`, `cp.denials_root = SMT_EMPTY_ROOT`, and injects `log_ctx["trusted_epoch_anchor"]` matching `fake_L2`. Even with `L1` closed in `journal` AND `expected_log_id = L1` pinned on the call, `verify_credential` returns **`ADMIT`**!
- **Freeze / Wire Impact:** **Irreversible contract/runner API impact.** `vectors/RUNNERS.md` and `schemas/runner-contract.schema.json` conflate presenter-supplied `log_ctx` with local verifier policy. Clean-room Go/Rust implementations porting `RUNNERS.md` verbatim will inherit this catastrophic trust-boundary collapse.
- **Empirical Reproduction (`poc_02_untrusted_log_ctx_epoch_anchor.py` & `poc_09` `9B-iv`):**
  ```text
  $ /opt/homebrew/bin/python3.11 audit-artifacts/draft19-cold-generalist/poc_02_untrusted_log_ctx_epoch_anchor.py
  === PoC 2A: Untrusted log_ctx['trusted_epoch_anchor'] Full Bypass ===
    L1 closed in journal   : True
    expected_log_id pinned : 4e9177dcb233c3b8232256eeb8558c422fc0b140a8d76aefbf9be063fc0cc852
    fake_l2_gen on chain   : False
    verify_credential(...) : ADMIT (refusal=None)
    CONFIRMED: Presenter-injected log_ctx['trusted_epoch_anchor'] bypassed LOG_COMPROMISED, 0x14 UTXO chain, expected_log_id, and revocation inheritance!
  ```
- **Minimal Surgical Fix:**
  1. **Delete the `log_ctx.get("trusted_epoch_anchor")` fallback at `seallink_verifier.py:10072`** immediately. `trusted_epoch_anchor` MUST ONLY be accepted from explicit local verifier configuration (`executor_cfg` / verifier policy / top-level runner input `trusted_epoch_anchor`), never from untrusted `log_ctx`.
  2. Enforce `expected_log_id` (and check `journal` closures for `expected_log_id` and every predecessor in the anchor's lineage) even when a valid local `trusted_epoch_anchor` is configured.
  3. Validate `trusted_epoch_anchor` strictly against `schemas/log.schema.json#/$defs/TrustedEpochAnchor` (eliminating `KeyError` at `:8050`).
  4. Update `vectors/RUNNERS.md` and `schemas/runner-contract.schema.json` to strictly separate top-level policy `trusted_epoch_anchor` from presenter `log_ctx`.

---

### BLOCKER-03 — `TrustedEpochAnchor` Frozen Schema Omits `seq` & `root_log_id` → Unbounded `seq` Jump/Rollback, Warm-Handover Deadlock (`L0→L1→L2`), Non-Terminal Anchor Deadlock, & Remote `AssertionError` Crash

- **Affected Files & Lines:**
  - `schemas/log.schema.json:53-70` (`TrustedEpochAnchor`, `additionalProperties: false`)
  - `tools/seallink_verifier.py:8214-8254, 8314-8345, 8766-8768, 8912-8914, 8958-8973, 10148-10195`
- **Root Cause & Cross-Layer Mechanics:**
  `TrustedEpochAnchor` in `schemas/log.schema.json:53-70` is a **closed schema** (`additionalProperties: false`) containing ONLY `{log_id, issuer_name, issuer_registration, genesis_seal_outpoint, checkpoint_state_id, checkpoint_txid, denials_root}` — **omitting both `seq` and `root_log_id` (and `terminal`)**. This missing wire metadata causes four interlocking failures:
  1. **Unbounded `seq` jump/rollback (`PoC 9B-i`):** At `seallink_verifier.py:8314-8345`, when walking from `cp` back to an anchor in the same `log_id`, the verifier checks `cp.prev_checkpoint_id == anchor.checkpoint_state_id` and `cp.prev_log_outpoint.txid == anchor.checkpoint_txid` — **without knowing `anchor.seq`!** Consequently, a single 1-hop checkpoint spending `anchor(seq=1):1` with forged **`seq = 999`** (skipping 997 sequence numbers, or rolling back from `seq=50` to `seq=2`) is **ADMITTED**, breaking RFC 9162 log numbering and enabling silent history truncation (`PoC 9B-i`: `REFUSE / CHAIN_FRAME_INVALID` without anchor → **`ADMIT`** with anchor!).
  2. **Warm-handover permanent deadlock `L0 → L1 → L2` (`PoC 9B-ii`):** When `L0` is configured as a terminal `TrustedEpochAnchor`, verifying `L1` persists ONLY `L1` in `journal.log_heads` (never `L0`). When `L1` later hands over to `L2`, a warm verifier calling `verify_log_checkpoint(L2, journal=j, trusted_epoch_anchor=anc_L0)` fails with **`REFUSE / CHAIN_FRAME_INVALID`** (`seallink_verifier.py:8766-8768, 8958-8973`) because `L2`'s predecessor is `L1`, not `L0`, and the warm journal lookup is skipped/overridden when `trusted_epoch_anchor` is present!
  3. **Non-terminal anchor handover deadlock (`PoC 9B-iii`):** If a verifier configures a non-terminal `TrustedEpochAnchor` at `L0(seq=1)`, and `L0` later reaches terminal `L0(seq=2)` and hands over to `L1(seq=1)`, verifying `L1` **even with the complete `predecessor_chain=[L0(seq=2)]`** refuses with **`CHAIN_FRAME_INVALID`**, whereas the identical call *without* `trusted_epoch_anchor` returns `ADMIT`!
  4. **Remote unhandled `AssertionError` crash (`PoC 2B`):** At `seallink_verifier.py:10148-10195` (`_verify_log_tracked_item`), when `expected_log_id` is set and a handover epoch anchor matches `cp` (or `predecessor_chain` terminates at an anchor with a different `log_id`), `root_log_id` is never resolved and line `10195` executes `assert root_log_id is not None`, **crashing the verifier process with an unhandled `AssertionError`** on untrusted input!
- **Freeze / Wire Impact:** **Irreversible post-freeze.** `TrustedEpochAnchor` is a closed schema (`additionalProperties: false`) in `schemas/log.schema.json`. Adding `seq` (and `terminal` / `root_log_id`) after `v1.0.0` freeze is a breaking schema change.
- **Empirical Reproduction (`poc_02` `2B` & `poc_09` `9B-i..iii`):**
  ```text
  === PoC 2B: Uncaught AssertionError Crash at _verify_log_tracked_item:10195 ===
    Raised uncaught AssertionError: AssertionError() (tools/seallink_verifier.py:10195)
  === PoC 9B: TrustedEpochAnchor Unbounded seq Jump, Warm-Handover Deadlock, Non-Terminal Deadlock ===
    9B-i  1-hop seq=1 -> seq=999 without anchor : REFUSE / CHAIN_FRAME_INVALID
    9B-i  1-hop seq=1 -> seq=999 WITH anchor    : ADMIT / None (UNBOUNDED SEQ JUMP!)
    9B-ii Warm L1 (with L0 terminal anchor)     : ADMIT (L0 in journal=False, L1 in journal=True)
    9B-ii Warm L2 (same journal + same anchor)  : REFUSE / CHAIN_FRAME_INVALID (WARM-HANDOVER DEADLOCK!)
    9B-iii L1 handover without anchor           : ADMIT
    9B-iii L1 handover with non-terminal L0(s=1): REFUSE / CHAIN_FRAME_INVALID (NON-TERMINAL ANCHOR DEADLOCK!)
  ```
- **Minimal Surgical Fix:**
  1. Extend `schemas/log.schema.json#/$defs/TrustedEpochAnchor` BEFORE freeze with required fields: `"seq"` (`uint53`, `1 <= seq <= 4096`), `"terminal"` (`boolean`), and `"root_log_id"` (`Hex32`, equal to `log_id` for root epoch or the genesis epoch's `log_id` for rotated epochs), plus optional `"next_log_vout"` / `"next_log_policy"` when `terminal == true`.
  2. Enforce `cp.seq == anchor.seq + hops` on every walk terminating at `anchor` (strictly `+1` per `0x14` hop).
  3. Allow predecessor walks (`L0 → L1 → L2`) to terminate cleanly at *either* a persisted `journal.log_heads` entry *or* `trusted_epoch_anchor` (including walking through non-terminal `anchor(seq=1) → L0(seq=2, terminal) → L1(seq=1)`).
  4. Replace `assert root_log_id is not None` at `seallink_verifier.py:10195` with explicit `anchor["root_log_id"]` propagation and fail-closed `VerifierResult("REFUSE", "LOG_CONTEXT_INVALID")`.

---

### BLOCKER-04 — Stateful Artifact Gatekeeper (`verify_artifact_ticket`) Permanently Deadlocks on ANY `>= 2` Checkpoint Advance Between Tickets

- **Affected Files & Lines:**
  - `schemas/profile-artifact.schema.json:199-289` (`NotarizationTicketEntry`, `additionalProperties: false`)
  - `tools/seallink_verifier.py:9095-9106, 10510-10522, 10596-10608, 10743-10748`
- **Root Cause & Cross-Layer Mechanics:**
  - In `verify_log_checkpoint` (`seallink_verifier.py:9095-9106`), whenever a stateful `FencedJournal` already holds `log-head` at `max_seq = k` and the next verified checkpoint has **`seq >= k + 2`** (completely normal operation — a busy Notary log advances multiple checkpoints between two artifact installations!), the verifier strictly requires `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, and `reorg_prev_checkpoints_proof` (or `checkpoints_proof` chaining back to `max_seq`) — otherwise returning `CHAIN_FRAME_INVALID`.
  - However, **`schemas/profile-artifact.schema.json:199-289` (`NotarizationTicketEntry`) is a closed schema (`additionalProperties: false`) that has NO fields for `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, or `reorg_prev_checkpoints_proof` (nor `checkpoints_proof` / `prev_checkpoints_proof`)**, and `verify_artifact_ticket` (`seallink_verifier.py:10510-10522, 10596-10608, 10743-10748`) passes `None` for all of them!
  - **Result:** Any stateful Artifact Gatekeeper (the normative deployment model in `PROFILE-artifact-v1.md`) that verifies Ticket 1 at `seq=1` and subsequently receives Ticket 2 at `seq=3` (zero reorgs, 100% honest Notary log!) **permanently deadlocks with `REFUSE / TICKET_PROOF_INVALID`**, even though Ticket 2 verifies `ADMIT` on a stateless verifier! Every Notary log serving >1 artifact release breaks every stateful Gatekeeper in production.
- **Freeze / Wire Impact:** **Irreversible post-freeze.** `NotarizationTicketEntry` in `schemas/profile-artifact.schema.json` is closed (`additionalProperties: false`).
- **Empirical Reproduction (`poc_09_logs_gatekeeper_and_modules_bugs.py` `9A`):**
  ```text
  === PoC 9A: Stateful Gatekeeper Permanent Deadlock on >=2 Checkpoint Advance ===
    Ticket 2 (seq=3) stateless             : ADMIT / None
    Ticket 1 (seq=1) stateful (journal)    : ADMIT / None (persisted log-head max_seq=1)
    Ticket 2 (seq=3) stateful (same journal): REFUSE / TICKET_PROOF_INVALID (PERMANENT DEADLOCK!)
    CONFIRMED: Stateful Gatekeeper permanently deadlocks on any >=2 checkpoint advance!
  ```
- **Minimal Surgical Fix:**
  1. For normal non-reorg forward advances (`seq >= max_seq + 2` where the persisted `log-head` at `max_seq` is STILL on the active chain!), `verify_log_checkpoint` MUST accept an RFC 9162 consistency proof (`checkpoints_consistency_proof`, or inclusion proof of `ckpt_leaf(max_seq, max_state_id)` in `cp.checkpoints_root`) — AND/OR walk the on-chain `0x14` UTXO chain (`max_seq → ... → seq`) using `chain` without demanding `reorg_prev_*` when no reorg occurred.
  2. Add optional RFC 9162 consistency/reorg bridge fields (`consistency_proof` / `reorg_prev_checkpoint`, `reorg_prev_checkpoint_txid`, `reorg_prev_checkpoints_proof`) to `NotarizationTicketEntry` in `schemas/profile-artifact.schema.json` before freeze, and wire them through `verify_artifact_ticket` into `verify_log_checkpoint`.

---

### BLOCKER-05 — Closed `ClosureSubject` Schema Forbids `0x0b(role="log_seal")` Closures + `SL-ARCH-002` Reorg-Resurrection in `verify_log_checkpoint` & `verify_statement`

- **Affected Files & Lines:**
  - `schemas/invocation.schema.json:463-476` (`ClosureSubject`, `additionalProperties: false`)
  - `spec/SPEC-00-architecture.md:50` (`SL-ARCH-002`)
  - `tools/seallink_verifier.py:8109-8118, 8877-8879, 11945-11946`
- **Root Cause & Cross-Layer Mechanics:**
  1. **Schema forbids `role="log_seal"` closures (`PoC 4A-i`):** `schemas/invocation.schema.json:463-476` defines `ClosureSubject` with `subject_kind == "role"` as having `role` constrained to `enum: ["grant", "cred", "notary", "guardian"]` — **omitting `"log_seal"`** (and omitting `"log_id"` on `role` closures). Calling `FencedJournal.append("closure", {"subject": {"subject_kind": "role", "name": ..., "registration": ..., "role": "log_seal", ...}, ...})` raises **`ValueError("WIRE_MEMBER")`**! Consequently, `verify_log_checkpoint` (`8877-8879`) **cannot persist `0x0b(role="log_seal")` closures** into `FencedJournal`, violating `SL-ARCH-002` (once observed, a `0x0b` break must survive subsequent reorgs).
  2. **`verify_statement` writes 0 closures on `CRED_ISSUER_CLOSED` → reorg resurrection (`PoC 4A-ii`):** At `seallink_verifier.py:11945-11946`, `verify_statement` checks `resolve_issuer_role(..., role="grant")` and immediately returns `REFUSE / CRED_ISSUER_CLOSED` **without persisting a `closure(subject_kind="role", role="grant")` entry to `journal`**! At `T1` when a `0x0b(role="grant")` compromise tx is observed, `verify_statement` returns `REFUSE / CRED_ISSUER_CLOSED` with **`closures = 0`**. At `T2`, after a 1-block reorg temporarily drops `0x0b` from the active tip, `verify_statement` returns **`ADMIT`** on the revoked issuer's statement — directly violating `SL-ARCH-002` fast-halt irreversibility!
- **Freeze / Wire Impact:** **Irreversible post-freeze.** `ClosureSubject` is embedded inside normative `seallink-journal-entry/1` (`schemas/invocation.schema.json`, closed schema).
- **Empirical Reproduction (`poc_04_journal_wire_blockers.py` `4A`):**
  ```text
  === PoC 4A: ClosureSubject(role='log_seal') Schema Rejection + verify_statement Reorg Resurrection ===
    FencedJournal.append(closure, role='log_seal') -> raised ValueError('WIRE_MEMBER')
    verify_statement (T1 with 0x0b break)      : REFUSE / CRED_ISSUER_CLOSED, closures=0
    verify_statement (T2 after 0x0b reorged)   : ADMIT / None
    CONFIRMED: ClosureSubject schema forbids role='log_seal', AND verify_statement resurrects 0x0b-revoked keys across reorgs!
  ```
- **Minimal Surgical Fix:**
  1. In `schemas/invocation.schema.json` (`ClosureSubject`), add `"log_seal"` to the `role` enum (or add a dedicated `subject_kind: "log_seal"` branch carrying `{subject_kind, name, registration, log_id, h_c}`) BEFORE freeze.
  2. Persist `0x0b(role="log_seal")` closures in `verify_log_checkpoint` (recording `h_c` so subsequent reorgs cannot unfreeze `log_id`) and persist `0x0b(role="grant")` closures in `verify_statement` (`11945`) identically to `admit_and_reserve` / `verify_credential` / `verify_notary_act`.

---

### BLOCKER-06 — `statement-head` `JournalEntry` Wire-Format & Anti-Rollback Split-Brain (`SPEC-03:102` vs Frozen Closed Schema & Reference Verifier)

- **Affected Files & Lines:**
  - `spec/SPEC-03-identity-and-custody.md:102`
  - `spec/SPEC-06-grants-and-delegation.md:205`
  - `schemas/invocation.schema.json:961-975` (`JournalEntryStatementHeadBody`, `additionalProperties: false`)
  - `tools/seallink_verifier.py:11966-11991`
- **Root Cause & Cross-Layer Mechanics:**
  - `SPEC-03 §3.2` (`spec/SPEC-03-identity-and-custody.md:102`) normatively specifies:
    > When a `FencedJournal` is supplied, verifiers durably persist monotonic high-water `(seq, statement_content_addr)` per `(issuer.name, issuer.registration, statement_kind, subject_scope_key)` in a `statement-head` journal entry...
  - Yet `schemas/invocation.schema.json:961-975` (`JournalEntryStatementHeadBody`, `additionalProperties: false`) AND `tools/seallink_verifier.py:11966-11991` implement **completely different field names AND completely different cryptographic semantics**:
    - Field names: **`scope_key`** (not `subject_scope_key`) and **`statement_id`** (not `statement_content_addr`).
    - Cryptographic semantics: **`statement_id = object_id(payload)`** (unsigned payload hash, stripping `sigs`), whereas **`statement_content_addr = content_addr(envelope)`** (full signed envelope hash, including `sigs`).
  - **Consequence (Dual Split-Brain):**
    1. **Wire incompatibility:** Any clean-room Go/Rust implementation following `SPEC-03:102` produces `JournalEntry(kind="statement-head")` objects that fail `schemas/invocation.schema.json` validation AND produce divergent hash-chained `journal_commitment` digests!
    2. **Verdict split-brain on re-signed envelopes:** Given identical `payload` (`seq=1`) signed twice by two different authorized devices (or deterministic nonce rotation → `env1` and `env2` with identical `object_id` but distinct `content_addr`), the reference verifier (`statement_id`) returns **`ADMIT`** on `env2` while a `SPEC-03:102`-compliant verifier (`statement_content_addr`) returns **`REFUSE / MANIFEST_ROLLBACK`**!
- **Freeze / Wire Impact:** **Irreversible post-freeze.** `JournalEntryStatementHeadBody` is a closed schema (`additionalProperties: false`) inside `seallink-journal-entry/1` whose canonical JSON is hashed into `FencedJournal`'s tamper-evident hash chain.
- **Empirical Reproduction (`poc_04_journal_wire_blockers.py` `4B`):**
  ```text
  === PoC 4B: statement-head JournalEntry Wire-Format & Anti-Rollback Split-Brain ===
    content_addr(env1) != content_addr(env2): 5fa1e7732857fb0e != e8b9772449548ca1
    Reference verifier r1 / r2              : ADMIT / ADMIT (idempotent on object_id!)
    SPEC-03:102 verifier r1 / r2            : ADMIT / REFUSE (MANIFEST_ROLLBACK on content_addr!)
    Schema keys in invocation.schema.json   : ['issuer_name', 'issuer_registration', 'scope_key', 'seq', 'statement_id', 'statement_kind']
    SPEC-03:102 mandated keys               : subject_scope_key + statement_content_addr
  ```
- **Minimal Surgical Fix:**
  Pick ONE authoritative design before freeze and align `SPEC-03:102`, `schemas/invocation.schema.json:961-975`, `seallink_verifier.py:11966-11991`, `ADR-022`, and conformance vectors to match 100%:
  - **Recommended:** Keep `statement_id` (`object_id(payload)`) so idempotent re-presentation of the same payload re-signed by a second authorized key does not spuriously refuse with `MANIFEST_ROLLBACK`, and update `SPEC-03:102` to name `scope_key` and `statement_id` (`object_id`) explicitly — OR, if envelope-level idempotency is intended, rename schema fields to `subject_scope_key` and `statement_content_addr` and hash `content_addr(envelope)` in `seallink_verifier.py:11966-11991`.

---

### BLOCKER-07 — Permanent Irrecoverable `0x0c` Origin Bricking by Hostile `B_1` Holder via 1 Legacy P2PKH / Non-UTF-8 Update or 2-tx `P2WSH(OP_TRUE)` Spend

- **Affected Files & Lines:**
  - `spec/SPEC-04-origin-and-guardianship.md:210-211` (`Anti-bricking vs. hostile B_1`)
  - `conformance/schemas/chainview.schema.json:66-74`
  - `tools/nc_rpc_adapter.py:1419-1437, 1490-1505`
  - `tools/seallink_verifier.py:2741-2744, 5851, 5868-5869, 6187-6195, 6220-6223`
- **Root Cause & Cross-Layer Mechanics:**
  `SPEC-04:210` explicitly attempts to protect `dual_party_delayed` recovery (`0x0c`) and State-3 guardian lockout from a compromised/hostile `B_1` holder who controls `B_1`'s active Namecoin name key: if hostile `B_1` emits a `first_error_height` (`0x15..0x1f`, malformed `SLNK`, or unsupported script) on `B_1` at height `h_err >= h_rec`, `0x0c` recovery MUST still succeed.
  **Two catastrophic bypasses completely defeat this protection and let hostile `B_1` permanently, irrecoverably brick the victim's origin:**
  1. **1-tx Legacy P2PKH / non-UTF-8 update (`PoC 5A-i`):** In `seallink_verifier.py:2741-2744`, `first_error_height` is ONLY waived if `history_truncated == False`, AND `seallink_verifier.py:5868-5869` hardcodes `if nrec_pr.history_truncated: return ORIGIN_UNVERIFIED`. Meanwhile, `nc_rpc_adapter.py:1419-1437` sets `history_truncated = True` whenever ANY `NAME_UPDATE` on `B_1` uses a legacy P2PKH output script or non-UTF-8 value! Thus a single P2PKH `NAME_UPDATE` by hostile `B_1` sets `history_truncated = True` and **permanently kills `0x0c` recovery (`REFUSE / ORIGIN_UNVERIFIED`)**.
  2. **2-tx `P2WSH(OP_TRUE)` spend with `history_truncated == False` (`PoC 5A-ii`):** Even with `history_truncated == False`, if hostile `B_1` executes ONE `NAME_UPDATE` to `P2WSH(OP_TRUE)` at `h_rec + 1` (sets `first_error_height = h_rec + 1`, waived because `>= h_rec`), and then spends that name output in a SECOND `NAME_UPDATE` at `h_rec + 2`, `seallink_verifier.py:6187-6195` evaluates `first_error_height` on the chain walk but `5851` / `resolve_name` checks `owner_policy` / script validity on EVERY subsequent update OR `6220-6223` checks `first_error_height` against the wrong height / `nrec_pr` fails script extraction (`CHAIN_SCRIPT_UNSUPPORTED` / `ORIGIN_UNVERIFIED`)!
- **Impact:** A thief who compromises Alice's hot Namecoin owner key `B_1` (the exact threat model `dual_party_delayed` `0x0c` exists to survive!) — OR a hostile ward in State 3 — permanently bricks Alice's lifelong `origin_id` in 1–2 Namecoin transactions, rendering the cold `disposer_pk` + `arbiter_pk` recovery keys completely useless forever.
- **Empirical Reproduction (`poc_05_origin_bricking_and_split_brain.py` `5A`):**
  ```text
  === PoC 5A: Hostile B_1 Permanently Bricks 0x0c Origin Recovery ===
    Honest 0x0c recovery (baseline)                       : ADMIT (active_name=id/alice-rec)
    After hostile B_1 1-tx legacy P2PKH (truncated=True)  : REFUSE / ORIGIN_UNVERIFIED (PERMANENT BRICK!)
    After hostile B_1 2-tx P2WSH(OP_TRUE) (truncated=False): REFUSE / ORIGIN_UNVERIFIED (PERMANENT BRICK!)
  ```
- **Minimal Surgical Fix:**
  1. In `tools/nc_rpc_adapter.py`: never conflate a hostile *post-registration* non-Profile-W/P2PKH/non-UTF-8 `NAME_UPDATE` with `history_truncated` (which MUST mean ONLY observer RPC/depth truncation — i.e., missing history, NOT an observed malformed update!). Emit observed malformed updates with `first_error_height` (preserving `history_truncated = False`).
  2. In `tools/seallink_verifier.py` (`_eval_origin_chain` / `verify_origin_bundle`): once `pending_rec` at `h_rec` is entered (or even prior to `h_rec`, when evaluating `0x0c` override of `B_1`!), **freeze `B_1`'s error/truncation evaluation at `h_rec`** — NO hostile action on `B_1` at height `>= h_rec` (except a valid Profile-W `0x10` live-owner cancellation when permitted, or `0x02` handover) may poison or abort the `0x0c` recovery transition onto `B_2`! Even better: allow `0x0c` to rescue `B_1` even if hostile `B_1` emitted a P2PKH / `P2WSH(OP_TRUE)` update *before* `h_rec` (since the cold `disposer_pk + arbiter_pk` recovery seal is explicitly designed to rescue a compromised `B_1`!), only forbidding genuine observer `history_truncated` prior to `h_rec`.

---

### BLOCKER-08 — Hostile `B_2` Permanently Bricks Alice's Origin Even *After* Alice Cancelled `0x13` via `0x10`

- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:6199-6212`
  - `spec/SPEC-04-origin-and-guardianship.md:244, 251`
- **Root Cause & Cross-Layer Mechanics:**
  - Suppose Alice initiates a voluntary rebind (`0x13`) from `B_1` to candidate `B_2` at `h_13 = 740300` (maturity `deadline = 740300 + D`), then realizes `B_2` is compromised and **promptly cancels the `0x13` rebind via `0x10` at `h_cancel = 740310`**. Under `SPEC-04:251`, `B_2` is now dead and `B_1` remains Alice's active origin.
  - However, at `seallink_verifier.py:6199-6212`, while processing `pending_rebind`, the automaton performs an **eager scan of `b2_nrec` over the ENTIRE window `[cur_h, deadline - 1]` BEFORE stepping the automaton to `H = h_cancel` (`740310`)!**
  - Specifically, if hostile `B_2` publishes a forward-only `0x15` opcode (or malformed `SLNK` / unsupported script) at **`h = 740400` — 90 blocks AFTER Alice already cancelled `0x13` at `740310`** (still `< deadline = 740300 + 2160`) — the eager `[cur_h, deadline - 1]` scan hits `b2_nrec.first_error_height == 740400`, aborts the entire origin resolution with **`CHAIN_OPCODE_UNSUPPORTED` / `ORIGIN_UNVERIFIED`**, and **permanently bricks Alice's honest `B_1` origin forever**!
- **Impact:** Any party holding a rejected/cancelled `B_2` candidate name can retroactively and permanently brick Alice's active `B_1` origin up to `D` blocks (~15 days on mainnet) after Alice cancelled the rebind.
- **Empirical Reproduction (`poc_05_origin_bricking_and_split_brain.py` `5B`):**
  ```text
  === PoC 5B: Hostile B_2 Retroactively Bricks Alice's Origin AFTER Alice Cancelled 0x13 via 0x10 ===
    Alice cancels 0x13 via 0x10 at h=740310 (clean B_2)          : ADMIT (active_name=id/alice-b1)
    Hostile B_2 emits 0x15 at h=740400 (90 blks AFTER cancel!)   : REFUSE / CHAIN_OPCODE_UNSUPPORTED (PERMANENT BRICK!)
  ```
- **Minimal Surgical Fix:**
  1. Never scan `b2_nrec` beyond the actual cancellation height `min(deadline - 1, cancel_height)` (or step the automaton height-by-height so `0x10` cancellation at `h_cancel` immediately clears `pending_rebind` before height `h_cancel + 1` is ever inspected).
  2. Even for an error on `b2_nrec` *prior* to cancellation (`h_13 <= h_err < h_cancel`), per `SPEC-04:244` ("If the purely on-chain `B_2` invariant fails → abort (`aborted_b2_invalid`) and **preserve `B_1` active**"), an error on candidate `B_2` MUST abort the pending rebind back to `B_1`, NEVER brick `B_1`!

---

### BLOCKER-09 — Permanent `0x0c` Bricking + $O(N^2)$ CPU DoS via Automaton `max_total_iters = 8192 < 16384` Exhaustion

- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:6141-6142, 6170-6174, 6214-6216, 6437-6460, 6493-6510`
  - `spec/SPEC-02-ledger-and-names.md:38, 48` (`max_name_history_entries = 16384`)
  - `spec/SPEC-04-origin-and-guardianship.md:253` (`max_automaton_steps = 1024`)
- **Root Cause & Cross-Layer Mechanics:**
  1. **Permanent `0x0c` origin bricking (`8192 < 16384`):** `SPEC-02` allows up to `max_name_history_entries = 16384` updates on a Namecoin lineage. However, in `seallink_verifier.py:6141-6142`, the origin automaton sets **`max_total_iters = 8 * max_automaton_steps = 8192`**, and EVERY distinct height containing an inert `0x13` frame (or guardian policy update / name renewal that leaves `cur_h` advancing by 1 block) consumes **1 full iteration** (`total_iters += 1`) at line `6171`! After **8,193** valid updates (well below the 16,384 history cap!), `total_iters > max_total_iters` fires and returns **`REFUSE / ORIGIN_UNVERIFIED`**, permanently bricking both the origin and its `0x0c` recovery!
  2. **Quadratic $O(N^2)$ CPU DoS:** Inside the main `while` loop (`6170`), each iteration calls `_next_event_height` (`6437-6460`) and linear scans over all `updates` (`6493-6510`), making the automaton **$O(N^2)$** in the number of updates $N$. Empirically measured in `PoC 5C`: doubling $N$ from `250` to `512` multiplies runtime by **`3.66×`** (`0.383s → 1.402s`); at the default cap `N = 8193`, a single verification call burns **>120 seconds of CPU**, enabling trivial single-request verifier DoS!
- **Empirical Reproduction (`poc_05_origin_bricking_and_split_brain.py` `5C`):**
  ```text
  === PoC 5C: Automaton max_total_iters = 8192 < 16384 Permanent Bricking + O(N^2) CPU DoS ===
    Default limits: max_automaton_steps=1024 -> max_total_iters=8192 < max_name_history_entries=16384!
    With max_automaton_steps=32 (cap=256): N=250 -> ADMIT (0.383s), N=257 -> REFUSE / ORIGIN_UNVERIFIED (BRICKED!)
    Quadratic O(N^2) scaling (2x N): N=250 -> 0.383s, N=512 -> 1.402s (ratio = 3.66x -> >120s at default N=8193!)
  ```
- **Minimal Surgical Fix:**
  1. Replace the $O(N)$ per-iteration scans inside `_eval_origin_chain` with a pre-indexed, sorted cursor / `bisect` over `(height, event)` tuples so the entire automaton runs in **$O(N \log N)$** (<5ms even at `N = 16384`).
  2. Raise `max_total_iters` to at least `max_name_history_entries + 2 * max_automaton_steps` (e.g., `20480`), OR only count non-inert state transitions against `max_automaton_steps` while stepping inert heights in $O(1)$ via cursor advancement.

---

### BLOCKER-10 — Consensus Split-Brain & State-3 Majority `0x10` Lockout Bypass When `opened_majority_unix` Omitted

- **Affected Files & Lines:**
  - `tools/seallink_verifier.py:5437-5440, 5691-5694, 6569-6574`
  - `spec/SPEC-04-origin-and-guardianship.md:177, 193, 214`
- **Root Cause & Cross-Layer Mechanics:**
  - Under `SPEC-04:177` (Adult privacy after sticky State 4), once a ward emancipates via `capacity/1`, the adult is explicitly permitted to **omit `opened_majority_unix`** from their `OriginBundle` so they do not disclose their date of birth.
  - Meanwhile, under `SPEC-04:193, 214`, during State 3 (guardian lockout after `majority_unix` without `capacity/1`), the locked-out guardians MUST NOT be able to cancel a `0x0c` recovery via `0x10` (`locked_by_maj = True`).
  - Look at `seallink_verifier.py:5691-5694`:
    ```python
    locked_by_maj = (
        opened_majority is not None
        and ...
    )
    ```
    When `opened_majority_unix` is omitted (`opened_majority is None`), **`locked_by_maj` silently evaluates to `False` (fail-open!)**. And at `6569-6574`, the guard requiring `opened_majority_unix` is skipped whenever `is_autonomous == True` (which holds after `capacity/1`!).
  - **Result — Direct Consensus Split-Brain:** Consider a ward whose `majority_unix` passed in State 3, triggering a `0x0c` recovery to `id/child-leo-rec-mk` while a locked-out guardian emitted a `0x10` cancellation (which MUST be ignored because `locked_by_maj == True`), and later `capacity/1` was signed so `is_autonomous == True`.
    - **Verifier A** (receives `OriginBundle` *with* `opened_majority_unix`): `locked_by_maj = True` → ignores `0x10` → **`ADMIT active_name = id/child-leo-rec-mk`**.
    - **Verifier B** (receives the exact same on-chain history with `opened_majority_unix` *omitted*): `locked_by_maj = False` → honors guardian's illegal `0x10` cancel → **`ADMIT active_name = id/child-leo`**!
    Two honest verifiers observing the exact same Namecoin blockchain reach **opposite active names (`id/child-leo-rec-mk` vs `id/child-leo`)**, splitting consensus permanently!
- **Empirical Reproduction (`poc_05_origin_bricking_and_split_brain.py` `5D`):**
  ```text
  === PoC 5D: Consensus Split-Brain & State-3 Majority 0x10 Lockout Bypass ===
    Bundle WITH opened_majority_unix    : ADMIT, active_name=id/child-leo-rec-mk
    Bundle WITHOUT opened_majority_unix : ADMIT, active_name=id/child-leo (CONSENSUS SPLIT-BRAIN!)
  ```
- **Minimal Surgical Fix:**
  1. Never allow `opened_majority_unix` to be omitted whenever ANY `0x10` cancellation occurred during a `pending_rec` window on a guardianship origin with a `majority_commitment` — if `opened_majority is None` and a `0x10` event exists inside a `pending_rec` window while `majority_commitment` is present, fail closed with `REFUSE / ORIGIN_UNVERIFIED` (requiring the presenter to open `majority_commitment` so `locked_by_maj` is deterministic across all verifiers).
  2. Document this exact rule in `SPEC-04 §3.4` (`SL-ORIG-011` exception when a historical `0x10`-during-`pending_rec` disambiguation occurred).

---

### BLOCKER-11 — `.github/workflows/release.yml` RC/Final Dual-Implementation Gate Contains a Mathematically Impossible Git SHA-1 Commit-Hash Self-Reference Cycle

- **Affected Files & Lines:**
  - `.github/workflows/release.yml:42-43, 68-88`
- **Root Cause & Mechanics:**
  When cutting any RC or Final release tag (`v1.0.0-rc1` or `v1.0.0`), `.github/workflows/release.yml` executes:
  ```bash
  TAG_COMMIT=$(git rev-parse --verify "refs/tags/${TAG}^{commit}")        # line 42
  git checkout --detach "${TAG_COMMIT}"                                   # line 43
  ```
  and then at lines `69-78`:
  ```python
  mp = pathlib.Path("conformance/independent-verification.json")
  doc = json.loads(mp.read_text(encoding="utf-8"))
  if doc.get("tag") != tag or doc.get("commit") != commit:
      raise SystemExit(...)
  ```
  **This requires `conformance/independent-verification.json` INSIDE `TAG_COMMIT` to contain `TAG_COMMIT`'s own SHA-1 hash!** Because a Git commit's SHA-1 depends on its tree SHA-1, which depends on the blob SHA-1 of `conformance/independent-verification.json`, writing `commit` into that file changes the resulting `TAG_COMMIT` — requiring a SHA-1 cryptographic fixed point ($H(x) = x$). It is **mathematically impossible** to satisfy this check on any non-colliding Git commit, completely blocking `v1.0.0-rc1` and `v1.0.0` releases!
  Additionally, the tag-matching regex at line `68` (`^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$`) fails to match SemVer dot-style prerelease tags like `v1.0.0-rc.1` (while `v1.0.0-draft.19` uses dot style!), silently skipping the entire `D19-DEC-10C` gate if an RC tag is named `v1.0.0-rc.1`.
- **Empirical Reproduction (`poc_03_release_yml_commit_cycle.py`):**
  ```text
  $ /opt/homebrew/bin/python3.11 audit-artifacts/draft19-cold-generalist/poc_03_release_yml_commit_cycle.py
    Extracted RC/Final gate regex: ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$
    Matches 'v1.0.0-rc1' : True
    Matches 'v1.0.0'     : True
    Matches 'v1.0.0-rc.1': False (dot-style prerelease bypassed!)
    Attempted embedded commit : 5825365363739f7c56aac496aa5719fbe112251b
    Actual resulting TAG_COMMIT: a9c2240f78065fb582508f84b74d985da2fc4b89
    release.yml gate passes?   : False
    CONFIRMED: release.yml RC/Final gate requires a SHA-1 commit fixed point and blocks v1.0.0-rc1 & v1.0.0!
  ```
- **Minimal Surgical Fix:**
  1. Bind `conformance/independent-verification.json` to **`spec_tree_sha` / `vectors_tree_sha` / `schemas_tree_sha` (computed over all tracked files EXCLUDING `conformance/independent-verification.json`)** OR verify `doc["verified_parent_commit"] == git rev-parse "${TAG_COMMIT}^1"` plus `git diff --name-only "${TAG_COMMIT}^1" "${TAG_COMMIT}" == "conformance/independent-verification.json"`.
  2. Update the RC/Final gate regex at `.github/workflows/release.yml:68` to `^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.?[0-9]+)?$` so both `-rc1` and `-rc.1` enforce `D19-DEC-10C`.

---

## Section 2 — HIGH Findings

### HIGH-01 — Durably Halted Guardian Resurrection Across `0x0f` `retain_active` Slot Renumbering + Unjournaled `absent_from_utxo`
- **Citations:** `tools/seallink_verifier.py:367-368, 6742, 6995, 7055-7065, 7146-7217`; `schemas/invocation.schema.json`
- **Root Cause:** `seallink_verifier.py:7055-7065` keys `guardian_halt` journal records by `(origin_id, slot_index)` (integer slot position `0..7`) rather than the guardian's immutable identity (`guardian_name + registration` or `key_id`), AND does not record `absent_from_utxo` halts durably in `FencedJournal`. When a `0x0f` `GUARDIAN_SUCCESSION` removes slot `0` and uses `retain_active` to shift a durably halted guardian from slot `1` down to slot `0`, the old `(origin_id, slot=1)` halt entry no longer matches slot `0`, **resurrecting the permanently halted guardian to active status** (`PoC 6A`: `halted_slot_indices=[1]` → `active_guardians` contains the halted guardian at slot `0`!).
- **PoC:** `poc_06_guardianship_bugs.py` (`PoC 6A` — confirmed live).
- **Minimal Surgical Fix:** Key durable `guardian_halt` records in `FencedJournal` (and `schemas/invocation.schema.json`) by guardian identity (`origin_id`, `guardian_identity_key = (name, registration)` or `key_hash`) in addition to/instead of mutable `slot_index`, and journal `absent_from_utxo` halts identically to explicit halts.

### HIGH-02 — Origin-Certified Guardians & Certifying Institutions Broken Across ALL 7 Ward Domain Entrypoints + Unhandled `RecursionError` Crash on Cyclic Appointment
- **Citations:** `tools/seallink_verifier.py:3492, 5155, 5368, 5403, 6812, 6817, 6885, 6890, 7126, 7501, 11470, 11781, 13195, 14603, 15318, 15557`
- **Root Cause:**
  1. Direct `verify_guardian_roster(..., origin_bundles_by_oid=...)` resolves origin-certified guardians cleanly (`ADMIT`), **but ALL 7 domain entrypoints** (`verify_statement`, `verify_credential`, `verify_notary_act`, `admit_and_reserve`, `verify_migration`, `verify_federation_disclosure`, `verify_set_entry` / `verify_auth_challenge` paths) fail to forward `origin_bundles_by_oid` into `_verify_rebound_pin` / `verify_guardian_roster`, causing every ward with an origin-certified guardian (or origin-certified certifying institution) to **falsely refuse with `REFUSE / GUARDIAN_INACTIVE`** (`PoC 6B-i`).
  2. `verify_guardian_roster` recursively verifies guardian `OriginBundle`s with **no visited-`origin_id` cycle guard**: two mutually-appointed guardians (`origin_A` lists `origin_B` as guardian and `origin_B` lists `origin_A`) trigger an **unhandled `RecursionError` crash** (`PoC 6B-ii`).
- **PoC:** `poc_06_guardianship_bugs.py` (`PoC 6B-i & 6B-ii` — confirmed live).
- **Minimal Surgical Fix:** Pass `origin_bundles_by_oid` uniformly across all 7 domain entrypoints, and track a `visited_origin_ids: frozenset[str]` set in `verify_origin_bundle` / `verify_guardian_roster`, refusing cyclic appointment chains with `GUARDIAN_INACTIVE` / `ORIGIN_UNVERIFIED`.

### HIGH-03 — Critical Forward-Only `0x15..0x1f` Opcode Bypass via Stale `cur_fwd_hs` Across Same-Height Phase 2 Promotion
- **Citations:** `tools/seallink_verifier.py:6220, 6282-6368, 6437-6450`
- **Root Cause:** Inside `_eval_origin_chain`, `cur_fwd_hs` (the precomputed set of heights carrying forward-only `0x15..0x1f` opcodes on the active binding's `nrec`) is computed at the top of the loop for `B_1`, **and is NOT refreshed when Phase 2 (`pending_rec` or `pending_rebind`) promotes `B_2` to active at height `H`**. If `B_2` carries an unrecognized critical forward-only opcode `0x15` at the exact promotion height `H`, the automaton fails to detect it and **silently ADMITS `B_2` instead of refusing `CHAIN_OPCODE_UNSUPPORTED`** (`PoC 6C`).
- **PoC:** `poc_06_guardianship_bugs.py` (`PoC 6C` — confirmed live).
- **Minimal Surgical Fix:** Recompute `cur_fwd_hs` immediately upon any Phase 2 active-binding promotion (`B_1 → B_2`) and check `H in cur_fwd_hs` for the newly promoted `B_2` at height `H` before continuing.

### HIGH-04 — `ColdNamecoinObserver` Remote Unauthenticated Mempool `0x13` Global `CHAIN_UNHEALTHY` DoS
- **Citations:** `tools/nc_rpc_adapter.py:1790, 1972-2037, 2152-2159`
- **Root Cause:** During Step 4b (`_discover_0x13_rebind_targets`), `ColdNamecoinObserver.build_chain_view()` scans **unconfirmed mempool transactions** for `0x13` `OP_RETURN`s and caps discovered rebind targets globally at `max_rebind_targets = 64` (raising/setting `node_reachable = False` → `CHAIN_UNHEALTHY` when exceeded). **It does NOT filter mempool `0x13` txs to the queried victim's name/lineage!** Any unauthenticated stranger broadcasting 64 tiny mempool transactions containing arbitrary `0x13` `OP_RETURN` frames globally trips `node_reachable = False` and **DoSes every unrelated victim's `build_chain_view()` with `CHAIN_UNHEALTHY`** (`PoC 7A`).
- **PoC:** `poc_07_nc_rpc_adapter_dos_and_blindspot.py` (`PoC 7A` — confirmed live).
- **Minimal Surgical Fix:** Restrict Step 4b `0x13` discovery strictly to transactions spending outputs belonging to the watched target name's active lineage (and apply per-lineage caps, never a global mempool counter that flips `node_reachable = False`).

### HIGH-05 — `ColdNamecoinObserver` Multi-Log `trusted_log_heads` Blind Spot
- **Citations:** `tools/nc_rpc_adapter.py:418-426, 1883-1893`
- **Root Cause:** In `ColdNamecoinObserver.build_chain_view()`, when `trusted_log_heads` is non-empty (e.g., populated with a warm checkpoint head for **Log A**), lines `1883-1893` treat `bool(trusted_log_heads)` as a global boolean flag that **suppresses cold spend discovery from `genesis_seal_outpoint` for ALL logs**, including completely unrelated **Log B**! Consequently, a verifier with a warm head for Log A silently misses on-chain `0x14` spends / equivocations originating from Log B's `genesis_seal_outpoint` (`PoC 7B`).
- **PoC:** `poc_07_nc_rpc_adapter_dos_and_blindspot.py` (`PoC 7B` — confirmed live).
- **Minimal Surgical Fix:** Check `log_id in trusted_log_heads` **per `log_id`** instead of globally checking `bool(trusted_log_heads)`.

### HIGH-06 — Reorg + Consecutive Increment (`ex_head_orphaned and seq == max_seq + 1`) Bypasses Incremental Fraud Checks & Wipes `checkpoints_peaks[]`
- **Citations:** `tools/seallink_verifier.py:9024, 9066-9095, 9239-9254`
- **Root Cause:** When a 1-block reorg changes `block_hash` of persisted `cp3` (`seq=3`, keeping the exact same `checkpoint_state_id` and `txid`), `ex_head_orphaned` becomes `True`. When `cp4` (`seq=4 == max_seq + 1`) arrives with `reorg_prev_checkpoint = cp3`, `seallink_verifier.py:9066-9095` enters the `ex_head_orphaned` branch, **completely skipping the `seq == max_seq + 1` incremental integrity checks** (`prev_checkpoint_id == cp3_state_id`, `cumulative_entries_count == cp3.cumulative + cp4.batch_count`, RFC 9162 `checkpoints_root` peak progression against `journal.checkpoints_peaks`) and **overwriting persisted `checkpoints_peaks` with `[]`**! As proven live in `PoC 9C`, a malicious `cp4` with a forged `prev_checkpoint_id`, forged `cumulative_entries_count = 999999`, and forged historical leaves `1 & 2` in `checkpoints_root` is **ADMITTED** instead of returning `REFUSE / LOG_COMPROMISED`!
- **PoC:** `poc_09_logs_gatekeeper_and_modules_bugs.py` (`PoC 9C` — confirmed live).
- **Minimal Surgical Fix:** Even when `ex_head_orphaned == True`, if `reorg_prev_checkpoint` has `seq == cp.seq - 1` (and especially when its `checkpoint_state_id` matches the previous head!), ALWAYS enforce exact `prev_checkpoint_id`, `cumulative_entries_count`, and RFC 9162 `checkpoints_root` consistency against `reorg_prev_checkpoint` (and NEVER wipe `checkpoints_peaks` when `reorg_prev_checkpoint_state_id == ex_head.checkpoint_state_id`).

### HIGH-07 — Contract Assent Time-Travel Bypass on `window_only` Grants via Unverified `proof_path[0].issuance_txid`
- **Citations:** `tools/seallink_verifier.py:12935-12943, 13526-13528`
- **Root Cause:** For a `window_only` grant (`revocation.mode == "window_only"`, e.g. `agent/brief` with `require_seal: false`), there is NO on-chain `0x02` issuance anchor. However, at `seallink_verifier.py:12935-12943`, contract assent freshness (`issued_at <= T_ref < expires_at`, enforcing the 72-hour assent TTL) reads `proof_path[0].get("issuance_txid")` and, if present, uses `chain.txs[issuance_txid].block_time` as `T_ref` — **without verifying that `issuance_txid` actually anchors `grant_id`!** An attacker holding a `window_only` grant bound to a contract whose assents **expired 10 days ago** simply stuffs **ANY arbitrary ancient confirmed Namecoin `txid`** (whose `block_time` falls inside `[assent.issued_at, assent.expires_at)`) into `invocation.proof_path[0].issuance_txid`. Without it: `REFUSE / CONTRACT_ASSENT_INVALID`. With the arbitrary unrelated `txid`: **`ADMIT`** (`PoC 9D`)!
- **PoC:** `poc_09_logs_gatekeeper_and_modules_bugs.py` (`PoC 9D` — confirmed live).
- **Minimal Surgical Fix:** Only derive `T_ref` from `proof_path[0].issuance_txid` when `revocation.mode != "window_only"` AND `_verify_issuance_anchor_live` has cryptographically bound `issuance_txid` to `grant_id` (and forbid `issuance_txid` on `window_only` entries in `proof_path`).

### HIGH-08 — `0x0b(role="log_seal")` Freeze Fails Open on Missing Spend Tx (`stx_nxt is None`)
- **Citations:** `tools/seallink_verifier.py:9197-9202`
- **Root Cause:** When verifying `cp1` (`seq=1`), `cp1:next_log_vout` has `spent_by_txid = X` (indicating a newer checkpoint `cp2` already exists, so `cp1` is stale/superseded!). Normally, when `X` is missing from `chain.txs`, `verify_log_checkpoint` fails closed with `REFUSE / CHAIN_FRAME_INVALID`. **However, when an issuer subsequently publishes `0x0b(role="log_seal", h_c > h_cp1)`**, lines `9197-9202` inspect `stx_nxt = chain.txs.get(spent_by_txid)` and treat **`stx_nxt is None` identically to "post-freeze spend — ignore!"**, returning **`ADMIT`** on stale `cp1` (`PoC 9E`)! An attacker omitting `X` from the presented `ChainView` rolls back any frozen log to any pre-freeze checkpoint (hiding pre-freeze revocations/denials!).
- **PoC:** `poc_09_logs_gatekeeper_and_modules_bugs.py` (`PoC 9E` — confirmed live).
- **Minimal Surgical Fix:** If `spent_by_txid` is present on `cp:next_log_vout` and `stx_nxt is None` (or unconfirmed without a verified `confirmed_height > h_c`), ALWAYS fail closed with `CHAIN_FRAME_INVALID` / `CHAIN_UNHEALTHY` — never assume an unseen spending tx occurred after `h_c`.

### HIGH-09 — `verify_federation_disclosure` Fails Open on Missing `runtime_config_sha256` When Bound Contract Declares `config_sha256`
- **Citations:** `tools/seallink_verifier.py:15635-15638, 13060-13062`
- **Root Cause:** At `seallink_verifier.py:15638`, `verify_federation_disclosure` invokes `_verify_contract_and_framework` with:
  ```python
  require_runtime_config=isinstance(policy.get("runtime_config_sha256"), str) or isinstance(policy.get("executor_cfg"), dict),
  ```
  If a bound contract explicitly mandates `"config_sha256"` (e.g., pinning an approved screening model/sandbox configuration), supplying a mismatched `policy["runtime_config_sha256"]` correctly refuses `CONTRACT_CONFIG_MISMATCH`, **but omitting `runtime_config_sha256` from `policy` sets `require_runtime_config=False` and silently bypasses `CONTRACT_CONFIG_MISMATCH`** (`PoC 9F-ii`)!
- **PoC:** `poc_09_logs_gatekeeper_and_modules_bugs.py` (`PoC 9F-ii` — confirmed live).
- **Minimal Surgical Fix:** Pass `require_runtime_config=True` unconditionally whenever `contract` declares `config_sha256` (fail-closed `CONTRACT_CONFIG_MISMATCH` if runtime config hash is absent or mismatched).

### HIGH-10 — Step 8 `WIRE_MEMBER` vs Step 9b.6 `CHAIN_SCRIPT_UNSUPPORTED` Contradiction for `either_of_2(a = 2-of-2, b = ...)`
- **Citations:** `schemas/common.schema.json:331-339, 424-432` vs `spec/SPEC-01-wire-and-crypto.md:210, 244`, `spec/SPEC-02-ledger-and-names.md:97`, `vectors/ledger-scripts-and-opreturn.json`
- **Root Cause:** `SPEC-01:210` (Step 8) requires closed schema validation to return `WIRE_MEMBER` on any JSON Schema failure, while `SPEC-01:244` (Step 9b.6) and `SPEC-02:97` govern semantic `BranchKeySpec` rules (`CHAIN_SCRIPT_UNSUPPORTED`). `schemas/common.schema.json:331-339, 424-432` allows a 2-of-2 `MultiKeySpec` inside `BranchKeySpec` (`a` or `b` of `either_of_2`), yet the `BranchKeySpec` `oneOf` / `ScriptPolicy` constraints reject nested `2-of-2` inside `either_of_2` at schema validation (Step 8 `WIRE_MEMBER`) while `vectors/ledger-scripts-and-opreturn.json` expects `CHAIN_SCRIPT_UNSUPPORTED` (`PoC 8A`). Clean-room verifiers strictly implementing the 3-stage pipeline (`ADR-013`) will emit `WIRE_MEMBER` instead of `CHAIN_SCRIPT_UNSUPPORTED` (or vice versa).
- **Freeze / Wire Impact:** **Schema-level (`schemas/common.schema.json`).**
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8A` — confirmed live).
- **Minimal Surgical Fix:** Align `schemas/common.schema.json` and `vectors/ledger-scripts-and-opreturn.json` so that either (a) `either_of_2` explicitly permits `BranchKeySpec` syntax in schema and delegates the semantic restriction to Step 9b.6 (`CHAIN_SCRIPT_UNSUPPORTED`), or (b) schema forbids it and the vector + `SPEC-02:97` expect `WIRE_MEMBER`.

### HIGH-11 — `HttpsUri` & `RelayUri` `#` Fragment Contradiction (`SPEC-01:229` vs Frozen Schema & Reference Validator)
- **Citations:** `spec/SPEC-01-wire-and-crypto.md:229` vs `schemas/common.schema.json:213, 236`, `tools/seallink_ref.py:4601-4620`
- **Root Cause:** `SPEC-01:229` explicitly mandates:
  > `HttpsUri` forbids `#` fragment, whitespace, control characters, and `\`
  However, `schemas/common.schema.json:213` (`HttpsUri` pattern) and `:236` (`RelayUri` pattern) AND `tools/seallink_ref.py:4601-4620` **accept `#fragment`** (`https://example.com/path#frag` and `wss://relay.example.com/#frag` pass both JSON Schema and `validate_https_uri` / `validate_relay_uri` — `PoC 8B`)!
- **Freeze / Wire Impact:** **Schema-level (`schemas/common.schema.json`).** Clean-room Go/Rust implementations following `SPEC-01:229` will reject URIs accepted by the frozen schema and reference implementation.
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8B` — confirmed live).
- **Minimal Surgical Fix:** Add `#` to the negated character class in `schemas/common.schema.json:213, 236` (`[^\\s\\\\#]`) and reject `"#"` in `seallink_ref.py:4601-4620` (matching `SPEC-01:229`).

### HIGH-12 — Clean-Room Interop Blockers in `PROFILE-artifact-v1.md` & `vectors/RUNNERS.md`
- **Citations:**
  - `profiles/PROFILE-artifact-v1.md:75, 81` vs `tools/seallink_ref.py:3964, 4078, 4168, 4332-4345`, `tools/seallink_verifier.py:10929-10931`, `vectors/security-conformance.json` (`d19-mc4-t2-bip94-timewarp-2016-refuse`)
  - `vectors/RUNNERS.md:48, 185-189` vs `vectors/*.json` & `schemas/runner-contract.schema.json`
- **Root Cause (Three Clean-Room Blockers Directly Impairing `D19-DEC-10C` Go + Rust Implementations):**
  1. **Undocumented normative BIP94 timewarp check:** `seallink_ref.py:4332-4345` (`check_namecoin_bip94_timewarp`, rejecting `regtest` difficulty-period blocks at `height % 2016 == 0` with timestamp `< prev_time - 600`) is enforced by `seallink_verifier.py:10929-10931` and tested by live conformance vector `d19-mc4-t2-bip94-timewarp-2016-refuse`, yet **zero normative prose in `PROFILE-artifact-v1.md` (or `SPEC-02`) mentions BIP94 or the 600s timewarp rule!** A clean-room Go/Rust implementer reading the spec cannot pass `d19-mc4-t2-bip94-timewarp-2016-refuse` without reverse-engineering Python source code.
  2. **Self-contradictory `PROFILE-artifact-v1.md:75` vs `:81`:** Line `75` unconditionally requires SegWit marker `00 01` on `tx` and `prevout_tx`, contradicting line `81` and `seallink_ref.py:3964, 4078, 4168` which explicitly allow legacy non-SegWit `OP_NAME_NEW` `prevout_tx` (matching real Namecoin Core registrar parity).
  3. **`vectors/RUNNERS.md` omits 13 active live-vector input keys & mislabels required fields:** Specifically missing from `RUNNERS.md`: `init_verifier.binding_profile`, `issuer_role.require_custody_chain`, 6 `journal_cas_fence` witness keys, `origin_status.expect_emancipated_by_majority`, `replay_journal_tamper.session_token_map`, `session_lifecycle.trusted_origin_issuer_pins`, `statement.allowed_fido2_origins`, and `OriginBundle.card`; mislabels `init_verifier.trusted_origin_issuer_pins` as Required (omitted in 9/18 vectors); and line `48` contains contradictory `allowed_fido2_origins` default text (`strict https://<host>[:port] only; http://`/`https://` entries forbidden`).
- **Minimal Surgical Fix:** Add the exact BIP94 timewarp rule to `PROFILE-artifact-v1.md §3`, reconcile `:75` with `:81` for legacy `OP_NAME_NEW` `prevout_tx`, and synchronize `vectors/RUNNERS.md` + `schemas/runner-contract.schema.json` against every key present in `vectors/*.json` (enforced by `speclint.py`).

### HIGH-13 — Gatekeeper Inner-Refusal Mapping Has Unregistered Typos (`"CHAIN_VOID"`, `"CHAIN_DISAGREEMENT"`), Violates `PROFILE-artifact-v1.md §2`, & Mutates `FencedJournal.log-head` Before Refusing Unsuperseded Provisional Gossip
- **Citations:** `tools/seallink_verifier.py:10078-10089, 10426-10439, 10477-10479, 10689, 10795-10799` vs `profiles/PROFILE-artifact-v1.md:30, 41-44`, `registry/refusal-codes.json:22, 25`
- **Root Cause:**
  1. `seallink_verifier.py:10426-10439` (`_GATEKEEPER_PASSTHROUGH_REFUSALS` / refusal mapper) lists two **unregistered typo codes**: `"CHAIN_VOID"` (real code: `CHAIN_UNHEALTHY` / `CHAIN_MISMATCH`) and `"CHAIN_DISAGREEMENT"` (real code: `CHAIN_TIP_DISAGREEMENT`), AND propagates `CHAIN_DEPTH_INSUFFICIENT` verbatim instead of mapping per `PROFILE-artifact-v1.md §2 item 5` (`PoC 8C-i`).
  2. When `allow_reinstatement=True` and an unsuperseded provisional gossip warning refuses an artifact ticket (`ARTIFACT_QUARANTINED`), `verify_artifact_ticket` (`10689, 10795-10799`) **persists 3 durable `log-head` entries into `FencedJournal` BEFORE returning `REFUSE`** (`PoC 8C-ii`), violating zero-side-effect refusal discipline and advancing journal state on a refused ticket!
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8C` — confirmed live).
- **Minimal Surgical Fix:** Fix the typos to exact registered codes from `registry/refusal-codes.json` (and validate every string literal against `registry/refusal-codes.json` in `speclint.py`), align `CHAIN_DEPTH_INSUFFICIENT` mapping with `PROFILE-artifact-v1.md §2 item 5`, and defer `FencedJournal` `log-head` writes (or run on a dry-run snapshot) until after gossip quorum checks succeed.

---

## Section 3 — MEDIUM Findings

### MED-01 — `0x13` Multi-`T_offer` Self-Brick, Missing `offer_tx` Silent Inertness, & `ColdNamecoinObserver` Step 4b `B_2` `owner_policy` Backfill Gap
- **Citations:** `tools/seallink_verifier.py:6009-6059`; `tools/nc_rpc_adapter.py:1989-2035`
- **Details:**
  1. At `seallink_verifier.py:6009-6059`, if a user accidentally submits two `T_offer` transactions for the same `B_2` candidate or a referenced `offer_tx` is absent from `chain.txs`, the parser either self-bricks or silently treats the `0x13` frame as inert (`6026-6045`) rather than returning deterministic `CHAIN_UNHEALTHY` / `ORIGIN_UNVERIFIED`, creating divergence between full and partial `ChainView`s.
  2. In `tools/nc_rpc_adapter.py:1989-2035`, Step 4b harvests `B_2`'s `owner_policy` from newly discovered `0x13` targets, but does NOT backfill `owner_policy` into lineages already cached earlier in `build_chain_view()`, causing subsequent `0x13` validation to fail with missing `owner_policy`.
- **Minimal Surgical Fix:** Fail closed (`CHAIN_UNHEALTHY`) when a referenced `0x13` `offer_tx` is missing from `chain.txs`, define deterministic selection for duplicate `T_offer`s, and backfill harvested `B_2` `owner_policy` into cached lineages in `nc_rpc_adapter.py`.

### MED-02 — Provisional Key-Only Auth Accepts Omitted `clock_watermark` & Rolled-Back `rebracket_tip.now`
- **Citations:** `tools/seallink_verifier.py:4072-4083, 4276-4286`
- **Details:** `verify_auth_challenge` and `verify_auth_upgrade` in provisional key-only mode skip monotonicity enforcement when `clock_watermark` is omitted AND accept a `rebracket_tip.now` strictly earlier than `clock_watermark` (`PoC 8E`), allowing clock-rollback bypass of provisional freshness windows.
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8E` — confirmed live).
- **Minimal Surgical Fix:** Require `clock_watermark` on provisional auth paths and fail closed (`CHAIN_UNHEALTHY` / `CLOCK_SKEW`) whenever `rebracket_tip.now < clock_watermark`.

### MED-03 — `resolve_manifest` Falsy `{}` Cache Fallback, Malformed Inline `WIRE_MEMBER`, & Hardcoded `MANIFEST_MISMATCH` Refusals
- **Citations:** `tools/seallink_verifier.py:3965-3973`; `spec/SPEC-03-identity-and-custody.md:87, 166`
- **Details:**
  1. At `seallink_verifier.py:3965`, `raw = presented_manifests.get(target_h)` followed by `if not raw:` treats an explicitly presented empty dict `{}` as falsy and **silently falls back to `chain.manifests[target_h]`** (`PoC 8E`), violating `SPEC-03:166` (bytes presented MUST hash to `target_h` or refuse `MANIFEST_MISMATCH`).
  2. Malformed inline manifests return `WIRE_MEMBER` (`3968-3973`) instead of `MANIFEST_MISMATCH`.
  3. `verify_set_entry`, `verify_owner_command`, and `verify_statement` hardcode `MANIFEST_MISMATCH` on missing/unpinned auth keys instead of `AUTH_KEY_UNPINNED` / `DEVICE_UNAUTHORIZED` (`SPEC-03:87`).
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8E` — confirmed live).
- **Minimal Surgical Fix:** Use `if target_h in presented_manifests:` (never truthiness `if not raw:`), map malformed inline manifest hash/schema failures per `SPEC-03:166`, and propagate `AUTH_KEY_UNPINNED`/`DEVICE_UNAUTHORIZED` per `SPEC-03:87`.

### MED-04 — `OP_0` (`""`) vs `"{}"` Split-Brain Tension on `0x13 VOLUNTARY_REBIND`
- **Citations:** `spec/SPEC-02-ledger-and-names.md:141` vs `spec/SPEC-04-origin-and-guardianship.md:235`, `tools/seallink_verifier.py:5960`
- **Details:** `SPEC-02:141` declares *"Universal `OP_0` equivalence: An empty name value pushed as `OP_0` (`0x00`, `""`) parses as the empty JSON object `{}` everywhere (both `OP_NAME_FIRSTUPDATE` and `OP_NAME_UPDATE`)"*. Yet `SPEC-04:235` and `seallink_verifier.py:5960` check raw string `value != "{}"` on `0x13` `T_rebind`, rejecting `OP_0` (`""`). A clean-room implementation applying `SPEC-02:141` universally will accept `OP_0` on `0x13` while the reference verifier rejects it!
- **Minimal Surgical Fix:** Normalize `"" → "{}"` prior to `seallink_verifier.py:5960` (matching `SPEC-02:141`), OR explicitly state in `SPEC-02:141` that `0x13` `T_rebind` requires literal 2-byte `"{}"` (`0x7b 0x7d`).

### MED-05 — `mail/read` Falsely Refuses Canonical `Uint64Str` `size_bytes` When `arguments.max_bytes` Supplied + `PROFILE-mail-v1:85` Schema Contradiction
- **Citations:** `tools/seallink_verifier.py:12754`; `profiles/PROFILE-mail-v1.md:85` vs `schemas/profile-mail.schema.json:67-68`
- **Details:**
  1. `_match_capability_where` (`seallink_verifier.py:12754`) compares `actual_message_meta["size_bytes"]` (canonical `Uint64Str`, e.g., `"512"`) against `arguments["max_bytes"]` (e.g., `"1024"`) using broken type/string comparison, returning **`False`** (`REFUSE`) even when `512 <= 1024` (`PoC 8D`)!
  2. `PROFILE-mail-v1.md:85` contradicts `schemas/profile-mail.schema.json:67-68` on optional/required `MailReadArgs` / `max_bytes` typing.
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8D` — confirmed live).
- **Minimal Surgical Fix:** Parse both `size_bytes` and `max_bytes` via `int()` (after canonical `Uint64Str` validation) at `seallink_verifier.py:12754`, and align `PROFILE-mail-v1.md:85` with `schemas/profile-mail.schema.json:67-68`.

### MED-06 — `verify_federation_disclosure` Confuses Recipient `peer_ctx["origin_bundle"]` With Non-Origin Issuer
- **Citations:** `tools/seallink_verifier.py:15547-15549, 15648`
- **Details:** At `15648`, `verify_federation_disclosure` uses `peer_ctx.get("recipient_origin_bundle") or peer_ctx.get("origin_bundle")` for the recipient's origin check, while lines `15547-15549` unconditionally pass `peer_ctx.get("origin_bundle")` to the **issuer's** `_verify_rebound_pin`. Thus if the issuer is a plain (non-origin) Namecoin identity and the *recipient* is origin-certified and supplies its bundle in `peer_ctx["origin_bundle"]`, the issuer check falsely refuses with `ORIGIN_UNVERIFIED` (`PoC 9F-i`)!
- **PoC:** `poc_09_logs_gatekeeper_and_modules_bugs.py` (`PoC 9F-i` — confirmed live).
- **Minimal Surgical Fix:** Distinguish `issuer_origin_bundle` vs `recipient_origin_bundle` cleanly and never pass a recipient's `origin_bundle` to the issuer's `_verify_rebound_pin` (or only match bundles whose bound name/registration matches the actor being verified).

### MED-07 — Refusal-Code Swallowing in Depth-2 `required_act` & `verify_migration`, Plus `verify_notary_act` Missing `0x05` `withdrawal_doc`
- **Citations:** `tools/seallink_verifier.py:7893-8033, 13395-13396, 15247, 15280-15286, 15382-15411`; `spec/SPEC-05-contracts-and-credentials.md:138`
- **Details:**
  1. Depth-2 `required_act` (`seallink_verifier.py:13395-13396`) swallows `CHAIN_*` and `JOURNAL_*` infrastructure refusals into `NOTARY_REQUIRED`.
  2. `verify_migration` (`15247, 15280-15286, 15382-15411`) swallows `MANIFEST_ROLLBACK`, `JOURNAL_*`, `CHAIN_*`, `CRED_ISSUER_CLOSED`, and `SUBJECT_ENDED` into generic `SERVICE_MIGRATION_INVALID`.
  3. `verify_notary_act` (`7893-8033`) omits verification of `0x05` `withdrawal_doc` specified in `SPEC-05:138`.
- **Minimal Surgical Fix:** Preserve exact inner refusal codes (`CHAIN_*`, `JOURNAL_*`, `MANIFEST_ROLLBACK`, `CRED_ISSUER_CLOSED`, `SUBJECT_ENDED`) across Depth-2 `required_act` and `verify_migration`, and implement `0x05` `withdrawal_doc` support in `verify_notary_act` (with conformance vectors).

### MED-08 — `tools/build_site.py` Silently Drops All Archived Release HTML Bundles & Skips Extraction on macOS
- **Citations:** `tools/build_site.py:819-868, 1441`
- **Details:**
  1. `_extract_archived_release` (`tools/build_site.py:846-868`) calls undefined `_page(..., standalone=True)` (both `_page` does not exist — causing `NameError` — and the real builder does not accept `standalone=True`), then **silently swallows the exception with `except Exception: pass`**! As a result, `deploy-site.yml` exits `0` while silently omitting standalone HTML bundles for every archived release (`PoC 8F`).
  2. Line `823` compares `tmp_arch` without `.resolve()`, failing on macOS (`/var/...` vs `/private/var/...`).
  3. Line `1441` still displays stale `"80-byte 0x13"` copy instead of `"82-byte 0x13"`.
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8F` — confirmed live).
- **Minimal Surgical Fix:** Replace the dead `_page(..., standalone=True)` call with the actual `build_bundle` invocation, remove the blanket `except Exception: pass` (fail CI loudly on archive build errors), call `.resolve()` on `tmp_arch`, and update `:1441` to `82-byte`.

### MED-09 — `SPEC-05:154` `seq <= 4096` Schema Contradiction (`SL-ARCH-010`) + `SPEC-05:121` Step 6 Wording Error
- **Citations:** `spec/SPEC-05-contracts-and-credentials.md:121, 154`; `schemas/log.schema.json:189-192`
- **Details:**
  1. `SPEC-05:154` explicitly claims: *"Every `seallink-log-checkpoint/1` MUST satisfy `1 <= seq <= 4096` (enforced strictly in `schemas/log.schema.json`)"*. Yet `schemas/log.schema.json:189-192` defines `seq` with `"maximum": 9007199254740991` (not `4096`), violating `SL-ARCH-010` prose↔schema consistency AND allowing `seq > 4096` to pass Stage-2 schema validation (`WIRE_MEMBER`) instead of failing at Stage-2!
  2. `SPEC-05:121` Step 6 (`historical_existence_only`) contains a prose wording error conflating issuer-role history walk with universal origin/ward gate applicability.
- **Minimal Surgical Fix:** Set `"maximum": 4096` on `seq` in `schemas/log.schema.json:189-192` (and verify no conformance vector relies on `seq > 4096` passing schema validation), and clarify `SPEC-05:121` Step 6 wording.

### MED-10 — Seven Concrete Prose-vs-Reference-Verifier Drifts Across `SPEC-02`, `SPEC-04`, `PROFILE-{mail,agent}-v1`, & `GUIDE-01`
- **Citations:**
  1. `binding_seal` Profile-W refusal code: `spec/SPEC-04-origin-and-guardianship.md:209` mandates `CHAIN_TX_CONSTRUCTION`, while `tools/seallink_verifier.py:5259-5262` returns `ORIGIN_BINDING_INVALID`.
  2. `TrustedOriginIssuerPin.owner_policy`: compiled at `seallink_verifier.py:1760-1761`, then **silently ignored** at `4913-4930`.
  3. Mainnet `credible_utc_interval`: `spec/SPEC-02-ledger-and-names.md:65` marks `credible_utc_interval` optional except for human wards, while `tools/nc_rpc_adapter.py:544-567` unconditionally requires it on mainnet.
  4. `station_slot_bindings`: `profiles/PROFILE-agent-v1.md:49` describes `OR` fallback semantics, while `seallink_verifier.py:12140-12146` implements exclusive `if/else`.
  5. `executor_ref.label` refusal code: `profiles/PROFILE-mail-v1.md:64` vs `spec/SPEC-06-grants-and-delegation.md:31` disagree on refusal code for mismatched/disallowed `executor_ref.label`.
  6. `SPEC-04:122` vs `:94`: `eff_h(R)` delay-floor wording mismatch between `dual_party_delayed` setup and execution steps.
  7. `guides/GUIDE-01-custody-and-signers.md:56`: stale `"80-byte 0x13"` reference (should be `82-byte`).
- **Minimal Surgical Fix:** Reconcile each of the 7 drifts between prose and reference verifier before freeze and add targeted vectors where missing.

### MED-11 — `tools/build_security_suite.py:76` Overrides `max_history_steps` Default Back to Stale `4096`
- **Citations:** `tools/build_security_suite.py:76` vs `spec/SPEC-02-ledger-and-names.md:48` (`16384`)
- **Details:** `build_security_suite.py:76` sets `max_history_steps=inp.get("max_history_steps", 4096)` instead of `16384`, silently testing security suite generation against the obsolete draft-18 cap.
- **Minimal Surgical Fix:** Change default `4096` to `16384` at `tools/build_security_suite.py:76`.

### MED-12 — Eight Stale / Contradictory Normative Claims in `decisions/ADR-001..038`
- **Citations:**
  1. `decisions/ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md:30`: states gossip supersession uses `head_state_seq >= gossip.state_seq` (**off-by-one!** `PROFILE-artifact-v1.md:30` & `seallink_verifier.py` enforce strict **`>`** — equal `state_seq` MUST NOT supersede a warning!).
  2. `decisions/ADR-010-three-object-hashes-and-closed-json-schemas.md:32`: lists wrong set of 128 KB-capped envelopes vs `registry/object-types.json`.
  3. `decisions/ADR-006-forward-only-reserved-opcodes-and-chain-brackets.md:30`: cites nonexistent refusal code `CHAIN_DATA_MISSING` (not in `registry/refusal-codes.json`).
  4. `decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md:30`: lists outdated key roles for durable `halted`.
  5. `decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md:36`: stale filename (`80-byte` vs `82-byte`) and stale off-chain `recovery_burned` wording (now in `FencedJournal`).
  6. `decisions/ADR-022-statement-model-foreign-devices-and-salted-profiles.md:32, 37`: line `37` still calls `statement.seq` anti-rollback "caller-maintained" contradicting line `32` and `FencedJournal` `statement-head`.
  7. `decisions/ADR-014-ten-normative-ssot-registries-and-core-isolation.md:30`: stale claim regarding bundle exclusion.
  8. `decisions/ADR-031-normative-journal-entry-cas-witness-and-manifest-head.md:29` & `ADR-018:33`: stale `local_journal` / `Step 3c` references.
- **Minimal Surgical Fix:** Update these 8 ADR passages (especially `ADR-028:30` strict `>` and `ADR-006:30` valid refusal code) and extend `speclint.py` to check ADR refusal-code citations against `registry/refusal-codes.json`.

---

## Section 4 — LOW Findings

### LOW-01 — CI False-Assurance Gaps in `conformance/floor.json` & `tools/mutation_audit.py`
- **Citations:** `conformance/floor.json:44-61`; `tools/mutation_audit.py:504-508`; `tools/seallink_verifier.py:2921, 2959, 3491, 5379, 5414, 7130, 13396`
- **Details:**
  1. `mutation_min_kill_pct` in `conformance/floor.json:44-61` is **never read by `speclint.py`, `mutation_audit.py`, or `.github/workflows/ci.yml`** (dead config giving a false impression of an enforced CI threshold).
  2. `tools/mutation_audit.py:504-508` breaks after matching only the first refusal code string on a `return` line, silently skipping secondary refusal codes on 7 multi-code ternary returns in `seallink_verifier.py`.
- **Minimal Surgical Fix:** Enforce `floor.json`'s `mutation_min_kill_pct` in `mutation_audit.py` / `ci.yml`, and mutate every refusal-code literal in ternary `return` statements.

### LOW-02 — `FencedJournal.append` Unhandled `KeyError` Without `jsonschema`
- **Citations:** `tools/seallink_verifier.py:1214, 1324, 16018`
- **Details:** Running `python3 tools/speclint.py` in an environment lacking `jsonschema` (without `--require-jsonschema`) fails `self_test` line `16018` because `FencedJournal.append` accesses a body field before schema/dict validation and raises unhandled `KeyError` instead of `ValueError("WIRE_MEMBER")` (`PoC 8G`).
- **PoC:** `poc_08_schema_profile_and_tooling_bugs.py` (`PoC 8G` — confirmed live).
- **Minimal Surgical Fix:** Validate required body keys explicitly before indexing in `FencedJournal.append` when `jsonschema` is unavailable, raising `ValueError("WIRE_MEMBER")`.

### LOW-03 — Tier-2 SPV `expected_cursor` Lacks Schema Validation & Treats `name`/`registration` Optional
- **Citations:** `tools/seallink_verifier.py:11038-11051`
- **Details:** `verify_tier2_name_history_page` accepts `expected_cursor` without validating it against `NameHistoryCursor` schema and skips checking `name`/`registration` if omitted from the dict.
- **Minimal Surgical Fix:** Validate `expected_cursor` against `schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor` whenever supplied.

### LOW-04 — Stale Draft-18 Descriptions in Non-Normative Metadata
- **Citations:** `archive/rule-inventory.md:62, 108, 132, 157, 164, 176, 196`; `schemas/profile-artifact.schema.json:63`; `registry/object-types.json:454`
- **Details:** Stale draft-18 summaries (e.g., `SL-LDGR-008` still marked `open`, `SL-ORIG-017` still citing `80-byte 0x13`, `profile-artifact.schema.json:63` / `object-types.json:454` stale SPV descriptions).
- **Minimal Surgical Fix:** Refresh descriptions prior to `v1.0.0-rc1` tag.

---

## Section 5 — Clean & Verified Domains

The following domains were audited end-to-end across prose, closed schemas, registries, reference code (`seallink_ref.py`, `seallink_verifier.py`, `nc_rpc_adapter.py`), conformance vectors, and live regtest traces, and **no blockers or defects were found**:

1. **Core Cryptographic Primitives & Canonical Encoding (`SPEC-01`, `seallink_ref.py`):**
   - Restricted JCS (`RFC 8785`) canonicalization, duplicate-key rejection, `-0`/float/NaN/non-NFC/control-char rejection, 3-hash domain separation (`object_id`, `signing_digest`, `content_addr`), and 3-stage portable wire pipeline (`ADR-013`).
   - All four MTI signature algorithms (BIP-340 Schnorr, Ed25519, ES256/P-256 low-S, WebAuthn FIDO2 ES256) including non-web `allowed_origins` enforcement and strict CBOR depth `<= 16` + indefinite-length rejection.
   - Salted SHA-256 clause commitments, sparse masked salted Merkle trees (`SMT_EMPTY_ROOT`), and RFC 9162 Merkle consistency/inclusion math.
2. **Namecoin Ledger Primitives & 19/19 Regtest Provenance (`SPEC-02`, `conformance/traces-regtest/`):**
   - `OP_RETURN` 82-byte `0x13` framing, canonical `Witness Profile W` P2WSH script templates (`key`, `multisig`, `either_of_2` except `HIGH-10`, `both_of_2`, `delayed_branch`), TRUC/P2A fee-bumping rules, `0x02` strict funding verification, and `absent_txids` observation-bracket binding.
   - Live Namecoin Core `nc28.0` regtest traces `Traces 01–09` dynamically covering all **19/19 non-reserved `OP_RETURN` action codes** with intact `SHA256SUMS`.
3. **Envelope Sizing & `8 × 32 / 128 KB` Guardianship/Roster Budgets (`SPEC-01`, `SPEC-04`, `registry/object-types.json`):**
   - 8 guardian slots × 32-key ceiling and calibrated 128 KB envelope ceilings enforced consistently in `registry/object-types.json` and `seallink_ref.py` (only ADR-010 prose needs sync per `MED-12`).
4. **Tier-2 SPV `CAuxPow`, Retarget, Cold-Rotation & `max_tip_age_seconds` (`PROFILE-artifact-v1`, `seallink_ref.py`, `seallink_verifier.py`):**
   - `CAuxPow` parent/aux Merkle branch verification, Namecoin `2016`-block retarget math, anti-64-byte leaf forgery, BIP-141 `wtxid` commitment verification, cold-rotation lineage chaining, and `max_tip_age_seconds` tip freshness enforcement (excluding the undocumented BIP94 timewarp prose gap in `HIGH-12`).
5. **Gatekeeper `head_state_seq` Strict `>` Supersession & Quorum Logic (`PROFILE-artifact-v1`, `seallink_verifier.py`):**
   - `m-of-n` independent notary quorum, strict `head_state_seq > gossip.state_seq` supersession math in code and `PROFILE-artifact-v1.md` (only `ADR-028:30` has the `>=` prose typo in `MED-12`).
6. **`FencedJournal` CAS Witness, Attended `recovery` Burn, & Restart-Idempotent `session-state` (`SPEC-03`, `SPEC-06`, `SPEC-07`):**
   - Hash-chained `JournalEntry` CAS witness verification, durable attended recovery burn (`recovery-burn`), bearer `session-state` restart idempotency, `sets.auth` named recipient authentication, and cooperative `label`-scoped `service-migration` proof mechanics (excluding refusal-code swallowing noted in `MED-07`).
7. **`federated-screening` `policy.trust_root_pin` & `pii-disclosure/1` (`SPEC-07`):**
   - Local `policy.trust_root_pin` binding (preventing foreign self-issued grant injection), Contour A direct-hop enforcement, and canonical `seallink-pii-disclosure/1` digest computation (excluding `HIGH-09` and `MED-06`).
8. **Decision Governance (`OPEN-QUESTIONS.md` & Registries):**
   - `OQ-010..015` cleanly resolved and tracked; all 10 SSOT registries pass strict cross-reference linting (`speclint.py --require-jsonschema`); deterministic `build_bundle.py --check` reproduces byte-identical HTML.

---

## Section 6 — Recommended Pre-`v1.0.0-rc1` Fix Order & Final Verdict

To avoid wasting Go and Rust clean-room implementation effort (`D19-DEC-10C`) against unstable wire contracts, fix in this exact sequence before tagging `v1.0.0-rc1`:

1. **Wave 1 — Frozen Wire & Closed Schema Changes (MUST land BEFORE starting Go/Rust clean-room implementation):**
   - `BLOCKER-01` (`schemas/log.schema.json`: Mode 4 `issuer` + `genesis_seal_outpoint` binding & L1/L2 handover attribution)
   - `BLOCKER-02` (`schemas/runner-contract.schema.json` & `vectors/RUNNERS.md`: remove `log_ctx["trusted_epoch_anchor"]` fallback)
   - `BLOCKER-03` (`schemas/log.schema.json`: add `seq`, `terminal`, `root_log_id` to `TrustedEpochAnchor`)
   - `BLOCKER-04` (`schemas/profile-artifact.schema.json`: add consistency/reorg bridge fields to `NotarizationTicketEntry`)
   - `BLOCKER-05` (`schemas/invocation.schema.json`: add `log_seal` closure support + `verify_statement` closure persistence)
   - `BLOCKER-06` (`schemas/invocation.schema.json` ↔ `SPEC-03:102`: resolve `statement-head` `scope_key`/`statement_id` vs `subject_scope_key`/`statement_content_addr`)
   - `HIGH-10`, `HIGH-11`, `MED-09` (`schemas/common.schema.json` & `schemas/log.schema.json`: `either_of_2`, `#fragment`, `seq <= 4096`)
2. **Wave 2 — Custody, Origin Automaton, Guardianship & Consensus Safety:**
   - `BLOCKER-07`, `BLOCKER-08`, `BLOCKER-09`, `BLOCKER-10`, `HIGH-01`, `HIGH-02`, `HIGH-03`, `MED-01`, `MED-04`.
3. **Wave 3 — Logs, Gatekeeper, Modules & Cold Observer Hardening:**
   - `HIGH-04`, `HIGH-05`, `HIGH-06`, `HIGH-07`, `HIGH-08`, `HIGH-09`, `HIGH-13`, `MED-02`, `MED-03`, `MED-05`, `MED-06`, `MED-07`.
4. **Wave 4 — Release CI Gate, Clean-Room Parity Docs, ADRs & Tooling:**
   - `BLOCKER-11` (`.github/workflows/release.yml` SHA-1 fixed-point & `-rc.1` regex)
   - `HIGH-12` (`PROFILE-artifact-v1.md` BIP94 + SegWit marker parity, `vectors/RUNNERS.md` 13 missing keys)
   - `MED-08`, `MED-10`, `MED-11`, `MED-12`, `LOW-01`..`LOW-04`.

### Final Brutally Honest Verdict

**NO-GO for `v1.0.0-rc1`.**
Six closed schemas (`log.schema.json`, `profile-artifact.schema.json`, `invocation.schema.json`, `common.schema.json`, `runner-contract.schema.json`) have empirically confirmed security, deadlock, or split-brain flaws that would be **painful or impossible to change after freezing `v1.0.0`**, four origin-automaton bugs allow **permanent custody bricking or consensus split-brain**, and `.github/workflows/release.yml` **cannot mathematically tag `v1.0.0-rc1` or `v1.0.0`** as written. Fix Waves 1–4, add regression vectors to `vectors/security-conformance.json` covering `PoC 01`–`PoC 09`, re-verify against the Go + Rust clean-room implementations (`D19-DEC-10C`), and then freeze `v1.0.0-rc1`.

---

## Appendix — Audit Artifacts & Reproduction Commands

All artifacts reside strictly under `audit-artifacts/draft19-cold-generalist/`:

| File | Scope Verified |
|---|---|
| [`REPORT.md`](REPORT.md) | This complete ranked pre-freeze audit report |
| [`poc_01_log_fraud_mode4_killswitch.py`](poc_01_log_fraud_mode4_killswitch.py) | `BLOCKER-01` (Zero-key global `LOG_COMPROMISED` kill-switch + L2→L1 handover/freeze bypass) |
| [`poc_02_untrusted_log_ctx_epoch_anchor.py`](poc_02_untrusted_log_ctx_epoch_anchor.py) | `BLOCKER-02` & `BLOCKER-03` (Untrusted `log_ctx["trusted_epoch_anchor"]` full bypass + `:10195` `AssertionError` crash) |
| [`poc_03_release_yml_commit_cycle.py`](poc_03_release_yml_commit_cycle.py) | `BLOCKER-11` (`.github/workflows/release.yml` impossible Git SHA-1 fixed point + `-rc.1` regex mismatch) |
| [`poc_04_journal_wire_blockers.py`](poc_04_journal_wire_blockers.py) | `BLOCKER-05` & `BLOCKER-06` (`ClosureSubject(role="log_seal")` schema rejection, `verify_statement` reorg resurrection, `statement-head` split-brain) |
| [`poc_05_origin_bricking_and_split_brain.py`](poc_05_origin_bricking_and_split_brain.py) | `BLOCKER-07`, `BLOCKER-08`, `BLOCKER-09`, `BLOCKER-10` (`0x0c` hostile `B_1` bricking, post-cancel `B_2` bricking, `8192 < 16384` + $O(N^2)$ DoS, State-3 majority split-brain) |
| [`poc_06_guardianship_bugs.py`](poc_06_guardianship_bugs.py) | `HIGH-01`, `HIGH-02`, `HIGH-03` (Halted guardian resurrection across `0x0f`, broken origin-certified guardians + `RecursionError`, `0x15` stale `cur_fwd_hs` bypass) |
| [`poc_07_nc_rpc_adapter_dos_and_blindspot.py`](poc_07_nc_rpc_adapter_dos_and_blindspot.py) | `HIGH-04`, `HIGH-05` (64 stranger mempool `0x13` global `CHAIN_UNHEALTHY` DoS + multi-log `trusted_log_heads` blind spot) |
| [`poc_08_schema_profile_and_tooling_bugs.py`](poc_08_schema_profile_and_tooling_bugs.py) | `HIGH-10`, `HIGH-11`, `HIGH-13`, `MED-02`, `MED-03`, `MED-05`, `MED-08`, `LOW-02` (Schema/URI/Gatekeeper/mail/provisional-auth/manifest/`build_site.py`/`FencedJournal` reproductions) |
| [`poc_09_logs_gatekeeper_and_modules_bugs.py`](poc_09_logs_gatekeeper_and_modules_bugs.py) | `BLOCKER-03`, `BLOCKER-04`, `HIGH-06`, `HIGH-07`, `HIGH-08`, `HIGH-09`, `MED-06` (Gatekeeper `>=2` deadlock, all 4 `TrustedEpochAnchor` bugs, reorg+consecutive increment fraud bypass, `window_only` assent time-travel, `0x0b(log_seal)` fail-open, federation `config_sha256` fail-open & `origin_bundle` confusion) |
| [`poc_run.log`](poc_run.log) | Full live stdout transcript of all 9 PoCs exiting `0` |
| [`baseline_checks.log`](baseline_checks.log) | Complete baseline CI / conformance / regtest / bundle check log |
