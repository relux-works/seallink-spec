# SealLink v1.0.0-draft.28 — Phase 2: Differential Code & Security Audit and Draft.27 Closure Verification

## 1. Scope, Audited Diff & Verification Boundaries

| Field | Value |
| --- | --- |
| **Target PR / Version** | `relux-works/seallink-spec` PR #14 (`v1.0.0-draft.28`) |
| **Audited Commit** | `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (Git tree `2366c0bf68ed587b0c711a8f2399659be95eb848`) |
| **Baseline Commit** | `v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`, Git tree `d42d7b36c3cc271510377954d64dadacdca163`) |
| **Python Diff Scope** | `44` changed Python files (`tools/seallink_verifier.py` `+5,288` LOC, `tools/seallink_ref.py` `+240` LOC, `tools/nc_rpc_adapter.py`, `tools/verify_rc1_gate.py`, `tools/speclint.py`, `tools/mutation_audit.py`, `tools/run_traces_regtest.py`, `tools/build_security_suite.py`, and draft.28 suite builders), including closure commits `ac479a51`, `ac86af60`, and `59b1cd42` |
| **Audit Discipline** | Independent read-only specification-conformance code review against `59b1cd42` normative specs, schemas, and registries; **every reported finding was independently executed and reproduced via stdlib `python3 -B` against `59b1cd42`** (zero speculative or unverified hypotheses retained) |

### Candid Verification Boundaries

- **JSON Schema Runtime (`jsonschema` / `referencing`):** Neither third-party package is installed in the audit runtime (`sv.jsonschema_available() == False`). Core verifier checks ran with `require_jsonschema=False` (or targeted schema-validator stubs only where the pinned schema explicitly admits the tested shape, noted inline); standalone `verify_rc1_gate._verify_canonical_ndjson` field checks exercised a stdlib test double derived verbatim from `schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow`. Actual Draft 2020-12 runtime execution remains unverified in this environment.
- **Live Node, Signed Promotion & Full Suites:** Live Namecoin RPC / regtest trace execution, signed RC/final release promotion, and the full 4,319-case vector and mutation suites were not re-executed. Published trace digests, `SHA256SUMS`, all `17` schema round-trips, all `26`/`25` predicate-rule rows, and `19` targeted draft.28 conformance vectors were verified directly.

### Summary Verdict (Phase 2)

- **Draft.27 `BUG-001`–`BUG-033` Closure (`33` total):** **`27 CLOSED`** (including the lone `P0` `BUG-001` and `P1`s `BUG-002`, `BUG-004`), **`4 PARTIALLY_CLOSED`** (`BUG-009` `P1`; `BUG-017`, `BUG-028`, `BUG-030` `P2`), **`1 OPEN`** (`BUG-003` `P1`), **`1 WONTFIX_VERIFIED`** (`BUG-007` `P2`, intentional per `D18-H13`).
- **Newly Discovered Draft.28 Code Findings (`BUG-D28-001`–`BUG-D28-020`):** **`0 P0`**, **`2 P1`** (both newly introduced `D28-FORK-1` / `SL-ARCH-006` neutrality bypasses in `tools/seallink_verifier.py`), **`18 P2`** (`11` core verifier/ref + `7` gate/observer/linter/harness).
- **Phase 2 Blocking Items (`4 P1`):** `BUG-003` (open), `BUG-009` (partial), `BUG-D28-001` (new), `BUG-D28-002` (new).

---

## 2. Draft.27 `BUG-001`–`BUG-033` Empirical Closure Scorecard (`bff37882` -> `59b1cd42`)

| ID | Draft.27 Sev | Status at `59b1cd42` | `59b1cd42` Code Anchor | Empirical Verification & Notes |
| --- | :---: | :---: | --- | --- |
| `BUG-001` | **P0** | **CLOSED** | `tools/seallink_verifier.py:1915-1925, 1656-1673` | Live `append('settlement', ...)` raises `ValueError("INVOKE_REPLAY")` on duplicate, orphan, and post-recovery burned settlements; `replay_persisted_entries` fails closed (`JOURNAL_LOST`). |
| `BUG-002` | **P1** | **CLOSED** | `tools/seallink_verifier.py:1845-1860, 2290-2320` | Uncleared `recovery` (with authenticated `block_hash`) immediately advances `recovery_boundary_height` (`500`), preserved across clearing `boundary(499)` (`max(500,499)==500`). Note: `recovery_boundary_header_time` advances strictly on clearing entries (prose contradiction tracked in Phase 1 `SBUG-D28-006`). |
| `BUG-003` | **P1** | **OPEN** | `tools/seallink_verifier.py:20164-20232, 21272-21275` | **Not fixed.** `admit_and_reserve` still checks forbidden `issuance_txid`/`batch_proof` on `window_only` `proof_path` entries only inside Step 8 (`L21275`), returning Step 4 `CHAIN_TIP_STALE` instead of Step 3a `WIRE_MEMBER` (`SPEC-06:139`). See §3.1. |
| `BUG-004` | **P1** | **CLOSED** | `tools/seallink_verifier.py:23855-23988` | `verify_migration(mode="stage")` now constructs `mig_overlay = ReadOnlyJournalOverlay(journal, decision=False)` and passes it into `resolve_manifest` and `_verify_rebound_pin`: refuses rolled-back `seq=1` (`MANIFEST_ROLLBACK`) and reads durable `SUBJECT_ENDED` closures with zero writes. |
| `BUG-005` | P2 | **CLOSED** | `tools/seallink_verifier.py:17620-17630` | Rejects carried `expected_cursor.at_height_snapshot` when `cursor.height <= at_height` (`REFUSE TICKET_PROOF_INVALID`). |
| `BUG-006` | P2 | **CLOSED** | `tools/seallink_verifier.py:17945-17965` | Continuation page omitting wire `next_cursor.at_height_snapshot` after crossing `at_height` refuses `TICKET_PROOF_INVALID` (`REFUSE False False`). |
| `BUG-007` | P2 | **WONTFIX_VERIFIED** | `tools/nc_rpc_adapter.py:705-745` | Intentional local fail-closed policy per `D18-H13`; non-ward snapshot without credible UTC interval still raises `ValueError` unless explicitly configured or test flag enabled. |
| `BUG-008` | P2 | **CLOSED** | `tools/nc_rpc_adapter.py:3090-3130` | Simple revocable absence beyond scan limit now returns `(None, True)` with `absent_from_utxo=True` on `pre_effect_recheck` (new distinct state-carrying continuation regression tracked separately as `BUG-D28-017`). |
| `BUG-009` | **P1** | **PARTIALLY_CLOSED** | `tools/verify_rc1_gate.py:400-465` | All 17 published schemas round-trip cleanly and plain `description`/`default`/`const` string release URLs are rejected; however, `_schema_tag_offsets` (`L410`) still rewrites `"$ref"` inside literal JSON Schema instance data (`const`/`default`/`enum` objects). See §3.1. |
| `BUG-010` | P2 | **CLOSED** | `tools/verify_rc1_gate.py:1550-1610` | Ordinary RC gate now calls `_verify_trace_sums`, verifying both published `conformance/traces-regtest/SHA256SUMS` entries and rejecting mismatches or missing listings. |
| `BUG-011` | P2 | **CLOSED** | `tools/seallink_ref.py:3410-3445` | `validate_predicate` now rejects `> 512`-char strings and LF (`\n`) across all five string operators (`[True]*5`, `[False]*5`, `[False]*5`). |
| `BUG-012` | P2 | **CLOSED** | `tools/seallink_ref.py:3570-3600, 3810` | `_r85_key` now escapes `\` before `|`, producing injective, input-order-independent totals (`a\|b|c` vs `a|b\|c`). |
| `BUG-013` | P2 | **CLOSED** | `tools/seallink_ref.py:385-425` | `_collect_depth_and_value_errors` now enforces Step 4a AST container depth `<= 16`, returning `['WIRE_SIZE']` at depth 17+. |
| `BUG-014` | P2 | **CLOSED** | `tools/seallink_verifier.py:3520-3585` | `_extract_slnk_bytes_strict` deduplicates identical indexed SLNK observations in `opreturns[]` (`[True, True, True]`). |
| `BUG-015` | P2 | **CLOSED** | `tools/seallink_verifier.py:3045-3070, 3218-3230` | `expected_type` is now enforced at Step 6 strictly before Step 7b optional-module gating (`resolve_manifest` with `seallink-ticket/1` returns `WIRE_TYPE`). |
| `BUG-016` | P2 | **CLOSED** | `tools/seallink_verifier.py:19750-19765` | Explicit `station_slot_bindings["station:id/st:prod"] = []` now revokes without falling through to bare `"prod"` (`GRANT_TARGET_UNAUTHORIZED`). |
| `BUG-017` | P2 | **PARTIALLY_CLOSED** | `tools/nc_rpc_adapter.py:720-745` | Explicit and provider intervals enforce `<= 2^53 - 1` (`MAX_UINT53`), but the `allow_local_clock_for_testing` regtest fallback at `L738` returns `decision_now + 60` without clamping to `MAX_UINT53`. See §3.2. |
| `BUG-018` | P2 | **CLOSED** | `tools/nc_rpc_adapter.py:2160-2210` | Lagging comparison peers are now marked `healthy=False` with no substituted `hash_at_tip`. |
| `BUG-019` | P2 | **CLOSED** | `tools/nc_rpc_adapter.py:965-1005` | Cold `getblockhash(0)` genesis lookup now executes inside the observation bracket (distinct closing-bracket reread omission tracked separately as `BUG-D28-016`). |
| `BUG-020` | P2 | **CLOSED** | `tools/nc_rpc_adapter.py:1735-1775` | Bare-name observations preserve both empty and legacy trailing scripts inside `unsupported_script.spk_hex`. |
| `BUG-021` | P2 | **CLOSED** | `tools/nc_rpc_adapter.py:1590-1635` | At 64 `OP_RETURN` outputs optional `opreturns[]` carries 64 entries; at 65 it is omitted while all 65 indexed `outputs` remain intact. |
| `BUG-022` | P2 | **CLOSED** | `tools/run_traces_regtest.py:415-465` | `_bip143_sighash` now hashes only the matching-index output for `SIGHASH_SINGLE` (and `00..00` when output index is out of range), including `ANYONECANPAY`. |
| `BUG-023` | P2 | **CLOSED** | `tools/run_traces_regtest.py:1185-1225` | AuxPoW header extractor recovers non-zero `parsed_nonce` (`0` and `7` tested) on no-magic merged-mining commitments. |
| `BUG-024` | P2 | **CLOSED** | `tools/run_traces_regtest.py:1340-1370` | `_extract_spv_proof` now calls consensus-raw `parse_name_output_raw`, decoding archived `OP_NOP` name outputs as `NAME_UPDATE`. |
| `BUG-025` | P2 | **CLOSED** | `tools/run_traces_regtest.py:3085-3115` | Verified by source and schema inspection: Trace 04 constructs all required `AgentGuardianMessageResult` fields and computes `SHA256(JCS(gm_frame))` at `L3096`. |
| `BUG-026` | P2 | **CLOSED** | `tools/run_traces_regtest.py` (Traces 01/03/04) | Verified by source inspection: Traces 01, 03, and 04 execute `admit_and_reserve()` strictly before constructing/signing `outcome="executed"` receipts and calling `commit_result()`. |
| `BUG-027` | P2 | **CLOSED** | `tools/verify_rc1_gate.py:400-465` | Compact single-line root `$id` with sibling members now normalizes cleanly. |
| `BUG-028` | P2 | **PARTIALLY_CLOSED** | `tools/verify_rc1_gate.py:1030-1085` | Original arbitrary-line acceptance is closed, but standalone `_verify_canonical_ndjson` still (a) validates via Python `json.dumps` rather than Restricted JCS (`L1051`), admitting TAB/DEL/noncharacter IDs, and (b) checks only suite-name set presence (`L1058`), admitting duplicates, reversed order, `ok:false`, and wrong verdicts. See §3.2. |
| `BUG-029` | P2 | **CLOSED** | `tools/speclint.py`, `tools/mutation_audit.py` | Both lint and mutation oracles now delegate to the verifier's mechanical-text predicate (`True` for `mail/send`, `False` for `agent/brief`). |
| `BUG-030` | P2 | **PARTIALLY_CLOSED** | `tools/speclint.py:1175-1195` | Ledger lint validates P2A script, dust floor, and TRUC version, but omits `nc28_minrelaytxfee_base_units_per_kvb: 100000` (`SPEC-02:331`). See §3.2. |
| `BUG-031` | P2 | **CLOSED** | `tools/build_security_suite.py:565-610` | Instrumented restart runner delivers `raw_input_bytes` and `executed_resource_path` to both pre- and post-restart invocation phases. |
| `BUG-032` | P2 | **CLOSED** | `tools/mutation_audit.py:1220-1255` | Signal exits (`-9`, `-11`) now classify as `exception` rather than `semantic_fail` (`0` -> `survived`, ordinary mismatch -> `semantic_fail`). |
| `BUG-033` | P2 | **CLOSED** | `tools/speclint.py:540-575` | Trace 03 balance check rejects extra unexpected quota buckets in `quotas_used` for both expected-balance representations. |

---

## 3. Open & Partially Closed Draft.27 Residual Defects (`2 P1`, `3 P2`)

### 3.1 High-Severity Residuals (`P1` — `2` Blocking Items)

#### `BUG-003` (`P1` — **OPEN**) — `admit_and_reserve` omits Step 3a pre-chain `WIRE_MEMBER` for forbidden `issuance_txid`/`batch_proof` on `window_only` `proof_path` entries
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:20164-20232` (Step 3a) and `21272-21275` (late check inside `_verify_backing_grant_chain`).
- **Violated Normative Clause:** `spec/SPEC-06-grants-and-delegation.md:139` (`§4` Step 3a: *"forbidding BOTH `issuance_txid` AND `batch_proof` on ANY `window_only` `proof_path` entry (`WIRE_MEMBER`)"*).
- **Root Cause & Impact:** Step 3a resolves `proof_path` grants without checking `revocation.mode == "window_only"` entries for forbidden `issuance_txid`/`batch_proof`. A malformed `window_only` invocation therefore falls into Step 4/5/5.5/5.6 (`CHAIN_TIP_STALE`, `JOURNAL_FENCED`, `WIRE_SIGNATURE`) instead of deterministic pre-chain Step 3a `WIRE_MEMBER`.
- **Verified Reproducer (`59b1cd42`):**
```python
import sys; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv
G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"; H = lambda s: sl.sha256(s.encode()).hex()
v = sv.Tier1Verifier(pinned_genesis=G, require_jsonschema=False, allow_window_only=True)
sk_i, sk_r, sk_e = sl.deterministic_privkey("i"), sl.deterministic_privkey("r"), sl.deterministic_privkey("e")
gp = {"capabilities": [{"action": "mail/read", "target": "mailbox:id/a:w"}], "executor": {"key": sl.xonly_pubkey(sk_e), "name": "id/e"}, "genesis": G, "issuer": {"name": "id/a", "owner_policy": {"kind": "key", "pk": sl.compressed_pubkey(sk_i)}, "registration": {"txid": H("reg"), "vout": 0}, "role_policy": {"m": 1, "pks": [sl.xonly_pubkey(sk_i)]}}, "network": "main", "not_after_height": 110, "not_before_height": 100, "recent_block": H("rb"), "recipient": {"key": sl.xonly_pubkey(sk_r), "mode": "key"}, "revocation": {"mode": "window_only"}, "type": "seallink-grant/1"}
ge = sl.sign_envelope(gp, [sk_i]); gid = sl.object_id(gp)
ip = {"action": "mail/read", "arguments": {"folder": "inbox", "max_bytes": "1024", "msg_id": "m1"}, "executor": gp["executor"], "exp": 8000, "genesis": G, "iat": 1000, "network": "main", "nonce": H("n"), "proof_path": [{"grant_id": gid, "issuance_txid": H("forbid")}], "target": "mailbox:id/a:w", "type": "seallink-invocation/1"}
ie = sl.sign_envelope(ip, [sk_r])
ch = sv.ChainView({"best_header_height": 105, "blocks": {H("b"): 105, H("rb"): 95}, "clock_watermark": 1000, "comparison_peers": [{"hash_at_tip": H("b"), "healthy": True, "height": 105, "id": "p1"}], "genesis": G, "in_ibd": False, "network": "main", "node_reachable": True, "now": 7000, "observation_bracket": {"consistent": True, "end": {"hash": H("b"), "height": 105}, "start": {"hash": H("b"), "height": 105}}, "tip_first_sight": 100, "tip_hash": H("b"), "tip_header_time": 100, "tip_height": 105, "txindex": True})
print(v.admit_and_reserve(ie, {"grants": [ge]}, ch, sv.FencedJournal(H("j"), chain_scope=("main", G)), gp["executor"]).refusal_code)
```
  - **Expected:** `WIRE_MEMBER`
  - **Observed (`59b1cd42`):** `CHAIN_TIP_STALE`
- **Minimal Fix:** In Step 3a (immediately after resolving each `proof_path` grant at `L20205`), reject `if gp.get("revocation", {}).get("mode") == "window_only" and ("issuance_txid" in pe or "batch_proof" in pe): return VerifierResult("REFUSE", "WIRE_MEMBER")`.

#### `BUG-009` (`P1` — **PARTIALLY_CLOSED**) — `verify_rc1_gate._schema_tag_offsets` rewrites `"$ref"` inside literal JSON Schema instance data (`const`/`default`/`enum`) during promotion
- **Code Anchor (`59b1cd42`):** `tools/verify_rc1_gate.py:410` (`_schema_tag_offsets`).
- **Violated Normative Clause:** `CONFORMANCE.md:94-95, 103` (§4.1 item 4 authorizes rewriting only the root `$id` and genuine JSON Schema `$ref` keywords).
- **Root Cause & Impact:** The token scanner matches any JSON object member literally named `"$ref"` regardless of JSON Schema keyword context. Object-valued `const: {"$ref": "..."}`, `default: {"$ref": "..."}`, and `enum: [{"$ref": "..."}]` containing a release URL are rewritten to `<RELEASE_TAG>` instead of being rejected as out-of-band mutations, silently altering the set of instances the promoted schema accepts.
- **Verified Reproducer (`59b1cd42`):**
```python
import json
from tools import verify_rc1_gate as g
tag, path = "v1.0.0-draft.28", "conformance/schemas/chainview.schema.json"
ref = f"https://seallink.org/releases/{tag}/schemas/common.schema.json"
doc = {"$id": f"https://seallink.org/releases/{tag}/{path}", "$defs": {"x": {"$ref": ref}}}
for k, v in [("const", {"$ref": ref}), ("default", {"$ref": ref}), ("enum", [{"$ref": ref}])]:
    raw = json.dumps({**doc, k: v}, separators=(",", ":")).encode()
    print(k, json.loads(g.normalize_normative_file(path, raw, tag))[k])
```
  - **Expected:** `RuntimeError` rejection for all three (reserved release URL inside literal instance data).
  - **Observed (`59b1cd42`):** All three accepted and rewritten to `{'$ref': 'https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json'}`.
- **Minimal Fix:** Track JSON Schema keyword stack during offset collection; treat subtrees under `const`, `enum`, `default`, and `examples` as opaque instance data (never authorized rewrite targets) and reject any reserved release URL found inside them.

### 3.2 Medium-Severity Residuals (`P2` — `3` Partial Closures)

- **`BUG-017` (`P2` — PARTIALLY_CLOSED, `tools/nc_rpc_adapter.py:738`):** `_resolve_credible_utc_interval`'s `allow_local_clock_for_testing` regtest fallback returns `[decision_now - 60, decision_now + 60]` without clamping to `MAX_UINT53` (`2^53 - 1`). At legal `now = 9007199254740991`, `build_chain_view()` emits `[9007199254740931, 9007199254741051]`, violating `SPEC-02:65` and `chainview.schema.json:286`. **Fix:** Clamp the generated upper bound to `MAX_UINT53` and pass all interval sources through the same validator.
- **`BUG-028` (`P2` — PARTIALLY_CLOSED, `tools/verify_rc1_gate.py:1051, 1058`):** Standalone `_verify_canonical_ndjson` closes arbitrary-line acceptance, but retains two gaps (mitigated in the full ordinary gate by signed-record SHA-256 comparison at `L1693-1697` and release CI):
  - *(a) Non-Restricted-JCS strings (`L1051`):* Re-serializes rows with Python `json.dumps(...)` instead of Restricted JCS (`seallink_ref.jcs_encode`), accepting `id` values containing `TAB` (`\x09`), `DEL` (`\x7f`), `U+0080`, `U+FDD0`, and `U+1FFFE` (`SPEC-01 SL-WIRE-005`, `RUNNERS.md §7.1` — each rejected `WIRE_STRING` by `jcs_encode`).
  - *(b) Suite-presence-only check (`L1058`):* Tracks only suite-name set membership (`seen_suites`), accepting invented IDs (`11`), duplicate `(suite, id)` rows (`12`), reversed suite ordering (`11`), `ok: false` (`11`), and `ADMIT` rows in refusal suites (`11`) (`CONFORMANCE.md §4`, `RUNNERS.md §§7.1-7.2`).
  - **Fix:** Validate each row through `seallink_ref.jcs_encode`, require `ok is True`, and reconcile ordered rows against the pinned corpus case manifest (verdict + refusal code).
- **`BUG-030` (`P2` — PARTIALLY_CLOSED, `tools/speclint.py:1185`):** `verify_all_vectors`'s `cpfp_anchor` integrity check verifies P2A script, dust floor, and TRUC version, but omits `nc28_minrelaytxfee_base_units_per_kvb: 100000` (`SPEC-02:331`, `RUNNERS.md §5.2`). Mutating that member from `100000` to `1` yields `[]` diagnostics (control `truc_version: 2` emits a diagnostic). **Fix:** Add `"nc28_minrelaytxfee_base_units_per_kvb": 100000` to the expected-field map.

---

## 4. Newly Discovered Draft.28 Code & Tooling Defects (`BUG-D28-001`–`BUG-D28-020`)

### 4.1 High Severity — Core Verifier Neutrality Bypasses (`P1` — `2` Blocking Findings)

#### `BUG-D28-001` (`P1`) — Guardian neutrality deduplication by `(name, registration)` drops distinct rotated `owner_policy` values across tenures (`SL-ARCH-006` / `D28-FORK-1` bypass)
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:10175-10183` (`_record_hist_guard`) and `tools/seallink_verifier.py:18280-18301` (`_neutral_at_height`).
- **Violated Normative Clause:** `spec/SPEC-05-contracts-and-credentials.md:76` (`SL-ARCH-006` / `D28-FORK-1`: *"Reject any shared x-coordinate between the candidate policy and any party signing key, seal key (including `keys.arbiter`), pinned or resolved owner key, or resolved `link.grant` or `link.notary` key with `WIRE_SIGNATURE`. ... Resolve the ward's effective binding and all active and historical guardians via a verified origin bundle at the same height. Use each guardian's `(name, registration)` across routine rotations. Retain the former guardian's disclosed owner keys even when its registration is now inactive."*).
- **Root Cause & Impact:** Both `_record_hist_guard` (`L10180-10183`) and `_neutral_at_height` (`L18280-18301`) deduplicate guardian pins strictly by `(name, _outpoint_key(registration))`, silently discarding any subsequent `GuardianRecord` for the same `(name, registration)` that carries a different `owner_policy` after a routine cold owner-key rotation (`kg1_o1 -> kg1_o2`). When a ward guardian holds Tenure 1 under `(id/g1, reg1, owner_policy=kg1_o1)`, halts, performs a legitimate routine owner-key rotation to `kg1_o2` on `id/g1`, and is re-appointed to Tenure 2 under `(id/g1, reg1, owner_policy=kg1_o2)`:
  1. `_record_hist_guard` caches only Tenure 1 (`kg1_o1`) and drops Tenure 2's pin (`kg1_o2`).
  2. `_neutral_at_height` iterates `historical_guardians` before active `slots`, marks `(id/g1, reg1)` seen on Tenure 1 (`kg1_o1`), and skips the active slot's `gpin_w` (`kg1_o2`).
  3. If `id/g1` later expires or rotates again before `h_formation`, or even **while Tenure 2 is actively occupying slot 1** when `id/g1` has rotated to `kg1_o3` (or is inactive after halting), `resolve_name` at `h_formation` no longer resolves `kg1_o2`, and `kg1_o2` was never checked against `pin["owner_policy"]`.
  4. **Concrete Bypass:** A ward's guardian can act as the contract's `moderator_key` (or `arbiter_signing_policy` / `seal.keys.arbiter`) using its rotated Tenure-2 cold owner key `kg1_o2` — **both while actively occupying slot 1 (`h=121`) AND after Tenure 2 halts (`h=140`)** — and `Tier1Verifier.verify_verdict` returns **`ADMIT`** instead of refusing `WIRE_SIGNATURE`.
- **Verified Empirical Observation (`59b1cd42`):**
  - Constructed a complete valid ward origin (`id/ward`, `id/g1` Tenure 1 under `kg1_o1` -> halt -> routine rotation to `kg1_o2` -> Tenure 2 under `kg1_o2` -> routine rotation to `kg1_o3` / halt; `slot 1 = zero_authority` at `h=121`, `vacant` at `h=126`), signed moderated contract (`window.not_before_height = 121` and `140`) and `seallink-verdict/1`, and invoked public `Tier1Verifier.verify_verdict(...)`.
  - **Control (`moderator_key == kg1_o1`):** `REFUSE WIRE_SIGNATURE` (caught by retained Tenure-1 pin).
  - **Bypass (`moderator_key == kg1_o2` at `h=121` [Tenure 2 occupying slot 1] AND at `h=140` [after Tenure 2 halts]):** **`ADMIT None`** (Expected: **`REFUSE WIRE_SIGNATURE`**).
- **Minimal Fix:** Deduplicate recorded guardian pins by `(name, _outpoint_key(registration), sl.jcs_encode(owner_policy))` in `_record_hist_guard` (`L10175-10183`) and collect ALL distinct disclosed `owner_policy` pubkeys per `(name, registration)` in `_neutral_at_height` (`L18280-18301`) while still calling `resolve_name` at most once per `(name, registration)`.

#### `BUG-D28-002` (`P1`) — Autonomous named party voluntary `0x13` rebind drops the contract's pinned `owner_policy` from `_neutral_at_height` (`SL-ARCH-006` bypass)
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:18072-18107` (`_active_contract_party`) and `tools/seallink_verifier.py:18255-18262` (`_neutral_at_height`).
- **Violated Normative Clause:** `spec/SPEC-05-contracts-and-credentials.md:76` (`SL-ARCH-006` / `D28-FORK-1`: *"Reject any shared x-coordinate between the candidate policy and any party signing key, seal key (including `keys.arbiter`), **pinned or resolved owner key**, or resolved `link.grant` or `link.notary` key with `WIRE_SIGNATURE`."*).
- **Root Cause & Impact:** For every autonomous named party `pt_an`, `_neutral_at_height` computes `actor = self._active_contract_party(pt_an, ..., at_height=height)` and passes ONLY `actor["name_pin"]` to `_check_name_pin_actor`. When `pt_an` completed a promoted voluntary `0x13` rebind (`id/alice1 [ka_o1] -> id/alice2 [ka_o2]`) at `<= height`, `_active_contract_party` replaces `name_pin` with `active` (`id/alice2`, `ka_o2`), completely discarding `pt_an["name_pin"]["owner_policy"]` (`ka_o1` — the literal owner key pinned inside the contract and still held by Alice as the key that signed `0x13`). Consequently, `verify_verdict`, `verify_termination`, and `verify_contract_assents` all **ADMIT** a candidate `moderator_key` or arbiter matching Alice's literal pinned `owner_policy` (`ka_o1`) whenever `origin_bundles_by_oid` is supplied.
- **Verified Reproducer (`59b1cd42`):**
```python
import sys, hashlib; sys.path.insert(0, "tools")
import seallink_ref as sl, seallink_verifier as sv

G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
H = lambda s: hashlib.sha256(s.encode()).hexdigest()
bh = lambda h: hashlib.sha256(f"blk:{h}".encode()).hexdigest()
sig_hex = "30440220" + "11"*32 + "0220" + "22"*32 + "01"
spk_of = lambda pol: sl.compile_script_policy(pol)[0].hex()
def kp(seed):
    sk = sl.deterministic_privkey(seed); pk32, pk33 = sl.xonly_pubkey(sk), sl.compressed_pubkey(sk)
    return {"sk": sk, "pk": pk32, "pk33": pk33, "owner_pol": {"kind": "key", "pk": pk33}, "sig_pol": {"m": 1, "pks": [pk32]}}

ka_o1, ka_o2, ka_g = kp("alice-o1"), kp("alice-o2"), kp("alice-grant")
kb_o, kb_g, ki_c, ki_o = kp("bob-o"), kp("bob-grant"), kp("iss-cred"), kp("iss-o")
iss_reg, b1_reg, b2_reg = {"txid": H("iss-reg"), "vout": 0}, {"txid": H("a1-reg"), "vout": 0}, {"txid": H("a2-reg"), "vout": 0}
orig_p = {"type": "seallink-origin/1", "genesis": G, "network": "main", "origin_class": "person", "request_sha256": H("req"), "subject_initial_key": ka_o1["pk"], "name_recovery": {"mode": "none"}, "claims": {"intended_name": "id/alice1", "intended_owner_policy": ka_o1["owner_pol"]}, "issuer": {"name": "id/iss", "registration": iss_reg, "owner_policy": ki_o["owner_pol"], "role_policy": ki_c["sig_pol"]}, "binding_seal": {"txid": H("bind-seal"), "vout": 0, "script_policy": ka_o1["owner_pol"]}, "status_seal": {"txid": H("st-seal"), "vout": 0, "script_policy": ka_o1["owner_pol"]}}
orig_e, oid = sl.sign_envelope(orig_p, [ki_c["sk"]]), sl.object_id(orig_p)
offer_tx = H("a2-offer")
b1 = {"type": "seallink-name-binding/1", "genesis": G, "network": "main", "origin_id": oid, "name": "id/alice1", "registration": b1_reg, "owner_policy": ka_o1["owner_pol"], "binding_mode": "initial", "seq": 1}
b1_id = sl.object_id(b1)
b2 = {"type": "seallink-name-binding/1", "genesis": G, "network": "main", "origin_id": oid, "name": "id/alice2", "registration": b2_reg, "owner_policy": ka_o2["owner_pol"], "binding_mode": "voluntary", "consent_outpoint": {"txid": offer_tx, "vout": 1}, "delay_blocks": 144, "seq": 2, "supersedes_binding_id": b1_id}
b2_id = sl.object_id(b2)
blocks = {bh(h): h for h in range(90, 351)}
block_times = {str(h): 1700000000 - (350 - h) * 600 for h in range(90, 351)}
f09, f0c, f13 = sl.encode_opreturn(0x09, sl.content_addr(orig_e)).hex(), sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=0).hex(), sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
def mk(name, reg, k_o, val, fh, uh, extra=None):
    rec = sv.make_name_history(name, reg, k_o["owner_pol"], val, first_height=fh, update_height=uh, extra_updates=extra)
    for u in rec["updates"]: u["block_hash"], u["block_time"] = bh(u["confirmed_height"]), block_times[str(u["confirmed_height"])]
    return rec
n_iss = mk("id/iss", iss_reg, ki_o, {"link": {"cred": ki_c["pk"]}}, 95, 96)
n_a1  = mk("id/alice1", b1_reg, ka_o1, {"link": {"origin": oid, "grant": ka_g["pk"]}}, 101, 102, extra=[{"txid": H("tx13"), "confirmed_height": 110, "value": {}, "opreturn_hex": f13}])
n_a2  = mk("id/alice2", b2_reg, ka_o2, {}, 105, 106, extra=[{"txid": offer_tx, "confirmed_height": 108, "value": {}}, {"txid": H("a2-step3"), "confirmed_height": 254, "value": {"link": {"origin": oid, "grant": ka_g["pk"]}}}])
n_bob = mk("id/bob", {"txid": H("bob-reg"), "vout": 0}, kb_o, {"link": {"grant": kb_g["pk"]}}, 98, 102)
c_pol = {"kind": "branch", "template": "either_of_2", "keys": {"a": min(ka_o2["pk33"], kb_o["pk33"]), "b": max(ka_o2["pk33"], kb_o["pk33"])}}
w_io, w_o1 = [{"prev_txid": H("i0"), "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, ki_o["pk33"]]}], [{"prev_txid": H("i1"), "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, ka_o1["pk33"]]}]
txs = {
    H("i0"): {"txid": H("i0"), "confirmed_height": 95, "block_hash": bh(95), "inputs": [], "outputs": {"0": {"script_pubkey_hex": spk_of(ki_o["owner_pol"]), "value_sat": 1000}}},
    H("i1"): {"txid": H("i1"), "confirmed_height": 95, "block_hash": bh(95), "inputs": [], "outputs": {"0": {"script_pubkey_hex": spk_of(ka_o1["owner_pol"]), "value_sat": 1000}}},
    n_a2["updates"][1]["txid"]: {"txid": n_a2["updates"][1]["txid"], "confirmed_height": 106, "block_hash": bh(106), "inputs": [], "outputs": {"0": {"script_pubkey_hex": spk_of(ka_o2["owner_pol"]), "value_sat": 1000}}},
    offer_tx: {"txid": offer_tx, "version": 0x7100, "confirmed_height": 108, "block_hash": bh(108), "inputs": [{"prev_txid": n_a2["updates"][1]["txid"], "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, ka_o2["pk33"]]}], "outputs": {"1": {"script_pubkey_hex": spk_of(ka_o2["owner_pol"]), "value_sat": 1000}}},
    H("bind-seal"): {"txid": H("bind-seal"), "confirmed_height": 99, "block_hash": bh(99), "inputs": w_o1, "outputs": {"0": {"script_pubkey_hex": spk_of(ka_o1["owner_pol"]), "value_sat": 1000, "spent_by_txid": H("b1-tx")}}},
    n_a1["updates"][1]["txid"]: {"txid": n_a1["updates"][1]["txid"], "confirmed_height": 102, "block_hash": bh(102), "inputs": w_o1, "outputs": {"0": {"script_pubkey_hex": spk_of(ka_o1["owner_pol"]), "value_sat": 1000}}},
    H("orig-atx"): {"txid": H("orig-atx"), "confirmed_height": 100, "block_hash": bh(100), "opreturn_hex": f09, "inputs": w_io, "outputs": {"0": {"script_pubkey_hex": f09, "value_sat": 0}}},
    H("st-seal"): {"txid": H("st-seal"), "confirmed_height": 99, "block_hash": bh(99), "inputs": w_o1, "outputs": {"0": {"script_pubkey_hex": spk_of(ka_o1["owner_pol"]), "value_sat": 1000, "spent_by_txid": None}}},
    H("b1-tx"): {"txid": H("b1-tx"), "confirmed_height": 103, "block_hash": bh(103), "opreturn_hex": f0c, "inputs": [{"prev_txid": H("bind-seal"), "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, ka_o1["pk33"]]}], "outputs": {"0": {"script_pubkey_hex": f0c, "value_sat": 0}}},
    H("tx13"): {"txid": H("tx13"), "version": 0x7100, "confirmed_height": 110, "block_hash": bh(110), "opreturn_hex": f13, "inputs": [{"prev_txid": n_a1["updates"][1]["txid"], "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, ka_o1["pk33"]]}, {"prev_txid": offer_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_hex, ka_o2["pk33"]]}], "outputs": {"0": {"script_pubkey_hex": f13, "value_sat": 0}}},
    H("c-seal"): {"txid": H("c-seal"), "confirmed_height": 280, "block_hash": bh(280), "inputs": w_o1, "outputs": {"0": {"script_pubkey_hex": spk_of(c_pol), "value_sat": 1000, "spent_by_txid": None}}},
}
ch = sv.ChainView({"network": "main", "genesis": G, "tip_height": 350, "best_header_height": 350, "tip_hash": bh(350), "tip_header_time": 1700000000, "tip_first_sight": 1700000000, "tip_median_time_past": 1700000000, "now": 1700000000, "clock_watermark": 1700000000, "in_ibd": False, "txindex": True, "node_reachable": True, "comparison_peers": [{"healthy": True, "height": 350, "hash_at_tip": bh(350)}], "blocks": blocks, "block_times": block_times, "txs": txs, "names": {"id/iss": n_iss, "id/alice1": n_a1, "id/alice2": n_a2, "id/bob": n_bob}})
ob = {"origin": orig_e, "origin_anchor_txid": H("orig-atx"), "name_binding": b1, "name_binding_txid": H("b1-tx"), "voluntary_rebind_bindings": [b2]}
v = sv.Tier1Verifier(pinned_genesis=G, enabled_modules=sv.ALL_OPTIONAL_MODULES, require_jsonschema=False, require_observation_bracket=False, trusted_origin_issuer_pins=[{"name": "id/iss", "registration": iss_reg, "valid_from_height": 1}])
contract = {"type": "seallink-contract/1", "genesis": G, "network": "main", "contract_kind": "bilateral", "terms_sha256": H("terms"), "window": {"not_before_height": 280, "not_after_height": 400}, "parties": [{"party_id": "alice", "role": "provider", "name_pin": {"name": "id/alice1", "registration": b1_reg, "owner_policy": ka_o1["owner_pol"]}, "signing_policy": ka_g["sig_pol"]}, {"party_id": "bob", "role": "consumer", "name_pin": {"name": "id/bob", "registration": {"txid": H("bob-reg"), "vout": 0}, "owner_policy": kb_o["owner_pol"]}, "signing_policy": kb_g["sig_pol"]}], "seal": {"txid": H("c-seal"), "vout": 0, "script_policy": c_pol}, "moderation": {"rules_sha256": H("rules"), "moderator_key": ka_o1["pk"], "moderator_kind": "person"}}
v_env = sl.sign_envelope({"type": "seallink-verdict/1", "genesis": G, "network": "main", "contract_id": sl.object_id(contract), "grant_id": H("grant"), "ordinal": 1, "rules_sha256": H("rules"), "violated_rule": "R1", "request_salted_sha256": H("req"), "response_salted_sha256": H("resp"), "tip_height": 300}, [ka_o1["sk"]])
r_reb = v.verify_verdict(v_env, contract, ch, origin_bundles_by_oid={oid: ob})
r_ctl = v.verify_verdict(v_env, contract, ch)
print("rebound:", r_reb.verdict, r_reb.refusal_code, "| control:", r_ctl.verdict, r_ctl.refusal_code)
```
  - **Expected:** `rebound: REFUSE WIRE_SIGNATURE | control: REFUSE WIRE_SIGNATURE`
  - **Observed (`59b1cd42`):** `rebound: ADMIT None | control: REFUSE WIRE_SIGNATURE`
- **Minimal Fix:** At `tools/seallink_verifier.py:18258-18262`, check `if not cand_pks_set.isdisjoint(self._extract_policy_pubkeys(pt_an["name_pin"].get("owner_policy"))): return "WIRE_SIGNATURE"` strictly before (or alongside) calling `_check_name_pin_actor(actor["name_pin"], pt_an.get("signing_policy"))`.

---

### 4.2 Medium Severity — Core Verifier & Reference Library (`P2` — `11` Findings)

#### `BUG-D28-003` (`P2`) — `check_chain_observation` omits `block_time` validation on `names[*].updates[*]` and `name_registrations[*][*].updates[*]`
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3773-3806` (consumed at `8180-8198` for majority latch).
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:68` (*"`ChainViewNameUpdate.block_time` ... MUST ALL record ... `MTP(h) <= tip_median_time_past`"*; reject negative, non-integer, `> now + S`, or `> tip_median_time_past` with `CHAIN_CLOCK_ERROR`).
- **Root Cause & Impact:** Step 4e validates `txs[*].block_time` and `block_times`, but never scans `names[*].updates[*].block_time` or `name_registrations[*][*].updates[*].block_time`. Impossible values (`tip_median_time_past + 1`, `now + 10^6`, `-1`, `"x"`) pass `check_chain_observation` and feed `_confirmed_bt_by_h` -> `_maj_reached_hs` whenever that height is absent from `block_times`/`txs`.
- **Verified Observation (`59b1cd42`):** With `names["d/x"].updates[0].block_time` set to `tip_median_time_past + 1`, `now + 10^6`, `-1`, and `"x"`, `check_chain_observation` returns `[None, None, None, None]` (Expected: `CHAIN_CLOCK_ERROR` on all 4; control `txs[*].block_time = tip_median_time_past + 1` returns `CHAIN_CLOCK_ERROR`).
- **Minimal Fix:** In Step 4e (`L3773-3784`), run the same `type(t) is int and 0 <= t <= tx_time_limit` check over every confirmed update in `names` and `name_registrations`.

#### `BUG-D28-004` (`P2`) — `block_time` monotonicity and per-height consistency enforced only inside `block_times`, not across `txs[*].block_time`
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3773-3806` (consumed at `7672` `_tx_bt`, `11323`, `12246` `_height_block_time`).
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:68` (*"`ChainViewTx.block_time`, `ChainViewNameUpdate.block_time`, and `block_times[height_str]` MUST ALL record strictly non-decreasing ... `MTP(h_1) <= MTP(h_2)` for all `h_1 < h_2`"*).
- **Root Cause & Impact:** Step 4e checks monotonicity strictly inside `block_times`. A transaction at `h = 749990` carrying `block_time == block_times["750000"]` (disagreeing with `block_times["749990"]`) or two transactions with decreasing `block_time` across increasing heights (`h=749990: now-400`, `h=749999: now-9000`) both pass `check_chain_observation`, and `_height_block_time` prefers `tx.block_time` (`1769999700`) over verified `block_times["749990"]` (`1769993700`).
- **Verified Observation (`59b1cd42`):** Both inconsistent-tx and decreasing-tx snapshots return `None` from `check_chain_observation` (Expected: `CHAIN_OBSERVATION_VOID` / `CHAIN_CLOCK_ERROR`; control non-monotone `block_times` returns `CHAIN_CLOCK_ERROR`).
- **Minimal Fix:** Merge `(confirmed_height, block_time)` from confirmed `txs` and `names`/`name_registrations` updates into `by_h_bt` before sorting; refuse same-height time disagreement with `CHAIN_OBSERVATION_VOID` and decrease with `CHAIN_CLOCK_ERROR`.

#### `BUG-D28-005` (`P2`) — Truthiness tests treat `"rebracket_tip": {}` as absent, skipping the entire closing-bracket recheck
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3672, 3812, 3832`.
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:66` (*"when `rebracket_tip` is present it MUST additionally match `(tip_hash, tip_height)`"*) and `conformance/schemas/chainview.schema.json:311` (`required: ["hash", "height"]`).
- **Root Cause & Impact:** `if rb and ...` (`L3672`) and `if not rb: return None` (`L3832`) treat a present empty dict `{}` as absent, silently bypassing closing-bracket tip match, clock watermark, `now >= chain.now`, and refreshed tip-age checks while refusing `None`, `[]`, and `{"now": ...}`.
- **Verified Observation (`59b1cd42`):** `(check_chain_observation, check_rebracket)` returns `(CHAIN_OBSERVATION_VOID, None)` for `None`, `(CHAIN_OBSERVATION_VOID, CHAIN_CLOCK_ERROR)` for `[]`, `(CHAIN_OBSERVATION_VOID, CHAIN_OBSERVATION_VOID)` for `{"now": 1770000000}`, and **`(None, None)`** for `{}` (Expected: `CHAIN_OBSERVATION_VOID`).
- **Minimal Fix:** Check `"rebracket_tip" in c` / `rb is not None` instead of truthiness at `L3672`, `L3812`, and `L3832`.

#### `BUG-D28-006` (`P2`) — Live/replay `_statement_advance` vs `FencedJournal.from_dict` seed import diverge on `statement_head_latest` watermark
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:1125-1127` (`_statement_advance`), `1507-1517` (`from_dict` seed latest), `2195-2196` (`_apply`).
- **Violated Normative Clause:** `spec/SPEC-03-identity-and-custody.md:102-104` (role supersession rule against recorded device head and `SBUG-004` idempotence across restore modes).
- **Root Cause & Impact:**
  - *(A) Seed idempotence break:* After live `R(seq=1, not_before=100)` then `D(seq=2, not_before=50)`, live/replay sets `latest = D`, whereas seed import recomputes `_role_recovers(R, D) == True` (`100 > 50`) and sets `latest = R`. Re-presenting identical `D` returns `False` (no-op) live, but `MANIFEST_ROLLBACK` after seed restore.
  - *(B) Missing recorded-device check:* `_statement_advance` checks `_role_recovers` only when `latest.signer_class == "device"`. Live `D1(seq=5, nb=50) -> R1(seq=1, nb=100) -> R2(seq=2, nb=40)` accepts `R2` even though `_role_recovers(R2, D1) == False`. After seed restore of `{R2, D1}`, `latest` flips to `D1`, causing `R3(seq=3, nb=45)` to return `True` live/replay vs `MANIFEST_ROLLBACK` after seed restore.
- **Verified Observation (`59b1cd42`):** `(A)` `latest` = `device / device / role`, re-present `D` = `False` (live) vs `MANIFEST_ROLLBACK` (seed). `(B)` `R3` = `True / True / MANIFEST_ROLLBACK` with `_role_recovers(R2, D1) == False`.
- **Minimal Fix:** In `_statement_advance` (`L1125-1127`), compare incoming role heads against the recorded `device` head unconditionally (`elif device is not None and not _role_recovers(incoming, device): raise ValueError("MANIFEST_ROLLBACK")`). To close `(A)` cleanly across spec and seed format, either persist an explicit latest marker or reject a device head that does not supersede an existing role's `not_before`.

#### `BUG-D28-007` (`P2`) — `_validate_entry_body` omits conditional required keys on `reservation` and `session-use`, allowing unhandled `KeyError` after witness advance
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:1276, 1282, 1295-1301` (`_validate_entry_body`), `2001-2006` (commit point), `2069, 2074, 2277` (index mutation sites).
- **Violated Normative Clause:** `spec/SPEC-06-grants-and-delegation.md:218` (*"Every `entry_n` MUST pass full `SPEC-01 §7` wire validation BOTH before appending/mutating state ... enforcing required body keys even when optional JSON Schema validation is disabled"*) and `schemas/invocation.schema.json:88, 537, 627, 838`.
- **Root Cause & Impact:** When optional JSON Schema validation is disabled, `_validate_entry_body` does not enforce `row_ordinal` on `reservation` lines with `account == "row"`, `use_txid` when `single_use == True`, or `amount` on `session-use.debits[]`. `FencedJournal.append()` advances `pos`, `commitment`, `external_witness`, and `entries` at `L2001-2006` BEFORE index application raises unhandled `KeyError` (escaping `_append_journal_checked`), leaving `pos == ew.pos == 1` with half-applied state (`check_continuity() == None` live, `JOURNAL_LOST` on restart replay).
- **Verified Observation (`59b1cd42`):** All three cases (`row` missing `row_ordinal`, `single_use` missing `use_txid`, `session-use` missing `amount`) raise unhandled `KeyError`, advance `pos = ew.pos = 1`, report `live = None`, and fail `replay = JOURNAL_LOST` (Expected: `(None, "WIRE_MEMBER")` with `pos == ew.pos == 0`).
- **Minimal Fix:** Validate reservation and `session-use` lines in `_validate_entry_body` with the full schema required/conditional key set (`r_req`, `row_ordinal` for `account == "row"`, `single_use <-> use_txid`), and make index application failure-atomic before advancing `pos`/`external_witness`.

#### `BUG-D28-008` (`P2`) — Retrying `commit_result` with a recovery-burned `uncertain` receipt populates live `journal.receipts`, diverging from restart replay
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:21972-21976` (idempotent `terminal_invocations` branch) vs `2154` (replay index) and `20307-20315` (Step 5.6 lookup).
- **Violated Normative Clause:** `spec/SPEC-06-grants-and-delegation.md:226, 229` (replayed receipt index excludes `outcome == "uncertain"`; Step 5.6 cached receipt replay applies strictly to terminal non-uncertain receipts).
- **Root Cause & Impact:** Clearing `recovery` records `terminal_invocations[inv_id] = {"outcome": "uncertain", "receipt_sha256": ...}`. Re-submitting the matching signed `uncertain` receipt to `commit_result` hits the idempotent branch (`L21972-21976`) and writes `journal.receipts[inv_id] = rcpt_env`, whereas `replay_persisted_entries` (`L2154`) intentionally skips indexing `outcome == "uncertain"` receipts. Consequently, live Step 5.6 (`L20307`) flips from `INVOKE_REPLAY` to `ADMIT(cached_receipt, uncertain)` until restart.
- **Verified Observation (`59b1cd42`):** After `reservation -> commit_result(uncertain) -> clearing recovery -> retry commit_result(uncertain)`: `r1 = ADMIT None`, `r2 = ADMIT None`, `live_has_rcpt = True`, **`replay_has_rcpt = False`**, `term_eq = True` (Expected: `live_has_rcpt == False` matching replay).
- **Minimal Fix:** Guard `journal.receipts[invocation_id] = rcpt_env` in the idempotent `terminal_invocations` branch at `L21972-21976` with `if rp["outcome"] != "uncertain":` (while retaining `receipt_store` persistence).

#### `BUG-D28-009` (`P2`) — Transport `magnet:` branch skips `_TRANSPORT_RFC3986_RE`, admitting unescaped `<script>`, `"`, `{`, `}`, `|` in signed `dn=`
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:434-435` -> `tools/seallink_ref.py:5964-5985`.
- **Violated Normative Clause:** `spec/SPEC-01-wire-and-crypto.md:241` (delegates `magnet:` to `LocatorUri` validation) and `spec/SPEC-03-identity-and-custody.md:175` (*"`LocatorUri` MUST satisfy printable-ASCII RFC 3986 syntax"*).
- **Root Cause & Impact:** The `magnet:` transport branch bypasses `_TRANSPORT_RFC3986_RE` used by other schemes, and `validate_locator_uri`'s `magnet:` branch validates only `%XX`, `;`, and `#` (and `TransportBindingSubject.endpoint` has no schema regex). Signed `transport-binding` statements with `dn=Sample<script>`, `Sample"x`, `Sample{x}`, or `Sample|x` are admitted (`True`), creating an unescaped markup/delimiter injection surface not closed by commit `2179c05`.
- **Verified Observation (`59b1cd42`):** On `d28-magnet-display-encoded` mutated with `dn=Sample<script>`, `Sample"x`, `Sample{x}`, and `Sample|x`, `_verify_object_wire` returns `(True, ...)` for all four (Expected: `(False, "WIRE_STRING")`; controls `%ZZ`, `signal:alice<x>`, and `xmpp://chat.example.org/a<b` all return `(False, "WIRE_STRING")`).
- **Minimal Fix:** Enforce `_TRANSPORT_RFC3986_RE` (or RFC 3986 printable-ASCII character allowlist on `rest`) inside `validate_locator_uri`'s `magnet:` branch so both transport bindings and card `LocatorUri`s are protected uniformly.

#### `BUG-D28-010` (`P2`, pre-existing, newly discovered) — `verify_migration` checks proof `(d)` duplicate/position before proofs `(a)`–`(c)`, inverting refusals and suppressing holder closures
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:23991-23999` (pre-existing from `bff37882:23373-23380`).
- **Violated Normative Clause:** `spec/SPEC-07-services-and-portability.md:39, 43` (*"ALL four normative activation proofs pass in exact order (a) -> (b) -> (c) -> (d)"*, with `migrations_applied` / `source_journal_pos` uniqueness in proof `(d)`).
- **Root Cause & Impact:** Duplicate `migration_id` / stale `source_journal_pos` rejection runs immediately after `mode == "stage"` return (`L23991-23999`) before proofs `(a)` fence, `(b)` assent, and `(c)` provider pin. A replayed migration whose proof `(b)` or `(c)` fails returns `SERVICE_MIGRATION_INVALID` instead of `SERVICE_PROVIDER_UNBOUND` or `CRED_ISSUER_CLOSED`, and suppresses the authenticated holder `CRED_ISSUER_CLOSED` closure that `_mig_refuse` would otherwise persist.
- **Verified Observation (`59b1cd42`):**
  - `d18-dec6-migration-label-provider-mismatch-refuse`: baseline `('REFUSE', 'SERVICE_PROVIDER_UNBOUND', 0 entries)` -> with `migration_id` in `migrations_applied`: **`('REFUSE', 'SERVICE_MIGRATION_INVALID', 0)`**.
  - `d21-fix28-migration-holder-0x0b-exact-hc-refuse`: baseline `('REFUSE', 'CRED_ISSUER_CLOSED', 1 entry)` -> with `migration_id` in `migrations_applied`: **`('REFUSE', 'SERVICE_MIGRATION_INVALID', 0)`**.
- **Minimal Fix:** Move the `migrations_applied` / `migration_label_pos` check to proof `(d)` after proof `(c)` (`L24212`) and before `_apply_activation`.

#### `BUG-D28-011` (`P2`) — `_verify_object_wire(dict)` fails on first invalid node in key order instead of whole-tree Step 4a→4b→4c→4d precedence
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3210-3214` via `tools/seallink_ref.py:317-353, 386-387`.
- **Violated Normative Clause:** `spec/SPEC-01-wire-and-crypto.md:205, 215` (*"return the **first** failure"*; `{"a":"\t","b":null}` MUST return `WIRE_VALUE`; Step 4a `WIRE_SIZE` -> 4b `WIRE_VALUE` -> 4c `WIRE_NUMBER` -> 4d `WIRE_STRING`).
- **Root Cause & Impact:** When `_verify_object_wire` receives a Python `dict` (used by `build_security_suite.py` `raw_wire` object inputs and domain entrypoints), it encodes via `sl.jcs_encode`, which raises on the first invalid key encountered in sort order (`"a": "\t"` -> `WIRE_STRING`) without evaluating whole-tree Step 4a–4d precedence.
- **Verified Observation (`59b1cd42`):** For `{"a":"\t","b":None}`, `{"a":"\t","b":depth17}`, and `{"a":"\t","b":1.5}`: `_verify_object_wire(dict)` returns **`WIRE_STRING` for all three**, whereas `verify_wire_bytes(bytes)` returns the normative **`WIRE_VALUE`, `WIRE_SIZE`, `WIRE_NUMBER`**.
- **Minimal Fix:** On `ValueError` from `jcs_encode` in `_verify_object_wire`, run whole-tree Step 4a–4d error collection (extending `_collect_depth_and_value_errors` to flag out-of-range ints `< 0` or `> MAX_UINT53` as `WIRE_NUMBER`) and return the highest-precedence error.

#### `BUG-D28-012` (`P2` — code counterpart of Phase 1 `SBUG-D28-001`) — `seallink-guardian/1` `keys.a` string guard sits at Step 9b.1 and conflicts with `59b1cd42` schema / Step 9b.6 ordering
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3338-3344` (and self-test `:34309`).
- **Violated Normative Clause:** `spec/SPEC-01-wire-and-crypto.md:258` (Step 9b.6 canonical pair ordering `a < b` -> `CHAIN_SCRIPT_UNSUPPORTED`) and `spec/SPEC-02-ledger-and-names.md:81`; see also Phase 1 `SBUG-D28-001` (`schemas/guardian.schema.json:133,179`).
- **Root Cause & Impact:** Under pinned `59b1cd42` `schemas/guardian.schema.json` (which widened `active_policy.keys.a` to `BranchKeySpec`), a schema-valid non-canonical pair `{a: disposer_threshold, b: guardian_pk}` fails at `L3338-3344` (Step 9b.1 slot) with `WIRE_MEMBER` instead of Step 9b.6 `CHAIN_SCRIPT_UNSUPPORTED`, whereas an equivalent non-canonical string/string pair returns `CHAIN_SCRIPT_UNSUPPORTED`. Conversely, once `SBUG-D28-001` restores `keys.a: CompressedPubkey66`, the `enforce_schemas=False` fallback still runs at Step 9b.1 (after Step 9a `ACTION_UNSUPPORTED`) rather than Step 8 (`_check_wire_semantics_step8_member`).
- **Verified Observation (`59b1cd42`):** With schema stub matching `59b1cd42` `guardian.schema.json`: `{a: guard_str, b: disp_thr}` -> `ADMIT`; `{a: disp_thr, b: guard_str}` -> **`WIRE_MEMBER`**; control non-canonical `{a: s2, b: s1}` -> **`CHAIN_SCRIPT_UNSUPPORTED`**.
- **Minimal Fix:** Coordinate with `SBUG-D28-001`: restore `keys.a: CompressedPubkey66` in `schemas/guardian.schema.json:133,179` AND move the `enforce_schemas=False` guard into `_check_wire_semantics_step8_member` (before Step 9a), OR if `BranchKeySpec` on `keys.a` is kept intentionally, require at least one string key in Step 8 and let Step 9b.6 enforce `canonical_JCS(a) < canonical_JCS(b)` -> `CHAIN_SCRIPT_UNSUPPORTED`.

#### `BUG-D28-013` (`P2`) — `verify_wire_bytes(..., allow_untyped=True)` skips the `> 65536` `WIRE_SIZE` pre-check when `"payload"` is present without `"type"`
- **Code Anchor (`59b1cd42`):** `tools/seallink_verifier.py:3011-3017` vs `3055-3061` (and self-test `:25545-25549`).
- **Violated Normative Clause:** `spec/SPEC-01-wire-and-crypto.md:201, 219` (*"Return `WIRE_SIZE` before string checks when exceeded... does not bypass typed envelope validation"*; missing `payload.type` MUST refuse `WIRE_TYPE`).
- **Root Cause & Impact:** Under `allow_untyped=True`, the `> 65536` byte pre-check at `L3016` requires `"payload" not in c`, while `L3055` routes an envelope with `"payload": {}` (missing `payload.type`) into the untyped `ClauseObject` branch. As a result, at the exact same `> 65536` byte length, `{"payload":{},"text":"\t"+"a"*70000}` returns `WIRE_STRING` while `{"payload":{},"text":"a"*70000}` returns `WIRE_SIZE`, and small `{"payload":{},"text":"a"}` routes to `ClauseObject` (`WIRE_MEMBER`) instead of `WIRE_TYPE`.
- **Verified Observation (`59b1cd42`):** `verify_wire_bytes(..., allow_untyped=True)` returns `WIRE_SIZE` for `{"text":"\t"+"a"*70000}`, **`WIRE_STRING`** for `{"payload":{},"text":"\t"+"a"*70000}`, and `WIRE_SIZE` for `{"payload":{},"text":"a"*70000}` (without `allow_untyped`, `{"payload":{},"text":"a"}` returns `WIRE_TYPE`).
- **Minimal Fix:** In the untyped branch (`L3055`), reject `"payload" in obj` with `WIRE_TYPE` (spec-aligned, updating `:25546`), or align `L3016` to `not (isinstance(c.get("payload"), dict) and "type" in c["payload"])` so size precedence is consistent.

---

### 4.3 Medium Severity — Release Gate, Cold Observer, Linter & Test Harness (`P2` — `7` Findings)

#### `BUG-D28-014` (`P2`) — `verify_rc1_gate` residual release-URL check lets unpinned `/releases/latest/...` and `/releases/current/...` aliases survive promotion
- **Code Anchor (`59b1cd42`):** `tools/verify_rc1_gate.py:534` (contract at `:454-457`).
- **Violated Normative Clause:** `CONFORMANCE.md:94-95, 103` and `verify_rc1_gate.py:454-457` (forbid unnormalized release URLs outside authorized pinned version spans).
- **Root Cause & Impact:** The residual check scans only for `"https://seallink.org/releases/v"` or the bare version string, allowing unpinned release aliases (`/releases/latest/schemas/common.schema.json`, `/releases/current/...`) to pass untouched alongside a genuine pinned reference.
- **Verified Observation (`59b1cd42`):** `normalize_normative_file` rejects stale `v0.0.0` references, but **accepts** both `items: {"$ref": ".../releases/latest/schemas/common.schema.json"}` and `description: ".../releases/current/schemas/x"` unchanged.
- **Minimal Fix:** Check for any occurrence of the entire reserved `"https://seallink.org/releases/"` namespace outside the exact authorized spans.

#### `BUG-D28-015` (`P2`) — `ColdNamecoinObserver` emits unrepresentable `> 20,000`-hex `output_script_hex` with `node_reachable=True`
- **Code Anchor (`59b1cd42`):** `tools/nc_rpc_adapter.py:1752`.
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:136` and `conformance/schemas/chainview.schema.json:49, 108` (`maxLength: 20000` hex characters = `10,000` bytes).
- **Root Cause & Impact:** The observer copies RPC script hex verbatim into `ChainViewNameUpdate.output_script_hex` and indexed transaction outputs without enforcing the `10,000`-byte cap, emitting schema-invalid `ChainView` documents marked `node_reachable=True` with no error flag.
- **Verified Observation (`59b1cd42`):** For a `10,000`-byte RPC name output, `build_chain_view` emits `len(output_script_hex) == 20000`, `node_reachable=True`. For a `10,001`-byte output, it emits **`len == 20002`** with `node_reachable=True`.
- **Minimal Fix:** Enforce the `<= 10,000`-byte (`20,000` hex chars) bound before exporting confirmed, mempool, and funding outputs; fail the observation (`node_reachable=False`) rather than clipping or exporting an unrepresentable script.

#### `BUG-D28-016` (`P2`) — `ColdNamecoinObserver` omits genesis (`height 0`) from closing active-hash reread and retains cached `_genesis_hash` on bracket invalidation
- **Code Anchor (`59b1cd42`):** `tools/nc_rpc_adapter.py:971, 995`.
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:68` (uncached closing-bracket reread of every fetched active block hash).
- **Root Cause & Impact:** While `BUG-019` moved cold `getblockhash(0)` inside the bracket, `_genesis_hash` is cached outside the sampled height map traversed by the closing reread at `L995`, and cache invalidation does not clear `_genesis_hash`.
- **Verified Observation (`59b1cd42`):** `build_chain_view(extra_block_hashes=[H(5)])` issues **`1` RPC `getblockhash(0)` call vs `2` `getblockhash(5)` calls** and sets `observation_bracket.consistent = True` (fault control changing height 5 on reread voids the bracket).
- **Minimal Fix:** Record height `0` in the sampled-height map traversed at `L995` and clear `_genesis_hash` whenever the observation bracket is invalidated.

#### `BUG-D28-017` (`P2`) — `ColdNamecoinObserver.pre_effect_recheck` drops `require_spender_tx` on `both_of_2` / recovery / continuation seals
- **Code Anchor (`59b1cd42`):** `tools/nc_rpc_adapter.py:3103`.
- **Violated Normative Clause:** `spec/SPEC-02-ledger-and-names.md:68, 305` (bounded scan missing a required state-carrying continuation spend body MUST mark `CHAIN_UNHEALTHY` / `node_reachable=False`).
- **Root Cause & Impact:** While `BUG-008` fixed simple revocable seals, `pre_effect_recheck` derives `require_spender_tx` solely from `single_use_1_of_2` policies, dropping the spend-body requirement on `both_of_2`, `recovery_seal`, and continuation outpoints.
- **Verified Observation (`59b1cd42`):** For a `both_of_2` recovery seal created at height `1` and spent at height `280` (tip `300`, beyond default scan window): initial `build_chain_view(wire_objects=[{"recovery_seal": seal}])` returns `node_reachable=False` (correct), whereas public `pre_effect_recheck(base, [op], extra_policies=[policy])` returns **`node_reachable=True, absent_from_utxo=True, spent_by_txid=None`** (supplying `extra_spend_hints` recovers the spend body).
- **Minimal Fix:** Carry or accept the state-carrying outpoint set in `pre_effect_recheck` and share the initial observer's spend-body requirement classifier.

#### `BUG-D28-018` (`P2`) — `speclint.audit_predicate_rules` runs registry `match_rule` before operand validation, producing false disagreements on invalid operands
- **Code Anchor (`59b1cd42`):** `tools/speclint.py:816` (invoked by `verify_all_vectors` at `L1335`).
- **Violated Normative Clause:** `spec/SPEC-01-wire-and-crypto.md:173` and `vectors/RUNNERS.md` §5.3 (invalid operands evaluate to `False` before running match expressions).
- **Root Cause & Impact:** `audit_predicate_rules` evaluates the registry `match_rule` directly without first checking operand validity (`seallink_ref.validate_predicate`). Any fixture asserting `expected: false` on an invalid operand (e.g., `{"prefix": ""}` or an unsorted `in` array) triggers a false `D28-FIX-01 match_rule disagrees` lint error.
- **Verified Observation (`59b1cd42`):** `match_predicate({"prefix": ""}, "text") == False`, yet `audit_predicate_rules` emits `["predicate_matches[empty-prefix]: D28-FIX-01 match_rule disagrees ..."]` (same false error on unsorted `in`).
- **Minimal Fix:** Validate the operand against its operator's declared operand form before evaluating `match_rule` in `audit_predicate_rules`.

#### `BUG-D28-019` (`P2`) — `build_security_suite.py` `restart_recovery` pre-restart loop ignores `expect_zero_writes` and `expect_cached_receipt_ca`
- **Code Anchor (`59b1cd42`):** `tools/build_security_suite.py:581`.
- **Violated Normative Clause:** `schemas/runner-contract.schema.json:1256-1260` (`RestartStep` permits both fields in `pre_restart_steps` and `post_restart_steps`) and `vectors/RUNNERS.md` §7.1 (all asserted postconditions must be enforced).
- **Root Cause & Impact:** The pre-restart step loop checks only `verdict` and `refusal_code`, ignoring `expect_zero_writes` and `expect_cached_receipt_ca` (enforced only in the post-restart loop).
- **Verified Observation (`59b1cd42`):** On published case `bnd-quota-settle-zero-releases-full-reservation-admit` (whose pre-restart step performs 3 writes and returns a non-zero receipt content address): adding `expect_zero_writes: True` or `expect_cached_receipt_ca: "0"*64` to `pre_restart_steps[0]` still returns `ADMIT`, whereas adding the identical `expect_cached_receipt_ca: "0"*64` to `post_restart_steps[0]` fails with `POST_CACHED_RECEIPT_MISMATCH`.
- **Minimal Fix:** Record journal entry count before each step and apply identical write-count and cached-receipt assertions across both `pre_restart_steps` and `post_restart_steps`.

#### `BUG-D28-020` (`P2`) — `speclint.audit_d27_fix01_journal` slices `tx.get("block_hash")[:16]` without guarding `None`, crashing on mempool/unconfirmed checkpoint txs
- **Code Anchor (`59b1cd42`):** `tools/speclint.py:1842, 1880` (collected at `L3026`).
- **Violated Normative Clause:** `tools/speclint.py:1731` diagnostic contract (`audit_d27_fix01_journal` must append structured diagnostics rather than raising unhandled exceptions).
- **Root Cause & Impact:** When a seeded `log_heads` entry or persisted `log-head` journal entry references an unconfirmed/mempool checkpoint transaction lacking `block_hash`, the active-chain mismatch branch slices `tx.get("block_hash")[:16]`, raising `TypeError: 'NoneType' object is not subscriptable` and aborting subsequent lint checks.
- **Verified Observation (`59b1cd42`):** Both `{"log_heads": {k: seed}}` and `{"initial_entries": [{"kind": "log-head", "body": seed}]}` with `txs[t] = {"in_mempool": True, "outputs": {}}` raise `TypeError: 'NoneType' object is not subscriptable` (also reproduced on a mutated copy of published case `d17-mut-log-cp-journal-head-role-mismatch-refuse`).
- **Minimal Fix:** Format absent `block_hash` defensively (`(tx.get("block_hash") or "<none>")[:16]`) at `L1842` and `L1880`.

---

## 5. Verified Clean Areas & Corpus Integrity Summary

Across the audited `bff37882..59b1cd42` diff, the following core draft.28 subsystems were explicitly probed and verified clean:
- **Wire & Predicate Core:** 45-case `jcs_validate` battery covering every `SPEC-01` Step 2c/4 example (`0` mismatches); Step 4a depth 16/17; Step 6 `expected_type` precedence; Step 7/7b module discriminators; curve validators (`Ed25519` small-order/non-canonical, `X25519` `0`/`1`/`>= p`/`bit255`, `P-256` `x >= p`, `BIP-340` x-only); `validate_predicate`, `narrows_predicate`, `capability_narrows`; `_check_target_authority` station revocation; WebAuthn localhost origin checks; `R8.5` escaped key injectivity.
- **Journal & Overlay Atomicity:** `prior_store_lost` auto-marker (no caller dict mutation, exact replay equality); `lost_quota` gating across admit/session-open/bearer/federation; 1-to-1 settlement reconciliation (orphan/duplicate/post-recovery rejected live and `JOURNAL_LOST` on replay); `zero_debit_halt` accounting; Step 5.6 internal order; `ReadOnlyJournalOverlay` decision isolation (`stage` zero-write, refusal closure-only publish after pre-auth, atomic snapshot/fence recheck); nested carrier key validation on `MigrationExportBundle`; structured `verify_log_fraud` checkpoint verification across routine rotation; `D28-FORK-4` post-trigger Path-2 confirmation timing & Path-1 sticky emancipation handover.
- **Published Corpus & Schema Integrity:** All `17` published schemas round-trip byte-for-byte from draft to RC and back; the `3` security shards contain `4,319` cases (`3,074` refusals, matching published floors); `19` sampled `d28-*` vectors, all `26`/`25` predicate-match/narrowing rows, `110` structural snapshot checks, both `conformance/traces-regtest/SHA256SUMS` entries, all `21` raw + `21` content artifact hashes, and all `11` per-suite digests matched (`vector tree SHA-256 = 9150a7098a674000438592edd021c9fee2f050b08a1664d159ccab60a0f48e73`).
