# SealLink `v1.0.0-draft.16` — deep end-to-end adversarial audit

| | |
|---|---|
| Base | `draft16-audit-unsigned` @ `5a33f315939b85a7c750747fd039f48c3cbe2cb9` (tree `98b54a18…`; byte-identical tree to the SSH-signed twin `7b52364` now at the remote branch tip, `main` and tag `v1.0.0-draft.16`) |
| Branch | `audit/draft16-deep-end2end` (all work under `audit-artifacts/deep-end2end/`; no existing file modified) |
| Runtime | CPython 3.9.6 + `jsonschema 4.25.1` (CI uses 3.12 + `jsonschema>=4.23`). Consensus differential: the draft.12 script `mainnet_auxpow_retarget.py` re-run at draft.16 against a local Namecoin Core `v28.0.0` mainnet node over read-only RPC (§2) |
| Baseline | `speclint --require-jsonschema` PASS (0 errors, 1516 live checks), `nc_rpc_adapter.py` self-test PASS, `run_traces_regtest.py --self-check` PASS, `build_bundle --check` PASS (`logs/baseline_*.log`) |
| Reproduce | `audit-artifacts/deep-end2end/run_all.sh <repo> <python-with-jsonschema>` (each PoC prints a `RESULT:` line; logs in `logs/`) |

Every finding below was reproduced by a script in this directory against the unmodified reference code
(`tools/seallink_verifier.py`, `tools/seallink_ref.py`, `tools/nc_rpc_adapter.py`) and, where possible, against shipped
vectors from `vectors/security-conformance.json`. Candidates that did not reproduce were dropped (see §3).

## 1. Findings (most severe first)

| ID | Sev | Lens | Title |
|---|---|---|---|
| H-1 | **HIGH** | Asymmetry | `recipient.mode="name"` (Q5) skips the universal origin/rebind/end gate for non-contract grants (same function serves `verify_session_open`) |
| M-1 | MEDIUM | Asymmetry | `verify_assent` / `verify_origin_and_status` write durable closures without the `FencedJournal` gate |
| M-2 | MEDIUM | Consensus / SPV parity | Tier-2 SPV page reports a live owner for a name that is already expired at the verified tip |
| M-3 | MEDIUM | Spec-Code Parity | `compute_quota_debit` diverges from the normative `registry/constraints.json` formulas (quota bypass) |
| M-4 | MEDIUM | Tooling/CI | "2067/2067 = 100% mutation" excludes the `logic` operator; CI never mutates the verifier |
| L-1 | LOW | Consensus / SPV parity | Tier-2 accepts any name outpoint as `registration` (never proven to be an `OP_NAME_FIRSTUPDATE`) |
| L-2 | LOW | Asymmetry | `verify_bearer_session` ignores the SPEC-02 §4 item 5 unified decision clock |
| L-3 | LOW | Spec-Code Parity | Reference Step 8 enforces a `WIRE_MEMBER` invariant that SPEC-01 §7 Step 8 does not list |
| L-4 | LOW | Crypto/Wire | `RpIdStr` / `is_valid_rp_id` accept IPv4 literals and all-numeric labels (carry-over of D15-M1) |

---

### H-1 — HIGH — Named recipients bypass the origin/rebind/end gate

**Lens:** Structural asymmetry (`origin_bundle` / `SUBJECT_ENDED` / effective-binding gate).

**Where**
- `tools/seallink_verifier.py:8799-8872` `_verify_named_recipient_auth`. It resolves the recipient name (`:8811-8817`) and calls `_verify_rebound_pin` **only** `if r_nrec.get("_voluntary_rebinds")` (`:8821-8826`), never with `enforce_origin_if_bound=True`. `_verify_rebound_pin` returns `None` immediately when there is no `0x13` and the flag is off (`:2531-2536`).
- Callers: `admit_and_reserve` Step 11 (`:9020-9026`) and `verify_session_open` (`:10397`).
- The sibling named paths all force the gate. `verify_set_entry` (`:2812-2821`), `verify_auth_challenge` (`:3044`), `verify_auth_upgrade` (`:3195`), `verify_owner_command` (`:3302`) and `verify_statement` (`:8570`) pass `enforce_origin_if_bound=True`. The root-grant issuer path (`:9368-9399`) detects `link.origin` / `registered_bindings` and requires `effective_binding == issuer pin`. `verify_assent` (`:5827`) gates contract parties.
- Spec: SPEC-03 named-mode auth (`spec/SPEC-03-identity-and-custody.md:166`) mandates "the universal origin/rebind/end gate (enforcing active `effective_binding`, `SUBJECT_ENDED`, …)". SPEC-06 §1 `recipient(mode="name")` (`spec/SPEC-06-grants-and-delegation.md:24`) omits it. SPEC-04 history-based origin detection (`spec/SPEC-04-origin-and-guardianship.md:60`, `:234`) makes such names permanently origin-bound.

**PoC:** `poc_named_recipient_origin_gate_bypass.py`. It builds a non-contract `mail/read` grant (`build_refusal_matrix._base_invocation_fixture`) whose recipient is `mode="name"` with a BIP-340 `sets.auth` entry. The verifier's own history scan marks the recipient origin-bound (`_historical_origin_id=abab…`), yet:

```
[1] baseline non-contract named-recipient invocation              : ('ADMIT', None)
[2] recipient registration origin-bound (registered_bindings)     : ('ADMIT', None)   <- gate never consulted
[3] recipient carries link.origin in owner-authored history       : ('ADMIT', None)   <- gate never consulted
[4] control: ROOT ISSUER registration origin-bound, same invocation: ('REFUSE', 'ORIGIN_UNVERIFIED')
[5] control: CONTRACT-bound named recipient origin-bound (d16-q5) : ('REFUSE', 'ORIGIN_UNVERIFIED')  (caught only via party assent)
RESULT: CONFIRMED
```

**Impact**
- `verify_origin_and_status` is never called for the recipient. A recipient whose origin binding was recovered away (`0x0c`), whose subject ENDED, or whose capacity is `ward` is therefore indistinguishable from a healthy one.
- Concrete abuse:
  1. Alice's `B_1` is `0x0c`-bound. Its owner key is stolen.
  2. Alice recovers her origin to `B_3` via `0x0c`. This is the only recourse, because she can no longer author a `0x0b` on `B_1`.
  3. The thief still holds `B_1` under the same `owner_policy`, so the grant's recipient `NamePin` still matches.
  4. The thief publishes a manifest whose `sets.auth` enrols his own key.
  5. He keeps exercising every non-contract grant pinned to recipient `B_1`, and opening bearer sessions under those grants (`verify_session_open` shares the function), until each grantor revokes manually.
- Q5's selling point, "key rotation without reissuing the grant", becomes "key theft without losing the grant".

**Fix (surgical)**
- In `_verify_named_recipient_auth`, call `self._verify_rebound_pin(r_nrec, rcpt_spec, r_ob, chain, journal, origin_bundles_by_oid=r_obs, enforce_origin_if_bound=True)` unconditionally, as `verify_statement` does. Decide whether `forbid_ward` applies.
- Add the universal gate sentence to SPEC-06 §1 `recipient(mode="name")`.
- Add vectors: non-contract named recipient that is origin-bound, recovered, or ended → `ORIGIN_UNVERIFIED` / `ORIGIN_BINDING_INVALID` / `SUBJECT_ENDED`.

---

### M-1 — MEDIUM — Unfenced journal writes in `verify_assent` and `verify_origin_and_status`

**Lens:** Asymmetry (`FencedJournal` continuity, fencing and `chain_scope` partitioning, B-09/G7-11).

**Where**
- `verify_origin_and_status` (`tools/seallink_verifier.py:3840`) calls bare `journal.record_closure(...)`:
  - `SUBJECT_ENDED` at `:4091`;
  - guardian-slot `SEAL_SPENT` at `:5346`;
  - and `CRED_ISSUER_CLOSED` via `verify_issuer_role_at_height` (`:2606`), which receives the same journal (for example from `:4087`).
- `verify_assent` (`:5678-5853`) hands the same journal down (`:5727`, `:5791`, `:5828`).
- Neither runs `_check_journal` (`:1357-1363` = `bind_chain` + `check_continuity`), which every other stateful entrypoint runs first (matrix column `journal/chain_scope` in `logs/symmetry_matrix.md`).
- SPEC-06 §6 (`spec/SPEC-06-grants-and-delegation.md:190-192`) requires all three behaviours this code skips:
  - item 1: a journal bound to one `(network, genesis)` MUST refuse cross-chain reuse (`CHAIN_MISMATCH` / `JOURNAL_LOST`);
  - item 2: a fenced `append` MUST refuse `JOURNAL_FENCED`;
  - item 3: the write order is "Check continuity -> validate -> write".

**PoC:** `poc_assent_origin_unfenced_journal_writes.py`, on shipped vectors `d10-a17-live-ward-assent-0x0b-compromised-refuse` and `d7-bnd-status-spend-depth-eq-2-subject-ended`:

```
[assent] … journal fenced (CAS token moved to 2)   : UNCAUGHT PermissionError(JOURNAL_FENCED) | closures written: []
          journal other partition (regtest)       : REFUSE CRED_ISSUER_CLOSED | closures written: ['CRED_ISSUER_CLOSED']
          journal lost (witness unreadable)       : REFUSE CRED_ISSUER_CLOSED | closures written: ['CRED_ISSUER_CLOSED']
[origin_status] … fenced                          : UNCAUGHT PermissionError(JOURNAL_FENCED)
                  other partition (regtest)       : REFUSE SUBJECT_ENDED | closures written: ['SUBJECT_ENDED']
                  lost (witness unreadable)       : REFUSE SUBJECT_ENDED | closures written: ['SUBJECT_ENDED']
[control] verify_invocation, same journals: JOURNAL_FENCED / CHAIN_MISMATCH / JOURNAL_LOST, writes: 0
```

**Impact**
- A fenced (superseded) writer crashes with an uncaught exception instead of refusing. This is a robustness/DoS hazard for any service that calls these entrypoints.
- A journal in `JOURNAL_LOST` state, which must not be mutated, accepts durable closures.
- The `(network, genesis)` partition introduced by B-09 is bypassed: a mainnet verifier writes closures into a regtest-bound journal.
- Closures are monotonic, so this cannot grant authority. It does break the fencing and partition invariants the journal exists to guarantee.

**Fix:** At the top of `verify_assent` and `verify_origin_and_status` (or inside `record_closure`), run `j_err = self._check_journal(journal)` and refuse with it. Route every closure write through `_append_journal_checked`.

---

### M-2 — MEDIUM — Tier-2 SPV page admits a name that is already expired at the verified tip

**Lens:** Bitcoin/Namecoin consensus fidelity and Tier-1↔Tier-2 parity.

**Where**
- `tools/seallink_verifier.py:7971-8252` `verify_tier2_name_history_page`. Expiry is checked only between consecutive updates (`:8118`). The only expiry-at-tip check is in the `next_cursor` + zero-update branch (`:8214-8222`). The success path returns `final_owner_policy` and `verified_tip_height` (`:8241-8252`) without comparing the tip to `last_update + name_expiry_blocks`.
- Tier-1 `resolve_name` refuses `NAME_EXPIRED` when `eval_h >= target_h + expiry` (`:2151-2155`).
- PROFILE-artifact-v1 §3 (`profiles/PROFILE-artifact-v1.md:44`) requires "unbroken registration-to-tip chain continuity" with Tier-1 parity.

**PoC:** `poc_tier2_expired_and_fake_registration.py` part (1). A synthetic regtest `OP_NAME_FIRSTUPDATE` at h=750010 (`name_expiry_blocks = 30`) is followed by real-PoW regtest headers:

```
tip=750039 (tip - last_update =  29): Tier-2 ADMIT … final_owner_policy=owner | Tier-1 resolve_name: ('ADMIT', None)
tip=750040 (tip - last_update =  30): Tier-2 ADMIT … final_owner_policy=owner | Tier-1 resolve_name: ('REFUSE', 'NAME_EXPIRED')
tip=750540 (tip - last_update = 530): Tier-2 ADMIT … final_owner_policy=owner | Tier-1 resolve_name: ('REFUSE', 'NAME_EXPIRED')
```

**Impact**
- Expiry is decidable from the page's own headers; no tail-completeness assumption (OQ-002) is needed.
- A Tier-2 Gatekeeper is told that a long-dead lineage is live, with its last owner as `final_owner_policy`. After expiry anyone may re-register the spelling. The stale `(name, registration)` keeps "proving" ownership indefinitely, and k ≥ 2 tail providers would only confirm that no further updates exist.

**Fix**
- After the update loop, let `last_h = prev_h_u` (or `cursor_height` when there are no updates). Refuse `TICKET_PROOF_INVALID` when `prev_h >= last_h + name_expiry`.
- Alternatively, return `expired: true` and make the profile require consumers to refuse it.
- Add `…-expired-at-tip-refuse` vectors at `expiry` and `expiry - 1`.

---

### M-3 — MEDIUM — `compute_quota_debit` diverges from the normative registry (quota bypass)

**Lens:** Spec↔Registry↔Code parity (`SL-ARCH-010`).

**Where**
- `tools/seallink_verifier.py:637-661`:
  - `:646` exempts `agent/session` `checkpoint`/`halt` for **every** count unit;
  - `:648` evaluates `max_output_bytes` before `size_bytes`.
- `registry/constraints.json:75` exempts only `unit == 'starts'`; `:81` evaluates `size_bytes` first.
- Both `admit_and_reserve` (`:9152-9155`) and `verify_bearer_session` (`:11075-11078`) apply it to **every** quota on the matched capability.

**PoC:** `poc_quota_agent_session_unit_bypass.py`.
- Part A evaluates the registry formula strings literally as the oracle: 8 count-unit mismatches (`calls`, `requests`, `operations`, `messages` × `checkpoint`, `halt`), plus the bytes-precedence mismatch.
- Part B is end-to-end. It takes `build_refusal_matrix._contract_fx()`, adds `{"kind":"seallink/count","unit":"calls","max":"1","window":"term"}` to the `agent/session` capability, re-anchors it, and sends three `checkpoint` invocations:

```
checkpoint #1: ADMIT | reserved on `calls`: [0]
checkpoint #2: ADMIT | reserved on `calls`: [0] | registry would reserve 1 (… QUOTA_EXCEEDED from #2)
checkpoint #3: ADMIT | reserved on `calls`: [0]
RESULT: CONFIRMED — 3/3 checkpoints admitted against a calls cap of 1
```

**Impact**
- Any grantor rate-limiting `agent/session` by `calls`/`requests`/`operations` gets unlimited checkpoint/halt traffic, which can mean costly state persistence on the station.
- Clean-room runners that follow the SSOT will disagree with the reference on `QUOTA_EXCEEDED`.
- The bytes-precedence inversion is latent today, because no registered action schema carries both `size_bytes` and `max_output_bytes`. It becomes live for any profile that does.

**Fix:** Change `:646` to `reserve = 0 if (action == "agent/session" and quota["unit"] == "starts" and arguments.get("op") in ("checkpoint", "halt")) else 1`. Reorder `:648` to `size_bytes`, `max_output_bytes`, `max_bytes`. Better still, generate `compute_quota_debit` (or a parity test) from the registry strings and add a `calls`-unit vector.

---

### M-4 — MEDIUM — Advertised 100% mutation score excludes `logic` and the verifier in CI

**Lens:** Tooling/CI blind spot.

**Where**
- `tools/mutation_audit.py:13` implements `logic` (`and`↔`or`), with 1723 verifier sites and 346 ref sites (`enumerate_sites`).
- The headline "`2067/2067` total, `0` survivors" (`README.md:5`, `CHANGELOG.md:7`) counts only `refusal-return`, `wrong-code` and `boundary`.
- `.github/workflows/ci.yml:45-65` runs only `--target ref --mode {refusal-return,wrong-code,boundary}`. The **verifier is never mutated in CI**, and `logic` is neither run in CI nor part of the advertised score.

**PoC:** `logic_mutation_sample.py` draws a deterministic sample of `logic` mutants in 20 security-critical verifier functions and runs them through the project's own harness (`mutation_audit._worker_run` → `speclint.py --require-jsonschema --fail-fast`). **29 of 76 sampled mutants survived (38%).** The harness counts its 4 timeouts as killed, so this figure is conservative. Full list in `logs/logic_mutation_sample.log` / `.json`.

Some survivors are redundant defence-in-depth checks that a later check catches (for example `:1743`, or the object-level `CHAIN_MISMATCH` re-checks at `:2979`, `:3270`, `:6896`, `:8897`). Others flip the function to fail-open with no vector noticing:

| Line | Function | Mutation | Effect |
|---|---|---|---|
| `:2037` | `_is_owner_authored_update` | `not isinstance(sh_bytes, list) or not sh_bytes` → `and` | An update whose name input carries **no** ECDSA signature (`sighash_bytes == []`) becomes owner-authored (`all([]) == True`) |
| `:877`, `:886` | `FencedJournal.check_continuity` | `and` → `or` | A writer whose CAS token moved stays "active"; a journal one entry ahead is accepted without the `prev_commitment == witness_commitment` link |
| `:2757` | `_verify_salted_set_entry_proof` | dormant `{"p": H}` SL-IDEN-003 test, `and` → `or` | Any dormant pin refuses every auth key. No vector admits an auth entry when dormant pins exist, so the H-09 feature is not pinned |
| `:2027` | `_is_owner_authored_update` | prev-input `txid` / `vout` mismatch, `or` → `and` | Only refused when both differ |
| `:8063` | `verify_tier2_name_history_page` | `and` → `or` | Mainnet retarget with a missing epoch-start ancestor is never exercised |
| `:8809`, `:8816`, `:8827`, `:8835` | `_verify_named_recipient_auth` | all sampled sites | All survive, matching H-1's missing coverage |

The semantic bugs H-1, M-1, M-2, M-3 and L-1 to L-4 all coexist with a green 1516-check suite and the 100%-killed operators. Mutation score on three syntactic operators is not evidence of semantic coverage.

**Fix:**
- Run `--target verifier` in CI.
- Add `logic` mode, and report its score separately instead of folding it into "100%".
- Add parity vectors derived from the registry (M-3) and Tier-1↔Tier-2 differential vectors (M-2, L-1).

---

### L-1 — LOW — Tier-2 `registration` is never proven to be an `OP_NAME_FIRSTUPDATE`

**Lens:** Consensus/SPV parity.

**Where**
- `tools/seallink_ref.py:3541-3549` accepts a prevout whose op is `NAME_FIRSTUPDATE` **or** `NAME_UPDATE` for an `OP_NAME_UPDATE`.
- `tools/seallink_verifier.py:8108-8111` and `:8128-8133` let `updates[0]` be a `NAME_UPDATE` that "spends `registration`".
- `profiles/PROFILE-artifact-v1.md:49` explicitly allows that branch without requiring the spent outpoint to be the `FIRSTUPDATE`.
- Tier-1 never produces such a registration: `nc_rpc_adapter.py:1036-1040` opens lineages only at `OP_NAME_FIRSTUPDATE`, and `:1175` sets `registration = updates[0]`.
- `resolve_name` itself never asserts `updates[0].op == "NAME_FIRSTUPDATE"` (`:2128-2130`); it trusts the adapter.

**PoC:** `poc_tier2_expired_and_fake_registration.py` part (2). With `registration :=` the outpoint of an `OP_NAME_UPDATE`, the Tier-2 page returns `ADMIT`. The Tier-1 adapter-shaped ChainView returns `REFUSE NAME_HISTORY_UNAVAILABLE`.

**Impact:**
- Tier-2 mints identities `(name, X)` for any mid-history outpoint `X`. This is identity aliasing that Tier-1 can never resolve.
- It only bites when a Gatekeeper is induced to pin such an `X`, for example from a notary's self-description.

**Fix:** When `updates[0]` is an `OP_NAME_UPDATE` and no cursor is present, require `prevout_tx.vout[registration.vout]` to be an `OP_NAME_FIRSTUPDATE` for `name`. Add `updates[0].op == "NAME_FIRSTUPDATE"` to `resolve_name` as defence in depth.

---

### L-2 — LOW — `verify_bearer_session` evaluates clocks at the opening bracket, not the unified decision clock

**Lens:** Asymmetry (`rebracket_tip`, `not_after_unix`).

**Where**
- `tools/seallink_verifier.py:10900` checks `session.exp` against `chain.now`.
- `:10514`, `:10617` and `:10660` check contract/grant/parent `not_after_unix` against `chain.now`.
- `:11052` and `:11072` compute buckets and watermarks from `chain.now`.
- By contrast, `admit_and_reserve` uses `decision_now = rebracket_tip.now` (`:9097-9103`, the H-04 fix).
- SPEC-02 §4 item 5 (`spec/SPEC-02-ledger-and-names.md:173-175`) mandates one unified decision clock before **executing** any effect.

**PoC:** `poc_bearer_session_decision_clock.py`, on shipped vector `d16-bnd-session-grant-not-after-unix-exact-eq-refuse`:
- A bearer use with `rebracket_tip.now = not_after_unix + {0, 1, 600}` (bracket valid) returns `ADMIT` each time.
- Control vector `d16-h04-rebracket-tip-now-reaches-not-after-unix-refuse` returns `GRANT_WINDOW_CLOSED`.

**Impact:** Unsigned bearer requests execute after `not_after_unix` and session `exp` by up to the bracket span. That span is bounded by the tip-age cutoff (≤ 3600 s for risk class 1).

**Fix:** Derive `decision_now` exactly as in `admit_and_reserve` and use it in `verify_bearer_session`, `_validate_session_backing_grant` and `verify_session_open`.

---

### L-3 — LOW — Reference Step 8 enforces an invariant SPEC-01 does not list

**Lens:** Spec↔Code parity (clean-room portability, Q3).

**Where:** `tools/seallink_verifier.py:1503-1508` refuses `WIRE_MEMBER` for `seallink-journal-entry/1` `settlement` with `outcome = "uncertain"` and any `released != "0"`. `FencedJournal.append` repeats the rule at `:981-984`. SPEC-01 §7 Step 8 (`spec/SPEC-01-wire-and-crypto.md:207-213`) enumerates exactly four invariants, and `JournalEntry` in `schemas/invocation.schema.json` does not express this one.

**PoC:** `poc_step8_unlisted_invariant.py`. The object passes the Draft 2020-12 schema, yet the reference refuses `WIRE_MEMBER`.

**Fix:** Either list the rule in SPEC-01 Step 8 (and `RUNNERS.md`) or encode it in the schema (`if/then` on `outcome`).

---

### L-4 — LOW — IPv4 literals accepted as WebAuthn RP IDs

**Lens:** Crypto/Wire (`webauthn-fido2`).

**Where:**
- `tools/seallink_ref.py:711` `RP_ID_RE`;
- `schemas/common.schema.json:81` `RpIdStr` (described as "Strict RFC-1035 … multi-label");
- `tools/seallink_ref.py:1275` `_fido2_origin_matches_rp_id`.

**PoC:** `poc_rpid_ip_literal.py`. `1.2.3.4`, `127.0.0.1`, `10.0.0.1`, `999.999.999.999` and `0.0` all pass schema, `is_valid_rp_id`, and origin `https://<ip>` (5/5).

**Impact:** Browsers never produce IP-address RP IDs, so such entries can only come from non-browser CTAP paths; RFC 1035/3696 forbid all-numeric TLDs. This is the residue of D15-M1 (`/`, `_` and `a..b` were fixed).

**Fix:** Require the last label to contain a letter, or reject dotted-quad forms in both regexes.

---

## 2. Symmetry / coverage table

The automated matrix (`symmetry_matrix.py`, output `logs/symmetry_matrix.md`) computes, for 25 entrypoints, whether each cross-cutting guard is in the body (D), reachable transitively (T), or absent (.). Every asymmetric cell was then checked by hand. "VERIFIED — NO EXPLOIT FOUND" means the area was read line by line against the spec or consensus source, and probed by script where a log is cited; no exploit was found.

| Lens | Area / entrypoints | Result |
|---|---|---|
| 1 | `CHAIN_MISMATCH` / `binding_profile` on all 25 entrypoints | VERIFIED — NO EXPLOIT FOUND |
| 1 | `_check_journal` fencing: all stateful entrypoints except `verify_assent` and `verify_origin_and_status` | **M-1** |
| 1 | Origin/rebind/end gate: 16 `_verify_rebound_pin` call sites tabulated (5 force `enforce_origin_if_bound`, root issuer has its own gate, assent gates parties) | **H-1** (named recipient) |
| 1 | `operator_min_depth` via `evaluate_seal` `max(required_depth, operator_min_depth)` | VERIFIED — NO EXPLOIT FOUND |
| 1 | `not_after_unix` + `rebracket_tip`: `admit_and_reserve` vs bearer/session | **L-2** |
| 1 | `expected_rp_id` / `allowed_fido2_origins` / Step 9a gate (`_verify_salted_set_entry_proof`, auth challenge/upgrade, named recipient) | VERIFIED — NO EXPLOIT FOUND |
| 1 | SL-IDEN-003 incl. dormant `{"p": H}`: `verify_set_entry` ≡ `_verify_salted_set_entry_proof` (both check owner/link/nostr/role_policies and the 1-of-1 hash pin) | VERIFIED — NO EXPLOIT FOUND |
| 1 | `verify_verdict` with no chain observation and a mempool `0x03` anchor | By design: SPEC-05 §3 makes the frame evidence-only and closure follows the seal spend |
| 1 | `critical_forward_only` `0x15..0x1f`: `resolve_name` (live/historical) and Tier-2 (always refuse) | VERIFIED — NO EXPLOIT FOUND (handled numerically; matrix column is a token artifact) |
| 2 | `parse_bip66_der_sig` vs Core `IsValidSignatureEncoding`; high-S accepted; r,s ≥ n → invalid | VERIFIED — NO EXPLOIT FOUND |
| 2 | `compute_bip143_sighash` vs `SignatureHash` v0 (ACP/NONE/SINGLE, SINGLE out-of-range = 0) | VERIFIED — NO EXPLOIT FOUND |
| 2 | `parse_raw_tx` marker/flag, superfluous witness, canonical CompactSize, txid/wtxid | VERIFIED — NO EXPLOIT FOUND |
| 2 | `verify_btc_merkle_branch` CVE-2012-2459 odd-position guard (no false rejects); 64-byte-tx guards; witness commitment and coinbase depth binding | VERIFIED — NO EXPLOIT FOUND |
| 2 | `verify_namecoin_auxpow` vs `CAuxPow::check` + `CheckAuxPowProofOfWork`; `compute_namecoin_next_bits` / compact encoding | VERIFIED — NO EXPLOIT FOUND. The draft.12 mainnet differential, re-run at draft.16 against a live local nc28.0 mainnet node (read-only RPC), gave 423 retarget boundaries with 0 mismatches (412 mismatches if Bitcoin's `H-2016` ancestor is used) and 129 real AuxPoW blocks all OK (`consensus_mainnet_auxpow_retarget_differential.py`, `logs/consensus_mainnet_auxpow_retarget_differential.log`). Testnet code paths are dead because there is no testnet binding profile. |
| 2 | `parse_name_output` vs `CNameScript`: a strict subset, so where it accepts, it agrees with consensus (non-minimal pushes and extra DROP/NOP are rejected fail-closed) | VERIFIED — NO EXPLOIT FOUND |
| 2 | BIP-68 `_is_0x0e_guardian_csv_branch` (disable/type flags, `0xFFFF` mask, witness shape), `encode_script_int` | VERIFIED — NO EXPLOIT FOUND |
| 2 | Adapter `_extract_sighash_bytes` / `firstupdate_self_funded` / lineage opening (fail-safe heuristics) | VERIFIED — NO EXPLOIT FOUND |
| 2 | Tier-2 page: header chain/PoW/MTP/+2h/retarget/chainwork | VERIFIED; **M-2** (expiry at tip), **L-1** (registration) |
| 3 | `0x14` Mode 4 `peaks[]` length-bound to `popcount(k-2)` (no framing); SMT canonical `sib != D[h-1]`; RFC 9162 inclusion | VERIFIED — NO EXPLOIT FOUND |
| 3 | `0x14` Modes 2/3 queued-rotation windows, absent slot, genesis `seq == 1` | VERIFIED — NO EXPLOIT FOUND by review. Of the prior framing PoCs, those that still run (d12 bogus `rec_b_inclusion`, d13 3d-adjacent, d13 queued-rotation a/b/c) refuse with 0 closures. The d11/d12 rotation PoCs now stop at `WIRE_MEMBER` (schema drift) and are not evidence. |
| 3 | `commit_result` 1-to-1 reconciliation, uncertain→terminal, idempotency; R8.5/R8.6 arithmetic | VERIFIED — NO EXPLOIT FOUND |
| 3 | Quota reservation (`compute_quota_debit`) | **M-3** |
| 4 | Wire pipeline order 7 → 7b → 8 → 9a → 9b.1-6 | VERIFIED; **L-3** (extra Step 8 rule) |
| 4 | FIDO2 `rp_id` grammar | **L-4** |
| 5 | Closure causes vs `refusal-codes.json`; `build_site.py` link sanitizer (escape-then-link, scheme normalization) | VERIFIED — NO EXPLOIT FOUND |
| 5 | `mutation_audit.py` / CI scope | **M-4** |
| 6 | Pre-freeze items | See §4 |

## 3. Candidates investigated and dropped (zero false positives)

- *Named recipient on a contract-bound grant.* Refused `ORIGIN_UNVERIFIED` through party assent. Only the non-contract path is H-1.
- *Mempool role-rotation divergence* (`poc_d12_mempool_rotation_divergence.py`). Still reproduces; documented as intended (`SL-IDEN-004`, D13-L9).
- *Auth re-registration takeover* (D13). `verify_auth_challenge` now returns `registration` in `details`, so services can bind it.
- *Mode 4 `peaks[]` substitution framing.* Blocked by `len(peaks) == popcount` in both RFC 9162 helpers.
- *Template capabilities wider than root.* By design: templates are issuer-signed, and SPEC-06 only requires `pool <= root_cap`.
- *`verify_verdict` mempool anchor.* By design (SPEC-05 §3).
- *Prior draft.10–15 PoCs* (53 scripts re-run, `logs/regression_prior_pocs_draft10-15.log`).
  - 27 still exercise draft.16 and show their findings fixed or documented.
  - 21 no longer run (API changes or missing helpers), and 5 stop at `WIRE_MEMBER` because the schemas changed.
  - Those 26 give no evidence either way and were not counted as passes.

## 4. Pre-freeze (v1.0.0-rc1) architecture notes

1. **Origin gate as a single choke point.** H-1 belongs to a class of origin-gate asymmetries that earlier drafts fixed piecemeal (the `_verify_rebound_pin` docstring cites H1, H-1a and D14-B06). Make `_verify_rebound_pin(..., enforce_origin_if_bound=True)` the only way to accept a resolved name pin. Then state one normative rule in SPEC-04 covering *every* NamePin acceptance: issuer, recipient, party, provider, operator, executor.
2. **Journal mutation API.** M-1 exists because `record_closure` is callable without the gate. Make the gate structural: a capability object returned by `_check_journal`, or a check inside `append`.
3. **Registry formulas as executable SSOT.** M-3 shows prose/registry/code drift on a quota formula, which is exactly what `SL-ARCH-010` lint claims to prevent. Either execute the registry formulas or vector them per unit.
4. **Tier-2 page semantics.** Before the wire freezes, decide whether a page proves "live at `verified_tip_height`" or only "history prefix". If live, M-2 needs a normative expiry rule and L-1 needs a `registration` provenance rule. Both are verifier rules; they need no new wire fields.

## 5. Executive verdict

**Not ready for `v1.0.0-rc1`.**
- Lenses 2 and 3 are in good shape: Bitcoin/Namecoin consensus primitives and the `0x14` machinery.
- One HIGH asymmetry defeats `0x0c` recovery and `SUBJECT_ENDED` for the new Q5 named-recipient mode on non-contract grants (H-1).
- Two stateful entrypoints write the fenced journal unguarded (M-1).
- The Tier-2 SPV page reports expired names as live (M-2).
- The quota engine contradicts its own normative registry (M-3).
- CI's "100% mutation" bar does not cover the verifier or boolean logic, and 38% of sampled logic mutants in security-critical functions survive the suite (M-4).

The H-1, M-1, M-2 and M-3 code fixes are local, a few lines each, and need no wire-format change. H-1 also needs one SPEC-06 sentence.

Recommended order:
1. H-1 and M-1 fixes plus vectors.
2. M-2, M-3 and L-1 parity vectors.
3. Wire the verifier and the `logic` operator into CI.
4. Re-run the dual-impl gate before cutting rc1.
