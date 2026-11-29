# SealLink `v1.0.0-draft.16` — spec4-ledger audit

**Domain:** Ledger Binding, Namecoin Core `nc28.0` consensus, Tier-2 SPV, multi-chain isolation, `FencedJournal`
partitioning, `ColdNamecoinObserver`, regtest evidence, exploratory draft profiles.
**Base:** `draft16-audit-unsigned` @ `5a33f315939b85a7c750747fd039f48c3cbe2cb9` (the remote branch head `7b52364` is the signed twin of that commit: same parent, identical tree `98b54a18`)
**Branch:** `audit/draft16-spec4-ledger-claude` — the name `audit/draft16-spec4-ledger` was already taken on the remote by another auditor's commit (`459c81f`), which was not read while this audit was written.

**Rule of evidence.** Every finding below is reproduced by a runnable script in this directory that imports the
unmodified code under audit; a finding without a passing script was dropped. No existing repository file was changed.
Line numbers refer to the base commit. Namecoin Core `nc28.0` was compared from its source text
(`src/validation.cpp`, `src/auxpow.cpp`, `src/pow.cpp`, `src/kernel/chainparams.cpp`, `src/primitives/pureheader.h`,
`src/script/names.cpp`, `src/names/*`).

## 0. How to reproduce

```bash
python3 -m venv .temp/venv && .temp/venv/bin/pip install 'jsonschema>=4.23'
PYTHONDONTWRITEBYTECODE=1 .temp/venv/bin/python -B audit-artifacts/spec4-ledger/run_all.py
```

`run_all.py` runs every `poc_*.py` (exit `0` == the issue reproduced; last line `[CONFIRMED] …`) and
`verify_consensus_parity.py` (exit `0` == no divergence), one row per script. The outputs recorded during the audit are
the `*.out.txt` files next to the scripts (absolute paths replaced by `<repo>`). Python 3.12; no network; no `namecoind`.
`spv_kit.py` and `adapter_poc_kit.py` are shared builders (real BIP-143-signed name transactions, PoW-valid regtest
header chains, mock RPC node) used by the PoCs.

## Summary

**0 BLOCKER · 3 HIGH · 12 MEDIUM · 9 LOW** (the draft-profile table `DRF-2` counts as one MEDIUM and one LOW entry; it holds 3 MEDIUM and 13 LOW rows).

| ID | Severity | Finding | PoC |
| --- | --- | --- | --- |
| T2-1 | HIGH | Tier-2 continuation cursor is never bound to the previous page: updates skipped, cross-registration update injected | `poc_tier2_cursor_handoff_skips_updates.py` |
| OBS-7 | HIGH | `max_spend_hops = 16` silently truncates the spend walk; hop-17 output reported unspent, superseded binding ADMITted | `poc_adapter_spend_hop_truncation_false_admit.py` |
| OBS-1 | HIGH | Stale mempool snapshot: honest single-use spend becomes `absent_from_utxo` and a permanent `SEAL_SPENT` closure | `poc_adapter_single_use_mempool_race.py` |
| T2-2 | MEDIUM | Tier-2 pages ADMIT an expired lineage at a tip past `NAME_EXPIRED` | `poc_tier2_expired_name_admitted_at_tip.py` |
| T2-3 | MEDIUM | `minimum_chainwork` is per page, not cumulative: genesis anchor unsatisfiable or cheap to forge | `poc_tier2_min_chainwork_not_cumulative.py` |
| ISO-1 | MEDIUM | `evaluate_seal` / `resolve_name` / `verify_issuer_role_at_height` / `verify_verdict` do not fail closed on an unregistered network or foreign-chain `ChainView` | `poc_multichain_isolation_gaps.py` |
| ISO-2 | MEDIUM | `FencedJournal` loses its `(network, genesis)` partition on replay; closure writers bypass it | `poc_multichain_isolation_gaps.py` |
| OBS-2 | MEDIUM | Chained mempool `OP_NAME_UPDATE`s: a revocation behind a pending update is invisible | `poc_adapter_mempool_chain_blind.py` |
| OBS-3 | MEDIUM | Hint budget does not bound RPC work: one hint forces a block scan to the tip | `poc_adapter_hint_dos.py` |
| EVD-1 | MEDIUM | Trace 08 "live `0x0B` credential break" is not a break, never verified, not recorded | `poc_regtest_0x0b_break_noop.py` |
| EVD-2 | MEDIUM | Verdicts counted as live `nc28.0` evidence have no node input or a hand-edited `ChainView` | `poc_regtest_synthetic_verdicts_counted_live.py` |
| EVD-3 | MEDIUM | No CI gate binds the recorded evidence; forged, stale or deleted evidence passes | `poc_regtest_evidence_ungated.py` |
| EVD-4 | MEDIUM | The recorded run was not produced with the shipped `tools/seallink_ref.py` | `poc_regtest_stale_artifact_sha256.py` |
| DRF-1 | MEDIUM | SSO Mode A2 refused by the Core reference; Core prose and code disagree on `expected_rp_id` | `poc_drafts_profile_contradictions.py` |
| DRF-2 | MEDIUM / LOW | 16 remaining draft-vs-Core contradictions (3 MEDIUM, 13 LOW) | `poc_drafts_profile_contradictions.py` |
| ISO-3 | LOW | Undocumented `ChainView.name_expiry_blocks` overrides the profile's `D` | `poc_chainview_name_expiry_override.py` |
| ISO-4 | LOW | Guards keyed on the literal `"main"` instead of `not profile.is_regtest` | `poc_network_literal_guards.py` |
| PAR-1 | LOW | Tier-1 drops owner-authored `0x0b` / `0x13` on `updates[0]`; Tier-2 honours them | `poc_tier_parity_firstupdate_slnk.py` |
| OBS-4 | LOW | Orphaned-block transaction reported confirmed after a reorg inside `pre_effect_recheck` | `poc_adapter_recheck_stale_cache.py` |
| OBS-5 | LOW | Default hint budget below one schema-valid delegation range; raw exceptions | `poc_adapter_budget_vs_schema.py` |
| OBS-6 | LOW | Unknown presenter `recent_block` makes a healthy node look unreachable | `poc_adapter_unknown_recent_block_unhealthy.py` |
| EVD-5 | LOW | "Live CSV 65535" never executes `OP_CHECKSEQUENCEVERIFY`; `h + 127` reason unrecorded | `poc_regtest_csv65535_branch_not_executed.py` |
| EVD-6 | LOW | README credits the adapter with SPV extraction it lacks; regtest ADMITs do not evidence checkpoint / chainwork | `poc_regtest_spv_fixture_scope.py` |
| DRF-3 | LOW | No tool validates `profiles/drafts/` | `poc_drafts_profile_contradictions.py` |

No finding breaks the Namecoin consensus arithmetic of the reference (section 2). The three HIGH items are a missing cross-page binding in the Tier-2 verifier and two fail-open paths in the reference RPC observer.

---

## 1. Findings

IDs are grouped by area: `T2` Tier-2 SPV, `ISO` multi-chain isolation / journal, `OBS` RPC observer and clock guards,
`EVD` regtest evidence, `DRF` draft profiles, `PAR` Tier-1/Tier-2 parity.

### T2-1 · HIGH · Tier-2 continuation cursor is never bound to the previous page — updates can be skipped or injected from another registration

**Where**
- `tools/seallink_verifier.py:7971-7980` — `verify_tier2_name_history_page(page_obj, expected_owner_policy, *, trusted_checkpoint, current_time, minimum_chainwork, allow_unresolved_voluntary_rebind)`: no parameter for the cursor the verifier already holds.
- `tools/seallink_verifier.py:8102-8107` — `expected_prev = (pp["cursor_txid"], pp["cursor_vout"])`, `prev_h_u = pp["cursor_height"]`: all three taken from the presenter's page.
- `tools/seallink_verifier.py:8213-8225` — with `updates == []`, `next_cursor` is compared only with the page's own (unverified) cursor.
- `tools/seallink_verifier.py:8245-8251` — `details` returns `next_header_checkpoint` but no verified cursor, so a caller has nothing trusted to carry forward.
- `conformance/traces-regtest/run_traces_regtest.py:3852-3858` — the reference two-page flow hands over only `next_header_checkpoint`.
- `vectors/RUNNERS.md:158` — the `tier2_name_history` runner contract has no cursor input; `vectors/security-conformance.json` has no negative case for a cursor that differs from the preceding page (`d12-b4-tier2-cursor-pagination-admit` verifies a continuation page with no predecessor at all).
- `profiles/PROFILE-artifact-v1.md:48-51` — claims "cursor continuity" and "proving zero skipped updates, zero injected cross-registration updates, and zero hidden `0x0b` breaks", but states no rule that `cursor_*` MUST equal the verified end state of the previous page. Line 50 additionally says policy verification starts "from `cursor_owner_policy` (when provided, else `expected_owner_policy`)" — a presenter field — whereas the code (8103-8104) requires it to equal `expected_owner_policy`.

**Failure.** In-page continuity is enforced, cross-page continuity is not. A presenter who serves page 1 = `[FIRSTUPDATE, U1]` and a "page 2" whose cursor points at `U3` gets ADMIT on both pages; `U2` (an owner-authored `SLNK 0x0b` break in the PoC) and `U3` never reach the verifier. Worse, the cursor may point into a *different registration* of the same spelling: after the pinned lineage `R1` expires, an attacker re-registers the name (`R2`), writes a value carrying their own `link.grant` key, and transfers the output to the victim's script; when the victim's wallet renews the output it holds, that renewal is a victim-signed `SIGHASH_ALL` self-update of `R2`, and a forged continuation page reports it as `owner_authored = true` history of `R1`. A header-only continuation page is ADMITted with a cursor that does not exist on chain at all. Mid-history omission and cross-registration injection are not covered by the documented Tier-2 "tail completeness" carve-out (`PROFILE-artifact-v1.md:79`).

**PoC** `poc_tier2_cursor_handoff_skips_updates.py` — real BIP-143-signed `0x7100` name transactions in a PoW-valid regtest header chain; controls: honest single page ADMIT with `0x0b` visible, single page that skips refused, honest page 2 ADMIT; attacks: skip `U2`/`U3`, cross-registration injection (`owner_authored=True`, attacker `link.grant`), non-existent cursor.

**Minimal fix**
1. Add `expected_cursor: {txid, vout, height} | None` to `verify_tier2_name_history_page`; refuse `TICKET_PROOF_INVALID` when the page carries `cursor_*` and `expected_cursor` is `None` or differs, and when `expected_cursor` is given but the page has none.
2. Return the verified cursor in `details` (`next_cursor = {txid, vout, height, owner_policy}` derived from `expected_prev`, `prev_h_u`, `final_owner_pol` — never copied from the wire).
3. `PROFILE-artifact-v1.md §3`: state that `cursor_*` MUST equal the verifier's own carried cursor, and replace "starting policy verification from `cursor_owner_policy`" with "`cursor_owner_policy`, when present, MUST compile to the verifier's carried owner policy".
4. Add the handoff to `vectors/RUNNERS.md` and add negative vectors (cursor ahead of `next_cursor`; cursor in another registration; cursor on a first page).

### T2-2 · MEDIUM · Tier-2 pages ADMIT an expired lineage and report its owner at a tip past `NAME_EXPIRED`

**Where** `tools/seallink_verifier.py:8204-8239`. The only comparison of the verified header tip with the last name operation is `prev_h >= prev_h_u + name_expiry` at line 8217, reachable only when `updates == []` **and** `next_cursor` is present. A terminal page with updates (8227-8239), a `has_more` page with updates (8207-8212) and a terminal empty continuation page (no branch) return ADMIT. Tier-1 enforces the rule at `tools/seallink_verifier.py:2154` (`NAME_EXPIRED`), per `spec/SPEC-02-ledger-and-names.md:49`.

**Failure.** With `D = name_expiry_blocks`, a page whose last update is at height `h` and whose headers run to `h + D + 10` is ADMITted with `final_owner_policy = P` and `verified_tip_height = h + D + 10`. The lineage is dead at that tip under Namecoin consensus and may already belong to somebody else under a new registration; expiry is also the passive revocation path for an abandoned name. Combined with T2-1 the single guarded shape is bypassed as well, because `cursor_height` is presenter-chosen.

**PoC** `poc_tier2_expired_name_admitted_at_tip.py` (controls: live tip ADMIT; the bridging shape refuses at exactly `h + D`).

**Minimal fix.** After the update loop, for every page shape: `if prev_h_u is not None and prev_h >= prev_h_u + name_expiry: REFUSE TICKET_PROOF_INVALID` (or surface `NAME_EXPIRED`), and state the rule once in `PROFILE-artifact-v1.md §3` instead of only for bridging pages.

### T2-3 · MEDIUM · `minimum_chainwork` is a per-page threshold, not cumulative — the genesis anchor is either unsatisfiable or cheap to forge

**Where**
- `tools/seallink_verifier.py:8016, 8070` — `total_chainwork` sums the headers of the current page only.
- `tools/seallink_verifier.py:8076` — compared with `minimum_chainwork` only when `trusted_checkpoint is None`.
- `tools/seallink_verifier.py:8080-8086` and `schemas/profile-artifact.schema.json:27-45` — `next_header_checkpoint` / `TrustedHeaderCheckpoint` carry no chainwork; `schemas/profile-artifact.schema.json:116` caps a page at 5000 headers.
- `profiles/PROFILE-artifact-v1.md:46` — "Never waive `trusted_checkpoint` at `height == 0` without verifying cumulative chainwork `>= minimum_chainwork`, preventing low-difficulty ASIC chain forgeries from genesis."

**Failure.** The threshold constrains at most the first 5000 headers after genesis; each later page is verified under the self-derived checkpoint of the previous page with no work requirement (the PoC passes `minimum_chainwork = 2**200` on the continuation and gets ADMIT). The largest chainwork any consensus-valid 5000-header page from the Namecoin genesis can carry is `2**55.6` (difficulty 512 at genesis, at most ×4 at heights 2016 and 4032), while `nc28.0` pins `nMinimumChainWork ≈ 2**94`. So an operator threshold that reflects the real chain can never ADMIT, and any threshold that can ADMIT is met with ≤ `5.6e16` hashes (minutes on one SHA-256d ASIC); the verifier also places no lower bound on the height at which a SegWit name transaction may appear, so the forged chain does not need to be long. The `trusted_checkpoint` mode is unaffected.

**PoC** `poc_tier2_min_chainwork_not_cumulative.py` (executed against the repository's mainnet genesis vector; the page-1 bound is computed with the reference retarget code). *Limit:* a complete forged mainnet page (~`2**41` hashes per header) was not mined.

**Minimal fix.** Either remove the `height == 0 + minimum_chainwork` mode and require `trusted_checkpoint` on every non-regtest network, or make the work cumulative: add `chainwork` to `TrustedHeaderCheckpoint` / `details["next_header_checkpoint"]`, accumulate across pages, and refuse any page that proves `updates[]` while cumulative work `< minimum_chainwork`.

### ISO-1 · MEDIUM · Four public entrypoints do not fail closed on an unregistered network or a foreign-chain `ChainView`

**Where**
- `tools/seallink_verifier.py:1306-1309` — `Tier1Verifier.__init__` accepts an unregistered `pinned_network` (`binding_profile = None`) without error.
- `tools/seallink_verifier.py:1746` — the `(binding_profile, network, genesis)` guard exists only inside `check_chain_observation`.
- Entry points that take a `ChainView` and never reach that guard: `evaluate_seal` (1918), `evaluate_single_use_seal` (1958), `resolve_name` (2097), `verify_issuer_role_at_height` (2554), `verify_verdict` (8254; the `0x03` anchor is read at 8288 with `require_confirmed=False`).
- `tools/seallink_verifier.py:1213-1217` and `1352-1355` — for an unknown network the name-expiry constant silently becomes Namecoin mainnet's `36000`; `tools/seallink_verifier.py:3734` does the same with `35000`.
- Normative text: `spec/SPEC-02-ledger-and-names.md:36` ("A verifier initialized with or receiving an unregistered `<chain-slug>:<net>` … MUST fail closed with `CHAIN_MISMATCH`"), `:37` and `:58`.

**Failure.** Run through the repository's own vector executor, `evaluate_seal`, `resolve_name` and `verify_issuer_role_at_height` return ADMIT (a) on a verifier pinned to the unregistered `nmc:main` and (b) for a `ChainView` whose `genesis` is another chain; `verify_verdict` accepts a `0x03` anchor read from a `ChainView` labelled `regtest` with a foreign genesis. `check_chain_observation` (control) refuses both with `CHAIN_MISMATCH`. These methods are exercised directly as conformance runners (`seal`, `name_resolve`, `issuer_role`, `verdict` in `vectors/RUNNERS.md`), so an independent implementation built to that contract inherits the gap.

**PoC** `poc_multichain_isolation_gaps.py` (part 1).

**Minimal fix.** One helper — `if self.binding_profile is None or chain.network != self.pinned_network or chain.genesis != self.pinned_genesis: return "CHAIN_MISMATCH"` — called first in every public method that accepts a `ChainView`; raise in `__init__` for an unregistered `pinned_network`; delete the `36000` / `35000` fallbacks.

### ISO-2 · MEDIUM · `FencedJournal` loses its `(network, genesis)` partition on replay and is bypassed by closure-writing entrypoints

**Where**
- `tools/seallink_verifier.py:683-686, 720-726` — `chain_scope` is optional and in-memory; `bind_chain` binds on first use.
- `tools/seallink_verifier.py:794-868` — `replay_persisted_entries` (the restart path) has no `chain_scope` parameter (`j = cls(journal_id, write_token=write_token)` at 819); `tools/seallink_ref.py:161-165` — the hash chain is initialised from `journal_id` alone, so the persisted journal does not commit to its partition.
- Methods that read or write journal state without `_check_journal`: `evaluate_seal` (1944), `evaluate_single_use_seal` (1996), `verify_issuer_role_at_height` (2554), `resolve_manifest` (2871), `verify_origin_and_status` (3840), `verify_ward_approvals` (5514), and through them `verify_assent` / `verify_contract_assents`.
- Normative text: `spec/SPEC-06-grants-and-delegation.md:190` ("`journal_id` bound strictly to ONE `(network, genesis)` partition (a journal initialized for one ledger MUST refuse cross-chain reuse with `CHAIN_MISMATCH` / `JOURNAL_LOST`)"), `spec/SPEC-02-ledger-and-names.md:37`.

**Failure.** While `chain_scope` is set explicitly the partition works (control). After the documented restart path the journal written for `main` comes back unbound: a verifier pinned to `regtest` passes `_check_journal` through the public `verify_bearer_session`, re-binds the journal to `regtest` while it still holds `main`'s nonces and receipts, and the rightful `main` verifier is then refused `CHAIN_MISMATCH` on a step the vector expects to ADMIT. Independently, `evaluate_seal(journal=…)` called by a regtest verifier writes a permanent `SEAL_SPENT` closure into a journal explicitly scoped to `main`. Closure keys are txid/hash-derived, so no practical cross-chain key collision was found; the issue is that the mandated refusal is absent exactly on the restart path and on the closure writers.

**PoC** `poc_multichain_isolation_gaps.py` (parts 2a–2c, built on the repository's `restart_recovery` vector).

**Minimal fix.** Make `chain_scope` mandatory in `FencedJournal.__init__`, `from_dict` and `replay_persisted_entries`; bind it into the chain (`journal_commit_init(journal_id, network, genesis)` or a mandatory first `genesis` entry) so a replayed journal self-identifies; call `_check_journal` in every method that receives a `journal`.

### ISO-3 · LOW · An undocumented `ChainView` member overrides the profile's consensus constant `D`

**Where** `tools/seallink_verifier.py:1213-1217` (`ChainView.name_expiry_blocks`) and `1352-1355` (`Tier1Verifier._name_expiry_blocks`): `if "name_expiry_blocks" in chain.raw: return int(...)`. The member is absent from `spec/SPEC-02-ledger-and-names.md:52-66`, rejected by the closed `conformance/schemas/chainview.schema.json`, emitted by no adapter and used by no vector; the verifier never validates a `ChainView` against that schema.

**Failure.** One extra JSON member in the snapshot keeps an expired mainnet name live (`NAME_EXPIRED` → ADMIT) or kills a live one, although `SPEC-02 §1.2` makes `D` a property of the registered `LedgerBindingProfile` and `§2.2` says verifier-owned limits are "never overridden by untrusted snapshot fields". Requires influence over the snapshot, hence LOW.

**PoC** `poc_chainview_name_expiry_override.py`. **Fix:** delete both overrides and read `D` from `self.binding_profile` only.

### ISO-4 · LOW · Guards keyed on the literal `"main"` instead of `not profile.is_regtest`

**Where**
- `tools/nc_rpc_adapter.py:358` — `if network == "main" and clock_mode != "operational": raise`; any other non-regtest identifier may run the observer on the deterministic test clock (the reference verifier still refuses such a view at `seallink_verifier.py:1798`).
- `tools/seallink_ref.py:3733-3737, 3752-3763, 3771-3773` — header version thresholds, `nLegacyBlocksBefore` and `nAuxpowStartHeight` apply only for the literal `"main"`; `tools/seallink_verifier.py:8042, 8045` pass `network=pp["network"]`, while the retarget code at 8058-8066 is keyed on `is_regtest`.
- Normative text: `spec/SPEC-02-ledger-and-names.md:36` ("NEVER on `network == "main"`") and `:164`.

**Failure.** On a registered non-regtest profile with another identifier, base versions 2 and 3 are accepted at height 400000, an AuxPoW header is accepted at height 100, and legacy `nVersion = 1` is refused where mainnet allows it. Reachable only through `extra_binding_profiles`, hence LOW.

**PoC** `poc_network_literal_guards.py`. **Fix:** pass the `LedgerBindingProfile` (or an explicit consensus-parameter record) into the adapter and the header functions and branch on `is_regtest` / the record, never on the name.

### PAR-1 · LOW · Tier-1 drops owner-authored `0x0b` / `0x13` frames on `updates[0]`; Tier-2 honours them

**Where** `tools/seallink_verifier.py:2261-2262` (`if idx == 0: continue` in `resolve_name`) versus `8148-8163` (Tier-2). Normative text: `spec/SPEC-02-ledger-and-names.md:231` ("covering EVERY confirmed entry from `updates[0]` `OP_NAME_FIRSTUPDATE` through the tip"), `:138` (a self-funded `SIGHASH_ALL` `FIRSTUPDATE` "is already owner-authored"), `profiles/PROFILE-artifact-v1.md:52` ("matching Tier-1 parity").

**Failure.** For the same self-funded `SIGHASH_ALL` `OP_NAME_FIRSTUPDATE` carrying `0x13`, Tier-1 ADMITs and Tier-2 refuses `ORIGIN_STATUS_INCOMPLETE`; carrying `0x0b`, Tier-1 records no compromise break while Tier-2 surfaces it. Tier-1 ignores a key-compromise break the owner signed.

**PoC** `poc_tier_parity_firstupdate_slnk.py`. **Fix:** in `resolve_name`, process frames on a self-funded `updates[0]` like any owner-authored update (use the `FIRSTUPDATE`'s own outpoint where `prev_input` is needed), or specify the exception and mirror it in Tier-2.

### EVD-1 · MEDIUM · The "live `0x0B` credential break" of Trace 08 is not a break, is never verified and is not recorded

**Where** `conformance/traces-regtest/run_traces_regtest.py:4312-4329`. The transaction that carries the `0x0B` frame spends one cluster funding coin (`[f_all[fi]]`); it is not an `OP_NAME_UPDATE` of `id/t8-univ`, is not signed by the name owner and does not spend the `name_input` its own break object names (4318). The only follow-up is `assert len(brk_tx) == 64` (4329), which cannot fail for a txid. No later observer view references the break, `observed-traces.json` has no key for it and `CRED_ISSUER_CLOSED` appears nowhere in the recorded run. Claimed as live evidence in `conformance/traces-regtest/README.md:27` ("live `0x0B` `credential-break` frame"), `README.md:61`, `CHANGELOG.md:38`. Rule: `spec/SPEC-05-contracts-and-credentials.md:97-99` (the owner's `OP_NAME_UPDATE` carries the frame).

**Failure.** The step is presented as live `nc28.0` evidence for the credential-compromise break but exercises nothing: deleting the whole block leaves `--self-check` green and the 18 Trace 08 verdict keys unchanged, and on the reference verifier the same frame inside the owner's update yields `CRED_ISSUER_CLOSED` while the harness-shaped stray frame yields no closure at all.

**PoC** `poc_regtest_0x0b_break_noop.py`. **Fix:** emit the frame through the owner's name update (`update_name_p2wpkh(..., extra_outputs=[0x0B …])`), assert `CRED_ISSUER_CLOSED` at `anchor >= h_c` and ADMIT below it through a cold-observer view, and record both verdicts.

### EVD-2 · MEDIUM · Verdicts counted as "live `nc28.0`" that have no node input or a hand-edited `ChainView`

**Where** claims: `conformance/traces-regtest/README.md:3` ("**70 live `Tier1Verifier` verdicts** … every `ChainView` constructed by … `ColdNamecoinObserver`"), `:22`, `:27` ("`H-04` … caught during Step 12 `pre_effect_recheck`"), `.github/workflows/release.yml:127`. Reality in `run_traces_regtest.py` (30 of 34 `sv.ChainView(...)` constructions come straight from the observer):

| Recorded verdict | Runner lines | What actually feeds the verifier |
| --- | --- | --- |
| Trace 08 `spv_h0_no_checkpoint` | 4590-4606 | verifier pinned `"main"`, hand-packed genesis header, no node |
| Trace 08 `unregistered_nmc_main` | 4630-4632 | verifier pinned `"nmc:main"`, `ChainView` is a dict literal; the assertion returns the same `CHAIN_MISMATCH` on a *registered* `"main"` verifier, so it cannot fail for the property it names |
| Trace 08 `h04_not_after_unix_rebracket` | 4573-4587 | observer dict with `rebracket_tip.now` written by hand; `pre_effect_recheck` is never called in Trace 08 |
| Trace 03 `depth2_post_restart_clock_rollback` | 2257-2264 | JSON copy of the observer output with `now` / `clock_watermark` overwritten |
| Trace 08 `fido2_*` (3) | 4512-4535 | software assertion, `ChainView` built with `wire_objects=[]` |
| `B-08` `seq = 1005` walk (asserted, unrecorded) | 4331-4353 | dict literal claiming tip 2000 against a recorded final tip of 898 |

Additionally the headline count is 69 entries (70 only by counting `page1`/`page2` separately), 8 of them literal strings written by the harness (`run_traces_regtest.py:2814, 3012, 3013, 3018, 3019, 3349-3351`; assert-guarded, so the values are right but they are not `VerifierResult`s).

**Failure.** Seven recorded verdicts are reproducible with no node at all; the README and release notes present them as live two-node evidence and state that every `ChainView` is observer-built.

**PoC** `poc_regtest_synthetic_verdicts_counted_live.py` (regenerates the verdicts offline; shows the `nmc:main` assertion is non-discriminating). **Fix:** move node-free checks out of the traces' `verdicts` and report "N live + M offline"; drive `H-04` through a real `pre_effect_recheck`; make the `nmc:main` check use an object whose own network is `nmc:main`; correct `README.md:3`.

### EVD-3 · MEDIUM · No gate binds the recorded evidence — forged, stale or deleted evidence passes every CI step

**Where** `.github/workflows/ci.yml:34-35` and `release.yml:34-35` run only `run_traces_regtest.py --self-check`; no step runs `sha256sum -c`, although `release.yml:127` states "with `SHA256SUMS` verified" and `conformance/traces-regtest/README.md:39` says "integrity-pinned in `SHA256SUMS`". `_run_offline_self_check` (`run_traces_regtest.py:4665-4859`) never opens `observed-traces.json`, the SPV fixture or `SHA256SUMS`, never calls a `run_trace_0N`, and its AST walk resolves only `sl.*` / `sv.*` (4674-4680), not `nca.*`. Its banner (4858) claims "Trace 01 Q5" and an `nmc:main` check (4841) that the body does not contain.

**Failure.** On scratch copies driven through all five CI `validate` steps: verdicts flipped to ADMIT, an invented tip and ninth trace, a zeroed fixture header, all eight trace bodies replaced by `raise`, or the evidence files deleted outright — every gate stays green. Single live-code mutations also pass (`nca.ColdNamecoinObserver` → nonexistent class, observer pointed at the writer node, `require_observation_bracket=False`, a Trace 01 expectation inverted).

**PoC** `poc_regtest_evidence_ungated.py` (≈85 s; baseline control green; a registry-typo control correctly fails). **Fix:** add `sha256sum -c conformance/traces-regtest/SHA256SUMS` to CI and release; add a `--verify-evidence` mode (key parity with the runner, txid vs. raw hex, fixture re-verification, `artifact_sha256` vs. tree); extend the AST walk to `nca.`.

### EVD-4 · MEDIUM · The recorded run was not produced with the shipped `tools/seallink_ref.py`

**Where** `conformance/traces-regtest/observed-traces.json` → `artifact_sha256["tools/seallink_ref.py"] = fef182ed…`; the file at the base commit hashes to `8a09d709…` (18 of 19 recorded artifacts match). The evidence was committed in `3c71ad1`; `5a33f31` then changed `p256_sign_low_s` and `_fido2_origin_matches_rp_id` (on the path of the recorded `fido2_*` verdicts) and the run was not repeated. `artifact_sha256` is written once (`run_traces_regtest.py:4892`) and read by nothing; `SHA256SUMS` covers only the three files beside it. Claim: `conformance/traces-regtest/README.md:14`.

**Failure.** The "live proof" shipped with `draft.16` attests a different reference implementation than the one in the tree. No behavioural difference was demonstrated (provenance defect).

**PoC** `poc_regtest_stale_artifact_sha256.py`. **Fix:** re-run at the release commit and make the EVD-3 gate fail on any `artifact_sha256` mismatch.

### EVD-5 · LOW · "Live BIP-68 `CScriptNum` 65535" never executes `OP_CHECKSEQUENCEVERIFY`; the `h + 127` reject reason is neither pinned nor recorded

**Where** `run_traces_regtest.py:3986-3989` — the only spend of the 65535 output is the disposer cancel (`selectors=[b"\x01"]`), so the `PUSH(ffff00) OP_CSV` branch is never run; `4016-4021` accepts either `non-BIP68-final` or `mandatory-script-verify-flag-failed` and stores a boolean. Claims: `conformance/traces-regtest/README.md:27` and `:39` ("All raw transaction hexes … rejection reasons … recorded"); Trace 08 records four txids and no raw hex, witnessScript or reason.

**Failure.** A witnessScript with a mis-encoded delay operand passes the "65535" step unchanged (shown in the PoC's script model); only the `delay = 128` half of the claim actually executes CSV.

**PoC** `poc_regtest_csv65535_branch_not_executed.py`. **Fix:** reword the claim or spend the guardian branch on regtest (`generate` 65535 blocks is not practical — state that), assert the exact reject reason and record it with the raw hexes.

### EVD-6 · LOW · README credits the adapter with SPV extraction it does not contain; the regtest Tier-2 ADMITs do not evidence the checkpoint / chainwork inputs

**Where** `conformance/traces-regtest/README.md:10-11` places "real `CAuxPow` + `SegWitNameUpdateProof` block extraction" under the cold-observer adapter; `tools/nc_rpc_adapter.py` has no AuxPoW / proof / Tier-2 code — the page is assembled by harness helpers (`run_traces_regtest.py:3366-3378, 3725-3796`). On the regtest-pinned verifier (`tools/seallink_verifier.py:7998-8003, 8076`) the fixture pages ADMIT with no checkpoint, with `epoch_start_time = 1`, with `minimum_chainwork = 2**255` (actual 22) and with page 2's chained checkpoint dropped; Trace 07 has no negative control for any of them. All 11 AuxPoW objects are branch-less `createAuxPow` stubs at `0x207fffff`.

**Failure.** The fixture is valid and verifies exactly as recorded, but it is regtest-scope only and says nothing about the mainnet-only checks it is cited next to (`README.md:26`).

**PoC** `poc_regtest_spv_fixture_scope.py`. **Fix:** correct the README (or move extraction into the adapter), state the regtest exemptions, and add negative controls.

### DRF-1 · MEDIUM · SSO Mode A2 is refused by the Core reference — and Core prose and code disagree on `expected_rp_id`

**Where** `profiles/drafts/PROFILE-sso-v1.md:44, 48, 53` (cross-site Passkey login with `service_id = "shop.example"`, `rp_id = "auth.alice.me"`, "strictly under Core's `expected_rp_id` opt-in rule"); `spec/SPEC-03-identity-and-custody.md:165` ("verifying `rp_id` strictly against explicit `expected_rp_id` if configured, **or** strictly matching the parsed ASCII hostname of `service_id`"); `tools/seallink_verifier.py:3013-3018` (and `3162-3167` for the upgrade path): `(expected_rp_id is not None and sig_rp_id != expected_rp_id) or not _rp_id_matches_service(sig_rp_id, service_id)` — the host match is required **in addition**, always.

**Failure.** The draft's headline flow returns `REFUSE AUTH_CHALLENGE_INVALID` from the reference even with `expected_rp_id` configured; the same assertion with `service_id = auth.alice.me` ADMITs. Independently of the draft, a clean-room verifier that follows `SPEC-03:165` literally ("or") diverges from the reference on an authentication verdict, and no vector covers the case.

**PoC** `poc_drafts_profile_contradictions.py` (check `D-16`). **Fix (owner decision):** either mark Mode A2 as "proposed — requires a Core change", or make the code match the prose (`or (expected_rp_id is None and not _rp_id_matches_service(...))`), reword `SPEC-03:165` unambiguously and add positive and negative vectors.

### DRF-2 · MEDIUM / LOW · Remaining contradictions between `profiles/drafts/` and Core `draft.16`

`CHANGELOG.md:37` states "Fixed all Core contradictions in `profiles/drafts/`". The following remain; each row is one check in `poc_drafts_profile_contradictions.py` (negative against the real Core schema / reference function plus a positive control of the Core-correct shape). Draft paths are under `profiles/drafts/`. MEDIUM = the draft authorizes or trusts against a Core MUST or security invariant; LOW = a shape, path, example or cross-reference that Core refuses fail-closed.

| ID | Sev | Draft `file:line` | Core `file:line` | Contradiction | Minimal fix |
| --- | --- | --- | --- | --- | --- |
| D-02 | MEDIUM | `PROFILE-ssh-v1.md:142`, `:93` | `spec/SPEC-00-architecture.md:46`; `spec/SPEC-03-identity-and-custody.md:88,122`; `profiles/PROFILE-agent-v1.md:49` | `allow_grants_from` authorizes root-grant issuers by bare name and the host `registration`/`owner_policy` pin is "optional"; Core pins `(name, registration, owner_policy)` everywhere (bare names fail `NamePin`). | Make `allow_grants_from[]` full `NamePin` objects; make the pin at `:93` mandatory. |
| D-03 | MEDIUM | `PROFILE-ssh-v1.md:113` (`:136-137`, `:189`) | `spec/SPEC-03-identity-and-custody.md:88,169`; `spec/SPEC-06-grants-and-delegation.md:113` | `sre`/`deploy`/`audit` principals are admitted from `sets.members` `roles[]` + auth proof with no grant; Core: `roles[]` confer zero authorization without an explicit grant or contract. | Route members through a depth-2 child grant with `recipient_rule.mode = "member_class"`. |
| D-11 | MEDIUM | `PROFILE-wallet-v1.md:23` (vs. its own `:13`) | `spec/SPEC-06-grants-and-delegation.md:182`; `registry/service-types.json:49-50` | `wallet/balance` sets `allows_bearer_session = true`, `allows_executor_ref = true`, `require_seal = false`; Core: "MUST NOT enable bearer sessions for wallets". | Row becomes `false \| true \| false \| false \| false \| false \| true \| Class 2`. |
| D-01 | LOW | `PROFILE-ssh-v1.md:43,45`, `:127,129` | `spec/SPEC-02-ledger-and-names.md:78`; `schemas/common.schema.json:376` | Example multisig lists `0201…01` and `0301…01` (same x-coordinate) → `CHAIN_SCRIPT_UNSUPPORTED`. | Use a third key with a distinct x-coordinate. |
| D-04 | LOW | `PROFILE-ssh-v1.md:94-96` | `spec/SPEC-02-ledger-and-names.md:29`; `profiles/PROFILE-artifact-v1.md:80` | Offers a Tier-2 SPV client for a flow that must prove an unspent seal with "zero possibility of MITM"; Tier 2 cannot prove absence of a newer spend. | State that Tier 1 is required. |
| D-05 | LOW | `PROFILE-rental-v1.md:16` | `schemas/grant.schema.json:86-97` | `recipient = {"mode":"name","name_pin":…}` → `WIRE_MEMBER`. | Use the flat `{mode,name,registration,owner_policy,min_presence}`. |
| D-06 | LOW | `PROFILE-rental-v1.md:18` (twice) | `schemas/contract.schema.json:34-37,100` | `contract.termination.seal` does not exist → `WIRE_MEMBER`. | Replace with `contract.seal`. |
| D-07 | LOW | `PROFILE-rental-v1.md:19` | `spec/SPEC-05-contracts-and-credentials.md:29`; `tools/seallink_verifier.py:9575-9585` | Guest/cleaner sub-access by depth-2 delegation; Core requires the leaf recipient of a contract-bound grant to be a contract party (`CONTRACT_TERMS_MISMATCH`). | State that a non-party needs an addendum contract. |
| D-08 | LOW | `PROFILE-payment-v1.md:23` | `schemas/manifest.schema.json:537-552` | `subject.body_sha256` — the subject is closed → `WIRE_MEMBER`. | Use `payload.body_sha256`. |
| D-09 | LOW | `PROFILE-payment-v1.md:90-91` | `schemas/common.schema.json:341-349`; `spec/SPEC-02-ledger-and-names.md:95` | m-of-n party `seal_spec` combined with `arbiter_or_both`, whose `a`/`b` are single keys. | Spell out `arbiter_or_both(pk_A, pk_B, arbiter_spec)`. |
| D-10 | LOW | `PROFILE-payment-v1.md:62` | `profiles/drafts/registry/payment-schemes.json:24-74` | Prose says SEPA Instant, FedNow and FPS "are modeled"; the registry has no such ids. | List the eight real ids. |
| D-12 | LOW | `PROFILE-compute-v1.md:27,14`; `PROFILE-wallet-v1.md:29` | `spec/SPEC-06-grants-and-delegation.md:69`; `registry/constraints.json:93,99,105` | Arguments `max_cost_microusd`, `max_output_tokens`, `amount_atomic` miss Core's fixed quota bindings (`max_cost`, `max_tokens`, `amount`) → `QUOTA_EXCEEDED`. | Rename to the Core names. |
| D-13 | LOW | `PROFILE-social-v1.md:22` | `schemas/manifest.schema.json:546` | Shorthand `section_kind` `career/resume` → `WIRE_MEMBER`. | `org.seallink.career/resume`. |
| D-14 | LOW | `PROFILE-domain-binding-v1.md:37-38` (vs. `:50`, `:12`) | `spec/SPEC-03-identity-and-custody.md:150,155`; `spec/SPEC-00-architecture.md:52` | `/.well-known/seallink/identity.json` is mutable, unsigned and not content-addressed; Core requires hash-before-parse and treats HTTPS as availability only. | Serve the reverse claim content-addressed, committed by a `profile-section`; mark the WebPKI dependence as proposed. |
| D-15 | LOW | `PROFILE-sso-v1.md:48` | `spec/SPEC-03-identity-and-custody.md:165` | `channel_binding` carries `redirect_uri` + CSRF hash; Core defines it as the RFC 9266 TLS digest. | Carry the session binding in `audience`. |
| D-17 | LOW | `PROFILE-payment-v1.md:31`; `PROFILE-rental-v1.md:14` | `spec/SPEC-07-services-and-portability.md:64-85`; `spec/SPEC-06-grants-and-delegation.md:24` | Two wrong cross-references (`SPEC-07 §4` has no reserved-namespace rule; `min_presence` is `SPEC-06 §1.2`, not `§1.4`). | Cite `SPEC-01 §3` `SL-WIRE-010`; change `§1.4` to `§1.2`. |

D-02, D-03, D-04, D-14 and D-15 are prose-level (exact text on both sides plus a mechanical control); the others are refused by a Core schema or reference function.

### DRF-3 · LOW · No tool looks at `profiles/drafts/`

**Where** `tools/speclint.py:1376-1378` scans `spec/SPEC-*.md` and the non-recursive `profiles/PROFILE-*.md`, `:1255` loads `registry/*.json` only; `tools/build_bundle.py:106` excludes drafts; `tools/build_site.py:714-715` renders them unvalidated. **Failure.** None of DRF-1/DRF-2 is detectable by CI, which is how they survived a release note saying they were fixed. **PoC** `poc_drafts_profile_contradictions.py` (check `LINT-BLIND`). **Fix:** run the token / JSON-example checks of that PoC over `profiles/drafts/` in `speclint.py` as warnings (drafts stay non-normative), and validate `payment-schemes.json`.

### OBS-1 · HIGH · A stale mempool snapshot turns an honest single-use spend into `absent_from_utxo` → permanent `SEAL_SPENT` closure

**Where**
- `tools/nc_rpc_adapter.py:1341` — `getrawmempool` is read once at the start of the bracket.
- `tools/nc_rpc_adapter.py:694` — `gettxout(txid, vout, include_mempool=True)` is asked later against the *live* mempool.
- `tools/nc_rpc_adapter.py:718-721` — the spender is searched only in the earlier snapshot; `:723-728` + `:670-671` — a `spend_txid` hint that the node does return is dropped because the unconfirmed tx "is not in `mempool_set`"; `:730-741` — block scan finds nothing, so `(None, True)` = `absent_from_utxo`.
- `tools/seallink_verifier.py:1982-2003` — `absent_from_utxo` with unknown branch writes a permanent `SEAL_SPENT` closure for the grant (as `spec/SPEC-02-ledger-and-names.md:272` prescribes).
- The observation bracket (`SPEC-02:162`) covers the tip only; nothing brackets the mempool.

**Failure.** The grantee spends a `single_use_1_of_2` seal through branch 0 with an `OP_RETURN 0x11` frame and presents the invocation while the use transaction is still propagating — the flow for which `SPEC-02 §6.2` defines `pending_confirm` / `CHAIN_DEPTH_INSUFFICIENT` "without closure; retryable". If the transaction reaches the reading node between the two RPCs, the tip is unchanged, the bracket is consistent, the view says `absent_from_utxo = true` with no spender, and the verifier burns the grant permanently ("Reorgs or mempool eviction MUST NOT reopen a closed seal"). No attacker and no malformed data are involved; once the use confirms, the chain shows `ready_once` but the closure is still in the journal.

**PoC** `poc_adapter_single_use_mempool_race.py` (control: use-tx present before the bracket → `pending_confirm`, zero closures; race → `revoked/SEAL_SPENT`, one closure; afterwards chain-only state `ready_once` with the closure still present).

**Minimal fix.** In `_find_spender_cold`, when `gettxout` is `null` and the snapshot has no spender, resolve the spender from the live node before concluding absence: ask `gettxspendingprevout [{txid, vout}]` (available in `nc28.0`) or re-read `getrawmempool`, and accept an unconfirmed spender returned by `getrawtransaction` for that outpoint instead of filtering it through the stale `mempool_set`. In `SPEC-02 §2.2` add: `absent_from_utxo` MAY be reported only after a live mempool re-read found no spender; otherwise the observation is void (`CHAIN_OBSERVATION_VOID`, no closure).

### OBS-2 · MEDIUM · Chained mempool `OP_NAME_UPDATE`s: a revocation queued behind another pending update is invisible

**Where** `tools/nc_rpc_adapter.py:822-835` — `_discover_mempool_name_updates` matches only mempool inputs equal to `(last_confirmed.txid, last_confirmed.vout)`; the same function serves `build_chain_view` and `pre_effect_recheck` (`:1642`). Namecoin Core `nc28.0` accepts a `NAME_UPDATE` whose name input is itself unconfirmed (`src/names/main.cpp`, `CheckNameTransaction`: "If the name input is pending … `return true`"). Normative text: `spec/SPEC-02-ledger-and-names.md:28` (Tier 1 proves "absence of … name updates in the active chain and its locally observed mempool") and `:139` (an owner-authored mempool update that changes or removes `link.grant` "immediately accelerates revocation locally (`NAME_ROLE_CHANGED`)").

**Failure.** With `M1` (any pending update, e.g. a renewal) and `M2 = NAME_UPDATE(new link.grant)` spending `M1:0` both in the reading node's mempool, the `ChainView` lists only `M1`; `resolve_role_policy` returns no `NAME_ROLE_CHANGED` in the initial view and in the recheck, so a compromised role key keeps being honoured until both transactions confirm. The same rotation spending the confirmed output directly is refused (control).

**PoC** `poc_adapter_mempool_chain_blind.py` (real BIP-143 `SIGHASH_ALL` transactions). **Fix:** follow the mempool chain — after finding a spender of the last confirmed output, repeat the search for a spender of *its* name output until none is left (bounded by `max_spend_hops`), emitting every hop in `mempool_updates[]`; exceed the bound → `unparseable: true` (`NAME_HISTORY_UNAVAILABLE`).

### OBS-3 · MEDIUM · The presenter hint budget does not bound RPC work: one ~100-byte hint forces a verbose block scan to the tip

**Where** `tools/nc_rpc_adapter.py:730-739` — when `gettxout` is `null` and no mempool spender exists, `_find_spender_cold` runs `getblock(hash, 2)` for every height from the hinted transaction to the tip and keeps each block in `_block_cache`; `:1266-1273, 1320-1325` — the A-12 budgets count names, txids, outpoints and block hashes, not scan length; `:207-214` + `:1513-1532` — every distinct `delay_blocks` value in a wire object (no count limit, values up to 525600) costs `getblockhash` + `getblockheader` per confirmed `0x0c`/`0x13` transaction. Normative text: `spec/SPEC-02-ledger-and-names.md:173` ("bounded `pre_effect_recheck`"), `:278` ("index tracked outpoints first"), `:293` (history-walk step bound).

**Failure.** An outpoint hint naming a non-existent or `OP_RETURN` output of any old confirmed transaction (a real node answers `null` for spent, unspendable and non-existent outputs alike) costs exactly `tip_height − created_height + 1` verbose `getblock` calls per presentation (1501 and 3001 in the PoC), all cached in memory; 2000 `delay_blocks` values (~90 KiB of JSON) add 4004 header RPCs. No attacker transaction is needed for the first vector.

**PoC** `poc_adapter_hint_dos.py`. **Fix:** cap the scan (`max_spender_scan_blocks`, refuse `CHAIN_UNHEALTHY` / `SEAL_UNAVAILABLE` without closure beyond it) or require an outpoint-spend index as `SPEC-02:65` already recommends; verify that the hinted `vout` exists and is spendable before scanning; bound the number of distinct `delay_blocks` hints.

### OBS-4 · LOW · After a reorg inside `pre_effect_recheck`, a long-lived observer reports a transaction from an orphaned block as confirmed

**Where** `tools/nc_rpc_adapter.py:492-504` — `_sample_tip` keeps all caches when `getblockhash(prev_h) == prev_hash` ("linear advance"), including entries learned at heights above the previously sampled tip; `:643-647` — cached transactions are trusted through `_active_confirmed_height`, which itself reads `_hdr_cache` / `_active_hash_by_height`; `:1709-1721` — `pre_effect_recheck` does not call `_invalidate_caches()` when the recheck bracket is inconsistent (`build_chain_view` does at `:1589`).

**Failure.** A one-block reorg plus one further block landing inside one recheck is correctly voided (`CHAIN_OBSERVATION_VOID`), but the caches keep the orphaned block as active at `H+1`; the next view from the same observer reports a transaction that exists only in that orphan as confirmed, with a consistent bracket, and its apparent depth keeps growing. A fresh observer on the same node does not report it. Narrow race (hash power or a natural stale block inside seconds), hence LOW.

**PoC** `poc_adapter_recheck_stale_cache.py`. **Fix:** call `_invalidate_caches()` whenever a bracket closes inconsistent, and on a linear advance drop every cache entry at heights above the previously sampled tip.

### OBS-5 · LOW · Default hint budget is below one schema-valid delegation range; over-budget and malformed hints raise raw exceptions

**Where** `tools/nc_rpc_adapter.py:1272, 1320-1325` (`max_hint_outpoints = 4096`, `raise ValueError("Presenter hint budget exceeded (A-12)")`); `_collect_wire_hints` expands every row and stop coin of a delegation eagerly. `schemas/grant.schema.json` allows 16 groups × 16 ranges × 2048 rows (+ the same number of stop coins); the verifier only ever inspects the single row/stop coin of the presented child.

**Failure.** One maximal range with stop coins (2048 + 2048 + 2 pins = 4098 outpoints) cannot be observed with the reference defaults: `build_chain_view` raises a bare `ValueError`, not a registered refusal; an untyped roster-shaped hint with `slots = 1` raises `TypeError`. Control with `count = 2047` observes fine.

**PoC** `poc_adapter_budget_vs_schema.py`. **Fix:** expand only the row/stop coin the presentation refers to; map budget overflow and malformed hints to a registered non-closing refusal.

### OBS-6 · LOW · An unknown presenter `recent_block` hash makes the adapter report a healthy node as unreachable

**Where** `tools/nc_rpc_adapter.py:607-614` — `_active_confirmed_height` sets `_hdr_rpc_failed = True` on any `getblockheader` error, and `build_chain_view` folds that into `node_reachable`; `_collect_wire_hints` copies every 64-character `recent_block` from the untrusted wire object. A real node answers RPC error `-5` ("Block not found") for an unknown hash. Normative text: `spec/SPEC-02-ledger-and-names.md:163` (presenter hints are never chain facts), `:172` (off-chain `recent_block` → `CHAIN_RECENCY_INVALID`).

**Failure.** Any 64 characters in `recent_block` flip `node_reachable` to `false`; the verifier refuses everything in that view — including an unrelated honest unspent seal — with the retryable `CHAIN_UNHEALTHY` instead of the non-retryable presenter-fault `CHAIN_RECENCY_INVALID`. A known-but-stale block hash is handled correctly (control).

**PoC** `poc_adapter_unknown_recent_block_unhealthy.py`. **Fix:** treat RPC error `-5` / `-8` for a presenter-supplied hash as "not on the active chain" (omit it from `blocks`); reserve `_hdr_rpc_failed` for transport failures and for hashes the adapter derived itself.

### OBS-7 · HIGH · `max_spend_hops` silently truncates the spend-chain walk — the output at hop 17 is reported unspent and a superseded binding is ADMITted

**Where** `tools/nc_rpc_adapter.py:1266` (`max_spend_hops: int = 16`) and `:1439-1440`:
`if (op_txid, op_vout) in visited_ops or hop > max_spend_hops: continue` — no flag, no error, no `gettxout`; the continuation output of the hop-16 spender is still emitted by `_txd_to_view` (`:1482-1485`), without `spent_by_txid` and without `absent_from_utxo`. Normative text: `spec/SPEC-02-ledger-and-names.md:262` ("`gettxout == null` -> adapter MUST report `absent_from_utxo = true`, NEVER silent `unspent`") and `:293` (hitting a walk bound refuses, it does not continue). The verifier walks status, recovery and roster chains up to 257 hops (`tools/seallink_verifier.py:4046, 4249, 5372`); the adapter stops at 16.

**Failure.** On a `dual_party_delayed` origin, after 17 recovery attempts that the bound owner cancelled in time, an 18th `0x0c` recovery matures: on chain the origin is bound to the recovered name. Through the unmodified adapter with default budgets the hop-17 continuation seal comes back unflagged (the node answers `gettxout = null` for it), the 18th `0x0c` transaction is not in the view, the bracket is consistent, and `Tier1Verifier` ADMITs the **old** binding; the declarative ground truth and the same observation with `max_spend_hops = 32` both refuse `ORIGIN_BINDING_INVALID`. The party that benefits is whoever holds the bound owner key (a thief resisting recovery only has to cancel 17 attempts). The same silent cut applies to every seal chain that is walked forward through continuation outputs once it exceeds 16 hops.

**PoC** `poc_adapter_spend_hop_truncation_false_admit.py` (built on the repository's own ward-origin fixture; controls: base fixture, 17-hop chain observed correctly, 18-hop chain with a raised limit observed correctly).

**Minimal fix.** Never drop an outpoint silently: when `hop > max_spend_hops`, still ask `gettxout`; if the output is not provably unspent, fail the observation closed (a view-level `spend_walk_truncated` flag mapped to a non-closing `CHAIN_UNHEALTHY` / `ORIGIN_STATUS_INCOMPLETE`, or raise as the hint-budget path does). Align the adapter bound with the verifier's (257) or make the verifier refuse when it reaches an outpoint the view did not resolve.


---

## 2. Areas that held up

Each item below was attacked and held. Items 1–7 are backed by `verify_consensus_parity.py` (independent re-implementation of the upstream rule, compared over deterministic random and boundary inputs).

1. **`verify_namecoin_auxpow` vs. `CAuxPow::check` (`nc28.0 src/auxpow.cpp`, `src/validation.cpp:1958-2012`) — VERIFIED — NO EXPLOIT FOUND.** `!parentBlock.IsAuxpow()`, `fStrictChainId` on the parent, chain branch `<= 30`, parent PoW against the child `nBits`, coinbase branch at index 0, single `fabe6d6d` immediately before the root, 20-byte rule without magic, size and nonce after the root, `getExpectedIndex` (the `uint64 % mod` form of `nc28.0` is equivalent to the 32-bit form; 12,555 pairs compared). One parent proof of work cannot serve two Namecoin headers.
2. **`_check_namecoin_version_rules` vs. `ContextualCheckBlockHeader` / `CheckProofOfWork` and `chainparams.cpp` — VERIFIED — NO EXPLOIT FOUND.** Legacy cut-off 19200, strict chain id, BIP34/66 at 250000, BIP65 at 335000, regtest base version `>= 4` from height 1. Non-exploitable strictness differences only: the reference refuses AuxPoW below 19200 on main (Core has no such rule), forces chain id 1 on testnet AuxPoW, and does not model the regtest `enforce_BIP94` timewarp rule.
3. **`bits_to_target` / `target_to_bits` / `compute_namecoin_next_bits` / `namecoin_retarget_ancestor_height` — VERIFIED — NO EXPLOIT FOUND.** 60,050 cases against `arith_uint256` and `src/pow.cpp:47-55`, including the `H − 2017` ancestor after AuxPoW start; the `epoch_start_time` hand-over is correct for a checkpoint at, one before, and inside a retarget boundary.
4. **Forging across a retarget, the `recent_11_times` MTP(11) boundary and the `+7200` bound from a `trusted_checkpoint` — VERIFIED — NO EXPLOIT FOUND.** `nTime <= MTP` refuses and `nTime == current_time + 7200` admits, as in Core; `recent_11_times[-1]` is bound to `headers[0]`; every forged header costs full proof of work at the pinned difficulty and timestamps lower it by at most ×4 per completed epoch. (The genesis mode is T2-3.)
5. **`parse_raw_tx` tight bounds (`51`, `46`, `9`, `13`, `+4`) — VERIFIED — NO EXPLOIT FOUND.** Each bound equals the minimum remaining serialization; 8,326 truncations and byte flips either parse to an exact round-trip or raise `ValueError`; marker/flag and "superfluous witness" handling match Core.
6. **`parse_bip66_der_sig` and `_tx_satisfies_witness_w` — VERIFIED — NO EXPLOIT FOUND.** 12,200 signatures against the BIP-66 reference; every consensus-valid ECDSA signature starts with `0x30`, parses, and is refused unless its sighash byte is `0x01`, so no non-DER / non-`SIGHASH_ALL` witness slips through; every normative witness layout of `SPEC-02:103-113` (selectors `""` / `"01"`, the 4-item CSV branch) passes.
7. **`encode_script_int` (`0..65535`), the CSV guardian-branch check and `is_witness_program_script` — VERIFIED — NO EXPLOIT FOUND.** Exhaustive `CScriptNum` comparison; `sequence` bits 31 / 22 and `& 0xffff >= delay_blocks`; the witness-program test equals `CScript::IsWitnessProgram`, and no script is both a witness program and a `CNameScript` name operation.
8. **`verify_segwit_name_update_proof` (all seven checks) — VERIFIED — NO EXPLOIT FOUND.** 64-byte leaf rejection, coinbase-fixed tree depth, CVE-2012-2459 guard, last witness commitment and reserved value, wtxid tree, name input location, BIP-143 scriptCode, registrar-funded vs. self-funded `FIRSTUPDATE`, transfer → `owner_authored = false`. Name scripts that `CNameScript` accepts but the reference grammar does not (non-minimal pushes, other `DROP` sequences) are refused fail-closed, never mis-parsed.
9. **`link.origin` poisoning on `OP_NAME_FIRSTUPDATE` and `firstupdate_self_funded` parity — VERIFIED — NO EXPLOIT FOUND.** Tier-1 (`nc_rpc_adapter.py:1109-1138`, `seallink_verifier.py:2167-2168, 2209-2212`) and Tier-2 (`seallink_ref.py:3599-3634`) both require the `NAME_NEW` trailing script to equal the owner's and every signature to be `SIGHASH_ALL`; a registrar-funded value is ignored in both tiers. (The one parity gap found is PAR-1.)
10. **`delay_blocks <= 525600` (adapter) vs. `voluntary_rebind_max_delay_blocks = 35000` (verifier) — VERIFIED — NO EXPLOIT FOUND.** The adapter bound (`nc_rpc_adapter.py:212`) only filters hints and is a superset; the verifier enforces the profile bound (`seallink_verifier.py:3734-3744`); nothing admitted by one layer is trusted by the other.
11. **Unregistered `<slug>:<net>` on the effectful entrypoints — VERIFIED — NO EXPLOIT FOUND.** `verify_set_entry`, `verify_statement`, `verify_credential`, `verify_notary_act`, `verify_log_checkpoint`, `verify_log_fraud`, `verify_artifact_ticket`, `verify_release`, `verify_termination`, `verify_owner_command`, `verify_auth_upgrade`, `verify_invocation`, `verify_assent`, `verify_migration`, `verify_federation_disclosure`, the entry-proof wrappers and `verify_tier2_name_history_page` all return `CHAIN_MISMATCH`. (The exceptions are ISO-1.)
12. **`observed-traces.json` vs. the runner — VERIFIED — NO EXPLOIT FOUND** *(delegated check; its scratch scripts are not part of this directory and were not re-run by the lead auditor).* All keys match the runner's return dictionaries, 25 of 25 raw hexes hash to their recorded txids, 69 of 69 recorded signatures verify, a static block tally reproduces every recorded height and the final tip 898, `SHA256SUMS` matches its three files; Traces 01, 02, 04, 05, 06 and the log / Gatekeeper part of 07 contain no monkeypatching, relaxed flag or swallowed failure. The Tier-2 fixture verifies exactly as recorded and no presenter-controlled page field raises an uncaught exception (6,241 single-leaf mutations).
13. **Draft profiles — VERIFIED — NO CONTRADICTION FOUND** *(delegated check; `C-01`–`C-07` re-run by the lead auditor, the prose reading was not repeated)* in `PROFILE-xmpp-v1`, `PROFILE-blob-v1`, `PROFILE-names-v1`, `PROFILE-e2ee-messaging-v1`, SSO Modes A1 and B, and (checks `C-01`–`C-07` of the drafts PoC) the e2ee transport table, every cited refusal code / type / rule id / action byte, the payment example and `payment-schemes.json`, the SSH wire facts, all 19 proposed action leaves and all quoted numeric bounds.

---

## 3. Limits of this audit

- The live two-node `nc28.0` regtest run was **not** re-executed; the evidence was audited statically and by offline replay. Whether `nc28.0` reproduces the recorded txids, heights and reject reasons was not checked.
- Consensus parity was established from the `nc28.0` source text and differential tests, not against a running node; no mainnet headers beyond the repository's vectors were used.
- T2-3: a complete forged mainnet page was not mined (about `2**41` hashes per header); the per-page behaviour is executed, the cost bound is computed.
- `OBS-*` PoCs drive the unmodified adapter with mock RPC transcripts in the style of the adapter's own `self_test()`; each PoC states why a real node can produce the transcript. `check_chain_observation` / `check_rebracket`, comparison-peer handling and the watermark state file were probed without a confirmed finding, but that part of the observer review was cut short and is **not** claimed as verified.
- Draft-profile checks took external facts (BIP-352, OpenSSH behaviour, non-Namecoin genesis constants) from memory.
- Three areas were delegated to sub-agents (observer, regtest evidence, drafts). Every delegated PoC was re-run by the lead auditor and the citations of every HIGH / MEDIUM item were re-read in the source; LOW rows of the drafts table were spot-checked.
