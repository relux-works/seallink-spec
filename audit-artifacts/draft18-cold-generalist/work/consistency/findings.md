# SL-ARCH-010 cross-artifact consistency domain — findings (recorded by the lead)

The domain sub-agent could not write this file itself (harness restriction on `.md` files for sub-agents); this is its
final report, transcribed by the lead auditor, who re-ran all 12 PoCs on 2026-12-02 (all exit 0 + `CONFIRMED`).
Each PoC's docstring carries the exact citations (quoted on both sides) and the fix. Run from repo root as
`python3 audit-artifacts/draft18-cold-generalist/work/consistency/poc_<name>.py` (each ≤ 12 s).

Bottom line: the README's "100% prose↔schema↔registry↔code↔vector parity" (README.md:5) does not hold; 101 of 1762
security-conformance verdicts depend on harness behaviour that RUNNERS.md / runner-contract.schema.json never define,
defeating the clean-room promise (RUNNERS.md:8) and the rc1 gate (OPEN-QUESTIONS.md:21).

## Confirmed findings (agent's proposed severity)

- **C-H1 HIGH — opaque journal seeds.** JournalSeed snapshot maps (`closures`, `auth_nonces`, `sessions`, `log_heads`, …)
  are untyped `{"type":"object"}` in `schemas/runner-contract.schema.json` (which calls JournalSeed a "Closed declarative
  harness seed ABI", :195); RUNNERS.md:70 only names them. Their format exists only in `seallink_verifier.py:838`
  `from_dict` (e.g. key `"<grant_id>:<ordinal>"` = row closure; missing `cause` silently becomes `SEAL_SPENT`).
  78 verdicts depend on them. PoC `poc_runner_opaque_seeds.py`.
- **C-M1 MEDIUM — `is_head` hidden default.** Defaults to true (`build_security_suite.py:581`, `seallink_verifier.py:7936`);
  absent from the RUNNERS.md §2 "Zero Hidden Implicit Behavior" table; all 85 `log_checkpoint` cases omit it; with
  `false`, 13 verdicts flip (11 REFUSE→ADMIT). PoC `poc_is_head_default.py`.
- **C-M2 MEDIUM — hidden runner behaviour.** `journal_cas_fence` documented as declarative (RUNNERS.md:204) but hard-coded
  (`build_security_suite.py:1269`): a schema-valid documented no-fence setup still returns `JOURNAL_FENCED`; three
  undocumented inputs decide 5 verdicts (`init_verifier.binding_profile`, `statement.expected_rp_id`,
  `issuer_role.require_custody_chain`); step kinds `log_checkpoint` and `migration` undocumented.
  PoC `poc_runner_hidden_behaviour.py`.
- **C-M3 MEDIUM — refusal code contradiction.** SPEC-05:172 says a missing `block_hash` "refuses `CHAIN_UNHEALTHY`";
  vector `d12-mut-cp-missing-block-hash-chain-unhealthy` and the reference return `CRED_ANCHOR_MISSING`.
  PoC `poc_cp_block_hash_code.py`.
- **C-M4 MEDIUM — auth-challenge stage order.** RUNNERS.md:120 (§3.3 "MUST evaluate stages in this fixed order") checks
  expiry before nonce and codes a reused nonce `INVOKE_REPLAY`; SPEC-03:178/182, the registry, vectors `d17-bs3`/`d14-b11`
  and the reference check the stored record first and return `AUTH_CHALLENGE_INVALID`; the owner-command row (:121) also
  diverges from the reference. Refusal ordering (CONFORMANCE §2.1), no admit/refuse flip.
  PoC `poc_auth_order_runners_vs_spec.py`.
- **C-M5 MEDIUM — ABI-invalid negative fixtures.** 32 REFUSE cases carry chain snapshots failing
  `conformance/schemas/chainview.schema.json`; 3 are malformed for reasons unrelated to what they test (e.g.
  `confirmed_height: null`, which SPEC-02:67 says must be omitted, "NEVER `null`"); 7 expect codes no prose rule assigns
  (e.g. `GUARDIAN_INACTIVE` ×5 for non-list tx `inputs`). PoC `poc_chainview_abi_negatives.py`.
- **C-L1 LOW — phantom rule IDs.** 11 nonexistent rule IDs (`SL-AUTH-*`, `SL-CRED-*`, `SL-LOG-002`) cited 48 times across 43
  cases; the schema only checks the ID pattern. PoC `poc_phantom_rule_ids.py`.
- **C-L2 LOW — dead/mismatched runner inputs.** draft.18 assertions `expect_peaks_len`, `expect_cumulative_entries_count`,
  `expect_bridged_pre_registration` are never read (deliberately wrong values still ADMIT); the executor reads
  `omit_chain_scope`, which the schema forbids (so SPEC-06:197 "omitting `chain_scope` fails closed `JOURNAL_LOST`" has no
  vector); RUNNERS.md documents `expected_hosts` for owner_command but the schema rejects it.
  PoC `poc_dead_runner_inputs.py`.
- **C-L3 LOW — closure cause enum.** `invocation.schema.json:550` includes `SINGLE_USE_CONSUMED` (not a refusal code);
  SPEC-06:205 says closures cover "ALL 8" closing codes. PoC `poc_closure_cause_enum.py`.
- **C-L4 LOW — CHANGELOG decision drift.** CHANGELOG D18-DEC-1 journal formula (:10) does not reproduce the golden vectors
  (SPEC-06:199-203 does); D18-DEC-5/-7 name different decisions in CHANGELOG :14/:16 vs README:88 and ADR-021/025/027.
  PoC `poc_changelog_decision_drift.py`.
- **C-L5 LOW — stale counts.** RUNNERS.md:24 "42 runners" (43); OPEN-QUESTIONS.md:21 rc1 gate "Traces 01–08" (9);
  CONFORMANCE.md:63 "6-operator" mutation audits (4 modes); rule-inventory:58 nonexistent `recovery_delayed_transfer`
  template; frame vectors missing for 0x03/05/08/0a despite RUNNERS.md:231; 3 byte-identical duplicate cases (1762 → 1759
  distinct). PoC `poc_stale_counts.py`.
- **C-L6 LOW — prose↔schema field names.** SPEC-01:245 `initial_vacant_slots`; SPEC-06:100 `first_vout`; stop-coin fields
  and ordinal→stop-coin mapping never defined in prose; SPEC-02 `supports_namecoin_tier2_spv` vs vectors `_spv`;
  PROFILE-mail:85 MailReadArgs `{folder, message_id}` vs schema `sender_domain`/`max_bytes`; MigrationManifest
  `journal_pos`/`journal_commitment` absent from SPEC-07 but enforced by the reference. PoC `poc_prose_schema_field_names.py`.

## Verified clean
- Registry↔schema both directions: 39 types, 25 roles, 9 service types, 7 actions (args/where/quota fields), 7 predicates,
  5 artifact schemes, 17 algorithms, locators, 20 OP_RETURN codes; mail/agent profile action & predicate tables match.
- All 16 schemas valid Draft 2020-12; all 1762 security + 90 matrix cases validate against the runner contract;
  12,290 embedded wire objects validate against their owning schemas (zero failures in ADMIT cases; every failure is in a
  `WIRE_MEMBER` negative); 18 `oneOf`s, no overlaps.
- Counts: 1762, per-module 1338/148/74/70/68/64, 1286 REFUSE, 90/90, no duplicate IDs, every expected code registered;
  speclint 309/1879/12143 match the claims.
- Golden values recomputed independently: journal c(0)/c(n), `log_id`, artifact `target_id`, 19 OP_RETURN frames incl. the
  `0x13` field order.
- 123 rules = 123 inventory rows; constants (K=432, LAG, S, 16384, 64, 257, 4096, 7200, 240 sat, 53, …) agree everywhere
  they are stated; every `$id` and header is draft.18 except RUNNERS.md.
- ADR-001..038 spot checks agree with normative text except C-L4; "3-mode" fraud proofs vs "4-mode" mutation audit wording consistent.

## Dropped leads
- `verify_log_checkpoint` ordering in §3.3 differs from the reference but no vector pins it; scope-less continuity seeds
  reach `JOURNAL_LOST` by a different path with the same verdict; loader mainnet-scope fallback affects no non-main case;
  `write_race` `value_err` path yields the documented `WIRE_SIZE`.
