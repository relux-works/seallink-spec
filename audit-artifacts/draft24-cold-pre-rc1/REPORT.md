# SealLink `v1.0.0-draft.24`: Cold Pre-`v1.0.0-rc1` Clean-Room & Systems Review

| | |
|---|---|
| **Target** | `relux-works/seallink-spec`, tag `v1.0.0-draft.24`: tag object `d54911cd6e383e234950fcc8861bf9f5e1da5620` → commit **`58ab5b5af4d1a8c1994647e9202e23e1111e4b3e`** → tree **`487552175261ab2c8d2a81c6b785d1ef597ac5d5`**. All three match the brief; `origin/main` is the same commit. `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS verify-tag` → *Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs*. |
| **Date** | 2026-12-07, observations 19:41Z–22:00Z. The GitHub Release was published at 20:33:57Z, during the audit (OPS-1); the local mutation runs finished at 21:42Z (portable) and 21:56Z (full). |
| **Delivery** | Branch `audit/draft24-cold-pre-rc1-7a6ae2d2`. The plain name `audit/draft24-cold-pre-rc1` was pushed by a parallel audit at 20:03Z (`b06051c`), so a suffix was used as the brief requires. Only `audit-artifacts/draft24-cold-pre-rc1/` is added. |
| **Method** | Fresh GitHub clone plus detached worktrees (`-run`, `-vo`, `-probe`, `-unpin`). Nine parallel slice auditors (A, W, D, G clean-room; C, E, F, H, R white-box) plus the lead. <br>• The lead ran every reproduction (speclint, digests, regtest evidence, `floor.json`, mutation, live site), re-verified every BLOCKER against the reference (BLK-1/BLK-2 with lead PoCs in `work/lead/peer/`; BLK-3…BLK-9 by re-running the slice PoCs: `work/lead/lead_rerun_blocker_pocs.log`, `work/lead/lead_rerun_C01_shadow_epoch.log`), and triangulated against the two independent draft.24 clean-room implementations published during the audit (`audit/draft24-cleanroom-go@efbdf6e`, `audit/draft24-cleanroom-rust@c53d242`) and the parallel audit (`audit/draft24-cold-pre-rc1@b06051c`). <br>• 85 PoCs; every finding has a PoC ending in `RESULT: CONFIRMED` (or, for OPS, API/HTTP evidence). A single post-report run of all 85 via `run_all_pocs.py` gave **85/85 exit 0, `RESULT: CONFIRMED`** in 10 min 7 s (`run_all_pocs.log`). Slice reports: `work/<slice>/FINDINGS.md`; lead evidence: `work/lead/LEAD-LOG.md`. |
| **Python** | CPython 3.12.16 venv, `pip install --require-hashes -r tools/requirements-ci.txt` (jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0, jsonschema-specifications 2024.10.1). System CPython 3.14 was not used for any gate run. |

---

## 0. Verdict

**`v1.0.0-draft.24` is NOT a sound baseline for freezing `v1.0.0-rc1` (NO-GO).** All confirmed findings below roll into the combined `draft.25` brief.

**What holds (each reproduced independently; §2–§5):**
- **Python reproducibility.** `PYTHONHASHSEED=1 … speclint.py --strict --require-jsonschema --emit-ndjson` and `PYTHONHASHSEED=42 … --vectors-only` both give `PASS: 0 errors` and the byte-identical **3,414-row** NDJSON **`7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff`**. 0 of 2,981 security/matrix rows contradict their vector's `expected_verdict`/`expected_refusal`; 0 `ok:false`; 0 verdict/refusal invariant violations.
- **The 4 attestation digests are derivable from the text alone** (`normative_tree` `0b9d827c…`, `normative_content` `0f0a2648…`, `vectors_tree` `a1a0c935…`, `live_traces` `3d6570d2…`): lead clean-room script = gate tool = both draft.24 peers = parallel audit. Mini-golden `34687cd6…` and the separate RUNNERS line-1 example `d9c2c214…` reproduce, and only under the intended reading.
- **Governance freeze markers:** `Status: decided` on all 12 decided documents (CONFORMANCE + SPEC-00..07 + 3 PROFILEs; 13/14 normative `.md` with RUNNERS), OQ-006 → blocks `chain-tested` only, 0 open items block `v1.0.0`; 0 broken local links (537); the 4 named closed-schema fields are closed and pinned.
- **ChainView physics:** 0 violations of the 9 RUNNERS.md:134 invariants over 2,721 non-exempt evaluations; 0 positive/UNCERTAIN `allow_malformed_chain`; 26 exempt fixtures all REFUSE; `security-conformance.json` 98,728,486 B = 94.155 MiB < 96 MiB.
- **Mutation:** CI on the exact commit: full **5,492/5,492 (100.0%, 0 exc, 0 tmo)**; portable verifier **3,214/4,034 = 79.67%**, ref **344/1,278 = 26.92%** (37 exceptions, not counted as kills). **Reproduced locally:** full 5,492/5,492, 0 exc/0 tmo (2:12:39, all 11 cells = floor); portable verifier 3,213/4,034 (one scheduling-dependent exception) and ref 344/1,278. `conformance/floor.json`: unknown keys **and** the non-object root `[]` fail closed in **both** `speclint.py` and `mutation_audit.py` (`mutation_audit.py` also rejects `null`, string, `{}`, nested unknown keys and malformed floors: 17/17 variants).
- **Regtest evidence:** `--self-check` PASS; `SHA256SUMS` OK; **21/21** `artifact_sha256` and **21/21** `artifact_content_sha256` recomputed clean-room; **19/19** raw-tx single-SLNK `OP_RETURN`; `final_tip_height = 1375`; the persisted Trace 09 `op_nop_raw_tx_hex` (478 B, `0x7100`) re-hashes to the recorded txid `d02ce7f7…`; `conformance/p2a-regtest/` tree `2e513a72…` untouched since draft.2.
- **rc1 gate (938-scenario dry-run):** `--self-test` PASS; valid distinct Go+Rust attestations PASS; draft.23 H-1 (raw-byte line separators), the `sk-` aliases, M-25 (`rc.10 > rc9`, duplicates rejected, both workflows), M-26 and M-27 are fixed; 41/41 single-byte normative flips and 26 label-line probes fail closed; 0/61 tag-code canaries fire; the triple check (speclint + `--self-check` + `--promoted-from`) passes on a verbatim label-only `v1.0.0`.
- **Live supply chain (after 20:33:57Z):** Release `immutable: true`; `.md` 1,688,321 B `3be9777b…` (= local `build_bundle.py` rebuild) and `.html` 2,303,421 B `c338aeb3…` byte-identical on seallink.org; 17/17 schemas, 10/10 registries, 39/39 decision pages; 0 edge-injection markers; draft.2–draft.23 archive parity; HTTP 200 for curl, Chrome UA, python-requests UA, real Go `net/http`, real Rust reqwest.

**What fails:**
1. **The canonical NDJSON is not derivable from the 41-file corpus.** Neither independent implementation reproduces it: **Go 3,411/3,414** (`cc393a80…`, `status: fail`), **Rust 3,410/3,414** (`2e23af3d…`, `status: fail`). All 5 disputed rows were traced to text/fixture defects that the reference masks with unstated rules (BLK-1, BLK-2, BLK-3). The release headline "**Unanimous Go+Rust Parity**" (tag message, README:4, CHANGELOG:5) is therefore false for draft.24.
2. **Four spec- or reference-level security bypasses introduced or left open by draft.24 fixes:** a TEA-pinned verifier admits a **shadow epoch** forged with only the current role key (BLK-4); the D24-FIX-13 rewrite of SPEC-01:93 makes **sibling-subdomain / cross-port WebAuthn origins** admissible under the text on owner-commands, device statements, invocations and session-open (BLK-5); the new 16,384-entry history cap lets a **compromised hot key permanently brick `0x0c` emergency recovery** (BLK-6); the R23-3 F-16 **emancipation bypass is closed only in code** (BLK-7).
3. **The rc1/release gate fails open twice:** a **tag named `origin/main` replaces the workflows' trust root** (gate, speclint, site builder, signer files) (BLK-8), and **one private key can still attest both Go and Rust** through Ed25519 torsion or RSA exponent aliases (BLK-9).
4. **Draft.24's own security fixes are largely invisible to the dual-impl gate** (H-4): on draft.24-touched verifier lines the portable vectors kill only **55.7%** of mutants (unchanged lines: 83.1%); whole fixes (e.g. F-27 pre-auth gate, F-01 Mode-4 bindings, F-22, F-36, F-16) can be deleted from the reference without changing one canonical byte; the portable floors were **lowered** despite `floor.json`'s "monotonic" description.

| Severity | Count | IDs |
|---|---|---|
| **BLOCKER** | **9** | BLK-1 … BLK-9 |
| **HIGH** | **8** | H-1 … H-8 |
| **MEDIUM** | **15** | M-1 … M-15 |
| **LOW** | **23** | L-1 … L-23 |
| **OPS** (not counted) | 5 | OPS-1 … OPS-5 |

**Calibration (applied uniformly, same as the draft.22/23 reports).** BLOCKER = (a) a canonical row that at least one independent implementation fails because the text contradicts or omits the rule the reference applies; or (b) a false ADMIT / security bypass reachable under the normative text or the reference — including fixes present only in code (draft.23 BLK-3 precedent); or (c) a release gate that fails open (draft.22 BLK-7 / draft.23 BLK-4 precedent). HIGH = canonical rows both peers reproduced only by inferring an unstated rule from vectors/registries/notes, and materially false closure claims. Three slice ratings were raised by the lead under rule (b): H-04→BLK-5, F-03→BLK-6, F-04→BLK-7 (rationale in each block).

---

## 1. Findings

### 1.1 Summary table

| ID | Sev | Title | Primary anchors | Evidence (PoC) | Source |
|---|---|---|---|---|---|
| **BLK-1** | BLOCKER | Canonical row 1075 contradicts the draft.24 SPEC-04:265 boundary (text changed by D24-FIX-09/F-19; vector and reference not) | SPEC-04:265; vec:770 | `lead/peer/poc_row1075_first_error_boundary.py`; `F-…/poc_feh_cutoff_equality.py` | F-01, lead, Go+Rust |
| **BLK-2** | BLOCKER | Rows 2524, 2477, 2516 rest on unstated reference rules applied to self-contradictory draft.24 `log_root_height` fixtures (8 inconsistent cases) | SPEC-05:105, :155–157, :186, :189, :207, :221 | `lead/peer/probe_disputed_rows_reference.py`; `C-…/poc_disputed_rows_d24.py` | C-02, lead, Go+Rust |
| **BLK-3** | BLOCKER | Row 2295 rests on an unstated authorship precedence (missing `prev_input` ⇒ custody break) contradicting SPEC-02:150 | SPEC-02:69, :137, :150; RUNNERS:130; vec:1990 | `F-…/poc_b2inv_idx0_unresolved_prev.py` | F-02, Rust |
| **BLK-4** | BLOCKER | D24-FIX-02 pre-TEA rule (ii): a TEA-pinned verifier ADMITs a forged **shadow epoch** (notary act / release in no public log) | SPEC-05:153, :155(ii), :161, :164 | `C-…/poc_pre_tea_shadow_epoch.py` (+ `lead/lead_rerun_C01_shadow_epoch.log`) | C-01 |
| **BLK-5** | BLOCKER | D24-FIX-13 rewrite of SPEC-01:93 drops `expected_rp_id` as an expected-host source: the text admits sibling-subdomain / cross-port WebAuthn origins on non-auth FIDO2 entry points | SPEC-01:93 (vs 945e99c :90); SPEC-03:190; SPEC-06:24/25/145/146/184 | `H-…/poc_fido2_nonauth_implicit_hosts.py` | H-04 (raised) |
| **BLK-6** | BLOCKER | 16,384-entry history cap on every lineage walk (D24-FIX-09/F-18) lets a compromised hot B_1 key permanently brick `0x0c` recovery | SPEC-04:213, :214, :246(v), :247, :258; SPEC-02:38 | `F-…/poc_history_cap_bricks_0x0c.py`; `check_f03_d23_regression.py` | F-03 (raised) |
| **BLK-7** | BLOCKER | R23-3 F-16 unknown pre-trigger SPK emancipation bypass is closed only in code; a text-literal verifier emancipates while guardians co-hold the adult key | SPEC-04:193, :209; SPEC-03:43 | `F-…/poc_unknown_pretrigger_spk_textgap.py` | F-04 (raised) |
| **BLK-8** | BLOCKER | rc1 gate / site deploy trust root is read by the short name `origin/main`; a tag named `origin/main` replaces gate, speclint, site builder and signer files | release.yml:21,29,31,32,53,109,125; deploy-site.yml:7-10,45-56,96,150,166,216-255; CONFORMANCE.md:68 | `R-…/poc_origin_main_tag_shadow.py`; `lead/ops/ruleset_*.json` | R-01, lead |
| **BLK-9** | BLOCKER | Key separation still fails open: Ed25519 torsion alias / RSA exponent alias let one key attest Go+Rust and the release key attest one | CONFORMANCE.md:68, :107; CHANGELOG.md:27; verify_rc1_gate.py:483-536 | `R-…/poc_key_material_alias.py` | R-02 |
| H-1 | HIGH | Row 3201 (off-curve `nostr.names.<other>` → `NAME_VALUE_INVALID`) has no normative basis; SPEC-03:23 says only `"_"` is read | SPEC-03:23, :43; SPEC-02:138 | `A-…/poc_l2_nostr_other_offcurve_unstated.py`; `H-…/poc_nostr_names_other_curve_unstated.py` | A-02, H-01 |
| H-2 | HIGH | SPEC-06:69 `agent/session` debit rules contradict `registry/constraints.json:75/:87` and PROFILE-agent:106; row 3189 holds only under the registry; `halt` is an unbounded zero-debit write path | SPEC-06:69; constraints.json:75,87; PROFILE-agent:106; SPEC-00:113 | `E-…/poc_spec06_quota_binding_stale.py`; `G-…/poc_session_halt_checkpoint_debit.py`; `E-…/poc_halt_zero_debit_flood.py` | E-01, G-01, E-04, both peers |
| H-3 | HIGH | Warm-handover rows 3141/3142 need an unstated "persist authenticated predecessor heads" rule; RUNNERS promises `ancestor_log_ids` that both closed schemas reject | SPEC-05:186, :189; SPEC-06:212; RUNNERS:105, :180 | `A-…/poc_l1_warm_pred_head_persistence_unstated.py`; `C-…/poc_runners_logheadseed_ancestor_ids.py` | A-01, A-07, C-05, W-06, peers |
| H-4 | HIGH | Draft.24 security fixes are not pinned by the portable vectors that qualify Go/Rust; portable floors lowered; "non-vacuous" vector claims false | CONFORMANCE §4 (`vectors -> dual-impl`); floor.json; CHANGELOG:7,11,13,15,16,21 | `lead/poc_d24_hardening_unpinned_by_vectors.py`, `lead/poc_mode4_bindings_unpinned.py`, `lead/vo_survivors_vs_d24_diff.py`, `C-…/poc_d24_fix_mutants_survive.py`, `E-…/poc_f27_named_recipient_gate_unpinned.py`, `F-…/poc_d24_fixes_unpinned.py`, `D-…/poc_d0{2,3,4,5}_*.py` | lead, C-03, E-03, E-06, F-06, D-02..05, A-06, W-05 |
| H-5 | HIGH | F-31 session-quota debit: text, vectors and reference disagree; red-team F-31(b) multi-capability bypass still open | SPEC-06:195; CHANGELOG:21 | `E-…/poc_session_quota_multicap_bypass.py`; `A-…/poc_f31_session_quota_debit_contradiction.py` | E-02, A-03 |
| H-6 | HIGH | SPEC-03 auth/owner error precedence: 7/9 two-fault probes diverge; D24-FIX-15 "exact error-precedence parity" is false | SPEC-03:178–190; RUNNERS:170, :176, :177 | `H-…/poc_spec03_auth_precedence.py` | H-02 |
| H-7 | HIGH | RUNNERS:84 (new) says per-step `executor_cfg: null` = omission; RUNNERS:266 says null overrides; rows 1967/1687 depend on :266 | RUNNERS:84, :266; SPEC-06:190 | `A-…/poc_runners84_vs_266_step_executor_cfg_null.py` | A-04, parallel M3 |
| H-8 | HIGH | Row 3195: nothing orders `WIRE_SIGNATURE` vs `CRED_ISSUER_CLOSED` in `verify_issuer_role_at_height` | RUNNERS:213; SPEC-05:121, :142; SPEC-06:156 | `A-…/poc_issuer_role_m7_precedence.py` | A-05 |
| M-1 | MED | RUNNERS:313 asserts `critical_scope: "critical_forward_only"`; all 5 vectors carry `"forward_only"` (a token absent from the corpus) | RUNNERS:313, :381; ledger:451–483 | `W-…/poc_opreturn_criticality_scope_value.py` | W-01, parallel M1, lead |
| M-2 | MED | `fido2_wire_checks` refusal code now taken from `<expected_refusal>`, present on 0/45 items; 3 new init-failure rows map to `ORIGIN_UNVERIFIED` under RUNNERS:208 | RUNNERS:285 (vs 945e99c:279), :208; SPEC-01:72, :92 | `W-…/poc_fido2_wire_refusal_code_source.py` | W-02 |
| M-3 | MED | `eq-uint53-int-pred-invalid-fail` expects FAIL but both stated `eq` match rules evaluate `{eq:100}` on 100 to TRUE | SPEC-01:177; constraints.json:11; RUNNERS:326 | `W-…/poc_predicate_invalid_operand_match.py` | W-03 |
| M-4 | MED | 9 ADR *Decision* statements in 8 ADRs contradict the draft.24 corpus (D24-FIX-17 "fixed all" is false) | ADR-007/011/020/023/025/026/027/032 | `G-…/poc_adr_decision_d24.py` | G-02, parallel L1–L3 |
| M-5 | MED | RUNNERS lags draft.24 SPEC rules: statement-head cross-class keying and the 6-tuple migration watermark; reference silently applies registration-less legacy seeds | SPEC-03:102; SPEC-06:212; SPEC-07:43; RUNNERS:107, :178, :181, :217, :267 | `G-…/poc_statement_head_crossclass.py`; `E-…/poc_migration_watermark_key_arity.py` | G-03, E-05, parallel M2 |
| M-6 | MED | `H_policy(owner_policy)` undefined; row 3165 holds only under an unstated mapping | SPEC-02:138; SPEC-03:36, :43 | `A-…/poc_l2_mofn_hpolicy_undefined.py` | A-08, F-09(b) |
| M-7 | MED | New contract key-disjointness rule (SPEC-05:43) vs its scope (SPEC-05:28); unchanged rows 1080/1245 | SPEC-05:28, :43 | `A-…/poc_assent_selfcontract_disjointness_scope.py` | A-09 |
| M-8 | MED | SPEC-03:178's NameStr branch captures bare-host `service_id`s: an apex fallback in the text that the reference refuses | SPEC-03:178; SPEC-01:93 | `H-…/poc_fido2_bare_host_namestr_fallback.py` | H-03 |
| M-9 | MED | Unstated `ceiling == 0` rule refuses a 0-debit emergency `halt` | SPEC-06:69; PROFILE-agent:106 | `E-…/poc_zero_ceiling_halt_refused.py` | E-07 |
| M-10 | MED | Guardian `link.grant` policy-key overlap → `GUARDIAN_INACTIVE` exists only in code | SPEC-04:86, :104 | `F-…/poc_guardian_policy_overlap_textgap.py` | F-05 |
| M-11 | MED | Tier-2 historical `at_height` / stop-at-`h_seg` not expressible in the closed runner ABI (0/169 rows) | PROFILE-artifact:71; SPEC-02:153; RUNNERS:248 | `F-…/poc_tier2_at_height_abi_gap.py` | F-07, both peers |
| M-12 | MED | CHANGELOG/vector note claim "earliest `h_seg`"; text and reference use per-segment latest; no vector discriminates | CHANGELOG:19; SPEC-02:153; vec:2842 | `F-…/poc_hseg_earliest_claim.py`; `D-…/poc_d04_*.py` | F-08, D-04 |
| M-13 | MED | 3 non-exempt `d17-logic-log-cp-*` negatives omit `value_sat` on both `0x14` outputs; named conditions not isolated | RUNNERS:129; SPEC-02:267 | `D-…/poc_d01_slnk_value_sat_missing_nonisolating.py` | D-01, parallel M5 |
| M-14 | MED | `d13-blk2-shadow-branch-via-vout2-refuse` also fails Witness Profile W; outcome depends on an unstated W-vs-spine order | SPEC-02:203; RUNNERS:180; SPEC-05:177 | `D-…/poc_d06_shadow_branch_vout2_unbound_witness.py` | D-06 |
| M-15 | MED | Mode-4 continuation predicate differs between raw and structured representations; structured path skips the handover-fields-first rule | SPEC-05:221, :225, :227 | `C-…/poc_mode4_bindings_unvectored.py`, `poc_mode4_structured_eol_precedence.py` | C-04, Rust peer |
| L-1 | LOW | `conformance/floor.json` duplicate keys fail open in both tools (a trailing duplicate `mutation_min_sites` with zeros → `PASS: 0 errors`) | floor.json; speclint.py:3037; mutation_audit.py:1965 | `lead/probe_floor_json.py` | lead |
| L-2 | LOW | CONFORMANCE §4.1 `\`` inside single-backtick spans breaks under CommonMark/GFM (`<bare>` parses as HTML); SPEC-01:35/:47 unescaped `\|` in table cells | CONFORMANCE.md:87,88,94,97 | `G-…/poc_conformance41_codespans.py` | G-04, parallel L4 |
| L-3 | LOW | 11 `Evidence / Maturity` headers frozen at pre-dual-impl values; label-only promotion cannot change them (R23-6 H-2 residue) | SPEC-00:116–121; CONFORMANCE.md:70 | `G-…/poc_maturity_header_freeze.py` | G-05 |
| L-4 | LOW | GUIDE-01 bump: claimed as a promotion fail-closed control, absent from the normative text; the self-test assertion is vacuous (bump is enforced only by speclint's stale-version lint) | CONFORMANCE.md:70; CHANGELOG:7,28; verify_rc1_gate.py:1387-1418 | `G-…/poc_guide01_promotion_text.py`; `R-…/poc_selftest_guide01_vacuous.py` | G-06, R-05 |
| L-5 | LOW | Clean-room reader allowlist enumerated two ways (`floor.json` only at CONFORMANCE:78) | CONFORMANCE.md:64, :78; OPEN-QUESTIONS:21; RUNNERS:8 | `G-…/poc_cleanroom_allowlist.py` | G-07 |
| L-6 | LOW | Published wording drift: OQ-006 headline, "12 forbidden schemes" (16), "23 draft iterations", uncited R23-6 M-4, D24-FIX-13 vector location, "Unanimous Go+Rust Parity" | README:4,5,76; CHANGELOG:5,7,22; decisions/README:7; release.yml:406 | `G-…/poc_published_claims_d24.py`; `lead/peer_draft24_triangulation.txt` | G-08, lead |
| L-7 | LOW | RUNNERS:81 host-payload contract cannot be expressed in the closed ABI for 11 runner×action pairs | RUNNERS:81, :256 | `A-…/poc_runners81_host_payload_abi_gaps.py` | A-10, parallel M4 |
| L-8 | LOW | Row 3136: Profile W has no stated position in `verify_log_fraud` (RUNNERS §3.3 has no row) | SPEC-05:221; RUNNERS §3.3 | `A-…/poc_l1_mode4_eol_p2a_vs_profile_w.py` | A-11 |
| L-9 | LOW | Editorial residue in normative text: private helper names (`_party_matches_actor`, `_rp_id_matches_service`), phantom "Step 11e", incomplete `journal=None` classification, SPEC-01:74 vs 3 ADMIT rows, PROFILE-artifact:59 dual code, SPEC-05:225 "six" vs seven | SPEC-04:265; SPEC-03:181; PROFILE-mail:110; RUNNERS:95; SPEC-01:74; SPEC-05:225 | `A-…/poc_editorial_residue_d24.py`; `H-…/poc_fido2_rp_text_editorial.py`; `F-…/poc_low_text_hygiene.py` | A-12, H-06, F-09, C-09 |
| L-10 | LOW | `negative_signaturesets` module gating still unstated (3 `webauthn-fido2` entries) | RUNNERS:282, :88 | `W-…/poc_sigset_module_gating.py` | W-04 |
| L-11 | LOW | `ipfs://` "valid CIDv1" checked by regex only (R23-3 F-09 item 7 claimed closed) | SPEC-01:237 | `H-…/poc_ipfs_cidv1_regex_only.py` | H-05 |
| L-12 | LOW | Export denylist uses Unicode `str.lower()` (U+212A → `k`); text says ASCII | SPEC-07:30 | `H-…/poc_spec07_unicode_lowercase.py` | H-07 |
| L-13 | LOW | Transport-endpoint rules enforced but unstated; honest `ssh://git@host` refused; result depends on scheme case | SPEC-01:235 | `H-…/poc_transport_endpoint_unstated_rules.py` | H-08 |
| L-14 | LOW | No positive FIDO2 vector with `rp_id = localhost`; local-dev flag is not a runner input | SPEC-01:93 | `H-…/poc_localhost_positive_coverage.py` | H-09 |
| L-15 | LOW | `check_continuity()` returns `JOURNAL_LOST` for a witness ahead of the store; text says `JOURNAL_FENCED` | SPEC-06:215 (4)(6) | `E-…/poc_continuity_witness_ahead_code.py` | E-08 |
| L-16 | LOW | Session-close +3600 exemption still unvectored; the vector named for it uses +300 | SPEC-06:182, :189 | `E-…/prior_d23_E/poc_session_close_clock_unvectored.py` | E-09 |
| L-17 | LOW | `NameHistoryCursor` cannot carry the `block_hash` same-height continuation must match | PROFILE-artifact:68; profile-artifact.schema.json:130 | `F-…/poc_cursor_block_hash_gap.py` | F-10, Rust peer |
| L-18 | LOW | Fixture realism residue: 2 positives with unmaterialized lineage SLNK frames, 5 positives with unbound witnesses (incl. `d7-6a` `0x12` W-anchor), `allow_malformed_chain` on 3 fixtures that violate no invariant | RUNNERS:129, :134 | `D-…/poc_d0{7,8,9}_*.py` | D-07, D-08, D-09 |
| L-19 | LOW | Public inputs raise `AssertionError` in the pre-TEA branch of `verify_log_checkpoint` | seallink_verifier.py:11359, 13284 | `C-…/poc_pre_tea_assert_crash.py` | C-06 |
| L-20 | LOW | TEA+2 vector refuses only for missing proofs (forged `prev_checkpoint_id` with valid proofs ADMITs); superfluous-proof rule not applied on the reorg path | SPEC-05:158, :188, :195, :197 | `C-…/poc_tea_plus2_vector_nonisolating.py`, `poc_superfluous_proof_reorg_path.py` | C-07, C-08 |
| L-21 | LOW | `deploy-site.yml` default-version resolution still uses git version sort (M-25 sibling) | deploy-site.yml:64-70; CHANGELOG:28 | `R-…/poc_deploy_default_version_order.py` | R-03 |
| L-22 | LOW | Promotion pins neither `conformance/p2a-regtest/` nor the regtest runner; "complete byte identity" overstated | CONFORMANCE.md:70; release.yml:407 | `R-…/poc_promotion_regtest_unpinned.py` | R-04 |
| L-23 | LOW | Gate accepts a final tag without `--promoted-from`; draft.21/22 `deploy-site.yml` remain dispatchable on their tag refs and omit it | CONFORMANCE.md:70; verify_rc1_gate.py:1176-1189 | `R-…/poc_old_workflow_final_without_promotion.py` | R-06 |

(`vec:N` = `vectors/security-conformance.json` line N; `A-…` = `work/A-security-rows-cleanroom/`, etc.; NDJSON row numbers refer to the 3,414-row canonical file `work/lead/runs/canonical_full_seed1.ndjson`.)

### 1.2 BLOCKER details

#### BLK-1 — Canonical row 1075 contradicts the draft.24 `first_error_height` boundary

- **Text.** SPEC-04:265 (draft.24, edited by `D24-FIX-09` / `F-19`): "`first_error_height` bounds history walks for superseded `B_1` at `H > cutoff` (`cutoff = h_13 + D` …, requiring superseded `B_1` to satisfy **strict `first_error_height > cutoff`** …)". The draft.23 sentence (945e99c, same item) read "requiring superseded `B_1` to be complete strictly `< cutoff`", i.e. `first_error_height >= cutoff`.
- **Vector.** `d11-0x13-first-error-height-at-exact-deadline-isolated-admit` (vec:770, NDJSON 1075): `h_13 = 749600`, `D = 144`, `first_error_height = 749744` (equality); expected `ADMIT_AUTONOMOUS`; note "first_error_height == h_13 + D does NOT taint matured B_2".
- **Reference.** `win_end_r = min(pending_reb["deadline"] - 1, eval_h)` then `first_error_height > win_end_r` (`seallink_verifier.py:7648-7653`, `:5786-5806`), i.e. `>= h_13 + D` — the draft.23 semantics.
- **Evidence.** `work/lead/peer/poc_row1075_first_error_boundary.log`: reference 749743 → `REFUSE ORIGIN_STATUS_INCOMPLETE`, 749744 → `ADMIT_AUTONOMOUS`, 749745 → `ADMIT_AUTONOMOUS`; text demands REFUSE at 749744. **Go and Rust both emit `REFUSE ORIGIN_STATUS_INCOMPLETE` (ok:false).**
- **Fix.** Restore `first_error_height >= cutoff` in SPEC-04:265 (sufficient, since cancels/intercepts are confined to `[h_13, h_13+D)`, SPEC-04:256); or flip row, reference and note together.

#### BLK-2 — Rows 2524, 2477, 2516: unstated reference rules on self-contradictory `log_root_height` fixtures

- **Text.** SPEC-05:105/:155/:189: `log_root_height` is "defined strictly and uniquely as `h_cp1`, the confirmed block height of the root log `L_0`'s `seq == 1` `0x14` checkpoint transaction", persisted "mandatorily in every `FencedJournal` `log-head` entry, `LogHeadSeed`, and `TrustedEpochAnchor`"; :157 "verifiers MUST propagate … `log_root_height` (`h_cp1` of `L0`) … through every hop"; :186 warm walk "failing closed `CHAIN_FRAME_INVALID` if ANY interior persisted terminal head is absent or mismatched"; :189 (new in draft.24) same-seq equivocation "is mandatory for BOTH `is_head = true` and `is_head = false`".
- **Rows.**
  - **2524** `d19-mc5-fraud-target-sid-journal-head-admit`: the L1 head seed stores its own height 749220 as `log_root_height`; the L0 head says 749200. Canonical ADMIT; **Go and Rust `REFUSE CHAIN_FRAME_INVALID`**.
  - **2477** `d19-mc5-sri-cross-handover-tea-admit`: the TEA *is* L0's seq-1 checkpoint (tx at 749200) but declares 749980. Canonical ADMIT; **Go `CHAIN_FRAME_INVALID`**, Rust ADMIT (TEA trusted).
  - **2516** `d19-mc5-fraud-authcp-exf-eq-seq-admit`: the persisted head claims `max_seq` 2 with seq 1's `checkpoint_state_id` (43aaae94…); `cp_prev` is the genuine seq 2 (15859cb7…). Canonical ADMIT; **Rust `REFUSE LOG_COMPROMISED`** (applies :189), Go ADMIT.
- **Reference.** `work/lead/peer/probe_disputed_rows_reference.log`: row 2524 ADMITs with the interior head at 749220 (tagged), 749200 (corrected), **1**, and with the root head lying (749999) — persisted `log_root_height` is never compared; row 2477 ADMITs with TEA `log_root_height` 749980, 749200 or 1. Slice C (`C-…/poc_disputed_rows_d24.log`): for 2516 the reference's own `log_checkpoint(cp_prev, is_head=False)` on the same pair refuses `LOG_COMPROMISED`, but `verify_log_fraud`'s `_auth_cp` skips the journal equivocation check.
- **Provenance.** The draft.23 fixtures for 2524/2477 had no `log_root_height`; the wrong values entered with the D24-FIX-02/07 fixture regeneration. Inventory (`C-…/inventory_log_root_height.log`): **8** provably inconsistent cases (7 declarations contradict the proven root seq-1 tx, 2 lineages with conflicting heads), 3 of them ADMIT rows (2524, 2477, `d19-dec1b-stateful-jump-with-proof-admit`).
- **Fix.** Correct the fixtures (the Rust peer's single-field corrections reproduce 3,414/3,414 and `7e6c63f7…`); state in SPEC-05 §6 (a) whether persisted/TEA `log_root_height` values are cross-checked (fail closed on conflict), (b) what "mismatched" means at :186, (c) whether `verify_log_fraud` applies the :189 equivocation check.

#### BLK-3 — Row 2295: unstated authorship precedence

- **Text.** SPEC-02:150 "an unresolved `unknown_unspent_spk` previous policy MUST fail closed `NAME_HISTORY_UNAVAILABLE` rather than silently returning `false`"; SPEC-02:69/:137 "NEVER `unknown_unspent_spk` when spent"; RUNNERS:130 a present witness "is authoritative".
- **Vector.** `d19-mc3-b2inv-idx0-authorship-guard-rejected` (vec:1990, NDJSON 2295): B_2's FIRSTUPDATE output is spent yet labelled `unknown_unspent_spk`; the transfer omits `prev_input`; the materialized witness `[DER…01, pk]` has HASH160(pk) = the FIRSTUPDATE program. Canonical `ADMIT_AUTONOMOUS`.
- **Evidence.** `F-…/poc_b2inv_idx0_unresolved_prev.log`: reading (a) (SPEC-02:150) → `ORIGIN_STATUS_INCOMPLETE` (= **Rust**); reading (b) (witness authoritative) → the reference itself gives `ORIGIN_BINDING_INVALID`; the canonical ADMIT arises only from `_owner_authorship_status` returning "no" on a missing `prev_input` before the unknown-policy check. Go ADMITs.
- **Fix.** Rebuild the fixture coherently (Rust's proposal or label the output `unsupported_script`) and specify in SPEC-02 §3.3 how a NAME_UPDATE without `prev_input` is classified, failing closed before custody classification.

#### BLK-4 — D24-FIX-02 pre-TEA rule (ii) admits a shadow epoch

- **Text.** SPEC-05:155(ii): an "*Earlier pre-TEA epoch* … authenticated via its own confirmed `0x14` spine back to `cp_item.genesis_seal_outpoint` (**cryptographically pinned by `cp_item.log_id`**) … + valid `link.<role>` signature at `h_item` + freeze/fraud checks"; :161 `predecessor_terminal_denials_root` is forbidden at `seq >= 2`; :164 "verifiers defending against an issuer operating an unannounced shadow `0x14` log MUST pin `expected_log_id` (or `TrustedEpochAnchor`)".
- **Defect.** For a successor epoch at seq ≥ 2, `log_id` cannot be recomputed from the evidence the text requires, so the reference sets `skip_log_id_recompute = True` (`:11365`) and walks the item's spine back to whatever genesis the checkpoint declares (`:11546`), with `trusted_epoch_anchor=None` and no `checkpoints_proof` (`:13297`, `:13365-13366`).
- **Attack.** Lineage L0 → L1 → L2 → L3; TEA = L3 seq 1 with `ancestor_log_ids` [L0, L1, L2]; head = genuine L3 seq 2. Holding **only the current `link.notary`/`link.release` key**, the attacker funds G′, broadcasts S1 (`0x14`, junk commitment) spending G′ and S2 spending (S1, 1) with a seq-2 checkpoint `{log_id: L1, predecessor_log_id: L0, genesis_seal_outpoint: G′, batch_root ∋ secret item}`.
- **Evidence.** `C-…/poc_pre_tea_shadow_epoch.log`, re-run by the lead (`work/lead/lead_rerun_C01_shadow_epoch.log`): notary and release runners → `attack_tea_shadow_seq2 → ADMIT`; controls: `expected_log_id` cold chain → `CHAIN_FRAME_INVALID`, seq-1 shadow → `CHAIN_FRAME_INVALID`, genuine L1 seq 2 → ADMIT. A TEA-pinned verifier — the configuration :164 recommends *against* shadow logs — accepts acts that exist in no public log. 0/532 log vectors reach this branch; the Rust peer independently notes the missing "epoch-opening evidence".
- **Fix.** Require authenticated epoch-opening evidence for non-root pre-TEA epochs at seq ≥ 2 (present the epoch's seq-1 checkpoint / predecessor terminal `denials_root` so `log_id` is recomputed and the spine must reach the committed genesis, or carry per-ancestor `(genesis_seal_outpoint, predecessor_terminal_denials_root)` in the TEA); add the shadow negative and a positive vector.

#### BLK-5 — D24-FIX-13 removed the FIDO2 expected-host source for non-auth entry points

- **Text.** draft.23 SPEC-01:90: exact host check "whenever a domain verifier knows the exact expected host(s) (`expected_hosts`, derived from `executor_cfg.expected_hosts`, **`expected_rp_id`**, or parsed `service_id` host) … preventing sibling-subdomain, apex-domain, and cross-port WebAuthn origin replay". draft.24 SPEC-01:93: "derived from `executor_cfg.expected_hosts`, parsed `service_id` origin …, or `expected_rp_id` **strictly when `service_id` is a `NameStr`**". Owner-commands, device statements, invocations and session-open carry no `service_id` (SPEC-03:190; SPEC-06:24/25/145/146/184 say only "explicit local FIDO2 `expected_rp_id` + exact `expected_hosts`", and three canonical ADMIT rows supply no `expected_hosts`).
- **Effect.** A text-conforming verifier without configured `expected_hosts` has no expected host for these objects, so only the rp_id-suffix rule (SPEC-01:93(b)) applies: an assertion produced at `https://evil.<rp_id>` (attacker-held sibling subdomain) or `https://<rp_id>:8443` is accepted on L2 owner-commands and device statements.
- **Evidence.** `H-…/poc_fido2_nonauth_implicit_hosts.log`: canonical L2 `keyholder-halt` owner-command and a config-section statement re-signed with the vector keys from those origins → reference `REFUSE WIRE_SIGNATURE` (unstated default `expected_hosts = {eff_rp}` at `seallink_verifier.py:5317, 15585, 15736, 16281, 16541, 18488`); text-literal verifier → ADMIT (4/4 probes).
- **Rating.** Slice H rated HIGH; raised to BLOCKER under calibration (b): a regression in the text to be frozen that admits the exact origin-replay class SPEC-01 claims to prevent, with the reference safe only through an unstated rule (draft.23 BLK-3 precedent).
- **Fix.** Restore `{expected_rp_id}` (default port) as the expected host for FIDO2 objects without `service_id`; keep "never fall back" for URI `service_id`s; add a subdomain-origin REFUSE vector per entry point.

#### BLK-6 — The 16,384-entry history cap bricks `0x0c` emergency recovery

- **Text.** SPEC-04:258 "apply the consensus `max_name_history_entries = 16384` prefix bound consistently across every lineage walk"; SPEC-04:214 (truncation inside `pending_rec` → INCOMPLETE) and :246(v) (truncated `b2_reg` at `h_13` → `ORIGIN_STATUS_INCOMPLETE`); SPEC-02:38 the cap is **permanent**. Against: SPEC-04:213 "MUST **NEVER** block … a valid `0x0c` recovery" and :247 "a compromised hot `B_1` key can NEVER … brick `0x0c` emergency recovery".
- **Attack.** (a) With B_1's hot key, push B_1 past 16,384 updates → every later pending-`0x0c` window fails. (b) Pre-build an attacker-owned B_2 with > 16,384 updates; after compromising the hot key, one `T_offer` + consented `0x13` makes rule (v) fail closed at `H = h_13`; the automaton stops and the disposer+arbiter `0x0c` intercept is never reached.
- **Evidence.** `F-…/poc_history_cap_bricks_0x0c.log` (spec-sanctioned `max_history_steps` override): (a) `d19-dec3b-hostile-b1-0x15-does-not-brick-0x0c-recovery-admit` cap 3 → ADMIT, cap 2 → `REFUSE ORIGIN_STATUS_INCOMPLETE`; (b) `d11-0x13-0x0c-intercept-phase3-wins-no-burn` + 2 B_2 updates: cap 4 → ADMIT (`id/alice-rec`), cap 3 → INCOMPLETE. `check_f03_d23_regression.log`: the draft.23 reference ADMITs every case — **new in draft.24** (D24-FIX-09 added the cap to `_binding_history_ok_until`).
- **Rating.** Slice F rated HIGH; raised to BLOCKER under calibration (b): it defeats the protocol's stated guarantee against the exact threat (hot-key compromise) recovery exists for, permanently, in both the reference and the text's cap rule; variant (b) is instantaneous once prepared.
- **Fix.** An over-cap `b2_reg` makes the `0x13` inert (not INCOMPLETE); an over-cap B_1 forfeits the `0x10` veto rather than blocking maturity; resolve the SPEC-04:213/:247 vs :258 contradiction; one vector per variant.

#### BLK-7 — R23-3 F-16 emancipation bypass closed only in code

- **Text.** SPEC-04:193 requires the emancipated policy to share zero x-coordinates with "any pre-trigger guardian update … or childhood `0x0c` owner policy" — silent on hidden (`unknown_unspent_spk`) policies; the only unknown-SPK fail-closed rules (SPEC-04:209, SPEC-03:43) cover `0x0c` targets that publish role keys. CHANGELOG D24-FIX-09 claims "closed unknown pre-trigger SPK emancipation bypass (`F-16`)".
- **Scenario.** `d14-b10-emancipation-majority-exact-time-boundary-admit` + one pre-trigger B_1 guardian transfer to an unspent 2-of-3 P2WSH containing the adult key K_a: a text-literal verifier extracts no keys from the hidden policy and emancipates — the guardians co-hold (and can alone spend) the "emancipated" adult's binding.
- **Evidence.** `F-…/poc_unknown_pretrigger_spk_textgap.log`: reference — published ADMIT_AUTONOMOUS; known disjoint policy ADMIT; known policy containing K_a → `GUARDIAN_TRANSFER_PENDING`; same output labelled unknown → `ORIGIN_STATUS_INCOMPLETE`. `mutcheck f16`: reverting the fix flips **0/434** rows.
- **Rating.** Slice F rated HIGH; raised to BLOCKER under calibration (b) (security bypass reachable under the frozen text; fix exists only in code).
- **Fix.** State in SPEC-04 §5.1 that an unknown pre-trigger or childhood-`0x0c` policy → `ORIGIN_STATUS_INCOMPLETE` until revealed; add a vector.

#### BLK-8 — A tag named `origin/main` replaces the workflows' trust root

- **Anchors.** `release.yml:24` "Stage trusted gate/linter scripts, signers, and hash-pinned deps strictly from origin/main" (`:29` `git show "origin/main:tools/${f}"`, `:31` ALLOWED_SIGNERS, `:32` requirements, `:53/:125` `merge-base … origin/main`, `:109` implementer-signers, `:21` `fetch-depth: 0`); `deploy-site.yml:7-10` "…extracted strictly via `git show origin/main:...` … (complete tag isolation)" (same reads at `:53/55/56/96/150/166`, build at `:216-226`, deploy with `CLOUDFLARE_API_TOKEN` at `:238-255`); CONFORMANCE.md:68 "verified against `origin/main:conformance/implementer-signers`". gitrevisions(7): `refs/tags/<refname>` is tried before `refs/remotes/<refname>`; actions/checkout with `fetch-depth: 0` fetches `+refs/tags/*:refs/tags/*`.
- **Exposure (lead, `work/lead/ops/ruleset_*.json`).** The only tag ruleset ("Protect immutable release tags") covers `refs/tags/v*`; the `production` environment has a `v*` tag branch policy and no reviewers. Any account with write access (including bot tokens) can push a lightweight tag `origin/main`; none exists today (`git ls-remote --tags`; nothing was pushed by this audit).
- **Evidence.** `R-…/poc_origin_main_tag_shadow.log` (local bare origin, verbatim workflow `run:` blocks under `bash -e`): control without the tag → gate exit 1; with the tag → `release.yml` stage/verify/gate exit 0 running attacker gate code (only `warning: refname 'origin/main' is ambiguous.`); `deploy-site.yml` stage/resolve/gate/build exit 0 and `site/index.html` = attacker page. An attacker-signed tag also passes `git tag -v` through the shadow `ALLOWED_SIGNERS`. Pattern present since draft.18 (deploy) / draft.22 (release).
- **Fix.** `git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main` and use only that fully-qualified ref; fail the job if any `refs/tags/origin/*` exists; extend the tag ruleset to all tags.

#### BLK-9 — Key-material aliases beyond `sk-`

- **Anchors.** CONFORMANCE.md:68 "distinct extracted signing SSH public keys (`go_signing_pubkey != rust_signing_pubkey`, neither appearing in `ALLOWED_SIGNERS`)"; :107 "…cross-key-type aliases … sharing identical underlying cryptographic key material!"; CHANGELOG.md:27 "extract canonical underlying cryptographic keys across all 7 allowed SSH key types … closing `BLK-4`". `verify_rc1_gate.py:497-501` compares Ed25519 by raw 32-byte encoding; `:526-535` RSA by `(e, n)`.
- **Evidence.** `R-…/poc_key_material_alias.log`: controls C1 (same plain key) and C2 (draft.23 `sk-` alias) exit 1; **A1** go = `ssh-ed25519 K`, rust = `K+T` (T of order 2; OpenSSH verifies cofactorless) → `OK: Non-draft RC/Final gate passed`; **A2** release key R attests rust as `R+T` → OK; **A3** RSA go `(n,e)`, rust `(n, e+λ(n))` with byte-identical signature → OK. Harness G6: 6 UNEXPECTED; an Ed25519 identity-point key also admits a key-less attestation (S45).
- **Fix.** Decode Ed25519/Ed25519-sk points, reject non-canonical encodings and points outside the prime-order subgroup, compare canonical encodings; identify RSA by modulus `n` (reject reuse across principals and against ALLOWED_SIGNERS) or drop `ssh-rsa`; add self-test controls.

### 1.3 HIGH details (condensed; full blocks in the slice FINDINGS)

- **H-1 (A-02, H-01).** SPEC-03:23 `nostr`: "Only `"_"` is read. **Strictly zero protocol authority**"; SPEC-03:43 disjointness covers "`names._` strictly — never arbitrary `names.<other>`"; SPEC-02:138's `NAME_VALUE_INVALID` causes are UTF-8/size/JCS/schema/disjointness; `XOnlyPubkey64` is pattern-only. Yet `d24-fix13-f10-nostr-other-offcurve-refuse` (row 3201) expects `REFUSE NAME_VALUE_INVALID`; removing only the `names.<other>` curve loop from the reference flips it to ADMIT. Both peers pass by following the vector note. Fix: state the curve rule (SPEC-03 §1.1, SPEC-02:138, PROFILE-artifact:71) or re-expect ADMIT.
- **H-2 (E-01, G-01, E-04).** SPEC-06:69 (clauses unchanged since draft.23) "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` ONLY when `unit == "starts"`" and "`seallink/duration` … failing closed if absent"; registry `constraints.json:75` now charges `checkpoint` 1 start, `:87` gives `halt` zero duration; PROFILE-agent:106 agrees with the registry. Row 3189 (`d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered`): SPEC-06 per-step `[ADMIT, QUOTA_EXCEEDED, QUOTA_EXCEEDED]` vs canonical `[ADMIT, ADMIT, QUOTA_EXCEEDED]`. SPEC-00:113 "If prose, schemas, registries, and test vectors disagree, the specification release is defective." Both peers flagged it and chose the registry. Sibling E-04: 40/40 zero-debit `halt`s admitted, each appending a reservation (F-42 flooding rationale unaddressed).
- **H-3 (A-01, A-07, C-05, W-06).** Rows 3141/3142 (`d24-fix05-warm-ho-interior-ancestor-*`): step 1 re-verifies L2 with no chain and expects `CRED_ISSUER_CLOSED`/`LOG_COMPROMISED` from L1's freeze/closure, which requires L1's head to have been persisted by step 0's cold walk; only the verified head itself has a stated write rule (SPEC-05:189, SPEC-06:212, RUNNERS:180). Under the literal text step 1 refuses `CHAIN_FRAME_INVALID`. RUNNERS:105/:180 also list `ancestor_log_ids` on `LogHeadSeed`/persisted heads; both closed schemas reject it (`WIRE_MEMBER`) and the reference never writes it. Fix: state predecessor-head persistence; drop or add `ancestor_log_ids` consistently.
- **H-4 (lead + C-03, E-03, E-06, F-06, D-02..D-05, A-06, W-05).** CONFORMANCE §4 qualifies Go/Rust only by "byte-identical canonical NDJSON output" over the 9 suites. Evidence that draft.24's fixes are not in that oracle:
  - CI portable reports (run 47811570039, downloaded): mutants on **draft.24-touched** verifier lines are killed **283/508 = 55.7%** vs **2,931/3,526 = 83.1%** on unchanged lines (boundary 51.1/92.2, logic 66.2/84.9, refusal-return 42.4/76.9, wrong-code 53.8/87.1) (`lead/vo_survivors_vs_d24_diff.log`).
  - Whole-fix deletions leave `7e6c63f7…` byte-identical: D24-FIX-12 F-27 pre-auth closure gate (`_backing_grant_preauth_ok` → True; reference self-test fails) (`lead/poc_d24_hardening_unpinned_by_vectors.individual.log`); each single D24-FIX-04 Mode-4 binding (role / `prev_log_outpoint` / `seq` "never a replay" guard) (`lead/poc_mode4_bindings_unpinned.log`); 9/10 log-fix reversion mutants incl. F-01, F-22 same-block, F-22 K1 window, F-36 (3 of them also survive the reference's own `self_test()`) (C-03); 6 slice-F fixes F-02/F-03/F-15/F-16/F-17/F-20#3 flip 0 rows (F-06); 3 D24-FIX-11 verdict/termination rules (E-06).
  - Regression vectors that do not discriminate their fix: the F-05 forged-header vector is refused even by an F-05-vulnerable verifier (0/128 Tier-2 negatives discriminate, D-02); no same-block `0x0b` boundary vector (D-03); the D24-FIX-07 "non-vacuous" pre-theft vectors are vacuous (h_cp < h_c) (D-04, C-03); no `absent_from_utxo` simple-seal/active-slot vector (D-05); 17 draft.24 vectors exercise an earlier rule (A-06); new closed-field MUSTs without refusing vectors (W-05); E-03 builds the missing F-27 shape (forged root grant + named recipient → 1 pre-auth closure written with the gate removed, 0 with it).
  - Floors: `floor.json` (description "Minimum monotonic conformance floors") lowered portable verifier floors (all 83.0→79.2, boundary 91.0→83.8, logic 85.2→80.9, wrong-code 87.0→83.8, refusal-return 76.2→73.5), ref boundary 30.5→29.5 and `mutation_min_sites.ref.logic` 249→248; ADR-038:44 says floors are "never lowered without an explicit breaking-cleanup justification documented in `CHANGELOG.md`" — CHANGELOG:7 only says "calibrated floor `>= 79.2%`".
  - Consequence: a Go/Rust implementation that omits these fixes attests `status: pass` with the canonical digest. Fix: one discriminating portable vector per D24 fix (shapes provided in `C-…/vector_shapes_*.json`, E-03, D-02..05), restore monotonic floors, and add a "D24-touched lines" portable kill floor.
- **H-5 (E-02, A-03).** SPEC-06:195 (draft.24): debit "any additional applicable `session.quotas` entry matching `target` … even when the matched capability itself declares no quotas (`D24-FIX-12` / `F-31`)". Reference (`:19593-19615`) skips session quotas whose triple appears on another capability: two `mail/read` capabilities (cap[0] with quota, cap[1] without), session cap 1 → **3 ADMITs, 0 `session-use` entries** (red-team F-31(b) still reproduces; the published F-31 vector also passes on the draft.23 reference). Conversely, read literally the sentence contradicts unchanged row 932 (`lists` would be debited). Fix: define "applicable", debit every applicable session quota, add a two-capability vector.
- **H-6 (H-02).** RUNNERS:170 "every domain entrypoint MUST evaluate stages in this fixed order … the owning `spec/SPEC-*.md` sections are authoritative"; SPEC-03:179/:190 gate → manifest → proof → presence, seal strictly after auth. Reference: auth-challenge `ward + no auth_proof` → `AUTH_KEY_UNPINNED` while auth-upgrade gives `WARD_AUTONOMOUS_FORBIDDEN` for the same pair (one RUNNERS row); owner-command `ceiling + spent seal` → `SEAL_SPENT` (text `DEVICE_UNAUTHORIZED`); 7/9 probes diverge. CHANGELOG D24-FIX-15 claims "exact error-precedence parity". Fix: one stated order for all three entry points + two-fault vectors.
- **H-7 (A-04).** RUNNERS:84 (new): per-step "`executor_cfg` … an explicit `null` value is identical to omitting that key"; RUNNERS:266: per-step `executor_cfg` "overrides top-level defaults, including `null`". `d17-mut-bearer-session-missing-executor-cfg-refuse` (1967) step 1 (null) wants `SESSION_INVALID` while step 2 (omitted) wants `INVOKE_CONSTRAINT_FAILED`; only :266 reproduces the row (also 1687). Fix: exempt `session_lifecycle` in §2.0.
- **H-8 (A-05).** `verify_issuer_role_at_height` is only named (RUNNERS:213); SPEC-05:121/:142 check role signature (`WIRE_SIGNATURE`) before the 0x0b break; SPEC-06:156 checks 0x0b first. Row 3195 has both defects and pins `CRED_ISSUER_CLOSED`. Fix: number the order or isolate the vector.

### 1.4 MEDIUM and LOW

See the summary table (§1.1); each item has its anchors, scenario, PoC output and fix in the cited slice `FINDINGS.md`. Lead-only item:

- **L-1 (lead).** `work/lead/probe_floor_json.log`: 17/17 malformed `floor.json` variants fail closed in `mutation_audit.py --list-sites` (`[]`, `[floor]`, `null`, string, `{}`, unknown top-level/nested target/op/bucket/mode, missing key, bool/string/negative/float site floor, kill% 100.5, `"NaN"`), and `[]`/unknown key fail closed in `speclint` — **but** a document with a trailing duplicate `"mutation_min_sites"` of all-zero floors passes both (`mutation_audit` rc=0; `speclint` `PASS: 0 errors.`): Python `json.loads` is last-wins and neither tool rejects duplicate keys. Fix: `object_pairs_hook` rejecting duplicates in both loaders (the protocol's own wire rules already forbid duplicate keys).

### 1.5 OPS (not counted)

- **OPS-1.** The brief's live claims (immutable Release, `.md` `3be9777b…`, 17/17 live schemas) were **unverifiable at audit start**: Release API 404 and the site on draft.23 at 19:41–20:33Z (tag push 18:42Z; the two full-mode verifier mutation jobs were the long pole). After publication at 20:33:57Z every claim was verified (§5). The parallel audit observed the same 404s at 19:47/20:00Z.
- **OPS-2.** Repository protection (`work/lead/ops/ruleset_*.json`): the tag ruleset covers only `refs/tags/v*`; the `production` environment has only a `v*` tag policy and no reviewers; "Protect main" requires PRs with **0** required approvals, signed commits, linear history and two status checks (`Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check`, `Portable Verifier Aggregate Floor Gate`). Basis of BLK-8 and L-23; unchanged since draft.23 OPS.
- **OPS-3.** GitHub log/artifact blob storage intermittently returned `503 Egress is over the account limit` for job logs and artifacts (retries succeeded for the portable reports).
- **OPS-4.** GitHub Release `v1.0.0-draft.1` (2026-11-22, `.md` asset) is not archived on seallink.org (404); outside the brief's draft.2–draft.23 scope.
- **OPS-5.** Python stdlib `urllib` (UA `Python-urllib/3.12`) gets 403 from Cloudflare on seallink.org (200 on GitHub); unchanged since draft.23. Real `requests` was not installed; the python-requests UA gets 200.

---

## 2. Scope 1 — clean-room implementability & 41-file coherence (verification log)

| Check | Command / evidence | Result |
|---|---|---|
| 4 attestation digests from text only | `work/lead/digests_from_text_d24.py . v1.0.0-draft.24` (no `tools/` import) vs `verify_rc1_gate.compute_*` (`digests_tool.log`) | `0b9d827c…` / `0f0a2648…` / `a1a0c935…` / `3d6570d2…`; equal to the tool, to the Go and Rust peers' metadata, and to the parallel audit; 0 residual labels after normalization |
| Worked examples | same script; `G-…/poc_conformance41_codespans.py` | `667bcef1…`, `0895f8d5…`, mini-golden `34687cd6…`, RUNNERS line-1 `d9c2c214…`; only the raw-intent reading reproduces (5 alternative readings fail) |
| 3,414 rows derivable? | draft.24 peers (`work/lead/peer_draft24_triangulation.txt`) | **No**: Go 3,411, Rust 3,410; 5 disputed rows → BLK-1..3 |
| NEW/CHANGED/GONE rows (156/2/3) | slice A (83 security rows), slice W (75 direct rows) | security: 78 derivable (17 non-exercising), 2 ambiguous, 3 unstated; direct: 75/75 derive (10 after RUNNERS fixes, 4 ambiguous); CHANGED rows 918/2190 backed by text changes; GONE positives explained (H-2 for the zero-debit checkpoint) |
| `Status: decided` | `G-…/check_status_headers.py` | 12/12 decided docs (CONFORMANCE, SPEC-00..07, 3 PROFILEs) + RUNNERS = 13/14 normative `.md`; `Version 1.0.0-draft.24` exactly once in 14/14; D24-FIX-03 flipped exactly 9 files. Note: the brief's "11 normative docs" lists 12 documents (speclint/floor count 11 = 8 SPECs + 3 PROFILEs) |
| OQ-006 / blockers | `G-…/check_open_questions.py` | OQ-006 `open`, Blocks `chain-tested`; 6 open rows, **0** block `v1.0.0`/`rc1` (headline wording → L-6) |
| Stray backslashes | `G-…/check_backslashes.py` | 0 stray; 7 intended code-span backslashes, 8 LaTeX; §4.1 rendering defect → L-2 |
| Host payload/path zero-default (RUNNERS §2.0/§4) | `A-…/check_host_payload_zero_default.py`; `E-…/check_d24fix01_raw_payload.py` | 119/119 digest/path points consistent; 44 omitted/mismatched → REFUSE; 28 ADMIT points carry matching SHA-256/size/path; draft.23 BLK-1 rows 936/3104 now carry payloads (FIXED). ABI expressibility gaps → L-7 |
| Closed schemas | `W-…/census_closed_fields.py`, `survey_closedness*.py` | `TrustedEpochAnchor.{checkpoints_root, log_root_height}`, `NameHistoryCursor.{h_seg, last_tx_index}`, `migration-accept.subject.fencing_statement_id`, `ReleaseRecord.product_id` `.`/`..` ban: closed, required, pinned by isolated vectors; 384 closed object subschemas; 88 instances × unknown member → rejected except 17 expected opaque positions |
| runner-contract schema | `W-…/rc/b_validate_vectors.py`, `check_row_schema_d24.py` | 43+15 runners equal across RUNNERS/schema/vectors; 2,891 + 90 + traces validate; 3,414/3,414 rows valid `CanonicalNdjsonRow` |
| 38 ADRs + index | `G-…/check_adr_index.py`, `poc_adr_decision_d24.py` | 38/38 index rows ↔ files; Timeline = History 38/38; D24-FIX-17's 4 named lines fixed; **9 new Decision contradictions** → M-4 |
| Broken local links | `G-…/check_links.py` | 0 broken across 75 `.md` (537 local links, 8 fragments) |
| Published counts | `G-…/repo_counts_d24.py` | 104/107 hold (3 → L-6) |

## 3. Scope 2 — local execution, ChainView physics, mutation (verification log)

| Check | Command / evidence | Result |
|---|---|---|
| speclint full | `PYTHONHASHSEED=1 python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` | `PASS: 0 errors.` 1:43.70, 587 MB RSS; banner "11 normative docs \| 123 unique rule IDs \| 39 object types \| 90 refusal codes (90/90 executed) \| 15 schemas (+2 conformance) \| 9 vector suites (508 crypto/logic checks, 3008 live verifier checks, 10/10 verifier mutations killed, 19628 Draft 2020-12 schema checks)" |
| speclint vectors-only | `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson` | `PASS: 0 errors.` 1:36.45; "verifier meta-mutations skipped (--vectors-only)" |
| NDJSON identity | `cmp`, `sha256sum` | byte-identical; 3,414 rows; 510,217 B; `7e6c63f7…`; REFUSE 2380 / ADMIT 638 / PASS 166 / ADMIT_AUTONOMOUS 135 / ADMIT_WARD 78 / FAIL 15 / UNCERTAIN 2 |
| Contradictory `ok=true` rows | `work/lead/runs/ndjson_vs_expected.log` | 0/2,981 security+matrix rows contradict the vector; 0 missing; 0 duplicate ids |
| ChainView physics (independent checker) | `D-…/check_chainview_physics.py` (self-test 16/16) | 2,764 evaluations (2,647 security, 75 matrix, 25 trace steps, 17 ABI-invalid separately); I1–I9: **0** non-exempt violations (competing spends, `spent_by_txid`↔`inputs`, vout collisions, parent>spender, block>tip, self-funded 9,385 checked, bare `opreturn_hex`, seal MTP, bracket); 26 exempt (all REFUSE); 0 positive/UNCERTAIN flags; 9,386 `HASH160(rand‖name)` commitments match; parallel-audit counts (2,708 / 26 / 17 / 124 value-deficit) reproduced exactly |
| File size | `D-…/size_compactness_check.py` | 98,728,486 B = 94.155 MiB < 96 MiB; one compact sorted-key case per line (overhead 0.0147%) |
| `floor.json` closed | `work/lead/probe_floor_json.py` | unknown keys and `[]` fail closed in both tools (17/17 + 2/2); duplicate keys fail open → L-1 |
| Full mutation (CI, exact commit) | PR CI run 47811570039 (16 jobs success); parallel audit's per-job extraction; `floor.json` site counts | verifier 1493+950+464+1127 = 4,034; ref 511+186+333+248 = 1,278; adapter 39+64+77 = 180; **5,492/5,492, 0 exc, 0 tmo** |
| Portable mutation (CI) | downloaded `vo-verifier-{logic,boundary,wrong-code,refusal-return}.json` (`work/lead/ops/ci_pr_47811570039_vo_reports/`) | verifier 917/1127 + 391/464 + 801/950 + 1105/1493 = **3,214/4,034 = 79.67%** (floor 79.2), 0 exc/tmo; ref **344/1,278 = 26.92%** (floor 26.4), 37 exceptions not counted |
| Local mutation, portable (independent) | `-vo` worktree: `python -I tools/mutation_audit.py --target all --mode all --strict-semantic --vectors-only --workers 3 --baseline-timeout 2400 --json-out …` (`work/lead/runs/mut_vo.*`) | exit 0, 1:38:31 wall under load ~20: verifier **3,213/4,034 (79.6%)**, 1 exception; ref **344/1,278 (26.9%)**, 37 exceptions; 0 timeouts. Same 4,034 verifier sites as CI; exactly **1** outcome differs (`refusal-return` at `seallink_verifier.py:10267`, `_verify_0x14_tx_layout_and_spend`: local `exception` = `AssertionError(verify_log_fraud)`, CI `semantic_fail`), i.e. strict-semantic classification can depend on unit scheduling (±1; no floor impact) (`work/lead/runs/mut_vo_local_vs_ci.log`) |
| Local mutation, full (independent) | `-run` worktree: `python -I tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers 5 --json-out …` (`work/lead/runs/mut_full.*`) | exit 0, 2:12:39 wall (7,832.6 s): **5,492/5,492 (100.0%)**, semantic_fail 5,492, **0 exceptions, 0 timeouts**; adapter 180/180, ref 1,278/1,278, verifier 4,034/4,034; boundary 861, logic 1,452, refusal-return 2,043, wrong-code 1,136; all 11 target×mode cells equal the `floor.json` `mutation_min_sites` exactly |
| Portable coverage of D24 code | `work/lead/vo_survivors_vs_d24_diff.py` | 55.7% (D24 lines) vs 83.1% (unchanged) → H-4 |
| traces-regtest | `run_traces_regtest.py --self-check` (1.4 s PASS); `sha256sum -c SHA256SUMS`; `work/lead/check_traces_evidence_d24.py` (independent parser) | 21/21 raw + 21/21 normalized (4 `.py` raw, 17 schemas/registries via the §4.1 normalizer); 19/19 raw txs: one SLNK output, value 0, action = key, txid recomputed, action set = 19 non-reserved registry actions; `final_tip_height` 1375; node `/Satoshi:28.0.0/`; 78 action txs; persisted `op_nop_raw_tx_hex` 478 B, version `0x7100`, txid `d02ce7f7…` recomputed, script `OP_3 <name> <value> OP_NOP <P2WPKH>`; 17/19 provenance raw txs differ from draft.23 (fresh run) |
| p2a-regtest | `git rev-parse HEAD:conformance/p2a-regtest`; `sha256sum -c` | tree `2e513a722d7f0cd900a13aece0f31289349f2a5b`, last change `4ff84e2` (draft.2); 3/3 checksums OK |

## 4. Scope 3 — `v1.0.0-rc1 → v1.0.0` triple-check promotion dry-run (proof)

Harness `work/R-rc1-gate/rc1_gate_dryrun24.py` (port of the draft.23 784-scenario harness): fresh `git clone --no-hardlinks` of the audited checkout, local bare "origin", actions/checkout emulation (`fetch-depth: 0`), the **verbatim** `run:` blocks of `release.yml`/`deploy-site.yml` under `bash -e`, synthetic test keys only (ssh-keygen ed25519 / ecdsa-p256 / rsa-3072 + pure-Python signers), OpenSSH 10.2p1. Synthetic `v1.0.0-rc1` = label bump of the 41 files + GUIDE-01 + emulated regtest record + `independent-verification.json` + detached `seallink-rc-attestation-v1` attestations; `v1.0.0` = label-only promotion (independent line diff: exactly 113 label lines in 41 files, everything else byte-identical).

| Group | Total | Expected PASS | Fail-closed as intended | Obs. | UNEXPECTED |
|---|---|---|---|---|---|
| G0 §4.1 framing vs text | 36 | 33 | 0 | 3 | 0 |
| G1 live verbatim workflows (rc1 with 61 canaries; v1.0.0 promotion; deploy-site ×4) | 18 | 18 | 0 | 0 | 0 |
| G2 per-tag gate matrix (4 tag spellings) | 359 | 24 | 327 | 8 | 0 |
| G3 promotion: 41 flips, tamper, tools set, 26 label-line probes, RC manifest | 232 | 40 | 188 | 2 | 2 → L-22 |
| G4 tag classification; numeric RC selection (29 sets × 2 shells) | 90 | 56 | 30 | 4 | 0 |
| G5 workflow negatives + `origin/main` shadow | 27 | 3 | 20 | 2 | 2 → BLK-8 |
| G6 signer grammar / key independence | 96 | 9 | 79 | 2 | 6 → BLK-9 |
| G7 jsonschema mandatory, corpus integrity | 39 | 4 | 31 | 4 | 0 |
| G8 differential vs real `ssh-keygen -Y verify` (426 files, 14,910 calls) | 4 | 3 | 0 | 1 | 0 |
| G9 live speclint probes | 6 | 3 | 1 | 1 | 1 → L-22 |
| G10 draft.24 new-code edges | 31 | 9 | 20 | 2 | 0 |
| **All** | **938** | **202** | **696** | **29** | **11** |

**Triple check (live):** on the verbatim promoted `v1.0.0`: (1) trusted `speclint --strict --require-jsonschema` → `PASS: 0 errors`, NDJSON `7e6c63f7…` (label-independent); (2) `run_traces_regtest.py --self-check` → PASS; (3) `verify_rc1_gate.py --promoted-from <rc1 worktree>` after numeric RC selection, `git tag -v v1.0.0-rc1` and ancestry → OK (G1 W1, 325 s). The rc1 `release.yml` gate passed live in 339 s with **0/61 canaries** fired from tag-controlled code. `--self-test` PASS (0.8 s).

**Fail-closed controls verified:** valid distinct Go+Rust attestations PASS; **BLK-4 `sk-` aliases** (sk-ed25519 ×3, sk-ecdsa ×2, incl. real P-256 ecdsa-sk) fail closed; **H-1** raw-byte separators (VT/FF/FS/GS/RS/CR, NEL/LS/PS, NUL, DEL, lone CR at EOF, BOM, 25 control bytes, CRLF, hidden key in ALLOWED_SIGNERS) fail closed with `Forbidden byte`; **BLK-7** distinct principals / plain-key reuse / release-key reuse / non-minimal RSA mpint fail closed; **M-25** `rc.10 > rc9`, `rc.2 > rc1`, duplicates (`rc1`+`rc01`, `rc1`+`rc.1`, `rc10`+`rc.10`), `rc0`/`rc00`, none → fail closed, wired into **both** `release.yml` and `deploy-site.yml` (G5 N15a/b/c); **M-26** `SHA256SUMS` T1–T6 (+ `trace-07`, `observed-traces.json`, symlink, `..`, absolute, duplicate, backslash, `*name`) fail closed; **M-27** 1-byte flips in 12 `tools/*.py` and tool added/deleted/renamed/subdirectory/symlink fail closed; **41/41** single-byte normative flips fail closed; a **missing GUIDE-01 bump** fails closed live through speclint's stale-version lint (the gate itself never reads `guides/` → L-4). Gate parser vs OpenSSH: 0 disagreements on 12,810 (principal, key) pairs.

**Open:** BLK-8 (`origin/main` tag shadow), BLK-9 (torsion/RSA aliases), L-21/L-22/L-23.

## 5. Live supply chain & site parity (verification log)

| Check | Evidence | Result |
|---|---|---|
| Release object | `gh api …/releases/tags/v1.0.0-draft.24` (after 20:33:57Z) | `immutable: true`, prerelease, 4 assets; downloads = API `digest` (4/4) |
| Bundle bytes | `work/lead/live/live_parity_draft24.json` | `.md` 1,688,321 B `3be9777b9e07c8f098eb6e11f211e9ff8052f39d24dd96d15ea595ea751000d5` = local `tools/build_bundle.py` rebuild from the tag = seallink.org; `.html` 2,303,421 B `c338aeb368cf22e0bea290c252daf714c3e98c80b01972e7c77046a36b8eec68` = seallink.org (308 → 200); sidecars identical |
| Edge injection | same (every fetched HTML body) | 0 Cloudflare injection markers |
| Schemas / registries / decisions | same | 17/17 schemas under `/releases/v1.0.0-draft.24/` = tag bytes (+ 17/17 `/schemas/` aliases); 10/10 registries; 39/39 decision pages |
| Historical archives | same | `.md` parity draft.2–draft.23 (draft.17 has no Release; draft.2 has no HTML asset); `.html` parity draft.3–draft.23 |
| Clients | `work/lead/live/real_clients_draft24.log`; UA matrix in the parity log | real Go 1.26.8 `net/http`, real Rust reqwest 0.12 (rustls), curl 8.18.0 → 200 with byte-identical bodies; Chrome/131, python-requests/2.32.3, Go-http-client/1.1, reqwest/0.12 UAs → 200; stdlib urllib → 403 (OPS-5) |

## 6. Prior-finding regression (draft.23 cold pre-rc1 = R23-6)

| draft.23 ID | Status at draft.24 | Evidence |
|---|---|---|
| BLK-1 raw-input omission | **FIXED** | RUNNERS:81, PROFILE-agent:50, SPEC-06:194; 119/119 points (A, E) |
| BLK-2 TEA scope | **FIXED** for same-epoch (i); new rule (ii) unsafe → BLK-4 | C V2/V3 |
| BLK-3 warm interior ancestor | **FIXED** (reference + SPEC-05:186) | C V7/V8; vectors partly unstated → H-3 |
| BLK-4 rc1 `sk-` alias | **PARTLY** | `sk-` closed; torsion/RSA siblings → BLK-9 |
| H-1 signer splitlines | **FIXED** | R G6/G8 |
| H-2 promotion coherence | **PARTLY** | Status/OQ fixed; maturity headers → L-3 |
| H-3 … H-9 canonical-row contradictions, Tier-2 witness strip | **FIXED** | A §4, F, D, H |
| H-10 `log_root_height` | **PARTLY** | defined in text; fixtures wrong (BLK-2); vectors vacuous (H-4) |
| M-1 §4.1 text vs gate | **FIXED** (rendering residue L-2) | lead, G, R G0 |
| M-13 / M-14 log catch-up / Mode-4 / strict stop | **PARTLY** | C §4 |
| M-24 ADR lines | **FIXED** for the 3 lines; 9 new → M-4 | G |
| M-25 / M-26 / M-27 promotion | **FIXED** (sibling L-21, residue L-22) | R |
| L-21 Trace 09 raw tx not persisted | **FIXED** | lead §3 (`op_nop_raw_tx_hex` persisted and verified) |
| L-22 gate residue | **PARTLY** | R §4 |
| L-10, L-20 | **FIXED** | G |

Slice reports carry the full per-ID tables (`work/{A,W,D,C,E,F,G,H,R}*/FINDINGS.md` §4), including the R23-3 red-team PoCs: 16/17 slice-F, 11 slice-E and 4 slice-C red-team scenarios no longer reproduce in the reference; F-31(b) still reproduces (H-5); F-16, F-27, F-01, F-22, F-36 are fixed in the reference but unpinned (BLK-7, H-4).

**Parallel audit (`audit/draft24-cold-pre-rc1@b06051c`, 0 BLOCKER / 0 HIGH / 5 MEDIUM / 4 LOW):** all 9 items independently confirmed — M1 → M-1, M2 → M-5, M3 → H-7, M4 → L-7, M5 → M-13, L1–L3 → M-4, L4 → L-2; its CI mutation extraction and ChainView counts match ours. Its "independent reconstruction" copied the published expected verdicts, which is why it did not surface BLK-1..3; the draft.24 peers did.

## 7. Scorecard

| Component | Status |
|---|---|
| Tag / signature / reproducible speclint & NDJSON (Python) | **Verified Clean** |
| §4.1 attestation digest framing (4 digests, goldens) | **Verified Clean** (rendering nit L-2) |
| Normative corpus (41 files) | **Broken** — BLK-1, BLK-3, BLK-5, BLK-6, BLK-7 + 8 HIGH |
| Canonical vectors / NDJSON derivability | **Broken** — 5 rows fail at least one peer (BLK-1..3); unpinned fixes (H-4) |
| Reference verifier | **Broken** — BLK-4 false ADMIT, BLK-6 recovery brick, H-5 bypass |
| ChainView physics (9 listed invariants) | **Verified Clean** (M-13, M-14, L-18 isolation/realism) |
| `floor.json` / mutation tooling | **Minor Issue** — L-1; floors lowered (H-4); CI numbers verified |
| traces-regtest / p2a-regtest evidence | **Verified Clean** |
| rc1 gate & release workflows | **Broken** — BLK-8, BLK-9 (H-1/`sk-`/M-25/M-26/M-27 fixed) |
| GitHub Release & seallink.org | **Verified Clean** (after 20:33:57Z; OPS-1) |
| Governance / ADRs / links | **Minor Issue** — M-4, L-3..L-6 |

## 8. Readiness and mandatory fix list for draft.25

**Readiness: NO-GO for `v1.0.0-rc1`.** Before rc1 the following are mandatory:
1. Make the canonical NDJSON derivable: fix SPEC-04:265 (BLK-1), the 8 inconsistent `log_root_height` fixtures and the three SPEC-05 §6 rules (BLK-2), the row-2295 fixture and SPEC-02 §3.3 classification (BLK-3); then re-run both clean-room peers to 3,414/3,414.
2. Close the security bypasses in text **and** reference: pre-TEA epoch-opening evidence (BLK-4), `{expected_rp_id}` host source for non-auth FIDO2 objects (BLK-5), history-cap behaviour inside recovery (BLK-6), unknown pre-trigger SPK rule in SPEC-04 §5.1 (BLK-7), F-31(b) (H-5).
3. Harden the gate: fully-qualified trusted-main ref + all-tag ruleset (BLK-8); subgroup/canonical Ed25519 and RSA-modulus key identity (BLK-9).
4. Resolve the HIGH text contradictions (H-1, H-2, H-3, H-6, H-7, H-8) and add one discriminating portable vector per draft.24 fix; restore monotonic portable floors (H-4).
5. MEDIUM/LOW items may be batched, but M-1..M-3 and M-13 change canonical-row expectations or vectors and must land before the vectors freeze.

## 9. Reproduction

From a checkout of the tag containing this directory, with the hash-pinned 3.12 venv:

```sh
PYTHONHASHSEED=1  python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/full.ndjson
PYTHONHASHSEED=42 python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
cmp /tmp/full.ndjson /tmp/vo.ndjson && sha256sum /tmp/full.ndjson     # 7e6c63f7…
python -I audit-artifacts/draft24-cold-pre-rc1/work/lead/digests_from_text_d24.py . v1.0.0-draft.24
python -I audit-artifacts/draft24-cold-pre-rc1/work/lead/check_traces_evidence_d24.py .
python -I audit-artifacts/draft24-cold-pre-rc1/run_all_pocs.py [--scratch-worktree <detached worktree>] [--only A,C,…]
python -P -s audit-artifacts/draft24-cold-pre-rc1/work/R-rc1-gate/rc1_gate_dryrun24.py --groups G0,…,G10   # then merge_results24.py
```

Large derived data is gzipped (`*.json.gz`); scripts that read the plain names need `gunzip -k` first. Per-slice runners: `work/A-…/run_all.py`, `work/W-…/run_all_W.sh`, `work/D-…/run_all.sh`, `work/C-…/run_all.sh`, `work/E-…/run_all.py`, `work/F-…/run_all_F.sh`, `work/H-…/run_all_H.sh`.
