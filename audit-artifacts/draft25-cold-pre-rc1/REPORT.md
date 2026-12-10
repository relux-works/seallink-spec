# SealLink `v1.0.0-draft.25` — Cold-Start Clean-Room & Systems Review (Unit 1 Zero-Blocker Core checkpoint)

| | |
|---|---|
| **Target** | `relux-works/seallink-spec` tag `v1.0.0-draft.25`. Tag object `c18fb6a2e79845b2a6e60fe7b95ec7bc87451548` → commit **`93eb5971579f5acc0088fda1f06384f96fe53363`** → tree **`a974ab2ebef14acd141e7d84697e9a1edb97a81c`**. All three match the brief. `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v` gives *Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2f…*. Tagger time 2026-12-08T16:36:20Z. `origin/main` = `93eb597` at intake and again at 2026-12-10T00:01Z. |
| **Dates** | Audit ran 2026-12-09 10:04Z → 2026-12-10 ~01:00Z. Work paused 10:50Z–00:00Z on an API usage limit. Every lead run finished before the pause. |
| **Delivery** | Branch `audit/draft25-cold-pre-rc1-1fd89b`. A parallel audit pushed the plain name `audit/draft25-cold-pre-rc1` (`128bbd3`) during this audit, so I added a suffix, as the brief allows. Only `audit-artifacts/draft25-cold-pre-rc1/` is added; there are 0 diffs to tracked files. |
| **Method** | Fresh GitHub clone plus 13 detached worktrees of the tag, one per job, so no run touched another's tree. <br>• **Seven slice auditors.** Two adjudicated the peer-disputed rows: P1 (wire/auth) and P2 (grants/sessions). G covered governance, docs and schemas. D covered ChainView physics. R covered the rc1 gate and workflows. X1 red-teamed logs, names and SPV; X2 red-teamed grants, auth, wire and origin. <br>• **The lead** ran every reproduction: speclint ×2, NDJSON checks, digests, regtest evidence, floor.json probes, local mutation, CI evidence, the live site and GitHub settings. The lead also re-ran both X1 security PoCs in a fresh worktree, re-ran 5 PoCs from a parallel red-team audit, re-ran the 17 draft.24 red-team (R24-3) PoCs, and re-ran every PoC of this audit in one pass (`run_all_pocs.py`). |
| **Python** | CPython **3.12.16** and **3.11.18** (uv) venvs. Dependencies installed with `pip install --require-hashes -r tools/requirements-ci.txt`: jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0, jsonschema-specifications 2024.10.1. System CPython 3.14 was not used for any gate run. |

---

## 0. Verdict — **HOLD**

**Do not clear Unit 1 Core for Unit 2 (`sl-pqc` + `rolling_owner`) on `v1.0.0-draft.25`.**

Python-side reproducibility, the attestation digests, regtest evidence, mutation numbers, the release gate and live supply-chain parity are all clean and reproduce exactly. The core claim of a "zero-blocker core" does not hold, for two reasons:

1. **The canonical NDJSON cannot be derived from the 41-file corpus.**
   - Both independent clean-room implementations miss rows. Go gets **3,842/3,845** (`f3386199…`) and Rust **3,836/3,845** (`f3e261b6…`), on 10 distinct rows in total; 2 rows fail in both.
   - All 10 rows were adjudicated with single-field probes through the reference. In every case the peer follows the text. The fixture encodes either an unstated reference rule or an unreachable seed. These are **BLK-1 … BLK-5**.
   - CONFORMANCE §4 requires *both* implementations to pass 100%, so the `vectors → dual-impl` bar is not met.
2. **One false ADMIT exists only in the reference code (BLK-6).**
   - FORK #3 (D25-FIX-10) applies the over-cap `0x10`-veto forfeiture non-causally. It also applies it to `B_1` under a pending `0x13`, which the text never grants.
   - Consequence: a thief holding the hot `B_1` key can erase the owner's already-confirmed `0x10` cancel by spamming `B_1` past 16,384 updates. The `0x13` then matures, and the origin ADMITs the thief's `B_2`.
   - A parallel red-team audit found the same bug independently (§5, F-01).

**What holds.** Each item was reproduced independently; see §2–§4.

- **Python reproducibility.**
  - `PYTHONHASHSEED=1 … speclint.py --strict --require-jsonschema --emit-ndjson` gives `PASS: 0 errors`, as does `PYTHONHASHSEED=42 … --vectors-only`.
  - Both runs produce byte-identical NDJSON: **3,845 rows**, `sha256 = 03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9`.
  - 0 non-canonical lines, 0 duplicate ids, 0 `ok:false`. **0 of 3,397** security/matrix rows contradict their vector's expectation.
- **4 attestation digests.** Computed from the §4.1 text alone, they match the gate tool and both peers:
  - `normative_tree_sha256` `a7f6e365…c155`
  - `normative_content_sha256` `bad465b9…3094`
  - `vectors_tree_sha256` `9a24a295…965d`
  - `live_traces_sha256` `c02af398…51f6`
  - Both worked examples, `34687cd6…` and `d9c2c214…`, reproduce. Of 15 alternative readings, none reproduces either digest.
- **Governance and documentation.**
  - `Status: decided` is present on 12/12 decided documents and on RUNNERS.md.
  - OQ-006 is marked `chain-tested`, and 0 open questions block rc1 or v1.0.0.
  - §4.1 code spans render correctly in GitHub GFM, on seallink.org and in the bundle: 119 spans, 0 swallowed `<bare>`, 0 stray `\`.
  - 75 `.md` files contain 537 local links, none broken.
  - The 11-suite pin agrees across all 5 places it appears.
- **ChainView physics.** 3,085 evaluations across all 11 suites give **0 non-exempt violations**.
  - No positive or UNCERTAIN case is flagged `allow_malformed_chain`.
  - Shard sizes are 36.18 / 39.93 / 33.48 MB (34.50 / 38.08 / 31.93 MiB), all within the 45 MiB limit.
- **floor.json fails closed in both tools.** This covers duplicate keys (top-level and nested), unknown top-level and nested keys, `[]` at the root and nested, NaN/Infinity, a BOM, and trailing garbage.
- **Mutation.**
  - CI on the exact commit and a local run agree. Full: **5,680/5,680** (0 exceptions, 0 timeouts).
  - Portable verifier, **3,542/4,197 = 84.39%**, with 0 exceptions, both as split CI jobs and as one unified local `--mode all` run.
  - Portable ref: **356/1,303 = 27.32%** (38 exceptions, which are not counted as kills).
  - Portable kill rate on draft.25-touched lines: **319/377 = 84.6%**.
- **Regtest.**
  - `--self-check` passes and `SHA256SUMS` verifies.
  - **21/21 + 21/21** dual hashes match; **19/19** raw transactions carry a single-SLNK `OP_RETURN`; `final_tip_height = 1375`.
  - The persisted `op_nop_raw_tx_hex` re-hashes to txid `d02ce7f7…`.
  - The run is genuinely fresh: 97 of 152 txid/block leaves differ from draft.24.
  - `conformance/p2a-regtest/` has tree `2e513a72…`, unchanged since draft.2.
- **rc1 → v1.0.0 promotion dry-run** (1,295 scenarios):
  - `--self-test` passes on Python 3.11 and 3.12.
  - Distinct, valid Go and Rust attestations PASS. The live verbatim `release.yml` rc1 and final paths and the triple check all pass.
  - Every requested tamper fails closed: the shadow tag against HEAD workflows, FORK #5 keys (193/193), 41/41 normative flips, 11/11 vector tampers, the whole-tree allowlist, a missing GUIDE-01 bump, and a final tag without `--promoted-from`.
  - The only gaps are two LOW items (L-11, L-12).
- **Live supply chain.**
  - The Release is `immutable: true`.
  - On seallink.org, `.md` (1,736,007 B, `175d23f0…`) and `.html` (2,367,520 B, `71bfd291…`) are byte-identical to the Release assets and to a local `build_bundle.py` rebuild.
  - Schemas 17/17 (plus 17/17 `/schemas/` aliases), registries 10/10 and decision pages 39/39 all match.
  - The draft.2–draft.24 archives match, and 0 injection markers were found.
  - HTTP 200 for curl, a Chrome UA, a python-requests UA, real Go `net/http` and real Rust `reqwest`.

### Severity counts (lead calibration)

| Severity | Count | IDs |
|---|---|---|
| **BLOCKER** | **6** | BLK-1 … BLK-6 |
| **HIGH** | **10** | H-1 … H-10 |
| **MEDIUM** | **12** | M-1 … M-12 |
| **LOW** | **13** | L-1 … L-13 |
| OPS (not counted) | 6 | OPS-1 … OPS-6 |
| Triangulated from a parallel audit, lead-reproduced, not counted | 2 | T-1, T-2 (§5) |

**Calibration.** The same scale as the draft.22, .23 and .24 reports.
- **BLOCKER:**
  - (a) a canonical row that at least one independent implementation fails because the text contradicts or omits the rule the reference applies;
  - (b) a false ADMIT or security bypass reachable under the text or the reference, including fixes that exist only in code;
  - (c) a release gate that fails open.
- **HIGH:** an outcome-changing contradiction; a security fix that no portable vector pins; or a false claim of closure with security impact.
- **MEDIUM:** a disagreement between prose, schema and vectors that changes no current outcome; undefined behaviour; or a non-isolating vector.
- **LOW:** editorial issues, hygiene, or overstated claims with no outcome change.

**Lead re-calibrations of slice ratings** (evidence in §1.3):
- **D-01 raised to HIGH (H-5).** Read literally, SPEC-05:189 refuses 3 canonical ADMIT rows, and SPEC-05:198 contradicts the reference. The parallel red-team's C2-01 corroborates this.
- **R25-01 lowered to LOW (L-11).** It was BLOCKER (conditional on GitHub settings). The live GitHub settings, read on 2026-12-10, now block the write-access precondition.
- **Kept as rated:**
  - X2-01 (H-2) stays HIGH, per the draft.24 H-2 precedent. The parallel red-team rates it BLOCKER.
  - X1-02 (H-1) stays HIGH. It needs an issuer that already has 16,384 owner updates; an attacker cannot fill that cap.
  - X2-03 (H-3) stays HIGH. The bound-contract variant was argued but not demonstrated.

### Component status

| Component | Status |
|---|---|
| Python reference reproducibility (speclint, NDJSON, seeds 1/42) | Verified clean |
| Attestation digests from text; worked examples | Verified clean |
| Canonical vectors derivable by blind Go/Rust | **Broken**: BLK-1…5, 10 rows |
| Origin automaton FORK #2/#3 (D25-FIX-10) | **Broken**: BLK-6 hijack; FORK #2 and the `0x0c` brick (draft.24 BLK-6) are fixed |
| Logs / TEA / fraud (D25-FIX-04..06) | Minor issue: draft.24 BLK-4 shadow epoch fixed; H-1, H-5, H-6, H-9, M-6, M-11 |
| Grants / quotas / sessions / journal (D25-FIX-07..09) | Issues: H-2, H-3, H-4, H-7, H-8, M-4, M-5, M-7 |
| Wire / FIDO2 / auth (D25-FIX-13/14) | Minor issue: BLK-1/2 fixtures; H-10, M-1…M-3, L-2; draft.24 BLK-5 FIDO2 fixed |
| ChainView physics, shard sizes | Verified clean (minor: M-12, L-8…L-10) |
| Governance / ADRs / promotion text | Minor issue: M-9, M-10, L-3…L-7 |
| floor.json, mutation audit | Verified clean |
| Regtest evidence, p2a-regtest | Verified clean |
| rc1 gate, promotion allowlist, FORK #5 key checks, workflows | Verified clean (minor: L-11…L-13) |
| Live site, Release, archives | Verified clean (OPS-1…OPS-3) |

---

## 1. Findings

### 1.1 Summary table

Path abbreviations:
- `S1`/`S2`/`S3:N` = line N of `vectors/security-conformance-0{1,2,3}-*.json`.
- `sv` = `tools/seallink_verifier.py`.
- PoC paths are relative to `work/`.
- "Peers" = `audit/draft25-cleanroom-go` @`5693896` and `audit/draft25-cleanroom-rust` @`96ee3dd`.

| ID | Sev | Title | Primary anchors | PoC | Source |
|---|---|---|---|---|---|
| **BLK-1** | BLOCKER (a) | `JournalSeed.nonces` semantics: RUNNERS defines `{scope: nonce}`, but the reference reads keys as scope-less bare nonces. S1:1212 and S1:1216 refuse only under the reference's reading. | RUNNERS.md:103; SPEC-03:183, :190; runner-contract.schema.json:266; sv:1144-1145, :4952, :5190 | `P1-…/poc_nonce_seed_key_semantics.py` | P1-01; Rust fails |
| **BLK-2** | BLOCKER (a) | S1:1235 `d25m-g-wire-untyped-clause-exact3-admit` is ADMIT only through an unstated `allow_untyped` bypass of Steps 6/7/7b/8, which admits any type-less root, even `{"foo":"bar"}`. The text requires `WIRE_TYPE`. | RUNNERS.md:206; SPEC-01:21, :213; contract.schema.json:9, :31; sv:2302-2304 | `P1-…/poc_untyped_clause_step6_bypass.py` | P1-02; Go and Rust fail |
| **BLK-3** | BLOCKER (a) | S3:79 `bnd-delegation-exact-ordinal-…-admit` depends on a code-only R8.5 rule: if no parent quota covers a pool, the pool is unbounded. Read literally, SPEC-06:105 bounds it at 0 → `GRANT_CHILD_WIDER`. | SPEC-06:105; seallink_ref.py:3458-3489 (`return True` :3479) | `P2-…/poc_r85_unquoted_parent_pool.py` | P2-01; Go and Rust fail |
| **BLK-4** | BLOCKER (a) | S1:1002 and S3:833–836 are tagged `module:"core"`, yet seed `bearer-sessions` `session-state` journal entries. Under the text the replay fails with `JOURNAL_LOST`. The reference never module-gates seed replay. | RUNNERS.md:94, :100; SPEC-01:215; SPEC-06:216; build_security_suite.py:1611-1618 | `P2-…/poc_core_tag_session_seed.py` | P2-02; Rust fails (5 rows) |
| **BLK-5** | BLOCKER (a) | The S3:883 seed contains an `op:"open"` session entry with `request_id ≠ session_id`, a state no conforming host can persist. The reference never checks it; Go refuses. | SPEC-06:183, :216; RUNNERS.md:100 | `P2-…/poc_seed_open_request_id.py` | P2-03; Go fails |
| **BLK-6** | BLOCKER (b) | FORK #3: over-cap `0x10`-veto forfeiture is counted to the end of the window rather than at the cancel, and is applied to `B_1` under a pending `0x13` (code-only). A thief holding the hot `B_1` key voids the owner's confirmed `0x10`, and the origin ADMITs the thief's `B_2`. | SPEC-04:213, :217, :248, :256(b), :258; SPEC-02:38, :330; sv:7827-7856, :7040 | `X1-…/poc_overcap_veto_retroactive_0x13_hijack.py` | X1-01; parallel red-team F-01 |
| H-1 | HIGH | An owner's `0x0b(log_seal)` freeze is silently dropped once it is the issuer's 16,385th update. The scan truncates at the index cap without a custody break and without failing closed, so the frozen checkpoint ADMITs. A real 16,385-entry history with the default cap reproduces it. | SPEC-05:155(ii), :176; SPEC-02:153, :330; sv:4075, :4134-4140, :10370 | `X1-…/poc_log_seal_freeze_dropped_past_cap.py`, `…_real16k.py` | X1-02; red-team F-05(B) |
| H-2 | HIGH | The FORK #4 zero-debit `halt` anti-flood cap applies only to `admit_and_reserve`. Through a bearer session, 12/12 halts ADMIT and write 12 `session-use` entries; there is no cap in the text or the reference. | SPEC-06:69, :191; PROFILE-agent-v1:107; actions.json:166; sv:17474-17499, :20278-20375 | `X2-…/poc_bearer_halt_flood_uncapped.py` | X2-01; red-team F-04 |
| H-3 | HIGH | **Regression in D25-FIX-08 / H01.** R8.5 sums parent ceilings across capabilities that share one quota 4-tuple, but those capabilities draw on one shared `own` account. A pool of twice the root's real budget passes in both the reference and the text formula; draft.24 refused it. | SPEC-06:69, :105 | `X2-…/poc_r85_shared_quota_key_amplification.py` | X2-03 |
| H-4 | HIGH | SPEC-06:152 step 7c orders the live `0x0b` check (`CRED_ISSUER_CLOSED`, which creates a closure) before signature-policy authentication. A text-literal verifier writes a closure for an unauthenticated grant; the reference gives `WIRE_SIGNATURE` with 0 writes. | SPEC-06:147, :152, :200; SPEC-05:121; refusal-codes.json:67 | `X2-…/poc_spec06_7c_0x0b_before_signature.py` | X2-05 |
| H-5 | HIGH (raised from MEDIUM) | 6 positive log fixtures persist a `log_root_height` that contradicts the root seq-1 `0x14` tx in their own ChainView, and the warm path accepts any value, even 1. Read literally, SPEC-05:189 refuses canonical ADMIT rows S2:528/624/665. SPEC-05:198 says "preserve", but the reference recomputes. | SPEC-05:105, :156, :189, :198 | `D-…/poc_lrh_positive_fixtures_contradict_root_seq1.py` | D-01; red-team C2-01 |
| H-6 | HIGH | 8 of 17 neutralization mutants of D25-FIX-04…12 fixes change no portable row. These include all FORK #3 cap semantics (the BLK-6 rule is invisible to the oracle), the F-09A/B P2PKH-theft `h_seg` stop, the Mode-4 raw zombie bindings (`role`, `prev_log_outpoint`, `seq`) and D24-FIX-12 P2. | CHANGELOG.md:19-21, :25; SPEC-04:213/:246/:248/:258; SPEC-05:221; SPEC-02:153 | `X1-…/poc_d25_fixes_unpinned_by_vectors.py` | X1-03 |
| H-7 | HIGH | Most D25-FIX-07 pre-auth zero-write fixes are unpinned. `_journal_read_only_closures` (all 5 sites), F-16A, F-16C, M01d and the draft.24 F-27 Step 5.5 gate can each be deleted with 0 security-verdict flips. | SPEC-06:200; SPEC-07:70; CHANGELOG.md:16, :25 | `X2-…/poc_d25_fixes_unpinned.py` | X2-02 |
| H-8 | HIGH | More D25-FIX-08/09/13 hardening is unpinned or pinned only by non-isolating vectors: H01 per-capability narrowing (its only vector has `pools = []`), legacy 4-tuple `MigrationAppliedSeed` rejection, binary CIDv1 validation, and the `.ssh` segment. | SPEC-06:105; SPEC-01:237; SPEC-07:30; RUNNERS.md:111 | `X2-…/poc_d25_fixes_unpinned.py`, `poc_r85_h01_vector_nonisolating.py` | X2-04 |
| H-9 | HIGH | The FORK #1 pre-TEA `predecessor_terminal_denials_root` rule is pinned only on the credential `LogCtx` path. 0 vectors exist for `StateRecordInclusion`, `NotarizationTicketEntry` and `ArtifactTicket`, and none reaches the pre-TEA branch from notary acts, releases or tickets — the draft.24 BLK-4 surface. | SPEC-05:155; RUNNERS.md:113; log.schema.json; profile-artifact.schema.json | `G-…/poc_pretea_ptdr_carriers_d25.py` | G-01 |
| H-10 | HIGH | Durable auth-nonce consumption is unpinned. Dropping the scoped `("auth", nonce)` journal check and `used` on auth_upgrade kills 0 of 137 auth rows. S1:1212/1216 pin only the legacy seed fallback (BLK-1). | SPEC-03:183, :190; sv:4950-4953, :5178-5191 | `P1-…/poc_auth_scoped_nonce_unpinned.py` | P1-03 |
| M-1 | MEDIUM | S3:617 isolates the check order only under the reference's bare-key reading; under RUNNERS:103 its seed is inert. | SPEC-06:179; RUNNERS.md:103 | `P1-…/poc_session_nonce_order_row_text_inert.py` | P1-04 |
| M-2 | MEDIUM | The untyped-ClauseObject LF exception is gated by object shape in SPEC-01:21, but by a flag in RUNNERS:206 and the reference. S1:1237 gives `WIRE_STRING` only under RUNNERS. | SPEC-01:21, :211; RUNNERS.md:206, :282 | `P1-…/poc_clause_lf_exception_flag_vs_shape.py` | P1-05 |
| M-3 | MEDIUM | The `kind:"nonce"` scopes `invocation`, `assent` and `session-open` have no stated semantics. The reference applies `("invocation", n)` to every grant. | invocation.schema.json:693; SPEC-06:69, :84, :179 | `P1-…/poc_nonce_entry_scope_semantics_unstated.py` | P1-06 |
| M-4 | MEDIUM | Six more rows (S3:401, :663, :833–836) carry the same impossible open entry. For Go's reading they pass only by coincidence, so they don't test their named rules. | SPEC-06:183 | `P2-…/poc_seed_open_request_id.py` | P2-04 |
| M-5 | MEDIUM | The rest of the R8.5 pool check (other-window branch, scope widening, sibling-window pools) is unstated; 3 of its 5 branches are pinned by no row. | SPEC-06:105; seallink_ref.py:3464-3486 | `P2-…/poc_r85_branch_pinning.py` | P2-05 |
| M-6 | MEDIUM | FORK #3 and #1 vectors don't test what they name. S1:1137 has no `0x10` to forfeit. S1:1136 does not assert the `0x13` outcome. S2:1001 is a seq-1 shadow, so it still refuses with the recompute removed. | S1:1136, :1137; S2:1001 | `X1-…/poc_fork3_vectors_nondiscriminating.py`, `poc_fork1_shadow_vector_nonisolating.py` | X1-04 |
| M-7 | MEDIUM | F-31(b) residual: `session.quotas` are not applied to quota-free capabilities. A session with max 1 admits 5 uses. | SPEC-06:191 | `X2-…/poc_session_quota_applicability_bypass.py` | X2-06 |
| M-8 | MEDIUM | The text does not fix `verify_migration` two-fault precedence: the RUNNERS:187 listing and the reference disagree. | RUNNERS.md:174, :187; SPEC-07:36 | `X2-…/poc_migration_two_fault_precedence.py` | X2-07 |
| M-9 | MEDIUM | 11 ADR *Decision* statements in 7 ADRs contradict draft.25: ADR-007:31 ×3, ADR-020:30, ADR-026:34, ADR-031:29, ADR-033:28 ×2, ADR-037:30, ADR-038:34, ADR-038:35. The claimed "corrected all 9" holds for 8/9, and the draft.25 ADR edits added new errors. | decisions/ADR-*.md; CHANGELOG.md:26 | `G-…/poc_adr_decision_d25.py` | G-02 |
| M-10 | MEDIUM | Promotion text contradicts itself. CONFORMANCE:70 freezes `vectors/**`, yet §4.1 forces RUNNERS.md labels to change. SPEC-00:121 keeps an errata carve-out the allowlist forbids. CONFORMANCE says GUIDE-01 "allowed", the gate says "required". | CONFORMANCE.md:70, :88; SPEC-00:121; RUNNERS.md:1, :3 | `G-…/poc_promotion_text_d25.py` | G-03; Rust peer note |
| M-11 | MEDIUM | `d25m-f-pred-cold-tea-lrh-mismatch-refuse` refuses because of a trailing post-TEA hop, whatever the `log_root_height` value. | SPEC-05:156-157; S2:1066 | `D-…/poc_d25m_f_pred_cold_tea_lrh_nonisolating.py` | D-02 |
| M-12 | MEDIUM | `d25m-i-iss-anchor-bad-witness-w-refuse` also fails the linkage rule, so it refuses even with Witness Profile W disabled. | SPEC-02:203-207; S3:857 | `D-…/poc_iss_anchor_w_vector_nondiscriminating.py` | D-03 |
| L-1 | LOW | draft.23 M-14(d)/(e) residues (fraud-path strict stop; deeper-ancestor freeze) still have no isolating vector. | SPEC-05:157, :160 | `X1-…/d24_rerun/C/check_prior_m14_residues.py` | X1-05 |
| L-2 | LOW | The `ipfs://` CIDv1 check has an unstated minimum length: text-valid git-raw+sha1, identity and truncated CIDs are refused. | SPEC-01:237; seallink_ref.py:5215 | `X2-…/poc_cidv1_min_length_code_only.py` | X2-08 |
| L-3 | LOW | The `Evidence / Maturity` → `dual-impl` rule exists only in CONFORMANCE:70; no tool enforces it. 11/11 headers are still `prose`/`vectors`. | CONFORMANCE.md:70; SPEC-00:116-121 | `G-…/poc_promotion_text_d25.py` (d) | G-04; parallel M1 |
| L-4 | LOW | `SealVout <= 4294967294` is schema-only: no general prose and no boundary-admit vector. Its fix label also differs between the schema (FIX-08) and the CHANGELOG (FIX-09). | common.schema.json:67-71; SPEC-06:101 | `G-…/poc_minor_text_d25.py` | G-05 |
| L-5 | LOW | SPEC-05:220 allows `CHAIN_FRAME_INVALID` "if schema validation is disabled", but Step 8 is mandatory. | SPEC-05:220; SPEC-01:46 | same | G-06 |
| L-6 | LOW | Release-scoped `FORK #N` labels collide inside normative text: SPEC-05:205 `FORK #5` (draft.22) vs draft.25 FORK #5; log.schema.json:385 `FORK #2`. | SPEC-05:205; log.schema.json:385 | same | G-07; Go peer note |
| L-7 | LOW | ADR index hygiene: the README:96 timeline for ADR-032 is stale; 9 ADRs edited in draft.25 have no History entry; ADR-026:35 cites a non-existent `LogInclusionProof`. | decisions/README.md:96 | `G-…/check_adr_index_d25.py` | G-08 |
| L-8 | LOW | 19 of 47 `allow_malformed_chain` fixtures violate none of the listed RUNNERS:138 invariants. 18 of them are new d25m-* cases. | RUNNERS.md:138 | `D-…/poc_exempt_flags_without_listed_invariant.py` | D-04 |
| L-9 | LOW | New positive S2:1104 materializes a `0x14` tx whose P2WPKH witness cannot spend its prevout. | RUNNERS.md:138; SPEC-02:203-204 | `D-…/poc_positive_unbound_witness_d25.py` | D-05 |
| L-10 | LOW | No tool, gate or workflow enforces the "every shard ≤ 45 MiB" property. | CHANGELOG.md:7, :24; README.md:88 | `D-…/poc_shard_size_ceiling_ungated.py` | D-06 |
| L-11 | LOW (lowered from BLOCKER-conditional) | The old `deploy-site.yml` files on signed tags draft.18 and draft.21–24 can still be dispatched and read the short `origin/main`; a shadow tag hijacks them. Today this is blocked only by GitHub-side settings that are not recorded in the repo. | CHANGELOG.md:10; CONFORMANCE.md:68; `v1.0.0-draft.24:.github/workflows/deploy-site.yml:49-56` | `R-…/poc_old_deploy_site_origin_main_shadow.py` | R25-01 |
| L-12 | LOW | Gitlinks (mode 160000) are invisible to the "whole-tree" `--promoted-from` allowlist; they can be added or re-pointed between rcN and v1.0.0. | CONFORMANCE.md:70; verify_rc1_gate.py:999-1060 | `R-…/poc_promotion_gitlink_invisible.py` | R25-02 |
| L-13 | LOW | The deploy job installs a floating `wrangler@4` (4.172.1 on 2026-12-09) while holding `CLOUDFLARE_API_TOKEN`. The Node runtime of wrangler-action v4.1.3 is unverifiable. | deploy-site.yml:259-264 | `R-…/poc_deploy_wrangler_unpinned.py` | R25-03 |

### 1.2 BLOCKER details

#### BLK-1 — `JournalSeed.nonces`: text `{scope: nonce}` vs reference "bare scope-less key" (S1:1212, S1:1216)

**Text**
- RUNNERS.md:103: "`nonces`: map `{ "<scope>": Hex64 }` (for invocations, `<scope>` is `leaf_grant_id`; for non-invocation scopes, `"auth"` / `"owner-command"`)". RUNNERS.md:104 contrasts this with `auth_nonces`, which is "keyed strictly by bare `Hex64` nonce".
- SPEC-03:183, Step (5): the nonce must be unused and "not in `journal.nonces`".
- SPEC-03:190, Step (12): appends `nonce{scope:"auth"}`.
- runner-contract.schema.json:266 has no `propertyNames`, so both encodings validate.

**Fixtures.** `nonces = {<request nonce>: <other digest>}`, with `auth_nonces[n].used = false`.

**Reference**
- The loader stores keys verbatim (sv:1144-1145).
- Every consumer looks the request nonce up as a bare key, as well as the `("auth", n)` tuple: sv:4952-4953 (challenge), :5190-5191 (upgrade), :5404 (owner-command), :17229-17231 (invocation), :19105 (session-open).
- So a seeded key is consumed in every scope, and the value is ignored. A RUNNERS-literal `{"auth": n}` is never matched.

**PoC** (`P1-…/poc_nonce_seed_key_semantics.log`; S1:1212 and S1:1216 behave identically):

| Seed | Reference result |
|---|---|
| As published | `REFUSE AUTH_CHALLENGE_INVALID` |
| `{"auth": nonce}` (RUNNERS literal; Rust's fix) | `ADMIT` |
| `nonces` removed (the text-literal meaning of the published seed) | `ADMIT` |
| `initial_entries[nonce{scope:"auth"}]` | `REFUSE` |

- A text-literal verifier must ADMIT, so Rust is right.
- Only 3 rows in all 11 suites seed `nonces`: S1:1212, S1:1216 and S3:617 (M-1).

**Fix (preferred)**
- Replace the two seeds with schema-typed `initial_entries:[{"kind":"nonce","body":{"scope":"auth",…}}]`. Every reading then agrees and H-10 gets pinned.
- Delete `JournalSeed.nonces`, or rewrite RUNNERS:103 to say what the loader does and add `propertyNames: Hex64`.

#### BLK-2 — S1:1235 untyped clause admitted through an unstated Step-6/7/8 bypass

**Text**
- RUNNERS.md:206 requires "full SPEC-01 §7 Steps 1–10", with `allow_untyped` enabling only the Step 4d LF exception (SPEC-01:21).
- SPEC-01:213, Step 6: "Any missing … `type` refuses `WIRE_TYPE`".
- Even if the object were validated as a `ClauseObject`, it would fail: `machine_terms: {}` lacks the required `capabilities` (contract.schema.json:9 via :31).

**Reference.** sv:2302-2304: `if obj_type is None: if not allow_untyped: return False, "WIRE_TYPE"`. A type-less root therefore skips Steps 6, 7, 7b and 8. No production caller passes the flag.

**PoC** (all through the reference):

| Input | Reference result |
|---|---|
| Published row | ADMIT |
| `{"foo":"bar"}` | ADMIT |
| Bypass removed in memory | S1:1235 → `REFUSE WIRE_TYPE` (= Go and Rust); 1 of 228 `raw_wire` rows changes |

**Fix.** Make the row `REFUSE WIRE_TYPE` and drop the bypass. Alternatively, specify a separate syntax-only `ClauseObject` operation in RUNNERS and give the fixture valid `machine_terms`.

#### BLK-3 — S3:79 depends on a code-only R8.5 rule for parents without quotas

**Text.** SPEC-06:105 (ii): "for every `q` in `delegate.pools[]`, `pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max)` (with any unmatched/orphan pool entry bounded by covering parent/contract capabilities…)". Neither "orphan" nor "covering" is defined.

**Row and reference**
- In S3:79 the parent `mail/read` has no quotas, and the pool is 10.
- The empty sum is 0, so 10 > 0 must refuse `GRANT_CHILD_WIDER`; Go and Rust both do.
- `seallink_ref.py` `_pool_ok_against` has a branch 3, `return True` (:3479): no covering quota means unbounded.

**PoC** (`P2-…/poc_r85_unquoted_parent_pool.log`)
- The generator rebuild is byte-identical to the published row.

  | Pool | Parent quota | Reference | Literal text |
  |---|---|---|---|
  | 10 | none | ADMIT | REFUSE |
  | 1000 | none | ADMIT | REFUSE |
  | 2^53−1 | none | ADMIT | REFUSE |
  | 2^64−1 | none | ADMIT | REFUSE |
  | 10 | 9 | REFUSE | REFUSE |
  | 10 | 10 (peers' fix) | ADMIT | ADMIT |

- Of 89 delegation rows, only S3:79 changes outcome.

**Security.** None. The issuer signs the pools, and per-row accounts cap usage at 5 per row.

**Fix.** Write branches 1–3 and the scope rule into SPEC-06:105, keep S3:79 and add the quota-9/10 siblings. Alternatively, fund the parent with 10.

#### BLK-4 — `module:"core"` rows that seed `bearer-sessions` state (S1:1002, S3:833–836)

**Text**
- RUNNERS.md:94: a `core` case runs with `enabled_modules = ["core"]`.
- RUNNERS.md:100: seeds are persisted state, replayed in order.
- SPEC-01:215: `session-state` entries require `bearer-sessions` (Step 7b).
- SPEC-06:216: an entry that fails replay gives `JOURNAL_LOST`.

**Reference**
- `FencedJournal.from_dict` replays seeds through `append`, which has no module state (sv:1104-1125, :1424-1520).
- The reference's own `journal_entry_wire` runner does gate the same body: `core` → `ACTION_UNSUPPORTED`, `bearer-sessions` → `ADMIT`.

**Root cause.** The generator's `_default_module(runner)` (build_security_suite.py:1611-1618) tags these rows by runner, not by what they seed.

**PoC.**
- A text-faithful runner gives `JOURNAL_LOST` on all 5 rows, which is Rust's result.
- With `module := bearer-sessions`, both the reference and the text-faithful runner reproduce the published outcome.
- Sweep of 3,397 rows: 14 have module mismatches. 9 are deliberate core-only negatives; the 5 unintended ones are exactly these.

**Fix**
- Tag the 5 rows `bearer-sessions`.
- Gate seed replay in the reference.
- Add a core-only `session-state` seed → `JOURNAL_LOST` control.

#### BLK-5 — S3:883 seeds a session-open entry no host can persist

**Text.** SPEC-06:183: `session_id = object_id(open.payload)` and `request_id = object_id(open.payload)`. A conforming `op:"open"` entry therefore has `request_id == session_id`.

**Row and reference**
- The seed has `request_id 7b68b63c…` and `session_id dbdf6621…`, from generator labels `d25ml-l9-r0` and `-s0`.
- The reference never compares the two.

**PoC.**

| Input | Reference | Strict (Go) reading |
|---|---|---|
| Published | ADMIT | `REFUSE SESSION_INVALID` |
| Go's fix | ADMIT | ADMIT |

**Security.** None: no open payload is persisted for the check to bind to.

**Fix**
- Set `request_id = session_id` in S3:883 and in the 6 related rows (M-4).
- List the invariant among the SPEC-06:216 replay checks, or state that replay does not check it.

#### BLK-6 — FORK #3 veto forfeiture is non-causal and applied to `B_1` under a pending `0x13`: origin hijack

**Text**
- SPEC-04:256(b): an owner-authored `0x10(cand_id)` on `B_1` "immediately aborts `0x13` and restores `B_1`".
- SPEC-04:213 and :258 allow forfeiture of `B_1`'s veto **only during a pending `0x0c`**.
- SPEC-04:248 allows over-cap forfeiture under a pending `0x13` **only for `B_2`**.
- SPEC-02:38 and :330: the cap is counted "non-retroactively … `confirmed_height <= at_height`".
- SPEC-04:217: "a valid `0x10` veto confirmed before lockout is NEVER retroactively invalidated".

**Reference** (sv:7843-7856):
```python
win_end_r = min(pending_reb["deadline"] - 1, eval_h)
...
if not self._binding_history_over_cap(nrec_rb1, win_end_r):
    rb_cancel_sources.append(act_ni)
```
- `B_1`'s count runs to the end of the window, so updates confirmed **after** the cancel are included. If the total is over the cap, all of `B_1`'s `0x10` events are dropped from scheduling.
- The pending-`0x0c` branch (sv:7826-7841) uses the same non-causal `win_end`.
- The causal per-cancel check at sv:7040 is never reached.

**Attack.** Mode `none`, where `0x10` is the owner's only defence:
1. The thief holds the hot `B_1` key and issues a `0x13` with `delay_blocks` up to 35,000.
2. The owner confirms a `0x10`.
3. The thief appends more than 16,384 routine `B_1` updates before `deadline − 1`. At one per block this fits in the window and costs only fees.
4. The `0x13` matures and the origin ADMITs the thief's `B_2`.

**PoC** (`X1-…/poc_overcap_veto_retroactive_0x13_hijack.log`; lead re-run in fresh worktree `-lead`: `lead/blocker-reruns/X1-01_….lead.log`). The cap is set through the RUNNERS.md:42 `max_history_steps` override.
```
D owner 0x10 @h13+10, +2 thief updates, cap=16384      -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
E owner 0x10 @h13+10, +2 thief updates, cap=4 [ATTACK] -> ADMIT_AUTONOMOUS active=id/alice-v2 rebind=promoted
F = E evaluated at_height=749615 (after the cancel)     -> ADMIT_AUTONOMOUS active=id/alice-v1 rebind=cancelled_restored
variant 2 (S1:891, rogue 0x0c cancelled by the owner's 0x10): J cap=6, +2 later B_1 updates -> recovery=promoted
RESULT: CONFIRMED
```
- E vs F is a retroactive flip of the same chain.
- The text-literal mutant (`B_1` keeps its veto) changes **0/827** name-domain rows, so the vectors cannot tell the two behaviours apart (H-6).
- The parallel red-team's `poc_f01_origin_0x0c_cap_and_hijack.py` reproduces the same flip on the clean tag (§5).

**Fix**
- Count forfeiture causally at `h_cancel`, using the existing sv:7040 check.
- Remove `B_1` forfeiture under a pending `0x13`, or specify it in SPEC-04 §6.1 with causal semantics.
- Add two "cancel, then spam `B_1` over the cap → `cancelled_restored`" vectors, one for `0x13` and one for `0x0c`.

### 1.3 HIGH details (condensed; full text in the slice FINDINGS)

- **H-1 (X1-02).**
  - The cause: `_scan_confirmed_0x0b_breaks` sets `scan_cap = min(len(updates), max_history_steps)` (sv:4075). Its tail loop (sv:4134-4140) checks only `prev_input` and block membership, never `0x0b` frames.
  - The effect: 5 of 5 frozen-log vectors (S2:540, :979, :1017, :748, :791) flip from `REFUSE CRED_ISSUER_CLOSED` to `ADMIT` once the `0x0b` is entry #cap+1.
  - `poc_log_seal_freeze_dropped_real16k.py` reproduces this with a real 16,385-entry history and the default cap: 16,384 entries REFUSE, 16,385 entries ADMIT.
  - **Why HIGH and not BLOCKER:** the attacker cannot fill the cap; the issuer must already have 16,384 owner updates.
  - Lead re-run: `lead/blocker-reruns/X1-02_….lead.log`.
  - **Fix:** keep scanning the tail for owner-authored `0x0b` frames, or fail closed with `NAME_HISTORY_UNAVAILABLE`.
- **H-2 (X2-01).**
  - On the invocation path with a starts ceiling of 2, the 3rd halt is refused `QUOTA_EXCEEDED`.
  - On the bearer path with the same capability, 12 of 12 halts ADMIT and 12 `session-use` entries are written.
  - CHANGELOG:17 claims "zero-debit `halt` anti-flood caps" (E-04). This is the same journal-flood class as draft.24 H-2, reached through the sibling entry point.
  - **Fix:**
    - In `verify_bearer_session`, count zero-amount halt lines in both `reservation` and `session-use` entries, or refuse zero-debit halts on the bearer path.
    - State the rule in SPEC-06:191 and PROFILE-agent:107.
    - Add a vector.
- **H-3 (X2-03).**
  - Example: root capabilities P0 (Work, quota K max 2) and P1 (Inbox, K max 2) share one `own` account, so the root's real K budget is 2 (the third use is refused).
  - R8.5 nevertheless accepts pool K = 4, in both the reference and the text formula; draft.24's `max()` refused it.
  - **Fix:** aggregate ceilings per quota 4-tuple the way run-time accounting does (`max` across capabilities sharing K), or give the `own` account a capability index. Add the vector.
- **H-4 (X2-05).**
  - Probe: S3 `d13-m8-…-0x0b-refuses-cred-issuer-closed` with its root grant re-signed by an unrelated key.
  - The reference gives `REFUSE WIRE_SIGNATURE` with 0 appends. The SPEC-06:152 order gives `CRED_ISSUER_CLOSED` plus a closure write.
  - SPEC-05:121 (6f before 6g) and SPEC-06:200 require the reference's order.
  - **Fix:** reorder 7c and add the two-fault vector.
- **H-5 (D-01, raised).**
  - S2:528, :624 and :665 (non-orphaned heads) persist `log_root_height` 749985. The root seq-1 tx `85b9a222…` is at 749200.
  - The reference ADMITs with the declared value, with the physical value, or with 1.
  - It then persists the wrong 749985 into the new head. That would wrongly freeze an honest pre-theft log for an `h_seg ∈ (749200, 749985]`, i.e. a false REFUSE.
  - On honest RBF it recomputes the value (749200 → 749201), contrary to SPEC-05:198 "preserving".
  - A verifier that follows SPEC-05:189 literally refuses 3 canonical ADMIT rows. Neither peer implements the warm cross-check, which is itself evidence that the vectors do not pin it.
  - **Fix:**
    - Correct the 6 fixtures.
    - State whether the warm path must locate the root seq-1 tx.
    - Reconcile :198 with recomputation.
- **H-6 (X1-03) — unpinned D25 log/name fixes.** Each mutant below changes 0 affected portable rows:
  - `f10_b1_keeps_veto_under_0x13` and `f10_b1_keeps_veto_under_0x0c`;
  - `f10_cap_ignored_in_automaton` (`origin_status` has 3 `max_history_steps` rows, all ADMIT);
  - `f11_p2pkh_theft_not_hseg_stop` (F-09A/B);
  - the Mode-4 raw L1_zombie bindings `role` (sv:13359), `prev_log_outpoint` (:13362) and `seq` (:13363), each 0/654 rows. Deleting any one of these convicts an honest successor;
  - D24-FIX-12 P2 `_backing_grant_preauth_ok`, 0/3,332 rows.
  - This agrees with the CI survivor list: on draft.25-touched lines, `_scan_confirmed_0x0b_breaks` survives 10/16 and `verify_log_checkpoint` 11/24.
- **H-7 (X2-02).**
  - `_journal_read_only_closures` as a no-op flips 0 of 3,307 cases; F-16C flips 0/258, F-16A 0/212, M01d 0/120, and F-27 0/3,422.
  - The property still holds dynamically: with every signature forced invalid, verifier entry points write nothing. The portable oracle simply never tests it.
- **H-8 (X2-04).**
  - H01 replaced by the verbatim draft.24 function: 0/706 flips.
  - Legacy-seed rejection: 0/205.
  - Binary CIDv1 parsing replaced by the regex alone: 0/1,442.
  - The `.ssh` segment: 0/128. The `.ssh` vector is non-isolating because draft.24's `id_ed25519` filename rule already refuses it.
- **H-9 (G-01).**
  - A white-box counter over 153 TEA/inclusion cases shows the pre-TEA branch running only from `verify_credential` (7 rows).
  - `verify_notary_act` (14 calls), `verify_release` (3), `verify_artifact_ticket` (4) and the 28 `StateRecordInclusion` calls never enter it.
- **H-10 (P1-03).**
  - Over 137 auth rows: dropping the scoped `("auth", n)` check kills 0 rows, and also dropping `used` in auth_upgrade kills 0; dropping the bare seed fallback kills 2 (S1:1212/1216).
  - The S3:349 replay refuses only because `auth_nonces` is empty after restart.
  - **Fix:** apply BLK-1's fix, plus a same-process auth_upgrade double-submit row and an auth_upgrade row with `used:true`.

### 1.4 OPS observations (not counted)

- **OPS-1.** The Release was published at 2026-12-08T17:53:58Z.
  - The `Deploy seallink.org to Cloudflare Pages` job (147683998515) did not run until **2026-12-09T09:51:56Z**, gated by the `production` environment's required reviewer. For about 16 hours the live site still served draft.24.
  - The live parity in §2.9 was measured after 10:13Z on 2026-12-09.
- **OPS-2.** `/releases/v1.0.0-draft.1/…` returns 404. This pre-existed and is outside the draft.2–24 range the brief asks about.
- **OPS-3.**
  - The stdlib `Python-urllib` user agent gets 403. The same request with a python-requests UA gets 200. This is a platform bot rule and pre-existed.
  - The site root sends no `Strict-Transport-Security` header.
- **OPS-4.** Repository and `production` secret scoping cannot be read with a push-level token (HTTP 403). The env-less `deploy-site.yml` files on draft.3–20 can still be dispatched (see L-11).
- **OPS-5.** `mutation_audit.py --list-sites` does not check that the floor's `required_vector_suites` exist; `speclint.py` does, and refuses. This is a floor *tightening* only, so it is not a fail-open (§2.6).
- **OPS-6.** `main` has no `conformance/implementer-signers` yet, so the first rc1 release fails closed at `release.yml:113` until a reviewed file is merged (R notes).

---

## 2. Empirical verification log (lead)

All lead scripts and logs are in `work/lead/`. The checkouts used were detached worktrees of the tag: `-run`, `-vo`, `-probe` and `-lead`.

### 2.1 Provenance

| Check | Result |
|---|---|
| Tag → commit → tree | `c18fb6a2…` → `93eb5971…` → `a974ab2e…` (matches the brief) |
| Signature | Good "git" signature, ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`, principal `ivan@relux.works` in `ALLOWED_SIGNERS` |
| `origin/main` | `93eb597` (2026-12-09 10:04Z and 2026-12-10 00:01Z) |
| Diff vs draft.24 | 121 files, +13,073 / −4,990 |

### 2.2 Speclint with two hash seeds, and NDJSON (`work/lead/runs/`, `check_ndjson_d25.{py,log}`)

| Command (Python 3.12.16, `-P -s`) | Result |
|---|---|
| `PYTHONHASHSEED=1 tools/speclint.py --strict --require-jsonschema --emit-ndjson full.ndjson` | `PASS: 0 errors.` in 1:58.87. Self-tests pass: `seallink_ref` and `seallink_verifier` (31 suites); 10/10 verifier meta-mutations killed. |
| `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson vo.ndjson` | `PASS: 0 errors.` in 1:34.34 |
| `cmp full.ndjson vo.ndjson` | identical: 3,845 rows, 654,135 B, sha256 `03dd2f10a5aea95bc444882a2c9e9686e35a459b1ca7648fd5d7d9f9a728f4e9` |
| Speclint counters | 11 normative docs; 123 rule IDs; 39 object types; 90/90 refusal codes executed; 15 + 2 schemas; 11 suites; 517 crypto/logic checks; 3,424 live verifier checks; 21,764 schema checks |
| Canonical framing | 0 non-canonical lines (sorted compact JSON, LF), 0 duplicate `(suite,id)` pairs, 0 `ok:false` |
| Rows per suite | constraints 131; ledger 101; matrix 90; S1 1,272; S2 1,158; S3 877; trace-01 4, trace-02 8, trace-03 9, trace-04 4; wire 191 |
| Contradictory `ok:true` | **0** of 3,397 security and matrix rows matched against `expected_verdict`/`expected_refusal` (3,307 + 90); 0 unmatched |

### 2.3 Peer triangulation: blind implementability (`check_ndjson_d25.log`)

| Peer | NDJSON sha256 | Order identical | Rows ≠ canonical |
|---|---|---|---|
| Go `5693896` (go1.25.5) | `f3386199a959…` | yes | **3**: S1 `d25m-g-wire-untyped-clause-exact3-admit`; S3 `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit`; S3 `d25m-l-bearer-extra-count-other-max0-admit` |
| Rust `96ee3dd` (rustc 1.91.0) | `f3e261b6ea7d…` | yes | **9**: S1 `d20-fix22-own-host-session-terminate-admit`, `d25m-d-ac-nonce-in-journal-nonces-refuse`, `d25m-d-au-nonce-in-journal-refuse`, `d25m-g-wire-untyped-clause-exact3-admit`; S3 `bnd-delegation-…`, `d25m-g-j-ss-{dup-open,open-reused-tok,extend-closed,extend-reused-tok}-refuse` |

- The union is **10 distinct rows**, 2 of them shared.
- Adjudication: BLK-1 (2 rows), BLK-2 (1), BLK-3 (1), BLK-4 (5) and BLK-5 (1). In all 10 the peer reading is supported by the text.
- Both peer manifests carry `status: fail`, so they cannot qualify as rc attestations.
- Unadjudicated peer notes that change no row:
  - Rust: "Tier-2 historical count wording" (PROFILE-artifact:53 vs SPEC-02:153).
  - Rust: S2:1154–1156 termination fixtures, which refuse before reaching the seal branch.

### 2.4 Attestation digests from text alone (`digests_from_text_d25.{py,log}`, `digests_tool.log`)

- The method implements §4.1 items 1–4 literally and reads only the 41 normative files, the 11 vector files and `conformance/traces-regtest/SHA256SUMS`. The lists are parsed from CONFORMANCE.md itself and are ASCII-sorted.
- Worked examples:
  - mini-golden `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`
  - RUNNERS line-1 example `d9c2c21401c54067b494fbe5ad3c3626c35b190b6d318b64af3331d345e06af2`
  - Both reproduce. The G slice also showed that none of 15 alternative readings reproduces them.

| Digest | Text script | `verify_rc1_gate.py` | Go | Rust |
|---|---|---|---|---|
| `normative_tree_sha256` | `a7f6e3658912cc9986f8bac73fc3e75563cbc76b057d2e4eabf2908e0764c155` | = | = | = |
| `normative_content_sha256` | `bad465b92752a7a39d982e747e56816a0d6061346f13be23869372456af23094` | = | = | = |
| `vectors_tree_sha256` | `9a24a29550f56699044978f04ca9876d7a09e71cee6e438f55f536d4e549965d` | = | = | = |
| `live_traces_sha256` | `c02af398fbd201afb7ced3bf0fc88a754c3bcfe7f81169cb02d6c15cc56251f6` (= `SHA256SUMS:1` = file bytes) | — | = | = |

- After normalization, 0 residual `1.0.0-draft.25` labels remain.
- Per-suite digests are listed in `digests_from_text_d25.log`.

### 2.5 ChainView physical coherence (slice D; `work/D-chainview-physics/`)

- The checker implements RUNNERS.md:133–138 and SPEC-02/05 from the text, without `tools/` logic.
  - Self-test: 16/16 injected defects caught; primitives pass 35/35 goldens.
- **3,085 evaluations** across all 11 suites:
  - by class: 853 positive, 2 UNCERTAIN, 2,166 non-exempt negative, 47 exempt, 17 schema-negative;
  - by suite: S1 1,018, S2 948, S3 1,002, matrix 75, traces 4/8/9/4, constraints 17.
  - The wire and ledger suites carry no ChainView.
- **0 non-exempt violations** of I1–I9 (the :138 list) or I10–I15 (other stated MUSTs).
  - This covers 69,405 spend edges, 57,554 `spent_by_txid` markers, 10,489 FIRSTUPDATEs, 4,300 sighash comparisons and 420 seal/assent MTP pairs.
- `allow_malformed_chain`: 47 exempt fixtures, all REFUSE; 0 positive or UNCERTAIN.
  - 28 of the 47 violate a listed invariant; 19 violate none (L-8).
- Shards (≤ 47,185,920 B each, but ungated; L-10):

  | Shard | Bytes | MiB | Cases |
  |---|---|---|---|
  | 01 | 36,179,778 | 34.50 | 1,272 |
  | 02 | 39,930,038 | 38.08 | 1,158 |
  | 03 | 33,482,613 | 31.93 | 877 |

  - The 3,307 total = draft.24's 2,891 + 416 new cases.
- `log_root_height`: 235 cases with 334 declarations.
  - The 8 draft.24 BLK-2 fixtures are now consistent.
  - 11 of 12 negatives named for lrh isolate (D-02 = M-11 is the exception).
  - **6 positive fixtures are inconsistent** (H-5), as are 11 negatives where the inconsistency is incidental.
- Isolation of new negatives:
  - 333 new negatives; 119 executed through the reference.
  - 102 isolate; 1 is non-isolating (M-11); 1 does not discriminate W (M-12); 13 unresolved; 214 not probed.

### 2.6 `conformance/floor.json` fail-closed probes (`probe_floor_json_d25.{py,log}`)

The probe edits only `conformance/floor.json` in a scratch worktree and restores it afterwards.

- **`mutation_audit.py --list-sites`: 35 variants.**
  - The valid file passes.
  - Of the 34 malformed variants, **33 fail closed**:
    - root `[]`, `[floor]`, `null`, string, `{}`;
    - unknown top-level key; unknown nested `mutation_min_sites` target and op; unknown kill-pct bucket, `full` target, `vectors_only` target and mode;
    - missing top-level key;
    - bool, string, negative and float site floors; kill-pct `100.5`, `"NaN"`, literal `NaN`, `Infinity`;
    - **duplicate keys**, all rejected by the `object_pairs_hook`: a top-level `mutation_min_sites` duplicate that lowers floors, a same-value top-level duplicate, a nested duplicate inside `vectors_only.verifier` (before or after), and a nested duplicate inside `mutation_min_sites.verifier`;
    - `mutation_min_sites: []`, `vectors_only.verifier: []`, `mutation_min_sites.verifier: []`;
    - empty or duplicate `required_vector_suites`;
    - UTF-8 BOM; trailing garbage.
  - The one pass is `required_vector_suites += "bogus.json"`. That is a floor *tightening*, not a fail-open; speclint rejects it (OPS-5).
- **`speclint.py --strict --require-jsonschema --vectors-only`: 12 variants.**
  - The valid file passes.
  - **11/11 malformed variants fail closed**: root `[]`, unknown top-level key, unknown nested op, unknown `vectors_only` mode, top-level duplicate-key lowering, nested duplicate `all`, nested duplicate `logic`, `mutation_min_sites: []`, `vectors_only.verifier: []`, bogus required suite, literal `NaN`.
- Both tools call the single shared `mutation_audit.load_floor_json_strict` (`mutation_audit.py:169`; `speclint.py:3047`). The draft.24 L-1 duplicate-key fail-open is **fixed**.

### 2.7 Mutation audit

**CI, Release run `48108040867`** on the exact commit (job logs in `work/lead/ops/job_*.txt`, summaries in `ci_release_mutation_summaries.txt`):

| Target | refusal-return | wrong-code | boundary | logic | Total |
|---|---|---|---|---|---|
| full verifier | 1553/1553 | 991/991 | 476/476 | 1177/1177 | 4197/4197 |
| full ref | 527/527 | 186/186 | 339/339 | 251/251 | 1303/1303 |
| full adapter | 39/39 | — | 64/64 | 77/77 | 180/180 |
| **full, all targets** | | | | | **5,680/5,680 (100.0%)**, 0 exceptions, 0 timeouts |
| portable verifier (split jobs) | 1238/1553 (79.7% ≥ 79.2) | 877/991 (88.5% ≥ 88.0) | 423/476 (88.9% ≥ 88.3) | 1004/1177 (85.3% ≥ 84.8) | **3542/4197 = 84.39% ≥ 83.8%**, exceptions 0, timeouts 0 |
| portable ref (`--mode all`) | | | | | **356/1303 = 27.32% ≥ 26.9%**, 38 exceptions (not counted as kills), 0 timeouts |

The aggregate floor gate printed: "OK: combined portable verifier --vectors-only kill rate = 84.39% (3542/4197 >= 83.80%, exc=0, timeout=0)".

**Local runs** (`work/lead/runs/`, Python 3.12.16 `-I`, detached `-run`/`-vo` worktrees, under load):

| Command | Result |
|---|---|
| `mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100 --workers 5` | **5680/5680 (100.0%)**, semantic_fail 5680, exceptions 0, timeouts 0; 4,998 s; exit 0 |
| `--target verifier --mode all --strict-semantic --vectors-only --workers 4` (**unified**) | **3542/4197 (84.4%)**, **exceptions 0**, timeouts 0; 2,261 s; exit 0 |
| `--target ref --mode all --strict-semantic --vectors-only --workers 4` | 356/1303 (27.3%), exceptions 38, timeouts 0; 1,146 s; exit 0 |

**Portable kill rate on draft.25-touched lines** (`vo_survivors_vs_d25_diff.{py,log}`: CI reports × `git diff 58ab5b5 93eb597`): **319/377 = 84.6%** (boundary 86.5%, logic 89.3%, refusal-return 78.0%, wrong-code 83.6%). Unchanged lines: 3,223/3,820 = 84.4%.

- The ≥ 80% claim holds.
- Caveat: a kill rate does not mean the fixes are pinned. Whole-fix neutralization (H-6 to H-10) shows the security-relevant fixes that survive. The survivors are concentrated in `verify_log_checkpoint` (11/24 sites) and `_scan_confirmed_0x0b_breaks` (10/16).

### 2.8 Regtest evidence (`check_traces_evidence_d25.{py,log}`, `traces_self_check.log`)

| Check | Result |
|---|---|
| `run_traces_regtest.py --self-check` | PASS (AST, refusal-code registry, 82-byte `0x13`, D17-B15, Trace 01/08 gates, SHA256SUMS, artifact_sha256, 19/19 raw-tx provenance) |
| `sha256sum -c SHA256SUMS` | `observed-traces.json: OK`, `trace-07-tier2-spv-fixture.json: OK` |
| `artifact_sha256` | **21/21** match the bytes on disk |
| `artifact_content_sha256` | **21/21** reproduced with the §4.1 text normalizer (17 schemas/registries normalized, 4 `.py` raw) |
| Raw-tx `OP_RETURN` | **19/19** decode as a single SLNK frame. The action set equals the 19 non-reserved v1.0 actions in `registry/opreturn-actions.json`. |
| Run metadata | `spec_version 1.0.0-draft.25`, **`final_tip_height = 1375`**, 1,413.89 s, 78 txs, node `/Satoshi:28.0.0/` |
| Persisted `op_nop_raw_tx_hex` (Trace 09) | 478 B, version 0x7100, segwit; recomputed txid `d02ce7f7…cbb619` = recorded `op_nop_txid` |
| Freshness vs draft.24 | 150 of 642 leaves differ, including **97 of 152** txid/block-hash leaves (deterministic inputs keep the op_nop tx identical) |
| `conformance/p2a-regtest/` | tree `2e513a722d7f0cd900a13aece0f31289349f2a5b` at draft.2 = draft.24 = draft.25; last commit `4ff84e2` (draft.2) |

### 2.9 Live supply chain (`work/lead/live/`)

The checks ran 2026-12-09 10:12–10:14Z, after the 09:52Z deploy.

| Check | Result |
|---|---|
| GitHub Release `v1.0.0-draft.25` | `immutable: true`, prerelease, published 2026-12-08T17:53:58Z, target `93eb597` |
| Assets (API digest = downloaded bytes) | `.md` **1,736,007 B `175d23f08d31c5d9dee812e3b550d092b2e53c92f77f9f9c33a6a5af0fc81e16`**; `.html` **2,367,520 B `71bfd2916cbdf2a79e434c04f227145f26dd96e05b5457b26423f40e393f3557`**; both `.sha256` files match |
| Local rebuild `tools/build_bundle.py --version v1.0.0-draft.25` | `175d23f0…` (byte-identical) |
| seallink.org `/releases/v1.0.0-draft.25/…{.md,.html,.sha256}` | **byte-identical** to the Release (`.html` via one 308 redirect to the extension-less path) |
| Schemas | **17/17** under `/releases/v1.0.0-draft.25/{schemas,conformance/schemas}/` identical to the tag; 17/17 `/schemas/` latest aliases identical; `application/schema+json`, ACAO `*` |
| Registries / decisions | 10/10 registries identical; `/decisions/` plus 38 ADR pages: 39/39 HTTP 200 |
| Archives draft.2 → draft.24 | `.md` parity 22/22 for releases that have assets (draft.17 has no Release; draft.2 has no `.html` asset); `.html` parity holds wherever an asset exists |
| Edge injection | 0 Cloudflare Web Analytics / Email-obfuscation / Rocket Loader markers in any fetched HTML |
| User-agent matrix (curl) | curl, Chrome/131, python-requests/2.32.3, Go-http-client/1.1, reqwest/0.12: all **200** |
| Real clients (`real_clients_draft25.log`) | Go `net/http` (go1.26.8), Rust `reqwest 0.12` (rustls) and Python urllib with a requests UA: all **200**, the same `175d23f0…`/`71bfd291…` bytes, plus schema and Release-page fetches |

**GitHub settings, read-only, 2026-12-10** (`work/lead/ops/rulesets_d25.json`, `ruleset_*.d25.json`, `environments_d25.json`):
- Tag ruleset 28805408 "Protect immutable release tags" is now **`include: ["~ALL"]`**, updated 2026-12-08T01:17:45Z (at draft.24 it was `refs/tags/v*`). Its rules are creation, update, deletion, non-fast-forward, required signatures and linear history. With a push-level token, `current_user_can_bypass: "never"`.
- `production` environment: **required reviewer** plus deployment policy `v*` (tag).

### 2.10 Governance and documentation (slice G; `work/G-governance-docs/`)

| Check | Result |
|---|---|
| `Status: decided` | 12/12 decided docs + RUNNERS.md; `Version 1.0.0-draft.25` exactly once in 14/14; README tables match the headers (11/11) |
| OPEN-QUESTIONS | 6 open: OQ-006 Blocks `chain-tested`; OQ-001/002/003/004/007 `post-1.0`. 0 open rows block rc1 or v1.0.0. |
| §4.1 rendering | GFM (`gh api /markdown`), seallink.org `/docs/CONFORMANCE` and the bundle: 119 code spans identical to the CommonMark parse; 25/25 intended literals; `<bare>` ×7, `<RELEASE_VERSION>` ×5, `<RELEASE_TAG>` ×5, `<path>` ×2 rendered, **0 swallowed, 0 stray `\`**. The whole corpus (19,607 spans in 14 docs) shows 0 differences and 0 `\|` leaks. |
| Closed schemas | 11-suite pin identical in `VectorSuiteDigests` (closed, 11 required), `CanonicalNdjsonRow.suite`, floor.json, §4.1 item 2 and the vectors directory.<br>Present and closed: `predecessor_terminal_denials_root` (pinning gap H-9); `cp_prev` omitted ⇒ `cp_next.seq` const 1 (5 ADMIT and 2 `WIRE_MEMBER` vectors); `NameHistoryCursor.last_block_hash` (required Hex64); `at_height_snapshot`/`at_height` (10 ADMIT, 15 REFUSE); `stopped_at_h_seg` (runner output). `SealVout` max 4294967294 (prose gap L-4). |
| ADRs | 38/38 swept, about 750 Decision claims: **11 contradictions** (M-9) |
| Links | 75 tracked `.md` files, 544 links (537 local): **0 broken** paths or anchors |
| Published claims | 89/89 checkable numbers hold (counts, MiB, modules, percentages, floors, regtest figures, 16 forbidden schemes, 1-to-1 mapping of D25-FIX-01..18). The draft.24 CHANGELOG:31 `+57` nit was skipped as instructed. |

---

## 3. Triple-check `v1.0.0-rc1 → v1.0.0` promotion dry-run (slice R; `work/R-rc1-gate/`)

**Harness.** `rc1_gate_dryrun25.py` (ported from draft.24's 938-scenario harness) ran **1,295 scenarios** in fresh scratch clones:
- local bare origin;
- throwaway `ssh-keygen` keys and synthetic `ALLOWED_SIGNERS` / `conformance/implementer-signers`;
- local tags only, nothing pushed.

Tools: OpenSSH 10.2p1, git 2.53.0. **Result: 1,288 as expected (214 expected PASS, 1,042 fail-closed for the intended reason, 32 observations); 7 UNEXPECTED → L-11 ×4, L-12 ×3.**

| Leg / check | Result |
|---|---|
| `verify_rc1_gate.py --self-test`, **Python 3.11.18** | exit 0, 0.87 s ("15/15 BLK-7/H-1 controls, BLK-4 sk- aliases, FORK #5 Ed25519 torsion/identity/non-canon & ssh-rsa drop, M-25/L15, whole-tree promotion allowlist + GUIDE-01/L04/H09/L22/L23 controls, 41/11 pinned") |
| `--self-test`, **Python 3.12.16** | exit 0, 0.80 s |
| Python 3.11 compile of all 41 tracked `*.py` (PEP 701) | 41/41 compile. Control: draft.24 `verify_rc1_gate.py` fails under 3.11, so the fix is real. The full gate under 3.11 passes: rc1 0.51 s, final 1.07 s. |
| **Leg 1, rc1:** live verbatim `release.yml` with distinct valid Go+Rust attestations (11-field JCS payloads, `ssh-keygen -Y sign -n seallink-rc-attestation-v1`) | **PASS**. Trusted speclint NDJSON = `03dd2f10…` (3,845 rows). **0 code canaries fired**: canaries were in every tracked `.py` plus 11 shadow modules at two locations. |
| **Leg 2, final `v1.0.0`:** `release.yml` final path | numeric RC selection → `git tag -v v1.0.0-rc1` → ancestry on `refs/seallink/trusted-main` → `--promoted-from` → **PASS**. `deploy-site.yml` paths 8/8 PASS (workflow_call TOCTOU pin, dispatch without/with version, draft skip). |
| **Leg 3, triple check** on synthetic `v1.0.0` | speclint 0 errors + NDJSON canonical; `run_traces_regtest.py --self-check` PASS; promotion PASS. With an edited regtest runner or P2A evidence, speclint and `--self-check` still pass, but **the gate fails closed** ("whole-tree allowlist violated"). |
| **Shadow tag `refs/tags/origin/main`** vs HEAD `release.yml` / `deploy-site.yml` (verbatim blocks) | fails closed at the rc path, the final path, and a late re-push after staging: "shadow tag under refs/tags/origin/* detected". Tags or branches named `seallink/trusted-main`, `refs/seallink/trusted-main`, `heads/main` or `refs/heads/main` have no effect. |
| Static workflow facts (`static_workflow_checks25.log`, 77/77 OK) | **0 short `origin/main`** in either workflow; all 12 trust reads use `refs/seallink/trusted-main`, fetched once via `git fetch --no-tags origin +refs/heads/main:refs/seallink/trusted-main`; the guard is the first command and is re-run on the final path. All 30 `uses:` are pinned to 40-hex SHAs; checkout v7.0.1, setup-python v7.1.0, upload-artifact v7.0.2 and download-artifact v8.0.2 are Node-24 majors. 23 real draft.25 CI logs carry 0 `##[warning]`. Exposed: L-13 wrangler. |
| **FORK #5 keys** (G6: 193/193) | All fail closed:<br>• `ssh-rsa`, `rsa-sha2-*`, `ssh-dss`, certificate types;<br>• the Ed25519 identity and all order-2/4/8 points (stock `ssh-keygen -Y verify` *accepts* key-less forgeries for these, so the check is load-bearing);<br>• all 7 `K+T` mixed-order aliases, plain and `sk-`;<br>• 38 non-canonical `y ≥ p` encodings and 2 negative-zeros;<br>• off-curve, 31- and 33-byte keys; ECDSA compressed, hybrid, `x+p`, off-curve and infinity encodings;<br>• `sk-` aliases of one key;<br>• **H-1 separators** VT/FF/FS/GS/RS/CR/NEL/LS/PS/NUL/DEL/BOM plus 25 control bytes;<br>• **BLK-7 controls**: the same key for go and rust (ed25519, ecdsa, sk), the release key as implementer, the same principal, wildcard/negation/comma/cert-authority/quoted decoys.<br>The P-256/384/521 controls pass. Differential vs OpenSSH: 0 disagreements over 6,510 (principal, key) pairs. |
| **Whole-tree `--promoted-from` allowlist** (G11: 177/180) | All fail closed:<br>• `tools/*.so`, `.SO`, `.pyd`, `.pth`, `.pyc`;<br>• package shadows (`tools/json/__init__.py`, `tools/jsonschema/…`) and module shadows (`tools/jsonschema.py`, `json.py`, `sitecustomize.py`, …);<br>• `conformance/floor.json`, `tools/requirements-ci.txt`, `ALLOWED_SIGNERS`, an added `conformance/implementer-signers`;<br>• **every** tracked file under `conformance/p2a-regtest/**`, `conformance/traces-regtest/**`, `decisions/**`, `.github/**`, `tools/**`, `archive/**`, `profiles/drafts/**` flipped by one byte;<br>• mode flips; symlinks; case variants; added `.gitattributes`, `.gitmodules`, `CODEOWNERS`;<br>• GUIDE-01 not bumped, prose-edited, deleted or renamed.<br>README/CHANGELOG content edits pass, as allowlisted. **Gitlinks pass (L-12).** |
| Normative and vector tampering | **41/41** one-byte normative flips fail closed (promotion-only and full gate); **11/11** vector files plus `observed-traces.json` fail closed; 11/11 `vector_suite_sha256` flips (×4 tags); 26/26 label-line probes |
| **Missing GUIDE-01 bump** | fails closed in speclint *and* in the gate |
| **Final `vX.Y.Z` without `--promoted-from`** | fails closed: "MUST provide --promoted-from (L23)" |
| RC/latest selectors (M-25/L15; G4 108/108) | `rc.10 > rc9`, `rc.2 > rc1`, `final > rc`, `1.10 > 1.9`; duplicate RC numbers, `rc0` and `draft.0` fail closed; `deploy-site.yml` default = `--select-latest-tag` |
| Manifest matrix (G2: 400 scenarios ×4 tags) | 0 UNEXPECTED (`total_cases` str/float/bool/NaN/±1, empty NDJSON, …) |
| **Old dispatchable `deploy-site.yml`** (G5 N17) | **4 UNEXPECTED** (draft.21–24), and draft.18 in the PoC: the shadow tag hijacks the gate and the site build → L-11 |

**Lead calibration of R25-01 → L-11.**
- R rated R25-01 a BLOCKER conditional on GitHub settings, because the draft.24 lead had recorded a `v*`-only tag ruleset and no reviewers.
- On 2026-12-10 the lead read the live settings (§2.9):
  - The tag ruleset now covers **`~ALL`** tags with a `creation` rule, and `current_user_can_bypass` is `never` for a push-level token. A write-access attacker therefore cannot create `refs/tags/origin/main`.
  - `production` now requires a reviewer.
- The precondition is closed, but only on the GitHub side. The old workflow files stay dispatchable forever; whether the env-less draft.3–20 workflows can read secrets is unknown (OPS-4); and nothing in the repository records the settings that make D25-FIX-01's "closure" true. That makes it LOW.
- **Fix:**
  - Record the ruleset and environment configuration in `decisions/` or README.
  - Scope the Cloudflare secrets to `production` only.
  - Optionally use a custom deployment-protection rule that admits only the current release ref.

---

## 4. draft.24 carry-over status

| Source | Result on draft.25 |
|---|---|
| **draft.24 9 BLOCKERs** (this author's prior report) | All closed:<br>• BLK-1 (row 1075, FORK #2 `>=`) and BLK-3 (row 2295) are fixed, with peers passing.<br>• BLK-2 (lrh fixtures): the 8 fixtures are fixed, but 6 *other* positives remain → H-5.<br>• BLK-4 (shadow epoch) is fixed (`X1-…/poc_fork1_shadow_epoch_d25.py`: REFUSE; ADMITs only with the recompute neutralized).<br>• BLK-5 (FIDO2 implicit hosts) is fixed (12-origin probe).<br>• BLK-6 (`0x0c` brick) is fixed (87 padded variants over 39 vectors, 0 bricks), but FORK #3 introduced BLK-6 (new).<br>• BLK-7 (F-16) is fixed (text plus S1:1138).<br>• BLK-8 is fixed in the HEAD workflows (residue L-11).<br>• BLK-9 (key aliases) is fixed. |
| draft.24 slice PoCs (C, F, E, H, A, W, D, G, R, lead) | **X2:** 39 PoCs from E/H/A/W: 34 fixed, 2 partial (A-06 d/e; E-06 V2 termination), 3 still open (E-03/F-27 → H-7; A-06 log and name vectors non-discriminating). **X1:** C-01…C-09 and F-01…F-10 fixed except F-06 (3/6 still unpinned) and M-14(d)/(e) (L-1); lead mutants: Mode-4 raw bindings ×3 and P2 still unpinned (H-6). **D:** all fixed except L-18 (→ L-8, L-9). **G:** 8/9 ADR items fixed; G-05 and G-06 partial (L-3, M-10). **R:** 6/6 NOT-CONFIRMED. |
| **R24-3 red team** (`audit/draft24-cold-redteam` @`85229d5`, 17 PoCs; `work/lead/r24-3-rerun/`) | 17/17 exit non-zero on the unmodified draft.25 tree: the exploits as written no longer reproduce. Spot checks show the refusal is the fix in c1_01 (CFI), c1_03 (TICKET_PROOF_INVALID), c1_06 (reorg now ADMITs), c1_08 (bare-host FIDO2 refused) and c1_12 (package shadowing refused). For c1_02 (`GRANT_NOT_DELEGABLE`) and c1_11 (`ORIGIN_UNVERIFIED`) the PoC setup now fails earlier, so closure rests on X2's and P2's targeted re-derivations, not on these exits. |

---

## 5. Triangulation with parallel `draft.25` audits

| Parallel work | Verdict | Mapping to this report |
|---|---|---|
| `audit/draft25-cold-pre-rc1` @`128bbd3` (plain-name branch) | HOLD | B1 = BLK-2, B2 = BLK-3; it rates BLK-1/4/5 as HIGH H1/H2/H3 (same rows, same reading); M1 ≈ L-3; L2 ⊂ M-9. Its L1 ("18 non-exempt snapshots with impossible MTP plateaus", e.g. matrix `CHAIN_CLOCK_ERROR` MTP equal at 749971 and 749981) falls outside RUNNERS:138's structural scope, which leaves consensus timing to Tier-2/regtest. It concerns the CHANGELOG's unqualified "physical" wording; not counted. |
| `audit/draft25-cold-redteam` @`53035ce` | HOLD | **F-01 = BLK-6**, found independently. F-04 = H-2 (they rate it BLOCKER). F-05(B) = H-1. C2-01 = H-5. |
| `audit/draft25-cold-redteam-agy` @`605c957` | HOLD | Not mapped in detail. |

**Lead re-run of the parallel red-team's BLOCKER PoCs** on this audit's clean tag worktree `-tri`, pinned 3.12 venv (`work/lead/triangulation/`):

| PoC | Result |
|---|---|
| `poc_f01_origin_0x0c_cap_and_hijack.py` | exit 0, `PASS F-01` (= BLK-6) |
| `poc_f02_0x13_p2pkh_b2_brick.py` | exit 0, `PASS F-02` |
| `poc_f03_contract_disjointness_and_party_bypass.py` | exit 0, `PASS F-03` |
| `poc_f04_bearer_halt_journal_flood.py` | exit 0, `PASS F-04` (= H-2) |
| `poc_f05_history_truncation_and_0x0b_erasure.py` | exit 0, `PASS F-05` (⊇ H-1) |

- **T-1 (= red-team F-02, BLOCKER there).**
  - Claim: a `0x13` that targets a legacy-P2PKH-registered `B_2` permanently bricks `B_1` with `ORIGIN_STATUS_INCOMPLETE`, even after a valid `0x10` or `0x0c`.
  - Mechanism: `_validate_0x13_onchain` lacks `_is_sw_v0_hex` on `b2_fu` (sv:7488-7578), while `nc_rpc_adapter.py:2394-2396` skips that `B_2`.
- **T-2 (= red-team F-03, BLOCKER there).** Four bypasses of contract arbiter/moderator disjointness and party uniqueness:
  - a `branch` `owner_policy`;
  - fail-open `_check_name_pin_actor` on a resolve error (X2 noted the same at sv:15384, uncounted);
  - historical or emancipated ward guardians;
  - duplicate `(name, registration)` parties.
- These two **reproduce on the pinned toolchain**. Neither was derived by this audit's slices, so they are not in the severity counts. They are on the mandatory fix list because at least one independent audit rates them BLOCKER and the lead reproduced them.
- The red-team's other HIGH items were not re-run here: F-07 R8.5 exponential backtracking, F-08 transport SSRF variants, F-09 Witness-W parent causality, F-10 ChainView fork acceptance, F-11 Tier-2 `at_height` bricking, F-12 FIDO2 `device_proof` skip, F-13 structured Mode-4b dead zone, F-14 `grant.schema.json:196` `Vout` vs `SealVout`, F-15.

---

## 6. Readiness for Unit 2 (`sl-pqc` + `rolling_owner`) — **HOLD**

**Mandatory before clearing Unit 1 Core:**
1. **Make the 3,845 rows derivable (BLK-1 … BLK-5).**
   - Fix the 10 rows. Each slice FINDINGS gives the minimal fixture or text change: nonce seeds; the untyped-clause row; the R8.5 parent-without-quota rule; the 5 module tags plus seed-replay gating; open-entry ids in 7 rows.
   - Regenerate the NDJSON and re-run both peers to **3,845/3,845** with byte-identical output.
2. **Close the FORK #3 hijack (BLK-6).**
   - Evaluate forfeiture causally at `h_cancel`.
   - Do not apply `B_1` forfeiture under `0x13`, or specify it causally.
   - Add the cancel-then-spam vectors, for both `0x13` and `0x0c`.
3. **Fix the reachable security issues:**
   - H-1: `0x0b` scan tail.
   - H-2: bearer `halt` cap.
   - H-3: R8.5 shared-key aggregation.
   - H-4: SPEC-06:152 order.
   - H-5: lrh fixtures plus SPEC-05:189/:198.
   - Triangulated T-1 and T-2.
4. **Pin every draft.25 security fix with an isolating portable vector (H-6 … H-10, M-6, M-11, M-12).** CONFORMANCE §4 qualifies Go and Rust on the portable vectors alone, so a fix that only the Python reference carries is not part of the interoperable protocol.
5. **Hygiene before rc1:**
   - M-9 ADR rewrite.
   - M-10 promotion text.
   - L-3: flip the 11 `Evidence / Maturity` headers at rc1 and enforce it in the gate.
   - L-11: record the GitHub settings and scope the secrets.
   - L-12: compare gitlinks.
   - L-13: pin `wranglerVersion`.
   - Merge a reviewed `conformance/implementer-signers` (OPS-6).

**Root-cause pattern.** All five row BLOCKERs come from **generator defaults or reference-only rules** that the portable oracle cannot see:
- `_default_module(runner)`;
- free-form seed ids;
- a bypass flag in the wire runner;
- `return True` in an R8.5 branch;
- a seed loader reading keys rather than values.

The Python suite stays green because the vectors and the reference come from the same source. The Go and Rust peers act as a second, text-literal oracle and are what exposed these. **Recommendation:** run both peer runners in CI on every PR that touches `vectors/` or `tools/build_*`, as a required check alongside mutation.

---

## 7. Reproduction

Prerequisites:
- A detached checkout of `v1.0.0-draft.25`.
- A Python 3.12 venv with `pip install --require-hashes -r tools/requirements-ci.txt`; Python 3.11 is needed only for the self-test.
- Paths are relative to the delivery branch root; `A = audit-artifacts/draft25-cold-pre-rc1`.

```sh
# Lead reproductions
PYTHONHASHSEED=1  python -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/full.ndjson
PYTHONHASHSEED=42 python -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
python -I $A/work/lead/check_ndjson_d25.py <checkout> /tmp/full.ndjson <go out.ndjson> <rust out.ndjson>
python -I $A/work/lead/digests_from_text_d25.py <checkout> v1.0.0-draft.25
python -I $A/work/lead/check_traces_evidence_d25.py <checkout>; python -I conformance/traces-regtest/run_traces_regtest.py --self-check
python -I $A/work/lead/probe_floor_json_d25.py <scratch checkout> <python>          # rewrites floor.json in the scratch checkout, restores it
python -I tools/mutation_audit.py --target all --mode all --strict-semantic --min-kill-pct 100
python -I tools/mutation_audit.py --target verifier --mode all --strict-semantic --vectors-only
python -I tools/mutation_audit.py --target ref --mode all --strict-semantic --vectors-only
python -I $A/work/lead/vo_survivors_vs_d25_diff.py <checkout with 58ab5b5> $A/work/lead/ops/ci_vo_reports/*/vo-verifier-*.json
SL_CUR_TAG=v1.0.0-draft.25 python -I $A/work/lead/live/live_parity_check.py <checkout> <dl dir> <out.json>   # network
# Every PoC of this audit, one pass (expects CONFIRMED for findings, NOT-CONFIRMED for the 2 "verified clean" re-tests)
python -I $A/run_all_pocs.py <clean checkout>            # writes $A/run_all_pocs.log
python -I $A/run_all_pocs.py <clean checkout> --skip-long
# Slice-specific runners and the rc1 harness: see work/<slice>/FINDINGS.md (Reproduction sections)
```

**Lead one-pass re-run** (2026-12-10 00:13–00:25Z, clean worktree `-lead`, `git status` clean afterwards): `run_all_pocs.py` → **`TOTAL: 39 PoCs, as-expected=39, UNEXPECTED=0`** (37 finding PoCs print `RESULT: CONFIRMED`; the 2 verified-clean re-tests `poc_fork1_shadow_epoch_d25` and `poc_goldens41_d25` print `NOT-CONFIRMED` as expected; the network-only `poc_render_codespans_d25` was run by slice G). Log: `run_all_pocs.log`.

## 8. Artifact index

| Path | Content |
|---|---|
| `REPORT.md` | This report |
| `run_all_pocs.py`, `run_all_pocs.log` | One-pass re-run of every slice PoC |
| `work/lead/` | Lead scripts and logs: `check_ndjson_d25`, `digests_from_text_d25`, `check_traces_evidence_d25`, `probe_floor_json_d25`, `vo_survivors_vs_d25_diff`, `runs/` (speclint ×2, local mutation ×3, gzipped JSON reports), `ops/` (CI job logs, CI portable reports, rulesets, environments), `live/` (parity checker, JSON, client probes and sources), `blocker-reruns/`, `triangulation/`, `r24-3-rerun/` |
| `work/P1-disputed-wire-auth/` | BLK-1, BLK-2, H-10, M-1…M-3 |
| `work/P2-disputed-grants-sessions/` | BLK-3, BLK-4, BLK-5, M-4, M-5; draft.24 E carry-over |
| `work/X1-logs-names-spv/` | BLK-6, H-1, H-6, M-6, L-1; draft.24 C/F/lead carry-over |
| `work/X2-grants-auth-origin/` | H-2, H-3, H-4, H-7, H-8, M-7, M-8, L-2; draft.24 E/H/A/W carry-over |
| `work/D-chainview-physics/` | §2.5 checker; H-5, M-11, M-12, L-8…L-10; draft.24 D carry-over |
| `work/G-governance-docs/` | §2.10 checks, renderings; H-9, M-9, M-10, L-3…L-7; draft.24 G carry-over |
| `work/R-rc1-gate/` | §3 harness (1,295 scenarios), static workflow checks, L-11…L-13; draft.24 R carry-over |
