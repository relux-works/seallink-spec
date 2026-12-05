# SealLink `v1.0.0-draft.21`: Cold Pre-`v1.0.0-rc1` Qualification Report

| | |
|---|---|
| **Target** | `relux-works/seallink-spec` tag `v1.0.0-draft.21` (tag object `b25b0a42…`) → commit **`bd4e015af0be5502baa41aeaeeb1e22023d1cf54`**, tree **`f532327945baa88afa4cada3e96d314078ddaffc`**. The SSH tag signature verifies against `ALLOWED_SIGNERS` (`ivan@relux.works`, ED25519 `SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs`). |
| **Date** | 2026-12-05 (observations 06:26Z–08:13Z) |
| **Delivery** | branch `audit/draft21-cold-pre-rc1-c86688`. A concurrent session had already claimed the unsuffixed name locally. Deliverables live only under `audit-artifacts/draft21-cold-pre-rc1/`. |
| **Method** | Cold start in a fresh GitHub clone. Eight slice auditors (A, B, C, D, E1, E2, E3, F) ran in parallel; the clean-room slices (A, E1, E2, E3) never read `tools/`. The lead re-verified every BLOCKER against the raw files and ran all execution, gate, mutation and ops checks. Each finding has a `poc_*.py` that prints `RESULT: CONFIRMED`. |

---

## 0. Verdict: **NO-GO for freezing `v1.0.0-rc1`**

The Python artifacts are internally excellent:
- `speclint` reports 0 errors.
- The 3,050-row NDJSON is byte-identical across hash seeds 1 and 42 and across full and `--vectors-only` modes, with sha256 `a785619c…89738` as claimed.
- Vectors regenerate byte-identically under both seeds.
- Full-mode mutation is 5,141/5,141, both in the project's CI and in an independent local run. Vectors-only is 82.8% (verifier) and 23.9% (ref).
- `floor.json` fails closed (44/44 probes).
- The rc1 gate fails closed (71/71 scenarios, under both `v1.0.0-rc1` and `v1.0.0-rc.1`).
- The regtest evidence verifies (21/21 `artifact_sha256`, 19/19 raw-tx OP_RETURN decodes).
- The release bundles rebuild byte-for-byte from the signed tag.

What rc1 actually gates is different: the claim that independent teams can reproduce all 3,050 canonical rows from the clean-room corpus alone. **That claim does not hold.**
- **5 BLOCKERs.** In each one the normative text (RUNNERS/SPEC/PROFILE) and a canonical vector or NDJSON row contradict each other. A conforming clean-room implementation therefore cannot reproduce `a785619c…`.
  - BLK-1 alone separates the documented row contract from the gate digest. Re-ordering only 5 rows into the order RUNNERS mandates yields `610942f9…`. Two independent clean-room teams on other branches (Go `audit/draft21-cleanroom-go@2b5a5c0`, Rust `audit/draft21-cleanroom-rust@37eddc0`) derived exactly that digest from the published row definitions.
  - Both of those teams also hit BLK-2 independently.
  - Their runners pass 2,904/3,050 (Go) and 2,844/3,050 (Rust) rows, and both declared NO-GO.
- **7 HIGH findings** in the same class: prose vs. schema vs. vector drift in RUNNERS §2.2/§4, policy-apply, the reorg walk, the 0x13 check order, and bare `opreturn_hex`. HIGH also covers the D21-FIX-02 consistency-proof machinery, which the portable vectors effectively do not test.
- **Ops (not protocol):**
  - The draft.21 Release run concluded **failure**. Its Cloudflare deploy step failed with API auth error 10000, so seallink.org still serves draft.20 and every `/releases/v1.0.0-draft.21/…` URL returns 404.
  - The rc1 gate's own prerequisites, `conformance/implementer-signers` and a signed `conformance/independent-verification.json`, do not exist yet. That is expected at a draft tag.

| Severity | Count | IDs |
|---|---|---|
| **BLOCKER** | **5** | BLK-1 … BLK-5 |
| **HIGH** | **7** | H-1 … H-7 |
| **MEDIUM** | **17** | M-1 … M-17 |
| **LOW** | **15** (grouping ~60 individual items) | L-1 … L-15 |
| **OPS** (OP-01; classified separately, not protocol defects) | **6** | OPS-1 … OPS-6 |

---

## 1. Ranked findings

Path prefix for PoCs: `audit-artifacts/draft21-cold-pre-rc1/work/`. Every PoC runs from the repo root and prints a `RESULT:` line. Full per-finding detail, with quotes, scenarios and fixes, is in the slice `FINDINGS.md` files.

### 1.1 BLOCKER

| ID | Title | Normative anchors | Vector / NDJSON anchor | PoC | Lead verification |
|---|---|---|---|---|---|
| **BLK-1** | Canonical NDJSON orders `device_signature_algorithms` rows against RUNNERS' explicit sorted order | `vectors/RUNNERS.md:266` ("keyed by sorted member name (…ed25519, fido2_eddsa, fido2_es256, p256_low_s, ssh_ed25519…)"); `:385` ("sorted member key order for dict sections like `device_signature_algorithms`"); `CONFORMANCE.md:64` (byte-identical NDJSON gate) | canonical lines 2966–2970 emit `ed25519, p256_low_s, ssh_ed25519, fido2_es256, fido2_eddsa` | `A-runners-ndjson/poc_dsa_order.py`; `lead/triangulate_dsa_order.py` | Re-ordering only these 5 rows gives `610942f9fe6dc4ca0295410b286f332cd81fe8c82fbe955f78270594a7af99a0`, the digest independently derived by the Go and Rust clean-room teams. **CONFIRMED** |
| **BLK-2** | Tier-2 empty-tail page: the profile mandates `TICKET_PROOF_INVALID`, the vector pins `NAME_VALUE_INVALID` | `profiles/PROFILE-artifact-v1.md:68` ("`expected_cursor.tip_value_validated == true` whenever `writer_verified == true` (`TICKET_PROOF_INVALID` otherwise, closing the empty-terminal-page bypass!)"), `:70`, `:52`. `NAME_VALUE_INVALID` occurs 0 times in the profile. | `vectors/security-conformance.json:2498` `d21-fix09-t2-empty-tail-unvalidated-tip-refuse`; NDJSON line 2738 | `E2-ledger-names/poc_t2_empty_tail_code.py` | Grep and vector dump re-checked; also reported independently by the Go and Rust teams. **CONFIRMED** |
| **BLK-3** | Bearer-session `op="extend"` token rotation is unspecified, but a vector requires it | `spec/SPEC-06-grants-and-delegation.md:182` (`bearer_token` only for `op == "open"`), `:187`, `:188` ("Any superseded `token_sha256` MUST be permanently rejected", with "superseded" never defined) | `d21-fix24-session-extend-rotated-token-superseded-refuse` (steps: extend with a new `bearer_token`; old token → `SESSION_INVALID`; new token → ADMIT) | `E3-identity-grants-journal/poc_extend_token_rotation.py` | Text and vector steps re-checked. A text-following implementation gets steps 3 and 4 inverted. **CONFIRMED** |
| **BLK-4** | Root-cancel is ADMITted without local host context, but SPEC-03 fails closed | `spec/SPEC-03-identity-and-custody.md:196` (`subject.host_id == local_host_id` … `override_id == pending_override.override_id`, "failing closed **`DEVICE_UNAUTHORIZED`** … `MANIFEST_MISMATCH`"); `RUNNERS.md:201` | `d21-fix19-root-cancel-admit`: inputs are only `chain`, `statement`, `trust_root_pin`; expected ADMIT | `E3-identity-grants-journal/poc_root_cancel_without_local_context.py` | Inputs re-checked. The canonical behaviour is fail-open relative to the text. **CONFIRMED** |
| **BLK-5** | `reorg_prev_checkpoint` is not bound to log, seq or tree position. The literal SPEC-05 text mandates a durable `LOG_COMPROMISED` that any third party can trigger, and a canonical vector contradicts that text. | `spec/SPEC-05-contracts-and-credentials.md:196` ("any operator-signed `checkpoint_state_id` mismatch on `reorg_prev_checkpoint` … MUST immediately persist durable **`LOG_COMPROMISED`**"), `:197`; `:194` (goal: prevent third-party DoS-closing) | `d19-mc5-cp-reorg-prev-wrong-lid-refuse` expects the non-closing `CHAIN_FRAME_INVALID` | `E1-logs-rfc9162/poc_reorg_prev_unbound_dos.py`; `lead/poc_ref_reorg_prev_honest_cp.py` | The reference verifier is **not** exploitable: injecting the honest same-log cp1 as `reorg_prev` gives `REFUSE CHAIN_FRAME_INVALID` with 0 closures. The binding lives only in `tools/`, so the defect is in the normative text: a spec-literal implementation is third-party-DoS-closable and cannot reproduce the d19 row. **CONFIRMED** |

### 1.2 HIGH

| ID | Title | Anchors | PoC |
|---|---|---|---|
| H-1 | RUNNERS §2.2 `JournalSeed` "exact serialized formats" contradict the closed schema and 168 vector cases. 9/9 prose formats are rejected by the schema; `sessions` are keyed by SHA256(UTF8(token)) in 32/32 seeds and `auth_nonces` by the bare nonce in 104/104; there are 15 seeds with undefined semantics; `initial_entries[].body` is an open object | `RUNNERS.md:89–102`; `schemas/runner-contract.schema.json:215–362, 6698, 6779/6788, 6845`; `SPEC-06:190, :220` | `A-runners-ndjson/poc_journalseed_prose_vs_schema.py`; `E3…/poc_journalseed_contract_drift.py` |
| H-2 | RUNNERS §4 per-runner input columns are out of sync with the vectors and schema. 14 case outcomes depend on undocumented keys, including `expected_host_id` in 6 cases (RUNNERS/SPEC-03 say `local_host_id`) and `account_upgraded`, whose omission flips a verdict. 11 documented keys are rejected by the closed schema | `RUNNERS.md:201, 207, 215–216, 226, 249, 252`; schema `:6184/6198`; `SPEC-03:196` | `A…/poc_runner_inputs_undocumented.py`; `E3…/poc_runner_input_drift.py` |
| H-3 | policy-apply pairing checks: RUNNERS (`body_sha256`, `payload.seq`, `expected_config_bytes` → `MANIFEST_MISMATCH`) contradicts SPEC-03:193 (issuer → `NAME_OWNER_MISMATCH`, host_id → `DEVICE_UNAUTHORIZED`, statement_id plus body_sha256 → `MANIFEST_MISMATCH`). The schema has no `seq` operand, and 0/4 vectors discriminate between the two | `RUNNERS.md:162, :209`; `SPEC-03:193`; `invocation.schema.json:353–360` | `A…/poc_policy_apply_equalities.py`; `E3…/poc_policy_apply_equalities.py` |
| H-4 | After a reorg that re-broadcasts the head under a new txid, the stateful UTXO walk has no stated stop rule, so the ADMIT of `d17-mut-log-reorg-same-state-id-admit` cannot be derived. `LogHeadSeed` also omits the SPEC-05:189 "mandatory" fields | `SPEC-05:167, :177, :189, :190, :198`; `runner-contract.schema.json:6845` | `E1-logs-rfc9162/poc_reorg_walk_termination.py` |
| H-5 | `d19-dec2c` encodes the pre-D21-FIX-12 0x13 check order. The text makes it inert at check (iii); the vector expects `ORIGIN_STATUS_INCOMPLETE` (sibling `d17-dec2` gives ADMIT_AUTONOMOUS/`rejected`) | `SPEC-04:241, :244, :246`; `security-conformance.json:1761, :1398` | `E2-ledger-names/poc_x13_offer_vs_b2_existence.py` |
| H-6 | REFUSE vector `d20-fix34-seal-tx-same-block-funding-refuse` depends on a well-formed 0x01 frame carried only as bare `opreturn_hex` with `outputs: {}`. RUNNERS §2.3 forbids treating that as valid. Result: `CHAIN_TX_CONSTRUCTION` as published, `CHAIN_FRAME_INVALID` if the field is ignored. SPEC-02:68 contradicts RUNNERS:115 | `RUNNERS.md:115`; `SPEC-02:68`; `chainview.schema.json:227`; `CHANGELOG.md:14` | `D-vector-physics/poc_bare_opreturn_prerequisite.py` (lead re-run CONFIRMED) |
| H-7 | The D21-FIX-02 consistency-proof machinery is effectively not pinned by portable vectors. The primitive `rfc9162_consistency_proofs[]` section is absent. No negative binds the declared proof sizes. 4 of the 5 catch-up sites have 0 consistency vectors. RFC 9162 edge semantics (m == n, m == 0, trailing hashes) are unspecified, and RFC 9162-verbatim, RFC 6962-style and trailing-tolerant verifiers diverge (ADMIT vs `CHAIN_FRAME_INVALID`) on protocol-reachable inputs. Mutation evidence: all 7 vectors-only survivors in the verifier's `_valid_consistency_proof` are never executed by any vector. In `seallink_ref.rfc9162_verify_consistency`, the m == n mutant `return (not hashes) and (first_root == second_root)` → `or` survives | `SPEC-05:194–197`; `RUNNERS.md:16, :282`; `PROFILE-artifact-v1.md:31, 35, 38`; `CHANGELOG.md:11`; `log.schema.json:394` | `E1…/poc_consistency_first_unbound.py`, `poc_rfc9162_edge_domain.py`, `poc_5site_consistency_coverage.py`; `lead/runs/mut_vo_ver_targeted_survivors.json`; `lead/ops/ref_vo_survivors.txt` |

### 1.3 MEDIUM

| ID | Title | Anchors | PoC |
|---|---|---|---|
| M-1 | The published claim "synchronized all contradicting ADR *Decision* lines" (D21-DEC-10) is false. 26 contradictions remain: 25 in the Decision sections of 21 ADRs (priority ADR-005, ADR-027, ADR-033) plus 1 in ADR-011's Consequences. ADR-021, -010, -024 and -031 are clean. `decisions/` is unchanged since Wave 0 (`cad57cd`) | `CHANGELOG.md:17`; C-01…C-26 | `C-adr-coherence/check_adr_claims.py` (26/26) |
| M-2 | The 1 MiB `seallink-log-fraud/1` cap does not fit every proof the spec requires at legal maxima within 64 hops. Mode 3d with `rec_b_inclusion` is 1,052,105 B; raw-hex Mode 2c is 1,155,876 B; raw-hex Mode 4 is 1,091,831 B | `SPEC-05:205, 217, 162, 225`; `registry/object-types.json:424–429`; ADR-035:18, 36 | `B-wire-maxima/poc_logfraud_64x32of32.py` |
| M-3 | The 1 MiB `seallink-ticket/1` cap cannot hold hardened-mode global-veto proofs for 32 notaries beyond 10 hops each (or 15 hops with 1-of-1). `require_release` 64×32-of-32 is 1,988,917 B; quorum 32 × 32-of-32 is 1,633,139 B | `PROFILE-artifact-v1.md:23, 27, 38`; `profile-artifact.schema.json:373, 391` | `B…/poc_ticket_maxima.py` |
| M-4 | The RUNNERS `log_entry_digests` "`#<sorted_key>`" rule literally yields 4 rows (3,051 total), counting the input `input_content_addr`; the reference emits 3. Both peer clean-room teams resolved it like the reference, hence MEDIUM rather than BLOCKER | `RUNNERS.md:277` (vs. the explicit skip at `:266`) | `A…/poc_log_entry_digests_rowcount.py`; `E1…/poc_log_entry_digests_rowid.py` |
| M-5 | `trace-02#step-5/7` verdict is not pinned by the vector. RUNNERS allows ADMIT_WARD or ADMIT_AUTONOMOUS, and the choice changes the file digest | `RUNNERS.md:332, :334, :365`; `SPEC-04:51` | `A…/poc_trace02_unpinned_verdict.py` |
| M-6 | Positive verdict of `d19-mc3-v13-u13-version2-rejected` holds only with an unmineable version-2 name update that contradicts `txs[].version = 0x7100`. No precedence rule exists between the two version fields | `SPEC-02:51, 69`; `SPEC-04:239`; `chainview.schema.json:130, 215` | `D…/poc_version_contradiction_positive.py` (lead re-run CONFIRMED) |
| M-7 | D21-FIX-13 headline vector `d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit` sets `firstupdate_self_funded: true` on a registrar-funded FIRSTUPDATE, and the flag is load-bearing (with `false`: `ACTIVE_NAME_MISMATCH`). The physical gate never compares scripts | `SPEC-02:149`; `SPEC-04:62`; `PROFILE-artifact-v1.md:81` | `D…/poc_selffunded_registrar_namenew.py` (lead re-run CONFIRMED) |
| M-8 | "Exact nc28.0 `CNameScript`" claim is false. 4 consensus-valid script classes are classified differently from `names.cpp` (`getAddress()` semantics: empty, nested-push and P2PK tails, truncated PUSHDATA1) | `SPEC-02:123, 127, 136, 69`; `SPEC-04:214` | `E2…/poc_cnamescript_core_divergence.py` |
| M-9 | SPEC-04:209 ("an unspent self-funded SegWit FIRSTUPDATE … MUST NEVER be aborted") contradicts :210 ("ANY … target invariant fails → `aborted_rec_invalid`"). No vector covers it | `SPEC-04:209–210` | `E2…/poc_0x0c_unspent_target_abort_conflict.py` |
| M-10 | Draft.21 and normative rules without a discriminating vector: binary-safe CNameScript at runner level; 0x13 lower delay bound and non-UTF-8 target; `either_of_2` 2-of-2 ban; 4-tuple migration watermark; extend opener-seal order; `#` URI ban; framework-assent fallback | `SPEC-02:127/136/138, 81/97`; `SPEC-04:243/245`; `SPEC-07:43`; `SPEC-06:185`; `SPEC-01:233`; `SPEC-05:46` | `E2…/poc_cnamescript_runner_coverage.py`, `poc_x13_check_coverage.py`, `poc_either_of_2_2of2_isolation.py`; `E3…/poc_*_nondiscriminating.py`, `poc_fragment_ban_vector.py` |
| M-11 | `tip_value_validated` has no defined initial value, its schema is described as "closed" though it is open, and the negative cases are missing (honest `false`, under-claim, page-1 legacy) | `PROFILE-artifact-v1.md:68, 71`; `name-value.schema.json:7` | `E2…/poc_tvv_semantics.py` |
| M-12 | 1,538 of 1,539 REFUSE fixtures are not materialized in `txs`; 68 reference lineage outputs their tx lacks. No precedence rule between lineage records and `txs` (RUNNERS:115 says `outputs` is authoritative) | `RUNNERS.md:115`; `SPEC-02:68–69` | `E2…/poc_fixture_lineage_vs_txs.py` |
| M-13 | Replayed auth nonce: RUNNERS orders expiry before `INVOKE_REPLAY`; SPEC-03 and the vector say `AUTH_CHALLENGE_INVALID` | `SPEC-03:178, 181`; `RUNNERS.md:161` | `E3…/poc_auth_nonce_replay_order.py` |
| M-14 | External CAS witness ahead of the store: the vector says `JOURNAL_FENCED`; SPEC-06 §6(4) and the RUNNERS `drift` case say `JOURNAL_LOST` | `SPEC-06:213–215`; `RUNNERS.md:110` | `E3…/poc_witness_ahead_code.py` |
| M-15 | `verify_statement` stage order is undetermined: 0x0b closure vs signer authentication, and foreign own-host kinds vs `CHAIN_MISMATCH`. There is also no refusal code for a missing `trust_root_pin` when `device_proof` is present | `SPEC-03:102–103, 190`; `RUNNERS.md:162–163` | `E3…/poc_statement_order_underdetermined.py`, `poc_statement_trust_root_pin_code.py` |
| M-16 | [supply chain] The historical-archive "verbatim / immutable" claims are inaccurate. Live draft.3–draft.7 `.html` (10 files) are rebuilt, not GitHub-Release bytes. The draft.21 builder fixes that, but it would regress draft.2 `.md` parity, because it uses prebuilt assets only when all four exist. Historical releases are `immutable: false` and are authenticated only by co-located `.sha256` files | `CHANGELOG.md:16, 33`; `README.md:5`; `deploy-site.yml:3, 151–166`; `tools/build_site.py:826–844` | `F-live-site/poc_archived_html_not_verbatim.py`, `poc_release_not_immutable.py`; `lead/check_site_artifact_archives.py` |
| M-17 | The published explanation of the vectors-only ref figure, "remaining `ref` sites are low-level generator/signer/raw-tx/CAuxPow/CBOR helpers covered … by `--self-test`", is inaccurate. The 955 survivors include verification routines: `verify_segwit_name_update_proof` 77, `verify_legacy_firstupdate_proof` 53, `parse_name_output` 24, `verify_signature_set` 24, `decode_opreturn*` 32, `verify_namecoin_auxpow` 18, `rfc9162_verify_consistency` 10, `jcs_validate` 5. A coverage-aware targeted re-run over these 20 normative routines found 396 sites: 86 killed (21.7%), **189 never executed by any vector**, **105 executed but unpinned**, and 16 exceptions. Examples of executed-but-unpinned sites:<br>– `rfc9162_verify_consistency`: the `second < first` and `len(hashes) > 64` bounds;<br>– `verify_signature_set`: the threshold-`m` check and the `WIRE_SIGNATURE` code;<br>– `parse_name_output`: the `OP_2DROP` and length bounds;<br>– `decode_opreturn`: the `CHAIN_FRAME_INVALID` raise and the `loc_type`/pointer-length checks;<br>– `verify_namecoin_auxpow`: the exact caps. | `CHANGELOG.md:7`; `CONFORMANCE.md:63`; `release.yml:321` | `lead/ops/ref_vo_survivors.txt`; `lead/runs/mut_vo_ref_targeted_survivors.json` (via `lead/mutation_audit_patient.py`) |

### 1.4 LOW (grouped)

| ID | Items |
|---|---|
| L-1 | A-07: `CanonicalNdjsonRow` schema accepts 5/5 rows violating §7.1 (unregistered code, wrong verdict class, unknown suite) |
| L-2 | A-08: RUNNERS §6 editorial (nested `null` ≠ RFC 7396; "PROFILE-agent-v1 §3" should be §4; undefined shorthand paths) |
| L-3 | A-09: RUNNERS documents `mainnet_auxpow_archival[]` and `rfc9162_consistency_proofs[]` sections that no vector contains |
| L-4 | B-03: Tier-2 `coinbase_branch ≤ 1024` is below the nc28.0 consensus bound (31,238). A merge-miner can make an honest name update Tier-2-unverifiable (availability only; ~32.8 KB of block space plus one block of work) |
| L-5 | B-04: a contract with 32 parties × 32-key policies exceeds 65,536 B (max 27; 16 with full name pins) |
| L-6 | B-05: "16,384 B fits ≤ 24 FIDO2 signers" is false (23; 17 with Chrome's extra clientData member) |
| L-7 | C-01…C-26: individual ADR contradictions (see M-1). Also X-01 (`SPEC-06:212` cites nonexistent `$defs/ClosureCause`), X-02 (`SPEC-00:103` "4-site" vs SPEC-05 "5"), X-03 (`traces-regtest/README.md:3` still describes the draft.20 run: 108 verdicts, 75 txs, tip 1320) |
| L-8 | D-4: physical gate skips the UNCERTAIN vector. D-5: trace-03/04 and 20 step arrays rewrite observed history at an unchanged tip. D-6: the "systemic / zero-waiver" wording does not hold for 1,775 REFUSE snapshots (110 break SPEC-02:68 MUSTs; none load-bearing) |
| L-9 | E1-F7: schema-description wording; nonexistent `TrustedNotaryPin` type; heartbeat exemption wording. E1-F8: `LogCtx` untyped (14 bare objects; `predecessor_chain` has no 64 cap) |
| L-10 | E2-10: undefined assertion vocabularies (`decoded` keys, `rejected` outcome). E2-11: 16 single-rule deletions survive the direct suites. E2-12: traceability drift (FIX labels, §-anchors, "80B 0x13", 539 notes citing implementation lines) |
| L-11 | E3-11: zero-pre-auth "5 sites" never enumerated; the Step 5.5 seal closure precedes the signer-key check. E3-12: misleading draft.21 vector notes and ids |
| L-12 | F-4: documented `.html` URLs answer 308 (clients that don't follow redirects hash an empty body); no HSTS on any of 11 sampled URLs |
| L-13 | rc1 gate:<br>(a) the attestation payload, digest algorithms and `independent-verification.json` shape are defined only in `tools/verify_rc1_gate.py`, with no schema in the clean-room corpus;<br>(b) one SSH key may attest both `go` and `rust` (no implementer-independence check);<br>(c) CONFORMANCE.md §4 says "exact `repo_commit`", but only non-emptiness is checked (`repo_commit: "not-a-commit"` passes);<br>(d) the gate does not inspect NDJSON row content, relying on the preceding speclint step's exit code, which was verified to fail closed |
| L-14 | Tooling robustness:<br>– `mutation_audit._run_baseline` has a hard-coded 300 s timeout and raises an uncaught `TimeoutExpired` traceback on loaded hosts (observed);<br>– `_verify_worker_units_baseline` (D21-FIX-28) checks only the first matrix unit and the first security unit. Every unit passes today (§3.2), but a later-unit regression would escape the guard;<br>– `speclint --vectors-only` prints "0/10 verifier mutations killed" while passing (cosmetic). |
| L-15 | `guides/GUIDE-01` §3 styles the local signer states `PLACE_CONFLICT`/`PLACE_HELD` like refusal codes; they are not registered (informative guide; editorial) |

### 1.5 OPS posture (OP-01: operational status, not protocol defects)

| ID | Status |
|---|---|
| **OPS-1** | **The draft.21 deploy failed.**<br>– Release run `47484888327` concluded `failure`.<br>– Job `145587375803` (`wrangler pages deploy site --project-name=seallink-org`) returned `Authentication error [code: 10000]` at 07:05:51Z.<br>– seallink.org therefore still serves draft.20: `/releases/v1.0.0-draft.21/…` → 404, contradicting `README.md:5` ("schemas published at …/v1.0.0-draft.21/schemas/").<br>– The identical step would fail for rc1, so the token must be rotated first.<br>– The site build job succeeded, and its artifact was used for the parity checks in §3.3. |
| OPS-2 | **Ruleset "Protect main"** (active, `~DEFAULT_BRANCH`): blocks deletion and non-fast-forward, requires signed commits, and requires a PR with **0 approvals**. Required checks are only `Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check` and `Portable Verifier Aggregate Floor Gate (>= 82.5%)`. The full-mode and per-mode vectors-only mutation jobs are not required; the aggregate gate depends on them through `needs:`, and GitHub may treat a dependency-skipped job as passing. |
| OPS-3 | **Ruleset "Protect immutable release tags"** (active, `refs/tags/v*`): restricts creation, update and deletion; blocks non-fast-forward; requires signatures and linear history. Bypass actors are not visible to this token (`current_user_can_bypass: never`). |
| OPS-4 | **Environment `production`** exists. Its only protection is a custom deployment policy for `v*` tags: no required reviewers, no wait timer, and `can_admins_bypass: true`. Any writer can `workflow_dispatch` `deploy-site.yml` on any signed `v*` tag, i.e. roll back the live site. |
| OPS-5 | **Immutable releases:** the draft.21 release is the first with `immutable: true`; draft.1–draft.20 report `immutable: false`; draft.17 has no Release at all (run `46646930622` failed). |
| OPS-6 | **Cloudflare behaviour:**<br>– `Python-urllib/3.x` gets 403 with body `error code: 1010`, header `server: cloudflare`, and a `cf-ray` such as `a65137997bb36f14-CDG`. This is a Pages platform-level browser-signature rule, not zone configuration.<br>– `python-requests`, `Go-http-client`, `reqwest` and `curl` get 200.<br>– Zero Web Analytics or Email-Obfuscation injection under curl and Chrome UAs. |

---

## 2. What holds (verified clean, condensed)

- **Execution & determinism**
  - speclint passes, NDJSON is identical and the seeds really differ. Logs: `lead/runs/`, `lead/LEAD-LOG.md` §1.
    - Seed 1, full mode: `PASS: 0 errors`.
    - Seed 42, `--vectors-only`: `PASS: 0 errors`.
    - Both emit 3,050 rows with sha256 `a785619c1d5586c41bf22b2862502709a6b8b7e46581c51dc65da8329fc89738`; `cmp` reports them identical.
    - `hash()` probes differ between the two seeds.
  - Row invariants hold: 0 `ok:false` rows, 0 REFUSE⇔code violations, 0 duplicate ids, a constant key set, and Restricted-JCS + LF on every row.
  - Vectors regenerate deterministically. `gen_vectors.py` under `PYTHONHASHSEED=1` and `=42` with `-P -s` gives an empty `git diff` and identical sha256 sets.
  - Negative control: one corrupted expectation makes speclint exit 1 while it still writes the NDJSON. The workflows stop at that step.
- **Published counts** match a recount from the vectors:
  - security cases: 2,648 in total, split core 2,029 / artifact 227 / bearer 106 / migration 99 / federated 96 / fido2 91;
  - security REFUSE cases: 1,894;
  - runners: 43 + 15;
  - matrix: 90 = all 90 registered codes;
  - object types 39, registries 10, schemas 15.
- **Clean-room reproducibility, where the corpus is sound:**
  - Slice A: every one of the 3,048 comparable rows matches what RUNNERS §5–§7 and the expected fields derive, except BLK-1, M-4 and M-5.
  - Slice E2: the clean-room ledger runner passes 88/88 rows, plus 7/7 AuxPoW rows; 16/16 consensus constants match nc28.0, and `GetExpectedIndex` matches over 200k samples.
  - Slice E1: log primitives 8/8; 399/399 checkpoint BIP-340 signatures verify; the 9 D21-FIX-02 cases are derivable from the text.
  - The trace-03 raw tool input binding holds: SHA-256(`raw_input_hex`) = `input_sha256` for 6/6 invocations.
- **Wire maxima as literally claimed** (Slice B):
  - A 64 × 32-of-32 Mode 2a fraud proof is 845,664 B and the equivalent ticket 848,280 B; both are ≤ 1,048,576 B. The brief's "~823 KB" appears nowhere in the repo.
  - `seallink-member-entry/1` has an absolute schema maximum of exactly 4,179 B, ≤ 8,192.
  - The 2,000,070-hex caps are ≥ the consensus maxima. AuxPoW counts toward block weight. The chain branch limit of 30 matches nc28.0.
  - The cap citations match the registry: 58 of 58 citations, 0 mismatches.
- **ADRs:** ADR-021, ADR-010, ADR-024 and ADR-031 (all priority) are clean, as are 12 other ADRs. Refusal codes, SL-* rules, object types, `$defs` and OP_RETURN bytes cited in `decisions/` all resolve.
- **Physical consistency:**
  - Claim 4, "0 `chain_obs` positive waivers", holds (0/13).
  - Claim 2 (MTP) holds for all ADMIT* snapshots and traces (0/697).
  - ADMIT* chain invariants and unmineable-tx checks show 0 violations, apart from M-6.
- **Mutation:** see §3.2.
- **Regtest evidence:**
  - `--self-check` passes and both `SHA256SUMS` files verify.
  - An independent re-check confirms 21/21 `artifact_sha256` and 19/19 OP_RETURN decodes; the actions decoded equal all `decided` registry codes; the 0x0c and 0x13 scripts are 78 B and 82 B.
  - The nodes are `/Satoshi:28.0.0/`.
  - `conformance/p2a-regtest/` has tree `2e513a72…` at draft.17 through draft.21, and was last touched in draft.2.
- **Release supply chain:**
  - The draft.21 `.md` (`ead097d7…`) and `.html` (`d28a4d60…`) rebuild byte-for-byte from the signed tag.
  - The built site artifact matches GitHub Release assets for 72 archive files, failing only for draft.2 `.md` (M-16).
  - `schemas/`, `registry/` and `chainview` in the draft.21 subtree match the tag: 26/26.
  - All 10 checkouts use `persist-credentials: false`, and every third-party action is pinned by SHA.

---

## 3. Empirical verification log (by brief scope item)

Full chronological detail is in `work/lead/LEAD-LOG.md`.

### 3.1 Scope 1: Clean-room implementability & normative coherence

| Brief check | Result | Evidence |
|---|---|---|
| All 3,050 rows reproducible from spec/profiles/schemas/registry/RUNNERS without `tools/` | **NO.** The RUNNERS-literal generator gives 3,051 rows, sha `87f6020d…`. Only after adopting two undocumented reference behaviours does it give `a785619c…`. The semantic contradictions BLK-2…BLK-5 and H-1…H-6 make further rows irreproducible. Independent Go and Rust runners pass 2,904 and 2,844 of 3,050 rows. | `A/cleanroom_expected_ndjson.py` (+ `--strict`, `--adopt-reference-quirks`); `lead/triangulate_dsa_order.py`; peer branches |
| RUNNERS §7 row ordering | Suite order and per-suite rules hold, **except** the `device_signature_algorithms` order (BLK-1) | `A/cleanroom_diff.log` |
| `id = case["code"]` (matrix) | 90/90; codes unique; `code == expected_refusal` | `A/check_row_invariants.log` |
| `PASS\|FAIL\|REFUSE` enum | holds: 8 FAIL rows, all in `predicate_matches`; per-class verdict sets respected. The row *schema* itself is weaker than claimed (L-1) | same |
| 0 contradictory `ok=true` rows | **0** (3,048 comparable rows; 2 unpinned, M-5) | same |
| Closed `JournalSeed` schemas | The schema is closed except `initial_entries[].body`; the **prose contract contradicts it** (H-1) | `A/journalseed_shapes.json`, `E3/poc_journalseed_contract_drift.py` |
| Per-runner defaults (§2.0) | consistent with the spec and registry. No outcome depends on the under-specified `au-j`/`sl-j` preimage or the synthesized CAS-witness `write_token` (notes only) | `A/defaults_tip_age_scan.log` |
| `policy-apply` `payload.body_sha256` | RUNNERS and SPEC-03:193 disagree on fields and codes; vectors don't discriminate (H-3) | A-05 / E3-10 PoCs |
| `trace-03` raw tool input | holds: 6/6 `SHA256(raw_input_hex) == arguments.input_sha256`; all 98 RUNNERS §6 key paths exist | `A/trace_paths_and_patches.log` |
| Wire: 64 × 32-of-32 ≈ 823 KB ≤ 1 MiB on log-fraud **and** ticket | the literal configuration fits (845,664 / 848,280 B). Operator-max *required* proofs exceed the cap (M-2, M-3) | `B/poc_logfraud_64x32of32.py`, `B/poc_ticket_maxima.py` |
| `seallink-member-entry/1` max 4,179 B ≤ 8,192 B | **exactly 4,179 B** (absolute schema max; 4,111 on the Namecoin network) | `B/poc_type_sweep.py` |
| > 1 MiB Tier-2 page up to 4,194,304 B | the SL-WIRE-001 pre-parse exception is present. A consensus-max one-header page is 2,094,161 B; see L-4 and B N-3 for two-header edge cases | `B/poc_tier2_auxpow_ceilings.py` |
| `2000070` hex ceiling & `coinbase_branch ≤ 1024` | 2,000,070 ≥ every consensus maximum (parent coinbase 1,999,468 hex). `coinbase_branch ≤ 1024` is **below** the consensus bound of 31,238 (L-4) | same |
| 38 ADRs: zero contradicting Decision sentences | **No: 25 in 21 ADRs**. ADR-021/010/024/031 clean; ADR-027 (2), ADR-033 (1), ADR-005 (1) contradict; ADR-011 has 1 in Consequences (M-1) | `C/check_adr_claims.py` |

### 3.2 Scope 2: Execution, physical consistency & mutation

| Brief check | Result | Evidence |
|---|---|---|
| `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` (venv, hash-pinned) | exit 0, `PASS: 0 errors.`, 3,050 rows, `a785619c…89738`, 1:42 wall | `lead/runs/full.stdout`, `ndjson.sha256` |
| `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson` | exit 0, `PASS: 0 errors.`, byte-identical, 1:23 wall | `lead/runs/vo.stdout` |
| Distinct runtime hash seeds | `1872304965013072234` vs `5549968693502786398` | `lead/runs/seed_probe.txt` |
| 0 positive/prerequisite `opreturn_hex` txs missing `outputs["0"]` | **FALSE**: positive 0, prerequisite **1** (H-6) | `D/poc_bare_opreturn_prerequisite.py` |
| 0 positive MTP(11) `floor((b-a)/6)` stalls | **true for ADMIT\*** (0/685) and traces (0/12). The single UNCERTAIN vector stalls (not load-bearing; L-8) | `D/physical_checker.py`, `poc_uncertain_gate_scope.py` |
| 0 positive `firstupdate_self_funded` txs missing `OP_NAME_NEW` | **literally true** for ADMIT\* (0/2,582), **materially false**: 2 are registrar-funded and 1 is load-bearing (M-7) | `D/poc_selffunded_registrar_namenew.py` |
| 0 `chain_obs` positive waivers | **TRUE** (0/13) | `D/poc_chain_obs_positive_waiver.py` (NOT-CONFIRMED) |
| 0 load-bearing unmineable txs | **FALSE**: 1 positive (M-6) | `D/poc_version_contradiction_positive.py` |
| Unmodified-baseline guard eliminates false-positive kills | **holds empirically.** Every unit was run alone on UNMODIFIED code through the tool's own `_run_forked_oracle`:<br>– vectors-only: security 2,648/2,648, matrix 90/90, semantic negatives 3/3, traces 4/4;<br>– full-mode sample (includes `self_test()`): 150/150;<br>– ref golden unit: passes.<br>Total: **2,895 unit-runs, 0 failures**, so no false-kill source exists. Caveat (L-14): the built-in `_verify_worker_units_baseline` checks only the *first* matrix and first security unit, so a future regression in a later unit would escape the guard | `lead/poc_mutation_unit_baseline.py`, `.log`, `.json` |
| Missing sub-keys in `floor.json` fail closed | **44/44 variants fail closed** in both modes, covering every target, op, bucket and mode deletion, type corruptions and unknown keys. Site floors equal the actual counts exactly. Only the dev-only `--functions` filter skips floors | `lead/poc_floor_json_fail_closed.log` |
| Full mode 5,141/5,141 (100.0%) | **CI (project runners, Release run 47484888327): 5,141/5,141, 0 exceptions, 0 timeouts** across 11 jobs: verifier 3,709/3,709, ref 1,255/1,255, adapter 177/177. **Local independent reproduction** (clean detached worktree at `bd4e015`, hash-pinned py3.12, `--target all --mode all --strict-semantic --min-kill-pct 100 --workers 8`):<br>– **5,141/5,141 (100.0%), `semantic_fail` = 5,141, 0 exceptions, 0 timeouts**, exit 0;<br>– by target: adapter 177/177, ref 1,255/1,255, verifier 3,709/3,709;<br>– by operator: boundary 797/797, logic 1,353/1,353, refusal-return 1,921/1,921, wrong-code 1,070/1,070;<br>– wall time 1:22:43. | `lead/ops/full_mut_summary.txt` (CI); `lead/runs/mut_full.stdout`, `mut_full_summary.json` (local) |
| `--vectors-only` verifier ≥ 82.5% (~82.8%) | **CI: 3,071/3,709 = 82.8%**. By mode: refusal-return 76.1%, wrong-code 86.5%, boundary 90.8%, logic 85.3%; 0 exceptions, 0 timeouts. **Local independent run** (`--target all --mode all --strict-semantic --vectors-only`, exit 0, 18:28 wall):<br>– verifier **3,071/3,709 (82.8%)**, ref **300/1,255 (23.9%)**, with identical per-operator figures;<br>– the set of not-killed `(target, op, line, function, outcome)` sites is **identical to CI's**: 1,494 distinct tuples, 0 differences. The oracle is deterministic across hosts. | `lead/ops/ci_job_14556780887*.log`, `verifier_vo_survivors.txt`; `lead/runs/mut_vo.stdout`, `mut_vo_summary.json` |
| `--vectors-only` ref ≥ 23.5% (~23.9%) | **CI and local: 300/1,255 = 23.9%** (33 exceptions, 0 timeouts). The number is honest; its published explanation is not (M-17) | `lead/ops/ci_job_145567808935.log`, `ref_vo_survivors.txt` |
| traces-regtest `--self-check`, `SHA256SUMS`, 21/21 `artifact_sha256`, 19/19 OP_RETURN | **all hold**, including an independent re-implementation | `lead/traces_self_check.log`, `lead/check_traces_evidence.py` |
| `conformance/p2a-regtest/` untouched | tree `2e513a72…` is identical at draft.17–draft.21; last commit `4ff84e2` (draft.2) | LEAD-LOG §3 |

### 3.3 Scope 3: rc1 gate dry-run & live supply chain / ops

| Brief check | Result | Evidence |
|---|---|---|
| `verify_rc1_gate.py`, valid SSH attestations (`seallink-rc-attestation-v1`, keys disjoint from `ALLOWED_SIGNERS`) | **PASS** under both `v1.0.0-rc1` and `v1.0.0-rc.1` | §4 below |
| Single-field corruptions fail closed: `vectors_tree_sha256`, `normative_tree_sha256`, `py_total == 0`, empty `toolchain`/`repo_commit`, reused release key, bad signature | **all fail closed** (71/71 asserted scenarios) | §4 |
| Live seallink.org vs the GitHub Release `v1.0.0-draft.21` | **not deployed** (OPS-1). All draft.21 URLs are 404. The release assets themselves are reproducible from the tag | `F/FINDINGS.md`, LEAD-LOG §6–§8 |
| Historical archives draft.3–draft.20: `.md` and `.html` SHA-256 parity with GitHub Releases | `.md`: parity for every tag that has a release. `.html`: **mismatch for draft.3–draft.7** (live site rebuilt). draft.17 has no release. The draft.21 builder (artifact) fixes draft.3–7 but regresses the draft.2 `.md` (M-16) | `F/poc_archived_html_not_verbatim.py`, `lead/check_site_artifact_archives.log` |
| No Cloudflare Web Analytics / Email-Obfuscation injection (curl and browser UA) | **0 hits** across 9 URLs × 2 UAs and 60 parity bodies | `F/live_evidence.json` |
| HTTP 200 for `python-requests`, `Go-http-client`, `reqwest`, `curl` | **200** for all four. `Python-urllib`: 403 / 1010, a Pages platform rule (OPS-6) | same |
| `/releases/v1.0.0-draft.21/schemas/` + `/decisions/` | live: 404 (not deployed). In the built artifact, schemas, registry and chainview match the tag (26/26). There is no per-release `decisions/` subtree; ADRs are served only as rendered HTML under the site-level `/decisions/` (39 pages) | `lead/site_artifact_archives.json` |
| OP-01: rulesets on `main` and `v*`, `production` environment, immutable releases | recorded in OPS-2…OPS-5 | `lead/ops/*.json` |

---

## 4. RC1 gate dry-run proof

**Harness:** `work/lead/rc1_gate_dryrun.py`. Full log in `rc1_gate_dryrun.log`; machine-readable results in `rc1_gate_dryrun_results.json`.
- It runs in a throwaway clone at `bd4e015` and adds a dry-run commit containing `conformance/implementer-signers`, with fresh ed25519 keys for `go-cleanroom@seallink.invalid` and `rust-cleanroom@seallink.invalid` under `namespaces="seallink-rc-attestation-v1"`.
- It creates unsigned annotated tags `v1.0.0-rc1` and `v1.0.0-rc.1`.
- It invokes the **real** gate CLI (`python3 -I tools/verify_rc1_gate.py --tag … --ndjson <canonical> --root . --release-signers ALLOWED_SIGNERS`).

**Independent digest cross-check.** The harness recomputes the CONFORMANCE.md §4 corpus digests without the tool and asserts they equal the tool's own:

| Digest | Value |
|---|---|
| `normative_tree_sha256` (40 files) | `3990d484240737bd338ff6a5fd708c55e95751102d222ac3963f599efd92a444` |
| `vectors_tree_sha256` | `5fd1ec8b5090e2596ccc726af9567ffc19727ce9209097be5c0334ec4e31f1bb` |
| `live_traces_sha256` | `1eaead2d7a3fded58327bcc22f221d1d67c4c72686252cc8a9491f705bec6416` |
| `canonical_ndjson_sha256` (`total_cases` 3,050) | `a785619c…` |

| Scenario (each run under BOTH `v1.0.0-rc1` and `v1.0.0-rc.1`) | Expected | Observed |
|---|---|---|
| Valid Go+Rust detached SSH attestations | PASS | **exit 0** (`OK: Non-draft Go + Rust + Python RC/Final gate verified … (3050 cases …)`) |
| tampered `vectors_tree_sha256` / `normative_tree_sha256` / `live_traces_sha256` / `vector_suite_sha256[security]` | fail | exit 1 (mismatch named) |
| manifest `tag` uses the other rc spelling | fail | exit 1 (`tag mismatch`) |
| empty or whitespace `toolchain`; empty `repo_commit` (go and rust) | fail | exit 1 (`missing non-empty …`) |
| rust `status: "fail"`; missing rust entry; duplicate go entry | fail | exit 1 |
| `total_cases` off by one; `total_cases: true` (bool) | fail | exit 1 |
| rust `canonical_ndjson_sha256` tampered | fail | exit 1 |
| **bad signature** (last ed25519 byte flipped, SSHSIG well-formed); go signature swapped into the rust entry; signed under namespace `git`; signed over a stale NDJSON digest; signed by an unlisted key; unknown principal; principal containing whitespace; unarmored signature | fail | exit 1 (`ssh-keygen -Y verify` failure, or a pre-check) |
| **`py_total == 0`** (empty live NDJSON) | fail | exit 1 (`py_total <= 0`) |
| byte tamper of `vectors/*.json`, `spec/`, or `vectors/RUNNERS.md` with an unchanged manifest | fail | exit 1 (tree digest mismatch) |
| **implementer-signers reuses the REAL release key** from `ALLOWED_SIGNERS` | fail | exit 1 (`MUST NOT reuse any SSH key …`) |
| release key reused as the rust implementer key with a **valid** signature (simulated local release key) | fail | exit 1 (same) |
| `implementer-signers` is a symlink; a vector file is a symlink | fail | exit 1 (`Symlink forbidden …`) |
| `--skip-if-draft` with `v1.0.0-draft.21` and no manifest | skip | exit 0 (`SKIP: draft tag …`) |
| `--skip-if-draft` with `v1.0.0-rc1` / `v1.0.0-rc.1` / `v1.0.0` and no manifest | fail | exit 1 (`requires … independent-verification.json`) |
| malformed tag names `v1.0.0-RC1`, `v1.0.0-draft.21-rc1`, `1.0.0-rc1` | fail | exit 1 (`invalid release tag`) |
| **Result** | | **`RESULT: ALL-EXPECTATIONS-HELD (71/71 asserted scenarios held)`** |

**Observations the gate accepts (exit 0), reported as L-13:**
- the same SSH key attests both `go` and `rust`;
- a live NDJSON with an `ok:false` row, consistently attested. This is mitigated in practice because speclint exits 1 first;
- `repo_commit: "not-a-commit"`, signed.

**Workflow wiring:**
- Both `release.yml` (the tag's own copy of the tool) and `deploy-site.yml` (`origin/main`'s copy) invoke the gate with `--skip-if-draft`, after an SSH tag-signature check against `origin/main:ALLOWED_SIGNERS` and an embedded-tag-name replay guard. In `release.yml`, `publish` `needs` lint plus every mutation job.
- At `bd4e015` there is no `conformance/implementer-signers` and no `conformance/independent-verification.json`. Any non-draft tag cut from this tree is therefore refused by construction, which was verified.

---

## 5. Path to rc1 (minimal, in order)

1. **Resolve BLK-1…BLK-5**, then re-pin `canonical_ndjson_sha256`. Each fix is small:
   - BLK-1: emit sorted `device_signature_algorithms` rows, or document the emitted order.
   - BLK-2: make the vector say `TICKET_PROOF_INVALID`, or change PROFILE-artifact :52/:68/:70 together with every sibling vector.
   - BLK-3: specify extend-time token rotation in SPEC-06 §5 and RUNNERS §4.6.
   - BLK-4: give the root-cancel vector `local_host_id` plus `pending_override`, or expect a refusal.
   - BLK-5: in SPEC-05:196/:197, bind `reorg_prev` (`log_id`, `seq == prev_head.max_seq`, proof `(leaf_index, tree_size)`, signature, seal-chain position) **before** the state-id comparison. Add an honest different-seq negative that expects a non-closing refusal.
2. **Resolve H-1…H-7**:
   - generate RUNNERS §2.2 and the §4 input columns mechanically from `runner-contract.schema.json`, renaming `expected_host_id` → `local_host_id`;
   - align policy-apply with SPEC-03:193 and add 3 negatives;
   - state the post-reorg walk stop rule;
   - rebuild `d19-dec2c`;
   - materialize `outputs["0"]` in `d20-fix34` and reconcile SPEC-02:68 with RUNNERS:115;
   - publish `rfc9162_consistency_proofs[]` with edge-case positives and negatives, size-binding negatives, and vectors at all 5 catch-up sites; specify RFC 9162 §2.1.4.2 edge semantics verbatim.
3. Fix the MEDIUM fixture and claim items cheaply where possible: M-1 ADR sync, M-6/M-7 fixtures, M-4/M-5 RUNNERS wording, M-17 wording. Decide on the M-2/M-3 cap budgets, either raising caps with pre-parse exceptions or adding hop budgets.
4. **Re-qualify:**
   - obtain Go and Rust clean-room runs with byte-identical NDJSON against the fixed tree (today's independent runs fail 146 and 206 rows);
   - commit `conformance/implementer-signers` (keys disjoint from `ALLOWED_SIGNERS`, ideally one distinct principal per language) and a signed `conformance/independent-verification.json`;
   - refresh the `traces-regtest/README.md` header (still describes draft.20) and re-run live `nc28.0` if any trace-affecting normative text changes.
5. **Ops before tagging:**
   - rotate the Cloudflare token and re-run `deploy-site`;
   - consider required reviewers on `production`, adding the mutation jobs as required checks on `main`, and authenticating historical archives against the signed tags. Releases from draft.21 onward are immutable.

---

## 6. Artifact index & reproduction

**Consolidated PoC re-run:** `python3 audit-artifacts/draft21-cold-pre-rc1/run_all_pocs.py [--offline]`, run from the repo root.
- It runs every `work/*/poc_*.py` plus `check_adr_claims.py` and `triangulate_dsa_order.py`, one at a time.
- Clean checks that are *expected* to print NOT-CONFIRMED count as passes. These are: B V12 cap citations, D claim 4, lead floor.json, and lead reference-reorg.
- Last lead run (2026-12-05, `bd4e015`, venv312): **`SUMMARY: 63/63 PoCs produced their expected outcome (1 skipped)`**, exit 0. The skipped item is the long-running unit-baseline probe, which is reported in §3.2. Log: `work/lead/runs/run_all_pocs.log`.

```
audit-artifacts/draft21-cold-pre-rc1/
  REPORT.md                       (this file)
  run_all_pocs.py                 (consolidated PoC re-runner)
  work/_brief/SHARED.md           (common brief given to all slice auditors)
  work/lead/                      LEAD-LOG.md (chronological log), rc1_gate_dryrun.py, poc_floor_json_fail_closed.py,
                                  poc_mutation_unit_baseline.py, poc_ref_reorg_prev_honest_cp.py, triangulate_dsa_order.py,
                                  check_traces_evidence.py, check_site_artifact_archives.py, mutation_audit_patient.py,
                                  runs/ (speclint, regen, mutation evidence), ops/ (GitHub API JSON, CI logs, survivor lists)
  work/A-runners-ndjson/          FINDINGS.md + clean-room NDJSON generator + 9 PoCs (run_all_pocs.py)
  work/B-wire-maxima/             FINDINGS.md + 6 PoCs + measurements (run_all_B.sh)
  work/C-adr-coherence/           FINDINGS.md + check_adr_claims.py (26 assertions) + xref_check.py
  work/D-vector-physics/          FINDINGS.md + independent physical checker + 7 PoCs
  work/E1-logs-rfc9162/           FINDINGS.md + clean-room logs/RFC 9162 + 6 PoCs (run_all.sh)
  work/E2-ledger-names/           FINDINGS.md + clean-room ledger runner + 12 PoCs (run_all.sh)
  work/E3-identity-grants-journal FINDINGS.md + 15 PoCs (run_all.sh)
  work/F-live-site/               FINDINGS.md + live parity / UA / injection checker + 2 PoCs
```

**Environment:**
- PoCs and speclint ran under `venv312` (CPython 3.12.16, the same minor as CI) with `pip install --require-hashes -r tools/requirements-ci.txt`, giving jsonschema 4.23.0. System CPython 3.14 cannot install the pinned `rpds-py 0.20.1`, because no cp314 wheel exists.
- Most PoCs are offline and deterministic. The F-slice PoCs and `lead/check_site_artifact_archives.py` query live endpoints.
- No file outside `audit-artifacts/` was modified.
