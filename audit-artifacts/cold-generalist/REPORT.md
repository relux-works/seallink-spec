# SealLink `v1.0.0-draft.16` — Cold Generalist Security & Architecture Audit

- **Scope:** entire repository at base commit `5a33f315939b85a7c750747fd039f48c3cbe2cb9` (branch `draft16-audit-unsigned`; tree identical to the signed re-commit `7b5236449cb53394e60ce0643bd79f3cc3486078` that `origin/draft16-audit-unsigned` and `origin/main` point to at audit time): `spec/SPEC-00`–`SPEC-07`, `profiles/PROFILE-{mail,agent,artifact}-v1`, 10 registries, 15 schemas, `tools/seallink_verifier.py`, `tools/seallink_ref.py`, vector suites, `tools/{speclint,mutation_audit,build_bundle,build_site}.py`, `.github/workflows/*`, `conformance/*`.
- **Method:** cold start, no prior findings consulted. The lead read SPEC-00–SPEC-05 and SPEC-07 in full (SPEC-06, the three profiles and the tooling were read in full by the delegated sub-audits), followed by hypothesis-driven reading of the reference verifier with emphasis on what single-domain reviews do not see: interactions between layers (name expiry × targets, origin spine × authority pins, anti-taint × origin detection, recipients × origin status, `0x0b` × contracts) and the distance between what CI asserts and what it checks. Three delegated sub-audits (CI/tooling, wire/schema/registry parity, authorization pipeline) ran in parallel; every PoC they produced was re-run and re-read by the lead before inclusion.
- **Evidence rule:** every finding below has a runnable PoC in this directory (`poc_*.py`) whose captured output is stored next to it (`poc_*.out.txt`). `run_all.py` re-runs all of them. Nothing outside `audit-artifacts/cold-generalist/` was modified.
- **Baseline:** `python3 tools/speclint.py --require-jsonschema` → `PASS: 0 errors` on the audited tree (25.7 s). All findings below coexist with a green CI.

## Reproduction

```bash
git fetch origin audit/draft16-cold-generalist && git checkout audit/draft16-cold-generalist
python3 -m pip install "jsonschema>=4.23"            # same dependency CI installs
PYTHONDONTWRITEBYTECODE=1 python3 audit-artifacts/cold-generalist/run_all.py
# or one at a time, e.g.
PYTHONDONTWRITEBYTECODE=1 python3 audit-artifacts/cold-generalist/poc_ward_origin_strip_bypass.py
```

Each PoC is offline, deterministic, leaves the repository untouched (mutations happen in `tempfile` copies), prints `RESULT: CONFIRMED` and exits `0` when the flaw reproduces.

---

## Ranked summary

| ID | Severity | Finding | Class | PoC (`poc_*.py`) |
| --- | --- | --- | --- | --- |
| F-01 | **BLOCKER** | Ward non-autonomy bypass: custodians strip `link.origin` after a registrar-funded `FIRSTUPDATE`; `0x0c` binding not discoverable on chain; honest verifiers diverge | spec (cross-layer) | `ward_origin_strip_bypass` |
| F-02 | **HIGH** | `mailbox:<name>:<label>` authority is a bare spelling → re-registering an expired name takes over the hosted mailbox | spec (cross-layer) | `mailbox_takeover_after_name_expiry` |
| F-03 | **HIGH** | Named-recipient invocations skip the origin / end / rebind gate (`SUBJECT_ENDED`, superseded and ward subjects keep invoking) | spec gap + code | `named_recipient_skips_origin_gate` |
| F-04 | **HIGH** | Guardians never pass the origin / ward / end / rebind gate | spec gap + code | `guardian_origin_gate_missing` |
| F-05 | **HIGH** | One `owner_policy` rotation of the certifying authority permanently disables `capacity/1` / `end/1` / guardian records; trying burns the status seal | spec (custody deadlock) | `issuer_owner_rotation_bricks_status_spine` |
| F-06 | **HIGH** | "100 % mutation audit" excludes the verifier's boolean security predicates (61/90 deleted rejections survive) and reports 100 % on a red baseline or an empty population | CI false assurance | `ci_mutation_retfalse_sweep`, `ci_mutation_blind_spots`, `ci_mutation_oracle_vacuous` |
| F-07 | MEDIUM | `0x0b` `h_c` unbounded below: retroactive erasure of all history of a role policy; seal-independent contract repudiation | spec design | `0x0b_unbounded_backdating` |
| F-08 | MEDIUM | 4096-update history cap bricks a registration; verifiers with different bounds disagree | spec design | `name_history_cap_bricks_identity` |
| F-09 | MEDIUM | `speclint.py` has no floor: loosened schemas, gutted registries, deleted suites stay green | CI false assurance | `ci_speclint_floorless_gate` |
| F-10 | MEDIUM | Release/deploy trusts any pushed `v*` tag; `ALLOWED_SIGNERS` unused; tag-name shell injection; "immutable" archives rebuilt from mutable tags | CI supply chain | `ci_tag_trust` |
| F-11 | MEDIUM | Recorded "live regtest proof" is stale at HEAD, unread by any gate, self-checksummed | CI false assurance | `ci_regtest_evidence_unbound` |
| F-12 | MEDIUM | Federated PII disclosure never resolves the recipient `NamePin` | spec + code + vector | `authz_federation_recipient_pin_unresolved` |
| F-13 | MEDIUM | `seallink/bytes` / `seallink/duration` quotas debited by a caller-chosen number | registry + code | `authz_bytes_quota_caller_declared_reserve` |
| F-14 | MEDIUM | Delegating root yields `root_cap + pool`; R8.5 inequality bounds nothing | spec | `authz_delegation_root_plus_pool_double_budget` |
| F-15 | MEDIUM | `single_use` + named recipient: identical retry refused `INVOKE_REPLAY` | spec ordering + code | `authz_single_use_named_recipient_replay` |
| F-16 | MEDIUM | `migration-accept` / `migration-fence` signer: prose contradicts vectors and both entry points | SL-ARCH-010 | `wire_migration_statement_signer` |
| F-17 | MEDIUM | Step 9a/9b.3 scan member names: uncaught exception and false refusals on schema-valid input | code + spec list | `wire_usermap_key_name_scan` |
| F-18 | MEDIUM | Owner-command target/replay/nonce MUSTs are opt-in; five ADMIT vectors supply neither | code + vectors | `wire_owner_command_optional_musts` |
| F-19 | MEDIUM | 16 refusal-code / precedence contradictions (blocks the `dual-impl` gate) | SL-ARCH-010 | `wire_pipeline_precedence`, `wire_identity_refusal_codes`, `wire_name_value_casefold`, `authz_refusal_precedence_divergences` |
| F-20 | LOW | Manifest removal marks dropped when the journaled anchor is orphaned | code | `wire_manifest_removal_mark_reorg` |
| F-21 | LOW | `https://` loopback / link-local locator literals admitted at Step 9b.2 | code vs prose | `wire_locator_https_loopback` |
| F-22 | LOW | FIDO2: `expected_rp_id` AND-ed with hostname; `*.localhost` origins admitted; CBOR / I-JSON strictness differs from prose | code vs prose | `wire_fido2_rp_origin_binding` |
| F-23 | LOW | Bearer per-use provider-binding re-check skipped unless the caller passes `manifests` | code + runner contract | `authz_bearer_use_provider_binding_failopen` |
| F-24 | LOW | `executor_ref` grants skip the target-label mailbox binding | code | `authz_executor_ref_label_target_mismatch` |
| F-25 | LOW | `agent/session` start admitted when the host supplies no runtime config hash | code, no negative vector | `authz_agent_session_runtime_cfg_failopen` |
| F-26 | LOW | Global nonce namespace: a squatted nonce bricks a `single_use` right | spec design | `authz_global_nonce_single_use_brick` |
| F-27 | LOW | `(network, genesis)` journal partition is not committed and is lost on restart replay | spec + code | `authz_journal_partition_lost_on_replay` |
| F-28 | LOW | Profile `where` tables, quota units and document counts disagree with registries | doc drift | `authz_profile_where_table_vs_registry`, `wire_doc_count_and_enum_drift` |
| F-29 | LOW | `build_site.py` writes file names unescaped; landing page shows "0/90 Refusal Codes Executed in CI"; `--version` path join | tooling | `ci_site_filename_injection` |
| F-30 | LOW | `ScriptPolicy` is not a unique canonical representation (`multisig` 1-of-2 / 2-of-2 ≡ `either_of_2` / `both_of_2`) | spec claim false | `scriptpolicy_alias` |

**Totals: 1 BLOCKER · 5 HIGH · 13 MEDIUM · 11 LOW.** 36 PoC scripts, all re-run by the lead at the audited commit (`run_all.py`: 36/36 `CONFIRMED`, log in `run_all.out.txt`).

Class legend: *spec* = the prose itself is exploitable or self-contradictory and would bite any implementation; *code* = prose is right, reference (and therefore the vectors generated from it) is wrong; *SL-ARCH-010* = prose, schema, registry, vectors and reference disagree.

---

# Findings

## BLOCKER

### F-01 — BLOCKER — Ward non-autonomy is bypassable: custodians strip `link.origin` after a registrar-funded `FIRSTUPDATE`; the `0x0c` binding is not discoverable on chain

**Layers:** SPEC-02 §3.3 (writer verification) × SPEC-04 §2.1/§2.2 (origin detection) × SPEC-04 §3.3 (ward non-autonomy) × `ChainView` ABI × cold-observer adapter.

**Citations**
- `spec/SPEC-02-ledger-and-names.md:138` (SL-LDGR-007 item 3): a registrar-funded `OP_NAME_FIRSTUPDATE` is not owner-authored; nothing in it — "including `link.origin`!" — takes effect.
- `spec/SPEC-04-origin-and-guardianship.md:60` (SL-ORIG-003 item 3): every `0x0c`-bound registration MUST commit `link.origin` on `updates[0]` "so cold observers … immediately discover ward status from block 0 of the registration without any blind window"; a registrar-injected `link.origin` "takes **zero** effect unless … (or a confirmed `0x0c` binding exists in `registered_bindings`)"; and "removing or altering `link.origin` in a later update NEVER unbinds an already confirmed registration and MUST NOT allow a ward to bypass guardianship".
- `spec/SPEC-04-origin-and-guardianship.md:33`: `registered_bindings` is "a local verifier index mapping `<txid>:<vout>` registration outpoints to confirmed `0x0c` `origin_id`s observed on chain".
- `registry/opreturn-actions.json:178-185` (`0x0c`): the frame commits one 32-byte hash (`id(seallink-name-binding/1)`). The registration outpoint is **not** on chain.
- `conformance/schemas/chainview.schema.json:278-281`: `registered_bindings` is an optional, undescribed map; `tools/nc_rpc_adapter.py` never populates it (0 occurrences), while it does compute `firstupdate_self_funded` (`tools/nc_rpc_adapter.py:1138`).
- `tools/seallink_verifier.py:2209-2218` (history detection skips `updates[0]` unless self-funded), `:9368-9386` (grant issuer: history → `registered_bindings` → presenter's own bundle, else autonomous), `:4013-4015` (`0x0c` verification requires `link.origin` on `updates[0]` but **not** that it be self-funded).
- Vectors pin both halves of the contradiction: `d16-h13-registrar-firstupdate-spoofed-origin-ignored-admit` (`tools/build_draft16_suite.py:1148-1178`, MUST **ADMIT**) and `d7-b12-stripped-link-origin-detected-in-history-refuse` (`tools/build_draft7_suite.py:1002-1036`, MUST **REFUSE**). Every ward fixture in the suite uses a registrar-funded `FIRSTUPDATE` (`make_name_history` default, `tools/seallink_verifier.py:583-584`).

**Why it is a specification flaw, not a reference bug.** For a cold observer, "malicious registrar spoofed `link.origin` on a stranger's `FIRSTUPDATE`" and "genuine `0x0c`-bound ward whose custodians dropped `link.origin` in their first own update" have the *same* on-chain footprint. The spec demands ADMIT for the first and REFUSE for the second and delegates the difference to an index that cannot be built from chain data.

**Attack.** The attacker is whoever controls the ward name's `owner_policy` (by construction the guardians/custodians — SPEC-00 §3.1 — possibly a single key, possibly a guardian who was later halted by the disposer, or the former guardians of a now-adult subject stuck in State 3). They (or the registrar, in the ordinary flow) let `NAME_NEW` be funded from a script other than the custody script, so `FIRSTUPDATE` is registrar-funded; the `0x0c` binding verifies normally. Their first owner-authored `OP_NAME_UPDATE` (which SL-LDGR-007 requires anyway) publishes a value without `link.origin` and with a `link.grant` key of their choice. From then on every verifier that was never handed the origin bundle treats the name as an ordinary `unverified` autonomous actor: grants signed solely under the name's own `link.grant` are admitted (PoC); contract-party assents, statements, auth challenges and owner commands use the same three-source detection (`tools/seallink_verifier.py:2534`, `:5820-5824`) and inherit the gap — no `guardian_context`, no `guardian_approvals[]`, no quorum, no slot liveness, no calendar majority cut-off, no disposer fast-halt. A verifier that *was* shown the bundle (and indexed it) refuses the same object on the same chain, so two honest Tier-1 verifiers diverge (violates SL-ARCH-001 / SL-ARCH-011 "confirmed-chain facts … deterministic across all independent verifiers").

**PoC:** `poc_ward_origin_strip_bypass.py` → `[1] verify_origin_and_status(bundle) -> ward`, `[2] CONTROL indexed verifier -> REFUSE ORIGIN_UNVERIFIED`, `[3] CONTROL link.origin preserved -> REFUSE ORIGIN_UNVERIFIED`, `[4] ATTACK cold verifier -> ADMIT`.

**Minimal fix (keeps Core simple).**
1. SPEC-04 §2.2 item 2/3 and §6: a `0x0c` binding (`binding_mode ∈ {initial, recovery}`) is valid only if the bound registration's `updates[0]` is **self-funded** (`firstupdate_self_funded == true`, i.e. `NAME_NEW` already locked to `compile(owner_policy)` and spent with `SIGHASH_ALL`) *and* commits `link.origin == origin_id`; otherwise `ORIGIN_BINDING_INVALID`. One extra conjunct at `tools/seallink_verifier.py:4014` and `:4353-4361`. History-based detection then always fires at block 0 and the anti-taint rule stays intact for everyone else.
2. Delete `registered_bindings` from the normative text and from `chainview.schema.json` (or demote it to an explicitly non-normative cache): no verdict may depend on state that is not derivable from the chain plus the presented bundle.
3. Replace vector `d7-b12` by the registrar-funded variant and add the negative vector "`0x0c` on a registrar-funded `FIRSTUPDATE` → `ORIGIN_BINDING_INVALID`".

---

## HIGH

### F-02 — HIGH — `mailbox:<owner_name>:<label>` authority is a bare spelling: re-registering an expired holder name takes over the hosted mailbox

**Layers:** SPEC-02 §2.1 (name expiry) × PROFILE-mail-v1 §4 × `registry/actions.json` × SPEC-06 §4 Step 11d × SPEC-03 §5.

**Citations**
- `spec/SPEC-02-ledger-and-names.md:49`: a name is live only while `H < h + D` (`D = 36000`, ~250 days).
- `profiles/PROFILE-mail-v1.md:60-61` (SL-MAIL-003): "The provider MUST verify that the root grant's `issuer.name == <owner_name>`" + holder manifest binds the provider `NamePin`. `registry/actions.json:13,38,64` `target_authority: "mailbox_owner"`; `spec/SPEC-06-grants-and-delegation.md:162` (Step 11d).
- Contrast `spec/SPEC-03-identity-and-custody.md:166`: "existing service accounts MUST retain their original `(name, registration, owner_policy)` binding so a re-registered name string MUST NOT take over an old account"; `spec/SPEC-07-services-and-portability.md:15` protects the *provider* spelling the same way. The holder side of the mail profile has no such pin.
- `tools/seallink_verifier.py:8746-8773`: `iss_pin["name"] != m_owner` is the only holder check; `executor_cfg` has pinned `station_slot_bindings` for stations (`:8778-8785`) but nothing for mailboxes.

**Attack.** Alice misses one renewal (lost key, illness, death, a wallet that omitted `destAddress`…). Mallory re-registers `id/alice`, publishes a manifest that copies the public provider `NamePin` under `("mail","work")`, issues herself `mail/read`/`mail/list`/`mail/send` grants on `mailbox:id/alice:work` and invokes them at Alice's host. Every check passes: the issuer pin is self-consistent with the *current* chain, the spelling matches the target, the manifest binds the host. Mallory reads Alice's archive and sends mail as Alice. No key of Alice or of the host is compromised; expired-name sniping is routine on Namecoin.

**PoC:** `poc_mailbox_takeover_after_name_expiry.py` → same host, same `FencedJournal`: `t1 … issuer id/alice @ 845ebd8c… -> ADMIT`, `t2 … issuer id/alice @ 0f7c44fb… -> ADMIT`.

**Minimal fix.** PROFILE-mail-v1 §4 and Step 11d: the provider MUST bind each hosted mailbox, at provisioning, to the holder's `(name, registration)` (and to `origin_id` when the holder is origin-certified, so `0x0c`/`0x13` rebinding keeps working) and MUST refuse `GRANT_TARGET_UNAUTHORIZED` unless the root issuer pin equals that binding; mirror `station_slot_bindings` as `mailbox_bindings` in the runner contract. State the rule once in SPEC-07 §1 item 2 ("Provider Authority Rule") for all holder-named targets so later profiles inherit it. Add the re-registration vector.

---

### F-03 — HIGH — Named-recipient invocations never pass the origin / end / rebind gate

**Layers:** SPEC-06 §1.2 & §4 Step 11a × SPEC-03 §3.1/§5 × SPEC-04 §5.1/§6.

**Citations**
- `spec/SPEC-06-grants-and-delegation.md:24` and `:159`: the named-recipient checks are name / registration / owner_policy / manifest / `AuthEntryProof` / seal / presence. No origin gate.
- `spec/SPEC-03-identity-and-custody.md:166`: the same `sets.auth` key, used for login, "runs the universal origin/rebind/end gate (enforcing active `effective_binding`, `SUBJECT_ENDED`, and `forbid_ward = true`)"; `:83` "Unified chain-anchored set-entry verification".
- `spec/SPEC-04-origin-and-guardianship.md:189` (`seallink-end/1` "refuses all future admission (`SUBJECT_ENDED`)"), `:215` (after recovery "`B_k` permanently superseded (`ORIGIN_BINDING_INVALID`)"), `:234` ("Every entrypoint resolving a name … MUST pass the subject's `origin_bundle` into origin status verification").
- `tools/seallink_verifier.py:8811-8826` (`_verify_named_recipient_auth`: `_verify_rebound_pin` only when a `0x13` exists, never `enforce_origin_if_bound`) versus `:2812-2821`, `:3052`, `:3202`, `:3309`, `:8577`.

**Impact.** (a) After a `0x0c` recovery from key *theft*, the thief who still controls the superseded name keeps exercising every grant addressed to the old `NamePin` — the recovery that the institution and the victim waited `delay_blocks` for changes nothing for delegated access. (b) A subject with a confirmed `seallink-end/1` (death, dissolution, agent dematerialization) keeps invoking. (c) A ward's custodians invoke in the ward's name without any guardian involvement, although the same key may not even log in. The verifier ADMITs even when it is handed the bundle proving `SUBJECT_ENDED`.

**PoC:** `poc_named_recipient_skips_origin_gate.py` → `verify_origin_and_status -> SUBJECT_ENDED`, `verify_set_entry(auth key) -> REFUSE SUBJECT_ENDED`, `verify_invocation as named recipient -> ADMIT` (with and without bundle).

**Minimal fix.** Add to SPEC-06 §1.2 item 2 and Step 11a: "…and passes the universal origin/rebind/end gate of `SPEC-03 §5` item 2 (`ORIGIN_UNVERIFIED` / `ORIGIN_BINDING_INVALID` / `SUBJECT_ENDED`; `WARD_AUTONOMOUS_FORBIDDEN` unless the grant's issuer is the ward's own satisfied guardian quorum)". In code: one `_verify_rebound_pin(..., enforce_origin_if_bound=True)` call at `:8821`. Decide explicitly (it is currently unspecified) whether a ward may be a named recipient at all.

---

### F-04 — HIGH — Guardians are never checked against the origin / ward / end / rebind gate ("Only an autonomous actor MAY hold a guardianship slot" is unenforced)

**Layers:** SPEC-04 §3.1/§3.3/§3.4 × §5.1 × §6.

**Citations**
- `spec/SPEC-04-origin-and-guardianship.md:84` (SL-ORIG-004 item 4): "Only an `autonomous` actor MAY hold a guardianship slot." No refusal code, no step in the SL-ORIG-006 precedence (`:102-103`), no vector.
- `tools/seallink_verifier.py:5575-5590` (`verify_ward_approvals`: plain `resolve_name`; `_verify_rebound_pin` only for `0x13`, without `enforce_origin_if_bound`/`forbid_ward`), `:3394-3405` (`_verify_guardian_incoming_assent`, same).

**Impact.** The slot pins the guardian's `NamePin`; nothing ties it to the guardian's `origin_id` or status. Therefore (a) a guardian whose own `seallink-end/1` is confirmed still satisfies quorum for whoever holds that name's `link.grant`; (b) after a guardian's identity is recovered by `0x0c` (key theft), the *thief* on the superseded name remains the ward's guardian while the real guardian (new name) is not — until `disposer + arbiter` run a fresh `0x0d` → delay → `0x0e`; (c) a ward can be seated as guardian of another ward (two wards can approve each other with nothing but their custodians' keys), which the text forbids and the verifier accepts.

**PoC:** `poc_guardian_origin_gate_missing.py` → universal gate on the guardian name `-> ORIGIN_UNVERIFIED`, statement by the guardian name `-> REFUSE ORIGIN_UNVERIFIED`, the same key's guardian approval `-> (True, None, ['id/parent-a'])`.

**Minimal fix.** SL-ORIG-006 Pass 1: add "approving guardian passes the universal origin/rebind/end gate with `forbid_ward = true` (`GUARDIAN_INACTIVE`)", and the same condition at `0x12`/`0x0d`/`0x0e` activation. Optionally let `seallink-guardian/1.guardian` carry `origin_id` so a guardian's own `0x0c`/`0x13` rebinding follows the person instead of the name.

---

### F-05 — HIGH — One supported `owner_policy` rotation of the certifying authority permanently disables `capacity/1`, `end/1`, `guardian/1`, `guardian-roster/1` for every origin it issued; trying anyway burns the status seal

**Layers:** SPEC-03 §1.2 (custody rotation) × SPEC-04 §2.1 item 6 (exact authority pins) × SPEC-04 §2.1 status table × SPEC-05 §4.1/§6 (which solved the same problem for `0x0b` and logs).

**Citations**
- `spec/SPEC-04-origin-and-guardianship.md:41-44`: "Every status-spine and guardianship record MUST match its authorized `NamePin` (`name`, `registration`, `owner_policy`) **exactly**".
- `spec/SPEC-03-identity-and-custody.md:38`: `owner_policy` rotation is a supported "deliberate cold custody transition".
- `spec/SPEC-05-contracts-and-credentials.md:98` (`0x0b` keyed on `ActorRegistrationPin` "so `0x0b` survives planned cold `owner_policy` rotations") and `:144` (logs match "strictly on `(issuer.name, issuer.registration)` (NOT exact `owner_policy`)"). The origin authorities did not get this treatment.
- `spec/SPEC-04-origin-and-guardianship.md:52`: an unverifiable status-seal spend is `incomplete`; `:244` calls this a DoS only for a "malicious or misconfigured holder".
- `tools/seallink_verifier.py:4022-4024`, `:4080-4089`, `:4102-4112`, `:5078`, and `:2568-2579` (`verify_issuer_role_at_height` resolves the issuer with `expected_owner_policy = pin.owner_policy` at the record's own height).

**Impact.** An origin is "eternal" and is meant to outlive an 18-year childhood. The registry (or `capacity_authority` / `end_authority`) will rotate its cold key at least once in that time (HSM refresh, custodian change, suspected exposure). After that no record can satisfy both conditions — the pin frozen in the origin says `P1`, the chain says `P2` — so: agent wards can never be emancipated, no successor guardian or roster revision can ever be issued, no subject can ever be ended. A person ward can leave State 3 only through `disposer + arbiter` `0x0c` recovery. Worse, an honest authority that *tries* consumes the single-use `status_seal` with a record that will never verify: the subject is `ORIGIN_STATUS_INCOMPLETE` forever, with no recovery path defined. The same happens if the authority's name ever lapses and is re-registered.

**PoC:** `poc_issuer_owner_rotation_bricks_status_spine.py` → `CONTROL -> autonomous`, `CASE 1 (pin P1) -> ORIGIN_STATUS_INCOMPLETE`, `CASE 2 (pin P2) -> ORIGIN_STATUS_INCOMPLETE`, `CASE 3 (authority silent) -> ward`.

**Minimal fix.** Compare authority identity on `(name, registration)` (the existing `_same_actor_reg`, `tools/seallink_verifier.py:238-240`) and verify the record's `issuer.owner_policy` against the name history at the record's own anchor height — exactly what §6 item 1 already prescribes for logs. Two sentences in SPEC-04 §2.1 item 6; four call sites in the verifier.

---

### F-06 — HIGH — The "100.0 % / 2067 of 2067 / 0 survivors" mutation audit does not cover the verifier's security predicates, and reports 100 % when it has proven nothing

**Claim under test:** `README.md:5`, `:83`, `:92-102` and `CONFORMANCE.md` — "dual-file 3-mode 100.0% mutation audit across BOTH `tools/seallink_verifier.py` (`1427/1427`) AND `tools/seallink_ref.py` (`640/640`)".

**What the tool actually does** (`tools/mutation_audit.py`):
- `:83-88` — a site is a single physical line starting with `return ` or `raise ValueError(` with balanced parentheses that contains a quoted refusal code; `:118` — a bare `return False` is a site **only when `--target ref`**. The `boundary` mode flips only `< <= > >=`.
- Therefore, in `tools/seallink_verifier.py`: 0 of 90 `return False` rejections, 0 of 2427 `== != in not-in is` comparisons and 0 of 601 `not` are ever mutated; 67 of 157 functions have no mutation site in any CI mode. A `logic` mode exists (1723 sites) but is not run by CI and not part of the claim.
- `:185-192`, `:231` — the kill oracle is "speclint exited non-zero"; exceptions and timeouts count as kills; the unmutated tree is never run first.
- `:289` — `pct = … if total else 100.0`.
- `.github/workflows/ci.yml:45-65` — on `main`/PRs only `--target ref` runs, and the three jobs do not depend on the lint job; the verifier is audited only in `release.yml:37-58`.

**Evidence**
- `poc_ci_mutation_retfalse_sweep.py` applies the auditor's own `refusal-return` operator and worker to all 90 verifier `return False` sites: **61 of 90 deletions survive the full gate** (control: 12/12 equivalent sites in `seallink_ref.py` are killed). Survivors include every guard of `_tx_satisfies_witness_w` (Witness Profile W / `SIGHASH_ALL`), `_is_owner_authored_update` (SL-LDGR-007 writer check, incl. `wit_spk != prev_spk`), `_is_0x0e_guardian_csv_branch` (BIP-68 appointment delay), `_verify_issuance_anchor_live`, `_rp_id_matches_service`, `_validate_locator_uri_step9b`, `_is_bracket_consistent`. Not every survivor is a hole — at least two are equivalent mutants (`:235`, `:3626`) and roughly twenty are type/format guards — which is why the next bullet proves non-equivalence case by case.
- `poc_ci_mutation_blind_spots.py` shows for five of them (capability `where` matching `:9260`, Witness-W sighash `:1882`, owner-policy equality `:2035`, guardian CSV delay `:3615`, locator userinfo `:83`) that the site is outside all three populations, that the mutant accepts a concrete hostile input the original rejects, and that `speclint.py --require-jsonschema` still prints `PASS: 0 errors.`
- `poc_ci_mutation_oracle_vacuous.py`: (A) with an unrelated red baseline (one stale version string in `CONFORMANCE.md`) the exact CI invocation prints `150/150 killed (100.0%)`, exit 0; (B) a behaviour-preserving re-wrap of the refusal statements empties the population: `0/0 killed (100.0%)`, exit 0.

**Why this ranks HIGH.** The maturity label `vectors` and the readiness argument for `rc1` lean on this number. In reality a large share of the boolean rejections in the 600 KB verifier (61 of 90 `return False` sites, at least five of them demonstrably security-relevant) can be deleted without any of 1399 cases noticing — the suite does not pin them, so neither will a second implementation that is validated against the same vectors. The findings F-01…F-05 sit in exactly such unpinned territory.

**Minimal fix.** (1) Run speclint on the unmutated copy first and abort unless green; require `total >= floor` per `(target, mode)` and fail on `total == 0`. (2) Find sites with `ast` (multi-line safe) and add: bare `return False` for **both** targets, `==`↔`!=`, `in`↔`not in`, `not` removal. (3) Count only `semantic_fail` as a kill; report exceptions/timeouts separately. (4) State the population definition next to the percentage in README, or stop quoting the percentage. (5) Add vectors for the 61 surviving sites before `rc1`.

---

## MEDIUM

### F-07 — MEDIUM — `0x0b` `h_c` has no lower bound: one frame retroactively and durably erases all history of a role policy, and lets a contract party void a concluded contract without touching the seal

**Citations**
- `spec/SPEC-05-contracts-and-credentials.md:97-99` (`h_c_le64 (<= inclusion_height)`; anchors at `h_anchor >= h_c` "durably refuse"), `:186` ("setting `h_c` too early invalidates legitimate historical documents" — acknowledged, not bounded), `:98` ("the buyer inherits `0x0b` break authority").
- `spec/SPEC-02-ledger-and-names.md:233` (`h_c <= confirmed_height` only); `registry/opreturn-actions.json:170-175`.
- `spec/SPEC-00-architecture.md:49` (SL-ARCH-004 "Contract termination rules derive exclusively from the contract seal script") and `spec/SPEC-05-contracts-and-credentials.md:57-66`.
- `tools/seallink_verifier.py:2257-2260` (upper bound only), `:2471-2502`, `:2603-2612` (durable role closure), `:5842-5844` (autonomous party assent at `h_anchor`).

**Impact.** (a) Blast radius: whoever controls an issuer's name-owner key at *any* future time (theft, coercion, sale, insider) publishes `h_c = 0` and every origin, credential, notary act, release and guardian record ever signed under that policy becomes `CRED_ISSUER_CLOSED` at every verifier, journaled as a permanent closure with no reversal — "eternal" documents are only as durable as the issuer's cold key for all time. (b) A named contract party (or a ward's guardian) backdates a break on its own `link.grant`: its assent at `h_anchor` is void, so the contract and every grant bound to it refuse, although the `both_of_2` / `arbiter_or_both` seal is unspent. That is a unilateral, seal-independent termination with repudiation semantics.

**PoC:** `poc_0x0b_unbounded_backdating.py` → `[A] 0x0b h_c=0 -> CRED_ISSUER_CLOSED` + durable closure `cutoff_height: 0`; `[B] landlord assent @h_anchor, own 0x0b h_c=0 -> REFUSE CRED_ISSUER_CLOSED | seal spent: False`.

**Minimal fix.** Add a `LedgerBindingProfile` parameter `break_max_backdate_blocks` (e.g. `K = 432`, or the name-expiry period at most) and require `inclusion_height - h_c <= break_max_backdate_blocks` (`CHAIN_FRAME_INVALID` otherwise); and state in SPEC-05 §2.2 that an assent bound on chain at `h_assent <= h_anchor` (`assent_output` or `0x01`/`0x02`) is not affected by a break confirmed after `h_anchor`. Both are verdict-affecting, so they must be decided before the freeze.

---

### F-08 — MEDIUM — A registration becomes permanently unresolvable after 4096 updates, and verifiers with different (all conforming) bounds disagree

- **Citations:** `spec/SPEC-02-ledger-and-names.md:293` ("Verifiers MUST enforce a configurable maximum step bound when walking a name's update chain; hitting the bound refuses `NAME_HISTORY_UNAVAILABLE`"); `vectors/RUNNERS.md:40` (conformance default `max_history_steps = 4096`); `tools/seallink_verifier.py:1293`, `:2126` (`len(updates) > self.max_history_steps` — the bound is on the *total* confirmed history of the registration, not on the walk back to `recent_block`). `spec/SPEC-03-identity-and-custody.md:22`, `:67-71`: every change to any set head, `providers[]`, card or role-policy hint changes `m.h` and costs one `OP_NAME_UPDATE`. There is no checkpoint or compaction, and every `NamePin` in live grants, contracts, `providers[]`, `sets.members`, credentials and guardian slots commits to the `registration` outpoint.
- **Impact:** an actively managed name (an organization maintaining `sets.members`, a provider, an issuer) runs out: after update #4096 every grant, assent, credential and statement under that registration refuses at every default-configured verifier, forever; the owner cannot shrink history and the only exits (`0x13` rebind for origin-certified subjects, or a new name) invalidate every pin that references the registration. At ~11 manifest updates per day the cliff is one year away. Because the bound is "configurable", a verifier with a larger bound still admits — a verdict split on the same confirmed chain. Verification cost is also linear in lifetime history before any authentication (3.0 s CPU for 4096 updates in the reference).
- **PoC:** `poc_name_history_cap_bricks_identity.py` → `4096 updates -> ADMIT`, `4097 updates, default verifier -> REFUSE NAME_HISTORY_UNAVAILABLE`, `4097 updates, bound 8192 -> ADMIT`.
- **Minimal fix:** make the bound a `LedgerBindingProfile` constant (one value for all verifiers) sized for the registration's whole life, and scope it to the walk that is actually needed: from `min(recent_block, anchor)` to the tip for policy continuity, plus an `updates[0]`-only origin check once F-01 is fixed. Let stateful verifiers journal a per-registration prefix digest so the cold walk is paid once. Document the per-registration update budget in `GUIDE-01`; reserve an on-chain history-checkpoint frame in the forward-only range `0x15`–`0x1f` for a later SLIP.

---

### F-09 — MEDIUM — `speclint.py` has no floor: loosened schemas, gutted registries and deleted vector suites stay green

- **Claims:** `README.md:5` ("9953 Draft 2020-12 schema checks", "1399 … cases", "90/90", "exact 10 normative SSOT registries", `SL-ARCH-010` parity).
- **Tool:** `tools/speclint.py:271,344,424,540,654,858,940,1004` (`if "<suite>" in vectors:` — suites are optional), `:1429-1448` (rule-inventory check skipped when the file is absent); counters are computed from the files under test and never compared with a pinned floor; `total_cases` / `total_*_codes` in the vector files are not checked. Of the "9953 schema checks" all but 4 are positive validations (`negative_schema_fixtures`: 4 in the whole corpus against 1380 loosenable constraints), so loosening a schema cannot fail them; six of the ten registries are checked for a version string and a few substrings only.
- **Evidence:** `poc_ci_speclint_floorless_gate.py` — S1: ten security-relevant schema loosenings (`DeviceSignatureEntry` no longer requires `sig`; `SignatureSet.sigs.maxItems 32 → 32007`; `min_depth.minimum 1 → 0`; `SetHead` without `merkle_root`; `AuthChallenge` without `rp_id`; …) plus emptied `forbidden_operations` for 25/25 key roles → `PASS: 0 errors.` with identical counters. S2: 993 of 1002 REFUSE cases removed, 6 of 9 suites deleted, rule inventory deleted, one optional-module case re-tagged `core` → `PASS: 0 errors.` (still "90/90 executed"). Control: flipping one expected verdict fails.
- **Fix:** commit a small `conformance/floor.json` (per-suite case counts, per-module counts, registry entry counts, SHA-256 of each schema) that speclint must match exactly and that a release bumps deliberately; make every suite mandatory; add one negative fixture per closed-schema constraint class (generated: drop each `required` member, exceed each `max*`, violate each `enum`).

---

### F-10 — MEDIUM — Release and production deploy trust "whoever can push a `v*` ref"; `ALLOWED_SIGNERS` is never consulted; the tag name is a shell payload

- **Claims:** `README.md:102` ("Pushing a signed release tag … only after all gates and publication pass triggers `deploy-site.yml`"), `README.md:9` ("verify the signed GitHub Release asset"), `.github/workflows/deploy-site.yml:3-6` ("unverified tags never mutate already-published immutable `/releases/<tag>/` endpoints") and the step name "Resolve and verify immutable release tag" (`:38`).
- **Reality:** no workflow references `ALLOWED_SIGNERS`, `git tag -v` or `verify-tag`. `release.yml:3-6` fires on any pushed `v*` ref; every gate then runs the **tag's own** tools. `deploy-site.yml:38-62` checks only that the tag resolves; `:77` builds with `--archive-tags auto`, which publishes *every* local `v*` tag under `/releases/<tag>/` (served `immutable`, one-year cache) with no lint, audit or signature, and silently republishes different bytes if a tag is force-moved. `deploy-site.yml:41-42` interpolates `${{ inputs.version }}` (= `github.ref_name`, `release.yml:136-140`) into shell text: a tag named ``v9$(cmd)`` executes in a job that later holds the Cloudflare token (`secrets: inherit`). All third-party actions are tag-pinned, `pip install "jsonschema>=4.23"` is unpinned, and all four release jobs inherit `contents: write` (`release.yml:8-10`).
- **Evidence:** `poc_ci_tag_trust.py` — an unsigned lightweight tag and a tag signed by a key outside `ALLOWED_SIGNERS` are both rejected by the documented `git tag -v` and both accepted by the extracted deploy step; the rogue tag's schemas appear under "Archived Immutable Releases"; force-moving the tag changes the published bytes with no warning; the injected marker command runs.
- **Impact:** anyone with tag-push rights (or one leaked token) publishes normative `$id` schemas and a "release" on seallink.org; the signed-tag story protects nothing. Requires repository write access, hence MEDIUM.
- **Fix:** first step of `release.yml` and of `deploy-site.yml`: `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v "$TAG"` (fail closed), with `ALLOWED_SIGNERS` read from the default branch, not from the tag. Pass the tag through `env:` and validate it against `^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$`. Archive only tags that verify. Pin actions by commit SHA, pin `jsonschema` with a hash, scope `contents: write` to the publish job, enable tag protection.

---

### F-11 — MEDIUM — The recorded "live 8-trace regtest proof" is stale at HEAD, read by no gate, and guarded by a self-referential checksum file

- **Claims:** `README.md:5`, `:61` ("live 8-trace … regtest proof … `70` live `Tier1Verifier` verdicts, `final_tip_height: 898`, `907.67 s`"); CI step "Run offline regtest trace runner AST, schema, and verifier self-check" (`.github/workflows/ci.yml:34-35`).
- **Reality:** `conformance/traces-regtest/observed-traces.json` records `artifact_sha256` of the tools that produced the verdicts (`run_traces_regtest.py:4892`). At the audited commit the recorded digest of `tools/seallink_ref.py` (`fef182ed…`) differs from the file in the tree (`8a09d709…`): the last commit ("close 3 ref mutants") changed the primitives after the proof was recorded. No workflow step and no tool reads `observed-traces.json`, `observed-result.json` or either `SHA256SUMS`; `--self-check` never opens them.
- **Evidence:** `poc_ci_regtest_evidence_unbound.py` — (A) stale digest on the pristine tree with all gates green; (C) flipping a recorded `REFUSE SEAL_SPENT` to `ADMIT`, deleting Trace 08 and forging the tip height leaves every command of the `validate` job at exit 0; (D) regenerating the unsigned `SHA256SUMS` hides the tamper from a manual check.
- **Fix:** make `--self-check` recompute `artifact_sha256` and fail on mismatch; verify `SHA256SUMS` in CI; state in README which commit the evidence belongs to; re-record before tagging.

---

### F-12 — MEDIUM — Federated PII disclosure (Phase 1 and Phase 2) never resolves the recipient `NamePin`

Same root cause as F-02 (authority keyed by spelling), in the optional `federated-screening` module.

- **Prose:** `spec/SPEC-07-services-and-portability.md:57-58` — Phase 1 `peer_id == grant.recipient.name`; Phase 2 "targeting ONE exact named recipient (`grant.recipient.name == approve-pii-disclosure.arguments.recipient_name`)" and `route_hops[0].actor == grant.recipient.name`. No step resolves `recipient.{registration, owner_policy}`; the ordinary pipeline does (`spec/SPEC-06-grants-and-delegation.md:159`).
- **Code:** `tools/seallink_verifier.py:11587`, `:11601-11611`, `:11633-11640` compare name strings only.
- **Vector:** `d8-2a-federation-direct-hop-with-manifest-admit` expects ADMIT although the recipient `id/agent-1` does not exist in its own `ChainView`.
- **Attack:** the holder L2-approves disclosure to `id/bob` under a grant that pins Bob's registration. The spelling lapses and is re-registered (or the pin was stale to begin with). The vault admits; name-routed delivery reaches the new owner. The attacker holds nothing but the name; a PII release is irreversible.
- **PoC:** `poc_authz_federation_recipient_pin_unresolved.py` → `(A) recipient absent from chain -> ADMIT`, `(B) spelling registered by an attacker; resolve_name(pinned) -> NAME_OWNER_MISMATCH; disclosure -> ADMIT`, `(C) ordinary pipeline -> REFUSE NAME_NOT_FOUND`.
- **Fix:** in both phases resolve the recipient with its pinned registration and owner policy and run the origin gate of F-03; bind `approve-pii-disclosure.arguments` to the full `NamePin` (or to `grant_id` only, which already commits it, and drop the redundant string); correct the vector and add the two negatives.

---

### F-13 — MEDIUM — `seallink/bytes` and `seallink/duration` quotas are debited by a caller-chosen number

- **Registry / prose:** `registry/constraints.json:81-82` (`reserve_formula … or '1'`; overrun refused only at settlement, i.e. after the effect) and `:87` (duration, same shape); `spec/SPEC-06-grants-and-delegation.md:69` ("computes the profile-defined maximum debit … failing closed with `QUOTA_EXCEEDED` if the required argument is absent" — true for `tokens`/`cost`/`coins` only); `spec/SPEC-07-services-and-portability.md:85` ("always upward/conservative on reservation"). `max_bytes` is optional in `MailReadArgs`/`MailListArgs`.
- **Code:** `tools/seallink_verifier.py:647-652`; Phase 1 (`:9152-9170`) knows `actual_message_meta.size_bytes` and never compares it with the reservation.
- **Attack:** a grantee with a 100-byte `mail/read` budget omits `max_bytes` (debit 1 per read) or sends `"0"` (debit 0): 20 of 20 reads of a 69-byte message are admitted; the data-volume ceiling the issuer signed bounds nothing. The honest caller who declares `69` is cut off after one read.
- **PoC:** `poc_authz_bytes_quota_caller_declared_reserve.py` (the `seallink/duration` twin was read statically, not executed).
- **Fix:** require the bounding argument whenever such a quota is present (`QUOTA_EXCEEDED` otherwise, like `tokens`/`cost`), enforce `actual <= reserved` before releasing data, and delete the `'1'` defaults from the registry.

---

### F-14 — MEDIUM — A delegating root grant yields `root_cap + pool`; R8.5's `pool_max <= root_cap` bounds nothing

- **Prose:** `spec/SPEC-06-grants-and-delegation.md:99-105` (R8.5 "whole-parent aggregate budget", `pool_max(q) <= root_cap(q)`), `:69` (a child debits only its `own` account and the parent's per-row `row` account), `:201`.
- **Code (follows `:69`):** `tools/seallink_verifier.py:9156-9162`; `tools/seallink_ref.py:2529-2537`.
- **Effect:** on the unmodified `trace-03` parent (cap 6, pool 6, 3 rows × 2) the root recipient spends the full root cap directly — outside every template `where` — and the rows spend the full pool on top: 12 admitted calls under a grant whose issuer signed "6". Attenuation (SL-ARCH-005) is not violated per object, but the aggregate the issuer sees is half of what is exercisable.
- **PoC:** `poc_authz_delegation_root_plus_pool_double_budget.py` → `root direct 6 ADMIT`, `children via rows 6 ADMIT`, `total 12`.
- **Fix:** either debit every child use against the root's own account as a third account (then `pool <= root_cap` means something), or state that the budgets are independent and drop the inequality so nobody relies on it.

---

### F-15 — MEDIUM — `single_use` + named recipient: the identical retry is refused `INVOKE_REPLAY`

- **Prose:** `spec/SPEC-06-grants-and-delegation.md:142` (Step 6a refuses "for a new `invocation_id`"), `:159` (Step 11a then runs the replay / crash-recovery check), `:75`, `:80`; `spec/SPEC-02-ledger-and-names.md:276` ("Identical `invocation_id`: … return cached receipt"); `profiles/PROFILE-mail-v1.md:68`; `profiles/PROFILE-agent-v1.md:57`.
- **Code:** `tools/seallink_verifier.py:9293-9299` (Step 6a, no `invocation_id` distinction) runs before `:9020-9028`.
- **Why it is a spec ordering flaw:** Step 6a must tell "same" from "new" `invocation_id` before the named presenter is authenticated at 11a; a blind implementer can defer or refuse and two implementations return ADMIT vs REFUSE.
- **Impact:** a named recipient that lost the response can never obtain the receipt of its one-time effect, and is told non-retryable `INVOKE_REPLAY` while the outcome is still `uncertain`.
- **PoC:** `poc_authz_single_use_named_recipient_replay.py` (key mode: cached receipt / `UNCERTAIN`; name mode: `REFUSE INVOKE_REPLAY` in both cases).
- **Fix:** at 6a, when the closure's recorded `invocation_id` equals the presented one, continue to 11a and answer from the replay table.

---

### F-16 — MEDIUM — `migration-accept` / `migration-fence` signer: the SPEC-03 matrix contradicts the vectors and both reference entry points

- **Prose:** `spec/SPEC-03-identity-and-custody.md:103` (`migration-accept`: "`link.grant` (`bip340` `SignatureSet`) ONLY"), `:104` (`migration-fence`: source `service.receipt_key` ONLY).
- **Code / vectors:** `tools/seallink_verifier.py:11403-11404` verifies the accept against the destination's `service.receipt_key` (all five ADMIT migration vectors are signed that way, e.g. `d8-2a-migration-activate-full-proofs-admit`); the standalone `verify_statement` (`:8624-8638`) checks every non-device statement — the fence included — against `link.grant`.
- **Divergence:** a spec-following implementation refuses the five shipped ADMIT vectors and admits a `link.grant`-signed accept that the reference refuses (`SERVICE_MIGRATION_INVALID`); for the fence the two reference entry points disagree with each other. By `SL-ARCH-010` item 1 the release is defective. Security angle: the code lets a hot service key authorise a custody statement that the text reserves for the colder `link.grant`.
- **PoC:** `poc_wire_migration_statement_signer.py`. **Fix:** decide (the registry `key-roles.json:228-235` sides with `receipt_key`), fix SPEC-03:103, and derive `receipt_key` in `verify_statement` for the two migration kinds.

---

### F-17 — MEDIUM — Step 9a / 9b.3 scan member *names*, not schema paths: uncaught exception and false refusals on schema-valid input

- **Prose:** `spec/SPEC-01-wire-and-crypto.md:161` (`where` is a map of arbitrary argument names), `:214-215` (Step 9a names no skip set), `:226-227` (the key pass is "schema-path-driven" and skips five user-keyed maps — `Capability.where` and `card.avatars` are not among them).
- **Code:** `tools/seallink_verifier.py:333-345` (skip list), `:354`, `:358`, `:434-446` (any object with `m` + `pks` is treated as a `ThresholdPolicy`).
- **Effect:** a schema-valid grant whose `where` constrains an argument called `alg`, `auth_alg` or `key_alg` (or a card with an avatar named `alg`) raises an uncaught `TypeError` inside the verifier; `where: {"m":…, "pks":…}` → `WIRE_KEY`; `where: {"client_data_hex":…}` → `ACTION_UNSUPPORTED`. A schema-path-driven Rust/Go implementation admits all of them. The crash is reachable by any presenter with a syntactically valid object, before signature checks.
- **PoC:** `poc_wire_usermap_key_name_scan.py`. **Fix:** drive both passes from schema paths; state the Step 9a skip set in prose and add `Capability.where` and `card.avatars` to it.

---

### F-18 — MEDIUM — Owner-command MUST checks (target binding, replay, durable nonce) are opt-in in the reference and absent from five ADMIT vectors

- **Prose:** `spec/SPEC-03-identity-and-custody.md:177` ("Every `seallink-owner-command/1` MUST check fenced journal continuity, verify `target_executor` matches the local executor's own identity …, reject replayed `nonce` values … and durably persist a `nonce` entry"); `CONFORMANCE.md:26`.
- **Code / contract:** `tools/seallink_verifier.py:3258`, `:3261` default `journal` and `expected_target_executor` to `None`; `:3272`, `:3277-3282`, `:3345` then skip the checks; `vectors/RUNNERS.md:135` lists both as optional. Vectors `owner-command-ed25519-admit`, `owner-command-p256-low-s-admit`, `bnd-owner-cmd-now-eq-iat-admit`, `d15-hw-owner-command-ssh-ed25519-admit`, `d15-hw-owner-command-fido2-uv-admit` expect ADMIT with neither.
- **Effect:** an L2 `keyholder-halt` is admitted twice with zero journal writes and no local identity. An implementation that passes the suite has not been shown to enforce replay protection on the owner control plane.
- **PoC:** `poc_wire_owner_command_optional_musts.py`. **Fix:** make both inputs required in the runner contract, the vectors and the reference.

---

### F-19 — MEDIUM — Refusal codes and first-failure order are not deterministic from the documents (this will fail the `dual-impl` gate)

`spec/SPEC-01-wire-and-crypto.md:193` promises "100% identical refusal codes across Rust, Go, TypeScript, and Python validators". The following are contradictions between prose, schema/registry, vectors and the reference; each line is reproduced in the named PoC.

| Where | Prose / schema says | Reference (and vector, if any) says | PoC |
| --- | --- | --- | --- |
| SPEC-01:196,200 | a `null` anywhere beats a malformed number (`WIRE_VALUE`) | `{"a":null,"b":01}` → `WIRE_NUMBER` (`tools/seallink_ref.py:461-464`) | `poc_wire_pipeline_precedence.py` (a) |
| SPEC-01:46,204 | non-object `payload` → `WIRE_TYPE` | `WIRE_MEMBER` (`tools/seallink_verifier.py:1384-1386`; vector `branch-wire-payload-not-dict`) | (b) |
| SPEC-01:202 | LF allow-list keyed by "root `type` / `payload.type`" (no precedence) | top-level-first for LF, payload-first for Step 6 | (c) |
| SPEC-01:196 | malformed ASCII numerics → `WIRE_NUMBER` | `1.e5`, `1.5.5`, `--1` → `WIRE_JSON` (CPython error offsets) | (d) |
| SPEC-01:216-223, `refusal-codes.json:11` | guardian quorum bounds in the first Step 9b pass | emitted after the signature pass (`:1653-1660`) | (e) |
| SPEC-03:17, `name-value.schema.json:8-20` | 71 enumerated simple case-fold aliases, other keys ignored | `str.casefold()` (`:2087`): 16 more keys (e.g. `noﬅr`) → `WIRE_DUPLICATE` | `poc_wire_name_value_casefold.py` |
| SPEC-03:177 | missing owner manifest → `MANIFEST_MISMATCH` | `MANIFEST_UNAVAILABLE` (retryable flag differs) | `poc_wire_identity_refusal_codes.py` (1) |
| `manifest.schema.json:210-225,252-267` | proof with ≠ 16 steps → `WIRE_MEMBER` | 15 → `WIRE_MEMBER`, 17 → `AUTH_KEY_UNPINNED` / `MANIFEST_MISMATCH` | (2) |
| SPEC-03:168 | upgrade `rp_id` ≠ provisional → `AUTH_CHALLENGE_INVALID` | `AUTH_KEY_UNPINNED` (vector `d16-b04-…-mismatch-refuse`) | (3) |
| SPEC-03:168 | challenge and upgrade "symmetric" | `expires_at == issued_at`: `…_EXPIRED` vs `…_INVALID` | (4) |
| SPEC-01:185 | "incompatible `window` counting mode" | undefined anywhere; not enforced | (5) |
| SPEC-03:97,101,102 | `config-section` / `root-rotate` / `root-cancel` not for foreign verifiers | ADMIT with `is_foreign_service=True` (no code defined) | (6) |
| SPEC-06:159, `refusal-codes.json:46` | Step 11a → `AUTH_KEY_UNPINNED` | unreachable; `WIRE_SIGNATURE` / `MANIFEST_MISMATCH` (vector `d16-q5-…-refuse`) | `poc_authz_refusal_precedence_divergences.py` (A) |
| SPEC-06:127-135 | time checks before the object's genesis check | `CHAIN_MISMATCH` first (`:8897-8903`) | (B) |
| SPEC-06:152-154 | 10a before 10c | reversed (`:9858-9860` vs `:9889-9899`) | (C) |
| SPEC-05:56 | absent contract seal → `CONTRACT_SEAL_MISSING` | `SEAL_UNAVAILABLE` (`:9561-9565`, `:1938-1939`) | (D) |

**Fix:** for each row pick one side and align the other three artefacts; add a vector for every row (none exists for most). Do this *before* handing the vectors to the blind Rust/Go teams, otherwise the oracle becomes the Python quirk, which `SL-ARCH-010` forbids.

---

## LOW

| ID | What | Citations | PoC | Fix |
| --- | --- | --- | --- | --- |
| F-20 | After the journaled manifest `anchoring_txid` is orphaned, `removed_sets` marks are discarded: a set removed at `seq 5` is re-admitted at `seq 3` | `spec/SPEC-03-identity-and-custody.md:136-137` vs `tools/seallink_verifier.py:2919-2936` | `poc_wire_manifest_removal_mark_reorg.py` | carry `removed_sets` forward and check it unconditionally |
| F-21 | `https://127.0.0.1/…`, `https://[::1]/…`, `https://169.254.169.254/…`, `https://[fe80::1]/…` pass wire validation | `spec/SPEC-01-wire-and-crypto.md:225` ("no userinfo/loopback/link-local literal" → `WIRE_STRING`) vs `tools/seallink_verifier.py:78-84`; `registry/locator-schemes.json:17,19` | `poc_wire_locator_https_loopback.py` | implement the literal check, or delete the clause and keep it fetch-time only |
| F-22 | (1) `expected_rp_id` is AND-ed with the `service_id` hostname (prose: OR) → false refusals for NamePin-identified services; (2) `http://evil.sub.localhost:8080` admitted for `rp_id = "localhost"`; (3) extension CBOR: indefinite-length / duplicate-key maps refused, unstated depth 16; (4) lone-surrogate escapes admitted in `clientDataJSON` | `spec/SPEC-03-identity-and-custody.md:165`, `spec/SPEC-01-wire-and-crypto.md:81,84,88` vs `tools/seallink_verifier.py:3013-3018,3162-3167`, `tools/seallink_ref.py:1166-1329` | `poc_wire_fido2_rp_origin_binding.py` | exact-match `localhost`; state the CBOR profile and depth; pick AND or OR |
| F-23 | `verify_bearer_session` skips the per-use provider-binding re-check when `manifests` is `None` (the runner-contract default) → a session survives a provider cut-over until expiry (≤ 3600 s) | `spec/SPEC-06-grants-and-delegation.md:176,180`; `tools/seallink_verifier.py:10967-10976`; `vectors/RUNNERS.md:175-176` | `poc_authz_bearer_use_provider_binding_failopen.py` | treat `None` as `{}`; make `executor_cfg` mandatory |
| F-24 | `executor_ref{label: work}` with target `…:personal` is admitted; a concrete executor refuses `SERVICE_PROVIDER_UNBOUND` | `profiles/PROFILE-mail-v1.md:61`; `tools/seallink_verifier.py:8759`, `:9960-9966` | `poc_authz_executor_ref_label_target_mismatch.py` | require `executor_ref.label == <label>` of the target |
| F-25 | `agent/session` `start` is admitted when the host passes no `runtime_config_sha256` (a wrong hash is refused) | `profiles/PROFILE-agent-v1.md:103`; `spec/SPEC-05-contracts-and-credentials.md:70`; `tools/seallink_verifier.py:9621-9636`, `:11039-11047` | `poc_authz_agent_session_runtime_cfg_failopen.py` | missing hash → `CONTRACT_CONFIG_MISMATCH`; add the negative vector |
| F-26 | The nonce table is global per executor: another tenant with any valid grant who observes a victim's nonce first makes the victim's `single_use` invocation `INVOKE_REPLAY`; the re-signed one then meets `SEAL_SPENT` | `spec/SPEC-06-grants-and-delegation.md:80,132`; `tools/seallink_verifier.py:1013-1017`, `:8969` | `poc_authz_global_nonce_single_use_brick.py` | scope the table by `(leaf grant_id, nonce)` |
| F-27 | Neither `c(0)` nor any entry commits `(network, genesis)`: a replayed mainnet journal is accepted by a regtest verifier | `spec/SPEC-06-grants-and-delegation.md:190,195`; `spec/SPEC-02-ledger-and-names.md:37`; `tools/seallink_verifier.py:720-726`, `:819` | `poc_authz_journal_partition_lost_on_replay.py` | commit network + genesis into `c(0)`; check on replay |
| F-28 | Profile `where` tables omit `hash_eq` operators the registry allows; a published ADMIT vector uses the unregistered count unit `"reads"`; "14 `schemas/*.schema.json`" vs 15 files; `hash160` is `mti_v1` in the registry but absent from SPEC-00; "strict RFC-1035" `rp_id` vs `RpIdStr` accepting `1.2.3.4` | `profiles/PROFILE-mail-v1.md:75-76`, `profiles/PROFILE-agent-v1.md:66,74` vs `registry/actions.json:26,51,52,117,181`; `registry/constraints.json:74`; `spec/SPEC-00-architecture.md:110,122`; `CONFORMANCE.md:15-17` | `poc_authz_profile_where_table_vs_registry.py`, `poc_wire_doc_count_and_enum_drift.py` | generate the tables and counts from the registries inside speclint |
| F-29 | (A) file names are interpolated into HTML unescaped → live `<img onerror>` element in `/index.html` with all gates green (on the deployed site the CSP blocks the handler; forms/styles/links still render, and copies without `_headers` have no CSP); (C) the landing page reads the wrong key and shows "0/90 Refusal Codes Executed in CI"; (D) `--version ../../X` writes outside `--out` (CLI only) | `tools/build_site.py:916,927,992-1022`, `:906-907`, `:741` | `poc_ci_site_filename_injection.py` | `html.escape` every name; fix the key; validate `--version`; assert the smoke build's HTML |

---

### F-30 — LOW — `ScriptPolicy` is not a unique canonical representation

`spec/SPEC-02-ledger-and-names.md:81` claims "canonical JCS equality is unambiguous and unique per policy", but by the table at `:93-94` single-key `either_of_2(a,b)` ≡ `multisig 1-of-2 [a,b]` and `both_of_2(a,b)` ≡ `multisig 2-of-2 [a,b]` (identical witnessScript). On-chain matching (compiled script) and off-chain equality (`_name_pin_equal`, `tools/seallink_verifier.py:224-235`) therefore disagree; the same seal UTXO is rendered `issuer_only` or `either_party`/`both_together` depending on spelling (`spec/SPEC-05-contracts-and-credentials.md:57-62`); and the "pairwise-distinct party identities" check (`tools/seallink_verifier.py:8715-8724`) accepts one on-chain actor twice. No authority escalation found; every use fails closed.

**PoC:** `poc_scriptpolicy_alias.py`. **Fix:** forbid `multisig` with `n == 2` when both keys are single keys (or compile branch templates to the `OP_IF` form unconditionally), and drop or correct the uniqueness sentence.

---

## Structural observations (not counted as findings; by-design behaviour that the freeze will make permanent)

These follow directly from the cited prose/code and were not turned into separate PoCs because they are the specified behaviour, not a deviation from it. They belong on the pre-freeze decision list.

- **O-1 — The subject has no self-service path out of State 3, and recovery keys can never rotate.** At calendar majority both sides are frozen (`GUARDIAN_TRANSFER_PENDING`, `spec/SPEC-04-origin-and-guardianship.md:185-186`; `tools/seallink_verifier.py:4161-4165`, `:4955-4975`) until the certifying authority signs `capacity/1` or `disposer + arbiter` co-sign a `0x0c`. `origin.subject_initial_key` is REQUIRED (`schemas/origin.schema.json:14,23`) but is used by no rule and no code path except curve validation (`tools/seallink_verifier.py:378`). `name_recovery.disposer_pk`/`arbiter_pk` are fixed for life: every continuation MUST recompile to the original `both_of_2(disposer_pk, arbiter_pk)` (`spec/SPEC-04-origin-and-guardianship.md:200`; `tools/seallink_verifier.py:4215-4216`, `:4330`), whereas `guardian_policy` keys can rotate through `0x0f`. Loss of either recovery key ends recoverability forever; compromise of both forces the owner to win a `0x10` race every `delay_blocks` for life. Combined with F-05 this is an 18-year dependency on several institutional keys with no rotation story. Consider (a) a `next_recovery_policy` that may change when co-signed by the *current* pair, and (b) giving `subject_initial_key` a role (or deleting it).
- **O-2 — Date of birth is disclosed to every relying party.** `claims.majority_commitment` keeps `majority_unix` off chain, but "verifiers MUST require off-chain disclosure `(salt, {"majority_unix": T})` before admitting any guardian action" (`spec/SPEC-04-origin-and-guardianship.md:38`): every mail host, agent runtime and counterparty that ever admits a ward action learns the minor's exact majority timestamp, and the salted opening is replayable to third parties. A coarse public `majority_not_before_height` plus the private commitment would give executors what they need (`now < T`) without the birth date.
- **O-3 — `origin_id` is a public, permanent cross-name correlator.** Every `0x0c`-bound registration MUST publish `link.origin = origin_id` on `updates[0]` (`spec/SPEC-04-origin-and-guardianship.md:60`, `:200`), and `0x13` targets write it at activation (`:227`). Recovery or voluntary rebinding to an opaque name (`id/u-…`, `spec/SPEC-03-identity-and-custody.md:13`) is therefore trivially linkable to all previous names of the subject by any chain observer. SL-ARCH-012 mentions UTXO-graph observability but not this identifier; say it explicitly so nobody mistakes `0x13` for an unlinkability tool.
- **O-4 — A stray `link.origin` string permanently bricks a name.** Once any owner-authored update (or self-funded `FIRSTUPDATE`) carries a `link.origin`, the registration demands a verifying origin bundle forever ("removing … NEVER unbinds"; vector `d7-b12-stripped-link-origin-detected-in-history-refuse`). A registrar that pre-fills `link.origin` plus a wallet that round-trips the previous value on the owner's first update, a typo, or a test value therefore destroys the name with no recovery. The fix proposed for F-01 (bind only through a verifiable `0x0c` on a self-funded `FIRSTUPDATE`) removes this trap as well if history-based detection is keyed to `updates[0]` only.
- **O-5 — Verification cost is linear in a name's lifetime history, before authentication.** `resolve_name` walks every confirmed update on every call (several passes; 3.0 s CPU for 4096 updates in the reference, see `poc_name_history_cap_bricks_identity.out.txt`), and a Tier-1 adapter needs one `getrawtransaction` round-trip per update. Anyone can register a name, pad it with cheap updates and present grants from it. Related to F-08; a per-registration checkpoint (or walking only back to `recent_block` once a trusted prefix digest is journaled) fixes both.

---

## What held up (tested and refuted)

Reported so that nobody re-does it, and because it is the honest counterweight to the list above.

- **Constraint Algebra:** brute force over 345 predicates × 27 arguments found no child accepted as narrower that matches more than its parent; UTF-16 ordering of `in` arrays, bool/string and leading-zero cases are correct.
- **Delegation narrowing:** child quota above the row cap, dropped template quota / `where` key, changed window, wrong ordinal, second child on a row, child outliving the parent, depth 3, non-delegate signer, wrong child seal key, child after parent seal spend (incl. mempool eviction on the same journal) — all refused with the specified code.
- **No durable write before authentication:** attacker-triggerable refusals in the auth and invocation pipelines write nothing to the journal (no nonce burn, no closure, no reservation); replay after ADMIT is refused; an invocation signed outside the named recipient's `sets.auth` is refused.
- **Numeric limits:** prose, schema, registry and code agree at every boundary tried (1 MiB, depth 16, per-type `max_bytes`, 32/64/256/512, TTL 120/121, name value 520/521, proof depths 16/16/20/34); `Uint64Str` fuzzing found no mismatch.
- **Registry coherence:** all 90 refusal codes are used in prose and vice versa; signer roles and key roles agree both ways; none of the 17 internal hash tags equals a registered object `type`; the LF allow-list is exactly the four annotated paths; the `(transport, key_alg)` matrix matches the schema.
- **Policy binding:** every auth / owner-command / statement entry point derives the expected signing policy; the only exception is F-16.
- **Origin spine fail-closed behaviour:** withheld `capacity/1` / `end/1`, unconfirmed or unknown status-seal spends, withheld `0x0c` preimages and malformed recovery spends all fail closed as specified; `SLNK` frames in non-owner-authored updates are inert.
- **Site renderer:** 29 hostile Markdown payloads (script tags, `javascript:` / `data:` links, attribute break-outs, anchor and code-fence tricks) and a hostile `--version` come out inert; the Markdown renderer itself is sound.
- **Not examined in depth (covered by parallel narrow audits and deliberately not duplicated):** Namecoin consensus details, Tier-2 SPV / `CAuxPow`, `nc_rpc_adapter.py` RPC semantics, the cryptographic primitives, and the `0x14` log state machine beyond its interaction with `0x0b` and issuer identity.

---

## Executive verdict

**No. `v1.0.0-draft.16` is not ready to freeze toward `v1.0.0-rc1`.** There is one blocker, and it is in a headline property.

1. **The blocker (F-01)** breaks protocol-level ward non-autonomy against every verifier that has not been shown the origin bundle beforehand, with attacker-controlled preconditions, and makes two honest Tier-1 verifiers return different verdicts for the same chain. It exists because two "decided" rules (the registrar anti-taint guard and history-based origin detection) are reconciled by an index (`registered_bindings`) that cannot be derived from the ledger. The fix is small (self-funded `FIRSTUPDATE` for `0x0c`-bound registrations, delete the index) but it is a verdict-affecting ledger rule and must land before the freeze.
2. **The five HIGHs are fixable in one more draft** without new wire formats: bind hosted resources to `(name, registration)` (F-02, F-12), run the origin gate for recipients and guardians (F-03, F-04), compare authority pins on `(name, registration)` (F-05), and repair the mutation audit so that the percentage means what README says (F-06). The MEDIUM items that change verdicts (F-07 `h_c` bound, F-08 history bound, F-13/F-14 quota semantics, F-15 ordering, F-16 signer) also have to be decided before the freeze, because afterwards each of them is a consensus change among verifiers.

**Once these are resolved, three structural risks remain, and they are the honest answer to "is it then ready?":**

- **Security gates are applied per entry point by convention, not by construction.** The origin / ward / end / rebind gate was added to grant issuers, logins, owner commands, statements and set entries one by one — and three paths were missed (recipients, guardians, cold origin detection). The same is true of "authority is a `NamePin`, never a spelling" (mailbox targets, federation peers). Until the spec defines *one* normative `resolve_actor(pin) -> (registration, origin status, capacity)` primitive that every rule must go through, each new profile will reopen this class. This is the single most valuable simplification available to Core.
- **SPEC-04 is not simple and is not pinned by the suite.** The origin / recovery / rebind automaton is ~1700 lines of one function in the reference; this audit found three findings in it (F-01, F-04, F-05) in a few hours without exhausting it, and F-06 shows that boolean guards it depends on (`_is_owner_authored_update`, `_is_0x0e_guardian_csv_branch`, Witness Profile W) can be deleted without any vector noticing. I would not sign off on SPEC-04 on the strength of the current evidence; it needs a dedicated review after the F-01/F-03/F-04/F-05 changes, plus vectors for the 61 unpinned rejections.
- **Long-horizon custody is brittle.** An origin has to survive 18+ years on institutional keys that either cannot rotate (`name_recovery`) or whose rotation silently strands every subject (F-05); a name must never miss a ~250-day renewal (F-02) and has a finite update budget (F-08); one late `0x0b` can erase decades (F-07). None of these is a bug in isolation; together they mean that the first real deployment will lose identities to routine operations rather than to attackers. These lifetimes should be decided explicitly now — after `v1.0.0` they are frozen into every pin.

**On the evidence claims:** the `vectors` maturity label is deserved for the wire-pipeline limits, the constraint algebra and delegation narrowing, which held up under adversarial testing here (cryptographic primitives and ledger consensus were left to the parallel narrow audits). It is overstated for SPEC-04 and for the CI numbers: "100 % mutation coverage" (F-06), "9953 schema checks" (F-09), the "live regtest proof" (F-11, stale at this very commit) and "signed release tag" (F-10) do not mean what a reader takes them to mean. The planned blind Rust/Go `dual-impl` gate will fail on F-19 as written — better to fix the sixteen contradictions first than to let the Python quirks become the oracle.

**Recommended path:** `draft.17` with F-01…F-06 fixed and the verdict-affecting MEDIUMs decided → targeted re-review of SPEC-04 and of the new `resolve_actor` rule → blind dual implementation against a suite with a pinned floor → `rc1`.
