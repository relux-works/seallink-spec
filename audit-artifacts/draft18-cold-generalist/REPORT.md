# SealLink `v1.0.0-draft.18` — Cold-Start Pre-Freeze Audit: is it ready to freeze as `v1.0.0-rc1`?

**Verdict: NO-GO.** 2 BLOCKERs (7 confirmed manifestations), 7 HIGH, 18 MEDIUM, 21 LOW — every one reproduced by a runnable PoC on the audited commit.

| | |
| --- | --- |
| Audited commit | `main` @ `4522c4baa63ca309034258e32f49db1fb4e2ef15`, tree `7260dc8dedfaf51be26ec0f0271694d54d74f7ee` (both verified with `git rev-parse`) |
| Release tag | `v1.0.0-draft.18` = signed tag object `11407f2b0c5ae15f1bf7ad0969810b4b451431b0` → same commit; `git tag -v` against root `ALLOWED_SIGNERS`: *Good "git" signature … ED25519 SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs*; all 18 `v1.0.0-draft.*` tags verify |
| Branch / artifacts | `audit/draft18-cold-generalist-92317455` (the unsuffixed name was pushed to the remote by a different audit during this session, so a unique suffix was appended as the brief requires) · everything under `audit-artifacts/draft18-cold-generalist/` (no existing repository file modified) |
| Date | 2026-12-02 |

---

## 0. Method, independence and reproducibility

- **Cold start.** No earlier audit notes, other branches/worktrees, `.temp/` or `cleanroom-impl/` were read. Other draft.18 audit branches exist on the remote (`audit/draft18-cleanroom-go`, `audit/draft18-targeted-security`, `audit/draft18-cold-generalist-b02be819`); none was consulted.
- **Organisation.** The lead auditor covered release/CI/conformance tooling, SPEC-07 §3 federation, SPEC-03 §5–§6 and the cross-cutting checks. Six domain auditors covered ledger/Tier-2, identity/origin/guardianship, contracts/credentials/`0x14`, grants/journal/sessions/services, wire/crypto, and `SL-ARCH-010` cross-artifact consistency. Their notes and PoCs are in `work/<domain>/` (`findings.md` + `poc_*.py`).
- **Evidence bar.** Every finding below was **re-executed by the lead** from the repository root on the audited commit; each PoC exits 0 and prints `CONFIRMED: …`. Key citations were re-read; every unconfirmed hypothesis was dropped (§7). Most PoCs drive the real reference verifier through `tools/build_security_suite.py::execute_security_case` by mutating a shipped vector; textual contradictions are asserted mechanically by loading the real files.
- **Run everything:** `python3 audit-artifacts/draft18-cold-generalist/run_all_pocs.py` (logs → `logs/pocs/`, summary → `logs/pocs/SUMMARY.md`). Live check (needs nc28.0 binaries, ~21 min): `verify_regtest_live_action_census.py --bin-dir … --out-dir …`.

### 0.1 Baselines reproduced (what *does* hold)

| Claim | Result |
| --- | --- |
| `python3 tools/speclint.py --require-jsonschema` | PASS, 0 errors; 11 docs / 123 rules / 39 types / 90 codes (90/90 executed) / 15 schemas / 9 suites / 309 + 1879 checks / 12143 schema checks (`logs/baseline_speclint.log`) |
| 4-mode `--strict-semantic` mutation audit, all 3 targets | 3499/3499 killed, 0 exceptions, 0 survivors (`logs/mutation/shipped_4mode_strict_pristine.*`). Run from a pristine `git archive` export: in a working tree containing an unrelated untracked directory, `tools/mutation_audit.py:873` (`shutil.copytree(ROOT, …)`) crashes |
| `tools/build_bundle.py` determinism | two builds byte-identical, sha256 `4650ef1987c6efc1362dd91e29d99c67ae6d97d16d29998a803cf6c80b8f275a` |
| Vector provenance | `tools/gen_vectors.py` regenerates all 9 suites **byte-identical** to the committed files |
| Live two-node **nc28.0** 9-trace regtest (`run_traces_regtest.py`) re-run twice | PASS; **89/89 verdicts identical** to the frozen `observed-traces.json`; `final_tip_height` 1145; 239-sat P2A `dust` rejection and 240-sat acceptance, parent-alone `min relay fee not met`, both confirmed on the observer peer (`logs/live-regtest-rerun/`) |
| "19/19 `OP_RETURN` action bytes live" | **True**: an on-chain census of every block of the live run finds all 19 non-reserved action bytes confirmed (`logs/live-census/slnk-census.json`). Only the way the claim is produced is defective (L-1) |
| `conformance/traces-regtest/SHA256SUMS`, `--self-check`, `conformance/p2a-regtest/SHA256SUMS` | all OK; `p2a-regtest/` untouched |
| Counts | 1762 security cases (core 1338 / artifact-notarization 148 / webauthn-fido2 74 / bearer-sessions 70 / service-migration 68 / federated-screening 64), 1286 REFUSE, 90/90 matrix; no `core` case enables an optional module; no optional-module case omits its own module |

---

## 1. Executive summary

draft.18 is a large, carefully engineered body of work. The wire layer (restricted JCS, three hashes, domain tags, BIP-340/Ed25519/P-256/SSHSIG, sparse salted sets, constraint algebra), SLNK framing, Namecoin script compilation, Merkle batching, RFC 9162 and SMT-256 primitives, the journal hash chain, and the live nc28.0 evidence all independently re-derive.

It is **not freezable**, for three reasons that no amount of green CI currently reveals:

1. **Identity semantics on immutable chain history are contradictory (B-1).**
   - SPEC-02 §3.3, SPEC-03 `SL-IDEN-004`, SPEC-04 and the reference verifier define name-history authorship and custody continuity in four incompatible ways.
   - Ordinary operation can permanently brick a registration's grant issuance, a ward's status/roster spine, or an origin's binding:
     - an empty `OP_0` value;
     - a registrar-funded registration;
     - a seller's transfer;
     - one fee-sponsored `SIGHASH_ALL|ANYONECANPAY` renewal.
   - Conformant implementations disagree on which registration an origin is bound to.
2. **The `0x14` transparency-log guarantee does not hold against the party it polices (B-2).**
   - A log operator becomes immune to every fraud mode simply by not handing over for 16 385 checkpoints.
   - Separately, withholding one checkpoint payload lets it rewrite history and delete a revocation unprovably.
3. **The assurance machinery overstates what is pinned (H-2), and the release gate can be bypassed (H-1).**
   - Most "100 % mutation kill" credit (1926 of 3499 kills) surfaces first in private Python self-tests. Against the published vectors alone, 1312 of the 3499 mutants survive. A clean-room verifier can drop the SMT denial-key binding (admitting revoked items) and still pass 100 % of the vectors. Many normative boundaries, including the 520-byte name budget and the decided K = 432, are not pinned by any vector.
   - 101 security verdicts depend on harness behaviour that RUNNERS.md never defines.
   - Separately, the signed-tag release gate accepts a replayed tag object. Anyone able to push a tag can publish draft.18 as a final "v1.0.0".

### 1.1 Findings at a glance

| ID | Sev | Title | Source / PoC |
| --- | --- | --- | --- |
| **B-1** | **BLOCKER** | Name-history authorship & custody continuity is defined four incompatible ways → permanent bricking and binding split-brain (5 manifestations) | ledger L-01/L-02, origin F-04/F-05/F-09 |
| **B-2** | **BLOCKER** | `0x14` fraud provability expires with log length and is defeated by withholding one checkpoint (2 manifestations) | logs LOG-01/LOG-02 |
| H-1 | HIGH | Release/deploy signature gate accepts a replayed signed tag under any ref name | `poc_release_tag_replay.py` |
| H-2 | HIGH | Conformance suite does not pin what it claims: 1312/3499 mutants survive the published vectors; deletable security bindings; unpinned normative constants; 101 verdicts on undocumented harness behaviour | `poc_vectors_miss_security_bindings.py`, `poc_vector_unpinned_constants.py`, consistency C-H1/C-M1/C-M2 |
| H-3 | HIGH | `single_use`/nonce-protected invocation executes twice after the spec's own attended recovery | grants G-1 |
| H-4 | HIGH | Overlapping `0x0f` roster transitions are unordered → split-brain on the effective revision | origin F-01 |
| H-5 | HIGH | Lawful mempool fast-halt of a guardian is not durable; eviction reinstates the halted guardian | origin F-07 |
| H-6 | HIGH | Open time oracle (OQ-001) and birth-date disclosure gate already-emancipated adults for life | origin F-03 |
| H-7 | HIGH | Rotating `B_2`'s key between `0x13` maturity and activation permanently invalidates the origin | origin F-13 |
| M-1 … M-18 | MEDIUM | see §4 | |
| L-1 … L-21 | LOW | see §5 | |

---

## 2. BLOCKER findings

### B-1 — BLOCKER — Name-history authorship and custody continuity are defined four incompatible ways; outcomes on immutable history are permanent and diverge between conformant verifiers

**The conflicting normative rules**

- `spec/SPEC-02-ledger-and-names.md:50`: *"An empty Namecoin value pushed as `OP_0` … is treated as equivalent to the empty JSON object `{}`."*
- `SPEC-02:140` (`SL-LDGR-007` §3.3(2)): an earlier non-`SIGHASH_ALL` update leaves `writer_verified = false` *"**without** permanently bricking the registration: a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true`"*.
- `SPEC-02:141` §3.3(3): only *"`link.origin`, `0x13`, or `0x15`–`0x1f` frame attached to a transfer transaction … MUST NOT be attributed to the incoming owner (preventing a seller from poisoning a buyer's registration lineage …)"*.
- `SPEC-02:142` §3.3(4): a registrar-funded `NAME_FIRSTUPDATE` is not owner-authored and simply does not take effect.
- `SPEC-02:246` §5.2: malformed `SLNK` frames on an owner-authored update act forward-only as `CHAIN_FRAME_INVALID`. A transfer is `SIGHASH_ALL`-signed by the outgoing owner, so it counts as "owner-authored".
- `spec/SPEC-03-identity-and-custody.md:44` (`SL-IDEN-004`): *"Every historical update MUST parse cleanly under the exact Namecoin prefix grammar and 520-byte JCS rules … and MUST pass writer verification against the pinned `owner_policy`."*
- `spec/SPEC-04-origin-and-guardianship.md:43`: authorities are verified *"against continuous owner-authored history at that record's confirmed anchor height"*. "Continuous" is never defined.
- The reference implements yet another variant, with several unwritten "custody chain" rules:
  - `tools/seallink_verifier.py:2775-2782` strictly parses every update in `resolve_role_policy`, while `resolve_name:2621-2639` skips non-owner-authored values;
  - `:3100-3107` `require_custody_chain`;
  - `:5297-5318` `_check_0x10_at_h`;
  - `:4540-4542`, `:4595-4599` for `0x13`.
  The vector `d17-mut-issuer-role-custody-chain-bad-sighash-refuse` pins the reference while citing `SL-LDGR-007`, which is the rule that promises recovery.

**Confirmed manifestations (all reproduced by the lead)**

| # | Trigger (ordinary or third-party) | Reference result | Prose-literal SPEC-02 result | PoC |
| --- | --- | --- | --- | --- |
| a | Owner's first value is `OP_0`; or registrar-funded FIRSTUPDATE carries non-JSON / schema-invalid value; history before `recent_block` | **every** later grant of the registration `REFUSE NAME_VALUE_INVALID`, forever (Tier-2 accepts `OP_0`: Tier-1/Tier-2 split) | ADMIT | `work/ledger/poc_name_value_history_poison.py` |
| b | Seller puts a reserved `0x06` frame, an out-of-range `0x0b`, a non-minimal push or non-UTF-8 value on the **transfer** tx | buyer's name `CHAIN_FRAME_INVALID` / `NAME_HISTORY_UNAVAILABLE` on every evaluation, forever, at both tiers | carve-out intends inertness; §5.2 literally refuses | `work/ledger/poc_transfer_frame_poison.py` |
| c | Certifying registry makes one `SIGHASH_ALL\|ANYONECANPAY` renewal, then a clean one | every later `capacity/1`, `0x0f`, `0x0d`, `end/1` it signs for **any** ward refused; spines already spent → ward permanently `ORIGIN_STATUS_INCOMPLETE` | writer verification restored → ADMIT | `work/origin/poc_issuer_custody_brick.py` |
| d | One fee-sponsored renewal of `B_1` (before) or `B_2` (after) a valid `0x13` rebind | `ORIGIN_BINDING_INVALID` forever; under `name_recovery.mode = "none"` the certified identity is lost. In the `B_1` case the chain promotes the rebind while the off-chain check rejects it | ADMIT | `work/origin/poc_b2_custody_brick.py`, `work/origin/poc_b1_custody_rebind_burn.py` |
| e | Owner made one non-`SIGHASH_ALL` self-update years before, then vetoes a `0x0c` with an owner-authored `0x10` | veto silently ignored, `0x0c` candidate **promoted** | veto honoured, `B_k` restored (and, read literally, a hijacker's veto after a `SIGHASH_NONE` transfer would also be honoured) | `work/origin/poc_0x10_custody_chain.py` |

Excerpt (a):

```
control (unmodified)                                  -> ('ADMIT', None)
A owner-authored OP_0 value at h=748000 (SPEC-02 '{}') -> ('REFUSE', 'NAME_VALUE_INVALID')
B registrar-funded FU, non-JSON value at h=748000    -> ('REFUSE', 'NAME_VALUE_INVALID')
resolve_name(id/alice) on lineage B                  -> OK | value_obj has link.grant: True
resolve_role_policy(..., recent_block_height=749990) -> NAME_VALUE_INVALID
```

Excerpt (e):

```
B: owner made one SIGHASH_SINGLE|ACP self-update at 749100, clean self-update 749200, owner 0x10 at 749650
   verify_origin_and_status -> err=None active=id/poc-b2 events=['promoted']
```

**Why BLOCKER.** These verdicts are computed from immutable chain history: a registration, ward spine or origin bricked today stays bricked. The triggers are ordinary operation (an empty value, a sponsored fee, a registrar-funded registration) or a third party (registrar, seller, outgoing guardian building the transfer PSBT). Implementations following SPEC-02, SPEC-03 or the reference reach different admit/refuse decisions, including on which registration an origin is bound to. Any post-freeze fix changes verdicts for histories already on chain.

**Minimal fix.** Define authorship and custody continuity **once**, in SPEC-02 §3.3, and make SPEC-03 `SL-IDEN-004`, SPEC-04 (all authorities, `0x10`, `0x13`) and both tiers reference it:

1. Values and frames on non-owner-authored or transfer (`new_spk != prev_spk`) updates are inert for the incoming owner, including malformed frames and non-canonical value pushes. They never refuse; only a closed list of well-formed frames keeps effect.
2. `OP_0` parses as `{}` everywhere.
3. A same-policy non-`SIGHASH_ALL` update suspends writer verification only until the next clean self-update.
4. Custody breaks only at a non-owner-authored change of `owner_policy`.
5. Any check that can make a promoted `0x13` inadmissible must be part of the on-chain inertness filter.

Replace the reference's ad-hoc checks with one function, and add positive vectors for every row above.

---

### B-2 — BLOCKER — `0x14` fraud provability expires with log length and is defeated by withholding a single checkpoint

**(a) Fraud-proof immunity by longevity (logs LOG-01).**

- `spec/SPEC-05-contracts-and-credentials.md:187`: every checkpoint in a fraud proof *"MUST trace its single-use-seal chain back to `genesis_seal_outpoint`"*, under `max_total_0x14_steps = 16384` (`:160`).
- Handover is only *"Operators SHOULD execute a handover at least every `<= 4096` checkpoints"* (`:160`).
- The documented escape for long lineages, *"cold verifiers on long-lived logs pin a recent epoch `expected_log_id`"* (`:150`; `decisions/ADR-035…md:37`), is a pure membership test in the reference (`tools/seallink_verifier.py:8028`). Normatively it cannot shorten the walk anyway: for `seq ≥ 2` handover logs the predecessor's terminal `denials_root` is needed to recompute `log_id`.

A dishonest operator simply never hands over. From `seq = 16386` every Mode 2/3/4 proof refuses `CHAIN_FRAME_INVALID` with zero closures, including on stateful verifiers. That is about 114 days at one checkpoint per block, and nothing in SPEC-05 forbids several chained checkpoints per block. The operator can then batch a public revocation while omitting it from `denials_root`, and stateful verifiers keep admitting the revoked item forever. An honest lineage that obeys the SHOULD also becomes permanently unverifiable for every fresh cold verifier after about 16 384 cumulative checkpoints. Raising the budget to 20 000 makes the identical fraud object ADMIT, so the cap is the sole cause.

```
[1] control K=4 revocation_omission fraud -> ADMIT None LOG_COMPROMISED
[3] revocation_omission fraud on K=16386 log ... submitted to the stateful verifier holding log-head seq=16386 -> REFUSE CHAIN_FRAME_INVALID; new closures=0
[3b] stateful verifier after failed fraud submission still admits act A -> ADMIT None
[4] same fraud object with max_total_0x14_steps=20000 -> ADMIT None (fraud is real; only the budget blocks it)
[5] cold verifier, expected_log_id pinned to this very log_id -> REFUSE CHAIN_FRAME_INVALID
```

PoCs: `work/logs/poc_log_longevity_fraud_immunity.py` (≈35 s, builds a real 16 386-checkpoint chain), `work/logs/poc_log_lineage_cold_lockout.py`.

**(b) History rewrite by withholding one payload (logs LOG-02).**

- Modes 2/3 accept ancestry only via `checkpoints_proof`. It is required by `schemas/log.schema.json:463-466` and `SPEC-05:188,192`; the on-chain seal chain that *does* prove descent is not admissible evidence.
- Mode 4 needs the payload of the spent predecessor (`:194`).
- Stateful verifiers check `ex_head` inclusion in the new root only *"if `ex_head.block_hash` was genuinely orphaned in a reorg"* (`:177-179`). Reference: `:8181`, `:8216`.

The attack: the operator anchors cp3 but never publishes its payload, then publishes cp4 with a rewritten `checkpoints_root` that deletes the revocation made in cp2. No mode can prove it, and a stateful verifier jumps from seq 2 to seq 4 and re-admits the item.

```
[1] stateful verifier, head cp2 (X revoked) -> REFUSE LOG_ENTRY_REVOKED; journal max_seq=2
[2] same stateful verifier, head cp4 (jump 2->4 over withheld cp3, X deleted, history rewritten) -> ADMIT None; closures=0
[4a] Mode 3 ... -> REFUSE CHAIN_FRAME_INVALID   [4b] Mode 2 ... -> REFUSE CHAIN_FRAME_INVALID
[5] control: identical deletion but prover HAS cp3's payload -> Mode 3 ADMIT None LOG_COMPROMISED
```

PoC: `work/logs/poc_withheld_checkpoint_history_rewrite.py`.

**Why BLOCKER.** Non-equivocation, with operator misbehaviour publicly provable and leading to `LOG_COMPROMISED`, is the defining security property of the `0x14` design. It covers `cred`, `notary` and `release` logs, and `cred` is Core. Both attacks are cheap and are run by the very party the fraud modes exist to police. Closing them changes normative verification rules and the `LogFraudProof` ancestry evidence (wire), which cannot be done compatibly after freeze.

**Minimal fix.**

1. Make the handover cadence a MUST with a verifier-enforced ceiling, e.g. refuse `seq > 4096` with `CHAIN_FRAME_INVALID`.
2. On **any** `seq > ex_head.max_seq + 1`, require an RFC 9162 inclusion proof of `C(ex_head)` in the new `checkpoints_root`; this generalises the existing reorg-jump rule.
3. Admit seal-chain authentication (`cp_b`'s walk passing through `(cp_a_txid, 1)`) as ancestry evidence in Modes 2/3.
4. Let fraud proofs and cold verification anchor at a verifier-trusted epoch tuple `(expected_log_id, predecessor_terminal_denials_root, genesis_seal_outpoint)`, budgeted per epoch rather than per lineage.

Add long-log and withheld-checkpoint vectors.

---

## 3. HIGH findings

### H-1 — Release/deploy signature gate accepts a replayed signed tag under any ref name (a non-signer can publish "v1.0.0")

- **Where:** `.github/workflows/release.yml:35-36`:

  ```
  git -c gpg.ssh.allowedSignersFile=… tag -v -- "${TAG}"
  TAG_COMMIT=$(git rev-parse --verify "refs/tags/${TAG}^{commit}")
  ```

  The same pattern is in `.github/workflows/deploy-site.yml:70,76` and `tools/build_site.py:709-719`. The prerelease flag comes from the ref name alone (`release.yml:125-133`).
- **Defect:** `git tag -v` authenticates the tag *object*; nothing compares the `tag <name>` header inside the signed object with the ref being released.
- **Counterexample:** a principal with tag-push rights but without the signing key runs `git update-ref refs/tags/v1.0.0 11407f2b…` (the signed draft.18 tag object) and pushes it. Then:
  - `release.yml` fires;
  - `tag -v` reports a good signature;
  - lint and the 11-job mutation matrix pass, since this is draft.18 code;
  - `publish` creates a **non-prerelease GitHub Release "v1.0.0"**;
  - `deploy_site` publishes `/releases/v1.0.0/` on seallink.org.

  That squats the final version name, exactly what the gate claims to prevent (*"Fail-closed SSH signature verification … (D17-H26 / D18-B13)"*, `deploy-site.yml:75`).
- **Aggravating configuration** (GitHub API, 2026-12-02): `branches/main` → `protected: false`; `rulesets` → `[]`; `rules/branches/main` → `[]`. The gate's trust root `origin/main:ALLOWED_SIGNERS`, and the "trusted" `build_site.py` taken from main (`deploy-site.yml:8-12,47-51`), live on a branch any pusher can rewrite. README:9 calls the release asset "signed"; only the tag is signed, so asset authenticity reduces to this gate.
- **PoC:** `poc_release_tag_replay.py`. It uses a throw-away local clone, the real signed tag and the real `ALLOWED_SIGNERS`, and touches no remote.

  ```
  ref being verified     : refs/tags/v1.0.0
  name inside signed obj : v1.0.0-draft.18
  `git tag -v -- v1.0.0` exit code : 0
  release.yml prerelease flag for 'v1.0.0': false
  CONFIRMED: release gate accepts refs/tags/v1.0.0 backed by the signed 'v1.0.0-draft.18' tag object; …
  ```

- **Fix (before any rc1 tag is pushed):**
  - After `tag -v`, require `[ "$(git cat-file tag "refs/tags/$TAG" | sed -n 's/^tag //p')" = "$TAG" ]` in both workflows and in `_discover_archive_tags`.
  - Add a tag ruleset restricting `v*` creation to maintainers.
  - Protect `main` with required review and signed commits.

### H-2 — The conformance suite does not pin the behaviour it claims to; "100 % mutation kill" is earned mostly by private self-tests

The project's rc1 gate (`OPEN-QUESTIONS.md:21`, `decisions/ADR-037…md:29`) rests on the vectors being sufficient for a blind clean-room implementation. The repository also claims *"100% prose↔schema↔registry↔code↔vector parity"* (README.md:5). Neither holds.

**(a) Mutation credit comes from private self-tests.**
- The oracle of `tools/mutation_audit.py` runs each reference file's private `self_test()` **first**: `sv.self_test()` at `:770-771`, `sl.self_test()` at `:806`, and `nca.self_test()` as the *only* adapter oracle at `:754-755`.
- Classifying the 3499 kills of the shipped run by the first failing check, **1926 surface as an `AssertionError` before any published verdict is compared**. Because the self-tests run first, these come from the self-tests (or occasionally from an `assert` reached on a vector):
  - adapter: 108/108, its own self-test being the only oracle;
  - `seallink_ref.py`: 948/1008;
  - `seallink_verifier.py`: 870/2383. Its `self_test()` docstring calls itself *"15 Wave-2/4 regression suites: D18-DEC-2..7 + D18-B06..B12 + D18-H01..H09 + D18-M02..M14"*.
- Those 1926 mutants were re-run with an oracle made only of the published artifacts: `speclint.verify_all_vectors` + `speclint.verify_jsonschema`, i.e. what a clean-room implementation is judged by. **1312 survive** (`logs/mutation/vectors_only.json`, driver `vecmut_driver.py`, 96 min on 10 workers).

  | Target | Survivors under published artifacts | Kill rate vs. shipped claim of 100 % |
  | --- | --- | --- |
  | adapter | 108 / 108 | **0 %** |
  | `seallink_ref.py` | 751 / 1008 | **25.5 %** |
  | `seallink_verifier.py` | 453 / 2383 | **81.0 %** |
  | all three | 1312 / 3499 | **62.5 %** (61.0 % if the 54 mutants that crash on a vector are not counted as kills, as `--strict-semantic` does) |

- Line coverage of the same oracle (`logs/mutation/vec_coverage.json`) splits the survivors in two:
  - **469** (verifier 239, ref 230) mutate lines the vectors *do execute*. The vectors run the code but do not pin its result. Examples:
    - the guardian slot walk `trace_slot` (29);
    - `_validate_voluntary_rebind_tx` (11);
    - `verify_migration` (9);
    - `_verify_log_tracked_item` (9);
    - auth challenge/upgrade, emancipation handover, predecessor-chain authentication, SMT denial;
    - FIDO2 CBOR parsing (18), BIP-66 DER parsing (13), the Tier-2 SegWit proof (12), AuxPoW (7).
  - **735** sit on lines no published vector executes at all. Some of these are vector-generation helpers in `seallink_ref.py`.
- **Concrete consequence** (`poc_vectors_miss_security_bindings.py`, ≈1 min, with a killed control): each of the following binding checks can be *deleted* from the reference verifier and every published vector still passes.

  ```
  [unit] revoked item X, absence proof for unrelated Y (proof verifies on its own: True)
  [unit] reference verifier            -> 'CHAIN_FRAME_INVALID'  (refused)
  [unit] key binding deleted           -> None  (None = treated as NOT revoked -> false admit)
  [KILLED  ] tools/seallink_verifier.py:1545 delete `recency_k: int = 432,`  (control …)
  [SURVIVED] tools/seallink_verifier.py:7743 delete `or smt_proof.get("key_str") != denial_key`  (SMT denial proof bound to the item's denial key)
  [SURVIVED] tools/seallink_verifier.py:4507 delete `or cand["origin_id"] != origin_id`  (0x13 rebind candidate bound to this origin_id)
  [SURVIVED] tools/seallink_verifier.py:7531 delete `or pt_p["role"] != role`  (0x14 predecessor log bound to the same role)
  [SURVIVED] tools/seallink_verifier.py:7535 delete `or not _same_actor_reg(pt_p["issuer"], issuer_pin)`  (0x14 predecessor log bound to the same issuer)
  [SURVIVED] tools/seallink_verifier.py:6226 delete `or not self._tx_satisfies_witness_w(u_tx, chain)`  (guardian-slot spend satisfies Witness Profile W)
  ```

  A clean-room implementation that omits the SMT key binding is "100 % conformant" and admits a revoked credential, act or release when shown an absence proof for any other key.

**(b) Normative numeric boundaries are not pinned.**
- Nudging single constants by ±1 and running the vectors-only oracle, **34 of 65 boundary mutants survive** (`logs/constant-probe/`); 32 if two encoder-side JCS depth checks, redundant with the tested parse-time check, are excluded.
- Some survivors are provisional constants: LAG, S, the risk-class cutoffs and the 144-block minimum delay (OQ-010/011/013/015). Others are fixed by normative text: K = 432 is `decided` (OQ-012), and the 520-byte budget, MTP(11), 257 hops, 72 h and depth 16 are stated outright.
- Self-contained PoC `poc_vector_unpinned_constants.py`, with a live control mutant that is killed:

  ```
  [KILLED  ] tools/seallink_verifier.py:1545 432->431  (K = 432 (decided, OQ-012): lower side)  [control]
  [SURVIVED] tools/seallink_verifier.py:1545 432->433  (K = 432 (decided, OQ-012): upper side)
  [SURVIVED] tools/seallink_verifier.py:9679 11->10  (Tier-2 header MTP(11) window -> MTP(10))
  [SURVIVED] tools/seallink_verifier.py:9679 11->12  (Tier-2 header MTP(11) window -> MTP(12))
  [SURVIVED] tools/seallink_verifier.py:6898 259200->259201  (assent max lifetime 72 h (259200 s) upper side)
  [SURVIVED] tools/seallink_verifier.py:4503 144->143  (name_recovery minimum delay 144 blocks)
  [SURVIVED] tools/seallink_verifier.py:5513 144->143  (0x13 voluntary-rebind minimum delay 144 blocks)
  [SURVIVED] tools/seallink_verifier.py:2641 520->521  (520-byte name-value budget (SL-IDEN-002) in resolve_name)
  [SURVIVED] tools/seallink_verifier.py:4899 257->258  (max_spend_hops = 257 walk bound (status spine))
  ```

- The 520-byte budget survives ±1 at **all five** verifier sites, and nothing in `seallink_ref.py` enforces it.
- The 257-hop bound survives at every spine. The FIDO2 `clientDataJSON` depth 16 (`seallink_ref.py:1588`) survives both ways.
- The full survivor list is in `logs/constant-probe/const_probe*.json`. It also includes LAG→2, S→601, and the second rebracket risk-class sites.

**(c) Verdicts depend on harness behaviour no normative document defines** (consistency C-H1/C-M1/C-M2).
- **78 verdicts** depend on `JournalSeed` snapshot maps (`closures`, `auth_nonces`, `sessions`, `log_heads`, …). These are typed `{"type":"object"}` in `schemas/runner-contract.schema.json`, which calls itself a *"Closed declarative harness seed ABI"* (`:195`). Their format exists only in `seallink_verifier.py:838 from_dict`; for example, a missing `cause` silently becomes `SEAL_SPENT`.
- `is_head` defaults to true in the harness (`build_security_suite.py:581`). All 85 `log_checkpoint` cases omit it, and with `false` **13 verdicts flip, 11 of them REFUSE→ADMIT**.
- `journal_cas_fence` is documented as declarative (`RUNNERS.md:204`) but hard-coded (`build_security_suite.py:1269`).
- Undocumented inputs decide 5 more verdicts: `init_verifier.binding_profile`, `statement.expected_rp_id` and `issuer_role.require_custody_chain`; the last one is exactly what decides B-1(c).
- PoCs: `work/consistency/poc_runner_opaque_seeds.py`, `poc_is_head_default.py`, `poc_runner_hidden_behaviour.py`.

**Why HIGH.** A clean-room implementation can pass 100 % of the vectors while omitting security bindings. One example: the SMT denial-key binding, whose absence is a false admit of revoked items. It can also differ on the 520-byte budget, the decided K, the Tier-2 MTP rule and the draft.18 decisions that are tested only in Python, and it cannot reproduce 101 published verdicts from RUNNERS.md. The suite's green status therefore does not evidence the interoperability that the freeze and the project's own dual-impl gate require. The domain findings above and in §4 are concrete instances of what slipped through. It is HIGH rather than BLOCKER only because vectors can be added after rc1 without changing normative semantics. Certification against rc1 vectors would still be unsound until they are.

**Fix.**
- Make the published-artifact oracle the mutation oracle. Self-tests may stay, but must not count as kills; report vector line coverage alongside kill rate.
- Require 0 survivors under it, adding vectors for every survivor, with both sides of every decided numeric boundary.
- Type `JournalSeed` as a list of normative `JournalEntry` objects.
- Put every harness default in the RUNNERS.md §2 table and make the executor reject undocumented inputs.

### H-3 — A `single_use` (or any nonce-protected) invocation executes twice after the spec's own attended recovery (grants G-1)

- **Where:**
  - `exp − iat` is unbounded: bare `Uint53`, `schemas/invocation.schema.json:43-44`; `SPEC-06:60` only requires `iat <= now < exp`.
  - `SPEC-06:209` ("Attended recovery (start anew)") waits only for a block with `header_time > fenced_at + 7200s`.
  - `SPEC-06:83` says replay *"MUST NOT … allow a second execution"*.
- **Counterexample:** the reference executes a 30-day invocation (with its `0x11` `use_txid`) on journal J1, replaying it from cache there. After attended recovery to J2 it admits the same invocation again: a new `reservation{single_use:true}` and a second settlement, with quota balances reset.
- **PoC:** `work/grants/poc_recovery_replay_double_exec.py`.
- **Fix (pre-freeze, it changes which wire objects are valid):** a normative maximum invocation lifetime checked at Step 2a, with the recovery wait ≥ TTL + S. Alternatively, after recovery refuse any invocation with `iat` before the boundary block, and treat any `single_use` grant whose `0x11` confirmed before `fenced_at` as consumed.

### H-4 — Overlapping `0x0f` roster transitions are unordered → split-brain on the effective revision (origin F-01)

- **Where:** `SPEC-04:157` (`roster_eff_h = h_roster + effective_delay_blocks`; *"trace all spends occurring after `roster_eff_h` strictly inside Revision `R + 1`"*) and `:156`. Nothing forbids or orders a `0x0f` that spends the roster seal of a transition that is not yet effective.
- **Reference:** `seallink_verifier.py:6576` (`if eval_h < roster_eff_h: break`) silently uses `max(eff)`, and `:6696` refuses approvals whose `revision` differs.
- **Counterexample:** R1→R2 at 749100 with delay 900 (eff 750000), then R2→R3 at 749200 with delay 144 (eff 749344). For heights 749344…749999 the reference treats revision 1 as effective, while the prose formula gives revision 3. Ward approvals bound to either revision are admitted by one verifier and refused (`GUARDIAN_QUORUM_UNMET`) by the other. Whichever side is wrong admits approvals from a roster the other considers superseded. No vector contains two transitions.
- **PoC:** `work/origin/poc_overlapping_roster.py`.
- **Fix:** state the rule (codify `max(eff)` with the slot-trace window, or forbid spending a not-yet-effective roster seal with `ORIGIN_STATUS_INCOMPLETE`) and add multi-revision vectors.

### H-5 — A lawful mempool fast-halt of a guardian is not durable; eviction reinstates the halted guardian (origin F-07)

- **Where:**
  - `SPEC-04:127`: *"First observation in mempool permanently terminates that guardian's authority"*.
  - `SPEC-02:277`: *"Reorgs or mempool eviction MUST NOT reopen a closed seal"*.
  - SL-ARCH-003: *"Fast to Halt … with durable local closure"*.
- **Reference:** `seallink_verifier.py:6478-6490` (D18-B07) maps a shallow active→vacant halt to `halt_pending` and writes **no** closure. Once the halt tx leaves the mempool, the slot is `active` again. A junk-script spend *does* close (`:6491-6502`), so precisely the lawful emergency halt is the non-durable one.
- `halt_pending` exists in no spec, schema, registry or RUNNERS.md, yet vector `d18-b07-guardian-shallow-active-to-vacant-halt-pending` asserts it. The normative suite therefore mandates the violation.
- **PoC:** `work/origin/poc_mempool_halt_not_durable.py`:

  ```
  [ref] lawful fast halt to both_of_2(disposer, arbiter): in mempool -> (None, 'halt_pending'); durable closure written=False; after eviction -> (None, 'active')
  ```

- **Fix:** make the closure guardian-scoped (`(origin_id, slot, guardian_id)` terminated, durable), while the slot walk may still advance through a *confirmed* clean active→vacant spend. Add the chosen state to the §3.4 table and add an eviction vector.

### H-6 — The open time oracle (OQ-001) and birth-date disclosure gate already-emancipated adults for life (origin F-03)

- **Where:** the prose scopes both checks to guardian admission and wards.
  - `SPEC-04:40`: *"before admitting any guardian action"*.
  - `:170-171`: *"… MUST hold for guardian admission"*, *"when evaluating a ward"*.
  - `SPEC-02:62`.
  - The oracle itself is `open` (OQ-001), and SPEC-00 §5.1 says to fail closed on unprofiled open constructs.
- **Reference:** `seallink_verifier.py:5004-5043` runs the disclosure check and the `credible_utc_interval`/MTP check unconditionally for every origin carrying `majority_commitment` (mandatory for person wards), before the emancipation automaton. `_verify_rebound_pin` makes this reach every entrypoint.
- **Counterexample:** a person emancipated early via `capacity/1` is refused:
  - `GUARDIAN_TIME_BOUNDARY` when no oracle interval is supplied, or when the interval straddles T;
  - `ORIGIN_STATUS_INCOMPLETE` if they decline to reveal `majority_unix`, i.e. their birth timestamp.

  This holds for life, on every relying party, contrary to `SL-ARCH-012` selective disclosure. A prose-literal verifier admits.
- **PoC:** `work/origin/poc_adult_time_oracle.py`.
- **Fix:** skip the live interval/MTP test once State 4 is reached. Either state that the `majority_unix` opening is mandatory for life (with the reason), or define the conservative evaluation without it.

### H-7 — Rotating `B_2`'s key between `0x13` maturity and activation permanently invalidates the origin (origin F-13)

- **Where:** `SPEC-04:226` requires `B_2.owner_policy` invariant only over *"`[h_offer, h_13 + D]`"*. `:244` activates on *"a confirmed owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + D`"*.
- **Reference:** `seallink_verifier.py:4597-4599` and `:4632-4638` require the *original* policy on every update until activation.
- **Counterexample:** the `B_2` owner suspects key exposure, rotates at 749750 (after maturity at 749744), then activates at 749760. The reference returns `ORIGIN_BINDING_INVALID` permanently in both recovery modes, so under `mode = "none"` the identity is lost. The prose admits it, and the same rotation *after* activation is accepted.
- **PoC:** `work/origin/poc_b2_rotation_before_activation.py`.
- **Fix:** either extend the invariant normatively to `[h_offer, h_act]` and warn wallets, or accept activation by an owner-authored descendant policy. Add a vector.

---

## 4. MEDIUM findings

All of these need a normative decision before freeze: each either changes verdicts or wire semantics, or is a prose↔vector/reference contradiction that `SL-ARCH-010` declares a release defect.

| ID | Finding | Key evidence | PoC |
| --- | --- | --- | --- |
| M-1 | **Federated PII approval binds to an undefined hash.**<br>`approve-pii-disclosure.arguments.fields_sha256` is the only thing binding *which* PII leaves the vault, and it has no preimage definition anywhere. The verifier just compares it with caller-supplied `peer_ctx.fields_sha256`. All 8 distinct vector values are hashes of arbitrary builder labels, so approver device and vault executor have nothing to agree on. | `SPEC-07:59`; `schemas/invocation.schema.json:401`; `seallink_verifier.py:14085,14125` | `poc_fed_fields_sha256_undefined.py` |
| M-2 | **Journal commitments are not reproducible from normative text alone** (the formula itself is clean).<br>• trace-01's first published write is pos 4; pos 1–3 are unpublished `manifest-head` entries whose `anchoring_txid` is never defined.<br>• SPEC-03:147's skip rule includes `anchoring_txid`, which the reference ignores (`:3454-3460`).<br>• SPEC-06:179's `scope = "session-open"` nonce entry is never written by the reference.<br>• No session vector pins journal bytes. | SPEC-03:147-150, SPEC-06:179 | `work/grants/poc_journal_anchoring_txid.py`, `poc_session_nonce_persistence.py` |
| M-3 | **`revocation.construction = "L"` is wire-valid but undefined.**<br>The reference always refuses it (`CHAIN_TX_CONSTRUCTION`, `:12845`) and there are no vectors. | `grant.schema.json:177,188`, SPEC-06:45 | `work/grants/poc_construction_L_undefined.py` |
| M-4 | **Refusal precedence differs between prose, RUNNERS.md and reference on multi-defect inputs** (CONFORMANCE §2.1 demands the exact first code):<br>• (a) wrong network + expired window / wrong executor → `CHAIN_MISMATCH` vs `INVOKE_TIME_INVALID` / `GRANT_EXECUTOR_MISMATCH` (SPEC-06:131-134, RUNNERS:119)<br>• (b) `proof_path=[child, absent]` → `WIRE_MEMBER` vs `GRANT_NOT_DELEGABLE`<br>• (c) session open, replayed nonce + expired → `SESSION_INVALID` vs `INVOKE_REPLAY`<br>• (d) migration activate pin vs stale tip → `CHAIN_TIP_STALE` vs "FIRST" `GRANT_EXECUTOR_MISMATCH` (SPEC-07:39)<br>• (e) auth-challenge: RUNNERS.md:120 orders expiry before nonce and codes replay `INVOKE_REPLAY`; SPEC-03, registry, vectors and reference use record-first `AUTH_CHALLENGE_INVALID`<br>• (f) owner-command: vector `d13-h6-owner-command-missing-owner-manifest-refuse` requires target-before-journal, contrary to the order SPEC-03:190 lists, so a prose-order implementation fails it | | `work/grants/poc_admission_order.py`, `work/consistency/poc_auth_order_runners_vs_spec.py`, `poc_owner_command_precedence.py` |
| M-5 | **Depth-1 R8.5 for a delegating root used directly is fixed only by a vector**<br>(`d17-mut-admit-depth1-delegate-pool-exceeds-root-cap-refuse`, citing undeclared `SL-AUTH-006`). `root_cap(q)` is undefined, and the reference uses MAX for R8.5 (`seallink_ref.py:2960`) but per-capability max for the direct ceiling (`seallink_verifier.py:11222`). | SPEC-06:69,157 | `work/grants/poc_r85_direct_root_and_root_cap.py` |
| M-6 | **A bearer session outlives revocation of a named recipient's `sets.auth` key.**<br>The per-use recheck list has no recipient check and `session-state` has no field for one, so uses are admitted and debited for up to 3600 s after the auth seal is spent. This contradicts SL-ARCH-003 and is not disclosed in SPEC-06:189. | SPEC-06:183-189 | `work/grants/poc_session_survives_auth_seal_spend.py` |
| M-7 | **FIDO2 semantics contradict across documents.**<br>• Origin ports: SPEC-01:88 is host-only with ports allowed, while the reference (`seallink_verifier.py:4040,10498,10557,10855,10993,12506`; `seallink_ref.py:1528`) and vector `d18-h01-fido2-port-mismatch-refuse` match (host, 443/80).<br>• rp_id binding: SPEC-01:74 requires the `service_id` hostname (`WIRE_SIGNATURE`), while SPEC-03:178, the reference and 4 vectors allow exact host *or* registrable suffix (`AUTH_CHALLENGE_INVALID`). "Registrable" is undefined without a PSL; `co.uk` is accepted for `shop.example.co.uk`. | | `work/wire/poc_fido2_origin_port.py`, `poc_fido2_rpid_binding.py` |
| M-8 | **ChainView ABI makes an update's `confirmed_height`/`block_hash` optional** (`chainview.schema.json:95`), while SPEC-02:68 requires them. The reference silently drops such updates from every history walk, ignoring a critical `0x15` frame (ADMIT instead of `ORIGIN_STATUS_INCOMPLETE`, fail-open). | | `work/ledger/poc_chainview_update_missing_height.py` |
| M-9 | **Hard lifetime of 4096 updates per name.**<br>The 4097th ordinary owner-signed update (renewal or manifest head) makes the registration `NAME_HISTORY_UNAVAILABLE` forever, with no resume or compaction path (logs have one). That is about 171 days at one manifest change per hour. The bound is a per-deployment constructor knob (`seallink_verifier.py:2528`), not the profile value, so two operators split. The lifetime consequence is stated nowhere (SPEC-02:38, ADR-035:32). | | `work/ledger/poc_name_history_lifetime_cap.py` |
| M-10 | **Freshness risk class for non-grant verification is never specified** (the prose default is Class 1). The reference uses Class 2 for credential/auth/ticket/verdict and Class 1 for notary/release/assent/statement. At tip age 4000 s that splits ADMIT vs `CHAIN_TIP_STALE`, and no vector pins it. | SPEC-02 §4 | `work/ledger/poc_risk_class_unspecified.py` |
| M-11 | **Emancipation (State 4) is not sticky in the reference.**<br>A later owner-authored rotation into a policy containing a childhood key drops the adult back to `GUARDIAN_TRANSFER_PENDING`; `0x13`-rebound adults skip the check. The prose says autonomy is sticky. | SPEC-04:188; `seallink_verifier.py:4234,6081-6097` | `work/origin/poc_emancipation_not_sticky.py` |
| M-12 | **A bad declared `vacant_utxo` is an origin-level refusal in prose but only a slot burn in the reference.**<br>The ward keeps being admitted (bounded: required quorum is not lowered). | SPEC-04:38; `seallink_verifier.py:6221-6229` | `work/origin/poc_vacant_utxo_origin_level.py` |
| M-13 | **No rotation path exists for `name_recovery` (`0x0c` spine) or `status_seal` institutional keys.**<br>Rotating the recovery spine burns recovery, and the custody guidance SPEC-04 points to (GUIDE-01 §1) does not exist. Adding rotation later is new semantics. | SPEC-04:43,158,202 | `work/origin/poc_no_seal_key_rotation.py` |
| M-14 | **Guardian/roster signer when `capacity_authority ≠ issuer` has three readings**<br>(either / capacity_authority-replaces-issuer / issuer-only). The reference accepts either (`:4866`), and no ADMIT vector pins it. | SPEC-04:44-46 | `work/origin/poc_guardian_issuer_ambiguity.py` |
| M-15 | **Gatekeeper provisional gossip accepts superseded revocations.**<br>It has no `state_seq` or freshness check, so replaying a stale `seallink-log-revocation/1` permanently vetoes a target the notary has reinstated (`allow_reinstatement=true`). The only escape is rotating `link.notary`. | PROFILE-artifact:28; `seallink_verifier.py:9266-9300` | `work/logs/poc_gossip_replay_defeats_reinstatement.py` |
| M-16 | **A retroactive `0x0b` whose `h_c` precedes a handover-terminal checkpoint splits verifiers.**<br>Stateful verifiers ADMIT successor-log items; cold or new verifiers refuse `CRED_ISSUER_CLOSED` and close durably. The honest successor lineage is killed forever, and the prose `0x0b` scope list omits checkpoints. | SPEC-05:106,150,169; `seallink_verifier.py:7979` | `work/logs/poc_0x0b_handover_split.py` |
| M-17 | **Refusal code for a missing `block_hash` contradicts the vector.**<br>SPEC-05:172 says a missing `block_hash` refuses `CHAIN_UNHEALTHY`; vector `d12-mut-cp-missing-block-hash-chain-unhealthy` and the reference require `CRED_ANCHOR_MISSING`. | | `work/consistency/poc_cp_block_hash_code.py` |
| M-18 | **32 REFUSE cases carry ABI-invalid ChainView snapshots.**<br>3 are malformed incidentally (e.g. `confirmed_height: null`, which SPEC-02:67 forbids). 7 expect codes no prose rule assigns (e.g. `GUARDIAN_INACTIVE` ×5 for non-list tx `inputs`). | | `work/consistency/poc_chainview_abi_negatives.py` |

---

## 5. LOW findings

| ID | Finding | PoC |
| --- | --- | --- |
| L-1 | **"19/19 live `OP_RETURN` action bytes" is a hard-coded set literal** (`run_traces_regtest.py:6007`), not derived from observed transactions, so it cannot detect a regression. The frozen `observed-traces.json` embeds raw transactions for only 10/19 action bytes (txids for the rest, unverifiable once the regtest chain is discarded). The claim itself is **true**: the live on-chain census found all 19 confirmed. | `poc_regtest_19of19_hardcoded.py`; live check `verify_regtest_live_action_census.py` |
| L-2 | **The signed single-file bundle omits normative harness artifacts.**<br>It leaves out `vectors/RUNNERS.md` ("`decided` (normative …)"), `runner-contract.schema.json` and `chainview.schema.json` (normative per SPEC-00:113), although the release notes (`release.yml:158-163`) list them, plus 12 draft profiles and the payment registry. `RUNNERS.md` still says `v1.0.0-draft.17`, because speclint's version gate never checks it. | `poc_bundle_omits_normative_harness.py` |
| L-3 | **Manual deploys can roll the site back to an RC.**<br>`deploy-site.yml:63` picks "latest" by `git tag --sort=-v:refname`, which ranks `v1.0.0-rc2` above `v1.0.0`; a version-less `workflow_dispatch` after the final release redeploys the RC. | `poc_deploy_latest_tag_sort.py` |
| L-4 | **The site archive silently drops releases.**<br>`build_site.py:709-719` `continue`s past tags whose signature no longer verifies, so the first deploy after a release-key rotation drops all 16 archived `/releases/<tag>/` (`$id`) endpoints. Inclusion is signature + `$id` only: draft.17, whose Release run failed (tag first pushed lightweight) and which has no GitHub Release, is served as an "immutable archived release". | `poc_site_archive_silent_drop.py` |
| L-5 | **Decision IDs are inconsistent.**<br>`D18-DEC-5` is "closed NameValue schema" (CHANGELOG:14) vs "Tier-2 Page-1 bridge/`registration_height`" (README:88, release notes, ADR-027). `D18-DEC-7` is "0x14 predecessor re-auth" (CHANGELOG:16) vs "MTP(11) assent freshness" (README, ADR-025) vs "0x10/0x0c recovery" (ADR-021). CHANGELOG's D18-DEC-1 journal formula does not reproduce the vectors. | `poc_decision_id_drift.py`, `work/consistency/poc_changelog_decision_drift.py` |
| L-6 | **speclint's vector rule-ID gate matches only back-ticked IDs** (`speclint.py:69`, 1741-1752), so it checks nothing. 11 nonexistent rule IDs (`SL-AUTH-*`, `SL-CRED-*`, `SL-LOG-002`) are cited 48 times across 43 cases. | `work/grants/poc_speclint_vector_rule_gate_noop.py`, `work/consistency/poc_phantom_rule_ids.py` |
| L-7 | **RUNNERS.md / runner-contract drift.**<br>• draft.18 assertions `expect_peaks_len`, `expect_cumulative_entries_count` and `expect_bridged_pre_registration` are never read; wrong values still ADMIT.<br>• `omit_chain_scope` is read but schema-forbidden.<br>• `expected_hosts` is documented but schema-rejected.<br>• RUNNERS.md §5.1 has the wrong JCS field names, an unbacked "collision tie-breaking" claim, and x25519 in the wrong section. | `work/consistency/poc_dead_runner_inputs.py`, `work/wire/poc_runners_wire_contract.py` |
| L-8 | **The closure `cause` enum includes `SINGLE_USE_CONSUMED`** (`invocation.schema.json:550`), which is not a refusal code; SPEC-06:205 says "ALL 8" closing codes. | `work/consistency/poc_closure_cause_enum.py` |
| L-9 | **Stale counts and inventory.**<br>• "42 runners" (there are 43).<br>• The rc1 gate "Traces 01–08" (there are 9).<br>• "6-operator" mutation audits (there are 4 modes).<br>• A phantom `recovery_delayed_transfer` template.<br>• Frame vectors are missing for `0x03/0x05/0x08/0x0a`.<br>• 3 byte-identical duplicate cases (1762 → 1759 distinct). | `work/consistency/poc_stale_counts.py`, `work/ledger/poc_registry_critical_scope.py` |
| L-10 | **Prose↔schema field-name gaps.**<br>• SPEC-01:245 `initial_vacant_slots` and SPEC-06:100 `first_vout` do not match the schema field names; the stop-coin fields and the ordinal→stop-coin mapping are never defined in prose.<br>• `supports_namecoin_tier2_spv` vs `_spv`.<br>• `MailReadArgs`: prose says `{folder, message_id}`; the schema adds `max_bytes`/`sender_domain`, and a vector citing undeclared `SL-AUTH-004` refuses on client `max_bytes`.<br>• `MigrationManifest.journal_pos` is enforced but undocumented. | `work/consistency/poc_prose_schema_field_names.py`, `work/grants/poc_mailread_maxbytes_vector_only.py` |
| L-11 | **Four wire refusal partitions are reference heuristics not derivable from SPEC-01 §7:** malformed-number class, depth vs syntax, Step-6 type fallback, nested-signature scope. | `work/wire/poc_wire_refusal_partition.py` |
| L-12 | **The reference counts CBOR tags toward FIDO2 depth 16** (`seallink_ref.py:1364`); the prose bounds containers only. | `work/wire/poc_cbor_tag_depth.py` |
| L-13 | **ADR/projection contradictions:**<br>• ADR-015 (`WIRE_CONSTRAINT`) and ADR-009 (`WIRE_DUPLICATE`) name codes the spec never emits.<br>• README:48 says "4-Mode `log-fraud/1`" (3 normative).<br>• PROFILE-artifact:137 says "closed 3-key" (4 incl. `cred:`).<br>• ADR-028 says unmet quorum → "inconclusive" (vectors require `ARTIFACT_POLICY_DENIED`). | `work/wire/poc_adr_wire_contradictions.py`, `work/logs/poc_doc_contradictions.py` |
| L-14 | **`LedgerBindingProfile` field names differ across prose, runner contract, vectors and reference.** The profile's `recency_window_blocks` (K) is never read: the verifier uses its own constructor value, which the constant probe confirms is dead. | `work/ledger/poc_binding_profile_fields.py` |
| L-15 | **The registry's `critical_scope: forward_only` is defined nowhere**, and the reference ignores `0x14` in name history. | `work/ledger/poc_registry_critical_scope.py` |
| L-16 | **The 7200 s block-time slack does not deliver SPEC-05:46's "never falsely fail".**<br>About 0.76 % of honestly signed, next-block-anchored assents fail freshness permanently. | `work/ledger/poc_mtp_slack_assurance.py` |
| L-17 | **`registry/key-roles.json` misattributes guardianship operations.**<br>It has no `disposer`/`challenger` roles, assigns `0x12`/`0x0d`/`0x0f`/`0x0c` to the guardian's own seal key, and omits `0x12` from `arbiter`. | `work/origin/poc_key_roles_guardianship.py` |
| L-18 | **Origin editorial batch:**<br>• The recovery table lacks a row for a spent successor `recovery_seal` while pending (vector-only rule).<br>• The `origin_bundle` field list is incomplete.<br>• `RECOVERY_FORBIDDEN` is flagged non-retryable although used for transient windows.<br>• `subject_initial_key` is required but semantically unused. | `work/origin/poc_low_batch.py` |
| L-19 | **SPEC-05:159 makes head acceptance during successor maturation a MAY;** vector `d13-m4-maturing-…-admit` makes it a MUST. | `work/logs/poc_head_freshness_may_vs_vector.py` |
| L-20 | **Notary-act verification order and parent-grant error propagation differ from SPEC-05 §5** (codes only; verdicts equal). The `0x05` withdrawal-document check (SPEC-05:133) is unimplemented. | `work/logs/poc_notary_order_propagation.py` |
| L-21 | **Hardened Gatekeeper `m-of-n` has zero fault tolerance:** one trusted notary with a closed or stale log halts every artifact even when quorum is met. This is undocumented. | `work/logs/poc_hardened_single_notary_halt.py` |

---

## 6. Verified clean (independently re-derived, not taken from CI)

- **Wire / crypto** (wire auditor; `work/wire/check_*.py`):
  - **Restricted JCS:** 45 edge inputs (−0, exponents, `\u` escapes, lone surrogates, BOM, 2^53, UTF-16 vs code-point key order, CESU-8, overlong UTF-8) agree with the prose on every defined case.
  - **Hashes and envelopes:** `object_id`/digest/`content_addr`, both 2-of-3 envelopes, the clause commitment and all five device-algorithm vectors were recomputed with independent JCS/tagged-hash/BIP-340 code and OpenSSL.
  - **Domain tags:** exactly the 18 `reserved_internal_domains` tags plus the object types, with no collisions; all 23 signed payload types bind `network` and `genesis`.
  - **Ed25519:** strict cofactorless, matches OpenSSL.
  - **P-256 low-S:** 40/40 agree with OpenSSL.
  - **SSHSIG:** live `ssh-keygen -Y sign -n seallink-v1` verifies; the 103-byte preimage is identical across SPEC-01, registry, GUIDE-01, ADR-011 and code.
  - **Parsers:** x25519 low-order list and the BIP-66 parser are correct; `Uint64Str` regex is exact over 51 666 strings.
  - **Sparse salted sets:** depths 16/20/34 rebuilt from prose only.
  - **Constraint algebra:** 100k–200k fuzz pairs plus 123 × 2040 brute force, 0 unsound narrowings.
  - **Pipeline:** step order and per-type `max_bytes` agree.
- **Ledger** (ledger auditor):
  - **SLNK framing:** all 256 action bytes × 7 shapes agree across prose, registry, vectors and both decoders; sizes 42/74/50/80 ≤ 83 B.
  - **Script vectors:** script policies, CSV goldens (16…65535), prefix scripts, mainnet retargets and P2A constants re-derive.
  - **Merkle `0x02`:** leaf/node separation and odd-node promotion are sound.
  - **Name expiry** arithmetic matches Namecoin.
  - **Mechanics:** observation brackets, LAG/S, the seal state machine, Witness Profile W and canonical ordering match the prose; the adapter invents no chain facts.
- **Identity / origin** (origin auditor):
  - **520-byte budget:** 4 policy pins + origin + max `m` = 510 B, as stated.
  - **Quorum arithmetic:** 278 784 combinations, all `1 ≤ required ≤ N`.
  - **Slot locking:** an abandoned Stage-1 appointment is always vetoable, so no slot locks forever.
  - **Timing:** CSV/window/roster-delay boundaries and the same-block `0x0c`-before-`0x13` order match.
  - **Layout and rules:** the 80-byte `0x13` layout, the disposer-rotation `retain_*` ban, and manifest monotonicity across reorgs match.
- **Logs / credentials** (logs auditor; `work/logs/check_clean_log_primitives.py`, written from prose):
  - **Tree primitives:** RFC 9162 `checkpoints_root`/peaks/append for sizes 0–300 and the depth-256 SMT (domain separation, default nodes, non-membership) show 0 mismatches.
  - **Log objects:** `log_id`, `checkpoint_state_id` and the 42-byte `0x14` frame agree.
  - **`0x0b` cutoffs** agree across SPEC-02/04/05, PROFILE-artifact, registry, ADR-023 and the verifier. Only owner-signed `SIGHASH_ALL` counts, so a stale or non-owner key cannot trip one.
  - **Assent freshness:** the `MTP(11)` + slack formula is equivalent to the verifier's.
  - **Forgery:** no way was found for a third party to forge `LOG_COMPROMISED` against an honest log.
- **Grants / journal** (grants auditor):
  - **Journal hash chain:** `c(0)`/`c(n)` recomputed independently against the wire vectors and traces 01/03/04.
  - **R8.5/R8.6:** overflow, coin disjointness and template quotas hold.
  - **Single-use** state table holds.
  - **Two-phase admission:** `uncertain` reservations retained, receipt idempotence, CAS write order, and restart replay all hold.
  - **Bearer sessions:** the backing grant is rechecked per use.
  - **Migration:** label, destination, `migration_id` and accept-signer bindings hold, and non-cooperative exit works.
  - **OQ-003:** leaves nothing interop-critical unspecified.
- **Consistency** (consistency auditor):
  - **Registry ↔ schema, both directions:** types, roles, services, actions, predicates, schemes, algorithms, locators and 20 `OP_RETURN` codes agree.
  - **Validation:** all 16 schemas are valid Draft 2020-12; 1762 + 90 cases validate against the runner contract; 12 290 embedded wire objects validate against their owning schemas; 18 `oneOf`s show no overlaps.
  - **Rules:** 123 rules = 123 inventory rows.
  - **Constants** agree wherever stated; every `$id` and header is draft.18 except RUNNERS.md.
- **Lead:**
  - **SPEC-03 §5–§6** owner-command and auth checks implement the listed requirements, apart from the precedence gap M-4(f).
  - **SPEC-07 §3** two-phase composition, Contour-A single-hop routing and L2 approval nonce persistence are implemented as written, apart from M-1.
  - **Module gating:** no `core` vector enables an optional module, and every optional-module vector enables its own.
  - **`conformance/floor.json` minimums** are actually enforced: by `speclint.py:1862-1895` (docs, rules, types, codes, schemas, cases, checks) and by `mutation_audit.py:1016-1028` (per-target/per-mode site floors). They are minimums within one commit, not a cross-release monotonicity proof.
  - **Pinned GitHub Actions** SHAs resolve to the advertised upstream release tags (checkout v4.4.0, setup-python v5.6.0, upload-artifact v4.6.2, download-artifact v4.3.0, wrangler-action v3.15.0); requirements are hash-pinned.
  - **Live nc28.0 evidence** reproduces 89/89 (§0.1).

## 7. Dropped hypotheses (not confirmed → not reported as findings)

- **"19/19 live action bytes is false":** the live census shows all 19 confirmed; only the derivation is defective (L-1).
- **Live P2A / dust behaviour differs from the claims:** 239-sat `dust`, 240-sat accepted, 1p1c TRUC confirmed — reproduced.
- **Mempool RBF of an unconfirmed `0x14` causing permanent disagreement:** transitive `checkpoint_state_id` handles it.
- **Forged `LOG_COMPROMISED` against an honest log:** no path found.
- **Constraint-algebra attenuation holes:** 0 found by brute force and fuzzing.
- **Two executors racing a single-use grant:** prevented by the concrete-executor requirement.
- **Session outliving revocation of its *backing grant*:** the grant seal is rechecked per use. The *recipient-key* variant is M-6.
- **Migration replay across label, service or destination:** bound.
- **Abandoned `0x0d` locking a slot forever:** vetoable.
- **Two origins sharing a registration; third-party `0x13` griefing; selling an origin-bound name:** no defect.
- **Tier-2 false history via a stale or forked page:** inside the documented k ≥ 2 trust boundary.
- **Tier-2 page not bound to the caller's registration:** no false admit constructible.
- **Reorgs reopening durable closures:** by design (fail-closed).
- **PQC algorithm agility:** no text claims the authority layer can add PQC without a Core change.
- **`0x13` relay-standardness on mainnet policy:** not checkable offline; regtest standard policy relays it.
- **Owner-command L2 `presence = "declared"` as an assurance gap:** an explicit, documented policy choice.

## 8. Scorecard

| Component | Status | Notes |
| --- | --- | --- |
| SPEC-00 architecture / governance | Minor Issue | SL-ARCH-010 parity claim false (H-2, §4 contradictions) |
| SPEC-01 wire & crypto | Minor Issue | core JCS/hash/signature layer verified clean; FIDO2 origin/rp_id (M-7), refusal partitions (L-11/12) |
| SPEC-02 ledger & names | **Broken** | B-1 authorship rules; M-8, M-9, M-10; framing/scripts/Merkle/expiry/Tier-2 checks clean |
| SPEC-03 identity & custody | **Broken** | `SL-IDEN-004` vs SPEC-02 (B-1a); §5–§6 sound apart from M-4(e,f) |
| SPEC-04 origin & guardianship | **Broken** | B-1(c–e), H-4, H-5, H-6, H-7, M-11…M-14 |
| SPEC-05 contracts / credentials / `0x14` | **Broken** | B-2, M-15, M-16, M-17; RFC 9162 / SMT / `log_id` / `0x0b` cutoffs clean |
| SPEC-06 grants / journal / sessions | Needs Fix | H-3, M-2…M-6; journal formula, R8.5/R8.6, two-phase, constraints clean |
| SPEC-07 services / migration / federation | Minor Issue | M-1; migration clean |
| PROFILE-mail / PROFILE-agent | Minor Issue | L-10 |
| PROFILE-artifact (Gatekeeper, Tier-2) | Needs Fix | M-15, L-21; Tier-2 consensus checks clean |
| Registries (10) | Minor Issue | L-15, L-17, L-8; registry↔schema parity clean |
| Schemas (15 + chainview) | Minor Issue | M-8, opaque runner seeds (H-2c), `construction "L"` (M-3) |
| Vectors (9 suites) | Needs Fix | H-2, vector-only rules (M-5, L-10, L-18, L-19), ABI-invalid negatives (M-18); regenerate byte-identically |
| `RUNNERS.md` / runner contract | **Broken** | H-2(c), M-4(e), L-7, stale version |
| ADRs 001–038 | Minor Issue | L-5, L-13 |
| `tools/speclint.py` | Minor Issue | L-6; RUNNERS.md outside version gate |
| `tools/mutation_audit.py` | **Broken (as an assurance)** | H-2(a) |
| `build_bundle.py` / `build_site.py` | Minor Issue | L-2, L-3, L-4 (deterministic, verified) |
| CI / release / deploy workflows | **Broken** | H-1 |
| Live regtest runner & evidence | Verified Clean (Minor Issue L-1) | 89/89 reproduced, 19/19 true, 240-sat P2A true |
| `conformance/p2a-regtest/` | Verified Clean | checksums OK, untouched |

## 9. Simplification notes (what to unify or remove before freeze)

1. **One continuity function.** Define authorship and custody continuity once (SPEC-02 §3.3) and call it from every spine, authority and binding check; delete the four ad-hoc variants in the reference (B-1).
2. **Make the log design self-limiting** instead of budget-limited: a mandatory handover ceiling plus epoch anchoring removes the cumulative 16 384-step special case and the non-functional `expected_log_id` escape (B-2).
3. **Remove what is not specified:** `construction = "L"` (M-3), `halt_pending` (or normatise it, H-5), `critical_scope` (L-15) and `SINGLE_USE_CONSUMED` as a closure cause (L-8).
4. **One seed format.** The runner contract should seed journals with the normative `JournalEntry` list (replay), not a second private snapshot format (H-2c).
5. **Generate the numbers.** The 19/19, 3499/3499, 1762 and 90/90 figures in README, release notes and evidence should come from tool output, not literals (L-1, L-9).

## 10. Executive verdict — **NO-GO for `v1.0.0-rc1`**

Two BLOCKERs make conformant implementations disagree, permanently, on facts recorded in immutable chain history:

- which registration an identity is bound to;
- whether a name can ever issue grants again;
- whether a ward's status spine is alive;
- whether a misbehaving log operator can be convicted.

Freezing would bake these into every deployment. The HIGH set adds a bypassable release gate, a conformance suite whose 100 % figures do not measure what an independent implementation must match, a double-execution path for single-use grants, and four guardianship/origin state-machine splits. Several MEDIUMs (M-1, M-3, M-9, M-13) are wire- or semantics-level decisions that cannot be made compatibly after freeze.

The project's own rc1 precondition is also unmet in the repository: `OPEN-QUESTIONS.md:21` and ADR-037 §1 require a blind clean-room Rust/Go verifier passing 100 % of the vectors. No such passing run is recorded for draft.18, and every SPEC header still reports maturity `vectors`.

**Mandatory before rc1:**

1. **B-1:** one normative continuity rule across SPEC-02/03/04 and both tiers. Add vectors for `OP_0`, registrar FIRSTUPDATE, seller transfer values/frames/scripts, institution and `B_1`/`B_2` non-`SIGHASH_ALL` renewals, and `0x10` after such updates.
2. **B-2:**
   - a mandatory handover ceiling;
   - a stateful inclusion proof on any `seq` jump;
   - seal-chain ancestry admissible in Modes 2/3;
   - epoch-anchored cold verification;
   - long-log and withheld-checkpoint vectors.
3. **H-1:** bind the embedded tag name in `release.yml`, `deploy-site.yml` and `build_site.py`; protect `main`; add `v*` tag rules — before the rc1 tag is pushed.
4. **H-2:**
   - use the published-artifact oracle as the mutation oracle, with 0 survivors (today 1312/3499 survive); explicitly scope out vector-generation helpers;
   - add a negative vector for every binding check, starting with the five shown deletable in `poc_vectors_miss_security_bindings.py` (SMT key, `0x13` `origin_id`, predecessor role/issuer, Witness W);
   - add vectors for both sides of every decided constant (520 B, K, MTP(11), 257, 144, 72 h, depth 16);
   - type the journal seeds;
   - document every harness default.
5. **H-3:** a normative invocation TTL or a recovery rule for `single_use`.
6. **H-4 … H-7:** decide the four SPEC-04 rules and add vectors.
7. **MEDIUMs:** decide each of M-1 … M-18 (all are verdict- or wire-level).
8. **Re-run the evidence:** after the fixes, the live two-node nc28.0 9-trace regtest (the `artifact_sha256` self-check will require it) and the blind clean-room dual-implementation gate against the rc1 candidate commit.
