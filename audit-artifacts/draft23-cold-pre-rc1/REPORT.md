# SealLink `v1.0.0-draft.23`: Cold Pre-`v1.0.0-rc1` Qualification Report

| | |
|---|---|
| **Target** | `relux-works/seallink-spec`, tag `v1.0.0-draft.23`. Tag object `d750960bd4acf0d7b05a84d4cec09d95024faff6` → commit **`945e99c2f0dc4c0b10bc331a743aeabff2cf267f`** → tree **`5aa98fec19359ed4784e03819babb7cd29c42ca1`**. All three match the brief; `origin/main` is the same commit. `git -c gpg.ssh.allowedSignersFile=ALLOWED_SIGNERS tag -v v1.0.0-draft.23` → *Good "git" signature for ivan@relux.works with ED25519 key SHA256:3swSgS2fvB5Powqco8FjJRIlfqDoMyhPjcQXU5FFxjs*. |
| **Date** | 2026-12-06, observations 22:00Z–23:59Z (live-site snapshot 22:21:04Z). |
| **Delivery** | Branch `audit/draft23-cold-pre-rc1-cc2b6a85`. The plain name `audit/draft23-cold-pre-rc1` was pushed to the remote at 22:30:56Z by a parallel non-Claude audit (`f5edc0e`), so a suffix was used, as the brief requires. Only `audit-artifacts/draft23-cold-pre-rc1/` is added; nothing outside it changes. |
| **Method** | Fresh GitHub clone plus three detached execution worktrees. Ten parallel slice auditors (A, B, C, D, E, F, G, H, T, R). **A–H and T were clean-room**: they never read `tools/` or any implementation. R (the release gate) was not clean-room. The lead: <br>• ran every execution, mutation, regtest, live-site and ops check; <br>• computed the 4 attestation digests from the `CONFORMANCE.md §4.1` text alone; <br>• re-verified each BLOCKER, and the HIGH findings that hinge on reference behaviour, against the corpus **and** the reference (`tools/build_security_suite.execute_security_case`); <br>• triangulated against the two independent draft.23 clean-room implementations published during the audit (`audit/draft23-cleanroom-go@21e0bb1`, `audit/draft23-cleanroom-rust@b4a67f4`) and against the parallel audit (`audit/draft23-cold-pre-rc1@f5edc0e`). <br>Every protocol or tooling finding has a PoC that ends in `RESULT: CONFIRMED`. OPS items cite API, CI-log or HTTP evidence. |
| **Python** | CPython 3.12.16 venv built with `pip install --require-hashes -r tools/requirements-ci.txt` (jsonschema 4.23.0, referencing 0.35.1, rpds-py 0.20.1, attrs 24.2.0, jsonschema-specifications 2024.10.1). System CPython 3.14.4 was not used for any gate run. |

---

## 0. Verdict: **NO-GO for freezing `v1.0.0-rc1`**

**What holds** (each item was reproduced independently; details in §2–§3):

- **speclint and the canonical NDJSON.**
  - `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` gives **0 errors**, and `PYTHONHASHSEED=42 … --vectors-only` gives **0 errors**.
  - Both emit the same **3,261-row** NDJSON, sha256 **`214c7a03b79d877ce4def0d2451f1574005fbaf3b9d1133f1718d26f1a1778b2`**, byte-identical by `cmp`, under two different runtime hash seeds.
  - All 3,261 rows are `ok:true`. Across the 2,903 security and matrix cases, 0 rows contradict their vector's `expected_verdict`/`expected_refusal`.
- **Attestation digests from the text alone** (41 normative files + `vectors/*.json` + `SHA256SUMS`):
  - `normative_tree_sha256` `67e4bef9…`, `vectors_tree_sha256` `602c1d5c…` and `live_traces_sha256` `2d301e2d…` reproduce byte-exact.
  - The worked mini-golden `34687cd6…` reproduces, with zero stray backslashes.
  - `normative_content_sha256` `ccd82c0e…` reproduces only under a reading the text does not state (M-1).
  - Both independent implementations computed the same four values.
- **Mutation audit.**
  - Full mode: **5,220/5,220 (100.0%), 0 exceptions, 0 timeouts**, in both CI on `main` and the tag's Release run, **and in an independent local run** (all 11 target × operator cells equal; §3.3).
  - Portable `--vectors-only`: **verifier 83.28% (3,149/3,781, 0 exceptions)** and **ref 26.0% (328/1,261, 35 exceptions)**. A local run reproduces this exactly, with an identical survivor set; see §3.3.
  - `conformance/floor.json` is closed: **72/72** malformed variants fail closed in `mutation_audit.py`, including every unknown or missing top-level key. `speclint` also fails closed on an unknown top-level key.
- **Regtest evidence.**
  - `--self-check` passes and `SHA256SUMS` is OK.
  - **21/21** `artifact_sha256` and **21/21** `artifact_content_sha256` values were recomputed clean-room.
  - **19/19** single-SLNK `OP_RETURN` action bytes decode from the raw txs (78 txs).
  - The README's "111 live + 4 offline" count equals the per-trace `verdicts` entries.
  - `conformance/p2a-regtest/` is untouched since draft.2 (tree `2e513a72…`).
- **rc1 gate dry-run (784 scenarios, fresh clones, 4 tag spellings).**
  - **150 expected PASS, 591 fail closed for the intended reason, 19 observations, 24 UNEXPECTED.** Every unexpected result maps to a finding below.
  - The live `release.yml` path passes for `v1.0.0-rc1`, and so does the automatic `--promoted-from` path for `v1.0.0`.
  - **The triple check on a verbatim promoted `v1.0.0` passes**: `speclint` + `--self-check` + `--promoted-from`.
  - **41/41** single-byte normative flips and **10/10** vector or observed-traces flips fail closed.
  - **0 canaries fire** from tag-controlled code before the gate verdict, so the draft.22 H-11 issue is fixed.
- **Live supply chain.**
  - The GitHub Release is `immutable: true`. Its `.md` is **1,628,898 B `bc187f93…`** and rebuilds byte-identically from the tag.
  - seallink.org serves the bundle byte-identical to the Release, with **0** Cloudflare injection markers in 64 HTML bodies.
  - **17/17** schemas are served under `/releases/v1.0.0-draft.23/`, and draft.2–draft.22 archives are at parity.
  - curl, Chrome, python-requests, Go-http-client and reqwest all get 200.
- **draft.22 → draft.23 repairs that hold.**
  - The six draft.22 lead-verified protocol BLOCKER isolations (BLK-1…BLK-5, plus BLK-6 on the TEA path) no longer reproduce in the reference. H-1 (RFC 9162 rule (v)) is fixed.
  - The 9 RUNNERS physical-coherence invariants show 0 non-exempt violations over 2,637 snapshots.
  - Runner-contract key parity is exact (58/58 branches).
  - The gate's workflow isolation, corpus pinning, RC-manifest re-verification and mandatory jsonschema check now work.
- **Go clean-room:** **3,261/3,261** rows reproduce byte-for-byte.

**What fails:**

1. **The canonical NDJSON is still not derivable from the 41-file corpus** (BLK-1, BLK-2).
   - The independent Rust implementation matches 3,259/3,261 rows.
   - Both disputed rows depend on behaviour found only in the reference: it silently **skips the "mandatory" `agent/tool` raw-input digest binding** when the runner omits the bytes (NDJSON 883, 3051).
   - Row 3051 also depends on an **undetermined trusted-epoch-anchor scope**.
2. **A spec-level false ADMIT from draft.22 BLK-6 survives on the warm path** (BLK-3).
   - SPEC-05 tells a stateful verifier to stop its handover walk at the persisted terminal head in O(1), and that head carries no interior lineage.
   - So a `0x0b(log_seal)` freeze or a `LOG_COMPROMISED` closure on an interior ancestor is invisible.
   - The reference is safe only because it silently walks every persisted ancestor head back to the root.
3. **The rc1 gate still fails open on the brief's "single-key / `ALLOWED_SIGNERS`-reuse" controls** (BLK-4). Key separation compares SSH key *encodings*, so one Ed25519 key can attest **both** Go and Rust through its `sk-ssh-ed25519@openssh.com` alias, and the **release key** can attest one of them.
4. **Ten HIGH findings**:
   - a signer-file parser/OpenSSH differential that hides authorizations;
   - a promotion policy that cannot produce a coherent `v1.0.0`;
   - six canonical-row contradictions that both peers reproduced only by inferring from the vectors;
   - a Tier-2 witness-strip false ADMIT allowed by the text;
   - an undefined `log_root_height`.
5. **OPS (OP-01; ops status only).** The deploy is healthy, so draft.22 OPS-1 is fixed. Repository protection is unchanged: PRs to `main` need 0 approvals, and the release environment has no reviewers.

| Severity | Count | IDs |
|---|---|---|
| **BLOCKER** | **4** | BLK-1 … BLK-4 |
| **HIGH** | **10** | H-1 … H-10 |
| **MEDIUM** | **27** | M-1 … M-27 |
| **LOW** | **22** (grouping ~55 items) | L-1 … L-22 |
| **OPS** (OP-01, not protocol defects) | **6** | OPS-1 … OPS-6 |

**Severity calibration**, identical to the draft.22 report so the two can be compared:

- **BLOCKER** is any of:
  1. a canonical row that at least one independent clean-room implementation did not reproduce, and whose canonical outcome the lead showed to be contradicted by, or absent from, the normative text;
  2. a false ADMIT or security bypass reachable under the spec text;
  3. an rc1 or promotion gate that fails open on a control that is explicitly specified and listed in the brief.
- **HIGH** is any of:
  - the text contradicts, or omits the rule for, canonical rows that both peer implementations reproduced anyway by inference;
  - a spec-level false ADMIT with a narrow reachable impact;
  - a gate failing open on a secondary control that bears on authorization;
  - a promotion or governance defect that has to be fixed before rc1 freezes the text.
- **MEDIUM / LOW**: as defined in the shared brief (`work/_brief/SHARED.md`).
- **Where the lead's rating differs from the slice's**, the slice rating is shown in the table.

---

## 1. Ranked findings

**Conventions.**
- PoC paths are relative to `audit-artifacts/draft23-cold-pre-rc1/work/`.
- Every PoC runs from the repository root with the hash-pinned venv and ends with one `RESULT: CONFIRMED|NOT-CONFIRMED` line; exit 0 means confirmed.
- "vec:N" is a line in `vectors/security-conformance.json`; "NDJSON n" is a line in the canonical file.
- Full slice reports, with quotes, scenarios and fixes, are in `work/<slice>/FINDINGS.md`.

### 1.1 BLOCKER

| ID | Title | Normative anchors | Evidence / PoC | Independent corroboration | Lead verification |
|---|---|---|---|---|---|
| **BLK-1** | **Two canonical ADMIT rows exist only because the reference skips the mandatory `agent/tool` host-payload binding when the runner omits the raw bytes.** RUNNERS gives no omission default for `raw_input_hex`, `executed_resource_path`, `raw_body_hex`, `raw_brief_hex` or `raw_message_hex`. | • `profiles/PROFILE-agent-v1.md:50`: "before executing `agent/tool`, the host MUST verify that supplied raw tool input bytes satisfy `SHA256(raw_input_bytes) == arguments.input_sha256` AND that the actual executed canonical path equals `arguments.resource_path`". <br>• `spec/SPEC-06-grants-and-delegation.md:194`: "**mandatory raw-payload digest/size bindings** … -> `INVOKE_CONSTRAINT_FAILED`". <br>• `vectors/RUNNERS.md:28-80`: §2/§2.0 "Zero Hidden Implicit Behavior" and the omission table; none of the five keys has a default. | • **NDJSON 883** `d10-b2-bearer-depth2-stop-coin-spent-refuse` (step `unspent-stop-admit`; no preimage of `55a68663…` exists in the corpus). <br>• **NDJSON 3051** `d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit`. <br>• 6 of the 7 ADMIT `agent/tool` invocation cases supply the bytes; only this new draft.23 case omits them. <br>• PoCs: `lead/peer/poc_peer_raw_input_omission.py`, `E-grants-sessions-journal/poc_agent_tool_raw_input_absent_admit.py` (slice E: BLOCKER). | **Rust** (`b4a67f4`) refuses `INVOKE_CONSTRAINT_FAILED` on 883 and `CHAIN_FRAME_INVALID` on 3051. Go matches canonical. The parallel audit's B1 is this same pair. | **CONFIRMED in the reference.** <br>• `tools/seallink_verifier.py` guards the binding with `if raw_input_bytes is not None:` (2 sites). <br>• Supplying any bytes flips both rows to `INVOKE_CONSTRAINT_FAILED`. <br>• For 3051, the correct preimage (`7b22636d…`, taken from another vector) plus `/workspace/tests` gives ADMIT; a wrong path gives `INVOKE_CONSTRAINT_FAILED`. |
| **BLK-2** | **The corpus never says which checkpoint walks a configured `TrustedEpochAnchor` governs.** The canonical ADMIT of NDJSON 3051 is one of two literal readings. | • `SPEC-05:155`: "Whenever a cold or warm checkpoint walk OR `verify_log_fraud` validates against a pinned `TrustedEpochAnchor`". <br>• `:157`: "MUST actually encounter … NEVER silently walk past a configured `TrustedEpochAnchor` to genesis". <br>• `:158`: "reject any non-exact checkpoint on `anchor.log_id` with `p.seq <= anchor.seq`". <br>• Against: `:141` and `PROFILE-artifact-v1.md:35` ("ancestor chain (honoring policy-only `trusted_epoch_anchor`)"). <br>• No text says how `LogCtx.checkpoint`, the inclusion checkpoint, is authenticated relative to `head_checkpoint`/`checkpoints_proof`. | • Setup: TEA at seq 2, inclusion checkpoint at seq 1, head at seq 4, no `predecessor_chain`; all cryptography is valid. <br>• R1 (the TEA scopes only the head/handover walk) gives ADMIT. <br>• R2 (the TEA scopes every walk, as :155 says literally) gives `CHAIN_FRAME_INVALID`. <br>• There are 5 TEA × inclusion pairs in the corpus, and only this vector discriminates. <br>• PoC: `C-logs-tea-budgets/poc_tea_inclusion_checkpoint_scope.py` (slice C: BLOCKER). | **Rust** refuses `CHAIN_FRAME_INVALID` first on 3051 (its REPORT, finding 2). | Slice C ruled on this clean-room. With the raw input supplied, the reference ADMITs (BLK-1 probe), so the reference implements R1. |
| **BLK-3** | **Spec-level false ADMIT on the warm O(1) handover path: draft.22 BLK-6 survives.** A text-conforming stateful verifier cannot see an interior ancestor's `0x0b(log_seal)` freeze or `LOG_COMPROMISED` closure. | • `SPEC-05:186`: "iteratively authenticate every predecessor log … (**stopping at** a pinned `TrustedEpochAnchor` **or persisted `terminal == true` `journal.log_heads[predecessor_log_id]` in O(1)** ledger work …)". <br>• `:107`: "`known_lineage_lids = {log_id} \| valid_pred_lids \| {root_log_id}` on BOTH cold AND warm `journal.log_heads` … paths". <br>• `:189`: the persisted head records only `root_log_id`/`predecessor_log_id`; `invocation.schema.json:921-958` is closed. <br>• `:110`, `:176`: a freeze propagates "to EVERY descendant". <br>• D23-FIX-05 edited only the TEA path (`:155-160`). | • Signed draft.22 6-epoch fixture L0…L5, with `0x0b(log_seal, L1)` or a journal `LOG_COMPROMISED` closure on L1. <br>• Cold with TEA(L4): REFUSE. <br>• Text-derived warm verification, with only L4's terminal head persisted (`root=L0`, `pred=L3`) and no TEA: **ADMIT**, because L1 and L2 are unknowable. <br>• PoC: `C-logs-tea-budgets/poc_warm_interior_ancestor_bypass.py` (slice C: BLOCKER). | Not vector-tested, so neither peer discriminates it. | **The reference is safe only through an unstated rule** (`lead/peer/probe_reference_c02_warm_interior.py`; `seallink_verifier.py:9935-10060`). <br>• The reference does not stop at the persisted predecessor head. It keeps following `predecessor_log_id` through every ancestor's persisted head and refuses `CHAIN_FRAME_INVALID` when one is missing. <br>• With only L4's head persisted, the probe returns `CHAIN_FRAME_INVALID` both with and without the defect. <br>• So the protective rule lives only in code, while the text to be frozen mandates the unsafe O(1) stop. |
| **BLK-4** | **rc1 gate: one key can attest both languages, and the release key can attest one.** ONE Ed25519 private key attests **both** Go and Rust, and the **release** key attests Rust, through the `sk-ssh-ed25519@openssh.com` re-encoding of the same point. | • `CONFORMANCE.md:68`: "strict cryptographic key separation from release `ALLOWED_SIGNERS`, **distinct Go vs. Rust principals** … and **distinct extracted signing SSH public keys** (`go_signing_pubkey != rust_signing_pubkey`, neither appearing in `ALLOWED_SIGNERS`)". <br>• The brief: "ALL BLK-7 … `ALLOWED_SIGNERS`-reuse / single-key controls FAIL CLOSED". <br>• `tools/verify_rc1_gate.py:72-80` admits both `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`, and the ECDSA pair. Distinctness and disjointness compare `(wire_ktype, blob)` tuples (`:572`, `:897`, `:969-980`). | • `R-rc1-gate/poc_sk_alias_one_key.py`. <br>• The controls fail closed: one plain key (C1), plain release key (C2). <br>• These all **exit 0** ("OK: Non-draft RC/Final gate passed for v1.0.0-rc1"): <br>&nbsp;&nbsp;A1: the same key as `ssh-ed25519` + `sk-…`; <br>&nbsp;&nbsp;A2: two sk application strings; <br>&nbsp;&nbsp;A3: the sk-encoded release key signs rust. <br>• `ssh-keygen -Y verify` reports Good for the "ED25519-SK" signature made in software. <br>• Harness G6 S36–S38. | Lead probe; this audit only. | **CONFIRMED.** The lead re-ran it independently with a separate work dir and fresh keys (`lead/lead_rerun_poc_sk_alias_one_key.log`). <br>**Rating note:** slice R rates this LOW on threat-model grounds, since anyone able to edit `origin/main:conformance/implementer-signers` could also mint a second key. The lead keeps BLOCKER under calibration (3), because these are the brief's must-fail-closed controls and the draft.22 BLK-7 (same impact) was a BLOCKER. The fix is roughly 10 lines. |

### 1.2 HIGH

| ID | Title | Anchors | PoC | Notes / corroboration |
|---|---|---|---|---|
| **H-1** | **Hidden signer line.** The rc1-gate signer parser runs `str.splitlines()`, which treats VT, FF, FS, GS, RS and CR as line breaks, before its control-character check. A `#` comment line can therefore carry a hidden `rust-impl ssh-ed25519 KEY`. The gate authorizes that key and passes a full attestation, while OpenSSH sees one comment line and matches no principal. | `CONFORMANCE.md:68`, `:105` ("strictly forbidding … quotes/control/non-ASCII whitespace"); `verify_rc1_gate.py:513-533` | `lead/poc_signers_splitlines_differential.py` (6/6 separators); `R-rc1-gate/poc_signers_splitlines_hidden_line.py` (end-to-end PASS; G6 S26 ×6) | **Slice R: MEDIUM.** The parallel audit (L3) found it too. The gate is now the sole authority over a trust-anchor file that sits on a `main` branch needing 0 PR approvals, and its view diverges from OpenSSH's and from what a reviewer sees. This is the BLK-7 bug class. Distinct-key checks still hold. |
| **H-2** | **Label-only promotion can't produce a coherent `v1.0.0`.** After an `rcN → v1.0.0` promotion, 9 normative documents would still say `Status: draft`, 11 would keep their pre-dual-impl `Evidence / Maturity`, and OQ-006 would stay `open` with Blocks "`v1.0.0`". Changing any of these forces rc(N+1). | `CONFORMANCE.md:70`, `:86-91` (the label set); `SPEC-00:116`, `:119`, `:121`; `OPEN-QUESTIONS.md:16` | `G-adr-guide-links/poc_promotion_metadata_freeze.py` | **Slice G: MEDIUM.** The lead re-read the 9 `Status: draft` lines and the OQ-006 row. Must be resolved before rc1, because after rc1 only labels may change. Related (slice R N-5, inferred from code): the three tools' `VERSION` constants must also stay at the RC label in `v1.0.0`. |
| **H-3** | **Alien `link.origin` code.** Two canonical rows pin `ORIGIN_BINDING_INVALID` for an owner-authored alien `link.origin` on an initial **B_1** lineage, and for a non-owner-authored last update. The draft.23 rewrite of SPEC-04:62 says `ORIGIN_UNVERIFIED` for the first case; no rule covers the second. | `SPEC-04:62`, `:209`, `:256`; `SPEC-02:151-152`; registry `ORIGIN_BINDING_INVALID` | `F-identity-origin-contracts/poc_alien_link_origin_b1_code.py` (NDJSON 2895, 2896) | **Slice F: BLOCKER.** Both peers reproduce the rows. The lead re-read SPEC-04:62 verbatim. |
| **H-4** | **Null `chain_scope` append.** `d19-mc1-cas-null-chain-scope-lost` (NDJSON 2112) expects `JOURNAL_LOST` for an explicit `chain_scope: null` append. The text (SPEC-06:213/:215) binds inside `check_continuity()`, which gives ADMIT. | `SPEC-06:204`, `:213`, `:215`; `RUNNERS:91`, `:257` | `B-runner-contract/poc_cas_null_chain_scope.py`, `E-grants-sessions-journal/poc_cas_null_chain_scope_append.py` | **Slices B and E: BLOCKER.** The reference uses an unstated rule: `FencedJournal.append()` raises `JOURNAL_LOST` whenever `chain_scope is None` (`seallink_verifier.py:1272`), and binds only in `bind_chain()`. Both peers reproduce. |
| **H-5** | **Lineage sighash metadata vs witness.** Two positive rows expect a non-`SIGHASH_ALL` outcome that exists only in lineage `prev_input.sighash_bytes`. The materialized witness, which "verifiers MUST parse", is `SIGHASH_ALL`, and the outcome derived from the text promotes B_2. | `RUNNERS:124`; `SPEC-02:150`, `:203-204`; `SPEC-04:242`, `:244`, `:249` | `D-chainview-physics/poc_lineage_sighash_vs_witness.py` (NDJSON 1179, 2278) | **Slice D: BLOCKER.** The reference reads the metadata: setting `sighash_bytes := [1]` flips 1179 to `REFUSE ORIGIN_BINDING_INVALID` and makes 2278 promote (`lead/peer/probe_reference_d01_t03.py`). Both peers reproduce. |
| **H-6** | **Off-curve sig-entry key.** NDJSON 2066 `d19-mc1-wire-sigset-offcurve-sig-entry-pk` expects `WIRE_KEY`. That needs `DeviceSignatureEntry.pk` to be typed by `policy.alg`, which neither SPEC-01 nor the schema states; the literal Step 9b.3 gives `WIRE_SIGNATURE`. | `SPEC-01:239-240`, `:124`; `common.schema.json:626` vs `:617` | `H-wire-crypto-registry/poc_device_sig_entry_pk_typing.py` | **Slice H: MEDIUM.** Both peers reproduce. |
| **H-7** | **Policy-apply check order.** `d23-fix14-m21-policy-apply-wrong-statement-kind-refuse` (NDJSON 3043) carries two defects. The listed order (issuer → `host_id` → kind) gives `DEVICE_UNAUTHORIZED`; the vector pins `MANIFEST_MISMATCH`. | `SPEC-03:193`; `RUNNERS:164`, `:171`, `:219` | `F-…/poc_policy_apply_kind_host_order.py`, `E-…/poc_policy_apply_kind_vs_host_precedence.py` | **Slice E: HIGH; slice F: MEDIUM.** Go raised the same question. The lead re-read RUNNERS:171. Both peers reproduce. |
| **H-8** | **`retain_active` at `eff_h`.** vec:2775 (NDJSON 3027) asserts `contested_burned` for a slot whose only defect is a journal closure left by an evicted halt. The text gives `halted` (SPEC-04:146/:128) or a roster failure (:161). | `SPEC-04:128`, `:130`, `:146`, `:157`, `:161` | `F-…/poc_f09_evicted_halt_contested_burned.py` | **Slice F: MEDIUM.** Both peers reproduce. |
| **H-9** | **Tier-2 witness-strip downgrade.** A presenter can strip the witness from an owner-authored SegWit FIRSTUPDATE and present it as a `LegacyFirstUpdateProof`; the txid is unchanged. Under PROFILE:75 this turns 5 fail-closed refusals into ADMIT: critical `0x15`, `0x13`, malformed SLNK, bad tip value, and non-JCS superseded value. | `PROFILE-artifact-v1.md:67`, `:71`, `:73`, `:75`; `profile-artifact.schema.json:106` | `T-names-tier2-artifact/poc_legacy_proof_witness_strip_downgrade.py` | **Slice T: HIGH.** The reference refuses the stripped page (`TICKET_PROOF_INVALID`; `lead/peer/probe_reference_d01_t03.py`) using a check PROFILE:75 does not state. Spec-level only, and narrow. |
| **H-10** | **`log_root_height` undefined (D23-FIX-07b).** <br>• The durable "below" vector (NDJSON 3053) is ADMIT under one reading and REFUSE under the other. <br>• TEA and warm paths cannot compute the value. <br>• The on-chain vector does not exercise the rule. <br>• No §6 freeze site carries the new `h_seg` scoping. | `SPEC-05:105`, `:110`, `:160`, `:176`, `:199`, `:211`, `:220-225`; `invocation.schema.json:481`, `:488` | `C-…/poc_log_root_height_07b.py`, `T-…/poc_hseg_logseal_root_rule_unisolated.py` | **Slice C: HIGH; slice T: MEDIUM.** Found independently by both slices. |

### 1.3 MEDIUM

| ID | Title | Anchors | PoC |
|---|---|---|---|
| M-1 | The `CONFORMANCE §4.1` normalization text does not match the gate. <br>• The RUNNERS line-1 rule `(v<bare>)` matches 0 times, because the file has ``(`v…`)``. Keeping the backticks gives `ccd82c0e…`; dropping them gives `d2bb0a87…`. <br>• The literal `"$id": "…"` (with a space) in the schema rule misses its own `{"$id":"…"}` golden. <br>• There are legal inputs on which the text and the tool produce different digests. <br>Fails closed: honest attestations would be rejected. | `CONFORMANCE.md:86-94`; `vectors/RUNNERS.md:1`; `verify_rc1_gate.py:64-68`, `:290-377` | `lead/poc_runners_title_normalization.py`; `R-…/poc_normalization_text_vs_tool.py`. Both peers chose to keep the backticks; the Rust REPORT and parallel audit L1 flag the same thing. |
| M-2 | `namecoin_prefix_scripts.positive/negative` need an unstated "SealLink-authoring" parse mode. `negative#nc-noncanonical-drop-drop` (REFUSE) is byte-identical to `consensus_raw_positive#cnamescript-noncanonical-drop-seq` (PASS), and 3–4 REFUSE goldens are consensus-valid CNameScripts. Residue of draft.22 M-12. | `SPEC-02:127`, `:136-138`; `RUNNERS:17`, `:306` | `A-…/poc_namecoin_prefix_parse_mode.py`, `T-…/poc_prefix_scripts_parse_mode.py`, `D-…/poc_cnamescript_dropform_direct_vs_runner.py` |
| M-3 | RUNNERS §5/§6 name paths and fields that the data does not have, so a literal runner either fails or asserts nothing: <br>• trace-02 `majority_disclosure.majority_unix` (the data has `…majority_obj.majority_unix`); a literal runner fails trace-02, or withholds the opening and gets `ORIGIN_STATUS_INCOMPLETE` on ≥3 rows; <br>• `expected_action/criticality/loc_type` (present in 0 of 7 items); <br>• `reg_txid/reg_vout` on `0x13` (the data has `b2_reg_*`); <br>• phantom `*_bad_sig`; <br>• undocumented module gating and `fido2_wire_checks.expected_hosts`. | `RUNNERS:276-279`, `:307`, `:308`, `:338` | `B-…/poc_trace02_majority_path.py`, `B-…/poc_s5_expectation_fields.py`, `A-…/poc_runners_section_vocab_drift.py`, `H-…/poc_runners_wire_section_drift.py` |
| M-4 | The default for an omitted top-level `chain_scope` in `journal_cas_fence`/`replay_journal_tamper` is unstated, and 12 rows depend on it. SPEC-06's "lacking" rule mispredicts 8 of them, including 4 ADMITs. | `RUNNERS:91`, `:256`, `:257`; `SPEC-06:204` | `B-…/poc_omission_defaults_inventory.py` |
| M-5 | The "exhaustive" malformed-harness-input table (residue of draft.22 H-10) misses 2 schema-admitted alternate types used by 4 rows, plus 10 explicit-null inputs. | `RUNNERS:110-115`; runner-contract `:903`, `:6770` | `B-…/poc_h10_residual.py` |
| M-6 | `verify_contract_assents`: the order of coverage vs. semantic per-assent checks is unstated, and 2 rows depend on it (1 new). | `SPEC-05:41`, `:43` | `F-…/poc_contract_assents_coverage_order.py` |
| M-7 | D23-FIX-06 "universal pre-auth zero-journal-mutation": for 5 of the 8 claimed entrypoints the vectors cannot fail, and `issuer_role` has no zero-write assertion at all. | `SPEC-06:204`; `SPEC-03:102`; `CHANGELOG:13` | `F-…/poc_preauth_zero_write_vacuous.py`, `E-…/poc_preauth_vectors_nondiscriminating.py` |
| M-8 | draft.22 M-17 persists: 6 MUST branches in SPEC-04 §6/§6.1 still have 0 vectors. | `SPEC-04:209`, `:210`, `:243`, `:245` | `F-…/poc_spec04_negative_coverage.py` |
| M-9 | A replayed entry that fails wire validation gets two codes: `WIRE_MEMBER` (:212) and `JOURNAL_LOST` (:220). `d10-l9-…` carries 3 schema defects. | `SPEC-06:212`, `:220` | `E-…/poc_replay_wire_failure_code_conflict.py` |
| M-10 | Session `close` +3600 exemption, `close` clock bounds and `extend` +3600 ceiling (D23-FIX-08/09): 0 vectors. | `SPEC-06:182`, `:188`, `:189` | `E-…/poc_session_close_clock_unvectored.py` |
| M-11 | draft.22 M-16 persists: 4 SPEC-06 §2.2 quota MUSTs are unvectored although claimed closed. | `SPEC-06:69`, `:72-73`; `CHANGELOG:21` | `E-…/poc_r22_quota_rules_coverage.py` |
| M-12 | Residue of draft.22 M-17 persists: watermark `label`, framework T_ref fallback, `#` ban. | `SPEC-07:43`; `SPEC-05:46`, `:53`; `SPEC-01:233` | `E-…/poc_r22_undiscriminated_rules.py` |
| M-13 | Catch-up size binding is mostly unpinned: <br>• consistency `first`: 0 proofs catch it; <br>• inclusion `leaf_index`/`tree_size`: 0 proofs catch it; <br>• `reorg_prev_*`: 0 vectors at any of the 5 wire sites. | `SPEC-05:194-197` | `C-…/poc_catchup_binding_d23.py` |
| M-14 | Log MUSTs without a discriminating vector: <br>• Gatekeeper/credential/release TEA (the only Gatekeeper TEA vector also fails other checks); <br>• structured Mode-4 seq 1 `vout 1`; <br>• D23-FIX-03 log-issuer role break; <br>• fraud-path strict stop; <br>• freezes on deeper ancestors. | `PROFILE-artifact:39`; `SPEC-05:157`, `:186`, `:220`, `:225`, `:226` | `C-…/poc_coverage_residues_d23.py` |
| M-15 | draft.22 M-9 is relabelled, not fixed. 12 positives (4 of them new in D23-FIX-02) contain consensus-impossible name transactions. The version-2 positive only lost its `allow_malformed_chain` flag; its chain is unchanged. | `RUNNERS:128`; `SPEC-02:51`; `SPEC-04:234` | `D-…/poc_positive_consensus_impossible_name_txs.py` |
| M-16 | 3 of 6 D22-FIX-03 vectors still do not isolate their boundary; they are byte-identical to draft.22. | `SPEC-04:238`, `:244` | `D-…/regress_d22_poc_fix03_vector_isolation.py` |
| M-17 | The `either_of_2` "no 2-of-2 BranchKeySpec on branch a" MUST has no discriminating vector: its only negative also breaks canonical pair order. | `SPEC-02:97`, `:81`; `SPEC-01:248` | `A-…/poc_either_of_2_rule_not_isolated.py` |
| M-18 | 8 `webauthn-fido2` MUSTs have no discriminating vector: <br>• D23-FIX-07e's own `expected_hosts` default-port and scheme rules; <br>• the allowlist scheme filter; <br>• exact challenge encoding; <br>• fragment; <br>• port syntax; <br>• lowercase origin; <br>• origin→rp_id without `expected_hosts`. | `SPEC-01:74`, `:86`, `:89`, `:90` | `H-…/poc_fido2_remaining_undiscriminated.py` |
| M-19 | Step 9b.2 SSRF branches with no vector: <br>• hex and shorthand IPv4 (named by D23-FIX-07e); <br>• the non-public DNS suffixes; <br>• 10 of 12 forbidden schemes; <br>• uppercase hosts; <br>• hosts over 253 characters. <br>The registry pattern also has no length bound. | `SPEC-01:232-233`; `locator-schemes.json:28-30`, `:39` | `H-…/poc_locator_ssrf_coverage.py` |
| M-20 | Post-custody-break `0x0b` with `h_c < registration_height`: "strictly inert" (SPEC-02:153) and "refuse" (SPEC-02:268, PROFILE:71) both apply, and nothing says which takes precedence. Tier-1/Tier-2 parity is undefined. The reference returns `TICKET_PROOF_INVALID`. | `SPEC-02:145`, `:153`, `:266-268`; `PROFILE-artifact:71` | `T-…/poc_b1_postbreak_hc_below_reg.py`. Same as Go's B1 and the parallel audit's H1. |
| M-21 | `h_seg` is undefined when there are ≥2 custody breaks. Each literal reading breaks a property stated in the same text: either a thief kills a pre-theft credential, or a forged one is admitted. | `SPEC-02:153`; `PROFILE-artifact:68`; `SPEC-05:105`, `:111` | `T-…/poc_hseg_multibreak_ambiguity.py` |
| M-22 | D23-FIX-01 resolves an issuer pin, not a policy entry. Duplicate release-issuer pins are allowed, so the `log_id` lifecycle guard depends on entry order. | `PROFILE-artifact:29`, `:31` | `T-…/poc_release_issuer_duplicate_pin.py` |
| M-23 | The Gatekeeper's "enforcing `custody_broken == false`" on notary and issuer pins has no stated outcome (skip or refuse, and with which code?) and 0 vectors. | `PROFILE-artifact:31`, `:44`; `SPEC-05:139` | `T-…/poc_gatekeeper_custody_unvectored.py` |
| M-24 | 3 ADR *Decision* statements contradict the draft.23 corpus, against a target of zero: <br>• ADR-021:33 requires `link.origin == origin_id` on post-activation updates, but SPEC-04:256 says `{}` MAY omit it; <br>• ADR-037:30 says ">255-block `absent_from_utxo`", but SPEC-02:68 says `CHAIN_UNHEALTHY` beyond 256 blocks; <br>• ADR-037:31 says "110 live verdicts"; the count is 111. | `decisions/ADR-021…md:33`; `ADR-037…md:30`, `:31` | `G-…/poc_adr_decision_d23.py`. The parallel audit's L2 reports the 110 vs 111 count. |
| M-25 | Automatic RC location ranks `rc1` above `rc.2`, and `rc9` above `rc.10`, although both spellings are legal. With rc1 + rc.2, a `v1.0.0` that is a label bump of the **superseded** rc1 passes the verbatim `release.yml` gate, while promotion from the latest rc.2 fails. The gate also accepts duplicate RC numbers (rc1/rc01/rc.1). | `release.yml:113`; `deploy-site.yml:154`; `verify_rc1_gate.py:59`; `CONFORMANCE.md:70` | `R-…/poc_rc_selection_mixed_spelling.py` (G4 ×2). **Slice R: LOW.** |
| M-26 | `--promoted-from` never compares `conformance/traces-regtest/SHA256SUMS` or the trace-07 SPV fixture. A promoted `v1.0.0` passes `--promoted-from`, `--self-check` and `speclint` in each of these cases: <br>• an edited fixture plus a matching `SHA256SUMS` line; <br>• reordered `SHA256SUMS`; <br>• extended `SHA256SUMS`. | `CONFORMANCE.md:70` ("…(plus `conformance/traces-regtest/SHA256SUMS`) MUST carry over verbatim byte-identical"); `verify_rc1_gate.py:696-796` | `R-…/poc_promotion_sha256sums_unpinned.py` (G3 ×3). **Slice R: LOW.** Parallel audit M1. A stated MUST is unenforced; the fixture is supplementary evidence. |
| M-27 | `--promoted-from` / `--self-check` pin only the 4 `artifact_sha256` scripts. 1-byte edits to `speclint.py`, `verify_rc1_gate.py`, `build_security_suite.py`, `build_refusal_matrix.py` and `gen_vectors.py` in the promoted tree pass all three checks. This makes the CHANGELOG's "strictly forbidding Python script edits" and the brief's "1-byte `.py` tool tampering FAIL CLOSED" false for 5 tools. | `CHANGELOG.md:28`; `CONFORMANCE.md:70`; `run_traces_regtest.py:149-158` | `R-…/poc_promotion_tools_unpinned.py` (G3 ×5). **Slice R: LOW.** The CI gate itself runs `origin/main` tools, so the verdict cannot be flipped; this concerns integrity of the released tree and the accuracy of the claim. |

### 1.4 LOW

| ID | Items |
|---|---|
| L-1 | RUNNERS cites "Step 11c" for the terms-text ban, but SPEC-06 numbers it 11b (`A-…/poc_step11c_citation.py`). |
| L-2 | The omission default for `credential.supported_kinds` is unstated; 18 ADMIT rows rely on "all" (`B-…/poc_omission_defaults_inventory.py`). |
| L-3 | The RUNNERS §2.0 default `journal_id` digests contradict their own formula: `75d8b218…`/`022d29a1…` vs the actual `5cf112c0…`/`f7ae9a83…` (`B-…/poc_default_journal_ids.py`). |
| L-4 | Runner-contract type drift and open members: 14 same-name inputs with divergent schemas, untyped `predecessor_chain`, and undefined `target_regex` and `mempool` (`B-…/poc_type_drift.py`). |
| L-5 | RUNNERS text drift with no row impact: regtest `D = 30` missing at :126, `journal=jr`, "silently ignored/rejected", a stage-4 omission (`B-…/poc_runners_text_drift.py`). |
| L-6 | Coverage residuals: the policy-apply (3b) `statement_id` binding, an executor TEA negative, an RFC 7396 null patch, 81 documented keys never used, and 160 step members left undescribed (`B-…/poc_coverage_residuals.py`). |
| L-7 | The CHANGELOG's "strict 1-to-1 traceability" does not hold: 17 of 70 R22-5 IDs are uncited, 4 IDs are cited on unrelated bullets, and fork #6 is untraced (`G-…/poc_changelog_r22_traceability.py`, `B-…/poc_traceability_ids.py`). |
| L-8 | Superfluous consistency proofs: only the `max_seq == 1` case is pinned, and its refusal code is ambiguous (`C-…/poc_superfluous_proof_d23.py`). |
| L-9 | SPEC-05:226 defines a normative check through implementation identifiers (`_verify_rebound_pin`, `ignore_role_break`). An ADMIT vector carries a member that the closed `PredecessorTerminalCheckpoint` forbids (`C-…/poc_editorial_d23.py`). |
| L-10 | A 32-party `seallink-contract/1` with 32-key policies is 71,140 B and cannot fit 65,536 B (at most 29 parties fit). Draft.22 L-17, unchanged (`C-…/poc_contract_32party_cap_d23.py`). |
| L-11 | The ChainView exemption is applied inconsistently: 5 unflagged negatives violate adapter MUSTs by design, while another of the same class is flagged. These are the same 5 as the Go scan and the parallel audit's M3 (`D-…/poc_unflagged_malformed_negatives.py`). |
| L-12 | Step-array timelines still rewrite observed history: 19 cases / 34 transitions, as in draft.22 L-5 (`D-…/poc_step_timeline_rewrite_d23.py`). |
| L-13 | D23-FIX-10 wording overstates: 8 positives lack complete materialized name histories, MTP is harmonized only within snapshots, and 17 negatives stall `floor((b−a)/6)` (`D-…/poc_d23_fix10_claim_scope.py`). |
| L-14 | The SPEC-07 denylist normalization is a Python expression that contradicts its own "ASCII whitespace" prose; 5 inputs diverge (`E-…/poc_migration_denylist_normalization.py`). |
| L-15 | • Bearer-token uniqueness: the enumeration omits expired-but-unclosed sessions (`E-…/poc_bearer_token_uniqueness_scope.py`). <br>• RUNNERS:91 says "ALWAYS defaults unconditionally", which conflicts with the seed's `network`/`genesis` (`E-…/poc_runners91_netgen_scope_wording.py`). <br>• SPEC-06:216 names seed fields that the closed schema lacks (`E-…/poc_recovery_seed_fields_dangling.py`). |
| L-16 | • D23-FIX-08's "SPEC-06 §1.2 `hash_eq`/`range`" item has no counterpart in the corpus (`E-…/poc_hash_eq_range_claim.py`). <br>• D23-FIX-07e traceability: 3 vectors cite a non-existent "SPEC-01 §6.4" and tag `SL-WIRE-007` (`H-…/poc_d23_wire_traceability.py`). |
| L-17 | • D23-FIX-07f vectors do not isolate their rules: F-08 has a stale assent, F-10a an extra 0x13, F-10b no tip+1 case, plus a duplicate guardian. <br>• D23-FIX-02 vectors never meet the new precondition and use impossible name txs (`F-…/poc_d23fix07f_discrimination.py`, `F-…/poc_d23fix02_vectors.py`). |
| L-18 | Draft.22 L-12 is not fixed: <br>• `AvatarRef.bytes` is uint53 vs SL-WIRE-008; <br>• SL-WIRE-011 omits the 0x01/0x02 assent anchoring; <br>• Step 2a/2b precedence. <br>(`H-…/poc_wire_prose_registry_drift.py`, `H-…/poc_step2_trailing_depth_ambiguity.py`) |
| L-19 | Tier-2 minor items: <br>• `<trailing_script_pubkey>` vs the nc28.0 `getAddress()` `pc--` quirk: 5,153 differential scripts, all in the conservative direction (`T-…/poc_cnamescript_nc28_differential.py`); <br>• `final_owner_policy` omission is not isolated; <br>• the NAME_WRITER_UNVERIFIED registry text is incomplete; <br>• the 16384 bound is tested only through a harness knob. <br>(`T-…/poc_final_owner_policy_isolation.py`, `T-…/poc_low_doc_drift.py`) |
| L-20 | • decisions/README and ADR header drift: 15 of 38 Timelines differ from History; a badge; non-normative "Normative Anchors"; the SL-ARTF range; a dangling `D17-H10`. <br>• Governance-text residue: `total_cases`, "JSON stacks", fee competition, precedence clauses. <br>• The README's `mti_v1` list omits `hash160`, and "4-mode … across" covers the 3-mode adapter. <br>(`G-…/poc_readme_index.py`, `G-…/poc_governance_parity.py`, `G-…/repo_counts_d23.py`) |
| L-21 | Evidence and claim residue: <br>• Trace 09 §9.6 (`OP_NOP`-only `CNameScript`) records only `op_nop_txid` plus booleans. Unlike the 19 OP_RETURN txs, its raw tx is not persisted, so the script shape cannot be re-verified from `observed-traces.json`; the generating code at `run_traces_regtest.py:6155-6192` asserts the claimed bytes. <br>• Residue of draft.22 M-28: 566 of 933 ref vectors-only survivors sit in verify/parse/check routines, which the new wording "defensive parse/SPV edge branches" mostly covers (`lead/poc_ref_vo_survivors_in_verifiers.py`). |
| L-22 | rc1-gate and site residue (slice R): <br>• the site builder republishes a Release-downloaded archived HTML/MD verbatim when it matches the `.sha256` from the same Release, without comparing it to the signed tag (`R-…/poc_archived_assets_unanchored.py`; draft.1–20 Releases are mutable, see OPS-5); <br>• non-git CLI mode does not enforce mode `0o100644`; <br>• nothing in the repo reproduces the CHANGELOG's "synthetic triple-check promotion dry-run", and `--self-test` (CI) has no H-1 or BLK-4 controls; <br>• a draft tag without `--skip-if-draft` prints a misleading "Non-draft tag … requires" message. |

### 1.5 OPS (OP-01 posture; ops status, not protocol defects)

| ID | Observation (live GitHub API, 2026-12-06 ~22:20Z) |
|---|---|
| OPS-1 | **The draft.22 OPS-1 deploy failure is fixed.** `release.yml:421` passes `secrets: inherit`. Release run `47698397703` was all green, including `Deploy seallink.org to Cloudflare Pages` (21:35:53Z–21:36:19Z), and CI `main` run `47698356715` was all green. |
| OPS-2 | Ruleset "Protect main" (`~DEFAULT_BRANCH`, active): <br>• deletion and non-FF are blocked, and commits must be signed; <br>• PRs need **0** approvals (`require_extra_approval_for_unattributed_changes: true`); <br>• required checks are `Spec Lint, Draft 2020-12 Schemas, Vectors & Bundle Check` and `Portable Verifier Aggregate Floor Gate` (renamed per D23-OPS-02 to match the job), with strict policy off; <br>• the full-mode mutation jobs are not required. <br>This matters for H-1 and BLK-4: `origin/main:conformance/implementer-signers` is the gate's trust root. |
| OPS-3 | Ruleset "Protect immutable release tags" (`refs/tags/v*`): creation, update, deletion, non-FF, required signatures, linear history. Bypass actors are not visible to this token (`current_user_can_bypass: never`). Slice R N-1: tag pushes run the **tagged commit's** workflow files, so the `rc1_gate` isolation is trustworthy only because v* tag creation is restricted here. |
| OPS-4 | Environment `production`: only a custom `v*` tag policy; no required reviewers, no wait timer, `can_admins_bypass: true`. |
| OPS-5 | Releases: draft.21, draft.22 and **draft.23 are `immutable: true`**; draft.1–draft.20 are `immutable: false`. draft.17 has no Release, and draft.1 is not archived on the site (404, outside the brief). |
| OPS-6 | • Edge: stdlib `Python-urllib` gets `403 error code: 1010`, a Cloudflare browser-signature rule, outside the brief's UA list. There is no HSTS header; CSP and `nosniff` are present. <br>• Commit `945e99c` is signed by the bot key `SHA256:63rp3DJz…` (GitHub `verified: true`), which is not in `ALLOWED_SIGNERS`. That is now consistent with `ALLOWED_SIGNERS:1` ("signed annotated release tags (v*)"), so the draft.22 OPS-7 wording conflict is fixed. |

---

## 2. Triple-check `v1.0.0-rc1 → v1.0.0` promotion dry-run and rc1-gate proof

**Setup** (slice R, cross-checked by the lead).
- **Clones:** fresh `git clone file://…` clones checked at `945e99c` / `5aa98fec`, with "origin" simulated by local bare repos. Only synthetic SSH keys were used, and nothing was pushed.
- **Synthetic trees:**
  - `v1.0.0-rc1` and `v1.0.0-rc.1`: a label bump of the 41 files (plus GUIDE-01, the vectors' `"version"` and the tool `VERSION` constants), with emulated regtest provenance.
  - `v1.0.0`: a **label-only** bump of the rc1 commit.
- **Byte identity:** vectors, `observed-traces.json`, `SHA256SUMS` and tools are byte-identical between the RC and the final tree. An independent line diff shows rc1 → final differs on exactly 113 label lines across 41 files.

| Group | Scenarios | PASS as expected | FAIL closed for the intended reason | Observations | UNEXPECTED → finding |
|---|---|---|---|---|---|
| G0 §4.1 framing vs text | 32 | 27 | 0 | 0 | 5 → M-1 |
| G1 live workflows (verbatim `run:` blocks) | 18 | 18 | 0 | 0 | 0 |
| G2 per-tag gate matrix (`v1.0.0-draft.23`, `v1.0.0-rc1`, `v1.0.0-rc.1`, `v1.0.0`) | 359 | 24 | 327 | 8 | 0 |
| G3 promotion / triple-check / tampering | 203 | 34 | 160 | 1 | 8 → M-26 ×3, M-27 ×5 |
| G4 tag classification, RC selection | 38 | 34 | 0 | 2 | 2 → M-25 |
| G5 workflow negatives | 18 | 1 | 16 | 1 | 0 |
| G6 signer grammar / key independence | 77 | 8 | 57 | 3 | 9 → H-1 ×6, BLK-4 ×3 |
| G7 jsonschema, corpus integrity | 39 | 4 | 31 | 4 | 0 |
| **All** | **784** | **150** | **591** | **19** | **24** (all mapped; 0 harness artifacts) |

**Positive paths.**
- **G1 W0 (live `release.yml` `rc1_gate` on an SSH-signed `v1.0.0-rc1`, with origin/main `implementer-signers`):** PASS.
  - The canonical NDJSON emitted live by the staged origin/main `speclint` is `214c7a03…`, 3,261 rows.
  - Distinct Go and Rust attestations (11-field JCS payload + `ssh-keygen -Y sign -n seallink-rc-attestation-v1`) are accepted.
- **G1 W1 (live final path):** `v1.0.0` automatically locates `v1.0.0-rc1` and verifies it with `git tag -v` against origin/main `ALLOWED_SIGNERS`. It then runs the embedded-name check, the ancestry check, a worktree checkout, and `--promoted-from --promoted-from-tag`. **PASS.**
- **G1 W2–W4:** the `deploy-site.yml` build job passes for workflow_call, for dispatch from main, and for dispatch with version=rc1. The draft-tag skip also passes.

**Triple-check on the verbatim promoted `v1.0.0`** (G3 TC, plus G1 W1 live): **`speclint --strict --require-jsonschema` PASS + `run_traces_regtest.py --self-check` PASS + `verify_rc1_gate.py --promoted-from` PASS**. `vectors/*.json` and `observed-traces.json` are byte-identical to the RC.

**Must-fail controls**:

- **41/41** single-byte flips outside label fields in the 41 normative files fail closed.
  - Promotion-only mode catches 41/41, and so does the full gate with fresh, valid attestations.
  - `--self-check` alone catches 17/41.
- **10/10** flips across the 9 vector files and `observed-traces.json` fail closed in the gate; `--self-check` alone catches 1/10.
- **14 label-position probes** fail closed, including vectors `"version"` and traces `spec_version` relabelled at final.
- **RC manifest defects** fail closed: absent, symlinked, array, object, wrong content, wrong NDJSON, wrong total, bad signatures, foreign keys, wrong tag, self or draft root (R01–R12).
- **1-byte `.py` tampering** of the 4 `artifact_sha256` scripts is caught by `--self-check` (4/4). **The 5 other gate and linter tools are not caught (M-27).**
- **Corpus integrity** (G7) fails closed in every case:
  - a missing or extra normative file, or a 17th schema;
  - committed file or directory symlinks, and working-tree symlinks;
  - mode `100755` (normative and vector) and gitlink `160000`;
  - an untracked or git-ignored pinned file;
  - case-variant renames and duplicates;
  - `core.symlinks=false`, `.gitattributes eol=crlf`;
  - an extra or untracked vector.
- **Missing `jsonschema` fails closed** (G7 J1–J3): a bare venv and `-I -S` both refuse a **valid** manifest. System 3.14 `-I` (Debian jsonschema 4.19.2) validates.
- **BLK-7 signer controls** (G6): 57 fail closed. These cover:
  - wildcards `*`/`?` and `!` negation, comma lists, quoted-option decoys;
  - `cert-authority`, `valid-after/before`, extra options;
  - 25 control bytes, non-ASCII/BOM, certificate key types;
  - type/blob mismatch, bad base64, trailing blob bytes;
  - release-key reuse, and one key or one principal used for both languages;
  - an RSA non-minimal-mpint alias.

  **Six fail open: the VT/FF/FS/GS/RS/CR hidden line (H-1). Three fail open: the sk-encoding aliases (BLK-4).**
- **Workflow negatives** (G5, 16/16 fail closed):
  - a final tag without an RC, in both workflows;
  - a normative change vs the RC, in both workflows;
  - an RC with the wrong signer, not on main, replayed, or without a manifest;
  - a newer RC with changes;
  - a final not on main, with the wrong signer, or replayed;
  - a malicious tag `speclint`, which never runs while the staged gate stays untouched;
  - deploy TOCTOU.
- **Zero-tag-exec isolation** (G1 W0): canaries were planted in every tracked `.py` of the tag, plus 22 shadow modules (`json`, `re`, `hashlib`, `subprocess`, `sitecustomize`, `usercustomize`, `jsonschema`, …) at the tag root and in `tools/`. **0 fired.** Static checks of every step up to the verdict hold 37/37:
  - actions pinned by SHA, no cache, `persist-credentials: false`;
  - `pip --require-hashes` from `${RUNNER_TEMP}` (origin/main), with all Python run as `-I`;
  - ancestry checked before checkout;
  - `secrets: inherit` (`release.yml:421`) and the D23-OPS-02 job name.
- **Tag spellings** (G4): 25 spellings (`RC1`, `rc01`, `rc.1`, `draft.23.1`, `draft.rc1`, `+meta`, `rc1-hotfix`, non-ASCII digits, …) are classified consistently across the tool, both workflows, `--self-check` and the publish flag. **Exception:** RC auto-selection with mixed spellings (M-25).

**Precondition for rc1, not a defect.**
- `origin/main:conformance/implementer-signers` and `conformance/independent-verification.json` do not exist at `945e99c`.
- The Go payload is unsigned, and the Rust payload is unsigned and records `status: "fail"`.
- A `v1.0.0-rc1` tag pushed today would therefore fail closed in the gate (cf. the parallel audit's B2).

---

## 3. Empirical verification log

### 3.1 Identity and setup
- **Clone and branch:** fresh `git clone https://github.com/relux-works/seallink-spec.git`, with the branch created at the tag. The tag signature, commit and tree were verified (see the header table).
- **Twin sessions:** two `agy` sessions and one `codex` session ran the same brief in the shared checkout `/home/agent/seallink-spec`, each with its own mutation audit, and the load average reached about 38 on 12 cores. This audit therefore used its own clone and worktrees (`-run`, `-vo`, `-probe`), with mutation temp copies on disk under `…-tmp/`.
- **Commit signature:** see OPS-6.

### 3.2 Scope 1: clean-room implementability and coherence of the 41 normative files

| Brief check | Result | Evidence |
|---|---|---|
| A blind team reproduces all 3,261 rows from RUNNERS + `vectors/*.json` | **Row layout: yes.** <br>• Slice A's generator reads only RUNNERS and the vectors. It matched `214c7a03…` byte-for-byte on its first run: 0 missing, extra, value or order diffs. <br>• 137 rows are decided by RUNNERS text alone, 3,015 from named vector fields, and 0 are undetermined. <br>**Verifier semantics: no.** <br>• Rust (3,259/3,261) diverges on the 2 rows of BLK-1/BLK-2. <br>• Six more row families contradict the text, though both peers reproduced them by inference (H-3 … H-8). | `A-…/derive_ndjson.py`, `lead/peer/triangulate_peer_ndjson.log` |
| Direct-suite goldens re-derived from SPEC/registry text | wire 165/165, ledger 100/100, constraints 68/68. The namecoin prefix-script goldens need the unstated authoring mode (M-2). | `A-…/derive_*_goldens.py` |
| The 4 attestation digests from the 41 files + vectors + `SHA256SUMS` only | • `normative_tree` `67e4bef9…`, `vectors_tree` `602c1d5c…` and `live_traces` `2d301e2d…` (= `SHA256SUMS:1`) are exact. <br>• `normative_content` `ccd82c0e…` comes out only if the RUNNERS line-1 backticks are kept, which the §4.1 text does not say (M-1). <br>• Tool-normalized bytes equal clean-room-normalized bytes for 41/41 files, and normalization changes the backslash count in 0 files. | `lead/digests_from_text.py`, `lead/backslash_check.log`, `lead/poc_runners_title_normalization.py` |
| `CONFORMANCE §4.1` byte framing + mini-golden `34687cd6…`, zero stray backslashes | • The mini-golden leaves `667bcef1…` and `0895f8d5…` and the 2-line manifest reproduce `34687cd653dd705ace1fb25fbc75837cc84a53a844a8ac77dd819d2adfda064a`. <br>• The 11-field attestation golden (`4dda6b71…`) verifies with `ssh-keygen -Y verify`. <br>• G0 checks 41 files × 4 tags, and the backslash count is unchanged in every case. | `lead/digests_from_text.py`; `G-…/check_conformance_golden.py`; `R-…/rc1_gate_dryrun_results.json` (G0) |
| `SPEC-05:195(v)` RFC 9162 initializer | **Fixed.** The literal draft.23 text matches 16/16 vectors, 31/31 embedded proofs and 8,064/8,064 generated proofs; the draft.22 wording fails 4/16. Rule (i) handles `first=0` correctly. | `lead/regression_d22/poc_spec05_rfc9162_init_d23_text.py`, `A-…/check_rfc9162_d23fix08.py`, `C-…/run_rfc9162_d23.py` |
| `SPEC-00 §5.1(5)` vs `CONFORMANCE.md §4` promotion parity | The core rules are identical: the rc(N+1) trigger, which digests are invalidated, and the errata carve-out (draft.22 M-2 fixed). Residue is in L-20; the structural problem is H-2. | `G-…/poc_governance_parity.py` |
| `OPEN-QUESTIONS.md:21` | Now names the 41-file corpus + vectors + `SHA256SUMS` and both normative digests, and defers to CONFORMANCE §4. The three corpus enumerations (RUNNERS:8, OQ:21, CONFORMANCE:64/77-78) agree. | `G-…/FINDINGS.md` §2 |
| Closed `JournalSeed` / `ChainView` / `LogCtx` / `NameHistoryCursor` with `custody_broken` | All are closed. `NameHistoryCursor` has 11 required members, including `custody_broken: boolean`. All 43 cursor instances carry it, and `true` occurs on 3. Prose equals schema for 18 nested objects. | `B-…/b_verified_clean_checks.py`, `b_nested_prose_parity.py` |
| `RUNNERS §2–§7` MatrixCase & SecurityCase key parity | **Exact.** <br>• 0 keys used but undocumented. <br>• 0 documented keys rejected by the schema (draft.22 had 66 for MatrixCase). <br>• "Required" equals schema `required` for 58/58 branches. <br>• All 2,903 cases and all trace states validate against the closed runner contract. | `B-…/b_s4_inventory.py`, `b_validate_vectors.py` |
| Negative signature-math and FIDO2 challenge-binding coverage in `wire-jcs-and-hashes.json` | **Present.** <br>• p256, ssh-ed25519 (including a real wrong-namespace SSHSIG), fido2-es256 and fido2-eddsa each have an equation-only negative that flips to PASS under a verifier that skips the signature equation. <br>• The challenge-binding negative is valid in every other respect. <br>• Residue: Ed25519 equation negatives exist only at the primitive level; 8 other FIDO2 MUSTs lack discriminating vectors (M-18); RUNNERS:277 points to the phantom `*_bad_sig` (M-3). | `H-…/sig_inventory.py`, `verify_isolated_negatives.py`, `fido2_must_matrix.py` |
| ALL 38 ADRs + `decisions/README.md`: zero contradicting *Decision* lines | **Not met: 3 remain** (M-24). All 7 draft.22 items are fixed. 1,034 atomic claims checked. | `G-…/poc_adr_decision_d23.py` |
| Zero broken local links, including `GUIDE-01:40` | **Met.** 425 links (418 local) across 75 tracked `.md` files, 0 broken. `GUIDE-01:40 → ADR-017…#consequences-and-trade-offs` resolves on GitHub and on seallink.org. | `G-…/check_links.py` |

### 3.3 Scope 2: local execution, `ChainView` physical coherence, mutation audit

| Check | Result | Evidence |
|---|---|---|
| Hash-seed probe | `PYTHONHASHSEED=1` → `hash("seallink") = 297174756250552625`; `=42` → `-1413514254437344078` | `lead/runs/seed_probe.txt` |
| `PYTHONHASHSEED=1 python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson` | exit 0, `PASS: 0 errors.`, 3,261 rows, `214c7a03…`, 1:32.5 wall | `lead/runs/speclint_full_seed1.*` |
| `PYTHONHASHSEED=42 … --vectors-only --emit-ndjson` | exit 0, `PASS: 0 errors.`, byte-identical (`cmp`), 1:15.3 wall. The banner now reads "verifier meta-mutations skipped (--vectors-only)". | `lead/runs/speclint_vo_seed42.*`, `lead/runs/ndjson.sha256` |
| NDJSON invariants | • Every line is canonical sorted-key compact JSON with exactly 5 members. <br>• 0 REFUSE⇔code violations, 0 duplicate (suite, id), suite blocks sorted. <br>• Verdicts: REFUSE 2276, ADMIT 613, PASS 156, ADMIT_AUTONOMOUS 127, ADMIT_WARD 79, FAIL 8, UNCERTAIN 2. <br>• **0 contradictory `ok=true` rows** across 2,903 expectation-bearing cases. | `lead/runs/ndjson_vs_expected_security_matrix.log`, `lead/runs/canonical_full_seed1.ndjson.gz` |
| Physical coherence: independent clean-room checker over 2,675 snapshots | Scope: every positive and every non-exempt negative (21 exempt, all REFUSE). All the brief's categories are clean: <br>• 0 competing confirmed spends, including name-history prevouts; <br>• 0 `spent_by_txid` vs `inputs[]` contradictions; <br>• 0 `vout` collisions; <br>• 0 parent-above-spender height inversions; <br>• 0 heights above the tip; <br>• **0** `firstupdate_self_funded` mismatches (9,316 flags; 9,063 verified against materialized txs); <br>• 0 bare `opreturn_hex`; <br>• 0 contract seals funded after assent (221 pairs); <br>• 0 stale observation brackets outside the designed `CHAIN_TIP_STALE`/`CHAIN_CLOCK_ERROR` negatives; <br>• **0 positive `allow_malformed_chain`**. <br>The R22-7 checker re-run also reports 0. Residue outside the brief's ten categories: H-5, M-15, L-11, L-12, L-13. | `D-…/physical_checker.py`, `checker_selftest.py` (14/14), `run_r22_7_checker.log` |
| `conformance/floor.json` is closed | • 72/72 variants fail closed in `mutation_audit.py` (`--list-sites`, full and vectors-only). These include the unknown top-level keys `min_foo`, `mutation_min_kill_pct_override` and `$schema`, and the deletion of each of the 15 required top-level keys. <br>• `speclint` also fails closed: `ERROR: conformance/floor.json: unknown top-level keys ['min_foo']`, exit 1. | `lead/probe_floor_json.py`, `.log`, `lead/probe_floor_unknown_key_speclint.log` |
| Mutation in CI (`main` run 47698356715 and Release run 47698397703; all 16 jobs each) | **Full mode: 5,220/5,220**, with 0 exceptions and 0 timeouts in every job: <br>• verifier 1410/1410, 898/898, 423/423, 1050/1050; <br>• ref 504/504, 186/186, 322/322, 249/249; <br>• adapter 39/39, 63/63, 76/76. <br>**Vectors-only:** <br>• verifier 784/898, 895/1050, 388/423, 1082/1410 = **3,149/3,781 = 83.28%** (0 exceptions, 0 timeouts; floor 83.0); <br>• ref **328/1,261 = 26.0%** (35 exceptions, 0 timeouts; floor 25.5). The 0-exception claim is made only for the verifier. | `lead/ops/{release_47698397703,ci_main_47698356715}/job_*.log` |
| Mutation run locally on this host | **Vectors-only, `--target all --mode all --strict-semantic --vectors-only --workers 4`:** exit 0, 1:14:37 wall. Verifier **3,149/3,781 (83.28%)**, 0 exceptions, 0 timeouts: boundary 388/423, logic 895/1050, refusal-return 1082/1410, wrong-code 784/898. Ref **328/1,261 (26.0%)**, 35 exceptions, 0 timeouts: boundary 100/322, logic 75/249, refusal-return 113/504, wrong-code 40/186. **The not-killed mutant set is identical to CI's** (1,495/1,495 unique tuples, 0 differences). **Full mode, `--target all --mode all --strict-semantic --min-kill-pct 100 --workers 6`:** exit 0, 1:33:17 wall. **5,220/5,220 (100.0%), 0 exceptions, 0 timeouts, 0 survivors**: verifier 3,781/3,781, ref 1,261/1,261, adapter 178/178. All 11 target × operator cells equal CI and the `floor.json` `mutation_min_sites` (verifier 1410/898/423/1050, ref 504/186/322/249, adapter 39/63/76). The unmodified-tree baseline guard passed: `mutation_audit.py` returns 1 before any mutant if it fails, and this run completed with exit 0. | `lead/runs/mut_vo.{json,stdout}.gz`, `lead/runs/mut_vo_vs_ci_survivors.log`, `lead/runs/mut_full.{json,stdout}.gz`, `lead/runs/mut_full_summary.log` |
| `conformance/traces-regtest/` | • `sha256sum -c SHA256SUMS` OK ×2. <br>• 21/21 `artifact_sha256` match the on-disk bytes, and 21/21 `artifact_content_sha256` were recomputed with the §4.1 normalization (tag `v1.0.0-draft.23`). <br>• 19/19 raw txs each carry exactly one SLNK `OP_RETURN` whose action byte equals its key; txids were recomputed; the set equals the 19 non-reserved registry actions; 78 txs in all. <br>• `final_tip_height` 1375, 1436.12 s, node `/Satoshi:28.0.0/`; README counts verified. <br>• The Trace 09 §9.6 `OP_NOP`-only record is present (txid, `testmempoolaccept_allowed: true`, `history_truncated: false`), but the raw tx is not persisted (L-21). <br>• `--self-check` PASS in CI and on R's promoted trees. | `lead/check_traces_evidence_d23.py`, `.log` |
| `conformance/p2a-regtest/` | `sha256sum -c` OK ×3. The tree `2e513a722d7f0cd900a13aece0f31289349f2a5b` is identical from draft.18 to draft.23 and was last touched in draft.2 (`4ff84e2`). | inline (LEAD-LOG) |

### 3.4 Scope 3: rc1 gate, workflows, live supply chain, OP-01
- **rc1 gate, triple check, workflow isolation:** see §2.
- **Release.**
  - `v1.0.0-draft.23` is `immutable: true`, prerelease, published 21:32:09Z.
  - `.md`: 1,628,898 B, `bc187f93ad610705a3bfa7ddee2d6b90c588f6d546d5b938ff2fa01d6da22b34` (matches the brief).
  - `.html`: 2,226,390 B, `83e963fa95f91efcfbf1b7b0e289cebd311fa48362b7b29849225016dc114361`.
  - Both `.sha256` assets are present.
  - A local `tools/build_bundle.py --version v1.0.0-draft.23` rebuild is byte-identical.
- **seallink.org** (snapshot 22:21:04Z, 153 requests; `lead/live/live_parity_draft23.{json,log}`):
  - The current bundle `.md`, `.html` and both `.sha256` files are byte-identical to the Release.
  - 17/17 schemas (versioned `$id` URLs and `/schemas/` aliases) and 10/10 registries are byte-identical to the tag. All 38 ADR pages are served.
  - **0 injection markers in 64 HTML bodies.**
  - Archives: draft.2 `.md`, and draft.3–draft.22 `.md` + `.html`, are at parity. draft.17 has no Release to compare against, and draft.1 returns 404 (never archived; outside the brief).
  - UA matrix: curl, Chrome/131, python-requests/2.32.3, Go-http-client/1.1 and reqwest/0.12 get 200 on `/`, on the bundle and on a schema.
- **OP-01:** see §1.5.

---

## 4. Peer triangulation

| Source | Result |
|---|---|
| `audit/draft23-cleanroom-go@21e0bb1` (impl `e8ea107`, go1.25.14) | • Status `pass`; NDJSON `214c7a03…` (3,261/3,261, byte-identical); all 4 digests equal; unsigned 11-field payload. <br>• Its own findings: B1 post-break precedence (= M-20), RUNNERS:277 and RUNNERS:307 (M-3), policy-apply order (H-7), 5 unflagged negatives (L-11). |
| `audit/draft23-cleanroom-rust@b4a67f4` (impl `09f37c4`, rustc 1.91.0) | • Status `fail`; NDJSON `88c4ad04…` (3,259/3,261). <br>• All 4 digests equal; it reaches `ccd82c0e…` by keeping the backticks, and flags that rule as editorial. <br>• Its 2 failing rows are BLK-1 and BLK-2. It passed every custody/`h_seg`, TEA, token and FIDO2 control. |
| Parallel non-Claude audit `audit/draft23-cold-pre-rc1@f5edc0e` | • Verdict NO-GO. <br>• Its B1 is the same 2 rows (= BLK-1/BLK-2). Its B2 notes that no signed dual attestation exists yet (§2 precondition). <br>• Mapping of its other findings: H1 = M-20, M1 = M-26, M2 = M-3, M3 = L-11, L1 = M-1, L2 = M-24/M-3, L3 = H-1. |
| Lead `triangulate_peer_ndjson.py` | Both peers share the canonical (suite, id) order for all 3,261 rows. Only rows 883 and 3051 differ, and only for Rust. |

Trend from draft.22 to draft.23: Go went from 3,143/3,148 to **3,261/3,261**, and Rust from 3,144/3,148 to **3,259/3,261**.

---

## 5. Regression of the draft.22 lead report (R22-5, 70 IDs)

| ID | Status at draft.23 | Evidence |
|---|---|---|
| BLK-1 (origin_status skips observation) | **FIXED** | Row 1592 has tip age 0, and a header-stale variant gives `CHAIN_TIP_STALE`; 426 rows re-derived (`lead/regression_d22/*.d23.log`, `F-…/scan_chain_obs.py`) |
| BLK-2 (self-funded flag vs tx) | **FIXED** | Genuine NAME_NEW prevout; 9,316 flags coherent (`D-…`) |
| BLK-3 (Tier-2 `tip_value_validated` after transfer) | **FIXED** | The expected cursor is now `false`; 167/167 Tier-2 rows derive (`T-…/run_t2.py`) |
| BLK-4 (JournalSeed `chain_scope` default) | **FIXED for its rows**; new contradiction → H-4 | Both rows now carry an explicit `null`; in the reference, omitted ≡ the RUNNERS:91 default (`lead/peer/probe_chain_scope_omitted.py`) |
| BLK-5 (inert same-block veto) | **FIXED** | Fixture rebuilt and SPEC-04:256 sentence added; dropping the inert update no longer matters (`lead/regression_d22/poc_peer_2051_activation_veto.d23.log`) |
| BLK-6 (compact-TEA false ADMIT) | **PARTLY**: TEA path fixed; warm path → BLK-3 | `C-…/poc_blk6_tea_variants_d23.py`, `C-…/poc_warm_interior_ancestor_bypass.py` |
| BLK-7 (gate signer parser → one key for both languages) | **PARTLY**: wildcards, decoys, `cert-authority` and comma lists now fail closed, and OpenSSH verifies a sanitized single-key file; but sk aliases (BLK-4) and separator bytes (H-1) still fail open | `R-…` (G6) |
| H-1 (RFC 9162 rule (v)) | **FIXED** | 16/16 |
| H-2 (coherence claim) | **FIXED for the 9 listed invariants** | `D-…` |
| H-3 (no equation-only negatives) | **FIXED** (Ed25519 primitive-only) | `H-…` |
| H-4 (FIDO2 MUSTs incl. challenge) | **FIXED for the 7 named**; 8 others → M-18 | `H-…` |
| H-5 (recovery fence clearing) | **FIXED** | `E-…` 17/17 |
| H-6 (`replay_journal_tamper` rows) | **PARTLY** → M-9 | `E-…` |
| H-7 (contract-seal code map) | **FIXED** | `F-…` |
| H-8 (no-resurrect rule) | **FIXED** | `F-…` |
| H-9 (bearer foreign env collapse) | **FIXED** | `E-…` |
| H-10 (harness-input codes) | **PARTLY** → M-5 | `B-…` |
| H-11 (tag-controlled code before gate) | **FIXED** (0 canaries; static 37/37); workflow-file provenance → OPS-3 note | `R-…` (G1 W0, G5 N12) |
| M-1 (digests undefined) | **PARTLY** → M-1 | lead, `R-…` |
| M-2 (SPEC-00 vs CONFORMANCE) | **FIXED** (residue L-20; new H-2) | `G-…` |
| M-3 (Ed25519 identity-key code) | **FIXED** | `A-…`, `H-…` |
| M-4 (prefix retention below TEA) | **FIXED** | `C-…` |
| M-5 (catch-up binding) | **PARTLY** → M-13 | `C-…` |
| M-6 (1 MiB bounds) | **FIXED** | `C-…` |
| M-7 (TEA outside `log_checkpoint`) | **PARTLY** → M-14 | `C-…` |
| M-8 (Mode-4 `vout 1`) | **PARTLY** → M-14 | `C-…` |
| M-9 (flag on positive / impossible txs) | **NOT FIXED** (relabelled) → M-15 | `D-…` |
| M-10 (OP_RETURN authority) | **FIXED** | `D-…` |
| M-11 (CNameScript vs nc28.0) | **FIXED** (0 divergences in 400,010 scripts) | `T-…` |
| M-12 (D22-FIX-03/-06 isolation, parse mode) | **PARTLY** → M-2, M-16 | `A-…`, `D-…`, `T-…` |
| M-13 (`pending_override`) | **FIXED** | `F-…`, `E-…` |
| M-14 (pre-auth zero mutation) | **PARTLY**: now core text, but the vectors are vacuous → M-7 | `E-…`, `F-…` |
| M-15 (durable SEAL_SPENT closure) | **FIXED** | `E-…` |
| M-16 (quota MUSTs) | **NOT FIXED** → M-11 | `E-…` |
| M-17 (SPEC-04 MUST branches) | **NOT FIXED** → M-8, M-12 | `F-…`, `E-…` |
| M-18 (`guardian_approvals` non-ward) | **FIXED** | `F-…` |
| M-19 (seal MTP ≤ assent) | **FIXED** | `D-…`, `F-…` |
| M-20 (`init_verifier` codes) | **FIXED** | `B-…`, `F-…` |
| M-21 (policy-apply checks) | **PARTLY** → H-7, L-6 | `B-…`, `E-…`, `F-…` |
| M-22 (harness grammars) | **PARTLY** → L-4 | `B-…` |
| M-23 (fail-closed paths without vectors) | **FIXED** | `B-…`, `E-…` |
| M-24 (ADR Decision lines) | **PARTLY**: 7/7 fixed, 3 new → M-24 | `G-…` |
| M-25 (draft-tag detection) | **FIXED** (unified regex; 25/25 spellings consistent); new RC-ordering issue → M-25 | `R-…` (G4) |
| M-26 (corpus not pinned) | **FIXED** (pinned 41/9 at mode 100644; G7 all fail closed) | `R-…` (G7) |
| M-27 (`--promoted-from` gaps) | **FIXED** (mandatory re-verified RC manifest; R01–R12 fail closed); new SHA256SUMS/tools gaps → M-26, M-27 | `R-…` (G3) |
| M-28 (ref vectors-only explanation) | **PARTLY** → L-21 | lead |
| L-1 (row schema 6th member) | **FIXED** | `A-…`, `B-…` |
| L-2 (RUNNERS §5 drift) | **PARTLY** → M-3 | `A-…`, `B-…` |
| L-3 (runner-contract drift) | **PARTLY** (keys fixed; types → L-4) | `B-…` |
| L-4 (superfluous proof) | **PARTLY** → L-8 | `C-…` |
| L-5 (timeline rewrites) | **NOT FIXED** → L-12 | `D-…` |
| L-6 (RUNNERS §3.3 rows) | **FIXED** | `B-…`, `E-…` |
| L-7 (origin_status outcome values) | **FIXED** | `F-…` |
| L-8 (docs/links) | **PARTLY** (link fixed; index drift → L-20) | `G-…` |
| L-9 (corpus enumerated 3 ways) | **FIXED** | `G-…` |
| L-10 (FIDO2 session-open bounds) | **FIXED** | `E-…`, `H-…` |
| L-11 (attestation contract vs schema) | **FIXED** | `H-…`, `R-…` |
| L-12 (SPEC-01 lists vs schema) | **NOT FIXED** → L-18 | `H-…` |
| L-13 (implementation line numbers in vectors) | **FIXED** (0 `L\d{3,5}`; 165 notes still name private helpers) | `A-…`, `G-…` |
| L-14 (`coinbase_branch` ≤ 1024) | **NOT FIXED** (documented design) | `T-…` |
| L-15 (gate skips schema without jsonschema) | **FIXED** (G7 J1–J3 refuse a valid manifest) | `R-…` |
| L-16 (vector labels under promotion) | **FIXED / by design**: CONFORMANCE:70 now requires verbatim RC labels, and the gate enforces it | `R-…` (LBL probes) |
| L-17 (32-party contract cap) | **NOT FIXED** → L-10 | `C-…` |
| OPS-1 (draft.22 deploy failure) | **FIXED** | OPS-1 |
| OPS-2…OPS-6 | Posture unchanged | §1.5 |
| OPS-7 (commit-signing wording) | **FIXED** (`ALLOWED_SIGNERS:1` is now tag-scoped) | OPS-6 |

---

## 6. Scorecard (component at `945e99c`)

| Component | Verdict | Basis |
|---|---|---|
| Restricted JCS, hashes, signature core (bip340/p256/ed25519/ssh-ed25519) | **Verified Clean** | 165/165 wire goldens; equation-only negatives present; 27/27 KATs |
| `webauthn-fido2` module | **Minor Issue** | M-18 (8 MUSTs not discriminated) |
| Wire pipeline Steps 1–10, registries, closed schemas | **Minor Issue** | H-6 (sig-entry pk typing), M-19, L-18 |
| SPEC-02 ledger, CNameScript, observation | **Minor Issue** | 0 divergences from nc28.0; H-5, M-2, M-15, M-20, M-21 |
| Tier-2 SPV / artifact Gatekeeper | **Needs Fix** | H-9 (witness strip), M-22, M-23; 167/167 rows derive |
| SPEC-03/04 identity, origin, guardianship | **Needs Fix** | H-3, H-7, H-8, M-6, M-8 |
| SPEC-05 `0x14` logs / TEA / fraud | **Broken** | BLK-2, BLK-3, H-10, M-13, M-14 |
| SPEC-06/07 grants, sessions, journal, migration | **Needs Fix** | BLK-1, H-4, M-4, M-9 … M-12 |
| Runner contract (RUNNERS + runner-contract schema) | **Needs Fix** | BLK-1 (omission defaults), M-3, M-4, M-5; key parity exact |
| Vectors / physical coherence | **Minor Issue** | 9/9 invariants clean; H-5, M-15, L-11 … L-13 |
| Canonical NDJSON reproducibility | **Broken** | Rust 3,259/3,261 (BLK-1, BLK-2) |
| Attestation digest spec (§4.1) | **Minor Issue** | M-1 (fails closed) |
| rc1 gate (`verify_rc1_gate.py`) | **Broken** | BLK-4, H-1; otherwise 591 must-fail scenarios fail closed |
| Promotion (SPEC-00 §5.1(5) / CONFORMANCE §4 / workflows) | **Needs Fix** | H-2, M-25, M-26, M-27; triple check, 41/41 flips and zero-tag-exec hold |
| Mutation audit + `floor.json` | **Verified Clean** | 5,220/5,220; 83.28% / 26.0%; floor closed (72/72 + speclint) |
| Regtest evidence (`traces-regtest`, `p2a-regtest`) | **Verified Clean** | 21+21 digests, 19/19 actions, p2a untouched (L-21 evidence nit) |
| Release + site supply chain | **Verified Clean** | immutable Release, byte-identical site, 0 injection, archives at parity (L-22) |
| ADRs / guide / links | **Minor Issue** | M-24 (3 Decision lines), L-20; 0 broken links |

---

## 7. Minimal fix list to reach GO

1. **BLK-1.**
   - State in RUNNERS §2.0/§4 that an omitted host payload (`raw_input_hex`, `raw_body_hex`, `raw_brief_hex`, `raw_message_hex`) or `executed_resource_path` for a digest-bound action refuses `INVOKE_CONSTRAINT_FAILED`.
   - Supply real bytes and paths in vec:631 step 1 and vec:2799.
   - Make the reference fail closed on `None`.
2. **BLK-2.**
   - Add one sentence to SPEC-05 §6: a configured TEA governs only the head/handover ancestor walk.
   - Inclusion checkpoints at or below `anchor.seq` are then authenticated through 0x14 anchoring, the role signature, and `checkpoints_proof` into the TEA-authenticated head. Ideally also bind `C_{anchor.seq-1} = leaf(anchor.seq, anchor.checkpoint_state_id)`.
   - Add a negative vector.
3. **BLK-3.**
   - Write the reference's rule into SPEC-05 §6: the warm walk continues through every ancestor's persisted terminal head up to `root_log_id` or a TEA, and a missing head gives `CHAIN_FRAME_INVALID`. Alternatively, persist `ancestor_log_ids` in the log-head body and in `LogHeadSeed`.
   - Add warm interior-freeze and interior-closure negatives.
4. **BLK-4.**
   - Compare the underlying public-key material for go≠rust distinctness and `ALLOWED_SIGNERS` disjointness: the Ed25519 point or EC point, with `sk-*` wrappers and application strings stripped. Alternatively, forbid `sk-*` types for implementer attestations.
   - Add both cases to `--self-test`.
5. **H-1.**
   - Validate the raw signer-file bytes before splitting: allow only 0x09, 0x0a and 0x20–0x7e.
   - Split on `\n` only.
   - Add the 6 separators to `--self-test`.
6. **H-2.**
   - Bring the `Status`, `Evidence / Maturity` and OQ-006 cells into the §4.1 label set, or require the final RC to carry the final values.
   - Re-scope OQ-006, or make it an explicit RC precondition.
7. **H-3 … H-8.** For each of the six row families, either write the rule the canonical row needs into the normative text or re-pin the row, then regenerate the NDJSON.
8. **H-9, H-10.** Add the missing `LegacyFirstUpdateProof` MUSTs and define `log_root_height`, with vectors for both.
9. **M-1.** Write the RUNNERS line-1 token with its literal backticks (``(`v<bare>`)``), fix the spacing in the schema rule, and add both to the worked golden.
10. **M-25 … M-27.**
    - Select the RC by parsed number and reject duplicates.
    - Make `--promoted-from` compare `SHA256SUMS` and every file it lists.
    - Pin the digest of the full `tools/` tree in the RC manifest, or restate the D23-FIX-15 claim.
11. **Then:**
    - cut the next draft;
    - regenerate both clean-room transcripts;
    - enroll `conformance/implementer-signers` on `main`;
    - require 3,261/3,261 from **both** Go and Rust with signed attestations before tagging `v1.0.0-rc1`.

---

## 8. Artifact index and reproduction

- **Lead artifacts** (`work/lead/`):
  - `LEAD-LOG.md`: chronological evidence.
  - `digests_from_text.py`: clean-room §4.1 digests.
  - `poc_runners_title_normalization.py`: M-1.
  - `poc_signers_splitlines_differential.py`: H-1.
  - `check_traces_evidence_d23.py`, `probe_floor_json.py`.
  - `peer/`: triangulation and the reference probes for BLK-1, BLK-3, H-4, H-5 and H-9 (`poc_peer_raw_input_omission.py`, `probe_reference_c02_warm_interior.py`, `probe_reference_d01_t03.py`, `probe_chain_scope_omitted.py`, `triangulate_peer_ndjson.py`).
  - `lead_rerun_poc_sk_alias_one_key.log`: the BLK-4 re-run.
  - `regression_d22/`: the draft.22 lead PoCs re-run on draft.23.
  - `live/`: the live parity checker and its JSON.
  - `ops/`: CI and Release job logs, rulesets, environment, release API.
  - `runs/`: speclint, NDJSON, mutation.
- **Slices:** `work/{A,B,C,D,E,F,G,H,T,R}-*/FINDINGS.md`, plus each slice's PoCs and `run_all*` drivers. Drivers by slice:
  - A `run_all.py`, B `run_all_pocs.py`, C `run_all.sh`, D `run_all.sh`, E `run_all.py`;
  - F `run_all_F.sh`, G individual scripts, H `run_all_H.sh`, T `run_all.py`;
  - R `rc1_gate_dryrun.py` + `merge_results.py`, with 784 scenarios in `rc1_gate_dryrun_results.json`.
- **Shared brief:** `work/_brief/SHARED.md`.
- **Reproduce the headline numbers** from a checkout that contains this directory, using the hash-pinned venv:
  ```sh
  PYTHONHASHSEED=1  python3 -P -s tools/speclint.py --strict --require-jsonschema --emit-ndjson /tmp/full.ndjson
  PYTHONHASHSEED=42 python3 -P -s tools/speclint.py --strict --require-jsonschema --vectors-only --emit-ndjson /tmp/vo.ndjson
  cmp /tmp/full.ndjson /tmp/vo.ndjson && sha256sum /tmp/full.ndjson     # 214c7a03…
  RUNNERS_MODE=keep-backticks python3 -I audit-artifacts/draft23-cold-pre-rc1/work/lead/digests_from_text.py . v1.0.0-draft.23   # ccd82c0e…
  PYTHONPATH=audit-artifacts/draft23-cold-pre-rc1/work/lead/peer python3 -s audit-artifacts/draft23-cold-pre-rc1/work/lead/peer/poc_peer_raw_input_omission.py .   # BLK-1
  python3 -P -s audit-artifacts/draft23-cold-pre-rc1/work/R-rc1-gate/poc_sk_alias_one_key.py          # BLK-4
  ```
