# SealLink `v1.0.0-draft.27` — Independent Cold-Start Red-Team Audit (Unit 1 Final Core Gate)

| | |
| --- | --- |
| **Target** | `relux-works/seallink-spec` tag `v1.0.0-draft.27` → commit `bff37882bcfdc0c13a3f72920d9c4699480a575b`, tree `d42d7b36c3cc271510377954d7864dadacdca163`, tag object `bfe237e62be322fdf6a524f5bbb31b9d22abd28e`. All three were re-derived locally and matched against `git ls-remote origin`. |
| **Delivery branch** | `audit/draft27-cold-redteam-c8904e`. The unsuffixed `audit/draft27-cold-redteam` was already taken on the remote, so a suffix was added as the brief allows. |
| **Commit #1** | `7204cfc`: `HYPOTHESES.md`, 119 spec-only hypotheses. Committed and pushed **before any file under `tools/` was opened**. |
| **Commit #2** | This report, the PoCs, `run_all.sh` and `repro.log`. |
| **Runtime** | CPython 3.12.16 and 3.11.18. Dependencies are hash-pinned via `tools/requirements-ci.txt` (jsonschema 4.23.0). Every verdict was produced with strict Draft 2020-12 validation (`require_jsonschema=True`). No `namecoind` binary is available on the audit host, so live `nc28.0` regtest was not executed. |
| **Repository hygiene** | Zero modifications to any existing repository file. All deliverables are under `audit-artifacts/draft27-cold-redteam/`. |

---

## 1. Executive verdict: **HOLD**

**Do not declare Unit 1 Core CLOSED. Do not open Unit 2 (`sl-pqc`, `rolling_owner`) or `v1.0.0-rc1` yet.**

The gate rule is `0 BLOCKER / 0 CRITICAL / 0 HIGH`. It is **not met**:

| Severity | Class I (spec + reference exploitable) | Class II (spec-only / clean-room divergence) | Total |
| --- | :-: | :-: | :-: |
| BLOCKER | 1 | 0 | **1** |
| HIGH | 4 | 1 | **5** |
| MEDIUM | 13 | 4 | **17** |
| LOW | 27 | 13 | **40** |
| **Class III — verified, no exploit** | | | **56** (+3 draft-profile items out of gate scope) |

Every Class I and Class II finding has a standalone PoC. Each PoC carries a positive assertion and a negative control. Class II PoCs instead show the reference refusing and a spec-literal model admitting.

`run_all.sh` re-executes all 93 scripts against unmodified `tools/`. The recorded run (`repro.log`, CPython 3.12.16, strict jsonschema) shows **93/93 reproduced as claimed, 0 failed**.

**What blocks the gate:**

1. **A fraud-proof kill switch against honest logs** (C-01 BLOCKER, C-03 HIGH; same family as C-06 and C-18).
   - Anyone can obtain a permanent `LOG_COMPROMISED` closure over an honest issuer's entire `0x14` lineage.
   - The proof is assembled from public data and lawful operator or owner behaviour: a routine `link.<role>` rotation or a planned cold owner rotation that lands next to an in-flight, honestly signed checkpoint, or a prover-chosen inclusion proof that selects the strict evaluation rule.
2. **Custodial capture of an adult identity** (G-01 HIGH).
   - A custodian-change `0x0c` confirmed before majority but maturing after it is promoted as Path-2 emancipation.
   - It emancipates the custodians' own key, and the captors then hold the adult's veto against the court's corrective recovery.
3. **Budget double-spend through the only normative journal-recovery path** (D-02 HIGH, reachable from D-20 MEDIUM).
   - Attended start-anew recovery restores no settled usage, so exhausted quotas re-open.
   - A single lost CAS response permanently self-fences a journal and forces exactly that recovery.
4. **Verifier CPU exhaustion in R8.5** (D-09 HIGH).
   - The mandated "exact, state-memoized DP with zero search cutoff" grows super-polynomially in `|parent.capabilities|` (schema max 64).
   - A self-issued, anchor-free, replayable delegation request costs seconds of executor CPU, and that cost grows with the number of parent capabilities.
5. **Tier-2 SPV owner-authorship check is under-specified** (N-01 HIGH, Class II).
   - The reference binds the witness to the owner policy correctly.
   - The normative check-7 text does not, and none of the 223 published Tier-2 vectors would catch a literal clean-room implementation.

**Positive results.**
- The wire/crypto core held up across 56 verified-defended hypotheses. That covers Restricted JCS, point/encoding aliases, FIDO2 parsing, the SSRF tables, the constraint-algebra type guard in code, guardian approval binding, and SealVout.
- The release gate's signer aliasing and promotion diff also held (X-08, D-10, D-11 in code).
- Every finding below has a narrow, architecturally clean fix (§3).

---

## 2. Method (two-phase anti-anchoring protocol)

**Phase 1 — spec-only.**
- Read only the allowlisted normative corpus: `spec/`, `profiles/`, `schemas/`, `registry/`, `conformance/schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`.
- The lead auditor read SPEC-00..03, CONFORMANCE, OPEN-QUESTIONS and the registries end-to-end, plus the cross-module seams of SPEC-04..07 and PROFILE-artifact §3.
- Five independent spec-only sub-reviewers, one per surface (W, N, G, C, D) and bound to the same allowlist, produced surface hypotheses.
- Output: 119 hypotheses with spec anchors and P0/P1/P2 priorities, committed as `7204cfc` before `tools/` was opened.
- `vectors/RUNNERS.md` was also excluded in Phase 1, although it belongs to the 41-file normative corpus, because the brief's allowlist omits it.
- Honesty note: the harness auto-attached five recent commit subject lines, and the auditor's private memory index lists one-line titles of earlier audits. Neither was used as a source.

**Phase 2 — white-box.**
- Every hypothesis was tested against the unmodified reference through `pocs/_harness.py`, which wraps `build_security_suite.execute_security_case(require_jsonschema=True)`, the same path CI uses.
- Before use, the harness reproduced 60/60 randomly sampled published vectors exactly.
- Fixtures are published vectors, or fixtures rebuilt and re-signed with the repository's own builders, extended only with events the stated attacker could produce.
- Per-surface evidence is in `pocs/<S>/FINDINGS-<S>.md`.
- The lead auditor re-ran every script, independently traced C-01 through `verify_log_fraud`, and calibrated severities.

**Classes.**
- **I:** the spec permits it and the reference is exploitable.
- **II:** the reference defends, but a clean-room implementation reading only the spec, schemas and registry would be exploitable or would diverge.
- **III:** verified, no exploit.

---

## 3. Ranked findings (Class I and Class II)

### 3.1 BLOCKER and HIGH — mandatory before the gate can pass

| # | ID | Class | Sev | Finding | Evidence | Minimal fix |
| --- | --- | :-: | :-: | --- | --- | --- |
| 1 | **C-01** | I | **BLOCKER** | Mode-4 raw `cp_next` convicts an honest log whose honestly signed checkpoint confirms next to a lawful name-state change (role-key rotation, cold owner rotation, third-party custody break). The result is a durable `LOG_COMPROMISED` over the whole lineage, which kills pre-rotation items. | SPEC-05:238 vs SPEC-05:176 and SPEC-02:156. `tools/seallink_verifier.py:14316` (`_CONCLUSIVE_FRAUD_SIG_ERRS`), `:15199-15240` → `:15260` → `:15382-15397`. PoC `pocs/C/poc_C-01_*`. | Treat name or role failures as conclusive only if the checkpoint fails under **every** `(owner_policy, link.<role>)` active over `[h_cp_prev, h_cp_next]`, as Mode 2/3 already do (SPEC-05:230(iv)). Never treat them as conclusive after a custody break. Add vectors for each trigger. |
| 2 | **C-03** | I | HIGH | A prover-supplied `rec_b_inclusion` forces strict `h_intro` evaluation and so defeats the promised leniency for queued pre-rotation records (Modes 2c/3). A routine rotation-then-flush becomes convictable. | SPEC-05:230 (ii) vs (iv). Code `:14757-14797`, `:14906-14908`, `:15101-15103`. PoC `pocs/C/poc_C-03_*`. | Evaluate over `[h_lo, h_intro]` even when inclusion is proven. Strict failure is conclusive only for a `0x0b(role)` confirmed before `h_intro`. |
| 3 | **G-01** | I | HIGH | A custodian-change `0x0c` confirmed before majority and maturing after it is promoted as Path-2 emancipation of the custodians' own fresh key. State 4 is sticky, and the captors hold the adult's `0x10` veto. Two published vectors pin this as correct. | SPEC-04:193, :195, :217/:262. Code `:8325-8351`, `:6742-6789`, `:8102`. PoC `pocs/G/poc_G-01_*`. | Count a `0x0c` as Path-2 only if `T_rec` itself is post-trigger. Otherwise treat it as childhood and forbid its pre-trigger keys. Bind Path-2 to the key approved by `capacity/1` when present. Re-pin both vectors. |
| 4 | **D-02** | I | HIGH | Attended start-anew recovery (the only exit from a rolled-back or fenced journal) restores no settled usage, `seconds:*` watermarks or mempool-only closures, so exhausted quotas re-open (budget double-spend). D-20 shows that one lost CAS response suffices to force this path. | SPEC-06:201, :212-219. Code `:1516`, `:1788`, `:2100-2127`, `:19733`, `:19985-20010`. PoCs `pocs/D/poc_D-02_*`, `poc_D-20_*`. | Start-anew MUST treat pre-boundary grant quota accounts as exhausted, or restore them from a witness-anchored balance root, and MUST re-arm closures from chain. On an indeterminate CAS, read the witness back before discarding the staged entry. |
| 5 | **D-09** | I | HIGH | The R8.5 "exact state-memoized DP, ZERO heuristic cutoff" memoizes on per-parent-cap state. Cost grows super-polynomially in `|parent.capabilities|` (≤ 64): seconds to tens of seconds of CPU and hundreds of MB per request. The request needs no on-chain anchors (Step 9 precedes Step 10), writes nothing and can be replayed. | SPEC-06:105-108, :157. Code `tools/seallink_ref.py:3681-3726`; callers `:19886`, `:20562`, `:20987`, `:21903`, `:22871`, `:22881`. PoC `pocs/D/poc_D-09_*` (timing only). | Add a normative bound (candidate-cap or node budget, fail closed), reject oversized `pool_max` early, cache R8.5 per `grant_id`, and run R8.5 after the cheap anchor checks. |
| 6 | **N-01** | II | HIGH | Tier-2 `SegWitNameUpdateProof` check 7 never binds the name-input witness to `cur_owner_policy` (key identity, count, order, NULLDUMMY, witnessScript/pk hash). The reference does bind it. A literal clean-room verifier admits forged owner authorship from one merge-mined block. | PROFILE-artifact-v1.md:84 vs SPEC-02:207-208. Reference defence `tools/seallink_ref.py:4971-5006`, `:5057-5071`. PoC `pocs/N/poc_N-01_*`. | Make check 7 require the exact consensus stack for `cur_owner_policy`, and add the 7 negative vectors. |

### 3.2 MEDIUM

| ID | Class | Finding | Fix (short) |
| --- | :-: | --- | --- |
| W-04 | I | `not_in` denylists on `mail/send.to` and `mail/list.folder` compare exact code points, so case and sub-address aliases bypass them. | Forbid `not_in` on identifier arguments, or evaluate on canonical effect targets. |
| N-02 | I | Multi-page Tier-2 history is not bound into one chain. A stale fork page can be spliced with honest fresh continuation headers. | Carry the verified tip (hash, height, work) in the cursor and require continuation from it. |
| N-03 | I | A reorg that re-mines `0x0b(h_c = tip)` below `h_c` permanently bricks the issuer with `CHAIN_FRAME_INVALID` and over-revokes. | Make `h_c > inclusion_height` inert and retryable, or clamp it. Add a wallet MUST `h_c ≤ tip−6`. |
| N-05 | I | A single cosigner's `0x81` on the mandated emergency rotation creates a custody break that voids the follow-up `0x0b`. | Treat base type ALL as authorizing, and/or add a wallet/PSBT `0x01` MUST. |
| G-02 | II | Predicates applied "prior to loop scheduling" conflict with same-height phase order, giving a different active binding or `recovery_burned` (reference follows phase order). | Define the evaluation point inside the height and add vectors. |
| G-03 | II | The spec literally walks roster and slot spines for emancipated adults, so a post-majority institutional `roster_seal` spend bricks the adult (reference returns early). | Never walk spines past `h_emancipated`. |
| G-06 | II | The Path-2 anti-brick exemption names only `B_1` (reference exempts every superseded binding). | Exempt every superseded binding. |
| G-09 | I | The `awaiting_activation` gap has no owner veto, so a disposer+arbiter pair can seize a matured voluntary rebind. | Let the matured binding's owner cancel. |
| G-15 | I | The lifetime `MAX_AUTOMATON_STEPS = 1024` can be burned by a temporary key holder, after which no rescue works. This contradicts SPEC-04:242. | Use a per-binding or per-window budget. |
| C-02 | I | A backdated `0x0b(log_seal)` freeze drops later revocations together with issuances, un-revoking credentials. | Keep revocations effective; drop only issuances and reinstatements at or after `h_c`. |
| C-04 | I | Contract seal keys are not bound to parties, and `keys.arbiter` is missing from the neutrality slice, so one party can terminate alone. | Add `keys.arbiter` to the slice and bind seal keys to distinct parties. |
| C-05 | II | No fail-closed row exists for an included SMT leaf whose state record does not validate (reference fails closed). | Add a normative row and a vector. |
| C-06 | I | Mode 2 assumes batched records are applied in the same checkpoint, which is impossible at handover seq 1, so honest logs can be convicted. | Add an operator MUST and exclusions, or forbid batching at seq 1. |
| C-12 | I | Neutrality resolves every former guardian at `h_formation` and fails closed, so a guardian's routine rotation blocks every later arbiter contract of that ward. | Resolve on `(name, registration)` across rotations; skip inactive guardians. |
| D-01 | I | Emergency `halt` is refused after grant or contract closure, window end, config drift or a stale tip, and nothing terminates the running session. | Grant or contract closure MUST terminate runs; add a halt-only fail-open path. |
| D-20 | I | One lost CAS response leaves the witness ahead of the store: permanent `JOURNAL_FENCED`, forcing D-02. | Read the witness back on an indeterminate CAS. |
| D-NEW-1 | I | Pending-entry completion accepts one forged, keyless-hash-valid tail entry per restart (store-writer threat), for example a bearer session. | Authenticate staged entries outside the storage domain, or use a two-phase prepare. |

### 3.3 LOW (Class I unless marked)

- **Protocol hygiene and consistency:**
  - W-01/X-01 (II): `registry/constraints.json` `prefix`/`suffix` narrowing lacks the D27-FORK-2 type guard. This is an SL-ARCH-010 defect.
  - D-11 (II): SPEC-00:121 contradicts the CONFORMANCE §4 freeze allowlist.
  - D-17: session `close` `quotas` prose contradicts the schema.
  - D-18 (II): nonexistent `parent.delegate.notary_name` path.
  - D-19 (II): settlement `bucket_id` derivation is unspecified.
  - C-21 (II): log-head schemas are looser than the prose.
  - N-06 (II): SLNK near-miss recognition is undefined.
  - N-11 (II): `sighash_bytes` extraction rule is missing.
  - N-13 (II): owner-update override cancel is undefined.
  - G-10 (II): guardian assent `target_id` binding is missing.
  - G-12 (II): Phase 3 vs 4b contradiction.
  - C-09/X-07 (II): `anchor_height`/`anchor_time` are caller inputs.
  - C-13 (II): TEA `anchor_target_cp` is undefined.
- **State and lineage gaps:**
  - W-08: statement-head role rollback, plus bare-endpoint scope split.
  - W-17: opaque transport private IPs.
  - N-10: uncapped historical scans.
  - N-12: reorg kills `0x02` batch causality.
  - N-22: mempool role closure never reverts.
  - G-11: verdict depends on an optional JSON.
  - G-16: compressed-only HASH160 check.
  - G-NEW-1: neutrality walks the emancipated roster.
  - C-07/X-06: `h_formation` is selectable or falls back to tip.
  - C-08: unoverridable gossip veto.
  - C-11: P2A-pinnable grace window.
  - C-14: TEA vs jump proof-slot deadlock.
  - C-15: fraud vs freeze ordering split.
  - C-16: freeze boundary cases.
  - C-18: reorg plus re-broadcast convicts.
  - C-19: non-monotonic termination.
  - C-20: `0x03` not bound to the seal spend.
  - C-NEW-1: unsealed contract accepts any termination branch.
  - D-04: unauthenticated `fenced_at`.
  - D-05: extender seal not tracked.
  - D-07 (II): `mail/list` snapshot unbound.
  - D-13: `absent_from_utxo` skips spend depth.
  - D-21: unsigned caller `bearer_token`.
  - D-23: migration watermark has no source lineage.
  - D-NEW-2: `session-terminate` no-op admit.
- **Reference ≠ spec (code-level):**
  - W-NEW-1: local action-profile `args_schema` is unenforced on the invocation path.
  - D-NEW-3: station binding falls back to a bare slot key.

Full evidence for every row: `pocs/{W,N,G,C,D}/FINDINGS-*.md`.

---

## 4. Class III — verified, no exploit (complete inventory)

| Surface | Defended IDs (spec anchor and code line in the per-surface FINDINGS file) |
| --- | --- |
| W (wire, crypto, constraints, hardware auth) | W-02 (signer-side contradiction only), W-05/X-04, W-06, W-07, W-11, W-12, W-13, W-14, W-15, W-16, W-18, W-19, W-20, X-02, X-03. W-03, W-09 and W-10 are out of scope (`profiles/drafts/` is non-normative). |
| N (Namecoin, scripts, custody) | N-04, N-07, N-08, N-09, N-14, N-15, N-16, N-17, N-18, N-19, N-20, N-21, X-05, N-NEW-1 (hardening) |
| G (origin, guardianship) | G-04, G-05, G-07, G-08, G-13, G-14, G-17, G-18, G-19, X-10, X-12 |
| C (contracts, credentials, logs) | C-10, C-17, X-11 |
| D (grants, journal, modules, release gate) | D-03, D-06, D-08, D-10, D-12, D-14, D-15, D-16, D-22, D-24, D-25, X-08, X-09 |

Two Phase-1 lead hypotheses were confirmed defended in code: the constraint-algebra type guard (`seallink_ref.py:3404-3480`) and bool/int coercion (`match_predicate`).

---

## 5. Scorecard

| Component | Status | Notes |
| --- | --- | --- |
| Restricted JCS, wire pipeline Steps 1–9 | **Verified Clean** | Only consistency nits (W-20, W-13 editorial). |
| Keys, signatures, SignatureSet, FIDO2 module | **Verified Clean** | W-02 is a signer-side contradiction to fix in prose. |
| Constraint algebra and quotas | **Minor Issue** | W-01 registry ≠ prose; W-04 denylist aliases. |
| SSRF and locators | **Minor Issue** | W-17 opaque transports. |
| Namecoin binding, custody continuity | **Needs Fix** | N-03, N-05 (MEDIUM). |
| Tier-2 SPV profile | **Needs Fix** | N-01 (HIGH, Class II), N-02. |
| Origin and guardianship automaton | **Broken** | G-01 HIGH, plus G-02/03/06/09/15. |
| Contracts, assent, termination | **Needs Fix** | C-04, C-12, C-07, C-NEW-1. |
| `0x14` logs and fraud proofs | **Broken** | C-01 BLOCKER, C-03 HIGH, C-02, C-06. |
| Grants, R8.5, invocation pipeline | **Broken** | D-09 HIGH. |
| FencedJournal, recovery | **Broken** | D-02 HIGH, D-20, D-NEW-1. |
| Optional modules (sessions, migration, federation, artifact) | **Minor Issue** | D-05, D-07, D-13, D-21, D-23, C-08. |
| Release / supply-chain gate | **Verified Clean (code)** | D-11 prose contradiction; X-08 and D-10 defended. |

---

## 6. Simplification and core cleanliness

1. **One authorship rule for fraud evidence.** Modes 2, 3 and 4 use three different evaluation windows for name and role validity, and every mismatch so far becomes a kill switch (C-01, C-03, C-06, C-18). Define one function: "valid under any policy active over the evidence window". Accept only operator-signed contradictions as conclusive.
2. **Remove presenter-selectable evaluation heights.** `h_formation`, `anchor_height`, `anchor_time` and the choice between `rec_b_inclusion` modes should be verifier-derived only (C-03, C-07, C-09).
3. **Bound every exact search.** Replace "ZERO heuristic cutoff" with a normative fail-closed budget (R8.5), and per-window budgets for the automaton (G-15).
4. **Make the machine-readable registry authoritative or remove it.** The `narrowing_rule`/`match_rule` pseudo-code (with Python-isms such as `2^53-1`) has drifted from the prose. Either generate the prose from tested code, or drop the executable strings.
5. **Recovery semantics.** Start-anew should be "quota accounts exhausted until reconciled", not "fresh".
6. **Fewer, shorter normative sentences.** Many rules exceed 2,000 characters with nested exceptions. Several Class II items (G-02, G-12, D-15) are contradictions between such sentences. Split them into numbered algorithm steps.

---

## 7. Readiness and mandatory fix list

**Verdict: HOLD.** Before re-audit:

1. C-01 and C-03, with a regression vector per trigger (role rotation, cold rotation, custody break, queued record).
2. G-01: change the spec and re-pin `d10-h5-…` and `d9-m5-…`.
3. D-02 and D-20: recovery quota semantics and CAS read-back.
4. D-09: normative R8.5 budget.
5. N-01: check-7 text and 7 negative vectors.
6. Recommended in the same wave: all MEDIUM items (§3.2), the SL-ARCH-010 consistency set (W-01, D-11, D-17, D-18, C-21), and live `nc28.0` regtest traces. These could not be executed on this host because no `namecoind` binary is available.

---

## 8. Reproduction

```bash
python3.12 -m venv v && v/bin/pip install --require-hashes -r tools/requirements-ci.txt
PY=$PWD/v/bin/python audit-artifacts/draft27-cold-redteam/run_all.sh   # writes repro.log
```

- `poc_*.py` exit 0 iff the claim reproduces.
- `check_*.py` confirm Class III defences. Surface-D checks exit 1 on a confirmed defence; `run_all.sh` accounts for this.
- Long-running scripts: G-15 (about 3 min) and D-09 (about 36 s, timing only).
- `repro.log` records the commit, tools tree hash, interpreter and every result line.
