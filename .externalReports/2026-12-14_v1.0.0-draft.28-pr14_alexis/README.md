# SealLink `v1.0.0-draft.28` — Pre-Merge Formal Specification & Differential Code Audit Report

## 1. Executive Summary & Merge Verdict

| Field | Value |
| --- | --- |
| **Target PR / Release** | `relux-works/seallink-spec` PR #14 (`v1.0.0-draft.28`) |
| **Audited Commit** | `59b1cd426a31261d7477f2fe73a1afec7c4ec3bb` (Git tree `2366c0bf68ed587b0c711a8f2399659be95eb848`) |
| **Baseline Commit** | `v1.0.0-draft.27` (`bff37882bcfdc0c13a3f72920d9c4699480a575b`, Git tree `d42d7b36c3cc271510377954d64dadacdca163`) |
| **Diff Footprint** | `125` files changed (`+10,978 / -3,641` LOC), including post-audit closure commits `ac479a51`, `ac86af60`, and `59b1cd42` |
| **Verdict** | **FIX-BEFORE-TAG (`CHANGES_REQUIRED`)** |

### Why `FIX-BEFORE-TAG`

PR #14 closes **`44/53` (`83.0%`)** of all draft.27 audit findings — including **100% of P0 defects** (`BUG-001` settlement reconciliation / quota erasure) and critical `P1` fixes (`BUG-002`, `BUG-004`, `SBUG-001`, `SBUG-003`–`SBUG-007`) — and expands the verified conformance corpus cleanly.

However, **`0` P0** and **`8` P1** issues remain open or newly introduced at `59b1cd42` (`3` carried/partial from draft.27 + `5` brand-new in draft.28) and should be resolved before tagging `v1.0.0-draft.28`:

| # | ID | Phase | Origin | Sev | File / Anchor (`59b1cd42`) | Blocking Summary |
| :-: | --- | :---: | :---: | :---: | --- | --- |
| 1 | `BUG-003` | Phase 2 | Draft.27 **OPEN** | **P1** | `tools/seallink_verifier.py:20164-20232, 21272-21275` | `admit_and_reserve` omits Step 3a pre-chain `WIRE_MEMBER` for forbidden `issuance_txid`/`batch_proof` on `window_only` `proof_path` entries (returns Step 4 `CHAIN_TIP_STALE` instead of `WIRE_MEMBER`). |
| 2 | `BUG-009` | Phase 2 | Draft.27 **PARTIAL** | **P1** | `tools/verify_rc1_gate.py:410` | `_schema_tag_offsets` rewrites `"$ref"` inside literal JSON Schema instance data (`const`/`default`/`enum` objects) to `<RELEASE_TAG>` during promotion. |
| 3 | `SBUG-002` | Phase 1 | Draft.27 **PARTIAL** | **P1** | `registry/locator-schemes.json:41,50` | Registry retains stale unconditional Step 9b.2 `WIRE_STRING` `#`-fragment prose contradicting updated `SPEC-01:242`. |
| 4 | `SBUG-D28-001` | Phase 1 | **NEW** (draft.28) | **P1** | `schemas/guardian.schema.json:133,179` | Widens `active_policy.keys.a` to `BranchKeySpec`, accepting multisig `keys.a` in direct contradiction with `SPEC-04:92,96`, `guardian.schema.json:138,184`, and `SPEC-02:81`. |
| 5 | `SBUG-D28-002` | Phase 1 | **NEW** (draft.28) | **P1** | `spec/SPEC-04-origin-and-guardianship.md:130,132,159` | Internal contradiction on `retain_active` when a durable `SEAL_SPENT` closure with `observed_height <= eff_h(R + 1)` later confirms above `eff_h(R + 1)`. |
| 6 | `SBUG-D28-003` | Phase 1 | **NEW** (draft.28) | **P1** | `spec/SPEC-05-contracts-and-credentials.md:71-76, 92` | `SPEC-05 §3` (`verify_verdict`) still mandates superseded `D26-FORK-2` subset enumeration and fail-closed historical guardian resolution, contradicting `D28-FORK-1` (`§2.3`; stale refs at `SPEC-05:43,70`, `vectors/RUNNERS.md:243-245`). |
| 7 | `BUG-D28-001` | Phase 2 | **NEW** (draft.28) | **P1** | `tools/seallink_verifier.py:10175-10183, 18280-18301` | **Neutrality bypass (`SL-ARCH-006`):** Guardian deduplication strictly by `(name, registration)` drops distinct rotated `owner_policy` values across tenures; `verify_verdict` ADMITs a guardian's rotated cold owner key both while actively occupying a slot and after halting. |
| 8 | `BUG-D28-002` | Phase 2 | **NEW** (draft.28) | **P1** | `tools/seallink_verifier.py:18072-18107, 18255-18262` | **Neutrality bypass (`SL-ARCH-006`):** After an autonomous named party completes a promoted voluntary `0x13` rebind, `_active_contract_party` overwrites `name_pin` and `_neutral_at_height` never checks the contract's pinned `owner_policy`; `verify_verdict` ADMITs the party's literal pinned owner key. |

---

## 2. Combined Audit Scorecards

### 2.1 Draft.27 Closure Scorecard (`53` Total Issues)

| Track | Total | CLOSED | PARTIALLY_CLOSED | OPEN | WONTFIX_VERIFIED | Closure Rate |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| **Phase 1 — Spec / Schema / Registry (`SBUG-001`–`020`)** | 20 | **17** | 1 (`SBUG-002` P1) | 2 (`SBUG-011`, `015` P2) | 0 | `85.0%` |
| **Phase 2 — Reference Code & Tooling (`BUG-001`–`033`)** | 33 | **27** | 4 (`BUG-009` P1; `017`, `028`, `030` P2) | 1 (`BUG-003` P1) | 1 (`BUG-007` P2) | `81.8%` (`84.8%` incl. verified wontfix) |
| **Combined Draft.27 Total** | **53** | **44** | **5** (`2 P1`, `3 P2`) | **3** (`1 P1`, `2 P2`) | **1** (`1 P2`) | **`83.0%`** |

### 2.2 Newly Discovered Draft.28 Findings (`26` Total — Strictly Separate from Draft.27 Residuals)

| Track | P0 | P1 | P2 | Total | Notes |
| --- | :-: | :-: | :-: | :-: | --- |
| **Phase 1 — Spec / Schema (`SBUG-D28-001`–`006`)** | 0 | **3** | 3 | **6** | All mechanically witnessed in Lean 4 and/or recursive JSON Schema audit |
| **Phase 2 — Core Verifier & Ref (`BUG-D28-001`–`013`)** | 0 | **2** | 11 | **13** | All 13 independently reproduced via `python3 -B` against `59b1cd42` (`1` pre-existing `BUG-D28-010`) |
| **Phase 2 — Gate / Observer / Lint / Harness (`BUG-D28-014`–`020`)** | 0 | 0 | 7 | **7** | All 7 independently reproduced via `python3 -B` against `59b1cd42` |
| **Combined New Draft.28 Total** | **0** | **5** | **21** | **26** | **Zero false positives**; every finding anchored and reproduced |

---

## 3. Formal Verification & Schema Audit Evidence (Phase 1)

| Verification Artifact | Result | Key Metrics |
| --- | :---: | --- |
| **Lean 4 Spec Model (`leanprover/lean4:v4.36.0`, `--wfail`)** | **PASS** | `16` modules (`15` carried + `SealLinkD27.Draft28Delta`), **`244` public theorems** (`216` carried + `28` new), `0` warnings, `0` `sorry`/`admit`/`bv_decide`/custom axioms (`{propext, Classical.choice, Quot.sound}` only) |
| **Kernel-Pinned Rule Bindings (`v2`)** | **PASS** | **`230` pinned rule-theorem pairs** (`202` unchanged + `28` new) covering **`123/123` `SL-*` rules** (`0` unmodeled) |
| **Recursive JSON Schema Pointer & Boundary Audit** | **PASS** | **`2,327/2,327` pointers reviewed** (`1,401` mapped, `926` exempt, `0` unreviewed, `0` stale); **`98/98` characterization cases passed** (`0` failed, `0` blocking; `result_sha256 = b871093d0005346da377e95b242cb3a6e1e94eb3bd42ff736e4834123ffd5de2`) |
| **Prose-First Control Audit** | **VERIFIED** | Confirmed `DIV-W6-01` (`SBUG-006`) flipped from `CASE_VIOLATION` -> `PASS`; confirmed `DIV-D28-01` (`SBUG-D28-001`) emits `CASE_VIOLATION` |
| **Spec-Only Formal Attestation (`spec-model-attestation/v1`)** | **PASS** | Validated cleanly (`EXIT 0 PASS`; `attestation_sha256 = fde887f3fe077845e10e909756a7ab43ab7f8037af552536e523484b101e638c`) |
| **Published Vector & Artifact Digests** | **PASS** | `4,319` security cases (`3,074` refusals), `17/17` schema round-trips, `2/2` trace `SHA256SUMS`, `21/21` raw+content artifacts, `11/11` suite digests (`vector tree SHA-256 = 9150a7098a674000438592edd021c9fee2f050b08a1664d159ccab60a0f48e73`) |

---

## 4. Detailed Reports in This Pack

1. **[Phase 1 — Incremental Formal Spec, Schema & Registry Audit](phase1-formal-spec-audit.md):** Complete `SBUG-001`–`SBUG-020` closure table, `SBUG-D28-001`–`SBUG-D28-006` proofs & schema-audit witnesses, Lean 4 `Draft28Delta` theorem inventory, and attestation evidence.
2. **[Phase 2 — Differential Code & Security Audit and Draft.27 Closure Verification](phase2-code-diff-and-closure.md):** Complete `BUG-001`–`BUG-033` empirical closure table, open/partial draft.27 residual reproducers (`BUG-003`, `BUG-009`, `BUG-017`, `BUG-028`, `BUG-030`), all `20` newly discovered verified defects (`BUG-D28-001`–`BUG-D28-020`), verification boundaries, and clean-area summary.
