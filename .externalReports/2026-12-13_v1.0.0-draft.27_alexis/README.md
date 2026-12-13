# External Formal & Differential Audit Report — SealLink `v1.0.0-draft.27`

- **Date:** `2026-12-13`
- **Audited Version:** `v1.0.0-draft.27` (pinned commit `bff37882bcfdc0c13a3f72920d9c4699480a575b`)
- **Author:** `alexis` (`relux-works`)
- **Audit Isolation:** Two-phase blind protocol — Phase 1 locked and attested strictly from normative prose, registries, profiles, and Draft 2020-12 schemas **before** inspecting `tools/*` or `vectors/*`; Phase 2 opened `tools/*` and `vectors/*` strictly afterward.

## Contents

1. **[phase1-formal-spec-audit.md](./phase1-formal-spec-audit.md)** — Blind formal specification & prose-first Draft 2020-12 schema audit (`15` Lean 4 modules / `12,445` LOC / `216` verified theorems / `0` `sorry` / `202` rule-theorem bindings across `123/123` `SL-*` rules / `2,299/2,299` schema-pointer bindings):
   - **`20` verified specification/schema contradictions (`SBUG-001`–`SBUG-020`):** `7` `P1` + `13` `P2`, plus `5/5` mechanical prose-vs-schema divergences.
2. **[phase2-python-diff-and-viability.md](./phase2-python-diff-and-viability.md)** — Post-lock differential audit of the `44` Python scripts (`160,063` LOC) under `tools/` and `conformance/` + **Section 5 Engineering Viability Verdict & 3-Horizon Action Plan**:
   - **`33` verified code-only defects (`BUG-001`–`BUG-033`):** `1` `P0` (`FencedJournal.append("settlement")` / replay erasing `quotas_used` and overwriting `terminal_invocations`), `4` `P1` (`BUG-002`, `BUG-003`, `BUG-004`, `BUG-009`), `28` `P2` — `33/33` self-contained `python3 -B` reproducers verified exit `0` on `bff37882`.
   - **Section 5 Engineering Viability Verdict:** *Constrain & quarantine the Python stack now; do not use as production code or sole normative oracle; preserve high-value assets (`verify_rc1_gate.py`, two-node Namecoin regtest, binary-safe raw Namecoin parser, `build_bundle.py`, `build_site.py`) while decoupling `93,660` LOC of implementation-coupled vector generators and replacing monolithic `seallink_verifier.py` (`33,529` LOC) with independent clean-room Go + Rust implementations under an amended RC1 contract.*

## Non-Normative Notice

These files are external audit reports only and do not modify any normative specification, schema, registry, profile, tool, or vector file in `v1.0.0-draft.27`.
