# Carried-over draft.19 PoCs that still reproduce on draft.20

These four scripts are unchanged copies of PoCs from my draft.19 audit (`audit/draft19-cold-generalist-4ada8464`, `audit-artifacts/draft19-cold-generalist/work/grants/`). Each still prints `CONFIRMED` on `v1.0.0-draft.20` (`e28f381`). Their `CONFIRMED` lines were written for draft.19, so they overstate what remains open.

| PoC | Cited in REPORT.md | What still holds on draft.20 (per the grants slice, `work/grants/FINDINGS.md`) |
| --- | --- | --- |
| `poc_admission_order_drift.py` | M-4 | Probes (a), (c), (d) and (e) still diverge from the SPEC-06 order, and no vector pins them. Probe (b′) is **fixed**: the proof-path lookup moved before the replay check (`SPEC-06:179`). |
| `poc_step12_recheck_untestable.py` | M-4 | Still open. Step 12's seal/name rechecks are not implemented and cannot be expressed through the ChainView ABI. |
| `poc_prose_schema_field_drift.py` | L-5 | Items B, D and F are still open; A, C, H and I are fixed; E and G are re-filed under L-5 / M-3. |
| `poc_strict_funding_rule_reorg_brick.py` | L-6 | Reproduces. Treated as an accepted property that must be documented, not a freeze defect. |

Run any of them with `python3 -B <poc> [--repo PATH]` from a checkout of the tag.
