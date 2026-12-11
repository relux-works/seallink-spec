"""D2 PoC (SBUG-025): concrete leaf.executor check strictly AFTER Step 8 and BEFORE Step 9 R8.5; executor_ref resolved at
Step 10d with Steps 6-10d closures buffered in ReadOnlyJournalOverlay and flushed on refusal only when the grant targets
this executor (SPEC-06:157, :161, :162, :164, :203).
Evidence: source-order inspection of the reference + pinned rows exercising the boundary. Also reports two editorial
leftovers (RUNNERS.md:179 order summary lacks the 8->9 concrete-executor step; S3 branch-inv-step10d note says 'Step 10d').
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

S6 = "spec/SPEC-06-grants-and-delegation.md"
d2lib.assert_text(S6, 157, "Strictly **AFTER Step 8** and strictly **BEFORE Step 9 R8.5**, when concrete `leaf_grant.executor` is present")
d2lib.assert_text(S6, 164, "10d. Resolve `executor_ref` (when present; concrete `leaf.executor` was already matched before Step 9")
src = open(os.path.join(d2lib.WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
impl = src[src.index("    def _verify_backing_grant_chain_impl("):]
impl = impl[: impl.index("\n    def ", 10)]
i8 = impl.index("# Step 8: Contract and framework checks")
iex = impl.index("D26-FIX-14 (F-07 / D26-FORK-3(3)): Check concrete leaf.executor strictly BEFORE Step 9 R8.5!")
i9 = impl.index("# Step 9: Depth-2 Re-delegation checks")
i10c = impl.index("rev_seal_subj = {")
i10d = impl.index("# 10d. Executor binding: evaluate executor_ref")
order_ok = i8 < iex < i9 < i10c < i10d
wrap = src[src.index("    def _verify_backing_grant_chain("):]
wrap = wrap[: wrap.index("\n    def ", 10)]
overlay_ok = ("bg_overlay = ReadOnlyJournalOverlay(journal)" in wrap and "journal=bg_overlay" in wrap
              and "self._grant_targets_this_executor(root_gp, leaf_gp, None, bundle, chain, executor_cfg)" in wrap)
print("source order Step8 < concrete-executor < Step9 < 10c < 10d:", order_ok, "| overlay buffering + targeted-only flush:", overlay_ok)
rows = ["d26-fix14-fork3-executor-before-r85-refuse", "branch-inv-step10d-grant-executor-mismatch",
        "d26m-s7-grant-eref-preauth-bad-rkey-0w", "d26m-s7-d2-preauth-wrong-exec-key-0w", "branch-exec-ref-provider-key-mismatch"]
all_pass = True
for rid in rows:
    c = d2lib.case(3, rid)
    got = d2lib.run(c)
    all_pass &= got == d2lib.pinned(c)
    print(f"  {rid}: pinned {d2lib.pinned(c)} got {got}")
r179 = d2lib.text_line("vectors/RUNNERS.md", 179)
print("RUNNERS.md:179 mentions concrete leaf.executor pre-Step-9 check:", "leaf.executor" in r179 or "concrete" in r179)
print("S3 branch-inv-step10d-grant-executor-mismatch note:", d2lib.case(3, "branch-inv-step10d-grant-executor-mismatch")["note"])
d2lib.verdict(not (order_ok and overlay_ok and all_pass), "reference order/buffering matches SBUG-025 text; pinned rows pass")
