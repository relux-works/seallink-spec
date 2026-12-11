"""D2 PoC (SBUG-030 / SPEC-06 §6 rule (3)): live append() order "check continuity -> validate wire bytes"
vs reference FencedJournal.append validating wire/schema/semantic invariants BEFORE the write_token/CAS check.

Base row: S3 d8-g7-11-concurrent-writer-cas-fenced-journal-fenced (Replica B advances the shared witness to
write_token=2; stale Replica A (write_token=1) appends -> pinned JOURNAL_FENCED).
Counterexample: alter ONE input (append_body / append_kind) so that the body is ALSO invalid.
Text (SPEC-06:212-213) prescribes continuity/CAS first -> JOURNAL_FENCED; reference returns a validation code.
Also documents that RUNNERS.md:269 omits the runner's hidden default two-replica takeover reached only by
d19-mc1-cas-closure-bad-schema (outcome unchanged either way).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

R = "spec/SPEC-06-grants-and-delegation.md"
d2lib.assert_text(R, 213, "Every live `append()` executes in order: check continuity -> validate wire bytes -> stage `staged_entry`")
d2lib.assert_text(R, 212, "refusing **`JOURNAL_FENCED`** if another replica holds a newer `write_token`")
d2lib.assert_text("vectors/RUNNERS.md", 269, "optionally executes `replica_b_advance`")

base = d2lib.case(3, "d8-g7-11-concurrent-writer-cas-fenced-journal-fenced")
assert d2lib.pinned(base) == ("REFUSE", "JOURNAL_FENCED")
got_base = d2lib.run(base)
print("base", base["id"], "pinned", d2lib.pinned(base), "got", got_base)

variants = []
# (a) recovery body with new_write_token <= prev_write_token (semantic WIRE_INTEGER check)
a = copy.deepcopy(base)
a["inputs"]["append_body"]["new_write_token"] = 1
a["inputs"]["append_body"]["prev_write_token"] = 1
variants.append(("a: fenced replica + recovery new_write_token<=prev_write_token", a))
# (b) closure with schema-invalid subject (WIRE_MEMBER)
b = copy.deepcopy(base)
b["inputs"]["append_kind"] = "closure"
b["inputs"]["append_body"] = {"cause": "SEAL_SPENT", "observed_at": 1795220010, "observed_height": 749010,
                              "subject": {"subject_id": "not-hex", "subject_kind": "grant"}}
variants.append(("b: fenced replica + schema-invalid closure subject", b))
# (c) recovery body that would require a ChainView header proof (boundary_header_time > fenced_at + 7200, no chain)
c = copy.deepcopy(base)
c["inputs"]["append_body"]["boundary_header_time"] = c["inputs"]["append_body"]["fenced_at"] + 7201
c["inputs"]["append_body"]["boundary_height"] = 750000
variants.append(("c: fenced replica + recovery clearing proof without ChainView", c))

mismatch = 0
for label, v in variants:
    got = d2lib.run(v)
    text = ("REFUSE", "JOURNAL_FENCED")
    flag = "DIVERGES" if got != text else "agrees"
    if got != text:
        mismatch += 1
    print(f"{label}: text-prescribed={text} reference={got} -> {flag}")

# Hidden default takeover (not in RUNNERS.md:269 / runner-contract schema): show Replica A is in fact fenced
import build_security_suite as bss  # noqa: E402
src = open(os.path.join(d2lib.WT, "tools", "build_security_suite.py"), encoding="utf-8").read()
hidden = "Default legacy two-replica fencing takeover" in src
runners = d2lib.text_line("vectors/RUNNERS.md", 269)
documented = ("takeover" in runners) or ("write_token=2" in runners) or ("default" in runners and "Replica B" in runners)
bad = d2lib.case(3, "d19-mc1-cas-closure-bad-schema")
print("d19-mc1-cas-closure-bad-schema pinned", d2lib.pinned(bad), "got", d2lib.run(bad),
      "| hidden takeover in runner:", hidden, "| documented in RUNNERS.md:269:", documented)

d2lib.verdict(mismatch == len(variants),
              f"{mismatch}/{len(variants)} fenced+invalid-body variants return a validation code where SPEC-06:213 prescribes JOURNAL_FENCED")
