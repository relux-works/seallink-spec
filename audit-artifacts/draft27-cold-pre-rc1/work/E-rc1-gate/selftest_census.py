"""Census of tools/verify_rc1_gate.py --self-test: static + dynamic counts of assertions and
negative controls, and location of the six D27-FIX-01 controls.

Usage: python -I selftest_census.py <spec_tree> <out.json>
"""
from __future__ import annotations

import ast
import json
import re
import sys
import time
from pathlib import Path


def main() -> int:
    tree = Path(sys.argv[1]).resolve()
    outp = Path(sys.argv[2])
    gate_p = tree / "tools" / "verify_rc1_gate.py"
    src = gate_p.read_text(encoding="utf-8")
    mod = ast.parse(src)
    fn = next(n for n in mod.body if isinstance(n, ast.FunctionDef) and n.name == "run_self_test")
    assert_lines: set[int] = set()
    neg_handlers: dict[int, int] = {}  # handler first-body-line -> try line
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            assert_lines.add(node.lineno)
        if isinstance(node, ast.Try) and node.orelse:
            raises_ae = any(isinstance(s, ast.Raise) and "AssertionError" in ast.unparse(s) for s in node.orelse)
            if raises_ae:
                for h in node.handlers:
                    neg_handlers[h.body[0].lineno] = node.lineno
    lines = src.splitlines()
    d27_start = next(i for i, l in enumerate(lines, 1) if "D27-FIX-01 / D27-FIX-09 negative & positive self-test controls" in l)
    d27_ctrls = []
    for i in range(d27_start, fn.end_lineno + 1):
        m = re.match(r"\s*# \((\d)\) (.*)", lines[i - 1])
        if m:
            d27_ctrls.append({"n": int(m.group(1)), "line": i, "text": m.group(2)[:160]})
    sys.path.insert(0, str(tree / "tools"))
    import verify_rc1_gate as G
    assert Path(G.__file__).resolve() == gate_p
    hits_assert: dict[int, int] = {}
    hits_neg: dict[int, int] = {}
    code = G.run_self_test.__code__

    def tracer(frame, event, arg):
        if frame.f_code is code:
            if event == "line":
                ln = frame.f_lineno
                if ln in assert_lines:
                    hits_assert[ln] = hits_assert.get(ln, 0) + 1
                if ln in neg_handlers:
                    hits_neg[ln] = hits_neg.get(ln, 0) + 1
            return tracer
        return None
    t0 = time.time()
    sys.settrace(tracer)
    try:
        rc = G.run_self_test()
    finally:
        sys.settrace(None)
    res = {
        "gate": str(gate_p),
        "python": sys.version.split()[0],
        "rc": rc,
        "secs": round(time.time() - t0, 2),
        "static_assert_statements": len(assert_lines),
        "static_negative_control_try_blocks": len(neg_handlers),
        "dynamic_assert_executions": sum(hits_assert.values()),
        "dynamic_distinct_asserts_executed": len(hits_assert),
        "asserts_never_executed": sorted(assert_lines - set(hits_assert)),
        "dynamic_negative_controls_tripped": sum(hits_neg.values()),
        "negative_control_blocks_never_tripped": sorted(v for k, v in neg_handlers.items() if k not in hits_neg),
        "d27_fix01_section_line": d27_start,
        "d27_fix01_controls": d27_ctrls,
    }
    outp.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps({k: v for k, v in res.items() if k != "d27_fix01_controls"}, indent=1))
    for c in d27_ctrls:
        print(f"  D27-FIX-01({c['n']}) @ line {c['line']}: {c['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
