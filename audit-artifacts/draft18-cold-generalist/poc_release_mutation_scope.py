#!/usr/bin/env python3
"""Compare bare-flag conditional connectives with the read-only logic site enumerator."""
import ast
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("mutation_audit", ROOT / "tools/mutation_audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def flag(value):
    if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not):
        value = value.operand
    return isinstance(value, ast.Name)


def main():
    for target, file in audit.TARGET_FILES.items():
        source = (ROOT / file).read_text()
        offered = {s["line"] for s in audit.enumerate_sites(ROOT / file, "logic", target_key=target)}
        conditions = set()
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.If) or not isinstance(node.test, ast.BoolOp):
                continue
            test = node.test
            if (len(test.values) == 2 and all(flag(v) for v in test.values)
                    and test.lineno == test.end_lineno):
                conditions.add(test.lineno)
        print(f"{file}: bare-flag conditional lines={len(conditions)} enumerated={len(conditions & offered)}")
        if target == "adapter":
            line = next(i for i, text in enumerate(source.splitlines(), 1)
                        if "if allow_local_clock_for_testing and not is_regtest_net:" in text)
            print(f"  {file}:{line}: independent flags for test clock and network; enumerated={line in offered}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
