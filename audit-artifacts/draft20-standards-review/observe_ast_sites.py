"""Inspect the release enumerator on inert syntax; the sample file is read only as text."""
import ast
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from mutation_audit import enumerate_sites

fixture = HERE / "ast_cases.txt"
source = fixture.read_text().splitlines()
sites = enumerate_sites(fixture, mode="all")
operators = Counter(item["op"] for item in sites)
print("synthetic source only; enumerator site counts", dict(sorted(operators.items())))


def select(name, operator):
    return [x for x in sites if x["function"] == name and x["op"] == operator]


def tokens(items):
    return [source[x["line"] - 1][x["c0"]:x["c1"]] for x in items]


def check(label, value, expected):
    print(f"{label}: actual={value!r} expected={expected!r}")
    if value != expected:
        raise AssertionError(label)


codes = select("ternary", "wrong-code")
check("1 ternary: distinct registered code tokens", tokens(codes), ["WIRE_JSON", "WIRE_SIZE"])
check("2 dynamic: refusal-return", [s["code"] for s in select("dynamic", "refusal-return")], ["REFUSE(dynamic)"])
check("3a Assign: semantic and", tokens(select("assigned", "logic")), ["and"])
check("3b AnnAssign: semantic or", tokens(select("annotated", "logic")), ["or"])

# All three conjunctions have identical spelling. Identify selected operands by AST positions.
tree = ast.parse(fixture.read_text())
trailing = next(fn for fn in tree.body if fn.name == "trailing")
cond = trailing.body[0].test
selected_right = []
for s in select("trailing", "logic"):
    right = next(o for o in cond.values if o.col_offset > s["c0"])
    selected_right.append(ast.unparse(right))
check("4 trailing: independent clauses listed, guarded dereference excluded", selected_right, ["marked", "count > 0"])
print("PASS 4/4 classes; no mutation applied or executed")
