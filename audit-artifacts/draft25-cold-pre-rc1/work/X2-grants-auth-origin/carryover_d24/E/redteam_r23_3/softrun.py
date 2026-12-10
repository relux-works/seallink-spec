"""Run a red-team PoC with every `assert` turned into a soft check (records failures, continues)."""
import ast, sys, traceback
path = sys.argv[1]
src = open(path).read()
tree = ast.parse(src)
FAILS = []
class T(ast.NodeTransformer):
    def visit_Assert(self, node):
        seg = ast.get_source_segment(src, node) or ""
        seg = seg.replace("\n", " ")[:160]
        body = ast.parse(
            "try:\n    __ok = bool(__T__)\nexcept Exception as __e:\n    __ok = False\n"
            f"if not __ok:\n    __SOFT_FAILS.append(({node.lineno}, {seg!r}))\n"
        ).body
        # substitute __T__ with node.test
        class Sub(ast.NodeTransformer):
            def visit_Name(self, n):
                if n.id == "__T__":
                    return node.test
                return n
        body = [Sub().visit(b) for b in body]
        return body
tree = T().visit(tree)
ast.fix_missing_locations(tree)
g = {"__name__": "__main__", "__file__": path, "__SOFT_FAILS": FAILS}
try:
    exec(compile(tree, path, "exec"), g)
except SystemExit:
    pass
except Exception:
    traceback.print_exc()
print("SOFT-ASSERT FAILURES (red-team expectation of draft.23 behavior NOT met => changed in draft.24):")
for ln, seg in FAILS:
    print(f"  L{ln}: {seg}")
