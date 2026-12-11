"""Which `$ref` occurrences of the conformance schemas does the trusted speclint actually evaluate?

Usage: python -I instr_ref_coverage.py <tree> <trusted_tools_dir> <out.json>

Annotates every `$ref`-bearing object in conformance/schemas/*.schema.json of <tree> (a throwaway
checkout) with a unique "$comment" (annotation-only keyword in Draft 2020-12), wraps the
Draft202012Validator `$ref` keyword to record which annotated objects are evaluated, and runs the
trusted speclint main() in-process (--strict --require-jsonschema). Unevaluated occurrences are the
positions where a broken/placeholder `$ref` would not be noticed by speclint's lazy resolution.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def annotate(node, path, out, fname):
    if isinstance(node, dict):
        if "$ref" in node:
            occ = f"occ:{fname}:{len(out)}"
            node["$comment"] = occ
            out[occ] = {"pointer": path, "ref": node["$ref"]}
        for k, v in list(node.items()):
            if k != "$comment":
                annotate(v, f"{path}/{k}", out, fname)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            annotate(v, f"{path}/{i}", out, fname)


def main() -> int:
    tree, tools, outp = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    occs: dict[str, dict] = {}
    for rel in ("conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json"):
        p = tree / rel
        doc = json.loads(p.read_text(encoding="utf-8"))
        annotate(doc, "#", occs, Path(rel).name)
        p.unlink()
        p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.environ["SEALLINK_ROOT"] = str(tree)
    sys.path.insert(0, str(tools))
    from jsonschema import Draft202012Validator
    orig = Draft202012Validator.VALIDATORS["$ref"]
    seen: dict[str, int] = {}

    def wrapped(validator, ref, instance, schema):
        c = schema.get("$comment") if isinstance(schema, dict) else None
        if isinstance(c, str) and c.startswith("occ:"):
            seen[c] = seen.get(c, 0) + 1
        return orig(validator, ref, instance, schema)
    Draft202012Validator.VALIDATORS["$ref"] = wrapped
    import speclint
    sys.argv = ["speclint.py", "--strict", "--require-jsonschema"]
    try:
        rc = speclint.main()
    except SystemExit as exc:
        rc = exc.code
    res = {"speclint_rc": rc, "total_ref_occurrences": len(occs), "evaluated": {}, "never_evaluated": {}}
    for occ, info in occs.items():
        (res["evaluated"] if occ in seen else res["never_evaluated"])[occ] = {**info, "hits": seen.get(occ, 0)}
    outp.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps({"speclint_rc": rc, "total": len(occs), "evaluated": len(res["evaluated"]),
                      "never_evaluated": len(res["never_evaluated"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
