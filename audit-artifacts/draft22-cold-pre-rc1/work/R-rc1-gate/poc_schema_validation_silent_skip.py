#!/usr/bin/env python3
"""PoC R-06: verify_rc1_gate._validate_manifest_schema() (verify_rc1_gate.py:459-479) returns silently when the schema file
is absent or when jsonschema/referencing cannot be imported. The module docstring (:8-9) instead promises
"fail-closed verification of conformance/independent-verification.json against
conformance/schemas/independent-verification.schema.json".
On a v1.0.0-rc1-labelled throw-away clone, the same schema-INVALID manifests are run under two interpreters:
  python -I     (jsonschema 4.23 importable)       -> rejected by the closed schema
  python -I -S  (site-packages off: no jsonschema) -> accepted, exit 0
Cases: an extra top-level property, and a junk third implementations[] entry.
"""
from __future__ import annotations

import copy
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rc1lib as L  # noqa: E402


def main() -> int:
    work = L.DEFAULT_WORK / "poc" / "schemaskip"
    if work.exists():
        shutil.rmtree(work)
    clone = L.ensure_clone(work)
    G = L.load_gate(clone / "tools" / "verify_rc1_gate.py")
    tag = "v1.0.0-rc1"
    tree, _ = L.make_tree(work, clone, tag, tag, G)
    K = work / "keys"
    L.gen_keys(K, ["go", "rust"])
    nd = L.canonical_ndjson(work)
    rt = L.stage_runner(work, clone)
    H = L.honest_signers(K)
    base = L.build_manifest(K, tag, L.digests(G, tree, tag), L.CANON_SHA, L.CANON_ROWS)
    m1 = copy.deepcopy(base)
    m1["unreviewed_note"] = "x"
    m2 = copy.deepcopy(base)
    m2["implementations"].append({"language": "python", "status": "pass"})
    res = {}
    for name, man in (("extra_top_level", m1), ("junk_entry", m2)):
        for flags in (("-I",), ("-I", "-S")):
            rc, out = L.gate_cli(rt, tree, tag, nd, manifest=man, imp_signers=H, pyflags=flags)
            res[(name, " ".join(flags))] = rc
            print(f"{name:16s} python {' '.join(flags):6s} exit={rc} :: {L.last_line(out)[:130]}")
    ok = all(res[(n, "-I")] != 0 and res[(n, "-I -S")] == 0 for n in ("extra_top_level", "junk_entry"))
    if ok:
        print("RESULT: CONFIRMED -- schema-invalid manifests are rejected with jsonschema but accepted (exit 0) when jsonschema is not importable")
        return 0
    print(f"RESULT: NOT-CONFIRMED -- {res}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED -- error: {exc}")
        sys.exit(2)
