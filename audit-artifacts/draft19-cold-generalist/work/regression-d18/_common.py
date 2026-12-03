"""Shared read-only loaders for the consistency-domain PoCs (stdlib + jsonschema only).

All paths are resolved relative to the repo root (three levels above work/consistency).
Nothing here writes anywhere.
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
assert (ROOT / "spec" / "SPEC-00-architecture.md").exists(), ROOT

NORMATIVE_PROSE = (
    sorted(glob.glob(str(ROOT / "spec" / "SPEC-0*.md")))
    + sorted(glob.glob(str(ROOT / "profiles" / "PROFILE-*-v1.md")))
    + [str(ROOT / "CONFORMANCE.md"), str(ROOT / "OPEN-QUESTIONS.md")]
)
INFORMATIVE = (
    [str(ROOT / "README.md"), str(ROOT / "archive" / "rule-inventory.md"),
     str(ROOT / "guides" / "GUIDE-01-custody-and-signers.md"),
     str(ROOT / "vectors" / "RUNNERS.md")]
    + sorted(glob.glob(str(ROOT / "decisions" / "*.md")))
)


def rel(p) -> str:
    return os.path.relpath(str(p), str(ROOT))


def load(path: str):
    with open(ROOT / path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def registries() -> dict:
    return {Path(p).name: json.load(open(p, encoding="utf-8"))
            for p in sorted(glob.glob(str(ROOT / "registry" / "*.json")))}


def schemas() -> dict:
    out = {}
    for p in sorted(glob.glob(str(ROOT / "schemas" / "*.schema.json"))) + [
            str(ROOT / "conformance" / "schemas" / "chainview.schema.json")]:
        out[rel(p)] = json.load(open(p, encoding="utf-8"))
    return out


def lines(path: str):
    """Yield (lineno, text) for a repo-relative or absolute path."""
    p = Path(path)
    if not p.is_absolute():
        p = ROOT / path
    with open(p, "r", encoding="utf-8") as fh:
        for i, ln in enumerate(fh, 1):
            yield i, ln.rstrip("\n")


def grep(path: str, pattern: str, flags=0):
    rx = re.compile(pattern, flags)
    return [(i, ln) for i, ln in lines(path) if rx.search(ln)]


def resolve_pointer(doc, pointer: str):
    node = doc
    if pointer in ("", "#"):
        return node
    for part in pointer.lstrip("#").lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            node = node[int(part)]
        else:
            node = node[part]
    return node


def make_validator_registry():
    """Return (registry, by_id) wiring every schema $id for cross-file $ref resolution."""
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    reg = Registry()
    by_id = {}
    for path, doc in schemas().items():
        res = Resource.from_contents(doc, default_specification=DRAFT202012)
        reg = reg.with_resource(doc["$id"], res)
        by_id[doc["$id"]] = (path, doc)
    return reg, by_id


def validator_for(schema_path: str, pointer: str = ""):
    """Draft 2020-12 validator for schemas/<file>#<pointer>, with cross-file refs resolved."""
    from jsonschema import Draft202012Validator
    reg, _ = make_validator_registry()
    doc = schemas()[schema_path]
    ref = doc["$id"] + ("#" + pointer if pointer else "")
    return Draft202012Validator({"$ref": ref}, registry=reg,
                                format_checker=None)


def finish(ok: bool, statement: str):
    if ok:
        print(f"CONFIRMED: {statement}")
        sys.exit(0)
    print("NOT REPRODUCED")
    sys.exit(1)
