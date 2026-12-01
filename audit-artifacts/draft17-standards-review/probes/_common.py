"""Shared helpers for the draft.17 standards-review probes.

Every probe is a pure, offline, deterministic function of a SealLink checkout
(`--repo`, default: the checkout containing this directory). Probes import the
code under test from that checkout's `tools/` directory and never write into it.

Independent primitives (`canonical`, `sha`, `tag`, ...) are re-implemented here
from the published text (RFC 8785 subset for ASCII/integer fixtures, BIP-340
style tagged hashes) so that hash identities can be compared against the
reference implementation rather than taken from it.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
DEFAULT_REPO = HERE.parents[2]
GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def canonical(x: Any) -> bytes:
    """Independent JCS for ASCII member names and safe integers (sufficient for these fixtures)."""
    return json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tag(name: str, b: bytes) -> bytes:
    h = sha(name.encode("ascii"))
    return sha(h + h + b)


def oid(payload: Any) -> str:
    """Independent object_id = SHA256(JCS(payload))."""
    return sha(canonical(payload)).hex()


def h32(label: str) -> str:
    return sha(label.encode()).hex()


def result(r: Any) -> dict:
    return {"verdict": getattr(r, "verdict", None), "code": getattr(r, "refusal_code", None)}


class Repo:
    """Lazy loader for the code under test and the published vectors."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        tools = str(self.root / "tools")
        if tools not in sys.path:
            sys.path.insert(0, tools)
        import seallink_ref as sl  # noqa: E402
        import seallink_verifier as sv  # noqa: E402

        self.sl, self.sv = sl, sv

    def mod(self, name: str):
        import importlib

        return importlib.import_module(name)

    @property
    @lru_cache(maxsize=None)
    def security_cases(self) -> dict[str, dict]:
        data = json.loads((self.root / "vectors/security-conformance.json").read_text())
        return {c["id"]: c for c in data["cases"]}

    def case_inputs(self, case_id: str) -> dict:
        return copy.deepcopy(self.security_cases[case_id]["inputs"])

    def vectors(self, fname: str) -> Any:
        return json.loads((self.root / "vectors" / fname).read_text())


def main_for(probes: dict[str, Callable[[Repo], Any]], doc: str) -> None:
    ap = argparse.ArgumentParser(description=doc)
    ap.add_argument("--repo", type=Path, default=DEFAULT_REPO)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--only", help="comma-separated probe names")
    a = ap.parse_args()
    r = Repo(a.repo)
    names = a.only.split(",") if a.only else list(probes)
    out = {n: probes[n](r) for n in names}
    text = json.dumps(out, indent=2, sort_keys=True, default=str) + "\n"
    if a.out:
        a.out.write_text(text)
    else:
        sys.stdout.write(text)
