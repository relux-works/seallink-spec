#!/usr/bin/env python3
"""Slice X1 (draft.25 cold pre-rc1, logs / names / Tier-2 SPV) helper library.

Usage from a PoC:  sys.path.insert(0, os.path.dirname(__file__)); import x1lib; x1lib.init(argv1_or_None)
- init(repo): chdir into the checkout, put <repo>/tools on sys.path, optionally install a MUTANT verifier
  (in-memory text patch of tools/seallink_verifier.py; no tracked file is touched), import the reference.
- load_cases(pred): read the 3 security shards once (cached JSON per checkout HEAD in the scratch dir), return
  matching cases with "_shard"/"_line" provenance (line of '"id": "<cid>"' inside the shard file).
- run(case): exactly the speclint row computation (module=core -> enabled_modules ["core"]; require_jsonschema=True).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import types
from typing import Any, Callable

DEFAULT_REPO = "/home/agent/seallink-spec-d25-cold-1fd89b-x1"
SCRATCH = os.environ.get("X1_SCRATCH", "/tmp/claude-1001/s/813929563205/scratchpad/X1-logs-names-spv")
SHARDS = (
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
)
REPO: str = DEFAULT_REPO
bss = sl = sv = rm = None  # type: ignore
MUTANT_APPLIED: list[str] = []


def init(repo: str | None = None, patches: list[tuple[str, str]] | None = None, *, require_all: bool = True) -> None:
    """patches: list of (old_text, new_text) applied once each to seallink_verifier.py source in memory."""
    global REPO, bss, sl, sv, rm
    REPO = os.path.abspath(repo or DEFAULT_REPO)
    os.chdir(REPO)
    tools = os.path.join(REPO, "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    if patches:
        src = open(os.path.join(tools, "seallink_verifier.py"), encoding="utf-8").read()
        for old, new in patches:
            n = src.count(old)
            if n != 1:
                if require_all:
                    raise SystemExit(f"x1lib: mutant anchor count={n} (expected 1): {old[:90]!r}")
                continue
            src = src.replace(old, new, 1)
            MUTANT_APPLIED.append(old[:60])
        mod = types.ModuleType("seallink_verifier")
        mod.__file__ = os.path.join(tools, "seallink_verifier.py")
        sys.modules["seallink_verifier"] = mod
        exec(compile(src, mod.__file__, "exec"), mod.__dict__)
    import seallink_ref as _sl  # noqa: E402
    import seallink_verifier as _sv  # noqa: E402
    import build_security_suite as _bss  # noqa: E402
    import build_refusal_matrix as _rm  # noqa: E402
    sl, sv, bss, rm = _sl, _sv, _bss, _rm
    if patches:
        assert getattr(sv, "__file__", "").endswith("seallink_verifier.py") and sys.modules["seallink_verifier"] is sv


def head() -> str:
    return subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def _all_cases_cache() -> str:
    return os.path.join(SCRATCH, f"allcases_{head()[:12]}.json")


def all_cases() -> list[dict[str, Any]]:
    cp = _all_cases_cache()
    if os.path.exists(cp):
        return json.load(open(cp))
    out: list[dict[str, Any]] = []
    for sh in SHARDS:
        path = os.path.join(REPO, "vectors", sh)
        lines = open(path, encoding="utf-8").read().split("\n")
        idline: dict[str, int] = {}
        for i, ln in enumerate(lines, 1):
            k = ln.find('"id":"')
            if k >= 0:
                cid = ln[k + 6: ln.find('"', k + 6)]
                idline.setdefault(cid, i)
        d = json.load(open(path, encoding="utf-8"))
        for c in d["cases"]:
            c["_shard"] = sh
            c["_line"] = idline.get(c["id"])
            out.append(c)
    os.makedirs(SCRATCH, exist_ok=True)
    json.dump(out, open(cp, "w"))
    return out


def load_cases(pred: Callable[[dict[str, Any]], bool] | None = None) -> list[dict[str, Any]]:
    return [c for c in all_cases() if pred is None or pred(c)]


def get(cid: str) -> dict[str, Any]:
    for c in all_cases():
        if c["id"] == cid:
            return copy.deepcopy(c)
    raise KeyError(cid)


def anchor(c: dict[str, Any]) -> str:
    return f"S{c['_shard'][21:23].lstrip('0')}:{c['_line']}"


def run(case: dict[str, Any]) -> tuple[str, str | None]:
    c = copy.deepcopy(case)
    c.pop("_shard", None); c.pop("_line", None)
    if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):
        c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
    try:
        return bss.execute_security_case(c, require_jsonschema=True)
    except AssertionError as e:
        return "EXCEPTION", f"AssertionError:{e}"
    except Exception as e:  # noqa: BLE001
        return "EXCEPTION", f"{type(e).__name__}:{e}"


def row(case: dict[str, Any]) -> str:
    v, r = run(case)
    ok = (v, r) == (case["expected_verdict"], case.get("expected_refusal"))
    return json.dumps({"id": case["id"], "ok": ok, "refusal_code": r or "", "suite": case["_shard"], "verdict": v}, sort_keys=True)


def is_log_case(c: dict[str, Any]) -> bool:
    s = json.dumps(c["inputs"], sort_keys=True)
    return c["runner"] in ("log_checkpoint", "log_fraud") or "log_ctx" in s or "trusted_epoch_anchor" in s or "seallink-log-checkpoint/1" in s


def flip64(h: str) -> str:
    return ("0" if h[0] != "0" else "1") + h[1:]


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def origin_probe(case: dict[str, Any]) -> dict[str, Any]:
    """Run an origin_status case with all expect_* assertions stripped; return the raw automaton outcome."""
    c = copy.deepcopy(case)
    for k in list(c["inputs"]):
        if k.startswith("expect_"):
            c["inputs"].pop(k)
    box: dict[str, Any] = {}
    orig = sv.Tier1Verifier.verify_origin_and_status

    def wrap(self, *a, **kw):  # noqa: ANN001
        r = orig(self, *a, **kw)
        box["r"] = r
        return r

    sv.Tier1Verifier.verify_origin_and_status = wrap
    try:
        v, rc = run(c)
    finally:
        sv.Tier1Verifier.verify_origin_and_status = orig
    st, err = box.get("r", (None, None))
    st = st if isinstance(st, dict) else {}
    rb = (st.get("voluntary_rebind_events") or [{}])[-1].get("outcome")
    rec = (st.get("recovery_events") or [{}])[-1].get("outcome")
    return {"verdict": v, "refusal": rc, "active": (st.get("binding") or {}).get("name"), "rebind": rb, "recovery": rec,
            "capacity": st.get("capacity")}
