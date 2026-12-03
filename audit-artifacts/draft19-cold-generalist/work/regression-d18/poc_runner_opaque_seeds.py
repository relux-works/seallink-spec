#!/usr/bin/env python3
"""PoC (consistency, proposed HIGH): JournalSeed index snapshots are opaque, undocumented, and decide verdicts.

Stated assurances
  vectors/RUNNERS.md:8    "complete, language-independent execution contract ... so an independent clean-room
                           verifier ... can execute 100% of vectors/*.json strictly from spec/, schemas/,
                           registry/, and this document without reading any reference implementation."
  schemas/runner-contract.schema.json:5   "fully typed per-runner input subschemas (zero empty {} stubs ...)"
  schemas/runner-contract.schema.json:195 JournalSeed = "Closed declarative harness seed ABI"
  decisions/ADR-037-*.md:29 rc1 requires "fully closed typed per-runner input schemas ... zero Python-only
                           opaque fixture modes"; OPEN-QUESTIONS.md:21 rc1 "Blind Dual-Impl Gate".
Reality
  RUNNERS.md:69 only *names* the JournalSeed index snapshots (`closures`, `auth_nonces`, `sessions`,
  `log_heads`, `manifest_heads`, `migrations_applied`, ...); key syntax and value shape are never defined.
  The runner contract types them as bare {"type": "object"} maps (or oneOf object/array). Their meaning
  exists only in tools/seallink_verifier.py:838 `FencedJournal.from_dict` (e.g. closure key
  "<grant_id>:<ordinal>" = row stop; a closure seed without `cause` silently defaults to SEAL_SPENT;
  `pos`/`commitment`/`statement_heads` are accepted by schema+docs but never read).
This PoC removes each snapshot from each seed and re-executes the case with the repo executor; every
verdict that changes is a verdict a clean-room runner cannot reproduce without reading Python.

Fix: specify each snapshot's key grammar and value schema in RUNNERS.md §2.2 and replace the opaque
{"type":"object"} maps with closed $defs (or convert all seeds to `initial_entries` JournalEntry records,
which are already closed and wire-validated).
"""
import collections
import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
SNAP = ("closures", "nonces", "auth_nonces", "quotas_used", "quota_watermarks", "sessions", "manifest_heads",
        "log_heads", "statement_heads", "migrations_applied", "receipt_store")


def seeds(n, path, out):
    if isinstance(n, dict):
        if "journal_id" in n and path.endswith("journal"):
            out.append((path, n))
        for k, v in n.items():
            seeds(v, path + "/" + k, out)
    elif isinstance(n, list):
        for i, v in enumerate(n):
            seeds(v, path + "/" + str(i), out)


def get(root, path):
    node = root
    for part in path.strip("/").split("/"):
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def main() -> int:
    doc = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    jl = next(i for i, ln in enumerate(doc) if ln.startswith("- **`JournalSeed` (`inputs.journal`):**"))
    seed_doc = "\n".join(doc[jl:jl + 2])
    print(f"RUNNERS.md:{jl + 1}-{jl + 2} JournalSeed text mentions snapshots by name only:")
    for k in ("closures", "auth_nonces", "sessions", "log_heads"):
        m = re.search(r"`" + k + r"`( \[[^\]]*\])?", seed_doc)
        print(f"   `{k}` documented as: {m.group(0) if m else None!r}")
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]["JournalSeed"]["properties"]
    for k in ("closures", "auth_nonces", "sessions", "log_heads", "statement_heads", "receipt_store"):
        print(f"   runner-contract JournalSeed.{k} = {json.dumps(rc[k])}")
    src = open("tools/seallink_verifier.py", encoding="utf-8").read()
    fd = src[src.index("    def from_dict(cls, cfg"):src.index("    def replay_persisted_entries(")]
    for k in ("pos", "commitment", "statement_heads"):
        print(f"   FencedJournal.from_dict reads '{k}': {('\"' + k + '\"') in fd}")
    m_def = re.search(r'cv\["cause"\] = (.*)', fd)
    print(f"   closure seed without cause defaults to: {m_def.group(1).strip() if m_def else None}")

    import build_security_suite as bss
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    dep = collections.defaultdict(list)
    used = collections.Counter()
    for c in sec:
        out = []
        seeds(c["inputs"], "", out)
        for path, s in out:
            for k in SNAP:
                if k not in s:
                    continue
                used[k] += 1
                c2 = copy.deepcopy(c)
                del get(c2["inputs"], path)[k]
                try:
                    got = bss.execute_security_case(c2)
                except Exception as e:  # noqa: BLE001
                    got = ("EXC", type(e).__name__)
                if got != (c["expected_verdict"], c["expected_refusal"]):
                    dep[k].append(c["id"])
    print(f"seed snapshots used: {dict(used)}")
    cases = set()
    for k, v in sorted(dep.items()):
        cases.update(v)
        print(f"  {k}: {len(v)} expected verdicts change when this opaque snapshot is dropped (e.g. {v[:2]})")
    nocause = []
    for c in sec:
        out = []
        seeds(c["inputs"], "", out)
        for _, s in out:
            for key, val in s.get("closures", {}).items():
                if isinstance(val, dict) and "cause" not in val:
                    nocause.append((c["id"], key))
    print(f"closure seeds relying on the hidden cause default: {nocause}")
    if cases:
        print(f"CONFIRMED: {len(cases)} security-case verdicts depend on JournalSeed snapshots whose format is "
              f"defined only by tools/seallink_verifier.py (runner contract types them as opaque objects)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
