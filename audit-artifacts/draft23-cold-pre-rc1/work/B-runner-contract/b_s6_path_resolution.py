#!/usr/bin/env python3
"""Resolve every dotted data path that RUNNERS §6.1-§6.4 names (rooted at a trace top-level key, or at the
`branch_a`/`branch_b` aliases §6.2 defines) against the corresponding trace JSON. Clean-room. Run from repo root."""
import json
import re

FILES = {"6.1": "vectors/trace-01-mail-offline-revoke.json", "6.2": "vectors/trace-02-guardian-succession-assent.json",
         "6.3": "vectors/trace-03-delegation-pool-single-use.json", "6.4": "vectors/trace-04-agent-guardian-intake.json"}
ALIAS = {"branch_a": "name_recovery_positive_traces.branch_a_timely_0x10_cancel_restores_b1",
         "branch_b": "name_recovery_positive_traces.branch_b_post_delay_recovery_promotes_b3"}


def resolve(d, path):
    o = d
    for p in path.split("."):
        m = re.match(r"^([a-z0-9_]+)(\[(\d+)\])?$", p)
        if not m:
            return False
        k = m.group(1)
        if isinstance(o, dict) and k in o:
            o = o[k]
        elif isinstance(o, list) and o and all(isinstance(x, dict) for x in o) and any(k in x for x in o):
            o = next(x[k] for x in o if k in x)
        else:
            return False
        if m.group(3) is not None:
            if isinstance(o, list) and int(m.group(3)) < len(o):
                o = o[int(m.group(3))]
            else:
                return False
    return True


def main():
    L = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    cur, blocks = None, {k: [] for k in FILES}
    for ln in L:
        m = re.match(r"^- \*\*§(6\.\d)", ln)
        if m:
            cur = m.group(1)
        elif ln.startswith("## 7"):
            cur = None
        if cur:
            blocks[cur].append(ln)
    total, bad = 0, []
    for sec, f in FILES.items():
        d = json.load(open(f, encoding="utf-8"))
        paths = set(re.findall(r"(?<![A-Za-z0-9_./-])([a-z_][a-z0-9_]*(?:\[\d+\])?(?:\.[a-z0-9_]+(?:\[\d+\])?)+)", "\n".join(blocks[sec])))
        for p in sorted(paths):
            first = p.split(".")[0].split("[")[0]
            if first in ALIAS:
                p2 = ALIAS[first] + p[len(first):]
            elif first in d:
                p2 = p
            else:
                continue
            total += 1
            if not resolve(d, p2):
                bad.append((sec, p))
    print("dotted §6 paths checked: %d; unresolved: %s" % (total, bad))


if __name__ == "__main__":
    main()
