#!/usr/bin/env python3
"""PoC (slice B): cross-check every per-type byte cap cited in prose (spec/, profiles/PROFILE-*-v1.md,
CONFORMANCE.md, vectors/RUNNERS.md, README.md, CHANGELOG.md [current section only], decisions/ADR-*.md)
against registry/object-types.json max_bytes.

A citation = a registered type string followed within the same clause by a byte figure such as
`16384` B, `16,384 B`, `<= 1 MiB`, `(4 MiB)`, `128 KB`, `max_bytes = 131072`.
RESULT: CONFIRMED iff any citation disagrees with the registry (prints each).
"""
import glob, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import OBJECT_TYPES, REPO, WORKDIR, write_json, result

UNITS = {"b": 1, "bytes": 1, "kb": 1024, "kib": 1024, "mib": 1048576, "mb": 1048576}
NUM = r"(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*`?\s*(B|bytes|KB|KiB|MiB|MB)?\b"


def parse_val(num, unit):
    v = float(num.replace(",", ""))
    if unit:
        v *= UNITS[unit.lower()]
    return int(v)


def main():
    files = sorted(glob.glob(os.path.join(REPO, "spec", "*.md")) +
                   [os.path.join(REPO, "profiles", f) for f in ("PROFILE-agent-v1.md", "PROFILE-artifact-v1.md", "PROFILE-mail-v1.md")] +
                   [os.path.join(REPO, f) for f in ("CONFORMANCE.md", "README.md", "vectors/RUNNERS.md", "OPEN-QUESTIONS.md")] +
                   glob.glob(os.path.join(REPO, "decisions", "ADR-*.md")))
    ch = open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8").read()
    cur = ch.split("\n## ", 2)
    texts = {os.path.relpath(f, REPO): open(f, encoding="utf-8").read() for f in files}
    texts["CHANGELOG.md(draft.21 section)"] = cur[0] + ("\n## " + cur[1] if len(cur) > 1 else "")
    types = sorted(OBJECT_TYPES, key=len, reverse=True)
    tpat = re.compile(r"`(" + "|".join(re.escape(t) for t in types) + r")`")
    rows, bad = [], []
    for fn, s in texts.items():
        for m in tpat.finditer(s):
            t = m.group(1)
            # clause after the type up to 90 chars, stop at '; ' or '. ' or another type mention
            tail = s[m.end(): m.end() + 90]
            stop = re.search(r"(;\s|\.\s|\|)", tail)
            if stop:
                tail = tail[: stop.start()]
            nxt = tpat.search(tail)
            if nxt:
                tail = tail[: nxt.start()]
            mm = re.search(r"(?:<=|≤|max_bytes\s*=|cap(?:ped)?\s*(?:to|at)?|ceiling|=)?\s*\(?\[?`?" + NUM, tail)
            if not mm or not mm.group(2) and not re.search(r"max_bytes|<=|≤", tail[: mm.start() + 12] if mm else ""):
                continue
            unit = mm.group(2)
            try:
                v = parse_val(mm.group(1), unit)
            except Exception:
                continue
            if v < 512 or (unit is None and v not in {OBJECT_TYPES[t]["max_bytes"]} and v < 1000):
                continue
            after = tail[mm.end(): mm.end() + 3]
            before = tail[max(0, mm.start() - 12): mm.start() + 1]
            if unit is None and (after.startswith("s") or "exp" in before or "TTL" in before or "+" in before):
                continue  # seconds / time arithmetic, not a byte cap
            ln = s.count("\n", 0, m.start()) + 1
            ok = v == OBJECT_TYPES[t]["max_bytes"]
            row = {"file": fn, "line": ln, "type": t, "cited": v, "registry": OBJECT_TYPES[t]["max_bytes"], "ok": ok,
                   "context": (s[m.start(): m.end() + 90]).replace("\n", " ")}
            rows.append(row)
            if not ok:
                bad.append(row)
    # second pass: "<N> B ... for `type`[, `type` ... and `type`]" (number precedes the type list)
    lst = re.compile(r"`?(\d{1,3}(?:,\d{3})+|\d{4,8})(?:\s*(B|bytes))?`?(?:\s*\[`[^`]+`\])?(?:\s*/\s*`[^`]+`)?(?:\s*\(`[^`]+`\))?\s+for\s+((?:(?:the\s+\d\s+[a-z-]+\s+)?(?:ward-signable\s+)?\(?`seallink-[a-z0-9{},-]+/1`\)?(?:\s*/\s*|,\s*(?:and\s+|or\s+)?|\s+and\s+|\s+or\s+)?)+)")
    for fn, s2 in texts.items():
        for m in lst.finditer(s2):
            v = parse_val(m.group(1), m.group(2))
            names = []
            for t in re.findall(r"`(seallink-[a-z0-9{},-]+/1)`", m.group(3)):
                mm2 = re.match(r"seallink-\{([a-z0-9,]+)\}-([a-z0-9-]+)/1", t)
                names += [f"seallink-{x}-{mm2.group(2)}/1" for x in mm2.group(1).split(",")] if mm2 else [t]
            for t in names:
                if t not in OBJECT_TYPES:
                    continue
                ln = s2.count("\n", 0, m.start()) + 1
                ok = v == OBJECT_TYPES[t]["max_bytes"]
                row = {"file": fn, "line": ln, "type": t, "cited": v, "registry": OBJECT_TYPES[t]["max_bytes"], "ok": ok,
                       "context": m.group(0)[:160], "pass": 2}
                rows.append(row)
                if not ok:
                    bad.append(row)
    # pass-1 false positive: "`8192` B for member-entry and `1048576` B ..." — the number AFTER member-entry belongs to invocation
    bad = [r for r in bad if not (r.get("pass") is None and r["type"] == "seallink-member-entry/1" and r["cited"] == 1048576)]
    write_json(os.path.join(WORKDIR, "measurements_cap_citations.json"), {"rows": rows, "mismatches": bad})
    print(f"{len(rows)} type->byte citations checked")
    for r in bad:
        print(f"MISMATCH {r['file']}:{r['line']} {r['type']} cited={r['cited']} registry={r['registry']} :: {r['context'][:170]}")
    result(bool(bad), f"{len(bad)} citation(s) disagree with registry max_bytes" if bad else "all type->byte citations agree")


if __name__ == "__main__":
    main()
