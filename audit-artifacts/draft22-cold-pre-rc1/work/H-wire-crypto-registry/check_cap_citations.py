#!/usr/bin/env python3
"""Check (slice H, task 3): every per-type byte cap cited in prose agrees with registry/object-types.json max_bytes.

Files: the 41 normative files (Markdown + JSON descriptions) and the published claims README.md, CHANGELOG.md
(draft.22 section only), decisions/ADR-*.md, guides/*.md.
A citation is a registered type string followed (same clause) by a byte figure (`16384` B, `16,384 B`, `<= 1 MiB`,
`128 KB`, `max_bytes = 131072`) [pass 1], or a byte figure followed by "for `type`[, `type` ... and `type`]" [pass 2].
Adapted from draft.21 work/B-wire-maxima/poc_cap_citations.py (corpus-only).  Every hit is logged for manual review.
RESULT: CONFIRMED iff any citation disagrees with the registry.
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import OBJECT_TYPES, REPO, CORPUS, read_text, write_json, LOGDIR, result, line_of

UNITS = {"b": 1, "bytes": 1, "kb": 1024, "kib": 1024, "mib": 1048576, "mb": 1048576}
NUM = r"(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*`?\s*(B|bytes|KB|KiB|MiB|MB)?\b"


def parse_val(num, unit):
    v = float(num.replace(",", ""))
    if unit:
        v *= UNITS[unit.lower()]
    return int(v)


texts = {rel: read_text(rel) for rel in CORPUS}
texts["README.md"] = read_text("README.md")
ch = read_text("CHANGELOG.md")
i22 = ch.index("## [1.0.0-draft.22]")
i21 = ch.index("## [1.0.0-draft.21]")
texts["CHANGELOG.md[draft.22]"] = ch[i22:i21]
for p in sorted(glob.glob(os.path.join(REPO, "decisions", "ADR-*.md")) + glob.glob(os.path.join(REPO, "guides", "*.md"))):
    texts[os.path.relpath(p, REPO)] = open(p, encoding="utf-8").read()

types = sorted(OBJECT_TYPES, key=len, reverse=True)
tpat = re.compile(r"`?(" + "|".join(re.escape(t) for t in types) + r")`?")
rows, bad = [], []
for fn, s in texts.items():
    for m in tpat.finditer(s):
        t = m.group(1)
        tail = s[m.end(): m.end() + 90]
        stop = re.search(r"(;\s|\.\s|\||\"\s*,|\n)", tail)
        if stop:
            tail = tail[: stop.start()]
        nxt = tpat.search(tail)
        if nxt:
            tail = tail[: nxt.start()]
        mm = re.search(r"(?:<=|≤|max_bytes\s*=|cap(?:ped)?\s*(?:to|at)?|ceiling|=)?\s*\(?\[?`?" + NUM, tail)
        if not mm:
            continue
        if not mm.group(2) and not re.search(r"max_bytes|<=|≤", tail[: mm.start() + 12]):
            continue
        unit = mm.group(2)
        try:
            v = parse_val(mm.group(1), unit)
        except Exception:
            continue
        if v < 512:
            continue
        after = tail[mm.end(): mm.end() + 3]
        before = tail[max(0, mm.start() - 12): mm.start() + 1]
        if unit is None and (after.startswith("s") or "exp" in before or "TTL" in before or "+" in before):
            continue
        ln = line_of(s, m.start())
        ok = v == OBJECT_TYPES[t]["max_bytes"]
        row = {"file": fn, "line": ln, "type": t, "cited": v, "registry": OBJECT_TYPES[t]["max_bytes"], "ok": ok,
               "pass": 1, "context": s[m.start(): m.end() + 90].replace("\n", " "),
               "before": s[max(0, m.start() - 200): m.start()].replace("\n", " ")}
        rows.append(row)
        if not ok:
            bad.append(row)
lst = re.compile(r"`?(\d{1,3}(?:,\d{3})+|\d{4,8})(?:\s*(B|bytes))?`?(?:\s*\[`[^`]+`\])?(?:\s*/\s*`[^`]+`)?(?:\s*\(`[^`]+`\))?\s+for\s+((?:(?:the\s+\d\s+[a-z-]+\s+)?(?:ward-signable\s+)?\(?`seallink-[a-z0-9{},-]+/1`\)?(?:\s*/\s*|,\s*(?:and\s+|or\s+)?|\s+and\s+|\s+or\s+)?)+)")
for fn, s in texts.items():
    for m in lst.finditer(s):
        v = parse_val(m.group(1), m.group(2))
        names = []
        for t in re.findall(r"`(seallink-[a-z0-9{},-]+/1)`", m.group(3)):
            m2 = re.match(r"seallink-\{([a-z0-9,]+)\}-([a-z0-9-]+)/1", t)
            names += [f"seallink-{x}-{m2.group(2)}/1" for x in m2.group(1).split(",")] if m2 else [t]
        for t in names:
            if t not in OBJECT_TYPES:
                continue
            ok = v == OBJECT_TYPES[t]["max_bytes"]
            row = {"file": fn, "line": line_of(s, m.start()), "type": t, "cited": v,
                   "registry": OBJECT_TYPES[t]["max_bytes"], "ok": ok, "pass": 2, "context": m.group(0)[:160]}
            rows.append(row)
            if not ok:
                bad.append(row)
# known pass-1 artefacts (a figure that belongs to the NEXT clause), reviewed manually -> see logs
FP = []
real_bad = []
for r in bad:
    c = r["context"]
    if r["pass"] == 1 and r["type"] == "seallink-member-entry/1" and r["cited"] == 1048576:
        FP.append(r)  # the figure after member-entry belongs to the next clause (invocation/log-fraud/ticket)
    elif r["file"].startswith("decisions/ADR-035") and r["cited"] == 65536 and "draft.15" in r.get("before", ""):
        FP.append(r)  # historical: "In `draft.15`, ... max_bytes (`65,536 B`) made portable fraud proofs fail ..."
    else:
        real_bad.append(r)
write_json(os.path.join(LOGDIR, "cap_citations.json"), {"rows": rows, "mismatches": real_bad, "fp": FP})
print(f"{len(rows)} type->byte citations checked in {len(texts)} texts ({sum(1 for r in rows if r['file'] in CORPUS)} in the 41 files); excluded as non-claims: {[(r['file'], r['line']) for r in FP]}")
for r in real_bad:
    print(f"MISMATCH {r['file']}:{r['line']} {r['type']} cited={r['cited']} registry={r['registry']} :: {r['context'][:170]}")
result(bool(real_bad), f"{len(real_bad)} citation(s) disagree with registry max_bytes" if real_bad else
       f"{len(rows) - len(FP)}/{len(rows) - len(FP)} type->byte claims agree with registry max_bytes ({len(FP)} non-claims excluded)")
