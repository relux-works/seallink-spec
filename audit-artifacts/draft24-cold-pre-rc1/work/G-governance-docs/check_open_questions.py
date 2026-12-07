#!/usr/bin/env python3
"""Item 2: parse every OPEN-QUESTIONS.md entry (status, Blocks), count items blocking v1.0.0/rc1, cross-check
OQ-006 against CONFORMANCE §4 / SPEC-00 §5.1 / README / CHANGELOG wording, and look for any text claiming
chain-tested is satisfied. Also used as the PoC for the OQ-006 headline-wording LOW (exit 0 = wording mismatch)."""
import re, sys, glob, subprocess
def L(p): return open(p, encoding="utf-8").read().split("\n")
OQ = L("OPEN-QUESTIONS.md")
rows = []
for i, l in enumerate(OQ, 1):
    m = re.match(r"^\| `(OQ-\d{3})` \| (.*?) \| (.*?) \| (.*?) \| (.*?) \| (.*) \|$", l)
    if m: rows.append(dict(line=i, id=m.group(1), owner=m.group(2), status=m.group(3).strip("`"), blocks=m.group(4), topic=m.group(5)[:80]))
    m2 = re.match(r"^\| `(OQ-\d{3})` \| (.*?) \| (.*?) \| (.*?) \| (.*?) \|$", l)
    if m2 and not m: rows.append(dict(line=i, id=m2.group(1), owner=m2.group(2), status="decided-constant", blocks="-", topic=m2.group(3)[:60] + " = " + m2.group(4)[:40]))
closed = re.findall(r"`(OQ-\d{3})` \(\*\*[^*]+\*\*\) was closed", "\n".join(OQ))
print("== OPEN-QUESTIONS.md entries")
for r in rows: print(f"  OPEN-QUESTIONS.md:{r['line']} {r['id']} status={r['status']!r} blocks={r['blocks']!r} owner={r['owner']} :: {r['topic']}")
print(f"  closed (prose): {closed}")
op = [r for r in rows if r["status"] == "open"]
blk_v1 = [r for r in op if re.search(r"v1\.0\.0|rc1|`1\.0`", r["blocks"]) and "post-1.0" not in r["blocks"]]
print(f"open items: {len(op)} ({[r['id'] for r in op]}); decided constants: {sum(1 for r in rows if r['status']=='decided-constant')}")
print(f"open items whose Blocks names v1.0.0/rc1: {len(blk_v1)} {[r['id'] for r in blk_v1]}")
print(f"Blocks column values among open items: {sorted({r['blocks'] for r in op})}")
gate = [i for i, l in enumerate(OQ, 1) if "Blocks: rc1" in l]
print(f"non-table rc1 gate blockquote(s) with 'Blocks: rc1': OPEN-QUESTIONS.md:{gate}")
print(f"conformance/independent-verification.json tracked at HEAD: {bool(subprocess.run(['git','ls-files','conformance/independent-verification.json'],capture_output=True,text=True).stdout.strip())}")
oq6 = [r for r in rows if r["id"] == "OQ-006"][0]
txt6 = OQ[oq6["line"] - 1]
print(f"OQ-006 row: status={oq6['status']} blocks={oq6['blocks']} ; says mainnet/fee competition 'remain required before `chain-tested` maturity': {'remain required before `chain-tested` maturity' in txt6}")
# any text claiming chain-tested achieved?
mat = {}
for p in glob.glob("spec/SPEC-0*.md") + glob.glob("profiles/PROFILE-*-v1.md"):
    m = re.search(r"^- \*\*Evidence / Maturity:\*\* `([^`]+)`", open(p, encoding="utf-8").read(), re.M)
    if m: mat[p] = m.group(1)
print(f"Evidence/Maturity values: {sorted(set(mat.values()))} (chain-tested claimed anywhere: {'chain-tested' in mat.values()})")
claims = subprocess.run(["git", "grep", "-n", "-E", "OQ-006 -> chain-tested|OQ-006: chain-tested", "--", ":!*.py"], capture_output=True, text=True).stdout.strip().split("\n")
claims = [c.split(":")[0] + ":" + c.split(":")[1] for c in claims if c]
print(f"headline phrasings 'OQ-006 -> chain-tested' / 'OQ-006: chain-tested': {claims}")
c69 = L("CONFORMANCE.md")[68]; s120 = L("spec/SPEC-00-architecture.md")[119]
print(f"CONFORMANCE.md:69 chain-tested needs mainnet propagation+fee competition across Go AND Rust: {'fee-competition' in c69 and 'Go and Rust' in c69}")
print(f"SPEC-00:120 same: {'fee-competition' in s120 and 'Go and Rust' in s120}")
s121 = L("spec/SPEC-00-architecture.md")[120]
print(f"SPEC-00:121 v1.0.0 freeze gated by dual-impl (not chain-tested): {'gated by `dual-impl`' in s121 and 'chain-tested' not in s121}")
mixed = len({r['blocks'] for r in op}) > 1 and any('chain-tested' in r['blocks'] for r in op) and any('post-1.0' in r['blocks'] for r in op)
if claims and mixed and oq6["status"] == "open":
    print(f"RESULT: CONFIRMED OQ-006 remains `open` with Blocks `chain-tested` (a maturity stage, while the other open rows use the release horizon `post-1.0`), yet {len(claims)} published headlines phrase it as 'OQ-006 -> chain-tested' / 'OQ-006: chain-tested' ({', '.join(claims)}), which reads as a recorded chain-tested status; no text claims chain-tested maturity is achieved")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED"); sys.exit(1)
