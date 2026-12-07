#!/usr/bin/env python3
"""Compact word-level diff of files between two commits (read-only git show).
Usage: diff_words.py OLD NEW path [path...]  -> prints changed word segments with context."""
import subprocess, sys, difflib, re
old, new, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
CTX = 10
def show(rev, p):
    r = subprocess.run(["git", "show", f"{rev}:{p}"], capture_output=True)
    return r.stdout.decode("utf-8") if r.returncode == 0 else ""
for p in paths:
    a = show(old, p).split("\n"); b = show(new, p).split("\n")
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        A = "\n".join(a[i1:i2]); B = "\n".join(b[j1:j2])
        wa = re.findall(r"\S+|\n", A); wb = re.findall(r"\S+|\n", B)
        ws = difflib.SequenceMatcher(a=wa, b=wb, autojunk=False)
        for t2, x1, x2, y1, y2 in ws.get_opcodes():
            if t2 == "equal":
                continue
            ctx_l = " ".join(w for w in wb[max(0, y1-CTX):y1] if w != "\n")
            ctx_r = " ".join(w for w in wb[y2:y2+CTX] if w != "\n")
            rem = " ".join(w for w in wa[x1:x2] if w != "\n")
            add = " ".join(w for w in wb[y1:y2] if w != "\n")
            print(f"{p}:{j1+1}: ...{ctx_l[-160:]} [-{rem[:900]}-] {{+{add[:900]}+}} {ctx_r[:160]}...")
