#!/usr/bin/env python3
"""List backticked identifiers in ADRs/docs that do not occur verbatim anywhere in the normative corpus."""
import re, os, sys, glob, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vocab import Vocab
repo = sys.argv[1]
V = Vocab(repo)
R = lambda *a: os.path.join(repo, *a)
docs = sorted(glob.glob(R('decisions/ADR-*.md')))
if len(sys.argv) > 2:
    docs = [R(x) for x in sys.argv[2:]]
tools_text = '\n'.join(open(f, encoding='utf-8').read() for f in sorted(glob.glob(R('tools/*.py'))) + [R('conformance/traces-regtest/run_traces_regtest.py')])
norm = V.all_norm
# identifier-like: snake_case (with at least one underscore) or dotted paths or CamelCase type names
ident_rx = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:[.\[\]][A-Za-z0-9_\[\]]*)*$')
for path in docs:
    doc = os.path.relpath(path, repo)
    rows = []
    seen = set()
    for ln, line in enumerate(open(path, encoding='utf-8'), 1):
        for m in re.finditer(r'`([^`]+)`', line):
            tok = m.group(1).strip()
            if tok in seen:
                continue
            seen.add(tok)
            # candidate identifiers
            cands = []
            if ident_rx.match(tok) and ('_' in tok or '.' in tok or re.search(r'[a-z][A-Z]', tok)):
                cands.append(tok)
            # also assignments like `foo = 1` / `foo == bar`
            mm = re.match(r'^([A-Za-z_][A-Za-z0-9_.]*)\s*(?:==|=|<=|>=|<|>|!=|∈)\s*.+$', tok)
            if mm and ('_' in mm.group(1) or '.' in mm.group(1)):
                cands.append(mm.group(1))
            for c in cands:
                if c in norm:
                    continue
                # try last path component and first component
                parts = [p for p in re.split(r'[.\[\]]', c) if p]
                missing_parts = [p for p in parts if ('_' in p or re.search(r'[a-z][A-Z]', p)) and p not in norm]
                if '.' in c and not missing_parts:
                    continue
                where = 'tools-only' if (c in tools_text or any(p in tools_text for p in missing_parts)) else 'NOWHERE'
                rows.append((ln, tok, where, missing_parts))
    if rows:
        print('==', os.path.basename(doc))
        for ln, tok, where, mp in rows:
            print(f'   L{ln:<3d} {where:10s} `{tok[:90]}`' + (f'  missing parts: {mp}' if mp and mp != [tok] else ''))
