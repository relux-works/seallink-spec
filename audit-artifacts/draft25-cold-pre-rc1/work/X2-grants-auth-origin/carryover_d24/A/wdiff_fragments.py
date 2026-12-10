import re, sys
"""Print compact word-diff change fragments with context, per file and new-line number."""
src = open(sys.argv[1], encoding='utf-8').read().splitlines()
ctx = int(sys.argv[2]) if len(sys.argv) > 2 else 120
fname = None; newln = 0
pat = re.compile(r'\[-.*?-\]|\{\+.*?\+\}', re.S)
for line in src:
    if line.startswith('diff --git'):
        fname = line.split(' b/')[-1]; continue
    m = re.match(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@', line)
    if m:
        newln = int(m.group(1)) - 1; continue
    if line.startswith(('index ', '--- ', '+++ ')): continue
    # in word-diff=plain mode, each line of output corresponds to a line in new file (unless a line purely removed)
    has_new = not (line.startswith('[-') and line.endswith('-]') and '{+' not in line)
    if has_new: newln += 1
    if '[-' not in line and '{+' not in line: continue
    spans = [(mm.start(), mm.end()) for mm in pat.finditer(line)]
    # merge spans close together
    merged = []
    for s, e in spans:
        if merged and s - merged[-1][1] < ctx:
            merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    for s, e in merged:
        a = max(0, s - ctx); b = min(len(line), e + ctx)
        print(f'### {fname}:{newln}')
        print(('…' if a > 0 else '') + line[a:b] + ('…' if b < len(line) else ''))
