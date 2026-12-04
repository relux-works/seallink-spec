#!/usr/bin/env python3
"""ctx.py <regex> [-w WIDTH] [-m MAX] [paths...] : print context windows around regex matches in long-line files."""
import re,sys,glob,os
REPO='/home/agent/seallink-spec-draft20-cold-pre-rc1-4ada8464'
args=sys.argv[1:]
width=220; mx=12; paths=[]; pat=None
i=0
while i<len(args):
    a=args[i]
    if a=='-w': width=int(args[i+1]); i+=2; continue
    if a=='-m': mx=int(args[i+1]); i+=2; continue
    if pat is None: pat=a
    else: paths.append(a)
    i+=1
if not paths:
    paths=['spec/*.md','profiles/PROFILE-*.md','vectors/RUNNERS.md','CONFORMANCE.md']
files=[]
for p in paths:
    files+=sorted(glob.glob(os.path.join(REPO,p)))
rx=re.compile(pat)
n=0
for f in files:
    for ln,line in enumerate(open(f,encoding='utf-8',errors='replace'),1):
        for m in rx.finditer(line):
            s=max(0,m.start()-width); e=min(len(line),m.end()+width)
            print(f"{os.path.relpath(f,REPO)}:{ln}: …{line[s:e].strip()}…\n")
            n+=1
            if n>=mx: sys.exit(0)
