import sys,re,glob,os
os.chdir('/home/agent/seallink-spec-d21-cold-66')
pat=re.compile(sys.argv[1])
w=int(sys.argv[2]) if len(sys.argv)>2 else 250
files=sys.argv[3:] or ['spec/*.md','vectors/RUNNERS.md','registry/*.json','schemas/*.json','profiles/PROFILE-*.md','CONFORMANCE.md','OPEN-QUESTIONS.md']
for g in files:
    for f in sorted(glob.glob(g)):
        for ln,line in enumerate(open(f,encoding='utf-8'),1):
            for m in pat.finditer(line):
                s=max(0,m.start()-w); e=min(len(line),m.end()+w)
                print(f"{f}:{ln}: ...{line[s:e].strip()}...")
