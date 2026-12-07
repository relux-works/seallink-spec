# Find n-grams in ADR decision lines that occur in draft.23 normative corpus but not in HEAD corpus.
import subprocess, re, sys, glob, os
REPO='/home/agent/seallink-spec-d24-cold-7a6ae2d2'
OLD='945e99c'
files=[]
for pat in ['spec/SPEC-0*.md','profiles/PROFILE-agent-v1.md','profiles/PROFILE-artifact-v1.md','profiles/PROFILE-mail-v1.md','registry/*.json','schemas/*.schema.json','conformance/schemas/*.schema.json','CONFORMANCE.md','OPEN-QUESTIONS.md','vectors/RUNNERS.md']:
    files+=sorted(glob.glob(os.path.join(REPO,pat)))
rel=[os.path.relpath(f,REPO) for f in files]
def norm(s):
    s=s.replace('`','').replace('*','').replace('\\','')
    s=re.sub(r'\s+',' ',s)
    return s.lower()
head=''.join(norm(open(os.path.join(REPO,r),encoding='utf-8').read()) for r in rel)
old=''
for r in rel:
    try:
        old+=norm(subprocess.run(['git','-C',REPO,'show',f'{OLD}:{r}'],capture_output=True,text=True,check=True).stdout)
    except subprocess.CalledProcessError:
        pass
N=int(sys.argv[1]) if len(sys.argv)>1 else 5
adrs=sys.argv[2:]
for a in adrs:
    lines=open(os.path.join(REPO,a),encoding='utf-8').read().split('\n')
    for i,l in enumerate(lines,1):
        if i<=9 and not l.startswith('- **Status'):  # skip header except status
            continue
        words=norm(l).split(' ')
        hits=[]
        for j in range(len(words)-N+1):
            g=' '.join(words[j:j+N])
            if len(g)<20: continue
            if g in old and g not in head:
                hits.append(g)
        if hits:
            # merge
            print(f'{os.path.basename(a)[:7]}:{i}:', ' | '.join(hits[:12]))
