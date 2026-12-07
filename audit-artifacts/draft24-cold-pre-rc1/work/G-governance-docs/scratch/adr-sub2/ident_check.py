import subprocess,glob,os,re,sys
REPO='/home/agent/seallink-spec-d24-cold-7a6ae2d2'
os.chdir(REPO)
rel=[]
for pat in ['spec/SPEC-0*.md','profiles/PROFILE-agent-v1.md','profiles/PROFILE-artifact-v1.md','profiles/PROFILE-mail-v1.md','registry/*.json','schemas/*.schema.json','conformance/schemas/*.schema.json','CONFORMANCE.md','OPEN-QUESTIONS.md','vectors/RUNNERS.md']:
    rel+=sorted(glob.glob(pat))
def norm(s): return s.replace('\\','')
head='\n'.join(norm(open(r,encoding='utf-8').read()) for r in rel)
old='\n'.join(norm(subprocess.run(['git','show',f'945e99c:{r}'],capture_output=True,text=True).stdout) for r in rel)
for a in sys.argv[1:]:
    txt=open(a,encoding='utf-8').read().split('\n')
    for i,l in enumerate(txt,1):
        if i<=9 and not l.startswith('- **Status'): continue
        for m in re.finditer(r'`([^`]+)`',l):
            tok=m.group(1)
            if tok.startswith(('D1','D2','S1','OQ-','draft.','v1','v2','L-','M-','H-','Q')): continue
            inh = tok in head
            ino = tok in old
            if not inh:
                print(f'{os.path.basename(a)[:7]}:{i}: `{tok}` head={inh} d23={ino}')
