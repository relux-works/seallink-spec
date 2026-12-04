import re,os,sys,glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vocab import Vocab
from collections import defaultdict
repo=sys.argv[1]; V=Vocab(repo)
R=lambda *a: os.path.join(repo,*a)
docs = sorted(glob.glob(R('decisions/*.md'))) + [R(x) for x in ('README.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'SLIP-TEMPLATE.md', 'profiles/README.md', 'guides/GUIDE-01-custody-and-signers.md')]
sec_doc_map = {
    'SPEC-00': 'spec/SPEC-00-architecture.md', 'SPEC-01': 'spec/SPEC-01-wire-and-crypto.md', 'SPEC-02': 'spec/SPEC-02-ledger-and-names.md',
    'SPEC-03': 'spec/SPEC-03-identity-and-custody.md', 'SPEC-04': 'spec/SPEC-04-origin-and-guardianship.md', 'SPEC-05': 'spec/SPEC-05-contracts-and-credentials.md',
    'SPEC-06': 'spec/SPEC-06-grants-and-delegation.md', 'SPEC-07': 'spec/SPEC-07-services-and-portability.md',
    'PROFILE-artifact-v1': 'profiles/PROFILE-artifact-v1.md', 'PROFILE-mail-v1': 'profiles/PROFILE-mail-v1.md', 'PROFILE-agent-v1': 'profiles/PROFILE-agent-v1.md',
    'CONFORMANCE': 'CONFORMANCE.md', 'OPEN-QUESTIONS': 'OPEN-QUESTIONS.md', 'RUNNERS': 'vectors/RUNNERS.md', 'GUIDE-01':'guides/GUIDE-01-custody-and-signers.md',
}
import re
def secs_of(path):
    out={}
    for i,line in enumerate(open(path,encoding='utf-8'),1):
        m=re.match(r'^(#{1,6})\s+(\d+(?:\.\d+)*)\.?\s+(.*)$',line)
        if m: out[m.group(2)]=(i,m.group(3).strip())
    return out
secnums={k:secs_of(R(v)) for k,v in sec_doc_map.items()}
allrefs=defaultdict(list)
for path in docs:
    doc=os.path.relpath(path,repo)
    for ln,line in enumerate(open(path,encoding='utf-8'),1):
        # normalise markdown links & backticks away
        s=re.sub(r'\]\([^)]*\)','',line).replace('`','').replace('[','')
        for m in re.finditer(r'(SPEC-0\d|PROFILE-(?:artifact|mail|agent)-v1|CONFORMANCE|OPEN-QUESTIONS|RUNNERS|GUIDE-01)(?:\.md)?\s*((?:§+\s*\d+(?:\.\d+)*(?:\s*[–-]\s*§?\s*\d+(?:\.\d+)*)?(?:\s*(?:,|and|&)\s*(?=§))?)+)',s):
            key=m.group(1)
            for part in re.split(r'\s*(?:,|and|&)\s*',m.group(2)):
                part=part.replace('§','').strip()
                if not part: continue
                mm=re.match(r'^(\d+(?:\.\d+)*)\s*[–-]\s*(\d+(?:\.\d+)*)$',part)
                lst=[]
                if mm:
                    a,b=mm.group(1),mm.group(2)
                    pa,pb=a.split('.'),b.split('.')
                    if len(pa)==len(pb) and pa[:-1]==pb[:-1]:
                        lst=['.'.join(pa[:-1]+[str(i)]) for i in range(int(pa[-1]),int(pb[-1])+1)]
                    else: lst=[a,b]
                else: lst=[part]
                for x in lst:
                    ok = x in secnums[key]
                    allrefs[(key,x,ok)].append(f'{os.path.basename(doc)[:10]}:{ln}')
for (key,x,ok),locs in sorted(allrefs.items()):
    title=secnums[key].get(x,(0,'<<MISSING>>'))[1][:70]
    print(f"{'OK ' if ok else 'BAD'} {key:20s} §{x:5s} {title:72s} n={len(locs)} {' '.join(locs[:6])}")
