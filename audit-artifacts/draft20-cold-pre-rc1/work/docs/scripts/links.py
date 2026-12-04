import re,sys,os,glob
REPO=sys.argv[1]; os.chdir(REPO)
docs=sorted(glob.glob('decisions/*.md'))+['README.md','CONFORMANCE.md','OPEN-QUESTIONS.md','SLIP-TEMPLATE.md','profiles/README.md','guides/GUIDE-01-custody-and-signers.md','archive/rule-inventory.md']
def anchors(path):
    out=set()
    for line in open(path,encoding='utf-8'):
        m=re.match(r'^#{1,6}\s+(.*)$',line)
        if m:
            s=m.group(1).strip().lower()
            s=re.sub(r'[^\w\s-]','',s); s=re.sub(r'\s+','-',s)
            out.add(s)
    return out
bad=0
for d in docs:
    for ln,line in enumerate(open(d,encoding='utf-8'),1):
        for m in re.finditer(r'\]\(([^)\s]+)\)',line):
            tgt=m.group(1)
            if tgt.startswith(('http://','https://','mailto:')): continue
            path,_,frag=tgt.partition('#')
            full=os.path.normpath(os.path.join(os.path.dirname(d),path)) if path else d
            if not os.path.exists(full):
                print('MISSING',d,ln,tgt); bad+=1; continue
            if frag and full.endswith('.md') and frag not in anchors(full):
                print('BAD-ANCHOR',d,ln,tgt); bad+=1
print('bad',bad)
