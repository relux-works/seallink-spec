import re,sys,glob,os,json
REPO=sys.argv[1]; os.chdir(REPO)
norm=sorted(glob.glob('spec/*.md'))+sorted(glob.glob('profiles/PROFILE-*.md'))
defined={}
for f in norm:
    t=open(f,encoding='utf-8').read()
    for m in re.finditer(r'SL-[A-Z]+-\d{3}',t): defined.setdefault(m.group(0),set()).add(f)
# rule "definition" status in spec: look for heading/table forms
spec_status={}
for f in norm:
    for line in open(f,encoding='utf-8'):
        for m in re.finditer(r'(SL-[A-Z]+-\d{3})`?\s*\|\s*`(decided|open)`',line):
            spec_status.setdefault(m.group(1),set()).add(m.group(2))
        for m in re.finditer(r'\(`(SL-[A-Z]+-\d{3})`,\s*`(decided|open)`',line):
            spec_status.setdefault(m.group(1),set()).add(m.group(2))
inv={}
for ln,line in enumerate(open('archive/rule-inventory.md',encoding='utf-8'),1):
    m=re.match(r'\|\s*`(SL-[A-Z]+-\d{3})`\s*\|\s*`([^`]+)`\s*\|',line)
    if m: inv[m.group(1)]=(m.group(2),ln)
print('rules mentioned in normative md:',len(defined))
print('inventory rows:',len(inv))
print('in spec not in inventory:',sorted(set(defined)-set(inv)))
print('in inventory not in spec:',sorted(set(inv)-set(defined)))
from collections import Counter
print('inventory statuses:',Counter(v[0] for v in inv.values()))
for r,(st,ln) in sorted(inv.items()):
    ss=spec_status.get(r)
    if ss and st not in ss and not (st.startswith('decided') and 'decided' in ss):
        print('STATUS MISMATCH',r,'inventory',st,'line',ln,'spec',ss)
    if st!='decided': print('non-decided inventory row',r,st,ln,'spec:',ss)
