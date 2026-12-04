import re,sys,os,glob
REPO=sys.argv[1]; os.chdir(REPO)
idx=open('decisions/README.md',encoding='utf-8').read().split('\n')
rows=[]
for ln,line in enumerate(idx,1):
    m=re.match(r'\| \*\*\[(ADR-\d{3})\]\(([^)]+)\)\*\* \| (.*?) \| (.*?) \| (.*?) \| (.*?) \|$',line)
    if m: rows.append((ln,)+m.groups())
print('index rows',len(rows))
files=sorted(glob.glob('decisions/ADR-*.md'))
print('ADR files',len(files))
nums=[int(os.path.basename(f)[4:7]) for f in files]
print('numbering contiguous 1..38:', nums==list(range(1,39)))
for (ln,adr,link,title,status,timeline,anchors) in rows:
    p=os.path.join('decisions',link)
    if not os.path.exists(p): print('BROKEN LINK',adr,link); continue
    t=open(p,encoding='utf-8').read().split('\n')
    h1=t[0]; st=[x for x in t if x.startswith('- **Status:**')][0]; hist=[x for x in t if x.startswith('- **History:**')][0]
    # timeline check: first and last draft numbers in history
    drafts=[int(x) for x in re.findall(r'draft\.(\d+)',hist)]
    tl=[int(x) for x in re.findall(r'draft\.(\d+)',timeline)]
    if tl and drafts and (tl[0]!=min(drafts) or tl[-1]!=max(drafts)):
        print(f'TIMELINE {adr} index {timeline} vs history min/max draft.{min(drafts)}..draft.{max(drafts)}')
    # status badge
    ib=re.findall(r'`([^`]+)`',status)
    print(f'{adr} | idx-status {ib} | adr-status {st[14:160]}')
