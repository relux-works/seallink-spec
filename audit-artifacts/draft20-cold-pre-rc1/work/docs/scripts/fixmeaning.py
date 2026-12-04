import re,glob,os,sys,collections
REPO=sys.argv[1]
ids=sys.argv[2:]
groups={
 'spec': sorted(glob.glob(REPO+'/spec/*.md'))+sorted(glob.glob(REPO+'/profiles/PROFILE-*.md'))+[REPO+'/vectors/RUNNERS.md',REPO+'/CONFORMANCE.md'],
 'schema': sorted(glob.glob(REPO+'/schemas/*.json'))+sorted(glob.glob(REPO+'/registry/*.json')),
 'adr': sorted(glob.glob(REPO+'/decisions/*.md')),
 'docs': [REPO+'/README.md',REPO+'/CHANGELOG.md',REPO+'/guides/GUIDE-01-custody-and-signers.md'],
 'tools': sorted(glob.glob(REPO+'/tools/*.py')),
}
for i in ids:
    tag=f'D20-FIX-{i}'
    print('=====',tag)
    for g,files in groups.items():
        for f in files:
            for ln,line in enumerate(open(f,encoding='utf-8',errors='replace'),1):
                if f.endswith('CHANGELOG.md') and ln>30: break
                for m in re.finditer(re.escape(tag)+r'(?!\d)',line):
                    s=max(0,m.start()-150); e=min(len(line),m.end()+120)
                    print(f'  [{g}] {os.path.basename(f)[:14]}:{ln}: …{line[s:e].strip()}…')
