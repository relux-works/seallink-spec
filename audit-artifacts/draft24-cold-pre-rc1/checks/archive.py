"""Audit published read-only URLs. Input: Git checkout with tags, GitHub releases list. Output: TSV."""
import hashlib, subprocess, sys, pathlib, json, concurrent.futures, urllib.request, urllib.error, datetime
repo, meta, mode = sys.argv[1:4]
H=lambda b:hashlib.sha256(b).hexdigest()
def git(*a):
 return subprocess.check_output(['git','-C',repo,*a])
tags = [f'v1.0.0-draft.{i}' for i in (range(2,24) if mode=='historical' else [24])]
catalog = {x['tag_name']:x for x in json.load(open(meta))}
def get(url):
 p=subprocess.run(["curl","--silent","--show-error","--location","--max-time","60","--write-out","%{http_code}",url],capture_output=True)
 if p.returncode: return f"curl:{p.returncode}",b""
 return int(p.stdout[-3:]),p.stdout[:-3]
def read1(t):
 tag,path,source,expect,mirror=t
 u=f'https://seallink.org/releases/{tag}/{path}'
 s,b=get(u); digest=H(b) if s==200 else '-'
 if source=='blob': exp=H(git('cat-file','blob',expect))
 else: exp=expect
 if mirror:
  gs,gb=get(mirror)
  if gs!=200 or H(gb)!=exp: return (tag,path,source,exp,str(s),str(len(b)),digest,'RELEASE_DOWNLOAD_'+str(gs),str(gs),H(gb))
  ident = gb == b
 else: ident = digest==exp
 return (tag,path,source,exp,str(s),str(len(b)),digest,'match' if s==200 and ident else 'different' if s==200 else 'unavailable','200' if mirror else '-',H(gb) if mirror else '-')
work=[]
for t in tags:
 for line in git('ls-tree','-rl',t,'--','schemas','conformance/schemas','registry','vectors','conformance/traces-regtest/SHA256SUMS','conformance/p2a-regtest/SHA256SUMS').decode().splitlines():
  m,p=line.split('\t',1); _,kind,oid,size=m.split()
  if kind!='blob' or (not p.endswith(('.json','/RUNNERS.md','/SHA256SUMS'))): continue
  if mode!='historical' and not p.endswith('.schema.json'): continue
  if p.startswith('vectors/') and int(size)>24*1024*1024: continue
  work.append((t,p,'blob',oid,None))
 for asset in catalog.get(t,{}).get('assets',[]):
  work.append((t,asset['name'],'release',asset['digest'].removeprefix('sha256:'),asset['browser_download_url']))
print('tag','path','reference','expected_sha256','http','bytes','live_sha256','result','github_http','github_sha256',sep='\t',flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
 for row in pool.map(read1,work): print(*row,sep='\t',flush=True)
