"""Audit local links and GitHub-style fragments in tracked Markdown, including tables and references."""
from pathlib import Path
from markdown_it import MarkdownIt
from urllib.parse import urlsplit,unquote
from html.parser import HTMLParser
import re,sys,collections,unicodedata,json
root=Path(sys.argv[1]).resolve(); md=MarkdownIt('commonmark',{'html':True}).enable('table')
files=sorted(root.rglob('*.md'))
anchors={}; links=[]
def slug(s):
 return ''.join('-' if c==' ' else c for c in s.lower() if c in ' -_' or (not unicodedata.category(c).startswith(('P','S','C','Z'))))
for p in files:
 tokens=md.parse(p.read_text()); cur=set(); anchors[p]=cur
 class Refs(HTMLParser):
  def handle_starttag(self,tag,attrs):
   a=dict(attrs)
   if 'id' in a: cur.add(a['id'])
   if tag=='a' and 'name' in a: cur.add(a['name'])
   for attr in ('src','href'):
    if a.get(attr): links.append((p,line,a[attr]))
 for i,t in enumerate(tokens):
  line=(t.map or [0])[0]+1
  if t.type=='heading_open':
   val=''.join(x.content for x in tokens[i+1].children if x.type in ('text','code_inline')); base=slug(val); val=base;j=0
   while val in cur:
    j+=1;val=f'{base}-{j}'
   cur.add(val)
  for x in (t.children or []):
   if x.type in ('link_open','image'): links.append((p,line,x.attrGet('href') if x.type=='link_open' else x.attrGet('src')))
   if x.type=='html_inline': Refs().feed(x.content)
  if t.type=='html_block': Refs().feed(t.content)
bad=[];nfrag=nlocal=0
for p,line,href in links:
 u=urlsplit(href)
 if u.scheme or u.netloc:continue
 nlocal+=1
 target=((root if u.path.startswith('/') else p.parent)/unquote(u.path).lstrip('/')).resolve() if u.path else p
 msg=None
 if not target.exists(): msg='missing path'
 elif u.fragment:
  nfrag+=1
  if target.is_dir():target=target/'README.md'
  if target.suffix=='.md' and unquote(u.fragment) not in anchors.get(target,set()):msg='missing fragment'
 if msg:bad.append([str(p.relative_to(root)),line,href,msg])
print(json.dumps(dict(documents=len(files),links=len(links),local=nlocal,local_with_fragments=nfrag,broken=bad),indent=2))
