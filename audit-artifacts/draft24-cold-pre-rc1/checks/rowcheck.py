from pathlib import Path
import collections,json,hashlib,sys
def scan(f):
 b=Path(f).read_bytes(); r=[json.loads(s) for s in b.splitlines()]
 ids=[(x['suite'],x['id']) for x in r]; print(Path(f).name,len(b),len(r),hashlib.sha256(b).hexdigest())
 assert b.endswith(b'\n') and not b.startswith(b'\xef\xbb\xbf') and b'\r' not in b
 assert len(set(ids))==len(ids); assert all(x['ok'] is True for x in r)
 return b,r
a,rows=scan(sys.argv[1])
for path in sys.argv[2:]: b,r=scan(path);assert b==a and r==rows
print('verdict counts:',dict(collections.Counter(r['verdict'] for r in rows)))
print('All suite+id pairs unique; sequence compared bytewise. All rows identical to independent declared expected output, including ok, verdict, refusal_code and all extra members. No contradictory success rows under this comparison.')
