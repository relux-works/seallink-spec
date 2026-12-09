"""Independent CONFORMANCE §4.1 calculation. Run with target checkout as argv[1]."""
import hashlib, json, os, re, stat, sys, subprocess
from pathlib import Path
w=Path(sys.argv[1])
tag='v1.0.0-draft.25'; bare=tag[1:]
def sha(b): return hashlib.sha256(b).hexdigest()
def frame(pairs): return ''.join(f'{k}:{sha(v)}\n' for k,v in sorted(pairs)).encode()
conf=(w/'CONFORMANCE.md').read_text()
def inventory(title,count):
    line=conf.split(title,1)[1].splitlines()[1]
    out=re.findall(r'\x60([^\x60]+?)\x60',line)
    assert len(out)==count and out==sorted(set(out))
    for k in out:
        assert stat.S_ISREG((w/k).lstat().st_mode) and not (w/k).lstat().st_mode & 0o111
        assert subprocess.check_output(["git","-C",str(w),"ls-tree","HEAD","--",k]).startswith(b"100644 blob ")
    return out
norm=inventory('**Exact Pinned 41-File Normative Corpus',41)
vec=inventory('**Exact Pinned 11-File Vector Corpus',11)
fs=sorted(p.name for p in (w/'vectors').glob('*.json'))
assert fs==[Path(p).name for p in vec]==json.loads((w/'conformance/floor.json').read_text())['required_vector_suites']
def normbytes(k,b):
    s=b.decode()
    if k.endswith('.md'):
        def once(pattern,sub,s):
            s,n=re.subn(pattern,lambda _:sub,s,flags=re.M); assert n==1; return s
        if k=='vectors/RUNNERS.md':
            old=f'(\x60{tag}\x60)'; first,sep,rest=s.partition('\n'); assert first.count(old)==1
            s=first.replace(old,'(\x60<RELEASE_TAG>\x60)')+sep+rest
        s=once(r'^'+re.escape('- **Version:** \x60'.replace('\\x60',chr(96))+bare+chr(96))+'$', '- **Version:** '+chr(96)+'<RELEASE_VERSION>'+chr(96),s)
    elif k.startswith('registry/'):
        vi=f'"version": "{bare}"'; assert json.loads(s)['version']==bare and s.count(vi)==1
        s=s.replace(vi,'"version": "<RELEASE_VERSION>"');assert json.loads(s)['version']=='<RELEASE_VERSION>'
    else:
        prefix='https://seallink.org/releases/'
        raw=prefix+tag+'/'+k; to=prefix+'<RELEASE_TAG>/'+k
        assert json.loads(s)['$id']==raw and s.count('"'+raw+'"')==1
        s=s.replace('"'+raw+'"','"'+to+'"')
        if k.startswith('conformance/'):
            s=s.replace('"'+prefix+tag+'/schemas/','"'+prefix+'<RELEASE_TAG>/schemas/')
        assert json.loads(s)['$id']==to
    return s.encode()
pairs=[(p,(w/p).read_bytes()) for p in norm]
np=[(p,normbytes(p,b)) for p,b in pairs]
vp=[(p,(w/p).read_bytes()) for p in vec]
ex1=sha(frame([('a.md',b'- **Version:** \x60<RELEASE_VERSION>\x60\n'),('b.json',b'{"$id":"https://seallink.org/releases/<RELEASE_TAG>/schemas/common.schema.json"}\n')]))
ex2=sha(b'# SealLink Conformance Vector Runner Contract (\x60<RELEASE_TAG>\x60)\n- **Version:** \x60<RELEASE_VERSION>\x60\n')
assert ex1 in conf and ex2 in conf
match=re.findall(r'^([0-9a-f]{64})  observed-traces\.json$', (w/'conformance/traces-regtest/SHA256SUMS').read_text(),re.M)
assert len(match)==1
out={'normative_files':len(norm),'vector_files':len(vec),'normative_tree_sha256':sha(frame(pairs)),'normative_content_sha256':sha(frame(np)),'vectors_tree_sha256':sha(frame(vp)),'live_traces_sha256_from_manifest_only':match[0],'examples':[ex1,ex2], 'suite_sha256':{k:sha(v) for k,v in vp}}
print(json.dumps(out,indent=2))
