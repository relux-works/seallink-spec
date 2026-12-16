"""Private synthetic gate fixture; never use its manifests as implementation attestations.
From a fresh local clone at BASE in ./fixture and two detached worktrees ./rc and ./final,
run with hash-pinned Python 3.12+, isolated HOME, TMPDIR and the cwd containing those trees.
Stages: prepare; lint rc|final; gate; guide. Stages only operate inside this scratch fixture.
"""
from pathlib import Path
import hashlib, json, os, re, subprocess as sp, sys, tempfile
from contextlib import contextmanager

W = Path.cwd().resolve()
S = W/'fixture'
R = W/'rc'
F = W/'final'
BASE = '58ab5b5af4d1a8c1994647e9202e23e1111e4b3e'
D = 'v1.0.0-draft.24'
RC, FINAL = 'v1.0.0-rc1', 'v1.0.0'
T = S/'tools/verify_rc1_gate.py'
G = 'guides/GUIDE-01-custody-and-signers.md'
NAMESPACE = 'seallink-rc-attestation-v1'
py = sys.executable
sha = lambda b: hashlib.sha256(b).hexdigest()
bq = chr(96)
assert [sp.check_output(['git', 'rev-parse', 'HEAD'], cwd=t, text=True).strip() for t in (S,R,F)] == [BASE]*3
assert (S/'.git').is_dir() and all((t/'.git').is_file() for t in (R,F))
assert all(t.parent == W for t in (S,R,F))
lines = (S/'CONFORMANCE.md').read_text().splitlines()
norm = re.findall(bq+'([^'+bq+']+)'+bq, next(l for l in lines if l.startswith('   '+bq+'CONFORMANCE.md'+bq+', ')))
vectors = [p.relative_to(S).as_posix() for p in sorted((S/'vectors').glob('*.json'))]
assert norm == sorted(set(norm)) and len(norm) == 41 and len(vectors) == 9
tools = sp.check_output(['git','ls-files','tools/*.py'],cwd=S,text=True).splitlines()

def change_label(rel, buf, source, tag, bare):
    s = buf.decode('utf-8')
    if rel.endswith('.md'):
        src = '- **Version:** '+bq+source[1:]+bq+'\n'
        dst = '- **Version:** '+bq+bare+bq+'\n'
        assert s.count(src) == 1, rel
        s = s.replace(src,dst)
        if rel == 'vectors/RUNNERS.md':
            first, rest = s.split('\n',1)
            assert first.count(source)==1
            s = first.replace(source,tag)+'\n'+rest
    elif rel.startswith('registry/'):
        src = '"version": "'+source[1:]+'"'
        assert s.count(src)==1
        s = s.replace(src, '"version": "'+bare+'"')
    else:
        cur = 'https://seallink.org/releases/'+source+'/'
        assert ('"$id": "'+cur+rel+'"') in s, rel
        s = s.replace(cur+rel+'"','https://seallink.org/releases/'+tag+'/'+rel+'"')
        if rel.startswith('conformance/schemas/'):
            s = s.replace('"'+cur+'schemas/', '"https://seallink.org/releases/'+tag+'/schemas/')
    if rel.endswith('.json'): json.loads(s)
    return s.encode()

def tree(locs):
    return sha(''.join(f'{rel}:{sha(b)}\n' for rel,b in sorted(locs)).encode())

def prepare():
    for tag, root in ((RC,R),(FINAL,F)):
        for rel in norm+[G]:
            (root/rel).write_bytes(change_label(rel,(S/rel).read_bytes(),D,tag,tag[1:]))
        # Full cases preserved byte-for-byte; only the RC suite metadata value changes.
        for rel in vectors:
            raw=(S/rel).read_bytes()
            assert raw.count(D[1:].encode())==1
            (root/rel).write_bytes(raw.replace(D[1:].encode(),RC[1:].encode()))
        floor=root/'conformance/floor.json'
        floor.write_bytes((S/'conformance/floor.json').read_bytes().replace(D[1:].encode(),tag[1:].encode()))
    # Preserve all original transaction data. These are relabeled copies for the promotion drill,
    # not a new real-chain capture. Only RC artifact metadata and its enclosing checksum change.
    tr = 'conformance/traces-regtest/'
    obs = 'observed-traces.json'
    orig = (S/(tr+obs)).read_bytes()
    doc=json.loads(orig)
    out=orig.replace(('"spec_version": "'+D[1:]+'"').encode(),('"spec_version": "'+RC[1:]+'"').encode())
    for rel, oldsha in doc['artifact_sha256'].items():
        newsha=sha((R/rel).read_bytes())
        if oldsha != newsha:
            old=('"'+rel+'": "'+oldsha+'"').encode()
            assert out.count(old)==1, rel
            out=out.replace(old,('"'+rel+'": "'+newsha+'"').encode())
    for t in (R,F):
        (t/(tr+obs)).write_bytes(out)
        sums=(S/(tr+'SHA256SUMS')).read_bytes()
        assert sums.count(sha(orig).encode())==1
        (t/(tr+'SHA256SUMS')).write_bytes(sums.replace(sha(orig).encode(),sha(out).encode()))
    print('Prepared two tag-derived git worktrees; 41 normative / 9 full suites / 2 trace files /',len(tools),'tracked scripts',flush=True)

def proc(args, cwd=S, inp=None, stderr=sp.PIPE):
    return sp.run(args,cwd=cwd,input=inp,stdout=sp.PIPE,stderr=stderr)

def verdict(label, a, code, message, inp=None):
    q=proc(a,inp=inp); out=(q.stdout+q.stderr).decode('utf-8','replace').strip()
    print(f'{label} exit={q.returncode} {out}',flush=True)
    assert q.returncode == code and message in out, label
    return q

def lint(root):
    name=root.name
    args=[py,'-P','-s',str(S/'tools/speclint.py'),'--strict','--require-jsonschema','--emit-ndjson',str(W/(name+'.ndjson'))]
    good=sp.run(args,cwd=root,env={**os.environ,'SEALLINK_ROOT':str(root),'PYTHONHASHSEED':'1'},capture_output=True)
    print(good.stdout.decode(), good.stderr.decode(),flush=True)
    print(f'{name} lint exit={good.returncode}',flush=True)
    assert good.returncode==0
    data=(W/(name+'.ndjson')).read_bytes()
    print('NDJSON',len(data.splitlines()),sha(data),flush=True)
    assert len(data.splitlines())==3414 and sha(data)=='7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff'

@contextmanager
def temporary(path,data):
    old=path.read_bytes()
    path.write_bytes(data)
    try: yield
    finally: path.write_bytes(old)

def guide():
    with temporary(F/G,(R/G).read_bytes()):
        args=[py,'-P','-s',str(S/'tools/speclint.py'),'--strict','--require-jsonschema','--vectors-only']
        q=sp.run(args,cwd=F,env={**os.environ,'SEALLINK_ROOT':str(F),'PYTHONHASHSEED':'42'},capture_output=True)
        text=(q.stdout+q.stderr).decode()
        print('stale GUIDE-01 exit='+str(q.returncode)+'\n'+text)
        assert q.returncode==1 and G+": stale protocol version '1.0.0-rc1' (expected '1.0.0')" in text
    print('Restored current GUIDE-01')

def gate(signers_only=False):
    nd=W/'rc.ndjson'
    assert sha(nd.read_bytes())=='7e6c63f73721ac58bcb8e689e32ee40017a61d56cc72420c21dd4f7e91fa66ff'
    assert (W/'final.ndjson').read_bytes()==nd.read_bytes()
    # Generator and verifier stay separate: the fixture sources corpus names, digest framing,
    # canonical signing bytes and root tag handling from CONFORMANCE.md, not the gate module.
    with tempfile.TemporaryDirectory(prefix='promotion-synthetic-signers-') as td:
        keys=Path(td)
        roles=['go','rust','release']
        pubs={}
        for role in roles:
            sp.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','synthetic-'+role,'-f',str(keys/role)],check=True)
            pubs[role]=' '.join((keys/(role+'.pub')).read_text().split()[:2])
        assert len(set(pubs.values()))==3
        rs=keys/'release-signers'; ims=keys/'implementer-signers'
        rs.write_text('fixture-release@test.invalid '+pubs['release']+'\n')
        ims.write_text(''.join(f'fixture-{l}@test.invalid namespaces="{NAMESPACE}" {pubs[l]}\n' for l in roles[:2]))
        for tag,root in ((RC,R),(FINAL,F)):
            raw=[(r,(root/r).read_bytes()) for r in norm]
            hashes=dict(normative_tree_sha256=tree(raw),normative_content_sha256=tree([(r,change_label(r,b,tag,'<RELEASE_TAG>','<RELEASE_VERSION>')) for r,b in raw]),vectors_tree_sha256=tree([(r,(root/r).read_bytes()) for r in vectors]),live_traces_sha256=sha((root/'conformance/traces-regtest/observed-traces.json').read_bytes()))
            impls=[]
            vdig={Path(r).name:sha((root/r).read_bytes()) for r in vectors}
            for language in roles[:2]:
                obj=dict(language=language,status='pass',repo_commit=BASE,toolchain='synthetic test fixture '+language,total_cases=len(nd.read_bytes().splitlines()),canonical_ndjson_sha256=sha(nd.read_bytes()))
                payload=(json.dumps({**obj,**hashes,'tag':tag},ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode()
                sig=proc(['ssh-keygen','-Y','sign','-f',str(keys/language),'-n',NAMESPACE],inp=payload)
                assert sig.returncode==0
                impls.append(dict(**obj,attestation_principal='fixture-'+language+'@test.invalid',attestation_sig=sig.stdout.decode()))
            (root/'conformance/independent-verification.json').write_text(json.dumps(dict(**hashes,tag=tag,implementations=impls,vector_suite_sha256=vdig),sort_keys=True,indent=2)+'\n')
            print('manifest',tag,hashes,flush=True)
        cli=[py,'-I',str(T)]
        a=[*cli,'--require-explicit-signers','--implementer-signers',str(ims),'--release-signers',str(rs),'--ndjson',str(nd)]
        prom=['--promoted-from',str(R),'--promoted-from-tag',RC]
        final=[*a,'--tag',FINAL,'--root',str(F),*prom]
        parity=[*cli,'--promotion-only','--tag',FINAL,'--root',str(F),*prom]
        verdict('RC',a+['--tag',RC,'--root',str(R)],0,'gate passed')
        verdict('final',final,0,'gate passed')
        # Misconfigured local role assignments must be rejected even for otherwise valid signatures.
        with temporary(rs,rs.read_bytes()+('fixture-duplicate@test.invalid '+pubs['go']+'\n').encode()):
            verdict('release and implementer raw key overlap', final, 1, 'MUST NOT reuse')
        with temporary(ims,ims.read_bytes()+(f'fixture-rust@test.invalid namespaces="{NAMESPACE}" '+pubs['go']+'\n').encode()):
            verdict('distinct implementer principals with overlapping raw key sets', final, 1, 'share an SSH public key')
        if signers_only:
            verdict('final after restoring signer lists',final,0,'gate passed')
            return
        verdict('RC-final parity',parity,0,'41 normative files zero-diff')
        # Removing the permitted party in the RC manifest must also invalidate the *final* gate.
        rmp=R/'conformance/independent-verification.json'; doc=json.loads(rmp.read_bytes())
        doc['implementations'][0]['attestation_principal']='missing@test.invalid'
        with temporary(rmp,json.dumps(doc).encode()): verdict('final rechecks RC',final,1,'is not declared in')
        # Each ordinary one-byte replacement stays valid text/JSON. The diff check must name the path.
        for rel in norm:
            p=F/rel; buf=p.read_bytes()
            # Last LF -> space: valid trailing JSON whitespace and no change to release metadata.
            assert buf.endswith(b'\n')
            with temporary(p,buf[:-1]+b' '): verdict('normative '+rel,parity,1,repr(rel))
        for rel in tools:
            p=F/rel; buf=p.read_bytes()
            with temporary(p,buf+b'\n'): verdict('tool '+rel,parity,1,'(M-27)')
        for file,part in [('SHA256SUMS','SHA256SUMS differs'),('trace-07-tier2-spv-fixture.json','differs'),('observed-traces.json','live_traces_sha256 mismatch')]:
            p=F/'conformance/traces-regtest'/file
            with temporary(p,p.read_bytes()+b'\n'): verdict('trace '+file,parity,1,part)
        verdict('RC numeric order',cli+['--select-rc-tag',FINAL],0,'v1.0.0-rc.10',b'v1.0.0-rc9\nv1.0.0-rc.10\n')
        verdict('RC duplicate numeric identity',cli+['--select-rc-tag',FINAL],1,'uplicate',b'v1.0.0-rc9\nv1.0.0-rc.9\n')
        verdict('final after restoring all fixtures',final,0,'gate passed')
    print('Disposable three-key signer directory removed.',flush=True)

if __name__=='__main__':
    mode, *args=sys.argv[1:]
    if mode=='prepare': prepare()
    elif mode=='lint': lint({'rc':R,'final':F}[args[0]])
    elif mode=='guide': guide()
    elif mode=='gate': gate()
    elif mode=='signers': gate(signers_only=True)
    else: raise SystemExit('Unknown stage')
