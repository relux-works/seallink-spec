"""Shared helpers for slice F (clean-room: reads only vectors/ + normative corpus)."""
import json, gzip, os, sys, hashlib
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))
SEC = os.path.join(REPO, 'vectors', 'security-conformance.json')
MATRIX = os.path.join(REPO, 'vectors', 'refusal-coverage-matrix.json')

def iter_security_cases(path=SEC):
    """Stream the 74 MB file once: one case per line."""
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            s = line.strip()
            if not s.startswith('{"expected_refusal"') and not s.startswith('{"'):
                continue
            if s.endswith(','):
                s = s[:-1]
            if '"runner"' not in s or '"inputs"' not in s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if isinstance(obj, dict) and 'runner' in obj and 'id' in obj:
                yield obj

def load_security_cases(runners=None, ids=None):
    out = {}
    for c in iter_security_cases():
        if runners is not None and c['runner'] not in runners:
            continue
        if ids is not None and c['id'] not in ids:
            continue
        out[c['id']] = c
    return out

def load_matrix():
    with open(MATRIX, 'r', encoding='utf-8') as f:
        return json.load(f)

def jcs(obj):
    """Restricted JCS (ASCII-only keys in this corpus; sorted keys, no whitespace).
    Numbers in this corpus are integers. ensure_ascii=False keeps UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def sha256(b):
    return hashlib.sha256(b).hexdigest()

def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()

def result(confirmed, reason):
    print(('RESULT: CONFIRMED ' if confirmed else 'RESULT: NOT-CONFIRMED ') + reason)
    sys.exit(0 if confirmed else 1)

def spec_line(path, lineno):
    with open(os.path.join(REPO, path), encoding='utf-8') as f:
        return f.read().splitlines()[lineno - 1]

def anchor(path, lineno, needle):
    """Return True iff `needle` occurs verbatim on `path:lineno`; prints the evidence line."""
    ok = needle in spec_line(path, lineno)
    print('  anchor %s:%d %s %r' % (path, lineno, 'OK ' if ok else 'MISSING', needle[:110]))
    return ok

def corpus_text():
    """Concatenated 41-file normative corpus text (spec/, schemas/, registry/, decided profiles, conformance schemas,
    CONFORMANCE.md, OPEN-QUESTIONS.md, vectors/RUNNERS.md)."""
    import glob
    files = sorted(glob.glob(os.path.join(REPO, 'spec', 'SPEC-0*.md'))) + sorted(glob.glob(os.path.join(REPO, 'schemas', '*.schema.json'))) \
        + sorted(glob.glob(os.path.join(REPO, 'registry', '*.json'))) \
        + [os.path.join(REPO, 'profiles', p) for p in ('PROFILE-agent-v1.md', 'PROFILE-artifact-v1.md', 'PROFILE-mail-v1.md')] \
        + [os.path.join(REPO, 'conformance', 'schemas', p) for p in ('chainview.schema.json', 'independent-verification.schema.json')] \
        + [os.path.join(REPO, p) for p in ('CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'vectors/RUNNERS.md')]
    out = {}
    for fp in files:
        with open(fp, encoding='utf-8') as f:
            out[os.path.relpath(fp, REPO)] = f.read()
    return out

def run(main):
    try:
        rc = main()
        sys.exit(rc)
    except SystemExit:
        raise
    except Exception as e:
        import traceback; traceback.print_exc()
        print('RESULT: NOT-CONFIRMED error: %r' % (e,))
        sys.exit(2)
