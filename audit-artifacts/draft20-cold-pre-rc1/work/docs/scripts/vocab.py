#!/usr/bin/env python3
"""Build the normative vocabulary of the SealLink tree (read-only)."""
import json, re, os, sys, glob

def find_repo(start):
    p = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(p, 'tools', 'seallink_verifier.py')):
            return p
        q = os.path.dirname(p)
        if q == p:
            raise SystemExit('repo root not found')
        p = q

class Vocab:
    def __init__(self, repo):
        self.repo = repo
        R = lambda *a: os.path.join(repo, *a)
        self.refusal = {c['code']: c for c in json.load(open(R('registry/refusal-codes.json')))['codes']}
        ot = json.load(open(R('registry/object-types.json')))
        self.types = {t['type']: t for t in ot['types']}
        self.internal_domains = set(ot.get('reserved_internal_domains', []))
        oa = json.load(open(R('registry/opreturn-actions.json')))
        self.opret = oa
        self.actions_op = {a['code']: a for a in oa['actions']}
        self.key_roles = {r['role']: r for r in json.load(open(R('registry/key-roles.json')))['roles']}
        self.service_types = {s['service_type']: s for s in json.load(open(R('registry/service-types.json')))['standard_types']}
        self.actions = {a['action']: a for a in json.load(open(R('registry/actions.json')))['actions']}
        cons = json.load(open(R('registry/constraints.json')))
        self.predicates = {p['op']: p for p in cons['predicates']}
        self.quota_kinds = {q['kind']: q for q in cons['standard_quota_kinds']}
        self.algs = {a['id']: a for a in json.load(open(R('registry/crypto-algorithms.json')))['algorithms']}
        loc = json.load(open(R('registry/locator-schemes.json')))
        self.loc = loc
        art = json.load(open(R('registry/artifact-schemes.json')))
        self.art = art
        # schemas
        self.schema_files = sorted(glob.glob(R('schemas/*.schema.json'))) + [R('conformance/schemas/chainview.schema.json')]
        self.schemas = {os.path.relpath(f, repo): json.load(open(f)) for f in self.schema_files}
        self.props = {}   # property name -> set of schema files
        self.defs = {}    # $defs name -> set of schema files
        self.enums = {}   # enum/const string value -> set of schema files
        for fn, sc in self.schemas.items():
            self._walk(sc, fn)
        # normative text corpus
        self.norm_md = sorted(glob.glob(R('spec/*.md'))) + sorted(glob.glob(R('profiles/PROFILE-*.md'))) + [R('vectors/RUNNERS.md'), R('CONFORMANCE.md')]
        self.text = {os.path.relpath(f, repo): open(f, encoding='utf-8').read() for f in self.norm_md}
        self.reg_text = {os.path.relpath(f, repo): open(f, encoding='utf-8').read() for f in sorted(glob.glob(R('registry/*.json')))}
        self.schema_text = {os.path.relpath(f, repo): open(f, encoding='utf-8').read() for f in self.schema_files}
        self.all_norm = '\n'.join(list(self.text.values()) + list(self.reg_text.values()) + list(self.schema_text.values()))
        # rule ids defined in normative docs
        self.rule_ids = {}
        for fn, t in self.text.items():
            if fn.startswith('vectors/') or fn == 'CONFORMANCE.md':
                continue
            for m in re.finditer(r'SL-[A-Z]+-\d{3}', t):
                self.rule_ids.setdefault(m.group(0), set()).add(fn)
        # headings
        self.headings = {}
        for fn, t in self.text.items():
            hs = []
            for i, line in enumerate(t.split('\n'), 1):
                m = re.match(r'^(#{1,6})\s+(.*)$', line)
                if m:
                    hs.append((i, len(m.group(1)), m.group(2)))
            self.headings[fn] = hs
        for extra in ('OPEN-QUESTIONS.md', 'README.md'):
            t = open(R(extra), encoding='utf-8').read()
            hs = []
            for i, line in enumerate(t.split('\n'), 1):
                m = re.match(r'^(#{1,6})\s+(.*)$', line)
                if m:
                    hs.append((i, len(m.group(1)), m.group(2)))
            self.headings[extra] = hs

    def _walk(self, node, fn, in_defs=False):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == '$defs' and isinstance(v, dict):
                    for dn, dv in v.items():
                        self.defs.setdefault(dn, set()).add(fn)
                        self._walk(dv, fn)
                elif k in ('properties', 'patternProperties') and isinstance(v, dict):
                    for pn, pv in v.items():
                        self.props.setdefault(pn, set()).add(fn)
                        self._walk(pv, fn)
                elif k == 'required' and isinstance(v, list):
                    for pn in v:
                        if isinstance(pn, str):
                            self.props.setdefault(pn, set()).add(fn)
                elif k == 'enum' and isinstance(v, list):
                    for e in v:
                        if isinstance(e, str):
                            self.enums.setdefault(e, set()).add(fn)
                elif k == 'const' and isinstance(v, str):
                    self.enums.setdefault(v, set()).add(fn)
                else:
                    self._walk(v, fn)
        elif isinstance(node, list):
            for x in node:
                self._walk(x, fn)

    def section_numbers(self, fn):
        """Return {section-number-string: (line, title)} for numbered headings like '## 5. Foo' or '### 5.1 Bar'."""
        out = {}
        for (ln, lvl, title) in self.headings.get(fn, []):
            m = re.match(r'^(\d+(?:\.\d+)*)\.?\s+(.*)$', title)
            if m:
                out[m.group(1)] = (ln, m.group(2))
        return out

if __name__ == '__main__':
    repo = sys.argv[1] if len(sys.argv) > 1 else find_repo(os.getcwd())
    v = Vocab(repo)
    print('refusal codes', len(v.refusal))
    print('object types', len(v.types), 'internal domains', len(v.internal_domains))
    print('opreturn actions', len(v.actions_op))
    print('key roles', len(v.key_roles), 'service types', len(v.service_types), 'actions', len(v.actions))
    print('predicates', len(v.predicates), 'quota kinds', len(v.quota_kinds), 'algs', len(v.algs))
    print('schemas', len(v.schemas), 'props', len(v.props), 'defs', len(v.defs), 'enums', len(v.enums))
    print('rule ids', len(v.rule_ids))
    for fn in v.text:
        print(fn, len(v.headings[fn]), sorted(v.section_numbers(fn).keys(), key=lambda s:[int(x) for x in s.split('.')]))
