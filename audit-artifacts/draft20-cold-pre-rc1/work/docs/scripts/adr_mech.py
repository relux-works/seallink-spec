#!/usr/bin/env python3
"""Mechanical ADR/doc claim extraction against the normative vocabulary (triage tool)."""
import json, re, os, sys, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vocab import Vocab

repo = sys.argv[1]
V = Vocab(repo)
R = lambda *a: os.path.join(repo, *a)

docs = sorted(glob.glob(R('decisions/*.md'))) + [R(x) for x in ('README.md', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'SLIP-TEMPLATE.md', 'profiles/README.md', 'guides/GUIDE-01-custody-and-signers.md')]
tools_text = '\n'.join(open(f, encoding='utf-8').read() for f in sorted(glob.glob(R('tools/*.py'))) + [R('conformance/traces-regtest/run_traces_regtest.py')])
ci_text = '\n'.join(open(f, encoding='utf-8').read() for f in sorted(glob.glob(R('.github/workflows/*.yml'))))

UPPER_OK_PREFIX = ('OP_', 'SIGHASH_', 'MAX_', 'FS_IOC_', 'SCRIPT_ERR_', 'MS_', 'SO_', 'LOCAL_')
UPPER_OK = {'PYTHONHASHSEED', 'TAG_COMMIT', 'RUNNER_TEMP', 'ALLOWED_SIGNERS', 'GITHUB_OUTPUT'}

out = {}
def flag(doc, kind, tok, ln, note=''):
    out.setdefault(doc, []).append((kind, tok, ln, note))

sec_doc_map = {
    'SPEC-00': 'spec/SPEC-00-architecture.md', 'SPEC-01': 'spec/SPEC-01-wire-and-crypto.md', 'SPEC-02': 'spec/SPEC-02-ledger-and-names.md',
    'SPEC-03': 'spec/SPEC-03-identity-and-custody.md', 'SPEC-04': 'spec/SPEC-04-origin-and-guardianship.md', 'SPEC-05': 'spec/SPEC-05-contracts-and-credentials.md',
    'SPEC-06': 'spec/SPEC-06-grants-and-delegation.md', 'SPEC-07': 'spec/SPEC-07-services-and-portability.md',
    'PROFILE-artifact-v1': 'profiles/PROFILE-artifact-v1.md', 'PROFILE-mail-v1': 'profiles/PROFILE-mail-v1.md', 'PROFILE-agent-v1': 'profiles/PROFILE-agent-v1.md',
    'CONFORMANCE': 'CONFORMANCE.md', 'OPEN-QUESTIONS': 'OPEN-QUESTIONS.md', 'RUNNERS': 'vectors/RUNNERS.md',
}
secnums = {k: V.section_numbers(v) for k, v in sec_doc_map.items()}

def expand_secs(s):
    """'§1.1–§1.2', '§3, §5, §6.3', '§3–§5' -> list of section numbers (ranges expanded at same depth)."""
    res = []
    s = s.replace('§', '')
    for part in re.split(r'\s*,\s*', s):
        part = part.strip()
        if not part:
            continue
        m = re.match(r'^(\d+(?:\.\d+)*)\s*[–-]\s*(\d+(?:\.\d+)*)$', part)
        if m:
            a, b = m.group(1), m.group(2)
            pa, pb = a.split('.'), b.split('.')
            if len(pa) == len(pb) and pa[:-1] == pb[:-1]:
                for i in range(int(pa[-1]), int(pb[-1]) + 1):
                    res.append('.'.join(pa[:-1] + [str(i)]))
            else:
                res += [a, b]
        elif re.match(r'^\d+(?:\.\d+)*$', part):
            res.append(part)
    return res

for path in docs:
    doc = os.path.relpath(path, repo)
    for ln, line in enumerate(open(path, encoding='utf-8'), 1):
        # rule ids (with ranges)
        for m in re.finditer(r'`(SL-[A-Z]+-)(\d{3})`(?:\s*(?:\.\.|–|-)\s*`SL-[A-Z]+-(\d{3})`)?((?:/\d{3}(?:\.\.\d{3})?)*)', line):
            pre, a, b, tail = m.group(1), m.group(2), m.group(3), m.group(4)
            ids = [a]
            if b:
                ids = [f'{i:03d}' for i in range(int(a), int(b) + 1)]
            for seg in tail.split('/'):
                if not seg:
                    continue
                mm = re.match(r'(\d{3})(?:\.\.(\d{3}))?', seg)
                if mm.group(2):
                    ids += [f'{i:03d}' for i in range(int(mm.group(1)), int(mm.group(2)) + 1)]
                else:
                    ids.append(mm.group(1))
            for i in ids:
                rid = pre + i
                if rid not in V.rule_ids:
                    flag(doc, 'RULE-MISSING', rid, ln)
        # forms like `SL-WIRE-001..009` or `SL-ARTF-001`..`SL-ARTF-006` or `SL-ORIG-005..010` inside one backtick
        for m in re.finditer(r'`(SL-[A-Z]+-)(\d{3})\.\.(?:SL-[A-Z]+-)?(\d{3})`', line):
            for i in range(int(m.group(2)), int(m.group(3)) + 1):
                rid = f'{m.group(1)}{i:03d}'
                if rid not in V.rule_ids:
                    flag(doc, 'RULE-MISSING', rid, ln)
        for m in re.finditer(r'`(SL-[A-Z]+-)(\d{3})((?:/\d{3}(?:\.\.\d{3})?)+)`', line):
            for seg in [m.group(2)] + [s for s in m.group(3).split('/') if s]:
                mm = re.match(r'(\d{3})(?:\.\.(\d{3}))?', seg)
                rng = range(int(mm.group(1)), int(mm.group(2) or mm.group(1)) + 1)
                for i in rng:
                    rid = f'{m.group(1)}{i:03d}'
                    if rid not in V.rule_ids:
                        flag(doc, 'RULE-MISSING', rid, ln)
        # section refs
        for m in re.finditer(r'(SPEC-0\d|PROFILE-(?:artifact|mail|agent)-v1|CONFORMANCE|OPEN-QUESTIONS|RUNNERS)(?:\.md)?`?\]?(?:\([^)]*\))?\s*`?\s*((?:§\s*\d+(?:\.\d+)*(?:\s*[–-]\s*§?\s*\d+(?:\.\d+)*)?(?:\s*,\s*(?=§))?)+)', line):
            key, secs = m.group(1), m.group(2)
            for s in expand_secs(secs):
                if s not in secnums[key]:
                    flag(doc, 'SECTION-MISSING', f'{key} §{s}', ln)
        # backticked tokens
        for m in re.finditer(r'`([^`]+)`', line):
            tok = m.group(1)
            if re.fullmatch(r'[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+', tok):
                if tok in V.refusal:
                    continue
                if tok.startswith(UPPER_OK_PREFIX) or tok in UPPER_OK:
                    continue
                where = 'norm' if tok in V.all_norm else ('tools' if tok in tools_text else 'nowhere')
                flag(doc, 'UPPER-NOT-REFUSAL', tok, ln, where)
                continue
            mm = re.fullmatch(r'(seallink-[a-z0-9-]+/\d+)', tok)
            if mm:
                if tok not in V.types and tok not in V.internal_domains:
                    flag(doc, 'TYPE-UNKNOWN', tok, ln, 'norm' if tok in V.all_norm else 'nowhere')
                continue
            mm = re.fullmatch(r'([a-z][a-z0-9-]*)/(\d)', tok)
            if mm:
                full = 'seallink-' + tok
                if full not in V.types and full not in V.internal_domains and tok not in V.actions:
                    flag(doc, 'SHORT-TYPE-UNKNOWN', tok, ln, 'norm' if tok in V.all_norm else 'nowhere')
                continue

# print report
for doc in sorted(out):
    print('==', doc)
    seen = set()
    for kind, tok, ln, note in out[doc]:
        key = (kind, tok)
        if key in seen:
            continue
        seen.add(key)
        print(f'   {kind:20s} {tok:45s} line {ln:<4d} {note}')
