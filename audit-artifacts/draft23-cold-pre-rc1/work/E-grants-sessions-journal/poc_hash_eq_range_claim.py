"""D23-FIX-08 claim check: "`SPEC-06 §1.2` `hash_eq` non-empty hex & `range` integer bounds".

CHANGELOG.md (informative, published claim) D23-FIX-08: "... aligned ... `SPEC-06 §1.2` `hash_eq` non-empty hex & `range`
integer bounds ...".
Checks (read-only git, local):
  (1) SPEC-06 §1.2 (Recipient Modes) contains no `hash_eq` / `range` text in draft.23;
  (2) every normative location of the predicates — SPEC-01 §6.2 table, schemas/common.schema.json ConstraintPredicate,
      registry/constraints.json — is unchanged between v1.0.0-draft.22 (20750ef) and v1.0.0-draft.23 (945e99c), apart from
      version labels; vectors/constraints-and-schemas.json predicate_matches / predicate_narrowing are unchanged.
RESULT: CONFIRMED iff the claimed normative change cannot be found anywhere (claim mis-anchored / not reflected in corpus).
"""
import json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import quote, finish, run, S6, S1, CL, lines

OLD, NEW = '20750ef', '945e99c'


def show(rev, path):
    return subprocess.run(['git', 'show', f'{rev}:{path}'], capture_output=True, text=True, check=True).stdout


def strip_versions(t):
    t = re.sub(r'1\.0\.0-draft\.2[23]', 'X', t)
    return t


def main():
    quote(CL, '`SPEC-06 §1.2` `hash_eq` non-empty hex & `range` integer bounds')
    s6 = lines(S6)
    start = next(i for i, l in enumerate(s6) if l.startswith('### 1.2 '))
    end = next(i for i, l in enumerate(s6) if i > start and l.startswith('### '))
    sec = '\n'.join(s6[start:end])
    in_12 = ('hash_eq' in sec) or ('`range`' in sec)
    print(f'  SPEC-06 §1.2 (lines {start + 1}-{end}) mentions hash_eq/range: {in_12}')
    quote(S1, '| `hash_eq` | `hex64` |')
    quote(S1, '| `range` | `[uint64_str min, uint64_str max]`')
    unchanged = {}
    for p in ('spec/SPEC-01-wire-and-crypto.md', 'schemas/common.schema.json', 'registry/constraints.json'):
        a, b = strip_versions(show(OLD, p)), strip_versions(show(NEW, p))
        if p.endswith('.md'):
            # compare only the §6.2 predicate section
            def sect(t):
                return t.split('### 6.2 ')[1].split('**Universal Capability Attenuation Rule')[0]
            a, b = sect(a), sect(b)
        unchanged[p] = a == b
    va, vb = json.loads(show(OLD, 'vectors/constraints-and-schemas.json')), json.loads(show(NEW, 'vectors/constraints-and-schemas.json'))
    unchanged['vectors predicate_matches/narrowing'] = (va['predicate_matches'], va['predicate_narrowing']) == (vb['predicate_matches'], vb['predicate_narrowing'])
    for k, v in unchanged.items():
        print(f'  {k}: identical draft.22 -> draft.23 (modulo version labels): {v}')
    finish(not in_12 and all(unchanged.values()),
           'the D23-FIX-08 "SPEC-06 §1.2 hash_eq non-empty hex & range integer bounds" item has no counterpart: SPEC-06 §1.2 has no such text and '
           'SPEC-01 §6.2, the ConstraintPredicate schema, registry/constraints.json and the predicate vectors are unchanged since draft.22'
           if not in_12 and all(unchanged.values()) else f'claimed change found: in_12={in_12} unchanged={unchanged}')


run(main)
