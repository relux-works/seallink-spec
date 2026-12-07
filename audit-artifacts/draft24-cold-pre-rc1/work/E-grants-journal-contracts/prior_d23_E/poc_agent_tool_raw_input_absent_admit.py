"""E-NEW (draft.23): two canonical ADMIT rows execute `agent/tool` without the raw input bytes whose digest binding the
corpus makes mandatory.

Normative text:
  PROFILE-agent-v1.md:50 "**Mandatory host payload-to-digest & resource-path enforcement (`MUST`, `D20-FIX-23`):** ... before
    executing `agent/tool`, the host MUST verify that supplied raw tool input bytes satisfy
    **`SHA256(raw_input_bytes) == arguments.input_sha256`** AND that the actual executed canonical path equals
    **`arguments.resource_path`** (`INVOKE_CONSTRAINT_FAILED` on mismatch)"
  schemas/profile-agent.schema.json AgentToolArgs: `input_sha256` is REQUIRED (every agent/tool call commits to a digest).
  SPEC-06:194 (bearer per-use) "... AND **mandatory raw-payload digest/size bindings** (... `agent/tool` `raw_input_bytes` vs
    `input_sha256` and `executed_resource_path` vs `arguments.resource_path` ... -> `INVOKE_CONSTRAINT_FAILED`, `D21-FIX-24`)"
  RUNNERS:248 / :259: `raw_input_hex`, `executed_resource_path` are optional runner inputs; no default and no rule for an
    omitted value; RUNNERS:348 (trace-03): "Supply real raw tool input bytes ... to `verify_invocation` per `PROFILE-agent-v1 §4`".
Method: enumerate every agent/tool unit (invocation runners incl. steps, bearer_session incl. session_lifecycle steps) and
classify by whether raw_input_hex (and executed_resource_path when arguments.resource_path is set) are supplied.
RESULT: CONFIRMED iff some canonical ADMIT unit executes agent/tool with no raw input bytes while every other agent/tool
ADMIT supplies them (the ADMIT then rests on an unstated "omitted = skip the mandatory binding" default).
Diagnostic only (not used for the derivation): the draft.23 Rust clean-room transcript is compared when its branch exists.
"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R


def units(c):
    i = c['inputs']
    if c['runner'] in ('invocation', 'two_phase_commit', 'commit_edge') and isinstance(i.get('invocation'), dict) and 'payload' in i['invocation']:
        p = i['invocation']['payload']
        yield 'invocation', p.get('action'), p.get('arguments') or {}, i, (c['expected_verdict'], c['expected_refusal'])
    if c['runner'] == 'bearer_session':
        yield 'bearer_session', i.get('action'), i.get('arguments') or {}, i, (c['expected_verdict'], c['expected_refusal'])
    for s in i.get('steps') or []:
        if not isinstance(s, dict):
            continue
        if s.get('kind') == 'bearer_session':
            yield 'bearer step ' + s.get('label', ''), s.get('action'), s.get('arguments') if isinstance(s.get('arguments'), dict) else {}, s, (s.get('want_verdict'), s.get('want_refusal'))
        if s.get('kind') == 'invocation' and isinstance(s.get('invocation'), dict):
            p = s['invocation']['payload']
            yield 'invocation step', p.get('action'), p.get('arguments') or {}, s, (s.get('want_verdict'), s.get('want_refusal'))


def main():
    print('Normative text:')
    quote('profiles/PROFILE-agent-v1.md', 'before executing `agent/tool`, the host MUST verify that supplied raw tool input bytes satisfy **`SHA256(raw_input_bytes) == arguments.input_sha256`**')
    quote(S6, '**mandatory raw-payload digest/size bindings**')
    quote(R, 'Supply real raw tool input bytes')
    req = json.load(open('schemas/profile-agent.schema.json'))['$defs']['AgentToolArgs']['required']
    print(f'  AgentToolArgs.required = {req}')
    admit_with, admit_without, refuse_without = [], [], 0
    for cid, c in security_cases().items():
        for kind, action, args, h, want in units(c):
            if action != 'agent/tool':
                continue
            has_raw = 'raw_input_hex' in h
            has_path = ('executed_resource_path' in h) or ('resource_path' not in args)
            if want[0] == 'ADMIT':
                (admit_with if has_raw and has_path else admit_without).append((cid, kind, has_raw, has_path))
            elif not has_raw:
                refuse_without += 1
    print(f'  agent/tool ADMIT units supplying raw input bytes (+ executed path when bound): {len(admit_with)}')
    print(f'  agent/tool REFUSE units without raw bytes (refused earlier for other reasons): {refuse_without}')
    for x in admit_without:
        print(f'  ADMIT WITHOUT RAW INPUT: {x[0]} ({x[1]}): raw_input_hex supplied={x[2]}, executed path supplied/needed={x[3]}')
    diag = ''
    try:
        out = subprocess.run(['git', 'show', 'origin/audit/draft23-cleanroom-rust:audit-artifacts/draft23-cleanroom-rust/out.ndjson'],
                             capture_output=True, text=True, check=True).stdout
        rows = {json.loads(l)['id']: json.loads(l) for l in out.splitlines() if l.strip()}
        diag = '; Rust draft.23 transcript (diagnostic): ' + ', '.join(f'{x[0]} -> {rows[x[0]]["verdict"]}/{rows[x[0]].get("refusal_code")}'
                                                                     for x in admit_without if x[0] in rows)
        print('  diagnostic' + diag[1:])
    except Exception:
        print('  diagnostic: draft.23 Rust transcript branch not available (skipped)')
    finish(bool(admit_without) and len(admit_with) > 0,
           f'{len(admit_without)} canonical ADMIT units run agent/tool without raw input bytes ({sorted({x[0] for x in admit_without})}); '
           f'all {len(admit_with)} other agent/tool ADMITs supply them; the mandatory digest binding cannot be verified, so a fail-closed '
           f'implementation refuses INVOKE_CONSTRAINT_FAILED' + diag if admit_without else 'every agent/tool ADMIT supplies raw input bytes')


run(main)
