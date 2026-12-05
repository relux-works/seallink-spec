#!/usr/bin/env python3
"""PoC E1-F6: RUNNERS §5.1 says `log_entry_digests` rows are `#<sorted_key>` (and §7.2 'sorted member key
order for dict sections'), but the dict carries the non-vector input member `input_content_addr`; unlike
`device_signature_algorithms` ('skipping non-vector "rule"'), no skip is stated. A literal runner emits 4 rows;
the canonical NDJSON has 3. Run from repo root. Optional argv[1]: path to canonical NDJSON."""
import json, os, sys

def main():
    w = json.load(open('vectors/wire-jcs-and-hashes.json', encoding='utf-8'))['artifact_and_log_primitives']['log_entry_digests']
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    rule = [(i + 1, l.strip()) for i, l in enumerate(runners) if '`log_entry_digests`' in l]
    skip_rule = [(i + 1) for i, l in enumerate(runners) if 'skipping non-vector' in l]
    literal_rows = ['artifact_and_log_primitives.log_entry_digests#' + k for k in sorted(w)]
    print('RUNNERS §5.1 rule:', rule)
    print('RUNNERS lines with an explicit non-vector skip:', skip_rule, '(device_signature_algorithms only)')
    print('log_entry_digests keys:', sorted(w))
    print('literal rows (%d):' % len(literal_rows), literal_rows)
    nd = sys.argv[1] if len(sys.argv) > 1 else '/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson'
    canon = None
    if os.path.exists(nd):
        canon = [json.loads(l)['id'] for l in open(nd, encoding='utf-8') if 'log_entry_digests' in l]
        print('canonical NDJSON rows (%d):' % len(canon), canon)
    else:
        print('canonical NDJSON not available at', nd, '(offline: compare against RUNNERS/CHANGELOG total 3050)')
    if 'input_content_addr' in w and not any('log_entry_digests' in runners[i - 1] for i in skip_rule) and (canon is None or len(canon) != len(literal_rows)):
        print('RESULT: CONFIRMED')
        print('reason: literal `#<sorted_key>` yields %d rows incl. input_content_addr; canonical NDJSON has %s' % (len(literal_rows), len(canon) if canon is not None else '3 (per lead run)'))
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED')
    print('reason: skip rule present or row counts agree')
    sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: ERROR', repr(e)); sys.exit(2)
