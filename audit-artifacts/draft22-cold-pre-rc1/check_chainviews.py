#!/usr/bin/env python3
"""Inspect physical facts in portable ChainView fixtures. Standard library only."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[2] / 'vectors'


def objects(value, path=(), prune=()):
    if isinstance(value, dict):
        yield path, value
        for key, child in value.items():
            if key not in prune:
                yield from objects(child, (*path, key), prune)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from objects(child, (*path, str(index)), prune)


def merge_patch(base, patch):
    if not isinstance(patch, dict):
        return deepcopy(patch)
    result = dict(base) if isinstance(base, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge_patch(result.get(key), value)
    return result


def snapshots(doc, filename):
    if 'cases' in doc:
        for case in doc['cases']:
            inputs = case['inputs']
            for path, parent in objects(inputs, prune=('chain',)):
                if isinstance(parent.get('chain'), dict):
                    tag = case.get('id', case.get('code'))
                    yield '/'.join((tag, *path)), parent['chain'], parent, case
    elif filename.startswith('trace-'):
        for path, parent in objects(doc, prune=('chain_state', 'initial_chain_state')):
            for key in ('chain_state', 'initial_chain_state'):
                if key in parent:
                    yield '/'.join((*path, key)), parent[key], parent, {}
        if 'initial_chain_state' in doc:
            chain = doc['initial_chain_state']
            if 'confirm_use_tx_patch' in doc:
                chain = merge_patch(chain, doc['confirm_use_tx_patch'])
                yield 'confirm_use_tx_patch (applied)', chain, doc, {}
                replay = doc['child_1_trace']['step_f_new_nonce_replay']
                if 'chain_patch' in replay:
                    yield 'step-6 chain_patch (applied)', merge_patch(chain, replay['chain_patch']), doc, {}
            for i, step in enumerate(doc.get('steps', []), start=1):
                if 'chain_patch' in step:
                    chain = merge_patch(chain, step['chain_patch'])
                    yield f'step-{i} chain_patch (applied)', chain, step, {}


def trailing_script(spk, opcode, pushes):
    script = bytes.fromhex(spk)
    if not script or script[0] != opcode:
        return None
    pos = 1
    for _ in range(pushes):
        if pos >= len(script):
            return None
        op = script[pos]
        pos += 1
        if op < 76:
            size = op
        elif op in (76, 77, 78):
            width = 1 << (op - 76)
            if pos + width > len(script):
                return None
            size = int.from_bytes(script[pos:pos + width], 'little')
            pos += width
        else:
            return None
        pos += size
    start = pos
    while pos < len(script) and script[pos] in (0x61, 0x6d, 0x75):
        pos += 1
    return script[pos:] if pos > start else None


def audit(chain, context, count):
    """Return factual differences; classify deliberate observing failures separately."""
    issues = []
    def check(condition, name, detail):
        count[name] += 1
        if not condition:
            issues.append((name, detail))
    txs = chain.get('txs', {})
    blocks = chain.get('blocks', {})
    tip = chain.get('tip_height')
    count['transactions_seen'] += len(txs)
    for bh, height in blocks.items():
        check(height <= tip, 'block_above_tip', bh)
    tip_pair = (chain.get('tip_hash'), tip)
    br = chain.get('observation_bracket', {})
    refs = ['start', 'end'] + [k for k in ('pre_effect_start', 'pre_effect_end', 'pre_effect_tip') if k in br]
    for k in refs:
        r = br.get(k, {})
        check((r.get('hash'), r.get('height')) == tip_pair, 'stale_bracket', k)
    if 'rebracket_tip' in chain:
        r = chain['rebracket_tip']
        check((r.get('hash'), r.get('height')) == tip_pair, 'stale_rebracket_tip', 'rebracket_tip')

    spenders = defaultdict(set)
    by_outpoint = defaultdict(set)
    active_spenders = defaultdict(set)

    def is_active(record):
        h = record.get('confirmed_height')
        return h is not None and h <= tip and blocks.get(record.get('block_hash')) == h

    for txid, tx in txs.items():
        height = tx.get('confirmed_height')
        for idx, inp in enumerate(tx.get('inputs', [])):
            ref = inp['prev_txid'], inp['prev_vout']
            by_outpoint[ref].add(txid)
            if height is not None:
                spenders[ref].add(txid)
                if is_active(tx):
                    active_spenders[ref].add(txid)
                parent = txs.get(ref[0], {})
                if 'confirmed_height' in parent:
                    check(parent['confirmed_height'] <= height, 'height_inversion', f'{txid}/inputs/{idx}')
                elif parent.get('in_mempool') or parent.get('mempool'):
                    check(False, 'confirmed_spends_mempool', f'{txid}/inputs/{idx}')
        if 'opreturn_hex' in tx:
            out = tx.get('outputs', {}).get('0')
            check(out is not None, 'bare_opreturn', txid)
            if out is not None:
                check(out.get('script_pubkey_hex') == tx['opreturn_hex'] and out.get('value_sat') == 0,
                      'indexed_opreturn_content', txid)

    # Confirmed name records are authoritative even when txs[] is only a partial view.
    lineages = list(chain.get('names', {}).values())
    for history in chain.get('name_registrations', {}).values():
        lineages.extend(history)
    updates = [u for lineage in lineages for u in lineage.get('updates', [])]
    visible_heights = {tid: tx['confirmed_height'] for tid, tx in txs.items() if 'confirmed_height' in tx}
    visible_heights.update({u['txid']: u['confirmed_height'] for u in updates})
    # All transactions in a given active block have its one MTP (SPEC-02 §2.2).
    mtps = defaultdict(set)
    for record in [*txs.values(), *updates]:
        h = record.get('confirmed_height')
        if 'block_time' in record and h is not None and blocks.get(record.get('block_hash')) == h:
            mtps[h].add(record['block_time'])
    for h, mtp in chain.get('block_times', {}).items():
        mtps[int(h)].add(mtp)
    if 'tip_median_time_past' in chain:
        mtps[tip].add(chain['tip_median_time_past'])
    conflicts = [(h, sorted(times)) for h, times in sorted(mtps.items()) if len(times) > 1]
    if conflicts:
        issues.append(('inconsistent_block_mtp', str(conflicts[0])))
    heights = sorted(mtps)
    decreasing = [(a, max(mtps[a]), b, min(mtps[b])) for a, b in zip(heights, heights[1:])
                  if max(mtps[a]) > min(mtps[b])]
    if decreasing:
        issues.append(('decreasing_block_mtp', str(decreasing[0])))
    count['snapshots_with_active_mtp'] += bool(mtps)
    tx_spenders = {ref: set(ids) for ref, ids in spenders.items()}
    for u in updates:
        prev = u.get('prev_input')
        if prev:
            ref = prev['txid'], prev['vout']
            spenders[ref].add(u['txid'])
            if is_active(u):
                active_spenders[ref].add(u['txid'])
            if prev['txid'] in visible_heights:
                check(visible_heights[prev['txid']] <= u['confirmed_height'], 'name_height_inversion',
                      f"{u['txid']} <- {prev['txid']}")
    for ref, ids in active_spenders.items():
        check(len(ids) == 1, 'competing_verified_active_spends',
              f"{ref[0]}:{ref[1]} spent by {', '.join(sorted(ids))}")
    for ref, ids in tx_spenders.items():
        check(len(ids) == 1, 'competing_txs_inputs_only', f'{ref[0]}:{ref[1]}')
    for ref, ids in spenders.items():
        check(len(ids) == 1, 'competing_confirmed_spends', f'{ref[0]}:{ref[1]}')
    for txid, tx in txs.items():
        for vout, out in tx.get('outputs', {}).items():
            if 'spent_by_txid' not in out:
                continue
            ref = txid, int(vout)
            spender = out['spent_by_txid']
            count['spent_by_markers'] += 1
            if spender in txs and 'inputs' in txs[spender]:
                check(spender in by_outpoint[ref], 'spent_by_missing_input', f'{txid}:{vout}')
            else:
                count['spent_by_without_visible_inputs'] += 1
            if spenders.get(ref):
                check(spenders[ref] == {spender}, 'spent_by_other_confirmed', f'{txid}:{vout}')

    for u in updates:
        txid = u['txid']
        vout = u['vout']
        tx = txs.get(txid, {})
        script = tx.get('outputs', {}).get(str(vout), {}).get('script_pubkey_hex')
        listed = [o.get('vout') for o in u.get('opreturns', []) + tx.get('opreturns', [])]
        check(vout not in listed and not (script or '').startswith('6a'),
              'name_opreturn_collision', f'{txid}:{vout}')
        if u.get('firstupdate_self_funded') is not True:
            continue
        count['self_funded_claims'] += 1
        candidates = []
        for inp in tx.get('inputs', []):
            parent = txs.get(inp['prev_txid'], {}).get('outputs', {}).get(str(inp['prev_vout']), {})
            spk = parent.get('script_pubkey_hex') or inp.get('prevout_script_pubkey_hex', '')
            parsed = trailing_script(spk, 0x51, 1)
            if parsed is not None:
                candidates.append(parsed)
        if candidates:
            owner = trailing_script(u['output_script_hex'], 0x52, 3)
            check(owner in candidates, 'self_funded_mismatch', f'{txid}:{vout}')
        elif tx.get('inputs') and all(
            txs.get(i['prev_txid'], {}).get('outputs', {}).get(str(i['prev_vout']), {}).get('script_pubkey_hex')
            or i.get('prevout_script_pubkey_hex') for i in tx['inputs']
        ):
            check(False, 'self_funded_no_name_new', f'{txid}:{vout}')
        else:
            count['self_funded_without_prevout_evidence'] += 1

    contracts = {}
    assents = []
    for _, obj in objects(context, prune=('chain', 'initial_chain_state', 'chain_state', 'chain_patch',
                                          'confirm_use_tx_patch', 'name_recovery_positive_traces')):
        if obj.get('type') == 'seallink-contract/1' and 'seal' in obj:
            data = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
            contracts[sha256(data).hexdigest()] = obj
        if obj.get('type') == 'seallink-assent/1' and obj.get('target_type') == 'seallink-contract/1':
            assents.append(obj)
    for a in assents:
        contract = contracts.get(a['target_id'])
        if not contract:
            count['assent_without_matching_contract'] += 1
            continue
        seal = contract['seal']
        time = txs.get(seal['txid'], {}).get('block_time')
        if time is None:
            count['matched_assent_without_seal_mtp'] += 1
            continue
        check(time <= a['issued_at'], 'contract_seal_after_assent',
              f"{a['target_id']} seal {seal['txid']} MTP {time} issued_at {a['issued_at']}")
    return issues


def main():
    counts = Counter()
    outcomes = defaultdict(list)
    inventory = {}
    exemptions = []
    for f in sorted(VECTORS.glob('*.json')):
        doc = json.loads(f.read_bytes())
        n = 0
        for label, view, context, case in snapshots(doc, f.name):
            n += 1
            issues = audit(view, context, counts)
            verdict = case.get('expected_verdict') or ('REFUSE' if case.get('expected_refusal') else '')
            exempt = case.get('allow_malformed_chain') is True
            if exempt:
                exemptions.append({'case': label, 'verdict': verdict, 'differences': len(issues)})
            for test, detail in issues:
                outcomes[test].append({'suite': f.name, 'case': label, 'location': detail, 'verdict': verdict,
                                       'step_verdict': context.get('want_verdict'),
                                       'refusal': case.get('expected_refusal'), 'opt_out': exempt})
        inventory[f.name] = n
        if 'negative_chainview_schema_fixtures' in doc:
            counts['invalid_abi_objects_separate'] += len(doc['negative_chainview_schema_fixtures'])
    summary = {}
    for test, items in outcomes.items():
        frequencies = Counter()
        for row in items:
            group = 'opt_out_negative' if row['opt_out'] and row['verdict'] == 'REFUSE' else (
                'other_negative' if row['verdict'] == 'REFUSE' else 'positive_or_trace')
            frequencies[group] += 1
        summary[test] = frequencies
    print(json.dumps({'differences_by_group': summary, 'snapshots_by_suite': inventory, 'observations': dict(counts), 'exemptions': exemptions,
                      'differences': dict(outcomes)}, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
