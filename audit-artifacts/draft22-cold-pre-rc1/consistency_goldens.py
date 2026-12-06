#!/usr/bin/env python3
"""Compare the two published initializers on existing, unmodified fixtures."""
import hashlib
import json
from pathlib import Path


def merkle_node(left, right):
    tag = hashlib.sha256(b'seallink-log-ckpt-node/1').digest()
    return hashlib.sha256(tag + tag + left + right).digest()


def verify(item, use_spec05_initializer):
    m, n = item['first'], item['second']
    first_root, second_root = (bytes.fromhex(item[key]) for key in ('first_root', 'second_root'))
    path = [bytes.fromhex(value) for value in item['hashes']]
    if m == 0 or m > n or len(path) > 64:
        return False
    if m == n:
        return not path and first_root == second_root
    if not path:
        return False

    power_of_two = m & (m - 1) == 0
    # In the RFC the prepended trusted root becomes the initial accumulator.
    # SPEC-05:195 makes the opposite choice for the same wire proof array.
    take_wire_node = power_of_two if use_spec05_initializer else not power_of_two
    fr = sr = path.pop(0) if take_wire_node else first_root
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for node in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = merkle_node(node, fr), merkle_node(node, sr)
            while fn and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node(sr, node)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


if __name__ == '__main__':
    vectors = json.loads(Path('vectors/wire-jcs-and-hashes.json').read_bytes())['rfc9162_consistency_proofs']
    for name, spec in [('RFC9162 §2.1.4.2', False), ('SPEC-05:195(v)', True)]:
        mismatches = [v['id'] for v in vectors if verify(v, spec) != v['expected_valid']]
        print(f'{name}  {len(vectors)-len(mismatches)}/{len(vectors)}  mismatches={mismatches}')
