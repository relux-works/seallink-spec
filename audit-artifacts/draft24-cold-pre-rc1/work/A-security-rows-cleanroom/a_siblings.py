#!/usr/bin/env python3
"""For each of slice-A-own new rows, find the nearest sibling case (same runner) by leaf-set symmetric difference,
and dump the leaf diff vs that sibling to a_siblings.json (vectors data only)."""
import json, os, sys, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jdiff import leaves, diff
W = os.path.dirname(os.path.abspath(__file__))
MINE = ['d7-b08-agent-session-halt-zero-debit-admit','d24-fix01-agent-tool-omit-raw-input-refuse','d24-fix01-agent-tool-omit-resource-path-refuse','d24-fix01-agent-tool-no-resource-path-admit','d24-fix01-bearer-agent-tool-omit-raw-input-refuse','d24-fix01-bearer-agent-tool-omit-resource-path-refuse','d24-fix14-f40-future-tip-first-sight-refuse','d24-fix11-f06-single-key-named-keyonly-self-contract-refuse','d24-fix11-f24-anchor-time-without-height-refuse','d24-fix11-f25-depth2-root-first-contract-anchor-admit','d24-fix11-new-s4-01-verdict-tip-age-4000s-admit','d24-fix12-f27-child-widening-omit-where-refuse','d24-fix12-m10-session-close-after-expiry-plus3600-admit','d24-fix12-m10-session-close-clock-skew-refuse','d24-fix12-m10-session-extend-plus3601-ceiling-refuse','d24-fix12-f31-session-quotas-cap-enforced-refuse','d24-fix12-f32-migration-accept-fencing-id-mismatch-refuse','d24-fix12-f32-migration-ntfs-ads-colon-refuse','d24-fix12-f32-migration-pk8-key-file-refuse','d24-fix12-m12-watermark-label-distinct-admit','d24-fix12-f33-federation-executor-key-mismatch-refuse','d24-fix12-f33-federation-max-screening-cap-refuse','d24-fix12-f34-window-only-nbh-gt-k-refuse','d24-fix12-f34-window-only-nah-gt-expiry-refuse','d24-fix12-f38-mempool-update-0x81-spk-change-refuse','d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered','d24-fix12-f42-12b-mail-read-folder-mismatch-refuse','d24-fix12-f42-12d-multicap-quota-backtrack-admit','d24-fix12-m11-blocks-window-bucket-rollover-admit','d24-fix12-m7-preauth-zero-write-assent-refuse','d24-fix12-m7-preauth-zero-write-contract-assents-refuse','d24-fix12-m7-preauth-zero-write-issuer-role-refuse','d24-fix12-m7-preauth-zero-write-credential-refuse','d24-fix12-m7-preauth-zero-write-notary-act-refuse','d24-fix12-l6-policy-apply-statement-id-mismatch-refuse','d24-fix13-f08-init-verifier-bad-fido2-origin-refuse','d24-fix13-f08-init-verifier-ios-fido2-origin-admit']
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']; del d
byid = {c['id']: c for c in cases}
runners = {byid[m]['runner'] for m in MINE}
def hset(c):
    return {hash((p, v)) for p, v in leaves(c['inputs'])}
H = {c['id']: hset(c) for c in cases if c['runner'] in runners}
out = {}
for m in MINE:
    hm = H[m]; best = None
    for cid, hs in H.items():
        if cid == m or byid[cid]['runner'] != byid[m]['runner']: continue
        sd = len(hm ^ hs)
        if best is None or sd < best[0]: best = (sd, cid)
    sib = byid[best[1]]
    dd = diff(sib['inputs'], byid[m]['inputs'], width=200)
    out[m] = {'sibling': best[1], 'sibling_expected': [sib['expected_verdict'], sib['expected_refusal']], 'symdiff': best[0], 'ndiff': len(dd), 'diff': dd[:80]}
    print(m, '<-', best[1], sib['expected_verdict'], sib['expected_refusal'], 'leafdiffs', len(dd))
json.dump(out, open(os.path.join(W, 'a_siblings.json'), 'w'), indent=1)
