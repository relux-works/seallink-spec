#!/usr/bin/env python3
"""PoC A-08: RUNNERS.md §6 editorial defects.
 (i)  chain_patch algorithm (line 320) claims RFC 7396 but differs from RFC 7396 §2 when a patch member
      is an object containing `null` and the target member is absent or not an object (RFC 7396 strips
      the nulls; the prose "replace target[k] with a deep copy of v" keeps them). Latent: no current
      trace patch hits this (see trace_paths_and_patches.log).
 (ii) §6.3 (line 338) cites "PROFILE-agent-v1 §3" for raw tool input bytes; the rule
      SHA256(raw_input_bytes) == arguments.input_sha256 is in PROFILE-agent-v1 §4 (line 50); §3 is the
      action-properties table.
 (iii) §6.1/§6.3 use names that are not vector keys: `grant.payload.revocation.seal` (vector path is
      grant.object.payload.revocation.seal), `ch_a`, `jr_a`, `rb2`.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import copy
import json
import sys


def rfc7396(target, patch):
    if isinstance(patch, dict):
        target = dict(target) if isinstance(target, dict) else {}
        for k, v in patch.items():
            if v is None:
                target.pop(k, None)
            else:
                target[k] = rfc7396(target.get(k), v)
        return target
    return copy.deepcopy(patch)


def prose(target, patch):
    target = dict(target)
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        elif isinstance(target.get(k), dict) and isinstance(v, dict):
            target[k] = prose(target[k], v)
        else:
            target[k] = copy.deepcopy(v)
    return target


def main():
    try:
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        prof = open("profiles/PROFILE-agent-v1.md", encoding="utf-8").read().splitlines()
        t1 = json.load(open("vectors/trace-01-mail-offline-revoke.json", encoding="utf-8"))
        t3 = json.load(open("vectors/trace-03-delegation-pool-single-use.json", encoding="utf-8"))
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:319-320: %s" % md[319].strip()[:230])
    target = {"txs": {}}
    patch = {"txs": {"new": {"block_hash": None, "confirmed_height": 5}}}
    a, b = rfc7396(target, patch), prose(target, patch)
    print("(i)  patch %s on %s: RFC 7396 -> %s ; RUNNERS prose -> %s" % (json.dumps(patch), json.dumps(target), json.dumps(a), json.dumps(b)))
    i_ok = a != b
    print("RUNNERS.md:338: %s" % md[337].strip())
    sec3 = [n + 1 for n, l in enumerate(prof) if l.startswith("## 3.")][0]
    sec4 = [n + 1 for n, l in enumerate(prof) if l.startswith("## 4.")][0]
    sec5 = [n + 1 for n, l in enumerate(prof) if l.startswith("## 5.")][0]
    rule = [n + 1 for n, l in enumerate(prof) if "SHA256(raw_input_bytes) == arguments.input_sha256" in l][0]
    print("(ii) PROFILE-agent-v1: §3 starts line %d, §4 line %d, §5 line %d; raw-input digest rule at line %d -> section %s"
          % (sec3, sec4, sec5, rule, "§4" if sec4 < rule < sec5 else "§3" if sec3 < rule < sec4 else "?"))
    ii_ok = "PROFILE-agent-v1 §3" in md[337] and sec4 < rule < sec5
    g = t1["grant"]
    iii = {"grant.payload": "payload" in g, "grant.object.payload.revocation.seal": "seal" in g["object"]["payload"].get("revocation", {}),
           "ch_a in trace-03": "ch_a" in t3, "jr_a in trace-03": "jr_a" in t3, "rb2 in trace-03": "rb2" in t3}
    print("(iii) key existence: %s" % iii)
    iii_ok = (not iii["grant.payload"]) and iii["grant.object.payload.revocation.seal"] and not iii["ch_a in trace-03"]
    if i_ok and ii_ok and iii_ok:
        print("RESULT: CONFIRMED RUNNERS §6 deviates from RFC 7396 for nested nulls, mis-cites PROFILE-agent-v1 §3 (rule is in §4), and uses undefined shorthand paths")
        return 0
    print("RESULT: NOT-CONFIRMED (i)=%s (ii)=%s (iii)=%s" % (i_ok, ii_ok, iii_ok))
    return 1


if __name__ == "__main__":
    sys.exit(main())
