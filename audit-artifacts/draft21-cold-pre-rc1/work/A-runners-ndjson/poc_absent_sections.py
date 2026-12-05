#!/usr/bin/env python3
"""PoC A-09: RUNNERS.md documents direct-suite sections that exist in no tagged vector file.
 - §1 line 17 lists `mainnet_auxpow_archival` in the scope of ledger-scripts-and-opreturn.json and §5.2
   line 295 gives its row pattern (`mainnet_auxpow_archival#<item.id>`, PASS or REFUSE/TICKET_PROOF_INVALID);
 - §5.1 line 282 gives `rfc9162_consistency_proofs[]` (PASS or REFUSE/LOG_COMPROMISED) and §1 line 16
   lists "RFC 9162 (checkpoint_state_ids & §2.1.4 consistency proofs)".
Neither key occurs anywhere in vectors/*.json, so no negative RFC 9162 consistency-proof row and no
archival AuxPoW row exists in the direct suites despite the scope claims.
Run from repo root. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import glob
import json
import sys


def has_key(o, key):
    if isinstance(o, dict):
        return key in o or any(has_key(v, key) for v in o.values())
    if isinstance(o, list):
        return any(has_key(v, key) for v in o)
    return False


def main():
    try:
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        assert "mainnet_auxpow_archival" in md[16] and "mainnet_auxpow_archival" in md[294]
        assert "rfc9162_consistency_proofs" in md[281] and "consistency proofs" in md[15]
        found = {"mainnet_auxpow_archival": [], "rfc9162_consistency_proofs": []}
        for f in sorted(glob.glob("vectors/*.json")):
            raw = open(f, encoding="utf-8").read()
            for k in found:
                if ('"%s"' % k) in raw:
                    if has_key(json.loads(raw), k):
                        found[k].append(f)
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    print("RUNNERS.md:17 ...%s" % md[16][md[16].find("Namecoin archival"):][:120])
    print("RUNNERS.md:295 ...%s" % md[294][md[294].find("and optional"):][:150])
    print("RUNNERS.md:282: %s" % md[281].strip())
    print("vector files containing each key: %s" % found)
    if not found["mainnet_auxpow_archival"] and not found["rfc9162_consistency_proofs"]:
        print("RESULT: CONFIRMED RUNNERS documents mainnet_auxpow_archival and rfc9162_consistency_proofs sections that no vector file contains")
        return 0
    print("RESULT: NOT-CONFIRMED sections exist")
    return 1


if __name__ == "__main__":
    sys.exit(main())
