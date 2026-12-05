#!/usr/bin/env python3
"""PoC E2-F7: security-conformance ChainView fixtures are internally inconsistent in a verdict-correlated way.
For each lineage update (txid, vout) in chain.names / chain.name_registrations we check whether txs[txid] exists and
materializes outputs[str(vout)] with the same script. RUNNERS.md §2.3 says txs[txid].outputs is "authoritative for ALL
monetary value and script_pubkey_hex extraction"; SPEC-02 §2.2 gives no precedence rule between the lineage record and
txs. ADMIT fixtures are fully materialized; REFUSE fixtures mostly are not, including txs that ARE present but lack the
name output the lineage claims (e.g. tx13 of a 0x13 rebind)."""
import json, os, sys
from collections import Counter


def main():
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    tab = Counter(); ex = {}
    for c in doc["cases"]:
        ch = (c.get("inputs") or {}).get("chain")
        if not isinstance(ch, dict):
            continue
        txs = ch.get("txs") or {}
        st = Counter()
        lins = list((ch.get("names") or {}).values()) + [l for ls in (ch.get("name_registrations") or {}).values() for l in (ls or [])]
        for l in lins:
            for u in l.get("updates") or []:
                tx = txs.get(u.get("txid"))
                if tx is None:
                    st["tx_absent"] += 1
                else:
                    o = (tx.get("outputs") or {}).get(str(u.get("vout")))
                    st["output_missing" if o is None else ("script_mismatch" if o.get("script_pubkey_hex") != u.get("output_script_hex") else "ok")] += 1
        if not st:
            continue
        verdict = "ADMIT*" if (c.get("expected_verdict") or "").startswith("ADMIT") else c.get("expected_verdict")
        cls = "materialized" if set(st) == {"ok"} else ("present_tx_lacks_lineage_output" if st["output_missing"] or st["script_mismatch"] else "lineage_txs_omitted")
        tab[(verdict, cls)] += 1
        if cls == "present_tx_lacks_lineage_output":
            ex.setdefault((verdict, c.get("runner")), []).append(c["id"])
    for k, v in sorted(tab.items(), key=str):
        print("%6d %s" % (v, k))
    print("cases where a PRESENT tx lacks the output its lineage entry references (by expected verdict, runner):")
    for k, v in sorted(ex.items(), key=str):
        print("  %-30s %3d e.g. %s" % (k, len(v), v[:3]))
    r = open("vectors/RUNNERS.md", encoding="utf-8").read()
    auth = "is authoritative for ALL monetary value (`value_sat == 0` for `SLNK` outputs) and `script_pubkey_hex` extraction" in r
    print("RUNNERS §2.3 'outputs authoritative' clause present:", auth)
    admit_bad = sum(v for (vd, cls), v in tab.items() if vd == "ADMIT*" and cls != "materialized")
    refuse_bad = sum(v for (vd, cls), v in tab.items() if vd == "REFUSE" and cls != "materialized")
    refuse_lacks = sum(v for (vd, cls), v in tab.items() if vd == "REFUSE" and cls == "present_tx_lacks_lineage_output")
    if auth and refuse_lacks > 0 and refuse_bad > 10 * max(1, admit_bad):
        print("RESULT: CONFIRMED %d REFUSE fixtures are non-materialized (%d with a present tx lacking the lineage output) vs %d ADMIT fixtures; precedence between lineage and txs is unspecified" % (refuse_bad, refuse_lacks, admit_bad))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
