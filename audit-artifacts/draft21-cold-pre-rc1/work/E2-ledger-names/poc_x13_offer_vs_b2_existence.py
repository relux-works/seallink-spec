#!/usr/bin/env python3
"""PoC E2-F2: D21-FIX-12 evaluation order vs vector d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete.

SPEC-04 §6.1 (spec/SPEC-04-origin-and-guardianship.md:241,244,246) requires the T_offer consent check (iii)
"created by a confirmed ... OP_NAME_UPDATE ... on b2_reg" to run strictly BEFORE the b2_reg existence check (v).
In both vectors below, tx13 spends a consent output whose T_offer belongs to a DIFFERENT registration than the
frame's b2_reg, so (iii) makes the 0x13 inert in both, and the b2_reg absence evidence (the only difference
between the two fixtures w.r.t. the 0x13) can never be consulted. The vectors nevertheless expect different verdicts.
"""
import json, os, sys
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C

PAIR = ["d17-dec2-0x13-unregistered-b2-reg-inert-b1-survives", "d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete"]
REF_NDJSON = os.environ.get("REF_NDJSON", "/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson")


def registration_of(txid, txs, depth=0):
    """Follow the name-input chain back to the OP_NAME_FIRSTUPDATE output (lineage root) using txs only."""
    tx = txs.get(txid)
    if tx is None or depth > 64:
        return None
    for vout, o in (tx.get("outputs") or {}).items():
        p = C.parse_cnamescript(bytes.fromhex(o.get("script_pubkey_hex", "")))
        if p and p["op"] == "NAME_FIRSTUPDATE":
            return (txid, int(vout))
    for i in tx.get("inputs") or []:
        ptx = txs.get(i.get("prev_txid"))
        if ptx is None:
            continue
        o = (ptx.get("outputs") or {}).get(str(i.get("prev_vout")))
        if o and C.parse_cnamescript(bytes.fromhex(o.get("script_pubkey_hex", ""))):
            return registration_of(i["prev_txid"], txs, depth + 1)
    return None


def analyse(c):
    ch = c["inputs"]["chain"]; txs = ch["txs"]
    frame = tx13 = None
    for txid, tx in txs.items():
        for o in (tx.get("outputs") or {}).values():
            s = o.get("script_pubkey_hex", "")
            if s.startswith("6a05534c4e4b13"):
                frame, tx13 = C.decode_slnk(bytes.fromhex(s)), txid
    b2 = (frame["b2_reg_txid"], frame["b2_reg_vout"])
    offers = []
    for i in txs[tx13].get("inputs") or []:
        ptx = txs.get(i["prev_txid"])
        if ptx is None or ptx.get("version") != 0x7100:
            continue
        o = (ptx.get("outputs") or {}).get(str(i["prev_vout"]))
        if o is None or C.parse_cnamescript(bytes.fromhex(o["script_pubkey_hex"])):
            continue  # not a non-name consent output (e.g. B_1's own name input)
        offers.append({"t_offer": i["prev_txid"], "consent_vout": i["prev_vout"],
                       "t_offer_height": ptx.get("confirmed_height"),
                       "t_offer_registration": registration_of(i["prev_txid"], txs)})
    return {"tx13": tx13, "h13": txs[tx13].get("confirmed_height"), "b2_reg": b2, "delay": frame["delay_blocks"],
            "b2_reg_in_txs": b2[0] in txs, "b2_reg_in_absent_txids": b2[0] in (ch.get("absent_txids") or []),
            "txindex": ch.get("txindex"), "consent_inputs": offers}


def main():
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    cases = {c["id"]: c for c in doc["cases"] if c["id"] in PAIR}
    spec = open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().splitlines()
    print("SPEC-04:241 has ordering rule:", "**`T_offer` consent input check**" in spec[240] and "**strictly BEFORE** any `b2_reg` truncation" in spec[240])
    print("SPEC-04:244 (iii) requires T_offer 'on `b2_reg`':", "on `b2_reg` confirmed strictly at **`h_offer < h_13`**" in spec[243])
    print("SPEC-04:246 (v) runs strictly AFTER (i)-(iv):", "runs strictly AFTER `(i)–(iv)` pass" in spec[245])
    ref = {}
    if os.path.exists(REF_NDJSON):
        for line in open(REF_NDJSON, encoding="utf-8"):
            for cid in PAIR:
                if '"id":"%s"' % cid in line:
                    ref[cid] = line.strip()
    inert_by_iii = {}
    for cid in PAIR:
        c = cases[cid]; a = analyse(c)
        print("\n%s\n  expected: %s/%s  inputs.expect_rebind_outcome=%s" % (cid, c["expected_verdict"], c["expected_refusal"], c["inputs"].get("expect_rebind_outcome")))
        for k, v in a.items():
            print("  %-22s %s" % (k, v))
        qualifying = [o for o in a["consent_inputs"] if o["t_offer_registration"] == a["b2_reg"] and o["t_offer_height"] < a["h13"]]
        inert_by_iii[cid] = len(qualifying) != 1
        print("  qualifying T_offer inputs on b2_reg: %d -> (iii) inert: %s" % (len(qualifying), inert_by_iii[cid]))
        if cid in ref:
            print("  canonical NDJSON:", ref[cid])
    v = {cid: (cases[cid]["expected_verdict"], cases[cid]["expected_refusal"]) for cid in PAIR}
    if all(inert_by_iii.values()) and v[PAIR[0]] != v[PAIR[1]]:
        print("\nRESULT: CONFIRMED both fixtures are inert at check (iii) under the D21-FIX-12 order (T_offer not on b2_reg), "
              "yet vectors expect %s vs %s; d19-dec2c's ORIGIN_STATUS_INCOMPLETE is reachable only if (v) b2_reg existence precedes (iii)" % (v[PAIR[0]], v[PAIR[1]]))
        return 0
    print("\nRESULT: NOT-CONFIRMED inert_by_iii=%s verdicts=%s" % (inert_by_iii, v))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # deterministic error path required by the evidence standard
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)
