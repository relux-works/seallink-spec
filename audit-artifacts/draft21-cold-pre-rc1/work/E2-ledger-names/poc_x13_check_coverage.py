#!/usr/bin/env python3
"""PoC E2-F6: two SPEC-04 §6.1 0x13 inertness checks re-stated by D21-FIX-12 have no discriminating vector:
 (ii) lower delay bound max(144, nr.delay_blocks) when nr.delay_blocks > 144, and
 (iv) non-UTF-8 b2_reg target name.
For every confirmed 82-byte 0x13 frame in every vector case the script computes the delay class under the
spec rule and under a mutated rule (lower bound fixed at 144), and the UTF-8 validity of b2_reg's FIRSTUPDATE name.
"""
import json, os, sys
from collections import Counter
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cleanroom_ledger as C

MAXD = 35000  # Namecoin Binding Profile v1 voluntary_rebind_max_delay_blocks (SPEC-02 §2.1)


def main():
    with open("vectors/security-conformance.json", "rb") as f:
        doc = json.loads(f.read())
    rows = []
    for c in doc["cases"]:
        inp = c.get("inputs") or {}
        ch = inp.get("chain") if isinstance(inp.get("chain"), dict) else {}
        txs = ch.get("txs") or {}
        nr = (((inp.get("origin_bundle") or {}).get("origin") or {}).get("payload") or {}).get("name_recovery") or {}
        seen = set()
        for txid, tx in txs.items():
            for o in (tx.get("outputs") or {}).values():
                s = o.get("script_pubkey_hex", "")
                if not s.startswith("6a05534c4e4b13"):
                    continue
                try:
                    d = C.decode_slnk(bytes.fromhex(s))
                except C.Refuse:
                    continue
                if (txid, d["delay_blocks"]) in seen:
                    continue
                seen.add((txid, d["delay_blocks"]))
                mode, nrd = nr.get("mode"), nr.get("delay_blocks")
                lo_spec = max(144, nrd) if mode == "dual_party_delayed" and isinstance(nrd, int) else 144
                ok_spec = lo_spec <= d["delay_blocks"] <= MAXD
                ok_mut = 144 <= d["delay_blocks"] <= MAXD
                b2 = txs.get(d["b2_reg_txid"]); utf8 = None
                if b2:
                    out = (b2.get("outputs") or {}).get(str(d["b2_reg_vout"]))
                    p = C.parse_cnamescript(bytes.fromhex(out["script_pubkey_hex"])) if out else None
                    if p and p["op"] == "NAME_FIRSTUPDATE":
                        try:
                            p["args"][0].decode("utf-8"); utf8 = True
                        except UnicodeDecodeError:
                            utf8 = False
                rows.append((c["id"], mode, nrd, d["delay_blocks"], ok_spec, ok_mut, utf8))
    print("0x13 frames found:", len(rows), "in", len({r[0] for r in rows}), "cases")
    print("(mode, nr.delay_blocks) distribution:", sorted(Counter((r[1], r[2]) for r in rows).items(), key=str))
    disc = [r for r in rows if r[4] != r[5]]
    print("frames whose inertness differs between spec bound max(144,nr.delay) and mutated bound 144:", disc)
    in_gap = [r for r in rows if r[1] == "dual_party_delayed" and isinstance(r[2], int) and r[2] > 144 and 144 <= r[3] < r[2]]
    print("frames with 144 <= delay < nr.delay_blocks (should be inert):", in_gap)
    print("b2_reg target-name UTF-8 status:", Counter(r[6] for r in rows))
    spec = open("spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().splitlines()
    print("SPEC-04:243 (ii) delay rule present:", "`delay_blocks < min_d` (`max(144, nr.delay_blocks)` under `dual_party_delayed`" in spec[242])
    print("SPEC-04:245 (iv) UTF-8 rule present:", "*(iv) Valid UTF-8 target name check:*" in spec[244])
    if not disc and not in_gap and not any(r[6] is False for r in rows):
        print("RESULT: CONFIRMED no vector discriminates the max(144, nr.delay_blocks) lower bound (only nr.delay in %s) and no vector has a non-UTF-8 b2_reg name"
              % sorted({r[2] for r in rows if r[1] == "dual_party_delayed"}, key=str))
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
