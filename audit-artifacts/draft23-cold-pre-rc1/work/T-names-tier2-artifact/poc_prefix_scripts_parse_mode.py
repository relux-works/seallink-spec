#!/usr/bin/env python3
"""PoC T-07 (regression of draft.22 M-12 / D-06): `namecoin_prefix_scripts` rows need two different parse
modes that RUNNERS §5.2 never names.  Derives all 14 rows (a) with ONE consensus parser (SPEC-02 §3.2
grammar + :136-:138: alternative drop forms with minimal pushes and SegWit tails "remain valid", P2PKH/empty
tails are observed as unsupported_script, not refused) and (b) with a strict SealLink-AUTHORING mode for
positive[]/negative[] (SPEC-02:127 "SealLink-authored name outputs MUST use native SegWit v0 ..., minimal
pushes ..., and standard wallet drop forms", <hash20> exactly 20 B) + consensus mode for consensus_raw_positive[].
Compares both with the vector expectations and the canonical NDJSON.  CONFIRMED iff (a) mismatches >= 1 row,
(b) reproduces all rows, and identical script bytes carry opposite expectations."""
import json, gzip, os, sys
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2lib as L
d = json.load(open("vectors/ledger-scripts-and-opreturn.json"))["namecoin_prefix_scripts"]
can = {}
for line in gzip.open(os.path.join(W, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz"), "rt"):
    r = json.loads(line)
    if r["id"].startswith("namecoin_prefix_scripts."): can[r["id"]] = (r["verdict"], r["refusal_code"] or None)
def consensus(s):
    p = L.spec_cnamescript(s)
    return ("PASS", None) if p is not None else ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")
def strict(s):
    p = L.spec_cnamescript(s)
    if p is None or not p["minimal"] or not p["standard_drop"] or L.classify_spk(p["tail"]) == "unsupported": return ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")
    if p["op"] == "NAME_NEW" and len(p["args"][0]) != 20: return ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")
    return ("PASS", None)
rows = []
for sec in ("positive", "negative", "consensus_raw_positive"):
    for it in d[sec]:
        rid = "namecoin_prefix_scripts.%s#%s" % (sec, it["id"])
        exp = ("PASS", None) if sec != "negative" else ("REFUSE", it["expected_refusal"])
        s = bytes.fromhex(it["script_hex"])
        a = consensus(s); b = consensus(s) if sec == "consensus_raw_positive" else strict(s)
        rows.append((rid, exp, can.get(rid), a, b, it["script_hex"]))
ma = [r for r in rows if r[3] != r[1]]; mb = [r for r in rows if r[4] != r[1]]
for r in rows: print("%-70s exp=%-40s canon=%-40s single-consensus=%-40s two-mode=%s" % (r[0], r[1], r[2], r[3], r[4]))
by_bytes = {}
for r in rows: by_bytes.setdefault(r[5], set()).add(r[1])
dup_opposite = [h for h, v in by_bytes.items() if len(v) > 1]
print("rows=%d  single-consensus-parser mismatches=%d %s" % (len(rows), len(ma), [r[0].split('#')[1] for r in ma]))
print("two-mode mismatches=%d ; identical bytes with opposite expectations: %d" % (len(mb), len(dup_opposite)))
s = open("vectors/RUNNERS.md").read()
print("RUNNERS names a parse mode for positive[]/negative[]:", "SealLink-authored" in s.split("namecoin_prefix_scripts")[2][:600] if s.count("namecoin_prefix_scripts") > 2 else False)
conf = len(ma) >= 1 and len(mb) == 0 and dup_opposite
print("RESULT: %s %s" % ("CONFIRMED" if conf else "NOT-CONFIRMED", "%d/%d namecoin_prefix_scripts rows flip under the single consensus parser that SPEC-02:136-138 describes; only an unstated strict-authoring mode reproduces them (identical bytes PASS and REFUSE)" % (len(ma), len(rows)) if conf else ""))
sys.exit(0 if conf else 1)
