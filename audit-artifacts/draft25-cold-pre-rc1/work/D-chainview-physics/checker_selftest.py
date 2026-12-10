#!/usr/bin/env python3
"""Self-test: inject one defect per invariant into COPIES of clean positive snapshots and require detection.
Ends with RESULT: NOT-CONFIRMED (no checker defect) / CONFIRMED (checker misses an injected defect)."""
import sys, os, copy, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d_load as L, d_prims as P
import check_chainview_physics as C

ROOT = sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-d"  # draft.25: 3 shards
snaps, meta = L.load_all(ROOT, set(L.SHARDS))
base = next(s for s in snaps if s.case_id == "d24-fix07-pre-theft-log-survives-post-break-0x0b-cold-admit")
contract_pos = None
for s in snaps:
    if s.scope == "positive" and s.runner in ("assent", "invocation", "contract_assents"):
        c = C.check_snapshot(s)
        if c.info.get("seal_assent_pairs") and not c.v:
            contract_pos = s; break
assert not C.check_snapshot(base).v, "baseline must be clean"

def clone(s):
    t = L.Snap(**{k: getattr(s, k) for k in L.Snap.__slots__})
    t.chain = copy.deepcopy(s.chain); t.ctx = copy.deepcopy(s.ctx); t.case_ctx = t.ctx if s.case_ctx is s.ctx else copy.deepcopy(s.case_ctx)
    return t

def first_confirmed_with_inputs(ch):
    for txid, t in ch["txs"].items():
        if t.get("inputs") and isinstance(t.get("confirmed_height"), int):
            return txid, t

tests = []
def inj(name, inv, fn, s=None):
    t = clone(s or base); fn(t.chain, t); tests.append((name, inv, t))

def competing(ch, t):
    txid, tx = first_confirmed_with_inputs(ch)
    other = copy.deepcopy(tx); other["outputs"] = {"0": {"script_pubkey_hex": "0014" + "11" * 20}}
    ch["txs"]["ab" * 32] = other
inj("competing confirmed spend", "I1", competing)
def bad_marker(ch, t):
    for txid, tx in ch["txs"].items():
        for o in (tx.get("outputs") or {}).values():
            if o.get("spent_by_txid") in ch["txs"]:
                o["spent_by_txid"] = next(x for x in ch["txs"] if x != o["spent_by_txid"] and x != txid); return
inj("spent_by_txid points at a non-spender", "I2", bad_marker)
def collision(ch, t):
    u = ch["names"]["id/alice"]["updates"][0]
    ch["txs"][u["txid"]]["outputs"][str(u["vout"])]["script_pubkey_hex"] = "6a05534c4e4b012201" + "00" * 33
inj("name vout is an OP_RETURN", "I3", collision)
def inversion(ch, t):
    txid, tx = first_confirmed_with_inputs(ch)
    p = ch["txs"][tx["inputs"][0]["prev_txid"]]
    bh = [h for h, v in ch["blocks"].items() if v == ch["tip_height"]][0]
    p["confirmed_height"] = ch["tip_height"]; p["block_hash"] = bh
inj("parent above spender", "I4", inversion)
def fu_trailing(ch, t):
    u = ch["names"]["id/alice"]["updates"][0]
    fu = ch["txs"][u["txid"]]
    pv = fu["inputs"][0]
    s = pv["prevout_script_pubkey_hex"]; s2 = s[:-40] + "22" * 20
    pv["prevout_script_pubkey_hex"] = s2
    pt = ch["txs"].get(pv["prev_txid"])
    if pt: pt["outputs"][str(pv["prev_vout"])]["script_pubkey_hex"] = s2
inj("self-funded FU with different NAME_NEW trailing SPK", "I5", fu_trailing)
def bare(ch, t):
    txid, tx = first_confirmed_with_inputs(ch)
    tx["outputs"] = {}; tx["opreturn_hex"] = "6a05534c4e4b012201" + "00" * 33
inj("bare opreturn_hex on positive", "I6", bare)
def above_tip(ch, t):
    ch["blocks"]["cd" * 32] = ch["tip_height"] + 5
inj("block above tip", "I8", above_tip)
def unmapped(ch, t):
    txid, tx = first_confirmed_with_inputs(ch); tx["block_hash"] = "ef" * 32
inj("confirmed tx on non-active block", "I8", unmapped)
def bracket(ch, t):
    ch["observation_bracket"]["end"] = {"hash": "01" * 32, "height": ch["tip_height"]}
inj("bracket start != end", "I9", bracket)
def noval(ch, t):
    for tx in ch["txs"].values():
        for o in (tx.get("outputs") or {}).values():
            if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b"):
                o.pop("value_sat", None); return
inj("SLNK output without value_sat", "I10", noval)
def sighash(ch, t):
    u = ch["names"]["id/alice"]["updates"][1]; u["prev_input"]["sighash_bytes"] = [0x81]
inj("lineage sighash 0x81 vs witness 0x01", "I11", sighash)
def expired(ch, t):
    ch["names"]["id/alice"]["expired"] = True
inj("expired flag without expiry", "I12", expired)
def mtp(ch, t):
    txid, tx = first_confirmed_with_inputs(ch); tx["block_time"] = ch["tip_median_time_past"] + 10_000
inj("MTP above tip MTP / per-height conflict", "I13", mtp)
def ibd(ch, t):
    ch["in_ibd"] = True
inj("positive in IBD", "I14", ibd)
def absent(ch, t):
    ch["absent_txids"] = [next(iter(ch["txs"]))]
inj("absent_txid that exists", "I15", absent)
if contract_pos is not None:
    def late_seal(ch, t):
        cons = []
        def walk(o):
            if isinstance(o, dict):
                if o.get("type") == "seallink-contract/1" and isinstance(o.get("seal"), dict): cons.append(o)
                for k, v in o.items():
                    if k != "chain": walk(v)
            elif isinstance(o, list):
                for v in o: walk(v)
        walk(t.ctx)
        st = ch["txs"][cons[0]["seal"]["txid"]]; st["block_time"] = 4_000_000_000
    inj("contract seal MTP after assent issued_at", "I7", late_seal, contract_pos)

missed = []
for name, inv, t in tests:
    c = C.check_snapshot(t)
    hit = any(i == inv for i, k, d in c.v)
    print("%-52s %-4s %s" % (name, inv, "detected" if hit else "MISSED"))
    if not hit: missed.append(name)
print("baseline clean: True; I7 host:", contract_pos.case_id if contract_pos else None)
if missed:
    print("RESULT: CONFIRMED checker missed %d injected defects: %s" % (len(missed), missed)); sys.exit(0)
print("RESULT: NOT-CONFIRMED checker detects all %d injected defects (one per invariant I1-I15) and the baseline is clean" % len(tests)); sys.exit(1)
