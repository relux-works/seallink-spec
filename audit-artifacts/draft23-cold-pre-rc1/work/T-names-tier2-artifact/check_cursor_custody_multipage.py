#!/usr/bin/env python3
"""Verified-clean probe (task 2): can a presenter reset NameHistoryCursor.custody_broken across
pages by forging, omitting or re-chunking cursors?  Uses consensus-valid synthetic regtest pages
(t2synth) and the text-derived verifier (t2verify).  History:
  h1 FIRSTUPDATE(A) -> h2 self(A) -> h3 A->B transfer SIGHASH_SINGLE|ANYONECANPAY (custody break)
  -> h4 self(B) -> h5 self(B)
Each attack must be refused or must still report custody_broken=True.  Prints one line per probe
and RESULT: CONFIRMED (= all probes hold, i.e. no reset possible) / NOT-CONFIRMED."""
import os, sys, copy
W = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, W)
import t2verify as T, t2synth as S

steps = [{"kind": "self", "key_from": "A"}, {"kind": "transfer", "key_from": "A", "key_to": "B", "hashtype": 0x83},
         {"kind": "self", "key_from": "B"}, {"kind": "self", "key_from": "B"}]
ch, ups, meta = S.build_history(steps=steps)
NAME = "id/slice-t"; B = {"kind": "key", "pk": S.pub(S.priv("B")).hex()}
base = {"pinned_network": "regtest", "pinned_genesis": ch.genesis, "expected_owner_policy": B}

def run(page, ec=None, **kw):
    inp = dict(base, page=page, **kw)
    if ec is not None: inp["expected_cursor"] = ec
    return T.verify(inp, "artifact-notarization")

def p1_cursor(k):
    """Run page 1 = updates[:k] (has_more) letting the verifier compute the cursor, return it."""
    pg = S.page(ch, NAME, meta, ups[:k], has_more=True, hi=ups[k-1]["block_height"])
    pg["next_cursor"] = {"name": NAME, "registration": meta["registration"], "txid": "00" * 32, "vout": 0, "height": 0,
                         "owner_policy": B, "registration_height": 1, "entries_seen": 1, "writer_verified": False,
                         "tip_value_validated": False, "custody_broken": False}
    v, c, r = run(pg)
    nc = r.get("computed_next_cursor")
    return pg, nc

results = []
def probe(name, cond, detail):
    results.append(cond); print("%-62s %s  %s" % (name, "HOLDS" if cond else "FAILS", detail))

# P0: single page, full history -> ADMIT, custody_broken True; require_custody_chain -> NAME_WRITER_UNVERIFIED
v, c, r = run(S.page(ch, NAME, meta, ups))
probe("P0 single page reports custody_broken", v == "ADMIT" and r["state"]["custody_broken"] is True, (v, c, r["state"]["custody_broken"]))
v, c, r = run(S.page(ch, NAME, meta, ups), require_custody_chain=True)
probe("P0b single page + require_custody_chain", (v, c) == ("REFUSE", "NAME_WRITER_UNVERIFIED"), (v, c))
# P1: page 1 ends exactly ON the breaking transfer; presenter claims custody_broken=False
pg1, nc = p1_cursor(3)
forged = copy.deepcopy(nc); forged["custody_broken"] = False; pg1["next_cursor"] = forged
v, c, r = run(pg1)
probe("P1 page1 ending on break, next_cursor.custody_broken=false", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID"), (v, c, r.get("why")))
pg1["next_cursor"] = nc; v, c, r = run(pg1)
probe("P1b same page with honest cursor admits, cb=True", v == "ADMIT" and nc["custody_broken"] is True, (v, c, nc["custody_broken"]))
# P2: page 2 continuation carried from the verifier cursor -> terminal custody_broken True
def p2(ec, k=3, **kw):
    pg = S.page(ch, NAME, meta, ups[k:], cursor=ec, lo=ups[k-1]["block_height"])
    return run(pg, ec=ec, **kw)
v, c, r = p2(nc, require_custody_chain=True)
probe("P2 page2 with carried cursor + require_custody_chain", (v, c) == ("REFUSE", "NAME_WRITER_UNVERIFIED"), (v, c))
# P3: header-only continuation bridge between page1 and page2 must preserve custody_broken
hb = S.page(ch, NAME, meta, [], has_more=True, cursor=nc, lo=0, hi=ups[2]["block_height"])  # unseeded: >= min(h+1,11) headers
hb["next_cursor"] = dict(nc, custody_broken=False)
v, c, r = run(hb, ec=nc)
probe("P3 header-only bridge flipping custody_broken", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID") and "custody_broken" in str(r.get("why")), (v, c, r.get("why")))
hb["next_cursor"] = dict(nc)
v, c, r = run(hb, ec=nc)
probe("P3b honest header-only bridge preserves custody_broken", v == "ADMIT" and r["computed_next_cursor"]["custody_broken"] is True, (v, c))
# P4: presenter omits the cursor and serves page 2 as a 'fresh' page 1
pg = S.page(ch, NAME, meta, ups[3:], cursor=nc, lo=ups[2]["block_height"])
v, c, r = run(pg)
probe("P4 page2 served without expected_cursor (cursor_* present)", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID"), (v, c, r.get("why")))
pg = S.page(ch, NAME, meta, ups[3:], lo=ups[2]["block_height"])
v, c, r = run(pg)
probe("P4b page2 stripped of cursor_* as page 1 (no FIRSTUPDATE)", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID"), (v, c, r.get("why")))
# P5: re-chunk so that the break is the first update of page 2: page1 = [FU, self(A)] -> cb False; page2 sees break
pg1b, ncb = p1_cursor(2)
v, c, r = p2(ncb, k=2)
probe("P5 break as first update of page 2 -> cb True at terminal", v == "ADMIT" and r["state"]["custody_broken"] is True, (v, c, r["state"]["custody_broken"]))
# P6: expected_cursor schema: custody_broken omitted -> TICKET_PROOF_INVALID (D23-FIX-07a mandatory)
ec_missing = {k: v for k, v in nc.items() if k != "custody_broken"}
v, c, r = p2(ec_missing)
probe("P6 expected_cursor without custody_broken", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID"), (v, c, r.get("why")))
# P7: page-supplied cursor_owner_policy cannot override expected_cursor (B vs A)
ec_pol = copy.deepcopy(nc)
pg = S.page(ch, NAME, meta, ups[3:], cursor=nc, lo=ups[2]["block_height"]); pg["cursor_owner_policy"] = {"kind": "key", "pk": S.pub(S.priv("A")).hex()}
v, c, r = run(pg, ec=ec_pol)
probe("P7 cursor_owner_policy != expected_cursor.owner_policy", (v, c) == ("REFUSE", "TICKET_PROOF_INVALID"), (v, c, r.get("why")))
ok = all(results)
print("RESULT: %s %s" % ("CONFIRMED" if ok else "NOT-CONFIRMED",
      "no presenter-side forging/omission/re-chunking resets custody_broken (%d/%d probes hold)" % (sum(results), len(results))))
sys.exit(0 if ok else 1)
