#!/usr/bin/env python3
"""PoC (custody / guardian fast halt): normative SPEC-04 §3.4(4) says an UNCONFIRMED mempool halt of an
active slot "permanently terminates that guardian's authority" and that "unconfirmed mempool halts record
permanent outpoint closure"; the slot table (§3.4) has no `halt_pending` state.  The reference verifier
(D18-B07) and vector d18-b07-guardian-shallow-active-to-vacant-halt-pending instead define an undocumented,
NON-closing `halt_pending` state: a stateful journaled verifier records NO closure, and if the halt tx
leaves the mempool the halted guardian is `active` again.  Conversely, if an implementation records the
closure the prose mandates, the reference walk's closure-first ordering turns the later clean confirmed
active->vacant transition into `contested_burned`, so the prose's own promise ("a stateful journaled
verifier cleanly accepts subsequent re-appointment") cannot hold.  Independent implementations therefore
disagree on slot state (active / halt_pending / vacant / contested_burned) for the same chain history.
"""
import argparse
import copy
import json
import re
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

cases = {c["id"]: c for c in json.load(open(a.repo + "/vectors/security-conformance.json"))["cases"]}
BASE_ID = "d18-b07-guardian-shallow-active-to-vacant-halt-pending"
base = cases[BASE_ID]

spec04 = open(a.repo + "/spec/SPEC-04-origin-and-guardianship.md", encoding="utf-8").read().splitlines()
l127 = spec04[126]
m = re.search(r"First observation in mempool permanently terminates[^.]*\.", l127)
m2 = re.search(r"\(only non-`vacant` burns or unconfirmed mempool halts record permanent outpoint closure\)", l127)
print("SPEC-04:127 says:", m.group(0) if m else "<missing>")
print("SPEC-04:127 says:", m2.group(0) if m2 else "<missing>")
spec_hits = sum(open(f"{a.repo}/spec/{f}", encoding="utf-8").read().count("halt_pending") for f in
                ["SPEC-00-architecture.md", "SPEC-01-wire-and-crypto.md", "SPEC-02-ledger-and-names.md", "SPEC-03-identity-and-custody.md",
                 "SPEC-04-origin-and-guardianship.md", "SPEC-05-contracts-and-credentials.md", "SPEC-06-grants-and-delegation.md", "SPEC-07-services-and-portability.md"])
print("occurrences of 'halt_pending' in normative spec/*.md:", spec_hits, "| vector", BASE_ID, "expects slot 1 ==", base["inputs"]["expect_slot_states"])


def verifier(inp, min_depth):
    return sv.Tier1Verifier(pinned_network=inp["chain"]["network"], pinned_genesis=inp["chain"]["genesis"],
                            operator_min_depth=min_depth, trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])


def slot1(inp, j, min_depth):
    st, err = verifier(inp, min_depth).verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]), journal=j)
    return (err, None) if err else (None, st["slots"][1]["state"])


inp0 = copy.deepcopy(base["inputs"])
ch = inp0["chain"]
gp = inp0["origin_bundle"]["origin"]["payload"]["guardian_policy"]
vac = gp["slots"][0]["vacant_utxo"]
act_txid = ch["txs"][vac["txid"]]["outputs"][str(vac["vout"])]["spent_by_txid"]       # 0x12 tx -> active slot at vout 0
halt_txid = ch["txs"][act_txid]["outputs"]["0"]["spent_by_txid"]                      # lawful active -> vacant halt
print(f"slot 1: 0x12 activation {act_txid[:12]}.. ; lawful halt {halt_txid[:12]}.. confirmed at {ch['txs'][halt_txid]['confirmed_height']} (tip {ch['tip_height']})")
J = sv.FencedJournal("c7" * 32, chain_scope=(ch["network"], ch["genesis"]))

# Step 1: halt tx only in the mempool (first observation), stateful journaled verifier
s1 = copy.deepcopy(inp0)
for k in ("confirmed_height", "block_hash", "block_time"):
    s1["chain"]["txs"][halt_txid].pop(k, None)
e1, st1 = slot1(s1, J, 6)
print(f"[1] halt in mempool        -> slot1={st1} err={e1} journal closures={len(J.closures)}")

# Step 2: the halt tx is evicted / never mined; the active outpoint is unspent again (same journal)
s2 = copy.deepcopy(inp0)
s2["chain"]["txs"][act_txid]["outputs"]["0"].pop("spent_by_txid", None)
s2["chain"]["txs"].pop(halt_txid, None)
e2, st2 = slot1(s2, J, 6)
print(f"[2] halt evicted (same J)   -> slot1={st2} err={e2} journal closures={len(J.closures)}   <- prose: authority 'permanently terminated' at first mempool sight")

# Step 3: an implementation that records the prose-mandated closure at step 1, then sees the clean confirmed halt
J2 = sv.FencedJournal("c8" * 32, chain_scope=(ch["network"], ch["genesis"]))
_, jerr = sv._record_closure_checked(J2, {"origin_id": sl.object_id(inp0["origin_bundle"]["origin"]["payload"]), "outpoint": {"txid": act_txid, "vout": 0},
                                          "slot": 1, "subject_kind": "guardian_slot"}, "SEAL_SPENT",
                                     observed_at=ch["now"], observed_height=ch["tip_height"], spend_txid=halt_txid)
e3, st3 = slot1(copy.deepcopy(inp0), J2, 1)     # halt confirmed & deep enough (depth 3 >= 1): should be clean 'vacant'
e3b, st3b = slot1(copy.deepcopy(inp0), None, 1)  # same chain, stateless
print(f"[3] prose closure recorded, halt confirmed (min_depth=1) -> slot1={st3} err={e3}; stateless same chain -> slot1={st3b}")

ok = (spec_hits == 0 and m and m2 and st1 == "halt_pending" and len(J.closures) == 0 and st2 == "active"
      and st3 == "contested_burned" and st3b == "vacant")
if ok:
    print("RESULT: CONFIRMED SPEC-04 §3.4(4) mandates a permanent closure for unconfirmed mempool halts while the reference/vector use an undocumented non-closing halt_pending (guardian becomes active again after eviction); recording the prose closure instead turns the later clean active->vacant halt into contested_burned - implementations disagree on custody slot state")
else:
    print("RESULT: NOT CONFIRMED")
