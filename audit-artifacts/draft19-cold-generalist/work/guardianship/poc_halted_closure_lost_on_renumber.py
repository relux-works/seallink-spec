#!/usr/bin/env python3
"""PoC GUARD-07 — the durable `halted` state (D19-DEC-4) is keyed by `(origin_id, slot NUMBER, outpoint)`, so a `0x0f`
roster transition that renumbers the slot (`retain_active` under a different `slot`) silently drops the journaled
`SEAL_SPENT` closure: the "permanently halted" guardian is `active` again for the stateful verifier, while the very same
transition WITHOUT renumbering keeps him `halted`.

Claim
-----
SPEC-04 §3.4(4) promises that after a mempool/shallow halt was observed "the journal's durable `SEAL_SPENT` closure holds
the slot permanently in `halted` ..., ensuring an evicted halt NEVER resurrects the revoked guardian", the closure being
"on `active_outpoint`".  §3.5(2) explicitly allows "deterministic slot renumbering" of carried-forward outpoints.  The
normative journal schema (`ClosureSubject` / `guardian_slot`) requires `slot` and the reference keys the closure with
it, so the two features contradict each other:
  retain_active, same slot number  -> journal hit  -> `halted`   (even though the institutions just re-approved him)
  retain_active, other slot number -> journal miss -> `active`   (the evicted halt is forgotten)
Either outcome may be the intended one, but they cannot both be; a stateful verifier's answer to "is this guardian
live?" now depends on a cosmetic slot index.  (Blast radius is limited: cold verifiers see `active` in both cases.)

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:128-129  durable `SEAL_SPENT` closure "on `active_outpoint`" ... "NEVER resurrects"
- spec/SPEC-04-origin-and-guardianship.md:146      table row `halted`: recovery only by a confirmed clean spend "or `0x0f` roster transition"
- spec/SPEC-04-origin-and-guardianship.md:156      "allowing deterministic slot renumbering when shrinking `revision_size`"
- schemas/invocation.schema.json  `$defs/ClosureSubject` (`subject_kind = "guardian_slot"` requires `origin_id`, `slot`, `outpoint`)
- tools/seallink_verifier.py:367-368   `guardian_slot:{origin_id}:{slot}:{outpoint}` closure key
- tools/seallink_verifier.py:6995      `slot_subj = {... "slot": slot_num ...}`;  7055-7062 journal lookup -> `halted`

Scenario
--------
Published multi-step case `d19-dec4-guardian-durable-halted-eviction-and-confirmed-vacant`
(vectors/security-conformance.json): step 1 = shallow halt of slot 1 (journal +1 closure, `halted`), step 2 = the halt
is evicted (`halted` stays).  ADDED: one confirmed, effective `0x0f` roster revision 2 signed by the fixture issuer,
in two variants that carry the SAME active outpoint forward: (a) as slot 1, (b) as slot 2 (slot 1 <- old vacant slot 2).
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys


def _repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("repo root not found")
        cur = nxt


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import build_refusal_matrix as rm  # noqa: E402  (deterministic fixture keys only)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASE_ID = "d19-dec4-guardian-durable-halted-eviction-and-confirmed-vacant"
suite = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))
case = next(c for c in suite["cases"] if c["id"] == CASE_ID)
inp = case["inputs"]
step_shallow, step_evicted = inp["steps"][0], inp["steps"][1]
bundle = step_shallow["origin_bundle"]
op = bundle["origin"]["payload"]
gp = op["guardian_policy"]
origin_id = sl.object_id(op)
reg_cred = rm._kp("o-reg-cred")
assert reg_cred["xonly"] == op["issuer"]["role_policy"]["pks"][0], "fixture key drift"

verifier = sv.Tier1Verifier(operator_min_depth=inp["operator_min_depth"], trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
journal = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(verifier.pinned_network, verifier.pinned_genesis))

g1_rec = bundle["guardian_records"][0]
g1_id = sl.object_id(g1_rec["payload"])
s1_vac, s2_vac = gp["slots"][0]["vacant_utxo"], gp["slots"][1]["vacant_utxo"]
x1_txid = step_evicted["chain"]["txs"][s1_vac["txid"]]["outputs"][str(s1_vac["vout"])]["spent_by_txid"]
X1 = {"txid": x1_txid, "vout": g1_rec["payload"]["active_vout"]}          # the guardian's active outpoint
vac_pol = gp["roster_seal"]["script_policy"]
H_ROSTER = 749100


def with_roster(chain: dict, slots: list[dict], tag: str) -> tuple[dict, dict]:
    """Return (chain + confirmed 0x0f revision 2, roster record)."""
    ch = copy.deepcopy(chain)
    rp = {
        "arbiter_pk": gp["arbiter_pk"], "challenger_pk": gp["challenger_pk"], "disposer_pk": gp["disposer_pk"],
        "effective_delay_blocks": gp["appointment_delay_blocks"], "genesis": op["genesis"], "issuer": op["issuer"],
        "network": op["network"], "next_roster_policy": vac_pol, "next_roster_vout": 0, "origin_id": origin_id,
        "prev_revision": 1, "prev_roster_outpoint": {"txid": gp["roster_seal"]["txid"], "vout": gp["roster_seal"]["vout"]},
        "quorums": gp["quorums"], "revision": 2, "revision_size": 2, "slots": slots, "type": "seallink-guardian-roster/1",
    }
    renv = sl.sign_envelope(rp, [reg_cred["sk"]])
    rtx = sl.sha256(f"guard-07:0x0f:{tag}".encode()).hex()
    by_h = {v: k for k, v in ch["blocks"].items()}
    bh = by_h.get(H_ROSTER) or sl.sha256(b"guard-07:block:749100").hex()
    ch["blocks"][bh] = H_ROSTER
    rs = gp["roster_seal"]
    ch["txs"][rs["txid"]]["outputs"][str(rs["vout"])]["spent_by_txid"] = rtx
    ch["txs"][rtx] = {
        "block_hash": bh, "block_time": 1795220000, "confirmed_height": H_ROSTER,
        "inputs": [rm.make_policy_input(rs["txid"], rs["vout"], vac_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": sl.compile_script_policy(vac_pol)[0].hex(), "value_sat": 1000},
            "1": {"script_pubkey_hex": sl.encode_opreturn(0x0F, sl.content_addr(renv)).hex(), "value_sat": 0},
        },
    }
    return ch, renv


def states(chain: dict, roster_records: list[dict] | None = None, j=journal) -> str:
    ob = copy.deepcopy(bundle)
    if roster_records is not None:
        ob["roster_records"] = roster_records
    st, err = verifier.verify_origin_and_status(ob, sv.ChainView(copy.deepcopy(chain)), journal=j)
    if err:
        return "REFUSE " + err
    return f"rev {st['roster']['revision']}: " + ", ".join(
        f"slot {n}={s['state']}" + (f"({s['guardian_name']})" if s.get("guardian_name") else "") for n, s in sorted(st["slots"].items())
    )


print(f"guardian active outpoint X1 = {X1['txid'][:16]}…:{X1['vout']}  (id/parent-a, slot 1 of revision 1)\n")
n0 = len(journal.closures)
r1 = states(step_shallow["chain"])
print(f"step 1  shallow clean halt of X1 observed          -> {r1}   [journal closures +{len(journal.closures) - n0}]")
r2 = states(step_evicted["chain"])
print(f"step 2  halt evicted (X1 unspent on chain again)   -> {r2}")
print("        closure key stored:", [k for k in journal.closures if k.startswith("guardian_slot")][0][:60] + "…")
cold2 = states(step_evicted["chain"], j=None)
print(f"        cold verifier (no journal), same chain      -> {cold2}   <- by-design stateful/cold split (never converges while X1 stays unspent)")

same_slots = [
    {"action": "retain_active", "active_outpoint": X1, "guardian_id": g1_id, "slot": 1},
    {"action": "retain_vacant", "slot": 2, "vacant_outpoint": {"txid": s2_vac["txid"], "vout": s2_vac["vout"]}},
]
renum_slots = [
    {"action": "retain_vacant", "slot": 1, "vacant_outpoint": {"txid": s2_vac["txid"], "vout": s2_vac["vout"]}},
    {"action": "retain_active", "active_outpoint": X1, "guardian_id": g1_id, "slot": 2},
]
ch_a, rec_a = with_roster(step_evicted["chain"], same_slots, "same")
ch_b, rec_b = with_roster(step_evicted["chain"], renum_slots, "renumbered")
r3a = states(ch_a, [rec_a])
r3b = states(ch_b, [rec_b])
cold_b = states(ch_b, [rec_b], j=None)
print(f"step 3a 0x0f rev 2 retain_active(X1) as slot 1     -> {r3a}")
print(f"step 3b 0x0f rev 2 retain_active(X1) as slot 2     -> {r3b}")
print(f"        (cold verifier without journal, variant b)  -> {cold_b}")

ok = (
    "slot 1=halted" in r1 and "slot 1=halted" in r2 and "slot 1=active(id/parent-a)" in cold2
    and "slot 1=halted" in r3a
    and "slot 2=active(id/parent-a)" in r3b
)
print()
if ok:
    print("CONFIRMED: a guardian durably 'halted' in the stateful journal stays halted when revision 2 retains his outpoint under "
          "the same slot number but becomes active again when the same outpoint is retained under a renumbered slot")
    sys.exit(0)
print("NOT REPRODUCED: slot states differ from the claim")
sys.exit(1)
