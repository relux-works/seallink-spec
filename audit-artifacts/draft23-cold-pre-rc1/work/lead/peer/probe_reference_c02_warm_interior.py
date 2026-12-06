#!/usr/bin/env python3
"""Lead reference probe (draft.23) for slice finding C-02: does the BLK-6 interior-ancestor freeze/closure survive on
the warm O(1) persisted-terminal-log-head handover path (SPEC-05:162/:186/:189), in the REFERENCE?

Base fixtures (signed, draft.22 6-epoch lineage L0..L5, head = L5 seq 1):
  d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse   (cold + TEA(L4) -> REFUSE CRED_ISSUER_CLOSED)
  d22-fix04-tea-interior-l1-closure-behind-tea-refuse   (cold + TEA(L4) + journal LOG_COMPROMISED closure on L1 -> REFUSE LOG_COMPROMISED)
Warm variant: drop the TEA, drop predecessor_chain, persist ONLY L4's verified terminal log-head in journal.log_heads
(built field-by-field exactly like tools/build_draft22_suite.py::_mk_ho6_lh does for the warm-ancestor vectors).
Usage (repo root): python probe_reference_c02_warm_interior.py .
"""
import copy, hashlib, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ref_probe_lib as rp
sys.path.insert(0, str(rp.ROOT / "tools"))
import seallink_ref as sl  # lead (non-clean-room) use only: content_addr / object_id helpers

GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
FREEZE = "d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse"
CLOSE = "d22-fix04-tea-interior-l1-closure-behind-tea-refuse"

def l4_head(case):
    inp = case["inputs"]
    tea = inp["trusted_epoch_anchor"]
    pc = inp.get("predecessor_chain") or []
    # locate L4 terminal checkpoint envelope: predecessor_chain entry whose checkpoint_txid == TEA.checkpoint_txid
    env = None
    for p in pc:
        if isinstance(p, dict) and p.get("checkpoint_txid") == tea["checkpoint_txid"]:
            env = p.get("checkpoint")
    tx = inp["chain"]["txs"][tea["checkpoint_txid"]]
    blk = tx.get("block_hash"); h = tx.get("confirmed_height")
    if env is None:
        raise SystemExit(f"L4 checkpoint envelope not found in predecessor_chain; keys={[sorted(p) for p in pc]}")
    head = {
        "block_hash": blk, "checkpoint_id": sl.content_addr(env), "checkpoint_object_id": sl.object_id(env["payload"]),
        "checkpoint_state_id": tea["checkpoint_state_id"], "checkpoint_txid": tea["checkpoint_txid"],
        "checkpoints_peaks": [], "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "confirmed_height": h,
        "cumulative_entries_count": 0, "denials_root": tea["denials_root"],
        "handover_next_outpoint": {"txid": tea["checkpoint_txid"], "vout": tea.get("handover_next_vout", 1)},
        "handover_next_policy": tea["handover_next_policy"], "issuer_name": tea["issuer_name"],
        "issuer_registration": tea["issuer_registration"], "log_id": tea["log_id"], "max_seq": tea["seq"],
        "role": "notary", "root_log_id": tea["root_log_id"], "terminal": True,
        "predecessor_log_id": tea["predecessor_log_id"],
    }
    return head, env

res = {}
for cid in (FREEZE, CLOSE):
    base = rp.cases()[cid]
    head, env = l4_head(base)
    pub = rp.run(base)
    def warm(c, with_defect=True):
        inp = c["inputs"]
        tea = inp.pop("trusted_epoch_anchor")
        inp["predecessor_chain"] = []
        j = inp.get("journal") or {"chain_scope": ["main", GEN], "journal_id": hashlib.sha256(b"lead-c02-" + cid.encode()).hexdigest()}
        j.setdefault("chain_scope", ["main", GEN])
        j["log_heads"] = {head["log_id"]: head}
        if not with_defect and "initial_entries" in j:
            j.pop("initial_entries")
        inp["journal"] = j
    r_warm = rp.variant(cid, lambda c: warm(c, True))
    r_ctrl = rp.variant(cid, lambda c: warm(c, False)) if cid == CLOSE else None
    res[cid] = (pub, r_warm, r_ctrl)
    print(f"{cid}: expected {base['expected_verdict']} {base.get('expected_refusal')} | cold+TEA (published) -> {pub} | "
          f"WARM (only L4 terminal head persisted, no TEA) -> {r_warm}" + (f" | WARM control without L1 closure -> {r_ctrl}" if r_ctrl else ""))
false_admit = [cid for cid, v in res.items() if v[1][0] == "ADMIT"]
print(f"persisted L4 head: log_id={head['log_id'][:8]} root={head['root_log_id'][:8]} pred={head['predecessor_log_id'][:8]} terminal=True")
if false_admit:
    print(f"RESULT: CONFIRMED reference ADMITs the frozen/closed L5 descendant on the warm path: {false_admit}")
    sys.exit(0)
print("RESULT: NOT-CONFIRMED reference still refuses on the warm path (text gap only, if any)")
sys.exit(1)
