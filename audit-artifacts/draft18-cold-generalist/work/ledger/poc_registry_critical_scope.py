#!/usr/bin/env python3
"""PoC L-06: registry/opreturn-actions.json marks 0x13 AND 0x14 `"critical_scope": "forward_only"` — an attribute the
prose never defines; prose + reference treat 0x14 in name history as non-critical, so an implementation that drives
criticality from the SSOT registry refuses where the reference admits.  Also: golden-vector coverage claims.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

reg = json.loads((ROOT / "registry" / "opreturn-actions.json").read_text())
crit = {a["code"]: a["critical_scope"] for a in reg["actions"] if "critical_scope" in a}
print("registry actions with critical_scope:", crit, "| registry critical range:", reg["critical_forward_only_reserved_range"])
prose = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "spec").glob("SPEC-*.md")))
print("occurrences of 'critical_scope' in spec/*.md:", prose.count("critical_scope"))


def with_frame(frame_hex: str) -> dict:
    d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    c = copy.deepcopy(next(x for x in d["cases"] if x["id"] == "d7-b01-control-owner-mailbox-admit"))
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    fu, upd = lin["updates"]
    pol = fu["owner_policy"]
    tx, bh = sl.sha256(b"crit-umid").hex(), sl.sha256(b"crit-umid-b").hex()
    ch["blocks"][bh] = 748500
    umid = {"op": "NAME_UPDATE", "txid": tx, "vout": 0, "confirmed_height": 748500, "block_hash": bh,
            "block_time": fu["block_time"], "output_script_hex": upd["output_script_hex"], "owner_policy": pol,
            "prev_input": {"sighash_bytes": [1], "txid": fu["txid"], "vout": 0, "witness_policy": pol},
            "opreturns": [{"script_pubkey_hex": frame_hex, "value_sat": 0, "vout": 1}]}
    upd["prev_input"] = {"sighash_bytes": [1], "txid": tx, "vout": 0, "witness_policy": pol}
    lin["updates"] = [fu, umid, upd]
    return c


comm = sl.sha256(b"cp").hex()
f14 = sl.encode_opreturn(0x14, comm).hex()
f15 = f14.replace("6a05534c4e4b14", "6a05534c4e4b15", 1)
r14 = bss.execute_security_case(with_frame(f14))
r15 = bss.execute_security_case(with_frame(f15))
print("owner-authored self-update carrying well-formed 0x14 (registry: critical_scope=forward_only) ->", r14)
print("owner-authored self-update carrying well-formed 0x15 (critical forward-only range)          ->", r15)

vec = json.loads((ROOT / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
covered = {e["action"] for e in vec["opreturn_frames"]}
decided = [a["code"] for a in reg["actions"] if a["status"] == "decided"]
missing = [a for a in decided if a not in covered]
print("vectors description claims:", vec["description"][vec["description"].find("SLNK"):][:60], "...")
print("decided actions without a golden opreturn_frames vector:", missing)
runners = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
ln = next(x for x in runners.splitlines() if x.startswith("- `namecoin_consensus_retargets`"))
print("RUNNERS.md:", ln.strip()[:160])
print("ledger vectors namecoin_consensus_retargets keys:", sorted(vec["namecoin_consensus_retargets"]))

if (crit.get("0x14") == "forward_only" and prose.count("critical_scope") == 0 and r14 == ("ADMIT", None)
        and r15 == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and missing):
    print("CONFIRMED: registry flags 0x14 critical_scope=forward_only (undefined in prose) yet the reference ignores a 0x14 "
          "frame in name history; golden frame vectors missing for", missing)
    raise SystemExit(0)
print("NOT REPRODUCED")
raise SystemExit(1)
