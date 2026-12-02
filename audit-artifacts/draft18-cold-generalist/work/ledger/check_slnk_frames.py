#!/usr/bin/env python3
"""Verification script (not a defect PoC): 4-way agreement of SLNK OP_RETURN framing for EVERY action byte.

Compares, byte-for-byte:
  prose  (SPEC-02 §5.2 classification: known v1.0 / reserved 0x06 / critical 0x15-0x1f / advisory 0x20-0x2f / unknown),
  registry/opreturn-actions.json (codes, allowed_locators, script_bytes, ranges),
  vectors/ledger-scripts-and-opreturn.json (opreturn_frames/criticality/ignored/negative),
  reference encoder/decoders (seallink_ref.encode_opreturn / decode_opreturn / decode_opreturn_with_criticality).
Prints MISMATCH lines; exit 0 when everything agrees.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402

reg = json.loads((ROOT / "registry" / "opreturn-actions.json").read_text())
vec = json.loads((ROOT / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
mism: list[str] = []

reg_actions = {int(a["code"], 16): a for a in reg["actions"]}
assert sorted(reg_actions) == list(range(0x01, 0x15)), sorted(reg_actions)
for code, a in reg_actions.items():
    want = {int(x, 16) for x in a["allowed_locators"]}
    got = set(sl.ACTION_ALLOWED_LOCATORS.get(code, frozenset()))
    if code == 0x06:
        if code in sl.ACTION_ALLOWED_LOCATORS or want:
            mism.append(f"0x06 reserved but allowed locators reg={want} code={got}")
    elif want != got:
        mism.append(f"0x{code:02x} allowed_locators registry={sorted(want)} code={sorted(got)}")
if reg["critical_forward_only_reserved_range"] != "0x15..0x1f" or reg["advisory_ignorable_range"] != "0x20..0x2f":
    mism.append("registry ranges differ from SPEC-02 §5.2")
if reg_actions[0x0b].get("script_bytes") != 50 or reg_actions[0x13].get("script_bytes") != 80:
    mism.append("registry script_bytes for 0x0b/0x13 differ from prose (50/80)")
for lt in reg["locator_types"]:
    exp = 42 if lt["code"] == "0x00" else 74
    if lt["standard_script_bytes"] != exp or lt["pointer_bytes"] != (0 if lt["code"] == "0x00" else 32):
        mism.append(f"locator {lt['code']} sizes {lt['standard_script_bytes']}/{lt['pointer_bytes']}")

C = bytes(range(32))
P = bytes(range(32, 64))


def frames(a: int) -> dict[str, bytes]:
    hdr = b"\x6a\x05SLNK" + bytes([a])
    return {
        "F42": hdr + bytes([34, 1]) + C + b"\x00",
        "F74": hdr + bytes([66, 1]) + C + b"\x01" + P,
        "F74bt": hdr + bytes([66, 1]) + C + b"\x02" + P,
        "F50": hdr + bytes([42, 1]) + C + (750000).to_bytes(8, "little") + b"\x00",
        "F80": hdr + bytes([72, 1]) + C + P + (0).to_bytes(2, "little") + (144).to_bytes(4, "little") + b"\x00",
        "F9": hdr + b"\x01\x00",
        "F83": hdr + b"\x4b" + b"\x00" * 75,
    }


def outcome(fn, s: bytes) -> str:
    try:
        d = fn(s)
    except ValueError:
        return "INVALID"
    if d.get("critical_scope") == "forward_only":
        return "CRITICAL"
    if d.get("advisory"):
        return "ADVISORY"
    return "OK"


for a in range(256):
    fr = frames(a)
    for k, s in fr.items():
        assert len(s) == {"F42": 42, "F74": 74, "F74bt": 74, "F50": 50, "F80": 80, "F9": 9, "F83": 83}[k]
        got_c = outcome(sl.decode_opreturn_with_criticality, s)
        # expected per SPEC-02 §5.2 + registry
        if a in reg_actions and reg_actions[a]["status"] == "decided":
            allowed = {int(x, 16) for x in reg_actions[a]["allowed_locators"]}
            if a == 0x0b:
                exp = "OK" if k == "F50" else "INVALID"
            elif a == 0x13:
                exp = "OK" if k == "F80" else "INVALID"
            else:
                exp = {"F42": "OK" if 0x00 in allowed else "INVALID", "F74": "OK" if 0x01 in allowed else "INVALID",
                       "F74bt": "OK" if 0x02 in allowed else "INVALID"}.get(k, "INVALID")
        elif 0x15 <= a <= 0x1f:
            exp = "CRITICAL"
        elif 0x20 <= a <= 0x2f:
            exp = "ADVISORY" if k in ("F42", "F74", "F74bt") else "INVALID"
        else:
            exp = "INVALID"
        if got_c != exp:
            mism.append(f"action 0x{a:02x} {k}: decode_with_criticality={got_c} expected(prose+registry)={exp}")
        # non-name-history decoder must agree on known actions and reject everything else
        got_p = outcome(sl.decode_opreturn, s)
        exp_p = exp if (a in reg_actions and reg_actions[a]["status"] == "decided") else "INVALID"
        if got_p != exp_p:
            mism.append(f"action 0x{a:02x} {k}: decode_opreturn={got_p} expected={exp_p}")

# vectors
for e in vec["opreturn_frames"]:
    s = bytes.fromhex(e["script_hex"])
    d = sl.decode_opreturn(s)
    dd = dict(e["decoded"])
    if len(s) != e["script_bytes"]:
        mism.append(f"vector {e['id']} script_bytes {e['script_bytes']} != {len(s)}")
    if {k: d.get(k) for k in dd} != dd:
        mism.append(f"vector {e['id']} decode mismatch {d} vs {dd}")
    act = int(e["action"], 16)
    kw = {}
    if act == 0x0b:
        kw["h_c"] = dd["h_c"]
    if act == 0x13:
        kw.update(b2_reg_txid_hex=dd["b2_reg_txid"], b2_reg_vout=dd["b2_reg_vout"], delay_blocks=dd["delay_blocks"])
    enc = sl.encode_opreturn(act, dd["commitment"], int(dd["loc_type"], 16), dd.get("pointer"), **kw)
    if enc.hex() != e["script_hex"]:
        mism.append(f"vector {e['id']} encoder mismatch")
for e in vec["opreturn_criticality"]:
    d = sl.decode_opreturn_with_criticality(bytes.fromhex(e["script_hex"]))
    if {k: d.get(k) for k in e["decoded"]} != e["decoded"]:
        mism.append(f"criticality vector {e['id']} mismatch {d}")
for e in vec["opreturn_negative"]:
    if outcome(sl.decode_opreturn_with_criticality, bytes.fromhex(e["script_hex"])) != "INVALID":
        mism.append(f"negative vector {e['id']} decodes")
for e in vec["opreturn_ignored"]:
    if sl.is_slnk_opreturn(bytes.fromhex(e["script_hex"])):
        mism.append(f"ignored vector {e['id']} treated as SLNK")

covered = {e["action"] for e in vec["opreturn_frames"]}
missing = [f"0x{a:02x}" for a in sorted(reg_actions) if reg_actions[a]["status"] == "decided" and f"0x{a:02x}" not in covered]
print("decided actions without an opreturn_frames golden vector:", missing)
crit = {k: v.get("critical_scope") for k, v in ((f"0x{c:02x}", a) for c, a in reg_actions.items()) if v.get("critical_scope")}
print("registry actions carrying a 'critical_scope' attribute:", crit)
print("mismatches:", len(mism))
for m in mism[:60]:
    print("  MISMATCH", m)
raise SystemExit(1 if mism else 0)
