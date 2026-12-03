#!/usr/bin/env python3
"""Verified-clean helper for the custody slice (NOT a finding PoC; prints `OK:` lines, exit 0 when the clean
claims hold).

 1. 82-byte `0x13` frame: SPEC-02 §5.2 layout == registry/opreturn-actions.json == encode/decode in
    tools/seallink_ref.py == vectors/ledger-scripts-and-opreturn.json (offsets, `<II` little-endian vout/delay,
    direct push 0x4a, total 82 <= 83, loc_type fixed 0x00, 80-byte legacy / PUSHDATA1 / wrong version refused).
 2. Bundle-withholding sweep: for every published `origin_status` vector, drop each optional `origin_bundle`
    element (and each single list item) and compare `(verdict, capacity, active binding, recovery_burned)`.
    Clean claim: no ADMIT -> different ADMIT. REFUSE -> ADMIT flips are listed (they are: an invalid optional
    `card`, an injected recovery binding under mode none, malformed list types, and - cross-slice, guardian slot
    machine - slot-walk-exhausted fixtures where withholding one guardian record turns the slot into
    `contested_burned` instead of ORIGIN_STATUS_INCOMPLETE).
Runtime ~35 s. The 257-hop vector is skipped (257 list items).
"""
from __future__ import annotations

import argparse
import copy
import json
import struct
import sys
import time
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def check_wire() -> bool:
    cand, txid = "11" * 32, "aabbccdd" + "00" * 27 + "ee"
    s = sl.encode_opreturn(0x13, cand, b2_reg_txid_hex=txid, b2_reg_vout=0x01020304, delay_blocks=35000)
    pl = s[8:]
    ok = (
        len(s) == 82 and s[:7] == bytes.fromhex("6a05534c4e4b13") and s[7] == 0x4A and len(pl) == 74
        and pl[0] == 1 and pl[1:33].hex() == cand and pl[33:65].hex() == txid
        and pl[65:69] == struct.pack("<I", 0x01020304) and pl[69:73] == struct.pack("<I", 35000) and pl[73] == 0
    )
    dec = sl.decode_opreturn_with_criticality(s)
    ok = ok and dec["b2_reg_txid"] == txid and dec["b2_reg_vout"] == 0x01020304 and dec["delay_blocks"] == 35000 and dec["commitment"] == cand
    for raw in (s[:-1] + b"\x01", bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x13, 73]) + pl[:73], bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x13, 0x4C, 74]) + pl, s[:8] + b"\x02" + s[9:]):
        try:
            sl.decode_opreturn_with_criticality(raw)
            ok = False
        except ValueError:
            pass
    reg = json.load(open(REPO / "registry" / "opreturn-actions.json"))
    a13 = next(x for x in reg["actions"] if x["code"] == "0x13")
    ok = ok and a13["script_bytes"] == 82 and a13["allowed_locators"] == ["0x00"] and "b2_reg_vout_le32(4B) || delay_blocks_le32(4B)" in a13["custom_payload_format"]
    vec = json.load(open(REPO / "vectors" / "ledger-scripts-and-opreturn.json"))
    n13 = 0
    for f in vec.get("opreturn_frames", []):
        hx = f.get("script_hex", "")
        if hx.startswith("6a05534c4e4b13"):
            n13 += 1
            ok = ok and len(bytes.fromhex(hx)) == 82 and sl.decode_opreturn(bytes.fromhex(hx))["action"] == "0x13"
    spec02 = (REPO / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8").splitlines()
    ok = ok and "<b2_reg_vout_le32:4B> || <delay_blocks_le32:4B> || <loc_type:1B = 0x00>" in spec02[226] and n13 >= 2
    print("OK: 0x13 82-byte frame layout consistent across prose/registry/codec/vectors" if ok else "FAIL: 0x13 frame layout mismatch")
    return ok


def run(inp: dict[str, Any], bundle: Any) -> tuple[Any, ...]:
    v = sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"), operator_min_depth=inp.get("operator_min_depth", 1),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"), max_automaton_steps=inp.get("max_automaton_steps", 1024))
    j = sv.FencedJournal.from_dict(inp["journal"]) if "journal" in inp else None
    st, err = v.verify_origin_and_status(bundle, sv.ChainView(inp["chain"]), journal=j, at_height=inp.get("at_height"), at_time=inp.get("at_time"),
                                         historical_existence_only=inp.get("historical_existence_only", False))
    if err:
        return ("REFUSE", err)
    b = st.get("binding") or {}
    return ("ADMIT", st.get("capacity"), b.get("name"), sl.object_id(b)[:10] if b else None, bool(st.get("recovery_burned")))


def check_sweep() -> bool:
    cases = [c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"] if c["runner"] == "origin_status"]
    t0 = time.time()
    n_var = 0
    admit_to_other_admit: list[Any] = []
    refuse_to_admit: dict[str, set[str]] = {}
    for c in cases:
        inp = c["inputs"]
        ob = inp.get("origin_bundle")
        if not isinstance(ob, dict) or any(isinstance(ob.get(k), list) and len(ob[k]) > 20 for k in ("recovery_bindings", "voluntary_rebind_bindings")):
            continue
        base = run(inp, ob)
        variants: list[tuple[str, dict[str, Any]]] = []
        for k in ("recovery_bindings", "voluntary_rebind_bindings", "capacity_record", "end_record", "card", "guardian_records", "roster_records", "guardian_assents", "initial_guardian_disclosures"):
            if k in ob and ob[k] not in (None, [], {}):
                o2 = copy.deepcopy(ob)
                o2.pop(k)
                variants.append(("-" + k, o2))
                if isinstance(ob[k], list) and 1 < len(ob[k]) <= 6:
                    for i in range(len(ob[k])):
                        o3 = copy.deepcopy(ob)
                        del o3[k][i]
                        variants.append((f"-{k}[{i}]", o3))
        if "opened_majority_unix" in ob:
            o2 = copy.deepcopy(ob)
            o2.pop("opened_majority_unix")
            o2.pop("majority_salt_hex", None)
            variants.append(("-majority_opening", o2))
        for lbl, o in variants:
            n_var += 1
            r = run(inp, o)
            if r[0] == "ADMIT" and base[0] == "ADMIT" and r != base:
                admit_to_other_admit.append((c["id"], lbl, base, r))
            elif r[0] == "ADMIT" and base[0] == "REFUSE":
                refuse_to_admit.setdefault(c["id"], set()).add(lbl.split("[")[0])
    print(f"swept {len(cases)} origin_status vectors, {n_var} single-element withholdings in {time.time() - t0:.0f}s")
    print("REFUSE -> ADMIT flips (listed for the record):")
    for cid, lbls in sorted(refuse_to_admit.items()):
        print("   ", cid, sorted(lbls))
    ok = not admit_to_other_admit
    print("OK: no published vector yields a DIFFERENT definitive ADMIT state when a bundle element is withheld" if ok else f"FAIL: {admit_to_other_admit}")
    return ok


def main() -> int:
    ok = check_wire()
    ok = check_sweep() and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
