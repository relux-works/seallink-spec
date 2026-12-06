#!/usr/bin/env python3
"""Slice D (draft.23, clean-room): validate pc_prims against the published goldens in
vectors/ledger-scripts-and-opreturn.json (script_policies compile; namecoin_prefix_scripts parse). Run from repo root."""
import json, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pc_prims as P
d = json.loads(pathlib.Path("vectors/ledger-scripts-and-opreturn.json").read_bytes())
ok = bad = 0
for g in d["script_policies"]:
    got = P.compile_policy(g["policy"])
    ws = P.witness_script(g["policy"])
    good = got is not None and got.hex() == g["script_pubkey_hex"] and ((ws or b"").hex() == g.get("witness_script_hex", ""))
    ok += good; bad += (not good)
    if not good:
        print("MISMATCH script_policies", g["id"], got.hex() if got else None, g["script_pubkey_hex"])
nps = d["namecoin_prefix_scripts"]
for g in nps["positive"]:
    p = P.parse_name_script(g["script_hex"])
    exp = g["parsed"]
    good = p is not None and p["op"] == exp["op"] and p["trailing"].hex() == exp["trailing_script_pubkey"]
    ok += good; bad += (not good)
    if not good:
        print("MISMATCH positive", g["id"], p)
for g in nps["consensus_raw_positive"]:
    p = P.parse_name_script(g["script_hex"])
    good = (p is not None and p["op"] == g["expected_op"] and p["trailing"].hex() == g["expected_trailing_spk_hex"]
            and p["pushes"][0].hex() == g["expected_name_hex"] and p["pushes"][-1].hex() == g["expected_value_hex"])
    ok += good; bad += (not good)
    if not good:
        print("MISMATCH consensus_raw_positive", g["id"], p)
for g in nps["negative"]:
    p = P.parse_name_script(g["script_hex"])
    print("negative", g["id"], "expected", g.get("expected_refusal"), "-> CNameScript parse:", None if p is None else (p["op"], p["sep"].hex(), p["trailing"].hex()[:20]))
print(f"goldens matched {ok}, mismatched {bad}")
sys.exit(0 if bad == 0 else 1)
