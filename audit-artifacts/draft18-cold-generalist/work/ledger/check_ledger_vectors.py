#!/usr/bin/env python3
"""Verification script (not a defect PoC): re-derive every non-OP_RETURN section of
vectors/ledger-scripts-and-opreturn.json with the reference primitives and check SPEC-02 arithmetic claims.
Exit 0 iff everything agrees."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402

v = json.loads((ROOT / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
bad: list[str] = []

for e in v["script_policies"]:
    spk, ws = sl.compile_script_policy(e["policy"])
    if spk.hex() != e["script_pubkey_hex"] or len(spk) != e["script_pubkey_bytes"] or (ws or b"").hex() != e["witness_script_hex"]:
        bad.append(f"script_policies {e['id']}")
    if ws is not None and e["policy"].get("kind") == "branch" and e["policy"]["template"] in ("either_of_2", "both_of_2", "arbiter_or_both"):
        if sl.parse_p2wsh_owner_policy(ws) is None and not (isinstance(e["policy"]["keys"].get("a"), str) and isinstance(e["policy"]["keys"].get("b"), str)):
            bad.append(f"owner-policy round trip {e['id']}")
for e in v["bip68_csv_golden"]:
    spk, ws = sl.compile_script_policy(e["policy"])
    if sl.encode_script_int(e["delay_blocks"]).hex() != e["script_int_hex"] or spk.hex() != e["script_pubkey_hex"] or ws.hex() != e["witness_script_hex"]:
        bad.append(f"bip68 {e['id']}")
print("bip68 delays:", [e["delay_blocks"] for e in v["bip68_csv_golden"]])

mb = v["merkle_batch_0x02"]
root, proofs = sl.build_merkle_tree(mb["unsorted_input_digests"])
if root != mb["merkle_root"] or sorted(set(mb["unsorted_input_digests"]), key=bytes.fromhex) != mb["sorted_digests"]:
    bad.append("merkle root/sort")
for p in mb["proofs"]:
    if not sl.verify_merkle_proof(p) or proofs[p["leaf_digest"]] != p:
        bad.append(f"merkle proof {p['leaf_digest'][:8]}")
if sl.verify_merkle_proof(mb["negative_tampered_proof"]):
    bad.append("merkle negative verifies")
if sl.encode_opreturn(0x02, root).hex() != mb["opreturn_hex"]:
    bad.append("merkle opreturn")
# SPEC-02 §5.3: N <= 65536 and proof len <= 16 must be compatible under odd-node promotion
n, depth = 65536, 0
while n > 1:
    n = (n + 1) // 2
    depth += 1
if depth != 16:
    bad.append(f"max proof depth for N=65536 is {depth}")
# leaf/node domain separation: a 1-leaf root equals the tagged leaf, never an untagged digest
one_root, _ = sl.build_merkle_tree([mb["sorted_digests"][0]])
if one_root == mb["sorted_digests"][0]:
    bad.append("N==1 root not tagged")

for e in v["namecoin_prefix_scripts"]["positive"]:
    if sl.parse_name_output(bytes.fromhex(e["script_hex"])) != e["parsed"]:
        bad.append(f"prefix {e['id']}")
for e in v["namecoin_prefix_scripts"]["negative"]:
    try:
        sl.parse_name_output(bytes.fromhex(e["script_hex"]))
        bad.append(f"prefix negative parses {e['id']}")
    except ValueError as exc:
        if str(exc) != e["expected_refusal"]:
            bad.append(f"prefix negative code {e['id']} {exc}")
for e in v["namecoin_consensus_retargets"]["mainnet_archival"]:
    if (sl.namecoin_retarget_ancestor_height(e["height"], network="main") != e["ancestor_height"]
            or sl.compute_namecoin_next_bits(int(e["prev_bits_hex"], 16), e["epoch_start_time"], e["prev_block_time"], network="main")
            != int(e["expected_next_bits_hex"], 16)):
        bad.append(f"retarget {e['height']}")
ca = v["cpfp_anchor"]
if (ca["p2a_script_pubkey_hex"] != sl.P2A_SCRIPTPUBKEY.hex() or not sl.is_witness_program_script(sl.P2A_SCRIPTPUBKEY)
        or ca["p2a_dust_floor_base_units"] != 240 or ca["truc_version"] != 3):
    bad.append("cpfp anchor")
print("mismatches:", bad)
raise SystemExit(1 if bad else 0)
