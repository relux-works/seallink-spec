"""S4-H20 -- h_formation (D28-FORK-1) depends on optional, presenter-chosen evidence: the same moderator
verdict on the same chain is ADMITted or refused depending on whether contract_anchor_txid is supplied, and a
party can engineer the split with public keys only.

ID(s):     S4-H20
Class:     II  (normative intent "Deterministic formation ... A caller-supplied height cannot replace formation
           evidence" vs the normative evidence-order rule; the reference implements the order faithfully)
Severity:  LOW (non-deterministic evidentiary status of detached verdicts / arbiter terminations across
           verifiers; the on-chain seal spend still decides termination; requires a party to rotate its own
           link roles and author the 0x07 anchor)

Claim.  SPEC-05:71-74 determine h_formation "in this order: 1. the validated contract_anchor_txid
confirmation height when supplied. 2. Otherwise the confirmed contract seal creation height ...".  Whether
evidence (1) is supplied is the presenter's choice (RUNNERS: contract_anchor_txid is optional for
verify_verdict / verify_termination), while the anchor itself may be authored by any party (SPEC-05:58).
Fixture `d26-fix13-fork2-hformation-post-rot-admit` (seal at 749000, party-authored 0x07 at 749500): this PoC
adds one owner-authored self-update of party id/alice at 749300 that publishes the moderator's PUBLIC key as
alice's link.notary (no moderator secret needed).  With the anchor supplied, neutrality is evaluated at
749500 and the moderator's verdict is refused WIRE_SIGNATURE; without it, neutrality is evaluated at the
seal height 749000 and the very same verdict is ADMITted.  The neutrality rule of SPEC-05:76 is applied
correctly in both runs -- the outcome flips only because the formation evidence is optional.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:71-76, :58, :92; vectors/RUNNERS.md (verdict /
               termination runner inputs: contract_anchor_txid optional).
Code anchors:  tools/seallink_verifier.py:18024-18037 (_resolve_contract_formation_height), :17988-18022
               (_contract_anchor).
Minimal fix:   Make formation evidence canonical: e.g. require the verifier to resolve the earliest valid
               0x07 for contract_id itself (or fix h_formation to the seal creation height / committed bound
               and evaluate any later anchor only as an additional neutrality slice that can never be omitted).
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S4-H20"
CASE = "d26-fix13-fork2-hformation-post-rot-admit"


def with_notary_link(case, height):
    """Insert an owner-authored id/alice self-update at `height` adding the moderator's public key as link.notary."""
    case = copy.deepcopy(case)
    inp = case["inputs"]
    chain, contract = inp["chain"], inp["contract"]
    mod_pk = contract["moderation"]["moderator_key"]
    hist = chain["names"]["id/alice"]["updates"]
    i = max(k for k, u in enumerate(hist) if u["confirmed_height"] < height)
    prev = hist[i]
    owner = prev["owner_policy"]
    value = json.loads(sl.parse_name_output(bytes.fromhex(prev["output_script_hex"]))["value"])
    value["link"] = {**value["link"], "notary": mod_pk}
    spk = sl.compile_script_policy(owner)[0]
    bh = sl.sha256(b"audit-s4h20-blk").hex()
    chain["blocks"][bh] = height
    upd = {"block_hash": bh, "block_time": chain["now"] - (chain["tip_height"] - height) * 600, "confirmed_height": height,
           "op": "NAME_UPDATE", "owner_policy": copy.deepcopy(owner),
           "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/alice", value=sl.jcs_encode(value)).hex(),
           "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(owner)},
           "txid": sl.sha256(b"audit-s4h20-upd").hex(), "vout": 0}
    if i + 1 < len(hist):
        hist[i + 1]["prev_input"] = {**hist[i + 1]["prev_input"], "txid": upd["txid"], "vout": 0}
    hist.insert(i + 1, upd)
    return case


def main() -> int:
    spec = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    assert "A caller-supplied height cannot replace formation evidence." in spec[70]
    assert "Use the validated `contract_anchor_txid` confirmation height when supplied." in spec[71]
    assert "Otherwise use the confirmed contract seal creation height when present." in spec[72]
    print("SPEC-05:71-73: formation = validated contract_anchor_txid height 'when supplied', otherwise seal creation height")

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    base = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == CASE))
    inp = base["inputs"]
    seal_h = inp["chain"]["txs"][inp["contract"]["seal"]["txid"]]["confirmed_height"]
    anchor_h = inp["chain"]["txs"][inp["contract_anchor_txid"]]["confirmed_height"]
    assert sv.validate_against_schema("schemas/contract.schema.json#/$defs/Verdict", inp["verdict"], require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/contract.schema.json#/$defs/Contract", inp["contract"], require_jsonschema=True) is None
    print(f"seal confirmed at {seal_h}, party-authored 0x07 anchor at {anchor_h}")

    # (b) Control: original fixture -> both presentations agree (ADMIT).
    c_with = bss.execute_security_case(copy.deepcopy(base))
    c_wo = copy.deepcopy(base)
    c_wo["inputs"].pop("contract_anchor_txid")
    c_without = bss.execute_security_case(c_wo)
    print(f"(b) control, unmodified fixture: with anchor {c_with}, without anchor {c_without}")
    ok = c_with == c_without == ("ADMIT", None)

    # (a) Defect: alice publishes the moderator's public key as link.notary between seal and anchor.
    mod = with_notary_link(base, (seal_h + anchor_h) // 2)
    d_with = bss.execute_security_case(copy.deepcopy(mod))
    m_wo = copy.deepcopy(mod)
    m_wo["inputs"].pop("contract_anchor_txid")
    d_without = bss.execute_security_case(m_wo)
    print(f"(a) same verdict, same chain: presenter supplies anchor -> {d_with}; presenter omits it -> {d_without}")
    ok &= d_with == ("REFUSE", "WIRE_SIGNATURE") and d_without == ("ADMIT", None)

    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
