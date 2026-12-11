"""D2 PoC (LOW, pre-existing clause on the D27-touched SPEC-05:43): half-specified caller anchors with a 0x07 anchor.

SPEC-05:43 verify_assent step (4): "optional 0x07 contract_anchor_txid verification (..., rejecting anchor_height
without anchor_time OR anchor_time without anchor_height -> CHAIN_FRAME_INVALID)". The reference
(seallink_verifier.py verify_assent) first DERIVES anchor_height/anchor_time from the confirmed 0x07 tx and only then
checks the pairing, so a caller supplying contract_anchor_txid + a consistent anchor_height alone (or anchor_time
alone) is ADMITTED, while the text's step (4) wording refuses CHAIN_FRAME_INVALID. Pinned rows only exercise the
pairing rule without contract_anchor_txid (S2 d19-mc4-assent-anchor-height-without-time-refuse,
d21-fix25-assent-anchor-time-without-anchor-height-refuse, d24-fix11-f24-anchor-time-without-height-refuse), so both
readings pass the suite. Built from pinned row S2 d19-mc4-assent-anchor-height-mismatch-refuse (+ a confirmed 0x01
assent anchor so the fully specified baseline ADMITs).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 43, "rejecting `anchor_height` without `anchor_time` OR `anchor_time` without `anchor_height` -> `CHAIN_FRAME_INVALID`")
base = d2lib.case(2, "d19-mc4-assent-anchor-height-mismatch-refuse")
assert d2lib.run(base) == d2lib.pinned(base) == ("REFUSE", "CHAIN_FRAME_INVALID")
inp = base["inputs"]
tx07 = inp["chain"]["txs"][inp["contract_anchor_txid"]]
c = copy.deepcopy(base)
atx = sl.sha256(b"d2-assent-anchor").hex()
c["inputs"]["chain"]["txs"][atx] = {"block_time": 1795219900, "confirmed_height": 749940, "opreturn_hex": sl.encode_opreturn(0x01, sl.content_addr(inp["assent"])).hex(), "outputs": {}}
rm.normalize_chain_fixture(c["inputs"]["chain"])
c["inputs"]["assent_anchor_txid"] = atx
c["inputs"]["anchor_height"] = tx07["confirmed_height"]
c["inputs"]["anchor_time"] = tx07["block_time"]
full = d2lib.run(c)
print("fully specified anchors + 0x07 + 0x01:", full)
assert full == ("ADMIT", None)
div = []
for label, ah, at in (("anchor_height only", tx07["confirmed_height"], None), ("anchor_time only", None, tx07["block_time"])):
    v = copy.deepcopy(c)
    v["inputs"]["anchor_height"] = ah
    v["inputs"]["anchor_time"] = at
    got = d2lib.run(v)
    print(f"{label} + contract_anchor_txid: reference={got}; SPEC-05:43 step (4) text=('REFUSE', 'CHAIN_FRAME_INVALID')")
    if got != ("REFUSE", "CHAIN_FRAME_INVALID"):
        div.append(label)
d2lib.verdict(bool(div), f"reference admits half-specified caller anchors when contract_anchor_txid is supplied: {div}")
