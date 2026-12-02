#!/usr/bin/env python3
"""PoC: a 0x13 rebind by a subject whose B_1 once had a non-SIGHASH_ALL renewal self-burns the identity (mode "none").

The on-chain 0x13 filter (SPEC-04 §6.1 inertness list) does not look at B_1's earlier history, so the rebind matures and is promoted
"unconditionally ... NEVER roll back to B_1".  The off-chain B_2 JSON check in the reference (_validate_voluntary_rebind_tx,
seallink_verifier.py:4540-4542) additionally demands that EVERY B_1 update from the binding anchor to T_rebind be owner-authored, so the
(perfectly valid, T_offer-consented) B_2 JSON is rejected -> active_binding_invalid -> ORIGIN_BINDING_INVALID forever.  Under
name_recovery.mode = "none" nothing can repair it -- the very "accidental self-burn under mode none" the prose says the design prevents.
SPEC-02 §3.3(2) says the earlier non-SIGHASH_ALL update is cured by the next clean SIGHASH_ALL self-update.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_b1_custody_rebind_burn.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
for q in ["unconditionally promote", "preventing accidental self-burn under `name_recovery.mode = \"none\"`"]:
    assert q in spec04, q
    print("[spec] found:", q)

calls: list = []
_orig = sv.Tier1Verifier._validate_voluntary_rebind_tx


def _spy(self, *a, **kw):  # observe (not alter) the reference's off-chain B_2 validation verdict
    r = _orig(self, *a, **kw)
    calls.append(r[0])
    return r


sv.Tier1Verifier._validate_voluntary_rebind_tx = _spy


def build(mode: str, first_sighash: int) -> dict:
    fx = bd11._build_autonomous_origin_rebind_fixture(f"poc-b1burn-{mode}-{first_sighash}", recovery_mode=mode, delay_blocks=144,
                                                       h_offer=749500, h_13=749600, h_act=749744, tip_h=749900)
    ch = fx["chain"]
    ups = ch["names"]["id/alice-v1"]["updates"]          # [FIRSTUPDATE 749005, update 749015, T_rebind 749600]
    trb = ups.pop()
    pol = ups[-1]["owner_policy"]
    val = sl.parse_name_output(bytes.fromhex(ups[-1]["output_script_hex"]))["value"].encode("utf-8")
    for txid, h, sh in ((H(f"poc-b1burn-a-{mode}-{first_sighash}"), 749300, first_sighash),
                        (H(f"poc-b1burn-b-{mode}-{first_sighash}"), 749310, 0x01)):
        prev = ups[-1]
        ups.append({"confirmed_height": h, "op": "NAME_UPDATE",
                    "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(rm._spk_hex(pol)), name=b"id/alice-v1", value=val).hex(),
                    "owner_policy": pol, "prev_input": {"sighash_bytes": [sh], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": pol},
                    "txid": txid, "vout": 0})
    old_prev = (trb["prev_input"]["txid"], trb["prev_input"]["vout"])
    trb["prev_input"]["txid"], trb["prev_input"]["vout"] = ups[-1]["txid"], 0
    ups.append(trb)
    for inp in ch["txs"][fx["_t_rebind_txid"]]["inputs"]:
        if (inp.get("prev_txid"), inp.get("prev_vout")) == old_prev:
            inp["prev_txid"], inp["prev_vout"] = ups[-2]["txid"], 0
    inputs = {"chain": ch, "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}
    rm.normalize_chain_fixture(inputs["chain"], wire_context=inputs, upgrade_witness_w=True, strip_bare_opreturn=True)
    return inputs


res = {}
for mode in ("none", "dual_party_delayed"):
    for sh in (0x01, 0x81):
        calls.clear()
        res[(mode, sh)] = (bss.execute_security_case({"runner": "origin_status", "inputs": copy.deepcopy(build(mode, sh))}), list(calls))
        print(f"[ref] mode={mode}: B_1 renewal @749300 sighash={sh:#04x}, clean renewal @749310, then T_offer/0x13/activation "
              f"(valid B_2 JSON) -> {res[(mode, sh)][0]}; off-chain _validate_voluntary_rebind_tx -> {res[(mode, sh)][1]}")

ok = all(res[(m, 0x01)][0] == ("ADMIT_AUTONOMOUS", None) and res[(m, 0x81)][0] == ("REFUSE", "ORIGIN_BINDING_INVALID")
         and res[(m, 0x81)][1] == [False] for m in ("none", "dual_party_delayed"))
if ok:
    print("CONFIRMED: after one historical SIGHASH_ALL|ANYONECANPAY renewal of B_1, a valid 0x13 rebind is promoted on-chain but its B_2 "
          "JSON is rejected by an unwritten custody-chain rule -> ORIGIN_BINDING_INVALID forever (identity lost under mode 'none')")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
