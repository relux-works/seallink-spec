#!/usr/bin/env python3
"""GRANTS-10 PoC: which anchor freezes the freshness of FRAMEWORK assents is not specified; the reference
gives the bound contract a "0x01 grant anchor" fallback but evaluates framework assents LIVE unless a
separate `framework_anchor_txid` (0x07) is presented.  A framework that was never 0x07-anchored therefore
stops working 72 h after its assents were signed, while the contract bound to it (assents of the very
same age) keeps working; an implementation that applies SPEC-05 §2.2's "0x01 grant anchor for a
contract-bound grant" to the whole contract+framework stack keeps ADMITting.  No vector decides:
every published framework case runs at now ~= issued_at, and none presents `framework_anchor_txid`
with an ADMIT expectation.

Normative citations
-------------------
* spec/SPEC-05-contracts-and-credentials.md:46   "For anchored contracts (`0x07` `contract_anchor_txid` presented, OR `0x01` grant anchor for a
                                                 contract-bound grant), assent freshness is evaluated strictly against the confirmed anchor_block_time"
* spec/SPEC-05-contracts-and-credentials.md:57   "Concluded contracts therefore remain valid throughout their declared window without re-testing assent freshness"
* spec/SPEC-05-contracts-and-credentials.md:37   framework nesting (no statement about how/whether the framework must be anchored)
* spec/SPEC-06-grants-and-delegation.md:156      Step 8: "... party assents (CONTRACT_ASSENT_INVALID) ..." (contract and framework not distinguished)
* tools/seallink_verifier.py:12853-12881         framework assents: anchor only from bundle["framework_anchor_txid"], else anchor_time=None (live)
* tools/seallink_verifier.py:12935-12943         contract assents: fall back to the grant's own 0x01 issuance tx block_time
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32, _kp, _spk = rm._h32, rm._kp, rm._spk_hex
DAY = 86400


def build():
    """Contract-bound agent/session grant whose contract names a framework (mirrors tools/build_draft7_suite.py::_fw_fx)."""
    fx = rm._contract_fx()
    fw_spol = {"kind": "key", "pk": _kp("poc10-fw-seal")["comp"]}
    fw_stx = _h32("poc10-fw-seal-tx")
    fx["chain"]["txs"][fw_stx] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": _spk(fw_spol)}}}
    fw = {**copy.deepcopy(fx["bundle"]["contract"]), "seal": {"script_policy": fw_spol, "txid": fw_stx, "vout": 0}}
    fw_id = sl.object_id(fw)
    c_sub = copy.deepcopy(fx["bundle"]["contract"])
    c_sub["framework_id"] = fw_id
    c_id = sl.object_id(c_sub)
    new_ass, fw_ass = [], []
    for a in fx["bundle"]["contract_assents"]:
        sk = fx["_keys"]["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else fx["_keys"]["agent_req"]["sk"]
        new_ass.append(sl.sign_envelope({**a["payload"], "target_id": c_id}, [sk]))
        fw_ass.append(sl.sign_envelope({**a["payload"], "nonce": _h32("poc10-" + a["payload"]["party_id"]), "target_id": fw_id}, [sk]))
    fx["bundle"].update({"framework_contract": fw, "contract": c_sub, "contract_assents": new_ass, "framework_assents": fw_ass})
    gp = {**fx["bundle"]["grants"][0]["payload"], "contract_id": c_id}
    g = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["bundle"]["grants"] = [g]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(
        {"contract_id": c_id, "genesis": G, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex()
    fx["invocation"] = sl.sign_envelope({**fx["invocation"]["payload"], "proof_path": [{"grant_id": gid, "issuance_txid": itx}]}, [fx["_keys"]["agent_req"]["sk"]])
    # optional 0x07 anchor of the FRAMEWORK, confirmed in the same block as the grant's 0x01 anchor
    fw_atx = _h32("poc10-fw-0x07")
    fx["chain"]["txs"][fw_atx] = {"confirmed_height": fx["chain"]["txs"][itx]["confirmed_height"],
                                  "inputs": [sv.make_segwit_input(_h32("poc10-fw-fund"), 0)],
                                  "opreturn_hex": sl.encode_opreturn(0x07, fw_id, 0x00).hex(), "outputs": {}}
    rm.normalize_chain_fixture(fx["chain"])
    return fx, fw_atx, itx


def at(fx, dt, nonce):
    f = copy.deepcopy(fx)
    for k in ("now", "tip_header_time", "tip_first_sight", "clock_watermark", "tip_median_time_past"):
        if k in f["chain"]:
            f["chain"][k] += dt
    p = dict(copy.deepcopy(f["invocation"]["payload"]), nonce=_h32(nonce))
    p["iat"] += dt
    p["exp"] += dt
    f["invocation"] = sl.sign_envelope(p, [fx["_keys"]["agent_req"]["sk"]])
    return f


def run(f, tag):
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(_h32("poc10-j-" + tag), chain_scope=("main", G))
    r = v.verify_invocation(f["invocation"], f["bundle"], sv.ChainView(f["chain"]), j, f["executor_cfg"])
    return r.verdict, r.refusal_code


def main() -> int:
    fx, fw_atx, itx = build()
    a0 = fx["bundle"]["contract_assents"][0]["payload"]
    print(f"all four assents (2 contract + 2 framework): issued_at={a0['issued_at']} expires_at={a0['expires_at']}; "
          f"grant 0x01 anchor block_time={fx['chain']['txs'][itx]['block_time']}; now0={fx['chain']['now']}")
    r_t0 = run(at(fx, 0, "t0"), "t0")
    r_d5 = run(at(fx, 5 * DAY, "d5"), "d5")
    with_anchor = at(fx, 5 * DAY, "d5a")
    with_anchor["bundle"]["framework_anchor_txid"] = fw_atx
    r_d5a = run(with_anchor, "d5a")
    # same scenario without any framework -> shows the CONTRACT's assents (same age) are still fine via the 0x01 grant anchor
    plain = rm._contract_fx()
    r_plain = run(at(plain, 5 * DAY, "plain"), "plain")
    print(f"day 0, framework not 0x07-anchored                      -> {r_t0}")
    print(f"day 5, framework not 0x07-anchored                      -> {r_d5}")
    print(f"day 5, presenter adds framework_anchor_txid (0x07)       -> {r_d5a}")
    print(f"day 5, same contract WITHOUT a framework (0x01 fallback) -> {r_plain}")

    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        cases = json.load(fh)["cases"]
    fw_cases = [c for c in cases if isinstance(c["inputs"].get("bundle"), dict) and "framework_contract" in c["inputs"]["bundle"]]
    adm = [c for c in fw_cases if c["expected_verdict"] == "ADMIT"]
    adm_anch = [c for c in adm if "framework_anchor_txid" in c["inputs"]["bundle"]]
    aged = [c for c in adm if any(c["inputs"]["chain"]["now"] - a["payload"]["issued_at"] > 259200 for a in c["inputs"]["bundle"].get("framework_assents", []))]
    print(f"published vectors with a framework_contract: {len(fw_cases)}; expecting ADMIT: {len(adm)}; ADMIT with framework_anchor_txid: {len(adm_anch)}; ADMIT with framework assents older than 72 h: {len(aged)}")
    ok = r_t0 == ("ADMIT", None) and r_d5 == ("REFUSE", "CONTRACT_ASSENT_INVALID") and r_d5a == ("ADMIT", None) and r_plain == ("ADMIT", None) and not adm_anch and not aged
    if ok:
        print("CONFIRMED: the reference lets an un-0x07-anchored framework lapse after 72 h (live assent freshness) while the bound contract survives via the grant's 0x01 anchor; prose does not say so and no vector pins it")
        return 0
    print("NOT REPRODUCED: " + repr((r_t0, r_d5, r_d5a, r_plain, len(adm_anch), len(aged))))
    return 1


if __name__ == "__main__":
    sys.exit(main())
