#!/usr/bin/env python3
"""
PoC ORIG-06 (LOW) — `0x0c` NAME_BINDING validation disagrees with SPEC-04 on accept/refuse and on
the refusal code for four concrete inputs (spec <-> code, and spec <-> published vectors).

 (1) INITIAL binding (`seq == 1`): the target registration's `OP_NAME_FIRSTUPDATE` trailing script
     is never compared with `claims.intended_owner_policy` (nor is `updates[0].op` checked).
     A registration owned by a foreign key is accepted as the origin's binding (`ADMIT_WARD`).
       spec: SPEC-04 §2.2 item 2 (line 59) "After `OP_NAME_FIRSTUPDATE` for `registration` confirms
       ... with trailing output script matching `claims.intended_owner_policy` ...
       (`ORIGIN_BINDING_INVALID` on any mismatch ...)"; §6 (line 200) "its trailing script matches
       `binding.owner_policy` (and `claims.intended_owner_policy` on `seq == 1`) ...
       (`ORIGIN_BINDING_INVALID` on violation)".
       code: tools/seallink_verifier.py l.4007-4015 checks only height and `link.origin`
       (the recovery path l.4346-4364 does compare the owner script).
 (2) RECOVERY target lineage violation (`h_firstupdate > h_rec`, owner-script mismatch or missing
     `link.origin`): spec line 200 -> refuse `ORIGIN_BINDING_INVALID`; code (l.4353-4364) silently
     sets `recovery_burned` and keeps ADMITTING the old binding `B_k`.
 (3) `recovery_seal` spend violating Witness Profile `W`: spec line 200 "Any `binding_seal` or
     `recovery_seal` spend violating Witness Profile `W` refuses `CHAIN_TX_CONSTRUCTION`";
     code (l.4280-4288) -> `recovery_burned` + ADMIT.
 (4) `binding_seal` spend violating Profile `W`: same sentence -> `CHAIN_TX_CONSTRUCTION`;
     code (l.3995-4003) -> `ORIGIN_BINDING_INVALID` (which §2.2 item 2 also names: the spec is
     internally inconsistent for this input). The verifier never emits `CHAIN_TX_CONSTRUCTION`
     from `verify_origin_and_status`.

For (2) and (3) the PUBLISHED conformance vectors pin the code behaviour
(`d14-b10-0x0c-candidate-firstupdate-after-hr-burned`,
 `d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery`: expected `ADMIT_AUTONOMOUS`),
so a clean-room implementer following SPEC-04 line 200 fails `vectors/security-conformance.json`.

Why it matters: (2)/(3) are fail-open — a defective recovery ceremony (the remedy for lost or
compromised keys) permanently restores admission of the OLD binding and burns the only recovery
path, where the normative sentence demands a refusal. (1) lets `verify_origin_and_status` (and
therefore live `subject.mode = "origin"` credentials) accept an origin bound to a name its
certified `intended_owner_policy` never controlled.

Controls
  * POSITIVE: unmodified base ward fixture -> `ADMIT_WARD`; valid recovery -> promoted.
  * NEGATIVE: initial binding whose FIRSTUPDATE lacks `link.origin` -> `ORIGIN_BINDING_INVALID`
    (the neighbouring check is enforced); recovery target missing from the chain view ->
    `ORIGIN_STATUS_INCOMPLETE`.

Exit status: 0 iff deviations (1)-(4) reproduce and the controls behave as stated.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
H_REC = 749200


def run(fx: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(fx["chain"]))
    if err:
        return err, None
    assert st is not None
    verdict = "ADMIT_WARD" if st["capacity"] == "ward" else "ADMIT_AUTONOMOUS"
    return f"{verdict}(active={st['binding']['name']}, recovery_burned={st['recovery_burned']})", st


def with_recovery(*, sighash: int = 0x01, target_value: dict[str, Any] | None = None, target_owner: dict[str, Any] | None = None,
                  first_height: int = H_REC - 10, drop_target: bool = False) -> dict[str, Any]:
    """Base ward (childhood) + governed 0x0c recovery to id/leo-2; knobs introduce exactly one defect."""
    fx = rm._base_origin_fixture()
    b1 = fx["origin_bundle"]["name_binding"]
    rs = fx["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    k_pol = {"kind": "key", "pk": rm._kp("orig06-b2-owner")["comp"]}
    reg = {"txid": rm._h32("orig06-b2-reg"), "vout": 0}
    b2 = {"binding_mode": "recovery", "genesis": G, "name": "id/leo-2", "network": "main", "next_recovery_policy": fx["_rec_pol"],
          "next_recovery_vout": 0, "origin_id": fx["_origin_id"], "owner_policy": k_pol, "registration": reg, "seq": 2,
          "supersedes_binding_id": sl.object_id(b1), "type": "seallink-name-binding/1"}
    rtx = rm._h32("orig06-rtx")
    fx["chain"]["txs"][rs["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
    fx["chain"]["txs"][rtx] = {"confirmed_height": H_REC, "inputs": [sv.make_segwit_input(rs["txid"], rs["vout"], sighash=sighash)],
                               "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
                               "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(fx["_rec_pol"])}}}
    fx["origin_bundle"]["recovery_bindings"] = [b2]
    if not drop_target:
        fx["chain"]["names"]["id/leo-2"] = sv.make_name_history(
            "id/leo-2", reg, target_owner or k_pol, target_value or {"link": {"origin": fx["_origin_id"]}},
            first_height=first_height, update_height=max(first_height, H_REC) + 2)
    fx["chain"]["block_times"] = {str(H_REC + 144): fx["_maj_unix"] - 5000}
    return fx


def main() -> int:
    ok = True
    dev: list[bool] = []

    def expect(label: str, got: str, want_prefix: str) -> None:
        nonlocal ok
        good = got.startswith(want_prefix)
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:74s} observed={got}")

    def deviation(label: str, got: str, spec: str, observed_prefix: str) -> None:
        hit = got.startswith(observed_prefix) and not got.startswith(spec.split(" ")[0])
        dev.append(hit)
        print(f"  [{'DEVIATION' if hit else 'conform  '}] {label:68s} observed={got}\n{'':14s}spec-expected={spec}")

    foreign = {"kind": "key", "pk": rm._kp("orig06-foreign-owner")["comp"]}

    print("Controls")
    fx = rm._base_origin_fixture()
    expect("POSITIVE: base ward fixture", run(fx)[0], "ADMIT_WARD(active=id/child-leo, recovery_burned=False)")
    expect("POSITIVE: valid governed recovery", run(with_recovery())[0], "ADMIT_WARD(active=id/leo-2, recovery_burned=False)")
    fx = rm._base_origin_fixture()
    nb = fx["origin_bundle"]["name_binding"]
    fx["chain"]["names"][nb["name"]] = sv.make_name_history(nb["name"], nb["registration"], nb["owner_policy"], {"link": {"grant": rm._kp("orig06-x")["xonly"]}}, first_height=749005, update_height=749015)
    expect("NEGATIVE: initial binding, FIRSTUPDATE without link.origin", run(fx)[0], "ORIGIN_BINDING_INVALID")
    expect("NEGATIVE: recovery target registration absent from ChainView", run(with_recovery(drop_target=True))[0], "ORIGIN_STATUS_INCOMPLETE")

    print("\n(1) initial 0x0c binding — FIRSTUPDATE owner script != claims.intended_owner_policy")
    fx = rm._base_origin_fixture()
    nb = fx["origin_bundle"]["name_binding"]
    fx["chain"]["names"][nb["name"]] = sv.make_name_history(nb["name"], nb["registration"], foreign, {"link": {"origin": fx["_origin_id"]}}, first_height=749005, update_height=749015)
    deviation("registration entirely owned by a foreign key", run(fx)[0], "ORIGIN_BINDING_INVALID (SPEC-04 l.59 / l.200)", "ADMIT_WARD")
    fx = rm._base_origin_fixture()
    h = sv.make_name_history(nb["name"], nb["registration"], nb["owner_policy"], {"link": {"origin": fx["_origin_id"]}}, first_height=749005, update_height=749015)
    h["updates"][0]["op"] = "NAME_UPDATE"
    fx["chain"]["names"][nb["name"]] = h
    deviation("updates[0].op is not NAME_FIRSTUPDATE", run(fx)[0], "ORIGIN_BINDING_INVALID (SPEC-04 l.200)", "ADMIT_WARD")

    print("\n(2) recovery 0x0c — target lineage violation (spec: refuse; code: burn recovery, keep admitting B_k)")
    deviation("target FIRSTUPDATE confirmed AFTER h_rec", run(with_recovery(first_height=H_REC + 1))[0],
              "ORIGIN_BINDING_INVALID (SPEC-04 l.200)", "ADMIT_WARD(active=id/child-leo, recovery_burned=True)")
    deviation("target FIRSTUPDATE owner script != binding.owner_policy", run(with_recovery(target_owner=foreign))[0],
              "ORIGIN_BINDING_INVALID (SPEC-04 l.200)", "ADMIT_WARD(active=id/child-leo, recovery_burned=True)")
    deviation("target FIRSTUPDATE lacks link.origin", run(with_recovery(target_value={"link": {"grant": rm._kp("orig06-y")["xonly"]}}))[0],
              "ORIGIN_BINDING_INVALID (SPEC-04 l.200)", "ADMIT_WARD(active=id/child-leo, recovery_burned=True)")

    print("\n(3) recovery_seal spend violating Witness Profile W (non-SIGHASH_ALL 0x81)")
    deviation("recovery_seal spend, sighash 0x81", run(with_recovery(sighash=0x81))[0],
              "CHAIN_TX_CONSTRUCTION (SPEC-04 l.200)", "ADMIT_WARD(active=id/child-leo, recovery_burned=True)")

    print("\n(4) binding_seal spend violating Witness Profile W (non-SIGHASH_ALL 0x81)")
    fx = rm._base_origin_fixture()
    btx = fx["origin_bundle"]["name_binding_txid"]
    fx["chain"]["txs"][btx]["inputs"] = [sv.make_segwit_input(rm._h32("obind-tx"), 0, sighash=0x81)]
    deviation("binding_seal spend, sighash 0x81", run(fx)[0], "CHAIN_TX_CONSTRUCTION (SPEC-04 l.200; l.59 says ORIGIN_BINDING_INVALID)", "ORIGIN_BINDING_INVALID")

    print("\nPublished vectors that pin the code behaviour of (2)/(3) against SPEC-04 l.200")
    cases = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]}
    for cid, spec_code in (
        ("d14-b10-0x0c-candidate-firstupdate-after-hr-burned", "ORIGIN_BINDING_INVALID"),
        ("d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery", "CHAIN_TX_CONSTRUCTION"),
    ):
        c = cases.get(cid)
        if c is None:
            ok = False
            print(f"  [BAD] vector {cid} not found")
            continue
        inp = copy.deepcopy(c["inputs"])
        v = sv.Tier1Verifier(pinned_network=inp.get("pinned_network", "main"), pinned_genesis=inp.get("pinned_genesis", G),
                             trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
        st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
        got = err or f"ADMIT({st['capacity']}, recovery_burned={st['recovery_burned']})"
        hit = c["expected_verdict"].startswith("ADMIT") and err is None
        dev.append(hit)
        print(f"  [{'DEVIATION' if hit else 'conform  '}] {cid}\n{'':14s}vector expects={c['expected_verdict']}/{c['expected_refusal']}  verifier={got}  SPEC-04 l.200 expects=REFUSE/{spec_code}")

    reproduced = ok and all(dev)
    print("\nRESULT:", "DEVIATIONS REPRODUCED — 0x0c binding validation contradicts SPEC-04 §2.2 / §6" if reproduced else "not reproduced")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
