#!/usr/bin/env python3
"""D-18 — SPEC-05:151 designates the per-group notary via a field that cannot exist (Class II).

Normative text (spec/SPEC-05-contracts-and-credentials.md:151, required_act child-within-parent):
  "... exact notary NamePin membership in parent.delegate.notaries[] (plus
   notary.name == parent.delegate.notary_name when configured; ...)"
SPEC-06:120 (required_act) only says "pinned notary verification per SPEC-05 §5".
Schema (schemas/grant.schema.json, GrantPayload.delegate: additionalProperties=false) has NO
delegate.notary_name; the designation lives at delegate.groups[].template.notary_name.
=> a clean-room implementation that follows the prose checks a never-configured field and accepts ANY
   notary pinned in delegate.notaries[] for ANY group; no published vector pins the behaviour.

Scenario: root pins notaries [id/notary-a, id/notary-b]; group G1 (required_act) designates
id/notary-a. The child-within-parent act for G1's row is signed by id/notary-b (pinned, but designated
for nothing / other groups). Delegate signer + notary-b collude to issue a G1 child notary-a never approved.

(1) Reference refuses NOTARY_REQUIRED (tools/seallink_verifier.py:21071 passes template notary_name ->
    11448; bearer path 22364). Positive control: act by the designated notary-a is ADMITTED.
(2) Spec-literal model (reference subclass whose ONLY change is reading the designation from the field
    SPEC-05:151 names, parent.delegate.notary_name) ADMITS the notary-b act end-to-end.
(3) The literal field is unconfigurable: adding delegate.notary_name fails the closed schema.
Exit 0 iff the Class II claim reproduces.
"""
from __future__ import annotations

import copy
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

rm, sl, sv, H = U.rm, U.sl, U.sv, U.H
G = U.GENESIS_MAIN
R = U.Result("D-18")


def build(signer: str, designate: str = "id/notary-a") -> tuple[dict, dict]:
    """Two pinned notaries, group template designates `designate`, act signed by `signer` (a|b)."""
    fx = rm._delegation_fx(notary_mode="required_act")
    pins, roles = {}, {}
    for lbl in ("a", "b"):
        own, role = U.kp(f"d18-not-{lbl}-own"), U.kp(f"d18-not-{lbl}-role")
        pol = {"kind": "key", "pk": own["comp"]}
        reg = {"txid": U.h32(f"d18-not-{lbl}-reg"), "vout": 0}
        name = f"id/notary-{lbl}"
        fx["chain"]["names"][name] = sv.make_name_history(name, reg, pol, {"link": {"notary": role["xonly"]}}, first_height=748000, update_height=749000)
        pins[lbl] = {"name": name, "owner_policy": pol, "registration": reg}
        roles[lbl] = role
    pp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    pp["delegate"]["notaries"] = [pins["a"], pins["b"]]
    pp["delegate"]["groups"][0]["template"]["notary_name"] = designate
    p_env = sl.sign_envelope(pp, [fx["_keys"]["alice_gr"]["sk"]])
    pid = sl.object_id(pp)
    fx["chain"]["txs"][U.h32("p-iss-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(
        {"genesis": G, "grant_content_addr": sl.content_addr(p_env), "grant_id": pid, "type": "seallink-issuance/1"}).hex()).hex()
    cp = copy.deepcopy(fx["bundle"]["grants"][1]["payload"])
    cp["parent"]["grant_id"] = pid
    c_env = sl.sign_envelope(cp, [fx["_del_k"]["sk"]])
    cid = sl.object_id(cp)
    fx["chain"]["txs"][U.h32("c-iss-tx")]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(
        {"genesis": G, "grant_content_addr": sl.content_addr(c_env), "grant_id": cid, "type": "seallink-issuance/1"}).hex()).hex()
    fx["bundle"]["grants"] = [p_env, c_env]
    ip = copy.deepcopy(fx["invocation"]["payload"])
    ip["proof_path"] = [{"grant_id": pid, "issuance_txid": U.h32("p-iss-tx")}, {"grant_id": cid, "issuance_txid": U.h32("c-iss-tx")}]
    fx["invocation"] = sl.sign_envelope(ip, [fx["_keys"]["agent_req"]["sk"]])
    act_p = {
        "act_kind": "child-within-parent", "attested_at": 1795220000,
        "details": {"child_grant_id": cid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": pid},
        "genesis": G, "lifecycle": "eternal", "network": "main",
        "notary": {**pins[signer], "role_policy": {"m": 1, "pks": [roles[signer]["xonly"]]}},
        "target_sha256": sl.content_addr(c_env), "tip_hash": fx["chain"]["tip_hash"], "tip_height": 749980,
        "type": "seallink-notary/1",
    }
    act = sl.sign_envelope(act_p, [roles[signer]["sk"]])
    ntx = U.h32(f"d18-0x04-{signer}")
    fx["chain"]["txs"][ntx] = {"confirmed_height": 749985, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(act)).hex(), "outputs": {}}
    fx["bundle"]["notary_act"] = act
    fx["bundle"]["notary_anchor_txid"] = ntx
    return U.normalize_inputs(fx), pp


class SpecLiteralVerifier(sv.Tier1Verifier):
    """Reference verifier with ONE change: the per-group designation is read from the field SPEC-05:151
    names (`parent.delegate.notary_name`, applied 'when configured') instead of groups[].template.notary_name."""

    literal_parent_delegate: dict = {}

    def verify_notary_act(self, *args, expected_notary_name=None, **kw):  # type: ignore[override]
        literal = self.literal_parent_delegate.get("notary_name")  # SPEC-05:151 field path
        return super().verify_notary_act(*args, expected_notary_name=literal, **kw)


def run_literal(inp: dict, parent_payload: dict) -> tuple[str, str | None]:
    v = SpecLiteralVerifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True)
    v.literal_parent_delegate = parent_payload["delegate"]
    j = U.journal(v, inp["journal"])
    r = v.verify_invocation(
        inp["invocation"], inp["bundle"], sv.ChainView(inp["chain"]), j, inp["executor_cfg"],
        raw_input_bytes=bytes.fromhex(inp["raw_input_hex"]),
        executed_resource_path=inp.get("executed_resource_path"),
        actual_message_meta=inp.get("actual_message_meta"),
    )
    return r.verdict, r.refusal_code


def vectors_with_designation_test() -> int:
    """Count published vectors whose delegate pins >=2 notaries or pins a notary other than a group designation."""
    n = 0

    def walk(o):
        if isinstance(o, dict):
            if isinstance(o.get("delegate"), dict):
                yield o["delegate"]
            for v in o.values():
                yield from walk(v)
        elif isinstance(o, list):
            for v in o:
                yield from walk(v)

    for fn in glob.glob(os.path.join(H.VECTORS, "*.json")):
        with open(fn, encoding="utf-8") as f:
            data = json.load(f)
        for dl in walk(data):
            nots = [x.get("name") for x in (dl.get("notaries") or []) if isinstance(x, dict)]
            desig = {g.get("template", {}).get("notary_name") for g in dl.get("groups", []) if isinstance(g, dict)} - {None}
            if len(nots) >= 2 or (desig and any(x not in desig for x in nots)):
                n += 1
    return n


def main() -> None:
    inp_b, pp_b = build("b")  # act by the NON-designated pinned notary
    inp_a, pp_a = build("a")  # act by the designated notary (positive control)
    case = lambda inp: {"id": "poc-d18", "runner": "invocation", "module": "core", "inputs": inp}  # noqa: E731

    R.check("(1) reference refuses non-designated pinned notary act", H.run(case(inp_b)), ("REFUSE", "NOTARY_REQUIRED"))
    R.check("(1) control: reference admits designated notary act", H.run(case(inp_a)), ("ADMIT", None))
    R.check("(2) spec-literal model (parent.delegate.notary_name) admits the non-designated act", run_literal(inp_b, pp_b), ("ADMIT", None))
    R.check("(2) spec-literal model also admits designated act (sanity: same pipeline)", run_literal(inp_a, pp_a), ("ADMIT", None))

    bad = copy.deepcopy(pp_b)
    bad["delegate"]["notary_name"] = "id/notary-a"
    err = sv.validate_against_schema("schemas/grant.schema.json#/$defs/GrantPayload", bad, require_jsonschema=True)
    ok = sv.validate_against_schema("schemas/grant.schema.json#/$defs/GrantPayload", pp_b, require_jsonschema=True)
    R.check("(3) literal field parent.delegate.notary_name is schema-forbidden ('when configured' unreachable)", (ok is None, err is not None), (True, True))
    R.note(f"schema error for delegate.notary_name: {err}")
    nvec = vectors_with_designation_test()
    R.check("no published vector pins per-group designation (clean-room passes conformance either way)", nvec, 0)
    R.note("spec: spec/SPEC-05-contracts-and-credentials.md:151; spec/SPEC-06-grants-and-delegation.md:119-120; schemas/grant.schema.json:213-271")
    R.note("code: tools/seallink_verifier.py:21071 (expected_notary_name=tpl.get('notary_name')), 11448 (NOTARY_REQUIRED), 22364 (bearer path)")
    R.finish("CLASS II LOW CONFIRMED")


if __name__ == "__main__":
    main()
