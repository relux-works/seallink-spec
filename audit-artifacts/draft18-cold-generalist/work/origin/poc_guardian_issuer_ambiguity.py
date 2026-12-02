#!/usr/bin/env python3
"""PoC: who may sign seallink-guardian/1 and seallink-guardian-roster/1 when capacity_authority != issuer is ambiguous (unpinned).

SPEC-04 §2.1(6), three adjacent bullets with the same parenthetical shape but different meanings:
  capacity/1 issuer MUST match `origin.capacity_authority` (or `origin.issuer` if `capacity_authority` is omitted)        -> exclusive fallback
  end/1 issuer MUST match `origin.end_authority` (or ... if `end_authority` is omitted, or `origin.issuer` if both are omitted) -> fallback
  guardian/1 and guardian-roster/1 issuer MUST match `origin.issuer` (or `origin.capacity_authority` when present)            -> ???
Readings: (a) either authority (reference: allowed_guard_issuers = [issuer] + [capacity_authority], seallink_verifier.py:4866);
(b) capacity_authority replaces issuer when present (mirrors the fallback bullets); (c) issuer only.  Under (b) an issuer-signed record
burns the slot / bricks the roster; under (c) a court-signed one does.  No vector has a guardian/roster record signed by a distinct
capacity_authority.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_guardian_issuer_ambiguity.py
"""
from __future__ import annotations

import copy
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
for q in ["`issuer` MUST match `origin.capacity_authority` (or `origin.issuer` if `capacity_authority` is omitted)",
          "`issuer` MUST match `origin.end_authority` (or `origin.capacity_authority` if `end_authority` is omitted, or `origin.issuer` if both are omitted)",
          "`seallink-guardian/1` and `seallink-guardian-roster/1` `issuer` MUST match `origin.issuer` (or `origin.capacity_authority` when present)"]:
    assert q in spec04, q
    print("[spec] found:", q)

cov = 0          # records on such origins in cases whose verdict can depend on them (ADMIT_* cases)
non_admit = []   # cases that contain such records but refuse earlier for another reason
for f in glob.glob("vectors/*.json"):
    d = json.loads(Path(f).read_text())
    for case in (d.get("cases") if isinstance(d, dict) and isinstance(d.get("cases"), list) else [d]):
      admit_case = isinstance(case, dict) and str(case.get("expected_verdict", "")).startswith("ADMIT")
      stack = [case]
      while stack:
        o = stack.pop()
        if isinstance(o, dict):
            org = o.get("origin")
            if isinstance(org, dict) and isinstance(org.get("payload"), dict) and org["payload"].get("type") == "seallink-origin/1":
                ca = org["payload"].get("capacity_authority")
                iss = org["payload"]["issuer"]
                if ca and (ca["name"], ca["registration"]) != (iss["name"], iss["registration"]):
                    for rec in (o.get("guardian_records") or []) + (o.get("roster_records") or []):
                        ri = (rec.get("payload") or {}).get("issuer", {}) if isinstance(rec, dict) else {}
                        if ri.get("name") in (ca["name"], iss["name"]):
                            if admit_case:
                                cov += 1
                            else:
                                non_admit.append((case.get("id"), case.get("expected_refusal")))
            stack.extend(o.values())
        elif isinstance(o, list):
            stack.extend(o)
print("[vectors] ADMIT cases with guardian/roster records on an origin with a distinct capacity_authority:", cov,
      "| non-ADMIT cases containing such records (refuse earlier, do not pin):", non_admit)

of = rm._base_origin_fixture()
k = of["_keys"]
court = bss._kp("poc-amb-court-own")
court_cred = bss._kp("poc-amb-court-cred")
court_pin = {"name": "id/family-court", "owner_policy": {"kind": "key", "pk": court["comp"]}, "registration": {"txid": H("poc-amb-court-reg"), "vout": 0}}
court_hist = sv.make_name_history("id/family-court", court_pin["registration"], court_pin["owner_policy"], {"link": {"cred": court_cred["xonly"]}},
                                  first_height=748000, update_height=748500)


def evaluate(guard_signer: str) -> tuple:
    o = copy.deepcopy(of)
    op = copy.deepcopy(o["origin_bundle"]["origin"]["payload"])
    op["capacity_authority"] = court_pin                      # registry issues birth origin, court is capacity authority
    env = sl.sign_envelope(op, [k["reg_cred"]["sk"]])
    oid = sl.object_id(op)
    ob, ch = o["origin_bundle"], o["chain"]
    ob["origin"] = env
    ch["names"]["id/family-court"] = court_hist
    ch["txs"][H("oanchor-tx")]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(env)).hex()
    nb = ob["name_binding"]
    nb["origin_id"] = oid
    ch["txs"][H("obind-spend-tx")]["opreturn_hex"] = sl.encode_opreturn(0x0C, sl.object_id(nb)).hex()
    ch["names"]["id/child-leo"] = sv.make_name_history("id/child-leo", nb["registration"], nb["owner_policy"], {"link": {"origin": oid}},
                                                       first_height=749005, update_height=749015, firstupdate_self_funded=True)
    gp = copy.deepcopy(ob["guardian_records"][0]["payload"])
    gp["origin_id"] = oid
    if guard_signer == "issuer":
        gp["issuer"] = op["issuer"]
        g = sl.sign_envelope(gp, [k["reg_cred"]["sk"]])
    else:
        gp["issuer"] = {**court_pin, "role_policy": {"m": 1, "pks": [court_cred["xonly"]]}}
        g = sl.sign_envelope(gp, [court_cred["sk"]])
    ob["guardian_records"] = [g]
    ch["txs"][H("og1-init-0x12")]["opreturn_hex"] = sl.encode_opreturn(0x12, sl.content_addr(g)).hex()
    ap = copy.deepcopy(ob["guardian_assents"][0]["payload"])
    ap["target_id"] = sl.object_id(gp)
    ob["guardian_assents"] = [sl.sign_envelope(ap, [k["g1_gr"]["sk"]])]
    inp = {"chain": ch, "origin_bundle": ob, "trusted_origin_issuer_pins": o["trusted_origin_issuer_pins"]}
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    return err, (st or {}).get("slots", {}).get(1, {}).get("state")


r_iss = evaluate("issuer")
r_court = evaluate("court")
print(f"[ref] 0x12 guardian record signed by origin.issuer (registry) while capacity_authority=court -> {r_iss}  (reading (b) would burn slot 1)")
print(f"[ref] 0x12 guardian record signed by capacity_authority (court) -> {r_court}  (reading (c) would burn slot 1)")
if r_iss == (None, "active") and r_court == (None, "active") and cov == 0:
    print("CONFIRMED: the reference accepts guardian records from EITHER authority while the prose sentence admits three readings "
          "(either / capacity_authority-replaces-issuer / issuer-only) and no vector pins any of them")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
