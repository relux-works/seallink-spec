#!/usr/bin/env python3
"""G-10 PoC (Class II) — the incoming-guardian seallink-assent/1 is not normatively bound to the specific
seallink-guardian/1 record, and the assent-anchor map has two possible keys.

Normative text: SPEC-04:120 "Incoming guardian G_new signs seallink-assent/1 (target_type =
"seallink-guardian/1")"; SPEC-04:130 lists the anchor/TTL/freshness/role/0x0b/origin-gate checks; SPEC-05:41
requires party_name for guardian assents.  Nothing requires target_id == id(seallink-guardian/1) (only the
contract case states target_id = contract_id), and runner-contract.schema.json#/$defs/OriginBundle/
guardian_assent_anchors is keyed by "guardian record object_id (or ... assent content_addr)".

* reference defends: target_id == object_id(record) and party_name == guardian.name
  (tools/seallink_verifier.py:6488-6502); anchor lookup is gid-first then content_addr (:6518-6521).
* spec-literal model (only the listed checks): an assent alpha that guardian G signed for record X (ward A /
  slot 1) is accepted for a different record Y (slot 2, other term) presented by the institutions within the
  72h TTL -> G is appointed without consent.
* determinism: one bundle whose anchor map carries {gid: non-anchor, content_addr: real anchor} is
  zero_authority for gid-first verifiers (reference) and active for content_addr-first verifiers.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
H = U.H


def spec_literal_listed_checks(rec: dict, assent: dict, chain: "sv.ChainView", *, h_app: int, ref_time: int, anchors: dict, slack: int) -> bool:
    """SPEC-04:120/130 + SPEC-05:41 checks that depend on the record; record-independent checks (signature,
    link.grant role, 0x0b, origin gate on the SAME guardian pin) are evidenced separately by the reference."""
    ap = assent["payload"]
    gp = rec["payload"]
    if ap.get("target_type") != "seallink-guardian/1" or ap.get("party_name") != gp["guardian"]["name"]:
        return False
    if ap.get("network") != gp["network"] or ap.get("genesis") != gp["genesis"]:
        return False
    if not (0 < ap["expires_at"] - ap["issued_at"] <= 259200) or not (ap["issued_at"] <= ref_time + slack < ap["expires_at"] + slack):
        return False
    caddr = sl.content_addr(assent)
    a_tx = chain.get_tx(anchors.get(caddr) or "")
    h_a = U.make_verifier({})._tx_confirmed_height(a_tx, chain) if a_tx else None
    dec = U.sv.Tier1Verifier._decode_opreturn_tx(a_tx, chain=chain, expected_action="0x01", expected_commitment=caddr) if a_tx else None
    return h_a is not None and h_a <= h_app and dec is not None


def main() -> None:
    r = H.Result("G-10")
    c = U.case("d19-mc2-ga-iat-eq-ref-plus-slack")
    inp = c["inputs"]
    ob = inp["origin_bundle"]
    ch = inp["chain"]
    chv = sv.ChainView(ch)
    v = U.make_verifier(inp)
    oid = U.origin_id(c)
    rec_x = ob["guardian_records"][0]
    gid_x = sl.object_id(rec_x["payload"])
    alpha = ob["guardian_assents"][0]
    caddr = sl.content_addr(alpha)
    anchor_txid = ob["guardian_assent_anchors"][gid_x]
    vac = ob["origin"]["payload"]["guardian_policy"]["slots"][0]["vacant_utxo"]
    t12 = ch["txs"][ch["txs"][vac["txid"]]["outputs"][str(vac["vout"])]["spent_by_txid"]]
    h_app, ref_t = t12["confirmed_height"], t12["block_time"]
    slack = v.binding_profile.block_time_lag_slack_seconds if v.binding_profile is not None else 0

    def ref(rec: dict, amap: dict, anchors: dict) -> bool:
        return v._verify_guardian_incoming_assent(rec, amap, chv, at_height=h_app, ref_time=ref_t, guardian_assent_anchors=anchors,
                                                  _visited_oids=frozenset({oid}))

    r.check("control: genuine (record X, assent alpha) accepted by reference", ref(rec_x, {gid_x: alpha}, {gid_x: anchor_txid}), True)
    rec_y = copy.deepcopy(rec_x)
    rec_y["payload"]["slot"] = 2
    rec_y["payload"]["term"] = {"mode": "indefinite"}
    gid_y = sl.object_id(rec_y["payload"])
    r.check("replay alpha (signed for X) as consent for record Y -> reference refuses", ref(rec_y, {gid_y: alpha}, {caddr: anchor_txid}), False)
    r.check("record-independent inputs identical for X and Y (same guardian pin, same appointment block)",
            rec_y["payload"]["guardian"] == rec_x["payload"]["guardian"], True)
    r.check("spec-literal model (listed checks only) accepts the replay for Y",
            spec_literal_listed_checks(rec_y, alpha, chv, h_app=h_app, ref_time=ref_t, anchors={caddr: anchor_txid}, slack=slack), True)
    bogus = {gid_x: U.h32("G10-not-an-anchor"), caddr: anchor_txid}
    r.check("two-key anchor map {gid: bogus, content_addr: real}: reference (gid-first) -> zero_authority", ref(rec_x, {gid_x: alpha}, bogus), False)
    r.check("same alpha, content_addr-keyed anchor only -> accepted (what a content_addr-first verifier sees)",
            ref(rec_x, {gid_x: alpha}, {caddr: anchor_txid}), True)
    r.finish("CLASS II LOW CONFIRMED")


if __name__ == "__main__":
    main()
