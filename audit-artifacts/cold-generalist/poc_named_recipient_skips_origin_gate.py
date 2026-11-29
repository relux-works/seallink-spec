#!/usr/bin/env python3
"""PoC F-05: `recipient.mode = "name"` invocations never run the origin / ward / end / rebind gate.

The SAME `sets.auth` key of the SAME name is
  * refused when it authenticates to a service (`seallink-auth-challenge/1`, SPEC-03 §5 item 2: "runs the
    universal origin/rebind/end gate (enforcing active effective_binding, SUBJECT_ENDED, and
    forbid_ward = true -> WARD_AUTONOMOUS_FORBIDDEN)") and when its `AuthEntryProof` is checked through
    the unified `verify_set_entry` (SPEC-03 §3.1), but
  * accepted when it signs an effect-bearing `seallink-invocation/1` as the named recipient of a grant
    (SPEC-06 §1.2 item 2 and §4 Step 11a list name / registration / owner_policy / manifest / AuthEntry /
    seal checks only; `Tier1Verifier._verify_named_recipient_auth`, tools/seallink_verifier.py:8799,
    calls `_verify_rebound_pin` only when a 0x13 frame exists and never with `enforce_origin_if_bound`).

Consequences across specs:
  * SPEC-04 §5.1 SL-ORIG-012: `seallink-end/1` "refuses all future admission (SUBJECT_ENDED)" -- not for
    grants the ended subject holds as a named recipient.
  * SPEC-04 §6 table: after a 0x0c recovery "B_k permanently superseded (ORIGIN_BINDING_INVALID)" -- the
    thief who still controls the old name keeps exercising every grant addressed to the old NamePin.
  * SPEC-04 §3.3 / SPEC-03 §5: a ward's custodians can exercise grants in the ward's name with no guardian.

Demonstration: the grant recipient `id/alice-acct-agent` is a genuine origin-certified subject. We show the
recipient state under the real origin verifier (ward, then ENDED by a confirmed `seallink-end/1`), the
verdict of the unified set-entry gate on its auth key, and the verdict of the invocation pipeline.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN
RNAME = "id/alice-acct-agent"


def build():
    fx = rm._base_invocation_fixture()
    of = rm._base_origin_fixture()
    keys = of["_keys"]
    r_pol = {"kind": "key", "pk": fx["_keys"]["agent_own"]["comp"]}
    r_reg = {"txid": rm._h32("agent-reg"), "vout": 0}
    r_man = fx["bundle"]["recipient_manifest"]

    # Grant addressed to the recipient BY NAME (auth key enrolled in its sets.auth, as in trace-01).
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {"mode": "name", "name": RNAME, "owner_policy": r_pol, "registration": r_reg}
    rm._reanchor_grant(fx, gp)

    # Origin certificate whose subject IS the recipient name / registration.
    op = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
    op["claims"]["intended_name"] = RNAME
    op["claims"]["intended_owner_policy"] = r_pol
    origin_env = sl.sign_envelope(op, [keys["reg_cred"]["sk"]])
    oid = sl.object_id(op)
    binding = {"binding_mode": "initial", "genesis": GENESIS, "name": RNAME, "network": "main", "origin_id": oid,
               "owner_policy": r_pol, "registration": r_reg, "seq": 1, "type": "seallink-name-binding/1"}
    ob = copy.deepcopy(of["origin_bundle"])
    ob.update({"origin": origin_env, "name_binding": binding, "guardian_records": [], "guardian_assents": []})
    ob.pop("initial_guardian_disclosures", None)

    ch = fx["chain"]
    och = of["chain"]
    ch["credible_utc_interval"] = och["credible_utc_interval"]
    ch["names"]["id/civil-registry"] = och["names"]["id/civil-registry"]
    for txid, tx in och["txs"].items():
        ch["txs"][txid] = copy.deepcopy(tx)
    ch["txs"][rm._h32("os1-vac")]["outputs"]["0"].pop("spent_by_txid", None)
    ch["txs"].pop(rm._h32("og1-init-0x12"), None)
    ch["txs"][ob["origin_anchor_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex()
    ch["txs"][ob["name_binding_txid"]]["opreturn_hex"] = sl.encode_opreturn(0x0C, sl.object_id(binding)).hex()
    # Recipient name: link.origin is committed AND preserved by the owner -> publicly, permanently origin-bound.
    ch["names"][RNAME] = sv.make_name_history(
        RNAME, r_reg, r_pol, {"link": {"origin": oid}, "m": {"h": sl.content_addr(r_man), "s": 1}},
        first_height=749005, update_height=749015,
    )

    # Confirmed seallink-end/1 (subject end) spending the status seal.
    ended_ch = copy.deepcopy(ch)
    end_env = sl.sign_envelope({
        "basis_sha256": rm._h32("poc-end-basis"), "genesis": GENESIS, "issued_at": 1795220000,
        "issuer": op["issuer"], "network": "main", "origin_id": oid, "reason": "dematerialization",
        "status_prev_outpoint": {"txid": rm._h32("ostat-tx"), "vout": 0}, "type": "seallink-end/1",
    }, [keys["reg_cred"]["sk"]])
    end_tx = rm._h32("poc-end-tx")
    ended_ch["txs"][rm._h32("ostat-tx")]["outputs"]["0"]["spent_by_txid"] = end_tx
    ended_ch["txs"][end_tx] = {"confirmed_height": 749950, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "outputs": {}}
    ob_ended = copy.deepcopy(ob)
    ob_ended["end_record"] = end_env
    return fx, of["trusted_origin_issuer_pins"], ch, ob, ended_ch, ob_ended, r_pol, r_reg, r_man


def main() -> int:
    fx, pins, ward_ch, ob, ended_ch, ob_ended, r_pol, r_reg, r_man = build()

    def verifier() -> sv.Tier1Verifier:
        return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                                trusted_origin_issuer_pins=pins, enforce_schemas=True, require_jsonschema=True)

    def journal() -> sv.FencedJournal:
        return sv.FencedJournal.from_dict(fx["journal"])

    def origin_state(chain_raw, bundle):
        wst, err = verifier().verify_origin_and_status(bundle, sv.ChainView(chain_raw))
        return (wst or {}).get("capacity"), err

    def set_gate(chain_raw, bundle):
        r = verifier().verify_set_entry(
            fx["bundle"]["recipient_auth_proof"], "auth", RNAME, sv.ChainView(chain_raw),
            owner_manifest=r_man, journal=journal(), expected_registration=r_reg, expected_owner_policy=r_pol,
            origin_bundle=bundle,
        )
        return r.verdict, r.refusal_code

    def invoke(chain_raw, recipient_bundle):
        b = copy.deepcopy(fx["bundle"])
        if recipient_bundle is not None:
            b["recipient_origin_bundle"] = recipient_bundle
        r = verifier().verify_invocation(fx["invocation"], b, sv.ChainView(chain_raw), journal(), fx["executor_cfg"],
                                         actual_message_meta=fx["actual_message_meta"])
        return r.verdict, r.refusal_code

    rows = [
        ("recipient is a WARD (status seal unspent)", ward_ch, ob),
        ("recipient has ENDED (seallink-end/1 confirmed)", ended_ch, ob_ended),
    ]
    results = []
    for label, chain_raw, bundle in rows:
        st = origin_state(chain_raw, bundle)
        g_no = set_gate(chain_raw, None)
        g_ob = set_gate(chain_raw, bundle)
        i_no = invoke(chain_raw, None)
        i_ob = invoke(chain_raw, bundle)
        results.append((st, g_no, g_ob, i_no, i_ob))
        print(f"== {label}")
        print("   verify_origin_and_status(bundle)                    ->", *st)
        print("   verify_set_entry(auth key), no bundle presented      ->", *g_no)
        print("   verify_set_entry(auth key), bundle presented         ->", *g_ob)
        print("   verify_invocation as named recipient, no bundle      ->", *i_no)
        print("   verify_invocation as named recipient, bundle present ->", *i_ob)

    (w_st, w_g0, w_g1, w_i0, w_i1), (e_st, e_g0, e_g1, e_i0, e_i1) = results
    ok = (
        w_st == ("ward", None) and e_st == (None, "SUBJECT_ENDED")
        and w_g0[0] == "REFUSE" and e_g0[0] == "REFUSE" and e_g1 == ("REFUSE", "SUBJECT_ENDED")
        and w_i0 == ("ADMIT", None) and w_i1 == ("ADMIT", None)
        and e_i0 == ("ADMIT", None) and e_i1 == ("ADMIT", None)
    )
    print()
    if ok:
        print("A subject that the origin verifier reports as ward / SUBJECT_ENDED, and whose auth key the unified")
        print("set-entry gate refuses, is still ADMITTED as the named recipient of an effect-bearing invocation --")
        print("even when the verifier is handed the very bundle that proves the subject has ended.")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
