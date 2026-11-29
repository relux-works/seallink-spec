#!/usr/bin/env python3
"""PoC F-03: a routine cold `owner_policy` rotation of the certifying authority permanently removes its
ability to emancipate / end / re-guardian every subject it certified earlier -- and an honest attempt
to do so irreversibly bricks the subject's origin (`ORIGIN_STATUS_INCOMPLETE`, status seal consumed).

Rules involved (each individually "decided"):
  * SPEC-04 §2.1 item 6 (SL-ORIG-002): "Every status-spine and guardianship record MUST match its
    authorized NamePin (name, registration, owner_policy) exactly" -- `seallink-capacity/1.issuer` MUST
    equal `origin.capacity_authority`, which was frozen inside the eternal origin certificate.
  * SPEC-03 §1.2 (SL-IDEN-003): `owner_policy` rotation is a supported operation ("Reserve
    owner_policy rotation for deliberate cold custody transitions").
  * SPEC-05 §4.1/§6 deliberately key `0x0b` breaks and `0x14` logs on `(name, registration)` "so routine
    cold owner_policy rotation on a notary/issuer/release name never breaks historical log entries" --
    the origin authority pins did not get the same treatment.
  * SPEC-04 §2.1 status table: a `status_seal` spend that does not verify is terminal `incomplete`.

Timeline on the reference verifier (person ward, guardians active, majority not reached):
  h=749000  origin/1 anchored; capacity_authority = (id/civil-registry, reg, P1)
  h=749700  registry rotates its cold owner key P1 -> P2 (owner-authored transfer + P2 self-update)
  h=749900  registry signs capacity/1 with its unchanged link.cred key and spends status_seal (0x09)

  CONTROL  no rotation                       -> autonomous (handover completes)
  CASE 1   rotation, capacity.issuer = P1 pin -> ORIGIN_STATUS_INCOMPLETE (name is owned by P2 at h_spend)
  CASE 2   rotation, capacity.issuer = P2 pin -> ORIGIN_STATUS_INCOMPLETE (pin != origin.capacity_authority)
  CASE 3   rotation, registry does nothing    -> ward still verifies, i.e. the origin itself is fine and
                                                 the authority simply can never act again.
The status seal is a single-use UTXO: after CASE 1/2 there is no second attempt.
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
NEW_OWN = rm._kp("poc-registry-own-P2")
P2 = {"kind": "key", "pk": NEW_OWN["comp"]}
TARGET = {"kind": "key", "pk": rm._kp("poc-subject-own")["comp"]}


def rotate_registry_owner(of: dict) -> None:
    """P1 -> P2 at 749700 (authored by P1), then a clean P2 self-update at 749710 (writer-verified again)."""
    rec = of["chain"]["names"]["id/civil-registry"]
    upd = rec["updates"]
    p1 = upd[-1]["owner_policy"]
    cred_x = of["_keys"]["reg_cred"]["xonly"]
    val = sl.jcs_encode({"link": {"cred": cred_x}})   # link.cred is NOT rotated
    spk2 = sl.compile_script_policy(P2)[0]
    t1, t2 = rm._h32("poc-reg-rot-1"), rm._h32("poc-reg-rot-2")
    upd.append({
        "op": "NAME_UPDATE", "txid": t1, "vout": 0, "confirmed_height": 749700, "owner_policy": P2,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/civil-registry", value=val).hex(),
        "prev_input": {"txid": upd[-1]["txid"], "vout": upd[-1]["vout"], "witness_policy": p1, "sighash_bytes": [0x01]},
    })
    upd.append({
        "op": "NAME_UPDATE", "txid": t2, "vout": 0, "confirmed_height": 749710, "owner_policy": P2,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/civil-registry", value=val).hex(),
        "prev_input": {"txid": t1, "vout": 0, "witness_policy": P2, "sighash_bytes": [0x01]},
    })


def add_capacity_and_handover(of: dict, issuer_pin: dict) -> None:
    op = of["origin_bundle"]["origin"]["payload"]
    stat = op["status_seal"]
    cap_p = {
        "basis_sha256": rm._h32("poc-cap-basis"), "genesis": GENESIS, "issued_at": 1795220000,
        "issuer": issuer_pin, "network": "main",
        "next_status_policy": stat["script_policy"], "next_status_vout": 0,
        "origin_id": of["_origin_id"], "status_prev_outpoint": {"txid": stat["txid"], "vout": 0},
        "subject_new_owner_policy": TARGET, "type": "seallink-capacity/1",
    }
    cap = sl.sign_envelope(cap_p, [of["_keys"]["reg_cred"]["sk"]])
    cap_tx = rm._h32("poc-cap-tx")
    txs = of["chain"]["txs"]
    txs[stat["txid"]]["outputs"]["0"]["spent_by_txid"] = cap_tx          # the single-use status seal is consumed
    txs[cap_tx] = {
        "confirmed_height": 749900,
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(),
        "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(stat["script_policy"])}},
    }
    of["origin_bundle"]["capacity_record"] = cap
    leo = of["chain"]["names"]["id/child-leo"]["updates"]
    prev = leo[-1]
    spk = sl.compile_script_policy(TARGET)[0]
    val = sl.jcs_encode({"link": {"grant": of["_keys"]["ward_gr"]["xonly"], "origin": of["_origin_id"]}})
    h1 = rm._h32("poc-handover-1")
    leo.append({"confirmed_height": 749920, "op": "NAME_UPDATE", "owner_policy": TARGET, "txid": h1, "vout": 0,
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/child-leo", value=val).hex(),
                "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": 0, "witness_policy": prev["owner_policy"]}})
    leo.append({"confirmed_height": 749930, "op": "NAME_UPDATE", "owner_policy": TARGET, "txid": rm._h32("poc-handover-2"), "vout": 0,
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=b"id/child-leo", value=val).hex(),
                "prev_input": {"sighash_bytes": [0x01], "txid": h1, "vout": 0, "witness_policy": TARGET}})


def status(of: dict):
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                         trusted_origin_issuer_pins=of["trusted_origin_issuer_pins"],
                         enforce_schemas=True, require_jsonschema=True)
    wst, err = v.verify_origin_and_status(of["origin_bundle"], sv.ChainView(of["chain"]))
    return (wst or {}).get("capacity"), err


def main() -> int:
    base = rm._base_origin_fixture()
    p1_pin = copy.deepcopy(base["origin_bundle"]["origin"]["payload"]["capacity_authority"])
    p2_pin = {**copy.deepcopy(p1_pin), "owner_policy": P2}

    ctl = copy.deepcopy(base)
    add_capacity_and_handover(ctl, base["origin_bundle"]["origin"]["payload"]["issuer"])
    r_ctl = status(ctl)

    c1 = copy.deepcopy(base)
    rotate_registry_owner(c1)
    add_capacity_and_handover(c1, base["origin_bundle"]["origin"]["payload"]["issuer"])   # pin still says P1
    r1 = status(c1)

    c2 = copy.deepcopy(base)
    rotate_registry_owner(c2)
    iss2 = {**copy.deepcopy(base["origin_bundle"]["origin"]["payload"]["issuer"]), "owner_policy": P2}
    add_capacity_and_handover(c2, iss2)                                                    # pin says P2 (truthful)
    r2 = status(c2)

    c3 = copy.deepcopy(base)
    rotate_registry_owner(c3)
    r3 = status(c3)

    print("origin.capacity_authority.owner_policy :", sl.jcs_encode(p1_pin["owner_policy"]).decode())
    print("registry owner_policy after rotation   :", sl.jcs_encode(p2_pin["owner_policy"]).decode())
    print("CONTROL  no rotation, capacity/1 + handover          ->", *r_ctl)
    print("CASE 1   rotated, capacity.issuer pin = P1 (as pinned) ->", *r1)
    print("CASE 2   rotated, capacity.issuer pin = P2 (actual)    ->", *r2)
    print("CASE 3   rotated, authority never acts                 ->", *r3)
    ok = (
        r_ctl == ("autonomous", None)
        and r1 == (None, "ORIGIN_STATUS_INCOMPLETE")
        and r2 == (None, "ORIGIN_STATUS_INCOMPLETE")
        and r3 == ("ward", None)
    )
    print()
    if ok:
        print("After one supported owner_policy rotation the certifying authority can never again produce a valid")
        print("capacity/1 (same for end/1, guardian/1, guardian-roster/1): no pin satisfies both the frozen origin")
        print("pin and the live chain. Trying anyway spends the single-use status seal -> origin bricked for good.")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
