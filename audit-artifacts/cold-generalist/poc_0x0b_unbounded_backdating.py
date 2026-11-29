#!/usr/bin/env python3
"""PoC F-02: `0x0b KEY_COMPROMISE_BREAK` has no lower bound on `h_c` -> one 50-byte frame retroactively
and durably voids everything ever signed under a role policy, including concluded bilateral contracts.

Rules involved:
  * SPEC-05 §4.1 item 4 (SL-CONT-009): the frame embeds `h_c_le64 (<= inclusion_height)`; anchors at
    `h_anchor >= h_c` "durably refuse CRED_ISSUER_CLOSED (for eternal, revocable, and log_tracked
    credentials, notary acts, release records, AND both historical and live-tip ward grant approvals)".
    The only bound anywhere in prose, registry (`registry/opreturn-actions.json`), or code
    (`tools/seallink_verifier.py` resolve_name: `dec["h_c"] > int(uh_conf)`) is the UPPER bound.
  * SPEC-04 §2.1 item 7: an origin certificate is "eternal", "provided h_origin < h_c".
  * SPEC-05 §2.3 (SL-CONT-005) / SPEC-00 SL-ARCH-004: "Contract termination rules derive exclusively
    from the contract seal script" -- a `both_of_2` seal means neither party can end the contract alone.

Demonstrated on the reference verifier:
  A. Origin issuer (civil registry) publishes ONE owner-authored 0x0b with h_c = 0 long after issuance:
     a healthy ward origin flips to CRED_ISSUER_CLOSED and a durable role closure is journaled. The
     same frame kills every origin / capacity / guardian record ever signed under that `link.cred`
     policy (the check is policy-scoped, not document-scoped). Control: h_c = h_origin + 1 keeps it alive.
  B. A named contract party publishes a backdated 0x0b(role="grant") AFTER the contract was anchored:
     its own assent at h_anchor is retroactively CRED_ISSUER_CLOSED although the `both_of_2`
     ("both_together") contract seal is untouched -> unilateral, seal-independent contract repudiation.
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


def append_break(name_rec: dict, name: str, registration: dict, owner_pol: dict, role: str,
                 compromised_policy: dict, h_c: int, height: int, new_value: dict, label: str) -> None:
    """Append one owner-authored (SIGHASH_ALL) OP_NAME_UPDATE carrying a 50-byte 0x0b frame."""
    prev = name_rec["updates"][-1]
    brk = {
        "compromised_policy": compromised_policy, "genesis": GENESIS, "h_c": h_c,
        "issuer": {"name": name, "registration": registration},
        "name_input": {"txid": prev["txid"], "vout": prev["vout"]},
        "role": role, "type": "seallink-credential-break/1",
    }
    spk = sl.compile_script_policy(owner_pol)[0]
    name_rec["updates"].append({
        "op": "NAME_UPDATE", "txid": rm._h32(label), "vout": 0, "confirmed_height": height,
        "owner_policy": copy.deepcopy(owner_pol),
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=sl.jcs_encode(new_value)).hex(),
        "prev_input": {"txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(owner_pol), "sighash_bytes": [0x01]},
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), 0x00, h_c=h_c).hex(),
    })


def part_a() -> bool:
    of = rm._base_origin_fixture()
    pins = of["trusted_origin_issuer_pins"]
    reg_pin = pins[0]
    cred_pol = {"m": 1, "pks": [of["_keys"]["reg_cred"]["xonly"]]}
    new_val = {"link": {"cred": rm._kp("poc-reg-cred-new")["xonly"]}}

    def verdict(h_c: int | None, with_journal: bool = False):
        ch = copy.deepcopy(of["chain"])
        if h_c is not None:
            append_break(ch["names"]["id/civil-registry"], "id/civil-registry", reg_pin["registration"],
                         reg_pin["owner_policy"], "cred", cred_pol, h_c, 750050, new_val, f"poc-reg-0x0b-{h_c}")
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                             trusted_origin_issuer_pins=pins, enforce_schemas=True, require_jsonschema=True)
        j = sv.FencedJournal.from_dict({"journal_id": rm._h32("poc-0b-journal")}) if with_journal else None
        wst, err = v.verify_origin_and_status(of["origin_bundle"], sv.ChainView(ch), journal=j)
        return (wst or {}).get("capacity"), err, j

    h_origin = of["chain"]["txs"][of["origin_bundle"]["origin_anchor_txid"]]["confirmed_height"]
    base = verdict(None)
    late = verdict(h_origin + 1)
    zero = verdict(0, with_journal=True)
    print(f"[A] origin anchored at h_origin={h_origin}; 0x0b update confirmed at 750050 (1050 blocks later)")
    print("[A] no 0x0b                         ->", base[0], base[1])
    print(f"[A] 0x0b h_c={h_origin + 1} (after origin)   ->", late[0], late[1])
    print("[A] 0x0b h_c=0 (backdated to genesis) ->", zero[0], zero[1])
    closures = list(zero[2].closures.values()) if zero[2] is not None else []
    for c in closures:
        subj = c.get("subject", {})
        print("[A] durable journal closure:", c.get("cause"), {k: subj.get(k) for k in ("subject_kind", "role", "cutoff_height", "name")})
    return base[:2] == ("ward", None) and late[:2] == ("ward", None) and zero[1] == "CRED_ISSUER_CLOSED" and bool(closures)


def part_b() -> bool:
    fx = rm._base_invocation_fixture()
    alice_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    a_gr = fx["_keys"]["alice_gr"]
    b_gr = fx["_keys"]["agent_req"]
    sa, sb = rm._kp("poc-cseal-a"), rm._kp("poc-cseal-b")
    seal_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(sa["comp"], sb["comp"])}
    contract = {
        "clause_commitments": [sl.clause_commit(rm._h32("poc-c0"), {"text": "12-month lease"})],
        "contract_salt": rm._h32("poc-csalt"), "genesis": GENESIS, "network": "main",
        "parties": [
            {"name_pin": alice_pin, "party_id": "landlord", "role": "landlord", "signing_policy": {"m": 1, "pks": [a_gr["xonly"]]}},
            {"party_id": "tenant", "role": "tenant", "signing_policy": {"m": 1, "pks": [b_gr["xonly"]]}},
        ],
        "profile": "org.seallink/lease-v1",
        "seal": {"script_policy": seal_pol, "txid": rm._h32("poc-cseal-tx"), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 790000, "not_before_height": 749000},
    }
    cid = sl.object_id(contract)
    anchor_h, anchor_t = 749600, 1795220100
    assent = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": GENESIS, "issued_at": 1795220000, "network": "main",
        "nonce": rm._h32("poc-ca-1"), "party_id": "landlord", "party_name": "id/alice", "party_role": "landlord",
        "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }, [a_gr["sk"]])

    def verdict(h_c: int | None):
        ch = copy.deepcopy(fx["chain"])
        ch["txs"][rm._h32("poc-cseal-tx")] = {"confirmed_height": 749500, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
        if h_c is not None:
            new_val = {"link": {"grant": rm._kp("poc-alice-gr-new")["xonly"]}, "m": {"h": sl.content_addr(fx["_alice_man"]), "s": 1}}
            append_break(ch["names"]["id/alice"], "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], "grant",
                         {"m": 1, "pks": [a_gr["xonly"]]}, h_c, 750005, new_val, f"poc-alice-0x0b-{h_c}")
        v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, operator_min_depth=1,
                             enforce_schemas=True, require_jsonschema=True)
        r = v.verify_assent(assent, contract, None, sv.ChainView(ch), anchor_time=anchor_t, anchor_height=anchor_h)
        seal_out = ch["txs"][rm._h32("poc-cseal-tx")]["outputs"]["0"]
        return r.verdict, r.refusal_code, "spent_by_txid" in seal_out

    base = verdict(None)
    back = verdict(0)
    print(f"[B] contract anchored at h_anchor={anchor_h}, seal = both_of_2 ('both_together'); 0x0b confirmed at 750005")
    print("[B] landlord assent @h_anchor, no 0x0b            ->", base[0], base[1], "| seal spent:", base[2])
    print("[B] landlord assent @h_anchor, own 0x0b h_c=0     ->", back[0], back[1], "| seal spent:", back[2])
    return base[:2] == ("ADMIT", None) and back[:2] == ("REFUSE", "CRED_ISSUER_CLOSED") and back[2] is False


def main() -> int:
    a = part_a()
    print()
    b = part_b()
    print()
    if a and b:
        print("h_c is bounded only from above. A single owner-authored frame (or anyone who later obtains / buys the")
        print("name-owner key) durably erases 'eternal' origins and lets a contract party void a concluded")
        print("both-together contract without touching the contract seal.")
        print("RESULT: CONFIRMED")
        return 0
    print("RESULT: NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
