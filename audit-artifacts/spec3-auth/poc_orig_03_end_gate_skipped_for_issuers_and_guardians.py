#!/usr/bin/env python3
"""
PoC ORIG-03 (MEDIUM) — `SUBJECT_ENDED` and "binding superseded" are NOT enforced for secondary
actors: role issuers (`link.cred` — same helper serves `notary` / `release`) and approving
guardians. The universal origin/end gate `_verify_rebound_pin` is invoked there without
`enforce_origin_if_bound`, so it returns "ok" unless the name happens to carry a `0x13`.

 (A) An origin-certified issuer whose `seallink-end/1` is confirmed (dissolved organisation / dead
     person) keeps issuing brand-new credentials — anchored AFTER the end — that verify `ADMIT`,
     even when the verifier is handed the issuer's origin bundle containing the end record.
 (B) An origin binding superseded by a promoted `0x0c` recovery (old keys lost/stolen) keeps
     issuing admissible credentials under the OLD name pin.
 (C) A guardian whose own origin has ended still has their slot approval counted towards the
     ward's quorum.

Normative text
  * SPEC-04 §5.1 `SL-ORIG-012` (spec/SPEC-04-origin-and-guardianship.md:189): `seallink-end/1`
    "permanently closes all guardianship slots and refuses all future admission (`SUBJECT_ENDED`)".
  * SPEC-04 §6 state table (line 215): after promotion "`B_k` permanently superseded
    (`ORIGIN_BINDING_INVALID`)".
  * SPEC-04 §3.1 item 4 (line 84): "Only an `autonomous` actor MAY hold a guardianship slot."
  * vectors/RUNNERS.md §3.2 (line 95): `verify_credential` / `verify_notary_act` /
    `verify_release` ...: "`SUBJECT_ENDED` and active binding still checked" -> `SUBJECT_ENDED` /
    `ORIGIN_UNVERIFIED`.
  * SPEC-06 §4 step 6d (spec/SPEC-06-grants-and-delegation.md:145): closed "credential, origin,
    guardian slot" -> `SUBJECT_ENDED` / `GUARDIAN_INACTIVE`.

Verifier (tools/seallink_verifier.py)
  * `_verify_rebound_pin` l.2531-2536: `if not rebs and not (enforce_origin_if_bound and ...): return None`.
  * `verify_issuer_role_at_height` l.2581 calls it WITHOUT `enforce_origin_if_bound`
    (compare `verify_set_entry` l.2812-2820 and `verify_statement` l.8570-8578 which pass `True`).
  * `verify_ward_approvals` l.5585-5590 calls it only `if gnrec.get("_voluntary_rebinds")`.

Attacker: whoever holds the role key of the ended / recovered-away name (heir, former operator,
thief) — only keys they already hold; all chain facts are ordinary `0x09` anchors.

Controls
  * POSITIVE: the same issuer/guardian while alive -> `ADMIT`.
  * NEGATIVE: the SAME ended issuer signing a `seallink-statement/1` -> `SUBJECT_ENDED`;
    `verify_origin_and_status` asserting the superseded binding -> `ORIGIN_BINDING_INVALID`;
    a guardian whose slot seal is spent -> `GUARDIAN_INACTIVE`; a statement signed by the ended
    guardian himself -> `SUBJECT_ENDED` (the verifier does refuse the nearest attacks it gates).

Exit status: 0 iff (A), (B) and (C) reproduce while all controls behave as stated.
"""

from __future__ import annotations

import copy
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
H_END = 749900
H_CRED = 750000  # credential anchor height, strictly after H_END / after recovery promotion


def verifier(fx: dict[str, Any]) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network="main", pinned_genesis=G, trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"],
        enforce_schemas=True, require_jsonschema=True,
    )


def cv(fx: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView(copy.deepcopy(fx["chain"]))


def add_autonomous_origin(
    fx: dict[str, Any], name: str, tag: str, *, origin_class: str, owner_pol: dict[str, Any] | None = None,
    reg: dict[str, Any] | None = None, grant_xonly: str | None = None,
) -> dict[str, Any]:
    """Trusted-issuer origin WITHOUT guardian_policy (autonomous from h_origin), bound by 0x0c to `name`."""
    reg_cred = fx["_keys"]["reg_cred"]
    issuer_pin = fx["origin_bundle"]["origin"]["payload"]["issuer"]
    own, gr, cr = rm._kp(f"orig03-{tag}-own"), rm._kp(f"orig03-{tag}-gr"), rm._kp(f"orig03-{tag}-cr")
    owner_pol = owner_pol or {"kind": "key", "pk": own["comp"]}
    bs_pol = {"kind": "key", "pk": rm._kp(f"orig03-{tag}-bseal")["comp"]}
    ss_pol = {"kind": "key", "pk": rm._kp(f"orig03-{tag}-sseal")["comp"]}
    op = {
        "binding_seal": {"script_policy": bs_pol, "txid": rm._h32(f"orig03-{tag}-bseal-tx"), "vout": 0},
        "claims": {"intended_name": name, "intended_owner_policy": owner_pol},
        "genesis": G, "issuer": issuer_pin, "name_recovery": {"mode": "none"}, "network": "main",
        "origin_class": origin_class, "request_sha256": rm._h32(f"orig03-{tag}-req"),
        "status_seal": {"script_policy": ss_pol, "txid": rm._h32(f"orig03-{tag}-sseal-tx"), "vout": 0},
        "subject_initial_key": rm._kp(f"orig03-{tag}-init")["xonly"], "type": "seallink-origin/1",
    }
    env = sl.sign_envelope(op, [reg_cred["sk"]])
    oid = sl.object_id(op)
    reg = reg or {"txid": rm._h32(f"orig03-{tag}-reg"), "vout": 0}
    binding = {
        "binding_mode": "initial", "genesis": G, "name": name, "network": "main", "origin_id": oid,
        "owner_policy": owner_pol, "registration": reg, "seq": 1, "type": "seallink-name-binding/1",
    }
    h_origin, h_fu, h_bind = 748550, 748560, 748570
    atx, btx = rm._h32(f"orig03-{tag}-anchor"), rm._h32(f"orig03-{tag}-bind")
    ch = fx["chain"]
    link = {"cred": cr["xonly"], "grant": grant_xonly or gr["xonly"], "origin": oid}
    ch["names"][name] = sv.make_name_history(name, reg, owner_pol, {"link": link}, first_height=h_fu, update_height=h_fu + 5)
    ch["txs"][atx] = {"confirmed_height": h_origin, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(env)).hex(), "outputs": {}}
    ch["txs"][op["binding_seal"]["txid"]] = {
        "confirmed_height": h_origin, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(bs_pol), "spent_by_txid": btx}},
    }
    ch["txs"][btx] = {
        "confirmed_height": h_bind, "inputs": [sv.make_segwit_input(op["binding_seal"]["txid"], 0)],
        "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(binding)).hex(), "outputs": {},
    }
    ch["txs"][op["status_seal"]["txid"]] = {"confirmed_height": h_origin, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(ss_pol)}}}
    bundle = {"origin": env, "origin_anchor_txid": atx, "name_binding": binding, "name_binding_txid": btx}
    return {"bundle": bundle, "oid": oid, "op": op, "tag": tag, "gr": gr, "cr": cr,
            "pin": {"name": name, "owner_policy": owner_pol, "registration": reg}}


def end_origin(fx: dict[str, Any], ao: dict[str, Any], reason: str) -> None:
    """End authority (origin issuer) terminally spends status_seal with 0x09 committing seallink-end/1 at H_END."""
    op = ao["op"]
    ep = {
        "basis_sha256": rm._h32(f"orig03-{ao['tag']}-end-basis"), "genesis": G, "issued_at": 1795000000,
        "issuer": op["issuer"], "network": "main", "origin_id": ao["oid"], "reason": reason,
        "status_prev_outpoint": {"txid": op["status_seal"]["txid"], "vout": 0}, "type": "seallink-end/1",
    }
    end_env = sl.sign_envelope(ep, [fx["_keys"]["reg_cred"]["sk"]])
    etx = rm._h32(f"orig03-{ao['tag']}-end-tx")
    fx["chain"]["txs"][op["status_seal"]["txid"]]["outputs"]["0"]["spent_by_txid"] = etx
    fx["chain"]["txs"][etx] = {
        "confirmed_height": H_END, "inputs": [sv.make_segwit_input(op["status_seal"]["txid"], 0)],
        "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(end_env)).hex(), "outputs": {},
    }
    ao["bundle"]["end_record"] = end_env


def make_credential(fx: dict[str, Any], issuer_pin: dict[str, Any], cred_kp: dict[str, Any], lifecycle: str, tag: str) -> tuple[dict[str, Any], str]:
    cp: dict[str, Any] = {
        "claim_commitments": {"verified": sl.clause_commit(rm._h32("orig03-cs"), {"verified": True})},
        "claims": {"verified": True}, "credential_kind": "subject-claim", "genesis": G, "issued_at": 1795220000,
        "issuer": {**issuer_pin, "role_policy": {"m": 1, "pks": [cred_kp["xonly"]]}}, "lifecycle": lifecycle,
        "network": "main", "not_before_height": 749000, "not_after_height": 760000,
        "subject": {"key": rm._kp("orig03-subj")["xonly"], "mode": "key"}, "type": "seallink-credential/1",
    }
    if lifecycle == "revocable":
        seal_pol = {"kind": "key", "pk": rm._kp(f"orig03-cseal-{tag}")["comp"]}
        cp["revocation_seal"] = {"script_policy": seal_pol, "txid": rm._h32(f"orig03-cseal-tx-{tag}"), "vout": 0}
        fx["chain"]["txs"][cp["revocation_seal"]["txid"]] = {
            "confirmed_height": H_CRED - 1, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}},
        }
    env = sl.sign_envelope(cp, [cred_kp["sk"]])
    atx = rm._h32(f"orig03-cred-anchor-{tag}")
    fx["chain"]["txs"][atx] = {"confirmed_height": H_CRED, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(env)).hex(), "outputs": {}}
    return env, atx


def cred_verdict(fx: dict[str, Any], env: dict[str, Any], atx: str, issuer_bundle: dict[str, Any] | None) -> str:
    r = verifier(fx).verify_credential(env, atx, cv(fx), issuer_origin_bundle=issuer_bundle)
    return r.refusal_code or r.verdict


def statement_verdict(fx: dict[str, Any], ao: dict[str, Any]) -> str:
    now = fx["chain"]["now"]
    peer = {"name": "id/civil-registry", "owner_policy": fx["trusted_origin_issuer_pins"][0]["owner_policy"],
            "registration": fx["trusted_origin_issuer_pins"][0]["registration"]}
    p = {"genesis": G, "issuer": ao["pin"], "network": "main", "not_after": now + 600, "not_before": now, "seq": 1,
         "statement_kind": "identity-link", "subject": {"peer": peer, "relation": "member-of", "roles": ["x"]},
         "type": "seallink-statement/1"}
    r = verifier(fx).verify_statement(sl.sign_envelope(p, [ao["gr"]["sk"]]), cv(fx), origin_bundle=ao["bundle"])
    return r.refusal_code or r.verdict


def origin_verdict(fx: dict[str, Any], bundle: dict[str, Any]) -> str:
    st, err = verifier(fx).verify_origin_and_status(bundle, cv(fx))
    return err or f"{st['capacity']}:{st['binding']['name']}"


# ---------------------------------------------------------------- (C) helpers: ward with 2 active guardians
def activate_slot2(fx: dict[str, Any]) -> None:
    wop = fx["origin_bundle"]["origin"]["payload"]
    g2_own, g2_seal, g2_gr = rm._kp("o-g2-own"), rm._kp("orig03-g2-seal"), fx["_keys"]["g2_gr"]
    g2_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    act2 = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(fx["_keys"]["disp"]["comp"], g2_seal["comp"])}
    rec_p = {
        "active_policy": act2, "active_vout": 0, "activation_mode": "initial", "genesis": G, "guardian": g2_pin,
        "issuer": wop["issuer"], "network": "main", "origin_id": fx["_origin_id"],
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 1, "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": fx["_maj_unix"]}, "type": "seallink-guardian/1",
    }
    rec = sl.sign_envelope(rec_p, [fx["_keys"]["reg_cred"]["sk"]])
    ass = sl.sign_envelope({
        "expires_at": 1795400000, "genesis": G, "issued_at": 1795220000, "network": "main", "nonce": rm._h32("orig03-g2a"),
        "party_id": "slot-2", "party_name": "id/parent-b", "party_role": "guardian", "target_id": sl.object_id(rec_p),
        "target_type": "seallink-guardian/1", "type": "seallink-assent/1"}, [g2_gr["sk"]])
    tx = rm._h32("orig03-g2-0x12")
    fx["chain"]["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin["registration"], g2_pin["owner_policy"], {"link": {"grant": g2_gr["xonly"]}}, first_height=748000, update_height=748600)
    fx["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = tx
    fx["chain"]["txs"][tx] = {"confirmed_height": 749020, "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(rec)).hex(),
                              "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(act2)}}}
    fx["origin_bundle"]["guardian_records"].append(rec)
    fx["origin_bundle"]["guardian_assents"].append(ass)
    fx["origin_bundle"]["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin, "salt_hex": rm._h32("salt-g2")}


def ward_assent(fx: dict[str, Any]) -> dict[str, Any]:
    p = {
        "expires_at": 1795400000, "genesis": G,
        "guardian_context": {"event_class": "contract_assent", "origin_id": fx["_origin_id"], "revision": 1, "ward_name": "id/child-leo"},
        "issued_at": 1795220000, "network": "main", "nonce": rm._h32("orig03-wa"), "party_id": "student-1",
        "party_name": "id/child-leo", "party_role": "student_ward", "target_id": sl.object_id(fx["contract"]),
        "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }
    return sl.sign_guardian_envelope(p, [
        {"guardian_name": "id/parent-a", "revision": 1, "signers": [fx["_keys"]["g1_gr"]["sk"]], "slot": 1},
        {"guardian_name": "id/parent-b", "revision": 1, "signers": [fx["_keys"]["g2_gr"]["sk"]], "slot": 2},
    ])


def guardian_scenario(*, origin_bound: bool, ended: bool, halted: bool = False) -> tuple[dict[str, Any], dict[str, Any] | None]:
    fx = rm._base_origin_fixture()
    activate_slot2(fx)
    ao = None
    if origin_bound:
        g1 = fx["origin_bundle"]["guardian_records"][0]["payload"]["guardian"]
        ao = add_autonomous_origin(fx, "id/parent-a", "g1", origin_class="person", owner_pol=g1["owner_policy"],
                                   reg=g1["registration"], grant_xonly=fx["_keys"]["g1_gr"]["xonly"])
        if ended:
            end_origin(fx, ao, "death")
    if halted:  # disposer fast-halts slot 1: active seal spent, recreated as vacant at vout 0
        g1_init = rm._h32("og1-init-0x12")
        halt_tx = rm._h32("orig03-g1-halt")
        vac_spk = fx["chain"]["txs"][rm._h32("os2-vac")]["outputs"]["0"]["script_pubkey_hex"]
        fx["chain"]["txs"][g1_init]["outputs"]["0"]["spent_by_txid"] = halt_tx
        fx["chain"]["txs"][halt_tx] = {"confirmed_height": 750000, "outputs": {"0": {"script_pubkey_hex": vac_spk}}}
    return fx, ao


def assent_verdict(fx: dict[str, Any], ao: dict[str, Any] | None) -> str:
    obs = {ao["oid"]: ao["bundle"], fx["_origin_id"]: fx["origin_bundle"]} if ao else None
    r = verifier(fx).verify_assent(ward_assent(fx), fx["contract"], fx["origin_bundle"], cv(fx), origin_bundles_by_oid=obs)
    return r.refusal_code or r.verdict


def main() -> int:
    ok = True
    vuln: list[bool] = []

    def expect(label: str, got: str, want: str) -> None:
        nonlocal ok
        good = got == want
        ok = ok and good
        print(f"  [{'ok ' if good else 'BAD'}] {label:78s} observed={got}")

    def attack(label: str, got: str, spec: str) -> None:
        vuln.append(got == "ADMIT")
        print(f"  [{'VULN' if got == 'ADMIT' else 'safe'}] {label:78s} observed={got}   spec-expected={spec}")

    # ------------------------------------------------------------- (A) ended origin-certified issuer
    print(f"(A) origin-certified issuer id/acme; seallink-end/1 confirmed @{H_END}; credentials anchored @{H_CRED}")
    fx = rm._base_origin_fixture()
    ao = add_autonomous_origin(fx, "id/acme", "acme", origin_class="organization")
    expect("POSITIVE: issuer alive — origin status", origin_verdict(fx, ao["bundle"]), "autonomous:id/acme")
    for lc in ("revocable", "eternal"):
        env, atx = make_credential(fx, ao["pin"], ao["cr"], lc, f"alive-{lc}")
        expect(f"POSITIVE: issuer alive — {lc} credential", cred_verdict(fx, env, atx, ao["bundle"]), "ADMIT")
    expect("POSITIVE: issuer alive — statement by same issuer", statement_verdict(fx, ao), "ADMIT")

    fx = rm._base_origin_fixture()
    ao = add_autonomous_origin(fx, "id/acme", "acme", origin_class="organization")
    end_origin(fx, ao, "dissolution")
    expect("NEGATIVE: issuer ended — origin status", origin_verdict(fx, ao["bundle"]), "SUBJECT_ENDED")
    expect("NEGATIVE: issuer ended — statement by same issuer", statement_verdict(fx, ao), "SUBJECT_ENDED")
    for lc in ("revocable", "eternal"):
        env, atx = make_credential(fx, ao["pin"], ao["cr"], lc, f"ended-{lc}")
        attack(f"ATTACK: {lc} credential issued AFTER the end (issuer end bundle supplied)", cred_verdict(fx, env, atx, ao["bundle"]), "SUBJECT_ENDED")
        attack(f"ATTACK: {lc} credential issued AFTER the end (no bundle)", cred_verdict(fx, env, atx, None), "SUBJECT_ENDED / ORIGIN_UNVERIFIED")

    # ------------------------------------------------------------- (B) superseded binding keeps issuing
    print("\n(B) origin binding B_1 (id/child-leo) superseded by promoted 0x0c recovery to id/leo-2 @749344")
    fx = rm._base_origin_fixture()
    nb = fx["origin_bundle"]["name_binding"]
    old_cred = rm._kp("orig03-b1-cred")
    fx["chain"]["names"][nb["name"]] = sv.make_name_history(
        nb["name"], nb["registration"], nb["owner_policy"],
        {"link": {"cred": old_cred["xonly"], "origin": fx["_origin_id"]}}, first_height=749005, update_height=749015)
    b1_pin = {"name": nb["name"], "owner_policy": nb["owner_policy"], "registration": nb["registration"]}
    expect("POSITIVE: before any recovery — origin status", origin_verdict(fx, fx["origin_bundle"]), "ward:id/child-leo")
    env0, atx0 = make_credential(fx, b1_pin, old_cred, "revocable", "pre-recovery")
    expect("POSITIVE: before any recovery — revocable credential by B_1 pin", cred_verdict(fx, env0, atx0, fx["origin_bundle"]), "ADMIT")
    rs = fx["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    new_pol = {"kind": "key", "pk": rm._kp("orig03-b2-owner")["comp"]}
    new_reg = {"txid": rm._h32("orig03-b2-reg"), "vout": 0}
    b2 = {"binding_mode": "recovery", "genesis": G, "name": "id/leo-2", "network": "main", "next_recovery_policy": fx["_rec_pol"],
          "next_recovery_vout": 0, "origin_id": fx["_origin_id"], "owner_policy": new_pol, "registration": new_reg, "seq": 2,
          "supersedes_binding_id": sl.object_id(nb), "type": "seallink-name-binding/1"}
    rtx = rm._h32("orig03-b2-rtx")
    fx["chain"]["txs"][rs["txid"]]["outputs"]["0"]["spent_by_txid"] = rtx
    fx["chain"]["txs"][rtx] = {"confirmed_height": 749200, "inputs": [sv.make_segwit_input(rs["txid"], rs["vout"])],
                               "opreturn_hex": sl.encode_opreturn(0x0C, sl.object_id(b2)).hex(),
                               "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(fx["_rec_pol"])}}}
    fx["chain"]["names"]["id/leo-2"] = sv.make_name_history("id/leo-2", new_reg, new_pol, {"link": {"origin": fx["_origin_id"]}}, first_height=749190, update_height=749202)
    fx["chain"]["block_times"] = {"749344": fx["_maj_unix"] - 5000}
    fx["origin_bundle"]["recovery_bindings"] = [b2]
    expect("NEGATIVE: origin status — active binding is the recovered name", origin_verdict(fx, fx["origin_bundle"]), "ward:id/leo-2")
    st_old, err_old = verifier(fx).verify_origin_and_status(fx["origin_bundle"], cv(fx), assert_binding_id=sl.object_id(nb))
    expect("NEGATIVE: origin status asserting OLD binding id", err_old or "ADMIT", "ORIGIN_BINDING_INVALID")
    for lc in ("revocable", "eternal"):
        env, atx = make_credential(fx, b1_pin, old_cred, lc, f"superseded-{lc}")
        attack(f"ATTACK: {lc} credential by OLD pin anchored after supersession (bundle supplied)", cred_verdict(fx, env, atx, fx["origin_bundle"]), "ORIGIN_BINDING_INVALID")

    # ------------------------------------------------------------- (C) ended guardian still approves
    print("\n(C) ward id/child-leo needs 2-of-2 for contract_assent; guardian #1 (id/parent-a) is origin-certified")
    fx, ao = guardian_scenario(origin_bound=True, ended=False)
    expect("POSITIVE: guardian #1 alive (origin autonomous) — ward assent", assent_verdict(fx, ao), "ADMIT")
    fx, ao = guardian_scenario(origin_bound=True, ended=False, halted=True)
    expect("NEGATIVE: guardian #1 slot seal spent (fast halt) — ward assent", assent_verdict(fx, ao), "GUARDIAN_INACTIVE")
    fx, ao = guardian_scenario(origin_bound=True, ended=True)
    assert ao is not None
    expect("NEGATIVE: guardian #1 own origin status after end/1", origin_verdict(fx, ao["bundle"]), "SUBJECT_ENDED")
    ao_stmt = {**ao, "gr": fx["_keys"]["g1_gr"]}
    expect("NEGATIVE: statement signed by the ended guardian himself", statement_verdict(fx, ao_stmt), "SUBJECT_ENDED")
    attack("ATTACK: ward assent approved with the ENDED guardian's key (bundles supplied)", assent_verdict(fx, ao), "SUBJECT_ENDED / GUARDIAN_INACTIVE")
    attack("ATTACK: same, no guardian bundle presented", assent_verdict(fx, None), "ORIGIN_UNVERIFIED / GUARDIAN_INACTIVE")

    reproduced = ok and all(vuln)
    print("\nRESULT:", "VULNERABLE — ended / superseded origin-certified actors still admitted as issuer and guardian" if reproduced else "not reproduced")
    return 0 if reproduced else 1


if __name__ == "__main__":
    sys.exit(main())
