"""Pure public-API fixture helpers for Surface S3 Phase-2 verification.

ZERO private _helper() calls on seallink_verifier / seallink_ref, ZERO monkey-patching,
strict Draft 2020-12 jsonschema active on both objects and ChainViewSnapshot.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

WT = Path(__file__).resolve().parents[3]
if str(WT / "tools") not in sys.path:
    sys.path.insert(0, str(WT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema MUST be active!"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_T = 1700000000
DER_SIG_ALL = "300602010102010101"  # canonical minimal DER + SIGHASH_ALL (0x01)


def h32(label: str) -> str:
    return sl.sha256(f"p2-s3:{label}".encode("utf-8")).hex()


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"p2-s3-key:{label}")
    comp = sl.compressed_pubkey(sk)
    if isinstance(comp, (bytes, bytearray)):
        comp = comp.hex()
    xonly = sl.xonly_pubkey(sk)
    if isinstance(xonly, (bytes, bytearray)):
        xonly = xonly.hex()
    owner_pol = {"kind": "key", "pk": comp}
    role_pol = {"m": 1, "pks": [xonly]}
    return {
        "sk": sk,
        "comp": comp,
        "xonly": xonly,
        "owner_pol": owner_pol,
        "role_pol": role_pol,
        "spk_hex": sl.compile_script_policy(owner_pol)[0].hex(),
    }


def spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def policy_input(
    prev_txid: str,
    prev_vout: int,
    policy: dict[str, Any],
    *,
    sighash: int = 1,
    branch: str = "a",
    sequence: int = 0xFFFFFFFF,
) -> dict[str, Any]:
    """Construct a Witness Profile W (or chosen sighash) input for a ScriptPolicy."""
    spk, ws = sl.compile_script_policy(policy)
    sig = f"3006020101020101{sighash:02x}"
    kind = policy["kind"]
    if kind == "key":
        wit = [sig, policy["pk"]]
    elif kind == "multisig":
        wit = [""] + [sig] * int(policy["m"]) + [ws.hex()]
    elif kind == "branch":
        tpl = policy["template"]
        keys = policy["keys"]
        if tpl == "both_of_2":
            if isinstance(keys["a"], str) and isinstance(keys["b"], str):
                wit = ["", sig, sig, ws.hex()]
            else:
                sb = [sig] if isinstance(keys["b"], str) else [""] + [sig] * int(keys["b"]["m"])
                sa = [sig] if isinstance(keys["a"], str) else [""] + [sig] * int(keys["a"]["m"])
                wit = sb + sa + [ws.hex()]
        elif tpl == "either_of_2":
            if isinstance(keys["a"], str) and isinstance(keys["b"], str):
                wit = ["", sig, ws.hex()]
            else:
                sel = "01" if branch == "a" else ""
                br = keys["a"] if branch == "a" else keys["b"]
                s_items = [sig] if isinstance(br, str) else [""] + [sig] * int(br["m"])
                wit = s_items + [sel, ws.hex()]
        else:
            raise ValueError(f"unsupported branch template in helper: {tpl}")
    else:
        raise ValueError(f"unsupported policy kind: {kind}")
    return {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "sequence": sequence,
        "witness": wit,
        "prevout_script_pubkey_hex": spk.hex(),
    }


def bhash(height: int) -> str:
    return h32(f"blk-{height}")


def make_chain(
    *,
    tip_h: int = 750500,
    tip_time: int | None = None,
    credible_utc: list[int] | None = None,
    tip_mtp: int | None = None,
) -> dict[str, Any]:
    now = BASE_T + (tip_h - 749000) * 600 if tip_time is None else tip_time
    mtp = now - 60 if tip_mtp is None else tip_mtp
    th = bhash(tip_h)
    ch: dict[str, Any] = {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": tip_h,
        "tip_hash": th,
        "tip_header_time": now - 30,
        "tip_first_sight": now - 20,
        "tip_median_time_past": mtp,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_persisted",
        "credible_utc_interval": credible_utc if credible_utc is not None else [now - 30, now + 30],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": th, "height": tip_h, "now": now - 5},
            "end": {"hash": th, "height": tip_h, "now": now},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": th},
            {"id": "peer-2", "healthy": True, "height": tip_h, "hash_at_tip": th},
        ],
        "blocks": {th: tip_h},
        "block_times": {str(tip_h): mtp},
        "txs": {},
        "absent_txids": [],
        "names": {},
    }
    return ch


def ensure_block(ch: dict[str, Any], h: int, bt: int | None = None) -> tuple[str, int]:
    bh = bhash(h)
    ch["blocks"][bh] = h
    if bt is None:
        if str(h) in ch["block_times"]:
            bt = ch["block_times"][str(h)]
        else:
            bt = BASE_T + (h - 749000) * 600
    ch["block_times"][str(h)] = bt
    return bh, bt


def add_tx(
    ch: dict[str, Any],
    txid: str,
    *,
    height: int | None = None,
    in_mempool: bool = False,
    bt: int | None = None,
    version: int = 2,
    inputs: list[dict[str, Any]] | None = None,
    outputs: dict[str, dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
    opreturn_vout: str | None = None,
) -> dict[str, Any]:
    outs = copy.deepcopy(outputs) if outputs is not None else {}
    if opreturn_hex is not None:
        if opreturn_vout is None:
            vk = "0"
            while vk in outs:
                vk = str(int(vk) + 1)
        else:
            vk = opreturn_vout
        outs[vk] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "version": version,
        "inputs": inputs if inputs is not None else [policy_input(h32(f"fee-{txid}"), 0, kp(f"fee-{txid}")["owner_pol"])],
        "outputs": outs,
    }
    if height is not None:
        bh, b_t = ensure_block(ch, height, bt)
        tx["confirmed_height"] = height
        tx["block_hash"] = bh
        tx["block_time"] = b_t
    elif in_mempool:
        tx["in_mempool"] = True
    ch["txs"][txid] = tx
    return tx


def add_name_lineage(
    ch: dict[str, Any],
    name: str,
    fu_txid: str,
    owner_pol: dict[str, Any],
    fu_val: dict[str, Any],
    *,
    fu_height: int,
    fu_bt: int | None = None,
    self_funded: bool = True,
    fu_owner_override: dict[str, Any] | None = None,
    fu_extra_outputs: dict[str, dict[str, Any]] | None = None,
    fu_opreturn_hex: str | None = None,
    store_under_registrations: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    bh, b_t = ensure_block(ch, fu_height, fu_bt)
    spk_b, _ = sl.compile_script_policy(owner_pol)
    rand_b = bytes.fromhex(h32(f"rand-{name}-{fu_txid}")[:40])
    out_hex = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        spk_b,
        name=name.encode("utf-8"),
        rand=rand_b,
        value=sl.jcs_encode(fu_val),
    ).hex()
    outs: dict[str, dict[str, Any]] = {"0": {"script_pubkey_hex": out_hex, "value_sat": 1000}}
    if fu_extra_outputs:
        outs.update(fu_extra_outputs)
    name_new_txid = h32(f"namenew-{name}-{fu_txid}")
    nn_hex = sl.encode_name_output("NAME_NEW", spk_b, hash20=sl.hash160(rand_b + name.encode("utf-8"))).hex()
    add_tx(ch, name_new_txid, height=fu_height - 12, version=0x7100, outputs={"0": {"script_pubkey_hex": nn_hex, "value_sat": 1000}})
    ch["txs"][name_new_txid]["outputs"]["0"]["spent_by_txid"] = fu_txid
    fu_inp = policy_input(name_new_txid, 0, owner_pol)
    fu_inp["prevout_script_pubkey_hex"] = nn_hex
    add_tx(ch, fu_txid, height=fu_height, bt=b_t, version=0x7100, inputs=[fu_inp], outputs=outs, opreturn_hex=fu_opreturn_hex)
    upd0: dict[str, Any] = {
        "op": "NAME_FIRSTUPDATE",
        "txid": fu_txid,
        "vout": 0,
        "confirmed_height": fu_height,
        "block_hash": bh,
        "block_time": b_t,
        "version": 0x7100,
        "output_script_hex": out_hex,
        "owner_policy": fu_owner_override if fu_owner_override is not None else copy.deepcopy(owner_pol),
        "firstupdate_self_funded": self_funded,
    }
    if fu_opreturn_hex is not None:
        upd0["opreturns"] = [{"script_pubkey_hex": fu_opreturn_hex, "value_sat": 0, "vout": 1}]
    reg = {"txid": fu_txid, "vout": 0}
    lineage: dict[str, Any] = {"registration": reg, "updates": [upd0]}
    if store_under_registrations:
        ch.setdefault("name_registrations", {}).setdefault(name, []).append(lineage)
    else:
        ch["names"][name] = lineage
    return reg, lineage


def append_name_update(
    ch: dict[str, Any],
    lineage: dict[str, Any],
    name: str,
    txid: str,
    new_owner_pol: dict[str, Any] | None,
    val: dict[str, Any] | bytes,
    *,
    height: int,
    bt: int | None = None,
    sighash: int = 1,
    opreturn_hex: str | None = None,
    extra_inputs: list[dict[str, Any]] | None = None,
    extra_outputs: dict[str, dict[str, Any]] | None = None,
    trailing_spk_hex_override: str | None = None,
    owner_policy_override: dict[str, Any] | None = None,
    prev_witness_policy_override: dict[str, Any] | None = None,
    version: int = 0x7100,
) -> dict[str, Any]:
    bh, b_t = ensure_block(ch, height, bt)
    prev = lineage["updates"][-1]
    prev_pol = prev["owner_policy"]
    if trailing_spk_hex_override is not None:
        spk_b = bytes.fromhex(trailing_spk_hex_override)
    else:
        assert new_owner_pol is not None
        spk_b, _ = sl.compile_script_policy(new_owner_pol)
    val_b = val if isinstance(val, (bytes, bytearray)) else sl.jcs_encode(val)
    out_hex = sl.encode_name_output("NAME_UPDATE", spk_b, name=name.encode("utf-8"), value=val_b).hex()
    outs: dict[str, dict[str, Any]] = {"0": {"script_pubkey_hex": out_hex, "value_sat": 1000}}
    if extra_outputs:
        outs.update(extra_outputs)
    if prev_witness_policy_override is not None:
        wpol = prev_witness_policy_override
    else:
        wpol = prev_pol
    if isinstance(wpol, dict) and wpol.get("kind") in ("key", "multisig", "branch"):
        main_inp = policy_input(prev["txid"], prev["vout"], wpol, sighash=sighash)
        main_inp["prevout_script_pubkey_hex"] = prev["output_script_hex"]
        m_sigs = (
            1
            if wpol["kind"] == "key"
            else (
                int(wpol["m"])
                if wpol["kind"] == "multisig"
                else 1
            )
        )
    else:
        main_inp = {
            "prev_txid": prev["txid"],
            "prev_vout": prev["vout"],
            "script_sig_hex": "",
            "sequence": 0xFFFFFFFF,
            "witness": [f"3006020101020101{sighash:02x}"],
            "prevout_script_pubkey_hex": prev["output_script_hex"],
        }
        m_sigs = 1
    inps = [main_inp] + (list(extra_inputs) if extra_inputs else [])
    tx = add_tx(ch, txid, height=height, bt=b_t, version=version, inputs=inps, outputs=outs, opreturn_hex=opreturn_hex)
    if prev["txid"] in ch["txs"] and str(prev["vout"]) in ch["txs"][prev["txid"]]["outputs"]:
        ch["txs"][prev["txid"]]["outputs"][str(prev["vout"])]["spent_by_txid"] = txid
    upd: dict[str, Any] = {
        "op": "NAME_UPDATE",
        "txid": txid,
        "vout": 0,
        "confirmed_height": height,
        "block_hash": bh,
        "block_time": b_t,
        "version": version,
        "output_script_hex": out_hex,
        "owner_policy": owner_policy_override if owner_policy_override is not None else copy.deepcopy(new_owner_pol),
        "prev_input": {
            "txid": prev["txid"],
            "vout": prev["vout"],
            "sighash_bytes": [sighash] * m_sigs,
            "witness_policy": copy.deepcopy(wpol),
        },
    }
    if opreturn_hex is not None:
        # find vout assigned to opreturn
        opr_vout = next(int(k) for k, v in tx["outputs"].items() if v["script_pubkey_hex"] == opreturn_hex)
        upd["opreturns"] = [{"script_pubkey_hex": opreturn_hex, "value_sat": 0, "vout": opr_vout}]
    lineage["updates"].append(upd)
    return upd


import json
import jsonschema
import referencing

_CV_VALIDATOR = None


def validate_chain(ch: dict[str, Any]) -> None:
    global _CV_VALIDATOR
    if _CV_VALIDATOR is None:
        resources = []
        for p in sorted((WT / "schemas").glob("*.schema.json")) + sorted((WT / "conformance" / "schemas").glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            if "$id" in doc:
                resources.append((doc["$id"], referencing.Resource.from_contents(doc)))
        reg = referencing.Registry().with_resources(resources)
        cv_doc = json.loads((WT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
        _CV_VALIDATOR = jsonschema.Draft202012Validator(cv_doc, registry=reg)
    errs = list(_CV_VALIDATOR.iter_errors(ch))
    assert not errs, f"ChainView schema error: {errs[0].message} at {list(errs[0].absolute_path)}"


def build_ward_origin_fixture(
    tag: str,
    *,
    tip_h: int = 751000,
    majority_unix: int | None = BASE_T + 500000,
    origin_class: str = "person",
    with_guardian_policy: bool = True,
    rec_delay: int = 144,
    app_delay: int = 144,
    slot_count: int = 1,
    disposer_spec: Any | None = None,
    activate_initial_slots: bool = True,
    h_origin: int = 749100,
    h_fu: int = 749110,
    h_bind: int = 749120,
    h_g_init: int = 749130,
    operator_min_depth: int = 1,
) -> dict[str, Any]:
    """Build a complete, strictly schema-valid ward or autonomous origin fixture via public APIs only."""
    ch = make_chain(tip_h=tip_h)
    k_reg_o = kp(f"{tag}-reg-o")
    k_reg_c = kp(f"{tag}-reg-c")
    k_disp = kp(f"{tag}-disp")
    k_arb = kp(f"{tag}-arb")
    k_chal = kp(f"{tag}-chal")
    k_stat = kp(f"{tag}-stat")
    k_bind_s = kp(f"{tag}-bseal")
    k_ward_o = kp(f"{tag}-ward-o")
    k_ward_init = kp(f"{tag}-ward-init")

    disp_pk = disposer_spec if disposer_spec is not None else k_disp["comp"]
    arb_pk = k_arb["comp"]
    chal_pk = k_chal["comp"]
    both_da = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp_pk, arb_pk)}

    # Registry issuer name
    reg_name = f"id/{tag}-reg"
    reg_reg, _ = add_name_lineage(
        ch,
        reg_name,
        h32(f"{tag}-reg-fu"),
        k_reg_o["owner_pol"],
        {"link": {"cred": k_reg_c["xonly"]}},
        fu_height=748000,
    )
    reg_pin = {
        "name": reg_name,
        "registration": reg_reg,
        "owner_policy": k_reg_o["owner_pol"],
        "role_policy": k_reg_c["role_pol"],
    }

    # Seals
    bseal_tx = h32(f"{tag}-bseal-tx")
    add_tx(ch, bseal_tx, height=749050, outputs={"0": {"script_pubkey_hex": spk_hex(k_bind_s["owner_pol"]), "value_sat": 1000}})
    bseal = {"txid": bseal_tx, "vout": 0, "script_policy": k_bind_s["owner_pol"]}

    sseal_tx = h32(f"{tag}-sseal-tx")
    add_tx(ch, sseal_tx, height=749050, outputs={"0": {"script_pubkey_hex": spk_hex(k_stat["owner_pol"]), "value_sat": 1000}})
    sseal = {"txid": sseal_tx, "vout": 0, "script_policy": k_stat["owner_pol"]}

    rseal_tx = h32(f"{tag}-rseal-tx")
    add_tx(ch, rseal_tx, height=749050, outputs={"0": {"script_pubkey_hex": spk_hex(both_da), "value_sat": 1000}})
    rseal = {"txid": rseal_tx, "vout": 0, "script_policy": both_da}

    ro_tx = h32(f"{tag}-rost-tx")
    add_tx(ch, ro_tx, height=749050, outputs={"0": {"script_pubkey_hex": spk_hex(both_da), "value_sat": 1000}})
    ro_seal = {"txid": ro_tx, "vout": 0, "script_policy": both_da}

    ward_name = f"id/{tag}-ward"
    claims: dict[str, Any] = {
        "intended_name": ward_name,
        "intended_owner_policy": k_ward_o["owner_pol"],
    }
    maj_salt = h32(f"{tag}-maj-salt")
    if origin_class == "person" and with_guardian_policy:
        assert majority_unix is not None
        claims["majority_commitment"] = sl.clause_commit(maj_salt, {"majority_unix": majority_unix})

    origin_payload: dict[str, Any] = {
        "type": "seallink-origin/1",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "issuer": reg_pin,
        "request_sha256": h32(f"{tag}-orig-req"),
        "origin_class": origin_class,
        "subject_initial_key": k_ward_init["xonly"],
        "claims": claims,
        "binding_seal": bseal,
        "status_seal": sseal,
        "name_recovery": (
            {
                "mode": "dual_party_delayed",
                "disposer_pk": disp_pk,
                "arbiter_pk": arb_pk,
                "delay_blocks": rec_delay,
                "recovery_seal": rseal,
            }
        ),
    }

    g_keys: dict[int, dict[str, Any]] = {}
    g_pins: dict[int, dict[str, Any]] = {}
    g_salts: dict[int, str] = {}
    vac_txids: dict[int, str] = {}
    if with_guardian_policy:
        slots_spec: list[dict[str, Any]] = []
        for sn in range(1, slot_count + 1):
            ko = kp(f"{tag}-g{sn}-o")
            kg = kp(f"{tag}-g{sn}-gr")
            ks = kp(f"{tag}-g{sn}-seal")
            gname = f"id/{tag}-g{sn}"
            greg, glin = add_name_lineage(
                ch, gname, h32(f"{tag}-g{sn}-fu"), ko["owner_pol"], {"link": {"grant": kg["xonly"]}}, fu_height=748000
            )
            gpin = {"name": gname, "registration": greg, "owner_policy": ko["owner_pol"]}
            gsalt = h32(f"{tag}-g{sn}-salt")
            vtx = h32(f"{tag}-vac-s{sn}")
            add_tx(ch, vtx, height=749050, outputs={"0": {"script_pubkey_hex": spk_hex(both_da), "value_sat": 1000}})
            g_keys[sn] = {"o": ko, "gr": kg, "seal": ks, "lineage": glin}
            g_pins[sn] = gpin
            g_salts[sn] = gsalt
            vac_txids[sn] = vtx
            slots_spec.append(
                {
                    "slot": sn,
                    "initial_guardian_commitment": sl.clause_commit(gsalt, gpin),
                    "vacant_utxo": {"txid": vtx, "vout": 0},
                }
            )
        origin_payload["guardian_policy"] = {
            "revision": 1,
            "revision_size": slot_count,
            "disposer_pk": disp_pk,
            "arbiter_pk": arb_pk,
            "challenger_pk": chal_pk,
            "roster_seal": ro_seal,
            "appointment_delay_blocks": app_delay,
            "quorums": {
                "routine_read": {"num": 1, "den": 1, "min": 1},
                "effect_grant": {"num": 1, "den": 1, "min": 1},
                "contract_assent": {"num": 1, "den": 1, "min": 1},
                "custody_change": {"num": 1, "den": 1, "min": 1},
            },
            "slots": slots_spec,
        }

    origin_env = sl.sign_envelope(origin_payload, [k_reg_c["sk"]])
    oid = sl.object_id(origin_payload)
    o_txid = h32(f"{tag}-origin-0x09")
    add_tx(ch, o_txid, height=h_origin, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex())

    # Initial ward name registration B_1
    b1_fu_txid = h32(f"{tag}-b1-fu")
    b1_reg, b1_lin = add_name_lineage(
        ch, ward_name, b1_fu_txid, k_ward_o["owner_pol"], {"link": {"origin": oid}}, fu_height=h_fu
    )
    b1_obj: dict[str, Any] = {
        "type": "seallink-name-binding/1",
        "binding_mode": "initial",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "origin_id": oid,
        "seq": 1,
        "name": ward_name,
        "registration": b1_reg,
        "owner_policy": k_ward_o["owner_pol"],
    }
    b1_id = sl.object_id(b1_obj)
    b1_bind_txid = h32(f"{tag}-b1-0x0c")
    add_tx(
        ch,
        b1_bind_txid,
        height=h_bind,
        inputs=[policy_input(bseal_tx, 0, k_bind_s["owner_pol"])],
        opreturn_hex=sl.encode_opreturn(0x0c, b1_id, reg_txid_hex=b1_reg["txid"], reg_vout=b1_reg["vout"]).hex(),
    )
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = b1_bind_txid

    bundle: dict[str, Any] = {
        "origin": origin_env,
        "origin_anchor_txid": o_txid,
        "name_binding": b1_obj,
        "name_binding_txid": b1_bind_txid,
    }
    if origin_class == "person" and with_guardian_policy:
        bundle["opened_majority_unix"] = majority_unix
        bundle["majority_salt_hex"] = maj_salt

    active_slot_txids: dict[int, str] = {}
    g_recs: list[dict[str, Any]] = []
    g_assents: list[dict[str, Any]] = []
    g_assent_anchors: dict[str, str] = {}
    init_disclosures: dict[str, dict[str, str]] = {}
    if with_guardian_policy and activate_initial_slots:
        _, g_init_bt = ensure_block(ch, h_g_init)
        for sn in range(1, slot_count + 1):
            act_pol = {
                "kind": "branch",
                "template": "either_of_2",
                "keys": sl.canonical_branch_pair(g_keys[sn]["seal"]["comp"], disp_pk),
            }
            gp_p = {
                "type": "seallink-guardian/1",
                "activation_mode": "initial",
                "network": "main",
                "genesis": GENESIS_MAIN,
                "origin_id": oid,
                "revision": 1,
                "slot": sn,
                "issuer": reg_pin,
                "guardian": g_pins[sn],
                "term": {"mode": "indefinite"} if origin_class != "person" else {"mode": "calendar", "not_after_unix": majority_unix, "ceiling_height": 900000},
                "prev_outpoint": {"txid": vac_txids[sn], "vout": 0},
                "active_vout": 0,
                "active_policy": act_pol,
            }
            grec = sl.sign_envelope(gp_p, [k_reg_c["sk"]])
            gid = sl.object_id(gp_p)
            ga_p = {
                "type": "seallink-assent/1",
                "network": "main",
                "genesis": GENESIS_MAIN,
                "target_type": "seallink-guardian/1",
                "target_id": gid,
                "party_id": f"slot-{sn}",
                "party_role": "guardian",
                "party_name": g_pins[sn]["name"],
                "issued_at": g_init_bt - 5000,
                "expires_at": g_init_bt + 100000,
                "nonce": h32(f"{tag}-g{sn}-assent-nonce"),
            }
            ga = sl.sign_envelope(ga_p, [g_keys[sn]["gr"]["sk"]])
            ga_anc_tx = h32(f"{tag}-g{sn}-assent-0x01")
            add_tx(ch, ga_anc_tx, height=h_g_init - 2, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(ga)).hex())
            g12_tx = h32(f"{tag}-g{sn}-0x12")
            add_tx(
                ch,
                g12_tx,
                height=h_g_init,
                bt=g_init_bt,
                inputs=[policy_input(vac_txids[sn], 0, both_da)],
                outputs={"0": {"script_pubkey_hex": spk_hex(act_pol), "value_sat": 1000}},
                opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(grec)).hex(),
            )
            ch["txs"][vac_txids[sn]]["outputs"]["0"]["spent_by_txid"] = g12_tx
            g_recs.append(grec)
            g_assents.append(ga)
            g_assent_anchors[gid] = ga_anc_tx
            init_disclosures[str(sn)] = {"salt_hex": g_salts[sn]}
            active_slot_txids[sn] = g12_tx
        bundle["guardian_records"] = g_recs
        bundle["guardian_assents"] = g_assents
        bundle["guardian_assent_anchors"] = g_assent_anchors
        bundle["initial_guardian_disclosures"] = init_disclosures

    trusted = [{"name": reg_name, "registration": reg_reg}]
    verifier = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS_MAIN,
        operator_min_depth=operator_min_depth,
        trusted_origin_issuer_pins=trusted,
        enforce_schemas=True,
        require_jsonschema=True,
    )
    validate_chain(ch)
    return {
        "ch": ch,
        "bundle": bundle,
        "verifier": verifier,
        "oid": oid,
        "b1_id": b1_id,
        "b1_reg": b1_reg,
        "b1_lin": b1_lin,
        "b1_name": ward_name,
        "reg_pin": reg_pin,
        "trusted": trusted,
        "keys": {
            "reg_o": k_reg_o,
            "reg_c": k_reg_c,
            "disp": k_disp,
            "arb": k_arb,
            "chal": k_chal,
            "stat": k_stat,
            "bseal": k_bind_s,
            "ward_o": k_ward_o,
            "g": g_keys,
        },
        "seals": {
            "bseal": bseal,
            "sseal": sseal,
            "rseal": rseal,
            "ro_seal": ro_seal,
            "both_da": both_da,
            "vac_txids": vac_txids,
            "active_slot_txids": active_slot_txids,
        },
        "g_pins": g_pins,
        "g_recs": g_recs,
    }
