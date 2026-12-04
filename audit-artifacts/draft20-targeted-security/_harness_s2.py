"""Shared strict Draft 2020-12 PoC harness against unmodified v1.0.0-draft.20 (e28f381)."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

WORKTREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKTREE / "tools"))

import jsonschema
from referencing import Registry, Resource

import seallink_ref as sl
import seallink_verifier as sv
import nc_rpc_adapter as nca

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
GENESIS_REGTEST = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"

# Valid strict BIP-66 DER ECDSA sig + 0x01 SIGHASH_ALL (minimal 9B valid DER with r=1, s=1)
DER_SIG_ALL = "300602010102010101"


def _build_chainview_validator():
    resources = []
    for p in list((WORKTREE / "schemas").glob("*.json")) + list((WORKTREE / "conformance" / "schemas").glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    reg = Registry().with_resources(resources)
    cv_schema = json.loads((WORKTREE / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(cv_schema, registry=reg)


_CV_VALIDATOR = _build_chainview_validator()


def assert_chainview_schema_valid(cv_dict: dict[str, Any]) -> None:
    errs = list(_CV_VALIDATOR.iter_errors(cv_dict))
    if errs:
        raise AssertionError(f"ChainView failed strict Draft 2020-12 schema: {errs[0].message} at {list(errs[0].path)}")


def h32(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(label)
    xpk = sl.xonly_pubkey(sk)
    cpk = sl.compressed_pubkey(sk)
    owner_pol = {"kind": "key", "pk": cpk}
    spk, _ = sl.compile_script_policy(owner_pol)
    return {
        "sk": sk,
        "xpk": xpk,
        "cpk": cpk,
        "owner_pol": owner_pol,
        "spk": spk,
        "spk_hex": spk.hex(),
        "role_pol": {"m": 1, "pks": [xpk]},
    }


def base_chain(
    *,
    network: str = "main",
    genesis: str = GENESIS_MAIN,
    tip_h: int = 750000,
    now: int = 1750000000,
    mtp: int | None = None,
    credible_utc_interval: list[int] | None = None,
    min_h: int = 748000,
    max_h: int | None = None,
) -> dict[str, Any]:
    if max_h is None:
        max_h = tip_h
    if mtp is None:
        mtp = now - 600
    blocks = {bh(h): h for h in range(min_h, max_h + 1)}
    block_times = {str(h): mtp - (tip_h - h) * 600 for h in range(min_h, max_h + 1)}
    cv: dict[str, Any] = {
        "network": network,
        "genesis": genesis,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_median_time_past": mtp,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "tip_first_sight": now - 50,
        "clock_watermark": now - 100,
        "clock_source": "operational_utc" if network == "main" else "regtest_deterministic",
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": bh(tip_h), "height": tip_h},
            "end": {"hash": bh(tip_h), "height": tip_h},
        },
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": bh(tip_h)}
        ],
        "blocks": blocks,
        "block_times": block_times,
        "txs": {},
        "names": {},
        "name_registrations": {},
    }
    if credible_utc_interval is not None:
        cv["credible_utc_interval"] = credible_utc_interval
    return cv


def fund_input(key_info: dict[str, Any], prev_label: str = "fund", sig: str = DER_SIG_ALL) -> dict[str, Any]:
    return {
        "prev_txid": h32(prev_label),
        "prev_vout": 0,
        "script_sig_hex": "",
        "witness": [sig, key_info["cpk"]],
        "prevout_script_pubkey_hex": key_info["spk_hex"],
    }


def add_confirmed_tx(
    cv: dict[str, Any],
    txid: str,
    height: int,
    outputs: dict[str, dict[str, Any]],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
    version: int = 2,
    funder: dict[str, Any] | None = None,
    block_hash_override: str | None = None,
) -> None:
    if inputs is None:
        fk = funder or kp("default-funder")
        inputs = [fund_input(fk, f"fund-{txid}")]
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        # pick unused vout
        v_op = "0" if "0" not in outs else str(max(int(k) for k in outs) + 1)
        outs[v_op] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    tx: dict[str, Any] = {
        "confirmed_height": height,
        "block_hash": block_hash_override if block_hash_override is not None else bh(height),
        "version": version,
        "inputs": inputs,
        "outputs": outs,
    }
    if str(height) in cv["block_times"]:
        tx["block_time"] = cv["block_times"][str(height)]
    cv["txs"][txid] = tx


def spend_input_for_policy(
    cv: dict[str, Any],
    prev_txid: str,
    prev_vout: int,
    policy: dict[str, Any],
    *,
    sequence: int | None = None,
    selectors: list[str] | None = None,
) -> dict[str, Any]:
    spk, ws = sl.compile_script_policy(policy)
    kind = policy["kind"]
    if kind == "key":
        wit = [DER_SIG_ALL, policy["pk"]]
    elif kind == "multisig":
        wit = [""] + [DER_SIG_ALL] * int(policy["m"]) + [ws.hex()]
    elif kind == "branch":
        tpl = policy["template"]
        keys = policy["keys"]
        if tpl == "both_of_2" and isinstance(keys["a"], str) and isinstance(keys["b"], str):
            wit = ["", DER_SIG_ALL, DER_SIG_ALL, ws.hex()]
        elif tpl == "either_of_2" and isinstance(keys["a"], str) and isinstance(keys["b"], str):
            wit = ["", DER_SIG_ALL, ws.hex()]
        elif tpl == "guardian_slot_pending":
            sels = selectors if selectors is not None else ["", ""]
            wit = [DER_SIG_ALL] + sels + [ws.hex()]
        else:
            raise NotImplementedError(f"helper unsupported branch {tpl}")
    else:
        raise NotImplementedError(kind)
    inp: dict[str, Any] = {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "witness": wit,
        "prevout_script_pubkey_hex": spk.hex(),
    }
    if sequence is not None:
        inp["sequence"] = sequence
    return inp


def add_name_lineage(
    cv: dict[str, Any],
    name: str,
    reg_txid: str,
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    first_h: int,
    self_funded: bool = True,
    upd_h: int | None = None,
    upd_txid: str | None = None,
    upd_val_obj: dict[str, Any] | None = None,
    vout: int = 0,
    put_in_names: bool = True,
) -> dict[str, Any]:
    spk, _ = sl.compile_script_policy(owner_pol)
    val_b = sl.jcs_encode(val_obj) if val_obj else b""
    fu_spk_hex = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode("utf-8"), rand=b"\x01" * 20, value=val_b).hex()
    u0: dict[str, Any] = {
        "op": "NAME_FIRSTUPDATE",
        "txid": reg_txid,
        "vout": vout,
        "confirmed_height": first_h,
        "block_hash": bh(first_h),
        "block_time": cv["block_times"][str(first_h)],
        "version": 0x7100,
        "output_script_hex": fu_spk_hex,
        "owner_policy": copy.deepcopy(owner_pol),
        "firstupdate_self_funded": self_funded,
    }
    updates = [u0]
    if upd_h is not None:
        utx = upd_txid or h32(f"upd-{name}-{upd_h}")
        uv_obj = val_obj if upd_val_obj is None else upd_val_obj
        uv_b = sl.jcs_encode(uv_obj) if uv_obj else b""
        u_spk_hex = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=uv_b).hex()
        updates.append({
            "op": "NAME_UPDATE",
            "txid": utx,
            "vout": vout,
            "confirmed_height": upd_h,
            "block_hash": bh(upd_h),
            "block_time": cv["block_times"][str(upd_h)],
            "version": 0x7100,
            "output_script_hex": u_spk_hex,
            "owner_policy": copy.deepcopy(owner_pol),
            "prev_input": {
                "txid": reg_txid,
                "vout": vout,
                "sighash_bytes": [1],
                "witness_policy": copy.deepcopy(owner_pol),
            },
        })
    rec = {
        "registration": {"txid": reg_txid, "vout": vout},
        "history_truncated": False,
        "updates": updates,
    }
    if put_in_names:
        cv["names"][name] = rec
    cv["name_registrations"].setdefault(name, []).append(rec)
    return rec


def append_name_update(
    cv: dict[str, Any],
    rec: dict[str, Any],
    name: str,
    txid: str,
    height: int,
    new_owner_pol: dict[str, Any],
    val_obj: dict[str, Any] | bytes,
    *,
    sighash_bytes: list[int] | None = None,
    opreturn_hex: str | None = None,
    block_hash_override: str | None = None,
    raw_trailing_spk: bytes | None = None,
) -> dict[str, Any]:
    prev_u = rec["updates"][-1]
    if raw_trailing_spk is not None:
        tail = raw_trailing_spk
    elif new_owner_pol.get("kind") == "unknown_unspent_spk":
        tail = bytes.fromhex(new_owner_pol["spk_hex"])
    else:
        tail, _ = sl.compile_script_policy(new_owner_pol)
    if isinstance(val_obj, (bytes, bytearray)):
        val_b = bytes(val_obj)
    else:
        val_b = sl.jcs_encode(val_obj) if val_obj else b""
    u_spk_hex = sl.encode_name_output("NAME_UPDATE", tail, name=name.encode("utf-8"), value=val_b).hex()
    u: dict[str, Any] = {
        "op": "NAME_UPDATE",
        "txid": txid,
        "vout": 0,
        "confirmed_height": height,
        "block_hash": block_hash_override if block_hash_override is not None else bh(height),
        "version": 0x7100,
        "output_script_hex": u_spk_hex,
        "owner_policy": copy.deepcopy(new_owner_pol),
        "prev_input": {
            "txid": prev_u["txid"],
            "vout": prev_u["vout"],
            "sighash_bytes": [1] if sighash_bytes is None else list(sighash_bytes),
            "witness_policy": copy.deepcopy(prev_u["owner_policy"]),
        },
    }
    if str(height) in cv["block_times"]:
        u["block_time"] = cv["block_times"][str(height)]
    if opreturn_hex is not None:
        u["opreturns"] = [{"script_pubkey_hex": opreturn_hex, "value_sat": 0, "vout": 1}]
    rec["updates"].append(u)
    return u


def build_autonomous_origin_env(
    *,
    tag: str,
    network: str = "main",
    genesis: str = GENESIS_MAIN,
    tip_h: int = 750000,
    min_h: int = 748000,
    h_origin: int = 748100,
    h_fu: int = 748110,
    h_bind: int = 748120,
    recovery_delay: int = 144,
    with_recovery: bool = True,
    with_ward: bool = False,
    majority_unix: int | None = None,
    num_slots: int = 1,
    quorum_min: int = 1,
) -> dict[str, Any]:
    """Build a complete schema-valid origin + initial 78B 0x0c binding + ChainView + Tier1Verifier."""
    cv = base_chain(network=network, genesis=genesis, tip_h=tip_h, min_h=min_h)
    k_iss_own = kp(f"{tag}-iss-own")
    k_iss_cred = kp(f"{tag}-iss-cred")
    k_b1 = kp(f"{tag}-b1-own")
    k_b1_grant = kp(f"{tag}-b1-grant")
    k_subj = kp(f"{tag}-subj-init")
    k_bs = kp(f"{tag}-bseal")
    k_ss = kp(f"{tag}-sseal")
    k_disp = kp(f"{tag}-disp")
    k_arb = kp(f"{tag}-arb")
    k_chal = kp(f"{tag}-chal")

    iss_reg_tx = h32(f"{tag}-iss-reg")
    add_name_lineage(
        cv,
        f"id/{tag}-iss",
        iss_reg_tx,
        k_iss_own["owner_pol"],
        {"link": {"cred": k_iss_cred["xpk"]}},
        first_h=h_origin - 50,
    )
    iss_pin = {
        "name": f"id/{tag}-iss",
        "registration": {"txid": iss_reg_tx, "vout": 0},
        "owner_policy": k_iss_own["owner_pol"],
        "role_policy": k_iss_cred["role_pol"],
    }

    bseal_tx = h32(f"{tag}-bseal-tx")
    add_confirmed_tx(cv, bseal_tx, h_origin - 20, {"0": {"script_pubkey_hex": k_bs["spk_hex"], "value_sat": 1000}})
    sseal_tx = h32(f"{tag}-sseal-tx")
    add_confirmed_tx(cv, sseal_tx, h_origin - 20, {"0": {"script_pubkey_hex": k_ss["spk_hex"], "value_sat": 1000}})

    both_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k_disp["cpk"], k_arb["cpk"])}
    both_spk, _ = sl.compile_script_policy(both_pol)

    nr: dict[str, Any]
    rseal_tx = None
    if with_recovery or with_ward:
        rseal_tx = h32(f"{tag}-rseal-tx")
        add_confirmed_tx(cv, rseal_tx, h_origin - 20, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}})
        nr = {
            "mode": "dual_party_delayed",
            "disposer_pk": k_disp["cpk"],
            "arbiter_pk": k_arb["cpk"],
            "delay_blocks": recovery_delay,
            "recovery_seal": {"txid": rseal_tx, "vout": 0, "script_policy": both_pol},
        }
    else:
        nr = {"mode": "none"}

    claims: dict[str, Any] = {
        "intended_name": f"id/{tag}-b1",
        "intended_owner_policy": k_b1["owner_pol"],
    }
    maj_salt = None
    if with_ward and majority_unix is not None:
        maj_salt = h32(f"{tag}-maj-salt")
        claims["majority_commitment"] = sl.clause_commit(maj_salt, {"majority_unix": majority_unix})

    op: dict[str, Any] = {
        "type": "seallink-origin/1",
        "network": network,
        "genesis": genesis,
        "origin_class": "person" if (with_ward and majority_unix is not None) else "agent",
        "issuer": iss_pin,
        "request_sha256": h32(f"{tag}-req"),
        "subject_initial_key": k_subj["xpk"],
        "binding_seal": {"txid": bseal_tx, "vout": 0, "script_policy": k_bs["owner_pol"]},
        "status_seal": {"txid": sseal_tx, "vout": 0, "script_policy": k_ss["owner_pol"]},
        "claims": claims,
        "name_recovery": nr,
    }

    slot_info: list[dict[str, Any]] = []
    ros_tx = None
    if with_ward:
        ros_tx = h32(f"{tag}-ros-tx")
        add_confirmed_tx(cv, ros_tx, h_origin - 20, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}})
        slots_arr = []
        for sn in range(1, num_slots + 1):
            g_own = kp(f"{tag}-g{sn}-own")
            g_grant = kp(f"{tag}-g{sn}-grant")
            g_seal = kp(f"{tag}-g{sn}-seal")
            g_reg_tx = h32(f"{tag}-g{sn}-reg")
            add_name_lineage(
                cv,
                f"id/{tag}-g{sn}",
                g_reg_tx,
                g_own["owner_pol"],
                {"link": {"grant": g_grant["xpk"]}},
                first_h=h_origin - 40,
            )
            g_pin = {"name": f"id/{tag}-g{sn}", "registration": {"txid": g_reg_tx, "vout": 0}, "owner_policy": g_own["owner_pol"]}
            g_salt = h32(f"{tag}-g{sn}-salt")
            v_tx = h32(f"{tag}-slot{sn}-vac")
            add_confirmed_tx(cv, v_tx, h_origin - 20, {"0": {"script_pubkey_hex": both_spk.hex(), "value_sat": 1000}})
            slots_arr.append({
                "slot": sn,
                "initial_guardian_commitment": sl.clause_commit(g_salt, g_pin),
                "vacant_utxo": {"txid": v_tx, "vout": 0},
            })
            slot_info.append({
                "slot": sn,
                "g_own": g_own,
                "g_grant": g_grant,
                "g_seal": g_seal,
                "g_pin": g_pin,
                "g_salt": g_salt,
                "vac_tx": v_tx,
            })
        q = {"num": quorum_min, "den": num_slots, "min": quorum_min}
        op["guardian_policy"] = {
            "revision": 1,
            "revision_size": num_slots,
            "disposer_pk": k_disp["cpk"],
            "arbiter_pk": k_arb["cpk"],
            "challenger_pk": k_chal["cpk"],
            "roster_seal": {"txid": ros_tx, "vout": 0, "script_policy": both_pol},
            "appointment_delay_blocks": 10,
            "quorums": {
                "routine_read": q,
                "effect_grant": q,
                "contract_assent": q,
                "custody_change": q,
            },
            "slots": slots_arr,
        }

    origin_env = sl.sign_envelope(op, [k_iss_cred["sk"]])
    oid = sl.object_id(op)
    origin_anc_tx = h32(f"{tag}-origin-anc")
    add_confirmed_tx(
        cv,
        origin_anc_tx,
        h_origin,
        {"1": {"script_pubkey_hex": k_iss_own["spk_hex"], "value_sat": 1000}},
        opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(origin_env)).hex(),
    )

    b1_reg_tx = h32(f"{tag}-b1-reg")
    b1_rec = add_name_lineage(
        cv,
        f"id/{tag}-b1",
        b1_reg_tx,
        k_b1["owner_pol"],
        {"link": {"origin": oid, "grant": k_b1_grant["xpk"]}},
        first_h=h_fu,
    )
    b1_obj = {
        "type": "seallink-name-binding/1",
        "network": network,
        "genesis": genesis,
        "origin_id": oid,
        "seq": 1,
        "binding_mode": "initial",
        "name": f"id/{tag}-b1",
        "registration": {"txid": b1_reg_tx, "vout": 0},
        "owner_policy": k_b1["owner_pol"],
    }
    b1_id = sl.object_id(b1_obj)
    bind_tx = h32(f"{tag}-bind-tx")
    cv["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_confirmed_tx(
        cv,
        bind_tx,
        h_bind,
        {"1": {"script_pubkey_hex": k_bs["spk_hex"], "value_sat": 1000}},
        inputs=[spend_input_for_policy(cv, bseal_tx, 0, k_bs["owner_pol"])],
        opreturn_hex=sl.encode_opreturn(0x0C, b1_id, reg_txid_hex=b1_reg_tx, reg_vout=0).hex(),
    )

    ob: dict[str, Any] = {
        "origin": origin_env,
        "origin_anchor_txid": origin_anc_tx,
        "name_binding": b1_obj,
        "name_binding_txid": bind_tx,
    }
    if with_ward and majority_unix is not None:
        ob["opened_majority_unix"] = majority_unix
        ob["majority_salt_hex"] = maj_salt

    v = sv.Tier1Verifier(
        pinned_network=network,
        pinned_genesis=genesis,
        trusted_origin_issuer_pins=[{"name": f"id/{tag}-iss", "registration": {"txid": iss_reg_tx, "vout": 0}}],
        enforce_schemas=True,
        require_jsonschema=True,
    )
    return {
        "cv": cv,
        "v": v,
        "ob": ob,
        "oid": oid,
        "origin_env": origin_env,
        "b1_obj": b1_obj,
        "b1_id": b1_id,
        "b1_rec": b1_rec,
        "b1_reg_tx": b1_reg_tx,
        "k_iss_own": k_iss_own,
        "k_iss_cred": k_iss_cred,
        "iss_pin": iss_pin,
        "k_b1": k_b1,
        "k_b1_grant": k_b1_grant,
        "k_ss": k_ss,
        "sseal_tx": sseal_tx,
        "k_disp": k_disp,
        "k_arb": k_arb,
        "k_chal": k_chal,
        "both_pol": both_pol,
        "both_spk": both_spk,
        "rseal_tx": rseal_tx,
        "ros_tx": ros_tx,
        "slot_info": slot_info,
    }
