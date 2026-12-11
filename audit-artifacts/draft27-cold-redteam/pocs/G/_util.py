"""Surface-G PoC helpers (draft.27 cold red-team, Phase 2).

Only builds *inputs* for the UNMODIFIED reference verifier in tools/; never edits a
repository file.  Fixtures are deep copies of published vectors (via the shared
harness) that are then extended with additional, physically mineable chain events
and re-normalised with the repository's own `normalize_chain_fixture` (the same
routine the suite builders use), so block hashes / MTPs / tx materialisation stay
consistent with how the published vectors were produced.
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.dirname(HERE)
if POCS not in sys.path:
    sys.path.insert(0, POCS)

import _harness as H  # noqa: E402

sl, sv, bss = H.sl, H.sv, H.bss
import build_refusal_matrix as rm  # noqa: E402

GENESIS_MAIN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return rm._h32(label)


def kp(label: str) -> dict:
    return rm._kp(label)


def key_pol(label: str) -> dict:
    """Fresh single-key ScriptPolicy for a party identified by `label` (deterministic)."""
    return {"kind": "key", "pk": kp(label)["comp"]}


def spk_hex(pol: dict) -> str:
    return rm._spk_hex(pol)


def case(cid: str) -> dict:
    return H.case(cid)


def renorm(c: dict, *, admit: bool = True) -> dict:
    """Re-normalise the chain exactly like the suite builder's add() does for positive fixtures."""
    inp = c["inputs"]
    rm.normalize_chain_fixture(
        inp["chain"],
        wire_context=inp,
        upgrade_witness_w=True,
        strip_bare_opreturn=admit,
    )
    return c


def run(c: dict):
    return H.run(c)


def make_verifier(inp: dict) -> "sv.Tier1Verifier":
    return sv.Tier1Verifier(
        pinned_network=inp.get("pinned_network", "main"),
        pinned_genesis=inp.get("pinned_genesis", GENESIS_MAIN),
        operator_min_depth=inp.get("operator_min_depth", 1),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=inp.get("max_history_steps", 16384),
        max_automaton_steps=inp.get("max_automaton_steps", 1024),
    )


def origin_state(c: dict, **over):
    """Call verify_origin_and_status directly (same args as the origin_status runner) and return (state, err)."""
    inp = copy.deepcopy(c["inputs"])
    inp.update(over)
    v = make_verifier(inp)
    chain = sv.ChainView(inp["chain"])
    j = None
    if "journal" in inp:
        j = sv.FencedJournal.from_dict(inp["journal"], default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    return v.verify_origin_and_status(
        inp["origin_bundle"],
        chain,
        assert_binding_id=inp.get("assert_binding_id"),
        journal=j,
        at_height=inp.get("at_height"),
        at_time=inp.get("at_time"),
        historical_existence_only=inp.get("historical_existence_only", False),
        origin_bundles_by_oid=inp.get("origin_bundles_by_oid"),
    )


def origin_id(c: dict) -> str:
    return sl.object_id(c["inputs"]["origin_bundle"]["origin"]["payload"])


# ---------------------------------------------------------------- name updates

def value_origin(oid: str) -> dict:
    return {"link": {"origin": oid}}


def mk_fu(name: str, pol: dict, val: dict, *, txid: str, height: int, block_time: int | None = None, self_funded: bool = True) -> dict:
    u = {
        "confirmed_height": height,
        "firstupdate_self_funded": self_funded,
        "op": "NAME_FIRSTUPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_FIRSTUPDATE", bytes.fromhex(spk_hex(pol)), name=name.encode("utf-8"),
            rand=bytes.fromhex(h32(f"rand-{txid}")[:40]), value=sl.jcs_encode(val),
        ).hex(),
        "owner_policy": pol,
        "txid": txid,
        "vout": 0,
    }
    if block_time is not None:
        u["block_time"] = block_time
    return u


def mk_upd(name: str, pol: dict, val: dict, *, txid: str, height: int, prev: dict, block_time: int | None = None,
           sighash: list[int] | None = None, opreturn_hex: str | None = None, witness_pol: dict | None = None) -> dict:
    """Owner update spending prev name output; witness_policy defaults to prev owner (authorised spend)."""
    u = {
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", bytes.fromhex(spk_hex(pol)), name=name.encode("utf-8"), value=sl.jcs_encode(val)
        ).hex(),
        "owner_policy": pol,
        "prev_input": {
            "sighash_bytes": sighash if sighash is not None else [1],
            "txid": prev["txid"],
            "vout": prev.get("vout", 0),
            "witness_policy": witness_pol if witness_pol is not None else prev["owner_policy"],
        },
        "txid": txid,
        "vout": 0,
    }
    if block_time is not None:
        u["block_time"] = block_time
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    return u


def add_name(ch: dict, name: str, updates: list[dict]) -> None:
    ch.setdefault("names", {})[name] = {
        "registration": {"txid": updates[0]["txid"], "vout": updates[0].get("vout", 0)},
        "updates": updates,
    }


def frame_0x10(commitment_hex: str) -> str:
    return sl.encode_opreturn(0x10, commitment_hex).hex()


def frame_0x0c(cid: str, reg: dict) -> str:
    return sl.encode_opreturn(0x0C, cid, reg_txid_hex=reg["txid"], reg_vout=int(reg["vout"])).hex()


def frame_0x13(cid: str, b2_reg: dict, delay: int) -> str:
    return sl.encode_opreturn(0x13, cid, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=int(b2_reg["vout"]), delay_blocks=delay).hex()


def rec_seal_pol(c: dict) -> dict:
    return c["inputs"]["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]["script_policy"]


def add_trec(ch: dict, *, spend: dict, seal_pol: dict, txid: str, height: int, cid: str, target_reg: dict,
             cont_vout: int = 0, block_time: int | None = None) -> dict:
    """Court (disposer+arbiter) T_rec: spends `spend` outpoint, 78B 0x0c frame, unique both_of_2 continuation."""
    op0c = frame_0x0c(cid, target_reg)
    outs = {
        str(cont_vout): {"script_pubkey_hex": spk_hex(seal_pol), "value_sat": 9000},
        str(1 - cont_vout): {"script_pubkey_hex": op0c, "value_sat": 0},
    }
    prev = ch["txs"][spend["txid"]]
    prev["outputs"][str(spend["vout"])]["spent_by_txid"] = txid
    tx = {
        "confirmed_height": height,
        "inputs": [rm.make_policy_input(spend["txid"], int(spend["vout"]), seal_pol)],
        "outputs": outs,
    }
    if block_time is not None:
        tx["block_time"] = block_time
    ch["txs"][txid] = tx
    return tx


def rec_binding(c: dict, *, name: str, reg: dict, owner_pol: dict, seq: int, supersedes: str, next_vout: int = 0) -> dict:
    return {
        "binding_mode": "recovery",
        "genesis": GENESIS_MAIN,
        "name": name,
        "network": "main",
        "next_recovery_policy": rec_seal_pol(c),
        "next_recovery_vout": next_vout,
        "origin_id": origin_id(c),
        "owner_policy": owner_pol,
        "registration": reg,
        "seq": seq,
        "supersedes_binding_id": supersedes,
        "type": "seallink-name-binding/1",
    }


def find_tx_with_frame(ch: dict, action_hex: str) -> list[str]:
    out = []
    for txid, tx in ch.get("txs", {}).items():
        for o in (tx.get("outputs") or {}).values():
            s = (o or {}).get("script_pubkey_hex") or ""
            if s.startswith("6a") and ("534c4e4b" + action_hex) in s:
                out.append(txid)
    return out


def dump(obj) -> str:
    return json.dumps(obj, sort_keys=True)[:400]


# ---------------------------------------------------------------- 0x13 voluntary rebind helpers

def add_funding_tx(ch: dict, txid: str, height: int, pol: dict, value: int = 10_000_000) -> dict:
    tx = {"confirmed_height": height, "outputs": {"0": {"script_pubkey_hex": spk_hex(pol), "value_sat": value}}}
    ch["txs"][txid] = tx
    return {"txid": txid, "vout": 0}


def add_offer(ch: dict, name: str, pol: dict, prev_u: dict, *, txid: str, height: int, consent_vout: int = 2) -> tuple[dict, dict]:
    """T_offer: owner-authored SIGHASH_ALL update on b2_reg creating consent_utxo locked to compile(B_2.owner_policy)."""
    u = mk_upd(name, pol, {}, txid=txid, height=height, prev=prev_u)
    u["version"] = 0x7100
    ch["names"][name]["updates"].append(u)
    ch["txs"][txid] = {
        "confirmed_height": height,
        "inputs": [rm.make_policy_input(prev_u["txid"], prev_u.get("vout", 0), prev_u["owner_policy"])],
        "outputs": {
            "0": {"script_pubkey_hex": u["output_script_hex"], "value_sat": 1_000_000},
            str(consent_vout): {"script_pubkey_hex": spk_hex(pol), "value_sat": 50_000},
        },
        "version": 0x7100,
    }
    return u, {"txid": txid, "vout": consent_vout}


def add_trebind(ch: dict, b1_name: str, b1_pol: dict, *, txid: str, height: int, cid: str, b2_reg: dict, delay: int,
                consent: dict, consent_pol: dict, fee: dict, fee_pol: dict) -> dict:
    """T_rebind on B_1: spends B_1's latest name output + consent_utxo + fee; writes {} + 82B 0x13 frame."""
    upds = ch["names"][b1_name]["updates"]
    prev = upds[-1]
    op13 = frame_0x13(cid, b2_reg, delay)
    u = mk_upd(b1_name, b1_pol, {}, txid=txid, height=height, prev=prev, opreturn_hex=op13)
    u["version"] = 0x7100
    u["vout"] = 1
    upds.append(u)
    ch["txs"][txid] = {
        "confirmed_height": height,
        "inputs": [
            rm.make_policy_input(fee["txid"], fee["vout"], fee_pol),
            rm.make_policy_input(consent["txid"], consent["vout"], consent_pol),
            rm.make_policy_input(prev["txid"], prev.get("vout", 0), prev["owner_policy"]),
        ],
        "outputs": {
            "0": {"script_pubkey_hex": op13, "value_sat": 0},
            "1": {"script_pubkey_hex": u["output_script_hex"], "value_sat": 1_000_000},
        },
        "version": 0x7100,
    }
    return u


def vol_binding(c: dict, *, name: str, reg: dict, owner_pol: dict, seq: int, supersedes: str, consent: dict, delay: int) -> dict:
    return {
        "binding_mode": "voluntary",
        "consent_outpoint": consent,
        "delay_blocks": delay,
        "genesis": GENESIS_MAIN,
        "name": name,
        "network": "main",
        "origin_id": origin_id(c),
        "owner_policy": owner_pol,
        "registration": reg,
        "seq": seq,
        "supersedes_binding_id": supersedes,
        "type": "seallink-name-binding/1",
    }


def mk_upd_unknown_spk(name: str, spk: str, val: dict, *, txid: str, height: int, prev: dict, block_time: int | None = None) -> dict:
    """Authorised (prev-owner SIGHASH_ALL) transfer of a name to an UNSPENT script whose witnessScript is not revealed."""
    u = {
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk), name=name.encode("utf-8"), value=sl.jcs_encode(val)).hex(),
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk},
        "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev.get("vout", 0), "witness_policy": prev["owner_policy"]},
        "txid": txid,
        "vout": 0,
    }
    if block_time is not None:
        u["block_time"] = block_time
    return u
