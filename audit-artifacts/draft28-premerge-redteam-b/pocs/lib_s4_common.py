#!/usr/bin/env python3
"""Shared pure-public-API fixture builders for Phase-2 Surface S4 verification."""
import copy
import hashlib
import sys
from pathlib import Path

WT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(WT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv
assert sv.jsonschema_available() is True, 'Draft 2020-12 jsonschema MUST be active'

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
DER_SIG_ALL = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
DER_SIG_NONE = "30440220" + "11" * 32 + "0220" + "22" * 32 + "02"


def H(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def make_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    return {
        "sk": sk,
        "cpk": cpk,
        "xpk": xpk,
        "owner_pol": {"kind": "key", "pk": cpk},
        "bip340_pol": {"m": 1, "pks": [xpk]},
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": cpk})[0].hex(),
    }


def make_base_chain(tip_h: int = 200, now: int = 1795220000) -> dict:
    blocks = {}
    block_times = {}
    for h in range(0, tip_h + 1):
        bh = H(f"blk-{h}")
        blocks[bh] = h
        block_times[str(h)] = now - (tip_h - h) * 600 - 15
    tip_hash = H(f"blk-{tip_h}")
    tip_bt = block_times[str(tip_h)]
    return {
        "network": NET,
        "genesis": GEN,
        "node_reachable": True,
        "in_ibd": False,
        "txindex": True,
        "tip_height": tip_h,
        "best_header_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": tip_bt + 5,
        "tip_median_time_past": tip_bt,
        "tip_first_sight": now - 10,
        "clock_watermark": now - 20,
        "now": now,
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "blocks": blocks,
        "block_times": block_times,
        "names": {},
        "txs": {},
    }


def encode_name_spk(op: str, name: str, val_bytes: bytes, owner_pol: dict, *, rand_hex: str | None = None) -> str:
    trailing_spk = sl.compile_script_policy(owner_pol)[0]
    if op == "NAME_FIRSTUPDATE":
        assert rand_hex is not None
        return sl.encode_name_output(
            "NAME_FIRSTUPDATE", trailing_spk, name=name.encode("utf-8"), rand=bytes.fromhex(rand_hex), value=val_bytes
        ).hex()
    return sl.encode_name_output(
        "NAME_UPDATE", trailing_spk, name=name.encode("utf-8"), value=val_bytes
    ).hex()


def make_opret(action: int, commitment_hex: str, **kwargs) -> str:
    return sl.encode_opreturn(action, commitment_hex, **kwargs).hex()


def sign_bip340(payload: dict, key: dict) -> dict:
    return sl.sign_envelope(payload, [key["sk"]], policy_pks=[key["xpk"]], m=1)


def add_name_history(ch: dict, name: str, updates_spec: list[dict]) -> dict:
    updates = []
    reg_outpoint = None
    prev_out_spk = None
    prev_txid = None
    prev_vout = 0
    for idx, spec in enumerate(updates_spec):
        h = spec["h"]
        owner_k = spec["owner_k"]
        val_obj = spec.get("val", {})
        val_bytes = sl.jcs_encode(val_obj)
        txid = spec.get("txid", H(f"name-{name}-{idx}-{h}"))
        op = "NAME_FIRSTUPDATE" if idx == 0 else "NAME_UPDATE"
        rand_hex = H(f"rand-{name}")[:40] if idx == 0 else None
        out_spk = encode_name_spk(op, name, val_bytes, owner_k["owner_pol"], rand_hex=rand_hex)
        bt = ch["block_times"][str(h)]
        bh = H(f"blk-{h}")
        upd = {
            "op": op,
            "txid": txid,
            "vout": 0,
            "confirmed_height": h,
            "block_hash": bh,
            "block_time": bt,
            "output_script_hex": out_spk,
            "owner_policy": copy.deepcopy(owner_k["owner_pol"]),
        }
        if idx == 0:
            upd["firstupdate_self_funded"] = True
            reg_outpoint = {"txid": txid, "vout": 0}
            signer_k = owner_k
        else:
            signer_k = spec.get("signing_owner_k", updates_spec[idx - 1]["owner_k"])
            upd["prev_input"] = {
                "txid": prev_txid,
                "vout": prev_vout,
                "sighash_bytes": spec.get("sighash_bytes", [1]),
                "witness_policy": copy.deepcopy(signer_k["owner_pol"]),
            }
        outs = {"0": {"script_pubkey_hex": out_spk, "value_sat": 1000000}}
        if "slnk_hex" in spec:
            outs["1"] = {"script_pubkey_hex": spec["slnk_hex"], "value_sat": 0}
            upd["opreturns"] = [{"vout": 1, "script_pubkey_hex": spec["slnk_hex"], "value_sat": 0}]
        elif "0x0b_role" in spec:
            # Auto-construct 0x0b break digest using exact prev_input
            n_in = {"txid": prev_txid, "vout": prev_vout} if idx > 0 else {"txid": txid, "vout": 0}
            brk_obj = {
                "genesis": ch["genesis"],
                "h_c": spec["0x0b_hc"],
                "issuer": {"name": name, "registration": reg_outpoint},
                "name_input": n_in,
                "role": spec["0x0b_role"],
                "type": "seallink-credential-break/1",
            }
            if spec["0x0b_role"] == "log_seal":
                if "0x0b_log_id" in spec:
                    brk_obj["log_id"] = spec["0x0b_log_id"]
            else:
                brk_obj["compromised_policy"] = copy.deepcopy(spec["0x0b_pol"])
            slnk_hex = make_opret(0x0B, sl.signing_digest(brk_obj).hex(), h_c=spec["0x0b_hc"])
            outs["1"] = {"script_pubkey_hex": slnk_hex, "value_sat": 0}
            upd["opreturns"] = [{"vout": 1, "script_pubkey_hex": slnk_hex, "value_sat": 0}]
        tx_obj = {
            "version": 0x7100,
            "confirmed_height": h,
            "block_hash": bh,
            "block_time": bt,
            "inputs": [
                {
                    "prev_txid": prev_txid or H(f"namenew-{name}"),
                    "prev_vout": prev_vout,
                    "prevout_script_pubkey_hex": prev_out_spk or owner_k["p2wpkh_spk"],
                    "script_sig_hex": "",
                    "witness": [spec.get("sig", DER_SIG_ALL), signer_k["cpk"]],
                }
            ],
            "outputs": outs,
        }
        ch["txs"][txid] = tx_obj
        updates.append(upd)
        prev_out_spk = out_spk
        prev_txid = txid
        prev_vout = 0
    ch["names"][name] = {"registration": reg_outpoint, "updates": updates}
    return reg_outpoint


def add_tx(ch: dict, txid: str, *, h: int | None, inputs: list[dict], outputs: dict[str, dict],
           in_mempool: bool = False, block_hash: str | None = None, version: int = 2) -> dict:
    tx = {"version": version, "inputs": inputs, "outputs": outputs}
    if h is not None:
        tx["confirmed_height"] = h
        tx["block_hash"] = block_hash if block_hash is not None else H(f"blk-{h}")
        tx["block_time"] = ch["block_times"][str(h)]
    if in_mempool:
        tx["in_mempool"] = True
    ch["txs"][txid] = tx
    return tx


def make_w_input(prev_txid: str, prev_vout: int, key: dict, sig: str = DER_SIG_ALL) -> dict:
    return {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "prevout_script_pubkey_hex": key["p2wpkh_spk"],
        "script_sig_hex": "",
        "witness": [sig, key["cpk"]],
    }
