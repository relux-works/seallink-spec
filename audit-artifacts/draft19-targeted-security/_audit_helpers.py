#!/usr/bin/env python3
"""Shared deterministic fixture helpers for SealLink v1.0.0-draft.19 security audit PoCs.

Strictly read-only with respect to repository files; does not mutate any tracked file.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

HAS_JSONSCHEMA: bool = importlib.util.find_spec("jsonschema") is not None

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NETWORK = "main"
BASE_TIME = 1_770_000_000


def h32(label: str) -> str:
    return hashlib.sha256(f"d19-audit:{label}".encode("utf-8")).hexdigest()


def bh(height: int) -> str:
    return h32(f"blk-{height}")


def make_kp(seed: str) -> dict[str, Any]:
    priv = hashlib.sha256(f"d19-audit-key:{seed}".encode("utf-8")).digest()
    pk33 = sl.compressed_pubkey(priv)
    xonly = sl.xonly_pubkey(priv)
    owner_pol = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(owner_pol)[0]
    return {
        "priv": priv,
        "pk33": pk33,
        "xonly": xonly,
        "owner_pol": owner_pol,
        "spk": spk,
        "spk_hex": spk.hex(),
    }


def make_der_sig(seed: str) -> str:
    """Create a strictly canonical BIP-66 DER ECDSA signature + SIGHASH_ALL (0x01) for Tier-1 Profile W checks."""
    r = bytearray(hashlib.sha256(f"d19-audit-r:{seed}".encode("utf-8")).digest())
    s = bytearray(hashlib.sha256(f"d19-audit-s:{seed}".encode("utf-8")).digest())
    # Ensure canonical positive 32-byte integers (MSB in 0x01..0x7f, low-S < N/2)
    r[0] = (r[0] & 0x7E) | 0x01
    s[0] = (s[0] & 0x3E) | 0x01
    der = b"\x30\x44\x02\x20" + bytes(r) + b"\x02\x20" + bytes(s) + b"\x01"
    assert sl.parse_bip66_der_sig(der) is not None
    return der.hex()


def make_p2wpkh_input(prev_txid: str, prev_vout: int, kp: dict[str, Any], seed: str = "in") -> dict[str, Any]:
    return {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "prevout_script_pubkey_hex": kp["spk_hex"],
        "witness": [make_der_sig(seed), kp["pk33"]],
    }


def make_p2wsh_branch_input(
    prev_txid: str,
    prev_vout: int,
    policy: dict[str, Any],
    wit_prefix: list[str],
    *,
    sequence: int | None = None,
) -> dict[str, Any]:
    spk, ws = sl.compile_script_policy(policy)
    assert ws is not None
    inp: dict[str, Any] = {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": "",
        "prevout_script_pubkey_hex": spk.hex(),
        "witness": list(wit_prefix) + [ws.hex()],
    }
    if sequence is not None:
        inp["sequence"] = sequence
    return inp


def make_base_chain(tip_height: int = 200) -> dict[str, Any]:
    blocks = {bh(h): h for h in range(1, tip_height + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_height + 1)}
    tip_t = BASE_TIME + tip_height * 600
    return {
        "network": NETWORK,
        "genesis": GENESIS,
        "node_reachable": True,
        "in_ibd": False,
        "txindex": True,
        "tip_height": tip_height,
        "tip_hash": bh(tip_height),
        "best_header_height": tip_height,
        "tip_header_time": tip_t,
        "tip_median_time_past": tip_t - 600,
        "tip_first_sight": tip_t,
        "now": tip_t + 30,
        "clock_watermark": tip_t,
        "clock_source": "operational_persisted",
        "credible_utc_interval": [tip_t - 60, tip_t + 60],
        "comparison_peers": [
            {"id": "peer-1", "healthy": True, "height": tip_height, "hash_at_tip": bh(tip_height)},
            {"id": "peer-2", "healthy": True, "height": tip_height, "hash_at_tip": bh(tip_height)},
        ],
        "rebracket_tip": {
            "height": tip_height,
            "hash": bh(tip_height),
            "header_time": tip_t,
            "first_sight": tip_t,
            "now": tip_t + 30,
        },
        "observation_bracket": {
            "attempts": 1,
            "consistent": True,
            "pre_effect_rechecked": False,
            "start": {"hash": bh(tip_height), "height": tip_height, "now": tip_t + 30},
            "end": {"hash": bh(tip_height), "height": tip_height, "now": tip_t + 30},
        },
        "blocks": blocks,
        "block_times": block_times,
        "txs": {},
        "names": {},
        "name_registrations": {},
    }


def add_confirmed_tx(
    ch: dict[str, Any],
    txid: str,
    height: int,
    inputs: list[dict[str, Any]],
    outputs: dict[str, dict[str, Any]],
    *,
    opreturn_hex: str | None = None,
    version: int = 2,
) -> None:
    tx: dict[str, Any] = {
        "confirmed_height": height,
        "block_hash": bh(height),
        "block_time": BASE_TIME + height * 600,
        "in_mempool": False,
        "version": version,
        "inputs": inputs,
        "outputs": outputs,
    }
    if opreturn_hex is not None:
        tx["opreturn_hex"] = opreturn_hex
        tx["opreturns"] = [{"vout": 0, "script_pubkey_hex": opreturn_hex}]
    ch["txs"][txid] = tx


def register_name(
    ch: dict[str, Any],
    name: str,
    owner_kp: dict[str, Any],
    value_obj: dict[str, Any],
    height: int,
    *,
    txid: str | None = None,
    self_funded: bool = True,
) -> dict[str, Any]:
    """Register a self-funded OP_NAME_FIRSTUPDATE in ChainView and return NamePin."""
    tid = txid or h32(f"fu-{name}-{height}")
    val_b = sl.jcs_encode(value_obj) if value_obj else b""
    out_spk = sl.encode_name_output(
        "NAME_FIRSTUPDATE",
        owner_kp["spk"],
        name=name.encode("utf-8"),
        rand=bytes.fromhex(h32(f"rand-{name}")[:40]),
        value=val_b,
    ).hex()
    upd = {
        "txid": tid,
        "vout": 0,
        "op": "NAME_FIRSTUPDATE",
        "confirmed_height": height,
        "block_hash": bh(height),
        "block_time": BASE_TIME + height * 600,
        "version": 0x7100,
        "owner_policy": owner_kp["owner_pol"],
        "output_script_hex": out_spk,
        "firstupdate_self_funded": self_funded,
    }
    rec = {
        "registration": {"txid": tid, "vout": 0},
        "updates": [upd],
    }
    ch["names"][name] = rec
    ch["name_registrations"].setdefault(name, []).append(rec)
    return {
        "name": name,
        "registration": {"txid": tid, "vout": 0},
        "owner_policy": owner_kp["owner_pol"],
    }


def make_role_issuer_pin(name_pin: dict[str, Any], role_kp: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name_pin["name"],
        "registration": dict(name_pin["registration"]),
        "owner_policy": dict(name_pin["owner_policy"]),
        "role_policy": {"m": 1, "pks": [role_kp["xonly"]]},
    }


def sign_bip340_env(payload: dict[str, Any], kp: dict[str, Any]) -> dict[str, Any]:
    dig = sl.signing_digest(payload)
    sig = sl.schnorr_sign(dig, kp["priv"])
    return {
        "payload": payload,
        "signatures": {
            "policy": {"m": 1, "pks": [kp["xonly"]]},
            "sigs": [{"pk": kp["xonly"], "sig": sig}],
        },
    }


def new_verifier(**kwargs: Any) -> sv.Tier1Verifier:
    kwargs.setdefault("pinned_network", NETWORK)
    kwargs.setdefault("pinned_genesis", GENESIS)
    kwargs.setdefault("require_jsonschema", HAS_JSONSCHEMA)
    kwargs.setdefault("enabled_modules", sv.ALL_OPTIONAL_MODULES)
    return sv.Tier1Verifier(**kwargs)


def new_journal(label: str) -> sv.FencedJournal:
    return sv.FencedJournal(h32(f"journal-{label}"), chain_scope=(NETWORK, GENESIS))
