#!/usr/bin/env python3
"""Shared helpers for the `custody` slice PoCs (draft.20 cold pre-rc1 review).

Offline and read-only with respect to the repository: every PoC drives the REAL reference
(`tools/seallink_verifier.py`, `tools/seallink_ref.py`, `tools/nc_rpc_adapter.py`) on fixtures taken
verbatim from `vectors/security-conformance.json` (selected by case id) and then mutated in memory.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def find_repo(argv: list[str] | None = None) -> Path:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo", default=None)
    ns, _ = ap.parse_known_args(argv)
    if ns.repo:
        root = Path(ns.repo).resolve()
        if not (root / "tools" / "seallink_verifier.py").is_file():
            raise SystemExit(f"--repo {root} does not contain tools/seallink_verifier.py")
        return root
    cur = Path(__file__).resolve().parent
    for cand in [cur, *cur.parents]:
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    raise SystemExit("cannot locate repo root (tools/seallink_verifier.py); pass --repo PATH")


REPO = find_repo()
sys.path.insert(0, str(REPO / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
_CASES: dict[str, dict[str, Any]] | None = None


def load_case(case_id: str) -> dict[str, Any]:
    """Return a deep copy of one `vectors/security-conformance.json` case (file is loaded once per process)."""
    global _CASES
    if _CASES is None:
        with open(REPO / "vectors" / "security-conformance.json", "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        _CASES = {c["id"]: c for c in doc["cases"]}
    if case_id not in _CASES:
        raise SystemExit(f"vector case {case_id!r} not found in vectors/security-conformance.json")
    return copy.deepcopy(_CASES[case_id])


def make_verifier(inp: dict[str, Any], **kw: Any) -> "sv.Tier1Verifier":
    """Same constructor arguments as tools/build_security_suite.py::execute_security_case."""
    args: dict[str, Any] = dict(
        pinned_network=inp.get("pinned_network", "main"),
        pinned_genesis=inp.get("pinned_genesis", GENESIS_MAIN),
        operator_min_depth=inp.get("operator_min_depth", 1),
        trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"),
        enforce_schemas=True,
        require_jsonschema=True,
        max_history_steps=inp.get("max_history_steps", 16384),
        max_automaton_steps=inp.get("max_automaton_steps", 1024),
        require_observation_bracket=inp.get("require_observation_bracket", True),
    )
    args.update(kw)
    return sv.Tier1Verifier(**args)


def run_origin(inp: dict[str, Any], *, chain: dict[str, Any] | None = None, bundle: dict[str, Any] | None = None,
               at_height: int | None = None, assert_binding_id: str | None = None, **vkw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Run Tier1Verifier.verify_origin_and_status exactly like the `origin_status` runner; returns (state, refusal)."""
    v = make_verifier(inp, **vkw)
    cv = sv.ChainView(chain if chain is not None else inp["chain"])
    return v.verify_origin_and_status(
        bundle if bundle is not None else inp["origin_bundle"],
        cv,
        assert_binding_id=assert_binding_id if assert_binding_id is not None else inp.get("assert_binding_id"),
        at_height=at_height if at_height is not None else inp.get("at_height"),
        at_time=inp.get("at_time"),
    )


def verdict(st: dict[str, Any] | None, err: str | None) -> str:
    if err is not None:
        return f"REFUSE {err}"
    assert st is not None
    name = (st.get("binding") or {}).get("name")
    return ("ADMIT_AUTONOMOUS" if st.get("capacity") == "autonomous" else "ADMIT_WARD") + f" active={name} seq={(st.get('binding') or {}).get('seq')}"


def outcomes(st: dict[str, Any] | None, key: str = "recovery_events") -> list[str]:
    return [e.get("outcome") for e in (st or {}).get(key, [])]


# ---------------------------------------------------------------------------------------------
# In-memory ChainView editing helpers (structured ChainView, conformance/schemas/chainview.schema.json)
# ---------------------------------------------------------------------------------------------

def h32(label: str) -> str:
    return hashlib.sha256(("custody-poc:" + label).encode()).hexdigest()


def block_hash(ch: dict[str, Any], height: int) -> str:
    """Return (creating if needed) a deterministic block hash for `height` registered in chain.blocks."""
    for bh, hh in ch["blocks"].items():
        if hh == height:
            return bh
    bh = h32(f"block:{height}")
    ch["blocks"][bh] = height
    return bh


def set_tip(ch: dict[str, Any], height: int) -> None:
    """Advance the snapshot tip (keeps observation bracket / peers / clocks self-consistent)."""
    th = h32(f"tip:{height}")
    # drop any previous synthetic tip entry at another height that would collide
    ch["blocks"] = {bh: hh for bh, hh in ch["blocks"].items() if hh != height}
    ch["blocks"][th] = height
    ch["tip_height"] = height
    ch["tip_hash"] = th
    ch["best_header_height"] = height
    ch["observation_bracket"] = {"consistent": True, "start": {"hash": th, "height": height}, "end": {"hash": th, "height": height}}
    ch["comparison_peers"] = [{"hash_at_tip": th, "healthy": True, "height": height, "id": "peer-1"}]


DER_SIG_ALL = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def p2wpkh_input(prev_txid: str, prev_vout: int, pk_hex: str, sighash: int = 0x01) -> dict[str, Any]:
    spk = (b"\x00\x14" + sl.hash160(bytes.fromhex(pk_hex))).hex()
    sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + f"{sighash:02x}"
    return {"prev_txid": prev_txid, "prev_vout": prev_vout, "prevout_script_pubkey_hex": spk, "script_sig_hex": "", "witness": [sig, pk_hex]}


def add_tx(ch: dict[str, Any], txid: str, height: int, inputs: list[dict[str, Any]], outputs: dict[str, dict[str, Any]],
           block_time: int | None = None, **extra: Any) -> dict[str, Any]:
    bh = block_hash(ch, height)
    tx: dict[str, Any] = {"block_hash": bh, "confirmed_height": height, "inputs": inputs, "outputs": outputs}
    tx["block_time"] = block_time if block_time is not None else ch.get("tip_median_time_past", ch["now"])
    tx.update(extra)
    ch["txs"][txid] = tx
    for i in inputs:
        ptx = ch["txs"].get(i["prev_txid"])
        if ptx is not None:
            o = ptx["outputs"].get(str(i["prev_vout"]))
            if o is not None:
                o["spent_by_txid"] = txid
    return tx


def frame_0x0c(binding_id: str, reg_txid: str, reg_vout: int) -> str:
    payload = b"\x01" + bytes.fromhex(binding_id) + bytes.fromhex(reg_txid) + struct.pack("<I", reg_vout) + b"\x00"
    assert len(payload) == 70
    return (b"\x6a\x05SLNK\x0c" + bytes([len(payload)]) + payload).hex()


def frame_0x10(commitment: str) -> str:
    payload = b"\x01" + bytes.fromhex(commitment) + b"\x00"
    return (b"\x6a\x05SLNK\x10" + bytes([len(payload)]) + payload).hex()


def frame_0x13(cand_id: str, b2_txid: str, b2_vout: int, delay: int) -> str:
    payload = b"\x01" + bytes.fromhex(cand_id) + bytes.fromhex(b2_txid) + struct.pack("<II", b2_vout, delay) + b"\x00"
    assert len(payload) == 74
    return (b"\x6a\x05SLNK\x13" + bytes([len(payload)]) + payload).hex()


def name_script(op: str, name: str, value: bytes, owner_policy: dict[str, Any], rand: bytes | None = None) -> str:
    spk = sl.compile_script_policy(owner_policy)[0]
    if op == "NAME_FIRSTUPDATE":
        return sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode(), rand=rand or hashlib.sha256(name.encode()).digest()[:20], value=value).hex()
    return sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=value).hex()


def append_update(ch: dict[str, Any], name: str, height: int, *, value: bytes | dict[str, Any] | None = None,
                  owner_policy: dict[str, Any] | None = None, txid: str | None = None, opreturn_hex: str | None = None,
                  sighash: int = 0x01, block_time: int | None = None, witness_policy: dict[str, Any] | None = None,
                  version: int | None = None) -> dict[str, Any]:
    """Append a confirmed owner-spent NAME_UPDATE to names[name] (value defaults to the previous value)."""
    rec = ch["names"][name]
    prev = rec["updates"][-1]
    pol = copy.deepcopy(owner_policy if owner_policy is not None else prev["owner_policy"])
    if value is None:
        val_b = sl.parse_name_output_raw(bytes.fromhex(prev["output_script_hex"]))["value_bytes"]
    elif isinstance(value, dict):
        val_b = sl.jcs_encode(value)
    else:
        val_b = value
    tid = txid or h32(f"upd:{name}:{height}:{len(rec['updates'])}")
    u: dict[str, Any] = {
        "block_hash": block_hash(ch, height),
        "block_time": block_time if block_time is not None else ch.get("tip_median_time_past", ch["now"]),
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": name_script("NAME_UPDATE", name, val_b, pol),
        "owner_policy": pol,
        "prev_input": {
            "sighash_bytes": [sighash] * (int(prev["owner_policy"].get("m", 1)) if isinstance(prev["owner_policy"], dict) else 1),
            "txid": prev["txid"],
            "vout": prev["vout"],
            "witness_policy": copy.deepcopy(witness_policy if witness_policy is not None else prev["owner_policy"]),
        },
        "txid": tid,
        "vout": 0,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    if version is not None:
        u["version"] = version
    rec["updates"].append(u)
    return u


def add_name(ch: dict[str, Any], name: str, owner_policy: dict[str, Any], value: dict[str, Any] | bytes, first_height: int,
             *, self_funded: bool = True, txid: str | None = None, block_time: int | None = None) -> dict[str, Any]:
    """Register a fresh self-funded NAME_FIRSTUPDATE lineage `name` in the ChainView."""
    tid = txid or h32(f"fu:{name}:{first_height}")
    val_b = value if isinstance(value, (bytes, bytearray)) else sl.jcs_encode(value)
    fu = {
        "block_hash": block_hash(ch, first_height),
        "block_time": block_time if block_time is not None else ch.get("tip_median_time_past", ch["now"]),
        "confirmed_height": first_height,
        "firstupdate_self_funded": bool(self_funded),
        "op": "NAME_FIRSTUPDATE",
        "output_script_hex": name_script("NAME_FIRSTUPDATE", name, val_b, owner_policy),
        "owner_policy": copy.deepcopy(owner_policy),
        "txid": tid,
        "vout": 0,
    }
    ch["names"][name] = {"registration": {"txid": tid, "vout": 0}, "updates": [fu]}
    return ch["names"][name]


def kp(label: str) -> dict[str, str]:
    skey = sl.deterministic_privkey(f"custody-poc:{label}")
    return {"sk": skey, "xonly": sl.xonly_pubkey(skey), "comp": sl.compressed_pubkey(skey)}


def finish(confirmed: bool, sentence: str) -> None:
    """Uniform PoC exit contract required by the shared brief."""
    if confirmed:
        print(f"CONFIRMED: {sentence}")
        raise SystemExit(0)
    print(f"NOT REPRODUCED: {sentence}")
    raise SystemExit(1)
