#!/usr/bin/env python3
"""PoC L-02: a seller bricks the buyer's name forever by attaching a *malformed* SLNK frame to the transfer tx.

SPEC-02 §3.3(3): frames attached to a transfer (new_spk != prev_spk) — `link.origin`, `0x13`, `0x15..0x1f` —
"MUST NOT be attributed to the incoming owner (preventing a seller from poisoning a buyer's registration lineage)".
SPEC-02 §5.2: "Malformed SLNK frames ... on an owner-authored update at height h_frame act strictly forward-only
(refusing CHAIN_FRAME_INVALID on live evaluation ...)".  A transfer is signed (SIGHASH_ALL) by the outgoing owner, so
it is "owner-authored" and the malformed-frame rule applies; the anti-poisoning carve-out does not.

Construction (shipped ADMIT vector `d7-b01-control-owner-mailbox-admit`, issuer id/alice, grant recent_block@749990):
  FIRSTUPDATE@748000 owned by seller S  ->  U1@748500 transfer S->alice (signed by S, SIGHASH_ALL)  ->
  existing alice self-update@749000 (link.grant unchanged)  ->  grant/invocation (unchanged, signed by alice).
U1 carries: (a) no frame, (b) a well-formed 0x15 critical frame, (c) a well-formed 0x13 frame,
            (d) a reserved-0x06 frame (42 B, standard, relayable), (e) a 0x0b frame with h_c < reg_h.
Drives the real reference verifier via build_security_suite.execute_security_case.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

CASE_ID = "d7-b01-control-owner-mailbox-admit"


def load_case() -> dict:
    d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    return next(c for c in d["cases"] if c["id"] == CASE_ID)


def h32(label: str) -> str:
    return sl.sha256(label.encode()).hex()


def with_transfer(case: dict, frame_hex: str | None, out_variant: str | None = None) -> dict:
    c2 = copy.deepcopy(case)
    ch = c2["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    fu, upd = lin["updates"][0], lin["updates"][1]
    alice_pol = fu["owner_policy"]
    seller_pk = sl.compressed_pubkey(sl.deterministic_privkey("ledger-audit-seller"))
    seller_pol = {"kind": "key", "pk": seller_pk}
    seller_spk, _ = sl.compile_script_policy(seller_pol)
    alice_spk, _ = sl.compile_script_policy(alice_pol)
    p_fu = sl.parse_name_output(bytes.fromhex(fu["output_script_hex"]))
    # FIRSTUPDATE now owned (self-funded) by the seller, same value
    fu["output_script_hex"] = sl.encode_name_output("NAME_FIRSTUPDATE", seller_spk, name=b"id/alice",
                                                    rand=bytes.fromhex(p_fu["rand"]), value=p_fu["value"].encode()).hex()
    fu["owner_policy"] = seller_pol
    # U1: transfer seller -> alice, authored by the seller (SIGHASH_ALL), same value
    u1_txid, u1_bh = h32("ledger-audit-u1-transfer"), h32("ledger-audit-u1-block")
    u1 = {
        "block_hash": u1_bh, "block_time": fu["block_time"], "confirmed_height": 748500, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", alice_spk, name=b"id/alice",
                                                   value=p_fu["value"].encode()).hex(),
        "owner_policy": alice_pol,
        "prev_input": {"sighash_bytes": [1], "txid": fu["txid"], "vout": 0, "witness_policy": seller_pol},
        "txid": u1_txid, "vout": 0,
    }
    if out_variant == "nonminimal":
        # consensus-valid for CNameScript (any push opcode <= OP_PUSHDATA4), standard to CREATE (Solver strips prefix)
        v = p_fu["value"].encode()
        u1["output_script_hex"] = (bytes([sl.OP_NAME_UPDATE]) + sl._push_data(b"id/alice") + b"\x4d" + len(v).to_bytes(2, "little")
                                   + v + bytes([sl.OP_2DROP, sl.OP_DROP]) + alice_spk).hex()
    elif out_variant == "nonutf8":
        u1["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", alice_spk, name=b"id/alice", value=b"\xff\xfe").hex()
    if frame_hex is not None:
        u1["opreturns"] = [{"script_pubkey_hex": frame_hex, "value_sat": 0, "vout": 1}]
    ch["blocks"][u1_bh] = 748500
    upd["prev_input"] = {"sighash_bytes": [1], "txid": u1_txid, "vout": 0, "witness_policy": alice_pol}
    lin["updates"] = [fu, u1, upd]
    return c2


def main() -> int:
    base = load_case()
    comm = h32("ledger-audit-commitment")
    frames = {
        "a no frame on transfer": None,
        "b well-formed 0x15 critical frame": sl.encode_opreturn(0x01, comm).hex().replace("6a05534c4e4b01", "6a05534c4e4b15", 1),
        "c well-formed 0x13 frame": sl.encode_opreturn(0x13, comm, b2_reg_txid_hex=h32("b2"), b2_reg_vout=0, delay_blocks=144).hex(),
        "d reserved 0x06 frame (42 B)": sl.encode_opreturn(0x01, comm).hex().replace("6a05534c4e4b01", "6a05534c4e4b06", 1),
        "e 0x0b with h_c < reg_h": sl.encode_opreturn(0x0b, comm, h_c=1).hex(),
    }
    print("control (unmodified vector)            ->", bss.execute_security_case(copy.deepcopy(base)))
    res = {}
    for k, fh in frames.items():
        if fh is not None:
            assert len(bytes.fromhex(fh)) <= 83
        res[k] = bss.execute_security_case(with_transfer(base, fh))
        print(f"{k:47s} ->", res[k], "" if fh is None else f"(frame {len(bytes.fromhex(fh))} B)")
    for k, ov in (("f transfer output: non-minimal PUSHDATA2 value", "nonminimal"),
                  ("g transfer output: non-UTF-8 value bytes", "nonutf8")):
        res[k] = bss.execute_security_case(with_transfer(base, None, ov))
        print(f"{k:47s} ->", res[k])
    ok = (res["a no frame on transfer"] == ("ADMIT", None)
          and res["f transfer output: non-minimal PUSHDATA2 value"][0] == "REFUSE"
          and res["g transfer output: non-UTF-8 value bytes"][0] == "REFUSE"
          and res["b well-formed 0x15 critical frame"] == ("ADMIT", None)
          and res["c well-formed 0x13 frame"] == ("ADMIT", None)
          and res["d reserved 0x06 frame (42 B)"] == ("REFUSE", "CHAIN_FRAME_INVALID")
          and res["e 0x0b with h_c < reg_h"] == ("REFUSE", "CHAIN_FRAME_INVALID"))
    if ok:
        print("CONFIRMED: a seller-authored malformed SLNK frame on the transfer tx permanently refuses the buyer's name "
              "(CHAIN_FRAME_INVALID on every live evaluation), while well-formed 0x13/0x15 frames on the same transfer are ignored")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
