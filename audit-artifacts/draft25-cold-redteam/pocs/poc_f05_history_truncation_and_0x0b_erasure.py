#!/usr/bin/env python3
"""PoC for F-05 [HIGH, Class I — H2-02 (#1, #2, #3)]:
Historical at_height Custody Continuity & 0x0b Compromise Erasure:
  (A) stop-at-h_seg bypasses history_truncated=True whenever first_error_height is omitted
      (None), hiding pre-break truncation / 0x0b breaks in both resolve_name(at_height) and
      _scan_confirmed_0x0b_breaks(at_height) (tools/seallink_verifier.py:3550, 4099).
  (B) _scan_confirmed_0x0b_breaks(..., at_height=...) stops extracting 0x0b frames at
      scan_cap = max_history_steps (tools/seallink_verifier.py:4075-4141), silently erasing
      legitimate 0x0b(role="log_seal") owner freezes at update #16,385+ in
      _log_seal_freeze_for_issuer (10370-10372)!
  (C) resolve_name(at_height=...) omits prev_input linkage checks on non-SLNK updates past
      scan_cap (tools/seallink_verifier.py:3557-3559, 3663-3667).

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import copy
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    op = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(op)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": op, "spk": spk}


def main() -> None:
    v = sv.Tier1Verifier(max_history_steps=4, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True
    net = v.pinned_network
    genesis = v.pinned_genesis

    k_o1 = mk_key("f05-o1")
    k_o2 = mk_key("f05-o2")
    k_cred = mk_key("f05-cred")
    val_fu = sl.jcs_encode({"link": {"cred": k_cred["xonly"]}})
    out_fu = sl.encode_name_output(
        "NAME_FIRSTUPDATE", bytes.fromhex(k_o1["spk"]), name=b"id/alice", rand=b"\x11" * 20, value=val_fu
    ).hex()
    out_brk = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_o2["spk"]), name=b"id/alice", value=b"{}").hex()

    b100 = h32("f05-b100")
    b200 = h32("f05-b200")
    b250 = h32("f05-b250")
    t_fu = h32("f05-fu")
    t_brk = h32("f05-brk")

    # --- EXPLOIT A: history_truncated=True with first_error_height omitted (None) bypassed by stop-at-h_seg!
    ch_trunc_raw = {
        "network": net,
        "genesis": genesis,
        "tip_height": 250,
        "tip_hash": b250,
        "blocks": {b100: 100, b200: 200, b250: 250},
        "txs": {},
        "names": {
            "id/alice": {
                "name": "id/alice",
                "registration": {"txid": t_fu, "vout": 0},
                "registration_height": 100,
                "history_truncated": True,  # first_error_height OMITTED (None)!
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": t_fu,
                        "vout": 0,
                        "confirmed_height": 100,
                        "block_hash": b100,
                        "output_script_hex": out_fu,
                        "owner_policy": k_o1["owner_pol"],
                        "firstupdate_self_funded": True,
                    },
                    {
                        "op": "NAME_UPDATE",
                        "txid": t_brk,
                        "vout": 0,
                        "confirmed_height": 200,
                        "block_hash": b200,
                        "output_script_hex": out_brk,
                        "owner_policy": k_o2["owner_pol"],
                        "prev_input": {
                            "txid": t_fu,
                            "vout": 0,
                            "sighash_bytes": [0x81],
                            "witness_policy": k_o1["owner_pol"],
                        },
                    },
                ],
            }
        },
    }
    ch_trunc = sv.ChainView(ch_trunc_raw)
    nrec_a, nerr_a = v.resolve_name("id/alice", ch_trunc, at_height=110)
    brks_a, berr_a = v._scan_confirmed_0x0b_breaks(ch_trunc.get_name("id/alice"), ch_trunc, at_height=110)
    assert nrec_a is not None and nerr_a is None, f"Exploit A resolve_name unexpected: {nerr_a}"
    assert berr_a is None and brks_a == [], f"Exploit A scan_0x0b unexpected: {berr_a}"

    # NEGATIVE CONTROL A: Explicit first_error_height=150 (< h_seg=200) properly fails closed NAME_HISTORY_UNAVAILABLE!
    ch_trunc_neg_raw = copy.deepcopy(ch_trunc_raw)
    ch_trunc_neg_raw["names"]["id/alice"]["first_error_height"] = 150
    _, nerr_neg_a = v.resolve_name("id/alice", sv.ChainView(ch_trunc_neg_raw), at_height=110)
    assert nerr_neg_a == "NAME_HISTORY_UNAVAILABLE", nerr_neg_a

    # --- EXPLOIT B: _scan_confirmed_0x0b_breaks(at_height=100) silently drops 0x0b(log_seal) at idx=5 (>= cap=4)!
    comm_ls = sl.tagged_hash("seallink-role-break/1", b"log_seal").hex()
    op_0b = sl.encode_opreturn(0x0B, comm_ls, h_c=105).hex()
    blocks_cap = {b250: 250}
    upds_cap = []
    prev_tid = None
    for idx_u in range(6):
        bh_u = h32(f"f05-cap-bh-{idx_u}")
        h_u = 100 + idx_u * 10
        blocks_cap[bh_u] = h_u
        tid_u = h32(f"f05-cap-tx-{idx_u}")
        if idx_u == 0:
            u_obj = {
                "op": "NAME_FIRSTUPDATE",
                "txid": tid_u,
                "vout": 0,
                "confirmed_height": h_u,
                "block_hash": bh_u,
                "output_script_hex": out_fu,
                "owner_policy": k_o1["owner_pol"],
                "firstupdate_self_funded": True,
            }
        else:
            out_u = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_o1["spk"]), name=b"id/alice", value=val_fu).hex()
            u_obj = {
                "op": "NAME_UPDATE",
                "txid": tid_u,
                "vout": 0,
                "confirmed_height": h_u,
                "block_hash": bh_u,
                "output_script_hex": out_u,
                "owner_policy": k_o1["owner_pol"],
                "prev_input": {
                    "txid": prev_tid,
                    "vout": 0,
                    "sighash_bytes": [1],
                    "witness_policy": k_o1["owner_pol"],
                },
            }
            if idx_u == 5:
                u_obj["opreturn_hex"] = op_0b
        prev_tid = tid_u
        upds_cap.append(u_obj)

    ch_cap = sv.ChainView(
        {
            "network": net,
            "genesis": genesis,
            "tip_height": 250,
            "tip_hash": b250,
            "blocks": blocks_cap,
            "txs": {},
            "names": {
                "id/alice": {
                    "name": "id/alice",
                    "registration": {"txid": upds_cap[0]["txid"], "vout": 0},
                    "registration_height": 100,
                    "updates": upds_cap,
                }
            },
        }
    )
    brks_at, berr_at = v._scan_confirmed_0x0b_breaks(ch_cap.get_name("id/alice"), ch_cap, at_height=100)
    assert berr_at is None and brks_at == [], f"Exploit B expected dropped break, got {brks_at}"
    f_hc, f_err = v._log_seal_freeze_for_issuer(
        {"name": "id/alice", "registration": {"txid": upds_cap[0]["txid"], "vout": 0}, "owner_policy": k_o1["owner_pol"]},
        {h32("f05-log0")},
        ch_cap,
        log_root_height=100,
    )
    assert f_err is None and f_hc is None, f"Exploit B expected freeze erased, got {(f_hc, f_err)}"

    # NEGATIVE CONTROL B: Same lineage with at_height=None (or 0x0b at idx=3 < cap=4) detects the freeze (h_c=105)!
    brks_live, berr_live = v._scan_confirmed_0x0b_breaks(ch_cap.get_name("id/alice"), ch_cap, at_height=None)
    assert berr_live is None and len(brks_live) == 1 and brks_live[0]["h_c"] == 105, (brks_live, berr_live)

    # --- EXPLOIT C: resolve_name(at_height=100) ignores missing prev_input on non-SLNK update at idx=5 (>= cap=4)!
    ch_mp_raw = copy.deepcopy(ch_cap.raw)
    ch_mp_raw["names"]["id/alice"]["updates"][5].pop("opreturn_hex", None)
    ch_mp_raw["names"]["id/alice"]["updates"][5].pop("prev_input", None)
    nrec_c, nerr_c = v.resolve_name("id/alice", sv.ChainView(ch_mp_raw), at_height=100)
    assert nrec_c is not None and nerr_c is None, f"Exploit C expected ADMIT on missing prev_input past cap, got {nerr_c}"
    # NEGATIVE CONTROL C: Missing prev_input at idx=2 (< cap=4) properly fails closed NAME_HISTORY_UNAVAILABLE!
    ch_mp_neg_raw = copy.deepcopy(ch_cap.raw)
    ch_mp_neg_raw["names"]["id/alice"]["updates"][2].pop("prev_input", None)
    _, nerr_neg_c = v.resolve_name("id/alice", sv.ChainView(ch_mp_neg_raw), at_height=100)
    assert nerr_neg_c == "NAME_HISTORY_UNAVAILABLE", nerr_neg_c

    print("PASS F-05: Confirmed ALL 3 historical custody/0x0b exploits (A: omitted first_error_height bypass; B: 0x0b(log_seal) freeze erased past cap; C: missing prev_input ignored past cap) + negative controls.")


if __name__ == "__main__":
    main()
