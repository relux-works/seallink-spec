#!/usr/bin/env python3
"""PoC for F-13 [HIGH, Class I — H4-06 #3 2nd-order]:
Structured Mode 4b verify_log_fraud() Dead Zone & Raw-vs-Structured Parity Break on Root L_0 Sequence Reset:
  - Suppose dishonest root log L_0 confirms a valid seq=1 checkpoint cp_prev at block height h=105,
    and then at block height h=110 spends (cp_prev_txid, 1) to anchor an illegal seq=1 checkpoint
    cp_next (a textbook Mode 4b sequence reset: seq 1 -> seq 1, prev_log_outpoint == cp_prev:1!).
  - On the STRUCTURED Mode 4b path (fraud_mode='invalid_checkpoint_chain' with cp_next):
      seallink_verifier.py:13441 calls _auth_cp(cp_prev, cp_prev_txid), caching cp_root_h_by_lid[lid] = 105.
      Line 13449 then calls _auth_cp(cp_next, cp_next_txid, allow_seq_above_cap=True, verify_utxo_chain=False),
      which hits L12737-12739:
          if cp_p["seq"] == 1:
              if cp_f_root_h is not None and cp_f_root_h != h_c:
                  return None, "CHAIN_FRAME_INVALID"
      Because 105 != 110, structured Mode 4b REFUSES with CHAIN_FRAME_INVALID — rendering root L_0
      seq -> seq=1 resets across different blocks completely UNPROVABLE via structured Mode 4b!
  - NEGATIVE CONTROL (Raw-vs-Structured Parity Break): Passing the EXACT SAME cp_next bytes via
    cp_next_raw_hex (raw Mode 4b path) CONVICTS cleanly (verdict='ADMIT', LOG_COMPROMISED)!

Runs strictly offline with strict Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import pathlib
import sys
import time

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
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    assert v.enforce_schemas is True and v.require_jsonschema is True

    now = int(time.time())
    tip_h = 150
    bhashes = {h: h32(f"f13-b-{h}") for h in range(90, tip_h + 1)}
    blocks = {bh: h for h, bh in bhashes.items()}
    btimes = {bh: now - (tip_h - h) * 600 - 60 for h, bh in bhashes.items()}

    k_own = mk_key("f13-own")
    k_not = mk_key("f13-notary")
    k_log = mk_key("f13-log")
    sig_der = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"

    iss_reg = h32("f13-iss-reg")
    fund_tx = h32("f13-fund")
    gen_tx = h32("f13-gen")
    cp1_tx = h32("f13-cp1")
    cp_reset_tx = h32("f13-cp-reset")

    val_b = sl.jcs_encode({"link": {"notary": k_not["xonly"]}})
    out_fu = sl.encode_name_output(
        "NAME_FIRSTUPDATE", bytes.fromhex(k_own["spk"]), name=b"id/f13-notary", rand=b"\x13" * 20, value=val_b
    ).hex()

    iss_pin = {
        "name": "id/f13-notary",
        "registration": {"txid": iss_reg, "vout": 0},
        "owner_policy": k_own["owner_pol"],
        "role_policy": {"m": 1, "pks": [k_not["xonly"]]},
    }
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id(v.pinned_network, v.pinned_genesis, "notary", iss_pin["name"], iss_pin["registration"], gen_op)

    smt_empty = sl.smt_root({})
    cp1_p = {
        "type": "seallink-log-checkpoint/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "role": "notary",
        "issuer": iss_pin,
        "log_id": lid,
        "genesis_seal_outpoint": gen_op,
        "seq": 1,
        "prev_log_outpoint": gen_op,
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": k_log["owner_pol"],
        "batch_count": 0,
        "cumulative_entries_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "denials_root": smt_empty,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_not["sk"]])

    # Dishonest L_0 spends (cp1_tx, 1) at h=110 with an illegal seq=1 checkpoint (Mode 4b sequence reset 1 -> 1)!
    cp_reset_p = {
        **cp1_p,
        "seq": 1,
        "prev_log_outpoint": {"txid": cp1_tx, "vout": 1},
    }
    cp_reset_env = sl.sign_envelope(cp_reset_p, [k_not["sk"]])

    cv = {
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "tip_height": tip_h,
        "tip_hash": bhashes[tip_h],
        "tip_header_time": now - 60,
        "now": now,
        "clock_watermark": now - 10,
        "tip_first_sight": now - 30,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "comparison_peers": [{"healthy": True, "height": tip_h, "hash_at_tip": bhashes[tip_h]}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bhashes[tip_h]},
            "end": {"height": tip_h, "hash": bhashes[tip_h]},
        },
        "blocks": blocks,
        "block_times": btimes,
        "txs": {
            fund_tx: {
                "confirmed_height": 95,
                "block_hash": bhashes[95],
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": k_log["spk"]}},
            },
            gen_tx: {
                "confirmed_height": 100,
                "block_hash": bhashes[100],
                "inputs": [{"prev_txid": fund_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
                "outputs": {"0": {"script_pubkey_hex": k_log["spk"], "spent_by_txid": cp1_tx}},
            },
            cp1_tx: {
                "confirmed_height": 105,
                "block_hash": bhashes[105],
                "inputs": [{"prev_txid": gen_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
                "outputs": {
                    "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "value_sat": 0},
                    "1": {"script_pubkey_hex": k_log["spk"], "value_sat": 1000, "spent_by_txid": cp_reset_tx},
                },
            },
            cp_reset_tx: {
                "confirmed_height": 110,  # different block from cp1 (105)!
                "block_hash": bhashes[110],
                "inputs": [{"prev_txid": cp1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_der, k_log["pk33"]]}],
                "outputs": {
                    "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_reset_env)).hex(), "value_sat": 0},
                    "1": {"script_pubkey_hex": k_log["spk"], "value_sat": 1000},
                },
            },
        },
        "utxos": {},
        "spent_by": {},
        "names": {
            "id/f13-notary": {
                "registration": {"txid": iss_reg, "vout": 0},
                "updates": [
                    {
                        "op": "NAME_FIRSTUPDATE",
                        "txid": iss_reg,
                        "vout": 0,
                        "confirmed_height": 95,
                        "block_hash": bhashes[95],
                        "version": 0x7100,
                        "owner_policy": k_own["owner_pol"],
                        "output_script_hex": out_fu,
                        "value_raw": val_b.decode("utf-8"),
                        "witness_w": True,
                        "firstupdate_self_funded": True,
                    }
                ],
            }
        },
    }

    fraud_base = {
        "type": "seallink-log-fraud/1",
        "network": v.pinned_network,
        "genesis": v.pinned_genesis,
        "role": "notary",
        "log_id": lid,
        "genesis_seal_outpoint": gen_op,
        "fraud_mode": "invalid_checkpoint_chain",
        "cp_prev": cp1_env,
        "cp_prev_txid": cp1_tx,
        "cp_next_txid": cp_reset_tx,
    }

    # --- EXPLOIT: Structured Mode 4b REFUSES (CHAIN_FRAME_INVALID) on root L_0 seq 1 -> seq 1 across blocks! ---
    fraud_struct = {**fraud_base, "cp_next": cp_reset_env}
    j_struct = sv.FencedJournal(journal_id=h32("f13-j-struct"))
    res_struct = v.verify_log_fraud(fraud_struct, sv.ChainView(cv), journal=j_struct)
    assert res_struct.verdict == "REFUSE" and res_struct.refusal_code == "CHAIN_FRAME_INVALID", res_struct
    assert j_struct.pos == 0, j_struct.entries

    # --- NEGATIVE CONTROL (Raw-vs-Structured Parity Break): Identical cp_next via cp_next_raw_hex CONVICTS cleanly! ---
    fraud_raw = {**fraud_base, "cp_next_raw_hex": sl.jcs_encode(cp_reset_env).hex()}
    j_raw = sv.FencedJournal(journal_id=h32("f13-j-raw"))
    res_raw = v.verify_log_fraud(fraud_raw, sv.ChainView(cv), journal=j_raw)
    assert res_raw.verdict == "ADMIT", res_raw
    assert j_raw.pos == 1 and j_raw.entries[0]["body"]["cause"] == "LOG_COMPROMISED", j_raw.entries

    print(
        "PASS F-13: Confirmed structured Mode 4b verify_log_fraud() dead zone refuses valid root L_0 "
        "seq 1 -> seq 1 reset across blocks (CHAIN_FRAME_INVALID, 0 closures), while identical cp_next "
        "via cp_next_raw_hex convicts cleanly (ADMIT, LOG_COMPROMISED)."
    )


if __name__ == "__main__":
    main()
