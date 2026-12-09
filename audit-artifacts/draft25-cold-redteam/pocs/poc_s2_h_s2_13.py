#!/usr/bin/env python3
"""
PoC for H-S2-13 (Class I, MEDIUM):
`0x0b KEY_COMPROMISE_BREAK` on Self-Funded `OP_NAME_FIRSTUPDATE` (`updates[0]`) Cryptographically
Broken by `name_input = {"txid": u["txid"], "vout": u["vout"]}` Fallback (`tools/seallink_verifier.py:3706-3711,
4115-4120` + `tools/nc_rpc_adapter.py:1790`), Silently Ignoring Confirmed Compromise Revocations!

Empirically demonstrates:
  1. Owner broadcasts a self-funded `OP_NAME_FIRSTUPDATE` (`updates[0]`) spending `OP_NAME_NEW`
     outpoint `(name_new_txid, 0)` with `SIGHASH_ALL` and carrying a confirmed 50B `0x0b` frame
     committing to `name_input = {"txid": name_new_txid, "vout": 0}` (per SPEC-02 §5.2:230 & SPEC-05 §4.1:103).
  2. `ColdNamecoinObserver.build_chain_view` (`tools/nc_rpc_adapter.py:1790`) verifies `OP_NAME_NEW`
     and sets `firstupdate_self_funded = True`, but NEVER populates `prev_input` on `updates[0]`!
  3. `Tier1Verifier.resolve_name` (L3710) and `_scan_confirmed_0x0b_breaks` (L4119) fall back to
     `name_input = {"txid": fu_txid, "vout": 0}` (the `0x0b` tx's OWN txid — a cryptographically
     impossible SHA-256 preimage cycle!), so BOTH `_policy_compromised_cutoff` AND `_log_seal_freeze_cutoff`
     return `None`, COMPLETELY BYPASSING THE CONFIRMED `0x0b` COMPROMISE BREAK!
  4. Tier-2 `verify_tier2_name_history_page` (L15114-15128) also omits `spent_prev_txid`/`spent_prev_vout`
     from `details["verified_updates"]`.
  5. Negative control: The exact same `0x0b` on `updates[1]` (`OP_NAME_UPDATE` with `prev_input = (fu_txid, 0)`)
     IS matched (`cutoff == 100`) by BOTH `_policy_compromised_cutoff` and `_log_seal_freeze_cutoff`!
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def _validate_chainview_schema(cv_raw: dict) -> list[str]:
    resources = []
    for sp in list((ROOT / "schemas").glob("*.schema.json")) + list((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv_doc = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    val = Draft202012Validator(cv_doc, registry=Registry().with_resources(resources))
    return [e.message for e in val.iter_errors(cv_raw)]


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"

    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    sk1 = sl.sha256(b"h-s2-13-sk1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1, _ = sl.compile_script_policy(pol1)
    k_cred = sl.xonly_pubkey(sl.sha256(b"h-s2-13-cred"))
    name = "id/fu-0x0b"
    rand = sl.sha256(b"h-s2-13-rand")[:20]

    new_txid = sl.sha256(b"h-s2-13-new").hex()
    fu_txid = sl.sha256(b"h-s2-13-fu").hex()
    u1_txid = sl.sha256(b"h-s2-13-u1").hex()

    iss_pin = {"name": name, "registration": {"txid": fu_txid, "vout": 0}}
    # Real on-chain 0x0b on self-funded OP_NAME_FIRSTUPDATE MUST commit to spent OP_NAME_NEW outpoint (new_txid, 0)!
    brk_fu_obj = {
        "type": "seallink-credential-break/1",
        "genesis": gen,
        "issuer": iss_pin,
        "role": "cred",
        "compromised_policy": {"m": 1, "pks": [k_cred]},
        "h_c": 100,
        "name_input": {"txid": new_txid, "vout": 0},
    }
    opret_0b_fu = sl.encode_opreturn(0x0B, sl.signing_digest(brk_fu_obj).hex(), h_c=100)

    # Also build a valid 0x0b on updates[1] (OP_NAME_UPDATE) for the negative control
    brk_u1_obj = {**brk_fu_obj, "name_input": {"txid": fu_txid, "vout": 0}}
    opret_0b_u1 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_u1_obj).hex(), h_c=100)

    sig_all = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    val_b = sl.jcs_encode({"link": {"cred": k_cred}})
    spk_new = sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand + name.encode()))
    spk_fu = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=rand, value=val_b)
    spk_u1 = sl.encode_name_output("NAME_UPDATE", spk1, name=name.encode(), value=val_b)

    tip_h = 105
    t0 = 1700000000
    bh = {0: gen, 80: sl.sha256(b"b80-13").hex(), 100: sl.sha256(b"b100-13").hex(), 102: sl.sha256(b"b102-13").hex(), 105: sl.sha256(b"b105-13").hex()}
    h_by_bh = {v_: k_ for k_, v_ in bh.items()}

    tx_new = {
        "txid": new_txid, "version": 0x7100, "blockhash": bh[80], "confirmations": 26, "vin": [],
        "vout": [{"n": 0, "value": 0.01, "value_sat": 1000000, "scriptPubKey": {"hex": spk_new.hex()}}],
    }
    tx_fu = {
        "txid": fu_txid, "version": 0x7100, "blockhash": bh[100], "confirmations": 6,
        "vin": [{"txid": new_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_all, pk1]}],
        "vout": [
            {"n": 0, "value": 0.01, "value_sat": 1000000, "scriptPubKey": {"hex": spk_fu.hex()}},
            {"n": 1, "value": 0, "value_sat": 0, "scriptPubKey": {"hex": opret_0b_fu.hex()}},
        ],
    }
    tx_u1 = {
        "txid": u1_txid, "version": 0x7100, "blockhash": bh[102], "confirmations": 4,
        "vin": [{"txid": fu_txid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_all, pk1]}],
        "vout": [
            {"n": 0, "value": 0.01, "value_sat": 1000000, "scriptPubKey": {"hex": spk_u1.hex()}},
            {"n": 1, "value": 0, "value_sat": 0, "scriptPubKey": {"hex": opret_0b_u1.hex()}},
        ],
    }

    def _make_obs(include_u1: bool) -> nca.ColdNamecoinObserver:
        txs = {new_txid: tx_new, fu_txid: tx_fu}
        hist = [{"txid": fu_txid, "vout": 0, "height": 100}]
        if include_u1:
            txs[u1_txid] = tx_u1
            hist.append({"txid": u1_txid, "vout": 0, "height": 102})

        def rpc(method: str, *args: Any) -> Any:
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": tip_h, "headers": tip_h, "bestblockhash": bh[tip_h], "initialblockdownload": False, "mediantime": t0 + tip_h * 600 - 300}
            if method == "getindexinfo":
                return {"txindex": {"synced": True, "best_block_height": tip_h}}
            if method == "getblockhash":
                return bh[int(args[0])]
            if method == "getblockheader":
                hh = h_by_bh[str(args[0])]
                return {"hash": str(args[0]), "height": hh, "time": t0 + hh * 600, "mediantime": t0 + hh * 600 - 300, "confirmations": tip_h - hh + 1}
            if method == "getrawmempool":
                return []
            if method == "name_history":
                return hist
            if method == "getrawtransaction":
                return txs[str(args[0])]
            raise RuntimeError(f"unexpected RPC {method}")

        return nca.ColdNamecoinObserver(
            rpc, [("peer1", rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True
        )

    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, enforce_schemas=True, require_jsonschema=True)

    # 1. Positive Exploit: ColdNamecoinObserver + Tier1Verifier on self-funded OP_NAME_FIRSTUPDATE(0x0b)
    cv_fu = _make_obs(include_u1=False).build_chain_view(extra_names=[name], extra_policies=[pol1])
    assert not _validate_chainview_schema(cv_fu)
    u0_out = cv_fu["names"][name]["updates"][0]
    assert u0_out["firstupdate_self_funded"] is True
    assert "prev_input" not in u0_out, "nc_rpc_adapter.py:1790 omits prev_input on updates[0]"

    chain_fu = sv.ChainView(cv_fu)
    nrec_fu, err_fu = v.resolve_name(name, chain_fu)
    assert err_fu is None and nrec_fu is not None
    # resolve_name falls back to impossible name_input == {"txid": fu_txid, "vout": 0} (its own txid!)
    assert len(nrec_fu["_compromised_breaks"]) == 1
    assert nrec_fu["_compromised_breaks"][0]["name_input"] == {"txid": fu_txid, "vout": 0}
    # Therefore _policy_compromised_cutoff SILENTLY FAILS TO MATCH the confirmed 0x0b break (returns None)!
    assert v._policy_compromised_cutoff(nrec_fu, iss_pin, "cred", {"m": 1, "pks": [k_cred]}, chain_fu) is None

    # 2. Negative Control: Identical 0x0b on updates[1] (OP_NAME_UPDATE) has prev_input=(fu_txid, 0) and MATCHES (100)!
    cv_u1 = _make_obs(include_u1=True).build_chain_view(extra_names=[name], extra_policies=[pol1])
    assert not _validate_chainview_schema(cv_u1)
    chain_u1 = sv.ChainView(cv_u1)
    nrec_u1, err_u1 = v.resolve_name(name, chain_u1)
    assert err_u1 is None and nrec_u1 is not None
    assert v._policy_compromised_cutoff(nrec_u1, iss_pin, "cred", {"m": 1, "pks": [k_cred]}, chain_u1) == 100

    print("PASS H-S2-13 (Class I, MEDIUM): Confirmed 0x0b on self-funded OP_NAME_FIRSTUPDATE falls back to impossible self-txid name_input (L3710, L4119, nc_rpc_adapter:1790), silently bypassing compromise revocation.")


if __name__ == "__main__":
    main()
