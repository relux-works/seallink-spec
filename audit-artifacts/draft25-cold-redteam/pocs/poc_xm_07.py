#!/usr/bin/env python3
"""PoC for H-XM-07 (Class I, HIGH):
Permanent Service-Migration Lockout when a Predecessor Grant Seal Is Older Than
256 Blocks (`ColdNamecoinObserver` x `schemas/manifest.schema.json` x `verify_migration`).

1. `schemas/manifest.schema.json#/$defs/Statement` (`MigrationFenceSubject`, L653-657)
   defines `predecessor_grant_seals` as `Seal[]` with ZERO `spend_txid` hint field
   (and `additionalProperties: false` on `Seal` forbids adding one).
2. Path A (End-to-end `ColdNamecoinObserver` -> `verify_migration`, default
   `max_spender_scan_blocks = 256`): Because `predecessor_grant_seals` is in
   `_CONTINUATION_SEAL_KEYS` (nc_rpc_adapter.py L222, setting `require_spender_tx=True`),
   ANY predecessor grant created > 256 blocks before tip (with no `spend_txid` hint
   possible in `MigrationFenceSubject`) triggers `SPENDER_SCAN_LIMIT_EXCEEDED`
   (L1212-1215) -> `node_reachable = False` -> `verify_migration` permanently
   refuses `CHAIN_UNHEALTHY` even on a 100% healthy `-txindex=1` node!
3. Path B (`ChainView` carrying `absent_from_utxo = True` without `spent_by_txid`,
   as emitted by pre-effect recheck L2761 or any SL-LDGR-011 non-continuation
   adapter): `verify_migration` (L20623-20641) strictly requires confirmed
   `spent_by_txid` and permanently refuses `SERVICE_MIGRATION_INVALID`!
4. Negative control: Exact same end-to-end `ColdNamecoinObserver` +
   `verify_migration(mode="activate")` when the predecessor grant seal was created
   within <= 256 blocks of tip (`h_create = 350`, `h_spend = 450`, `tip = 500`)
   discovers `spent_by_txid` and returns `ADMIT`!

Runs strictly against unmodified `tools/nc_rpc_adapter.py` and
`tools/seallink_verifier.py` with Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv

RT_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
CHAIN_SCOPE = ("regtest", RT_GENESIS)
TIP_H = 500
NOW = 1770000000


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-xm-07:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-xm-07:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return RT_GENESIS if h == 0 else _h32(f"blk-{h}")


def _fake_der_sig_all() -> str:
    return "300602010102010101"


def _run_e2e_migration(h_create: int, h_spend: int) -> tuple[dict[str, Any], sv.VerifierResult, dict[str, Any]]:
    k_fund = _kp("funder")
    k_src_o, k_src_r = _kp("src-o"), _kp("src-r")
    k_dst_o, k_dst_r = _kp("dst-o"), _kp("dst-r")
    k_hld_o, k_hld_g = _kp("hld-o"), _kp("hld-g")
    k_pseal = _kp("pred-seal")

    src_reg = {"txid": _h32("src-fu"), "vout": 0}
    dst_reg = {"txid": _h32("dst-fu"), "vout": 0}
    hld_reg = {"txid": _h32("hld-fu"), "vout": 0}

    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": src_reg}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": dst_reg}
    hld_pin = {"name": "id/holder", "owner_policy": k_hld_o["owner_pol"], "registration": hld_reg}

    src_man = {"network": "regtest", "owner": "id/src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.org/sl", "receipt_key": k_src_r["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    dst_man = {"network": "regtest", "owner": "id/dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.org/sl", "receipt_key": k_dst_r["xonly"], "service_type": "mail"}, "type": "seallink-manifest/1"}
    hld_man = {"network": "regtest", "owner": "id/holder", "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}

    fund_txid = _h32("fund-tx")
    pseal_txid = _h32(f"pred-seal-{h_create}")
    pspend_txid = _h32(f"pred-spend-{h_create}-{h_spend}")

    txs: dict[str, dict[str, Any]] = {}
    name_hist: dict[str, list[dict[str, Any]]] = {}

    def _mk_tx(txid: str, h: int, vin: list[dict[str, Any]], vout: list[dict[str, Any]], version: int = 2) -> dict[str, Any]:
        td = {
            "blockhash": _bh(h),
            "blocktime": NOW - (TIP_H - h) * 600,
            "confirmations": TIP_H - h + 1,
            "hash": txid,
            "locktime": 0,
            "txid": txid,
            "version": version,
            "vin": vin,
            "vout": vout,
        }
        txs[txid] = td
        return td

    _mk_tx(
        fund_txid,
        10,
        [{"coinbase": "010a"}],
        [{"n": i, "scriptPubKey": {"hex": k_fund["p2wpkh_spk"]}, "value": 1.0} for i in range(10)],
    )

    def _add_rpc_name(name: str, fu_txid: str, upd_txid: str, owner_k: dict[str, Any], val_obj: dict[str, Any], h_fu: int, h_upd: int, fund_vout: int) -> None:
        fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(owner_k["p2wpkh_spk"]), name=name.encode(), rand=b"\x01" * 20, value=b"{}").hex()
        upd_spk = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(owner_k["p2wpkh_spk"]), name=name.encode(), value=sl.jcs_encode(val_obj)).hex()
        _mk_tx(
            fu_txid,
            h_fu,
            [{"scriptSig": {"hex": ""}, "txid": fund_txid, "txinwitness": [_fake_der_sig_all(), k_fund["pk33"]], "vout": fund_vout}],
            [{"n": 0, "scriptPubKey": {"hex": fu_spk}, "value": 0.0001}],
            version=0x7100,
        )
        _mk_tx(
            upd_txid,
            h_upd,
            [{"scriptSig": {"hex": ""}, "txid": fu_txid, "txinwitness": [_fake_der_sig_all(), owner_k["pk33"]], "vout": 0}],
            [{"n": 0, "scriptPubKey": {"hex": upd_spk}, "value": 0.0001}],
            version=0x7100,
        )
        name_hist[name] = [
            {"height": h_fu, "name": name, "txid": fu_txid, "value": "{}", "vout": 0},
            {"height": h_upd, "name": name, "txid": upd_txid, "value": sl.jcs_encode(val_obj).decode(), "vout": 0},
        ]

    _add_rpc_name("id/src", src_reg["txid"], _h32("src-upd"), k_src_o, {"m": {"h": sl.content_addr(src_man), "s": 1}}, 470, 485, 0)
    _add_rpc_name("id/dst", dst_reg["txid"], _h32("dst-upd"), k_dst_o, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, 471, 486, 1)
    _add_rpc_name("id/holder", hld_reg["txid"], _h32("hld-upd"), k_hld_o, {"link": {"grant": k_hld_g["xonly"]}, "m": {"h": sl.content_addr(hld_man), "s": 1}}, 472, 487, 2)

    _mk_tx(
        pseal_txid,
        h_create,
        [{"scriptSig": {"hex": ""}, "txid": fund_txid, "txinwitness": [_fake_der_sig_all(), k_fund["pk33"]], "vout": 3}],
        [{"n": 0, "scriptPubKey": {"hex": k_pseal["p2wpkh_spk"]}, "value": 0.0001}],
    )
    _mk_tx(
        pspend_txid,
        h_spend,
        [{"scriptSig": {"hex": ""}, "txid": pseal_txid, "txinwitness": [_fake_der_sig_all(), k_pseal["pk33"]], "vout": 0}],
        [{"n": 0, "scriptPubKey": {"hex": k_fund["p2wpkh_spk"]}, "value": 0.00009}],
    )

    mid = _h32(f"mig-{h_create}-{h_spend}")
    inventory = {
        "holder_name": "id/holder",
        "items": [{"media_type": "message/rfc822", "path": "work/m1.eml", "sha256": _h32("msg1"), "size_bytes": "128"}],
        "label": "work",
        "migration_id": mid,
        "service_type": "mail",
    }
    inv_sha = sl.sha256(sl.jcs_encode(inventory)).hex()
    src_j_comm = _h32("src-j-comm")

    mig_payload = {
        "dest_executor": dst_pin,
        "genesis": RT_GENESIS,
        "holder": hld_pin,
        "inventory_sha256": inv_sha,
        "issued_at": NOW - 60,
        "journal_commitment": src_j_comm,
        "journal_pos": 5,
        "label": "work",
        "migration_id": mid,
        "network": "regtest",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": src_pin,
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_payload, [k_src_r["sk"]])

    pred_seal = {"script_policy": k_pseal["owner_pol"], "txid": pseal_txid, "vout": 0}
    fence_payload = {
        "genesis": RT_GENESIS,
        "issuer": src_pin,
        "network": "regtest",
        "not_after": NOW + 3600,
        "not_before": NOW - 300,
        "seq": 1,
        "statement_kind": "migration-fence",
        "subject": {
            "dest_executor": dst_pin,
            "holder": hld_pin,
            "inventory_sha256": inv_sha,
            "migration_id": mid,
            "predecessor_grant_seals": [pred_seal],
            "source_journal_commitment": src_j_comm,
            "source_journal_pos": 5,
        },
        "type": "seallink-statement/1",
    }
    fence_env = sl.sign_envelope(fence_payload, [k_src_r["sk"]])

    dest_accept_payload = {
        "genesis": RT_GENESIS,
        "issuer": dst_pin,
        "network": "regtest",
        "not_after": NOW + 3600,
        "not_before": NOW - 300,
        "seq": 1,
        "statement_kind": "migration-accept",
        "subject": {
            "fencing_statement_id": sl.object_id(fence_payload),
            "holder": hld_pin,
            "inventory_sha256": inv_sha,
            "migration_id": mid,
            "source_executor": src_pin,
        },
        "type": "seallink-statement/1",
    }
    dest_accept_env = sl.sign_envelope(dest_accept_payload, [k_dst_r["sk"]])

    holder_assent_env = sl.sign_envelope(
        {
            "expires_at": NOW + 3600,
            "genesis": RT_GENESIS,
            "issued_at": NOW - 30,
            "network": "regtest",
            "nonce": _h32(f"ha-{h_create}-{h_spend}"),
            "party_id": "holder",
            "party_name": "id/holder",
            "party_role": "holder",
            "target_id": sl.object_id(mig_payload),
            "target_type": "seallink-migration/1",
            "type": "seallink-assent/1",
        },
        [k_hld_g["sk"]],
    )

    bh_to_h = {_bh(h): h for h in range(0, TIP_H + 1)}

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"bestblockhash": _bh(TIP_H), "blocks": TIP_H, "chain": "regtest", "headers": TIP_H, "initialblockdownload": False, "mediantime": NOW - 300}
        if method == "getindexinfo":
            return {"txindex": {"best_block_height": TIP_H, "synced": True}}
        if method == "getblockhash":
            return _bh(int(args[0]))
        if method == "getblockheader":
            hh = bh_to_h[args[0]]
            return {"confirmations": TIP_H - hh + 1, "hash": args[0], "height": hh, "mediantime": NOW - (TIP_H - hh) * 600 - 300, "time": NOW - (TIP_H - hh) * 600}
        if method == "getblock":
            hh = bh_to_h[args[0]]
            verbosity = int(args[1]) if len(args) > 1 else 1
            btxs = [td if verbosity >= 2 else tid for tid, td in txs.items() if td["blockhash"] == args[0]]
            return {"confirmations": TIP_H - hh + 1, "hash": args[0], "height": hh, "mediantime": NOW - (TIP_H - hh) * 600 - 300, "time": NOW - (TIP_H - hh) * 600, "tx": btxs}
        if method == "getrawtransaction":
            if args[0] in txs:
                return txs[args[0]]
            raise RuntimeError("RPC error -5: No such mempool or blockchain transaction")
        if method in ("getrawmempool", "gettxspendingprevout"):
            return []
        if method == "gettxout":
            if args[0] == pseal_txid and int(args[1]) == 0:
                return None
            td = txs.get(args[0])
            if td is not None:
                for o in td["vout"]:
                    if int(o["n"]) == int(args[1]):
                        return {"confirmations": td["confirmations"], "scriptPubKey": o["scriptPubKey"]}
            return None
        if method == "name_history":
            return name_hist.get(args[0], [])
        if method == "name_show":
            entries = name_hist.get(args[0], [])
            if not entries:
                raise RuntimeError("RPC error -4: name not found")
            return {**entries[-1], "expires_in": 30000}
        raise RuntimeError(f"Unexpected RPC call: {method}({args!r})")

    obs = nca.ColdNamecoinObserver(
        mock_rpc,
        [("peer-a", mock_rpc)],
        network="regtest",
        clock_mode="regtest_deterministic",
        allow_local_clock_for_testing=True,
    )
    cv_raw = obs.build_chain_view(wire_objects=[mig_env, fence_env, dest_accept_env, holder_assent_env])
    cv_raw["now"] = NOW
    cv_raw["tip_first_sight"] = NOW - 30
    cv_raw["clock_watermark"] = NOW - 100
    cv_raw["credible_utc_interval"] = [NOW - 10, NOW + 10]

    verifier = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=RT_GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    export_bundle = {
        "dest_accept_stmt": dest_accept_env,
        "fencing_statement": fence_env,
        "holder_assent": holder_assent_env,
        "inventory": inventory,
        "source_journal_commitment": src_j_comm,
        "source_journal_pos": 5,
    }
    manifests = {"id/dst": dst_man, "id/holder": hld_man, "id/src": src_man}
    journal = sv.FencedJournal(_h32(f"j-mig-{h_create}-{h_spend}"), chain_scope=CHAIN_SCOPE)
    res = verifier.verify_migration(
        mig_env,
        export_bundle,
        journal,
        sv.ChainView(cv_raw),
        manifests,
        mode="activate",
        local_executor_pin=dst_pin,
    )
    ctx = {"mig_env": mig_env, "export_bundle": export_bundle, "manifests": manifests, "dst_pin": dst_pin, "pseal_txid": pseal_txid, "verifier": verifier}
    return cv_raw, res, ctx


def main() -> None:
    assert sv.jsonschema_available() is True, "Draft 2020-12 jsonschema MUST be enabled"

    # LOCKOUT PATH A: Predecessor grant created at h=100, spent at h=400 (300 > 256 blocks!)
    # ColdNamecoinObserver hits SPENDER_SCAN_LIMIT_EXCEEDED -> node_reachable=False -> CHAIN_UNHEALTHY!
    cv_old, res_old, ctx_old = _run_e2e_migration(h_create=100, h_spend=400)
    assert cv_old["node_reachable"] is False, f"Expected ColdNamecoinObserver node_reachable=False, got {cv_old['node_reachable']}"
    assert res_old.verdict == "REFUSE" and res_old.refusal_code == "CHAIN_UNHEALTHY", (
        f"Expected Path A permanent lockout CHAIN_UNHEALTHY, got {res_old}"
    )

    # LOCKOUT PATH B: When adapter emits `absent_from_utxo=True` without `spent_by_txid`
    # (SL-LDGR-011 / pre-effect recheck behavior), verify_migration L20623-20641 rejects SERVICE_MIGRATION_INVALID!
    cv_abs = copy.deepcopy(cv_old)
    cv_abs["node_reachable"] = True
    cv_abs["txs"][ctx_old["pseal_txid"]]["outputs"]["0"]["absent_from_utxo"] = True
    res_abs = ctx_old["verifier"].verify_migration(
        ctx_old["mig_env"],
        ctx_old["export_bundle"],
        sv.FencedJournal(_h32("j-mig-abs"), chain_scope=CHAIN_SCOPE),
        sv.ChainView(cv_abs),
        ctx_old["manifests"],
        mode="activate",
        local_executor_pin=ctx_old["dst_pin"],
    )
    assert res_abs.verdict == "REFUSE" and res_abs.refusal_code == "SERVICE_MIGRATION_INVALID", (
        f"Expected Path B permanent lockout SERVICE_MIGRATION_INVALID, got {res_abs}"
    )

    # NEGATIVE CONTROL: Same migration when predecessor grant created at h=350, spent at h=450 (<= 256 blocks) -> ADMIT!
    cv_ok, res_ok, ctx_ok = _run_e2e_migration(h_create=350, h_spend=450)
    pout_ok = cv_ok["txs"][ctx_ok["pseal_txid"]]["outputs"]["0"]
    assert cv_ok["node_reachable"] is True and isinstance(pout_ok.get("spent_by_txid"), str), pout_ok
    assert res_ok.verdict == "ADMIT", f"Negative control failed: expected ADMIT, got {res_ok}"

    print("[PASS] H-XM-07 (Class I, HIGH) verified end-to-end with ColdNamecoinObserver + Draft 2020-12 schemas ON:")
    print(f"  Path A (h_create=100, h_spend=400, >256 blks): adapter node_reachable={cv_old['node_reachable']} -> verify_migration={res_old.verdict}/{res_old.refusal_code} (PERMANENT LOCKOUT)")
    print(f"  Path B (SL-LDGR-011 absent_from_utxo=True):    verify_migration={res_abs.verdict}/{res_abs.refusal_code} (PERMANENT LOCKOUT)")
    print(f"  Control (h_create=350, h_spend=450, <=256):    adapter spent_by_txid={pout_ok['spent_by_txid'][:12]}.. -> verify_migration={res_ok.verdict}")


if __name__ == "__main__":
    main()
