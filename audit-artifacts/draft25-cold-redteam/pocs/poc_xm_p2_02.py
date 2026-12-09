#!/usr/bin/env python3
"""PoC for P2-XM-02 (Class I, HIGH — New Phase-2 Second-Order Code Bug):
Pre-`approval_command` Durable `FencedJournal` & External CAS Witness Pollution
in `Tier1Verifier.verify_federation_disclosure(phase="pii_disclosure")` (and
pre-`trusted_peers` Pollution in `phase="screening"`).

Root cause (`tools/seallink_verifier.py` L21096, L21138, L21162, L21183, L21201):
  `SPEC-07 §3` L70 explicitly mandates deferring ALL request-triggered durable
  `FencedJournal` / CAS writes strictly until AFTER authentication of the grant
  "(and in Phase 2, the L2 `seallink-owner-command/1`)".
  While `D25-FIX-07 (M01d)` deferred recipient-origin closures (L21248) and
  `verify_owner_command` closures (L21350) in Phase 2, it left FIVE earlier
  live `journal` closure write sites UNGUARDED before `approval_command` (L21291)
  and before `trusted_peers` / capability checks (L21258-21268):
    - L21096: issuer `verify_origin_and_status(..., journal=journal)`
    - L21138: issuer `CRED_ISSUER_CLOSED` (`0x0b`)
    - L21162: issuer `NAME_ROLE_CHANGED`
    - L21183: `evaluate_seal(gp["revocation"]["seal"], ..., journal=journal)` -> `SEAL_SPENT`
    - L21201: `_verify_contract_and_framework(..., journal=journal)` -> contract/framework closures

Exploit:
  1. Phase 2 (`pii_disclosure`) with `approval_command = None` (ZERO L2 device key!)
     and a previously-revoked grant of `trust_root_pin` (spent seal):
     `verify_federation_disclosure` mutates `journal` (`pos: 0 -> 1`, `SEAL_SPENT`)
     AND advances the external CAS witness (`ew["pos"]: 0 -> 1`) BEFORE L21291
     ever checks `approval_command`!
  2. Phase 1 (`screening`) with an UNTRUSTED caller (`peer_id = "id/untrusted-stranger"`
     not in `policy.trusted_peers`!) presenting the same spent grant:
     `verify_federation_disclosure` STILL mutates `journal` (`pos: 0 -> 1`) AND
     advances the external CAS witness BEFORE L21268 checks `policy.trusted_peers`!
  3. Negative control: When the grant's seal is UNSPENT, calling Phase 2 with
     `approval_command = None` refuses `FEDERATION_POLICY_DENIED` with ZERO
     journal writes (`pos == 0`, `ew["pos"] == 0`).

Runs strictly against unmodified `tools/seallink_verifier.py` with Draft 2020-12
JSON Schema validation enabled (`require_jsonschema=True`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
CHAIN_SCOPE = ("main", GENESIS)
TIP_H = 750000
NOW = 1770000000


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-p2-xm-02:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-p2-xm-02:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain() -> dict[str, Any]:
    blks = {_bh(h): h for h in range(TIP_H - 3000, TIP_H + 1)}
    btimes = {str(h): NOW - (TIP_H - h) * 600 for h in range(TIP_H - 3000, TIP_H + 1)}
    fund_k = _kp("funder")
    fund_tx = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": TIP_H,
        "tip_hash": _bh(TIP_H),
        "tip_header_time": NOW - 60,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 100,
        "tip_median_time_past": NOW - 300,
        "credible_utc_interval": [NOW - 10, NOW + 10],
        "best_header_height": TIP_H,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": TIP_H, "hash": _bh(TIP_H)},
            "end": {"height": TIP_H, "hash": _bh(TIP_H)},
        },
        "comparison_peers": [
            {"id": "p1", "height": TIP_H, "hash_at_tip": _bh(TIP_H), "healthy": True},
            {"id": "p2", "height": TIP_H, "hash_at_tip": _bh(TIP_H), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_tx: {
                "block_hash": _bh(TIP_H - 2500),
                "block_time": btimes[str(TIP_H - 2500)],
                "confirmed_height": TIP_H - 2500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_tx": fund_tx,
        "_fund_k": fund_k,
    }


def _w_in(ch: dict[str, Any], prev_tx: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        prev_tx or ch["_fund_tx"],
        prev_vout,
        sighash=0x01,
        witness_extra=[ki["pk33"]],
        prevout_script_pubkey_hex=ki["p2wpkh_spk"],
    )


def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None) -> None:
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)],
        "outputs": copy.deepcopy(outputs),
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]) -> None:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=749000)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert sv.jsonschema_available() is True, "Draft 2020-12 jsonschema MUST be enabled"
    verifier = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    ch = _make_chain()
    k_tr_o, k_tr_g = _kp("tr-o"), _kp("tr-g")
    k_peer_o = _kp("peer-o")
    k_vault = _kp("vault")
    k_gseal = _kp("gseal")

    tr_reg = {"txid": _h32("tr-reg"), "vout": 0}
    peer_reg = {"txid": _h32("peer-reg"), "vout": 0}
    _add_name(ch, "id/holder", tr_reg, k_tr_o["owner_pol"], {"link": {"grant": k_tr_g["xonly"]}})
    _add_name(ch, "id/peer", peer_reg, k_peer_o["owner_pol"], {})
    tr_pin = {"name": "id/holder", "owner_policy": k_tr_o["owner_pol"], "registration": tr_reg}
    tr_gpin = {**tr_pin, "role_policy": {"m": 1, "pks": [k_tr_g["xonly"]]}}

    # Issue a valid grant from trust_root_pin
    seal_tx, iss_tx = _h32("g-stx"), _h32("g-itx")
    _add_tx(
        ch,
        seal_tx,
        TIP_H - 50,
        {
            "0": {"script_pubkey_hex": k_gseal["p2wpkh_spk"], "value_sat": 10000},
            "1": {"script_pubkey_hex": k_gseal["p2wpkh_spk"], "value_sat": 10000},
        },
    )
    gp = {
        "capabilities": [
            {
                "action": "mail/read",
                "quotas": [{"kind": "seallink/count", "max": "1", "resource": "mailbox:id/holder:work", "unit": "calls", "window": "term"}],
                "target": "mailbox:id/holder:work",
            }
        ],
        "executor": {"key": k_vault["xonly"], "name": "id/local-vault"},
        "genesis": GENESIS,
        "issuer": tr_gpin,
        "min_depth": 1,
        "network": "main",
        "not_after_height": TIP_H + 5000,
        "not_before_height": TIP_H - 100,
        "recent_block": _bh(TIP_H - 120),
        "recipient": {"mode": "name", "name": "id/peer", "owner_policy": k_peer_o["owner_pol"], "registration": peer_reg},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": k_gseal["owner_pol"], "txid": seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    g_env = sl.sign_envelope(gp, [k_tr_g["sk"]])
    gid = sl.object_id(gp)
    ch["txs"][seal_tx]["outputs"]["1"]["spent_by_txid"] = iss_tx
    opret = sl.encode_opreturn(
        0x01,
        sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g_env), "grant_id": gid, "type": "seallink-issuance/1"}).hex(),
    ).hex()
    _add_tx(ch, iss_tx, TIP_H - 40, {"0": {"script_pubkey_hex": opret, "value_sat": 0}}, inputs=[_w_in(ch, seal_tx, 1, k_gseal)])

    # Spend the grant's revocation seal on chain (holder revoked old grant)
    ch_spent = copy.deepcopy(ch)
    spend_tx = _h32("g-spend-tx")
    ch_spent["txs"][seal_tx]["outputs"]["0"]["spent_by_txid"] = spend_tx
    _add_tx(ch_spent, spend_tx, TIP_H - 5, {}, inputs=[_w_in(ch_spent, seal_tx, 0, k_gseal)])

    p2_policy = {
        "disclosure_fields": {"email": _h32("alice@example.org")},
        "executor_cfg": {"key": k_vault["xonly"], "name": "id/local-vault"},
        "local_executor_name": "id/local-vault",
        "trust_root_pin": tr_pin,
        "trusted_peers": ["id/peer"],
    }

    # =========================================================================
    # EXPLOIT 1: Phase 2 (`pii_disclosure`) with `approval_command = None` (ZERO L2 key!)
    # mutates FencedJournal AND advances external CAS witness via L21183 SEAL_SPENT!
    # =========================================================================
    ew_p2: dict[str, Any] = {}
    j_p2 = sv.FencedJournal(_h32("j-fed-p2"), external_witness=ew_p2, chain_scope=CHAIN_SCOPE)
    p2_ctx_no_cmd = {
        "approval_command": None,
        "issuance_txid": iss_tx,
        "peer_id": "id/peer",
        "phase": "pii_disclosure",
        "route_hops": [{"actor": "id/peer", "role": "recipient"}],
    }
    res_p2 = verifier.verify_federation_disclosure(p2_policy, p2_ctx_no_cmd, g_env, _clean_ch(ch_spent), journal=j_p2)
    assert res_p2.verdict == "REFUSE" and res_p2.refusal_code == "SEAL_SPENT", res_p2
    assert j_p2.pos == 1 and ew_p2["pos"] == 1 and len(j_p2.closures) == 1, (
        f"Exploit 1 did not reproduce: pos={j_p2.pos}, ew={ew_p2}, closures={j_p2.closures}"
    )

    # =========================================================================
    # EXPLOIT 2: Phase 1 (`screening`) with UNTRUSTED caller (`peer_id="id/stranger"`)
    # STILL mutates FencedJournal AND advances external CAS witness before L21268!
    # =========================================================================
    ew_p1: dict[str, Any] = {}
    j_p1 = sv.FencedJournal(_h32("j-fed-p1"), external_witness=ew_p1, chain_scope=CHAIN_SCOPE)
    p1_ctx_untrusted = {
        "issuance_txid": iss_tx,
        "peer_id": "id/untrusted-stranger",
        "phase": "screening",
    }
    res_p1 = verifier.verify_federation_disclosure(p2_policy, p1_ctx_untrusted, g_env, _clean_ch(ch_spent), journal=j_p1)
    assert res_p1.verdict == "REFUSE" and res_p1.refusal_code == "SEAL_SPENT", res_p1
    assert j_p1.pos == 1 and ew_p1["pos"] == 1 and len(j_p1.closures) == 1, (
        f"Exploit 2 did not reproduce: pos={j_p1.pos}, ew={ew_p1}, closures={j_p1.closures}"
    )

    # =========================================================================
    # NEGATIVE CONTROL: Unspent grant in Phase 2 with `approval_command = None`
    # refuses `FEDERATION_POLICY_DENIED` with ZERO journal writes!
    # =========================================================================
    ew_ctrl: dict[str, Any] = {}
    j_ctrl = sv.FencedJournal(_h32("j-fed-ctrl"), external_witness=ew_ctrl, chain_scope=CHAIN_SCOPE)
    res_ctrl = verifier.verify_federation_disclosure(p2_policy, p2_ctx_no_cmd, g_env, _clean_ch(ch), journal=j_ctrl)
    assert res_ctrl.verdict == "REFUSE" and res_ctrl.refusal_code == "FEDERATION_POLICY_DENIED", res_ctrl
    assert j_ctrl.pos == 0 and ew_ctrl["pos"] == 0 and len(j_ctrl.closures) == 0, (
        f"Negative control failed: pos={j_ctrl.pos}"
    )

    print("[PASS] P2-XM-02 (Class I, HIGH) verified with Draft 2020-12 schemas ON:")
    print(f"  Phase 2 (approval_command=None, spent seal):    {res_p2.verdict}/{res_p2.refusal_code} -> POLLUTED journal pos={j_p2.pos}, CAS witness pos={ew_p2['pos']}!")
    print(f"  Phase 1 (untrusted peer_id, spent seal):        {res_p1.verdict}/{res_p1.refusal_code} -> POLLUTED journal pos={j_p1.pos}, CAS witness pos={ew_p1['pos']}!")
    print(f"  Control (approval_command=None, unspent seal):  {res_ctrl.verdict}/{res_ctrl.refusal_code} -> journal pos={j_ctrl.pos}, CAS witness pos={ew_ctrl['pos']}")


if __name__ == "__main__":
    main()
