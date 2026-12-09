#!/usr/bin/env python3
"""PoC for H-XM-13 (Class I, MEDIUM):
`verify_statement` Asymmetric Custody Deadlock & Host-Binding Bypass.

Seam A (`tools/seallink_verifier.py` L16228-16273):
  D24-FIX-12 (F-34) added a live rotated `link.grant` fallback after
  `0x0b(role="grant")` compromises `expected_policy` (`pinned_grant_policy`),
  BUT restricted it to `and skind == "root-cancel"` ONLY — excluding
  `root-rotate`!
  Consequently, after `0x0b(role="grant")` compromises `K_old` and the owner
  rotates `link.grant` to `K_new`:
    - `root-rotate` signed by `K_old` -> REFUSE `CRED_ISSUER_CLOSED` (L16315)
    - `root-rotate` signed by `K_new` -> REFUSE `WIRE_SIGNATURE` (L16273)
    -> Permanent custody deadlock (owner CANNOT rotate `pinned_grant_policy`!),
  whereas `root-cancel` signed by the exact same `K_new` -> `ADMIT`!

Seam B (`tools/seallink_verifier.py` L16122-16127):
  When `local_host_id` / `expected_host_id` is omitted from standalone
  `verify_statement`, ONLY `root-cancel` fails closed (`DEVICE_UNAUTHORIZED`),
  whereas `root-rotate` and `config-section` carrying a FOREIGN `host_id`
  (`"foreign-host.invalid"`) return `ADMIT`!
  Negative control: Providing `local_host_id="host-1.example"` refuses
  with `DEVICE_UNAUTHORIZED`.

Runs strictly against unmodified `tools/seallink_verifier.py` with Draft 2020-12
JSON Schema validation enabled (`require_jsonschema=True`).
"""
from __future__ import annotations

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
    sk = sl.deterministic_privkey(f"poc-xm-13:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-xm-13:{label}".encode("utf-8")).hex()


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
    k_own = _kp("owner")
    k_old = _kp("grant-old")
    k_new = _kp("grant-new")
    k_next = _kp("grant-next")
    reg = {"txid": _h32("own-reg"), "vout": 0}
    pin = {"name": "id/alice", "owner_policy": k_own["owner_pol"], "registration": reg}

    old_pol = {"m": 1, "pks": [k_old["xonly"]]}
    new_pol = {"m": 1, "pks": [k_new["xonly"]]}
    next_pol = {"m": 1, "pks": [k_next["xonly"]]}

    # Owner had K_old at h=748500, then compromised K_old via 0x0b(role="grant") and rotated link.grant -> K_new at h=749000
    rec = sv.make_name_history(
        "id/alice",
        reg,
        k_own["owner_pol"],
        {"link": {"grant": k_old["xonly"]}},
        first_height=748000,
        update_height=748500,
    )
    prev_u = rec["updates"][-1]
    brk_doc = {
        "compromised_policy": old_pol,
        "genesis": GENESIS,
        "h_c": 748500,
        "issuer": {"name": "id/alice", "registration": reg},
        "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    f0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_doc).hex(), h_c=748500).hex()
    rot_tx = _h32("alice-0b-rot")
    ch["txs"][rot_tx] = {
        "block_hash": _bh(749000),
        "block_time": ch["block_times"]["749000"],
        "confirmed_height": 749000,
        "inputs": [sv.make_segwit_input(ch["_fund_tx"], 0, witness_extra=[ch["_fund_k"]["pk33"]], prevout_script_pubkey_hex=ch["_fund_k"]["p2wpkh_spk"])],
        "outputs": {"0": {"script_pubkey_hex": f0b, "value_sat": 0}},
        "version": 0x7100,
    }
    new_val_b = sl.jcs_encode({"link": {"grant": k_new["xonly"]}})
    rec["updates"].append(
        {
            "block_hash": _bh(749000),
            "block_time": ch["block_times"]["749000"],
            "confirmed_height": 749000,
            "op": "NAME_UPDATE",
            "opreturn_hex": f0b,
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(k_own["p2wpkh_spk"]), name=b"id/alice", value=new_val_b).hex(),
            "owner_policy": k_own["owner_pol"],
            "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": prev_u["vout"], "witness_policy": k_own["owner_pol"]},
            "txid": rot_tx,
            "vout": 0,
        }
    )
    for u in rec["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"]["id/alice"] = rec
    cv = sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})

    # =========================================================================
    # SEAM A: Permanent `root-rotate` custody deadlock after 0x0b(role="grant")
    # =========================================================================
    rr_payload = {
        "genesis": GENESIS,
        "issuer": pin,
        "network": "main",
        "not_after": NOW + 3600,
        "not_before": NOW - 60,
        "seq": 1,
        "statement_kind": "root-rotate",
        "subject": {"host_id": "host-1.example", "new_role_policy": next_pol},
        "type": "seallink-statement/1",
    }
    rr_by_old = sl.sign_envelope(rr_payload, [k_old["sk"]])
    rr_by_new = sl.sign_envelope(rr_payload, [k_new["sk"]])

    res_rr_old = verifier.verify_statement(
        rr_by_old,
        cv,
        expected_policy=old_pol,
        local_host_id="host-1.example",
        journal=sv.FencedJournal(_h32("j-rr-old"), chain_scope=CHAIN_SCOPE),
    )
    assert res_rr_old.verdict == "REFUSE" and res_rr_old.refusal_code == "CRED_ISSUER_CLOSED", res_rr_old

    res_rr_new = verifier.verify_statement(
        rr_by_new,
        cv,
        expected_policy=old_pol,
        local_host_id="host-1.example",
        journal=sv.FencedJournal(_h32("j-rr-new"), chain_scope=CHAIN_SCOPE),
    )
    assert res_rr_new.verdict == "REFUSE" and res_rr_new.refusal_code == "WIRE_SIGNATURE", res_rr_new

    # NEGATIVE CONTROL (asymmetry proof): `root-cancel` signed by the EXACT SAME live rotated K_new -> ADMIT!
    ov_id = _h32("pending-ov-1")
    rc_payload = {
        "genesis": GENESIS,
        "issuer": pin,
        "network": "main",
        "not_after": NOW + 3600,
        "not_before": NOW - 60,
        "seq": 1,
        "statement_kind": "root-cancel",
        "subject": {"host_id": "host-1.example", "override_id": ov_id},
        "type": "seallink-statement/1",
    }
    rc_by_new = sl.sign_envelope(rc_payload, [k_new["sk"]])
    pending_ov = {"effective_height": TIP_H + 500, "host_id": "host-1.example", "override_id": ov_id, "started_height": TIP_H - 508, "state": "pending"}
    res_rc_new = verifier.verify_statement(
        rc_by_new,
        cv,
        expected_policy=old_pol,
        local_host_id="host-1.example",
        pending_override=pending_ov,
        journal=sv.FencedJournal(_h32("j-rc-new"), chain_scope=CHAIN_SCOPE),
    )
    assert res_rc_new.verdict == "ADMIT", f"Control failed: expected root-cancel by K_new ADMIT, got {res_rc_new}"

    # =========================================================================
    # SEAM B: Omitting `local_host_id` admits foreign `host_id` on `root-rotate`
    # and `config-section`, while `root-cancel` fails closed `DEVICE_UNAUTHORIZED`
    # =========================================================================
    foreign_rr = sl.sign_envelope(
        {**rr_payload, "subject": {"host_id": "foreign-host.invalid", "new_role_policy": next_pol}},
        [k_new["sk"]],
    )
    foreign_cfg = sl.sign_envelope(
        {
            "body_sha256": _h32("cfg-body"),
            "genesis": GENESIS,
            "issuer": pin,
            "network": "main",
            "not_after": NOW + 3600,
            "not_before": NOW - 60,
            "seq": 1,
            "statement_kind": "config-section",
            "subject": {"host_id": "foreign-host.invalid", "section": "org.seallink.cfg/net"},
            "type": "seallink-statement/1",
        },
        [k_new["sk"]],
    )
    foreign_rc = sl.sign_envelope(
        {**rc_payload, "subject": {"host_id": "foreign-host.invalid", "override_id": ov_id}},
        [k_new["sk"]],
    )

    res_b_rr = verifier.verify_statement(foreign_rr, cv, expected_policy=new_pol, journal=sv.FencedJournal(_h32("j-b-rr"), chain_scope=CHAIN_SCOPE))
    res_b_cfg = verifier.verify_statement(foreign_cfg, cv, journal=sv.FencedJournal(_h32("j-b-cfg"), chain_scope=CHAIN_SCOPE))
    assert res_b_rr.verdict == "ADMIT", f"Seam B root-rotate did not reproduce: {res_b_rr}"
    assert res_b_cfg.verdict == "ADMIT", f"Seam B config-section did not reproduce: {res_b_cfg}"

    res_b_rc = verifier.verify_statement(foreign_rc, cv, expected_policy=new_pol, pending_override={**pending_ov, "host_id": "foreign-host.invalid"})
    assert res_b_rc.verdict == "REFUSE" and res_b_rc.refusal_code == "DEVICE_UNAUTHORIZED", res_b_rc

    res_b_rr_ctrl = verifier.verify_statement(foreign_rr, cv, expected_policy=new_pol, local_host_id="host-1.example")
    res_b_cfg_ctrl = verifier.verify_statement(foreign_cfg, cv, local_host_id="host-1.example")
    assert res_b_rr_ctrl.verdict == "REFUSE" and res_b_rr_ctrl.refusal_code == "DEVICE_UNAUTHORIZED", res_b_rr_ctrl
    assert res_b_cfg_ctrl.verdict == "REFUSE" and res_b_cfg_ctrl.refusal_code == "DEVICE_UNAUTHORIZED", res_b_cfg_ctrl

    print("[PASS] H-XM-13 (Class I, MEDIUM) verified with Draft 2020-12 schemas ON:")
    print(f"  Seam A (0x0b on K_old): root-rotate(K_old)={res_rr_old.refusal_code}, root-rotate(K_new)={res_rr_new.refusal_code} [DEADLOCK], vs root-cancel(K_new)={res_rc_new.verdict}")
    print(f"  Seam B (omitted local_host_id): foreign root-rotate={res_b_rr.verdict}, config-section={res_b_cfg.verdict}, vs root-cancel={res_b_rc.refusal_code} (with local_host_id: both {res_b_rr_ctrl.refusal_code})")


if __name__ == "__main__":
    main()
