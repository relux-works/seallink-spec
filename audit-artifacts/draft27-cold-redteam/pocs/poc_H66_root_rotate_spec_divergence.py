#!/usr/bin/env python3
"""
PoC for H-66 (Class II — Confirmed Spec-Only / Clean-Room Divergence, MEDIUM):
Direct normative contradiction inside SPEC-03 (§3.1 L102 vs §6(3) L208 SL-IDEN-012) on
`root-rotate` fallback to live rotated `link.grant` after `0x0b(role="grant")` compromise.

Demonstrates on unmodified commit bff37882 (strict Draft 2020-12 jsonschema enabled):
  1. Host pins `pinned_grant_policy = P1`. Owner executes confirmed `0x0b(role="grant")`
     compromise break against `P1` and rotates on-chain `link.grant` to `P2`.
  2. Owner submits `seallink-statement/1` (`statement_kind = "root-rotate"`) signed by live `P2`
     with `expected_policy = P1`:
     - Python `tools/seallink_verifier.py` (L18593–18633) ADMITS (`verdict == "ADMIT"`),
       implementing the optional `MAY` branch of `SPEC-03 §3.1` L102.
     - A clean-room Go/Rust implementation following `SPEC-03 §6(3)` L208 (`SL-IDEN-012`:
       "signed strictly by the old `pinned_grant_policy` ... `WIRE_SIGNATURE` on signer mismatch",
       restricting rotated-`link.grant` fallback strictly to `root-cancel`) MUST REFUSE
       `WIRE_SIGNATURE` — deterministic cross-implementation divergence!
  3. Negative controls:
     - Before `0x0b(P1)` compromise exists on-chain, the identical `P2`-signed `root-rotate`
       is refused `WIRE_SIGNATURE` by Python `Tier1Verifier` with 0 journal writes.
     - After `0x0b(P1)` compromise exists on-chain, a `P1`-signed `root-rotate` is refused
       `CRED_ISSUER_CLOSED`, and an unrelated `P3`-signed `root-rotate` is refused `WIRE_SIGNATURE`
       with 0 journal writes.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be available"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h66:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h66:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
    }


def _cleanroom_spec03_s6_root_rotate_check(stmt_env: dict[str, Any], pinned_grant_policy: dict[str, Any]) -> tuple[str, str | None]:
    """Literal SPEC-03 §6(3) L208 SL-IDEN-012 check: root-rotate MUST be signed strictly by old pinned_grant_policy."""
    ok, code = sl.verify_signature_set(
        sl.signing_digest(stmt_env["payload"]),
        stmt_env["signatures"],
        expected_policy=pinned_grant_policy,
        obj_type="seallink-statement/1",
    )
    return ("ADMIT", None) if ok else ("REFUSE", code)


def main() -> int:
    # Verify both conflicting normative clauses exist verbatim in spec/SPEC-03-identity-and-custody.md
    spec03 = (Path(__file__).resolve().parents[3] / "spec" / "SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
    assert "for `root-rotate` as well as `root-cancel`, if the pinned `link.grant` policy was `0x0b`-compromised, the verifier MAY authenticate against the owner's live rotated `link.grant` policy" in spec03
    assert "Routine rotation uses a `root-rotate` statement signed strictly by the old `pinned_grant_policy`" in spec03

    ch_base = _make_chain()
    now = ch_base["now"]
    k_o = _kp("owner")
    k_p1, k_p2, k_p3 = _kp("grant-p1"), _kp("grant-p2"), _kp("attacker-p3")
    p1_pol = {"m": 1, "pks": [k_p1["xonly"]]}
    p2_pol = {"m": 1, "pks": [k_p2["xonly"]]}
    reg = {"txid": _h32("owner-reg"), "vout": 0}
    iss_pin = {"name": "id/alice", "owner_policy": k_o["owner_pol"], "registration": reg}

    # Chain A (no 0x0b compromise yet, but owner rotated link.grant P1 -> P2)
    ch_no0b = copy.deepcopy(ch_base)
    rec_no0b = sv.make_name_history(
        "id/alice", reg, k_o["owner_pol"], {"link": {"grant": k_p1["xonly"]}},
        first_height=748000, update_height=749000,
    )
    u_rot_txid = _h32("rot-tx-no0b")
    prev_u = rec_no0b["updates"][-1]
    rec_no0b["updates"].append({
        "confirmed_height": 749500,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(k_o["owner_pol"])[0], name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_p2["xonly"]}})).hex(),
        "owner_policy": k_o["owner_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": 0, "witness_policy": k_o["owner_pol"]},
        "txid": u_rot_txid,
        "vout": 0,
    })
    for u in rec_no0b["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch_no0b["block_times"][str(u["confirmed_height"])]
    ch_no0b["names"]["id/alice"] = rec_no0b

    # Chain B: Confirmed 0x0b(role="grant") compromise of P1 + rotation to P2!
    ch_0b = copy.deepcopy(ch_base)
    rec_0b = sv.make_name_history(
        "id/alice", reg, k_o["owner_pol"], {"link": {"grant": k_p1["xonly"]}},
        first_height=748000, update_height=749000,
    )
    pu0 = rec_0b["updates"][-1]
    h_c = 749400
    f0b = sl.encode_opreturn(
        0x0B,
        sl.signing_digest({
            "compromised_policy": p1_pol,
            "genesis": GENESIS_MAIN,
            "h_c": h_c,
            "issuer": {"name": "id/alice", "registration": reg},
            "name_input": {"txid": pu0["txid"], "vout": 0},
            "role": "grant",
            "type": "seallink-credential-break/1",
        }).hex(),
        h_c=h_c,
    ).hex()
    rec_0b["updates"].append({
        "confirmed_height": 749500,
        "op": "NAME_UPDATE",
        "opreturn_hex": f0b,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", sl.compile_script_policy(k_o["owner_pol"])[0], name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_p2["xonly"]}})).hex(),
        "owner_policy": k_o["owner_pol"],
        "prev_input": {"sighash_bytes": [1], "txid": pu0["txid"], "vout": 0, "witness_policy": k_o["owner_pol"]},
        "txid": _h32("rot-tx-0b"),
        "vout": 0,
    })
    for u in rec_0b["updates"]:
        u["block_hash"] = _bh(u["confirmed_height"])
        u["block_time"] = ch_0b["block_times"][str(u["confirmed_height"])]
    ch_0b["names"]["id/alice"] = rec_0b

    stmt_payload = {
        "genesis": GENESIS_MAIN,
        "issuer": iss_pin,
        "network": "main",
        "not_after": now + 3600,
        "not_before": now - 60,
        "seq": 1,
        "statement_kind": "root-rotate",
        "subject": {"host_id": "id/host-1", "new_role_policy": p2_pol},
        "type": "seallink-statement/1",
    }
    stmt_p2 = sl.sign_envelope(stmt_payload, [k_p2["sk"]])
    stmt_p1 = sl.sign_envelope(stmt_payload, [k_p1["sk"]])
    stmt_p3 = sl.sign_envelope(stmt_payload, [k_p3["sk"]])

    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True)

    # POSITIVE DIVERGENCE ASSERTION:
    # On Chain B (0x0b(P1) confirmed + live link.grant == P2), Python verifier ADMITS P2-signed root-rotate,
    # while a strict SPEC-03 §6(3) L208 clean-room implementation REFUSES WIRE_SIGNATURE!
    j_div = sv.FencedJournal(_h32("j-div"), chain_scope=("main", GENESIS_MAIN), enabled_modules={"core"})
    r_py = v.verify_statement(
        stmt_p2, sv.ChainView(ch_0b),
        expected_policy=p1_pol, trust_root_pin=iss_pin, local_host_id="id/host-1", journal=j_div,
    )
    r_cleanroom = _cleanroom_spec03_s6_root_rotate_check(stmt_p2, p1_pol)
    assert r_py.verdict == "ADMIT", f"Expected Python verifier ADMIT via §3.1 fallback, got {r_py}"
    assert r_cleanroom == ("REFUSE", "WIRE_SIGNATURE"), f"Expected clean-room §6(3) REFUSE(WIRE_SIGNATURE), got {r_cleanroom}"
    print(
        "[PASS] POSITIVE DIVERGENCE (H-66 / Class II): On confirmed 0x0b(grant) compromise of P1 + rotation to P2, "
        "Python seallink_verifier ADMITs P2-signed root-rotate (SPEC-03 §3.1 L102 MAY fallback) while strict "
        "SPEC-03 §6(3) L208 (SL-IDEN-012) clean-room verifier REFUSEs WIRE_SIGNATURE."
    )

    # NEGATIVE CONTROLS:
    # (a) Before 0x0b(P1), P2-signed root-rotate is refused WIRE_SIGNATURE with 0 journal writes
    j_nc1 = sv.FencedJournal(_h32("j-nc1"), chain_scope=("main", GENESIS_MAIN), enabled_modules={"core"})
    r_nc1 = v.verify_statement(
        stmt_p2, sv.ChainView(ch_no0b),
        expected_policy=p1_pol, trust_root_pin=iss_pin, local_host_id="id/host-1", journal=j_nc1,
    )
    assert r_nc1.verdict == "REFUSE" and r_nc1.refusal_code == "WIRE_SIGNATURE" and j_nc1.pos == 0, (r_nc1, j_nc1.pos)

    # (b) After 0x0b(P1), old compromised P1-signed root-rotate is refused CRED_ISSUER_CLOSED
    j_nc2 = sv.FencedJournal(_h32("j-nc2"), chain_scope=("main", GENESIS_MAIN), enabled_modules={"core"})
    r_nc2 = v.verify_statement(
        stmt_p1, sv.ChainView(ch_0b),
        expected_policy=p1_pol, trust_root_pin=iss_pin, local_host_id="id/host-1", journal=j_nc2,
    )
    assert r_nc2.verdict == "REFUSE" and r_nc2.refusal_code == "CRED_ISSUER_CLOSED", r_nc2

    # (c) After 0x0b(P1), unrelated attacker P3-signed root-rotate is refused WIRE_SIGNATURE with 0 writes
    j_nc3 = sv.FencedJournal(_h32("j-nc3"), chain_scope=("main", GENESIS_MAIN), enabled_modules={"core"})
    r_nc3 = v.verify_statement(
        stmt_p3, sv.ChainView(ch_0b),
        expected_policy=p1_pol, trust_root_pin=iss_pin, local_host_id="id/host-1", journal=j_nc3,
    )
    assert r_nc3.verdict == "REFUSE" and r_nc3.refusal_code == "WIRE_SIGNATURE" and j_nc3.pos == 0, (r_nc3, j_nc3.pos)

    print(
        "[PASS] NEGATIVE CONTROL (H-66): Pre-0x0b P2-signed root-rotate -> WIRE_SIGNATURE (0 writes); "
        "post-0x0b P1-signed -> CRED_ISSUER_CLOSED; post-0x0b attacker P3-signed -> WIRE_SIGNATURE (0 writes)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
