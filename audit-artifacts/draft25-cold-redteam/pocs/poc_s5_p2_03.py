#!/usr/bin/env python3
"""
PoC for P2-S5-03 (New Phase-2 Second-Order Code Bug — Class I, MEDIUM):
`verify_statement(..., _persist_closures=False)` (`tools/seallink_verifier.py:16083`)
silently IGNORES `_persist_closures=False` on FOUR closure-writing paths:
1. Optional `sp["seal"]` (`L16513-16519`): passes `journal=journal` unconditionally to `evaluate_seal`,
   writing a durable `SEAL_SPENT` closure and advancing external CAS witness even when
   `_persist_closures=False`!
2. Default `link.grant` `0x0b` compromise (`L16497-16504`): passes `journal` unconditionally to
   `_record_closure_checked(..., "CRED_ISSUER_CLOSED")` without checking `and _persist_closures`!
3. Default `link.grant` `_verify_rebound_pin` (`L16470-16475`) and `device_proof` `evaluate_seal` /
   `_verify_rebound_pin` (`L16388-16404`): both ignore `_persist_closures=False`!

Negative control:
- The `expected_policy` branch (`L16305`: `if journal is not None and _persist_closures:`) DOES
  honor `_persist_closures=False`, refusing `CRED_ISSUER_CLOSED` with ZERO journal / CAS writes!
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ChainView,
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s5-p2-03:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "owner_pol": {"kind": "key", "pk": pk33},
        "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
    }


def _h32(lbl: str) -> str:
    return sl.sha256(f"poc-s5-p2-03:{lbl}".encode("utf-8")).hex()


def main() -> int:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    ver = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    tip_h = 750000
    now = 1770000000
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("fund")
    fund_txid = _h32("fund-tx")

    k_alice_own = _kp("alice-own")
    k_alice_gr = _kp("alice-gr")
    k_bob_own = _kp("bob-own")
    k_bob_gr = _kp("bob-gr")
    k_sseal = _kp("stmt-seal")

    alice_reg = {"txid": _h32("alice-reg"), "vout": 0}
    alice_pin = {"name": "id/alice", "owner_policy": k_alice_own["owner_pol"], "registration": alice_reg}
    bob_reg = {"txid": _h32("bob-reg"), "vout": 0}
    bob_pin = {"name": "id/bob", "owner_policy": k_bob_own["owner_pol"], "registration": bob_reg}
    sseal_txid = _h32("sseal-tx")

    # Alice has a live 0x0b role="grant" compromise frame (h_c = tip_h - 1500 <= update_height tip_h - 1000)
    alice_hist = make_name_history(
        "id/alice",
        alice_reg,
        k_alice_own["owner_pol"],
        {"link": {"grant": k_alice_gr["xonly"]}},
        first_height=tip_h - 2000,
        update_height=tip_h - 1000,
    )
    u_last = alice_hist["updates"][-1]
    pinp = u_last.get("prev_input")
    n_in = (
        {"txid": pinp["txid"], "vout": pinp["vout"]}
        if isinstance(pinp, dict) and "txid" in pinp and "vout" in pinp
        else {"txid": u_last["txid"], "vout": u_last["vout"]}
    )
    h_c_brk = tip_h - 1500
    brk_pre = {
        "compromised_policy": {"m": 1, "pks": [k_alice_gr["xonly"]]},
        "genesis": GENESIS,
        "h_c": h_c_brk,
        "issuer": {"name": "id/alice", "registration": alice_reg},
        "name_input": n_in,
        "role": "grant",
        "type": "seallink-credential-break/1",
    }
    u_last["opreturn_hex"] = sl.encode_opreturn(0x0B, sl.signing_digest(brk_pre).hex(), h_c=h_c_brk, loc_type=0x00).hex()
    # Bob has a clean live link.grant (no 0x0b), used to test optional sp["seal"] spend
    bob_hist = make_name_history(
        "id/bob",
        bob_reg,
        k_bob_own["owner_pol"],
        {"link": {"grant": k_bob_gr["xonly"]}},
        first_height=tip_h - 2000,
        update_height=tip_h - 1000,
    )
    for hist in (alice_hist, bob_hist):
        for u in hist["updates"]:
            u["block_hash"] = _h32(f"blk-{u['confirmed_height']}")
            u["block_time"] = btimes[str(u["confirmed_height"])]

    ch = ChainView({
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _h32(f"blk-{tip_h}"),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
        "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}, "end": {"height": tip_h, "hash": _h32(f"blk-{tip_h}")}},
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _h32(f"blk-{tip_h}"), "healthy": True}],
        "blocks": blks, "block_times": btimes, "names": {"id/alice": alice_hist, "id/bob": bob_hist},
        "txs": {
            fund_txid: {"block_hash": _h32(f"blk-{tip_h - 2500}"), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fund_k["spk"], "value_sat": 1000000}}},
            sseal_txid: {
                "block_hash": _h32(f"blk-{tip_h - 20}"), "block_time": btimes[str(tip_h - 20)], "confirmed_height": tip_h - 20,
                "inputs": [make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["spk"])],
                "outputs": {"0": {"script_pubkey_hex": k_sseal["spk"], "value_sat": 1000, "spent": True, "spent_by_txid": _h32("spend-sseal")}},
            },
        },
    })

    # --- VECTOR 1: Default link.grant 0x0b compromise writes CRED_ISSUER_CLOSED even with _persist_closures=False! ---
    tb_subj = {"endpoint": "https://example.org", "key_alg": "sha256-spki", "key_hex": _h32("spki"), "transport": "https-tls-spki"}
    stmt_alice = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": alice_pin,
            "network": "main",
            "not_after": now + 3600,
            "not_before": now - 60,
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": tb_subj,
            "type": "seallink-statement/1",
        },
        [k_alice_gr["sk"]],
    )
    ew1 = {"journal_id": _h32("j1"), "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "write_token": 1}
    j1 = FencedJournal(_h32("j1"), chain_scope=("main", GENESIS), external_witness=ew1)
    ew1["commitment"] = j1.commitment
    r1 = ver.verify_statement(stmt_alice, ch, journal=j1, _persist_closures=False)
    assert r1.verdict == "REFUSE" and r1.refusal_code == "CRED_ISSUER_CLOSED", f"Expected CRED_ISSUER_CLOSED, got {r1}"
    assert j1.pos == 1 and ew1["pos"] == 1, f"BUG: _persist_closures=False STILL wrote CRED_ISSUER_CLOSED (pos={j1.pos}, ew={ew1['pos']})"
    assert j1.entries[-1]["kind"] == "closure" and j1.entries[-1]["body"]["cause"] == "CRED_ISSUER_CLOSED"

    # --- NEGATIVE CONTROL: expected_policy branch (L16305) DOES honor _persist_closures=False (0 writes)! ---
    ew_nc = {"journal_id": _h32("j-nc"), "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "write_token": 1}
    j_nc = FencedJournal(_h32("j-nc"), chain_scope=("main", GENESIS), external_witness=ew_nc)
    ew_nc["commitment"] = j_nc.commitment
    r_nc = ver.verify_statement(stmt_alice, ch, journal=j_nc, expected_policy={"m": 1, "pks": [k_alice_gr["xonly"]]}, _persist_closures=False)
    assert r_nc.verdict == "REFUSE" and r_nc.refusal_code == "CRED_ISSUER_CLOSED"
    assert j_nc.pos == 0 and ew_nc["pos"] == 0, f"Negative control failed: expected 0 writes, got pos={j_nc.pos}"

    # --- VECTOR 2: Optional sp["seal"] (L16513) writes SEAL_SPENT even with _persist_closures=False (EVEN under expected_policy)! ---
    stmt_bob_seal = sl.sign_envelope(
        {
            "genesis": GENESIS,
            "issuer": bob_pin,
            "network": "main",
            "not_after": now + 3600,
            "not_before": now - 60,
            "seal": {"script_policy": k_sseal["owner_pol"], "txid": sseal_txid, "vout": 0},
            "seq": 1,
            "statement_kind": "transport-binding",
            "subject": tb_subj,
            "type": "seallink-statement/1",
        },
        [k_bob_gr["sk"]],
    )
    ew2 = {"journal_id": _h32("j2"), "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "write_token": 1}
    j2 = FencedJournal(_h32("j2"), chain_scope=("main", GENESIS), external_witness=ew2)
    ew2["commitment"] = j2.commitment
    r2 = ver.verify_statement(stmt_bob_seal, ch, journal=j2, expected_policy={"m": 1, "pks": [k_bob_gr["xonly"]]}, _persist_closures=False)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "SEAL_SPENT", f"Expected SEAL_SPENT, got {r2}"
    assert j2.pos == 1 and ew2["pos"] == 1, f"BUG: _persist_closures=False STILL wrote SEAL_SPENT on sp['seal'] (pos={j2.pos}, ew={ew2['pos']})"
    assert j2.entries[-1]["kind"] == "closure" and j2.entries[-1]["body"]["cause"] == "SEAL_SPENT"

    print("PASS P2-S5-03 (Class I, MEDIUM): verify_statement(..., _persist_closures=False) still persists CRED_ISSUER_CLOSED (L16497) and SEAL_SPENT on sp['seal'] (L16513) and advances external CAS witness; negative control expected_policy (L16305) writes 0 entries.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
