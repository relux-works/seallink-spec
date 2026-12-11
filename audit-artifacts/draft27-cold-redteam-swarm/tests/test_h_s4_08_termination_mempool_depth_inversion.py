#!/usr/bin/env python3
"""H-S4-08 Counterexample: Non-monotonic operator_min_depth bypass on mempool 0x08 verify_termination (Badge I, tier-2).

Demonstrates:
  Under operator_min_depth = 6 (standard mainnet depth), verify_termination (L18024 + L18034)
  ADMITs a 0-confirmation mempool 0x08 spend_txid (stx_h is None -> skips depth check!), yet
  REFUSES CHAIN_DEPTH_INSUFFICIENT on the exact same 0x08 transaction once it receives 1..5
  confirmations (non-monotonic accept -> refuse -> accept flapping on live confirmed 0x08 spends!).
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-08:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-08:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    k_a, k_b = _kp("alice-gr"), _kp("bob-gr")
    k_sa, k_sb = _kp("seal-a"), _kp("seal-b")
    sa_pk, sb_pk = sorted([k_sa["comp"], k_sb["comp"]])

    seal_pol = {"kind": "branch", "keys": {"a": sa_pk, "b": sb_pk}, "template": "either_of_2"}
    seal_spk, seal_ws = sl.compile_script_policy(seal_pol)
    assert seal_ws is not None
    seal_tx = _h32("seal-tx")
    spend_tx = _h32("spend-0x08-tx")

    contract = {
        "clause_commitments": [_h32("cl0")],
        "contract_salt": _h32("salt"),
        "genesis": GENESIS_MAIN,
        "network": "main",
        "parties": [
            {"party_id": "alice", "role": "issuer", "signing_policy": {"m": 1, "pks": [k_a["xonly"]]}},
            {"party_id": "bob", "role": "counterparty", "signing_policy": {"m": 1, "pks": [k_b["xonly"]]}},
        ],
        "profile": "org.example/std-v1",
        "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 100},
    }
    _must_schema("schemas/contract.schema.json#/$defs/Contract", contract, "contract")

    tp = {
        "contract_id": sl.object_id(contract),
        "genesis": GENESIS_MAIN,
        "issued_at": now - 1000,
        "network": "main",
        "reason": "voluntary_close",
        "termination_branch": "either_party",
        "type": "seallink-termination/1",
    }
    term_env = sl.sign_envelope(tp, [k_a["sk"]])
    _must_schema("schemas/contract.schema.json#/$defs/TerminationStatement", term_env, "term_env")

    op08 = sl.encode_opreturn(0x08, sl.signing_digest(tp).hex()).hex()
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    spend_inp = {
        "prev_txid": seal_tx,
        "prev_vout": 0,
        "prevout_script_pubkey_hex": seal_spk.hex(),
        "script_sig_hex": "",
        "witness": ["", sig_hex, seal_ws.hex()],
    }

    def _ch_with_spend_state(confirmed_h: int | None, in_mempool: bool) -> dict[str, Any]:
        ch = _make_chain(tip, now)
        ch["txs"][seal_tx] = {
            "block_hash": _h32("blk:100"),
            "block_time": ch["block_times"]["100"],
            "confirmed_height": 100,
            "inputs": [sv.make_segwit_input(_h32("seal-fund"), 0)],
            "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "spent_by_txid": spend_tx, "value_sat": 1000}},
        }
        stx: dict[str, Any] = {
            "in_mempool": in_mempool,
            "inputs": [spend_inp],
            "opreturns": [{"script_pubkey_hex": op08, "value_sat": 0, "vout": 0}],
            "outputs": {"0": {"script_pubkey_hex": op08, "value_sat": 0}},
        }
        if confirmed_h is not None:
            stx["confirmed_height"] = confirmed_h
            stx["block_hash"] = _h32(f"blk:{confirmed_h}")
            stx["block_time"] = ch["block_times"][str(confirmed_h)]
        ch["txs"][spend_tx] = stx
        return ch

    return {
        "ch_depth0_mempool": _ch_with_spend_state(None, True),
        "ch_depth1_conf": _ch_with_spend_state(120, False),
        "ch_depth6_conf": _ch_with_spend_state(115, False),
        "contract": contract,
        "spend_tx": spend_tx,
        "term_env": term_env,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, operator_min_depth=6, enforce_schemas=True, require_jsonschema=True)

    # 1. Depth 6 confirmed 0x08 spend ADMITs
    r6 = ver.verify_termination(fx["term_env"], fx["contract"], sv.ChainView(fx["ch_depth6_conf"]), spend_txid=fx["spend_tx"])
    assert r6.verdict == "ADMIT", f"Depth-6 0x08 control failed: {r6}"

    # 2. Depth 1 confirmed 0x08 spend REFUSES CHAIN_DEPTH_INSUFFICIENT under operator_min_depth=6
    r1 = ver.verify_termination(fx["term_env"], fx["contract"], sv.ChainView(fx["ch_depth1_conf"]), spend_txid=fx["spend_tx"])
    assert r1.verdict == "REFUSE" and r1.refusal_code == "CHAIN_DEPTH_INSUFFICIENT", (
        f"Depth-1 0x08 control failed: {r1}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, operator_min_depth=6, enforce_schemas=True, require_jsonschema=True)

    # Monotonicity invariant: under operator_min_depth=6, a 0-conf mempool 0x08 spend MUST NOT be admitted
    # while a 1-conf confirmed 0x08 spend is refused CHAIN_DEPTH_INSUFFICIENT (or conversely 1-conf must also admit)!
    r0 = ver.verify_termination(fx["term_env"], fx["contract"], sv.ChainView(fx["ch_depth0_mempool"]), spend_txid=fx["spend_tx"])
    r1 = ver.verify_termination(fx["term_env"], fx["contract"], sv.ChainView(fx["ch_depth1_conf"]), spend_txid=fx["spend_tx"])
    assert not (r0.verdict == "ADMIT" and r1.verdict == "REFUSE"), (
        f"H-S4-08 GAP: Non-monotonic operator_min_depth=6 inversion on verify_termination 0x08 spend: "
        f"0-conf mempool returned {r0.verdict}({r0.refusal_code}) while 1-conf confirmed returned "
        f"{r1.verdict}({r1.refusal_code})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)
