#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-09 (Badge I, tier-2).

Target:
  - spec/SPEC-02-ledger-and-names.md §5.1 (SL-LDGR-009, L206) & §2.2 (L68)
  - conformance/schemas/chainview.schema.json#/$defs/ChainViewInput/properties/prevout_script_pubkey_hex (L188)
  - CONFORMANCE.md §3 (L53)
  - tools/seallink_verifier.py Tier1Verifier._tx_satisfies_witness_w (L3615-3623)

Demonstrates two real Badge I Witness Profile W bypasses through public `evaluate_seal`
on Draft 2020-12 schema-valid ChainViewSnapshots:
  1. Phantom `prev_vout` on materialized parent tx: `chain.txs[prev_txid]` IS
     materialized with `outputs = {"1": ...}` (no output `"0"`!), yet input 0
     references `(prev_txid, prev_vout=0)` with a forged `prevout_script_pubkey_hex`.
     `_tx_satisfies_witness_w` falls back to `prevout_script_pubkey_hex` and ADMITS
     instead of refusing `CHAIN_TX_CONSTRUCTION`.
  2. Positively absent parent tx (`prev_txid in chain.absent_txids` with `txindex=true`):
     input 0 references a txid positively proven non-existent on the node, yet
     `_tx_satisfies_witness_w` falls back to `prevout_script_pubkey_hex` and ADMITS
     instead of refusing `CHAIN_TX_CONSTRUCTION`.
  (Also notes Badge II spec wording gap on ColdNamecoinObserver `0x0c` vout!=0 &
  over-cap `B_1` `0x13` scanning where `tools/nc_rpc_adapter.py` already defends.)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def _find_repo_root() -> Path:
    env_root = os.environ.get("SEALLINK_REPO_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root containing tools/seallink_verifier.py")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW_TS = 1770000000

_RESOURCES = []
_ID_BY_NAME: dict[str, str] = {}
for _p in list((REPO_ROOT / "schemas").glob("*.json")) + list((REPO_ROOT / "conformance" / "schemas").glob("*.json")):
    _doc = json.loads(_p.read_text("utf-8"))
    _RESOURCES.append((_doc["$id"], Resource.from_contents(_doc)))
    _ID_BY_NAME[_p.name] = _doc["$id"]
_SCHEMA_REG = Registry().with_resources(_RESOURCES)


def _validate_cv(ch: dict, label: str) -> None:
    v = Draft202012Validator({"$ref": _ID_BY_NAME["chainview.schema.json"] + "#/$defs/ChainViewSnapshot"}, registry=_SCHEMA_REG)
    errs = list(v.iter_errors(ch))
    assert not errs, f"{label} failed Draft 2020-12 ChainViewSnapshot validation: {errs[0].message}"


def _h(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _der_sig_01(seed: str) -> str:
    r_val = int.from_bytes(hashlib.sha256((seed + ":r").encode()).digest(), "big") | (1 << 254)
    s_val = int.from_bytes(hashlib.sha256((seed + ":s").encode()).digest(), "big") | (1 << 254)
    r_b = r_val.to_bytes((r_val.bit_length() + 7) // 8, "big")
    if r_b[0] & 0x80:
        r_b = b"\x00" + r_b
    s_b = s_val.to_bytes((s_val.bit_length() + 7) // 8, "big")
    if s_b[0] & 0x80:
        s_b = b"\x00" + s_b
    body = bytes([0x02, len(r_b)]) + r_b + bytes([0x02, len(s_b)]) + s_b
    return (bytes([0x30, len(body)]) + body + b"\x01").hex()


def _build_seal_case(mode: str) -> tuple[dict, dict]:
    sk_fund = sl.deterministic_privkey("h-s2-09-fund")
    pk_fund = sl.compressed_pubkey(sk_fund)
    spk_fund = sl.compile_script_policy({"kind": "key", "pk": pk_fund})[0].hex()

    sk_other = sl.deterministic_privkey("h-s2-09-other")
    spk_other = sl.compile_script_policy({"kind": "key", "pk": sl.compressed_pubkey(sk_other)})[0].hex()

    sk_seal = sl.deterministic_privkey("h-s2-09-seal")
    pol_seal = {"kind": "key", "pk": sl.compressed_pubkey(sk_seal)}
    spk_seal = sl.compile_script_policy(pol_seal)[0].hex()

    blk_100 = _h("h-s2-09-blk-100")
    blk_110 = _h("h-s2-09-blk-110")
    blk_120 = _h("h-s2-09-blk-120")
    tx_parent = _h("h-s2-09-parent")
    tx_seal = _h("h-s2-09-seal-tx")

    seal_obj = {"script_policy": pol_seal, "txid": tx_seal, "vout": 0}
    txs: dict = {
        tx_seal: {
            "block_hash": blk_110,
            "block_time": NOW_TS - 300,
            "confirmed_height": 110,
            "inputs": [
                {
                    "prev_txid": tx_parent,
                    "prev_vout": 0,
                    "prevout_script_pubkey_hex": spk_fund,
                    "script_sig_hex": "",
                    "witness": [_der_sig_01("h-s2-09"), pk_fund],
                }
            ],
            "outputs": {"0": {"script_pubkey_hex": spk_seal, "value_sat": 1000}},
            "version": 2,
        }
    }
    absent_txids: list[str] = []

    if mode == "valid_unmaterialized":
        # Legitimate fallback: parent tx is neither in chain.txs nor in chain.absent_txids
        pass
    elif mode == "phantom_vout":
        # Parent tx IS materialized, but has ONLY vout "1" (no vout "0"!)
        txs[tx_parent] = {
            "block_hash": blk_100,
            "block_time": NOW_TS - 600,
            "confirmed_height": 100,
            "outputs": {"1": {"script_pubkey_hex": spk_other, "value_sat": 5000}},
            "version": 2,
        }
    elif mode == "absent_parent":
        # Parent tx is positively proven non-existent by txindex=True!
        absent_txids = [tx_parent]
    elif mode == "wrong_spk_materialized":
        # Parent tx IS materialized with vout "0" carrying a DIFFERENT scriptPubKey
        txs[tx_parent] = {
            "block_hash": blk_100,
            "block_time": NOW_TS - 600,
            "confirmed_height": 100,
            "outputs": {"0": {"script_pubkey_hex": spk_other, "value_sat": 5000}},
            "version": 2,
        }
    else:
        raise ValueError(mode)

    ch = {
        "best_header_height": 120,
        "block_times": {"100": NOW_TS - 600, "110": NOW_TS - 300, "120": NOW_TS - 60},
        "blocks": {blk_100: 100, blk_110: 110, blk_120: 120},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blk_120, "healthy": True, "height": 120, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blk_120, "height": 120},
            "start": {"hash": blk_120, "height": 120},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blk_120,
        "tip_header_time": NOW_TS - 60,
        "tip_height": 120,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": txs,
    }
    if absent_txids:
        ch["absent_txids"] = absent_txids
    _validate_cv(ch, f"chain-{mode}")
    return ch, seal_obj


def test_regression_control() -> None:
    """Close correct variants: unmaterialized parent resolves cleanly via prevout_script_pubkey_hex;
    materialized parent with mismatching vout 0 script is rejected CHAIN_TX_CONSTRUCTION."""
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    ch_ok, seal_ok = _build_seal_case("valid_unmaterialized")
    st_ok, err_ok, _ = v.evaluate_seal(seal_ok, sv.ChainView(ch_ok))
    assert st_ok == "unspent" and err_ok is None, f"Expected clean unspent seal, got {(st_ok, err_ok)}"

    ch_bad, seal_bad = _build_seal_case("wrong_spk_materialized")
    st_bad, err_bad, _ = v.evaluate_seal(seal_bad, sv.ChainView(ch_bad))
    assert err_bad == "CHAIN_TX_CONSTRUCTION", f"Expected CHAIN_TX_CONSTRUCTION on wrong spk, got {(st_bad, err_bad)}"


def test_demonstration_gap() -> None:
    """Demonstrates Badge I Witness Profile W fallback bypasses in _tx_satisfies_witness_w."""
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # Gap 1: Parent tx IS materialized with outputs={"1": ...} (no vout "0"), yet fallback admits phantom prev_vout=0!
    ch_ph, seal_ph = _build_seal_case("phantom_vout")
    st_ph, err_ph, _ = v.evaluate_seal(seal_ph, sv.ChainView(ch_ph))

    # Gap 2: Parent tx is positively proven non-existent in chain.absent_txids (txindex=True), yet fallback admits!
    ch_ab, seal_ab = _build_seal_case("absent_parent")
    st_ab, err_ab, _ = v.evaluate_seal(seal_ab, sv.ChainView(ch_ab))

    assert err_ph == "CHAIN_TX_CONSTRUCTION", (
        f"H-S2-09 Badge I CONFIRMED: _tx_satisfies_witness_w fell back to prevout_script_pubkey_hex on "
        f"phantom prev_vout=0 of materialized chain.txs[prev_txid] (got status={st_ph!r}, err={err_ph!r}; "
        f"absent_txids parent also got status={st_ab!r}, err={err_ab!r}, both expected CHAIN_TX_CONSTRUCTION)!"
    )
    assert err_ab == "CHAIN_TX_CONSTRUCTION", (
        f"H-S2-09 Badge I CONFIRMED: _tx_satisfies_witness_w admitted parent txid in chain.absent_txids "
        f"(got status={st_ab!r}, err={err_ab!r})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (no gap detected)", file=sys.stderr)
    sys.exit(3)
