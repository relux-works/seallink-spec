#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-07 (Badge I, tier-2).

Target:
  - spec/SPEC-02-ledger-and-names.md §2.2 (L64, L66, L68) & §4 (L184, L195)
  - conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot (L278, L318, L329)
  - tools/seallink_verifier.py Tier1Verifier.check_chain_observation (L3455-3514),
    check_rebracket (L3524-3565), and _height_block_time (L11751-11756)

Demonstrates 4 real Badge I BIP-113 MTP(11) & clock consistency gaps on Draft 2020-12
schema-valid ChainViewSnapshots:
  1. `tip_median_time_past > now + S` is unchecked by `check_chain_observation`
     (returns `None` even when `tip_median_time_past = now + 100000`).
  2. `block_times[str(tip_height)] != tip_median_time_past` is unchecked.
  3. `ChainViewTx.block_time` (and `ChainViewConfirmedNameUpdate.block_time`) are never
     validated against `block_times[str(confirmed_height)]`, `tip_median_time_past`,
     or `now + S`, and `_height_block_time` blindly prefers `tx.block_time` over
     `block_times[str(height)]`.
  4. `rebracket_tip.clock_watermark < chain.clock_watermark` (monotonic clock watermark
     regression across the closing bracket) is unchecked by `check_rebracket`.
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


def _base_chain() -> dict:
    b200 = _h("h-s2-07-blk-200")
    b500 = _h("h-s2-07-blk-500")
    tx_200 = _h("h-s2-07-tx-200")
    ch = {
        "best_header_height": 500,
        "block_times": {"200": NOW_TS - 3000, "500": NOW_TS - 60},
        "blocks": {b200: 200, b500: 500},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": b500, "healthy": True, "height": 500, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": b500, "height": 500},
            "start": {"hash": b500, "height": 500},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": b500,
        "tip_header_time": NOW_TS - 60,
        "tip_height": 500,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {
            tx_200: {
                "block_hash": b200,
                "block_time": NOW_TS - 3000,
                "confirmed_height": 200,
                "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20, "value_sat": 1000}},
                "version": 2,
            }
        },
    }
    _validate_cv(ch, "base_chain")
    return ch


def test_regression_control() -> None:
    """Close correct variants: consistent MTP(11) snapshot passes; block_times > now + S fails CHAIN_CLOCK_ERROR."""
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, future_bound_s=600)

    ch_ok = _base_chain()
    assert v.check_chain_observation(sv.ChainView(ch_ok)) is None

    ch_bad_bt = _base_chain()
    ch_bad_bt["block_times"]["200"] = NOW_TS + 1200
    _validate_cv(ch_bad_bt, "bad_bt")
    assert v.check_chain_observation(sv.ChainView(ch_bad_bt)) == "CHAIN_CLOCK_ERROR"

    ch_bad_rb = _base_chain()
    ch_bad_rb["rebracket_tip"] = {
        "clock_watermark": NOW_TS + 50,
        "hash": ch_bad_rb["tip_hash"],
        "height": 500,
        "now": NOW_TS + 10,
    }
    _validate_cv(ch_bad_rb, "bad_rb")
    assert v.check_chain_observation(sv.ChainView(ch_bad_rb)) == "CHAIN_CLOCK_ERROR"


def test_demonstration_gap() -> None:
    """Demonstrates 4 unvalidated BIP-113 MTP(11) & clock invariants in check_chain_observation / check_rebracket."""
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, future_bound_s=600)

    # Control A: tip_median_time_past exceeds now + S (by 100,000s!) with block_times omitted
    ch_a = _base_chain()
    del ch_a["block_times"]
    ch_a["tip_median_time_past"] = NOW_TS + 100000
    _validate_cv(ch_a, "control_a")
    err_a = v.check_chain_observation(sv.ChainView(ch_a))

    # Control B: block_times["500"] disagrees with tip_median_time_past
    ch_b = _base_chain()
    ch_b["block_times"]["500"] = NOW_TS - 2500
    _validate_cv(ch_b, "control_b")
    err_b = v.check_chain_observation(sv.ChainView(ch_b))

    # Control C: ChainViewTx.block_time at height 200 contradicts block_times["200"], exceeds tip_median_time_past & now + S
    ch_c = _base_chain()
    tx_200 = next(iter(ch_c["txs"]))
    ch_c["txs"][tx_200]["block_time"] = NOW_TS + 999999
    _validate_cv(ch_c, "control_c")
    err_c = v.check_chain_observation(sv.ChainView(ch_c))

    # Control D: rebracket_tip.clock_watermark regresses backwards (< chain.clock_watermark)
    ch_d = _base_chain()
    ch_d["rebracket_tip"] = {
        "clock_watermark": NOW_TS - 5000,
        "hash": ch_d["tip_hash"],
        "height": 500,
        "now": NOW_TS + 5,
    }
    _validate_cv(ch_d, "control_d")
    err_d = v.check_chain_observation(sv.ChainView(ch_d))

    assert err_a == "CHAIN_CLOCK_ERROR", (
        f"H-S2-07 Badge I CONFIRMED: check_chain_observation returned err_a={err_a!r} for "
        f"tip_median_time_past=now+100000 (> now+S); err_b={err_b!r} for block_times[tip]!=tip_median_time_past; "
        f"err_c={err_c!r} for tx.block_time=now+999999 (!= block_times['200']); "
        f"err_d={err_d!r} for regressed rebracket_tip.clock_watermark!"
    )
    assert err_b in ("CHAIN_CLOCK_ERROR", "CHAIN_OBSERVATION_VOID"), f"Control B passed: {err_b!r}"
    assert err_c in ("CHAIN_CLOCK_ERROR", "CHAIN_OBSERVATION_VOID"), f"Control C passed: {err_c!r}"
    assert err_d == "CHAIN_CLOCK_ERROR", f"Control D passed: {err_d!r}"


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
