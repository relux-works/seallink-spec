#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-02 (Badge I, tier-2).

Target:
  - conformance/schemas/chainview.schema.json#/$defs/ChainViewTx (L225, L238) vs
    spec/SPEC-02-ledger-and-names.md §2.2 (L68) & §5.2 (L270)
  - tools/seallink_verifier.py Tier1Verifier._collect_rec_opreturns (L3211-3282)
    & _extract_slnk_bytes_strict (L3285-3325)

Demonstrates three real Badge I defects on Draft 2020-12 schema-valid ChainViews:
  1. Asymmetric optional-`vout` deduplication false refusal: when a single valid
     SLNK OP_RETURN output on a confirmed OP_NAME_UPDATE is materialized in
     `update.opreturns` (with explicit `vout=0`) AND in `chain.txs[txid].opreturns`
     with schema-legal omitted `vout`, `_extract_slnk_bytes_strict` fails to match
     `c_vo=None` against `existing_v_spk={(0, spk)}` and appends a duplicate copy,
     causing `resolve_name` to spuriously refuse `CHAIN_FRAME_INVALID`.
  2. `value_sat`-blind `(vout, spk)` deduplication shadowing: when `opreturns[0]`
     claims `{"vout": 0, "script_pubkey_hex": S, "value_sat": 0}` while
     `outputs["0"]` carries conflicting non-zero `{"script_pubkey_hex": S, "value_sat": 546}`,
     `_collect_rec_opreturns` silently ignores `outputs["0"]` instead of refusing
     `CHAIN_FRAME_INVALID` (violating exact `(vout, script_pubkey_hex, value_sat)` dedup).
  3. Direct schema-vs-prose contradiction: `chainview.schema.json` L225/L238 still
     prescribe shadowing precedence `opreturns[] > 6a outputs{} > opreturn_hex`
     while `SPEC-02 §2.2/§5.2` mandate union merging.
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


def _assert_schema_valid(schema_file: str, ptr: str, obj: object, label: str) -> None:
    ref = f"{_ID_BY_NAME[schema_file]}#{ptr}" if ptr else _ID_BY_NAME[schema_file]
    v = Draft202012Validator({"$ref": ref}, registry=_SCHEMA_REG)
    errs = list(v.iter_errors(obj))
    assert not errs, f"{label} failed Draft 2020-12 validation against {schema_file}#{ptr}: {errs[0].message}"


def _h(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _owner_fixture() -> tuple[dict, bytes]:
    sk_own = sl.deterministic_privkey("h-s2-02-owner")
    pol_own = {"kind": "key", "pk": sl.compressed_pubkey(sk_own)}
    spk_own = sl.compile_script_policy(pol_own)[0]
    return pol_own, spk_own


def _build_chain_with_0x10(
    *,
    upd_opreturns: list[dict] | None = None,
    tx_opreturns: list[dict] | None = None,
    tx_outputs: dict[str, dict] | None = None,
) -> tuple[dict, dict, dict]:
    pol_own, spk_own = _owner_fixture()
    x_grant = sl.xonly_pubkey(sl.deterministic_privkey("h-s2-02-grant"))

    reg = {"txid": _h("h-s2-02-reg"), "vout": 0}
    tx_u1 = _h("h-s2-02-u1")
    blk_100 = _h("h-s2-02-blk-100")
    blk_150 = _h("h-s2-02-blk-150")
    blk_tip = _h("h-s2-02-blk-200")

    val_bytes = sl.jcs_encode({"link": {"grant": x_grant}})
    fu_script = sl.encode_name_output(
        "NAME_FIRSTUPDATE", spk_own, name=b"id/alice", rand=b"\x11" * 20, value=val_bytes
    ).hex()
    u1_script = sl.encode_name_output(
        "NAME_UPDATE", spk_own, name=b"id/alice", value=val_bytes
    ).hex()

    u1_rec: dict = {
        "block_hash": blk_150,
        "block_time": NOW_TS - 300,
        "confirmed_height": 150,
        "op": "NAME_UPDATE",
        "output_script_hex": u1_script,
        "owner_policy": pol_own,
        "prev_input": {
            "sighash_bytes": [1],
            "txid": reg["txid"],
            "vout": 0,
            "witness_policy": pol_own,
        },
        "txid": tx_u1,
        "vout": 1,
    }
    if upd_opreturns is not None:
        u1_rec["opreturns"] = upd_opreturns

    tx_rec: dict = {
        "block_hash": blk_150,
        "block_time": NOW_TS - 300,
        "confirmed_height": 150,
        "outputs": tx_outputs if tx_outputs is not None else {
            "1": {"script_pubkey_hex": u1_script, "value_sat": 1000},
        },
        "version": 0x7100,
    }
    if tx_opreturns is not None:
        tx_rec["opreturns"] = tx_opreturns

    chain_raw = {
        "best_header_height": 200,
        "block_times": {"100": NOW_TS - 600, "150": NOW_TS - 300, "200": NOW_TS - 60},
        "blocks": {blk_100: 100, blk_150: 150, blk_tip: 200},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blk_tip, "healthy": True, "height": 200, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {
            "id/alice": {
                "registration": reg,
                "updates": [
                    {
                        "block_hash": blk_100,
                        "block_time": NOW_TS - 600,
                        "confirmed_height": 100,
                        "firstupdate_self_funded": True,
                        "op": "NAME_FIRSTUPDATE",
                        "output_script_hex": fu_script,
                        "owner_policy": pol_own,
                        "txid": reg["txid"],
                        "vout": 0,
                    },
                    u1_rec,
                ],
            }
        },
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blk_tip, "height": 200},
            "start": {"hash": blk_tip, "height": 200},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blk_tip,
        "tip_header_time": NOW_TS - 60,
        "tip_height": 200,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {tx_u1: tx_rec},
    }
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", chain_raw, "ChainViewSnapshot")
    return chain_raw, reg, pol_own


def test_regression_control() -> None:
    """Close correct variant: explicit matching vout=0 on both update.opreturns and chain.txs[txid] admits cleanly;
    two genuinely distinct SLNK outputs at vout=0 and vout=2 are refused CHAIN_FRAME_INVALID."""
    _, spk_own = _owner_fixture()
    slnk_hex = sl.encode_opreturn(0x10, _h("h-s2-02-cand-id"), 0x00).hex()

    ch_ok, reg, pol_own = _build_chain_with_0x10(
        upd_opreturns=[{"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 0}],
        tx_opreturns=[{"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 0}],
        tx_outputs={
            "0": {"script_pubkey_hex": slnk_hex, "value_sat": 0},
            "1": {"script_pubkey_hex": spk_own.hex(), "value_sat": 1000},
        },
    )
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    rec, err = v.resolve_name("id/alice", sv.ChainView(ch_ok), expected_owner_policy=pol_own, expected_registration=reg)
    assert err is None and rec is not None, f"Expected clean resolve_name admit, got err={err}"
    assert len(rec["_recovery_cancels"]) == 1, "Expected 1 decoded 0x10 cancel"

    ch_dup, reg2, pol2 = _build_chain_with_0x10(
        upd_opreturns=[
            {"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 0},
            {"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 2},
        ],
    )
    _, err2 = v.resolve_name("id/alice", sv.ChainView(ch_dup), expected_owner_policy=pol2, expected_registration=reg2)
    assert err2 == "CHAIN_FRAME_INVALID", f"Expected CHAIN_FRAME_INVALID on 2 distinct SLNK outputs, got {err2}"


def test_demonstration_gap() -> None:
    """Demonstrates Badge I gaps in tools/seallink_verifier.py + chainview.schema.json."""
    slnk_hex = sl.encode_opreturn(0x10, _h("h-s2-02-cand-id"), 0x00).hex()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # Gap 1: Single SLNK output with explicit vout=0 on update.opreturns and schema-legal omitted vout on chain.txs[txid].opreturns
    ch_asym, reg_a, pol_a = _build_chain_with_0x10(
        upd_opreturns=[{"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 0}],
        tx_opreturns=[{"script_pubkey_hex": slnk_hex, "value_sat": 0}],  # vout legally omitted per ChainViewOpReturn
    )
    rec_a, err_a = v.resolve_name("id/alice", sv.ChainView(ch_asym), expected_owner_policy=pol_a, expected_registration=reg_a)

    # Gap 2: Conflicting value_sat at same (vout=0, script_pubkey_hex=slnk_hex) across opreturns[] (0) vs outputs["0"] (546)
    ch_val_conflict, reg_b, pol_b = _build_chain_with_0x10(
        upd_opreturns=None,
        tx_opreturns=[{"script_pubkey_hex": slnk_hex, "value_sat": 0, "vout": 0}],
        tx_outputs={"0": {"script_pubkey_hex": slnk_hex, "value_sat": 546}},
    )
    _, err_b = v.resolve_name("id/alice", sv.ChainView(ch_val_conflict), expected_owner_policy=pol_b, expected_registration=reg_b)

    # Gap 3: Schema-vs-prose contradiction in conformance/schemas/chainview.schema.json
    cv_schema = json.loads((REPO_ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text("utf-8"))
    out_desc = cv_schema["$defs"]["ChainViewTx"]["properties"]["outputs"]["description"]
    schema_claims_precedence = "opreturns[] > 6a outputs{}" in out_desc

    assert err_a is None and rec_a is not None, (
        f"H-S2-02 Badge I CONFIRMED (Gap 1): Single SLNK output with vout=0 on update.opreturns and "
        f"schema-valid omitted vout on chain.txs[txid].opreturns spuriously refused err={err_a!r} "
        f"(Gap 2 value_sat=0 vs 546 conflict err={err_b!r} [expected CHAIN_FRAME_INVALID]; "
        f"Gap 3 chainview.schema.json claims shadowing precedence={schema_claims_precedence})"
    )
    assert err_b == "CHAIN_FRAME_INVALID", (
        f"H-S2-02 Badge I CONFIRMED (Gap 2): value_sat=0 in opreturns[] shadowed value_sat=546 in outputs['0'], got err={err_b!r}"
    )
    assert not schema_claims_precedence, (
        "H-S2-02 CONFIRMED (Gap 3): chainview.schema.json states shadowing precedence 'opreturns[] > 6a outputs{}' "
        "contradicting SPEC-02 §2.2/§5.2 union merge."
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
