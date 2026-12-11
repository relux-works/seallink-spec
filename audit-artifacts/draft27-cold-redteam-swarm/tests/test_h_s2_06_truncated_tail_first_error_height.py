#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-06 (Badge II, tier-2).

Target:
  - spec/SPEC-02-ledger-and-names.md §3.3 item 5 (SL-LDGR-007, L156)
  - spec/SPEC-04-origin-and-guardianship.md §6.1(4) (L265)
  - tools/seallink_verifier.py Tier1Verifier.resolve_name (L4304-4313)
    & _scan_confirmed_0x0b_breaks (L4883-4923)

Badge II (Rulebook-Only / Clean-Room Divergence):
  - `tools/seallink_verifier.py` ALREADY defends unbroken lineages with
    `history_truncated == True` and explicit `first_error_height > at_height`
    (refusing `NAME_HISTORY_UNAVAILABLE` because `stopped_at_h_seg` stays `None`
    so a truncated tail cannot silently hide a valid post-`at_height` `0x0b`
    compromise break), while cleanly admitting post-custody-break truncation
    when `at_height < h_seg <= first_error_height`.
  - HOWEVER, `SPEC-02 §3.3` item 5 (L156) specifies unconditional
    `NAME_HISTORY_UNAVAILABLE` ONLY when `first_error_height` is omitted (`None`),
    and NEVER states the normative predicate when `first_error_height` IS present!
    A clean-room Go/Rust implementer extrapolating `first_error_height > at_height`
    from `SPEC-04 §6.1(4)` (`first_error_height >= cutoff`) will falsely ADMIT an
    unbroken truncated lineage whose truncated tail can hide a valid `0x0b` break!
  (Note: Round-1 Control B `first_error_height == h_seg` was verified sound in
  Round 2 due to contiguous Namecoin UTXO `prev_input` chaining and is explicitly
  retracted.)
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


def _build_truncated_lineage(*, with_break_at_200: bool, first_error_height: int) -> tuple[dict, dict, dict]:
    sk1 = sl.deterministic_privkey("h-s2-06-p1")
    pol1 = {"kind": "key", "pk": sl.compressed_pubkey(sk1)}
    spk1 = sl.compile_script_policy(pol1)[0]

    sk2 = sl.deterministic_privkey("h-s2-06-p2")
    pol2 = {"kind": "key", "pk": sl.compressed_pubkey(sk2)}
    spk2 = sl.compile_script_policy(pol2)[0]

    x_cred = sl.xonly_pubkey(sl.deterministic_privkey("h-s2-06-cred"))
    reg = {"txid": _h("h-s2-06-reg"), "vout": 0}
    blks = {h: _h(f"h-s2-06-blk-{h}") for h in (100, 150, 200, 350)}

    val_b = sl.jcs_encode({"link": {"cred": x_cred}})
    updates = [
        {
            "block_hash": blks[100],
            "block_time": NOW_TS - 2560,
            "confirmed_height": 100,
            "firstupdate_self_funded": True,
            "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=b"id/ca", rand=b"\x11" * 20, value=val_b).hex(),
            "owner_policy": pol1,
            "txid": reg["txid"],
            "vout": 0,
        }
    ]
    if with_break_at_200:
        updates.append({
            "block_hash": blks[200],
            "block_time": NOW_TS - 1560,
            "confirmed_height": 200,
            "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk2, name=b"id/ca", value=b"").hex(),
            "owner_policy": pol2,
            "prev_input": {"sighash_bytes": [0x81], "txid": reg["txid"], "vout": 0, "witness_policy": pol1},
            "txid": _h("h-s2-06-u1-break"),
            "vout": 0,
        })

    ch = {
        "best_header_height": 350,
        "block_times": {str(h): NOW_TS - (350 - h) * 10 - 60 for h in (100, 150, 200, 350)},
        "blocks": {blks[h]: h for h in (100, 150, 200, 350)},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blks[350], "healthy": True, "height": 350, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {
            "id/ca": {
                "first_error_height": first_error_height,
                "history_truncated": True,
                "registration": reg,
                "updates": updates,
            }
        },
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blks[350], "height": 350},
            "start": {"hash": blks[350], "height": 350},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blks[350],
        "tip_header_time": NOW_TS - 60,
        "tip_height": 350,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {},
    }
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", ch, "ChainViewSnapshot")
    return ch, pol1, reg


def test_regression_control() -> None:
    """Badge II control: Verify unmodified tools/seallink_verifier.py ALREADY refuses NAME_HISTORY_UNAVAILABLE
    on unbroken history_truncated=True with first_error_height=300 > at_height=150 (preventing silent 0x0b hiding),
    while cleanly admitting post-custody-break truncation (h_seg=200 < first_error_height=201)."""
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)

    # 1. Post-custody-break truncation (h_seg=200, first_error_height=201) -> ADMIT at at_height=150
    ch_ok, pol1, reg = _build_truncated_lineage(with_break_at_200=True, first_error_height=201)
    rec_ok, err_ok = v.resolve_name("id/ca", sv.ChainView(ch_ok), expected_owner_policy=pol1, expected_registration=reg, at_height=150)
    assert err_ok is None and rec_ok is not None, f"Expected ADMIT on post-break truncation, got err={err_ok}"

    # 2. Unbroken lineage with history_truncated=True, first_error_height=300 > at_height=150 -> tools/ REFUSES NAME_HISTORY_UNAVAILABLE
    ch_unbrk, pol_u, reg_u = _build_truncated_lineage(with_break_at_200=False, first_error_height=300)
    _, err_unbrk = v.resolve_name("id/ca", sv.ChainView(ch_unbrk), expected_owner_policy=pol_u, expected_registration=reg_u, at_height=150)
    assert err_unbrk == "NAME_HISTORY_UNAVAILABLE", (
        f"Expected tools/ to refuse unbroken truncated lineage with NAME_HISTORY_UNAVAILABLE, got {err_unbrk!r}"
    )


def test_demonstration_gap() -> None:
    """Badge II rulebook-omission proof: SPEC-02 §3.3 item 5 (L156) mandates unconditional refusal ONLY
    when `first_error_height` is omitted (`None`), omitting the exact predicate for non-None `first_error_height`
    (`history_truncated == true` requires BOTH a verified custody break at `at_height < h_seg` AND
    `first_error_height >= h_seg`, never unbroken `first_error_height > at_height`)."""
    spec02 = (REPO_ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text("utf-8")
    l156_lines = [l for l in spec02.splitlines() if "Whenever `history_truncated == true`" in l and "first_error_height" in l]
    assert l156_lines, "Expected SPEC-02 §3.3 L156 first_error_height clause"
    l156 = l156_lines[0]

    states_none_case = "Whenever `history_truncated == true` and `first_error_height` is omitted (`None`)" in l156
    states_non_none_h_seg_bound = (
        "first_error_height >= " in l156
        or "first_error_height > " in l156
        or "first_error_height` is present" in l156
    )

    assert not states_none_case or states_non_none_h_seg_bound, (
        "H-S2-06 Badge II CONFIRMED (Rulebook omission on non-None first_error_height): "
        "SPEC-02 §3.3 item 5 (L156) constrains ONLY `first_error_height` omitted (`None`), omitting the "
        "mandatory predicate that `history_truncated == true` with explicit `first_error_height != None` MUST "
        "still fail closed `NAME_HISTORY_UNAVAILABLE` whenever no custody break occurred at `at_height < h_seg <= "
        "first_error_height` (leaving clean-room Go/Rust verifiers prone to admitting unbroken truncated tails "
        "with `first_error_height > at_height` and silently hiding post-`at_height` `0x0b` compromise breaks)."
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
