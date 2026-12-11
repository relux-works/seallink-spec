#!/usr/bin/env python3
"""
H-S5-09 (Badge II, tier-2): Direct normative contradiction between `SPEC-02 §6.2`
L317 + `registry/refusal-codes.json` L32 ("the sole non-closing `SEAL_SPENT` case")
and `SPEC-06 §4 Step 10c` L163 + `SPEC-06 §6(5)` L217 + `tools/seallink_verifier.py:3863-3864`
(non-closing `SEAL_SPENT` on confirmed `0x11` spends at `spend_h <= recovery_boundary_height`).

Root cause:
- `tools/seallink_verifier.py:3863-3864` (`evaluate_single_use_seal`) returns
  `("revoked", "SEAL_SPENT", None)` with ZERO closure written when
  `spend_h <= journal.recovery_boundary_height`, keeping `journal.pos` unchanged
  and returning `SEAL_SPENT` on repeated invocations.
- However, `SPEC-02 §6.2` L317 (the normative owner of `evaluate_single_use_seal`)
  and `registry/refusal-codes.json` L32 explicitly declare foreign `0x11` anti-DoS
  to be `"the sole non-closing SEAL_SPENT case"`. A clean-room implementation
  following `SPEC-02 §6.2` writes `closure(grant, SEAL_SPENT)` on call #1
  (diverging journal `pos`/`c(n)`) and returns `GRANT_CLOSED` instead of
  `SEAL_SPENT` on call #2!
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        p = Path(env).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    cur = Path(__file__).resolve().parent
    for cand in (cur, *cur.parents):
        if (cand / "tools" / "seallink_verifier.py").is_file():
            return cand
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s5-09:{label}".encode("utf-8")).hex()


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s5-09:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _validate_chainview(ch_dict: dict[str, Any]) -> None:
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
        (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
    ):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    doc = json.loads((REPO_ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    errs = list(Draft202012Validator(doc, registry=Registry().with_resources(resources)).iter_errors(ch_dict))
    assert not errs, f"ChainView schema failed: {errs[0].message}"


def _build_single_use_recovery_fixture() -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 300, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 300, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    iss_k = _kp("su-iss")
    gr_k = _kp("su-gr")
    inv_caddr = _h32("inv-caddr")

    su_pol = {
        "kind": "branch",
        "template": "single_use_1_of_2",
        "keys": {"grantee": gr_k["pk33"], "issuer": iss_k["pk33"]},
    }
    su_spk, su_ws = sl.compile_script_policy(su_pol)
    seal_txid = _h32("su-seal-tx")
    use_txid = _h32("su-use-tx")
    seal_obj = {"txid": seal_txid, "vout": 0, "script_policy": su_pol}

    fund_inp = sv.make_segwit_input(fund_txid, 0, witness_extra=[fund_k["pk33"]], prevout_script_pubkey_hex=fund_k["p2wpkh_spk"])
    spend_inp = sv.make_single_use_spend_input(seal_obj, 0)

    ch_dict = {
        "network": "main",
        "genesis": GENESIS,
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
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 200),
                "block_time": btimes[str(tip_h - 200)],
                "confirmed_height": tip_h - 200,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            },
            seal_txid: {
                "block_hash": _bh(tip_h - 20),
                "block_time": btimes[str(tip_h - 20)],
                "confirmed_height": tip_h - 20,
                "inputs": [fund_inp],
                "outputs": {"0": {"script_pubkey_hex": su_spk.hex(), "value_sat": 10000, "spent_by_txid": use_txid}},
            },
            use_txid: {
                "block_hash": _bh(tip_h - 10),
                "block_time": btimes[str(tip_h - 10)],
                "confirmed_height": tip_h - 10,
                "inputs": [spend_inp],
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x11, inv_caddr).hex(), "value_sat": 0}},
            },
        },
    }
    _validate_chainview(ch_dict)
    return {
        "chain": sv.ChainView(ch_dict),
        "seal": seal_obj,
        "use_txid": use_txid,
        "inv_caddr": inv_caddr,
        "gid": _h32("su-gid"),
        "tip_h": tip_h,
        "btimes": btimes,
    }


def test_regression_control() -> None:
    """Reference evaluate_single_use_seal returns non-closing SEAL_SPENT (0 journal writes) when spend_h <= recovery_boundary_height."""
    fx = _build_single_use_recovery_fixture()
    v = sv.Tier1Verifier("main", GENESIS, operator_min_depth=1, require_jsonschema=True)
    j = sv.FencedJournal(_h32("j-ctrl"), external_witness={}, write_token=2, chain_scope=("main", GENESIS))
    b_h = fx["tip_h"] - 5  # recovery_boundary_height > spend_h (tip_h - 10)
    b_t = fx["btimes"][str(b_h)]
    j.append(
        "recovery",
        {
            "fenced_at": b_t - 8000,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": b_h,
            "boundary_header_time": b_t,
        },
        chain=fx["chain"],
    )
    pos_before = j.pos
    status, code, jw = v.evaluate_single_use_seal(
        fx["seal"], fx["use_txid"], fx["inv_caddr"], 1, fx["chain"], journal=j, grant_id=fx["gid"]
    )
    assert status == "revoked" and code == "SEAL_SPENT" and jw is None and j.pos == pos_before, (
        f"Reference must return non-closing SEAL_SPENT (0 writes), got {(status, code, jw, j.pos, pos_before)}"
    )
    assert j.lookup_closure({"subject_id": fx["gid"], "subject_kind": "grant"}) is None


def test_demonstration_gap() -> None:
    """
    Intended cross-spec consistency invariant:
    `SPEC-02 §6.2` and `registry/refusal-codes.json` MUST NOT contradict
    `SPEC-06 §4 Step 10c` / `§6(5)` and `SPEC-03 §3.1` by claiming foreign `0x11`
    anti-DoS is `"the sole non-closing SEAL_SPENT case"`.
    """
    spec02 = (REPO_ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text(encoding="utf-8")
    spec06 = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    reg = json.loads((REPO_ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    seal_spent_ent = next(c for c in reg["codes"] if c["code"] == "SEAL_SPENT")

    spec02_claims_sole = "The **sole** non-closing `SEAL_SPENT` case in SealLink v1.0" in spec02
    reg_claims_sole = (
        "recorded as permanent closure EXCEPT on the anti-DoS mismatching-presentation branch of single-use grantee consumption (SPEC-02 §6.2)."
        in seal_spent_ent["description"]
    )
    spec06_adds_recovery_nonclosing = "refusing **`SEAL_SPENT`** with zero closure written" in spec06

    assert not (spec02_claims_sole and spec06_adds_recovery_nonclosing) and not reg_claims_sole, (
        f"H-S5-09 Badge II CONFIRMED: SPEC-02 §6.2 (claims_sole={spec02_claims_sole}) and "
        f"registry/refusal-codes.json (`SEAL_SPENT`, claims_sole={reg_claims_sole}) directly contradict "
        f"SPEC-06 §4 Step 10c / §6(5) (adds_recovery_nonclosing={spec06_adds_recovery_nonclosing}) and "
        f"tools/seallink_verifier.py:3863-3864 (non-closing SEAL_SPENT on spend_h <= recovery_boundary_height; "
        f"following SPEC-02 §6.2 writes a closure and flips subsequent calls from SEAL_SPENT to GRANT_CLOSED)!"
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
        print(f"DEMONSTRATED GAP (expected AssertionError): {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (invariant held)", file=sys.stderr)
    sys.exit(3)
