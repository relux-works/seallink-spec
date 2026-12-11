#!/usr/bin/env python3
"""
H-S5-08 (Badge I, tier-2): Live `recovery` / `boundary` chain-header authentication
contradicts `recovery.body` schema (no `block_hash`) and `ChainView` schema
(`block_times` is BIP-113 `MTP(11)`, NOT block `header_time`).

Root causes:
1. `SPEC-06 §6(5)` L215 mandates authenticating `(block_height, block_hash, header_time)`
   against a confirmed active-chain `ChainView` block header for BOTH live
   `append("recovery", ...)` and live `append("boundary", ...)`. Yet
   `schemas/invocation.schema.json#/$defs/JournalEntry` (`kind == "recovery"`)
   has `additionalProperties: false` with NO `block_hash` property, and
   `tools/seallink_verifier.py:1632-1640` never checks `block_hash` on `recovery`.
2. `SPEC-02 §2.2` L68 locks `chain.block_times[str(h)]` strictly to BIP-113
   `mediantime` (`MTP(11)`), which on Namecoin normally lags the actual block
   `header_time` (`tip_header_time`) by ~5 blocks (~3000s). Yet
   `tools/seallink_verifier.py:1639, 1657` checks `boundary_header_time` and
   `header_time` strictly against `chain.raw["block_times"][str(h)]`, refusing
   `CHAIN_FRAME_INVALID` whenever the real `tip_header_time != tip_median_time_past`
   is supplied!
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
    return sl.sha256(f"h-s5-08:{label}".encode("utf-8")).hex()


def _validate_chainview(ch_dict: dict[str, Any]) -> None:
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")) + sorted(
        (REPO_ROOT / "conformance" / "schemas").glob("*.schema.json")
    ):
        sd = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((sd["$id"], Resource.from_contents(sd, default_specification=DRAFT202012)))
    doc = json.loads((REPO_ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    errs = list(Draft202012Validator(doc, registry=Registry().with_resources(resources)).iter_errors(ch_dict))
    assert not errs, f"ChainView failed Draft 2020-12 schema validation: {errs[0].message}"


def _build_chain_with_realistic_mtp_lag() -> tuple[sv.ChainView, int, str, int, int, int]:
    """Build a schema-valid Namecoin ChainView where tip_header_time > tip_median_time_past (normal 5-block lag)."""
    tip_h = 750000
    now = 1770010000
    fenced_at = now - 10000  # fenced 10000s ago (> 7200s wait already elapsed)
    tip_ht = now - 60  # real block header timestamp: 1770009940 (> fenced_at + 7200 = 1770007200!)
    tip_mtp = tip_ht - 3000  # realistic 5-block Namecoin BIP-113 MTP(11): 1770006940!
    tip_hash = _h32(f"blk-{tip_h}")
    blks = {_h32(f"blk-{h}"): h for h in range(tip_h - 20, tip_h + 1)}
    btimes = {str(h): tip_mtp - (tip_h - h) * 600 for h in range(tip_h - 20, tip_h + 1)}
    ch_dict = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": tip_ht,
        "tip_first_sight": tip_ht + 10,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": tip_mtp,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": tip_hash, "healthy": True}],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {},
    }
    _validate_chainview(ch_dict)
    return sv.ChainView(ch_dict), tip_h, tip_hash, tip_ht, tip_mtp, fenced_at


def test_regression_control() -> None:
    """When MTP(11) == block_times[tip_h] > fenced_at + 7200 is passed as header_time, boundary clearance works."""
    ch, tip_h, tip_hash, tip_ht, tip_mtp, _ = _build_chain_with_realistic_mtp_lag()
    fenced_old = tip_mtp - 8000  # old enough that even MTP > fenced_old + 7200
    jid = _h32("jid-ctrl")
    j = sv.FencedJournal(jid, external_witness={}, write_token=2, chain_scope=("main", GENESIS))
    j.append(
        "recovery",
        {
            "fenced_at": fenced_old,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 10,
            "boundary_header_time": fenced_old + 100,
        },
        chain=ch,
    )
    assert j.check_continuity() == "JOURNAL_FENCED"
    # Passing block_times[tip_h] (MTP) clears the fence cleanly
    j.append("boundary", {"block_height": tip_h, "block_hash": tip_hash, "header_time": tip_mtp}, chain=ch)
    assert j.check_continuity() is None


def test_demonstration_gap() -> None:
    """
    Intended invariants (SPEC-06 §6(5) L215):
    (A) A live `boundary` entry authenticating the tip block's REAL `tip_header_time`
        (`tip_header_time > fenced_at + 7200`) against a schema-valid `ChainView`
        (where `block_times[tip_h] == tip_median_time_past < tip_header_time`)
        MUST succeed instead of raising `ValueError("CHAIN_FRAME_INVALID")`.
    (B) `recovery` schema MUST support `block_hash` if `SPEC-06 §6(5)` L215
        requires authenticating `(block_height, block_hash, header_time)` on live
        `recovery` clearance.
    """
    ch, tip_h, tip_hash, tip_ht, tip_mtp, fenced_at = _build_chain_with_realistic_mtp_lag()
    assert tip_ht > fenced_at + 7200, "Real tip_header_time satisfies > fenced_at + 7200"
    assert tip_mtp < tip_ht, "Realistic BIP-113 MTP(11) lags tip_header_time"

    jid = _h32("jid-gap")
    j = sv.FencedJournal(jid, external_witness={}, write_token=2, chain_scope=("main", GENESIS))
    j.append(
        "recovery",
        {
            "fenced_at": fenced_at,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h - 10,
            "boundary_header_time": fenced_at + 100,
        },
        chain=ch,
    )
    # Probe A: Pass REAL block header_time (tip_header_time) to boundary clearance
    boundary_body = {"block_height": tip_h, "block_hash": tip_hash, "header_time": tip_ht}
    boundary_err: str | None = None
    try:
        j.append("boundary", boundary_body, chain=ch)
    except ValueError as exc:
        boundary_err = str(exc)

    # Probe B: Check whether recovery.body schema permits `block_hash` required by SPEC-06 §6(5) L215
    rec_with_hash = {
        "type": "seallink-journal-entry/1",
        "journal_id": jid,
        "pos": 1,
        "prev_commitment": sl.journal_commit_init(jid, "main", GENESIS),
        "kind": "recovery",
        "body": {
            "fenced_at": fenced_at,
            "prev_write_token": 1,
            "new_write_token": 2,
            "boundary_height": tip_h,
            "block_hash": tip_hash,
            "boundary_header_time": tip_ht,
        },
    }
    rec_hash_sch_err = sv.validate_against_schema(
        "schemas/invocation.schema.json#/$defs/JournalEntry", rec_with_hash, require_jsonschema=True
    )

    assert boundary_err is None and rec_hash_sch_err is None, (
        f"H-S5-08 Badge I CONFIRMED: (A) FencedJournal.append('boundary', header_time=tip_header_time) "
        f"refused {boundary_err!r} because code compares header_time against BIP-113 MTP(11) block_times[h] "
        f"({tip_mtp} != {tip_ht}); (B) JournalEntry(kind='recovery') schema rejected `block_hash` ({rec_hash_sch_err!r}) "
        f"despite SPEC-06 §6(5) L215 requiring (block_height, block_hash, header_time) header authentication!"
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
