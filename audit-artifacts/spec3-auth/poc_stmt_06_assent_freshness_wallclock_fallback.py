#!/usr/bin/env python3
"""
PoC STMT-06 (MEDIUM) — Assent freshness / historical party-key evaluation silently falls back to the
verifier's wall clock and chain tip when the confirmed `0x01` grant anchor carries no `block_time`,
and the presenter decides (by including or omitting one bundle member) which anchor is used at all.

Normative text
  * SPEC-05 §2.2 item 1 (spec/SPEC-05-contracts-and-credentials.md:46): "Assent freshness is
    evaluated strictly against the confirmed `block_time` of the `0x07` contract anchor (or confirmed
    `0x01` grant anchor for unanchored contract grants; missing anchor `block_time` MUST fail closed
    with `CHAIN_FRAME_INVALID` — NEVER silently falling back to local wall-clock `now`) using exact
    bounds: issued_at <= anchor_time < expires_at AND ... (`CONTRACT_ASSENT_INVALID` on stale,
    expired, overlong, or post-dated assent at anchor time)."
  * :45 "Once a contract is anchored on chain at confirmed height `h_anchor` (via `0x07` or `0x01`),
    each ... assent ... MUST be verified at `h_anchor`".

Verifier (tools/seallink_verifier.py, SPEC-06 §4 Step 8 inside `_verify_backing_grant_chain`):
    c_atxid = bundle.get("contract_anchor_txid")                        # l.9527  PRESENTER-supplied
    if c_atxid:  ... block_time missing -> CHAIN_FRAME_INVALID             # l.9528-9538 (fails closed)
    else:
        g_itx = chain.get_tx(issuance_txid)
        if g_itx is not None and g_itx.get("confirmed_height") is not None and g_itx.get("block_time") is not None:
            c_anchor_height, c_anchor_time = ...                           # l.9540-9544
        # else: BOTH stay None  ->  verify_contract_assents(anchor_time=None, anchor_height=None)
  and `verify_assent` l.5708: `ref_t = anchor_time if anchor_time is not None else chain.now`.
  -> a confirmed grant anchor without `block_time` (the chain adapter legitimately omits it when
     MTP is unavailable, tools/nc_rpc_adapter.py l.797 / self-test l.2166) turns the historical,
     fail-closed evaluation into a LIVE one against `chain.now` / tip (and, for ward parties, skips
     the mandatory on-chain assent binding, which is only enforced `if anchor_height is not None`).

What this PoC shows on the stock contract fixture (assents `issued_at = T`):
  P   grant anchor block_time = T+5                        -> ADMIT (anchored evaluation works)
  N   grant anchor block_time = T-1000 (assents post-dated)-> CONTRACT_ASSENT_INVALID
  C   grant anchor block_time MISSING                      -> ADMIT        (spec: CHAIN_FRAME_INVALID)
  N2  0x07 anchor without block_time, presented            -> CHAIN_FRAME_INVALID (the one closed path)
  C2  same chain, presenter OMITS `contract_anchor_txid`   -> ADMIT        (spec: CHAIN_FRAME_INVALID)
  N3  0x07 anchor block_time = T-1000, presented           -> CONTRACT_ASSENT_INVALID
  C3  same chain, presenter OMITS `contract_anchor_txid`   -> ADMIT        (anchor chosen by presenter)
  + all shipped ADMIT vectors for contract-bound invocations rely on the fallback (counted below).

Exit status: 0 iff C, C2 and C3 are admitted while P, N, N2, N3 behave as stated.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
ABSENT = object()
C_ANCHOR = rm._h32("stmt06:0x07-anchor")


def _fixture(*, grant_bt: Any = ABSENT, contract_anchor: bool = False, contract_bt: Any = ABSENT, present_anchor: bool = True) -> dict[str, Any]:
    f = rm._contract_fx()
    itx = f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    if grant_bt is not ABSENT:
        f["chain"]["txs"][itx]["block_time"] = grant_bt
    if contract_anchor:
        tx: dict[str, Any] = {"confirmed_height": 749997, "opreturn_hex": sl.encode_opreturn(0x07, sl.object_id(f["bundle"]["contract"])).hex(), "outputs": {}}
        if contract_bt is not ABSENT:
            tx["block_time"] = contract_bt
        f["chain"]["txs"][C_ANCHOR] = tx
        if present_anchor:
            f["bundle"]["contract_anchor_txid"] = C_ANCHOR
    return f


def _invoke(f: dict[str, Any]) -> str:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    res = v.verify_invocation(f["invocation"], f["bundle"], sv.ChainView(copy.deepcopy(f["chain"])),
                              sv.FencedJournal.from_dict(copy.deepcopy(f["journal"])), f["executor_cfg"])
    return res.refusal_code or res.verdict


def _count_vectors() -> tuple[int, int]:
    """Shipped ADMIT vectors for contract-bound invocations: (total, relying on the wall-clock fallback)."""
    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    total = fallback = 0
    for c in cases:
        inp = c["inputs"]
        if c["runner"] != "invocation" or c.get("expected_verdict") != "ADMIT" or "contract" not in inp.get("bundle", {}):
            continue
        pp = inp["invocation"]["payload"].get("proof_path", [])
        if not pp:
            continue
        total += 1
        itx = pp[-1].get("issuance_txid") or pp[0].get("issuance_txid")
        tx = inp["chain"].get("txs", {}).get(itx) or {}
        if not inp["bundle"].get("contract_anchor_txid") and tx.get("block_time") is None:
            fallback += 1
    return total, fallback


def main() -> int:
    base = rm._contract_fx()
    t = base["bundle"]["contract_assents"][0]["payload"]["issued_at"]
    now = base["chain"]["now"]

    p = _invoke(_fixture(grant_bt=t + 5))
    n = _invoke(_fixture(grant_bt=t - 1000))
    c = _invoke(_fixture())
    n2 = _invoke(_fixture(contract_anchor=True))
    c2 = _invoke(_fixture(contract_anchor=True, present_anchor=False))
    n3 = _invoke(_fixture(grant_bt=t + 5, contract_anchor=True, contract_bt=t - 1000))
    c3 = _invoke(_fixture(grant_bt=t + 5, contract_anchor=True, contract_bt=t - 1000, present_anchor=False))
    total, fallback = _count_vectors()

    print(f"assents issued_at T = {t}, verifier wall clock now = {now}")
    print(f"P   0x01 grant anchor block_time = T+5                         : {p:<24} (spec: ADMIT)")
    print(f"N   0x01 grant anchor block_time = T-1000 (post-dated assents)  : {n:<24} (spec: CONTRACT_ASSENT_INVALID)")
    print(f"C   0x01 grant anchor block_time MISSING                        : {c:<24} (spec: CHAIN_FRAME_INVALID — never wall clock)")
    print(f"N2  0x07 anchor w/o block_time, contract_anchor_txid presented  : {n2:<24} (spec: CHAIN_FRAME_INVALID)")
    print(f"C2  same chain, presenter omits contract_anchor_txid            : {c2:<24} (spec: CHAIN_FRAME_INVALID)")
    print(f"N3  0x07 anchor block_time = T-1000, presented                  : {n3:<24} (spec: CONTRACT_ASSENT_INVALID)")
    print(f"C3  same chain, presenter omits contract_anchor_txid            : {c3:<24} (0x07 anchor exists on chain; presenter picked the 0x01 one)")
    print(f"shipped ADMIT vectors for contract-bound invocations            : {total}, of which {fallback} have neither 0x07 anchor nor block_time on the 0x01 anchor")

    ok = (p == "ADMIT" and n == "CONTRACT_ASSENT_INVALID" and n2 == "CHAIN_FRAME_INVALID" and n3 == "CONTRACT_ASSENT_INVALID"
          and c == "ADMIT" and c2 == "ADMIT" and c3 == "ADMIT")
    print("RESULT:", "CONTRADICTION REPRODUCED — silent wall-clock / presenter-selected anchor for assent evaluation" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
