#!/usr/bin/env python3
"""Slice D (draft.23, clean-room) negative-control self-test for physical_checker.py.
Takes one clean positive ChainView and injects exactly one defect per category (a..j, incl. a name-history-prevout
double spend and the BLK-2 "self-funded flag without NAME_NEW input" pattern); every injected defect must be detected
and the untouched baseline must be clean. Run from repo root. Exit 1 + 'RESULT: NOT-CONFIRMED' = self-test passed (no checker defect)."""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import physical_checker as pc  # noqa: E402

BASE_ID = "bnd-inv-now-eq-iat-and-settle-eq-0-admit"
HARD = {"a", "b", "c", "d", "e", "f", "g", "h", "i", "i_stale"}


def run(chain, ctx=None):
    snap = dict(suite="security-conformance.json", id="selftest", where="inputs.chain", kind="case", verdict="ADMIT",
                refusal=None, case_verdict="ADMIT", amc=False, scope="positive", runner="invocation", chain=chain,
                ctx=ctx or {}, case={})
    return {f["cat"] for f in pc.check_chain(snap) + pc.check_contracts(snap)}


def main() -> int:
    sec = json.loads(pathlib.Path("vectors/security-conformance.json").read_bytes())
    case = next(c for c in sec["cases"] if c["id"] == BASE_ID)
    base = case["inputs"]["chain"]
    ok = True
    b0 = run(base) & HARD
    print(f"baseline {BASE_ID}: hard categories {sorted(b0)}")
    ok &= not b0
    txs = base["txs"]
    spender = "33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193"
    funding = "13ba8c1099dcd48c609c62445f503cddceb3cf871f6ba32ee8aba91b3467a3cf"
    alice_fu = "845ebd8c0fd0860d7c3c26df2b048f46d38892ae67140334e4a0311c3af3773c"
    assert spender in txs and funding in txs and alice_fu in txs, "baseline fixture changed"
    tests = {}
    m = copy.deepcopy(base)  # a: second confirmed spender of funding:1 (txs inputs)
    m["txs"]["ff" * 32] = {"block_hash": txs[spender]["block_hash"], "confirmed_height": txs[spender]["confirmed_height"],
                           "inputs": [{"prev_txid": funding, "prev_vout": 1}], "outputs": {"0": {"script_pubkey_hex": "0014" + "00" * 20}}}
    tests["a"] = m
    m = copy.deepcopy(base)  # a (name-history prevout): a wallet tx also spends the FIRSTUPDATE output that updates[1] spends
    m["txs"]["fe" * 32] = {"block_hash": txs[spender]["block_hash"], "confirmed_height": txs[spender]["confirmed_height"],
                           "inputs": [{"prev_txid": alice_fu, "prev_vout": 0}], "outputs": {"0": {"script_pubkey_hex": "0014" + "00" * 20}}}
    tests["a(name-history prevout)"] = m
    m = copy.deepcopy(base)  # b: spent_by_txid naming a tx that does not spend the output
    m["txs"][funding]["outputs"]["0"]["spent_by_txid"] = spender
    tests["b"] = m
    m = copy.deepcopy(base)  # c: OP_RETURN materialized at the vout of a name output
    m["txs"][alice_fu]["outputs"]["0"]["script_pubkey_hex"] = "6a05534c4e4b0b2a01" + "00" * 41
    tests["c"] = m
    m = copy.deepcopy(base)  # d: parent confirmed after its spender
    m["txs"][funding]["confirmed_height"] = txs[spender]["confirmed_height"] + 1
    m["txs"][funding]["block_hash"] = "ee" * 32
    m["blocks"] = dict(m["blocks"]); m["blocks"]["ee" * 32] = txs[spender]["confirmed_height"] + 1
    tests["d"] = m
    m = copy.deepcopy(base)  # e: block above tip
    m["blocks"]["dd" * 32] = base["tip_height"] + 1
    tests["e"] = m
    m = copy.deepcopy(base)  # f: self-funded FIRSTUPDATE whose NAME_NEW trailing script differs
    inp = m["txs"][alice_fu]["inputs"][0]
    nn = m["txs"].get(inp["prev_txid"])
    if "prevout_script_pubkey_hex" in inp:
        inp["prevout_script_pubkey_hex"] = inp["prevout_script_pubkey_hex"][:-40] + "11" * 20
    if isinstance(nn, dict):
        o = nn["outputs"][str(inp["prev_vout"])]
        o["script_pubkey_hex"] = o["script_pubkey_hex"][:-40] + "11" * 20
    tests["f"] = m
    m = copy.deepcopy(base)  # f (BLK-2 pattern): flag true but the FU tx's only input is a plain P2WPKH wallet UTXO
    inp = m["txs"][alice_fu]["inputs"][0]
    nn = m["txs"].get(inp["prev_txid"])
    if isinstance(nn, dict):
        nn["outputs"][str(inp["prev_vout"])]["script_pubkey_hex"] = "0014" + "33" * 20
    inp["prevout_script_pubkey_hex"] = "0014" + "33" * 20
    tests["f(BLK-2 no NAME_NEW)"] = m
    m = copy.deepcopy(base)  # g: bare opreturn_hex without outputs
    m["txs"][spender]["opreturn_hex"] = m["txs"][spender]["outputs"]["0"]["script_pubkey_hex"]
    m["txs"][spender]["outputs"] = {}
    tests["g"] = m
    m = copy.deepcopy(base)  # i: bracket end != tip
    m["observation_bracket"] = copy.deepcopy(m["observation_bracket"])
    m["observation_bracket"]["end"] = {"hash": "cc" * 32, "height": base["tip_height"] + 1}
    tests["i"] = m
    m = copy.deepcopy(base)  # i_stale: tip_age 3601 s (SPEC-02 §4.3 Class 1)
    m["tip_header_time"] = m["now"] - 3601
    m["tip_first_sight"] = m["now"] - 3601
    tests["i_stale"] = m
    for label, ch in tests.items():
        cat = label.split("(")[0]
        got = run(ch) & HARD
        hit = cat in got
        ok &= hit
        print(f"  inject {label}: detected={hit} (categories {sorted(got)})")
    # h: contract seal funded after assent (assent targets the contract by object id SHA256(JCS(contract)))
    contract = {"type": "seallink-contract/1", "seal": {"txid": spender, "vout": 0}}
    cid = hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    mtp = txs[spender].get("block_time") or base["block_times"][str(txs[spender]["confirmed_height"])]
    ctx = {"contract": contract, "assent": {"payload": {"type": "seallink-assent/1", "target_id": cid,
                                                        "issued_at": mtp - 1, "party_id": "p"}}}
    got = run(copy.deepcopy(base), ctx) & HARD
    ok &= "h" in got
    print(f"  inject h: detected={'h' in got} (categories {sorted(got)})")
    ctx["assent"]["payload"]["issued_at"] = mtp
    got = run(copy.deepcopy(base), ctx) & HARD
    ok &= "h" not in got
    print(f"  control h (issued_at == MTP, allowed by '<='): detected={'h' in got}")
    # j: case-level flag on a positive
    docs = {"security-conformance.json": {"cases": [dict(case, allow_malformed_chain=True)]},
            "refusal-coverage-matrix.json": {"cases": []}}
    j = pc.flagged_positive_cases(docs)
    ok &= len(j) == 1
    print(f"  inject j: detected={len(j) == 1} {j}")
    print("RESULT: " + ("NOT-CONFIRMED checker detects every injected defect and the baseline is clean (self-test passed)" if ok
                        else "CONFIRMED checker self-test FAILED"))
    return 1 if ok else 0  # evidence-standard convention: NOT-CONFIRMED (self-test passed) -> exit 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: CONFIRMED self-test error {type(e).__name__}: {e}")
        sys.exit(2)
