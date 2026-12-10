#!/usr/bin/env python3
"""Inventory: every TrustedEpochAnchor and persisted log-head seed in security-conformance.json whose declared
log_root_height differs from the physically derivable h_cp1 (height of the root log's seq==1 0x14 tx), found by
walking the fixture chain backwards along vout-1 spends from the anchor/head checkpoint tx.
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402


def _is_0x14(tx: dict) -> bool:
    for o in (tx.get("outputs") or {}).values():
        if isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a05534c4e4b14"):
            return True
    return str(tx.get("opreturn_hex", "")).startswith("6a05534c4e4b14")


def root_h(chain: dict, txid: str) -> int | None:
    """Walk back along vout-1 spends of 0x14 txs; return the height of the root seq-1 tx, or None if the spine is
    truncated (a vout-1 input whose funding tx is absent) or ambiguous."""
    txs = chain.get("txs", {})
    cur = txid
    seen = set()
    while cur in txs and cur not in seen:
        seen.add(cur)
        tx = txs[cur]
        ins = [i for i in tx.get("inputs", []) if isinstance(i, dict)]
        v1 = [i for i in ins if int(i.get("prev_vout", -1)) == 1]
        if not ins:
            return None  # no input evidence: cannot classify
        if not v1:
            return tx.get("confirmed_height")  # spends a non-vout-1 genesis seal -> root seq-1
        prev = v1[0].get("prev_txid")
        if prev not in txs:
            return None  # truncated spine
        if not _is_0x14(txs[prev]):
            return tx.get("confirmed_height")  # genesis seal is vout 1 of a plain funding tx
        cur = prev
    return None


def heads_of(inp: dict):
    j = inp.get("journal")
    if not isinstance(j, dict):
        return
    for lid, b in (j.get("log_heads") or {}).items():
        yield "log_heads", b
    for e in j.get("initial_entries") or []:
        pl = e.get("payload", e) if isinstance(e, dict) else {}
        if pl.get("kind") == "log-head" and isinstance(pl.get("body"), dict):
            yield "initial_entries", pl["body"]


def collect_cps(o, acc):
    if isinstance(o, dict):
        if isinstance(o.get("payload"), dict) and o["payload"].get("type") == "seallink-log-checkpoint/1":
            try:
                acc[L.sl.encode_opreturn(0x14, L.sl.content_addr(o)).hex()] = o["payload"]
            except Exception:
                pass
        for v in o.values():
            collect_cps(v, acc)
    elif isinstance(o, list):
        for v in o:
            collect_cps(v, acc)
    elif isinstance(o, str) and len(o) > 200 and len(o) % 2 == 0:
        pass
    return acc


def proven_root_seq1(chain: dict, txid: str, cps: dict) -> int | None:
    """root_h(), additionally requiring that the found tx commits a known seq==1 checkpoint WITHOUT predecessor."""
    txs = chain.get("txs", {})
    cur = txid
    seen = set()
    while cur in txs and cur not in seen:
        seen.add(cur)
        tx = txs[cur]
        ins = [i for i in tx.get("inputs", []) if isinstance(i, dict)]
        v1 = [i for i in ins if int(i.get("prev_vout", -1)) == 1]
        if v1 and v1[0].get("prev_txid") in txs and _is_0x14(txs[v1[0]["prev_txid"]]):
            cur = v1[0]["prev_txid"]
            continue
        spks = [o.get("script_pubkey_hex") for o in (tx.get("outputs") or {}).values() if isinstance(o, dict)] + [tx.get("opreturn_hex")]
        for spk in spks:
            p = cps.get(spk)
            if p is not None and p.get("seq") == 1 and "predecessor_log_id" not in p:
                return tx.get("confirmed_height")
        return None
    return None


def main() -> int:
    cases = json.load(open(L.LOG_CASES)) if os.path.exists(L.LOG_CASES) else None
    if cases is None:
        L.load_case("d19-mc5-sri-cross-handover-tea-admit")
        cases = json.load(open(L.LOG_CASES))
    n_tea = n_head = 0
    bad = []
    for c in cases:
        inp = c["inputs"]
        steps = [inp] + [s for s in inp.get("steps", []) if isinstance(s, dict)]
        cps = collect_cps(inp, {})
        for sx in steps:
            ch = sx.get("chain") or inp.get("chain")
            if not isinstance(ch, dict):
                continue
            teas = []
            if isinstance(sx.get("trusted_epoch_anchor"), dict):
                teas.append(sx["trusted_epoch_anchor"])
            pol = sx.get("policy") if isinstance(sx.get("policy"), dict) else {}
            for k in ("trusted_release_issuers", "trusted_notaries"):
                for t in pol.get(k, []) or []:
                    if isinstance(t, dict) and isinstance(t.get("trusted_epoch_anchor"), dict):
                        teas.append(t["trusted_epoch_anchor"])
            for t in teas:
                n_tea += 1
                rh = proven_root_seq1(ch, t["checkpoint_txid"], cps)
                if rh is not None and rh != t.get("log_root_height"):
                    bad.append((c["id"], c["expected_verdict"], "TEA", t.get("log_root_height"), rh))
            for where, b in heads_of(sx):
                n_head += 1
                if not isinstance(b.get("checkpoint_txid"), str):
                    continue
                rh = proven_root_seq1(ch, b["checkpoint_txid"], cps)
                if rh is not None and rh != b.get("log_root_height"):
                    bad.append((c["id"], c["expected_verdict"], f"head:{where}", b.get("log_root_height"), rh))
    # cross-head consistency: persisted heads sharing root_log_id must carry one log_root_height (SPEC-05:157/:189)
    cross = []
    for c in cases:
        inp = c["inputs"]
        for sx in [inp] + [s for s in inp.get("steps", []) if isinstance(s, dict)]:
            by_root: dict = {}
            for where, b in heads_of(sx):
                r = b.get("root_log_id") or (b.get("log_id") if not b.get("predecessor_log_id") else None)
                if isinstance(r, str):
                    by_root.setdefault(r, set()).add(b.get("log_root_height"))
            for r, vals in by_root.items():
                if len(vals) > 1:
                    cross.append((c["id"], c["expected_verdict"], r[:8], sorted(vals)))
            if isinstance(sx.get("trusted_epoch_anchor"), dict):
                t = sx["trusted_epoch_anchor"]
                vals = by_root.get(t.get("root_log_id"))
                if vals and t.get("log_root_height") not in vals:
                    cross.append((c["id"], c["expected_verdict"], "TEA-vs-journal", sorted(vals | {t.get("log_root_height")})))
    for row in sorted(set(map(str, cross))):
        print("CROSS-HEAD", row)
    print(f"cross-head inconsistent lineages: {len(cross)}")
    print(f"TEAs checked: {n_tea}; persisted head seeds checked: {n_head}")
    for row in sorted(set(bad)):
        print("MISMATCH", *row)
    print(f"mismatching declarations: {len(set(bad))} in {len({b[0] for b in bad})} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
