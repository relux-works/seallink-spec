#!/usr/bin/env python3
"""Slice D -- load-bearing analysis. For every security / matrix ChainView instance with a physical defect found by
physical_checker.py, apply a *physically consistent repair* of that defect class only, re-run the reference oracle
(oracle.py) and record whether the published expected verdict survives.
  defect is LOAD-BEARING  <=> every attempted physical repair changes the verdict.
Repairs (each touches only the defective fields):
  MTP-B   tip-anchored minimal backward re-timing: m'(h) = min(m(h), min_{b>h} m'(b) - floor((b-h)/6)), tip MTP fixed
  MTP-F   base-anchored minimal forward re-timing (feasible only if m'(tip) <= tip_header_time)
  SF-F    firstupdate_self_funded := false (tests whether the verdict depends on an unevidenced self-funded claim)
  DS-R    double spend / spent_by conflict: extra confirmed spenders re-pointed to cloned sibling outputs; spent_by := actual
  DS-B    same, but a spent_by_txid claimant that lacks the input gets the input added (witness cloned)
  OR-M    opreturn_hex materialized into outputs["0"] (and bare field dropped);  OR-S  bare opreturn_hex dropped
  NS-T    names/txs scriptPubKey disagreement: txs output := names output_script_hex;  NS-N  the reverse
  PI-A    prev_input missing from tx.inputs: input added
Usage: python load_bearing.py [--root .] [--out load_bearing_results.json] [--only CLASS,...]"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import pathlib
import re
import sys
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import oracle  # noqa: E402
import physical_checker as pc  # noqa: E402
from pc_primitives import is_int  # noqa: E402


def get_chain(case: dict, path: str) -> dict:
    if path == "inputs.chain":
        return case["inputs"]["chain"]
    m = re.fullmatch(r"inputs\.(\w+)\[(\d+)\]\.chain", path)
    return case["inputs"][m.group(1)][int(m.group(2))]["chain"]


# ------------------------------------------------------------------ MTP repairs
def _mtp_map(ch: dict) -> dict[int, int]:
    obs, _ = pc.mtp_observations(ch)
    m = {h: min(ts) for h, ts in obs.items()}
    th, tm = ch.get("tip_height"), ch.get("tip_median_time_past")
    if is_int(th) and is_int(tm) and th in m:
        m[th] = tm
    return m


def _apply_mtp(ch: dict, newm: dict[int, int]) -> None:
    bt = ch.get("block_times")
    if isinstance(bt, dict):
        for hk in list(bt):
            try:
                h = int(hk)
            except ValueError:
                continue
            if h in newm:
                bt[hk] = newm[h]
    for tx in (ch.get("txs") or {}).values():
        if isinstance(tx, dict) and is_int(tx.get("confirmed_height")) and is_int(tx.get("block_time")) and tx["confirmed_height"] in newm:
            tx["block_time"] = newm[tx["confirmed_height"]]
    for _, _, lin in pc.lineages(ch):
        for u in lin.get("updates") or []:
            if isinstance(u, dict) and is_int(u.get("confirmed_height")) and is_int(u.get("block_time")) and u["confirmed_height"] in newm:
                u["block_time"] = newm[u["confirmed_height"]]
    th = ch.get("tip_height")
    if is_int(th) and th in newm and is_int(ch.get("tip_median_time_past")):
        ch["tip_median_time_past"] = newm[th]


def repair_mtp_backward(ch: dict) -> bool:
    m = _mtp_map(ch)
    hs = sorted(m)
    out: dict[int, int] = {}
    for i in range(len(hs) - 1, -1, -1):
        h = hs[i]
        v = m[h]
        for b in hs[i + 1:]:
            v = min(v, out[b] - (b - h) // 6)
        out[h] = v
    _apply_mtp(ch, out)
    return True


def repair_mtp_forward_raise_tip(ch: dict) -> bool:
    """Forward re-timing that may also raise tip_header_time (feasible iff tip_header_time - now <= S = 600)."""
    obs, _ = pc.mtp_observations(ch)
    m = {h: max(ts) for h, ts in obs.items()}
    hs = sorted(m)
    out: dict[int, int] = {}
    for i, h in enumerate(hs):
        v = m[h]
        for a in hs[:i]:
            v = max(v, out[a] + (h - a) // 6)
        out[h] = v
    th = ch.get("tip_height")
    if is_int(th) and th in out and is_int(ch.get("tip_header_time")) and is_int(ch.get("now")):
        ch["tip_header_time"] = max(ch["tip_header_time"], out[th])
        if ch["tip_header_time"] - ch["now"] > 600:
            return False
    _apply_mtp(ch, out)
    return True


def repair_mtp_forward(ch: dict) -> bool:
    m = _mtp_map(ch)
    hs = sorted(m)
    out: dict[int, int] = {}
    for i, h in enumerate(hs):
        v = m[h]
        for a in hs[:i]:
            v = max(v, out[a] + (h - a) // 6)
        out[h] = v
    th, tht = ch.get("tip_height"), ch.get("tip_header_time")
    top = out.get(th) if is_int(th) and th in out else (out[hs[-1]] if hs else None)
    if top is not None and is_int(tht) and top > tht:
        return False
    _apply_mtp(ch, out)
    return True


# ------------------------------------------------------------------ self-funded
def repair_sf_flag(ch: dict, targets: list[tuple]) -> bool:
    did = False
    for nm, k, lin in pc.lineages(ch):
        for ui, u in enumerate(lin.get("updates") or []):
            if (nm, k, ui) in targets:
                u["firstupdate_self_funded"] = False
                did = True
    return did


# ------------------------------------------------------------------ double spends / spent_by conflicts
def _confirmed(tx: Any) -> bool:
    return isinstance(tx, dict) and is_int(tx.get("confirmed_height"))


def repair_double_spend(ch: dict, bind_claimant: bool) -> bool:
    txs = ch.get("txs") or {}
    changed = False
    spenders: dict[tuple, list[str]] = collections.defaultdict(list)
    for tid, tx in txs.items():
        if _confirmed(tx):
            for inp in tx.get("inputs") or []:
                if isinstance(inp, dict):
                    spenders[(inp.get("prev_txid"), inp.get("prev_vout"))].append(tid)
    for (pt, pv), sl in spenders.items():
        ptx = txs.get(pt)
        if not isinstance(ptx, dict) or not isinstance(ptx.get("outputs"), dict) or str(pv) not in ptx["outputs"]:
            continue
        o = ptx["outputs"][str(pv)]
        claim = o.get("spent_by_txid")
        uniq = list(dict.fromkeys(sl))
        primary = claim if claim in uniq else uniq[0]
        extras = [s for s in uniq if s != primary]
        if claim is not None and claim not in uniq and isinstance(txs.get(claim), dict):
            if bind_claimant and txs[claim].get("inputs"):
                w = copy.deepcopy(txs[claim]["inputs"][0].get("witness", []))
                txs[claim]["inputs"].append({"prev_txid": pt, "prev_vout": pv, "prevout_script_pubkey_hex": o.get("script_pubkey_hex", ""),
                                             "script_sig_hex": "", "witness": w})
                extras = uniq
                changed = True
            else:
                o["spent_by_txid"] = uniq[0]
                primary = uniq[0]
                extras = uniq[1:]
                changed = True
        for s in extras:
            nv = max(int(k) for k in ptx["outputs"] if k.isdigit()) + 1
            no = copy.deepcopy(o)
            no["spent_by_txid"] = s
            ptx["outputs"][str(nv)] = no
            for inp in txs[s].get("inputs") or []:
                if isinstance(inp, dict) and (inp.get("prev_txid"), inp.get("prev_vout")) == (pt, pv):
                    inp["prev_vout"] = nv
            for _, _, lin in pc.lineages(ch):
                for u in lin.get("updates") or []:
                    if isinstance(u, dict) and u.get("txid") == s and isinstance(u.get("prev_input"), dict) and (u["prev_input"].get("txid"), u["prev_input"].get("vout")) == (pt, pv):
                        u["prev_input"]["vout"] = nv
            changed = True
    # dangling spent_by claims on outputs nobody spends (claimant lacks the input)
    for tid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        for vk, o in (tx.get("outputs") or {}).items():
            sb = o.get("spent_by_txid") if isinstance(o, dict) else None
            sp = txs.get(sb) if isinstance(sb, str) else None
            if isinstance(sp, dict) and sp.get("inputs") and vk.isdigit() and not any(
                    isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) == (tid, int(vk)) for i in sp["inputs"]):
                if bind_claimant:
                    sp["inputs"].append({"prev_txid": tid, "prev_vout": int(vk), "prevout_script_pubkey_hex": o.get("script_pubkey_hex", ""),
                                         "script_sig_hex": "", "witness": copy.deepcopy(sp["inputs"][0].get("witness", []))})
                else:
                    o.pop("spent_by_txid", None)
                changed = True
    return changed


# ------------------------------------------------------------------ opreturn
def repair_opreturn(ch: dict, materialize: bool) -> bool:
    did = False
    for tx in (ch.get("txs") or {}).values():
        if isinstance(tx, dict) and "opreturn_hex" in tx:
            oh = tx.pop("opreturn_hex")
            if materialize:
                tx.setdefault("outputs", {})
                tx["outputs"]["0"] = {"script_pubkey_hex": oh, "value_sat": 0}
            did = True
    return did


# ------------------------------------------------------------------ names vs txs script / prev_input
def repair_name_spk(ch: dict, to_txs: bool) -> bool:
    txs = ch.get("txs") or {}
    did = False
    for _, _, lin in pc.lineages(ch):
        for u in lin.get("updates") or []:
            tx = txs.get(u.get("txid")) if isinstance(u, dict) else None
            if isinstance(tx, dict):
                o = (tx.get("outputs") or {}).get(str(u.get("vout")))
                if isinstance(o, dict) and o.get("script_pubkey_hex") != u.get("output_script_hex"):
                    if to_txs:
                        o["script_pubkey_hex"] = u["output_script_hex"]
                    else:
                        u["output_script_hex"] = o["script_pubkey_hex"]
                    did = True
    return did


def repair_prev_input(ch: dict) -> bool:
    """Precise repair: drop any input spending an older output of the same lineage, insert the correct previous name
    outpoint with a witness built from the previous owner's key (P2WPKH key policy) or cloned from a matching input."""
    txs = ch.get("txs") or {}
    did = False
    dummy_sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
    for _, _, lin in pc.lineages(ch):
        ups = [u for u in (lin.get("updates") or []) if isinstance(u, dict)]
        outs = {(x.get("txid"), x.get("vout")) for x in ups}
        for ui, u in enumerate(ups):
            tx = txs.get(u.get("txid"))
            pi = u.get("prev_input")
            if isinstance(tx, dict) and isinstance(pi, dict) and tx.get("inputs") and not any(
                    isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) == (pi.get("txid"), pi.get("vout")) for i in tx["inputs"]):
                prev = ups[ui - 1] if ui >= 1 else {}
                pol = prev.get("owner_policy") or {}
                wit = [dummy_sig, pol["pk"]] if pol.get("kind") == "key" else copy.deepcopy(tx["inputs"][0].get("witness", []))
                tx["inputs"] = [i for i in tx["inputs"] if not (isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) in outs)]
                tx["inputs"].insert(0, {"prev_txid": pi.get("txid"), "prev_vout": pi.get("vout"), "prevout_script_pubkey_hex": prev.get("output_script_hex", ""),
                                        "script_sig_hex": "", "witness": wit})
                did = True
    return did


def repair_double_spend_keep(ch: dict, keep_rank: int) -> bool:
    """For each confirmed double-spent outpoint keep the keep_rank-th spender (sorted txid order) as the sole spender and
    delete the other confirmed spender txs (a physical chain can contain only one); spent_by := kept spender."""
    txs = ch.get("txs") or {}
    spenders: dict[tuple, list[str]] = collections.defaultdict(list)
    for tid, tx in txs.items():
        if _confirmed(tx):
            for inp in tx.get("inputs") or []:
                if isinstance(inp, dict):
                    spenders[(inp.get("prev_txid"), inp.get("prev_vout"))].append(tid)
    did = False
    for (pt, pv), sl in spenders.items():
        uniq = sorted(set(sl))
        if len(uniq) < 2:
            continue
        keep = uniq[min(keep_rank, len(uniq) - 1)]
        for s in uniq:
            if s != keep:
                txs.pop(s, None)
        ptx = txs.get(pt)
        if isinstance(ptx, dict) and str(pv) in (ptx.get("outputs") or {}):
            ptx["outputs"][str(pv)]["spent_by_txid"] = keep
        did = True
    return did


# ------------------------------------------------------------------ driver
CLASS_OF = {
    "stall_or_nonmonotonic": "MTP", "conflicting_mtp_same_height": "MTP", "mtp_exceeds_tip_mtp": "MTP",
    "firstupdate_tx_not_materialized": "SF", "no_name_new_input": "SF", "name_new_trailing_ne_firstupdate_trailing": "SF",
    "confirmed_double_spend": "DS", "spent_by_txid_names_other_spender": "DS", "spent_by_txid_without_matching_input": "DS",
    "outputs_empty": "OR", "outputs0_conflicting_script": "OR",
    "name_output_spk_differs_from_txs": "NS", "prev_input_not_in_tx_inputs": "PI",
}


def variants(cls: str, ch: dict, viols: list[dict]) -> list[tuple[str, Any]]:
    if cls == "MTP":
        return [("MTP-B", repair_mtp_backward), ("MTP-F", repair_mtp_forward), ("MTP-F2", repair_mtp_forward_raise_tip)]
    if cls == "SF":
        tg = [(v["name"], v.get("reg_idx"), v.get("upd_idx")) for v in viols if v["check"] == "c"]
        return [("SF-F", lambda c, tg=tg: repair_sf_flag(c, tg))]
    if cls == "DS":
        return [("DS-R", lambda c: repair_double_spend(c, False)), ("DS-B", lambda c: repair_double_spend(c, True)),
                ("DS-K0", lambda c: repair_double_spend_keep(c, 0)), ("DS-K1", lambda c: repair_double_spend_keep(c, 1))]
    if cls == "OR":
        return [("OR-M", lambda c: repair_opreturn(c, True)), ("OR-S", lambda c: repair_opreturn(c, False))]
    if cls == "NS":
        return [("NS-T", lambda c: repair_name_spk(c, True)), ("NS-N", lambda c: repair_name_spk(c, False))]
    if cls == "PI":
        return [("PI-A", repair_prev_input)]
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(HERE.parents[3]))
    ap.add_argument("--out", default=str(HERE / "load_bearing_results.json"))
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    root = pathlib.Path(a.root).resolve()
    only = set(x for x in a.only.split(",") if x)
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    mat = json.loads((root / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))
    sec_by = {c["id"]: c for c in sec["cases"]}
    mat_by = {c["code"]: c for c in mat["cases"]}
    inst, _ = pc.enumerate_instances(root)
    rows = []
    t0 = time.time()
    for i in inst:
        if i["suite"] not in ("security-conformance.json", "refusal-coverage-matrix.json"):
            continue
        ch = i["chain"]
        viols = pc.check_opreturn(ch) + pc.check_mtp(ch) + pc.check_selffunded(ch) + pc.check_physics(ch, i["cls"])
        by_cls: dict[str, list[dict]] = collections.defaultdict(list)
        for v in viols:
            c = CLASS_OF.get(v["sub"])
            if c and (not only or c in only):
                by_cls[c].append(v)
        if not by_cls:
            continue
        case = sec_by[i["cid"]] if i["suite"] == "security-conformance.json" else mat_by[i["cid"]]
        run = oracle.run_sec if i["suite"] == "security-conformance.json" else oracle.run_mat
        exp = (case.get("expected_verdict", "REFUSE"), case.get("expected_refusal"))
        base = run(case)
        for cls, vl in sorted(by_cls.items()):
            res = {}
            for vname, fn in variants(cls, ch, vl):
                c2 = copy.deepcopy(case)
                feasible = fn(get_chain(c2, i["path"]))
                res[vname] = list(run(c2)) if feasible else "infeasible"
            survived = [k for k, r in res.items() if r != "infeasible" and tuple(r) == exp]
            rows.append({"suite": i["suite"], "cid": i["cid"], "path": i["path"], "cls": i["cls"], "runner": i["runner"],
                         "expected": list(exp), "baseline": list(base), "defect_class": cls,
                         "subs": sorted({v["sub"] for v in vl}), "n_defects": len(vl), "repairs": res,
                         "load_bearing": (not survived) and any(r != "infeasible" for r in res.values()),
                         "all_infeasible": all(r == "infeasible" for r in res.values())})
    summ = collections.Counter((r["defect_class"], r["cls"], r["load_bearing"]) for r in rows)
    out = {"elapsed_s": round(time.time() - t0, 1),
           "summary": [{"defect_class": k[0], "cls": k[1], "load_bearing": k[2], "instances": n} for k, n in sorted(summ.items())],
           "rows": rows}
    pathlib.Path(a.out).write_text(json.dumps(out, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    for s in out["summary"]:
        print(s)
    print("elapsed", out["elapsed_s"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
