#!/usr/bin/env python3
"""Slice D (draft.22, CLEAN-ROOM) independent ChainView physical-coherence checker.

Built ONLY from: conformance/schemas/chainview.schema.json; spec/SPEC-02 §1-§2.2, §3.2-§3.3, §4, §5.2, §6;
spec/SPEC-05 §2.3(1) (contract seal "created before parties sign"); vectors/RUNNERS.md §2.3, §6.
It does NOT read or import tools/*.py (in particular not tools/speclint.py's gate).

Categories (task brief):
  a  competing confirmed spends of one outpoint
  b  spent_by_txid vs spender inputs[] contradictions; absent_from_utxo parity
  c  vout collisions (name output vs OP_RETURN at one vout, two name outputs at one vout, ...)
  d  parent confirmed height > spender confirmed height (+ confirmed spender of an in-mempool parent)
  e  block / confirmed height > tip_height
  f  firstupdate_self_funded: true whose NAME_NEW trailing script != FIRSTUPDATE trailing script
  g  bare opreturn_hex without outputs["0"]
  h  contract/framework seal funding MTP > assent issued_at
  i  stale observation brackets (bracket tip != view tip; rebracket_tip != tip)
  x* supporting coherence facts (txs vs lineage, versions, MTP, blocks 1:1, NAME_NEW depth, lineage continuity)
Run from repo root:  <venv-python> audit-artifacts/.../D-chainview-physics/physical_checker.py [--json out.json]"""
from __future__ import annotations

import collections
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload  # noqa: E402
import pc_prims as P  # noqa: E402


def _confirmed(tx: dict) -> bool:
    return isinstance(tx, dict) and "confirmed_height" in tx and not tx.get("in_mempool") and not tx.get("mempool")


def lineage_records(ch: dict):
    """Yield (label, record) for names[] and name_registrations[] (deduplicated by identity of the object)."""
    seen = set()
    for nm, rec in (ch.get("names") or {}).items():
        if isinstance(rec, dict) and id(rec) not in seen:
            seen.add(id(rec))
            yield f"names[{nm}]", nm, rec
    for nm, lst in (ch.get("name_registrations") or {}).items():
        for k, rec in enumerate(lst or []):
            if isinstance(rec, dict) and id(rec) not in seen:
                seen.add(id(rec))
                yield f"name_registrations[{nm}][{k}]", nm, rec


def check_chain(snap: dict) -> list[dict]:
    ch = snap["chain"]
    out: list[dict] = []

    def add(cat, sub, detail):
        out.append(dict(cat=cat, sub=sub, detail=detail))

    txs = ch.get("txs") or {}
    blocks = ch.get("blocks") or {}
    tip_h = ch.get("tip_height")
    tip_hash = ch.get("tip_hash")

    # ------------------------------------------------------------------ lineage index
    upd_info = {}          # txid -> dict(height, bh, bt, version, status, recs)
    upd_outpoints = {}     # (txid, vout) -> list[(label, name, update)]
    lin_edges = []         # (outpoint, spender_txid, status, source)
    for label, nm, rec in lineage_records(ch):
        ups = rec.get("updates") or []
        trunc = bool(rec.get("history_truncated"))
        prev = None
        for i, u in enumerate(ups):
            if not isinstance(u, dict):
                continue
            t = u.get("txid")
            upd_outpoints.setdefault((t, u.get("vout")), []).append((label, nm, u))
            info = upd_info.setdefault(t, dict(heights=set(), bhs=set(), bts=set(), versions=set(), status="confirmed"))
            if "confirmed_height" in u:
                info["heights"].add(u["confirmed_height"])
            if "block_hash" in u:
                info["bhs"].add(u["block_hash"])
            if "block_time" in u:
                info["bts"].add(u["block_time"])
            if "version" in u:
                info["versions"].add(u["version"])
            pi = u.get("prev_input")
            if isinstance(pi, dict):
                lin_edges.append(((pi.get("txid"), pi.get("vout")), t, "confirmed", f"{label}.updates[{i}].prev_input"))
            if prev is not None and not trunc:
                po = (prev.get("txid"), prev.get("vout"))
                lin_edges.append((po, t, "confirmed", f"{label}.updates[{i}](implicit)"))
                if isinstance(pi, dict) and (pi.get("txid"), pi.get("vout")) != po:
                    add("x4", "lineage_prev_input_not_previous_update",
                        f"{label}.updates[{i}] prev_input={pi.get('txid','')[:12]}:{pi.get('vout')} prev_update={str(po[0])[:12]}:{po[1]}")
            prev = u
        # mempool chain
        mprev = prev
        for j, m in enumerate(rec.get("mempool_updates") or []):
            if not isinstance(m, dict) or m.get("unparseable"):
                continue
            t = m.get("txid")
            upd_info.setdefault(t, dict(heights=set(), bhs=set(), bts=set(), versions=set(), status="mempool"))
            pi = m.get("prev_input")
            if isinstance(pi, dict):
                lin_edges.append(((pi.get("txid"), pi.get("vout")), t, "mempool", f"{label}.mempool_updates[{j}].prev_input"))
            elif mprev is not None:
                lin_edges.append(((mprev.get("txid"), mprev.get("vout")), t, "mempool", f"{label}.mempool_updates[{j}](implicit)"))
            mprev = m

    def status_of(txid):
        tx = txs.get(txid)
        if isinstance(tx, dict):
            return "confirmed" if _confirmed(tx) else "mempool"
        if txid in upd_info:
            return upd_info[txid]["status"]
        return "unknown"

    def height_of(txid):
        tx = txs.get(txid)
        if isinstance(tx, dict) and _confirmed(tx):
            return tx["confirmed_height"]
        info = upd_info.get(txid)
        if info and info["status"] == "confirmed" and len(info["heights"]) == 1:
            return next(iter(info["heights"]))
        return None

    # ------------------------------------------------------------------ spend edges from txs
    edges = list(lin_edges)
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        st = "confirmed" if _confirmed(tx) else "mempool"
        for k, inp in enumerate(tx.get("inputs") or []):
            if isinstance(inp, dict):
                edges.append(((inp.get("prev_txid"), inp.get("prev_vout")), t, st, f"txs[{t[:12]}].inputs[{k}]"))
    spent_by = {}
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        for vk, o in (tx.get("outputs") or {}).items():
            if isinstance(o, dict) and o.get("spent_by_txid"):
                try:
                    v = int(vk)
                except ValueError:
                    v = vk
                spent_by[(t, v)] = o["spent_by_txid"]
                s = o["spent_by_txid"]
                edges.append(((t, v), s, status_of(s), f"txs[{t[:12]}].outputs[{vk}].spent_by_txid"))

    by_op = collections.defaultdict(dict)  # outpoint -> spender -> (status, [sources])
    for op, s, st, src in edges:
        d = by_op[op].setdefault(s, [st, []])
        if st == "confirmed":
            d[0] = "confirmed"
        d[1].append(src)

    # (a) competing spends
    for op, sp in by_op.items():
        conf = sorted(s for s, (st, _) in sp.items() if st == "confirmed")
        memp = sorted(s for s, (st, _) in sp.items() if st == "mempool")
        if len(conf) >= 2:
            srcs = {s: sp[s][1] for s in conf}
            only_txs = all(any(x.startswith("txs[") and ".inputs[" in x for x in srcs[s]) for s in conf)
            add("a", "confirmed_x_confirmed" + ("" if only_txs else "(lineage/spent_by)"),
                f"{str(op[0])[:16]}:{op[1]} spenders={[c[:12] for c in conf]} src={ {c[:12]: v for c, v in srcs.items()} }")
        if conf and memp:
            add("a2", "confirmed_x_mempool", f"{str(op[0])[:16]}:{op[1]} conf={[c[:12] for c in conf]} mempool={[m[:12] for m in memp]}")
        if len(memp) >= 2:
            add("a3", "mempool_x_mempool", f"{str(op[0])[:16]}:{op[1]} mempool={[m[:12] for m in memp]}")

    # (b) spent_by_txid contradictions & absent_from_utxo parity
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        for vk, o in (tx.get("outputs") or {}).items():
            if not isinstance(o, dict):
                continue
            try:
                v = int(vk)
            except ValueError:
                v = vk
            op = (t, v)
            s = o.get("spent_by_txid")
            spenders = by_op.get(op, {})
            others = {x: st for x, (st, srcs) in spenders.items()
                      if x != s and any(not y.endswith("spent_by_txid") for y in srcs)}
            if s:
                stx = txs.get(s)
                if isinstance(stx, dict):
                    if "inputs" in stx:
                        if not any(isinstance(i, dict) and i.get("prev_txid") == t and i.get("prev_vout") == v for i in stx["inputs"]):
                            add("b", "spent_by_txid_not_in_spender_inputs", f"{t[:16]}:{v} spent_by={s[:16]} spender_inputs={[(i.get('prev_txid','')[:12], i.get('prev_vout')) for i in stx['inputs'] if isinstance(i, dict)]}")
                    else:
                        add("b_soft", "spent_by_txid_spender_has_no_inputs", f"{t[:16]}:{v} spent_by={s[:16]}")
                elif s in upd_info:
                    if not any(srcs for x, (st, srcs) in spenders.items() if x == s and any(not y.endswith("spent_by_txid") for y in srcs)):
                        add("b_soft", "spent_by_txid_name_update_without_matching_prev", f"{t[:16]}:{v} spent_by={s[:16]}")
                else:
                    add("b_soft", "spent_by_txid_dangling", f"{t[:16]}:{v} spent_by={s[:16]}")
                if others:
                    add("b", "spent_by_txid_vs_other_spender", f"{t[:16]}:{v} spent_by={s[:16]} other_spenders={ {x[:12]: st for x, st in others.items()} }")
            # absent_from_utxo parity
            afu = o.get("absent_from_utxo")
            conf_sp = [x for x, (st, _) in spenders.items() if st == "confirmed"]
            mem_sp = [x for x, (st, _) in spenders.items() if st == "mempool"]
            if afu is True and not conf_sp and mem_sp and _confirmed(tx):
                add("b", "absent_from_utxo_true_but_only_mempool_spender", f"{t[:16]}:{v} mempool_spenders={[m[:12] for m in mem_sp]}")
            if afu is False and conf_sp:
                add("b", "absent_from_utxo_false_but_confirmed_spender", f"{t[:16]}:{v} confirmed_spenders={[c[:12] for c in conf_sp]}")
            if afu is None and conf_sp:
                add("b_soft", "absent_from_utxo_omitted_with_confirmed_spender", f"{t[:16]}:{v}")

    # (c) vout collisions
    for (t, v), lst in upd_outpoints.items():
        names_here = {(nm, u.get("output_script_hex")) for _, nm, u in lst}
        if len({nm for nm, _ in names_here}) > 1 or len({sc for _, sc in names_here}) > 1:
            add("c", "two_name_outputs_same_vout", f"{str(t)[:16]}:{v} {sorted(names_here)[:3]}")
        tx = txs.get(t)
        if isinstance(tx, dict):
            o = (tx.get("outputs") or {}).get(str(v))
            if isinstance(o, dict) and P.is_opreturn(o.get("script_pubkey_hex", "")):
                add("c", "name_output_vs_opreturn_output_same_vout", f"{t[:16]}:{v} name={lst[0][1]} opreturn={o.get('script_pubkey_hex','')[:24]}")
            for r in tx.get("opreturns") or []:
                if isinstance(r, dict) and r.get("vout") == v:
                    add("c", "name_output_vs_txs_opreturns_same_vout", f"{t[:16]}:{v}")
        for _, nm, u in lst:
            for r in u.get("opreturns") or []:
                if isinstance(r, dict) and r.get("vout") == v:
                    add("c", "name_update_opreturns_vout_eq_name_vout", f"{t[:16]}:{v} name={nm}")
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs") or {}
        rv = collections.Counter(r.get("vout") for r in (tx.get("opreturns") or []) if isinstance(r, dict) and "vout" in r)
        for v, n in rv.items():
            if n > 1:
                add("c", "txs_opreturns_duplicate_vout", f"{t[:16]}:{v}")
            o = outs.get(str(v))
            if isinstance(o, dict) and not P.is_opreturn(o.get("script_pubkey_hex", "")):
                add("c", "txs_opreturns_vout_vs_non_opreturn_output", f"{t[:16]}:{v}")
        nm_outs = [vk for vk, o in outs.items() if isinstance(o, dict) and P.parse_name_script(o.get("script_pubkey_hex", "")) and P.parse_name_script(o["script_pubkey_hex"])["op"] != "NAME_NEW"]
        if len(nm_outs) > 1:
            add("x11", "multiple_name_outputs_in_one_tx", f"{t[:16]} vouts={nm_outs}")
        nsl = [vk for vk, o in outs.items() if isinstance(o, dict) and P.is_slnk(o.get("script_pubkey_hex", ""))]

    # (d) parent height > spender height; confirmed spender of mempool parent
    for op, sp in by_op.items():
        p = op[0]
        hp = height_of(p)
        ptx = txs.get(p)
        for s, (st, srcs) in sp.items():
            if st != "confirmed":
                continue
            hs = height_of(s)
            if hp is not None and hs is not None and hp > hs:
                add("d", "parent_height_gt_spender_height", f"{str(p)[:16]}:{op[1]}@{hp} spent_by {s[:16]}@{hs} via {srcs[0]}")
            if isinstance(ptx, dict) and not _confirmed(ptx) and status_of(s) == "confirmed":
                add("d", "confirmed_spender_of_mempool_parent", f"{str(p)[:16]}:{op[1]} spent_by {s[:16]}@{hs}")

    # (e) heights above tip; orphan block hashes; blocks 1:1
    if isinstance(tip_h, int):
        for bh, h in blocks.items():
            if isinstance(h, int) and h > tip_h:
                add("e", "blocks_height_gt_tip", f"blocks[{bh[:16]}]={h} > tip {tip_h}")
        for t, tx in txs.items():
            if isinstance(tx, dict) and isinstance(tx.get("confirmed_height"), int) and tx["confirmed_height"] > tip_h:
                add("e", "tx_confirmed_height_gt_tip", f"txs[{t[:16]}]@{tx['confirmed_height']} > tip {tip_h}")
        for (t, v), lst in upd_outpoints.items():
            for label, nm, u in lst:
                if isinstance(u.get("confirmed_height"), int) and u["confirmed_height"] > tip_h:
                    add("e", "name_update_height_gt_tip", f"{label} {str(t)[:16]}@{u['confirmed_height']} > tip {tip_h}")
        for hk in (ch.get("block_times") or {}):
            try:
                if int(hk) > tip_h:
                    add("e", "block_times_height_gt_tip", f"block_times[{hk}] > tip {tip_h}")
            except ValueError:
                pass
        bh_heights = collections.Counter(h for h in blocks.values() if isinstance(h, int))
        for h, n in bh_heights.items():
            if n > 1:
                add("x6", "blocks_not_1to1_height", f"height {h} has {n} hashes")
        if tip_hash in blocks and blocks[tip_hash] != tip_h:
            add("x6", "blocks_tip_hash_height_mismatch", f"blocks[tip]={blocks[tip_hash]} tip_height={tip_h}")
        if isinstance(ch.get("best_header_height"), int) and ch["best_header_height"] < tip_h:
            add("x6", "best_header_below_tip", f"best_header {ch['best_header_height']} < tip {tip_h}")
        for t, tx in txs.items():
            if isinstance(tx, dict) and _confirmed(tx):
                bh = tx.get("block_hash")
                if bh not in blocks:
                    add("x6", "confirmed_tx_block_hash_not_in_blocks", f"txs[{t[:16]}]@{tx['confirmed_height']} bh={str(bh)[:12]}")
                elif blocks[bh] != tx["confirmed_height"]:
                    add("x6", "confirmed_tx_block_hash_height_mismatch", f"txs[{t[:16]}]@{tx['confirmed_height']} blocks[bh]={blocks[bh]}")
            if isinstance(tx, dict) and "confirmed_height" in tx and (tx.get("in_mempool") or tx.get("mempool")):
                add("x7", "tx_both_confirmed_and_mempool", f"txs[{t[:16]}]")
        for (t, v), lst in upd_outpoints.items():
            for label, nm, u in lst:
                bh = u.get("block_hash")
                if "confirmed_height" in u and bh is not None:
                    if bh not in blocks:
                        add("x6", "name_update_block_hash_not_in_blocks", f"{label} {str(t)[:16]}@{u['confirmed_height']}")
                    elif blocks[bh] != u["confirmed_height"]:
                        add("x6", "name_update_block_hash_height_mismatch", f"{label} {str(t)[:16]}@{u['confirmed_height']} blocks[bh]={blocks[bh]}")

    # (f) firstupdate_self_funded NAME_NEW trailing-script parity
    def prevout_spk(inp):
        ptx = txs.get(inp.get("prev_txid"))
        if isinstance(ptx, dict):
            o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
            if isinstance(o, dict) and "script_pubkey_hex" in o:
                return o["script_pubkey_hex"]
        return inp.get("prevout_script_pubkey_hex")

    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if u.get("op") != "NAME_FIRSTUPDATE" or u.get("firstupdate_self_funded") is not True:
                continue
            pf = P.parse_name_script(u.get("output_script_hex", ""))
            tr_fu = pf["trailing"].hex() if pf else None
            fu_tx = txs.get(t)
            news, unknown = [], 0
            if isinstance(fu_tx, dict) and fu_tx.get("inputs"):
                for inp in fu_tx["inputs"]:
                    if not isinstance(inp, dict):
                        continue
                    spk = prevout_spk(inp)
                    if spk is None:
                        unknown += 1
                        continue
                    pn = P.parse_name_script(spk)
                    if pn and pn["op"] == "NAME_NEW":
                        news.append((pn["trailing"].hex(), inp))
                if news:
                    if not any(tr == tr_fu for tr, _ in news):
                        add("f", "self_funded_namenew_trailing_mismatch",
                            f"{label} fu={t[:16]} fu_trailing={tr_fu} namenew_trailing={[tr for tr, _ in news]}")
                elif unknown:
                    add("f_unevidenced", "self_funded_namenew_prevout_unknown", f"{label} fu={t[:16]}")
                else:
                    add("f", "self_funded_without_namenew_input", f"{label} fu={t[:16]}")
            else:
                pi = u.get("prev_input")
                if isinstance(pi, dict):
                    ptx = txs.get(pi.get("txid"))
                    o = ((ptx or {}).get("outputs") or {}).get(str(pi.get("vout"))) if isinstance(ptx, dict) else None
                    pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
                    wp = P.policy_spk_hex(pi.get("witness_policy"))
                    if pn and pn["op"] == "NAME_NEW" and pn["trailing"].hex() != tr_fu:
                        add("f", "self_funded_prev_input_namenew_trailing_mismatch", f"{label} fu={t[:16]}")
                    elif wp is not None and tr_fu is not None and wp != tr_fu:
                        add("f", "self_funded_prev_input_witness_policy_mismatch", f"{label} fu={t[:16]}")
                    else:
                        add("f_unevidenced", "self_funded_fu_tx_not_materialized(prev_input only)", f"{label} fu={t[:16]}")
                else:
                    add("f_unevidenced", "self_funded_fu_tx_not_materialized", f"{label} fu={t[:16]}")

    # (g) bare opreturn_hex
    for t, tx in txs.items():
        if not isinstance(tx, dict) or "opreturn_hex" not in tx:
            continue
        outs = tx.get("outputs") or {}
        if "0" not in outs:
            add("g", "bare_opreturn_hex_without_outputs0", f"txs[{t[:16]}] outputs_keys={sorted(outs)} opreturn={tx['opreturn_hex'][:20]}")
        elif not any(isinstance(o, dict) and o.get("script_pubkey_hex") == tx["opreturn_hex"] for o in outs.values()):
            add("g", "opreturn_hex_not_materialized_in_any_output", f"txs[{t[:16]}]")
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if "opreturn_hex" in u:
                tx = txs.get(t)
                if isinstance(tx, dict):
                    if not any(isinstance(o, dict) and o.get("script_pubkey_hex") == u["opreturn_hex"] for o in (tx.get("outputs") or {}).values()):
                        add("g_lineage", "name_update_opreturn_hex_not_in_tx_outputs", f"{label} {t[:16]}")
                else:
                    add("g_lineage", "name_update_opreturn_hex_tx_not_materialized", f"{label} {str(t)[:16]}")

    # (i) observation bracket vs tip
    ob = ch.get("observation_bracket")
    tipref = {"hash": tip_hash, "height": tip_h}

    def ref(x):
        return {"hash": x.get("hash"), "height": x.get("height")} if isinstance(x, dict) else None
    if isinstance(ob, dict):
        st_, en_ = ref(ob.get("start")), ref(ob.get("end"))
        if st_ != en_:
            add("i", "bracket_start_ne_end", f"start={st_} end={en_} tip={tip_h}")
        elif st_ != tipref:
            add("i", "bracket_eq_but_ne_tip", f"bracket={st_} tip={tipref}")
        if ob.get("consistent") is not True and st_ == en_ == tipref:
            add("i2", "bracket_inconsistent_flag_tip_matched", f"consistent={ob.get('consistent')}")
        for k in ("pre_effect_start", "pre_effect_end", "pre_effect_tip"):
            if k in ob and ref(ob[k]) != tipref:
                add("i2", f"bracket_{k}_ne_tip", f"{k}={ref(ob[k])} tip={tipref}")
        isn = ob.get("initial_snapshot")
        if isinstance(isn, dict):
            if ref(isn.get("start")) != ref(isn.get("end")) or {"hash": isn.get("tip_hash"), "height": isn.get("tip_height")} != ref(isn.get("start")):
                add("i2", "bracket_initial_snapshot_incoherent", json.dumps(isn)[:160])
    else:
        add("i", "bracket_missing", "")
    rb = ch.get("rebracket_tip")
    if isinstance(rb, dict) and ref(rb) != tipref:
        add("i", "rebracket_tip_ne_tip", f"rebracket={ref(rb)} tip={tipref}")

    # x1 txs vs lineage contradictions (task 2)
    for (t, v), lst in upd_outpoints.items():
        tx = txs.get(t)
        for label, nm, u in lst:
            if not isinstance(tx, dict):
                add("x1", "lineage_tx_not_in_txs", f"{label} {str(t)[:16]}:{v}")
                continue
            o = (tx.get("outputs") or {}).get(str(v))
            if o is None:
                add("x1", "present_tx_lacks_lineage_output", f"{label} {t[:16]}:{v} outputs={sorted((tx.get('outputs') or {}))}")
            elif o.get("script_pubkey_hex") != u.get("output_script_hex"):
                add("x1", "present_tx_output_script_ne_lineage", f"{label} {t[:16]}:{v} out={str(o.get('script_pubkey_hex'))[:24]} lin={str(u.get('output_script_hex'))[:24]}")
            for fld_t, fld_u in (("confirmed_height", "confirmed_height"), ("block_hash", "block_hash"), ("block_time", "block_time"), ("version", "version")):
                if fld_u in u and fld_t in tx and u[fld_u] != tx[fld_t]:
                    add("x1", f"txs_vs_lineage_{fld_t}_mismatch", f"{label} {t[:16]} tx={tx[fld_t]} lineage={u[fld_u]}")
            if "confirmed_height" in u and isinstance(tx, dict) and not _confirmed(tx):
                add("x1", "lineage_confirmed_but_tx_unconfirmed", f"{label} {t[:16]}")
            # owner_policy vs output trailing script
        for label, nm, u in lst:
            pn = P.parse_name_script(u.get("output_script_hex", ""))
            pol = u.get("owner_policy")
            if pn is None:
                add("x9", "lineage_output_not_cnamescript", f"{label} {str(t)[:16]}")
                continue
            want = P.policy_spk_hex(pol)
            if isinstance(pol, dict) and pol.get("kind") == "unsupported_script" and "spk_hex" not in pol:
                continue
            if want is not None and want != pn["trailing"].hex():
                add("x9", "owner_policy_ne_output_trailing", f"{label} {str(t)[:16]} kind={pol.get('kind') if isinstance(pol, dict) else None}")

    # x17 lineage confirmed update value > 1023 B (nc28.0 MAX_VALUE_LENGTH; SPEC-02:50) -> unmineable
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            pn = P.parse_name_script(u.get("output_script_hex", ""))
            if pn and pn["op"] != "NAME_NEW" and "confirmed_height" in u and len(pn["pushes"][-1]) > 1023:
                add("x17", "lineage_confirmed_value_gt_1023_bytes", f"{label} {str(t)[:16]} len={len(pn['pushes'][-1])}")

    # x21 input.prevout_script_pubkey_hex contradicting the materialized prevout (two descriptions of one output)
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        for k, inp in enumerate(tx.get("inputs") or []):
            if not isinstance(inp, dict) or "prevout_script_pubkey_hex" not in inp:
                continue
            ptx = txs.get(inp.get("prev_txid"))
            o = ((ptx or {}).get("outputs") or {}).get(str(inp.get("prev_vout"))) if isinstance(ptx, dict) else None
            if isinstance(o, dict) and "script_pubkey_hex" in o and o["script_pubkey_hex"] != inp["prevout_script_pubkey_hex"]:
                add("x21", "prevout_script_pubkey_hex_contradicts_prev_output", f"txs[{t[:16]}].inputs[{k}] -> {str(inp.get('prev_txid'))[:12]}:{inp.get('prev_vout')}")

    # x2 name tx version
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        has_name = any(isinstance(o, dict) and P.parse_name_script(o.get("script_pubkey_hex", "")) for o in (tx.get("outputs") or {}).values())
        if has_name and "version" in tx and tx["version"] != P.NAMECOIN_TX_VERSION:
            add("x2", "name_tx_version_ne_0x7100", f"txs[{t[:16]}].version={tx['version']}")
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if "version" in u and u["version"] != P.NAMECOIN_TX_VERSION:
                add("x2", "name_update_version_ne_0x7100", f"{label} {str(t)[:16]} version={u['version']}")

    # x3 NAME_NEW -> FIRSTUPDATE depth >= 12 (SPEC-02 §2.1)
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if u.get("op") != "NAME_FIRSTUPDATE":
                continue
            fu_tx = txs.get(t)
            hfu = u.get("confirmed_height")
            for inp in (fu_tx or {}).get("inputs") or [] if isinstance(fu_tx, dict) else []:
                ptx = txs.get(inp.get("prev_txid"))
                if isinstance(ptx, dict) and _confirmed(ptx) and isinstance(hfu, int):
                    o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
                    pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
                    if pn and pn["op"] == "NAME_NEW" and hfu - ptx["confirmed_height"] < 12:
                        add("x3", "firstupdate_lt_12_blocks_after_namenew", f"{label} fu@{hfu} new@{ptx['confirmed_height']}")

    # x5 MTP coherence (SPEC-02 §2.2 BIP-113 lock)
    mtp = collections.defaultdict(set)
    for hk, bt in (ch.get("block_times") or {}).items():
        try:
            mtp[int(hk)].add(bt)
        except ValueError:
            pass
    for t, tx in txs.items():
        if isinstance(tx, dict) and _confirmed(tx) and "block_time" in tx:
            mtp[tx["confirmed_height"]].add(tx["block_time"])
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if "block_time" in u and "confirmed_height" in u:
                mtp[u["confirmed_height"]].add(u["block_time"])
    for h, s in mtp.items():
        if len(s) > 1:
            add("x5", "mtp_multiple_values_same_height", f"h={h} {sorted(s)[:4]}")
    hs = sorted(mtp)
    for a, b in zip(hs, hs[1:]):
        if max(mtp[a]) > min(mtp[b]):
            add("x5", "mtp_decreasing_with_height", f"MTP({a})={max(mtp[a])} > MTP({b})={min(mtp[b])}")
    tmtp = ch.get("tip_median_time_past")
    if isinstance(tmtp, int):
        for h in hs:
            if isinstance(tip_h, int) and h <= tip_h and max(mtp[h]) > tmtp:
                add("x5", "mtp_gt_tip_mtp", f"MTP({h})={max(mtp[h])} > tip_mtp={tmtp}")
                break

    # x5b MTP(11) floor((b-a)/6) consensus corollary (README.md:88 claim; each header time > MTP(prev 11))
    pts = {h: min(s) for h, s in mtp.items() if len(s) == 1}
    if isinstance(tmtp, int) and isinstance(tip_h, int):
        pts.setdefault(tip_h, tmtp)
    hl = sorted(pts)
    stalls = []
    for i, a in enumerate(hl):
        for b in hl[i + 1:]:
            if pts[b] - pts[a] < (b - a) // 6:
                stalls.append((a, b, pts[b] - pts[a], (b - a) // 6))
    if stalls:
        a, b, got, need = max(stalls, key=lambda x: x[3] - x[2])
        add("x5", "mtp_floor_div6_stall", f"{len(stalls)} pairs; worst MTP({b})-MTP({a})={got} < floor(({b}-{a})/6)={need}")

    # x10..x15 Namecoin name-transaction consensus facts restated in the corpus
    # (SPEC-02:51 two-step NAME_NEW->FIRSTUPDATE >=12 blocks, HASH160(rand||name); SPEC-04:234 nVersion=0x7100,
    #  max 1 name-input and max 1 name-output per transaction; SPEC-02:150 updates spend the previous name output)
    def known_prev_spk(inp):
        ptx = txs.get(inp.get("prev_txid"))
        if isinstance(ptx, dict):
            o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
            if isinstance(o, dict) and "script_pubkey_hex" in o:
                return o["script_pubkey_hex"]
        return inp.get("prevout_script_pubkey_hex")
    D = 30 if ch.get("network") == "regtest" else 36000
    fu_by_name = collections.defaultdict(set)
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs") or {}
        nouts = []
        for vk, o in outs.items():
            pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
            if pn:
                nouts.append((vk, pn))
        ins = [i for i in (tx.get("inputs") or []) if isinstance(i, dict)]
        spks = [known_prev_spk(i) for i in ins]
        nins = [P.parse_name_script(s) for s in spks if s is not None]
        nins = [x for x in nins if x]
        all_known = bool(ins) and all(s is not None for s in spks)
        if len(nins) > 1:
            add("x11", "multiple_name_inputs", f"txs[{t[:16]}] n={len(nins)}")
        for vk, pn in nouts:
            if pn["op"] == "NAME_FIRSTUPDATE" and _confirmed(tx):
                fu_by_name[pn["pushes"][0]].add((tx["confirmed_height"], t))
            if pn["op"] in ("NAME_UPDATE", "NAME_FIRSTUPDATE") and "inputs" in tx:
                if not nins:
                    if all_known:
                        add("x10", f"{pn['op'].lower()}_output_without_name_input", f"txs[{t[:16]}]:{vk} name={pn['pushes'][0][:24]!r}")
                    elif not ins:
                        add("x10", f"{pn['op'].lower()}_output_tx_has_empty_inputs", f"txs[{t[:16]}]:{vk}")
                else:
                    ni = nins[0]
                    if pn["op"] == "NAME_UPDATE" and (ni["op"] == "NAME_NEW" or ni["pushes"][0] != pn["pushes"][0]):
                        add("x13", "name_update_input_not_same_name_update", f"txs[{t[:16]}] in_op={ni['op']}")
                    if pn["op"] == "NAME_FIRSTUPDATE":
                        if ni["op"] != "NAME_NEW":
                            add("x14", "firstupdate_input_not_namenew", f"txs[{t[:16]}] in_op={ni['op']}")
                        elif len(pn["pushes"]) >= 2 and P.hash160(pn["pushes"][1] + pn["pushes"][0]) != ni["pushes"][0]:
                            add("x15", "firstupdate_hash160_rand_name_mismatch", f"txs[{t[:16]}]")
        for vk, pn in nouts:
            o = outs.get(vk) or {}
            if pn["op"] == "NAME_NEW" and len(pn["pushes"][0]) != 20:
                add("x19", "namenew_hash_not_20_bytes", f"txs[{t[:16]}]:{vk} len={len(pn['pushes'][0])}")
            if pn["op"] != "NAME_NEW":
                if len(pn["pushes"][0]) > 255:
                    add("x18", "name_gt_255_bytes", f"txs[{t[:16]}]:{vk}")
                if len(pn["pushes"][-1]) > 1023:
                    add("x17", "name_value_gt_1023_bytes", f"txs[{t[:16]}]:{vk} len={len(pn['pushes'][-1])}")
            if isinstance(o.get("value_sat"), int) and pn["op"] != "NAME_NEW" and o["value_sat"] < 1000000:
                add("x20", "name_output_lt_0.01_NMC", f"txs[{t[:16]}]:{vk} value={o['value_sat']}")
        if nins and not nouts and outs and "inputs" in tx:
            add("x12_soft", "name_input_without_materialized_name_output", f"txs[{t[:16]}]")
    for nm, s in fu_by_name.items():
        hs_ = sorted(s)
        for (h1, t1), (h2, t2) in zip(hs_, hs_[1:]):
            if t1 != t2 and h2 < h1 + D:
                add("x16", "second_firstupdate_of_live_name", f"name={nm[:24]!r} {t1[:12]}@{h1} {t2[:12]}@{h2}")
    return out


# ---------------------------------------------------------------------- (h) contract seal funding MTP vs assent issued_at
def _payload(x):
    if isinstance(x, dict):
        if x.get("type") in ("seallink-contract/1", "seallink-assent/1"):
            return x
        if isinstance(x.get("payload"), dict):
            return x["payload"]
        if isinstance(x.get("object"), dict):
            return _payload(x["object"])
    return None


def contract_pairs(ctx: dict):
    """Yield (label, contract_payload, [assent_payloads]) pairs located next to a chain (case inputs / step / peer_ctx)."""
    def scan(d, pre):
        if not isinstance(d, dict):
            return
        for ck, aks in (("contract", ("contract_assents", "assents", "assent")), ("framework_contract", ("framework_assents",)),
                        ("contract_env", ("contract_assents", "assents", "assent")), ("contract_obj", ("assents", "assent"))):
            c = _payload(d.get(ck))
            if not c or c.get("type") != "seallink-contract/1":
                continue
            ass = []
            for ak in aks:
                v = d.get(ak)
                for a in (v if isinstance(v, list) else [v] if v is not None else []):
                    p = _payload(a)
                    if p and p.get("type") == "seallink-assent/1":
                        ass.append(p)
            yield f"{pre}{ck}", c, ass
    yield from scan(ctx, "")
    for k in ("bundle", "peer_ctx"):
        yield from scan(ctx.get(k), k + ".")


def seal_mtp(ch: dict, seal: dict):
    txs = ch.get("txs") or {}
    tx = txs.get((seal or {}).get("txid"))
    if not isinstance(tx, dict):
        return None, "seal_tx_absent"
    if not _confirmed(tx):
        return None, "seal_tx_unconfirmed"
    if "block_time" in tx:
        return tx["block_time"], None
    bt = (ch.get("block_times") or {}).get(str(tx["confirmed_height"]))
    return (bt, None) if bt is not None else (None, "seal_tx_no_block_time")


def check_contracts(snap: dict) -> list[dict]:
    out = []
    ctx = snap["ctx"] if isinstance(snap.get("ctx"), dict) else {}
    pairs = list(contract_pairs(ctx))
    if snap["suite"].startswith("trace-02"):
        t2 = snap["case"]
        c = _payload(t2.get("contract"))
        out_pairs = []
        if c:
            out_pairs.append(("contract", c, [_payload(a.get("assent")) for a in t2.get("assent_verdicts") or [] if _payload(a.get("assent"))]))
        ct = t2.get("co_tenant_same_role_contract") or {}
        c2 = _payload(ct.get("contract"))
        if c2:
            out_pairs.append(("co_tenant_same_role_contract", c2, [_payload(a) for a in ct.get("assents") or [] if _payload(a)]))
        pairs = out_pairs if snap["id"] in ("trace-02#step-1", "trace-02#step-2", "trace-02#step-3", "trace-02#step-4") else []
    for label, c, ass in pairs:
        seal = c.get("seal")
        if not isinstance(seal, dict):
            continue
        m, why = seal_mtp(snap["chain"], seal)
        if m is None:
            out.append(dict(cat="h_info", sub=why, detail=f"{label} seal={str(seal.get('txid'))[:16]}"))
            continue
        for a in ass:
            ia = a.get("issued_at")
            if isinstance(ia, int) and m > ia:
                out.append(dict(cat="h", sub="seal_mtp_gt_assent_issued_at",
                                detail=f"{label} seal={seal.get('txid','')[:16]} mtp={m} > issued_at={ia} party={a.get('party_id')} (+{m-ia}s)"))
    return out


def main(argv):
    root = pathlib.Path(".")
    docs = cvload.load(root)
    rows = []
    nsnap = collections.Counter()
    for snap in cvload.iter_snapshots(docs):
        nsnap[(snap["suite"], snap["kind"], snap["scope"])] += 1
        findings = check_chain(snap) + check_contracts(snap)
        for f in findings:
            rows.append(dict(suite=snap["suite"], id=snap["id"], where=snap["where"], kind=snap["kind"], scope=snap["scope"],
                             verdict=snap["verdict"], refusal=snap["refusal"], case_verdict=snap["case_verdict"],
                             amc=snap["amc"], runner=snap["runner"], **f))
    print("== ChainView snapshots enumerated ==")
    tot = 0
    for k, n in sorted(nsnap.items()):
        print(f"{n:6d}  {k}")
        tot += n
    print(f"{tot:6d}  TOTAL")
    print("\n== Findings by category/sub/scope: instances | distinct fixture ids ==")
    agg = collections.defaultdict(lambda: [0, set()])
    for r in rows:
        key = (r["cat"], r["sub"], r["scope"])
        agg[key][0] += 1
        agg[key][1].add((r["suite"], r["id"]))
    for (cat, sub, scope), (n, ids) in sorted(agg.items()):
        print(f"  {cat:14s} {sub:58s} {scope:15s} inst={n:6d} ids={len(ids):5d}")
    # ---------------- per-category claim table (the 9 claimed invariants; hard violations only)
    CLAIM = {
        "a": lambda r: r["cat"] == "a",
        "b": lambda r: r["cat"] == "b",
        "c": lambda r: r["cat"] == "c",
        "d": lambda r: r["cat"] == "d",
        "e": lambda r: r["cat"] == "e",
        "f": lambda r: r["cat"] == "f",
        "g(no outputs['0'])": lambda r: r["sub"] == "bare_opreturn_hex_without_outputs0",
        "h": lambda r: r["cat"] == "h",
        "i": lambda r: r["cat"] == "i",
    }
    print("\n== Claimed-invariant table: distinct fixture ids per scope (snapshot instances) ==")
    scopes = ["positive", "uncertain", "negative", "exempt", "schema_negative"]
    print("  cat                  " + "".join(f"{s:>22s}" for s in scopes))
    for cat, pred in CLAIM.items():
        cells = []
        for s in scopes:
            rr = [r for r in rows if r["scope"] == s and pred(r)]
            ids = {(r["suite"], r["id"]) for r in rr}
            snaps = {(r["suite"], r["id"], r["where"]) for r in rr}
            cells.append(f"{len(ids):>6d} ids ({len(snaps):>5d} sn)")
        print(f"  {cat:20s} " + "".join(f"{c:>22s}" for c in cells))
    # ---------------- REFUSE-scope question (lead): double-spend/spent_by conflicts and SPEC-02:68 MTP MUSTs
    refuse_snaps = collections.Counter()
    for snap_key, n in nsnap.items():
        pass
    def snapset(pred, scope_pred):
        return {(r["suite"], r["id"], r["where"]) for r in rows if scope_pred(r) and pred(r)}
    is_ref_nonex = lambda r: r["verdict"] == "REFUSE" and not r["amc"] and r["scope"] == "negative"
    is_ref_ex = lambda r: r["verdict"] == "REFUSE" and r["amc"]
    ds = lambda r: r["cat"] == "a" or r["cat"] == "b"
    mtp68 = lambda r: r["sub"] in ("mtp_decreasing_with_height", "mtp_multiple_values_same_height", "mtp_gt_tip_mtp", "block_times_height_gt_tip")
    mtpall = lambda r: mtp68(r) or r["sub"] == "mtp_floor_div6_stall"
    print("\n== REFUSE-scope split (snapshot instances; distinct case ids) ==")
    for label, pred in (("double-spend / spent_by conflict (a|b)", ds), ("SPEC-02:68 MTP MUST violation", mtp68),
                        ("any MTP defect incl. floor/6 stall", mtpall)):
        ne = snapset(pred, is_ref_nonex); ex = snapset(pred, is_ref_ex)
        print(f"  {label:42s} non-exempt REFUSE: {len(ne):5d} snapshots / {len({k[:2] for k in ne}):5d} ids;"
              f"  allow_malformed_chain REFUSE: {len(ex):3d} snapshots / {len({k[:2] for k in ex}):3d} ids")
    out = None
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, indent=0, sort_keys=True)
        print(f"\nwrote {len(rows)} rows to {out}")
    return rows


if __name__ == "__main__":
    main(sys.argv)
