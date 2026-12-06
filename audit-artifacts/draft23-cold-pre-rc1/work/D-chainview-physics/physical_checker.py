#!/usr/bin/env python3
"""Slice D (draft.23 @945e99c, CLEAN-ROOM) independent ChainView physical-coherence checker.

Built ONLY from the normative corpus + vectors (no tools/*.py was read or imported):
  conformance/schemas/chainview.schema.json; spec/SPEC-02 §1-§2.2 (:54-:71), §3.2 (:121-:141), §3.3 (:143-:154),
  §4 (:175-:197), §5.2, §6.1; spec/SPEC-05 §2.2-§2.3 (:39-:66); spec/SPEC-01 SL-WIRE-011 (object id);
  vectors/RUNNERS.md §2.3 (:121-:128), §6.  Adapted from the draft.22 slice-D checker, every rule re-checked
  against the draft.23 text (D23-FIX-04 CNameScript OP_NOP-only runs; RUNNERS.md:123 OP_RETURN precedence).

Claimed invariants (RUNNERS.md:128 / CHANGELOG.md:23 D23-FIX-10) -> categories:
  a  competing confirmed spends of one outpoint (txs inputs[] + lineage prev_input / implicit lineage edges)
  b  spent_by_txid vs spender inputs[] / other confirmed spender; absent_from_utxo=false with a confirmed spender
  c  vout collisions / duplicate outputs (name output vs OP_RETURN at one vout; 2 lineages on one outpoint;
     opreturns[] duplicates or disagreeing with outputs{})
  d  parent confirmed height > spender confirmed height; confirmed spender of an in-mempool parent
  e  block / tx / name-update height > tip_height
  f  firstupdate_self_funded flag vs the FIRSTUPDATE tx's actual input scripts
  g  bare opreturn_hex (OP_RETURN data not materialized in an outputs{} script)
  h  contract/framework seal funding MTP > assent issued_at
  i  observation bracket not tip-matched / stale (tip_age, first_sight vs now, SPEC-02 §4)
  j  positive (or UNCERTAIN) case carrying allow_malformed_chain=true  [case-level, computed in main()]
  x* supplementary physics facts (lineage vs txs, MTP lock, blocks 1:1, Namecoin name-tx consensus, ...)
Run from repo root:  <venv-python> -P -s <this file> [--json out.json]"""
from __future__ import annotations

import collections
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cvload  # noqa: E402
import pc_prims as P  # noqa: E402

CLASS1_MAX_TIP_AGE = 3600   # SPEC-02 §4.3 Class 1 (default)
CLASS2_MAX_TIP_AGE = 5400   # SPEC-02 §4.3 Class 2
FUTURE_S = 600              # SPEC-02 §4.3 S = 600 s
NAME_LOCK_SAT = 1_000_000   # SPEC-02:51 "locking 0.01 NMC"


def _confirmed(tx: dict) -> bool:
    return isinstance(tx, dict) and "confirmed_height" in tx and not tx.get("in_mempool") and not tx.get("mempool")


def _ivout(vk):
    try:
        return int(vk)
    except (TypeError, ValueError):
        return vk


def lineage_records(ch: dict):
    """Yield (label, name, record) for names[] and name_registrations[] (each record object once)."""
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


def der_sighash_bytes(witness: list) -> list:
    """Trailing sighash byte of every DER-looking ECDSA signature item in a witness stack (SPEC-02 §3.3 rule 2)."""
    out = []
    for item in witness or []:
        try:
            b = bytes.fromhex(item)
        except (TypeError, ValueError):
            continue
        if 9 <= len(b) <= 73 and b[0] == 0x30 and b[1] == len(b) - 3:
            out.append(b[-1])
    return out


def check_chain(snap: dict) -> list[dict]:
    ch = snap["chain"]
    out: list[dict] = []

    def add(cat, sub, detail):
        out.append(dict(cat=cat, sub=sub, detail=detail))

    txs = ch.get("txs") or {}
    if not isinstance(txs, dict):
        txs = {}
    blocks = ch.get("blocks") or {}
    if not isinstance(blocks, dict):
        blocks = {}
    tip_h = ch.get("tip_height")
    tip_hash = ch.get("tip_hash")

    # ------------------------------------------------------------------ lineage index
    upd_info = {}          # txid -> dict(heights, bhs, bts, versions, status)
    upd_outpoints = {}     # (txid, vout) -> list[(label, name, update)]
    lin_edges = []         # (outpoint, spender_txid, status, source)
    for label, nm, rec in lineage_records(ch):
        ups = rec.get("updates") or []
        trunc = bool(rec.get("history_truncated"))
        reg = rec.get("registration") or {}
        if ups and isinstance(ups[0], dict) and not trunc:
            if (ups[0].get("txid"), ups[0].get("vout")) != (reg.get("txid"), reg.get("vout")):
                add("x4", "registration_ne_updates0_outpoint", f"{label} reg={str(reg.get('txid'))[:12]}:{reg.get('vout')} upd0={str(ups[0].get('txid'))[:12]}:{ups[0].get('vout')}")
            if ups[0].get("op") != "NAME_FIRSTUPDATE":
                add("x4", "updates0_not_firstupdate", f"{label} op={ups[0].get('op')}")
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
            if i >= 1 and u.get("op") == "NAME_FIRSTUPDATE" and not trunc:
                add("x4", "firstupdate_not_at_updates0", f"{label}.updates[{i}]")
            pi = u.get("prev_input")
            if isinstance(pi, dict):
                lin_edges.append(((pi.get("txid"), pi.get("vout")), t, "confirmed", f"{label}.updates[{i}].prev_input"))
            if prev is not None and not trunc:
                po = (prev.get("txid"), prev.get("vout"))
                if isinstance(pi, dict) and (pi.get("txid"), pi.get("vout")) != po:
                    add("x4", "lineage_prev_input_not_previous_update",
                        f"{label}.updates[{i}] prev_input={str(pi.get('txid'))[:12]}:{pi.get('vout')} prev_update={str(po[0])[:12]}:{po[1]}")
                elif not isinstance(pi, dict):
                    lin_edges.append((po, t, "confirmed", f"{label}.updates[{i}](implicit)"))
                if isinstance(prev.get("confirmed_height"), int) and isinstance(u.get("confirmed_height"), int) \
                        and u["confirmed_height"] < prev["confirmed_height"]:
                    add("x4", "lineage_updates_not_height_ordered", f"{label}.updates[{i}]@{u['confirmed_height']} < @{prev['confirmed_height']}")
            prev = u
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

    # ------------------------------------------------------------------ real spend edges (txs inputs + lineage)
    edges = list(lin_edges)
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        st = "confirmed" if _confirmed(tx) else "mempool"
        for k, inp in enumerate(tx.get("inputs") or []):
            if isinstance(inp, dict):
                edges.append(((inp.get("prev_txid"), inp.get("prev_vout")), t, st, f"txs[{t[:12]}].inputs[{k}]"))
    by_op = collections.defaultdict(dict)  # outpoint -> spender -> [status, [sources]]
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
            kinds = set()
            for v in srcs.values():
                for x in v:
                    kinds.add("txs" if ".inputs[" in x else "lineage")
            add("a", "confirmed_x_confirmed[" + "+".join(sorted(kinds)) + "]",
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
            v = _ivout(vk)
            op = (t, v)
            s = o.get("spent_by_txid")
            spenders = by_op.get(op, {})
            if s:
                stx = txs.get(s)
                if isinstance(stx, dict):
                    if "inputs" in stx:
                        if not any(isinstance(i, dict) and i.get("prev_txid") == t and i.get("prev_vout") == v for i in stx["inputs"]):
                            add("b", "spent_by_txid_not_in_spender_inputs",
                                f"{t[:16]}:{v} spent_by={s[:16]} spender_inputs={[(str(i.get('prev_txid'))[:12], i.get('prev_vout')) for i in stx['inputs'] if isinstance(i, dict)]}")
                    else:
                        add("b_info", "spent_by_txid_spender_has_no_inputs", f"{t[:16]}:{v} spent_by={s[:16]}")
                elif s in upd_info:
                    if s not in spenders:
                        add("b", "spent_by_txid_lineage_update_spends_other_outpoint", f"{t[:16]}:{v} spent_by={s[:16]}")
                else:
                    add("b_info", "spent_by_txid_dangling", f"{t[:16]}:{v} spent_by={s[:16]}")
                others = sorted(x for x, (st, _) in spenders.items() if x != s and st == "confirmed")
                if others:
                    add("b", "spent_by_txid_vs_other_confirmed_spender", f"{t[:16]}:{v} spent_by={s[:16]} other_confirmed={[x[:12] for x in others]}")
                if s == t:
                    add("b", "spent_by_txid_self", f"{t[:16]}:{v}")
            afu = o.get("absent_from_utxo")
            conf_sp = [x for x, (st, _) in spenders.items() if st == "confirmed"]
            tx_sp = [x for x, (st, srcs) in spenders.items() if st == "confirmed" and any(".inputs[" in y for y in srcs)]
            if not s and tx_sp and afu is not True:
                add("b_info", "spent_output_without_spent_by_txid(reverse-spend omitted)", f"{t[:16]}:{v} spent_by_inputs_of={[x[:12] for x in tx_sp]}")
            if afu is False and (conf_sp or (s and status_of(s) == "confirmed")):
                add("b", "absent_from_utxo_false_but_confirmed_spender", f"{t[:16]}:{v}")
            if afu is True and not _confirmed(tx):
                add("b_info", "absent_from_utxo_true_on_unconfirmed_tx", f"{t[:16]}:{v}")

    # (c) vout collisions / duplicate outputs
    for (t, v), lst in upd_outpoints.items():
        regs = {(nm, (rec_label.split("[")[0])) for rec_label, nm, _ in lst}
        scripts = {u.get("output_script_hex") for _, _, u in lst}
        names_here = {nm for _, nm, _ in lst}
        if len(names_here) > 1 or len(scripts) > 1:
            add("c", "two_name_outputs_same_outpoint", f"{str(t)[:16]}:{v} names={sorted(names_here)[:3]} n_scripts={len(scripts)}")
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
                    add("c", "name_update_opreturns_vout_eq_name_vout", f"{str(t)[:16]}:{v} name={nm}")
    for t, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs") or {}
        rlist = [r for r in (tx.get("opreturns") or []) if isinstance(r, dict)]
        rv = collections.Counter(r.get("vout") for r in rlist if "vout" in r)
        for v, n in rv.items():
            if n > 1:
                add("c", "txs_opreturns_duplicate_vout", f"{t[:16]}:{v}")
        for r in rlist:
            if "vout" not in r:
                continue
            o = outs.get(str(r["vout"]))
            if isinstance(o, dict):
                if not P.is_opreturn(o.get("script_pubkey_hex", "")):
                    add("c", "txs_opreturns_vout_vs_non_opreturn_output", f"{t[:16]}:{r['vout']} outputs_spk={o.get('script_pubkey_hex','')[:20]}")
                elif o.get("script_pubkey_hex") != r.get("script_pubkey_hex"):
                    add("c", "txs_opreturns_vs_outputs_different_script", f"{t[:16]}:{r['vout']}")
                if isinstance(o.get("value_sat"), int) and isinstance(r.get("value_sat"), int) and o["value_sat"] != r["value_sat"]:
                    add("c", "txs_opreturns_vs_outputs_different_value", f"{t[:16]}:{r['vout']}")
        # an SLNK frame listed in opreturns[] at vout v while outputs{} carries the SAME frame at another vout
        for r in rlist:
            spk = r.get("script_pubkey_hex")
            for vk, o in outs.items():
                if isinstance(o, dict) and o.get("script_pubkey_hex") == spk and _ivout(vk) != r.get("vout") and spk:
                    add("c", "same_opreturn_script_at_two_vouts(opreturns_vs_outputs)", f"{t[:16]} opreturns.vout={r.get('vout')} outputs.vout={vk}")
        nm_outs = [vk for vk, o in outs.items() if isinstance(o, dict) and (P.parse_name_script(o.get("script_pubkey_hex", "")) or {}).get("op") in ("NAME_UPDATE", "NAME_FIRSTUPDATE")]
        if len(nm_outs) > 1:
            add("x11", "multiple_name_outputs_in_one_tx", f"{t[:16]} vouts={nm_outs}")
        n6a = [vk for vk, o in outs.items() if isinstance(o, dict) and P.is_opreturn(o.get("script_pubkey_hex", ""))]
        if len(n6a) > 1:
            add("x_info", "multiple_opreturn_outputs_in_one_tx", f"{t[:16]} vouts={n6a}")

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
                add("d", "parent_height_gt_spender_height", f"{str(p)[:16]}:{op[1]}@{hp} spent_by {str(s)[:16]}@{hs} via {srcs[0]}")
            if isinstance(ptx, dict) and not _confirmed(ptx) and status_of(s) == "confirmed":
                add("d", "confirmed_spender_of_mempool_parent", f"{str(p)[:16]}:{op[1]} spent_by {str(s)[:16]}@{hs}")
    for t, tx in txs.items():  # spent_by_txid pointing to a confirmed spender below the parent
        if not isinstance(tx, dict):
            continue
        for vk, o in (tx.get("outputs") or {}).items():
            s = o.get("spent_by_txid") if isinstance(o, dict) else None
            if s and s not in by_op.get((t, _ivout(vk)), {}):
                hp, hs = height_of(t), height_of(s)
                if hp is not None and hs is not None and hp > hs:
                    add("d", "parent_height_gt_spent_by_height", f"{t[:16]}:{vk}@{hp} spent_by {s[:16]}@{hs}")

    # (e) heights above tip; (x6) blocks 1:1 & active-chain verification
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
                    add("e2", "block_times_key_gt_tip", f"block_times[{hk}] > tip {tip_h}")
            except ValueError:
                add("x5", "block_times_key_not_decimal", f"block_times[{hk!r}]")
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
        if isinstance(tx, dict) and "confirmed_height" not in tx and "block_hash" in tx:
            add("x7", "unconfirmed_tx_with_block_hash", f"txs[{t[:16]}]")
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            bh = u.get("block_hash")
            if "confirmed_height" in u and bh is not None:
                if bh not in blocks:
                    add("x6", "name_update_block_hash_not_in_blocks", f"{label} {str(t)[:16]}@{u['confirmed_height']}")
                elif blocks[bh] != u["confirmed_height"]:
                    add("x6", "name_update_block_hash_height_mismatch", f"{label} {str(t)[:16]}@{u['confirmed_height']} blocks[bh]={blocks[bh]}")

    # ------------------------------------------------------------------ prevout script helper
    def prevout_spk(inp):
        ptx = txs.get(inp.get("prev_txid"))
        if isinstance(ptx, dict):
            o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
            if isinstance(o, dict) and "script_pubkey_hex" in o:
                return o["script_pubkey_hex"]
        for _, _, u in upd_outpoints.get((inp.get("prev_txid"), inp.get("prev_vout")), []):
            if "output_script_hex" in u:
                return u["output_script_hex"]
        return inp.get("prevout_script_pubkey_hex")

    # (f) firstupdate_self_funded flag vs FIRSTUPDATE input scripts (SPEC-02:149 / RUNNERS.md:128)
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if u.get("op") != "NAME_FIRSTUPDATE":
                continue
            flag = u.get("firstupdate_self_funded")
            if flag is True:
                add("f_eval", "self_funded_flag_true_seen", f"{label} fu={str(t)[:16]}")
            pf = P.parse_name_script(u.get("output_script_hex", ""))
            tr_fu = pf["trailing"].hex() if pf else None
            fu_tx = txs.get(t)
            if isinstance(fu_tx, dict) and fu_tx.get("inputs"):
                news, unknown = [], 0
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
                match = [inp for tr, inp in news if tr == tr_fu]
                if flag is True:
                    if match:
                        add("f_eval", "self_funded_flag_true_verified_against_fu_tx", f"{label} fu={t[:16]}")
                    if news and not match:
                        add("f", "self_funded_namenew_trailing_mismatch",
                            f"{label} fu={t[:16]} fu_trailing={tr_fu} namenew_trailing={[tr for tr, _ in news]}")
                    elif not news and unknown:
                        add("f_unevidenced", "self_funded_namenew_prevout_unknown", f"{label} fu={t[:16]}")
                    elif not news:
                        add("f", "self_funded_without_namenew_input",
                            f"{label} fu={t[:16]} input_spks={[str(prevout_spk(i))[:24] for i in fu_tx['inputs'] if isinstance(i, dict)]}")
                    else:
                        sh = [b for inp in match for b in der_sighash_bytes(inp.get("witness"))]
                        if sh and any(b != 0x01 for b in sh):
                            add("f", "self_funded_namenew_spend_not_sighash_all", f"{label} fu={t[:16]} sighash={sh}")
                else:
                    if match:
                        sh = [b for inp in match for b in der_sighash_bytes(inp.get("witness"))]
                        if not sh or all(b == 0x01 for b in sh):
                            add("f_converse", "flag_false_or_omitted_but_fu_tx_self_funded",
                                f"{label} fu={t[:16]} flag={flag} sighash={sh or 'n/a'}")
            elif flag is True:
                pi = u.get("prev_input")
                if isinstance(pi, dict):
                    ptx = txs.get(pi.get("txid"))
                    o = ((ptx or {}).get("outputs") or {}).get(str(pi.get("vout"))) if isinstance(ptx, dict) else None
                    pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
                    wp = P.policy_spk_hex(pi.get("witness_policy"))
                    if isinstance(o, dict) and not (pn and pn["op"] == "NAME_NEW"):
                        add("f", "self_funded_prev_input_not_namenew", f"{label} fu={t[:16]}")
                    elif pn and pn["op"] == "NAME_NEW" and pn["trailing"].hex() != tr_fu:
                        add("f", "self_funded_prev_input_namenew_trailing_mismatch", f"{label} fu={t[:16]}")
                    elif wp is not None and tr_fu is not None and wp != tr_fu:
                        add("f", "self_funded_prev_input_witness_policy_mismatch", f"{label} fu={t[:16]}")
                    else:
                        add("f_unevidenced", "self_funded_fu_tx_not_materialized(prev_input only)", f"{label} fu={str(t)[:16]}")
                else:
                    add("f_unevidenced", "self_funded_fu_tx_not_materialized", f"{label} fu={str(t)[:16]}")

    # (g) bare opreturn_hex (RUNNERS.md:123, :128; SPEC-02:68 precedence)
    for t, tx in txs.items():
        if not isinstance(tx, dict) or "opreturn_hex" not in tx:
            continue
        outs = tx.get("outputs") or {}
        mat = [vk for vk, o in outs.items() if isinstance(o, dict) and o.get("script_pubkey_hex") == tx["opreturn_hex"]]
        if not outs:
            add("g", "bare_opreturn_hex_empty_outputs", f"txs[{t[:16]}] opreturn={tx['opreturn_hex'][:20]}")
        elif not mat:
            other6a = [vk for vk, o in outs.items() if isinstance(o, dict) and P.is_opreturn(o.get("script_pubkey_hex", ""))]
            add("g", "opreturn_hex_not_materialized_in_outputs" + ("(conflicting_6a_output)" if other6a else ""),
                f"txs[{t[:16]}] outputs_keys={sorted(outs)} 6a_vouts={other6a}")
        if "opreturns" in tx and isinstance(tx["opreturns"], list) and tx["opreturn_hex"] not in [r.get("script_pubkey_hex") for r in tx["opreturns"] if isinstance(r, dict)]:
            add("g", "opreturn_hex_absent_from_opreturns[]", f"txs[{t[:16]}]")
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            spks = []
            if "opreturn_hex" in u:
                spks.append(u["opreturn_hex"])
            spks += [r.get("script_pubkey_hex") for r in (u.get("opreturns") or []) if isinstance(r, dict)]
            if not spks:
                continue
            tx = txs.get(t)
            if isinstance(tx, dict):
                have = {o.get("script_pubkey_hex") for o in (tx.get("outputs") or {}).values() if isinstance(o, dict)}
                have |= {r.get("script_pubkey_hex") for r in (tx.get("opreturns") or []) if isinstance(r, dict)}
                if tx.get("opreturn_hex"):
                    have.add(tx["opreturn_hex"])
                for spk in spks:
                    if spk not in have:
                        add("g_lineage", "name_update_opreturn_not_in_tx", f"{label} {t[:16]} spk={str(spk)[:20]}")

    # (i) observation bracket vs tip; tip age / first sight / clock (SPEC-02 §2.2 :65, §4.1, §4.3)
    ob = ch.get("observation_bracket")
    tipref = {"hash": tip_hash, "height": tip_h}

    def ref(x):
        return {"hash": x.get("hash"), "height": x.get("height")} if isinstance(x, dict) else None
    if isinstance(ob, dict):
        st_, en_ = ref(ob.get("start")), ref(ob.get("end"))
        if st_ != en_:
            add("i", "bracket_start_ne_end", f"start={st_} end={en_} tip={tip_h}")
        elif st_ != tipref:
            add("i", "bracket_ne_tip", f"bracket={st_} tip={tipref}")
        if ob.get("consistent") is not True:
            add("i", "bracket_consistent_not_true", f"consistent={ob.get('consistent')}")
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
    now, tht, tfs, cw = ch.get("now"), ch.get("tip_header_time"), ch.get("tip_first_sight"), ch.get("clock_watermark")
    if all(isinstance(x, int) for x in (now, tht, tfs)):
        age = max(now - tht, now - tfs)
        if age > CLASS2_MAX_TIP_AGE:
            add("i_stale", "tip_age_gt_class2_5400", f"tip_age={age} (now-header={now-tht}, now-first_sight={now-tfs})")
        elif age > CLASS1_MAX_TIP_AGE:
            add("i_stale", "tip_age_gt_class1_3600", f"tip_age={age} (now-header={now-tht}, now-first_sight={now-tfs})")
        if tfs > now:
            add("i_clock", "tip_first_sight_after_now", f"first_sight={tfs} now={now} (+{tfs-now}s)")
        if tht - now > FUTURE_S:
            add("i_clock", "tip_header_time_gt_now_plus_S", f"header={tht} now={now} (+{tht-now}s)")
        if tfs < tht - 7200:
            add("i_clock", "tip_first_sight_before_header_time_minus_7200", f"first_sight={tfs} header={tht}")
    if isinstance(now, int) and isinstance(cw, int) and now < cw:
        add("i_clock", "now_lt_clock_watermark", f"now={now} watermark={cw}")
    if isinstance(rb, dict) and isinstance(rb.get("now"), int) and isinstance(now, int) and rb["now"] < now:
        add("i_clock", "rebracket_now_lt_now", f"rebracket.now={rb['now']} now={now}")

    # x1 txs vs lineage (draft.21 M-12 class; D23-FIX-10 "materializing complete name histories in chain.txs")
    for (t, v), lst in upd_outpoints.items():
        tx = txs.get(t)
        for label, nm, u in lst:
            if not isinstance(tx, dict):
                add("x1m", "lineage_tx_not_in_txs", f"{label} {str(t)[:16]}:{v}")
                continue
            o = (tx.get("outputs") or {}).get(str(v))
            if o is None:
                add("x1", "present_tx_lacks_lineage_output", f"{label} {t[:16]}:{v} outputs={sorted((tx.get('outputs') or {}))}")
            elif o.get("script_pubkey_hex") != u.get("output_script_hex"):
                add("x1", "present_tx_output_script_ne_lineage", f"{label} {t[:16]}:{v} out={str(o.get('script_pubkey_hex'))[:24]} lin={str(u.get('output_script_hex'))[:24]}")
            for fld in ("confirmed_height", "block_hash", "block_time", "version"):
                if fld in u and fld in tx and u[fld] != tx[fld]:
                    add("x1", f"txs_vs_lineage_{fld}_mismatch", f"{label} {t[:16]} tx={tx[fld]} lineage={u[fld]}")
            if "confirmed_height" in u and not _confirmed(tx):
                add("x1", "lineage_confirmed_but_tx_unconfirmed", f"{label} {t[:16]}")
            pi = u.get("prev_input")
            if isinstance(pi, dict) and "inputs" in tx:
                if not any(isinstance(i, dict) and (i.get("prev_txid"), i.get("prev_vout")) == (pi.get("txid"), pi.get("vout")) for i in tx["inputs"]):
                    add("x1", "lineage_prev_input_not_in_tx_inputs", f"{label} {t[:16]} prev_input={str(pi.get('txid'))[:12]}:{pi.get('vout')}")
        for label, nm, u in lst:
            pn = P.parse_name_script(u.get("output_script_hex", ""))
            pol = u.get("owner_policy")
            if pn is None:
                add("x9", "lineage_output_not_cnamescript", f"{label} {str(t)[:16]}")
                continue
            if pn["op"] != "NAME_NEW" and pn["pushes"][0] != nm.encode("utf-8"):
                add("x9", "lineage_output_name_push_ne_lineage_name", f"{label} {str(t)[:16]} push={pn['pushes'][0][:24]!r}")
            if pn["op"] != u.get("op"):
                add("x9", "lineage_op_ne_script_op", f"{label} {str(t)[:16]} op={u.get('op')} script={pn['op']}")
            want = P.policy_spk_hex(pol)
            if isinstance(pol, dict) and pol.get("kind") == "unsupported_script" and "spk_hex" not in pol:
                continue
            if want is not None and want != pn["trailing"].hex():
                add("x9", "owner_policy_ne_output_trailing", f"{label} {str(t)[:16]} kind={pol.get('kind') if isinstance(pol, dict) else None}")

    # x17 confirmed update value > 1023 B (nc28.0 MAX_VALUE_LENGTH restated SPEC-02:50)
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
            if isinstance(ptx, dict) and "outputs" in ptx and str(inp.get("prev_vout")) not in (ptx.get("outputs") or {}) and ptx.get("outputs"):
                add("x21", "input_spends_vout_absent_from_materialized_parent", f"txs[{t[:16]}].inputs[{k}] -> {str(inp.get('prev_txid'))[:12]}:{inp.get('prev_vout')} parent_vouts={sorted(ptx['outputs'])}")

    # x24 absent_txids (positive non-existence evidence) vs txs / lineage / spend references
    absent = set(x for x in (ch.get("absent_txids") or []) if isinstance(x, str))
    if absent:
        for a in sorted(absent):
            if a in txs:
                add("x24", "absent_txid_present_in_txs", a[:16])
            if a in upd_info:
                add("x24", "absent_txid_is_lineage_update", a[:16])
            if any(op[0] == a for op in by_op):
                add("x24", "absent_txid_has_spent_outputs", a[:16])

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

    # x3 NAME_NEW -> FIRSTUPDATE depth >= 12 (SPEC-02:51)
    for (t, v), lst in upd_outpoints.items():
        for label, nm, u in lst:
            if u.get("op") != "NAME_FIRSTUPDATE":
                continue
            fu_tx = txs.get(t)
            hfu = u.get("confirmed_height")
            for inp in ((fu_tx or {}).get("inputs") or []) if isinstance(fu_tx, dict) else []:
                ptx = txs.get(inp.get("prev_txid"))
                if isinstance(ptx, dict) and _confirmed(ptx) and isinstance(hfu, int):
                    o = (ptx.get("outputs") or {}).get(str(inp.get("prev_vout")))
                    pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
                    if pn and pn["op"] == "NAME_NEW" and hfu - ptx["confirmed_height"] < 12:
                        add("x3", "firstupdate_lt_12_blocks_after_namenew", f"{label} fu@{hfu} new@{ptx['confirmed_height']}")

    # x5 MTP coherence (SPEC-02:68 "BIP-113 MTP(11) lock everywhere")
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
    if isinstance(tmtp, int) and isinstance(tip_h, int):
        for h in hs:
            if h <= tip_h and max(mtp[h]) > tmtp:
                add("x5", "mtp_gt_tip_mtp", f"MTP({h})={max(mtp[h])} > tip_mtp={tmtp}")
                break
        if tip_h in mtp and tmtp not in mtp[tip_h]:
            add("x5", "block_times_tip_ne_tip_median_time_past", f"MTP({tip_h})={sorted(mtp[tip_h])} tip_mtp={tmtp}")
    if isinstance(tht, int) and isinstance(tip_h, int) and (tip_h - 1) in mtp and tht <= max(mtp[tip_h - 1]):
        add("x5", "tip_header_time_le_mtp_prev", f"header_time={tht} <= MTP({tip_h - 1})={max(mtp[tip_h - 1])} (consensus: header > MTP(prev))")
    if isinstance(tmtp, int) and isinstance(tht, int) and isinstance(tip_h, int) and tmtp > tht + 7200 * 0:
        pass
    # x5b MTP(11) floor((b-a)/6) consensus corollary (info)
    pts = {h: min(s) for h, s in mtp.items() if len(s) == 1}
    if isinstance(tmtp, int) and isinstance(tip_h, int):
        pts.setdefault(tip_h, tmtp)
    hl = sorted(pts)
    worst = None
    nstall = 0
    for i, a in enumerate(hl):
        for b in hl[i + 1:]:
            need = (b - a) // 6
            if pts[b] - pts[a] < need:
                nstall += 1
                if worst is None or need - (pts[b] - pts[a]) > worst[3] - worst[2]:
                    worst = (a, b, pts[b] - pts[a], need)
    if worst:
        a, b, got, need = worst
        add("x5b", "mtp_floor_div6_stall", f"{nstall} pairs; worst MTP({b})-MTP({a})={got} < floor(({b}-{a})/6)={need}")

    # x10..x20 Namecoin name-transaction consensus facts restated in the corpus
    # (SPEC-02:51 NAME_NEW->FIRSTUPDATE >=12 blocks, HASH160(rand||name), version 0x7100, 0.01 NMC lock;
    #  SPEC-04 §6.1 "max 1 name-input and max 1 name-output per transaction"; SPEC-02 §3.3 updates spend prev name output)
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
        spks = [prevout_spk(i) for i in ins]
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
                        add("x13", "name_update_input_not_same_name", f"txs[{t[:16]}] in_op={ni['op']}")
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
            if isinstance(o.get("value_sat"), int) and o["value_sat"] < NAME_LOCK_SAT:
                add("x20", "name_output_lt_0.01_NMC", f"txs[{t[:16]}]:{vk} op={pn['op']} value={o['value_sat']}")
        if nins and not nouts and outs and "inputs" in tx:
            add("x12_info", "name_input_without_materialized_name_output", f"txs[{t[:16]}]")
    for nm, s in fu_by_name.items():
        hs_ = sorted(s)
        for (h1, t1), (h2, t2) in zip(hs_, hs_[1:]):
            if t1 != t2 and h2 < h1 + D:
                add("x16", "second_firstupdate_of_live_name", f"name={nm[:24]!r} {t1[:12]}@{h1} {t2[:12]}@{h2}")
    # x4b lineage registration outpoint vs the materialized registration tx (must be a FIRSTUPDATE output of that name)
    for label, nm, rec in lineage_records(ch):
        reg = rec.get("registration") or {}
        rtx = txs.get(reg.get("txid"))
        if isinstance(rtx, dict) and rtx.get("outputs"):
            o = (rtx.get("outputs") or {}).get(str(reg.get("vout")))
            pn = P.parse_name_script(o.get("script_pubkey_hex", "")) if isinstance(o, dict) else None
            if o is None:
                add("x4b", "registration_outpoint_absent_from_materialized_tx", f"{label} reg={str(reg.get('txid'))[:12]}:{reg.get('vout')}")
            elif not pn or pn["op"] != "NAME_FIRSTUPDATE":
                add("x4b", "registration_outpoint_not_a_firstupdate_output", f"{label} reg={str(reg.get('txid'))[:12]}:{reg.get('vout')} spk={o.get('script_pubkey_hex','')[:24]} trunc={rec.get('history_truncated')}")
            elif pn["pushes"][0] != nm.encode("utf-8"):
                add("x4b", "registration_firstupdate_of_other_name", f"{label} reg={str(reg.get('txid'))[:12]} push={pn['pushes'][0][:24]!r}")
    # x8 names[] vs name_registrations[] describing the same registration differently
    regs = collections.defaultdict(list)
    for label, nm, rec in lineage_records(ch):
        r = rec.get("registration") or {}
        regs[(nm, r.get("txid"), r.get("vout"))].append((label, rec))
    for key, lst in regs.items():
        if len(lst) > 1:
            ups = [json.dumps(rec.get("updates"), sort_keys=True) for _, rec in lst]
            if len(set(ups)) > 1:
                add("x8", "same_registration_described_twice_differently", f"{key[0]} {[l for l, _ in lst]}")
    return out


# ---------------------------------------------------------------------- (h) contract seal funding MTP vs assent issued_at
def _jcs(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _payload(x):
    if isinstance(x, dict):
        if x.get("type") in ("seallink-contract/1", "seallink-assent/1"):
            return x
        if isinstance(x.get("payload"), dict):
            return _payload(x["payload"])
        if isinstance(x.get("object"), dict):
            return _payload(x["object"])
    return None


def _containers(ctx: dict):
    yield "", ctx
    for k in ("bundle", "peer_ctx"):
        if isinstance(ctx.get(k), dict):
            yield k + ".", ctx[k]


def contract_pairs(ctx: dict):
    """Yield (label, contract_payload, [assent payloads targeting it by object id = SHA256(JCS(contract)), SL-WIRE-011])."""
    for pre, d in _containers(ctx):
        cons = []
        for ck in ("contract", "contract_env", "contract_obj", "framework_contract"):
            c = _payload(d.get(ck))
            if c and c.get("type") == "seallink-contract/1":
                cons.append((pre + ck, c, hashlib.sha256(_jcs(c)).hexdigest()))
        if not cons:
            continue
        ass = []
        for ak in ("assent", "assents", "contract_assents", "framework_assents"):
            v = d.get(ak)
            for a in (v if isinstance(v, list) else [v] if v is not None else []):
                p = _payload(a)
                if p and p.get("type") == "seallink-assent/1":
                    ass.append(p)
        for label, c, cid in cons:
            yield label, c, [a for a in ass if a.get("target_id") == cid]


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
        pairs = []
        if snap["id"] in ("trace-02#step-1", "trace-02#step-2", "trace-02#step-3", "trace-02#step-4"):
            c = _payload(t2.get("contract"))
            if c:
                cid = hashlib.sha256(_jcs(c)).hexdigest()
                pairs.append(("contract", c, [p for p in (_payload(a.get("assent")) for a in t2.get("assent_verdicts") or []) if p and p.get("target_id") == cid]))
            ct = t2.get("co_tenant_same_role_contract") or {}
            c2 = _payload(ct.get("contract"))
            if c2:
                cid2 = hashlib.sha256(_jcs(c2)).hexdigest()
                pairs.append(("co_tenant_same_role_contract", c2, [p for p in (_payload(a) for a in ct.get("assents") or []) if p and p.get("target_id") == cid2]))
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
            if isinstance(ia, int):
                out.append(dict(cat="h_eval", sub="seal_mtp_vs_issued_at_pair_evaluated", detail=f"{label} seal={seal.get('txid','')[:16]} mtp={m} issued_at={ia} margin={ia-m}"))
            if isinstance(ia, int) and m > ia:
                out.append(dict(cat="h", sub="seal_mtp_gt_assent_issued_at",
                                detail=f"{label} seal={seal.get('txid','')[:16]} mtp={m} > issued_at={ia} party={a.get('party_id')} (+{m-ia}s)"))
    return out


CLAIM = {  # RUNNERS.md:128 literal invariant list (+ the brief's (i) staleness and (j))
    "a competing confirmed spends": lambda r: r["cat"] == "a",
    "b spent_by_txid contradictions": lambda r: r["cat"] == "b",
    "c vout collisions/dup outputs": lambda r: r["cat"] == "c",
    "d parent h > spender h": lambda r: r["cat"] == "d",
    "e height > tip (blocks/tx/update)": lambda r: r["cat"] == "e",
    "f self_funded vs FU inputs": lambda r: r["cat"] == "f",
    "g bare opreturn_hex": lambda r: r["cat"] == "g",
    "h seal MTP > assent issued_at": lambda r: r["cat"] == "h",
    "i bracket not tip-matched": lambda r: r["cat"] == "i",
    "i' tip_age/first-sight stale": lambda r: r["cat"] in ("i_stale",),
    "i'' clock incoherent": lambda r: r["cat"] in ("i_clock",),
    "e' (alt) confirmed rec not on active blk": lambda r: r["sub"] in ("confirmed_tx_block_hash_not_in_blocks", "name_update_block_hash_not_in_blocks",
                                                                      "confirmed_tx_block_hash_height_mismatch", "name_update_block_hash_height_mismatch"),
    "x1 lineage vs txs contradiction": lambda r: r["cat"] == "x1",
    "x1m lineage tx not materialized": lambda r: r["cat"] == "x1m",
    "consensus name-tx (x2,x10,x11,x13-x16)": lambda r: r["cat"] in ("x2", "x10", "x11", "x13", "x14", "x15", "x16"),
    "x4b lineage registration vs materialized tx": lambda r: r["cat"] == "x4b",
    "x5 MTP lock (within snapshot)": lambda r: r["cat"] == "x5",
    "x5b MTP floor/6 stall": lambda r: r["cat"] == "x5b",
    "g_lineage SLNK on update not in tx": lambda r: r["cat"] == "g_lineage",
    "f_eval flag=true verified vs FU tx": lambda r: r["sub"] == "self_funded_flag_true_verified_against_fu_tx",
    "f_eval flag=true seen": lambda r: r["sub"] == "self_funded_flag_true_seen",
    "h_eval pairs evaluated": lambda r: r["cat"] == "h_eval",
}
SCOPES = ["positive", "uncertain", "negative", "exempt", "schema_negative", "unknown"]


def flagged_positive_cases(docs: dict) -> list:
    """(j) RUNNERS.md:128: allow_malformed_chain is "reserved strictly for explicit negative defense-in-depth fixtures".
    A case is a violation if it carries the flag and its case verdict OR any step want_verdict is ADMIT*/UNCERTAIN.
    MatrixCase rows always expect REFUSE (RUNNERS.md §4 return convention), so only a non-REFUSE override would count."""
    jrows = []
    for c in docs["security-conformance.json"]["cases"]:
        if c.get("allow_malformed_chain") is True:
            vs = {c.get("expected_verdict")} | {s.get("want_verdict") for sk in ("steps", "pre_restart_steps", "post_restart_steps")
                                                for s in ((c.get("inputs") or {}).get(sk) or []) if isinstance(s, dict)}
            if vs & (cvload.POS | {"UNCERTAIN"}):
                jrows.append(("security-conformance.json", c["id"], sorted(v for v in vs if v)))
    for c in docs["refusal-coverage-matrix.json"]["cases"]:
        if c.get("allow_malformed_chain") is True and c.get("expected_verdict", "REFUSE") in (cvload.POS | {"UNCERTAIN"}):
            jrows.append(("refusal-coverage-matrix.json", c["code"], [c.get("expected_verdict")]))
    return jrows


def main(argv):
    root = pathlib.Path(".")
    docs = cvload.load(root)
    rows = []
    nsnap = collections.Counter()
    nsnap_file = collections.Counter()
    snaps_meta = {}
    for snap in cvload.iter_snapshots(docs):
        nsnap[(snap["suite"], snap["kind"], snap["scope"])] += 1
        nsnap_file[(snap["suite"], snap["scope"])] += 1
        snaps_meta[(snap["suite"], snap["id"], snap["where"])] = (snap["scope"], snap["refusal"], snap["runner"])
        for f in check_chain(snap) + check_contracts(snap):
            rows.append(dict(suite=snap["suite"], id=snap["id"], where=snap["where"], kind=snap["kind"], scope=snap["scope"],
                             verdict=snap["verdict"], refusal=snap["refusal"], case_verdict=snap["case_verdict"],
                             amc=snap["amc"], runner=snap["runner"], **f))
    # (j) positive / UNCERTAIN cases carrying allow_malformed_chain (case-level; RUNNERS.md:128)
    jrows = flagged_positive_cases(docs)
    flagged = [(n, c["id"], c.get("expected_verdict"), c.get("expected_refusal"), c.get("runner"))
               for n in ("security-conformance.json",) for c in docs[n]["cases"] if c.get("allow_malformed_chain") is True]
    flagged += [("refusal-coverage-matrix.json", c["code"], "REFUSE", c.get("expected_refusal"), c.get("runner"))
                for c in docs["refusal-coverage-matrix.json"]["cases"] if c.get("allow_malformed_chain") is True]

    print("== ChainView snapshots enumerated (suite, kind, scope) ==")
    tot = 0
    for k, n in sorted(nsnap.items()):
        print(f"{n:6d}  {k}")
        tot += n
    print(f"{tot:6d}  TOTAL")
    print("\n== allow_malformed_chain=true cases (exempt set) ==")
    for x in flagged:
        print("   ", x)
    print(f"   total {len(flagged)}")
    print("\n== Findings by category/sub/scope: instances | distinct fixture ids ==")
    agg = collections.defaultdict(lambda: [0, set()])
    for r in rows:
        key = (r["cat"], r["sub"], r["scope"])
        agg[key][0] += 1
        agg[key][1].add((r["suite"], r["id"]))
    for (cat, sub, scope), (n, ids) in sorted(agg.items()):
        print(f"  {cat:14s} {sub:66s} {scope:15s} inst={n:6d} ids={len(ids):5d}")
    print("\n== Claimed-invariant table: distinct fixture ids per scope (snapshots) ==")
    print("  cat                                       " + "".join(f"{s:>20s}" for s in SCOPES))
    for cat, pred in CLAIM.items():
        cells = []
        for s in SCOPES:
            rr = [r for r in rows if r["scope"] == s and pred(r)]
            ids = {(r["suite"], r["id"]) for r in rr}
            sn = {(r["suite"], r["id"], r["where"]) for r in rr}
            cells.append(f"{len(ids):>5d} ids ({len(sn):>4d} sn)")
        print(f"  {cat:42s} " + "".join(f"{c:>20s}" for c in cells))
    print(f"  {'j positive/UNCERTAIN flagged cases':34s} {len(jrows)} {jrows}")
    print("\n== Per-file: snapshots by scope, and distinct non-exempt fixture ids violating a-i (literal list) ==")
    lit = lambda r: r["cat"] in ("a", "b", "c", "d", "e", "f", "g", "h", "i")
    for suite in sorted({k[0] for k in nsnap_file}):
        sc = {s: nsnap_file.get((suite, s), 0) for s in SCOPES}
        bad = {(r["id"]) for r in rows if r["suite"] == suite and lit(r) and r["scope"] in ("positive", "uncertain", "negative", "unknown")}
        print(f"  {suite:42s} snapshots={sc}  non-exempt violating ids={len(bad)}")
        for cat in "abcdefghi":
            ids = sorted({r["id"] for r in rows if r["suite"] == suite and r["cat"] == cat and r["scope"] in ("positive", "uncertain", "negative", "unknown")})
            if ids:
                print(f"      ({cat}) {len(ids)}: {ids}")
    print("\n== Exact non-exempt case ids per literal category (all files) ==")
    for cat in "abcdefghi":
        rr = [r for r in rows if r["cat"] == cat and r["scope"] in ("positive", "uncertain", "negative", "unknown")]
        ids = sorted({(r["suite"][:12], r["id"], r["scope"], r["refusal"]) for r in rr})
        print(f"  ({cat}) {len(ids)} ids")
        for x in ids:
            ex = [r for r in rr if (r["suite"][:12], r["id"], r["scope"], r["refusal"]) == x]
            print(f"      {x}  [{ex[0]['sub']}] {ex[0]['where']}: {ex[0]['detail'][:200]}" + (f"  (+{len(ex)-1} more)" if len(ex) > 1 else ""))
    out = argv[argv.index("--json") + 1] if "--json" in argv else None
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(dict(rows=rows, jrows=jrows, flagged=flagged,
                           nsnap={"|".join(k): v for k, v in nsnap.items()}), fh, indent=0, sort_keys=True)
        print(f"\nwrote {len(rows)} rows to {out}")
    return rows


if __name__ == "__main__":
    main(sys.argv)
