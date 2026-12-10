#!/usr/bin/env python3
"""Independent clean-room ChainView physical/structural-coherence checker (slice D; written for draft.24,
adapted to draft.25 @93eb597 in session 1fd89b: 11 suites / 3 security shards, RUNNERS.md:133-138).

draft.25 line map: RUNNERS.md:133 (OP_RETURN precedence + SLNK materialization MUST, bare opreturn_hex),
:134 (witness authoritative, H-5 sighash_bytes), :136 (expired arithmetic), :137 (active-chain definition),
:138 (global invariant list + allow_malformed_chain exemption rule; unchanged list, +"minimal synthetic
non-seal fee-input outpoints" sentence, D25-FIX-17). Invariant tags below keep the draft.24 numbering
(the draft.24 line numbers cited in the descriptions are RUNNERS:129->133, :130->134, :132->136,
:133->137, :134->138 in draft.25).

Written strictly from the normative text (no tools/*.py, no conformance/**/*.py, no peer code):
  RUNNERS.md:129 (OP_RETURN materialization, bare opreturn_hex), :130 (witness authoritative, H-5
  sighash_bytes consistency), :132 (expired arithmetic, D=36000/30), :133 (active-chain definition),
  :134 (the global invariant list + allow_malformed_chain exemption rule);
  SPEC-02:51 (NAME_NEW HASH160(rand||name), >=12 blocks, 0x7100), :63-69 (ChainView field MUSTs, blocks 1-to-1,
  MTP lock, h_spender >= h_output, never spend in_mempool parent, absent_txids), §3.2 (CNameScript),
  §3.3 (owner-authored, firstupdate_self_funded), §5.1 (W), §5.2 (SLNK);
  SPEC-04:234 (0x7100, max 1 name-input / 1 name-output); SPEC-05:63 (contract seal created before assent).

Usage (any cwd): python -P -s <this> [CHECKOUT] [--json out.json.gz] [--only file1.json,...]
Exit 0 always (it is a measuring instrument); prints per-file and per-invariant tables.
"""
import sys, os, json, gzip, collections, hashlib, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d_prims as P
import d_load as L

MAINNET_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
D_EXPIRY = {"main": 36000, "regtest": 30}
LAG = 1; S_FUTURE = 600

# Invariants stated in the text (RUNNERS.md:134 list = I1..I9; other stated MUSTs = I10..I15)
STATED = collections.OrderedDict([
    ("I1", "zero competing confirmed spends (RUNNERS:134)"),
    ("I2", "valid spent_by_txid (RUNNERS:134)"),
    ("I3", "zero vout name+OP_RETURN collisions (RUNNERS:134)"),
    ("I4", "parent confirmed_height <= spender; never spend in_mempool parent (RUNNERS:134, SPEC-02:68)"),
    ("I5", "NAME_NEW==FIRSTUPDATE trailing SPK on firstupdate_self_funded==true (RUNNERS:134)"),
    ("I6", "zero bare opreturn_hex on positive snapshots / exclusively malformed-frame negatives (RUNNERS:134, :129)"),
    ("I7", "contract/framework seal MTP <= assent issued_at (RUNNERS:134, SPEC-05:63)"),
    ("I8", "active blocks[bh] <= tip, 1-to-1, every confirmed record mapped, lineage-vs-tx parity (RUNNERS:134, :133, SPEC-02:68)"),
    ("I9", "tip-matched observation_bracket (RUNNERS:134, SPEC-02:66)"),
    ("I10", "SLNK OP_RETURN materialized as zero-value indexed output agreeing with opreturns[] (RUNNERS:129)"),
    ("I11", "prev_input.sighash_bytes consistent with materialized witness (RUNNERS:130, H-5)"),
    ("I12", "names[].expired == (tip >= last_update + D) (RUNNERS:132)"),
    ("I13", "MTP lock: block_time/block_times non-decreasing, one MTP per height, <= tip MTP (SPEC-02:68)"),
    ("I14", "positive snapshot admissible observation: health/LAG/peers/clock (SPEC-02:63-67) [positives only]"),
    ("I15", "absent_txids disjoint from known txids (SPEC-02:68)"),
])
SUPP = collections.OrderedDict([
    ("S1", "Namecoin name-tx consensus facts: 0x7100, <=1 name in/out, FU spends 1 NAME_NEW, HASH160(rand||name), >=12 blocks (SPEC-02:51, SPEC-04:234)"),
    ("S2", "lineage structure: FU first, ordered heights, registration==updates[0], prev_input continuity, name/op bytes, live-at-update (SPEC-02:51,:69)"),
    ("S3", "witness binds prevout scriptPubKey (pk hash / witnessScript hash) (SPEC-02 §5.1)"),
    ("S4", "prev_input.witness_policy compiles to the spent prevout trailing SPK (RUNNERS:130)"),
    ("S5", "lineage output_script / SLNK vs materialized tx output parity"),
    ("S6", "materialization completeness of referenced txs (positives)"),
    ("S7", "firstupdate_self_funded false/omitted although FU tx is self-funded SIGHASH_ALL (SPEC-02:149)"),
    ("S8", "mempool conflicts with confirmed spends / double mempool spends"),
    ("S9", "tip_median_time_past <= tip_header_time; peer hash==tip but height!=tip"),
    ("S10", "value conservation: known outputs > all listed inputs with every prevout amount materialized (consensus; NOT in RUNNERS:134 list)"),
])

def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def hx(s):
    try:
        return bytes.fromhex(s) if isinstance(s, str) else None
    except ValueError:
        return None

class Ctx:
    def __init__(self, snap):
        self.s = snap
        self.v = []      # stated violations
        self.sv = []     # supplementary findings
        self.info = collections.Counter()
    def bad(self, inv, kind, detail):
        self.v.append((inv, kind, detail))
    def supp(self, inv, kind, detail):
        self.sv.append((inv, kind, detail))

def lineages(ch):
    out = []
    for n, lin in (ch.get("names") or {}).items():
        if isinstance(lin, dict):
            out.append((n, "names", lin))
    for n, arr in (ch.get("name_registrations") or {}).items():
        if isinstance(arr, list):
            for i, lin in enumerate(arr):
                if isinstance(lin, dict):
                    out.append((n, "name_registrations[%d]" % i, lin))
    return out

def is_confirmed_tx(tx):
    return isinstance(tx, dict) and isinstance(tx.get("confirmed_height"), int)

def out_spk(tx, vout):
    outs = tx.get("outputs") if isinstance(tx, dict) else None
    if isinstance(outs, dict):
        o = outs.get(str(vout))
        if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str):
            return hx(o["script_pubkey_hex"])
    return None

def prevout_spk_for(ch, inp, lin_index=None):
    """Resolve the spent prevout scriptPubKey: txs[prev].outputs[vout] > inputs[i].prevout_script_pubkey_hex > lineage."""
    txs = ch.get("txs") or {}
    pt = txs.get(inp.get("prev_txid"))
    if isinstance(pt, dict):
        s = out_spk(pt, inp.get("prev_vout"))
        if s is not None:
            return s, "txs"
    if isinstance(inp.get("prevout_script_pubkey_hex"), str):
        return hx(inp["prevout_script_pubkey_hex"]), "prevout_script_pubkey_hex"
    if lin_index is not None:
        u = lin_index.get((inp.get("prev_txid"), inp.get("prev_vout")))
        if u is not None and isinstance(u.get("output_script_hex"), str):
            return hx(u["output_script_hex"]), "lineage"
    return None, None

def check_snapshot(snap):
    c = Ctx(snap)
    ch = snap.chain
    tip = ch.get("tip_height"); tip_hash = ch.get("tip_hash")
    net = ch.get("network")
    D = D_EXPIRY.get(net)
    blocks = ch.get("blocks") if isinstance(ch.get("blocks"), dict) else {}
    txs = ch.get("txs") if isinstance(ch.get("txs"), dict) else {}
    lins = lineages(ch)
    positive = snap.scope in ("positive", "uncertain")

    # ---------------- index lineage updates
    lin_index = {}          # (txid, vout) -> update (confirmed or not)
    upd_by_txid = collections.defaultdict(list)  # txid -> [(name, where, u)]
    for name, where, lin in lins:
        for u in lin.get("updates") or []:
            if isinstance(u, dict):
                lin_index[(u.get("txid"), u.get("vout"))] = u
                upd_by_txid[u.get("txid")].append((name, where, u, "confirmed"))
        for u in lin.get("mempool_updates") or []:
            if isinstance(u, dict) and "op" in u:
                upd_by_txid[u.get("txid")].append((name, where, u, "mempool"))

    # height / confirmation knowledge per txid
    def tx_height(txid):
        t = txs.get(txid)
        if isinstance(t, dict):
            if isinstance(t.get("confirmed_height"), int):
                return t["confirmed_height"], "confirmed"
            return None, "mempool"
        for (_n, _w, u, kind) in upd_by_txid.get(txid, []):
            if kind == "confirmed" and isinstance(u.get("confirmed_height"), int):
                return u["confirmed_height"], "confirmed"
        for (_n, _w, u, kind) in upd_by_txid.get(txid, []):
            if kind == "mempool":
                return None, "mempool"
        return None, "unknown"

    # ---------------- I8 blocks / active chain
    hcount = collections.defaultdict(list)
    for bh, h in blocks.items():
        if isinstance(h, int):
            hcount[h].append(bh)
            if isinstance(tip, int) and h > tip:
                c.bad("I8", "block_above_tip", {"block": bh, "height": h, "tip": tip})
    for h, hs in hcount.items():
        if len(hs) > 1:
            c.bad("I8", "two_hashes_one_height", {"height": h, "hashes": hs})
    if isinstance(tip, int) and tip_hash in blocks and blocks[tip_hash] != tip:
        c.bad("I8", "tip_hash_wrong_height", {"tip": tip, "blocks[tip_hash]": blocks[tip_hash]})
    if isinstance(tip, int) and tip in hcount and tip_hash not in hcount[tip]:
        c.bad("I8", "other_hash_at_tip_height", {"tip": tip, "hashes": hcount[tip], "tip_hash": tip_hash})

    def check_mapped(kind, txid, h, bh):
        if isinstance(tip, int) and h > tip:
            c.bad("I8", kind + "_height_gt_tip", {"txid": txid, "h": h, "tip": tip})
        if bh is None:
            c.bad("I8", kind + "_no_block_hash", {"txid": txid, "h": h})
        elif bh not in blocks:
            c.bad("I8", kind + "_block_not_active", {"txid": txid, "h": h, "block_hash": bh})
        elif blocks[bh] != h:
            c.bad("I8", kind + "_block_height_mismatch", {"txid": txid, "h": h, "blocks[bh]": blocks[bh]})

    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        if is_confirmed_tx(tx):
            check_mapped("tx", txid, tx["confirmed_height"], tx.get("block_hash"))
            if tx.get("in_mempool") is True:
                c.bad("I8", "tx_confirmed_and_in_mempool", {"txid": txid})
        elif tx.get("block_hash") is not None:
            c.supp("S5", "unconfirmed_tx_with_block_hash", {"txid": txid})
    for name, where, lin in lins:
        for i, u in enumerate(lin.get("updates") or []):
            if not isinstance(u, dict):
                continue
            h = u.get("confirmed_height")
            if isinstance(h, int):
                check_mapped("lineage_update", u.get("txid"), h, u.get("block_hash"))
            t = txs.get(u.get("txid"))
            if isinstance(t, dict):
                if not is_confirmed_tx(t):
                    c.bad("I8", "lineage_confirmed_tx_unconfirmed", {"name": name, "txid": u.get("txid")})
                else:
                    if t["confirmed_height"] != h or t.get("block_hash") != u.get("block_hash"):
                        c.bad("I8", "lineage_vs_tx_confirmation_mismatch", {"name": name, "txid": u.get("txid"), "lineage": [h, u.get("block_hash")], "tx": [t["confirmed_height"], t.get("block_hash")]})
                    if isinstance(u.get("block_time"), int) and isinstance(t.get("block_time"), int) and u["block_time"] != t["block_time"]:
                        c.bad("I13", "lineage_vs_tx_block_time", {"txid": u.get("txid"), "lineage": u["block_time"], "tx": t["block_time"]})
            elif u.get("txid") is not None:
                c.info["lineage_tx_not_materialized"] += 1
                if positive:
                    c.supp("S6", "lineage_tx_not_materialized", {"name": name, "txid": u.get("txid")})

    # ---------------- spend edges
    conf_spends = collections.defaultdict(set)   # outpoint -> spender txids (confirmed)
    mem_spends = collections.defaultdict(set)
    edge_src = []
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        seen_in = set()
        for inp in tx.get("inputs") or []:
            if not isinstance(inp, dict):
                continue
            op = (inp.get("prev_txid"), inp.get("prev_vout"))
            if op in seen_in:
                c.bad("I1", "duplicate_input_within_tx", {"txid": txid, "outpoint": op})
            seen_in.add(op)
            if is_confirmed_tx(tx):
                conf_spends[op].add(txid)
            else:
                mem_spends[op].add(txid)
            edge_src.append((op, txid, "txs.inputs"))
    for name, where, lin in lins:
        for u in lin.get("updates") or []:
            pi = u.get("prev_input") if isinstance(u, dict) else None
            if isinstance(pi, dict) and isinstance(u.get("confirmed_height"), int):
                op = (pi.get("txid"), pi.get("vout"))
                conf_spends[op].add(u.get("txid"))
                edge_src.append((op, u.get("txid"), "lineage.prev_input"))
        for u in lin.get("mempool_updates") or []:
            pi = u.get("prev_input") if isinstance(u, dict) else None
            if isinstance(pi, dict):
                op = (pi.get("txid"), pi.get("vout"))
                mem_spends[op].add(u.get("txid"))
    c.info["spend_edges"] += len(edge_src)
    # I1
    for op, sp in conf_spends.items():
        if len(sp) > 1:
            c.bad("I1", "competing_confirmed_spends", {"outpoint": op, "spenders": sorted(sp)})
    # S8 mempool conflicts
    for op, sp in mem_spends.items():
        if op in conf_spends:
            c.supp("S8", "mempool_spend_of_confirmed_spent_outpoint", {"outpoint": op, "mempool": sorted(sp), "confirmed": sorted(conf_spends[op])})
        if len(sp) > 1:
            c.supp("S8", "two_mempool_spenders", {"outpoint": op, "spenders": sorted(sp)})

    # I4 parent<=spender and never spend in_mempool parent
    for op, sp in conf_spends.items():
        ph, pstat = tx_height(op[0])
        for s in sp:
            sh, sstat = tx_height(s)
            if pstat == "mempool":
                c.bad("I4", "confirmed_spend_of_mempool_parent", {"outpoint": op, "spender": s})
            elif ph is not None and sh is not None and ph > sh:
                c.bad("I4", "parent_above_spender", {"outpoint": op, "parent_h": ph, "spender": s, "spender_h": sh})

    # ---------------- I2 spent_by_txid
    for txid, tx in txs.items():
        outs = tx.get("outputs") if isinstance(tx, dict) else None
        if not isinstance(outs, dict):
            continue
        for vk, o in outs.items():
            if not isinstance(o, dict):
                continue
            try:
                v = int(vk)
            except ValueError:
                c.bad("I3", "non_integer_vout_key", {"txid": txid, "key": vk})
                continue
            if str(v) != vk:
                c.bad("I3", "non_canonical_vout_key", {"txid": txid, "key": vk})
            s = o.get("spent_by_txid")
            if s is None:
                continue
            c.info["spent_by_markers"] += 1
            if s == txid:
                c.bad("I2", "self_spend_marker", {"txid": txid, "vout": v})
                continue
            st = txs.get(s)
            if isinstance(st, dict):
                if "inputs" in st:
                    ins = [(i.get("prev_txid"), i.get("prev_vout")) for i in st.get("inputs") or [] if isinstance(i, dict)]
                    if (txid, v) not in ins:
                        c.bad("I2", "recorded_spender_does_not_spend", {"outpoint": (txid, v), "spender": s})
                    else:
                        c.info["spent_by_verified"] += 1
                else:
                    # spender tx materialized without inputs: lineage prev_input may still corroborate
                    ok = any(isinstance(u.get("prev_input"), dict) and (u["prev_input"].get("txid"), u["prev_input"].get("vout")) == (txid, v)
                             for (_n, _w, u, _k) in upd_by_txid.get(s, []))
                    if ok:
                        c.info["spent_by_verified"] += 1
                    else:
                        c.info["spent_by_spender_inputs_unmaterialized"] += 1
                        if positive:
                            c.supp("S6", "spender_inputs_unmaterialized", {"outpoint": (txid, v), "spender": s})
                sh, sstat = tx_height(s)
                ph = tx.get("confirmed_height") if is_confirmed_tx(tx) else None
                if sh is not None and ph is not None and ph > sh:
                    c.bad("I4", "marker_parent_above_spender", {"outpoint": (txid, v), "parent_h": ph, "spender": s, "spender_h": sh})
            else:
                ups = upd_by_txid.get(s, [])
                if ups:
                    pis = [(u["prev_input"].get("txid"), u["prev_input"].get("vout")) for (_n, _w, u, _k) in ups if isinstance(u.get("prev_input"), dict)]
                    if pis and (txid, v) not in pis:
                        c.bad("I2", "recorded_spender_lineage_prev_input_differs", {"outpoint": (txid, v), "spender": s, "prev_inputs": pis})
                    elif pis:
                        c.info["spent_by_verified"] += 1
                    else:
                        c.info["spent_by_dangling"] += 1
                else:
                    c.info["spent_by_dangling"] += 1
                    if positive:
                        c.supp("S6", "dangling_spent_by_txid", {"outpoint": (txid, v), "spender": s})
            if o.get("absent_from_utxo") is False and s is not None and (txid, v) not in conf_spends:
                sh, sstat = tx_height(s)
                if sstat == "confirmed":
                    c.bad("I2", "absent_from_utxo_false_but_confirmed_spent", {"outpoint": (txid, v), "spender": s})
    # converse: confirmed input whose materialized prevout is marked spent by a different tx / not marked
    for op, sp in conf_spends.items():
        pt = txs.get(op[0])
        if not isinstance(pt, dict) or not isinstance(pt.get("outputs"), dict):
            continue
        o = pt["outputs"].get(str(op[1]))
        if not isinstance(o, dict):
            if pt["outputs"]:
                c.info["input_spends_unmaterialized_vout"] += 1
                if positive:
                    c.supp("S6", "input_spends_unmaterialized_vout_of_materialized_tx", {"outpoint": op, "spenders": sorted(sp)})
            continue
        m = o.get("spent_by_txid")
        for s in sp:
            if m is None:
                c.info["confirmed_spend_unmarked"] += 1
            elif m != s:
                c.bad("I2", "prevout_marked_spent_by_other", {"outpoint": op, "spender": s, "marker": m})
        if o.get("absent_from_utxo") is False:
            c.bad("I2", "absent_from_utxo_false_but_confirmed_spent", {"outpoint": op, "spenders": sorted(sp)})

    # ---------------- I3 / I10 / I6 outputs, OP_RETURN, names
    name_outs = collections.defaultdict(set)   # txid -> {vout}
    name_owner = {}                             # (txid,vout) -> name
    for name, where, lin in lins:
        for u in (lin.get("updates") or []) + [x for x in (lin.get("mempool_updates") or []) if isinstance(x, dict) and "op" in x]:
            if not isinstance(u, dict):
                continue
            k = (u.get("txid"), u.get("vout"))
            name_outs[u.get("txid")].add(u.get("vout"))
            if k in name_owner and name_owner[k] != name:
                c.bad("I3", "two_names_one_outpoint", {"outpoint": k, "names": [name_owner[k], name]})
            name_owner[k] = name
            # lineage-carried OP_RETURNs colliding with the name vout
            for orr in u.get("opreturns") or []:
                if isinstance(orr, dict) and orr.get("vout") == u.get("vout"):
                    c.bad("I3", "lineage_opreturn_vout_equals_name_vout", {"txid": u.get("txid"), "vout": u.get("vout")})
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        outs = tx.get("outputs") if isinstance(tx.get("outputs"), dict) else {}
        orrs = tx.get("opreturns") if isinstance(tx.get("opreturns"), list) else []
        ret_vouts = set(); slnk_vouts = []
        tx_name_vouts = set()
        for vk, o in outs.items():
            if not isinstance(o, dict):
                continue
            spk = hx(o.get("script_pubkey_hex"))
            try:
                v = int(vk)
            except ValueError:
                continue
            if spk is None:
                continue
            if P.is_opreturn(spk):
                ret_vouts.add(v)
                if P.is_slnk(spk):
                    slnk_vouts.append(v)
                    if "value_sat" not in o and not snap.exempt:
                        # RUNNERS:129: valid/UNCERTAIN/prerequisite txs MUST materialize the real zero-value output
                        c.bad("I10", "slnk_output_value_sat_missing", {"txid": txid, "vout": v, "action": "0x%02x" % spk[6] if len(spk) > 6 else None})
                    if isinstance(o.get("value_sat"), int) and o["value_sat"] != 0 and not snap.exempt:
                        if positive:
                            c.bad("I10", "slnk_output_nonzero_value", {"txid": txid, "vout": v, "value": o["value_sat"]})
                        else:
                            c.info["neg_slnk_nonzero_value"] += 1
            elif P.parse_cnamescript(spk) is not None:
                tx_name_vouts.add(v)
        seen_orr = set()
        for orr in orrs:
            if not isinstance(orr, dict):
                continue
            v = orr.get("vout")
            spk = hx(orr.get("script_pubkey_hex"))
            if v is not None:
                if v in seen_orr:
                    c.bad("I3", "duplicate_opreturns_vout", {"txid": txid, "vout": v})
                seen_orr.add(v)
                ret_vouts.add(v)
                o = outs.get(str(v))
                if isinstance(o, dict):
                    if o.get("script_pubkey_hex") != orr.get("script_pubkey_hex") or (isinstance(o.get("value_sat"), int) and o.get("value_sat") != orr.get("value_sat")):
                        c.bad("I10", "opreturns_vs_outputs_disagree", {"txid": txid, "vout": v})
                elif positive and spk is not None and P.is_slnk(spk):
                    c.bad("I10", "slnk_opreturn_not_materialized_in_outputs", {"txid": txid, "vout": v})
            else:
                if positive and spk is not None and P.is_slnk(spk):
                    # must agree with an indexed 6a output
                    if not any(isinstance(o, dict) and o.get("script_pubkey_hex") == orr.get("script_pubkey_hex") for o in outs.values()):
                        c.bad("I10", "slnk_opreturn_without_vout_not_materialized", {"txid": txid})
            if spk is not None and P.is_slnk(spk) and isinstance(orr.get("value_sat"), int) and orr["value_sat"] != 0 and positive and not snap.exempt:
                c.bad("I10", "slnk_opreturns_nonzero_value", {"txid": txid, "vout": v})
        # names vs OP_RETURN on same vout
        allname = tx_name_vouts | name_outs.get(txid, set())
        for v in allname & ret_vouts:
            c.bad("I3", "name_and_opreturn_same_vout", {"txid": txid, "vout": v})
        # output script at a lineage name vout must be a name script
        for v in name_outs.get(txid, set()):
            o = outs.get(str(v))
            if isinstance(o, dict):
                spk = hx(o.get("script_pubkey_hex"))
                if spk is not None and P.parse_cnamescript(spk) is None:
                    c.bad("I3", "lineage_name_vout_is_non_name_output", {"txid": txid, "vout": v, "spk": o.get("script_pubkey_hex")[:40]})
        # bare opreturn_hex (I6)
        if "opreturn_hex" in tx:
            bare = (not outs or not any(isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a") for o in outs.values())) and not orrs
            if bare:
                c.info["bare_opreturn_hex"] += 1
                if positive:
                    c.bad("I6", "bare_opreturn_hex_positive", {"txid": txid})
                else:
                    c.bad("I6", "bare_opreturn_hex_negative", {"txid": txid, "refusal": snap.refusal})
            else:
                c.info["opreturn_hex_with_outputs"] += 1
                o6 = [o.get("script_pubkey_hex") for o in outs.values() if isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a")]
                if o6 and tx["opreturn_hex"] not in o6 and not orrs:
                    c.bad("I10", "opreturn_hex_disagrees_with_6a_output", {"txid": txid})
        # consensus: max 1 name output (S1)
        if len(tx_name_vouts) > 1:
            c.supp("S1", "more_than_one_name_output", {"txid": txid, "vouts": sorted(tx_name_vouts)})

    # ---------------- S10 value conservation (NOT in the RUNNERS:134 list; consensus realism only)
    for txid, tx in txs.items():
        if not is_confirmed_tx(tx) or not tx.get("inputs"):
            continue
        invals = []
        for i in tx["inputs"]:
            pt = txs.get(i.get("prev_txid")) if isinstance(i, dict) else None
            o = ((pt or {}).get("outputs") or {}).get(str(i.get("prev_vout"))) if isinstance(pt, dict) else None
            if not isinstance(o, dict) or not isinstance(o.get("value_sat"), int):
                invals = None; break
            invals.append(o["value_sat"])
        if invals is None:
            continue
        outv = sum(o["value_sat"] for o in (tx.get("outputs") or {}).values() if isinstance(o, dict) and isinstance(o.get("value_sat"), int))
        if outv > sum(invals):
            c.supp("S10", "outputs_exceed_all_listed_inputs", {"txid": txid, "in": sum(invals), "out": outv})

    # ---------------- I5 / S1 / S7 FIRSTUPDATE & NAME_NEW
    for name, where, lin in lins:
        ups = [u for u in (lin.get("updates") or []) if isinstance(u, dict)]
        for i, u in enumerate(ups):
            if u.get("op") != "NAME_FIRSTUPDATE":
                continue
            fu_out = hx(u.get("output_script_hex"))
            fu_p = P.parse_cnamescript(fu_out) if fu_out else None
            fu_trail = fu_p["trailing"] if fu_p else None
            t = txs.get(u.get("txid"))
            flag = u.get("firstupdate_self_funded")
            if not isinstance(t, dict) or "inputs" not in t:
                if flag is True:
                    c.info["selffunded_flag_unverifiable"] += 1
                    c.info["selffunded_flag_unverifiable:" + ("exempt" if snap.exempt else snap.scope)] += 1
                    if positive:
                        c.supp("S6", "selffunded_flag_fu_tx_unmaterialized", {"name": name, "txid": u.get("txid")})
                continue
            newins = []
            for inp in t.get("inputs") or []:
                spk, src = prevout_spk_for(ch, inp, lin_index)
                p = P.parse_cnamescript(spk) if spk else None
                if p and p["op"] in (P.OP_NAME_NEW, P.OP_NAME_FIRSTUPDATE, P.OP_NAME_UPDATE):
                    newins.append((inp, p, src))
            nn = [x for x in newins if x[1]["op"] == P.OP_NAME_NEW]
            others = [x for x in newins if x[1]["op"] != P.OP_NAME_NEW]
            c.info["fu_checked"] += 1
            if flag is True:
                c.info["selffunded_flag_checked"] += 1
                if not nn:
                    c.bad("I5", "selffunded_but_no_name_new_input", {"name": name, "txid": u.get("txid")})
                elif fu_trail is None or not any(x[1]["trailing"] == fu_trail for x in nn):
                    c.bad("I5", "selffunded_trailing_spk_mismatch", {"name": name, "txid": u.get("txid"),
                          "fu_trailing": fu_trail.hex() if fu_trail else None, "new_trailing": [x[1]["trailing"].hex() for x in nn]})
            # consensus facts (S1)
            if len(nn) != 1 or others:
                c.supp("S1", "fu_name_inputs_not_exactly_one_name_new", {"name": name, "txid": u.get("txid"), "name_new_inputs": len(nn), "other_name_inputs": len(others)})
            for inp, p, src in nn:
                if fu_p and len(fu_p["pushes"]) == 3:
                    nm, rand = fu_p["pushes"][0], fu_p["pushes"][1]
                    if P.hash160(rand + nm) != p["pushes"][0]:
                        c.supp("S1", "name_new_commitment_mismatch", {"name": name, "fu": u.get("txid"), "name_new": inp.get("prev_txid"),
                               "hash20": p["pushes"][0].hex(), "hash160(rand||name)": P.hash160(rand + nm).hex()})
                    else:
                        c.info["name_new_commitment_ok"] += 1
                nh, nstat = tx_height(inp.get("prev_txid"))
                if nh is not None and isinstance(u.get("confirmed_height"), int) and u["confirmed_height"] - nh < 12:
                    c.supp("S1", "firstupdate_less_than_12_blocks_after_name_new", {"name": name, "fu": u.get("txid"), "fu_h": u["confirmed_height"], "new_h": nh})
            # S7: flag false/omitted although self-funded SIGHASH_ALL
            if flag is not True and nn and fu_trail is not None:
                for inp, p, src in nn:
                    if p["trailing"] == fu_trail:
                        w = [hx(x) for x in inp.get("witness") or []]
                        sh = None
                        try:
                            pos = P.sig_positions(w, prevout_spk=p["trailing"]) if w and all(x is not None for x in w) else []
                            sh = [w[k][-1] for k in pos if w[k]]
                        except P.ScriptError:
                            sh = None
                        if sh and all(b == 1 for b in sh):
                            c.supp("S7", "selffunded_flag_missing_on_self_funded_sighash_all_fu", {"name": name, "txid": u.get("txid"), "flag": flag})

    # ---------------- I11 / S3 / S4 witnesses
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        for k, inp in enumerate(tx.get("inputs") or []):
            if not isinstance(inp, dict) or "witness" not in inp:
                continue
            w = [hx(x) for x in inp.get("witness") or []]
            if any(x is None for x in w):
                continue
            spk, src = prevout_spk_for(ch, inp, lin_index)
            if spk is None:
                continue
            tr = P.trailing_spk(spk)
            c.info["witness_inputs_checked"] += 1
            if P.is_p2wpkh(tr):
                if len(w) != 2 or len(w[-1]) != 33 or P.hash160(w[-1]) != tr[2:22]:
                    c.supp("S3", "p2wpkh_witness_not_bound_to_prevout", {"txid": txid, "input": k, "prevout": (inp.get("prev_txid"), inp.get("prev_vout"))})
            elif P.is_p2wsh(tr):
                if len(w) < 2 or P.sha256(w[-1]) != tr[2:34]:
                    c.supp("S3", "p2wsh_witness_script_not_bound_to_prevout", {"txid": txid, "input": k, "prevout": (inp.get("prev_txid"), inp.get("prev_vout"))})
    for name, where, lin in lins:
        for u in lin.get("updates") or []:
            if not isinstance(u, dict) or not isinstance(u.get("prev_input"), dict):
                continue
            pi = u["prev_input"]
            t = txs.get(u.get("txid"))
            prev_spk = None
            if isinstance(t, dict):
                for inp in t.get("inputs") or []:
                    if isinstance(inp, dict) and (inp.get("prev_txid"), inp.get("prev_vout")) == (pi.get("txid"), pi.get("vout")):
                        spk, src = prevout_spk_for(ch, inp, lin_index)
                        prev_spk = spk
                        if "witness" not in inp or spk is None:
                            break
                        w = [hx(x) for x in inp.get("witness") or []]
                        if any(x is None for x in w):
                            break
                        tr = P.trailing_spk(spk)
                        try:
                            pos = P.sig_positions(w, prevout_spk=tr)
                        except P.ScriptError as e:
                            c.info["sighash_extract_failed"] += 1
                            c.supp("S3", "witness_not_executable_for_sighash_extraction", {"name": name, "txid": u.get("txid"), "err": str(e)})
                            break
                        derived = [w[j][-1] for j in pos if w[j]]
                        c.info["sighash_compared"] += 1
                        lin_sh = list(pi.get("sighash_bytes") or [])
                        if derived != lin_sh and set(derived) == set(lin_sh):
                            c.info["sighash_list_differs_set_equal"] += 1
                        if set(derived) != set(lin_sh):
                            c.bad("I11", "sighash_bytes_vs_witness", {"name": name, "txid": u.get("txid"), "prev_input": [pi.get("txid"), pi.get("vout")],
                                  "lineage_sighash_bytes": pi.get("sighash_bytes"), "witness_sighash_bytes": derived})
                        break
                else:
                    c.info["prev_input_not_an_input_of_materialized_tx"] += 1 if t.get("inputs") else 0
                    if t.get("inputs"):
                        c.bad("I2", "lineage_prev_input_not_spent_by_materialized_tx", {"name": name, "txid": u.get("txid"), "prev_input": [pi.get("txid"), pi.get("vout")]})
            if prev_spk is None:
                pu = lin_index.get((pi.get("txid"), pi.get("vout")))
                if pu is not None:
                    prev_spk = hx(pu.get("output_script_hex"))
                else:
                    pt = txs.get(pi.get("txid"))
                    if isinstance(pt, dict):
                        prev_spk = out_spk(pt, pi.get("vout"))
            wp = pi.get("witness_policy")
            if prev_spk is not None and isinstance(wp, dict):
                want = P.trailing_spk(prev_spk)
                got = P.policy_spk_or_hint(wp)
                c.info["witness_policy_compared"] += 1
                if wp.get("kind") in ("key", "multisig", "branch"):
                    if got is not None and got != want:
                        c.supp("S4", "witness_policy_not_prevout_spk", {"name": name, "txid": u.get("txid"), "kind": wp.get("kind")})
                elif wp.get("kind") == "unsupported_script" and got is not None and got != want:
                    c.supp("S4", "unsupported_script_spk_hex_not_prevout", {"name": name, "txid": u.get("txid")})

    # ---------------- S2 lineage structure / I12 expiry / S1 NAME_UPDATE input
    for name, where, lin in lins:
        ups = [u for u in (lin.get("updates") or []) if isinstance(u, dict)]
        if not ups:
            continue
        if ups[0].get("op") != "NAME_FIRSTUPDATE":
            c.supp("S2", "updates0_not_firstupdate", {"name": name, "where": where})
        for j, u in enumerate(ups[1:], 1):
            if u.get("op") != "NAME_UPDATE":
                c.supp("S2", "later_update_not_name_update", {"name": name, "where": where, "i": j, "op": u.get("op")})
        reg = lin.get("registration") or {}
        if (reg.get("txid"), reg.get("vout")) != (ups[0].get("txid"), ups[0].get("vout")):
            c.supp("S2", "registration_ne_updates0", {"name": name, "where": where})
        hs = [u.get("confirmed_height") for u in ups]
        for j in range(1, len(ups)):
            a, b = hs[j - 1], hs[j]
            if isinstance(a, int) and isinstance(b, int):
                if b < a:
                    c.supp("S2", "update_heights_decrease", {"name": name, "where": where, "i": j, "h": [a, b]})
                if D and b >= a + D:
                    c.supp("S2", "update_after_expiry_of_previous", {"name": name, "where": where, "i": j, "h": [a, b], "D": D})
            pi = ups[j].get("prev_input")
            if isinstance(pi, dict) and not lin.get("history_truncated"):
                if (pi.get("txid"), pi.get("vout")) != (ups[j - 1].get("txid"), ups[j - 1].get("vout")):
                    c.supp("S2", "prev_input_discontinuity_without_truncation", {"name": name, "where": where, "i": j})
        for j, u in enumerate(ups):
            spk = hx(u.get("output_script_hex"))
            p = P.parse_cnamescript(spk) if spk else None
            if p is None:
                c.supp("S2", "output_script_not_cnamescript", {"name": name, "i": j})
                continue
            if p["op_name"] != u.get("op"):
                c.supp("S2", "op_byte_ne_op_field", {"name": name, "i": j, "op": u.get("op"), "byte": p["op_name"]})
            if p["pushes"] and p["pushes"][0] != name.encode("utf-8"):
                c.supp("S2", "name_push_ne_lineage_key", {"name": name, "i": j, "push": p["pushes"][0][:40].hex()})
            # S1: materialized NAME_UPDATE must spend exactly one name input = previous update outpoint
            t = txs.get(u.get("txid"))
            if u.get("op") == "NAME_UPDATE" and isinstance(t, dict) and t.get("inputs"):
                nins = []
                for inp in t["inputs"]:
                    sp, src = prevout_spk_for(ch, inp, lin_index)
                    if sp is not None and P.parse_cnamescript(sp) is not None:
                        nins.append((inp.get("prev_txid"), inp.get("prev_vout")))
                if len(nins) != 1:
                    c.supp("S1", "name_update_name_inputs_ne_1", {"name": name, "txid": u.get("txid"), "n": len(nins)})
                elif j >= 1 and nins[0] != (ups[j - 1].get("txid"), ups[j - 1].get("vout")) and not lin.get("history_truncated"):
                    c.supp("S1", "name_update_does_not_spend_previous_update", {"name": name, "txid": u.get("txid")})
            for obj in (u, t if isinstance(t, dict) else {}):
                if isinstance(obj.get("version"), int) and obj["version"] != 0x7100:
                    c.supp("S1", "name_tx_version_ne_0x7100", {"name": name, "txid": u.get("txid"), "version": obj["version"]})
            # S5 lineage output script vs tx output
            if isinstance(t, dict):
                tspk = out_spk(t, u.get("vout"))
                if tspk is not None and spk is not None and tspk != spk:
                    c.supp("S5", "lineage_output_script_ne_tx_output", {"name": name, "txid": u.get("txid"), "vout": u.get("vout")})
                lin_or = [x.get("script_pubkey_hex") for x in (u.get("opreturns") or []) if isinstance(x, dict)]
                if isinstance(u.get("opreturn_hex"), str):
                    lin_or.append(u["opreturn_hex"])
                if lin_or and (isinstance(t.get("outputs"), dict) or isinstance(t.get("opreturns"), list)):
                    tx_or = [x.get("script_pubkey_hex") for x in (t.get("opreturns") or []) if isinstance(x, dict)]
                    tx_or += [o.get("script_pubkey_hex") for o in (t.get("outputs") or {}).values() if isinstance(o, dict) and str(o.get("script_pubkey_hex", "")).startswith("6a")]
                    if isinstance(t.get("opreturn_hex"), str):
                        tx_or.append(t["opreturn_hex"])
                    for x in lin_or:
                        if x not in tx_or:
                            c.supp("S5", "lineage_opreturn_missing_from_tx", {"name": name, "txid": u.get("txid")})
                            xb = hx(x)
                            if positive and not snap.exempt and xb is not None and P.is_slnk(xb):
                                # RUNNERS:129: a valid tx carrying an SLNK OP_RETURN MUST materialize its zero-value indexed output
                                c.bad("I10", "lineage_slnk_frame_not_materialized_in_tx_outputs", {"name": name, "txid": u.get("txid"), "frame": x[:20]})
        # I12 expiry arithmetic
        conf = [u.get("confirmed_height") for u in ups if isinstance(u.get("confirmed_height"), int) and (not isinstance(tip, int) or u["confirmed_height"] <= tip)]
        if conf and D and isinstance(tip, int):
            last = max(conf)
            exp_arith = tip >= last + D
            if "expired" in lin:
                c.info["expired_flag_checked"] += 1
                if bool(lin["expired"]) != exp_arith:
                    c.bad("I12", "expired_flag_vs_arithmetic", {"name": name, "where": where, "flag": lin["expired"], "tip": tip, "last": last, "D": D})
            elif exp_arith and where == "names":
                c.info["arith_expired_without_flag"] += 1
            if isinstance(lin.get("expires_at_height"), int) and lin["expires_at_height"] != last + D:
                c.bad("I12", "expires_at_height_vs_arithmetic", {"name": name, "where": where, "expires_at_height": lin["expires_at_height"], "last+D": last + D})
    # re-registration only after expiry (S2)
    for name, arr in (ch.get("name_registrations") or {}).items():
        if not isinstance(arr, list) or not D:
            continue
        spans = []
        for lin in arr:
            hs = [u.get("confirmed_height") for u in (lin.get("updates") or []) if isinstance(u, dict) and isinstance(u.get("confirmed_height"), int)]
            if hs:
                spans.append((min(hs), max(hs)))
        spans.sort()
        for a, b in zip(spans, spans[1:]):
            if b[0] < a[1] + D:
                c.supp("S2", "re_registration_before_expiry", {"name": name, "prev_last": a[1], "next_fu": b[0], "D": D})

    # ---------------- I13 MTP lock
    mtp_at = collections.defaultdict(set)
    for txid, tx in txs.items():
        if is_confirmed_tx(tx) and isinstance(tx.get("block_time"), int):
            mtp_at[tx["confirmed_height"]].add(tx["block_time"])
    for name, where, lin in lins:
        for u in lin.get("updates") or []:
            if isinstance(u, dict) and isinstance(u.get("confirmed_height"), int) and isinstance(u.get("block_time"), int):
                mtp_at[u["confirmed_height"]].add(u["block_time"])
    bt = ch.get("block_times") if isinstance(ch.get("block_times"), dict) else {}
    for k, v in bt.items():
        try:
            h = int(k)
        except ValueError:
            continue
        if isinstance(v, int):
            mtp_at[h].add(v)
    if isinstance(tip, int) and isinstance(ch.get("tip_median_time_past"), int):
        mtp_at[tip].add(ch["tip_median_time_past"])
    for h, vs in mtp_at.items():
        if len(vs) > 1:
            c.bad("I13", "two_mtps_one_height", {"height": h, "mtps": sorted(vs)})
    hsorted = sorted(mtp_at)
    run_max = None; run_h = None
    for h in hsorted:
        lo = min(mtp_at[h])
        if run_max is not None and lo < run_max:
            c.bad("I13", "mtp_decreases_with_height", {"h_prev": run_h, "mtp_prev": run_max, "h": h, "mtp": lo})
        if run_max is None or max(mtp_at[h]) > run_max:
            run_max = max(mtp_at[h]); run_h = h
    tmtp = ch.get("tip_median_time_past"); tht = ch.get("tip_header_time")
    if isinstance(tmtp, int) and isinstance(tht, int) and tmtp > tht:
        c.supp("S9", "tip_mtp_gt_tip_header_time", {"mtp": tmtp, "header_time": tht})

    # ---------------- I9 observation bracket
    ob = ch.get("observation_bracket")
    tipref = {"hash": tip_hash, "height": tip}
    def ref(x):
        return {"hash": x.get("hash"), "height": x.get("height")} if isinstance(x, dict) else None
    if not isinstance(ob, dict):
        c.bad("I9", "bracket_missing", {})
    else:
        if ob.get("consistent") is not True:
            c.bad("I9", "bracket_inconsistent", {"consistent": ob.get("consistent")})
        if ref(ob.get("start")) != ref(ob.get("end")):
            c.bad("I9", "bracket_start_ne_end", {"start": ref(ob.get("start")), "end": ref(ob.get("end"))})
        if ref(ob.get("start")) != tipref:
            c.bad("I9", "bracket_start_ne_tip", {"start": ref(ob.get("start")), "tip": tipref})
        if "pre_effect_start" in ob and "pre_effect_end" in ob and ref(ob["pre_effect_start"]) != ref(ob["pre_effect_end"]) and ob.get("consistent") is True:
            c.supp("S9", "pre_effect_bracket_moved_but_consistent_true", {})
    rb = ch.get("rebracket_tip")
    if isinstance(rb, dict) and ref(rb) != tipref:
        c.bad("I9", "rebracket_tip_ne_tip", {"rebracket": ref(rb), "tip": tipref})

    # ---------------- I15 absent_txids
    for t in ch.get("absent_txids") or []:
        if t in txs or t in upd_by_txid:
            c.bad("I15", "absent_txid_is_known", {"txid": t})

    # ---------------- I14 admissible observation (positives only)
    if positive:
        if ch.get("node_reachable") is not True or ch.get("in_ibd") is not False or ch.get("txindex") is not True:
            c.bad("I14", "node_health", {"node_reachable": ch.get("node_reachable"), "in_ibd": ch.get("in_ibd"), "txindex": ch.get("txindex")})
        bh = ch.get("best_header_height")
        if isinstance(bh, int) and isinstance(tip, int) and not (0 <= bh - tip <= LAG):
            c.bad("I14", "best_header_lag", {"best_header_height": bh, "tip": tip})
        peers = ch.get("comparison_peers") or []
        healthy = [p for p in peers if isinstance(p, dict) and p.get("healthy") is True]
        if not healthy:
            c.bad("I14", "no_healthy_peer", {})
        for p in healthy:
            if (isinstance(p.get("height"), int) and isinstance(tip, int) and p["height"] > tip) or p.get("hash_at_tip") != tip_hash:
                c.bad("I14", "peer_disagreement", {"peer": p.get("id")})
        now = ch.get("now"); wm = ch.get("clock_watermark"); fs = ch.get("tip_first_sight")
        if all(isinstance(x, int) for x in (now, wm, tht, fs)):
            if now < wm:
                c.bad("I14", "clock_regression", {"now": now, "watermark": wm})
            if tht - now > S_FUTURE or fs - now > S_FUTURE:
                c.bad("I14", "future_tip", {"now": now, "header_time": tht, "first_sight": fs})
            age = max(0, now - tht, now - fs)
            if age > 5400:
                c.bad("I14", "tip_age_gt_class2", {"age": age})
            elif age > 3600:
                c.info["positive_tip_age_class2_only"] += 1
        if net != "regtest" and ch.get("clock_source") == "regtest_deterministic":
            c.bad("I14", "regtest_clock_on_non_regtest", {})
        if net == "main" and ch.get("genesis") != MAINNET_GENESIS:
            pg = (snap.case_ctx or {}).get("pinned_genesis") if isinstance(snap.case_ctx, dict) else None
            if pg is None or pg != ch.get("genesis"):
                c.bad("I14", "genesis_ne_mainnet_pin", {"genesis": ch.get("genesis")})
    for p in ch.get("comparison_peers") or []:
        if isinstance(p, dict) and p.get("hash_at_tip") == tip_hash and isinstance(p.get("height"), int) and p["height"] != tip:
            c.supp("S9", "peer_same_hash_different_height", {"peer": p.get("id"), "height": p["height"], "tip": tip})

    # ---------------- I7 contract seal MTP vs assent issued_at
    ctxs = [snap.ctx] + ([snap.case_ctx] if snap.case_ctx is not snap.ctx else [])
    contracts = []; assents = []
    def walk(o, depth=0):
        if depth > 12:
            return
        if isinstance(o, dict):
            if o.get("type") == "seallink-contract/1" and isinstance(o.get("seal"), dict):
                contracts.append(o)
            pl = o.get("payload")
            if isinstance(pl, dict) and pl.get("type") == "seallink-assent/1" and pl.get("target_type") == "seallink-contract/1":
                assents.append(pl)
            for k, v in o.items():
                if k in ("chain",):
                    continue
                walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o:
                walk(v, depth + 1)
    for cx in ctxs:
        walk(cx)
    if contracts and assents:
        by_target = collections.defaultdict(list)
        for a in assents:
            by_target[a.get("target_id")].append(a)
        seen = set()
        for con in contracts:
            cid = hashlib.sha256(jcs(con)).hexdigest()
            if cid in seen:
                continue
            seen.add(cid)
            seal = con["seal"]
            st = txs.get(seal.get("txid"))
            if not is_confirmed_tx(st):
                continue
            mtp = st.get("block_time")
            if not isinstance(mtp, int):
                mtp = bt.get(str(st["confirmed_height"])) if isinstance(bt.get(str(st["confirmed_height"])), int) else None
            if mtp is None:
                c.info["seal_mtp_unknown"] += 1
                continue
            for a in by_target.get(cid, []):
                c.info["seal_assent_pairs"] += 1
                if isinstance(a.get("issued_at"), int) and mtp > a["issued_at"]:
                    c.bad("I7", "seal_mtp_after_assent_issued_at", {"contract_id": cid, "seal_txid": seal.get("txid"), "seal_mtp": mtp, "issued_at": a["issued_at"], "party": a.get("party_id")})
    return c

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?", default="/home/agent/seallink-spec-d25-cold-1fd89b-d")
    ap.add_argument("--json", default=os.path.join(HERE, "check_chainview_physics_results.json.gz"))
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    want = set(x for x in args.only.split(",") if x) or None
    snaps, meta = L.load_all(args.root, want)
    per_file = collections.OrderedDict((fn, collections.Counter()) for fn in L.FILES)
    per_inv = collections.OrderedDict()
    for k in list(STATED) + list(SUPP):
        per_inv[k] = collections.Counter()
    info_tot = collections.Counter()
    results = []
    for s in snaps:
        c = check_snapshot(s)
        cls = s.scope if s.scope != "negative" else ("negative-exempt" if s.exempt else "negative")
        pf = per_file[s.file]
        pf["snapshots"] += 1
        pf[cls] += 1
        info_tot.update(c.info)
        stated_hit = set(); supp_hit = set()
        for inv, kind, det in c.v:
            stated_hit.add(inv)
        for inv, kind, det in c.sv:
            supp_hit.add(inv)
        for inv in stated_hit:
            per_inv[inv]["snap:" + cls] += 1
        for inv, kind, det in c.v:
            per_inv[inv]["inst:" + cls] += 1
        for inv in supp_hit:
            per_inv[inv]["snap:" + cls] += 1
        for inv, kind, det in c.sv:
            per_inv[inv]["inst:" + cls] += 1
        if stated_hit:
            pf["viol_snap:" + cls] += 1
        if c.v or c.sv:
            results.append({"key": s.key(), "file": s.file, "case_id": s.case_id, "locator": s.locator, "runner": s.runner,
                            "scope": s.scope, "exempt": s.exempt, "verdict": s.verdict, "refusal": s.refusal,
                            "case_verdict": s.case_verdict, "case_refusal": s.case_refusal, "line": s.line,
                            "stated": [[i, k, d] for i, k, d in c.v], "supp": [[i, k, d] for i, k, d in c.sv]})
    # ---------------- print
    print("ChainView physics checker (clean-room) — snapshots: %d" % len(snaps))
    print("JSON duplicate keys per file:", {k: len(v) for k, v in L.DUPKEYS.items()} or "none")
    print("\nPer file (snapshot counts by scope; viol = snapshots with >=1 STATED-invariant violation):")
    cols = ["snapshots", "positive", "uncertain", "negative", "negative-exempt", "schema-negative"]
    print("%-46s %s | %s" % ("file", " ".join("%9s" % x[:9] for x in cols), " ".join("%9s" % ("v:" + x[:7]) for x in cols[1:])))
    for fn, pf in per_file.items():
        print("%-46s %s | %s" % (fn, " ".join("%9d" % pf[x] for x in cols), " ".join("%9d" % pf["viol_snap:" + x] for x in cols[1:])))
    print("\nPer invariant: snapshots (instances) by scope")
    sc = ["positive", "uncertain", "negative", "negative-exempt", "schema-negative"]
    print("%-5s %-14s %-14s %-14s %-16s %-14s  %s" % ("inv", *sc, "description"))
    for inv, cnt in per_inv.items():
        desc = STATED.get(inv) or SUPP.get(inv)
        print("%-5s %s  %s" % (inv, " ".join("%-14s" % ("%d (%d)" % (cnt["snap:" + x], cnt["inst:" + x])) for x in sc), desc))
    print("\nInfo counters:", dict(sorted(info_tot.items())))
    nonexempt_viol = sum(1 for r in results if r["stated"] and not r["exempt"] and r["scope"] != "schema-negative")
    print("\nNON-EXEMPT snapshots with >=1 stated-invariant violation: %d" % nonexempt_viol)
    print("\nNon-exempt snapshots with stated violations (I1..I15):")
    for r in results:
        if r["stated"] and not r["exempt"] and r["scope"] != "schema-negative":
            print("  NONEXEMPT %s line=%s %s verdict=%s/%s invs=%s" % (r["file"][:24], r["line"], r["case_id"] + "::" + r["locator"], r["verdict"], r["refusal"], sorted({x[0] for x in r["stated"]})))
    print("\nExempt (allow_malformed_chain: true) cases:")
    ex_cases = collections.OrderedDict()
    for s_ in snaps:
        if s_.exempt:
            e = ex_cases.setdefault((s_.file, s_.case_id), {"line": s_.line, "case_verdict": s_.case_verdict, "case_refusal": s_.case_refusal, "invs": set(), "nsnap": 0, "step_verdicts": []})
            e["nsnap"] += 1
            e["step_verdicts"].append(s_.verdict)
    for r in results:
        if r["exempt"]:
            ex_cases[(r["file"], r["case_id"])]["invs"].update(x[0] for x in r["stated"])
    n19 = 0
    for (fn, cid), e in ex_cases.items():
        core = sorted(i for i in e["invs"] if i in ("I1","I2","I3","I4","I5","I6","I7","I8","I9"))
        if not core: n19 += 1
        print("  EXEMPT %-22s line=%-5s %-80s case=%s/%s steps=%s I1-9=%s other=%s%s" % (fn[:22], e["line"], cid, e["case_verdict"], e["case_refusal"], e["nsnap"],
              core or "-", sorted(set(e["invs"]) - set(core)) or "-", "   <-- NO listed-invariant violation" if not core else ""))
    pos_flag = [(fn, cid) for (fn, cid), e in ex_cases.items() if e["case_verdict"] != "REFUSE" or any(v != "REFUSE" for v in e["step_verdicts"])]
    print("exempt cases: %d; non-REFUSE case/step verdict among them: %d %s; exempt cases violating none of the 9 listed invariants: %d" % (len(ex_cases), len(pos_flag), pos_flag, n19))
    with gzip.open(args.json, "wt") as f:
        json.dump({"n_snapshots": len(snaps), "per_file": {k: dict(v) for k, v in per_file.items()},
                   "per_inv": {k: dict(v) for k, v in per_inv.items()}, "info": dict(info_tot),
                   "dupkeys": {k: v[:50] for k, v in L.DUPKEYS.items()}, "results": results}, f, default=str)
    print("details ->", args.json)

if __name__ == "__main__":
    main()
