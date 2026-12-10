#!/usr/bin/env python3
"""Task 3 (slice D, draft.25): log_root_height consistency inventory over all 3 security shards + refusal matrix.

Clean-room derivation (no tools/ imports for the physics):
  * Declarations = every dict under case inputs carrying `log_root_height` (TrustedEpochAnchor in inputs /
    policy.trusted_* / executor_cfg, FencedJournal log_heads + initial_entries log-head bodies, journal_append bodies).
  * Physical h_cp1 per root log (SPEC-05:105/:155 "h_cp1, the confirmed block height of the root log L_0's seq == 1
    0x14 checkpoint transaction"): every LogCheckpoint envelope found anywhere in the case with payload.seq == 1 and
    no predecessor_log_id is hashed (content_addr = SHA256(JCS(envelope)), SPEC-01 SL-WIRE-011) and matched against
    the 0x14 SLNK commitments of chain.txs; the committing tx's confirmed_height is the proven h_cp1.
  * Cold UTXO spine: from a declaration's checkpoint_txid, walk inputs whose funding tx carries a 0x14 output (any
    vout: next_log_vout or handover_next_vout) back to the earliest 0x14 tx; its height is the spine root height.
  * Cross-declaration: all declarations of one root_log_id; root seq==1 heads: confirmed_height == log_root_height
    (SPEC-05:186 "against confirmed_height on a root seq == 1 head").
Rules checked are SPEC-05:156 (TEA cross-check, D25-FIX-05), :186 (warm walk "mismatched"), :189 (log-head).
Optional --probe: for every inconsistent case, repair each conflicting declaration to the physical value (single
field) and execute through the reference (tools/build_security_suite.execute_security_case) to see whether the
inconsistency is the reason for the expected outcome.
Usage: <py> -P -s <this> [CHECKOUT] [--probe]"""
import copy, collections, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C
import d_prims as P

root = C.root_from_argv()
PROBE = "--probe" in sys.argv


def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def walk(o, path, fn):
    if isinstance(o, dict):
        fn(o, path)
        for k, v in o.items():
            walk(v, path + "." + k, fn)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path + "[%d]" % i, fn)


def x14_commitments(tx):
    out = []
    spks = [o.get("script_pubkey_hex") for o in (tx.get("outputs") or {}).values() if isinstance(o, dict)]
    spks += [o.get("script_pubkey_hex") for o in (tx.get("opreturns") or []) if isinstance(o, dict)]
    if isinstance(tx.get("opreturn_hex"), str):
        spks.append(tx["opreturn_hex"])
    for s in spks:
        try:
            b = bytes.fromhex(s) if isinstance(s, str) else None
        except ValueError:
            b = None
        if not b:
            continue
        d = P.slnk_decode_outer(b)
        # SPEC-02 §5.2: body = version(0x01) || commitment(32B) || locator_type(1B) [|| locator]
        if d and d[0] == 0x14 and len(d[1]) >= 34 and d[1][0] == 0x01:
            out.append(d[1][1:33].hex())
    return out


def analyse(case, chain):
    txs = (chain or {}).get("txs") or {}
    is14 = {t: bool(x14_commitments(tx)) for t, tx in txs.items() if isinstance(tx, dict)}
    commit_tx = collections.defaultdict(set)
    for t, tx in txs.items():
        if isinstance(tx, dict):
            for cm in x14_commitments(tx):
                commit_tx[cm].add(t)
    cps = {}
    parent = {}

    def grab(o, path):
        pl = o.get("payload")
        if isinstance(pl, dict) and pl.get("type") == "seallink-log-checkpoint/1" and "signatures" in o:
            cps[hashlib.sha256(jcs(o)).hexdigest()] = pl
            if isinstance(pl.get("predecessor_log_id"), str):
                parent[pl.get("log_id")] = pl["predecessor_log_id"]
    walk(case["inputs"], "inputs", grab)
    proven = collections.defaultdict(set)   # root log_id -> {h_cp1}  (commitment-matched seq==1, no predecessor)
    for cm, pl in cps.items():
        if pl.get("seq") == 1 and "predecessor_log_id" not in pl:
            for t in commit_tx.get(cm, ()):
                h = txs[t].get("confirmed_height")
                if isinstance(h, int):
                    proven[pl.get("log_id")].add(h)

    decls = []

    def grab_decl(o, path):
        if "log_root_height" in o and not path.startswith("inputs.chain"):
            lid = o.get("log_id")
            if lid is None and ".log_heads." in path:
                lid = path.rsplit(".", 1)[-1]          # LogHeadSeed keyed by log_id
            decls.append((path, o, lid))
            if isinstance(o.get("predecessor_log_id"), str) and lid:
                parent.setdefault(lid, o["predecessor_log_id"])
    walk(case["inputs"], "inputs", grab_decl)
    # (b) genesis-spend derivation: the seq==1 checkpoint tx of a root log spends that log's genesis_seal_outpoint
    gso = {}   # log_id -> (txid, vout) of its own genesis seal
    def grab_gso(o, path):
        g = o.get("genesis_seal_outpoint")
        if isinstance(g, dict) and isinstance(o.get("log_id"), str):
            gso.setdefault(o["log_id"], (g.get("txid"), g.get("vout")))
        pl = o.get("payload")
        if isinstance(pl, dict) and pl.get("type") == "seallink-log-checkpoint/1" and isinstance(pl.get("genesis_seal_outpoint"), dict):
            gso.setdefault(pl.get("log_id"), (pl["genesis_seal_outpoint"].get("txid"), pl["genesis_seal_outpoint"].get("vout")))
    walk(case["inputs"], "inputs", grab_gso)
    gspend = collections.defaultdict(set)   # log_id -> {heights of 0x14 txs spending its genesis seal}
    for t, tx in txs.items():
        if isinstance(tx, dict) and is14.get(t) and isinstance(tx.get("confirmed_height"), int):
            ops = {(i.get("prev_txid"), i.get("prev_vout")) for i in (tx.get("inputs") or []) if isinstance(i, dict)}
            for lid, g in gso.items():
                if g in ops:
                    gspend[lid].add(tx["confirmed_height"])
    cp_by_tx = {}
    for cm, pl in cps.items():
        for t in commit_tx.get(cm, ()):
            cp_by_tx[t] = pl

    def root_of(lid):
        seen = set()
        while lid in parent and lid not in seen:
            seen.add(lid); lid = parent[lid]
        return lid

    def spine_root(txid):
        """Earliest 0x14 ancestor reachable through 0x14-funded inputs. Returns (height, status)."""
        cur, seen = txid, set()
        while cur in txs and cur not in seen:
            seen.add(cur)
            ins = [i for i in (txs[cur].get("inputs") or []) if isinstance(i, dict)]
            p14 = [i.get("prev_txid") for i in ins if is14.get(i.get("prev_txid"))]
            if p14:
                cur = p14[0]; continue
            if not is14.get(cur):
                return None, "start-not-0x14"
            pl = cp_by_tx.get(cur)
            if pl is not None:
                if pl.get("seq") == 1 and "predecessor_log_id" not in pl:
                    return txs[cur].get("confirmed_height"), "proven-root-seq1"
                return None, "truncated(seq=%s)" % pl.get("seq")
            if ins and all(i.get("prev_txid") in txs for i in ins):
                return txs[cur].get("confirmed_height"), "physical-root(uncommitted)"
            return None, "truncated"
        return None, "txid-not-in-chain"

    rows = []
    for path, o, lid in decls:
        v = o.get("log_root_height")
        is_root = not o.get("predecessor_log_id") and (o.get("root_log_id") in (None, lid))
        rid = o.get("root_log_id") or (lid if is_root else root_of(lid))
        src = ("TEA" if "trusted_epoch_anchor" in path else "log-head" if ("journal" in path or path.startswith("inputs.body")) else "other")
        pv = sorted(proven.get(rid, ()))
        gv = sorted(gspend.get(rid, ()))
        sp, sp_st = spine_root(o.get("checkpoint_txid")) if isinstance(o.get("checkpoint_txid"), str) else (None, "no-txid")
        conf = []
        if pv and v not in pv:
            conf.append("decl!=proven_h_cp1%s" % pv)
        if gv and v not in gv:
            conf.append("decl!=genesis_spend_height%s" % gv)
        if sp is not None and v != sp and sp_st == "proven-root-seq1":
            conf.append("decl!=spine_root_height(%d,%s)" % (sp, sp_st))
        if src == "log-head" and is_root and (o.get("max_seq") == 1 or o.get("seq") == 1) and isinstance(o.get("confirmed_height"), int) and o["confirmed_height"] != v:
            conf.append("root_seq1_head_confirmed_height(%d)!=lrh" % o["confirmed_height"])
        rows.append({"path": path, "src": src, "lrh": v, "log_id": (lid or "")[:8], "root": (rid or "")[:8], "proven": pv,
                     "spine": sp, "spine_st": sp_st, "conf": conf, "obj": o,
                     "gspend": gv,
                     "phys": (pv[0] if len(pv) == 1 else gv[0] if len(gv) == 1 else (o.get("confirmed_height") if any(x.startswith("root_seq1") for x in conf) else None))})
    by_root = collections.defaultdict(set)
    for r in rows:
        if r["root"]:
            by_root[r["root"]].add(r["lrh"])
    cross = {k: sorted(v) for k, v in by_root.items() if len(v) > 1}
    for r in rows:
        if r["root"] in cross:
            r["conf"].append("cross-decl%s" % cross[r["root"]])
    return rows, proven


def probe(b, case, rows):
    """Repair every conflicting declaration to its physical value (single field each) and run the reference."""
    out = []
    for i, r in enumerate(rows):
        if not r["conf"] or r["phys"] is None:
            continue
        c2 = copy.deepcopy(case)
        # locate same object by path
        tgt = c2
        for part in r["path"].replace("]", "").split("."):
            if "[" in part:
                k, idx = part.split("[")
                tgt = tgt[k][int(idx)] if k else tgt[int(idx)]
            else:
                tgt = tgt[part]
        tgt["log_root_height"] = r["phys"]
        try:
            out.append((r["path"], r["lrh"], r["phys"], b.execute_security_case(c2)))
        except Exception as e:  # noqa: BLE001
            out.append((r["path"], r["lrh"], r["phys"], ("EXC", type(e).__name__)))
    return out


def main():
    b = None
    if PROBE:
        sys.path.insert(0, os.path.join(root, "tools"))
        import build_security_suite as b  # noqa: E402  (execution oracle only)
    ncase = ndecl = 0
    srcs = collections.Counter()
    bad = []
    for sh, ln, c in C.iter_cases(root):
        if '"log_root_height"' not in json.dumps(c["inputs"]):
            continue
        ncase += 1
        rows, proven = analyse(c, c["inputs"].get("chain"))
        ndecl += len(rows)
        for r in rows:
            srcs[r["src"]] += 1
            srcs["phys-known" if (r["proven"] or r["gspend"]) else "phys-unknown"] += 1
        if any(r["conf"] for r in rows):
            bad.append((sh, ln, c, rows))
    print("cases carrying log_root_height: %d; declarations: %d; by source: %s" % (ncase, ndecl, dict(srcs)))
    npos = 0
    for sh, ln, c, rows in bad:
        v = c["expected_verdict"]; rf = c.get("expected_refusal")
        named = any(k in (c["id"] + " " + (c.get("note") or "")).lower() for k in ("lrh", "log_root_height", "log-root-height", "root height"))
        pos = v in C.POSITIVE or v == "UNCERTAIN"
        npos += pos
        print("\n%s %s:%d %s/%s named-lrh=%s  %s" % ("POSITIVE" if pos else "negative", sh, ln, v, rf, named, c["id"]))
        print("   note:", (c.get("note") or "")[:260])
        for r in rows:
            print("   %-60s %-8s lrh=%-7s log=%s root=%s proven=%s gspend=%s spine=%s[%s] %s" % (r["path"][:60], r["src"], r["lrh"], r["log_id"], r["root"], r["proven"], r["gspend"], r["spine"], r["spine_st"], r["conf"] or "ok"))
        if PROBE:
            for p, old, new, res in probe(b, c, rows):
                print("   PROBE %s: %s -> %s => %s" % (p[:60], old, new, res))
    print("\ninconsistent cases: %d (positive/UNCERTAIN: %d, negative: %d)" % (len(bad), npos, len(bad) - npos))
    return 0


if __name__ == "__main__":
    sys.exit(main())
