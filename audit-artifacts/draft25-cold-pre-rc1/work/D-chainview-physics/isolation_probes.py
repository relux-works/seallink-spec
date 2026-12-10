#!/usr/bin/env python3
"""Task 4 (slice D, draft.25): isolation of NEW draft.25 negative vectors (ids d25*, notes citing D25-FIX).

Method (oracle = reference executor tools/build_security_suite.execute_security_case, used ONLY to execute cases):
  For each new negative N, the nearest positive/UNCERTAIN case P of the same runner (minimum leaf-level JSON diff of
  inputs) is its "repaired twin". The diff is split into
     G1 = named-defect group: every differing leaf outside the ChainView tx/block maps (incl. names[] lineages),
     G2 = ChainView physics group: differing leaves under chain.txs / blocks / block_times / tip fields.
  Automatic transplant tests when G1 (signature leaves excluded) has <= 8 leaves:
     T1 repair:   N with G1 reverted to P               -> expect ADMIT (N fails only for its named G1 defect)
     T2 physics:  P with N's G2 leaves                    -> expect ADMIT (N's chain differences are neutral)
     T3 defect:   P with N's G1 leaves                    -> expect REFUSE <named code> (defect alone reproduces)
  A negative is NON-ISOLATING when T1 still refuses AND T2 refuses (an independent second defect in N's chain), or
  when T3 yields a different refusal than N's named code.  Manual single-field probes (MANUAL below) cover rebuilt
  fixtures (G1 > 8 leaves), with the repaired value derived from the note / sibling positive.
Usage: <py> -P -s <this> [CHECKOUT]"""
import copy, json, os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d25_common as C

root = C.root_from_argv()
sys.path.insert(0, os.path.join(root, "tools"))
import build_security_suite as B  # noqa: E402  (execution oracle only)

ABSENT = object()
SIGKEYS = {"sig", "sigs", "signatures", "guardian_approvals"}


def sdiff(a, b, path=()):
    """Minimal subtree diff: list of (path_tuple, value_in_a, value_in_b); a whole subtree is reported when one side
    is absent, types differ, or list lengths differ (names such as 'id/alice' are single path elements)."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += sdiff(a.get(k, ABSENT), b.get(k, ABSENT), path + (k,))
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += sdiff(x, y, path + (i,))
        return out
    if a is ABSENT and b is ABSENT:
        return []
    return [] if (a is not ABSENT and b is not ABSENT and type(a) == type(b) and a == b) else [(path, a, b)]


def is_g2(path):
    if len(path) >= 2 and path[0] == "chain" and path[1] not in ("names", "name_registrations"):
        return True
    return len(path) >= 4 and path[0] == "steps" and path[2] == "chain" and path[3] not in ("names", "name_registrations")


def is_sig(path):
    return any(isinstance(x, str) and x in SIGKEYS for x in path)


def leaves(v):
    if isinstance(v, dict):
        return sum(leaves(x) for x in v.values()) or 1
    if isinstance(v, list):
        return sum(leaves(x) for x in v) or 1
    return 1


def set_path(obj, path, val):
    cur = obj
    for k in path[:-1]:
        cur = cur[k]
    if val is ABSENT:
        if isinstance(cur, dict):
            cur.pop(path[-1], None)
        else:
            del cur[path[-1]]
    else:
        cur[path[-1]] = copy.deepcopy(val)


def apply(inputs, diffs, take):
    """take='a' -> write value_in_a, take='b' -> write value_in_b at every diff path."""
    x = copy.deepcopy(inputs)
    # deletions of list items must go from the end
    for path, va, vb in sorted(diffs, key=lambda d: [str(p) for p in d[0]], reverse=True):
        set_path(x, path, va if take == "a" else vb)
    return x


def run(case, inputs):
    c2 = dict(case)
    c2["inputs"] = inputs
    try:
        return B.execute_security_case(c2)
    except Exception as e:  # noqa: BLE001
        return ("EXC", type(e).__name__ + ":" + str(e)[:60])


# ---------------------------------------------------------------- manual single-field repairs (rebuilt fixtures)
def _ie(c, i):
    return c["inputs"]["journal"]["initial_entries"][i]["body"]


def _relink(name, idx):
    def f(c):
        ups = c["inputs"]["chain"]["names"][name]["updates"]
        ups[idx]["prev_input"]["txid"] = ups[idx - 1]["txid"]
        ups[idx]["prev_input"]["vout"] = ups[idx - 1]["vout"]
    return f


def _active_bh(name, idx):
    def f(c):
        ch = c["inputs"]["chain"]
        u = ch["names"][name]["updates"][idx]
        u["block_hash"] = [bh for bh, h in ch["blocks"].items() if h == u["confirmed_height"]][0]
    return f


def _untruncate(name):
    def f(c):
        lin = c["inputs"]["chain"]["names"][name]
        lin.pop("history_truncated", None)
        lin.pop("first_error_height", None)
    return f


def _set_u0_op(name):
    def f(c):
        c["inputs"]["chain"]["names"][name]["updates"][0]["op"] = "NAME_FIRSTUPDATE"
    return f


def _absent_false(c):
    for tx in c["inputs"]["chain"]["txs"].values():
        for o in (tx.get("outputs") or {}).values():
            if o.get("absent_from_utxo") is True:
                o["absent_from_utxo"] = False


def _multisig_witness(c):
    # 1-of-2 CHECKMULTISIG stack shape of the sibling positive d17-dec6d-termination-0x08-seal-spend-profile-w-admit
    tx = c["inputs"]["chain"]["txs"][c["inputs"]["spend_txid"]]
    w = tx["inputs"][0]["witness"]
    tx["inputs"][0]["witness"] = ["", "30440220" + "11" * 32 + "0220" + "22" * 32 + "01", w[-1]]


def _d03_move(c):
    """move the issuer 0x0b(notary) one block earlier (749998 -> 749997, block hash/MTP from the sibling admit row)."""
    import d_prims as P
    tw = C.get_cases(root, ["d25-d03-0x0b-prior-block-at-h-intro-minus1-admit"])["d25-d03-0x0b-prior-block-at-h-intro-minus1-admit"][2]
    ch = c["inputs"]["chain"]; dch = tw["inputs"]["chain"]
    bh = [k for k, h in dch["blocks"].items() if h == 749997][0]
    bt = next((t.get("block_time") for t in dch["txs"].values() if t.get("confirmed_height") == 749997 and "block_time" in t), None)
    ch["blocks"][bh] = 749997
    for lin in ch["names"].values():
        for u in lin["updates"]:
            t = ch["txs"].get(u["txid"], {})
            if any(o.get("script_pubkey_hex", "").startswith("6a05534c4e4b0b") for o in t.get("outputs", {}).values()):
                for obj in (u, t):
                    obj["confirmed_height"] = 749997; obj["block_hash"] = bh
                    if bt is not None and "block_time" in obj:
                        obj["block_time"] = bt
    c["inputs"].pop("expect_zero_closures", None)


def _meta(**kv):
    def f(c):
        m = c["inputs"].setdefault("actual_message_meta", {})
        if m is None:
            c["inputs"]["actual_message_meta"] = m = {}
        m.update(kv)
    return f


MANUAL = {
    # shard-03 mail/read constraint vectors (D25-FIX-08 M02/A-06a): repair the unsigned executor-observed message metadata
    "d25-fix08-m02-mail-read-unconditional-max-bytes-refuse": ("actual_message_meta.size_bytes 4096 -> 1000", _meta(size_bytes="1000"), "ADMIT"),
    "d25-fix08-m02-mail-read-unconditional-sender-domain-refuse": ("actual_message_meta.sender_domain -> trusted.example", _meta(sender_domain="trusted.example"), "ADMIT"),
    "d25-fix08-a06a-mail-read-where-empty-folder-mismatch-refuse": ("actual_message_meta.folder Private -> Invoices", _meta(folder="Invoices"), "ADMIT"),
    "d25m-e-mail-read-missing-size-bytes-meta-refuse": ("add actual_message_meta.size_bytes=1000", _meta(size_bytes="1000"), "ADMIT"),
    "d25m-e-mail-read-missing-actual-meta-refuse": ("add actual_message_meta {folder, size_bytes}", _meta(folder="Invoices", size_bytes="1000"), "ADMIT"),
    "d25m-e-mail-read-missing-sender-domain-meta-refuse": ("add actual_message_meta.sender_domain", _meta(sender_domain="trusted.example"), "ADMIT"),
    "d25-d03-0x0b-same-block-at-h-intro-refuse": ("0x0b moved one block before h_intro (749998->749997)", _d03_move, "ADMIT"),
    # issuer-history (_scan_confirmed_0x0b_breaks) family
    "d25m-c-0bscan-broken-prev-input-refuse": ("relink id/d25m-0bscan updates[1].prev_input", _relink("id/d25m-0bscan", 1), "ADMIT"),
    "d25m-c-0bscan-orphan-block-hash-refuse": ("id/d25m-0bscan updates[1].block_hash -> active block", _active_bh("id/d25m-0bscan", 1), "ADMIT"),
    "d25m-c-0bscan-truncated-issuer-history-refuse": ("drop history_truncated/first_error_height", _untruncate("id/d25m-0bscan"), "ADMIT"),
    "d25m-g-0bscan-post-hcp-broken-prev-refuse": ("relink id/d25mg-0bs updates[2].prev_input", _relink("id/d25mg-0bs", 2), "ADMIT"),
    "d25m-g-0bscan-post-hcp-orphan-bh-refuse": ("id/d25mg-0bs updates[2].block_hash -> active block", _active_bh("id/d25mg-0bs", 2), "ADMIT"),
    "d25m-g-0bscan-post-hcp-truncated-refuse": ("drop history_truncated/first_error_height", _untruncate("id/d25mg-0bs"), "ADMIT"),
    "d25m-j-0bscan-fraud-broken-prev-refuse": ("relink id/d25mj-0bf-op updates[1].prev_input", _relink("id/d25mj-0bf-op", 1), "ADMIT"),
    "d25m-j-0bscan-fraud-orphan-bh-refuse": ("id/d25mj-0bf-op updates[1].block_hash -> active block", _active_bh("id/d25mj-0bf-op", 1), "ADMIT"),
    "d25m-j-0bscan-fraud-truncated-refuse": ("drop history_truncated/first_error_height", _untruncate("id/d25mj-0bf-op"), "ADMIT"),
    "d25m-j-0bscan-fraud-bad-u0-op-refuse": ("updates[0].op -> NAME_FIRSTUPDATE (matches 0x52 script)", _set_u0_op("id/d25mj-0bf-op"), "ADMIT"),
    # D-05 regression vector & W-named termination vectors
    "d25-d05-absent-from-utxo-simple-grant-seal-refuse": ("absent_from_utxo true -> false", _absent_false, "ADMIT"),
    "d25m-j-witw-either-of-2-short-stack-refuse": ("0x08 witness -> valid 1-of-2 multisig stack", _multisig_witness, "ADMIT"),
    "d25m-j-witw-either-of-2-bad-sel-refuse": ("0x08 witness -> valid 1-of-2 multisig stack", _multisig_witness, "ADMIT"),
    # lrh family (repaired value = physical h_cp1 / consistent sibling declaration, see inventory_log_root_height.log)
    "d25-fix05-c02-tea-log-root-height-mismatch-refuse": ("TEA.log_root_height 749001->749000 (= persisted head)", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-f-pred-warm-lrh-mismatch-refuse": ("initial_entries[1].log_root_height 749111->749000", lambda c: _ie(c, 1).__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-f-pred-cold-tea-lrh-mismatch-refuse": ("TEA.log_root_height 749001->749000 (= proven L0 seq-1 height)", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-h-lc-root-seq4-tea-wrong-lrh-refuse": ("TEA.log_root_height 749901->749900", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749900), "ADMIT"),
    "d25m-h-lc-root-seq1-tea-wrong-lrh-refuse": ("TEA.log_root_height 749901->749900", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749900), "ADMIT"),
    "d25m-h-pred-warm-l1-vs-tea-lrh-refuse": ("initial_entries[0].log_root_height 749111->749000", lambda c: _ie(c, 0).__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-h-pred-warm-l0-bad-root-lrh-1hop-refuse": ("initial_entries[0].log_root_height 749111->749000", lambda c: _ie(c, 0).__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-h-pred-warm-l0-bad-root-lrh-2hop-refuse": ("initial_entries[0].log_root_height 749111->749000", lambda c: _ie(c, 0).__setitem__("log_root_height", 749000), "ADMIT"),
    "d25m-h-fraud-tea-wrong-lrh-cp1-refuse": ("TEA.log_root_height 749201->749200", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749200), "ADMIT"),
    "d25m-h-fraud-tea-wrong-lrh-cp2-utxo-refuse": ("TEA.log_root_height 749201->749200", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749200), "ADMIT"),
    "d25m-h-fraud-exhead-wrong-lrh-refuse": ("initial_entries[0].log_root_height 749201->749200", lambda c: _ie(c, 0).__setitem__("log_root_height", 749200), "ADMIT"),
    "d25m-j-pred-2hop-warm-tea-lrh-refuse": ("TEA.log_root_height 749111->749000", lambda c: c["inputs"]["trusted_epoch_anchor"].__setitem__("log_root_height", 749000), "ADMIT"),
}


def main():
    news, pos = [], collections.defaultdict(list)
    for sh, ln, c in C.iter_cases(root):
        v = c["expected_verdict"]
        if v in C.POSITIVE or v == "UNCERTAIN":
            pos[c["runner"]].append((sh, ln, c))
        elif v == "REFUSE" and (c["id"].startswith("d25") or "D25-FIX" in (c.get("note") or "")):
            news.append((sh, ln, c))
    print("new draft.25 negatives: %d" % len(news))
    stats = collections.Counter()
    nonisol = []
    for sh, ln, c in news:
        tag = "%s:%d %s [%s] %s" % (sh, ln, c["id"], c["runner"], c.get("expected_refusal"))
        if c["id"] in MANUAL:
            desc, mut, want = MANUAL[c["id"]]
            c2 = copy.deepcopy(c)
            mut(c2)
            got = run(c, c2["inputs"])
            ok = got[0] == want
            stats["manual-" + ("isolating" if ok else "NON-ISOLATING")] += 1
            print("MANUAL %s | repair: %s -> %s %s" % (tag, desc, got, "OK" if ok else "<-- NON-ISOLATING"))
            if not ok:
                nonisol.append((tag, "manual repair " + desc + " -> " + str(got)))
            continue
        best = None
        for psh, pln, pc in pos[c["runner"]]:
            d = sdiff(c["inputs"], pc["inputs"])
            n = sum(leaves(va if va is not ABSENT else vb) for _, va, vb in d)
            if best is None or n < best[0]:
                best = (n, psh, pln, pc, d)
        if best is None:
            stats["no-positive-twin"] += 1
            continue
        n, psh, pln, pc, diff = best
        g1 = [d for d in diff if not is_g2(d[0])]
        g1ns = [d for d in g1 if not is_sig(d[0])]
        g2 = [d for d in diff if is_g2(d[0])]
        n1 = sum(leaves(va if va is not ABSENT else vb) for _, va, vb in g1ns)
        n2 = sum(leaves(va if va is not ABSENT else vb) for _, va, vb in g2)
        named = c.get("expected_refusal")
        if not g1:
            t3 = run(c, apply(pc["inputs"], g2, "a"))
            stats["chain-only-diff"] += 1
            print("CHAIN  %s | twin=%s:%d %s |G2|=%d T3(twin+N.chain)=%s" % (tag, psh, pln, pc["id"], n2, t3))
            continue
        if n1 > 8:
            stats["rebuilt(skipped)"] += 1
            continue
        t1 = run(c, apply(c["inputs"], g1, "b"))          # N with named-defect group repaired
        t2 = run(c, apply(pc["inputs"], g2, "a")) if g2 else ("ADMIT", None)   # twin + N's chain deltas
        t3 = run(c, apply(pc["inputs"], g1, "a"))         # twin + N's named-defect group only
        pos_ok = lambda r: r[0] in C.POSITIVE or r[0] == "UNCERTAIN"  # noqa: E731
        if pos_ok(t1) and t3 == ("REFUSE", named):
            verdict = "isolating"
        elif not pos_ok(t1) and not pos_ok(t2) and t3 == ("REFUSE", named) and n2 <= 10:
            verdict = "NON-ISOLATING(second defect in chain: T2=%s)" % (t2[1],)
        elif not pos_ok(t1) and not pos_ok(t2) and t3 == ("REFUSE", named):
            verdict = "coupled(twin chain rebuilt, |G2|=%d; needs manual)" % n2
        elif pos_ok(t1) and t3[0] == "REFUSE" and t3 != ("REFUSE", named) and n2 <= 10:
            verdict = "NON-ISOLATING(defect alone -> %s; named code needs chain delta)" % (t3[1],)
        elif not pos_ok(t1) and pos_ok(t2) and pos_ok(t3):
            verdict = "chain-coupled(defect needs N's chain delta)"
        else:
            verdict = "inconclusive"
        stats["auto-" + verdict.split("(")[0]] += 1
        print("AUTO   %s | twin=%s:%d %s |G1|=%d |G2|=%d T1=%s T2=%s T3=%s => %s" % (tag, psh, pln, pc["id"], n1, n2, t1, t2, t3, verdict))
        if verdict.startswith("NON"):
            nonisol.append((tag, verdict))
    print("\nsummary:", dict(stats))
    print("non-isolating: %d" % len(nonisol))
    for t, v in nonisol:
        print("  NONISOL", t, "|", v)
    tested = sum(v for k, v in stats.items() if k.startswith(("auto-", "manual-")))
    print("negatives probed through the reference: %d" % tested)
    return 0


if __name__ == "__main__":
    sys.exit(main())
