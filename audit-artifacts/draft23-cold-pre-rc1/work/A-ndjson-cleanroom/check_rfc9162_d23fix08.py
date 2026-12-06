#!/usr/bin/env python3
"""D23-FIX-08 regression (prior H-1 / slice-A A-01): implement SPEC-05:195 rules (i)-(v) LITERALLY and run them on
EVERY RFC 9162 consistency proof in every vector file; compare with the expected outcomes and with RFC 9162 itself.

Proof inventory (scanned, not hand-listed):
  * wire-jcs-and-hashes.json rfc9162_consistency_proofs[] (standalone, expected_valid);
  * wire-jcs-and-hashes.json artifact_and_log_primitives.rfc9162_checkpoints_tree.consistency_3_in_5 (mth_3 -> mth_5, valid);
  * every value of a key ending in 'consistency_proof' anywhere in any case of any vector file
    (head_/reorg_prev_/release_head_/release_reorg_prev_), with first_root = persisted prev_head.checkpoints_root of the
    same log_id (journal.log_heads or journal.initial_entries[kind=log-head]) and second_root = the site's head
    checkpoint (head_checkpoint / release_head_checkpoint / checkpoint).
Expected outcome for embedded proofs: every proof in an ADMIT case must verify (the verifier MUST check it); for
REFUSE cases the case outcome is only reported (the literal rule must agree with RFC 9162 so it cannot change it).
Also: 0 < m < n <= 64 honest generated proofs and 3 mutations each (flip, append, drop) -- literal vs RFC 9162.

Exit 0 = CONFIRMED (literal SPEC text diverges from an expected outcome), 1 = NOT-CONFIRMED (literal text reproduces
everything; D23-FIX-08 holds), 2 = error.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rfc9162_lib as R  # noqa: E402

SPEC = "spec/SPEC-05-contracts-and-credentials.md"
NEEDLE = ("if `m` is a power of two, prepend `first_root` to `proof` — equivalently, initialize `fr = sr = first_root` "
          "and fold `proof[0..]` when `m` is a power of two, else require `len(proof) >= 1`, initialize `fr = sr = proof[0]`, "
          "and fold `proof[1..]`")


def B(h):
    return bytes.fromhex(h)


def prev_heads(journal):
    out = {}
    if not isinstance(journal, dict):
        return out
    for lid, h in (journal.get("log_heads") or {}).items():
        out[lid] = h
    for e in journal.get("initial_entries") or []:
        if isinstance(e, dict) and e.get("kind") == "log-head" and isinstance(e.get("body"), dict):
            b = e["body"]
            if b.get("log_id"):
                out[b["log_id"]] = b
    return out


def site_head(site, key):
    if key.startswith("release_"):
        hc = site.get("release_head_checkpoint") or site.get("release_checkpoint")
    else:
        hc = site.get("head_checkpoint") or site.get("checkpoint")
    return hc.get("payload") if isinstance(hc, dict) else None


def embedded(doc, fname):
    res = []

    def walk(o, path, case, heads):
        if isinstance(o, dict):
            for k, v in o.items():
                if k.endswith("consistency_proof") and isinstance(v, dict):
                    res.append((fname, case, path + "." + k, k, v, o, heads))
                walk(v, path + "." + k, case, heads)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + "[%d]" % i, case, heads)
    for c in doc.get("cases", []):
        inp = c.get("inputs", {})
        walk(inp, "inputs", c, prev_heads(inp.get("journal")))
    return res


def main():
    lines = open(SPEC, encoding="utf-8").read().splitlines()
    hit = [i + 1 for i, l in enumerate(lines) if NEEDLE in l]
    if not hit:
        print("RESULT: CONFIRMED draft.23 rule (v) wording not found in %s (text changed?)" % SPEC)
        return 0
    print("anchor %s:%d rule (v): %r" % (SPEC, hit[0], NEEDLE[:120] + "..."))
    bad = []
    # 1. standalone vectors
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    rows = []
    for it in w["rfc9162_consistency_proofs"]:
        a = (it["first"], it["second"], B(it["first_root"]), B(it["second_root"]), [B(h) for h in it["hashes"]])
        lit = R.verify_consistency_spec05_literal(*a)
        lit_fn_only = R.verify_consistency_spec05_literal(*a, shift_sn=False)
        rfc = R.verify_consistency_rfc(*a)
        d22 = R.verify_consistency_d22_text(*a)
        rows.append((it["id"], it["first"], it["second"], it["expected_valid"], lit, rfc, lit_fn_only, d22))
        if lit != it["expected_valid"]:
            bad.append("standalone %s expected %s literal %s" % (it["id"], it["expected_valid"], lit))
    t = w["artifact_and_log_primitives"]["rfc9162_checkpoints_tree"]
    cp = t["consistency_3_in_5"]
    a = (cp["first"], cp["second"], B(t["mth_3"]), B(t["mth_5"]), [B(h) for h in cp["hashes"]])
    lit = R.verify_consistency_spec05_literal(*a)
    rows.append(("artifact_and_log_primitives.rfc9162_checkpoints_tree.consistency_3_in_5", cp["first"], cp["second"], True,
                 lit, R.verify_consistency_rfc(*a), R.verify_consistency_spec05_literal(*a, shift_sn=False),
                 R.verify_consistency_d22_text(*a)))
    if not lit:
        bad.append("tree consistency_3_in_5 literal invalid")
    print("\n%-62s %3s %3s %-5s %-5s %-5s %-8s %-6s" % ("standalone vector", "m", "n", "exp", "LIT", "RFC", "LIT-fn1", "d22txt"))
    for r in rows:
        print("%-62s %3d %3d %-5s %-5s %-5s %-8s %-6s" % r)
    n_std = len(rows)
    lit_ok = sum(1 for r in rows if r[4] == r[3])
    d22_ok = sum(1 for r in rows if r[7] == r[3])
    fn1_ok = sum(1 for r in rows if r[6] == r[3])
    # 2. embedded proofs in every vector file
    emb = []
    for fn in sorted(os.listdir("vectors")):
        if not fn.endswith(".json"):
            continue
        doc = json.load(open(os.path.join("vectors", fn), encoding="utf-8"))
        emb.extend(embedded(doc, fn))
        del doc
    print("\nembedded proofs found: %d" % len(emb))
    print("%-62s %-12s %-4s %-5s %-7s %-5s %-5s %-6s %s" % ("case", "runner", "exp", "m,n", "bind", "LIT", "RFC", "d22txt", "site"))
    emb_rows = []
    for fname, case, path, key, pf, site, heads in emb:
        head = site_head(site, key)
        if head is None:
            bad.append("%s %s: no head checkpoint at site" % (case["id"], path))
            continue
        ph = heads.get(head.get("log_id"))
        if ph is None:
            bad.append("%s %s: no persisted prev_head for log_id" % (case["id"], path))
            continue
        m, n = pf["first"], pf["second"]
        bind = (m == ph["max_seq"] - 1 and n == head["seq"] - 1)
        a = (m, n, B(ph["checkpoints_root"]), B(head["checkpoints_root"]), [B(h) for h in pf["hashes"]])
        lit = R.verify_consistency_spec05_literal(*a)
        rfc = R.verify_consistency_rfc(*a)
        d22 = R.verify_consistency_d22_text(*a)
        exp = case.get("expected_verdict", "REFUSE")
        emb_rows.append((case["id"], case.get("runner"), exp, m, n, bind, lit, rfc, d22, path))
        print("%-62s %-12s %-4s %-5s %-7s %-5s %-5s %-6s %s" % (case["id"][:62], case.get("runner"), exp[:4], "%d,%d" % (m, n),
                                                              bind, lit, rfc, d22, path.replace("inputs.", "")))
        if lit != rfc:
            bad.append("embedded %s %s: literal %s != RFC %s" % (case["id"], path, lit, rfc))
        if exp.startswith("ADMIT") and not (lit and bind):
            bad.append("embedded %s %s: ADMIT case but literal=%s bind=%s" % (case["id"], path, lit, bind))
    adm = [r for r in emb_rows if r[2].startswith("ADMIT")]
    # 3. exhaustive honest + mutated proofs
    leaves = [R.leaf(i, R.sha256(b"a23-cs-%d" % i)) for i in range(64)]
    tot = agree = honest_ok = 0
    for n in range(2, 65):
        sroot = R.mth(leaves[:n])
        for m in range(1, n):
            froot = R.mth(leaves[:m])
            pf = R.consistency_proof(m, leaves[:n])
            variants = [(pf, True)]
            if pf:
                flip = list(pf)
                flip[0] = bytes([flip[0][0] ^ 1]) + flip[0][1:]
                variants += [(flip, False), (pf + [pf[-1]], False), (pf[:-1], False)]
            for pv, honest in variants:
                lit = R.verify_consistency_spec05_literal(m, n, froot, sroot, pv)
                rfc = R.verify_consistency_rfc(m, n, froot, sroot, pv)
                tot += 1
                agree += (lit == rfc)
                if honest:
                    honest_ok += lit
                if lit != rfc and len(bad) < 40:
                    bad.append("generated m=%d n=%d honest=%s literal %s RFC %s" % (m, n, honest, lit, rfc))
    print("\nsummary:")
    print("  standalone + tree golden: literal SPEC-05:%d reproduces %d/%d (draft.22 text: %d/%d; fn-only-shift reading: %d/%d)"
          % (hit[0], lit_ok, n_std, d22_ok, n_std, fn1_ok, n_std))
    print("  embedded proofs: %d total (%d in ADMIT cases); literal == RFC on %d/%d; ADMIT proofs verified+bound by literal: %d/%d; "
          "draft.22 text would reject %d ADMIT proofs"
          % (len(emb_rows), len(adm), sum(1 for r in emb_rows if r[6] == r[7]), len(emb_rows),
             sum(1 for r in adm if r[6] and r[5]), len(adm), sum(1 for r in adm if not r[8])))
    print("  generated: %d proofs (2016 honest, 0<m<n<=64, + flip/append/drop mutants): literal == RFC on %d/%d; honest accepted %d/2016"
          % (tot, agree, tot, honest_ok))
    if bad:
        for b in bad[:40]:
            print("  DIVERGENCE: " + b)
        print("RESULT: CONFIRMED literal SPEC-05:%d rules (i)-(v) diverge from vectors/RFC 9162 (%d divergences)" % (hit[0], len(bad)))
        return 0
    print("RESULT: NOT-CONFIRMED literal SPEC-05:%d rules (i)-(v) reproduce all %d standalone/tree goldens, agree with RFC 9162 on all "
          "%d embedded vector proofs and %d generated proofs (prior H-1 fixed by D23-FIX-08)" % (hit[0], n_std, len(emb_rows), tot))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:  # noqa
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        sys.exit(2)
