"""Scan: run every security case with ALL signature verification forced to fail (sl.verify_signature_set /
sl.verify_envelope_signatures -> (False, WIRE_SIGNATURE)) and record every FencedJournal append made by the
entrypoint (journal seeding via from_dict/replay excluded). With no signature valid, nothing is cryptographically
authenticated, so SPEC-06:200 ("defer ALL request-triggered durable FencedJournal / CAS writes ... strictly until AFTER
cryptographic authentication") allows zero such appends (except writes justified only by a confirmed on-chain proof).
Output: scan_preauth_writes_sigfail.json  {case_id: {runner, verdict, appends:[[kind, site, stack]]}} for cases with appends.
Usage: python scan_preauth_writes_sigfail.py [checkout] [id-substring-filter]
"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X


def main():
    bss, sv, sl, rm = X.mods()
    flt = sys.argv[2] if len(sys.argv) > 2 else ""
    allc = X.cases()
    fail = lambda *a, **k: (False, "WIRE_SIGNATURE")
    out = {}
    t0 = time.time()
    n = 0
    with X.patched(sl, "verify_signature_set", fail), X.patched(sl, "verify_envelope_signatures", fail):
        for cid, c in allc.items():
            if flt and flt not in cid:
                continue
            n += 1
            with X.AppendTap() as tap:
                v = X.run(c)
            calls = [(k, s, st) for (k, s, st) in tap.calls if not any(("from_dict" in f or "replay_persisted" in f) for f in st)]
            if calls:
                out[cid] = {"runner": c["runner"], "verdict": list(v), "expected": [c.get("expected_verdict"), c.get("expected_refusal")], "appends": calls}
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "scan_preauth_writes_sigfail.json"), "w") as fh:
        json.dump(out, fh, indent=1, sort_keys=True)
    by = {}
    for cid, r in out.items():
        for k, s, st in r["appends"]:
            by.setdefault((r["runner"], k, s), []).append(cid)
    for (rn, k, s), ids in sorted(by.items()):
        print(f"{rn:34s} {k:16s} {s:40s} n={len(ids)} e.g. {ids[0]}")
    print(f"scanned {n} cases in {time.time()-t0:.0f}s; cases with appends under all-signatures-invalid: {len(out)}")


X.main_guard(main)
