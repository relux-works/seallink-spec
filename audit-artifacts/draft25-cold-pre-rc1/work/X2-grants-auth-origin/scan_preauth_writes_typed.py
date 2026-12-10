"""Scan: for every security case, (1) run normally and record which signed object types T the reference verifies
(sl.verify_signature_set obj_type); (2) for each such T, re-run with ONLY T's signatures forced invalid and record every
FencedJournal append made by verifier entrypoints (journal seeding excluded) and the order relative to the first forced
T failure. Any append in a run where T's signature never verified means the entrypoint wrote durable state although T
(part of the presented credential chain) was not authenticated (SPEC-06:200 universal zero-pre-auth invariant).
Output: scan_preauth_writes_typed.json; stdout summary by (T, runner, kind, site, before/after first T failure).
Usage: python scan_preauth_writes_typed.py [checkout]
"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X


def main():
    bss, sv, sl, rm = X.mods()
    orig_vss = sl.verify_signature_set
    allc = X.cases()
    SKIP = ("journal_cas_fence", "journal_entry_wire", "multi_step_journal_raw", "name_resolve")
    state = {"T": None, "seen": set(), "events": []}

    def vss(digest, sigset, expected_policy=None, obj_type=None, **kw):
        state["seen"].add(obj_type)
        if state["T"] is not None and obj_type == state["T"]:
            state["events"].append(("FAIL", obj_type))
            return False, "WIRE_SIGNATURE"
        return orig_vss(digest, sigset, expected_policy, obj_type, **kw)

    orig_app = sv.FencedJournal.append

    def app(jself, kind, body, **kw):
        import traceback
        st = traceback.extract_stack(limit=14)
        fr = [f"{s.name}:{s.lineno}" for s in st if s.filename.endswith("seallink_verifier.py") and s.name not in ("app", "append", "_append_journal_checked", "_record_closure_checked", "record_closure")]
        if not any(("from_dict" in f or "replay_persisted" in f) for f in fr):
            state["events"].append(("APPEND", kind, fr[-1] if fr else "?", tuple(fr[-5:])))
        return orig_app(jself, kind, body, **kw)

    res = {}
    t0 = time.time()
    n_runs = 0
    with X.patched(sl, "verify_signature_set", vss), X.patched(sv.FencedJournal, "append", app):
        for cid, c in allc.items():
            if c["runner"] in SKIP:
                continue
            state.update(T=None, seen=set(), events=[])
            X.run(c)
            types = sorted(t for t in state["seen"] if t is not None)
            for T in types:
                state.update(T=T, seen=set(), events=[])
                v = X.run(c)
                n_runs += 1
                ev = state["events"]
                if not any(e[0] == "FAIL" for e in ev):
                    continue
                # T never verified successfully in this run (every T check forced to fail); record appends
                first_fail = next(i for i, e in enumerate(ev) if e[0] == "FAIL")
                apps = [(e[1], e[2], list(e[3]), "before" if i < first_fail else "after") for i, e in enumerate(ev) if e[0] == "APPEND"]
                if apps:
                    res.setdefault(T, {})[cid] = {"runner": c["runner"], "verdict": list(v), "expected": [c.get("expected_verdict"), c.get("expected_refusal")], "appends": apps}
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "scan_preauth_writes_typed.json"), "w") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    print(f"{n_runs} forced-failure runs over {len(allc)} cases in {time.time()-t0:.0f}s")
    for T, d in sorted(res.items()):
        by = {}
        for cid, r in d.items():
            for k, s, st, pos in r["appends"]:
                by.setdefault((r["runner"], k, s, pos), []).append((cid, r["verdict"]))
        for (rn, k, s, pos), ids in sorted(by.items()):
            print(f"[{T}] {rn:28s} {k:15s} {s:44s} {pos:6s} n={len(ids)} e.g. {ids[0][0]} -> {ids[0][1]}")


X.main_guard(main)
