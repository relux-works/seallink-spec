#!/usr/bin/env python3
"""PoC (conformance tooling): the reference conformance harness still runs every vector with a name-history cap of
4096, while the spec and the runner contract declare 16384 as a *consensus* parameter — and no published vector
exercises the 4096..16385 range, so the consensus boundary is unpinned.

Citations
  spec/SPEC-02-ledger-and-names.md:38   `max_name_history_entries` "normative consensus parameter = 16384 ... NOT an
                                         operator-divergent constructor knob"
  spec/SPEC-02-ledger-and-names.md:48   main: "consensus max_name_history_entries = 16384"
  vectors/RUNNERS.md:40                 default "Max name-history walk entries | profile.max_name_history_entries | 16384"
  tools/seallink_verifier.py:1529,1764  profile / verifier default 16384
  tools/build_security_suite.py:76      harness: `max_history_steps=inp.get("max_history_steps", 4096)`
  CHANGELOG.md:12                       D19-DEC-3 "lifted consensus LedgerBindingProfile.max_name_history_entries to 16384"

Method: take the published ADMIT case `d7-b01-control-owner-mailbox-admit`, lengthen the issuer's owner-authored
`SIGHASH_ALL` update chain (all else unchanged), and execute it (a) through the reference harness with its default
and (b) with the consensus value passed explicitly. Then scan both runner-dispatched suites for any case whose
lineage is longer than 4096 entries or that overrides the cap.
Exit 0 + CONFIRMED when the harness default refuses a 4097-entry lineage that the consensus value admits AND no
published vector pins the 16384/16385 boundary.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


CASE_ID = "d7-b01-control-owner-mailbox-admit"


def with_n_updates(base: dict, n_total: int, sl) -> dict:
    c = copy.deepcopy(base)
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    fu, last = lin["updates"]
    pol = fu["owner_policy"]
    first_h = last["confirmed_height"] - n_total - 10
    ch["blocks"][fu["block_hash"]] = first_h
    fu["confirmed_height"] = first_h
    mids, prev = [], fu
    for i in range(n_total - 2):
        h = first_h + 1 + i
        txid = sl.sha256(f"cap-u{i}".encode()).hex()
        bh = sl.sha256(f"cap-b{i}".encode()).hex()
        ch["blocks"][bh] = h
        u = {"block_hash": bh, "block_time": fu["block_time"], "confirmed_height": h, "op": "NAME_UPDATE",
             "output_script_hex": last["output_script_hex"], "owner_policy": pol,
             "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": pol},
             "txid": txid, "vout": 0}
        mids.append(u)
        prev = u
    last["prev_input"] = {"sighash_bytes": [1], "txid": prev["txid"], "vout": 0, "witness_policy": pol}
    lin["updates"] = [fu] + mids + [last]
    assert len(lin["updates"]) == n_total
    return c


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    args = ap.parse_args()
    repo = args.repo
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.join(repo, "tools"))
    import build_security_suite as bss  # noqa: E402
    import seallink_ref as sl  # noqa: E402
    import seallink_verifier as sv  # noqa: E402

    src = open(os.path.join(repo, "tools", "build_security_suite.py"), encoding="utf-8").read().splitlines()
    hl = next((i + 1, ln.strip()) for i, ln in enumerate(src) if "max_history_steps=inp.get(" in ln)
    rl = next((i + 1, ln.strip()[:120]) for i, ln in enumerate(open(os.path.join(repo, "vectors", "RUNNERS.md"), encoding="utf-8").read().splitlines())
              if "Max name-history walk entries" in ln)
    harness_default = int(re.search(r'"max_history_steps",\s*(\d+)', hl[1]).group(1))
    prof = sv._DefaultBindingProfiles() if hasattr(sv, "_DefaultBindingProfiles") else None
    print(f"tools/build_security_suite.py:{hl[0]}: {hl[1]}")
    print(f"vectors/RUNNERS.md:{rl[0]}: {rl[1]}")
    print(f"Tier1Verifier() default max_history_steps = {sv.Tier1Verifier().max_history_steps}")

    sec = json.load(open(os.path.join(repo, "vectors", "security-conformance.json"), encoding="utf-8"))
    mat = json.load(open(os.path.join(repo, "vectors", "refusal-coverage-matrix.json"), encoding="utf-8"))
    base = next(x for x in sec["cases"] if x["id"] == CASE_ID)
    res = {}
    for n in (4096, 4097):
        res[("harness-default", n)] = bss.execute_security_case(with_n_updates(base, n, sl))
        c2 = with_n_updates(base, n, sl)
        c2["inputs"]["max_history_steps"] = 16384
        res[("consensus-16384", n)] = bss.execute_security_case(c2)
    for n in (16384, 16385):
        c3 = with_n_updates(base, n, sl)
        c3["inputs"]["max_history_steps"] = 16384
        res[("consensus-16384", n)] = bss.execute_security_case(c3)
    for (mode, n), r in sorted(res.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        print(f"  lineage of {n:5d} owner-authored updates, {mode:16s} -> {r}")

    longest, overrides = 0, []
    for cases in (sec["cases"], mat["cases"]):
        for c in cases:
            inp = c.get("inputs", {})
            if "max_history_steps" in inp:
                overrides.append((c.get("id", c.get("code")), inp["max_history_steps"]))
            chains = [inp.get("chain")] + [st.get("chain") for lk in ("steps", "pre_restart_steps", "post_restart_steps")
                                           for st in (inp.get(lk) or []) if isinstance(st, dict)]
            for ch in chains:
                if not isinstance(ch, dict):
                    continue
                for coll in ("names", "name_registrations"):
                    for nr in (ch.get(coll) or {}).values():
                        for r in (nr if isinstance(nr, list) else [nr]):
                            if isinstance(r, dict):
                                longest = max(longest, len(r.get("updates") or []))
    print(f"published runner-dispatched cases: longest name lineage = {longest} updates; explicit max_history_steps overrides = {overrides}")
    ok = (harness_default == 4096
          and res[("harness-default", 4097)] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
          and res[("consensus-16384", 4097)][0].startswith("ADMIT")
          and res[("consensus-16384", 16384)][0].startswith("ADMIT")
          and res[("consensus-16384", 16385)] == ("REFUSE", "NAME_HISTORY_UNAVAILABLE")
          and longest <= 4096 and all(v < 4096 for _, v in overrides))
    print()
    if ok:
        print("CONFIRMED: the conformance harness evaluates every vector with a 4096-entry name-history cap (RUNNERS.md and SPEC-02 say consensus 16384); "
              "a 4097-entry lineage is NAME_HISTORY_UNAVAILABLE under the harness but ADMIT under the consensus value, and no published vector pins the 16384/16385 boundary")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
