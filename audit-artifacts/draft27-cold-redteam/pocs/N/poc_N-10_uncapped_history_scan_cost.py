#!/usr/bin/env python3
"""N-10 (Class I, LOW) — post-16,384 0x0b/custody scans are uncapped: linear per-verification CPU cost.

Spec: SPEC-02:156 / :334 require scanning 0x0b + custody breaks "across ALL confirmed updates (including
updates[16384:], NEVER truncating ...)" for historical evaluations; live evaluations stay capped (>16,384
-> NAME_HISTORY_UNAVAILABLE).  Reference: tools/seallink_verifier.py:4275-4309 and :4411-4495 (historical
resolve_name walks every update), :4866-4923 (_scan_confirmed_0x0b_breaks), :4259-4261 (live cap).
Measures the reference's cost for a registration with N confirmed self-updates (only the current owner /
successor / cold-key thief -- or simply an issuer attacking verifiers of its OWN eternal credentials -- can
create them, each costing a fee and block space).  Positive: a historical (eternal-credential) evaluation of a
20,000-update registration costs the reference seconds of CPU per verification, linear in N and unbounded
past 16,384.  Negative control: the live query is capped and refuses NAME_HISTORY_UNAVAILABLE cheaply.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv = U.H, U.sl, U.sv
R = H.Result("N-10")


def build(n_updates: int, brk_idx: int):
    own = U.kp("n10-own")
    pol = U.pol_key(own)
    role = U.kp("n10-role")
    name, reg = "id/n10-spam", {"txid": U.h32("n10-reg"), "vout": 0}
    ch = U.rm._base_invocation_fixture()["chain"]
    spk = sl.compile_script_policy(pol)[0]
    val = sl.jcs_encode({"link": {"cred": role["xonly"]}})
    h0 = 700000
    ups = [{"op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": h0, "owner_policy": pol,
            "firstupdate_self_funded": True, "block_hash": U.h32(f"n10-b{h0}"),
            "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode(), rand=b"\x11" * 20, value=val).hex()}]
    out_s = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode(), value=val).hex()
    for i in range(1, n_updates):
        h = h0 + i
        u = {"op": "NAME_UPDATE", "txid": U.h32(f"n10-u{i}"), "vout": 0, "confirmed_height": h, "owner_policy": pol,
             "block_hash": U.h32(f"n10-b{h}"), "output_script_hex": out_s,
             "prev_input": {"txid": ups[-1]["txid"], "vout": 0, "witness_policy": pol, "sighash_bytes": [1]}}
        if i == brk_idx:
            u["opreturn_hex"] = U.opret_0x0b(name, reg, "cred", {"m": 1, "pks": [role["xonly"]]}, {"txid": ups[-1]["txid"], "vout": 0}, h0 + 100)
        ups.append(u)
    ch["names"][name] = {"registration": reg, "updates": ups}
    ch["blocks"].update({u["block_hash"]: u["confirmed_height"] for u in ups})
    return name, reg, pol, ch


v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=U.GENESIS_MAIN, enforce_schemas=False)
times = {}
for n in (4000, 20000):
    name, reg, pol, ch = build(n, n - 100)
    cv = sv.ChainView(ch)
    t0 = time.perf_counter()
    rec, err = v.resolve_name(name, cv, expected_owner_policy=pol, expected_registration=reg, at_height=700200)
    times[n] = time.perf_counter() - t0
    R.check(f"N={n}: historical query OK and still collects the 0x0b at index {n - 100}", (err, [b["inclusion_height"] for b in rec["_compromised_breaks"]]), (None, [700000 + n - 100]))
    if n > 16384:
        t1 = time.perf_counter()
        _, err_live = v.resolve_name(name, cv, expected_owner_policy=pol, expected_registration=reg)
        t_live = time.perf_counter() - t1
        R.check(f"negative control N={n}: live query capped (NAME_HISTORY_UNAVAILABLE)", err_live, "NAME_HISTORY_UNAVAILABLE")
        R.check(f"negative control N={n}: capped live refusal is cheap (< 10% of the historical scan)", t_live < 0.1 * times[n], True)
R.note(f"historical resolve_name wall time: N=4000 -> {times[4000]:.2f}s, N=20000 -> {times[20000]:.2f}s (linear, per verification)")
R.check("EXPLOIT: historical scan at N=20000 costs > 1 s CPU per verification in the reference", times[20000] > 1.0, True)
R.check("cost is linear, i.e. unbounded in N (no cap past 16,384)", 3.0 < times[20000] / max(times[4000], 1e-3) < 8.0, True)
R.finish("CLASS I LOW CONFIRMED")
