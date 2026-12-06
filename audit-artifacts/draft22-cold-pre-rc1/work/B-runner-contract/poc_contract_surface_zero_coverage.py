#!/usr/bin/env python3
"""PoC B (LOW): runner-contract surface that draft.22 documents/adds but that no vector exercises.

 Z1 ExecutorCfg.trusted_epoch_anchor (added by D22-FIX-10, RUNNERS §2.2 "local verifier policy only!"):
    occurrences in any executor configuration (inputs.executor_cfg, steps[].executor_cfg, trace executor configs).
 Z2 Bundle.notary_log_ctx; LogCtx members never present in any `log_ctx`; JournalSeed members never present in any seed.
 Z3 RUNNERS §4 documented input keys never used by any vector in any suite (per runner).
 Z4 RUNNERS §6 RFC 7396 nested-`null` rule (draft.21 L-2 fix): `null` members in any trace chain_patch.
CONFIRMED iff Z1 == 0 (the new D22 input is untested); the rest is reported as context.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def walk(o, fn, path=()):
    fn(o, path)
    if isinstance(o, dict):
        for k, v in o.items():
            walk(v, fn, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, fn, path + (i,))


def main():
    try:
        rc = B.load(B.RC_SCHEMA)
        md = B.parse_s4()
        mat = B.load(B.MAT)["cases"]
        sec = B.load(B.SEC)["cases"]
        traces = [B.load(t) for t in B.TRACES]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    exec_cfgs, logctx, seeds, nlc = [], collections.Counter(), collections.Counter(), 0
    n_logctx = n_seeds = 0

    def visit(o, path):
        nonlocal nlc, n_logctx, n_seeds
        if not path:
            return
        k = path[-1]
        if k in ("executor_cfg", "executor_config", "station_a_config", "station_b_config") and isinstance(o, dict):
            exec_cfgs.append(o)
        if k == "log_ctx" and isinstance(o, dict):
            n_logctx += 1
            logctx.update(o.keys())
        if k in ("journal", "initial_journal_state") and isinstance(o, dict) and "journal_id" in o:
            n_seeds += 1
            seeds.update(o.keys())
        if k == "notary_log_ctx":
            nlc += 1

    for c in mat + sec:
        walk(c["inputs"], visit, ("inputs",))
    for t in traces:
        walk(t, visit, ("trace",))
    z1 = sum(1 for e in exec_cfgs if "trusted_epoch_anchor" in e)
    print("Z1 executor configurations: %d ; with trusted_epoch_anchor: %d (top-level `trusted_epoch_anchor` inputs: %d)"
          % (len(exec_cfgs), z1, sum(1 for c in sec if "trusted_epoch_anchor" in c["inputs"])))
    lc_unused = sorted(set(rc["$defs"]["LogCtx"]["properties"]) - set(logctx))
    js_unused = sorted(set(rc["$defs"]["JournalSeed"]["properties"]) - set(seeds))
    print("Z2 Bundle.notary_log_ctx occurrences: %d" % nlc)
    print("   LogCtx: %d log_ctx objects; %d/22 members never used: %s" % (n_logctx, len(lc_unused), lc_unused))
    print("   JournalSeed: %d seeds; %d/27 members never used: %s ; seeds with explicit `pos`: %d"
          % (n_seeds, len(js_unused), js_unused, seeds.get("pos", 0)))
    used = collections.defaultdict(set)
    for c in mat + sec:
        used[c["runner"]].update(c["inputs"].keys())
    never = {r: sorted((m["req"]["matrix"] | m["req"]["security"] | m["opt"]) - used[r]) for r, m in md.items()}
    never = {r: v for r, v in never.items() if v}
    print("Z3 documented §4 input keys never used by any vector: %d keys across %d runners" % (sum(map(len, never.values())), len(never)))
    for r, v in sorted(never.items()):
        print("   %-20s %s" % (r, v))
    nulls = []
    for i, t in enumerate(traces, 1):
        def vn(o, path):
            if o is None and "chain_patch" in path or (o is None and "confirm_use_tx_patch" in path):
                nulls.append(("trace-0%d" % i,) + path)
        walk(t, vn)
    print("Z4 null members inside any trace chain_patch / confirm_use_tx_patch: %d" % len(nulls))
    if z1 == 0:
        print("RESULT: CONFIRMED ExecutorCfg.trusted_epoch_anchor (new in D22-FIX-10) is exercised by 0 of %d executor configurations; "
              "%d documented §4 keys, %d LogCtx and %d JournalSeed members are likewise never exercised"
              % (len(exec_cfgs), sum(map(len, never.values())), len(lc_unused), len(js_unused)))
        return 0
    print("RESULT: NOT-CONFIRMED executor_cfg.trusted_epoch_anchor used %d times" % z1)
    return 1


if __name__ == "__main__":
    sys.exit(main())
