#!/usr/bin/env python3
"""PoC B (LOW): RUNNERS §4 has ONE Optional column per runner, but for "Both" runners the closed MatrixCase branch
accepts a strict subset; plus same-named inputs typed differently across runners/locations.

 T1 for every runner whose Suite(s) column is "Both": documented Required(matrix)+Optional keys that the closed
    MatrixCase per-runner `inputs` schema rejects (additionalProperties: false).
 T2 same-named harness inputs whose schema type differs by runner/suite where RUNNERS states ONE type/domain:
    `mode` (RUNNERS §2: "stage"|"activate"; enum only in MatrixCase), `trusted_origin_issuer_pins` (RUNNERS §4.2:
    closed ActorRegistrationPin objects, bare strings -> ORIGIN_UNVERIFIED; session_lifecycle schema admits NameStr),
    `predecessor_chain` (RUNNERS §2.2 LogCtx: PredecessorTerminalCheckpoint[], maxItems 64; top-level log_checkpoint
    input: bare objects, no cap), `initial_entries` (§2.2 closed oneOf; journal_cas_fence: bare objects),
    `reorg_prev_checkpoint`/`reorg_prev_checkpoints_proof` (typed in MatrixCase, bare in SecurityCase).
CONFIRMED iff T1 or T2 is non-empty.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    try:
        md = B.parse_s4()
        rc = B.load(B.RC_SCHEMA)
        mb = B.schema_runner_branches(rc, "MatrixCase")
        sb = B.schema_runner_branches(rc, "SecurityCase")
        mat = B.load(B.MAT)["cases"]
        sec = B.load(B.SEC)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    t1 = {}
    for r, m in sorted(md.items()):
        if m["suites"] != {"matrix", "security"}:
            continue
        doc = m["req"]["matrix"] | m["opt"]
        rej = sorted(doc - set(mb[r]["properties"]))
        if rej:
            t1[r] = (m["line"], rej)
    print("T1 documented keys rejected by the closed MatrixCase branch of 'Both' runners: %d keys / %d runners"
          % (sum(len(v[1]) for v in t1.values()), len(t1)))
    for r, (ln, rej) in t1.items():
        used_sec = sorted(k for k in rej if any(c["runner"] == r and k in c["inputs"] for c in sec))
        print("   RUNNERS.md:%-4d %-16s %2d rejected in matrix (used by security vectors: %d) e.g. %s" % (ln, r, len(rej), len(used_sec), rej[:4]))
    # T2
    t2 = []
    if mb["migration"]["properties"]["mode"] != sb["migration"]["properties"]["mode"]:
        t2.append("mode: matrix=%s security=%s ; security vectors use %s"
                  % (json.dumps(mb["migration"]["properties"]["mode"]), json.dumps(sb["migration"]["properties"]["mode"]),
                     sorted({c["inputs"]["mode"] for c in sec if c["runner"] == "migration" and "mode" in c["inputs"]})))
    slp = sb["session_lifecycle"]["properties"]["trusted_origin_issuer_pins"]
    if "oneOf" in json.dumps(slp):
        t2.append("trusted_origin_issuer_pins: session_lifecycle=%s vs other runners items=$ref TrustedOriginIssuerPin" % json.dumps(slp))
    pc_top = sb["log_checkpoint"]["properties"]["predecessor_chain"]
    pc_ctx = rc["$defs"]["LogCtx"]["properties"]["predecessor_chain"]
    n_top = sum(1 for c in sec if c["runner"] == "log_checkpoint" and "predecessor_chain" in c["inputs"])
    n_ctx = sum(1 for c in sec if isinstance(c["inputs"].get("log_ctx"), dict) and "predecessor_chain" in c["inputs"]["log_ctx"])
    if pc_top != pc_ctx:
        t2.append("predecessor_chain: log_checkpoint top-level=%s (used by %d vectors) vs LogCtx=%s (used by %d)"
                  % (json.dumps(pc_top), n_top, json.dumps(pc_ctx), n_ctx))
    ie_jcf = sb["journal_cas_fence"]["properties"]["initial_entries"]
    ie_js = rc["$defs"]["JournalSeed"]["properties"]["initial_entries"]
    if ie_jcf != ie_js:
        t2.append("initial_entries: journal_cas_fence=%s vs JournalSeed=%s" % (json.dumps(ie_jcf), json.dumps(ie_js)[:90]))
    for k in ("reorg_prev_checkpoint", "reorg_prev_checkpoints_proof"):
        if mb["log_checkpoint"]["properties"].get(k) != sb["log_checkpoint"]["properties"].get(k):
            t2.append("%s: matrix=%s security=%s" % (k, json.dumps(mb["log_checkpoint"]["properties"].get(k)),
                                                     json.dumps(sb["log_checkpoint"]["properties"].get(k))))
    print("T2 same-named inputs with divergent schema typing: %d" % len(t2))
    for x in t2:
        print("   " + x)
    if t1 or t2:
        print("RESULT: CONFIRMED %d documented optional keys are rejected by MatrixCase for %d 'Both' runners; %d same-named inputs "
              "typed inconsistently" % (sum(len(v[1]) for v in t1.values()), len(t1), len(t2)))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
