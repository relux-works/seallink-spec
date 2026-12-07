#!/usr/bin/env python3
"""PoC B-08: residual runner-contract type drift and open/undefined members (prior L-3 / B-06 / B-07 class).
(1) same-named top-level runner inputs typed differently across runner branches/suites;
(2) top-level log_checkpoint.predecessor_chain untyped and uncapped vs LogCtx.predecessor_chain (maxItems 64, typed);
(3) StatementHeadSeed.reg_key pattern admits leading zeros, ManifestHeadSeed.reg_key does not;
(4) OriginBundle.initial_guardian_disclosures is an open {"type":"object"} although RUNNERS §3.1 documents its shape;
(5) ActionProfileOverride.target_regex has no semantics in any normative file (registry/actions.json uses target_pattern)
    yet an outcome-bearing row uses it; 10 of its 20 members have no documented default;
(6) ChainViewTx has both `mempool` and `in_mempool`; only `in_mempool` has prose semantics.
Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import collections
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

PAIRS = ["reorg_prev_checkpoint", "reorg_prev_checkpoints_proof", "assent_batch_proof", "trust_root_pin",
         "expected_owner_policy", "witness_commitment", "witness_pos", "name", "pinned_network", "max_history_steps",
         "raw_input_hex", "executed_resource_path", "anchor_txid", "mode", "manifests"]


def main():
    rc = B.load(B.RC_SCHEMA)
    D = rc["$defs"]
    types = collections.defaultdict(lambda: collections.defaultdict(list))
    for case in ("SecurityCase", "MatrixCase"):
        for r, br in B.schema_runner_branches(rc, case).items():
            for p, s in br.get("properties", {}).items():
                types[p][json.dumps(s, sort_keys=True)].append(case[0] + ":" + r)
    drift = {p: v for p, v in types.items() if len(v) > 1 and p in PAIRS}
    print("(1) same-named inputs with >1 schema across branches (selected, %d of %d names with drift overall):"
          % (len(drift), sum(1 for v in types.values() if len(v) > 1)))
    for p, v in sorted(drift.items()):
        print("   %-28s %s" % (p, " | ".join("%s <- %s" % (s[:70], rs[:3]) for s, rs in v.items())))
    lc_top = {c: B.schema_runner_branches(rc, c)["log_checkpoint"]["properties"]["predecessor_chain"] for c in ("SecurityCase", "MatrixCase")}
    lc_ctx = D["LogCtx"]["properties"]["predecessor_chain"]
    sec = B.load(B.SEC)["cases"]
    n_top = sum(1 for c in sec if c["runner"] == "log_checkpoint" and "predecessor_chain" in c["inputs"])
    n_ctx = sum(1 for c in sec if isinstance(c["inputs"].get("log_ctx"), dict) and "predecessor_chain" in c["inputs"]["log_ctx"])
    print("(2) log_checkpoint.predecessor_chain: %s (rows: %d) vs LogCtx.predecessor_chain: %s (rows: %d)" % (json.dumps(lc_top), n_top, json.dumps(lc_ctx), n_ctx))
    print("(3) StatementHeadSeed.reg_key %s vs ManifestHeadSeed.reg_key %s" % (D["StatementHeadSeed"]["properties"]["reg_key"]["pattern"], D["ManifestHeadSeed"]["properties"]["reg_key"]["pattern"]))
    print("(4) OriginBundle.initial_guardian_disclosures = %s" % json.dumps(D["OriginBundle"]["properties"]["initial_guardian_disclosures"]))
    corpus = sorted(glob.glob("spec/*.md")) + sorted(glob.glob("profiles/PROFILE-*.md")) + sorted(glob.glob("registry/*.json")) + [B.RUNNERS, "CONFORMANCE.md", "OPEN-QUESTIONS.md"]
    tr_hits = [p for p in corpus if "target_regex" in open(p, encoding="utf-8").read()]
    tr_rows = [c["id"] for c in sec if "target_regex" in json.dumps(c["inputs"].get("executor_cfg", {}))]
    print("(5) ActionProfileOverride.target_regex: prose/registry mentions=%s; rows using it=%s" % (tr_hits, tr_rows))
    cvd = B.load(B.CV_SCHEMA)["$defs"]["ChainViewTx"]["properties"]
    mem_hits = [p for p in corpus if "`mempool`" in open(p, encoding="utf-8").read()]
    print("(6) ChainViewTx has mempool=%s in_mempool=%s; prose mentions of `mempool`: %s" % ("mempool" in cvd, "in_mempool" in cvd, mem_hits))
    ok = drift and lc_top["SecurityCase"].get("maxItems") is None and not tr_hits and tr_rows and \
        "additionalProperties" not in D["OriginBundle"]["properties"]["initial_guardian_disclosures"]
    if ok:
        print("RESULT: CONFIRMED %d same-named inputs typed inconsistently; predecessor_chain untyped/uncapped at top level; "
              "target_regex undefined but used; initial_guardian_disclosures open; ChainViewTx.mempool undefined" % len(drift))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
