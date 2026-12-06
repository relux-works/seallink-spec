#!/usr/bin/env python3
"""PoC B-05: the draft.23 H-10 table (RUNNERS §2.2 "Fault-injection & malformed harness-input code mapping") says
clean-room runners "MUST map each malformed harness input to its exact documented code" wherever the runner-contract
schema admits an alternate type. The schema admits more alternates than the table lists, and canonical rows use them:
  - FederationPeerCtx.manifests: oneOf[map, string]  (table lists only bundle.manifests -> WIRE_JSON)
  - tier2_name_history.trusted_checkpoint: anyOf[TrustedHeaderCheckpoint, object, string]
  - explicit `null` on assent.origin_bundle, credential/notary_act.anchor_txid, migration.dest_accept_stmt,
    session_lifecycle steps (executor_cfg / grant_env / contract_env) - the §2.0 "Explicit null" column covers none.
Run from repo root with the venv python. Exit 0 = CONFIRMED.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    try:
        L = B.runners_lines()
        lt = B.find_line("- **Fault-injection & malformed harness-input code mapping", L)
        table = "\n".join(L[lt - 1:lt + 5])
        rc = B.load(B.RC_SCHEMA)
        sec = B.load(B.SEC)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    print("RUNNERS.md:%d %s" % (lt, L[lt - 1][:300]))
    pc = rc["$defs"]["FederationPeerCtx"]["properties"]["manifests"]
    t2 = B.schema_runner_branches(rc, "SecurityCase")["tier2_name_history"]["properties"]["trusted_checkpoint"]
    print("schema FederationPeerCtx.manifests = %s" % json.dumps(pc)[:160])
    print("schema tier2_name_history.trusted_checkpoint = %s" % json.dumps(t2)[:200])
    undocumented = []
    for c in sec:
        inp = c["inputs"]
        if c["runner"] == "federation" and isinstance(inp.get("peer_ctx"), dict) and isinstance(inp["peer_ctx"].get("manifests"), str):
            pol = inp.get("policy") if isinstance(inp.get("policy"), dict) else {}
            other = []
            if inp["peer_ctx"].get("phase") == "pii_disclosure":
                if "disclosure_fields" not in pol:
                    other.append("policy.disclosure_fields omitted")
                if "peer_id" not in inp["peer_ctx"]:
                    other.append("peer_ctx.peer_id omitted")
            undocumented.append((c["id"], "peer_ctx.manifests=%r" % inp["peer_ctx"]["manifests"], c["expected_refusal"],
                                 "in table: %s" % ("peer_ctx.manifests" in table), "other Phase-2 defects in same row: %s" % other))
        if c["runner"] == "tier2_name_history" and "trusted_checkpoint" in inp:
            tc = inp["trusted_checkpoint"]
            if not isinstance(tc, dict) or not {"height", "block_hash", "nbits_hex", "epoch_start_time", "recent_11_times"} <= set(tc):
                undocumented.append((c["id"], "trusted_checkpoint=%s" % (repr(tc) if not isinstance(tc, dict) else sorted(tc)),
                                     c["expected_refusal"], "in table: %s" % ("trusted_checkpoint" in table), ""))
    nulls = []
    for c in sec:
        inp = c["inputs"]
        for k in ("origin_bundle", "anchor_txid", "dest_accept_stmt"):
            if k in inp and inp[k] is None:
                nulls.append((c["id"], c["runner"], k, "%s/%s" % (c["expected_verdict"], c["expected_refusal"])))
        for s in inp.get("steps") or []:
            if isinstance(s, dict):
                for k in ("executor_cfg", "grant_env", "contract_env"):
                    if k in s and s[k] is None:
                        nulls.append((c["id"], c["runner"] + ".steps[]", k, "%s/%s" % (c["expected_verdict"], c["expected_refusal"])))
    s20 = "\n".join(L[B.find_line("### 2.0", L) - 1:B.find_line("### 2.1", L)])
    print("\nschema-admitted alternate types used by canonical rows but absent from the table:")
    for u in undocumented:
        print("  ", u)
    print("\nexplicit null inputs whose behaviour no §2.0 'Explicit null' cell states (%d):" % len(nulls))
    for n in nulls:
        stated = ("`%s`" % n[2]) in s20
        print("   %s  (§2.0 mentions key: %s)" % (n, stated))
    if undocumented:
        print("RESULT: CONFIRMED %d canonical rows use schema-admitted alternate input types missing from the 'exhaustive' H-10 table "
              "(+%d explicit-null inputs without stated behaviour); bundle.manifests->WIRE_JSON analogy mispredicts the federation row"
              % (len(undocumented), len(nulls)))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
