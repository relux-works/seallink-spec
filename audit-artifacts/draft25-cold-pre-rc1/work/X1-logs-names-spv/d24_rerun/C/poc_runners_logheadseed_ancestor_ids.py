#!/usr/bin/env python3
"""C-10 PoC: draft.24 added `ancestor_log_ids` to the persisted log-head in vectors/RUNNERS.md (:105 LogHeadSeed
optional fields; :180 "persist log-head (with ..., root_log_id, ancestor_log_ids, log_root_height)") but neither the
closed schemas nor the reference carry it:
  - schemas/runner-contract.schema.json#/$defs/LogHeadSeed (additionalProperties:false) rejects it;
  - schemas/invocation.schema.json JournalEntry kind 'log-head' body (closed) rejects it;
  - the reference's persisted log-head body (verify_log_checkpoint) has no such field.
Also checks the SPEC-05:225 "ALL six binding checks" sentence, which lists seven checks.
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import copy
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sv, sl = L.sv, L.sl


def main() -> int:
    runners = open("vectors/RUNNERS.md").read().split("\n")
    r105 = "ancestor_log_ids" in runners[104]
    r180 = "ancestor_log_ids" in runners[179] and "persist `log-head`" in runners[179]
    print(f"RUNNERS.md:105 lists ancestor_log_ids in LogHeadSeed: {r105}; RUNNERS.md:180 persists it in log-head: {r180}")
    # a real persisted log-head body from the reference (successor epoch, so ancestors exist)
    lin = L.build_lineage("c24-lhs", [1, 1, 1])
    ch = lin["chain"]
    e2 = lin["epochs"][2]
    case = L.mk_case("c24-lhs", "log_checkpoint", {"chain": ch, "checkpoint": e2["cps"][0], "checkpoint_txid": e2["txs"][0],
                                                   "predecessor_chain": L.pred_chain_for(lin, 2, 0),
                                                   "journal": {"journal_id": sl.sha256(b"c24-lhs").hex()}})
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=L.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    inp = case["inputs"]
    j = sv.FencedJournal.from_dict(copy.deepcopy(inp["journal"]), default_chain_scope=("main", L.GENESIS_MAIN))
    res = v.verify_log_checkpoint(inp["checkpoint"], inp["checkpoint_txid"], sv.ChainView(inp["chain"]),
                                  predecessor_chain=inp["predecessor_chain"], journal=j)
    body = j.log_heads.get(e2["log_id"])
    print(f"reference verify -> {res.verdict} {res.refusal_code}; persisted log-head has ancestor_log_ids: {('ancestor_log_ids' in body) if body else None}; persisted heads: {len(j.log_heads)}")
    seed = {k: copy.deepcopy(body[k]) for k in body if k not in ("next_log_policy",)} if body else {}
    seed["next_log_policy"] = body["next_log_policy"]
    err_plain = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LogHeadSeed", seed, require_jsonschema=True)
    seed_anc = dict(seed, ancestor_log_ids=[lin["root_log_id"], lin["epochs"][1]["log_id"]])
    err_anc = sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LogHeadSeed", seed_anc, require_jsonschema=True)
    print(f"LogHeadSeed without ancestor_log_ids: {'valid' if err_plain is None else err_plain}")
    print(f"LogHeadSeed with    ancestor_log_ids: {'valid' if err_anc is None else err_anc}")
    jb_err = None
    try:
        j2 = sv.FencedJournal(sl.sha256(b"c24-lhs2").hex(), chain_scope=("main", L.GENESIS_MAIN))
        j2.append("log-head", dict(body, ancestor_log_ids=[lin["root_log_id"]]), check_external_witness=False)
    except Exception as e:  # noqa: BLE001
        jb_err = f"{type(e).__name__}: {str(e)[:120]}"
    print(f"FencedJournal.append('log-head', body + ancestor_log_ids): {jb_err or 'accepted'}")
    s225 = open("spec/SPEC-05-contracts-and-credentials.md").read().split("\n")[224]
    seg = s225[s225.find("satisfies ALL six binding checks"):]
    seg = seg[: seg.find("(any failure refuses")]
    n_checks = len(re.findall(r"`np\.[a-z_]+ (?:==|>) ", seg))
    print(f"SPEC-05:225 says 'ALL six binding checks' and lists {n_checks} np.* checks")
    ok = r105 and r180 and body is not None and "ancestor_log_ids" not in body and err_plain is None and err_anc is not None and n_checks == 7
    print("RESULT: CONFIRMED  RUNNERS.md promises a persisted ancestor_log_ids field that the closed LogHeadSeed/log-head schemas reject and the reference never writes" if ok
          else "RESULT: NOT-CONFIRMED  outcomes differ from the hypothesis")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED  error {type(e).__name__}: {e}")
        sys.exit(2)
