#!/usr/bin/env python3
"""Slice W task 2 census (clean-room, data only): every vector instance of the four closed-schema assertions.

For TrustedEpochAnchor{checkpoints_root, log_root_height}, NameHistoryCursor{h_seg, last_tx_index},
migration-accept subject.fencing_statement_id and ReleaseRecord.product_id, list where instances occur, validate them
against the schema $def, and list the cases whose id/note names the field (candidate "pinning" vectors).
security-conformance.json is parsed once.  Output: census_closed_fields.json + stdout summary.
"""
import json
import os
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402

FILES = ["vectors/security-conformance.json", "vectors/refusal-coverage-matrix.json", "vectors/constraints-and-schemas.json",
         "vectors/wire-jcs-and-hashes.json", "vectors/ledger-scripts-and-opreturn.json",
         "vectors/trace-01-mail-offline-revoke.json", "vectors/trace-02-guardian-succession-assent.json",
         "vectors/trace-03-delegation-pool-single-use.json", "vectors/trace-04-agent-guardian-intake.json"]


def walk(v, path, out, ctx):
    if isinstance(v, dict):
        ks = set(v)
        if {"checkpoint_state_id", "denials_root", "genesis_seal_outpoint", "issuer_registration"} <= ks:
            out["TEA"].append((ctx, path, v))
        if {"h_seg", "entries_seen", "writer_verified"} <= ks or {"registration_height", "entries_seen"} <= ks:
            out["NHC"].append((ctx, path, v))
        if v.get("statement_kind") == "migration-accept" and v.get("type") == "seallink-statement/1":
            out["MIGACC"].append((ctx, path, v))
        if v.get("type") == "seallink-release/1":
            out["RELEASE"].append((ctx, path, v))
        for k, x in v.items():
            walk(x, path + "/" + str(k), out, ctx)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            walk(x, path + "/" + str(i), out, ctx)


def main():
    out = defaultdict(list)
    meta = {}
    for f in FILES:
        d = json.load(open(f, encoding="utf-8"))
        if "cases" in d:
            for c in d["cases"]:
                cid = c.get("id") or c.get("code")
                meta[(f, cid)] = (c.get("expected_verdict"), c.get("expected_refusal"), c.get("note", "")[:300], c.get("runner"))
                walk(c, "", out, (f, cid))
        else:
            walk(d, "", out, (f, "<file>"))
    res = {}
    v_tea = W.validator_for("schemas/log.schema.json#/$defs/TrustedEpochAnchor")
    v_nhc = W.validator_for("schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor")
    for kind, items in out.items():
        cases = Counter(ctx for ctx, _, _ in items)
        info = {"instances": len(items), "cases": len(cases)}
        if kind == "TEA":
            info["schema_invalid"] = [(ctx[1], p, [e.message[:120] for e in v_tea.iter_errors(o)][:2])
                                      for ctx, p, o in items if list(v_tea.iter_errors(o))][:20]
            info["missing_checkpoints_root"] = sum(1 for *_, o in items if "checkpoints_root" not in o)
            info["missing_log_root_height"] = sum(1 for *_, o in items if "log_root_height" not in o)
            info["paths"] = sorted(Counter(p.split("/")[-1] if p else "" for _, p, _ in items).items())[:20]
        if kind == "NHC":
            info["schema_invalid"] = [(ctx[1], p, [e.message[:120] for e in v_nhc.iter_errors(o)][:2])
                                      for ctx, p, o in items if list(v_nhc.iter_errors(o))][:20]
            info["missing_h_seg"] = sum(1 for *_, o in items if "h_seg" not in o)
            info["missing_last_tx_index"] = sum(1 for *_, o in items if "last_tx_index" not in o)
            info["h_seg_ne_registration_height"] = sum(1 for *_, o in items if o.get("h_seg") != o.get("registration_height"))
        if kind == "MIGACC":
            info["missing_fencing_statement_id"] = sum(1 for *_, o in items if "fencing_statement_id" not in o.get("subject", {}))
        if kind == "RELEASE":
            info["product_ids"] = sorted(Counter(o.get("product_id") for *_, o in items).items())
        res[kind] = info
    named = {}
    for key, words in {"TEA.checkpoints_root": ["checkpoints_root"], "TEA.log_root_height": ["log_root_height", "h_cp1"],
                       "NHC.h_seg": ["h_seg"], "NHC.last_tx_index": ["last_tx_index", "tx_index"],
                       "fencing_statement_id": ["fencing_statement_id", "fencing-id"],
                       "product_id": ["product_id", "product-id"]}.items():
        named[key] = [(cid, ev, er) for (f, cid), (ev, er, note, rn) in meta.items()
                      if any(w in (note + " " + str(cid)) for w in words)]
    res["cases_naming_field"] = named
    json.dump(res, open(os.path.join(HERE, "census_closed_fields.json"), "w"), indent=1, default=str)
    for k, v in res.items():
        if k == "cases_naming_field":
            for kk, vv in v.items():
                print("%-24s %d cases name it: %s" % (kk, len(vv), vv[:12]))
        else:
            print(k, json.dumps(v, default=str)[:1500])


if __name__ == "__main__":
    main()
