#!/usr/bin/env python3
"""Validate every runner-dispatched vector case (and trace chain/journal states) against the closed
runner-contract schema (+ chainview schema) with jsonschema 4.23 / Draft 2020-12 and a referencing
Registry over all 17 schema files. Writes b_validate_vectors.json. Run from repo root with the venv python.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    import jsonschema
    reg = B.registry()
    rc = B.load(B.RC_SCHEMA)
    # metaschema check of all schemas
    meta_bad = []
    for p, s in B.all_schemas().items():
        try:
            jsonschema.Draft202012Validator.check_schema(s)
        except Exception as e:  # noqa: BLE001
            meta_bad.append((p, str(e)[:200]))
    out = {"metaschema_failures": meta_bad}
    t0 = time.time()
    # matrix: whole doc against root + RefusalMatrixDocument
    mat = B.load(B.MAT)
    root_v = jsonschema.Draft202012Validator(rc, registry=reg)
    out["matrix_root_errors"] = [e.message[:300] for e in root_v.iter_errors(mat)][:20]
    mv = B.validator("MatrixCase", reg, rc)
    merr = {}
    for c in mat["cases"]:
        errs = [f"{list(e.absolute_path)}: {e.message[:200]}" for e in mv.iter_errors(c)]
        if errs:
            merr[c["code"]] = errs[:5]
    out["matrix_case_errors"] = merr
    out["matrix_cases"] = len(mat["cases"])
    del mat
    # security: envelope + per case
    sec = B.load(B.SEC)
    env = {k: v for k, v in sec.items() if k != "cases"}
    env["cases"] = [sec["cases"][0]]  # 1 real case: envelope check only (cases validated individually below)
    dv = B.validator("SecurityConformanceDocument", reg, rc)
    out["security_envelope_errors"] = [e.message[:300] for e in dv.iter_errors(env)][:10]
    out["security_total_cases_field"] = sec.get("total_cases")
    out["security_cases"] = len(sec["cases"])
    sv = B.validator("SecurityCase", reg, rc)
    serr = {}
    for c in sec["cases"]:
        errs = [f"{list(e.absolute_path)}: {e.message[:200]}" for e in sv.iter_errors(c)]
        if errs:
            serr[c["id"]] = errs[:5]
    out["security_case_errors"] = serr
    ids = [c["id"] for c in sec["cases"]]
    out["security_duplicate_ids"] = sorted({i for i in ids if ids.count(i) > 1}) if len(ids) != len(set(ids)) else []
    del sec
    # traces: chain states & journal states
    cvv = B.validator("https://seallink.org/releases/v1.0.0-draft.22/conformance/schemas/chainview.schema.json#/$defs/ChainViewSnapshot", reg, rc)
    jsv = B.validator("JournalSeed", reg, rc)
    tr = {}

    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                p = path + [k]
                if k in ("initial_chain_state", "chain_state") and isinstance(v, dict):
                    tr.setdefault("chain", []).append((p, [e.message[:160] for e in cvv.iter_errors(v)][:3]))
                if k in ("initial_journal_state",) and isinstance(v, dict):
                    tr.setdefault("journal", []).append((p, [e.message[:160] for e in jsv.iter_errors(v)][:3]))
                walk(v, p)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + [i])

    for t in B.TRACES:
        walk(B.load(t), [os.path.basename(t)])
    out["trace_states"] = {k: {"count": len(v), "invalid": [(p, e) for p, e in v if e]} for k, v in tr.items()}
    out["elapsed_s"] = round(time.time() - t0, 1)
    with open(os.path.join(HERE, "b_validate_vectors.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=True, default=str)
    print(json.dumps({
        "metaschema_failures": len(meta_bad),
        "matrix_cases": out["matrix_cases"], "matrix_root_errors": len(out["matrix_root_errors"]),
        "matrix_case_errors": len(merr),
        "security_cases": out["security_cases"], "security_total_cases_field": out["security_total_cases_field"],
        "security_envelope_errors": len(out["security_envelope_errors"]),
        "security_case_errors": len(serr), "security_duplicate_ids": len(out["security_duplicate_ids"]),
        "trace_states": {k: {"count": v["count"], "invalid": len(v["invalid"])} for k, v in out["trace_states"].items()},
        "elapsed_s": out["elapsed_s"]}, sort_keys=True))
    for k, v in list(serr.items())[:10]:
        print("SEC", k, v)
    for k, v in list(merr.items())[:10]:
        print("MAT", k, v)
    for k, v in out["trace_states"].items():
        for p, e in v["invalid"][:10]:
            print("TRACE", k, p, e)


if __name__ == "__main__":
    main()
