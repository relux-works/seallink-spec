#!/usr/bin/env python3
"""Task 3 (draft.23): validate all 9 vector files against the closed Draft 2020-12 schemas.

- jsonschema 4.23.0 / Draft202012Validator, `referencing` Registry built from the 17 schema files by `$id`
  (15 schemas/*.schema.json + 2 conformance/schemas/*.schema.json); every `$ref` in every schema is resolved
  through the registry up front (unresolvable refs are reported).
- refusal-coverage-matrix.json: whole document against the runner-contract ROOT (oneOf) + per-case MatrixCase.
- security-conformance.json: whole document against SecurityConformanceDocument (one pass, errors mapped to
  case index) + root oneOf exclusivity (RefusalMatrixDocument must reject it) + duplicate ids/total_cases.
- traces: every chain state (initial_chain_state / chain_state / branch chain_state) against ChainViewSnapshot,
  every initial_journal_state against JournalSeed, executor configs against ExecutorCfg, top-level
  trusted_origin_issuer_pins against TrustedOriginIssuerPin, and every chain_patch-applied state (RFC 7396)
  against ChainViewSnapshot.
- direct suites: negative_chainview_schema_fixtures must be INVALID ChainViewSnapshots; negative_schema_fixtures
  must be INVALID against their own `schema` pointer.
Writes b_validate_vectors.json. Run from repo root with the venv python (-P -s).
"""
import copy
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def all_refs(node, out, base):
    if isinstance(node, dict):
        if "$ref" in node and isinstance(node["$ref"], str):
            out.append((base, node["$ref"]))
        for v in node.values():
            all_refs(v, out, base)
    elif isinstance(node, list):
        for v in node:
            all_refs(v, out, base)


def merge_patch(target, patch):
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    t = copy.deepcopy(target) if isinstance(target, dict) else {}
    for k, v in patch.items():
        if v is None:
            t.pop(k, None)
        elif isinstance(v, dict):
            t[k] = merge_patch(t.get(k) if isinstance(t.get(k), dict) else {}, v)
        else:
            t[k] = copy.deepcopy(v)
    return t


def main():
    import jsonschema
    import referencing
    from urllib.parse import urljoin
    t0 = time.time()
    out = {"jsonschema_version": jsonschema.__version__ if hasattr(jsonschema, "__version__") else "?"}
    try:
        from importlib.metadata import version
        out["jsonschema_version"] = version("jsonschema")
        out["referencing_version"] = version("referencing")
    except Exception:  # noqa: BLE001
        pass
    schemas = B.all_schemas()
    out["schema_files"] = len(schemas)
    meta_bad = []
    for p, s in schemas.items():
        try:
            jsonschema.Draft202012Validator.check_schema(s)
        except Exception as e:  # noqa: BLE001
            meta_bad.append((p, str(e)[:200]))
    out["metaschema_failures"] = meta_bad
    reg = B.registry()
    unresolved = []
    nrefs = 0
    for p, s in schemas.items():
        refs = []
        all_refs(s, refs, s["$id"])
        for base, ref in refs:
            nrefs += 1
            full = urljoin(base, ref)
            doc, _, frag = full.partition("#")
            try:
                res = reg.resolver(base_uri=base).lookup(ref)
                _ = res.contents
            except Exception as e:  # noqa: BLE001
                unresolved.append((p, ref, str(e)[:120]))
    out["refs_total"] = nrefs
    out["refs_unresolved"] = unresolved
    rc = B.load(B.RC_SCHEMA)
    cv_id = B.load(B.CV_SCHEMA)["$id"]
    root_v = jsonschema.Draft202012Validator(rc, registry=reg)
    # matrix
    mat = B.load(B.MAT)
    out["matrix_root_errors"] = [e.message[:300] for e in root_v.iter_errors(mat)][:20]
    mv = B.validator("MatrixCase", reg, rc)
    merr = {}
    for c in mat["cases"]:
        errs = ["%s: %s" % (list(e.absolute_path), e.message[:200]) for e in mv.iter_errors(c)]
        if errs:
            merr[c["code"]] = errs[:5]
    out["matrix_case_errors"] = merr
    out["matrix_cases"] = len(mat["cases"])
    codes = [c["code"] for c in mat["cases"]]
    out["matrix_dup_codes"] = sorted({x for x in codes if codes.count(x) > 1})
    out["matrix_code_ne_expected"] = [c["code"] for c in mat["cases"] if c["code"] != c["expected_refusal"]]
    del mat
    # security
    sec = B.load(B.SEC)
    dv = B.validator("SecurityConformanceDocument", reg, rc)
    serr = {}
    nerr_env = []
    for e in dv.iter_errors(sec):
        p = list(e.absolute_path)
        if len(p) >= 2 and p[0] == "cases":
            cid = sec["cases"][p[1]]["id"]
            serr.setdefault(cid, []).append("%s: %s" % (p[2:], e.message[:200]))
        else:
            nerr_env.append("%s: %s" % (p, e.message[:200]))
    out["security_envelope_errors"] = nerr_env[:20]
    out["security_case_errors"] = serr
    out["security_cases"] = len(sec["cases"])
    out["security_total_cases_field"] = sec.get("total_cases")
    ids = [c["id"] for c in sec["cases"]]
    out["security_duplicate_ids"] = sorted({i for i in ids if ids.count(i) > 1}) if len(ids) != len(set(ids)) else []
    out["security_rejected_by_matrix_branch"] = not B.validator("RefusalMatrixDocument", reg, rc).is_valid(sec)
    del sec
    # traces
    cvv = B.validator(cv_id + "#/$defs/ChainViewSnapshot", reg, rc)
    jsv = B.validator("JournalSeed", reg, rc)
    ecv = B.validator("ExecutorCfg", reg, rc)
    pinv = B.validator("TrustedOriginIssuerPin", reg, rc)
    tr = {"chain": [], "journal": [], "executor_cfg": [], "issuer_pins": [], "patched_chain": []}

    def walk(o, path, tname):
        if isinstance(o, dict):
            for k, v in o.items():
                p = path + [k]
                if k in ("initial_chain_state", "chain_state") and isinstance(v, dict):
                    tr["chain"].append((p, [e.message[:160] for e in cvv.iter_errors(v)][:3]))
                if k == "initial_journal_state" and isinstance(v, dict):
                    tr["journal"].append((p, [e.message[:160] for e in jsv.iter_errors(v)][:3]))
                if k in ("executor_config", "station_a_config", "station_b_config") and isinstance(v, dict):
                    tr["executor_cfg"].append((p, [e.message[:160] for e in ecv.iter_errors(v)][:3]))
                if k == "trusted_origin_issuer_pins" and isinstance(v, list):
                    for i, pin in enumerate(v):
                        tr["issuer_pins"].append((p + [i], [e.message[:160] for e in pinv.iter_errors(pin)][:3]))
                walk(v, p, tname)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + [i], tname)

    for t in B.TRACES:
        d = B.load(t)
        tn = os.path.basename(t)
        walk(d, [tn], tn)
        # patched states: apply each chain_patch (and trace-03 confirm_use_tx_patch) sequentially
        base = d.get("initial_chain_state") or d.get("chain_state")
        if isinstance(base, dict):
            state = base
            for i, st in enumerate(d.get("steps", []) or []):
                if isinstance(st, dict) and isinstance(st.get("chain_patch"), dict):
                    state = merge_patch(state, st["chain_patch"])
                    tr["patched_chain"].append(([tn, "steps", i, "chain_patch"], [e.message[:160] for e in cvv.iter_errors(state)][:3]))
            if isinstance(d.get("confirm_use_tx_patch"), dict):
                s2 = merge_patch(base, d["confirm_use_tx_patch"])
                tr["patched_chain"].append(([tn, "confirm_use_tx_patch"], [e.message[:160] for e in cvv.iter_errors(s2)][:3]))
    out["trace_states"] = {k: {"count": len(v), "invalid": [(p, e) for p, e in v if e]} for k, v in tr.items()}
    # direct suites
    cs = B.load("vectors/constraints-and-schemas.json")
    ncv = []
    for it in cs.get("negative_chainview_schema_fixtures", []):
        doc = it.get("chain_view", it.get("chain", it.get("object", it.get("input"))))
        ncv.append((it.get("id"), sorted(it.keys()), cvv.is_valid(doc) if doc is not None else "no-doc"))
    out["negative_chainview_fixtures"] = {"count": len(ncv), "unexpectedly_valid": [x for x in ncv if x[2] is True],
                                          "no_doc": [x for x in ncv if x[2] == "no-doc"]}
    nsf = []
    for it in cs.get("negative_schema_fixtures", []):
        ptr = it.get("schema")
        obj = it.get("object", it.get("instance", it.get("input")))
        try:
            root = rc["$id"][: -len("schemas/runner-contract.schema.json")]
            v = jsonschema.Draft202012Validator({"$ref": root + ptr}, registry=reg)
            ok = v.is_valid(obj)
        except Exception as e:  # noqa: BLE001
            ok = "error: %s" % str(e)[:100]
        nsf.append((it.get("id"), ptr, ok))
    out["negative_schema_fixtures"] = {"count": len(nsf), "unexpectedly_valid": [x for x in nsf if x[2] is True],
                                       "errors": [x for x in nsf if isinstance(x[2], str)]}
    out["elapsed_s"] = round(time.time() - t0, 1)
    with open(os.path.join(HERE, "b_validate_vectors.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=True, default=str)
    summary = {
        "schema_files": out["schema_files"], "metaschema_failures": len(meta_bad), "refs_total": nrefs,
        "refs_unresolved": len(unresolved),
        "matrix_cases": out["matrix_cases"], "matrix_root_errors": len(out["matrix_root_errors"]),
        "matrix_case_errors": len(merr), "matrix_dup_codes": len(out["matrix_dup_codes"]),
        "matrix_code_ne_expected": len(out["matrix_code_ne_expected"]),
        "security_cases": out["security_cases"], "security_total_cases_field": out["security_total_cases_field"],
        "security_envelope_errors": len(nerr_env), "security_case_errors": len(serr),
        "security_duplicate_ids": len(out["security_duplicate_ids"]),
        "security_rejected_by_matrix_branch": out["security_rejected_by_matrix_branch"],
        "trace_states": {k: {"count": v["count"], "invalid": len(v["invalid"])} for k, v in out["trace_states"].items()},
        "negative_chainview_fixtures": {"count": len(ncv), "unexpectedly_valid": len(out["negative_chainview_fixtures"]["unexpectedly_valid"]), "no_doc": len(out["negative_chainview_fixtures"]["no_doc"])},
        "negative_schema_fixtures": {"count": len(nsf), "unexpectedly_valid": len(out["negative_schema_fixtures"]["unexpectedly_valid"]), "errors": len(out["negative_schema_fixtures"]["errors"])},
        "elapsed_s": out["elapsed_s"], "jsonschema": out.get("jsonschema_version"), "referencing": out.get("referencing_version")}
    print(json.dumps(summary, sort_keys=True))
    for k, v in list(serr.items())[:10]:
        print("SEC", k, v[:3])
    for k, v in list(merr.items())[:10]:
        print("MAT", k, v[:3])
    for k, v in out["trace_states"].items():
        for p, e in v["invalid"][:10]:
            print("TRACE", k, p, e)
    for x in out["negative_chainview_fixtures"]["unexpectedly_valid"] + out["negative_chainview_fixtures"]["no_doc"]:
        print("NCV", x)
    for x in out["negative_schema_fixtures"]["unexpectedly_valid"] + out["negative_schema_fixtures"]["errors"]:
        print("NSF", x)


if __name__ == "__main__":
    main()
