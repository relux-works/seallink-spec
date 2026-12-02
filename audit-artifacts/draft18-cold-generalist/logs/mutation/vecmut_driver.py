#!/usr/bin/env python3
"""Vectors-only re-evaluation of mutants that the shipped mutation_audit.py killed via private self_test().

Reuses tools/mutation_audit.py from a pristine export (site enumeration, mutation application, fork workers)
but replaces the oracle: NO seallink_ref.self_test / seallink_verifier.self_test / nc_rpc_adapter.self_test.
Oracle = everything the PUBLISHED artifacts can detect:
   speclint.verify_all_vectors (all 9 suites incl. traces, matrix, security cases, constraints fixtures,
   verifier-mutation self-checks) + speclint.verify_jsonschema (incl. negative schema fixtures via verifier).
Usage: vecmut_driver.py <repo_export> <mut_all.json> <out.json> [workers]
"""
import concurrent.futures, json, multiprocessing, os, select, signal, sys, time
from pathlib import Path

repo = Path(sys.argv[1]).resolve(); src_json = Path(sys.argv[2]); out_json = Path(sys.argv[3])
workers = int(sys.argv[4]) if len(sys.argv) > 4 else 10
sys.path.insert(0, str(repo / "tools"))
import mutation_audit as ma  # noqa: E402
assert ma.ROOT == repo, (ma.ROOT, repo)

def _vec_oracle(repo_copy, target_key, preloaded_vectors, reg_codes, preloaded_schema_store=None, hint_cases=None, timeout_s=300.0):
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        dn = os.open(os.devnull, os.O_WRONLY); os.dup2(dn, 1); os.dup2(dn, 2); os.close(dn)
        outcome, tail = "survived", ""
        try:
            os.chdir(str(repo_copy)); sys.dont_write_bytecode = True
            if str(repo_copy / "tools") not in sys.path:
                sys.path.insert(0, str(repo_copy / "tools"))
            import seallink_ref as sl  # noqa
            import seallink_verifier as sv
            if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                sv._SCHEMA_REGISTRY_STATE = {**preloaded_schema_store, "validators": dict(preloaded_schema_store["validators"])}
            if target_key == "adapter":
                import nc_rpc_adapter  # noqa  (import only: module-level code must still load)
            import build_refusal_matrix as rm, build_security_suite as bss, speclint as sp
            errs = []
            if hint_cases:
                for hkind, hcase in hint_cases:
                    run_hc = hcase
                    if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                        run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                    if hkind == "mat":
                        got_m = rm.execute_matrix_case(run_hc, require_jsonschema=True)
                        if got_m != hcase["expected_refusal"]:
                            errs.append(f"refusal-coverage-matrix '{hcase['code']}'"); break
                    else:
                        gv, gc = bss.execute_security_case(run_hc, require_jsonschema=True)
                        if gv != hcase["expected_verdict"] or gc != hcase.get("expected_refusal"):
                            errs.append(f"security-conformance '{hcase['id']}': expected {(hcase['expected_verdict'], hcase.get('expected_refusal'))}, got {(gv, gc)}"); break
            if not errs:
                sp.verify_all_vectors(preloaded_vectors, reg_codes, True, errs, fail_fast=True)
            if not errs:
                schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((repo_copy / "schemas").glob("*.schema.json"))}
                warns = []
                sp.verify_jsonschema(schemas, preloaded_vectors, True, errs, warns)
                if errs:
                    errs[0] = "[schema-stage] " + errs[0]
            if errs:
                outcome, tail = "semantic_fail", str(errs[0])[:160]
        except AssertionError as exc:
            outcome, tail = "semantic_fail", f"AssertionError: {exc}"[:160]
        except BaseException as exc:
            outcome, tail = "exception", f"{type(exc).__name__}: {exc}"[:160]
        try:
            os.write(w_fd, json.dumps([outcome, tail]).encode())
        finally:
            os.close(w_fd); os._exit(0)
    os.close(w_fd)
    chunks = []; deadline = time.monotonic() + timeout_s; timed_out = False
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0: timed_out = True; break
            rl, _, _ = select.select([r_fd], [], [], min(rem, 0.5))
            if rl:
                c = os.read(r_fd, 4096)
                if not c: break
                chunks.append(c)
    finally:
        os.close(r_fd)
    if timed_out:
        try: os.kill(pid, signal.SIGKILL)
        except ProcessLookupError: pass
        os.waitpid(pid, 0); return "timeout", "timeout"
    _, st = os.waitpid(pid, 0)
    raw = b"".join(chunks).decode(errors="replace").strip()
    if raw:
        try:
            r = json.loads(raw); return str(r[0]), str(r[1])
        except Exception:
            pass
    return ("exception", f"child status {st}") if st else ("survived", "")

ma._run_forked_oracle = _vec_oracle

src = json.loads(src_json.read_text())
keep = ("target", "file", "op", "line", "end_line", "mut_kind", "arity", "function", "code", "prev", "text", "c0", "c1", "new")
sites = [{k: r[k] for k in keep if k in r} for r in src["results"] if r["tail"].startswith("AssertionError")]
print(f"re-evaluating {len(sites)} self_test-killed mutants with a vectors-only oracle ({workers} workers)", flush=True)

pre_vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((repo / "vectors").glob("*.json"))}
store = ma._preload_schema_store(repo)
hints = ma._collect_verifier_line_hints(pre_vecs, store)
ma._SHARED_FORK_STATE.update(reg_codes=ma._load_registered_refusal_codes(), preloaded_vectors=pre_vecs, preloaded_schema_store=store, line_hints=hints)
chunks = [sites[i::workers] for i in range(workers)]
t0 = time.monotonic(); results = []
with concurrent.futures.ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("fork")) as pool:
    futs = [pool.submit(ma._worker_run, (wid, ch, sys.executable, True)) for wid, ch in enumerate(chunks) if ch]
    for f in concurrent.futures.as_completed(futs):
        results.extend(f.result())
results.sort(key=lambda r: (r["target"], r["op"], r["line"], r.get("c0", 0)))
summary = {}
for r in results:
    s = summary.setdefault(r["target"], {"total": 0, "semantic_fail": 0, "exception": 0, "timeout": 0, "survived": 0})
    s["total"] += 1; s[r["outcome"]] += 1
out_json.write_text(json.dumps({"oracle": "vectors-only (verify_all_vectors + verify_jsonschema, no self_test)", "elapsed_s": round(time.monotonic() - t0, 1), "summary": summary, "results": results}, indent=1))
print(json.dumps(summary, indent=1)); print(f"elapsed {time.monotonic()-t0:.0f}s")
