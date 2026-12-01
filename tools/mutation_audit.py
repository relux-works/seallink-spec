#!/usr/bin/env python3
"""
Exhaustive Multi-Core Multi-File Mutation Auditor for SealLink Reference Core.

Audits `tools/seallink_verifier.py` (`--target verifier`),
`tools/seallink_ref.py` (`--target ref`), and
`tools/nc_rpc_adapter.py` (`--target adapter`), or all three (`--target all`),
across independent AST/token mutation operators:
  - refusal-return: deletes each single-line refusal `return` / `raise <Exc>(...)`
                    statement AND every single-line `return False` security check
                    (AST-parsed, immune to inline `#` comments)
  - wrong-code:     substitutes each quoted refusal code literal with a different registered code
  - boundary:       shifts comparison operators (`<` <-> `<=`, `>` <-> `>=`)
  - logic:          swaps boolean connectives (`and` <-> `or`) in conditional expressions

Hardening guarantees (D17-H27):
  1. Always runs the unmutated baseline first (aborts immediately on red baseline).
  2. Refuses `total == 0` and enforces minimum site floors from `conformance/floor.json`.
  3. Uses AST enumeration so inline `#` comments never hide `return False` guards
     and non-ValueError CAS fencing raises (`RuntimeError`, `PermissionError`) are covered.
  4. Classifies every mutant transparently into `semantic_fail`, `exception`, `timeout`, `survived`
     and supports `--strict-semantic` to require `semantic_fail` kills.

Usage:
    python3 tools/mutation_audit.py [--target verifier|ref|adapter|all]
                                    [--mode refusal-return|wrong-code|boundary|logic|all]
                                    [--workers 12] [--min-kill-pct 100.0]
                                    [--list-sites] [--strict-semantic] [--json-out path.json]
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import io
import json
import multiprocessing
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tokenize
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REFUSAL_CODE_RE = re.compile(r'"([A-Z]{3,}_[A-Z0-9_]{3,})"')
BOUNDARY_SWAP = {"<": "<=", "<=": "<", ">": ">=", ">=": ">"}
TARGET_FILES = {
    "verifier": "tools/seallink_verifier.py",
    "ref": "tools/seallink_ref.py",
    "adapter": "tools/nc_rpc_adapter.py",
}
SKIP_FUNCTIONS = frozenset({
    "run_verifier_mutation_tests",
    "self_test",
    "main",
    "make_segwit_input",
    "make_single_use_spend_input",
    "make_name_history",
})


def _load_registered_refusal_codes() -> set[str]:
    p = ROOT / "registry" / "refusal-codes.json"
    if not p.is_file():
        return set()
    doc = json.loads(p.read_text(encoding="utf-8"))
    return {c["code"] for c in doc.get("codes", []) if isinstance(c, dict) and isinstance(c.get("code"), str)}


def _load_min_sites_floor() -> dict[str, dict[str, int]]:
    p = ROOT / "conformance" / "floor.json"
    if not p.is_file():
        return {}
    doc = json.loads(p.read_text(encoding="utf-8"))
    out = doc.get("mutation_min_sites", {})
    return out if isinstance(out, dict) else {}


def _is_single_line_stmt(node: ast.AST) -> bool:
    lineno = getattr(node, "lineno", None)
    end_lineno = getattr(node, "end_lineno", None)
    return isinstance(lineno, int) and isinstance(end_lineno, int) and lineno == end_lineno


def enumerate_sites(target_path: Path, mode: str = "refusal-return", *, target_key: str = "verifier") -> list[dict[str, Any]]:
    """Enumerate mutation sites in `target_path` for the requested operator mode using AST + tokenizer."""
    text = target_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    fn_at_line: dict[int, str] = {}
    cur_fn = "<module>"
    for idx, line in enumerate(lines, start=1):
        sl = line.lstrip()
        if sl.startswith("def "):
            cur_fn = sl.split("(")[0][4:]
        fn_at_line[idx] = cur_fn

    tree = ast.parse(text)
    skip_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in SKIP_FUNCTIONS:
            for ln_s in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                skip_lines.add(ln_s)

    reg_codes = _load_registered_refusal_codes()
    sites: list[dict[str, Any]] = []
    modes = ["refusal-return", "wrong-code", "boundary", "logic"] if mode == "all" else [mode]
    rel_file = str(target_path.relative_to(ROOT))

    if "refusal-return" in modes or "wrong-code" in modes:
        seen_ret_lines: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Return, ast.Raise)):
                continue
            if not _is_single_line_stmt(node):
                continue
            ln = node.lineno
            if ln in skip_lines or ln in seen_ret_lines:
                continue
            raw_line = lines[ln - 1]
            # Strip trailing comment using tokenize so code checks never depend on `#` comments
            code_part = raw_line
            try:
                for tok in tokenize.generate_tokens(io.StringIO(raw_line).readline):
                    if tok.type == tokenize.COMMENT:
                        code_part = raw_line[: tok.start[1]]
                        break
            except tokenize.TokenError:
                pass
            s = code_part.strip()
            # Ensure standalone statement on its line (not `if x: return False` inline)
            if not (s.startswith("return ") or s.startswith("raise ")):
                continue
            m = REFUSAL_CODE_RE.search(code_part)
            is_reg_code = bool(m and (not reg_codes or m.group(1) in reg_codes))
            if is_reg_code and m is not None:
                seen_ret_lines.add(ln)
                if "refusal-return" in modes:
                    sites.append({
                        "target": target_key,
                        "file": rel_file,
                        "op": "refusal-return",
                        "line": ln,
                        "function": fn_at_line[ln],
                        "code": m.group(1),
                        "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                        "text": s[:110],
                    })
                if "wrong-code" in modes:
                    old_c = m.group(1)
                    new_c = "WIRE_JSON" if old_c != "WIRE_JSON" else "WIRE_SIZE"
                    sites.append({
                        "target": target_key,
                        "file": rel_file,
                        "op": "wrong-code",
                        "line": ln,
                        "c0": m.start(1),
                        "c1": m.end(1),
                        "new": new_c,
                        "function": fn_at_line[ln],
                        "code": f"{old_c}->{new_c}",
                        "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                        "text": s[:110],
                    })
            elif (
                "refusal-return" in modes
                and isinstance(node, ast.Return)
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                seen_ret_lines.add(ln)
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "refusal-return",
                    "line": ln,
                    "function": fn_at_line[ln],
                    "code": "return False",
                    "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                    "text": s[:110],
                })
            elif "refusal-return" in modes and isinstance(node, ast.Raise) and node.exc is not None:
                # Also capture non-code raises (e.g. ValueError/RuntimeError/PermissionError guards)
                if target_key in ("adapter", "verifier") and isinstance(node.exc, ast.Call):
                    fn_name = getattr(node.exc.func, "id", "")
                    if fn_name in ("PermissionError", "RuntimeError"):
                        seen_ret_lines.add(ln)
                        sites.append({
                            "target": target_key,
                            "file": rel_file,
                            "op": "refusal-return",
                            "line": ln,
                            "function": fn_at_line[ln],
                            "code": f"raise {fn_name}",
                            "prev": lines[ln - 2].strip()[:100] if ln > 1 else "",
                            "text": s[:110],
                        })

    if "boundary" in modes or "logic" in modes:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        for tok in toks:
            ln = tok.start[0]
            if ln < 1 or ln > len(lines):
                continue
            raw_line = lines[ln - 1]
            if ln in skip_lines:
                continue
            if "boundary" in modes and tok.type == tokenize.OP and tok.string in BOUNDARY_SWAP:
                new_op = BOUNDARY_SWAP[tok.string]
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "boundary",
                    "line": ln,
                    "c0": tok.start[1],
                    "c1": tok.end[1],
                    "new": new_op,
                    "function": fn_at_line[ln],
                    "code": f"{tok.string}->{new_op}",
                    "prev": raw_line.strip()[:100],
                    "text": raw_line.strip()[:110],
                })
            if "logic" in modes and tok.type == tokenize.NAME and tok.string in ("and", "or"):
                new_kw = "or" if tok.string == "and" else "and"
                sites.append({
                    "target": target_key,
                    "file": rel_file,
                    "op": "logic",
                    "line": ln,
                    "c0": tok.start[1],
                    "c1": tok.end[1],
                    "new": new_kw,
                    "function": fn_at_line[ln],
                    "code": f"{tok.string}->{new_kw}",
                    "prev": raw_line.strip()[:100],
                    "text": raw_line.strip()[:110],
                })

    sites.sort(key=lambda r: (r["target"], r["op"], r["line"], r.get("c0", 0)))
    return sites


def _apply_mutation(orig_lines: list[str], site: dict[str, Any]) -> str:
    lidx = site["line"] - 1
    orig_line = orig_lines[lidx]
    mut_lines = list(orig_lines)
    if site["op"] == "refusal-return":
        indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]
        if site.get("code") == "return False":
            mut_lines[lidx] = indent + "return True  # MUTANT"
        else:
            mut_lines[lidx] = indent + "pass  # MUTANT"
    else:
        mut_lines[lidx] = orig_line[: site["c0"]] + site["new"] + orig_line[site["c1"] :]
    return "\n".join(mut_lines) + "\n"


def _oracle_cmd(py_exe: str, target_key: str) -> list[str]:
    if target_key == "adapter":
        return [py_exe, "-B", "tools/nc_rpc_adapter.py"]
    return [py_exe, "-B", "tools/speclint.py", "--require-jsonschema", "--fail-fast"]


def _classify_outcome(proc: subprocess.CompletedProcess[str]) -> tuple[str, str]:
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    tail = combined.splitlines()[-1][:140] if combined else ""
    if proc.returncode == 0:
        return "survived", tail
    if "Traceback (most recent call last):" in combined:
        if "AssertionError" in combined:
            return "semantic_fail", tail
        return "exception", tail
    return "semantic_fail", tail


def _run_baseline(target_keys: list[str], py_exe: str) -> tuple[bool, str]:
    checked_cmds: set[tuple[str, ...]] = set()
    for tk in target_keys:
        cmd = tuple(_oracle_cmd(py_exe, tk))
        if cmd in checked_cmds:
            continue
        checked_cmds.add(cmd)
        proc = subprocess.run(
            list(cmd),
            cwd=str(ROOT),
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            tail = (proc.stdout + "\n" + proc.stderr).strip()[-400:]
            return False, f"Unmutated baseline failed for {' '.join(cmd)} (exit {proc.returncode}):\n{tail}"
    return True, ""


def _preload_schema_store(repo_copy: Path) -> dict[str, Any] | None:
    """Pre-compile Draft 2020-12 schema Registry + every schemas/*.schema.json & $defs validator once per worker for COW sharing."""
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        return None
    schemas_dir = repo_copy / "schemas"
    resources = []
    id_by_name: dict[str, str] = {}
    docs_by_name: dict[str, dict[str, Any]] = {}
    for p in sorted(schemas_dir.glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        uri = doc.get("$id", f"https://seallink.org/schemas/{p.name}")
        id_by_name[p.name] = uri
        docs_by_name[p.name] = doc
        resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    validators: dict[str, Any] = {}
    for sname, uri in id_by_name.items():
        v_top = Draft202012Validator({"$ref": uri}, registry=reg)
        next(v_top.iter_errors(None), None)
        validators[sname] = v_top
        validators[f"schemas/{sname}"] = v_top
        for dname in docs_by_name[sname].get("$defs", {}):
            v_def = Draft202012Validator({"$ref": f"{uri}#/$defs/{dname}"}, registry=reg)
            next(v_def.iter_errors(None), None)
            validators[f"schemas/{sname}#/$defs/{dname}"] = v_def
    return {
        "available": True,
        "registry": reg,
        "validator_cls": Draft202012Validator,
        "id_by_name": id_by_name,
        "validators": validators,
    }


_SHARED_FORK_STATE: dict[str, Any] = {}


def _collect_verifier_line_hints(
    preloaded_vectors: dict[str, dict[str, Any]],
    preloaded_schema_store: dict[str, Any],
) -> dict[int, list[tuple[str, int]]]:
    """Run one isolated forked pass with Python sys.monitoring to map each verifier line to its most targeted covering cases.

    Pure ordering hint: every non-killed mutant STILL runs the 100% full unmodified oracle before any 'survived'.
    Running in a forked child keeps `seallink_verifier` strictly unimported in the parent process.
    """
    if not hasattr(os, "fork") or not hasattr(sys, "monitoring"):
        return {}
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        line_hits: dict[int, list[tuple[int, str, int]]] = {}
        try:
            os.chdir(str(ROOT))
            sys.dont_write_bytecode = True
            if str(ROOT / "tools") not in sys.path:
                sys.path.insert(0, str(ROOT / "tools"))
            import seallink_verifier as sv  # type: ignore[import-not-found]
            if hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                sv._SCHEMA_REGISTRY_STATE = {
                    **preloaded_schema_store,
                    "validators": dict(preloaded_schema_store["validators"]),
                }
            import build_refusal_matrix as rm  # type: ignore[import-not-found]
            import build_security_suite as bss  # type: ignore[import-not-found]
            sv_file = os.path.realpath(sv.__file__ or "")
            tool_id = sys.monitoring.PROFILER_ID
            sys.monitoring.use_tool_id(tool_id, "seallink_mut_hints")
            cur_lines: set[int] = set()
            _disable = sys.monitoring.DISABLE

            def _on_line(code: Any, lineno: int) -> Any:
                if code.co_filename == sv_file or os.path.realpath(code.co_filename) == sv_file:
                    cur_lines.add(lineno)
                    return None
                return _disable

            sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, _on_line)
            sys.monitoring.set_events(tool_id, sys.monitoring.events.LINE)

            for idx, case in enumerate(preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                cur_lines.clear()
                rm.execute_matrix_case(run_case, require_jsonschema=True)
                n_cov = len(cur_lines)
                for ln in cur_lines:
                    line_hits.setdefault(ln, []).append((n_cov, "mat", idx))

            for idx, case in enumerate(preloaded_vectors.get("security-conformance.json", {}).get("cases", [])):
                run_case = case
                if case.get("module") == "core" and "enabled_modules" not in case.get("inputs", {}):
                    run_case = {**case, "inputs": {**case["inputs"], "enabled_modules": ["core"]}}
                cur_lines.clear()
                bss.execute_security_case(run_case, require_jsonschema=True)
                n_cov = len(cur_lines)
                for ln in cur_lines:
                    line_hits.setdefault(ln, []).append((n_cov, "sec", idx))

            sys.monitoring.set_events(tool_id, 0)
            sys.monitoring.free_tool_id(tool_id)
            compact: dict[str, list[list[Any]]] = {}
            for ln, entries in line_hits.items():
                entries.sort(key=lambda t: (t[0], t[1], t[2]))
                compact[str(ln)] = [[kind, idx] for _, kind, idx in entries[:24]]
            payload = json.dumps(compact).encode("utf-8")
        except BaseException:
            payload = b"{}"
        try:
            view = memoryview(payload)
            off = 0
            while off < len(view):
                off += os.write(w_fd, view[off : off + 65536])
        finally:
            os.close(w_fd)
            os._exit(0)
    os.close(w_fd)
    buf: list[bytes] = []
    while True:
        b = os.read(r_fd, 65536)
        if not b:
            break
        buf.append(b)
    os.close(r_fd)
    os.waitpid(pid, 0)
    try:
        raw = json.loads(b"".join(buf).decode("utf-8"))
        return {int(k): [(it[0], int(it[1])) for it in v] for k, v in raw.items()}
    except Exception:
        return {}


def _run_forked_oracle(
    repo_copy: Path,
    target_key: str,
    preloaded_vectors: dict[str, dict[str, Any]] | None,
    reg_codes: set[str],
    preloaded_schema_store: dict[str, Any] | None = None,
    hint_cases: list[tuple[str, dict[str, Any]]] | None = None,
    timeout_s: float = 120.0,
) -> tuple[str, str]:
    """Run the exact oracle in an isolated COW-forked child inheriting pre-parsed vectors & compiled schemas."""
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        os.close(devnull)
        outcome, tail = "survived", ""
        try:
            os.chdir(str(repo_copy))
            sys.dont_write_bytecode = True
            if str(repo_copy / "tools") not in sys.path:
                sys.path.insert(0, str(repo_copy / "tools"))
            if target_key == "adapter":
                import nc_rpc_adapter as nca  # type: ignore[import-not-found]
                nca.self_test()
            elif target_key == "verifier":
                import seallink_verifier as sv  # type: ignore[import-not-found]
                if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                    sv._SCHEMA_REGISTRY_STATE = {
                        **preloaded_schema_store,
                        "validators": dict(preloaded_schema_store["validators"]),
                    }
                import seallink_ref as sl  # type: ignore[import-not-found]
                import build_refusal_matrix as rm  # type: ignore[import-not-found]
                import build_security_suite as bss  # type: ignore[import-not-found]
                import speclint as sp  # type: ignore[import-not-found]
                assert preloaded_vectors is not None
                errs: list[str] = []
                # Coverage-guided fast-kill hint probe (pure ordering hint; full oracle ALWAYS runs if hints pass!)
                if hint_cases:
                    for hkind, hcase in hint_cases:
                        run_hc = hcase
                        if hcase.get("module") == "core" and "enabled_modules" not in hcase.get("inputs", {}):
                            run_hc = {**hcase, "inputs": {**hcase["inputs"], "enabled_modules": ["core"]}}
                        if hkind == "mat":
                            got_m = rm.execute_matrix_case(run_hc, require_jsonschema=True)
                            if got_m != hcase["expected_refusal"]:
                                errs.append(f"refusal-coverage-matrix '{hcase['code']}': expected {hcase['expected_refusal']}, got {got_m!r}")
                                break
                        else:
                            gv, gc = bss.execute_security_case(run_hc, require_jsonschema=True)
                            if gv != hcase["expected_verdict"] or gc != hcase.get("expected_refusal"):
                                errs.append(f"security-conformance '{hcase['id']}': expected {(hcase['expected_verdict'], hcase.get('expected_refusal'))}, got {(gv, gc)}")
                                break
                # Run verifier-exercising constraints fixtures next (fast!)
                if not errs and "constraints-and-schemas.json" in preloaded_vectors:
                    t1v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
                    for neg in preloaded_vectors["constraints-and-schemas.json"].get("negative_semantic_fixtures", []):
                        ok_w, code_w = t1v.verify_wire_bytes(sl.jcs_encode(neg["object"]))
                        if neg["expected_refusal"] == "GRANT_TEXT_FORBIDDEN":
                            if not ok_w or "terms_text" not in neg["object"]["payload"]:
                                errs.append(f"semantic fixture '{neg['id']}' unexpected wire failure {code_w}")
                                break
                        elif ok_w or code_w != neg["expected_refusal"]:
                            errs.append(f"semantic fixture '{neg['id']}' expected {neg['expected_refusal']}, got {(ok_w, code_w)}")
                            break
                if not errs:
                    sp.execute_traces_and_matrix(preloaded_vectors, reg_codes, True, errs, fail_fast=True)
                if errs:
                    outcome, tail = "semantic_fail", str(errs[0])[:140]
            else:
                import seallink_ref as sl  # type: ignore[import-not-found]
                sl.self_test()
                import seallink_verifier as sv  # type: ignore[import-not-found]
                if preloaded_schema_store is not None and hasattr(sv, "_SCHEMA_REGISTRY_STATE"):
                    sv._SCHEMA_REGISTRY_STATE = {
                        **preloaded_schema_store,
                        "validators": dict(preloaded_schema_store["validators"]),
                    }
                import speclint as sp  # type: ignore[import-not-found]
                assert preloaded_vectors is not None
                errs = []
                sp.verify_all_vectors(preloaded_vectors, reg_codes, True, errs, fail_fast=True)
                if errs:
                    outcome, tail = "semantic_fail", str(errs[0])[:140]
        except AssertionError as exc:
            outcome, tail = "semantic_fail", f"AssertionError: {exc}"[:140]
        except BaseException as exc:
            outcome, tail = "exception", f"{type(exc).__name__}: {exc}"[:140]
        try:
            os.write(w_fd, json.dumps([outcome, tail]).encode("utf-8"))
        finally:
            os.close(w_fd)
            os._exit(0)
    os.close(w_fd)
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout_s
    timed_out = False
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                break
            rlist, _, _ = select.select([r_fd], [], [], min(rem, 0.5))
            if rlist:
                chunk = os.read(r_fd, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
    finally:
        os.close(r_fd)
    if timed_out:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        return "timeout", "timeout"
    _, status = os.waitpid(pid, 0)
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if raw:
        try:
            res = json.loads(raw)
            return str(res[0]), str(res[1])
        except Exception:
            pass
    if status != 0:
        return "exception", f"child exited with status {status}"
    return "survived", ""


def _worker_run(args: tuple[int, list[dict[str, Any]], str, bool]) -> list[dict[str, Any]]:
    wid, chunk, py_exe, strict_semantic = args
    if not chunk:
        return []
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"seallink-mut-{wid}-"))
    try:
        repo_copy = tmp_dir / "repo"
        shutil.copytree(
            ROOT,
            repo_copy,
            ignore=shutil.ignore_patterns(".git", "site", "__pycache__", "*.pyc", "dist", ".temp"),
        )
        use_fork = hasattr(os, "fork")
        preloaded_vectors: dict[str, dict[str, Any]] | None = _SHARED_FORK_STATE.get("preloaded_vectors")
        preloaded_schema_store: dict[str, Any] | None = _SHARED_FORK_STATE.get("preloaded_schema_store")
        reg_codes: set[str] = _SHARED_FORK_STATE.get("reg_codes", set())
        line_hints: dict[int, list[tuple[str, int]]] = _SHARED_FORK_STATE.get("line_hints", {})
        sec_cases: list[dict[str, Any]] = []
        mat_cases: list[dict[str, Any]] = []
        sec_by_id: dict[str, dict[str, Any]] = {}
        if use_fork and any(s["target"] != "adapter" for s in chunk):
            if preloaded_vectors is None:
                reg_codes = _load_registered_refusal_codes()
                preloaded_vectors = {
                    p.name: json.loads(p.read_text(encoding="utf-8"))
                    for p in sorted((repo_copy / "vectors").glob("*.json"))
                }
            if preloaded_schema_store is None:
                preloaded_schema_store = _preload_schema_store(repo_copy)
            sec_cases = preloaded_vectors.get("security-conformance.json", {}).get("cases", [])
            mat_cases = preloaded_vectors.get("refusal-coverage-matrix.json", {}).get("cases", [])
            for sc in sec_cases:
                if isinstance(sc, dict) and isinstance(sc.get("id"), str):
                    sec_by_id[sc["id"]] = sc
        func_hints: dict[str, list[str]] = {}
        orig_by_file: dict[str, list[str]] = {}
        results: list[dict[str, Any]] = []
        last_rel: str | None = None
        for s in chunk:
            rel = s["file"]
            if rel not in orig_by_file:
                orig_by_file[rel] = (repo_copy / rel).read_text(encoding="utf-8").splitlines()
            if last_rel is not None and last_rel != rel:
                (repo_copy / last_rel).write_text("\n".join(orig_by_file[last_rel]) + "\n", encoding="utf-8")
            last_rel = rel
            tf = repo_copy / rel
            tf.write_text(_apply_mutation(orig_by_file[rel], s), encoding="utf-8")
            if use_fork:
                hint_objs: list[tuple[str, dict[str, Any]]] | None = None
                if s["target"] == "verifier":
                    h_list: list[tuple[str, dict[str, Any]]] = []
                    seen_h: set[tuple[str, int]] = set()
                    # Exact line coverage hints first (and adjacent lines for multi-line conditionals)
                    for probe_ln in (s["line"], s["line"] - 1, s["line"] + 1):
                        for hkind, hidx in line_hints.get(probe_ln, ()):
                            if (hkind, hidx) in seen_h:
                                continue
                            seen_h.add((hkind, hidx))
                            if hkind == "mat" and 0 <= hidx < len(mat_cases):
                                h_list.append(("mat", mat_cases[hidx]))
                            elif hkind == "sec" and 0 <= hidx < len(sec_cases):
                                h_list.append(("sec", sec_cases[hidx]))
                            if len(h_list) >= 20:
                                break
                        if len(h_list) >= 20:
                            break
                    for cid in func_hints.get(s["function"], ()):
                        if cid in sec_by_id:
                            h_list.append(("sec", sec_by_id[cid]))
                    if h_list:
                        hint_objs = h_list
                outcome, tail = _run_forked_oracle(
                    repo_copy, s["target"], preloaded_vectors, reg_codes, preloaded_schema_store, hint_objs, timeout_s=120.0
                )
                if outcome == "semantic_fail" and tail.startswith("security-conformance '"):
                    cid_hit = tail.split("'", 2)[1]
                    if cid_hit in sec_by_id:
                        hl = func_hints.setdefault(s["function"], [])
                        if cid_hit in hl:
                            hl.remove(cid_hit)
                        hl.insert(0, cid_hit)
                        if len(hl) > 8:
                            del hl[8:]
            else:
                try:
                    proc = subprocess.run(
                        _oracle_cmd(py_exe, s["target"]),
                        cwd=str(repo_copy),
                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    outcome, tail = _classify_outcome(proc)
                except subprocess.TimeoutExpired:
                    outcome, tail = "timeout", "timeout"
            killed = (outcome == "semantic_fail") if strict_semantic else (outcome != "survived")
            results.append({**s, "outcome": outcome, "killed": killed, "tail": tail})
        if last_rel is not None:
            (repo_copy / last_rel).write_text("\n".join(orig_by_file[last_rel]) + "\n", encoding="utf-8")
        return results
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Multi-file multi-operator AST mutation auditor over seallink_verifier.py, seallink_ref.py, and nc_rpc_adapter.py."
    )
    parser.add_argument(
        "--target",
        choices=["verifier", "ref", "adapter", "all"],
        default="all",
        help="Target file(s) to audit (default: all)",
    )
    parser.add_argument(
        "--mode",
        choices=["refusal-return", "wrong-code", "boundary", "logic", "all"],
        default="refusal-return",
        help="Mutation operator mode (default: refusal-return)",
    )
    parser.add_argument("--workers", type=int, default=min(12, max(1, os.cpu_count() or 4)), help="Parallel worker processes")
    parser.add_argument("--min-kill-pct", type=float, default=100.0, help="Minimum kill percentage required for exit 0")
    parser.add_argument("--min-sites", type=int, default=0, help="Explicit minimum site count override (0 = use conformance/floor.json)")
    parser.add_argument("--strict-semantic", action="store_true", help="Count only semantic_fail (not uncaught exception/timeout) as killed")
    parser.add_argument("--list-sites", action="store_true", help="Print enumerated site counts/summary without running mutants")
    parser.add_argument("--functions", help="Optional comma-separated function names filter (development spot-check only)")
    parser.add_argument("--json-out", help="Optional path to write full JSON mutation report")
    args = parser.parse_args()

    fn_filter = {f.strip() for f in args.functions.split(",") if f.strip()} if args.functions else None
    target_keys = ["verifier", "ref", "adapter"] if args.target == "all" else [args.target]
    sites: list[dict[str, Any]] = []
    counts_by_tm: dict[tuple[str, str], int] = {}
    for tk in target_keys:
        tk_sites = enumerate_sites(ROOT / TARGET_FILES[tk], mode=args.mode, target_key=tk)
        if fn_filter is not None:
            tk_sites = [s for s in tk_sites if s["function"] in fn_filter]
        sites.extend(tk_sites)
        for s in tk_sites:
            k_tm = (s["target"], s["op"])
            counts_by_tm[k_tm] = counts_by_tm.get(k_tm, 0) + 1

    # Enforce non-empty sites & floor.json minimums (blocks vacuous 0/0 = 100.0%)
    if not sites:
        print(f"ERROR: 0 mutation sites enumerated for target={args.target}, mode={args.mode} (vacuous audit refused).", file=sys.stderr)
        return 1
    if args.min_sites and len(sites) < args.min_sites:
        print(f"ERROR: enumerated {len(sites)} sites < --min-sites {args.min_sites}.", file=sys.stderr)
        return 1
    if fn_filter is None:
        floors = _load_min_sites_floor()
        modes_req = ["refusal-return", "wrong-code", "boundary", "logic"] if args.mode == "all" else [args.mode]
        for tk in target_keys:
            for m_op in modes_req:
                fl_min = floors.get(tk, {}).get(m_op)
                if isinstance(fl_min, int) and counts_by_tm.get((tk, m_op), 0) < fl_min:
                    print(
                        f"ERROR: conformance/floor.json mutation site floor violated for ({tk}, {m_op}): "
                        f"actual={counts_by_tm.get((tk, m_op), 0)} < min={fl_min}.",
                        file=sys.stderr,
                    )
                    return 1

    if args.list_sites:
        print(f"Enumerated {len(sites)} mutation sites [target={args.target}, mode={args.mode}]:")
        for (tk, op_n), cnt in sorted(counts_by_tm.items()):
            print(f"  * {TARGET_FILES[tk]:28s} | {op_n:15s}: {cnt}")
        return 0

    # Mandatory green baseline check before running mutants (D17-H27)
    base_ok, base_err = _run_baseline(target_keys, sys.executable)
    if not base_ok:
        print(f"ERROR: {base_err}", file=sys.stderr)
        return 1

    t0 = time.monotonic()
    # Pre-load immutable vectors, compiled schemas, and coverage-guided line hints ONCE in parent before fork()!
    use_fork_pool = hasattr(os, "fork") and "fork" in multiprocessing.get_all_start_methods()
    if use_fork_pool and any(tk != "adapter" for tk in target_keys):
        reg_codes_p = _load_registered_refusal_codes()
        pre_vecs_p = {
            p.name: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "vectors").glob("*.json"))
        }
        pre_store_p = _preload_schema_store(ROOT)
        line_hints_p = (
            _collect_verifier_line_hints(pre_vecs_p, pre_store_p)
            if "verifier" in target_keys
            else {}
        )
        if target_keys == ["verifier"]:
            sys.dont_write_bytecode = True
            if str(ROOT / "tools") not in sys.path:
                sys.path.insert(0, str(ROOT / "tools"))
            import seallink_ref as _pre_sl  # noqa: F401  # type: ignore[import-not-found]
        _SHARED_FORK_STATE["reg_codes"] = reg_codes_p
        _SHARED_FORK_STATE["preloaded_vectors"] = pre_vecs_p
        _SHARED_FORK_STATE["preloaded_schema_store"] = pre_store_p
        _SHARED_FORK_STATE["line_hints"] = line_hints_p
    # Balanced round-robin across workers prevents any single large function from creating a straggler core.
    chunks = [sites[i :: args.workers] for i in range(args.workers)]
    all_results: list[dict[str, Any]] = []
    pool_kw: dict[str, Any] = {"max_workers": args.workers}
    if use_fork_pool:
        pool_kw["mp_context"] = multiprocessing.get_context("fork")
    with concurrent.futures.ProcessPoolExecutor(**pool_kw) as pool:
        futs = [pool.submit(_worker_run, (wid, ch, sys.executable, args.strict_semantic)) for wid, ch in enumerate(chunks) if ch]
        for f in concurrent.futures.as_completed(futs):
            all_results.extend(f.result())
    all_results.sort(key=lambda r: (r["target"], r["op"], r["line"], r.get("c0", 0)))
    elapsed = time.monotonic() - t0

    by_op: dict[str, dict[str, int]] = {}
    by_target: dict[str, dict[str, int]] = {}
    for r in all_results:
        for grp, key in ((by_op, r["op"]), (by_target, r["target"])):
            st = grp.setdefault(key, {"total": 0, "semantic_fail": 0, "exception": 0, "timeout": 0, "survived": 0, "killed": 0})
            st["total"] += 1
            st[r["outcome"]] += 1
            if r["killed"]:
                st["killed"] += 1

    total = len(all_results)
    killed = sum(1 for r in all_results if r["killed"])
    survived = [r for r in all_results if not r["killed"]]
    sem_n = sum(1 for r in all_results if r["outcome"] == "semantic_fail")
    exc_n = sum(1 for r in all_results if r["outcome"] == "exception")
    tmo_n = sum(1 for r in all_results if r["outcome"] == "timeout")
    pct = 100.0 * killed / total

    print(
        f"Mutation audit [target={args.target}, mode={args.mode}, strict_semantic={args.strict_semantic}] "
        f"complete in {elapsed:.1f}s ({args.workers} workers): "
        f"{killed}/{total} killed ({pct:.1f}%) | "
        f"semantic_fail={sem_n}, exception={exc_n}, timeout={tmo_n}, not_killed={len(survived)}."
    )
    if len(by_target) > 1:
        for tk, st in by_target.items():
            tk_pct = 100.0 * st["killed"] / st["total"] if st["total"] else 0.0
            print(
                f"  * {TARGET_FILES[tk]:28s}: {st['killed']:4d}/{st['total']:4d} ({tk_pct:5.1f}%) "
                f"[semantic_fail={st['semantic_fail']}, exception={st['exception']}, timeout={st['timeout']}, survived={st['survived']}]"
            )
    if len(by_op) > 1:
        for op_name, st in by_op.items():
            op_pct = 100.0 * st["killed"] / st["total"] if st["total"] else 0.0
            print(
                f"  - {op_name:15s}: {st['killed']:4d}/{st['total']:4d} ({op_pct:5.1f}%) "
                f"[semantic_fail={st['semantic_fail']}, exception={st['exception']}, timeout={st['timeout']}, survived={st['survived']}]"
            )
    if survived:
        print("\nSurviving / unkilled sites:")
        for r in survived:
            print(f"  [{r['target']:8s}|{r['op']:14s}|{r['outcome']:13s}] L{r['line']:5d} [{r['function']}] {r['code']:28s} | {r['text']}")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "target": args.target,
                    "mode": args.mode,
                    "strict_semantic": args.strict_semantic,
                    "total": total,
                    "killed": killed,
                    "semantic_fail": sem_n,
                    "exception": exc_n,
                    "timeout": tmo_n,
                    "survived": len(survived),
                    "kill_pct": round(pct, 2),
                    "by_target": by_target,
                    "by_operator": by_op,
                    "results": all_results,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    return 0 if pct >= args.min_kill_pct else 1


if __name__ == "__main__":
    sys.exit(main())
