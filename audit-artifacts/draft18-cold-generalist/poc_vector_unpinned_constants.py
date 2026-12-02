#!/usr/bin/env python3
"""PoC (TOOL-02b): decided/normative numeric boundaries that the published vectors do not pin.

For each probe, a temp copy of the repository gets ONE numeric constant in tools/seallink_verifier.py nudged by +-1 and
is then run against the PUBLISHED-ARTIFACT oracle only (speclint.verify_all_vectors + speclint.verify_jsonschema:
all 9 vector suites incl. traces, matrix, 1762 security cases, schema fixtures) - i.e. what a clean-room implementation
is judged by - WITHOUT the reference files' private self_test() suites. "SURVIVED" = an implementation using the nudged
constant passes 100% of the vectors. A control probe (must be killed) proves the oracle is live.

Run from repo root (takes a few minutes; uses 3 processes):
    python3 audit-artifacts/draft18-cold-generalist/poc_vector_unpinned_constants.py
"""
import concurrent.futures, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VER = "tools/seallink_verifier.py"
PROBES = [  # (line, unique needle on that line, old token, new token, meaning, control?)
    (1545, "recency_k: int = 432", "432", "431", "K = 432 (decided, OQ-012): lower side", True),
    (1545, "recency_k: int = 432", "432", "433", "K = 432 (decided, OQ-012): upper side", False),
    (9679, "recent_times[-11:]", "11", "10", "Tier-2 header MTP(11) window -> MTP(10)", False),
    (9679, "recent_times[-11:]", "11", "12", "Tier-2 header MTP(11) window -> MTP(12)", False),
    (6898, "> 259200", "259200", "259201", "assent max lifetime 72 h (259200 s) upper side", False),
    (4503, "max(144, ", "144", "143", "name_recovery minimum delay 144 blocks", False),
    (5513, "max(144, ", "144", "143", "0x13 voluntary-rebind minimum delay 144 blocks", False),
    (2641, "max_bytes=520", "520", "521", "520-byte name-value budget (SL-IDEN-002) in resolve_name", False),
    (4899, "len(seen_status_ops) == 257", "257", "258", "max_spend_hops = 257 walk bound (status spine)", False),
]

ORACLE = r'''
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root / "tools"))
import speclint as sp
vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((root / "vectors").glob("*.json"))}
codes = {c["code"] for c in json.loads((root / "registry/refusal-codes.json").read_text())["codes"]}
errs = []
try:
    sp.verify_all_vectors(vecs, codes, True, errs, fail_fast=True)
    if not errs:
        schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((root / "schemas").glob("*.schema.json"))}
        sp.verify_jsonschema(schemas, vecs, True, errs, [])
except Exception as exc:  # a crash on a published vector also counts as detection
    errs.append(f"{type(exc).__name__}: {exc}")
print(json.dumps(errs[:1]))
'''

def run_probe(probe):
    line_no, needle, old, new, meaning, control = probe
    with tempfile.TemporaryDirectory(prefix="seallink-constprobe-") as d:
        dst = Path(d) / "repo"
        for sub in ("tools", "schemas", "registry", "vectors", "conformance"):
            shutil.copytree(ROOT / sub, dst / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        lines = (dst / VER).read_text(encoding="utf-8").split("\n")
        ln = lines[line_no - 1]
        assert ln.count(needle) == 1, (line_no, needle, ln)
        c0 = ln.index(needle) + needle.index(old)
        lines[line_no - 1] = ln[:c0] + new + ln[c0 + len(old):]
        (dst / VER).write_text("\n".join(lines), encoding="utf-8")
        (Path(d) / "oracle.py").write_text(ORACLE, encoding="utf-8")
        p = subprocess.run([sys.executable, "-B", str(Path(d) / "oracle.py"), str(dst)], capture_output=True, text=True, timeout=900)
        try:
            errs = json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            errs = [f"oracle crashed: {p.stderr.strip()[-200:]}"]
        return probe, errs

if __name__ == "__main__":
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(run_probe, PROBES))
    survivors, control_ok = [], True
    for (line_no, needle, old, new, meaning, control), errs in results:
        status = "KILLED  " if errs else "SURVIVED"
        print(f"[{status}] {VER}:{line_no} {old}->{new}  ({meaning}){'  [control]' if control else ''}")
        if errs:
            print(f"           first failing published check: {errs[0][:120]}")
        if control and not errs:
            control_ok = False
        if not control and not errs:
            survivors.append(meaning)
    if control_ok and survivors:
        print(f"CONFIRMED: {len(survivors)} normative numeric boundaries are not pinned by any published vector: {survivors}")
        sys.exit(0)
    print("NOT REPRODUCED"); sys.exit(1)
