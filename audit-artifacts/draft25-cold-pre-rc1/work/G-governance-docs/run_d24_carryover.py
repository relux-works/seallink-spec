#!/usr/bin/env python3
"""Re-run the draft.24 slice-G PoCs against draft.25 (carry-over status).
Copies the d24 scripts into a temp dir, rewrites the single path that changed (vectors/security-conformance.json was split
into 3 shards -> a temp combined one-case-per-line file with identical case objects) and the d24 version label used by
poc_maturity_header_freeze.py, then runs each with cwd = checkout. Every log goes to <outdir>/d24_rerun/<name>.log.
Usage: python -P -s run_d24_carryover.py [<checkout>] [<d24 G work dir>] [<outdir>]"""
import json, os, shutil, subprocess, sys, tempfile
ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d25-cold-1fd89b-g")
D24 = sys.argv[2] if len(sys.argv) > 2 else "/tmp/claude-1001/s/813929563205/scratchpad/d24art/audit-artifacts/draft24-cold-pre-rc1/work/G-governance-docs"
OUTD = sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(os.path.abspath(__file__))
POCS = ["poc_session_halt_checkpoint_debit", "poc_adr_decision_d24", "poc_statement_head_crossclass", "poc_conformance41_codespans",
        "poc_maturity_header_freeze", "poc_guide01_promotion_text", "poc_cleanroom_allowlist", "poc_published_claims_d24", "poc_changelog_r23_traceability"]
tmp = tempfile.mkdtemp(prefix="g-d24rerun-")
try:
    comb = os.path.join(tmp, "security-combined.json"); first = True
    with open(comb, "w", encoding="utf-8") as fh:
        fh.write('{\n  "suite": "security-conformance-combined",\n  "cases": [\n')
        for n in ["01-wire-identity-origin", "02-logs-contracts-spv", "03-grants-sessions-modules"]:
            for c in json.load(open(f"{ROOT}/vectors/security-conformance-{n}.json", encoding="utf-8"))["cases"]:
                fh.write(("" if first else ",\n") + "    " + json.dumps(c, separators=(",", ":"), sort_keys=True, ensure_ascii=False)); first = False
        fh.write("\n  ]\n}\n")
    for f in os.listdir(D24):
        if f.endswith(".py"):
            s = open(os.path.join(D24, f), encoding="utf-8").read().replace('"vectors/security-conformance.json"', json.dumps(comb))
            if f == "poc_maturity_header_freeze.py": s = s.replace('bare = "1.0.0-draft.24"', 'bare = "1.0.0-draft.25"')
            open(os.path.join(tmp, f), "w", encoding="utf-8").write(s)
    os.makedirs(os.path.join(OUTD, "d24_rerun"), exist_ok=True)
    for p in POCS:
        r = subprocess.run([sys.executable, "-P", "-s", "-B", os.path.join(tmp, p + ".py")], cwd=ROOT, capture_output=True, text=True, timeout=900)
        open(os.path.join(OUTD, "d24_rerun", p + ".log"), "w", encoding="utf-8").write(r.stdout + r.stderr)
        last = (r.stdout.strip().split("\n") or [""])[-1]
        print(f"{p}: exit={r.returncode} :: {last[:300]}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
