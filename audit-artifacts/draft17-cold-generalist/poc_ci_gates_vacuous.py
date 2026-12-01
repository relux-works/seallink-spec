#!/usr/bin/env python3
"""PoC: the CI gates do not enforce the parity / anti-loosening / evidence properties they advertise.
Copies the repo to a temp dir and applies sabotage that CI claims to prevent, then runs the exact CI commands.
 S1 (SL-ARCH-010 "prose-vs-registry parity", README.md:92; floor.json:2 "prevents ... schema loosening"):
    - registry/refusal-codes.json: SEAL_SPENT & GRANT_CLOSED creates_closure->false/retryable->true,
      LOG_ENTRY_REVOKED creates_closure->true  (contradicts SPEC-06:202 "ALL 8 creates_closure = true codes")
    - SPEC-01:205 seallink-log-fraud/1 max_bytes 262144 -> 2621440 in prose (registry unchanged)
    - delete ALL 4 negative_schema_fixtures (constraints-and-schemas.json)
    - open common.schema.json#/$defs/Outpoint: "type":["object"], "additionalProperties": true
      (closed-schema audit only matches type == "object", tools/speclint.py:1548-1567)
    => `tools/speclint.py --require-jsonschema` still prints PASS, and the wire layer now ADMITs an unknown
       member inside an Outpoint that the baseline refuses with WIRE_MEMBER.
 S2 (live-evidence provenance, traces README:39, release.yml:148 "71 live verdicts ... SHA256SUMS verified"):
    - null every recorded SEAL_SPENT verdict, delete trace_08, set final_tip_height=1 in observed-traces.json,
      regenerate the unsigned same-folder SHA256SUMS
    => `run_traces_regtest.py --self-check` and `sha256sum -c SHA256SUMS` both pass.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_ci_gates_vacuous.py   (~40 s)
"""
import copy, hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]

def sh(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=900)
    return r.returncode, ((r.stdout + r.stderr).strip().splitlines() or [""])[-1]

tmp = Path(tempfile.mkdtemp(prefix="seallink-ci-"))
try:
    r = tmp / "r"
    shutil.copytree(ROOT, r, ignore=shutil.ignore_patterns(".git", "audit-artifacts", "__pycache__"))
    # ---- S1 ----
    p = r / "registry/refusal-codes.json"; d = json.loads(p.read_text())
    for c in d["codes"]:
        if c["code"] in ("SEAL_SPENT", "GRANT_CLOSED"): c["creates_closure"], c["retryable"] = False, True
        if c["code"] == "LOG_ENTRY_REVOKED": c["creates_closure"], c["retryable"] = True, False
    p.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    p = r / "spec/SPEC-01-wire-and-crypto.md"; s = p.read_text()
    assert "`262144` for `seallink-log-fraud/1`" in s
    p.write_text(s.replace("`262144` for `seallink-log-fraud/1`", "`2621440` for `seallink-log-fraud/1`"))
    p = r / "vectors/constraints-and-schemas.json"; d = json.loads(p.read_text()); nneg = len(d["negative_schema_fixtures"])
    d["negative_schema_fixtures"] = []; p.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    p = r / "schemas/common.schema.json"; d = json.loads(p.read_text())
    d["$defs"]["Outpoint"]["type"], d["$defs"]["Outpoint"]["additionalProperties"] = ["object"], True
    p.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
    rc1, tail1 = sh([sys.executable, "-B", "tools/speclint.py", "--require-jsonschema"], r)
    print(f"S1 sabotage (closure flags inverted, prose max_bytes x10, {nneg} negative fixtures deleted, Outpoint opened)")
    print(f"   speclint exit={rc1} | {tail1}")
    probe = ("import json,sys,copy; sys.path.insert(0,'tools'); import seallink_verifier as sv, seallink_ref as sl;"
             "t=json.load(open('vectors/trace-02-guardian-succession-assent.json'));"
             "o=copy.deepcopy(t['name_recovery_positive_traces']['candidate_b2']['object']); o['registration']['x_unknown']=1;"
             "print(sv.Tier1Verifier(require_jsonschema=True).verify_wire_bytes(sl.jcs_encode(o))[0])")
    base_ok = subprocess.run([sys.executable, "-c", probe], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    sab_ok = subprocess.run([sys.executable, "-c", probe], cwd=r, capture_output=True, text=True).stdout.strip()
    print(f"   unknown member inside Outpoint: baseline wire-valid={base_ok}  sabotaged wire-valid={sab_ok}")
    # ---- S2 (fresh copy so S1 schema hashes don't trip artifact_sha256) ----
    r2 = tmp / "r2"
    shutil.copytree(ROOT, r2, ignore=shutil.ignore_patterns(".git", "audit-artifacts", "__pycache__"))
    tr = r2 / "conformance/traces-regtest"; ob = tr / "observed-traces.json"
    d = json.loads(ob.read_text().replace('"SEAL_SPENT"', "null"))
    for k in [k for k in d if k.startswith("trace_08")]: d.pop(k)
    d["final_tip_height"] = 1
    ob.write_text(json.dumps(d, indent=2) + "\n")
    lines = []
    for ln in (tr / "SHA256SUMS").read_text().splitlines():
        h, f = ln.split()
        lines.append(f"{hashlib.sha256((tr / f).read_bytes()).hexdigest()}  {f}")
    (tr / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    rc2, tail2 = sh([sys.executable, "conformance/traces-regtest/run_traces_regtest.py", "--self-check"], r2)
    rc3, tail3 = sh(["sha256sum", "-c", "SHA256SUMS"], tr)
    print("S2 sabotage (SEAL_SPENT verdicts nulled, trace_08 deleted, final_tip_height=1, SHA256SUMS regenerated)")
    print(f"   --self-check exit={rc2} | {tail2}")
    print(f"   sha256sum -c exit={rc3} | {tail3}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
if rc1 == 0 and base_ok == "False" and sab_ok == "True" and rc2 == 0 and rc3 == 0:
    print("\nCONFIRMED: parity, anti-loosening and live-evidence gates pass on sabotaged trees.")
    sys.exit(1)
print("not reproduced")
