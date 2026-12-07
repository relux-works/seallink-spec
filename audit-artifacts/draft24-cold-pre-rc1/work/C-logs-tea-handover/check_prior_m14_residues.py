#!/usr/bin/env python3
"""Prior draft.23 M-14 residues (d)/(e) re-check on draft.24:
 (d) fraud-path strict stop: replay the two fraud strict-stop vectors through a scratch copy of the reference with the
     trailing-predecessor-entry check removed (seallink_verifier.py `# Reject trailing unverified entries`); a vector that
     still refuses does not isolate the rule.
 (e) "deeper ancestor" freeze: report which lineage member the 0x0b(log_seal) in d24-fix05-cold-deeper-ancestor-* scopes.
Run from repo root: venv python -P -s <this file>"""
import json, os, shutil, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import c24lib as L  # noqa: E402
sv = L.sv
M = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/mutants/M8-no-trailing-check"
shutil.rmtree(M, ignore_errors=True)
shutil.copytree(os.path.join(L.REPO, "tools"), os.path.join(M, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
for sub in ("registry", "schemas"):
    shutil.copytree(os.path.join(L.REPO, sub), os.path.join(M, sub))
vf = os.path.join(M, "tools", "seallink_verifier.py"); s = open(vf).read()
a = "        # Reject trailing unverified entries in predecessor_chain (SPEC-05 §6)\n        if idx != len(pred_items):\n            return False, VerifierResult(\"REFUSE\", \"CHAIN_FRAME_INVALID\"), {}\n"
assert s.count(a) == 1; open(vf, "w").write(s.replace(a, ""))
child = r'''
import copy, json, os, sys
m, repo, ids = sys.argv[1], sys.argv[2], sys.argv[3].split(",")
os.environ["SEALLINK_ROOT"] = repo; sys.path.insert(0, os.path.join(m, "tools")); os.chdir(repo)
import build_security_suite as bss, build_refusal_matrix, speclint  # noqa
cs = [c for c in json.load(open("/tmp/claude-1001/s/511564478008/scratchpad/c-slice/log_cases.json")) if c["id"] in ids]
print(json.dumps({c["id"]: list(bss.execute_security_case(copy.deepcopy(c))) for c in cs}))
'''
cp = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/mutants/child_m8.py"; open(cp, "w").write(child)
ids = ["d24-fix04-fraud-path-tea-strict-stop-refuse", "d23-fix05-fraud-on-tea-trailing-pred-chain-refuse", "d23-fix05-tea-trailing-pred-below-tea-refuse"]
r = json.loads(subprocess.run([sys.executable, "-P", "-s", cp, M, L.REPO, ",".join(ids)], capture_output=True, text=True).stdout.strip().splitlines()[-1])
for i in ids:
    print(f"(d) without trailing-entry check: {i:58s} -> {r[i]}")
c = L.load_case("d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse"); inp = c["inputs"]; p = inp["checkpoint"]["payload"]
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=L.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
ch = sv.ChainView(inp["chain"]); rec = ch.get_name_for_registration(p["issuer"]["name"], p["issuer"]["registration"], historical=True)
brks, _ = v._scan_confirmed_0x0b_breaks(rec, ch)
lineage = [p["log_id"]] + [e["checkpoint"]["payload"]["log_id"] for e in inp["predecessor_chain"]]
scopes = []
for b in brks:
    for k, lid in enumerate(lineage):
        hc, ml = v._log_seal_freeze_cutoff({"_compromised_breaks": [b]}, p["issuer"], [lid], ch)
        if hc is not None and ml == lid:
            scopes.append(k)
print(f"(e) d24-fix05-cold-deeper-ancestor-0x0b-freeze-refuse: lineage head->root {[x[:8] for x in lineage]}; freeze scoped to lineage index {scopes} "
      f"({'immediate predecessor (p.predecessor_log_id)' if scopes == [1] else 'other'})")
d_ok = r[ids[0]] == ["REFUSE", "CHAIN_FRAME_INVALID"] and r[ids[1]] == ["REFUSE", "CHAIN_FRAME_INVALID"] and r[ids[2]] == ["ADMIT", None]
print("RESULT: CONFIRMED  fraud-path strict stop and deeper-ancestor freeze remain without an isolating vector" if (d_ok and scopes == [1])
      else "RESULT: NOT-CONFIRMED")
sys.exit(0 if (d_ok and scopes == [1]) else 1)
