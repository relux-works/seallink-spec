#!/usr/bin/env python3
"""PoC: the `revocable` lifecycle of seallink-credential/1 and seallink-notary/1 (SPEC-05 §4.1, §5.2)
has ZERO positive (ADMIT) conformance vectors.  Every revocable case in vectors/*.json is a REFUSE.
Proof: copy the repo to a temp dir, make Tier1Verifier refuse EVERY valid, unspent revocable credential
and revocable notary act (right after the seal is verified unspent), then run the exact CI gate
`tools/speclint.py --require-jsonschema`.  It still prints "PASS: 0 errors".  A clean-room port that
never admits a revocable credential/act therefore passes 100% of vectors, and the mutation audit
(which only mutates toward false-ADMIT) cannot detect such false-REFUSE regressions either.
Run: python3 audit-artifacts/draft17-cold-generalist/poc_revocable_lifecycle_untested.py   (~35 s)
"""
import glob, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]

# 1) Static census: every revocable credential/notary occurrence in every vector suite.
def has_revocable(o):
    if isinstance(o, dict):
        if o.get("type") in ("seallink-credential/1", "seallink-notary/1") and o.get("lifecycle") == "revocable":
            return True
        return any(has_revocable(v) for v in o.values())
    if isinstance(o, list):
        return any(has_revocable(v) for v in o)
    return False
verdicts = []
for f in sorted(glob.glob(str(ROOT / "vectors/*.json"))):
    d = json.loads(Path(f).read_text())
    for c in d.get("cases", []):
        if has_revocable(c):
            verdicts.append((Path(f).name, c.get("id") or c.get("code"), c.get("expected_verdict", "REFUSE")))
print(f"revocable credential/notary vector cases: {len(verdicts)}; ADMIT among them: "
      f"{sum(v[2] != 'REFUSE' for v in verdicts)}")

# 2) Dynamic proof on a scratch copy.
tmp = Path(tempfile.mkdtemp(prefix="seallink-revocable-"))
try:
    shutil.copytree(ROOT, tmp / "r", ignore=shutil.ignore_patterns(".git", "audit-artifacts", "__pycache__"))
    p = tmp / "r/tools/seallink_verifier.py"
    s = p.read_text()
    anchor_c = ('            _, serr, _ = self.evaluate_seal(\n'
                '                seal, chain, required_depth=self.operator_min_depth, journal=journal, subject_id=cred_id, subject_kind="credential"\n'
                '            )\n            if serr:\n                return VerifierResult("REFUSE", serr)\n')
    anchor_n = anchor_c.replace("subject_id=cred_id", "subject_id=act_id")
    assert s.count(anchor_c) == 1 and s.count(anchor_n) == 1
    sab = '            return VerifierResult("REFUSE", "SEAL_UNAVAILABLE")  # SABOTAGE\n'
    s = s.replace(anchor_c, anchor_c + sab).replace(anchor_n, anchor_n + sab)
    p.write_text(s)
    r = subprocess.run([sys.executable, "-B", "tools/speclint.py", "--require-jsonschema"], cwd=tmp / "r",
                       capture_output=True, text=True, timeout=600)
    tail = (r.stdout + r.stderr).strip().splitlines()[-1]
    print("sabotaged verifier (refuses all valid revocable creds/acts) -> speclint exit", r.returncode, "|", tail)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
if verdicts and all(v[2] == "REFUSE" for v in verdicts) and r.returncode == 0:
    print("\nCONFIRMED: revocable credential & notary-act admission is not pinned by any conformance vector.")
    sys.exit(1)
print("not reproduced")
