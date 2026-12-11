import sys, json, yaml
sys.path.insert(0, sys.argv[1])
from pathlib import Path
import wf_extract as W
ok = True
for wf, job in (("release.yml","rc1_gate"),("deploy-site.yml","build"),("release.yml","lint")):
    p = Path(sys.argv[2]) / ".github/workflows" / wf
    y = yaml.safe_load(p.read_text())
    ysteps = [s for s in y["jobs"][job]["steps"]]
    mine = W.extract_steps(p, job)
    assert [s.get("name") for s in ysteps] == [m["name"] for m in mine], ([s.get("name") for s in ysteps], [m["name"] for m in mine])
    for ys, ms in zip(ysteps, mine):
        yr = ys.get("run")
        if yr is None:
            assert ms["run"] is None
            continue
        if yr != ms["run"]:
            ok = False
            print("MISMATCH", wf, job, ms["name"]); print(repr(yr[:200])); print(repr(ms["run"][:200]))
        yenv = {k: str(v) for k, v in (ys.get("env") or {}).items()}
        if yenv != ms["env"]:
            ok = False; print("ENV MISMATCH", wf, ms["name"], yenv, ms["env"])
    print(wf, job, len(mine), "steps checked")
print("ALL_MATCH" if ok else "MISMATCHES")
