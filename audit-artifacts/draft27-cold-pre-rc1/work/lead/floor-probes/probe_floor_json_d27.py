#!/usr/bin/env python3
"""Fail-closed probes for conformance/floor.json in BOTH tools/speclint.py and tools/mutation_audit.py.

Usage: probe_floor_json_d27.py --src <clean checkout at v1.0.0-draft.27> --work <scratch dir> --py <python>
Creates hardlinked copies of the tree (cp -al), replaces conformance/floor.json with a mutated variant
(new inode, the original is never modified), then runs:
  * mutation_audit.py --target all --mode all --list-sites   (loads floor.json before listing)
  * speclint.py --strict --require-jsonschema --vectors-only (floor check at step 8b)
Expected: every malformed variant -> non-zero exit with a floor.json error; the control variant -> exit 0.
"""
import argparse, json, os, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

ap = argparse.ArgumentParser()
ap.add_argument("--src", required=True)
ap.add_argument("--work", required=True)
ap.add_argument("--py", required=True)
ap.add_argument("--jobs", type=int, default=3)
ap.add_argument("--skip-speclint", action="store_true")
a = ap.parse_args()

orig = open(os.path.join(a.src, "conformance/floor.json"), encoding="utf-8").read()
doc = json.loads(orig)

def dumps(d):
    return json.dumps(d, indent=2) + "\n"

variants = {}
variants["control-unchanged"] = (orig, 0)
# duplicate top-level key (textual: second "min_schemas")
variants["dup-top-key"] = (orig.replace('"min_schemas": 15,', '"min_schemas": 15,\n  "min_schemas": 0,', 1), 1)
# duplicate nested key inside mutation_min_sites.verifier
variants["dup-nested-key"] = (orig.replace('"logic": 1378', '"logic": 1378,\n      "logic": 0', 1), 1)
d = json.loads(orig); d["extra_top"] = 1
variants["unknown-top-key"] = (dumps(d), 1)
d = json.loads(orig); d["mutation_min_kill_pct"]["vectors_only"]["verifier"]["extra-mode"] = 1.0
variants["unknown-nested-vo-mode"] = (dumps(d), 1)
d = json.loads(orig); d["mutation_min_sites"]["adapter"]["wrong-code"] = 1
variants["unknown-nested-adapter-op"] = (dumps(d), 1)
d = json.loads(orig); d["mutation_min_kill_pct"]["vectors_only"]["extra_target"] = {"all": 1.0}
variants["unknown-nested-vo-target"] = (dumps(d), 1)
variants["top-level-empty-array"] = ("[]\n", 1)
variants["top-level-empty-object"] = ("{}\n", 1)
d = json.loads(orig); d["required_vector_suites"] = []
variants["empty-required-suites"] = (dumps(d), 1)
# Informational (not fail-closed by design): a LOWERED floor value is schema-valid
d = json.loads(orig); d["mutation_min_kill_pct"]["vectors_only"]["verifier"]["all"] = 0.0; d["min_security_cases"] = 1
variants["lowered-floor-informational"] = (dumps(d), None)

checks = []
for name, (text, expect) in variants.items():
    checks.append((name, text, expect))

def mk_copy(name, text):
    dst = os.path.join(a.work, name)
    if os.path.exists(dst):
        shutil.rmtree(dst)
    subprocess.run(["cp", "-al", a.src, dst], check=True)
    g = os.path.join(dst, ".git")
    if os.path.lexists(g):
        os.remove(g) if os.path.isfile(g) else shutil.rmtree(g)
    fp = os.path.join(dst, "conformance/floor.json")
    os.remove(fp)  # break the hardlink; never touch the source inode
    with open(fp, "w", encoding="utf-8") as f:
        f.write(text)
    return dst

def run(name, text, expect):
    dst = mk_copy(name, text)
    env = dict(os.environ, PYTHONHASHSEED="1")
    env.pop("SEALLINK_ROOT", None)
    t0 = time.time()
    ma = subprocess.run([a.py, "-I", "tools/mutation_audit.py", "--target", "all", "--mode", "all", "--list-sites"],
                        cwd=dst, env=env, capture_output=True, text=True)
    res = {"variant": name, "expect_fail": expect,
           "mutation_audit_rc": ma.returncode,
           "mutation_audit_tail": (ma.stdout + ma.stderr).strip().splitlines()[-3:]}
    if not a.skip_speclint:
        sl = subprocess.run([a.py, "-P", "-s", "tools/speclint.py", "--strict", "--require-jsonschema", "--vectors-only"],
                            cwd=dst, env=env, capture_output=True, text=True)
        out = (sl.stdout + sl.stderr)
        res["speclint_rc"] = sl.returncode
        res["speclint_floor_lines"] = [l for l in out.splitlines() if "floor.json" in l][:4]
        res["speclint_tail"] = out.strip().splitlines()[-2:]
    res["secs"] = round(time.time() - t0, 1)
    shutil.rmtree(dst)
    return res

with ThreadPoolExecutor(max_workers=a.jobs) as ex:
    results = list(ex.map(lambda c: run(*c), checks))

ok_all = True
for r in results:
    exp = r["expect_fail"]
    if exp is None:
        verdict = "INFO"
    else:
        rcs = [r["mutation_audit_rc"]] + ([r["speclint_rc"]] if "speclint_rc" in r else [])
        good = all(rc != 0 for rc in rcs) if exp else all(rc == 0 for rc in rcs)
        verdict = "OK" if good else "UNEXPECTED"
        ok_all &= good
    r["verdict"] = verdict
    print(json.dumps(r))
print("RESULT:", "ALL-EXPECTED" if ok_all else "UNEXPECTED-OUTCOME")
