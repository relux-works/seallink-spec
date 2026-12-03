#!/usr/bin/env python3
"""DOCS PoC: the `v1.0.0-rc1` Go+Rust dual-implementation gate in release.yml (D19-DEC-10C) vs the gate the
governance documents describe.

Claims (each demonstrated mechanically below)
---------------------------------------------
A. UNSATISFIABLE AS CODED.  `.github/workflows/release.yml:73-78` reads `conformance/independent-verification.json`
   from the checked-out *tagged commit* and requires `doc["commit"] == TAG_COMMIT`.  A file inside commit X cannot
   contain X's own hash (hash fixed point), so the only tag class the gate applies to (rc / final) can never pass
   `lint`, and therefore never reaches `publish`.
B. NAME-KEYED, FAIL-OPEN.  The gate fires only for `^v[0-9]+\\.[0-9]+\\.[0-9]+(-rc[0-9]+)?$` (release.yml:69), while
   the workflow accepts any `^v[0-9]+\\.[0-9]+\\.[0-9]+(-[a-z0-9.]+)?$` (release.yml:28).  The project's own tag
   convention puts a dot before the number (`v1.0.0-draft.19`); `v1.0.0-rc.1` passes the first regex, skips the gate
   and is published as an ordinary prerelease.
C. WEAKER THAN DOCUMENTED.  CONFORMANCE.md:64, OPEN-QUESTIONS.md:21 and decisions/ADR-037:29 say the gate requires
   BOTH implementations to pass 100% of all 9 suites "with byte-identical NDJSON" "alongside live two-node nc28.0
   regtest execution (Traces 01-09)".  The coded gate accepts a 5-key self-declaration
   `{tag, commit, implementations:[{language,status}], vector_suite_sha256}`: no NDJSON digests, no trace evidence,
   no per-suite counts.  "NDJSON" is not defined anywhere in vectors/RUNNERS.md, schemas/ or tools/, and the manifest
   has no schema and is not mentioned in CONFORMANCE.md / OPEN-QUESTIONS.md / README.md / floor.json / speclint.

Scenario
--------
The gate's embedded Python is extracted verbatim from release.yml and executed in a throw-away git repository under
a temp dir (never inside the audited repo).
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import textwrap


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)

rel = ".github/workflows/release.yml"
lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()


def lineno(pat: str) -> int:
    rx = re.compile(pat)
    return next(i for i, l in enumerate(lines, 1) if rx.search(l))


n_name = lineno(r'if \[\[ ! "\$\{TAG\}" =~ ')
n_gate = lineno(r'if \[\[ "\$\{TAG\}" =~ \^v\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+\(-rc')
n_py = lineno(r'python3 - "\$\{TAG\}" "\$\{TAG_COMMIT\}"')
n_end = next(i for i in range(n_py + 1, len(lines) + 1) if lines[i - 1].strip() == "PY")
name_rx = re.search(r"=~ (\S+) \]\]", lines[n_name - 1]).group(1)
gate_rx = re.search(r"=~ (\S+) \]\]", lines[n_gate - 1]).group(1)
gate_src = textwrap.dedent("\n".join(lines[n_py:n_end - 1])) + "\n"
print(f"{rel}:{n_name}: accepted release tag names : {name_rx}")
print(f"{rel}:{n_gate}: Go+Rust gate applies only to : {gate_rx}")
print(f"{rel}:{n_py + 1}-{n_end - 1}: embedded gate script ({len(gate_src.splitlines())} lines), key checks:")
for i in range(n_py + 1, n_end):
    if any(k in lines[i - 1] for k in ('doc.get("tag")', "impls[lang]", "vector_suite_sha256", "mp = pathlib")):
        print(f"   {rel}:{i}: {lines[i - 1].strip()[:150]}")

# ---------------------------------------------------------------- B: tag-name coverage
print("\n== B. Which signed tag names reach the gate?")
cands = ["v1.0.0-draft.19", "v1.0.0-rc1", "v1.0.0", "v1.0.0-rc.1", "v1.0.0-rc1.1", "v1.0.0-rc-1", "v1.0.0-pre1",
         "v1.0.0-beta.1", "v1.0.0-final", "v1.0.1-rc.2"]
skipping = []
for t in cands:
    accepted = re.search(name_rx, t) is not None
    gated = re.search(gate_rx, t) is not None
    print(f"   {t:18s} accepted_by_release_workflow={accepted!s:5s} dual_impl_gate_enforced={gated}")
    if accepted and not gated and "draft" not in t:
        skipping.append(t)
print(f"   -> non-draft tag names published WITHOUT the gate: {skipping}")

# ---------------------------------------------------------------- A + C in a throw-away repo
env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_AUTHOR_NAME="poc",
           GIT_AUTHOR_EMAIL="poc@example.invalid", GIT_COMMITTER_NAME="poc", GIT_COMMITTER_EMAIL="poc@example.invalid",
           GIT_AUTHOR_DATE="2026-12-03T00:00:00Z", GIT_COMMITTER_DATE="2026-12-03T00:00:00Z", PYTHONDONTWRITEBYTECODE="1")


def git(cwd, *a) -> str:
    return subprocess.run(["git", *a], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def run_gate(cwd, tag, commit):
    p = subprocess.run([sys.executable, "-", tag, commit], input=gate_src, cwd=cwd, env=env, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip().splitlines()[-1][:170]


with tempfile.TemporaryDirectory(prefix="sl-rc1-gate-") as td:
    w = pathlib.Path(td)
    git(w, "init", "-q", "-b", "main")
    (w / "vectors").mkdir()
    (w / "conformance").mkdir()
    (w / "vectors" / "wire-jcs-and-hashes.json").write_text('{"suite":"stub"}\n')
    suites = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((w / "vectors").glob("*.json"))}
    tag = "v1.0.0-rc1"

    def write_manifest(commit: str) -> None:
        (w / "conformance" / "independent-verification.json").write_text(json.dumps({
            "tag": tag, "commit": commit,
            "implementations": [{"language": "go", "status": "pass"}, {"language": "rust", "status": "pass"}],
            "vector_suite_sha256": suites,
        }, indent=1) + "\n")

    print("\n== A. Can a tagged commit carry a manifest naming its own commit hash?")
    write_manifest("0" * 40)
    git(w, "add", "-A")
    git(w, "commit", "-q", "-m", "rc1 candidate")
    head = git(w, "rev-parse", "HEAD")
    never_equal = True
    for it in range(1, 6):
        write_manifest(head)                       # record the commit we just produced ...
        git(w, "add", "-A")
        git(w, "commit", "-q", "--amend", "-m", "rc1 candidate")
        new_head = git(w, "rev-parse", "HEAD")     # ... which changes the commit hash
        rc, last = run_gate(w, tag, new_head)      # release.yml runs the gate with TAG_COMMIT = tagged HEAD
        print(f"   attempt {it}: manifest.commit={head[:12]}  TAG_COMMIT={new_head[:12]}  gate exit={rc}: {last}")
        never_equal &= (rc != 0 and new_head != head)
        head = new_head

    print("\n== C. What the gate accepts once tag/commit match (hypothetically): a 5-key self-declaration")
    manifest = json.loads((w / "conformance" / "independent-verification.json").read_text())
    rc_ok, last_ok = run_gate(w, tag, manifest["commit"])
    print(f"   manifest keys: {sorted(manifest)}  implementations: {manifest['implementations']}")
    print(f"   gate exit={rc_ok}: {last_ok}")


def count(rel_glob: str, needle: str) -> int:
    tot = 0
    for p in sorted(ROOT.glob(rel_glob)):
        try:
            tot += p.read_text(encoding="utf-8").count(needle)
        except Exception:
            pass
    return tot


def cite(relp: str, pat: str) -> None:
    for i, l in enumerate((ROOT / relp).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, l)
        if m:
            print(f"   {relp}:{i}: ...{l[max(0, m.start() - 150):m.end() + 110]}...")


print("\n== What the governance documents say the gate requires")
cite("CONFORMANCE.md", r"byte-identical NDJSON")
cite("OPEN-QUESTIONS.md", r"byte-identical NDJSON")
cite("decisions/ADR-037-four-stage-maturity-runners-contract-and-cold-observer.md", r"mechanically gated in `release\.yml`")
ndjson_defs = {g: count(g, "NDJSON") for g in ("vectors/RUNNERS.md", "schemas/*.json", "tools/*.py", ".github/workflows/*.yml", "README.md")}
manifest_refs = {g: count(g, "independent-verification") for g in ("CONFORMANCE.md", "OPEN-QUESTIONS.md", "README.md", "vectors/RUNNERS.md", "schemas/*.json", "conformance/floor.json", "tools/*.py")}
gate_text = "\n".join(lines[n_py:n_end - 1])
print(f"   occurrences of 'NDJSON' where an output format would have to be defined: {ndjson_defs}")
print(f"   occurrences of 'independent-verification' outside release.yml/ADR-037:   {manifest_refs}")
print(f"   gate script mentions ndjson/trace/regtest/signature: "
      f"{ {k: (k in gate_text.lower()) for k in ('ndjson', 'trace', 'regtest', 'sig')} }")

# D. the site publication path has no gate at all (manual workflow_dispatch after a failed Release run)
ds_rel = ".github/workflows/deploy-site.yml"
ds = (ROOT / ds_rel).read_text(encoding="utf-8")
ds_lines = ds.splitlines()
wd_line = next(i for i, l in enumerate(ds_lines, 1) if l.strip() == "workflow_dispatch:")
print(f"\n== D. {ds_rel}:{wd_line}: `workflow_dispatch` entry point; occurrences of 'independent-verification' / "
      f"'rc[0-9]' gate in deploy-site.yml: {ds.count('independent-verification')} / {len(re.findall(r'-rc\\[0-9\\]', ds))} "
      f"(a signed rc/final tag can be deployed to seallink.org with live $id schemas without the dual-impl manifest)")

if (never_equal and rc_ok == 0 and skipping and sum(ndjson_defs.values()) == 0 and sum(manifest_refs.values()) == 0
        and not any(k in gate_text.lower() for k in ("ndjson", "trace", "regtest"))):
    print("CONFIRMED: release.yml's rc1 dual-impl gate (a) cannot pass because the in-tree manifest must contain its own "
          "commit hash, (b) is skipped for accepted non-draft tag names such as v1.0.0-rc.1, and (c) checks only a "
          "self-declared status + vector hashes, not the byte-identical-NDJSON / Traces 01-09 conditions stated in "
          "CONFORMANCE.md, OPEN-QUESTIONS.md and ADR-037 (NDJSON format and manifest schema are undefined)")
    sys.exit(0)
print("NOT REPRODUCED: gate behaviour differs from the claim")
sys.exit(1)
