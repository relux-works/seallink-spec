"""Offline audit of draft.20 release gates and canonical NDJSON, from the repository root."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import textwrap

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_TREE = "e54126a4971dd90d70254e125cd8b5ec2e1379c244c20f29782a1103ff5e77fe"
EXPECTED_ROWS = "82ca338f075bd27bc6bea9a7379d6749992d9c061918e27834e1da04ae145c87"


def workflow_body(text, start_pattern, end_line):
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if re.search(start_pattern, line))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "          " + end_line)
    return textwrap.dedent("\n".join(lines[start:end + 1])) + "\n"


def offline_gate_dry_run():
    # Execute only the selected offline workflow blocks, with no network, tags, or writes.
    assert not (ROOT / "conformance/independent-verification.json").exists()
    for name in ("release", "deploy-site"):
        workflow = (ROOT / f".github/workflows/{name}.yml").read_text()
        meta = workflow_body(workflow, r'^          BARE_VER=', "PY")
        gate = workflow_body(workflow, r'^          if \[\[ ! .*?-draft', "fi")
        for tag in ("v1.0.0-draft.20", "v1.0.0-rc1", "v1.0.0-rc.1", "v1.0.0-beta.1", "v1.0.0"):
            for check, script in (("version/schema", meta), ("Go+Rust", gate)):
                proc = subprocess.run(["bash", "-eu", "-c", 'TAG="$1"\n' + script, "check", tag],
                                      cwd=ROOT, capture_output=True, text=True)
                result = (proc.stdout + proc.stderr).strip() or "(draft exemption)"
                print(f"{name} {tag} {check}: exit={proc.returncode} {result}")
                assert proc.returncode == (0 if tag.endswith("draft.20") else 1)


def inventory():
    scopes = ["spec", "profiles", "schemas", "registry", "conformance/schemas",
              "conformance/traces-regtest", "conformance/floor.json", "vectors"]
    # Compute independently from the tagged Git object, not current working files or index.
    paths = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only",
                                     "v1.0.0-draft.20", "--", *scopes], cwd=ROOT)
    digest = hashlib.sha256()
    names = sorted(path for path in paths.split(b"\0") if path)
    for path in names:
        blob = subprocess.check_output(["git", "show", f"v1.0.0-draft.20:{path.decode()}"], cwd=ROOT)
        digest.update(path + b":" + hashlib.sha256(blob).hexdigest().encode() + b"\n")
    assert len(names) == 68 and digest.hexdigest() == EXPECTED_TREE
    assert b"conformance/independent-verification.json" not in names
    print("normative files", len(names), "sha256", digest.hexdigest(), "manifest excluded")
    index = (ROOT / "decisions/README.md").read_text()
    files = sorted((ROOT / "decisions").glob("ADR-*.md"))
    references = re.findall(r'\[ADR-\d+\]\((ADR-[^)]*\.md)\)', index)
    assert sorted(references) == [p.name for p in files]
    locals_checked = 0
    for i, path in enumerate(files, 1):
        data = path.read_text()
        assert f"ADR-{i:03}" in path.name and "## Decision\n" in data
        for target in re.findall(r'\[[^\]\n]*\]\(([^)]+)\)', data):
            rel = target.split("#")[0]
            if rel and "://" not in rel:
                assert (path.parent / rel).exists(), (path.name, target)
                locals_checked += 1
    print("ADR index", len(references), "unique targets", len(set(references)), "resolved local relative paths", locals_checked)


def observe_rows(path):
    raw = path.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines()]
    sha = hashlib.sha256(raw).hexdigest()
    assert len(rows) == 2857 and sha == EXPECTED_ROWS
    print(path.name, sha, "rows", len(rows), "per suite", dict(Counter(r["suite"] for r in rows)))
    matrix = "refusal-coverage-matrix.json"
    cases = json.loads((ROOT / "vectors" / matrix).read_bytes())["cases"]
    observed = [r["id"] for r in rows if r["suite"] == matrix]
    print("matrix cases", len(cases), "declared id", sum("id" in c for c in cases),
          "output ids equal cases[].code", observed == [c["code"] for c in cases])
    print("WIRE_MEMBER in matrix result", next(r for r in rows if r["suite"] == matrix and r["refusal_code"] == "WIRE_MEMBER"))
    print("matrix example rc-wire-member present", "rc-wire-member" in observed)
    empty = [r for r in rows if r["verdict"] == "REFUSE" and not r["refusal_code"]]
    print("REFUSE with empty refusal_code", len(empty), "example", empty[:1])
    path_example = "artifact_and_log_primitives.rfc9162_checkpoints_tree#0"
    print("direct nested id", next(r for r in rows if r["id"] == path_example))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ndjson", type=Path)
    args = parser.parse_args()
    inventory()
    offline_gate_dry_run()
    observe_rows(args.ndjson)
