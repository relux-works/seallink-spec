#!/usr/bin/env python3
"""Inspect the tagged release DAG and demonstrate the Git content-hash dependency locally."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def git_object(kind, body):
    header = kind.encode() + b" " + str(len(body)).encode() + bytes([0])
    return hashlib.sha1(header + body).digest()


def commit_with_manifest(claim):
    manifest = json.dumps({"commit": claim}, sort_keys=True).encode()
    blob = git_object("blob", manifest)
    inside = git_object("tree", b"100644 independent-verification.json" + bytes([0]) + blob)
    tree = git_object("tree", b"40000 conformance" + bytes([0]) + inside)
    identity = "audit <audit@example.invalid> 1700000000 +0000"
    body = f"tree {tree.hex()}\nauthor {identity}\ncommitter {identity}\n\nexample\n".encode()
    digest = git_object("commit", body).hex()
    native = subprocess.check_output(["git", "hash-object", "-t", "commit", "--stdin"],
                                     input=body, cwd=ROOT).decode().strip()
    assert native == digest
    return digest


def main():
    source = (ROOT / ".github/workflows/release.yml").read_text()
    deploy = (ROOT / ".github/workflows/deploy-site.yml").read_text()
    assert 'git checkout --detach "${TAG_COMMIT}"' in source
    assert 'pathlib.Path("conformance/independent-verification.json")' in source
    assert 'doc.get("commit") != commit' in source
    claim = "0" * 40
    for _ in range(3):
        actual = commit_with_manifest(claim)
        assert actual != claim
        print(f"manifest value {claim} -> commit containing it {actual}")
        claim = actual
    gate = source.split('mp = pathlib.Path("conformance/independent-verification.json")', 1)[1].split('          PY', 1)[0]
    print("RC gate checks manifest tag, containing commit, language statuses and input suite digests.")
    assert 'vector_suite_sha256' in gate and 'get("status") != "pass"' in gate
    assert "ndjson" not in gate.lower() and "signature" not in gate.lower()
    job = source.split("\n  deploy_site:", 1)[1]
    dependencies = re.search(r"^    needs: \[([^\]]+)\]", job, re.M).group(1)
    assert "lint" not in dependencies and "needs.lint.outputs.tag_commit" in job
    assert '[[ -n "${INPUT_TAG_COMMIT}" &&' in deploy
    print(f"deploy_site direct needs=[{dependencies}], reads needs.lint.outputs.tag_commit.")
    print("Called workflow makes comparison conditional on a nonempty input.")
    deploy_log = (Path(__file__).resolve().parent / "logs/deployment-input.log").read_text()
    assert re.search(r"INPUT_VERSION: v1\.0\.0-draft\.19$", deploy_log, re.M)
    assert re.search(r"INPUT_TAG_COMMIT:[ \t]*$", deploy_log, re.M)
    print("Published deployment job recorded a version and an empty INPUT_TAG_COMMIT.")
    contract = (ROOT / "vectors/RUNNERS.md").read_text()
    gate_doc = (ROOT / "CONFORMANCE.md").read_text()
    schema = json.loads((ROOT / "schemas/runner-contract.schema.json").read_bytes())
    assert "byte-identical NDJSON" in gate_doc and "ndjson" not in contract.lower()
    inputs = [branch["$ref"].split("/")[-1] for branch in schema["oneOf"]]
    assert inputs == ["RefusalMatrixDocument", "SecurityConformanceDocument"]
    print("Runner-contract root accepts the two input documents:", ", ".join(inputs))


if __name__ == "__main__":
    main()
