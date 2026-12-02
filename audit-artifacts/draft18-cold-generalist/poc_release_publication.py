#!/usr/bin/env python3
"""Offline checks of release labeling, archive contents and workflow inputs. Nothing is published."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
BASE = "4522c4baa63ca309034258e32f49db1fb4e2ef15"


def run(*cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                          check=True, capture_output=True, text=True).stdout


def gates():
    workflows = ROOT / ".github/workflows"
    pattern = re.compile(r"^(  [\w-]+):$", re.MULTILINE)
    release = (workflows / "release.yml").read_text()
    jobs = release.split("\njobs:\n", 1)[1]
    start = jobs.index("  publish:\n")
    for line in jobs[start:].splitlines():
        if line.lstrip().startswith("needs:"):
            print("publish", line.strip())
            break
    print("release jobs =", [name.strip() for name in pattern.findall(jobs)])
    deploy_call = jobs.split("  deploy_site:", 1)[1]
    passed = deploy_call.split("    with:\n", 1)[1].split("    secrets:", 1)[0]
    fields = [line.strip().split(":", 1)[0] for line in passed.splitlines() if line.strip()]
    print("deployment inputs passed by published release =", fields)
    rust_go_tools = ("cargo", "rustc", "rustup", "go test", "go run", "go build")
    for name in ("ci", "release", "deploy-site"):
        workflow = (workflows / (name + ".yml")).read_text()
        print(name, "Rust/Go runner commands =", [tool for tool in rust_go_tools if tool in workflow])
        print(name, "seeds/generator tokens =", [token for token in ("PYTHONHASHSEED", "gen_vectors.py") if token in workflow])
    lint = (ROOT / "tools/speclint.py").read_text()
    print("speclint seeds/generator tokens =", [token for token in ("PYTHONHASHSEED", "gen_vectors") if token in lint])
    print("source commit =", run("git", "rev-parse", BASE).strip())
    print("source tree =", run("git", "rev-parse", BASE + "^{tree}").strip())


def publication():
    tag = "v" + json.loads((ROOT / "registry/object-types.json").read_text())["version"]
    trial = "v1.0.0-rc1"
    with tempfile.TemporaryDirectory() as temp:
        scratch = Path(temp)
        site = scratch / "site"
        output = run(sys.executable, "-B", "tools/build_site.py", "--root", str(ROOT),
                     "--version", trial, "--archive-tags", "none", "--out", str(site))
        print("local rc-labeled build exit = 0")
        released = site / "releases" / trial
        schemas = sorted(released.glob("**/*.schema.json"))
        mismatches = []
        for schema in schemas:
            sid = json.loads(schema.read_text())["$id"]
            if urlsplit(sid).path != "/" + schema.relative_to(site).as_posix():
                mismatches.append((schema, sid))
        print(f"schemas whose $id names a different release = {len(mismatches)}/{len(schemas)}")
        example, sid = mismatches[0] if mismatches else (None, "")
        if example:
            print("example emitted path =", example.relative_to(site))
            print("example $id =", sid)
        print("markdown title =", next(released.glob("*.md")).read_text().splitlines()[0])
        print("archived file control = same source tree via offline, temporary Git ref")
        history = scratch / "history"
        run("git", "clone", "--quiet", "--shared", "--no-tags", "--no-checkout", str(ROOT), str(history))
        run("git", "branch", tag, BASE, cwd=history)
        modspec = importlib.util.spec_from_file_location("site_builder", ROOT / "tools/build_site.py")
        builder = importlib.util.module_from_spec(modspec)
        modspec.loader.exec_module(builder)
        archived = scratch / "archived"
        builder._extract_archived_release(tag, archived, root=history)
        for item in ("vectors/RUNNERS.md", "conformance/schemas/chainview.schema.json"):
            before = released / item
            after = archived / "releases" / tag / item
            print(f"{item}: current={before.is_file()} archived={after.is_file()}")
        for suffix in ("md", "md.sha256", "html", "html.sha256"):
            before = released / f"seallink-spec-{trial}.{suffix}"
            after = archived / "releases" / tag / f"seallink-spec-{tag}.{suffix}"
            print(f"single-file {suffix}: current={before.is_file()} archived={after.is_file()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("check", choices=("gates", "publication", "all"), default="all", nargs="?")
    args = parser.parse_args()
    if args.check in ("gates", "all"):
        gates()
    if args.check in ("publication", "all"):
        publication()


if __name__ == "__main__":
    main()
