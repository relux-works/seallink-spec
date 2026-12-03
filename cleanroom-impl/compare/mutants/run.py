#!/usr/bin/env python3
"""Post-freeze differential. Standard library only. Frozen verifier binaries are inputs."""
import argparse
import collections
import concurrent.futures
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RUST_SHA = "a19f3e96286994c7d11bd5d6e0ec7e0ccdb87b6b"
GO_SHA = "d219b555a47cf21409fae096068132c18b7c9586"
BASE = "fe8cc226fa1f4105bb15206e7299936c70227b0c"
ENGINES = ("rust", "go")
CASES = {"security-conformance", "refusal-coverage-matrix"}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def compact(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def published(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def checked_source(repo, sha, package):
    git(repo, "merge-base", "--is-ancestor", sha, "HEAD")
    impl=f"cleanroom-impl/{package}"
    files=[f"{impl}/src",f"{impl}/Cargo.toml",f"{impl}/Cargo.lock",f"{impl}/tests"] if package=="rust" else [f"{impl}/*.go",f"{impl}/go.mod",f"{impl}/go.sum"]
    if git(repo, "diff", "--name-only", sha, "--", *files):
        raise ValueError(f"tracked executable sources differ from {sha}")


def child(parent, key):
    return parent[int(key)] if isinstance(parent, list) else parent[key]


def apply(doc, spec):
    path = spec["pointer"].lstrip("/").split("/")
    parent = doc
    for segment in path[:-1]:
        parent = child(parent, segment)
    key = int(path[-1]) if isinstance(parent, list) else path[-1]
    present = isinstance(parent, list) or key in parent
    if present != spec["before_present"] or present and parent[key] != spec["before"]:
        raise ValueError(f"baseline value changed at {spec['suite']}{spec['pointer']}")
    parent[key] = spec["after"]


def execute(engine, exe, suite, root):
    args = [str(exe), "--json", "--suite", suite]
    if engine == "rust":
        args += ["--vectors", str(root / "vectors")]
    else:
        args += ["--root", str(root)]
    result = subprocess.run(args, cwd=root, capture_output=True, timeout=300)
    if result.returncode not in (0, 1, 2):
        raise RuntimeError(f"{engine}/{suite} exit {result.returncode}: {result.stderr.decode()[:500]}")
    rows = {}
    for line in result.stdout.splitlines():
        data = json.loads(line)
        if data["suite"] != suite or data["id"] in rows:
            raise ValueError(f"{engine}/{suite} unexpected or duplicate case {data['id']}")
        rows[data["id"]] = data
    if not rows and result.returncode!=2:
        raise ValueError(f"{engine}/{suite} emitted no rows")
    return rows, {"exit_code": result.returncode, "rows": len(rows),
                  "stdout_sha256": digest(result.stdout),
                  "stderr": result.stderr.decode().strip()}


def run_pair(bins, suite, root):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = {e: pool.submit(execute, e, bins[e], suite, root) for e in ENGINES}
        records = {e: f.result() for e, f in futures.items()}
    return ({e: records[e][0] for e in ENGINES},
            {e: records[e][1] for e in ENGINES})


def protocol(engine, row):
    if engine == "go":
        v = row["actual_verdict"]
        return [v, row.get("actual_refusal")] if v != "UNIMPLEMENTED" else None
    actual = row["actual"]
    if isinstance(actual, dict) and "verdict" in actual:
        return [actual["verdict"], actual.get("refusal")]
    return None


def scoped_diagnostic(engine, row, assertion):
    wrapper, field = assertion.split("/")
    if engine == "go":
        what = "content hash" if field == "content_addr" else field
        return row.get("detail") == f"$.{wrapper} {what} mismatch"
    actual = row["actual"]
    if not isinstance(actual, dict):
        return False
    return any(text.startswith("/" + assertion + ": ") for text in actual.get("mismatches", []))


def compare(spec, base, mutant):
    suite = spec["suite"]
    row_id = spec["id"]
    data = {e: {"base": base[e].get(row_id), "mutant": mutant[e].get(row_id)} for e in ENGINES}
    out = {"suite": suite, "id": row_id, "kind": spec["kind"], "pointer": spec["pointer"]}
    if any(v is None for pair in data.values() for v in pair.values()):
        out["comparison"] = "incomparable-missing-row"
        return out, data
    out["suite_status"] = {e: [p["base"]["status"], p["mutant"]["status"]] for e,p in data.items()}
    if suite in CASES:
        actual = {e: [protocol(e, p["base"]), protocol(e, p["mutant"])] for e,p in data.items()}
        out["protocol_before_after"] = actual
        out["comparison_basis"] = "protocol verdict and exact refusal"
        out["comparison"] = ("incomparable-unimplemented" if any(v is None for pair in actual.values() for v in pair)
                             else "same-decision" if actual["rust"][1] == actual["go"][1] else "different-decision")
        out["actual_decision_changed"] = {e: pair[0] != pair[1] for e,pair in actual.items()}
        out["baseline_pair_agrees"] = actual["rust"][0] == actual["go"][0]
        if spec["kind"] == "oracle":
            out["oracle_control"] = {e: pair[0] == pair[1] and out["suite_status"][e] == ["pass","fail"] for e,pair in actual.items()}
    elif "trace_assertion" in spec:
        out["comparison_basis"] = "exact, newly introduced wrapped-object diagnostic"
        ds = {e: [scoped_diagnostic(e, p[phase], spec["trace_assertion"]) for phase in ("base","mutant")] for e,p in data.items()}
        out["target_diagnostic_before_after"] = ds
        out["trace_assertion"] = spec["trace_assertion"]
        detected = {e: pair == [False, True] for e,pair in ds.items()}
        out["comparison"] = ("both-detected" if all(detected.values()) else
                             "different-detection" if any(detected.values()) else "not-demonstrated")
        out["domain_verdict_comparability"] = "trace wrapper assertion only"
    else:
        out["comparison_basis"] = "named direct assertion"
        detected = {e: p["base"]["status"] == "pass" and p["mutant"]["status"] == "fail" for e,p in data.items()}
        out["rust_computed_value_changed"] = data["rust"]["base"]["actual"] != data["rust"]["mutant"]["actual"]
        out["comparison"] = ("both-detected" if all(detected.values()) and out["rust_computed_value_changed"] else
                             "different-detection" if detected["rust"] != detected["go"] else "not-demonstrated")
        out["value_comparability"] = "Go reports the assertion result; raw records retain available evidence"
    return out, data


def save_json(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rust-repo","go-repo","rust-bin","go-bin"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--out", type=Path, default=HERE)
    args=parser.parse_args()
    repos={"rust": args.rust_repo.resolve(), "go": args.go_repo.resolve()}
    bins={"rust": args.rust_bin.resolve(), "go": args.go_bin.resolve()}
    checked_source(repos["rust"], RUST_SHA, "rust")
    checked_source(repos["go"], GO_SHA, "go")
    manifest=json.loads((HERE/"manifest.json").read_text())
    groups=collections.defaultdict(list)
    for entry in manifest:
        groups[entry["suite"]].append(entry)
    output=args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    results=[]; raw=[]; sessions=[]; collateral=[]
    with tempfile.TemporaryDirectory(prefix="seallink-d19-differential-") as tmp:
        root=Path(tmp)
        (root/"vectors").mkdir()
        for directory in ("schemas","registry","conformance","spec","profiles"):
            (root/directory).symlink_to(repos["rust"]/directory, target_is_directory=True)
        for suite, selections in groups.items():
            rel=f"vectors/{suite}.json"
            source=(repos["rust"]/rel).read_bytes()
            if git(repos["rust"],"show",f"{BASE}:{rel}") != source or (repos["go"]/rel).read_bytes() != source:
                raise ValueError(f"incorrect base vector {suite}")
            path=root/rel
            path.write_bytes(source)
            doc=json.loads(source)
            if published(doc) != source:
                raise ValueError(f"cannot reproduce exact fixture serialization for {suite}")
            baseline, base_run=run_pair(bins,suite,root)
            if any(run["exit_code"]==2 for run in base_run.values()):
                raise RuntimeError(f"incomplete pristine execution {suite}")
            sessions.append({"suite":suite,"variant":"pristine","fixture_sha256":digest(source),"engines":base_run})
            for kind in ("input","oracle"):
                edits=[e for e in selections if e["kind"]==kind]
                if not edits:
                    continue
                affected={e["id"] for e in edits}
                if len(affected)!=len(edits):
                    raise ValueError("two mutations to the same case in one variant")
                doc=json.loads(source)
                for edit in edits:
                    apply(doc,edit)
                content=published(doc)
                path.write_bytes(content)
                mutant, run=run_pair(bins,suite,root)
                for e in ENGINES:
                    run[e]["missing_ids"]=sorted(set(baseline[e])-set(mutant[e]))
                    run[e]["extra_ids"]=sorted(set(mutant[e])-set(baseline[e]))
                sessions.append({"suite":suite,"variant":kind,"fixture_sha256":digest(content),"engines":run})
                for engine in ENGINES:
                    for row_id in sorted(set(baseline[engine]) | set(mutant[engine])):
                        if row_id in affected:
                            continue
                        a,b=baseline[engine].get(row_id),mutant[engine].get(row_id)
                        if a is not None and b is not None and a!=b:
                            collateral.append({"suite":suite,"kind":kind,"engine":engine,"id":row_id,"base":a,"mutant":b})
                for edit in edits:
                    report, pair=compare(edit,baseline,mutant)
                    results.append(report)
                    raw.append({"suite":suite,"kind":kind,"id":edit["id"],"pointer":edit["pointer"],"engines":pair})
            print(suite,flush=True)
    save_json(output/"runs.json",{"source":{"rust":RUST_SHA,"go":GO_SHA},"base":BASE,
        "executables_sha256":{e:digest(b.read_bytes()) for e,b in bins.items()},
        "manifest_sha256":digest((HERE/"manifest.json").read_bytes()),"runs":sessions})
    for name, records in [("results.ndjson",results),("collateral.ndjson",collateral)]:
        (output/name).write_text("".join(compact(r)+"\n" for r in records))
    with (output/"raw-targeted.ndjson.gz").open("wb") as fp:
        with gzip.GzipFile(filename="",mode="wb",fileobj=fp,mtime=0) as archive:
            for r in raw:
                archive.write((compact(r)+"\n").encode())
    print(compact(dict(collections.Counter(r["comparison"] for r in results))))
    print(f"{len(collateral)} collateral record changes")

if __name__ == "__main__":
    main()
