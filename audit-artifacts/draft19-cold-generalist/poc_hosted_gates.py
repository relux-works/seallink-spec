#!/usr/bin/env python3
"""Check both attempts of the pinned CI and Release mutation runs, offline by default."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess

DIR = Path(__file__).resolve().parent
SLUG = "relux-works/seallink-spec"
BASE = "fe8cc226fa1f4105bb15206e7299936c70227b0c"
RUNS = (47115690853, 47115707636)
RETRIED = {47115690853: 144314315865, 47115707636: 144314334963}
SUMMARY = re.compile(r"Mutation audit \[target=(\w+), mode=([\w-]+), strict_semantic=True, "
                     r"vectors_only=(True|False)\].*?: (\d+)/(\d+) killed \(([\d.]+)%\) "
                     r"\| semantic_fail=(\d+), exception=(\d+), timeout=(\d+), not_killed=(\d+)")


def api(endpoint):
    return subprocess.check_output(["gh", "api", "--allow-escape-sequences",
                                    f"repos/{SLUG}/actions/{endpoint}"])


def fetch_job(job):
    out = {k: job[k] for k in ("id", "name", "status", "conclusion", "html_url")}
    if "Mutation Audit" in job["name"]:
        logs = api(f"jobs/{job['id']}/logs").decode("utf-8-sig", "replace")
        lines = [line for line in logs.splitlines() if SUMMARY.search(line)]
        assert len(lines) == 1, (job["id"], len(lines))
        out["result_line"] = lines[0]
    return out


def fetch():
    evidence = []
    for run_id in RUNS:
        path = f"runs/{run_id}/attempts/1"
        run = json.loads(api(path))
        row = {k: run[k] for k in ("id", "name", "head_sha", "html_url", "run_attempt", "status", "conclusion")}
        assert row["head_sha"] == BASE and row["run_attempt"] == 1
        jobs = json.loads(api(path + "/jobs?per_page=100"))
        assert len(jobs["jobs"]) == jobs["total_count"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            row["jobs"] = list(pool.map(fetch_job, jobs["jobs"]))
        evidence.append(row)
    return evidence


def describe(rows):
    assert {row["id"] for row in rows} == set(RUNS)
    for row in rows:
        assert row["head_sha"] == BASE and row["conclusion"] == "failure" and row["run_attempt"] == 1
        totals = {False: [0, 0], True: [0, 0]}
        print(f"{row['name']}  {row['html_url']}  attempt 1  {row['conclusion']}")
        for job in row["jobs"]:
            if "result_line" in job:
                match = SUMMARY.search(job["result_line"])
                assert match
                target, mode, vectors, kills, sites, percent, _, exceptions, timeouts, _ = match.groups()
                total = totals[vectors == "True"]
                total[0] += int(kills)
                total[1] += int(sites)
                if vectors == "True":
                    print(f"  {target:<8} {mode:15} {kills:>4}/{sites:<4} "
                          f"{percent}%  timeouts={timeouts} exceptions={exceptions}  {job['conclusion']}")
                else:
                    assert job["conclusion"] == "success"
            elif job["conclusion"] != "success":
                print(f"  {job['name']}  {job['conclusion']}")
        assert totals[False] == [3955, 3955] and totals[True][1] == 2699
        print(f"  full {totals[False][0]}/{totals[False][1]}, vectors-only {totals[True][0]}/{totals[True][1]}")


def fetch_retries():
    rows = []
    for run_id in RUNS:
        path = f"runs/{run_id}/attempts/2"
        run = json.loads(api(path))
        row = {k: run[k] for k in ("id", "name", "head_sha", "html_url", "run_attempt", "status", "conclusion")}
        assert row["head_sha"] == BASE and row["run_attempt"] == 2
        jobs = json.loads(api(path + "/jobs?per_page=100"))
        assert len(jobs["jobs"]) == jobs["total_count"]
        row["jobs"] = []
        for job in jobs["jobs"]:
            record = {k: job[k] for k in ("id", "name", "status", "conclusion", "html_url")}
            if job["id"] == RETRIED[run_id] and job["status"] == "completed":
                record = fetch_job(job)
            row["jobs"].append(record)
        rows.append(row)
    return {"observed_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "runs": rows}


def describe_retries(first, snapshot):
    print(f"Second attempts observed at {snapshot['observed_utc']}")
    for retry in snapshot["runs"]:
        initial = next(run for run in first if run["id"] == retry["id"])
        assert retry["head_sha"] == BASE and retry["run_attempt"] == 2
        job = next(j for j in retry["jobs"] if j["id"] == RETRIED[retry["id"]])
        print(f"  {retry['name']}: {retry['status']} / {retry['conclusion']}")
        if "result_line" in job:
            results = {j["name"]: j["result_line"] for j in initial["jobs"]
                       if "Vectors-Only" in j["name"]}
            assert job["name"] in results
            results[job["name"]] = job["result_line"]
            counts = [SUMMARY.search(line) for line in results.values()]
            assert all(counts)
            kills = sum(int(m.group(4)) for m in counts)
            sites = sum(int(m.group(5)) for m in counts)
            assert sites == 2699
            print(f"  {job['result_line']}")
            print(f"  Effective four-mode count with the completed retry: {kills}/{sites}")
        for j in retry["jobs"]:
            if "Deploy" in j["name"] or "Publish" in j["name"]:
                print(f"  {j['name']}: {j['status']} / {j['conclusion']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--fetch", action="store_true", help="Print JSON for the first attempts")
    modes.add_argument("--fetch-retries", action="store_true", help="Print JSON for the two second attempts")
    args = parser.parse_args()
    if args.fetch:
        print(json.dumps(fetch(), indent=2))
    elif args.fetch_retries:
        print(json.dumps(fetch_retries(), indent=2))
    else:
        first = json.loads((DIR / "logs/hosted-gates.json").read_bytes())
        describe(first)
        describe_retries(first, json.loads((DIR / "logs/hosted-latest.json").read_bytes()))
