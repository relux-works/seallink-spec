#!/usr/bin/env python3
"""Check the signed revision's two hosted mutation runs. --fetch retrieves pinned attempt 1."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess

DIR = Path(__file__).resolve().parent
SLUG = "relux-works/seallink-spec"
BASE = "fe8cc226fa1f4105bb15206e7299936c70227b0c"
RUNS = (47115690853, 47115707636)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Print fresh JSON from GitHub for these exact run attempts")
    if parser.parse_args().fetch:
        print(json.dumps(fetch(), indent=2))
    else:
        describe(json.loads((DIR / "logs/hosted-gates.json").read_bytes()))
