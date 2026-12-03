#!/usr/bin/env python3
"""Compare public release responses with recorded GitHub asset digests. --fetch uses live HTTPS."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen

DIR = Path(__file__).resolve().parent
AGENT = "SealLink-public-release-audit"
BEACON = re.compile(rb'^\s*<script\b[^>]*\bsrc="https://static\.cloudflareinsights\.com/beacon\.min\.js[^"]*"[^>]*>\s*</script>\s*$')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fetch():
    def one(item):
        version, suffix, client = item
        tag = f"v1.0.0-draft.{version}"
        url = f"https://seallink.org/releases/{tag}/seallink-spec-{tag}.{suffix}"
        row = {"tag": tag, "asset": suffix, "client": client, "url": url}
        if client == "curl":
            proc = subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                                   "--max-time", "20", "--user-agent", AGENT, url], capture_output=True)
            proc.check_returncode()
            data = proc.stdout
        else:
            try:
                with urlopen(Request(url, headers={"User-Agent": AGENT}), timeout=20) as response:
                    data = response.read()
                    row.update(status=response.status, cache_control=response.headers.get("Cache-Control"))
            except HTTPError as failure:
                row["status"] = failure.code
                return row
        row.update(bytes=len(data), sha256=sha(data))
        if suffix == "html":
            lines = data.splitlines(keepends=True)
            additions = [line for line in lines if BEACON.fullmatch(line)]
            row["beacon_lines"] = len(additions)
            row["beacon_bytes"] = sum(map(len, additions))
            row["without_beacon_sha256"] = sha(b"".join(line for line in lines if not BEACON.fullmatch(line)))
        elif suffix == "html.sha256":
            row["declared_sha256"] = data.decode().split()[0]
        return row

    tasks = [(18, "md", "urllib"), (18, "html", "urllib"), (19, "md", "urllib"),
             (19, "html", "urllib"), (19, "html", "curl"), (19, "html.sha256", "urllib")]
    with ThreadPoolExecutor(max_workers=4) as pool:
        return {"observed_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "user_agent": AGENT, "responses": list(pool.map(one, tasks))}


def describe(snapshot):
    responses = {(r["tag"], r["asset"], r["client"]): r for r in snapshot["responses"]}
    print("Observation at", snapshot["observed_utc"], "with the same user agent for both clients.")
    expected = {}
    for version in (18, 19):
        tag = f"v1.0.0-draft.{version}"
        assets = json.loads((DIR / f"logs/published-draft{version}-assets.json").read_bytes())["assets"]
        for ext in ("md", "html"):
            asset = next(item for item in assets if item["name"] == f"seallink-spec-{tag}.{ext}")
            expected[(tag, ext)] = asset["digest"].removeprefix("sha256:")
    for (tag, suffix, client), row in responses.items():
        print(f"{tag} {suffix:12} {client:6}: {row.get('status', 'curl success')}, "
              f"{row.get('bytes', 0)} bytes, {row.get('sha256', 'no asset')}")
    old, current = "v1.0.0-draft.18", "v1.0.0-draft.19"
    assert responses[(old, "html", "urllib")]["status"] == 404
    assert responses[(old, "md", "urllib")]["sha256"] != expected[(old, "md")]
    assert responses[(current, "md", "urllib")]["sha256"] == expected[(current, "md")]
    digest = expected[(current, "html")]
    sidecar = responses[(current, "html.sha256", "urllib")]["declared_sha256"]
    standard = responses[(current, "html", "urllib")]
    other = responses[(current, "html", "curl")]
    assert other["sha256"] == digest == sidecar and standard["sha256"] != digest
    assert standard["beacon_lines"] == 1 and standard["without_beacon_sha256"] == digest
    print(f"Removing the single {standard['beacon_bytes']}-byte Cloudflare Insights script line "
          "restores the exact published HTML digest.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Print fresh measurements as JSON")
    if parser.parse_args().fetch:
        print(json.dumps(fetch(), indent=2))
    else:
        describe(json.loads((DIR / "logs/public-site-observation.json").read_bytes()))
