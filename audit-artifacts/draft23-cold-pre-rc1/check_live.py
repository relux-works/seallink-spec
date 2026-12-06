"""Read public bundle bytes, release metadata and schema IDs. Run from the pinned checkout."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

TARGET = "v1.0.0-draft.23"
SITE = "https://seallink.org"
REPO = "https://github.com/relux-works/seallink-spec"
API = "https://api.github.com/repos/relux-works/seallink-spec/releases"
AGENTS = {
    "curl": "curl/8.7.1",
    "Chrome": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "python-requests": "python-requests/2.32.3",
    "Go-http-client": "Go-http-client/1.1",
    "reqwest": "reqwest/0.12.24",
}
MARKERS = (
    "static.cloudflareinsights.com", "data-cf-beacon", "/cdn-cgi/rum",
    "/cdn-cgi/l/email-protection", "email-decode.min.js", "__cf_email__", "data-cfemail",
)


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get(url, agent=AGENTS["curl"]):
    with tempfile.NamedTemporaryFile() as f:
        response = subprocess.run([
            "curl", "-sS", "-L", "--retry", "3", "--max-time", "60",
            "--proto", "=https", "--proto-redir", "=https", "-A", agent,
            "--output", f.name, "--write-out", "%{http_code}", url,
        ], check=True, capture_output=True, text=True)
        return int(response.stdout), Path(f.name).read_bytes()


def digest(data):
    return sha256(data).hexdigest()


def bundle(task):
    tag, name, asset = task
    site_url = f"{SITE}/releases/{tag}/{name}"
    gh_url = f"{REPO}/releases/download/{tag}/{name}"
    gh_status, gh = get(gh_url)
    site_status, site = get(site_url)
    gh_sha, site_sha = digest(gh), digest(site)
    markers = [m for m in MARKERS if m.encode() in site.lower()] if name.endswith(".html") else []
    good = (gh_status == site_status == 200 and gh == site and
            asset is not None and len(gh) == asset["size"] and
            f"sha256:{gh_sha}" == asset.get("digest"))
    return dict(tag=tag, name=name, site_url=site_url, github_url=gh_url,
                github_status=gh_status, site_status=site_status, github_bytes=len(gh),
                site_bytes=len(site), github_sha256=gh_sha, site_sha256=site_sha,
                github_metadata_digest=asset.get("digest") if asset else None,
                github_metadata_bytes=asset["size"] if asset else None,
                equal=gh == site, html_markers=markers, passed=good)


def schema(path):
    source = path.read_bytes()
    url = json.loads(source)["$id"]
    assert url.startswith(f"{SITE}/releases/{TARGET}/")
    status, remote = get(url)
    return dict(path=str(path), id=url, status=status, bytes=len(remote),
                live_sha256=digest(remote), local_sha256=digest(source),
                passed=status == 200 and remote == source)


def user_agent(task):
    label, url = task
    status, response = get(url, AGENTS[label])
    return dict(agent=label, url=url, status=status, bytes=len(response),
                sha256=digest(response), passed=status == 200)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    started = stamp()
    status, raw = get(API + "?per_page=100")
    assert status == 200
    releases = {r["tag_name"]: r for r in json.loads(raw)}
    target = releases[TARGET]
    tasklist = []
    for n in range(2, 24):
        tag = f"v1.0.0-draft.{n}"
        assets = {a["name"]: a for a in releases.get(tag, {}).get("assets", [])}
        extensions = ["md"] if n == 2 else ["md", "html"]
        if n == 23:
            extensions += ["md.sha256", "html.sha256"]
        for ext in extensions:
            name = f"seallink-spec-{tag}.{ext}"
            tasklist.append((tag, name, assets.get(name)))
    schemas = sorted(Path("schemas").glob("*.schema.json")) + sorted(
        Path("conformance/schemas").glob("*.schema.json"))
    assert len(schemas) == 17
    urls = [SITE + "/", target["html_url"]] + [
        f"{SITE}/releases/{TARGET}/seallink-spec-{TARGET}.{ext}" for ext in ("md", "html")]
    with ThreadPoolExecutor(max_workers=6) as pool:
        bundles = list(pool.map(bundle, tasklist))
        ids = list(pool.map(schema, schemas))
        agents = list(pool.map(user_agent, [(a, u) for a in AGENTS for u in urls]))
    site_hashes = {b["site_url"]: b["github_sha256"] for b in bundles if b["tag"] == TARGET}
    for result in agents:
        if result["url"] in site_hashes:
            result["equals_release"] = (result["sha256"] == site_hashes[result["url"]])
            result["passed"] &= result["equals_release"]
    passed = (target["immutable"] is True and not target["draft"] and
              not any(b["html_markers"] for b in bundles if b["tag"] == TARGET) and
              all(e["passed"] for e in bundles + ids + agents))
    output = dict(started_utc=started, ended_utc=stamp(), source_api=API + "?per_page=100",
                  target={key: target[key] for key in (
                      "html_url", "tag_name", "id", "published_at", "immutable", "draft", "prerelease")},
                  agent_headers=AGENTS, checked_markers=MARKERS,
                  bundles=bundles, schemas=ids, user_agents=agents, passed=passed)
    args.output.write_text(json.dumps(output, indent=2) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
