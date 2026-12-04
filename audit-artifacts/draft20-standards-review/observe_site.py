"""Compare the published site, local signed-tag site build, and release asset digests."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlparse

BASE = "https://seallink.org"
API = "https://api.github.com/repos/relux-works/seallink-spec/releases?per_page=100"
TAG = "v1.0.0-draft.20"
PREFIX = "/releases/" + TAG
PUBLIC_ENDPOINTS = [
    "/decisions/",
    "/decisions/ADR-021-self-describing-0x13-and-0x0c-recovery.html",
    PREFIX + "/schemas/",
    PREFIX + "/conformance/schemas/chainview.schema.json",
    "/conformance/schemas/chainview.schema.json",
]


def fetch(url):
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp, "body")
        hdr = Path(tmp, "headers")
        args = ["curl", "--silent", "--show-error", "--fail", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "4",
                "--retry", "2", "--max-time", "45", "--dump-header", str(hdr),
                "--output", str(raw), "--write-out", "%{url_effective}", url]
        effective = subprocess.check_output(args, text=True)
        blocks = [b for b in hdr.read_text().split("\n\n") if b.startswith("HTTP/")]
        statuses = [int(b.splitlines()[0].split()[1]) for b in blocks]
        headers = dict(line.lower().split(": ", 1) for line in blocks[-1].splitlines()[1:]
                       if ": " in line)
        if urlparse(effective).hostname != urlparse(url).hostname:
            raise ValueError("Unexpected host on redirect: " + effective)
        return raw.read_bytes(), statuses, headers, effective


def digest(data):
    return hashlib.sha256(data).hexdigest()


def observe(path, site, assets):
    filename = path.lstrip("/") + ("index.html" if path.endswith("/") else "")
    local = site / filename
    data, statuses, headers, effective = fetch(BASE + path)
    row = {"path": path, "http": statuses, "final": effective, "bytes": len(data),
           "sha256": digest(data), "local_sha256": digest(local.read_bytes()),
           "equal": data == local.read_bytes(), "content_type": headers.get("content-type"),
           "cache_control": headers.get("cache-control"),
           "access_control_allow_origin": headers.get("access-control-allow-origin")}
    if path.startswith("/releases/") and local.name.startswith("seallink-spec-") and local.suffix in (".md", ".html"):
        row["release_asset_sha256"] = assets.get((local.parent.name, local.name))
        if row["release_asset_sha256"]:
            row["release_asset_equal"] = "sha256:" + row["sha256"] == row["release_asset_sha256"]
        sidecar, side_statuses, _, _ = fetch(BASE + path + ".sha256")
        row["sidecar_http"] = side_statuses
        row["sidecar_equal"] = (sidecar == local.with_suffix(local.suffix + ".sha256").read_bytes()
                                 and sidecar.decode().split() == [row["sha256"], local.name])
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path, help="Output directory of tools/build_site.py")
    args = parser.parse_args()
    site = args.site
    release_docs, *_ = fetch(API)
    assets = {(release["tag_name"], asset["name"]): asset.get("digest")
              for release in json.loads(release_docs) for asset in release["assets"]}
    paths = list(PUBLIC_ENDPOINTS)
    for file in sorted((site / "releases").glob("*/seallink-spec-*")):
        if file.suffix in (".md", ".html"):
            paths.append("/" + file.relative_to(site).as_posix())
    paths.extend("/" + f.relative_to(site).as_posix()
                 for f in sorted((site / PREFIX.lstrip("/") / "schemas").glob("*.schema.json")))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(lambda p: observe(p, site, assets), paths))
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    valid = all(row["equal"] and row["http"][-1] == 200 and row.get("sidecar_equal", True)
                and row.get("release_asset_equal", True) for row in rows)
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
