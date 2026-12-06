"""Resolve every rendered local Markdown link in the pinned Git tree. Requires Pandoc."""
import json
import posixpath
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote, urlsplit

PIN = "945e99c2f0dc4c0b10bc331a743aeabff2cf267f"


def git(*args):
    return subprocess.check_output(["git", *args])


def walk(value):
    if isinstance(value, dict):
        if "t" in value:
            yield value
        yield from walk(value.get("c"))
    elif isinstance(value, list):
        for entry in value:
            yield from walk(entry)


def parse_page(path):
    raw = git("show", f"{PIN}:{path}")
    parsed = subprocess.run(
        ["pandoc", "-f", "gfm+gfm_auto_identifiers", "-t", "json"],
        input=raw, capture_output=True, check=True,
    )
    headings, destinations = set(), []
    for node in walk(json.loads(parsed.stdout)["blocks"]):
        if node["t"] == "Header":
            headings.add(node["c"][1][0])
        elif node["t"] in ("Link", "Image"):
            destinations.append(node["c"][2][0])
        elif node["t"] in ("RawInline", "RawBlock") and node["c"][0] == "html":
            html = node["c"][1]
            headings.update(re.findall(r'\b(?:id|name)=["\']([^"\']+)["\']', html))
            destinations.extend(re.findall(r'\b(?:href|src)=["\']([^"\']+)["\']', html))
    return path, (headings, destinations)


def main():
    files = set(git("ls-tree", "-r", "--name-only", PIN).decode().splitlines())
    dirs = {""}
    for path in files:
        parts = path.split("/")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    with ThreadPoolExecutor(max_workers=4) as pool:
        pages = dict(pool.map(parse_page, sorted(f for f in files if f.endswith(".md"))))
    counts, errors = Counter(), []
    for path, (_, links) in sorted(pages.items()):
        for link in links:
            u = urlsplit(link)
            if u.scheme or u.netloc:
                continue
            counts["local"] += 1
            rel = unquote(u.path)
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(path), rel)) if rel else path
            if rel.startswith("/"):
                dest = rel.lstrip("/")
            if dest == ".":
                dest = ""
            if dest not in files and dest not in dirs:
                errors.append([path, link, "missing target"])
                continue
            if u.fragment:
                counts["fragments"] += 1
                anchor = unquote(u.fragment)
                if dest in dirs:
                    dest = posixpath.join(dest, "README.md")
                if dest in pages and anchor not in pages[dest][0]:
                    errors.append([path, link, "missing heading"])
                elif dest not in pages:
                    if not (re.fullmatch(r"L\d+(-L\d+)?", anchor) and dest in files):
                        errors.append([path, link, "unchecked non-Markdown fragment"])
    print(json.dumps({"markdown_files": len(pages), **counts, "errors": errors}, indent=2))
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
