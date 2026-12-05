#!/usr/bin/env python3
import hashlib, subprocess, sys
bad = []
for n in (3, 4, 5, 6, 7):
    t = f"v1.0.0-draft.{n}"; f = f"seallink-spec-{t}.html"
    gh = subprocess.run(["gh", "api", "-H", "Accept: application/octet-stream", f"repos/relux-works/seallink-spec/releases/assets/{subprocess.run(['gh','api',f'repos/relux-works/seallink-spec/releases/tags/{t}','--jq',f'.assets[]|select(.name==\"{f}\")|.id'],capture_output=True,text=True).stdout.strip()}"], capture_output=True).stdout
    live = subprocess.run(["curl", "-sL", f"https://seallink.org/releases/{t}/{f}"], capture_output=True).stdout
    g, l = hashlib.sha256(gh).hexdigest(), hashlib.sha256(live).hexdigest()
    print(f"{t} gh={g[:16]} ({len(gh)}B) live={l[:16]} ({len(live)}B) {'EQUAL' if g==l else 'DIFFER'}")
    if g != l and gh: bad.append(t)
print("RESULT: CONFIRMED" if bad else "RESULT: NOT-CONFIRMED", f"- live archived HTML differs from GitHub Release asset for {bad}")
sys.exit(0 if bad else 1)
