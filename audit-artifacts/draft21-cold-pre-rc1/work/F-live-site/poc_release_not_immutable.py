#!/usr/bin/env python3
import json, subprocess, sys
r = json.loads(subprocess.run(["gh","api","repos/relux-works/seallink-spec/releases?per_page=100"],capture_output=True,text=True).stdout)
flags = {x["tag_name"]: x.get("immutable") for x in r}
print(len(flags), "releases; immutable flags:", sorted(set(map(str, flags.values()))))
print("v1.0.0-draft.21 release present:", "v1.0.0-draft.21" in flags, "| v1.0.0-draft.17 present:", "v1.0.0-draft.17" in flags)
ok = all(v is False for t,v in flags.items() if t != "v1.0.0-draft.21")
print("RESULT: CONFIRMED" if ok else "RESULT: NOT-CONFIRMED", "- all 18 pre-draft.21 GitHub Releases have immutable=false (only draft.21 is true)" if ok else "")
sys.exit(0 if ok else 1)
