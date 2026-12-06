#!/usr/bin/env python3
"""Extract artifact-notarization + tier2/name-related cases from vectors/security-conformance.json
and namecoin_prefix_scripts from ledger-scripts-and-opreturn.json into compact JSON files in this
work dir (parse the 95 MB file once). Clean-room: reads only vectors/*.json."""
import json, sys, os, collections, gzip
W = os.path.dirname(os.path.abspath(__file__))
sc = json.load(open("vectors/security-conformance.json"))
print("top-level keys:", list(sc.keys())[:20] if isinstance(sc, dict) else type(sc))
cases = sc["cases"] if isinstance(sc, dict) and "cases" in sc else sc
print("n cases:", len(cases))
mods = collections.Counter(c.get("module") for c in cases)
print("modules:", dict(mods))
runners = collections.Counter((c.get("module"), c.get("runner") or c.get("entrypoint")) for c in cases)
for k, v in sorted(runners.items(), key=lambda x: -x[1])[:60]:
    print("  ", k, v)
art = [c for c in cases if c.get("module") == "artifact-notarization"]
with gzip.open(os.path.join(W, "artifact_cases.json.gz"), "wt") as f:
    json.dump(art, f)
# also any case (any module) whose runner is tier2/ticket/name_resolve
keyset = collections.Counter()
for c in cases[:3]:
    keyset.update(c.keys())
print("case keys sample:", keyset)
nr = [c for c in cases if (c.get("runner") or "") in ("name_resolve",)]
with gzip.open(os.path.join(W, "name_resolve_cases.json.gz"), "wt") as f:
    json.dump(nr, f)
print("artifact cases:", len(art), "name_resolve cases:", len(nr))
