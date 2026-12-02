import json, sys
from pathlib import Path
repo = Path(sys.argv[1])
P = [
 ("ref","tools/seallink_ref.py",1367,"if next_depth > 16","16",["15","17"],"FIDO2 CBOR container depth 16 (SPEC-01 §4.1)"),
 ("ref","tools/seallink_ref.py",1588,"if lex_depth > 16","16",["15","17"],"FIDO2 clientDataJSON depth 16"),
 ("verifier","tools/seallink_verifier.py",2641,"max_bytes=520","520",["519","521"],"520-byte name value (resolve_name owner-authored)"),
 ("verifier","tools/seallink_verifier.py",2838,"max_bytes=520","520",["519","521"],"520-byte name value (mempool accelerator)"),
 ("verifier","tools/seallink_verifier.py",4415,"max_bytes=520","520",["519","521"],"520-byte name value (site 4415)"),
 ("verifier","tools/seallink_verifier.py",9816,"max_bytes=520","520",["519","521"],"520-byte name value (Tier-2)"),
 ("verifier","tools/seallink_verifier.py",4899,"len(seen_status_ops) == 257","257",["256","258"],"257-hop bound (status spine)"),
 ("verifier","tools/seallink_verifier.py",5148,"len(seen_rec_ops) == 257","257",["256","258"],"257-hop bound (recovery spine)"),
 ("verifier","tools/seallink_verifier.py",6519,"len(seen_roster_ops) == 257","257",["256","258"],"257-hop bound (roster spine)"),
]
sites = []
for tgt, f, ln, needle, old, news, label in P:
    line = (repo / f).read_text(encoding="utf-8").splitlines()[ln - 1]
    assert line.count(needle) == 1, (f, ln, needle, line)
    c0 = line.index(needle) + needle.index(old)
    for new in news:
        sites.append({"target": tgt, "file": f, "op": "constant", "line": ln, "c0": c0, "c1": c0 + len(old), "new": new,
                      "function": label, "code": f"{old}->{new}", "prev": line.strip()[:100], "text": line.strip()[:110], "label": label})
Path(sys.argv[2]).write_text(json.dumps(sites, indent=1)); print(len(sites), "sites")
