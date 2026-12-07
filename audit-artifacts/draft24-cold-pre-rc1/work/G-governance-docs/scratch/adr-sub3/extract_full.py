import json, sys
src, outdir = sys.argv[1], sys.argv[2]
ids = set(sys.argv[3:])
d = json.load(open(src))
for c in d["cases"]:
    if c.get("id") in ids:
        with open(f"{outdir}/case_{c['id']}.json", "w") as f:
            json.dump(c, f, indent=1, sort_keys=True)
        print("wrote", c["id"])
