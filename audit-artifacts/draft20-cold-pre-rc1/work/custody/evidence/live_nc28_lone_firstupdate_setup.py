import json, subprocess, sys
S = "/tmp/claude-1001/s/391411962084/scratchpad/d20/custody"
def cli(*a):
    args = [S + "/nc.sh", "-rpcwallet=w1"] + [x if isinstance(x, str) else json.dumps(x) for x in a]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    try:
        return json.loads(r.stdout.strip())
    except Exception:
        return r.stdout.strip()
NAME = sys.argv[1]
owner = cli("getnewaddress", "", "bech32")
mine = cli("getnewaddress", "", "bech32")
nn = cli("name_new", NAME, {"destAddress": owner})
cli("generatetoaddress", 12, mine)
fu = cli("name_firstupdate", NAME, nn[1], nn[0], '{"link":{"origin":"' + "ab" * 32 + '"}}', {"destAddress": owner})
cli("generatetoaddress", 1, mine)
print(json.dumps({"name": NAME, "owner": owner, "name_new": nn[0], "firstupdate": fu}))
