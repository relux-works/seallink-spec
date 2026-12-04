#!/usr/bin/env python3
"""Live nc28.0 regtest setup for CUSTODY-03: a tracked name whose owner posts N self-updates each carrying a well-formed
82-byte SLNK 0x13 frame that points at the OP_NAME_FIRSTUPDATE outpoint of a DIFFERENT pre-existing (stranger) name."""
import json, struct, subprocess, sys, hashlib
S = "/tmp/claude-1001/s/391411962084/scratchpad/d20/custody"
def cli(*a, wallet=True):
    args = [S + "/nc.sh"] + (["-rpcwallet=w1"] if wallet else []) + [x if isinstance(x, str) else json.dumps(x) for x in a]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    out = r.stdout.strip()
    try:
        return json.loads(out)
    except Exception:
        return out
MINE = cli("getnewaddress", "", "bech32")
def mine(n=1):
    return cli("generatetoaddress", n, MINE)
B1 = sys.argv[1]; PREFIX = sys.argv[2]; N = int(sys.argv[3])
owner = cli("getnewaddress", "", "bech32")
news = {}
nn = cli("name_new", B1, {"destAddress": owner}); news[B1] = nn
strangers = [f"{PREFIX}{i:02d}" for i in range(N)]
for s in strangers:
    news[s] = cli("name_new", s)
mine(12)
cli("name_firstupdate", B1, news[B1][1], news[B1][0], "{}", {"destAddress": owner})
for s in strangers:
    cli("name_firstupdate", s, news[s][1], news[s][0], "{}")
mine(1)
targets = []
for s in strangers:
    sh = cli("name_show", s)
    targets.append((s, sh["txid"], sh["vout"]))
log = {"b1": B1, "strangers": len(strangers), "frames": []}
for i, (s, ttxid, tvout) in enumerate(targets):
    shown = cli("name_show", B1)
    utx = [u for u in cli("listunspent") if u["amount"] > 1 and u["spendable"]][0]
    chg = cli("getrawchangeaddress", "bech32")
    placeholder = "00" * 79                      # -> script 6a 4c 4f <79B> = 82 bytes, same length as the 82-byte 0x13 frame
    raw = cli("createrawtransaction", [{"txid": shown["txid"], "vout": shown["vout"]}, {"txid": utx["txid"], "vout": utx["vout"]}],
              [{owner: 0.01}, {"data": placeholder}, {chg: round(float(utx["amount"]) - 0.02, 8)}])
    named = cli("namerawtransaction", raw, 0, {"op": "name_update", "name": B1, "value": "{}"})["hex"]
    cand = hashlib.sha256(f"cand:{i}".encode()).digest()
    payload = b"\x01" + cand + bytes.fromhex(ttxid) + struct.pack("<II", tvout, 144) + b"\x00"
    frame = (b"\x6a\x05SLNK\x13" + bytes([len(payload)]) + payload).hex()
    assert len(frame) == 164
    old = "52" + "6a4c4f" + placeholder          # 0x52 = 82 (script length)
    assert named.count(old) == 1, named
    hexmod = named.replace(old, "52" + frame)
    signed = cli("signrawtransactionwithwallet", hexmod)
    assert signed["complete"]
    acc = cli("testmempoolaccept", [signed["hex"]])[0]
    txid = cli("sendrawtransaction", signed["hex"])
    mine(1)
    log["frames"].append({"i": i, "txid": txid, "target_name": s, "allowed": acc.get("allowed")})
log["tip"] = cli("getblockcount")
print(json.dumps({"b1": B1, "frames": len(log["frames"]), "all_standard": all(f["allowed"] for f in log["frames"]), "tip": log["tip"]}))
json.dump(log, open(S + f"/live_k5_{B1.replace('/', '_')}.json", "w"), indent=1)
