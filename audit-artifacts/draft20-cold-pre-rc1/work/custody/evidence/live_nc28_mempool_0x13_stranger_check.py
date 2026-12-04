#!/usr/bin/env python3
"""FIX-09 check: unconfirmed mempool txs carrying 0x13 frames (on a stranger name) must not trigger discovery / degrade observers."""
import json, struct, subprocess, sys, hashlib
from pathlib import Path
sys.dont_write_bytecode = True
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
# stranger name with an unconfirmed 0x13-carrying update in the mempool
NAME = "d/mp-a"
mine_addr = cli("getnewaddress", "", "bech32")
news = {n: cli("name_new", n) for n in ("d/mp-a", "d/mp-b", "id/mp-clean")}
cli("generatetoaddress", 12, mine_addr)
for n, nn in news.items():
    cli("name_firstupdate", n, nn[1], nn[0], "{}")
cli("generatetoaddress", 1, mine_addr)
shown = cli("name_show", NAME)
owner = cli("getnewaddress", "", "bech32")
utx = [u for u in cli("listunspent") if u["amount"] > 1 and u["spendable"]][0]
chg = cli("getrawchangeaddress", "bech32")
placeholder = "00" * 79
raw = cli("createrawtransaction", [{"txid": shown["txid"], "vout": shown["vout"]}, {"txid": utx["txid"], "vout": utx["vout"]}],
          [{owner: 0.01}, {"data": placeholder}, {chg: round(float(utx["amount"]) - 0.02, 8)}])
named = cli("namerawtransaction", raw, 0, {"op": "name_update", "name": NAME, "value": "{}"})["hex"]
tgt = cli("name_show", "d/mp-b")
payload = b"\x01" + hashlib.sha256(b"mp").digest() + bytes.fromhex(tgt["txid"]) + struct.pack("<II", tgt["vout"], 144) + b"\x00"
frame = (b"\x6a\x05SLNK\x13" + bytes([len(payload)]) + payload).hex()
hexmod = named.replace("52" + "6a4c4f" + placeholder, "52" + frame)
signed = cli("signrawtransactionwithwallet", hexmod)
txid = cli("sendrawtransaction", signed["hex"])
print("mempool 0x13 tx:", txid, "in mempool:", txid in cli("getrawmempool"))
REPO = Path("/home/agent/seallink-spec-draft20-cold-pre-rc1-4ada8464")
sys.path.insert(0, str(REPO / "tools"))
import nc_rpc_adapter as nca
rpc = nca.make_cli_rpc(Path("/home/agent/namecoin/namecoin-28.0/bin"), Path(S) / "nc-regtest", 39417, regtest=True, rpcuser="custody", rpcpassword="custodypw")
n = {"c": 0}
def cnt(m, *a, **k):
    n["c"] += 1
    return rpc(m, *a, **k)
obs = nca.ColdNamecoinObserver(cnt, [("peer-1", cnt)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
cv = obs.build_chain_view(extra_names=["id/mp-clean"])
print(json.dumps({"observe": "id/mp-clean (clean, unrelated)", "node_reachable": cv["node_reachable"], "names_in_view": sorted(cv["names"]), "rpc_calls": n["c"], "mempool_tx_in_view": txid in cv["txs"]}))
cli("generatetoaddress", 1, owner)
