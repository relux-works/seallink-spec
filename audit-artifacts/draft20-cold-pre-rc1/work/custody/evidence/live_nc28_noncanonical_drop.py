#!/usr/bin/env python3
"""Live nc28.0 regtest experiment: is `OP_NAME_UPDATE <name> <value> OP_DROP OP_2DROP <P2WPKH>` (non-canonical DROP order)
consensus-valid, policy-standard (-acceptnonstdtxn=0), and listed by name_history?"""
import json, subprocess, sys, time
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
def mine(n=1):
    return cli("generatetoaddress", n, MINE_ADDR)
MINE_ADDR = cli("getnewaddress", "", "bech32")
NAME = sys.argv[1] if len(sys.argv) > 1 else "id/victim"
VARIANT = sys.argv[2] if len(sys.argv) > 2 else "756d"      # replacement for canonical 6d75 after the pushes
owner = cli("getnewaddress", "", "bech32")
log = {"name": NAME, "variant": VARIANT}
nn = cli("name_new", NAME, {"destAddress": owner})
mine(12)
fu = cli("name_firstupdate", NAME, nn[1], nn[0], '{"k":1}', {"destAddress": owner})
mine(1)
up = cli("name_update", NAME, '{"k":2}', {"destAddress": owner})
mine(1)
log["canonical_update_txid"] = up
shown = cli("name_show", NAME)
log["name_show_before"] = {k: shown[k] for k in ("txid", "vout", "height", "value")}
# craft non-canonical update
utx = [u for u in cli("listunspent") if u["amount"] > 1 and u["spendable"]][0]
chg = cli("getrawchangeaddress", "bech32")
raw = cli("createrawtransaction", [{"txid": shown["txid"], "vout": shown["vout"]}, {"txid": utx["txid"], "vout": utx["vout"]}],
          [{owner: 0.01}, {chg: round(float(utx["amount"]) - 0.01, 8)}])
named = cli("namerawtransaction", raw, 0, {"op": "name_update", "name": NAME, "value": '{"k":3}'})
hex_named = named["hex"]
dec = cli("decoderawtransaction", hex_named)
spk = dec["vout"][0]["scriptPubKey"]["hex"]
log["canonical_spk"] = spk
# locate the canonical drop pair right before the trailing P2WPKH (0014 + 20B)
tail = spk[-44:]
assert tail.startswith("0014"), tail
assert spk[-48:-44] == "6d75", spk
new_spk = spk[:-48] + VARIANT + tail
assert len(new_spk) == len(spk) + (len(VARIANT) - 4)
if len(new_spk) != len(spk):
    # length prefix of the script (compact size) changes: patch it
    old_len = len(spk) // 2; new_len = len(new_spk) // 2
    old_ser = ("%02x" % old_len) + spk; new_ser = ("%02x" % new_len) + new_spk
else:
    old_ser = ("%02x" % (len(spk) // 2)) + spk; new_ser = ("%02x" % (len(new_spk) // 2)) + new_spk
assert hex_named.count(old_ser) == 1
hex_mod = hex_named.replace(old_ser, new_ser)
log["noncanonical_spk"] = new_spk
dec2 = cli("decoderawtransaction", hex_mod)
log["decoded_nameOp"] = dec2["vout"][0]["scriptPubKey"].get("nameOp")
signed = cli("signrawtransactionwithwallet", hex_mod)
log["sign_complete"] = signed.get("complete")
acc = cli("testmempoolaccept", [signed["hex"]])
log["testmempoolaccept"] = acc
try:
    txid = cli("sendrawtransaction", signed["hex"])
    log["sendrawtransaction"] = txid
except RuntimeError as e:
    log["sendrawtransaction_error"] = str(e)
    txid = None
if txid:
    mine(1)
    tx = cli("getrawtransaction", txid, 1)
    log["confirmations"] = tx.get("confirmations")
    log["mined_spk"] = tx["vout"][0]["scriptPubKey"]["hex"]
    log["mined_height"] = cli("getblockcount")
    log["name_show_after"] = {k: v for k, v in cli("name_show", NAME).items() if k in ("txid", "vout", "height", "value")}
    hist = cli("name_history", NAME)
    log["name_history"] = [{k: h.get(k) for k in ("txid", "vout", "height", "value")} for h in hist]
    # spend it again canonically, proving the non-canonical output remains a live, spendable name coin
    try:
        up2 = cli("name_update", NAME, '{"k":4}', {"destAddress": owner})
        mine(1)
        log["followup_canonical_update_txid"] = up2
        log["name_history_len_after_followup"] = len(cli("name_history", NAME))
    except RuntimeError as e:
        log["followup_error"] = str(e)
print(json.dumps(log, indent=1))
