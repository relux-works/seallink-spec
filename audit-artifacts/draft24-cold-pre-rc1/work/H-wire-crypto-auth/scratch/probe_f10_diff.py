import sys, copy, json
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
base = H.load_cases(["d24-fix13-f10-nostr-other-offcurve-refuse"])["d24-fix13-f10-nostr-other-offcurve-refuse"]
inp = base["inputs"]; nm = inp["name"]; reg = inp["expected_registration"]; pol = inp["expected_owner_policy"]
stored = inp["chain"]["names"][nm]
upd = stored["updates"][-1]
val = json.loads(sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))["value_bytes"])
rebuilt = sv.make_name_history(nm, reg, pol, val, first_height=748000, update_height=749000, firstupdate_self_funded=True)
def diff(a, b, path=""):
    if type(a) != type(b):
        print("TYPE", path, type(a).__name__, type(b).__name__); return
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a: print("ONLY-REBUILT", path + "/" + k, json.dumps(b[k])[:200])
            elif k not in b: print("ONLY-STORED", path + "/" + k, json.dumps(a[k])[:200])
            else: diff(a[k], b[k], path + "/" + k)
    elif isinstance(a, list):
        if len(a) != len(b): print("LEN", path, len(a), len(b))
        for i, (x, y) in enumerate(zip(a, b)): diff(x, y, path + f"[{i}]")
    elif a != b:
        print("VAL", path, json.dumps(a)[:150], "|", json.dumps(b)[:150])
diff(stored, rebuilt)
print("chain keys:", sorted(inp["chain"].keys()))
s = json.dumps(inp["chain"])
print("txid occurrences of update:", s.count(upd["txid"]))
