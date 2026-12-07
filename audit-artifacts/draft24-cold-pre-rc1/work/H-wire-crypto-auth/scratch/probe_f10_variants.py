import sys, copy
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
cs = H.load_cases(["d24-fix13-f10-nostr-other-offcurve-refuse", "d24-fix13-f10-nostr-other-shares-role-key-admit"])
base = cs["d24-fix13-f10-nostr-other-offcurve-refuse"]
print("baseline offcurve:", H.run(base), "expected", H.expected(base))
ok = cs["d24-fix13-f10-nostr-other-shares-role-key-admit"]
print("baseline ok:", H.run(ok), "expected", H.expected(ok))
inp = base["inputs"]
nm = inp["name"]; reg = inp["expected_registration"]; pol = inp["expected_owner_policy"]
# recover the valid keys used
import json
hist = inp["chain"]["names"][nm]
upd = hist["updates"][-1]
parsed = sl.parse_name_output_raw(bytes.fromhex(upd["output_script_hex"]))
val = json.loads(parsed["value_bytes"])
print("value:", val)
g = val["link"]["grant"]; n_ = val["nostr"]["names"]["_"]
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
offc = "00" * 32
ge_p = format(P, "064x")
variants = {
    "names.bob=x0": {"link": {"grant": g}, "nostr": {"names": {"_": n_, "bob": offc}}},
    "names.bob=p": {"link": {"grant": g}, "nostr": {"names": {"_": n_, "bob": ge_p}}},
    "names._=x0": {"link": {"grant": g}, "nostr": {"names": {"_": offc}}},
    "nostr-direct=x0": {"link": {"grant": g}, "nostr": offc},
    "link.grant=x0": {"link": {"grant": offc}},
    "link.cred=x0": {"link": {"grant": g, "cred": offc}},
    "link.origin=x0(origin id, not a key)": {"link": {"grant": g, "origin": offc}},
    "relays-key=junk": {"link": {"grant": g}, "nostr": {"names": {"_": n_}, "relays": {"zz": ["wss://relay.example.com"]}}},
}
for label, v in variants.items():
    c = copy.deepcopy(base)
    c["inputs"]["chain"]["names"][nm] = sv.make_name_history(nm, reg, pol, v, first_height=748000, update_height=749000, firstupdate_self_funded=True)
    print(f"{label:40s} ->", H.run(c))
