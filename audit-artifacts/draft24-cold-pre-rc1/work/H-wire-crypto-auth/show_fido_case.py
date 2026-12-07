import json, sys, base64
sel = json.load(open(sys.argv[1]))
for cid in sys.argv[2:]:
    c = sel[cid]
    inp = c["inputs"]
    print("=" * 100)
    print(cid, c["runner"], c["expected_verdict"], c["expected_refusal"])
    print("note:", c.get("note"))
    print("rules:", c.get("rules"))
    for k in sorted(inp):
        if k in ("chain", "journal", "manifests", "auth_proof", "bundle", "steps", "owner_manifest", "device_proof", "trust_root_pin"):
            continue
        v = inp[k]
        if k in ("challenge", "upgrade", "command", "statement", "invocation", "object"):
            pay = v.get("payload", {})
            sigs = v.get("signatures", {})
            print(f"  {k}.payload:", {kk: pay[kk] for kk in pay if kk in ("service_id", "rp_id", "auth_alg", "type", "name", "account_id")})
            print(f"  {k}.policy:", sigs.get("policy"))
            for s in sigs.get("sigs", []):
                if "client_data_hex" in s:
                    cd = bytes.fromhex(s["client_data_hex"]).decode("utf-8", "replace")
                    ad = bytes.fromhex(s["authenticator_data_hex"])
                    print("    clientData:", cd)
                    print("    authData flags:", hex(ad[32]), "len", len(ad), "ext:", ad[37:].hex())
        else:
            print(f"  {k}:", json.dumps(v)[:300])
