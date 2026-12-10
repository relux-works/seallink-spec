"""Scan every security-conformance case for FIDO2 DeviceSignatureEntry objects and record origin vs rp_id vs host config."""
import json
ROOT = (__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
OUT = ROOT + "/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth/scratch/fido_origin_scan.json"
data = json.load(open(ROOT + "/vectors/security-conformance.json", "rb"))
rows = []
def walk(o, path, found):
    if isinstance(o, dict):
        if "client_data_hex" in o and "authenticator_data_hex" in o:
            found.append((path, o))
        for k, v in o.items():
            walk(v, path + "/" + k, found)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path + f"[{i}]", found)
def find_policies(o, path, out):
    if isinstance(o, dict):
        if "policy" in o and isinstance(o["policy"], dict) and "rp_id" in o["policy"]:
            out.append((path, o["policy"]["rp_id"]))
        for k, v in o.items():
            find_policies(v, path + "/" + k, out)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            find_policies(v, path + f"[{i}]", out)
for c in data["cases"]:
    found = []
    walk(c["inputs"], "", found)
    if not found:
        continue
    pols = []
    find_policies(c["inputs"], "", pols)
    inp = c["inputs"]
    ecfg = inp.get("executor_cfg") if isinstance(inp.get("executor_cfg"), dict) else {}
    for path, e in found:
        try:
            cd = json.loads(bytes.fromhex(e["client_data_hex"]).decode("utf-8"))
            origin = cd.get("origin") if isinstance(cd, dict) else None
        except Exception:
            origin = "<unparseable>"
        rows.append({
            "id": c["id"], "runner": c["runner"], "verdict": c["expected_verdict"], "refusal": c["expected_refusal"],
            "path": path, "origin": origin, "policy_rp_ids": sorted(set(r for _, r in pols)),
            "expected_rp_id": inp.get("expected_rp_id", ecfg.get("expected_rp_id")),
            "expected_hosts": inp.get("expected_hosts", inp.get("expected_origin_hosts", ecfg.get("expected_hosts"))),
            "service_id": inp.get("service_id", inp.get("expected_service_id")),
            "allowed_fido2_origins": inp.get("allowed_fido2_origins", ecfg.get("allowed_fido2_origins")),
        })
json.dump(rows, open(OUT, "w"), indent=0)
print(len(rows), "fido2 entries in", len({r['id'] for r in rows}), "cases")
