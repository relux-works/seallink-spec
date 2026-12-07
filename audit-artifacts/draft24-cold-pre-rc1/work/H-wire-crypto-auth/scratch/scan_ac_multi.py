import json
ROOT = "/home/agent/seallink-spec-d24-cold-7a6ae2d2"
data = json.load(open(ROOT + "/vectors/security-conformance.json", "rb"))
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
for c in data["cases"]:
    if c["runner"] not in ("auth_challenge", "auth_upgrade"):
        continue
    inp = c["inputs"]
    env = inp.get("challenge") if c["runner"] == "auth_challenge" else inp.get("upgrade")
    if not isinstance(env, dict) or "payload" not in env or not isinstance(env.get("signatures"), dict):
        continue
    p = env["payload"]; pol = env["signatures"].get("policy", {})
    mism = []
    if pol.get("m") != 1: mism.append("m")
    if pol.get("alg", "bip340") != p.get("auth_alg"): mism.append("alg")
    if pol.get("pks") != [p.get("auth_pubkey")]: mism.append("pks")
    if p.get("auth_alg", "").startswith("fido2") and p.get("rp_id") != pol.get("rp_id"): mism.append("rp")
    j = inp.get("journal")
    nonces = (j or {}).get("auth_nonces", {}) if isinstance(j, dict) else {}
    rec = nonces.get(p.get("nonce")) if isinstance(nonces, dict) else None
    other = []
    if rec is None: other.append("nonce-unknown")
    ch = inp.get("chain", {})
    now = ch.get("now")
    if isinstance(now, int) and not (p.get("issued_at", 0) <= now < p.get("expires_at", 0)): other.append("expired")
    if p.get("genesis") != inp.get("pinned_genesis", GEN): other.append("genesis")
    if mism:
        print(c["id"], c["expected_verdict"], c["expected_refusal"], "policy-mismatch:", mism, "others:", other)
