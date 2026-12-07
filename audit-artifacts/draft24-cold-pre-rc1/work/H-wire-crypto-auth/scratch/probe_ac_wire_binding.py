import sys
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/tools")
import seallink_ref as sl, seallink_verifier as sv
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
h32 = lambda s: sl.sha256(s.encode()).hex()
def run(payload_key_label, signer_label, *, nonce_known=True, network="main", now=1050):
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    sk_payload = sl.deterministic_privkey(payload_key_label); sk_signer = sl.deterministic_privkey(signer_label)
    nonce = h32("ac-bind-nonce")
    j = sv.FencedJournal(h32("ac-bind-j"), chain_scope=("main", GEN))
    if nonce_known:
        j.auth_nonces[nonce] = {"purpose": "auth-challenge", "service_id": "https://svc.example.com", "issued_at": 1000, "expires_at": 1100, "used": False}
    ch = sv.ChainView({"network": "main", "genesis": GEN, "tip_height": 100, "tip_hash": h32("th"), "now": now, "clock_watermark": 1000, "blocks": {h32("th"): 100}})
    payload = {"auth_alg": "bip340", "auth_pubkey": sl.xonly_pubkey(sk_payload), "expires_at": 1100, "genesis": GEN, "issued_at": 1000,
               "network": network, "nonce": nonce, "service_id": "https://svc.example.com", "type": "seallink-auth-challenge/1"}
    env = sl.sign_envelope(payload, [sk_signer])
    r = v.verify_auth_challenge(env, ch, j, "https://svc.example.com")
    return r.verdict, r.refusal_code
print("control: same key, known nonce           ->", run("k1", "k1"))
print("single: policy key != auth_pubkey         ->", run("k1", "k2"))
print("single: unknown nonce (same key)          ->", run("k1", "k1", nonce_known=False))
print("single: network mismatch (same key)       ->", run("k1", "k1", network="testnet"))
print("single: expired (same key)                ->", run("k1", "k1", now=1200))
print("MULTI: key mismatch + unknown nonce       ->", run("k1", "k2", nonce_known=False), "| SPEC-03 §5 order: nonce (AUTH_CHALLENGE_INVALID) before 'verifies the signature under (auth_alg, auth_pubkey)'")
print("MULTI: key mismatch + network mismatch    ->", run("k1", "k2", network="testnet"), "| SPEC-03 §5 order: CHAIN_MISMATCH first")
print("MULTI: key mismatch + expired             ->", run("k1", "k2", now=1200), "| SPEC-03 §5 order: AUTH_CHALLENGE_EXPIRED first")
