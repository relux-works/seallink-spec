#!/usr/bin/env python3
"""H-02 PoC: SPEC-03 auth/owner entry points do not follow the precedence the text and vectors/RUNNERS.md §3 rows 176-177 state,
and the sibling entry points disagree with each other on the same two-fault inputs (D24-FIX-15 claims exact SPEC-03 parity).
Each probe starts from a canonical single-fault vector and adds ONE more fault.
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import copy, sys
from pathlib import Path
try:
    HERE = Path(__file__).resolve().parent
    sys.path.insert(0, str(HERE))
    import hharness as H
    sl, sv = H.sl, H.sv
    ROOT = H.ROOT
    run_md = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()
    r176, r177 = run_md[175], run_md[176]
    anchors = {
        "RUNNERS:176 gate before AuthEntryProof": "-> name + universal origin/ward gate (`forbid_ward=true`) + pre-auth `resolve_manifest(record_head=false)` -> `sets.auth` `AuthEntryProof` + signature & presence authentication (`AUTH_KEY_UNPINNED` / `WIRE_SIGNATURE`) -> post-auth seal evaluation" in r176,
        "RUNNERS:176 expiry before key auth": "-> `[issued_at, expires_at)` (`AUTH_CHALLENGE_EXPIRED`) -> FIDO2 `expected_rp_id` OR exact host match" in r176,
        "RUNNERS:177 gate before device auth, seal post-auth": "-> name + universal origin/ward gate (`forbid_ward=true`) + pre-auth `resolve_manifest(record_head=false)` (zero pre-auth journal mutation) -> `sets.devices` signature + ceiling/presence/FIDO2" in r177 and "-> post-auth device seal check ->" in r177,
    }
    for k, v in anchors.items():
        print(f"anchor {k}: {v}")
    ids = ["d20-ward-forbid-03-auth-challenge-refuse", "d20-ward-forbid-04-auth-upgrade-refuse", "d20-ward-forbid-05-owner-command-refuse",
           "branch-oc-level-exceeds-ceiling", "d15-hw-auth-upgrade-fido2-uv-unmet-refuse", "d15-hw-auth-challenge-fido2-uv-unmet-refuse",
           "d7-obj-auth-upgrade-wrong-provisional-key-refuse", "d13-c2-auth-proof-spent-seal-refuse"]
    cs = H.load_cases(ids)
    spend_tpl = cs["d13-c2-auth-proof-spent-seal-refuse"]["inputs"]["chain"]["txs"]["7c48c27085b7f29e86d9ca667124646f8d71bb483cef2c509599b791ae70df09"]
    def spend_seal(case, proof_key):
        inp = case["inputs"]; seal = inp[proof_key]["entry"]["seal"]; txs = inp["chain"]["txs"]
        sp_txid = sl.sha256(("h02-spend:" + seal["txid"]).encode()).hex()
        sp = copy.deepcopy(spend_tpl)
        sp["inputs"][0].update(prev_txid=seal["txid"], prev_vout=seal["vout"], prevout_script_pubkey_hex=txs[seal["txid"]]["outputs"][str(seal["vout"])]["script_pubkey_hex"])
        sp["confirmed_height"] = inp["chain"]["tip_height"]; sp["block_hash"] = inp["chain"]["tip_hash"]
        txs[sp_txid] = sp
        txs[seal["txid"]]["outputs"][str(seal["vout"])]["spent_by_txid"] = sp_txid
    probes = []
    def probe(label, case, text_code, basis):
        got = H.run(case)
        probes.append((label, got, ("REFUSE", text_code), basis))
        print(f"{'DIVERGE' if got != ('REFUSE', text_code) else 'same   '} {label}: reference={got} text={('REFUSE', text_code)}  [{basis}]")
    for i in ids:
        assert H.run(cs[i]) == H.expected(cs[i]), i
    c = copy.deepcopy(cs["d20-ward-forbid-03-auth-challenge-refuse"]); del c["inputs"]["auth_proof"]
    probe("P1 auth-challenge: ward subject + missing auth_proof", c, "WARD_AUTONOMOUS_FORBIDDEN", "SPEC-03:179 order; RUNNERS:176")
    c = copy.deepcopy(cs["d20-ward-forbid-04-auth-upgrade-refuse"]); del c["inputs"]["auth_proof"]
    probe("P2 auth-upgrade (sibling of P1): ward subject + missing auth_proof", c, "WARD_AUTONOMOUS_FORBIDDEN", "RUNNERS:176 (same row as P1)")
    c = copy.deepcopy(cs["d20-ward-forbid-05-owner-command-refuse"]); del c["inputs"]["device_proof"]
    probe("P3 owner-command: ward owner + missing device_proof", c, "WARD_AUTONOMOUS_FORBIDDEN", "SPEC-03:190 order; RUNNERS:177")
    c = copy.deepcopy(cs["branch-oc-level-exceeds-ceiling"]); spend_seal(c, "device_proof")
    probe("P4 owner-command: level > ceiling + spent device seal", c, "DEVICE_UNAUTHORIZED", "SPEC-03:190 'strictly after ... ceiling ... succeed ... whose seal is unspent'; RUNNERS:177")
    c = copy.deepcopy(cs["d15-hw-auth-upgrade-fido2-uv-unmet-refuse"]); spend_seal(c, "auth_proof")
    probe("P5 auth-upgrade: UV unmet + spent auth seal", c, "WIRE_SIGNATURE", "SPEC-03:179 presence before 'strictly after ... entry.seal'; RUNNERS:176")
    c = copy.deepcopy(cs["d15-hw-auth-challenge-fido2-uv-unmet-refuse"]); spend_seal(c, "auth_proof")
    probe("P6 auth-challenge (sibling of P5): UV unmet + spent auth seal", c, "WIRE_SIGNATURE", "RUNNERS:176 (same row as P5)")
    c = copy.deepcopy(cs["d7-obj-auth-upgrade-wrong-provisional-key-refuse"]); ch = c["inputs"]["chain"]; up = c["inputs"]["upgrade"]["payload"]
    ch["now"] = up["expires_at"] + 5
    probe("P7 auth-upgrade: provisional key mismatch + expired", c, "AUTH_CHALLENGE_EXPIRED", "RUNNERS:176 expiry before key/signature auth")
    # P8/P9: auth-challenge whose signatures.policy key differs from payload.auth_pubkey (self-consistent signature) + a nonce/expiry fault
    GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    def ac(known_nonce: bool, now: int, signer: str):
        v = sv.Tier1Verifier()
        nonce = sl.sha256(b"h02-n").hex()
        j = sv.FencedJournal(sl.sha256(b"h02-j").hex(), chain_scope=("main", GEN))
        if known_nonce:
            j.auth_nonces[nonce] = {"purpose": "auth-challenge", "service_id": "https://svc.example.com", "issued_at": 1000, "expires_at": 1100, "used": False}
        chv = sv.ChainView({"network": "main", "genesis": GEN, "tip_height": 100, "tip_hash": sl.sha256(b"th").hex(), "now": now, "clock_watermark": 1000, "blocks": {sl.sha256(b"th").hex(): 100}})
        p = {"auth_alg": "bip340", "auth_pubkey": sl.xonly_pubkey(sl.deterministic_privkey("h02-k1")), "expires_at": 1100, "genesis": GEN, "issued_at": 1000,
             "network": "main", "nonce": nonce, "service_id": "https://svc.example.com", "type": "seallink-auth-challenge/1"}
        r = v.verify_auth_challenge(sl.sign_envelope(p, [sl.deterministic_privkey(signer)]), chv, j, "https://svc.example.com")
        return (r.verdict, r.refusal_code)
    assert ac(True, 1050, "h02-k1") == ("ADMIT", None)
    for label, args, text_code in (("P8 auth-challenge: policy key != auth_pubkey + unknown nonce", (False, 1050, "h02-k2"), "AUTH_CHALLENGE_INVALID"),
                                   ("P9 auth-challenge: policy key != auth_pubkey + expired", (True, 1200, "h02-k2"), "AUTH_CHALLENGE_EXPIRED")):
        got = ac(*args)
        probes.append((label, got, ("REFUSE", text_code), "SPEC-01:246 Step 9b.4 binds only payload.rp_id at wire; SPEC-03:178 verifies the signature under (auth_alg, auth_pubkey) after nonce/expiry"))
        print(f"{'DIVERGE' if got != ('REFUSE', text_code) else 'same   '} {label}: reference={got} text={('REFUSE', text_code)}")
    div = [p for p in probes if p[1] != p[2]]
    sib = (probes[0][1] != probes[1][1]) or (probes[4][1] != probes[5][1])
    print(f"{len(div)}/{len(probes)} two-fault probes diverge from the stated order; sibling auth-challenge vs auth-upgrade disagree: {sib}")
    if all(anchors.values()) and div:
        print(f"RESULT: CONFIRMED -- {len(div)} SPEC-03 precedence divergences (incl. auth-challenge vs auth-upgrade disagreeing under one RUNNERS row): {[p[0].split(':')[0] for p in div]}")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- reference follows the stated order")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
