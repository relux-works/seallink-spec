#!/usr/bin/env python3
"""Regression of R23-6 M-18 (8 FIDO2 MUSTs without a discriminating vector) and M-19 (SSRF branches without a vector).
(1) Every fido2_wire_checks item: signature equation over authData||SHA256(clientData) recomputed; clientData diffed against
    the valid baseline; reference outcome compared with the vector.  An item isolates one rule iff its signature verifies,
    authData equals the baseline's and exactly one clientData member (or the expected_hosts/allowed_origins input) differs.
(2) Every d24 SSRF negative_semantic_fixture: run the reference wire pipeline with the Step 9b.2 URI validators forced to
    accept; the fixture isolates the SSRF rule iff the result becomes ADMIT (no other defect)."""
from __future__ import annotations
import json, sys
from pathlib import Path
ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl, seallink_verifier as sv
w = json.loads((ROOT / "vectors/wire-jcs-and-hashes.json").read_text())
items = {it["id"]: it for it in w["fido2_wire_checks"]}
base = items["clientdata-valid-admit"]
bcd = json.loads(bytes.fromhex(base["client_data_hex"]))
m18 = {"eh-default-port": ["expected-hosts-default-port-443-explicit-admit", "expected-hosts-default-port-443-implicit-admit"],
       "expected-hosts-scheme": ["expected-hosts-scheme-mismatch-refuse"],
       "origin-native-filter": ["native-allowlist-web-scheme-rejected-refuse", "native-origin-unknown-prefix-refuse"],
       "challenge-exact-encoding": ["challenge-padded-b64url-refuse"], "origin-fragment": ["origin-fragment-refuse"],
       "origin-port": ["origin-leading-zero-port-refuse"], "origin-case": ["origin-uppercase-scheme-refuse"],
       "origin-rp": ["origin-rp-mismatch-no-expected-hosts-refuse"]}
ok_all = True
for rule, ids in m18.items():
    for iid in ids:
        it = items.get(iid)
        if it is None:
            print(f"MISSING {rule}: {iid}"); ok_all = False; continue
        ad = bytes.fromhex(it["authenticator_data_hex"]); cdb = bytes.fromhex(it["client_data_hex"])
        alg = it.get("alg", "fido2-eddsa")
        msg = ad + sl.sha256(cdb)
        sig_ok = sl.ed25519_verify(msg, it["pubkey_hex"], it["sig_hex"]) if alg == "fido2-eddsa" else sl.p256_verify_low_s(sl.sha256(msg), it["pubkey_hex"], it["sig_hex"])
        cd = json.loads(cdb)
        norm = lambda d: {k: v for k, v in d.items() if not (k == "crossOrigin" and v is False)}  # crossOrigin:false is valid (SPEC-01:90)
        cdn, bcdn = norm(cd), norm(bcd)
        diff = sorted(k for k in set(cdn) | set(bcdn) if cdn.get(k) != bcdn.get(k))
        extra = {k: it[k] for k in ("expected_hosts", "allowed_origins") if k in it}
        digest = bytes.fromhex(it["digest_hex"]) if "digest_hex" in it else None
        ref_ok, _ = sl.fido2_verify_entry(alg, digest, it["pubkey_hex"], it["sig_hex"], it["authenticator_data_hex"], it["client_data_hex"], it["rp_id"],
                                          allowed_origins=frozenset(it["allowed_origins"]) if it.get("allowed_origins") else None,
                                          expected_hosts=frozenset(it["expected_hosts"]) if "expected_hosts" in it else None) if digest else (None, 0)
        iso = sig_ok and ad == bytes.fromhex(base["authenticator_data_hex"]) and len(diff) <= 1
        match = ref_ok == it["expected_valid"]
        ok_all &= iso and match
        print(f"{'OK ' if iso and match else 'BAD'} M-18 {rule:25s} {iid:48s} sig_valid={sig_ok} clientData_diff={diff} inputs={extra} expected_valid={it['expected_valid']} reference={ref_ok}")
# (2) SSRF fixtures
cs = json.loads((ROOT / "vectors/constraints-and-schemas.json").read_text())
fx = [it for it in cs["negative_semantic_fixtures"] if it["id"].startswith(("d24-locator", "d24-transport", "d24-card-transport"))]
v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
saved = (sl.validate_locator_uri, sl.validate_https_uri, sl.validate_relay_uri, sv._validate_locator_uri_step9b, sv._validate_transport_endpoint)
def run(obj):
    ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    return ("ADMIT", None) if ok else ("REFUSE", res)
for it in fx:
    got = run(it["object"])
    sl.validate_locator_uri = sl.validate_https_uri = sl.validate_relay_uri = sv._validate_locator_uri_step9b = (lambda *a, **k: True)
    sv._validate_transport_endpoint = lambda *a, **k: True
    try:
        got_off = run(it["object"])
    finally:
        sl.validate_locator_uri, sl.validate_https_uri, sl.validate_relay_uri, sv._validate_locator_uri_step9b, sv._validate_transport_endpoint = saved
    iso = got == ("REFUSE", it["expected_refusal"]) and got_off == ("ADMIT", None)
    ok_all &= iso
    print(f"{'OK ' if iso else 'BAD'} M-19 {it['id']:55s} reference={got} with-9b.2-disabled={got_off}")
print("ALL ISOLATED" if ok_all else "SOME NOT ISOLATED")
