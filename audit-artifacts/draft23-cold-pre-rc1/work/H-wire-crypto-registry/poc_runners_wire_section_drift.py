#!/usr/bin/env python3
"""PoC (slice H, LOW): vectors/RUNNERS.md §5.1 (rewritten in draft.23) disagrees with vectors/wire-jcs-and-hashes.json.
 a. RUNNERS.md:277 says `device_signature_algorithms` holds "positive & negative primitive vectors ... plus `*_bad_sig`
    cryptographic-equation negatives refusing WIRE_SIGNATURE"; the section has only the 5 positive keys + "rule", and
    the string "bad_sig" occurs in no vector file.  The equation negatives actually live in
    three_hashes_and_signatureset.negative_signaturesets (wire-jcs:3236/3272/3308/3344/3384).
 b. RUNNERS.md:276 (negative_signaturesets) says nothing about the `"module": "webauthn-fido2"` tag that 2 of the 18
    entries now carry; run with the Phase-A default enabled_modules={core} they refuse ACTION_UNSUPPORTED (Step 9a),
    not the expected WIRE_SIGNATURE.
 c. RUNNERS.md:279 (fido2_wire_checks) does not document the `expected_hosts` input that 2 draft.23 vectors carry;
    a runner that ignores the undocumented field gets PASS for `expected-hosts-port-mismatch-refuse` (expected REFUSE).
RESULT: CONFIRMED iff a, b and c are all observed.  Run from the repo root with the venv python (-P -s)."""
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, load_json, jcs_bytes, result
import hwire as W
import sigcheck as SC

run = open(rp("vectors/RUNNERS.md"), encoding="utf-8").read().split("\n")
l276, l277, l279 = run[275], run[276], run[278]
V = load_json("vectors/wire-jcs-and-hashes.json")
dsa_keys = sorted(V["device_signature_algorithms"])
bad_sig_anywhere = any("bad_sig" in open(p, encoding="utf-8").read() for p in glob.glob(rp("vectors/*.json")))
a = "*_bad_sig" in l277 and dsa_keys == ["owner_command_ed25519", "owner_command_fido2_eddsa", "owner_command_fido2_es256",
                                          "owner_command_p256_low_s", "owner_command_ssh_ed25519", "rule"] and not bad_sig_anywhere
print(f"a. RUNNERS.md:277 mentions '*_bad_sig': {'*_bad_sig' in l277}; device_signature_algorithms keys: {dsa_keys}; "
      f"'bad_sig' in any vectors/*.json: {bad_sig_anywhere}")
neg = V["three_hashes_and_signatureset"]["negative_signaturesets"]
fido_neg = [x for x in neg if x.get("module") == "webauthn-fido2"]
core_only = {x["id"]: W.run_wire(jcs_bytes(x["object"]), enabled_modules=("core",))[:2] for x in fido_neg}
with_mod = {x["id"]: W.run_wire(jcs_bytes(x["object"]), enabled_modules=("core", "webauthn-fido2"))[:2] for x in fido_neg}
b = ("module" not in l276) and all(v == ("REFUSE", "ACTION_UNSUPPORTED") for v in core_only.values()) \
    and all(v == ("REFUSE", "WIRE_SIGNATURE") for v in with_mod.values())
print(f"b. RUNNERS.md:276 mentions 'module': {'module' in l276}; module-tagged negative_signaturesets: {len(fido_neg)}/{len(neg)}; "
      f"core-only -> {core_only}; core+webauthn-fido2 -> {with_mod} (expected WIRE_SIGNATURE)")
x = next(v for v in V["fido2_wire_checks"] if v["id"] == "expected-hosts-port-mismatch-refuse")
args = (x["alg"], x["pubkey_hex"], x["sig_hex"], bytes.fromhex(x["digest_hex"]),
        {"authenticator_data_hex": x["authenticator_data_hex"], "client_data_hex": x["client_data_hex"]}, x["rp_id"])
with_eh = SC.classify(*args, expected_hosts=x["expected_hosts"])
without = SC.classify(*args)
n_eh = sum(1 for v in V["fido2_wire_checks"] if "expected_hosts" in v)
c = "expected_hosts" not in l279 and with_eh[0] != "valid" and without[0] == "valid"
print(f"c. RUNNERS.md:279 mentions 'expected_hosts': {'expected_hosts' in l279}; vectors carrying it: {n_eh}; "
      f"'{x['id']}' (expected_valid={x['expected_valid']}): honouring expected_hosts -> {with_eh}, ignoring it -> {without}")
result(a and b and c, "RUNNERS §5.1 phantom device_signature_algorithms '*_bad_sig' members; undocumented module tag on "
       "negative_signaturesets FIDO2 entries; undocumented fido2_wire_checks.expected_hosts input")
