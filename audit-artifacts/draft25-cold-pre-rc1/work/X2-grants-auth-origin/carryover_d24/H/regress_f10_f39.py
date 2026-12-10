#!/usr/bin/env python3
"""Regression of R23-3 F-10 (nostr.names.<other>) and F-39 (wire/JCS/CBOR/FIDO2 pack) on draft.24: prints draft.24 outcomes."""
from __future__ import annotations
import json, sys
from pathlib import Path
ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl
import seallink_verifier as sv
rows = []
def rec(group, label, got, want):
    ok = got == want
    rows.append((group, label, got, want, ok))
    print(("OK   " if ok else "DIFF ") + f"[{group}] {label}: got={got!r} want(fixed)={want!r}")
h32 = lambda s: sl.sha256(s.encode()).hex()
v_core = sv.Tier1Verifier(); v_all = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
# ---- F-10: helper-level checks (owner policy key from a deterministic key)
sk_o = sl.deterministic_privkey("rf10-o"); op = {"kind": "key", "pk": sl.compressed_pubkey(sk_o)}
g = sl.xonly_pubkey(sl.deterministic_privkey("rf10-g")); n_ = sl.xonly_pubkey(sl.deterministic_privkey("rf10-n"))
chk = sv.Tier1Verifier._check_name_value_disjointness
rec("F-10", "names.bob off-curve x=0", chk({"link": {"grant": g}, "nostr": {"names": {"_": n_, "bob": "00" * 32}}}, op), False)
rec("F-10", "names.bob x>=p ('ff'*32)", chk({"link": {"grant": g}, "nostr": {"names": {"_": n_, "bob": "ff" * 32}}}, op), False)
rec("F-10", "names.bob == link.grant (SPEC-03:43 allows)", chk({"link": {"grant": g}, "nostr": {"names": {"_": n_, "bob": g}}}, op), True)
rec("F-10", "names._ == link.grant (SL-IDEN-003)", chk({"link": {"grant": g}, "nostr": {"names": {"_": g}}}, op), False)
# ---- F-39 H1-01 untyped multiline ClauseObject
rec("F-39 H1-01", "untyped ClauseObject LF allow_untyped", v_core.verify_wire_bytes(b'{"text":"Line 1\\nLine 2"}', allow_untyped=True)[0], True)
# ---- H1-02 depth precedence
d17 = lambda tail: ('{"a":' + "[" * 16 + "1" + "]" * 16 + tail).encode()
rec("F-39 H1-02", "depth17+dup", sl.jcs_validate(('{"a":1,"a":' + "[" * 16 + "1" + "]" * 16 + "}").encode()), (False, "WIRE_SIZE"))
rec("F-39 H1-02", "depth17 truncated", sl.jcs_validate(('{"a":' + "[" * 16).encode()), (False, "WIRE_SIZE"))
rec("F-39 H1-02", "depth17 after trailing", sl.jcs_validate(b'{"a":1}' + b"[" * 17 + b"]" * 17), (False, "WIRE_SIZE"))
rec("F-39 H1-02", "closer underflow then depth", sl.jcs_validate(b'{"a":1}}' + b"[" * 17), (False, "WIRE_JSON"))
# ---- H1-03 parser traps
for b, want in ((b'{"a":-0,"b":"\\t"}', (False, "WIRE_NUMBER")), (b'{"a":1e9999,"b":null}', (False, "WIRE_VALUE")),
                (b'{"\\uD800":1,"\\uD800":2}', (False, "WIRE_DUPLICATE")), (b'{"\\uD800":1,"\\uD801":2}', (False, "WIRE_STRING")),
                (b'{"a":"\\uD800","b":null}', (False, "WIRE_VALUE")), (b'{"a":"\\uD800","b":01}', (False, "WIRE_NUMBER"))):
    rec("F-39 H1-03", b.decode(), sl.jcs_validate(b), want)
# ---- H1-08 CBOR (text now pins RFC 8949 bytewise order)
rec("F-39 H1-08", "{-1:1,24:2} length-first", sl._is_valid_cbor_map(bytes.fromhex("a22001181802")), False)
rec("F-39 H1-08", "{24:2,-1:1} bytewise", sl._is_valid_cbor_map(bytes.fromhex("a21818022001")), True)
# ---- H1-09 clientData integral floats / underflow
p256_sk = sl.deterministic_p256_privkey("poc39-p256"); p256_pk = sl.p256_compressed_pubkey(p256_sk)
d9 = sl.sha256(b"poc39-h09"); ad9 = sl.fido2_make_authenticator_data("example.com", flags=0x05)
cd_base = f'"type":"webauthn.get","challenge":"{sl.base64url_nopad(d9)}","origin":"https://example.com"'
def verify_cd(cd):
    sig = sl.p256_sign_low_s(sl.sha256(ad9 + sl.sha256(cd)), p256_sk)
    return sl.fido2_verify_entry("fido2-es256", d9, p256_pk, sig, ad9.hex(), cd.hex(), "example.com")
for tok in ("9007199254740992.0", "9007199254740992e0", "1e20", "1e-9999"):
    rec("F-39 H1-09", tok, verify_cd(("{" + cd_base + f',"x":{tok}' + "}").encode()), (False, 0))
# ---- NEW-S1-03 allow_untyped breaks NameValue m / ClaimObject
rec("F-39 NEW-S1-03", "NameValue {m} allow_untyped", v_all.verify_wire_bytes(sl.jcs_encode({"m": {"h": h32("man-h"), "s": 1}}), allow_untyped=True)[0], True)
rec("F-39 NEW-S1-03", "ClaimObject allow_untyped", v_all.verify_wire_bytes(sl.jcs_encode({"key": "bio", "value": "hi"}), allow_untyped=True)[0], True)
# ---- NEW-S1-04 C1 in native origin
rec("F-39 NEW-S1-04", "android:apk\\x80 native", sl._is_valid_native_fido2_origin("android:apk-key-hash:ab\x80c"), False)
# ---- NEW-S1-05 uppercase DNS
rec("F-39 NEW-S1-05", "https://EXAMPLE.COM/", sl.validate_https_uri("https://EXAMPLE.COM/"), False)
rec("F-39 NEW-S1-05", "blossom://EXAMPLE.COM/..", sl.validate_locator_uri("blossom://EXAMPLE.COM/" + "a" * 64), False)
# ---- NEW-S1-06 NIP-19 TLV-1 illegal chars, sftp traversal
bad_relay = "wss://relay.example.com/<script>"
nprof = "nostr:" + sl.bech32_encode("nprofile", b"\x00\x20" + b"\x11" * 32 + b"\x01" + bytes([len(bad_relay)]) + bad_relay.encode())
rec("F-39 NEW-S1-06", "nprofile TLV1 '<script>'", sl.validate_locator_uri(nprof), False)
rec("F-39 NEW-S1-06", "sftp ../ traversal", sl.validate_locator_uri("sftp://example.com/a/../../etc/passwd"), False)
# ---- NEW-S1-07 surrogate key leak, _uses_webauthn_fido2
ok_s, err_s = v_core._verify_object_wire({"\ud800": 1})
rec("F-39 NEW-S1-07", "surrogate key code", err_s, "WIRE_STRING")
rec("F-39 NEW-S1-07", "_uses_webauthn_fido2(authdata/clientdata)", sv._uses_webauthn_fido2({"authenticator_data_hex": "00", "client_data_hex": "00"}), True)
diff = [r for r in rows if not r[4]]
print(f"{len(rows) - len(diff)}/{len(rows)} match the fixed behavior; DIFF: {[r[1] for r in diff]}")
