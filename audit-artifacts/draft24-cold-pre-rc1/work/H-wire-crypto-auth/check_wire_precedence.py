#!/usr/bin/env python3
"""Multi-violation precedence checks for SPEC-01 §7 (wire pipeline) against the reference.
Each probe combines two faults whose steps the text orders; the expected code is the text's FIRST failing step."""
from __future__ import annotations
import copy, json, sys
sys.path.insert(0, "/home/agent/seallink-spec-d24-cold-7a6ae2d2/audit-artifacts/draft24-cold-pre-rc1/work/H-wire-crypto-auth")
import hharness as H
sl, sv = H.sl, H.sv
ids = ["branch-wire-grant-nb-ge-na", "d7-b11-off-curve-recipient-key-refuses-wire-key", "d13-c2-stmt-profile-section-http-locator-refuse",
       "d14-h03-x25519-low-order-transport-binding-refuse", "d17-mut-wire-duplicate-delegate-pool-key-refuse",
       "d7-g09-origin-recovery-seal-script-mismatch-refuse", "d7-g09-origin-duplicate-seal-outpoint-refuse",
       "d10-h13-core-only-wire-bytes-session-open-action-unsupported", "d19-mc1-wire-auth-challenge-fido2-core-only",
       "d7-wire-branch-key-spec-invalid-m-refuse"]
cs = H.load_cases(ids)
rows = []
def chk(label, case, want):
    got = H.run(case)
    ok = got == want
    rows.append((label, got, want, ok))
    print(("OK   " if ok else "DIFF ") + f"{label}: ref={got} text={want}")
OFF_X = "00" * 32
# baselines
for i in ids:
    print("baseline", i, H.run(cs[i]), "expected", H.expected(cs[i]))
# P1: 9b.1 WIRE_INTEGER (grant nb>=na) + 9b.3 WIRE_KEY (off-curve recipient key) -> WIRE_INTEGER
c = copy.deepcopy(cs["branch-wire-grant-nb-ge-na"]); pay = c["inputs"]["object"]["payload"]
src = cs["d7-b11-off-curve-recipient-key-refuses-wire-key"]["inputs"]["object"]["payload"]
pay["recipient"] = copy.deepcopy(src["recipient"])
chk("P1 9b.1 WIRE_INTEGER + 9b.3 WIRE_KEY", c, ("REFUSE", "WIRE_INTEGER"))
# P2: 9b.2 WIRE_STRING (http locator) + 9b.4 bad signature -> WIRE_STRING
c = copy.deepcopy(cs["d13-c2-stmt-profile-section-http-locator-refuse"]); sg = c["inputs"]["object"]["signatures"]["sigs"][0]
sg["sig"] = ("00" if sg["sig"][:2] != "00" else "11") + sg["sig"][2:]
chk("P2 9b.2 WIRE_STRING + 9b.4 WIRE_SIGNATURE", c, ("REFUSE", "WIRE_STRING"))
# P3: 9b.2 WIRE_STRING + 9b.3 off-curve signer key (policy + sig entry) -> WIRE_STRING
c = copy.deepcopy(cs["d13-c2-stmt-profile-section-http-locator-refuse"]); sigs = c["inputs"]["object"]["signatures"]
sigs["policy"]["pks"] = [OFF_X]; sigs["sigs"][0]["pk"] = OFF_X
chk("P3 9b.2 WIRE_STRING + 9b.3 WIRE_KEY", c, ("REFUSE", "WIRE_STRING"))
# P4: 9b.3 WIRE_KEY (x25519 low-order) + 9b.4 bad signature -> WIRE_KEY
c = copy.deepcopy(cs["d14-h03-x25519-low-order-transport-binding-refuse"]); sg = c["inputs"]["object"]["signatures"]["sigs"][0]
sg["sig"] = ("00" if sg["sig"][:2] != "00" else "11") + sg["sig"][2:]
chk("P4 9b.3 WIRE_KEY + 9b.4 WIRE_SIGNATURE", c, ("REFUSE", "WIRE_KEY"))
# P5: 9b.4 bad signature + 9b.5 WIRE_CONSTRAINT (dup pool) -> WIRE_SIGNATURE
c = copy.deepcopy(cs["d17-mut-wire-duplicate-delegate-pool-key-refuse"]); obj = c["inputs"]["object"]
sg = obj["signatures"]["sigs"][0]; sg["sig"] = ("00" if sg["sig"][:2] != "00" else "11") + sg["sig"][2:]
chk("P5 9b.4 WIRE_SIGNATURE + 9b.5 WIRE_CONSTRAINT", c, ("REFUSE", "WIRE_SIGNATURE"))
# P6: Step 10 duplicate seal outpoint (ORIGIN_UNVERIFIED) + recovery script mismatch (CHAIN_SCRIPT_UNSUPPORTED inside Step 10, listed after)
c = copy.deepcopy(cs["d7-g09-origin-recovery-seal-script-mismatch-refuse"]); o = c["inputs"]["object"]["payload"]
dup = cs["d7-g09-origin-duplicate-seal-outpoint-refuse"]["inputs"]["object"]["payload"]
print("   origin keys:", sorted(o.keys()))
# make status_seal outpoint equal binding_seal outpoint (pairwise distinct violated)
o["binding_seal"]["txid"] = o["status_seal"]["txid"]; o["binding_seal"]["vout"] = o["status_seal"]["vout"]
# re-sign with a fresh key so Step 9b.4 self-consistency passes (authoritative issuer binding is a domain check, not Step 9b.4)
c["inputs"]["object"] = sl.sign_envelope(o, [sl.deterministic_privkey("h-p6-resign")])
c_only_script = copy.deepcopy(cs["d7-g09-origin-recovery-seal-script-mismatch-refuse"])
c_only_script["inputs"]["object"] = sl.sign_envelope(c_only_script["inputs"]["object"]["payload"], [sl.deterministic_privkey("h-p6-resign")])
print("   P6 control (re-signed, script mismatch only):", H.run(c_only_script))
chk("P6 Step10 dup outpoint + recovery script mismatch", c, ("REFUSE", "ORIGIN_UNVERIFIED"))
# P7: Step 7b disabled module + Step 8 schema violation -> ACTION_UNSUPPORTED
c = copy.deepcopy(cs["d10-h13-core-only-wire-bytes-session-open-action-unsupported"])
o = json.loads(c["inputs"]["raw_bytes_utf8"]); o["payload"]["zz_unknown"] = 1
c["inputs"]["raw_bytes_utf8"] = sl.jcs_encode(o).decode("utf-8")
chk("P7 Step7b ACTION_UNSUPPORTED + Step8 WIRE_MEMBER", c, ("REFUSE", "ACTION_UNSUPPORTED"))
# P8: Step 8 schema violation + Step 9a FIDO2 on core-only -> WIRE_MEMBER
c = copy.deepcopy(cs["d19-mc1-wire-auth-challenge-fido2-core-only"]); c["inputs"]["object"]["payload"]["zz_unknown"] = 1
chk("P8 Step8 WIRE_MEMBER + Step9a ACTION_UNSUPPORTED", c, ("REFUSE", "WIRE_MEMBER"))
# P9: Step 9a FIDO2 on core-only + 9b.3 off-curve P-256 key -> ACTION_UNSUPPORTED
c = copy.deepcopy(cs["d19-mc1-wire-auth-challenge-fido2-core-only"]); ob = c["inputs"]["object"]
# this fixture carries a bip340 policy; put an off-curve x-only key (x=0) in policy + sig entry
ob["signatures"]["policy"]["pks"] = [OFF_X]; ob["signatures"]["sigs"][0]["pk"] = OFF_X
chk("P9 Step9a ACTION_UNSUPPORTED + 9b.3 WIRE_KEY", c, ("REFUSE", "ACTION_UNSUPPORTED"))
# P10: 9b.5 WIRE_CONSTRAINT (dup pool) + 9b.6 CHAIN_SCRIPT_UNSUPPORTED (invalid branch key spec m) -> WIRE_CONSTRAINT
c = copy.deepcopy(cs["d17-mut-wire-duplicate-delegate-pool-key-refuse"]); obj = c["inputs"]["object"]["payload"]
src = cs["d7-wire-branch-key-spec-invalid-m-refuse"]["inputs"]["object"]["payload"]
def find_paths(o, pred, path=()):
    if pred(o): yield path
    if isinstance(o, dict):
        for k, v in o.items(): yield from find_paths(v, pred, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from find_paths(v, pred, path + (i,))
sp_paths = list(find_paths(src, lambda x: isinstance(x, dict) and x.get("kind") == "branch"))
print("   branch policy paths in src:", sp_paths[:3])
# raw-byte probes (Steps 2-6)
def raw(label, b, want):
    v = sv.Tier1Verifier()
    ok, res = v.verify_wire_bytes(b)
    got = ("ADMIT", None) if ok else ("REFUSE", res)
    okk = got == want
    rows.append((label, got, want, okk)); print(("OK   " if okk else "DIFF ") + f"{label}: ref={got} text={want}")
raw("R1 2a BOM + 2b depth17", b"\xef\xbb\xbf" + b'{"a":' + b"[" * 17 + b"]" * 17 + b"}", ("REFUSE", "WIRE_JSON"))
raw("R2 2a trailing-space + 2b depth17", b'{"a":' + b"[" * 17 + b"]" * 17 + b"} ", ("REFUSE", "WIRE_JSON"))
raw("R3 3 dup + 4b null", b'{"a":null,"a":1}', ("REFUSE", "WIRE_DUPLICATE"))
raw("R4 4b null + 4c float", b'{"a":1.5,"b":null}', ("REFUSE", "WIRE_VALUE"))
raw("R5 4c float + 4d tab", b'{"a":1.5,"b":"\\t"}', ("REFUSE", "WIRE_NUMBER"))
raw("R6 4d DEL + 5 non-canonical order", b'{"b":"\x7f","a":1}', ("REFUSE", "WIRE_STRING"))
raw("R7 5 non-canonical + 6 unknown type", b'{"type":"x-unknown/1","a":1}', ("REFUSE", "WIRE_NOT_CANONICAL"))
raw("R8 6 unknown type + 7 oversize", sl.jcs_encode({"pad": "x" * 70000, "type": "x-unknown/1"}), ("REFUSE", "WIRE_TYPE"))
raw("R9 6 payload.type missing + root type present", sl.jcs_encode({"payload": {"a": 1}, "type": "seallink-card/1"}), ("REFUSE", "WIRE_TYPE"))
raw("R10 2c malformed-number + 3 dup", b'{"a":01,"a":2}', ("REFUSE", "WIRE_DUPLICATE"))
n_ok = sum(1 for r in rows if r[3]); print(f"{n_ok}/{len(rows)} multi-violation probes match the text's first-failing step")
