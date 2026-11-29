#!/usr/bin/env python3
"""
VERIFICATION HARNESS (no exploit found) — "sneak a FIDO2 construct past Step 9a when `webauthn-fido2` is
disabled" (SPEC-01 §7 Step 9a) and the FIDO2 checks that DO hold when the module is enabled.

(The opposite direction — a valid Core object false-triggering the gate, and the scanner crash — IS
broken; see poc_01 / poc_02. The origin / CBOR / I-JSON / rp_id weaknesses are poc_03..poc_07.)

A. Every published conformance case of module `webauthn-fido2` that ADMITs with the module enabled is
   replayed on a core-only verifier through its real entrypoint (auth-challenge, auth-upgrade,
   owner-command, invocation, statement): all must refuse `ACTION_UNSUPPORTED` with zero journal writes.
B. Every wire object in the published vectors that carries a FIDO2 construct refuses
   `ACTION_UNSUPPORTED` on a core-only verifier (covers set entries, grants with `min_presence`,
   key/group recipients, device signature sets).
C. Hiding attempts: FIDO2 members moved under the scanner's opaque keys (`extensions`, `arguments`,
   `claims`, `params`) or split across policy / sig entries are either schema-refused or semantically
   inert (the signature policy that actually authenticates stays visible to the gate).
D. With the module enabled: UP / UV / AT / ED flag rules, exact challenge binding (no base64url
   malleability), `crossOrigin` / `topOrigin`, origin syntax, `payload.rp_id == policy.rp_id`,
   `expected_rp_id`, presence downgrade (`uv` entry, `up` assertion), and FIDO2 inside
   `guardian_approvals` are all enforced.

Exit code 0 == every expectation holds (VERIFIED — NO EXPLOIT FOUND for the sneak direction).
"""

from __future__ import annotations

import copy
import glob
import json
import os
import struct

from _common import (FIDO2_BASE_CASE, FIDO2_P256_SK, ROOT, Report, core_verifier, fido2_verifier, load_case, load_vector,
                     named_fido2_auth_case, run_case, sl, sv, wire)

R = Report("HARNESS  Step 9a `webauthn-fido2` gate (sneak direction) + FIDO2 assertion rules")
core = core_verifier()
f2 = fido2_verifier()

# ------------------------------------------------------------------------------------------------- A
R.section("A. Published fido2 ADMIT cases replayed on a core-only verifier (real entrypoints)")
cases = load_vector("security-conformance.json")["cases"]
admit_f2 = [c for c in cases if c.get("module") == "webauthn-fido2" and c["expected_verdict"] == "ADMIT"]
by_runner: dict[str, int] = {}
all_gated = True
for c in admit_f2:
    c_on = copy.deepcopy(c)
    if run_case(c_on) != ("ADMIT", None):
        all_gated = False
        R.info(f"baseline did not ADMIT: {c['id']}")
        continue
    c_off = copy.deepcopy(c)
    c_off["inputs"]["enabled_modules"] = ["core"]
    c_off["inputs"]["expect_zero_writes"] = True
    res = run_case(c_off)
    by_runner[c["runner"]] = by_runner.get(c["runner"], 0) + 1
    if res != ("REFUSE", "ACTION_UNSUPPORTED"):
        all_gated = False
        R.info(f"NOT GATED: {c['id']} -> {res}")
R.check(f"{len(admit_f2)} ADMIT cases across {dict(sorted(by_runner.items()))}: all REFUSE ACTION_UNSUPPORTED when disabled", all_gated)

# ------------------------------------------------------------------------------------------------- B
R.section("B. Every FIDO2-bearing wire object in the published vectors is gated")
found: dict[bytes, tuple[str, dict]] = {}


def walk(o: object) -> None:
    if isinstance(o, dict):
        t = o.get("type") if isinstance(o.get("type"), str) else (o["payload"].get("type") if isinstance(o.get("payload"), dict) else None)
        if isinstance(t, str) and t.startswith("seallink-"):
            try:
                raw = sl.jcs_encode(o)
            except ValueError:
                raw = None
            if raw is not None and (b"fido2-" in raw or b'"up"' in raw or b'"uv"' in raw or b"authenticator_data_hex" in raw):
                found.setdefault(raw, (t, o))
        for x in o.values():
            walk(x)
    elif isinstance(o, list):
        for x in o:
            walk(x)


for f in sorted(glob.glob(os.path.join(ROOT, "vectors", "*.json"))):
    with open(f, encoding="utf-8") as fh:
        walk(json.load(fh))
per_type: dict[str, int] = {}
gated = True
for raw, (t, o) in found.items():
    if wire(f2, o) != "OK":
        continue  # only objects that are valid with the module enabled are interesting
    per_type[t] = per_type.get(t, 0) + 1
    if wire(core, o) != "ACTION_UNSUPPORTED":
        gated = False
        R.info(f"NOT GATED: {t}: {wire(core, o)}")
R.check(f"{sum(per_type.values())} valid FIDO2-bearing objects of {len(per_type)} types -> ACTION_UNSUPPORTED on core-only", gated and len(per_type) >= 6,
        ", ".join(f"{k.split('-', 1)[1]}={v}" for k, v in sorted(per_type.items())))

# ------------------------------------------------------------------------------------------------- C
R.section("C. Hiding FIDO2 members from the scanner")
base = load_case(FIDO2_BASE_CASE)
ac = base["inputs"]["challenge"]
R.check("control: fido2 auth-challenge -> OK (module on) / ACTION_UNSUPPORTED (off)", wire(f2, ac) == "OK" and wire(core, ac) == "ACTION_UNSUPPORTED")
# C1: move the signature set under an opaque key name
hid = {"payload": ac["payload"], "extensions": {"signatures": ac["signatures"]}}
R.check("signature set relocated under `extensions` -> schema refusal", wire(core, hid) == "WIRE_MEMBER", wire(core, hid))
# C2: policy without alg (looks like bip340) but FIDO2 sig entries
split = copy.deepcopy(ac)
split["signatures"]["policy"] = {"m": 1, "pks": split["signatures"]["policy"]["pks"]}
R.check("policy.alg removed, FIDO2 sig entries kept -> refused on both module sets", wire(core, split) != "OK" and wire(f2, split) != "OK",
        f"core={wire(core, split)} fido2={wire(f2, split)}")
# C3: payload says bip340, signature set is fido2
mix = copy.deepcopy(ac)
mix["payload"] = {k: v for k, v in mix["payload"].items() if k != "rp_id"}
mix["payload"]["auth_alg"] = "bip340"
mix["payload"]["auth_pubkey"] = sl.xonly_pubkey(sl.deterministic_privkey("audit:mix"))
R.check("payload.auth_alg=bip340 with a fido2 signature set -> still gated on core-only", wire(core, mix) == "ACTION_UNSUPPORTED", wire(core, mix))
# C4: device entry: FIDO2 presence on a non-FIDO2 key (would let `up`/`uv` appear without `alg`)
dev = next(o for _, (t, o) in found.items() if t == "seallink-device-entry/1")
dev_plain = {k: v for k, v in dev.items() if k not in ("alg", "rp_id")}
dev_plain["key"] = sl.xonly_pubkey(sl.deterministic_privkey("audit:dev"))
R.check("device entry bip340 key + presence 'uv' -> schema refusal (never reaches semantics)", wire(f2, dev_plain) == "WIRE_MEMBER", wire(f2, dev_plain))
# C5: invocation `arguments` is opaque: FIDO2-looking members there are inert, the signing policy is still inspected
inv_case = load_case("d16-q5-contract-bound-name-recipient-fido2-uv-admit")
inv = inv_case["inputs"]["invocation"]
R.check("fido2-signed invocation -> ACTION_UNSUPPORTED on core-only regardless of `arguments`", wire(core, inv) == "ACTION_UNSUPPORTED")
fx_plain = load_case("d16-h09-role-key-64hex-to-hashpin-same-policy-admit")
R.check("control: bip340 invocation case ADMITs on core-only", run_case(copy.deepcopy(fx_plain)) == ("ADMIT", None))

# ------------------------------------------------------------------------------------------------- D
R.section("D. Assertion rules with the module enabled (Tier1Verifier.verify_auth_challenge, named mode, entry presence 'uv')")
payload = ac["payload"]
digest = sl.signing_digest(payload)
rph = sl.sha256(b"example.org")
ch = sl.base64url_nopad(digest)


def ad(flags: int, ext: bytes = b"") -> bytes:
    return rph + bytes([flags]) + struct.pack(">I", 7) + ext


def cdj(**over: object) -> bytes:
    d = {"type": "webauthn.get", "challenge": ch, "origin": "https://sso.example.org"}
    d.update(over)
    return json.dumps({k: v for k, v in d.items() if v is not None}, separators=(",", ":")).encode()


WS = ("REFUSE", "WIRE_SIGNATURE")
R.check("control: UP|UV (0x05) -> ADMIT", named_fido2_auth_case(auth_data=ad(0x05)) == ("ADMIT", None))
R.check("UP only (0x01) against a 'uv' entry -> WIRE_SIGNATURE (no presence downgrade)", named_fido2_auth_case(auth_data=ad(0x01)) == WS)
R.check("UV without UP (0x04) -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=ad(0x04)) == WS)
R.check("zero flags -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=ad(0x00)) == WS)
R.check("AT flag (0x45) -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=ad(0x45)) == WS)
R.check("ED=0 with trailing bytes -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=ad(0x05, b"\xa0")) == WS)
R.check("ED=1 with no extension bytes -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=ad(0x85)) == WS)
R.check("wrong rpIdHash -> WIRE_SIGNATURE", named_fido2_auth_case(auth_data=sl.sha256(b"evil.org") + bytes([0x05]) + struct.pack(">I", 7)) == WS)
other = sl.base64url_nopad(sl.sha256(b"other"))
R.check("challenge of another digest -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(challenge=other)) == WS)
R.check("padded base64url challenge -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(challenge=ch + "=")) == WS)
R.check("standard-alphabet / case-folded challenge -> WIRE_SIGNATURE",
        named_fido2_auth_case(client_data=cdj(challenge=ch.replace("-", "+").replace("_", "/") if ("-" in ch or "_" in ch) else ch.swapcase())) == WS)
R.check("type webauthn.create -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(type="webauthn.create")) == WS)
R.check("crossOrigin true -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(crossOrigin=True)) == WS)
R.check("crossOrigin 'false' (string) -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(crossOrigin="false")) == WS)
R.check("topOrigin present -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(topOrigin="https://sso.example.org")) == WS)
R.check("origin missing -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(origin=None)) == WS)
for bad_origin in ("http://sso.example.org", "HTTPS://sso.example.org", "https://sso.example.org/", "https://sso.example.org?x", "https://sso.example.org#x",
                   "https://u@sso.example.org", "https://sso.example.org.", "https://SSO.example.org", "https://sso.example.org:0", "https://sso.example.org:65536",
                   "https://sso.example.org:080", "https://evil.org\\sso.example.org", "https://evilexample.org", "https://example.org.evil.org", "javascript:alert(1)", ""):
    R.check(f"origin {bad_origin!r} -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj(origin=bad_origin)) == WS)
R.check("array-root clientDataJSON -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=b"[]") == WS)
R.check("BOM-prefixed clientDataJSON -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=b"\xef\xbb\xbf" + cdj()) == WS)
R.check("NaN member -> WIRE_SIGNATURE", named_fido2_auth_case(client_data=cdj()[:-1] + b',"x":NaN}') == WS)
R.check("expected_rp_id mismatch -> AUTH_CHALLENGE_INVALID", named_fido2_auth_case(expected_rp_id="sso.example.org") == ("REFUSE", "AUTH_CHALLENGE_INVALID"))

R.section("D2. rp_id consistency and guardian approvals")
env_rp = sl.sign_envelope({**payload, "rp_id": "example.org"}, [FIDO2_P256_SK], alg="fido2-es256", rp_id="sso.example.org", origin="https://sso.example.org")
R.check("payload.rp_id != signatures.policy.rp_id -> WIRE_SIGNATURE at the wire step", wire(f2, env_rp) == "WIRE_SIGNATURE", wire(f2, env_rp))
c_svc = copy.deepcopy(base)
c_svc["inputs"]["service_id"] = "sso.other.org"
for rec in c_svc["inputs"]["journal"]["auth_nonces"].values():
    rec["service_id"] = "sso.other.org"
c_svc["inputs"]["challenge"] = sl.sign_envelope({**payload, "service_id": "sso.other.org"}, [FIDO2_P256_SK], alg="fido2-es256", rp_id="example.org",
                                                origin="https://example.org", fido2_flags=0x05)
R.check("rp_id not a suffix of service_id host -> AUTH_CHALLENGE_INVALID", run_case(c_svc) == ("REFUSE", "AUTH_CHALLENGE_INVALID"), str(run_case(copy.deepcopy(c_svc))))
for svc in ("https://sso.example.org@evil.org", "https://evil.org?sso.example.org", "https://evil.org#.example.org", "example.org.evil.org", "notexample.org", "org"):
    R.check(f"_rp_id_matches_service('example.org', {svc!r}) is False", sv._rp_id_matches_service("example.org", svc) is False)
ga_payload = {"type": "seallink-assent/1", "x": "1"}
ga_digest = sl.guardian_approval_digest(ga_payload, 1, "id/g")
ga_entry = sl.fido2_sign_entry("fido2-es256", ga_digest, FIDO2_P256_SK, "example.org")
ga_env = {"guardian_approvals": [{"guardian_name": "id/g", "revision": 1, "slot": 1, "signatures": {
    "policy": {"alg": "fido2-es256", "m": 1, "pks": [ga_entry["pk"]], "rp_id": "example.org"}, "sigs": [ga_entry]}}], "payload": ga_payload}
R.check("FIDO2 (any device alg) inside guardian_approvals[] -> WIRE_MEMBER in the reference", sl.verify_envelope_signatures(ga_env) == (False, "WIRE_MEMBER"),
        str(sl.verify_envelope_signatures(ga_env)))

R.finish(
    "VERIFIED — NO EXPLOIT FOUND: no FIDO2 construct passes Step 9a when the module is disabled; flag / challenge / "
    "syntax rules hold when enabled.",
    "UNEXPECTED — at least one gate / FIDO2 expectation failed (inspect the unchecked lines above).",
)
