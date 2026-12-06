#!/usr/bin/env python3
"""PoC (slice H, task 3): FIDO2 `seallink-session-open/1` signer-count bound (draft.21 L-6 / D22-FIX-11).

Claims under test (draft.23, D23-FIX-08):
  spec/SPEC-01-wire-and-crypto.md:122  "(e.g., on a typical `~680` B payload, `16384` B fits `<= 25-26` minimal signers
      with short origins, `<= 23` standard Chrome `crossOrigin:false` signers, or `<= 17` Chrome signers with an extra
      browser-specific comment/member; `32-of-32` fits BIP-340)."
  spec/SPEC-06-grants-and-delegation.md:179 (same figures, "on a `~680` B payload").

Method: the smallest schema-valid SessionOpen payload (op=open, 1-entry proof_path, 1-char slot_binding/executor name,
no quotas) + a DeviceSignatureSet of n FIDO2 signers; every instance is validated against the registered closed
schema (schemas/invocation.schema.json#/$defs/SessionOpen) and measured as Restricted-JCS bytes vs the registry cap.
clientDataJSON variants (all accepted by SPEC-01 §4.1 rule 3):
  * bare      {"type","challenge","origin"}                         (crossOrigin is optional; vectors admit it)
  * xo        {"type","challenge","origin","crossOrigin":false}     (what Chrome/Firefox/Safari normally emit)
  * chrome+   xo + Chrome's randomly-injected "other_keys_can_be_added_here" member
RESULT: CONFIRMED iff the published "<= 23 minimal" / "<= 17 typical Chrome crossOrigin:false" / "~580-690 B per entry"
figures disagree with the measured maxima (prints the table).
"""
import base64
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import OBJECT_TYPES, schema_errors, size, write_json, LOGDIR, result

T = "seallink-session-open/1"
CAP = OBJECT_TYPES[T]["max_bytes"]


def hx(tag, n):
    out, i = "", 0
    while len(out) < n:
        out += hashlib.sha256(f"{tag}/{i}".encode()).hexdigest()
        i += 1
    return out[:n]


PAD = [0]


def payload():
    # minimal schema-valid SessionOpen; PAD[0] extra characters go into slot_binding to reach a target payload size
    return {"type": T, "network": "main", "genesis": hx("genesis", 64),
            "executor": {"name": "e", "key": hx("exec", 64)}, "proof_path": [{"grant_id": hx("g", 64)}],
            "op": "open", "slot_binding": "s" * (1 + PAD[0]), "quotas": [], "nonce": hx("nonce", 64), "iat": 0, "exp": 1}


CHAL = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")  # 43 chars (exact length of any real challenge)
CHROME_EXTRA = ',"other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"'


def client_data(host, variant):
    s = '{"type":"webauthn.get","challenge":"' + CHAL + '","origin":"https://' + host + '"'
    if variant in ("xo", "chrome+"):
        s += ',"crossOrigin":false'
    if variant == "chrome+":
        s += CHROME_EXTRA
    return s + "}"


def sigset(n, alg, host, variant):
    pklen = 66 if alg == "fido2-es256" else 64
    pks = sorted(("02" + hx(f"pk{i}", 64)) if pklen == 66 else hx(f"pk{i}", 64) for i in range(n))
    cd = client_data(host, variant).encode().hex()
    return {"policy": {"alg": alg, "m": n, "pks": pks, "rp_id": host},
            "sigs": [{"authenticator_data_hex": hx(f"ad{i}", 74), "client_data_hex": cd, "pk": pk,
                      "sig": hx(f"s{i}", 128)} for i, pk in enumerate(pks)]}


def measure(alg, host, variant):
    best, rows = 0, {}
    for n in range(1, 33):
        env = {"payload": payload(), "signatures": sigset(n, alg, host, variant)}
        b = size(env)
        rows[n] = b
        if b <= CAP:
            errs = schema_errors(env, T)
            if errs:
                print("schema error", alg, host, variant, n, errs[:2])
                sys.exit(2)
            best = n
    e1 = sigset(1, alg, host, variant)
    per_entry = size(e1["sigs"][0])
    per_signer = rows[2] - rows[1]
    return {"alg": alg, "rp_id": host, "client_data": variant, "client_data_json_bytes": len(client_data(host, variant)),
            "entry_bytes": per_entry, "marginal_bytes_per_signer": per_signer, "max_signers": best,
            "bytes_at_max": rows[best], "bytes_at_max_plus_1": rows.get(best + 1)}


def main():
    base = size(payload())
    out = {}
    for target in (base, 680):
        PAD[0] = target - base
        assert size(payload()) == target and not schema_errors({"payload": payload(), "signatures": sigset(1, "fido2-eddsa", "a.b", "bare")}, T)
        scen = [("fido2-eddsa", "a.b", "bare"), ("fido2-es256", "a.b", "bare"), ("fido2-eddsa", "example.com", "bare"),
                ("fido2-es256", "example.com", "xo"), ("fido2-es256", "accounts.example-bank.com", "xo"),
                ("fido2-es256", "example.com", "chrome+"), ("fido2-es256", "accounts.example-bank.com", "chrome+")]
        out[target] = [measure(*sc) for sc in scen]
        print(f"payload {target} B (cap {CAP} B):")
        print(f"   {'alg':12s} {'rp_id':27s} {'clientData':8s} {'cdJSON':>6s} {'entry':>6s} {'max n':>5s} {'B@max':>6s} {'B@max+1':>7s}")
        for r in out[target]:
            print(f"   {r['alg']:12s} {r['rp_id']:27s} {r['client_data']:8s} {r['client_data_json_bytes']:6d} {r['entry_bytes']:6d} "
                  f"{r['max_signers']:5d} {r['bytes_at_max']:6d} {str(r['bytes_at_max_plus_1']):>7s}")
    PAD[0] = 680 - base
    t = out[680]
    minimal = max(r["max_signers"] for r in t if r["client_data"] == "bare")
    std = [r["max_signers"] for r in t if r["client_data"] == "xo"]
    plus = [r["max_signers"] for r in t if r["client_data"] == "chrome+"]
    issues = []
    if minimal not in (25, 26):
        issues.append(f"~680 B payload: minimal short-origin signers {minimal} (text '<= 25-26')")
    if max(std) != 23:
        issues.append(f"~680 B payload: standard Chrome crossOrigin:false signers {std} (text '<= 23')")
    if max(plus) != 17:
        issues.append(f"~680 B payload: Chrome + injected member signers {plus} (text '<= 17')")
    write_json(os.path.join(LOGDIR, "fido2_session_open_bound_d23.json"), {"cap": CAP, "rows": {str(k): v for k, v in out.items()}})
    result(bool(issues), "; ".join(issues) if issues else "draft.23 FIDO2 session-open figures (25-26 / 23 / 17 on a ~680 B payload) match the measured maxima")


if __name__ == "__main__":
    main()
