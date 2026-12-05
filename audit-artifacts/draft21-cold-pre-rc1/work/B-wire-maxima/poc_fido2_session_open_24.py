#!/usr/bin/env python3
"""PoC (slice B): can a seallink-session-open/1 carry 24 webauthn-fido2 signers in 16,384 B?

Claims under test:
  spec/SPEC-06-grants-and-delegation.md:179 "seallink-session-open/1, <= 16384 bytes [accommodating 32 BIP-340
    signers or <= 24 webauthn-fido2 signers due to ~580-650 B per FIDO2 DeviceSignatureEntry]"
  spec/SPEC-01-wire-and-crypto.md:122 "For FIDO2-signed seallink-session-open/1 ..., 16384 B fits <= 24 signers"
Builds the SMALLEST schema-valid session-open payload (op=open, 1 proof_path entry without optional fields,
1-char slot_binding, no quotas, 1-char executor name) and a fido2-es256 DeviceSignatureSet whose entries carry
the minimal honest authenticatorData (37 B, no extensions) and the minimal browser clientDataJSON
{"type","challenge","origin","crossOrigin"} for origin https://<host>.  Measures Restricted-JCS bytes.
RESULT: CONFIRMED iff 24 signers do not fit 16,384 B even with the minimal payload and an 11-char host
(i.e. inside the spec's own ~580-650 B/entry assumption), or if the BIP-340 32-signer claim fails.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import schema_errors, size, compressed, hexn, hex64, xonly, signature_set, write_json, result, OBJECT_TYPES, WORKDIR

CAP = OBJECT_TYPES["seallink-session-open/1"]["max_bytes"]


def payload():
    return {"type": "seallink-session-open/1", "network": "main", "genesis": hex64("genesis"),
            "executor": {"name": "e", "key": xonly("exec", 0)}, "proof_path": [{"grant_id": hex64("g")}],
            "op": "open", "slot_binding": "s", "quotas": [], "nonce": hex64("nonce"), "iat": 1, "exp": 2}


def fido_sigset(n, host, extra=False):
    cd = '{"type":"webauthn.get","challenge":"' + "A" * 43 + '","origin":"https://' + host + '","crossOrigin":false'
    if extra:
        cd += ',"other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"'
    cd += "}"
    pks = sorted(compressed("fido-signer", i) for i in range(n))
    return {"policy": {"alg": "fido2-es256", "m": n, "pks": pks, "rp_id": host},
            "sigs": [{"authenticator_data_hex": hexn("ad%d" % i, 74), "client_data_hex": cd.encode().hex(),
                      "pk": pk, "sig": hexn("s%d" % i, 128)} for i, pk in enumerate(pks)]}, len(cd)


def max_signers(host, extra):
    best = 0
    for n in range(1, 33):
        ss, _ = fido_sigset(n, host, extra)
        if size({"payload": payload(), "signatures": ss}) <= CAP:
            best = n
    return best


def main():
    rows = []
    for host, extra in (("example.com", False), ("example.com", True), ("a" * 20 + ".example.com", True)):
        ss, cdlen = fido_sigset(24, host, extra)
        env = {"payload": payload(), "signatures": ss}
        errs = schema_errors(env, "seallink-session-open/1")
        rows.append({"host": host, "chrome_extra_key": extra, "client_data_json_bytes": cdlen,
                     "per_entry_bytes": (size(ss["sigs"]) - 2) / 24, "bytes_24_signers": size(env),
                     "fits": size(env) <= CAP, "max_signers": max_signers(host, extra), "schema_valid": not errs,
                     "schema_errors": errs[:2]})
    bip = {"payload": payload(), "signatures": signature_set("bip", 32)}
    bip_errs = schema_errors(bip, "seallink-session-open/1")
    out = {"cap": CAP, "minimal_payload_bytes": size(payload()), "fido2": rows,
           "bip340_32_signers_bytes": size(bip), "bip340_schema_valid": not bip_errs}
    write_json(os.path.join(WORKDIR, "measurements_fido2_session_open.json"), out)
    print(f"cap={CAP} minimal payload={size(payload())} B; BIP-340 32-of-32 envelope={size(bip)} B valid={not bip_errs}")
    for r in rows:
        print(f"host={r['host']!r:40s} chrome_extra={r['chrome_extra_key']!s:5s} clientDataJSON={r['client_data_json_bytes']} B "
              f"per-entry={r['per_entry_bytes']:.0f} B  24-signer envelope={r['bytes_24_signers']} B fits={r['fits']} "
              f"max-signers={r['max_signers']} valid={r['schema_valid']} {r['schema_errors']}")
    if not all(r["schema_valid"] for r in rows) or not bip_errs == []:
        print("ERROR: schema-invalid instance"); sys.exit(2)
    base = rows[0]
    result(not base["fits"],
           f"24 fido2-es256 signers + minimal payload, 11-char host, {base['per_entry_bytes']:.0f} B/entry = "
           f"{base['bytes_24_signers']} B vs cap {CAP} (max {base['max_signers']} signers; Chrome extra key -> "
           f"{rows[1]['max_signers']})")


if __name__ == "__main__":
    main()
