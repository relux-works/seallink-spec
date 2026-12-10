#!/usr/bin/env python3
"""H-03 PoC: SPEC-03 §5 item 1 expected-host derivation. A bare-host service_id (an allowed form, `host[:port]`) that does
not match sig_rp_id is ALSO a valid NameStr (^[a-z0-9][a-z0-9./_-]{0,254}$), so the text's `else if expected_rp_id is configured
AND service_id is a valid NameStr -> {expected_rp_id}` branch applies and admits an apex-origin assertion; the reference
refuses AUTH_CHALLENGE_INVALID (it never reaches the NameStr branch once service_id parses as an origin).
Prints RESULT: CONFIRMED / NOT-CONFIRMED; exit 0 / 1 (2 on error)."""
from __future__ import annotations
import importlib.util, json, re, sys
from pathlib import Path
try:
    HERE = Path(__file__).resolve().parent
    ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat")
    spec = importlib.util.spec_from_file_location("p08", str(HERE / "prior_r23_3" / "poc_08_fido2_apex_fallback.py"))
    p08 = importlib.util.module_from_spec(spec); spec.loader.exec_module(p08)
    sl, sv = p08.sl, p08.sv
    sk = sl.deterministic_p256_privkey("h03-fido2"); pk = sl.p256_compressed_pubkey(sk)
    name_str = re.compile(json.loads((ROOT / "schemas/common.schema.json").read_text())["$defs"]["NameStr"]["pattern"])
    s03 = (ROOT / "spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8").splitlines()[177]
    anchor = ("if `service_id` parses as a valid web origin matching `sig_rp_id`" in s03
              and "else if `expected_rp_id` is configured AND `service_id` is a valid `NameStr`" in s03
              and "derive `{expected_rp_id}`" in s03)
    s03_host_form = "the verified HTTPS origin host `host[:<1..65535>]`" in s03

    def text_expected_hosts(service_id: str, sig_rp_id: str, expected_rp_id: str | None):
        """Literal SPEC-03:178 derivation (no explicit expected_origin_hosts)."""
        parsed = sv._parse_service_origin(service_id, allow_http_localhost=False)  # strict web-origin parse incl. bare host[:port]
        if parsed is not None:
            _scheme, host, _port = parsed
            if host == sig_rp_id or (sig_rp_id != "localhost" and host.endswith("." + sig_rp_id)):
                return {sv._service_expected_origin_entry(service_id)}
        if expected_rp_id is not None and name_str.fullmatch(service_id):
            return {expected_rp_id}
        return None  # fail closed AUTH_CHALLENGE_INVALID

    def text_verdict(service_id, origin, rp):
        hosts = text_expected_hosts(service_id, rp, rp)
        if hosts is None:
            return ("REFUSE", "AUTH_CHALLENGE_INVALID")
        d = sl.sha256(b"h03-digest"); ad = sl.fido2_make_authenticator_data(rp, flags=0x05)
        cd = sl.fido2_make_client_data(d, origin)
        sig = sl.p256_sign_low_s(sl.sha256(ad + sl.sha256(cd)), sk)
        ok, _ = sl.fido2_verify_entry("fido2-es256", d, pk, sig, ad.hex(), cd.hex(), rp, expected_hosts=frozenset(hosts))
        return ("ADMIT", None) if ok else ("REFUSE", "WIRE_SIGNATURE")

    probes = [
        # (service_id, origin, rp_id/expected_rp_id, role)
        ("login.example.com", "https://example.org", "example.org", "attack: bare host != rp -> apex fallback"),
        ("login.example.com:8443", "https://example.org", "example.org", "attack: bare host:port != rp"),
        ("id/sso-host", "https://example.org", "example.org", "control: real NameStr service_id"),
        ("https://login.example.com", "https://example.org", "example.org", "control: URI service_id (not a NameStr)"),
        ("sso.example.org", "https://sso.example.org", "example.org", "control: honest bare subdomain"),
    ]
    diverge = 0
    for svc, origin, rp, role in probes:
        ref = p08.run_auth_challenge(svc, origin, sk, pk, rp_id=rp)
        txt = text_verdict(svc, origin, rp)
        flag = "DIVERGE" if ref != txt else "same"
        if ref != txt:
            diverge += 1
        print(f"{flag:8s} {role:45s} service_id={svc!r} origin={origin!r} rp=expected_rp_id={rp!r}: reference={ref} text-literal={txt} NameStr={bool(name_str.fullmatch(svc))}")
    print(f"text anchors present: SPEC-03:178 branch order={anchor}; bare host form allowed={s03_host_form}")
    if anchor and s03_host_form and diverge >= 1:
        print(f"RESULT: CONFIRMED -- {diverge} probe(s): text-literal SPEC-03:178 admits an apex-origin assertion for a mismatched bare-host service_id via the NameStr branch; reference refuses AUTH_CHALLENGE_INVALID")
        sys.exit(0)
    print("RESULT: NOT-CONFIRMED -- no divergence between text-literal derivation and reference")
    sys.exit(1)
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    import traceback; traceback.print_exc()
    print(f"RESULT: NOT-CONFIRMED -- error {type(e).__name__}: {e}")
    sys.exit(2)
