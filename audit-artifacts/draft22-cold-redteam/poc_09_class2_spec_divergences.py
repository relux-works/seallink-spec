#!/usr/bin/env python3
"""
PoC 09 — Class II (Spec-Only Clean-Room Divergence Vulnerabilities):
         D-01 (BLOCKER, H4-01), D-02 (HIGH, H1-01), D-03 (MEDIUM/HIGH, H1-02)

Every finding demonstrated here is a case where the Python reference verifier (`tools/*.py`)
contains an undocumented defense OR deviates from normative prose in `spec/` + `registry/`,
so a conforming Go/Rust clean-room implementation reading ONLY `spec/` + `schemas/` + `registry/`
either breaks interoperability or is directly exploitable!

1. D-01 — BLOCKER (`spec/SPEC-05-contracts-and-credentials.md:195` vs `tools/seallink_ref.py:3922-3930`):
   - `SPEC-05 §6:195` literally mandates:
       "initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`"
   - This is the EXACT LOGICAL INVERSION of RFC 9162 §2.1.4.2 and of `tools/seallink_ref.py:3922-3930`
     (`if (first & (first - 1)) == 0: proof = [first_root_b] + proof; fr = sr = proof[0]`,
      meaning `fr = sr = first_root` WHEN `m` IS a power of two, and `proof[0]` when `m` is NOT!).
   - A clean-room Go/Rust implementation following `SPEC-05 §6:195` verbatim REJECTS EVERY valid
     RFC 9162 consistency proof for `0 < m < n` (and crashes with IndexError on `m=2, n=4` or
     fails hash comparison on `m=2, n=3`, `m=3, n=5`, `m=4, n=7`)!

2. D-02 — HIGH (`spec/SPEC-01-wire-and-crypto.md:231-238` + `registry/locator-schemes.json:15-38`
   vs `tools/seallink_ref.py:5213`):
   - `SPEC-01 §7 Step 9b.2` and `registry/locator-schemes.json` declare the explicit CIDR and DNS
     name/suffix tables as the "sole SSOT" without mentioning trailing-dot rejection or alphabetic-
     leading TLD (`is_valid_rp_id`).
   - Python blocks trailing-dot FQDNs (`https://localhost./x`, `https://meta.internal./x`,
     `wss://localhost./`, `blossom://localhost./<64hex>`) and non-canonical OS-resolvable IPv4
     literals (`https://127.1/x`, `https://0177.0.0.1/x`, `https://0x7f.0.0.1/x`,
     `https://169.254.43518/latest/meta-data/`, `https://2130706433/x`) SOLELY via undocumented
     `return "." in host_l and is_valid_rp_id(host_l)` at `seallink_ref.py:5213`.
   - A spec-literal Go/Rust verifier following `SPEC-01 §7` + `registry/locator-schemes.json`
     ADMITS ALL 9 of these SSRF bypass URIs!

3. D-03 — MEDIUM/HIGH (`spec/SPEC-01-wire-and-crypto.md:90` vs `tools/seallink_ref.py:1518-1544` &
   `tools/seallink_verifier.py:289-300, 4546-4554`):
   - `SPEC-01 §4.1:90` rule 3(b) requires only `<ascii-host> MUST belong to expected_hosts` without
     defining port parsing/default-port matching on `expected_hosts`.
   - A spec-literal Go/Rust verifier matching `<ascii-host>` alone ADMITS a cross-port WebAuthn
     assertion signed for origin `https://auth.example.com:9999` against `service_id = "https://auth.example.com"`,
     whereas Python enforces `eh_port == port` (`443 != 9999`) and refuses `WIRE_SIGNATURE`!

(Note: Class II D-04 — undocumented RFC 2045 MIME parameter stripping on `verify_migration` —
is demonstrated alongside Class I F-06 in `poc_06_migration_secret_filter_bypass.py`.)
"""

from __future__ import annotations

import ipaddress
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl


# ==============================================================================
# D-01: Spec-Literal RFC 9162 §2.1.4.2 Verifier (per SPEC-05 §6:195 VERBATIM!)
# ==============================================================================
def spec_literal_rfc9162_verify_consistency(
    m: int, n: int, first_root_hex: str, second_root_hex: str, proof_hex: list[str]
) -> bool:
    """Implements SPEC-05 §6:195 verbatim:
      "initializing `fr = sr = proof[0]` if `m` is a power of two else `first_root`"
    """
    if m <= 0 or m > n or len(proof_hex) > 64:
        return False
    first_root = bytes.fromhex(first_root_hex)
    second_root = bytes.fromhex(second_root_hex)
    if m == n:
        return len(proof_hex) == 0 and first_root == second_root
    proof = [bytes.fromhex(h) for h in proof_hex]
    fn = m - 1
    sn = n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    is_pow2 = (m & (m - 1)) == 0
    # SPEC-05 §6:195 INVERTED BRANCH:
    if is_pow2:
        if not proof:
            return False
        fr = sr = proof[0]
        idx = 1
    else:
        fr = sr = first_root
        idx = 0
    for c in proof[idx:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = sl.ckpt_node(c, fr)
            sr = sl.ckpt_node(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = sl.ckpt_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


# ==============================================================================
# D-02: Spec-Literal Public Locator Host Check (per SPEC-01 §7 + locator-schemes.json)
# ==============================================================================
def spec_literal_is_public_locator_host(host: str, reg_doc: dict[str, Any]) -> bool:
    """Implements SPEC-01 §7 Step 9b.2 + registry/locator-schemes.json literally,
    WITHOUT the undocumented `is_valid_rp_id` check in tools/seallink_ref.py:5213.
    """
    h = host.lower().strip()
    if not h:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    rules = reg_doc["ssrf_protection_rules"]
    all_cidrs: list[str] = []
    for k, v_list in rules.items():
        if k.startswith("block_") and k not in ("block_nonpublic_dns_names", "block_nonpublic_dns_suffixes"):
            all_cidrs.extend(v_list)
    # Try standard strict IP parsing (as in Go net/netip.ParseAddr / Rust IpAddr::from_str)
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        for c in all_cidrs:
            net = ipaddress.ip_network(c, strict=False)
            if net.version == ip.version and ip in net:
                return False
        return True
    except ValueError:
        pass
    # Check registry exact names and suffixes verbatim (SPEC-01 §7 Step 9b.2 + locator-schemes.json:27-28)
    if h in set(rules["block_nonpublic_dns_names"]):
        return False
    for suf in rules["block_nonpublic_dns_suffixes"]:
        if h.endswith(suf):
            return False
    return True


def main() -> None:
    # --------------------------------------------------------------------------
    # 1. D-01 (BLOCKER): SPEC-05 §6:195 Inverted RFC 9162 Consistency Proof Rule
    # --------------------------------------------------------------------------
    leaves = [sl.ckpt_leaf(i + 1, sl.sha256(f"d01-state-{i}".encode()).hex()) for i in range(8)]
    tested_pairs = [(2, 3), (2, 4), (3, 5), (4, 7), (5, 8)]
    for m, n in tested_pairs:
        r_m = sl.rfc9162_mth(leaves[:m]).hex()
        r_n = sl.rfc9162_mth(leaves[:n]).hex()
        proof_obj = sl.rfc9162_consistency_proof(leaves, m, n)
        proof_hashes = proof_obj["hashes"]
        py_ok = sl.rfc9162_verify_consistency(m, n, r_m, r_n, proof_hashes)
        spec_ok = spec_literal_rfc9162_verify_consistency(m, n, r_m, r_n, proof_hashes)
        assert py_ok is True, f"Python RFC 9162 control failed on ({m},{n})"
        assert spec_ok is False, f"Spec-literal unexpectedly passed on ({m},{n})!"

    print("[PASS] D-01 (H4-01 — Class II BLOCKER): SPEC-05 §6:195 logical inversion CONFIRMED!")
    print(f"       All {len(tested_pairs)} valid RFC 9162 consistency proofs {tested_pairs}:")
    print("       Spec-literal verifier -> REJECTS 5/5 (0% pass) | Python control -> ACCEPTS 5/5 (100% pass)")

    # --------------------------------------------------------------------------
    # 2. D-02 (HIGH): Undocumented `is_valid_rp_id` SSRF Guard in `is_public_locator_host`
    # --------------------------------------------------------------------------
    loc_reg = json.loads((REPO_ROOT / "registry" / "locator-schemes.json").read_text(encoding="utf-8"))
    ssrf_uris = [
        ("https://localhost./secret", "https"),
        ("https://meta.internal./latest", "https"),
        ("https://svc.local./admin", "https"),
        ("wss://localhost./relay", "wss"),
        (f"blossom://localhost./{'ab' * 32}", "blossom"),
        ("https://127.1/admin", "https"),
        ("https://0177.0.0.1/admin", "https"),
        ("https://0x7f.0.0.1/admin", "https"),
        ("https://169.254.43518/latest/meta-data/", "https"),
        ("https://2130706433/admin", "https"),
    ]
    for uri, _scheme in ssrf_uris:
        host = urlsplit(uri).hostname or ""
        spec_admits = spec_literal_is_public_locator_host(host, loc_reg)
        py_admits = sl.is_public_locator_host(host)
        assert spec_admits is True, f"Spec-literal unexpectedly blocked {uri}"
        assert py_admits is False, f"Python control unexpectedly admitted {uri}"

    # Positive control: legitimate public host accepted by BOTH
    assert spec_literal_is_public_locator_host("mirror.example.com", loc_reg) is True
    assert sl.is_public_locator_host("mirror.example.com") is True

    print(f"[PASS] D-02 (H1-01 — Class II HIGH): Undocumented SSRF guard (`is_valid_rp_id`) CONFIRMED!")
    print(f"       All {len(ssrf_uris)} trailing-dot & non-canonical IPv4 SSRF bypasses (e.g. https://localhost./, https://127.1/, https://169.254.43518/):")
    print("       Spec-literal (locator-schemes.json SSOT) -> ADMITS 10/10 | Python control -> BLOCKS 10/10")

    # --------------------------------------------------------------------------
    # 3. D-03 (MEDIUM/HIGH): Undocumented `effective_port` Matching on `expected_hosts` in WebAuthn Origin
    # --------------------------------------------------------------------------
    # Build a valid real fido2-es256 WebAuthn assertion signed for https://auth.example.com:9999
    # while rp_id="auth.example.com" and service_id="https://auth.example.com" (port 443!).
    sk_p256 = sl.deterministic_privkey("poc09:fido2-es256")
    pk_p256 = sl.p256_compressed_pubkey(sk_p256)
    digest = sl.sha256(b"poc09-auth-challenge")
    rp_id = "auth.example.com"
    wrong_port_origin = "https://auth.example.com:9999"
    right_port_origin = "https://auth.example.com"
    sig_wrong_port = sl.fido2_sign_entry(
        "fido2-es256", digest, sk_p256, rp_id, origin=wrong_port_origin, flags=5
    )
    sig_right_port = sl.fido2_sign_entry(
        "fido2-es256", digest, sk_p256, rp_id, origin=right_port_origin, flags=5
    )

    # Spec-literal rule 3(b) (SPEC-01 §4.1:90): checks ONLY `<ascii-host> in expected_hosts` (ignoring port!)
    expected_hosts_service = frozenset({"https://auth.example.com"})
    expected_ascii_hosts_spec = {urlsplit(h).hostname for h in expected_hosts_service}
    parsed_wrong = urlsplit(wrong_port_origin)
    spec_literal_origin_ok = (
        parsed_wrong.scheme == "https"
        and parsed_wrong.hostname in expected_ascii_hosts_spec
    )
    assert spec_literal_origin_ok is True, "Spec-literal host-only check admits wrong port :9999"

    # Python control (`seallink_ref.py:1518-1544`): enforces effective_port (443 != 9999) and REJECTS!
    pol_f2 = {"alg": "fido2-es256", "m": 1, "pks": [pk_p256], "rp_id": rp_id}
    ok_wrong_py, err_wrong_py = sl.verify_signature_set(
        digest,
        {"policy": pol_f2, "sigs": [sig_wrong_port]},
        expected_policy=pol_f2,
        obj_type="seallink-auth-challenge/1",
        required_presence="uv",
        expected_hosts=expected_hosts_service,
    )
    ok_right_py, _ = sl.verify_signature_set(
        digest,
        {"policy": pol_f2, "sigs": [sig_right_port]},
        expected_policy=pol_f2,
        obj_type="seallink-auth-challenge/1",
        required_presence="uv",
        expected_hosts=expected_hosts_service,
    )
    assert ok_wrong_py is False and err_wrong_py == "WIRE_SIGNATURE", f"Expected Python to reject :9999, got {(ok_wrong_py, err_wrong_py)}"
    assert ok_right_py is True, "Expected Python control on default :443 to pass"

    print("[PASS] D-03 (H1-02 — Class II MEDIUM/HIGH): Undocumented WebAuthn `effective_port` check CONFIRMED!")
    print("       Origin 'https://auth.example.com:9999' vs expected_hosts={'https://auth.example.com'}:")
    print(f"       Spec-literal (<ascii-host> only) -> ADMITS | Python control -> REFUSES ({err_wrong_py}) | Default :443 -> PASSES")


if __name__ == "__main__":
    main()
