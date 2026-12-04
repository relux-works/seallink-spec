#!/usr/bin/env python3
"""poc_tier2_4mib_ceiling_dead — D20-DEC-9 raised seallink-tier2-name-history/1 to 4 MiB (SL-WIRE-001, §7 Steps 1/7,
registry max_bytes 4194304, PROFILE-artifact-v1 §3), but the reference applies the 1 MiB global pre-parse ceiling to
every input: Tier1Verifier.verify_wire_bytes() defaults max_b = 1048576 and _verify_object_wire() (used by
verify_tier2_name_history_page) never passes max_bytes_override. A schema-valid 1.5 MB page is refused WIRE_SIZE at
Step 1; no vector page exceeds 1 MiB, so the 4 MiB rule is unexercised.

The page is the smallest tier2 page shape in vectors/security-conformance.json (regtest, 1 header, 0 updates) with an
`auxpow` member whose parent_coinbase_hex is grown inside its schema bound (maxLength 2000000).

Usage: python3 -B poc_tier2_4mib_ceiling_dead.py [--repo PATH]
"""
import sys

sys.dont_write_bytecode = True
import copy  # noqa: E402
import os  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import REPO, REG, sl, sv, H  # noqa: E402

PAGE = {"genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "has_more": False,
        "headers": [{"header_hex": "040001000000000000000000000000000000000000000000000000000000000000000000490634c96221cb15d8c182b8bdbaaa38530be863b80942a8254dfb7927ac12e184e2006bffff7f2000000000",
                     "height": 100}],
        "limit": 10, "name": "id/e11-t2", "network": "regtest",
        "registration": {"txid": "2fdb70ab853a49adf10bdf678bab57c9ce84c04c352b8b4e1cba023243beb73b", "vout": 0},
        "type": "seallink-tier2-name-history/1", "updates": []}


def page_with_coinbase(hex_len):
    p = copy.deepcopy(PAGE)
    p["headers"][0]["auxpow"] = {"parent_header_hex": "00" * 80, "parent_coinbase_hex": "ab" * (hex_len // 2),
                                 "coinbase_branch": [], "chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1}
    return p


def main():
    print(f"repo: {REPO}")
    t = "seallink-tier2-name-history/1"
    print(f"  registry max_bytes({t}) = {REG[t]['max_bytes']}")
    for path, needle in (("spec/SPEC-01-wire-and-crypto.md", "raised to `4194304` bytes"),
                         ("spec/SPEC-01-wire-and-crypto.md", "or `<= 4194304` bytes strictly for"),
                         ("tools/seallink_verifier.py", "max_b = max_bytes_override if max_bytes_override is not None else 1048576"),
                         ("tools/seallink_verifier.py", "ok, res = self.verify_wire_bytes(raw, allowed_fido2_origins=allowed_fido2_origins)")):
        for i, line in enumerate(open(os.path.join(REPO, path), encoding="utf-8"), 1):
            if needle in line:
                s = max(0, line.find(needle) - 40)
                print(f"  {path}:{i}: ...{line[s:s + 200].strip()}...")
    src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read()
    print(f"  callers passing max_bytes_override in tools/seallink_verifier.py: {src.count('max_bytes_override=')}")
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    res = {}
    for label, hl in (("~0.9 MB page", 900_000), ("~1.5 MB page", 1_500_000)):
        p = page_with_coinbase(hl)  # parent_coinbase_hex maxLength is 2000000 hex chars, so both are schema-valid
        raw = sl.jcs_encode(p)
        se = sv.validate_against_schema(REG[t]["schema"], p)
        ok, code = v.verify_wire_bytes(raw)
        vr = v.verify_tier2_name_history_page(raw, {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("t2own"))})
        res[label] = (len(raw), se, "OK" if ok else code, vr.verdict, vr.refusal_code)
        print(f"  {label}: {len(raw):8d} B  schema={'ok' if se is None else se}  verify_wire_bytes={'OK' if ok else code}  "
              f"verify_tier2_name_history_page={vr.verdict}/{vr.refusal_code}")
    small, big = res["~0.9 MB page"], res["~1.5 MB page"]
    if big[1] is None and big[0] <= REG[t]["max_bytes"] and big[2] == "WIRE_SIZE" and small[2] != "WIRE_SIZE":
        print(f"CONFIRMED: a schema-valid {big[0]} B tier2 page (<= 4194304 B registry cap and SL-WIRE-001 4 MiB tier2 ceiling) is refused "
              f"WIRE_SIZE by the reference (1 MiB ceiling applied to every input); the 4 MiB rule of D20-DEC-9 is dead code in the reference")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
