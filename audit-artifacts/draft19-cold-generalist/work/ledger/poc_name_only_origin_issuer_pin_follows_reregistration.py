#!/usr/bin/env python3
"""
LEDGER-10 — A name-only `trusted_origin_issuer_pins` entry (the documented "NameStr shorthand", or `{name}` without
`registration`) makes the root of certified-class trust follow the name STRING across Namecoin expiry and
re-registration by a different party.

CITATIONS
  * spec/SPEC-02-ledger-and-names.md:28   registration lineages are distinct identities "even after expiry and
    re-registration of the same spelling"; :51 a name whose last operation is older than D = 36000 blocks is expired
    and can be registered again by anyone.
  * spec/SPEC-00-architecture.md:56       certified class "is established solely by a trusted seallink-origin/1".
  * spec/SPEC-04-origin-and-guardianship.md:35  the origin issuer's "(name, registration) ... is pinned in local
    verifier configuration (trusted_origin_issuer_pins: list[TrustedOriginIssuerPin | NameStr], where structured
    entries carry {name, registration?, owner_policy?, valid_from_height?} and bare name strings remain a
    backwards-compatible shorthand ...)"  -> the sentence promises a (name, registration) pin and in the same breath
    makes `registration` optional.
  * schemas/runner-contract.schema.json  `$defs/TrustedOriginIssuerPin`: oneOf [NameStr, {required: [name], ...}]
  * tools/seallink_verifier.py:1748-1752 (string shorthand -> {"name": p}), 4913-4930 (_is_trusted_origin_issuer:
    `registration` is compared only `if "registration" in pin`)
  * vectors/security-conformance.json: every origin-verifying case pins {name, registration, owner_policy}; the
    name-only form is exercised only by `init_verifier` constructor cases, never against a second registration.

SCENARIO
  Published positive vector `d7-bnd-majority-mtp-lt-t-admit-ward` (ward origin certified by issuer name N under
  registration R1, first seen at h_fu).  We add to the same ChainView an OLDER lineage R0 of the same name N that
  expired before R1 was registered (the party the verifier operator actually meant to trust), i.e. R1 is a
  re-registration of the lapsed name by somebody else.
    pin {name, registration: R0}  -> the R1-signed origin is refused (ORIGIN_UNVERIFIED)
    pin "N" (shorthand) or {name}  -> the R1-signed origin is ADMITTED as certified.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

h32 = lambda s: sl.sha256(("ledger-poc:" + s).encode()).hex()  # noqa: E731


def main() -> int:
    cases = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text())["cases"]}
    base = copy.deepcopy(cases["d7-bnd-majority-mtp-lt-t-admit-ward"])
    inp = base["inputs"]
    pin_r1 = inp["trusted_origin_issuer_pins"][0]
    name = pin_r1["name"]
    chain = inp["chain"]
    r1_lin = chain["names"][name]
    h_fu_r1 = r1_lin["updates"][0]["confirmed_height"]
    d_exp = sv.DEFAULT_BINDING_PROFILES["main"].name_expiry_blocks

    # Older lineage R0 of the same spelling, owned by a different key, last touched > D blocks before R1's registration.
    old_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("ledger-poc:genuine-registry-owner"))}
    r0 = {"txid": h32("r0-firstupdate"), "vout": 0}
    h0 = h_fu_r1 - d_exp - 2000
    r0_lin = sv.make_name_history(name, r0, old_pol, {"link": {"cred": sl.xonly_pubkey(sl.deterministic_privkey("ledger-poc:genuine-registry-cred"))}},
                                  first_height=h0, update_height=h0 + 1000)
    for u in r0_lin["updates"]:
        u["block_hash"] = h32(f"blk-{u['confirmed_height']}")
        chain["blocks"][u["block_hash"]] = u["confirmed_height"]
    chain.setdefault("name_registrations", {})[name] = [r0_lin, copy.deepcopy(r1_lin)]
    last_r0 = r0_lin["updates"][-1]["confirmed_height"]
    print(f"name {name!r}: lineage R0 {r0['txid'][:16]}… registered h={h0}, last update h={last_r0} -> expired from h={last_r0 + d_exp}")
    print(f"              lineage R1 {pin_r1['registration']['txid'][:16]}… re-registered h={h_fu_r1} by a different owner key (R1 signs the presented origin)")

    v = sv.Tier1Verifier()
    cv = sv.ChainView(chain)
    _, e_r0_then = v.resolve_name(name, cv, expected_owner_policy=old_pol, expected_registration=r0, at_height=last_r0 + 10)
    _, e_r0_at_fu = v.resolve_name(name, cv, expected_owner_policy=old_pol, expected_registration=r0, at_height=h_fu_r1)
    print(f"  resolve_name(R0) while it was live -> {e_r0_then or 'ADMIT'}; at R1's registration height -> {e_r0_at_fu}")

    def run(pins):
        c = copy.deepcopy(base)
        c["inputs"]["trusted_origin_issuer_pins"] = pins
        return bss.execute_security_case(c)

    res = {
        "pin {name, registration: R1, owner_policy} (published)": run([pin_r1]),
        "pin {name, registration: R0}  (what the operator meant)": run([{"name": name, "registration": r0}]),
        "pin \"<name>\"  (documented NameStr shorthand)": run([name]),
        "pin {name}  (structured, registration omitted)": run([{"name": name}]),
    }
    for k, r in res.items():
        print(f"  {k:58s} -> verify_origin_and_status = {r}")
    vals = list(res.values())
    ok = (
        e_r0_then is None and e_r0_at_fu == "NAME_EXPIRED"
        and vals[0][0] == "ADMIT_WARD" and vals[1] == ("REFUSE", "ORIGIN_UNVERIFIED")
        and vals[2][0] == "ADMIT_WARD" and vals[3][0] == "ADMIT_WARD"
    )
    if ok:
        print("CONFIRMED: with the documented name-only trusted_origin_issuer_pins shorthand an origin signed by a later re-registration of an expired issuer name is admitted as certified; only a pin that carries `registration` refuses it")
        return 0
    print("NOT REPRODUCED: verdicts differ from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())
