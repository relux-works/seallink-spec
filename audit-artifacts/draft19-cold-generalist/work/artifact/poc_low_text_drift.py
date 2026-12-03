#!/usr/bin/env python3
"""
ARTF-14 PoC (LOW bundle) - editorial / descriptive drift in PROFILE-artifact-v1 artefacts, checked mechanically.

  (a) schemas/profile-artifact.schema.json:63 and registry/object-types.json:454 still describe SegWitNameUpdateProof as
      "strict BIP-66 DER + SIGHASH_ALL", while profiles/PROFILE-artifact-v1.md:84 requires accepting every consensus-valid
      sighash type (non-0x01 only clears owner_authored) - and published vector
      d11-tier2-spv-non-sighash-all-owner-authored-false-admit ADMITs one.
  (b) profiles/PROFILE-artifact-v1.md:58 treats next_header_checkpoint.recent_11_times as optional ("if present"), but
      schemas/profile-artifact.schema.json:30 makes it REQUIRED in TrustedHeaderCheckpoint.
  (c) registry/artifact-schemes.json lists per-scheme `optional_params` (e.g. sha256: media_type, filename) but the schema
      (schemas/log.schema.json ArtifactIdentity) and the reference accept arbitrary param names; `params` are also
      unauthenticated in a ticket (excluded from target_id, never compared with the notarized artifact_identity.params).
  (d) vector id d12-b3-auxpow-parent-bip9-bit8-admit expects REFUSE TICKET_PROOF_INVALID (stale id).
  (e) profiles/PROFILE-artifact-v1.md:94,96 require chain_id == 1 only "whenever height >= max(1, nLegacyBlocksBefore)" and
      never state the IsLegacy rule (nVersion == 1 is the only chain-id-less version, at any height); the reference
      (tools/seallink_ref.py:4292-4300) and nc28.0 reject e.g. nVersion = 2 at mainnet height 100, the prose accepts it.
"""
import argparse, copy, json, os, struct, sys

def _find_repo() -> str:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found (pass --repo)")
        d = nd

REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def finish(ok: bool, msg: str, why: str = "") -> None:
    if ok:
        print("CONFIRMED: " + msg)
        sys.exit(0)
    print("NOT REPRODUCED: " + (why or msg))
    sys.exit(1)


def load_cases() -> dict:
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        return {c["id"]: c for c in json.load(fh)["cases"]}


def read_lines(rel: str) -> list:
    with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
        return fh.read().split("\n")


# ---------------------------------------------------------------------------------------------------------------------
# PoC body
# ---------------------------------------------------------------------------------------------------------------------
import build_security_suite as bss  # noqa: E402

cases = load_cases()
schema_lines = read_lines("schemas/profile-artifact.schema.json")
reg_lines = read_lines("registry/object-types.json")
prof = read_lines("profiles/PROFILE-artifact-v1.md")

a1 = "strict BIP-66 DER + SIGHASH_ALL" in schema_lines[62]
a2 = "strict BIP-66 DER + SIGHASH_ALL" in reg_lines[453]
a3 = "MUST NOT reject consensus-valid high-S" in prof[83] and "non-`0x01` sighash" in prof[83]
ca = cases["d11-tier2-spv-non-sighash-all-owner-authored-false-admit"]
a4 = bss.execute_security_case(ca)
print(f"(a) schema:63 says SIGHASH_ALL: {a1}; registry/object-types.json:454 says SIGHASH_ALL: {a2}; profile:84 accepts other "
      f"sighash types: {a3}; vector d11-tier2-spv-non-sighash-all-owner-authored-false-admit -> {a4}")

b1 = "(if present in `page.next_header_checkpoint`)" in prof[57]
with open(os.path.join(REPO, "schemas", "profile-artifact.schema.json")) as fh:
    thc = json.load(fh)["$defs"]["TrustedHeaderCheckpoint"]
b2 = "recent_11_times" in thc["required"]
print(f"(b) profile:58 says recent_11_times 'if present': {b1}; schema TrustedHeaderCheckpoint.required contains it: {b2}")

with open(os.path.join(REPO, "registry", "artifact-schemes.json")) as fh:
    schemes = {s["scheme"]: s for s in json.load(fh)["schemes"]}
cc = copy.deepcopy(cases["d19-mc4-ticket-gossip-wrong-network-ignored-admit"])
ident = cc["inputs"]["ticket"]["artifact_identity"]
scheme = ident["scheme"]
ident["params"] = {"not_a_registered_param": "x", "filename": "attacker-chosen-name.exe"}
c1 = bss.execute_security_case(cc)
print(f"(c) registry optional_params for {scheme!r}: {schemes[scheme].get('optional_params')}; ticket with params="
      f"{ident['params']} (differs from the notarized identities) -> {c1}")

cd_ = cases["d12-b3-auxpow-parent-bip9-bit8-admit"]
d1 = (cd_["expected_verdict"], cd_["expected_refusal"])
print(f"(d) vector id 'd12-b3-auxpow-parent-bip9-bit8-admit' expects {d1}")

e1 = sl._check_namecoin_version_rules(2, network="main", height=100, is_auxpow=False)
e2 = sl._check_namecoin_version_rules(1, network="main", height=100, is_auxpow=False)
e3 = "Whenever `height >= max(1, nLegacyBlocksBefore)`, require `chain_id == 0x0001`" in prof[93]
e4 = any("nVersion == 1" in line and "legacy" in line.lower() and "nLegacyBlocksBefore" in line and "only" in line.lower() for line in prof[88:98])
print(f"(e) reference: nVersion=2 @ main height 100 valid={e1}, nVersion=1 valid={e2}; profile:94 conditions chain_id on "
      f"height >= nLegacyBlocksBefore: {e3}; profile states 'only nVersion == 1 may omit the chain id': {e4}")

ok = (e1 is False) and (e2 is True) and e3 and (not e4) and a1 and a2 and a3 and a4 == ("ADMIT", None) and b1 and b2 and c1 == ("ADMIT", None) and d1 == ("REFUSE", "TICKET_PROOF_INVALID")
finish(ok, "5 editorial drifts confirmed: stale 'SIGHASH_ALL' descriptions (schema + registry), recent_11_times optional-vs-required, "
           "registry optional_params not enforced / ticket params unauthenticated, vector id '...-admit' expecting REFUSE, pre-19200 IsLegacy rule missing from prose")
