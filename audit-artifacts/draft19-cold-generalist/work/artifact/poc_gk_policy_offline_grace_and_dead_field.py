#!/usr/bin/env python3
"""
ARTF-12 PoC - GatekeeperPolicy prose <-> schema <-> reference drift: (a) the "OS-configured offline grace window in
standard mode" has no policy field, no verifier input and no defined semantics - every stale/offline observation is
refused; (b) the closed schema carries a `trusted_checkpoint` member that the prose's closed field list does not name and
the Gatekeeper never reads.

Claim
-----
  profiles/PROFILE-artifact-v1.md:25   ("verifies against a local ChainView (including a local SealLink-indexing pruned full
                                        node on an offline OS, with an OS-configured offline grace window in `standard` mode
                                        and locally cached target_sha256 verdicts ...)")
  profiles/PROFILE-artifact-v1.md:27   (closed GatekeeperPolicy member list - no grace member, no trusted_checkpoint)
  profiles/PROFILE-artifact-v1.md:29   (check_chain_observation() errors, incl. CHAIN_TIP_STALE / CHAIN_UNHEALTHY, are
                                        mandatory before anything else)
  spec/SPEC-02-ledger-and-names.md:67  (comparison_peers REQUIRED - CHAIN_UNHEALTHY if none healthy)
  schemas/profile-artifact.schema.json:293 (additionalProperties:false) and :297 (`trusted_checkpoint`)
  tools/seallink_verifier.py:10349-10360 (verify_artifact_ticket inputs: no grace / tip-age input; contrast
                                        max_tip_age_seconds on the Tier-2 verifier, :10830)

Scenario: published standard-mode ADMIT vector d11-artf-verdict-inconclusive-abstains-quorum1-admit, (1) with the tip
5401 s old, (2) with no healthy comparison peer (an offline device), (3) with a hypothetical grace member in the policy,
(4) with an arbitrary schema-valid `trusted_checkpoint` in the policy.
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
import inspect  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = load_cases()
base = cases["d11-artf-verdict-inconclusive-abstains-quorum1-admit"]
assert base["inputs"]["policy"]["mode"] == "standard"


def run(mut):
    cc = copy.deepcopy(base)
    mut(cc)
    return bss.execute_security_case(cc)


def stale(cc):
    ch = cc["inputs"]["chain"]
    ch["tip_first_sight"] = ch["tip_header_time"]
    ch["now"] = ch["tip_header_time"] + 5401


def offline(cc):
    for p in cc["inputs"]["chain"]["comparison_peers"]:
        p["healthy"] = False


def grace_member(cc):
    cc["inputs"]["policy"]["offline_grace_seconds"] = 604800


def junk_checkpoint(cc):
    cc["inputs"]["policy"]["trusted_checkpoint"] = {"height": 123456, "block_hash": "ee" * 32, "nbits_hex": "1d00ffff",
                                                    "epoch_start_time": 1, "recent_11_times": [1]}


r0 = bss.execute_security_case(base)
r1, r2, r3, r4 = run(stale), run(offline), run(grace_member), run(junk_checkpoint)
print(f"baseline standard-mode ticket                               -> {r0}")
print(f"(1) tip 5401 s old (device offline for 90 min)              -> {r1}")
print(f"(2) no healthy comparison peer (offline device)             -> {r2}")
print(f"(3) policy with `offline_grace_seconds` (hypothetical knob) -> {r3}")
print(f"(4) policy with an arbitrary `trusted_checkpoint`           -> {r4}")

params = list(inspect.signature(sv.Tier1Verifier.verify_artifact_ticket).parameters)[1:]
src = inspect.getsource(sv.Tier1Verifier.verify_artifact_ticket)
reads_tc = "trusted_checkpoint" in src
with open(os.path.join(REPO, "schemas", "profile-artifact.schema.json")) as fh:
    gp = json.load(fh)["$defs"]["GatekeeperPolicy"]
schema_keys = sorted(gp["properties"])
line27 = read_lines("profiles/PROFILE-artifact-v1.md")[26]
line25 = read_lines("profiles/PROFILE-artifact-v1.md")[24]
prose_missing = [k for k in schema_keys if f"`{k}" not in line27]
print(f"verify_artifact_ticket inputs: {params}")
print(f"GatekeeperPolicy schema members: {schema_keys} (additionalProperties={gp['additionalProperties']})")
print(f"schema members not named in the profile:27 member list: {prose_missing}; verify_artifact_ticket reads trusted_checkpoint: {reads_tc}")
print(f"profile:25 promises an offline grace window: {'offline grace window' in line25}")

ok = (
    r0 == ("ADMIT", None) and r1 == ("REFUSE", "CHAIN_TIP_STALE") and r2 == ("REFUSE", "CHAIN_UNHEALTHY")
    and r3 == ("REFUSE", "WIRE_MEMBER") and r4 == ("ADMIT", None) and not reads_tc and "trusted_checkpoint" in prose_missing
    and "offline grace window" in line25 and not any("grace" in p or "tip_age" in p for p in params)
)
finish(ok, "the normatively described standard-mode offline grace window cannot be expressed (no policy member, no verifier "
           "input: stale tip -> CHAIN_TIP_STALE, offline -> CHAIN_UNHEALTHY), while GatekeeperPolicy.trusted_checkpoint is "
           "accepted by the closed schema but unnamed in prose and ignored by the Gatekeeper")
