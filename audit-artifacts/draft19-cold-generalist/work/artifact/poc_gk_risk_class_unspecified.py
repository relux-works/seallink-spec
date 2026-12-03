#!/usr/bin/env python3
"""
ARTF-10 PoC - the Gatekeeper's chain-freshness risk class is specified nowhere: the reference silently uses Class 2
(5400 s) for `standard` and Class 1 (3600 s) for `hardened`; prose says only "ONE consistent risk class", RUNNERS.md
defaults to Class 1, and all published ticket vectors have a 10 s old tip.

Claim
-----
  profiles/PROFILE-artifact-v1.md:29     ("check_chain_observation() using ONE consistent risk class across the ticket
                                          and all inner verification calls" - which class is not stated)
  spec/SPEC-02-ledger-and-names.md:178-179 (Class 1 <= 3600 s "default if unstated"; Class 2 <= 5400 s)
  vectors/RUNNERS.md:52                  (runner default `risk_class` = 1)
  vectors/RUNNERS.md:126,190             (verify_artifact_ticket order / runner row: no risk class)
  tools/seallink_verifier.py:10377       (`ticket_risk_class = 1 if policy["mode"] == "hardened" else 2`)
A clean-room Gatekeeper built from prose + RUNNERS (Class 1 for every mode) refuses CHAIN_TIP_STALE for a standard-mode
ticket whose tip is 3601..5400 s old; the reference ADMITs - a verdict split in an ordinary regime (a >60 min Namecoin
block gap occurs with probability e^-6 per block, i.e. roughly every few days).

Scenario: published ADMIT vectors d11-artf-verdict-inconclusive-abstains-quorum1-admit (standard) and
d11-artf-hardened-2of3-fsverity-and-release-floor-admit (hardened) with chain.now moved so that tip_age is 3600, 3601,
5400 and 5401 s; then scan every artifact_ticket vector (both suites) for its tip age and for a CHAIN_TIP_STALE expectation.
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
import re  # noqa: E402
import build_security_suite as bss  # noqa: E402

cases = load_cases()


def with_age(case, secs):
    cc = copy.deepcopy(case)
    ch = cc["inputs"]["chain"]
    base = ch["tip_header_time"]
    ch["tip_first_sight"] = base
    ch["now"] = base + secs
    ch["clock_watermark"] = min(ch.get("clock_watermark", base), base + secs)
    return bss.execute_security_case(cc)


std = cases["d11-artf-verdict-inconclusive-abstains-quorum1-admit"]
hard = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]
res = {}
for label, c in (("standard", std), ("hardened", hard)):
    assert c["inputs"]["policy"]["mode"] == label
    for s in (3600, 3601, 5400, 5401):
        res[(label, s)] = with_age(c, s)
        print(f"mode={label:8s} tip_age={s:5d}s -> reference {res[(label, s)]}")

with open(os.path.join(REPO, "vectors", "refusal-coverage-matrix.json")) as fh:
    matrix = json.load(fh)["cases"]
ages, stale_expect = set(), 0
n_ticket = 0
for c in list(cases.values()) + matrix:
    if c.get("runner") != "artifact_ticket":
        continue
    n_ticket += 1
    ch = c["inputs"].get("chain") or {}
    ages.add(max(ch.get("now", 0) - ch.get("tip_header_time", 0), ch.get("now", 0) - ch.get("tip_first_sight", ch.get("now", 0))))
    stale_expect += 1 if c.get("expected_refusal") == "CHAIN_TIP_STALE" else 0
print(f"published artifact_ticket vectors: {n_ticket}; distinct tip ages (s): {sorted(ages)}; expecting CHAIN_TIP_STALE: {stale_expect}")

profile = read_lines("profiles/PROFILE-artifact-v1.md")
sec2 = "\n".join(profile[20:46])
says_class = bool(re.search(r"Class [12]|risk[_ ]class\s*(=|==)\s*[12]|3600|5400", sec2))
runners = read_lines("vectors/RUNNERS.md")
rows = [runners[125], runners[189]]
rows_say = any(re.search(r"risk|Class [12]|3600|5400", r) for r in rows)
print(f"profile §2 (lines 21-46) names the risk class / 3600 / 5400 for tickets: {says_class}")
print(f"RUNNERS.md:126 / :190 (verify_artifact_ticket rows) mention a risk class: {rows_say}; RUNNERS.md:52 default: "
      f"{runners[51].strip()[:80]}")

ok = (
    res[("standard", 3600)] == ("ADMIT", None) and res[("standard", 3601)] == ("ADMIT", None)
    and res[("standard", 5400)] == ("ADMIT", None) and res[("standard", 5401)] == ("REFUSE", "CHAIN_TIP_STALE")
    and res[("hardened", 3600)] == ("ADMIT", None) and res[("hardened", 3601)] == ("REFUSE", "CHAIN_TIP_STALE")
    and ages == {10} and stale_expect == 0 and not says_class and not rows_say
)
finish(ok, "reference admits standard-mode tickets up to tip_age 5400 s (Class 2) and hardened only up to 3600 s (Class 1); "
           "neither the profile nor RUNNERS.md states this (RUNNERS default is Class 1) and no ticket vector has a tip older "
           "than 10 s")
