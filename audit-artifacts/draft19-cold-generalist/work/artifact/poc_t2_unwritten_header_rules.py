#!/usr/bin/env python3
"""
ARTF-06 PoC - two published `tier2_name_history` vectors mandate header rules that no normative prose contains
(the reference is the only oracle - an SL-ARCH-010 defect that a clean-room Go/Rust port cannot satisfy).

Claim
-----
(1) BIP94 timewarp rule (regtest `enforce_BIP94`): at height % 2016 == 0, nTime >= prev.nTime - 600.
      tools/seallink_ref.py:4335-4345        (check_namecoin_bip94_timewarp)
      tools/seallink_verifier.py:10930       (enforced in verify_tier2_name_history_page)
      vector d19-mc4-t2-bip94-timewarp-2016-refuse expects REFUSE TICKET_PROOF_INVALID
    PROFILE-artifact-v1 §3/§3.1 list the header rules (profiles/PROFILE-artifact-v1.md:54, :89-101: contiguity, PoW/AuxPoW,
    MTP, +2h, nBits/retarget, version/chain-id) and the regtest parameters (:91) - no timewarp / BIP94 rule; the only
    mention anywhere outside tools/ is the phrase "BIP94 timewarp" in vectors/RUNNERS.md:191, without the rule.
(2) "Unseeded bridge" rule: a has_more page verified without trusted_checkpoint that is header-only or carries
    next_header_checkpoint must contain >= min(tip_height + 1, 11) headers.
      tools/seallink_verifier.py:10962
      vector d19-mc4-t2-unseeded-with-updates-and-nhc-short-headers-refuse expects REFUSE TICKET_PROOF_INVALID
    Prose (profiles/PROFILE-artifact-v1.md:58) only says a supplied next_header_checkpoint MUST equal the computed one.

Method: run both published vectors through the reference; then (1) neutralise only the BIP94 predicate and re-run,
(2) drop the page's next_header_checkpoint, re-run, and compare the verifier-computed checkpoint with the one the page
carried; finally grep the normative documents for the rules.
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

# (1) BIP94 timewarp
c1 = cases["d19-mc4-t2-bip94-timewarp-2016-refuse"]
exp1 = (c1["expected_verdict"], c1["expected_refusal"])
got1 = bss.execute_security_case(c1)
for h in c1["inputs"]["page"]["headers"]:
    raw = bytes.fromhex(h["header_hex"])
    print(f"    header height {h['height']}: nTime={struct.unpack('<I', raw[68:72])[0]} nBits={struct.unpack('<I', raw[72:76])[0]:08x}")
orig = sl.check_namecoin_bip94_timewarp
sl.check_namecoin_bip94_timewarp = lambda *a, **k: True      # every rule written in PROFILE-artifact-v1 §3/§3.1 still runs
try:
    got1_prose = bss.execute_security_case(c1)
finally:
    sl.check_namecoin_bip94_timewarp = orig
print(f"(1) d19-mc4-t2-bip94-timewarp-2016-refuse: published {exp1}, reference {got1}, "
      f"reference with ONLY the BIP94 predicate neutralised {got1_prose}")

# (2) unseeded bridge
c2 = cases["d19-mc4-t2-unseeded-with-updates-and-nhc-short-headers-refuse"]
exp2 = (c2["expected_verdict"], c2["expected_refusal"])
got2 = bss.execute_security_case(c2)
cc = copy.deepcopy(c2)
page_nhc = cc["inputs"]["page"].pop("next_header_checkpoint")
v = sv.Tier1Verifier(pinned_network="regtest", enabled_modules=["core", "artifact-notarization"])
r = v.verify_tier2_name_history_page(cc["inputs"]["page"], cc["inputs"]["expected_owner_policy"])
computed = r.details.get("next_header_checkpoint")
print(f"(2) d19-mc4-t2-unseeded-with-updates-and-nhc-short-headers-refuse: published {exp2}, reference {got2}")
print(f"    same page without next_header_checkpoint -> {r.verdict} {r.refusal_code}")
print(f"    verifier-computed checkpoint == checkpoint the refused page carried: {computed == page_nhc}  ({computed})")

# prose scan
docs = ["profiles/PROFILE-artifact-v1.md", "spec/SPEC-02-ledger-and-names.md", "CONFORMANCE.md", "OPEN-QUESTIONS.md",
        "decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md", "vectors/RUNNERS.md"]
pat1 = re.compile(r"timewarp|bip-?94|enforce_bip94", re.I)
pat2 = re.compile(r"unseeded|min\(prev_h \+ 1, 11\)|at least 11 headers|>= 11 headers", re.I)
hits1, hits2 = [], []
for rel in docs:
    for n, line in enumerate(read_lines(rel), 1):
        if pat1.search(line):
            hits1.append(f"{rel}:{n}")
        if pat2.search(line):
            hits2.append(f"{rel}:{n}")
print(f"normative/contract docs mentioning timewarp/BIP94: {hits1}")
print(f"normative/contract docs mentioning the unseeded-bridge rule: {hits2}")
runners_line = read_lines("vectors/RUNNERS.md")[190]
states_rule = bool(re.search(r"600|prev[_ ]?n?time", runners_line, re.I))
print(f"vectors/RUNNERS.md:191 names 'BIP94 timewarp' but states the rule (600 s / prev nTime): {states_rule}")

ok = (
    exp1 == got1 == ("REFUSE", "TICKET_PROOF_INVALID") and got1_prose == ("ADMIT", None)
    and exp2 == got2 == ("REFUSE", "TICKET_PROOF_INVALID") and (r.verdict, r.refusal_code) == ("ADMIT", None) and computed == page_nhc
    and hits1 == ["vectors/RUNNERS.md:191"] and not states_rule and hits2 == []
)
finish(ok, "2 published tier2_name_history vectors are refused only by rules absent from the normative prose (regtest BIP94 "
           "timewarp `nTime >= prev - 600` at H%2016==0; unseeded-bridge `>= min(tip+1, 11)` headers) - a prose-following "
           "implementation ADMITs both")
